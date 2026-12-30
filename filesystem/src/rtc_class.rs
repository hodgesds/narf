// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The RTC class core behind `/dev/rtc0` and `/sys/class/rtc/rtc0`: the
//! alarm (AIE), update (UIE) and periodic (PIE) interrupts, the event word
//! `read()` returns, `wakealarm` / `max_user_freq`, and the hardware alarm
//! an RTC driver registers ([`RtcHardware`]: the CMOS RTC in
//! `narf_drivers_platform::rtc_cmos`, the PL031 in
//! `narf_drivers_platform::rtc_pl031`).
//!
//! It ports the Linux RTC core:
//!
//! - drivers/rtc/interface.c: the timer queue of the alarm and update
//!   timers (`rtc_timer_enqueue`, `rtc_timer_remove`, `rtc_timer_do_work`,
//!   `__rtc_set_alarm`), `rtc_set_alarm`, `rtc_read_alarm`,
//!   `rtc_alarm_irq_enable`, `rtc_update_irq_enable`, `rtc_irq_set_state`,
//!   `rtc_irq_set_freq`, `rtc_handle_legacy_irq`, `rtc_pie_update_irq`;
//! - drivers/rtc/dev.c: exclusive open, the blocking event `read`, `poll`,
//!   the `RTC_*` ioctls and the release that stops UIE/PIE;
//! - drivers/rtc/sysfs.c: `name`, `wakealarm`, `max_user_freq`;
//! - kernel/time/alarmtimer.c: the RTC timer that wakes the machine for the
//!   alarm timers (`rtctimer`) and `alarmtimer_get_rtcdev`.
//!
//! **Time base.** Alarms are NARF wall-clock seconds; the hardware driver
//! translates them into its own calendar. `RTC_RD_TIME` / `RTC_SET_TIME`
//! are the hardware's own time (`ops->read_time` / `ops->set_time`):
//! setting the RTC does not step the system clock, as in Linux. The alarm
//! translation reads the hardware clock afresh on every programming, so a
//! set-time jump is absorbed by the next alarm write.
//!
//! **Delivery.** As in Linux, the hardware alarm is programmed for the
//! earliest enabled timer and its interrupt runs the timer work
//! ([`hw_alarm_irq`]). NARF also arms a kernel hrtimer for the same
//! instant that kicks the same work, because the CMOS alarm reaches NARF
//! only through the ACPI RTC fixed event (IRQ 8 is not routed). Whichever
//! comes first runs the work; the other finds nothing expired.
//!
//! **No hardware** (a machine without an FADT CMOS RTC or a devicetree
//! PL031 with an interrupt): `RTC_FEATURE_ALARM` is clear, so the alarm and
//! update ioctls fail with EINVAL and `wakealarm` is absent, as for a Linux
//! RTC without an alarm, and `RTC_SET_TIME` fails with EINVAL rather than
//! silently succeeding. `RTC_RD_TIME` still reports the wall clock: rtc0
//! exists without hardware, as NARF's wall-clock RTC. The periodic
//! interrupt is hrtimer-driven and always works.
//!
//! `offset` is not published: Linux shows it only for an RTC with
//! `set_offset`, which neither rtc-cmos nor rtc-pl031 has.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use core::task::{Context, Poll};
use narf_lib::tcb_arena::{TcbArc, TcbVec};

use narf_lib::readiness::Readiness;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::waker_list::WakerSlot;
use narf_time::hrtimer::{self, ClockId, HrTimer, HrtimerMode, HrtimerRestart};

use crate::devfs_rtc::{rtc_time_from_unix, RtcTime, RTC_TIME_LEN};
pub use crate::devfs_rtc::{RTC_RD_TIME, RTC_SET_TIME, RTC_UIE_OFF, RTC_UIE_ON};
use crate::sysfs::{
    class_device_register, class_device_unregister, class_register, kobject_add_attr,
    kobject_add_writable_attr, kobject_remove_attr, Kobject,
};
use crate::{FileOps, FsError, FsFuture, IoctlContext, Stat, POLL_IN, POLL_RDNORM};

// ── uapi/linux/rtc.h ───────────────────────────────────────────────────

/// Event bits of the `read()` word (`RTC_IRQF`, `RTC_PF`, `RTC_AF`,
/// `RTC_UF`); the count of events is the word shifted right by 8.
pub const RTC_IRQF: u64 = 0x80;
pub const RTC_PF: u64 = 0x40;
pub const RTC_AF: u64 = 0x20;
pub const RTC_UF: u64 = 0x10;

/// `RTC_MAX_FREQ`: the fastest periodic rate.
pub const RTC_MAX_FREQ: u32 = 8192;

pub const RTC_AIE_ON: u32 = 0x7001;
pub const RTC_AIE_OFF: u32 = 0x7002;
pub const RTC_PIE_ON: u32 = 0x7005;
pub const RTC_PIE_OFF: u32 = 0x7006;
/// `_IOW('p', 0x07, struct rtc_time)`.
pub const RTC_ALM_SET: u32 = 0x4024_7007;
/// `_IOR('p', 0x08, struct rtc_time)`.
pub const RTC_ALM_READ: u32 = 0x8024_7008;
/// `_IOR('p', 0x0b, unsigned long)`.
pub const RTC_IRQP_READ: u32 = 0x8008_700b;
/// `_IOW('p', 0x0c, unsigned long)`.
pub const RTC_IRQP_SET: u32 = 0x4008_700c;
/// `_IOW('p', 0x0f, struct rtc_wkalrm)`.
pub const RTC_WKALM_SET: u32 = 0x4028_700f;
/// `_IOR('p', 0x10, struct rtc_wkalrm)`.
pub const RTC_WKALM_RD: u32 = 0x8028_7010;
/// `_IOW('p', 0x13, struct rtc_param)`.
pub const RTC_PARAM_GET: u32 = 0x4018_7013;
/// `_IOW('p', 0x14, struct rtc_param)`.
pub const RTC_PARAM_SET: u32 = 0x4018_7014;

/// `sizeof(struct rtc_wkalrm)`: enabled, pending, two bytes of padding,
/// then `struct rtc_time`.
pub const RTC_WKALRM_LEN: usize = 4 + RTC_TIME_LEN;
/// `sizeof(struct rtc_param)`.
const RTC_PARAM_LEN: usize = 24;

const RTC_PARAM_FEATURES: u64 = 0;
const RTC_PARAM_CORRECTION: u64 = 1;
const RTC_FEATURE_ALARM: u64 = 1 << 0;
const RTC_FEATURE_UPDATE_INTERRUPT: u64 = 1 << 4;

const CAP_SYS_RESOURCE: u32 = 24;
const CAP_SYS_TIME: u32 = 25;

/// Positive Linux errnos the core returns.
pub mod errno {
    pub const EACCES: i32 = 13;
    pub const EFAULT: i32 = 14;
    pub const EBUSY: i32 = 16;
    pub const EINVAL: i32 = 22;
    pub const ENOTTY: i32 = 25;
    pub const ERANGE: i32 = 34;
    pub const ETIME: i32 = 62;
}
use errno::*;

// ── Hardware ───────────────────────────────────────────────────────────

/// An RTC's hardware (`struct rtc_class_ops`): the time and alarm halves.
/// Times are seconds of the RTC's own calendar as a Unix timestamp (what
/// `rtc_tm_to_time64` makes of the `struct rtc_time` the ioctls carry), so
/// a CMOS RTC running local time reads and writes local time, as in Linux.
pub trait RtcHardware: Send + Sync {
    /// `dev_driver_string(dev->parent)`, e.g. `"rtc_cmos"`.
    fn driver_name(&self) -> &str;
    /// `dev_name(dev->parent)`.
    fn device_name(&self) -> &str;
    /// `ops->set_alarm`: program the alarm for wall-clock second `at`
    /// (`now` is the current one) and arm it when `enabled`. A positive
    /// errno on failure (EINVAL for an alarm the RTC cannot reach).
    fn set_alarm(&self, at: i64, now: i64, enabled: bool) -> Result<(), i32>;
    /// `ops->alarm_irq_enable`.
    fn alarm_irq_enable(&self, enabled: bool) -> Result<(), i32>;
    /// `ops->read_time`: the hardware clock, in seconds of its own
    /// calendar. EINVAL when the driver has no such op, as Linux's
    /// `rtc_read_time` answers then.
    fn read_time(&self) -> Result<i64, i32> {
        Err(EINVAL)
    }
    /// `ops->set_time`: write the hardware clock. The caller has run
    /// `rtc_valid_tm`; a time outside the RTC's range (`rtc_valid_range`)
    /// is ERANGE. EINVAL when the driver has no such op.
    fn set_time(&self, at: i64) -> Result<(), i32> {
        let _ = at;
        Err(EINVAL)
    }
    /// `device_can_wakeup(rtc->dev.parent)`: whether `wakealarm` is shown and
    /// the alarm timers can wake the machine.
    fn can_wake(&self) -> bool {
        true
    }
    /// `alarm_offset_max`: how many seconds ahead the alarm can be set, `None`
    /// for no such limit.
    fn alarm_offset_max(&self) -> Option<i64> {
        None
    }
    /// The periodic rate the driver resets the RTC to (`irq_freq`).
    fn default_irq_freq(&self) -> u32 {
        1
    }
}

// ── Core state ─────────────────────────────────────────────────────────

/// One `struct rtc_timer`, in wall-clock seconds.
#[derive(Clone, Copy, Debug, Default)]
struct Timer {
    enabled: bool,
    expires: i64,
    period: i64,
}

impl Timer {
    const fn new() -> Self {
        Self {
            enabled: false,
            expires: 0,
            period: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Which {
    Aie,
    Uie,
    /// `rtctimer` of kernel/time/alarmtimer.c: wakes a suspended machine.
    Alarmtimer,
}

struct Core {
    hw: Option<TcbArc<dyn RtcHardware>>,
    aie: Timer,
    uie: Timer,
    alarmtimer: Timer,
    pie_enabled: bool,
    irq_freq: u32,
    max_user_freq: u32,
    /// `RTC_DEV_BUSY`: `/dev/rtc0` is open.
    busy: bool,
}

impl Core {
    const fn new() -> Self {
        Self {
            hw: None,
            aie: Timer::new(),
            uie: Timer::new(),
            alarmtimer: Timer::new(),
            pie_enabled: false,
            irq_freq: 1,
            max_user_freq: 64,
            busy: false,
        }
    }

    fn timer(&mut self, which: Which) -> &mut Timer {
        match which {
            Which::Aie => &mut self.aie,
            Which::Uie => &mut self.uie,
            Which::Alarmtimer => &mut self.alarmtimer,
        }
    }

    /// The enabled timers (`rtc->timerqueue`).
    fn queued(&self) -> impl Iterator<Item = (Which, i64)> {
        [
            (Which::Aie, self.aie),
            (Which::Uie, self.uie),
            (Which::Alarmtimer, self.alarmtimer),
        ]
        .into_iter()
        .filter(|(_, t)| t.enabled)
        .map(|(w, t)| (w, t.expires))
    }

    /// `timerqueue_getnext`: the earliest enabled timer.
    fn first(&self) -> Option<(Which, i64)> {
        self.queued().min_by_key(|&(_, expires)| expires)
    }

    /// The earliest enabled timer at or after `now` (`rtc_timer_enqueue`'s
    /// "skip over expired timers").
    fn first_unexpired(&self, now: i64) -> Option<i64> {
        self.queued()
            .map(|(_, expires)| expires)
            .filter(|&expires| expires >= now)
            .min()
    }

    fn features(&self) -> u64 {
        RTC_FEATURE_UPDATE_INTERRUPT
            | if self.hw.is_some() {
                RTC_FEATURE_ALARM
            } else {
                0
            }
    }
}

static CORE: IrqSafeSpinLock<Core> = IrqSafeSpinLock::new(Core::new());
/// `rtc->irq_data`: the pending event word.
static IRQ_DATA: IrqSafeSpinLock<u64> = IrqSafeSpinLock::new(0);
/// `rtc->irq_queue`: `POLL_IN` while [`IRQ_DATA`] is non-zero.
static READY: Readiness = Readiness::new(0);
/// `/sys/class/rtc/rtc0`, once sysfs published it.
static RTC0: IrqSafeSpinLock<Option<TcbArc<Kobject>>> = IrqSafeSpinLock::new(None);

/// A test clock (`fn() -> i64` as usize), 0 for the wall clock.
static CLOCK: AtomicUsize = AtomicUsize::new(0);

/// The RTC time in seconds (`rtc_read_time`).
pub fn now_s() -> i64 {
    match CLOCK.load(Ordering::Acquire) {
        0 => narf_time::wall::now_wall().secs,
        f => {
            // SAFETY: only `__set_clock_for_test` stores, a `fn() -> i64`.
            let f: fn() -> i64 = unsafe { core::mem::transmute(f) };
            f()
        }
    }
}

/// Nanoseconds from now until wall-clock second `at` (negative if past).
fn ns_until(at: i64) -> i128 {
    let target = i128::from(at) * 1_000_000_000;
    match CLOCK.load(Ordering::Acquire) {
        0 => {
            let w = narf_time::wall::now_wall();
            target - (i128::from(w.secs) * 1_000_000_000 + i128::from(w.nanos))
        }
        _ => target - i128::from(now_s()) * 1_000_000_000,
    }
}

// ── Events (`rtc_handle_legacy_irq`) ───────────────────────────────────

/// `rtc_handle_legacy_irq`: account `num` events of `mode` and wake readers.
pub fn handle_legacy_irq(num: u64, mode: u64) {
    let mut data = IRQ_DATA.lock();
    *data = data.wrapping_add(num << 8) | RTC_IRQF | mode;
    READY.set(POLL_IN | POLL_RDNORM, 0);
}

/// Take the pending event word (`rtc_dev_read`'s swap with 0).
fn take_irq_data() -> u64 {
    let mut data = IRQ_DATA.lock();
    let v = *data;
    *data = 0;
    READY.set(0, POLL_IN | POLL_RDNORM);
    v
}

// ── The timer work (`rtc->irqwork`) ────────────────────────────────────

static KICKED: AtomicBool = AtomicBool::new(false);
static WORKER: WakerSlot = WakerSlot::new();
static WORKER_SPAWNED: AtomicBool = AtomicBool::new(false);

/// `schedule_work(&rtc->irqwork)`.
fn kick() {
    KICKED.store(true, Ordering::Release);
    WORKER.wake();
}

/// `rtc_update_irq` from the hardware alarm interrupt: run the timer work.
pub fn hw_alarm_irq() {
    kick();
}

struct Kicked;

impl Future for Kicked {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if KICKED.swap(false, Ordering::AcqRel) {
            return Poll::Ready(());
        }
        WORKER.set(cx.waker());
        if KICKED.swap(false, Ordering::AcqRel) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

/// The task that runs [`timer_work`] whenever it is kicked.
async fn worker() {
    loop {
        timer_work();
        Kicked.await;
    }
}

/// The software alarm: kicks the work at the earliest timer's instant.
// LINUX-GAP: Linux has no software copy of the RTC alarm; the hardware
// interrupt alone runs `rtc->irqwork`. NARF needs one because IRQ 8 is not
// routed and the ACPI RTC event is absent where the FADT sets FIXED_RTC.
/// CLOCK_REALTIME, like the RTC: a clock step or a resume from suspend
/// (`clock_was_set`) re-evaluates it, so an alarm passed while asleep
/// fires on resume.
static SOFT_TIMER: HrTimer = HrTimer::new(soft_expired, ClockId::Realtime, HrtimerMode::ABS);

fn soft_expired(_: &HrTimer) -> HrtimerRestart {
    kick();
    HrtimerRestart::NoRestart
}

/// (Re)arm [`SOFT_TIMER`] for the earliest enabled timer.
fn arm_soft(core: &Core) {
    let _ = hrtimer::hrtimer_try_to_cancel(&SOFT_TIMER);
    let Some((_, at)) = core.first() else {
        return;
    };
    let delta = ns_until(at);
    if delta <= 0 {
        kick();
        return;
    }
    let expires = hrtimer::clock_now(ClockId::Realtime)
        .saturating_add(delta.min(i128::from(u64::MAX)) as u64);
    // SAFETY: SOFT_TIMER is a static: it never moves and is never freed.
    unsafe { hrtimer::hrtimer_start_range_ns(&SOFT_TIMER, expires, 0, HrtimerMode::ABS) };
}

/// `__rtc_set_alarm` with `alarm.enabled = 1`: ETIME for a time already
/// reached, the hardware's errno otherwise.
fn set_hw_alarm(core: &Core, at: i64) -> Result<(), i32> {
    let now = now_s();
    if at <= now {
        return Err(ETIME);
    }
    let hw = core.hw.as_ref().ok_or(EINVAL)?;
    hw.set_alarm(at, now, true)?;
    // "Check for potential race described above."
    if at - now <= 1 && at <= now_s() {
        return Err(ETIME);
    }
    Ok(())
}

/// `rtc_alarm_disable`.
fn alarm_disable(core: &Core) {
    if let Some(hw) = core.hw.as_ref() {
        let _ = hw.alarm_irq_enable(false);
    }
}

/// `rtc_timer_enqueue`.
fn timer_enqueue(core: &mut Core, which: Which) -> Result<(), i32> {
    let now = now_s();
    let next = core.first_unexpired(now);
    core.timer(which).enabled = true;
    let expires = core.timer(which).expires;
    if next.is_none_or(|n| expires < n) {
        match set_hw_alarm(core, expires) {
            Ok(()) => {}
            Err(ETIME) => kick(),
            Err(e) => {
                core.timer(which).enabled = false;
                arm_soft(core);
                return Err(e);
            }
        }
    }
    arm_soft(core);
    Ok(())
}

/// `rtc_timer_remove`.
fn timer_remove(core: &mut Core, which: Which) {
    let was_next = core.first().map(|(w, _)| w) == Some(which);
    core.timer(which).enabled = false;
    if was_next {
        match core.first() {
            None => alarm_disable(core),
            Some((_, at)) => {
                if set_hw_alarm(core, at) == Err(ETIME) {
                    kick();
                }
            }
        }
    }
    arm_soft(core);
}

/// `rtc_timer_start`: run `which` until wall-clock second `expires`, whatever it
/// does now.
fn timer_start(core: &mut Core, which: Which, expires: i64, period: i64) -> Result<(), i32> {
    if core.timer(which).enabled {
        timer_remove(core, which);
    }
    let timer = core.timer(which);
    timer.expires = expires;
    timer.period = period;
    timer_enqueue(core, which)
}

/// `rtc_timer_cancel`.
fn timer_cancel(core: &mut Core, which: Which) {
    if core.timer(which).enabled {
        timer_remove(core, which);
    }
}

/// `rtc_timer_do_work`: fire every expired timer (`rtc_aie_update_irq`,
/// `rtc_uie_update_irq`), re-add periodic ones, then program the hardware
/// for the next or disable it.
pub fn timer_work() {
    let mut core = CORE.lock();
    'again: loop {
        let now = now_s();
        while let Some((which, at)) = core.first() {
            if at > now {
                break;
            }
            let timer = core.timer(which);
            timer.enabled = false;
            match which {
                Which::Aie => handle_legacy_irq(1, RTC_AF),
                Which::Uie => handle_legacy_irq(1, RTC_UF),
                // `rtc_timer_init(&rtctimer, NULL, NULL)`: the interrupt has
                // woken the machine, and the alarm's own hrtimer does the rest.
                Which::Alarmtimer => {}
            }
            if timer.period != 0 {
                timer.expires += timer.period;
                timer.enabled = true;
            }
        }
        let Some((which, at)) = core.first() else {
            alarm_disable(&core);
            break;
        };
        let mut retry = 3;
        loop {
            match set_hw_alarm(&core, at) {
                Ok(()) => break 'again,
                Err(ETIME) => continue 'again,
                Err(_) if retry > 0 => retry -= 1,
                Err(_) => {
                    // "__rtc_set_alarm: err=%d": drop the timer.
                    core.timer(which).enabled = false;
                    continue 'again;
                }
            }
        }
    }
    arm_soft(&core);
}

// ── Periodic interrupt (`rtc->pie_timer`) ──────────────────────────────

static PIE_TIMER: HrTimer = HrTimer::new(pie_expired, ClockId::Monotonic, HrtimerMode::REL);
static PIE_PERIOD_NS: AtomicU64 = AtomicU64::new(1_000_000_000);

/// `rtc_pie_update_irq`.
fn pie_expired(timer: &HrTimer) -> HrtimerRestart {
    let period = PIE_PERIOD_NS.load(Ordering::Acquire);
    let count = timer.forward(hrtimer::clock_now(ClockId::Monotonic), period);
    handle_legacy_irq(count, RTC_PF);
    HrtimerRestart::Restart
}

/// `rtc_update_hrtimer`: `false` while the callback runs (the caller
/// retries, as Linux does, rather than `hrtimer_cancel` from here).
fn update_pie_hrtimer(enabled: bool, freq: u32) -> bool {
    if hrtimer::hrtimer_try_to_cancel(&PIE_TIMER) < 0 {
        return false;
    }
    if enabled {
        let period = 1_000_000_000 / u64::from(freq.max(1));
        PIE_PERIOD_NS.store(period, Ordering::Release);
        // SAFETY: PIE_TIMER is a static.
        unsafe { hrtimer::hrtimer_start_range_ns(&PIE_TIMER, period, 0, HrtimerMode::REL) };
    }
    true
}

// ── The class API (interface.c) ────────────────────────────────────────

/// `devm_rtc_register_device` for the alarm hardware of rtc0. Starts the
/// timer work, resets the periodic rate and shows `wakealarm`.
pub fn register_hardware(hw: TcbArc<dyn RtcHardware>) {
    narf_memory::debug_assert_shared(&*hw);
    let can_wake = hw.can_wake();
    {
        let mut core = CORE.lock();
        core.irq_freq = hw.default_irq_freq();
        core.hw = Some(hw);
    }
    if !WORKER_SPAWNED.swap(true, Ordering::AcqRel) {
        narf_scheduler::spawn(worker());
    }
    let rtc0 = RTC0.lock().clone();
    if let Some(rtc0) = rtc0 {
        add_name_attr(&rtc0);
        if can_wake {
            add_wakealarm_attr(&rtc0);
        }
    }
}

/// Drop the registered hardware (driver remove): timers stop, the alarm
/// feature goes away.
pub fn unregister_hardware() {
    let mut core = CORE.lock();
    timer_remove(&mut core, Which::Aie);
    timer_remove(&mut core, Which::Uie);
    timer_cancel(&mut core, Which::Alarmtimer);
    core.hw = None;
    core.irq_freq = 1;
    drop(core);
    let rtc0 = RTC0.lock().clone();
    if let Some(rtc0) = rtc0 {
        kobject_remove_attr(&rtc0, "wakealarm");
        add_name_attr(&rtc0);
    }
}

// ── Secondary RTCs (rtc1, rtc2, …) ─────────────────────────────────
//
// #4115 slice 2a: a second RTC (a Pi HAT DS1307-family chip over
// I2C is the forcing case) has somewhere to register. rtc0 stays
// the wall-clock/hctosys RTC exactly as before; secondary devices
// allocate the lowest free id from 1 (Linux rtc_device_register
// ida allocation, reused after unregister), and their time is
// reachable by id and published at /sys/class/rtc/rtc<N> (slice
// 2b). The /dev/rtc<N> node and the I2C-client bind are the next
// slices; a registered secondary is never silently folded into
// rtc0, and hctosys stays rtc0's alone.

/// Registered secondary RTCs by allocated id (>= 1).
static SECONDARY: IrqSafeSpinLock<TcbVec<(u32, TcbArc<dyn RtcHardware>)>> =
    IrqSafeSpinLock::new(TcbVec::new());

/// The class name of RTC `id` (rtc0, rtc1, …). Pure.
pub fn rtc_name(id: u32) -> String {
    format!("rtc{id}")
}

/// Register a secondary RTC, allocating the lowest free id
/// from 1. Returns the id.
pub fn register_secondary_hardware(hw: TcbArc<dyn RtcHardware>) -> u32 {
    narf_memory::debug_assert_shared(&*hw);
    let id = {
        let mut secondary = SECONDARY.lock();
        let mut id = 1u32;
        while secondary.iter().any(|(existing, _)| *existing == id) {
            id += 1;
        }
        secondary.push((id, TcbArc::clone(&hw)));
        secondary.sort_by_key(|(existing, _)| *existing);
        id
    };
    publish_secondary_sysfs(id, &hw);
    id
}

/// Publish `/sys/class/rtc/rtc<id>` for a secondary RTC: `name`
/// (`<driver> <device>`), `dev` (254:<id>, Linux RTC major with
/// the class id as minor), `hctosys` (always 0 — only rtc0 sets
/// the system clock) and `since_epoch` from the hardware clock
/// (empty when the driver has no read_time op, never rtc0's time
/// by fallback).
fn publish_secondary_sysfs(id: u32, hw: &TcbArc<dyn RtcHardware>) {
    let class = class_register("rtc");
    let node = class_device_register(class, &rtc_name(id));
    let name = format!("{} {}\n", hw.driver_name(), hw.device_name());
    kobject_add_attr(&node, "name", move || name.clone());
    let dev = format!("254:{id}\n");
    kobject_add_attr(&node, "dev", move || dev.clone());
    kobject_add_attr(&node, "hctosys", || String::from("0\n"));
    let hw = TcbArc::clone(hw);
    kobject_add_attr(&node, "since_epoch", move || match hw.read_time() {
        Ok(at) => format!("{at}\n"),
        Err(_) => String::new(),
    });
    node.add_symlink("subsystem", "../../class/rtc");
}

/// Unregister secondary RTC `id` (driver remove); its id is
/// reused by the next registration. `false` if no such id.
pub fn unregister_secondary_hardware(id: u32) -> bool {
    let removed = {
        let mut secondary = SECONDARY.lock();
        let before = secondary.len();
        secondary.retain(|(existing, _)| *existing != id);
        secondary.len() != before
    };
    if removed {
        let class = class_register("rtc");
        class_device_unregister(&class, &rtc_name(id));
    }
    removed
}

/// I2C RTC chip kinds that bind as secondary RTCs (#4115),
/// with their Linux I2C addresses: ds1307 family and pcf8523
/// at 0x68, rv8803 at 0x32. The bind is by firmware/client kind
/// name (as hwmon lm75/ina226 bind), never by blind probing —
/// 0x68 is shared, so address alone cannot pick the codec.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum I2cRtcKind {
    Ds1307,
    Ds1337,
    Ds3231,
    Pcf8523,
    Rv8803,
}

impl I2cRtcKind {
    /// Client kind name (`new_device` / firmware compatible).
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ds1307 => "ds1307",
            Self::Ds1337 => "ds1337",
            Self::Ds3231 => "ds3231",
            Self::Pcf8523 => "pcf8523",
            Self::Rv8803 => "rv8803",
        }
    }

    /// I2C address.
    pub const fn i2c_addr(self) -> u8 {
        match self {
            Self::Rv8803 => 0x32,
            _ => 0x68,
        }
    }

    /// Resolve a client kind name to a chip kind.
    pub fn from_name(name: &str) -> Option<Self> {
        [
            Self::Ds1307,
            Self::Ds1337,
            Self::Ds3231,
            Self::Pcf8523,
            Self::Rv8803,
        ]
        .into_iter()
        .find(|k| k.name() == name)
    }
}

/// Bind an I2C RTC client by kind name: registers `hw` as a
/// secondary RTC (`rtc1+`, `/sys/class/rtc/rtc<N>` and
/// `/dev/rtc<N>` published by the registry) and returns its id.
/// Unknown kinds refuse rather than guessing a codec.
pub fn bind_i2c_rtc(kind_name: &str, hw: TcbArc<dyn RtcHardware>) -> Option<u32> {
    I2cRtcKind::from_name(kind_name)?;
    Some(register_secondary_hardware(hw))
}

/// Ids of the registered secondary RTCs, ascending.
pub fn secondary_rtc_ids() -> Vec<u32> {
    SECONDARY.lock().iter().map(|(id, _)| *id).collect()
}

fn secondary_hardware(id: u32) -> Option<TcbArc<dyn RtcHardware>> {
    SECONDARY
        .lock()
        .iter()
        .find(|(existing, _)| *existing == id)
        .map(|(_, hw)| TcbArc::clone(hw))
}

/// rtc_read_time for secondary RTC `id`; EINVAL for an
/// unregistered id (never rtc0's time by fallback).
pub fn read_secondary_time(id: u32) -> Result<i64, i32> {
    secondary_hardware(id).ok_or(EINVAL)?.read_time()
}

/// rtc_set_time for secondary RTC `id`; EINVAL for an
/// unregistered id. Does not step the system clock.
pub fn set_secondary_time(id: u32, at: i64) -> Result<(), i32> {
    secondary_hardware(id).ok_or(EINVAL)?.set_time(at)
}

/// `rtc_dev_ioctl` for secondary RTC `id` (#4115): RD/SET_TIME
/// against that hardware only — never rtc0 by fallback — other
/// commands ENOTTY until per-device alarm/IRQ state exists.
pub fn secondary_ioctl(id: u32, cmd: u32, arg: u64, ctx: &dyn IoctlContext) -> Result<u64, i32> {
    match cmd {
        RTC_RD_TIME => {
            let at = read_secondary_time(id)?;
            ctx.write(arg, &tm_to_bytes(&rtc_time_from_unix(at)))
                .map_err(|_| EFAULT)?;
            Ok(0)
        }
        RTC_SET_TIME => {
            if !ctx.capable(CAP_SYS_TIME) {
                return Err(EACCES);
            }
            let mut b = [0u8; RTC_TIME_LEN];
            ctx.read(arg, &mut b).map_err(|_| EFAULT)?;
            let tm = tm_from_bytes(&b);
            valid_tm(&tm)?;
            set_secondary_time(id, tm_to_time64(&tm))?;
            Ok(0)
        }
        _ => Err(ENOTTY),
    }
}

/// Whether an alarm-capable RTC is registered (`RTC_FEATURE_ALARM`).
pub fn has_alarm() -> bool {
    CORE.lock().hw.is_some()
}

/// `alarmtimer_get_rtcdev`: whether rtc0 can wake the machine for an alarm
/// timer. Without such an RTC the alarm clocks do not exist
/// (`alarmtimer_rtc_add_device` takes one with `RTC_FEATURE_ALARM` whose device
/// may wake the system).
pub fn alarmtimer_rtcdev() -> bool {
    CORE.lock().hw.as_ref().is_some_and(|hw| hw.can_wake())
}

/// The end of `alarmtimer_suspend`: have the RTC wake the machine `min_ns` from
/// now, or as far ahead as its alarm reaches (`rtc_bound_alarmtime`), which the
/// next suspend continues from.
pub fn alarmtimer_start(min_ns: u64) -> Result<(), i32> {
    let mut core = CORE.lock();
    let hw = core.hw.as_ref().ok_or(EINVAL)?;
    // `rtc_ktime_to_tm` rounds up.
    let ahead = min_ns.div_ceil(1_000_000_000) as i64;
    let ahead = hw.alarm_offset_max().map_or(ahead, |max| ahead.min(max));
    timer_start(&mut core, Which::Alarmtimer, now_s() + ahead, 0)
}

/// `alarmtimer_resume`: `rtc_timer_cancel(rtcdev, &rtctimer)`.
pub fn alarmtimer_cancel() {
    timer_cancel(&mut CORE.lock(), Which::Alarmtimer);
}

/// `struct rtc_wkalrm` in core terms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WkAlarm {
    pub enabled: bool,
    pub pending: bool,
    /// Wall-clock seconds.
    pub time: i64,
}

/// `rtc_read_alarm`: the alarm timer's expiry and whether it is armed.
pub fn read_alarm() -> Result<WkAlarm, i32> {
    let core = CORE.lock();
    if core.hw.is_none() {
        return Err(EINVAL);
    }
    Ok(WkAlarm {
        enabled: core.aie.enabled,
        pending: false,
        time: core.aie.expires,
    })
}

/// `rtc_read_next_alarm`: when the next armed timer of rtc0 expires, whoever set
/// it, in wall-clock seconds. `None` for no such timer or no alarm hardware.
pub fn read_next_alarm() -> Option<i64> {
    let core = CORE.lock();
    core.hw.as_ref()?;
    core.first().map(|(_, at)| at)
}

/// `rtc_set_alarm`: replace the alarm time; arm it when `enabled`.
pub fn set_alarm(time: i64, enabled: bool) -> Result<(), i32> {
    let mut core = CORE.lock();
    if core.hw.is_none() {
        return Err(EINVAL);
    }
    if core.aie.enabled {
        timer_remove(&mut core, Which::Aie);
    }
    core.aie.expires = time;
    core.aie.period = 0;
    if enabled {
        timer_enqueue(&mut core, Which::Aie)?;
    }
    Ok(())
}

/// `rtc_read_time`: the hardware clock, or the wall clock on the
/// hardware-less rtc0.
pub fn read_time() -> Result<i64, i32> {
    let hw = CORE.lock().hw.clone();
    match hw {
        Some(hw) => hw.read_time(),
        None => Ok(now_s()),
    }
}

/// `rtc_set_time`: write the hardware clock; EINVAL with no hardware.
/// The system clock is not stepped, as in Linux.
pub fn set_time(at: i64) -> Result<(), i32> {
    let hw = CORE.lock().hw.clone().ok_or(EINVAL)?;
    hw.set_time(at)
}

/// `rtc_alarm_irq_enable` (`RTC_AIE_ON` / `RTC_AIE_OFF`).
pub fn alarm_irq_enable(enabled: bool) -> Result<(), i32> {
    let mut core = CORE.lock();
    if core.aie.enabled != enabled {
        if enabled {
            timer_enqueue(&mut core, Which::Aie)?;
        } else {
            timer_remove(&mut core, Which::Aie);
        }
    }
    match core.hw.as_ref() {
        None => Err(EINVAL),
        Some(hw) => hw.alarm_irq_enable(enabled),
    }
}

/// `rtc_update_irq_enable` (`RTC_UIE_ON` / `RTC_UIE_OFF`): a one-second
/// periodic timer on the alarm. EINVAL without alarm hardware (the
/// `RTC_INTF_DEV_UIE_EMUL` polling emulation is not built).
pub fn update_irq_enable(enabled: bool) -> Result<(), i32> {
    let mut core = CORE.lock();
    if core.uie.enabled == enabled {
        return Ok(());
    }
    if core.hw.is_none() {
        return Err(EINVAL);
    }
    if enabled {
        core.uie.expires = now_s() + 1;
        core.uie.period = 1;
        timer_enqueue(&mut core, Which::Uie)?;
        if let Some(hw) = core.hw.as_ref() {
            hw.alarm_irq_enable(true)?;
        }
    } else {
        timer_remove(&mut core, Which::Uie);
    }
    Ok(())
}

/// `rtc_irq_set_state` (`RTC_PIE_ON` / `RTC_PIE_OFF`).
pub fn irq_set_state(enabled: bool) {
    let mut core = CORE.lock();
    while !update_pie_hrtimer(enabled, core.irq_freq) {
        narf_lib::sync::service_masked_spin();
        core::hint::spin_loop();
    }
    core.pie_enabled = enabled;
}

/// `rtc_irq_set_freq` (`RTC_IRQP_SET`; Linux takes an `int`).
pub fn irq_set_freq(freq: i32) -> Result<(), i32> {
    if freq <= 0 || freq > RTC_MAX_FREQ as i32 {
        return Err(EINVAL);
    }
    let mut core = CORE.lock();
    core.irq_freq = freq as u32;
    while core.pie_enabled && !update_pie_hrtimer(true, core.irq_freq) {
        narf_lib::sync::service_masked_spin();
        core::hint::spin_loop();
    }
    Ok(())
}

/// Whether the periodic interrupt is on (`rtc->pie_enabled`).
pub fn pie_enabled() -> bool {
    CORE.lock().pie_enabled
}

/// `rtc->irq_freq`.
pub fn irq_freq() -> u32 {
    CORE.lock().irq_freq
}

/// `rtc->max_user_freq`.
pub fn max_user_freq() -> u32 {
    CORE.lock().max_user_freq
}

// ── struct rtc_time helpers ────────────────────────────────────────────

/// `rtc_month_days`: days in 0-based `month` of `year`.
pub fn month_days(month: i32, year: i64) -> i32 {
    const DAYS: [i32; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    DAYS[month as usize] + i32::from(month == 1 && leap)
}

/// `rtc_valid_tm`.
fn valid_tm(tm: &RtcTime) -> Result<(), i32> {
    if tm.tm_year < 70
        || tm.tm_year > i32::MAX - 1900
        || !(0..12).contains(&tm.tm_mon)
        || tm.tm_mday < 1
        || tm.tm_mday > month_days(tm.tm_mon, i64::from(tm.tm_year) + 1900)
        || !(0..24).contains(&tm.tm_hour)
        || !(0..60).contains(&tm.tm_min)
        || !(0..60).contains(&tm.tm_sec)
    {
        return Err(EINVAL);
    }
    Ok(())
}

/// `rtc_tm_to_time64`.
pub fn tm_to_time64(tm: &RtcTime) -> i64 {
    let mut y = i64::from(tm.tm_year) + 1900;
    let m = i64::from(tm.tm_mon) + 1;
    y -= i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + i64::from(tm.tm_mday) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days * 86_400 + i64::from(tm.tm_hour) * 3600 + i64::from(tm.tm_min) * 60 + i64::from(tm.tm_sec)
}

fn tm_to_bytes(tm: &RtcTime) -> [u8; RTC_TIME_LEN] {
    let mut out = [0u8; RTC_TIME_LEN];
    let fields = [
        tm.tm_sec,
        tm.tm_min,
        tm.tm_hour,
        tm.tm_mday,
        tm.tm_mon,
        tm.tm_year,
        tm.tm_wday,
        tm.tm_yday,
        tm.tm_isdst,
    ];
    for (chunk, v) in out.chunks_exact_mut(4).zip(fields) {
        chunk.copy_from_slice(&v.to_ne_bytes());
    }
    out
}

fn tm_from_bytes(b: &[u8]) -> RtcTime {
    let f = |i: usize| i32::from_ne_bytes(b[i * 4..i * 4 + 4].try_into().unwrap());
    RtcTime {
        tm_sec: f(0),
        tm_min: f(1),
        tm_hour: f(2),
        tm_mday: f(3),
        tm_mon: f(4),
        tm_year: f(5),
        tm_wday: f(6),
        tm_yday: f(7),
        tm_isdst: f(8),
    }
}

// ── ioctl (`rtc_dev_ioctl`) ────────────────────────────────────────────

/// `rtc_dev_ioctl`: the result value, or a positive errno.
pub fn ioctl(cmd: u32, arg: u64, ctx: &dyn IoctlContext) -> Result<u64, i32> {
    // "check that the calling task has appropriate permissions".
    match cmd {
        RTC_SET_TIME | RTC_PARAM_SET if !ctx.capable(CAP_SYS_TIME) => return Err(EACCES),
        RTC_IRQP_SET if arg > u64::from(max_user_freq()) && !ctx.capable(CAP_SYS_RESOURCE) => {
            return Err(EACCES)
        }
        RTC_PIE_ON if irq_freq() > max_user_freq() && !ctx.capable(CAP_SYS_RESOURCE) => {
            return Err(EACCES)
        }
        _ => {}
    }
    let read_tm = |ptr: u64| -> Result<RtcTime, i32> {
        let mut b = [0u8; RTC_TIME_LEN];
        ctx.read(ptr, &mut b).map_err(|_| EFAULT)?;
        Ok(tm_from_bytes(&b))
    };
    match cmd {
        RTC_ALM_READ => {
            let alarm = read_alarm()?;
            ctx.write(arg, &tm_to_bytes(&rtc_time_from_unix(alarm.time)))
                .map_err(|_| EFAULT)?;
            Ok(0)
        }
        RTC_ALM_SET => {
            let mut tm = read_tm(arg)?;
            tm.tm_wday = -1;
            tm.tm_yday = -1;
            tm.tm_isdst = -1;
            // "RTC_ALM_SET alarms may be up to 24 hours in the future":
            // today's date, or tomorrow's once the time has passed.
            let now = now_s();
            let today = rtc_time_from_unix(now);
            tm.tm_mday = today.tm_mday;
            tm.tm_mon = today.tm_mon;
            tm.tm_year = today.tm_year;
            valid_tm(&tm)?;
            if tm_to_time64(&tm) < now {
                let tomorrow = rtc_time_from_unix(now + 24 * 60 * 60);
                tm.tm_mday = tomorrow.tm_mday;
                tm.tm_mon = tomorrow.tm_mon;
                tm.tm_year = tomorrow.tm_year;
            }
            set_alarm_tm(&tm, false)?;
            Ok(0)
        }
        RTC_RD_TIME => {
            let at = read_time()?;
            ctx.write(arg, &tm_to_bytes(&rtc_time_from_unix(at)))
                .map_err(|_| EFAULT)?;
            Ok(0)
        }
        RTC_SET_TIME => {
            let tm = read_tm(arg)?;
            valid_tm(&tm)?;
            // `rtc_set_time` writes the RTC only; the wall clock is not
            // stepped (that is `settimeofday` / systohc's other half).
            set_time(tm_to_time64(&tm))?;
            Ok(0)
        }
        RTC_PIE_ON => {
            irq_set_state(true);
            Ok(0)
        }
        RTC_PIE_OFF => {
            irq_set_state(false);
            Ok(0)
        }
        RTC_AIE_ON => alarm_irq_enable(true).map(|()| 0),
        RTC_AIE_OFF => alarm_irq_enable(false).map(|()| 0),
        RTC_UIE_ON => update_irq_enable(true).map(|()| 0),
        RTC_UIE_OFF => update_irq_enable(false).map(|()| 0),
        RTC_IRQP_SET => irq_set_freq(arg as i32).map(|()| 0),
        RTC_IRQP_READ => {
            ctx.write(arg, &u64::from(irq_freq()).to_ne_bytes())
                .map_err(|_| EFAULT)?;
            Ok(0)
        }
        RTC_WKALM_SET => {
            let mut b = [0u8; RTC_WKALRM_LEN];
            ctx.read(arg, &mut b).map_err(|_| EFAULT)?;
            set_alarm_tm(&tm_from_bytes(&b[4..]), b[0] != 0)?;
            Ok(0)
        }
        RTC_WKALM_RD => {
            let alarm = read_alarm()?;
            let mut b = [0u8; RTC_WKALRM_LEN];
            b[0] = u8::from(alarm.enabled);
            b[1] = u8::from(alarm.pending);
            b[4..].copy_from_slice(&tm_to_bytes(&rtc_time_from_unix(alarm.time)));
            ctx.write(arg, &b).map_err(|_| EFAULT)?;
            Ok(0)
        }
        RTC_PARAM_GET => {
            let mut b = [0u8; RTC_PARAM_LEN];
            ctx.read(arg, &mut b).map_err(|_| EFAULT)?;
            let param = u64::from_ne_bytes(b[0..8].try_into().unwrap());
            let index = u32::from_ne_bytes(b[16..20].try_into().unwrap());
            let value = match param {
                RTC_PARAM_FEATURES if index == 0 => CORE.lock().features(),
                // `rtc_read_offset`: neither rtc-cmos nor rtc-pl031 has `read_offset`.
                RTC_PARAM_CORRECTION => return Err(EINVAL),
                // No `ops->param_get`.
                _ => return Err(EINVAL),
            };
            b[8..16].copy_from_slice(&value.to_ne_bytes());
            ctx.write(arg, &b).map_err(|_| EFAULT)?;
            Ok(0)
        }
        RTC_PARAM_SET => {
            let mut b = [0u8; RTC_PARAM_LEN];
            ctx.read(arg, &mut b).map_err(|_| EFAULT)?;
            // Features are read-only; neither rtc-cmos nor rtc-pl031 has `set_offset` or
            // `param_set`.
            Err(EINVAL)
        }
        _ => Err(ENOTTY),
    }
}

/// `rtc_set_alarm` from a `struct rtc_time`.
fn set_alarm_tm(tm: &RtcTime, enabled: bool) -> Result<(), i32> {
    if !has_alarm() {
        return Err(EINVAL);
    }
    valid_tm(tm)?;
    set_alarm(tm_to_time64(tm), enabled)
}

// ── /dev/rtc0 open file (`rtc_dev_open` … `rtc_dev_release`) ──────────

/// One open of `/dev/rtc0`. The device is exclusive: a second open is
/// EBUSY until this one is released.
pub struct RtcFile {
    node: TcbArc<dyn FileOps>,
}

impl core::fmt::Debug for RtcFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RtcFile")
            .field("rdev", &self.node.rdev())
            .finish()
    }
}

/// `rtc_dev_open`: EBUSY while another open holds the device.
pub fn open(node: TcbArc<dyn FileOps>) -> Result<TcbArc<RtcFile>, FsError> {
    {
        let mut core = CORE.lock();
        if core.busy {
            return Err(FsError::Busy);
        }
        core.busy = true;
    }
    Ok(TcbArc::new(RtcFile { node }))
}

impl Drop for RtcFile {
    /// `rtc_dev_release`: "We shut down the repeating IRQs that userspace
    /// enabled, since nothing is listening to them. Leave the alarm alone."
    fn drop(&mut self) {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let _ = update_irq_enable(false);
        irq_set_state(false);
        CORE.lock().busy = false;
    }
}

/// `rtc_dev_read`'s copy-out: take the event word into `buf` (4 bytes for
/// a 4-byte buffer, else 8); EINVAL for any other buffer under 8 bytes,
/// would-block while nothing is pending.
pub fn read_event(buf: &mut [u8]) -> Result<usize, FsError> {
    if buf.len() != 4 && buf.len() < 8 {
        return Err(FsError::InvalidData);
    }
    let data = take_irq_data();
    if data == 0 {
        return Err(FsError::WouldBlock);
    }
    if buf.len() == 4 {
        buf[..4].copy_from_slice(&(data as u32).to_ne_bytes());
        Ok(4)
    } else {
        buf[..8].copy_from_slice(&data.to_ne_bytes());
        Ok(8)
    }
}

/// `-errno` as the `u64` an ioctl returns it in.
fn neg(errno: i32) -> u64 {
    (-i64::from(errno)) as u64
}

impl FileOps for RtcFile {
    /// `rtc_dev_read`: the event word — 4 bytes for a 4-byte read, else 8
    /// (`unsigned long`); EINVAL for anything smaller; would-block (EAGAIN
    /// with O_NONBLOCK, else the reader parks) while no event is pending.
    fn read<'a>(&'a self, _offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner = {
            let r = read_event(buf);
            Box::pin(async move { r })
        };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_3, __inner)
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner = { Box::pin(async { Err(FsError::Unsupported) }) };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_3, __inner)
    }

    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_3
    }
    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        ctx: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        Box::pin(async move { Ok(ioctl(cmd, arg, ctx).unwrap_or_else(neg)) })
    }

    fn with_readiness(&self, f: &mut dyn FnMut(&narf_lib::readiness::Readiness)) -> bool {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        f(&READY);
        true
    }

    /// `rtc_dev_poll`.
    fn poll_readiness(&self) -> u32 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        READY.mask()
    }

    fn nonblock_read_eagain(&self) -> bool {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        true
    }

    fn is_stream(&self) -> bool {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        true
    }

    fn stat(&self) -> Stat {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        self.node.stat()
    }

    fn rdev(&self) -> u64 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        self.node.rdev()
    }

    fn ino(&self) -> u64 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        self.node.ino()
    }

    fn owners(&self) -> (u32, u32) {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        self.node.owners()
    }
}

/// [`ioctl`] for the device node itself (an fd that bypassed the per-open
/// file): the same handler.
pub fn node_ioctl<'a>(cmd: u32, arg: u64, ctx: &'a dyn IoctlContext) -> FsFuture<'a, u64> {
    Box::pin(async move { Ok(ioctl(cmd, arg, ctx).unwrap_or_else(neg)) })
}

/// [`secondary_ioctl`] for the `/dev/rtc<N>` node (#4115).
pub fn secondary_node_ioctl<'a>(
    id: u32,
    cmd: u32,
    arg: u64,
    ctx: &'a dyn IoctlContext,
) -> FsFuture<'a, u64> {
    Box::pin(async move { Ok(secondary_ioctl(id, cmd, arg, ctx).unwrap_or_else(neg)) })
}

// ── sysfs (drivers/rtc/sysfs.c) ────────────────────────────────────────

/// `name_show`: `"<driver> <device>\n"` of the registered hardware.
/// Without one, rtc0 is NARF's wall-clock RTC and keeps its old name.
pub fn name_show() -> String {
    match CORE.lock().hw.as_ref() {
        Some(hw) => format!("{} {}\n", hw.driver_name(), hw.device_name()),
        None => String::from("rtc0\n"),
    }
}

fn add_name_attr(rtc0: &Kobject) {
    crate::sysfs::kobject_add_attr(rtc0, "name", name_show);
}

/// `_kstrtoull(s, 0)`: a C base prefix (`0x` hex, `0` octal), digits, one
/// optional trailing newline. EINVAL for a malformed number, ERANGE for one
/// past `u64`.
fn kstrtoull_digits(s: &str) -> Result<u64, FsError> {
    let s = s.strip_suffix('\n').unwrap_or(s);
    let (radix, digits) = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) if h.starts_with(|c: char| c.is_ascii_hexdigit()) => (16, h),
        _ if s.len() > 1 && s.starts_with('0') => (8, &s[1..]),
        _ => (10, s),
    };
    // `from_str_radix` would take a sign Linux does not.
    if !digits.starts_with(|c: char| c.is_ascii_alphanumeric()) {
        return Err(FsError::InvalidData);
    }
    u64::from_str_radix(digits, radix).map_err(|e| match e.kind() {
        core::num::IntErrorKind::PosOverflow => FsError::OutOfRange,
        _ => FsError::InvalidData,
    })
}

/// `kstrtoul(s, 0)`: one optional leading `+`.
fn parse_kstrtoul(s: &str) -> Result<u64, FsError> {
    kstrtoull_digits(s.strip_prefix('+').unwrap_or(s))
}

/// `kstrtos64(s, 0)`: a leading `-` or `+`, then as [`parse_kstrtoul`].
fn parse_kstrtoll(s: &str) -> Result<i64, FsError> {
    match s.strip_prefix('-') {
        Some(rest) => {
            let v = kstrtoull_digits(rest)?;
            if v > i64::MAX as u64 + 1 {
                return Err(FsError::OutOfRange);
            }
            Ok((v as i64).wrapping_neg())
        }
        None => i64::try_from(parse_kstrtoul(s)?).map_err(|_| FsError::OutOfRange),
    }
}

fn errno_fs(e: i32) -> FsError {
    match e {
        EBUSY => FsError::Busy,
        ETIME => FsError::TimedOut,
        ERANGE => FsError::OutOfRange,
        EACCES => FsError::PermissionDenied,
        _ => FsError::InvalidData,
    }
}

/// `wakealarm_show`: the armed alarm in seconds, or nothing.
fn wakealarm_show() -> String {
    match read_alarm() {
        Ok(a) if a.enabled => format!("{}\n", a.time),
        _ => String::new(),
    }
}

/// `wakealarm_store`: `N` (absolute), `+N` (relative), `+=N` (push an
/// armed alarm back); a time not in the future disarms.
pub fn wakealarm_store(buf: &[u8]) -> Result<(), FsError> {
    let s = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
    let now = now_s();
    let (adjust, push, rest) = match s.strip_prefix('+') {
        Some(r) => match r.strip_prefix('=') {
            Some(r) => (false, true, r),
            None => (true, false, r),
        },
        None => (false, false, s),
    };
    let mut alarm = parse_kstrtoll(rest)?;
    if adjust {
        alarm = alarm.saturating_add(now);
    }
    let enabled = if alarm > now || push {
        // "Avoid accidentally clobbering active alarms".
        let current = read_alarm().map_err(errno_fs)?;
        if current.enabled {
            if push {
                alarm = alarm.saturating_add(current.time);
            } else {
                return Err(FsError::Busy);
            }
        } else if push {
            return Err(FsError::InvalidData);
        }
        true
    } else {
        // "Provide a valid future alarm time."
        alarm = now + 300;
        false
    };
    set_alarm_tm(&rtc_time_from_unix(alarm), enabled).map_err(errno_fs)
}

fn add_wakealarm_attr(rtc0: &Kobject) {
    kobject_add_writable_attr(rtc0, "wakealarm", wakealarm_show, wakealarm_store);
}

/// `max_user_freq_store`: 1..=4095.
pub fn max_user_freq_store(buf: &[u8]) -> Result<(), FsError> {
    let s = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
    let v = parse_kstrtoul(s)?;
    if !(1..4096).contains(&v) {
        return Err(FsError::InvalidData);
    }
    CORE.lock().max_user_freq = v as u32;
    Ok(())
}

/// Called by `populate_rtc_class` for `/sys/class/rtc/rtc0`: `name`,
/// `max_user_freq` and, with alarm hardware that can wake, `wakealarm`.
pub fn add_sysfs_attrs(rtc0: &TcbArc<Kobject>) {
    *RTC0.lock() = Some(rtc0.clone());
    add_name_attr(rtc0);
    kobject_add_writable_attr(
        rtc0,
        "max_user_freq",
        || format!("{}\n", max_user_freq()),
        max_user_freq_store,
    );
    let wake = CORE.lock().hw.as_ref().is_some_and(|hw| hw.can_wake());
    if wake {
        add_wakealarm_attr(rtc0);
    }
}

// ── Test support ───────────────────────────────────────────────────────

/// Install a test clock (`None` restores the wall clock).
#[doc(hidden)]
pub fn __set_clock_for_test(clock: Option<fn() -> i64>) {
    CLOCK.store(clock.map_or(0, |f| f as usize), Ordering::Release);
}

/// Swap the registered hardware without starting the worker or touching
/// sysfs, returning the previous one; resets the timers and the rates.
#[doc(hidden)]
pub fn __swap_hardware_for_test(
    hw: Option<TcbArc<dyn RtcHardware>>,
) -> Option<TcbArc<dyn RtcHardware>> {
    let mut core = CORE.lock();
    core.aie = Timer::default();
    core.uie = Timer::default();
    core.alarmtimer = Timer::default();
    core.irq_freq = hw.as_ref().map_or(1, |h| h.default_irq_freq());
    core.max_user_freq = 64;
    let _ = hrtimer::hrtimer_try_to_cancel(&SOFT_TIMER);
    let old = core::mem::replace(&mut core.hw, hw);
    drop(core);
    let _ = take_irq_data();
    KICKED.store(false, Ordering::Release);
    old
}

/// The pending event word, without consuming it.
#[doc(hidden)]
pub fn __irq_data_for_test() -> u64 {
    *IRQ_DATA.lock()
}

/// Whether the timer work has been kicked and not yet run.
#[doc(hidden)]
pub fn __kicked_for_test() -> bool {
    KICKED.load(Ordering::Acquire)
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "rtc_class_tests.rs"]
mod tests;
