// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The PC CMOS RTC, registered with the RTC class core
//! ([`narf_filesystem::rtc_class`]) as `rtc0`'s hardware.
//!
//! Port of Linux drivers/rtc/rtc-cmos.c: `cmos_wake_setup` (the FADT
//! `DAY_ALRM` / `MON_ALRM` / `CENTURY` indexes), `cmos_read_time`,
//! `cmos_set_time`, `cmos_validate_alarm`, `cmos_set_alarm`,
//! `cmos_alarm_irq_enable`, `cmos_interrupt`, the ACPI RTC fixed event as
//! the alarm interrupt (`rtc_wake_on`, `rtc_wake_off`, `rtc_handler`), and
//! `cmos_suspend` / `cmos_resume`.
//!
//! **Interrupt.** Linux takes the alarm on IRQ 8, or — `use_acpi_alarm`,
//! the default on Intel firmware from 2015 and AMD from 2021 when the FADT
//! does not set `FIXED_RTC` — on the ACPI RTC fixed event. NARF does not
//! route IRQ 8, so it always runs the `use_acpi_alarm` way: arming the
//! alarm sets `RTC_EN` in PM1 (after clearing `RTC_STS`), and the SCI's
//! handler calls [`rtc_handler`] for the RTC status. The same enable bit is
//! what wakes the machine from s2idle (the SCI is in the s2idle wake set) and
//! from S3, unless the device's `power/wakeup` is `disabled`, so
//! `rtcwake -m mem` / `-m freeze` work through `/sys/class/rtc/rtc0/
//! wakealarm` or `RTC_WKALM_SET`. A platform whose FADT sets `FIXED_RTC`
//! does not report the RTC in PM1; there the class core's own timer still
//! delivers the alarm while running.
//!
//! **Time base.** The class core keeps alarms in NARF wall-clock seconds;
//! the CMOS may run in UTC or local time, so an alarm is written at
//! `cmos_now + (alarm − wall_now)`.

use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_arch::x86_64::rtc as cmos;
use narf_bus::wakeup::{self, WakeupDevice};
use narf_filesystem::devfs_rtc::rtc_time_from_unix;
use narf_filesystem::rtc_class::{
    self,
    errno::{EINVAL, ERANGE},
    month_days, tm_to_time64, RtcHardware,
};
use narf_lib::sync::{IrqSafeSpinLock, IrqSafeSpinLockGuard};
use narf_power::device_pm::{self, DevicePmError, DevicePmOps};
use narf_power::pm_trace::{self, MagicTime};

const EIO: i32 = 5;
const ETIMEDOUT: i32 = 110;

/// `RTC_IRQF` and the `RTC_PF | RTC_AF | RTC_UF` flags of Status C.
const RTC_IRQF: u8 = 0x80;
const RTC_IRQ_FLAGS: u8 = 0x70;
/// `RTC_AIE` in Status B, and `RTC_AF` in Status C.
const RTC_AIE: u8 = 0x20;

/// `dev_name`.
const DEVICE: &str = "rtc_cmos";

/// Index and data port (`RTC_PORT(0)`, `RTC_EXTENT`). The driver holds them
/// under the name of its class device, as Linux's does once that exists.
const RTC_PORT: u16 = 0x70;
const RTC_EXTENT: u32 = 2;

/// `struct cmos_rtc`'s state.
struct State {
    /// `suspend_ctrl`: the interrupts enabled at suspend, `None` while the
    /// system runs.
    suspend_ctrl: Option<u8>,
    /// `saved_wkalrm`: the alarm at suspend.
    saved_alarm: cmos::AlarmRegs,
    /// `alarm_expires`, in seconds of the CMOS calendar.
    alarm_expires: i64,
}

/// The driver's state and, inside it, `rtc_lock`.
struct CmosLock(IrqSafeSpinLock<State>);

impl CmosLock {
    fn lock(&self) -> CmosGuard<'_> {
        let state = self.0.lock();
        CmosGuard {
            _ports: cmos::RTC_LOCK.lock(),
            state,
        }
    }
}

/// [`CmosLock`], held. Dropped in this order.
struct CmosGuard<'a> {
    _ports: IrqSafeSpinLockGuard<'static, ()>,
    state: IrqSafeSpinLockGuard<'a, State>,
}

impl core::ops::Deref for CmosGuard<'_> {
    type Target = State;
    fn deref(&self) -> &State {
        &self.state
    }
}

impl core::ops::DerefMut for CmosGuard<'_> {
    fn deref_mut(&mut self) -> &mut State {
        &mut self.state
    }
}

/// `rtc_lock`: the CMOS index/data port pair, which firmware methods use too
/// ([`cmos::RTC_LOCK`]), and the driver's state.
static CMOS_LOCK: CmosLock = CmosLock(IrqSafeSpinLock::new(State {
    suspend_ctrl: None,
    saved_alarm: cmos::AlarmRegs {
        second: None,
        minute: None,
        hour: None,
        mday: None,
        month: None,
    },
    alarm_expires: 0,
}));

/// Whether the driver is bound, and so has the ACPI RTC event.
static BOUND: AtomicBool = AtomicBool::new(false);

/// The CMOS RTC's alarm (`struct cmos_rtc`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CmosRtc {
    /// CMOS index of the day-of-month alarm, 0 for none.
    pub day_alrm: u8,
    /// CMOS index of the month alarm, 0 for none.
    pub mon_alrm: u8,
    /// CMOS index of the century byte, 0 for none.
    pub century: u8,
    /// Whether the ACPI RTC event carries the alarm (an FADT exists).
    pub acpi_alarm: bool,
}

impl CmosRtc {
    /// `cmos_wake_setup`: the FADT's alarm and century indexes, dropping a
    /// month alarm without a day alarm ("bogus FADT month_alarm").
    pub fn from_fadt(day_alarm: u8, month_alarm: u8, century: u8) -> Self {
        let mon_alrm = if month_alarm != 0 && day_alarm == 0 {
            let _ = writeln!(
                narf_console::Writer,
                "rtc_cmos rtc_cmos: bogus FADT month_alarm ({month_alarm})"
            );
            0
        } else {
            month_alarm
        };
        Self {
            day_alrm: day_alarm,
            mon_alrm,
            century,
            acpi_alarm: true,
        }
    }

    /// `cmos_read_time` in seconds of the CMOS calendar. EIO while the clock
    /// holds a trace of a suspend (`pm_trace_rtc_valid`).
    fn read_time(&self) -> Result<i64, i32> {
        if !pm_trace::rtc_valid() {
            return Err(EIO);
        }
        let _g = CMOS_LOCK.lock();
        // SAFETY: CMOS_LOCK serialises the index/data ports.
        unsafe { cmos::read_now_fadt(self.century) }
            .map(|t| t.to_unix_seconds())
            .map_err(|_| EIO)
    }

    /// Write `saved` to the alarm registers if they hold another alarm.
    fn restore_alarm(&self, saved: &cmos::AlarmRegs) -> bool {
        let _g = CMOS_LOCK.lock();
        // SAFETY: CMOS_LOCK serialises the index/data ports.
        unsafe {
            cmos::read_alarm(self.day_alrm, self.mon_alrm) != *saved
                && cmos::write_alarm(saved, self.day_alrm, self.mon_alrm, false).is_ok()
        }
    }
}

/// `cmos_validate_alarm`: how far ahead the alarm registers reach — one
/// day with hour/minute/second alone, up to the same day next month with
/// the day alarm, next year with the month alarm too. `now` and `alarm`
/// are seconds in the CMOS calendar.
pub fn validate_alarm(day_alrm: u8, mon_alrm: u8, now: i64, alarm: i64) -> Result<(), i32> {
    let limit = if day_alrm == 0 {
        now + 24 * 60 * 60 - 1
    } else {
        let mut max = rtc_time_from_unix(now);
        if mon_alrm == 0 {
            if max.tm_mon == 11 {
                max.tm_mon = 0;
                max.tm_year += 1;
            } else {
                max.tm_mon += 1;
            }
        } else {
            max.tm_year += 1;
        }
        max.tm_mday = max
            .tm_mday
            .min(month_days(max.tm_mon, i64::from(max.tm_year) + 1900));
        tm_to_time64(&max) - 1
    };
    if alarm > limit {
        return Err(EINVAL);
    }
    Ok(())
}

/// The alarm registers for CMOS-calendar second `at`.
pub fn alarm_regs(at: i64) -> cmos::AlarmRegs {
    let tm = rtc_time_from_unix(at);
    cmos::AlarmRegs {
        second: Some(tm.tm_sec as u8),
        minute: Some(tm.tm_min as u8),
        hour: Some(tm.tm_hour as u8),
        mday: Some(tm.tm_mday as u8),
        month: Some((tm.tm_mon + 1) as u8),
    }
}

/// `rtc_wake_on`: clear, then enable, the ACPI RTC event.
fn wake_on() {
    narf_acpi::events::clear_fixed_event(narf_acpi::events::ACPI_EVENT_RTC);
    narf_acpi::events::set_fixed_event_enabled(narf_acpi::events::ACPI_EVENT_RTC, true);
}

/// `rtc_wake_off`.
fn wake_off() {
    narf_acpi::events::set_fixed_event_enabled(narf_acpi::events::ACPI_EVENT_RTC, false);
}

impl RtcHardware for CmosRtc {
    fn driver_name(&self) -> &str {
        DEVICE
    }

    /// LINUX-GAP: on ACPI machines Linux binds the PNP0B00 device and
    /// names it `00:0N`; NARF has no PNP bus, so this is the name of the
    /// fallback platform device (`add_rtc_cmos`).
    fn device_name(&self) -> &str {
        DEVICE
    }

    /// `cmos_set_alarm`.
    fn set_alarm(&self, at: i64, now: i64, enabled: bool) -> Result<(), i32> {
        let cmos_now = self.read_time()?;
        let target = cmos_now + (at - now);
        validate_alarm(self.day_alrm, self.mon_alrm, cmos_now, target)?;
        {
            let mut state = CMOS_LOCK.lock();
            // SAFETY: CMOS_LOCK serialises the index/data ports.
            unsafe {
                cmos::write_alarm(&alarm_regs(target), self.day_alrm, self.mon_alrm, enabled)
            }
            .map_err(|_| ETIMEDOUT)?;
            state.alarm_expires = target;
        }
        // `cmos_irq_disable(RTC_AIE)` then, when enabled,
        // `cmos_irq_enable(RTC_AIE)`, each with the ACPI event.
        if self.acpi_alarm {
            if enabled {
                wake_on();
            } else {
                wake_off();
            }
        }
        Ok(())
    }

    /// `cmos_read_time`.
    fn read_time(&self) -> Result<i64, i32> {
        CmosRtc::read_time(self)
    }

    /// `cmos_set_time` (`mc146818_set_time`): the calendar fields of `at`
    /// written as they are — a CMOS running local time is set in local
    /// time, as in Linux. `rtc_valid_range`: to the end of 2099 with a
    /// FADT century byte, else 2069, past which the two-digit year would
    /// read back a century early (`mc146818_get_time`'s year rule).
    fn set_time(&self, at: i64) -> Result<(), i32> {
        let tm = rtc_time_from_unix(at);
        let last_year = if self.century != 0 { 2099 } else { 2069 };
        if !(1970..=last_year).contains(&(tm.tm_year + 1900)) {
            return Err(ERANGE);
        }
        let time = cmos::RtcTime {
            year: (tm.tm_year + 1900) as u16,
            month: (tm.tm_mon + 1) as u8,
            day: tm.tm_mday as u8,
            hour: tm.tm_hour as u8,
            minute: tm.tm_min as u8,
            second: tm.tm_sec as u8,
        };
        let _g = CMOS_LOCK.lock();
        // SAFETY: CMOS_LOCK serialises the index/data ports.
        unsafe { cmos::set_fadt(&time, self.century) }.map_err(|_| EINVAL)
    }

    /// `cmos_alarm_irq_enable`.
    fn alarm_irq_enable(&self, enabled: bool) -> Result<(), i32> {
        {
            let _g = CMOS_LOCK.lock();
            // SAFETY: CMOS_LOCK serialises the index/data ports.
            unsafe { cmos::set_alarm_irq(enabled) };
        }
        if self.acpi_alarm {
            if enabled {
                wake_on();
            } else {
                wake_off();
            }
        }
        Ok(())
    }

    /// `device_init_wakeup(dev, true)`: "RTC always wakes from S1/S2/S3".
    fn can_wake(&self) -> bool {
        self.acpi_alarm
    }

    /// `cmos_do_probe`: a year or a month (of 28 days) ahead with the FADT's
    /// month or day alarm, else a day, less a second each.
    fn alarm_offset_max(&self) -> Option<i64> {
        const SECS_PER_DAY: i64 = 24 * 60 * 60;
        let days = match (self.mon_alrm, self.day_alrm) {
            (0, 0) => 1,
            (0, _) => 28,
            _ => 365,
        };
        Some(days * SECS_PER_DAY - 1)
    }

    /// rtc-cmos resets the periodic rate to 1024 Hz.
    fn default_irq_freq(&self) -> u32 {
        1024
    }
}

impl DevicePmOps for CmosRtc {
    /// `cmos_suspend`: "only the alarm might be a wakeup event source", and not
    /// even that if the device may not wake the system. The driver never
    /// enables the RTC's other interrupts.
    fn suspend(&self) -> Result<(), DevicePmError> {
        let may_wakeup = wakeup::device_may_wakeup(WakeupDevice::Platform(DEVICE));
        let mut state = CMOS_LOCK.lock();
        // SAFETY: CMOS_LOCK serialises the index/data ports.
        unsafe {
            let ctrl = cmos::irq_enables();
            if ctrl & RTC_AIE != 0 && !may_wakeup {
                cmos::set_alarm_irq(false);
            }
            state.suspend_ctrl = Some(ctrl);
            state.saved_alarm = cmos::read_alarm(self.day_alrm, self.mon_alrm);
        }
        Ok(())
    }

    /// `cmos_resume`: put back the alarm, which the firmware may have changed,
    /// and its interrupt, or take the alarm that woke the machine.
    fn resume(&self) -> Result<(), DevicePmError> {
        /// The alarm interrupt was enabled at suspend, and has not come since.
        fn armed(state: &State) -> bool {
            state.suspend_ctrl.is_some_and(|ctrl| ctrl & RTC_AIE != 0)
        }
        let alarm = {
            let state = CMOS_LOCK.lock();
            armed(&state).then_some((state.alarm_expires, state.saved_alarm))
        };
        // cmos_check_wkalrm
        if let Some((expires, saved)) = alarm {
            if self.read_time().is_ok_and(|now| now >= expires) {
                cmos_interrupt();
            } else if self.restore_alarm(&saved) && self.acpi_alarm {
                wake_on();
            }
        }
        {
            let mut state = CMOS_LOCK.lock();
            let on = armed(&state);
            state.suspend_ctrl = None;
            if !on {
                return Ok(());
            }
            // SAFETY: CMOS_LOCK serialises the index/data ports.
            unsafe { cmos::set_alarm_irq(true) };
        }
        // cmos_check_acpi_rtc_status: the event that woke the machine.
        let status = narf_acpi::events::fixed_event_status(narf_acpi::events::ACPI_EVENT_RTC);
        if self.acpi_alarm
            && status.is_some_and(|s| s & narf_acpi::events::ACPI_EVENT_FLAG_STATUS_SET != 0)
        {
            {
                let _g = CMOS_LOCK.lock();
                // SAFETY: CMOS_LOCK serialises the index/data ports.
                unsafe { cmos::set_alarm_irq(false) };
            }
            rtc_class::hw_alarm_irq();
        }
        Ok(())
    }
}

/// `cmos_interrupt`: read (clear) Status C, keep the flags whose
/// interrupt is enabled, make a fired alarm one-shot (AIE off), and run
/// the class core's timer work for any interrupt. After a suspend the enabled
/// ones are those from before it, as the firmware may have cleared them.
pub fn cmos_interrupt() -> u8 {
    let irqstat = {
        let mut state = CMOS_LOCK.lock();
        // SAFETY: CMOS_LOCK serialises the index/data ports.
        unsafe {
            let flags = cmos::ack_irq_flags();
            let enabled = state.suspend_ctrl.unwrap_or_else(|| cmos::irq_enables());
            let irqstat = flags & (enabled | RTC_IRQF);
            if irqstat & RTC_AIE != 0 {
                state.suspend_ctrl = state.suspend_ctrl.map(|ctrl| ctrl & !RTC_AIE);
                cmos::set_alarm_irq(false);
            }
            irqstat
        }
    };
    if irqstat & RTC_IRQF != 0 && irqstat & RTC_IRQ_FLAGS != 0 {
        rtc_class::hw_alarm_irq();
    }
    irqstat
}

/// `rtc_handler`, the ACPI RTC event, in the SCI's handler: quiesce the event
/// before the timer work can arm the next alarm, take the interrupt, and end a
/// suspend in progress.
pub fn rtc_handler() {
    if !BOUND.load(Ordering::Acquire) {
        return;
    }
    narf_acpi::events::clear_fixed_event(narf_acpi::events::ACPI_EVENT_RTC);
    wake_off();
    cmos_interrupt();
    let device = WakeupDevice::Platform(DEVICE);
    if wakeup::device_may_wakeup(device) {
        wakeup::pm_wakeup_hard_event(device);
    }
}

/// The CMOS index of the century byte, for [`write_trace`].
static CENTURY: AtomicU8 = AtomicU8::new(0);

/// `mc146818_set_time` for `pm_trace`, also in the middle of a suspend.
fn write_trace(at: &MagicTime) {
    let time = cmos::RtcTime {
        year: at.year,
        month: at.month,
        day: at.day,
        hour: at.hour,
        minute: at.minute,
        second: 0,
    };
    let _g = CMOS_LOCK.lock();
    // SAFETY: CMOS_LOCK serialises the index/data ports.
    let _ = unsafe { cmos::set_fadt(&time, CENTURY.load(Ordering::Acquire)) };
}

/// Hand `pm_trace` the clock, and what it holds from before the boot.
fn init_trace(century: u8) {
    CENTURY.store(century, Ordering::Release);
    let time = {
        let _g = CMOS_LOCK.lock();
        // SAFETY: CMOS_LOCK serialises the index/data ports.
        unsafe { cmos::read_now_fadt(century) }
    };
    if let Ok(time) = time {
        let time = MagicTime {
            year: time.year,
            month: time.month,
            day: time.day,
            hour: time.hour,
            minute: time.minute,
        };
        pm_trace::init(&time, write_trace);
    }
}

/// Probe: an FADT that does not say "no CMOS RTC", and a clock that
/// answers. Turns off whatever interrupts firmware left on, takes the RTC
/// event, makes the device one that wakes the system and registers the alarm
/// with the class core.
pub fn init() -> bool {
    // Without an FADT there is no ACPI RTC event, and IRQ 8 is not routed:
    // no alarm interrupt (Linux clears RTC_FEATURE_ALARM without an IRQ).
    let Some(fadt) = narf_acpi::fadt_pm() else {
        return false;
    };
    // `x86_platform.legacy.rtc` from IAPC_BOOT_ARCH.
    if fadt.no_cmos_rtc {
        return false;
    }
    // `cmos_do_probe`: before the clock is touched. The bus prints who has
    // the ports.
    let Ok(ports) = narf_bus::claim_ports(RTC_PORT, RTC_EXTENT, "rtc0") else {
        return false;
    };
    let rtc = CmosRtc::from_fadt(fadt.day_alarm, fadt.month_alarm, fadt.century);
    if rtc.read_time().is_err() {
        return false;
    }
    ports.keep();
    init_trace(fadt.century);
    {
        let _g = CMOS_LOCK.lock();
        // SAFETY: CMOS_LOCK serialises the index/data ports.
        unsafe { cmos::disable_irqs() };
    }
    wake_off();
    narf_filesystem::sysfs::add_rtc_device(DEVICE);
    // "RTC always wakes from S1/S2/S3, and often S4/STD"
    let _ = wakeup::platform_device_init_wakeup(DEVICE);
    device_pm::register_device_pm_ops(DEVICE, TcbArc::new(rtc));
    BOUND.store(true, Ordering::Release);
    rtc_class::register_hardware(TcbArc::new(rtc));
    // `rtc_hctosys`: rtc0's time sets the system clock (again: the boot
    // path's CMOS anchor is the persistent clock, not hctosys).
    narf_time::hctosys::rtc_hctosys("rtc_cmos rtc_cmos", rtc.read_time());
    if fadt.fixed_rtc {
        let _ = writeln!(
            narf_console::Writer,
            "rtc_cmos rtc_cmos: RTC can wake from S4"
        );
    }
    true
}

#[cfg(feature = "kernel-test")]
#[path = "rtc_cmos_tests.rs"]
mod tests;
