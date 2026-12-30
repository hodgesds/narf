// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The RTC class core with a fake alarm and a fake clock: the
//! `drivers/rtc/dev.c` ioctls, the `interface.c` timer queue and the
//! `sysfs.c` attributes, each errno in Linux's order.

extern crate alloc;
use narf_lib::tcb_arena::TcbArc;

use alloc::vec::Vec;
use core::pin::pin;
use core::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use core::task::{Context, Poll, Waker};

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;
use crate::devfs_rtc::DevRtc;

/// 2027-01-15 08:00:00 UTC.
const T0: i64 = 1_800_000_000;

static NOW: AtomicI64 = AtomicI64::new(T0);

fn fake_now() -> i64 {
    NOW.load(Ordering::Acquire)
}

/// An RTC whose alarm reaches at most `max_ahead` seconds out, like a
/// CMOS RTC without the FADT day alarm.
struct FakeRtc {
    max_ahead: i64,
    programmed: IrqSafeSpinLock<Vec<(i64, bool)>>,
    irq: AtomicBool,
    /// The hardware clock, in its own calendar seconds.
    clock: AtomicI64,
}

impl RtcHardware for FakeRtc {
    fn driver_name(&self) -> &str {
        "rtc_cmos"
    }
    fn device_name(&self) -> &str {
        "rtc_cmos"
    }
    fn set_alarm(&self, at: i64, now: i64, enabled: bool) -> Result<(), i32> {
        if at - now > self.max_ahead {
            return Err(EINVAL);
        }
        self.programmed.lock().push((at, enabled));
        self.irq.store(enabled, Ordering::Release);
        Ok(())
    }
    fn alarm_irq_enable(&self, enabled: bool) -> Result<(), i32> {
        self.irq.store(enabled, Ordering::Release);
        Ok(())
    }
    fn read_time(&self) -> Result<i64, i32> {
        Ok(self.clock.load(Ordering::Acquire))
    }
    /// A 32-bit counter's range, like the PL031's.
    fn set_time(&self, at: i64) -> Result<(), i32> {
        if u32::try_from(at).is_err() {
            return Err(ERANGE);
        }
        self.clock.store(at, Ordering::Release);
        Ok(())
    }
    fn alarm_offset_max(&self) -> Option<i64> {
        Some(self.max_ahead)
    }
    fn default_irq_freq(&self) -> u32 {
        1024
    }
}

/// Swaps the fake in and restores the real RTC (and clock) on drop.
struct Fixture {
    fake: TcbArc<FakeRtc>,
    old: Option<TcbArc<dyn RtcHardware>>,
}

impl Fixture {
    fn new() -> Self {
        Self::with(Some(86_399))
    }

    fn with(max_ahead: Option<i64>) -> Self {
        NOW.store(T0, Ordering::Release);
        __set_clock_for_test(Some(fake_now));
        let fake = TcbArc::new(FakeRtc {
            max_ahead: max_ahead.unwrap_or(0),
            programmed: IrqSafeSpinLock::new(Vec::new()),
            irq: AtomicBool::new(false),
            clock: AtomicI64::new(T0),
        });
        let hw: Option<TcbArc<dyn RtcHardware>> = match max_ahead {
            Some(_) => Some(fake.clone()),
            None => None,
        };
        let old = __swap_hardware_for_test(hw);
        Self { fake, old }
    }

    fn last_programmed(&self) -> Option<(i64, bool)> {
        self.fake.programmed.lock().last().copied()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        irq_set_state(false);
        __swap_hardware_for_test(self.old.take());
        __set_clock_for_test(None);
    }
}

/// Kernel memory standing in for the caller, with or without the
/// capabilities the ioctls check.
struct Mem {
    privileged: bool,
}

impl IoctlContext for Mem {
    fn read(&self, address: u64, destination: &mut [u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        if address == 0 {
            return Err(FsError::BadAddress);
        }
        // SAFETY: the smokes pass addresses of live local buffers at least
        // `destination.len()` long.
        unsafe {
            core::ptr::copy_nonoverlapping(
                address as *const u8,
                destination.as_mut_ptr(),
                destination.len(),
            )
        };
        Ok(())
    }

    fn write(&self, address: u64, source: &[u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        if address == 0 {
            return Err(FsError::BadAddress);
        }
        // SAFETY: as in `read`, for `source.len()` writable bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(source.as_ptr(), address as *mut u8, source.len())
        };
        Ok(())
    }

    fn nonblocking(&self) -> bool {
        true
    }

    fn capable(&self, _cap: u32) -> bool {
        self.privileged
    }
}

const USER: Mem = Mem { privileged: false };
const ROOT: Mem = Mem { privileged: true };

/// The ioctl through the device node, as the syscall returns it.
fn ioctl_on(f: &dyn FileOps, cmd: u32, arg: u64, ctx: &Mem) -> i64 {
    let mut fut = pin!(f.ioctl_user(cmd, arg, ctx));
    match fut.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(Ok(v)) => v as i64,
        Poll::Ready(Err(_)) => i64::MIN,
        Poll::Pending => i64::MIN + 1,
    }
}

fn ptr<T>(v: &mut T) -> u64 {
    v as *mut T as u64
}

fn wkalrm(enabled: bool, at: i64) -> [u8; RTC_WKALRM_LEN] {
    let mut b = [0u8; RTC_WKALRM_LEN];
    b[0] = u8::from(enabled);
    b[4..].copy_from_slice(&tm_to_bytes(&rtc_time_from_unix(at)));
    b
}

fn tm_at(hour: i32, min: i32, sec: i32) -> [u8; RTC_TIME_LEN] {
    let mut tm = rtc_time_from_unix(T0);
    tm.tm_hour = hour;
    tm.tm_min = min;
    tm.tm_sec = sec;
    tm_to_bytes(&tm)
}

fn read_word(len: usize) -> Result<(usize, u64), FsError> {
    let mut buf = [0u8; 16];
    let n = read_event(&mut buf[..len])?;
    let mut word = [0u8; 8];
    word[..n].copy_from_slice(&buf[..n]);
    Ok((n, u64::from_ne_bytes(word)))
}

fn smoke_rtc_wkalm_set_read_expire() -> TestResult {
    let fx = Fixture::new();
    let node = DevRtc;
    // A fresh alarm timer: disabled, at the epoch; `rtc_read_alarm`
    // zeroes the whole struct, padding included.
    let mut rd = [0xffu8; RTC_WKALRM_LEN];
    if ioctl_on(&node, RTC_WKALM_RD, ptr(&mut rd), &USER) != 0 || rd[..4] != [0, 0, 0, 0] {
        return TestResult::Fail("RTC_WKALM_RD of a fresh alarm");
    }
    if tm_from_bytes(&rd[4..]) != rtc_time_from_unix(0) {
        return TestResult::Fail("fresh alarm time is not the epoch");
    }
    let mut set = wkalrm(true, T0 + 60);
    if ioctl_on(&node, RTC_WKALM_SET, ptr(&mut set), &USER) != 0 {
        return TestResult::Fail("RTC_WKALM_SET +60 s");
    }
    if fx.last_programmed() != Some((T0 + 60, true)) || !fx.fake.irq.load(Ordering::Acquire) {
        return TestResult::Fail("WKALM_SET did not program and arm the hardware");
    }
    let mut rd = [0u8; RTC_WKALRM_LEN];
    if ioctl_on(&node, RTC_WKALM_RD, ptr(&mut rd), &USER) != 0
        || rd[0] != 1
        || rd[1] != 0
        || tm_from_bytes(&rd[4..]) != rtc_time_from_unix(T0 + 60)
    {
        return TestResult::Fail("RTC_WKALM_RD after set");
    }
    // sysfs: armed alarm shown; a second absolute alarm is EBUSY; `+=`
    // pushes it.
    if wakealarm_show() != alloc::format!("{}\n", T0 + 60) {
        return TestResult::Fail("wakealarm does not show the armed alarm");
    }
    if wakealarm_store(b"+30\n") != Err(FsError::Busy) {
        return TestResult::Fail("wakealarm over an armed alarm is not EBUSY");
    }
    if wakealarm_store(b"+=30\n").is_err() || wakealarm_show() != alloc::format!("{}\n", T0 + 90) {
        return TestResult::Fail("wakealarm +=30 did not push the alarm");
    }
    // Nothing pending until the alarm time.
    NOW.store(T0 + 89, Ordering::Release);
    timer_work();
    if read_word(8) != Err(FsError::WouldBlock) || READY.mask() != 0 {
        return TestResult::Fail("event before the alarm time");
    }
    NOW.store(T0 + 90, Ordering::Release);
    timer_work();
    if READY.mask() & (POLL_IN | POLL_RDNORM) != POLL_IN | POLL_RDNORM {
        return TestResult::Fail("poll not readable after the alarm");
    }
    // One alarm: (1 << 8) | RTC_IRQF | RTC_AF.
    if read_word(8) != Ok((8, 0x1a0)) {
        return TestResult::Fail("read did not return the alarm word 0x1a0");
    }
    if read_word(8) != Err(FsError::WouldBlock) {
        return TestResult::Fail("event word not cleared by read");
    }
    // The one-shot alarm timer is spent: no timers left, AIE off.
    if fx.fake.irq.load(Ordering::Acquire) || !wakealarm_show().is_empty() {
        return TestResult::Fail("alarm still armed after it fired");
    }
    let mut rd = [0u8; RTC_WKALRM_LEN];
    if ioctl_on(&node, RTC_WKALM_RD, ptr(&mut rd), &USER) != 0 || rd[0] != 0 {
        return TestResult::Fail("WKALM_RD enabled after expiry");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/rtc_class", smoke_rtc_wkalm_set_read_expire);

fn smoke_rtc_alarm_errors_and_alm_set() -> TestResult {
    let fx = Fixture::new();
    let node = DevRtc;
    // An alarm already past fires at once (`-ETIME` → the timer work).
    let mut set = wkalrm(true, T0 - 5);
    if ioctl_on(&node, RTC_WKALM_SET, ptr(&mut set), &USER) != 0 {
        return TestResult::Fail("past WKALM_SET is not 0");
    }
    timer_work();
    if read_word(4) != Ok((4, 0x1a0)) {
        return TestResult::Fail("past alarm did not fire / 4-byte read");
    }
    // `rtc_valid_tm`: month 12 is EINVAL.
    let mut bad = wkalrm(true, T0 + 60);
    bad[4 + 16..4 + 20].copy_from_slice(&12i32.to_ne_bytes());
    if ioctl_on(&node, RTC_WKALM_SET, ptr(&mut bad), &USER) != -22 {
        return TestResult::Fail("invalid month not EINVAL");
    }
    // The RTC cannot reach two days out (`cmos_validate_alarm`).
    let mut far = wkalrm(true, T0 + 2 * 86_400);
    if ioctl_on(&node, RTC_WKALM_SET, ptr(&mut far), &USER) != -22 {
        return TestResult::Fail("unreachable alarm not EINVAL");
    }
    if read_alarm().map(|a| a.enabled) != Ok(false) {
        return TestResult::Fail("rejected alarm left the timer queued");
    }
    // RTC_ALM_SET: today's date, tomorrow's once the time has passed;
    // never armed by itself.
    let mut tm = tm_at(9, 30, 15);
    if ioctl_on(&node, RTC_ALM_SET, ptr(&mut tm), &USER) != 0
        || read_alarm()
            != Ok(WkAlarm {
                enabled: false,
                pending: false,
                time: T0 + 5415,
            })
    {
        return TestResult::Fail("RTC_ALM_SET later today");
    }
    let mut tm = tm_at(7, 0, 0);
    if ioctl_on(&node, RTC_ALM_SET, ptr(&mut tm), &USER) != 0
        || read_alarm().map(|a| a.time) != Ok(T0 - 3600 + 86_400)
    {
        return TestResult::Fail("RTC_ALM_SET did not wrap to tomorrow");
    }
    let mut out = [0u8; RTC_TIME_LEN];
    if ioctl_on(&node, RTC_ALM_READ, ptr(&mut out), &USER) != 0
        || tm_from_bytes(&out) != rtc_time_from_unix(T0 - 3600 + 86_400)
    {
        return TestResult::Fail("RTC_ALM_READ");
    }
    if ioctl_on(&node, RTC_AIE_ON, 0, &USER) != 0
        || fx.last_programmed() != Some((T0 - 3600 + 86_400, true))
        || read_alarm().map(|a| a.enabled) != Ok(true)
    {
        return TestResult::Fail("RTC_AIE_ON did not arm the alarm");
    }
    if ioctl_on(&node, RTC_AIE_OFF, 0, &USER) != 0
        || fx.fake.irq.load(Ordering::Acquire)
        || read_alarm().map(|a| a.enabled) != Ok(false)
    {
        return TestResult::Fail("RTC_AIE_OFF");
    }
    // wakealarm: a time not in the future disarms at now + 300.
    if wakealarm_store(b"+60").is_err() || wakealarm_store(b"0\n").is_err() {
        return TestResult::Fail("wakealarm set/clear");
    }
    if read_alarm()
        != Ok(WkAlarm {
            enabled: false,
            pending: false,
            time: T0 + 300,
        })
    {
        return TestResult::Fail("wakealarm 0 did not disarm at now + 300");
    }
    if wakealarm_store(b"+=5") != Err(FsError::InvalidData) {
        return TestResult::Fail("wakealarm += with no alarm is not EINVAL");
    }
    if wakealarm_store(b"12z") != Err(FsError::InvalidData)
        || wakealarm_store(b"99999999999999999999") != Err(FsError::OutOfRange)
        || wakealarm_store(b"++5").is_err()
    {
        return TestResult::Fail("wakealarm kstrtos64 errors");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/rtc_class", smoke_rtc_alarm_errors_and_alm_set);

fn smoke_rtc_uie_pie_and_permissions() -> TestResult {
    let _fx = Fixture::new();
    let node = DevRtc;
    // Update interrupt: one RTC_UF per second; three seconds → count 3.
    if ioctl_on(&node, RTC_UIE_ON, 0, &USER) != 0 {
        return TestResult::Fail("RTC_UIE_ON");
    }
    NOW.store(T0 + 3, Ordering::Release);
    timer_work();
    if read_word(8) != Ok((8, 0x390)) {
        return TestResult::Fail("three update ticks are not 0x390");
    }
    if ioctl_on(&node, RTC_UIE_OFF, 0, &USER) != 0 {
        return TestResult::Fail("RTC_UIE_OFF");
    }
    NOW.store(T0 + 10, Ordering::Release);
    timer_work();
    if read_word(8) != Err(FsError::WouldBlock) {
        return TestResult::Fail("update tick after RTC_UIE_OFF");
    }
    // Periodic rate: the driver's 1024; raising it past max_user_freq
    // needs CAP_SYS_RESOURCE; 1..=8192 only.
    let mut freq = 0u64;
    if ioctl_on(&node, RTC_IRQP_READ, ptr(&mut freq), &USER) != 0 || freq != 1024 {
        return TestResult::Fail("RTC_IRQP_READ default is not 1024");
    }
    if ioctl_on(&node, RTC_PIE_ON, 0, &USER) != -13 {
        return TestResult::Fail("PIE_ON at 1024 Hz without CAP_SYS_RESOURCE");
    }
    if ioctl_on(&node, RTC_IRQP_SET, 2048, &USER) != -13
        || ioctl_on(&node, RTC_IRQP_SET, 0, &USER) != -22
        || ioctl_on(&node, RTC_IRQP_SET, 16_384, &ROOT) != -22
        || ioctl_on(&node, RTC_IRQP_SET, 32, &USER) != 0
    {
        return TestResult::Fail("RTC_IRQP_SET checks");
    }
    if ioctl_on(&node, RTC_IRQP_READ, ptr(&mut freq), &USER) != 0 || freq != 32 {
        return TestResult::Fail("RTC_IRQP_READ after set");
    }
    if ioctl_on(&node, RTC_PIE_ON, 0, &USER) != 0 || !pie_enabled() {
        return TestResult::Fail("RTC_PIE_ON at 32 Hz");
    }
    if ioctl_on(&node, RTC_PIE_OFF, 0, &USER) != 0 || pie_enabled() {
        return TestResult::Fail("RTC_PIE_OFF");
    }
    // max_user_freq: 1..=4095, kstrtoul base 0.
    if max_user_freq() != 64
        || max_user_freq_store(b"0x80\n").is_err()
        || max_user_freq() != 128
        || max_user_freq_store(b"0") != Err(FsError::InvalidData)
        || max_user_freq_store(b"4096") != Err(FsError::InvalidData)
        || max_user_freq_store(b"-1") != Err(FsError::InvalidData)
    {
        return TestResult::Fail("max_user_freq store");
    }
    // Set-time and param-set need CAP_SYS_TIME; features are read-only.
    let mut tm = tm_at(8, 0, 0);
    if ioctl_on(&node, RTC_SET_TIME, ptr(&mut tm), &USER) != -13
        || ioctl_on(&node, RTC_SET_TIME, ptr(&mut tm), &ROOT) != 0
    {
        return TestResult::Fail("RTC_SET_TIME permission");
    }
    let mut param = [0u8; 24];
    if ioctl_on(&node, RTC_PARAM_GET, ptr(&mut param), &USER) != 0
        || param[8..16] != (RTC_FEATURE_ALARM | RTC_FEATURE_UPDATE_INTERRUPT).to_ne_bytes()
    {
        return TestResult::Fail("RTC_PARAM_GET features");
    }
    if ioctl_on(&node, RTC_PARAM_SET, ptr(&mut param), &ROOT) != -22 {
        return TestResult::Fail("RTC_PARAM_SET features not EINVAL");
    }
    if ioctl_on(&node, 0x7099, 0, &ROOT) != -25 {
        return TestResult::Fail("unknown ioctl not ENOTTY");
    }
    if name_show() != "rtc_cmos rtc_cmos\n" {
        return TestResult::Fail("name is not \"<driver> <device>\"");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/rtc_class", smoke_rtc_uie_pie_and_permissions);

fn smoke_rtc_exclusive_open_and_release() -> TestResult {
    let _fx = Fixture::new();
    let Ok(Some(file)) = DevRtc.open_instance_checked(false) else {
        return TestResult::Fail("first open failed");
    };
    if !matches!(DevRtc.open_instance_checked(false), Err(FsError::Busy)) {
        return TestResult::Fail("second open is not EBUSY");
    }
    if !file.nonblock_read_eagain()
        || file.readiness_mask().is_none()
        || file.rdev() != DevRtc.rdev()
    {
        return TestResult::Fail("open file does not carry the node / readiness");
    }
    let mut set = wkalrm(true, T0 + 600);
    if ioctl_on(file.as_ref(), RTC_WKALM_SET, ptr(&mut set), &USER) != 0
        || ioctl_on(file.as_ref(), RTC_UIE_ON, 0, &USER) != 0
        || ioctl_on(file.as_ref(), RTC_IRQP_SET, 8, &USER) != 0
        || ioctl_on(file.as_ref(), RTC_PIE_ON, 0, &USER) != 0
    {
        return TestResult::Fail("ioctls on the open file");
    }
    // `rtc_dev_release`: UIE and PIE off, the alarm left alone.
    drop(file);
    if pie_enabled() || CORE.lock().uie.enabled || read_alarm().map(|a| a.enabled) != Ok(true) {
        return TestResult::Fail("release did not stop UIE/PIE only");
    }
    match DevRtc.open_instance_checked(false) {
        Ok(Some(_)) => TestResult::Pass,
        _ => TestResult::Fail("open after release failed"),
    }
}
kernel_test_in!("filesystem/rtc_class", smoke_rtc_exclusive_open_and_release);

fn smoke_rtc_without_alarm_hardware() -> TestResult {
    let _fx = Fixture::with(None);
    let node = DevRtc;
    let mut set = wkalrm(true, T0 + 60);
    let mut rd = [0u8; RTC_WKALRM_LEN];
    if ioctl_on(&node, RTC_WKALM_SET, ptr(&mut set), &USER) != -22
        || ioctl_on(&node, RTC_WKALM_RD, ptr(&mut rd), &USER) != -22
        || ioctl_on(&node, RTC_AIE_ON, 0, &USER) != -22
        || ioctl_on(&node, RTC_UIE_ON, 0, &USER) != -22
    {
        return TestResult::Fail("alarm ioctls without RTC_FEATURE_ALARM");
    }
    let mut param = [0u8; 24];
    if ioctl_on(&node, RTC_PARAM_GET, ptr(&mut param), &USER) != 0
        || param[8..16] != RTC_FEATURE_UPDATE_INTERRUPT.to_ne_bytes()
    {
        return TestResult::Fail("features without alarm hardware");
    }
    // The periodic interrupt is the core's hrtimer: it still works.
    if ioctl_on(&node, RTC_PIE_ON, 0, &USER) != 0 || !pie_enabled() {
        return TestResult::Fail("PIE without alarm hardware");
    }
    if wakealarm_store(b"+60") != Err(FsError::InvalidData) || name_show() != "rtc0\n" {
        return TestResult::Fail("sysfs without alarm hardware");
    }
    // No hardware to write: RTC_SET_TIME fails, never silently succeeds;
    // RTC_RD_TIME still reports the wall clock of the hardware-less rtc0.
    let mut tm = tm_at(8, 0, 0);
    if ioctl_on(&node, RTC_SET_TIME, ptr(&mut tm), &ROOT) != -22 {
        return TestResult::Fail("RTC_SET_TIME without hardware is not EINVAL");
    }
    let mut out = [0u8; RTC_TIME_LEN];
    if ioctl_on(&node, RTC_RD_TIME, ptr(&mut out), &USER) != 0
        || tm_from_bytes(&out) != rtc_time_from_unix(T0)
    {
        return TestResult::Fail("RTC_RD_TIME without hardware is not the wall clock");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/rtc_class", smoke_rtc_without_alarm_hardware);

/// The RTC timer of the alarm timers (`rtctimer` in `kernel/time/alarmtimer.c`)
/// shares the one alarm with the others: the earliest is programmed, starting
/// it again moves it, and its expiry raises no event. It goes no further ahead
/// than the alarm reaches (`rtc_bound_alarmtime`).
fn smoke_rtc_alarmtimer_shares_the_alarm() -> TestResult {
    const SEC: u64 = 1_000_000_000;
    let fx = Fixture::new();
    if !alarmtimer_rtcdev() {
        return TestResult::Fail("an RTC that can wake the machine is the alarm timers'");
    }
    let mut set = wkalrm(true, T0 + 100);
    if ioctl_on(&DevRtc, RTC_WKALM_SET, ptr(&mut set), &USER) != 0 {
        return TestResult::Fail("RTC_WKALM_SET +100 s");
    }
    // A part of a second is a whole one: the alarm must not be early.
    for (min, at) in [(50 * SEC, 50), (39 * SEC + 1, 40)] {
        if alarmtimer_start(min) != Ok(()) || fx.last_programmed() != Some((T0 + at, true)) {
            return TestResult::Fail("the alarm timer did not program the earlier alarm");
        }
    }
    alarmtimer_cancel();
    if fx.last_programmed() != Some((T0 + 100, true)) || !fx.fake.irq.load(Ordering::Acquire) {
        return TestResult::Fail("cancelling it did not bring the other alarm back");
    }
    if alarmtimer_start(10 * SEC) != Ok(()) {
        return TestResult::Fail("starting it once more");
    }
    NOW.store(T0 + 10, Ordering::Release);
    timer_work();
    if __irq_data_for_test() != 0 || READY.mask() != 0 {
        return TestResult::Fail("its expiry raised an event for /dev/rtc0");
    }
    if fx.last_programmed() != Some((T0 + 100, true)) {
        return TestResult::Fail("its expiry did not program the next alarm");
    }
    if set_alarm_tm(&rtc_time_from_unix(T0 + 100), false).is_err()
        || alarmtimer_start(400 * 86_400 * SEC) != Ok(())
        || fx.last_programmed() != Some((T0 + 10 + 86_399, true))
    {
        return TestResult::Fail("an alarm beyond the RTC's reach is not cut to it");
    }
    alarmtimer_cancel();
    if fx.fake.irq.load(Ordering::Acquire) {
        return TestResult::Fail("the alarm is still on with no timer left");
    }
    drop(fx);
    let _fx = Fixture::with(None);
    if alarmtimer_rtcdev() || alarmtimer_start(SEC) != Err(EINVAL) {
        return TestResult::Fail("without alarm hardware there is no alarm timer");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/rtc_class",
    smoke_rtc_alarmtimer_shares_the_alarm
);

/// `RTC_SET_TIME` writes the hardware clock and `RTC_RD_TIME` reads it
/// back; the wall clock is not stepped (Linux semantics), an invalid
/// `struct rtc_time` is EINVAL and a time the RTC cannot hold is the
/// hardware's ERANGE, leaving its clock untouched.
fn smoke_rtc_set_time_round_trip() -> TestResult {
    let fx = Fixture::new();
    let node = DevRtc;
    let mut tm = tm_to_bytes(&rtc_time_from_unix(T0 + 3600));
    if ioctl_on(&node, RTC_SET_TIME, ptr(&mut tm), &USER) != -13
        || fx.fake.clock.load(Ordering::Acquire) != T0
    {
        return TestResult::Fail("RTC_SET_TIME without CAP_SYS_TIME wrote the RTC");
    }
    if ioctl_on(&node, RTC_SET_TIME, ptr(&mut tm), &ROOT) != 0
        || fx.fake.clock.load(Ordering::Acquire) != T0 + 3600
    {
        return TestResult::Fail("RTC_SET_TIME did not write the hardware clock");
    }
    if now_s() != T0 {
        return TestResult::Fail("RTC_SET_TIME stepped the wall clock");
    }
    let mut out = [0u8; RTC_TIME_LEN];
    if ioctl_on(&node, RTC_RD_TIME, ptr(&mut out), &USER) != 0
        || tm_from_bytes(&out) != rtc_time_from_unix(T0 + 3600)
    {
        return TestResult::Fail("RTC_RD_TIME did not read the hardware clock back");
    }
    // `rtc_valid_tm` runs before the hardware is touched.
    let mut bad = tm_to_bytes(&rtc_time_from_unix(T0));
    bad[16..20].copy_from_slice(&12i32.to_ne_bytes());
    if ioctl_on(&node, RTC_SET_TIME, ptr(&mut bad), &ROOT) != -22
        || fx.fake.clock.load(Ordering::Acquire) != T0 + 3600
    {
        return TestResult::Fail("invalid month not EINVAL / wrote the RTC");
    }
    // Past the counter's range: the hardware's errno propagates.
    let mut far = tm_to_bytes(&rtc_time_from_unix(i64::from(u32::MAX) + 60));
    if ioctl_on(&node, RTC_SET_TIME, ptr(&mut far), &ROOT) != -34
        || fx.fake.clock.load(Ordering::Acquire) != T0 + 3600
    {
        return TestResult::Fail("out-of-range RTC_SET_TIME is not ERANGE / wrote the RTC");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/rtc_class", smoke_rtc_set_time_round_trip);

fn smoke_rtc_secondary_registry() -> TestResult {
    let mk = |clock: i64| -> TcbArc<dyn RtcHardware> {
        TcbArc::new(FakeRtc {
            max_ahead: 86_399,
            programmed: IrqSafeSpinLock::new(Vec::new()),
            irq: AtomicBool::new(false),
            clock: AtomicI64::new(clock),
        })
    };
    let a = register_secondary_hardware(mk(T0 + 10));
    let b = register_secondary_hardware(mk(T0 + 20));
    if a == 0 || b != a + 1 || rtc_name(a) != alloc::format!("rtc{a}") {
        return TestResult::Fail("secondary id allocation wrong");
    }
    if read_secondary_time(a) != Ok(T0 + 10) || read_secondary_time(b) != Ok(T0 + 20) {
        return TestResult::Fail("secondary read_time wrong");
    }
    if set_secondary_time(a, T0 + 30).is_err() || read_secondary_time(a) != Ok(T0 + 30) {
        return TestResult::Fail("secondary set_time wrong");
    }
    if read_secondary_time(0).is_ok() || read_secondary_time(b + 100).is_ok() {
        return TestResult::Fail("unregistered secondary id answered");
    }
    if !unregister_secondary_hardware(a) || unregister_secondary_hardware(a) {
        return TestResult::Fail("secondary unregister wrong");
    }
    let c = register_secondary_hardware(mk(T0 + 40));
    if c != a {
        return TestResult::Fail("secondary id not reused lowest-free");
    }
    let ids = secondary_rtc_ids();
    if !ids.contains(&b) || !ids.contains(&c) {
        return TestResult::Fail("secondary id list wrong");
    }
    unregister_secondary_hardware(b);
    unregister_secondary_hardware(c);
    TestResult::Pass
}
kernel_test_in!("filesystem/rtc_class", smoke_rtc_secondary_registry);
