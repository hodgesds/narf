// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `alarmtimer_suspend` and `alarmtimer_resume` with a fake RTC: which alarm
//! the RTC is programmed for, and when the suspend is refused.

use super::*;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use narf_filesystem::rtc_class::RtcHardware;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;
use narf_time::hrtimer::{
    clock_now, hrtimer_cancel, hrtimer_start_range_ns, ClockId, HrTimer, HrtimerMode,
    HrtimerRestart,
};

const SEC: u64 = NSEC_PER_SEC as u64;
/// What the fake RTC shows: 2027-01-15 08:00:00 UTC.
const T0: i64 = 1_800_000_000;

fn fake_now() -> i64 {
    T0
}

/// An RTC whose alarm reaches a day ahead.
struct FakeRtc {
    can_wake: bool,
    broken: AtomicBool,
    /// Every alarm programmed.
    alarms: IrqSafeSpinLock<Vec<i64>>,
    irq: AtomicBool,
}

impl RtcHardware for FakeRtc {
    fn driver_name(&self) -> &str {
        "rtc_cmos"
    }
    fn device_name(&self) -> &str {
        "rtc_cmos"
    }
    fn set_alarm(&self, at: i64, _now: i64, enabled: bool) -> Result<(), i32> {
        if self.broken.load(Ordering::Acquire) {
            return Err(5);
        }
        self.alarms.lock().push(at);
        self.irq.store(enabled, Ordering::Release);
        Ok(())
    }
    fn alarm_irq_enable(&self, enabled: bool) -> Result<(), i32> {
        self.irq.store(enabled, Ordering::Release);
        Ok(())
    }
    fn can_wake(&self) -> bool {
        self.can_wake
    }
    fn alarm_offset_max(&self) -> Option<i64> {
        Some(86_399)
    }
}

fn nothing(_: &HrTimer) -> HrtimerRestart {
    HrtimerRestart::NoRestart
}

/// An alarm timer (`alarm`) or an ordinary one, `ahead` ns from now. Cancelled
/// on drop.
struct Queued(Box<HrTimer>);

impl Queued {
    fn new(clock: ClockId, alarm: bool, ahead: u64) -> Self {
        let mode = if alarm {
            HrtimerMode::ABS.union(HrtimerMode::ALARM)
        } else {
            HrtimerMode::ABS
        };
        let timer = Box::new(HrTimer::new(nothing, clock, mode));
        // SAFETY: the Box keeps the timer in place until the drop cancels it.
        unsafe { hrtimer_start_range_ns(&timer, clock_now(clock) + ahead, 0, HrtimerMode::ABS) };
        Self(timer)
    }
}

impl Drop for Queued {
    fn drop(&mut self) {
        hrtimer_cancel(&self.0);
    }
}

/// The fake RTC in place of the machine's, and a wakeup source with no event
/// in progress for the device. Both are as before on drop.
struct Fixture {
    fake: TcbArc<FakeRtc>,
    old: Option<TcbArc<dyn RtcHardware>>,
    /// The machine has the device already.
    live: bool,
    class: Option<wakeup::ClassHook>,
}

impl Fixture {
    fn new(can_wake: bool) -> Self {
        let device = WakeupDevice::Platform(DEVICE);
        let live = wakeup::wakeup_source(device).is_some();
        // A device made for the test must not reach the live sysfs.
        let class = if live {
            None
        } else {
            wakeup::__test_swap_class_hook(None)
        };
        if !live {
            let _ = wakeup::platform_device_init_wakeup(DEVICE);
        }
        let fake = TcbArc::new(FakeRtc {
            can_wake,
            broken: AtomicBool::new(false),
            alarms: IrqSafeSpinLock::new(Vec::new()),
            irq: AtomicBool::new(false),
        });
        rtc_class::__set_clock_for_test(Some(fake_now));
        let old = rtc_class::__swap_hardware_for_test(Some(fake.clone()));
        // Whatever an earlier freeze left.
        let _ = narf_time::alarmtimer::take_soonest();
        Self {
            fake,
            old,
            live,
            class,
        }
    }

    /// What was programmed since the last call.
    fn alarms(&self) -> Vec<i64> {
        core::mem::take(&mut *self.fake.alarms.lock())
    }

    fn events(&self) -> u64 {
        wakeup::wakeup_stats(WakeupDevice::Platform(DEVICE)).map_or(0, |s| s.event_count)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        rtc_class::__swap_hardware_for_test(self.old.take());
        rtc_class::__set_clock_for_test(None);
        // Relaxes the source, which the tests' events keep active for seconds.
        let device = WakeupDevice::Platform(DEVICE);
        let _ = wakeup::wakeup_store(device, b"disabled");
        if self.live {
            let _ = wakeup::wakeup_store(device, b"enabled");
        } else {
            wakeup::__test_swap_class_hook(self.class.take());
        }
    }
}

/// The RTC is programmed for the first alarm of either clock, with a part of a
/// second rounded up, and for nothing else; the resume takes it back.
fn smoke_alarmtimer_suspend_programs_the_first_alarm() -> TestResult {
    let fx = Fixture::new(true);
    let dev = AlarmTimer;
    let _plain = Queued::new(ClockId::Realtime, false, 5 * SEC);
    if dev.suspend() != Ok(()) || !fx.alarms().is_empty() {
        return TestResult::Fail("an ordinary timer does not wake the machine");
    }
    let _real = Queued::new(ClockId::Realtime, true, 1000 * SEC);
    if dev.suspend() != Ok(()) || fx.alarms() != [T0 + 1000] {
        return TestResult::Fail("the RTC is not programmed for the alarm");
    }
    let _ = dev.resume();
    let boot = Queued::new(ClockId::Boottime, true, 500 * SEC + SEC / 2);
    if dev.suspend() != Ok(()) || fx.alarms() != [T0 + 501] {
        return TestResult::Fail("the RTC is not programmed for the first alarm of both clocks");
    }
    if !fx.fake.irq.load(Ordering::Acquire) {
        return TestResult::Fail("the RTC's alarm is off during the suspend");
    }
    if dev.resume() != Ok(()) || fx.fake.irq.load(Ordering::Acquire) {
        return TestResult::Fail("the resume did not cancel the RTC's alarm");
    }
    drop(boot);
    // Hibernation goes through the other callbacks, and those do nothing.
    if [dev.freeze(), dev.thaw(), dev.poweroff(), dev.restore()] != [Ok(()); 4]
        || !fx.alarms().is_empty()
    {
        return TestResult::Fail("hibernation programmed the RTC");
    }
    if fx.events() != 0 && !fx.live {
        return TestResult::Fail("a suspend that went through is no wakeup event");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/alarmtimer",
    smoke_alarmtimer_suspend_programs_the_first_alarm
);

/// An alarm further ahead than the RTC reaches wakes the machine as late as the
/// RTC can; without an RTC that can wake it, the alarms do not matter.
fn smoke_alarmtimer_suspend_within_the_rtcs_reach() -> TestResult {
    let _far = Queued::new(ClockId::Boottime, true, 3 * 86_400 * SEC);
    {
        let fx = Fixture::new(true);
        if AlarmTimer.suspend() != Ok(()) || fx.alarms() != [T0 + 86_399] {
            return TestResult::Fail("the alarm is not cut to the RTC's reach");
        }
    }
    let _near = Queued::new(ClockId::Realtime, true, SEC);
    let fx = Fixture::new(false);
    if AlarmTimer.suspend() != Ok(()) || !fx.alarms().is_empty() {
        return TestResult::Fail("an RTC that cannot wake the machine was programmed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/alarmtimer",
    smoke_alarmtimer_suspend_within_the_rtcs_reach
);

/// An alarm less than 2 s away (or past) refuses the suspend, and so does an RTC
/// that fails; each is a wakeup event.
fn smoke_alarmtimer_suspend_refused() -> TestResult {
    let fx = Fixture::new(true);
    let before = fx.events();
    {
        let _near = Queued::new(ClockId::Realtime, true, SEC);
        if AlarmTimer.suspend() != Err(DeviceSuspendError::Busy) || !fx.alarms().is_empty() {
            return TestResult::Fail("an alarm 1 s away does not refuse the suspend");
        }
    }
    if fx.events() != before + 1 {
        return TestResult::Fail("the refusal is not a wakeup event");
    }
    let _later = Queued::new(ClockId::Realtime, true, 100 * SEC);
    fx.fake.broken.store(true, Ordering::Release);
    if AlarmTimer.suspend() != Err(DeviceSuspendError::DriverError) || fx.events() != before + 2 {
        return TestResult::Fail("an RTC that fails does not refuse the suspend");
    }
    fx.fake.broken.store(false, Ordering::Release);
    if AlarmTimer.suspend() != Ok(()) || fx.alarms() != [T0 + 100] {
        return TestResult::Fail("the suspend after it");
    }
    TestResult::Pass
}
kernel_test_in!("power/alarmtimer", smoke_alarmtimer_suspend_refused);

/// A task frozen in an alarm sleep counts for the next suspend, and only for
/// that one, even without a timer left in the queue (`alarmtimer_freezerset`).
fn smoke_alarmtimer_suspend_counts_frozen_sleepers() -> TestResult {
    let fx = Fixture::new(true);
    let _later = Queued::new(ClockId::Realtime, true, 100 * SEC);
    let frozen = |ahead: u64| {
        narf_time::alarmtimer::freezerset(ClockId::Boottime, clock_now(ClockId::Boottime) + ahead);
    };
    frozen(60 * SEC);
    frozen(50 * SEC);
    frozen(70 * SEC);
    if AlarmTimer.suspend() != Ok(()) || fx.alarms() != [T0 + 50] {
        return TestResult::Fail("the RTC is not programmed for the first frozen sleeper");
    }
    if AlarmTimer.suspend() != Ok(()) || fx.alarms().last() != Some(&(T0 + 100)) {
        return TestResult::Fail("a frozen sleeper counted twice");
    }
    frozen(SEC);
    if AlarmTimer.suspend() != Err(DeviceSuspendError::Busy) {
        return TestResult::Fail("a frozen sleeper due in 1 s does not refuse the suspend");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/alarmtimer",
    smoke_alarmtimer_suspend_counts_frozen_sleepers
);
