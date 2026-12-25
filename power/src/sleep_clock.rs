// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Timekeeping across a sleep that stops or resets the counter, S3 and
//! hibernation: the persistent-clock half of Linux's `timekeeping_suspend` and
//! `timekeeping_resume` (`kernel/time/timekeeping.c`). `narf-time` has the rest
//! and leaves the length of the sleep to this module, which takes it from the
//! CMOS RTC. Suspend-to-idle does not need it: the counter runs on there
//! (`CLOCK_SOURCE_SUSPEND_NONSTOP`).

use narf_lib::sync::IrqSafeSpinLock;
use narf_time::hrtimer::{clock_now, ClockId};

const NSEC_PER_SEC: i64 = 1_000_000_000;

/// The persistent clock's part of the timekeeper, in ns since the epoch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PersistentClock {
    /// `timekeeping_suspend_time`, `None` without a persistent clock.
    suspend_time: Option<i64>,
    /// `old_delta`: how far the system clock was ahead at the last suspend.
    old_delta: i64,
}

impl PersistentClock {
    pub(crate) const fn new() -> Self {
        Self {
            suspend_time: None,
            old_delta: 0,
        }
    }

    /// `timekeeping_suspend`'s part, with the system clock at `xtime` and the
    /// persistent clock at `persistent`. The latter has a resolution of 1 s,
    /// so each sleep could shift the system clock by that much; moving the
    /// suspend time by the change since last time keeps the two clocks' distance
    /// constant instead. A larger change is a clock that was set.
    pub(crate) fn suspend(&mut self, xtime: i64, persistent: Option<i64>) {
        self.suspend_time = persistent.map(|persistent| {
            let delta = xtime.saturating_sub(persistent);
            let delta_delta = delta.saturating_sub(self.old_delta);
            if delta_delta.div_euclid(NSEC_PER_SEC).unsigned_abs() >= 2 {
                self.old_delta = delta;
                persistent
            } else {
                persistent.saturating_add(delta_delta)
            }
        });
    }

    /// `timekeeping_resume`'s part: the length of the sleep in ns, 0 if the
    /// persistent clock does not tell.
    pub(crate) fn resume(&mut self, persistent: Option<i64>) -> u64 {
        match (self.suspend_time.take(), persistent) {
            (Some(before), Some(after)) => u64::try_from(after.saturating_sub(before)).unwrap_or(0),
            _ => 0,
        }
    }
}

static CLOCK: IrqSafeSpinLock<PersistentClock> = IrqSafeSpinLock::new(PersistentClock::new());

/// `read_persistent_clock64`: `None` while the RTC holds a trace, not the time.
fn read_persistent_clock() -> Option<i64> {
    if !crate::pm_trace::rtc_valid() {
        return None;
    }
    #[cfg(target_arch = "x86_64")]
    {
        let _ports = narf_arch::x86_64::rtc::RTC_LOCK.lock();
        // SAFETY: RTC_LOCK serialises the CMOS RTC's ports.
        unsafe { narf_arch::x86_64::rtc::read_now() }
            .ok()
            .map(|t| t.to_unix_seconds().saturating_mul(NSEC_PER_SEC))
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        None
    }
}

/// `timekeeping_suspend`, right before the sleep. Interrupts are off, and until
/// the clock runs again nothing may wait on it.
pub(crate) fn timekeeping_suspend() {
    let persistent = read_persistent_clock();
    narf_time::timekeeping_suspend();
    CLOCK
        .lock()
        .suspend(clock_now(ClockId::Realtime) as i64, persistent);
}

/// `timekeeping_resume` after the sleep, as soon as this CPU runs again and
/// before any device does: drivers wait on the clock. Interrupts are off.
pub(crate) fn timekeeping_resume_after_reset() {
    let slept = CLOCK.lock().resume(read_persistent_clock());
    narf_time::timekeeping_resume_after_reset(slept);
}

#[cfg(feature = "kernel-test")]
#[path = "sleep_clock_tests.rs"]
mod tests;
