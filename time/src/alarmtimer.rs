// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Alarm timers, the clocks' part — Linux `kernel/time/alarmtimer.c`.
//!
//! CLOCK_REALTIME_ALARM and CLOCK_BOOTTIME_ALARM are CLOCK_REALTIME and
//! CLOCK_BOOTTIME with one promise added: a suspended machine wakes for their
//! timers. While it runs, an alarm is an hrtimer on the base clock like any
//! other (`alarm_start`). Linux also queues it on `alarm_bases[type]`, so that
//! a suspend finds the next one. NARF marks the hrtimer instead
//! ([`HrtimerMode::ALARM`]) and the suspend looks through the hrtimer bases:
//! an alarm is on one exactly while Linux has it on both.
//!
//! The rest of the file is in `narf_filesystem::rtc_class` (the RTC timer and
//! the question of whether an RTC can wake the machine), `narf_power::
//! alarmtimer` (`alarmtimer_suspend`, `alarmtimer_resume`) and
//! `narf-userspace` (`clock_posix_alarm`'s system calls).
//!
//! [`HrtimerMode::ALARM`]: crate::hrtimer::HrtimerMode::ALARM

use narf_lib::sync::IrqSafeSpinLock;

use crate::hrtimer::{self, ClockId, Ktime};

/// `alarm_bases[].base_clockid`.
const CLOCKS: [ClockId; 2] = [ClockId::Realtime, ClockId::Boottime];

/// `freezer_delta`: the time that the frozen sleeper due first had left when it
/// was frozen.
static FREEZER_DELTA: IrqSafeSpinLock<Option<i64>> = IrqSafeSpinLock::new(None);

/// Ns from now until `clock` reads `expires`, negative once it has.
fn left(clock: ClockId, expires: Ktime) -> i64 {
    let left = i128::from(expires) - i128::from(hrtimer::clock_now(clock));
    left.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

/// `alarmtimer_freezerset`: a task is being frozen in a sleep until the alarm
/// clock on `clock` reads `expires`. The machine must wake for it even if the
/// alarm goes off before the suspend gets to look.
pub fn freezerset(clock: ClockId, expires: Ktime) {
    let delta = left(clock, expires);
    let mut freezer = FREEZER_DELTA.lock();
    *freezer = Some(freezer.map_or(delta, |first| first.min(delta)));
}

/// `alarmtimer_suspend`'s "find the soonest timer to expire": ns until the first
/// alarm of any clock, a frozen sleeper's included, which it takes. Negative if
/// that is overdue, `None` without one.
pub fn take_soonest() -> Option<i64> {
    let freezer = FREEZER_DELTA.lock().take();
    let queued = CLOCKS.into_iter().filter_map(|clock| {
        let expires = hrtimer::next_alarm(clock)?;
        Some(left(clock, expires))
    });
    queued.chain(freezer).min()
}
