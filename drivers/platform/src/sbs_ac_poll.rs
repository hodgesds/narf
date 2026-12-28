// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
//! After an external-power notification, restart a one-second delay
//! before sampling every SBS pack. Reference: Linux
//! [sbs_external_power_changed and sbs_delayed_work](https://github.com/torvalds/linux/blob/03b7d7c0643bfc79f56f3b94ba170b808d483b79/drivers/power/supply/sbs-battery.c).
//! Use Linux's default of zero additional retries, not a second
//! always-on poll loop alongside NARF's periodic power monitor.

use narf_lib::sync::IrqSafeSpinLock;
use narf_time::timer::{jiffies, HZ};

/// Some owns one pending worker. A later event moves its deadline;
/// it does not allocate another task or perform SMBus I/O inline.
#[derive(Default)]
struct Pending(Option<u64>);

impl Pending {
    fn request(&mut self, now: u64) -> bool {
        self.0.replace(now.saturating_add(HZ)).is_none()
    }

    fn next(&mut self, now: u64) -> Step {
        match self.0 {
            None => Step::Done,
            Some(end) if now < end => Step::Wait(end),
            Some(_) => {
                self.0 = None;
                Step::Poll
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Step {
    Done,
    Wait(u64),
    Poll,
}

static PENDING: IrqSafeSpinLock<Pending> = IrqSafeSpinLock::new(Pending(None));

pub(super) fn subscribe() {
    narf_power::ac::subscribe(|_| {
        // Unknown AC direction still requests a battery resync.
        if PENDING.lock().request(jiffies()) {
            narf_scheduler::spawn_in_domain(worker(), narf_lib::id::DomainId::ACPI);
        }
    });
}

async fn worker() {
    loop {
        let next = PENDING.lock().next(jiffies());
        match next {
            Step::Wait(end) => narf_time::sleep_until_jiffies(end, 0).await,
            Step::Poll => {
                // Clear ownership before I/O, so a notification arriving
                // during the poll arms a new deadline instead of being lost.
                super::poll_all();
                return;
            }
            Step::Done => return,
        }
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_sbs_ac_poll_deadline() -> TestResult {
        let mut p = Pending::default();
        if p.next(0) != Step::Done || !p.request(0) || p.next(0) != Step::Wait(HZ) {
            return TestResult::Fail("first AC event must schedule delayed work");
        }
        if p.request(HZ - 1) || p.next(HZ) != Step::Wait(2 * HZ - 1) {
            return TestResult::Fail("second event must postpone the existing poll");
        }
        if p.next(2 * HZ - 1) != Step::Poll || p.next(2 * HZ) != Step::Done {
            return TestResult::Fail("one burst must result in one poll, no idle retries");
        }
        if !p.request(2 * HZ) || p.next(3 * HZ) != Step::Poll {
            return TestResult::Fail("an event during the previous poll must rearm work");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers-platform-sbs", smoke_sbs_ac_poll_deadline);
}
