// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath10k/ See LICENSES.md.

//! `ath10k.ko` device-PM policy (super) against the
//! `narf_register_device_pm` contract (`modules/src/module_pm.rs`).
//! Expected values are the contract's, not read back from the code.

use narf_kernel_test::{kernel_test_in, TestResult};

use super::{action, event, reject_errno, Action, PolledPm, IN_PROGRESS};

type R = Result<(), &'static str>;

fn run_test(f: impl FnOnce() -> R) -> TestResult {
    match f() {
        Ok(()) => TestResult::Pass,
        Err(m) => TestResult::Fail(m),
    }
}

macro_rules! ensure {
    ($cond:expr, $msg:expr) => {
        if !$cond {
            return Err($msg);
        }
    };
}

/// Event mapping: SUSPEND/RESUME/SHUTDOWN are the contract's 1/2/3,
/// anything else is rejected with `-EINVAL` and runs nothing. There is
/// no WoW event: the module arms no wake source.
fn smoke_ath10k_module_pm_event_mapping() -> TestResult {
    run_test(|| {
        ensure!(event::SUSPEND == 1, "SUSPEND is event 1");
        ensure!(event::RESUME == 2, "RESUME is event 2");
        ensure!(event::SHUTDOWN == 3, "SHUTDOWN is event 3");
        ensure!(action(1) == Action::Suspend, "1 suspends");
        ensure!(action(2) == Action::Resume, "2 resumes");
        ensure!(action(3) == Action::Shutdown, "3 shuts down");
        ensure!(action(0) == Action::Reject, "0 is not an event");
        ensure!(action(4) == Action::Reject, "4 is not an event");
        ensure!(action(u32::MAX) == Action::Reject, "unknown fails closed");
        ensure!(reject_errno() == -22, "rejected events answer -EINVAL");
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath10k/module-pm",
    smoke_ath10k_module_pm_event_mapping
);

/// The polled protocol: start once, `IN_PROGRESS` (1) while running,
/// `-EBUSY` for an overlapping phase, wrong-phase finishes ignored,
/// the result collected exactly once.
fn smoke_ath10k_module_pm_polled_protocol() -> TestResult {
    run_test(|| {
        ensure!(IN_PROGRESS == 1, "in-progress answer is 1");
        let op = PolledPm::new();
        let mut started = 0;
        ensure!(
            op.poll(event::SUSPEND, || started += 1) == IN_PROGRESS,
            "first suspend call not in progress"
        );
        ensure!(
            op.poll(event::SUSPEND, || started += 1) == IN_PROGRESS,
            "suspend still running"
        );
        ensure!(started == 1, "work started more than once");
        ensure!(
            op.poll(event::RESUME, || {}) == -16,
            "overlapping phase accepted"
        );
        op.finish(event::RESUME, 0);
        ensure!(
            op.poll(event::SUSPEND, || {}) == IN_PROGRESS,
            "wrong-phase finish completed the suspend"
        );
        op.finish(event::SUSPEND, -5);
        ensure!(op.poll(event::SUSPEND, || {}) == -5, "suspend result lost");
        let mut resumed = 0;
        ensure!(
            op.poll(event::RESUME, || resumed += 1) == IN_PROGRESS,
            "resume did not start after the suspend was collected"
        );
        ensure!(resumed == 1, "resume work not started");
        op.finish(event::RESUME, 0);
        ensure!(op.poll(event::RESUME, || {}) == 0, "resume result lost");
        // Work that finishes inside `start` completes on the same call.
        let op2 = PolledPm::new();
        ensure!(
            op2.poll(event::SUSPEND, || op2.finish(event::SUSPEND, 0)) == 0,
            "synchronous completion not collected"
        );
        Ok(())
    })
}
kernel_test_in!(
    "drivers/wireless/ath10k/module-pm",
    smoke_ath10k_module_pm_polled_protocol
);
