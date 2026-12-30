// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The driver hooks around the suspend that follows a hibernation image. No
//! device and no CPU is touched.
use super::*;
use crate::device_pm::DevicePmError;
use crate::suspend::SuspendError;
use crate::system_pm::{AsyncSystemPm, SystemPmFuture};
use alloc::boxed::Box;
use alloc::sync::Arc;
use narf_lib::tcb_arena::TcbArc;
use alloc::vec::Vec;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Step {
    Prepare(SystemSleepState),
    Enter,
    Resume,
}

/// A driver that notes what it is asked, and refuses `refuses`.
struct Driver {
    steps: Arc<IrqSafeSpinLock<Vec<Step>>>,
    refuses: Option<SystemSleepState>,
}

impl AsyncSystemPm for Driver {
    fn prepare_suspend<'a>(&'a self) -> SystemPmFuture<'a> {
        self.prepare_suspend_target(SystemSleepState::S3)
    }
    fn prepare_suspend_target<'a>(&'a self, target: SystemSleepState) -> SystemPmFuture<'a> {
        self.steps.lock().push(Step::Prepare(target));
        let refused = self.refuses == Some(target);
        Box::pin(core::future::ready(if refused {
            Err(DevicePmError::Busy)
        } else {
            Ok(())
        }))
    }
    fn resume_from_suspend<'a>(&'a self) -> SystemPmFuture<'a> {
        self.steps.lock().push(Step::Resume);
        Box::pin(core::future::ready(Ok(())))
    }
}

/// What the driver is asked from the S4 preparation on, and how the suspend
/// ends when it is entered with `entered`.
fn run(
    refuses: Option<SystemSleepState>,
    target: Option<SystemSleepState>,
    entered: Result<(), SuspendError>,
) -> (Vec<Step>, Result<(), SuspendError>, bool) {
    // SAFETY: the tests run one after another, and every hook is done when the
    // guard drops.
    let _registry = unsafe { system_pm::__test_registry_scope() };
    // A refusal counts as a failed suspend.
    let stats = crate::suspend_stats::snapshot();
    let steps = Arc::new(IrqSafeSpinLock::new(Vec::new()));
    let driver = Driver {
        steps: steps.clone(),
        refuses,
    };
    system_pm::register_async_system_pm("hybrid", TcbArc::new(driver));
    let (result, prepared) = narf_scheduler::block_on_spin(async {
        let mut hooks = Some(system_pm::prepare_async_system_pm_for(SystemSleepState::S4).await);
        let enter = || {
            steps.lock().push(Step::Enter);
            entered
        };
        let result = suspend_after_image(&mut hooks, target, enter).await;
        (result, hooks.is_some())
    });
    crate::suspend_stats::__restore_for_test(stats);
    let steps = steps.lock().clone();
    (steps, result, prepared)
}

/// A preparation that ends with a task inside an AML method ends the suspend: it
/// could not give back a mutex that the sleep needs. The machine powers down.
fn smoke_hibernate_suspend_waits_for_aml() -> TestResult {
    use Step::{Prepare, Resume};
    use SystemSleepState::{S0Idle, S4};
    let timeout = freezer::freeze_timeout_msecs();
    freezer::set_freeze_timeout_msecs(5);
    let busy = narf_aml::sync::__test_while_evaluating(|| run(None, Some(S0Idle), Ok(())));
    freezer::set_freeze_timeout_msecs(timeout);
    let steps = alloc::vec![Prepare(S4), Resume, Prepare(S0Idle), Resume, Prepare(S4)];
    if busy != (steps, Err(SuspendError::Aborted), true) {
        return TestResult::Fail("the machine slept during an AML evaluation");
    }
    TestResult::Pass
}
kernel_test_in!("power/hibernate", smoke_hibernate_suspend_waits_for_aml);

/// The drivers sleep in the state that the machine enters, not in the one that
/// the image was taken for. When the suspend fails they are ready for the
/// power-down again.
fn smoke_hibernate_suspend_prepares_the_drivers_for_it() -> TestResult {
    use Step::{Enter, Prepare, Resume};
    use SystemSleepState::{S0Idle, S4};
    if run(None, Some(S0Idle), Ok(()))
        != (
            alloc::vec![Prepare(S4), Resume, Prepare(S0Idle), Enter, Resume],
            Ok(()),
            false,
        )
    {
        return TestResult::Fail("the suspend ran with the drivers prepared for S4");
    }
    let aborted = Err(SuspendError::Aborted);
    if run(None, Some(S0Idle), aborted)
        != (
            alloc::vec![
                Prepare(S4),
                Resume,
                Prepare(S0Idle),
                Enter,
                Resume,
                Prepare(S4)
            ],
            aborted,
            true,
        )
    {
        return TestResult::Fail("the power-down found the drivers not prepared for S4");
    }
    if run(Some(S0Idle), Some(S0Idle), Ok(()))
        != (
            alloc::vec![Prepare(S4), Resume, Prepare(S0Idle), Prepare(S4)],
            aborted,
            true,
        )
    {
        return TestResult::Fail("the machine slept although a driver refused");
    }
    if run(None, None, Ok(()))
        != (
            alloc::vec![Prepare(S4)],
            Err(SuspendError::NotImplemented),
            true,
        )
    {
        return TestResult::Fail("a state that the platform does not offer was entered");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/hibernate",
    smoke_hibernate_suspend_prepares_the_drivers_for_it
);
