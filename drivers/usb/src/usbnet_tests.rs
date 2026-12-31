// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The turns of a network adapter's tasks, without a device.

use core::pin::pin;
use core::task::Context;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_scheduler::block_on_spin;

use super::*;

/// What `task` has when it is polled once.
fn poll_once<F: Future>(task: Pin<&mut F>) -> Poll<F::Output> {
    task.poll(&mut Context::from_waker(Waker::noop()))
}

fn go_on() -> NicPumpAction {
    NicPumpAction::Transfer
}

/// A sleep starts when the last turn has ended, and none starts before the
/// resume.
fn smoke_usbnet_sleep_waits_for_the_turns() -> TestResult {
    let gate = Gate::new();
    let Some(turn) = gate.try_turn() else {
        return TestResult::Fail("no turn while awake");
    };
    gate.set(&gate.asleep, true);
    {
        let mut quiet = pin!(gate.quiet(60_000));
        if poll_once(quiet.as_mut()).is_ready() {
            return TestResult::Fail("the sleep did not wait for a turn");
        }
        drop(turn);
        if poll_once(quiet.as_mut()) != Poll::Ready(true) {
            return TestResult::Fail("the sleep waits though no turn is left");
        }
    }
    if gate.try_turn().is_some() {
        return TestResult::Fail("a frame may be sent in the sleep");
    }
    let mut next = pin!(gate.turn(go_on));
    if poll_once(next.as_mut()).is_ready() {
        return TestResult::Fail("a task goes on in the sleep");
    }
    gate.set(&gate.asleep, false);
    match poll_once(next.as_mut()) {
        Poll::Ready(Some(_)) => TestResult::Pass,
        _ => TestResult::Fail("a task does not go on after the resume"),
    }
}

/// A turn that never ends does not hold the sleep for ever.
fn smoke_usbnet_sleep_has_a_limit() -> TestResult {
    let gate = Gate::new();
    let _turn = gate.try_turn();
    if block_on_spin(gate.quiet(1)) {
        return TestResult::Fail("a turn under way was not seen");
    }
    TestResult::Pass
}

/// The tasks of a device that is gone end, asleep or not, and those of a parked
/// one wait.
fn smoke_usbnet_tasks_end_with_the_device() -> TestResult {
    let gate = Gate::new();
    if poll_once(pin!(gate.turn(|| NicPumpAction::Park))).is_ready() {
        return TestResult::Fail("a parked task goes on");
    }
    if !matches!(
        poll_once(pin!(gate.turn(|| NicPumpAction::Exit))),
        Poll::Ready(None)
    ) {
        return TestResult::Fail("a task that is to end goes on");
    }
    gate.set(&gate.asleep, true);
    let mut next = pin!(gate.turn(go_on));
    let _ = poll_once(next.as_mut());
    gate.set(&gate.gone, true);
    if !matches!(poll_once(next.as_mut()), Poll::Ready(None)) {
        return TestResult::Fail("a task outlives its device");
    }
    if gate.turns.load(Ordering::SeqCst) != 0 {
        return TestResult::Fail("a turn was not given back");
    }
    TestResult::Pass
}

kernel_test_in!("drivers/usb/usbnet", smoke_usbnet_sleep_waits_for_the_turns);
kernel_test_in!("drivers/usb/usbnet", smoke_usbnet_sleep_has_a_limit);
kernel_test_in!("drivers/usb/usbnet", smoke_usbnet_tasks_end_with_the_device);
