// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The PME service of a root port, against a model of its root registers.

use core::sync::atomic::{AtomicBool, Ordering};

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

/// The registers, and the messages that the port keeps back.
struct Model {
    status: IrqSafeSpinLock<u32>,
    waiting: IrqSafeSpinLock<Vec<u16>>,
    interrupt: AtomicBool,
}

impl Model {
    fn new(messages: &[u16]) -> Self {
        let model = Self {
            status: IrqSafeSpinLock::new(0),
            waiting: IrqSafeSpinLock::new(messages.to_vec()),
            interrupt: AtomicBool::new(true),
        };
        model.clear_status();
        model
    }
    fn enabled(&self) -> bool {
        self.interrupt.load(Ordering::Acquire)
    }
}

impl Root for Model {
    fn status(&self) -> u32 {
        *self.status.lock()
    }
    /// The next message takes the place of the one that was cleared.
    fn clear_status(&self) {
        let mut waiting = self.waiting.lock();
        let mut status = 0;
        if !waiting.is_empty() {
            status = RTSTA_PME | u32::from(waiting.remove(0));
            if !waiting.is_empty() {
                status |= RTSTA_PENDING;
            }
        }
        *self.status.lock() = status;
    }
    fn enable_interrupt(&self, on: bool) {
        self.interrupt.store(on, Ordering::Release);
    }
}

/// `pcie_pme_irq` and `pcie_pme_work_fn`: the interrupt is off until every message
/// was taken.
fn smoke_pcie_pme_takes_every_message() -> TestResult {
    let state = State::default();
    let quiet = Model::new(&[]);
    if state.interrupt(&quiet) || !quiet.enabled() {
        return TestResult::Fail("an interrupt of another service was taken");
    }
    let port = Model::new(&[0x0100, 0x0208]);
    if !state.interrupt(&port) || port.enabled() {
        return TestResult::Fail("the interrupt handler left the interrupt on");
    }
    for want in [Step::Request(0x0100), Step::Request(0x0208)] {
        if state.next(&port, false) != want || port.enabled() {
            return TestResult::Fail("the messages came in another order");
        }
    }
    if state.next(&port, false) != Step::Done || !port.enabled() {
        return TestResult::Fail("the interrupt is off after the last message");
    }
    // Pending, but nothing comes.
    *port.status.lock() = RTSTA_PENDING;
    if state.next(&port, false) != Step::Pending || state.next(&port, true) != Step::Done {
        return TestResult::Fail("the wait for a pending message has no end");
    }
    // The port is gone.
    *port.status.lock() = u32::MAX;
    if state.interrupt(&port) || state.next(&port, false) != Step::Done {
        return TestResult::Fail("a port that is gone has a message");
    }
    TestResult::Pass
}
kernel_test_in!("bus/pcie_pme", smoke_pcie_pme_takes_every_message);

/// `pcie_pme_disable_interrupt` and `pcie_pme_resume`.
fn smoke_pcie_pme_sleep() -> TestResult {
    let mut state = State::default();
    let port = Model::new(&[0x0100]);
    state.disable(&port);
    if port.enabled() || port.status() != 0 {
        return TestResult::Fail("the port may still interrupt the sleep");
    }
    if state.next(&port, false) != Step::Done || port.enabled() {
        return TestResult::Fail("the task turned the interrupt on in the sleep");
    }
    if state.resume(&port) || !port.enabled() || state.noirq {
        return TestResult::Fail("the interrupt did not come back");
    }
    // A port that wakes the system keeps its interrupt, and its message.
    state.wake = true;
    port.waiting.lock().push(0x0300);
    port.clear_status();
    if !state.resume(&port) || state.wake || port.status() & RTSTA_PME == 0 {
        return TestResult::Fail("the resume lost the message that woke the system");
    }
    TestResult::Pass
}
kernel_test_in!("bus/pcie_pme", smoke_pcie_pme_sleep);

/// `walk_rcec`: which integrated endpoints belong to an event collector.
fn smoke_pcie_pme_event_collector() -> TestResult {
    let own = Collector::new(0x20, 1 << 3 | 1 << 31, None);
    if !own.covers(0x20, 3) || !own.covers(0x20, 31) || own.covers(0x20, 4) || own.covers(0x21, 3) {
        return TestResult::Fail("the bitmap of the own bus was misread");
    }
    // Next 0x30, last 0x31.
    let more = Collector::new(0x20, 0, Some(0x0031_3000));
    if !more.covers(0x30, 9) || !more.covers(0x31, 0) || more.covers(0x32, 0) {
        return TestResult::Fail("the range of the other buses was misread");
    }
    // Next 0xff, last 0: no other bus.
    if Collector::new(0x20, 0, Some(0x0000_ff00)).covers(0xff, 0) {
        return TestResult::Fail("a collector without other buses has some");
    }
    if !has_service(port_type::ROOT_PORT)
        || !has_service(port_type::RC_EC)
        || has_service(port_type::DOWNSTREAM)
    {
        return TestResult::Fail("the types of the ports with the service");
    }
    TestResult::Pass
}
kernel_test_in!("bus/pcie_pme", smoke_pcie_pme_event_collector);
