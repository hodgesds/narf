// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `kernel/resource.c` for ports: the ones every PC has, and those that
//! drivers use in turn. Every test has a table of its own.

use super::*;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::task::Wake;
use core::future::Future;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use narf_kernel_test::{kernel_test_in, TestResult};

fn busy_with(result: Result<Reservation, ReserveError>, holder: &str) -> bool {
    matches!(result, Err(ReserveError::Busy(name)) if name.as_str() == holder)
}

/// How often a waiting task was woken.
struct Wakes(AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }
}

/// `request_muxed_region`: the second driver waits for the first, is woken
/// when the ports are free, and gets them. Neither a driver that holds the
/// ports for good nor one that asks for them for good is waited for.
fn a_muxed_claim_waits_for_another() -> TestResult {
    static ROWS: Lock = IrqSafeSpinLock::new(Table::new());
    static LIST: WakerList = WakerList::new();
    let wakes = Arc::new(Wakes(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&wakes));
    let mut cx = Context::from_waker(&waker);
    let ask = |port, name| Box::pin(iomem::reserve_muxed_in(&ROWS, &LIST, port, 2, name));

    let Poll::Ready(Ok(first)) = ask(0x2E, "it87").as_mut().poll(&mut cx) else {
        return TestResult::Fail("free ports were refused");
    };
    if ask(0x4E, "nct6775").as_mut().poll(&mut cx).is_pending() {
        return TestResult::Fail("a neighbouring pair of ports was waited for");
    }
    let mut second = ask(0x2F, "nct6775");
    if second.as_mut().poll(&mut cx).is_ready() {
        return TestResult::Fail("two drivers had the index port at once");
    }
    if !busy_with(iomem::reserve_in(&ROWS, 0x2E, 1, "greedy"), "it87") {
        return TestResult::Fail("a lasting claim got ports that are in use");
    }
    let before = wakes.0.load(Ordering::Acquire);
    drop(first);
    if wakes.0.load(Ordering::Acquire) == before {
        return TestResult::Fail("nobody woke the driver that waits");
    }
    let Poll::Ready(Ok(held)) = second.as_mut().poll(&mut cx) else {
        return TestResult::Fail("the ports were given back and not handed on");
    };
    drop(held);
    let Ok(_lasting) = iomem::reserve_in(&ROWS, 0x2E, 2, "lasting") else {
        return TestResult::Fail("a muxed claim that dropped stayed held");
    };
    let Poll::Ready(result) = ask(0x2E, "it87").as_mut().poll(&mut cx) else {
        return TestResult::Fail("a muxed claim waits for one that lasts");
    };
    if !busy_with(result, "lasting") {
        return TestResult::Fail("a muxed claim got ports of another driver");
    }
    TestResult::Pass
}
kernel_test_in!("memory/ioport", a_muxed_claim_waits_for_another);

/// `standard_io_resources`: no driver gets a port of the interrupt
/// controllers, the timer or the DMA controllers, and what lies between them
/// is free.
fn the_ports_of_every_pc_are_taken() -> TestResult {
    static ROWS: Lock = IrqSafeSpinLock::new(Table::new());
    note_standard_in(&ROWS);
    note_standard_in(&ROWS);
    if iomem::snapshot_of(&ROWS).len() != STANDARD.len() {
        return TestResult::Fail("a standard range is missing or there twice");
    }
    for (port, name) in [
        (0x1F, "dma1"),
        (0x21, "pic1"),
        (0x43, "timer0"),
        (0x53, "timer1"),
        (0x60, "keyboard"),
        (0x64, "keyboard"),
        (0x80, "dma page reg"),
        (0xA1, "pic2"),
        (0xDF, "dma2"),
        (0xFF, "fpu"),
    ] {
        if !busy_with(iomem::reserve_in(&ROWS, port, 1, "driver"), name) {
            return TestResult::Fail("a driver got a port of the kernel");
        }
    }
    for (port, len) in [(0x2E, 2), (0x62, 1), (0x66, 1), (0x70, 8), (0x100, 0xFF00)] {
        if iomem::reserve_in(&ROWS, port, len, "driver").is_err() {
            return TestResult::Fail("a free port was refused");
        }
    }
    TestResult::Pass
}
kernel_test_in!("memory/ioport", the_ports_of_every_pc_are_taken);

/// There are 64 Ki ports, and the last one can be had.
fn a_range_past_the_last_port_is_refused() -> TestResult {
    if !matches!(
        (reserve(0xFFFF, 2, "past"), reserve(0xFFFF, 0, "empty")),
        (Err(ReserveError::BadRange), Err(ReserveError::BadRange))
    ) {
        return TestResult::Fail("ports that do not exist were reserved");
    }
    if exist(0, PORTS + 1) || !exist(0, PORTS) || !exist(0xFFFF, 1) {
        return TestResult::Fail("the end of the port space is wrong");
    }
    TestResult::Pass
}
kernel_test_in!("memory/ioport", a_range_past_the_last_port_is_refused);
