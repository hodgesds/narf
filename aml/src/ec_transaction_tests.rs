// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! EC commands against a model of the EC: restarts, the interrupt storm and
//! the hand-over of events. No register of the machine is touched.

use core::sync::atomic::{AtomicU32, Ordering};

use alloc::vec::Vec;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::SharedRegistryLock;

use super::{run, Ec, EcIo, EcPorts, EventSource, Transaction, COMMAND_ATTEMPTS, STORM_THRESHOLD};
use crate::ec::{FakeEcIo, CMD_QR_EC, CMD_RD_EC, CMD_WR_EC};

/// An EC that takes each byte between two looks at its status, and loses the
/// first `lost` commands.
struct Model {
    ec: FakeEcIo,
    lost: u32,
    commands: Vec<u8>,
}

impl Model {
    fn new(lost: u32) -> Self {
        Self {
            ec: FakeEcIo::new(),
            lost,
            commands: Vec::new(),
        }
    }
}

impl EcIo for Model {
    fn status(&mut self) -> u8 {
        let status = self.ec.read_status();
        self.ec.drain_input();
        status
    }
    fn read_data(&mut self) -> u8 {
        self.ec.read_data().unwrap_or(0xff)
    }
    fn write_data(&mut self, value: u8) {
        self.ec.write_data(value);
    }
    fn write_cmd(&mut self, command: u8) {
        self.commands.push(command);
        if self.lost > 0 {
            self.lost -= 1;
        } else {
            self.ec.write_cmd(command);
        }
    }
}

/// Milliseconds one attempt gets here, so that a lost command costs little.
const DELAY_MS: u64 = 2;

fn ec_transaction_reads_writes_and_restarts() -> TestResult {
    let ec = SharedRegistryLock::new(Ec::new());
    let mut io = Model::new(0);
    let write = run(
        &ec,
        &mut io,
        Transaction::new(CMD_WR_EC, &[0x10, 0xab], false),
        DELAY_MS,
    );
    let read = run(
        &ec,
        &mut io,
        Transaction::new(CMD_RD_EC, &[0x10], true),
        DELAY_MS,
    );
    io.ec.queue_query(0x33);
    let query = run(
        &ec,
        &mut io,
        Transaction::new(CMD_QR_EC, &[], true),
        DELAY_MS,
    );
    if write.is_err() || read != Ok(0xab) || query != Ok(0x33) || io.commands.len() != 3 {
        return TestResult::Fail("a working EC needs one command per transaction");
    }
    // An EC that lost the command gets it again (ec_poll).
    let mut io = Model::new(COMMAND_ATTEMPTS - 1);
    io.ec.set_mem(0x20, 0x5a);
    let read = run(
        &ec,
        &mut io,
        Transaction::new(CMD_RD_EC, &[0x20], true),
        DELAY_MS,
    );
    if read != Ok(0x5a) || io.commands.len() != COMMAND_ATTEMPTS as usize {
        return TestResult::Fail("a command the EC lost must be sent again");
    }
    // One that never answers fails the transaction after the last attempt.
    let mut io = Model::new(u32::MAX);
    let read = run(
        &ec,
        &mut io,
        Transaction::new(CMD_RD_EC, &[0x20], true),
        DELAY_MS,
    );
    if read.is_ok() || io.commands.len() != COMMAND_ATTEMPTS as usize {
        return TestResult::Fail("a dead EC must fail the transaction after five commands");
    }
    if ec.lock().curr.is_some() {
        return TestResult::Fail("a finished transaction was left behind");
    }
    TestResult::Pass
}
kernel_test_in!("aml/ec", ec_transaction_reads_writes_and_restarts);

/// An EC state whose events go to `submit`, without a GPE to turn off.
fn with_events(submit: fn()) -> Ec {
    let mut ec = Ec::new();
    ec.events = Some(EventSource {
        ports: EcPorts { data: 0, cmd: 0 },
        gpe: None,
        submit,
    });
    ec
}

/// `acpi_ec_spurious_interrupt`: eight interrupts for nothing within a command
/// turn the GPE off until the command is done.
fn ec_interrupt_storm_masks_the_gpe() -> TestResult {
    let mut ec = with_events(|| {});
    let mut io = Model::new(1);
    ec.curr = Some(Transaction::new(CMD_RD_EC, &[0x10], true));
    // The command, which the EC loses, and the address: now it owes a byte.
    ec.advance(&mut io, false);
    ec.advance(&mut io, false);
    // The caller's own looks count nothing.
    for _ in 0..2 * STORM_THRESHOLD {
        ec.advance(&mut io, false);
    }
    for _ in 1..STORM_THRESHOLD {
        ec.advance(&mut io, true);
    }
    if ec.masked {
        return TestResult::Fail("the GPE was turned off before the eighth interrupt");
    }
    // An interrupt for an event has a reason.
    io.ec.set_sci(true);
    ec.advance(&mut io, true);
    io.ec.set_sci(false);
    if ec.curr.as_ref().map(|t| t.irq_count) != Some(STORM_THRESHOLD - 1) {
        return TestResult::Fail("an event's interrupt was counted as one without a reason");
    }
    ec.close_event(&mut io);
    ec.advance(&mut io, true);
    if !ec.masked {
        return TestResult::Fail("eight interrupts without a reason did not turn the GPE off");
    }
    if ec.finish(&mut io).is_some() || ec.masked {
        return TestResult::Fail("the end of the command must turn the GPE on again");
    }
    TestResult::Pass
}
kernel_test_in!("aml/ec", ec_interrupt_storm_masks_the_gpe);

/// `acpi_ec_submit_event` / `acpi_ec_close_event`: a set `SCI_EVT` is handed on
/// once, with the GPE off, until the query for it is done.
fn ec_event_is_submitted_once_until_queried() -> TestResult {
    static SUBMITTED: AtomicU32 = AtomicU32::new(0);
    SUBMITTED.store(0, Ordering::Release);
    let submitted = || SUBMITTED.load(Ordering::Acquire);
    let ec = SharedRegistryLock::new(with_events(|| {
        SUBMITTED.fetch_add(1, Ordering::AcqRel);
    }));
    let mut io = Model::new(0);
    ec.lock().advance(&mut io, true);
    if submitted() != 0 || ec.lock().masked {
        return TestResult::Fail("an interrupt without SCI_EVT is no event");
    }
    io.ec.queue_query(0x21);
    ec.lock().advance(&mut io, true);
    ec.lock().advance(&mut io, true);
    if submitted() != 1 || !ec.lock().masked {
        return TestResult::Fail("an event must be submitted once and turn the GPE off");
    }
    let query = run(
        &ec,
        &mut io,
        Transaction::new(CMD_QR_EC, &[], true),
        DELAY_MS,
    );
    if query != Ok(0x21) || submitted() != 1 || ec.lock().masked || ec.lock().event_open {
        return TestResult::Fail("the query must close the event and turn the GPE on");
    }
    io.ec.queue_query(0x22);
    ec.lock().advance(&mut io, true);
    if submitted() != 2 {
        return TestResult::Fail("the next event must be submitted again");
    }
    TestResult::Pass
}
kernel_test_in!("aml/ec", ec_event_is_submitted_once_until_queried);

/// `acpi_ec_dispatch_gpe`: suspend-to-idle looks at the EC only for a latched
/// GPE, and clears that first, so that the interrupt can come again.
#[cfg(target_arch = "x86_64")]
fn ec_dispatch_in_band_takes_a_latched_event() -> TestResult {
    static SUBMITTED: AtomicU32 = AtomicU32::new(0);
    SUBMITTED.store(0, Ordering::Release);
    // GPE 3 of an 8-GPE block: a status byte, then an enable byte.
    let mut bytes = [0u8, 1 << 3];
    let block = narf_acpi::GpeBlockInfo {
        address: 0x7f00,
        byte_count: 2,
        base_gsi: 0,
        address_space: 1,
        bit_offset: 0,
        access_size: 1,
    };
    // SAFETY: kernel tests run one at a time, and no wake lease is live or the
    // fixture refuses.
    let Ok(mut registers) = (unsafe { narf_acpi::gpe_wake::__test_registers(block, &mut bytes) })
    else {
        return TestResult::Skip("the GPE registers are in use");
    };
    let mut ec = with_events(|| {
        SUBMITTED.fetch_add(1, Ordering::AcqRel);
    });
    if let Some(events) = ec.events.as_mut() {
        events.gpe = Some(3);
    }
    let mut io = Model::new(0);
    io.ec.queue_query(0x21);
    ec.dispatch_in_band(&mut io);
    let unlatched = SUBMITTED.load(Ordering::Acquire);
    registers.set_byte(0, 1 << 3);
    ec.dispatch_in_band(&mut io);
    let (latched, status) = (SUBMITTED.load(Ordering::Acquire), registers.byte(0));
    drop(registers);
    if unlatched != 0 {
        return TestResult::Fail("the EC was asked although its GPE was not latched");
    }
    if latched != 1 || status != 0 {
        return TestResult::Fail("the event behind a latched GPE was not taken");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("aml/ec", ec_dispatch_in_band_takes_a_latched_event);
