// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux reference: drivers/acpi/ec.c (struct transaction,
// advance_transaction, ec_poll, acpi_ec_transaction_unlocked,
// acpi_ec_spurious_interrupt, acpi_ec_mask_events, acpi_ec_unmask_events,
// acpi_ec_submit_event, acpi_ec_close_event, acpi_ec_handle_interrupt).
// Linux kernel credits: see LICENSES.md.

//! One command to the Embedded Controller, and the EC's interrupt.
//!
//! Every EC command of the kernel runs here, under the mutex of
//! `ec_gate`: the command byte, then its operands while the EC takes
//! them (IBF clear), then the answer (OBF set). Both the caller and the EC's
//! interrupt move it on, whoever sees the EC ready first.
//!
//! An EC that does not finish within [`EC_DELAY_MS`] gets the command again,
//! [`COMMAND_ATTEMPTS`] times in all. Only then has the command failed.
//!
//! While `SCI_EVT` is set the EC has events. The first sight of it hands them
//! to the platform driver, and the EC's GPE is off until that has asked for
//! them ([`close_event`]). It is also off for the rest of a command during
//! which it came [`STORM_THRESHOLD`] times for nothing.
//!
//! LINUX-GAP: the caller reads the status register in a loop, which is Linux's
//! `ec_busy_polling` mode. By default Linux sleeps up to 550 us between two
//! looks; the holder of the EC mutex does not leave its CPU here.

use narf_lib::sync::SharedRegistryLock;

use crate::ec::{CMD_QR_EC, STATUS_IBF, STATUS_OBF, STATUS_SCI_EVT};
use crate::oregion::{acquire_ec_txn_gate, EcTxnTimeout};

/// `ACPI_EC_DELAY`: how long one attempt of a command may take.
pub const EC_DELAY_MS: u64 = 500;

/// `ec_poll`'s `repeat`.
const COMMAND_ATTEMPTS: u32 = 5;

/// Between two looks at the EC, with its lock free.
const LOOK_GAP_NS: u64 = 1_000;

/// `ec_storm_threshold`: the interrupts without a reason within one command
/// after which the EC's GPE is turned off until the command is done.
const STORM_THRESHOLD: u32 = 8;

/// The EC's registers.
pub(crate) trait EcIo {
    fn status(&mut self) -> u8;
    fn read_data(&mut self) -> u8;
    fn write_data(&mut self, value: u8);
    fn write_cmd(&mut self, command: u8);
}

/// The I/O ports of an EC.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EcPorts {
    pub data: u16,
    pub cmd: u16,
}

#[cfg(target_arch = "x86_64")]
impl EcIo for EcPorts {
    fn status(&mut self) -> u8 {
        // SAFETY: the EC's ports come from the ECDT or its `_CRS`; reading the
        // status register has no side effect.
        unsafe { narf_arch::x86_64::io_port::inb(self.cmd) }
    }
    fn read_data(&mut self) -> u8 {
        // SAFETY: as above; the EC mutex's holder owns the data register.
        unsafe { narf_arch::x86_64::io_port::inb(self.data) }
    }
    fn write_data(&mut self, value: u8) {
        // SAFETY: as `read_data`.
        unsafe { narf_arch::x86_64::io_port::outb(self.data, value) };
    }
    fn write_cmd(&mut self, command: u8) {
        // SAFETY: as `read_data`, for the command register.
        unsafe { narf_arch::x86_64::io_port::outb(self.cmd, command) };
    }
}

/// Without port I/O there is no EC, and [`transaction_unlocked`] refuses.
#[cfg(not(target_arch = "x86_64"))]
impl EcIo for EcPorts {
    fn status(&mut self) -> u8 {
        0
    }
    fn read_data(&mut self) -> u8 {
        0
    }
    fn write_data(&mut self, _value: u8) {}
    fn write_cmd(&mut self, _command: u8) {}
}

/// `struct transaction`: a command, up to two operands, at most one byte back.
#[derive(Clone, Debug)]
struct Transaction {
    command: u8,
    operands: [u8; 2],
    operand_count: usize,
    answers: bool,
    /// `ACPI_EC_COMMAND_POLL`: the command byte is out.
    sent: bool,
    written: usize,
    answer: u8,
    /// `ACPI_EC_COMMAND_COMPLETE`.
    complete: bool,
    irq_count: u32,
}

/// What one look at the EC did for the command.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Step {
    /// The EC is not ready for the next byte.
    Waiting,
    Moved,
    Completed,
}

impl Transaction {
    fn new(command: u8, operands: &[u8], answers: bool) -> Self {
        let mut bytes = [0; 2];
        bytes[..operands.len()].copy_from_slice(operands);
        Self {
            command,
            operands: bytes,
            operand_count: operands.len(),
            answers,
            sent: false,
            written: 0,
            answer: 0,
            complete: false,
            irq_count: 0,
        }
    }

    /// `start_transaction`: from the command byte again.
    fn restart(&mut self) {
        self.sent = false;
        self.written = 0;
        self.complete = false;
        self.irq_count = 0;
    }

    fn step(&mut self, status: u8, io: &mut dyn EcIo) -> Step {
        let input_free = status & STATUS_IBF == 0;
        if self.complete {
            return Step::Moved;
        }
        if !self.sent {
            if input_free {
                io.write_cmd(self.command);
                self.sent = true;
            }
            return Step::Moved;
        }
        if self.written < self.operand_count {
            if !input_free {
                return Step::Waiting;
            }
            io.write_data(self.operands[self.written]);
            self.written += 1;
            return Step::Moved;
        }
        if self.answers {
            if status & STATUS_OBF == 0 {
                return Step::Waiting;
            }
            self.answer = io.read_data();
        } else if !input_free {
            return Step::Moved;
        }
        self.complete = true;
        Step::Completed
    }
}

/// The part of `struct acpi_ec` under `ec->lock`.
#[derive(Debug)]
struct Ec {
    curr: Option<Transaction>,
    /// The EC's ports and GPE, once the platform driver takes its events.
    events: Option<EventSource>,
    /// `EC_FLAGS_EVENTS_MASKED`.
    masked: bool,
    /// `event_state` is not `EC_EVENT_READY`: the events are being fetched.
    event_open: bool,
}

/// What [`connect_events`] was given.
#[derive(Copy, Clone, Debug)]
struct EventSource {
    ports: EcPorts,
    gpe: Option<u32>,
    /// Tells the platform driver that the EC has events. From an interrupt.
    submit: fn(),
}

impl Ec {
    const fn new() -> Self {
        Self {
            curr: None,
            events: None,
            masked: false,
            event_open: false,
        }
    }

    fn gpe(&self) -> Option<u32> {
        self.events.and_then(|events| events.gpe)
    }

    /// `acpi_ec_mask_events`.
    fn mask_events(&mut self) {
        if !core::mem::replace(&mut self.masked, true) {
            if let Some(gpe) = self.gpe() {
                let _ = narf_acpi::gpe_wake::acpi_set_gpe(gpe, false);
            }
        }
    }

    /// `acpi_ec_unmask_events`. "On some platforms, EN=1 writes cannot trigger
    /// GPE": an event that came meanwhile is looked for here.
    fn unmask_events(&mut self, io: &mut dyn EcIo) {
        if !core::mem::replace(&mut self.masked, false) {
            return;
        }
        let Some(gpe) = self.gpe() else {
            return;
        };
        let _ = narf_acpi::gpe_wake::acpi_set_gpe(gpe, true);
        let latched = narf_acpi::gpe_wake::gpe_status(gpe)
            .is_some_and(|flags| flags & narf_acpi::events::ACPI_EVENT_FLAG_STATUS_SET != 0);
        if latched && io.status() & STATUS_SCI_EVT != 0 {
            self.submit_event();
        }
    }

    /// `acpi_ec_submit_event`.
    fn submit_event(&mut self) {
        let Some(events) = self.events else {
            return;
        };
        self.mask_events();
        if !core::mem::replace(&mut self.event_open, true) {
            (events.submit)();
        }
    }

    /// `acpi_ec_close_event`.
    fn close_event(&mut self, io: &mut dyn EcIo) {
        self.event_open = false;
        self.unmask_events(io);
    }

    /// `advance_transaction`: look at the EC once, move the command on and
    /// see whether it has events.
    fn advance(&mut self, io: &mut dyn EcIo, interrupt: bool) {
        let status = io.status();
        let has_events = status & STATUS_SCI_EVT != 0;
        if let Some(t) = self.curr.as_mut() {
            match t.step(status, io) {
                // acpi_ec_spurious_interrupt.
                Step::Waiting if interrupt && !has_events => {
                    t.irq_count = (t.irq_count + 1).min(STORM_THRESHOLD);
                    if t.irq_count == STORM_THRESHOLD {
                        self.mask_events();
                    }
                }
                // The EC clears SCI_EVT once it has seen the query
                // (ACPI_EC_EVT_TIMING_QUERY): a later one is a new event.
                Step::Completed if t.command == CMD_QR_EC => self.close_event(io),
                _ => {}
            }
        }
        if has_events {
            self.submit_event();
        }
    }

    /// [`dispatch_in_band`].
    fn dispatch_in_band(&mut self, io: &mut dyn EcIo) {
        let Some(gpe) = self.gpe() else {
            return;
        };
        let latched = narf_acpi::gpe_wake::gpe_status(gpe)
            .is_some_and(|flags| flags & narf_acpi::events::ACPI_EVENT_FLAG_STATUS_SET != 0);
        if latched {
            // Before the look, so that what comes after it latches again.
            let _ = narf_acpi::gpe_wake::acpi_clear_gpe(gpe);
            self.advance(io, false);
        }
    }

    /// The command is over, answered or not.
    fn finish(&mut self, io: &mut dyn EcIo) -> Option<u8> {
        let t = self.curr.take()?;
        if t.irq_count == STORM_THRESHOLD {
            self.unmask_events(io);
        }
        t.complete.then_some(t.answer)
    }
}

static EC: SharedRegistryLock<Ec> = SharedRegistryLock::new(Ec::new());

/// `ec_poll` and the rest of `acpi_ec_transaction_unlocked`.
fn run(
    ec: &SharedRegistryLock<Ec>,
    io: &mut dyn EcIo,
    transaction: Transaction,
    delay_ms: u64,
) -> Result<u8, EcTxnTimeout> {
    ec.lock().curr = Some(transaction);
    for attempt in 0..COMMAND_ATTEMPTS {
        if attempt != 0 {
            if let Some(t) = ec.lock().curr.as_mut() {
                t.restart();
            }
        }
        let done = narf_scheduler::responsive_spin_until(
            || {
                let complete = {
                    let mut ec = ec.lock();
                    ec.advance(io, false);
                    ec.curr.as_ref().is_none_or(|t| t.complete)
                };
                if !complete {
                    // The EC's interrupt may want the lock on another CPU.
                    narf_time::busy_wait_cycles(narf_time::ns_to_cycles(LOOK_GAP_NS));
                }
                complete
            },
            narf_time::Deadline::after_ms(delay_ms),
        );
        if done {
            break;
        }
    }
    ec.lock().finish(io).ok_or(EcTxnTimeout)
}

/// `acpi_ec_transaction_unlocked`: one command with at most two operands. The
/// caller holds the EC mutex. Returns the EC's answer, 0 for a command that has
/// none.
pub(crate) fn transaction_unlocked(
    ports: EcPorts,
    command: u8,
    operands: &[u8],
    answers: bool,
) -> Result<u8, EcTxnTimeout> {
    if !cfg!(target_arch = "x86_64") {
        return Err(EcTxnTimeout);
    }
    let mut io = ports;
    run(
        &EC,
        &mut io,
        Transaction::new(command, operands, answers),
        EC_DELAY_MS,
    )
}

/// `acpi_ec_transaction`: [`transaction_unlocked`] with the EC mutex, and the
/// global lock when the EC uses it, taken for this one command.
pub fn transaction(
    ports: EcPorts,
    command: u8,
    operands: &[u8],
    answers: bool,
) -> Result<u8, EcTxnTimeout> {
    let _gate = acquire_ec_txn_gate()?;
    transaction_unlocked(ports, command, operands, answers)
}

/// `install_gpe_event_handler` and `acpi_ec_enable_event`: from here on
/// `submit` is called, also from an interrupt, when the EC has events. An event
/// that is waiting already is submitted now.
pub fn connect_events(ports: EcPorts, gpe: Option<u32>, submit: fn()) {
    let mut ec = EC.lock();
    ec.events = Some(EventSource { ports, gpe, submit });
    let mut io = ports;
    ec.advance(&mut io, false);
}

/// `acpi_ec_handle_interrupt`, for the SCI handler, which has cleared the
/// status of the EC's GPE. Does nothing before [`connect_events`].
pub fn interrupt() {
    let mut ec = EC.lock();
    if let Some(events) = ec.events {
        let mut io = events.ports;
        ec.advance(&mut io, true);
    }
}

/// The look at the EC in `acpi_ec_dispatch_gpe`, for suspend-to-idle, where the
/// EC's interrupt runs no handler: if its GPE is latched, clear that and look
/// for events, which `submit` is told of.
pub fn dispatch_in_band() {
    let mut ec = EC.lock();
    if let Some(events) = ec.events {
        let mut io = events.ports;
        ec.dispatch_in_band(&mut io);
    }
}

/// `acpi_ec_close_event`: the platform driver has asked for the EC's events,
/// whether or not it got any. The next one is submitted again.
pub fn close_event() {
    let mut ec = EC.lock();
    if let Some(events) = ec.events {
        let mut io = events.ports;
        ec.close_event(&mut io);
    }
}

#[cfg(feature = "kernel-test")]
#[path = "ec_transaction_tests.rs"]
mod tests;
