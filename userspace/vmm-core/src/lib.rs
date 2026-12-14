// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Minimal VMM core: the device model and exit handling a
//! payload-guest VMM needs, with no syscalls of its own.
//!
//! This is the host-testable half of `userspace/narf-vmm` (the
//! `userspace/login-core` pattern): the binary owns `/dev/kvm`
//! file descriptors, ioctls and mmaps; everything that decides
//! what an exit *means* lives here and is fixture-validated
//! against a [`MockBackend`], because `/dev/kvm` is not wired
//! yet (#3544). When the backend lands, the same dispatch loop
//! runs against the real `struct kvm_run` page.
//!
//! Scope is the P1/P2 payload shape from the KVM programme
//! (#3436): one vCPU, flat guest RAM, a 16550 serial port the
//! payload prints through, a `VMMCALL`/`VMCALL` hypercall exit,
//! then `HLT`. Exit reasons and `kvm_run` layout come from
//! `narf-linux-kvm-uapi` (#3465), transcribed from Linux
//! `include/uapi/linux/kvm.h`; nothing here invents ABI.
//!
//! Honesty rules, mirroring the uapi crate: an exit this core
//! does not model is a terminal [`Outcome::Error`], never a
//! silent continue that would let a guest believe a device
//! answered. The two deliberate exceptions are unclaimed IO
//! ports (reads return `0xFF`, writes are dropped — that is
//! what an absent ISA device looks like on real hardware, and
//! payloads probe) and the notification exits (`INTR`,
//! `IRQ_WINDOW_OPEN`, `NMI`, TPR/IOAPIC-EOI) that carry no
//! device state to service.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use narf_linux_kvm_uapi::{
    KvmExitFailEntry, KvmExitIo, KvmExitMmio, KvmRegs, KvmRun, KvmSegment, KvmSregs,
    KVM_EXIT_EXCEPTION, KVM_EXIT_FAIL_ENTRY, KVM_EXIT_HLT, KVM_EXIT_HYPERCALL,
    KVM_EXIT_INTERNAL_ERROR, KVM_EXIT_INTR, KVM_EXIT_IO, KVM_EXIT_IOAPIC_EOI, KVM_EXIT_IO_IN,
    KVM_EXIT_IO_OUT, KVM_EXIT_IRQ_WINDOW_OPEN, KVM_EXIT_MEMORY_FAULT, KVM_EXIT_MMIO, KVM_EXIT_NMI,
    KVM_EXIT_SET_TPR, KVM_EXIT_SHUTDOWN, KVM_EXIT_SYSTEM_EVENT, KVM_EXIT_TPR_ACCESS,
    KVM_EXIT_UNKNOWN, KVM_EXIT_X86_RDMSR, KVM_EXIT_X86_WRMSR,
};

/// Guest RAM the payload VMM maps: 1 MiB, one memslot at GPA 0.
/// Enough for a flat payload plus stack; a Linux guest is the
/// P3 programme's problem, not this skeleton's.
pub const GUEST_RAM_SIZE: usize = 1024 * 1024;

/// Where the payload is loaded and entered (RIP). One page in,
/// so a null-page guest fault is distinguishable from payload
/// execution and the real-mode IVT area stays untouched.
pub const PAYLOAD_LOAD_GPA: u64 = 0x1000;

/// IO data buffer handed between backend and dispatch. The real
/// backend copies `kvm_run`'s IO data (at `data_offset`) into
/// this; string IO wider than this is rejected, not truncated.
pub const IO_DATA_CAP: usize = 64;

/// Default exit budget for [`run_loop`]: a payload that never
/// halts is a bug, and the VMM must say so instead of spinning
/// in `KVM_RUN` forever.
pub const DEFAULT_MAX_EXITS: u64 = 1_000_000;

// ── 16550 serial port ─────────────────────────────────────────────

/// COM1 base port. The payload prints here; QEMU's `-serial`
/// default and every PC payload convention agree on `0x3F8`.
pub const SERIAL_BASE: u16 = 0x3F8;
/// ISA debug-console port (QEMU `isa-debugcon`): byte writes
/// are emitted like serial THR writes. Payloads that use the
/// debugcon convention work without a second device model.
pub const DEBUGCON_PORT: u16 = 0xE9;

// 16550 register offsets from the base port.
const REG_RBR_THR_DLL: u16 = 0;
const REG_IER_DLM: u16 = 1;
const REG_IIR_FCR: u16 = 2;
const REG_LCR: u16 = 3;
const REG_MCR: u16 = 4;
const REG_LSR: u16 = 5;
const REG_MSR: u16 = 6;
const REG_SCR: u16 = 7;

/// LCR bit 7: divisor-latch access. While set, offsets 0/1 are
/// DLL/DLM instead of RBR/THR and IER.
const LCR_DLAB: u8 = 1 << 7;
/// LSR bits: receiver data ready, transmitter holding register
/// empty, transmitter empty. This model transmits instantly
/// (bytes go straight to the sink), so THRE/TEMT always read
/// set — a payload polling LSR before each THR write, as real
/// UART code must, never blocks.
const LSR_DR: u8 = 1 << 0;
const LSR_THRE: u8 = 1 << 5;
const LSR_TEMT: u8 = 1 << 6;
/// IIR value for "no interrupt pending"; bits 7:6 additionally
/// read set when the FIFO is enabled via FCR bit 0.
const IIR_NO_INTERRUPT: u8 = 0x01;
const IIR_FIFO_ENABLED: u8 = 0xC0;
const FCR_FIFO_ENABLE: u8 = 1 << 0;

/// Receive queue capacity. Input is host-supplied (the binary
/// may feed stdin); overflow drops the newest byte, like a
/// UART overrun, and is counted in [`Serial16550::rx_overruns`].
pub const SERIAL_RX_CAP: usize = 64;

/// A 16550 UART, reduced to what a payload guest can observe:
/// THR writes emit, LSR polls succeed, divisor/IER/LCR/MCR/SCR
/// store and read back, RBR drains the receive queue. No
/// interrupt generation (the skeleton has no irqchip; IER is
/// stored so guest init code that programs it reads back what
/// it wrote, but no IRQ is ever raised — disclosed, and the
/// reason `KVM_EXIT_IOAPIC_EOI` needs no serial state).
#[derive(Debug)]
pub struct Serial16550 {
    ier: u8,
    lcr: u8,
    mcr: u8,
    scr: u8,
    dll: u8,
    dlm: u8,
    fifo_enabled: bool,
    rx: [u8; SERIAL_RX_CAP],
    rx_head: usize,
    rx_len: usize,
    /// Bytes dropped because the receive queue was full.
    pub rx_overruns: u64,
    /// Bytes emitted through THR since reset.
    pub tx_bytes: u64,
}

impl Default for Serial16550 {
    fn default() -> Self {
        Self::new()
    }
}

impl Serial16550 {
    pub fn new() -> Self {
        Self {
            ier: 0,
            lcr: 0,
            mcr: 0,
            scr: 0,
            dll: 0,
            dlm: 0,
            fifo_enabled: false,
            rx: [0; SERIAL_RX_CAP],
            rx_head: 0,
            rx_len: 0,
            rx_overruns: 0,
            tx_bytes: 0,
        }
    }

    /// True when `port` is one of this UART's eight registers.
    pub fn claims(&self, port: u16) -> bool {
        (SERIAL_BASE..SERIAL_BASE + 8).contains(&port)
    }

    /// Queue one host input byte for the guest's RBR. Returns
    /// false (and counts an overrun) when the queue is full.
    pub fn push_rx(&mut self, byte: u8) -> bool {
        if self.rx_len == SERIAL_RX_CAP {
            self.rx_overruns += 1;
            return false;
        }
        let tail = (self.rx_head + self.rx_len) % SERIAL_RX_CAP;
        self.rx[tail] = byte;
        self.rx_len += 1;
        true
    }

    fn pop_rx(&mut self) -> u8 {
        if self.rx_len == 0 {
            return 0;
        }
        let byte = self.rx[self.rx_head];
        self.rx_head = (self.rx_head + 1) % SERIAL_RX_CAP;
        self.rx_len -= 1;
        byte
    }

    /// Read register at `port` (must satisfy [`Self::claims`]).
    pub fn read(&mut self, port: u16) -> u8 {
        let dlab = self.lcr & LCR_DLAB != 0;
        match port - SERIAL_BASE {
            REG_RBR_THR_DLL if dlab => self.dll,
            REG_RBR_THR_DLL => self.pop_rx(),
            REG_IER_DLM if dlab => self.dlm,
            REG_IER_DLM => self.ier,
            REG_IIR_FCR => {
                IIR_NO_INTERRUPT
                    | if self.fifo_enabled {
                        IIR_FIFO_ENABLED
                    } else {
                        0
                    }
            }
            REG_LCR => self.lcr,
            REG_MCR => self.mcr,
            REG_LSR => LSR_THRE | LSR_TEMT | if self.rx_len > 0 { LSR_DR } else { 0 },
            // No modem attached: CTS/DSR/RI/DCD all read clear.
            REG_MSR => 0,
            REG_SCR => self.scr,
            _ => 0xFF,
        }
    }

    /// Write `value` to the register at `port`. Returns the
    /// emitted byte when the write was a THR transmit, so the
    /// caller owns the sink (stdout, a capture buffer, …).
    pub fn write(&mut self, port: u16, value: u8) -> Option<u8> {
        let dlab = self.lcr & LCR_DLAB != 0;
        match port - SERIAL_BASE {
            REG_RBR_THR_DLL if dlab => {
                self.dll = value;
                None
            }
            REG_RBR_THR_DLL => {
                self.tx_bytes += 1;
                Some(value)
            }
            REG_IER_DLM if dlab => {
                self.dlm = value;
                None
            }
            REG_IER_DLM => {
                self.ier = value;
                None
            }
            REG_IIR_FCR => {
                self.fifo_enabled = value & FCR_FIFO_ENABLE != 0;
                None
            }
            REG_LCR => {
                self.lcr = value;
                None
            }
            REG_MCR => {
                self.mcr = value;
                None
            }
            // LSR/MSR are read-only on hardware; writes vanish.
            REG_LSR | REG_MSR => None,
            REG_SCR => {
                self.scr = value;
                None
            }
            _ => None,
        }
    }
}

// ── Exit dispatch ─────────────────────────────────────────────────

/// Why dispatch stopped or should continue. Terminal outcomes
/// end [`run_loop`]; the binary maps them to exit codes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Exit serviced; re-enter the guest.
    Continue,
    /// Guest executed HLT with nothing to wake it. For the
    /// payload contract this is successful completion.
    Halted,
    /// Guest shutdown (triple fault / `KVM_EXIT_SHUTDOWN`, or a
    /// system-event shutdown). Distinct from `Halted`: the
    /// payload did not finish cleanly.
    Shutdown,
    /// System-event reset request. The skeleton does not reboot
    /// the guest; it reports the request honestly.
    ResetRequested,
    /// An exit this core does not model, or a malformed exit.
    Error(ExitError),
}

/// Terminal dispatch failures, carrying the ABI values that
/// caused them so the binary can print a real diagnosis.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ExitError {
    /// `KVM_EXIT_FAIL_ENTRY`: hardware refused guest entry.
    FailEntry { reason: u64, cpu: u32 },
    /// `KVM_EXIT_INTERNAL_ERROR` (suberror in the union).
    InternalError { suberror: u32 },
    /// `KVM_EXIT_EXCEPTION` reached userspace.
    Exception { exception: u32, error_code: u32 },
    /// MMIO to an address no device claims. The skeleton has
    /// no MMIO devices, so every MMIO exit lands here — loud,
    /// rather than fabricating read data.
    UnclaimedMmio {
        phys_addr: u64,
        is_write: bool,
        len: u32,
    },
    /// RDMSR/WRMSR exit: MSR filtering is the backend's job
    /// (#3544); if one reaches the VMM it is unmodelled.
    UnhandledMsr { is_write: bool },
    /// `KVM_EXIT_MEMORY_FAULT` (guest memfd / private memory).
    MemoryFault,
    /// `KVM_EXIT_UNKNOWN` or a reason outside the named set.
    UnknownReason(u32),
    /// Malformed IO exit (bad direction/size, or string IO
    /// wider than [`IO_DATA_CAP`]).
    MalformedIo { direction: u8, size: u8, count: u32 },
    /// The exit budget ran out before a terminal outcome.
    ExitBudgetExhausted { exits: u64 },
    /// The backend itself failed (ioctl error, script end).
    Backend { errno: i32 },
}

/// `KVM_EXIT_SYSTEM_EVENT` type values (Linux
/// `include/uapi/linux/kvm.h`): shutdown, reset, crash. The
/// uapi crate names the reason but not these; they are part of
/// the same ABI surface.
pub const KVM_SYSTEM_EVENT_SHUTDOWN: u32 = 1;
pub const KVM_SYSTEM_EVENT_RESET: u32 = 2;
pub const KVM_SYSTEM_EVENT_CRASH: u32 = 3;

/// The VMM state dispatch mutates: the serial device plus
/// counters the binary reports at the end of a run.
#[derive(Debug, Default)]
pub struct Vmm {
    pub serial: Serial16550,
    /// Exits dispatched so far.
    pub exits: u64,
    /// `KVM_EXIT_HYPERCALL` exits seen. Real KVM services most
    /// hypercalls in-kernel; one reaching userspace is counted
    /// and continued, which is the payload contract
    /// (serial -> VMMCALL -> HLT). The hypercall number/args
    /// live in guest registers, not `kvm_run`, so dispatch
    /// cannot validate them — disclosed, not papered over.
    pub hypercalls: u64,
    /// Unclaimed IO ports touched (probe traffic).
    pub unclaimed_io: u64,
}

fn exit_bytes(run: &KvmRun) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    for (i, word) in run.exit[..4].iter().enumerate() {
        bytes[i * 8..i * 8 + 8].copy_from_slice(&word.to_le_bytes());
    }
    bytes
}

/// Decode the `kvm_run.io` union member. Byte extraction, not
/// pointer casts: the core stays `forbid(unsafe_code)`.
pub fn decode_exit_io(run: &KvmRun) -> KvmExitIo {
    let b = exit_bytes(run);
    KvmExitIo {
        direction: b[0],
        size: b[1],
        port: u16::from_le_bytes([b[2], b[3]]),
        count: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        data_offset: u64::from_le_bytes(b[8..16].try_into().unwrap()),
    }
}

/// Decode the `kvm_run.mmio` union member.
pub fn decode_exit_mmio(run: &KvmRun) -> KvmExitMmio {
    let b = exit_bytes(run);
    let mut data = [0u8; 8];
    data.copy_from_slice(&b[8..16]);
    KvmExitMmio {
        phys_addr: u64::from_le_bytes(b[0..8].try_into().unwrap()),
        data,
        len: u32::from_le_bytes([b[16], b[17], b[18], b[19]]),
        is_write: b[20],
        _pad: [b[21], b[22], b[23]],
    }
}

/// Decode the `kvm_run.fail_entry` union member.
pub fn decode_exit_fail_entry(run: &KvmRun) -> KvmExitFailEntry {
    let b = exit_bytes(run);
    KvmExitFailEntry {
        hardware_entry_failure_reason: u64::from_le_bytes(b[0..8].try_into().unwrap()),
        cpu: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
        _pad: u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
    }
}

impl Vmm {
    pub fn new() -> Self {
        Self::default()
    }

    /// Service one exit. `io_data` is the IO payload buffer:
    /// for `KVM_EXIT_IO` OUT it holds `size * count` guest
    /// bytes on entry; for IN dispatch fills it and the backend
    /// copies it back into the `kvm_run` page before re-entry.
    /// Emitted serial/debugcon bytes go to `sink`.
    pub fn handle_exit(
        &mut self,
        run: &KvmRun,
        io_data: &mut [u8; IO_DATA_CAP],
        sink: &mut dyn FnMut(u8),
    ) -> Outcome {
        self.exits += 1;
        match run.exit_reason {
            KVM_EXIT_IO => self.handle_io(run, io_data, sink),
            KVM_EXIT_MMIO => {
                let mmio = decode_exit_mmio(run);
                Outcome::Error(ExitError::UnclaimedMmio {
                    phys_addr: mmio.phys_addr,
                    is_write: mmio.is_write != 0,
                    len: mmio.len,
                })
            }
            KVM_EXIT_HYPERCALL => {
                self.hypercalls += 1;
                Outcome::Continue
            }
            KVM_EXIT_HLT => Outcome::Halted,
            KVM_EXIT_SHUTDOWN => Outcome::Shutdown,
            KVM_EXIT_FAIL_ENTRY => {
                let fail = decode_exit_fail_entry(run);
                Outcome::Error(ExitError::FailEntry {
                    reason: fail.hardware_entry_failure_reason,
                    cpu: fail.cpu,
                })
            }
            KVM_EXIT_EXCEPTION => {
                let b = exit_bytes(run);
                Outcome::Error(ExitError::Exception {
                    exception: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
                    error_code: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
                })
            }
            KVM_EXIT_INTERNAL_ERROR => {
                let b = exit_bytes(run);
                Outcome::Error(ExitError::InternalError {
                    suberror: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
                })
            }
            KVM_EXIT_SYSTEM_EVENT => {
                let b = exit_bytes(run);
                match u32::from_le_bytes([b[0], b[1], b[2], b[3]]) {
                    KVM_SYSTEM_EVENT_SHUTDOWN | KVM_SYSTEM_EVENT_CRASH => Outcome::Shutdown,
                    KVM_SYSTEM_EVENT_RESET => Outcome::ResetRequested,
                    other => Outcome::Error(ExitError::UnknownReason(other)),
                }
            }
            KVM_EXIT_X86_RDMSR => Outcome::Error(ExitError::UnhandledMsr { is_write: false }),
            KVM_EXIT_X86_WRMSR => Outcome::Error(ExitError::UnhandledMsr { is_write: true }),
            KVM_EXIT_MEMORY_FAULT => Outcome::Error(ExitError::MemoryFault),
            // Notification exits with no device state to service:
            // a signal interrupted KVM_RUN, an interrupt window
            // opened, an NMI/TPR/IOAPIC-EOI notification. The
            // skeleton injects no interrupts, so continuing is
            // the whole correct response.
            KVM_EXIT_INTR
            | KVM_EXIT_IRQ_WINDOW_OPEN
            | KVM_EXIT_NMI
            | KVM_EXIT_SET_TPR
            | KVM_EXIT_TPR_ACCESS
            | KVM_EXIT_IOAPIC_EOI => Outcome::Continue,
            KVM_EXIT_UNKNOWN => Outcome::Error(ExitError::UnknownReason(KVM_EXIT_UNKNOWN)),
            other => Outcome::Error(ExitError::UnknownReason(other)),
        }
    }

    fn handle_io(
        &mut self,
        run: &KvmRun,
        io_data: &mut [u8; IO_DATA_CAP],
        sink: &mut dyn FnMut(u8),
    ) -> Outcome {
        let io = decode_exit_io(run);
        let total = usize::from(io.size).saturating_mul(io.count as usize);
        if io.count == 0
            || !matches!(io.size, 1 | 2 | 4)
            || total > IO_DATA_CAP
            || !matches!(io.direction, KVM_EXIT_IO_IN | KVM_EXIT_IO_OUT)
        {
            return Outcome::Error(ExitError::MalformedIo {
                direction: io.direction,
                size: io.size,
                count: io.count,
            });
        }
        // String IO repeats the access `count` times; a wide
        // access carries `size` bytes. For byte-wide UART
        // registers every byte of an OUT is a register write
        // (THR emits each), and an IN fills every byte from the
        // register (RBR pops per byte) — the same observable
        // behaviour as repeated byte accesses.
        if io.direction == KVM_EXIT_IO_OUT {
            for &byte in &io_data[..total] {
                if self.serial.claims(io.port) {
                    if let Some(emitted) = self.serial.write(io.port, byte) {
                        sink(emitted);
                    }
                } else if io.port == DEBUGCON_PORT {
                    sink(byte);
                } else {
                    self.unclaimed_io += 1;
                }
            }
        } else {
            for slot in &mut io_data[..total] {
                *slot = if self.serial.claims(io.port) {
                    self.serial.read(io.port)
                } else {
                    self.unclaimed_io += 1;
                    // Absent ISA device: the bus floats high.
                    0xFF
                };
            }
        }
        Outcome::Continue
    }
}

// ── Backends and the run loop ─────────────────────────────────────

/// One guest-entry provider. The real backend (in the binary)
/// issues `KVM_RUN` and marshals the `kvm_run` page; the mock
/// replays a script. `run` fills `run` and, for IO OUT, the
/// IO payload in `io_data`; after dispatch the loop calls
/// [`Backend::observe_io`] so the backend can copy IO IN data
/// back where the guest will read it. Errors are errno-shaped
/// (`-errno` from the ioctl, or a synthetic value from the
/// mock) and surface as [`ExitError::Backend`].
pub trait Backend {
    fn run(&mut self, run: &mut KvmRun, io_data: &mut [u8; IO_DATA_CAP]) -> Result<(), i32>;
    fn observe_io(&mut self, _io_data: &[u8; IO_DATA_CAP]) {}
}

/// What a finished [`run_loop`] reports.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RunReport {
    pub outcome: Outcome,
    pub exits: u64,
    pub hypercalls: u64,
}

/// Drive `backend` until a terminal outcome or the exit
/// budget. This is the whole VMM main loop; the binary is a
/// thin shell around it.
pub fn run_loop<B: Backend>(
    vmm: &mut Vmm,
    backend: &mut B,
    max_exits: u64,
    sink: &mut dyn FnMut(u8),
) -> RunReport {
    let mut run = KvmRun::default();
    let mut io_data = [0u8; IO_DATA_CAP];
    loop {
        if vmm.exits >= max_exits {
            return RunReport {
                outcome: Outcome::Error(ExitError::ExitBudgetExhausted { exits: vmm.exits }),
                exits: vmm.exits,
                hypercalls: vmm.hypercalls,
            };
        }
        if let Err(errno) = backend.run(&mut run, &mut io_data) {
            return RunReport {
                outcome: Outcome::Error(ExitError::Backend { errno }),
                exits: vmm.exits,
                hypercalls: vmm.hypercalls,
            };
        }
        let outcome = vmm.handle_exit(&run, &mut io_data, sink);
        backend.observe_io(&io_data);
        if outcome != Outcome::Continue {
            return RunReport {
                outcome,
                exits: vmm.exits,
                hypercalls: vmm.hypercalls,
            };
        }
    }
}

/// One scripted exit for [`MockBackend`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MockExit {
    /// IO OUT of `bytes` (1..=IO_DATA_CAP) to `port`, byte-wide.
    IoOut {
        port: u16,
        bytes: &'static [u8],
    },
    /// IO IN from `port`, `size` bytes × `count`.
    IoIn {
        port: u16,
        size: u8,
        count: u32,
    },
    Hypercall,
    Hlt,
    Shutdown,
    FailEntry {
        reason: u64,
        cpu: u32,
    },
    MmioWrite {
        phys_addr: u64,
        len: u32,
    },
    /// Any other raw exit reason, empty union.
    Raw(u32),
}

/// Scripted backend fixture-validating dispatch without
/// `/dev/kvm`. Running off the end of the script is a backend
/// error (`ENODATA`-shaped), never a fabricated HLT — a test
/// that forgets its terminal exit fails loudly.
#[derive(Debug)]
pub struct MockBackend {
    script: &'static [MockExit],
    next: usize,
    /// IO buffer as dispatch left it after the last exit, so
    /// tests can assert IO IN results.
    pub last_io: [u8; IO_DATA_CAP],
}

impl MockBackend {
    pub fn new(script: &'static [MockExit]) -> Self {
        Self {
            script,
            next: 0,
            last_io: [0; IO_DATA_CAP],
        }
    }
}

fn set_exit_bytes(run: &mut KvmRun, bytes: &[u8]) {
    run.exit = [0; 32];
    for (i, chunk) in bytes.chunks(8).enumerate() {
        let mut word = [0u8; 8];
        word[..chunk.len()].copy_from_slice(chunk);
        run.exit[i] = u64::from_le_bytes(word);
    }
}

impl Backend for MockBackend {
    fn run(&mut self, run: &mut KvmRun, io_data: &mut [u8; IO_DATA_CAP]) -> Result<(), i32> {
        let Some(exit) = self.script.get(self.next) else {
            return Err(61); // ENODATA: script exhausted
        };
        self.next += 1;
        *run = KvmRun::default();
        *io_data = [0; IO_DATA_CAP];
        match *exit {
            MockExit::IoOut { port, bytes } => {
                run.exit_reason = KVM_EXIT_IO;
                let mut union = [0u8; 16];
                union[0] = KVM_EXIT_IO_OUT;
                union[1] = 1;
                union[2..4].copy_from_slice(&port.to_le_bytes());
                union[4..8].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
                // data_offset as the real page would carry it:
                // right after the exit union (offset 288).
                union[8..16].copy_from_slice(&288u64.to_le_bytes());
                set_exit_bytes(run, &union);
                io_data[..bytes.len()].copy_from_slice(bytes);
            }
            MockExit::IoIn { port, size, count } => {
                run.exit_reason = KVM_EXIT_IO;
                let mut union = [0u8; 16];
                union[0] = KVM_EXIT_IO_IN;
                union[1] = size;
                union[2..4].copy_from_slice(&port.to_le_bytes());
                union[4..8].copy_from_slice(&count.to_le_bytes());
                union[8..16].copy_from_slice(&288u64.to_le_bytes());
                set_exit_bytes(run, &union);
            }
            MockExit::Hypercall => run.exit_reason = KVM_EXIT_HYPERCALL,
            MockExit::Hlt => run.exit_reason = KVM_EXIT_HLT,
            MockExit::Shutdown => run.exit_reason = KVM_EXIT_SHUTDOWN,
            MockExit::FailEntry { reason, cpu } => {
                run.exit_reason = KVM_EXIT_FAIL_ENTRY;
                let mut union = [0u8; 16];
                union[0..8].copy_from_slice(&reason.to_le_bytes());
                union[8..12].copy_from_slice(&cpu.to_le_bytes());
                set_exit_bytes(run, &union);
            }
            MockExit::MmioWrite { phys_addr, len } => {
                run.exit_reason = KVM_EXIT_MMIO;
                let mut union = [0u8; 24];
                union[0..8].copy_from_slice(&phys_addr.to_le_bytes());
                union[16..20].copy_from_slice(&len.to_le_bytes());
                union[20] = 1; // is_write
                set_exit_bytes(run, &union);
            }
            MockExit::Raw(reason) => run.exit_reason = reason,
        }
        Ok(())
    }

    fn observe_io(&mut self, io_data: &[u8; IO_DATA_CAP]) {
        self.last_io = *io_data;
    }
}

// ── Payload ───────────────────────────────────────────────────────

/// Why a payload did not load.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LoadError {
    Empty,
    /// `gpa + payload.len()` overflows or leaves guest RAM.
    OutOfBounds {
        gpa: u64,
        len: usize,
        ram_size: usize,
    },
}

/// Copy a flat payload binary into guest RAM at `gpa`. The
/// loader is deliberately not an ELF/bzImage loader: the P1
/// payload is position-dependent flat code entered at its load
/// address, and pretending otherwise would hide the entry
/// contract. Firmware/direct-kernel boot is P3.
pub fn load_payload(ram: &mut [u8], payload: &[u8], gpa: u64) -> Result<(), LoadError> {
    if payload.is_empty() {
        return Err(LoadError::Empty);
    }
    let start = usize::try_from(gpa).unwrap_or(usize::MAX);
    let end = start.checked_add(payload.len()).unwrap_or(usize::MAX);
    if end > ram.len() {
        return Err(LoadError::OutOfBounds {
            gpa,
            len: payload.len(),
            ram_size: ram.len(),
        });
    }
    ram[start..end].copy_from_slice(payload);
    Ok(())
}

/// Message the built-in payload prints.
pub const BUILTIN_PAYLOAD_MSG: &[u8] = b"narf-vmm: hello from guest\n";

/// Bytes [`builtin_payload`] needs for `msg`.
pub const fn builtin_payload_len(msg: &[u8]) -> usize {
    // mov edx, imm32 (5) + per byte mov al, imm8 / out dx, al
    // (2 + 1) + vmmcall (3) + hlt (1).
    5 + msg.len() * 3 + 3 + 1
}

/// Assemble the built-in payload into `out`, returning its
/// length: `mov edx, 0x3F8`, then per message byte
/// `mov al, imm8; out dx, al`, then the hypercall instruction
/// and `hlt`. The hypercall is AMD `VMMCALL` (`0F 01 D9`):
/// this payload targets the SVM backend, and `0F 01 C1` is
/// Intel `VMCALL`, a different encoding — on SVM it is not a
/// hypercall exit. A VMX payload variant would need `C1`.
/// The code is valid in 32-bit protected mode and in long mode,
/// matching [`payload_sregs`]. Returns `None` if `out` is
/// too small.
pub fn builtin_payload(out: &mut [u8], msg: &[u8]) -> Option<usize> {
    let len = builtin_payload_len(msg);
    if out.len() < len {
        return None;
    }
    let mut i = 0;
    out[i..i + 5].copy_from_slice(&[0xBA, 0xF8, 0x03, 0x00, 0x00]); // mov edx, 0x3F8
    i += 5;
    for &byte in msg {
        out[i..i + 3].copy_from_slice(&[0xB0, byte, 0xEE]); // mov al, imm8; out dx, al
        i += 3;
    }
    out[i..i + 3].copy_from_slice(&[0x0F, 0x01, 0xD9]); // vmmcall (AMD SVM)
    i += 3;
    out[i] = 0xF4; // hlt
    Some(len)
}

/// Initial GPRs for the payload: RIP at the load address,
/// RFLAGS with the architecturally-required bit 1 set, stack
/// at the top of guest RAM (payloads may push/call).
pub fn payload_regs() -> KvmRegs {
    KvmRegs {
        rip: PAYLOAD_LOAD_GPA,
        rsp: GUEST_RAM_SIZE as u64,
        rflags: 0x2,
        ..KvmRegs::default()
    }
}

fn flat_segment(selector: u16, type_: u8) -> KvmSegment {
    KvmSegment {
        base: 0,
        limit: 0xFFFF_FFFF,
        selector,
        type_,
        present: 1,
        dpl: 0,
        db: 1,
        s: 1,
        l: 0,
        g: 1,
        avl: 0,
        unusable: 0,
        padding: 0,
    }
}

/// Initial segment/control state: flat 32-bit protected mode,
/// paging off (`CR0.PE` only), no EFER long mode. This is the
/// least state that runs the payload on either vendor backend
/// (SVM guest state / VMX unrestricted guest) and satisfies
/// the #3544 sregs validation (PG without PE and LMA without
/// LME are the rejected shapes). A long-mode payload contract
/// (page tables in guest RAM, `CR3`, EFER LME/LMA) is a
/// follow-up once a backend executes; disclosed in the README.
pub fn payload_sregs() -> KvmSregs {
    // Segment types: code execute/read/accessed = 0xB, data
    // read/write/accessed = 0x3 (SDM descriptor type field).
    let code = flat_segment(0x08, 0xB);
    let data = flat_segment(0x10, 0x3);
    KvmSregs {
        cs: code,
        ds: data,
        es: data,
        fs: data,
        gs: data,
        ss: data,
        tr: KvmSegment {
            type_: 0xB, // busy 32-bit TSS
            present: 1,
            limit: 0x67,
            ..KvmSegment::default()
        },
        ldt: KvmSegment {
            unusable: 1,
            ..KvmSegment::default()
        },
        cr0: 1, // CR0.PE
        ..KvmSregs::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_script(script: &'static [MockExit]) -> (RunReport, [u8; 128], usize) {
        let mut vmm = Vmm::new();
        let mut backend = MockBackend::new(script);
        let mut out = [0u8; 128];
        let mut out_len = 0usize;
        let report = run_loop(&mut vmm, &mut backend, DEFAULT_MAX_EXITS, &mut |b| {
            out[out_len] = b;
            out_len += 1;
        });
        (report, out, out_len)
    }

    #[test]
    fn payload_shape_serial_hypercall_hlt() {
        // The exact P1 payload exit shape: serial IO out, one
        // hypercall exit, HLT.
        let (report, out, out_len) = run_script(&[
            MockExit::IoOut {
                port: SERIAL_BASE,
                bytes: b"hello\n",
            },
            MockExit::Hypercall,
            MockExit::Hlt,
        ]);
        assert_eq!(report.outcome, Outcome::Halted);
        assert_eq!(report.exits, 3);
        assert_eq!(report.hypercalls, 1);
        assert_eq!(&out[..out_len], b"hello\n");
    }

    #[test]
    fn serial_lsr_poll_and_rbr() {
        let mut vmm = Vmm::new();
        assert!(vmm.serial.push_rx(b'x'));
        let mut backend = MockBackend::new(&[
            MockExit::IoIn {
                port: SERIAL_BASE + REG_LSR,
                size: 1,
                count: 1,
            },
            MockExit::IoIn {
                port: SERIAL_BASE,
                size: 1,
                count: 1,
            },
            MockExit::Hlt,
        ]);
        let mut sink = |_| {};
        // Step manually to observe each IO IN result.
        let mut run = KvmRun::default();
        let mut io = [0u8; IO_DATA_CAP];
        backend.run(&mut run, &mut io).unwrap();
        assert_eq!(vmm.handle_exit(&run, &mut io, &mut sink), Outcome::Continue);
        assert_eq!(io[0], LSR_THRE | LSR_TEMT | LSR_DR);
        backend.run(&mut run, &mut io).unwrap();
        assert_eq!(vmm.handle_exit(&run, &mut io, &mut sink), Outcome::Continue);
        assert_eq!(io[0], b'x');
        // Queue drained: DR clear on the next LSR read.
        assert_eq!(vmm.serial.read(SERIAL_BASE + REG_LSR), LSR_THRE | LSR_TEMT);
    }

    #[test]
    fn serial_dlab_divisor_and_scratch() {
        let mut serial = Serial16550::new();
        serial.write(SERIAL_BASE + REG_LCR, LCR_DLAB | 0x03);
        // With DLAB set, offset 0/1 are DLL/DLM, not THR/IER:
        // nothing is emitted.
        assert_eq!(serial.write(SERIAL_BASE, 0x0C), None);
        assert_eq!(serial.write(SERIAL_BASE + 1, 0x00), None);
        assert_eq!(serial.read(SERIAL_BASE), 0x0C);
        assert_eq!(serial.read(SERIAL_BASE + 1), 0x00);
        serial.write(SERIAL_BASE + REG_LCR, 0x03);
        assert_eq!(serial.write(SERIAL_BASE, b'a'), Some(b'a'));
        serial.write(SERIAL_BASE + REG_SCR, 0x5A);
        assert_eq!(serial.read(SERIAL_BASE + REG_SCR), 0x5A);
        // IER stores; IIR reports no interrupt, FIFO bits follow FCR.
        serial.write(SERIAL_BASE + REG_IER_DLM, 0x01);
        assert_eq!(serial.read(SERIAL_BASE + REG_IER_DLM), 0x01);
        assert_eq!(serial.read(SERIAL_BASE + REG_IIR_FCR), IIR_NO_INTERRUPT);
        serial.write(SERIAL_BASE + REG_IIR_FCR, FCR_FIFO_ENABLE);
        assert_eq!(
            serial.read(SERIAL_BASE + REG_IIR_FCR),
            IIR_NO_INTERRUPT | IIR_FIFO_ENABLED
        );
    }

    #[test]
    fn unclaimed_io_floats_high_and_debugcon_emits() {
        let (report, out, out_len) = run_script(&[
            MockExit::IoIn {
                port: 0x80,
                size: 1,
                count: 1,
            },
            MockExit::IoOut {
                port: DEBUGCON_PORT,
                bytes: b"dbg",
            },
            MockExit::IoOut {
                port: 0x80,
                bytes: b"\x00",
            },
            MockExit::Hlt,
        ]);
        assert_eq!(report.outcome, Outcome::Halted);
        assert_eq!(&out[..out_len], b"dbg");
    }

    #[test]
    fn terminal_errors_are_loud() {
        let (report, _, _) = run_script(&[MockExit::FailEntry { reason: 7, cpu: 0 }]);
        assert_eq!(
            report.outcome,
            Outcome::Error(ExitError::FailEntry { reason: 7, cpu: 0 })
        );
        let (report, _, _) = run_script(&[MockExit::MmioWrite {
            phys_addr: 0xFED0_0000,
            len: 4,
        }]);
        assert_eq!(
            report.outcome,
            Outcome::Error(ExitError::UnclaimedMmio {
                phys_addr: 0xFED0_0000,
                is_write: true,
                len: 4
            })
        );
        let (report, _, _) = run_script(&[MockExit::Shutdown]);
        assert_eq!(report.outcome, Outcome::Shutdown);
        let (report, _, _) = run_script(&[MockExit::Raw(999)]);
        assert_eq!(
            report.outcome,
            Outcome::Error(ExitError::UnknownReason(999))
        );
        // Script without a terminal exit: backend error, not a
        // fabricated halt.
        let (report, _, _) = run_script(&[MockExit::Hypercall]);
        assert_eq!(
            report.outcome,
            Outcome::Error(ExitError::Backend { errno: 61 })
        );
    }

    #[test]
    fn exit_budget_bounds_a_spinning_guest() {
        let mut vmm = Vmm::new();
        let mut backend = MockBackend::new(&[MockExit::Hypercall; 8]);
        let report = run_loop(&mut vmm, &mut backend, 3, &mut |_| {});
        assert_eq!(
            report.outcome,
            Outcome::Error(ExitError::ExitBudgetExhausted { exits: 3 })
        );
    }

    #[test]
    fn malformed_io_rejected() {
        let mut vmm = Vmm::new();
        let mut run = KvmRun::default();
        run.exit_reason = KVM_EXIT_IO;
        let mut union = [0u8; 16];
        union[0] = KVM_EXIT_IO_OUT;
        union[1] = 3; // not a legal access size
        union[2..4].copy_from_slice(&SERIAL_BASE.to_le_bytes());
        union[4..8].copy_from_slice(&1u32.to_le_bytes());
        set_exit_bytes(&mut run, &union);
        let mut io = [0u8; IO_DATA_CAP];
        assert_eq!(
            vmm.handle_exit(&run, &mut io, &mut |_| {}),
            Outcome::Error(ExitError::MalformedIo {
                direction: KVM_EXIT_IO_OUT,
                size: 3,
                count: 1
            })
        );
    }

    #[test]
    fn payload_loader_bounds() {
        let mut ram = [0u8; 8192];
        assert_eq!(
            load_payload(&mut ram, b"", PAYLOAD_LOAD_GPA),
            Err(LoadError::Empty)
        );
        load_payload(&mut ram, b"\xF4", PAYLOAD_LOAD_GPA).unwrap();
        assert_eq!(ram[PAYLOAD_LOAD_GPA as usize], 0xF4);
        assert!(matches!(
            load_payload(&mut ram, &[0u8; 16], 8184),
            Err(LoadError::OutOfBounds { .. })
        ));
        assert!(matches!(
            load_payload(&mut ram, b"\xF4", u64::MAX),
            Err(LoadError::OutOfBounds { .. })
        ));
    }

    #[test]
    fn builtin_payload_encoding() {
        let mut buf = [0u8; 256];
        let len = builtin_payload(&mut buf, b"Hi").unwrap();
        assert_eq!(len, builtin_payload_len(b"Hi"));
        assert_eq!(
            &buf[..len],
            &[
                0xBA, 0xF8, 0x03, 0x00, 0x00, // mov edx, 0x3F8
                0xB0, b'H', 0xEE, // mov al, 'H'; out dx, al
                0xB0, b'i', 0xEE, // mov al, 'i'; out dx, al
                0x0F, 0x01, 0xD9, // vmmcall (AMD SVM; VMCALL is 0F 01 C1)
                0xF4, // hlt
            ]
        );
        assert_eq!(builtin_payload(&mut buf[..4], b"Hi"), None);
        // And it loads at the entry GPA.
        let mut ram = [0u8; GUEST_RAM_SIZE];
        let msg_len = builtin_payload(&mut buf, BUILTIN_PAYLOAD_MSG).unwrap();
        load_payload(&mut ram, &buf[..msg_len], PAYLOAD_LOAD_GPA).unwrap();
        assert_eq!(payload_regs().rip, PAYLOAD_LOAD_GPA);
        assert_eq!(payload_sregs().cr0, 1);
        assert_eq!(payload_sregs().cs.l, 0);
    }

    #[test]
    fn rx_overrun_counted() {
        let mut serial = Serial16550::new();
        for _ in 0..SERIAL_RX_CAP {
            assert!(serial.push_rx(1));
        }
        assert!(!serial.push_rx(2));
        assert_eq!(serial.rx_overruns, 1);
    }
}
