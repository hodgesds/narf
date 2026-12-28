// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for the registers of the CPPC: in memory, in a PCC subspace with a
//! platform that answers, and in fixed hardware.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_acpi::{PccGas, PccReg, PccSubspace};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;
use crate::pcc::PccIo;

/// Memory with the registers of a CPU, from [`Memory::BASE`] on.
pub(crate) struct Memory(Box<[AtomicU64; 8]>);

impl Memory {
    pub(crate) const BASE: u64 = 0x1000;

    pub(crate) fn new() -> Self {
        Self(Box::new([const { AtomicU64::new(0) }; 8]))
    }

    pub(crate) fn map(&self, address: u64, bytes: u64) -> Option<u64> {
        let offset = address.checked_sub(Self::BASE)?;
        let inside = bytes != 0 && offset + bytes <= 64;
        inside.then(|| self.0.as_ptr() as u64 + offset)
    }

    pub(crate) fn word(&self, at: usize) -> &AtomicU64 {
        &self.0[at]
    }
}

/// A register of `width` bits at bit `offset`, read `size` bits at once.
pub(crate) fn in_memory(offset: u64, size: u32, width: u8, bit: u8) -> Option<CpcEntry> {
    Some(CpcEntry::Register(CpcReg {
        space_id: SPACE_SYSTEM_MEMORY,
        bit_width: width,
        bit_offset: bit,
        access_width: (size / 8).trailing_zeros() as u8 + 1,
        address: Memory::BASE + offset,
    }))
}

pub(crate) fn number(value: u64) -> Option<CpcEntry> {
    Some(CpcEntry::Integer(value))
}

pub(crate) fn cpc(registers: &[(usize, Option<CpcEntry>)]) -> Cpc {
    let mut cpc = Cpc {
        revision: 3,
        regs: [None; CPC_REGS],
    };
    for &(at, entry) in registers {
        cpc.regs[at] = entry;
    }
    cpc
}

/// The activity monitors of a CPU: its number and 1000 times as much, with bits on
/// both sides that do not belong to the register.
fn monitors(cpu: u32, reg: &CpcReg) -> Result<u64, CppcError> {
    let count = match reg.address {
        0 => u64::from(cpu),
        1 => u64::from(cpu) * 1000,
        _ => return Err(CppcError::Unsupported),
    };
    Ok((count << 4) | 0xf | (1 << 60))
}

fn fixed(address: u64) -> Option<CpcEntry> {
    Some(CpcEntry::Register(CpcReg {
        space_id: SPACE_FFH,
        bit_width: 32,
        bit_offset: 4,
        access_width: 4,
        address,
    }))
}

/// `cpc_read` and `cpc_write` in memory and in fixed hardware.
fn smoke_cppc_registers_in_memory() -> TestResult {
    let memory = Memory::new();
    let registers = cpc(&[
        (HIGHEST_PERF, number(300)),
        (NOMINAL_PERF, number(200)),
        (LOW_NON_LINEAR_PERF, number(100)),
        (LOWEST_PERF, in_memory(8, 16, 16, 0)),
        // A byte in the middle of a word.
        (DESIRED_PERF, in_memory(0, 32, 8, 8)),
        (DELIVERED_CTR, fixed(0)),
        (REFERENCE_CTR, fixed(1)),
        (AUTO_ACT_WINDOW, in_memory(16, 32, 32, 0)),
        (ENERGY_PERF, in_memory(24, 8, 8, 0)),
    ]);
    let places = Places {
        map: &|address, bytes| memory.map(address, bytes),
        subspace: &|_| None,
        fixed: Some(monitors),
    };
    let new = |cpc, places| CpuCpc::new(7, cpc, Psd::default(), 0, places);
    let Some(cpu) = new(registers, &places) else {
        return TestResult::Fail("a good _CPC is refused");
    };
    memory.word(1).store(50, Ordering::Relaxed);
    let caps = cpu.caps().unwrap_or_default();
    if (caps.highest_perf, caps.lowest_perf, caps.reference_perf) != (300, 50, 200) {
        return TestResult::Fail("the capabilities are misread");
    }
    memory
        .word(0)
        .store(0x1122_3344_5566_7788, Ordering::Relaxed);
    if cpu.set_desired(0x1ab).is_err()
        || memory.word(0).load(Ordering::Relaxed) != 0x1122_3344_5566_ab88
        || cpu.desired() != Ok(0xab)
    {
        return TestResult::Fail("a write changes what is beside the register");
    }
    if !cpu.allows_fast_switch() || cpu.transition_latency_ns() != Some(0) {
        return TestResult::Fail("a register in memory cannot be set at once");
    }
    let expected = Feedback {
        reference: 7000,
        delivered: 7,
        // The nominal performance, and counters that never wrap.
        reference_perf: 200,
        wraparound_time: u64::MAX,
    };
    if cpu.feedback() != Ok(expected) || cpu.feedback_is_in_pcc() {
        return TestResult::Fail("the counters are misread");
    }
    if cpu.set(DELIVERED_CTR, 1) != Err(CppcError::Unsupported)
        || cpu.autonomous() != Err(CppcError::Unsupported)
        || cpu.set_autonomous(true) != Err(CppcError::Unsupported)
    {
        return TestResult::Fail("a register that is not there or read-only is written");
    }
    // `cppc_set_auto_act_window`: three digits at most, rounded down.
    let windows = [
        (0, 0, 0),
        (127, 127, 127),
        (129, 127, 127),
        (130, (1 << 7) + 13, 130),
        (1299, (1 << 7) + 127, 1270),
        (1_270_000_000, (7 << 7) + 127, 1_270_000_000),
    ];
    for (us, register, shown) in windows {
        if cpu.set_activity_window(us).is_err()
            || memory.word(2).load(Ordering::Relaxed) != register
            || cpu.activity_window() != Ok(shown)
        {
            return TestResult::Fail("the activity window is not Linux's");
        }
    }
    if cpu.set_activity_window(1_270_000_001) != Err(CppcError::Invalid)
        || cpu.set_energy_preference(256) != Err(CppcError::Invalid)
        || cpu.set_energy_preference(255).is_err()
        || cpu.energy_preference() != Ok(255)
    {
        return TestResult::Fail("a value that is out of range is taken");
    }

    // What the CPU cannot reach makes the whole `_CPC` useless.
    let without_monitors = Places {
        fixed: None,
        ..places
    };
    let outside = cpc(&[(DESIRED_PERF, in_memory(4096, 32, 32, 0))]);
    let port = CpcReg {
        space_id: 1,
        bit_width: 32,
        bit_offset: 0,
        access_width: 3,
        address: 0x80,
    };
    let port = cpc(&[(DESIRED_PERF, Some(CpcEntry::Register(port)))]);
    if new(registers, &without_monitors).is_some()
        || new(outside, &places).is_some()
        || new(port, &places).is_some()
    {
        return TestResult::Fail("a register that cannot be reached is taken");
    }
    TestResult::Pass
}
kernel_test_in!("power/cppc_acpi", smoke_cppc_registers_in_memory);

const DOORBELL: u64 = 0x100;
const COMPLETE: u64 = 0x120;
const ERROR: u64 = 0x140;

/// What the platform does with a command.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Works,
    Fails,
    /// It does not end.
    Sleeps,
}

struct State {
    kind: u8,
    mode: Mode,
    shmem: Vec<u8>,
    complete: u64,
    error: u64,
    commands: Vec<u32>,
    /// What the CPU was asked for.
    desired: u32,
}

impl State {
    fn word(&self, at: usize) -> u32 {
        let bytes = self.shmem.get(at..at + 4).and_then(|b| b.first_chunk());
        bytes.map_or(0, |&bytes| u32::from_le_bytes(bytes))
    }

    /// Where the space with the registers begins.
    fn space(&self) -> usize {
        if self.kind == 3 {
            16
        } else {
            8
        }
    }

    /// The end of a command, in the status or in a register.
    fn end(&mut self) {
        let failed = self.mode == Mode::Fails;
        if self.kind == 3 {
            self.complete = 1;
            self.error = if failed { 4 } else { 0 };
        } else {
            self.shmem[6] = if failed { 0b101 } else { 0b001 };
        }
    }

    fn doorbell(&mut self) {
        let command = match self.kind {
            3 => self.word(12),
            _ => self.word(4) & 0xffff,
        };
        self.commands.push(command);
        let space = self.space();
        if command == 0 {
            let caps = [300u32, 200, 100, 50];
            for (at, cap) in caps.into_iter().enumerate() {
                let at = space + 4 * at;
                self.shmem[at..at + 4].copy_from_slice(&cap.to_le_bytes());
            }
        } else if self.mode == Mode::Works {
            self.desired = self.word(space + 16);
        }
        if self.mode != Mode::Sleeps {
            self.end();
        }
    }
}

struct Platform(Arc<IrqSafeSpinLock<State>>);

impl PccIo for Platform {
    fn read_shmem(&self, offset: usize, out: &mut [u8]) {
        out.copy_from_slice(&self.0.lock().shmem[offset..offset + out.len()]);
    }

    fn write_shmem(&self, offset: usize, data: &[u8]) {
        self.0.lock().shmem[offset..offset + data.len()].copy_from_slice(data);
    }

    fn read_reg(&self, gas: &PccGas) -> Option<u64> {
        let state = self.0.lock();
        Some(match gas.address {
            COMPLETE => state.complete,
            ERROR => state.error,
            _ => 0,
        })
    }

    fn write_reg(&self, gas: &PccGas, value: u64) -> Option<()> {
        let mut state = self.0.lock();
        match gas.address {
            DOORBELL => state.doorbell(),
            COMPLETE => state.complete = value,
            ERROR => state.error = value,
            _ => {}
        }
        Some(())
    }
}

/// A subspace of type `kind` with number 5, and its platform.
fn subspace(kind: u8, rate: u32) -> (Option<Arc<Subspace>>, Arc<IrqSafeSpinLock<State>>) {
    let state = Arc::new(IrqSafeSpinLock::new(State {
        kind,
        mode: Mode::Works,
        shmem: vec![0; 64],
        complete: 1,
        error: 0,
        commands: Vec::new(),
        desired: 0,
    }));
    let register = |address, preserve, set, status| PccReg {
        gas: PccGas {
            space_id: 0,
            bit_width: 32,
            bit_offset: 0,
            access_size: 3,
            address,
        },
        preserve,
        set,
        status,
    };
    let mut sub = PccSubspace {
        kind,
        shmem_base: 0x1000,
        shmem_length: 64,
        doorbell: register(DOORBELL, 0, 1, 0),
        latency_us: 2,
        max_access_rate: rate,
        min_turnaround_us: 40,
        ..PccSubspace::default()
    };
    if kind >= 3 {
        sub.cmd_complete = register(COMPLETE, 0, 0, 1);
        sub.cmd_update = register(COMPLETE, !1, 0, 0);
        sub.error_status = register(ERROR, !4, 0, 4);
    }
    let channel = PccChannel::new(sub, Box::new(Platform(state.clone())));
    (Subspace::new(5, Arc::new(channel)), state)
}

fn in_pcc(offset: u64) -> Option<CpcEntry> {
    Some(CpcEntry::Register(CpcReg {
        space_id: SPACE_PLATFORM_COMM,
        bit_width: 32,
        bit_offset: 0,
        // The number of the subspace.
        access_width: 5,
        address: offset,
    }))
}

/// `send_pcc_cmd`, `cppc_set_perf` and `cppc_get_perf_caps` for registers in a
/// PCC subspace.
fn smoke_cppc_registers_in_pcc() -> TestResult {
    let registers = cpc(&[
        (HIGHEST_PERF, in_pcc(0)),
        (NOMINAL_PERF, in_pcc(4)),
        (LOW_NON_LINEAR_PERF, in_pcc(8)),
        (LOWEST_PERF, in_pcc(12)),
        (DESIRED_PERF, in_pcc(16)),
    ]);
    let new = |cpc: Cpc, subspace: Option<Arc<Subspace>>| {
        let places = Places {
            map: &|_, _| None,
            subspace: &|id| subspace.clone().filter(|_| id == 5),
            fixed: None,
        };
        CpuCpc::new(0, cpc, Psd::default(), 0, &places)
    };
    for kind in [0, 2, 3] {
        let (subspace, state) = subspace(kind, 0);
        let Some(cpu) = new(registers, subspace) else {
            return TestResult::Fail("a _CPC in a PCC subspace is refused");
        };
        let caps = cpu.caps().unwrap_or_default();
        if (caps.highest_perf, caps.nominal_perf, caps.lowest_perf) != (300, 200, 50)
            || state.lock().commands != [0]
        {
            return TestResult::Fail("the platform is not asked for its values once");
        }
        if cpu.set_desired(150).is_err()
            || state.lock().desired != 150
            || state.lock().commands != [0, 1]
        {
            return TestResult::Fail("the platform does not learn of a new value");
        }
        state.lock().mode = Mode::Fails;
        if cpu.set_desired(170) != Err(CppcError::Io) || cpu.caps() != Err(CppcError::Io) {
            return TestResult::Fail("a command that failed counts");
        }
        state.lock().mode = Mode::Works;
        if cpu.set_desired(180).is_err() || state.lock().desired != 180 {
            return TestResult::Fail("an error stays");
        }
        // One that takes too long is waited for before the space is used again.
        state.lock().mode = Mode::Sleeps;
        let count = state.lock().commands.len();
        if cpu.set_desired(190) != Err(CppcError::Io)
            || cpu.set_desired(200) != Err(CppcError::Io)
            || state.lock().commands.len() != count + 1
        {
            return TestResult::Fail("a command is sent though another one goes on");
        }
        state.lock().mode = Mode::Works;
        state.lock().end();
        if cpu.set_desired(200).is_err() || state.lock().desired != 200 {
            return TestResult::Fail("the space is not used again after a timeout");
        }
        // The turnaround is longer than the nominal latency.
        if cpu.allows_fast_switch() || cpu.transition_latency_ns() != Some(40_000) {
            return TestResult::Fail("the latency is not that of the subspace");
        }
    }

    // `pcc_mpar`: so many commands a minute.
    let (limited, state) = subspace(0, 2);
    let Some(cpu) = new(registers, limited) else {
        return TestResult::Fail("a _CPC in a PCC subspace is refused");
    };
    let outcomes = [cpu.caps().is_ok(), cpu.caps().is_ok(), cpu.caps().is_ok()];
    if outcomes != [true, true, false] || state.lock().commands.len() != 2 {
        return TestResult::Fail("the platform gets more commands than it takes");
    }
    // 60 s / 600, and that of 2 a minute is too long for the number.
    let (often, _) = subspace(1, 600);
    let latency = new(registers, often).and_then(|cpu| cpu.transition_latency_ns());
    if latency != Some(99_999_960) || cpu.transition_latency_ns() != Some(u32::MAX) {
        return TestResult::Fail("the rate limit is not a latency");
    }

    // A type 4 is for the platform's messages, and one CPU has one subspace.
    if subspace(4, 0).0.is_some() {
        return TestResult::Fail("a subspace of the platform takes our commands");
    }
    let mut mixed = registers;
    if let Some(CpcEntry::Register(reg)) = &mut mixed.regs[DESIRED_PERF] {
        reg.access_width = 6;
    }
    if new(mixed, subspace(0, 0).0).is_some() {
        return TestResult::Fail("registers in two subspaces are taken");
    }
    TestResult::Pass
}
kernel_test_in!("power/cppc_acpi", smoke_cppc_registers_in_pcc);
