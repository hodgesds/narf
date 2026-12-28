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

/// A `_CPC` of revision 3 with these registers. The others that every CPU has are 0.
pub(crate) fn cpc(registers: &[(usize, Option<CpcEntry>)]) -> Cpc {
    let needed = |at: usize| (at <= NOMINAL_FREQ && OPTIONAL & (1 << at) == 0).then_some(0);
    let mut cpc = Cpc {
        revision: 3,
        regs: core::array::from_fn(|at| needed(at).and_then(number)),
    };
    for &(at, entry) in registers {
        cpc.regs[at] = entry;
    }
    cpc
}

/// The activity monitors of a CPU: its number and 1000 times as much, with bits on
/// both sides that do not belong to the register.
fn monitors(cpu: u32) -> Result<[u64; 2], CppcError> {
    let counts = [u64::from(cpu), u64::from(cpu) * 1000];
    Ok(counts.map(|count| (count << 4) | 0xf | (1 << 60)))
}

fn monitor(cpu: u32, address: u64) -> Result<u64, CppcError> {
    let count = monitors(cpu)?.get(address as usize).copied();
    count.ok_or(CppcError::Unsupported)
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

/// A register in an I/O port.
fn port() -> Option<CpcEntry> {
    Some(CpcEntry::Register(CpcReg {
        space_id: 1,
        bit_width: 32,
        bit_offset: 0,
        access_width: 3,
        address: 0x80,
    }))
}

fn ask(cpu: &CpuCpc, desired: u64) -> Result<(), CppcError> {
    cpu.set_controls(&Controls {
        desired,
        ..Controls::default()
    })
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
    let new = |cpc, fixed| {
        let places = Places {
            map: &|address, bytes| memory.map(address, bytes),
            subspace: &|_| None,
            fixed,
            taken: &Taken::default(),
        };
        CpuCpc::new(7, cpc, Psd::default(), 0, &places)
    };
    let counters = Some(Fixed {
        read: monitor,
        read_both: monitors,
    });
    let Some(cpu) = new(registers, counters) else {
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
    if ask(&cpu, 0x1ab).is_err()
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
        // They never wrap.
        wraparound_time: u64::MAX,
    };
    if cpu.feedback() != Ok(expected) || cpu.feedback_is_in_pcc() {
        return TestResult::Fail("the counters are misread");
    }
    if cpu.set(DELIVERED_CTR, 1) != Err(CppcError::Unsupported)
        || cpu.autonomous() != Err(CppcError::Unsupported)
        || cpu.set_autonomous(true) != Err(CppcError::Unsupported)
        || cpu.enable(true) != Err(CppcError::Unsupported)
        || cpu.limited() != Err(CppcError::Unsupported)
        || cpu.controls() != Ok(Controls::default())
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

    // Since revision 4 nobody can read what a CPU is asked for. One that always chooses
    // its performance itself can be told to, but not to stop.
    let mut later = registers;
    later.revision = 4;
    later.regs[AUTO_SEL_ENABLE] = number(1);
    let Some(later) = new(later, counters) else {
        return TestResult::Fail("a _CPC of revision 4 is refused");
    };
    if later.desired() != Err(CppcError::Unsupported)
        || later.autonomous() != Ok(true)
        || later.set_autonomous(true).is_err()
        || later.set_autonomous(false) != Err(CppcError::Unsupported)
    {
        return TestResult::Fail("a _CPC of revision 4 is not used as in Linux");
    }

    // What the CPU needs and cannot reach makes the whole `_CPC` useless.
    let outside = cpc(&[(DESIRED_PERF, in_memory(4096, 32, 32, 0))]);
    let port = cpc(&[(DESIRED_PERF, port())]);
    if new(registers, None).is_some()
        || new(outside, counters).is_some()
        || new(port, counters).is_some()
    {
        return TestResult::Fail("a register that cannot be reached is taken");
    }
    TestResult::Pass
}
kernel_test_in!("power/cppc_acpi", smoke_cppc_registers_in_memory);

/// `cpc_resolve_unsupported`, `cpc_validate_required_controls`,
/// `cpc_validate_bound_controls` and `cpc_validate_sysmem_pair`: which registers a CPU
/// can do without, and which are in each other's way.
fn smoke_cppc_registers_that_clash() -> TestResult {
    /// What becomes of the `_CPC`s of some CPUs.
    fn all<const N: usize>(cpcs: [&[(usize, Option<CpcEntry>)]; N]) -> [Option<CpuCpc>; N] {
        let taken = Taken::default();
        let places = Places {
            map: &|address, _| Some(address),
            subspace: &|_| None,
            fixed: None,
            taken: &taken,
        };
        let mut cpu = 0;
        cpcs.map(|registers| {
            cpu += 1;
            CpuCpc::new(cpu, cpc(registers), Psd::default(), 0, &places)
        })
    }
    let desired = (DESIRED_PERF, in_memory(0, 32, 32, 0));
    let low_byte = (DESIRED_PERF, in_memory(0, 32, 8, 0));
    let elsewhere = (DESIRED_PERF, in_memory(8, 32, 32, 0));
    let next_byte = (ENERGY_PERF, in_memory(0, 32, 8, 8));
    let limited = (PERF_LIMITED, in_memory(0, 32, 2, 0));
    let min = (MIN_PERF, in_memory(16, 32, 32, 0));
    let max = (MAX_PERF, in_memory(20, 32, 32, 0));
    let crooked = in_memory(2, 32, 32, 0);

    let good: [&[(usize, Option<CpcEntry>)]; 4] = [
        &[desired, min, max],
        // Two parts of a word, which one lock is for.
        &[low_byte, next_byte],
        // The next CPU has the same register.
        &[elsewhere, (AUTO_ACT_WINDOW, crooked), (ENERGY_PERF, port())],
        &[elsewhere, limited, next_byte],
    ];
    let bad: [&[(usize, Option<CpcEntry>)]; 7] = [
        // Nothing to ask for a performance with, and one limit without the other.
        &[],
        &[(DESIRED_PERF, crooked)],
        &[desired, min],
        &[desired, (LOWEST_PERF, crooked)],
        // A switch that is there has to work, though a CPU need not have it.
        &[desired, (AUTO_SEL_ENABLE, crooked)],
        // Two registers in one word, and one beside bits that the platform sets.
        &[desired, next_byte],
        &[(DESIRED_PERF, in_memory(0, 32, 8, 8)), limited],
    ];
    if good.iter().any(|&registers| all([registers])[0].is_none()) {
        return TestResult::Fail("a _CPC that Linux takes is refused");
    }
    if bad.iter().any(|&registers| all([registers])[0].is_some()) {
        return TestResult::Fail("a _CPC that Linux refuses is taken");
    }
    // An optional register that is out of reach, or in the way, counts as not there.
    let without = |registers, at| {
        let [cpu] = all([registers]);
        cpu.is_some_and(|cpu| cpu.get(at) == Err(CppcError::Unsupported))
    };
    if !without(good[2], AUTO_ACT_WINDOW)
        || !without(good[2], ENERGY_PERF)
        || !without(good[3], ENERGY_PERF)
    {
        return TestResult::Fail("a register that is of no use is used");
    }
    // Several CPUs: one register for both, or two parts of a word with a lock each.
    let same = all([good[2], good[2]]);
    let apart = all([&[low_byte], &[elsewhere, next_byte]]);
    if same.iter().any(Option::is_none) || apart.map(|cpu| cpu.is_some()) != [true, false] {
        return TestResult::Fail("the registers of two CPUs are not compared as in Linux");
    }
    TestResult::Pass
}
kernel_test_in!("power/cppc_acpi", smoke_cppc_registers_that_clash);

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
            taken: &Taken::default(),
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
        if ask(&cpu, 150).is_err() || state.lock().desired != 150 || state.lock().commands != [0, 1]
        {
            return TestResult::Fail("the platform does not learn of a new value");
        }
        state.lock().mode = Mode::Fails;
        if ask(&cpu, 170) != Err(CppcError::Io) || cpu.caps() != Err(CppcError::Io) {
            return TestResult::Fail("a command that failed counts");
        }
        state.lock().mode = Mode::Works;
        if ask(&cpu, 180).is_err() || state.lock().desired != 180 {
            return TestResult::Fail("an error stays");
        }
        // One that takes too long is waited for before the space is used again.
        state.lock().mode = Mode::Sleeps;
        let count = state.lock().commands.len();
        if ask(&cpu, 190) != Err(CppcError::Io)
            || ask(&cpu, 200) != Err(CppcError::Io)
            || state.lock().commands.len() != count + 1
        {
            return TestResult::Fail("a command is sent though another one goes on");
        }
        state.lock().mode = Mode::Works;
        state.lock().end();
        if ask(&cpu, 200).is_err() || state.lock().desired != 200 {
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
    // `cpc_validate_pcc_bounds`: the region has 64 bytes.
    let mut long = registers;
    long.regs[ENERGY_PERF] = in_pcc(56);
    let energy = new(long, subspace(0, 0).0).map(|cpu| cpu.energy_preference());
    long.regs[DESIRED_PERF] = in_pcc(56);
    if energy != Some(Err(CppcError::Unsupported)) || new(long, subspace(0, 0).0).is_some() {
        return TestResult::Fail("a register outside of the subspace is used");
    }
    TestResult::Pass
}
kernel_test_in!("power/cppc_acpi", smoke_cppc_registers_in_pcc);

/// `cppc_set_perf` with registers in memory and in a PCC subspace.
fn smoke_cppc_controls_in_two_places() -> TestResult {
    let memory = Memory::new();
    let (subspace, state) = subspace(0, 0);
    let registers = cpc(&[
        (DESIRED_PERF, in_memory(0, 32, 32, 0)),
        (MIN_PERF, in_pcc(20)),
        (MAX_PERF, in_pcc(24)),
    ]);
    let places = Places {
        map: &|address, bytes| memory.map(address, bytes),
        subspace: &|_| subspace.clone(),
        fixed: None,
        taken: &Taken::default(),
    };
    let Some(cpu) = CpuCpc::new(0, registers, Psd::default(), 0, &places) else {
        return TestResult::Fail("registers in two places are refused");
    };
    let wanted = Controls {
        desired: 150,
        min: Some(60),
        max: Some(250),
        autonomous: false,
    };
    // That takes a command, which the scheduler cannot wait for.
    if cpu.allows_fast_switch() || cpu.set_controls(&wanted).is_err() {
        return TestResult::Fail("the CPU is not asked for its performance");
    }
    let limits = [8 + 20, 8 + 24].map(|at| state.lock().word(at));
    if memory.word(0).load(Ordering::Relaxed) != 150
        || limits != [60, 250]
        || state.lock().commands != [1]
    {
        return TestResult::Fail("not every register gets its value with one command");
    }
    let known = cpu.controls().map(|of| (of.min, of.max));
    if known != Ok((Some(60), Some(250))) {
        return TestResult::Fail("the limits are not read back");
    }
    // A minimum that nobody gives stays, and a maximum of 0 is none.
    let _ = cpu.set_controls(&Controls {
        min: None,
        max: Some(0),
        ..wanted
    });
    let limits = [8 + 20, 8 + 24].map(|at| state.lock().word(at));
    if limits != [60, 250] {
        return TestResult::Fail("a limit changes that nobody gave");
    }
    TestResult::Pass
}
kernel_test_in!("power/cppc_acpi", smoke_cppc_controls_in_two_places);
