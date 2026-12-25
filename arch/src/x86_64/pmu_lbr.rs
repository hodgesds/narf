// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - arch/x86/events/amd/lbr.c (GPL-2.0)
// - arch/x86/events/utils.c (GPL-2.0)
// - arch/x86/events/perf_event.h (GPL-2.0)
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-24. The setup, reading and filters of the branch
// records (amd_pmu_lbr_setup_filter, amd_pmu_lbr_read, amd_pmu_lbr_filter) and
// the classes of branches (get_branch_type, common_branch_type) are adapted
// from those files.

//! AMD Last Branch Record version 2 (Zen 4 on): the last taken branches, for
//! `PERF_SAMPLE_BRANCH_STACK`.
//!
//! The records run while a sampling counter of the CPU has an event that wants
//! them. The PMU freezes them at an overflow, and the overflow interrupt reads
//! them before it lets the counters go on. They hold addresses without a word
//! of whose, so a task switch clears them. What the hardware filter cannot tell
//! apart, and the kind of a branch, comes from the branch instruction, which
//! the caller reads.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use narf_lib::percpu::{current_cpu, MAX_CPUS};

use super::insn_len::Instruction;
use super::pmu::{PmuError, MSR_AMD64_PERF_CNTR_GLOBAL_STATUS_CLR};
use super::pmu_events::PmuModel;
use super::pmu_extra::{cpuid_or_zero, read_msr, write_msr};

const MSR_IA32_DEBUGCTLMSR: u32 = 0x0000_01d9;
const DEBUGCTLMSR_FREEZE_LBRS_ON_PMI: u64 = 1 << 11;
/// In the overflow status: the records stand still until it is cleared.
const GLOBAL_STATUS_LBRS_FROZEN: u64 = 1 << 58;
const MSR_AMD64_LBR_SELECT: u32 = 0xc000_010e;
const MSR_AMD_DBG_EXTN_CFG: u32 = 0xc000_010f;
const DBG_EXTN_CFG_LBRV2EN: u64 = 1 << 6;
/// The from address of record 0; its to address is the next register, and
/// record 1 comes after that.
const MSR_AMD_SAMP_BR_FROM: u32 = 0xc001_0300;

/// The most records that are read.
pub const MAX_BRANCHES: usize = 16;

/// `LBR_SELECT_*`: what the hardware leaves out, a bit each.
const LBR_SELECT_MASK: u32 = 0x1ff;
const LBR_KERNEL: u32 = 1 << 0;
const LBR_USER: u32 = 1 << 1;
const LBR_JCC: u32 = 1 << 2;
const LBR_REL_CALL: u32 = 1 << 3;
const LBR_IND_CALL: u32 = 1 << 4;
const LBR_RETURN: u32 = 1 << 5;
const LBR_IND_JMP: u32 = 1 << 6;
const LBR_REL_JMP: u32 = 1 << 7;
const LBR_FAR: u32 = 1 << 8;
const LBR_ANY: u32 =
    LBR_JCC | LBR_REL_CALL | LBR_IND_CALL | LBR_RETURN | LBR_REL_JMP | LBR_IND_JMP | LBR_FAR;

/// `X86_BR_*`: the kinds of branches that the software filter knows, a bit each.
const BR_NONE: u32 = 0;
const BR_USER: u32 = 1 << 0;
const BR_KERNEL: u32 = 1 << 1;
const BR_CALL: u32 = 1 << 2;
const BR_RET: u32 = 1 << 3;
const BR_SYSCALL: u32 = 1 << 4;
const BR_SYSRET: u32 = 1 << 5;
const BR_INT: u32 = 1 << 6;
const BR_IRET: u32 = 1 << 7;
const BR_JCC: u32 = 1 << 8;
const BR_JMP: u32 = 1 << 9;
const BR_IRQ: u32 = 1 << 10;
const BR_IND_CALL: u32 = 1 << 11;
const BR_ABORT: u32 = 1 << 12;
const BR_ZERO_CALL: u32 = 1 << 15;
const BR_IND_JMP: u32 = 1 << 17;
const BR_TYPE_SAVE: u32 = 1 << 18;
const BR_ANY: u32 = BR_CALL
    | BR_RET
    | BR_SYSCALL
    | BR_SYSRET
    | BR_INT
    | BR_IRET
    | BR_JCC
    | BR_JMP
    | BR_IRQ
    | BR_ABORT
    | BR_IND_CALL
    | BR_IND_JMP
    | BR_ZERO_CALL;
const BR_ALL: u32 = BR_USER | BR_KERNEL | BR_ANY;
const BR_ANY_CALL: u32 = BR_CALL | BR_IND_CALL | BR_ZERO_CALL | BR_SYSCALL | BR_IRQ | BR_INT;

/// `perf_branch_entry`'s flags word.
const ENTRY_MISPREDICTED: u64 = 1 << 0;
const ENTRY_PREDICTED: u64 = 1 << 1;
const ENTRY_TYPE_SHIFT: u32 = 20;
const ENTRY_SPEC_SHIFT: u32 = 24;

/// `struct perf_branch_entry`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct BranchEntry {
    pub from: u64,
    pub to: u64,
    pub flags: u64,
}

/// The branches of one overflow, the last taken one first.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BranchStack {
    entries: [BranchEntry; MAX_BRANCHES],
    len: usize,
}

impl BranchStack {
    const EMPTY: Self = Self {
        entries: [BranchEntry {
            from: 0,
            to: 0,
            flags: 0,
        }; MAX_BRANCHES],
        len: 0,
    };

    pub fn entries(&self) -> &[BranchEntry] {
        &self.entries[..self.len]
    }

    fn push(&mut self, entry: BranchEntry) {
        if let Some(slot) = self.entries.get_mut(self.len) {
            *slot = entry;
            self.len += 1;
        }
    }
}

/// Which branches an event wants (`hw_perf_event::branch_reg`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BranchFilter {
    /// `LBR_SELECT`: "Filter bits operate in suppress mode".
    select: u32,
    /// `X86_BR_*`, for the software filter.
    kinds: u32,
}

impl BranchFilter {
    /// `amd_pmu_lbr_setup_filter` for `attr.branch_sample_type`, which has the
    /// privilege levels filled in. A kind that the records cannot tell is
    /// `EOPNOTSUPP`, as everything is on a CPU without them.
    pub fn new(branch_sample_type: u64) -> Result<Self, PmuError> {
        if depth() == 0 {
            return Err(PmuError::UnsupportedEvent);
        }
        Self::of_type(branch_sample_type).ok_or(PmuError::UnsupportedEvent)
    }

    fn of_type(branch_sample_type: u64) -> Option<Self> {
        /// `PERF_SAMPLE_BRANCH_*_SHIFT` and what each selects:
        /// `lbr_select_map` and the software filter. HV and what only says how
        /// to report select nothing.
        const KINDS: [(u32, u32, u32); 11] = [
            (0, LBR_USER, BR_USER),
            (1, LBR_KERNEL, BR_KERNEL),
            (3, LBR_ANY, BR_ANY),
            (4, LBR_REL_CALL | LBR_IND_CALL | LBR_FAR, BR_ANY_CALL),
            (5, LBR_RETURN | LBR_FAR, BR_RET | BR_IRET | BR_SYSRET),
            (6, LBR_IND_CALL, BR_IND_CALL),
            (10, LBR_JCC, BR_JCC),
            (12, LBR_IND_JMP, BR_IND_JMP),
            (13, LBR_REL_CALL, BR_CALL | BR_ZERO_CALL),
            // TYPE_SAVE
            (16, 0, BR_TYPE_SAVE),
            // HW_INDEX
            (17, 0, 0),
        ];
        /// ABORT_TX, IN_TX, NO_TX, CALL_STACK, NO_FLAGS, NO_CYCLES.
        const UNSUPPORTED: u64 = (0x7 << 7) | (1 << 11) | (0x3 << 14);
        if branch_sample_type & UNSUPPORTED != 0 {
            return None;
        }
        let mut wanted = 0;
        let mut kinds = 0;
        for (shift, hardware, software) in KINDS {
            if branch_sample_type & (1 << shift) != 0 {
                wanted |= hardware;
                kinds |= software;
            }
        }
        Some(Self {
            select: wanted ^ LBR_SELECT_MASK,
            kinds,
        })
    }
}

/// `x86_pmu.lbr_nr`, one more than it once known, and `x86_virt_bits`; 0 until
/// then.
static DEPTH: AtomicU32 = AtomicU32::new(0);
static ADDRESS_BITS: AtomicU32 = AtomicU32::new(48);
/// `X86_FEATURE_AMD_LBR_PMC_FREEZE`.
static FREEZES: AtomicBool = AtomicBool::new(false);

/// The sampling slots of each CPU whose events want branches
/// (`cpuc->lbr_users`).
static USERS: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];
/// `cpuc->br_sel`: the last such event's.
static KINDS: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];

/// `amd_pmu_lbr_init`: how many branches the records hold, 0 without them.
pub fn depth() -> usize {
    match DEPTH.load(Ordering::Acquire).checked_sub(1) {
        Some(depth) => depth as usize,
        None => {
            let depth = detect_depth();
            DEPTH.store(depth as u32 + 1, Ordering::Release);
            depth
        }
    }
}

fn detect_depth() -> usize {
    const PERFMON_V2: u32 = 1 << 0;
    const LBR_V2: u32 = 1 << 1;
    const LBR_PMC_FREEZE: u32 = 1 << 2;
    if !PmuModel::current().amd {
        return 0;
    }
    let (features, sizes, _, _) = cpuid_or_zero(0x8000_0022, 0);
    if features & PERFMON_V2 == 0 || features & LBR_V2 == 0 {
        return 0;
    }
    let bits = (cpuid_or_zero(0x8000_0008, 0).0 >> 8) & 0xff;
    ADDRESS_BITS.store(bits.clamp(48, 57), Ordering::Relaxed);
    FREEZES.store(features & LBR_PMC_FREEZE != 0, Ordering::Relaxed);
    // `lbr_v2_stack_sz`
    (((sizes >> 4) & 0x3f) as usize).min(MAX_BRANCHES)
}

/// Whether the overflow interrupt of this CPU has to read the records.
pub fn in_use() -> bool {
    USERS[current_cpu().min(MAX_CPUS - 1)].load(Ordering::Acquire) != 0
}

/// `amd_pmu_lbr_reset` but for the filter.
fn clear_records() {
    for idx in 0..2 * depth() as u32 {
        write_msr(MSR_AMD_SAMP_BR_FROM + idx, 0);
    }
}

/// `amd_pmu_lbr_add`, `amd_pmu_lbr_enable_all`: the event on the sampling slot
/// `slot` of this CPU, `cpu`, wants the branches of `filter`. Of several events
/// the last one's filter counts. Interrupts masked, the counter not running.
pub(super) fn add(cpu: usize, slot: usize, filter: &BranchFilter) {
    let Some(users) = USERS.get(cpu) else {
        return;
    };
    if users.load(Ordering::Relaxed) == 0 {
        clear_records();
        // An overflow that came as the last user stopped has frozen them, and
        // no interrupt is there to let them go on.
        if FREEZES.load(Ordering::Relaxed) {
            write_msr(
                MSR_AMD64_PERF_CNTR_GLOBAL_STATUS_CLR,
                GLOBAL_STATUS_LBRS_FROZEN,
            );
        }
    }
    KINDS[cpu].store(filter.kinds, Ordering::Relaxed);
    write_msr(MSR_AMD64_LBR_SELECT, u64::from(filter.select));
    if FREEZES.load(Ordering::Relaxed) {
        let control = read_msr(MSR_IA32_DEBUGCTLMSR);
        write_msr(
            MSR_IA32_DEBUGCTLMSR,
            control | DEBUGCTLMSR_FREEZE_LBRS_ON_PMI,
        );
    }
    let config = read_msr(MSR_AMD_DBG_EXTN_CFG);
    write_msr(MSR_AMD_DBG_EXTN_CFG, config | DBG_EXTN_CFG_LBRV2EN);
    users.fetch_or(1 << slot, Ordering::AcqRel);
}

/// `amd_pmu_lbr_del`: the event of `slot` does not run any more. The records
/// stop with the last (`__amd_pmu_lbr_disable`).
pub(super) fn remove(cpu: usize, slot: usize) {
    let bit = 1u32 << slot;
    let Some(users) = USERS.get(cpu) else {
        return;
    };
    if users.fetch_and(!bit, Ordering::AcqRel) != bit {
        return;
    }
    let config = read_msr(MSR_AMD_DBG_EXTN_CFG);
    write_msr(MSR_AMD_DBG_EXTN_CFG, config & !DBG_EXTN_CFG_LBRV2EN);
    if FREEZES.load(Ordering::Relaxed) {
        let control = read_msr(MSR_IA32_DEBUGCTLMSR);
        write_msr(
            MSR_IA32_DEBUGCTLMSR,
            control & !DEBUGCTLMSR_FREEZE_LBRS_ON_PMI,
        );
    }
}

/// `amd_pmu_lbr_sched_task`: "A context switch can flip the address space and
/// LBR entries are not tagged with an identifier." For the switch to a task on
/// this CPU.
pub fn on_switch_in() {
    if in_use() {
        clear_records();
    }
}

/// One record, from its registers, or `None` for an empty or erroneous one
/// (`amd_pmu_lbr_read`).
fn decode_record(from: u64, to: u64, address_bits: u32) -> Option<BranchEntry> {
    const VALID: u64 = 1 << 63;
    const SPECULATIVE: u64 = 1 << 62;
    const RESERVED: u64 = 1 << 61;
    const MISPREDICTED: u64 = 1 << 63;
    // "if valid = 0, spec = 0 then no branch was recorded; if reserved = 1 then
    // an erroneous branch was recorded (see Erratum 1452)"
    if to & (VALID | SPECULATIVE) == 0 || to & RESERVED != 0 {
        return None;
    }
    let shift = 64 - address_bits;
    let address = |raw: u64| ((raw << shift) as i64 >> shift) as u64;
    // lbr_spec_map: the wrong path, the right one not speculated, the right one
    // speculated.
    let spec = match (to & VALID != 0, to & SPECULATIVE != 0) {
        (false, _) => 1,
        (true, false) => 2,
        (true, true) => 3,
    };
    let predicted = if from & MISPREDICTED != 0 {
        ENTRY_MISPREDICTED
    } else {
        ENTRY_PREDICTED
    };
    Some(BranchEntry {
        from: address(from),
        to: address(to),
        flags: predicted | (spec << ENTRY_SPEC_SHIFT),
    })
}

/// `amd_pmu_lbr_read`: the branches of this CPU up to the overflow that is being
/// served, filtered. `read` copies the code at an address into a buffer and says
/// how much of it is there. NMI-safe as far as `read` is.
pub fn read_stack(read: impl FnMut(u64, &mut [u8]) -> usize) -> BranchStack {
    let address_bits = ADDRESS_BITS.load(Ordering::Relaxed);
    let mut stack = BranchStack::EMPTY;
    for idx in 0..depth() as u32 {
        let from = read_msr(MSR_AMD_SAMP_BR_FROM + 2 * idx);
        let to = read_msr(MSR_AMD_SAMP_BR_FROM + 2 * idx + 1);
        if let Some(entry) = decode_record(from, to, address_bits) {
            stack.push(entry);
        }
    }
    let kinds = KINDS[current_cpu().min(MAX_CPUS - 1)].load(Ordering::Relaxed);
    filter(&stack, kinds, read)
}

/// `amd_pmu_lbr_filter`: the branches of `stack` that are of the `kinds`, each
/// from its branch instruction.
fn filter(
    stack: &BranchStack,
    kinds: u32,
    mut read: impl FnMut(u64, &mut [u8]) -> usize,
) -> BranchStack {
    let save_type = kinds & BR_TYPE_SAVE != 0;
    // "If sampling all branches, there is nothing to filter"
    let fused_only = kinds & BR_ALL == BR_ALL && !save_type;
    let mut kept = BranchStack::EMPTY;
    for entry in stack.entries() {
        let mut entry = *entry;
        let (kind, offset) = branch_type_fused(entry.from, entry.to, &mut read);
        // "Adjust the branch from address in case of instruction fusion where it
        // points to an instruction preceding the actual branch"
        entry.from = entry.from.wrapping_add(offset);
        let wanted = kind != BR_NONE
            && kinds & kind == kind
            && (kinds & BR_KERNEL != 0 || !is_kernel(entry.from));
        let fused = fused_only && offset != 0;
        if !wanted && !fused {
            continue;
        }
        if save_type {
            entry.flags |= common_branch_type(kind) << ENTRY_TYPE_SHIFT;
        }
        kept.push(entry);
    }
    kept
}

/// `kernel_ip`.
const fn is_kernel(address: u64) -> bool {
    (address as i64) < 0
}

/// `branch_type_fused`: the kind of the control flow change at `from`, with the
/// level that it went to, and how far after `from` the branch instruction is.
/// `BR_NONE` if the code is not there or is no branch.
fn branch_type_fused(
    from: u64,
    to: u64,
    mut read: impl FnMut(u64, &mut [u8]) -> usize,
) -> (u32, u64) {
    let target = if is_kernel(to) { BR_KERNEL } else { BR_USER };
    if from == 0 || to == 0 {
        return (BR_NONE, 0);
    }
    // MAX_INSN_SIZE
    let mut code = [0u8; 15];
    let available = read(from, &mut code).min(code.len());
    let mut code = &code[..available];
    if code.is_empty() {
        return (BR_NONE, 0);
    }
    let mut offset = 0;
    let mut kind = decode_branch_type(code);
    // "Check for the possibility of branch fusion"
    while kind == BR_NONE {
        let Some(len) = Instruction::new(code).and_then(|insn| insn.length()) else {
            break;
        };
        offset += len as u64;
        let Some(rest) = code.get(len..) else {
            break;
        };
        code = rest;
        kind = decode_branch_type(code);
    }
    // "If the from instruction is not a ring transition instr (syscall,
    // systenter, int), then it means it was a irq, trap or fault."
    if !is_kernel(from) && target == BR_KERNEL && kind != BR_SYSCALL && kind != BR_INT {
        kind = BR_IRQ;
    }
    if kind != BR_NONE {
        kind |= target;
    }
    (kind, offset)
}

/// `decode_branch_type` for the instruction that `code` starts with.
fn decode_branch_type(code: &[u8]) -> u32 {
    let Some(insn) = Instruction::new(code) else {
        return BR_ABORT;
    };
    if insn.is_vector() {
        return BR_NONE;
    }
    match insn.opcode() {
        [0x0f, second] => match second {
            0x05 | 0x34 => BR_SYSCALL,
            0x07 | 0x35 => BR_SYSRET,
            0x80..=0x8f => BR_JCC,
            _ => BR_NONE,
        },
        [0x70..=0x7f | 0xe0..=0xe3, _] => BR_JCC,
        [0xc2 | 0xc3 | 0xca | 0xcb, _] => BR_RET,
        [0xcf, _] => BR_IRET,
        [0xcc..=0xce, _] => BR_INT,
        // "zero length call"
        [0xe8, _] if insn.relative().is_none_or(|offset| offset == 0) => BR_ZERO_CALL,
        [0xe8 | 0x9a, _] => BR_CALL,
        [0xe9..=0xeb, _] => BR_JMP,
        [0xff, _] => match insn.modrm().map(|modrm| (modrm >> 3) & 7) {
            None => BR_ABORT,
            Some(2 | 3) => BR_IND_CALL,
            Some(4 | 5) => BR_IND_JMP,
            Some(_) => BR_NONE,
        },
        _ => BR_NONE,
    }
}

/// `common_branch_type`: `PERF_BR_*`.
fn common_branch_type(kind: u32) -> u64 {
    /// `branch_map`, by the bit after `X86_BR_KERNEL`.
    const TYPES: [u8; 16] = [
        4,  // CALL
        6,  // RET
        7,  // SYSCALL
        8,  // SYSRET
        0,  // INT: unknown
        11, // IRET: ERET
        1,  // JCC: COND
        2,  // JMP: UNCOND
        12, // IRQ
        5,  // IND_CALL
        0,  // ABORT
        0,  // IN_TX
        14, // NO_TX
        4,  // ZERO_CALL: CALL
        0,  // CALL_STACK
        3,  // IND_JMP: IND
    ];
    let kind = kind >> 2;
    if kind == 0 {
        return 0;
    }
    (TYPES.get(kind.trailing_zeros() as usize)).map_or(0, |&common| u64::from(common))
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    const USER: u64 = 0x40_1000;
    const KERNEL: u64 = 0xffff_ffff_8100_0000;

    /// amd_pmu_lbr_setup_filter.
    fn branch_filters_follow_lbr_setup_filter() -> TestResult {
        const USER_ANY: u64 = (1 << 0) | (1 << 3);
        let filter = BranchFilter::of_type;
        let any = BranchFilter {
            select: LBR_KERNEL,
            kinds: BR_USER | BR_ANY,
        };
        let conditional = BranchFilter {
            select: LBR_SELECT_MASK & !(LBR_USER | LBR_KERNEL | LBR_JCC),
            kinds: BR_USER | BR_KERNEL | BR_JCC | BR_TYPE_SAVE,
        };
        if filter(USER_ANY) != Some(any)
            || filter(USER_ANY | (1 << 2) | (1 << 17)) != Some(any)
            || filter((1 << 0) | (1 << 1) | (1 << 10) | (1 << 16)) != Some(conditional)
        {
            return TestResult::Fail("what a branch filter selects");
        }
        for shift in [7, 8, 9, 11, 14, 15] {
            if filter(USER_ANY | (1 << shift)).is_some() {
                return TestResult::Fail("a filter that the records do not have was taken");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/pmu_lbr", branch_filters_follow_lbr_setup_filter);

    /// union branch_entry of a kernel and of a user address, and empty records.
    fn branch_records_decode() -> TestResult {
        const VALID: u64 = 1 << 63;
        const SPECULATIVE: u64 = 1 << 62;
        // Bits 58 and up are not the address.
        let raw = |address: u64| address & ((1 << 58) - 1);
        let taken = decode_record(raw(KERNEL), raw(USER) | VALID | SPECULATIVE, 48);
        let missed = decode_record(raw(USER) | (1 << 63), raw(KERNEL) | VALID, 48);
        let wrong = decode_record(raw(USER), raw(USER) | SPECULATIVE, 57);
        if taken
            != Some(BranchEntry {
                from: KERNEL,
                to: USER,
                flags: ENTRY_PREDICTED | (3 << 24),
            })
            || missed
                != Some(BranchEntry {
                    from: USER,
                    to: KERNEL,
                    flags: ENTRY_MISPREDICTED | (2 << 24),
                })
            || wrong.map(|entry| entry.flags) != Some(ENTRY_PREDICTED | (1 << 24))
        {
            return TestResult::Fail("a branch record is not what the registers say");
        }
        if decode_record(raw(USER), raw(USER), 48).is_some()
            || decode_record(raw(USER), raw(USER) | VALID | (1 << 61), 48).is_some()
        {
            return TestResult::Fail("an empty or erroneous record was taken");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/pmu_lbr", branch_records_decode);

    /// decode_branch_type and get_branch_type.
    fn branch_kinds() -> TestResult {
        let kind = |code: &[u8], from: u64, to: u64| {
            branch_type_fused(from, to, |_, buffer: &mut [u8]| {
                let len = code.len().min(buffer.len());
                buffer[..len].copy_from_slice(&code[..len]);
                len
            })
        };
        let cases: [(&[u8], u32); 17] = [
            (&[0x74, 0x10], BR_JCC),
            (&[0x0f, 0x84, 1, 0, 0, 0], BR_JCC),
            (&[0xe3, 0x10], BR_JCC),
            (&[0xc3], BR_RET),
            (&[0xf3, 0xc3], BR_RET),
            (&[0xe8, 0, 0, 0, 0], BR_ZERO_CALL),
            (&[0xe8, 1, 0, 0, 0], BR_CALL),
            (&[0xe9, 1, 0, 0, 0], BR_JMP),
            (&[0xeb, 0x10], BR_JMP),
            // call *%rax, call *0x10(%rbx), jmp *%r11, inc %eax; ret
            (&[0xff, 0xd0], BR_IND_CALL),
            (&[0xff, 0x53, 0x10], BR_IND_CALL),
            (&[0x41, 0xff, 0xe3], BR_IND_JMP),
            (&[0x0f, 0x05], BR_SYSCALL),
            (&[0x48, 0x0f, 0x07], BR_SYSRET),
            (&[0x48, 0xcf], BR_IRET),
            (&[0xcc], BR_INT),
            (&[], BR_NONE),
        ];
        for (code, expected) in cases {
            let expected = match expected {
                BR_NONE => BR_NONE,
                kind => kind | BR_USER,
            };
            if kind(code, USER, USER) != (expected, 0) {
                return TestResult::Fail("a branch instruction has the wrong kind");
            }
        }
        // cmp $5,%eax; jne, reported at the compare.
        if kind(&[0x83, 0xf8, 0x05, 0x75, 0x10], USER, USER) != (BR_JCC | BR_USER, 3) {
            return TestResult::Fail("a fused branch was not found");
        }
        // Into the kernel from anything but a system call is an interrupt; from
        // one, a system call.
        if kind(&[0x89, 0xc3], USER, KERNEL).0 != BR_IRQ | BR_KERNEL
            || kind(&[0x0f, 0x05], USER, KERNEL).0 != BR_SYSCALL | BR_KERNEL
        {
            return TestResult::Fail("the way into the kernel");
        }
        let common = common_branch_type(BR_JCC | BR_USER) == 1
            && common_branch_type(BR_IRQ | BR_KERNEL) == 12
            && common_branch_type(BR_IND_JMP | BR_USER) == 3
            && common_branch_type(BR_NONE) == 0;
        if !common {
            return TestResult::Fail("PERF_BR_*");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/pmu_lbr", branch_kinds);

    /// amd_pmu_lbr_filter: what does not fit goes, the rest closes up.
    fn branch_stack_filter() -> TestResult {
        let mut stack = BranchStack::EMPTY;
        for from in [USER, USER + 0x100, USER + 0x200] {
            stack.push(BranchEntry {
                from,
                to: USER,
                flags: ENTRY_PREDICTED,
            });
        }
        // A return, cmp and jne, and an indirect call.
        let code = |address: u64, buffer: &mut [u8]| {
            let code: &[u8] = match address {
                USER => &[0xc3],
                0x40_1100 => &[0x83, 0xf8, 0x05, 0x75, 0x10],
                _ => &[0xff, 0xd0],
            };
            buffer[..code.len()].copy_from_slice(code);
            code.len()
        };
        let conditional = filter(&stack, BR_USER | BR_JCC | BR_TYPE_SAVE, code);
        let expected = BranchEntry {
            from: USER + 0x103,
            to: USER,
            flags: ENTRY_PREDICTED | (1 << ENTRY_TYPE_SHIFT),
        };
        if conditional.entries() != [expected] {
            return TestResult::Fail("the conditional branches of a stack");
        }
        let all = filter(&stack, BR_ALL, code);
        if all.entries().len() != 3 || all.entries()[1].from != USER + 0x103 {
            return TestResult::Fail("the whole stack");
        }
        // Code that is not there is no branch.
        if !filter(&stack, BR_ALL, |_, _: &mut [u8]| 0)
            .entries()
            .is_empty()
        {
            return TestResult::Fail("a branch without code was kept");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/pmu_lbr", branch_stack_filter);
}
