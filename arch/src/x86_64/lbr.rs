// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Daniel Hodges
// Related Linux source (v7.4-rc5): arch/x86/events/intel/lbr.c.
//   https://github.com/torvalds/linux/blob/v7.4-rc5/arch/x86/events/intel/lbr.c

//! LBR — Last Branch Records.
//!
//! Spec: `observability/specification/perfmon.md` §2.
//!
//! LBR is a hardware-managed ring of recent branches. The ring
//! depth varies by CPU generation (4 / 8 / 16 / 32 entries);
//! NARF probes the depth via the family/model byte and uses
//! the Skylake+ MSR base when supported.

#![cfg(target_arch = "x86_64")]
#![allow(dead_code)]

use crate::x86_64::cpuid::cpuid;
use crate::x86_64::msr::{rdmsr, wrmsr};

pub const MSR_IA32_DEBUGCTL: u32 = 0x1D9;
pub const MSR_LBR_TOS: u32 = 0x1DD;
pub const MSR_LBR_SELECT: u32 = 0x1C8;
/// Skylake+ LBR FROM base (32 entries: 0x680..0x69F).
pub const MSR_LBR_FROM_BASE_SKL: u32 = 0x680;
/// Skylake+ LBR TO base (32 entries: 0x6C0..0x6DF).
pub const MSR_LBR_TO_BASE_SKL: u32 = 0x6C0;
/// Pre-Skylake LBR FROM base (16 entries: 0x680 wasn't yet used).
pub const MSR_LBR_FROM_BASE_LEGACY: u32 = 0x40;
pub const MSR_LBR_TO_BASE_LEGACY: u32 = 0x60;

const DEBUGCTL_LBR: u64 = 1 << 0;

#[derive(Copy, Clone, Debug, Default)]
pub struct LbrCaps {
    pub n_entries: u8,
    pub from_base: u32,
    pub to_base: u32,
}

/// Family/model classification helper. Returns the LBR ring depth
/// we expect for this CPU. The Intel SDM's enumeration is
/// model-specific; the heuristic below covers Pentium Pro through
/// Sapphire Rapids:
///
///   * Family 0x06, model >= 0x4E (Skylake+) — 32 entries
///   * Family 0x06, model >= 0x1A (Nehalem)  — 16 entries
///   * Family 0x06, model <  0x1A (Core)     —  8 entries
///   * Otherwise (P4 / non-Intel)            —  4 entries
fn n_entries_for_model() -> u8 {
    // SAFETY: leaf 1 always defined.
    let (eax, _, _, _) = unsafe { cpuid(1, 0) };
    let family = ((eax >> 8) & 0xF) + ((eax >> 20) & 0xFF);
    let model = ((eax >> 4) & 0xF) | (((eax >> 16) & 0xF) << 4);
    if family != 0x06 {
        return 4;
    }
    if model >= 0x4E {
        32
    } else if model >= 0x1A {
        16
    } else {
        8
    }
}

pub fn caps() -> LbrCaps {
    let n = n_entries_for_model();
    let (from, to) = if n >= 16 {
        (MSR_LBR_FROM_BASE_SKL, MSR_LBR_TO_BASE_SKL)
    } else {
        (MSR_LBR_FROM_BASE_LEGACY, MSR_LBR_TO_BASE_LEGACY)
    };
    LbrCaps {
        n_entries: n,
        from_base: from,
        to_base: to,
    }
}

/// Enable LBR recording with the given filter mask
/// (`MSR_LBR_SELECT`).
///
/// # Safety
/// CPL = 0.
pub unsafe fn enable(filter: u32) {
    // SAFETY: caller-asserted.
    unsafe {
        wrmsr(MSR_LBR_SELECT, filter as u64);
    }
    // SAFETY: same.
    let dc = unsafe { rdmsr(MSR_IA32_DEBUGCTL) };
    // SAFETY: same.
    unsafe {
        wrmsr(MSR_IA32_DEBUGCTL, dc | DEBUGCTL_LBR);
    }
}

/// Disable LBR recording (clears `IA32_DEBUGCTL.LBR`).
///
/// # Safety
/// CPL = 0.
pub unsafe fn disable() {
    // SAFETY: caller-asserted.
    let dc = unsafe { rdmsr(MSR_IA32_DEBUGCTL) };
    // SAFETY: same.
    unsafe {
        wrmsr(MSR_IA32_DEBUGCTL, dc & !DEBUGCTL_LBR);
    }
}

/// Read entry `idx` as `(from, to)` linear addresses.
///
/// # Safety
/// CPL = 0; `idx < caps().n_entries`.
pub unsafe fn read_pair(idx: u8) -> (u64, u64) {
    let c = caps();
    // SAFETY: caller-asserted.
    let from = unsafe { rdmsr(c.from_base + idx as u32) };
    // SAFETY: same.
    let to = unsafe { rdmsr(c.to_base + idx as u32) };
    (from, to)
}

/// Read the most-recent-record index (`MSR_LBR_TOS`).
///
/// # Safety
/// CPL = 0.
pub unsafe fn read_tos() -> u8 {
    // SAFETY: caller-asserted.
    (unsafe { rdmsr(MSR_LBR_TOS) } & 0xFF) as u8
}

/// LBR branch-filter programming (#4100; Intel SDM Vol.3 §18.4
/// LBR + MSR_LBR_SELECT): the select MSR filters captured branches
/// by privilege (CPL_EQ_0 / CPL_NEQ_0), type (JCC, near rel call,
/// near ind call, near ret, near ind jump, other), and call-stack
/// mode. perf's branch_sample_type must translate to exactly these
/// bits; a filter that captures nothing is a bug, not an empty stack.
pub const LBR_SELECT_CPL_EQ_0: u64 = 1 << 0;
pub const LBR_SELECT_CPL_NEQ_0: u64 = 1 << 1;
pub const LBR_SELECT_JCC: u64 = 1 << 2;
pub const LBR_SELECT_NEAR_REL_CALL: u64 = 1 << 3;
pub const LBR_SELECT_NEAR_IND_CALL: u64 = 1 << 4;
pub const LBR_SELECT_NEAR_RET: u64 = 1 << 5;
pub const LBR_SELECT_NEAR_IND_JUMP: u64 = 1 << 6;
pub const LBR_SELECT_OTHER: u64 = 1 << 7;
pub const LBR_SELECT_EN_CALLSTACK: u64 = 1 << 8;

pub const LBR_SELECT_TYPE_MASK: u64 = LBR_SELECT_JCC
    | LBR_SELECT_NEAR_REL_CALL
    | LBR_SELECT_NEAR_IND_CALL
    | LBR_SELECT_NEAR_RET
    | LBR_SELECT_NEAR_IND_JUMP
    | LBR_SELECT_OTHER;

/// perf branch_sample_type bits (perf_event.h) this translator
/// consumes; duplicated here so the arch layer does not depend on
/// the userspace perf module.
pub const BRANCH_USER: u64 = 1 << 0;
pub const BRANCH_KERNEL: u64 = 1 << 1;
pub const BRANCH_ANY: u64 = 1 << 3;
pub const BRANCH_ANY_CALL: u64 = 1 << 4;
pub const BRANCH_ANY_RETURN: u64 = 1 << 5;
pub const BRANCH_IND_CALL: u64 = 1 << 6;
pub const BRANCH_COND: u64 = 1 << 10;
pub const BRANCH_CALL_STACK: u64 = 1 << 11;
pub const BRANCH_IND_JUMP: u64 = 1 << 12;
pub const BRANCH_CALL: u64 = 1 << 13;

/// Translate a perf branch filter to MSR_LBR_SELECT. No privilege
/// bits means both (Linux default); ANY sets every type bit.
pub fn lbr_select_from_branch_type(branch_sample_type: u64) -> u64 {
    let mut select = 0u64;
    let user = branch_sample_type & BRANCH_USER != 0;
    let kernel = branch_sample_type & BRANCH_KERNEL != 0;
    if kernel || !user {
        select |= LBR_SELECT_CPL_EQ_0;
    }
    if user || !kernel {
        select |= LBR_SELECT_CPL_NEQ_0;
    }
    if branch_sample_type & BRANCH_ANY != 0 {
        select |= LBR_SELECT_TYPE_MASK;
    }
    if branch_sample_type & BRANCH_COND != 0 {
        select |= LBR_SELECT_JCC;
    }
    if branch_sample_type & (BRANCH_ANY_CALL | BRANCH_CALL) != 0 {
        select |= LBR_SELECT_NEAR_REL_CALL | LBR_SELECT_NEAR_IND_CALL;
    }
    if branch_sample_type & BRANCH_IND_CALL != 0 {
        select |= LBR_SELECT_NEAR_IND_CALL;
    }
    if branch_sample_type & BRANCH_ANY_RETURN != 0 {
        select |= LBR_SELECT_NEAR_RET;
    }
    if branch_sample_type & BRANCH_IND_JUMP != 0 {
        select |= LBR_SELECT_NEAR_IND_JUMP;
    }
    if branch_sample_type & BRANCH_CALL_STACK != 0 {
        select |= LBR_SELECT_EN_CALLSTACK
            | LBR_SELECT_NEAR_REL_CALL
            | LBR_SELECT_NEAR_IND_CALL
            | LBR_SELECT_NEAR_RET;
    }
    select
}

/// LBR stack depth by family (architectural LBR records): the
/// branch stack record count perf reports is min(depth, requested).
pub const fn lbr_depth_for_family(family: u32, model: u32) -> u32 {
    match (family, model) {
        // Nehalem/Westmere: 16; Sandy/Ivy: 16; Haswell+: 32.
        (6, 0x1A..=0x2F) => 16,
        (6, 0x3A..=0x4F) => 32,
        (6, _) => 32,
        _ => 0,
    }
}

/// LBR_INFO decode: mispredict bit, cycle count field, TSX flags.
pub const LBR_INFO_MISPRED: u64 = 1 << 63;
pub const LBR_INFO_IN_TX: u64 = 1 << 62;
pub const LBR_INFO_ABORT: u64 = 1 << 61;
pub const LBR_INFO_CYCLES_MASK: u64 = 0xFFFF;

pub const fn lbr_info_mispredicted(info: u64) -> bool {
    info & LBR_INFO_MISPRED != 0
}

pub const fn lbr_info_cycles(info: u64) -> u64 {
    info & LBR_INFO_CYCLES_MASK
}

/// Freeze-on-PMI is required for a coherent stack snapshot; without
/// it the stack mutates while being read. The verdict names the
/// requirement for the entry path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LbrSnapshotVerdict {
    Coherent,
    RefuseNoFreeze,
    RefuseNoLbr,
}

pub fn lbr_snapshot_verdict(lbr_present: bool, freeze_on_pmi: bool) -> LbrSnapshotVerdict {
    if !lbr_present {
        LbrSnapshotVerdict::RefuseNoLbr
    } else if !freeze_on_pmi {
        LbrSnapshotVerdict::RefuseNoFreeze
    } else {
        LbrSnapshotVerdict::Coherent
    }
}

#[cfg(test)]
mod wave3_perf_lbr_filter_tests {
    use super::*;

    #[test]
    fn any_user_filter() {
        let select = lbr_select_from_branch_type(BRANCH_ANY | BRANCH_USER);
        assert_eq!(select & LBR_SELECT_TYPE_MASK, LBR_SELECT_TYPE_MASK);
        assert_ne!(select & LBR_SELECT_CPL_NEQ_0, 0);
        assert_eq!(select & LBR_SELECT_CPL_EQ_0, 0);
    }

    #[test]
    fn call_return_kernel_filter() {
        let select =
            lbr_select_from_branch_type(BRANCH_ANY_CALL | BRANCH_ANY_RETURN | BRANCH_KERNEL);
        assert_ne!(select & LBR_SELECT_NEAR_REL_CALL, 0);
        assert_ne!(select & LBR_SELECT_NEAR_RET, 0);
        assert_eq!(select & LBR_SELECT_JCC, 0);
        assert_ne!(select & LBR_SELECT_CPL_EQ_0, 0);
        assert_eq!(select & LBR_SELECT_CPL_NEQ_0, 0);
    }

    #[test]
    fn call_stack_mode() {
        let select = lbr_select_from_branch_type(BRANCH_CALL_STACK | BRANCH_USER);
        assert_ne!(select & LBR_SELECT_EN_CALLSTACK, 0);
        assert_ne!(select & LBR_SELECT_NEAR_RET, 0);
    }

    #[test]
    fn depth_and_info_decode() {
        assert_eq!(lbr_depth_for_family(6, 0x1A), 16);
        assert_eq!(lbr_depth_for_family(6, 0x3C), 32);
        assert_eq!(lbr_depth_for_family(25, 0x61), 0);
        let info = LBR_INFO_MISPRED | 123;
        assert!(lbr_info_mispredicted(info));
        assert_eq!(lbr_info_cycles(info), 123);
        assert_eq!(
            lbr_snapshot_verdict(true, false),
            LbrSnapshotVerdict::RefuseNoFreeze
        );
        assert_eq!(
            lbr_snapshot_verdict(true, true),
            LbrSnapshotVerdict::Coherent
        );
    }
}
