// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! perf branch-stack sample filtering (#4100 remainder).
//!
//! `PERF_SAMPLE_CGROUP` capture landed; `PERF_SAMPLE_BRANCH_STACK`
//! still needs the `branch_sample_type` filter between the LBR/BRBE
//! substrate and the record. This module is that filter in Linux
//! `include/uapi/linux/perf_event.h` terms: the
//! `PERF_SAMPLE_BRANCH_*` bits, validation of a requested mask,
//! and the per-entry keep/drop decision over a classified branch
//! (privilege level, call/return/indirect/conditional shape).
//! Wiring LBR save/restore and record rendering remain the
//! remainder.

/// `PERF_SAMPLE_BRANCH_USER`: user-space branches.
pub const BRANCH_USER: u64 = 1 << 0;
/// `PERF_SAMPLE_BRANCH_KERNEL`: kernel branches.
pub const BRANCH_KERNEL: u64 = 1 << 1;
/// `PERF_SAMPLE_BRANCH_HV`: hypervisor branches.
pub const BRANCH_HV: u64 = 1 << 2;
/// `PERF_SAMPLE_BRANCH_ANY`: any branch type.
pub const BRANCH_ANY: u64 = 1 << 3;
/// `PERF_SAMPLE_BRANCH_ANY_CALL`: any call.
pub const BRANCH_ANY_CALL: u64 = 1 << 4;
/// `PERF_SAMPLE_BRANCH_ANY_RETURN`: any return.
pub const BRANCH_ANY_RETURN: u64 = 1 << 5;
/// `PERF_SAMPLE_BRANCH_IND_CALL`: indirect calls.
pub const BRANCH_IND_CALL: u64 = 1 << 6;
/// `PERF_SAMPLE_BRANCH_COND`: conditional branches.
pub const BRANCH_COND: u64 = 1 << 10;
/// `PERF_SAMPLE_BRANCH_CALL_STACK`: call-stack mode.
pub const BRANCH_CALL_STACK: u64 = 1 << 11;
/// `PERF_SAMPLE_BRANCH_IND_JUMP`: indirect jumps.
pub const BRANCH_IND_JUMP: u64 = 1 << 12;
/// `PERF_SAMPLE_BRANCH_CALL`: direct calls.
pub const BRANCH_CALL: u64 = 1 << 13;
/// `PERF_SAMPLE_BRANCH_NO_FLAGS`: omit mispredict/predicted flags.
pub const BRANCH_NO_FLAGS: u64 = 1 << 14;
/// `PERF_SAMPLE_BRANCH_NO_CYCLES`: omit cycle counts.
pub const BRANCH_NO_CYCLES: u64 = 1 << 15;
/// `PERF_SAMPLE_BRANCH_TYPE_SAVE`: save branch type.
pub const BRANCH_TYPE_SAVE: u64 = 1 << 16;
/// `PERF_SAMPLE_BRANCH_HW_INDEX`: save hardware index.
pub const BRANCH_HW_INDEX: u64 = 1 << 17;
/// `PERF_SAMPLE_BRANCH_PRIV_SAVE`: save privilege level.
pub const BRANCH_PRIV_SAVE: u64 = 1 << 18;
/// `PERF_SAMPLE_BRANCH_MAX`: first invalid bit.
pub const BRANCH_MAX: u64 = 1 << 19;

const PRIV_MASK: u64 = BRANCH_USER | BRANCH_KERNEL | BRANCH_HV;
const TYPE_MASK: u64 = BRANCH_ANY
    | BRANCH_ANY_CALL
    | BRANCH_ANY_RETURN
    | BRANCH_IND_CALL
    | BRANCH_COND
    | BRANCH_IND_JUMP
    | BRANCH_CALL;

/// Validate a `branch_sample_type` mask the way Linux
/// `perf_event_open` does: no bits at/above `BRANCH_MAX`, at
/// least one privilege level, and `CALL_STACK` only makes sense
/// with call/return capture.
pub fn validate_mask(mask: u64) -> bool {
    if mask & !(BRANCH_MAX - 1) != 0 {
        return false;
    }
    if mask & PRIV_MASK == 0 {
        return false;
    }
    if mask & BRANCH_CALL_STACK != 0
        && mask & (BRANCH_ANY | BRANCH_ANY_CALL | BRANCH_ANY_RETURN) == 0
    {
        return false;
    }
    true
}

/// Privilege level a branch executed at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Priv {
    /// User space.
    User,
    /// Kernel.
    Kernel,
    /// Hypervisor.
    Hv,
}

/// Branch shape classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BranchKind {
    /// Direct call.
    Call,
    /// Indirect call.
    IndCall,
    /// Return.
    Return,
    /// Indirect jump.
    IndJump,
    /// Conditional branch.
    Cond,
    /// Anything else (direct jump, syscall, ...).
    Other,
}

/// One classified branch-stack entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BranchEntry {
    /// Source address.
    pub from: u64,
    /// Target address.
    pub to: u64,
    /// Privilege level.
    pub priv_level: Priv,
    /// Shape.
    pub kind: BranchKind,
}

/// Keep/drop decision for one entry under `mask`. A mask with no
/// type bits keeps every type (Linux treats the type filter as
/// absent); `BRANCH_ANY` likewise.
pub fn keep(mask: u64, entry: &BranchEntry) -> bool {
    let priv_ok = match entry.priv_level {
        Priv::User => mask & BRANCH_USER != 0,
        Priv::Kernel => mask & BRANCH_KERNEL != 0,
        Priv::Hv => mask & BRANCH_HV != 0,
    };
    if !priv_ok {
        return false;
    }
    if mask & TYPE_MASK == 0 || mask & BRANCH_ANY != 0 {
        return true;
    }
    match entry.kind {
        BranchKind::Call => mask & (BRANCH_ANY_CALL | BRANCH_CALL) != 0,
        BranchKind::IndCall => mask & (BRANCH_ANY_CALL | BRANCH_IND_CALL) != 0,
        BranchKind::Return => mask & BRANCH_ANY_RETURN != 0,
        BranchKind::IndJump => mask & BRANCH_IND_JUMP != 0,
        BranchKind::Cond => mask & BRANCH_COND != 0,
        BranchKind::Other => false,
    }
}

/// Filter a captured stack in place order, returning how many
/// entries were kept (the record's `nr`).
pub fn filter_stack(mask: u64, entries: &[BranchEntry], out: &mut [BranchEntry]) -> usize {
    let mut kept = 0;
    for entry in entries {
        if kept >= out.len() {
            break;
        }
        if keep(mask, entry) {
            out[kept] = *entry;
            kept += 1;
        }
    }
    kept
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(priv_level: Priv, kind: BranchKind) -> BranchEntry {
        BranchEntry {
            from: 0x1000,
            to: 0x2000,
            priv_level,
            kind,
        }
    }

    #[test]
    fn mask_validation() {
        assert!(validate_mask(BRANCH_USER | BRANCH_ANY));
        assert!(!validate_mask(BRANCH_ANY), "no privilege level");
        assert!(!validate_mask(BRANCH_USER | BRANCH_MAX), "bit above max");
        assert!(!validate_mask(BRANCH_USER | BRANCH_CALL_STACK));
        assert!(validate_mask(
            BRANCH_USER | BRANCH_CALL_STACK | BRANCH_ANY_CALL
        ));
    }

    #[test]
    fn privilege_and_type_filtering() {
        let mask = BRANCH_USER | BRANCH_ANY_CALL;
        assert!(keep(mask, &entry(Priv::User, BranchKind::Call)));
        assert!(keep(mask, &entry(Priv::User, BranchKind::IndCall)));
        assert!(!keep(mask, &entry(Priv::User, BranchKind::Return)));
        assert!(!keep(mask, &entry(Priv::Kernel, BranchKind::Call)));
        let any = BRANCH_USER | BRANCH_KERNEL | BRANCH_ANY;
        assert!(keep(any, &entry(Priv::Kernel, BranchKind::Other)));
        let no_type = BRANCH_USER;
        assert!(keep(no_type, &entry(Priv::User, BranchKind::Cond)));
    }

    #[test]
    fn filter_stack_counts() {
        let entries = [
            entry(Priv::User, BranchKind::Call),
            entry(Priv::Kernel, BranchKind::Call),
            entry(Priv::User, BranchKind::Return),
        ];
        let mut out = [entry(Priv::Hv, BranchKind::Other); 4];
        let kept = filter_stack(BRANCH_USER | BRANCH_ANY, &entries, &mut out);
        assert_eq!(kept, 2);
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_branch_filter() -> TestResult {
        let e = BranchEntry {
            from: 1,
            to: 2,
            priv_level: Priv::User,
            kind: BranchKind::Call,
        };
        if !validate_mask(BRANCH_USER | BRANCH_ANY_CALL)
            || !keep(BRANCH_USER | BRANCH_ANY_CALL, &e)
            || keep(BRANCH_KERNEL | BRANCH_ANY_CALL, &e)
        {
            return TestResult::Fail("branch filter wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/perf", smoke_branch_filter);
}
