// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Boot-stack lifetime inventory (#4036 whole-issue slice).
//!
//! The guard-page audit found boot stacks as the unguarded
//! remainder. Acting on it needs the inventory: each boot stack,
//! its size, whether it is abandoned once guarded stacks exist
//! or still live (rsp0 on syscall entry), and what protection
//! it should get. This module is that inventory model and the
//! audit decision over it; the per-arch stack definitions feed
//! it their facts.

use alloc::string::String;
use alloc::vec::Vec;

/// How a boot stack's lifetime ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lifetime {
    /// Abandoned once guarded stacks exist (early boot only).
    AbandonedAfterBoot,
    /// Still live in steady state (e.g. rsp0, IST entries).
    LongLived,
}

/// One boot stack in the inventory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootStack {
    /// Name for audit reports (e.g. "aarch64 BOOT_STACK").
    pub name: String,
    /// Size in bytes.
    pub size_bytes: usize,
    /// Lifetime class.
    pub lifetime: Lifetime,
    /// A guard page already protects it.
    pub guarded: bool,
    /// A canary word is placed at its bottom.
    pub canary: bool,
}

/// What the audit says a stack still needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditAction {
    /// Nothing: protection matches lifetime.
    Ok,
    /// Add a canary (pre-MMU stack, guard impossible).
    AddCanary,
    /// Move to guarded allocation (long-lived, unguarded).
    MoveToGuarded,
}

/// Audit one stack.
pub fn audit(stack: &BootStack) -> AuditAction {
    match stack.lifetime {
        Lifetime::AbandonedAfterBoot => {
            if stack.canary || stack.guarded {
                AuditAction::Ok
            } else {
                AuditAction::AddCanary
            }
        }
        Lifetime::LongLived => {
            if stack.guarded {
                AuditAction::Ok
            } else {
                AuditAction::MoveToGuarded
            }
        }
    }
}

/// Audit a whole inventory, returning (name, action) for every
/// stack that needs work.
pub fn audit_all(stacks: &[BootStack]) -> Vec<(String, AuditAction)> {
    stacks
        .iter()
        .filter_map(|s| match audit(s) {
            AuditAction::Ok => None,
            action => Some((s.name.clone(), action)),
        })
        .collect()
}

/// Total unguarded boot-stack bytes still live in steady state:
/// the audit's headline number.
pub fn unguarded_long_lived_bytes(stacks: &[BootStack]) -> usize {
    stacks
        .iter()
        .filter(|s| s.lifetime == Lifetime::LongLived && !s.guarded)
        .map(|s| s.size_bytes)
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn stack(name: &str, lifetime: Lifetime, guarded: bool, canary: bool) -> BootStack {
        BootStack {
            name: String::from(name),
            size_bytes: 16 * 1024,
            lifetime,
            guarded,
            canary,
        }
    }

    #[test]
    fn audit_decisions() {
        assert_eq!(
            audit(&stack("boot", Lifetime::AbandonedAfterBoot, false, false)),
            AuditAction::AddCanary
        );
        assert_eq!(
            audit(&stack("boot", Lifetime::AbandonedAfterBoot, false, true)),
            AuditAction::Ok
        );
        assert_eq!(
            audit(&stack("rsp0", Lifetime::LongLived, false, true)),
            AuditAction::MoveToGuarded
        );
        assert_eq!(
            audit(&stack("ist", Lifetime::LongLived, true, false)),
            AuditAction::Ok
        );
    }

    #[test]
    fn inventory_rollup() {
        let stacks = vec![
            stack("aarch64 boot", Lifetime::AbandonedAfterBoot, false, false),
            stack("rsp0", Lifetime::LongLived, false, false),
            stack("hardirq", Lifetime::LongLived, true, false),
        ];
        let work = audit_all(&stacks);
        assert_eq!(work.len(), 2);
        assert_eq!(unguarded_long_lived_bytes(&stacks), 16 * 1024);
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_boot_stack_inventory() -> TestResult {
        let s = BootStack {
            name: String::from("boot"),
            size_bytes: 4096,
            lifetime: Lifetime::AbandonedAfterBoot,
            guarded: false,
            canary: false,
        };
        if audit(&s) != AuditAction::AddCanary {
            return TestResult::Fail("boot stack audit wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/kstack", smoke_boot_stack_inventory);
}
