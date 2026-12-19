// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! aarch64 IRQ entry stack-switch plan (#4034 whole-issue).
//!
//! The vec.S entry sequence for the per-CPU IRQ stack: save the
//! interrupted SP, load the IRQ stack top for this CPU, run the
//! handler, restore. This module is the plan as checked steps
//! so the assembly and the model cannot drift: which steps run
//! for IRQ vs sync exceptions, and the invariant that the
//! interrupted stack pointer is restored exactly once. The
//! implemented sequence (`run_aarch64_irq_dispatch_on_stack`)
//! saves the interrupted SP and LR in the IRQ stack's top slot,
//! runs the handler body, then restores SP exactly once; the
//! trap frame itself is saved on the interrupted stack by the
//! vector entry before the switch, as in Linux `kernel_entry`.

/// One entry/exit step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryStep {
    /// Save interrupted SP_EL1.
    SaveInterruptedSp,
    /// Load per-CPU IRQ stack top into SP.
    LoadIrqStackTop,
    /// Run the IRQ handler chain.
    RunHandler,
    /// Restore interrupted SP_EL1.
    RestoreInterruptedSp,
    /// Exception return.
    Eret,
}

/// The entry plan for an IRQ taken from task context.
pub fn irq_entry_plan(already_on_irq_stack: bool) -> &'static [EntryStep] {
    if already_on_irq_stack {
        &[EntryStep::RunHandler, EntryStep::Eret]
    } else {
        &[
            EntryStep::SaveInterruptedSp,
            EntryStep::LoadIrqStackTop,
            EntryStep::RunHandler,
            EntryStep::RestoreInterruptedSp,
            EntryStep::Eret,
        ]
    }
}

/// The entry plan for a synchronous exception: no switch, the
/// handler runs on the interrupted stack where the fault state
/// lives.
pub fn sync_entry_plan() -> &'static [EntryStep] {
    &[EntryStep::RunHandler, EntryStep::Eret]
}

/// Validate a plan: save/restore pairing, handler exactly once,
/// eret last.
pub fn valid_plan(plan: &[EntryStep]) -> bool {
    let count = |step: EntryStep| plan.iter().filter(|s| **s == step).count();
    if count(EntryStep::RunHandler) != 1 || plan.last() != Some(&EntryStep::Eret) {
        return false;
    }
    count(EntryStep::SaveInterruptedSp) == count(EntryStep::RestoreInterruptedSp)
        && count(EntryStep::LoadIrqStackTop) == count(EntryStep::SaveInterruptedSp)
}

/// IRQ stack top for a CPU: base + (cpu + 1) * stack size,
/// 16-byte aligned as AAPCS requires at handler entry.
pub fn irq_stack_top(base: u64, cpu: u32, stack_bytes: usize) -> Option<u64> {
    let top = base.checked_add((u64::from(cpu) + 1) * stack_bytes as u64)?;
    if top % 16 != 0 {
        return None;
    }
    Some(top)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plans_are_valid() {
        assert!(valid_plan(irq_entry_plan(false)));
        assert!(valid_plan(irq_entry_plan(true)));
        assert!(valid_plan(sync_entry_plan()));
        assert!(!valid_plan(&[
            EntryStep::SaveInterruptedSp,
            EntryStep::RunHandler,
            EntryStep::Eret,
        ]));
    }

    #[test]
    fn stack_top_math() {
        assert_eq!(irq_stack_top(0x1000_0000, 0, 16 * 1024), Some(0x1000_4000));
        assert_eq!(irq_stack_top(0x1000_0000, 3, 16 * 1024), Some(0x1001_0000));
        assert_eq!(irq_stack_top(0x1000_0001, 0, 16 * 1024), None);
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_irq_entry_plan() -> TestResult {
        if !valid_plan(irq_entry_plan(false)) {
            return TestResult::Fail("irq entry plan invalid");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/irq-stack", smoke_irq_entry_plan);
}
