// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! aarch64 per-CPU IRQ stack model (#4034 whole-issue).
//!
//! aarch64 IRQ entry runs on the interrupted task stack; Linux
//! arm64 runs IRQs on a per-CPU IRQ stack. This module is the
//! sizing/accounting core for that stack: 16 KiB guarded like
//! x86_64's hardirq stack, the entry switch decision (IRQ
//! switches, sync exceptions do not), nested-IRQ depth
//! accounting, and high-water reporting. The wiring is
//! `frame/src/aarch64/trap.rs` (`init_percpu_stacks` allocates
//! the guarded stack per CPU, `irq_stack_report` is the
//! high-water report) plus the `vec.S`
//! `run_aarch64_irq_dispatch_on_stack` switch shim, which
//! accounts nesting in the per-CPU block this model sizes.

/// IRQ stack size: Linux arm64 `IRQ_STACK_SIZE` parity with the
/// x86_64 hardirq stack.
pub const IRQ_STACK_BYTES: usize = 16 * 1024;
/// Deepest IRQ nesting tracked before it is a bug, not nesting.
pub const MAX_NESTING: u32 = 8;

/// Exception kind at entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExceptionKind {
    /// IRQ (switch to IRQ stack).
    Irq,
    /// FIQ (switch, same stack discipline).
    Fiq,
    /// Synchronous exception (stay on current stack).
    Sync,
    /// SError (stay; it is not maskable work).
    SError,
}

/// Should entry switch to the per-CPU IRQ stack?
pub const fn switch_to_irq_stack(kind: ExceptionKind, already_on_irq_stack: bool) -> bool {
    matches!(kind, ExceptionKind::Irq | ExceptionKind::Fiq) && !already_on_irq_stack
}

/// Per-CPU IRQ stack accounting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IrqStackState {
    /// Current nesting depth.
    pub depth: u32,
    /// Deepest nesting seen.
    pub max_depth: u32,
    /// High-water bytes used.
    pub high_water_bytes: usize,
    /// Entries that would have exceeded the stack.
    pub overflows: u32,
}

impl IrqStackState {
    /// Fresh per-CPU state.
    pub const fn new() -> Self {
        Self {
            depth: 0,
            max_depth: 0,
            high_water_bytes: 0,
            overflows: 0,
        }
    }

    /// Enter an IRQ handler using `frame_bytes` of stack.
    /// Returns false when nesting or size exceeds the budget —
    /// the caller must not proceed as if it fit.
    pub fn enter(&mut self, frame_bytes: usize) -> bool {
        if self.depth >= MAX_NESTING {
            self.overflows += 1;
            return false;
        }
        self.depth += 1;
        self.max_depth = self.max_depth.max(self.depth);
        let used = frame_bytes.saturating_mul(self.depth as usize);
        self.high_water_bytes = self.high_water_bytes.max(used);
        if used > IRQ_STACK_BYTES {
            self.overflows += 1;
            return false;
        }
        true
    }

    /// Leave an IRQ handler.
    pub fn exit(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    /// Headroom at the high-water mark.
    pub const fn headroom_bytes(&self) -> usize {
        IRQ_STACK_BYTES.saturating_sub(self.high_water_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switch_decision() {
        assert!(switch_to_irq_stack(ExceptionKind::Irq, false));
        assert!(!switch_to_irq_stack(ExceptionKind::Irq, true));
        assert!(!switch_to_irq_stack(ExceptionKind::Sync, false));
        assert!(!switch_to_irq_stack(ExceptionKind::SError, false));
    }

    #[test]
    fn nesting_accounting() {
        let mut s = IrqStackState::new();
        assert!(s.enter(1024));
        assert!(s.enter(1024));
        assert_eq!(s.depth, 2);
        assert_eq!(s.max_depth, 2);
        assert_eq!(s.high_water_bytes, 2048);
        s.exit();
        s.exit();
        assert_eq!(s.depth, 0);
        assert_eq!(s.headroom_bytes(), IRQ_STACK_BYTES - 2048);
    }

    #[test]
    fn overflow_refused() {
        let mut s = IrqStackState::new();
        assert!(!s.enter(IRQ_STACK_BYTES + 1));
        assert_eq!(s.overflows, 1);
        let mut s = IrqStackState::new();
        for _ in 0..MAX_NESTING {
            assert!(s.enter(64));
        }
        assert!(!s.enter(64), "nesting cap");
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_irq_stack_model() -> TestResult {
        let mut s = IrqStackState::new();
        if !switch_to_irq_stack(ExceptionKind::Irq, false) || !s.enter(512) {
            return TestResult::Fail("irq stack model wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("arch/irq-stack", smoke_irq_stack_model);
}
