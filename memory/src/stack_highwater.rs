// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Boot-stack canary + high-water scanning (#4036 whole-issue).
//!
//! Early boot stacks live in .bss with no guard page below, so
//! overflow corrupts adjacent boot data silently. Where a guard
//! is impossible pre-MMU, Linux-style stack painting plus a
//! canary word at the bottom gives detection: paint the stack
//! with a known pattern, and the deepest overwritten word is
//! the high-water mark. This module is the pure scan/decision
//! core; placing canaries in each boot stack remains wiring.

/// Stack paint pattern (Linux uses 0x57AC6E9D-style magic; any
/// unlikely word works, this one is ours).
pub const PAINT: u64 = 0x57ac_6e9d_57ac_6e9d;
/// Canary word placed at the very bottom of an unguarded stack.
pub const CANARY: u64 = 0xca9a_12e5_ca9a_12e5;

/// Result of scanning a painted stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HighWater {
    /// Bytes ever used from the top of the stack.
    pub used_bytes: usize,
    /// Total stack size in bytes.
    pub total_bytes: usize,
    /// The bottom canary is intact.
    pub canary_intact: bool,
}

impl HighWater {
    /// Headroom left before overflow.
    pub fn headroom_bytes(&self) -> usize {
        self.total_bytes.saturating_sub(self.used_bytes)
    }

    /// Overflow is suspected: canary smashed or the whole stack
    /// was painted over.
    pub fn overflow_suspected(&self) -> bool {
        !self.canary_intact || self.used_bytes >= self.total_bytes
    }
}

/// Scan a stack image of 8-byte words, bottom word first. Word 0
/// is the canary; the rest were painted with [`PAINT`] before
/// use. The high-water mark is the lowest non-paint word.
pub fn scan(words: &[u64]) -> HighWater {
    let total_bytes = words.len() * 8;
    if words.is_empty() {
        return HighWater {
            used_bytes: 0,
            total_bytes: 0,
            canary_intact: false,
        };
    }
    let canary_intact = words[0] == CANARY;
    let first_used = words
        .iter()
        .skip(1)
        .position(|w| *w != PAINT)
        .map(|i| i + 1);
    let used_bytes = match first_used {
        Some(index) => (words.len() - index) * 8,
        None => 0,
    };
    HighWater {
        used_bytes,
        total_bytes,
        canary_intact,
    }
}

/// Paint a stack image in place: canary at the bottom, paint
/// everywhere else. Called before the stack is first used.
pub fn paint(words: &mut [u64]) {
    if let Some((first, rest)) = words.split_first_mut() {
        *first = CANARY;
        rest.fill(PAINT);
    }
}

/// Should this stack get a canary, a guard page, or both?
/// Pre-MMU boot stacks cannot have guards; long-lived stacks
/// that survive MMU bring-up should move to guarded allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StackProtection {
    /// Canary + painting only (pre-MMU, abandoned after boot).
    CanaryOnly,
    /// Guarded allocation (long-lived).
    Guarded,
    /// Both: guarded, plus canary for high-water reporting.
    GuardedWithCanary,
}

/// Decide protection from stack lifetime facts.
pub fn protection(lives_past_mmu: bool, want_high_water: bool) -> StackProtection {
    match (lives_past_mmu, want_high_water) {
        (false, _) => StackProtection::CanaryOnly,
        (true, true) => StackProtection::GuardedWithCanary,
        (true, false) => StackProtection::Guarded,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn paint_and_scan() {
        let mut stack = vec![0u64; 64];
        paint(&mut stack);
        let hw = scan(&stack);
        assert_eq!(hw.used_bytes, 0);
        assert!(hw.canary_intact);
        // Simulate 10 words of use from the top.
        for w in &mut stack[54..] {
            *w = 0xdead;
        }
        let hw = scan(&stack);
        assert_eq!(hw.used_bytes, 80);
        assert_eq!(hw.headroom_bytes(), 64 * 8 - 80);
        assert!(!hw.overflow_suspected());
    }

    #[test]
    fn smashed_canary_detected() {
        let mut stack = vec![0u64; 16];
        paint(&mut stack);
        stack[0] = 0x1234;
        let hw = scan(&stack);
        assert!(!hw.canary_intact);
        assert!(hw.overflow_suspected());
        assert_eq!(scan(&[]).canary_intact, false);
    }

    #[test]
    fn protection_decision() {
        assert_eq!(protection(false, true), StackProtection::CanaryOnly);
        assert_eq!(protection(true, false), StackProtection::Guarded);
        assert_eq!(protection(true, true), StackProtection::GuardedWithCanary);
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_stack_highwater() -> TestResult {
        let mut stack = [0u64; 32];
        paint(&mut stack);
        stack[31] = 1;
        let hw = scan(&stack);
        if hw.used_bytes != 8 || !hw.canary_intact {
            return TestResult::Fail("high-water scan wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/kstack", smoke_stack_highwater);
}
