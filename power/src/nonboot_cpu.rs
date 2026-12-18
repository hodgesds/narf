// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Nonboot-CPU disable/enable phase plan (#4086 remainder).
//!
//! The syscore phase and the `pm_test` processors/core admission
//! landed; the phase itself — Linux `disable_nonboot_cpus()` /
//! `enable_nonboot_cpus()` around platform-off — is still the
//! remainder, and it is also an S3 correctness item. This module
//! is the sequencing core: which CPUs disable in which order,
//! rollback when one refuses, re-enable in reverse, and where
//! the `pm_test` abort points sit relative to the phase. The
//! CPU-hotplug execution itself remains the remainder.

use alloc::vec::Vec;

/// The disable/enable plan for one suspend transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CpuPhasePlan {
    /// CPUs to disable, in order (highest id first, boot CPU
    /// never included — Linux freezes nonboot CPUs and keeps the
    /// boot CPU running the suspend).
    pub disable_order: Vec<u32>,
    /// The boot CPU that stays online.
    pub boot_cpu: u32,
}

/// Build the plan from the online CPU set.
pub fn plan(online: &[u32], boot_cpu: u32) -> CpuPhasePlan {
    let mut disable_order: Vec<u32> = online
        .iter()
        .copied()
        .filter(|cpu| *cpu != boot_cpu)
        .collect();
    disable_order.sort_unstable_by(|a, b| b.cmp(a));
    disable_order.dedup();
    CpuPhasePlan {
        disable_order,
        boot_cpu,
    }
}

impl CpuPhasePlan {
    /// CPUs to re-enable, in order: the exact reverse of disable,
    /// so a CPU that was frozen last wakes first.
    pub fn enable_order(&self) -> Vec<u32> {
        self.disable_order.iter().rev().copied().collect()
    }

    /// Rollback when disabling `failed` refuses: re-enable the
    /// CPUs already disabled before it, in reverse order, and
    /// abort the transition (Linux returns the error and the
    /// suspend unwinds with all CPUs back online).
    pub fn rollback(&self, failed: u32) -> Vec<u32> {
        let mut done = Vec::new();
        for cpu in &self.disable_order {
            if *cpu == failed {
                break;
            }
            done.push(*cpu);
        }
        done.reverse();
        done
    }
}

/// Where a `pm_test` level aborts relative to the CPU phase
/// (Linux `kernel/power/suspend.c` test points).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PmTestLevel {
    /// No test abort.
    None,
    /// Abort after freezing tasks.
    Freezer,
    /// Abort after device suspend.
    Devices,
    /// Abort after platform prepare.
    Platform,
    /// Abort after `disable_nonboot_cpus()`.
    Processors,
    /// Abort after `syscore_suspend()`.
    Core,
}

impl PmTestLevel {
    /// Parse a `/sys/power/pm_test` store.
    pub fn parse(text: &str) -> Option<PmTestLevel> {
        match text.trim() {
            "none" => Some(PmTestLevel::None),
            "freezer" => Some(PmTestLevel::Freezer),
            "devices" => Some(PmTestLevel::Devices),
            "platform" => Some(PmTestLevel::Platform),
            "processors" => Some(PmTestLevel::Processors),
            "core" => Some(PmTestLevel::Core),
            _ => None,
        }
    }

    /// The sysfs label.
    pub const fn label(self) -> &'static str {
        match self {
            PmTestLevel::None => "none",
            PmTestLevel::Freezer => "freezer",
            PmTestLevel::Devices => "devices",
            PmTestLevel::Platform => "platform",
            PmTestLevel::Processors => "processors",
            PmTestLevel::Core => "core",
        }
    }

    /// Does reaching this level require the CPU phase to have
    /// run (so the unwind must re-enable nonboot CPUs)?
    pub const fn after_cpu_phase(self) -> bool {
        matches!(self, PmTestLevel::Processors | PmTestLevel::Core)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disable_enable_order() {
        let p = plan(&[0, 1, 2, 3], 0);
        assert_eq!(p.disable_order, [3, 2, 1]);
        assert_eq!(p.enable_order(), [1, 2, 3]);
        assert_eq!(p.boot_cpu, 0);
    }

    #[test]
    fn boot_cpu_not_first_and_duplicates() {
        let p = plan(&[2, 2, 5, 7], 5);
        assert_eq!(p.disable_order, [7, 2]);
    }

    #[test]
    fn rollback_reenables_done_in_reverse() {
        let p = plan(&[0, 1, 2, 3], 0);
        assert_eq!(p.rollback(2), [3], "only CPU3 was disabled");
        assert_eq!(p.rollback(1), [2, 3]);
        assert_eq!(p.rollback(3), Vec::<u32>::new());
    }

    #[test]
    fn pm_test_levels() {
        assert_eq!(
            PmTestLevel::parse("processors\n"),
            Some(PmTestLevel::Processors)
        );
        assert_eq!(PmTestLevel::parse("bogus"), None);
        assert!(PmTestLevel::Core.after_cpu_phase());
        assert!(!PmTestLevel::Devices.after_cpu_phase());
        assert_eq!(PmTestLevel::Processors.label(), "processors");
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_nonboot_cpu() -> TestResult {
        let p = plan(&[0, 1, 2], 0);
        if p.disable_order != [2, 1] || p.enable_order() != [1, 2] {
            return TestResult::Fail("nonboot cpu plan wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/pm-test", smoke_nonboot_cpu);
}
