// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// (C) Copyright 2012 Intel Corporation
// Linux sources for portions of this file:
// - drivers/cpufreq/intel_pstate.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/cpufreq/intel_pstate.c
//   Original authors: Dirk Brandewie
// Related Linux source: arch/x86/kernel/cpu/mce/therm_throt.c.
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28. notify_hwp_interrupt, intel_pstate_notify_work,
// intel_pstate_enable_hwp_interrupt and intel_pstate_disable_hwp_interrupt are
// adapted from that file. The work wakes the governor worker of the CPU, which
// reads the capabilities on its own CPU.

//! The interrupt with which a CPU says that its HWP capabilities have changed.
//!
//! The performance that a CPU guarantees, and on newer parts also its highest
//! one, may change while it runs, for example with the power limit or with Intel
//! Speed Select. The CPU then sets a bit in `IA32_HWP_STATUS` and interrupts
//! through the thermal entry of its local APIC. 10 ms later, so that a series of
//! changes is one, its governor worker takes the new capabilities over
//! ([`crate::cpufreq`]). There is no other interrupt until `IA32_HWP_STATUS` is
//! cleared, which the worker does last.

use core::sync::atomic::{AtomicU64, Ordering};

use narf_arch::x86_64::msr::{rdmsr_or_gp_nested, wrmsr_or_gp_nested, wrmsr_safe_on_cpu};
use narf_lib::cpumask::AtomicCpuMask;
use narf_scheduler::workqueue::{schedule_delayed_work, DelayedWork, WorkFn, WorkRef};
use narf_time::timer::msecs_to_jiffies;

use crate::hwp::HwpFeatures;
use crate::pstate::{MSR_IA32_HWP_INTERRUPT, MSR_IA32_HWP_STATUS};

const MSR_IA32_THERM_INTERRUPT: u32 = 0x19b;
const MSR_IA32_PACKAGE_THERM_INTERRUPT: u32 = 0x1b2;

/// `HWP_GUARANTEED_PERF_CHANGE_REQ` and `HWP_HIGHEST_PERF_CHANGE_REQ`, in
/// `IA32_HWP_INTERRUPT`.
const GUARANTEED_CHANGE_REQ: u64 = 1 << 0;
const HIGHEST_CHANGE_REQ: u64 = 1 << 2;
/// `HWP_GUARANTEED_PERF_CHANGE_STATUS` and `HWP_HIGHEST_PERF_CHANGE_STATUS`, in
/// `IA32_HWP_STATUS`.
const GUARANTEED_CHANGE_STATUS: u64 = 1 << 0;
const HIGHEST_CHANGE_STATUS: u64 = 1 << 3;

/// What a CPU changes before the capabilities are read again.
const DELAY_MS: u64 = 10;

/// The status bits that this machine sets. 0: it has no such interrupt, or
/// [`init`] has not run.
static WATCHED: AtomicU64 = AtomicU64::new(0);
/// `hwp_intr_enable_mask`.
static ENABLED: AtomicCpuMask = AtomicCpuMask::new();
/// CPUs that have interrupted since the work last ran.
static CHANGED: AtomicCpuMask = AtomicCpuMask::new();
/// `cpudata->hwp_notify_work`, one for all CPUs.
static WORK: DelayedWork = DelayedWork::new(WorkFn::Sync(notify_work), false);

/// The bits for `IA32_HWP_INTERRUPT`, and those that `IA32_HWP_STATUS` then has.
/// `None` without `X86_FEATURE_HWP_NOTIFY`.
fn watched(features: &HwpFeatures) -> Option<(u64, u64)> {
    if !features.notification {
        return None;
    }
    Some(match features.highest_change {
        true => (
            GUARANTEED_CHANGE_REQ | HIGHEST_CHANGE_REQ,
            GUARANTEED_CHANGE_STATUS | HIGHEST_CHANGE_STATUS,
        ),
        false => (GUARANTEED_CHANGE_REQ, GUARANTEED_CHANGE_STATUS),
    })
}

/// What `notify_hwp_interrupt` does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reaction {
    /// It was another thermal event.
    NotOurs,
    /// Nobody waits for the CPU's changes: clear its status.
    Acknowledge,
    /// Have the capabilities read again.
    ReadAgain,
}

fn reaction(status: u64, watched: u64, enabled: bool) -> Reaction {
    match (status & watched != 0, enabled) {
        (false, _) => Reaction::NotOurs,
        (true, false) => Reaction::Acknowledge,
        (true, true) => Reaction::ReadAgain,
    }
}

/// `notify_hwp_interrupt`: the thermal interrupt of a CPU.
fn interrupt() {
    let watched = WATCHED.load(Ordering::Acquire);
    if watched == 0 {
        return;
    }
    let Ok(status) = rdmsr_or_gp_nested(MSR_IA32_HWP_STATUS) else {
        return;
    };
    let cpu = narf_lib::percpu::current_cpu();
    match reaction(status, watched, ENABLED.contains(cpu, Ordering::Acquire)) {
        Reaction::NotOurs => {}
        Reaction::Acknowledge => acknowledge(),
        Reaction::ReadAgain => {
            CHANGED.set(cpu, Ordering::Release);
            // SAFETY: `WORK` is a static.
            unsafe { schedule_delayed_work(&WORK, msecs_to_jiffies(DELAY_MS)) };
        }
    }
}

/// `intel_pstate_notify_work`: for every CPU that interrupted. Its worker does
/// the rest.
fn notify_work(_: WorkRef) {
    for cpu in CHANGED.load(Ordering::Acquire).iter() {
        if CHANGED.clear(cpu, Ordering::AcqRel) && ENABLED.contains(cpu, Ordering::Acquire) {
            crate::cpufreq::note_hwp_changed(cpu);
        }
    }
}

/// Take the interrupt, once, before the first CPU enables it. In a task.
pub(crate) fn init() {
    let Some((_, status)) = watched(&HwpFeatures::probe()) else {
        return;
    };
    if WATCHED.load(Ordering::Acquire) == 0 {
        narf_interrupts::dispatch::install(narf_interrupts::VECTOR_THERMAL, interrupt);
        WATCHED.store(status, Ordering::Release);
    }
}

/// `intel_pstate_enable_hwp_interrupt`, for the running CPU, whose HWP is on.
/// With interrupts masked.
pub(crate) fn enable_current() {
    if WATCHED.load(Ordering::Acquire) == 0 {
        return;
    }
    let Some((request, _)) = watched(&HwpFeatures::probe()) else {
        return;
    };
    // SAFETY: this is an Intel CPU, as only those have HWP, it runs tasks, so
    // that its APIC is set up, and interrupts are masked.
    if unsafe { narf_interrupts::x86_64::apic::enable_thermal_lvt() } {
        // Nobody here counts throttling events. The entry was masked until now,
        // whatever firmware chose to be told of.
        let _ = wrmsr_or_gp_nested(MSR_IA32_THERM_INTERRUPT, 0);
        let _ = wrmsr_or_gp_nested(MSR_IA32_PACKAGE_THERM_INTERRUPT, 0);
    }
    ENABLED.set(narf_lib::percpu::current_cpu(), Ordering::Release);
    let _ = wrmsr_or_gp_nested(MSR_IA32_HWP_INTERRUPT, request);
    acknowledge();
}

/// The first half of `intel_pstate_hwp_enable`: no interrupt from the running
/// CPU until [`enable_current`]. `intel_pstate_disable_hwp_interrupt` for it as
/// well. With interrupts masked.
pub(crate) fn disable_current() {
    if WATCHED.load(Ordering::Acquire) == 0 {
        return;
    }
    let _ = wrmsr_or_gp_nested(MSR_IA32_HWP_INTERRUPT, 0);
    ENABLED.clear(narf_lib::percpu::current_cpu(), Ordering::AcqRel);
}

/// `intel_pstate_disable_hwp_interrupt` for `cpu`. In a task. A change that it
/// reported before is dropped.
pub(crate) fn disable(cpu: usize) {
    if ENABLED.contains(cpu, Ordering::Acquire) {
        let _ = wrmsr_safe_on_cpu(cpu as u32, MSR_IA32_HWP_INTERRUPT, 0);
        ENABLED.clear(cpu, Ordering::AcqRel);
    }
}

/// [`disable`] every CPU, before the machine sleeps.
pub(crate) fn disable_all() {
    for cpu in ENABLED.load(Ordering::Acquire).iter() {
        disable(cpu);
    }
}

/// Clear the status of the running CPU, so that its next change interrupts.
pub(crate) fn acknowledge() {
    if WATCHED.load(Ordering::Acquire) != 0 {
        let _ = wrmsr_or_gp_nested(MSR_IA32_HWP_STATUS, 0);
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// `intel_pstate_enable_hwp_interrupt` and `notify_hwp_interrupt`.
    fn smoke_intel_hwp_notification_matches_linux() -> TestResult {
        let mut features = HwpFeatures::default();
        if watched(&features).is_some() {
            return TestResult::Fail("a CPU without the interrupt is asked for it");
        }
        features.notification = true;
        if watched(&features) != Some((0b001, 0b0001)) {
            return TestResult::Fail("a changed guaranteed performance does not interrupt");
        }
        features.highest_change = true;
        if watched(&features) != Some((0b101, 0b1001)) {
            return TestResult::Fail("a changed highest performance does not interrupt");
        }
        // Bit 2 is an excursion below the minimum, which nobody asked for.
        for (status, watched, enabled, expected) in [
            (0b0000, 0b1001, true, Reaction::NotOurs),
            (0b0100, 0b1001, true, Reaction::NotOurs),
            (0b1000, 0b0001, true, Reaction::NotOurs),
            (0b1000, 0b1001, true, Reaction::ReadAgain),
            (0b0001, 0b0001, true, Reaction::ReadAgain),
            (0b0001, 0b0001, false, Reaction::Acknowledge),
        ] {
            if reaction(status, watched, enabled) != expected {
                return TestResult::Fail("the interrupt is not understood as in Linux");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "power/hwp_notify",
        smoke_intel_hwp_notification_matches_linux
    );

    /// A machine without HWP notifications has no handler and touches no MSR.
    fn smoke_intel_hwp_notification_absent() -> TestResult {
        if HwpFeatures::probe().notification {
            return TestResult::Skip("this CPU has HWP notifications");
        }
        init();
        narf_lib::sync::without_interrupts(|| {
            enable_current();
            interrupt();
            disable_current();
        });
        let names =
            narf_interrupts::dispatch::installed_handler_names(narf_interrupts::VECTOR_THERMAL);
        if WATCHED.load(Ordering::Acquire) != 0
            || !names.is_empty()
            || !ENABLED.load(Ordering::Acquire).is_empty()
        {
            return TestResult::Fail("an interrupt was set up that this CPU does not have");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/hwp_notify", smoke_intel_hwp_notification_absent);
}
