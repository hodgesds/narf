// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// (C) Copyright 2012 Intel Corporation
// Linux sources for portions of this file:
// - drivers/cpufreq/intel_pstate.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/cpufreq/intel_pstate.c
//   Original authors: Dirk Brandewie
// Related Linux source: arch/x86/kernel/cpu/aperfmperf.c.
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-24. intel_pstate_set_itmt_prio,
// hwp_get_cpu_scaling, hybrid_init_cpu_capacity_scaling,
// hybrid_update_cpu_capacity_scaling and hybrid_get_capacity_perf are adapted
// from that file. They run once when every CPU has its policy, instead of CPU
// by CPU.

//! What Intel's HWP tells the scheduler about the cores of a machine: which
//! ones are the better ones (ITMT), or, on a hybrid part without SMT, how much
//! each one can do.
//!
//! Every CPU's `IA32_HWP_CAPABILITIES` has the highest performance that it
//! reaches, on one scale for P and E cores. Where the values differ, tasks are
//! packed onto the better cores (`sched_set_itmt_support`), which are the P
//! cores and among them the favoured ones. On a hybrid part whose cores have
//! one thread each, the values are capacities
//! ([`narf_scheduler::cpu_capacity`]) and take the place of the ranking: small
//! tasks may stay on E cores, and one that outgrows its core moves up. Linux
//! does not do that with SMT, "because the capacity of SMT threads is not
//! deterministic even approximately". `intel_pstate=no_cas` keeps the ranking.
//!
//! LINUX-GAP: the energy model that `hybrid_register_perf_domain` adds is not
//! here (NARF has none), and neither is the HWP interrupt, after which Linux
//! reads the capabilities again (`hybrid_update_capacity`).

use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use narf_arch::x86_64::msr::rdmsr_safe_on_cpu;
use narf_lib::percpu::{cpu_type, CpuType, MAX_CPUS};

use crate::cpufreq_extra::PerfCaps;

const MSR_PLATFORM_INFO: u32 = 0xce;

/// `INTEL_PSTATE_CORE_SCALING` and `HYBRID_SCALING_FACTOR_*`: kHz for one step
/// of performance.
const CORE_SCALING: u32 = 100_000;
const HYBRID_ADL: u32 = 78_741;
const HYBRID_MTL: u32 = 80_000;
const HYBRID_LNL: u32 = 86_957;

/// `CPPC_MAX_PERF`: what some overclocked systems report for every CPU.
const CPPC_MAX_PERF: u64 = 0xff;

/// The cached HWP capabilities of a CPU, as far as they matter here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HwpPerf {
    pub(crate) cpu: u32,
    pub(crate) highest: u8,
    pub(crate) guaranteed: u8,
}

/// `cpu->pstate.max_pstate_physical`: the performance at which MPERF counts.
static BASE_PERF: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];
static STARTED: AtomicBool = AtomicBool::new(false);
/// `hybrid_max_perf_cpu` is set: the scheduler knows the CPUs' capacities.
static CAPACITIES: AtomicBool = AtomicBool::new(false);

/// `intel_hybrid_scaling_factor`, by model of family 6.
fn hybrid_scaling_factor(family: u32, model: u32) -> Option<u32> {
    match (family, model) {
        // Alder Lake, Raptor Lake and Bartlett Lake.
        (6, 0x97 | 0x9a | 0xb7 | 0xba | 0xbf | 0xd7) => Some(HYBRID_ADL),
        // Meteor Lake.
        (6, 0xaa) => Some(HYBRID_MTL),
        // Lunar Lake.
        (6, 0xbd) => Some(HYBRID_LNL),
        _ => None,
    }
}

/// `hwp_get_cpu_scaling`.
fn cpu_scaling(factor: Option<u32>, hybrid: bool, kind: CpuType, cppc: Option<&PerfCaps>) -> u32 {
    if let Some(factor) = factor {
        return match kind {
            CpuType::Atom => CORE_SCALING,
            _ => factor,
        };
    }
    if !hybrid {
        return CORE_SCALING;
    }
    // `intel_pstate_cppc_get_scaling`.
    cppc.filter(|caps| caps.nominal_perf != 0 && caps.nominal_freq != 0)
        .and_then(|caps| u32::try_from(caps.nominal_freq * 1000 / caps.nominal_perf).ok())
        .filter(|&scaling| scaling != 0)
        .unwrap_or(CORE_SCALING)
}

/// `max_pstate_physical`, from the ratio that `MSR_PLATFORM_INFO` has.
fn base_perf(ratio: u32, scaling: u32) -> u32 {
    match scaling {
        CORE_SCALING => ratio,
        _ => (ratio * CORE_SCALING).div_ceil(scaling),
    }
}

/// `intel_pstate_set_itmt_prio`: the CPU's rank.
fn itmt_prio(hwp: HwpPerf, cppc: Option<&PerfCaps>) -> i32 {
    cppc.map(|caps| caps.highest_perf)
        .filter(|&highest| highest != CPPC_MAX_PERF)
        .and_then(|highest| i32::try_from(highest).ok())
        .unwrap_or(i32::from(hwp.highest))
}

/// `hybrid_get_capacity_perf`.
fn capacity_perf(hwp: &HwpPerf, no_turbo: bool) -> u32 {
    u32::from(if no_turbo {
        hwp.guaranteed
    } else {
        hwp.highest
    })
}

/// `intel_pstate=no_cas`.
fn capacities_forbidden(cmdline: &str) -> bool {
    cmdline
        .split_ascii_whitespace()
        .any(|word| word == "intel_pstate=no_cas")
}

/// A CPU has its HWP policy. Once all have one, rank them, in a task of its own
/// (`sched_itmt_work`): that asks the firmware and every CPU.
pub(crate) fn cpu_online() {
    let Some(cpus) = crate::cpufreq::hwp_perfs() else {
        return;
    };
    if !STARTED.swap(true, Ordering::AcqRel) {
        narf_scheduler::spawn(async move { rank(&cpus) });
    }
}

/// `intel_pstate_set_itmt_prio` for each CPU, and
/// `hybrid_init_cpu_capacity_scaling`.
fn rank(cpus: &[HwpPerf]) {
    let caps = crate::cpufreq_extra::cpc_perf_caps_by_msr();
    let caps_of = |cpu: u32| {
        caps.iter()
            .find(|(at, _)| *at == cpu as usize)
            .map(|(_, caps)| caps)
    };
    let (mut lowest, mut highest) = (i32::MAX, i32::MIN);
    for &hwp in cpus {
        let prio = itmt_prio(hwp, caps_of(hwp.cpu));
        narf_scheduler::sched_set_itmt_core_prio(prio, hwp.cpu);
        lowest = lowest.min(prio);
        highest = highest.max(prio);
    }
    // `hybrid_init_cpu_capacity_scaling`.
    let (family, model) = crate::cpufreq_extra::family_model();
    let factor = hybrid_scaling_factor(family, model);
    // SAFETY: CPUID is always defined in kernel mode; leaf 7 is read only if it
    // exists.
    let hybrid = unsafe {
        use narf_arch::x86_64::cpuid::cpuid;
        cpuid(0, 0).0 >= 7 && cpuid(7, 0).3 & (1 << 15) != 0
    };
    let mut hwp_is_hybrid = false;
    for hwp in cpus {
        let scaling = cpu_scaling(factor, hybrid, cpu_type(hwp.cpu), caps_of(hwp.cpu));
        hwp_is_hybrid |= scaling != CORE_SCALING;
        let info = rdmsr_safe_on_cpu(hwp.cpu, MSR_PLATFORM_INFO).unwrap_or(0);
        let ratio = (info >> 8) as u32 & 0xff;
        if let Some(base) = BASE_PERF.get(hwp.cpu as usize) {
            base.store(base_perf(ratio, scaling), Ordering::Relaxed);
        }
    }
    // `cpu_smt_possible`.
    let smt = narf_scheduler::current().smt_active();
    let by_capacity = hwp_is_hybrid && !smt && !capacities_forbidden(narf_boot::cmdline());
    let how = if by_capacity {
        CAPACITIES.store(true, Ordering::Release);
        tell_capacities(cpus);
        "by capacity"
    } else if highest > lowest {
        narf_scheduler::sched_set_itmt_support();
        "best cores first (ITMT)"
    } else {
        return;
    };
    let _ = writeln!(
        narf_console::Writer,
        "  cpufreq: performance {lowest}..{highest}, tasks are placed {how}"
    );
}

/// `no_turbo` has changed, and with it what the CPUs reach
/// (`intel_pstate_update_limits_for_all`).
pub(crate) fn turbo_changed() {
    if !CAPACITIES.load(Ordering::Acquire) {
        return;
    }
    if let Some(cpus) = crate::cpufreq::hwp_perfs() {
        tell_capacities(&cpus);
    }
}

/// `hybrid_update_cpu_capacity_scaling`.
fn tell_capacities(cpus: &[HwpPerf]) {
    use narf_scheduler::cpu_capacity::{rebuild_sched_domains, set_cpu_capacity};
    let no_turbo = crate::cpufreq_boost::no_turbo();
    let most = cpus.iter().map(|hwp| capacity_perf(hwp, no_turbo)).max();
    let most = most.unwrap_or(0);
    for hwp in cpus {
        let base = BASE_PERF.get(hwp.cpu as usize);
        let base = base.map_or(0, |base| base.load(Ordering::Relaxed));
        // `hybrid_clear_cpu_capacity`, when no CPU reports any performance.
        let (perf, most, base) = match most {
            0 => (1, 1, 1),
            _ => (capacity_perf(hwp, no_turbo), most, base),
        };
        set_cpu_capacity(hwp.cpu, u64::from(perf), u64::from(most));
        crate::freq_invariance::set_cpu_ratio(hwp.cpu as usize, (perf << 10).checked_div(base));
    }
    rebuild_sched_domains();
}

/// The HWP capabilities of `slots`, by CPU, if every CPU has some.
pub(crate) fn all_perfs(slots: impl Iterator<Item = HwpPerf>, into: &mut Vec<HwpPerf>) -> bool {
    for hwp in slots {
        if hwp.highest == 0 {
            return false;
        }
        into.push(hwp);
    }
    !into.is_empty()
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// `hwp_get_cpu_scaling` and the performance at which MPERF counts, on a
    /// Lunar Lake (known factor) and an Arrow Lake (from CPPC).
    fn smoke_intel_hybrid_scaling_matches_linux() -> TestResult {
        let lunar = hybrid_scaling_factor(6, 0xbd);
        let p = cpu_scaling(lunar, true, CpuType::Core, None);
        let e = cpu_scaling(lunar, true, CpuType::Atom, None);
        if (p, e) != (HYBRID_LNL, CORE_SCALING) || base_perf(28, p) != 33 || base_perf(28, e) != 28
        {
            return TestResult::Fail("a P core of Lunar Lake does not scale as in Linux");
        }
        let caps = PerfCaps {
            nominal_perf: 45,
            nominal_freq: 3700,
            ..PerfCaps::default()
        };
        if hybrid_scaling_factor(6, 0xc6).is_some()
            || cpu_scaling(None, true, CpuType::Core, Some(&caps)) != 82_222
            || cpu_scaling(None, true, CpuType::Core, None) != CORE_SCALING
            || cpu_scaling(None, false, CpuType::Unknown, Some(&caps)) != CORE_SCALING
        {
            return TestResult::Fail("without a known factor CPPC does not decide");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/hybrid", smoke_intel_hybrid_scaling_matches_linux);

    /// `intel_pstate_set_itmt_prio` and `hybrid_get_capacity_perf`.
    fn smoke_intel_hwp_ranks_cores() -> TestResult {
        let hwp = HwpPerf {
            cpu: 3,
            highest: 62,
            guaranteed: 40,
        };
        let cppc = |highest_perf: u64| PerfCaps {
            highest_perf,
            ..PerfCaps::default()
        };
        if itmt_prio(hwp, None) != 62
            || itmt_prio(hwp, Some(&cppc(65))) != 65
            || itmt_prio(hwp, Some(&cppc(CPPC_MAX_PERF))) != 62
        {
            return TestResult::Fail("the rank is not CPPC's, or HWP's where that says nothing");
        }
        if capacity_perf(&hwp, false) != 62 || capacity_perf(&hwp, true) != 40 {
            return TestResult::Fail("without turbo a CPU reaches its guaranteed performance");
        }
        let mut cpus = Vec::new();
        let unknown = HwpPerf { highest: 0, ..hwp };
        if all_perfs([hwp, unknown].into_iter(), &mut cpus)
            || all_perfs([].into_iter(), &mut Vec::new())
        {
            return TestResult::Fail("the CPUs were ranked before all of them have a policy");
        }
        if !capacities_forbidden("quiet intel_pstate=no_cas")
            || capacities_forbidden("intel_pstate=active")
        {
            return TestResult::Fail("intel_pstate=no_cas is not understood");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/hybrid", smoke_intel_hwp_ranks_cores);
}
