// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// (C) Copyright 2012 Intel Corporation
// Linux sources for portions of this file:
// - drivers/cpufreq/intel_pstate.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/drivers/cpufreq/intel_pstate.c
//   Original authors: Dirk Brandewie
// Related Linux source: arch/x86/kernel/cpu/aperfmperf.c.
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28. intel_pstate_set_itmt_prio,
// hwp_get_cpu_scaling, hybrid_init_cpu_capacity_scaling,
// hybrid_update_cpu_capacity_scaling, hybrid_get_capacity_perf,
// hybrid_active_power, hybrid_get_cost and hybrid_register_perf_domain are
// adapted from that file. The ranking first runs when every CPU has its policy, instead
// of CPU by CPU.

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
//! A CPU that comes online or back from a system sleep reads its capabilities
//! again, and so does one that interrupts because they changed
//! ([`crate::hwp_notify`]). One that goes offline is left out. Each time the
//! capacities and the ranking are told anew (`hybrid_update_capacity`,
//! `intel_pstate_hwp_offline`, `intel_pstate_set_itmt_prio`).
//!
//! With the capacities each CPU gets an artificial energy model
//! ([`crate::energy_model`], `hybrid_register_perf_domain`), after which tasks
//! fill the low-power E cores first, then the E cores and then the P cores. It
//! is used while the governor is schedutil.

use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use narf_arch::x86_64::msr::rdmsr_safe_on_cpu;
use narf_lib::cpumask::CpuMask;
use narf_lib::percpu::{cpu_type, CpuType, MAX_CPUS};
use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::workqueue::{schedule_work, WorkFn, WorkRef, WorkStruct};

use crate::cpufreq_extra::PerfCaps;
use crate::energy_model::{self, ActivePower, Source, EM_MAX_POWER};

const MSR_PLATFORM_INFO: u32 = 0xce;

/// `INTEL_PSTATE_CORE_SCALING` and `HYBRID_SCALING_FACTOR_*`: kHz for one step
/// of performance.
const CORE_SCALING: u32 = 100_000;
const HYBRID_ADL: u32 = 78_741;
const HYBRID_MTL: u32 = 80_000;
const HYBRID_LNL: u32 = 86_957;

/// `HYBRID_EM_STATE_COUNT`: 40%, 60%, 80% and 100% of the capacity. The
/// "frequencies" are 2 to 5.
const EM_STATES: usize = 4;

/// `CPPC_MAX_PERF`: what some overclocked systems report for every CPU.
const CPPC_MAX_PERF: u64 = 0xff;

/// The cached HWP capabilities of a CPU, as far as they matter here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HwpPerf {
    pub(crate) cpu: u32,
    pub(crate) highest: u8,
}

/// What is known of the online CPUs.
#[derive(Debug, Default)]
pub(crate) struct HwpCpus {
    /// By CPU, those with an HWP policy.
    pub(crate) perfs: Vec<HwpPerf>,
    /// CPUs that do not have one yet.
    pub(crate) awaited: u32,
    /// CPUs that will not get one: its setup failed, or nobody tried. In Linux
    /// they have no `all_cpu_data`.
    pub(crate) left_out: u32,
}

impl HwpCpus {
    /// `awaited`: the CPU is yet to set up its policy.
    pub(crate) fn add(&mut self, hwp: HwpPerf, awaited: bool) {
        if awaited {
            self.awaited += 1;
        } else if hwp.highest == 0 {
            self.left_out += 1;
        } else {
            self.perfs.push(hwp);
        }
    }
}

/// `cpu->pstate.max_pstate_physical`: the performance at which MPERF counts.
static BASE_PERF: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];
/// Every CPU has its policy, or will not get one: they can be ranked.
static STARTED: AtomicBool = AtomicBool::new(false);
/// They have been ranked once.
static RANKED: AtomicBool = AtomicBool::new(false);
/// `hybrid_max_perf_cpu` is set: the scheduler knows the CPUs' capacities.
static CAPACITIES: AtomicBool = AtomicBool::new(false);
/// `hybrid_capacity_lock`: who tells the scheduler reads what the CPUs reach
/// under it, so that the last one to tell has read the last state.
static LOCK: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());
/// `sched_itmt_work`: rank the CPUs. In a task of its own, as that asks the
/// firmware and every CPU, and never twice at a time.
static RANK: WorkStruct = WorkStruct::new(WorkFn::Sync(rank_work));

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

/// `hybrid_get_capacity_perf`. `base`: [`BASE_PERF`] of the CPU.
fn capacity_perf(hwp: &HwpPerf, no_turbo: bool, base: u32) -> u32 {
    match no_turbo {
        true => base,
        false => u32::from(hwp.highest),
    }
}

/// `intel_pstate=no_cas`.
fn capacities_forbidden(cmdline: &str) -> bool {
    cmdline
        .split_ascii_whitespace()
        .any(|word| word == "intel_pstate=no_cas")
}

/// A CPU has its HWP policy, or will not get one. Once that is known of all, rank
/// them.
pub(crate) fn cpu_online() {
    let cpus = crate::cpufreq::hwp_cpus();
    if cpus.awaited == 0 && !cpus.perfs.is_empty() {
        STARTED.store(true, Ordering::Release);
        cpu_changed();
    }
}

/// A CPU has come online, or has other HWP capabilities than before: tell the
/// scheduler what it reaches, and rank the CPUs again.
pub(crate) fn cpu_changed() {
    refresh();
    if STARTED.load(Ordering::Acquire) {
        // SAFETY: `RANK` is a static.
        unsafe { schedule_work(&RANK) };
    }
}

fn rank_work(_: WorkRef) {
    let cpus = crate::cpufreq::hwp_cpus();
    if !RANKED.swap(true, Ordering::AcqRel) {
        return rank(&cpus);
    }
    let caps = crate::cpufreq_extra::cpc_perf_caps_by_msr();
    let (lowest, highest) = set_itmt_prios(&cpus.perfs, &caps);
    if CAPACITIES.load(Ordering::Acquire) {
        // One may be online for the first time.
        find_base_perfs(&cpus.perfs, &caps);
        refresh();
    } else if highest > lowest {
        narf_scheduler::sched_set_itmt_support();
    }
}

/// What the firmware says of a CPU.
fn caps_of(caps: &[(usize, PerfCaps)], cpu: u32) -> Option<&PerfCaps> {
    caps.iter()
        .find(|(at, _)| *at == cpu as usize)
        .map(|(_, caps)| caps)
}

/// `intel_pstate_set_itmt_prio` for each CPU. The lowest and the highest rank.
fn set_itmt_prios(cpus: &[HwpPerf], caps: &[(usize, PerfCaps)]) -> (i32, i32) {
    let (mut lowest, mut highest) = (i32::MAX, i32::MIN);
    for &hwp in cpus {
        let prio = itmt_prio(hwp, caps_of(caps, hwp.cpu));
        narf_scheduler::sched_set_itmt_core_prio(prio, hwp.cpu);
        lowest = lowest.min(prio);
        highest = highest.max(prio);
    }
    (lowest, highest)
}

/// `max_pstate_physical` of each CPU. Whether a step of performance is not the
/// same kHz on all of them (`hwp_is_hybrid`).
fn find_base_perfs(cpus: &[HwpPerf], caps: &[(usize, PerfCaps)]) -> bool {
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
        let scaling = cpu_scaling(factor, hybrid, cpu_type(hwp.cpu), caps_of(caps, hwp.cpu));
        hwp_is_hybrid |= scaling != CORE_SCALING;
        // It may have gone offline.
        let Ok(info) = rdmsr_safe_on_cpu(hwp.cpu, MSR_PLATFORM_INFO) else {
            continue;
        };
        let ratio = (info >> 8) as u32 & 0xff;
        if let Some(base) = BASE_PERF.get(hwp.cpu as usize) {
            base.store(base_perf(ratio, scaling), Ordering::Relaxed);
        }
    }
    hwp_is_hybrid
}

/// Rank the CPUs for the first time, and `hybrid_init_cpu_capacity_scaling`.
fn rank(cpus: &HwpCpus) {
    if cpus.left_out != 0 {
        let _ = writeln!(
            narf_console::Writer,
            "  cpufreq: {} CPUs without an HWP policy are not ranked",
            cpus.left_out
        );
    }
    let cpus = &cpus.perfs;
    let caps = crate::cpufreq_extra::cpc_perf_caps_by_msr();
    let (lowest, highest) = set_itmt_prios(cpus, &caps);
    let hwp_is_hybrid = find_base_perfs(cpus, &caps);
    // `cpu_smt_possible`.
    let smt = narf_scheduler::current().smt_active();
    let by_capacity = hwp_is_hybrid && !smt && !capacities_forbidden(narf_boot::cmdline());
    let how = if by_capacity {
        CAPACITIES.store(true, Ordering::Release);
        refresh();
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

/// What a CPU reaches has changed, or which CPUs there are
/// (`__hybrid_refresh_cpu_capacity_scaling`). Nothing to do where capacities are
/// not used. Not under the lock of the CPUs' policies.
pub(crate) fn refresh() {
    if !CAPACITIES.load(Ordering::Acquire) {
        return;
    }
    // Sets the driver up, if nobody has.
    let _ = crate::cpufreq_boost::no_turbo();
    let (cpus, no_turbo) = {
        let _lock = LOCK.lock();
        let no_turbo = crate::cpufreq_boost::no_turbo();
        let cpus = crate::cpufreq::hwp_cpus().perfs;
        tell_capacities(&cpus, no_turbo);
        (cpus, no_turbo)
    };
    // `hybrid_register_all_perf_domains` and `hybrid_update_perf_domain`, unless
    // no CPU reports any performance. They look at the capacities themselves,
    // so a refresh on another CPU does not disturb them.
    let base_of = |cpu: u32| BASE_PERF[cpu as usize].load(Ordering::Relaxed);
    if cpus
        .iter()
        .all(|hwp| capacity_perf(hwp, no_turbo, base_of(hwp.cpu)) == 0)
    {
        return;
    }
    for hwp in &cpus {
        match energy_model::registered(hwp.cpu) {
            true => energy_model::adjust_cpu_capacity(hwp.cpu),
            false => register_perf_domain(hwp.cpu),
        }
    }
}

/// `hybrid_active_power`: nothing is known of the power.
fn active_power(frequency: u64) -> Option<ActivePower> {
    Some(ActivePower {
        power: EM_MAX_POWER,
        frequency: if frequency == 0 { 2 } else { frequency },
    })
}

/// `hybrid_get_cost`. CPUs of one type fill up together. Those with the low
/// power E cores' cost, which have no L3 cache, come first. From 60% of their
/// capacity on the E cores cost no more, and the P cores follow them in the same
/// way.
fn em_cost(kind: CpuType, has_l3: bool, frequency: u64) -> u64 {
    match kind {
        CpuType::Atom => frequency + u64::from(has_l3),
        _ => frequency + 2,
    }
}

/// `hybrid_register_perf_domain`: each CPU is a domain of its own.
fn register_perf_domain(cpu: u32) {
    let kind = cpu_type(cpu);
    let has_l3 = narf_arch::x86_64::cache_topology::cpu_caches(cpu as usize)
        .iter()
        .any(|cache| cache.geometry.level == 3);
    let cost = |frequency: u64| Some(em_cost(kind, has_l3, frequency));
    let source = Source {
        nr_states: EM_STATES,
        active_power: &active_power,
        get_cost: Some(&cost),
        microwatts: false,
        set_inefficient: None,
    };
    let cpus = CpuMask::single(cpu as usize);
    // It says itself why it does not work.
    let _ = energy_model::register_perf_domain_no_update(cpu, &cpus, &source);
}

/// `hybrid_update_cpu_capacity_scaling`.
fn tell_capacities(cpus: &[HwpPerf], no_turbo: bool) {
    use narf_scheduler::cpu_capacity::{rebuild_sched_domains, set_cpu_capacity};
    let base_of = |cpu: u32| BASE_PERF[cpu as usize].load(Ordering::Relaxed);
    let perf_of = |hwp: &HwpPerf| capacity_perf(hwp, no_turbo, base_of(hwp.cpu));
    let most = cpus.iter().map(perf_of).max().unwrap_or(0);
    let mut known = cpus.iter().peekable();
    for cpu in 0..narf_lib::smp::cpu_count().min(MAX_CPUS as u32) {
        let (perf, of, ratio) = match known.next_if(|hwp| hwp.cpu == cpu) {
            Some(hwp) if most != 0 => {
                let perf = perf_of(hwp);
                (perf, most, (perf << 10).checked_div(base_of(cpu)))
            }
            // `hybrid_clear_cpu_capacity`: no CPU reports any performance.
            Some(_) => (1, 1, Some(1 << 10)),
            // It went offline, or has no policy.
            None => (1, 1, None),
        };
        set_cpu_capacity(cpu, u64::from(perf), u64::from(of));
        crate::freq_invariance::set_cpu_ratio(cpu as usize, ratio);
    }
    rebuild_sched_domains();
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
        if capacity_perf(&hwp, false, 40) != 62 || capacity_perf(&hwp, true, 40) != 40 {
            return TestResult::Fail("without turbo a CPU reaches its base performance");
        }
        // One is not ready yet, and one will never be.
        let mut cpus = HwpCpus::default();
        let without = HwpPerf { highest: 0, ..hwp };
        cpus.add(hwp, false);
        cpus.add(without, true);
        cpus.add(without, false);
        if (cpus.awaited, cpus.left_out) != (1, 1) || cpus.perfs != [hwp] {
            return TestResult::Fail("a CPU whose HWP setup failed holds up the others");
        }
        if !capacities_forbidden("quiet intel_pstate=no_cas")
            || capacities_forbidden("intel_pstate=active")
        {
            return TestResult::Fail("intel_pstate=no_cas is not understood");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/hybrid", smoke_intel_hwp_ranks_cores);

    /// `hybrid_active_power` and `hybrid_get_cost`: the four states of a low
    /// power E core, an E core and a P core.
    fn smoke_intel_hybrid_energy_costs_match_linux() -> TestResult {
        let mut states = [0; EM_STATES];
        let mut from = 0;
        for state in &mut states {
            let Some(at) = active_power(from).filter(|at| at.power == EM_MAX_POWER) else {
                return TestResult::Fail("a state has no power, or the wrong one");
            };
            *state = at.frequency;
            from = at.frequency + 1;
        }
        let costs = |kind, has_l3| states.map(|state| em_cost(kind, has_l3, state));
        if states != [2, 3, 4, 5]
            || costs(CpuType::Atom, false) != [2, 3, 4, 5]
            || costs(CpuType::Atom, true) != [3, 4, 5, 6]
            || costs(CpuType::Core, true) != [4, 5, 6, 7]
        {
            return TestResult::Fail("the states or their costs are not Linux's");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/hybrid", smoke_intel_hybrid_energy_costs_match_linux);
}
