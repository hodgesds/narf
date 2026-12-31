// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2016, ARM Ltd.
// Copyright (C) 2011,2013,2014 Linaro Limited.
// Linux sources for portions of this file:
// - drivers/base/arch_topology.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/drivers/base/arch_topology.c
//   Original author: Juri Lelli
// - arch/arm64/kernel/topology.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/arch/arm64/kernel/topology.c
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28. topology_set_freq_scale,
// topology_set_scale_freq_source, topology_scale_freq_tick,
// topology_scale_freq_invariant, amu_scale_freq_tick, freq_inv_set_max_ratio,
// amu_fie_setup, cpuhp_topology_online and arch_freq_get_on_cpu are adapted from
// those files.

//! How fast each CPU of an Arm machine ran since its last tick, for the load
//! averages of the scheduler (`arch_scale_freq_capacity`), and the frequency that
//! the capacity of a CPU belongs to (`arch_scale_freq_ref`).
//!
//! Whoever knows best says it: the activity monitors of the CPU
//! ([`Source::Arch`]), the feedback counters of ACPI's CPPC ([`Source::Cppc`]),
//! or else the frequency that cpufreq has set ([`set_freq_scale`]). x86 has
//! `freq_invariance` in place of this module.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};

use narf_lib::cpumask::{AtomicCpuMask, CpuMask};
use narf_lib::percpu::MAX_CPUS;
use narf_scheduler::cpu_capacity::SCHED_CAPACITY_SCALE;

const SCALE: u64 = SCHED_CAPACITY_SCALE as u64;

/// What tells the scale of a CPU (`enum scale_freq_source`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Source {
    Cpufreq = 0,
    Cppc = 1,
    Arch = 2,
}

struct PerCpu {
    /// `arch_freq_scale`: 1/1024 of [`freq_ref`].
    scale: AtomicU32,
    /// `capacity_freq_ref`, in kHz. 0 while it is not known.
    reference: AtomicU32,
    /// `sft_data`.
    source: AtomicU8,
    /// `arch_max_freq_scale`: the rate of the constant counter in 1/2^20 of the
    /// reference frequency. All of it, so that the scale is 1024, until that is known.
    max_scale: AtomicU64,
    /// `cpu_amu_samples`. Only the CPU itself writes, with interrupts masked.
    core_before: AtomicU64,
    constant_before: AtomicU64,
    /// In jiffies.
    updated: AtomicU64,
}

static CPUS: [PerCpu; MAX_CPUS] = [const {
    PerCpu {
        scale: AtomicU32::new(SCHED_CAPACITY_SCALE),
        reference: AtomicU32::new(0),
        source: AtomicU8::new(Source::Cpufreq as u8),
        max_scale: AtomicU64::new(1 << 20),
        core_before: AtomicU64::new(0),
        constant_before: AtomicU64::new(0),
        updated: AtomicU64::new(0),
    }
}; MAX_CPUS];

/// `scale_freq_counters_mask`: the CPUs whose own counters tell.
static COUNTERS: AtomicCpuMask = AtomicCpuMask::new();
/// `amu_fie_cpus`.
static MONITORED: AtomicCpuMask = AtomicCpuMask::new();
/// `cpufreq_freq_invariance`: the cpufreq driver sets the frequencies.
static BY_CPUFREQ: AtomicBool = AtomicBool::new(false);
/// `cppc_scale_freq_tick`. 0: none.
static CPPC_TICK: AtomicUsize = AtomicUsize::new(0);

/// `arch_scale_freq_ref`: the frequency at which `cpu` has its full capacity, in
/// kHz. 0 while it is not known.
pub fn freq_ref(cpu: usize) -> u32 {
    CPUS.get(cpu)
        .map_or(0, |of| of.reference.load(Ordering::Relaxed))
}

/// Set [`freq_ref`], and with it the ratio for the activity monitors.
pub fn set_freq_ref(cpu: usize, khz: u32) {
    if let Some(of) = CPUS.get(cpu) {
        of.reference.store(khz, Ordering::Relaxed);
        set_max_ratio(of, u64::from(khz) * 1000);
    }
}

/// `freq_inv_set_max_ratio`.
fn set_max_ratio(of: &PerCpu, max_rate: u64) {
    if let Some(ratio) = max_ratio(counter_rate(), max_rate) {
        of.max_scale.store(ratio, Ordering::Relaxed);
    }
}

/// `ref_rate / max_rate * SCHED_CAPACITY_SCALE^2`. `None` where a rate is not
/// known or the reference is too slow.
fn max_ratio(ref_rate: u64, max_rate: u64) -> Option<u64> {
    let ratio = (ref_rate << 20).checked_div(max_rate)?;
    (ratio != 0).then_some(ratio)
}

/// `arch_timer_get_rate`: how fast the constant counter runs.
fn counter_rate() -> u64 {
    #[cfg(target_arch = "aarch64")]
    {
        narf_arch::aarch64::timer::calibrate()
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        0
    }
}

/// `arch_scale_freq_capacity`: in 1/1024 of [`freq_ref`].
pub fn freq_scale(cpu: usize) -> u32 {
    CPUS.get(cpu)
        .map_or(SCHED_CAPACITY_SCALE, |of| of.scale.load(Ordering::Relaxed))
}

/// `topology_set_freq_scale`: `cpus` now run at `khz`. Without effect where
/// counters tell. For any context.
pub fn set_freq_scale(cpus: &CpuMask, khz: u32, reference: u32) {
    if khz == 0 || reference == 0 || COUNTERS.intersects(cpus, Ordering::Relaxed) {
        return;
    }
    let scale = u64::from(khz) * SCALE / u64::from(reference);
    for cpu in cpus.iter() {
        CPUS[cpu].scale.store(scale as u32, Ordering::Relaxed);
    }
}

/// `topology_scale_freq_invariant`: whether the load averages know how fast the
/// CPUs run.
pub fn invariant() -> bool {
    BY_CPUFREQ.load(Ordering::Acquire)
        || COUNTERS.intersects(&narf_lib::smp::online_bitmap(), Ordering::Acquire)
}

/// Tell the scheduler what [`invariant`] says now if that is something new, and have
/// its tick call [`tick`].
fn publish() {
    static TOLD: AtomicBool = AtomicBool::new(false);
    let invariant = invariant();
    if TOLD.swap(invariant, Ordering::AcqRel) == invariant {
        return;
    }
    if invariant {
        narf_scheduler::pelt::set_frequency_hook(tick);
    }
    narf_scheduler::energy::set_frequency_invariant(invariant);
}

/// `cpufreq_freq_invariance`: a cpufreq driver that sets the frequencies came, or
/// went.
pub fn set_by_cpufreq(on: bool) {
    BY_CPUFREQ.store(on, Ordering::Release);
    publish();
}

/// `topology_set_scale_freq_source`: from now on counters tell the scale of
/// `cpus`. Those of the CPU itself stay in charge where they are.
pub fn set_source(source: Source, cpus: &CpuMask) {
    for cpu in cpus.iter() {
        let at = &CPUS[cpu].source;
        if at.load(Ordering::Relaxed) != Source::Arch as u8 {
            at.store(source as u8, Ordering::Release);
        }
    }
    COUNTERS.fetch_or(cpus, Ordering::AcqRel);
    publish();
}

/// `topology_clear_scale_freq_source`.
pub fn clear_source(source: Source, cpus: &CpuMask) {
    for cpu in cpus.iter() {
        let cleared = CPUS[cpu].source.compare_exchange(
            source as u8,
            Source::Cpufreq as u8,
            Ordering::AcqRel,
            Ordering::Relaxed,
        );
        if cleared.is_ok() {
            COUNTERS.clear(cpu, Ordering::AcqRel);
        }
    }
    publish();
}

/// What [`Source::Cppc`] does in the tick of a CPU, in hard interrupt context: the
/// scale since the last time, or `None` if it cannot tell.
pub fn set_cppc_tick(measure: fn(usize) -> Option<u32>) {
    CPPC_TICK.store(measure as usize, Ordering::Release);
}

/// `topology_scale_freq_tick` and `arch_scale_freq_capacity`, in the tick of
/// `cpu`, which is the running one.
fn tick(cpu: usize) -> Option<u32> {
    let of = CPUS.get(cpu)?;
    let source = of.source.load(Ordering::Acquire);
    let measured = if source == Source::Arch as u8 {
        monitors_tick(of)
    } else if source == Source::Cppc as u8 {
        cppc_tick(cpu)
    } else {
        None
    };
    if let Some(scale) = measured {
        of.scale.store(scale, Ordering::Relaxed);
    }
    Some(of.scale.load(Ordering::Relaxed))
}

/// The scale of `cpu` from [`Source::Cppc`] where its tick cannot read the
/// counters. In a task.
pub fn set_measured(cpu: usize, scale: u32) {
    let of = &CPUS[cpu];
    if of.source.load(Ordering::Acquire) == Source::Cppc as u8 {
        of.scale.store(scale, Ordering::Relaxed);
    }
}

fn cppc_tick(cpu: usize) -> Option<u32> {
    let measure = CPPC_TICK.load(Ordering::Acquire);
    if measure == 0 {
        return None;
    }
    // SAFETY: the only value but 0 is a function of this type, from
    // `set_cppc_tick`.
    let measure = unsafe { core::mem::transmute::<usize, fn(usize) -> Option<u32>>(measure) };
    measure(cpu)
}

// ── The activity monitors ──────────────────────────────────────────

/// What the monitors of the running CPU count: its cycles, and those of the
/// constant counter. `None` if it has none, and 0 for one that is not enabled or
/// counts wrongly (`update_freq_counters_refs`).
fn read_monitors() -> Option<(u64, u64)> {
    #[cfg(target_arch = "aarch64")]
    {
        use narf_arch::aarch64::amu;
        if !amu::supported() {
            return None;
        }
        // SAFETY: the kernel runs at EL1, and the CPU has them.
        Some(unsafe { (amu::core_cycles(), amu::constant_cycles()) })
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        None
    }
}

/// `amu_scale_freq_tick`.
fn monitors_tick(of: &PerCpu) -> Option<u32> {
    let (core, constant) = read_monitors()?;
    let core_before = of.core_before.swap(core, Ordering::Relaxed);
    let constant_before = of.constant_before.swap(constant, Ordering::Relaxed);
    let max_scale = of.max_scale.load(Ordering::Relaxed);
    let scale = monitors_scale((core_before, core), (constant_before, constant), max_scale)?;
    of.updated
        .store(narf_time::timer::jiffies(), Ordering::Relaxed);
    Some(scale)
}

/// The scale between two readings of the monitors. `None` if one of them did not
/// go on, as after a power down that lost its value.
fn monitors_scale(core: (u64, u64), constant: (u64, u64), max_scale: u64) -> Option<u32> {
    let core = core.1.checked_sub(core.0).filter(|&more| more != 0)?;
    let constant = constant
        .1
        .checked_sub(constant.0)
        .filter(|&more| more != 0)?;
    let scale = (core.wrapping_mul(max_scale) >> 10) / constant;
    Some(scale.min(SCALE) as u32)
}

/// `arch_cpu_idle_enter`: `cpu` goes idle. What it did since its last tick counts
/// before it stops. On that CPU, with interrupts masked or not.
pub(crate) fn idle_enter(cpu: usize) {
    if !MONITORED.contains(cpu, Ordering::Relaxed) {
        return;
    }
    narf_lib::sync::without_interrupts(|| {
        let of = &CPUS[cpu];
        let due = of.updated.load(Ordering::Relaxed) < narf_time::timer::jiffies();
        if due && narf_lib::percpu::current_cpu() == cpu {
            if let Some(scale) = monitors_tick(of) {
                of.scale.store(scale, Ordering::Relaxed);
            }
        }
    });
}

/// `freq_counters_valid`: whether both monitors of `cpu` count.
fn monitors_valid(cpu: usize) -> bool {
    /// On the CPU itself.
    fn take(cpu: u64) -> u64 {
        let Some(of) = CPUS.get(cpu as usize) else {
            return 0;
        };
        let Some((core, constant)) = read_monitors() else {
            return 0;
        };
        of.core_before.store(core, Ordering::Relaxed);
        of.constant_before.store(constant, Ordering::Relaxed);
        u64::from(core != 0 && constant != 0)
    }
    narf_lib::smp_call::call_on_cpu(cpu as u32, take, cpu as u64) == Ok(1)
}

/// `amu_fie_setup`: `cpus` got a cpufreq policy. Their monitors tell the scale if
/// all of them have some.
pub(crate) fn policy_created(cpus: &CpuMask) {
    if MONITORED.contains_all(cpus, Ordering::Acquire) || !cpus.iter().all(monitors_valid) {
        return;
    }
    MONITORED.fetch_or(cpus, Ordering::AcqRel);
    set_source(Source::Arch, cpus);
}

/// `cpuhp_topology_online`: `cpu` came online, whose policy governs `online` and
/// had `related` CPUs. One without monitors has all of them do without.
pub(crate) fn cpu_online(cpu: usize, online: &CpuMask, related: &CpuMask) {
    if MONITORED.is_empty(Ordering::Acquire) || MONITORED.contains(cpu, Ordering::Acquire) {
        return;
    }
    if !MONITORED.contains_all(&online.without(cpu), Ordering::Acquire) {
        return;
    }
    if !monitors_valid(cpu) {
        clear_source(Source::Arch, related);
        MONITORED.fetch_and_not(related, Ordering::AcqRel);
        return;
    }
    MONITORED.set(cpu, Ordering::AcqRel);
    set_source(Source::Arch, &CpuMask::single(cpu));
}

/// Why [`average_khz`] has nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoAverage {
    /// `-EOPNOTSUPP`: the CPU has no monitors.
    Unsupported,
    /// `-EAGAIN`: no CPU of the domain had a tick lately.
    Idle,
}

/// `arch_freq_get_on_cpu`: the average frequency of `cpu` in its last tick, in
/// kHz. While it is idle that of another one in `online`, the CPUs of its
/// policy, for they run at the same frequency.
pub fn average_khz(cpu: usize, online: &CpuMask) -> Result<u32, NoAverage> {
    /// `AMU_SAMPLE_EXP_MS`.
    const EXPIRES_MS: u64 = 20;
    let known = |cpu: usize| MONITORED.contains(cpu, Ordering::Acquire) && freq_ref(cpu) != 0;
    if !known(cpu) {
        return Err(NoAverage::Unsupported);
    }
    let expires = narf_time::timer::msecs_to_jiffies(EXPIRES_MS);
    let now = narf_time::timer::jiffies();
    let fresh = |cpu: &usize| {
        let updated = CPUS[*cpu].updated.load(Ordering::Relaxed);
        updated != 0 && updated + expires >= now
    };
    let mut candidates = core::iter::once(cpu).chain(online.iter_wrap(cpu + 1));
    let from = candidates.find(fresh).ok_or(NoAverage::Idle)?;
    Ok((u64::from(freq_scale(from)) * u64::from(freq_ref(from)) / SCALE) as u32)
}

#[cfg(feature = "kernel-test")]
#[path = "freq_scale_tests.rs"]
pub(crate) mod tests;
