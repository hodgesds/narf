// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// SPDX-FileCopyrightText: Linux kernel contributors
//
// Adapted from Linux v7.1-rc5 (ecd997b0189a):
// - arch/x86/kernel/cpu/aperfmperf.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/arch/x86/kernel/cpu/aperfmperf.c
// - arch/x86/kernel/acpi/cppc.c (GPL-2.0), amd_set_max_freq_ratio
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/arch/x86/kernel/acpi/cppc.c
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-11. The MSRs are read through a function, so that
// the tests can give their own. A counter that went back is measured anew
// instead of by a resume hook.

//! How fast each CPU ran since its last tick, for the load averages of the
//! scheduler (`arch_scale_freq_tick`) and for `/proc/cpuinfo`
//! (`arch_freq_get_on_cpu`, through [`crate::cpu_frequency`]).
//!
//! APERF counts at the frequency that the CPU has and MPERF at its base
//! frequency, both only while it is not idle. What the highest frequency is
//! cannot be told, as it depends on how many cores are busy and how hot they
//! are. Linux takes the one for four busy cores on Intel, and the middle between
//! the nominal and the highest one on AMD. A machine that does not say counts as
//! always at its highest frequency.

use core::sync::atomic::{fence, AtomicBool, AtomicU32, AtomicU64, Ordering};

use narf_arch::x86_64::cpuid::cpuid;
use narf_arch::x86_64::msr::{rdmsr, rdmsr_or_gp, rdmsr_or_gp_nested};
use narf_lib::percpu::MAX_CPUS;

const MSR_PLATFORM_INFO: u32 = 0xce;
const MSR_MPERF: u32 = 0xe7;
const MSR_APERF: u32 = 0xe8;
const MSR_MISC_ENABLE: u32 = 0x1a0;
const MISC_ENABLE_TURBO_DISABLE: u64 = 1 << 38;
const MSR_TURBO_RATIO_LIMIT: u32 = 0x1ad;
const MSR_TURBO_RATIO_LIMIT1: u32 = 0x1ae;
const MSR_ATOM_CORE_RATIOS: u32 = 0x66a;
const MSR_ATOM_CORE_TURBO_RATIOS: u32 = 0x66c;

/// `SCHED_CAPACITY_SHIFT`.
const SHIFT: u32 = 10;
const FULL: u64 = 1 << SHIFT;

/// `arch_turbo_freq_ratio`: the highest frequency in 1/1024 of the base one. 0
/// while that is not known (`arch_scale_freq_key`).
static TURBO_RATIO: AtomicU64 = AtomicU64::new(0);
static TURBO_DISABLED: AtomicBool = AtomicBool::new(false);
/// `arch_cpu_scale->freq_ratio`: a CPU's own highest frequency in 1/1024 of its
/// base one, where the CPUs are of unequal capacity. 0 elsewhere.
static CPU_RATIO: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];

/// What a CPU's counters were at its last tick, and how far they went in it
/// (`cpu_samples`). Only the CPU itself writes, with interrupts masked. Other
/// CPUs read the last tick's counts under `seq`, as Linux's
/// `arch_freq_get_on_cpu` does.
#[repr(align(64))]
struct Counters {
    seen: AtomicBool,
    aperf: AtomicU64,
    mperf: AtomicU64,
    /// Odd while the counts below are written.
    seq: AtomicU32,
    acnt: AtomicU64,
    mcnt: AtomicU64,
    /// When the counts were taken, in TSC cycles. 0 before the first.
    at: AtomicU64,
}

impl Counters {
    const fn new() -> Self {
        Self {
            seen: AtomicBool::new(false),
            aperf: AtomicU64::new(0),
            mperf: AtomicU64::new(0),
            seq: AtomicU32::new(0),
            acnt: AtomicU64::new(0),
            mcnt: AtomicU64::new(0),
            at: AtomicU64::new(0),
        }
    }

    /// Keep the counts of the tick at cycle `at`. Only the CPU itself, with
    /// interrupts masked.
    fn publish(&self, sample: TickSample) {
        let seq = self.seq.load(Ordering::Relaxed);
        self.seq.store(seq.wrapping_add(1), Ordering::Relaxed);
        fence(Ordering::Release);
        self.acnt.store(sample.aperf, Ordering::Relaxed);
        self.mcnt.store(sample.mperf, Ordering::Relaxed);
        self.at.store(sample.at, Ordering::Relaxed);
        self.seq.store(seq.wrapping_add(2), Ordering::Release);
    }

    /// The counts of the last tick, never half of one and half of another.
    fn sample(&self) -> Option<TickSample> {
        loop {
            let seq = self.seq.load(Ordering::Acquire);
            if seq & 1 != 0 {
                core::hint::spin_loop();
                continue;
            }
            let sample = TickSample {
                aperf: self.acnt.load(Ordering::Relaxed),
                mperf: self.mcnt.load(Ordering::Relaxed),
                at: self.at.load(Ordering::Relaxed),
            };
            fence(Ordering::Acquire);
            if self.seq.load(Ordering::Relaxed) == seq {
                return (sample.at != 0).then_some(sample);
            }
        }
    }
}

static COUNTERS: [Counters; MAX_CPUS] = [const { Counters::new() }; MAX_CPUS];

/// Whether APERF and MPERF can be read. A read that faulted turns this off for
/// good (Linux clears `X86_FEATURE_APERFMPERF`'s use).
static READABLE: AtomicBool = AtomicBool::new(true);

/// How far APERF and MPERF went in one tick of a CPU, and when it was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TickSample {
    pub(crate) aperf: u64,
    pub(crate) mperf: u64,
    /// TSC cycles.
    pub(crate) at: u64,
}

/// How far APERF and MPERF went in the last tick of `cpu` (`cpu_samples`, for
/// `arch_freq_get_on_cpu`). `None` before its second tick. Every CPU reads its
/// own counters over its own tick, so the two threads of a core agree as their
/// counters do, whatever else runs on them.
pub(crate) fn last_tick(cpu: usize) -> Option<TickSample> {
    COUNTERS.get(cpu)?.sample()
}

/// `arch_set_max_freq_ratio`: without turbo the base frequency is the highest.
pub(crate) fn set_turbo_disabled(disabled: bool) {
    TURBO_DISABLED.store(disabled, Ordering::Relaxed);
}

/// The `freq_ratio` part of `arch_set_cpu_capacity`. It is that of what the CPU
/// may reach now, with turbo or without.
pub(crate) fn set_cpu_ratio(cpu: usize, ratio: Option<u32>) {
    if let Some(own) = CPU_RATIO.get(cpu) {
        own.store(ratio.unwrap_or(0), Ordering::Relaxed);
    }
}

/// `scale_freq_tick`: the frequency in 1/1024 of the highest one. `None` if the
/// counters make no sense.
fn scale(aperf: u64, mperf: u64, max_ratio: u64) -> Option<u32> {
    let done = aperf.checked_mul(1 << (2 * SHIFT))?;
    let most = mperf.checked_mul(max_ratio)?;
    match done.checked_div(most)? {
        0 => None,
        scale => Some(scale.min(FULL) as u32),
    }
}

/// `arch_scale_freq_tick`: how far APERF and MPERF went since the last tick of
/// `cpu`, also kept for [`last_tick`]. `None` at the first tick, after the
/// counters went back, or when they cannot be read.
fn tick_counts(cpu: usize) -> Option<(u64, u64)> {
    if !READABLE.load(Ordering::Relaxed) {
        return None;
    }
    let last = COUNTERS.get(cpu)?;
    let (aperf, mperf) = if last.seen.load(Ordering::Relaxed) {
        // SAFETY: both could be read on this CPU before.
        unsafe { (rdmsr(MSR_APERF), rdmsr(MSR_MPERF)) }
    } else {
        let read = (rdmsr_or_gp_nested(MSR_APERF), rdmsr_or_gp_nested(MSR_MPERF));
        let (Ok(aperf), Ok(mperf)) = read else {
            READABLE.store(false, Ordering::Relaxed);
            give_up();
            return None;
        };
        (aperf, mperf)
    };
    let before = (
        last.aperf.swap(aperf, Ordering::Relaxed),
        last.mperf.swap(mperf, Ordering::Relaxed),
    );
    // `init_counter_refs`, at the first tick and after the CPU was off.
    if !last.seen.swap(true, Ordering::Relaxed) || aperf < before.0 || mperf < before.1 {
        return None;
    }
    let counts = (aperf - before.0, mperf - before.1);
    last.publish(TickSample {
        aperf: counts.0,
        mperf: counts.1,
        at: narf_time::now_cycles(),
    });
    Some(counts)
}

/// The highest frequency is not known, or not any more. Without it no tasks are
/// placed by energy.
fn give_up() {
    TURBO_RATIO.store(0, Ordering::Relaxed);
    narf_scheduler::energy::set_frequency_invariant(false);
}

/// [`narf_scheduler::pelt::set_frequency_hook`]: in the tick of `cpu`.
fn measure(cpu: usize) -> Option<u32> {
    // The counts are kept for `/proc/cpuinfo` even when the scheduler does
    // not scale by them, as `arch_scale_freq_tick` keeps them.
    let counts = tick_counts(cpu);
    // Linux has a hook of its own for this (`cpufreq_update_util`).
    crate::hwp_boost::tick();
    let turbo = TURBO_RATIO.load(Ordering::Relaxed);
    if turbo == 0 {
        // `disable_freq_invariance_workfn` sets every CPU back.
        return Some(FULL as u32);
    }
    let (aperf, mperf) = counts?;
    let own = CPU_RATIO
        .get(cpu)
        .map_or(0, |own| own.load(Ordering::Relaxed));
    let max_ratio = match TURBO_DISABLED.load(Ordering::Relaxed) {
        _ if own != 0 => u64::from(own),
        true => FULL,
        false => turbo,
    };
    let scale = scale(aperf, mperf, max_ratio);
    if scale.is_none() {
        // "Scheduler frequency invariance went wobbly, disabling!"
        give_up();
    }
    Some(scale.unwrap_or(FULL as u32))
}

/// `amd_set_max_freq_ratio`: "midpoint between max_boost and max_P".
fn amd_ratio(highest_perf: u64, nominal_perf: u64) -> Option<u64> {
    let boost = (highest_perf << SHIFT).checked_div(nominal_perf)?;
    Some((boost + FULL) >> 1)
}

/// `skx_set_max_freq_ratio`: the ratio for the first group of at least `cores`.
fn turbo_of_group(ratios: u64, counts: u64, cores: u64) -> Option<u64> {
    (0..64)
        .step_by(8)
        .find(|shift| (counts >> shift) & 0xff >= cores)
        .map(|shift| (ratios >> shift) & 0xff)
}

/// `knl_set_max_freq_ratio`: the ratio after the first step down.
fn turbo_of_knl(limit: u64) -> Option<u64> {
    let mut ratio = (limit >> 8) & 0xff;
    for shift in (16..56).step_by(8) {
        let step = (limit >> (shift + 5)) & 0x7;
        if step != 0 {
            ratio = ratio.checked_sub(step)?;
            return Some(ratio);
        }
    }
    None
}

/// `intel_set_max_freq_ratio`, for a family 6 CPU of this model.
fn intel_ratio(model: u32, read: impl Fn(u32) -> Option<u64>) -> Option<u64> {
    let silvermont = || {
        let base = (read(MSR_ATOM_CORE_RATIOS)? >> 16) & 0x3f;
        Some((base, read(MSR_ATOM_CORE_TURBO_RATIOS)? & 0x3f))
    };
    let others = || {
        let base = (read(MSR_PLATFORM_INFO)? >> 8) & 0xff;
        let limit = read(MSR_TURBO_RATIO_LIMIT)?;
        let group = |cores| turbo_of_group(limit, read(MSR_TURBO_RATIO_LIMIT1)?, cores);
        let special = match model {
            // Goldmont, Goldmont D and Goldmont Plus.
            0x5c | 0x5f | 0x7a => group(1),
            // Knights Landing and Knights Mill.
            0x57 | 0x85 => turbo_of_knl(limit),
            // Skylake X.
            0x55 => group(4),
            _ => None,
        };
        let turbo = special.unwrap_or(match (limit >> 24) & 0xff {
            // "The CPU may have less than 4 cores".
            0 => limit & 0xff,
            four_cores => four_cores,
        });
        Some((base, turbo))
    };
    let (base, turbo) = silvermont().or_else(others)?;
    // Some hypervisors have the counters "but then fill all MSR's with zeroes".
    (turbo << SHIFT)
        .checked_div(base)
        .filter(|&ratio| ratio != 0)
}

/// Find out what the highest frequency is, and have the scheduler ask in every
/// tick (`bp_init_freq_invariance`, `init_freq_invariance_cppc`). After the
/// cpufreq driver, which reads what AMD's CPUs can do.
pub fn install() -> bool {
    // SAFETY: CPUID leaf 0 is architectural; leaf 6 is guarded by its maximum.
    let has_counters = unsafe { cpuid(0, 0).0 >= 6 && cpuid(6, 0).2 & 1 != 0 };
    if !has_counters {
        return false;
    }
    let ratio = if crate::cpufreq::vendor_amd() {
        crate::cpufreq_extra::boost_and_nominal_perf()
            .and_then(|(highest, nominal)| amd_ratio(highest, nominal))
    } else if crate::cpufreq::vendor_intel() {
        let disabled =
            rdmsr_or_gp(MSR_MISC_ENABLE).is_ok_and(|v| v & MISC_ENABLE_TURBO_DISABLE != 0);
        set_turbo_disabled(disabled);
        match crate::cpufreq_extra::family_model() {
            (6, model) => intel_ratio(model, |msr| rdmsr_or_gp(msr).ok()),
            _ => None,
        }
    } else {
        None
    };
    let ratio = ratio.filter(|&ratio| ratio != 0);
    if let Some(ratio) = ratio {
        TURBO_RATIO.store(ratio, Ordering::Relaxed);
    }
    // Every tick reads the counters, for `/proc/cpuinfo`, even when the
    // highest frequency is not known and nothing is scaled.
    narf_scheduler::pelt::set_frequency_hook(measure);
    narf_scheduler::energy::set_frequency_invariant(ratio.is_some());
    ratio.is_some()
}

#[cfg(feature = "kernel-test")]
#[path = "freq_invariance_tests.rs"]
mod tests;
