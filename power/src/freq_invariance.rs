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
//! scheduler (`arch_scale_freq_tick`).
//!
//! APERF counts at the frequency that the CPU has and MPERF at its base
//! frequency, both only while it is not idle. What the highest frequency is
//! cannot be told, as it depends on how many cores are busy and how hot they
//! are. Linux takes the one for four busy cores on Intel, and the middle between
//! the nominal and the highest one on AMD. A machine that does not say counts as
//! always at its highest frequency.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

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

/// What a CPU's counters were at its last tick. Only the CPU itself uses it, with
/// interrupts masked.
#[repr(align(64))]
struct Counters {
    seen: AtomicBool,
    aperf: AtomicU64,
    mperf: AtomicU64,
}

static COUNTERS: [Counters; MAX_CPUS] = [const {
    Counters {
        seen: AtomicBool::new(false),
        aperf: AtomicU64::new(0),
        mperf: AtomicU64::new(0),
    }
}; MAX_CPUS];

/// `arch_set_max_freq_ratio`: without turbo the base frequency is the highest.
pub(crate) fn set_turbo_disabled(disabled: bool) {
    TURBO_DISABLED.store(disabled, Ordering::Relaxed);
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

/// [`narf_scheduler::pelt::set_frequency_hook`]: in the tick of `cpu`.
fn measure(cpu: usize) -> Option<u32> {
    let turbo = TURBO_RATIO.load(Ordering::Relaxed);
    if turbo == 0 {
        // `disable_freq_invariance_workfn` sets every CPU back.
        return Some(FULL as u32);
    }
    let last = COUNTERS.get(cpu)?;
    let (aperf, mperf) = if last.seen.load(Ordering::Relaxed) {
        // SAFETY: both could be read on this CPU before.
        unsafe { (rdmsr(MSR_APERF), rdmsr(MSR_MPERF)) }
    } else {
        let read = (rdmsr_or_gp_nested(MSR_APERF), rdmsr_or_gp_nested(MSR_MPERF));
        let (Ok(aperf), Ok(mperf)) = read else {
            TURBO_RATIO.store(0, Ordering::Relaxed);
            return Some(FULL as u32);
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
    let max_ratio = match TURBO_DISABLED.load(Ordering::Relaxed) {
        true => FULL,
        false => turbo,
    };
    let scale = scale(aperf - before.0, mperf - before.1, max_ratio);
    if scale.is_none() {
        // "Scheduler frequency invariance went wobbly, disabling!"
        TURBO_RATIO.store(0, Ordering::Relaxed);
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
    let Some(ratio) = ratio.filter(|&ratio| ratio != 0) else {
        return false;
    };
    TURBO_RATIO.store(ratio, Ordering::Relaxed);
    narf_scheduler::pelt::set_frequency_hook(measure);
    true
}

#[cfg(feature = "kernel-test")]
#[path = "freq_invariance_tests.rs"]
mod tests;
