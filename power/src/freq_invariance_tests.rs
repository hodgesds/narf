// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Tests of the frequency scale against arch/x86/kernel/cpu/aperfmperf.c.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

/// `scale_freq_tick`.
fn smoke_freq_invariance_scale() -> TestResult {
    // At its base frequency, at half of it, and beyond the highest one.
    let turbo = FULL * 3 / 2;
    for (aperf, mperf, ratio, expected) in [
        (1_000_000, 1_000_000, FULL, Some(1024)),
        (1_000_000, 1_000_000, turbo, Some(682)),
        (500_000, 1_000_000, turbo, Some(341)),
        (1_500_000, 1_000_000, turbo, Some(1024)),
        (2_000_000, 1_000_000, turbo, Some(1024)),
        // Nothing to go by.
        (1_000_000, 0, turbo, None),
        (0, 1_000_000, turbo, None),
        (u64::MAX / 2, 1_000_000, turbo, None),
        (1, u64::MAX / 2, turbo, None),
    ] {
        if scale(aperf, mperf, ratio) != expected {
            return TestResult::Fail("the frequency scale differs from Linux's");
        }
    }
    TestResult::Pass
}
kernel_test_in!("power/freq-invariance", smoke_freq_invariance_scale);

/// `amd_set_max_freq_ratio` and `intel_set_max_freq_ratio`.
fn smoke_freq_invariance_ratio() -> TestResult {
    // Preferred cores: numerator 166, nominal 124.
    if amd_ratio(166, 124) != Some(1197) || amd_ratio(166, 0).is_some() {
        return TestResult::Fail("AMD's is the middle between nominal and highest");
    }
    let machine = |msrs: &'static [(u32, u64)]| {
        move |msr: u32| {
            msrs.iter()
                .find(|(index, _)| *index == msr)
                .map(|&(_, v)| v)
        }
    };
    let core = machine(&[
        (MSR_PLATFORM_INFO, 36 << 8),
        (MSR_TURBO_RATIO_LIMIT, 0x2f30_3132),
    ]);
    if intel_ratio(0x9e, core) != Some(47 * 1024 / 36) {
        return TestResult::Fail("it is the turbo frequency for four cores");
    }
    let two_cores = machine(&[
        (MSR_PLATFORM_INFO, 20 << 8),
        (MSR_TURBO_RATIO_LIMIT, 0x1c1e),
    ]);
    if intel_ratio(0x4e, two_cores) != Some(30 * 1024 / 20) {
        return TestResult::Fail("a CPU with two cores has the one for a single core");
    }
    let skylake_x = machine(&[
        (MSR_PLATFORM_INFO, 25 << 8),
        (MSR_TURBO_RATIO_LIMIT, 0x2022_2426),
        (MSR_TURBO_RATIO_LIMIT1, 0x1410_0802),
    ]);
    if intel_ratio(0x55, skylake_x) != Some(0x24 * 1024 / 25)
        || intel_ratio(0x5c, skylake_x) != Some(0x26 * 1024 / 25)
    {
        return TestResult::Fail("the ratios are for groups of cores");
    }
    let knights = machine(&[
        (MSR_PLATFORM_INFO, 13 << 8),
        (MSR_TURBO_RATIO_LIMIT, (2 << 29) | (1 << 21) | (15 << 8)),
    ]);
    if intel_ratio(0x57, knights) != Some(14 * 1024 / 13) {
        return TestResult::Fail("it is the ratio after the first step down");
    }
    let silvermont = machine(&[
        (MSR_ATOM_CORE_RATIOS, 16 << 16),
        (MSR_ATOM_CORE_TURBO_RATIOS, 24),
    ]);
    if intel_ratio(0x37, silvermont) != Some(1536) {
        return TestResult::Fail("Silvermont has registers of its own");
    }
    let empty = machine(&[(MSR_PLATFORM_INFO, 0), (MSR_TURBO_RATIO_LIMIT, 0)]);
    if intel_ratio(0x9e, empty).is_some() || intel_ratio(0x9e, |_| None).is_some() {
        return TestResult::Fail("registers without a ratio say nothing");
    }
    TestResult::Pass
}
kernel_test_in!("power/freq-invariance", smoke_freq_invariance_ratio);

/// `cpu_samples`: what a CPU's tick kept is what `/proc/cpuinfo` reads, whole,
/// and two threads of one core whose ticks counted alike read alike.
fn smoke_freq_invariance_tick_sample() -> TestResult {
    let first = Counters::new();
    let sibling = Counters::new();
    if first.sample().is_some() {
        return TestResult::Fail("a CPU without a tick has no counts");
    }
    let tick = TickSample {
        aperf: 5_210_000,
        mperf: 4_700_000,
        at: 1234,
    };
    first.publish(tick);
    sibling.publish(tick);
    if first.sample() != Some(tick) || sibling.sample() != first.sample() {
        return TestResult::Fail("the counts of the last tick were not kept whole");
    }
    let next = TickSample {
        aperf: 4_170_000,
        mperf: 4_700_000,
        at: 2234,
    };
    first.publish(next);
    if first.sample() != Some(next) || first.seq.load(Ordering::Relaxed) & 1 != 0 {
        return TestResult::Fail("a later tick did not replace the counts");
    }
    TestResult::Pass
}
kernel_test_in!("power/freq-invariance", smoke_freq_invariance_tick_sample);
