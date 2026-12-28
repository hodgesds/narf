// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for the frequency scale of Arm CPUs, with CPUs that no machine has.

use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;

const FIRST: usize = MAX_CPUS - 8;

struct Restore;

impl Drop for Restore {
    fn drop(&mut self) {
        for cpu in FIRST..FIRST + 2 {
            clear_source(Source::Cppc, &CpuMask::single(cpu));
            clear_source(Source::Arch, &CpuMask::single(cpu));
            CPUS[cpu]
                .scale
                .store(SCHED_CAPACITY_SCALE, Ordering::Relaxed);
            set_freq_ref(cpu, 0);
        }
    }
}

/// `amu_scale_freq_tick` with the ratio of `freq_inv_set_max_ratio`.
fn smoke_freq_scale_from_monitors() -> TestResult {
    // A counter of 25 MHz and CPUs of up to 2 GHz: 2^20 / 80.
    let ratio = max_ratio(25_000_000, 2_000_000_000);
    if ratio != Some(13_107)
        || max_ratio(0, 1_000_000).is_some()
        || max_ratio(25_000_000, 0).is_some()
    {
        return TestResult::Fail("the ratio of the counters is not Linux's");
    }
    let of = |core, constant| monitors_scale((100, core), (1000, constant), 13_107);
    // A tick of 1 ms has 25000 of the constant counter.
    let cases = [
        // 2 GHz, rounded down by the ratio, 1 GHz, and faster than the highest.
        (2_000_100, 26_000, Some(1023)),
        (1_000_100, 26_000, Some(511)),
        (3_000_100, 26_000, Some(1024)),
        // Half of the time idle, at 2 GHz while it ran.
        (1_000_100, 13_500, Some(1023)),
        // A counter that stands still, or lost its value in a power down.
        (100, 26_000, None),
        (2_000_100, 1000, None),
        (99, 26_000, None),
        (2_000_100, 0, None),
    ];
    for (core, constant, expected) in cases {
        if of(core, constant) != expected {
            return TestResult::Fail("the scale of a tick is not Linux's");
        }
    }
    TestResult::Pass
}
kernel_test_in!("power/freq_scale", smoke_freq_scale_from_monitors);

/// `workaround_amu_constcnt_list` and `workaround_amu_corecnt_list`.
#[cfg(target_arch = "aarch64")]
fn smoke_freq_scale_monitors_with_errata() -> TestResult {
    use narf_arch::aarch64::amu::{constant_cycles_wrong, core_cycles_wrong};
    use narf_arch::aarch64::cpu_facts::midr_model;
    // (part, variant and revision, whether the constant counter and that of the CPU
    // are wrong)
    let cases = [
        (0xd46, 0x11, (true, false)),
        (0xd46, 0x12, (false, false)),
        (0xd81, 0x01, (true, true)),
        (0xd81, 0x02, (true, false)),
        (0xd81, 0x10, (false, false)),
        (0xd4d, 0x13, (false, true)),
        (0xd8b, 0x13, (true, false)),
        (0xd8b, 0x20, (false, false)),
        // Neoverse N1.
        (0xd0c, 0x01, (false, false)),
    ];
    for (part, revision, expected) in cases {
        let midr = midr_model(0x41, part) | ((revision & 0xf0) << 16) | (revision & 0xf);
        if (constant_cycles_wrong(midr), core_cycles_wrong(midr)) != expected {
            return TestResult::Fail("the wrong CPUs have a counter that is not to be used");
        }
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("power/freq_scale", smoke_freq_scale_monitors_with_errata);

/// `topology_set_freq_scale`, and who is in charge
/// (`topology_set_scale_freq_source`).
fn smoke_freq_scale_sources() -> TestResult {
    let _restore = Restore;
    let (first, second) = (FIRST, FIRST + 1);
    let both: CpuMask = [first, second].into_iter().collect();
    let was_invariant = invariant();
    set_freq_ref(first, 2_000_000);
    if freq_ref(first) != 2_000_000 || freq_ref(second) != 0 || freq_scale(first) != 1024 {
        return TestResult::Fail("a CPU starts with another scale than 1024");
    }
    set_freq_scale(&both, 1_500_000, 2_000_000);
    if [first, second].map(freq_scale) != [768, 768] {
        return TestResult::Fail("cpufreq does not set the scale");
    }
    // Without a reference the scale stays.
    set_freq_scale(&both, 1_000_000, 0);
    set_measured(first, 100);
    if freq_scale(first) != 768 {
        return TestResult::Fail("one who is not in charge sets the scale");
    }
    set_source(Source::Cppc, &CpuMask::single(first));
    set_freq_scale(&both, 1_000_000, 2_000_000);
    set_measured(first, 100);
    if [first, second].map(freq_scale) != [100, 768] {
        return TestResult::Fail("cpufreq sets the scale of a CPU with counters");
    }
    // The CPU's own monitors win, whoever comes first.
    set_source(Source::Arch, &CpuMask::single(first));
    set_source(Source::Cppc, &CpuMask::single(first));
    set_measured(first, 200);
    clear_source(Source::Cppc, &both);
    if freq_scale(first) != 100 || CPUS[first].source.load(Ordering::Relaxed) != Source::Arch as u8
    {
        return TestResult::Fail("the CPPC takes a CPU from its own monitors");
    }
    clear_source(Source::Arch, &both);
    set_freq_scale(&CpuMask::single(first), 1_000_000, 2_000_000);
    if freq_scale(first) != 512 {
        return TestResult::Fail("cpufreq is not in charge again");
    }
    // Counters of a CPU that is not there say nothing of those that are.
    if invariant() != was_invariant {
        return TestResult::Fail("CPUs that are not online make the machine invariant");
    }
    if average_khz(first, &both) != Err(NoAverage::Unsupported) {
        return TestResult::Fail("a CPU without monitors has an average frequency");
    }
    TestResult::Pass
}
kernel_test_in!("power/freq_scale", smoke_freq_scale_sources);
