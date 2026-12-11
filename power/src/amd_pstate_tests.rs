// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! amd-pstate active mode against Linux `drivers/cpufreq/amd-pstate.c`
//! and the cpufreq core's `cpufreq_set_policy` (v7.1-rc5), over test MSRs.
//!
//! The fixture is a six-core preferred-core desktop part (Ryzen 5 7600X):
//! CAP1 lowest 13, lowest nonlinear 91, nominal 143 on every CPU and a
//! highest-perf field that ranks the cores 186, 181, 186, 176, 166, 171;
//! `_CPC` nominal 4701 MHz and lowest 545 MHz; boost-ratio numerator 166.
//! Expected values are hand-computed with Linux's `perf_to_freq` and
//! `freq_to_perf`, which both round up:
//!
//!   perf_to_freq(166) = ceil(4701000 * 166 / 143) = 5457105
//!   perf_to_freq(91)  = ceil(4701000 *  91 / 143) = 2991546
//!   perf_to_freq(13)  = ceil(4701000 *  13 / 143) =  427364
//!   freq_to_perf(5457105) = ceil(166.0000032) = 167, clamped to 166
//!   freq_to_perf(2991546) = ceil(91.0000166)  = 92
//!   freq_to_perf(427364)  = ceil(13.0000097)  = 14

use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;

/// CAP1's highest-perf field per CPU: the cores' ranking.
const RANKINGS: [u8; 12] = [186, 186, 181, 181, 186, 186, 176, 176, 166, 166, 171, 171];
const NOMINAL_KHZ: u32 = 4_701_000;
const MAX_KHZ: u32 = 5_457_105;
const NONLINEAR_KHZ: u32 = 2_991_546;
const MIN_KHZ: u32 = 427_364;

fn cap1(highest: u8) -> u64 {
    (u64::from(highest) << 24) | (143 << 16) | (91 << 8) | 13
}

/// A non-server profile (`preferred_profile` 1) positively on
/// battery: powersave, EPP balance_performance. The AC and unknown
/// cases are covered by `ac_aware_default_policy`.
fn desktop() -> InitParams {
    InitParams {
        numerator: 166,
        nominal_freq: NOMINAL_KHZ,
        lowest_freq: 545_000,
        max_freq: None,
        prefcore: true,
        cpb: true,
        performance_profile: false,
        ac_online: Some(false),
    }
}

fn request(min: u8, max: u8, epp: u8) -> u64 {
    Request::build(min, max, 0, epp).0
}

/// The request in `cpu`'s MSR.
fn msr_req(cpu: u32) -> u64 {
    __msrs_for_test(cpu).map_or(u64::MAX, |m| m.0)
}

/// Bring up all twelve CPUs with a zero BIOS request.
fn bring_up(params: InitParams) -> Result<(), &'static str> {
    crate::cpufreq::__reset_for_test();
    for (cpu, &ranking) in RANKINGS.iter().enumerate() {
        __set_msrs_for_test(cpu as u32, cap1(ranking), 0, 0);
    }
    for cpu in 0..RANKINGS.len() as u32 {
        cpu_init(cpu, params).map_err(|_| "policy bring-up failed")?;
    }
    Ok(())
}

fn finish(r: Result<(), &'static str>) -> TestResult {
    crate::cpufreq::__reset_for_test();
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

/// `freq_to_perf` / `perf_to_freq`: DIV_ROUND_UP both ways, and the clamp
/// to `[lowest_perf, highest_perf]`.
fn smoke_amd_pstate_perf_freq_math() -> TestResult {
    let perf = Perf {
        highest_perf: 166,
        nominal_perf: 143,
        lowest_nonlinear_perf: 91,
        lowest_perf: 13,
        ..Perf::default()
    };
    if perf.perf_to_freq(NOMINAL_KHZ, 166) != MAX_KHZ
        || perf.perf_to_freq(NOMINAL_KHZ, 91) != NONLINEAR_KHZ
        || perf.perf_to_freq(NOMINAL_KHZ, 13) != MIN_KHZ
        || perf.perf_to_freq(NOMINAL_KHZ, 143) != NOMINAL_KHZ
    {
        return TestResult::Fail("perf_to_freq must be DIV_ROUND_UP(nominal_freq * perf, nominal)");
    }
    if perf.freq_to_perf(NOMINAL_KHZ, MAX_KHZ) != 166
        || perf.freq_to_perf(NOMINAL_KHZ, NONLINEAR_KHZ) != 92
        || perf.freq_to_perf(NOMINAL_KHZ, MIN_KHZ) != 14
        || perf.freq_to_perf(NOMINAL_KHZ, NOMINAL_KHZ) != 143
        || perf.freq_to_perf(NOMINAL_KHZ, 3_000_000) != 92
    {
        return TestResult::Fail("freq_to_perf must be DIV_ROUND_UP(freq * nominal, nominal_freq)");
    }
    if perf.freq_to_perf(NOMINAL_KHZ, 0) != 13 || perf.freq_to_perf(NOMINAL_KHZ, u32::MAX) != 166 {
        return TestResult::Fail("freq_to_perf must clamp to the perf range");
    }
    TestResult::Pass
}
kernel_test_in!("power/amd_pstate", smoke_amd_pstate_perf_freq_math);

/// Every CPU gets the PERF_CTL reset, the CPPC enable and the same
/// request, whatever its ranking: the request's max is the numerator
/// (166), never CAP1's highest-perf field. With the ranking as the
/// window top, as before this driver, the six cores' requests differed
/// (186, 181, 186, 176, 166, 171) and so did what the firmware gave them.
fn every_cpu_same_request() -> Result<(), &'static str> {
    bring_up(desktop())?;
    // Powersave on a desktop: min is the lowest nonlinear frequency's
    // perf (92), max the numerator, EPP balance_performance.
    let want = request(92, 166, cppc_epp::BALANCED_PERFORMANCE);
    for (cpu, &ranking) in RANKINGS.iter().enumerate() {
        let cpu = cpu as u32;
        let Some((req, enable, perf_ctl, _)) = __msrs_for_test(cpu) else {
            return Err("test MSRs missing");
        };
        if perf_ctl != 0 {
            return Err("MSR_AMD_PERF_CTL must be reset on every CPU");
        }
        if enable != ENABLE_BIT {
            return Err("CPPC must be enabled on every CPU");
        }
        if req != want || cppc_req_cached(cpu) != Some(want) {
            return Err("every CPU must get the same request, whatever its ranking");
        }
        let Some(p) = perf(cpu) else {
            return Err("policy missing");
        };
        if p.highest_perf != 166 || p.max_limit_perf != 166 || p.min_limit_perf != 92 {
            return Err("highest_perf and max_limit_perf must be the numerator");
        }
        if prefcore_ranking(cpu as usize) != Some(ranking) || !hw_prefcore(cpu as usize) {
            return Err("the ranking must stay CAP1's highest perf, apart from highest_perf");
        }
        let want_limits = Limits {
            min: NONLINEAR_KHZ,
            max: MAX_KHZ,
            cpuinfo_min: MIN_KHZ,
            cpuinfo_max: MAX_KHZ,
            nominal: NOMINAL_KHZ,
            max_freq: MAX_KHZ,
            lowest_nonlinear: NONLINEAR_KHZ,
        };
        if limits(cpu) != Some(want_limits) {
            return Err("every CPU must have the same frequency limits");
        }
        if policy(cpu) != Some(Policy::Powersave) || !boost_supported(cpu) {
            return Err("desktop default is powersave with boost");
        }
    }
    // The performance policy: min is the nominal perf, EPP 0, on every CPU.
    for cpu in 0..RANKINGS.len() as u32 {
        set_policy(cpu, Policy::Performance).map_err(|_| "performance refused")?;
    }
    let want = request(143, 166, cppc_epp::PERFORMANCE);
    if (0..RANKINGS.len() as u32).any(|cpu| msr_req(cpu) != want) {
        return Err("performance must request nominal..numerator on every CPU");
    }
    Ok(())
}

fn smoke_amd_pstate_every_cpu_same_request() -> TestResult {
    finish(every_cpu_same_request())
}
kernel_test_in!("power/amd_pstate", smoke_amd_pstate_every_cpu_same_request);

/// `amd_pstate_epp_cpu_init`'s default: the performance policy with the
/// firmware's EPP for a server or undefined PM profile, powersave with
/// balance_performance for every other one.
fn default_policy_by_pm_profile() -> Result<(), &'static str> {
    for profile in 0..=u8::MAX {
        // PM_ENTERPRISE_SERVER 4, PM_SOHO_SERVER 5, PM_PERFORMANCE_SERVER 7;
        // PM_UNSPECIFIED 0 and anything from NR_PM_PROFILES (9) up.
        let want = matches!(profile, 0 | 4 | 5 | 7) || profile >= 9;
        if pm_profile_performance(profile) != want {
            return Err("PM profile classified wrong");
        }
    }
    bring_up(desktop())?;
    if policy(0) != Some(Policy::Powersave)
        || epp(0) != Some((cppc_epp::BALANCED_PERFORMANCE, false))
        || epp_default(0) != Some(cppc_epp::BALANCED_PERFORMANCE)
    {
        return Err("a non-server profile on battery must default to powersave");
    }
    // A server whose firmware left EPP 0x40 in the request: performance,
    // and `default` stands for the firmware's EPP. The request carries
    // EPP 0 while the policy is performance.
    crate::cpufreq::__reset_for_test();
    __set_msrs_for_test(0, cap1(166), 0x40 << 24, 0);
    cpu_init(
        0,
        InitParams {
            prefcore: false,
            performance_profile: true,
            ..desktop()
        },
    )
    .map_err(|_| "server bring-up failed")?;
    if policy(0) != Some(Policy::Performance) || epp_default(0) != Some(0x40) {
        return Err("a server must default to performance with the firmware's EPP");
    }
    if msr_req(0) != request(143, 166, cppc_epp::PERFORMANCE) {
        return Err("performance must request nominal..numerator with EPP 0");
    }
    if hw_prefcore(0) {
        return Err("hw_prefcore must follow the detection");
    }
    Ok(())
}

fn smoke_amd_pstate_default_policy_by_pm_profile() -> TestResult {
    finish(default_policy_by_pm_profile())
}
kernel_test_in!(
    "power/amd_pstate",
    smoke_amd_pstate_default_policy_by_pm_profile
);

/// Powersave keeps the whole range, boost included, and the request's own
/// EPP; only performance pins EPP to 0, and refuses EPP writes.
fn powersave_keeps_range_and_epp() -> Result<(), &'static str> {
    bring_up(desktop())?;
    set_epp(0, cppc_epp::BALANCED_POWER, false).map_err(|_| "EPP refused under powersave")?;
    if msr_req(0) != request(92, 166, cppc_epp::BALANCED_POWER) {
        return Err("powersave must keep max at the numerator and take the EPP");
    }
    // Writing the governor again changes nothing: not the range, not the
    // EPP (the old backend capped max at nominal and forced EPP 0xFF).
    let writes = __msrs_for_test(0).map(|m| m.3);
    set_policy(0, Policy::Powersave).map_err(|_| "powersave refused")?;
    if msr_req(0) != request(92, 166, cppc_epp::BALANCED_POWER)
        || __msrs_for_test(0).map(|m| m.3) != writes
    {
        return Err("an unchanged request must not be written again");
    }
    set_policy(0, Policy::Performance).map_err(|_| "performance refused")?;
    if msr_req(0) != request(143, 166, cppc_epp::PERFORMANCE) {
        return Err("performance must write EPP 0");
    }
    for value in [
        cppc_epp::PERFORMANCE,
        cppc_epp::BALANCED_PERFORMANCE,
        cppc_epp::POWERSAVE,
    ] {
        if set_epp(0, value, false) != Err(CpuFreqError::Busy) {
            return Err("EPP writes under performance must be -EBUSY");
        }
    }
    // Back to powersave: the EPP is the one in the cached request, which
    // performance left at 0 (amd_pstate_epp_update_limit).
    set_policy(0, Policy::Powersave).map_err(|_| "powersave refused")?;
    if msr_req(0) != request(92, 166, cppc_epp::PERFORMANCE) {
        return Err("powersave must take the cached request's EPP");
    }
    set_epp(0, 0x55, true).map_err(|_| "raw EPP refused")?;
    if msr_req(0) != request(92, 166, 0x55) || epp(0) != Some((0x55, true)) {
        return Err("a raw EPP must be written and remembered as raw");
    }
    for bad in [Policy::Balanced, Policy::Userspace] {
        if set_policy(0, bad) != Err(CpuFreqError::InvalidPolicy) {
            return Err("active mode has only performance and powersave");
        }
    }
    Ok(())
}

fn smoke_amd_pstate_powersave_keeps_range_and_epp() -> TestResult {
    finish(powersave_keeps_range_and_epp())
}
kernel_test_in!(
    "power/amd_pstate",
    smoke_amd_pstate_powersave_keeps_range_and_epp
);

/// The AC-aware default (Daniel, 2026-12-11): a non-server profile
/// boots performance on AC and with unknown AC state (no adapter to
/// read, the desktop case), powersave only positively on battery;
/// plug/unplug moves the default live until the user sets a governor
/// or a non-default EPP explicitly.
fn ac_aware_default_policy() -> Result<(), &'static str> {
    // Boot matrix.
    for (ac, want_policy, want_req) in [
        (Some(true), Policy::Performance, request(143, 166, 0)),
        (None, Policy::Performance, request(143, 166, 0)),
        (
            Some(false),
            Policy::Powersave,
            request(92, 166, cppc_epp::BALANCED_PERFORMANCE),
        ),
    ] {
        bring_up(InitParams {
            ac_online: ac,
            ..desktop()
        })?;
        if policy(0) != Some(want_policy) || msr_req(0) != want_req {
            return Err("boot default must follow AC state");
        }
    }
    // Runtime: unplug drops to powersave / balance_performance,
    // replug returns to performance / EPP 0.
    bring_up(InitParams {
        ac_online: Some(true),
        ..desktop()
    })?;
    apply_ac_state(false);
    if policy(0) != Some(Policy::Powersave)
        || msr_req(0) != request(92, 166, cppc_epp::BALANCED_PERFORMANCE)
        || !epp_is_default(0)
    {
        return Err("unplug must drop the default to powersave");
    }
    apply_ac_state(true);
    if policy(0) != Some(Policy::Performance) || msr_req(0) != request(143, 166, 0) {
        return Err("replug must restore the performance default");
    }
    // An explicit governor choice is never overridden.
    set_policy(0, Policy::Powersave).map_err(|_| "powersave refused")?;
    apply_ac_state(false);
    apply_ac_state(true);
    if policy(0) != Some(Policy::Powersave) {
        return Err("AC transitions must not override an explicit governor");
    }
    // An explicit non-default EPP is never overridden either.
    bring_up(InitParams {
        ac_online: Some(false),
        ..desktop()
    })?;
    set_epp(0, 0x55, true).map_err(|_| "EPP refused")?;
    apply_ac_state(true);
    if policy(0) != Some(Policy::Powersave) || epp(0) != Some((0x55, true)) {
        return Err("AC transitions must not override an explicit EPP");
    }
    // Writing EPP `default` hands the policy back to the AC-aware
    // default, and `default` stands for the current source's EPP.
    set_epp_default(0).map_err(|_| "default refused")?;
    if epp_default(0) != Some(cppc_epp::PERFORMANCE) {
        return Err("default on AC must stand for the AC default EPP");
    }
    apply_ac_state(false);
    apply_ac_state(true);
    if policy(0) != Some(Policy::Performance) {
        return Err("EPP default must re-arm the AC-aware default");
    }
    Ok(())
}

fn smoke_amd_pstate_ac_aware_default_policy() -> TestResult {
    finish(ac_aware_default_policy())
}
kernel_test_in!("power/amd_pstate", smoke_amd_pstate_ac_aware_default_policy);

/// `store_energy_performance_preference` for `default`: the policy's
/// default EPP, which reads back as `default` — including when the value
/// has no profile name — and a later write clears it.
fn epp_default_show() -> Result<(), &'static str> {
    bring_up(desktop())?;
    let bpf = cppc_epp::BALANCED_PERFORMANCE;
    if epp_is_default(0) {
        return Err("a fresh policy's EPP is the default value, not a default write");
    }
    set_epp_default(0).map_err(|_| "default refused")?;
    if msr_req(0) != request(92, 166, bpf) || !epp_is_default(0) {
        return Err("default must write the policy's default EPP");
    }
    set_epp(0, bpf, false).map_err(|_| "EPP refused")?;
    if epp_is_default(0) {
        return Err("a named EPP must clear the default flag");
    }
    set_epp_default(0).map_err(|_| "default refused")?;
    set_epp(0, 0x55, true).map_err(|_| "raw EPP refused")?;
    if epp_is_default(0) || epp(0) != Some((0x55, true)) {
        return Err("a raw EPP must clear the default flag");
    }
    // Under performance the request's EPP is the policy's, so the flag
    // clears with it.
    set_policy(0, Policy::Performance).map_err(|_| "performance refused")?;
    if epp_is_default(0) || epp(0) != Some((0, false)) {
        return Err("performance must clear the EPP source flags");
    }
    Ok(())
}

fn smoke_amd_pstate_epp_default_show() -> TestResult {
    finish(epp_default_show())
}
kernel_test_in!("power/amd_pstate", smoke_amd_pstate_epp_default_show);

/// `scaling_min_freq` / `scaling_max_freq` are frequency requests:
/// verified against `cpuinfo`, kept across policy changes, and turned
/// into perf by `amd_pstate_update_min_max_limit`.
fn limits_follow_requests() -> Result<(), &'static str> {
    bring_up(desktop())?;
    let bpf = cppc_epp::BALANCED_PERFORMANCE;
    // Max at the nominal frequency: max perf 143.
    set_max_freq(0, NOMINAL_KHZ).map_err(|_| "max refused")?;
    if msr_req(0) != request(92, 143, bpf) {
        return Err("scaling_max_freq must bound the request's max");
    }
    // Performance floor is min(nominal_perf, max_limit_perf).
    set_policy(0, Policy::Performance).map_err(|_| "performance refused")?;
    if msr_req(0) != request(143, 143, 0) {
        return Err("performance min must be the nominal perf");
    }
    set_max_freq(0, 3_000_000).map_err(|_| "max refused")?;
    if msr_req(0) != request(92, 92, 0) {
        return Err("performance min must not exceed the max limit");
    }
    // The request stays with the policy across a governor change.
    set_policy(0, Policy::Powersave).map_err(|_| "powersave refused")?;
    if limits(0).map(|l| l.max) != Some(3_000_000) {
        return Err("scaling_max_freq must survive a policy change");
    }
    set_max_freq(0, FREQ_QOS_MAX_DEFAULT_VALUE).map_err(|_| "max refused")?;
    if limits(0).map(|l| (l.min, l.max)) != Some((NONLINEAR_KHZ, MAX_KHZ)) {
        return Err("withdrawing the max request must restore cpuinfo.max_freq");
    }
    set_epp(0, bpf, false).map_err(|_| "EPP refused")?;
    // power-profiles-daemon's power-saver writes cpuinfo_min_freq.
    set_min_freq(0, MIN_KHZ).map_err(|_| "min refused")?;
    if msr_req(0) != request(14, 166, bpf) || limits(0).map(|l| l.min) != Some(MIN_KHZ) {
        return Err("scaling_min_freq must set the request's min");
    }
    // Above the maximum: clamped to it (cpufreq_verify_within_limits).
    set_min_freq(0, 9_999_999).map_err(|_| "min refused")?;
    if msr_req(0) != request(166, 166, bpf) || limits(0).map(|l| l.min) != Some(MAX_KHZ) {
        return Err("a min above the max must clamp to the max");
    }
    // Withdrawn: back to the lowest nonlinear frequency (amd_pstate_verify).
    set_min_freq(0, FREQ_QOS_MIN_DEFAULT_VALUE).map_err(|_| "min refused")?;
    if msr_req(0) != request(92, 166, bpf) {
        return Err("no min request must mean the lowest nonlinear frequency");
    }
    // Below cpuinfo.min_freq: clamped up to it.
    set_max_freq(0, 1).map_err(|_| "max refused")?;
    if limits(0).map(|l| (l.min, l.max)) != Some((MIN_KHZ, MIN_KHZ))
        || msr_req(0) != request(14, 14, bpf)
    {
        return Err("a max below cpuinfo.min_freq must clamp to it");
    }
    // Other policies are untouched.
    if msr_req(1) != request(92, 166, bpf) {
        return Err("one policy's limits must not move another's");
    }
    Ok(())
}

fn smoke_amd_pstate_limits_follow_requests() -> TestResult {
    finish(limits_follow_requests())
}
kernel_test_in!("power/amd_pstate", smoke_amd_pstate_limits_follow_requests);

/// `bios_min_perf` is the request's min field only when the BIOS left the
/// rest of the request zero (`msr_init_perf`). It is then the default
/// minimum, and what suspend puts back.
fn bios_min_perf() -> Result<(), &'static str> {
    crate::cpufreq::__reset_for_test();
    let bpf = cppc_epp::BALANCED_PERFORMANCE;
    // CPU 0: BIOS min 32, nothing else. perf_to_freq(32) =
    // ceil(4701000 * 32 / 143) = 1051973, freq_to_perf of that = 33.
    __set_msrs_for_test(0, cap1(186), 32 << 8, 0);
    // CPU 1: a request someone already programmed (min 13, max 186,
    // EPP 0x80: what a boot-CPU-only bring-up write leaves) is not the
    // BIOS's minimum.
    __set_msrs_for_test(1, cap1(186), request(13, 186, bpf), 0);
    // CPU 2: a zero request.
    __set_msrs_for_test(2, cap1(181), 0, 0);
    // CPU 3: BIOS min at the nominal perf.
    __set_msrs_for_test(3, cap1(181), 143 << 8, 0);
    for cpu in 0..4 {
        cpu_init(cpu, desktop()).map_err(|_| "policy bring-up failed")?;
    }
    if perf(0).map(|p| p.bios_min_perf) != Some(32)
        || limits(0).map(|l| l.min) != Some(1_051_973)
        || msr_req(0) != request(33, 166, bpf)
    {
        return Err("a BIOS min must be the default minimum");
    }
    for cpu in [1, 2] {
        if perf(cpu).map(|p| p.bios_min_perf) != Some(0)
            || limits(cpu).map(|l| l.min) != Some(NONLINEAR_KHZ)
            || msr_req(cpu) != request(92, 166, bpf)
        {
            return Err("without a BIOS min the default is the lowest nonlinear frequency");
        }
    }
    // Performance does not use the BIOS min: nominal..numerator.
    set_policy(0, Policy::Performance).map_err(|_| "performance refused")?;
    if msr_req(0) != request(143, 166, 0) {
        return Err("performance min is the nominal perf, not the BIOS min");
    }
    set_policy(0, Policy::Powersave).map_err(|_| "powersave refused")?;
    set_epp(0, bpf, false).map_err(|_| "EPP refused")?;
    // amd_pstate_suspend: the BIOS min with the cached des/max/EPP.
    suspend(0).map_err(|_| "suspend failed")?;
    if msr_req(0) != request(32, 166, bpf) {
        return Err("suspend must put the BIOS min back");
    }
    // Firmware re-initialises the MSRs across the sleep.
    __poke_msr_for_test(0, MSR_AMD_CPPC_REQ, 0);
    __poke_msr_for_test(0, MSR_AMD_CPPC_ENABLE, 0);
    resume(0).map_err(|_| "resume failed")?;
    let Some((req, enable, _, _)) = __msrs_for_test(0) else {
        return Err("test MSRs missing");
    };
    if enable != ENABLE_BIT || req != request(33, 166, bpf) || cppc_req_cached(0) != Some(req) {
        return Err("resume must enable CPPC and rewrite the policy's request");
    }
    // A request that equals the pre-sleep cache must still be written.
    // CPU 3 under performance requests min 143, its BIOS min, so suspend
    // changes nothing in the cache and the cache alone would skip the
    // write after the firmware reset the MSR.
    set_policy(3, Policy::Performance).map_err(|_| "performance refused")?;
    let writes = __msrs_for_test(3).map(|m| m.3);
    suspend(3).map_err(|_| "suspend failed")?;
    if msr_req(3) != request(143, 166, 0) || __msrs_for_test(3).map(|m| m.3) != writes {
        return Err("suspend with the BIOS min already requested writes nothing");
    }
    __poke_msr_for_test(3, MSR_AMD_CPPC_REQ, 0);
    resume(3).map_err(|_| "resume failed")?;
    if msr_req(3) != request(143, 166, 0) {
        return Err("resume must not trust a cache the firmware invalidated");
    }
    Ok(())
}

fn smoke_amd_pstate_bios_min_perf() -> TestResult {
    finish(bios_min_perf())
}
kernel_test_in!("power/amd_pstate", smoke_amd_pstate_bios_min_perf);

/// `amd_pstate_set_boost`: `cpuinfo.max_freq` drops to the nominal
/// frequency and comes back; without boost support it is `-EOPNOTSUPP`.
fn boost() -> Result<(), &'static str> {
    bring_up(desktop())?;
    let bpf = cppc_epp::BALANCED_PERFORMANCE;
    set_boost(0, false).map_err(|_| "boost off refused")?;
    if limits(0).map(|l| (l.cpuinfo_max, l.max)) != Some((NOMINAL_KHZ, NOMINAL_KHZ))
        || msr_req(0) != request(92, 143, bpf)
        || !boost_capped(0)
    {
        return Err("boost off must cap cpuinfo.max_freq and the request at nominal");
    }
    if limits(0).map(|l| l.max_freq) != Some(MAX_KHZ) {
        return Err("amd_pstate_max_freq must not move with boost");
    }
    if msr_req(1) != request(92, 166, bpf) || boost_capped(1) {
        return Err("per-policy boost must not touch another policy");
    }
    set_boost(0, true).map_err(|_| "boost on refused")?;
    if limits(0).map(|l| (l.cpuinfo_max, l.max)) != Some((MAX_KHZ, MAX_KHZ))
        || msr_req(0) != request(92, 166, bpf)
        || boost_capped(0)
    {
        return Err("boost on must restore the maximum frequency");
    }
    // No X86_FEATURE_CPB, or HWCR[CpbDis] set by the BIOS: no boost
    // support, set_boost is refused, and the request caps at the nominal
    // perf (Linux `amd_pstate_update_min_max_limit`).
    crate::cpufreq::__reset_for_test();
    __set_msrs_for_test(0, cap1(186), 0, 0);
    __set_msrs_for_test(1, cap1(186), 0, MSR_K7_HWCR_CPB_DIS);
    cpu_init(
        0,
        InitParams {
            cpb: false,
            ..desktop()
        },
    )
    .map_err(|_| "bring-up failed")?;
    cpu_init(1, desktop()).map_err(|_| "bring-up failed")?;
    for cpu in [0, 1] {
        if boost_supported(cpu)
            || set_boost(cpu, false) != Err(CpuFreqError::Unsupported)
            || msr_req(cpu) != request(92, 143, bpf)
        {
            return Err("without boost support the request must cap at nominal");
        }
    }
    Ok(())
}

fn smoke_amd_pstate_boost() -> TestResult {
    finish(boost())
}
kernel_test_in!("power/amd_pstate", smoke_amd_pstate_boost);

/// A request write that fails on the policy's CPU is the caller's error,
/// and the cache keeps the request the MSR still holds.
fn request_write_failure() -> Result<(), &'static str> {
    bring_up(desktop())?;
    let before = msr_req(0);
    __fail_req_writes_for_test(0, true);
    if set_policy(0, Policy::Performance) != Err(CpuFreqError::RequestGp) {
        return Err("a failed request write must be reported");
    }
    if msr_req(0) != before || cppc_req_cached(0) != Some(before) {
        return Err("a failed write must leave the request cache alone");
    }
    if set_epp(0, cppc_epp::POWERSAVE, false) != Err(CpuFreqError::Busy) {
        return Err("the policy itself is performance after the failed write");
    }
    __fail_req_writes_for_test(0, false);
    set_policy(0, Policy::Performance).map_err(|_| "retry refused")?;
    if msr_req(0) != request(143, 166, 0) {
        return Err("the retry must write the request");
    }
    Ok(())
}

fn smoke_amd_pstate_request_write_failure() -> TestResult {
    finish(request_write_failure())
}
kernel_test_in!("power/amd_pstate", smoke_amd_pstate_request_write_failure);

/// `amd_pstate_init_freq`'s checks: a policy with no nominal frequency, or
/// whose lowest nonlinear frequency is not above the minimum, does not
/// come up.
fn invalid_capabilities() -> Result<(), &'static str> {
    crate::cpufreq::__reset_for_test();
    __set_msrs_for_test(0, cap1(186), 0, 0);
    for params in [
        InitParams {
            nominal_freq: 0,
            ..desktop()
        },
        // Lowest frequency above the lowest nonlinear one.
        InitParams {
            lowest_freq: 3_500_000,
            ..desktop()
        },
        // No highest perf: no maximum frequency.
        InitParams {
            numerator: 0,
            ..desktop()
        },
    ] {
        if cpu_init(0, params) != Err(CpuFreqError::InvalidCapabilities) || perf(0).is_some() {
            return Err("invalid capabilities must not make a policy");
        }
    }
    if set_policy(0, Policy::Performance) != Err(CpuFreqError::NotEnabled) {
        return Err("a CPU without a policy must refuse changes");
    }
    Ok(())
}

fn smoke_amd_pstate_invalid_capabilities() -> TestResult {
    finish(invalid_capabilities())
}
kernel_test_in!("power/amd_pstate", smoke_amd_pstate_invalid_capabilities);

/// `amd_pstate_update_limits`: a changed CAP1 highest perf moves the
/// ranking and nothing in the request.
fn prefcore_ranking_update() -> Result<(), &'static str> {
    bring_up(desktop())?;
    // The recorded CAP1 for this CPU, as `register_driver`'s pre-read
    // leaves it: the ranking change must keep it in step.
    crate::cpufreq_extra::__set_cap1_for_test(3, Some(cap1(181)));
    let before = __msrs_for_test(3);
    if update_limits(3) != Ok(None) {
        return Err("an unchanged ranking must report no change");
    }
    __poke_msr_for_test(3, MSR_AMD_CPPC_CAP1, cap1(191));
    if update_limits(3) != Ok(Some((181, 191))) || prefcore_ranking(3) != Some(191) {
        return Err("a changed CAP1 highest perf must become the ranking");
    }
    if perf(3).map(|p| p.highest_perf) != Some(166) || __msrs_for_test(3) != before {
        return Err("a ranking change must not touch the request");
    }
    if crate::cpufreq_extra::cap1(3).map(|c| c.highest_perf()) != Some(191) {
        return Err("a ranking change must update the recorded CAP1");
    }
    crate::cpufreq_extra::__set_cap1_for_test(3, None);
    // Without preferred cores there is no ranking to follow.
    crate::cpufreq::__reset_for_test();
    __set_msrs_for_test(0, cap1(166), 0, 0);
    cpu_init(
        0,
        InitParams {
            prefcore: false,
            ..desktop()
        },
    )
    .map_err(|_| "bring-up failed")?;
    __poke_msr_for_test(0, MSR_AMD_CPPC_CAP1, cap1(150));
    if update_limits(0) != Ok(None) || prefcore_ranking(0) != Some(166) {
        return Err("without hw_prefcore the ranking must not be re-read");
    }
    Ok(())
}

fn smoke_amd_pstate_prefcore_ranking_update() -> TestResult {
    finish(prefcore_ranking_update())
}
kernel_test_in!("power/amd_pstate", smoke_amd_pstate_prefcore_ranking_update);

/// A test processor object's path; nothing in a real namespace has it.
const NOTIFY_PATH: &str = "\\_SB_.TPS3";

/// `acpi_processor_notify`: the highest-perf-changed event (0x85) on a
/// processor object runs `amd_pstate_update_limits` for its CPU; the other
/// processor events do not.
fn highest_perf_notify() -> Result<(), &'static str> {
    bring_up(desktop())?;
    __listen_on_processor_for_test(NOTIFY_PATH, 3);
    __poke_msr_for_test(3, MSR_AMD_CPPC_CAP1, cap1(191));
    // ACPI_PROCESSOR_NOTIFY_PERFORMANCE and _POWER.
    narf_aml::sync::dispatch_notify(NOTIFY_PATH, 0x80);
    narf_aml::sync::dispatch_notify(NOTIFY_PATH, 0x81);
    if prefcore_ranking(3) != Some(181) {
        return Err("only the highest-perf-changed event re-reads the ranking");
    }
    let before = __msrs_for_test(3);
    narf_aml::sync::dispatch_notify(NOTIFY_PATH, 0x85);
    if prefcore_ranking(3) != Some(191) {
        return Err("the highest-perf-changed event must update the ranking");
    }
    if prefcore_ranking(2) != Some(181) || __msrs_for_test(3) != before {
        return Err("the event moves one CPU's ranking and no request");
    }
    // A processor whose CPU has no policy (cpufreq_cpu_get fails).
    crate::cpufreq::__reset_for_test();
    __set_msrs_for_test(3, cap1(176), 0, 0);
    narf_aml::sync::dispatch_notify(NOTIFY_PATH, 0x85);
    if prefcore_ranking(3).is_some() {
        return Err("a CPU without a policy must ignore the event");
    }
    Ok(())
}

fn smoke_amd_pstate_highest_perf_notify() -> TestResult {
    let r = highest_perf_notify();
    __forget_processor_for_test(NOTIFY_PATH);
    finish(r)
}
kernel_test_in!("power/amd_pstate", smoke_amd_pstate_highest_perf_notify);

/// The processor cooling bound is a share of `cpuinfo.max_freq`
/// (`cpufreq_update_thermal_limit`), so every CPU gets the same request under
/// it. Scaled inside a window that topped out at each core's ranking, as
/// before, the same bound gave the six cores six different maxima.
fn thermal_bound() -> Result<(), &'static str> {
    bring_up(desktop())?;
    crate::cpufreq::__force_backend_for_test(crate::cpufreq::Backend::AmdCppc);
    let bpf = cppc_epp::BALANCED_PERFORMANCE;
    // 80 %: 5457105 * 800 / 1000 = 4365684 kHz, freq_to_perf = 133.
    crate::cpufreq::set_thermal_limit_permille(800);
    for cpu in 0..RANKINGS.len() as u32 {
        if limits(cpu).map(|l| (l.max, l.cpuinfo_max)) != Some((4_365_684, MAX_KHZ))
            || msr_req(cpu) != request(92, 133, bpf)
        {
            return Err("a cooling bound must cap every CPU's request alike");
        }
    }
    // The bound and a user limit combine as the lower of the two.
    set_max_freq(0, 3_000_000).map_err(|_| "max refused")?;
    if msr_req(0) != request(92, 92, bpf) {
        return Err("the lowest maximum request must win");
    }
    crate::cpufreq::set_thermal_limit_permille(1000);
    if msr_req(0) != request(92, 92, bpf) || msr_req(1) != request(92, 166, bpf) {
        return Err("releasing the bound must leave only the user's limits");
    }
    // Level 255 (0 permille): the maximum frequency request is 0, so
    // `cpufreq_verify_within_cpu_limits` floors every policy at
    // cpuinfo.min_freq: min and max perf 14 on every CPU.
    crate::cpufreq::set_thermal_limit_permille(0);
    for cpu in 0..RANKINGS.len() as u32 {
        if limits(cpu).map(|l| (l.min, l.max)) != Some((MIN_KHZ, MIN_KHZ))
            || msr_req(cpu) != request(14, 14, bpf)
        {
            return Err("a zero ceiling must floor every CPU at cpuinfo.min_freq");
        }
    }
    crate::cpufreq::set_thermal_limit_permille(1000);
    if msr_req(0) != request(92, 92, bpf) || msr_req(1) != request(92, 166, bpf) {
        return Err("releasing the floor must restore the limits");
    }
    Ok(())
}

fn smoke_amd_pstate_thermal_bound() -> TestResult {
    finish(thermal_bound())
}
kernel_test_in!("power/amd_pstate", smoke_amd_pstate_thermal_bound);

/// `refresh_frequency_limits` on a suspended policy aggregates the new
/// limits but leaves the suspend request in the MSR until `resume`.
fn refresh_limits_suspended() -> Result<(), &'static str> {
    bring_up(desktop())?;
    crate::cpufreq::__force_backend_for_test(crate::cpufreq::Backend::AmdCppc);
    let bpf = cppc_epp::BALANCED_PERFORMANCE;
    // The fixture's BIOS request is zero, so the BIOS min is 0.
    suspend(0).map_err(|_| "suspend failed")?;
    let suspended = msr_req(0);
    if suspended != request(0, 166, bpf) {
        return Err("suspend must write the BIOS-min request");
    }
    crate::cpufreq::set_thermal_limit_permille(800);
    if msr_req(0) != suspended || limits(0).map(|l| l.max) != Some(4_365_684) {
        return Err("a refresh during suspend must aggregate, not write");
    }
    resume(0).map_err(|_| "resume failed")?;
    if msr_req(0) != request(92, 133, bpf) {
        return Err("resume must write the aggregated limits");
    }
    Ok(())
}

fn smoke_amd_pstate_refresh_limits_suspended() -> TestResult {
    finish(refresh_limits_suspended())
}
kernel_test_in!(
    "power/amd_pstate",
    smoke_amd_pstate_refresh_limits_suspended
);
