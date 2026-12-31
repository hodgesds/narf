// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! amd-pstate and acpi_cppc sysfs against Linux `drivers/cpufreq/amd-pstate.c`
//! and `drivers/acpi/cppc_acpi.c`.

use alloc::vec::Vec;

use narf_aml::Value;
use narf_filesystem::sysfs::Kobject;
use narf_filesystem::FsError;
use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;
use crate::acpi_cpc::{
    DESIRED_PERF, ENERGY_PERF, PERF_LIMITED, RESOURCE_PRIORITY, SPACE_SYSTEM_MEMORY,
};

/// highest 196, nominal 140, lowest nonlinear 75, lowest 30.
const CAP1_RAW: u64 = (196 << 24) | (140 << 16) | (75 << 8) | 30;

fn gas(space_id: u8, bit_width: u8, bit_offset: u8, address: u64) -> Value {
    let mut b = alloc::vec![0x82, 12, 0, space_id, bit_width, bit_offset, 4];
    b.extend_from_slice(&address.to_le_bytes());
    b.extend_from_slice(&[0x79, 0]);
    Value::Buffer(narf_aml::shared_bytes(&b))
}

fn cap1_field(offset: u8) -> Value {
    gas(SPACE_FFH, 8, offset, u64::from(MSR_AMD_CPPC_CAP1))
}

/// A revision-3 `_CPC` (23 entries) as AMD firmware writes it: the perf
/// levels as CAP1 fields, a null guaranteed register, no reference perf,
/// and integer frequencies.
fn cpc_package(highest: Value) -> Value {
    let mut entries: Vec<Value> = alloc::vec![
        Value::Integer(23),
        Value::Integer(3),
        highest,
        cap1_field(16),
        cap1_field(8),
        cap1_field(0),
        gas(SPACE_SYSTEM_MEMORY, 0, 0, 0),
    ];
    // DESIRED_PERF .. ENERGY_PERF: not read here. Those that a CPU must have cannot
    // be an integer.
    entries.extend((GUARANTEED_PERF + 1..REFERENCE_PERF).map(|at| match at {
        // The highest bits of the time stamp counter: 0.
        REFERENCE_CTR | DELIVERED_CTR => gas(SPACE_FFH, 8, 56, 0x10),
        PERF_LIMITED => gas(SPACE_SYSTEM_MEMORY, 0, 0, 0),
        _ => Value::Integer(0),
    }));
    entries.push(Value::Integer(0)); // REFERENCE_PERF: unsupported
    entries.push(Value::Integer(400)); // LOWEST_FREQ (MHz)
    entries.push(Value::Integer(3300)); // NOMINAL_FREQ (MHz)
    Value::Package(narf_aml::shared_vec_of(entries))
}

fn smoke_acpi_cppc_decode_and_perf_caps() -> TestResult {
    let Some(cpc) = decode_cpc(&cpc_package(cap1_field(24))) else {
        return TestResult::Fail("a revision-3 _CPC must decode");
    };
    let want = PerfCaps {
        highest_perf: 196,
        nominal_perf: 140,
        lowest_perf: 30,
        lowest_nonlinear_perf: 75,
        guaranteed_perf: 0,
        reference_perf: 140,
        lowest_freq: 400,
        nominal_freq: 3300,
    };
    if perf_caps(&cpc, Some(Cap1(CAP1_RAW))) != Ok(want) {
        return TestResult::Fail("perf caps differ from cppc_get_perf_caps");
    }
    if perf_caps(&cpc, None) != Err(CppcError::Unreadable) {
        return TestResult::Fail("an unread CAP1 must leave the caps unreadable");
    }
    // lowest nonlinear below lowest: -EFAULT.
    let bad = (196 << 24) | (140 << 16) | (20 << 8) | 30;
    if perf_caps(&cpc, Some(Cap1(bad))) != Err(CppcError::Invalid) {
        return TestResult::Fail("min_nonlinear < lowest must be rejected");
    }
    // Revision 3 needs exactly 23 entries; a memory register is not read.
    let Value::Package(mut short) = cpc_package(cap1_field(24)) else {
        return TestResult::Fail("fixture");
    };
    short[0] = Value::Integer(21);
    if decode_cpc(&Value::Package(short)).is_some() {
        return TestResult::Fail("a revision-3 _CPC with 21 entries must be refused");
    }
    // `cpc_integer_entry_valid`, and a preference that is no byte.
    let with = |at: usize, entry: Value| {
        let Value::Package(mut entries) = cpc_package(cap1_field(24)) else {
            return None;
        };
        entries[2 + at] = entry;
        decode_cpc(&Value::Package(entries))
    };
    if with(DESIRED_PERF, Value::Integer(1)).is_some()
        || with(DELIVERED_CTR, Value::Integer(0)).is_some()
        || with(HIGHEST_PERF, Value::Integer(1 << 32)).is_some()
        || with(ENERGY_PERF, gas(SPACE_FFH, 4, 0, 0x10)).is_some()
        || with(ENERGY_PERF, gas(SPACE_FFH, 8, 0, 0x10)).is_none()
    {
        return TestResult::Fail("the entries of a _CPC are not checked as in Linux");
    }
    // Revision 4 has two more, and its resource priorities are a package.
    let Value::Package(mut entries) = cpc_package(cap1_field(24)) else {
        return TestResult::Fail("fixture");
    };
    entries[0] = Value::Integer(25);
    entries[1] = Value::Integer(4);
    entries.extend([
        Value::Integer(0),
        Value::Package(narf_aml::shared_vec_of([])),
    ]);
    let absent = Some(CpcEntry::Integer(0));
    if decode_cpc(&Value::Package(entries)).map(|cpc| cpc.regs[RESOURCE_PRIORITY]) != Some(absent) {
        return TestResult::Fail("a revision-4 _CPC must decode");
    }
    let memory = decode_cpc(&cpc_package(gas(SPACE_SYSTEM_MEMORY, 32, 0, 0xfee0_0000)));
    if memory.map(|c| perf_caps(&c, Some(Cap1(CAP1_RAW)))) != Some(Err(CppcError::Unreadable)) {
        return TestResult::Fail("a memory register cannot be read here");
    }

    let root = Kobject::new_root("cpu0");
    let here = narf_lib::percpu::current_cpu();
    if !register_acpi_cppc(&root, here, &cpc, Some(Cap1(CAP1_RAW))) {
        return TestResult::Fail("a readable _CPC must register acpi_cppc");
    }
    let Some(dir) = root.get_child("acpi_cppc") else {
        return TestResult::Fail("acpi_cppc missing");
    };
    for (name, value) in [
        ("highest_perf", "196\n"),
        ("nominal_perf", "140\n"),
        ("lowest_nonlinear_perf", "75\n"),
        ("lowest_perf", "30\n"),
        ("guaranteed_perf", "0\n"),
        ("reference_perf", "140\n"),
        ("lowest_freq", "400\n"),
        ("nominal_freq", "3300\n"),
    ] {
        if dir.attr_show(name).as_deref() != Some(value) {
            return TestResult::Fail("acpi_cppc value differs from show_cppc_data");
        }
    }
    // The fixture's counters are 0: cppc_get_perf_ctrs's -EFAULT.
    if dir.attr_show_result("feedback_ctrs") != Err(FsError::BadAddress)
        || dir.attr_show_result("wraparound_time") != Err(FsError::BadAddress)
    {
        return TestResult::Fail("zero counters must read -EFAULT");
    }
    let invalid = Kobject::new_root("cpu1");
    register_acpi_cppc(&invalid, 0, &cpc, Some(Cap1(bad)));
    if invalid
        .get_child("acpi_cppc")
        .map(|d| d.attr_show_result("highest_perf"))
        != Some(Err(FsError::BadAddress))
    {
        return TestResult::Fail("invalid caps must read -EFAULT");
    }
    let unreadable = Kobject::new_root("cpu2");
    if register_acpi_cppc(&unreadable, 0, &cpc, None) || unreadable.get_child("acpi_cppc").is_some()
    {
        return TestResult::Fail("unreadable caps must not register acpi_cppc");
    }
    TestResult::Pass
}
kernel_test_in!("power/cpufreq_extra", smoke_acpi_cppc_decode_and_perf_caps);

fn amd_pstate_case(cpus: &[usize], cpu: usize) -> Result<(), &'static str> {
    // No driver policy yet: the files read the recorded CAP1.
    crate::amd_pstate::__reset_for_test();
    crate::cpu_frequency::__set_reference_khz_for_test(3_300_000);
    let root = Kobject::new_root("cpu");
    register_global(&root);
    let global = root.get_child("amd_pstate").ok_or("amd_pstate missing")?;
    if global.attr_show("status").as_deref() != Some("active\n") {
        return Err("status must name the active mode");
    }
    for &c in cpus {
        __set_cap1_for_test(c, Some(CAP1_RAW));
    }
    if prefcore_detected() != Some(false)
        || global.attr_show("prefcore").as_deref() != Some("disabled\n")
    {
        return Err("uniform highest perf is no preferred core");
    }
    let policy = Kobject::new_root("policy");
    register_policy(&policy, cpu, false);
    // amd_pstate_init_freq without preferred cores: max_freq =
    // perf_to_freq(perf, nominal_freq, highest_perf = boost_numerator) =
    // DIV_ROUND_UP(3300000 * 196, 140) = 4620000, and the lowest nonlinear
    // frequency DIV_ROUND_UP(3300000 * 75, 140) = 1767858 (perf_to_freq
    // rounds up; 1767857.14...).
    if policy.attr_show("amd_pstate_max_freq").as_deref() != Some("4620000\n")
        || policy
            .attr_show("amd_pstate_lowest_nonlinear_freq")
            .as_deref()
            != Some("1767858\n")
        || policy.attr_show("amd_pstate_highest_perf").as_deref() != Some("196\n")
        || policy.has_attr("amd_pstate_prefcore_ranking")
        || policy.has_attr("amd_pstate_hw_prefcore")
    {
        return Err("per-policy amd_pstate files differ");
    }
    let Some(&other) = cpus.iter().find(|&&c| c != cpu) else {
        return Ok(());
    };
    __set_cap1_for_test(other, Some((166 << 24) | (CAP1_RAW & 0x00ff_ffff)));
    if prefcore_detected() != Some(true)
        || global.attr_show("prefcore").as_deref() != Some("enabled\n")
    {
        return Err("differing highest perf is a preferred-core part");
    }
    let ranked = Kobject::new_root("policy");
    register_policy(&ranked, cpu, true);
    if ranked.attr_show("amd_pstate_prefcore_ranking").as_deref() != Some("196\n")
        || ranked.attr_show("amd_pstate_hw_prefcore").as_deref() != Some("enabled\n")
    {
        return Err("prefcore files must show the CPU's ranking");
    }
    // With preferred cores the frequency scales by the effective highest
    // perf (166, or 196 on family 19h models 70h-7Fh and Zen 5 performance
    // cores), not by this CPU's ranking of 196: DIV_ROUND_UP(3300000 *
    // numerator, 140), e.g. 3912858 for 166.
    let numerator = effective_highest_perf(cpu).map_err(|_| "numerator must be known")?;
    let want = if amd_get_max_frequency(cpu) != 0 {
        u64::from(amd_get_max_frequency(cpu)) * 1000
    } else {
        (3_300_000 * u64::from(numerator)).div_ceil(140)
    };
    if ranked.attr_show("amd_pstate_max_freq") != Some(alloc::format!("{want}\n")) {
        return Err("amd_pstate_max_freq must scale by the effective highest perf");
    }
    // The driver's policy for this CPU: ranking 196, numerator as above.
    // cpuinfo.max_freq is the same max_freq, and the unrestricted
    // scaling_max_freq reads it; cpuinfo.min_freq is perf_to_freq(lowest)
    // = DIV_ROUND_UP(3300000 * 30, 140) = 707143. The amd_pstate files
    // then show the policy's own values.
    crate::cpufreq::__force_backend_for_test(crate::cpufreq::Backend::AmdCppc);
    crate::amd_pstate::__seed_numerator_for_test(cpu as u32, 30, 140, 196, numerator as u8);
    let range = crate::cpufreq::cpuinfo_khz_range(cpu as u32);
    let window = crate::cpufreq::window_khz(cpu as u32);
    let request_max = crate::cpufreq::current_perf(cpu as u32).map(|p| u32::from(p.max));
    let shown = (
        ranked.attr_show("amd_pstate_max_freq"),
        ranked.attr_show("amd_pstate_highest_perf"),
        ranked.attr_show("amd_pstate_prefcore_ranking"),
        ranked.attr_show("amd_pstate_lowest_nonlinear_freq"),
    );
    crate::cpufreq::__reset_for_test();
    if range != Some((707_143, want)) || window.map(|w| w.1) != Some(want) {
        return Err("cpuinfo_max_freq must be amd-pstate's max_freq");
    }
    // The request's max is the numerator on every core, not the ranking
    // (where a model table sets the maximum frequency, its perf).
    if amd_get_max_frequency(cpu) == 0 && request_max != Some(numerator) {
        return Err("the request's max perf must be the numerator");
    }
    // The test policy's lowest nonlinear perf is 85:
    // DIV_ROUND_UP(3300000 * 85, 140) = 2003572.
    if shown
        != (
            Some(alloc::format!("{want}\n")),
            Some(alloc::format!("{numerator}\n")),
            Some("196\n".into()),
            Some("2003572\n".into()),
        )
    {
        return Err("the amd_pstate files must show the policy's values");
    }
    __set_cap1_for_test(cpu, None);
    if prefcore_detected().is_some()
        || global.attr_show_result("prefcore") != Err(FsError::NoDevice)
        || policy.attr_show_result("amd_pstate_highest_perf") != Err(FsError::NoDevice)
    {
        return Err("an unread CPU must not be guessed");
    }
    Ok(())
}

fn smoke_amd_pstate_global_and_policy() -> TestResult {
    let cpus: Vec<usize> = online_cpus().collect();
    let cpu = narf_lib::percpu::current_cpu();
    let saved: Vec<(usize, Option<u64>)> =
        cpus.iter().map(|&c| (c, cap1(c).map(|v| v.0))).collect();
    let reference = crate::cpu_frequency::reference_khz();
    let r = amd_pstate_case(&cpus, cpu);
    for (c, raw) in saved {
        __set_cap1_for_test(c, raw);
    }
    match reference {
        Some(khz) => crate::cpu_frequency::__set_reference_khz_for_test(khz),
        None => crate::cpu_frequency::__reset_reference_khz_for_test(),
    }
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("power/cpufreq_extra", smoke_amd_pstate_global_and_policy);

/// One CPU's unreadable CAP1 must not veto the numerator for the rest:
/// `prefcore_detected_known` and `effective_highest_perf_known` read
/// only the CPUs whose CAP1 is known.
fn numerator_tolerates_unknown_cap1() -> Result<(), &'static str> {
    // Three online CPUs, as `register_driver`'s pre-read leaves them.
    // The topology guard restores the real CPU count and online bitmap.
    let _topo = narf_lib::smp::__reset_for_test_scoped();
    narf_lib::smp::set_cpu_count(3);
    for cpu in 1..3 {
        narf_lib::smp::__test_fake_online(cpu);
    }
    let saved: Vec<(usize, Option<u64>)> = (0..3).map(|c| (c, cap1(c).map(|v| v.0))).collect();
    let r = (|| {
        for c in 0..3 {
            __set_cap1_for_test(c, Some(CAP1_RAW));
        }
        if prefcore_detected_known() != Some(false) {
            return Err("uniform highest perf is no preferred core");
        }
        // CPU 0's CAP1 unknown: detection still runs on the rest, the
        // numerator is the first good CAP1's, and only CPU 0 fails.
        __set_cap1_for_test(0, None);
        if prefcore_detected_known() != Some(false)
            || effective_highest_perf_known(0).is_ok()
            || effective_highest_perf_known(1).map_err(|_| "numerator must be known")? != 196
        {
            return Err("an unknown CAP1 must fail only its own CPU");
        }
        // A differing ranking on a known CPU still detects prefcore, and
        // the numerator is the same one the strict read gives.
        __set_cap1_for_test(1, Some((166 << 24) | (CAP1_RAW & 0x00ff_ffff)));
        __set_cap1_for_test(0, Some(CAP1_RAW));
        let strict = effective_highest_perf(2).map_err(|_| "numerator must be known")?;
        __set_cap1_for_test(0, None);
        if prefcore_detected_known() != Some(true)
            || effective_highest_perf_known(2).map_err(|_| "numerator must be known")? != strict
        {
            return Err("prefcore detection must use the known CAP1s");
        }
        // Nothing known at all: no detection, no numerator.
        for c in 0..3 {
            __set_cap1_for_test(c, None);
        }
        if prefcore_detected_known().is_some() || effective_highest_perf_known(1).is_ok() {
            return Err("no known CAP1 must mean no numerator");
        }
        Ok(())
    })();
    for (c, raw) in saved {
        __set_cap1_for_test(c, raw);
    }
    r
}

fn smoke_numerator_tolerates_unknown_cap1() -> TestResult {
    match numerator_tolerates_unknown_cap1() {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "power/cpufreq_extra",
    smoke_numerator_tolerates_unknown_cap1
);

/// `amd_get_effective_highest_perf`'s branches: the shared numerator
/// without preferred cores, 196 on family 19h models 70h–7Fh (Phoenix /
/// Hawk Point) and on Zen 5 performance cores of heterogeneous parts, the
/// CPU's own value on their other cores, and 166 otherwise.
fn smoke_amd_pstate_effective_highest_perf() -> TestResult {
    let base = HighestPerfInputs {
        prefcore: true,
        boost_numerator: 180,
        own: 150,
        family: 0x19,
        model: 0x21,
        htr_cores: false,
        performance_core: false,
    };
    let cases: [(HighestPerfInputs, u32, &str); 7] = [
        (
            HighestPerfInputs {
                prefcore: false,
                ..base
            },
            180,
            "no prefcore: numerator",
        ),
        (base, 166, "prefcore default"),
        (
            HighestPerfInputs {
                model: 0x75,
                ..base
            },
            196,
            "Hawk Point 19h/75h",
        ),
        (
            HighestPerfInputs {
                model: 0x80,
                ..base
            },
            166,
            "19h/80h is not 70h-7Fh",
        ),
        (
            HighestPerfInputs {
                family: 0x1a,
                model: 0x24,
                htr_cores: true,
                performance_core: true,
                ..base
            },
            196,
            "Zen 5 performance core",
        ),
        (
            HighestPerfInputs {
                family: 0x1a,
                model: 0x24,
                htr_cores: true,
                ..base
            },
            150,
            "Zen 5 efficiency core: own value",
        ),
        (
            HighestPerfInputs {
                family: 0x1a,
                model: 0x24,
                ..base
            },
            166,
            "homogeneous Zen 5",
        ),
    ];
    for (inputs, want, what) in cases {
        if effective_highest_perf_for(inputs) != want {
            return TestResult::Fail(what);
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/cpufreq_extra",
    smoke_amd_pstate_effective_highest_perf
);

/// The fixture's `_CPC` with `delivered`, `reference` and `wrap` in the
/// counter slots.
fn cpc_with_counters(delivered: Value, reference: Value, wrap: Value) -> Option<Cpc> {
    let Value::Package(mut entries) = cpc_package(cap1_field(24)) else {
        return None;
    };
    entries[2 + CTR_WRAP_TIME] = wrap;
    entries[2 + REFERENCE_CTR] = reference;
    entries[2 + DELIVERED_CTR] = delivered;
    decode_cpc(&Value::Package(entries))
}

/// `cppc_get_perf_ctrs` / `show_feedback_ctrs`: FFH counters are read on
/// the policy's CPU and masked to their field; an unsupported wraparound
/// register reads all ones; a malformed FFH register is -EINVAL; a counter
/// in memory leaves the files out.
fn smoke_acpi_cppc_feedback_ctrs() -> TestResult {
    // IA32_TIME_STAMP_COUNTER reads on every CPU, so it stands in for
    // APERF / MPERF, which a guest may not have.
    let tsc_low = gas(SPACE_FFH, 32, 0, 0x10);
    let fixtures = (
        cpc_with_counters(
            tsc_low.clone(),
            gas(SPACE_FFH, 64, 0, 0x10),
            Value::Integer(0),
        ),
        cpc_with_counters(tsc_low.clone(), tsc_low.clone(), Value::Integer(5000)),
        cpc_with_counters(
            gas(SPACE_FFH, 0, 0, 0x10),
            tsc_low.clone(),
            Value::Integer(0),
        ),
        cpc_with_counters(
            gas(SPACE_SYSTEM_MEMORY, 64, 0, 0xfee0_0000),
            tsc_low,
            Value::Integer(0),
        ),
    );
    let (Some(cpc), Some(wrapped), Some(malformed), Some(memory)) = fixtures else {
        return TestResult::Fail("the counter fixtures must decode");
    };
    let here = narf_lib::percpu::current_cpu();
    let Ok(c) = perf_ctrs(here, &cpc) else {
        return TestResult::Fail("FFH counters must read on this CPU");
    };
    if c.delivered > u64::from(u32::MAX) || c.reference == 0 || c.wraparound_time != u64::MAX {
        return TestResult::Fail("counters must be masked to their field; no wrap register is ~0");
    }
    let root = Kobject::new_root("cpu0");
    register_acpi_cppc(&root, here, &cpc, Some(Cap1(CAP1_RAW)));
    let Some(dir) = root.get_child("acpi_cppc") else {
        return TestResult::Fail("acpi_cppc missing");
    };
    let shown = dir.attr_show("feedback_ctrs").unwrap_or_default();
    let fields: Vec<&str> = shown.trim_end().split(' ').collect();
    let counter = |field: &str, prefix: &str| {
        field
            .strip_prefix(prefix)
            .and_then(|v| v.parse::<u64>().ok())
            .is_some()
    };
    if !shown.ends_with('\n')
        || fields.len() != 2
        || !counter(fields[0], "ref:")
        || !counter(fields[1], "del:")
        || dir.attr_show("wraparound_time").as_deref() != Some("18446744073709551615\n")
    {
        return TestResult::Fail("feedback_ctrs must read ref:%llu del:%llu");
    }
    if perf_ctrs(here, &wrapped).map(|c| c.wraparound_time) != Ok(5000) {
        return TestResult::Fail("a supported wraparound register must be read");
    }
    if perf_ctrs(here, &malformed) != Err(FsError::InvalidData) {
        return TestResult::Fail("a zero-width FFH register must be -EINVAL");
    }
    if narf_lib::smp::remote_barrier_available() {
        if let Some(other) = online_cpus().find(|&c| c != here) {
            if perf_ctrs(other, &cpc).is_err() {
                return TestResult::Fail("another CPU's counters must be read there");
            }
        }
    }
    let mem_root = Kobject::new_root("cpu1");
    register_acpi_cppc(&mem_root, here, &memory, Some(Cap1(CAP1_RAW)));
    if mem_root
        .get_child("acpi_cppc")
        .is_none_or(|d| d.has_attr("feedback_ctrs") || d.has_attr("wraparound_time"))
    {
        return TestResult::Fail("a memory counter cannot be read here");
    }
    TestResult::Pass
}
kernel_test_in!("power/cpufreq_extra", smoke_acpi_cppc_feedback_ctrs);

/// `amd_set_max_freq_ratio` on a CPU that has its capabilities in `_CPC` only.
fn smoke_boost_ratio_from_cpc() -> TestResult {
    let caps = |highest_perf: u64| PerfCaps {
        highest_perf,
        nominal_perf: 124,
        lowest_perf: 20,
        lowest_nonlinear_perf: 50,
        guaranteed_perf: 0,
        reference_perf: 124,
        lowest_freq: 0,
        nominal_freq: 0,
    };
    // A Zen 2, which says the same for all its cores or ranks them.
    let zen2 = (0x17, 0x60);
    if boost_and_nominal_perf_of(&[(1, caps(170)), (0, caps(170))], zen2) != Some((170, 124)) {
        return TestResult::Fail("without a ranking it is what the CPU says");
    }
    if boost_and_nominal_perf_of(&[(1, caps(200)), (0, caps(170))], zen2) != Some((166, 124)) {
        return TestResult::Fail("ranked cores have the value for preferred cores");
    }
    if boost_and_nominal_perf_of(&[(1, caps(170))], zen2).is_some() {
        return TestResult::Fail("nothing is known of CPU 0");
    }
    TestResult::Pass
}
kernel_test_in!("power/cpufreq_extra", smoke_boost_ratio_from_cpc);
