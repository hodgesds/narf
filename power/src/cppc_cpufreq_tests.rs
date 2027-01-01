// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for `cppc_cpufreq`, with registers in memory.

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_scheduler::FreqHint;

use super::*;
use crate::acpi_cpc::{
    CpcEntry, AUTO_SEL_ENABLE, DELIVERED_CTR, DESIRED_PERF, ENABLE, ENERGY_PERF, HIGHEST_PERF,
    LOWEST_FREQ, LOWEST_PERF, LOW_NON_LINEAR_PERF, MAX_PERF, MIN_PERF, NOMINAL_FREQ, NOMINAL_PERF,
    PERF_LIMITED, REFERENCE_CTR, REFERENCE_PERF,
};
use crate::cppc_acpi::tests::{cpc, in_memory, number, Memory};
use crate::cppc_acpi::{decode_psd, Places, Taken};
use crate::cpufreq_policy::bench::Bench;
use crate::energy_model;

/// `cppc_perf_from_fbctrs` and `__cppc_scale_freq_tick`.
fn smoke_cppc_counters_tell_the_performance() -> TestResult {
    let reading = |reference, delivered| Feedback {
        reference,
        delivered,
        wraparound_time: u64::MAX,
    };
    let big = u64::from(u32::MAX);
    // (before, now) -> (performance, scale) with a reference performance of 100 and a
    // highest one of 400.
    let cases = [
        ((1000, 1000), (2000, 3000), Some(200), Some(512)),
        ((1000, 1000), (2000, 1500), Some(50), Some(128)),
        // Faster than the highest, as a counter that wrapped can say.
        ((1000, 1000), (2000, 9000), Some(800), Some(1024)),
        // It slept.
        ((1000, 1000), (1000, 1000), None, None),
        ((1000, 1000), (2000, 1000), None, None),
        // Counters of 32 bits wrap, those of 64 bits as well.
        ((big - 99, big - 99), (900, 1900), Some(200), Some(512)),
        (
            (u64::MAX - 99, big + 1),
            (900, big + 1001),
            Some(100),
            Some(256),
        ),
    ];
    for (before, now, perf, scale) in cases {
        let (before, now) = (reading(before.0, before.1), reading(now.0, now.1));
        if delivered_perf(100, &before, &now) != perf
            || scale_between(&before, &now, (100, 400)) != scale
        {
            return TestResult::Fail("the counters are read in another way than in Linux");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/cppc_cpufreq",
    smoke_cppc_counters_tell_the_performance
);

/// The registers of a CPU with a highest performance of 400 at 2.6 GHz, a nominal
/// one of 300 at 2 GHz and a lowest one of 100 at 800 MHz.
fn registers(cpu: u32, memory: &Memory, psd: Psd, class: u8) -> Option<Arc<CpuCpc>> {
    let entries: [(usize, Option<CpcEntry>); 16] = [
        (HIGHEST_PERF, number(400)),
        (NOMINAL_PERF, number(300)),
        (LOW_NON_LINEAR_PERF, number(200)),
        (LOWEST_PERF, number(100)),
        (DESIRED_PERF, in_memory(0, 32, 32, 0)),
        (REFERENCE_CTR, in_memory(8, 64, 64, 0)),
        (DELIVERED_CTR, in_memory(16, 64, 64, 0)),
        (ENERGY_PERF, in_memory(24, 8, 8, 0)),
        (MIN_PERF, in_memory(32, 32, 32, 0)),
        (MAX_PERF, in_memory(40, 32, 32, 0)),
        (PERF_LIMITED, in_memory(48, 32, 32, 0)),
        (ENABLE, in_memory(56, 8, 8, 0)),
        (AUTO_SEL_ENABLE, in_memory(60, 8, 8, 0)),
        (REFERENCE_PERF, number(50)),
        (LOWEST_FREQ, number(800)),
        (NOMINAL_FREQ, number(2000)),
    ];
    let places = Places {
        map: &|address, bytes| memory.map(address, bytes),
        subspace: &|_| None,
        fixed: None,
        taken: &Taken::default(),
    };
    CpuCpc::new(cpu, cpc(&entries), psd, class, &places).map(Arc::new)
}

/// Two CPUs of one domain and a third one, and the driver for them.
fn driver(memory: &[Memory; 3], coordination: u64) -> CppcDriver {
    use narf_aml::Value;
    let numbers = [5, 0, 1, coordination, 2].map(Value::Integer);
    let domain = Value::Package(narf_aml::shared_vec_of(numbers));
    let pair = decode_psd(&Value::Package(narf_aml::shared_vec_of([domain])));
    let first = Bench::cpu(0) as usize;
    let mut cpus: Vec<Option<Arc<CpuCpc>>> = alloc::vec![None; first];
    for (at, memory) in memory.iter().enumerate() {
        let psd = pair.filter(|_| at < 2).unwrap_or_default();
        cpus.push(registers(Bench::cpu(at), memory, psd, 0));
    }
    let mut driver = CppcDriver::new(cpus.into(), 0, None, false);
    // The other CPUs of the machine have no class.
    driver.classes = Some(alloc::vec![0; first + 3]);
    driver
}

/// `cppc_cpufreq_cpu_init`, `_set_target`, `_fast_switch`, `_get_rate` and
/// `_cpu_exit`, and the files of the driver.
fn smoke_cppc_cpufreq_drives_the_registers() -> TestResult {
    let memory = [Memory::new(), Memory::new(), Memory::new()];
    let desired = |at: usize| memory[at].word(0).load(Ordering::Relaxed);
    // `DOMAIN_COORD_TYPE_SW_ANY`: one CPU asks for both.
    let bench = Bench::new(Arc::new(driver(&memory, 0xfd)));
    if bench.online(0).is_err() || bench.online(1).is_err() || bench.online(2).is_err() {
        return TestResult::Fail("the CPUs get no policy");
    }
    let (first, second) = (Bench::cpu(0), Bench::cpu(1));
    let both = alloc::format!("{first} {second}\n");
    for (file, expected) in [
        ("scaling_driver", "cppc_cpufreq\n"),
        ("related_cpus", both.as_str()),
        ("freqdomain_cpus", both.as_str()),
        ("cpuinfo_min_freq", "800000\n"),
        ("cpuinfo_max_freq", "2000000\n"),
        ("cpuinfo_transition_latency", "0\n"),
        // The lowest performance that is efficient.
        ("scaling_min_freq", "1400000\n"),
        ("scaling_max_freq", "2000000\n"),
        ("auto_select", "0\n"),
        ("energy_performance_preference_val", "0\n"),
    ] {
        if !bench.shows(0, file, expected) {
            return TestResult::Fail("a file does not show what Linux's does");
        }
    }
    if bench.dir(Some(1)).is_some() || bench.dir(Some(2)).is_none() {
        return TestResult::Fail("the CPUs do not share a policy as the _PSD says");
    }
    if bench
        .write(0, "energy_performance_preference_val", "128")
        .is_err()
        || bench
            .write(0, "energy_performance_preference_val", "256")
            .is_ok()
        || memory[0].word(3).load(Ordering::Relaxed) != 128
    {
        return TestResult::Fail("the preference does not reach its register");
    }
    // 1 performance is 6 MHz.
    let set = bench.write(0, "scaling_governor", "userspace");
    if set.is_err()
        || bench.write(0, "scaling_setspeed", "1400000").is_err()
        || desired(0) != 200
        || desired(1) != 0
        || !bench.shows(0, "scaling_cur_freq", "1400000\n")
    {
        return TestResult::Fail("a frequency is not turned into Linux's performance");
    }
    // The CPU is on, and has the limits of the policy.
    let limits = |at: usize| {
        let of = |word: usize| memory[at].word(word).load(Ordering::Relaxed);
        (of(4), of(5))
    };
    if memory[0].word(7).load(Ordering::Relaxed) != 1 || limits(0) != (200, 300) {
        return TestResult::Fail("the limits do not reach their registers");
    }
    // Without counters it runs as it was asked. With them they tell: they do not
    // move here, so that it is what is in the register.
    memory[0].word(1).store(1000, Ordering::Relaxed);
    memory[0].word(2).store(1000, Ordering::Relaxed);
    memory[0].word(0).store(150, Ordering::Relaxed);
    if !bench.shows(0, "cpuinfo_cur_freq", "1100000\n") {
        return TestResult::Fail("the frequency of a CPU that sleeps is not the one asked for");
    }
    // `store_auto_select` and `perf_limited`: a CPU that chooses its performance itself
    // is not below the one asked for.
    memory[0].word(6).store(3, Ordering::Relaxed);
    let before = bench.shows(0, "perf_limited", "3\n");
    if !before
        || bench.write(0, "scaling_min_freq", "1700000").is_err()
        || bench.write(0, "auto_select", "1").is_err()
        || !bench.shows(0, "auto_select", "1\n")
        || !bench.shows(0, "perf_limited", "2\n")
        || limits(0) != (250, 300)
    {
        return TestResult::Fail("a CPU does not get to choose within the limits");
    }
    if bench.write(0, "perf_limited", "4") != Err(FsError::InvalidData)
        || bench.write(0, "perf_limited", "1") != Err(FsError::OperationNotSupported)
        || bench.write(0, "perf_limited", "3").is_err()
        || !bench.shows(0, "perf_limited", "0\n")
        || bench.write(0, "auto_select", "0").is_err()
        || bench.write(0, "scaling_min_freq", "0").is_err()
    {
        return TestResult::Fail("perf_limited is not cleared as in Linux");
    }
    // Boost reaches from the nominal to the highest performance.
    let boost = bench
        .dir(None)
        .and_then(|dir| dir.attr_store("boost", b"1"));
    if boost != Some(Ok(()))
        || bench.write(0, "scaling_governor", "performance").is_err()
        || desired(0) != 400
        || !bench.shows(0, "cpuinfo_max_freq", "2600000\n")
    {
        return TestResult::Fail("boost does not bring the highest performance");
    }
    let _ = bench
        .dir(None)
        .and_then(|dir| dir.attr_store("boost", b"0"));
    // schedutil sets the register itself: half of the capacity, which belongs to the
    // nominal frequency here, with a quarter on top.
    if bench.write(2, "scaling_governor", "schedutil").is_err()
        || bench.write(2, "scaling_min_freq", "0").is_err()
    {
        return TestResult::Fail("schedutil does not start");
    }
    bench.hint(2, FreqHint::Util(500));
    let _ = bench.update(2, 10_000_000, false);
    // 2 GHz * 640 / 1024 = 1.25 GHz: 175 * 6 MHz above 200 MHz.
    if !bench.shows(2, "scaling_cur_freq", "1250000\n") || desired(2) != 175 {
        return TestResult::Fail("schedutil does not reach the register");
    }
    // The CPU that is left has nothing new to ask for. The last one leaves the lowest
    // performance behind.
    bench.offline(0);
    let asked = (desired(0), desired(1));
    bench.offline(1);
    if asked != (300, 0) || desired(1) != 100 {
        return TestResult::Fail("a policy that goes leaves its performance behind");
    }
    TestResult::Pass
}
kernel_test_in!(
    "power/cppc_cpufreq",
    smoke_cppc_cpufreq_drives_the_registers
);

/// The other coordinations of a `_PSD`, and `cppc_cpufreq_register_em`.
fn smoke_cppc_cpufreq_domains_and_model() -> TestResult {
    let memory = [Memory::new(), Memory::new(), Memory::new()];
    // `DOMAIN_COORD_TYPE_HW_ALL`: each CPU asks for itself.
    let bench = Bench::new(Arc::new(driver(&memory, 0xfe)));
    if bench.online(0).is_err() || bench.online(1).is_err() || bench.dir(Some(1)).is_none() {
        return TestResult::Fail("the hardware does not coordinate the CPUs");
    }
    let model = energy_model::perf_domain(Bench::cpu(0));
    let shared: CpuMask = [0, 1]
        .map(|at| Bench::cpu(at) as usize)
        .into_iter()
        .collect();
    let modelled = model.is_some_and(|model| model.cpus == shared && !model.states.is_empty());
    drop(bench);
    if !modelled {
        return TestResult::Fail("the CPUs of a domain get no energy model together");
    }
    // `DOMAIN_COORD_TYPE_SW_ALL`: Linux's driver does not do it.
    let bench = Bench::new(Arc::new(driver(&memory, 0xfc)));
    if bench.online(0) != Err(CpuFreqError::Unsupported) || bench.online(2).is_err() {
        return TestResult::Fail("a coordination that Linux refuses is taken");
    }
    TestResult::Pass
}
kernel_test_in!("power/cppc_cpufreq", smoke_cppc_cpufreq_domains_and_model);
