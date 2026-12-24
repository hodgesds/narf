// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: drivers/base/cacheinfo.c (cacheinfo_cpu_online),
// arch/arm64/kernel/cpuinfo.c (__cpuinfo_store_cpu).
// Linux kernel credits: see LICENSES.md.

//! The aarch64 parts of `/sys/devices/system/cpu/`: `vulnerabilities/`,
//! the (driverless) `cpufreq/` and `cpu<N>/cache/`, and what
//! `cpu<N>/cpu_capacity` shows.
//!
//! Per-CPU identification (MIDR, ID registers, CLIDR, the firmware's
//! Spectre answers) can only be read on the CPU it describes, so the boot
//! populate spawns one task pinned to each online CPU that records the
//! CPU's facts and then registers its `cache/`. A later populate (a sysfs
//! rebuild) registers `cache/` straight from the record.

use super::{
    arch_topology, cacheinfo_arm64, get_or_create_child, get_root, vulnerabilities_arm64, Kobject,
};
use alloc::{format, sync::Arc};
use narf_lib::cpumask::CpuMask;
use narf_lib::smp;

/// The files that need no per-CPU task, and `cache/` for every CPU that
/// has already recorded.
pub(super) fn populate(cpu_dir: &Arc<Kobject>, n: u32, online_mask: fn() -> CpuMask) {
    vulnerabilities_arm64::populate(cpu_dir, online_mask);
    arch_topology::init_capacities(n);
    // cpufreq_core_init: the global directory exists without a driver.
    // LINUX-GAP: no aarch64 cpufreq driver (SCMI perf, cppc_cpufreq,
    // cpufreq-dt), so it stays empty and no cpu<N>/cpufreq link exists,
    // which is also Linux on a platform without one (QEMU virt).
    get_or_create_child(cpu_dir, "cpufreq");
    for cpu in 0..n {
        if cacheinfo_arm64::recorded(cpu) {
            let kobj = get_or_create_child(cpu_dir, &format!("cpu{cpu}"));
            cacheinfo_arm64::populate_cpu(&kobj, cpu, n, online_mask);
        }
    }
}

/// Record every online CPU that has not yet: one task pinned to each.
pub(super) fn record_online(n: u32) {
    for cpu in 0..n {
        if !smp::is_online(cpu) || cacheinfo_arm64::recorded(cpu) {
            continue;
        }
        let mut spec = narf_scheduler::TaskSpec::unthrottled();
        spec.affinity = narf_scheduler::Affinity::pinned(narf_scheduler::affinity::CpuId(cpu));
        narf_scheduler::spawn_with_spec(
            async move {
                if narf_arch::aarch64::cpu::current_cpu() != cpu {
                    return;
                }
                let facts = narf_arch::aarch64::cpu_facts::record_current();
                cacheinfo_arm64::record(cpu, &facts);
                let devices = get_or_create_child(&get_root(), "devices");
                let system = get_or_create_child(&devices, "system");
                let cpu_dir = get_or_create_child(&system, "cpu");
                let kobj = get_or_create_child(&cpu_dir, &format!("cpu{cpu}"));
                cacheinfo_arm64::populate_cpu(&kobj, cpu, n, smp::online_bitmap);
            },
            spec,
        );
    }
}

fn smoke_sysfs_cpu_arm64_layout() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let root = Kobject::new_root("cpu");
    let n = smp::cpu_count().clamp(1, narf_lib::percpu::MAX_CPUS as u32);
    populate(&root, n, || CpuMask::single(0));
    if root.get_child("vulnerabilities").is_none() || root.get_child("cpufreq").is_none() {
        return TestResult::Fail("vulnerabilities/ or the global cpufreq/ is missing");
    }
    for cpu in 0..n {
        let Some(kobj) = root.get_child(&format!("cpu{cpu}")) else {
            return TestResult::Fail("cpu<N> missing");
        };
        let capacity = kobj.attr_show("cpu_capacity").unwrap_or_default();
        if capacity
            .strip_suffix('\n')
            .and_then(|v| v.parse::<u32>().ok())
            .is_none_or(|v| v > 1024)
        {
            return TestResult::Fail("cpu_capacity must be a decimal at most 1024");
        }
        // A CPU that recorded its facts has its cache leaves.
        if cacheinfo_arm64::recorded(cpu) != kobj.get_child("cache").is_some() {
            return TestResult::Fail("cache/ must follow the per-CPU record");
        }
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("filesystem/sysfs/lscpu", smoke_sysfs_cpu_arm64_layout);
