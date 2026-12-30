// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: drivers/base/cacheinfo.c (cacheinfo_cpu_online),
// arch/arm64/kernel/cpuinfo.c (__cpuinfo_store_cpu, cpuid_cpu_online,
// cpuid_cpu_offline).
// Linux kernel credits: see LICENSES.md.

//! The aarch64 parts of `/sys/devices/system/cpu/`: `vulnerabilities/`,
//! an empty `cpufreq/` for `narf_power::cpufreq_policy`, `cpu<N>/cache/` and
//! `cpu<N>/regs/identification/`, and what `cpu<N>/cpu_capacity` shows.
//!
//! Per-CPU identification (MIDR, ID registers, CLIDR, the firmware's
//! Spectre answers) can only be read on the CPU it describes, so the boot
//! populate spawns one task pinned to each online CPU that records the
//! CPU's facts and then registers its `cache/` and `regs/`. A later populate (a
//! sysfs rebuild) registers them straight from the record.

use super::{
    arch_topology, cacheinfo_arm64, flat_cpu_locations, get_or_create_child, get_root,
    kobject_add_attr, populate_cpu_devices_with, vulnerabilities_arm64, Kobject,
};
use alloc::{format, sync::Arc};
use core::ops::Range;
use core::sync::atomic::{AtomicBool, Ordering};
use narf_arch::aarch64::cpu_facts::{self, CpuFacts};
use narf_lib::cpumask::CpuMask;
use narf_lib::smp;
use narf_scheduler::cpu_hotplug::{register_step, Step};
use alloc::format;
use narf_arch::aarch64::cpu_facts::{self, CpuFacts};
use narf_lib::cpumask::CpuMask;
use narf_lib::smp;
use narf_lib::tcb_arena::TcbArc;

/// `cpu<N>/regs/identification/` (arch/arm64/kernel/cpuinfo.c
/// `cpuregs_attr_group`). perf chooses its event tables by `midr_el1`.
fn populate_regs(cpu_kobj: &TcbArc<Kobject>, facts: &CpuFacts) {
    let regs = get_or_create_child(cpu_kobj, "regs");
    let dir = get_or_create_child(&regs, "identification");
    for (name, value) in [
        ("midr_el1", u64::from(facts.midr)),
        ("revidr_el1", facts.revidr),
        ("aidr_el1", facts.aidr),
    ] {
        kobject_add_attr(&dir, name, move || format!("0x{value:016x}\n"));
    }
}

/// The files that need no per-CPU task, and `cache/` and `regs/` for every CPU
/// that has already recorded.
pub(super) fn populate(cpu_dir: &TcbArc<Kobject>, n: u32, online_mask: fn() -> CpuMask) {
    vulnerabilities_arm64::populate(cpu_dir, online_mask);
    arch_topology::init_capacities(n);
    // cpufreq_core_init: the global directory exists without a driver. On a
    // platform without one (QEMU virt) it stays empty and there is no
    // cpu<N>/cpufreq link.
    get_or_create_child(cpu_dir, "cpufreq");
    for cpu in 0..n {
        if cacheinfo_arm64::recorded(cpu) {
            let kobj = get_or_create_child(cpu_dir, &format!("cpu{cpu}"));
            cacheinfo_arm64::populate_cpu(&kobj, cpu, n, online_mask);
            if let Some(facts) = cpu_facts::facts(cpu as usize) {
                populate_regs(&kobj, &facts);
            }
        }
    }
}

/// `/sys/devices/system/cpu/cpu<N>/`.
fn device(cpu: u32) -> Arc<Kobject> {
    let devices = get_or_create_child(&get_root(), "devices");
    let system = get_or_create_child(&devices, "system");
    let cpu_dir = get_or_create_child(&system, "cpu");
    get_or_create_child(&cpu_dir, &format!("cpu{cpu}"))
}

/// `cpuid_cpu_online`. A CPU that was off when the others recorded does it now.
fn cpu_online(cpu: u32) {
    let recorded = cacheinfo_arm64::recorded(cpu);
    match cpu_facts::facts(cpu as usize).filter(|_| recorded) {
        Some(facts) => populate_regs(&device(cpu), &facts),
        None => record_online(cpu..cpu + 1),
    }
}

/// `cpuid_cpu_offline`: no registers to show while the CPU is off.
fn cpu_offline(cpu: u32) {
    let _ = device(cpu).remove_child("regs");
}

/// `cpuinfo_regs_init`: `cache/` and `regs/` of the CPUs that are online, and
/// `regs/` of each while it is.
pub(super) fn init(n: u32) {
    static FOLLOWS: AtomicBool = AtomicBool::new(false);
    record_online(0..n);
    if !FOLLOWS.swap(true, Ordering::AcqRel) {
        register_step(Step {
            online: |cpu| cpu_online(cpu.0),
            offline: |cpu| cpu_offline(cpu.0),
            dead: |_| {},
        });
    }
}

/// Record every online CPU of `cpus` that has not yet: one task pinned to each.
fn record_online(cpus: Range<u32>) {
    let n = smp::cpu_count().clamp(1, narf_lib::percpu::MAX_CPUS as u32);
    for cpu in cpus {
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
                let facts = cpu_facts::record_current();
                cacheinfo_arm64::record(cpu, &facts);
                let kobj = device(cpu);
                cacheinfo_arm64::populate_cpu(&kobj, cpu, n, smp::online_bitmap);
                populate_regs(&kobj, &facts);
            },
            spec,
        );
    }
}

fn smoke_sysfs_cpu_arm64_layout() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let n = smp::cpu_count().clamp(1, narf_lib::percpu::MAX_CPUS as u32);
    let locations = flat_cpu_locations(n);
    let root =
        populate_cpu_devices_with(&Kobject::new_root("sys"), &locations, || CpuMask::single(0));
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
        let midr = kobj
            .get_child("regs")
            .and_then(|regs| regs.get_child("identification"))
            .and_then(|dir| dir.attr_show("midr_el1"));
        let recorded = if cacheinfo_arm64::recorded(cpu) {
            cpu_facts::facts(cpu as usize).map(|facts| format!("0x{:016x}\n", facts.midr))
        } else {
            None
        };
        if midr != recorded {
            return TestResult::Fail("regs/identification/midr_el1 must be the CPU's own");
        }
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("filesystem/sysfs/lscpu", smoke_sysfs_cpu_arm64_layout);

/// `regs/` goes and comes with the CPU, and shows the same then.
fn smoke_sysfs_cpu_regs_follow_the_cpu() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let recorded = |&cpu: &u32| cacheinfo_arm64::recorded(cpu);
    let Some(cpu) = (0..smp::cpu_count()).rev().find(recorded) else {
        return TestResult::Skip("no CPU has recorded its registers");
    };
    let midr = || {
        let regs = device(cpu).get_child("regs")?;
        regs.get_child("identification")?.attr_show("midr_el1")
    };
    cpu_online(cpu);
    let before = midr();
    cpu_offline(cpu);
    let while_off = midr();
    cpu_online(cpu);

    if before.is_none() || while_off.is_some() {
        return TestResult::Fail("regs/ does not go with its CPU");
    }
    if midr() != before {
        return TestResult::Fail("regs/ did not come back as it was");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "filesystem/sysfs/lscpu",
    smoke_sysfs_cpu_regs_follow_the_cpu
);
