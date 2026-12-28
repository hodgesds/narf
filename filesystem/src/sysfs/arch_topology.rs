// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux CPU capacity: drivers/base/arch_topology.c (parse_dt_topology,
// get_cpu_for_node, topology_parse_cpu_capacity,
// topology_normalize_cpu_scale).
// Linux kernel credits: see LICENSES.md.

//! The capacity of aarch64's CPUs, for the scheduler
//! (`narf_scheduler::cpu_capacity`) and
//! `/sys/devices/system/cpu/cpu<N>/cpu_capacity`.
//!
//! Linux arm64 reads `capacity-dmips-mhz` from the CPU nodes `cpu-map`
//! references, in `cpu-map` order, and scales the largest to
//! `SCHED_CAPACITY_SCALE` (1024). One referenced CPU without the property,
//! or a malformed `cpu-map`, leaves every CPU at 1024.
//!
//! LINUX-GAP: Linux multiplies each raw value by the CPU clock's rate
//! (`of_clk_get` + `clk_get_rate`) and later by the cpufreq policy's
//! `max_freq`. NARF has no clock framework and no aarch64 cpufreq driver,
//! so the reference frequency is 1 for every CPU, which is what Linux
//! uses for a CPU without a clock.
//!
//! The capacities of a machine with ACPI come from its `_CPC`
//! (`topology_init_cpu_capacity_cppc`), which `narf_power::energy_model::cppc`
//! reads.

use super::{add_cpu_capacity, get_or_create_child, Kobject};
use alloc::{format, vec, vec::Vec};
use narf_bus::of_cpu;

/// `SCHED_CAPACITY_SHIFT`.
const SCHED_CAPACITY_SHIFT: u32 = 10;
/// `SCHED_CAPACITY_SCALE`, every CPU's capacity without DT data.
const SCHED_CAPACITY_SCALE: u64 = 1 << SCHED_CAPACITY_SHIFT;

/// Every logical CPU's `cpu_scale`. `aff_of` maps a logical CPU to its
/// packed MPIDR affinity.
fn capacities(blob: Option<&[u8]>, n: u32, aff_of: &dyn Fn(u32) -> Option<u32>) -> Vec<u64> {
    let default = vec![SCHED_CAPACITY_SCALE; n as usize];
    let Some(blob) = blob else {
        return default;
    };
    let mut raw: Option<Vec<u64>> = None;
    let mut parsing_failed = false;
    let logical = |cpu: &of_cpu::DtCpu<'_>| {
        let aff = cpu.aff()?;
        (0..n).find(|&l| aff_of(l) == Some(aff))
    };
    // topology_parse_cpu_capacity, once per referenced possible CPU.
    let walked = of_cpu::walk_cpu_map(blob, &logical, &mut |cpu, node| {
        if parsing_failed {
            return;
        }
        match of_cpu::prop_u32(node.props, "capacity-dmips-mhz") {
            Some(value) => {
                raw.get_or_insert_with(|| vec![0; n as usize])[cpu as usize] = u64::from(value);
            }
            // "partial information: fallback to 1024 for all CPUs".
            None => {
                parsing_failed = true;
                raw = None;
            }
        }
    });
    // parse_dt_topology normalizes only after a clean cpu-map walk.
    let (Some(Ok(())), Some(raw)) = (walked, raw) else {
        return default;
    };
    // topology_normalize_cpu_scale with capacity_freq_ref = 0 (→ 1).
    let scale = raw.iter().copied().fold(1, u64::max);
    raw.iter()
        .map(|&r| (r << SCHED_CAPACITY_SHIFT) / scale)
        .collect()
}

/// Tell the scheduler what the devicetree says of the `n` CPUs
/// (`update_topology_flags_workfn`).
pub(super) fn init_capacities(n: u32) {
    use narf_scheduler::cpu_capacity::{rebuild_sched_domains, set_cpu_capacity};
    let caps = capacities(
        of_cpu::boot_blob(),
        n,
        &narf_arch::aarch64::cpu::mpidr_aff_of,
    );
    // Every CPU has 1024 from the start. On a machine with ACPI it can be less
    // by now (`narf_power::energy_model`).
    if caps
        .iter()
        .all(|&capacity| capacity == SCHED_CAPACITY_SCALE)
    {
        return;
    }
    for (cpu, &capacity) in (0u32..).zip(&caps) {
        set_cpu_capacity(cpu, capacity, SCHED_CAPACITY_SCALE);
    }
    rebuild_sched_domains();
}

fn cpu_map_blob(dmips: &[Option<u32>], cluster_of: &[u32]) -> Vec<u8> {
    let mut b = of_cpu::FdtBuilder::new();
    b.begin("cpus")
        .cells("#address-cells", &[1])
        .cells("#size-cells", &[0]);
    for (i, d) in dmips.iter().enumerate() {
        b.begin(&format!("cpu@{i}"))
            .string("device_type", "cpu")
            .cells("reg", &[i as u32])
            .cells("phandle", &[0x10 + i as u32]);
        if let Some(d) = d {
            b.cells("capacity-dmips-mhz", &[*d]);
        }
        b.end();
    }
    b.begin("cpu-map");
    let clusters = cluster_of.iter().copied().max().map_or(0, |m| m + 1);
    for c in 0..clusters {
        b.begin(&format!("cluster{c}"));
        for (core, (cpu, _)) in cluster_of
            .iter()
            .enumerate()
            .filter(|(_, &cl)| cl == c)
            .enumerate()
        {
            b.begin(&format!("core{core}"))
                .cells("cpu", &[0x10 + cpu as u32])
                .end();
        }
        b.end();
    }
    b.end();
    b.end();
    b.finish()
}

fn smoke_sysfs_cpu_capacity_dt() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let aff = |cpu: u32| Some(cpu);
    // big.LITTLE: 2 × A53 (578 DMIPS/MHz) + 2 × A72 (1024 in this DT).
    let blob = cpu_map_blob(
        &[Some(578), Some(578), Some(1024), Some(1024)],
        &[0, 0, 1, 1],
    );
    if capacities(Some(&blob), 4, &aff) != [578, 578, 1024, 1024] {
        return TestResult::Fail("capacity-dmips-mhz not normalized to 1024");
    }
    let blob = cpu_map_blob(&[Some(100), Some(400)], &[0, 0]);
    if capacities(Some(&blob), 2, &aff) != [256, 1024] {
        return TestResult::Fail("raw values not scaled by the largest");
    }
    // One referenced CPU without the property: every CPU falls back.
    let blob = cpu_map_blob(&[Some(578), None, Some(1024)], &[0, 0, 1]);
    if capacities(Some(&blob), 3, &aff) != [1024; 3] {
        return TestResult::Fail("partial capacity information must fall back to 1024");
    }
    // A cpu-map whose clusters sit directly under it is malformed: cores
    // need a cluster (Linux "cpu-map children should be clusters").
    let mut b = of_cpu::FdtBuilder::new();
    b.begin("cpus").cells("#address-cells", &[1]);
    b.begin("cpu@0")
        .string("device_type", "cpu")
        .cells("reg", &[0])
        .cells("phandle", &[0x10])
        .cells("capacity-dmips-mhz", &[300])
        .end();
    b.begin("cpu@1")
        .string("device_type", "cpu")
        .cells("reg", &[1])
        .cells("phandle", &[0x11])
        .cells("capacity-dmips-mhz", &[600])
        .end();
    b.begin("cpu-map");
    b.begin("core0").cells("cpu", &[0x10]).end();
    b.begin("core1").cells("cpu", &[0x11]).end();
    b.end();
    b.end();
    let bad = b.finish();
    if capacities(Some(&bad), 2, &aff) != [1024; 2] {
        return TestResult::Fail("a malformed cpu-map must not be normalized");
    }
    // No DT, or no cpu-map (QEMU virt with one CPU): 1024.
    let mut b = of_cpu::FdtBuilder::new();
    b.begin("cpus").cells("#address-cells", &[1]);
    b.begin("cpu@0")
        .string("device_type", "cpu")
        .cells("reg", &[0])
        .cells("capacity-dmips-mhz", &[300])
        .end();
    b.end();
    let no_map = b.finish();
    if capacities(None, 2, &aff) != [1024; 2] || capacities(Some(&no_map), 1, &aff) != [1024] {
        return TestResult::Fail("no cpu-map must leave every CPU at 1024");
    }
    let root = Kobject::new_root("cpu");
    for (name, capacity) in [("cpu0", 512), ("cpu1", 1024)] {
        add_cpu_capacity(&get_or_create_child(&root, name), move || capacity);
    }
    if root
        .get_child("cpu0")
        .and_then(|c| c.attr_show("cpu_capacity"))
        .as_deref()
        != Some("512\n")
        || root
            .get_child("cpu1")
            .is_none_or(|c| c.attr_is_writable("cpu_capacity"))
    {
        return TestResult::Fail("cpu_capacity format or mode differs");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("filesystem/sysfs/lscpu", smoke_sysfs_cpu_capacity_dt);
