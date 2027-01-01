// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux CPU capacity: drivers/base/arch_topology.c (parse_dt_topology,
// get_cpu_for_node, topology_parse_cpu_capacity,
// topology_normalize_cpu_scale, init_cpu_capacity_callback).
// Linux kernel credits: see LICENSES.md.

//! The capacity of aarch64's CPUs, for the scheduler
//! (`narf_scheduler::cpu_capacity`) and
//! `/sys/devices/system/cpu/cpu<N>/cpu_capacity`.
//!
//! Linux arm64 reads `capacity-dmips-mhz` from the CPU nodes `cpu-map`
//! references, in `cpu-map` order, multiplies it by the highest frequency of
//! the CPU and scales the largest to `SCHED_CAPACITY_SCALE` (1024). One
//! referenced CPU without the property, or a malformed `cpu-map`, leaves every
//! CPU at 1024.
//!
//! The frequency is the rate of the CPU's clock ([`set_clock_rates`]) until all
//! CPUs have a cpufreq policy, which knows the highest one
//! ([`policy_created`]). It is 1 for a CPU of which nothing is known.
//!
//! The capacities of a machine with ACPI come from its `_CPC`
//! (`narf_power::cppc_cpufreq::init_capacities`).

use super::{add_cpu_capacity, get_or_create_child, kobject_add_attr, Kobject};
use alloc::{format, vec, vec::Vec};
use narf_bus::of_cpu;
use narf_lib::cpumask::CpuMask;
use narf_lib::sync::SharedRegistryLock;
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_arena::TcbVec;

/// `SCHED_CAPACITY_SHIFT`.
const SCHED_CAPACITY_SHIFT: u32 = 10;
/// `SCHED_CAPACITY_SCALE`, every CPU's capacity without DT data.
const SCHED_CAPACITY_SCALE: u64 = 1 << SCHED_CAPACITY_SHIFT;

/// What the devicetree says of the CPUs, for as long as their highest
/// frequencies are not final.
struct Topology {
    /// `raw_capacity`.
    raw: TcbVec<u64>,
    /// `capacity_freq_ref`, in kHz. 0 for unknown.
    reference: TcbVec<u32>,
    /// `cpus_to_visit`: the CPUs without a cpufreq policy.
    waiting: CpuMask,
}

static TOPOLOGY: SharedRegistryLock<Option<Topology>> = SharedRegistryLock::new(None);

/// `raw_capacity` of every logical CPU, or `None` if the devicetree does not
/// have all of them. `aff_of` maps a logical CPU to its packed MPIDR affinity.
fn raw_capacities(blob: &[u8], n: u32, aff_of: &dyn Fn(u32) -> Option<u32>) -> Option<Vec<u64>> {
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
    raw.filter(|_| matches!(walked, Some(Ok(()))))
}

/// `topology_normalize_cpu_scale`: `cpu_scale` of every CPU.
fn normalize(raw: &[u64], reference: &[u32]) -> Vec<u64> {
    // A CPU of which no frequency is known counts as if it had 1.
    let frequencies = reference.iter().map(|&khz| u64::from(khz.max(1)));
    let capacity = raw.iter().zip(frequencies).map(|(&raw, khz)| raw * khz);
    let scale = capacity.clone().fold(1, u64::max);
    capacity
        .map(|capacity| ((u128::from(capacity) << SCHED_CAPACITY_SHIFT) / u128::from(scale)) as u64)
        .collect()
}

/// Tell the scheduler the capacities (`update_topology_flags_workfn`).
fn publish_capacities(capacities: &[u64]) {
    use narf_scheduler::cpu_capacity::{rebuild_sched_domains, set_cpu_capacity};
    for (cpu, &capacity) in (0u32..).zip(capacities) {
        set_cpu_capacity(cpu, capacity, SCHED_CAPACITY_SCALE);
    }
    rebuild_sched_domains();
}

/// Tell the scheduler what the devicetree says of the `n` CPUs.
pub(super) fn init_capacities(n: u32) {
    let affinity = &narf_arch::aarch64::cpu::mpidr_aff_of;
    let raw = of_cpu::boot_blob().and_then(|blob| raw_capacities(blob, n, affinity));
    // Without it every CPU keeps the 1024 that it has from the start. On a machine
    // with ACPI it can be less by now.
    let Some(raw) = raw else {
        return;
    };
    let reference = vec![0; raw.len()];
    let capacities = normalize(&raw, &reference);
    *TOPOLOGY.lock() = Some(Topology {
        raw: raw.into(),
        reference: reference.into(),
        waiting: (0..n as usize).collect(),
    });
    publish_capacities(&capacities);
}

/// The clocks of some CPUs run at so many kHz (the `of_clk_get` in
/// `topology_parse_cpu_capacity`). Without effect on a machine whose devicetree has
/// no capacities.
pub fn set_clock_rates(rates: &[(usize, u32)]) {
    let capacities = {
        let mut topology = TOPOLOGY.lock();
        let Some(topology) = topology.as_mut().filter(|_| !rates.is_empty()) else {
            return;
        };
        for &(cpu, khz) in rates {
            // A policy knows better.
            if topology.waiting.contains(cpu) {
                topology.reference[cpu] = khz;
            }
        }
        normalize(&topology.raw, &topology.reference)
    };
    publish_capacities(&capacities);
}

/// `init_cpu_capacity_callback`: `cpus` got a cpufreq policy whose highest
/// frequency is `khz`. The capacities change once all CPUs have one, and are final
/// then. Without effect on a machine whose devicetree has no capacities.
pub fn policy_created(cpus: &CpuMask, khz: u32) {
    let capacities = {
        let mut known = TOPOLOGY.lock();
        let Some(topology) = known.as_mut() else {
            return;
        };
        let count = topology.reference.len();
        for cpu in cpus.iter().filter(|&cpu| cpu < count) {
            topology.reference[cpu] = khz;
            topology.waiting.clear(cpu);
        }
        if !topology.waiting.is_empty() {
            return;
        }
        let capacities = normalize(&topology.raw, &topology.reference);
        // `free_raw_capacity`.
        *known = None;
        capacities
    };
    publish_capacities(&capacities);
}

/// Every logical CPU's `cpu_scale` from the devicetree alone, for the
/// sysfs files; the scheduler's values may since have been refined by
/// clock rates and policies ([`init_capacities`]).
fn capacities(blob: Option<&[u8]>, n: u32, aff_of: &dyn Fn(u32) -> Option<u32>) -> Vec<u64> {
    match blob.and_then(|blob| raw_capacities(blob, n, aff_of)) {
        Some(raw) => normalize(&raw, &vec![0; raw.len()]),
        None => vec![SCHED_CAPACITY_SCALE; n as usize],
    }
}

/// `cpu<N>/cpu_capacity` for every CPU.
pub(super) fn populate(cpu_dir: &TcbArc<Kobject>, n: u32) {
    let caps = capacities(
        of_cpu::boot_blob(),
        n,
        &narf_arch::aarch64::cpu::mpidr_aff_of,
    );
    publish(cpu_dir, &caps);
}

fn publish(cpu_dir: &TcbArc<Kobject>, caps: &[u64]) {
    for (cpu, &cap) in caps.iter().enumerate() {
        let kobj = get_or_create_child(cpu_dir, &format!("cpu{cpu}"));
        kobject_add_attr(&kobj, "cpu_capacity", move || format!("{cap}\n"));
    }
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
    // Every CPU's capacity while no frequency is known.
    let capacities = |blob: Option<&[u8]>, n: u32, aff: &dyn Fn(u32) -> Option<u32>| {
        let raw = blob.and_then(|blob| raw_capacities(blob, n, aff));
        let count = n as usize;
        raw.map_or(vec![SCHED_CAPACITY_SCALE; count], |raw| {
            normalize(&raw, &vec![0; count])
        })
    };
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
    // The same per MHz, but the second one is clocked twice as high. And one of
    // which no frequency is known, which Linux takes to be 1 kHz.
    if normalize(&[500, 500], &[1_000_000, 2_000_000]) != [512, 1024]
        || normalize(&[1024, 578], &[0, 1_000_000]) != [0, 1024]
    {
        return TestResult::Fail("the highest frequency does not count");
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
