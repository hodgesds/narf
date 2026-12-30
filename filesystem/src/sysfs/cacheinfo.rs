// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux cacheinfo ABI: drivers/base/cacheinfo.c and arch/x86/kernel/cpu/cacheinfo.c
// (ci_info_init and calc_cache_topo_id). NARF cache discovery: arch/src/x86_64/cache_topology.rs
// (https://github.com/hodgesds/narf). See LICENSES.md.

//! Per-CPU cache geometry and the online logical CPUs sharing each cache.

use super::{cpu_list, cpumask_pb, get_or_create_child, kobject_add_attr, sysfs_cpu_node, Kobject};
use alloc::format;
use narf_arch::x86_64::cache_topology::{cpu_caches, cpu_cluster_id, CacheKind, CacheLevel};
use narf_lib::cpumask::CpuMask;
use narf_lib::tcb_arena::TcbArc;

pub(super) fn cluster(topo: &Kobject, cpu: u32, n: u32, smt: &CpuMask) -> CpuMask {
    let id = cpu_cluster_id(cpu as usize);
    // Linux x86_64's BAD_APICID (asm/apicdef.h) is the ABI value for an
    // unknown cluster. match_l2c() uses the SMT mask in this case.
    kobject_add_attr(topo, "cluster_id", move || {
        format!("{}\n", id.unwrap_or(0xffff) as i32)
    });
    let node = sysfs_cpu_node(cpu);
    cluster_mask(id, n, smt, |peer| {
        (sysfs_cpu_node(peer) == node)
            .then(|| cpu_cluster_id(peer as usize))
            .flatten()
    })
}

fn cluster_mask(
    id: Option<u32>,
    n: u32,
    smt: &CpuMask,
    peer_id: impl Fn(u32) -> Option<u32>,
) -> CpuMask {
    let Some(id) = id else { return *smt };
    (0..n)
        .filter(|&peer| peer_id(peer) == Some(id))
        .map(|peer| peer as usize)
        .collect()
}

fn shared_mask(cpu: u32, online: CpuMask, is_peer: impl Fn(usize) -> bool) -> CpuMask {
    if !online.contains(cpu as usize) {
        return CpuMask::EMPTY;
    }
    online.iter().filter(|&peer| is_peer(peer)).collect()
}

pub(super) fn populate(cpu_dir: &TcbArc<Kobject>, cpu: u32, n: u32, online_mask: fn() -> CpuMask) {
    let leaves = cpu_caches(cpu as usize);
    if leaves.is_empty() {
        return;
    }
    let dir = get_or_create_child(cpu_dir, "cache");
    for (index, cache) in leaves.iter().enumerate() {
        let index = get_or_create_child(&dir, &format!("index{index}"));
        populate_index(&index, cache.geometry, cache.id, n, move || {
            shared_mask(cpu, online_mask(), |peer| {
                cpu_caches(peer)
                    .iter()
                    .any(|other| cache.shares_with(other))
            })
        });
    }
}

fn populate_index(
    index: &Kobject,
    geometry: CacheLevel,
    id: u32,
    n: u32,
    shared: impl Fn() -> CpuMask + Send + Sync + Copy + 'static,
) {
    for (name, value) in [
        ("id", id),
        ("level", u32::from(geometry.level)),
        ("coherency_line_size", u32::from(geometry.line_bytes)),
        ("physical_line_partition", u32::from(geometry.partitions)),
        ("ways_of_associativity", u32::from(geometry.ways)),
        ("number_of_sets", geometry.sets),
    ] {
        kobject_add_attr(index, name, move || format!("{value}\n"));
    }
    kobject_add_attr(index, "type", move || match geometry.kind {
        CacheKind::Data => "Data\n".into(),
        CacheKind::Instruction => "Instruction\n".into(),
        CacheKind::Unified => "Unified\n".into(),
    });
    kobject_add_attr(index, "size", move || {
        format!("{}K\n", geometry.size_bytes / 1024)
    });
    kobject_add_attr(index, "shared_cpu_map", move || {
        format!("{}\n", cpumask_pb(&shared(), n))
    });
    kobject_add_attr(index, "shared_cpu_list", move || {
        cpu_list(&shared(), n as usize)
    });
}

fn smoke_sysfs_cache_index() -> narf_kernel_test::TestResult {
    use core::sync::atomic::Ordering;
    use narf_kernel_test::TestResult;
    use narf_lib::cpumask::AtomicCpuMask;
    let geometry = CacheLevel {
        level: 3,
        kind: CacheKind::Unified,
        line_bytes: 64,
        partitions: 1,
        ways: 16,
        sets: 32768,
        size_bytes: 32 * 1024 * 1024,
        fully_assoc: false,
        apic_ids_sharing: 16,
    };
    static ONLINE: AtomicCpuMask = AtomicCpuMask::new();
    ONLINE.store(&CpuMask::from_u64(0b111 | (1 << 35)), Ordering::Relaxed);
    let index = Kobject::new_root("index3");
    populate_index(&index, geometry, 5, 36, || {
        shared_mask(2, ONLINE.load(Ordering::Relaxed), |peer| {
            matches!(peer, 0 | 2 | 35)
        })
    });
    for (name, value) in [
        ("id", "5\n"),
        ("level", "3\n"),
        ("type", "Unified\n"),
        ("coherency_line_size", "64\n"),
        ("physical_line_partition", "1\n"),
        ("ways_of_associativity", "16\n"),
        ("number_of_sets", "32768\n"),
        ("size", "32768K\n"),
        ("shared_cpu_map", "8,00000005\n"),
        ("shared_cpu_list", "0,2,35\n"),
    ] {
        if index.attr_show(name).as_deref() != Some(value) || index.attr_is_writable(name) {
            return TestResult::Fail("incorrect cache attribute or mode");
        }
    }
    ONLINE.store(&CpuMask::from_u64(0b110), Ordering::Relaxed);
    if index.attr_show("shared_cpu_list").as_deref() != Some("2\n") {
        return TestResult::Fail("offline cache peers remain visible");
    }
    ONLINE.store(&CpuMask::single(0), Ordering::Relaxed);
    if index.attr_show("shared_cpu_list").as_deref() != Some("\n")
        || index.has_attr("write_policy")
        || index.has_attr("allocation_policy")
    {
        return TestResult::Fail("offline or unreported cache properties");
    }
    let cluster_id = |cpu| match cpu {
        0 | 3 => Some(16),
        1 => Some(8),
        _ => None,
    };
    let m = CpuMask::from_u64;
    if cluster_mask(Some(16), 5, &m(1), cluster_id) != m(0b1001)
        || cluster_mask(None, 5, &m(0b110), cluster_id) != m(0b110)
    {
        return TestResult::Fail("cluster masks lost a sparse L2 peer or the SMT fallback");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("filesystem/sysfs/cacheinfo", smoke_sysfs_cache_index);
