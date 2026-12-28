// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Placement on machines whose CPUs do not have the same caches: two dies of
//! which one has extra L3, and a hybrid part whose efficiency cores share an
//! L2 in groups of four and whose low-power cores have no L3.

use alloc::boxed::Box;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::cpumask::CpuMask;

use crate::affinity::CpuId;
use crate::cpu_capacity::Need;
use crate::fork_balance::{find_dst_cpu, Capacities, Request, RunQueue};
use crate::topology::SchedTopology;
use crate::tunables::DEFAULT_LLC_SIZE_BIAS_PCT;

const MIB: u64 = 1024 * 1024;

/// Sixteen cores on two dies, thread `n` and `n + 16` on one core, with
/// `first` and `second` bytes of L3 on the dies.
fn two_dies(first: u64, second: u64) -> Box<SchedTopology> {
    let model = SchedTopology::new_boxed();
    for cpu in 0..32usize {
        let core = cpu % 16;
        model.register(cpu, Some(core as u64), Some(core as u64 / 8));
        model.register_cache(cpu, None, if core < 8 { first } else { second });
    }
    model.set_nodes(|cpu| (cpu < 32).then_some(0));
    model
}

/// Eight performance cores (CPUs 0 to 15, two threads each) and sixteen
/// efficiency cores (16 to 31, an L2 for every four) behind one L3, and two
/// low-power cores (32 and 33) that have only an L2.
fn hybrid() -> Box<SchedTopology> {
    let model = SchedTopology::new_boxed();
    for cpu in 0..34usize {
        let id = cpu as u64;
        let (core, cluster, llc, bytes) = match cpu {
            0..=15 => (id / 2, id / 2, 1, 24 * MIB),
            16..=31 => (id, 100 + id / 4, 1, 24 * MIB),
            _ => (id, 200, 2, 2 * MIB),
        };
        model.register(cpu, Some(core), Some(llc));
        model.register_cache(cpu, Some(cluster), bytes);
    }
    model.set_nodes(|cpu| (cpu < 34).then_some(0));
    model
}

/// A new thread of CPU `cpu`.
struct New {
    cpu: usize,
    footprint: Option<u64>,
    size_bias_pct: u32,
}

impl New {
    fn on(cpu: usize) -> Self {
        Self {
            cpu,
            footprint: None,
            size_bias_pct: DEFAULT_LLC_SIZE_BIAS_PCT,
        }
    }

    fn with(self, mib: u64) -> Self {
        Self {
            footprint: Some(mib * MIB),
            ..self
        }
    }

    /// Where it starts when the CPUs of `busy` run one task each.
    fn place(self, topology: &SchedTopology, busy: u64) -> usize {
        find_dst_cpu(&Request {
            topology,
            // Every CPU of the model is on its one node.
            domain: topology.node_span(0),
            allowed: CpuMask::FULL,
            cpu: self.cpu,
            first: 1,
            idle_policy: false,
            numa_preferred: None,
            footprint: self.footprint,
            size_bias_pct: self.size_bias_pct,
            fits: &|_| true,
            run_queue: &|cpu| match (busy >> cpu) & 1 {
                0 => RunQueue::default(),
                _ => RunQueue {
                    nr_running: 1,
                    load: 1024,
                    util: 1024,
                    ..RunQueue::default()
                },
            },
            capacities: topology.asym_capacity().then_some(Capacities {
                need: Need::unclamped(0),
                capacity_of: &|cpu| u64::from(topology.cpu_capacity(cpu)),
            }),
        })
    }
}

/// Each CPU's cache size is its own, and a group that has more than one L2
/// cluster is seen as such.
fn smoke_sched_topology_keeps_each_cpus_cache() -> TestResult {
    let model = two_dies(96 * MIB, 32 * MIB);
    if !model.llc_sizes_differ() || model.cluster_active() {
        return TestResult::Fail("two caches of different size were not seen");
    }
    if model.llc_bytes(7) != 96 * MIB
        || model.llc_bytes(16) != 96 * MIB
        || model.llc_bytes(8) != 32 * MIB
        || model.llc_bytes(31) != 32 * MIB
    {
        return TestResult::Fail("a CPU has the size of another CPU's cache");
    }
    let model = hybrid();
    if !model.cluster_active()
        || model.cluster_span(21) != CpuMask::from_u64(0b1111 << 20)
        || model.cluster_span(1) != CpuMask::from_u64(0b11)
        || model.llc_span(32) != CpuMask::from_u64(0b11 << 32)
        || model.llc_span(5) != CpuMask::from_u64((1 << 32) - 1)
        || model.llc_bytes(33) != 2 * MIB
    {
        return TestResult::Fail("the caches of the hybrid part");
    }
    let model = two_dies(32 * MIB, 32 * MIB);
    if model.llc_sizes_differ() || model.cluster_active() {
        return TestResult::Fail("equal caches count as different");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/topology",
    smoke_sched_topology_keeps_each_cpus_cache
);

/// CPUs register before their cache is known where the firmware's tables
/// describe it, as on arm64. One cache for all of them stays one.
fn smoke_sched_topology_waits_for_the_firmwares_caches() -> TestResult {
    let model = SchedTopology::new_boxed();
    for cpu in 0..4usize {
        model.register(cpu, None, None);
    }
    for cpu in 0..4usize {
        model.register(cpu, None, Some(0x4000_0000));
        if model.several_llcs() {
            return TestResult::Fail("a CPU of unknown cache counts as another cache");
        }
    }
    // A second cluster, with a cache of its own.
    for cpu in 4..6usize {
        model.register(cpu, None, None);
    }
    if model.several_llcs() {
        return TestResult::Fail("a second cache was seen before it was known");
    }
    model.register(4, None, Some(0x4000_1000));
    if !model.several_llcs() {
        return TestResult::Fail("the second cache was not seen");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/topology",
    smoke_sched_topology_waits_for_the_firmwares_caches
);

/// A thread of a process that does not fit the smaller L3 starts on the die
/// with the larger one, within the bounds of `Request::cache_bias`.
fn smoke_sched_fork_balance_weighs_cache_sizes() -> TestResult {
    let model = two_dies(96 * MIB, 32 * MIB);
    let place = |new: New, busy: u64| new.place(&model, busy);
    // Linux: the die with one more idle CPU.
    if place(New::on(0), 0b1) != 8 {
        return TestResult::Fail("without a size the idler die did not win");
    }
    if place(New::on(0).with(16), 0b1) != 8 {
        return TestResult::Fail("a process that fits both caches was biased");
    }
    if place(New::on(0).with(64), 0b1) != 1 {
        return TestResult::Fail("the thread left the cache that holds its memory");
    }
    if place(New::on(8).with(64), (1 << 8) | 0b1) != 1 {
        return TestResult::Fail("the thread did not go to the larger cache");
    }
    // The bias is worth four of sixteen CPUs and no more.
    if place(New::on(0).with(64), 0b1111) != 4 || place(New::on(0).with(64), 0b1_1111) != 8 {
        return TestResult::Fail("the bias is not bounded");
    }
    // No core idle on the larger cache: no sharing of one while others idle.
    if place(New::on(0).with(64), 0b1_1111_1111_1111) != 13 {
        return TestResult::Fail("the bias made a thread share a core");
    }
    let off = New {
        size_bias_pct: 0,
        ..New::on(0).with(64)
    };
    if place(off, 0b1) != 8 {
        return TestResult::Fail("the bias cannot be turned off");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/topology",
    smoke_sched_fork_balance_weighs_cache_sizes
);

/// The platform's core ranking outweighs the cache size, so `amd_x3d_mode`
/// decides between the dies.
fn smoke_sched_cache_size_yields_to_core_ranking() -> TestResult {
    let model = two_dies(96 * MIB, 32 * MIB);
    let rank = |first: i32, second: i32| {
        for cpu in 0..32usize {
            model.set_core_prio(if cpu % 16 < 8 { first } else { second }, cpu);
        }
        model.set_itmt_support();
    };
    // "frequency"
    rank(180, 230);
    if New::on(0).with(64).place(&model, 0b1) != 8 {
        return TestResult::Fail("a new thread went against the core ranking");
    }
    // "cache"
    rank(230, 180);
    if New::on(0).with(64).place(&model, 0b1) != 1 {
        return TestResult::Fail("the ranking that agrees turned the bias off");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/topology",
    smoke_sched_cache_size_yields_to_core_ranking
);

/// Where the CPUs with the larger cache are the smaller ones, the size does not
/// draw a thread to them.
fn smoke_sched_cache_size_yields_to_capacity() -> TestResult {
    for (large_cache, target) in [(1024, 1), (512, 8)] {
        let model = two_dies(96 * MIB, 32 * MIB);
        for cpu in 0..32usize {
            let capacity = if cpu % 16 < 8 { large_cache } else { 1024 };
            model.set_cpu_capacity(cpu, capacity);
        }
        model.rebuild_capacity_domains();
        if New::on(0).with(64).place(&model, 0b1) != target {
            return TestResult::Fail("the wrong one of cache size and capacity decided");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/topology",
    smoke_sched_cache_size_yields_to_capacity
);

/// With caches of one size, or none known, a known footprint changes nothing.
fn smoke_sched_equal_caches_place_as_before() -> TestResult {
    let equal = two_dies(32 * MIB, 32 * MIB);
    let unknown = two_dies(0, 0);
    for busy in [0u64, 0b1, 0b1111, 0xff, 0xffff, 0xff00_00ff, 0xffff_fffe] {
        for cpu in [0usize, 9, 20, 31] {
            let linux = New::on(cpu).place(&equal, busy);
            if New::on(cpu).with(4096).place(&equal, busy) != linux
                || New::on(cpu).with(4096).place(&unknown, busy) != linux
            {
                return TestResult::Fail("a machine with equal caches places differently");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/topology",
    smoke_sched_equal_caches_place_as_before
);

/// `SD_CLUSTER`: behind one L3 a new task goes to the L2 with the most idle
/// cores, and low-power cores without L3 are a group of their own.
fn smoke_sched_fork_balance_reads_l2_clusters() -> TestResult {
    let model = hybrid();
    if New::on(16).place(&model, 1 << 16) != 20 {
        return TestResult::Fail("the second task did not go to an idle cluster");
    }
    // Only the own cluster has idle cores.
    let others = 0xffff | (0xfff << 20) | (0b11 << 32);
    if New::on(16).place(&model, others | (1 << 16)) != 17 {
        return TestResult::Fail("the idle core of the own cluster was not found");
    }
    if New::on(32).place(&model, 1 << 32) != 16 {
        return TestResult::Fail("a task of a low-power core did not reach the others");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/topology",
    smoke_sched_fork_balance_reads_l2_clusters
);

/// `select_idle_cpu`: "Scan cluster first".
fn smoke_sched_wake_scans_the_l2_cluster_first() -> TestResult {
    let model = hybrid();
    let wake = |prev: u32, idle: u64| {
        let online = |cpu: CpuId| cpu.0 < 34;
        let idle = |cpu: CpuId| cpu.0 < 34 && (idle >> cpu.0) & 1 != 0;
        let allowed = |_: CpuId| true;
        let (prev, waker) = (CpuId(prev), CpuId(prev));
        model
            .select_idle_sibling(prev, waker, &online, &idle, &allowed)
            .map(|cpu| cpu.0)
    };
    // The scan starts behind CPU 17 and would meet CPU 20 first.
    if wake(17, (1 << 16) | (1 << 20)) != Some(16) {
        return TestResult::Fail("an idle core on the same L2 was passed over");
    }
    if wake(17, (1 << 3) | (1 << 25)) != Some(25) {
        return TestResult::Fail("the rest of the L3 was not scanned in order");
    }
    if wake(32, (1 << 33) | (1 << 2)) != Some(33) {
        return TestResult::Fail("a low-power core did not find the other one");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/topology",
    smoke_sched_wake_scans_the_l2_cluster_first
);
