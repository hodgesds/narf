// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Cache-aware scheduling on a model of two caches with four CPUs each.

use alloc::boxed::Box;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;

const MIB: u64 = 1024 * 1024;

/// CPUs 0 to 3 behind a cache of `first` bytes, 4 to 7 behind one of `second`.
fn two_caches(first: u64, second: u64) -> Box<SchedTopology> {
    let model = SchedTopology::new_boxed();
    for cpu in 0..8usize {
        model.register(cpu, None, Some(cpu as u64 / 4));
        model.register_cache(cpu, None, if cpu < 4 { first } else { second });
    }
    model.set_nodes(|cpu| (cpu < 8).then_some(0));
    model
}

fn group() -> Option<SchedCacheGroup> {
    let boxed = SchedCacheGroup::allocate(8)?;
    let [group] = *boxed;
    Some(group)
}

/// What each CPU ran of all processes, 1000 ns in `epoch`.
fn totals(epoch: u64) -> Vec<CpuTime> {
    (0..8)
        .map(|_| {
            let time = CpuTime::new();
            add_runtime(&time.runtime, &time.epoch, epoch, 1000);
            time
        })
        .collect()
}

/// One scan by CPU 0 for a process with four threads, of which those on the
/// CPUs of `running` run now.
fn look(
    topology: &SchedTopology,
    group: &SchedCacheGroup,
    epoch: u64,
    running: u64,
    footprint: Option<u64>,
) {
    scan(&Look {
        topology,
        group,
        threads: 4,
        cpu: 0,
        epoch,
        online: CpuMask::from_u64(0xff),
        totals: &totals(epoch),
        runs: &|cpu| (running >> cpu) & 1 != 0,
        footprint,
    });
}

/// The preferred cache is the one with the most run time, and it only changes
/// for one that has more than twice as much.
fn smoke_cache_aware_prefers_where_a_process_ran() -> TestResult {
    let model = two_caches(32 * MIB, 32 * MIB);
    let Some(group) = group() else {
        return TestResult::Skip("no memory");
    };
    if !model.several_llcs() {
        return TestResult::Fail("two caches were not seen");
    }
    look(&model, &group, 10, 0, None);
    if group.preferred().is_some() {
        return TestResult::Fail("a process that never ran prefers a cache");
    }
    note_run(&group, 1, 10, 300);
    note_run(&group, 5, 10, 500);
    note_run(&group, 6, 10, 200);
    look(&model, &group, 10, 0b0110_0010, None);
    if group.preferred() != Some(5) {
        return TestResult::Fail("the cache with the most run time is not preferred");
    }
    // One and a half times as much is not enough, three times is.
    note_run(&group, 2, 10, 800);
    look(&model, &group, 10, 0b10, None);
    if group.preferred() != Some(5) {
        return TestResult::Fail("the preference changed too fast");
    }
    note_run(&group, 3, 10, 1000);
    look(&model, &group, 10, 0b10, None);
    if group.preferred() != Some(3) {
        return TestResult::Fail("the preference did not follow the process");
    }
    // It halves with each epoch, and a CPU left for longer than the timeout is
    // forgotten.
    let totals = totals(12);
    if occupancy(&group, 3, &totals[3], 12) != 1024 * 250 / 1001 {
        return TestResult::Fail("the run time did not halve with each epoch");
    }
    if occupancy(&group, 3, &totals[3], 16) != 0 || group.visited.contains(3, Ordering::Relaxed) {
        return TestResult::Fail("a CPU was remembered past the timeout");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/cache_aware",
    smoke_cache_aware_prefers_where_a_process_ran
);

/// `invalid_llc_nr`: one thread, or more running ones than fit, prefer nothing.
fn smoke_cache_aware_needs_threads_that_fit() -> TestResult {
    let model = two_caches(32 * MIB, 32 * MIB);
    let Some(group) = group() else {
        return TestResult::Skip("no memory");
    };
    if !threads_do_not_fit(&model, &group, 1, 0) || threads_do_not_fit(&model, &group, 2, 0) {
        return TestResult::Fail("one thread counts as several, or two as one");
    }
    // Four CPUs, of which about 80% may be in use.
    for (running, fits) in [(3u64, true), (4, false)] {
        group.nr_running_avg.store(running, Ordering::Relaxed);
        if threads_do_not_fit(&model, &group, 8, 0) == fits {
            return TestResult::Fail("not the number of threads that Linux takes");
        }
    }
    group.set_preferred(Some(2));
    look(&model, &group, 10, 0, None);
    if group.preferred().is_some() {
        return TestResult::Fail("a process that does not fit kept its preference");
    }
    // With fewer running, it is looked at again.
    note_run(&group, 6, 10, 500);
    look(&model, &group, 10, 1 << 6, None);
    if group.preferred() != Some(6) {
        return TestResult::Fail("the average did not come down");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/cache_aware",
    smoke_cache_aware_needs_threads_that_fit
);

/// `can_migrate_llc` on a machine with two threads per core, by the utilisation
/// of the source and the target in percent. The tables in the comment above it
/// in Linux are drawn a little differently; these are what its code gives.
fn smoke_cache_aware_migration_tables() -> TestResult {
    use Verdict::{Forbid, Llc, Unrestricted};
    let usage = |percent: u64| Usage {
        util: percent * 80,
        capacity: 8000,
    };
    let percents = [30, 40, 50, 60];
    let to_preferred = [
        [Llc, Llc, Forbid, Forbid],
        [Llc, Llc, Forbid, Forbid],
        [Llc, Llc, Unrestricted, Unrestricted],
        [Llc, Llc, Unrestricted, Unrestricted],
    ];
    let away = [
        [Forbid, Forbid, Forbid, Forbid],
        [Forbid, Forbid, Forbid, Forbid],
        [Llc, Llc, Unrestricted, Unrestricted],
        [Llc, Llc, Unrestricted, Unrestricted],
    ];
    for (row, src) in percents.into_iter().enumerate() {
        for (column, dst) in percents.into_iter().enumerate() {
            let verdict = |to| can_migrate_llc(usage(src), usage(dst), 0, to, 2);
            if verdict(true) != to_preferred[row][column] {
                return TestResult::Fail("towards the preferred cache");
            }
            if verdict(false) != away[row][column] {
                return TestResult::Fail("away from the preferred cache");
            }
        }
    }
    // A core with one thread leaves room up to 75%.
    if can_migrate_llc(usage(30), usage(70), 0, true, 1) != Llc {
        return TestResult::Fail("the threshold without SMT");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/cache_aware", smoke_cache_aware_migration_tables);

/// A lone running thread goes to an idle CPU of the preferred cache, while that
/// has room and is not ranked lower.
fn smoke_cache_aware_push() -> TestResult {
    let model = two_caches(32 * MIB, 32 * MIB);
    let Some(group) = group() else {
        return TestResult::Skip("no memory");
    };
    let push = |src: usize, busy: u64, there: u64| {
        let idle = |cpu: usize| (busy >> cpu) & 1 == 0;
        let running = |cpu: usize| (busy >> cpu) & 1 != 0;
        let present = |cpu: usize| cpu < 8;
        let view = CpuView {
            idle: &idle,
            running: &running,
            present: &present,
        };
        let candidates = CpuMask::from_u64(0xff).without(src);
        let usage = |util: u64| Usage {
            util,
            capacity: 4096,
        };
        let preferred = preferred_cache(&model, &group, None)?;
        push_to_preferred(
            &model,
            &group,
            4,
            (src, preferred),
            candidates,
            &view,
            |_| Some((usage(1024), usage(there))),
        )
        .map(|push| push.dst)
    };
    if push(1, 0b10, 0).is_some() {
        return TestResult::Fail("a thread moved without a preference");
    }
    group.set_preferred(Some(5));
    if push(1, 0b0010_0010, 1024) != Some(6) {
        return TestResult::Fail("the thread did not go to its cache");
    }
    if push(4, 0b0001_0000, 1024).is_some() {
        return TestResult::Fail("a thread moved within its cache");
    }
    if push(1, 0b1111_0010, 1024).is_some() {
        return TestResult::Fail("a thread went to a busy CPU");
    }
    if push(1, 0b0010, 4000).is_some() {
        return TestResult::Fail("a thread went to a full cache");
    }
    for cpu in 0..4usize {
        model.set_core_prio(200, cpu);
    }
    model.set_itmt_support();
    if push(1, 0b0010, 1024).is_some() {
        return TestResult::Fail("a thread left the more preferred cores");
    }
    // One core of the preferred cache is ranked as high as that of the thread,
    // the idle ones that are looked at before are not.
    model.set_core_prio(200, 7);
    if push(1, 0b0010, 1024) != Some(7) {
        return TestResult::Fail("a core that is ranked lower ended the search");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/cache_aware", smoke_cache_aware_push);

/// `get_pref_llc`: the node on which NUMA balancing wants a thread comes before
/// the cache that suits its process.
fn smoke_cache_aware_numa_node_wins() -> TestResult {
    let model = two_caches(32 * MIB, 32 * MIB);
    model.set_nodes(|cpu| (cpu < 8).then_some(cpu as u32 / 4));
    let Some(group) = group() else {
        return TestResult::Skip("no memory");
    };
    if preferred_cache(&model, &group, None).is_some() {
        return TestResult::Fail("a preference out of nothing");
    }
    group.set_preferred(Some(5));
    if preferred_cache(&model, &group, None) != Some(5)
        || preferred_cache(&model, &group, Some(1)) != Some(5)
    {
        return TestResult::Fail("the preference was dropped without a conflict");
    }
    if preferred_cache(&model, &group, Some(0)).is_some() {
        return TestResult::Fail("the cache outweighed the preferred node");
    }
    let time = crate::cputime::TaskCputime::new();
    if time.numa_preferred().is_some() {
        return TestResult::Fail("a new task prefers a node");
    }
    for node in [Some(0), Some(3), None] {
        time.set_numa_preferred(node);
        if time.numa_preferred() != node {
            return TestResult::Fail("the scheduler does not see the node");
        }
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/cache_aware", smoke_cache_aware_numa_node_wins);

/// Whether `slot`, which belongs to the cache of this CPU, is kept there when
/// only `idle` is idle on it. Another cache's CPU asks.
pub(crate) fn kept_for(idle: usize, slot: &crate::TaskSlot) -> bool {
    let src = narf_lib::percpu::current_cpu();
    let pull = Pull {
        src,
        dst: src,
        now: narf_time::now_cycles(),
        usage: (Usage::default(), Usage::default()),
        idle: Cell::new(Some(CpuMask::single(idle))),
        left_to: Cell::new(CpuMask::EMPTY),
        left_cookie: Cell::new(0),
    };
    let kept = pull.keeps(slot);
    kept && pull.left_to.get() == CpuMask::single(idle)
        && pull.left_cookie.get() == slot.awake.core_cookie.load(Ordering::Relaxed)
}

/// A thread waits for its cache only while a CPU there is idle and may run it,
/// and not for long, however often it is dispatched meanwhile.
fn smoke_cache_aware_never_queues_beside_idle_cpus() -> TestResult {
    const MS: u64 = 1_000_000;
    let start = narf_time::ns_to_cycles(1_000 * MS);
    // CPU 5 looks for work on CPU 1.
    let pull = |after_ms: u64, idle: u64| Pull {
        src: 1,
        dst: 5,
        now: start + narf_time::ns_to_cycles(after_ms * MS),
        usage: (Usage::default(), Usage::default()),
        idle: Cell::new(Some(CpuMask::from_u64(idle))),
        left_to: Cell::new(CpuMask::EMPTY),
        left_cookie: Cell::new(0),
    };
    let any = |cpus: CpuMask| cpus;
    let held = AtomicU64::new(0);
    let none_idle = pull(0, 0);
    if none_idle.holds(CpuMask::FULL, any, &held) || !none_idle.left_to.get().is_empty() {
        return TestResult::Fail("a thread waits though its cache has no idle CPU");
    }
    let one_idle = pull(0, 0b1000);
    if one_idle.holds(CpuMask::FULL.without(3), any, &held) {
        return TestResult::Fail("a thread waits for a CPU that it may not use");
    }
    // CPU 3 is too small for it.
    let capacity = |cpu: usize| -> u64 { [1024, 400][usize::from(cpu == 3)] };
    let big_enough = |cpus: CpuMask| fitting(cpus, 1, 600, &capacity);
    if one_idle.holds(CpuMask::FULL, big_enough, &held) || !one_idle.left_to.get().is_empty() {
        return TestResult::Fail("a thread waits for a CPU that is too small for it");
    }
    if held.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("a thread that did not wait used up its time");
    }
    if !one_idle.holds(CpuMask::FULL, any, &held) || one_idle.left_to.get() != CpuMask::single(3) {
        return TestResult::Fail("the thread was not left to the idle CPU of its cache");
    }
    one_idle.forget_refused();
    if !one_idle.left_to.get().is_empty() {
        return TestResult::Fail("a CPU is woken for a task that its CPU keeps");
    }
    if !pull(9, 0b1000).holds(CpuMask::FULL, any, &held) {
        return TestResult::Fail("the thread was given up too early");
    }
    for after_ms in [11, 40, 79] {
        if pull(after_ms, 0b1000).holds(CpuMask::FULL, any, &held) {
            return TestResult::Fail("the thread is held for ever");
        }
    }
    if !pull(81, 0b1000).holds(CpuMask::FULL, any, &held)
        || pull(92, 0b1000).holds(CpuMask::FULL, any, &held)
    {
        return TestResult::Fail("the thread is not held again later");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/cache_aware",
    smoke_cache_aware_never_queues_beside_idle_cpus
);

/// `task_misfits_asym_cpu`: a thread does not leave a CPU that is big enough for
/// one that is not, whatever its process prefers. Unlike in Linux, one that fits
/// no CPU does not go to a smaller one either: it would be a misfit there and
/// come back at once.
fn smoke_cache_aware_thread_stays_where_it_fits() -> TestResult {
    let capacity = |cpu: usize| -> u64 {
        match cpu {
            0..=3 => 1024,
            // A little pressure does not make a CPU a smaller one.
            8 => 980,
            _ => 400,
        }
    };
    let big = CpuMask::from_u64(0b1111);
    let small = CpuMask::from_u64(0b1111_0000);
    // Fits everywhere, fits the big CPUs only, fits none.
    for (src, util, there, expected) in [
        (0, 100, small, small),
        (0, 600, small, CpuMask::EMPTY),
        (0, 1000, small, CpuMask::EMPTY),
        (0, 1000, CpuMask::single(8), CpuMask::single(8)),
        (4, 600, small, small),
        (4, 600, big, big),
        (4, 1000, big, big),
    ] {
        if fitting(there, src, util, &capacity) != expected {
            return TestResult::Fail("not the CPUs that the thread fits");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/cache_aware",
    smoke_cache_aware_thread_stays_where_it_fits
);

/// A process whose memory outgrows its cache prefers the larger one, unless the
/// platform ranks that lower. One that fits stays.
fn smoke_cache_aware_prefers_the_larger_cache() -> TestResult {
    let model = two_caches(32 * MIB, 96 * MIB);
    let Some(group) = group() else {
        return TestResult::Skip("no memory");
    };
    note_run(&group, 1, 10, 900);
    look(&model, &group, 10, 0b10, Some(20 * MIB));
    if group.preferred() != Some(1) {
        return TestResult::Fail("a process that fits its cache was sent away");
    }
    look(&model, &group, 10, 0b10, Some(200 * MIB));
    if group.preferred() != Some(4) {
        return TestResult::Fail("the larger cache is not preferred");
    }
    look(&model, &group, 10, 0b10, None);
    if group.preferred() != Some(1) {
        return TestResult::Fail("without a size the run time does not decide");
    }
    for cpu in 4..8usize {
        model.set_cpu_capacity(cpu, 700);
    }
    model.rebuild_capacity_domains();
    look(&model, &group, 10, 0b10, Some(200 * MIB));
    if group.preferred() != Some(1) {
        return TestResult::Fail("the cache size outweighed the capacity");
    }
    for cpu in 4..8usize {
        model.set_cpu_capacity(cpu, 1024);
    }
    model.rebuild_capacity_domains();
    // `amd_x3d_mode` "frequency".
    for cpu in 0..8usize {
        model.set_core_prio(if cpu < 4 { 230 } else { 180 }, cpu);
    }
    model.set_itmt_support();
    look(&model, &group, 10, 0b10, Some(200 * MIB));
    if group.preferred() != Some(1) {
        return TestResult::Fail("the cache size outweighed the core ranking");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/cache_aware",
    smoke_cache_aware_prefers_the_larger_cache
);
