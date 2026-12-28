// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Cache-aware scheduling on a model of two caches with four CPUs each.

use alloc::boxed::Box;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;

const MIB: u64 = 1024 * 1024;
/// An epoch of the model, in cycles.
const PERIOD: u64 = 1000;

/// CPUs 0 to 3 behind a cache of `first` bytes, 4 to 7 behind one of `second`,
/// with `threads` of them on each core.
fn model(first: u64, second: u64, threads: u64) -> Box<SchedTopology> {
    let model = SchedTopology::new_boxed();
    for cpu in 0..8usize {
        let core = (threads > 1).then_some(cpu as u64 / threads);
        model.register(cpu, core, Some(cpu as u64 / 4));
        model.register_cache(cpu, None, if cpu < 4 { first } else { second });
    }
    model.set_nodes(|cpu| (cpu < 8).then_some(0));
    model
}

fn two_caches(first: u64, second: u64) -> Box<SchedTopology> {
    model(first, second, 1)
}

/// Of a process with four threads.
fn group() -> Option<TcbArc<SchedCacheGroup>> {
    let group = SchedCacheGroup::allocate(8)?;
    for _ in 0..4 {
        group.join();
    }
    Some(group)
}

/// What each CPU ran of all processes, 1000 ns in `epoch`.
fn totals(epoch: u64) -> Vec<CpuTime> {
    (0..8)
        .map(|_| {
            let time = CpuTime::new();
            time.runtime.store(1000, Ordering::Relaxed);
            time.epoch.store(epoch, Ordering::Relaxed);
            time.next.store(epoch * PERIOD, Ordering::Relaxed);
            time
        })
        .collect()
}

/// One scan by CPU 0, for a task that NUMA balancing wants on `node`, of a process
/// of which the threads on the CPUs of `running` run now.
fn look_for(
    topology: &SchedTopology,
    group: &SchedCacheGroup,
    epoch: u64,
    running: u64,
    resident: Option<u64>,
    node: Option<u32>,
) {
    scan(&Look {
        topology,
        group,
        cpu: 0,
        node,
        now: epoch * PERIOD,
        period: PERIOD,
        online: CpuMask::from_u64(0xff),
        totals: &totals(epoch),
        runs: &|cpu| (running >> cpu) & 1 != 0,
        resident,
    });
}

fn look(
    topology: &SchedTopology,
    group: &SchedCacheGroup,
    epoch: u64,
    running: u64,
    resident: Option<u64>,
) {
    look_for(topology, group, epoch, running, resident, None);
}

/// `__update_mm_sched` for a CPU: an epoch begins after its predecessor's last
/// cycle, and the run time halves with each.
fn smoke_cache_aware_epochs() -> TestResult {
    let model = two_caches(32 * MIB, 32 * MIB);
    let time = CpuTime::new();
    let period = epoch_cycles();
    // `n = (delta + period - 1) / period`, and only for a `delta` above 0.
    // The run time then is what is left, and the CPU runs for the last one more.
    for (now, epoch, runtime, more) in [
        (10 * period + 1, 11, 0, 4000),
        (11 * period, 11, 4000, 0),
        (11 * period + 1, 12, 2000, 4000),
        (12 * period + 1, 13, 3000, 4000),
        (15 * period, 15, 1750, 0),
    ] {
        if time.at(now, period) != (epoch, runtime) {
            return TestResult::Fail("another CPU sees another epoch");
        }
        if time.catch_up(&model, 1, now) != epoch || time.runtime.load(Ordering::Relaxed) != runtime
        {
            return TestResult::Fail("not the epoch and the run time of Linux");
        }
        time.runtime.store(runtime + more, Ordering::Relaxed);
    }
    if time.llc_cpus.load(Ordering::Relaxed) != 4 {
        return TestResult::Fail("the size of the cache was not noted");
    }
    if decayed(u64::MAX, 63) != 1 || decayed(u64::MAX, 64) != 0 || decayed(1, u64::MAX) != 0 {
        return TestResult::Fail("a long time does not leave nothing");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/cache_aware", smoke_cache_aware_epochs);

/// `account_mm_sched` gets every nanosecond that a task ran, for its process and
/// for the CPU: those of a process with one thread for the CPU only, and those of
/// kernel tasks and realtime tasks not at all.
fn smoke_cache_aware_accounts_exact_run_time() -> TestResult {
    // An id that no CPU has, so nobody else writes there.
    let cpu = narf_lib::smp::cpu_id_bound();
    let (Some(time), Some(group)) = (CPU_TIME.get(cpu), SchedCacheGroup::allocate(cpu + 1)) else {
        return TestResult::Skip("no CPU id is free, or no memory");
    };
    let reset = || {
        for word in [&time.runtime, &time.epoch, &time.next, &time.llc_cpus] {
            word.store(0, Ordering::Relaxed);
        }
    };
    reset();
    let task = |user: bool| {
        let task = TaskCputime::new();
        task.cache.user.store(user, Ordering::Relaxed);
        task
    };
    let thread = task(true);
    thread.cache.replace(Some(group.clone()));
    let (single, kernel, realtime) = (task(true), task(false), task(true));
    realtime.set_fair(false);
    realtime.cache.replace(Some(group.clone()));
    let period = epoch_cycles();
    let start = 1000 * period;
    account_mm_sched(cpu, start, &thread, 3_000_000);
    // The next epoch has begun: 1500000 are left, and it ran for 2000000 more.
    account_mm_sched(cpu, start + 1, &thread, 5_000_000);
    account_mm_sched(cpu, start + 1, &single, 1_000_000);
    account_mm_sched(cpu, start + 1, &kernel, 9_000_000);
    account_mm_sched(cpu, start + 1, &realtime, 9_000_000);
    let total = time.at(start + 1, period);
    let ran = group.pcpu[cpu].runtime.load(Ordering::Relaxed);
    let share = occupancy(&group, cpu, total);
    // It ran while this was off.
    account_mm_sched(cpu, start + 1, &single, u64::MAX);
    let capped = time.at(start + 1, period).1;
    reset();
    if total != (1001, 4_500_000) || ran != 3_500_000 {
        return TestResult::Fail("not the time that the tasks ran");
    }
    if share != 1024 * 3_500_000 / 4_500_001 {
        return TestResult::Fail("not the share of the process");
    }
    if capped != 4_500_000 + MAX_DELTA_NS {
        return TestResult::Fail("time from long ago was accounted at once");
    }
    // Two of them were threads of it, and each held a reference.
    if group.threads() != 2 || TcbArc::strong_count(&group) != 3 {
        return TestResult::Fail("the process does not know its threads");
    }
    exit_mm(&realtime);
    drop(thread);
    if group.threads() != 0 || TcbArc::strong_count(&group) != 1 {
        return TestResult::Fail("a thread that is gone is still counted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/cache_aware",
    smoke_cache_aware_accounts_exact_run_time
);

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
    // It halves with each epoch, and once nothing is left the CPU is not looked at
    // any more.
    for (epoch, share) in [(12, 1024 * 250 / 1001), (16, 1024 * 15 / 1001), (20, 0)] {
        if occupancy(&group, 3, (epoch, 1000)) != share {
            return TestResult::Fail("the run time did not halve with each epoch");
        }
        if group.visited.contains(3, Ordering::Relaxed) != (share != 0) {
            return TestResult::Fail("not the CPUs where the process left something");
        }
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
    let (Some(alone), Some(group)) = (SchedCacheGroup::allocate(8), group()) else {
        return TestResult::Skip("no memory");
    };
    alone.join();
    let one = invalid_llc_nr(&model, &alone, 4);
    alone.join();
    if !one || invalid_llc_nr(&model, &alone, 4) {
        return TestResult::Fail("one thread counts as several, or two as one");
    }
    // Four CPUs, of which about 80% may be in use.
    for (running, fits) in [(3u64, true), (4, false)] {
        group.nr_running_avg.store(running, Ordering::Relaxed);
        if invalid_llc_nr(&model, &group, llc_cpus(&model, 0)) == fits {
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

/// `exceed_llc_capacity`: a process that uses more pages than its cache holds
/// prefers none, `aggr_tolerance` scaling the cache by 256. One whose use is not
/// known does.
fn smoke_cache_aware_needs_memory_that_fits() -> TestResult {
    /// 32 MiB in pages.
    const CACHE: u64 = 8192;
    let model = two_caches(32 * MIB, 32 * MIB);
    let Some(group) = group() else {
        return TestResult::Skip("no memory");
    };
    let before = AGGR_TOLERANCE.get();
    let mut right = true;
    for (tolerance, pages, exceeds) in [
        (1, 0, false),
        (1, CACHE, false),
        (1, CACHE + 1, true),
        // 1 + 1 * 256 times the cache.
        (2, 257 * CACHE, false),
        (2, 257 * CACHE + 1, true),
        // "784GB = (1 + (99 - 1) * 256) * 32MB"
        (99, 25_089 * CACHE, false),
        (99, 25_089 * CACHE + 1, true),
        (100, u64::MAX / 8192, false),
        (0, 1, true),
        (0, 0, false),
    ] {
        AGGR_TOLERANCE.set(tolerance);
        group.footprint.store(pages, Ordering::Relaxed);
        right &= exceed_llc_capacity(&model, &group, 0) == exceeds;
    }
    AGGR_TOLERANCE.set(before);
    if !right {
        return TestResult::Fail("not the memory that Linux takes");
    }
    note_run(&group, 1, 10, 500);
    for (pages, preferred) in [(CACHE, Some(1)), (CACHE + 1, None)] {
        group.footprint.store(pages, Ordering::Relaxed);
        look(&model, &group, 10, 0b10, None);
        if group.preferred() != preferred {
            return TestResult::Fail("the scan does not look at the memory");
        }
    }
    // Balancing does so as well, for the cache that a task would go to.
    group.set_preferred(Some(1));
    let usage = (Usage::default(), Usage::default());
    let verdict = can_migrate_llc_task(&model, &group, 1, (1, 5), usage, || 0);
    if verdict != Verdict::Unrestricted || group.preferred().is_some() {
        return TestResult::Fail("a task stays for a cache that is too small");
    }
    if tunables::llc_size_bias_pct() == 0 {
        return TestResult::Pass;
    }
    // The size of the larger cache counts for a process that prefers that one.
    let model = two_caches(32 * MIB, 96 * MIB);
    for (pages, preferred) in [(2 * CACHE, Some(4)), (3 * CACHE + 1, None)] {
        group.footprint.store(pages, Ordering::Relaxed);
        look(&model, &group, 10, 0b10, Some(200 * MIB));
        if group.preferred() != preferred {
            return TestResult::Fail("not the cache that holds the process");
        }
        if exceed_llc_capacity(&model, &group, 1) != preferred.is_none() {
            return TestResult::Fail("a process beside its larger cache prefers none");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/cache_aware",
    smoke_cache_aware_needs_memory_that_fits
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

/// Where the task that runs on `src` goes to be with its process, which prefers
/// the cache of `preferred`, while the CPUs of `busy` are not idle.
fn dst(model: &SchedTopology, src: usize, preferred: usize, busy: u64) -> Option<usize> {
    let idle = |cpu: usize| (busy >> cpu) & 1 == 0;
    let running = |cpu: usize| (busy >> cpu) & 1 != 0;
    let present = |cpu: usize| cpu < 8;
    let view = CpuView {
        idle: &idle,
        running: &running,
        present: &present,
    };
    let candidates = model.llc_span(preferred) & CpuMask::from_u64(0xff).without(src);
    let capacity = |cpu: usize| model.actual_capacity(cpu);
    let suits = |dst: usize| may_pull_alone(model, (src, dst), 0, &capacity, &view);
    idle_dst(model, src, preferred, candidates, &view, &suits)
}

/// A lone running thread goes to an idle CPU of the preferred cache, while that
/// has room and is not ranked lower.
fn smoke_cache_aware_push() -> TestResult {
    let model = two_caches(32 * MIB, 32 * MIB);
    let Some(group) = group() else {
        return TestResult::Skip("no memory");
    };
    if dst(&model, 1, 5, 0b0010_0010) != Some(6) {
        return TestResult::Fail("the thread did not go to its cache");
    }
    if dst(&model, 1, 5, 0b1111_0010).is_some() {
        return TestResult::Fail("a thread went to a busy CPU");
    }
    let usage = |util: u64| Usage {
        util,
        capacity: 4096,
    };
    group.set_preferred(Some(5));
    if !pushes(&model, &group, 6, (usage(1024), usage(1024))) {
        return TestResult::Fail("a thread did not go to a cache that has room");
    }
    if pushes(&model, &group, 6, (usage(1024), usage(4000))) || group.preferred().is_none() {
        return TestResult::Fail("a thread went to a full cache");
    }
    group.nr_running_avg.store(4, Ordering::Relaxed);
    if pushes(&model, &group, 6, (usage(1024), usage(1024))) || group.preferred().is_some() {
        return TestResult::Fail("too many threads gather on a cache");
    }
    // `should_we_balance`: a wholly idle core first, then an idle thread.
    let threads = self::model(32 * MIB, 32 * MIB, 2);
    if dst(&threads, 1, 4, 0b0010_0010) != Some(6) {
        return TestResult::Fail("a thread went to a busy core though one is idle");
    }
    if dst(&threads, 1, 4, 0b0110_0010) != Some(4) {
        return TestResult::Fail("a thread did not go to a core that is half idle");
    }
    for cpu in 0..4usize {
        model.set_core_prio(200, cpu);
        threads.set_core_prio(200, cpu);
    }
    model.set_itmt_support();
    threads.set_itmt_support();
    if dst(&model, 1, 5, 0b0010).is_some() {
        return TestResult::Fail("a thread left the more preferred cores");
    }
    // The rank counts only while the rest of its core is idle
    // (`sched_use_asym_prio`).
    if dst(&threads, 1, 5, 0b0010).is_some() || dst(&threads, 1, 5, 0b0011) != Some(5) {
        return TestResult::Fail("not the cores that asym packing prefers");
    }
    // One core of the preferred cache is ranked as high as that of the thread,
    // the idle ones that are looked at before are not.
    model.set_core_prio(200, 7);
    if dst(&model, 1, 5, 0b0010) != Some(7) {
        return TestResult::Fail("a core that is ranked lower ended the search");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/cache_aware", smoke_cache_aware_push);

/// `sched_balance_find_src_group` and `sched_balance_find_src_rq`: the cache with
/// the most waiting tasks that prefer the one of the CPU that asks, and there the
/// CPU with the most.
fn smoke_cache_aware_pulls_what_prefers_its_cache() -> TestResult {
    let model = SchedTopology::new_boxed();
    for cpu in 0..12usize {
        model.register(cpu, None, Some(cpu as u64 / 4));
    }
    // CPU 4 has the most of all CPUs, but the cache of 8 to 11 has more.
    let waiting = |cpu: usize| match cpu {
        4 => Some(3),
        9 => Some(2),
        10 => Some(2),
        _ => Some(0),
    };
    let elsewhere = CpuMask::from_u64(0xff0);
    let busiest = |count: &dyn Fn(usize) -> Option<usize>, balances: &dyn Fn(usize) -> bool| {
        busiest_of(&model, elsewhere, count, balances)
    };
    if busiest(&waiting, &|_| true) != Some(9) {
        return TestResult::Fail("not the CPU where the most wait");
    }
    if busiest(&waiting, &|first| first < 8) != Some(4) {
        return TestResult::Fail("a cache was taken that does not balance");
    }
    if busiest(&|_| Some(0), &|_| true).is_some() || busiest(&|_| None, &|_| true).is_some() {
        return TestResult::Fail("a CPU without such tasks was taken");
    }
    // A task leaves the hint only away from its cache. Another model's CPUs may
    // share the word, which is put back.
    let Some(hints) = wanting(&model, 1) else {
        return TestResult::Fail("a cache has no hints");
    };
    let before = hints.contains(9, Ordering::Relaxed);
    hints.clear(9, Ordering::Relaxed);
    note_wanting(&model, 9, 9);
    note_wanting(&model, 10, 9);
    let own = hints.contains(9, Ordering::Relaxed);
    note_wanting(&model, 2, 9);
    let foreign = hints.contains(9, Ordering::Relaxed);
    hints.assign(9, before, Ordering::Relaxed);
    if own || !foreign {
        return TestResult::Fail("not the CPUs that run tasks of the cache");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/cache_aware",
    smoke_cache_aware_pulls_what_prefers_its_cache
);

/// `get_pref_llc`: the node on which NUMA balancing wants a thread comes before
/// the cache that suits its process, and `get_scan_cpumasks` looks at the caches
/// there, on this node, and on that of the preferred cache.
fn smoke_cache_aware_numa_node_wins() -> TestResult {
    let model = two_caches(32 * MIB, 32 * MIB);
    model.set_nodes(|cpu| (cpu < 8).then_some(cpu as u32 / 4));
    let Some(group) = group() else {
        return TestResult::Skip("no memory");
    };
    if preferred_cache(&model, &group, None).is_some() {
        return TestResult::Fail("a preference out of nothing");
    }
    note_run(&group, 5, 10, 500);
    look_for(&model, &group, 10, 0, None, Some(0));
    if group.preferred().is_some() {
        return TestResult::Fail("the scan looked at a node that nobody asked for");
    }
    look_for(&model, &group, 10, 0, None, Some(1));
    if group.preferred() != Some(5) {
        return TestResult::Fail("the scan passed the preferred node over");
    }
    // Node 1 is now that of the preferred cache.
    note_run(&group, 1, 10, 600);
    look_for(&model, &group, 10, 0, None, Some(0));
    if group.preferred() != Some(5) {
        return TestResult::Fail("the scan forgot the preferred cache");
    }
    if preferred_cache(&model, &group, None) != Some(5)
        || preferred_cache(&model, &group, Some(1)) != Some(5)
    {
        return TestResult::Fail("the preference was dropped without a conflict");
    }
    if preferred_cache(&model, &group, Some(0)).is_some() {
        return TestResult::Fail("the cache outweighed the preferred node");
    }
    let time = TaskCputime::new();
    if time.numa_preferred().is_some() {
        return TestResult::Fail("a new task prefers a node");
    }
    for node in [Some(0), Some(3), None] {
        time.set_numa_preferred(node);
        if time.numa_preferred() != node {
            return TestResult::Fail("the scheduler does not see the node");
        }
    }
    time.cache.replace(Some(group.clone()));
    if !prefers(&model, &time, 6) || prefers(&model, &time, 1) {
        return TestResult::Fail("not the CPUs that the thread prefers");
    }
    time.set_numa_preferred(Some(0));
    if prefers(&model, &time, 6) {
        return TestResult::Fail("the thread prefers a cache off its node");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/cache_aware", smoke_cache_aware_numa_node_wins);

/// An idle CPU of another cache at cycle `now`, when of the cache of `src` the
/// CPUs `idle` are idle and `roomy` are nearly.
fn pull(src: usize, now: u64, idle: CpuMask, roomy: CpuMask) -> Pull {
    Pull {
        src,
        dst: src,
        now,
        packs: false,
        usage: (Usage::default(), Usage::default()),
        beside: Cell::new(Some((idle, roomy))),
        left_to: Cell::new(CpuMask::EMPTY),
    }
}

/// Whether `slot`, which belongs to the cache of this CPU, is kept there when
/// only `idle` is idle on it. Another cache's CPU asks.
pub(crate) fn kept_for(idle: usize, slot: &crate::TaskSlot) -> bool {
    let src = narf_lib::percpu::current_cpu();
    let idle = CpuMask::single(idle);
    let pull = pull(src, narf_time::now_cycles(), idle, CpuMask::EMPTY);
    pull.keeps(slot) && pull.left_to.get() == idle
}

/// A thread waits for its cache only while a CPU there may run it and is idle, or
/// nearly.
fn smoke_cache_aware_never_waits_for_nobody() -> TestResult {
    let start = narf_time::ns_to_cycles(1_000_000_000);
    let one = CpuMask::single(3);
    let any = |cpus: CpuMask| cpus;
    let held = AtomicU64::new(0);
    let nobody = pull(1, start, CpuMask::EMPTY, CpuMask::EMPTY);
    if nobody.holds(CpuMask::FULL, &any, &held) || !nobody.left_to.get().is_empty() {
        return TestResult::Fail("a thread waits though its cache has no room");
    }
    // Two busy threads that are bound to CPU 1 and to those of another cache.
    let idle = pull(1, start, one, CpuMask::EMPTY);
    let roomy = pull(1, start, CpuMask::EMPTY, one);
    let elsewhere = CpuMask::FULL.without(3);
    if idle.holds(elsewhere, &any, &held) || roomy.holds(elsewhere, &any, &held) {
        return TestResult::Fail("a thread waits for a CPU that it may not use");
    }
    // CPU 3 is too small for it.
    let capacity = |cpu: usize| -> u64 { [1024, 400][usize::from(cpu == 3)] };
    let suits = |cpus: CpuMask| fitting(cpus, 1, 600, &capacity);
    if idle.holds(CpuMask::FULL, &suits, &held) || !idle.left_to.get().is_empty() {
        return TestResult::Fail("a thread waits for a CPU that is too small for it");
    }
    if held.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("a thread that did not wait counts as refused");
    }
    if !idle.holds(CpuMask::FULL, &any, &held) || idle.left_to.get() != one {
        return TestResult::Fail("the thread was not left to the idle CPU of its cache");
    }
    idle.forget_refused();
    if !idle.left_to.get().is_empty() {
        return TestResult::Fail("a CPU is woken for a task that its CPU keeps");
    }
    // Such a CPU comes by itself.
    if !roomy.holds(CpuMask::FULL, &any, &held) || !roomy.left_to.get().is_empty() {
        return TestResult::Fail("a thread was not left to a CPU that has room");
    }
    // The same from one balance pass to the next, for two busy threads of which
    // one always waits, when no CPU of the cache comes for them.
    let interval = idle.interval();
    let later = |passes: u64| pull(1, start + passes * (interval + Refusals::UNIT), one, one);
    for (passes, held_back) in [(1, true), (2, false), (3, false)] {
        if later(passes).holds(CpuMask::FULL, &any, &held) != held_back {
            return TestResult::Fail("not as many refusals as Linux has tries");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/cache_aware",
    smoke_cache_aware_never_waits_for_nobody
);

/// `nr_balance_failed` for one task: a refusal counts once per pass, and the count
/// starts again on another CPU or after a while without one.
fn smoke_cache_aware_counts_refusals() -> TestResult {
    const PASS: u64 = 1 << 20;
    let word = AtomicU64::new(0);
    for (step, (src, at, refused)) in [
        (1, 100, true),
        // The same pass, however often it is looked at.
        (1, 101, true),
        (1, 110, true),
        // The second one, and then `cache_nice_tries + 1` have failed.
        (1, 117, true),
        (1, 130, true),
        (1, 134, false),
        (1, 140, false),
        // It moved, and is refused anew there.
        (MAX_CPUS - 1, 141, true),
        (MAX_CPUS - 1, 158, true),
        (MAX_CPUS - 1, 175, false),
        // Four passes without a refusal that counts.
        (MAX_CPUS - 1, 223, true),
        (MAX_CPUS - 1, 240, true),
        (MAX_CPUS - 1, 257, false),
    ]
    .into_iter()
    .enumerate()
    {
        // 16 units are a pass.
        if may_refuse(&word, src, at * (PASS / 16), PASS) != refused {
            return TestResult::Fail(match step {
                0..=6 => "a task on one CPU is refused too often or too rarely",
                7..=9 => "a task that moved is not refused anew",
                _ => "old refusals are not forgotten",
            });
        }
    }
    if insists(2) || !insists(1) {
        return TestResult::Fail("not `cache_nice_tries + 1`");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/cache_aware", smoke_cache_aware_counts_refusals);

/// `task_misfits_asym_cpu`: a waiting thread does not go from a CPU that is big
/// enough for it to one that is not, whatever its process prefers. For one that
/// fits neither the preference decides. A thread that runs alone goes only to a
/// CPU that is noticeably bigger, so that one that fits no CPU does not go to and
/// fro between the preference and the balancing of misfits.
fn smoke_cache_aware_thread_stays_where_it_fits() -> TestResult {
    let capacity = |cpu: usize| -> u64 {
        match cpu {
            0..=3 => 1024,
            _ => 400,
        }
    };
    let big = CpuMask::from_u64(0b1111);
    let small = CpuMask::from_u64(0b1111_0000);
    // Fits everywhere, fits the big CPUs only, fits none.
    for (src, util, there, expected) in [
        (0, 100, small, small),
        (0, 600, small, CpuMask::EMPTY),
        (0, 1000, small, small),
        (4, 600, small, small),
        (4, 600, big, big),
        (4, 1000, big, big),
    ] {
        if fitting(there, src, util, &capacity) != expected {
            return TestResult::Fail("not the CPUs that the thread fits");
        }
    }
    let model = model(32 * MIB, 32 * MIB, 2);
    let alone = |src: usize, dst: usize, util: u64, busy: u64| {
        let idle = |cpu: usize| (busy >> cpu) & 1 == 0;
        let running = |cpu: usize| (busy >> cpu) & 1 != 0;
        let present = |cpu: usize| cpu < 8;
        let view = CpuView {
            idle: &idle,
            running: &running,
            present: &present,
        };
        let capacity_of = |cpu: usize| model.actual_capacity(cpu);
        may_pull_alone(&model, (src, dst), util, &capacity_of, &view)
    };
    if !alone(0, 5, 1000, 0b1) {
        return TestResult::Fail("equal CPUs hold a thread back");
    }
    for cpu in 4..8usize {
        model.set_cpu_capacity(cpu, 400);
    }
    model.rebuild_capacity_domains();
    for (src, dst, util, busy, goes) in [
        // To a smaller CPU: neither one that fits both nor one that fits none.
        (0, 5, 100, 0b1, false),
        (0, 5, 1000, 0b1, false),
        // To a bigger one.
        (5, 0, 100, 0b10_0000, true),
        (5, 0, 1000, 0b10_0000, true),
        // Its core has another busy thread, and is worth less.
        (0, 5, 100, 0b11, true),
        (0, 5, 1000, 0b11, true),
        // Then too it must not become a misfit.
        (0, 5, 600, 0b11, false),
    ] {
        if alone(src, dst, util, busy) != goes {
            return TestResult::Fail("not the source that Linux takes");
        }
    }
    // On a node of equal CPUs those of other nodes do not matter.
    model.register(8, Some(4), Some(2));
    model.register(9, Some(4), Some(2));
    model.set_nodes(|cpu| (cpu < 10).then_some(u32::from(!(4..8).contains(&cpu))));
    model.rebuild_capacity_domains();
    if !alone(0, 8, 1000, 0b1) || model.unequal_between(0, 8) || !model.unequal_between(0, 5) {
        return TestResult::Fail("not the CPUs of the domain");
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
