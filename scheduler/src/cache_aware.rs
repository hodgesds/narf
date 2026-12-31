// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - kernel/sched/fair.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/kernel/sched/fair.c
//   Original authors: Peter Zijlstra, Chen Yu, Tim Chen
// - kernel/sched/topology.c (GPL-2.0), get_effective_llc_bytes
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/kernel/sched/topology.c
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28. sched_cache_fork, sched_cache_exec_mmap,
// sched_cache_exit_mm, account_mm_sched, __update_mm_sched, fraction_mm_sched,
// task_tick_cache, get_scan_cpumasks, task_cache_work, update_avg_scale,
// get_sched_cache_scale, exceed_llc_capacity, invalid_llc_nr, fits_llc_nr,
// get_pref_llc, fits_llc_capacity, can_migrate_llc, task_misfits_asym_cpu,
// can_migrate_llc_task, migrate_degrades_llc, llc_balance, update_llc_busiest
// and the part of sched_balance_find_src_rq for unequal CPUs are adapted from
// that file. The scan runs in the tick, a CPU pushes its own running task, the
// tasks that prefer a cache are counted when an idle CPU of it asks, and the
// preference for a larger cache and the limits of a refusal are NARF's own.

//! Cache-aware scheduling (Linux `CONFIG_SCHED_CACHE`): the threads of one
//! process gather on one last-level cache while that cache has room for them.
//!
//! Whenever a thread leaves a CPU, and in the tick, its run time since the last
//! time is added to what its process ran on that CPU, and to what the CPU ran in
//! all ([`switched`], [`tick`]). Both are series that halve with every epoch of
//! 10 ms. Once per epoch one of the threads adds up the share that the process
//! had of the CPUs of each cache, and names the cache with the largest sum as the
//! preferred one ([`scan`]). Balancing then follows the preference:
//!
//! - A thread that runs alone on another cache moves to an idle CPU of the
//!   preferred one ([`push_target`]).
//! - An idle CPU first looks for waiting threads that prefer its cache
//!   ([`busiest_wanting`]).
//! - After that it takes what waits on other caches, except a thread that would
//!   leave its preferred one for no good reason ([`Pull`]).
//!
//! All three look at how busy the two caches are ([`can_migrate_llc`]), so a
//! process spreads out when its cache is full. It has no preference while it
//! runs more threads than the cache has cores ([`invalid_llc_nr`]) or uses more
//! memory than the cache holds ([`exceed_llc_capacity`]). Where NUMA balancing
//! wants a thread on another node than that of the preferred cache, the node wins
//! ([`preferred_cache`]). A thread that is too big for its CPU goes to a bigger
//! one first, and none goes to a CPU that is too small for it from one that is
//! not ([`misfits`]).
//!
//! This needs no performance counter: only the time that threads ran, how many
//! ran at once, and the utilisation of the CPUs.
//!
//! What is not as in Linux:
//!
//! - A machine whose caches differ in size prefers the largest that is not
//!   ranked lower for a process whose resident memory outgrows the cache it
//!   runs on ([`larger_cache`]). `tunables::llc_size_bias_pct` of 0 turns this
//!   off.
//! - A thread is kept for its cache as long as the averages of the two caches say
//!   so, but only while a CPU of its own cache may run it and has room, and only
//!   until the refusals have failed to find it one ([`Pull::holds`]). Linux looks
//!   at the averages alone and does not count a refusal as a failure
//!   (`LBF_LLC_PINNED`). Threads that are bound to a few CPUs of a cache that is
//!   otherwise idle then share those CPUs for ever.

use core::cell::Cell;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, Ordering};

use narf_lib::cpumask::{AtomicCpuMask, CpuMask};
use narf_lib::percpu::MAX_CPUS;
use narf_lib::tcb_arena::TcbArc;
use narf_memory::sched_cache::{SchedCacheGroup, SchedCacheTime};
use narf_memory::AddressSpace;

use crate::affinity::CpuId;
use crate::cpu_capacity::{capacity_greater, capacity_of, fits_capacity};
use crate::cputime::TaskCputime;
use crate::priority::SchedClass;
use crate::topology::{self, CpuView, SchedTopology};
use crate::{core_sched, isolation, tunables};

/// `sysctl_sched_cache_user`.
static ENABLED: AtomicBool = AtomicBool::new(true);

/// A `debugfs_create_u32` of `sched/llc_balancing/`.
#[derive(Debug)]
pub struct Tunable {
    name: &'static str,
    value: AtomicU32,
}

impl Tunable {
    const fn new(name: &'static str, value: u32) -> Self {
        Self {
            name,
            value: AtomicU32::new(value),
        }
    }

    /// The name of its file.
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// The value in force.
    #[inline]
    pub fn get(&self) -> u32 {
        self.value.load(Ordering::Relaxed)
    }

    /// Any value is taken, as in Linux.
    pub fn set(&self, value: u32) {
        self.value.store(value, Ordering::Relaxed);
    }
}

/// `llc_aggr_tolerance`: how many more running threads than its cores, and how
/// much more memory than it holds, a cache may gather. 1 is for none, 100 for any
/// amount, and 0 for no gathering at all.
static AGGR_TOLERANCE: Tunable = Tunable::new("aggr_tolerance", 1);
/// `llc_epoch_period`, in jiffies.
static EPOCH_PERIOD: Tunable = Tunable::new("epoch_period", narf_time::timer::HZ as u32 / 100);
/// `llc_epoch_affinity_timeout`: epochs without a scan after which a process has
/// no preferred cache any more.
static EPOCH_AFFINITY_TIMEOUT: Tunable = Tunable::new("epoch_affinity_timeout", 5);
/// `llc_overaggr_pct`: the utilisation up to which a cache has room.
static OVERAGGR_PCT: Tunable = Tunable::new("overaggr_pct", 50);
/// `llc_imb_pct`: how much busier one cache may be than the other.
static IMB_PCT: Tunable = Tunable::new("imb_pct", 20);

/// The tunables, in the order in which `sched_init_debug` makes their files.
pub static TUNABLES: [&Tunable; 5] = [
    &AGGR_TOLERANCE,
    &EPOCH_PERIOD,
    &EPOCH_AFFINITY_TIMEOUT,
    &OVERAGGR_PCT,
    &IMB_PCT,
];

/// `sysctl_sched_cache_user`: whether the user wants cache-aware scheduling.
pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

/// Store [`enabled`].
pub fn enable() {
    ENABLED.store(true, Ordering::Relaxed);
}

/// Clear [`enabled`].
pub fn disable() {
    ENABLED.store(false, Ordering::Relaxed);
}

/// `sched_cache_enabled()`: wanted, and the machine has more than one
/// last-level cache.
#[inline]
pub(crate) fn active() -> bool {
    topology::current().several_llcs() && enabled()
}

// ── The process of a task ────────────────────────────────────────────────────

/// What cache-aware scheduling keeps with a task.
#[derive(Debug)]
pub(crate) struct TaskCache {
    /// `p->sched_cache_grp`: a reference of its own, from
    /// [`TcbArc::into_raw`], or null.
    group: AtomicPtr<SchedCacheGroup>,
    /// The task's CPU time that is accounted, in nanoseconds.
    accounted_ns: AtomicU64,
    /// Not a kernel task (`PF_KTHREAD`).
    user: AtomicBool,
}

impl TaskCache {
    pub(crate) const fn new() -> Self {
        Self {
            group: AtomicPtr::new(core::ptr::null_mut()),
            accounted_ns: AtomicU64::new(0),
            user: AtomicBool::new(false),
        }
    }

    /// `sched_cache_replace_grp`: the task belongs to `group` from now on. Only
    /// for the running task itself, for one that nobody else sees yet or any
    /// more, and under the lock of the queue that holds the task.
    fn replace(&self, group: Option<TcbArc<SchedCacheGroup>>) {
        if let Some(group) = &group {
            group.join();
        }
        let raw = group.map_or(core::ptr::null(), TcbArc::into_raw);
        let old = self.group.swap(raw.cast_mut(), Ordering::AcqRel);
        if !old.is_null() {
            // SAFETY: a pointer that is not null came from `into_raw` above, and
            // the exchange gives its reference to this caller alone. Nobody
            // looks at the group through this task meanwhile, see `with_group`.
            let old = unsafe { TcbArc::from_raw(old) };
            old.leave();
        }
    }

    /// Look at `p->sched_cache_grp`. The caller must keep the task from changing
    /// it: the task runs on this CPU and interrupts are masked, or it waits and
    /// the caller has the lock of its queue.
    #[inline]
    fn with_group<R>(&self, look: impl FnOnce(&SchedCacheGroup) -> R) -> Option<R> {
        // SAFETY: a pointer that is not null has a reference, which only
        // `replace` gives up, and the caller excludes that.
        unsafe { self.group.load(Ordering::Acquire).as_ref() }.map(look)
    }
}

impl Drop for TaskCache {
    fn drop(&mut self) {
        self.replace(None);
    }
}

/// Linux `mm_init_sched`, for a process that is about to get another thread; the
/// running task is one of it. Costs a machine with one last-level cache one load.
pub fn prepare(space: &AddressSpace) {
    if !topology::current().several_llcs() {
        return;
    }
    space.init_sched_cache_group(narf_lib::smp::cpu_id_bound());
    crate::cputime::with_running_task(|task| {
        if task.cache.with_group(|_| ()).is_none() {
            task.cache.replace(space.sched_cache_group().cloned());
        }
    });
}

/// `sched_cache_fork`, before anyone sees the new user task `task`.
pub(crate) fn fork(task: &TaskCputime, space: &AddressSpace) {
    task.cache.user.store(true, Ordering::Relaxed);
    exec_mmap(task, space);
}

/// `sched_cache_exec_mmap`: `task` goes on in `space`. The caller must keep others
/// from looking, as [`TaskCache::replace`] says.
pub(crate) fn exec_mmap(task: &TaskCputime, space: &AddressSpace) {
    task.cache.replace(space.sched_cache_group().cloned());
}

/// `sched_cache_exit_mm`, under the same condition.
pub(crate) fn exit_mm(task: &TaskCputime) {
    task.cache.replace(None);
}

/// What NUMA balancing found out about the pages that the process of `space`
/// uses (`grp->footprint`, which `task_numa_placement` keeps).
pub fn note_footprint(space: &AddressSpace, pages: u64) {
    if let Some(group) = space.sched_cache_group() {
        group.footprint.store(pages, Ordering::Relaxed);
    }
}

// ── Where a process ran ──────────────────────────────────────────────────────

const NSEC_PER_JIFFY: u64 = 1_000_000_000 / narf_time::timer::HZ;
/// `NICE_0_LOAD`, the occupancy of a CPU that runs nothing but one process.
const FULL: u64 = 1024;
/// More than a task can run without a tick. What it ran while this was turned off
/// is not accounted at once when it is turned on.
const MAX_DELTA_NS: u64 = 1_000_000_000;

/// `max(llc_epoch_period, 1)`, in cycles.
fn epoch_cycles() -> u64 {
    let period = u64::from(EPOCH_PERIOD.get().max(1));
    narf_time::ns_to_cycles(period * NSEC_PER_JIFFY).max(1)
}

/// `__shr_u64`: halve `runtime` with every one of `epochs`.
fn decayed(runtime: u64, epochs: u64) -> u64 {
    let halvings = u32::try_from(epochs).ok();
    halvings
        .and_then(|halvings| runtime.checked_shr(halvings))
        .unwrap_or(0)
}

/// `rq->cpu_runtime`, `rq->cpu_epoch` and `rq->cpu_epoch_next`: what a CPU ran of
/// all processes. Only that CPU writes them, with interrupts masked, so there is
/// no `cpu_epoch_lock`. A reader on another CPU may see a mix of two states, which
/// is off by what the CPU ran since the older one.
#[derive(Debug)]
#[repr(align(64))]
struct CpuTime {
    runtime: AtomicU64,
    epoch: AtomicU64,
    /// The cycle after which the next epoch begins.
    next: AtomicU64,
    /// `sd_llc_size`, as of the current epoch.
    llc_cpus: AtomicU64,
}

impl CpuTime {
    const fn new() -> Self {
        Self {
            runtime: AtomicU64::new(0),
            epoch: AtomicU64::new(0),
            next: AtomicU64::new(0),
            llc_cpus: AtomicU64::new(0),
        }
    }

    /// The epochs of `period` cycles that begin until cycle `now`, and when the
    /// one after them does. All CPUs count from cycle 0, so they agree.
    fn due(&self, now: u64, period: u64) -> (u64, u64) {
        let next = self.next.load(Ordering::Relaxed);
        let epochs = now.saturating_sub(next).div_ceil(period);
        (epochs, next.saturating_add(epochs.saturating_mul(period)))
    }

    /// The first half of `__update_mm_sched`, on this CPU. Returns the epoch.
    #[inline]
    fn catch_up(&self, topology: &SchedTopology, cpu: usize, now: u64) -> u64 {
        let epoch = self.epoch.load(Ordering::Relaxed);
        if now <= self.next.load(Ordering::Relaxed) {
            return epoch;
        }
        let (epochs, next) = self.due(now, epoch_cycles());
        let epoch = epoch.wrapping_add(epochs);
        let runtime = decayed(self.runtime.load(Ordering::Relaxed), epochs);
        self.runtime.store(runtime, Ordering::Relaxed);
        self.next.store(next, Ordering::Relaxed);
        self.epoch.store(epoch, Ordering::Relaxed);
        let cpus = llc_cpus(topology, cpu);
        self.llc_cpus.store(cpus, Ordering::Relaxed);
        epoch
    }

    /// The epoch, and the run time in it, that [`Self::catch_up`] would come to:
    /// for the scan, which looks from another CPU.
    fn at(&self, now: u64, period: u64) -> (u64, u64) {
        let (epochs, _) = self.due(now, period);
        (
            self.epoch.load(Ordering::Relaxed).wrapping_add(epochs),
            decayed(self.runtime.load(Ordering::Relaxed), epochs),
        )
    }
}

static CPU_TIME: [CpuTime; MAX_CPUS] = [const { CpuTime::new() }; MAX_CPUS];

/// The second half of `__update_mm_sched`: a process ran for `ns` on the CPU
/// whose time this is.
fn add_runtime(time: &SchedCacheTime, epoch: u64, ns: u64) {
    let epochs = epoch.wrapping_sub(time.epoch.load(Ordering::Relaxed));
    let runtime = decayed(time.runtime.load(Ordering::Relaxed), epochs);
    time.runtime
        .store(runtime.saturating_add(ns), Ordering::Relaxed);
    if epochs != 0 {
        time.epoch.store(epoch, Ordering::Relaxed);
    }
}

/// The process of `group` ran for `ns` on `cpu`, this CPU.
fn note_run(group: &SchedCacheGroup, cpu: usize, epoch: u64, ns: u64) {
    let Some(time) = group.pcpu.get(cpu) else {
        return;
    };
    add_runtime(time, epoch, ns);
    if !group.visited.contains(cpu, Ordering::Relaxed) {
        group.visited.set(cpu, Ordering::Relaxed);
    }
}

/// `fraction_mm_sched`: how much of what `cpu` ran lately was the process's, when
/// its epoch is `epoch` and it ran `total`. A CPU where nothing is left of the
/// process is not looked at again until the process runs there.
fn occupancy(group: &SchedCacheGroup, cpu: usize, (epoch, total): (u64, u64)) -> u64 {
    let Some(time) = group.pcpu.get(cpu) else {
        return 0;
    };
    let epochs = epoch.saturating_sub(time.epoch.load(Ordering::Relaxed));
    let ran = decayed(time.runtime.load(Ordering::Relaxed), epochs);
    if ran == 0 {
        group.visited.clear(cpu, Ordering::Relaxed);
        return 0;
    }
    FULL.saturating_mul(ran) / total.saturating_add(1)
}

/// Another task has `cpu`, this CPU, from cycle `now` on: `left` ran there until
/// then and `arrived` will. The time of both is up to date. Interrupts are masked.
/// Costs a machine with one last-level cache one load.
#[inline]
pub(crate) fn switched(
    cpu: usize,
    now: u64,
    left: Option<&TaskCputime>,
    arrived: Option<&TaskCputime>,
) {
    if active() {
        account_switch(cpu, now, left, arrived);
    }
}

#[inline(never)]
fn account_switch(cpu: usize, now: u64, left: Option<&TaskCputime>, arrived: Option<&TaskCputime>) {
    if let Some(task) = left {
        account_mm_sched(cpu, now, task, task.folded().total_ns());
    }
    if let Some(task) = arrived {
        let ran = task.folded().total_ns();
        task.cache.accounted_ns.store(ran, Ordering::Relaxed);
    }
}

/// `account_mm_sched`: `task` ran on `cpu`, this CPU, until cycle `now`, which
/// makes `total_ns` in all. Interrupts are masked. Writes lines of this CPU, of
/// the task and of the process on this CPU only, except when the process loses its
/// preferred cache or the task is not on it.
fn account_mm_sched(cpu: usize, now: u64, task: &TaskCputime, total_ns: u64) {
    let cache = &task.cache;
    let before = cache.accounted_ns.load(Ordering::Relaxed);
    cache.accounted_ns.store(total_ns, Ordering::Relaxed);
    // "fair_sched_class" only. A user task without a group is one of a process
    // with a single thread, whose time counts for the CPU.
    if !cache.user.load(Ordering::Relaxed) || !task.is_fair() {
        return;
    }
    let Some(time) = CPU_TIME.get(cpu) else {
        return;
    };
    let delta = total_ns.saturating_sub(before).min(MAX_DELTA_NS);
    let topology = topology::current();
    let epoch = time.catch_up(topology, cpu, now);
    let runtime = time.runtime.load(Ordering::Relaxed);
    time.runtime
        .store(runtime.saturating_add(delta), Ordering::Relaxed);
    cache.with_group(|group| {
        note_run(group, cpu, epoch, delta);
        // "If this process hasn't hit task_cache_work() for a while invalidate
        // its preferred state."
        let since_scan = epoch.wrapping_sub(group.epoch.load(Ordering::Relaxed)) as i64;
        if since_scan > i64::from(EPOCH_AFFINITY_TIMEOUT.get())
            || invalid_llc_nr(topology, group, time.llc_cpus.load(Ordering::Relaxed))
            || exceed_llc_capacity(topology, group, cpu)
        {
            group.set_preferred(None);
        }
        if let Some(preferred) = preferred_cache(topology, group, task.numa_preferred()) {
            note_wanting(topology, preferred, cpu);
        }
    });
}

// ── Whether a cache holds a process ──────────────────────────────────────────

/// `get_sched_cache_scale`: how many times what a cache has a process may need,
/// `None` for any.
fn cache_scale(step: u64) -> Option<u64> {
    match AGGR_TOLERANCE.get() {
        0 => Some(0),
        100.. => None,
        tolerance => Some(1 + (u64::from(tolerance) - 1) * step),
    }
}

/// `sd_llc_size`: the CPUs of the cache of `cpu` that balancing uses.
fn llc_cpus(topology: &SchedTopology, cpu: usize) -> u64 {
    let span = isolation::balanced(topology.llc_span(cpu));
    // The CPUs of a test's model need not be online.
    if core::ptr::eq(topology, topology::current()) {
        return (span & narf_lib::smp::online_bitmap()).count() as u64;
    }
    span.count() as u64
}

/// `invalid_llc_nr`: a process with one thread has nothing to gather, and one
/// that runs more threads at once than a cache of `cpus` CPUs has cores is better
/// off spread out.
fn invalid_llc_nr(topology: &SchedTopology, group: &SchedCacheGroup, cpus: u64) -> bool {
    if group.threads() <= 1 {
        return true;
    }
    let Some(scale) = cache_scale(1) else {
        return false;
    };
    let running = group.nr_running_avg.load(Ordering::Relaxed);
    let running = running.saturating_mul(u64::from(topology.smt_threads()));
    // `fits_llc_nr`: below about 80%.
    running.saturating_mul(5) >= scale * cpus * 4
}

/// `get_effective_llc_bytes`: the part of the cache of `cpu` that belongs to the
/// CPUs that balancing uses.
fn llc_bytes(topology: &SchedTopology, cpu: usize) -> u64 {
    let bytes = topology.llc_bytes(cpu);
    let span = topology.llc_span(cpu);
    let used = isolation::balanced(span);
    if used == span {
        return bytes;
    }
    bytes.saturating_mul(used.count() as u64) / (span.count() as u64).max(1)
}

/// Whether the process of `group` uses more memory than the cache of `cpu` holds,
/// `llc_aggr_tolerance` times 256 being the scale. As in Linux only for one whose
/// memory NUMA balancing samples. The size of the others' is not known.
fn outgrows(topology: &SchedTopology, group: &SchedCacheGroup, cpu: usize) -> bool {
    const PAGE_SIZE: u64 = 4096;
    let footprint = group.footprint.load(Ordering::Relaxed);
    if footprint == 0 {
        return false;
    }
    let Some(scale) = cache_scale(256) else {
        return false;
    };
    llc_bytes(topology, cpu).saturating_mul(scale) < footprint.saturating_mul(PAGE_SIZE)
}

/// `exceed_llc_capacity` for a process that runs on `cpu`, or would. Where a
/// larger cache counts ([`larger_cache`]) and is preferred, that one has to hold
/// the process.
fn exceed_llc_capacity(topology: &SchedTopology, group: &SchedCacheGroup, cpu: usize) -> bool {
    outgrows(topology, group, cpu)
        && !(sizes_count(topology)
            && (group.preferred()).is_some_and(|preferred| !outgrows(topology, group, preferred)))
}

/// Whether the machine has caches of different sizes, and that counts.
fn sizes_count(topology: &SchedTopology) -> bool {
    topology.llc_sizes_differ() && tunables::llc_size_bias_pct() != 0
}

// ── The preferred cache ──────────────────────────────────────────────────────

/// What [`scan`] looks at.
struct Look<'a> {
    topology: &'a SchedTopology,
    group: &'a SchedCacheGroup,
    /// The CPU that looks, and `numa_preferred_nid` of the task that runs there.
    cpu: usize,
    node: Option<u32>,
    now: u64,
    /// [`epoch_cycles`].
    period: u64,
    /// The CPUs that have a scheduling domain.
    online: CpuMask,
    totals: &'a [CpuTime],
    /// Whether a CPU runs a thread of the process now.
    runs: &'a dyn Fn(usize) -> bool,
    /// The resident memory in bytes, if the size of a cache matters.
    resident: Option<u64>,
}

/// `get_scan_cpumasks`: whether the scan looks at the caches of `node`. If NUMA
/// balancing wants the task on a node, those are the caches there, on the node of
/// the preferred cache, and on that of this CPU.
fn scans_node(look: &Look<'_>, node: Option<u32>) -> bool {
    let node_of = |cpu: usize| look.topology.node_of(cpu);
    look.node.is_none()
        || node == look.node
        || node == node_of(look.cpu)
        || (look.group.preferred()).is_some_and(|preferred| node == node_of(preferred))
}

/// `task_cache_work`: name the cache on which the process ran most, and count
/// the threads that run now. Looks once at each CPU that the process visited
/// lately.
fn scan(look: &Look<'_>) {
    let (topology, group) = (look.topology, look.group);
    let home_cpus = llc_cpus(topology, look.cpu);
    // Not in Linux: a cache that is too small does not matter if there is a
    // larger one.
    let larger = |cpu: usize| match look.resident {
        Some(resident) => larger_cache(look, cpu, resident),
        None => cpu,
    };
    if invalid_llc_nr(topology, group, home_cpus)
        || (exceed_llc_capacity(topology, group, look.cpu)
            && outgrows(topology, group, larger(look.cpu)))
    {
        group.set_preferred(None);
        // Linux returns without a new average, so a process that once ran too
        // many threads is never looked at again. Here it is when they are fewer.
        let running = group.visited.load(Ordering::Relaxed) & look.online;
        let running = running.iter().filter(|&cpu| (look.runs)(cpu)).count();
        update_avg_scale(group, home_cpus, running as u64);
        return;
    }
    let preferred = group.preferred();
    let mut cpus = group.visited.load(Ordering::Relaxed) & look.online;
    // The accumulated occupancy and the busiest CPU of the best cache.
    let mut best: Option<(u64, usize)> = None;
    let (mut current, mut running) = (0u64, 0u64);
    while let Some(first) = cpus.first() {
        let span = topology.llc_span(first);
        let (mut sum, mut most) = (0u64, (0u64, first));
        if scans_node(look, topology.node_of(first)) {
            for cpu in (span & cpus).iter() {
                let total = look.totals[cpu].at(look.now, look.period);
                let share = occupancy(group, cpu, total);
                sum = sum.saturating_add(share);
                if share > most.0 {
                    most = (share, cpu);
                }
                running += u64::from((look.runs)(cpu));
            }
        }
        if best.map_or(sum > 0, |(occupancy, _)| sum > occupancy) {
            best = Some((sum, most.1));
        }
        if preferred.is_some_and(|cpu| span.contains(cpu)) {
            current = sum;
        }
        cpus = cpus.and_not(&span).without(first);
    }
    // "Avoid switching sched_cache_grp->cpu too fast."
    let chosen = match best {
        Some((occupancy, cpu)) if occupancy > current.saturating_mul(2) => Some(cpu),
        _ => preferred,
    };
    // On caches of one size this is the one that was looked at above.
    let chosen = (chosen.map(larger)).filter(|&cpu| !outgrows(topology, group, cpu));
    group.set_preferred(chosen);
    update_avg_scale(group, home_cpus, running);
}

/// `update_avg_scale(&grp->nr_running_avg, nr_running)`, on a CPU whose cache has
/// `cpus` of them.
fn update_avg_scale(group: &SchedCacheGroup, cpus: u64, running: u64) {
    let divisor = (cpus as i64 >> 2).clamp(2, 8);
    let average = group.nr_running_avg.load(Ordering::Relaxed) as i64;
    let average = average + (running as i64 - average) / divisor;
    group
        .nr_running_avg
        .store(average.max(0) as u64, Ordering::Relaxed);
}

/// The preferred cache of a process whose resident memory outgrows the cache of
/// `cpu`: the largest on the same node, if the running threads fit there, its
/// best CPU has as much capacity, and the platform does not rank its cores
/// lower. Otherwise that of `cpu`.
///
/// Not in Linux, where the process stays where it happened to start. The
/// resident memory is an upper bound for what the process works with. A wrong
/// guess costs little: the preference only acts while the larger cache has
/// idle CPUs and is at most about half busy ([`can_migrate_llc`]). On AMD
/// parts with extra L3 on one die `amd_x3d_mode` ranks the cores, so
/// "frequency" keeps this from naming the die with the larger cache.
fn larger_cache(look: &Look<'_>, cpu: usize, resident: u64) -> usize {
    let topology = look.topology;
    let own = topology.llc_bytes(cpu);
    if own == 0 || resident <= own {
        return cpu;
    }
    let rank = |span: &CpuMask| span.iter().map(|cpu| topology.core_prio(cpu)).max();
    let own_rank = rank(&topology.llc_span(cpu));
    let biggest = |span: &CpuMask| span.iter().map(|cpu| topology.cpu_capacity(cpu)).max();
    let own_biggest = biggest(&topology.llc_span(cpu));
    let mut best = cpu;
    let mut rest = topology.node_peers(cpu) & look.online;
    while let Some(at) = rest.first() {
        let span = topology.llc_span(at).with(at);
        rest = rest.and_not(&span);
        let ranked_lower = topology.asym_packing() && own_rank > rank(&span);
        let smaller_cpus = topology.asym_capacity() && own_biggest > biggest(&span);
        if topology.llc_bytes(at) <= topology.llc_bytes(best)
            || ranked_lower
            || smaller_cpus
            || invalid_llc_nr(topology, look.group, llc_cpus(topology, at))
        {
            continue;
        }
        best = at;
    }
    best
}

/// `account_mm_sched` of `update_curr` and `task_tick_cache`, in the tick of `cpu`
/// at cycle `now`: account the task that runs here, and once per epoch look where
/// its process should run.
///
/// A machine with one last-level cache pays one load.
#[inline]
pub(crate) fn tick(cpu: usize, now: u64) {
    if active() {
        crate::cputime::with_current_task(|task| task_tick_cache(cpu, now, task));
    }
}

#[inline(never)]
fn task_tick_cache(cpu: usize, now: u64, task: &TaskCputime) {
    account_mm_sched(cpu, now, task, task.sample().total_ns());
    if !task.is_fair() {
        return;
    }
    task.cache.with_group(|group| {
        let epoch = CPU_TIME[cpu].epoch.load(Ordering::Relaxed);
        let scanned = group.epoch.load(Ordering::Relaxed);
        // "avoid moving backwards": another CPU may already be in the next one.
        if scanned.wrapping_sub(epoch) as i64 >= 0 {
            return;
        }
        // The tick cannot have interrupted a holder on this CPU: the lock masks
        // interrupts.
        let Some(slot) = crate::ACTIVE_USER_AS[cpu].slot.try_lock() else {
            return;
        };
        let Some(space) = slot.as_ref() else {
            return;
        };
        // One scan per epoch, whichever CPU is first.
        let elected =
            group
                .epoch
                .compare_exchange(scanned, epoch, Ordering::Relaxed, Ordering::Relaxed);
        if elected.is_err() {
            return;
        }
        let topology = topology::current();
        let identity = space.identity();
        let sizes = sizes_count(topology);
        if let Some(bytes) = sizes.then(|| space.try_resident_bytes()).flatten() {
            group.resident.store(bytes, Ordering::Relaxed);
        }
        scan(&Look {
            topology,
            group,
            cpu,
            node: task.numa_preferred(),
            now,
            period: epoch_cycles(),
            online: isolation::balanced(narf_lib::smp::online_bitmap()),
            totals: &CPU_TIME,
            runs: &|at| {
                crate::active_user_as_identity(at) == identity
                    && crate::cpu_running_task(CpuId(at as u32))
            },
            // While someone holds the locks, what it was before.
            resident: sizes.then(|| group.resident.load(Ordering::Relaxed)),
        });
    });
}

/// `get_pref_llc`: a CPU of the cache that suits a task of `group` whose memory
/// NUMA balancing found on `node`. "Don't assign preferred LLC if it conflicts
/// with NUMA balancing."
fn preferred_cache(
    topology: &SchedTopology,
    group: &SchedCacheGroup,
    node: Option<u32>,
) -> Option<usize> {
    let cpu = group.preferred()?;
    (node.is_none() || node == topology.node_of(cpu)).then_some(cpu)
}

/// `READ_ONCE(p->preferred_llc) == llc_id(cpu)`. For a task that waits, under the
/// lock of its queue.
fn prefers(topology: &SchedTopology, task: &TaskCputime, cpu: usize) -> bool {
    let preferred = task
        .cache
        .with_group(|group| preferred_cache(topology, group, task.numa_preferred()));
    (preferred.flatten()).is_some_and(|preferred| topology.share_llc(preferred, cpu))
}

/// Whether the process of `slot` prefers the cache of `cpu`. The caller holds the
/// lock of the queue that `slot` is in, or has taken it out.
pub(crate) fn slot_prefers(slot: &crate::TaskSlot, cpu: usize) -> bool {
    !matches!(slot.spec.class, SchedClass::Realtime | SchedClass::Deadline)
        && (slot.awake.cputime.as_deref())
            .is_some_and(|task| prefers(topology::current(), task, cpu))
}

/// Linux `alb_break_llc` for the task that runs alone on this CPU: whether a move
/// to `dst` for the sake of the load would take it out of the cache that its
/// process prefers.
pub(crate) fn push_breaks(cpu: usize, dst: usize) -> bool {
    let topology = topology::current();
    if !active() || topology.share_llc(cpu, dst) {
        return false;
    }
    let mut prefers_this = false;
    crate::cputime::with_running_task(|task| {
        prefers_this = task.is_fair() && prefers(topology, task, cpu);
    });
    prefers_this
}

// ── Which CPUs run tasks that prefer another cache ───────────────────────────

/// By the first CPU of a cache, the CPUs of other caches where a task ran that
/// prefers it. Linux counts such tasks on each queue as they come and go
/// (`sd->llc_counts`). Here a CPU only leaves a hint, and who balances counts
/// ([`busiest_wanting`]) and takes back a hint that no longer holds.
static WANTING: [AtomicCpuMask; MAX_CPUS] = [const { AtomicCpuMask::new() }; MAX_CPUS];

fn wanting(topology: &SchedTopology, cpu: usize) -> Option<&'static AtomicCpuMask> {
    WANTING.get(topology.llc_span(cpu).first()?)
}

/// A task that prefers the cache of `preferred` ran on `cpu`.
fn note_wanting(topology: &SchedTopology, preferred: usize, cpu: usize) {
    if topology.share_llc(cpu, preferred) {
        return;
    }
    if let Some(cpus) = wanting(topology, preferred) {
        if !cpus.contains(cpu, Ordering::Relaxed) {
            cpus.set(cpu, Ordering::Relaxed);
        }
    }
}

/// `sched_balance_find_src_group` and `sched_balance_find_src_rq` for a group of
/// type `group_llc_balance`: the idle CPU `dst` looks for a queue among those of
/// `online` with tasks that prefer its cache. Of the caches where some wait, the
/// one with the most comes first (`update_llc_busiest`), and of its CPUs again the
/// one with the most. `waiting` counts them on one CPU, and is `None` where it
/// could not look.
///
/// Costs one load of a mask while nobody prefers the cache of `dst` elsewhere.
pub(crate) fn busiest_wanting(
    dst: usize,
    online: &CpuMask,
    waiting: &dyn Fn(usize) -> Option<usize>,
) -> Option<usize> {
    let topology = topology::current();
    let hints = wanting(topology, dst)?;
    let cpus = (hints.load(Ordering::Relaxed) & *online).and_not(&topology.llc_span(dst));
    if cpus.is_empty() {
        return None;
    }
    let count = |cpu: usize| {
        let count = waiting(cpu)?;
        if count == 0 {
            hints.clear(cpu, Ordering::Relaxed);
        }
        Some(count)
    };
    busiest_of(topology, cpus, &count, &|src| {
        llc_balance(topology, src, dst)
    })
}

/// [`busiest_wanting`] among `cpus`, of the caches for which `balances` holds.
fn busiest_of(
    topology: &SchedTopology,
    mut cpus: CpuMask,
    count: &dyn Fn(usize) -> Option<usize>,
    balances: &dyn Fn(usize) -> bool,
) -> Option<usize> {
    let mut best: Option<(usize, usize)> = None;
    while let Some(first) = cpus.first() {
        let span = topology.llc_span(first).with(first);
        let (mut sum, mut most) = (0, (0, first));
        for cpu in (cpus & span).iter() {
            let count = count(cpu).unwrap_or(0);
            sum += count;
            if count > most.0 {
                most = (count, cpu);
            }
        }
        cpus = cpus.and_not(&span);
        if sum > best.map_or(0, |(sum, _)| sum) && balances(first) {
            best = Some((sum, most.1));
        }
    }
    best.map(|(_, cpu)| cpu)
}

/// `llc_balance`: whether the idle CPU `dst` may take tasks that prefer its cache
/// from the one of `src`. If it outranks all of that one's CPUs, asym packing
/// moves more than those (`group_asym_packing`).
fn llc_balance(topology: &SchedTopology, src: usize, dst: usize) -> bool {
    let outranked = |cpu: usize| topology.asym_prefer(dst, cpu);
    if topology.asym_packing() && topology.llc_span(src).iter().all(outranked) {
        return false;
    }
    let usage = Usage::of_both(topology, src, dst, narf_time::now_cycles());
    usage.is_some_and(|(from, to)| {
        can_migrate_llc(from, to, 0, true, topology.smt_threads()) == Verdict::Llc
    })
}

// ── What balancing makes of it ───────────────────────────────────────────────

/// `enum llc_mig`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Verdict {
    /// `mig_forbid`: the task stays with its cache.
    Forbid,
    /// `mig_llc`: the move follows the preference.
    Llc,
    /// `mig_unrestricted`: ordinary balancing decides.
    Unrestricted,
}

/// How busy the CPUs of a last-level cache are: `sd_share->util_avg` and
/// `sd_share->capacity`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
struct Usage {
    util: u64,
    capacity: u64,
}

impl Usage {
    /// `get_llc_stats` of the caches of `src` and `dst` at cycle `now`; `None`
    /// while one is not known. Each cache has a sum that its CPUs bring up to
    /// date. One whose CPUs have all gone idle has nobody to do that, so an
    /// overdue sum is made anew here. Call it without a lock of a run queue.
    fn of_both(topology: &SchedTopology, src: usize, dst: usize, now: u64) -> Option<(Self, Self)> {
        let of = |cpu: usize| {
            crate::refresh_idle_scan(cpu, now);
            let (util, capacity) = topology.llc_stats(cpu)?;
            Some(Self { util, capacity })
        };
        Some((of(src)?, of(dst)?))
    }

    /// Of one CPU.
    fn of_cpu(cpu: usize, now: u64) -> Self {
        Self {
            util: crate::pelt::QUEUES[cpu].averages(now).1,
            capacity: capacity_of(cpu, now),
        }
    }

    /// `fits_llc_capacity`, with the threads per core of the machine.
    fn fits(self, smt_threads: u32) -> bool {
        let mut percent = u64::from(OVERAGGR_PCT.get());
        if smt_threads == 1 {
            percent = percent * 3 / 2;
        }
        self.util.saturating_mul(100) < self.capacity.saturating_mul(percent)
    }
}

/// `can_migrate_llc`: whether a task with utilisation `task` may go from cache
/// `src` to `dst`, one of which its process prefers, `dst` if `to_preferred`.
fn can_migrate_llc(
    mut src: Usage,
    mut dst: Usage,
    task: u64,
    to_preferred: bool,
    smt_threads: u32,
) -> Verdict {
    src.util = src.util.saturating_sub(task);
    dst.util = dst.util.saturating_add(task);
    let (src_fits, dst_fits) = (src.fits(smt_threads), dst.fits(smt_threads));
    if !dst_fits && !src_fits {
        return Verdict::Unrestricted;
    }
    // `util_greater`
    let greater =
        |a: u64, b: u64| a.saturating_mul(100) > b.saturating_mul(100 + u64::from(IMB_PCT.get()));
    let forbid = if to_preferred {
        !dst_fits && greater(dst.util, src.util)
    } else {
        src_fits || !greater(src.util, dst.util)
    };
    if forbid {
        Verdict::Forbid
    } else {
        Verdict::Llc
    }
}

/// `can_migrate_llc_task` for a task of `group` that suits the cache of
/// `preferred`, after the checks that need no group. `usage` tells how busy the
/// caches of `src` and `dst` are, and `task` the utilisation of the task.
fn can_migrate_llc_task(
    topology: &SchedTopology,
    group: &SchedCacheGroup,
    preferred: usize,
    (src, dst): (usize, usize),
    (from, to): (Usage, Usage),
    task: impl FnOnce() -> u64,
) -> Verdict {
    if topology.share_llc(src, dst) {
        return Verdict::Unrestricted;
    }
    // "skip cache aware load balance for too many threads"
    if invalid_llc_nr(topology, group, llc_cpus(topology, dst))
        || exceed_llc_capacity(topology, group, dst)
    {
        group.set_preferred(None);
        return Verdict::Unrestricted;
    }
    let to_preferred = topology.share_llc(dst, preferred);
    if !to_preferred && !topology.share_llc(src, preferred) {
        return Verdict::Unrestricted;
    }
    can_migrate_llc(from, to, task(), to_preferred, topology.smt_threads())
}

/// `task_misfits_asym_cpu`: whether a task with the estimated utilisation `util`
/// fits a CPU of capacity `src` but not one of capacity `dst`. "Doing so would
/// turn the task into a misfit on the destination, trading a cache-locality gain
/// for a capacity loss. If the task already does not fit its source CPU, the move
/// cannot make things worse, so let the LLC preference decide."
fn misfits(util: u64, src: u64, dst: u64) -> bool {
    !fits_capacity(util, dst) && fits_capacity(util, src)
}

/// `sd->cache_nice_tries` of a domain of several caches.
const CACHE_NICE_TRIES: u32 = 1;

/// Whether `failed` passes that found no place for a task that prefers a cache are
/// not yet enough to disregard the preference: `nr_balance_failed` below
/// `cache_nice_tries + 1`.
pub(crate) const fn insists(failed: u32) -> bool {
    failed <= CACHE_NICE_TRIES
}

/// The refusals of one task that were of no use to it, in its
/// [`crate::WakeCell`]: how many, on which CPU it waited, and the cycle of the
/// last one that counted.
struct Refusals {
    failed: u32,
    src: usize,
    at: u64,
}

impl Refusals {
    const COUNT_BITS: u32 = 2;
    const CPU_BITS: u32 = 10;
    /// The cycle is kept in units of so many bits: about a microsecond.
    const SHIFT: u32 = Self::COUNT_BITS + Self::CPU_BITS;
    const UNIT: u64 = 1 << Self::SHIFT;

    fn unpack(word: u64) -> Self {
        Self {
            failed: (word & ((1 << Self::COUNT_BITS) - 1)) as u32,
            src: (word >> Self::COUNT_BITS) as usize & (MAX_CPUS - 1),
            at: word & !(Self::UNIT - 1),
        }
    }

    fn pack(&self) -> u64 {
        (self.at & !(Self::UNIT - 1))
            | ((self.src as u64) << Self::COUNT_BITS)
            | u64::from(self.failed)
    }
}

const _: () = assert!(MAX_CPUS.is_power_of_two() && MAX_CPUS <= 1 << Refusals::CPU_BITS);

/// Whether the task whose refusals are in `word` may be refused once more, at
/// cycle `now` while it waits on `src`. One refusal counts per balance pass, which
/// are `interval` cycles apart (`sd->nr_balance_failed`). They are forgotten when
/// the task is on another CPU, and when there was nothing to refuse for a while:
/// then the task found a place or the other tasks of its CPU did.
///
/// Whether the task ran meanwhile does not matter: each of two busy tasks that
/// share a CPU does, every few milliseconds.
fn may_refuse(word: &AtomicU64, src: usize, now: u64, interval: u64) -> bool {
    let mut refusals = Refusals::unpack(word.load(Ordering::Relaxed));
    let passed = now.saturating_sub(refusals.at);
    if refusals.failed == 0 || refusals.src != src || passed > interval.saturating_mul(4) {
        refusals = Refusals {
            failed: 0,
            src,
            at: now,
        };
    } else if passed < interval {
        return true;
    }
    if !insists(refusals.failed) {
        return false;
    }
    refusals.failed += 1;
    refusals.at = now;
    word.store(refusals.pack(), Ordering::Relaxed);
    true
}

/// An idle CPU that looks for work on a CPU with another last-level cache.
pub(crate) struct Pull {
    src: usize,
    dst: usize,
    now: u64,
    /// `sched_asym`: `dst` is on an idle core that is ranked higher.
    packs: bool,
    usage: (Usage, Usage),
    /// The other CPUs of the cache of `src` that are idle, and those that will be
    /// soon, once a task needed them.
    beside: Cell<Option<(CpuMask, CpuMask)>>,
    /// The idle ones that may run the task that was refused.
    left_to: Cell<CpuMask>,
}

impl Pull {
    /// `None` when no preference can stand against a move from `src` to `dst`.
    /// Call it before a lock of `src` is taken.
    #[inline]
    pub(crate) fn between(src: usize, dst: usize) -> Option<Self> {
        if !active() || topology::current().share_llc(src, dst) {
            return None;
        }
        Self::between_caches(src, dst)
    }

    #[inline(never)]
    fn between_caches(src: usize, dst: usize) -> Option<Self> {
        let topology = topology::current();
        let now = narf_time::now_cycles();
        Some(Self {
            src,
            dst,
            now,
            packs: topology.asym_packing()
                && topology.asym_prefer(dst, src)
                && topology.is_core_idle(dst, &crate::cpu_sibling_idle),
            usage: Usage::of_both(topology, src, dst, now)?,
            beside: Cell::new(None),
            left_to: Cell::new(CpuMask::EMPTY),
        })
    }

    /// `migrate_degrades_llc`: whether the queued task `slot`, which the CPU that
    /// looks for work may otherwise take, stays with its cache. The caller holds
    /// the lock of the queue that `slot` is in.
    // Out of line: the masks this judges by must not inline into
    // the steal scans' frames on the frame gate's worst path.
    #[inline(never)]
    pub(crate) fn refuses(&self, slot: &crate::TaskSlot) -> bool {
        !matches!(slot.spec.class, SchedClass::Realtime | SchedClass::Deadline)
            && self.verdict(slot) == Verdict::Forbid
            && self.keeps(slot)
    }

    /// Whether `slot`, which should stay with its cache, may be kept there now
    /// ([`Self::holds`]). Not one with a core scheduling cookie: where that may run
    /// depends on what its siblings do (`task_has_sched_core`).
    fn keeps(&self, slot: &crate::TaskSlot) -> bool {
        slot.awake.core_cookie.load(Ordering::Relaxed) == 0
            && self.holds(
                slot.spec.affinity.allowed.mask(),
                &|cpus| self.suiting(cpus, slot),
                &slot.awake.cache_held,
            )
    }

    /// Whether a task may be kept: some other CPU of its cache is in `allowed`,
    /// is one of those that `suits` leaves, and is idle or has room, and
    /// [`may_refuse`] says so of `held`.
    ///
    /// The averages forbid the move while the cache as a whole has room. That is
    /// no use to a task that may not run where the room is.
    fn holds(
        &self,
        allowed: CpuMask,
        suits: &dyn Fn(CpuMask) -> CpuMask,
        held: &AtomicU64,
    ) -> bool {
        let (idle, roomy) = self.beside_src();
        let there = suits(idle & allowed);
        if (there.is_empty() && suits(roomy & allowed).is_empty())
            || !may_refuse(held, self.src, self.now, self.interval())
        {
            return false;
        }
        if !there.is_empty() {
            self.left_to.set(there);
        }
        true
    }

    /// `sd->min_interval` of the domain in which `src` and `dst` meet: a
    /// millisecond for each of its CPUs, in cycles.
    fn interval(&self) -> u64 {
        let topology = topology::current();
        let online = narf_lib::smp::online_bitmap();
        let node = topology.node_peers(self.src);
        let span = match node.contains(self.dst) {
            true => node & online,
            false => online,
        };
        narf_time::ns_to_cycles(span.count().max(1) as u64 * 1_000_000)
    }

    /// Those of `cpus` that could run `slot`, which has no cookie, and are not too
    /// small for it ([`misfits`]).
    fn suiting(&self, cpus: CpuMask, slot: &crate::TaskSlot) -> CpuMask {
        let cpus = core_sched::accepting(cpus, 0);
        if !topology::current().asym_capacity() {
            return cpus;
        }
        let util = util_est(slot);
        fitting(cpus, self.src, util, &|cpu| capacity_of(cpu, self.now))
    }

    fn verdict(&self, slot: &crate::TaskSlot) -> Verdict {
        let topology = topology::current();
        if topology.asym_capacity() {
            let capacity = |cpu: usize| capacity_of(cpu, self.now);
            if misfits(util_est(slot), capacity(self.src), capacity(self.dst)) {
                return Verdict::Forbid;
            }
        }
        // "Prioritize asym packing to idle core over cache awareness"
        if self.packs {
            return Verdict::Unrestricted;
        }
        let Some(task) = slot.awake.cputime.as_deref() else {
            return Verdict::Unrestricted;
        };
        let verdict = task.cache.with_group(|group| {
            let preferred = preferred_cache(topology, group, task.numa_preferred())?;
            Some(can_migrate_llc_task(
                topology,
                group,
                preferred,
                (self.src, self.dst),
                self.usage,
                || task.contribution().1,
            ))
        });
        verdict.flatten().unwrap_or(Verdict::Unrestricted)
    }

    /// The idle CPUs of the cache of `src`, and those that are busy for so little
    /// of the time that they will come for more work soon (`fits_llc_capacity` for
    /// one CPU). Read once.
    fn beside_src(&self) -> (CpuMask, CpuMask) {
        if let Some(beside) = self.beside.get() {
            return beside;
        }
        let topology = topology::current();
        let (mut idle, mut roomy) = (CpuMask::EMPTY, CpuMask::EMPTY);
        let cpus = isolation::balanced(topology.llc_span(self.src));
        for cpu in cpus.without(self.src).iter() {
            if crate::cpu_available_idle(cpu) {
                idle.set(cpu);
            } else if crate::cpu_schedulable(cpu)
                && Usage::of_cpu(cpu, self.now).fits(topology.smt_threads())
            {
                roomy.set(cpu);
            }
        }
        self.beside.set(Some((idle, roomy)));
        (idle, roomy)
    }

    /// `src` keeps its last runnable task, so no CPU is to be woken for it.
    pub(crate) fn forget_refused(&self) {
        self.left_to.set(CpuMask::EMPTY);
    }

    /// After the attempt, without a lock of `src`: wake an idle CPU for the task
    /// that was refused. The one that asks now may be the only one that was told
    /// of it, and those of the task's own cache sleep.
    #[inline(never)]
    pub(crate) fn hand_over(&self) {
        let there = self.left_to.get();
        if !there.is_empty() {
            crate::kick_idle_puller(self.src, there, 0);
        }
    }
}

/// `task_util_est` of a queued task.
fn util_est(slot: &crate::TaskSlot) -> u64 {
    (slot.awake.cputime.as_deref()).map_or(0, TaskCputime::util_est)
}

/// Those of `cpus` on which a task of `src` is no misfit, unless it is one on
/// `src` as well ([`misfits`]).
fn fitting(cpus: CpuMask, src: usize, util: u64, capacity_of: &dyn Fn(usize) -> u64) -> CpuMask {
    let own = capacity_of(src);
    cpus.iter()
        .filter(|&cpu| !misfits(util, own, capacity_of(cpu)))
        .collect()
}

/// Where the task that runs alone on `src` goes to be with its process:
/// `llc_balance` and `need_active_balance` with `migrate_llc_task`. Called from
/// the tick of `src`; `candidates` are the CPUs that the task may run on. A task
/// that needs a bigger CPU has to be dealt with before.
pub(crate) fn push_target(
    src: usize,
    candidates: CpuMask,
    now: u64,
    view: &CpuView<'_>,
) -> Option<usize> {
    if !active() {
        return None;
    }
    let mut target = None;
    crate::cputime::with_current_task(|task| target = push_task(task, src, candidates, now, view));
    target
}

#[inline(never)]
fn push_task(
    task: &TaskCputime,
    src: usize,
    candidates: CpuMask,
    now: u64,
    view: &CpuView<'_>,
) -> Option<usize> {
    let topology = topology::current();
    let push = task.cache.with_group(|group| {
        let preferred = preferred_cache(topology, group, task.numa_preferred())?;
        if topology.share_llc(src, preferred) {
            return None;
        }
        let util = match topology.asym_capacity() {
            true => task.util_est(),
            false => 0,
        };
        let capacity = |cpu: usize| capacity_of(cpu, now);
        let suits = |dst: usize| may_pull_alone(topology, (src, dst), util, &capacity, view);
        let candidates = topology.llc_span(preferred) & candidates;
        let dst = idle_dst(topology, src, preferred, candidates, view, &suits)?;
        let (from, to) = Usage::of_both(topology, src, dst, now)?;
        pushes(topology, group, dst, (from, to)).then_some(dst)
    });
    push.flatten()
}

/// The end of [`push_task`]: whether the caches are such that the task goes.
fn pushes(
    topology: &SchedTopology,
    group: &SchedCacheGroup,
    dst: usize,
    (from, to): (Usage, Usage),
) -> bool {
    if invalid_llc_nr(topology, group, llc_cpus(topology, dst))
        || exceed_llc_capacity(topology, group, dst)
    {
        group.set_preferred(None);
        return false;
    }
    can_migrate_llc(from, to, 0, true, topology.smt_threads()) == Verdict::Llc
}

/// The CPU of `candidates`, which share a cache with `preferred`, that comes for
/// the task of `src` (`should_we_balance`): an idle one on an idle core, else the
/// first idle one. Not one that `src` outranks, from where asym packing would
/// bring the task back (`sched_balance_find_src_rq`).
fn idle_dst(
    topology: &SchedTopology,
    src: usize,
    preferred: usize,
    candidates: CpuMask,
    view: &CpuView<'_>,
    suits: &dyn Fn(usize) -> bool,
) -> Option<usize> {
    let sibling_idle = |cpu: usize| !(view.present)(cpu) || (view.idle)(cpu);
    let ranked = topology.asym_packing() && topology.is_core_idle(src, &sibling_idle);
    let mut thread = None;
    for cpu in candidates.iter_wrap(preferred) {
        if !(view.idle)(cpu) || (ranked && topology.asym_prefer(src, cpu)) || !suits(cpu) {
            continue;
        }
        if topology.is_core_idle(cpu, &sibling_idle) {
            return Some(cpu);
        }
        thread.get_or_insert(cpu);
    }
    thread
}

/// The condition of `sched_balance_find_src_rq` for CPUs of unequal capacity
/// (`SD_ASYM_CPUCAPACITY`): `dst` takes the only task of `src` if it is noticeably
/// bigger ("don't pick a CPU that could eventually lead to active_balancing
/// high->low capacity"), if `src` is worth less because its core has another busy
/// thread, or if the two are the same and only their clusters differ. A task that
/// is too big for every CPU thus stays where it is, and does not go to and fro
/// between its cache and the balancing of misfits.
fn may_pull_alone(
    topology: &SchedTopology,
    (src, dst): (usize, usize),
    util: u64,
    capacity_of: &dyn Fn(usize) -> u64,
    view: &CpuView<'_>,
) -> bool {
    if !topology.asym_capacity() {
        return true;
    }
    let (own, there) = (capacity_of(src), capacity_of(dst));
    if misfits(util, own, there) {
        return false;
    }
    let sibling_idle = |cpu: usize| !(view.present)(cpu) || (view.idle)(cpu);
    !topology.unequal_between(src, dst)
        || (topology.smt_active() && !topology.is_core_idle(src, &sibling_idle))
        || (topology.cluster_active()
            && topology.actual_capacity(src) == topology.actual_capacity(dst))
        || capacity_greater(there, own)
}

#[cfg(feature = "kernel-test")]
#[path = "cache_aware_tests.rs"]
pub(crate) mod tests;
