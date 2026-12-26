// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - kernel/sched/fair.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/kernel/sched/fair.c
//   Original authors: Peter Zijlstra, Chen Yu, Tim Chen
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-24. account_mm_sched, __update_mm_sched,
// fraction_mm_sched, task_cache_work, update_avg_scale, invalid_llc_nr,
// fits_llc_nr, get_sched_cache_scale, get_pref_llc, can_migrate_llc,
// can_migrate_llc_task, task_misfits_asym_cpu, fits_llc_capacity and llc_balance
// are adapted from that file. The run time is sampled by the tick, the scan runs
// there as well, and the preference for a larger cache and the limits of a
// refusal are NARF's own.

//! Cache-aware scheduling (Linux `CONFIG_SCHED_CACHE`): the threads of one
//! process gather on one last-level cache while that cache has room for them.
//!
//! The tick notes on which CPUs each process ran, as a series that halves with
//! every epoch of 10 ms. Once per epoch one of its threads adds that up per
//! cache, and names the cache where the process ran most as the preferred one
//! ([`scan`]). Balancing then follows the preference: a thread that runs on
//! another cache moves to an idle core of the preferred one
//! ([`push_target`]), and an idle CPU of another cache leaves a waiting thread
//! to an idle CPU of its own ([`Pull`]). Both look at how busy the two caches
//! are first ([`can_migrate_llc`]), so a process spreads out when its cache is
//! full. Where NUMA balancing wants a thread on another node than that of the
//! preferred cache, the node wins ([`preferred_cache`]), and so does a CPU that
//! is big enough for it where another is not, or not smaller where none is
//! ([`fitting`]).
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
//! - The preference never makes a thread wait on one cache while others have the
//!   only idle CPUs. A CPU of another cache is refused only while one of the own
//!   cache is idle and may run the thread, which is then woken for it, and for
//!   at most 10 ms ([`may_hold`]). Linux refuses for as long as the averages say
//!   so.
//! - The preference takes no thread to a smaller CPU that it does not fit, also
//!   when it does not fit its own either ([`fitting`]). Linux lets the
//!   preference decide then; the balancing of misfits would bring the thread
//!   back to a bigger CPU, and so on in turns.
//! - LINUX-GAP: `exceed_llc_capacity` drops the preference when NUMA balancing
//!   found more pages in use than the cache holds. NARF's sampler counts one
//!   page where Linux counts a window of them, so its sum is no size, and the
//!   check is left out, as in Linux without NUMA balancing.

use core::cell::Cell;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use narf_lib::cpumask::CpuMask;
use narf_lib::percpu::MAX_CPUS;
use narf_memory::sched_cache::SchedCacheGroup;
use narf_memory::AddressSpace;

use crate::affinity::CpuId;
use crate::cpu_capacity::{capacity_greater, capacity_of, fits_capacity};
use crate::cputime::TaskCputime;
use crate::priority::SchedClass;
use crate::topology::{self, ActivePush, CpuView, SchedTopology};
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

/// `llc_aggr_tolerance`: how many more running threads than its cores a cache
/// may gather, 1 for none and 100 for any number.
static AGGR_TOLERANCE: Tunable = Tunable::new("aggr_tolerance", 1);
/// `llc_epoch_period`, in jiffies.
static EPOCH_PERIOD: Tunable = Tunable::new("epoch_period", narf_time::timer::HZ as u32 / 100);
/// `llc_epoch_affinity_timeout`: epochs after which a CPU, or a process that
/// slept, is forgotten.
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

/// Linux `mm_init_sched`, for a process that is about to get another thread.
/// Costs a machine with one last-level cache one load.
pub fn prepare(space: &AddressSpace) {
    if topology::current().several_llcs() {
        space.init_sched_cache_group(narf_lib::smp::cpu_id_bound());
    }
}

// ── Where a process ran ──────────────────────────────────────────────────────

const NSEC_PER_JIFFY: u64 = 1_000_000_000 / narf_time::timer::HZ;
/// `NICE_0_LOAD`, the occupancy of a CPU that runs nothing but one process.
const FULL: u64 = 1024;
/// The most run time that one tick accounts. The time since the last tick may
/// have been idle.
const MAX_SAMPLE_NS: u64 = 4 * NSEC_PER_JIFFY;

/// The epoch at `ns`, and no period of 0 (`max(llc_epoch_period, 1)`).
fn epoch_at(ns: u64) -> u64 {
    ns / epoch_ns()
}

fn epoch_ns() -> u64 {
    u64::from(EPOCH_PERIOD.get().max(1)) * NSEC_PER_JIFFY
}

/// `rq->cpu_runtime` and `rq->cpu_epoch`: what a CPU ran of all processes. Only
/// that CPU writes them, in its tick.
#[repr(align(64))]
struct CpuTime {
    runtime: AtomicU64,
    epoch: AtomicU64,
    /// The cycle of the last tick.
    ticked: AtomicU64,
}

impl CpuTime {
    const fn new() -> Self {
        Self {
            runtime: AtomicU64::new(0),
            epoch: AtomicU64::new(0),
            ticked: AtomicU64::new(0),
        }
    }
}

static CPU_TIME: [CpuTime; MAX_CPUS] = [const { CpuTime::new() }; MAX_CPUS];

/// `__shr_u64` over the epochs from `then` to `epoch`. A longer period moves
/// the epoch back; nothing from before counts then.
fn decayed(runtime: u64, then: u64, epoch: u64) -> u64 {
    let epochs = epoch.checked_sub(then).unwrap_or(u64::MAX);
    match u32::try_from(epochs) {
        Ok(epochs) => runtime.checked_shr(epochs).unwrap_or(0),
        Err(_) => 0,
    }
}

/// `__update_mm_sched`, and the time a process ran in this epoch.
fn add_runtime(runtime: &AtomicU64, last: &AtomicU64, epoch: u64, ns: u64) {
    let old = decayed(
        runtime.load(Ordering::Relaxed),
        last.load(Ordering::Relaxed),
        epoch,
    );
    runtime.store(old.saturating_add(ns), Ordering::Relaxed);
    last.store(epoch, Ordering::Relaxed);
}

/// `account_mm_sched` for one tick of `cpu`.
fn note_run(group: &SchedCacheGroup, cpu: usize, epoch: u64, ns: u64) {
    let Some(time) = group.pcpu.get(cpu) else {
        return;
    };
    add_runtime(&time.runtime, &time.epoch, epoch, ns);
    if !group.visited.contains(cpu, Ordering::Relaxed) {
        group.visited.set(cpu, Ordering::Relaxed);
    }
}

/// `fraction_mm_sched`: how much of `cpu` the process had, `total` being all
/// that the CPU ran. A CPU that it left long ago is no longer looked at.
fn occupancy(group: &SchedCacheGroup, cpu: usize, total: &CpuTime, epoch: u64) -> u64 {
    let Some(time) = group.pcpu.get(cpu) else {
        return 0;
    };
    let then = time.epoch.load(Ordering::Relaxed);
    if epoch.saturating_sub(then) > u64::from(EPOCH_AFFINITY_TIMEOUT.get()) {
        group.visited.clear(cpu, Ordering::Relaxed);
        return 0;
    }
    let ran = decayed(time.runtime.load(Ordering::Relaxed), then, epoch);
    let all = decayed(
        total.runtime.load(Ordering::Relaxed),
        total.epoch.load(Ordering::Relaxed),
        epoch,
    );
    FULL.saturating_mul(ran) / all.saturating_add(1)
}

// ── The preferred cache ──────────────────────────────────────────────────────

/// `invalid_llc_nr`: a process with one thread has nothing to gather, and one
/// that runs more threads at once than the cache of `cpu` has cores is better
/// off spread out.
fn threads_do_not_fit(
    topology: &SchedTopology,
    group: &SchedCacheGroup,
    threads: u32,
    cpu: usize,
) -> bool {
    if threads <= 1 {
        return true;
    }
    // `get_sched_cache_scale(1)`.
    let scale = match AGGR_TOLERANCE.get() {
        100.. => return false,
        tolerance => u64::from(tolerance),
    };
    let running = group.nr_running_avg.load(Ordering::Relaxed);
    let running = running.saturating_mul(u64::from(topology.smt_threads()));
    let cpus = topology.llc_span(cpu).count() as u64;
    // `fits_llc_nr`: below about 80%.
    running.saturating_mul(5) >= scale * cpus * 4
}

/// What [`scan`] looks at.
struct Look<'a> {
    topology: &'a SchedTopology,
    group: &'a SchedCacheGroup,
    /// Tasks that share the address space.
    threads: u32,
    /// The CPU that looks.
    cpu: usize,
    epoch: u64,
    /// The CPUs that have a scheduling domain.
    online: CpuMask,
    totals: &'a [CpuTime],
    /// Whether a CPU runs a thread of the process now.
    runs: &'a dyn Fn(usize) -> bool,
    /// The resident memory in bytes, if the size of a cache matters.
    footprint: Option<u64>,
}

/// `task_cache_work`: name the cache on which the process ran most, and count
/// the threads that run now. Looks at each CPU that the process visited lately
/// once.
fn scan(look: &Look<'_>) {
    let (topology, group) = (look.topology, look.group);
    if threads_do_not_fit(topology, group, look.threads, look.cpu) {
        group.set_preferred(None);
        // Linux returns without a new average, so a process that once ran too
        // many threads is never looked at again. Here it is when they are fewer.
        let running = group.visited.load(Ordering::Relaxed) & look.online;
        let running = running.iter().filter(|&cpu| (look.runs)(cpu)).count();
        note_running(topology, group, look.cpu, running as u64);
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
        for cpu in (span & cpus).iter() {
            let share = occupancy(group, cpu, &look.totals[cpu], look.epoch);
            sum += share;
            if share > most.0 {
                most = (share, cpu);
            }
            running += u64::from((look.runs)(cpu));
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
        Some((occupancy, cpu)) if occupancy > 2 * current => Some(cpu),
        _ => preferred,
    };
    let chosen = chosen.map(|cpu| match look.footprint {
        Some(footprint) => larger_cache(look, cpu, footprint),
        None => cpu,
    });
    group.set_preferred(chosen);
    note_running(topology, group, look.cpu, running);
}

/// `update_avg_scale(&grp->nr_running_avg, nr_running)`.
fn note_running(topology: &SchedTopology, group: &SchedCacheGroup, cpu: usize, running: u64) {
    let divisor = (topology.llc_span(cpu).count() as i64 >> 2).clamp(2, 8);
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
/// idle cores and is at most about half busy ([`can_migrate_llc`]). On AMD
/// parts with extra L3 on one die `amd_x3d_mode` ranks the cores, so
/// "frequency" keeps this from naming the die with the larger cache.
fn larger_cache(look: &Look<'_>, cpu: usize, footprint: u64) -> usize {
    let topology = look.topology;
    let own = topology.llc_bytes(cpu);
    if own == 0 || footprint <= own {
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
            || threads_do_not_fit(topology, look.group, look.threads, at)
        {
            continue;
        }
        best = at;
    }
    best
}

/// `account_mm_sched` and `task_tick_cache`, in the tick of `cpu` at cycle
/// `now`: note the run time of the process that runs here, and once per epoch
/// look where it should run.
///
/// A machine with one last-level cache pays one load. Otherwise this touches
/// lines of this CPU only, except for the one scan per process and epoch.
pub(crate) fn tick(cpu: usize, now: u64) {
    if !active() {
        return;
    }
    let state = &CPU_TIME[cpu];
    let last = state.ticked.swap(now, Ordering::Relaxed);
    // "fair_sched_class" only.
    let class = crate::CURRENT_SCHED[cpu].class_rank.load(Ordering::Relaxed);
    if matches!(
        SchedClass::from_rank(class),
        SchedClass::Realtime | SchedClass::Deadline
    ) {
        return;
    }
    // The tick cannot have interrupted a holder on this CPU: the lock masks
    // interrupts. A kernel task has no address space here (`PF_KTHREAD`).
    let Some(slot) = crate::ACTIVE_USER_AS[cpu].slot.try_lock() else {
        return;
    };
    let Some(space) = slot.as_ref() else {
        return;
    };
    let ns = narf_time::cycles_to_ns(now.saturating_sub(last)).min(MAX_SAMPLE_NS);
    let epoch = epoch_at(narf_time::cycles_to_ns(now));
    add_runtime(&state.runtime, &state.epoch, epoch, ns);
    let Some(group) = space.sched_cache_group() else {
        return;
    };
    note_run(group, cpu, epoch, ns);
    let topology = topology::current();
    let threads = space.scheduler_user_tasks();
    let scanned = group.epoch.load(Ordering::Relaxed);
    // "If this process hasn't hit task_cache_work() for a while invalidate its
    // preferred state."
    if epoch.saturating_sub(scanned) > u64::from(EPOCH_AFFINITY_TIMEOUT.get())
        || threads_do_not_fit(topology, group, threads, cpu)
    {
        group.set_preferred(None);
    }
    // "elect a single scanner per epoch". Another CPU may already be in the
    // next one.
    if scanned == epoch || scanned == epoch + 1 {
        return;
    }
    let elected =
        group
            .epoch
            .compare_exchange(scanned, epoch, Ordering::Relaxed, Ordering::Relaxed);
    if elected.is_err() {
        return;
    }
    let identity = space.identity();
    let sizes = topology.llc_sizes_differ() && tunables::llc_size_bias_pct() != 0;
    if let Some(bytes) = sizes.then(|| space.try_resident_bytes()).flatten() {
        group.footprint.store(bytes, Ordering::Relaxed);
    }
    scan(&Look {
        topology,
        group,
        threads,
        cpu,
        epoch,
        online: isolation::balanced(narf_lib::smp::online_bitmap()),
        totals: &CPU_TIME,
        runs: &|at| {
            crate::active_user_as_identity(at) == identity
                && crate::cpu_running_task(CpuId(at as u32))
        },
        // While someone holds the locks, what it was before.
        footprint: sizes.then(|| group.footprint.load(Ordering::Relaxed)),
    });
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
    /// Of the caches of `src` and `dst` at cycle `now`; `None` while one is not
    /// known. Each cache has a sum that its CPUs bring up to date. One whose
    /// CPUs have all gone idle has nobody to do that, so an overdue sum is made
    /// anew here. Call it without a lock of a run queue.
    fn of_both(topology: &SchedTopology, src: usize, dst: usize, now: u64) -> Option<(Self, Self)> {
        let of = |cpu: usize| {
            crate::refresh_idle_scan(cpu, now);
            let (util, capacity) = topology.llc_stats(cpu)?;
            Some(Self { util, capacity })
        };
        Some((of(src)?, of(dst)?))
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

/// `can_migrate_llc_task` for a task of `group` that suits the cache of
/// `preferred`. `usage` tells how busy the caches of `src` and `dst` are, and
/// `task` the utilisation of the task.
fn can_migrate_task(
    topology: &SchedTopology,
    group: &SchedCacheGroup,
    threads: u32,
    preferred: usize,
    (src, dst): (usize, usize),
    (from, to): (Usage, Usage),
    task: impl FnOnce() -> u64,
) -> Verdict {
    if topology.share_llc(src, dst) {
        return Verdict::Unrestricted;
    }
    // "Prioritize asym packing to idle core over cache awareness"
    if topology.asym_packing() && topology.asym_prefer(dst, src) {
        return Verdict::Unrestricted;
    }
    if threads_do_not_fit(topology, group, threads, dst) {
        group.set_preferred(None);
        return Verdict::Unrestricted;
    }
    let to_preferred = topology.share_llc(dst, preferred);
    if !to_preferred && !topology.share_llc(src, preferred) {
        return Verdict::Unrestricted;
    }
    can_migrate_llc(from, to, task(), to_preferred, topology.smt_threads())
}

/// `task_misfits_asym_cpu`: those of `cpus` that are big enough for a task of
/// `src` with the estimated utilisation `util`. "Doing so would turn the task
/// into a misfit on the destination, trading a cache-locality gain for a
/// capacity loss."
///
/// Of a task that does not fit `src` either, those that are not smaller than
/// `src` (`capacity_greater`). Linux takes them all, because "the move cannot
/// make things worse". On a smaller CPU it does, and the next pass for a misfit
/// ([`SchedTopology::misfit_target`]) would undo it.
fn fitting(cpus: CpuMask, src: usize, util: u64, capacity_of: &dyn Fn(usize) -> u64) -> CpuMask {
    let own = capacity_of(src);
    let fits_own = fits_capacity(util, own);
    let suits = |cpu: usize| {
        let capacity = capacity_of(cpu);
        if fits_own {
            fits_capacity(util, capacity)
        } else {
            !capacity_greater(own, capacity)
        }
    };
    cpus.iter().filter(|&cpu| suits(cpu)).collect()
}

/// How long idle CPUs of other caches are kept from a task that an idle CPU of
/// its own cache could run.
const HOLD_NS: u64 = 10_000_000;
/// How many times that long passes before they are kept from it again.
const HOLD_PAUSE: u64 = 8;

/// Whether the task whose [`crate::WakeCell`] has `held` may be held at cycle
/// `now`: for [`HOLD_NS`] from the first time, and again later.
///
/// Not measured from when the task began to wait. A CPU that two busy tasks
/// share dispatches each of them every few milliseconds, and neither would ever
/// have waited for long.
fn may_hold(held: &AtomicU64, now: u64) -> bool {
    let since = held.load(Ordering::Relaxed);
    let passed = narf_time::cycles_to_ns(now.saturating_sub(since));
    if since == 0 || passed >= HOLD_NS * HOLD_PAUSE {
        held.store(now.max(1), Ordering::Relaxed);
        return true;
    }
    passed < HOLD_NS
}

/// An idle CPU that looks for work on a CPU with another last-level cache.
pub(crate) struct Pull {
    src: usize,
    dst: usize,
    now: u64,
    usage: (Usage, Usage),
    /// The other idle CPUs of the cache of `src`, once a task needed them.
    idle: Cell<Option<CpuMask>>,
    /// Those of them that may run the task that was refused.
    left_to: Cell<CpuMask>,
    /// That task's `core_sched` cookie.
    left_cookie: Cell<u64>,
}

impl Pull {
    /// `None` when no preference can stand against a move from `src` to `dst`.
    /// Call it before a lock of `src` is taken.
    #[inline]
    pub(crate) fn between(src: usize, dst: usize) -> Option<Self> {
        if !active() || topology::current().share_llc(src, dst) {
            return None;
        }
        let now = narf_time::now_cycles();
        Some(Self {
            src,
            dst,
            now,
            usage: Usage::of_both(topology::current(), src, dst, now)?,
            idle: Cell::new(None),
            left_to: Cell::new(CpuMask::EMPTY),
            left_cookie: Cell::new(0),
        })
    }

    /// `migrate_degrades_llc`: whether the queued task `slot`, which the CPU that
    /// looks for work may otherwise take, stays with its cache. The caller holds
    /// the lock of the queue that `slot` is in.
    ///
    /// Only while another CPU of that cache is idle, big enough for the task and
    /// allowed to run it, by the cookie of its core too, and not for long
    /// ([`may_hold`]): no task waits on one cache while only CPUs of others are
    /// idle. Linux lets such a task wait until the averages of the two caches
    /// have moved, since a refusal does not count as a failure there
    /// (`LBF_LLC_PINNED`).
    pub(crate) fn refuses(&self, slot: &crate::TaskSlot) -> bool {
        !matches!(slot.spec.class, SchedClass::Realtime | SchedClass::Deadline)
            && self.verdict(slot) == Verdict::Forbid
            && self.keeps(slot)
    }

    /// [`Self::holds`] for `slot`, and what [`Self::hand_over`] needs of it.
    fn keeps(&self, slot: &crate::TaskSlot) -> bool {
        let cookie = slot.awake.core_cookie.load(Ordering::Relaxed);
        let kept = self.holds(
            slot.spec.affinity.allowed.mask(),
            |cpus| self.big_enough(core_sched::accepting(cpus, cookie), slot),
            &slot.awake.cache_held,
        );
        if kept {
            self.left_cookie.set(cookie);
        }
        kept
    }

    /// Whether a task that should stay with its cache may be kept there now: an
    /// idle CPU of `allowed` that is `big_enough` for it could run it, and
    /// [`may_hold`] says so of `held`.
    fn holds(
        &self,
        allowed: CpuMask,
        big_enough: impl FnOnce(CpuMask) -> CpuMask,
        held: &AtomicU64,
    ) -> bool {
        let there = big_enough(self.idle_beside_src() & allowed);
        if there.is_empty() || !may_hold(held, self.now) {
            return false;
        }
        self.left_to.set(there);
        true
    }

    /// Those of `cpus` to which `slot` may go for its cache ([`fitting`]).
    fn big_enough(&self, cpus: CpuMask, slot: &crate::TaskSlot) -> CpuMask {
        if !topology::current().asym_capacity() {
            return cpus;
        }
        let util = slot
            .awake
            .cputime
            .as_deref()
            .map_or(0, TaskCputime::util_est);
        fitting(cpus, self.src, util, &|cpu| capacity_of(cpu, self.now))
    }

    fn verdict(&self, slot: &crate::TaskSlot) -> Verdict {
        if self.big_enough(CpuMask::single(self.dst), slot).is_empty() {
            return Verdict::Forbid;
        }
        let time = slot.awake.cputime.as_deref();
        let verdict = slot.awake.mm.with(|space| {
            let group = space.sched_cache_group()?;
            let topology = topology::current();
            let node = time.and_then(|time| time.numa_preferred());
            let preferred = preferred_cache(topology, group, node)?;
            Some(can_migrate_task(
                topology,
                group,
                space.scheduler_user_tasks(),
                preferred,
                (self.src, self.dst),
                self.usage,
                || time.map_or(0, |time| time.contribution().1),
            ))
        });
        verdict.flatten().unwrap_or(Verdict::Unrestricted)
    }

    /// The idle CPUs of the cache of `src`, read once.
    fn idle_beside_src(&self) -> CpuMask {
        let idle = self.idle.get().unwrap_or_else(|| {
            let cpus = isolation::balanced(topology::current().llc_span(self.src));
            let cpus = cpus.without(self.src);
            cpus.iter()
                .filter(|&cpu| crate::cpu_available_idle(cpu))
                .collect()
        });
        self.idle.set(Some(idle));
        idle
    }

    /// `src` keeps its last runnable task, so no CPU is to be woken for it.
    pub(crate) fn forget_refused(&self) {
        self.left_to.set(CpuMask::EMPTY);
    }

    /// After the attempt, without a lock of `src`: wake an idle CPU for the task
    /// that was refused. The one that asks now may be the only one that was told
    /// of it, and those of the task's own cache sleep.
    pub(crate) fn hand_over(&self) {
        let there = self.left_to.get();
        if !there.is_empty() {
            crate::kick_idle_puller(self.src, there, self.left_cookie.get());
        }
    }
}

/// Where the task that runs alone on `src` goes to be with its process:
/// `llc_balance` and `need_active_balance` with `migrate_llc_task`. Called from
/// the tick of `src`; `candidates` are the CPUs that the task may run on.
pub(crate) fn push_target(
    src: usize,
    candidates: CpuMask,
    now: u64,
    view: &CpuView<'_>,
) -> Option<ActivePush> {
    if !active() {
        return None;
    }
    let topology = topology::current();
    let unequal = topology.asym_capacity();
    // `None` where the tick interrupted no task: there is nothing to move then,
    // and what is not known of a task must not pass for a small one.
    let mut seen = None;
    crate::cputime::with_current_task(|task| {
        let util = if unequal { task.util_est() } else { 0 };
        seen = Some((task.numa_preferred(), util));
    });
    let (node, util) = seen?;
    let slot = crate::ACTIVE_USER_AS[src].slot.try_lock()?;
    let space = slot.as_ref()?;
    let group = space.sched_cache_group()?;
    let preferred = preferred_cache(topology, group, node)?;
    let threads = space.scheduler_user_tasks();
    let mut candidates = candidates & topology.llc_span(preferred);
    if unequal {
        candidates = fitting(candidates, src, util, &|cpu| capacity_of(cpu, now));
    }
    push_to_preferred(
        topology,
        group,
        threads,
        (src, preferred),
        candidates,
        view,
        |dst| Usage::of_both(topology, src, dst, now),
    )
}

/// [`push_target`] from `src` to the cache of `preferred`.
fn push_to_preferred(
    topology: &SchedTopology,
    group: &SchedCacheGroup,
    threads: u32,
    (src, preferred): (usize, usize),
    candidates: CpuMask,
    view: &CpuView<'_>,
    usage: impl FnOnce(usize) -> Option<(Usage, Usage)>,
) -> Option<ActivePush> {
    if topology.share_llc(src, preferred) {
        return None;
    }
    let sibling_idle = |cpu: usize| !(view.present)(cpu) || (view.idle)(cpu);
    // Asym packing would bring the task back from a core that is ranked lower.
    let outranked = |cpu: usize| topology.asym_packing() && topology.asym_prefer(src, cpu);
    let there = topology.llc_span(preferred) & candidates;
    let dst = there.iter_wrap(preferred).find(|&cpu| {
        (view.idle)(cpu) && !outranked(cpu) && topology.is_core_idle(cpu, &sibling_idle)
    })?;
    if threads_do_not_fit(topology, group, threads, dst) {
        group.set_preferred(None);
        return None;
    }
    let (from, to) = usage(dst)?;
    let verdict = can_migrate_llc(from, to, 0, true, topology.smt_threads());
    (verdict == Verdict::Llc).then_some(ActivePush {
        dst,
        immediate: true,
    })
}

#[cfg(feature = "kernel-test")]
#[path = "cache_aware_tests.rs"]
pub(crate) mod tests;
