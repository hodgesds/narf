// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `sched_policy=boost`: EEVDF that favours tasks which use little CPU.
//!
//! Each task has two running averages of the share of time that it is on a
//! CPU ([`crate::pelt::Share`]): a *fast* one that halves every 8 ms and a
//! *slow* one that halves every 128 ms. They rise while it runs, fall while it
//! sleeps, and stand still while it waits for a CPU. If waiting counted as
//! sleeping, every task in a long queue would look light.
//!
//! - **Earning:** a slow average below 1/4, 1/8 or 1/16 gives boost level 1, 2
//!   or 3.
//! - **Losing:** a boosted task is judged on the fast average instead, with
//!   limits twice as high. At 1/2 the boost ends, and the slow average is
//!   raised to match, so that the task has to earn it again.
//!
//! A boosted task interrupts a runner of a lower level when it wakes, and is
//! picked first, highest level first, as long as it is at most one base slice
//! ahead of its fair share ([`reach`]). Its slice halves with each level. The time it runs
//! that way is charged to its virtual runtime at 1/4, 1/16 or 1/64.
//!
//! All of that is paid for by a credit per CPU: the time of boosted runs, which
//! the time of other runs refills. Once it is spent, the policy is EEVDF. So
//! boosted tasks get at most about half of a CPU that others want this way.
//!
//! The policy watches saturation in two places:
//!
//! - **Slices** follow the CPU's own queue ([`CpuBoost::follow_queue`]): a time
//!   to serve everyone once, divided by the number of runnable tasks.
//! - **The credit** refills four times slower while the whole system has more
//!   than about three runnable tasks per CPU ([`sample_load`]).
//!
//! Nice, `cpu.weight` and `cpu.max` keep their meaning: the discount applies on
//! top of the task's weight, and quotas count real time. Only user tasks of the
//! default class are boosted, and not those with nice above 0, `SCHED_BATCH`,
//! or in a `cpu.idle` group ([`level`]).
//!
//! The numbers above are defaults. [`tunables`] has them, with their ranges, and
//! `/sys/kernel/debug/sched/boost/` changes them.

use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicU8, Ordering};

use crate::affinity::CpuId;
use crate::eevdf::{self, calc_delta_fair, d_eff, v_queued, EevdfScheduler};
use crate::pelt::Share;
use crate::policy::{
    CpuSchedContext, CpuState, CpuStateChange, DispatchReason, RunQueue, SchedRow, Scheduler,
    TaskHandle, TaskRuntime, WakePreemption,
};
use crate::priority::SchedClass;
use crate::SchedTopology;
use tunables::{
    CREDIT_NS, DISCOUNT_SHIFT, FAST_HALF_LIFE_NS, LIGHT_PCT, MIN_SLICE_NS, REFILL_PCT, ROUND_NS,
    SATURATED_EXIT_PCT, SATURATED_LOAD_PCT, SATURATED_REFILL_PCT, SLOW_HALF_LIFE_NS,
};

pub(crate) mod tunables;

/// The highest boost level; 0 is none.
const MAX_LEVEL: u32 = 3;
/// How far under a whole number of ticks a slice is set. One that is exactly as
/// long as a tick ends at the second tick.
const TICK_MARGIN_NS: u64 = narf_time::TICK_NSEC / 8;

/// How often the load of the system is sampled. The average of the samples
/// halves every two of them.
const SAMPLE_NS: u64 = 8_000_000;
/// The square root of a half, of 256.
const SAMPLE_DECAY: u64 = 181;
/// The half-life of [`Share`], which [`TaskBoost::advance`] scales to others.
const SHARE_HALF_LIFE_NS: u64 = 32_000_000;

/// The boost state of a task, in its wake cell. Only the CPU that owns the task
/// writes it.
pub(crate) struct TaskBoost {
    fast: AtomicU64,
    slow: AtomicU64,
    level: AtomicU8,
    /// The level that the executor dispatched the task at.
    dispatched: AtomicU8,
    /// Since when it runs, in cycles, or 0.
    on_since: AtomicU64,
    /// Since when it does not, or 0 if that is no sleep or counted already.
    off_since: AtomicU64,
}

impl TaskBoost {
    /// A new task has no boost, and has to earn one.
    pub(crate) fn new() -> Self {
        let share = Share::of(light_limit()).pack();
        Self {
            fast: AtomicU64::new(share),
            slow: AtomicU64::new(share),
            level: AtomicU8::new(0),
            dispatched: AtomicU8::new(0),
            on_since: AtomicU64::new(0),
            off_since: AtomicU64::new(0),
        }
    }

    /// A task that `parent` starts counts as at least as heavy, so that a build
    /// cannot earn boosts by forking.
    pub(crate) fn inherit(&self, parent: &TaskBoost) {
        let share = Share::of(parent.slow().get().max(light_limit())).pack();
        self.fast.store(share, Ordering::Relaxed);
        self.slow.store(share, Ordering::Relaxed);
    }

    fn fast(&self) -> Share {
        Share::unpack(self.fast.load(Ordering::Relaxed))
    }

    fn slow(&self) -> Share {
        Share::unpack(self.slow.load(Ordering::Relaxed))
    }

    /// The task starts or goes on running on `cpu` at cycle `now`. Every way to
    /// switch to it reports this, a direct handoff included, and
    /// [`Self::depart`] the end, so sleeps are seen that no run queue sees.
    #[inline]
    pub(crate) fn arrive(&self, cpu: usize, now: u64) {
        if !active(cpu) {
            return;
        }
        self.off_since.store(0, Ordering::Relaxed);
        // A new slice does not end the run.
        if self.on_since.load(Ordering::Relaxed) == 0 {
            self.on_since.store(now, Ordering::Relaxed);
        }
    }

    /// The task stops running at cycle `now`, because it blocks or because
    /// another one is to run.
    #[inline]
    pub(crate) fn depart(&self, now: u64) {
        let since = self.on_since.load(Ordering::Relaxed);
        if since == 0 {
            return;
        }
        self.on_since.store(0, Ordering::Relaxed);
        self.off_since.store(now, Ordering::Relaxed);
        self.ran(now.saturating_sub(since));
    }

    /// The task became runnable at cycle `woken`. If it slept until then, that
    /// counts now. What follows is a wait for the CPU, which does not.
    #[inline]
    pub(crate) fn end_sleep(&self, woken: u64) {
        let since = self.off_since.load(Ordering::Relaxed);
        if since != 0 {
            self.off_since.store(0, Ordering::Relaxed);
            self.slept(woken.saturating_sub(since));
        }
    }

    pub(crate) fn dispatched_level(&self) -> u8 {
        self.dispatched.load(Ordering::Relaxed)
    }

    /// The task ran for `cycles`.
    fn ran(&self, cycles: u64) {
        self.advance(cycles, true);
    }

    /// The task slept for `cycles`.
    fn slept(&self, cycles: u64) {
        self.advance(cycles, false);
    }

    /// [`Share`] has one half-life. Another one is that, with the time as much
    /// faster or slower.
    fn advance(&self, cycles: u64, running: bool) {
        if cycles == 0 {
            return;
        }
        let ns = narf_time::cycles_to_ns(cycles);
        let (mut fast, mut slow) = (self.fast(), self.slow());
        let scaled = ns.saturating_mul(SHARE_HALF_LIFE_NS);
        fast.advance(scaled / u64::from(FAST_HALF_LIFE_NS.get()), running);
        slow.advance(scaled / u64::from(SLOW_HALF_LIFE_NS.get()), running);
        let level = Self::judge(self.level.load(Ordering::Relaxed), fast, &mut slow);
        self.fast.store(fast.pack(), Ordering::Relaxed);
        self.slow.store(slow.pack(), Ordering::Relaxed);
        self.level.store(level, Ordering::Relaxed);
    }

    /// The level that a task at `level` has now. A boost is earned on the slow
    /// average and lost on the fast one: it ends once a light task has run for
    /// about 8 ms, and takes sleeps of 128 ms or more to come back.
    fn judge(level: u8, fast: Share, slow: &mut Share) -> u8 {
        let limit = light_limit();
        // Below the limit, a half of it, or a quarter.
        let earned = |share: u32| {
            (1..=MAX_LEVEL)
                .rev()
                .find(|level| share < limit >> (level - 1))
                .unwrap_or(0) as u8
        };
        if level > 0 {
            let level = earned(fast.get() / 2);
            if level == 0 && slow.get() < fast.get() {
                *slow = Share::of(fast.get());
            }
            level
        } else if fast.get() < 2 * limit {
            earned(slow.get())
        } else {
            0
        }
    }
}

/// What the policy keeps per CPU. Its own CPU writes all of it, but for the
/// installation of the policy, which sets the start values.
#[repr(align(64))]
struct CpuBoost {
    /// How many instances of the policy are attached to this CPU: two for a
    /// moment when one replaces another.
    attached: AtomicU32,
    /// Boosted time left, in cycles. Negative when a run took more than was
    /// left.
    credit: AtomicI64,
    /// The slice that this CPU's queue leaves each task, in cycles; 0 before
    /// the first pick.
    slice: AtomicU64,
    /// The slice of the task that is running now, in cycles.
    dispatched: AtomicU64,
}

static CPUS: [CpuBoost; narf_lib::percpu::MAX_CPUS] = [const {
    CpuBoost {
        attached: AtomicU32::new(0),
        credit: AtomicI64::new(0),
        slice: AtomicU64::new(0),
        dispatched: AtomicU64::new(0),
    }
}; narf_lib::percpu::MAX_CPUS];

/// The slow average below which a task gets level 1.
fn light_limit() -> u32 {
    Share::FULL * LIGHT_PCT.get() / 100
}

/// The most credit that a CPU can have, in cycles.
fn credit_cap() -> i64 {
    let cap = narf_time::ns_to_cycles(u64::from(CREDIT_NS.get()));
    i64::try_from(cap).unwrap_or(i64::MAX)
}

impl CpuBoost {
    fn has_credit(&self) -> bool {
        self.credit.load(Ordering::Relaxed) > 0
    }

    fn fill_credit(&self) {
        self.credit.store(credit_cap(), Ordering::Relaxed);
    }

    /// Set the slice for `runnable` tasks on this CPU: [`ROUND_NS`] shared out,
    /// between [`MIN_SLICE_NS`] and the base slice.
    fn follow_queue(&self, runnable: usize) {
        let ns = queue_slice_ns(crate::tunables::base_slice_ns(), runnable);
        self.slice
            .store(narf_time::ns_to_cycles(ns).max(1), Ordering::Relaxed);
    }
}

fn queue_slice_ns(base: u64, runnable: usize) -> u64 {
    let share = u64::from(ROUND_NS.get()) / (runnable as u64).max(1);
    let shortest = u64::from(MIN_SLICE_NS.get());
    if share >= base {
        return base;
    }
    let slice = if cfg!(feature = "hrtick") {
        share.max(shortest)
    } else {
        let ticks = (share + TICK_MARGIN_NS) / narf_time::TICK_NSEC;
        ticks.max(shortest.div_ceil(narf_time::TICK_NSEC)) * narf_time::TICK_NSEC - TICK_MARGIN_NS
    };
    slice.min(base)
}

/// Whether the boost policy schedules `cpu`.
#[inline]
pub(crate) fn active(cpu: usize) -> bool {
    CPUS.get(cpu)
        .is_some_and(|state| state.attached.load(Ordering::Relaxed) != 0)
}

/// The boost level of `slot` under the policy of this CPU.
#[inline]
pub(crate) fn level(slot: &crate::TaskSlot) -> u8 {
    if !active(narf_lib::percpu::current_cpu()) {
        return 0;
    }
    let may = slot.user_scheduling.is_some()
        && slot.spec.class == SchedClass::Default
        && slot.spec.priority.raw() <= 0
        && !slot.spec.cgroup.idle
        && !crate::user_policy::is_batch(slot);
    if may {
        slot.awake.boost.level.load(Ordering::Relaxed)
    } else {
        0
    }
}

/// The slice of a user task that has not set its own, in cycles.
#[inline]
pub(crate) fn slice_cycles(slot: &crate::TaskSlot) -> u64 {
    let base = crate::tunables::base_slice_cycles();
    let cpu = narf_lib::percpu::current_cpu();
    if !active(cpu) {
        return base;
    }
    let slice = match CPUS[cpu].slice.load(Ordering::Relaxed) {
        0 => base,
        slice => slice,
    };
    // A level does not take it under the horizon of a kernel task.
    (slice >> level(slot)).max(crate::EEVDF_BASE_SLICE.min(slice))
}

/// `slot` is about to run on `cpu`: remember its level, which prices the run,
/// and its slice, which the switch into it enforces ([`dispatched_slice`]).
#[inline]
pub(crate) fn note_dispatch(cpu: usize, slot: &crate::TaskSlot) {
    if active(cpu) {
        slot.awake
            .boost
            .dispatched
            .store(level(slot), Ordering::Relaxed);
        CPUS[cpu].dispatched.store(
            crate::user_policy::request_slice_cycles(slot),
            Ordering::Relaxed,
        );
    }
}

/// The slice of the user task that the executor of `cpu` is switching to, if
/// it is not the base slice.
#[inline]
pub(crate) fn dispatched_slice(cpu: usize) -> Option<u64> {
    if !active(cpu) {
        return None;
    }
    // 0 if the policy came to this CPU after the dispatch.
    Some(CPUS[cpu].dispatched.load(Ordering::Relaxed)).filter(|slice| *slice != 0)
}

/// What `cycles` of a boosted run at `level` cost in virtual time. The
/// discount is for one slice. A task that runs on because it is alone pays the
/// rest in full.
pub(crate) fn boosted_delta(cycles: u64, weight: u32, level: u8) -> u64 {
    let discounted = cycles.min(crate::tunables::base_slice_cycles());
    let shift = DISCOUNT_SHIFT.get() * u32::from(level).min(MAX_LEVEL);
    let favoured = weight.saturating_mul(1 << shift);
    calc_delta_fair(discounted, favoured)
        .saturating_add(calc_delta_fair(cycles - discounted, weight))
}

/// Whether the executor would run a boosted task of `queue` next, so that a
/// block or a yield must not switch to its head directly.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn wants_pick(
    cpu: usize,
    queue: &alloc::collections::VecDeque<crate::TaskSlot>,
) -> bool {
    active(cpu)
        && CPUS[cpu].has_credit()
        && queue
            .iter()
            .any(|slot| level(slot) != 0 && slot.awake.executor_runnable())
}

/// Whether an ordinary run has nothing to refill on `cpu`.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn settled(cpu: usize) -> bool {
    !active(cpu) || CPUS[cpu].credit.load(Ordering::Relaxed) >= credit_cap()
}

/// Average number of runnable tasks per online CPU, of 1024.
static LOAD: AtomicU64 = AtomicU64::new(0);
static SATURATED: AtomicBool = AtomicBool::new(false);
/// When the load was sampled last, in cycles.
static SAMPLED: AtomicU64 = AtomicU64::new(0);

/// Take the next sample of the system's load if one is due. Any CPU's tick
/// does, since each of them can be idle.
fn sample_load(now: u64, here: CpuId, queued: usize) {
    let last = SAMPLED.load(Ordering::Relaxed);
    let interval = narf_time::ns_to_cycles(SAMPLE_NS).max(1);
    let samples = now.saturating_sub(last) / interval;
    if samples == 0
        || SAMPLED
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
    {
        return;
    }
    let (mut tasks, mut cpus) = (0u64, 0u64);
    crate::for_each_peer_load(|load| {
        if load.cpu == here {
            tasks += queued as u64 + 1;
            cpus += 1;
        } else if load.nr_queued != u16::MAX {
            // Else someone holds that queue's lock. The next sample is soon.
            tasks += u64::from(load.nr_queued) + u64::from(!load.idle);
            cpus += 1;
        }
    });
    if cpus == 0 {
        return;
    }
    // One sample says little about a long time without any.
    let load = follow_load(
        LOAD.load(Ordering::Relaxed),
        tasks * 1024 / cpus,
        samples.min(2),
    );
    LOAD.store(load, Ordering::Relaxed);
    let saturated = SATURATED.load(Ordering::Relaxed);
    SATURATED.store(is_saturated(saturated, load), Ordering::Relaxed);
}

/// The average `load` after `samples` intervals at `sample`.
fn follow_load(load: u64, sample: u64, samples: u64) -> u64 {
    (0..samples).fold(load, |load, _| {
        (load * SAMPLE_DECAY + sample * (256 - SAMPLE_DECAY)) / 256
    })
}

/// Whether the system is saturated at `load`, if it was `before`.
fn is_saturated(before: bool, load: u64) -> bool {
    let from = u64::from(SATURATED_LOAD_PCT.get()) * 1024 / 100;
    let limit = if before {
        from * u64::from(SATURATED_EXIT_PCT.get()) / 100
    } else {
        from
    };
    load >= limit
}

/// Whether `v` is at most `ahead` past the weighted average of a group.
fn within_reach(v: u64, ahead: u64, sum: u128, weight: u128) -> bool {
    u128::from(v) * weight <= sum + u128::from(ahead) * weight
}

/// How far ahead of its fair share a boosted task may run: one base slice, or
/// the executor's default slice if that is shorter.
///
/// It has to stay well under [`eevdf::lag_limit`]. The floor follows a boosted
/// run at this distance and pulls along the tasks that wait at that limit. With
/// a longer reach the average would follow the boosted task, which could then
/// never get out of reach.
pub(crate) fn reach(weight: u32) -> u64 {
    let slice = crate::tunables::base_slice_cycles();
    calc_delta_fair(slice.min(crate::stackful::DEFAULT_SLICE_CYCLES), weight)
}

fn weight_of(row: &SchedRow) -> u32 {
    eevdf::weight(row.class, row.priority, row.cgroup.weight)
}

/// The boost policy (`sched_policy=boost`): EEVDF that favours tasks which use
/// little CPU, up to a limit per CPU. It keeps its state with the tasks and the
/// CPUs (`crate::boost`).
#[derive(Copy, Clone, Debug, Default)]
pub struct BoostScheduler;

impl Scheduler for BoostScheduler {
    fn name(&self) -> &'static str {
        "boost"
    }

    fn on_tick(&self, ctx: &CpuSchedContext, queue: &RunQueue<'_>) {
        crate::policy::periodic_balance_tick(ctx, queue);
        // The tick holds the lock of this CPU's own queue.
        sample_load(narf_time::now_cycles(), ctx.cpu, queue.len());
    }

    fn pick_next(&self, cpu: CpuId, queue: &RunQueue<'_>) -> Option<TaskHandle> {
        EevdfScheduler.pick_next(cpu, queue)
    }

    fn pick_boosted(&self, cpu: CpuId, queue: &RunQueue<'_>) -> Option<TaskHandle> {
        let state = CPUS.get(cpu.0 as usize)?;
        // Also for the pick that follows if this one declines.
        state.follow_queue(queue.len());
        if !state.has_credit() {
            return None;
        }
        // The group that EEVDF would pick from. No other may be boosted past it.
        let floors = crate::vfloors(cpu.0 as usize);
        let v_of = |row: &SchedRow| {
            let floor = floors[row.class.rank() as usize];
            v_queued(row.vruntime, floor, weight_of(row), row.slice_cycles)
        };
        let mut group: Option<(u8, u8, bool)> = None;
        let (mut sum, mut weight) = (0u128, 0u128);
        let mut any = false;
        for row in queue.iter_sched().filter(eevdf::candidate) {
            let key = eevdf::group_key(&row);
            if group.is_some_and(|group| key < group) {
                continue;
            }
            if group != Some(key) {
                group = Some(key);
                (sum, weight, any) = (0, 0, false);
            }
            let w = u128::from(weight_of(&row));
            sum += w * u128::from(v_of(&row));
            weight += w;
            any |= row.boost_level != 0;
        }
        if !any {
            return None;
        }
        // The highest level, then the earliest deadline, then queue order.
        queue
            .iter_sched()
            .filter(|row| {
                eevdf::candidate(row)
                    && row.boost_level != 0
                    && group == Some(eevdf::group_key(row))
                    && within_reach(v_of(row), reach(weight_of(row)), sum, weight)
            })
            .min_by_key(|row| {
                let floor = floors[row.class.rank() as usize];
                (
                    core::cmp::Reverse(row.boost_level),
                    d_eff(row.vruntime, floor, weight_of(row), row.slice_cycles),
                )
            })
            .map(|row| row.handle)
    }

    fn wakeup_preemption(&self, ctx: &CpuSchedContext, queue: &RunQueue<'_>) -> WakePreemption {
        if boosted_wake(ctx, queue) {
            return WakePreemption::Now;
        }
        EevdfScheduler.wakeup_preemption(ctx, queue)
    }

    fn wakeup_preempt(&self, ctx: &CpuSchedContext, queue: &RunQueue<'_>) -> bool {
        self.wakeup_preemption(ctx, queue) == WakePreemption::Now
    }

    fn select_task_rq(
        &self,
        prev_cpu: CpuId,
        waker_cpu: CpuId,
        is_online: &dyn Fn(CpuId) -> bool,
        is_idle: &dyn Fn(CpuId) -> bool,
        allowed: &dyn Fn(CpuId) -> bool,
        topology: &SchedTopology,
    ) -> Option<CpuId> {
        EevdfScheduler.select_task_rq(prev_cpu, waker_cpu, is_online, is_idle, allowed, topology)
    }

    /// Boosted runs spend the credit, and all others refill it. This CPU's
    /// policy slot lock serializes the calls, as for `policy/blocking.rs`.
    fn on_task_runtime(&self, cpu: CpuId, runtime: TaskRuntime) {
        let Some(state) = CPUS.get(cpu.0 as usize) else {
            return;
        };
        let cycles = i64::try_from(runtime.cycles).unwrap_or(i64::MAX);
        let credit = state.credit.load(Ordering::Relaxed);
        let credit = if runtime.reason == DispatchReason::Boost {
            credit.saturating_sub(cycles)
        } else {
            let pct = if SATURATED.load(Ordering::Relaxed) {
                SATURATED_REFILL_PCT.get()
            } else {
                REFILL_PCT.get()
            };
            credit.saturating_add(cycles.saturating_mul(i64::from(pct)) / 100)
        };
        state
            .credit
            .store(credit.min(credit_cap()), Ordering::Relaxed);
    }

    fn on_cpu_attach(&self, cpu: CpuId) {
        if let Some(state) = CPUS.get(cpu.0 as usize) {
            if state.attached.fetch_add(1, Ordering::Relaxed) == 0 {
                state.fill_credit();
                state.slice.store(0, Ordering::Relaxed);
                state.dispatched.store(0, Ordering::Relaxed);
            }
        }
    }

    fn on_cpu_detach(&self, cpu: CpuId) {
        if let Some(state) = CPUS.get(cpu.0 as usize) {
            state.attached.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// An idle CPU has nobody to protect from boosted tasks.
    fn on_cpu_state_change(&self, cpu: CpuId, change: CpuStateChange) {
        if change.current == CpuState::Idle {
            if let Some(state) = CPUS.get(cpu.0 as usize) {
                state.fill_credit();
            }
        }
    }
}

/// Whether a waiting task has a higher boost level than the running one, and
/// both the credit and the lag to go first.
fn boosted_wake(ctx: &CpuSchedContext, queue: &RunQueue<'_>) -> bool {
    let current = &ctx.current;
    // EEVDF has any other task interrupt one of a cpu.idle group.
    if current.class != SchedClass::Default
        || current.cgroup.idle
        || !CPUS
            .get(ctx.cpu.0 as usize)
            .is_some_and(CpuBoost::has_credit)
    {
        return false;
    }
    let peers = move || {
        queue.iter_sched().filter(move |row| {
            eevdf::candidate(row)
                && row.class == current.class
                && !row.cgroup.idle
                && row.handle.task_id() != current.id
        })
    };
    if !peers().any(|row| row.boost_level > current.boost_level) {
        return false;
    }
    let v_of =
        |row: &SchedRow| v_queued(row.vruntime, ctx.vfloor, weight_of(row), row.slice_cycles);
    let w = eevdf::weight(current.class, current.priority, current.cgroup.weight);
    let v = current
        .vruntime
        .saturating_add(calc_delta_fair(ctx.elapsed, w));
    let mut sum = u128::from(w) * u128::from(v);
    let mut weight = u128::from(w);
    for row in peers() {
        let w = u128::from(weight_of(&row));
        sum += w * u128::from(v_of(&row));
        weight += w;
    }
    peers().any(|row| {
        row.boost_level > current.boost_level
            && within_reach(v_of(&row), reach(weight_of(&row)), sum, weight)
    })
}

/// Test-only: forget the load, the credit and the tuning of earlier tests.
#[doc(hidden)]
pub(crate) fn __reset_for_test() {
    for tunable in tunables::BOOST_TUNABLES {
        tunable.__reset();
    }
    LOAD.store(0, Ordering::Relaxed);
    SATURATED.store(false, Ordering::Relaxed);
    SAMPLED.store(0, Ordering::Relaxed);
    for state in &CPUS {
        state.fill_credit();
        state.slice.store(0, Ordering::Relaxed);
    }
}

#[cfg(feature = "kernel-test")]
mod tests;
