// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smokes for wakes staged on a CPU that does not reach a scheduling point.
//!
//! A woken task is held in one of three places: `READY[cpu]`, the parked set
//! plus `PARKED_WAKE_INBOX[cpu]` (it was asleep when woken), or
//! `WAKE_INBOX[cpu]` (another CPU enqueued it). Only the first used to be
//! reachable by an idle CPU; the other two waited for the owner's next
//! executor boundary, however far away that was.
//!
//! Two harnesses are used:
//!
//! - **A stuck CPU that never existed.** A CPU index no core ever ran on is
//!   given scheduler state (`Active`, not halted, a running task) but is not
//!   marked online, so nothing outside these tests looks at it. It owns queues
//!   and provably never drains them — the limiting case of a non-yielding
//!   section — which makes every assertion deterministic.
//! - **A real AP held in a non-yielding poll.** A plain (non-stackful, so
//!   non-preemptible) future pinned to an AP spins until released. The boot
//!   CPU then wakes, enqueues and pins tasks against it.
//!
//! They register under `scheduler/strand`, so `--subsystem scheduler/strand`
//! runs them alone and `--subsystem scheduler` still includes them.

use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};

use alloc::sync::Arc;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::percpu::MAX_CPUS;
use narf_lib::sync::SharedRegistryLock;
use narf_time::hrtimer::{ClockId, HrTimer, HrtimerMode, HrtimerRestart};

#[cfg(feature = "kernel-test")]
mod energy;

use crate::affinity::{Affinity, CpuId, CpuSet};
use crate::policy::{CpuState, TaskEnqueueReason};
use crate::CpuMask;
use crate::{Priority, TaskId, TaskSpec};

const PROBES: usize = 4;
const NO_CPU: usize = usize::MAX;

static PROBE_WAKER: [SharedRegistryLock<Option<Waker>>; PROBES] =
    [const { SharedRegistryLock::new(None) }; PROBES];
static PROBE_POLLS: [AtomicUsize; PROBES] = [const { AtomicUsize::new(0) }; PROBES];
static PROBE_LAST_CPU: [AtomicUsize; PROBES] = [const { AtomicUsize::new(NO_CPU) }; PROBES];

/// Parks `parks` times, publishing its waker each time, then completes.
struct Probe {
    slot: usize,
    parks: usize,
}

impl Future for Probe {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        PROBE_LAST_CPU[this.slot].store(narf_lib::percpu::current_cpu(), Ordering::Release);
        PROBE_POLLS[this.slot].fetch_add(1, Ordering::AcqRel);
        if this.parks == 0 {
            return Poll::Ready(());
        }
        this.parks -= 1;
        *PROBE_WAKER[this.slot].lock() = Some(cx.waker().clone());
        Poll::Pending
    }
}

fn polls(slot: usize) -> usize {
    PROBE_POLLS[slot].load(Ordering::Acquire)
}

fn reset_probes() {
    crate::disable_work_stealing();
    crate::__reset_queues_for_test();
    for slot in 0..PROBES {
        *PROBE_WAKER[slot].lock() = None;
        PROBE_POLLS[slot].store(0, Ordering::Release);
        PROBE_LAST_CPU[slot].store(NO_CPU, Ordering::Release);
    }
}

fn take_waker(slot: usize) -> Option<Waker> {
    PROBE_WAKER[slot].lock().take()
}

/// Spin until `done` holds or `ns` elapse.
fn wait_for(ns: u64, mut done: impl FnMut() -> bool) -> bool {
    let deadline = narf_time::now_cycles().saturating_add(narf_time::ns_to_cycles(ns));
    loop {
        // This CPU may run masked, and a peer may wait for its answer.
        narf_lib::sync::service_masked_spin();
        if done() {
            return true;
        }
        if narf_time::now_cycles() >= deadline {
            return false;
        }
        core::hint::spin_loop();
    }
}

/// Outlast the idle balancer's cache-hot window (`sched/migration_cost_ns`).
fn let_cool() {
    narf_time::busy_wait_cycles(narf_time::ns_to_cycles(
        2 * u64::from(crate::tunables::migration_cost_ns()),
    ));
}

fn any_cpu_preferring(cpu: usize) -> TaskSpec {
    TaskSpec {
        affinity: Affinity {
            allowed: CpuSet::ALL,
            preferred: Some(CpuId(cpu as u32)),
        },
        ..TaskSpec::kernel_any()
    }
}

/// A CPU index no core ever ran on, dressed as a CPU that is executing a task
/// and never returns to its executor.
struct StuckCpu(usize);

impl StuckCpu {
    fn claim() -> Option<Self> {
        let ever = narf_lib::smp::ever_online_bitmap();
        let cpu = (1..MAX_CPUS)
            .rev()
            .find(|&cpu| !ever.contains(cpu) && !narf_lib::smp::is_online(cpu as u32))?;
        crate::policy::__test_set_cpu_state(CpuId(cpu as u32), CpuState::Active);
        crate::__test_set_cpu_halted(cpu, false);
        crate::CURRENT_TASK[cpu].store(u64::MAX, Ordering::Release);
        let stuck = Self(cpu);
        // Start every test at a scheduling-pass count no earlier test saw.
        stuck.pass_scheduling_point();
        Some(stuck)
    }

    /// The same CPU between polls: still not draining, but running no task.
    fn set_running(&self, running: bool) {
        let task = if running { u64::MAX } else { 0 };
        crate::CURRENT_TASK[self.0].store(task, Ordering::Release);
    }

    /// What a live executor does every time round its loop and after every
    /// poll. A CPU that keeps doing this is healthy however idle it is.
    fn pass_scheduling_point(&self) {
        crate::note_sched_pass(self.0);
    }

    fn release(self) {
        crate::CURRENT_TASK[self.0].store(0, Ordering::Release);
        crate::__test_clear_need_resched(self.0);
        crate::policy::__test_set_cpu_state(CpuId(self.0 as u32), CpuState::Offline);
        reset_probes();
    }
}

/// One idle-balance attempt by `thief` against `victim`.
fn pull(victim: usize, thief: usize) -> bool {
    crate::try_steal_from(victim, thief, &crate::steal::NumaAwareSteal::new())
}

fn parked_on(cpu: usize, id: TaskId) -> bool {
    crate::PARKED[cpu]
        .lock()
        .as_ref()
        .is_some_and(|parked| parked.contains_key(&id))
}

fn staged_parked_wakes(cpu: usize) -> usize {
    crate::PARKED_WAKE_INBOX[cpu].len.load(Ordering::Acquire)
}

fn staged_enqueues(cpu: usize) -> usize {
    crate::WAKE_INBOX_LEN[cpu].load(Ordering::Acquire)
}

/// Spawn a probe on this CPU, let it park, and hand its parked slot to
/// `home` — the state "CPU `home` parked the task".
fn park_probe_on(
    slot: usize,
    parks: usize,
    home: usize,
    affinity: Option<Affinity>,
) -> Option<(TaskId, crate::WakeRef)> {
    let me = narf_lib::percpu::current_cpu();
    let id = crate::spawn_with_spec(Probe { slot, parks }, any_cpu_preferring(me));
    crate::poll_one_round();
    if polls(slot) != 1 {
        return None;
    }
    let cell = {
        let waker = PROBE_WAKER[slot].lock();
        crate::scheduler_wake_cell(waker.as_ref()?)?
    };
    let mut entry = crate::PARKED[me].lock().as_mut()?.remove(&id)?;
    if let Some(affinity) = affinity {
        let (generation, effective) = crate::register_task_affinity(id, affinity, false);
        entry.slot.spec.affinity = effective;
        entry.slot.affinity_generation = generation;
    }
    crate::enqueue_on(home, entry.slot, TaskEnqueueReason::Migrated);
    parked_on(home, id).then_some((id, cell))
}

/// A task woken while parked on a CPU that never drains must be pulled by an
/// idle CPU, and its activation node must leave with it.
fn smoke_scheduler_idle_cpu_pulls_stranded_parked_wake() -> TestResult {
    reset_probes();
    let Some(stuck) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let me = narf_lib::percpu::current_cpu();
    let Some((id, _cell)) = park_probe_on(0, 1, stuck.0, None) else {
        stuck.release();
        return TestResult::Fail("could not park the probe on the stuck CPU");
    };
    let_cool();
    let Some(waker) = take_waker(0) else {
        stuck.release();
        return TestResult::Fail("probe published no waker");
    };
    waker.wake();
    let staged = staged_parked_wakes(stuck.0);
    let pulled = pull(stuck.0, me);
    crate::poll_one_round();
    let ran = polls(0);
    let left_behind = parked_on(stuck.0, id);
    let stale_nodes = staged_parked_wakes(stuck.0);
    stuck.release();
    if staged != 1 {
        return TestResult::Fail("wake of a parked task was not staged on its home CPU");
    }
    if !pulled || left_behind {
        return TestResult::Fail(
            "idle CPU could not pull a woken task parked on a CPU that never drains",
        );
    }
    if ran != 2 {
        return TestResult::Fail("pulled task did not run on the idle CPU");
    }
    if stale_nodes != 0 {
        return TestResult::Fail("pulled task left its activation node on the stuck CPU");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_idle_cpu_pulls_stranded_parked_wake
);

/// A task another CPU enqueued onto a CPU that never drains must be pulled by
/// an idle CPU out of that CPU's wake inbox.
fn smoke_scheduler_idle_cpu_pulls_stranded_wake_inbox() -> TestResult {
    reset_probes();
    let Some(stuck) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let me = narf_lib::percpu::current_cpu();
    crate::spawn_with_spec(Probe { slot: 0, parks: 0 }, any_cpu_preferring(me));
    let Some(slot) = crate::READY[me].lock().as_mut().and_then(|q| q.pop_front()) else {
        stuck.release();
        return TestResult::Fail("spawned probe not found on this CPU");
    };
    // The cross-CPU enqueue itself: a runnable slot aimed at a draining CPU
    // other than the caller is staged on that CPU's wake inbox.
    crate::enqueue_on(stuck.0, slot, TaskEnqueueReason::Requeued);
    let staged = staged_enqueues(stuck.0);
    let pulled = pull(stuck.0, me);
    crate::poll_one_round();
    let ran = polls(0);
    let remaining = staged_enqueues(stuck.0);
    stuck.release();
    if staged != 1 {
        return TestResult::Fail("cross-CPU enqueue was not staged on the wake inbox");
    }
    if !pulled || remaining != 0 {
        return TestResult::Fail(
            "idle CPU could not pull a task from the wake inbox of a CPU that never drains",
        );
    }
    if ran != 1 {
        return TestResult::Fail("pulled task did not run on the idle CPU");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_idle_cpu_pulls_stranded_wake_inbox
);

/// Affinity is a hard constraint on the pull: a task allowed only on the
/// stuck CPU stays staged there, in either holding place.
fn smoke_scheduler_stranded_pinned_wake_is_not_pulled() -> TestResult {
    reset_probes();
    let Some(stuck) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let me = narf_lib::percpu::current_cpu();
    let pinned = Affinity::pinned(CpuId(stuck.0 as u32));

    let Some((parked_id, _cell)) = park_probe_on(0, 1, stuck.0, Some(pinned)) else {
        stuck.release();
        return TestResult::Fail("could not park the pinned probe on the stuck CPU");
    };
    let_cool();
    if let Some(waker) = take_waker(0) {
        waker.wake();
    }

    let queued_id = crate::spawn_with_spec(Probe { slot: 1, parks: 0 }, any_cpu_preferring(me));
    let Some(mut slot) = crate::READY[me].lock().as_mut().and_then(|q| q.pop_front()) else {
        stuck.release();
        return TestResult::Fail("spawned probe not found on this CPU");
    };
    let (generation, effective) = crate::register_task_affinity(queued_id, pinned, false);
    slot.spec.affinity = effective;
    slot.affinity_generation = generation;
    crate::enqueue_on(stuck.0, slot, TaskEnqueueReason::Requeued);

    let mut pulled = false;
    for _ in 0..4 {
        pulled |= pull(stuck.0, me);
        crate::poll_one_round();
    }
    let ran = polls(0) != 1 || polls(1) != 0;
    let parked_stays = parked_on(stuck.0, parked_id);
    let queued_stays = staged_enqueues(stuck.0) == 1;
    stuck.release();
    if pulled || ran {
        return TestResult::Fail("a task pinned to the stuck CPU was pulled off it");
    }
    if !parked_stays || !queued_stays {
        return TestResult::Fail("a pinned staged task left its home CPU's storage");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_stranded_pinned_wake_is_not_pulled
);

/// Wake-time placement (`try_migrate_wakee_to`) moves a woken parked task off
/// its home after the wake already staged an activation node there. The next
/// sleep-and-wake of that task, now on its new CPU, must not depend on the old
/// home ever draining that node.
fn smoke_scheduler_migrated_wakee_rewake_needs_no_old_home_drain() -> TestResult {
    reset_probes();
    let Some(stuck) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let me = narf_lib::percpu::current_cpu();
    let Some((id, cell)) = park_probe_on(0, 2, stuck.0, None) else {
        stuck.release();
        return TestResult::Fail("could not park the probe on the stuck CPU");
    };
    if let Some(waker) = take_waker(0) {
        waker.wake();
    }
    let moved = crate::try_migrate_wakee_to(stuck.0 as u32, me as u32, cell.as_ptr());
    crate::poll_one_round();
    let ran_after_move = polls(0);
    let reparked_here = parked_on(me, id);
    // Asleep again, this time on the calling CPU. Wake it once more.
    if let Some(waker) = take_waker(0) {
        waker.wake();
    }
    for _ in 0..4 {
        crate::poll_one_round();
    }
    let ran_after_rewake = polls(0);
    stuck.release();
    if !moved || ran_after_move != 2 || !reparked_here {
        return TestResult::Fail("wake-time placement did not move and run the woken task");
    }
    if ran_after_rewake != 3 {
        return TestResult::Fail(
            "re-wake of a migrated task waited on its old home draining a stale node",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_migrated_wakee_rewake_needs_no_old_home_drain
);

static HOLD_STARTED: AtomicBool = AtomicBool::new(false);
static HOLD_RELEASE: AtomicBool = AtomicBool::new(false);
static HOLD_DONE: AtomicBool = AtomicBool::new(false);

/// Upper bound on how long the holder keeps its CPU if nobody releases it.
const HOLD_LIMIT_NS: u64 = 3_000_000_000;
/// How long a stranded task may wait for another CPU to run it.
const PULL_BOUND_NS: u64 = 250_000_000;

/// End to end on real CPUs: an AP parks T, then sits in a non-yielding poll.
/// The boot CPU wakes T (parked-woken on the AP), enqueues U onto the AP
/// (wake inbox) and V pinned to the AP. T and U must run on some other CPU
/// within a bound while the AP is still held; V must wait for the AP.
fn smoke_scheduler_stranded_wakes_run_on_another_cpu() -> TestResult {
    reset_probes();
    let me = narf_lib::percpu::current_cpu();
    let live = narf_lib::smp::ever_online_bitmap() & narf_lib::smp::online_bitmap();
    let Some(ap) = (0..MAX_CPUS).find(|&cpu| cpu != me && live.contains(cpu)) else {
        return TestResult::Skip("needs a second CPU that really came up");
    };
    HOLD_STARTED.store(false, Ordering::Release);
    HOLD_RELEASE.store(false, Ordering::Release);
    HOLD_DONE.store(false, Ordering::Release);

    // T: first poll on the AP, where it parks.
    crate::spawn_with_spec(Probe { slot: 0, parks: 1 }, any_cpu_preferring(ap));
    let parked = wait_for(1_000_000_000, || {
        polls(0) == 1
            && PROBE_WAKER[0]
                .lock()
                .as_ref()
                .and_then(crate::scheduler_wake_cell)
                .is_some_and(|cell| {
                    let token = cell.parked_location.load(Ordering::Acquire);
                    token != crate::NOT_PARKED && token % MAX_CPUS == ap
                })
    });
    if !parked {
        reset_probes();
        return TestResult::Fail("the AP did not run and park a task enqueued onto it");
    }

    // The AP enters a long non-yielding section: a plain future is polled on
    // the executor stack and cannot be preempted.
    crate::spawn_with_spec(
        async {
            HOLD_STARTED.store(true, Ordering::Release);
            wait_for(HOLD_LIMIT_NS, || HOLD_RELEASE.load(Ordering::Acquire));
            HOLD_DONE.store(true, Ordering::Release);
        },
        TaskSpec {
            affinity: Affinity::pinned(CpuId(ap as u32)),
            ..TaskSpec::kernel_any()
        },
    );
    if !wait_for(1_000_000_000, || HOLD_STARTED.load(Ordering::Acquire)) {
        HOLD_RELEASE.store(true, Ordering::Release);
        reset_probes();
        return TestResult::Fail("the AP did not start the non-yielding task");
    }
    let_cool();
    crate::enable_work_stealing();

    // V first, so the pull has to step over an entry it may not take.
    crate::spawn_with_spec(
        Probe { slot: 2, parks: 0 },
        TaskSpec {
            affinity: Affinity::pinned(CpuId(ap as u32)),
            ..TaskSpec::kernel_any()
        },
    );
    crate::spawn_with_spec(Probe { slot: 1, parks: 0 }, any_cpu_preferring(ap));
    let woke = take_waker(0).map(Waker::wake).is_some();

    // This CPU is idle and allowed: act as an idle CPU would, alongside
    // whichever real APs are idle.
    let rescued = wait_for(PULL_BOUND_NS, || {
        let _ = crate::try_steal_one(me);
        crate::poll_one_round();
        polls(0) >= 2 && polls(1) >= 1
    });
    let held_throughout = !HOLD_DONE.load(Ordering::Acquire);
    let woken_cpu = PROBE_LAST_CPU[0].load(Ordering::Acquire);
    let enqueued_cpu = PROBE_LAST_CPU[1].load(Ordering::Acquire);
    let pinned_ran_early = polls(2) != 0;

    HOLD_RELEASE.store(true, Ordering::Release);
    let pinned_ran = wait_for(1_000_000_000, || polls(2) == 1);
    let pinned_cpu = PROBE_LAST_CPU[2].load(Ordering::Acquire);
    let released = wait_for(1_000_000_000, || HOLD_DONE.load(Ordering::Acquire));
    crate::disable_work_stealing();
    reset_probes();

    if !woke {
        return TestResult::Fail("parked probe published no waker");
    }
    if !released {
        return TestResult::Fail("the non-yielding task never finished");
    }
    if !rescued {
        return TestResult::Fail(
            "woken tasks stayed stranded behind a CPU in a non-yielding section",
        );
    }
    if !held_throughout {
        return TestResult::Fail("the AP left its non-yielding section before the check");
    }
    if woken_cpu == ap || enqueued_cpu == ap {
        return TestResult::Fail("a stranded task was reported as run by the held CPU");
    }
    if pinned_ran_early {
        return TestResult::Fail("a task pinned to the held CPU ran somewhere else");
    }
    if !pinned_ran || pinned_cpu != ap {
        return TestResult::Fail("the pinned task did not run on its CPU once it was free");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_stranded_wakes_run_on_another_cpu
);

/// The surplus rule covers staged wakes: a healthy CPU that is running nothing
/// keeps a single staged wake (it was kicked and will take it), gives one up
/// when it holds two, and gives its only one up while it is running a task.
fn smoke_scheduler_staged_pull_leaves_idle_cpu_its_only_wake() -> TestResult {
    reset_probes();
    let Some(stuck) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let me = narf_lib::percpu::current_cpu();
    stuck.set_running(false);
    let parked = [
        park_probe_on(0, 1, stuck.0, None),
        park_probe_on(1, 1, stuck.0, None),
    ];
    if parked.iter().any(Option::is_none) {
        stuck.release();
        return TestResult::Fail("could not park the probes on the stuck CPU");
    }
    let_cool();
    if let Some(waker) = take_waker(0) {
        waker.wake();
    }
    // Healthy: it went round its loop just now.
    stuck.pass_scheduling_point();
    let took_only_wake = pull(stuck.0, me);
    if let Some(waker) = take_waker(1) {
        waker.wake();
    }
    let took_one_of_two = pull(stuck.0, me);
    // Healthy: it has been round its loop since a thief last looked.
    stuck.pass_scheduling_point();
    let took_last = pull(stuck.0, me);
    stuck.set_running(true);
    let took_from_running = pull(stuck.0, me);
    crate::poll_one_round();
    let ran = polls(0) + polls(1);
    stuck.release();
    if took_only_wake {
        return TestResult::Fail("an idle CPU's only staged wake was pulled from under it");
    }
    if !took_one_of_two || took_last {
        return TestResult::Fail("an idle CPU with two staged wakes did not give up exactly one");
    }
    if !took_from_running || ran != 4 {
        return TestResult::Fail("a busy CPU's only staged wake was not pulled and run");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_staged_pull_leaves_idle_cpu_its_only_wake
);

/// A parked task under a direct-handoff claim is being run by another task
/// on its home CPU. The pull must not take it; once the claim is released it
/// may.
fn smoke_scheduler_staged_pull_skips_direct_claimed_task() -> TestResult {
    reset_probes();
    let Some(stuck) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let me = narf_lib::percpu::current_cpu();
    let Some((id, cell)) = park_probe_on(0, 1, stuck.0, None) else {
        stuck.release();
        return TestResult::Fail("could not park the probe on the stuck CPU");
    };
    let_cool();
    if let Some(waker) = take_waker(0) {
        waker.wake();
    }
    cell.direct_claimed.store(true, Ordering::SeqCst);
    let took_claimed = pull(stuck.0, me);
    let still_parked = parked_on(stuck.0, id);
    cell.direct_claimed.store(false, Ordering::SeqCst);
    let took_released = pull(stuck.0, me);
    crate::poll_one_round();
    let ran = polls(0);
    stuck.release();
    if took_claimed || !still_parked {
        return TestResult::Fail("a task under a direct-handoff claim was pulled");
    }
    if !took_released || ran != 2 {
        return TestResult::Fail("the task was not pulled once its claim was released");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_staged_pull_skips_direct_claimed_task
);

/// How often [`smoke_scheduler_staged_pull_respects_cache_hot_window`] tries
/// for a pull that is over within the cache-hot window.
const HOT_PULL_TRIES: usize = 100;

/// The cache-hot window applies to staged wakes as it does to queued ones: a
/// task that ran within the migration cost stays, and may go once it cools.
/// A CPU that is not rescheduling gives the warm cache back to nobody, so
/// there a hot task goes at once.
fn smoke_scheduler_staged_pull_respects_cache_hot_window() -> TestResult {
    reset_probes();
    let Some(stuck) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let me = narf_lib::percpu::current_cpu();
    // The window is 500 us of real time, and an emulated CPU can lose its host
    // for longer than that between the stamp and the pull. The task has cooled
    // then, and the pull is right to take it: that says nothing, so try again.
    let mut answer = None;
    for _ in 0..HOT_PULL_TRIES {
        PROBE_POLLS[0].store(0, Ordering::Release);
        let Some((_id, cell)) = park_probe_on(0, 1, stuck.0, None) else {
            stuck.release();
            return TestResult::Fail("could not park the probe on the stuck CPU");
        };
        if let Some(waker) = take_waker(0) {
            waker.wake();
        }
        // Ran "just now", whatever the time the steps above took, on a CPU
        // that is still rescheduling.
        let stamp = narf_time::now_cycles();
        cell.last_run_cycles.store(stamp, Ordering::Release);
        stuck.pass_scheduling_point();
        let took_hot = pull(stuck.0, me);
        let took = narf_time::now_cycles().saturating_sub(stamp);
        if took_hot && took >= crate::tunables::migration_cost_cycles() {
            // Let the probe finish here.
            crate::poll_one_round();
            continue;
        }
        let_cool();
        stuck.pass_scheduling_point();
        let took_cold = pull(stuck.0, me);
        crate::poll_one_round();
        answer = Some((took_hot, took_cold));
        break;
    }
    let Some((took_hot, took_cold)) = answer else {
        stuck.release();
        return TestResult::Fail("no pull was faster than the cache-hot window");
    };

    // The same, hot, on a CPU that has passed no scheduling point for longer
    // than the not-rescheduling threshold.
    let Some((_id, cell)) = park_probe_on(1, 1, stuck.0, None) else {
        stuck.release();
        return TestResult::Fail("could not park the second probe on the stuck CPU");
    };
    if let Some(waker) = take_waker(1) {
        waker.wake();
    }
    narf_time::busy_wait_cycles(narf_time::ns_to_cycles(STALL_WAIT_NS));
    cell.last_run_cycles
        .store(narf_time::now_cycles(), Ordering::Release);
    let took_hot_from_stalled = pull(stuck.0, me);
    stuck.release();
    if took_hot {
        return TestResult::Fail("a cache-hot staged wake was pulled");
    }
    if !took_cold {
        return TestResult::Fail("a staged wake was not pulled after it cooled");
    }
    if !took_hot_from_stalled {
        return TestResult::Fail("a hot wake was left on a CPU that is not rescheduling");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_staged_pull_respects_cache_hot_window
);

/// A pulled task that sleeps again on its new CPU is woken there directly:
/// nothing of it is left on the CPU it was pulled from.
fn smoke_scheduler_pulled_task_sleeps_and_wakes_on_new_cpu() -> TestResult {
    reset_probes();
    let Some(stuck) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let me = narf_lib::percpu::current_cpu();
    let Some((id, _cell)) = park_probe_on(0, 2, stuck.0, None) else {
        stuck.release();
        return TestResult::Fail("could not park the probe on the stuck CPU");
    };
    let_cool();
    if let Some(waker) = take_waker(0) {
        waker.wake();
    }
    let pulled = pull(stuck.0, me);
    crate::poll_one_round();
    let reparked_here = parked_on(me, id);
    if let Some(waker) = take_waker(0) {
        waker.wake();
    }
    let staged_here = staged_parked_wakes(me);
    crate::poll_one_round();
    let ran = polls(0);
    stuck.release();
    if !pulled || !reparked_here {
        return TestResult::Fail("pulled task did not run and sleep on the idle CPU");
    }
    if staged_here != 1 || ran != 3 {
        return TestResult::Fail("re-wake of a pulled task was not staged on its new CPU");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_pulled_task_sleeps_and_wakes_on_new_cpu
);

/// `set_task_affinity` moves a parked task off a CPU its new mask excludes.
/// If the task had already been woken, the activation node goes with it.
fn smoke_scheduler_affinity_move_takes_staged_wake_along() -> TestResult {
    reset_probes();
    let Some(stuck) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let me = narf_lib::percpu::current_cpu();
    let Some((id, _cell)) = park_probe_on(0, 2, stuck.0, None) else {
        stuck.release();
        return TestResult::Fail("could not park the probe on the stuck CPU");
    };
    if let Some(waker) = take_waker(0) {
        waker.wake();
    }
    let staged = staged_parked_wakes(stuck.0);
    let moved = crate::set_task_affinity(id, CpuSet::single(CpuId(me as u32))).is_ok();
    let left = staged_parked_wakes(stuck.0);
    crate::poll_one_round();
    if let Some(waker) = take_waker(0) {
        waker.wake();
    }
    crate::poll_one_round();
    let ran = polls(0);
    stuck.release();
    if staged != 1 || !moved {
        return TestResult::Fail("could not move a woken parked task by affinity");
    }
    if left != 0 {
        return TestResult::Fail("affinity move left the task's activation node behind");
    }
    if ran != 3 {
        return TestResult::Fail("re-wake after an affinity move waited on the old CPU");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_affinity_move_takes_staged_wake_along
);

/// A task that moves itself (`sched_exec`) goes on, on its own stack, on the
/// CPU it asked for.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_scheduler_running_task_moves_itself() -> TestResult {
    static CAME_BACK_ON: AtomicUsize = AtomicUsize::new(NO_CPU);
    reset_probes();
    CAME_BACK_ON.store(NO_CPU, Ordering::Release);
    let me = narf_lib::percpu::current_cpu();
    let ever = narf_lib::smp::ever_online_bitmap();
    let live = (crate::schedulable_cpu_bits(CpuSet::ALL) & ever).without(me);
    let Some(target) = live.first() else {
        return TestResult::Skip("needs a second live CPU");
    };
    let id = crate::spawn_stackful_with_spec(
        async move {
            let moved = crate::stackful::migrate_current(target as u32);
            let cpu = narf_lib::percpu::current_cpu();
            CAME_BACK_ON.store(if moved { cpu } else { MAX_CPUS }, Ordering::Release);
        },
        any_cpu_preferring(me),
        // Like the kernel side of a user task, which is what execs.
        crate::StackfulOptions {
            no_preempt: true,
            ..Default::default()
        },
    );
    let done = wait_for(2_000_000_000, || {
        crate::poll_one_round();
        CAME_BACK_ON.load(Ordering::Acquire) != NO_CPU
    });
    let cpu = CAME_BACK_ON.load(Ordering::Acquire);
    if !done {
        return TestResult::Fail("the moved task never came back");
    }
    // Let it finish there before the next test resets the queues.
    let _ = wait_for(1_000_000_000, || crate::task_affinity(id).is_none());
    reset_probes();
    if cpu != target {
        return TestResult::Fail("the task did not go on on the CPU it asked for");
    }
    TestResult::Pass
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_running_task_moves_itself
);

/// What a running task asked for ([`crate::take_exec_request`]) and a CPU that
/// goes offline both move a task to any CPU that takes part in scheduling
/// (Linux `is_cpu_allowed`), and to no other. A request is used up either way.
fn smoke_scheduler_moves_reach_every_running_cpu() -> TestResult {
    reset_probes();
    let Some(stuck) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let me = narf_lib::percpu::current_cpu();
    let ever = narf_lib::smp::ever_online_bitmap();
    let live = (crate::schedulable_cpu_bits(CpuSet::ALL) & ever)
        .without(me)
        .first();
    // Other CPUs may wait for one that is only pretended, so do that only
    // where there are none.
    let fake = !narf_lib::smp::any_ap_ever_online();
    let Some(other) = live.or(fake.then_some(1)) else {
        stuck.release();
        return TestResult::Skip("needs a second live CPU");
    };
    let allowed = CpuSet::from_mask(CpuMask::single(me).with(other).with(stuck.0));
    let affinity = Affinity {
        allowed,
        preferred: None,
    };
    let Some(task) = take_probe_here(0, 0, Some(affinity)) else {
        stuck.release();
        return TestResult::Fail("could not prepare the off-queue probe");
    };
    let ask = |cpu: usize| {
        task.awake.exec_cpu.store(cpu as u32, Ordering::Release);
        let target = crate::take_exec_request(me, &task);
        let used = task.awake.exec_cpu.load(Ordering::Acquire) == crate::NO_EXEC_CPU;
        (target, used)
    };
    if fake {
        narf_lib::smp::__test_fake_online(other as u32);
        crate::policy::__test_set_cpu_state(CpuId(other as u32), CpuState::Active);
    }
    let moves = ask(other);
    let offline = crate::offline_migration_target(&task, me);
    if fake {
        narf_lib::smp::mark_offline(other as u32);
        crate::policy::__test_set_cpu_state(CpuId(other as u32), CpuState::Offline);
    }
    let gone = ask(stuck.0);
    let here = ask(me);
    drop(task);
    stuck.release();
    if moves != (Some(other), true) {
        return TestResult::Fail("a request for a running CPU was not served");
    }
    if offline != Some(other) {
        return TestResult::Fail("an offlined CPU's task did not find the other CPU");
    }
    if gone != (None, true) || here != (None, true) {
        return TestResult::Fail("a request for an offline CPU, or for this one, was served");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_moves_reach_every_running_cpu
);

/// Placement counts a CPU's running task once: one that another task switched
/// to directly keeps its place in the ready queue while it runs, and after it
/// has blocked, when it counts no more.
fn smoke_scheduler_placement_counts_a_direct_target_once() -> TestResult {
    reset_probes();
    let Some(stuck) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let me = narf_lib::percpu::current_cpu();
    let Some(cell) = ready_probe_on(0, stuck.0, None) else {
        stuck.release();
        return TestResult::Fail("could not queue the probe on the stuck CPU");
    };
    let count = || {
        let now = narf_time::now_cycles();
        crate::balance_run_queue(stuck.0, me, None, now).nr_running
    };
    let queued = count();
    cell.direct_claimed.store(true, Ordering::SeqCst);
    let running = count();
    cell.flag.store(false, Ordering::SeqCst);
    cell.direct_claimed.store(false, Ordering::SeqCst);
    let blocked = count();
    stuck.release();
    if queued != 2 {
        return TestResult::Fail("the running and the queued task were not both counted");
    }
    if running != 1 || blocked != 1 {
        return TestResult::Fail("a direct target was counted in the queue as well");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_placement_counts_a_direct_target_once
);

/// Placement reads the policy of another CPU's running task as one whole
/// snapshot: not while it is being written, and not that of another task.
fn smoke_scheduler_placement_reads_a_whole_current_task() -> TestResult {
    reset_probes();
    let Some(stuck) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let mut snapshot = crate::current_sched_snapshot(stuck.0);
    let before = snapshot;
    snapshot.id = TaskId(u64::MAX);
    snapshot.class = crate::SchedClass::Idle;
    crate::publish_sched_snapshot(stuck.0, snapshot);
    let whole = crate::current_is_sched_idle(stuck.0);
    let seq = &crate::CURRENT_SCHED[stuck.0].seq;
    seq.fetch_add(1, Ordering::AcqRel);
    let torn = crate::current_is_sched_idle(stuck.0);
    seq.fetch_add(1, Ordering::AcqRel);
    snapshot.id = TaskId(1);
    crate::publish_sched_snapshot(stuck.0, snapshot);
    let foreign = crate::current_is_sched_idle(stuck.0);
    crate::publish_sched_snapshot(stuck.0, before);
    stuck.release();
    if !whole {
        return TestResult::Fail("a running SCHED_IDLE task was not recognised");
    }
    if torn || foreign {
        return TestResult::Fail("half a snapshot, or another task's, was believed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_placement_reads_a_whole_current_task
);

/// Mesa's CPU discovery changes the running worker's hard affinity. At poll
/// return that off-queue slot must enter the destination's virtual-time domain,
/// in either skew direction; a same-CPU yield must retain its existing debt.
fn smoke_scheduler_poll_return_affinity_move_rebases_vruntime() -> TestResult {
    reset_probes();
    let Some(source) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let me = narf_lib::percpu::current_cpu();
    let slice = crate::EEVDF_BASE_SLICE;
    let class = crate::tunables::default_class();
    crate::bump_vfloor(me, class, 64 * slice);
    let floor = crate::vfloor(me, class);
    let pinned = Affinity::pinned(CpuId(me as u32));
    let cases = [
        (source.0, floor + 16 * slice, floor + slice),
        (source.0, floor - 16 * slice, floor - slice),
        (me, floor + 16 * slice, floor + 16 * slice),
    ];
    let mut failure = None;
    for (probe, (old_cpu, vruntime, expected)) in cases.into_iter().enumerate() {
        let Some(mut task) = take_probe_here(probe, 0, Some(pinned)) else {
            failure = Some("could not prepare the off-queue affinity probe");
            break;
        };
        let id = task.id;
        task.awake.cpu.store(old_cpu as u32, Ordering::Release);
        task.vruntime = vruntime;
        crate::enqueue_after_poll(old_cpu, task);
        let queued = crate::READY[me].lock().as_mut().and_then(|queue| {
            let at = queue.iter().position(|task| task.id == id)?;
            queue.remove(at)
        });
        let Some(queued) = queued else {
            failure = Some("affinity poll return did not reach its allowed CPU");
            break;
        };
        if queued.vruntime != expected {
            failure = Some("affinity move skipped destination rebasing or changed local debt");
            break;
        }
    }
    source.release();
    failure.map_or(TestResult::Pass, TestResult::Fail)
}
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_poll_return_affinity_move_rebases_vruntime
);

/// The tick-side kick fires only when a tick with wakes staged has seen the
/// same scheduling-pass count before, and aims at the nearest halted online
/// CPU above the caller, wrapping.
fn smoke_scheduler_idle_balance_kick_decision() -> TestResult {
    use core::sync::atomic::AtomicU64;
    let seen = AtomicU64::new(0);
    if crate::staged_wakes_stalled(&seen, 0) {
        return TestResult::Fail("first tick with staged wakes kicked immediately");
    }
    if !crate::staged_wakes_stalled(&seen, 0) || !crate::staged_wakes_stalled(&seen, 0) {
        return TestResult::Fail("a tick period without a scheduling point did not kick");
    }
    if crate::staged_wakes_stalled(&seen, 1) {
        return TestResult::Fail("a CPU that passed a scheduling point still kicked");
    }
    if !crate::staged_wakes_stalled(&seen, 1) {
        return TestResult::Fail("a second stall was not noticed");
    }

    let online = CpuMask::from_u64(0b1011_0111);
    let all = |_: usize| true;
    if crate::idle_balance_kick_target(2, online, all) != Some(4) {
        return TestResult::Fail("kick did not go to the next online CPU");
    }
    if crate::idle_balance_kick_target(7, online, all) != Some(0) {
        return TestResult::Fail("kick did not wrap past the highest CPU");
    }
    if crate::idle_balance_kick_target(2, online, |cpu| cpu == 1) != Some(1) {
        return TestResult::Fail("kick did not skip CPUs that are not halted");
    }
    if crate::idle_balance_kick_target(2, online, |cpu| cpu == 2 || cpu == 3).is_some() {
        return TestResult::Fail("kick aimed at the caller or an offline CPU");
    }
    let top = MAX_CPUS - 1;
    if crate::idle_balance_kick_target(top, CpuMask::single(top).with(0), all) != Some(0) {
        return TestResult::Fail("kick from the last CPU index did not wrap");
    }
    // A target in a later mask word than the caller.
    if crate::idle_balance_kick_target(1, CpuMask::single(top).with(1), all) != Some(top as u32) {
        return TestResult::Fail("kick did not reach a CPU in a later mask word");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_idle_balance_kick_decision
);

const STRESS_FREE: usize = 20;
const STRESS_PINNED: usize = 4;
const STRESS_TASKS: usize = STRESS_FREE + STRESS_PINNED;
const STRESS_ROUNDS: usize = 60;
const STRESS_LIMIT_NS: u64 = 20_000_000_000;

static STRESS_WAKER: [SharedRegistryLock<Option<Waker>>; STRESS_TASKS] =
    [const { SharedRegistryLock::new(None) }; STRESS_TASKS];
static STRESS_IN_POLL: [AtomicBool; STRESS_TASKS] =
    [const { AtomicBool::new(false) }; STRESS_TASKS];
static STRESS_POLLS: [AtomicUsize; STRESS_TASKS] = [const { AtomicUsize::new(0) }; STRESS_TASKS];
static STRESS_DONE: AtomicUsize = AtomicUsize::new(0);
static STRESS_OVERLAP: AtomicUsize = AtomicUsize::new(0);
static STRESS_OFF_MASK: AtomicUsize = AtomicUsize::new(0);
static STRESS_MIGRATIONS: AtomicUsize = AtomicUsize::new(0);
/// Last CPU each stress task was polled on (`NO_CPU` = never polled).
/// The task's own `last_cpu` field is not visible after the test ends;
/// this mirror is what the stall oracle reads. (#3092)
static STRESS_LAST_CPU: [AtomicUsize; STRESS_TASKS] =
    [const { AtomicUsize::new(NO_CPU) }; STRESS_TASKS];
/// Wake sweeps the boot CPU's loop ran. A small count after a full 20 s
/// limit means the wake loop itself stalled. (#3092)
static STRESS_WAKE_SWEEPS: AtomicUsize = AtomicUsize::new(0);

/// Sleeps `STRESS_ROUNDS` times. Every poll checks that no other CPU is
/// polling the same task and that the CPU is one the task may run on, and
/// every few polls it holds its CPU without yielding so the wakes aimed there
/// pile up behind it.
struct StressTask {
    index: usize,
    left: usize,
    pin: Option<usize>,
    last_cpu: usize,
}

impl Future for StressTask {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        let cpu = narf_lib::percpu::current_cpu();
        if STRESS_IN_POLL[this.index].swap(true, Ordering::SeqCst) {
            STRESS_OVERLAP.fetch_add(1, Ordering::Relaxed);
        }
        if this.pin.is_some_and(|pin| pin != cpu) {
            STRESS_OFF_MASK.fetch_add(1, Ordering::Relaxed);
        }
        if this.last_cpu != NO_CPU && this.last_cpu != cpu {
            STRESS_MIGRATIONS.fetch_add(1, Ordering::Relaxed);
        }
        this.last_cpu = cpu;
        STRESS_LAST_CPU[this.index].store(cpu, Ordering::Release);
        let polled = STRESS_POLLS[this.index].fetch_add(1, Ordering::Relaxed);
        if polled % 4 == this.index % 4 {
            narf_time::busy_wait_cycles(narf_time::ns_to_cycles(1_500_000));
        }
        let finished = this.left == 0;
        if !finished {
            this.left -= 1;
            *STRESS_WAKER[this.index].lock() = Some(cx.waker().clone());
        }
        STRESS_IN_POLL[this.index].store(false, Ordering::SeqCst);
        if finished {
            STRESS_DONE.fetch_add(1, Ordering::Relaxed);
            return Poll::Ready(());
        }
        Poll::Pending
    }
}

/// Diagnostic oracle (#3092): on any failure of the staged-wake stress
/// test, print per-task poll counts, last CPU, and whether a waker is
/// still parked, plus the wake-sweep and staged-pull totals. How to read
/// the `[sched-stall-oracle]` lines: a task with `polls < 61` and
/// `waker=stored` is parked waiting for a wake the boot CPU's sweep never
/// delivered (or delivered but the task never got polled);
/// `waker=taken` with `polls < 61` means it was woken but never polled —
/// stuck in a queue/inbox, not a lost wake. A small `sweeps` count after
/// a full 20 s limit means the boot CPU's own wake loop stalled (e.g.
/// spinning on a contended waker lock). `last_cpu=never` means the task
/// was never polled at all. The lines print only on failure, so the
/// passing path is unperturbed; the assertions and limits are unchanged.
fn dump_stress_oracle(pulls: u64) {
    use core::fmt::Write as _;
    let done = STRESS_DONE.load(Ordering::Acquire);
    let sweeps = STRESS_WAKE_SWEEPS.load(Ordering::Acquire);
    let overlap = STRESS_OVERLAP.load(Ordering::Acquire);
    let off_mask = STRESS_OFF_MASK.load(Ordering::Acquire);
    let migrations = STRESS_MIGRATIONS.load(Ordering::Acquire);
    let _ = writeln!(
        narf_console::Writer,
        "  [sched-stall-oracle] done={done}/{STRESS_TASKS} pulls={pulls} sweeps={sweeps} overlap={overlap} off_mask={off_mask} migrations={migrations}"
    );
    for index in 0..STRESS_TASKS {
        let polls = STRESS_POLLS[index].load(Ordering::Acquire);
        if polls == STRESS_ROUNDS + 1 {
            continue;
        }
        let last_cpu = STRESS_LAST_CPU[index].load(Ordering::Acquire);
        let waker = if STRESS_WAKER[index].lock().is_some() {
            "stored"
        } else {
            "taken"
        };
        let pin = if index >= STRESS_FREE {
            "pinned"
        } else {
            "free"
        };
        if last_cpu == NO_CPU {
            let _ = writeln!(
                narf_console::Writer,
                "  [sched-stall-oracle] unfinished task {index} ({pin}): polls={polls}/{} last_cpu=never waker={waker}",
                STRESS_ROUNDS + 1
            );
        } else {
            let _ = writeln!(
                narf_console::Writer,
                "  [sched-stall-oracle] unfinished task {index} ({pin}): polls={polls}/{} last_cpu={last_cpu} waker={waker}",
                STRESS_ROUNDS + 1
            );
        }
    }
}

/// Real CPUs, stealing on: tasks sleep and are woken from the boot CPU while
/// the CPUs they sleep on are regularly held in non-yielding polls, so wakes
/// are staged, drained by owners, pulled by idle CPUs and re-staged
/// concurrently. No wake may be lost, no task may be polled on two CPUs at
/// once, and a pinned task may only ever run on its CPU.
///
/// Diagnostic oracle (#3092): on failure, `dump_stress_oracle` prints
/// per-task poll counts, last CPU, and waker state — see its doc comment
/// for how to read the `[sched-stall-oracle]` lines.
fn smoke_scheduler_staged_wake_stress() -> TestResult {
    reset_probes();
    let me = narf_lib::percpu::current_cpu();
    let live = narf_lib::smp::ever_online_bitmap() & narf_lib::smp::online_bitmap();
    let mut aps = [0usize; MAX_CPUS];
    let mut ap_count = 0;
    for cpu in 0..MAX_CPUS {
        if cpu != me && live.contains(cpu) {
            aps[ap_count] = cpu;
            ap_count += 1;
        }
    }
    if ap_count < 2 {
        return TestResult::Skip("needs two APs that really came up");
    }
    // Crowd the tasks onto a few CPUs so that idle ones exist to pull.
    let homes = &aps[..ap_count.min(3)];
    for index in 0..STRESS_TASKS {
        *STRESS_WAKER[index].lock() = None;
        STRESS_IN_POLL[index].store(false, Ordering::Release);
        STRESS_POLLS[index].store(0, Ordering::Release);
        STRESS_LAST_CPU[index].store(NO_CPU, Ordering::Release);
    }
    STRESS_DONE.store(0, Ordering::Release);
    STRESS_OVERLAP.store(0, Ordering::Release);
    STRESS_OFF_MASK.store(0, Ordering::Release);
    STRESS_MIGRATIONS.store(0, Ordering::Release);
    STRESS_WAKE_SWEEPS.store(0, Ordering::Release);
    let pulls_before = crate::__test_staged_pulls();

    crate::enable_work_stealing();
    for index in 0..STRESS_TASKS {
        let home = homes[index % homes.len()];
        let pin = (index >= STRESS_FREE).then_some(home);
        let spec = match pin {
            Some(cpu) => TaskSpec {
                affinity: Affinity::pinned(CpuId(cpu as u32)),
                ..TaskSpec::kernel_any()
            },
            None => any_cpu_preferring(home),
        };
        crate::spawn_with_spec(
            StressTask {
                index,
                left: STRESS_ROUNDS,
                pin,
                last_cpu: NO_CPU,
            },
            spec,
        );
    }

    // The boot CPU only wakes; it runs none of the tasks.
    let finished = wait_for(STRESS_LIMIT_NS, || {
        STRESS_WAKE_SWEEPS.fetch_add(1, Ordering::Relaxed);
        for waker in STRESS_WAKER.iter() {
            let waker = waker.lock().take();
            if let Some(waker) = waker {
                waker.wake();
            }
        }
        narf_time::busy_wait_cycles(narf_time::ns_to_cycles(200_000));
        STRESS_DONE.load(Ordering::Acquire) == STRESS_TASKS
    });
    crate::disable_work_stealing();
    let short = (0..STRESS_TASKS)
        .any(|index| STRESS_POLLS[index].load(Ordering::Acquire) != STRESS_ROUNDS + 1);
    let overlap = STRESS_OVERLAP.load(Ordering::Acquire);
    let off_mask = STRESS_OFF_MASK.load(Ordering::Acquire);
    let migrations = STRESS_MIGRATIONS.load(Ordering::Acquire);
    let pulls = crate::__test_staged_pulls().wrapping_sub(pulls_before);
    if !finished || short || overlap != 0 || off_mask != 0 || migrations == 0 || pulls == 0 {
        dump_stress_oracle(pulls);
    }
    reset_probes();

    if !finished {
        return TestResult::Fail(
            "a wake was lost: not every task finished its rounds (see [sched-stall-oracle] lines above)",
        );
    }
    if short {
        return TestResult::Fail(
            "a task was polled a number of times its wakes do not explain (see [sched-stall-oracle] lines above)",
        );
    }
    if overlap != 0 {
        return TestResult::Fail(
            "a task was polled on two CPUs at once (see [sched-stall-oracle] lines above)",
        );
    }
    if off_mask != 0 {
        return TestResult::Fail(
            "a pinned task ran outside its affinity mask (see [sched-stall-oracle] lines above)",
        );
    }
    if migrations == 0 {
        return TestResult::Fail(
            "no task ever moved CPU: the stress did not exercise migration (see [sched-stall-oracle] lines above)",
        );
    }
    if pulls == 0 {
        return TestResult::Fail(
            "no staged wake was ever pulled: the stress missed the new path (see [sched-stall-oracle] lines above)",
        );
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/strand", smoke_scheduler_staged_wake_stress);

/// The owner's drain gives up a node's claim before it takes the slot. A wake
/// that lands in between claims the cell and links it on the public list
/// again, and the drain then takes the slot out from under it. The node must
/// not stay behind: once the task has moved on and sleeps on another CPU, its
/// next wake would coalesce into a claim only the old home can release.
fn smoke_scheduler_owner_drain_takes_relinked_node_along() -> TestResult {
    reset_probes();
    let Some(stuck) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let me = narf_lib::percpu::current_cpu();
    let Some((id, cell)) = park_probe_on(0, 2, stuck.0, None) else {
        stuck.release();
        return TestResult::Fail("could not park the probe on the stuck CPU");
    };
    // A wake stages the node. A local direct handoff then runs the task and
    // puts it back to sleep without the owner draining: the wake is consumed
    // (`claim_direct_handoff_slot` clears the flag) and the node stays linked
    // (`release_direct_handoff_target` leaves it).
    if let Some(waker) = take_waker(0) {
        waker.wake();
    }
    cell.flag.store(false, Ordering::SeqCst);

    // The owner's drain, stopped between its two halves.
    let batch = crate::take_parked_wake_batch(stuck.0);
    if batch.is_null() {
        stuck.release();
        return TestResult::Fail("wake of a parked task staged no node");
    }
    // SAFETY: a detached node carries the inbox's reference, which this takes
    // over exactly as `drain_parked_wakes` does.
    let node = unsafe { crate::WakeRef::from_raw(batch.cast_const()) };
    let rest = crate::release_drained_wake(stuck.0, &node);
    // Another CPU wakes the task in that window. The claim is free and the
    // token still names the stuck CPU, so the cell goes back on its list.
    crate::make_waker(cell.clone()).wake_by_ref();
    let relinked = staged_parked_wakes(stuck.0);
    crate::activate_drained_wake(stuck.0, &node);
    drop(node);
    let taken = !parked_on(stuck.0, id);
    let left_linked = staged_parked_wakes(stuck.0);
    let claim_left = cell.activation_queued.load(Ordering::SeqCst);

    // The task is now runnable on the stuck CPU. An idle CPU takes it and
    // runs it, it sleeps there, and it is woken there.
    let_cool();
    let pulled = pull(stuck.0, me);
    crate::poll_one_round();
    let reparked_here = parked_on(me, id);
    if let Some(waker) = take_waker(0) {
        waker.wake();
    }
    crate::poll_one_round();
    let ran = polls(0);
    stuck.release();
    if !rest.is_null() || relinked != 1 || !taken {
        return TestResult::Fail("could not stage a wake between the drain's release and its take");
    }
    if left_linked != 0 || claim_left {
        return TestResult::Fail("owner's drain took the slot and left its relinked node behind");
    }
    if !pulled || !reparked_here {
        return TestResult::Fail("activated task did not run and sleep on the idle CPU");
    }
    if ran != 3 {
        return TestResult::Fail("re-wake was swallowed by a node left on the task's old home");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_owner_drain_takes_relinked_node_along
);

/// Longer than any threshold a thief uses to call a CPU stalled.
const STALL_WAIT_NS: u64 = 3_000_000;

/// A CPU can be stuck outside a task poll: in deferred destructors, the slab
/// drain, the sleep pumps or the timer wheel, all of which run with no task
/// current. It looks idle, and an idle CPU keeps its last staged wake. It must
/// not keep it once it has passed no scheduling point for the not-rescheduling
/// threshold; a CPU that has just passed one keeps it.
fn smoke_scheduler_stalled_idle_cpu_gives_up_its_only_wake() -> TestResult {
    reset_probes();
    let Some(stuck) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let me = narf_lib::percpu::current_cpu();
    stuck.set_running(false);
    if park_probe_on(0, 1, stuck.0, None).is_none() {
        stuck.release();
        return TestResult::Fail("could not park the probe on the stuck CPU");
    }
    let_cool();
    if let Some(waker) = take_waker(0) {
        waker.wake();
    }
    // Healthy: it went round its loop just now.
    stuck.pass_scheduling_point();
    let took_at_first_sight = pull(stuck.0, me);
    stuck.pass_scheduling_point();
    let took_from_healthy = pull(stuck.0, me);
    // Stalled: the same wake, no scheduling point since, and time.
    narf_time::busy_wait_cycles(narf_time::ns_to_cycles(STALL_WAIT_NS));
    let took_from_stalled = pull(stuck.0, me);
    crate::poll_one_round();
    let ran = polls(0);
    stuck.release();
    if took_at_first_sight || took_from_healthy {
        return TestResult::Fail("a healthy idle CPU's only staged wake was pulled");
    }
    if !took_from_stalled || ran != 2 {
        return TestResult::Fail(
            "the only staged wake of a CPU stalled outside a task poll was never pulled",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_stalled_idle_cpu_gives_up_its_only_wake
);

/// A stackful continuation that gives up its CPU inside a QSBR read section,
/// or with preemption disabled, is caught at the switch. The same yield with
/// neither held is not. Under `kernel-test` an unexpected violation panics;
/// this test arms the expectation, so its two are counted instead.
#[cfg(all(
    feature = "kernel-test",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn smoke_scheduler_park_with_cpu_local_state_is_caught() -> TestResult {
    use core::sync::atomic::AtomicU64;
    static YIELDS: AtomicUsize = AtomicUsize::new(0);
    static SEEN: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
    static DONE: AtomicBool = AtomicBool::new(false);

    reset_probes();
    YIELDS.store(0, Ordering::Release);
    DONE.store(false, Ordering::Release);
    let before = crate::stackful::park_violation_count();
    crate::stackful::__test_expect_park_violation(true);
    crate::spawn_stackful(async {
        let yielded = |held: usize| {
            if crate::stackful::cooperative_yield() {
                YIELDS.fetch_add(1, Ordering::AcqRel);
            }
            SEEN[held].store(crate::stackful::park_violation_count(), Ordering::Release);
        };
        yielded(0);
        {
            let guard = narf_rcu::pin();
            yielded(1);
            drop(guard);
        }
        {
            let pin = crate::preempt_disable();
            yielded(2);
            drop(pin);
        }
        DONE.store(true, Ordering::Release);
    });
    for _ in 0..64 {
        crate::poll_one_round();
        if DONE.load(Ordering::Acquire) {
            break;
        }
    }
    crate::stackful::__test_expect_park_violation(false);
    let finished = DONE.load(Ordering::Acquire);
    let yields = YIELDS.load(Ordering::Acquire);
    let seen = [
        SEEN[0].load(Ordering::Acquire).wrapping_sub(before),
        SEEN[1].load(Ordering::Acquire).wrapping_sub(before),
        SEEN[2].load(Ordering::Acquire).wrapping_sub(before),
    ];
    reset_probes();
    if !finished || yields != 3 {
        return TestResult::Fail("the stackful task did not yield three times and finish");
    }
    if seen[0] != 0 {
        return TestResult::Fail("a yield holding no CPU-local state was reported");
    }
    if seen[1] != 1 {
        return TestResult::Fail("a yield inside a QSBR read section was not caught");
    }
    if seen[2] != 2 {
        return TestResult::Fail("a yield with preemption disabled was not caught");
    }
    TestResult::Pass
}
#[cfg(all(
    feature = "kernel-test",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_park_with_cpu_local_state_is_caught
);

/// The tick-side kick is rationed and aimed. Within a stall it sends on
/// stalled ticks 1, 2, 4, 8, … while the staged count is unchanged and starts
/// over when it changes. It is aimed only at CPUs that may run something
/// staged: a wake pinned to the stalled CPU, or a node whose task has gone
/// back to sleep, asks for nobody.
fn smoke_scheduler_idle_balance_kick_is_aimed_and_rationed() -> TestResult {
    let mut state = 0u64;
    let mut sent = [false; 9];
    for tick in sent.iter_mut().skip(1) {
        let (next, due) = crate::staged_kick_backoff(state, 3);
        state = next;
        *tick = due;
    }
    if sent != [false, true, true, false, true, false, false, false, true] {
        return TestResult::Fail("kick did not back off to stalled ticks 1, 2, 4, 8");
    }
    let (state, on_change) = crate::staged_kick_backoff(state, 4);
    let (state, second) = crate::staged_kick_backoff(state, 4);
    let (_, third) = crate::staged_kick_backoff(state, 4);
    if !on_change || !second || third {
        return TestResult::Fail("a change in what is staged did not restart the back-off");
    }

    reset_probes();
    let Some(stuck) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let me = narf_lib::percpu::current_cpu();
    let stuck_cpu = stuck.0;
    let pinned = Affinity::pinned(CpuId(stuck.0 as u32));
    if park_probe_on(0, 1, stuck.0, Some(pinned)).is_none() {
        stuck.release();
        return TestResult::Fail("could not park the pinned probe on the stuck CPU");
    }
    if let Some(waker) = take_waker(0) {
        waker.wake();
    }
    let for_pinned = crate::staged_pull_mask(stuck.0);

    let Some((_id, cell)) = park_probe_on(1, 1, stuck.0, None) else {
        stuck.release();
        return TestResult::Fail("could not park the probe on the stuck CPU");
    };
    if let Some(waker) = take_waker(1) {
        waker.wake();
    }
    // Its node stays linked, but the wake has been consumed.
    cell.flag.store(false, Ordering::SeqCst);
    let for_stale_node = crate::staged_pull_mask(stuck.0);

    crate::spawn_with_spec(Probe { slot: 2, parks: 0 }, any_cpu_preferring(me));
    let Some(slot) = crate::READY[me].lock().as_mut().and_then(|q| q.pop_front()) else {
        stuck.release();
        return TestResult::Fail("spawned probe not found on this CPU");
    };
    crate::enqueue_on(stuck.0, slot, TaskEnqueueReason::Requeued);
    let for_free_task = crate::staged_pull_mask(stuck.0);
    stuck.release();

    if !for_pinned.is_empty() {
        return TestResult::Fail("a wake pinned to the stalled CPU asked another CPU to come");
    }
    if !for_stale_node.is_empty() {
        return TestResult::Fail("a node whose task went back to sleep asked for a kick");
    }
    if !for_free_task.contains(me) || for_free_task.contains(stuck_cpu) {
        return TestResult::Fail("a task any CPU may run did not ask the other CPUs to come");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_idle_balance_kick_is_aimed_and_rationed
);

/// One more than a pull judges in one visit, plus the task behind them.
const CROWD: usize = 34;

static CROWD_WAKER: [SharedRegistryLock<Option<Waker>>; CROWD] =
    [const { SharedRegistryLock::new(None) }; CROWD];
static CROWD_POLLS: [AtomicUsize; CROWD] = [const { AtomicUsize::new(0) }; CROWD];

/// Sleeps once, then finishes.
struct CrowdTask {
    index: usize,
    slept: bool,
}

impl Future for CrowdTask {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        CROWD_POLLS[this.index].fetch_add(1, Ordering::AcqRel);
        if this.slept {
            return Poll::Ready(());
        }
        this.slept = true;
        *CROWD_WAKER[this.index].lock() = Some(cx.waker().clone());
        Poll::Pending
    }
}

/// A pull judges a bounded window of a victim's staged entries. Entries no
/// other CPU may take must not hide the ones behind them for as long as the
/// victim is stalled: a pull that finds nothing in its window starts the next
/// one further on. Checked in both holding places with 33 tasks pinned to the
/// stalled CPU in front of one that any CPU may run.
fn smoke_scheduler_staged_pull_window_moves_past_ineligible_entries() -> TestResult {
    reset_probes();
    let Some(stuck) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let me = narf_lib::percpu::current_cpu();
    let pinned = Affinity::pinned(CpuId(stuck.0 as u32));
    for index in 0..CROWD {
        *CROWD_WAKER[index].lock() = None;
        CROWD_POLLS[index].store(0, Ordering::Release);
    }

    // The wake inbox is scanned oldest first: the pinned tasks go in first,
    // the free one last.
    static INBOX_RAN: AtomicUsize = AtomicUsize::new(0);
    INBOX_RAN.store(0, Ordering::Release);
    for index in 0..CROWD {
        let id = crate::spawn_with_spec(
            async {
                INBOX_RAN.fetch_add(1, Ordering::AcqRel);
            },
            any_cpu_preferring(me),
        );
        let Some(mut slot) = crate::READY[me].lock().as_mut().and_then(|q| q.pop_front()) else {
            stuck.release();
            return TestResult::Fail("spawned task not found on this CPU");
        };
        if index != CROWD - 1 {
            let (generation, effective) = crate::register_task_affinity(id, pinned, false);
            slot.spec.affinity = effective;
            slot.affinity_generation = generation;
        }
        crate::enqueue_on(stuck.0, slot, TaskEnqueueReason::Requeued);
    }
    let inbox_first = pull(stuck.0, me);
    let inbox_second = pull(stuck.0, me);
    let inbox_left = staged_enqueues(stuck.0);
    crate::poll_one_round();
    let inbox_ran = INBOX_RAN.load(Ordering::Acquire);
    // Clear the inbox so the parked half is judged on its own.
    crate::WAKE_INBOX[stuck.0].lock().clear();
    crate::WAKE_INBOX_LEN[stuck.0].store(0, Ordering::Release);

    // The parked-wake list is scanned newest first: the free task is woken
    // first, the pinned ones after it.
    let mut ids = [TaskId::NONE; CROWD];
    for (index, id) in ids.iter_mut().enumerate() {
        *id = crate::spawn_with_spec(
            CrowdTask {
                index,
                slept: false,
            },
            any_cpu_preferring(me),
        );
    }
    crate::poll_one_round();
    for (index, id) in ids.iter().enumerate() {
        let Some(mut entry) = crate::PARKED[me]
            .lock()
            .as_mut()
            .and_then(|parked| parked.remove(id))
        else {
            stuck.release();
            return TestResult::Fail("crowd task did not park on this CPU");
        };
        if index != 0 {
            let (generation, effective) = crate::register_task_affinity(*id, pinned, false);
            entry.slot.spec.affinity = effective;
            entry.slot.affinity_generation = generation;
        }
        crate::enqueue_on(stuck.0, entry.slot, TaskEnqueueReason::Migrated);
    }
    let_cool();
    for waker in CROWD_WAKER.iter() {
        let waker = waker.lock().take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }
    let staged = staged_parked_wakes(stuck.0);
    let parked_first = pull(stuck.0, me);
    let parked_second = pull(stuck.0, me);
    let parked_left = staged_parked_wakes(stuck.0);
    crate::poll_one_round();
    let free_polls = CROWD_POLLS[0].load(Ordering::Acquire);
    let pinned_polls: usize = CROWD_POLLS[1..]
        .iter()
        .map(|polls| polls.load(Ordering::Acquire))
        .sum();
    stuck.release();

    if inbox_first || !inbox_second || inbox_left != CROWD - 1 || inbox_ran != 1 {
        return TestResult::Fail(
            "wake-inbox pull did not move past a window of entries pinned to the victim",
        );
    }
    if staged != CROWD {
        return TestResult::Fail("crowd wakes were not all staged on the stuck CPU");
    }
    if parked_first || !parked_second || parked_left != CROWD - 1 || free_polls != 2 {
        return TestResult::Fail(
            "parked-wake pull did not move past a window of nodes pinned to the victim",
        );
    }
    if pinned_polls != CROWD - 1 {
        return TestResult::Fail("a task pinned to the stuck CPU ran somewhere else");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_staged_pull_window_moves_past_ineligible_entries
);

/// The floor counts tasks, not nodes. A node whose wake has been consumed
/// (its task ran under a direct handoff and went back to sleep) is not
/// runnable work, so a healthy idle CPU holding one real staged wake and one
/// such node still keeps the wake.
fn smoke_scheduler_staged_pull_floor_ignores_stale_nodes() -> TestResult {
    reset_probes();
    let Some(stuck) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let me = narf_lib::percpu::current_cpu();
    stuck.set_running(false);
    let (Some((_, stale)), Some(_)) = (
        park_probe_on(0, 1, stuck.0, None),
        park_probe_on(1, 1, stuck.0, None),
    ) else {
        stuck.release();
        return TestResult::Fail("could not park the probes on the stuck CPU");
    };
    let_cool();
    for slot in 0..2 {
        if let Some(waker) = take_waker(slot) {
            waker.wake();
        }
    }
    // Probe 0's wake was consumed without the owner draining its node.
    stale.flag.store(false, Ordering::SeqCst);
    let nodes = staged_parked_wakes(stuck.0);
    stuck.pass_scheduling_point();
    let took_from_idle = pull(stuck.0, me);
    stuck.set_running(true);
    let took_from_running = pull(stuck.0, me);
    crate::poll_one_round();
    let ran = (polls(0), polls(1));
    stuck.release();
    if nodes != 2 {
        return TestResult::Fail("both wakes should have staged a node");
    }
    if took_from_idle {
        return TestResult::Fail(
            "a stale node made an idle CPU's only real wake look like surplus",
        );
    }
    if !took_from_running || ran != (1, 2) {
        return TestResult::Fail("the real staged wake was not the one pulled from a busy CPU");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_staged_pull_floor_ignores_stale_nodes
);

/// One search by this CPU under `strategy`, with the stuck CPU as the only
/// victim it may look at.
fn policy_search(strategy: &dyn crate::steal::StealStrategy, stuck: &StuckCpu) -> bool {
    let me = narf_lib::percpu::current_cpu();
    let victim = stuck.0 as u32;
    crate::try_steal_among(me, strategy, CpuMask::single(victim as usize), |cpu| {
        cpu == victim
    })
}

/// The opt-in steal policies choose victims from advisory hints: LLC-aware
/// search skips CPUs that report `Idle` or no runnable peer, and two-choice
/// sampling skips those and CPUs whose ready queue is empty. A CPU stuck in
/// executor maintenance reports `Idle` and has an empty ready queue while its
/// staged wakes wait for it. Each policy must still find it — on its own
/// sampling pass, not only on a two-choice full-coverage round — and pull the
/// wake once the CPU has been seen stalled.
fn smoke_scheduler_steal_policies_see_staged_wakes() -> TestResult {
    let llc = crate::steal::LlcAwareSteal::new();
    let pick2 = crate::steal::Pick2Steal::new();
    let policies: [(&dyn crate::steal::StealStrategy, &str); 2] = [
        (
            &llc,
            "LLC-aware search never pulled a stalled CPU's staged wake",
        ),
        (
            &pick2,
            "two-choice search never pulled a stalled CPU's staged wake",
        ),
    ];
    for (strategy, failure) in policies {
        reset_probes();
        let Some(stuck) = StuckCpu::claim() else {
            return TestResult::Skip("every CPU index has been online");
        };
        stuck.set_running(false);
        crate::policy::__test_set_cpu_state(CpuId(stuck.0 as u32), CpuState::Idle);
        let Some((id, _cell)) = park_probe_on(0, 1, stuck.0, None) else {
            stuck.release();
            return TestResult::Fail("could not park the probe on the stuck CPU");
        };
        let_cool();
        let Some(waker) = take_waker(0) else {
            stuck.release();
            return TestResult::Fail("probe published no waker");
        };
        waker.wake();
        // The first visit records the sighting; the CPU passes no scheduling
        // point, so a visit after the stall threshold may take its last wake.
        let early = policy_search(strategy, &stuck);
        narf_time::busy_wait_cycles(narf_time::ns_to_cycles(STALL_WAIT_NS));
        let pulled = early || policy_search(strategy, &stuck);
        crate::poll_one_round();
        let ran = polls(0);
        let left_behind = parked_on(stuck.0, id);
        stuck.release();
        if !pulled || left_behind || ran != 2 {
            return TestResult::Fail(failure);
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_steal_policies_see_staged_wakes
);

/// Turn tickless idle on, as production boots, and let every AP pass through
/// one more idle entry so the ones that idle stop their periodic tick. The
/// kernel-test boot leaves it off. Returns whether a tickless clockevent is in
/// use: some AP's tick stopped.
fn enter_tickless_idle(aps: CpuMask) -> bool {
    narf_time::set_nohz_idle_enabled(true);
    // An idle AP still ticks until its next tick, when it re-enters idle with
    // tickless on. Two tick periods (100 Hz) cover that.
    wait_for(1_000_000_000, || {
        aps.iter().any(|cpu| !narf_time::periodic_tick_wanted(cpu))
    })
}

/// Undo [`enter_tickless_idle`]: tickless off, and every AP dispatches once so
/// its periodic tick is running again before the next test.
fn leave_tickless_idle(aps: CpuMask) {
    static WOKE: AtomicUsize = AtomicUsize::new(0);
    narf_time::set_nohz_idle_enabled(false);
    WOKE.store(0, Ordering::Release);
    let mut count = 0;
    for cpu in aps.iter() {
        crate::spawn_with_spec(
            async {
                WOKE.fetch_add(1, Ordering::AcqRel);
            },
            TaskSpec {
                affinity: Affinity::pinned(CpuId(cpu as u32)),
                ..TaskSpec::kernel_any()
            },
        );
        count += 1;
    }
    let _ = wait_for(1_000_000_000, || WOKE.load(Ordering::Acquire) == count);
}

/// Every AP that really came up, as a mask.
fn live_aps() -> CpuMask {
    let me = narf_lib::percpu::current_cpu();
    (narf_lib::smp::ever_online_bitmap() & narf_lib::smp::online_bitmap()).without(me)
}

/// Spawn probe `slot` preferring `cpu` and wait until it has run once and is
/// parked there.
fn park_probe_on_real_cpu(slot: usize, cpu: usize) -> bool {
    park_probe_among(slot, cpu, any_cpu_preferring(cpu))
}

/// [`park_probe_on_real_cpu`] with an affinity of its own.
fn park_probe_among(slot: usize, cpu: usize, spec: TaskSpec) -> bool {
    crate::spawn_with_spec(Probe { slot, parks: 1 }, spec);
    wait_for(1_000_000_000, || {
        polls(slot) == 1
            && PROBE_WAKER[slot]
                .lock()
                .as_ref()
                .and_then(crate::scheduler_wake_cell)
                .is_some_and(|cell| {
                    let token = cell.parked_location.load(Ordering::Acquire);
                    token != crate::NOT_PARKED && token % MAX_CPUS == cpu
                })
    })
}

/// How long a wake may take to reach a task on real CPUs before it counts as
/// stranded. Far below any periodic backstop, far above an IPI round trip
/// even under an emulator.
const WAKE_BOUND_NS: u64 = 100_000_000;

/// A wake aimed at a halted CPU wakes it with one reschedule IPI: under
/// tickless idle there is no tick to wait for, so the task runs only because
/// of the IPI the wake sent. A CPU the idle governor keeps polling instead —
/// spinning, or in MWAIT on its idle word, which the wake writes — gets none
/// and still runs it at once.
fn smoke_scheduler_wake_to_idle_cpu_runs_by_ipi() -> TestResult {
    reset_probes();
    let me = narf_lib::percpu::current_cpu();
    let aps = live_aps();
    let Some(ap) = aps.first() else {
        return TestResult::Skip("needs a second CPU that really came up");
    };
    if !enter_tickless_idle(aps) {
        leave_tickless_idle(aps);
        return TestResult::Skip("no AP stopped its tick: no tickless clockevent");
    }
    if !park_probe_on_real_cpu(0, ap) {
        leave_tickless_idle(aps);
        reset_probes();
        return TestResult::Fail("the AP did not run and park a task enqueued onto it");
    }
    let tickless = wait_for(1_000_000_000, || {
        crate::CPU_HALTED[ap].load(Ordering::SeqCst) && !narf_time::periodic_tick_wanted(ap)
    });
    let Some(waker) = take_waker(0) else {
        leave_tickless_idle(aps);
        reset_probes();
        return TestResult::Fail("probe published no waker");
    };
    let ipis = crate::__test_resched_ipis_sent(me);
    let halted_at_wake = crate::CPU_HALTED[ap].load(Ordering::SeqCst);
    // Halted in a polling state (MWAIT on the idle word): the wake's store
    // to that word is what wakes it, with no IPI (Linux `set_nr_if_polling`).
    let polling_at_wake = crate::cpu_idle_polling(ap);
    waker.wake();
    let sent = crate::__test_resched_ipis_sent(me).wrapping_sub(ipis);
    let ran = wait_for(WAKE_BOUND_NS, || polls(0) == 2);
    let ran_on = PROBE_LAST_CPU[0].load(Ordering::Acquire);
    leave_tickless_idle(aps);
    reset_probes();
    if !tickless {
        return TestResult::Skip("the AP did not go tickless-idle");
    }
    if sent > 1 {
        return TestResult::Fail("a wake to an idle CPU sent more than one IPI");
    }
    // A CPU the idle governor keeps polling needs no IPI (Linux
    // `TIF_POLLING_NRFLAG`), whether it spins or waits in MWAIT on its idle
    // word; one seen halted in a state that does not poll just before the
    // wake does.
    if sent == 0 && halted_at_wake && !polling_at_wake {
        return TestResult::Fail("a wake to a CPU seen halted sent no IPI");
    }
    if !ran || ran_on != ap {
        return TestResult::Fail("a task woken on a halted CPU did not run there promptly");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_wake_to_idle_cpu_runs_by_ipi
);

/// An AP holds its CPU with interrupts masked, so it takes no IPI and no tick
/// and sends neither. Every other AP is idle. A task that last ran on the held
/// AP is woken, and another is enqueued onto it: both must run on another CPU
/// within a small bound, because the waker and the enqueuer moved them or
/// IPI'd an idle CPU to pull them — the held CPU's tick cannot have, and no
/// timer is involved. Each of the two operations sends at most one IPI.
#[cfg(feature = "kernel-test")]
fn smoke_scheduler_wake_behind_masked_cpu_runs_elsewhere() -> TestResult {
    static MASKED_STARTED: AtomicBool = AtomicBool::new(false);
    static MASKED_RELEASE: AtomicBool = AtomicBool::new(false);
    static MASKED_DONE: AtomicBool = AtomicBool::new(false);
    reset_probes();
    let me = narf_lib::percpu::current_cpu();
    let live = live_aps();
    let mut aps = live.iter();
    let (Some(held), Some(_)) = (aps.next(), aps.next()) else {
        return TestResult::Skip("needs two APs that really came up");
    };
    if !enter_tickless_idle(live) {
        leave_tickless_idle(live);
        return TestResult::Skip("no AP stopped its tick: no tickless clockevent");
    }
    MASKED_STARTED.store(false, Ordering::Release);
    MASKED_RELEASE.store(false, Ordering::Release);
    MASKED_DONE.store(false, Ordering::Release);
    if !park_probe_on_real_cpu(0, held) {
        leave_tickless_idle(live);
        reset_probes();
        return TestResult::Fail("the AP did not run and park a task enqueued onto it");
    }
    // A plain future cannot be preempted; with interrupts masked the CPU
    // also takes no tick and no IPI.
    crate::spawn_with_spec(
        async {
            narf_lib::sync::without_interrupts(|| {
                MASKED_STARTED.store(true, Ordering::Release);
                wait_for(HOLD_LIMIT_NS, || MASKED_RELEASE.load(Ordering::Acquire));
            });
            MASKED_DONE.store(true, Ordering::Release);
        },
        TaskSpec {
            affinity: Affinity::pinned(CpuId(held as u32)),
            ..TaskSpec::kernel_any()
        },
    );
    if !wait_for(1_000_000_000, || MASKED_STARTED.load(Ordering::Acquire)) {
        MASKED_RELEASE.store(true, Ordering::Release);
        leave_tickless_idle(live);
        reset_probes();
        return TestResult::Fail("the AP did not start the masked section");
    }
    // Every other AP is idle with its tick stopped; nothing periodic will
    // come along and look at the held CPU's queues.
    let _ = wait_for(100_000_000, || {
        live.iter().all(|cpu| {
            cpu == held
                || (crate::CPU_HALTED[cpu].load(Ordering::SeqCst)
                    && !narf_time::periodic_tick_wanted(cpu))
        })
    });
    // Both probes are in hand before stealing is on: the parked one's waker,
    // and the one to enqueue, built pinned to this CPU so that no idle CPU
    // takes it off this (never rescheduling) CPU before it is moved.
    let parked_waker = take_waker(0);
    let slot = take_probe_here(1, 0, None);
    crate::enable_work_stealing();
    let placements = crate::__test_wake_placements();

    // The wake: issued at once, while the held CPU is running a task.
    let woke = parked_waker.map(|waker| {
        let ipis = crate::__test_resched_ipis_sent(me);
        waker.wake();
        crate::__test_resched_ipis_sent(me).wrapping_sub(ipis)
    });

    // The enqueue: once the held CPU has passed no scheduling point for longer
    // than the not-rescheduling threshold.
    narf_time::busy_wait_cycles(narf_time::ns_to_cycles(STALL_WAIT_NS));
    let enqueued = slot.map(|slot| {
        let ipis = crate::__test_resched_ipis_sent(me);
        crate::enqueue_on(held, slot, TaskEnqueueReason::Requeued);
        crate::__test_resched_ipis_sent(me).wrapping_sub(ipis)
    });

    // This CPU does not poll: only an AP can run either task.
    let ran = wait_for(WAKE_BOUND_NS, || polls(0) == 2 && polls(1) == 1);
    let held_throughout = !MASKED_DONE.load(Ordering::Acquire);
    let after = crate::__test_wake_placements();
    let woken_cpu = PROBE_LAST_CPU[0].load(Ordering::Acquire);
    let enqueued_cpu = PROBE_LAST_CPU[1].load(Ordering::Acquire);
    MASKED_RELEASE.store(true, Ordering::Release);
    let released = wait_for(1_000_000_000, || MASKED_DONE.load(Ordering::Acquire));
    crate::disable_work_stealing();
    leave_tickless_idle(live);
    reset_probes();

    let (Some(wake_ipis), Some(enqueue_ipis)) = (woke, enqueued) else {
        return TestResult::Fail("probe published no waker, or the spawned probe was not found");
    };
    if !released {
        return TestResult::Fail("the masked section never finished");
    }
    if !ran {
        return TestResult::Fail("a task stayed stranded behind a CPU with interrupts masked");
    }
    if !held_throughout {
        return TestResult::Fail("the AP left its masked section before the check");
    }
    if woken_cpu == held || enqueued_cpu == held || woken_cpu == me || enqueued_cpu == me {
        return TestResult::Fail("a task ran on a CPU that could not have run it");
    }
    if after.0 == placements.0 && after.1 == placements.1 {
        return TestResult::Fail("neither a wake-time move nor a pull kick happened");
    }
    if wake_ipis > 1 || enqueue_ipis > 1 {
        return TestResult::Fail("a single wake or enqueue sent more than one IPI");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_wake_behind_masked_cpu_runs_elsewhere
);

/// A fresh probe's slot, taken off this CPU's ready queue, with `affinity`
/// (any CPU, preferring this one, when `None`) applied once it is in hand.
///
/// The probe is spawned pinned to this CPU. The test thread passes no
/// scheduling point, so an idle CPU may count this CPU as stalled and take an
/// unpinned task from its queue at any moment, as it should; pinned, the
/// probe stays until the test moves it.
fn take_probe_here(
    slot: usize,
    parks: usize,
    affinity: Option<Affinity>,
) -> Option<crate::TaskSlot> {
    let me = narf_lib::percpu::current_cpu();
    let pinned = TaskSpec {
        affinity: Affinity::pinned(CpuId(me as u32)),
        ..TaskSpec::kernel_any()
    };
    let id = crate::spawn_with_spec(Probe { slot, parks }, pinned);
    let mut task = crate::READY[me].lock().as_mut().and_then(|q| {
        let at = q.iter().position(|task| task.id == id)?;
        q.remove(at)
    })?;
    let affinity = affinity.unwrap_or(any_cpu_preferring(me).affinity);
    let (generation, effective) = crate::register_task_affinity(id, affinity, false);
    task.spec.affinity = effective;
    task.affinity_generation = generation;
    Some(task)
}

/// Put a fresh probe straight into `cpu`'s ready queue, as that CPU's own
/// round-start activation of a woken task does (`activate_wake_list`): no
/// enqueue kick. Returns its wake cell.
fn ready_probe_on(slot: usize, cpu: usize, affinity: Option<Affinity>) -> Option<crate::WakeRef> {
    let task = take_probe_here(slot, 0, affinity)?;
    let id = task.id;
    task.awake.cpu.store(cpu as u32, Ordering::Release);
    let cell = task.awake.clone();
    crate::note_runnable_peer(cpu as u32, id.raw());
    crate::READY[cpu].lock().as_mut()?.push_back(task);
    Some(cell)
}

/// A CPU stuck outside a task poll (executor maintenance: sleep pumps,
/// deferred wakes, the timer wheel) with one runnable task in its ready queue
/// gives that task up once it has passed no scheduling point for the
/// not-rescheduling threshold, as it already does a staged wake. Linux moves a
/// CPU's only CFS task to an idle CPU when the source's capacity is taken by
/// something else (`need_active_balance`: `h_nr_runnable == 1` and
/// `check_cpu_capacity`). A healthy CPU keeps it (`nr_running <= 1`).
fn smoke_scheduler_stalled_cpu_gives_up_its_only_ready_task() -> TestResult {
    reset_probes();
    let Some(stuck) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let me = narf_lib::percpu::current_cpu();
    stuck.set_running(false);
    if ready_probe_on(0, stuck.0, None).is_none() {
        stuck.release();
        return TestResult::Fail("could not queue the probe on the stuck CPU");
    }
    stuck.pass_scheduling_point();
    let took_from_healthy = pull(stuck.0, me);
    narf_time::busy_wait_cycles(narf_time::ns_to_cycles(STALL_WAIT_NS));
    let took_from_stalled = pull(stuck.0, me);
    crate::poll_one_round();
    let ran = polls(0);
    stuck.release();
    if took_from_healthy {
        return TestResult::Fail("a healthy CPU's only queued task was pulled");
    }
    if !took_from_stalled || ran != 1 {
        return TestResult::Fail(
            "the only queued task of a CPU stalled outside a task poll was never pulled",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_stalled_cpu_gives_up_its_only_ready_task
);

/// The cache-hot window protects a warm cache a task gets back shortly. A
/// stalled CPU gives it nothing back, so a queued task that ran there a moment
/// ago is pulled anyway, as the staged-wake pull already does (Linux migrates a
/// hot task once balancing keeps failing, `nr_balance_failed >
/// cache_nice_tries`). From a healthy CPU it is not.
fn smoke_scheduler_stalled_cpu_gives_up_a_cache_hot_ready_task() -> TestResult {
    reset_probes();
    let Some(stuck) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let me = narf_lib::percpu::current_cpu();
    let Some(cell) = ready_probe_on(0, stuck.0, None) else {
        stuck.release();
        return TestResult::Fail("could not queue the probe on the stuck CPU");
    };
    stuck.pass_scheduling_point();
    cell.last_run_cycles
        .store(narf_time::now_cycles(), Ordering::Release);
    let took_hot_from_healthy = pull(stuck.0, me);
    narf_time::busy_wait_cycles(narf_time::ns_to_cycles(STALL_WAIT_NS));
    cell.last_run_cycles
        .store(narf_time::now_cycles(), Ordering::Release);
    let took_hot_from_stalled = pull(stuck.0, me);
    crate::poll_one_round();
    let ran = polls(0);
    stuck.release();
    if took_hot_from_healthy {
        return TestResult::Fail("a cache-hot task was pulled from a healthy CPU");
    }
    if !took_hot_from_stalled || ran != 1 {
        return TestResult::Fail("a cache-hot task stayed queued on a stalled CPU");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_stalled_cpu_gives_up_a_cache_hot_ready_task
);

/// The tick-side idle-balance kick sees a stalled CPU's ready queue, not only
/// its staged wakes: Linux's `nohz_balancer_kick` kicks on `nr_running >= 2`
/// and on a runnable task whose CPU lost capacity, whatever woke it. A task
/// only the stalled CPU may run asks nobody to come.
fn smoke_scheduler_tick_kick_sees_ready_queue_work() -> TestResult {
    reset_probes();
    let Some(stuck) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let me = narf_lib::percpu::current_cpu();
    let pinned = Affinity::pinned(CpuId(stuck.0 as u32));
    let queued_pinned = ready_probe_on(0, stuck.0, Some(pinned)).is_some();
    let for_pinned = crate::idle_pull_mask(stuck.0);
    let queued_free = ready_probe_on(1, stuck.0, None).is_some();
    let held = crate::idle_balance_work_held(stuck.0);
    let for_free = crate::idle_pull_mask(stuck.0);
    let stuck_cpu = stuck.0;
    stuck.release();
    if !queued_pinned || !queued_free {
        return TestResult::Fail("could not queue the probes on the stuck CPU");
    }
    if !for_pinned.is_empty() {
        return TestResult::Fail("a queued task pinned to the stalled CPU asked for a kick");
    }
    if !held {
        return TestResult::Fail("the tick did not see work queued on its CPU");
    }
    if !for_free.contains(me) || for_free.contains(stuck_cpu) {
        return TestResult::Fail(
            "a queued task any CPU may run did not ask the other CPUs to come",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_tick_kick_sees_ready_queue_work
);

static MAINT_PROBE: SharedRegistryLock<Option<crate::TaskSlot>> = SharedRegistryLock::new(None);
static MAINT_STARTED: AtomicBool = AtomicBool::new(false);
static MAINT_RELEASE: AtomicBool = AtomicBool::new(false);
static MAINT_DONE: AtomicBool = AtomicBool::new(false);
static MAINT_HOLDER_WAKER: SharedRegistryLock<Option<Waker>> = SharedRegistryLock::new(None);
static MAINT_HOLDER_DONE: AtomicBool = AtomicBool::new(false);
static MAINT_PUSHED: AtomicBool = AtomicBool::new(false);

/// A deferred wake whose callback keeps its CPU in executor maintenance (no
/// task current, interrupts on) after making the probe runnable there the way
/// the CPU's own activation does.
struct MaintenanceSpin;

impl alloc::task::Wake for MaintenanceSpin {
    fn wake(self: Arc<Self>) {
        let cpu = narf_lib::percpu::current_cpu();
        let task = MAINT_PROBE.lock().take();
        if let Some(task) = task {
            task.awake.cpu.store(cpu as u32, Ordering::Release);
            crate::note_runnable_peer(cpu as u32, task.id.raw());
            if let Some(queue) = crate::READY[cpu].lock().as_mut() {
                queue.push_back(task);
            }
        }
        MAINT_STARTED.store(true, Ordering::Release);
        wait_for(HOLD_LIMIT_NS, || MAINT_RELEASE.load(Ordering::Acquire));
        MAINT_DONE.store(true, Ordering::Release);
    }
}

/// Stashes a [`MaintenanceSpin`] on its CPU's deferred-wake queue and parks;
/// the CPU then reaches that queue in its idle path with nothing current.
struct MaintenanceHolder {
    pushed: bool,
}

impl Future for MaintenanceHolder {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        if this.pushed {
            MAINT_HOLDER_DONE.store(true, Ordering::Release);
            return Poll::Ready(());
        }
        this.pushed = true;
        *MAINT_HOLDER_WAKER.lock() = Some(cx.waker().clone());
        let spin = Waker::from(Arc::new(MaintenanceSpin));
        if narf_lib::deferred_wake::try_push_one(spin).is_ok() {
            MAINT_PUSHED.store(true, Ordering::Release);
        }
        Poll::Pending
    }
}

/// End to end on real CPUs, tickless idle on: an AP sits in executor
/// maintenance with interrupts enabled and nothing current, holding one
/// runnable task any CPU may run in its ready queue — a task its own drain
/// activated. Every other AP is idle with its tick stopped, and this CPU does
/// not steal. The held AP's tick must have an idle CPU take the task within a
/// couple of tick periods (Linux `nohz_balancer_kick` → `kick_ilb`, and the
/// kicked CPU's `need_active_balance` for a CPU whose capacity is gone).
fn smoke_scheduler_ready_task_behind_cpu_in_maintenance_runs_elsewhere() -> TestResult {
    reset_probes();
    let me = narf_lib::percpu::current_cpu();
    let live = live_aps();
    let mut aps = live.iter();
    let (Some(held), Some(_)) = (aps.next(), aps.next()) else {
        return TestResult::Skip("needs two APs that really came up");
    };
    if !enter_tickless_idle(live) {
        leave_tickless_idle(live);
        return TestResult::Skip("no AP stopped its tick: no tickless clockevent");
    }
    for flag in [
        &MAINT_STARTED,
        &MAINT_RELEASE,
        &MAINT_DONE,
        &MAINT_HOLDER_DONE,
        &MAINT_PUSHED,
    ] {
        flag.store(false, Ordering::Release);
    }
    let Some(task) = take_probe_here(0, 0, None) else {
        leave_tickless_idle(live);
        reset_probes();
        return TestResult::Fail("spawned probe not found on this CPU");
    };
    *MAINT_PROBE.lock() = Some(task);
    crate::enable_work_stealing();
    crate::spawn_with_spec(
        MaintenanceHolder { pushed: false },
        TaskSpec {
            affinity: Affinity::pinned(CpuId(held as u32)),
            ..TaskSpec::kernel_any()
        },
    );
    let started = wait_for(1_000_000_000, || MAINT_STARTED.load(Ordering::Acquire));
    // This CPU does not poll: only an AP can run the probe.
    let ran = started && wait_for(WAKE_BOUND_NS, || polls(0) == 1);
    let held_throughout = !MAINT_DONE.load(Ordering::Acquire);
    let ran_on = PROBE_LAST_CPU[0].load(Ordering::Acquire);
    MAINT_RELEASE.store(true, Ordering::Release);
    let released = wait_for(1_000_000_000, || MAINT_DONE.load(Ordering::Acquire));
    let holder = MAINT_HOLDER_WAKER.lock().take();
    if let Some(waker) = holder {
        waker.wake();
    }
    let holder_done = wait_for(1_000_000_000, || MAINT_HOLDER_DONE.load(Ordering::Acquire));
    // A probe nobody took still runs once the held CPU is free.
    let _ = wait_for(1_000_000_000, || polls(0) == 1);
    let stray = MAINT_PROBE.lock().take();
    drop(stray);
    crate::disable_work_stealing();
    leave_tickless_idle(live);
    reset_probes();
    if !MAINT_PUSHED.load(Ordering::Acquire) || !started {
        return TestResult::Fail("the AP did not enter the maintenance section");
    }
    if !released || !holder_done {
        return TestResult::Fail("the maintenance section never finished");
    }
    if !ran {
        return TestResult::Fail(
            "a runnable task stayed stranded behind a CPU stuck in executor maintenance",
        );
    }
    if !held_throughout {
        return TestResult::Fail("the AP left its maintenance section before the check");
    }
    if ran_on == held || ran_on == me {
        return TestResult::Fail("the task ran on a CPU that could not have run it");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_ready_task_behind_cpu_in_maintenance_runs_elsewhere
);

/// A wake issued with interrupts masked — from an interrupt handler, as every
/// device completion is — for a task whose CPU has passed no scheduling point
/// for the not-rescheduling threshold asks an idle CPU to come and take it, as
/// Linux's `try_to_wake_up` → `select_idle_sibling` places a wake from
/// interrupt context. It must not wait for the stalled CPU's own tick.
#[cfg(feature = "kernel-test")]
fn smoke_scheduler_masked_wake_for_stalled_cpu_kicks_an_idle_cpu() -> TestResult {
    reset_probes();
    let live = live_aps();
    if live.is_empty() {
        return TestResult::Skip("needs an AP that really came up");
    }
    if narf_arch::interrupts_enabled() {
        return TestResult::Skip("the harness runs with interrupts enabled");
    }
    let Some(stuck) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    if park_probe_on(0, 1, stuck.0, None).is_none() {
        stuck.release();
        return TestResult::Fail("could not park the probe on the stuck CPU");
    }
    let_cool();
    narf_time::busy_wait_cycles(narf_time::ns_to_cycles(STALL_WAIT_NS));
    let idle_ap = wait_for(100_000_000, || {
        live.iter().any(crate::cpu_halted_and_schedulable)
    });
    crate::enable_work_stealing();
    let before = crate::__test_wake_placements();
    let woke = take_waker(0).map(Waker::wake).is_some();
    let after = crate::__test_wake_placements();
    crate::disable_work_stealing();
    stuck.release();
    if !woke {
        return TestResult::Fail("probe published no waker");
    }
    if !idle_ap {
        return TestResult::Skip("no AP was idle");
    }
    if after.1 == before.1 {
        return TestResult::Fail(
            "a masked wake for a stalled CPU asked no idle CPU to take the task",
        );
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_masked_wake_for_stalled_cpu_kicks_an_idle_cpu
);

/// The CPU of the test below that wakes, the one that goes idle, and the IPIs
/// that one got.
static IDLING_WAKER: AtomicUsize = AtomicUsize::new(NO_CPU);
static IDLING_CPU: AtomicUsize = AtomicUsize::new(NO_CPU);
static IDLING_IPIS: AtomicUsize = AtomicUsize::new(0);
static IDLING_NEXT_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Count the IPIs of [`IDLING_CPU`]. One to any other CPU goes out, and if the
/// waker sends it, it is the moment at which [`IDLING_CPU`] commits to idle in
/// its executor.
fn idling_hook(target: u32) {
    let idling = IDLING_CPU.load(Ordering::Acquire);
    if target as usize == idling {
        IDLING_IPIS.fetch_add(1, Ordering::AcqRel);
        return;
    }
    if idling < MAX_CPUS && narf_lib::percpu::current_cpu() == IDLING_WAKER.load(Ordering::Acquire)
    {
        let _ = crate::idle_word_arm(idling, false);
        crate::__test_set_cpu_halted(idling, true);
        crate::WAKE_PENDING[idling].store(false, Ordering::SeqCst);
    }
    let next = IDLING_NEXT_HOOK.load(Ordering::Acquire);
    if next != 0 {
        // SAFETY: saved from RESCHED_IPI_HOOK, which only holds `fn(u32)`.
        let next: fn(u32) = unsafe { core::mem::transmute::<usize, fn(u32)>(next) };
        next(target);
    }
}

/// The wake above, whose stalled CPU goes idle just after the idle CPU was
/// asked to pull. It must be kicked then: the notification that the wake leaves
/// there would keep every later wake from sending an IPI.
fn smoke_scheduler_masked_wake_kicks_an_owner_that_went_idle() -> TestResult {
    reset_probes();
    let live = live_aps();
    if live.is_empty() {
        return TestResult::Skip("needs an AP that really came up");
    }
    if narf_arch::interrupts_enabled() {
        return TestResult::Skip("the harness runs with interrupts enabled");
    }
    let Some(stuck) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    if park_probe_on(0, 1, stuck.0, None).is_none() {
        stuck.release();
        return TestResult::Fail("could not park the probe on the stuck CPU");
    }
    let_cool();
    narf_time::busy_wait_cycles(narf_time::ns_to_cycles(STALL_WAIT_NS));
    let _ = wait_for(100_000_000, || {
        live.iter().any(crate::cpu_halted_and_schedulable)
    });
    crate::enable_work_stealing();
    let next = crate::RESCHED_IPI_HOOK.load(Ordering::Acquire);
    IDLING_NEXT_HOOK.store(next, Ordering::Release);
    IDLING_IPIS.store(0, Ordering::Release);
    IDLING_WAKER.store(narf_lib::percpu::current_cpu(), Ordering::Release);
    IDLING_CPU.store(stuck.0, Ordering::Release);
    crate::RESCHED_IPI_HOOK.store(idling_hook as usize, Ordering::Release);
    let woke = take_waker(0).map(Waker::wake).is_some();
    crate::RESCHED_IPI_HOOK.store(next, Ordering::Release);
    let went_idle = crate::__test_cpu_halted(stuck.0);
    let kicks = IDLING_IPIS.load(Ordering::Acquire);
    IDLING_CPU.store(NO_CPU, Ordering::Release);
    crate::__test_set_cpu_halted(stuck.0, false);
    crate::idle_word_disarm(stuck.0);
    crate::WAKE_PENDING[stuck.0].store(false, Ordering::SeqCst);
    crate::disable_work_stealing();
    stuck.release();
    if !woke {
        return TestResult::Fail("probe published no waker");
    }
    if !went_idle {
        return TestResult::Skip("no AP was idle in a state that takes an IPI");
    }
    if kicks != 1 {
        return TestResult::Fail("a CPU that went idle over a masked wake was not kicked once");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_masked_wake_kicks_an_owner_that_went_idle
);

/// Hold real CPU `ap` inside its executor: a plain (non-yielding) future
/// pinned to it spins in its poll until [`release_cpu`]. `false` if the CPU
/// never started it.
fn hold_cpu(ap: usize) -> bool {
    HOLD_STARTED.store(false, Ordering::Release);
    HOLD_RELEASE.store(false, Ordering::Release);
    HOLD_DONE.store(false, Ordering::Release);
    crate::spawn_with_spec(
        async {
            HOLD_STARTED.store(true, Ordering::Release);
            wait_for(HOLD_LIMIT_NS, || HOLD_RELEASE.load(Ordering::Acquire));
            HOLD_DONE.store(true, Ordering::Release);
        },
        TaskSpec {
            affinity: Affinity::pinned(CpuId(ap as u32)),
            ..TaskSpec::kernel_any()
        },
    );
    if wait_for(1_000_000_000, || HOLD_STARTED.load(Ordering::Acquire)) {
        return true;
    }
    HOLD_RELEASE.store(true, Ordering::Release);
    false
}

/// End a [`hold_cpu`]; `true` once the held poll returned.
fn release_cpu() -> bool {
    HOLD_RELEASE.store(true, Ordering::Release);
    wait_for(1_000_000_000, || HOLD_DONE.load(Ordering::Acquire))
}

/// A real CPU that came up, other than this one.
fn live_peer() -> Option<usize> {
    let me = narf_lib::percpu::current_cpu();
    let live = narf_lib::smp::ever_online_bitmap() & narf_lib::smp::online_bitmap();
    (0..MAX_CPUS).find(|&cpu| cpu != me && live.contains(cpu))
}

/// The stall watchdog's runnable-task probe (Linux `wq_watchdog_timer_fn`
/// per task) on a CPU stuck inside its executor — in a task poll that does
/// not return, the real stall: a woken task parked on it is named, with the
/// instant it became runnable, and the stamp stays put while it waits; a
/// task that has never run is as visible as a woken one. A parked task
/// nobody woke is not runnable and is never named.
fn smoke_scheduler_oldest_runnable_names_stranded_task() -> TestResult {
    use crate::RunnableHold;
    reset_probes();
    let Some(ap) = live_peer() else {
        return TestResult::Skip("needs a second CPU that really came up");
    };
    let pinned = TaskSpec {
        affinity: Affinity::pinned(CpuId(ap as u32)),
        ..TaskSpec::kernel_any()
    };

    // T runs once on the AP and parks there.
    let parked_id = crate::spawn_with_spec(Probe { slot: 0, parks: 1 }, pinned);
    let parked = wait_for(1_000_000_000, || {
        polls(0) == 1
            && PROBE_WAKER[0]
                .lock()
                .as_ref()
                .and_then(crate::scheduler_wake_cell)
                .is_some_and(|cell| {
                    let token = cell.parked_location.load(Ordering::Acquire);
                    token != crate::NOT_PARKED && token % MAX_CPUS == ap
                })
    });
    if !parked || !hold_cpu(ap) {
        let _ = release_cpu();
        reset_probes();
        return TestResult::Fail("the AP did not park the probe and enter a held poll");
    }
    let unwoken = crate::dbg_oldest_runnable(ap);
    let woke_at = narf_time::now_cycles();
    let woke = take_waker(0).map(Waker::wake).is_some();
    let woken = crate::dbg_oldest_runnable(ap);
    // Never dispatched: the stamp stays put while time passes.
    narf_time::busy_wait_cycles(narf_time::ns_to_cycles(20_000_000));
    let later = crate::dbg_oldest_runnable(ap);
    let released = release_cpu() && wait_for(1_000_000_000, || polls(0) == 2);

    // A task spawned for the held AP, which never runs it.
    let held = hold_cpu(ap);
    let spawned_at = narf_time::now_cycles();
    let queued_id = crate::spawn_with_spec(Probe { slot: 1, parks: 0 }, pinned);
    let queued = crate::dbg_oldest_runnable(ap);
    let released_again = release_cpu() && wait_for(1_000_000_000, || polls(1) == 1);
    reset_probes();

    if unwoken.is_some() {
        return TestResult::Fail("a parked task nobody woke was reported runnable");
    }
    if !woke || !released || !held || !released_again {
        return TestResult::Fail("the held AP did not run its tasks once released");
    }
    match woken {
        Some(o) if o.task == parked_id.raw() && o.hold == RunnableHold::ParkedWake => {
            if o.since_cycles < woke_at || !o.allowed {
                return TestResult::Fail("woken parked task named with a wrong stamp or affinity");
            }
            if later.map(|l| (l.task, l.since_cycles)) != Some((o.task, o.since_cycles)) {
                return TestResult::Fail("an undispatched task's runnable stamp moved");
            }
        }
        _ => {
            return TestResult::Fail(
                "a woken task parked on a CPU stuck in a task poll was not named",
            )
        }
    }
    match queued {
        Some(o)
            if o.task == queued_id.raw()
                && matches!(o.hold, RunnableHold::WakeInbox | RunnableHold::Ready)
                && o.since_cycles >= spawned_at
                && o.since_cycles <= narf_time::now_cycles() =>
        {
            TestResult::Pass
        }
        _ => TestResult::Fail("a spawned task that never ran was not named on its held CPU"),
    }
}
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_oldest_runnable_names_stranded_task
);

/// Linux judges a worker pool only once workqueues run; boot work before
/// that runs in kthreads that do schedule. NARF's equivalent of "not yet
/// running" is a CPU outside its executor: the boot CPU running initcalls
/// (or this test harness) synchronously, or a CPU whose executor has never
/// started. Tasks queued on such a CPU wait by design, so the runnable-task
/// probe must not name them however long they have waited.
fn smoke_scheduler_oldest_runnable_skips_cpu_outside_executor() -> TestResult {
    reset_probes();
    let me = narf_lib::percpu::current_cpu();
    // This CPU runs the harness outside its executor, as boot runs
    // initcalls: a task pinned here cannot run until a round is driven.
    crate::spawn_with_spec(
        Probe { slot: 0, parks: 0 },
        TaskSpec {
            affinity: Affinity::pinned(CpuId(me as u32)),
            ..TaskSpec::kernel_any()
        },
    );
    narf_time::busy_wait_cycles(narf_time::ns_to_cycles(2_000_000));
    let on_harness_cpu = crate::dbg_oldest_runnable(me);
    let ran_meanwhile = polls(0) != 0;
    reset_probes();

    // A CPU whose executor never started, with a task enqueued onto it.
    let Some(stuck) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let pinned = Affinity::pinned(CpuId(stuck.0 as u32));
    let queued_id = crate::spawn_with_spec(Probe { slot: 1, parks: 0 }, any_cpu_preferring(me));
    let Some(mut slot) = crate::READY[me].lock().as_mut().and_then(|q| q.pop_front()) else {
        stuck.release();
        return TestResult::Fail("spawned probe not found on this CPU");
    };
    let (generation, effective) = crate::register_task_affinity(queued_id, pinned, false);
    slot.spec.affinity = effective;
    slot.affinity_generation = generation;
    crate::enqueue_on(stuck.0, slot, TaskEnqueueReason::Requeued);
    let on_unstarted_cpu = crate::dbg_oldest_runnable(stuck.0);
    stuck.release();

    if ran_meanwhile {
        return TestResult::Skip("the harness CPU ran its queue meanwhile");
    }
    if on_harness_cpu.is_some() {
        return TestResult::Fail(
            "a task queued on a CPU running synchronous code outside its executor was named",
        );
    }
    if on_unstarted_cpu.is_some() {
        return TestResult::Fail("a task queued on a CPU whose executor never started was named");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_oldest_runnable_skips_cpu_outside_executor
);

/// Puts `sched/nr_migrate` and `sched/migration_cost_ns` back on drop.
struct TunablesGuard;

impl Drop for TunablesGuard {
    fn drop(&mut self) {
        crate::tunables::set_nr_migrate(crate::tunables::SCHED_NR_MIGRATE_BREAK);
        crate::tunables::set_migration_cost_ns(crate::tunables::DEFAULT_MIGRATION_COST_NS);
    }
}

fn ready_len(cpu: usize) -> usize {
    crate::READY[cpu].lock().as_ref().map_or(0, |q| q.len())
}

/// The idle-balance tunables as Linux's `load_balance` uses them: a kicked
/// idle pass (`CPU_IDLE`) moves half the busy CPU's runnable tasks
/// (`calculate_imbalance` for one-CPU groups), at most `nr_migrate`; a
/// newly-idle pass moves one (`detach_tasks` on a preemptible kernel);
/// `nr_migrate` 0 moves nothing. `migration_cost_ns` -1 (`u32::MAX`) makes
/// every task cache-hot and 0 none (`task_hot`).
fn smoke_scheduler_idle_balance_tunables() -> TestResult {
    use crate::{steal::NumaAwareSteal, tunables, IdleBalance};
    reset_probes();
    let _restore = TunablesGuard;
    let Some(stuck) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let me = narf_lib::percpu::current_cpu();
    let victim = stuck.0;
    let strategy = NumaAwareSteal::new();
    stuck.set_running(true);
    for slot in 0..PROBES {
        if ready_probe_on(slot, victim, None).is_none() {
            stuck.release();
            return TestResult::Fail("could not queue the probes on the busy CPU");
        }
    }
    let pass = |kind: IdleBalance, nr_migrate: u32| {
        stuck.pass_scheduling_point();
        crate::steal_from_victim(victim, me, &strategy, kind, nr_migrate as usize)
    };
    // 4 queued + 1 running: half of 5 is 2, but nr_migrate 1 caps the pass
    // at 1. Then 3 queued + 1 running: half of 4 is 2.
    let idle_capped = pass(IdleBalance::Idle, 1);
    let idle = pass(IdleBalance::Idle, tunables::SCHED_NR_MIGRATE_BREAK);
    let left_after_idle = ready_len(victim);
    // 1 queued + 1 running left: every task hot, then none.
    tunables::set_migration_cost_ns(u32::MAX);
    let hot_cycles = tunables::migration_cost_cycles();
    let hot = pass(IdleBalance::NewlyIdle, tunables::SCHED_NR_MIGRATE_BREAK);
    tunables::set_migration_cost_ns(0);
    let cold_cycles = tunables::migration_cost_cycles();
    let cold = pass(IdleBalance::NewlyIdle, tunables::SCHED_NR_MIGRATE_BREAK);
    // nr_migrate 0: the pass looks at nobody.
    let refilled =
        ready_probe_on(0, victim, None).is_some() && ready_probe_on(1, victim, None).is_some();
    tunables::set_nr_migrate(0);
    stuck.pass_scheduling_point();
    let disabled = crate::steal_pass(
        me,
        &strategy,
        CpuMask::single(victim),
        |cpu| cpu as usize == victim,
        IdleBalance::Idle,
    );
    let left_disabled = ready_len(victim);
    stuck.release();
    reset_probes();
    if idle_capped != 1 {
        return TestResult::Fail("nr_migrate 1 did not cap an idle-balance pass at one task");
    }
    if idle != 2 || left_after_idle != 1 {
        return TestResult::Fail("an idle-balance pass did not move half the runnable tasks");
    }
    if hot_cycles != u64::MAX || hot != 0 {
        return TestResult::Fail("migration_cost_ns -1 did not make every task cache-hot");
    }
    if cold_cycles != 0 || cold != 1 {
        return TestResult::Fail("migration_cost_ns 0 left a task cache-hot");
    }
    if !refilled || disabled || left_disabled != 2 {
        return TestResult::Fail("nr_migrate 0 still moved a task");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/tunables", smoke_scheduler_idle_balance_tunables);

/// `wake_on` (block `rq_affinity` 0 / 2): the woken task runs on the CPU
/// asked for, moved at its next runnable enqueue — here the activation of
/// its staged wake — not inside the wake. A task whose affinity forbids
/// that CPU, or a CPU that is not online, keeps its own; the request is
/// consumed either way.
fn smoke_scheduler_wake_on_moves_wakee() -> TestResult {
    reset_probes();
    let me = narf_lib::percpu::current_cpu();
    let aps = live_aps();
    let Some(ap) = aps.first() else {
        return TestResult::Skip("needs a second CPU that really came up");
    };
    let offline = (1..MAX_CPUS)
        .rev()
        .find(|cpu| !narf_lib::smp::is_online(*cpu as u32));
    let pinned = Affinity::pinned(CpuId(me as u32));
    let (Some((_, moved_cell)), Some((_, pinned_cell))) = (
        park_probe_on(0, 1, me, None),
        park_probe_on(1, 1, me, Some(pinned)),
    ) else {
        reset_probes();
        return TestResult::Fail("could not park the probes on this CPU");
    };
    let parked_offline = match offline {
        Some(_) => park_probe_on(2, 1, me, None).map(|(_, cell)| cell),
        None => None,
    };
    let (Some(w0), Some(w1)) = (take_waker(0), take_waker(1)) else {
        reset_probes();
        return TestResult::Fail("the probes published no waker");
    };
    crate::wake_on(&w0, ap as u32);
    crate::wake_on(&w1, ap as u32);
    let w2 = parked_offline.as_ref().and_then(|_| take_waker(2));
    if let (Some(w), Some(cpu)) = (w2.as_ref(), offline) {
        crate::wake_on(w, cpu as u32);
    }
    // This CPU activates the staged wakes; the movable one goes to the AP.
    let ran = wait_for(WAKE_BOUND_NS, || {
        crate::poll_one_round();
        polls(0) == 2 && polls(1) == 2 && (w2.is_none() || polls(2) == 2)
    });
    let moved_to = PROBE_LAST_CPU[0].load(Ordering::Acquire);
    let pinned_on = PROBE_LAST_CPU[1].load(Ordering::Acquire);
    let offline_on = PROBE_LAST_CPU[2].load(Ordering::Acquire);
    let consumed = [
        Some(&moved_cell),
        Some(&pinned_cell),
        parked_offline.as_ref(),
    ]
    .into_iter()
    .flatten()
    .all(|cell| cell.wake_cpu.load(Ordering::Acquire) == crate::NO_WAKE_CPU);
    reset_probes();
    if !ran {
        return TestResult::Fail("a task woken with wake_on did not run");
    }
    if moved_to != ap {
        return TestResult::Fail("wake_on did not run the task on the CPU asked for");
    }
    if pinned_on != me {
        return TestResult::Fail("wake_on moved a task its affinity pins");
    }
    if w2.is_some() && offline_on != me {
        return TestResult::Fail("wake_on moved a task to an offline CPU");
    }
    if !consumed {
        return TestResult::Fail("a wake_on request outlived the enqueue it was for");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/wake_on", smoke_scheduler_wake_on_moves_wakee);

/// Three real APs or more, of which `small` is made the only small CPU of the
/// machine until this goes.
struct SmallCpu {
    small: usize,
    aps: CpuMask,
}

impl SmallCpu {
    fn choose() -> Result<Self, &'static str> {
        let aps = live_aps();
        let small = aps.first().filter(|_| aps.count() >= 3);
        let small = small.ok_or("needs three APs that really came up")?;
        if crate::topology::current().asym_capacity() {
            return Err("the CPUs are of unequal capacity as they are");
        }
        // Let what earlier tests did on that CPU decay: a new task starts with
        // a share of what is left of it.
        narf_time::busy_wait_cycles(narf_time::ns_to_cycles(100_000_000));
        Ok(Self { small, aps })
    }

    /// The APs, but starting on the small one.
    fn spec(&self) -> TaskSpec {
        TaskSpec {
            affinity: Affinity {
                allowed: CpuSet::from_mask(self.aps),
                preferred: Some(CpuId(self.small as u32)),
            },
            ..TaskSpec::kernel_any()
        }
    }

    fn shrink(&self, capacity: u64) {
        crate::cpu_capacity::set_cpu_capacity(self.small as u32, capacity, 1024);
        crate::cpu_capacity::rebuild_sched_domains();
    }
}

impl Drop for SmallCpu {
    fn drop(&mut self) {
        self.shrink(1024);
        reset_probes();
    }
}

/// One wake of a task that parked on the small CPU: the CPU that it then ran
/// on.
fn wake_from_small_cpu(cpus: &SmallCpu) -> Result<usize, &'static str> {
    static WOKEN: AtomicBool = AtomicBool::new(false);
    WOKEN.store(false, Ordering::Release);
    cpus.shrink(1024);
    reset_probes();
    // A new task counts as using half of its CPU.
    if !park_probe_among(0, cpus.small, cpus.spec()) {
        return Err("the AP did not run and park a task enqueued onto it");
    }
    let waker = take_waker(0).ok_or("probe published no waker")?;
    cpus.shrink(1);
    crate::enable_work_stealing();
    // The harness has interrupts masked, where a wake places nothing. Another
    // AP wakes the task.
    let waking = cpus.aps.without(cpus.small).first().unwrap_or(0);
    crate::spawn_with_spec(
        async move {
            waker.wake();
            WOKEN.store(true, Ordering::Release);
        },
        TaskSpec {
            affinity: Affinity::pinned(CpuId(waking as u32)),
            ..TaskSpec::kernel_any()
        },
    );
    let ran = wait_for(1_000_000_000, || {
        WOKEN.load(Ordering::Acquire) && polls(0) == 2
    });
    if !ran {
        return Err("a task woken on a small CPU did not run");
    }
    Ok(PROBE_LAST_CPU[0].load(Ordering::Acquire))
}

/// `asym_fits_cpu` in `select_idle_sibling`: a wakee whose own CPU is idle, but
/// smaller than what the task used, runs on a bigger CPU. The small CPU is told
/// of the wake before the task is placed, and may take it first, so one of many
/// wakes has to get away.
fn smoke_scheduler_wake_leaves_a_cpu_that_is_too_small() -> TestResult {
    reset_probes();
    let cpus = match SmallCpu::choose() {
        Ok(cpus) => cpus,
        Err(why) => return TestResult::Skip(why),
    };
    for _ in 0..50 {
        match wake_from_small_cpu(&cpus) {
            Err(why) => return TestResult::Fail(why),
            Ok(cpu) if cpu != cpus.small => return TestResult::Pass,
            Ok(_) => {}
        }
    }
    TestResult::Fail("a task woke up on an idle CPU that is too small for it")
}
kernel_test_in!(
    "scheduler/capacity",
    smoke_scheduler_wake_leaves_a_cpu_that_is_too_small
);

/// `check_misfit_status` and `active_load_balance_cpu_stop`: a task that runs
/// on and on, alone on a small CPU, is moved to a bigger one.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_scheduler_misfit_task_leaves_a_small_cpu() -> TestResult {
    static STARTED_ON: AtomicUsize = AtomicUsize::new(NO_CPU);
    static WENT_TO: AtomicUsize = AtomicUsize::new(NO_CPU);
    reset_probes();
    let cpus = match SmallCpu::choose() {
        Ok(cpus) => cpus,
        Err(why) => return TestResult::Skip(why),
    };
    STARTED_ON.store(NO_CPU, Ordering::Release);
    WENT_TO.store(NO_CPU, Ordering::Release);
    cpus.shrink(400);
    crate::enable_work_stealing();
    let id = crate::spawn_stackful_with_spec(
        async {
            let first = narf_lib::percpu::current_cpu();
            STARTED_ON.store(first, Ordering::Release);
            let _ = wait_for(2_000_000_000, || narf_lib::percpu::current_cpu() != first);
            WENT_TO.store(narf_lib::percpu::current_cpu(), Ordering::Release);
        },
        cpus.spec(),
        crate::StackfulOptions::default(),
    );
    let done = wait_for(3_000_000_000, || WENT_TO.load(Ordering::Acquire) != NO_CPU);
    // Let it finish before the next test resets the queues.
    let _ = wait_for(1_000_000_000, || crate::task_affinity(id).is_none());
    let small = cpus.small;
    drop(cpus);
    if !done {
        return TestResult::Fail("the busy task never came to an end");
    }
    if STARTED_ON.load(Ordering::Acquire) != small {
        return TestResult::Skip("the task did not start on the small CPU");
    }
    if WENT_TO.load(Ordering::Acquire) == small {
        return TestResult::Fail("a task that needs a bigger CPU stayed on a small one");
    }
    TestResult::Pass
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!(
    "scheduler/capacity",
    smoke_scheduler_misfit_task_leaves_a_small_cpu
);

/// Give `cpus` these capacities, and have the scheduler look at them.
fn resize(cpus: &[(usize, u64)]) {
    for &(cpu, capacity) in cpus {
        crate::cpu_capacity::set_cpu_capacity(cpu as u32, capacity, 1024);
    }
    crate::cpu_capacity::rebuild_sched_domains();
}

/// `asym_fits_cpu`: a synchronous wake brings its wakee to a CPU only if that is
/// big enough for it.
fn smoke_scheduler_sync_wake_spares_a_small_cpu() -> TestResult {
    reset_probes();
    if live_aps().is_empty() || crate::topology::current().asym_capacity() {
        return TestResult::Skip("needs a second CPU, and CPUs that are equal");
    }
    let Some(stuck) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let me = narf_lib::percpu::current_cpu();
    // A new task counts as using half of what is left of this CPU.
    let partner = crate::new_wake_cell(TaskId(u64::MAX - 1), stuck.0 as u32, true);
    let needs = partner.cputime.as_deref().map_or(0, |time| time.util_est());
    let wanted = || {
        narf_lib::sync::without_interrupts(|| {
            crate::CURRENT_TASK[me].store(u64::MAX, Ordering::Release);
            crate::publish_runnable_peer(me, false);
            let wanted = crate::sync_wake_affine_wanted(stuck.0, me, &partner);
            crate::CURRENT_TASK[me].store(0, Ordering::Release);
            wanted
        })
    };
    let whole = wanted();
    resize(&[(me, 1)]);
    let tiny = wanted();
    resize(&[(me, 1024)]);
    stuck.release();
    if needs == 0 {
        return TestResult::Skip("this CPU has nothing left for a new task");
    }
    if !whole {
        return TestResult::Fail("a waker alone on its CPU did not want its partner there");
    }
    if tiny {
        return TestResult::Fail("a synchronous wake moved a task to a CPU that is too small");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/capacity",
    smoke_scheduler_sync_wake_spares_a_small_cpu
);

/// `select_task_rq_dl`: a deadline task that wakes up on a CPU that is too small
/// for it runs on a bigger one.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_scheduler_deadline_wake_leaves_a_small_cpu() -> TestResult {
    reset_probes();
    let aps = live_aps();
    if aps.is_empty() || crate::topology::current().asym_capacity() {
        return TestResult::Skip("needs a second CPU, and CPUs that are equal");
    }
    let Some(stuck) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let me = narf_lib::percpu::current_cpu();
    let Some((id, cell)) = park_probe_on(0, 1, stuck.0, None) else {
        stuck.release();
        return TestResult::Fail("could not park the probe on the stuck CPU");
    };
    // As `sched_setattr` does for a user task, here with all of a CPU.
    let Some(mut entry) = crate::PARKED[stuck.0]
        .lock()
        .as_mut()
        .and_then(|parked| parked.remove(&id))
    else {
        stuck.release();
        return TestResult::Fail("the probe is not where it was parked");
    };
    entry.slot.spec.class = crate::SchedClass::Deadline;
    crate::enqueue_on(stuck.0, entry.slot, TaskEnqueueReason::Migrated);
    // This CPU is smaller than the others too, so that the task does not come
    // here. The capacity of one that never came up makes no difference.
    resize(&[(me, 512), (stuck.0, 446)]);
    let (home, notified) = crate::publish_owned_wake(&cell);
    // Only now, or the wake would send an interrupt to a CPU that is not there.
    cell.user_rt.store(true, Ordering::Release);
    cell.dl_capacity.store(1024, Ordering::Release);
    let dealt_with = crate::wake_deadline_task(&cell, home, 1024, notified);
    let moved = cell.cpu.load(Ordering::Acquire) as usize != stuck.0;
    let ran = moved && wait_for(1_000_000_000, || polls(0) == 2);
    let ran_on = PROBE_LAST_CPU[0].load(Ordering::Acquire);
    resize(&[(me, 1024), (stuck.0, 1024)]);
    stuck.release();
    if !dealt_with || !moved {
        return TestResult::Fail("a deadline task stayed on a CPU that is too small for it");
    }
    if !ran || !aps.contains(ran_on) {
        return TestResult::Fail("a deadline task did not run on a CPU that is big enough");
    }
    TestResult::Pass
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!(
    "scheduler/capacity",
    smoke_scheduler_deadline_wake_leaves_a_small_cpu
);

/// A timer wakes with interrupts masked, where a wake places nothing. A task of
/// `class`, deadline or realtime, that needs all of a CPU and is woken so on one
/// that is too small still runs on a bigger one: its activation sends it there.
fn timer_wake_on_a_small_cpu(class: crate::SchedClass) -> TestResult {
    reset_probes();
    let aps = live_aps();
    if aps.is_empty() || crate::topology::current().asym_capacity() {
        return TestResult::Skip("needs a second CPU, and CPUs that are equal");
    }
    let me = narf_lib::percpu::current_cpu();
    let Some((id, cell)) = park_probe_on(0, 1, me, None) else {
        reset_probes();
        return TestResult::Fail("could not park the probe on this CPU");
    };
    let Some(waker) = take_waker(0) else {
        reset_probes();
        return TestResult::Fail("probe published no waker");
    };
    // As `sched_setattr` does for a user task, here with all of a CPU.
    let found = crate::PARKED[me]
        .lock()
        .as_mut()
        .and_then(|parked| parked.get_mut(&id))
        .map(|entry| {
            entry.slot.spec.class = class;
            if class == crate::SchedClass::Realtime {
                entry.slot.spec.priority = Priority(-50);
            }
        })
        .is_some();
    cell.user_rt.store(true, Ordering::Release);
    if class == crate::SchedClass::Deadline {
        cell.dl_capacity.store(1024, Ordering::Release);
    } else {
        cell.rt_priority.store(50, Ordering::Release);
        // The default for realtime tasks, which is all of a CPU.
        if let Some(cputime) = cell.cputime.as_deref() {
            crate::uclamp::note_realtime(&cputime.clamps);
        }
    }
    resize(&[(me, 512)]);
    crate::enable_work_stealing();
    narf_lib::sync::without_interrupts(|| waker.wake());
    crate::poll_one_round();
    let ran = wait_for(1_000_000_000, || polls(0) == 2);
    let ran_on = PROBE_LAST_CPU[0].load(Ordering::Acquire);
    resize(&[(me, 1024)]);
    crate::__test_clear_need_resched(me);
    reset_probes();
    if !found {
        return TestResult::Fail("the probe is not where it was parked");
    }
    if !ran {
        return TestResult::Fail("a task that a timer woke did not run");
    }
    if !aps.contains(ran_on) {
        return TestResult::Fail("a task that a timer woke ran on a CPU too small for it");
    }
    TestResult::Pass
}

fn smoke_scheduler_timer_wake_of_a_deadline_task_leaves_a_small_cpu() -> TestResult {
    timer_wake_on_a_small_cpu(crate::SchedClass::Deadline)
}
kernel_test_in!(
    "scheduler/capacity",
    smoke_scheduler_timer_wake_of_a_deadline_task_leaves_a_small_cpu
);

fn smoke_scheduler_timer_wake_of_a_realtime_task_leaves_a_small_cpu() -> TestResult {
    timer_wake_on_a_small_cpu(crate::SchedClass::Realtime)
}
kernel_test_in!(
    "scheduler/capacity",
    smoke_scheduler_timer_wake_of_a_realtime_task_leaves_a_small_cpu
);

/// `select_task_rq_rt` and `cpupri_find_fitness`: a realtime task leaves a CPU
/// that is too small for its minimum, though it could run there, but only for
/// one that is not. Among the others a CPU that is big enough comes first.
fn smoke_scheduler_realtime_task_looks_for_a_big_cpu() -> TestResult {
    reset_probes();
    let aps = live_aps();
    let mut others = aps.iter();
    let (Some(first), second) = (others.next(), others.next()) else {
        return TestResult::Skip("needs a second CPU");
    };
    if crate::topology::current().asym_capacity() {
        return TestResult::Skip("the CPUs are of unequal capacity as they are");
    }
    let me = narf_lib::percpu::current_cpu();
    let pair = CpuMask::single(first).with(me);
    let wanted =
        |allowed: CpuMask, needed: u32| crate::rt_wake_target(me, allowed, Priority(-50), needed);
    let equal = wanted(pair, 1024);
    resize(&[(me, 512)]);
    let (boosted, modest) = (wanted(pair, 1024), wanted(pair, 512));
    // The only other CPU is no better.
    resize(&[(first, 768)]);
    let no_better = wanted(pair, 1024);
    let bigger = second.map(|second| {
        let either = CpuMask::single(first).with(second);
        let choice =
            |needed: u32| crate::lowest_priority_allowed(me, either, Priority(-50), needed);
        (choice(1024) == Some(second), choice(2048).is_some())
    });
    resize(&[(me, 1024), (first, 1024)]);
    if equal.is_some() {
        return TestResult::Fail("a realtime task left a CPU where it can run");
    }
    if boosted != Some(first) || modest.is_some() {
        return TestResult::Fail("a realtime task does not go by the size of its CPU");
    }
    if no_better.is_some() {
        return TestResult::Fail("a realtime task moved to another CPU that is too small");
    }
    if bigger.is_some_and(|(chosen, _)| !chosen) {
        return TestResult::Fail("the CPU that is big enough was not taken first");
    }
    if bigger.is_some_and(|(_, found)| !found) {
        return TestResult::Fail("without a CPU that is big enough there was none at all");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/capacity",
    smoke_scheduler_realtime_task_looks_for_a_big_cpu
);

/// A new deadline probe with this deadline, that no queue has yet.
fn deadline_probe(slot: usize, deadline: u64) -> Option<crate::TaskSlot> {
    let me = narf_lib::percpu::current_cpu();
    crate::spawn_with_spec(Probe { slot, parks: 0 }, any_cpu_preferring(me));
    let mut task = crate::READY[me].lock().as_mut()?.pop_back()?;
    task.spec.class = crate::SchedClass::Deadline;
    task.spec.budget.deadline_cycles = Some(deadline);
    Some(task)
}

/// A minute from now, in cycles.
fn in_a_minute() -> u64 {
    narf_time::now_cycles() + narf_time::ns_to_cycles(60_000_000_000)
}

/// An idle CPU leaves a deadline task to a CPU that is bigger for it and gets to
/// it soon, neither taking one that is staged there nor one in its ready queue.
/// It takes one from a bigger CPU that does not reschedule, or that has one with
/// an earlier deadline, and from an equal CPU.
fn smoke_scheduler_small_cpu_leaves_a_deadline_task_to_a_big_one() -> TestResult {
    reset_probes();
    if live_aps().is_empty() || crate::topology::current().asym_capacity() {
        return TestResult::Skip("needs a second CPU, and CPUs that are equal");
    }
    let Some(stuck) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let me = narf_lib::percpu::current_cpu();
    let deadline = in_a_minute();
    let Some(slot) = deadline_probe(0, deadline) else {
        stuck.release();
        return TestResult::Fail("spawned probe not found on this CPU");
    };
    slot.awake.dl_capacity.store(1024, Ordering::Release);
    // Whether this CPU leaves the task there. `None` if it was so slow to look
    // that the other one counts as stuck.
    let leaves = || {
        for _ in 0..PARTNER_TRIES {
            stuck.pass_scheduling_point();
            let took = pull(stuck.0, me);
            let slow = crate::cpu_not_rescheduling(stuck.0, narf_time::now_cycles());
            if !took {
                return Some(true);
            }
            if !slow {
                return Some(false);
            }
            let back = crate::READY[me].lock().as_mut()?.pop_back()?;
            crate::enqueue_on(stuck.0, back, TaskEnqueueReason::Requeued);
        }
        None
    };
    resize(&[(me, 512)]);
    crate::enqueue_on(stuck.0, slot, TaskEnqueueReason::Requeued);
    let staged = staged_enqueues(stuck.0) == 1;
    let leaves_staged = leaves();
    crate::drain_wake_list(stuck.0);
    let leaves_queued = leaves();
    // It runs one with an earlier deadline.
    crate::deadline::publish(stuck.0, Some(deadline - 1), Some(deadline));
    stuck.pass_scheduling_point();
    let took_waiting = pull(stuck.0, me);
    crate::deadline::publish(stuck.0, None, None);
    let give_back = || {
        let slot = crate::READY[me].lock().as_mut().and_then(|q| q.pop_back());
        if let Some(slot) = slot {
            crate::enqueue_on(stuck.0, slot, TaskEnqueueReason::Requeued);
            crate::drain_wake_list(stuck.0);
        }
    };
    give_back();
    narf_time::busy_wait_cycles(narf_time::ns_to_cycles(2 * crate::NOT_RESCHEDULING_NS));
    let took_stranded = pull(stuck.0, me);
    give_back();
    resize(&[(me, 1024)]);
    stuck.pass_scheduling_point();
    let took_as_equal = pull(stuck.0, me);
    crate::poll_one_round();
    let ran = polls(0);
    stuck.release();
    if !staged {
        return TestResult::Fail("cross-CPU enqueue was not staged on the wake inbox");
    }
    if leaves_staged.is_none() || leaves_queued.is_none() {
        return TestResult::Skip("this machine is too slow for a CPU that reschedules");
    }
    if leaves_staged != Some(true) || leaves_queued != Some(true) {
        return TestResult::Fail("a deadline task was stolen by a CPU that is too small for it");
    }
    if !took_waiting {
        return TestResult::Fail("a deadline task waited for another one beside an idle CPU");
    }
    if !took_stranded {
        return TestResult::Fail("a deadline task waited for a CPU that does not reschedule");
    }
    if !took_as_equal || ran != 1 {
        return TestResult::Fail("a deadline task was not stolen by a CPU that is big enough");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/capacity",
    smoke_scheduler_small_cpu_leaves_a_deadline_task_to_a_big_one
);

/// `push_dl_task`: a deadline task that would wait for one with an earlier
/// deadline runs on another CPU, whether it comes to the queue or is in it when
/// its CPU goes on. One with the earliest deadline stays.
#[cfg(feature = "kernel-test")]
fn smoke_scheduler_deadline_task_that_waits_is_pushed() -> TestResult {
    reset_probes();
    let me = narf_lib::percpu::current_cpu();
    let aps = crate::isolation::balanced(live_aps());
    if aps.is_empty() {
        return TestResult::Skip("needs a second CPU that really came up");
    }
    let deadline = in_a_minute();
    let (Some(coming), Some(waiting), Some(mut first)) = (
        deadline_probe(0, deadline),
        deadline_probe(1, deadline),
        deadline_probe(2, deadline - 2),
    ) else {
        reset_probes();
        return TestResult::Fail("spawned probe not found on this CPU");
    };
    let mut running = crate::user_policy::tests::slot();
    running.spec.class = crate::SchedClass::Deadline;
    let ran_away = |slot: usize| {
        wait_for(2_000_000_000, || polls(slot) == 1)
            && aps.contains(PROBE_LAST_CPU[slot].load(Ordering::Acquire))
    };
    // As if a task with an earlier deadline ran here.
    let runs = |next: Option<u64>| crate::deadline::publish(me, Some(deadline - 1), next);
    runs(None);
    crate::enable_work_stealing();
    crate::enqueue_on(me, coming, TaskEnqueueReason::Requeued);
    let came = ran_away(0);
    // Nothing moves a task while stealing is off.
    crate::disable_work_stealing();
    crate::enqueue_on(me, waiting, TaskEnqueueReason::Requeued);
    runs(Some(deadline));
    crate::enable_work_stealing();
    crate::deadline::push_waiting(me, &running);
    let pushed = ran_away(1);
    runs(None);
    let stays = crate::deadline::enqueue_target(me, &mut first).is_none();
    drop(first);
    crate::deadline::publish(me, None, None);
    crate::disable_work_stealing();
    reset_probes();
    if !came {
        return TestResult::Fail("a deadline task was queued behind one with an earlier deadline");
    }
    if !pushed {
        return TestResult::Fail("a deadline task that waits was not pushed");
    }
    if !stays {
        return TestResult::Fail("the task with the earliest deadline left its CPU");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "scheduler/deadline",
    smoke_scheduler_deadline_task_that_waits_is_pushed
);

/// `pull_dl_task`: a CPU whose deadline task stops takes one that waits
/// elsewhere, unless that comes first there or has a later deadline than its own.
fn smoke_scheduler_deadline_task_that_waits_is_pulled() -> TestResult {
    reset_probes();
    let Some(stuck) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let me = narf_lib::percpu::current_cpu();
    let deadline = in_a_minute();
    let Some(slot) = deadline_probe(0, deadline) else {
        stuck.release();
        return TestResult::Fail("spawned probe not found on this CPU");
    };
    crate::enqueue_on(stuck.0, slot, TaskEnqueueReason::Requeued);
    crate::drain_wake_list(stuck.0);
    let here = || {
        crate::READY[me]
            .lock()
            .as_ref()
            .is_some_and(|ready| !ready.is_empty())
    };
    // What runs there has the later deadline: it goes first at the next pick.
    crate::deadline::publish(stuck.0, Some(deadline + 1), Some(deadline));
    crate::deadline::pull_tasks(me);
    let took_first = here();
    crate::deadline::publish(stuck.0, Some(deadline - 2), Some(deadline));
    crate::deadline::publish(me, Some(deadline - 1), None);
    crate::deadline::pull_tasks(me);
    let took_later = here();
    crate::deadline::publish(me, None, None);
    crate::deadline::pull_tasks(me);
    let took = here();
    crate::poll_one_round();
    let ran = polls(0) == 1;
    stuck.release();
    if took_first {
        return TestResult::Fail("a deadline task was pulled from a CPU that it runs on next");
    }
    if took_later {
        return TestResult::Fail("a deadline task was pulled to wait behind another one");
    }
    if !took || !ran {
        return TestResult::Fail("a CPU without a deadline task pulled none");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/deadline",
    smoke_scheduler_deadline_task_that_waits_is_pulled
);

/// A realtime task that never stops: it is runnable again after each poll.
struct Hog;

static HOG_STOPS: AtomicBool = AtomicBool::new(false);
static HOG_RUNS: AtomicBool = AtomicBool::new(false);

impl Future for Hog {
    type Output = ();

    fn poll(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<()> {
        HOG_RUNS.store(true, Ordering::Release);
        if HOG_STOPS.load(Ordering::Acquire) {
            HOG_RUNS.store(false, Ordering::Release);
            return Poll::Ready(());
        }
        ctx.waker().wake_by_ref();
        Poll::Pending
    }
}

/// The deadline server on a CPU that a realtime task keeps busy: an ordinary
/// task gets to run there after the period less the runtime, and never without
/// the server.
fn smoke_scheduler_realtime_hog_starves_nobody() -> TestResult {
    use crate::deadline::set_fair_server_params;
    const MS: u64 = 1_000_000;
    reset_probes();
    let me = narf_lib::percpu::current_cpu();
    let Some(cpu) = live_aps().first() else {
        return TestResult::Skip("needs a second CPU that really came up");
    };
    let there = || TaskSpec {
        affinity: Affinity::pinned(CpuId(cpu as u32)),
        ..TaskSpec::kernel_any()
    };
    HOG_STOPS.store(false, Ordering::Release);
    HOG_RUNS.store(false, Ordering::Release);
    let off = set_fair_server_params(cpu, Some(0), Some(100 * MS)).is_ok();
    // Nothing spawns a realtime task without a reservation, which would limit it.
    crate::spawn_with_spec(Hog, any_cpu_preferring(me));
    let hog = crate::READY[me].lock().as_mut().and_then(|q| q.pop_back());
    if let Some(mut hog) = hog {
        hog.spec.class = crate::SchedClass::Realtime;
        crate::enqueue_on(cpu, hog, TaskEnqueueReason::Migrated);
    }
    let hog_runs = wait_for(2_000_000_000, || HOG_RUNS.load(Ordering::Acquire));
    crate::spawn_with_spec(Probe { slot: 0, parks: 0 }, there());
    let starved = !wait_for(50 * MS, || polls(0) != 0);
    let start = narf_time::monotonic_ns();
    let on = set_fair_server_params(cpu, Some(10 * MS), None).is_ok();
    let served = wait_for(5_000_000_000, || polls(0) == 1);
    let waited = narf_time::monotonic_ns().saturating_sub(start);
    HOG_STOPS.store(true, Ordering::Release);
    let stopped =
        || !HOG_RUNS.load(Ordering::Acquire) && !crate::cpu_running_task(CpuId(cpu as u32));
    let _ = wait_for(1_000_000_000, stopped);
    reset_probes();
    if !off || !on || !hog_runs {
        return TestResult::Fail("setup: no realtime task that keeps a CPU busy");
    }
    if !starved {
        return TestResult::Fail("an ordinary task ran before a realtime one without the server");
    }
    if !served {
        return TestResult::Fail("a realtime task starved an ordinary one");
    }
    if waited < 80 * MS {
        return TestResult::Fail("the deadline server did not wait for zero laxity");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/deadline",
    smoke_scheduler_realtime_hog_starves_nobody
);

/// Which CPUs a synchronous wake brings its wakee to (Linux
/// `select_task_rq_fair` and `wake_affine_idle` with `WF_SYNC`): this one while
/// the waker is all it runs, unless it is isolated, or the wakee's CPU is, or
/// it is going offline.
fn smoke_scheduler_sync_wake_affine_rules() -> TestResult {
    reset_probes();
    let Some(stuck) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let me = narf_lib::percpu::current_cpu();
    let partner = crate::new_wake_cell(TaskId(u64::MAX - 1), stuck.0 as u32, true);
    let state = crate::policy::cpu_state(CpuId(me as u32));
    // The test thread is no task. Interrupts stay masked while it pretends to
    // be one.
    let wanted = |running: bool, peer: bool, state_now: CpuState| {
        narf_lib::sync::without_interrupts(|| {
            crate::CURRENT_TASK[me].store(if running { u64::MAX } else { 0 }, Ordering::Release);
            crate::publish_runnable_peer(me, peer);
            crate::policy::__test_set_cpu_state(CpuId(me as u32), state_now);
            let wanted = crate::sync_wake_affine_wanted(stuck.0, me, &partner);
            crate::policy::__test_set_cpu_state(CpuId(me as u32), state);
            crate::publish_runnable_peer(me, false);
            crate::CURRENT_TASK[me].store(0, Ordering::Release);
            wanted
        })
    };
    let lone = wanted(true, false, CpuState::Active);
    let crowded = wanted(true, true, CpuState::Active);
    let interrupt = wanted(false, false, CpuState::Active);
    let draining = wanted(true, false, CpuState::Draining);
    crate::isolation::set_isolated_cpus(&CpuMask::single(me));
    let from_isolated = wanted(true, false, CpuState::Active);
    crate::isolation::set_isolated_cpus(&CpuMask::single(stuck.0));
    let of_isolated = wanted(true, false, CpuState::Active);
    crate::isolation::set_isolated_cpus(&CpuMask::EMPTY);
    partner.direct_eligible.store(false, Ordering::Release);
    let special = wanted(true, false, CpuState::Active);
    stuck.release();
    if !lone {
        return TestResult::Fail("a waker alone on its CPU did not want its partner there");
    }
    if crowded {
        return TestResult::Fail("synchronous wakes pile up on a CPU that has other work");
    }
    if interrupt {
        return TestResult::Fail("a wake from an interrupt counted as one of a task");
    }
    if draining {
        return TestResult::Fail("a CPU going offline collected a wakee");
    }
    if from_isolated || of_isolated {
        return TestResult::Fail("a synchronous wake crossed an isolated CPU's border");
    }
    if special {
        return TestResult::Fail("a wakee with a budget, class or priority of its own was moved");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/wake", smoke_scheduler_sync_wake_affine_rules);

/// Put probe `slot` to sleep on `home`, with what a plain user task publishes
/// and a kernel task leaves off: a waker may switch to it directly.
fn sleeping_partner_on(
    slot: usize,
    home: usize,
    affinity: Option<Affinity>,
) -> Option<(TaskId, crate::WakeRef)> {
    let (id, cell) = park_probe_on(slot, 1, home, affinity)?;
    cell.direct_eligible.store(true, Ordering::Release);
    Some((id, cell))
}

static PARTNER_WOKEN: AtomicBool = AtomicBool::new(false);
static PARTNER_WAKER_RELEASE: AtomicBool = AtomicBool::new(false);

/// Wake the task `id` synchronously from a task on `cpu`, which runs on for as
/// long as `hold` says, until [`PARTNER_WAKER_RELEASE`].
fn sync_wake_from(cpu: usize, waker: Waker, id: TaskId, hold: bool) {
    PARTNER_WOKEN.store(false, Ordering::Release);
    PARTNER_WAKER_RELEASE.store(false, Ordering::Release);
    crate::spawn_with_spec(
        async move {
            crate::wake_urgent_task(&waker, id.raw());
            PARTNER_WOKEN.store(true, Ordering::Release);
            if hold {
                wait_for(HOLD_LIMIT_NS, || {
                    PARTNER_WAKER_RELEASE.load(Ordering::Acquire)
                });
            }
        },
        TaskSpec {
            affinity: Affinity::pinned(CpuId(cpu as u32)),
            ..TaskSpec::kernel_any()
        },
    );
}

/// How often a test wakes a new partner before it gives up. A wake moves its
/// wakee only if no lock on the way is taken and no other task waits on the
/// waker's CPU, and other CPUs can interfere with both.
const PARTNER_TRIES: usize = 50;

/// Give the CPUs time to go idle again, or to drop a lock.
fn before_next_try() {
    narf_time::busy_wait_cycles(narf_time::ns_to_cycles(1_000_000));
}

/// A waker on a secondary CPU that sleeps after a synchronous wake gets its
/// partner there, as one on the boot CPU does. A partner that may not run
/// there stays on its CPU.
fn smoke_scheduler_sync_wake_brings_partner_to_a_secondary_cpu() -> TestResult {
    let me = narf_lib::percpu::current_cpu();
    let Some(ap) = live_aps().first() else {
        return TestResult::Skip("needs a second CPU that really came up");
    };
    let mut came = false;
    let mut ran_on = NO_CPU;
    for _ in 0..PARTNER_TRIES {
        // The reset ends stealing too. So no idle CPU is looked for, and only
        // the waker's CPU can run the partner: this one does not poll.
        reset_probes();
        let Some((id, cell)) = sleeping_partner_on(0, me, None) else {
            reset_probes();
            return TestResult::Fail("could not park the partner on this CPU");
        };
        let Some(waker) = take_waker(0) else {
            reset_probes();
            return TestResult::Fail("the partner published no waker");
        };
        sync_wake_from(ap, waker, id, false);
        if !wait_for(1_000_000_000, || PARTNER_WOKEN.load(Ordering::Acquire)) {
            reset_probes();
            return TestResult::Fail("the waker did not run on the secondary CPU");
        }
        came = cell.cpu.load(Ordering::Acquire) as usize == ap
            && wait_for(1_000_000_000, || polls(0) == 2);
        ran_on = PROBE_LAST_CPU[0].load(Ordering::Acquire);
        // Let the waker finish before the queues are reset.
        let _ = wait_for(1_000_000_000, || !crate::cpu_running_task(CpuId(ap as u32)));
        if came {
            break;
        }
        before_next_try();
    }
    let pinned = Affinity::pinned(CpuId(me as u32));
    let bound = sleeping_partner_on(1, me, Some(pinned)).map(|(id, _)| id);
    let (Some(bound), Some(waker)) = (bound, take_waker(1)) else {
        reset_probes();
        return TestResult::Fail("could not park the pinned partner on this CPU");
    };
    sync_wake_from(ap, waker, bound, false);
    let woken = wait_for(1_000_000_000, || PARTNER_WOKEN.load(Ordering::Acquire));
    let stayed = polls(1) == 1;
    crate::poll_one_round();
    let ran_here = polls(1) == 2 && PROBE_LAST_CPU[1].load(Ordering::Acquire) == me;
    let _ = wait_for(1_000_000_000, || !crate::cpu_running_task(CpuId(ap as u32)));
    reset_probes();
    if !came || ran_on != ap {
        return TestResult::Fail("a waker on a secondary CPU did not get its partner there");
    }
    if !woken || !stayed || !ran_here {
        return TestResult::Fail("a synchronous wake moved a partner its affinity pins");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/wake",
    smoke_scheduler_sync_wake_brings_partner_to_a_secondary_cpu
);

/// A waker that goes on running after its synchronous wake does not keep the
/// partner it brought over: a CPU with nothing to do takes it.
fn smoke_scheduler_sync_waker_that_runs_on_gives_partner_up() -> TestResult {
    let me = narf_lib::percpu::current_cpu();
    let Some(ap) = live_aps().first() else {
        return TestResult::Skip("needs a second CPU that really came up");
    };
    let mut queued_there = false;
    let mut taken = false;
    let mut ran = false;
    for _ in 0..PARTNER_TRIES {
        reset_probes();
        let Some((id, cell)) = sleeping_partner_on(0, me, None) else {
            reset_probes();
            return TestResult::Fail("could not park the partner on this CPU");
        };
        let Some(waker) = take_waker(0) else {
            reset_probes();
            return TestResult::Fail("the partner published no waker");
        };
        sync_wake_from(ap, waker, id, true);
        let woken = wait_for(1_000_000_000, || PARTNER_WOKEN.load(Ordering::Acquire));
        queued_there = woken && cell.cpu.load(Ordering::Acquire) as usize == ap && polls(0) == 1;
        if queued_there {
            let_cool();
            // What an idle CPU does (`try_steal_one`); no other CPU steals in
            // this test.
            taken = wait_for(WAKE_BOUND_NS, || pull(ap, me));
            crate::poll_one_round();
            ran = polls(0) == 2 && PROBE_LAST_CPU[0].load(Ordering::Acquire) == me;
        }
        PARTNER_WAKER_RELEASE.store(true, Ordering::Release);
        // Let the waker finish before the queues are reset.
        let _ = wait_for(1_000_000_000, || !crate::cpu_running_task(CpuId(ap as u32)));
        if !woken || queued_there {
            break;
        }
        before_next_try();
    }
    reset_probes();
    if !queued_there {
        return TestResult::Fail("the partner was not queued behind its running waker");
    }
    if !taken || !ran {
        return TestResult::Fail("a waker that runs on kept its partner from an idle CPU");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/wake",
    smoke_scheduler_sync_waker_that_runs_on_gives_partner_up
);

/// The CPU on which a synchronous wake left its partner, as the waker saw it.
static PARTNER_PLACED_ON: AtomicUsize = AtomicUsize::new(NO_CPU);

/// Wake the task `id` synchronously from a task on this CPU that runs alone
/// there, at `realtime` priority if given, and return the CPU on which the wake
/// left it. Placement on idle CPUs is on for the wake alone.
fn sync_wake_here(
    waker: Waker,
    id: TaskId,
    cell: crate::WakeRef,
    realtime: Option<crate::Priority>,
) -> usize {
    let me = narf_lib::percpu::current_cpu();
    PARTNER_PLACED_ON.store(NO_CPU, Ordering::Release);
    crate::spawn_with_spec(
        async move {
            crate::publish_runnable_peer(me, false);
            if let Some(priority) = realtime {
                let mut published = crate::current_sched_snapshot(me);
                published.class = crate::SchedClass::Realtime;
                published.priority = priority;
                crate::publish_sched_snapshot(me, published);
            }
            crate::enable_work_stealing();
            crate::wake_urgent_task(&waker, id.raw());
            crate::disable_work_stealing();
            PARTNER_PLACED_ON.store(cell.cpu.load(Ordering::Acquire) as usize, Ordering::Release);
        },
        TaskSpec {
            affinity: Affinity::pinned(CpuId(me as u32)),
            ..TaskSpec::kernel_any()
        },
    );
    crate::poll_one_round();
    PARTNER_PLACED_ON.load(Ordering::Acquire)
}

/// An affine wake by a waker that will not switch to its partner directly, here
/// a kernel future, takes the partner to an idle CPU of the waker's cache, not
/// behind the waker (Linux `select_idle_sibling` after `wake_affine`).
fn smoke_scheduler_sync_wake_prefers_an_idle_cpu_of_the_cache() -> TestResult {
    if !narf_arch::interrupts_enabled() {
        return TestResult::Skip("a caller with interrupts masked looks for no idle CPU");
    }
    reset_probes();
    let me = narf_lib::percpu::current_cpu();
    let near = live_aps() & crate::topology::current().llc_peers(me);
    if near.is_empty() {
        return TestResult::Skip("no other CPU shares this one's cache");
    }
    let Some(stuck) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let mut placed_on = NO_CPU;
    for _ in 0..PARTNER_TRIES {
        PROBE_POLLS[0].store(0, Ordering::Release);
        let Some((id, cell)) = sleeping_partner_on(0, stuck.0, None) else {
            break;
        };
        let Some(waker) = take_waker(0) else {
            break;
        };
        placed_on = sync_wake_here(waker, id, cell, None);
        if near.contains(placed_on) {
            break;
        }
        // No CPU was idle at that moment and it queued here: let it finish.
        crate::poll_one_round();
        before_next_try();
    }
    let ran = near.contains(placed_on) && wait_for(1_000_000_000, || polls(0) == 2);
    let ran_on = PROBE_LAST_CPU[0].load(Ordering::Acquire);
    stuck.release();
    reset_probes();
    if !near.contains(placed_on) {
        return TestResult::Fail("an affine wake passed over the idle CPUs of the waker's cache");
    }
    if !ran || ran_on != placed_on {
        return TestResult::Fail("the wakee did not run on the idle CPU it was moved to");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/wake",
    smoke_scheduler_sync_wake_prefers_an_idle_cpu_of_the_cache
);

/// `WF_SYNC` does not keep a realtime wakee behind a waker of the same priority
/// on its own CPU: it goes to a CPU where it can run now (Linux
/// `select_task_rq_rt`). One that can preempt its waker stays.
fn smoke_scheduler_sync_wake_places_a_blocked_realtime_wakee() -> TestResult {
    let me = narf_lib::percpu::current_cpu();
    if live_aps().is_empty() {
        return TestResult::Skip("needs a second CPU that really came up");
    }
    if !narf_arch::interrupts_enabled() {
        return TestResult::Skip("a caller with interrupts masked places no wake");
    }
    let rt50 = crate::Priority(-50);
    let mut left_on = [NO_CPU; 2];
    for (waker_priority, left_on) in [None, Some(rt50)].into_iter().zip(&mut left_on) {
        for _ in 0..PARTNER_TRIES {
            reset_probes();
            let Some((id, cell)) = park_probe_on(0, 1, me, None) else {
                break;
            };
            let Some(waker) = take_waker(0) else {
                break;
            };
            if let Some(entry) = crate::PARKED[me]
                .lock()
                .as_mut()
                .and_then(|parked| parked.get_mut(&id))
            {
                entry.slot.spec.class = crate::SchedClass::Realtime;
                entry.slot.spec.priority = rt50;
            }
            cell.rt_priority.store(50, Ordering::Release);
            cell.user_rt.store(true, Ordering::Release);
            *left_on = sync_wake_here(waker, id, cell, waker_priority);
            // Let it finish, here or where it went.
            let _ = wait_for(1_000_000_000, || {
                crate::poll_one_round();
                polls(0) == 2
            });
            // An idle CPU may have taken a wakee that stayed before this looked
            // where it is, and a contended queue keeps one that should go.
            let expected = match waker_priority {
                None => *left_on == me,
                Some(_) => *left_on != me && *left_on != NO_CPU,
            };
            if expected {
                break;
            }
            before_next_try();
        }
    }
    reset_probes();
    let [by_fair, by_equal] = left_on;
    if by_fair != me {
        return TestResult::Fail("a realtime wakee left a CPU whose task it can preempt");
    }
    if by_equal == NO_CPU || by_equal == me {
        return TestResult::Fail("a realtime wakee was left behind an equal realtime waker");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/wake",
    smoke_scheduler_sync_wake_places_a_blocked_realtime_wakee
);

/// A synchronous wake that is not affine, here because the waker's CPU has
/// other work, is an ordinary wake: a partner whose own CPU is busy goes to an
/// idle one (Linux `select_idle_sibling`). It used to stay behind its CPU's
/// running task. The wake comes from a wait queue, as that of a pipe does: its
/// lock masks interrupts, and the wake is placed all the same.
fn smoke_scheduler_sync_wake_finds_an_idle_cpu() -> TestResult {
    reset_probes();
    if !narf_arch::interrupts_enabled() {
        return TestResult::Skip("a caller with interrupts masked places no wake");
    }
    let aps = live_aps();
    if aps.is_empty() {
        return TestResult::Skip("needs a second CPU that really came up");
    }
    let Some(stuck) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let me = narf_lib::percpu::current_cpu();
    let Some((id, cell)) = sleeping_partner_on(0, stuck.0, None) else {
        stuck.release();
        return TestResult::Fail("could not park the partner on the busy CPU");
    };
    let Some(waker) = take_waker(0) else {
        stuck.release();
        return TestResult::Fail("the partner published no waker");
    };
    crate::enable_work_stealing();
    let moved = wait_for(1_000_000_000, || {
        let waker = waker.clone();
        crate::spawn_with_spec(
            async move {
                const READABLE: u32 = 1;
                crate::publish_runnable_peer(me, true);
                let queue = narf_lib::readiness::Readiness::new(0);
                let _ = queue.arm_exclusive(id.raw(), READABLE, &waker);
                let mut wakes = crate::SyncWakes::new();
                let _ =
                    queue.set_event_with_exclusive_wake(READABLE, 0, READABLE, |task, waker| {
                        wakes.add(task, waker)
                    });
                drop(wakes);
            },
            TaskSpec {
                affinity: Affinity::pinned(CpuId(me as u32)),
                ..TaskSpec::kernel_any()
            },
        );
        crate::poll_one_round();
        if cell.cpu.load(Ordering::Acquire) as usize != stuck.0 {
            return true;
        }
        // An idle CPU comes out of its idle loop now and then, and at this
        // moment none was in it. Put the partner back to sleep and try again.
        crate::unlink_parked_wake(stuck.0, &cell);
        cell.flag.store(false, Ordering::SeqCst);
        false
    });
    let ran = wait_for(1_000_000_000, || !moved || polls(0) == 2);
    let ran_on = PROBE_LAST_CPU[0].load(Ordering::Acquire);
    crate::disable_work_stealing();
    crate::publish_runnable_peer(me, false);
    stuck.release();
    if !moved {
        return TestResult::Fail("a synchronous wake left its wakee behind a busy CPU");
    }
    if !ran || !aps.contains(ran_on) {
        return TestResult::Fail("the wakee did not run on the idle CPU it was moved to");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/wake",
    smoke_scheduler_sync_wake_finds_an_idle_cpu
);

/// Runs `ticks` times; each run takes one timer tick's balance decision and
/// then comes back to the executor still runnable, as a preempted task does.
struct TickedProbe {
    slot: usize,
    ticks: usize,
}

impl Future for TickedProbe {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        PROBE_LAST_CPU[this.slot].store(narf_lib::percpu::current_cpu(), Ordering::Release);
        PROBE_POLLS[this.slot].fetch_add(1, Ordering::AcqRel);
        if this.ticks == 0 {
            return Poll::Ready(());
        }
        this.ticks -= 1;
        crate::kick_idle_balance_from_tick();
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

/// A task running alone on a core the platform ranks low is moved, when its
/// poll returns, to the idle core ranked higher. A task on the best ranked
/// core stays, a ranking changed at run time decides the next pass, and a
/// task pinned to its CPU is not moved.
fn smoke_sched_lone_task_moves_to_best_ranked_idle_core() -> TestResult {
    if narf_lib::smp::any_ap_ever_online() {
        return TestResult::Skip("requires exclusive ownership of fake CPU 1");
    }
    let me = narf_lib::percpu::current_cpu();
    if me != 0 {
        return TestResult::Skip("runs on the boot CPU");
    }
    let topology = crate::topology::current();
    if !topology.asym_span(me).contains(1) || topology.smt_mask(me) != CpuMask::single(0) {
        return TestResult::Skip("fake CPU 1 is outside the boot CPU's span");
    }
    reset_probes();
    let stealing = crate::STEAL_ENABLED.load(Ordering::Acquire);
    let packing = topology.asym_packing();
    let ranking = [topology.core_prio(0), topology.core_prio(1)];
    // An idle CPU 1 on a core of its own.
    narf_lib::smp::__test_fake_online(1);
    crate::policy::__test_set_cpu_state(CpuId(1), CpuState::Idle);
    crate::__test_set_cpu_halted(1, true);
    crate::__test_clear_need_resched(1);
    crate::enable_work_stealing();
    crate::sched_set_itmt_support();

    // One pass: a lone task takes a tick and returns to the executor.
    // Reports where the task was queued afterwards.
    let pass = |probe: usize, spec: TaskSpec, prio: [i32; 2]| {
        crate::__reset_queues_for_test();
        crate::sched_set_itmt_core_prio(prio[0], 0);
        crate::sched_set_itmt_core_prio(prio[1], 1);
        let id = crate::spawn_with_spec(
            TickedProbe {
                slot: probe,
                ticks: 1,
            },
            spec,
        );
        crate::poll_one_round();
        let here = crate::READY[me]
            .lock()
            .as_ref()
            .is_some_and(|queue| queue.iter().any(|slot| slot.id == id));
        let pending = crate::ACTIVE_BALANCE[me].push_cpu.load(Ordering::Relaxed) != 0;
        (here, staged_enqueues(1), pending)
    };
    let pinned = TaskSpec {
        affinity: Affinity::pinned(CpuId(me as u32)),
        ..TaskSpec::kernel_any()
    };
    let moved = pass(0, any_cpu_preferring(me), [100, 200]);
    let best = pass(1, any_cpu_preferring(me), [200, 100]);
    let reranked = pass(2, any_cpu_preferring(me), [200, 250]);
    let stays = pass(3, pinned, [100, 200]);
    // Asym packing off: the ranking no longer moves anything.
    crate::sched_clear_itmt_support();
    let off = pass(0, any_cpu_preferring(me), [100, 200]);

    crate::sched_set_itmt_core_prio(ranking[0], 0);
    crate::sched_set_itmt_core_prio(ranking[1], 1);
    if packing {
        crate::sched_set_itmt_support();
    }
    if !stealing {
        crate::disable_work_stealing();
    }
    narf_lib::smp::mark_offline(1);
    crate::__test_set_cpu_halted(1, false);
    crate::policy::__test_set_cpu_state(CpuId(1), CpuState::Offline);
    crate::__test_clear_need_resched(me);
    reset_probes();
    if moved != (false, 1, false) {
        return TestResult::Fail("lone task was not moved to the better ranked idle core");
    }
    if best != (true, 0, false) {
        return TestResult::Fail("task on the best ranked core was moved");
    }
    if reranked != (false, 1, false) {
        return TestResult::Fail("a ranking raised at run time was not followed");
    }
    if stays != (true, 0, false) {
        return TestResult::Fail("a task pinned to its CPU was moved");
    }
    if off != (true, 0, false) {
        return TestResult::Fail("task moved with asym packing off");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/topology",
    smoke_sched_lone_task_moves_to_best_ranked_idle_core
);

/// An active-balance push fires while its task never comes back through the
/// poll-return boundary: the task was handed off directly and stays resident
/// in this CPU's ready queue, or it is staged in this CPU's wake inbox. The
/// executor's round handler (`run_pending_active_push`) moves the queued task
/// to the idle core and drops a push whose task is not in the queue, never
/// forcing it. A pending push also makes its task look runnable to
/// voluntary-yield checks (`has_other_runnable_work_on`).
fn smoke_scheduler_active_push_moves_queued_task_without_poll_return() -> TestResult {
    if narf_lib::smp::any_ap_ever_online() {
        return TestResult::Skip("requires exclusive ownership of fake CPU 1");
    }
    let me = narf_lib::percpu::current_cpu();
    if me != 0 {
        return TestResult::Skip("runs on the boot CPU");
    }
    reset_probes();
    let stealing = crate::STEAL_ENABLED.load(Ordering::Acquire);
    // An idle CPU 1 on a core of its own, as in the lone-task test.
    narf_lib::smp::__test_fake_online(1);
    crate::policy::__test_set_cpu_state(CpuId(1), CpuState::Idle);
    crate::__test_set_cpu_halted(1, true);
    crate::__test_clear_need_resched(1);
    crate::enable_work_stealing();

    // Record a push of `task` to CPU 1, as the tick does.
    let arm = |task: u64| {
        crate::ACTIVE_BALANCE[me]
            .task
            .store(task, Ordering::Relaxed);
        crate::ACTIVE_BALANCE[me]
            .push_cpu
            .store(2, Ordering::Relaxed);
    };
    let pending = || crate::ACTIVE_BALANCE[me].push_cpu.load(Ordering::Relaxed) != 0;
    let mut failure: Option<&'static str> = None;

    // The task sits in this CPU's ready queue, as after a direct handoff.
    // The arm-to-handler window runs with interrupts masked: the tick runs
    // in hard-IRQ context and would clear a push naming a task that is not
    // the current one before the handler sees it.
    if let Some(task) = take_probe_here(0, 0, None) {
        let id = task.id;
        task.awake.cpu.store(me as u32, Ordering::Release);
        crate::note_runnable_peer(me as u32, id.raw());
        match crate::READY[me].lock().as_mut() {
            Some(q) => q.push_back(task),
            None => failure = Some("ready queue not initialised"),
        }
        if failure.is_none() {
            let runnable = narf_lib::sync::without_interrupts(|| {
                arm(id.raw());
                let runnable = crate::has_other_runnable_work_on(me, id.raw());
                crate::run_pending_active_push(me);
                runnable
            });
            let here = crate::READY[me]
                .lock()
                .as_ref()
                .is_some_and(|q| q.iter().any(|slot| slot.id == id));
            if !runnable {
                failure = Some("a pending push did not make its task look runnable");
            } else if pending() || here || staged_enqueues(1) != 1 {
                failure = Some("a push for a queued task was not carried out");
            }
        }
    } else {
        failure = Some("could not prepare the queued probe");
    }

    // The task is staged in this CPU's wake inbox, not in its ready queue:
    // the push is dropped, never forced, and the staged task stays put.
    if failure.is_none() {
        if let Some(task) = take_probe_here(1, 0, None) {
            let id = task.id;
            narf_lib::sync::without_interrupts(|| {
                crate::wake_list_push(me, task, TaskEnqueueReason::Migrated);
                arm(id.raw());
                crate::run_pending_active_push(me);
            });
            let here = crate::READY[me]
                .lock()
                .as_ref()
                .is_some_and(|q| q.iter().any(|slot| slot.id == id));
            if pending() || here || staged_enqueues(me) != 1 || staged_enqueues(1) != 1 {
                failure = Some("a push for an inbox-staged task was forced or lost the task");
            }
        } else {
            failure = Some("could not prepare the inbox-staged probe");
        }
    }

    // A push for the cache that the task's process prefers is dropped when that
    // is not the cache any more (`migrate_llc_task_wrong_dst`). This task never
    // had one.
    if failure.is_none() {
        if let Some(task) = take_probe_here(2, 0, None) {
            let id = task.id;
            task.awake.cpu.store(me as u32, Ordering::Release);
            crate::note_runnable_peer(me as u32, id.raw());
            if let Some(q) = crate::READY[me].lock().as_mut() {
                q.push_back(task);
            }
            narf_lib::sync::without_interrupts(|| {
                arm(id.raw());
                crate::ACTIVE_BALANCE[me]
                    .push_cpu
                    .fetch_or(crate::PUSH_FOR_CACHE, Ordering::Relaxed);
                crate::run_pending_active_push(me);
            });
            let here = crate::READY[me]
                .lock()
                .as_ref()
                .is_some_and(|q| q.iter().any(|slot| slot.id == id));
            if pending() || !here || staged_enqueues(1) != 1 {
                failure = Some("a task went to a cache that its process does not prefer");
            }
        } else {
            failure = Some("could not prepare the probe without a cache");
        }
    }

    if !stealing {
        crate::disable_work_stealing();
    }
    narf_lib::smp::mark_offline(1);
    crate::__test_set_cpu_halted(1, false);
    crate::policy::__test_set_cpu_state(CpuId(1), CpuState::Offline);
    crate::__test_clear_need_resched(me);
    reset_probes();
    failure.map_or(TestResult::Pass, TestResult::Fail)
}
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_active_push_moves_queued_task_without_poll_return
);

/// Wakes whose wait started after another CPU had already dispatched them.
static LATE_STAMPS: AtomicUsize = AtomicUsize::new(0);
static STAMP_ROUNDS: AtomicUsize = AtomicUsize::new(0);
static STAMP_READY: AtomicBool = AtomicBool::new(false);
static STAMP_DONE: AtomicBool = AtomicBool::new(false);

/// A dispatch on another CPU can follow the runnable bit at once, so the start
/// of the wait is in place by then. Written after the bit, it stayed behind a
/// dispatch that was quicker, and the task's next wait, or its whole sleep
/// until then, was charged from it: "ran 1020 ms after its wake" for tasks
/// that had waited microseconds.
fn smoke_scheduler_wake_is_stamped_before_it_is_seen() -> TestResult {
    const ROUNDS: usize = 200_000;
    reset_probes();
    let cell = crate::new_wake_cell(TaskId(24_110), 0, false);
    cell.flag.store(false, Ordering::SeqCst);
    let _ = cell.take_wake_stamp();

    // On one CPU: the wake that sets the bit starts the wait, and a second
    // wake of a task that is runnable already does not move it.
    let first = cell.publish_wake(Ordering::SeqCst);
    let started = cell.wake_cyc.load(Ordering::SeqCst);
    narf_time::busy_wait_cycles(narf_time::ns_to_cycles(10_000));
    let second = cell.publish_wake(Ordering::SeqCst);
    let still = cell.wake_cyc.load(Ordering::SeqCst);
    if first || !second || started == 0 || still != started {
        return TestResult::Fail("a wait does not start with the wake that set the bit");
    }
    cell.flag.store(false, Ordering::SeqCst);
    let _ = cell.take_wake_stamp();

    let Some(ap) = live_aps().first() else {
        return TestResult::Skip("needs a second CPU that really came up");
    };
    LATE_STAMPS.store(0, Ordering::Release);
    STAMP_ROUNDS.store(0, Ordering::Release);
    STAMP_READY.store(false, Ordering::Release);
    STAMP_DONE.store(false, Ordering::Release);
    let seen = cell.clone();
    // The dispatch side: take the bit, then the stamp, as the executor does.
    crate::spawn_with_spec(
        async move {
            STAMP_READY.store(true, Ordering::Release);
            for _ in 0..ROUNDS {
                if !wait_for(HOLD_LIMIT_NS, || seen.flag.swap(false, Ordering::Acquire)) {
                    break;
                }
                if seen.take_wake_stamp() == 0 {
                    LATE_STAMPS.fetch_add(1, Ordering::Relaxed);
                }
                STAMP_ROUNDS.fetch_add(1, Ordering::Release);
            }
            STAMP_DONE.store(true, Ordering::Release);
        },
        TaskSpec {
            affinity: Affinity::pinned(CpuId(ap as u32)),
            ..TaskSpec::kernel_any()
        },
    );
    let mut rounds = 0;
    if wait_for(1_000_000_000, || STAMP_READY.load(Ordering::Acquire)) {
        while rounds < ROUNDS {
            cell.publish_wake(Ordering::SeqCst);
            rounds += 1;
            if !wait_for(1_000_000_000, || {
                STAMP_ROUNDS.load(Ordering::Acquire) == rounds
            }) {
                break;
            }
        }
    }
    let done = wait_for(2 * HOLD_LIMIT_NS, || STAMP_DONE.load(Ordering::Acquire));
    reset_probes();
    if !done || STAMP_ROUNDS.load(Ordering::Acquire) != ROUNDS {
        return TestResult::Fail("the AP did not take every wake");
    }
    if LATE_STAMPS.load(Ordering::Acquire) != 0 {
        return TestResult::Fail("a CPU saw a wake before the start of its wait was written");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_wake_is_stamped_before_it_is_seen
);

static SOFT_RAISED: AtomicBool = AtomicBool::new(false);
static SOFT_TASK_DONE: AtomicBool = AtomicBool::new(false);
static SOFT_RAN: AtomicBool = AtomicBool::new(false);
static SOFT_TIMER: HrTimer = HrTimer::new(soft_fired, ClockId::Monotonic, HrtimerMode::REL_SOFT);

fn soft_fired(_: &HrTimer) -> HrtimerRestart {
    SOFT_RAN.store(true, Ordering::Release);
    HrtimerRestart::NoRestart
}

/// A timer interrupt that comes while a CPU runs its last task only raises the
/// timer softirq. The CPU runs it before it goes idle with an empty queue
/// (Linux `irq_exit`), and does not halt over it until its next interrupt.
fn smoke_scheduler_empty_cpu_runs_raised_timer_softirq() -> TestResult {
    reset_probes();
    let aps = live_aps();
    let Some(ap) = aps.first() else {
        return TestResult::Skip("needs a second CPU that really came up");
    };
    if !enter_tickless_idle(aps)
        || !wait_for(1_000_000_000, || !narf_time::periodic_tick_wanted(ap))
    {
        leave_tickless_idle(aps);
        return TestResult::Skip("the AP did not stop its tick: no tickless clockevent");
    }
    SOFT_RAISED.store(false, Ordering::Release);
    SOFT_TASK_DONE.store(false, Ordering::Release);
    SOFT_RAN.store(false, Ordering::Release);
    // A plain future is not preempted, so the softirq raised under it is still
    // pending when it ends and leaves the CPU with nothing to run.
    crate::spawn_with_spec(
        async {
            // SAFETY: the timer is a static, and cancelled before this test ends.
            unsafe {
                narf_time::hrtimer::hrtimer_start_range_ns(
                    &SOFT_TIMER,
                    200_000,
                    0,
                    HrtimerMode::REL_SOFT,
                );
            }
            SOFT_RAISED.store(
                wait_for(100_000_000, narf_time::softirq_pending_local),
                Ordering::Release,
            );
            SOFT_TASK_DONE.store(true, Ordering::Release);
        },
        TaskSpec {
            affinity: Affinity::pinned(CpuId(ap as u32)),
            ..TaskSpec::kernel_any()
        },
    );
    let ended = wait_for(1_000_000_000, || SOFT_TASK_DONE.load(Ordering::Acquire));
    let ran = wait_for(WAKE_BOUND_NS, || SOFT_RAN.load(Ordering::Acquire));
    narf_time::hrtimer::hrtimer_cancel(&SOFT_TIMER);
    leave_tickless_idle(aps);
    reset_probes();
    if !ended {
        return TestResult::Fail("the task pinned to the AP did not finish");
    }
    if !SOFT_RAISED.load(Ordering::Acquire) {
        return TestResult::Skip("the AP took no timer interrupt while it ran the task");
    }
    if !ran {
        return TestResult::Fail("a CPU went idle over a raised timer softirq");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_empty_cpu_runs_raised_timer_softirq
);

/// RT placement and steal are priority-aware (tracker #3711 defect 3):
/// CPU0 running RT99 and CPU1 running fair work place a waking RT50 on
/// CPU1 (a busy fair CPU, not only an idle sibling); an idle CPU beats a
/// fair one, an unknown current is never chosen, and no CPU running a
/// stronger-or-equal RT task is chosen. A steal from a queue holding
/// [idle, RT99] takes the RT99, even cache-hot under
/// `migration_cost_ns = -1`, which blocks every non-RT migration.
fn smoke_scheduler_rt_placement_and_steal_priority() -> TestResult {
    use crate::priority::{Priority, SchedClass};
    use crate::CurrentPriority::{Idle, Known, Unknown};

    let rt50 = Priority(-50);
    let place = |candidates: &[(usize, crate::CurrentPriority)]| {
        crate::lowest_priority_cpu(candidates.iter().copied(), SchedClass::Realtime, rt50)
    };
    // The fixture: CPU0 RT99, waking RT50, CPU1 fair -> CPU1.
    if place(&[
        (0, Known(SchedClass::Realtime, Priority(-99))),
        (1, Known(SchedClass::Default, Priority::NORMAL)),
    ]) != Some(1)
    {
        return TestResult::Fail("RT50 was not placed on the fair CPU over the RT99 CPU");
    }
    if place(&[(1, Known(SchedClass::Default, Priority::NORMAL)), (2, Idle)]) != Some(2) {
        return TestResult::Fail("an idle CPU was not preferred over a fair CPU for RT50");
    }
    if place(&[(1, Unknown), (2, Known(SchedClass::Batch, Priority(5)))]) != Some(2) {
        return TestResult::Fail("an unknown current was chosen over a known weaker CPU");
    }
    if place(&[
        (1, Known(SchedClass::Realtime, Priority(-60))),
        (2, Known(SchedClass::Realtime, Priority(-50))),
    ])
    .is_some()
    {
        return TestResult::Fail("RT50 was placed on a stronger-or-equal RT CPU");
    }
    if !crate::priority_blocked_by(
        SchedClass::Realtime,
        rt50,
        Known(SchedClass::Realtime, Priority(-99)),
    ) || crate::priority_blocked_by(
        SchedClass::Realtime,
        rt50,
        Known(SchedClass::Default, Priority::NORMAL),
    ) {
        return TestResult::Fail("RT blocked-by classification is wrong");
    }
    // A DL current outranks every RT task: RT50 is blocked by it and is
    // never placed on its CPU while a fair CPU is allowed.
    if !crate::priority_blocked_by(
        SchedClass::Realtime,
        rt50,
        Known(SchedClass::Deadline, Priority(0)),
    ) || place(&[
        (0, Known(SchedClass::Deadline, Priority(0))),
        (1, Known(SchedClass::Default, Priority::NORMAL)),
    ]) != Some(1)
    {
        return TestResult::Fail("RT50 was not blocked by / placed off a DL CPU");
    }
    // Within the deadline class a thief takes the earliest absolute
    // deadline (EDF), not the lower vruntime.
    let dl_key = |deadline: u64, vruntime: u64| crate::StealKey {
        tier: 2,
        class: SchedClass::Deadline,
        priority: Priority(0),
        vruntime,
        rt_order: 0,
        deadline: Some(deadline),
    };
    if !crate::steal_better(dl_key(10, 999), dl_key(20, 1))
        || crate::steal_better(dl_key(20, 1), dl_key(10, 999))
    {
        return TestResult::Fail("DL steal order is not earliest-deadline-first");
    }

    // Steal fixture: victim queue [idle, RT99], both just ran, every
    // non-RT task cache-hot. The thief must take the RT99.
    reset_probes();
    let _restore = TunablesGuard;
    crate::tunables::set_migration_cost_ns(u32::MAX);
    let Some(stuck) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let me = narf_lib::percpu::current_cpu();
    let victim = stuck.0;
    let now = narf_time::now_cycles();
    for (slot, class, priority) in [
        (0usize, SchedClass::Idle, Priority::NORMAL),
        (1, SchedClass::Realtime, Priority(-99)),
    ] {
        let Some(mut task) = take_probe_here(slot, 0, None) else {
            stuck.release();
            return TestResult::Fail("could not build the steal fixture probes");
        };
        task.spec.class = class;
        task.spec.priority = priority;
        task.awake.cpu.store(victim as u32, Ordering::Release);
        task.awake.last_run_cycles.store(now, Ordering::Release);
        crate::note_runnable_peer(victim as u32, task.id.raw());
        crate::READY[victim]
            .lock()
            .as_mut()
            .expect("queue")
            .push_back(task);
    }
    stuck.pass_scheduling_point();
    let pulled = pull(victim, me);
    crate::poll_one_round();
    let ran = (polls(0), polls(1));
    let left = ready_len(victim);
    stuck.release();
    reset_probes();
    if !pulled || ran != (0, 1) || left != 1 {
        return TestResult::Fail("steal from [idle, RT99] did not take the cache-hot RT99");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/strand",
    smoke_scheduler_rt_placement_and_steal_priority
);
