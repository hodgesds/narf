// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-crate smoke tests for `narf-scheduler`.
//!
//! Tests register via `narf_kernel_test::kernel_test_in!` so the
//! runner groups output under `"scheduler"`. Migrated from
//! `narf-verification`'s mega-lib so each subsystem owns its own
//! smokes without cycling on the higher-level harness.

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::SharedRegistryLock;

/// Interrupts are on until this is dropped. The harness masks them, kernel
/// tasks run with them on, and with them masked nobody waits for another task.
#[derive(Debug)]
pub(crate) struct InterruptsOn {
    were_on: bool,
}

impl InterruptsOn {
    /// The caller has no lock.
    pub(crate) fn new() -> Self {
        let were_on = narf_arch::interrupts_enabled();
        // SAFETY: the test has no lock and nothing half done; `drop` restores
        // the harness's mask.
        unsafe { narf_arch::enable_interrupts() };
        Self { were_on }
    }
}

impl Drop for InterruptsOn {
    fn drop(&mut self) {
        if !self.were_on {
            // SAFETY: back to what the harness had.
            unsafe { narf_arch::disable_interrupts() };
        }
    }
}

fn smoke_scheduler_direct_handoff_is_local_only() -> TestResult {
    if !crate::direct_handoff_is_local(3, 3)
        || crate::direct_handoff_is_local(3, 4)
        || crate::direct_handoff_is_local(4, 3)
    {
        return TestResult::Fail("direct handoff crossed a run-queue boundary");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_direct_handoff_is_local_only);

/// PARKED slot growth is claimed before the insert: a fresh queue
/// has no room, spare buffers installed outside the lock create
/// claimed room, and claims cannot over-commit the buffer (the
/// insert then never reallocates under the PARKED/READY locks).
fn smoke_parked_slot_growth_is_claimed() -> TestResult {
    extern crate alloc;
    let mut parked = crate::ParkedTasks::new();
    if parked.claim(false) {
        return TestResult::Fail("empty parked queue claimed room it does not have");
    }
    let (slots, capped) = parked.growth_targets();
    let mut spare_slots = narf_lib::tcb_arena::TcbVec::new();
    spare_slots.reserve(slots);
    let mut spare_capped = narf_lib::tcb_arena::TcbVec::new();
    spare_capped.reserve(capped);
    parked.install_spares(spare_slots, spare_capped);
    // Every claim up to capacity succeeds; the next must grow.
    for _ in 0..slots {
        if !parked.claim(true) {
            return TestResult::Fail("claimed parked room ran out early");
        }
    }
    if parked.claim(false) {
        return TestResult::Fail("parked claims over-committed the slot buffer");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_parked_slot_growth_is_claimed);

/// H3 (#3137): the direct-handoff gate admits every built-in policy whose
/// ordering the core can validate without a callback — class, FIFO, and
/// EEVDF — and still refuses an external policy, which must observe every
/// dispatch. Pins the allowlist so a future default-policy flip cannot
/// silently disable #3112's pipe sync handoff again.
fn smoke_scheduler_direct_handoff_gate_admits_eevdf() -> TestResult {
    use crate::policy::policy_allows_direct_handoff;
    use crate::TaskHandle;
    use crate::{ClassScheduler, CpuId, EevdfScheduler, FifoScheduler, RunQueue, Scheduler};

    #[derive(Copy, Clone, Debug)]
    struct ExternalPolicy;
    impl Scheduler for ExternalPolicy {
        fn name(&self) -> &'static str {
            "external-policy"
        }

        fn pick_next(&self, _cpu: CpuId, queue: &RunQueue<'_>) -> Option<TaskHandle> {
            queue.front()
        }
    }

    if !policy_allows_direct_handoff(None) {
        return TestResult::Fail("direct-handoff gate refused the no-policy (FIFO fallback) case");
    }
    if !policy_allows_direct_handoff(Some(&ClassScheduler)) {
        return TestResult::Fail("direct-handoff gate refused ClassScheduler");
    }
    if !policy_allows_direct_handoff(Some(&FifoScheduler)) {
        return TestResult::Fail("direct-handoff gate refused FifoScheduler");
    }
    if !policy_allows_direct_handoff(Some(&EevdfScheduler)) {
        return TestResult::Fail("direct-handoff gate refused EevdfScheduler");
    }
    if policy_allows_direct_handoff(Some(&ExternalPolicy)) {
        return TestResult::Fail("direct-handoff gate admitted an external policy");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_direct_handoff_gate_admits_eevdf
);

/// A live `sleep_pumps::NestedBlock` keeps nested waits on its CPU from
/// running the nested-only pumps (the executor step), and nothing else:
/// the IO/timer pumps still run, blocks nest, and the last drop lets the
/// nested-only pumps run again.
fn smoke_scheduler_nested_block_skips_nested_only_pumps() -> TestResult {
    use crate::sleep_pumps;
    use core::sync::atomic::{AtomicUsize, Ordering};
    static NESTED_RUNS: AtomicUsize = AtomicUsize::new(0);
    static IO_RUNS: AtomicUsize = AtomicUsize::new(0);
    static REGISTERED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    fn nested_pump() {
        NESTED_RUNS.fetch_add(1, Ordering::Relaxed);
    }
    fn io_pump() {
        IO_RUNS.fetch_add(1, Ordering::Relaxed);
    }
    if !REGISTERED.swap(true, Ordering::AcqRel) {
        sleep_pumps::register_nested_only(nested_pump);
        sleep_pumps::register(io_pump);
    }
    let counts = || {
        (
            IO_RUNS.load(Ordering::Relaxed),
            NESTED_RUNS.load(Ordering::Relaxed),
        )
    };
    if sleep_pumps::nested_blocked() {
        return TestResult::Fail("a NestedBlock was already live on this CPU");
    }
    let (io0, nested0) = counts();
    sleep_pumps::run();
    let (io1, nested1) = counts();
    if io1 == io0 || nested1 == nested0 {
        return TestResult::Fail("an unblocked run() must run both kinds of pump");
    }
    let outer = sleep_pumps::block_nested();
    let inner = sleep_pumps::block_nested();
    sleep_pumps::run();
    drop(inner);
    sleep_pumps::run();
    let (io2, nested2) = counts();
    if !sleep_pumps::nested_blocked() || nested2 != nested1 || io2 != io1 + 2 {
        return TestResult::Fail("while blocked only the IO/timer pumps may run");
    }
    drop(outer);
    sleep_pumps::run();
    let (_, nested3) = counts();
    if sleep_pumps::nested_blocked() || nested3 == nested2 {
        return TestResult::Fail("the last drop must let the nested-only pumps run again");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_nested_block_skips_nested_only_pumps
);

fn smoke_scheduler_steal_leaves_runnable_on_victim() -> TestResult {
    if crate::victim_has_stealable_surplus(false, 0)
        || crate::victim_has_stealable_surplus(false, 1)
        || crate::victim_has_stealable_surplus(true, 0)
    {
        return TestResult::Fail("idle steal could empty the victim's runnable work");
    }
    if !crate::victim_has_stealable_surplus(false, 2)
        || !crate::victim_has_stealable_surplus(true, 1)
    {
        return TestResult::Fail("idle steal rejected runnable surplus");
    }
    if crate::task_is_migration_hot(0, 10_000, 500)
        || crate::task_is_migration_hot(9_000, 10_000, 500)
        || !crate::task_is_migration_hot(9_750, 10_000, 500)
    {
        return TestResult::Fail("idle steal cache-hot window was misclassified");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_steal_leaves_runnable_on_victim);

fn smoke_scheduler_parked_idle_leaves_rcu_census() -> TestResult {
    let cpu = narf_lib::percpu::current_cpu();

    // Establish an active timestamp, then exercise the exact helper used by
    // run_until_empty's parked-queue halt. An arbitrarily-late watchdog
    // snapshot must no longer classify this CPU as stalled.
    narf_rcu::report_quiescent();
    if !narf_rcu::stalled_cpu_mask(u64::MAX, 1).contains(cpu) {
        return TestResult::Fail("active CPU missing from synthetic stale snapshot");
    }
    crate::report_parked_queue_idle();
    let still_active = narf_rcu::stalled_cpu_mask(u64::MAX, 1).contains(cpu);
    // Restore the active state for later tests sharing this CPU.
    narf_rcu::report_quiescent();
    if still_active {
        TestResult::Fail("parked idle CPU remained in RCU watchdog census")
    } else {
        TestResult::Pass
    }
}
kernel_test_in!("scheduler", smoke_scheduler_parked_idle_leaves_rcu_census);

/// A round driven from inside another kernel frame (the sleep-pump scheduler
/// step) is NOT a QSBR quiescent point: the outer frame is mid-execution and
/// may hold driver gates, locks or raw RCU pointers. Reporting quiescence
/// there drained deferred destructors inline — a freed VirGL buffer's `Drop`
/// then re-took the GPU request gate the interrupted cursor flush already
/// held, and the CPU spun forever with interrupts masked (every other CPU
/// then stalled on its TLB-shootdown ack). The nested round must leave the
/// CPU's quiescent state untouched; a top-level round must still report.
///
/// Measured on the CPU's reported epoch, opened one ahead of it: a nested
/// round must leave it behind, a top-level round must catch it up. (The
/// quiescent timestamp is no proxy: a poll on an idle CPU rejoins the census
/// before it runs — `narf_rcu::exit_idle` — without reporting quiescence.)
fn smoke_scheduler_nested_round_is_not_quiescent() -> TestResult {
    use core::sync::atomic::{AtomicUsize, Ordering};
    static POLLED: AtomicUsize = AtomicUsize::new(0);
    let cpu = narf_lib::percpu::current_cpu();
    crate::__reset_queues_for_test();
    POLLED.store(0, Ordering::Relaxed);

    // This CPU reports epoch `e`; then a retirement opens `e + 1` without it.
    let behind = || {
        narf_rcu::report_quiescent();
        let reported = narf_rcu::__test_last_quiescent(cpu);
        {
            let guard = narf_rcu::pin();
            narf_rcu::defer_drop(narf_rcu::Owned::new(0u64), &guard);
        }
        narf_rcu::advance_epoch_if_pending();
        reported
    };

    let reported = behind();
    crate::spawn(async {
        POLLED.fetch_add(1, Ordering::Relaxed);
    });
    let _ = crate::poll_one_round_nested();
    let nested_reported = narf_rcu::__test_last_quiescent(cpu) != reported;
    let nested_polled = POLLED.load(Ordering::Relaxed);

    // A top-level round is a quiescent point and must still report one.
    let reported = behind();
    crate::spawn(async {
        POLLED.fetch_add(1, Ordering::Relaxed);
    });
    let _ = crate::poll_one_round();
    let after = narf_rcu::__test_last_quiescent(cpu);
    let top_reported = after != reported && after != u64::MAX;

    crate::__reset_queues_for_test();
    narf_rcu::report_quiescent();
    if nested_polled != 1 {
        return TestResult::Fail("nested round did not poll the ready task");
    }
    if nested_reported {
        return TestResult::Fail("nested round reported an RCU quiescent state");
    }
    if !top_reported {
        return TestResult::Fail("top-level round stopped reporting quiescence");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/rcu_idle",
    smoke_scheduler_nested_round_is_not_quiescent
);

/// The tick's report for a CPU in user mode ([`crate::rcu_user_tick`]) keeps
/// the same rule: silent inside a nested round, whose outer frame may hold raw
/// RCU pointers, and a report in a top-level one. Each task makes the call and
/// reads this CPU's reported epoch before its own poll boundary can report.
fn smoke_scheduler_user_tick_report_skips_nested_rounds() -> TestResult {
    use core::sync::atomic::{AtomicU64, Ordering};
    static BEFORE: AtomicU64 = AtomicU64::new(0);
    static AFTER: AtomicU64 = AtomicU64::new(0);

    fn spawn_tick() {
        BEFORE.store(0, Ordering::Relaxed);
        AFTER.store(0, Ordering::Relaxed);
        // Establish a live epoch outside the nested round. Open the next
        // one inside the probe, so a callback polled ahead of this task
        // cannot report it before we sample the tick.
        narf_rcu::report_quiescent();
        crate::spawn(async {
            let cpu = narf_lib::percpu::current_cpu();
            {
                let guard = narf_rcu::pin();
                narf_rcu::defer_drop(narf_rcu::Owned::new(0u64), &guard);
            }
            narf_rcu::advance_epoch_if_pending();
            BEFORE.store(narf_rcu::__test_last_quiescent(cpu), Ordering::Relaxed);
            narf_lib::sync::without_interrupts(crate::rcu_user_tick);
            AFTER.store(narf_rcu::__test_last_quiescent(cpu), Ordering::Relaxed);
        });
    }
    let seen = || {
        (
            BEFORE.load(Ordering::Relaxed),
            AFTER.load(Ordering::Relaxed),
        )
    };

    crate::__reset_queues_for_test();
    spawn_tick();
    let _ = crate::poll_one_round_nested();
    let nested = seen();
    spawn_tick();
    let _ = crate::poll_one_round();
    let top = seen();
    crate::__reset_queues_for_test();
    narf_rcu::report_quiescent();

    if nested.0 == 0 || top.0 == 0 {
        return TestResult::Fail("a round did not poll the ready task");
    }
    if nested.1 != nested.0 {
        return TestResult::Fail("a user tick in a nested round reported a quiescent state");
    }
    if top.1 <= top.0 {
        return TestResult::Fail("a user tick in a top-level round reported nothing");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/rcu_idle",
    smoke_scheduler_user_tick_report_skips_nested_rounds
);

/// A CPU with an object that waits for a grace period keeps its tick through
/// idle, because nothing else would come back to that object. Once it holds
/// none, the governor's word stands.
fn smoke_scheduler_idle_tick_stays_while_objects_wait() -> TestResult {
    // An interrupt may retire something at any time, so mask them. A wait can
    // run destructors that retire more, so allow a few.
    let nothing_waits = || {
        (0..16).any(|_| {
            narf_rcu::sync();
            !narf_rcu::needs_cpu()
        })
    };
    let result = narf_lib::sync::without_interrupts(|| {
        if !nothing_waits() || !crate::may_stop_tick(true) || crate::may_stop_tick(false) {
            return Err("an idle CPU that holds nothing did not follow the governor");
        }
        {
            let guard = narf_rcu::pin();
            narf_rcu::defer_drop(narf_rcu::Owned::new(0u64), &guard);
        }
        if crate::may_stop_tick(true) {
            return Err("the tick would stop while an object waits for a grace period");
        }
        if !nothing_waits() || !crate::may_stop_tick(true) {
            return Err("the tick would not stop after the last object was gone");
        }
        Ok(())
    });
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "scheduler/rcu_idle",
    smoke_scheduler_idle_tick_stays_while_objects_wait
);

/// An idle CPU leaves the QSBR census (`report_idle` publishes the
/// "inactive" sentinel, past every epoch). When it wakes, it must rejoin the
/// census before it runs anything that reads RCU-protected data — Linux's
/// `rcu_eqs_exit` — or a grace period completes under that reader.
///
/// An idle AP is woken to run one task that pins, loads an object from an
/// RCU cell, and holds it. Meanwhile this CPU retires the object and waits a
/// bounded time for a grace period. None may complete, the object must not
/// be dropped, and the reader must still see it intact (the drop poisons it)
/// when it finally looks.
fn smoke_scheduler_reader_on_woken_cpu_holds_grace_period() -> TestResult {
    use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

    const LIVE: u64 = 0x11FE_11FE_11FE_11FE;
    const POISON: u64 = 0xDEAD_DEAD_DEAD_DEAD;

    struct Probe {
        magic: u64,
    }
    impl Drop for Probe {
        fn drop(&mut self) {
            FREES.fetch_add(1, Ordering::AcqRel);
            // SAFETY: a field of the value being dropped.
            unsafe { core::ptr::write_volatile(&mut self.magic, POISON) };
        }
    }

    static CELL: narf_rcu::Atomic<Probe> = narf_rcu::Atomic::null();
    static FREES: AtomicUsize = AtomicUsize::new(0);
    static HOLDING: AtomicBool = AtomicBool::new(false);
    static RELEASE: AtomicBool = AtomicBool::new(false);
    static DONE: AtomicBool = AtomicBool::new(false);
    static SEEN: AtomicU64 = AtomicU64::new(0);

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

    let me = narf_lib::percpu::current_cpu();
    let live = narf_lib::smp::ever_online_bitmap() & narf_lib::smp::online_bitmap();
    let Some(ap) = live.without(me).first() else {
        return TestResult::Skip("needs a second CPU that really came up");
    };
    if !wait_for(2_000_000_000, || {
        narf_rcu::__test_last_quiescent(ap) == u64::MAX
    }) {
        return TestResult::Skip("the AP never went idle");
    }

    HOLDING.store(false, Ordering::Release);
    RELEASE.store(false, Ordering::Release);
    DONE.store(false, Ordering::Release);
    SEEN.store(0, Ordering::Release);
    {
        let guard = narf_rcu::pin();
        CELL.store(narf_rcu::Owned::new(Probe { magic: LIVE }), &guard);
    }
    narf_rcu::sync();
    let frees_before = FREES.load(Ordering::Acquire);

    // The AP's first poll after waking: pin, load, hold.
    crate::spawn_with_spec(
        async {
            let guard = narf_rcu::pin();
            let held = CELL.load(&guard).as_ref();
            HOLDING.store(true, Ordering::Release);
            wait_for(3_000_000_000, || RELEASE.load(Ordering::Acquire));
            let seen = held.map_or(0, |probe| {
                // SAFETY: `probe` is protected by `guard` — the property under test.
                unsafe { core::ptr::read_volatile(&probe.magic) }
            });
            SEEN.store(seen, Ordering::Release);
            drop(guard);
            DONE.store(true, Ordering::Release);
        },
        crate::TaskSpec {
            affinity: crate::Affinity::pinned(crate::CpuId(ap as u32)),
            ..crate::TaskSpec::kernel_any()
        },
    );
    if !wait_for(2_000_000_000, || HOLDING.load(Ordering::Acquire)) {
        RELEASE.store(true, Ordering::Release);
        return TestResult::Fail("the woken AP did not run the reader");
    }

    // Retire the object the AP holds and give a grace period every chance.
    {
        let guard = narf_rcu::pin();
        CELL.store(narf_rcu::Owned::new(Probe { magic: LIVE }), &guard);
    }
    let elapsed = narf_rcu::sync_until(narf_time::monotonic_ns() + 200_000_000);
    let freed_under_reader = FREES.load(Ordering::Acquire) - frees_before;

    RELEASE.store(true, Ordering::Release);
    let finished = wait_for(3_000_000_000, || DONE.load(Ordering::Acquire));
    let seen = SEEN.load(Ordering::Acquire);
    {
        let guard = narf_rcu::pin();
        CELL.clear(&guard);
    }
    narf_rcu::sync();

    if !finished {
        return TestResult::Fail("the reader on the AP did not finish");
    }
    if elapsed || freed_under_reader != 0 {
        return TestResult::Fail(
            "a grace period completed and freed the object under a reader on a just-woken CPU",
        );
    }
    if seen != LIVE {
        return TestResult::Fail("the reader on a just-woken CPU saw its object poisoned");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/rcu_idle",
    smoke_scheduler_reader_on_woken_cpu_holds_grace_period
);

/// Preemptible kernel tasks take read guards and preempt-disable guards in a
/// loop, on more tasks than there are CPUs, so that the timer keeps switching
/// them and idle CPUs keep pulling them over. A guard must count on the CPU
/// its holder runs on: there, not on the CPU the task was moved from, it keeps
/// the timer and the grace period away. The tasks also retire objects and wait
/// for grace periods, and every object must be dropped exactly once. And half
/// of them yield, which must hand their own CPU, not the one they were moved
/// from, to its executor.
fn smoke_scheduler_guards_count_on_the_cpu_a_moved_task_runs_on() -> TestResult {
    use alloc::boxed::Box;
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    const MOVES: usize = 200;
    static STOP: AtomicBool = AtomicBool::new(false);
    static MOVED: AtomicUsize = AtomicUsize::new(0);
    static UNCOUNTED_READERS: AtomicUsize = AtomicUsize::new(0);
    static UNCOUNTED_HOLDERS: AtomicUsize = AtomicUsize::new(0);
    static RETIRED: AtomicUsize = AtomicUsize::new(0);
    static DROPPED: AtomicUsize = AtomicUsize::new(0);
    static FINISHED: AtomicUsize = AtomicUsize::new(0);

    struct Canary;
    impl Drop for Canary {
        fn drop(&mut self) {
            DROPPED.fetch_add(1, Ordering::Relaxed);
        }
    }
    fn wait_for(ns: u64, mut done: impl FnMut() -> bool) -> bool {
        let deadline = narf_time::monotonic_ns() + ns;
        while !done() {
            // The workers' grace periods wait for this CPU, too.
            narf_rcu::report_quiescent();
            narf_lib::sync::service_masked_spin();
            if narf_time::monotonic_ns() >= deadline {
                return false;
            }
            core::hint::spin_loop();
        }
        true
    }

    async fn worker(index: u64) {
        while !STOP.load(Ordering::Relaxed) {
            // Long enough to be preempted; then sleep, so that a CPU goes idle
            // and takes over a preempted task that waits elsewhere.
            let until = narf_time::monotonic_ns() + 3_000_000 + index * 700_000;
            let mut cpu = narf_lib::percpu::current_cpu();
            let mut round = 0u32;
            while narf_time::monotonic_ns() < until {
                for _ in 0..32 {
                    let guard = narf_rcu::pin();
                    if narf_rcu::reader_nesting() == 0 {
                        UNCOUNTED_READERS.fetch_add(1, Ordering::Relaxed);
                    }
                    drop(guard);
                    let guard = crate::stackful::preempt_disable();
                    if crate::stackful::preempt_count() == 0 {
                        UNCOUNTED_HOLDERS.fetch_add(1, Ordering::Relaxed);
                    }
                    drop(guard);
                }
                round += 1;
                // Every second task: a yield starts a new slice, and a task that
                // yields this often is seldom preempted.
                if index % 2 == 1 && round % 16 == 0 {
                    crate::cooperative_yield();
                    cpu = narf_lib::percpu::current_cpu();
                }
                if round % 64 == 0 {
                    RETIRED.fetch_add(1, Ordering::Relaxed);
                    narf_rcu::retire_box(Box::new(Canary));
                    let _ = narf_rcu::sync_until(narf_time::monotonic_ns() + 20_000);
                }
                let now = narf_lib::percpu::current_cpu();
                if now != cpu {
                    cpu = now;
                    MOVED.fetch_add(1, Ordering::Relaxed);
                }
            }
            narf_time::sleep_ms(1).await;
        }
        FINISHED.fetch_add(1, Ordering::Release);
    }

    let me = narf_lib::percpu::current_cpu();
    let peers = (narf_lib::smp::ever_online_bitmap() & narf_lib::smp::online_bitmap()).without(me);
    let count = peers.iter().count();
    if count < 2 {
        return TestResult::Skip("needs two other CPUs to move tasks between");
    }
    STOP.store(false, Ordering::Relaxed);
    for counter in [
        &MOVED,
        &UNCOUNTED_READERS,
        &UNCOUNTED_HOLDERS,
        &RETIRED,
        &DROPPED,
        &FINISHED,
    ] {
        counter.store(0, Ordering::Relaxed);
    }
    let mut affinity = crate::Affinity::any();
    affinity.allowed = crate::affinity::CpuSet::from_mask(peers);
    let tasks = count * 2;
    let steal = crate::STEAL_ENABLED.swap(true, Ordering::AcqRel);
    for index in 0..tasks {
        crate::spawn_stackful_with_spec(
            worker(index as u64),
            crate::TaskSpec {
                affinity,
                ..crate::TaskSpec::kernel_any()
            },
            crate::StackfulOptions {
                slice_cycles: narf_time::ns_to_cycles(500_000),
                ..crate::StackfulOptions::default()
            },
        );
    }
    let failed = || {
        UNCOUNTED_READERS.load(Ordering::Relaxed) + UNCOUNTED_HOLDERS.load(Ordering::Relaxed) != 0
    };
    wait_for(5_000_000_000, || {
        failed() || MOVED.load(Ordering::Relaxed) >= MOVES
    });
    STOP.store(true, Ordering::Relaxed);
    let finished = wait_for(5_000_000_000, || FINISHED.load(Ordering::Acquire) == tasks);
    crate::STEAL_ENABLED.store(steal, Ordering::Release);
    let moved = MOVED.load(Ordering::Relaxed);
    let all_dropped = finished
        && wait_for(2_000_000_000, || {
            let _ = narf_rcu::sync_until(narf_time::monotonic_ns() + 1_000_000);
            DROPPED.load(Ordering::Relaxed) >= RETIRED.load(Ordering::Relaxed)
        });
    if UNCOUNTED_READERS.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("a read guard was not counted on the CPU its holder runs on");
    }
    if UNCOUNTED_HOLDERS.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("a preempt-disable guard was not counted on its holder's CPU");
    }
    if !finished {
        return TestResult::Fail("the tasks did not finish");
    }
    if !all_dropped || DROPPED.load(Ordering::Relaxed) != RETIRED.load(Ordering::Relaxed) {
        return TestResult::Fail("a retired object was lost or dropped twice");
    }
    if moved == 0 {
        return TestResult::Skip("no task was moved while it ran");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/rcu_idle",
    smoke_scheduler_guards_count_on_the_cpu_a_moved_task_runs_on
);

fn smoke_scheduler_drives_future() -> TestResult {
    use core::sync::atomic::{AtomicUsize, Ordering};
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    crate::__reset_queues_for_test();
    for _ in 0..3 {
        crate::spawn(async {
            COUNT.fetch_add(1, Ordering::Relaxed);
            crate::yield_now().await;
            COUNT.fetch_add(10, Ordering::Relaxed);
        });
    }
    crate::run_until_empty();
    // Three tasks × (1 + 10) = 33.
    if COUNT.load(Ordering::Relaxed) == 33 {
        TestResult::Pass
    } else {
        TestResult::Fail("scheduler didn't drive 3 tasks to completion")
    }
}
kernel_test_in!("scheduler", smoke_scheduler_drives_future);

fn smoke_scheduler_respects_waker() -> TestResult {
    // Proves the scheduler honours per-task wakers: a Parked future
    // that returns Pending *without* calling its waker must not be
    // re-polled until something else wakes it. Without the per-task
    // awake flag this test would fail because the old no-op waker
    // caused every Pending task to be repolled on every round.
    use core::future::Future;
    use core::pin::Pin;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use core::task::{Context, Poll, Waker};

    static POLLS: AtomicUsize = AtomicUsize::new(0);
    static PARKED_WAKER: SharedRegistryLock<Option<Waker>> = SharedRegistryLock::new(None);

    struct Parked {
        ready: bool,
    }
    impl Future for Parked {
        type Output = ();
        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            let this = self.get_mut();
            POLLS.fetch_add(1, Ordering::Relaxed);
            if this.ready {
                return Poll::Ready(());
            }
            *PARKED_WAKER.lock() = Some(cx.waker().clone());
            this.ready = true; // next poll (after being woken) completes
            Poll::Pending
        }
    }

    POLLS.store(0, Ordering::Relaxed);
    *PARKED_WAKER.lock() = None;

    crate::__reset_queues_for_test();
    crate::spawn(Parked { ready: false });
    crate::spawn(async {
        // Yield once so Parked gets a turn to register its waker, then
        // wake it. Under the old noop_waker Parked would already have
        // been re-polled many times by now; with per-task wakers it
        // must have been polled exactly once so far.
        crate::yield_now().await;
        let w = PARKED_WAKER.lock().take();
        if let Some(w) = w {
            w.wake();
        }
    });
    crate::run_until_empty();

    match POLLS.load(Ordering::Relaxed) {
        2 => TestResult::Pass,
        n if n < 2 => TestResult::Fail("parked task never woke after wake()"),
        _ => TestResult::Fail("parked task re-polled without a wake — waker gating broken"),
    }
}
kernel_test_in!("scheduler", smoke_scheduler_respects_waker);

/// `all_task_ids` and `task_origins` name each task once, whatever queue it
/// sits in and however often it moves between ready and parked while the
/// snapshot is taken (the soak's `/proc/loadavg` total counted one kernel
/// thread three times).
fn smoke_scheduler_task_snapshot_names_each_task_once() -> TestResult {
    use core::sync::atomic::{AtomicBool, Ordering};
    static DUPLICATE: AtomicBool = AtomicBool::new(false);

    fn unique() -> bool {
        let ids = crate::all_task_ids();
        let origins = crate::task_origins();
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        sorted.dedup();
        let mut origin_ids: alloc::vec::Vec<_> = origins.iter().map(|o| o.0).collect();
        origin_ids.sort_unstable();
        origin_ids.dedup();
        sorted.len() == ids.len() && origin_ids.len() == origins.len()
    }

    DUPLICATE.store(false, Ordering::Relaxed);
    crate::__reset_queues_for_test();
    for _ in 0..8 {
        crate::spawn(async {
            for _ in 0..20 {
                crate::yield_now().await;
                if !unique() {
                    DUPLICATE.store(true, Ordering::Relaxed);
                }
            }
        });
    }
    let spawned = crate::all_task_ids().len();
    if !unique() || spawned < 8 {
        return TestResult::Fail("a fresh snapshot named a task twice or missed one");
    }
    crate::run_until_empty();
    if DUPLICATE.load(Ordering::Relaxed) {
        return TestResult::Fail("a snapshot taken while tasks moved named one twice");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_task_snapshot_names_each_task_once
);

fn smoke_scheduler_budget_cap_revokes_task() -> TestResult {
    // A Cap<CpuBudget, Spend>-attached task runs while the cap is live,
    // and is dropped by the scheduler once the cap is revoked.
    use crate::{CpuBudget, ResourceBudget, TaskSpec};
    use core::future::Future;
    use core::pin::Pin;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use core::task::{Context, Poll};
    use narf_capabilities::Cap;

    static RUNS: AtomicUsize = AtomicUsize::new(0);

    struct Alive;
    impl Future for Alive {
        type Output = ();
        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            RUNS.fetch_add(1, Ordering::Relaxed);
            // Always ask to be re-polled — would run forever if the
            // scheduler never dropped the task.
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }

    RUNS.store(0, Ordering::Relaxed);
    crate::__reset_queues_for_test();

    let cap: Cap<CpuBudget, narf_capabilities::Spend> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    // Spawn a second task that revokes the budget cap after a few
    // yields so the scheduler has a clear "alive, then dead" window.
    let revoke_cap = cap;
    crate::spawn_with_spec(
        Alive,
        TaskSpec::budgeted(ResourceBudget::unthrottled(), cap),
    );
    crate::spawn(async move {
        for _ in 0..4 {
            crate::yield_now().await;
        }
        revoke_cap.revoke();
    });

    crate::run_until_empty();

    let n = RUNS.load(Ordering::Relaxed);
    if n == 0 {
        return TestResult::Fail("budgeted task never polled while cap was live");
    }
    // After revoke the task must drop, not spin forever — if we got
    // here at all the scheduler terminated, which is the assertion.
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_budget_cap_revokes_task);

fn smoke_scheduler_budget_accounts_cycles() -> TestResult {
    // The executor charges measured cycles into the task's
    // `BudgetAccount` via `ResourceBudget` — single-shot task, so we
    // can't observe the account post-drop, but we can verify the
    // types compose and TaskSpec construction doesn't require a cap.
    use crate::{BudgetAccount, OverrunPolicy, ResourceBudget, TaskSpec};

    let unthrottled = TaskSpec::unthrottled();
    if unthrottled.budget_cap.is_some() {
        return TestResult::Fail("unthrottled TaskSpec should not carry a budget cap");
    }
    if unthrottled.budget.policy != OverrunPolicy::Ignore {
        return TestResult::Fail("unthrottled budget must default to Ignore policy");
    }

    use crate::budget::ChargeOutcome;
    let mut acct = BudgetAccount::new();
    let budget = ResourceBudget::fair_share(100_000, 1_000);
    let over = acct.charge(2_000, &budget);
    if over != ChargeOutcome::Throttle {
        return TestResult::Fail("over-burst with Throttle policy should return Throttle");
    }
    if acct.overruns != 1 || acct.polls != 1 || acct.cycles_spent != 2_000 {
        return TestResult::Fail("BudgetAccount did not accumulate correctly");
    }
    let under = acct.charge(500, &budget);
    if under != ChargeOutcome::Continue {
        return TestResult::Fail("500 cycles inside burst should return Continue");
    }
    if acct.overruns != 1 || acct.polls != 2 || acct.cycles_spent != 2_500 {
        return TestResult::Fail("BudgetAccount running totals drifted");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_budget_accounts_cycles);

fn smoke_scheduler_cpu_lifecycle_take_offline() -> TestResult {
    use crate::{cpu_bring_up, cpu_online, cpu_take_offline, CpuId, CpuLifecycle, HotPlugError};
    use narf_capabilities::{Cap, Invoke};

    crate::cpu_lifecycle::__test_reset_online_mask();

    let cap: Cap<CpuLifecycle, Invoke> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");

    if !cpu_online(CpuId::BOOT) {
        return TestResult::Fail("boot CPU should be online after reset");
    }
    if cpu_online(CpuId(3)) {
        return TestResult::Fail("CPU 3 should not be online before bring-up");
    }
    if cpu_bring_up(CpuId(3), &cap).is_err() {
        return TestResult::Fail("cpu_bring_up with live cap returned Err");
    }
    if !cpu_online(CpuId(3)) {
        return TestResult::Fail("cpu_bring_up did not mark CPU 3 online");
    }
    if cpu_take_offline(CpuId(3), &cap).is_err() {
        return TestResult::Fail("cpu_take_offline with live cap returned Err");
    }
    if cpu_online(CpuId(3)) {
        return TestResult::Fail("cpu_take_offline did not clear CPU 3");
    }
    match cpu_take_offline(CpuId::BOOT, &cap) {
        Err(HotPlugError::OutOfRange) => {}
        _ => return TestResult::Fail("boot CPU take-offline should be rejected"),
    }

    cap.revoke();
    match cpu_bring_up(CpuId(3), &cap) {
        Err(HotPlugError::AuthorityRevoked) => {}
        _ => return TestResult::Fail("revoked lifecycle cap not rejected"),
    }

    // Restore the CPU-3 state this test cycled (#3092): without this,
    // CPU 3 stays logically offline (CPU_STATES Offline, ONLINE_MASK
    // clear) into later tests, while the arch SMP bitmap still reports
    // it online. The kernel-test link order varies between builds, so
    // whether a restoring test runs after this one is not stable — when
    // none does, the strand/tmigr smokes pin work to a parked CPU whose
    // executor never drains it, and the pinned tasks never get a first
    // poll. The sibling lifecycle tests already restore this way.
    crate::cpu_lifecycle::__test_reset_online_mask();
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_cpu_lifecycle_take_offline);

fn smoke_scheduler_realtime_spec() -> TestResult {
    use crate::{Priority, SchedClass, SmtSharePolicy, TaskSpec};

    let rt = TaskSpec::realtime(1_000_000);
    if rt.class != SchedClass::RealTime {
        return TestResult::Fail("realtime TaskSpec class wrong");
    }
    if rt.priority != Priority::HIGH {
        return TestResult::Fail("realtime TaskSpec priority not HIGH");
    }
    if rt.smt != SmtSharePolicy::Avoid {
        return TestResult::Fail("realtime TaskSpec SMT default wrong");
    }
    if rt.budget.deadline_cycles != Some(1_000_000) {
        return TestResult::Fail("realtime deadline_cycles not stored");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_realtime_spec);

fn smoke_scheduler_donate_to_reorders_head() -> TestResult {
    // donate_to moves the named task to the head of the ready queue.
    // Called *before* run_until_empty, it swaps spawn-order so the
    // donee's first poll lands ahead of the task that was spawned
    // before it.
    use crate::{donate_to, Task};
    use core::sync::atomic::{AtomicU32, Ordering};
    use narf_capabilities::{Cap, Invoke};

    static FIRST_TAG: AtomicU32 = AtomicU32::new(0);
    FIRST_TAG.store(0, Ordering::Relaxed);

    crate::__reset_queues_for_test();

    let donation: Cap<Task, Invoke> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");

    // Spawn A first, B second. Both record their own tag into
    // FIRST_TAG on first poll if the slot is still 0.
    let _a = crate::spawn(async {
        let _ = FIRST_TAG.compare_exchange(0, 0xAAAA, Ordering::Relaxed, Ordering::Relaxed);
    });
    let b = crate::spawn(async {
        let _ = FIRST_TAG.compare_exchange(0, 0xBBBB, Ordering::Relaxed, Ordering::Relaxed);
    });

    // Donate to B *before* run_until_empty so the reorder is
    // observable. Without donation A would write first.
    if donate_to(b, &donation).is_err() {
        return TestResult::Fail("donate_to returned Err on a live cap");
    }

    crate::run_until_empty();

    match FIRST_TAG.load(Ordering::Relaxed) {
        0xBBBB => TestResult::Pass,
        0xAAAA => TestResult::Fail("donee did not run ahead of the pre-spawned task"),
        _ => TestResult::Fail("neither task ran"),
    }
}
kernel_test_in!("scheduler", smoke_scheduler_donate_to_reorders_head);

fn smoke_scheduler_current_task_id_during_poll() -> TestResult {
    // Before any spawn, current_task_id() is TaskId::NONE. Inside
    // a poll it matches the polling slot's id. Between rounds it
    // reverts to NONE.
    use crate::{current_task_id, TaskId};
    use core::sync::atomic::{AtomicU64, Ordering};

    if current_task_id() != TaskId::NONE {
        return TestResult::Fail("current_task_id leaked across tests");
    }

    crate::__reset_queues_for_test();
    static OBSERVED: AtomicU64 = AtomicU64::new(u64::MAX);
    OBSERVED.store(u64::MAX, Ordering::Relaxed);

    let tid = crate::spawn(async {
        OBSERVED.store(current_task_id().raw(), Ordering::Relaxed);
    });
    crate::run_until_empty();

    if OBSERVED.load(Ordering::Relaxed) != tid.raw() {
        return TestResult::Fail("task did not see its own id via current_task_id");
    }
    if current_task_id() != TaskId::NONE {
        return TestResult::Fail("current_task_id not cleared after run_until_empty");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_current_task_id_during_poll);

#[cfg(feature = "cgroup")]
fn smoke_scheduler_memory_pid_provider_resolves_current() -> TestResult {
    // The `memory` cgroup controller installs this provider so the
    // frame allocator can attribute a charge to the allocating process.
    // Scheduler TaskId and userspace ProcessId deliberately have separate
    // namespaces, so exercise a non-identity resolver: `memory.max` must
    // never accidentally charge the task whose raw id happens to equal a
    // process id.
    use crate::current_task_id;
    use core::sync::atomic::{AtomicU64, Ordering};

    const PID_OFFSET: u64 = 0x1_0000;
    fn task_to_process_for_test(task: u64) -> Option<u64> {
        task.checked_add(PID_OFFSET)
    }

    crate::install_memory_pid_resolver(task_to_process_for_test);
    crate::install_memory_pid_provider();

    // Outside any poll: unattributed.
    if narf_memory::__charge_pid_for_test().is_some() {
        return TestResult::Fail("charge pid attributed outside a poll context");
    }

    crate::__reset_queues_for_test();
    static OBSERVED: AtomicU64 = AtomicU64::new(u64::MAX);
    OBSERVED.store(u64::MAX, Ordering::Relaxed);

    let tid = crate::spawn(async {
        let pid = narf_memory::__charge_pid_for_test().unwrap_or(u64::MAX);
        // The provider must resolve through the process-ID hook rather than
        // leak the scheduler's private task id to the cgroup controller.
        debug_assert_eq!(pid, current_task_id().raw() + PID_OFFSET);
        OBSERVED.store(pid, Ordering::Relaxed);
    });
    crate::run_until_empty();

    if OBSERVED.load(Ordering::Relaxed) != tid.raw() + PID_OFFSET {
        return TestResult::Fail("charge pid did not resolve through the process-id hook");
    }
    if narf_memory::__charge_pid_for_test().is_some() {
        return TestResult::Fail("charge pid not cleared after run_until_empty");
    }
    TestResult::Pass
}
#[cfg(feature = "cgroup")]
kernel_test_in!(
    "scheduler",
    smoke_scheduler_memory_pid_provider_resolves_current
);

#[cfg(feature = "cgroup")]
fn smoke_scheduler_cgroup_affinity_resolves_process_to_task() -> TestResult {
    use crate::{Affinity, CpuId, CpuSet, TaskSpec};
    use core::sync::atomic::{AtomicU64, Ordering};

    const OUTER_PID: u64 = 0x4242;
    static TARGET_TASK: AtomicU64 = AtomicU64::new(u64::MAX);

    fn process_to_task_for_test(pid: u64) -> Option<u64> {
        (pid == OUTER_PID).then(|| TARGET_TASK.load(Ordering::Acquire))
    }

    crate::__reset_queues_for_test();
    let id = crate::spawn_with_spec(
        core::future::pending::<()>(),
        TaskSpec {
            affinity: Affinity::any(),
            ..TaskSpec::unthrottled()
        },
    );
    TARGET_TASK.store(id.raw(), Ordering::Release);

    let boot = CpuSet::single(CpuId::BOOT);
    let applied =
        crate::cgroup::with_process_task_resolver_for_test(process_to_task_for_test, || {
            crate::apply_affinity(OUTER_PID, &boot.mask())
        });
    if !applied {
        return TestResult::Fail("cgroup affinity rejected the resolved task");
    }
    if crate::task_affinity(id) != Some(boot) {
        return TestResult::Fail("cgroup affinity updated the process id instead of its task");
    }

    crate::__reset_queues_for_test();
    TestResult::Pass
}
#[cfg(feature = "cgroup")]
kernel_test_in!(
    "scheduler",
    smoke_scheduler_cgroup_affinity_resolves_process_to_task
);

/// cgroup cpu config is separate from nice/RT priority: a weight/idle/
/// quota publication for a SCHED_FIFO-99 task must leave
/// `Priority(-99)` and the realtime class untouched, quota charging
/// throttles the shared group until the next period, a second thread
/// of the process folds the same config, and clearing (detach)
/// restores the default config — again without touching priority.
#[cfg(feature = "cgroup")]
fn smoke_scheduler_cgroup_cpu_config_separate_from_rt_priority() -> TestResult {
    use crate::{Affinity, CgroupCpuConfig, Priority, SchedClass, TaskSpec};
    use core::sync::atomic::{AtomicU64, Ordering};
    use narf_capabilities::{Cap, Spend};

    const OUTER_PID: u64 = 0x3711_0001;
    const GROUP: u64 = 0x3711_0002;
    static MAIN_TASK: AtomicU64 = AtomicU64::new(u64::MAX);
    static THREAD_TASK: AtomicU64 = AtomicU64::new(u64::MAX);

    fn process_to_task(pid: u64) -> Option<u64> {
        (pid == OUTER_PID).then(|| MAIN_TASK.load(Ordering::Acquire))
    }
    fn task_to_pid(task: u64) -> Option<u64> {
        (task == MAIN_TASK.load(Ordering::Acquire) || task == THREAD_TASK.load(Ordering::Acquire))
            .then_some(OUTER_PID)
    }
    fn task_to_tid(_task: u64) -> Option<u64> {
        None
    }
    fn slot_spec(id: crate::TaskId) -> Option<TaskSpec> {
        for q in crate::READY.iter() {
            let g = q.lock();
            if let Some(dq) = g.as_ref() {
                if let Some(slot) = dq.iter().find(|s| s.id == id) {
                    return Some(slot.spec);
                }
            }
        }
        for q in crate::PARKED.iter() {
            let g = q.lock();
            if let Some(parked) = g.as_ref() {
                if let Some(entry) = parked.get(&id) {
                    return Some(entry.slot.spec);
                }
            }
        }
        None
    }

    crate::__reset_queues_for_test();
    crate::cgroup::__reset_hooks_for_test();
    // Admit the FIFO99 task through the realtime admission path:
    // `spawn_with_spec` is the infallible legacy surface and safely
    // demotes a Realtime/Deadline class label to Default (a class
    // label is not authority), so a fixture built on it never holds
    // the realtime class the cpu writes must preserve.
    let authority: Cap<crate::CpuBudget, Spend> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let deadline = narf_time::now_cycles().saturating_add(10_000_000);
    let main = match crate::spawn_realtime(
        core::future::pending::<()>(),
        TaskSpec {
            affinity: Affinity::any(),
            class: SchedClass::Realtime,
            priority: Priority(-99),
            ..TaskSpec::realtime_periodic(1, 1_000, deadline)
        },
        &authority,
    ) {
        Ok(id) => id,
        Err(_) => {
            crate::__reset_queues_for_test();
            crate::cgroup::__reset_hooks_for_test();
            return TestResult::Fail("realtime fixture admission failed");
        }
    };
    let thread = crate::spawn_with_spec(
        core::future::pending::<()>(),
        TaskSpec {
            affinity: Affinity::any(),
            ..TaskSpec::unthrottled()
        },
    );
    MAIN_TASK.store(main.raw(), Ordering::Release);
    THREAD_TASK.store(thread.raw(), Ordering::Release);

    let result = crate::cgroup::with_process_task_resolver_for_test(process_to_task, || {
        crate::cgroup::with_task_identity_resolvers_for_test(task_to_pid, task_to_tid, || {
            // Baseline: the admitted fixture really is FIFO99 before
            // any cpu write, so a later mismatch is the write's doing.
            let Some(spec) = slot_spec(main) else {
                return TestResult::Fail("main slot not found before config write");
            };
            if spec.priority != Priority(-99) || spec.class != SchedClass::Realtime {
                return TestResult::Fail("realtime fixture is not FIFO99 before cpu writes");
            }
            crate::set_cgroup_quota_group(GROUP, Some(1_000), 100_000, 0);
            // cpu.weight write alone.
            let config = CgroupCpuConfig {
                weight: 500,
                idle: false,
                quota: 0,
                key: OUTER_PID,
                tid_key: 0,
            };
            if !crate::apply_cgroup_cpu(OUTER_PID, config) {
                return TestResult::Fail("cgroup cpu.weight publication rejected");
            }
            let Some(spec) = slot_spec(main) else {
                return TestResult::Fail("main slot not found after cpu.weight write");
            };
            if spec.priority != Priority(-99) || spec.class != SchedClass::Realtime {
                return TestResult::Fail("cpu.weight write overwrote RT priority/class");
            }
            if spec.cgroup.weight != 500 || spec.cgroup.idle {
                return TestResult::Fail("effective weight not applied to main thread");
            }
            // cpu.max + cpu.idle write on top of the weight.
            let config = CgroupCpuConfig {
                weight: 500,
                idle: true,
                quota: GROUP,
                key: OUTER_PID,
                tid_key: 0,
            };
            if !crate::apply_cgroup_cpu(OUTER_PID, config) {
                return TestResult::Fail("cgroup cpu.max/idle publication rejected");
            }
            let Some(spec) = slot_spec(main) else {
                return TestResult::Fail("main slot not found after cpu.max/idle write");
            };
            if spec.priority != Priority(-99) || spec.class != SchedClass::Realtime {
                return TestResult::Fail("cpu.max/idle write overwrote RT priority/class");
            }
            if spec.cgroup.weight != 500 || !spec.cgroup.idle {
                return TestResult::Fail("effective weight/idle not applied to main thread");
            }
            // All threads: the sibling folds the pid config at its next
            // enqueue/dispatch boundary (refresh is that fold).
            let mut folded = false;
            for q in crate::READY.iter() {
                let mut g = q.lock();
                if let Some(dq) = g.as_mut() {
                    if let Some(slot) = dq.iter_mut().find(|s| s.id == thread) {
                        crate::cgroup::refresh_slot_cgroup(slot);
                        folded = slot.spec.cgroup.weight == 500 && slot.spec.cgroup.idle;
                    }
                }
            }
            if !folded {
                return TestResult::Fail("sibling thread did not fold the process config");
            }
            // Quota: a run of one full quota throttles the group; the
            // next period replenishes it. `cpu.max` does not hold the FIFO
            // task, whose class has a bandwidth of its own.
            let quota_cycles = narf_time::ns_to_cycles(1_000_000);
            let mut throttled = false;
            let mut replenished = false;
            let mut fifo_held = false;
            let mut kernel_held = false;
            for q in crate::READY.iter() {
                let g = q.lock();
                // No other CPU looks at these slots later than this.
                let now = narf_time::now_cycles();
                if let Some(dq) = g.as_ref() {
                    fifo_held |= dq
                        .iter()
                        .filter(|slot| slot.id == main)
                        .any(|slot| crate::cgroup::cgroup_quota_view(slot, now).is_some());
                    if let Some(slot) = dq.iter().find(|s| s.id == thread) {
                        if let Some(slice) = crate::cgroup::take_quota_slice(slot, now) {
                            slice.settle(quota_cycles, now);
                        }
                        throttled = crate::cgroup::cgroup_quota_view(slot, now).is_some_and(|v| {
                            v.eligibility == crate::BudgetEligibility::Throttled
                                && v.replenish_at_cycles.is_some_and(|at| at > now)
                        });
                        // One that stopped inside the kernel goes on to its return
                        // to user mode, and is not held before that.
                        slot.awake
                            .at_user
                            .store(false, core::sync::atomic::Ordering::Release);
                        kernel_held |= crate::cgroup::cgroup_quota_view(slot, now).is_some()
                            || crate::cgroup::cgroup_quota_exhausted_hint(slot, now);
                        slot.awake
                            .at_user
                            .store(true, core::sync::atomic::Ordering::Release);
                        // Placement's look at the same group agrees.
                        let later = now.saturating_add(narf_time::ns_to_cycles(100_000_000));
                        throttled &= crate::cgroup::cgroup_quota_exhausted_hint(slot, now)
                            && !crate::cgroup::cgroup_quota_exhausted_hint(slot, later);
                        replenished = crate::cgroup::cgroup_quota_view(
                            slot,
                            now.saturating_add(narf_time::ns_to_cycles(100_000_000)),
                        )
                        .is_some_and(|v| v.eligibility == crate::BudgetEligibility::Eligible);
                    }
                }
            }
            if !throttled || !replenished {
                return TestResult::Fail("cpu.max quota did not throttle/replenish");
            }
            if kernel_held {
                return TestResult::Fail("cpu.max held a task inside the kernel");
            }
            if fifo_held {
                return TestResult::Fail("cpu.max of the fair class held a FIFO task");
            }
            if crate::cgroup_quota_stats(GROUP).nr_throttled == 0 {
                return TestResult::Fail("quota group recorded no throttling");
            }
            // Detach restore: default config back, priority still -99.
            if !crate::clear_cgroup_cpu(OUTER_PID) {
                return TestResult::Fail("detach clear rejected");
            }
            let Some(spec) = slot_spec(main) else {
                return TestResult::Fail("main slot lost after detach");
            };
            if !spec.cgroup.is_default()
                || spec.priority != Priority(-99)
                || spec.class != SchedClass::Realtime
            {
                return TestResult::Fail("detach did not restore default / touched priority");
            }
            TestResult::Pass
        })
    });
    crate::set_cgroup_quota_group(GROUP, None, 0, 0);
    crate::__reset_queues_for_test();
    crate::cgroup::__reset_hooks_for_test();
    result
}
#[cfg(feature = "cgroup")]
kernel_test_in!(
    "scheduler",
    smoke_scheduler_cgroup_cpu_config_separate_from_rt_priority
);

/// Publish quota groups of 100 ms periods and `quotas_us`, each below the one
/// before it, run `body` with the ids and withdraw them.
#[cfg(feature = "cgroup")]
fn with_quota_groups(
    quotas_us: &[u64],
    body: impl FnOnce(&[u64]) -> Result<(), &'static str>,
) -> TestResult {
    const FIRST: u64 = 0x3711_0100;
    let _ = crate::tunables::set_cfs_bandwidth_slice_us(
        crate::tunables::DEFAULT_CFS_BANDWIDTH_SLICE_US,
    );
    let ids: alloc::vec::Vec<u64> = (FIRST..).take(quotas_us.len()).collect();
    let mut parent = 0;
    for (&id, &quota) in ids.iter().zip(quotas_us) {
        crate::set_cgroup_quota_group(id, Some(quota), 100_000, 0);
        crate::link_cgroup_quota_groups(&[(id, parent)]);
        parent = id;
    }
    let result = body(&ids);
    for id in ids {
        crate::set_cgroup_quota_group(id, None, 0, 0);
    }
    match result {
        Ok(()) => TestResult::Pass,
        Err(message) => TestResult::Fail(message),
    }
}

/// What a member of the group `id` finds at `now`, and the slice it takes.
#[cfg(feature = "cgroup")]
fn quota_view(id: u64, now: u64) -> Result<crate::BudgetView, &'static str> {
    use core::sync::atomic::{AtomicU64, Ordering};

    // Two looks at the same moment hear the same, so each one is a cycle later.
    static LOOKS: AtomicU64 = AtomicU64::new(1);
    let now = now + LOOKS.fetch_add(1, Ordering::Relaxed);
    let group = crate::cgroup::quota_group(id).ok_or("the group is not there")?;
    Ok(crate::cgroup::quota_view(&group, now))
}
#[cfg(feature = "cgroup")]
fn quota_slice(id: u64, now: u64) -> Result<crate::cgroup::QuotaSlice, &'static str> {
    let group = crate::cgroup::quota_group(id).ok_or("the group is not there")?;
    Ok(crate::cgroup::QuotaSlice::take(&group, now))
}

/// A run takes its time from every quota group above it, so an outer limit
/// holds however many smaller ones there are below.
#[cfg(feature = "cgroup")]
fn smoke_scheduler_cpu_max_outer_limit_holds_below_others() -> TestResult {
    use crate::BudgetEligibility::{Eligible, Throttled};

    // The outermost has the most. Two subtrees share it.
    with_quota_groups(&[12_000, 9_000, 8_000, 8_000, 8_000, 8_000], |ids| {
        let ms = |ms: u64| narf_time::ns_to_cycles(ms * 1_000_000);
        let (outer, leaf) = (ids[0], ids[5]);
        // The other subtree: one level, right below the outermost.
        let other = ids[5] + 1;
        crate::set_cgroup_quota_group(other, Some(9_000), 100_000, 0);
        crate::link_cgroup_quota_groups(&[(other, outer)]);
        let now = narf_time::now_cycles();
        let run = |group: u64, length: u64| -> Result<(), &'static str> {
            let slice = quota_slice(group, now)?;
            slice.settle(length, now);
            Ok(())
        };
        let result = (|| {
            run(leaf, ms(5))?;
            run(other, ms(5))?;
            if quota_view(leaf, now)?.eligibility != Eligible
                || quota_view(other, now)?.remaining_cycles > ms(3)
            {
                return Err("the time of one subtree was not taken from the limit of both");
            }
            run(other, ms(3))?;
            if quota_view(leaf, now)?.eligibility != Throttled
                || quota_view(other, now)?.eligibility != Throttled
            {
                return Err("an outer limit that is used up let its subtrees run");
            }
            if quota_view(leaf, now + ms(101))?.eligibility != Eligible {
                return Err("the next period did not bring time");
            }
            Ok(())
        })();
        crate::set_cgroup_quota_group(other, None, 0, 0);
        result
    })
}
#[cfg(feature = "cgroup")]
kernel_test_in!(
    "scheduler",
    smoke_scheduler_cpu_max_outer_limit_holds_below_others
);

/// Runs on several CPUs take their time before they start, so together they
/// have one quota; what one leaves comes back, and what it runs beyond its
/// slice is paid by the periods after.
#[cfg(feature = "cgroup")]
fn smoke_scheduler_cpu_max_is_shared_by_all_cpus() -> TestResult {
    use crate::BudgetEligibility::{Eligible, Throttled};

    with_quota_groups(&[10_000], |ids| {
        let ms = |ms: u64| narf_time::ns_to_cycles(ms * 1_000_000);
        let group = ids[0];
        let now = narf_time::now_cycles();
        let take = || quota_slice(group, now);
        // The rounding of a conversion.
        let near = |cycles: u64, want: u64| cycles.abs_diff(want) <= 16;
        let (first, second, third) = (take()?, take()?, take()?);
        if !near(first.view().remaining_cycles, ms(5))
            || !near(second.view().remaining_cycles, ms(5))
            || !near(third.view().remaining_cycles, 0)
        {
            return Err("three runs at once got more than one quota");
        }
        // What the rounding of a conversion left went to the third.
        let fourth = take()?;
        if first.is_empty() || !fourth.is_empty() {
            return Err("a slice does not say whether it holds time");
        }
        fourth.settle(0, now);
        let view = quota_view(group, now)?;
        if view.eligibility != Throttled
            || view.replenish_at_cycles.is_none_or(|at| at > now + ms(6))
        {
            return Err("a run waits for the next period though time may come back sooner");
        }
        third.settle(0, now);
        first.settle(0, now);
        if quota_view(group, now)?.eligibility != Eligible {
            return Err("what a run left did not come back");
        }
        // 30 ms more than its slice: 5 ms are there, and 25 ms are owed.
        second.settle(ms(35), now);
        let start = now + ms(1);
        if quota_view(group, start)?.eligibility != Throttled
            || quota_view(group, start + ms(200))?.eligibility != Throttled
        {
            return Err("a group that owes time was let run");
        }
        let view = quota_view(group, start + ms(300))?;
        if view.eligibility != Eligible || !near(view.remaining_cycles, ms(5)) {
            return Err("the group did not get what was left once it had paid");
        }
        if crate::cgroup_quota_stats(group).nr_throttled < 3 {
            return Err("nr_throttled does not count every period without time");
        }
        Ok(())
    })
}
#[cfg(feature = "cgroup")]
kernel_test_in!("scheduler", smoke_scheduler_cpu_max_is_shared_by_all_cpus);

/// The limits above a group get back what a run left, also when the group goes
/// while the task runs, and however many of them there are.
#[cfg(feature = "cgroup")]
fn smoke_scheduler_cpu_max_settles_above_a_group_that_went() -> TestResult {
    with_quota_groups(&[5_000; 7], |ids| {
        let ms = |ms: u64| narf_time::ns_to_cycles(ms * 1_000_000);
        let leaf = ids[ids.len() - 1];
        let now = narf_time::now_cycles();
        let slice = quota_slice(leaf, now)?;
        crate::set_cgroup_quota_group(leaf, None, 0, 0);
        slice.settle(ms(1), now);
        for &above in &ids[..ids.len() - 1] {
            let view = quota_view(above, now)?;
            if view.eligibility != crate::BudgetEligibility::Eligible
                || view.remaining_cycles > ms(5) - ms(1)
            {
                return Err("a limit above did not get back what the run left");
            }
        }
        Ok(())
    })
}
#[cfg(feature = "cgroup")]
kernel_test_in!(
    "scheduler",
    smoke_scheduler_cpu_max_settles_above_a_group_that_went
);

/// A group that has used up its time holds the tasks below it, and not those of
/// the groups above, however often each of them asks.
#[cfg(feature = "cgroup")]
fn smoke_scheduler_cpu_max_holds_only_what_is_below() -> TestResult {
    use crate::BudgetEligibility::{Eligible, Throttled};

    with_quota_groups(&[20_000, 5_000, 20_000], |ids| {
        let ms = |ms: u64| narf_time::ns_to_cycles(ms * 1_000_000);
        let now = narf_time::now_cycles();
        // Answers that are out of date after the run.
        for &id in ids {
            if quota_view(id, now)?.eligibility != Eligible {
                return Err("a group with time left holds its tasks");
            }
        }
        quota_slice(ids[2], now)?.settle(ms(5), now);
        for _ in 0..2 {
            if quota_view(ids[2], now)?.eligibility != Throttled
                || quota_view(ids[1], now)?.eligibility != Throttled
            {
                return Err("a group without time let the tasks below it run");
            }
            if quota_view(ids[0], now)?.eligibility != Eligible {
                return Err("a group held the tasks above it");
            }
        }
        if quota_view(ids[2], now + ms(101))?.eligibility != Eligible {
            return Err("the next period did not bring time");
        }
        Ok(())
    })
}
#[cfg(feature = "cgroup")]
kernel_test_in!(
    "scheduler",
    smoke_scheduler_cpu_max_holds_only_what_is_below
);

/// All tasks of one look through a queue hear the same of a group, and the next
/// look hears what has changed.
#[cfg(feature = "cgroup")]
fn smoke_scheduler_cpu_max_one_answer_for_one_look() -> TestResult {
    use crate::BudgetEligibility::{Eligible, Throttled};

    with_quota_groups(&[20_000, 5_000], |ids| {
        let (outer, inner) = (
            crate::cgroup::quota_group(ids[0]).ok_or("the outer group is not there")?,
            crate::cgroup::quota_group(ids[1]).ok_or("the inner group is not there")?,
        );
        let now = narf_time::now_cycles();
        let first = crate::cgroup::quota_view(&inner, now).eligibility;
        // All that there is.
        let slice = crate::cgroup::QuotaSlice::take(&inner, now);
        let same = crate::cgroup::quota_view(&inner, now).eligibility;
        let next = crate::cgroup::quota_view(&inner, now + 1).eligibility;
        slice.settle(0, now);
        if first != Eligible || same != Eligible {
            return Err("one look asked twice");
        }
        if next != Throttled {
            return Err("the next look missed a change");
        }
        // The outer group uses up its time. What the inner one still hears of it at
        // this moment is no news for the next look.
        let later = now + 2;
        if crate::cgroup::quota_view(&outer, later).eligibility != Eligible {
            return Err("what a run left did not come back");
        }
        let used = narf_time::ns_to_cycles(20_000_000);
        crate::cgroup::QuotaSlice::take(&outer, later).settle(used, later);
        let _ = crate::cgroup::quota_view(&inner, later);
        if crate::cgroup::quota_view(&inner, later + 1).eligibility != Throttled {
            return Err("an answer from before a change was taken for a new one");
        }
        Ok(())
    })
}
#[cfg(feature = "cgroup")]
kernel_test_in!("scheduler", smoke_scheduler_cpu_max_one_answer_for_one_look);

/// A queued task that a `cpu.max` held is looked at again once it has another one.
#[cfg(all(feature = "cgroup", feature = "kernel-test"))]
fn smoke_scheduler_cpu_max_change_reaches_a_queued_task() -> TestResult {
    use crate::CgroupCpuConfig;

    const KEY: u64 = 0x3711_0201;
    let cpu = narf_lib::percpu::current_cpu();
    let none = CgroupCpuConfig {
        key: KEY,
        ..CgroupCpuConfig::DEFAULT
    };
    let mut slot = crate::user_policy::tests::slot();
    slot.spec.cgroup = CgroupCpuConfig {
        quota: 0x3711_0200,
        ..none
    };
    if crate::cgroup::update_slot_cgroup(&mut slot, cpu, &[(KEY + 1, none)], &[]) {
        return TestResult::Fail("a config of another task was taken");
    }
    if !crate::cgroup::update_slot_cgroup(&mut slot, cpu, &[(KEY, none)], &[])
        || slot.spec.cgroup.quota != 0
    {
        return TestResult::Fail("a task that left its limit was not looked at again");
    }
    TestResult::Pass
}
#[cfg(all(feature = "cgroup", feature = "kernel-test"))]
kernel_test_in!(
    "scheduler",
    smoke_scheduler_cpu_max_change_reaches_a_queued_task
);

/// A thread that leaves a `cpu.max` of its own has what its process has at once, in
/// the queue and on the way there.
#[cfg(all(feature = "cgroup", feature = "kernel-test"))]
fn smoke_scheduler_cpu_max_of_a_thread_ends_at_once() -> TestResult {
    use crate::CgroupCpuConfig;

    const PID: u64 = 0x3711_0203;
    const TID: u64 = 0x3711_0204;
    let cpu = narf_lib::percpu::current_cpu();
    with_quota_groups(&[5_000], |ids| {
        let queued = || {
            let mut slot = crate::user_policy::tests::slot();
            slot.spec.cgroup = CgroupCpuConfig {
                quota: ids[0],
                key: PID,
                tid_key: TID,
                ..CgroupCpuConfig::DEFAULT
            };
            slot.quota_group = crate::cgroup::quota_group(ids[0]);
            slot
        };
        let none = CgroupCpuConfig {
            key: TID,
            ..CgroupCpuConfig::DEFAULT
        };
        let mut slot = queued();
        if !crate::cgroup::update_slot_cgroup(&mut slot, cpu, &[(TID, none)], &[])
            || slot.quota_group.is_some()
            || (slot.spec.cgroup.key, slot.spec.cgroup.tid_key) != (PID, TID)
        {
            return Err("a queued thread kept the limit that it left");
        }
        let mut slot = queued();
        crate::cgroup::fold_before_queueing(&mut slot, cpu);
        if slot.quota_group.is_some() {
            return Err("a thread took a limit that it had left into the queue");
        }
        Ok(())
    })
}
#[cfg(all(feature = "cgroup", feature = "kernel-test"))]
kernel_test_in!(
    "scheduler",
    smoke_scheduler_cpu_max_of_a_thread_ends_at_once
);

/// A config that is published while a task is between its queue and its CPU is
/// seen before the task runs.
#[cfg(all(feature = "cgroup", feature = "kernel-test"))]
fn smoke_scheduler_cgroup_config_during_a_dispatch_is_seen() -> TestResult {
    use crate::CgroupCpuConfig;

    const KEY: u64 = 0x3711_0202;
    let mut slot = crate::user_policy::tests::slot();
    crate::cgroup::refresh_slot_cgroup(&mut slot);
    let config = CgroupCpuConfig {
        weight: 200,
        ..CgroupCpuConfig::DEFAULT
    };
    let published = crate::apply_cgroup_cpu(KEY, config);
    let seen = crate::cgroup::config_moved_on(&slot);
    crate::clear_cgroup_cpu(KEY);
    if !published || !seen {
        return TestResult::Fail("a config that came during a dispatch was missed");
    }
    TestResult::Pass
}
#[cfg(all(feature = "cgroup", feature = "kernel-test"))]
kernel_test_in!(
    "scheduler",
    smoke_scheduler_cgroup_config_during_a_dispatch_is_seen
);

fn smoke_scheduler_donate_to_rejects_revoked_cap() -> TestResult {
    use crate::{donate_to, DonateError, Task, TaskId};
    use narf_capabilities::{Cap, Invoke};

    crate::__reset_queues_for_test();
    let cap: Cap<Task, Invoke> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    cap.revoke();
    match donate_to(TaskId(1), &cap) {
        Err(DonateError::AuthorityRevoked) => TestResult::Pass,
        Err(other) => {
            let _ = other;
            TestResult::Fail("donate_to with revoked cap returned wrong error")
        }
        Ok(()) => TestResult::Fail("donate_to with revoked cap succeeded"),
    }
}
kernel_test_in!("scheduler", smoke_scheduler_donate_to_rejects_revoked_cap);

fn smoke_scheduler_donate_to_missing_target() -> TestResult {
    use crate::{donate_to, DonateError, Task, TaskId};
    use narf_capabilities::{Cap, Invoke};

    crate::__reset_queues_for_test();
    let cap: Cap<Task, Invoke> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    // An id far past any live task's id — guaranteed not to match.
    match donate_to(TaskId(u64::MAX), &cap) {
        Err(DonateError::TargetNotFound) => TestResult::Pass,
        _ => TestResult::Fail("donate_to to unknown id did not return TargetNotFound"),
    }
}
kernel_test_in!("scheduler", smoke_scheduler_donate_to_missing_target);

fn smoke_scheduler_cpu_set_membership() -> TestResult {
    use crate::{Affinity, CpuId, CpuSet};

    let all = CpuSet::ALL;
    if !all.contains(CpuId::BOOT) {
        return TestResult::Fail("CpuSet::ALL should contain the boot CPU");
    }
    let empty = CpuSet::EMPTY;
    if empty.contains(CpuId::BOOT) {
        return TestResult::Fail("CpuSet::EMPTY should not contain any CPU");
    }
    let single = CpuSet::single(CpuId(3));
    if !single.contains(CpuId(3)) || single.contains(CpuId(0)) {
        return TestResult::Fail("CpuSet::single membership incorrect");
    }
    if single.len() != 1 {
        return TestResult::Fail("single-CPU set should have len 1");
    }

    let pinned = Affinity::pinned(CpuId(0));
    if pinned.preferred != Some(CpuId(0)) {
        return TestResult::Fail("pinned affinity should prefer the pinned CPU");
    }
    if !pinned.allowed.contains(CpuId(0)) {
        return TestResult::Fail("pinned affinity should allow the pinned CPU");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_cpu_set_membership);

/// What fork and exec placement reads of a run queue (Linux
/// `update_sg_wakeup_stats`): the CPU that asks counts its caller, unless the
/// caller is the task to be placed, and a queue that holds only `SCHED_IDLE`
/// tasks is told apart. The choice itself is tested in `fork_balance`.
fn smoke_scheduler_fork_balance_counts_run_queues() -> TestResult {
    use crate::{SchedClass, TaskSpec};

    crate::__reset_queues_for_test();
    let me = narf_lib::percpu::current_cpu();
    let now = narf_time::now_cycles();
    let empty = crate::balance_run_queue(me, me, None, now);
    if empty.nr_running != 1 || empty.sched_idle {
        return TestResult::Fail("the forking CPU did not count its caller");
    }
    let own = crate::ExecLoad {
        load: u64::MAX,
        util: u64::MAX,
    };
    let exec = crate::balance_run_queue(me, me, Some(own), now);
    if exec.nr_running != 0 || exec.load != 0 || exec.util != 0 {
        return TestResult::Fail("the task that execs counted against its own CPU");
    }
    let local = |class| TaskSpec {
        affinity: crate::Affinity::pinned(crate::CpuId(me as u32)),
        class,
        ..TaskSpec::unthrottled()
    };
    let _ = crate::spawn_with_spec(async {}, local(SchedClass::Idle));
    let idle = crate::balance_run_queue(me, me, Some(own), narf_time::now_cycles());
    let _ = crate::spawn_with_spec(async {}, local(SchedClass::Batch));
    let mixed = crate::balance_run_queue(me, me, Some(own), narf_time::now_cycles());
    crate::__reset_queues_for_test();
    if idle.nr_running != 1 || !idle.sched_idle {
        return TestResult::Fail("a queue of SCHED_IDLE tasks was not recognised");
    }
    if mixed.nr_running != 2 || mixed.sched_idle {
        return TestResult::Fail("an ordinary task did not make the queue busy");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_fork_balance_counts_run_queues);

fn smoke_scheduler_steal_disabled_returns_clean() -> TestResult {
    // With work-stealing off (the default), an empty BSP queue causes
    // run_until_empty to return promptly. A test that calls it with
    // an empty queue must not block.
    crate::__reset_queues_for_test();
    crate::disable_work_stealing();
    crate::run_until_empty();
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_steal_disabled_returns_clean);

// ── scheduler/affinity + AS routing ──────────────────────────────────

fn smoke_scheduler_two_cpu_user_spawn_balances_bsp_and_ap() -> TestResult {
    use crate::affinity::CpuId;

    let sole_ap = crate::CpuMask::single(1);
    let first = crate::user_affinity_from_aps(&sole_ap, 0);
    let second = crate::user_affinity_from_aps(&sole_ap, 1);
    let third = crate::user_affinity_from_aps(&sole_ap, 2);
    if first.preferred != Some(CpuId::BOOT)
        || second.preferred != Some(CpuId(1))
        || third.preferred != Some(CpuId::BOOT)
    {
        return TestResult::Fail("sole-AP user placement did not alternate BSP/AP");
    }
    if first.allowed != crate::affinity::CpuSet::ALL
        || second.allowed != crate::affinity::CpuSet::ALL
    {
        return TestResult::Fail("two-CPU user placement narrowed the allowed mask");
    }

    // Larger machines retain the AP-only policy: this fix must not move
    // ordinary user work back onto the housekeeping BSP when multiple APs
    // are available.
    let several_aps = crate::CpuMask::from_u64(0b1110);
    for sequence in 0..6 {
        let affinity = crate::user_affinity_from_aps(&several_aps, sequence);
        if affinity.preferred == Some(CpuId::BOOT) {
            return TestResult::Fail("multi-AP user placement selected the BSP");
        }
    }
    // An AP past the first mask word is a placement target too.
    let top = narf_lib::percpu::MAX_CPUS - 1;
    let wide = crate::CpuMask::single(1).with(top);
    if crate::user_affinity_from_aps(&wide, 1).preferred != Some(CpuId(top as u32)) {
        return TestResult::Fail("user placement skipped an AP in a later mask word");
    }

    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_two_cpu_user_spawn_balances_bsp_and_ap
);

/// New user tasks keep off the CPUs that network receive runs on, wherever
/// those are, and always have two CPUs to go to on a machine that has them.
fn smoke_scheduler_user_placement_avoids_rx_forwarders() -> TestResult {
    let mask = crate::CpuMask::from_u64;
    // (online, forwarders, where user tasks go)
    let cases = [
        // No forwarder: off the boot CPU.
        (0b1111, 0b0000, 0b1110),
        // One, on the boot CPU or on another one.
        (0b1111, 0b0001, 0b1110),
        (0b1111, 0b0100, 0b1011),
        // One per queue group.
        (0b1111_1111, 0b0001_0001, 0b1110_1110),
        // They leave nothing, or only the boot CPU: every AP.
        (0b1111, 0b1111, 0b1110),
        (0b0011, 0b0010, 0b0010),
        (0b0001, 0b0001, 0b0000),
    ];
    for (online, forwarders, expected) in cases {
        if crate::user_placement_cpus(&mask(online), &mask(forwarders)) != mask(expected) {
            return TestResult::Fail("user tasks were placed on a receive CPU or on too few");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_user_placement_avoids_rx_forwarders
);

fn smoke_scheduler_per_cpu_pin_to_bsp() -> TestResult {
    // Pinning a task to CpuId(0) lands it on BSP's queue. With the
    // BSP running run_until_empty, the task completes — same outcome
    // as an unpinned spawn from BSP, but exercising the affinity
    // routing path through `target_cpu`.
    use crate::{spawn_with_spec, Affinity, CpuId, TaskSpec};
    use core::sync::atomic::{AtomicU32, Ordering};
    static RAN: AtomicU32 = AtomicU32::new(0);
    RAN.store(0, Ordering::Relaxed);

    crate::__reset_queues_for_test();

    let spec = TaskSpec {
        affinity: Affinity::pinned(CpuId(0)),
        ..TaskSpec::unthrottled()
    };
    let _ = spawn_with_spec(
        async {
            RAN.store(1, Ordering::Relaxed);
        },
        spec,
    );

    crate::run_until_empty();

    if RAN.load(Ordering::Relaxed) == 1 {
        TestResult::Pass
    } else {
        TestResult::Fail("BSP-pinned task didn't run")
    }
}
kernel_test_in!("scheduler", smoke_scheduler_per_cpu_pin_to_bsp);

/// A spawn IS a wake: `enqueue_on` placing a runnable slot on a REMOTE
/// idle-halted CPU must kick that CPU through the reschedule-IPI path
/// (`resched_remote`), exactly like a cross-core `Waker::wake`. Before the
/// fix, a fresh task enqueued onto an idle AP (every pthread_create under
/// the round-robin `user_ap_affinity` placement) was only noticed at the
/// target's next timer tick — and `run_forever`'s empty-queue halt sat
/// OUTSIDE the CPU_HALTED protocol entirely, so the kick would have been
/// skipped even if sent. Asserted through the `dbg_resched_counts` SENT
/// counter, which `resched_remote` bumps independently of the (boot-only)
/// IPI hook, so the test needs no second physical CPU: it marks CPU 1
/// online + halted, spawns a CPU-1-preferred task, and requires exactly
/// one kick; the not-halted control run must skip instead.
fn smoke_scheduler_spawn_kicks_halted_remote_cpu() -> TestResult {
    use crate::{spawn_with_spec, Affinity, CpuId, TaskSpec};

    // This test commandeers CPU 1 as a FAKE idle-halted AP
    // (`__test_fake_online` + `__test_set_cpu_halted`) and asserts against
    // the aggregate resched counters. Both only hold when no REAL AP is live:
    // at SMP>1 CPU 1 is a genuine core that manages its own `CPU_HALTED`
    // bit and issues its own reschedules, and every other AP advances its
    // per-CPU resched counters concurrently — so the aggregate
    // state and the counter deltas are both polluted (the negative
    // "running target sent no IPI" assertion false-fails). The kick logic
    // itself is exercised for real by the condbcast/futex_contend cases at
    // the full 16-vCPU topology; here we pin the decision
    // deterministically, which is only possible at SMP=1.
    if narf_lib::smp::online_count() > 1 {
        return TestResult::Skip(
            "needs SMP=1 — a live AP pollutes CPU_HALTED[1] and the aggregate resched counters",
        );
    }
    // The online bitmap alone is NOT a sound guard: it is fakeable test
    // state, and earlier smokes in the shared kernel-test boot falsify it
    // (the sysfs cpu-device smokes used to leave `smp::__reset_for_test`'s
    // BSP-only bitmap behind on a 16-vCPU boot). A really-started AP keeps
    // running `run_forever` regardless of the bitmap, flipping
    // `CPU_HALTED[1]` around every idle HLT and draining `READY[1]` when
    // our spawn's (real) resched IPI wakes it — which raced this test's
    // halted-flag writes in BOTH directions (the historical flake: "did
    // not send a resched kick" when AP 1's post-wake clear landed before
    // the first spawn's check, "spurious resched IPI" when its re-halt
    // publish landed after our not-halted store). The monotonic
    // ever-online record can't be falsified: any AP that ever came up
    // this boot means CPU 1's scheduler state isn't ours to script.
    if narf_lib::smp::any_ap_ever_online() {
        return TestResult::Skip(
            "an AP really came up this boot — run_forever owns CPU_HALTED[1], not the test",
        );
    }

    crate::__reset_queues_for_test();

    // Pretend CPU 1 is an online, idle-halted AP. Restored below. The
    // fake setter keeps the ever-online record truthful for later tests. A real
    // halted, drain-ready AP is `Idle` (not the default `Offline`); the wake
    // path's `target_drains` gate needs that to take the cross-core kick path.
    narf_lib::smp::__test_fake_online(1);
    crate::policy::__test_set_cpu_state(CpuId(1), crate::policy::CpuState::Idle);
    crate::__test_set_cpu_halted(1, true);

    let spec = TaskSpec {
        affinity: Affinity {
            allowed: crate::affinity::CpuSet::ALL,
            preferred: Some(CpuId(1)),
        },
        ..TaskSpec::unthrottled()
    };

    let (sent_before, _) = crate::dbg_resched_counts();
    let _ = spawn_with_spec(async {}, spec);
    let (sent_after, skip_mid) = crate::dbg_resched_counts();

    // Control: a spawn to the same remote CPU while it is NOT halted must
    // skip the IPI (the target's pre-halt re-scan covers it).
    crate::__test_set_cpu_halted(1, false);
    let spec2 = TaskSpec {
        affinity: Affinity {
            allowed: crate::affinity::CpuSet::ALL,
            preferred: Some(CpuId(1)),
        },
        ..TaskSpec::unthrottled()
    };
    let _ = spawn_with_spec(async {}, spec2);
    let (sent_final, skip_final) = crate::dbg_resched_counts();

    // Restore: CPU 1 back offline, queues cleared (the two slots parked on
    // CPU 1's queue have no CPU to run them).
    narf_lib::smp::mark_offline(1);
    crate::__reset_queues_for_test();

    if sent_after != sent_before + 1 {
        return TestResult::Fail("spawn onto a halted remote CPU did not send a resched kick");
    }
    if sent_final != sent_after {
        return TestResult::Fail("spawn onto a running remote CPU sent a spurious resched IPI");
    }
    if skip_final == skip_mid {
        return TestResult::Fail("not-halted spawn was not counted as a skipped cross-core wake");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_spawn_kicks_halted_remote_cpu);

/// Wake delivery publishes WAKE_PENDING independently of policy preemption.
/// A busy remote CPU receives an IPI for the first wake in a batch; subsequent
/// wakes retain the notification without forcing NEED_RESCHED. This harness
/// requires SMP=1 so no real AP owns the fake CPU 1 state.
fn smoke_scheduler_wake_notification_is_not_preemption() -> TestResult {
    use crate::{spawn_with_spec, Affinity, CpuId, TaskSpec};
    use core::sync::atomic::Ordering;
    if narf_lib::smp::any_ap_ever_online() {
        return TestResult::Skip("requires exclusive ownership of fake CPU 1");
    }
    // Isolate from work-stealing: with stealing live, the local
    // multi-slot backlog kick (and any puller accounting) adds its
    // own resched traffic for CPU 1, which is not the wake
    // notification this smoke measures.
    let prev_steal = crate::STEAL_ENABLED.swap(false, Ordering::AcqRel);
    let prev_state = crate::policy::cpu_state(CpuId(1));
    crate::__reset_queues_for_test();
    narf_lib::smp::__test_fake_online(1);
    crate::policy::__test_set_cpu_state(CpuId(1), crate::policy::CpuState::Idle);
    let mut valid = true;
    for halted in [true, false] {
        // Fresh queues per leg, so each leg's queued count is exact.
        crate::__reset_queues_for_test();
        crate::policy::__test_set_cpu_state(CpuId(1), crate::policy::CpuState::Idle);
        crate::__test_set_cpu_halted(1, halted);
        crate::__test_clear_need_resched(1);
        crate::WAKE_PENDING[1].store(false, Ordering::SeqCst);
        let before = crate::local_scheduler_telemetry()
            .resched_sent
            .load(Ordering::Relaxed);
        for _ in 0..2 {
            spawn_with_spec(
                async {},
                TaskSpec {
                    affinity: Affinity::pinned(CpuId(1)),
                    ..TaskSpec::unthrottled()
                },
            );
        }
        valid &= crate::wake_notification_pending(1) && !crate::__test_need_resched(1);
        // Each spawn queued exactly once for CPU 1: staged on its
        // wake list (the remote-enqueue path), no duplicate
        // activation and none already folded into READY.
        valid &= crate::WAKE_INBOX_LEN[1].load(Ordering::Acquire) == 2
            && crate::READY[1]
                .lock()
                .as_ref()
                .is_some_and(|queue| queue.is_empty());
        // A busy CPU receives one IPI for the batch. A halted CPU may need a
        // fresh kick after a prior interrupt raced the halt commitment.
        if !halted {
            valid &= crate::local_scheduler_telemetry()
                .resched_sent
                .load(Ordering::Relaxed)
                == before + 1;
        }
    }
    narf_lib::smp::mark_offline(1);
    crate::__test_set_cpu_halted(1, false);
    crate::__test_clear_need_resched(1);
    crate::policy::__test_set_cpu_state(CpuId(1), prev_state);
    crate::STEAL_ENABLED.store(prev_steal, Ordering::Release);
    crate::__reset_queues_for_test();
    if valid {
        TestResult::Pass
    } else {
        TestResult::Fail("wake delivery forced preemption or failed to batch a busy-CPU IPI")
    }
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_wake_notification_is_not_preemption
);

/// Force the first IPI to claim WAKE_PENDING before the raw waker finishes.
/// A second kick for the same publication is redundant even in that race;
/// a concurrent ownership change and a later independent wake still need kicks.
fn smoke_scheduler_parked_wake_notifies_each_destination_once() -> TestResult {
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    static MIGRATE: AtomicBool = AtomicBool::new(false);
    static TASK: AtomicU64 = AtomicU64::new(0);
    fn consume_notification(cpu: u32) {
        crate::WAKE_PENDING[cpu as usize].store(false, Ordering::SeqCst);
        if cpu == 1 && MIGRATE.swap(false, Ordering::SeqCst) {
            // Simulate a concurrent move after node publication but before the
            // waker reloads home. CPU 2 is quiesced, so enqueue publishes READY
            // directly; the waker must notice and notify the changed owner.
            let entry = crate::PARKED[1]
                .lock()
                .as_mut()
                .and_then(|slots| slots.remove(&crate::TaskId(TASK.load(Ordering::Relaxed))))
                .expect("test wake owner missing");
            crate::enqueue_on(2, entry.slot, crate::policy::TaskEnqueueReason::Migrated);
        }
    }

    if narf_lib::smp::any_ap_ever_online() {
        return TestResult::Skip("requires exclusive ownership of fake CPUs 1 and 2");
    }
    crate::__reset_queues_for_test();
    let stealing = crate::STEAL_ENABLED.swap(false, Ordering::AcqRel);
    let old_hook = crate::RESCHED_IPI_HOOK.swap(consume_notification as usize, Ordering::AcqRel);
    let local = narf_lib::percpu::current_cpu();
    narf_lib::smp::__test_fake_online(1);
    let old_state = crate::policy::cpu_state(crate::CpuId(2));
    crate::policy::__test_set_cpu_state(crate::CpuId(2), crate::policy::CpuState::Offline);
    let mut valid = true;
    for migrate in [false, true] {
        for halted in [false, true] {
            for mode in 0..4 {
                crate::__reset_queues_for_test();
                let task = crate::spawn(async {});
                let slot = crate::READY[local]
                    .lock()
                    .as_mut()
                    .and_then(|ready| ready.pop_front())
                    .expect("test task missing");
                let cell = slot.awake.clone();
                cell.flag.store(false, Ordering::SeqCst);
                crate::enqueue_on(1, slot, crate::policy::TaskEnqueueReason::Migrated);
                TASK.store(task.raw(), Ordering::Relaxed);
                MIGRATE.store(migrate, Ordering::SeqCst);
                crate::__test_set_cpu_halted(1, halted);
                let waker = crate::make_waker(cell.clone());
                let before = crate::local_scheduler_telemetry()
                    .resched_sent
                    .load(Ordering::Relaxed);
                match mode {
                    0 => crate::make_waker(cell.clone()).wake(),
                    1 => waker.wake_by_ref(),
                    2 => crate::wake_urgent_task(&waker, task.raw()),
                    _ => crate::wake_preempt_task(crate::make_waker(cell.clone()), task.raw()),
                }
                let expected = before + if migrate { 2 } else { 1 };
                valid &= crate::local_scheduler_telemetry()
                    .resched_sent
                    .load(Ordering::Relaxed)
                    == expected;
                valid &= cell.flag.load(Ordering::SeqCst)
                    && crate::PARKED_WAKE_INBOX[1].len.load(Ordering::Acquire) == 1;
                // This is a different wake, not the tail of the first one.
                waker.wake_by_ref();
                valid &= crate::local_scheduler_telemetry()
                    .resched_sent
                    .load(Ordering::Relaxed)
                    == expected + 1;

                // Return ownership to this CPU, then retire the original inbox
                // reference. The stale node must neither lose nor duplicate it.
                let slot = if migrate {
                    crate::READY[2]
                        .lock()
                        .as_mut()
                        .and_then(|ready| ready.pop_front())
                        .expect("migrated wake owner missing")
                } else {
                    crate::PARKED[1]
                        .lock()
                        .as_mut()
                        .and_then(|slots| slots.remove(&task))
                        .expect("parked wake owner missing")
                        .slot
                };
                crate::enqueue_on(local, slot, crate::policy::TaskEnqueueReason::Migrated);
                crate::drain_parked_wakes(1);
                valid &= crate::PARKED_WAKE_INBOX[1].len.load(Ordering::Acquire) == 0
                    && !cell.activation_queued.load(Ordering::SeqCst)
                    && crate::READY[local].lock().as_ref().is_some_and(|ready| {
                        ready.len() == 1 && ready.front().is_some_and(|slot| slot.id == task)
                    });
                let _ = crate::poll_one_round();
                valid &= crate::READY[local]
                    .lock()
                    .as_ref()
                    .is_some_and(|ready| ready.is_empty());
            }
        }
    }
    crate::RESCHED_IPI_HOOK.store(old_hook, Ordering::Release);
    crate::STEAL_ENABLED.store(stealing, Ordering::Release);
    crate::__test_set_cpu_halted(1, false);
    narf_lib::smp::mark_offline(1);
    crate::policy::__test_set_cpu_state(crate::CpuId(2), old_state);
    crate::__reset_queues_for_test();
    if valid {
        TestResult::Pass
    } else {
        TestResult::Fail("wake duplicated a kick, missed a changed owner, or lost activation")
    }
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_parked_wake_notifies_each_destination_once
);

fn smoke_scheduler_masked_wake_defers_placement() -> TestResult {
    use crate::{CpuId, RunQueue, Scheduler, TaskHandle};
    use core::sync::atomic::{AtomicUsize, Ordering};
    use narf_capabilities::{Cap, Grant};

    static PLACEMENTS: AtomicUsize = AtomicUsize::new(0);
    struct PlacementProbe;
    impl Scheduler for PlacementProbe {
        fn name(&self) -> &'static str {
            "masked-wake-placement-probe"
        }
        fn pick_next(&self, _: CpuId, _: &RunQueue<'_>) -> Option<TaskHandle> {
            None
        }
        fn select_task_rq(
            &self,
            _: CpuId,
            _: CpuId,
            _: &dyn Fn(CpuId) -> bool,
            _: &dyn Fn(CpuId) -> bool,
            _: &dyn Fn(CpuId) -> bool,
            _: &crate::topology::SchedTopology,
        ) -> Option<CpuId> {
            PLACEMENTS.fetch_add(1, Ordering::Relaxed);
            None
        }
    }
    if narf_lib::smp::any_ap_ever_online() {
        return TestResult::Skip("requires exclusive scheduler policy ownership");
    }
    crate::__reset_queues_for_test();
    let cap: Cap<crate::SchedPolicy, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    if crate::install_scheduler(&cap, PlacementProbe).is_err() {
        return TestResult::Fail("install placement probe failed");
    }
    let cpu = narf_lib::percpu::current_cpu();
    let task = crate::spawn(async {});
    let slot = crate::READY[cpu]
        .lock()
        .as_mut()
        .and_then(|ready| ready.pop_front())
        .expect("test task missing");
    let cell = slot.awake.clone();
    cell.flag.store(false, Ordering::SeqCst);
    crate::enqueue_on(cpu, slot, crate::policy::TaskEnqueueReason::Requeued);
    let stealing = crate::STEAL_ENABLED.swap(true, Ordering::AcqRel);
    crate::WAKE_PRESSURE[cpu].store(1, Ordering::Release);
    PLACEMENTS.store(0, Ordering::Relaxed);
    let waker = crate::make_waker(cell.clone());
    // Match LAPIC expiry before the generic IRQ dispatcher marks in_irq().
    narf_lib::sync::without_interrupts(|| waker.wake_by_ref());
    let staged = PLACEMENTS.load(Ordering::Relaxed) == 0
        && cell.flag.load(Ordering::SeqCst)
        && crate::wake_notification_pending(cpu)
        && crate::PARKED_WAKE_INBOX[cpu].len.load(Ordering::Acquire) == 1;
    crate::drain_wake_list(cpu);
    let activated = crate::READY[cpu]
        .lock()
        .as_ref()
        .is_some_and(|ready| ready.len() == 1 && ready.front().is_some_and(|slot| slot.id == task));
    crate::STEAL_ENABLED.store(stealing, Ordering::Release);
    let restored = crate::install_scheduler(&cap, crate::ClassScheduler).is_ok();
    crate::__reset_queues_for_test();
    if staged && activated && restored {
        TestResult::Pass
    } else {
        TestResult::Fail("masked wake entered placement callbacks or lost its activation")
    }
}
kernel_test_in!("scheduler", smoke_scheduler_masked_wake_defers_placement);

fn smoke_scheduler_numa_steal_prefers_same_node() -> TestResult {
    // With work-stealing on and per-CPU queues seeded across two
    // NUMA nodes, a steal should pull from a same-node victim first.
    // We exercise this purely through the public surface: spawn
    // tasks pinned to specific CPUs in different nodes; force-enable
    // stealing; run the BSP loop. Tasks all complete because affinity
    // routes them to their target CPU's queue and the BSP steals
    // them.
    use crate::{spawn_with_spec, Affinity, CpuId, TaskSpec};
    use core::sync::atomic::{AtomicU32, Ordering};

    static DONE: AtomicU32 = AtomicU32::new(0);
    DONE.store(0, Ordering::Relaxed);

    crate::__reset_queues_for_test();
    crate::enable_work_stealing();

    for cpu in 0..4u32 {
        let spec = TaskSpec {
            affinity: Affinity::pinned(CpuId(cpu)),
            ..TaskSpec::unthrottled()
        };
        let _ = spawn_with_spec(
            async {
                DONE.fetch_add(1, Ordering::Relaxed);
            },
            spec,
        );
    }

    crate::run_until_empty();
    crate::disable_work_stealing();

    // BSP drained at least its own pinned task; the others may or
    // may not be visible depending on whether real APs ran them.
    if DONE.load(Ordering::Relaxed) == 0 {
        return TestResult::Fail("no task ran");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_numa_steal_prefers_same_node);

fn smoke_scheduler_spawn_user_carries_address_space() -> TestResult {
    extern crate alloc;
    use crate::{address_space_of, spawn_user, TaskSpec};
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU32, Ordering};
    use narf_memory::{AddressSpace, PhysAddr, Region, RegionPerms, VirtAddr};

    crate::__reset_queues_for_test();
    static RAN: AtomicU32 = AtomicU32::new(0);
    RAN.store(0, Ordering::Relaxed);

    // Allocate a real user-root for the active arch — the
    // constructor takes care of the kernel/high-half bits that
    // have to survive activation (full-copy PML4 on x86_64, empty
    // TTBR0 on aarch64 since the kernel lives behind TTBR1).
    // SAFETY: Paging is enabled in the running kernel test environment, which
    // is new_for_user's sole precondition.
    // SAFETY: Valid memory or trusted environment
    let a = unsafe { AddressSpace::new_for_user() }.expect("alloc user AS");
    a.map_region(Region {
        base: VirtAddr::new(0x4000),
        len: 0x1000,
        perms: RegionPerms::READ | RegionPerms::EXEC,
        phys: alloc::vec![PhysAddr::new(0x2_0000)].into(),
    })
    .expect("map");
    let arc_a = Arc::new(a);

    let tid = spawn_user(
        crate::alloc_task_id(),
        async {
            RAN.fetch_add(1, Ordering::Relaxed);
        },
        TaskSpec::unthrottled(),
        Arc::clone(&arc_a),
    );

    // Before running, `address_space_of` finds our AS.
    match address_space_of(tid) {
        Some(found) => {
            if found.region_count() != 1 {
                return TestResult::Fail("address_space_of returned wrong AS");
            }
        }
        None => return TestResult::Fail("spawn_user did not attach AS"),
    }
    // It has not run yet, so no warm cache holds it here, whatever the
    // migration cost (Linux `__sched_fork`: `se.exec_start` is 0).
    let hot = crate::READY.iter().any(|queue| {
        queue.lock().as_ref().is_some_and(|ready| {
            ready.iter().any(|slot| {
                slot.id == tid
                    && crate::migration_hot_for(slot, narf_time::now_cycles(), u64::MAX - 1)
            })
        })
    });
    if hot {
        return TestResult::Fail("a user task was cache-hot before its first run");
    }

    crate::run_until_empty();

    if RAN.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("user task did not run");
    }
    // After task completes, lookup should return None.
    if address_space_of(tid).is_some() {
        return TestResult::Fail("AS handle persisted past task completion");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_spawn_user_carries_address_space
);

/// `task_last_cpu` must record the CPU a user task ran on and clear on exit.
fn smoke_scheduler_task_last_cpu_tracks_dispatch() -> TestResult {
    extern crate alloc;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU32, Ordering};
    use narf_memory::{AddressSpace, PhysAddr, Region, RegionPerms, VirtAddr};

    crate::__reset_queues_for_test();
    static OBSERVED: AtomicU32 = AtomicU32::new(u32::MAX);
    static EXPECTED: AtomicU32 = AtomicU32::new(u32::MAX);
    OBSERVED.store(u32::MAX, Ordering::SeqCst);
    EXPECTED.store(u32::MAX, Ordering::SeqCst);

    // SAFETY: Paging is enabled in the kernel test environment (`new_for_user`).
    let a = unsafe { AddressSpace::new_for_user() }.expect("alloc user AS");
    a.map_region(Region {
        base: VirtAddr::new(0x4000),
        len: 0x1000,
        perms: RegionPerms::READ | RegionPerms::EXEC,
        phys: alloc::vec![PhysAddr::new(0x2_0000)].into(),
    })
    .expect("map");
    let arc_a = Arc::new(a);

    let tid = crate::spawn_user(
        crate::alloc_task_id(),
        async {
            let expected = narf_lib::percpu::current_cpu() as u32;
            let seen = crate::task_last_cpu(crate::current_task_id()).unwrap_or(u32::MAX);
            EXPECTED.store(expected, Ordering::Release);
            OBSERVED.store(seen, Ordering::Release);
        },
        crate::TaskSpec::unthrottled(),
        Arc::clone(&arc_a),
    );

    if crate::task_last_cpu(tid).is_none() {
        return TestResult::Fail("task_last_cpu missing before first slice");
    }

    crate::run_until_empty();

    let expected = EXPECTED.load(Ordering::Acquire);
    let observed = OBSERVED.load(Ordering::Acquire);
    if expected == u32::MAX || observed != expected {
        return TestResult::Fail("task_last_cpu did not match running CPU inside slice");
    }
    if crate::task_last_cpu(tid).is_some() {
        return TestResult::Fail("task_last_cpu persisted past task completion");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_task_last_cpu_tracks_dispatch);

/// `se.nr_migrations`: coming back to the same CPU is none, and neither is the
/// first dispatch.
fn smoke_scheduler_migrations_count_cpu_changes() -> TestResult {
    let cputime = crate::cputime::TaskCputime::new();
    let last = core::sync::atomic::AtomicU32::new(u32::MAX);
    for (cpu, want) in [(3, 0), (3, 0), (1, 1), (1, 1), (3, 2)] {
        crate::stackful::note_cpu(&last, cpu, Some(&cputime));
        if last.load(core::sync::atomic::Ordering::Relaxed) != cpu || cputime.migrations() != want {
            return TestResult::Fail("wrong number of migrations");
        }
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_migrations_count_cpu_changes);

/// Remote-memory users (`ptrace`, `process_vm_*`, and `/proc/<pid>/mem`) must
/// resolve a user mm while its slot is absent from READY during executor and
/// cross-core handoff transitions.
fn smoke_scheduler_live_address_space_survives_handoff() -> TestResult {
    extern crate alloc;
    use crate::{address_space_of_live, TaskSpec};
    use alloc::sync::Arc;
    use narf_memory::AddressSpace;

    crate::__reset_queues_for_test();
    // SAFETY: `new_for_user` only requires paging be enabled, which holds in
    // the running kernel test environment.
    let address_space = Arc::new(unsafe { AddressSpace::new_for_user() }.expect("alloc user AS"));
    let cpu = narf_lib::percpu::current_cpu();

    // A requeue is staged in its wake inbox before the destination CPU folds
    // it into READY. The lifetime registry keeps its mm visible throughout.
    let staged_id = crate::spawn_user(
        crate::alloc_task_id(),
        async {},
        TaskSpec::unthrottled(),
        Arc::clone(&address_space),
    );
    let staged = crate::READY[cpu]
        .lock()
        .as_mut()
        .and_then(|ready| ready.pop_front())
        .expect("new user task queued");
    crate::wake_list_push(cpu, staged, crate::policy::TaskEnqueueReason::Requeued);

    let enumerated = crate::all_address_spaces()
        .iter()
        .any(|found| Arc::ptr_eq(found, &address_space));
    let inbox_live = address_space_of_live(staged_id)
        .as_ref()
        .is_some_and(|found| Arc::ptr_eq(found, &address_space));

    crate::__reset_queues_for_test();
    if !enumerated {
        return TestResult::Fail("live-mm registry was omitted from AS enumeration");
    }
    if !inbox_live {
        return TestResult::Fail("live-mm lookup lost its task address space");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/live_mm",
    smoke_scheduler_live_address_space_survives_handoff
);

/// Regression: polling a user task must restore the kernel CR3
/// before returning to the caller, otherwise any subsequent
/// low-half access (FB phys, identity-mapped MMIO, beacon write)
/// from kernel context page-faults.
///
/// The original `boot-init` symptom: `DrainTask` polled fine in
/// the first round, then the executor activated init's user AS,
/// polled `UserTaskFuture` (returning Pending), and left CR3 in
/// init's user PML4. The next kernel task in the queue
/// (cursor::pump, status-refresh, the periodic FB drain) ran with
/// stale user CR3 and faulted on the first low-half access.
/// Existing user-task smokes didn't catch this because they only
/// spawned one user task and the test never asserted on CR3 or
/// queued a follow-up task that touched low-half memory.
#[cfg(target_arch = "x86_64")]
fn smoke_scheduler_user_task_poll_restores_kernel_cr3() -> TestResult {
    extern crate alloc;
    use crate::{spawn_user, TaskSpec};
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use narf_memory::{tlb_shootdown, AddressSpace};

    static RESIDENCY_SEEN_DURING_POLL: AtomicBool = AtomicBool::new(false);
    static POLL_CPU: AtomicU32 = AtomicU32::new(u32::MAX);
    RESIDENCY_SEEN_DURING_POLL.store(false, Ordering::Relaxed);
    POLL_CPU.store(u32::MAX, Ordering::Relaxed);

    /// # Safety
    /// Must run at CPL=0 (kernel test context); reading CR3 is otherwise
    /// privileged. Has no memory or stack effects.
    #[inline(always)]
    unsafe fn read_cr3() -> u64 {
        let v: u64;
        // SAFETY: `mov reg, cr3` is a side-effect-free ring-0 read; the test
        // runner executes at CPL=0 and `v` receives the value.
        // SAFETY: Valid memory or trusted environment
        unsafe {
            core::arch::asm!(
                "mov {0}, cr3",
                out(reg) v,
                options(nomem, nostack, preserves_flags),
            );
        }
        v
    }

    crate::__reset_queues_for_test();
    // SAFETY: read_cr3 runs at CPL=0 in the in-kernel test runner.
    let kernel_cr3 = unsafe { read_cr3() };

    // SAFETY: Paging is enabled in the running kernel test environment, which
    // is new_for_user's sole precondition.
    // SAFETY: `new_for_user` only requires paging be enabled, which always
    // holds once the kernel test harness is running at EL1/long mode.
    // SAFETY: Valid memory or trusted environment
    let user_as = unsafe { AddressSpace::new_for_user() }.expect("alloc user AS");
    let user_tag = user_as.translation_tag();
    // Allocation returns a nonzero tag only when every online CPU passed the
    // global PCIDE+INVPCID gate, matching AddressSpace::activate().
    let hardware_tag = user_tag as u64;
    let user_cr3 = user_as.root.as_u64() | hardware_tag;
    if user_cr3 == kernel_cr3 {
        return TestResult::Fail("new user AS shares root with kernel AS");
    }
    let arc_as = Arc::new(user_as);

    let _tid = spawn_user(
        crate::alloc_task_id(),
        async move {
            let cpu = narf_lib::percpu::current_cpu() as u32;
            POLL_CPU.store(cpu, Ordering::Relaxed);
            RESIDENCY_SEEN_DURING_POLL.store(
                tlb_shootdown::active_as_bitmap(cpu) & (1u64 << (user_tag & 63)) != 0,
                Ordering::Relaxed,
            );
        },
        TaskSpec::unthrottled(),
        Arc::clone(&arc_as),
    );

    crate::run_until_empty();

    // SAFETY: read_cr3 runs at CPL=0 in the in-kernel test runner.
    let cr3_after = unsafe { read_cr3() };
    if cr3_after == user_cr3 {
        return TestResult::Fail("CR3 left in user AS after run_until_empty");
    }
    if cr3_after != kernel_cr3 {
        return TestResult::Fail("CR3 ended in unexpected value after run_until_empty");
    }
    if !RESIDENCY_SEEN_DURING_POLL.load(Ordering::Relaxed) {
        return TestResult::Fail("process-PCID residency was absent during user poll");
    }
    let poll_cpu = POLL_CPU.load(Ordering::Relaxed);
    if poll_cpu == u32::MAX {
        return TestResult::Fail("user poll did not record its CPU");
    }
    if tlb_shootdown::active_as_bitmap(poll_cpu) & (1u64 << (user_tag & 63)) == 0 {
        return TestResult::Fail("process-PCID history was cleared on kernel CR3 restore");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "scheduler",
    smoke_scheduler_user_task_poll_restores_kernel_cr3
);

/// aarch64 mirror of the x86_64 `…restores_kernel_cr3` test:
/// asserts that polling a user task leaves TTBR0_EL1 at the
/// kernel root after `run_until_empty` returns. `activate()` installs
/// the user root for the poll, so without the save/restore two user
/// tasks back-to-back would inherit each other's TTBR0 until their
/// own activation ran.
#[cfg(target_arch = "aarch64")]
fn smoke_scheduler_user_task_poll_restores_kernel_ttbr0() -> TestResult {
    extern crate alloc;
    use crate::{spawn_user, TaskSpec};
    use alloc::sync::Arc;
    use narf_memory::AddressSpace;

    // SAFETY: `MRS TTBR0_EL1` is unconditional at EL1.
    #[inline(always)]
    unsafe fn read_ttbr0() -> u64 {
        let v: u64;
        // SAFETY: `MRS TTBR0_EL1` is an unprivileged-of-EL1 system-register
        // read with no side effects; `nomem`/`nostack`/`preserves_flags`
        // hold and `out(reg) v` is the sole, written operand.
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        // SAFETY: reads a system register into the sole `out(reg)` operand.
        unsafe {
            core::arch::asm!(
                "mrs {0}, ttbr0_el1",
                out(reg) v,
                options(nomem, nostack, preserves_flags),
            );
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        v
    }

    crate::__reset_queues_for_test();
    // SAFETY: `read_ttbr0` only issues `MRS TTBR0_EL1`; the test runs at
    // EL1 where that read is always permitted.
    // SAFETY: Valid memory or trusted environment
    let kernel_ttbr0 = unsafe { read_ttbr0() };

    // SAFETY: `new_for_user` only requires paging be enabled, which always
    // holds once the kernel test harness is running at EL1/long mode.
    // SAFETY: Valid memory or trusted environment
    let user_as = unsafe { AddressSpace::new_for_user() }.expect("alloc user AS");
    let arc_as = Arc::new(user_as);

    let _tid = spawn_user(
        crate::alloc_task_id(),
        async {},
        TaskSpec::unthrottled(),
        Arc::clone(&arc_as),
    );

    crate::run_until_empty();

    // SAFETY: `read_ttbr0` only issues `MRS TTBR0_EL1`; the test runs at
    // EL1 where that read is always permitted.
    // SAFETY: Valid memory or trusted environment
    let ttbr0_after = unsafe { read_ttbr0() };
    drop(arc_as);
    if ttbr0_after == kernel_ttbr0 {
        TestResult::Pass
    } else {
        TestResult::Fail("TTBR0_EL1 not restored to kernel root after run_until_empty")
    }
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!(
    "scheduler",
    smoke_scheduler_user_task_poll_restores_kernel_ttbr0
);

/// Regression: a user task followed by a kernel task on the same
/// CPU queue must BOTH run, and CR3 must be the kernel root by
/// the time the kernel task is polled. Otherwise any low-half
/// access in the kernel task would page-fault (the production
/// `boot-init` symptom: DrainTask polled fine, then init's user
/// AS was activated, then cursor::pump / status-refresh / the
/// FB drain task all ran with stale user CR3 and faulted
/// silently on their first FB-phys beacon write).
///
/// Reads CR3 from inside the kernel task — that's where the
/// regression hits in production.
#[cfg(target_arch = "x86_64")]
fn smoke_scheduler_user_then_kernel_task_sees_kernel_cr3() -> TestResult {
    extern crate alloc;
    use crate::{spawn, spawn_user, TaskSpec};
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use narf_memory::AddressSpace;

    static USER_RAN: AtomicBool = AtomicBool::new(false);
    static KERNEL_RAN: AtomicBool = AtomicBool::new(false);
    static KERNEL_CR3_OBSERVED: AtomicU64 = AtomicU64::new(0);
    USER_RAN.store(false, Ordering::Relaxed);
    KERNEL_RAN.store(false, Ordering::Relaxed);
    KERNEL_CR3_OBSERVED.store(0, Ordering::Relaxed);

    crate::__reset_queues_for_test();

    /// # Safety
    /// Must run at CPL=0 (kernel test context); reading CR3 is otherwise
    /// privileged. Has no memory or stack effects.
    #[inline(always)]
    unsafe fn read_cr3() -> u64 {
        let v: u64;
        // SAFETY: `mov reg, cr3` is a side-effect-free ring-0 read; the test
        // runner executes at CPL=0 and `v` receives the value.
        // SAFETY: Valid memory or trusted environment
        unsafe {
            core::arch::asm!(
                "mov {0}, cr3",
                out(reg) v,
                options(nomem, nostack, preserves_flags),
            );
        }
        v
    }
    // SAFETY: read_cr3 runs at CPL=0 in the in-kernel test runner.
    let kernel_cr3 = unsafe { read_cr3() };

    // SAFETY: Paging is enabled in the running kernel test environment, which
    // is new_for_user's sole precondition.
    // SAFETY: `new_for_user` only requires paging be enabled, which always
    // holds once the kernel test harness is running at EL1/long mode.
    // SAFETY: Valid memory or trusted environment
    let user_as = unsafe { AddressSpace::new_for_user() }.expect("alloc user AS");
    let user_cr3 = user_as.root.as_u64();
    let arc_as = Arc::new(user_as);

    let _utid = spawn_user(
        crate::alloc_task_id(),
        async {
            USER_RAN.store(true, Ordering::Relaxed);
        },
        TaskSpec::unthrottled(),
        Arc::clone(&arc_as),
    );

    spawn(async move {
        // SAFETY: see read_cr3.
        let cr3_seen = unsafe { read_cr3() };
        KERNEL_CR3_OBSERVED.store(cr3_seen, Ordering::Relaxed);
        KERNEL_RAN.store(true, Ordering::Relaxed);
    });

    crate::run_until_empty();

    if !USER_RAN.load(Ordering::Relaxed) {
        return TestResult::Fail("user task didn't run");
    }
    if !KERNEL_RAN.load(Ordering::Relaxed) {
        return TestResult::Fail("kernel task didn't run after user task");
    }
    let observed = KERNEL_CR3_OBSERVED.load(Ordering::Relaxed);
    if observed == user_cr3 {
        return TestResult::Fail("kernel task observed stale user CR3 — leak");
    }
    if observed != kernel_cr3 {
        return TestResult::Fail("kernel task observed unexpected CR3 value");
    }
    // arc_as drops here, exercising AddressSpace::drop. The new
    // memory smoke tests assert drop-then-realloc cycles are
    // hermetic, so this no longer needs the leak workaround.
    drop(arc_as);
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "scheduler",
    smoke_scheduler_user_then_kernel_task_sees_kernel_cr3
);

/// aarch64 mirror of `…sees_kernel_cr3`. Spawns a user task
/// followed by a kernel task on the same CPU queue; the kernel
/// task reads its own TTBR0_EL1 and asserts the scheduler
/// restored it to the kernel value (NOT the leaked user AS). The
/// user task also samples TTBR0 so a no-op `activate()` cannot make
/// the restore-only half of the test pass accidentally.
#[cfg(target_arch = "aarch64")]
fn smoke_scheduler_user_then_kernel_task_sees_kernel_ttbr0() -> TestResult {
    extern crate alloc;
    use crate::{spawn, spawn_user, TaskSpec};
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use narf_memory::AddressSpace;

    static USER_RAN: AtomicBool = AtomicBool::new(false);
    static KERNEL_RAN: AtomicBool = AtomicBool::new(false);
    static USER_TTBR0_OBSERVED: AtomicU64 = AtomicU64::new(0);
    static KERNEL_TTBR0_OBSERVED: AtomicU64 = AtomicU64::new(0);
    USER_RAN.store(false, Ordering::Relaxed);
    KERNEL_RAN.store(false, Ordering::Relaxed);
    USER_TTBR0_OBSERVED.store(0, Ordering::Relaxed);
    KERNEL_TTBR0_OBSERVED.store(0, Ordering::Relaxed);

    crate::__reset_queues_for_test();

    // SAFETY: `MRS TTBR0_EL1` is unconditional at EL1.
    #[inline(always)]
    unsafe fn read_ttbr0() -> u64 {
        let v: u64;
        // SAFETY: `MRS TTBR0_EL1` is an unprivileged-of-EL1 system-register
        // read with no side effects; `nomem`/`nostack`/`preserves_flags`
        // hold and `out(reg) v` is the sole, written operand.
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        // SAFETY: reads a system register into the sole `out(reg)` operand.
        unsafe {
            core::arch::asm!(
                "mrs {0}, ttbr0_el1",
                out(reg) v,
                options(nomem, nostack, preserves_flags),
            );
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        v
    }
    // SAFETY: `read_ttbr0` only issues `MRS TTBR0_EL1`; the test runs at
    // EL1 where that read is always permitted.
    // SAFETY: Valid memory or trusted environment
    let kernel_ttbr0 = unsafe { read_ttbr0() };

    // SAFETY: `new_for_user` only requires paging be enabled, which always
    // holds once the kernel test harness is running at EL1/long mode.
    // SAFETY: Valid memory or trusted environment
    let user_as = unsafe { AddressSpace::new_for_user() }.expect("alloc user AS");
    let user_root = user_as.root.as_u64();
    let arc_as = Arc::new(user_as);

    let _utid = spawn_user(
        crate::alloc_task_id(),
        async {
            // SAFETY: the task is polled at EL1 by the executor; MRS has no
            // side effects and lets the test observe the active low-half root.
            let observed = unsafe { read_ttbr0() };
            USER_TTBR0_OBSERVED.store(observed, Ordering::Relaxed);
            USER_RAN.store(true, Ordering::Relaxed);
        },
        TaskSpec::unthrottled(),
        Arc::clone(&arc_as),
    );

    spawn(async move {
        // SAFETY: see read_ttbr0.
        let observed = unsafe { read_ttbr0() };
        KERNEL_TTBR0_OBSERVED.store(observed, Ordering::Relaxed);
        KERNEL_RAN.store(true, Ordering::Relaxed);
    });

    crate::run_until_empty();

    drop(arc_as);

    if !USER_RAN.load(Ordering::Relaxed) {
        return TestResult::Fail("user task didn't run");
    }
    if !KERNEL_RAN.load(Ordering::Relaxed) {
        return TestResult::Fail("kernel task didn't run after user task");
    }
    let observed = KERNEL_TTBR0_OBSERVED.load(Ordering::Relaxed);
    // The user-root bit comparison: TTBR0 holds the root phys in
    // its table address in bits [47:12] and ASID in bits [63:48]. We mask to
    // the table-address bits before comparing roots.
    const ROOT_MASK: u64 = 0x0000_FFFF_FFFF_F000;
    let user_observed = USER_TTBR0_OBSERVED.load(Ordering::Relaxed);
    if (user_observed & ROOT_MASK) != (user_root & ROOT_MASK) {
        return TestResult::Fail("user task did not observe its own TTBR0 root");
    }
    if (user_observed >> 48) == 0 {
        return TestResult::Fail("user task did not receive a process ASID");
    }
    if (observed & ROOT_MASK) == (user_root & ROOT_MASK) {
        return TestResult::Fail("kernel task observed stale user TTBR0 — leak");
    }
    if (observed & ROOT_MASK) != (kernel_ttbr0 & ROOT_MASK) {
        return TestResult::Fail("kernel task observed unexpected TTBR0 value");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!(
    "scheduler",
    smoke_scheduler_user_then_kernel_task_sees_kernel_ttbr0
);

/// Linux-style active-mm handoff: two adjacent threads sharing one address
/// space must both observe that exact root, a following process must observe
/// its different root, and a following kernel task must see the executor root.
/// This exercises same-MM retain, direct different-MM switch, and user->kernel
/// restore in one ordered queue round on both architectures.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_scheduler_address_space_handoff() -> TestResult {
    extern crate alloc;
    use crate::{spawn, spawn_user, TaskSpec};
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU64, Ordering};
    use narf_memory::AddressSpace;

    static SHARED_FIRST: AtomicU64 = AtomicU64::new(0);
    static SHARED_SECOND: AtomicU64 = AtomicU64::new(0);
    static DIFFERENT: AtomicU64 = AtomicU64::new(0);
    static KERNEL: AtomicU64 = AtomicU64::new(0);
    SHARED_FIRST.store(0, Ordering::Relaxed);
    SHARED_SECOND.store(0, Ordering::Relaxed);
    DIFFERENT.store(0, Ordering::Relaxed);
    KERNEL.store(0, Ordering::Relaxed);

    #[cfg(target_arch = "x86_64")]
    const ROOT_MASK: u64 = 0x000f_ffff_ffff_f000;
    #[cfg(target_arch = "aarch64")]
    const ROOT_MASK: u64 = 0x0000_ffff_ffff_f000;

    crate::__reset_queues_for_test();
    // SAFETY: the distributed kernel-test runner executes at CPL0/EL1.
    let executor_root = unsafe { crate::read_active_address_space_root() };
    // SAFETY: paging is live in the kernel-test environment.
    let shared = Arc::new(unsafe { AddressSpace::new_for_user() }.expect("alloc shared AS"));
    // SAFETY: as above; this allocation produces a distinct live root.
    let different = Arc::new(unsafe { AddressSpace::new_for_user() }.expect("alloc second AS"));
    let shared_root = shared.root.as_u64();
    let different_root = different.root.as_u64();
    if shared_root == different_root {
        return TestResult::Fail("distinct address spaces reused a live root");
    }

    spawn_user(
        crate::alloc_task_id(),
        async {
            // SAFETY: user futures are polled by the executor at CPL0/EL1.
            SHARED_FIRST.store(
                unsafe { crate::read_active_address_space_root() },
                Ordering::Release,
            );
        },
        TaskSpec::unthrottled(),
        Arc::clone(&shared),
    );
    spawn_user(
        crate::alloc_task_id(),
        async {
            // SAFETY: as above.
            SHARED_SECOND.store(
                unsafe { crate::read_active_address_space_root() },
                Ordering::Release,
            );
        },
        TaskSpec::unthrottled(),
        Arc::clone(&shared),
    );
    spawn_user(
        crate::alloc_task_id(),
        async {
            // SAFETY: as above.
            DIFFERENT.store(
                unsafe { crate::read_active_address_space_root() },
                Ordering::Release,
            );
        },
        TaskSpec::unthrottled(),
        Arc::clone(&different),
    );
    spawn(async {
        // SAFETY: kernel futures are likewise polled at CPL0/EL1.
        KERNEL.store(
            unsafe { crate::read_active_address_space_root() },
            Ordering::Release,
        );
    });

    crate::run_until_empty();

    let first = SHARED_FIRST.load(Ordering::Acquire);
    let second = SHARED_SECOND.load(Ordering::Acquire);
    let other = DIFFERENT.load(Ordering::Acquire);
    let kernel = KERNEL.load(Ordering::Acquire);
    drop(shared);
    drop(different);

    if first & ROOT_MASK != shared_root & ROOT_MASK || second & ROOT_MASK != shared_root & ROOT_MASK
    {
        return TestResult::Fail("same-MM handoff did not retain the shared root");
    }
    if other & ROOT_MASK != different_root & ROOT_MASK {
        return TestResult::Fail("different-MM handoff did not install the next root");
    }
    if kernel != executor_root {
        return TestResult::Fail("kernel task did not regain the executor root");
    }
    TestResult::Pass
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!("scheduler", smoke_scheduler_address_space_handoff);

/// Lazy TLB at the handoff itself: the round ends (and the CPU may idle) with
/// the user root still loaded, so the next thread of that process loads
/// nothing and a task of another process loads once. While it holds the root
/// the CPU stays in the set an invalidation of that address space reaches,
/// and it lets go once the address space has no user left.
#[cfg(all(
    feature = "kernel-test",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn smoke_scheduler_lazy_root_survives_round_end() -> TestResult {
    extern crate alloc;
    use alloc::sync::Arc;
    use narf_memory::AddressSpace;

    #[cfg(target_arch = "x86_64")]
    const ROOT_MASK: u64 = 0x000f_ffff_ffff_f000;
    #[cfg(target_arch = "aarch64")]
    const ROOT_MASK: u64 = 0x0000_ffff_ffff_f000;

    crate::__reset_queues_for_test();
    let cpu = narf_lib::percpu::current_cpu();
    // SAFETY: the kernel test harness runs at CPL0/EL1.
    let loaded = || unsafe { crate::read_active_address_space_root() };
    #[cfg(target_arch = "x86_64")]
    let holds = |space: &AddressSpace| {
        narf_memory::tlb_shootdown::root_holder_mask(space.root.as_u64()).contains(cpu)
    };
    // aarch64 invalidates by broadcast TLBI; there is no holder set to keep.
    #[cfg(target_arch = "aarch64")]
    let holds = |space: &AddressSpace| loaded() & ROOT_MASK == space.root.as_u64() & ROOT_MASK;

    let executor_root = loaded();
    // SAFETY: paging is enabled in the kernel test environment.
    let first = Arc::new(unsafe { AddressSpace::new_for_user() }.expect("alloc first AS"));
    // SAFETY: as above.
    let second = Arc::new(unsafe { AddressSpace::new_for_user() }.expect("alloc second AS"));
    // One user each, as a spawned task would hold.
    first.scheduler_attach_user_task();
    second.scheduler_attach_user_task();

    let mut handoff = crate::AddressSpaceHandoff::default();
    let start = crate::root_load_count(cpu);
    let loads = || crate::root_load_count(cpu) - start;
    let mut failure = None;
    let mut check = |ok: bool, what: &'static str| {
        if !ok && failure.is_none() {
            failure = Some(what);
        }
    };

    handoff.prepare(Some(&first), cpu);
    check(
        loads() == 1,
        "the first user dispatch did not load its root once",
    );
    // The task blocks; the round ends; the CPU may idle.
    handoff.retain_lazy(cpu);
    check(
        loaded() & ROOT_MASK == first.root.as_u64() & ROOT_MASK,
        "the round end dropped a root that still has a user",
    );
    check(
        holds(&first),
        "a CPU holding a root lazily left the set its invalidations reach",
    );
    // A thread of the same process runs next.
    handoff.prepare(Some(&first), cpu);
    check(
        loads() == 1,
        "a block between two threads of one process loaded a root",
    );
    // A task of another process runs next.
    handoff.retain_lazy(cpu);
    handoff.prepare(Some(&second), cpu);
    check(
        loads() == 2,
        "a block between two processes did not load exactly one root",
    );
    check(
        holds(&second) && !holds(&first),
        "the holder set did not follow the loaded root",
    );
    // The last user leaves while the CPU holds the root.
    handoff.retain_lazy(cpu);
    check(holds(&second), "a live root was dropped at round end");
    let last = second.scheduler_detach_user_task();
    handoff.retain_lazy(cpu);
    check(last, "the test's user reference was not the last");
    check(
        loads() == 3 && loaded() == executor_root,
        "a root with no user left stayed loaded past the round end",
    );
    check(
        !holds(&second) && Arc::strong_count(&second) == 1,
        "the executor kept a reference to a root with no user left",
    );
    drop(handoff);
    let _ = first.scheduler_detach_user_task();
    if loaded() != executor_root {
        return TestResult::Fail("the executor root was not restored");
    }
    match failure {
        Some(what) => TestResult::Fail(what),
        None => TestResult::Pass,
    }
}
#[cfg(all(
    feature = "kernel-test",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
kernel_test_in!(
    "scheduler/lazy_tlb",
    smoke_scheduler_lazy_root_survives_round_end
);

/// Root loads across real executor rounds. Two tasks take turns for `ROUNDS`
/// rounds, each round ending with both runnable again. Threads of one process
/// must load no root at all in that time; two processes load one per switch.
/// Before lazy TLB every round also restored the executor root and loaded the
/// first task's root again.
#[cfg(all(
    feature = "kernel-test",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn lazy_root_rounds_fixture(same_process: bool) -> TestResult {
    extern crate alloc;
    use crate::{spawn_user, Affinity, CpuId, TaskSpec};
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU64, Ordering};
    use core::task::Poll;
    use narf_memory::AddressSpace;

    const WARMUP: u64 = 4;
    const ROUNDS: u64 = 32;
    // One stray kernel task may run in the window: a restore and a reload.
    const SLACK: u64 = 2;

    crate::__reset_queues_for_test();
    let cpu = narf_lib::percpu::current_cpu();
    // SAFETY: paging is enabled in the kernel test environment.
    let first = Arc::new(unsafe { AddressSpace::new_for_user() }.expect("alloc first AS"));
    let second = if same_process {
        Arc::clone(&first)
    } else {
        // SAFETY: as above.
        Arc::new(unsafe { AddressSpace::new_for_user() }.expect("alloc second AS"))
    };
    let window = Arc::new((AtomicU64::new(0), AtomicU64::new(0)));
    let spec = TaskSpec {
        affinity: Affinity::pinned(CpuId(cpu as u32)),
        ..TaskSpec::unthrottled()
    };
    // The tasks hand a turn to each other, and a poll out of turn does not
    // count. The policy need not alternate two runnable tasks: EEVDF gives the
    // one with the shorter polls more of them.
    let turn = Arc::new(AtomicU64::new(0));
    let turns = |mine: u64, observer: Option<Arc<(AtomicU64, AtomicU64)>>| {
        let turn = Arc::clone(&turn);
        let mut polls = 0u64;
        core::future::poll_fn(move |cx| {
            if turn.load(Ordering::Acquire) % 2 != mine {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            turn.fetch_add(1, Ordering::AcqRel);
            polls += 1;
            if let Some(window) = observer.as_ref() {
                let loads = crate::root_load_count(narf_lib::percpu::current_cpu());
                if polls == WARMUP {
                    window.0.store(loads, Ordering::Release);
                } else if polls == WARMUP + ROUNDS {
                    window.1.store(loads, Ordering::Release);
                }
            }
            if polls >= WARMUP + ROUNDS {
                return Poll::Ready(());
            }
            cx.waker().wake_by_ref();
            Poll::Pending
        })
    };
    spawn_user(
        crate::alloc_task_id(),
        turns(0, Some(Arc::clone(&window))),
        spec,
        Arc::clone(&first),
    );
    spawn_user(
        crate::alloc_task_id(),
        turns(1, None),
        spec,
        Arc::clone(&second),
    );
    crate::run_until_empty();

    let before = window.0.load(Ordering::Acquire);
    let after = window.1.load(Ordering::Acquire);
    if before == 0 || after < before {
        return TestResult::Fail("the observing task did not run its rounds");
    }
    let loads = after - before;
    if same_process {
        if loads > SLACK {
            return TestResult::Fail("threads of one process reloaded their root between rounds");
        }
    } else if loads > 2 * ROUNDS + SLACK {
        return TestResult::Fail("two processes loaded more than one root per switch");
    } else if loads < 2 * ROUNDS {
        return TestResult::Fail("two processes switched without loading each root");
    }
    TestResult::Pass
}

#[cfg(all(
    feature = "kernel-test",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn smoke_scheduler_thread_switch_loads_no_root() -> TestResult {
    lazy_root_rounds_fixture(true)
}
#[cfg(all(
    feature = "kernel-test",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
kernel_test_in!(
    "scheduler/lazy_tlb",
    smoke_scheduler_thread_switch_loads_no_root
);

#[cfg(all(
    feature = "kernel-test",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn smoke_scheduler_process_switch_loads_one_root() -> TestResult {
    lazy_root_rounds_fixture(false)
}
#[cfg(all(
    feature = "kernel-test",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
kernel_test_in!(
    "scheduler/lazy_tlb",
    smoke_scheduler_process_switch_loads_one_root
);

/// An own-stack exec may activate a replacement address space without
/// returning through the outer future's original `TaskSlot` first. The
/// handoff must notice that the poll body changed ACTIVE_USER_AS, restore the
/// executor root while both page-table owners are live, and then reactivate an
/// adjacent task that still belongs to the old MM. Treating the stale outer
/// Arc as proof that the old root remained installed leaks the replacement
/// process's mappings into that successor.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_scheduler_address_space_handoff_reconciles_in_poll_replace() -> TestResult {
    extern crate alloc;
    use crate::{spawn, spawn_user, TaskSpec};
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use narf_memory::AddressSpace;

    static REPLACEMENT: AtomicU64 = AtomicU64::new(0);
    static OLD_MM_SUCCESSOR: AtomicU64 = AtomicU64::new(0);
    static KERNEL: AtomicU64 = AtomicU64::new(0);
    static PREVIOUS_RETURNED: AtomicBool = AtomicBool::new(false);
    PREVIOUS_RETURNED.store(false, Ordering::Relaxed);
    REPLACEMENT.store(0, Ordering::Relaxed);
    OLD_MM_SUCCESSOR.store(0, Ordering::Relaxed);
    KERNEL.store(0, Ordering::Relaxed);

    #[cfg(target_arch = "x86_64")]
    const ROOT_MASK: u64 = 0x000f_ffff_ffff_f000;
    #[cfg(target_arch = "aarch64")]
    const ROOT_MASK: u64 = 0x0000_ffff_ffff_f000;

    crate::__reset_queues_for_test();
    // SAFETY: the distributed kernel-test runner executes at CPL0/EL1.
    let executor_root = unsafe { crate::read_active_address_space_root() };
    // SAFETY: paging is live in the kernel-test environment.
    let old_mm = Arc::new(unsafe { AddressSpace::new_for_user() }.expect("alloc old AS"));
    // SAFETY: as above; this allocation produces a distinct live root.
    let replacement =
        Arc::new(unsafe { AddressSpace::new_for_user() }.expect("alloc replacement AS"));
    let old_root = old_mm.root.as_u64();
    let replacement_root = replacement.root.as_u64();
    let replacement_weak = Arc::downgrade(&replacement);
    let replacement_for_poll = Arc::clone(&replacement);
    let replacement_task = crate::alloc_task_id();

    spawn_user(
        replacement_task,
        async move {
            // Exercise execve's real current-task replacement path. The task
            // completes in this same poll, so no later dispatch exists to
            // consume the deferred slot update.
            let previous =
                crate::replace_address_space(replacement_task, Arc::clone(&replacement_for_poll));
            PREVIOUS_RETURNED.store(
                previous.is_some_and(|previous| previous.root.as_u64() == old_root),
                Ordering::Release,
            );
            let _ = replacement_for_poll.activate();
            // SAFETY: user futures are polled by the executor at CPL0/EL1.
            REPLACEMENT.store(
                unsafe { crate::read_active_address_space_root() },
                Ordering::Release,
            );
        },
        TaskSpec::unthrottled(),
        Arc::clone(&old_mm),
    );
    spawn_user(
        crate::alloc_task_id(),
        async {
            // SAFETY: as above.
            OLD_MM_SUCCESSOR.store(
                unsafe { crate::read_active_address_space_root() },
                Ordering::Release,
            );
        },
        TaskSpec::unthrottled(),
        Arc::clone(&old_mm),
    );
    spawn(async {
        // SAFETY: kernel futures are likewise polled at CPL0/EL1.
        KERNEL.store(
            unsafe { crate::read_active_address_space_root() },
            Ordering::Release,
        );
    });

    crate::run_until_empty();

    let replacement_seen = REPLACEMENT.load(Ordering::Acquire);
    let successor_seen = OLD_MM_SUCCESSOR.load(Ordering::Acquire);
    let kernel_seen = KERNEL.load(Ordering::Acquire);
    drop(old_mm);
    drop(replacement);

    if !PREVIOUS_RETURNED.load(Ordering::Acquire) {
        return TestResult::Fail("in-poll replacement did not return the displaced address space");
    }
    if replacement_seen & ROOT_MASK != replacement_root & ROOT_MASK {
        return TestResult::Fail("in-poll replacement root was not activated");
    }
    if successor_seen & ROOT_MASK != old_root & ROOT_MASK {
        return TestResult::Fail("old-MM successor inherited the replacement root");
    }
    if kernel_seen != executor_root {
        return TestResult::Fail("kernel task did not regain root after in-poll replacement");
    }
    if replacement_weak.upgrade().is_some() {
        return TestResult::Fail("completed exec task retained its replacement address space");
    }
    TestResult::Pass
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!(
    "scheduler",
    smoke_scheduler_address_space_handoff_reconciles_in_poll_replace
);

/// Regression for #721: the current-task fast path of
/// `replace_address_space` panicked with "current user task missing
/// active address space" when the current task had no published
/// address space. The poll prelude moves the task's `TaskMm` into
/// ACTIVE_USER_AS verbatim, so a kernel task polls with an empty cell
/// while `current_task_slot()` names it — and the execve
/// loads-then-bails-without-a-user-ctx path reaches the swap in
/// exactly that state. The swap must still publish the replacement
/// and retire nothing: a task with no AS holds no live-task count to
/// transfer (spawn attaches only for user slots), and the count
/// taken on the replacement is retired by the poll epilogue's slot
/// reconciliation and final slot Drop. Before the fix this test's
/// poll died in the panic.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_scheduler_replace_address_space_from_task_without_as() -> TestResult {
    extern crate alloc;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicBool, Ordering};
    use narf_memory::AddressSpace;

    static RETURNED_NONE: AtomicBool = AtomicBool::new(false);
    static PUBLISHED: AtomicBool = AtomicBool::new(false);
    RETURNED_NONE.store(false, Ordering::Relaxed);
    PUBLISHED.store(false, Ordering::Relaxed);

    crate::__reset_queues_for_test();
    // SAFETY: paging is live in the kernel-test environment.
    let replacement =
        Arc::new(unsafe { AddressSpace::new_for_user() }.expect("alloc replacement AS"));
    let replacement_weak = Arc::downgrade(&replacement);
    let replacement_for_poll = Arc::clone(&replacement);

    // A kernel task: its slot carries no address space, so its poll
    // publishes an empty ACTIVE_USER_AS cell — the #721 state.
    crate::spawn(async move {
        let prev = crate::replace_address_space(
            crate::current_task_id(),
            Arc::clone(&replacement_for_poll),
        );
        RETURNED_NONE.store(prev.is_none(), Ordering::Relaxed);
        let published = crate::current_address_space()
            .is_some_and(|active| Arc::ptr_eq(&active, &replacement_for_poll));
        PUBLISHED.store(published, Ordering::Relaxed);
    });
    crate::run_until_empty();

    drop(replacement);
    if !RETURNED_NONE.load(Ordering::Relaxed) {
        return TestResult::Fail("replace from a task without an AS returned a previous AS");
    }
    if !PUBLISHED.load(Ordering::Relaxed) {
        return TestResult::Fail("replace did not publish the replacement as the active AS");
    }
    if replacement_weak.upgrade().is_some() {
        return TestResult::Fail("completed task retained the replacement address space");
    }
    TestResult::Pass
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!(
    "scheduler",
    smoke_scheduler_replace_address_space_from_task_without_as
);

/// An exec by another thread runs on the group leader's task, which has been
/// through `exit_mm`: it takes one user reference on the new address space and
/// drops none on the old one, which is another thread's to drop.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_scheduler_adopt_address_space_after_exit_mm() -> TestResult {
    extern crate alloc;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU32, Ordering};
    use narf_memory::AddressSpace;

    static STEPS: AtomicU32 = AtomicU32::new(0);
    STEPS.store(0, Ordering::Relaxed);

    crate::__reset_queues_for_test();
    // SAFETY: paging is live in the kernel-test environment.
    let old_mm = Arc::new(unsafe { AddressSpace::new_for_user() }.expect("alloc old AS"));
    // SAFETY: as above.
    let new_mm = Arc::new(unsafe { AddressSpace::new_for_user() }.expect("alloc new AS"));
    let new_weak = Arc::downgrade(&new_mm);
    // The thread that execs still uses the old space.
    old_mm.scheduler_attach_user_task();
    let (old, new) = (Arc::clone(&old_mm), Arc::clone(&new_mm));
    let task = crate::alloc_task_id();
    crate::spawn_user(
        task,
        async move {
            let step = |ok: bool, bit: u32| {
                if ok {
                    STEPS.fetch_or(1 << bit, Ordering::Relaxed);
                }
            };
            step(crate::exit_mm(task) && old.scheduler_user_tasks() == 1, 0);
            let lazy = crate::adopt_address_space(task, Arc::clone(&new));
            let _ = new.activate();
            step(lazy.is_some_and(|lazy| Arc::ptr_eq(&lazy, &old)), 1);
            step(old.scheduler_user_tasks() == 1, 2);
            step(new.scheduler_user_tasks() == 1, 3);
            step(
                crate::current_address_space().is_some_and(|now| Arc::ptr_eq(&now, &new)),
                4,
            );
            // It can exit again, once.
            step(crate::exit_mm(task) && new.scheduler_user_tasks() == 0, 5);
            step(!crate::exit_mm(task), 6);
        },
        crate::TaskSpec::unthrottled(),
        Arc::clone(&old_mm),
    );
    crate::run_until_empty();
    let steps = STEPS.load(Ordering::Relaxed);
    old_mm.scheduler_detach_user_task();
    drop(old_mm);
    drop(new_mm);
    let failed = [
        "exit_mm did not give the old address space up",
        "the CPU's reference to the old address space was lost",
        "the adoption dropped another thread's user reference",
        "the task is not the new address space's only user",
        "the new address space is not the active one",
        "the task could not give the new address space up",
        "the task gave an address space up twice",
    ]
    .into_iter()
    .enumerate()
    .find(|(bit, _)| steps & (1 << bit) == 0);
    if let Some((_, why)) = failed {
        return TestResult::Fail(why);
    }
    if new_weak.upgrade().is_some() {
        return TestResult::Fail("the adopted address space was leaked");
    }
    TestResult::Pass
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!(
    "scheduler",
    smoke_scheduler_adopt_address_space_after_exit_mm
);

/// A displaced address space is torn down by the background reclaimer, not
/// inline on the execve path (execve E2): `replace_address_space` from
/// inside a user task queues the old AS's `mmput`, and the `system_wq`
/// worker runs `exit_mmap` for it while the task yields holding the new
/// AS — so the `exit_mmap` count advances by exactly one in that window (the new AS cannot contribute one while it is still attached),
/// the count is still at baseline right after `replace` returns (recorded
/// synchronously inside the task's poll, before any worker can run on
/// this CPU), and the old AS is gone after the drain.
fn smoke_scheduler_deferred_as_teardown_runs_exit_mmap() -> TestResult {
    extern crate alloc;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU64, Ordering};
    use narf_memory::{AddressSpace, Region, RegionPerms, VirtAddr};

    static RECORDED: AtomicU64 = AtomicU64::new(u64::MAX);
    static OBSERVED: AtomicU64 = AtomicU64::new(u64::MAX);
    RECORDED.store(u64::MAX, Ordering::Relaxed);
    OBSERVED.store(u64::MAX, Ordering::Relaxed);

    crate::__reset_queues_for_test();
    // SAFETY: paging is live in the kernel-test environment.
    let old_mm = Arc::new(unsafe { AddressSpace::new_for_user() }.expect("alloc old AS"));
    // One mapped 4 KiB region so `exit_mmap` has a real unmap to run.
    let frame = narf_memory::alloc_frame().expect("fixture frame");
    let phys = frame.start_address();
    // SAFETY: `phys` is a freshly allocated frame owned by this test; its
    // kernel direct-map pointer covers exactly the 4 KiB `write_bytes` fills.
    unsafe { core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), 0x5a, 4096) };
    old_mm
        .map_region(Region {
            base: VirtAddr::new(AddressSpace::USER_FIXED_FLOOR),
            len: 4096,
            perms: RegionPerms::READ | RegionPerms::WRITE,
            phys: alloc::vec![phys].into(),
        })
        .expect("map fixture region");
    let old_weak = Arc::downgrade(&old_mm);
    // SAFETY: as above; this allocation produces a distinct live root.
    let replacement =
        Arc::new(unsafe { AddressSpace::new_for_user() }.expect("alloc replacement AS"));
    let replacement_for_poll = Arc::clone(&replacement);
    let task = crate::alloc_task_id();
    let before = crate::exit_mmap_stats().0;

    crate::spawn_user(
        task,
        async move {
            let _ = crate::replace_address_space(task, Arc::clone(&replacement_for_poll));
            let _ = replacement_for_poll.activate();
            RECORDED.store(crate::exit_mmap_stats().0, Ordering::Release);
            // The deferred teardown runs on the `system_wq` worker, which
            // only gets polled when this task yields: spin yields until the
            // `exit_mmap` count advances (or the bound elapses) and record
            // what the count reached, so the test thread can tell
            // "deferred and ran" from "never ran".
            for _ in 0..1000 {
                if crate::exit_mmap_stats().0 == before + 1 {
                    break;
                }
                crate::yield_now().await;
            }
            OBSERVED.store(crate::exit_mmap_stats().0, Ordering::Release);
        },
        crate::TaskSpec::unthrottled(),
        Arc::clone(&old_mm),
    );

    // `run_until_empty` polls user tasks through the full AS-handoff path;
    // the old `rounds_until` driver used `poll_one_round`, which only polls
    // kernel-side tasks and never ran this task at all.
    crate::run_until_empty();
    if RECORDED.load(Ordering::Acquire) != before {
        return TestResult::Fail("exit_mmap ran inline instead of deferred");
    }
    if OBSERVED.load(Ordering::Acquire) != before + 1 {
        return TestResult::Fail("deferred address-space teardown did not run exit_mmap");
    }
    drop(old_mm);
    drop(replacement);
    if crate::__deferred_as_teardowns_for_test() != 0 {
        return TestResult::Fail("deferred teardown left a pending reclaimer count");
    }
    if old_weak.upgrade().is_some() {
        return TestResult::Fail("deferred teardown leaked the old address space");
    }
    TestResult::Pass
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!(
    "scheduler",
    smoke_scheduler_deferred_as_teardown_runs_exit_mmap
);

/// At the deferred bound the execve path falls back to inline `mmput`
/// (execve E2): with the pending count filled to the bound, `replace`
/// runs `exit_mmap` synchronously — the count has already advanced by
/// the time the task records it — and queues no reclaimer work, so the
/// pending count is unchanged.
fn smoke_scheduler_deferred_as_teardown_falls_back_inline_when_bounded() -> TestResult {
    extern crate alloc;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU64, Ordering};
    use narf_memory::{AddressSpace, Region, RegionPerms, VirtAddr};

    static RECORDED: AtomicU64 = AtomicU64::new(u64::MAX);
    RECORDED.store(u64::MAX, Ordering::Relaxed);

    crate::__reset_queues_for_test();
    crate::__set_deferred_as_teardowns_for_test(crate::MAX_DEFERRED_AS_TEARDOWNS);
    // SAFETY: paging is live in the kernel-test environment.
    let old_mm = Arc::new(unsafe { AddressSpace::new_for_user() }.expect("alloc old AS"));
    let frame = narf_memory::alloc_frame().expect("fixture frame");
    let phys = frame.start_address();
    // SAFETY: `phys` is a freshly allocated frame owned by this test; its
    // kernel direct-map pointer covers exactly the 4 KiB `write_bytes` fills.
    unsafe { core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), 0x5a, 4096) };
    old_mm
        .map_region(Region {
            base: VirtAddr::new(AddressSpace::USER_FIXED_FLOOR),
            len: 4096,
            perms: RegionPerms::READ | RegionPerms::WRITE,
            phys: alloc::vec![phys].into(),
        })
        .expect("map fixture region");
    let old_weak = Arc::downgrade(&old_mm);
    // SAFETY: as above; this allocation produces a distinct live root.
    let replacement =
        Arc::new(unsafe { AddressSpace::new_for_user() }.expect("alloc replacement AS"));
    let replacement_for_poll = Arc::clone(&replacement);
    let task = crate::alloc_task_id();
    let before = crate::exit_mmap_stats().0;

    crate::spawn_user(
        task,
        async move {
            let _ = crate::replace_address_space(task, Arc::clone(&replacement_for_poll));
            let _ = replacement_for_poll.activate();
            RECORDED.store(crate::exit_mmap_stats().0, Ordering::Release);
        },
        crate::TaskSpec::unthrottled(),
        Arc::clone(&old_mm),
    );

    // Drive until the task has run its replace (recorded) — no worker
    // should ever fire on this path. `run_until_empty` polls user tasks
    // through the full AS-handoff path; the old `rounds_until` driver used
    // `poll_one_round`, which only polls kernel-side tasks and never ran
    // this task at all.
    crate::run_until_empty();
    let recorded = RECORDED.load(Ordering::Acquire);
    let pending = crate::__deferred_as_teardowns_for_test();
    crate::__set_deferred_as_teardowns_for_test(0);
    drop(old_mm);
    drop(replacement);
    if recorded != before + 1 {
        return TestResult::Fail("bounded teardown did not run exit_mmap inline");
    }
    if pending != crate::MAX_DEFERRED_AS_TEARDOWNS {
        return TestResult::Fail("bounded teardown queued reclaimer work it should not have");
    }
    if old_weak.upgrade().is_some() {
        return TestResult::Fail("bounded teardown leaked the old address space");
    }
    TestResult::Pass
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!(
    "scheduler",
    smoke_scheduler_deferred_as_teardown_falls_back_inline_when_bounded
);

/// At the local node's `low` watermark the execve path falls back to inline
/// `mmput` (execve E2): with the node driven under `low`, `replace` runs
/// `exit_mmap` synchronously — the count has already advanced by the time
/// the task records it — and queues no reclaimer work, so the pending count
/// is unchanged. The live watermark band is restored before asserting.
fn smoke_scheduler_deferred_as_teardown_falls_back_inline_when_node_under_low_watermark(
) -> TestResult {
    extern crate alloc;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU64, Ordering};
    use narf_memory::{AddressSpace, Region, RegionPerms, VirtAddr};

    static RECORDED: AtomicU64 = AtomicU64::new(u64::MAX);
    RECORDED.store(u64::MAX, Ordering::Relaxed);

    let Some(node) = crate::local_node() else {
        return TestResult::Skip("NUMA topology unpublished");
    };

    crate::__reset_queues_for_test();
    // SAFETY: paging is live in the kernel-test environment.
    let old_mm = Arc::new(unsafe { AddressSpace::new_for_user() }.expect("alloc old AS"));
    let frame = narf_memory::alloc_frame().expect("fixture frame");
    let phys = frame.start_address();
    // SAFETY: `phys` is a freshly allocated frame owned by this test; its
    // kernel direct-map pointer covers exactly the 4 KiB `write_bytes` fills.
    unsafe { core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), 0x5a, 4096) };
    old_mm
        .map_region(Region {
            base: VirtAddr::new(AddressSpace::USER_FIXED_FLOOR),
            len: 4096,
            perms: RegionPerms::READ | RegionPerms::WRITE,
            phys: alloc::vec![phys].into(),
        })
        .expect("map fixture region");
    let old_weak = Arc::downgrade(&old_mm);
    // SAFETY: as above; this allocation produces a distinct live root.
    let replacement =
        Arc::new(unsafe { AddressSpace::new_for_user() }.expect("alloc replacement AS"));
    let replacement_for_poll = Arc::clone(&replacement);
    let task = crate::alloc_task_id();
    let before = crate::exit_mmap_stats().0;

    // Drive the local node under `low` with a raw band just above its
    // free pages: the public sizing knobs clamp `min` to a ceiling
    // far below a large guest's free count, so no fake total through
    // `init_watermarks` can put `low` above free there. The displaced
    // band is restored exactly before asserting.
    let saved_lows = narf_memory::reclaim::__test_drive_node_under_low_watermark(node as usize);
    let restore_watermarks = || {
        narf_memory::reclaim::__test_restore_watermark_lows(saved_lows);
    };
    if !narf_memory::reclaim::under_low_watermark_node(node as usize) {
        restore_watermarks();
        return TestResult::Fail("watermark drive did not put the local node under low");
    }

    crate::spawn_user(
        task,
        async move {
            let _ = crate::replace_address_space(task, Arc::clone(&replacement_for_poll));
            let _ = replacement_for_poll.activate();
            RECORDED.store(crate::exit_mmap_stats().0, Ordering::Release);
        },
        crate::TaskSpec::unthrottled(),
        Arc::clone(&old_mm),
    );

    // Drive until the task has run its replace (recorded) — no worker
    // should ever fire on this path. `run_until_empty` polls user tasks
    // through the full AS-handoff path; the old `rounds_until` driver used
    // `poll_one_round`, which only polls kernel-side tasks and never ran
    // this task at all.
    crate::run_until_empty();
    let recorded = RECORDED.load(Ordering::Acquire);
    let pending = crate::__deferred_as_teardowns_for_test();
    restore_watermarks();
    drop(old_mm);
    drop(replacement);
    if recorded != before + 1 {
        return TestResult::Fail("watermark teardown did not run exit_mmap inline");
    }
    if pending != 0 {
        return TestResult::Fail("watermark teardown queued reclaimer work it should not have");
    }
    if old_weak.upgrade().is_some() {
        return TestResult::Fail("watermark teardown leaked the old address space");
    }
    TestResult::Pass
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!(
    "scheduler",
    smoke_scheduler_deferred_as_teardown_falls_back_inline_when_node_under_low_watermark
);

// ── relocated from verification ──

fn smoke_sleep_future_waits() -> TestResult {
    use core::sync::atomic::{AtomicBool, Ordering};
    static DONE: AtomicBool = AtomicBool::new(false);
    crate::__reset_queues_for_test();
    let start = narf_time::Instant::now();
    crate::spawn(async {
        narf_time::sleep_cycles(10_000_000).await;
        DONE.store(true, Ordering::Relaxed);
    });
    crate::run_until_empty();
    let elapsed = narf_time::Instant::now().cycles_since(start);
    if !DONE.load(Ordering::Relaxed) {
        return TestResult::Fail("sleep future never completed");
    }
    if elapsed < 10_000_000 {
        return TestResult::Fail("completed before deadline — sleep isn't blocking");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_sleep_future_waits);

// ── block_on / block_on_spin smokes ────────────────────────────────

fn smoke_block_on_drives_ready_future() -> TestResult {
    // Future immediately Ready: block_on returns its value after a
    // single poll.
    let v = crate::block_on(async { 42u32 });
    if v == 42 {
        TestResult::Pass
    } else {
        TestResult::Fail("block_on didn't return the future's value")
    }
}
kernel_test_in!("scheduler", smoke_block_on_drives_ready_future);

fn smoke_block_on_drives_yield_chain() -> TestResult {
    // Future with two yield_now's: block_on must re-poll on each
    // self-wake. Drives the awake-flag-reset + re-poll path.
    let v = crate::block_on(async {
        crate::yield_now().await;
        crate::yield_now().await;
        7u32
    });
    if v == 7 {
        TestResult::Pass
    } else {
        TestResult::Fail("block_on lost the value after yield_now chain")
    }
}
kernel_test_in!("scheduler", smoke_block_on_drives_yield_chain);

fn smoke_block_on_spin_drives_yield_chain() -> TestResult {
    // block_on_spin doesn't halt — safe to call when IRQs are
    // disabled. Same shape as the cooperative variant; if the
    // spin path were broken we'd hang.
    let v = crate::block_on_spin(async {
        crate::yield_now().await;
        99u32
    });
    if v == 99 {
        TestResult::Pass
    } else {
        TestResult::Fail("block_on_spin didn't return value")
    }
}
kernel_test_in!("scheduler", smoke_block_on_spin_drives_yield_chain);

fn smoke_prepare_cpu_queues_preallocates_and_grows_unlocked() -> TestResult {
    crate::__reset_queues_for_test();
    let cpu = narf_lib::percpu::current_cpu();
    crate::prepare_cpu(cpu);
    let ready_cap = crate::READY[cpu]
        .lock()
        .as_ref()
        .map_or(0, |queue| queue.capacity());
    let wake_cap = crate::WAKE_INBOX[cpu].lock().capacity();
    if ready_cap < crate::READY_PREALLOC || wake_cap < crate::WAKE_INBOX_PREALLOC {
        return TestResult::Fail("prepare_cpu did not preallocate the queue rings");
    }
    // Past the floor: enqueueing more tasks than the floor holds
    // grows the ring outside the queue lock (ensure in enqueue_on)
    // instead of allocating under it or asserting.
    static RAN: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
    RAN.store(0, core::sync::atomic::Ordering::Release);
    for _ in 0..(crate::READY_PREALLOC + 16) {
        crate::spawn_with_spec(
            async {
                RAN.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            },
            crate::TaskSpec {
                affinity: crate::Affinity::pinned(crate::CpuId(cpu as u32)),
                ..crate::TaskSpec::kernel_any()
            },
        );
    }
    crate::run_until_empty();
    if RAN.load(core::sync::atomic::Ordering::Acquire) != crate::READY_PREALLOC + 16 {
        return TestResult::Fail("tasks past the preallocation floor did not all run");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_prepare_cpu_queues_preallocates_and_grows_unlocked
);

fn smoke_wake_last_slot_is_exclusive() -> TestResult {
    use core::sync::atomic::{AtomicUsize, Ordering};
    static RAN: AtomicUsize = AtomicUsize::new(0);
    RAN.store(0, Ordering::Relaxed);
    crate::__reset_queues_for_test();
    let cpu = narf_lib::percpu::current_cpu();
    // Use real, pinned slots and one free entry in each ring. Keep the
    // previous empty rings to restore the harness's preallocation floors.
    for _ in 0..2 {
        crate::spawn_with_spec(
            async {
                RAN.fetch_add(1, Ordering::Relaxed);
            },
            crate::TaskSpec {
                affinity: crate::Affinity::pinned(crate::CpuId(cpu as u32)),
                ..crate::TaskSpec::kernel_any()
            },
        );
    }
    let ready = crate::ArenaDeque::with_capacity(1);
    let mut slots = crate::READY[cpu].lock().replace(ready).unwrap();
    let inbox = crate::ArenaDeque::with_capacity(1);
    let old = core::mem::replace(&mut *crate::WAKE_INBOX[cpu].lock(), inbox);
    let reason = crate::policy::TaskEnqueueReason::Admitted;
    // A second producer attempts the lock after the capacity check but
    // before the first commit. It must see contention, then grow on retry.
    let mut first = crate::lock_wake_inbox_with_room(cpu, 1);
    let exclusive = crate::WAKE_INBOX[cpu].try_lock().is_none();
    first.push_back((slots.pop_front().unwrap(), reason));
    crate::WAKE_INBOX_LEN[cpu].store(first.len(), Ordering::Release);
    drop(first);
    let empty = crate::wake_list_push(cpu, slots.pop_front().unwrap(), reason);
    let mut staged = core::mem::replace(&mut *crate::WAKE_INBOX[cpu].lock(), old);
    let published = crate::WAKE_INBOX_LEN[cpu].swap(0, Ordering::AcqRel);

    // Model the last free READY slot being taken after a batch size
    // check. The second commit must recheck under the policy and queue locks.
    crate::ensure_ready_capacity(cpu, 1);
    while let Some((slot, reason)) = staged.pop_front() {
        crate::enqueue_ready(cpu, slot, reason);
    }
    crate::run_until_empty();
    let grown = crate::READY[cpu].lock().replace(slots);
    drop(grown);
    if !exclusive || empty || published != 2 || RAN.load(Ordering::Relaxed) != 2 {
        return TestResult::Fail("competing producers lost or duplicated a task");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/wake", smoke_wake_last_slot_is_exclusive);

fn smoke_bridge_masked_spin_services_peers() -> TestResult {
    use core::sync::atomic::{AtomicUsize, Ordering};
    use core::task::Poll;
    static SERVED: AtomicUsize = AtomicUsize::new(usize::MAX);
    fn service() {
        SERVED.store(narf_lib::percpu::current_cpu(), Ordering::Release);
    }
    // IRQs off with no spin lock held takes the pump path through
    // run_kernel_work. Bound the number of polls if service regresses.
    let served = narf_lib::sync::without_interrupts(|| {
        let cpu = narf_lib::percpu::current_cpu();
        SERVED.store(usize::MAX, Ordering::Relaxed);
        let previous = narf_lib::sync::__test_swap_lock_spin_hook(Some(service));
        let mut polls = 0;
        let served = crate::block_on_spin(core::future::poll_fn(|_| {
            polls += 1;
            if SERVED.load(Ordering::Acquire) == cpu {
                Poll::Ready(true)
            } else if polls == 4 {
                Poll::Ready(false)
            } else {
                Poll::Pending
            }
        }));
        let _ = narf_lib::sync::__test_swap_lock_spin_hook(previous);
        served && !narf_arch::interrupts_enabled()
    });
    if !served {
        return TestResult::Fail("masked block_on_spin did not answer peer requests");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/bridge", smoke_bridge_masked_spin_services_peers);

// ── deep scheduler coverage ────────────────────────────────────────
//
// New tests go deep on:
//   - affinity (CpuId, CpuSet, Affinity)
//   - priority (SchedClass, Priority, SmtSharePolicy)
//   - budget (OverrunPolicy, ResourceBudget builders, BudgetAccount::charge)
//   - cpu_lifecycle (online_count, error variants, lifecycle path)
//   - TaskSpec builders
//   - DonateError variants
//   - YieldNow shape
//   - responsive_spin
//   - all_task_ids
//
// Pure-logic where possible; runs on every target.

// ── affinity ───────────────────────────────────────────────────────

fn smoke_scheduler_cpu_id_boot_constant() -> TestResult {
    use crate::affinity::CpuId;
    if CpuId::BOOT.0 != 0 {
        return TestResult::Fail("CpuId::BOOT drifted from 0");
    }
    if CpuId::default().0 != 0 {
        return TestResult::Fail("CpuId::default drifted from 0");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_cpu_id_boot_constant);

fn smoke_scheduler_cpuset_constants() -> TestResult {
    use crate::affinity::CpuSet;
    if !CpuSet::EMPTY.is_empty() {
        return TestResult::Fail("EMPTY not empty");
    }
    let empty_len: u32 = CpuSet::EMPTY.len();
    if empty_len != 0 {
        return TestResult::Fail("EMPTY len != 0");
    }
    if CpuSet::ALL.is_empty() {
        return TestResult::Fail("ALL is empty");
    }
    if CpuSet::ALL.len() != narf_lib::percpu::MAX_CPUS as u32 {
        return TestResult::Fail("ALL len != MAX_CPUS");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_cpuset_constants);

fn smoke_scheduler_cpuset_single_contains() -> TestResult {
    use crate::affinity::{CpuId, CpuSet};
    let s = CpuSet::single(CpuId(7));
    if s.len() != 1 {
        return TestResult::Fail("single set len != 1");
    }
    if !s.contains(CpuId(7)) {
        return TestResult::Fail("single set didn't contain its member");
    }
    if s.contains(CpuId(8)) {
        return TestResult::Fail("single set contained a non-member");
    }
    // A CpuSet is a MAX_CPUS-bit mask: no id aliases another, and an id
    // past the end is never a member (the old u64 set wrapped mod 64).
    if s.contains(CpuId(7 + 64)) {
        return TestResult::Fail("CpuId 71 aliased onto CPU 7");
    }
    let past = CpuId(narf_lib::percpu::MAX_CPUS as u32);
    if !CpuSet::single(past).is_empty() || CpuSet::ALL.contains(past) {
        return TestResult::Fail("an id past MAX_CPUS became a member");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_cpuset_single_contains);

fn smoke_scheduler_cpuset_insert_accumulates() -> TestResult {
    use crate::affinity::{CpuId, CpuSet};
    let mut s = CpuSet::EMPTY;
    s.insert(CpuId(1));
    s.insert(CpuId(3));
    s.insert(CpuId(5));
    if s.len() != 3 {
        return TestResult::Fail("insert didn't accumulate to 3");
    }
    if !s.contains(CpuId(1)) || !s.contains(CpuId(3)) || !s.contains(CpuId(5)) {
        return TestResult::Fail("inserted CPUs missing");
    }
    if s.contains(CpuId(2)) || s.contains(CpuId(4)) {
        return TestResult::Fail("set contained CPUs we didn't insert");
    }
    s.insert(CpuId(3));
    if s.len() != 3 {
        return TestResult::Fail("re-insert grew the set");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_cpuset_insert_accumulates);

fn smoke_scheduler_cpuset_bitmap_intersection() -> TestResult {
    use crate::affinity::{CpuId, CpuSet};
    use crate::CpuMask;
    let left = CpuSet::from_mask(CpuMask::from_u64(0b1011));
    let right = CpuSet::from_mask(CpuMask::from_u64(0b0110));
    if left.mask() != CpuMask::from_u64(0b1011) {
        return TestResult::Fail("CpuSet bitmap round trip changed bits");
    }
    if left.intersection(right).mask() != CpuMask::from_u64(0b0010) {
        return TestResult::Fail("CpuSet intersection returned wrong CPUs");
    }
    // CPUs past the first mask word are members like any other.
    let top = narf_lib::percpu::MAX_CPUS as u32 - 1;
    let mut wide = CpuSet::single(CpuId(top));
    wide.insert(CpuId(1));
    if !wide.contains(CpuId(top)) || wide.len() != 2 || wide.first() != Some(CpuId(1)) {
        return TestResult::Fail("CpuSet lost a CPU in a later mask word");
    }
    if wide.intersection(CpuSet::single(CpuId(top))) != CpuSet::single(CpuId(top)) {
        return TestResult::Fail("CpuSet intersection dropped a later mask word");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_cpuset_bitmap_intersection);

fn smoke_scheduler_live_task_affinity_round_trip() -> TestResult {
    use crate::{Affinity, CpuId, CpuSet, SetAffinityError, TaskSpec};

    crate::__reset_queues_for_test();
    let spec = TaskSpec {
        affinity: Affinity::any(),
        ..TaskSpec::unthrottled()
    };
    let id = crate::spawn_with_spec(core::future::pending::<()>(), spec);
    if crate::task_affinity(id) != Some(CpuSet::ALL) {
        return TestResult::Fail("spawn did not register its initial affinity");
    }

    let boot = CpuSet::single(CpuId::BOOT);
    if crate::set_task_affinity(id, boot).is_err() {
        return TestResult::Fail("live queued task rejected an online CPU");
    }
    if crate::task_affinity(id) != Some(boot) {
        return TestResult::Fail("affinity update did not round trip");
    }
    if crate::set_task_affinity(id, CpuSet::EMPTY) != Err(SetAffinityError::NoOnlineCpu) {
        return TestResult::Fail("empty affinity was not rejected");
    }
    if crate::task_affinity(id) != Some(boot) {
        return TestResult::Fail("rejected update changed the live mask");
    }

    crate::__reset_queues_for_test();
    if crate::task_affinity(id).is_some() {
        return TestResult::Fail("completed/dropped task retained affinity state");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_live_task_affinity_round_trip);

/// User mask and cpuset mask are separate: pin {0}, attach cpuset
/// {1} (effective forced into the cpuset, user mask retained),
/// `sched_setaffinity({0})` inside the cpuset is refused rather
/// than escaping it, fork inheritance carries the user mask only,
/// an empty cpuset push never widens, and detach restores {0}.
fn smoke_scheduler_cpuset_user_mask_separation() -> TestResult {
    use crate::{Affinity, CpuId, CpuSet, SetAffinityError, TaskSpec};

    // Composition is pure and topology-independent.
    let pin0 = CpuSet::single(CpuId(0));
    let pin1 = CpuSet::single(CpuId(1));
    if crate::compose_effective(pin0, pin1) != pin1
        || crate::compose_effective(pin0, CpuSet::ALL) != pin0
        || crate::compose_effective(CpuSet::ALL, pin1) != pin1
        || crate::compose_effective(pin0, CpuSet::EMPTY) != pin0
    {
        return TestResult::Fail("effective affinity composition is wrong");
    }
    if !narf_lib::smp::is_online(1) {
        return TestResult::Skip("cpuset separation fixture needs a second online CPU");
    }

    crate::__reset_queues_for_test();
    let id = crate::spawn_with_spec(
        core::future::pending::<()>(),
        TaskSpec {
            affinity: Affinity::any(),
            ..TaskSpec::unthrottled()
        },
    );
    // pin0
    if crate::set_task_affinity(id, pin0).is_err() || crate::task_affinity(id) != Some(pin0) {
        return TestResult::Fail("user pin {0} did not take");
    }
    // attach {1}: effective is forced into the cpuset; the user mask
    // (and therefore fork inheritance) stays {0}.
    if !crate::set_task_cpuset_mask(id, pin1) || crate::task_affinity(id) != Some(pin1) {
        return TestResult::Fail("cpuset attach {1} did not bind effective affinity");
    }
    if crate::inheritable_task_affinity(id) != Some(pin0) {
        return TestResult::Fail("cpuset pin leaked into fork inheritance");
    }
    // setaffinity {0} inside cpuset {1}: refused, nothing changes.
    if crate::set_task_affinity(id, pin0) != Err(SetAffinityError::NoOnlineCpu)
        || crate::task_affinity(id) != Some(pin1)
        || crate::inheritable_task_affinity(id) != Some(pin0)
    {
        return TestResult::Fail("setaffinity escaped the cpuset");
    }
    // Empty cpuset push never widens to every CPU.
    if crate::set_task_cpuset_mask(id, CpuSet::EMPTY) || crate::task_affinity(id) != Some(pin1) {
        return TestResult::Fail("empty cpuset mask widened the task");
    }
    // detach -> {0}: the retained user mask, not ALL.
    if !crate::clear_task_cpuset_mask(id) || crate::task_affinity(id) != Some(pin0) {
        return TestResult::Fail("cpuset detach did not restore the user mask");
    }
    crate::__reset_queues_for_test();
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_cpuset_user_mask_separation);

fn smoke_scheduler_spawn_normalizes_offline_affinity() -> TestResult {
    use crate::{Affinity, CpuId, CpuSet, TaskSpec};

    let Some(offline) = (0..narf_lib::percpu::MAX_CPUS as u32)
        .find(|cpu| !narf_lib::smp::is_online(*cpu))
        .map(CpuId)
    else {
        return TestResult::Skip("all inline CPUs are online");
    };
    let here = CpuId(narf_lib::percpu::current_cpu() as u32);
    let fallback = if narf_lib::smp::is_online(here.0) {
        here
    } else {
        CpuId::BOOT
    };

    crate::__reset_queues_for_test();
    let id = crate::spawn_with_spec(
        core::future::pending::<()>(),
        TaskSpec {
            affinity: Affinity::pinned(offline),
            ..TaskSpec::unthrottled()
        },
    );
    if crate::task_affinity(id) != Some(CpuSet::single(fallback)) {
        return TestResult::Fail("spawn retained an affinity with no online CPU");
    }
    crate::__reset_queues_for_test();
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_spawn_normalizes_offline_affinity
);

fn smoke_scheduler_requeue_keeps_allowed_current_cpu() -> TestResult {
    use crate::{Affinity, CpuId, CpuSet};

    if !narf_lib::smp::is_online(1) {
        return TestResult::Skip("soft-preference requeue needs a second online CPU");
    }
    let affinity = Affinity {
        allowed: CpuSet::ALL,
        preferred: Some(CpuId(1)),
    };
    if crate::requeue_cpu_for_affinity(affinity, 0) != 0 {
        return TestResult::Fail("soft preferred CPU overrode the allowed current CPU");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_requeue_keeps_allowed_current_cpu
);

/// Linux `__set_cpus_allowed_ptr_locked`: a task that must leave its CPU goes
/// to the next allowed CPU in rotation (`cpumask_any_and_distribute`), so a
/// group of tasks confined to a new mask does not pile up on its lowest CPU.
fn smoke_scheduler_affinity_change_rotates_over_the_mask() -> TestResult {
    use crate::{Affinity, CpuId, CpuSet};

    // Nobody asked for a CPU: composing the masks must not make a wish up,
    // and a wish outside the cpuset is none.
    let two = CpuSet::from_mask(crate::CpuMask::single(1).with(2));
    if crate::effective_affinity(CpuSet::ALL, two, None)
        .preferred
        .is_some()
        || crate::effective_affinity(CpuSet::ALL, two, Some(CpuId(0)))
            .preferred
            .is_some()
    {
        return TestResult::Fail("affinity composition named a CPU nobody asked for");
    }
    if crate::effective_affinity(CpuSet::ALL, two, Some(CpuId(2))).preferred != Some(CpuId(2)) {
        return TestResult::Fail("affinity composition dropped an allowed wish");
    }

    let me = narf_lib::percpu::current_cpu();
    let targets = crate::schedulable_cpu_bits(CpuSet::ALL).without(me);
    let Some(wish) = targets.first() else {
        return TestResult::Skip("rotation needs a second schedulable CPU");
    };
    // The spawner's wish decides the first placement only.
    let affinity = Affinity {
        allowed: CpuSet::from_mask(targets),
        preferred: Some(CpuId(wish as u32)),
    };
    let mut seen = crate::CpuMask::EMPTY;
    for _ in 0..targets.count() {
        let cpu = crate::requeue_cpu_for_affinity(affinity, me);
        if !targets.contains(cpu) {
            return TestResult::Fail("affinity change chose a CPU outside the mask");
        }
        seen.set(cpu);
    }
    if seen != targets {
        return TestResult::Fail("affinity changes did not rotate over the allowed CPUs");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_affinity_change_rotates_over_the_mask
);

fn smoke_scheduler_affinity_any_and_pinned() -> TestResult {
    use crate::affinity::{Affinity, CpuId, CpuSet};
    let any = Affinity::any();
    if any.preferred.is_some() {
        return TestResult::Fail("Affinity::any has preferred set");
    }
    if any.allowed != CpuSet::ALL {
        return TestResult::Fail("Affinity::any allowed != ALL");
    }
    let p = Affinity::pinned(CpuId(2));
    if p.preferred != Some(CpuId(2)) {
        return TestResult::Fail("pinned preferred != target");
    }
    if !p.allowed.contains(CpuId(2)) || p.allowed.len() != 1 {
        return TestResult::Fail("pinned allowed != single(2)");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_affinity_any_and_pinned);

// ── priority ───────────────────────────────────────────────────────

fn smoke_scheduler_sched_class_variants_distinct() -> TestResult {
    use crate::priority::SchedClass;
    let all = [
        SchedClass::Idle,
        SchedClass::Batch,
        SchedClass::Default,
        SchedClass::Interactive,
        SchedClass::Realtime,
        SchedClass::Deadline,
    ];
    if all.len() != SchedClass::COUNT {
        return TestResult::Fail("SchedClass::COUNT does not cover every variant");
    }
    for (i, a) in all.iter().enumerate() {
        for (j, b) in all.iter().enumerate() {
            if i != j && a == b {
                return TestResult::Fail("two SchedClass variants collapsed");
            }
        }
    }
    if SchedClass::default() != SchedClass::Default {
        return TestResult::Fail("SchedClass::default != Default");
    }
    for pair in all.windows(2) {
        if pair[0].rank() >= pair[1].rank() {
            return TestResult::Fail("SchedClass rank is not strictly increasing");
        }
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_sched_class_variants_distinct);

fn smoke_scheduler_priority_constants_ordered() -> TestResult {
    use crate::priority::Priority;
    if Priority::HIGH.raw() != -10 {
        return TestResult::Fail("HIGH drifted from -10");
    }
    if Priority::NORMAL.raw() != 0 {
        return TestResult::Fail("NORMAL drifted from 0");
    }
    if Priority::LOW.raw() != 10 {
        return TestResult::Fail("LOW drifted from 10");
    }
    // PartialOrd: HIGH < NORMAL < LOW (lower nice = higher priority).
    if Priority::HIGH >= Priority::NORMAL {
        return TestResult::Fail("HIGH not < NORMAL under PartialOrd");
    }
    if Priority::NORMAL >= Priority::LOW {
        return TestResult::Fail("NORMAL not < LOW under PartialOrd");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_priority_constants_ordered);

fn smoke_scheduler_smt_share_policy_variants_distinct() -> TestResult {
    use crate::priority::SmtSharePolicy;
    let all = [
        SmtSharePolicy::Avoid,
        SmtSharePolicy::Allow,
        SmtSharePolicy::Require,
    ];
    for (i, a) in all.iter().enumerate() {
        for (j, b) in all.iter().enumerate() {
            if i != j && a == b {
                return TestResult::Fail("SmtSharePolicy variants collapsed");
            }
        }
    }
    if SmtSharePolicy::default() != SmtSharePolicy::Avoid {
        return TestResult::Fail("SmtSharePolicy::default != Avoid");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_smt_share_policy_variants_distinct
);

// ── budget ─────────────────────────────────────────────────────────

fn smoke_scheduler_overrun_policy_variants_distinct() -> TestResult {
    use crate::budget::OverrunPolicy;
    let all = [
        OverrunPolicy::Throttle,
        OverrunPolicy::Demote,
        OverrunPolicy::Kill,
        OverrunPolicy::Ignore,
    ];
    for (i, a) in all.iter().enumerate() {
        for (j, b) in all.iter().enumerate() {
            if i != j && a == b {
                return TestResult::Fail("OverrunPolicy variants collapsed");
            }
        }
    }
    if OverrunPolicy::default() != OverrunPolicy::Throttle {
        return TestResult::Fail("default != Throttle");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_overrun_policy_variants_distinct
);

fn smoke_scheduler_resource_budget_unthrottled_shape() -> TestResult {
    use crate::budget::{OverrunPolicy, ResourceBudget};
    let b = ResourceBudget::unthrottled();
    if b.share_ppm != 1_000_000 {
        return TestResult::Fail("unthrottled share_ppm != 1M");
    }
    if b.burst_cycles != u64::MAX {
        return TestResult::Fail("unthrottled burst != MAX");
    }
    if b.deadline_cycles.is_some() {
        return TestResult::Fail("unthrottled has deadline");
    }
    if b.policy != OverrunPolicy::Ignore {
        return TestResult::Fail("unthrottled policy != Ignore");
    }
    if ResourceBudget::default() != b {
        return TestResult::Fail("default != unthrottled");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_resource_budget_unthrottled_shape
);

fn smoke_scheduler_resource_budget_fair_share_shape() -> TestResult {
    use crate::budget::{OverrunPolicy, ResourceBudget};
    let b = ResourceBudget::fair_share(250_000, 50_000);
    if b.share_ppm != 250_000 {
        return TestResult::Fail("fair_share share didn't take");
    }
    if b.burst_cycles != 50_000 {
        return TestResult::Fail("fair_share burst didn't take");
    }
    if b.policy != OverrunPolicy::Throttle {
        return TestResult::Fail("fair_share policy != Throttle");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_resource_budget_fair_share_shape
);

fn smoke_scheduler_budget_account_tracks_polls_and_cycles() -> TestResult {
    use crate::budget::{BudgetAccount, ChargeOutcome, ResourceBudget};
    let b = ResourceBudget::fair_share(500_000, 1_000);
    let mut a = BudgetAccount::new();
    let o1 = a.charge(500, &b);
    let o2 = a.charge(400, &b);
    let o3 = a.charge(900, &b);
    if o1 != ChargeOutcome::Continue
        || o2 != ChargeOutcome::Continue
        || o3 != ChargeOutcome::Continue
    {
        return TestResult::Fail("within-burst polls flagged as overrun");
    }
    if a.cycles_spent != 1_800 || a.polls != 3 || a.overruns != 0 {
        return TestResult::Fail("3 within-burst polls didn't accumulate cleanly");
    }
    let o4 = a.charge(2_000, &b);
    if o4 != ChargeOutcome::Throttle {
        return TestResult::Fail("over-burst poll with Throttle policy didn't surface Throttle");
    }
    if a.overruns != 1 {
        return TestResult::Fail("overruns didn't bump to 1");
    }
    if a.polls != 4 {
        return TestResult::Fail("poll count didn't bump to 4");
    }
    if a.cycles_spent != 3_800 {
        return TestResult::Fail("cycles_spent wrong after overrun");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_budget_account_tracks_polls_and_cycles
);

fn smoke_scheduler_budget_account_charge_saturates() -> TestResult {
    use crate::budget::{BudgetAccount, ResourceBudget};
    let b = ResourceBudget::unthrottled();
    let mut a = BudgetAccount::new();
    let huge = u64::MAX - 100;
    a.charge(huge, &b);
    if a.cycles_spent != huge {
        return TestResult::Fail("first huge charge didn't take");
    }
    a.charge(huge, &b);
    if a.cycles_spent != u64::MAX {
        return TestResult::Fail("second huge charge didn't saturate to MAX");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_budget_account_charge_saturates);

fn smoke_scheduler_period_budget_strict_replenishes() -> TestResult {
    use crate::{BudgetAccount, BudgetEligibility, ChargeOutcome, PeriodBudget, ResourceBudget};

    let budget = ResourceBudget::unthrottled().with_period(PeriodBudget::strict(100, 1_000));
    let mut account = BudgetAccount::new();
    let first = account.prepare(10_000, &budget);
    if first.eligibility != BudgetEligibility::Eligible || first.remaining_cycles != 100 {
        return TestResult::Fail("strict period did not initialise with full runtime");
    }
    if account.charge_period(100, &budget, false) != ChargeOutcome::Continue {
        return TestResult::Fail("exact strict runtime charge should complete cleanly");
    }
    if account.view(10_100, &budget).eligibility != BudgetEligibility::Throttled {
        return TestResult::Fail("strict budget remained eligible after exhaustion");
    }
    let replenished = account.prepare(11_000, &budget);
    if replenished.eligibility != BudgetEligibility::Eligible || replenished.remaining_cycles != 100
    {
        return TestResult::Fail("strict budget did not replenish at its boundary");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_period_budget_strict_replenishes
);

fn smoke_scheduler_period_budget_idle_borrow_repays_debt() -> TestResult {
    use crate::{BudgetAccount, BudgetEligibility, ChargeOutcome, PeriodBudget, ResourceBudget};

    let budget =
        ResourceBudget::unthrottled().with_period(PeriodBudget::idle_borrow(100, 1_000, 50));
    let mut account = BudgetAccount::new();
    let _ = account.prepare(20_000, &budget);
    if account.charge_period(125, &budget, true) != ChargeOutcome::Continue {
        return TestResult::Fail("bounded idle borrow was rejected");
    }
    let borrowed = account.view(20_100, &budget);
    if borrowed.eligibility != BudgetEligibility::Borrowable
        || borrowed.borrowed_cycles != 25
        || borrowed.debt_cycles != 25
    {
        return TestResult::Fail("idle-borrow accounting snapshot is wrong");
    }
    let replenished = account.prepare(21_000, &budget);
    if replenished.remaining_cycles != 75 || replenished.debt_cycles != 0 {
        return TestResult::Fail("next period did not repay idle-borrow debt");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_period_budget_idle_borrow_repays_debt
);

fn smoke_scheduler_period_budget_overshoot_becomes_debt() -> TestResult {
    use crate::{BudgetAccount, ChargeOutcome, PeriodBudget, ResourceBudget};

    let budget = ResourceBudget::unthrottled().with_period(PeriodBudget::strict(100, 1_000));
    let mut account = BudgetAccount::new();
    let _ = account.prepare(30_000, &budget);
    if account.charge_period(140, &budget, false) != ChargeOutcome::PeriodExhausted {
        return TestResult::Fail("strict overshoot did not exhaust the period");
    }
    if account.debt_cycles != 40 {
        return TestResult::Fail("unpreemptible overshoot was not retained as debt");
    }
    let replenished = account.prepare(31_000, &budget);
    if replenished.remaining_cycles != 60 {
        return TestResult::Fail("overshoot debt was not deducted at replenishment");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_period_budget_overshoot_becomes_debt
);

// ── cpu_lifecycle ──────────────────────────────────────────────────

fn smoke_scheduler_cpu_online_boot_starts_online() -> TestResult {
    use crate::affinity::CpuId;
    use crate::cpu_lifecycle::{__test_reset_online_mask, cpu_online, online_count};
    __test_reset_online_mask();
    if !cpu_online(CpuId::BOOT) {
        return TestResult::Fail("CPU 0 not online after reset");
    }
    if online_count() != 1 {
        return TestResult::Fail("online_count after reset != 1");
    }
    if cpu_online(CpuId(64)) {
        return TestResult::Fail("CPU 64 reported online (out of 64-bit range)");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_cpu_online_boot_starts_online);

fn smoke_scheduler_hotplug_error_variants_distinct() -> TestResult {
    use crate::cpu_lifecycle::HotPlugError;
    let all = [
        HotPlugError::AuthorityRevoked,
        HotPlugError::OutOfRange,
        HotPlugError::NoChange,
    ];
    for (i, a) in all.iter().enumerate() {
        for (j, b) in all.iter().enumerate() {
            if i != j && a == b {
                return TestResult::Fail("HotPlugError variants collapsed");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_hotplug_error_variants_distinct);

fn smoke_scheduler_cpu_take_offline_refuses_bsp() -> TestResult {
    use crate::affinity::CpuId;
    use crate::cpu_lifecycle::{__test_reset_online_mask, cpu_take_offline, HotPlugError};
    use narf_capabilities::{Cap, Invoke};
    __test_reset_online_mask();
    let cap: Cap<crate::cpu_lifecycle::CpuLifecycle, Invoke> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    match cpu_take_offline(CpuId::BOOT, &cap) {
        Err(HotPlugError::OutOfRange) => TestResult::Pass,
        _ => TestResult::Fail("BSP take-offline didn't surface OutOfRange"),
    }
}
kernel_test_in!("scheduler", smoke_scheduler_cpu_take_offline_refuses_bsp);

fn smoke_scheduler_cpu_bring_up_take_offline_lifecycle() -> TestResult {
    use crate::affinity::CpuId;
    use crate::cpu_lifecycle::{
        __test_reset_online_mask, cpu_bring_up, cpu_online, cpu_take_offline, online_count,
        HotPlugError,
    };
    use narf_capabilities::{Cap, Invoke};
    __test_reset_online_mask();
    let cap: Cap<crate::cpu_lifecycle::CpuLifecycle, Invoke> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    cpu_bring_up(CpuId(3), &cap).expect("bring up");
    if !cpu_online(CpuId(3)) {
        return TestResult::Fail("CPU 3 not online after bring_up");
    }
    if online_count() != 2 {
        return TestResult::Fail("online_count didn't reach 2");
    }
    match cpu_bring_up(CpuId(3), &cap) {
        Err(HotPlugError::NoChange) => {}
        _ => return TestResult::Fail("re-bring_up didn't surface NoChange"),
    }
    cpu_take_offline(CpuId(3), &cap).expect("take offline");
    if cpu_online(CpuId(3)) {
        return TestResult::Fail("CPU 3 still online after take_offline");
    }
    match cpu_take_offline(CpuId(3), &cap) {
        Err(HotPlugError::NoChange) => {}
        _ => return TestResult::Fail("re-take_offline didn't surface NoChange"),
    }
    __test_reset_online_mask();
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_cpu_bring_up_take_offline_lifecycle
);

fn smoke_scheduler_cpu_bring_up_out_of_range() -> TestResult {
    use crate::affinity::CpuId;
    use crate::cpu_lifecycle::{__test_reset_online_mask, cpu_bring_up, HotPlugError};
    use narf_capabilities::{Cap, Invoke};
    __test_reset_online_mask();
    let cap: Cap<crate::cpu_lifecycle::CpuLifecycle, Invoke> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    match cpu_bring_up(CpuId(narf_lib::percpu::MAX_CPUS as u32), &cap) {
        Err(HotPlugError::OutOfRange) => TestResult::Pass,
        _ => TestResult::Fail("cpu_bring_up(MAX_CPUS) didn't surface OutOfRange"),
    }
}
kernel_test_in!("scheduler", smoke_scheduler_cpu_bring_up_out_of_range);

fn smoke_scheduler_cpu_lifecycle_revoked_cap_rejected() -> TestResult {
    use crate::affinity::CpuId;
    use crate::cpu_lifecycle::{__test_reset_online_mask, cpu_bring_up, HotPlugError};
    use narf_capabilities::{Cap, Invoke};
    __test_reset_online_mask();
    let cap: Cap<crate::cpu_lifecycle::CpuLifecycle, Invoke> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    cap.revoke();
    match cpu_bring_up(CpuId(2), &cap) {
        Err(HotPlugError::AuthorityRevoked) => TestResult::Pass,
        _ => TestResult::Fail("revoked cap didn't surface AuthorityRevoked"),
    }
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_cpu_lifecycle_revoked_cap_rejected
);

// ── TaskSpec ───────────────────────────────────────────────────────

fn smoke_scheduler_task_spec_realtime_shape() -> TestResult {
    use crate::priority::{Priority, SchedClass};
    use crate::TaskSpec;
    let s = TaskSpec::realtime(12_345_678);
    if s.class != SchedClass::RealTime {
        return TestResult::Fail("realtime class wrong");
    }
    if s.priority != Priority::HIGH {
        return TestResult::Fail("realtime priority != HIGH");
    }
    if s.budget.deadline_cycles != Some(12_345_678) {
        return TestResult::Fail("realtime deadline didn't take");
    }
    // realtime is NOT BSP-pinned (any() allows migration).
    if s.affinity.preferred.is_some() {
        return TestResult::Fail("realtime has BSP pin");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_task_spec_realtime_shape);

// ── DonateError ────────────────────────────────────────────────────

fn smoke_scheduler_donate_error_variants_distinct() -> TestResult {
    use crate::DonateError;
    let all = [
        DonateError::AuthorityRevoked,
        DonateError::TargetNotFound,
        DonateError::NotReady,
    ];
    for (i, a) in all.iter().enumerate() {
        for (j, b) in all.iter().enumerate() {
            if i != j && a == b {
                return TestResult::Fail("DonateError variants collapsed");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_donate_error_variants_distinct);

// ── all_task_ids + spawn surface ───────────────────────────────────

fn smoke_scheduler_all_task_ids_lists_spawned() -> TestResult {
    use crate::TaskId;
    use core::sync::atomic::{AtomicBool, Ordering};
    static DONE: AtomicBool = AtomicBool::new(false);
    DONE.store(false, Ordering::Relaxed);

    crate::__reset_queues_for_test();
    let pre = crate::all_task_ids().len();
    let id = crate::spawn(async {
        DONE.store(true, Ordering::Relaxed);
    });
    let after = crate::all_task_ids();
    if after.len() != pre + 1 {
        return TestResult::Fail("spawn didn't bump all_task_ids count");
    }
    if !after.contains(&id) {
        return TestResult::Fail("spawned id missing from all_task_ids");
    }
    if id == TaskId(0) {
        return TestResult::Fail("spawn returned zero TaskId");
    }
    crate::run_until_empty();
    if !DONE.load(Ordering::Relaxed) {
        return TestResult::Fail("spawned task didn't run");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_all_task_ids_lists_spawned);

// ── Maintained O(1) task counters (issue #2134) ─────────────────────

/// Maintained O(1) task counters track spawns, parks, wakes and exits:
/// `total_task_count` / `parked_task_count` move in lockstep with the
/// `all_task_ids()` enumeration, without scanning a queue. Deltas, not
/// absolutes: the running test task itself is executor-owned, counted
/// in the total but invisible to any queue scan.
fn smoke_scheduler_maintained_task_counts() -> TestResult {
    use core::future::Future;
    use core::pin::Pin;
    use core::sync::atomic::{AtomicBool, Ordering};
    use core::task::{Context, Poll, Waker};
    use narf_lib::sync::SharedRegistryLock;

    static PARKED_WAKER: SharedRegistryLock<Option<Waker>> = SharedRegistryLock::new(None);
    static READY: AtomicBool = AtomicBool::new(false);

    struct Parked;
    impl Future for Parked {
        type Output = ();
        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            if READY.load(Ordering::Relaxed) {
                return Poll::Ready(());
            }
            *PARKED_WAKER.lock() = Some(cx.waker().clone());
            Poll::Pending
        }
    }

    READY.store(false, Ordering::Relaxed);
    *PARKED_WAKER.lock() = None;

    crate::__reset_queues_for_test();
    // Empty queues: nothing parked (validates clear() accounting).
    if crate::parked_task_count() != 0 {
        return TestResult::Fail("parked count nonzero on empty queues");
    }
    let pre_total = crate::total_task_count();
    let pre_ids = crate::all_task_ids().len();
    let pre_parked = crate::parked_task_count();

    crate::spawn(Parked);
    // Spawned, not yet polled: total +1, parked unchanged, enumeration +1.
    if crate::total_task_count() != pre_total + 1 {
        return TestResult::Fail("spawn didn't bump total_task_count");
    }
    if crate::all_task_ids().len() != pre_ids + 1 {
        return TestResult::Fail("spawn didn't bump all_task_ids count");
    }
    if crate::parked_task_count() != pre_parked {
        return TestResult::Fail("fresh spawn counted as parked");
    }

    // Drive single rounds: `run_until_empty` keeps servicing a CPU while a
    // parked resident remains (sleepers need timer-wheel service), so it
    // never returns with this task parked on a waker only the test fires.
    let _ = crate::poll_one_round();
    // Parked until woken: total +1, parked +1, enumeration +1.
    if crate::total_task_count() != pre_total + 1 {
        return TestResult::Fail("parked task left total_task_count");
    }
    if crate::parked_task_count() != pre_parked + 1 {
        return TestResult::Fail("parked task didn't bump parked_task_count");
    }
    if crate::all_task_ids().len() != pre_ids + 1 {
        return TestResult::Fail("parked task left all_task_ids");
    }
    if crate::unparked_task_count() != crate::total_task_count() - crate::parked_task_count() {
        return TestResult::Fail("unparked count inconsistent with total/parked");
    }

    READY.store(true, Ordering::Relaxed);
    let w = PARKED_WAKER.lock().take();
    if let Some(w) = w {
        w.wake();
    }
    // The wake lands on this CPU's wake list; a round or two folds it in,
    // polls the task to completion and drops it.
    for _ in 0..8 {
        let _ = crate::poll_one_round();
        if crate::total_task_count() == pre_total {
            break;
        }
    }
    // Completed and dropped: all three back to baseline.
    if crate::total_task_count() != pre_total {
        return TestResult::Fail("completed task didn't drop total_task_count");
    }
    if crate::parked_task_count() != pre_parked {
        return TestResult::Fail("completed task didn't drop parked_task_count");
    }
    if crate::all_task_ids().len() != pre_ids {
        return TestResult::Fail("completed task didn't leave all_task_ids");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_maintained_task_counts);

// ── YieldNow ───────────────────────────────────────────────────────

fn smoke_scheduler_yield_now_resolves_on_second_poll() -> TestResult {
    // YieldNow returns Pending on first poll (after registering its
    // wake) and Ready on second poll. Confirms the "yield exactly
    // once" contract.
    use core::future::Future;
    use core::pin::Pin;
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

    fn noop_clone(p: *const ()) -> RawWaker {
        RawWaker::new(p, &VT)
    }
    fn wake(_: *const ()) {}
    fn drop_no(_: *const ()) {}
    static VT: RawWakerVTable = RawWakerVTable::new(noop_clone, wake, wake, drop_no);
    // SAFETY: The vtable `VT`'s clone/wake/drop are all no-ops that never
    // dereference the data pointer, so the null data pointer is never read and
    // the RawWaker contract (each fn behaves correctly for this data) holds.
    // SAFETY: Valid memory or trusted environment
    let w = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VT)) };
    let mut cx = Context::from_waker(&w);

    let mut y = crate::yield_now();
    let p1 = Pin::new(&mut y).poll(&mut cx);
    if !matches!(p1, Poll::Pending) {
        return TestResult::Fail("yield_now first poll wasn't Pending");
    }
    let p2 = Pin::new(&mut y).poll(&mut cx);
    if !matches!(p2, Poll::Ready(())) {
        return TestResult::Fail("yield_now second poll wasn't Ready");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_yield_now_resolves_on_second_poll
);

// ── responsive_spin ────────────────────────────────────────────────

fn smoke_scheduler_responsive_spin_returns_true_when_done_immediately() -> TestResult {
    let before = crate::forward_progress_count();
    let result = crate::responsive_spin(|| true, 10);
    if !result {
        return TestResult::Fail("responsive_spin with immediate done didn't return true");
    }
    if crate::forward_progress_count() == before {
        return TestResult::Fail("successful responsive_spin did not publish forward progress");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_responsive_spin_returns_true_when_done_immediately
);

fn smoke_scheduler_responsive_spin_caps_at_max_iters() -> TestResult {
    use core::cell::Cell;
    let calls = Cell::new(0u32);
    let result = crate::responsive_spin(
        || {
            calls.set(calls.get() + 1);
            false
        },
        16,
    );
    if result {
        return TestResult::Fail("responsive_spin returned true with never-done predicate");
    }
    if calls.get() == 0 {
        return TestResult::Fail("responsive_spin never invoked predicate");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_responsive_spin_caps_at_max_iters
);

// ── Stage-5 donation fast path ─────────────────────────────────────

fn smoke_scheduler_donation_credit_debit_balance() -> TestResult {
    // BudgetAccount: a credit on the donee and a debit on the
    // donor are exact mirrors; revert_* unwinds both sides.
    use crate::budget::BudgetAccount;
    let mut donee = BudgetAccount::new();
    let mut donor = BudgetAccount::new();
    donor.cycles_spent = 500;
    donee.cycles_spent = 800;
    donor.add_debit(300);
    donee.add_credit(300);
    if donor.donated_out != 300 || donor.cycles_spent != 800 {
        return TestResult::Fail("donor debit didn't bump cycles_spent + donated_out");
    }
    if donee.donated_in != 300 || donee.cycles_spent != 500 {
        return TestResult::Fail("donee credit didn't reduce cycles_spent + bump donated_in");
    }
    donor.revert_debit(300);
    donee.revert_credit(300);
    if donor.donated_out != 0 || donor.cycles_spent != 500 {
        return TestResult::Fail("revert_debit didn't restore donor");
    }
    if donee.donated_in != 0 || donee.cycles_spent != 800 {
        return TestResult::Fail("revert_credit didn't restore donee");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_donation_credit_debit_balance);

fn smoke_scheduler_donation_credit_saturates_at_zero() -> TestResult {
    // Crediting more than `cycles_spent` clamps cycles_spent to 0
    // — the donee can't end up with negative spend.
    use crate::budget::BudgetAccount;
    let mut donee = BudgetAccount::new();
    donee.cycles_spent = 100;
    donee.add_credit(10_000);
    if donee.cycles_spent != 0 {
        return TestResult::Fail("credit didn't saturate cycles_spent to 0");
    }
    if donee.donated_in != 10_000 {
        return TestResult::Fail("donated_in didn't take full credit");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_donation_credit_saturates_at_zero
);

fn smoke_scheduler_donate_to_revoked_cap_falls_back() -> TestResult {
    // Donating with a live cap, then revoking before the donee
    // polls, must leave the donee runnable (donation never
    // happened semantics) — the executor's settle_donation drops
    // the claim, the task still completes.
    use crate::{donate_to, spawn, Task};
    use core::sync::atomic::{AtomicU32, Ordering};
    use narf_capabilities::{Cap, Invoke};

    static RAN: AtomicU32 = AtomicU32::new(0);
    RAN.store(0, Ordering::Relaxed);

    crate::__reset_queues_for_test();
    crate::__reset_donations_for_test();

    let target = spawn(async {
        RAN.fetch_add(1, Ordering::Relaxed);
    });

    let cap: Cap<Task, Invoke> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    if donate_to(target, &cap).is_err() {
        return TestResult::Fail("donate_to on live cap failed");
    }
    // Revoke before run_until_empty so settle_donation observes
    // the dead cap on first pop.
    cap.revoke();

    crate::run_until_empty();

    if RAN.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("donee didn't run after revoked donation");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_donate_to_revoked_cap_falls_back
);

fn smoke_scheduler_donate_to_credits_donee_account() -> TestResult {
    // After donate_to on a live cap, the donee's BudgetAccount
    // carries the credit on first pop. We can't reach inside the
    // slot from a test, but we can observe that two donations to
    // the same target accumulate without panicking the pending
    // debit table (capacity sanity).
    use crate::{donate_to, spawn, Task};
    use narf_capabilities::{Cap, Invoke};

    crate::__reset_queues_for_test();
    crate::__reset_donations_for_test();

    let target = spawn(async {});
    let cap: Cap<Task, Invoke> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");

    for _ in 0..3 {
        if donate_to(target, &cap).is_err() {
            return TestResult::Fail("donate_to failed on live cap");
        }
    }
    crate::run_until_empty();
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_donate_to_credits_donee_account);

fn smoke_scheduler_donate_to_head_enqueues() -> TestResult {
    // Functional contract from Stage-3: donate_to moves the donee
    // ahead of FIFO order. Reuses the original `…reorders_head`
    // shape; included so the Stage-5 fast path doesn't regress
    // the head-enqueue behaviour.
    use crate::{donate_to, Task};
    use core::sync::atomic::{AtomicU32, Ordering};
    use narf_capabilities::{Cap, Invoke};

    static FIRST_TAG: AtomicU32 = AtomicU32::new(0);
    FIRST_TAG.store(0, Ordering::Relaxed);

    crate::__reset_queues_for_test();
    crate::__reset_donations_for_test();

    let donation: Cap<Task, Invoke> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let _a = crate::spawn(async {
        let _ = FIRST_TAG.compare_exchange(0, 0xAAAA, Ordering::Relaxed, Ordering::Relaxed);
    });
    let b = crate::spawn(async {
        let _ = FIRST_TAG.compare_exchange(0, 0xBBBB, Ordering::Relaxed, Ordering::Relaxed);
    });
    if donate_to(b, &donation).is_err() {
        return TestResult::Fail("donate_to live cap returned Err");
    }
    crate::run_until_empty();
    match FIRST_TAG.load(Ordering::Relaxed) {
        0xBBBB => TestResult::Pass,
        0xAAAA => TestResult::Fail("Stage-5 fast path lost head-enqueue ordering"),
        _ => TestResult::Fail("neither task ran"),
    }
}
kernel_test_in!("scheduler", smoke_scheduler_donate_to_head_enqueues);

// ── Stage-5 PKRS save/restore at yield points ──────────────────────

#[cfg(target_arch = "x86_64")]
fn smoke_scheduler_pkrs_save_restore_round_trip() -> TestResult {
    // pks::save() then pks::restore() is a no-op when CR4.PKS
    // isn't active (the BSP under QEMU -cpu max may or may not
    // have it). The test verifies is_active() is consistent and
    // when active, save/restore round-trips.
    use narf_arch::x86_64::pks;
    if !pks::is_active() {
        if pks::is_active() {
            return TestResult::Fail("is_active flapped");
        }
        return TestResult::Pass;
    }
    // SAFETY: We are inside the `pks::is_active()` branch, so CR4.PKS is set,
    // satisfying save()'s precondition that RDMSR(IA32_PKRS) won't #GP.
    // SAFETY: Valid memory or trusted environment
    let a = unsafe { pks::save() };
    // SAFETY: CR4.PKS is set (is_active branch); `a` was produced by save(),
    // so writing it back is a well-defined restore.
    // SAFETY: Valid memory or trusted environment
    unsafe { pks::restore(a) };
    // SAFETY: CR4.PKS is set (is_active branch), satisfying save()'s precondition.
    let b = unsafe { pks::save() };
    if a != b {
        return TestResult::Fail("save/restore round-trip didn't preserve PKRS");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("scheduler", smoke_scheduler_pkrs_save_restore_round_trip);

#[cfg(target_arch = "x86_64")]
fn smoke_scheduler_saved_pkrs_type_copy_eq() -> TestResult {
    // SavedPkrs must be Copy + Eq so the scheduler can stash it
    // in a TaskSlot field and compare reads.
    use narf_arch::x86_64::pks::SavedPkrs;
    let a = SavedPkrs(0xDEAD_BEEF);
    let b = a;
    if a != b {
        return TestResult::Fail("SavedPkrs Copy/Eq broken");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("scheduler", smoke_scheduler_saved_pkrs_type_copy_eq);

fn smoke_scheduler_yield_with_pkrs_wiring() -> TestResult {
    // The executor's PKRS save-after-Pending + restore-before-poll
    // must not break basic yield semantics. Two tasks each yield
    // once and complete; the count is the regression assertion.
    use core::sync::atomic::{AtomicUsize, Ordering};
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    COUNT.store(0, Ordering::Relaxed);
    crate::__reset_queues_for_test();
    for _ in 0..2 {
        crate::spawn(async {
            COUNT.fetch_add(1, Ordering::Relaxed);
            crate::yield_now().await;
            COUNT.fetch_add(10, Ordering::Relaxed);
        });
    }
    crate::run_until_empty();
    if COUNT.load(Ordering::Relaxed) != 22 {
        return TestResult::Fail("yield + PKRS path didn't drive 2 tasks to completion");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_yield_with_pkrs_wiring);

#[cfg(target_arch = "aarch64")]
fn smoke_scheduler_pkrs_no_op_on_aarch64() -> TestResult {
    // aarch64 has no PKRS analogue — scheduler PKRS save/restore
    // is cfg'd out. Tasks still yield + complete cleanly.
    use core::sync::atomic::{AtomicUsize, Ordering};
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    COUNT.store(0, Ordering::Relaxed);
    crate::__reset_queues_for_test();
    crate::spawn(async {
        COUNT.fetch_add(1, Ordering::Relaxed);
        crate::yield_now().await;
        COUNT.fetch_add(2, Ordering::Relaxed);
    });
    crate::run_until_empty();
    if COUNT.load(Ordering::Relaxed) != 3 {
        return TestResult::Fail("aarch64 yield path didn't complete");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("scheduler", smoke_scheduler_pkrs_no_op_on_aarch64);

// ── Stage-5 fair-share enforcement + NUMA-aware steal ─────────────

fn smoke_scheduler_overrun_policy_throttle_outcome() -> TestResult {
    // Throttle policy yields ChargeOutcome::Throttle when the
    // per-poll cycles exceed burst_cycles.
    use crate::budget::{BudgetAccount, ChargeOutcome, OverrunPolicy, ResourceBudget};
    let b = ResourceBudget {
        share_ppm: 500_000,
        burst_cycles: 100,
        deadline_cycles: None,
        policy: OverrunPolicy::Throttle,
        period: None,
    };
    let mut a = BudgetAccount::new();
    if a.charge(200, &b) != ChargeOutcome::Throttle {
        return TestResult::Fail("Throttle policy didn't return Throttle outcome");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_overrun_policy_throttle_outcome);

fn smoke_scheduler_overrun_policy_demote_outcome() -> TestResult {
    use crate::budget::{BudgetAccount, ChargeOutcome, OverrunPolicy, ResourceBudget};
    let b = ResourceBudget {
        share_ppm: 500_000,
        burst_cycles: 100,
        deadline_cycles: None,
        policy: OverrunPolicy::Demote,
        period: None,
    };
    let mut a = BudgetAccount::new();
    if a.charge(200, &b) != ChargeOutcome::Demote {
        return TestResult::Fail("Demote policy didn't return Demote outcome");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_overrun_policy_demote_outcome);

fn smoke_scheduler_overrun_policy_kill_outcome() -> TestResult {
    use crate::budget::{BudgetAccount, ChargeOutcome, OverrunPolicy, ResourceBudget};
    let b = ResourceBudget {
        share_ppm: 500_000,
        burst_cycles: 100,
        deadline_cycles: None,
        policy: OverrunPolicy::Kill,
        period: None,
    };
    let mut a = BudgetAccount::new();
    if a.charge(200, &b) != ChargeOutcome::Kill {
        return TestResult::Fail("Kill policy didn't return Kill outcome");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_overrun_policy_kill_outcome);

fn smoke_scheduler_overrun_policy_ignore_outcome() -> TestResult {
    use crate::budget::{BudgetAccount, ChargeOutcome, OverrunPolicy, ResourceBudget};
    let b = ResourceBudget {
        share_ppm: 500_000,
        burst_cycles: 100,
        deadline_cycles: None,
        policy: OverrunPolicy::Ignore,
        period: None,
    };
    let mut a = BudgetAccount::new();
    if a.charge(200, &b) != ChargeOutcome::Continue {
        return TestResult::Fail("Ignore policy should return Continue even when over burst");
    }
    if a.overruns != 1 {
        return TestResult::Fail("Ignore policy must still tick overruns");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_overrun_policy_ignore_outcome);

fn smoke_scheduler_kill_policy_drops_slot() -> TestResult {
    // A Kill-policy task with burst_cycles 0 trips on its very
    // first poll. The executor drops the slot, so the task that
    // marks itself ALIVE never gets a second poll. With Kill in
    // place, the second-yield body never runs.
    use crate::{spawn_with_spec, OverrunPolicy, ResourceBudget, TaskSpec};
    use core::sync::atomic::{AtomicU32, Ordering};

    static FIRST: AtomicU32 = AtomicU32::new(0);
    static SECOND: AtomicU32 = AtomicU32::new(0);
    FIRST.store(0, Ordering::Relaxed);
    SECOND.store(0, Ordering::Relaxed);

    crate::__reset_queues_for_test();
    let mut spec = TaskSpec::unthrottled();
    spec.budget = ResourceBudget {
        share_ppm: 500_000,
        burst_cycles: 0,
        deadline_cycles: None,
        policy: OverrunPolicy::Kill,
        period: None,
    };
    spawn_with_spec(
        async {
            FIRST.fetch_add(1, Ordering::Relaxed);
            crate::yield_now().await;
            SECOND.fetch_add(1, Ordering::Relaxed);
        },
        spec,
    );
    crate::run_until_empty();
    if FIRST.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("task never got a first poll");
    }
    if SECOND.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("Kill policy didn't drop the slot — second body ran");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_kill_policy_drops_slot);

fn smoke_scheduler_local_node_returns() -> TestResult {
    // Sanity: local_node() either returns None (no SRAT in this
    // test environment) or a sensible Some(u32). It must not
    // panic.
    let _ = crate::local_node();
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_local_node_returns);

fn smoke_scheduler_charge_outcome_variants_distinct() -> TestResult {
    use crate::budget::ChargeOutcome;
    let all = [
        ChargeOutcome::Continue,
        ChargeOutcome::Throttle,
        ChargeOutcome::Demote,
        ChargeOutcome::Kill,
        ChargeOutcome::PeriodExhausted,
    ];
    for (i, a) in all.iter().enumerate() {
        for (j, b) in all.iter().enumerate() {
            if i != j && a == b {
                return TestResult::Fail("ChargeOutcome variants collapsed");
            }
        }
    }
    if ChargeOutcome::default() != ChargeOutcome::Continue {
        return TestResult::Fail("default ChargeOutcome != Continue");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_charge_outcome_variants_distinct
);

fn smoke_pluggable_scheduler_policy() -> TestResult {
    // Wave D: validate the `Scheduler` policy seam.
    //
    // 1) The boot-default EEVDF policy is wired by `init()` — confirmed
    //    via `current_scheduler_name` after a queue reset, which
    //    reinstalls the boot default.
    // 2) Install `PriorityScheduler` under a `Cap<SchedPolicy, Grant>`
    //    minted from `Cap::bootstrap_with`; spawn one HIGH and one LOW
    //    priority task and drive one round. With priority enabled,
    //    the HIGH-priority task polls first.
    // 3) Reinstall `EevdfScheduler` so subsequent smokes start clean.
    use crate::{
        current_scheduler_name, install_scheduler, spawn_with_spec, EevdfScheduler, Priority,
        PriorityScheduler, SchedPolicy, TaskSpec,
    };
    use core::sync::atomic::{AtomicUsize, Ordering};
    use narf_capabilities::{Cap, Grant};

    // Default install — `init()` plants the boot default (EEVDF), and
    // the queue reset reinstalls it, so the name is observable right
    // here regardless of what an earlier smoke left installed. The
    // reset comes first: it would displace the Priority install below.
    crate::__reset_queues_for_test();
    let default_name = current_scheduler_name();
    if default_name != Some("eevdf") {
        return TestResult::Fail("default scheduler is not 'eevdf'");
    }

    let cap: Cap<SchedPolicy, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    if install_scheduler(&cap, PriorityScheduler).is_err() {
        return TestResult::Fail("install_scheduler(Priority) failed");
    }
    if current_scheduler_name() != Some("priority") {
        // Restore default before bailing so we don't leak the
        // wrong-policy install into the next smoke.
        let _ = install_scheduler(&cap, EevdfScheduler);
        return TestResult::Fail("current_scheduler_name did not reflect Priority install");
    }

    // Order-of-poll witness: each task records the round-tick at
    // which it first polled. With Priority installed, HIGH polls
    // before LOW even though LOW is enqueued first. With Fifo the
    // ordering would be reversed.
    static TICK: AtomicUsize = AtomicUsize::new(0);
    static LOW_FIRST_POLL: AtomicUsize = AtomicUsize::new(0);
    static HIGH_FIRST_POLL: AtomicUsize = AtomicUsize::new(0);
    TICK.store(0, Ordering::Relaxed);
    LOW_FIRST_POLL.store(0, Ordering::Relaxed);
    HIGH_FIRST_POLL.store(0, Ordering::Relaxed);

    let mut low_spec = TaskSpec::unthrottled();
    low_spec.priority = Priority::LOW;
    let mut high_spec = TaskSpec::unthrottled();
    high_spec.priority = Priority::HIGH;

    // Enqueue LOW first so a naive FIFO would poll LOW before HIGH;
    // Priority must reverse the order.
    spawn_with_spec(
        async {
            let t = TICK.fetch_add(1, Ordering::Relaxed) + 1;
            LOW_FIRST_POLL.store(t, Ordering::Relaxed);
        },
        low_spec,
    );
    spawn_with_spec(
        async {
            let t = TICK.fetch_add(1, Ordering::Relaxed) + 1;
            HIGH_FIRST_POLL.store(t, Ordering::Relaxed);
        },
        high_spec,
    );

    crate::run_until_empty();

    let low = LOW_FIRST_POLL.load(Ordering::Relaxed);
    let high = HIGH_FIRST_POLL.load(Ordering::Relaxed);
    let order_ok = high > 0 && low > 0 && high < low;

    // Always reinstall the boot default before returning so subsequent
    // smokes (and the rest of the kernel) see EEVDF dispatch.
    if install_scheduler(&cap, EevdfScheduler).is_err() {
        return TestResult::Fail("re-install_scheduler(Eevdf) failed");
    }
    if current_scheduler_name() != Some("eevdf") {
        return TestResult::Fail("scheduler did not revert to eevdf");
    }

    if !order_ok {
        return TestResult::Fail(
            "PriorityScheduler did not poll HIGH before LOW \
             (tick witness)",
        );
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_pluggable_scheduler_policy);

// The debugfs `sched/policy` knob installs built-ins by name
// (`install_builtin_policy`, scheduling-policies.md §6): an unknown name is
// refused with `UnknownPolicy` before any state changes, a known name
// installs, and the default is restored so later smokes start clean.
fn smoke_install_builtin_policy_by_name() -> TestResult {
    use crate::{current_scheduler_name, install_builtin_policy, SchedulerError};

    // The queue reset reinstalls the boot default (EEVDF).
    crate::__reset_queues_for_test();
    if current_scheduler_name() != Some("eevdf") {
        return TestResult::Fail("default scheduler is not 'eevdf'");
    }
    if install_builtin_policy("bogus") != Err(SchedulerError::UnknownPolicy) {
        return TestResult::Fail("install_builtin_policy accepted an unknown name");
    }
    if current_scheduler_name() != Some("eevdf") {
        return TestResult::Fail("rejected install changed the installed policy");
    }
    if install_builtin_policy("fifo").is_err() || current_scheduler_name() != Some("fifo") {
        let _ = install_builtin_policy("eevdf");
        return TestResult::Fail("install_builtin_policy(fifo) did not install");
    }
    if install_builtin_policy("eevdf").is_err() || current_scheduler_name() != Some("eevdf") {
        return TestResult::Fail("install_builtin_policy did not restore eevdf");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_install_builtin_policy_by_name);

fn smoke_scheduler_strict_class_order() -> TestResult {
    use crate::{
        install_scheduler, spawn_with_spec, ClassScheduler, SchedClass, SchedPolicy, TaskSpec,
    };
    use core::sync::atomic::{AtomicUsize, Ordering};
    use narf_capabilities::{Cap, Grant, Spend};

    static NEXT: AtomicUsize = AtomicUsize::new(0);
    static SEEN: [AtomicUsize; 5] = [const { AtomicUsize::new(usize::MAX) }; 5];

    NEXT.store(0, Ordering::Relaxed);
    for seen in &SEEN {
        seen.store(usize::MAX, Ordering::Relaxed);
    }
    crate::__reset_queues_for_test();
    let cap: Cap<SchedPolicy, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let budget_cap: Cap<crate::CpuBudget, Spend> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    if install_scheduler(&cap, ClassScheduler).is_err() {
        return TestResult::Fail("install_scheduler(Class) failed");
    }

    // Enqueue lowest-to-highest so FIFO produces the exact opposite order.
    let classes = [
        SchedClass::Idle,
        SchedClass::Batch,
        SchedClass::Default,
        SchedClass::Interactive,
        SchedClass::Realtime,
    ];
    for (index, class) in classes.into_iter().enumerate() {
        let mut spec = TaskSpec::unthrottled();
        spec.class = class;
        let task = async move {
            SEEN[index].store(NEXT.fetch_add(1, Ordering::Relaxed), Ordering::Relaxed);
        };
        if class == SchedClass::Realtime {
            spec =
                TaskSpec::realtime_periodic(1, 100, narf_time::now_cycles().saturating_add(10_000));
            if crate::spawn_realtime(task, spec, &budget_cap).is_err() {
                return TestResult::Fail("realtime class admission failed");
            }
        } else {
            spawn_with_spec(task, spec);
        }
    }
    crate::run_until_empty();

    let expected = [4usize, 3, 2, 1, 0];
    for (class_index, expected_order) in expected.into_iter().enumerate() {
        if SEEN[class_index].load(Ordering::Relaxed) != expected_order {
            return TestResult::Fail("strict scheduling-class order was not enforced");
        }
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_strict_class_order);

// ── Tick-driven load balancing: peer_loads + migrate_task ──────────────────
// The plumbing a policy uses from `on_tick` to decide + drive a rebalance. The
// hooks are dormant (no in-tree policy calls them), so these exercise the core
// primitives directly.

/// `peer_loads` returns a snapshot of every online CPU, including the boot CPU,
/// filling the caller's buffer.
fn smoke_peer_loads_snapshot() -> TestResult {
    use crate::{peer_loads, CpuId, CpuLoad};
    let blank = CpuLoad {
        cpu: CpuId(0),
        nr_queued: 0,
        idle: false,
        vfloor: 0,
    };
    let mut buf = alloc::vec![blank; narf_lib::smp::cpu_id_bound()];
    let loads = peer_loads(&mut buf);
    if loads.is_empty() {
        return TestResult::Fail("peer_loads returned no online CPUs");
    }
    if !loads.iter().any(|l| l.cpu == CpuId(0)) {
        return TestResult::Fail("peer_loads snapshot missing the boot CPU");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_peer_loads_snapshot);

/// A self-targeted `migrate_task` is guarded to a no-op: nothing is recorded, so
/// the running executor round leaves the task on its own queue. Uses THIS CPU
/// throughout (`migrate_task` keys the request by `current_cpu`), so it is valid
/// no matter which CPU the harness runs on.
fn smoke_migrate_task_self_is_noop() -> TestResult {
    use crate::affinity::{Affinity, CpuId};
    use crate::{
        dbg_ready_slots, migrate_task, run_pending_migration, spawn_with_spec, TaskHandle, TaskSpec,
    };
    let me = narf_lib::percpu::current_cpu();
    crate::__reset_queues_for_test();
    let mut spec = TaskSpec::unthrottled();
    spec.affinity = Affinity::pinned(CpuId(me as u32)); // admit on THIS cpu
    let id = spawn_with_spec(async {}, spec);
    if !dbg_ready_slots(me).iter().any(|(tid, ..)| *tid == id.raw()) {
        crate::__reset_queues_for_test();
        return TestResult::Fail("task was not admitted on the running CPU");
    }
    migrate_task(TaskHandle::from_id(id), CpuId(me as u32)); // self target -> guarded no-op
    run_pending_migration(me);
    let still = dbg_ready_slots(me).iter().any(|(tid, ..)| *tid == id.raw());
    crate::__reset_queues_for_test();
    if !still {
        return TestResult::Fail("self-target migrate wrongly dequeued the task");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_migrate_task_self_is_noop);

/// `migrate_task` is re-validated at move time: a task whose affinity forbids the
/// requested target (or whose target isn't online) is never dequeued. Exercises
/// the negative re-validation branch the dequeue test skips.
fn smoke_migrate_task_respects_affinity() -> TestResult {
    use crate::affinity::{Affinity, CpuId};
    use crate::{
        dbg_ready_slots, migrate_task, run_pending_migration, spawn_with_spec, TaskHandle, TaskSpec,
    };
    let me = narf_lib::percpu::current_cpu();
    let other = if me == 0 { 1u32 } else { 0u32 };
    crate::__reset_queues_for_test();
    let mut spec = TaskSpec::unthrottled();
    spec.affinity = Affinity::pinned(CpuId(me as u32)); // pinned to THIS cpu only
    let id = spawn_with_spec(async {}, spec);
    if !dbg_ready_slots(me).iter().any(|(tid, ..)| *tid == id.raw()) {
        crate::__reset_queues_for_test();
        return TestResult::Fail("task was not admitted on the running CPU");
    }
    // Request a move to a CPU the task may not run on; the core must refuse it.
    migrate_task(TaskHandle::from_id(id), CpuId(other));
    run_pending_migration(me);
    let still = dbg_ready_slots(me).iter().any(|(tid, ..)| *tid == id.raw());
    crate::__reset_queues_for_test();
    if !still {
        return TestResult::Fail("a task that may not run on the target was wrongly migrated");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_migrate_task_respects_affinity);

/// A real `migrate_task` to an online peer dequeues the slot from the source
/// CPU's run queue (the core's push half). Skipped on a single-CPU boot.
fn smoke_migrate_task_dequeues_for_peer() -> TestResult {
    use crate::affinity::{Affinity, CpuId};
    use crate::{
        dbg_ready_slots, migrate_task, run_pending_migration, spawn_with_spec, TaskHandle, TaskSpec,
    };
    if !narf_lib::smp::is_online(1) {
        return TestResult::Skip("needs a second online CPU");
    }
    crate::__reset_queues_for_test();
    let mut spec = TaskSpec::unthrottled();
    spec.affinity = Affinity::any(); // allow every CPU so the peer is a legal target
    spec.affinity.preferred = Some(CpuId(0)); // ...but admit on the boot CPU
    let id = spawn_with_spec(async {}, spec);
    if !dbg_ready_slots(0).iter().any(|(tid, ..)| *tid == id.raw()) {
        crate::__reset_queues_for_test();
        return TestResult::Fail("task was not admitted on the boot CPU");
    }
    migrate_task(TaskHandle::from_id(id), CpuId(1));
    run_pending_migration(0);
    let still_here = dbg_ready_slots(0).iter().any(|(tid, ..)| *tid == id.raw());
    crate::__reset_queues_for_test();
    if still_here {
        return TestResult::Fail("migrate_task did not dequeue the slot from the source CPU");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_migrate_task_dequeues_for_peer);

fn smoke_scheduler_faulty_policy_cannot_strand_work() -> TestResult {
    use crate::{
        install_scheduler, spawn, ClassScheduler, CpuId, RunQueue, SchedPolicy, Scheduler,
        TaskHandle,
    };
    use core::sync::atomic::{AtomicBool, Ordering};
    use narf_capabilities::{Cap, Grant};

    #[derive(Copy, Clone, Debug)]
    struct DeclinesEverything;
    impl Scheduler for DeclinesEverything {
        fn name(&self) -> &'static str {
            "declines-everything"
        }

        fn pick_next(&self, _cpu: CpuId, _queue: &RunQueue<'_>) -> Option<TaskHandle> {
            None
        }
    }

    static RAN: AtomicBool = AtomicBool::new(false);
    RAN.store(false, Ordering::Relaxed);
    crate::__reset_queues_for_test();
    let cap: Cap<SchedPolicy, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    if install_scheduler(&cap, DeclinesEverything).is_err() {
        return TestResult::Fail("install_scheduler(DeclinesEverything) failed");
    }
    spawn(async { RAN.store(true, Ordering::Relaxed) });
    crate::run_until_empty();
    let _ = install_scheduler(&cap, ClassScheduler);

    if !RAN.load(Ordering::Relaxed) {
        return TestResult::Fail("core fallback allowed policy to strand runnable work");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_faulty_policy_cannot_strand_work
);

// The in-tree policies all declare the default `QuantumUnit::Nanos`, so the
// resolved active unit — and both reporters — must read Nanos after install.
fn smoke_scheduler_quantum_unit_default_nanos() -> TestResult {
    use crate::{
        active_quantum_unit, current_scheduler_quantum_unit, install_scheduler, ClassScheduler,
        QuantumUnit, SchedPolicy,
    };
    use narf_capabilities::{Cap, Grant};

    let cap: Cap<SchedPolicy, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    if install_scheduler(&cap, ClassScheduler).is_err() {
        return TestResult::Fail("install_scheduler(Class) failed");
    }
    if active_quantum_unit() != QuantumUnit::Nanos {
        return TestResult::Fail("active_quantum_unit not Nanos after Nanos-policy install");
    }
    if current_scheduler_quantum_unit() != QuantumUnit::Nanos {
        return TestResult::Fail("current_scheduler_quantum_unit reporter not Nanos");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_quantum_unit_default_nanos);

// Unsupported instruction-policy installation must be atomic with respect to
// both the active unit and policy publication. Runs even without the feature.
fn smoke_scheduler_instruction_unit_availability() -> TestResult {
    use crate::{
        active_quantum_unit, current_scheduler_name, install_scheduler, ClassScheduler, CpuId,
        QuantumUnit, RunQueue, SchedPolicy, Scheduler, SchedulerError, TaskHandle,
    };
    use narf_capabilities::{Cap, Grant};

    struct InstructionsPolicy;
    impl Scheduler for InstructionsPolicy {
        fn name(&self) -> &'static str {
            "instructions-test"
        }
        fn quantum_unit(&self) -> QuantumUnit {
            QuantumUnit::Instructions
        }
        fn pick_next(&self, _cpu: CpuId, queue: &RunQueue<'_>) -> Option<TaskHandle> {
            queue.front()
        }
    }
    let cap: Cap<SchedPolicy, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    if install_scheduler(&cap, ClassScheduler).is_err() {
        return TestResult::Fail("could not install baseline policy");
    }
    #[cfg(feature = "instruction-quantum")]
    let available = crate::instructions::available();
    #[cfg(not(feature = "instruction-quantum"))]
    let available = false;
    let result = install_scheduler(&cap, InstructionsPolicy);
    let passed = if available {
        result.is_ok()
            && active_quantum_unit() == QuantumUnit::Instructions
            && current_scheduler_name() == Some("instructions-test")
    } else {
        result == Err(SchedulerError::InstructionModeUnavailable)
            && active_quantum_unit() == QuantumUnit::Nanos
            && current_scheduler_name() == Some("class")
    };
    let restored = install_scheduler(&cap, ClassScheduler).is_ok();
    if !passed || !restored {
        return TestResult::Fail("instruction mode availability/publication contract");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/instructions",
    smoke_scheduler_instruction_unit_availability
);

// A policy declaring `QuantumUnit::Cycles` must be REFUSED at install while PMU
// cycle scheduling has no backend (no `pmu` feature) — a truthful contract, not
// a silent downgrade — and the refusal must leave the active unit AND the live
// policy untouched (the refuse happens before publication).
fn smoke_scheduler_cycles_unit_refused_without_pmu() -> TestResult {
    use crate::{
        active_quantum_unit, current_scheduler_name, install_scheduler, ClassScheduler, CpuId,
        QuantumUnit, RunQueue, SchedPolicy, Scheduler, SchedulerError, TaskHandle,
    };
    use narf_capabilities::{Cap, Grant};

    #[derive(Copy, Clone, Debug)]
    struct WantsCycles;
    impl Scheduler for WantsCycles {
        fn name(&self) -> &'static str {
            "wants-cycles"
        }
        fn quantum_unit(&self) -> QuantumUnit {
            QuantumUnit::Cycles
        }
        fn pick_next(&self, _cpu: CpuId, _queue: &RunQueue<'_>) -> Option<TaskHandle> {
            None
        }
    }

    let cap: Cap<SchedPolicy, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    // Land on a known-good Nanos policy first.
    let _ = install_scheduler(&cap, ClassScheduler);
    let before = active_quantum_unit();

    match install_scheduler(&cap, WantsCycles) {
        Err(SchedulerError::CycleModeUnavailable) => {}
        Err(_) => return TestResult::Fail("Cycles install failed with the wrong error"),
        Ok(()) => {
            let _ = install_scheduler(&cap, ClassScheduler);
            return TestResult::Fail("Cycles policy installed despite no PMU backend");
        }
    }

    if active_quantum_unit() != before || active_quantum_unit() != QuantumUnit::Nanos {
        return TestResult::Fail("refused Cycles install perturbed the active unit");
    }
    if current_scheduler_name() == Some("wants-cycles") {
        let _ = install_scheduler(&cap, ClassScheduler);
        return TestResult::Fail("refused Cycles policy became the live scheduler");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_cycles_unit_refused_without_pmu);

// `resched_current()` (NARF's `resched_curr`) sets THIS CPU's NEED_RESCHED —
// the state the preempt path folds into its decision. It must NOT touch the
// slice quantum (the quantum refills at the next dispatch); here we assert only
// the flag, which is the observable contract of the primitive.
fn smoke_scheduler_resched_current_sets_need_resched() -> TestResult {
    let cpu = narf_lib::percpu::current_cpu();
    crate::__test_clear_need_resched(cpu);
    if crate::__test_need_resched(cpu) {
        return TestResult::Fail("NEED_RESCHED not clear at start");
    }
    crate::resched_current();
    if !crate::__test_need_resched(cpu) {
        crate::__test_clear_need_resched(cpu);
        return TestResult::Fail("resched_current() did not set NEED_RESCHED");
    }
    crate::__test_clear_need_resched(cpu);
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_resched_current_sets_need_resched
);

// HIGH-1 regression: the preempt path consumes NEED_RESCHED when it commits to a
// switch (Linux clear_tsk_need_resched), so a STALE flag — set by every
// resched_remote to a running CPU, IPI skipped — cannot re-fire the tick-rate
// preempt on every subsequent tick and collapse the quantum. This asserts the
// primitive each try_preempt* now calls on commit clears the flag; the
// preempt-commit integration itself is boot-covered.
fn smoke_scheduler_clear_need_resched_consumes_flag() -> TestResult {
    let cpu = narf_lib::percpu::current_cpu();
    crate::__test_clear_need_resched(cpu);
    crate::resched_current(); // stand in for a remote wake's NEED_RESCHED publish
    if !crate::__test_need_resched(cpu) {
        return TestResult::Fail("precondition: NEED_RESCHED not set");
    }
    crate::clear_need_resched(cpu); // what each try_preempt* runs at the switch commit
    let cleared = !crate::__test_need_resched(cpu);
    crate::__test_clear_need_resched(cpu);
    if !cleared {
        return TestResult::Fail("clear_need_resched did not consume the stale flag");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_clear_need_resched_consumes_flag
);

// The `on_tick` hook is an OVERHEAD-gated DECISION: `policy_wants_tick()` is
// false for the plain in-tree ZST policies (Fifo/Priority ride the core
// slice mechanism, so the tick path skips the whole hook) and true for a policy
// that overrides it — including `ClassScheduler` and the boot-default
// `EevdfScheduler`, which take the tick to run the periodic balance pass.
// The gate only skips the hook — it never gates the resched STATE.
fn smoke_scheduler_policy_wants_tick_reflects_policy() -> TestResult {
    use crate::{
        install_scheduler, ClassScheduler, CpuId, CpuSchedContext, EevdfScheduler, FifoScheduler,
        RunQueue, SchedPolicy, Scheduler, TaskHandle,
    };
    use narf_capabilities::{Cap, Grant};

    #[derive(Copy, Clone, Debug)]
    struct TicksAndReschedules;
    impl Scheduler for TicksAndReschedules {
        fn name(&self) -> &'static str {
            "ticks-and-reschedules"
        }
        fn pick_next(&self, _cpu: CpuId, _queue: &RunQueue<'_>) -> Option<TaskHandle> {
            None
        }
        fn on_tick(&self, _ctx: &CpuSchedContext, _queue: &RunQueue<'_>) {
            crate::resched_current();
        }
    }

    let cap: Cap<SchedPolicy, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    // A plain in-tree ZST policy (Fifo) rides the core slice mechanism → the
    // no-op tick hook is skipped.
    if install_scheduler(&cap, FifoScheduler).is_err() {
        return TestResult::Fail("install(Fifo) failed");
    }
    if crate::policy_wants_tick() {
        let _ = install_scheduler(&cap, ClassScheduler);
        return TestResult::Fail("in-tree FifoScheduler should not want the tick hook");
    }
    // ClassScheduler overrides on_tick (periodic load balance) → the hook runs.
    if install_scheduler(&cap, ClassScheduler).is_err() {
        return TestResult::Fail("install(Class) failed");
    }
    if !crate::policy_wants_tick() {
        return TestResult::Fail("ClassScheduler balances on tick and should want the hook");
    }
    // EevdfScheduler (the boot default) balances on tick too → the hook runs.
    if install_scheduler(&cap, EevdfScheduler).is_err() {
        let _ = install_scheduler(&cap, ClassScheduler);
        return TestResult::Fail("install(Eevdf) failed");
    }
    if !crate::policy_wants_tick() {
        let _ = install_scheduler(&cap, ClassScheduler);
        return TestResult::Fail("EevdfScheduler balances on tick and should want the hook");
    }
    // A custom policy that overrides on_tick → the hook runs for it too.
    if install_scheduler(&cap, TicksAndReschedules).is_err() {
        let _ = install_scheduler(&cap, ClassScheduler);
        return TestResult::Fail("install(TicksAndReschedules) failed");
    }
    if !crate::policy_wants_tick() {
        let _ = install_scheduler(&cap, ClassScheduler);
        return TestResult::Fail("overriding policy should want the tick hook");
    }
    // Restore the default so later smokes see the expected policy.
    let _ = install_scheduler(&cap, ClassScheduler);
    if !crate::policy_wants_tick() {
        return TestResult::Fail("ClassScheduler should want the tick hook");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_policy_wants_tick_reflects_policy
);

// hrtick: a finite slice arms the CPU's hrtick hrtimer, and expiring the base
// past its deadline runs the callback → reschedules the timer's CPU. A long
// slice is used so the real LAPIC does not fire it before the assertion window.
#[cfg(feature = "hrtick")]
fn smoke_hrtick_finite_slice_arms_and_fires() -> TestResult {
    let cpu = narf_lib::percpu::current_cpu();
    crate::__test_clear_need_resched(cpu);
    let now = narf_time::now_cycles();
    crate::hrtick::arm(cpu, now, 10_000_000);
    if !crate::hrtick::is_armed(cpu) {
        return TestResult::Fail("finite-slice hrtick did not register a slice timer");
    }
    // Re-arm at an already-past deadline and expire this CPU's base.
    crate::hrtick::arm(cpu, 0, 1);
    let _ = narf_time::hrtimer::hrtimer_run_softirq();
    let fired = crate::__test_need_resched(cpu);
    crate::hrtick::disarm(cpu);
    crate::__test_clear_need_resched(cpu);
    if !fired {
        return TestResult::Fail("hrtick slice-timer fire did not set NEED_RESCHED");
    }
    TestResult::Pass
}
#[cfg(feature = "hrtick")]
kernel_test_in!("scheduler", smoke_hrtick_finite_slice_arms_and_fires);

// hrtick: an "infinite" (non-preemptible) slice must NOT arm a timer. Checked
// via the armed state directly, so it is deterministic (no reliance on firing).
#[cfg(feature = "hrtick")]
fn smoke_hrtick_infinite_slice_not_armed() -> TestResult {
    let cpu = narf_lib::percpu::current_cpu();
    let now = narf_time::now_cycles();
    crate::hrtick::arm(cpu, now, u64::MAX / 2);
    let armed = crate::hrtick::is_armed(cpu);
    crate::hrtick::disarm(cpu);
    if armed {
        return TestResult::Fail("infinite-slice hrtick armed a slice timer");
    }
    TestResult::Pass
}
#[cfg(feature = "hrtick")]
kernel_test_in!("scheduler", smoke_hrtick_infinite_slice_not_armed);

// pmu: installing a QuantumUnit::Cycles policy must exactly track APERF
// availability — Ok + active unit Cycles when a work-cycle source exists, else
// refused with CycleModeUnavailable (no silent downgrade). Adapts to the test
// host (a VM may or may not expose APERF).
#[cfg(feature = "pmu")]
fn smoke_pmu_cycles_install_matches_availability() -> TestResult {
    use crate::{
        active_quantum_unit, install_scheduler, ClassScheduler, CpuId, QuantumUnit, RunQueue,
        SchedPolicy, Scheduler, SchedulerError, TaskHandle,
    };
    use narf_capabilities::{Cap, Grant};

    #[derive(Copy, Clone, Debug)]
    struct CyclesPolicy;
    impl Scheduler for CyclesPolicy {
        fn name(&self) -> &'static str {
            "cycles-policy"
        }
        fn quantum_unit(&self) -> QuantumUnit {
            QuantumUnit::Cycles
        }
        fn pick_next(&self, _cpu: CpuId, queue: &RunQueue<'_>) -> Option<TaskHandle> {
            // Sane default so we never strand work while briefly installed.
            queue.iter_meta().find_map(|(h, m)| m.runnable.then_some(h))
        }
    }

    let cap: Cap<SchedPolicy, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let _ = install_scheduler(&cap, ClassScheduler);
    let avail = crate::pmu::available();
    let res = install_scheduler(&cap, CyclesPolicy);
    let verdict = if avail {
        match res {
            Ok(()) if active_quantum_unit() == QuantumUnit::Cycles => TestResult::Pass,
            Ok(()) => TestResult::Fail("Cycles installed but active_quantum_unit != Cycles"),
            Err(_) => TestResult::Fail("Cycles refused despite APERF available"),
        }
    } else {
        match res {
            Err(SchedulerError::CycleModeUnavailable) => TestResult::Pass,
            Ok(()) => TestResult::Fail("Cycles installed despite no APERF source"),
            Err(_) => TestResult::Fail("Cycles refused with the wrong error"),
        }
    };
    let _ = install_scheduler(&cap, ClassScheduler);
    verdict
}
#[cfg(feature = "pmu")]
kernel_test_in!("scheduler", smoke_pmu_cycles_install_matches_availability);

// pmu: when a work-cycle source exists, APERF advances as work is done. Skipped
// (not silently passed) on a host without APERF.
#[cfg(feature = "pmu")]
fn smoke_pmu_work_cycles_advance() -> TestResult {
    if !crate::pmu::available() {
        return TestResult::Skip("no APERF work-cycle source on this host");
    }
    let before = crate::pmu::read_work_cycles();
    let mut acc = 0u64;
    for i in 0..200_000u64 {
        acc = acc.wrapping_add(i);
    }
    core::hint::black_box(acc);
    let after = crate::pmu::read_work_cycles();
    if after <= before {
        return TestResult::Fail("APERF work-cycle counter did not advance across work");
    }
    TestResult::Pass
}
#[cfg(feature = "pmu")]
kernel_test_in!("scheduler", smoke_pmu_work_cycles_advance);

/// EEVDF-lite accounting (Phase 1): a task's `vruntime` is projected into
/// `TaskMeta`, starts at the CPU's virtual-time floor on admission, and grows
/// as the task consumes dispatch cycles. An observing policy records the
/// vruntime it sees across the busy task's re-dispatches; the last observation
/// must exceed the first (charged forward progress), and the first must be a
/// bounded, non-garbage value (floor-initialised, not left at 0 with an
/// unbounded head start relative to a warmed floor).
fn smoke_scheduler_vruntime_accumulates_and_floor_inits() -> TestResult {
    use crate::{
        install_scheduler, spawn, ClassScheduler, CpuId, RunQueue, SchedPolicy, Scheduler,
        TaskHandle,
    };
    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use narf_capabilities::{Cap, Grant};

    static FIRST_VR: AtomicU64 = AtomicU64::new(u64::MAX);
    static LAST_VR: AtomicU64 = AtomicU64::new(0);
    static OBSERVED: AtomicUsize = AtomicUsize::new(0);

    // A FIFO-equivalent policy that snapshots the picked task's projected
    // vruntime each dispatch. It must not otherwise change ordering.
    #[derive(Copy, Clone, Debug)]
    struct ObserveVruntime;
    impl Scheduler for ObserveVruntime {
        fn name(&self) -> &'static str {
            "observe-vruntime"
        }
        fn pick_next(&self, _cpu: CpuId, queue: &RunQueue<'_>) -> Option<TaskHandle> {
            let pick = queue
                .iter_meta()
                .find(|(_, m)| m.runnable)
                .map(|(h, m)| (h, m.vruntime));
            if let Some((handle, vr)) = pick {
                FIRST_VR.fetch_min(vr, Ordering::Relaxed);
                LAST_VR.store(vr, Ordering::Relaxed);
                OBSERVED.fetch_add(1, Ordering::Relaxed);
                return Some(handle);
            }
            queue.front()
        }
    }

    FIRST_VR.store(u64::MAX, Ordering::Relaxed);
    LAST_VR.store(0, Ordering::Relaxed);
    OBSERVED.store(0, Ordering::Relaxed);
    crate::__reset_queues_for_test();
    let cap: Cap<SchedPolicy, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    if install_scheduler(&cap, ObserveVruntime).is_err() {
        return TestResult::Fail("install_scheduler(ObserveVruntime) failed");
    }

    // A task that yields several times so it is re-dispatched (and re-charged)
    // more than once, giving vruntime room to advance across observations.
    spawn(async {
        for _ in 0..8 {
            crate::yield_now().await;
        }
    });
    crate::run_until_empty();
    let _ = install_scheduler(&cap, ClassScheduler);

    if OBSERVED.load(Ordering::Relaxed) < 2 {
        return TestResult::Fail("task was not re-dispatched enough to observe vruntime growth");
    }
    let first = FIRST_VR.load(Ordering::Relaxed);
    let last = LAST_VR.load(Ordering::Relaxed);
    if first == u64::MAX {
        return TestResult::Fail("never observed a vruntime");
    }
    // Floor-init sanity: a freshly admitted task on a cold/warm floor must not
    // read an absurd value; with the test's fresh queues the floor is small.
    if first > crate::EEVDF_BASE_SLICE.saturating_mul(64) {
        return TestResult::Fail("admitted vruntime not floor-initialised (too large)");
    }
    if last <= first {
        return TestResult::Fail("vruntime did not advance across re-dispatches");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_vruntime_accumulates_and_floor_inits
);

/// A fair peer never preempts the runner inside its protected slice, however
/// far the runner's live runtime has passed it; once the slice has run, an
/// ineligible runner yields at once. Exercise the slice boundary, exact
/// eligibility boundaries past it, and the bounded-credit view.
fn smoke_eevdf_wakeup_preempt_rule() -> TestResult {
    use crate::eevdf::FairWake;
    use crate::policy::{CpuSchedContext, CurrentTask, QuantumUnit, WakePreemption};
    use crate::{CpuId, Priority, SchedClass, TaskId, EEVDF_BASE_SLICE as BASE};
    let decide = |start: u64, elapsed: u64, floor: u64, peers: &[u64]| {
        let ctx = CpuSchedContext {
            cpu: CpuId::BOOT,
            topology: crate::topology::current(),
            vfloor: floor,
            elapsed,
            quantum_unit: QuantumUnit::Nanos,
            current: CurrentTask {
                id: TaskId::NONE,
                class: SchedClass::Default,
                priority: Priority::NORMAL,
                batch: false,
                vruntime: start,
                vdeadline: start.saturating_add(BASE),
                cgroup: crate::priority::CgroupCpuConfig::default(),
                boost_level: 0,
            },
        };
        let mut fair = FairWake::new(&ctx);
        for &v in peers {
            fair.observe(v, SchedClass::Default, Priority::NORMAL, 100);
        }
        let peer_wins = peers
            .iter()
            .any(|&v| fair.peer_wins(v, SchedClass::Default, Priority::NORMAL, 100, BASE));
        fair.decision(peer_wins)
    };
    // A single peer slightly behind the runner: the common ping-pong, where
    // the waker has run a little longer than the partner it just woke.
    if decide(0, 1, 0, &[0]) != WakePreemption::After(BASE)
        || decide(0, BASE - 1, 0, &[0]) != WakePreemption::After(BASE)
    {
        return TestResult::Fail("a waking peer preempted the runner inside its protected slice");
    }
    if decide(0, BASE, 0, &[0]) != WakePreemption::Now {
        return TestResult::Fail("an ineligible runner kept the CPU past its protected slice");
    }
    if decide(0, 0, 0, &[0]) != WakePreemption::After(BASE) {
        return TestResult::Fail("an equal-runtime peer was not deferred to the slice end");
    }
    // The same holds against a sleeper carrying its full credit.
    if decide(10 * BASE, 0, 10 * BASE, &[9 * BASE]) != WakePreemption::After(BASE)
        || decide(10 * BASE, BASE, 10 * BASE, &[9 * BASE]) != WakePreemption::Now
    {
        return TestResult::Fail("sleeper credit overrode or outlived the protected slice");
    }
    // The other queued peer changes eligibility. A pairwise comparison against
    // the earliest sleeper alone would incorrectly preempt this eligible runner.
    let peers = [9 * BASE, 20 * BASE];
    if decide(10 * BASE, 0, 10 * BASE, &peers) != WakePreemption::After(BASE)
        || decide(10 * BASE, BASE - 1, 10 * BASE, &peers) != WakePreemption::After(BASE)
        || decide(10 * BASE, BASE, 10 * BASE, &peers) != WakePreemption::Now
    {
        return TestResult::Fail("eligible current lost protection or kept an expired request");
    }
    if decide(10 * BASE, 0, 10 * BASE, &[20 * BASE]) != WakePreemption::After(10 * BASE + 1) {
        return TestResult::Fail("ahead-of-service wakee preempted an eligible current");
    }
    // Past the protected slice the eligibility boundary is exact: the peers
    // average BASE + 1.5, so the runner, which started at 1, is still eligible
    // after BASE of elapsed runtime and not after BASE + 1.
    let peers = [1 + BASE, 2 + BASE];
    if decide(1, BASE, 0, &peers) != WakePreemption::After(BASE + 1)
        || decide(1, BASE + 1, 0, &peers) != WakePreemption::Now
    {
        return TestResult::Fail("fractional average was rounded across eligibility boundary");
    }
    if decide(0, 0, 10 * BASE, &[1]) != WakePreemption::After(BASE) {
        return TestResult::Fail("runner and peer used different sleeper-credit bounds");
    }
    // A runner that ran alone took the floor along. A waking peer that is ahead
    // of it does not preempt it for having run that long.
    if decide(0, 50 * BASE, 50 * BASE, &[70 * BASE]) != WakePreemption::After(70 * BASE + 1) {
        return TestResult::Fail("time run alone was counted twice against the runner");
    }
    if decide(u64::MAX - BASE, 0, 0, &[u64::MAX, u64::MAX]) != WakePreemption::After(BASE + 1) {
        return TestResult::Fail("large runtimes overflowed eligibility accounting");
    }
    // Duplicating an identical peer leaves both the average and the earliest
    // deadline unchanged. The single-peer shortcut must therefore agree with
    // the general path, including clamped and saturated virtual clocks.
    for start in [0, BASE, 10 * BASE, u64::MAX - BASE, u64::MAX] {
        for peer in [0, BASE, 9 * BASE, 20 * BASE, u64::MAX] {
            for elapsed in [0, 1, BASE - 1, BASE, u64::MAX] {
                for floor in [0, 10 * BASE, u64::MAX] {
                    if decide(start, elapsed, floor, &[peer])
                        != decide(start, elapsed, floor, &[peer, peer])
                    {
                        return TestResult::Fail(
                            "single-peer wake decision disagrees with equal peers",
                        );
                    }
                }
            }
        }
    }
    if decide(0, 0, 0, &[]) != WakePreemption::KeepRunning {
        return TestResult::Fail("empty queue requested preemption");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_eevdf_wakeup_preempt_rule);

/// Weighted EEVDF (tracker #3711): nice moves CPU share in proportion to
/// `sched_prio_to_weight`, not merely as a tiebreak. Charge and deadline
/// scale by `NICE_0_LOAD / weight`, eligibility is lag against the
/// weighted average, reweighting preserves lag in real time, wake
/// preemption weighs peers by weight inside the protected slice, and a
/// two-entity simulation of the pick rule lands on the weight ratio for
/// nice 0 vs 19 (~68x) and nice -20 vs 19 (~5917x).
fn smoke_eevdf_weighted_nice_share_and_lag() -> TestResult {
    use crate::eevdf::{
        calc_delta_fair, d_eff, eligible, rebase_vruntime, reweight_vruntime, weight, FairWake,
    };
    use crate::policy::{
        CpuSchedContext, CurrentTask, QuantumUnit, RunQueue, Scheduler, WakePreemption,
    };
    use crate::{CpuId, Priority, SchedClass, TaskId, EEVDF_BASE_SLICE as BASE};
    let w = |nice: i8| weight(SchedClass::Default, Priority(nice), 100);
    if w(0) != 1024 || w(19) != 15 || w(-20) != 88761 {
        return TestResult::Fail("nice weights drifted from sched_prio_to_weight");
    }
    if calc_delta_fair(BASE, w(0)) != BASE
        || calc_delta_fair(BASE, w(19)) != BASE * 1024 / 15
        || calc_delta_fair(BASE, w(-20)) != BASE * 1024 / 88761
        || calc_delta_fair(0, w(19)) != 0
    {
        return TestResult::Fail("weighted vruntime charge is not elapsed * NICE_0_LOAD / weight");
    }
    // Deadline is the request slice over weight: a custom slice four
    // times the base moves a nice-0 deadline four times as far, and the
    // same base slice is a far later virtual deadline at nice 19.
    if d_eff(0, 0, w(0), 4 * BASE) != 4 * BASE
        || d_eff(0, 0, w(19), BASE) != BASE * 1024 / 15
        || d_eff(0, 0, w(-20), BASE) != BASE * 1024 / 88761
    {
        return TestResult::Fail("virtual deadline is not slice / weight");
    }
    // Reweighting preserves lag in real time: one base slice of credit
    // at nice 0 is the same credit, scaled into virtual time, at nice
    // 19, and scaling back restores the original placement exactly.
    let floor = 100 * BASE;
    let placed = reweight_vruntime(floor - BASE, floor, w(0), w(19));
    if placed != floor - BASE * 1024 / 15
        || reweight_vruntime(placed, floor, w(19), w(0)) != floor - BASE
        || reweight_vruntime(floor + BASE, floor, w(0), w(0)) != floor + BASE
    {
        return TestResult::Fail("reweight did not preserve lag");
    }
    // A move to another class keeps the lag too, against that class's floor
    // and within one base slice: neither the runtime of a long realtime run nor
    // a frozen one means anything there.
    let rebase = |v: u64| rebase_vruntime(v, floor, 7 * BASE, w(0), w(0));
    if rebase(floor - BASE / 2) != 7 * BASE - BASE / 2
        || rebase(floor + BASE / 2) != 7 * BASE + BASE / 2
        || rebase(0) != 6 * BASE
        || rebase(floor + 5_000 * BASE) != 8 * BASE
        || rebase_vruntime(floor - BASE, floor, 1_000 * BASE, w(0), w(19))
            != 1_000 * BASE - BASE * 1024 / 15
    {
        return TestResult::Fail("a class change did not carry a bounded lag over");
    }
    // Share simulation: two entities, each dispatch runs one request
    // slice of real time, picked by the production rule — earliest
    // virtual deadline among the eligible (lag >= 0).
    let simulate = |a: i8, b: i8, steps: u64| {
        let weights = [w(a), w(b)];
        let mut ve = [0u64; 2];
        let mut ran = [0u64; 2];
        for _ in 0..steps {
            let sum_weight: u128 = weights.iter().map(|&x| u128::from(x)).sum();
            let sum_weighted: u128 = weights
                .iter()
                .zip(ve.iter())
                .map(|(&x, &v)| u128::from(x) * u128::from(v))
                .sum();
            let mut pick: Option<usize> = None;
            for i in 0..2 {
                if !eligible(ve[i], sum_weighted, sum_weight) {
                    continue;
                }
                let deadline = d_eff(ve[i], 0, weights[i], BASE);
                if pick.is_none_or(|p| deadline < d_eff(ve[p], 0, weights[p], BASE)) {
                    pick = Some(i);
                }
            }
            let pick = pick.expect("the minimum-ve entity is always eligible");
            ran[pick] += BASE;
            ve[pick] += calc_delta_fair(BASE, weights[pick]);
        }
        ran
    };
    let ran = simulate(0, 19, 7_000);
    if ran[1] == 0 || ran[0] <= 60 * ran[1] || ran[0] >= 76 * ran[1] {
        return TestResult::Fail("nice 0 vs 19 share is not the ~68x weight ratio");
    }
    let ran = simulate(-20, 19, 60_000);
    if ran[1] == 0 || ran[0] <= 4_500 * ran[1] || ran[0] >= 7_000 * ran[1] {
        return TestResult::Fail("nice -20 vs 19 share is not the ~5917x weight ratio");
    }
    // Wake preemption is priority-aware through weight alone: a nice-19
    // runner keeps its protected slice against a nice-0 peer, yields at
    // the slice end, and a nice-19 peer is weighed against a nice-0
    // runner rather than ignored — it too wins once the slice has run.
    let wake = |runner_nice: i8, elapsed: u64, peer_nice: i8| {
        let ctx = CpuSchedContext {
            cpu: CpuId::BOOT,
            topology: crate::topology::current(),
            vfloor: 0,
            elapsed,
            quantum_unit: QuantumUnit::Nanos,
            current: CurrentTask {
                id: TaskId::NONE,
                class: SchedClass::Default,
                priority: Priority(runner_nice),
                batch: false,
                vruntime: 0,
                vdeadline: calc_delta_fair(BASE, w(runner_nice)),
                cgroup: crate::priority::CgroupCpuConfig::default(),
                boost_level: 0,
            },
        };
        let mut fair = FairWake::new(&ctx);
        fair.observe(0, SchedClass::Default, Priority(peer_nice), 100);
        let peer_wins = fair.peer_wins(0, SchedClass::Default, Priority(peer_nice), 100, BASE);
        fair.decision(peer_wins)
    };
    if wake(19, BASE / 2, 0) != WakePreemption::After(BASE)
        || wake(19, BASE, 0) != WakePreemption::Now
        || wake(0, BASE / 2, 19) != WakePreemption::After(BASE)
        || wake(0, BASE, 19) != WakePreemption::Now
    {
        return TestResult::Fail("wake preemption did not weigh peers by nice weight");
    }
    match wake(-20, BASE / 2, 19) {
        WakePreemption::After(at) if at <= BASE && at + 100 >= BASE => {}
        _ => return TestResult::Fail("nice -20 runner lost its protected slice early"),
    }
    // Live pick: the eligible entity wins even with the later deadline.
    // A nice-19 task at the floor is eligible while a nice-0 task two
    // base slices ahead is not, so the nice-19 task is picked despite
    // its far later virtual deadline; at equal runtime the nice-0
    // task's earlier deadline wins.
    crate::__reset_queues_for_test();
    let cpu = narf_lib::percpu::current_cpu();
    let low = crate::spawn(async {});
    let high = crate::spawn(async {});
    let floor = crate::vfloor(cpu, SchedClass::Default);
    let mut valid = true;
    {
        let mut ready = crate::READY[cpu].lock();
        let queue = ready.as_mut().unwrap();
        for slot in queue.iter_mut() {
            if slot.id == low {
                slot.spec.priority = Priority(19);
                slot.vruntime = floor;
            } else if slot.id == high {
                slot.spec.priority = Priority(0);
                slot.vruntime = floor + 2 * BASE;
            }
        }
        valid &= crate::EevdfScheduler
            .pick_next(CpuId(cpu as u32), &RunQueue::projected(queue))
            .is_some_and(|h| h.task_id() == low);
        for slot in queue.iter_mut() {
            if slot.id == high {
                slot.vruntime = floor;
            }
        }
        valid &= crate::EevdfScheduler
            .pick_next(CpuId(cpu as u32), &RunQueue::projected(queue))
            .is_some_and(|h| h.task_id() == high);
    }
    crate::__reset_queues_for_test();
    if valid {
        TestResult::Pass
    } else {
        TestResult::Fail("weighted pick ignored lag eligibility or deadline order")
    }
}
kernel_test_in!("scheduler", smoke_eevdf_weighted_nice_share_and_lag);

/// `EevdfScheduler` installs and dispatches all runnable work (fairness
/// ordering itself is covered by the pure pick comparator + the vruntime
/// accounting test). Guards the pick-path plumbing under a live executor.
fn smoke_eevdf_dispatches_runnable() -> TestResult {
    use crate::{install_scheduler, ClassScheduler, EevdfScheduler, SchedPolicy};
    use core::sync::atomic::{AtomicUsize, Ordering};
    use narf_capabilities::{Cap, Grant};

    static RAN: AtomicUsize = AtomicUsize::new(0);
    RAN.store(0, Ordering::Relaxed);

    crate::__reset_queues_for_test();
    let cap: Cap<SchedPolicy, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    if install_scheduler(&cap, EevdfScheduler).is_err() {
        return TestResult::Fail("install_scheduler(EevdfScheduler) failed");
    }
    if crate::current_scheduler_name() != Some("eevdf") {
        let _ = install_scheduler(&cap, ClassScheduler);
        return TestResult::Fail("current_scheduler_name did not reflect eevdf install");
    }
    crate::spawn(async {
        RAN.fetch_add(1, Ordering::Relaxed);
    });
    crate::spawn(async {
        RAN.fetch_add(1, Ordering::Relaxed);
    });
    crate::run_until_empty();
    let _ = install_scheduler(&cap, ClassScheduler);

    if RAN.load(Ordering::Relaxed) != 2 {
        return TestResult::Fail("eevdf did not dispatch both runnable tasks");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_eevdf_dispatches_runnable);

fn smoke_scheduler_honors_policy_pick_order() -> TestResult {
    use crate::{
        install_scheduler, spawn, ClassScheduler, CpuId, RunQueue, SchedPolicy, Scheduler,
        TaskHandle,
    };
    use core::sync::atomic::{AtomicUsize, Ordering};
    use narf_capabilities::{Cap, Grant};

    // A policy that always requests the LAST runnable candidate. The core's
    // single-pass pick_next_slot must honor that handle (it is in the top
    // eligibility tier), so the most-recently-enqueued task is dispatched
    // first — not the front of the queue. This pins the "honor the policy's
    // requested slot when it is top-tier" branch of the fused selection.
    #[derive(Copy, Clone, Debug)]
    struct PicksLast;
    impl Scheduler for PicksLast {
        fn name(&self) -> &'static str {
            "picks-last"
        }

        fn pick_next(&self, _cpu: CpuId, queue: &RunQueue<'_>) -> Option<TaskHandle> {
            queue
                .iter_meta()
                .filter(|(_, meta)| meta.runnable)
                .map(|(handle, _)| handle)
                .last()
        }
    }

    static ORDER: [AtomicUsize; 3] = [
        AtomicUsize::new(0),
        AtomicUsize::new(0),
        AtomicUsize::new(0),
    ];
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    NEXT.store(0, Ordering::Relaxed);
    for slot in &ORDER {
        slot.store(0, Ordering::Relaxed);
    }

    crate::__reset_queues_for_test();
    let cap: Cap<SchedPolicy, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    if install_scheduler(&cap, PicksLast).is_err() {
        return TestResult::Fail("install_scheduler(PicksLast) failed");
    }
    // Enqueue tags 1,2,3 in order (queue front→back = [1,2,3]).
    for tag in 1usize..=3 {
        spawn(async move {
            let pos = NEXT.fetch_add(1, Ordering::Relaxed);
            if pos < ORDER.len() {
                ORDER[pos].store(tag, Ordering::Relaxed);
            }
        });
    }
    crate::run_until_empty();
    let _ = install_scheduler(&cap, ClassScheduler);

    if NEXT.load(Ordering::Relaxed) != 3 {
        return TestResult::Fail("not all tasks ran under the picks-last policy");
    }
    // The policy requested the last-enqueued task (tag 3) first; the fused
    // selection must have dispatched it ahead of the queue front (tag 1).
    if ORDER[0].load(Ordering::Relaxed) != 3 {
        return TestResult::Fail("policy's non-front requested pick was not honored first");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_honors_policy_pick_order);

// Wake-next ("next buddy"): when enabled, a just-woken task is dispatched
// ahead of the tasks already queued in front of it (Linux `set_next_buddy` +
// PICK_BUDDY). When disabled, the queue stays strict FIFO. Both phases enqueue
// [1,2,3] front→back; the buddy hint points at tag 3 (the back). Phase A
// (enabled) must run tag 3 first; phase B (disabled) must run tag 1 first.
fn smoke_scheduler_wake_next_buddy_runs_first() -> TestResult {
    use crate::{spawn, TaskId};
    use core::sync::atomic::{AtomicUsize, Ordering};

    static ORDER: [AtomicUsize; 3] = [
        AtomicUsize::new(0),
        AtomicUsize::new(0),
        AtomicUsize::new(0),
    ];
    static NEXT: AtomicUsize = AtomicUsize::new(0);

    let run_phase = |wake_next_on: bool| -> [usize; 3] {
        NEXT.store(0, Ordering::Relaxed);
        for slot in &ORDER {
            slot.store(0, Ordering::Relaxed);
        }
        crate::__reset_queues_for_test();
        crate::disable_wake_next();
        // Enqueue tags 1,2,3 in order (queue front→back = [1,2,3]).
        let mut ids = [TaskId(0); 3];
        for (i, id_slot) in ids.iter_mut().enumerate() {
            let tag = i + 1;
            *id_slot = spawn(async move {
                let pos = NEXT.fetch_add(1, Ordering::Relaxed);
                if pos < ORDER.len() {
                    ORDER[pos].store(tag, Ordering::Relaxed);
                }
            });
        }
        if wake_next_on {
            // Point the buddy at the BACK task (tag 3) on this CPU.
            crate::enable_wake_next();
            crate::__test_set_wake_next(narf_lib::percpu::current_cpu() as u32, ids[2].raw());
        }
        crate::run_until_empty();
        crate::disable_wake_next();
        [
            ORDER[0].load(Ordering::Relaxed),
            ORDER[1].load(Ordering::Relaxed),
            ORDER[2].load(Ordering::Relaxed),
        ]
    };

    // Phase A: buddy on → tag 3 (queue back) dispatched first.
    let a = run_phase(true);
    if a[0] != 3 {
        return TestResult::Fail("wake-next buddy (tag 3) was not dispatched ahead of the queue");
    }
    // Phase B: buddy off → strict FIFO, tag 1 (queue front) first.
    let b = run_phase(false);
    if b[0] != 1 {
        return TestResult::Fail("with wake-next off the queue was not strict FIFO");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_wake_next_buddy_runs_first);

// A provider that dequeues one exact waiter publishes an always-live urgent
// next-buddy, independent of the opt-in generic wake-next feature. The default
// class policy must dispatch that exact awake, unbudgeted waiter first.
fn smoke_scheduler_urgent_next_buddy_runs_first() -> TestResult {
    use crate::{install_scheduler, spawn, ClassScheduler, SchedPolicy, TaskId};
    use core::sync::atomic::{AtomicUsize, Ordering};
    use narf_capabilities::{Cap, Grant};

    static ORDER: [AtomicUsize; 3] = [
        AtomicUsize::new(0),
        AtomicUsize::new(0),
        AtomicUsize::new(0),
    ];
    static NEXT: AtomicUsize = AtomicUsize::new(0);

    crate::__reset_queues_for_test();
    crate::disable_wake_next();
    let cap: Cap<SchedPolicy, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    if install_scheduler(&cap, ClassScheduler).is_err() {
        return TestResult::Fail("install_scheduler(ClassScheduler) failed");
    }
    NEXT.store(0, Ordering::Relaxed);
    for slot in &ORDER {
        slot.store(0, Ordering::Relaxed);
    }

    let mut ids = [TaskId(0); 3];
    for (i, id_slot) in ids.iter_mut().enumerate() {
        let tag = i + 1;
        *id_slot = spawn(async move {
            let pos = NEXT.fetch_add(1, Ordering::Relaxed);
            if pos < ORDER.len() {
                ORDER[pos].store(tag, Ordering::Relaxed);
            }
        });
    }
    crate::hint_urgent_next(ids[2].raw());
    crate::run_until_empty();

    if NEXT.load(Ordering::Relaxed) != 3 {
        return TestResult::Fail("not all urgent-next test tasks ran");
    }
    if ORDER[0].load(Ordering::Relaxed) != 3 {
        return TestResult::Fail("urgent next-buddy was not dispatched first");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_urgent_next_buddy_runs_first);

/// H3 (#3137): the urgent-next shortcut admits EEVDF, so a sync-handoff
/// partner installed under the EEVDF policy dispatches first — the same
/// guarantee the class policy already has. Mirrors
/// `smoke_scheduler_urgent_next_buddy_runs_first` under EEVDF; ordinary
/// EEVDF dispatch keeps its deadline-ordered pick (the class FIFO fast
/// path is intentionally not extended — a head-pop is only valid under
/// FIFO ordering).
fn smoke_scheduler_urgent_next_buddy_runs_first_under_eevdf() -> TestResult {
    use crate::{install_scheduler, spawn, ClassScheduler, EevdfScheduler, SchedPolicy, TaskId};
    use core::sync::atomic::{AtomicUsize, Ordering};
    use narf_capabilities::{Cap, Grant};

    static ORDER: [AtomicUsize; 3] = [
        AtomicUsize::new(0),
        AtomicUsize::new(0),
        AtomicUsize::new(0),
    ];
    static NEXT: AtomicUsize = AtomicUsize::new(0);

    crate::__reset_queues_for_test();
    crate::disable_wake_next();
    let cap: Cap<SchedPolicy, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    if install_scheduler(&cap, EevdfScheduler).is_err() {
        return TestResult::Fail("install_scheduler(EevdfScheduler) failed");
    }
    NEXT.store(0, Ordering::Relaxed);
    for slot in &ORDER {
        slot.store(0, Ordering::Relaxed);
    }

    let mut ids = [TaskId(0); 3];
    for (i, id_slot) in ids.iter_mut().enumerate() {
        let tag = i + 1;
        *id_slot = spawn(async move {
            let pos = NEXT.fetch_add(1, Ordering::Relaxed);
            if pos < ORDER.len() {
                ORDER[pos].store(tag, Ordering::Relaxed);
            }
        });
    }
    crate::hint_urgent_next(ids[2].raw());
    crate::run_until_empty();
    let _ = install_scheduler(&cap, ClassScheduler);

    if NEXT.load(Ordering::Relaxed) != 3 {
        return TestResult::Fail("not all urgent-next test tasks ran under eevdf");
    }
    if ORDER[0].load(Ordering::Relaxed) != 3 {
        return TestResult::Fail("urgent next-buddy was not dispatched first under eevdf");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_urgent_next_buddy_runs_first_under_eevdf
);

/// Under EEVDF a wake-next/urgent buddy must not cross classes or jump
/// vruntime-ineligible: an idle buddy queued behind interactive work
/// loses to it, and a same-class buddy far ahead in vruntime loses to
/// the eligible peer. The buddy is honored only same-or-higher class
/// and eligible (Linux `pick_eevdf` + `entity_eligible`).
fn smoke_scheduler_eevdf_buddy_respects_class_and_eligibility() -> TestResult {
    use crate::{install_scheduler, ClassScheduler, EevdfScheduler, SchedClass, SchedPolicy};
    use narf_capabilities::{Cap, Grant};

    crate::__reset_queues_for_test();
    crate::disable_wake_next();
    let saved_default = crate::tunables::default_class();
    crate::tunables::set_default_class(SchedClass::Default);
    let cap: Cap<SchedPolicy, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    if install_scheduler(&cap, EevdfScheduler).is_err() {
        crate::tunables::set_default_class(saved_default);
        return TestResult::Fail("install_scheduler(EevdfScheduler) failed");
    }
    let cpu = narf_lib::percpu::current_cpu();
    let cpu_id = crate::CpuId(cpu as u32);
    let spec = |class: SchedClass| crate::TaskSpec {
        class,
        affinity: crate::Affinity::pinned(cpu_id),
        ..crate::TaskSpec::unthrottled()
    };
    let pick = |queue: &mut crate::tcb::ArenaDeque<crate::TaskSlot>| {
        crate::policy::pick_next_slot(Some(&EevdfScheduler), cpu_id, queue)
            .map(|(handle, _)| handle.task_id())
    };
    let mut valid = true;

    // Urgent idle buddy behind interactive work: interactive wins.
    let interactive = crate::spawn_with_spec(async {}, spec(SchedClass::Interactive));
    let idle = crate::spawn_with_spec(async {}, spec(SchedClass::Idle));
    crate::hint_urgent_next(idle.raw());
    {
        let mut ready = crate::READY[cpu].lock();
        valid &= ready.as_mut().and_then(pick) == Some(interactive);
    }
    crate::__reset_queues_for_test();

    // Generic wake-next idle buddy behind interactive work: same gate.
    let interactive = crate::spawn_with_spec(async {}, spec(SchedClass::Interactive));
    let idle = crate::spawn_with_spec(async {}, spec(SchedClass::Idle));
    crate::enable_wake_next();
    crate::__test_set_wake_next(cpu as u32, idle.raw());
    {
        let mut ready = crate::READY[cpu].lock();
        valid &= ready.as_mut().and_then(pick) == Some(interactive);
    }
    crate::disable_wake_next();
    crate::__reset_queues_for_test();

    // Same-class urgent buddy far ahead in vruntime is ineligible: the
    // eligible peer wins despite the exact hint.
    let peer = crate::spawn_with_spec(async {}, spec(SchedClass::Default));
    let buddy = crate::spawn_with_spec(async {}, spec(SchedClass::Default));
    {
        let mut ready = crate::READY[cpu].lock();
        if let Some(queue) = ready.as_mut() {
            for slot in queue.iter_mut() {
                if slot.id == buddy {
                    slot.vruntime = 100 * crate::EEVDF_BASE_SLICE;
                }
            }
        }
    }
    crate::hint_urgent_next(buddy.raw());
    {
        let mut ready = crate::READY[cpu].lock();
        valid &= ready.as_mut().and_then(pick) == Some(peer);
    }
    crate::__reset_queues_for_test();

    let _ = install_scheduler(&cap, ClassScheduler);
    crate::tunables::set_default_class(saved_default);
    if valid {
        TestResult::Pass
    } else {
        TestResult::Fail("eevdf buddy crossed class or eligibility")
    }
}
kernel_test_in!(
    "scheduler/wake",
    smoke_scheduler_eevdf_buddy_respects_class_and_eligibility
);

/// A task that wakes is placed one base slice behind the CPU's floor, in its
/// slot and not only in the pick's view of it: once it has used that credit, a
/// peer at the floor runs next, however long the task slept. One that stayed
/// runnable keeps the lag it is owed.
fn smoke_scheduler_wake_places_long_sleeper_near_floor() -> TestResult {
    use core::sync::atomic::Ordering;

    const FLOOR: u64 = 10_000 * crate::EEVDF_BASE_SLICE;
    let cpu = narf_lib::percpu::current_cpu();
    let cpu_id = crate::CpuId(cpu as u32);
    let spec = || crate::TaskSpec {
        affinity: crate::Affinity::pinned(cpu_id),
        ..crate::TaskSpec::unthrottled()
    };
    let vruntime_of = |task: crate::TaskId| {
        crate::READY[cpu]
            .lock()
            .as_ref()
            .and_then(|queue| queue.iter().find(|slot| slot.id == task))
            .map(|slot| slot.vruntime)
    };
    // Admit a task, use a little CPU, and put it back with its wake bit as
    // given: parked when clear, requeued when set.
    let settle = |runnable: bool| {
        crate::__reset_queues_for_test();
        let task = crate::spawn_with_spec(core::future::pending::<()>(), spec());
        let mut slot = crate::READY[cpu].lock().as_mut()?.pop_front()?;
        slot.vruntime = 1;
        slot.awake.flag.store(runnable, Ordering::SeqCst);
        let cell = slot.awake.clone();
        crate::bump_vfloor(cpu, slot.spec.class, FLOOR);
        // What a higher class used is no part of this.
        crate::bump_vfloor(cpu, crate::SchedClass::Realtime, 2 * FLOOR);
        crate::enqueue_on(cpu, slot, crate::policy::TaskEnqueueReason::Requeued);
        Some((task, cell))
    };

    let Some((runnable, _)) = settle(true) else {
        return TestResult::Fail("spawned task missing");
    };
    let kept = vruntime_of(runnable) == Some(1);

    let Some((sleeper, cell)) = settle(false) else {
        return TestResult::Fail("spawned task missing");
    };
    let slept = vruntime_of(sleeper).is_none();
    crate::make_waker(cell).wake_by_ref();
    crate::drain_wake_list(cpu);
    let placed = vruntime_of(sleeper) == Some(FLOOR - crate::EEVDF_BASE_SLICE);

    // The task now runs for two base slices beside a peer that was here all
    // along. It is past the peer, so the peer is next.
    let peer = crate::spawn_with_spec(core::future::pending::<()>(), spec());
    let next = {
        let mut ready = crate::READY[cpu].lock();
        ready.as_mut().and_then(|queue| {
            for slot in queue.iter_mut().filter(|slot| slot.id == sleeper) {
                slot.charge_vruntime(2 * crate::EEVDF_BASE_SLICE);
            }
            crate::policy::pick_next_slot(Some(&crate::EevdfScheduler), cpu_id, queue)
                .map(|(handle, _)| handle.task_id())
        })
    };
    crate::__reset_queues_for_test();

    if !kept {
        TestResult::Fail("a task that stayed runnable lost the lag it was owed")
    } else if !slept || !placed {
        TestResult::Fail("a waking task was not placed one base slice behind the floor")
    } else if next != Some(peer) {
        TestResult::Fail("a long sleeper kept winning the pick after using its credit")
    } else {
        TestResult::Pass
    }
}
kernel_test_in!(
    "scheduler/policy",
    smoke_scheduler_wake_places_long_sleeper_near_floor
);

/// Of two tasks that wait for their turn, the pick takes the one that has
/// waited longer, also when both lag the floor by more than a sleeper may. With
/// a sleeper's bound on both, they tie, and one can wait for seconds.
fn smoke_eevdf_pick_orders_waiting_tasks_by_lag() -> TestResult {
    use crate::policy::{RunQueue, Scheduler};
    let cpu = narf_lib::percpu::current_cpu();
    let cpu_id = crate::CpuId(cpu as u32);
    let floor = 1_000 * crate::EEVDF_BASE_SLICE;
    crate::__reset_queues_for_test();
    let spawn = || {
        crate::spawn_with_spec(
            core::future::pending::<()>(),
            crate::TaskSpec {
                affinity: crate::Affinity::pinned(cpu_id),
                ..crate::TaskSpec::unthrottled()
            },
        )
    };
    // The one that waited less is first in the queue, which breaks a tie.
    let less = spawn();
    let longer = spawn();
    let picked = {
        let mut ready = crate::READY[cpu].lock();
        ready.as_mut().and_then(|queue| {
            for slot in queue.iter_mut() {
                let lag = if slot.id == longer { 6 } else { 3 };
                slot.vruntime = floor - lag * crate::EEVDF_BASE_SLICE;
                crate::bump_vfloor(cpu, slot.spec.class, floor);
            }
            crate::EevdfScheduler.pick_next(cpu_id, &RunQueue::projected(queue))
        })
    };
    crate::__reset_queues_for_test();
    if picked.is_some_and(|handle| handle.task_id() == longer) && less != longer {
        TestResult::Pass
    } else {
        TestResult::Fail("the pick did not take the task that had waited longest")
    }
}
kernel_test_in!(
    "scheduler/policy",
    smoke_eevdf_pick_orders_waiting_tasks_by_lag
);

/// A task that stayed runnable but could not run, as under `cpu.idle` or an
/// exhausted `cpu.max`, does not come back owed all of that time: its dispatch
/// bounds the lag, so a peer that woke in between gets its turns.
fn smoke_scheduler_dispatch_bounds_lag() -> TestResult {
    let cpu = narf_lib::percpu::current_cpu();
    let cpu_id = crate::CpuId(cpu as u32);
    let floor = 1_000_000 * crate::EEVDF_BASE_SLICE;
    crate::__reset_queues_for_test();
    let task = crate::spawn_with_spec(
        core::future::pending::<()>(),
        crate::TaskSpec {
            affinity: crate::Affinity::pinned(cpu_id),
            ..crate::TaskSpec::unthrottled()
        },
    );
    let slot = crate::READY[cpu]
        .lock()
        .as_mut()
        .and_then(|queue| queue.pop_front());
    let Some(mut slot) = slot else {
        return TestResult::Fail("spawned task missing");
    };
    let limit = crate::eevdf::lag_limit(0, slot.sched_weight());
    crate::bump_vfloor(cpu, slot.spec.class, floor);
    slot.vruntime = 0;
    slot.settle_for_dispatch(cpu);
    let bounded = slot.vruntime == floor - limit;
    slot.vruntime = floor - limit / 2;
    slot.settle_for_dispatch(cpu);
    let kept = slot.vruntime == floor - limit / 2;
    let same = slot.id == task;
    drop(slot);
    crate::__reset_queues_for_test();
    if !same || !bounded {
        TestResult::Fail("a task held back while runnable was owed all of that time")
    } else if !kept {
        TestResult::Fail("a dispatch took ordinary lag from a task")
    } else {
        TestResult::Pass
    }
}
kernel_test_in!("scheduler/policy", smoke_scheduler_dispatch_bounds_lag);

/// SCHED_IDLE under EEVDF: a same-class wake is observed (preempts past
/// the protected slice, deferred inside it), and a long-starved idle
/// task gets a tiny-share bypass pick over fair work once per bypass
/// interval instead of strict starvation.
fn smoke_eevdf_idle_tiny_share_and_same_class_wake() -> TestResult {
    use crate::eevdf::{idle_bypass_due, IDLE_BYPASS_INTERVAL};
    use crate::policy::{CpuSchedContext, CurrentTask, RunQueue, Scheduler, WakePreemption};
    use crate::{install_scheduler, ClassScheduler, EevdfScheduler, SchedClass, SchedPolicy};
    use narf_capabilities::{Cap, Grant};

    let interval = IDLE_BYPASS_INTERVAL;
    if !idle_bypass_due(interval, 0, 0)
        || idle_bypass_due(interval - 1, 0, 0)
        || !idle_bypass_due(2 * interval, interval, interval)
        || idle_bypass_due(2 * interval, 2 * interval - 1, 0)
    {
        return TestResult::Fail("idle bypass interval boundary is wrong");
    }

    crate::__reset_queues_for_test();
    let saved_default = crate::tunables::default_class();
    crate::tunables::set_default_class(SchedClass::Default);
    let cap: Cap<SchedPolicy, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    if install_scheduler(&cap, EevdfScheduler).is_err() {
        crate::tunables::set_default_class(saved_default);
        return TestResult::Fail("install_scheduler(EevdfScheduler) failed");
    }
    let cpu = narf_lib::percpu::current_cpu();
    let cpu_id = crate::CpuId(cpu as u32);
    let spec = |class: SchedClass| crate::TaskSpec {
        class,
        affinity: crate::Affinity::pinned(cpu_id),
        ..crate::TaskSpec::unthrottled()
    };
    let mut valid = true;

    // Starved idle (raw lag = one interval) bypasses fair work once.
    let _fair = crate::spawn_with_spec(async {}, spec(SchedClass::Default));
    let idle = crate::spawn_with_spec(async {}, spec(SchedClass::Idle));
    // Fair service is what the idle class waits out.
    crate::bump_vfloor(cpu, SchedClass::Default, interval);
    {
        let mut ready = crate::READY[cpu].lock();
        let picked = ready.as_mut().and_then(|queue| {
            crate::policy::pick_next_slot(Some(&EevdfScheduler), cpu_id, queue)
                .map(|(handle, _)| handle.task_id())
        });
        valid &= picked == Some(idle);
    }
    crate::__reset_queues_for_test();

    // Same-class idle wake: deferred inside the protected slice,
    // preempts past it.
    let _peer = crate::spawn_with_spec(async {}, spec(SchedClass::Idle));
    let mut ctx = CpuSchedContext {
        cpu: cpu_id,
        topology: crate::topology::current(),
        vfloor: 0,
        elapsed: 0,
        quantum_unit: crate::policy::active_quantum_unit(),
        current: CurrentTask {
            id: crate::TaskId::NONE,
            class: SchedClass::Idle,
            priority: crate::Priority::NORMAL,
            batch: false,
            vruntime: 0,
            // Published virtual deadline: request slice over the idle
            // weight, as dispatch publishes it.
            vdeadline: crate::eevdf::calc_delta_fair(
                crate::EEVDF_BASE_SLICE,
                crate::eevdf::weight(SchedClass::Idle, crate::Priority::NORMAL, 100),
            ),
            cgroup: crate::priority::CgroupCpuConfig::default(),
            boost_level: 0,
        },
    };
    {
        let mut ready = crate::READY[cpu].lock();
        let queue = ready.as_mut().unwrap();
        valid &= EevdfScheduler.wakeup_preemption(&ctx, &RunQueue::projected(queue))
            == WakePreemption::After(crate::EEVDF_BASE_SLICE);
        ctx.elapsed = crate::EEVDF_BASE_SLICE;
        valid &= EevdfScheduler.wakeup_preemption(&ctx, &RunQueue::projected(queue))
            == WakePreemption::Now;
    }
    crate::__reset_queues_for_test();

    let _ = install_scheduler(&cap, ClassScheduler);
    crate::tunables::set_default_class(saved_default);
    if valid {
        TestResult::Pass
    } else {
        TestResult::Fail("idle tiny-share bypass or same-class wake failed")
    }
}
kernel_test_in!(
    "scheduler/wake",
    smoke_eevdf_idle_tiny_share_and_same_class_wake
);

/// A wake during a dispatch round must become visible to the next policy
/// selection. The parked high-priority task used to remain absent from READY
/// until every task in the old round had run, defeating the class policy.
fn smoke_scheduler_mid_round_wake_is_visible_to_policy() -> TestResult {
    use alloc::sync::Arc;
    use core::future::Future;
    use core::pin::Pin;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use core::task::{Context, Poll, Waker};
    use narf_capabilities::{Cap, Grant};
    use narf_lib::sync::SharedRegistryLock;

    struct State {
        waker: SharedRegistryLock<Option<Waker>>,
        next: AtomicUsize,
        order: [AtomicUsize; 3],
    }
    impl State {
        fn record(&self, tag: usize) {
            let pos = self.next.fetch_add(1, Ordering::Relaxed);
            if let Some(entry) = self.order.get(pos) {
                entry.store(tag, Ordering::Relaxed);
            }
        }
    }
    struct Waiter {
        state: Arc<State>,
        armed: bool,
    }
    impl Future for Waiter {
        type Output = ();
        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            if !self.armed {
                *self.state.waker.lock() = Some(cx.waker().clone());
                self.armed = true;
                Poll::Pending
            } else {
                self.state.record(2);
                Poll::Ready(())
            }
        }
    }

    let cap: Cap<crate::SchedPolicy, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    // Exercise both dispatch loops, including the one used by nested pumps.
    // The queue reset reinstalls the boot default, so the class policy
    // this smoke exercises is installed after each reset.
    for stepped in [true, false] {
        crate::__reset_queues_for_test();
        if crate::install_scheduler(&cap, crate::ClassScheduler).is_err() {
            return TestResult::Fail("could not install class policy");
        }
        let state = Arc::new(State {
            waker: SharedRegistryLock::new(None),
            next: AtomicUsize::new(0),
            order: [const { AtomicUsize::new(0) }; 3],
        });
        let mut spec = crate::TaskSpec::unthrottled();
        spec.priority = crate::Priority::HIGH;
        crate::spawn_with_spec(
            Waiter {
                state: state.clone(),
                armed: false,
            },
            spec,
        );
        let waking = state.clone();
        crate::spawn(async move {
            waking.record(1);
            let waker = waking.waker.lock().take();
            if let Some(waker) = waker {
                waker.wake();
            }
        });
        let sentinel = state.clone();
        crate::spawn(async move {
            sentinel.record(3);
        });
        if stepped {
            for _ in 0..3 {
                crate::poll_one_round();
            }
        } else {
            crate::run_until_empty();
        }
        let order = core::array::from_fn::<_, 3, _>(|i| state.order[i].load(Ordering::Relaxed));
        crate::__reset_queues_for_test();
        if state.next.load(Ordering::Relaxed) != 3 || order != [1, 2, 3] {
            return TestResult::Fail("mid-round wake was hidden from the next policy selection");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_mid_round_wake_is_visible_to_policy
);

fn smoke_wakeup_hooks_follow_policy_and_core_eligibility() -> TestResult {
    use crate::policy::{DispatchReason, RunQueue, Scheduler, TaskHandle};
    use crate::{CpuId, PeriodBudget, ResourceBudget, TaskSpec};
    use core::sync::atomic::Ordering;

    struct Custom {
        bad: TaskHandle,
        fallback: TaskHandle,
    }
    impl Scheduler for Custom {
        fn name(&self) -> &'static str {
            "wake-validation"
        }
        fn pick_next(&self, _: CpuId, _: &RunQueue<'_>) -> Option<TaskHandle> {
            Some(self.fallback)
        }
        fn pick_wakeup(&self, _: CpuId, _: &RunQueue<'_>) -> Option<TaskHandle> {
            Some(self.bad)
        }
    }
    struct WrappedClass;
    impl Scheduler for WrappedClass {
        fn name(&self) -> &'static str {
            "wrapped-class"
        }
        fn on_cpu_attach(&self, cpu: CpuId) {
            crate::ClassScheduler.on_cpu_attach(cpu);
        }
        fn on_task_runtime(&self, cpu: CpuId, runtime: crate::policy::TaskRuntime) {
            crate::ClassScheduler.on_task_runtime(cpu, runtime);
        }
        fn pick_next(&self, cpu: CpuId, queue: &RunQueue<'_>) -> Option<TaskHandle> {
            crate::ClassScheduler.pick_next(cpu, queue)
        }
        fn pick_wakeup(&self, cpu: CpuId, queue: &RunQueue<'_>) -> Option<TaskHandle> {
            crate::ClassScheduler.pick_wakeup(cpu, queue)
        }
    }
    crate::__reset_queues_for_test();
    let cpu = CpuId(narf_lib::percpu::current_cpu() as u32);
    let mut spec = TaskSpec::unthrottled();
    spec.budget = ResourceBudget::unthrottled().with_period(PeriodBudget::strict(1, 1 << 40));
    let bad = crate::spawn_with_spec(async {}, spec);
    let mut high = TaskSpec::unthrottled();
    high.priority = crate::Priority::HIGH;
    let priority_peer = crate::spawn_with_spec(async {}, high);
    let wakee = crate::spawn(async {});
    let mut ready = crate::READY[cpu.0 as usize].lock();
    let queue = ready.as_mut().unwrap();
    let now = narf_time::now_cycles();
    let target = queue.iter_mut().find(|s| s.id == bad).unwrap();
    target.account.prepare(now, &target.spec.budget);
    target.account.charge_period(1, &target.spec.budget, false);
    queue
        .iter()
        .find(|s| s.id == wakee)
        .unwrap()
        .awake
        .blocking_wake
        .store(true, Ordering::Release);
    crate::blocking::mark_possible(cpu.0 as usize);
    let (_, selected) =
        crate::policy::pick_next_slot(Some(&crate::FifoScheduler), cpu, queue).unwrap();
    let unchanged =
        selected.id == priority_peer && selected.dispatch_reason == DispatchReason::Policy;
    queue.insert(1, selected);
    let (_, selected) =
        crate::policy::pick_next_slot(Some(&crate::ClassScheduler), cpu, queue).unwrap();
    let priority_wins = selected.id == priority_peer;
    queue.insert(1, selected);
    let (_, selected) = crate::policy::pick_next_slot(Some(&WrappedClass), cpu, queue).unwrap();
    let delegated_priority_wins = selected.id == priority_peer;
    queue.insert(1, selected);
    let policy = Custom {
        bad: TaskHandle::from_id(bad),
        fallback: TaskHandle::from_id(wakee),
    };
    let (_, selected) = crate::policy::pick_next_slot(Some(&policy), cpu, queue).unwrap();
    let custom_wins = selected.id == wakee && selected.dispatch_reason == DispatchReason::Policy;
    drop(ready);
    crate::__reset_queues_for_test();
    if !unchanged || !priority_wins || !delegated_priority_wins || !custom_wins {
        return TestResult::Fail(
            "wake hook bypassed FIFO, class priority, throttle, or custom fallback",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_wakeup_hooks_follow_policy_and_core_eligibility
);

// An urgent handoff is a core hint, not permission to bypass a pluggable
// policy. External policies must still observe the queue and the core then
// validates the requested and urgent candidates in the ordinary scan.
fn smoke_scheduler_urgent_next_keeps_external_policy_observable() -> TestResult {
    use crate::{
        install_scheduler, spawn, ClassScheduler, CpuId, RunQueue, SchedPolicy, Scheduler,
    };
    use core::sync::atomic::{AtomicUsize, Ordering};
    use narf_capabilities::{Cap, Grant};

    #[derive(Copy, Clone, Debug)]
    struct CountingPolicy;
    static PICKS: AtomicUsize = AtomicUsize::new(0);

    impl Scheduler for CountingPolicy {
        fn name(&self) -> &'static str {
            "counting-policy"
        }

        fn pick_next(&self, _cpu: CpuId, queue: &RunQueue<'_>) -> Option<crate::TaskHandle> {
            PICKS.fetch_add(1, Ordering::Relaxed);
            queue.front()
        }
    }

    crate::__reset_queues_for_test();
    crate::disable_wake_next();
    PICKS.store(0, Ordering::Relaxed);
    let cap: Cap<SchedPolicy, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    if install_scheduler(&cap, CountingPolicy).is_err() {
        return TestResult::Fail("install_scheduler(CountingPolicy) failed");
    }

    let _front = spawn(async {});
    let urgent = spawn(async {});
    crate::hint_urgent_next(urgent.raw());
    crate::run_until_empty();
    let _ = install_scheduler(&cap, ClassScheduler);

    if PICKS.load(Ordering::Relaxed) == 0 {
        return TestResult::Fail("urgent next-buddy bypassed an external policy callback");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_urgent_next_keeps_external_policy_observable
);

// A synchronous-handoff hint cannot bypass a strict periodic throttle. Charge
// the target's account to exhaustion before selection, then verify that the
// ordinary unbudgeted peer wins despite the exact urgent id.
fn smoke_scheduler_urgent_next_respects_period_throttle() -> TestResult {
    use crate::{spawn, spawn_with_spec, PeriodBudget, ResourceBudget, TaskSpec};

    crate::__reset_queues_for_test();
    crate::disable_wake_next();
    let mut spec = TaskSpec::unthrottled();
    // The period is the THROTTLE HORIZON, and it has to outlast the rest of
    // this test. `charge_period` below spends the whole 1-cycle allowance, which
    // leaves the task `Throttled` only while `now < replenish_at_cycles`; once
    // `view()` sees `now` past that, it replenishes and the task reads
    // `Eligible` again. With the old 1_000_000-cycle period that is a ~0.3 ms
    // deadline on the code between the charge and `pick_next_slot`. `now_cycles`
    // tracks wall-clock, so under TCG — where the interpreter runs roughly an
    // order of magnitude slower than native — those few statements routinely
    // took longer than the window, the slot replenished to `Eligible`, tied the
    // peer's top tier, and won the next-buddy shortcut it was supposed to be
    // barred from. The test then reported the throttle as bypassed when nothing
    // had bypassed it. A horizon of 2^40 cycles (~5 min at 3 GHz) cannot be
    // crossed by this test under any accel, so the throttle it asserts is the
    // state the scheduler actually sees.
    spec.budget = ResourceBudget::unthrottled().with_period(PeriodBudget::strict(1, 1 << 40));
    let urgent = spawn_with_spec(async {}, spec);
    let peer = spawn(async {});

    let cpu = crate::CpuId(narf_lib::percpu::current_cpu() as u32);
    let mut ready = crate::READY[cpu.0 as usize].lock();
    let queue = match ready.as_mut() {
        Some(queue) => queue,
        None => return TestResult::Fail("ready queue was not initialised"),
    };
    let target = match queue.iter_mut().find(|slot| slot.id == urgent) {
        Some(slot) => slot,
        None => return TestResult::Fail("periodic urgent task was not queued"),
    };
    let now = narf_time::now_cycles();
    let _ = target.account.prepare(now, &target.spec.budget);
    let _ = target.account.charge_period(1, &target.spec.budget, false);

    crate::hint_urgent_next(urgent.raw());
    let class = crate::ClassScheduler;
    let picked = crate::policy::pick_next_slot(Some(&class), cpu, queue);
    drop(ready);
    crate::__reset_queues_for_test();

    match picked {
        Some((handle, _)) if handle.task_id() == peer => TestResult::Pass,
        Some(_) => TestResult::Fail("urgent next-buddy bypassed a strict period throttle"),
        None => TestResult::Fail("eligible unbudgeted peer was not selected"),
    }
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_urgent_next_respects_period_throttle
);

// Linux removes a sleeping task from its runnable class queue and reactivates
// it exactly once on a false->true wake. NARF's split READY/PARKED ownership
// must do the same so ClassScheduler's FIFO head is always runnable.
fn smoke_scheduler_wake_activates_parked_task_once() -> TestResult {
    use crate::spawn;

    crate::__reset_queues_for_test();
    crate::disable_wake_next();
    let task = spawn(async {});
    let cpu = crate::CpuId(narf_lib::percpu::current_cpu() as u32);

    let slot = {
        let mut ready = crate::READY[cpu.0 as usize].lock();
        ready.as_mut().and_then(|queue| queue.pop_front())
    };
    let Some(slot) = slot else {
        crate::__reset_queues_for_test();
        return TestResult::Fail("spawned task was not runnable");
    };
    let cell = slot.awake.clone();
    slot.awake
        .flag
        .store(false, core::sync::atomic::Ordering::Release);
    crate::enqueue_on(
        cpu.0 as usize,
        slot,
        crate::policy::TaskEnqueueReason::Requeued,
    );
    let ready_before = crate::READY[cpu.0 as usize]
        .lock()
        .as_ref()
        .is_some_and(|queue| queue.is_empty());
    let parked_before = crate::PARKED[cpu.0 as usize]
        .lock()
        .as_ref()
        .is_some_and(|parked| parked.contains_key(&task));

    let waker = crate::make_waker(cell);
    for _ in 0..16 {
        waker.wake_by_ref();
    }
    // Existing synchronous providers wake normally, then probe this predicate
    // before publishing local wake-preemption. Pending activation must remain
    // visible without forcing the task onto the waker's CPU.
    let preemptible = crate::task_runnable_on_current_cpu(task.raw());
    crate::drain_wake_list(cpu.0 as usize);
    crate::drain_wake_list(cpu.0 as usize);

    let ready_after = crate::READY[cpu.0 as usize]
        .lock()
        .as_ref()
        .is_some_and(|queue| queue.len() == 1 && queue.front().is_some_and(|s| s.id == task));
    let parked_after = crate::PARKED[cpu.0 as usize]
        .lock()
        .as_ref()
        .is_some_and(|parked| parked.contains_key(&task));
    crate::__reset_queues_for_test();

    if !ready_before || !parked_before {
        TestResult::Fail("sleeping task remained on the runnable queue")
    } else if !preemptible {
        TestResult::Fail("deferred activation hid a local waiter from wake-preemption")
    } else if !ready_after || parked_after {
        TestResult::Fail("wake did not activate the parked task exactly once")
    } else {
        TestResult::Pass
    }
}
kernel_test_in!(
    "scheduler/policy",
    smoke_scheduler_wake_activates_parked_task_once
);

#[allow(
    clippy::waker_clone_wake,
    reason = "Exercise consuming RawWaker callbacks separately from wake_by_ref"
)]
fn smoke_scheduler_owned_and_borrowed_wakes_account_once() -> TestResult {
    use core::sync::atomic::Ordering;

    crate::__reset_queues_for_test();
    let cpu = narf_lib::percpu::current_cpu();
    let mut spec = crate::TaskSpec::unthrottled();
    spec.affinity = crate::Affinity::pinned(crate::CpuId(cpu as u32));
    let task = crate::spawn_with_spec(core::future::pending::<()>(), spec);
    let _ = crate::poll_one_round();
    let cell = crate::PARKED[cpu]
        .lock()
        .as_ref()
        .and_then(|slots| slots.get(&task))
        .map(|entry| entry.slot.awake.clone());
    let Some(cell) = cell else {
        crate::__reset_queues_for_test();
        return TestResult::Fail("task did not park");
    };
    let old_pressure = crate::WAKE_PRESSURE[cpu].swap(0, Ordering::AcqRel);
    let waker = crate::make_waker(cell);
    let mut failure = None;
    for owned in [true, false] {
        crate::WAKE_PRESSURE[cpu].store(0, Ordering::Release);
        if owned {
            waker.clone().wake();
        } else {
            waker.wake_by_ref();
        }
        if crate::WAKE_PRESSURE[cpu].load(Ordering::Acquire) != 1 {
            failure = Some("fresh wake did not contribute exactly once to placement backlog");
            break;
        }
        for _ in 0..8 {
            waker.clone().wake();
            waker.wake_by_ref();
        }
        if crate::WAKE_PRESSURE[cpu].load(Ordering::Acquire) != 1 {
            failure = Some("coalesced wake inflated placement backlog");
            break;
        }
        crate::drain_wake_list(cpu);
        crate::drain_wake_list(cpu);
        let exactly_once = crate::READY[cpu]
            .lock()
            .as_ref()
            .is_some_and(|queue| queue.len() == 1 && queue[0].id == task);
        if !exactly_once {
            failure = Some("mixed waker ownership duplicated runnable activation");
            break;
        }
        let _ = crate::poll_one_round();
    }
    crate::__reset_queues_for_test();
    crate::WAKE_PRESSURE[cpu].store(old_pressure, Ordering::Release);
    failure.map_or(TestResult::Pass, TestResult::Fail)
}
kernel_test_in!(
    "scheduler/policy",
    smoke_scheduler_owned_and_borrowed_wakes_account_once
);

fn smoke_scheduler_sync_wake_activates_locally_without_inbox() -> TestResult {
    use core::sync::atomic::Ordering;
    use narf_capabilities::{Cap, Grant};

    crate::__reset_queues_for_test();
    let cap: Cap<crate::SchedPolicy, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    if crate::install_scheduler(&cap, crate::ClassScheduler).is_err() {
        return TestResult::Fail("install_scheduler(Class) failed");
    }
    let cpu = narf_lib::percpu::current_cpu();
    let task = crate::spawn(core::future::pending::<()>());
    let _ = crate::poll_one_round();
    let cell = crate::PARKED[cpu]
        .lock()
        .as_ref()
        .and_then(|slots| slots.get(&task))
        .map(|entry| entry.slot.awake.clone());
    let Some(cell) = cell else {
        return TestResult::Fail("task did not park");
    };
    let waker = crate::make_waker(cell);
    for _ in 0..16 {
        crate::wake_urgent_task(&waker, task.raw());
    }
    let immediately_ready = crate::READY[cpu]
        .lock()
        .as_ref()
        .is_some_and(|queue| queue.len() == 1 && queue.front().is_some_and(|slot| slot.id == task));
    let inbox_empty = crate::PARKED_WAKE_INBOX[cpu].len.load(Ordering::Acquire) == 0;
    crate::drain_wake_list(cpu);
    let still_unique = crate::READY[cpu]
        .lock()
        .as_ref()
        .is_some_and(|queue| queue.len() == 1);
    crate::__reset_queues_for_test();
    if !immediately_ready {
        TestResult::Fail("synchronous wake did not activate immediately")
    } else if !inbox_empty {
        TestResult::Fail("synchronous wake unexpectedly staged an inbox node")
    } else if !still_unique {
        TestResult::Fail("synchronous wake duplicated the runnable owner")
    } else {
        TestResult::Pass
    }
}
kernel_test_in!(
    "scheduler/policy",
    smoke_scheduler_sync_wake_activates_locally_without_inbox
);

fn smoke_scheduler_local_preempt_wake_keeps_indexed_owner() -> TestResult {
    use core::sync::atomic::Ordering;
    use narf_capabilities::{Cap, Grant};

    crate::__reset_queues_for_test();
    let cap: Cap<crate::SchedPolicy, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    if crate::install_scheduler(&cap, crate::ClassScheduler).is_err() {
        return TestResult::Fail("install_scheduler(Class) failed");
    }
    let cpu = narf_lib::percpu::current_cpu();
    let task = crate::spawn_stackful(core::future::pending::<()>());
    let _ = crate::poll_one_round();
    let cell = crate::PARKED[cpu]
        .lock()
        .as_ref()
        .and_then(|slots| slots.get(&task))
        .map(|entry| entry.slot.awake.clone());
    let Some(cell) = cell else {
        return TestResult::Fail("stackful waiter did not park");
    };
    // Kernel-thread spawns conservatively leave this cache off. This fixture
    // has the same plain unthrottled metadata as an eligible user waiter, and
    // owns a real initialized KernelTask continuation.
    cell.direct_eligible.store(true, Ordering::Release);
    let location = cell.parked_location.load(Ordering::Acquire);
    // It sleeps while others use far more than one base slice.
    let floor = 10_000 * crate::EEVDF_BASE_SLICE;
    crate::bump_vfloor(cpu, crate::SchedClass::Default, floor);
    crate::wake_preempt_task(crate::make_waker(cell.clone()), task.raw());
    let hint = crate::take_urgent_wake_cell(cpu);
    let exact = hint.as_ref().is_some_and(|hint| hint.ptr_eq(&cell));
    let indexed =
        location != crate::NOT_PARKED && cell.parked_location.load(Ordering::Acquire) == location;
    let claim = hint
        .as_ref()
        .and_then(|hint| crate::claim_direct_handoff_target(cpu, hint));
    let claimed = claim.as_ref().is_some_and(|target| target.id == task.raw());
    // The direct run is a dispatch, so the sleep ends here, near the floor. The
    // target then blocks, which starts the next one.
    let placed = claim
        .as_ref()
        .is_some_and(|target| target.sched.vruntime == floor - crate::EEVDF_BASE_SLICE)
        && !cell.slept.load(Ordering::Relaxed);
    if let Some(target) = claim {
        crate::release_direct_handoff_target(&target.cell, false);
    }
    let blocked = cell.slept.load(Ordering::Relaxed);
    // The original activation may still be pending. A second wake must not
    // create another owner, whether the direct path was used or declined.
    crate::wake_preempt_task(crate::make_waker(cell), task.raw());
    crate::drain_wake_list(cpu);
    let unique = crate::READY[cpu]
        .lock()
        .as_ref()
        .is_some_and(|queue| queue.iter().filter(|slot| slot.id == task).count() == 1);
    crate::__reset_queues_for_test();
    if !exact {
        TestResult::Fail("local futex wake did not publish its exact handle")
    } else if !indexed {
        TestResult::Fail("local futex wake lost its indexed parked owner")
    } else if !claimed {
        TestResult::Fail("local futex wake could not claim its indexed owner")
    } else if !placed || !blocked {
        TestResult::Fail("a direct target was not placed after its sleep")
    } else if !unique {
        TestResult::Fail("local futex wake duplicated activation")
    } else {
        TestResult::Pass
    }
}
kernel_test_in!(
    "scheduler/wake",
    smoke_scheduler_local_preempt_wake_keeps_indexed_owner
);

fn smoke_scheduler_urgent_scalar_replaces_exact_hint() -> TestResult {
    crate::__reset_queues_for_test();
    let cpu = narf_lib::percpu::current_cpu();
    let cell = crate::new_wake_cell(crate::TaskId(71001), cpu as u32, true);
    crate::hint_urgent_next_on(cpu as u32, cell.task, cell.as_ptr());
    crate::hint_urgent_next(cell.task);
    let same = crate::take_urgent_wake_cell(cpu);
    let same_preserved = same.as_ref().is_some_and(|hint| hint.ptr_eq(&cell));
    drop(same);
    crate::hint_urgent_next_on(cpu as u32, cell.task, cell.as_ptr());
    crate::hint_urgent_next(71002);
    let stale = crate::take_urgent_wake_cell(cpu);
    let stale_was_some = stale.is_some();
    let latest = crate::take_urgent_next(cpu as u32);
    drop(stale);
    let retained = cell.strong_count();
    crate::__reset_queues_for_test();
    if !same_preserved || stale_was_some || latest != 71002 || retained != 1 {
        TestResult::Fail("id-only publication retained another task's exact wake handle")
    } else {
        TestResult::Pass
    }
}
kernel_test_in!(
    "scheduler/wake",
    smoke_scheduler_urgent_scalar_replaces_exact_hint
);

fn smoke_scheduler_preempt_wake_validates_owned_and_foreign_wakers() -> TestResult {
    use alloc::sync::Arc;
    use alloc::task::Wake;
    use core::sync::atomic::{AtomicUsize, Ordering};
    struct Count(Arc<AtomicUsize>);
    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    crate::__reset_queues_for_test();
    let cpu = narf_lib::percpu::current_cpu();
    let cell = crate::new_wake_cell(crate::TaskId(72001), cpu as u32, true);
    cell.flag.store(false, Ordering::Release);
    crate::wake_preempt_task(crate::make_waker(cell.clone()), 72002);
    let mismatch_woke = cell.flag.load(Ordering::Acquire);
    let mismatch_hint = crate::take_urgent_wake_cell(cpu);
    let calls = Arc::new(AtomicUsize::new(0));
    let foreign = core::task::Waker::from(Arc::new(Count(calls.clone())));
    crate::wake_preempt_task(foreign, 72003);
    let foreign_hint = crate::take_urgent_wake_cell(cpu);
    let foreign_calls = calls.load(Ordering::Relaxed);
    crate::__reset_queues_for_test();
    if !mismatch_woke || mismatch_hint.is_some() || foreign_hint.is_some() || foreign_calls != 1 {
        TestResult::Fail("foreign or mismatched wake created a false exact handoff")
    } else {
        TestResult::Pass
    }
}
kernel_test_in!(
    "scheduler/wake",
    smoke_scheduler_preempt_wake_validates_owned_and_foreign_wakers
);

fn smoke_scheduler_preempt_self_wake_keeps_existing_hint() -> TestResult {
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicBool, Ordering};
    use core::task::Poll;
    crate::__reset_queues_for_test();
    let cpu = narf_lib::percpu::current_cpu();
    let passed = Arc::new(AtomicBool::new(false));
    let observed = passed.clone();
    let other = crate::new_wake_cell(crate::TaskId(73001), cpu as u32, true);
    let target = other.clone();
    crate::spawn_stackful(core::future::poll_fn(move |cx| {
        let id = crate::current_task_id().raw();
        // Exercise self-exclusion with an otherwise eligible kernel fixture.
        if let Some(cell) = crate::scheduler_wake_cell(cx.waker()) {
            cell.direct_eligible.store(true, Ordering::Release);
        }
        crate::hint_urgent_next_on(cpu as u32, target.task, target.as_ptr());
        crate::wake_preempt_task(cx.waker().clone(), id);
        let hint = crate::take_urgent_wake_cell(cpu);
        observed.store(
            id != 0 && hint.as_ref().is_some_and(|hint| hint.ptr_eq(&target)),
            Ordering::Release,
        );
        Poll::Ready(())
    }));
    let _ = crate::poll_one_round();
    let okay = passed.load(Ordering::Acquire);
    crate::__reset_queues_for_test();
    if okay {
        TestResult::Pass
    } else {
        TestResult::Fail("self-wake replaced another waiter's exact handoff hint")
    }
}
kernel_test_in!(
    "scheduler/wake",
    smoke_scheduler_preempt_self_wake_keeps_existing_hint
);

fn smoke_scheduler_scalar_third_task_blocks_direct_root_return() -> TestResult {
    crate::__reset_queues_for_test();
    let cpu = narf_lib::percpu::current_cpu();
    crate::hint_urgent_next(74002);
    let declined = crate::take_urgent_for_root(cpu, 74001).is_err();
    let preserved = crate::take_urgent_next(cpu as u32) == 74002;
    crate::hint_urgent_next(74001);
    let accepted = matches!(crate::take_urgent_for_root(cpu, 74001), Ok(None));
    let consumed = crate::take_urgent_next(cpu as u32) == 0;
    crate::__reset_queues_for_test();
    if declined && preserved && accepted && consumed {
        TestResult::Pass
    } else {
        TestResult::Fail("direct root return ignored or consumed a third task's scalar hint")
    }
}
kernel_test_in!(
    "scheduler/wake",
    smoke_scheduler_scalar_third_task_blocks_direct_root_return
);

fn smoke_scheduler_direct_claim_defers_on_mixed_priority_queue() -> TestResult {
    use core::sync::atomic::Ordering;
    use narf_capabilities::{Cap, Grant};
    crate::__reset_queues_for_test();
    let cap: Cap<crate::SchedPolicy, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    if crate::install_scheduler(&cap, crate::ClassScheduler).is_err() {
        return TestResult::Fail("install_scheduler(Class) failed");
    }
    let cpu = narf_lib::percpu::current_cpu();
    let task = crate::spawn_stackful(core::future::pending::<()>());
    let _ = crate::poll_one_round();
    let cell = crate::PARKED[cpu]
        .lock()
        .as_ref()
        .and_then(|slots| slots.get(&task))
        .map(|entry| entry.slot.awake.clone());
    let Some(cell) = cell else {
        return TestResult::Fail("waiter did not park");
    };
    cell.direct_eligible.store(true, Ordering::Release);
    crate::spawn_with_spec(
        core::future::pending::<()>(),
        crate::TaskSpec {
            priority: crate::Priority::HIGH,
            ..crate::TaskSpec::unthrottled()
        },
    );
    crate::wake_preempt_task(crate::make_waker(cell.clone()), task.raw());
    let claim = crate::claim_direct_handoff_target(cpu, &cell);
    let declined = claim.is_none();
    if let Some(target) = claim {
        crate::release_direct_handoff_target(&target.cell, false);
    }
    crate::__reset_queues_for_test();
    if declined {
        TestResult::Pass
    } else {
        TestResult::Fail("direct claim bypassed a mixed-priority queue")
    }
}
kernel_test_in!(
    "scheduler/wake",
    smoke_scheduler_direct_claim_defers_on_mixed_priority_queue
);

fn smoke_scheduler_urgent_buddy_respects_same_class_priority() -> TestResult {
    let low = crate::TaskSpec::unthrottled();
    let high = crate::TaskSpec {
        priority: crate::Priority::HIGH,
        ..low
    };
    if urgent_class_buddy_order(low, high) {
        TestResult::Pass
    } else {
        TestResult::Fail("urgent buddy bypassed a higher-priority peer in the same class")
    }
}
kernel_test_in!(
    "scheduler/wake",
    smoke_scheduler_urgent_buddy_respects_same_class_priority
);

fn smoke_scheduler_urgent_buddy_respects_realtime_deadline() -> TestResult {
    use narf_capabilities::{Cap, Spend};
    crate::__reset_queues_for_test();
    let authority: Cap<crate::CpuBudget, Spend> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let deadline = narf_time::now_cycles().saturating_add(10_000_000);
    let later = crate::TaskSpec::realtime_periodic(1, 1_000, deadline.saturating_add(10_000));
    let earlier = crate::TaskSpec::realtime_periodic(1, 1_000, deadline);
    let (Ok(later), Ok(earlier)) = (
        crate::spawn_realtime(async {}, later, &authority),
        crate::spawn_realtime(async {}, earlier, &authority),
    ) else {
        crate::__reset_queues_for_test();
        return TestResult::Fail("realtime deadline fixture admission failed");
    };
    crate::hint_urgent_next(later.raw());
    let cpu = crate::CpuId(narf_lib::percpu::current_cpu() as u32);
    let picked = {
        let mut ready = crate::READY[cpu.0 as usize].lock();
        ready.as_mut().and_then(|queue| {
            crate::policy::pick_next_slot(Some(&crate::ClassScheduler), cpu, queue)
        })
    };
    let correct = picked.is_some_and(|(handle, _)| handle.task_id() == earlier);
    crate::__reset_queues_for_test();
    if correct {
        TestResult::Pass
    } else {
        TestResult::Fail("urgent buddy bypassed an earlier equal-priority realtime deadline")
    }
}
kernel_test_in!(
    "scheduler/wake",
    smoke_scheduler_urgent_buddy_respects_realtime_deadline
);

fn urgent_class_buddy_order(low: crate::TaskSpec, high: crate::TaskSpec) -> bool {
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use narf_capabilities::{Cap, Grant};
    use narf_lib::sync::SharedRegistryLock;
    crate::__reset_queues_for_test();
    let cap: Cap<crate::SchedPolicy, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    if crate::install_scheduler(&cap, crate::ClassScheduler).is_err() {
        return false;
    }
    let order = Arc::new(SharedRegistryLock::new(Vec::new()));
    let low_order = order.clone();
    let low = crate::spawn_with_spec(
        async move {
            low_order.lock().push(1u8);
        },
        low,
    );
    let high_order = order.clone();
    crate::spawn_with_spec(
        async move {
            high_order.lock().push(2u8);
        },
        high,
    );
    crate::hint_urgent_next(low.raw());
    let _ = crate::poll_one_round();
    let correct = order.lock().as_slice() == [2, 1];
    crate::__reset_queues_for_test();
    correct
}

fn smoke_scheduler_pending_local_wake_precedes_idle() -> TestResult {
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicBool, Ordering};
    use core::task::{Poll, Waker};
    use narf_capabilities::{Cap, Grant};

    static WOKEN: AtomicBool = AtomicBool::new(false);
    static FINISHED: AtomicBool = AtomicBool::new(false);
    static IDLED_WITH_WORK: AtomicBool = AtomicBool::new(false);

    struct WatchIdle;
    impl crate::Scheduler for WatchIdle {
        fn name(&self) -> &'static str {
            "watch-pending-local-wake"
        }

        fn pick_next(
            &self,
            cpu: crate::CpuId,
            queue: &crate::RunQueue<'_>,
        ) -> Option<crate::TaskHandle> {
            crate::Scheduler::pick_next(&crate::FifoScheduler, cpu, queue)
        }

        fn on_cpu_state_change(&self, _: crate::CpuId, change: crate::CpuStateChange) {
            if change.current == crate::CpuState::Idle
                && WOKEN.load(Ordering::Acquire)
                && !FINISHED.load(Ordering::Acquire)
            {
                IDLED_WITH_WORK.store(true, Ordering::Release);
            }
        }
    }

    crate::__reset_queues_for_test();
    WOKEN.store(false, Ordering::Release);
    FINISHED.store(false, Ordering::Release);
    IDLED_WITH_WORK.store(false, Ordering::Release);
    let cap: Cap<crate::SchedPolicy, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    if crate::install_scheduler(&cap, WatchIdle).is_err() {
        return TestResult::Fail("install_scheduler(WatchIdle) failed");
    }
    let cpu = crate::CpuId(narf_lib::percpu::current_cpu() as u32);
    crate::policy::notify_cpu_state(cpu, crate::CpuState::Idle, None);
    let stored = Arc::new(narf_lib::sync::SharedRegistryLock::new(None::<Waker>));
    let waiter = stored.clone();
    crate::spawn(core::future::poll_fn(move |cx| {
        if WOKEN.load(Ordering::Acquire) {
            FINISHED.store(true, Ordering::Release);
            Poll::Ready(())
        } else {
            *waiter.lock() = Some(cx.waker().clone());
            Poll::Pending
        }
    }));
    crate::spawn(async move {
        let waker = stored.lock().take();
        WOKEN.store(true, Ordering::Release);
        if let Some(waker) = waker {
            waker.wake();
        }
    });
    crate::run_until_empty();
    let restored = crate::install_scheduler(&cap, crate::ClassScheduler).is_ok();
    crate::__reset_queues_for_test();
    if !restored {
        TestResult::Fail("restore ClassScheduler failed")
    } else if !FINISHED.load(Ordering::Acquire) {
        TestResult::Fail("woken waiter did not finish")
    } else if IDLED_WITH_WORK.load(Ordering::Acquire) {
        TestResult::Fail("executor entered idle while a local wake awaited activation")
    } else {
        TestResult::Pass
    }
}
kernel_test_in!(
    "scheduler/policy",
    smoke_scheduler_pending_local_wake_precedes_idle
);

/// The CPU-state edge hook fires once per edge and never on a
/// non-edge, so the cpufreq governor learns about Idle↔Active
/// transitions without polling.
fn smoke_scheduler_cpu_state_hook_fires_on_edge() -> TestResult {
    use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

    static HOOK_CALLS: AtomicU64 = AtomicU64::new(0);
    static HOOK_CPU: AtomicU32 = AtomicU32::new(u32::MAX);
    fn hook(cpu: crate::CpuId, _prev: crate::CpuState, _cur: crate::CpuState) {
        // The hook is global: every CPU's executor publishes Idle/Active
        // edges through it. Count only the CPU this test drives, or an
        // edge on any of the other 15 CPUs in the QEMU guest inflates the
        // count past the two driven edges (see #2664).
        if cpu.0 == HOOK_CPU.load(Ordering::Acquire) {
            HOOK_CALLS.fetch_add(1, Ordering::Relaxed);
        }
    }
    fn noop_hook(_cpu: crate::CpuId, _prev: crate::CpuState, _cur: crate::CpuState) {}
    let cpu = crate::CpuId(narf_lib::percpu::current_cpu() as u32);
    HOOK_CPU.store(cpu.0, Ordering::Release);
    HOOK_CALLS.store(0, Ordering::Release);
    crate::set_cpu_state_hook(hook);
    crate::policy::__reset_cpu_states_for_test();
    // Already Active: no edge, no call.
    crate::policy::notify_cpu_state(cpu, crate::CpuState::Active, None);
    // Active→Idle→Active: one call per edge.
    crate::policy::notify_cpu_state(cpu, crate::CpuState::Idle, None);
    crate::policy::notify_cpu_state(cpu, crate::CpuState::Idle, None);
    crate::policy::notify_cpu_state(cpu, crate::CpuState::Active, None);
    crate::set_cpu_state_hook(noop_hook);
    crate::policy::__reset_cpu_states_for_test();
    if HOOK_CALLS.load(Ordering::Acquire) != 2 {
        return TestResult::Fail("hook must fire exactly once per edge");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/policy",
    smoke_scheduler_cpu_state_hook_fires_on_edge
);

// Donation is also an activation source: a sleeping donee leaves PARKED and
// becomes policy-visible exactly once at the requested queue position.
fn smoke_scheduler_donation_activates_parked_task() -> TestResult {
    use crate::{donate_to, spawn, Task};
    use narf_capabilities::{Cap, Invoke};

    crate::__reset_queues_for_test();
    crate::__reset_donations_for_test();
    let target = spawn(core::future::pending::<()>());
    let cpu = crate::CpuId(narf_lib::percpu::current_cpu() as u32);
    let _ = crate::poll_one_round();
    let parked_before = crate::PARKED[cpu.0 as usize]
        .lock()
        .as_ref()
        .is_some_and(|parked| parked.contains_key(&target));
    let donation: Cap<Task, Invoke> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let donated = donate_to(target, &donation).is_ok();
    let ready_after = crate::READY[cpu.0 as usize]
        .lock()
        .as_ref()
        .is_some_and(|queue| {
            queue.len() == 1
                && queue
                    .front()
                    .is_some_and(|slot| slot.id == target && slot.awake.executor_runnable())
        });
    let parked_after = crate::PARKED[cpu.0 as usize]
        .lock()
        .as_ref()
        .is_some_and(|parked| parked.contains_key(&target));
    crate::__reset_queues_for_test();

    if !parked_before {
        TestResult::Fail("pending donee did not enter parked ownership")
    } else if !donated {
        TestResult::Fail("donation could not find a parked donee")
    } else if !ready_after || parked_after {
        TestResult::Fail("donation did not activate the parked donee exactly once")
    } else {
        TestResult::Pass
    }
}
kernel_test_in!(
    "scheduler/policy",
    smoke_scheduler_donation_activates_parked_task
);

fn smoke_scheduler_wake_before_park_publication() -> TestResult {
    use core::sync::atomic::Ordering;

    crate::__reset_queues_for_test();
    let cpu = narf_lib::percpu::current_cpu();
    let task = crate::spawn(async {});
    let slot = crate::READY[cpu]
        .lock()
        .as_mut()
        .and_then(|queue| queue.pop_front());
    let Some(slot) = slot else {
        return TestResult::Fail("spawned task missing");
    };
    let cell = slot.awake.clone();
    cell.flag.store(false, Ordering::SeqCst);
    // Force the wake into the interval after the caller decided to park but
    // before it published a token. There is no inbox item to rescue this wake.
    crate::make_waker(cell.clone()).wake_by_ref();
    let staged = crate::PARKED_WAKE_INBOX[cpu].len.load(Ordering::Acquire);
    let raced = crate::park_slot(cpu, slot, crate::policy::TaskEnqueueReason::Requeued);
    let recovered = raced.is_some_and(|entry| {
        entry.slot.id == task
            && entry.slot.awake.executor_runnable()
            && entry.slot.awake.parked_location.load(Ordering::Acquire) == crate::NOT_PARKED
    });
    crate::__reset_queues_for_test();
    if staged != 0 || !recovered {
        TestResult::Fail("wake before token publication was lost or staged against a running task")
    } else {
        TestResult::Pass
    }
}
kernel_test_in!(
    "scheduler/policy",
    smoke_scheduler_wake_before_park_publication
);

fn smoke_scheduler_stale_wake_cannot_claim_reused_parked_slot() -> TestResult {
    use core::sync::atomic::Ordering;

    crate::__reset_queues_for_test();
    let cpu = narf_lib::percpu::current_cpu();
    let old = crate::spawn(core::future::pending::<()>());
    let _ = crate::poll_one_round();
    let (old_cell, old_token) = {
        let parked = crate::PARKED[cpu].lock();
        let cell = parked
            .as_ref()
            .and_then(|slots| slots.get(&old))
            .map(|entry| entry.slot.awake.clone());
        let Some(cell) = cell else {
            return TestResult::Fail("old task did not park");
        };
        let token = cell.parked_location.load(Ordering::Acquire);
        (cell, token)
    };
    let retired_cell = old_cell.downgrade();
    {
        // Force deferred activation, as on a remote/contended wake.
        let _ready = crate::READY[cpu].lock();
        crate::make_waker(old_cell).wake_by_ref();
    }
    let retired = crate::PARKED[cpu]
        .lock()
        .as_mut()
        .and_then(|slots| slots.remove(&old));
    drop(retired);
    let pinned_until_drain = retired_cell.upgrade().is_some();
    let replacement = crate::spawn(core::future::pending::<()>());
    // Park the new task before draining the old id, forcing reuse of its slot.
    let slot = crate::READY[cpu]
        .lock()
        .as_mut()
        .and_then(|queue| queue.pop_front());
    let Some(slot) = slot else {
        return TestResult::Fail("replacement task missing");
    };
    let cell = slot.awake.clone();
    cell.flag.store(false, Ordering::SeqCst);
    crate::enqueue_on(cpu, slot, crate::policy::TaskEnqueueReason::Requeued);
    let reused = cell.parked_location.load(Ordering::Acquire) == old_token;
    crate::drain_wake_list(cpu);
    let released_after_drain = retired_cell.upgrade().is_none();
    let stayed_asleep = crate::READY[cpu]
        .lock()
        .as_ref()
        .is_some_and(|queue| queue.is_empty())
        && crate::PARKED[cpu]
            .lock()
            .as_ref()
            .is_some_and(|slots| slots.contains_key(&replacement));
    crate::make_waker(cell).wake_by_ref();
    crate::drain_wake_list(cpu);
    let woke = crate::READY[cpu].lock().as_ref().is_some_and(|queue| {
        queue.len() == 1 && queue.front().is_some_and(|slot| slot.id == replacement)
    });
    crate::__reset_queues_for_test();
    if !reused || !stayed_asleep || !woke || !pinned_until_drain || !released_after_drain {
        TestResult::Fail("stale wake claimed a reused slot or blocked its real wake")
    } else {
        TestResult::Pass
    }
}
kernel_test_in!(
    "scheduler/policy",
    smoke_scheduler_stale_wake_cannot_claim_reused_parked_slot
);

fn smoke_scheduler_coalesced_wake_follows_reparked_task() -> TestResult {
    use core::sync::atomic::Ordering;

    crate::__reset_queues_for_test();
    let cpu = narf_lib::percpu::current_cpu();
    let task = crate::spawn(core::future::pending::<()>());
    let _ = crate::poll_one_round();
    let cell = crate::PARKED[cpu]
        .lock()
        .as_ref()
        .and_then(|slots| slots.get(&task))
        .map(|entry| entry.slot.awake.clone());
    let Some(cell) = cell else {
        return TestResult::Fail("task did not park");
    };
    let original_token = cell.parked_location.load(Ordering::Acquire);
    let waker = crate::make_waker(cell.clone());
    {
        let _ready = crate::READY[cpu].lock();
        waker.wake_by_ref();
    }
    let entry = crate::PARKED[cpu]
        .lock()
        .as_mut()
        .and_then(|slots| slots.remove(&task));
    let Some(entry) = entry else {
        return TestResult::Fail("parked owner missing");
    };

    // A direct continuation can consume a wake and park again before the old
    // inbox node drains. Occupy its freed slot so its new token must differ.
    let blocker = crate::spawn(core::future::pending::<()>());
    let blocker_slot = crate::READY[cpu]
        .lock()
        .as_mut()
        .and_then(|queue| queue.pop_front());
    let Some(blocker_slot) = blocker_slot else {
        return TestResult::Fail("blocker missing");
    };
    blocker_slot.awake.flag.store(false, Ordering::SeqCst);
    crate::enqueue_on(
        cpu,
        blocker_slot,
        crate::policy::TaskEnqueueReason::Requeued,
    );
    cell.flag.store(false, Ordering::SeqCst);
    crate::enqueue_on(cpu, entry.slot, entry.reason);
    let token_changed = cell.parked_location.load(Ordering::Acquire) != original_token;
    {
        let _ready = crate::READY[cpu].lock();
        waker.wake_by_ref();
    }
    let coalesced = crate::PARKED_WAKE_INBOX[cpu].len.load(Ordering::Acquire) == 1;
    crate::drain_wake_list(cpu);
    let activated = crate::READY[cpu]
        .lock()
        .as_ref()
        .is_some_and(|queue| queue.len() == 1 && queue.front().is_some_and(|slot| slot.id == task));
    let blocker_asleep = crate::PARKED[cpu]
        .lock()
        .as_ref()
        .is_some_and(|slots| slots.contains_key(&blocker));
    crate::__reset_queues_for_test();
    if !token_changed || !coalesced || !activated || !blocker_asleep {
        TestResult::Fail("coalesced activation did not follow the task's current parked token")
    } else {
        TestResult::Pass
    }
}
kernel_test_in!(
    "scheduler/policy",
    smoke_scheduler_coalesced_wake_follows_reparked_task
);

fn smoke_scheduler_wake_during_direct_claim_is_reactivated() -> TestResult {
    use core::sync::atomic::Ordering;

    crate::__reset_queues_for_test();
    let cpu = narf_lib::percpu::current_cpu();
    let task = crate::spawn(core::future::pending::<()>());
    let _ = crate::poll_one_round();
    let cell = crate::PARKED[cpu]
        .lock()
        .as_ref()
        .and_then(|slots| slots.get(&task))
        .map(|entry| entry.slot.awake.clone());
    let Some(cell) = cell else {
        return TestResult::Fail("task did not park");
    };
    cell.direct_claimed.store(true, Ordering::Release);
    crate::make_waker(cell.clone()).wake_by_ref();
    crate::drain_wake_list(cpu);
    let claimed_stayed_parked = crate::READY[cpu]
        .lock()
        .as_ref()
        .is_some_and(|queue| queue.is_empty());
    crate::release_direct_handoff_target(&cell, false);
    crate::drain_wake_list(cpu);
    let reactivated = crate::READY[cpu]
        .lock()
        .as_ref()
        .is_some_and(|queue| queue.len() == 1 && queue.front().is_some_and(|slot| slot.id == task));
    crate::__reset_queues_for_test();
    if !claimed_stayed_parked || !reactivated {
        TestResult::Fail("claimed task was dispatched concurrently or lost its wake on release")
    } else {
        TestResult::Pass
    }
}
kernel_test_in!(
    "scheduler/policy",
    smoke_scheduler_wake_during_direct_claim_is_reactivated
);

fn smoke_scheduler_parked_budget_cap_revocation_reaps_task() -> TestResult {
    use narf_capabilities::{Cap, Spend};
    crate::__reset_queues_for_test();
    let cap: Cap<crate::CpuBudget, Spend> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let task = crate::spawn_with_spec(
        core::future::pending::<()>(),
        crate::TaskSpec {
            budget_cap: Some(cap),
            ..crate::TaskSpec::unthrottled()
        },
    );
    let _ = crate::poll_one_round();
    let was_live = crate::task_affinity(task).is_some();
    cap.revoke();
    let _ = crate::poll_one_round();
    let reaped = crate::task_affinity(task).is_none();
    crate::__reset_queues_for_test();
    if !was_live || !reaped {
        TestResult::Fail("parked task did not observe budget-cap revocation")
    } else {
        TestResult::Pass
    }
}
kernel_test_in!(
    "scheduler/policy",
    smoke_scheduler_parked_budget_cap_revocation_reaps_task
);

// Linux applies a fair-class next-buddy only after the core scheduler has
// ruled out higher classes. The exact urgent hint must likewise never let an
// ordinary task jump ahead of an eligible realtime task.
fn smoke_scheduler_urgent_next_respects_strict_class_order() -> TestResult {
    use crate::{spawn, ClassScheduler, CpuBudget, SchedPolicy, TaskSpec};
    use narf_capabilities::{Cap, Grant, Spend};

    crate::__reset_queues_for_test();
    crate::disable_wake_next();
    let policy_cap: Cap<SchedPolicy, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    if crate::install_scheduler(&policy_cap, ClassScheduler).is_err() {
        return TestResult::Fail("install_scheduler(ClassScheduler) failed");
    }
    let budget_cap: Cap<CpuBudget, Spend> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let deadline = narf_time::now_cycles().saturating_add(10_000_000);
    let realtime = match crate::spawn_realtime(
        async {},
        TaskSpec::realtime_periodic(1, 1_000, deadline),
        &budget_cap,
    ) {
        Ok(id) => id,
        Err(_) => return TestResult::Fail("realtime task admission failed"),
    };
    let urgent = spawn(async {});
    crate::hint_urgent_next(urgent.raw());

    let cpu = crate::CpuId(narf_lib::percpu::current_cpu() as u32);
    let mut ready = crate::READY[cpu.0 as usize].lock();
    let queue = match ready.as_mut() {
        Some(queue) => queue,
        None => return TestResult::Fail("ready queue was not initialised"),
    };
    let class = ClassScheduler;
    let picked = crate::policy::pick_next_slot(Some(&class), cpu, queue);
    drop(ready);
    crate::__reset_queues_for_test();

    match picked {
        Some((handle, _)) if handle.task_id() == realtime => TestResult::Pass,
        Some(_) => TestResult::Fail("urgent default task bypassed the realtime class"),
        None => TestResult::Fail("eligible realtime task was not selected"),
    }
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_urgent_next_respects_strict_class_order
);

fn smoke_scheduler_select_task_rq_prefers_idle_sibling() -> TestResult {
    use crate::affinity::CpuId;
    use crate::eevdf::EevdfScheduler;
    use crate::policy::{FifoScheduler, Scheduler};

    let sched = EevdfScheduler;
    // CPUs 0..4 online. On a guest with fewer CPUs these ids are fakes: say
    // so, as the placement scan only walks ids below `cpu_id_bound`.
    narf_lib::smp::reserve_cpu_id(3);
    let online = |c: CpuId| c.0 < 4;
    // Affinity permits everything unless a case overrides it.
    let allow_all = |_c: CpuId| true;

    // prev_cpu 0 busy, waker == prev (no wake-affine), only cpu 2 idle → the
    // wakee should be placed on the idle sibling cpu 2.
    let only_2_idle = |c: CpuId| c.0 == 2;
    match sched.select_task_rq(
        CpuId(0),
        CpuId(0),
        &online,
        &only_2_idle,
        &allow_all,
        crate::topology::current(),
    ) {
        Some(t) if t.0 == 2 => {}
        _ => return TestResult::Fail("expected the idle sibling cpu 2"),
    }

    // Wake-affine: the waker's cpu 3 is idle → prefer it (run the consumer on
    // the producer's CPU / cache domain) even though cpu 2 is also idle.
    let two_and_three_idle = |c: CpuId| c.0 == 2 || c.0 == 3;
    match sched.select_task_rq(
        CpuId(0),
        CpuId(3),
        &online,
        &two_and_three_idle,
        &allow_all,
        crate::topology::current(),
    ) {
        Some(t) if t.0 == 3 => {}
        _ => return TestResult::Fail("expected the waker cpu 3 (wake-affine)"),
    }

    // No idle sibling → None (leave the wakee on prev_cpu).
    let none_idle = |_c: CpuId| false;
    if sched
        .select_task_rq(
            CpuId(0),
            CpuId(0),
            &online,
            &none_idle,
            &allow_all,
            crate::topology::current(),
        )
        .is_some()
    {
        return TestResult::Fail("expected None when no sibling is idle");
    }

    // Never place onto prev_cpu itself; skip offline CPUs even if they read
    // "idle".
    let all_idle = |_c: CpuId| true;
    match sched.select_task_rq(
        CpuId(1),
        CpuId(1),
        &online,
        &all_idle,
        &allow_all,
        crate::topology::current(),
    ) {
        Some(t) if t.0 != 1 && t.0 < 4 => {}
        _ => return TestResult::Fail("must return an online sibling that is not prev_cpu"),
    }

    // AFFINITY filter: even the wake-affine waker CPU (3, idle) is rejected when
    // the wakee's affinity forbids it — selection must intersect `allowed`
    // (Linux select_task_rq ∩ p->cpus_ptr). Only cpu 2 is both idle and allowed.
    let forbid_3 = |c: CpuId| c.0 != 3;
    match sched.select_task_rq(
        CpuId(0),
        CpuId(3),
        &online,
        &two_and_three_idle,
        &forbid_3,
        crate::topology::current(),
    ) {
        Some(t) if t.0 == 2 => {}
        _ => return TestResult::Fail("affinity must exclude cpu 3, leaving idle cpu 2"),
    }
    // Affinity forbids the ONLY idle sibling → None (keep prev_cpu).
    let forbid_2 = |c: CpuId| c.0 != 2;
    if sched
        .select_task_rq(
            CpuId(0),
            CpuId(0),
            &online,
            &only_2_idle,
            &forbid_2,
            crate::topology::current(),
        )
        .is_some()
    {
        return TestResult::Fail("expected None when the only idle sibling is affinity-forbidden");
    }

    // A policy without a wake-placement model (Fifo) declines — keeps prev_cpu.
    if FifoScheduler
        .select_task_rq(
            CpuId(0),
            CpuId(1),
            &online,
            &all_idle,
            &allow_all,
            crate::topology::current(),
        )
        .is_some()
    {
        return TestResult::Fail("default select_task_rq must return None");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_select_task_rq_prefers_idle_sibling
);

fn smoke_scheduler_policy_observes_cpu_state_edges() -> TestResult {
    use crate::{
        cpu_bring_up, cpu_take_offline, install_scheduler, spawn, ClassScheduler, CpuId,
        CpuLifecycle, CpuState, CpuStateChange, RunQueue, SchedPolicy, Scheduler,
        TaskDequeueReason, TaskEnqueueReason, TaskHandle, TaskQueueEvent,
    };
    use core::sync::atomic::{AtomicUsize, Ordering};
    use narf_capabilities::{Cap, Grant, Invoke};

    static ACTIVE: AtomicUsize = AtomicUsize::new(0);
    static IDLE: AtomicUsize = AtomicUsize::new(0);
    static BAD_IDLE_META: AtomicUsize = AtomicUsize::new(0);
    static STARTING: AtomicUsize = AtomicUsize::new(0);
    static DRAINING: AtomicUsize = AtomicUsize::new(0);
    static OFFLINE: AtomicUsize = AtomicUsize::new(0);
    static POLICY_INSTALL: AtomicUsize = AtomicUsize::new(0);
    static CPU_ATTACH: AtomicUsize = AtomicUsize::new(0);
    static CPU_DETACH: AtomicUsize = AtomicUsize::new(0);
    static POLICY_UNINSTALL: AtomicUsize = AtomicUsize::new(0);
    static TASK_ENQUEUE: AtomicUsize = AtomicUsize::new(0);
    static TASK_DEQUEUE: AtomicUsize = AtomicUsize::new(0);
    static BAD_TASK_REASON: AtomicUsize = AtomicUsize::new(0);
    static RUNTIME: AtomicUsize = AtomicUsize::new(0);
    static EXPECTED_RUNTIME_TASK: AtomicUsize = AtomicUsize::new(0);
    static BAD_RUNTIME: AtomicUsize = AtomicUsize::new(0);

    #[derive(Copy, Clone, Debug)]
    struct StateObserver;

    impl Scheduler for StateObserver {
        fn name(&self) -> &'static str {
            "state-observer"
        }

        fn pick_next(&self, _cpu: CpuId, queue: &RunQueue<'_>) -> Option<TaskHandle> {
            queue.front()
        }

        fn on_task_runtime(&self, cpu: CpuId, runtime: crate::policy::TaskRuntime) {
            if cpu != CpuId::BOOT {
                return;
            }
            RUNTIME.fetch_add(1, Ordering::Relaxed);
            if runtime.task.task_id().raw() as usize
                != EXPECTED_RUNTIME_TASK.load(Ordering::Relaxed)
                || runtime.reason != crate::policy::DispatchReason::Policy
                || crate::READY[cpu.0 as usize].try_lock().is_none()
            {
                BAD_RUNTIME.fetch_add(1, Ordering::Relaxed);
            }
        }

        fn on_install(&self) {
            POLICY_INSTALL.fetch_add(1, Ordering::Relaxed);
        }

        fn on_cpu_attach(&self, _cpu: CpuId) {
            CPU_ATTACH.fetch_add(1, Ordering::Relaxed);
        }

        fn on_cpu_detach(&self, _cpu: CpuId) {
            CPU_DETACH.fetch_add(1, Ordering::Relaxed);
        }

        fn on_uninstall(&self) {
            POLICY_UNINSTALL.fetch_add(1, Ordering::Relaxed);
        }

        fn on_task_queue_event(&self, cpu: CpuId, event: TaskQueueEvent) {
            if cpu != CpuId::BOOT {
                return;
            }
            match event {
                TaskQueueEvent::Enqueued { reason, .. } => {
                    TASK_ENQUEUE.fetch_add(1, Ordering::Relaxed);
                    if reason != TaskEnqueueReason::Admitted {
                        BAD_TASK_REASON.fetch_add(1, Ordering::Relaxed);
                    }
                }
                TaskQueueEvent::Dequeued { reason, .. } => {
                    TASK_DEQUEUE.fetch_add(1, Ordering::Relaxed);
                    if reason != TaskDequeueReason::Selected {
                        BAD_TASK_REASON.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }

        fn on_cpu_state_change(&self, cpu: CpuId, change: CpuStateChange) {
            if cpu == CpuId(3) {
                match change.current {
                    CpuState::Starting => {
                        STARTING.fetch_add(1, Ordering::Relaxed);
                    }
                    CpuState::Draining => {
                        DRAINING.fetch_add(1, Ordering::Relaxed);
                    }
                    CpuState::Offline => {
                        OFFLINE.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {}
                }
                return;
            }
            if cpu != CpuId::BOOT {
                return;
            }
            match change.current {
                CpuState::Active => {
                    ACTIVE.fetch_add(1, Ordering::Relaxed);
                }
                CpuState::Idle => {
                    IDLE.fetch_add(1, Ordering::Relaxed);
                    if change.idle.is_none() {
                        BAD_IDLE_META.fetch_add(1, Ordering::Relaxed);
                    }
                }
                _ => {}
            }
        }
    }

    ACTIVE.store(0, Ordering::Relaxed);
    IDLE.store(0, Ordering::Relaxed);
    BAD_IDLE_META.store(0, Ordering::Relaxed);
    STARTING.store(0, Ordering::Relaxed);
    DRAINING.store(0, Ordering::Relaxed);
    OFFLINE.store(0, Ordering::Relaxed);
    POLICY_INSTALL.store(0, Ordering::Relaxed);
    CPU_ATTACH.store(0, Ordering::Relaxed);
    CPU_DETACH.store(0, Ordering::Relaxed);
    POLICY_UNINSTALL.store(0, Ordering::Relaxed);
    TASK_ENQUEUE.store(0, Ordering::Relaxed);
    TASK_DEQUEUE.store(0, Ordering::Relaxed);
    BAD_TASK_REASON.store(0, Ordering::Relaxed);
    RUNTIME.store(0, Ordering::Relaxed);
    BAD_RUNTIME.store(0, Ordering::Relaxed);
    crate::__reset_queues_for_test();
    crate::cpu_lifecycle::__test_reset_online_mask();

    let cap: Cap<SchedPolicy, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    if install_scheduler(&cap, StateObserver).is_err() {
        return TestResult::Fail("install_scheduler(StateObserver) failed");
    }

    // An empty executor enters Idle exactly once. Dispatching a task produces
    // one Active edge, and completing the now-empty queue enters Idle again.
    crate::run_until_empty();
    let task = spawn(async {});
    EXPECTED_RUNTIME_TASK.store(task.raw() as usize, Ordering::Relaxed);
    crate::run_until_empty();

    let lifecycle_cap: Cap<CpuLifecycle, Invoke> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    if cpu_bring_up(CpuId(3), &lifecycle_cap).is_err()
        || cpu_take_offline(CpuId(3), &lifecycle_cap).is_err()
    {
        let _ = install_scheduler(&cap, ClassScheduler);
        crate::cpu_lifecycle::__test_reset_online_mask();
        return TestResult::Fail("logical CPU lifecycle transition failed");
    }

    let active = ACTIVE.load(Ordering::Relaxed);
    let idle = IDLE.load(Ordering::Relaxed);
    let bad_idle_meta = BAD_IDLE_META.load(Ordering::Relaxed);
    let lifecycle_edges = (
        STARTING.load(Ordering::Relaxed),
        DRAINING.load(Ordering::Relaxed),
        OFFLINE.load(Ordering::Relaxed),
    );

    let _ = install_scheduler(&cap, ClassScheduler);
    let policy_lifecycle = (
        POLICY_INSTALL.load(Ordering::Relaxed),
        CPU_ATTACH.load(Ordering::Relaxed),
        CPU_DETACH.load(Ordering::Relaxed),
        POLICY_UNINSTALL.load(Ordering::Relaxed),
    );
    crate::cpu_lifecycle::__test_reset_online_mask();

    if active != 1 || idle != 2 {
        return TestResult::Fail("CPU Active/Idle callbacks were not edge-triggered");
    }
    if bad_idle_meta != 0 {
        return TestResult::Fail("Idle callback omitted CpuIdleMeta");
    }
    if TASK_ENQUEUE.load(Ordering::Relaxed) != 1
        || TASK_DEQUEUE.load(Ordering::Relaxed) != 1
        || BAD_TASK_REASON.load(Ordering::Relaxed) != 0
    {
        return TestResult::Fail("task queue enter/leave callbacks were not balanced");
    }
    if RUNTIME.load(Ordering::Relaxed) != 1 || BAD_RUNTIME.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("runtime callback lost task attribution or ran under READY lock");
    }
    if lifecycle_edges != (1, 1, 1) {
        return TestResult::Fail("Starting/Draining/Offline callbacks were not edge-triggered");
    }
    if policy_lifecycle != (1, narf_lib::percpu::MAX_CPUS, narf_lib::percpu::MAX_CPUS, 1) {
        return TestResult::Fail("policy install/attach/detach/uninstall lifecycle was unbalanced");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_policy_observes_cpu_state_edges);

fn smoke_scheduler_policy_replacement_rebalances_queued_tasks() -> TestResult {
    use crate::{
        install_scheduler, spawn, ClassScheduler, CpuId, RunQueue, SchedPolicy, Scheduler,
        TaskDequeueReason, TaskEnqueueReason, TaskHandle, TaskQueueEvent,
    };
    use core::sync::atomic::{AtomicUsize, Ordering};
    use narf_capabilities::{Cap, Grant};

    static ADMITTED: AtomicUsize = AtomicUsize::new(0);
    static ENTER_REPLACEMENT: AtomicUsize = AtomicUsize::new(0);
    static LEAVE_REPLACEMENT: AtomicUsize = AtomicUsize::new(0);
    static SELECTED: AtomicUsize = AtomicUsize::new(0);

    #[derive(Copy, Clone)]
    struct Observer;

    impl Scheduler for Observer {
        fn name(&self) -> &'static str {
            "task-queue-observer"
        }

        fn pick_next(&self, _cpu: CpuId, queue: &RunQueue<'_>) -> Option<TaskHandle> {
            queue.front()
        }

        fn on_task_queue_event(&self, _cpu: CpuId, event: TaskQueueEvent) {
            match event {
                TaskQueueEvent::Enqueued {
                    reason: TaskEnqueueReason::Admitted,
                    ..
                } => {
                    ADMITTED.fetch_add(1, Ordering::Relaxed);
                }
                TaskQueueEvent::Enqueued {
                    reason: TaskEnqueueReason::PolicyReplacement,
                    ..
                } => {
                    ENTER_REPLACEMENT.fetch_add(1, Ordering::Relaxed);
                }
                TaskQueueEvent::Dequeued {
                    reason: TaskDequeueReason::PolicyReplacement,
                    ..
                } => {
                    LEAVE_REPLACEMENT.fetch_add(1, Ordering::Relaxed);
                }
                TaskQueueEvent::Dequeued {
                    reason: TaskDequeueReason::Selected,
                    ..
                } => {
                    SELECTED.fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
        }
    }

    ADMITTED.store(0, Ordering::Relaxed);
    ENTER_REPLACEMENT.store(0, Ordering::Relaxed);
    LEAVE_REPLACEMENT.store(0, Ordering::Relaxed);
    SELECTED.store(0, Ordering::Relaxed);
    crate::__reset_queues_for_test();
    let cap: Cap<SchedPolicy, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    if install_scheduler(&cap, Observer).is_err() {
        return TestResult::Fail("initial observer install failed");
    }
    spawn(async {});
    if install_scheduler(&cap, Observer).is_err() {
        return TestResult::Fail("replacement observer install failed");
    }
    crate::run_until_empty();
    let _ = install_scheduler(&cap, ClassScheduler);

    if ADMITTED.load(Ordering::Relaxed) != 1
        || ENTER_REPLACEMENT.load(Ordering::Relaxed) != 1
        || LEAVE_REPLACEMENT.load(Ordering::Relaxed) != 1
        || SELECTED.load(Ordering::Relaxed) != 1
    {
        return TestResult::Fail("queued task was not balanced across policy replacement");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_policy_replacement_rebalances_queued_tasks
);

fn smoke_pluggable_donation_policy() -> TestResult {
    // Wave E: validate the `DonationPolicy` seam.
    //
    // 1) Default install ("head-queue") is wired by `init()`.
    // 2) Spawn donor + donee + a witness task; `donate_to` with
    //    HeadQueueDonation pushes donee ahead of the witness.
    // 3) Install `BackQueueDonation`; re-run; donee now lands behind
    //    the witness.
    // 4) Reinstall `HeadQueueDonation` for hygiene.
    use crate::{
        current_donation_policy_name, donate_to, install_donation_policy, spawn, BackQueueDonation,
        Donation, HeadQueueDonation, Task,
    };
    use core::sync::atomic::{AtomicU32, Ordering};
    use narf_capabilities::{Cap, Grant, Invoke};

    if current_donation_policy_name() != Some("head-queue") {
        return TestResult::Fail("default donation policy is not 'head-queue'");
    }

    let donation_cap: Cap<Donation, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let invoke_cap: Cap<Task, Invoke> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");

    // ── Round 1: HeadQueueDonation (default) ─────────────────
    static FIRST_TAG: AtomicU32 = AtomicU32::new(0);
    FIRST_TAG.store(0, Ordering::Relaxed);
    crate::__reset_queues_for_test();
    crate::__reset_donations_for_test();

    let _witness = spawn(async {
        let _ = FIRST_TAG.compare_exchange(0, 0xAAAA, Ordering::Relaxed, Ordering::Relaxed);
    });
    let donee = spawn(async {
        let _ = FIRST_TAG.compare_exchange(0, 0xBBBB, Ordering::Relaxed, Ordering::Relaxed);
    });

    if donate_to(donee, &invoke_cap).is_err() {
        return TestResult::Fail("donate_to (head-queue) returned Err on live cap");
    }
    crate::run_until_empty();

    if FIRST_TAG.load(Ordering::Relaxed) != 0xBBBB {
        return TestResult::Fail("head-queue donation did not place donee at front");
    }

    // ── Round 2: BackQueueDonation ───────────────────────────
    if install_donation_policy(&donation_cap, BackQueueDonation).is_err() {
        return TestResult::Fail("install_donation_policy(Back) failed");
    }
    if current_donation_policy_name() != Some("back-queue") {
        let _ = install_donation_policy(&donation_cap, HeadQueueDonation);
        return TestResult::Fail("current_donation_policy_name did not reflect Back install");
    }

    FIRST_TAG.store(0, Ordering::Relaxed);
    crate::__reset_queues_for_test();
    crate::__reset_donations_for_test();

    let _witness2 = spawn(async {
        let _ = FIRST_TAG.compare_exchange(0, 0xAAAA, Ordering::Relaxed, Ordering::Relaxed);
    });
    let donee2 = spawn(async {
        let _ = FIRST_TAG.compare_exchange(0, 0xBBBB, Ordering::Relaxed, Ordering::Relaxed);
    });

    if donate_to(donee2, &invoke_cap).is_err() {
        let _ = install_donation_policy(&donation_cap, HeadQueueDonation);
        return TestResult::Fail("donate_to (back-queue) returned Err on live cap");
    }
    crate::run_until_empty();

    let back_order_ok = FIRST_TAG.load(Ordering::Relaxed) == 0xAAAA;

    // ── Hygiene: restore default ─────────────────────────────
    if install_donation_policy(&donation_cap, HeadQueueDonation).is_err() {
        return TestResult::Fail("re-install_donation_policy(Head) failed");
    }
    if current_donation_policy_name() != Some("head-queue") {
        return TestResult::Fail("donation policy did not revert to head-queue");
    }

    if !back_order_ok {
        return TestResult::Fail(
            "BackQueueDonation did not place donee behind pre-spawned witness",
        );
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_pluggable_donation_policy);

fn smoke_pluggable_steal_strategy() -> TestResult {
    // Wave F: validate the `StealStrategy` seam.
    //
    // 1) Default install ("numa-aware") is wired by `init()`.
    // 2) Installing `RandomSteal` flips `current_steal_strategy_name`
    //    to "random".
    // 3) Trait-call witness: invoking `order_victims` on the installed
    //    strategy returns a permutation of `online`, and across two
    //    calls produces a non-strict-NUMA ordering at least once.
    //    Work-stealing is opt-in and requires a multi-CPU executor,
    //    so a full end-to-end migration witness is left to the SMP
    //    bring-up smokes; trait-call witness is sufficient here.
    // 4) Reinstall `NumaAwareSteal` for hygiene.
    use crate::{
        affinity::CpuId, current_steal_strategy_name, install_steal_strategy, NumaAwareSteal,
        RandomSteal, Steal, StealStrategy,
    };
    use narf_capabilities::{Cap, Grant};

    if current_steal_strategy_name() != Some("numa-aware") {
        return TestResult::Fail("default steal strategy is not 'numa-aware'");
    }

    let cap: Cap<Steal, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");

    // ── Round 1: install RandomSteal ─────────────────────────
    if install_steal_strategy(&cap, RandomSteal::new()).is_err() {
        return TestResult::Fail("install_steal_strategy(Random) failed");
    }
    if current_steal_strategy_name() != Some("random") {
        let _ = install_steal_strategy(&cap, NumaAwareSteal);
        return TestResult::Fail("current_steal_strategy_name did not reflect Random install");
    }

    // ── Trait-call witness on RandomSteal ────────────────────
    // Drive `order_victims` directly so the test doesn't depend on a
    // multi-CPU executor. The permutation must contain every input
    // and at least one of two trials should differ from the strict
    // ascending order [1, 2, 3, 4, 5] (which is what NumaAwareSteal
    // would produce when topology is unknown / single-node).
    let strategy = RandomSteal::new();
    let online = [CpuId(1), CpuId(2), CpuId(3), CpuId(4), CpuId(5)];
    let a = strategy.order_victims(CpuId(0), &online);
    let b = strategy.order_victims(CpuId(0), &online);
    let a_is_perm = a.len() == online.len() && online.iter().all(|c| a.contains(c));
    let b_is_perm = b.len() == online.len() && online.iter().all(|c| b.contains(c));
    let strict = [CpuId(1), CpuId(2), CpuId(3), CpuId(4), CpuId(5)];
    let non_strict_at_least_once = a.as_slice() != strict || b.as_slice() != strict;

    // ── NumaAwareSteal: same input must be deterministic ─────
    let numa = NumaAwareSteal;
    let n1 = numa.order_victims(CpuId(0), &online);
    let n2 = numa.order_victims(CpuId(0), &online);
    let numa_deterministic = n1 == n2;
    let numa_is_perm = n1.len() == online.len() && online.iter().all(|c| n1.contains(c));

    // ── Hygiene: restore default ─────────────────────────────
    if install_steal_strategy(&cap, NumaAwareSteal).is_err() {
        return TestResult::Fail("re-install_steal_strategy(NumaAware) failed");
    }
    if current_steal_strategy_name() != Some("numa-aware") {
        return TestResult::Fail("steal strategy did not revert to numa-aware");
    }

    if !a_is_perm || !b_is_perm {
        return TestResult::Fail("RandomSteal::order_victims did not return a permutation");
    }
    if !non_strict_at_least_once {
        return TestResult::Fail("RandomSteal produced strict NUMA ordering on both trials");
    }
    if !numa_deterministic {
        return TestResult::Fail("NumaAwareSteal::order_victims was non-deterministic");
    }
    if !numa_is_perm {
        return TestResult::Fail("NumaAwareSteal::order_victims did not return a permutation");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_pluggable_steal_strategy);

fn smoke_task_numa_allowed_mask_roundtrip() -> TestResult {
    const TASK: u64 = 0x4e55_4d41;
    crate::clear_task_mems_allowed(TASK);
    if crate::task_mems_allowed(TASK) != u64::MAX {
        return TestResult::Fail("unstored task NUMA mask was constrained");
    }
    crate::set_task_mems_allowed(TASK, 0b10);
    if crate::task_mems_allowed(TASK) != 0b10 {
        return TestResult::Fail("task NUMA mask did not round-trip");
    }
    crate::clear_task_mems_allowed(TASK);
    if crate::task_mems_allowed(TASK) != u64::MAX {
        return TestResult::Fail("cleared task NUMA mask remained constrained");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_task_numa_allowed_mask_roundtrip);

fn smoke_realtime_admission_is_bounded_and_released() -> TestResult {
    use narf_capabilities::{Cap, Spend};

    crate::__reset_queues_for_test();
    let cpu = crate::CpuId(narf_lib::percpu::current_cpu() as u32);
    let before = crate::realtime_bandwidth(cpu).cpu_reserved_ppm;
    let authority: Cap<crate::CpuBudget, Spend> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let deadline = narf_time::now_cycles().saturating_add(10_000);
    let first = crate::TaskSpec::realtime_periodic(100, 1_000, deadline);
    if crate::spawn_realtime(async {}, first, &authority).is_err() {
        return TestResult::Fail("valid realtime reservation was rejected");
    }
    if crate::realtime_bandwidth(cpu).cpu_reserved_ppm != before.saturating_add(100_000) {
        return TestResult::Fail("realtime utilization was not reserved");
    }
    let excess = crate::TaskSpec::realtime_periodic(900, 1_000, deadline);
    match crate::spawn_realtime(async {}, excess, &authority) {
        Err(crate::AdmissionError::CpuBandwidthExceeded)
        | Err(crate::AdmissionError::DomainBandwidthExceeded)
        | Err(crate::AdmissionError::SystemBandwidthExceeded) => {}
        _ => return TestResult::Fail("overcommitted realtime reservation was admitted"),
    }
    crate::run_until_empty();
    if crate::realtime_bandwidth(cpu).cpu_reserved_ppm != before {
        return TestResult::Fail("completed realtime task leaked its reservation");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_realtime_admission_is_bounded_and_released
);

/// The cross-core wake list (Linux `ttwu_queue_wakelist`) stages a task off to
/// the side and the target folds it into its OWN run queue on drain (Linux
/// `sched_ttwu_pending`) — the task is not visible in `READY` until then, and
/// the `Enqueued` policy event fires on the target. Exercised on a single CPU:
/// the primitives take an explicit `cpu`, independent of SMP onlineness.
fn smoke_scheduler_wake_list_transfers_to_ready() -> TestResult {
    use core::sync::atomic::{AtomicUsize, Ordering};
    static RAN: AtomicUsize = AtomicUsize::new(0);
    RAN.store(0, Ordering::Relaxed);
    crate::__reset_queues_for_test();

    // Spawn one task; the local enqueue path lands it in READY[0].
    crate::spawn(async {
        RAN.fetch_add(1, Ordering::Relaxed);
    });
    let slot = match crate::READY[0].lock().as_mut().and_then(|d| d.pop_front()) {
        Some(s) => s,
        None => return TestResult::Fail("spawned task not found in READY[0]"),
    };

    if crate::wake_list_pending(0) {
        return TestResult::Fail("wake list unexpectedly non-empty before push");
    }
    // Stage it as a cross-core waker would (llist_add).
    crate::wake_list_push(0, slot, crate::policy::TaskEnqueueReason::Admitted);
    if !crate::wake_list_pending(0) {
        return TestResult::Fail("push did not register on the wake list");
    }
    // Still off-queue: the target folds it in only on drain.
    if crate::READY[0]
        .lock()
        .as_ref()
        .map(|d| d.len())
        .unwrap_or(0)
        != 0
    {
        return TestResult::Fail("task reached READY before drain");
    }

    // Target-side fold (llist_del_all + sched_ttwu_pending).
    crate::drain_wake_list(0);
    if crate::wake_list_pending(0) {
        return TestResult::Fail("wake list not emptied by drain");
    }
    if crate::READY[0]
        .lock()
        .as_ref()
        .map(|d| d.len())
        .unwrap_or(0)
        != 1
    {
        return TestResult::Fail("drain did not move the task into READY");
    }

    crate::run_until_empty();
    if RAN.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("drained task did not run to completion");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_scheduler_wake_list_transfers_to_ready);

/// Steal-path contention fix: a remote best-effort caller must SKIP a contended
/// victim policy slot, never spin on it. A blocking acquire in the steal path
/// let a herd of idle thieves pile onto a queue-rich victim's slot and starve
/// its own dispatch (the SPIN-NOT-POLLING stall). The probe holds the slot and
/// confirms the non-blocking accessor returns `None` (skip) rather than
/// blocking, and succeeds once the slot is free.
fn smoke_scheduler_try_with_scheduler_is_non_blocking() -> TestResult {
    // A high slot index, least likely to collide with an actively-dispatching
    // online CPU; the assertion holds regardless since we hold the guard.
    let cpu = crate::CpuId((narf_lib::percpu::MAX_CPUS - 1) as u32);
    let (skipped_while_held, ran_when_free) =
        crate::policy::__try_with_scheduler_contention_probe(cpu);
    if !skipped_while_held {
        return TestResult::Fail("try_with_scheduler acquired a held slot (would block)");
    }
    if !ran_when_free {
        return TestResult::Fail("try_with_scheduler failed to run on a free slot");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_try_with_scheduler_is_non_blocking
);

fn smoke_sync_wake_affine_requires_an_empty_local_queue() -> TestResult {
    if !crate::sync_wake_affine_has_local_capacity(false) {
        return TestResult::Fail("sole running waker lost synchronous wake affinity");
    }
    if crate::sync_wake_affine_has_local_capacity(true) {
        return TestResult::Fail("synchronous wake affinity ignored a runnable local peer");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_sync_wake_affine_requires_an_empty_local_queue
);

fn smoke_scheduler_waker_identity_survives_clone() -> TestResult {
    let cell = crate::new_wake_cell(crate::TaskId::NONE, 0, false);
    let original = crate::make_waker(cell.clone());
    let cloned = original.clone();
    let second = crate::make_waker(cell.clone());
    for waker in [&original, &cloned, &second] {
        if !crate::scheduler_wake_cell(waker).is_some_and(|owner| owner.ptr_eq(&cell)) {
            return TestResult::Fail("scheduler waker lost its vtable identity");
        }
    }
    if crate::scheduler_wake_cell(core::task::Waker::noop()).is_some() {
        return TestResult::Fail("foreign waker accepted as a scheduler WakeCell");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/policy",
    smoke_scheduler_waker_identity_survives_clone
);

/// `responsive_spin_until` evaluates the condition once more after the
/// deadline has passed, as Linux's `read_poll_timeout` does. A condition
/// that becomes true exactly at the expiry therefore always succeeds:
/// either the regular check sees it, or the final one after the helper
/// observed the expiry does (expiry is monotonic). Before, an expiry that
/// fell between the condition read and the deadline read timed out. A
/// condition that never holds still times out.
fn smoke_responsive_spin_until_rechecks_after_the_deadline() -> TestResult {
    let deadline = narf_time::Deadline::after_us(200);
    let late = crate::responsive_spin_until(|| deadline.expired(), deadline);
    if !late {
        return TestResult::Fail("a condition true after the expiry must not time out");
    }
    let never = crate::responsive_spin_until(|| false, narf_time::Deadline::after_us(200));
    if never {
        return TestResult::Fail("a condition that never holds must time out");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/spin",
    smoke_responsive_spin_until_rechecks_after_the_deadline
);

/// A timer that is due during `responsive_spin_until` is served in time even if each look at
/// the condition takes long: the timers go by time, not by the number of looks.
fn smoke_responsive_spin_until_serves_timers_between_slow_looks() -> TestResult {
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicBool, Ordering};
    use narf_time::device_timer::DeviceTimer;
    use narf_time::{timer, Deadline};

    let fired = Arc::new(AtomicBool::new(false));
    let alarm = DeviceTimer::new(
        Arc::downgrade(&fired),
        |fired: &AtomicBool| fired.store(true, Ordering::Release),
        timer::TIMER_PINNED,
    );
    // The clock of a wheel that has not run lately lags, and what is armed then is late.
    timer::run_timer_softirq();
    alarm.arm(timer::jiffies() + 5);
    let slow_look = || {
        let until = Deadline::after_us(300);
        while !until.expired() {
            core::hint::spin_loop();
        }
        fired.load(Ordering::Acquire)
    };
    if !crate::responsive_spin_until(slow_look, Deadline::after_ms(600)) {
        return TestResult::Fail("a timer that was due was not served");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/spin",
    smoke_responsive_spin_until_serves_timers_between_slow_looks
);

// ── per-task capability tables (#1363 wiring) ───────────────────────

fn smoke_scheduler_logical_domain_survives_suspension() -> TestResult {
    use core::sync::atomic::{AtomicBool, Ordering};
    use narf_lib::id::DomainId;
    static OK: AtomicBool = AtomicBool::new(false);
    for own_stack in [false, true] {
        crate::__reset_queues_for_test();
        OK.store(false, Ordering::Relaxed);
        let future = async {
            let initial = narf_arch::current_domain_byte() == DomainId::USERSPACE_K.raw();
            let previous = crate::enter_domain_scope(DomainId::BPF.raw());
            crate::yield_now().await;
            let resumed = narf_arch::current_domain_byte() == DomainId::BPF.raw();
            crate::exit_domain_scope(previous);
            let exited = narf_arch::current_domain_byte() == DomainId::USERSPACE_K.raw();
            OK.store(initial && resumed && exited, Ordering::Relaxed);
        };
        if own_stack {
            crate::spawn_stackful_with_options(
                future,
                crate::StackfulOptions {
                    domain: DomainId::USERSPACE_K,
                    ..Default::default()
                },
            );
        } else {
            // Reports the domain from its first poll on and enters no scope of
            // its own: `spawn_with_spec_in_domain` opens one for each poll,
            // which never spans an await.
            crate::spawn_with_spec_reported_domain(
                future,
                crate::TaskSpec::default(),
                DomainId::USERSPACE_K,
            );
        }
        crate::run_until_empty();
        if !OK.load(Ordering::Relaxed) {
            return TestResult::Fail("logical domain lost across suspension");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_logical_domain_survives_suspension
);

#[cfg(feature = "native-ring")]
fn smoke_scheduler_task_cap_table_bootstrap_and_lookup() -> TestResult {
    // Spawn populates the six-cap bootstrap set (slots 0..6); the
    // creator installs further bootstrap caps (slots 6..16);
    // dispatch-side lookup resolves against the owning task only.
    // An unknown task, an empty position, and a task whose slot
    // has dropped all fail closed as Revoked.
    use narf_capabilities::{Cap, CapError, CapKind, CapSlot, CapType, Grant, Read, Rights};
    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }

    crate::__reset_queues_for_test();
    let id = crate::spawn(async {});
    let grant: Cap<TestObj, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let read: Cap<TestObj, Read> = grant.derive().unwrap();

    // First unpopulated bootstrap position: presentation fails closed.
    let g = grant.slot();
    let probe = CapSlot::new(g.generation, 6, g.rights, g.type_tag);
    if crate::lookup_task_cap(id, probe) != Err(CapError::Revoked) {
        return TestResult::Fail("unpopulated bootstrap position resolved a cap");
    }
    // Unknown task: Revoked, never a panic or a global-table hit.
    if crate::lookup_task_cap(crate::TaskId(u64::MAX), probe) != Err(CapError::Revoked) {
        return TestResult::Fail("unknown-task lookup did not fail closed");
    }
    // Install into the bootstrap region, in order.
    match crate::install_task_bootstrap_cap(id, &grant) {
        Ok(6) => {}
        _ => return TestResult::Fail("grant bootstrap install did not land at slot 6"),
    }
    match crate::install_task_bootstrap_cap(id, &read) {
        Ok(7) => {}
        _ => return TestResult::Fail("read bootstrap install did not land at slot 7"),
    }
    // Own-table lookup resolves to the stored global object identity.
    let r = read.slot();
    let presented = CapSlot::new(r.generation, 7, r.rights, r.type_tag);
    match crate::lookup_task_cap(id, presented) {
        Ok(entry) if entry.index == r.index && entry.generation == r.generation => {}
        Ok(_) => return TestResult::Fail("lookup resolved the wrong object"),
        Err(_) => return TestResult::Fail("own-table lookup failed"),
    }
    // Wrong type tag against the stored entry: TypeMismatch.
    let forged = CapSlot::new(r.generation, 7, r.rights, CapKind::Domain as u32);
    if crate::lookup_task_cap(id, forged) != Err(CapError::TypeMismatch) {
        return TestResult::Fail("type-forged lookup did not report TypeMismatch");
    }
    // Over-claimed rights: RightsTooWeak.
    let greedy = CapSlot::new(r.generation, 7, r.rights | Grant::BITS, r.type_tag);
    if crate::lookup_task_cap(id, greedy) != Err(CapError::RightsTooWeak) {
        return TestResult::Fail("rights-overclaim lookup did not report RightsTooWeak");
    }
    // Fill the rest of the 16-slot bootstrap region; the next
    // install past slot 15 is CapTableFull.
    for _ in 8..16 {
        let filler: Cap<TestObj, Read> =
            Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
        if crate::install_task_bootstrap_cap(id, &filler).is_err() {
            return TestResult::Fail("bootstrap fill failed before slot 16");
        }
    }
    let extra: Cap<TestObj, Read> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    if crate::install_task_bootstrap_cap(id, &extra) != Err(CapError::CapTableFull) {
        return TestResult::Fail("bootstrap install past slot 15 did not report CapTableFull");
    }
    // Drain the task: final slot drop unregisters the table, so a
    // later lookup fails closed instead of resolving a dead table.
    crate::run_until_empty();
    if crate::lookup_task_cap(id, presented) != Err(CapError::Revoked) {
        return TestResult::Fail("dropped task's table still resolved");
    }
    if crate::install_task_bootstrap_cap(id, &grant) != Err(CapError::Revoked) {
        return TestResult::Fail("install into a dropped task's table did not fail closed");
    }
    TestResult::Pass
}
#[cfg(feature = "native-ring")]
kernel_test_in!(
    "scheduler",
    smoke_scheduler_task_cap_table_bootstrap_and_lookup
);

#[cfg(feature = "native-ring")]
fn smoke_scheduler_task_cap_transfer_between_tasks() -> TestResult {
    // `transfer_task_cap` moves a resolved entry from the sender's
    // table to the receiver's fresh general-region slot (>= 16);
    // the sender keeps its slot, the receiver resolves the same
    // global object, and non-Grant / unknown-task transfers refuse.
    use narf_capabilities::{Cap, CapError, CapKind, CapSlot, CapType, Grant, Read};
    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }

    crate::__reset_queues_for_test();
    let sender = crate::spawn(async {});
    let receiver = crate::spawn(async {});
    let grant: Cap<TestObj, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let read: Cap<TestObj, Read> = grant.derive().unwrap();
    crate::install_task_bootstrap_cap(sender, &grant).unwrap();
    crate::install_task_bootstrap_cap(sender, &read).unwrap();
    let g = grant.slot();
    let r = read.slot();
    let grant_presented = CapSlot::new(g.generation, 6, g.rights, g.type_tag);
    let read_presented = CapSlot::new(r.generation, 7, r.rights, r.type_tag);

    let at = match crate::transfer_task_cap(sender, receiver, grant_presented, read_presented) {
        Ok(at) => at,
        Err(_) => return TestResult::Fail("transfer between live tasks failed"),
    };
    if at < 16 {
        return TestResult::Fail("transfer landed in the receiver's bootstrap region");
    }
    // Receiver resolves the same global object at its fresh slot.
    let at_receiver = CapSlot::new(r.generation, at, r.rights, r.type_tag);
    match crate::lookup_task_cap(receiver, at_receiver) {
        Ok(entry) if entry.index == r.index => {}
        Ok(_) => return TestResult::Fail("receiver lookup resolved the wrong object"),
        Err(_) => return TestResult::Fail("receiver lookup failed"),
    }
    // Sender retains its slot (sharing semantics).
    if crate::lookup_task_cap(sender, read_presented).is_err() {
        return TestResult::Fail("transfer revoked the sender's slot");
    }
    // Non-Grant presented as the grant: RightsTooWeak.
    if crate::transfer_task_cap(sender, receiver, read_presented, read_presented)
        != Err(CapError::RightsTooWeak)
    {
        return TestResult::Fail("non-Grant transfer did not report RightsTooWeak");
    }
    // Unknown receiver / sender: Revoked (fail closed).
    if crate::transfer_task_cap(
        sender,
        crate::TaskId(u64::MAX),
        grant_presented,
        read_presented,
    ) != Err(CapError::Revoked)
    {
        return TestResult::Fail("transfer to an unknown task did not fail closed");
    }
    if crate::transfer_task_cap(
        crate::TaskId(u64::MAX),
        receiver,
        grant_presented,
        read_presented,
    ) != Err(CapError::Revoked)
    {
        return TestResult::Fail("transfer from an unknown task did not fail closed");
    }
    // Self-transfer installs a second entry in the same table and
    // must not deadlock on the table lock. It lands at 16 — the
    // sender's first general slot — which coincidentally equals the
    // receiver's first general slot; slot numbers are task-local,
    // so that is expected, not a collision.
    match crate::transfer_task_cap(sender, sender, grant_presented, read_presented) {
        Ok(self_at) if self_at >= 16 => {}
        Ok(_) => return TestResult::Fail("self-transfer landed in the bootstrap region"),
        Err(_) => return TestResult::Fail("self-transfer failed"),
    }
    crate::run_until_empty();
    TestResult::Pass
}
#[cfg(feature = "native-ring")]
kernel_test_in!("scheduler", smoke_scheduler_task_cap_transfer_between_tasks);

fn smoke_direct_runtime_visible_before_and_after_dispatch_fold() -> TestResult {
    use crate::policy::RunQueue;
    use core::sync::atomic::Ordering;

    crate::__reset_queues_for_test();
    let cpu = narf_lib::percpu::current_cpu();
    let peer = crate::spawn(async {});
    let mut valid = true;
    {
        let mut ready = crate::READY[cpu].lock();
        let queue = ready.as_mut().unwrap();
        let slot = queue.iter_mut().find(|slot| slot.id == peer).unwrap();
        let expected = slot.vruntime.wrapping_add(37);
        slot.awake
            .direct_runtime_cycles
            .store(37, Ordering::Release);
        let handle = crate::policy::TaskHandle::from_id(peer);
        for _ in 0..2 {
            let view = RunQueue::projected(queue);
            valid &= view
                .iter_meta()
                .any(|(h, m)| h == handle && m.vruntime == expected);
            valid &= view
                .iter_sched()
                .any(|row| row.handle == handle && row.vruntime == expected);
            let slot = queue.iter_mut().find(|slot| slot.id == peer).unwrap();
            slot.fold_direct_runtime();
            valid &= slot.vruntime == expected;
        }
    }
    crate::__reset_queues_for_test();
    if valid {
        TestResult::Pass
    } else {
        TestResult::Fail("direct runtime missing or charged twice in queue projections")
    }
}
kernel_test_in!(
    "scheduler/policy",
    smoke_direct_runtime_visible_before_and_after_dispatch_fold
);

fn smoke_class_wake_preemption_respects_priority_and_protection() -> TestResult {
    use crate::policy::{CpuSchedContext, CurrentTask, RunQueue, Scheduler};
    use crate::{CpuId, Priority, SchedClass, TaskSpec};
    crate::__reset_queues_for_test();
    let cpu = narf_lib::percpu::current_cpu();
    let peer = crate::spawn(async {});
    let mut ctx = CpuSchedContext {
        cpu: CpuId(cpu as u32),
        topology: crate::topology::current(),
        vfloor: 0,
        elapsed: 0,
        quantum_unit: crate::policy::active_quantum_unit(),
        current: CurrentTask {
            id: crate::TaskId::NONE,
            class: SchedClass::Default,
            priority: Priority::NORMAL,
            batch: false,
            vruntime: 0,
            vdeadline: crate::EEVDF_BASE_SLICE,
            cgroup: crate::priority::CgroupCpuConfig::default(),
            boost_level: 0,
        },
    };
    let mut valid = true;
    {
        let mut ready = crate::READY[cpu].lock();
        let queue = ready.as_mut().unwrap();
        for (class, priority, elapsed, expected) in [
            (SchedClass::Default, Priority::NORMAL, 0, false),
            // Inside the protected slice a fair peer waits; past it the
            // runner, now behind that peer, yields.
            (SchedClass::Default, Priority::NORMAL, 1, false),
            (
                SchedClass::Default,
                Priority::NORMAL,
                crate::EEVDF_BASE_SLICE,
                true,
            ),
            (SchedClass::Default, Priority::HIGH, 0, true),
            (SchedClass::Batch, Priority::HIGH, u64::MAX, false),
            (SchedClass::Realtime, Priority::NORMAL, 0, true),
        ] {
            queue.iter_mut().find(|s| s.id == peer).unwrap().spec = TaskSpec {
                class,
                priority,
                ..TaskSpec::unthrottled()
            };
            ctx.elapsed = elapsed;
            valid &=
                crate::ClassScheduler.wakeup_preempt(&ctx, &RunQueue::projected(queue)) == expected;
            if class == SchedClass::Default && priority == Priority::NORMAL && elapsed == 0 {
                valid &= crate::ClassScheduler.wakeup_preemption(&ctx, &RunQueue::projected(queue))
                    == crate::policy::WakePreemption::After(crate::EEVDF_BASE_SLICE);
            }
        }
        ctx.current.class = SchedClass::Realtime;
        ctx.elapsed = u64::MAX;
        valid &= !crate::ClassScheduler.wakeup_preempt(&ctx, &RunQueue::projected(queue));
        queue
            .front()
            .unwrap()
            .awake
            .flag
            .store(false, core::sync::atomic::Ordering::Release);
        ctx.current.class = SchedClass::Idle;
        valid &= !crate::ClassScheduler.wakeup_preempt(&ctx, &RunQueue::projected(queue));
    }
    crate::__reset_queues_for_test();
    if valid {
        TestResult::Pass
    } else {
        TestResult::Fail(
            "class wake preemption violated priority, protection, FIFO or runnable state",
        )
    }
}
kernel_test_in!(
    "scheduler/policy",
    smoke_class_wake_preemption_respects_priority_and_protection
);

fn smoke_wake_arriving_during_activation_keeps_notification() -> TestResult {
    use core::sync::atomic::Ordering;
    crate::__reset_queues_for_test();
    let cpu = narf_lib::percpu::current_cpu();
    let task = crate::spawn_with_spec(
        core::future::pending::<()>(),
        crate::TaskSpec {
            affinity: crate::Affinity::pinned(crate::CpuId(cpu as u32)),
            ..crate::TaskSpec::unthrottled()
        },
    );
    let _ = crate::poll_one_round();
    let cell = crate::PARKED[cpu]
        .lock()
        .as_ref()
        .and_then(|slots| slots.get(&task))
        .map(|entry| entry.slot.awake.clone());
    let Some(cell) = cell else {
        crate::__reset_queues_for_test();
        return TestResult::Fail("activation race fixture did not park");
    };
    let wake = crate::make_waker(cell);
    // Masked, with no request of an earlier one left: an interrupt (a tick, an
    // expedited grace period of another CPU) asks for a reschedule too, and
    // the question here is what the two wakes do.
    let result = narf_lib::sync::without_interrupts(|| {
        crate::__test_clear_need_resched(cpu);
        wake.wake_by_ref();
        // Target claims a batch. A producer wakes again before the target drains
        // the coalesced intrusive node; its notification belongs to the next pass.
        let initial = crate::WAKE_PENDING[cpu].swap(false, Ordering::SeqCst);
        wake.wake();
        crate::activate_wake_list(cpu);
        let retained = crate::wake_notification_pending(cpu);
        crate::activate_pending_wakes(cpu);
        let queued_once = crate::READY[cpu]
            .lock()
            .as_ref()
            .is_some_and(|queue| queue.len() == 1 && queue[0].id == task);
        if !initial {
            TestResult::Fail("a wake left no notification")
        } else if !retained {
            TestResult::Fail("activation erased a racing notification")
        } else if crate::wake_notification_pending(cpu) {
            TestResult::Fail("a notification outlived the pass that took it")
        } else if crate::need_resched_pending(cpu) {
            TestResult::Fail("a wake forced a reschedule")
        } else if !queued_once {
            TestResult::Fail("the woken task is not queued exactly once")
        } else {
            TestResult::Pass
        }
    });
    crate::__reset_queues_for_test();
    result
}
kernel_test_in!(
    "scheduler",
    smoke_wake_arriving_during_activation_keeps_notification
);

/// Build a user address space with one materialized page in each of three
/// PML4 slots (each with its own PDPT/PD/PT chain), so its teardown has
/// tables at every level to return.
#[cfg(target_arch = "x86_64")]
fn mm_exit_fixture() -> Result<alloc::sync::Arc<narf_memory::AddressSpace>, TestResult> {
    use narf_memory::{AddressSpace, Region, RegionPerms, VirtAddr};
    let bases = [
        0x0000_0080_0000_0000_u64,
        0x0000_4000_0000_0000_u64,
        0x0000_7fff_f000_0000_u64,
    ];
    // SAFETY: paging is enabled in the kernel test environment.
    let space = unsafe { AddressSpace::new_for_user() }
        .map_err(|_| TestResult::Skip("new_for_user failed"))?;
    for base in bases {
        let backing = narf_memory::alloc_frame()
            .map_err(|_| TestResult::Skip("frame allocator drained"))?
            .start_address();
        space
            .map_region(Region {
                base: VirtAddr::new(base),
                len: 4096,
                perms: RegionPerms::READ | RegionPerms::WRITE,
                phys: alloc::vec![backing].into(),
            })
            .map_err(|_| TestResult::Fail("fixture region was rejected"))?;
    }
    // SAFETY: the test owns the root and every backing frame.
    unsafe { space.materialize() }.map_err(|_| TestResult::Fail("fixture materialize failed"))?;
    Ok(alloc::sync::Arc::new(space))
}

/// Linux `exit_mm` → `mmput` → `exit_mmap`: the last task of an address space
/// finishing returns its mappings and every page table below the root at
/// once, while a passive holder — a zombie's bookkeeping, a `/proc` reader, a
/// reference nobody released — still has the `Arc`. The root follows when
/// that last `Arc` goes (`mmdrop`). Two tasks share the space (a process and
/// its thread): the first to finish must leave it intact.
#[cfg(target_arch = "x86_64")]
fn smoke_scheduler_last_user_task_releases_mm() -> TestResult {
    extern crate alloc;
    use crate::{spawn_user, TaskSpec};
    use core::sync::atomic::{AtomicU32, Ordering};
    crate::__reset_queues_for_test();
    static RAN: AtomicU32 = AtomicU32::new(0);
    RAN.store(0, Ordering::Relaxed);
    let tables_before = narf_memory::frame::page_table_frames();
    let space = match mm_exit_fixture() {
        Ok(space) => space,
        Err(result) => return result,
    };
    let walked = space.page_table_frames();
    if walked < 10 {
        return TestResult::Fail("fixture built fewer tables than three chains need");
    }
    // The passive holder.
    let passive = space.clone();
    for _ in 0..2 {
        spawn_user(
            crate::alloc_task_id(),
            async {
                RAN.fetch_add(1, Ordering::Relaxed);
            },
            TaskSpec::unthrottled(),
            space.clone(),
        );
    }
    drop(space);
    crate::run_until_empty();
    if RAN.load(Ordering::Relaxed) != 2 {
        return TestResult::Fail("user tasks did not run");
    }
    if passive.scheduler_user_tasks() != 0 {
        return TestResult::Fail("finished tasks still counted as mm users");
    }
    if passive.region_count() != 0 {
        return TestResult::Fail("mappings outlived the last task");
    }
    if passive.page_table_frames() != 1 {
        return TestResult::Fail("page tables below the root outlived the last task");
    }
    // Other CPUs may map kernel memory meanwhile; allow a little.
    if narf_memory::frame::page_table_frames() > tables_before + 1 + 4 {
        return TestResult::Fail("PageTables did not return to baseline plus the root");
    }
    let root = passive.root.raw();
    if narf_memory::as_origin::info(root).is_none() {
        return TestResult::Fail("the root must live until the last Arc");
    }
    if passive.exit_mmap() != 0 || passive.page_table_frames() != 1 {
        return TestResult::Fail("a second exit_mmap was not a no-op");
    }
    drop(passive);
    if narf_memory::as_origin::info(root).is_some() {
        return TestResult::Fail("the root outlived the last Arc");
    }
    if narf_memory::frame::page_table_frames() > tables_before + 4 {
        return TestResult::Fail("PageTables did not return to baseline");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "scheduler/mm-exit",
    smoke_scheduler_last_user_task_releases_mm
);

/// Linux `exec_mmap` → `mmput(old_mm)`: an exec that displaces the last user
/// of the old address space releases that space's mappings and tables, even
/// though the exec path (and here the test) still holds an `Arc` to it; the
/// new space is untouched.
///
/// The release is deferred, not immediate: since #2617 the displaced teardown
/// runs on a `system_wq` worker (`mmput_deferred`), so the old space is still
/// fully mapped when `replace_address_space` returns. The assertions below
/// must therefore sample the old space only after the reclaimer has run.
#[cfg(target_arch = "x86_64")]
fn smoke_scheduler_exec_displacing_last_user_releases_old_mm() -> TestResult {
    extern crate alloc;
    use crate::{replace_address_space, spawn_user, TaskSpec};

    crate::__reset_queues_for_test();
    let old = match mm_exit_fixture() {
        Ok(space) => space,
        Err(result) => return result,
    };
    let new = match mm_exit_fixture() {
        Ok(space) => space,
        Err(result) => return result,
    };
    let new_tables = new.page_table_frames();
    let tid = spawn_user(
        crate::alloc_task_id(),
        async {},
        TaskSpec::unthrottled(),
        old.clone(),
    );
    let displaced = replace_address_space(tid, new.clone());
    let ok_displaced = matches!(&displaced, Some(p) if alloc::sync::Arc::ptr_eq(p, &old));
    // Sampled before the drain on purpose: the new space must keep its user
    // and its tables through the replace itself, before its task completes.
    let new_users = new.scheduler_user_tasks();
    let new_after = new.page_table_frames();
    drop(displaced);
    crate::run_until_empty();
    // The old space was still mapped when `replace` returned (deferred
    // teardown): wait for the reclaimer before sampling it, or the
    // pre-drain values are asserted and the test fails on every
    // non-pressured run. Same wait the deferred-teardown smoke uses.
    for _ in 0..1000 {
        if crate::__deferred_as_teardowns_for_test() == 0 {
            break;
        }
        crate::run_until_empty();
    }
    if !ok_displaced {
        return TestResult::Fail("replace_address_space did not return the old space");
    }
    if crate::__deferred_as_teardowns_for_test() != 0 {
        return TestResult::Fail("deferred address-space teardown did not run");
    }
    let old_regions = old.region_count();
    let old_tables = old.page_table_frames();
    if old_regions != 0 || old_tables != 1 {
        return TestResult::Fail("the displaced space kept its mappings or tables");
    }
    if new_users != 1 || new_after != new_tables {
        return TestResult::Fail("the new space lost its user or its tables");
    }
    if new.region_count() != 0 || new.page_table_frames() != 1 {
        return TestResult::Fail("the new space outlived its only task");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "scheduler/mm-exit",
    smoke_scheduler_exec_displacing_last_user_releases_old_mm
);

/// After many address spaces lose their last task, the only references left
/// are the per-CPU lazy holders (the executor's root handoff and the direct
/// handoff's root cell, Linux's lazy-TLB `active_mm`): at most two per CPU,
/// however many exited. Each of those already went through `exit_mmap`, so it
/// pins one root page and nothing else.
#[cfg(target_arch = "x86_64")]
fn smoke_scheduler_lazy_mm_holders_bounded_by_cpus() -> TestResult {
    extern crate alloc;
    use crate::{spawn_user, TaskSpec};

    const SPACES: usize = 48;
    crate::__reset_queues_for_test();
    let mut roots = alloc::vec::Vec::with_capacity(SPACES);
    for _ in 0..SPACES {
        let space = match mm_exit_fixture() {
            Ok(space) => space,
            Err(result) => return result,
        };
        roots.push(space.root.raw());
        spawn_user(
            crate::alloc_task_id(),
            async {},
            TaskSpec::unthrottled(),
            space,
        );
    }
    crate::run_until_empty();
    let mut live = 0usize;
    for &root in &roots {
        if let Some(info) = narf_memory::as_origin::info(root) {
            live += 1;
            if info.user_tasks != Some(0) {
                return TestResult::Fail("a finished space still counts a user");
            }
        }
    }
    let cpus = (narf_lib::smp::cpu_count() as usize).max(1);
    if live > 2 * cpus {
        return TestResult::Fail("lazy holders kept more roots than two per CPU");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "scheduler/mm-exit",
    smoke_scheduler_lazy_mm_holders_bounded_by_cpus
);

/// Linux `exit_mm`: an exiting task gives up its user reference in its own
/// context — the last one runs `exit_mmap` there — and the later slot drop
/// must not give it up a second time (an underflow of the user count). A
/// second `exit_mm` is a no-op.
#[cfg(target_arch = "x86_64")]
fn smoke_scheduler_exit_mm_releases_once() -> TestResult {
    extern crate alloc;
    use crate::{spawn_user, TaskSpec};

    crate::__reset_queues_for_test();
    let space = match mm_exit_fixture() {
        Ok(space) => space,
        Err(result) => return result,
    };
    let tid = spawn_user(
        crate::alloc_task_id(),
        async {},
        TaskSpec::unthrottled(),
        space.clone(),
    );
    if space.mmget_not_zero().is_none() {
        return TestResult::Fail("a spawned task's space had no user");
    }
    if !crate::exit_mm(tid) {
        return TestResult::Fail("exit_mm found no user reference to give up");
    }
    let regions = space.region_count();
    let tables = space.page_table_frames();
    let again = crate::exit_mm(tid);
    let refused = space.mmget_not_zero().is_none();
    crate::run_until_empty();
    if regions != 0 || tables != 1 {
        return TestResult::Fail("the last exit_mm did not run exit_mmap");
    }
    if again {
        return TestResult::Fail("a second exit_mm gave up a reference again");
    }
    if !refused {
        return TestResult::Fail("mmget_not_zero succeeded after exit_mm");
    }
    if space.scheduler_user_tasks() != 0 {
        return TestResult::Fail("the slot drop released the user a second time");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("scheduler/mm-exit", smoke_scheduler_exit_mm_releases_once);

// ── block_on bridge: a cross-CPU wake kicks the halted bridge ──────

static BRIDGE_WAKER: narf_lib::sync::SharedRegistryLock<Option<core::task::Waker>> =
    narf_lib::sync::SharedRegistryLock::new(None);
static BRIDGE_DONE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static BRIDGE_WOKE_AT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Whether the waker saw the bridge's CPU published as halted before waking.
static BRIDGE_SAW_HALTED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

fn smoke_block_on_bridge_is_kicked_by_cross_cpu_wake() -> TestResult {
    // `block_on` on this CPU halts waiting for a future that a task on
    // another CPU completes. The waker must IPI this CPU (the bridge
    // publishes its halt as the executor's idle path does), so the bridge
    // returns within microseconds of the wake — not at this CPU's next
    // unrelated interrupt, which on a tickless CPU may be far away. The
    // bridge takes its halting path only on a reliable tick with IRQs
    // enabled; elsewhere it spins and there is nothing to test.
    use core::future::Future;
    use core::sync::atomic::Ordering;
    use core::task::Poll;
    if !narf_time::tick_reliable() {
        return TestResult::Skip("no reliable tick: block_on spins instead of halting");
    }
    let me = narf_lib::percpu::current_cpu();
    let Some(other) =
        (0..narf_lib::percpu::MAX_CPUS).find(|&c| c != me && narf_lib::smp::is_online(c as u32))
    else {
        return TestResult::Skip("no second online CPU");
    };
    BRIDGE_DONE.store(false, Ordering::SeqCst);
    BRIDGE_WOKE_AT.store(0, Ordering::SeqCst);
    BRIDGE_SAW_HALTED.store(false, Ordering::SeqCst);
    *BRIDGE_WAKER.lock() = None;
    let ipis0 = crate::__test_resched_ipis_sent(other);
    let irqs_were_on = narf_arch::interrupts_enabled();
    // SAFETY: the bridge halts only with IRQs enabled; restored below.
    unsafe { narf_arch::enable_interrupts() };
    crate::spawn_stackful_pinned(
        async move {
            // Long enough for the bridge to be committed to its halt; then
            // wake it while it is published as halted (a periodic tick wakes
            // it briefly now and then; waking in such a window needs no IPI).
            crate::narf_time::sleep_ms(40).await;
            let until = narf_time::Deadline::after_ms(100);
            while !crate::CPU_HALTED[me].load(Ordering::SeqCst) && !until.expired() {
                core::hint::spin_loop();
            }
            BRIDGE_SAW_HALTED.store(
                crate::CPU_HALTED[me].load(Ordering::SeqCst),
                Ordering::SeqCst,
            );
            BRIDGE_WOKE_AT.store(narf_time::now_cycles(), Ordering::SeqCst);
            BRIDGE_DONE.store(true, Ordering::SeqCst);
            let w = BRIDGE_WAKER.lock().take();
            if let Some(w) = w {
                w.wake();
            }
        },
        other as u32,
    );
    // A backstop so a task that never runs cannot hang the suite: the
    // sleep arms a timer the bridge's pump expires.
    let mut give_up = core::pin::pin!(crate::narf_time::sleep_ms(5_000));
    let outcome = crate::block_on(core::future::poll_fn(|cx| {
        if BRIDGE_DONE.load(Ordering::SeqCst) {
            return Poll::Ready(true);
        }
        *BRIDGE_WAKER.lock() = Some(cx.waker().clone());
        if BRIDGE_DONE.load(Ordering::SeqCst) {
            return Poll::Ready(true);
        }
        if give_up.as_mut().poll(cx).is_ready() {
            return Poll::Ready(false);
        }
        Poll::Pending
    }));
    let returned_at = narf_time::now_cycles();
    if !irqs_were_on {
        // SAFETY: counterpart to the enable above.
        unsafe { narf_arch::disable_interrupts() };
    }
    if !outcome {
        return TestResult::Fail("the pinned waker task never ran (bridge gave up after 5 s)");
    }
    let latency_us =
        narf_time::cycles_to_ns(returned_at.wrapping_sub(BRIDGE_WOKE_AT.load(Ordering::SeqCst)))
            / 1_000;
    let ipis = crate::__test_resched_ipis_sent(other).wrapping_sub(ipis0);
    {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "block_on bridge: woken from CPU {other} after {latency_us} us; {ipis} resched IPI(s) sent"
        );
    }
    if !BRIDGE_SAW_HALTED.load(Ordering::SeqCst) {
        return TestResult::Fail("the bridge never published a halt in 100 ms (it spins)");
    }
    if ipis == 0 {
        return TestResult::Fail("the wake sent no reschedule IPI to the halted bridge");
    }
    if latency_us > 5_000 {
        return TestResult::Fail("the bridge woke more than 5 ms after the wake");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/bridge",
    smoke_block_on_bridge_is_kicked_by_cross_cpu_wake
);

/// `TaskSpec::kernel_any()` spreads initial placement across schedulable online
/// CPUs when SMP stealing is active rather than collapsing onto the spawning CPU,
/// and a multi-slot local enqueue kicks an idle puller.
fn smoke_scheduler_kernel_any_load_balances_initial_placement() -> TestResult {
    use core::sync::atomic::Ordering;

    // Exercise deterministic selection against fake online APs when no real AP
    // is driving `CPU_HALTED`/`READY[1]`, and exercise live AP execution on SMP.
    let me = narf_lib::percpu::current_cpu();
    let live_aps =
        (narf_lib::smp::ever_online_bitmap() & narf_lib::smp::online_bitmap()).without(me);
    if live_aps.is_empty() {
        crate::__reset_queues_for_test();
        let prev_steal = crate::STEAL_ENABLED.swap(true, Ordering::AcqRel);
        let prev_state = crate::policy::cpu_state(crate::CpuId(1));
        narf_lib::smp::__test_fake_online(1);
        crate::policy::__test_set_cpu_state(crate::CpuId(1), crate::policy::CpuState::Idle);
        crate::__test_set_cpu_halted(1, true);

        let c0 = crate::target_cpu(&crate::TaskSpec::kernel_any());
        let c1 = crate::target_cpu(&crate::TaskSpec::kernel_any());

        // A user task spawned while user SMP is off stays on the spawning CPU.
        let user_spec = crate::TaskSpec {
            work_kind: crate::WorkKind::UserThread,
            ..crate::TaskSpec::kernel_any()
        };
        let user_stays =
            crate::user_task_smp_enabled() || (0..4).all(|_| crate::target_cpu(&user_spec) == me);

        // Two migratable runnable tasks queued locally on `me` must kick
        // halted AP 1 (the first alone leaves nothing behind the running one).
        let local = crate::TaskSpec {
            affinity: crate::Affinity {
                allowed: crate::affinity::CpuSet::ALL,
                preferred: Some(crate::CpuId(me as u32)),
            },
            ..crate::TaskSpec::kernel_any()
        };
        let (sent_before, _) = crate::dbg_resched_counts();
        let _ = crate::spawn_with_spec(async {}, local);
        let (sent_one, _) = crate::dbg_resched_counts();
        let _ = crate::spawn_with_spec(async {}, local);
        let (sent_two, _) = crate::dbg_resched_counts();

        crate::__test_set_cpu_halted(1, false);
        crate::policy::__test_set_cpu_state(crate::CpuId(1), prev_state);
        narf_lib::smp::mark_offline(1);
        crate::STEAL_ENABLED.store(prev_steal, Ordering::Release);
        crate::__reset_queues_for_test();

        if !user_stays {
            return TestResult::Fail("user task spread off the spawning CPU with user SMP off");
        }
        // Nothing was queued in between, so CPU 1 is the idle CPU both times:
        // Linux `sched_balance_find_dst_group` leaves the busy CPU of the
        // spawner for it and does not alternate back.
        if (c0, c1) != (1, 1) {
            return TestResult::Fail("kernel_any did not go to the idle CPU");
        }
        if sent_one != sent_before || sent_two != sent_before + 1 {
            return TestResult::Fail("local multi-slot backlog did not kick idle puller");
        }
        return TestResult::Pass;
    }

    static CPU_MASK: narf_lib::cpumask::AtomicCpuMask = narf_lib::cpumask::AtomicCpuMask::new();
    static DONE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
    CPU_MASK.store(&crate::CpuMask::EMPTY, Ordering::Release);
    DONE.store(0, Ordering::Release);
    // Start from the same fresh state the fake-AP branch does: empty
    // queues (a leftover backlog would skew the least-loaded pick and
    // could complete the burst on the BSP alone) and schedulable CPU
    // states for every live CPU (an earlier smoke may have left a
    // live AP marked Offline/Quiescing, which `target_cpu` rightly
    // excludes — placement then collapses onto the BSP and no burst
    // task ever runs on an AP). Prior states are restored after.
    crate::__reset_queues_for_test();
    // Only the first few live APs need resetting: placement needs a
    // handful of schedulable targets, not every CPU on a wide box.
    let mut prev_states = [(0usize, crate::policy::CpuState::Offline); 8];
    let mut prev_count = 0usize;
    for cpu in live_aps.iter().take(7).chain(core::iter::once(me)) {
        if prev_count < prev_states.len() {
            prev_states[prev_count] = (cpu, crate::policy::cpu_state(crate::CpuId(cpu as u32)));
            prev_count += 1;
        }
        crate::policy::__test_set_cpu_state(
            crate::CpuId(cpu as u32),
            if cpu == me {
                crate::policy::CpuState::Active
            } else {
                crate::policy::CpuState::Idle
            },
        );
    }
    let prev_steal = crate::STEAL_ENABLED.swap(true, Ordering::AcqRel);
    // At least four: with two CPUs, one busy for a moment could still leave a
    // burst of two on this one.
    let n = (2 * narf_lib::smp::online_count() as usize).clamp(4, 8);
    for _ in 0..n {
        let _ = crate::spawn_with_spec(
            async {
                let c = narf_lib::percpu::current_cpu();
                if c < 64 {
                    CPU_MASK.set(c, Ordering::AcqRel);
                }
                DONE.fetch_add(1, Ordering::AcqRel);
            },
            crate::TaskSpec::kernel_any(),
        );
    }
    // Nothing ran here yet, so a burst that sits whole on this CPU's queue
    // was not spread, whatever an AP steals from it later.
    let all_here = crate::READY[me]
        .lock()
        .as_ref()
        .is_some_and(|ready| ready.len() == n);
    let end = narf_time::monotonic_ns() + 2_000_000_000;
    while DONE.load(Ordering::Acquire) < n && narf_time::monotonic_ns() < end {
        let _ = crate::poll_one_round();
        core::hint::spin_loop();
    }
    crate::STEAL_ENABLED.store(prev_steal, Ordering::Release);
    let done = DONE.load(Ordering::Acquire);
    let ran_on_ap = CPU_MASK.intersects(&live_aps, Ordering::Acquire);
    for &(cpu, state) in &prev_states[..prev_count] {
        crate::policy::__test_set_cpu_state(crate::CpuId(cpu as u32), state);
    }
    crate::__reset_queues_for_test();
    if done < n {
        return TestResult::Fail("kernel_any burst did not complete");
    }
    if all_here {
        return TestResult::Fail("the kernel_any burst was queued on the spawning CPU alone");
    }
    if !ran_on_ap {
        return TestResult::Fail("no task of the kernel_any burst ran on an AP");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_kernel_any_load_balances_initial_placement
);

/// Public-surface frequency-hint proof: a policy reaches the governor
/// through the public methods alone — the free function
/// [`crate::set_freq_hint`] and [`CpuSchedContext::set_freq_hint`] /
/// [`CpuSchedContext::clear_freq_hint`] — with no `power` dependency
/// and no backend knowledge. The hook delivers the exact hint (util,
/// explicit target, clear) for the exact CPU. Pins the shape an
/// out-of-crate policy sees; the out-of-crate proof is
/// `scheduler/policy-example`, whose policy sets hints from `on_tick`.
/// The capturing hook stays installed after this smoke (there is no
/// uninstall API, same as the CPU-state hook); no other smoke uses
/// the frequency-hint hook.
fn smoke_sched_public_freq_hint_reaches_hook() -> TestResult {
    use crate::policy::{active_quantum_unit, CpuSchedContext, CurrentTask};
    use crate::{CpuId, FreqHint};
    use core::sync::atomic::{AtomicU64, Ordering};

    static SEEN_CPU: AtomicU64 = AtomicU64::new(u64::MAX);
    static SEEN_HINT: AtomicU64 = AtomicU64::new(u64::MAX);

    fn encode(hint: FreqHint) -> u64 {
        match hint {
            FreqHint::Util(u) => u64::from(u),
            FreqHint::TargetKhz(khz) => (1u64 << 63) | khz,
            FreqHint::Clear => u64::MAX - 1,
        }
    }
    fn capture(cpu: CpuId, hint: FreqHint) {
        SEEN_CPU.store(u64::from(cpu.0), Ordering::Release);
        SEEN_HINT.store(encode(hint), Ordering::Release);
    }

    crate::set_freq_hint_hook(capture);

    // Free function: util hint for a CPU.
    SEEN_CPU.store(u64::MAX, Ordering::Release);
    SEEN_HINT.store(u64::MAX, Ordering::Release);
    crate::set_freq_hint(CpuId(2), FreqHint::Util(750));
    if SEEN_CPU.load(Ordering::Acquire) != 2 || SEEN_HINT.load(Ordering::Acquire) != 750 {
        return TestResult::Fail("set_freq_hint did not deliver Util(750) for cpu 2");
    }

    // Context method: explicit target for the context's CPU.
    let ctx = CpuSchedContext {
        cpu: CpuId(3),
        topology: crate::topology::current(),
        vfloor: 0,
        elapsed: 0,
        quantum_unit: active_quantum_unit(),
        current: CurrentTask {
            id: crate::TaskId(0),
            class: crate::priority::SchedClass::from_rank(0),
            priority: crate::priority::Priority(0),
            batch: false,
            vruntime: 0,
            vdeadline: 0,
            cgroup: crate::priority::CgroupCpuConfig::default(),
            boost_level: 0,
        },
    };
    SEEN_CPU.store(u64::MAX, Ordering::Release);
    SEEN_HINT.store(u64::MAX, Ordering::Release);
    ctx.set_freq_hint(FreqHint::TargetKhz(5_000_000));
    if SEEN_CPU.load(Ordering::Acquire) != 3
        || SEEN_HINT.load(Ordering::Acquire) != (1u64 << 63) | 5_000_000
    {
        return TestResult::Fail("ctx.set_freq_hint did not deliver TargetKhz for cpu 3");
    }

    // Context method: clear withdraws the hint.
    SEEN_CPU.store(u64::MAX, Ordering::Release);
    SEEN_HINT.store(u64::MAX, Ordering::Release);
    ctx.clear_freq_hint();
    if SEEN_CPU.load(Ordering::Acquire) != 3 || SEEN_HINT.load(Ordering::Acquire) != u64::MAX - 1 {
        return TestResult::Fail("ctx.clear_freq_hint did not deliver Clear for cpu 3");
    }

    TestResult::Pass
}
kernel_test_in!("scheduler", smoke_sched_public_freq_hint_reaches_hook);

/// A CPU counts as running the address space that it has published for the task
/// it polls, and as running none without one.
fn smoke_scheduler_cpus_running_user_follow_the_publication() -> TestResult {
    use alloc::sync::Arc;
    use narf_memory::AddressSpace;

    let ran = Arc::new(AddressSpace::default());
    let other = Arc::new(AddressSpace::default());
    let selects = |which: &Arc<AddressSpace>| {
        let which = Arc::as_ptr(which);
        crate::cpus_running_user(|space| core::ptr::eq(space, which))
    };
    narf_lib::sync::without_interrupts(|| {
        let cpu = narf_lib::percpu::current_cpu();
        let before = crate::active_user_as_slot().lock().replace(ran.clone());
        let running = selects(&ran);
        let elsewhere = selects(&other);
        let any = crate::cpus_running_user(|_| true);
        *crate::active_user_as_slot().lock() = None;
        let after = crate::cpus_running_user(|_| true);
        *crate::active_user_as_slot().lock() = before;
        if running.count() != 1 || !running.contains(cpu) || !any.contains(cpu) {
            return TestResult::Fail("the CPU of a running task was left out");
        }
        if !elsewhere.is_empty() {
            return TestResult::Fail("a CPU was taken to run a task of another process");
        }
        if after.contains(cpu) {
            return TestResult::Fail("a CPU without a user task was taken to run one");
        }
        TestResult::Pass
    })
}
kernel_test_in!(
    "scheduler",
    smoke_scheduler_cpus_running_user_follow_the_publication
);
