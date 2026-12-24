// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Tests of the boost policy.

use super::*;
use crate::policy::{pick_next_slot, CurrentTask};
use crate::user_policy::tests::slot;
use crate::{Priority, TaskSlot, EEVDF_BASE_SLICE as BASE};
use alloc::collections::VecDeque;
use narf_kernel_test::{kernel_test_in, TestResult};

const MS: u64 = 1_000_000;

fn cycles(ns: u64) -> u64 {
    narf_time::ns_to_cycles(ns).max(1)
}

/// Run `test` under the boost policy on this CPU, and put the default back.
fn with_boost(test: impl FnOnce(usize) -> Result<(), &'static str>) -> TestResult {
    crate::__reset_queues_for_test();
    let cpu = narf_lib::percpu::current_cpu();
    let result = if crate::install_builtin_policy("boost").is_err() {
        Err("the boost policy did not install")
    } else {
        test(cpu)
    };
    // This puts the boot default back as well.
    crate::__reset_queues_for_test();
    match result {
        Ok(()) => TestResult::Pass,
        Err(reason) => TestResult::Fail(reason),
    }
}

fn check(ok: bool, reason: &'static str) -> Result<(), &'static str> {
    if ok {
        Ok(())
    } else {
        Err(reason)
    }
}

fn boosted(level: u8, vruntime: u64) -> TaskSlot {
    let mut slot = slot();
    slot.awake.boost.level.store(level, Ordering::Relaxed);
    slot.vruntime = vruntime;
    slot
}

/// A runner at `level` and virtual runtime `vruntime`, just dispatched.
fn context(cpu: CpuId, level: u8, vruntime: u64) -> CpuSchedContext {
    CpuSchedContext {
        cpu,
        topology: crate::topology::current(),
        vfloor: 0,
        elapsed: 1,
        quantum_unit: crate::policy::active_quantum_unit(),
        current: CurrentTask {
            id: crate::TaskId::NONE,
            class: SchedClass::Default,
            priority: Priority::NORMAL,
            batch: false,
            vruntime,
            vdeadline: vruntime + crate::tunables::base_slice_cycles(),
            cgroup: crate::priority::CgroupCpuConfig::default(),
            boost_level: level,
        },
    }
}

/// A light task earns its levels, a heavy one has none, and one that turns
/// heavy loses them long before it could earn them back.
fn smoke_boost_level_is_earned_slowly_and_lost_fast() -> TestResult {
    let level = |task: &TaskBoost| task.level.load(Ordering::Relaxed);
    let task = TaskBoost::new();
    if level(&task) != 0 {
        return TestResult::Fail("a new task started with a boost");
    }
    // 1 ms of every 20.
    for _ in 0..50 {
        task.ran(cycles(MS));
        task.slept(cycles(19 * MS));
    }
    if level(&task) != 3 {
        return TestResult::Fail("a task that uses 5% of a CPU did not get the full boost");
    }
    let mut kept = 0;
    while level(&task) != 0 && kept < 100 {
        task.ran(cycles(MS));
        kept += 1;
    }
    if !(5..=20).contains(&kept) {
        return TestResult::Fail("a task that turned heavy did not lose its boost in 5 to 20 ms");
    }
    task.slept(cycles(100 * MS));
    if level(&task) != 0 {
        return TestResult::Fail("a short sleep won the boost straight back");
    }
    task.slept(cycles(100 * MS));
    if level(&task) == 0 {
        return TestResult::Fail("a task that turned light again did not get its boost back");
    }

    let heavy = TaskBoost::new();
    for _ in 0..50 {
        heavy.ran(cycles(12 * MS));
        heavy.slept(cycles(8 * MS));
        if level(&heavy) != 0 {
            return TestResult::Fail("a task that uses 60% of a CPU got a boost");
        }
    }
    let child = TaskBoost::new();
    child.inherit(&heavy);
    child.slept(cycles(50 * MS));
    if level(&child) != 0 {
        return TestResult::Fail("a child did not start with its parent's history");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/policy",
    smoke_boost_level_is_earned_slowly_and_lost_fast
);

/// Slices shrink with the queue, stay just under whole ticks, and never pass
/// the base slice. The state of the system does not flip near its limits.
fn smoke_boost_follows_queue_and_load() -> TestResult {
    let base = 5 * MS / 2;
    let wanted = |runnable| match (cfg!(feature = "hrtick"), runnable) {
        (_, 0..=3) => base,
        (false, 4) => 2 * MS - TICK_MARGIN_NS,
        (false, _) => MS - TICK_MARGIN_NS,
        (true, 4..=7) => ROUND_NS / runnable as u64,
        (true, _) => MS,
    };
    for runnable in 0..40 {
        if queue_slice_ns(base, runnable) != wanted(runnable) {
            return TestResult::Fail("the slice does not follow the queue");
        }
    }
    if queue_slice_ns(MS / 2, 1) != MS / 2 || queue_slice_ns(MS / 2, 40) != MS / 2 {
        return TestResult::Fail("a slice was longer than the base slice");
    }

    let two = follow_load(0, 4 * 1024, 2);
    if !(1900..=2100).contains(&two) || follow_load(0, 4 * 1024, 40) < 4 * 1024 - 8 {
        return TestResult::Fail("the load does not halve its distance every two samples");
    }
    if is_saturated(false, SATURATED_FROM - 1)
        || !is_saturated(false, SATURATED_FROM)
        || !is_saturated(true, SATURATED_TO)
        || is_saturated(true, SATURATED_TO - 1)
    {
        return TestResult::Fail("the limits of saturation are wrong");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/policy", smoke_boost_follows_queue_and_load);

/// A boosted task goes ahead of one that is due, on the CPU's credit and no
/// further than a base slice past its share. Nice and batch tasks do not.
fn smoke_boost_pick_spends_credit() -> TestResult {
    with_boost(|cpu| {
        let id = CpuId(cpu as u32);
        let floor = 1_000 * BASE;
        crate::bump_vfloor(cpu, SchedClass::Default, floor);
        let pick = |light: TaskSlot| {
            let heavy = boosted(0, floor);
            let light_id = light.id;
            let mut queue = VecDeque::from([heavy, light]);
            pick_next_slot(Some(&BoostScheduler), id, &mut queue)
                .map(|(_, slot)| (slot.id == light_id, slot.dispatch_reason))
        };
        let ahead = floor + reach(1024) / 2;
        let turn = Some((true, DispatchReason::Boost));
        let none = Some((false, DispatchReason::Policy));

        check(
            pick(boosted(1, ahead)) == turn,
            "a boosted task was not picked first",
        )?;
        check(
            pick(boosted(0, ahead)) == none,
            "a task with no boost was picked ahead of its turn",
        )?;
        check(
            pick(boosted(3, floor + 4 * reach(1024))) == none,
            "a boost let a task run too far ahead",
        )?;
        let mut nice = boosted(3, floor + BASE / 2);
        nice.spec.priority = Priority(5);
        check(pick(nice) == none, "a nice task was boosted")?;

        let policy = BoostScheduler;
        let task = TaskHandle::from_id(crate::TaskId(1));
        let run = |cycles, reason| {
            policy.on_task_runtime(
                id,
                TaskRuntime {
                    task,
                    cycles,
                    reason,
                },
            )
        };
        let cap = credit_cap() as u64;
        run(cap, DispatchReason::Boost);
        check(
            pick(boosted(3, ahead)) == none,
            "a boost went on after the credit was spent",
        )?;
        // Hold the state if the tick takes a sample just now.
        SAMPLED.store(narf_time::now_cycles(), Ordering::Relaxed);
        LOAD.store(100 * SATURATED_FROM, Ordering::Relaxed);
        SATURATED.store(true, Ordering::Relaxed);
        run(1_000, DispatchReason::Policy);
        let slow = CPUS[cpu].credit.load(Ordering::Relaxed);
        LOAD.store(0, Ordering::Relaxed);
        SATURATED.store(false, Ordering::Relaxed);
        run(1_000, DispatchReason::Policy);
        let fast = CPUS[cpu].credit.load(Ordering::Relaxed) - slow;
        check(
            (slow, fast) == (250, 1_000),
            "ordinary runs refill the credit at the wrong rate",
        )?;
        check(
            pick(boosted(3, ahead)) == turn,
            "a refilled credit did not bring the boost back",
        )?;
        run(u64::MAX, DispatchReason::Policy);
        check(settled(cpu), "the credit was not full")?;
        check(
            CPUS[cpu].credit.load(Ordering::Relaxed) == credit_cap(),
            "the credit passed its cap",
        )
    })
}
kernel_test_in!("scheduler/policy", smoke_boost_pick_spends_credit);

/// The highest level goes first, then the earliest deadline.
fn smoke_boost_pick_prefers_higher_level() -> TestResult {
    with_boost(|cpu| {
        let id = CpuId(cpu as u32);
        let floor = 1_000 * BASE;
        crate::bump_vfloor(cpu, SchedClass::Default, floor);
        let step = reach(1024) / 4;
        let slots = [
            boosted(1, floor - 2 * step),
            boosted(2, floor),
            boosted(2, floor - step),
        ];
        let wanted = [slots[2].id, slots[1].id, slots[0].id];
        let mut queue = VecDeque::from(slots);
        for wanted in wanted {
            let picked = pick_next_slot(Some(&BoostScheduler), id, &mut queue);
            check(
                picked.is_some_and(|(_, slot)| slot.id == wanted),
                "boosted tasks were picked in the wrong order",
            )?;
        }
        Ok(())
    })
}
kernel_test_in!("scheduler/policy", smoke_boost_pick_prefers_higher_level);

/// A boosted task that wakes takes the CPU from a runner of a lower level at
/// once, but not from its equal, and not once the credit is spent.
fn smoke_boost_wake_cuts_lower_level() -> TestResult {
    with_boost(|cpu| {
        let id = CpuId(cpu as u32);
        let queue = VecDeque::from([boosted(2, 0)]);
        let decide = |level: u8| {
            let ctx = context(id, level, 0);
            BoostScheduler.wakeup_preemption(&ctx, &RunQueue::projected(&queue))
                == WakePreemption::Now
        };
        check(
            decide(0) && decide(1),
            "a boosted wake did not take the CPU",
        )?;
        check(
            !decide(2) && !decide(3),
            "a boosted wake cut a runner that is boosted as well",
        )?;
        CPUS[cpu].credit.store(0, Ordering::Relaxed);
        check(!decide(0), "a boosted wake cut a runner without credit")?;

        // A task of a cpu.idle group that lags does not count against it.
        CPUS[cpu].fill_credit();
        let v = 100 * reach(1024);
        let mut idle = boosted(0, 0);
        idle.spec.cgroup.idle = true;
        let queue = VecDeque::from([boosted(2, v), idle]);
        let ctx = context(id, 0, v);
        check(
            boosted_wake(&ctx, &RunQueue::projected(&queue)),
            "a waiting cpu.idle task held up a boosted wake",
        )
    })
}
kernel_test_in!("scheduler/policy", smoke_boost_wake_cuts_lower_level);

/// A boosted run costs a fraction of its time, for one slice. An ordinary run
/// costs all of it.
fn smoke_boost_run_is_discounted() -> TestResult {
    with_boost(|cpu| {
        let slice = crate::tunables::base_slice_cycles();
        let charge = |level: u8, reason, elapsed| {
            let mut slot = boosted(level, 0);
            slot.dispatch_reason = reason;
            note_dispatch(cpu, &slot);
            slot.charge_dispatch(elapsed);
            slot.vruntime
        };
        for level in 1..=3u8 {
            check(
                charge(level, DispatchReason::Boost, slice) == slice >> (2 * level),
                "a boosted run was not discounted by its level",
            )?;
        }
        check(
            charge(1, DispatchReason::Boost, 3 * slice) == slice / 4 + 2 * slice,
            "the discount went on past a slice",
        )?;
        check(
            charge(3, DispatchReason::Policy, slice) == slice,
            "a run on no credit was discounted",
        )
    })
}
kernel_test_in!("scheduler/policy", smoke_boost_run_is_discounted);

/// Runs count from switch to switch, and sleeps from there to the wake, however
/// the CPU was used in between. The wait for the CPU after a wake is neither.
fn smoke_boost_counts_runs_and_sleeps() -> TestResult {
    with_boost(|cpu| {
        let mut slot = boosted(0, 0);
        let wanted = TaskBoost::new();
        let same = |slot: &TaskSlot| {
            slot.awake.boost.slow() == wanted.slow() && slot.awake.boost.fast() == wanted.fast()
        };
        let ms = cycles(MS);
        // It blocks, and a wake ends the sleep before a run queue sees it, as
        // when a direct handoff returns to its root.
        slot.awake.boost.arrive(cpu, 1);
        // A new slice on the way.
        slot.awake.boost.arrive(cpu, 1 + ms);
        slot.awake.boost.depart(1 + 2 * ms);
        wanted.ran(2 * ms);
        check(same(&slot), "a run did not count from switch to switch")?;
        slot.awake.wake_cyc.store(1 + 402 * ms, Ordering::Relaxed);
        check(slot.awake.take_wake_stamp() != 0, "the wake had no stamp")?;
        wanted.slept(400 * ms);
        check(same(&slot), "a sleep did not count up to the wake")?;
        check(level(&slot) == 3, "a long sleep did not earn the boost")?;
        slot.awake.boost.arrive(cpu, 1 + 900 * ms);
        check(same(&slot), "the wait after a wake counted")?;

        // The same with the slot queued before the dispatch takes the stamp.
        slot.awake.boost.depart(1 + 901 * ms);
        wanted.ran(ms);
        slot.awake.wake_cyc.store(1 + 911 * ms, Ordering::Relaxed);
        slot.awake.slept.store(true, Ordering::Relaxed);
        slot.place_after_sleep(cpu);
        wanted.slept(10 * ms);
        check(same(&slot), "a sleep did not count before the pick")?;
        slot.awake.take_wake_stamp();
        check(same(&slot), "one sleep counted twice")
    })
}
kernel_test_in!("scheduler/policy", smoke_boost_counts_runs_and_sleeps);

/// The context switches of a stackful task report its runs.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_boost_sees_context_switches() -> TestResult {
    use core::sync::atomic::AtomicU32;
    use core::task::Poll;
    /// Polls so far, and what the polls found wrong.
    static POLLS: AtomicU32 = AtomicU32::new(0);
    static WRONG: AtomicU32 = AtomicU32::new(0);
    POLLS.store(0, Ordering::Relaxed);
    WRONG.store(0, Ordering::Relaxed);
    with_boost(|_| {
        crate::spawn_stackful_with_options(
            core::future::poll_fn(|cx| {
                let poll = POLLS.fetch_add(1, Ordering::Relaxed);
                let Some(cell) = crate::scheduler_wake_cell(cx.waker()) else {
                    WRONG.store(1, Ordering::Relaxed);
                    return Poll::Ready(());
                };
                if cell.boost.on_since.load(Ordering::Relaxed) == 0 {
                    WRONG.store(2, Ordering::Relaxed);
                }
                let counted = cell.boost.fast() != TaskBoost::new().fast();
                if counted != (poll != 0) {
                    WRONG.store(3, Ordering::Relaxed);
                }
                if poll != 0 {
                    return Poll::Ready(());
                }
                // A run that the average has to show.
                let start = narf_time::now_cycles();
                while narf_time::now_cycles().saturating_sub(start) < cycles(MS / 10) {
                    core::hint::spin_loop();
                }
                cx.waker().wake_by_ref();
                Poll::Pending
            }),
            crate::StackfulOptions {
                no_preempt: true,
                ..Default::default()
            },
        );
        crate::run_until_empty();
        check(
            POLLS.load(Ordering::Relaxed) == 2,
            "the task did not finish",
        )?;
        match WRONG.load(Ordering::Relaxed) {
            0 => Ok(()),
            1 => Err("the task had no wake cell"),
            2 => Err("the switch to the task was not reported"),
            _ => Err("the run was not counted, or before its end"),
        }
    })
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!("scheduler/policy", smoke_boost_sees_context_switches);

/// A light task that has the CPU to itself is boosted at every wake. The floor
/// follows it, so that a task that joins does not start far behind it.
fn smoke_boost_alone_carries_the_floor() -> TestResult {
    with_boost(|cpu| {
        let id = CpuId(cpu as u32);
        let floor = 1_000 * BASE;
        crate::bump_vfloor(cpu, SchedClass::Default, floor);
        let run = reach(1024) / 2;
        let mut queue = VecDeque::from([boosted(3, floor)]);
        for _ in 0..2_000 {
            let Some((_, mut slot)) = pick_next_slot(Some(&BoostScheduler), id, &mut queue) else {
                return Err("the only task was not picked");
            };
            check(
                slot.dispatch_reason == DispatchReason::Boost,
                "a light task alone was not boosted",
            )?;
            slot.advance_vfloor(cpu);
            note_dispatch(cpu, &slot);
            slot.charge_dispatch(run);
            // As the executor's enqueue does.
            slot.dispatch_reason = DispatchReason::Policy;
            queue.push_back(slot);
        }
        let light = queue[0].vruntime;
        check(
            light > floor + 4 * reach(1024),
            "the light task did not run",
        )?;
        let start = crate::vfloor(cpu, SchedClass::Default);
        check(
            start < light && light - start <= 2 * reach(1024),
            "the floor stayed behind a light task that ran alone",
        )
    })
}
kernel_test_in!("scheduler/policy", smoke_boost_alone_carries_the_floor);

/// A round that only runs kernel tasks does not get a boosted user task ahead
/// of its turn, nor a user task that is due, while a kernel task can run.
fn smoke_boost_leaves_kernel_rounds_alone() -> TestResult {
    use crate::policy::pick_next_slot_in_turn;
    with_boost(|cpu| {
        let id = CpuId(cpu as u32);
        let floor = 1_000 * BASE;
        crate::bump_vfloor(cpu, SchedClass::Default, floor);
        let slots = [boosted(0, floor), boosted(3, floor + reach(1024) / 2)];
        let due = slots[0].id;
        let mut queue = VecDeque::from(slots);
        let picked = pick_next_slot_in_turn(Some(&BoostScheduler), id, &mut queue);
        check(
            picked.is_some_and(|(_, slot)| {
                slot.id == due && slot.dispatch_reason == DispatchReason::Policy
            }),
            "a round of kernel tasks picked a boosted task out of turn",
        )?;

        // SAFETY: the kernel's own mappings are set up, and nothing switches to
        // this address space.
        let space = unsafe { narf_memory::AddressSpace::new_for_user() };
        let space = space.map_err(|_| "no address space for the user task")?;
        let user = boosted(0, floor - reach(1024));
        user.awake.mm.put(Some(alloc::sync::Arc::new(space)));
        let kernel = boosted(0, floor + reach(1024));
        let (user_id, kernel_id) = (user.id, kernel.id);
        let mut queue = VecDeque::from([user, kernel]);
        for wanted in [kernel_id, user_id] {
            let picked = pick_next_slot_in_turn(Some(&BoostScheduler), id, &mut queue);
            check(
                picked.is_some_and(|(_, slot)| slot.id == wanted),
                "a round of kernel tasks went to a user task first",
            )?;
        }
        check(queue.is_empty(), "a pick left its task in the queue")
    })
}
kernel_test_in!("scheduler/policy", smoke_boost_leaves_kernel_rounds_alone);

/// The policy can be chosen by name, and leaves nothing behind.
fn smoke_boost_policy_installs_and_leaves() -> TestResult {
    let result = with_boost(|cpu| {
        check(
            crate::current_scheduler_name() == Some("boost") && active(cpu),
            "the boost policy is not active",
        )?;
        // One instance in place of another.
        check(
            crate::install_builtin_policy("boost").is_ok() && active(cpu),
            "the policy did not survive its own replacement",
        )
    });
    if matches!(result, TestResult::Pass) {
        let light = boosted(3, 0);
        let slice = slice_cycles(&light);
        if crate::current_scheduler_name() != Some("boost")
            && (active(narf_lib::percpu::current_cpu())
                || level(&light) != 0
                || slice != crate::tunables::base_slice_cycles())
        {
            return TestResult::Fail("the boost policy left tasks boosted");
        }
    }
    result
}
kernel_test_in!("scheduler/policy", smoke_boost_policy_installs_and_leaves);
