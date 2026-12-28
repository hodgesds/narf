// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Tasks placed by energy ([`crate::energy`]) on the real CPUs, of which one is
//! made a little smaller and a lot cheaper.

use super::*;
use crate::energy::tests::Machine;

/// The machine may become overutilized while a wake is on its way. So there are a
/// few.
const TRIES: usize = 5;

/// [`Machine`] with an AP for the cheap CPU, and the APs.
fn machine() -> Result<(Machine, usize, CpuMask), &'static str> {
    if crate::energy::enabled() {
        return Err("the machine places its tasks by energy as it is");
    }
    let aps = live_aps();
    let small = aps.first().ok_or("needs an AP that really came up")?;
    // What earlier tests did on the CPUs counts too.
    narf_time::busy_wait_cycles(narf_time::ns_to_cycles(100_000_000));
    let machine = Machine::with_small(small).ok_or("needs CPUs that are equal, and no SMT")?;
    Ok((machine, small, aps))
}

/// `select_task_rq_fair`: a task that slept on an expensive CPU wakes up on the
/// cheap one.
fn smoke_scheduler_wake_goes_to_the_cheap_cpu() -> TestResult {
    static WOKEN: AtomicBool = AtomicBool::new(false);
    reset_probes();
    let (machine, small, aps) = match machine() {
        Ok(found) => found,
        Err(why) => return TestResult::Skip(why),
    };
    let home = aps.last().filter(|&home| home != small);
    let Some(home) = home else {
        return TestResult::Skip("needs two APs that really came up");
    };
    let mut result = TestResult::Fail("a task woke up on a CPU where it costs more");
    for _ in 0..TRIES {
        WOKEN.store(false, Ordering::Release);
        reset_probes();
        let spec = TaskSpec {
            affinity: Affinity {
                allowed: CpuSet::from_mask(aps),
                preferred: Some(CpuId(home as u32)),
            },
            ..TaskSpec::kernel_any()
        };
        if !park_probe_among(0, home, spec) {
            result = TestResult::Fail("the AP did not run and park a task enqueued onto it");
            break;
        }
        let Some(waker) = take_waker(0) else {
            result = TestResult::Fail("probe published no waker");
            break;
        };
        crate::enable_work_stealing();
        Machine::hold(false);
        // The harness has interrupts masked, where a wake places nothing. A
        // task on the CPU itself wakes it. On the cheap CPU it would count as
        // half of that, and leave too little.
        crate::spawn_with_spec(
            async move {
                waker.wake();
                WOKEN.store(true, Ordering::Release);
            },
            TaskSpec {
                affinity: Affinity::pinned(CpuId(home as u32)),
                ..TaskSpec::kernel_any()
            },
        );
        let ran = wait_for(1_000_000_000, || {
            WOKEN.load(Ordering::Acquire) && polls(0) == 2
        });
        if !ran {
            result = TestResult::Fail("a task placed by energy did not run");
            break;
        }
        if PROBE_LAST_CPU[0].load(Ordering::Acquire) == small {
            result = TestResult::Pass;
            break;
        }
    }
    reset_probes();
    drop(machine);
    result
}
kernel_test_in!(
    "scheduler/energy",
    smoke_scheduler_wake_goes_to_the_cheap_cpu
);

/// A timer wakes with interrupts masked, where a wake places nothing. The
/// activation of the task finds the cheap CPU then, but only once.
fn smoke_scheduler_timer_wake_goes_to_the_cheap_cpu() -> TestResult {
    reset_probes();
    let (machine, small, _) = match machine() {
        Ok(found) => found,
        Err(why) => return TestResult::Skip(why),
    };
    let me = narf_lib::percpu::current_cpu();
    let mut result = TestResult::Fail("a task that a timer woke stayed where it costs more");
    for _ in 0..TRIES {
        reset_probes();
        let Some((_, cell)) = park_probe_on(0, 1, me, None) else {
            result = TestResult::Fail("could not park the probe on this CPU");
            break;
        };
        let uses = cell.cputime.as_deref().map_or(0, |time| time.util_est());
        let Some(waker) = take_waker(0).filter(|_| uses != 0) else {
            result = TestResult::Skip("this CPU has nothing left for a new task");
            break;
        };
        crate::enable_work_stealing();
        Machine::hold(false);
        narf_lib::sync::without_interrupts(|| waker.wake());
        crate::poll_one_round();
        if !wait_for(1_000_000_000, || polls(0) == 2) {
            result = TestResult::Fail("a task that a timer woke did not run");
            break;
        }
        if cell.unplaced.load(Ordering::Acquire) {
            result = TestResult::Fail("a task that was placed is to be placed again");
            break;
        }
        if PROBE_LAST_CPU[0].load(Ordering::Acquire) == small {
            result = TestResult::Pass;
            break;
        }
    }
    crate::__test_clear_need_resched(me);
    reset_probes();
    drop(machine);
    result
}
kernel_test_in!(
    "scheduler/energy",
    smoke_scheduler_timer_wake_goes_to_the_cheap_cpu
);

/// `sched_balance_find_src_group`: an idle CPU pulls no fair task from a CPU that
/// works, until some CPU is overutilized. It still pulls from one that does not
/// get to its queue.
fn smoke_scheduler_balancer_leaves_tasks_to_energy() -> TestResult {
    reset_probes();
    let machine = match machine() {
        Ok((machine, ..)) => machine,
        Err(why) => return TestResult::Skip(why),
    };
    let Some(stuck) = StuckCpu::claim() else {
        return TestResult::Skip("every CPU index has been online");
    };
    let me = narf_lib::percpu::current_cpu();
    let parked = [
        park_probe_on(0, 1, stuck.0, None),
        park_probe_on(1, 1, stuck.0, None),
    ];
    if parked.iter().any(Option::is_none) {
        stuck.release();
        return TestResult::Fail("could not park the probes on the stuck CPU");
    }
    let_cool();
    for slot in 0..2 {
        if let Some(waker) = take_waker(slot) {
            waker.wake();
        }
    }
    // Whether it pulls a task from a CPU that has just been to its executor. An
    // emulator can take so long that this is not true any more: then nothing is
    // told.
    let pulls = |overutilized: bool| {
        Machine::hold(overutilized);
        let start = narf_time::now_cycles();
        stuck.pass_scheduling_point();
        let pulled = pull(stuck.0, me);
        let took = narf_time::now_cycles() - start;
        let healthy = took < narf_time::ns_to_cycles(crate::NOT_RESCHEDULING_NS);
        let told = !pulled || overutilized || (healthy && crate::energy::in_charge());
        told.then_some(pulled)
    };
    let kept = pulls(false);
    let balanced = pulls(true);
    // It has not been to its executor for a while.
    Machine::hold(false);
    let_cool();
    let rescued = pull(stuck.0, me);
    let ran = wait_for(1_000_000_000, || {
        crate::poll_one_round();
        polls(0) + polls(1) == 4
    });
    stuck.release();
    drop(machine);
    match kept {
        None => return TestResult::Skip("the machine is too slow to tell"),
        Some(true) => return TestResult::Fail("an idle CPU pulled a task that energy placed"),
        Some(false) => {}
    }
    if balanced != Some(true) {
        return TestResult::Fail("an overutilized machine does not balance");
    }
    if !rescued || !ran {
        return TestResult::Fail("a task on a CPU that does not run it was left there");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/energy",
    smoke_scheduler_balancer_leaves_tasks_to_energy
);
