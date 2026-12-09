// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ClassScheduler's CPU-time-bounded blocking-I/O preference.

use super::{CpuId, DispatchReason, RunQueue, TaskHandle, TaskRuntime, WakeReason};
use crate::{BudgetEligibility, Priority, ResourceBudget, SchedClass};
use core::sync::atomic::{AtomicI64, Ordering};

// Bound bursts to one existing fair-share quantum (a quarter of a default
// task slice), with ordinary charged CPU time repaying every spent cycle.
const CREDIT: i64 = (crate::EEVDF_BASE_SLICE * 4) as i64;

#[repr(align(64))]
struct Credit(AtomicI64);
static CREDITS: [Credit; narf_lib::percpu::MAX_CPUS] =
    [const { Credit(AtomicI64::new(CREDIT)) }; narf_lib::percpu::MAX_CPUS];

pub(super) fn reset(cpu: usize) {
    if let Some(credit) = CREDITS.get(cpu) {
        credit.0.store(CREDIT, Ordering::Relaxed);
    }
}

pub(super) fn pick(cpu: CpuId, queue: &RunQueue<'_>) -> Option<TaskHandle> {
    if CREDITS.get(cpu.0 as usize)?.0.load(Ordering::Relaxed) <= 0 {
        return None;
    }
    for task in queue.iter_sched() {
        if !task.runnable || task.eligibility != BudgetEligibility::Eligible {
            continue;
        }
        // Keep class ordering here too: a delegating scheduler must not need
        // the core's native-ClassScheduler fast-path checks for correctness.
        if task.class.rank() > SchedClass::Default.rank()
            || (task.class == SchedClass::Default && task.priority < Priority::NORMAL)
        {
            return None;
        }
    }
    // Only the candidate search needs full budget metadata. In particular,
    // don't copy every helper's BudgetAccount to check class ordering above.
    queue.iter_meta().find_map(|(handle, task)| {
        (task.runnable
            && task.wake_reason == Some(WakeReason::BlockingIo)
            && task.class == SchedClass::Default
            && task.priority == Priority::NORMAL
            && task.budget == ResourceBudget::unthrottled()
            && task.budget_state.eligibility == BudgetEligibility::Eligible)
            .then_some(handle)
    })
}

/// Whether `cpu`'s credit is whole: an ordinary dispatch then has nothing to
/// repay, and [`charge`] ignores it.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(super) fn settled(cpu: usize) -> bool {
    CREDITS
        .get(cpu)
        .is_none_or(|credit| credit.0.load(Ordering::Relaxed) >= CREDIT)
}

#[cfg(any(test, feature = "kernel-test"))]
pub(super) fn credit(cpu: usize) -> i64 {
    CREDITS
        .get(cpu)
        .map_or(CREDIT, |credit| credit.0.load(Ordering::Relaxed))
}

pub(super) fn charge(cpu: usize, runtime: TaskRuntime) {
    let Some(credit) = CREDITS.get(cpu) else {
        return;
    };
    let old = credit.0.load(Ordering::Relaxed);
    if runtime.reason == DispatchReason::Policy && old >= CREDIT {
        return;
    }
    let cycles = runtime.cycles.min(i64::MAX as u64) as i64;
    let new = if runtime.reason == DispatchReason::Wakeup {
        old.saturating_sub(cycles)
    } else {
        old.saturating_add(cycles).min(CREDIT)
    };
    // This CPU's policy slot lock, which masks interrupts, serializes the
    // core's deliveries: executor rounds, nested polls included, and the end
    // of a direct run.
    // Overshoot remains debt; ordinary CPU time repays it, capped at one fair
    // quantum. Neither repeated wakes nor short dispatches manufacture credit.
    credit.0.store(new, Ordering::Relaxed);
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use crate::policy::{ClassScheduler, Scheduler};
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_class_wake_metadata_and_cpu_debt() -> TestResult {
        crate::__reset_queues_for_test();
        let cpu = CpuId(narf_lib::percpu::current_cpu() as u32);
        let policy = ClassScheduler;
        let helper = crate::spawn(async {});
        let first = crate::spawn(async {});
        let second = crate::spawn(async {});
        let mut ready = crate::READY[cpu.0 as usize].lock();
        let queue = ready.as_mut().unwrap();
        for slot in queue.iter().filter(|s| s.id == first || s.id == second) {
            slot.awake.blocking_wake.store(true, Ordering::Release);
        }
        crate::blocking::mark_possible(cpu.0 as usize);
        let (_, mut selected) = super::super::pick_next_slot(Some(&policy), cpu, queue).unwrap();
        let both_retained =
            selected.id == first && selected.dispatch_reason == DispatchReason::Wakeup;
        selected.awake.blocking_wake.store(false, Ordering::Release);
        selected.dispatch_reason = DispatchReason::Policy;
        queue.push_back(selected);
        let (_, mut selected) = super::super::pick_next_slot(Some(&policy), cpu, queue).unwrap();
        let both_retained = both_retained && selected.id == second;
        selected.awake.blocking_wake.store(false, Ordering::Release);
        selected.dispatch_reason = DispatchReason::Policy;
        queue.push_back(selected);
        let event = |cycles, reason| TaskRuntime {
            task: TaskHandle::from_id(first),
            cycles,
            reason,
        };
        queue
            .front()
            .unwrap()
            .awake
            .blocking_wake
            .store(true, Ordering::Release);
        let (_, mut selected) = super::super::pick_next_slot(Some(&policy), cpu, queue).unwrap();
        let ordinary_charged =
            selected.id == helper && selected.dispatch_reason == DispatchReason::Wakeup;
        selected.awake.blocking_wake.store(false, Ordering::Release);
        selected.dispatch_reason = DispatchReason::Policy;
        queue.push_front(selected);
        policy.on_task_runtime(cpu, event((CREDIT * 2) as u64, DispatchReason::Wakeup));
        queue
            .iter()
            .find(|s| s.id == first)
            .unwrap()
            .awake
            .blocking_wake
            .store(true, Ordering::Release);
        let debt_blocks = policy
            .pick_wakeup(cpu, &RunQueue::projected(queue))
            .is_none();
        policy.on_task_runtime(cpu, event(CREDIT as u64, DispatchReason::Policy));
        let zero_blocks = policy
            .pick_wakeup(cpu, &RunQueue::projected(queue))
            .is_none();
        policy.on_task_runtime(cpu, event(1, DispatchReason::Policy));
        let paid = policy.pick_wakeup(cpu, &RunQueue::projected(queue))
            == Some(TaskHandle::from_id(first));
        policy.on_task_runtime(cpu, event(i64::MAX as u64, DispatchReason::Policy));
        policy.on_task_runtime(cpu, event(CREDIT as u64, DispatchReason::Wakeup));
        let capped = policy
            .pick_wakeup(cpu, &RunQueue::projected(queue))
            .is_none();
        let (_, selected) = super::super::pick_next_slot(Some(&policy), cpu, queue).unwrap();
        let helper_runs = selected.id == helper;
        drop(ready);
        crate::__reset_queues_for_test();
        if !both_retained
            || !ordinary_charged
            || !debt_blocks
            || !zero_blocks
            || !paid
            || !capped
            || !helper_runs
        {
            return TestResult::Fail(
                "class wake preference lost metadata, debt, or ordinary progress",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!("scheduler", smoke_class_wake_metadata_and_cpu_debt);

    /// The wake scan follows the queue: the policy is offered the queue while
    /// a blocking-I/O wakee is in it, and no longer once the last one has been
    /// dispatched. Nothing resets the gate in between.
    fn smoke_wake_scan_stops_after_last_blocking_wakee() -> TestResult {
        crate::__reset_queues_for_test();
        let cpu = CpuId(narf_lib::percpu::current_cpu() as u32);
        let policy = ClassScheduler;
        let helper = crate::spawn(async {});
        let first = crate::spawn(async {});
        let second = crate::spawn(async {});
        let tail = crate::spawn(async {});

        // A socket wake: the blocking-I/O waker of a task that is not
        // runnable. Returns whether the wake marked the task.
        let wake = |id: crate::TaskId| {
            let cell = crate::READY[cpu.0 as usize]
                .lock()
                .as_ref()
                .and_then(|queue| queue.iter().find(|slot| slot.id == id))
                .map(|slot| slot.awake.clone());
            let Some(cell) = cell else {
                return false;
            };
            cell.direct_eligible.store(true, Ordering::Release);
            cell.flag.store(false, Ordering::Release);
            let ordinary = crate::make_waker(cell.clone());
            crate::blocking::blocking_io_waker(&ordinary, id.raw()).wake();
            cell.flag.load(Ordering::Acquire) && cell.blocking_wake.load(Ordering::Acquire)
        };
        // One pick, as the executor makes it. Returns the task, whether the
        // policy was offered the queue, and whether the policy preferred the
        // task. The task then runs to completion: its mark is cleared as the
        // executor clears it when the poll begins, and the slot is dropped.
        let pick = || {
            let (slot, scanned) = {
                let mut ready = crate::READY[cpu.0 as usize].lock();
                let queue = ready.as_mut()?;
                let before = super::super::wakeup_scan_count();
                let (_, slot) = super::super::pick_next_slot(Some(&policy), cpu, queue)?;
                (slot, super::super::wakeup_scan_count() != before)
            };
            slot.awake.flag.store(false, Ordering::Release);
            slot.awake.blocking_wake.store(false, Ordering::Release);
            Some((
                slot.id,
                scanned,
                slot.dispatch_reason == DispatchReason::Wakeup,
            ))
        };

        let mut failure = None;
        let mut check = |ok: bool, what: &'static str| {
            if !ok && failure.is_none() {
                failure = Some(what);
            }
        };
        check(
            pick() == Some((helper, false, false)),
            "the wake scan ran before any blocking wake arrived",
        );
        check(
            wake(first) && wake(second),
            "the blocking waker did not mark its task",
        );
        check(
            pick() == Some((first, true, true)),
            "the first blocking wakee was not offered to the policy",
        );
        check(
            pick() == Some((second, true, true)),
            "the wake scan stopped while a blocking wakee was still queued",
        );
        // The last wakee has left. Later arrivals carry no blocking wake.
        let third = crate::spawn(async {});
        let fourth = crate::spawn(async {});
        check(
            pick() == Some((tail, false, false)),
            "the wake scan still ran after the last blocking wakee left",
        );
        check(
            !crate::blocking::possible(cpu.0 as usize),
            "the wake-scan gate stayed open with no blocking wakee queued",
        );
        check(
            pick() == Some((third, false, false)),
            "the wake scan came back with no new blocking wake",
        );
        // A new blocking wake opens the gate again.
        check(wake(fourth), "the blocking waker did not mark its task");
        check(
            pick() == Some((fourth, true, true)),
            "the wake scan did not resume for a new blocking wakee",
        );
        crate::__reset_queues_for_test();
        match failure {
            Some(what) => TestResult::Fail(what),
            None => TestResult::Pass,
        }
    }
    kernel_test_in!("scheduler", smoke_wake_scan_stops_after_last_blocking_wakee);
}
