// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Where a kernel task runs whose spawner names no CPU (`TaskSpec::unthrottled`
//! and the boot argument `kthreads=`), and one that names the boot CPU.
//!
//! A kernel-test boot has `kthreads=boot`, so each test sets what it needs.

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use narf_capabilities::{Cap, Invoke, Spend};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::cpumask::CpuMask;

use crate::affinity::{Affinity, CpuId, CpuSet};
use crate::budget::{CpuBudget, ResourceBudget};
use crate::cpu_lifecycle::{
    __test_reset_online_mask, cpu_bring_up, cpu_take_offline, CpuLifecycle, HotPlugError,
};
use crate::policy::{cpu_state, CpuState, __test_set_cpu_state};
use crate::{TaskId, TaskSpec, __with_kthreads_default_for_test as with_default};

const BOOT: CpuSet = CpuSet::single(CpuId::BOOT);

fn queued_on(cpu: usize, id: TaskId) -> bool {
    crate::READY[cpu]
        .lock()
        .as_ref()
        .is_some_and(|ready| ready.iter().any(|slot| slot.id == id))
}

/// `kthreads=` decides for every spec that names no CPU and for no other.
fn smoke_default_spec_follows_kthreads() -> TestResult {
    let cap: Cap<CpuBudget, Spend> = Cap::bootstrap();
    let defaults = || {
        [
            TaskSpec::unthrottled(),
            TaskSpec::default(),
            TaskSpec::budgeted(ResourceBudget::unthrottled(), cap),
        ]
        .map(|spec| spec.affinity)
    };
    let explicit = || [TaskSpec::kernel_any(), TaskSpec::boot_cpu()].map(|spec| spec.affinity);
    let bound = Affinity::pinned(CpuId::BOOT);
    let any = with_default(false, || (defaults(), explicit()));
    let boot = with_default(true, || (defaults(), explicit()));
    if any.0 != [Affinity::any(); 3] {
        return TestResult::Fail("a kernel task is bound by default");
    }
    if boot.0 != [bound; 3] {
        return TestResult::Fail("kthreads=boot left a default task unbound");
    }
    if any.1 != [Affinity::any(), bound] || boot.1 != any.1 {
        return TestResult::Fail("kthreads= changed a spec that names its CPUs");
    }
    if TaskSpec::unthrottled().budget_cap.is_some() {
        return TestResult::Fail("unthrottled carries a budget cap");
    }
    // The argument's values.
    let parsed = with_default(true, || {
        let any = crate::set_kthreads_default("any") && defaults()[0] == Affinity::any();
        let boot = crate::set_kthreads_default("boot") && defaults()[0] == bound;
        let unknown = crate::set_kthreads_default("cpu3");
        any && boot && !unknown && defaults()[0] == bound
    });
    if !parsed {
        return TestResult::Fail("kthreads= was not parsed as any|boot");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/kthreads", smoke_default_spec_follows_kthreads);

/// What registration makes of the default: like `kthread_run`, user space may
/// move the task (`PF_NO_SETAFFINITY` is off); like `kthread_bind`, not one on
/// the boot CPU.
fn smoke_default_spawn_is_unbound() -> TestResult {
    crate::__reset_queues_for_test();
    let class = |id| (crate::task_affinity(id), crate::task_affinity_is_bound(id));
    let any = with_default(false, || {
        [
            crate::spawn(core::future::pending()),
            crate::spawn_stackful(core::future::pending()),
            crate::spawn_stackful_with_options(
                core::future::pending(),
                crate::StackfulOptions::default(),
            ),
            crate::spawn_on_boot_cpu(core::future::pending()),
            crate::spawn_stackful_on_boot_cpu(core::future::pending()),
        ]
    })
    .map(class);
    let boot = with_default(true, || {
        [
            crate::spawn(core::future::pending()),
            crate::spawn_stackful(core::future::pending()),
        ]
    })
    .map(class);
    crate::__reset_queues_for_test();
    let unbound = (Some(CpuSet::ALL), false);
    let bound = (Some(BOOT), true);
    if any != [unbound, unbound, unbound, bound, bound] {
        return TestResult::Fail("default spawns are bound, or boot-CPU spawns are not");
    }
    if boot != [bound; 2] {
        return TestResult::Fail("kthreads=boot did not bind a default spawn");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/kthreads", smoke_default_spawn_is_unbound);

/// A default spawn goes to an idle CPU; from a hard interrupt it starts on the
/// interrupted one, without a search.
fn smoke_default_spawn_goes_to_the_idle_cpu() -> TestResult {
    if narf_lib::smp::any_ap_ever_online() {
        return TestResult::Skip("needs CPU 1 to itself; the next test runs on real CPUs");
    }
    let me = narf_lib::percpu::current_cpu();
    crate::__reset_queues_for_test();
    let stealing = crate::STEAL_ENABLED.swap(true, Ordering::AcqRel);
    let state = cpu_state(CpuId(1));
    narf_lib::smp::__test_fake_online(1);
    __test_set_cpu_state(CpuId(1), CpuState::Idle);

    let (chosen, in_irq) = with_default(false, || {
        let spec = TaskSpec::unthrottled();
        let chosen = crate::target_cpu(&spec);
        narf_lib::context::enter_irq();
        let in_irq = crate::target_cpu(&spec);
        narf_lib::context::exit_irq();
        (chosen, in_irq)
    });
    let boot = with_default(true, || crate::target_cpu(&TaskSpec::unthrottled()));

    __test_set_cpu_state(CpuId(1), state);
    narf_lib::smp::mark_offline(1);
    crate::STEAL_ENABLED.store(stealing, Ordering::Release);
    crate::__reset_queues_for_test();
    if chosen != 1 {
        return TestResult::Fail("a default spawn did not go to the idle CPU");
    }
    if in_irq != me {
        return TestResult::Fail("a spawn from a hard interrupt left the interrupted CPU");
    }
    if boot != 0 {
        return TestResult::Fail("kthreads=boot placed a default spawn off the boot CPU");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/kthreads",
    smoke_default_spawn_goes_to_the_idle_cpu
);

static RAN: AtomicBool = AtomicBool::new(false);
static RAN_ON: AtomicUsize = AtomicUsize::new(0);

async fn note_cpu() {
    RAN_ON.store(narf_lib::percpu::current_cpu(), Ordering::Release);
    RAN.store(true, Ordering::Release);
}

/// On real CPUs: a default task needs no turn on the boot CPU, which spawns it
/// with interrupts masked here. With `kthreads=boot` it waits for one, and so does
/// a task that names the boot CPU.
fn smoke_default_task_runs_without_the_boot_cpu() -> TestResult {
    const LONG: u64 = 2_000_000_000;
    let me = narf_lib::percpu::current_cpu();
    crate::__reset_queues_for_test();
    RAN.store(false, Ordering::Release);
    let ran = || RAN.load(Ordering::Acquire);
    let any = crate::__wait_off_this_cpu_for_test(
        || {
            crate::spawn(note_cpu());
        },
        ran,
        LONG,
    );
    if !any {
        crate::__reset_queues_for_test();
        return TestResult::Fail("a default task waited for the boot CPU");
    }
    let live = (narf_lib::smp::ever_online_bitmap() & narf_lib::smp::online_bitmap()).without(me);
    if live.is_empty() || me != 0 {
        crate::__reset_queues_for_test();
        return TestResult::Pass;
    }
    if RAN_ON.load(Ordering::Acquire) == me {
        return TestResult::Fail("a CPU that polls nothing ran the task");
    }

    let spawns: [fn() -> TaskId; 2] = [
        || with_default(true, || crate::spawn(note_cpu())),
        || crate::spawn_on_boot_cpu(note_cpu()),
    ];
    for spawn in spawns {
        crate::__reset_queues_for_test();
        RAN.store(false, Ordering::Release);
        let start = || {
            let _ = spawn();
        };
        let early = crate::__wait_off_this_cpu_for_test(start, ran, 5_000_000);
        let end = narf_time::monotonic_ns() + LONG;
        while !ran() && narf_time::monotonic_ns() < end {
            let _ = crate::poll_one_round();
        }
        if early {
            return TestResult::Fail("another CPU took a task bound to the boot CPU");
        }
        if !ran() || RAN_ON.load(Ordering::Acquire) != 0 {
            return TestResult::Fail("a task bound to the boot CPU did not run there");
        }
    }
    crate::__reset_queues_for_test();
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/kthreads",
    smoke_default_task_runs_without_the_boot_cpu
);

/// An isolated boot CPU sheds the default tasks and keeps those bound to it.
fn smoke_boot_cpu_task_stays_when_the_boot_cpu_is_isolated() -> TestResult {
    if narf_lib::percpu::current_cpu() != 0 {
        return TestResult::Skip("runs on the boot CPU");
    }
    crate::__reset_queues_for_test();
    let fake = narf_lib::smp::online_count() < 2;
    if fake {
        narf_lib::smp::__test_fake_online(1);
    }
    let pending = core::future::pending::<()>;
    let before = crate::spawn_on_boot_cpu(pending());
    let default = with_default(false, || crate::spawn(pending()));
    crate::isolation::set_isolated_cpus(&CpuMask::single(0));
    let during = crate::spawn_on_boot_cpu(pending());
    let masks = [before, during, default].map(crate::task_affinity);
    let here = queued_on(0, before) && queued_on(0, during);
    crate::isolation::set_isolated_cpus(&CpuMask::EMPTY);
    let after = [before, during, default].map(crate::task_affinity);
    if fake {
        narf_lib::smp::mark_offline(1);
    }
    crate::__reset_queues_for_test();

    let rest = CpuSet::from_mask(CpuMask::FULL.without(0));
    if masks != [Some(BOOT), Some(BOOT), Some(rest)] {
        return TestResult::Fail("isolating the boot CPU moved the wrong tasks");
    }
    if !here {
        return TestResult::Fail("a boot-CPU task was queued elsewhere");
    }
    if after != [Some(BOOT), Some(BOOT), Some(CpuSet::ALL)] {
        return TestResult::Fail("ending the isolation did not restore the default");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/kthreads",
    smoke_boot_cpu_task_stays_when_the_boot_cpu_is_isolated
);

/// A CPU that goes offline hands on its default tasks. A task bound to it keeps
/// it online, and one bound to the boot CPU notices nothing.
fn smoke_offline_moves_default_tasks_on() -> TestResult {
    // A CPU without an executor, so that the tasks stay where they are put.
    let ever = narf_lib::smp::ever_online_bitmap();
    let Some(cpu) = (1..8usize).find(|&cpu| !ever.contains(cpu)) else {
        return TestResult::Skip("needs a CPU id below 8 that is not in use");
    };
    let there = CpuId(cpu as u32);
    crate::__reset_queues_for_test();
    __test_reset_online_mask();
    let cap: Cap<CpuLifecycle, Invoke> = Cap::bootstrap();
    RAN.store(false, Ordering::Release);

    let up = cpu_bring_up(there, &cap);
    narf_lib::smp::__test_fake_online(there.0);
    let boot = crate::spawn_on_boot_cpu(core::future::pending());
    let mut spec = with_default(false, TaskSpec::unthrottled);
    spec.affinity.preferred = Some(there);
    let moved = crate::spawn_with_spec(note_cpu(), spec);
    // Not physically there, so nothing waits for its executor.
    narf_lib::smp::mark_offline(there.0);
    let down = cpu_take_offline(there, &cap);
    let left = queued_on(cpu, moved);
    let boot_mask = crate::task_affinity(boot);
    let end = narf_time::monotonic_ns() + 2_000_000_000;
    while !RAN.load(Ordering::Acquire) && narf_time::monotonic_ns() < end {
        let _ = crate::poll_one_round();
    }

    // The same with a task that may run nowhere else.
    let up_again = cpu_bring_up(there, &cap);
    narf_lib::smp::__test_fake_online(there.0);
    let pinned = TaskSpec {
        affinity: Affinity::pinned(there),
        ..TaskSpec::kernel_any()
    };
    let _ = crate::spawn_with_spec(core::future::pending(), pinned);
    narf_lib::smp::mark_offline(there.0);
    let refused = cpu_take_offline(there, &cap);

    crate::__reset_queues_for_test();
    __test_reset_online_mask();
    if up.is_err() || up_again.is_err() {
        return TestResult::Fail("the CPU did not come up");
    }
    if down.is_err() {
        return TestResult::Fail("a default task kept its CPU online");
    }
    if left || !RAN.load(Ordering::Acquire) {
        return TestResult::Fail("a default task was left on an offline CPU");
    }
    if boot_mask != Some(BOOT) {
        return TestResult::Fail("taking another CPU offline moved a boot-CPU task");
    }
    if refused != Err(HotPlugError::Busy) {
        return TestResult::Fail("a CPU went offline under a task bound to it");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/kthreads", smoke_offline_moves_default_tasks_on);
