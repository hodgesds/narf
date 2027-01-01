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
    let cap: Cap<CpuBudget, Spend> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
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

/// A CPU that goes offline hands on its default tasks. A task bound to it leaves
/// and comes back with it, and one bound to the boot CPU notices nothing.
fn smoke_offline_moves_default_tasks_on() -> TestResult {
    // A CPU without an executor, so that the tasks stay where they are put.
    let ever = narf_lib::smp::ever_online_bitmap();
    let Some(cpu) = (1..8usize).find(|&cpu| !ever.contains(cpu)) else {
        return TestResult::Skip("needs a CPU id below 8 that is not in use");
    };
    let there = CpuId(cpu as u32);
    crate::__reset_queues_for_test();
    __test_reset_online_mask();
    let cap: Cap<CpuLifecycle, Invoke> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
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
    let bound = crate::spawn_with_spec(core::future::pending(), pinned);
    narf_lib::smp::mark_offline(there.0);
    let down_again = cpu_take_offline(there, &cap);
    let away = (queued_on(cpu, bound), crate::task_affinity(bound));
    narf_lib::smp::__test_fake_online(there.0);
    let up_at_last = cpu_bring_up(there, &cap);
    let back = crate::task_affinity(bound);
    narf_lib::smp::mark_offline(there.0);

    crate::__reset_queues_for_test();
    __test_reset_online_mask();
    // Name the step and the error: a failed offline leaves the CPU recorded
    // online, so the next bring-up reports `NoChange` and would otherwise
    // mask which step actually refused.
    let name = |step: &'static str, result: Result<(), HotPlugError>| match result {
        Ok(()) => None,
        Err(HotPlugError::NoChange) => Some(match step {
            "up" => "up: NoChange",
            "down" => "down: NoChange",
            "up_again" => "up_again: NoChange",
            "down_again" => "down_again: NoChange",
            _ => "up_at_last: NoChange",
        }),
        Err(HotPlugError::Busy) => Some(match step {
            "up" => "up: Busy",
            "down" => "down: Busy",
            "up_again" => "up_again: Busy",
            "down_again" => "down_again: Busy",
            _ => "up_at_last: Busy",
        }),
        Err(HotPlugError::AuthorityRevoked) => Some("authority revoked"),
        Err(_) => Some("the CPU did not change state"),
    };
    if let Some(failure) = [
        name("up", up),
        name("down", down),
        name("up_again", up_again),
        name("down_again", down_again),
        name("up_at_last", up_at_last),
    ]
    .into_iter()
    .flatten()
    .next()
    {
        return TestResult::Fail(failure);
    }
    if left || !RAN.load(Ordering::Acquire) {
        return TestResult::Fail("a default task was left on an offline CPU");
    }
    if boot_mask != Some(BOOT) {
        return TestResult::Fail("taking another CPU offline moved a boot-CPU task");
    }
    if away != (false, Some(CpuSet::ALL)) {
        return TestResult::Fail("a task bound to an offline CPU did not go elsewhere");
    }
    if back != Some(CpuSet::single(there)) {
        return TestResult::Fail("a task did not come back to the CPU that it is bound to");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/kthreads", smoke_offline_moves_default_tasks_on);

/// While the initcalls run, a default task stays on the boot CPU, which serves
/// its queue only after the last of them. Then it is free.
fn smoke_default_task_is_held_during_the_initcalls() -> TestResult {
    crate::__reset_queues_for_test();
    let pending = core::future::pending::<()>;
    let class = |id| (crate::task_affinity(id), crate::task_affinity_is_bound(id));
    crate::__hold_boot_tasks_for_test();
    let spec = with_default(false, TaskSpec::unthrottled);
    let default = with_default(false, || {
        [
            crate::spawn(pending()),
            crate::spawn_stackful(pending()),
            crate::spawn_with_spec(pending(), TaskSpec::default()),
        ]
    });
    let explicit = crate::spawn_with_spec(pending(), TaskSpec::kernel_any());
    // The affinity of a spec outweighs what the rest of it comes from.
    let named = TaskSpec {
        affinity: Affinity::pinned(CpuId(narf_lib::percpu::current_cpu() as u32)),
        ..spec
    };
    let named = crate::spawn_with_spec(pending(), named);
    let bound = with_default(true, || crate::spawn(pending()));
    let moved = with_default(false, || crate::spawn(pending()));
    let online = crate::online_cpu_set();
    let set = crate::set_task_affinity(moved, online);
    let held = default.map(class);
    let others = [explicit, named, bound].map(class);

    crate::release_boot_tasks();
    let released = default.map(class);
    let others_after = [explicit, named, bound].map(class);
    let moved_after = crate::task_affinity(moved);
    // Its spec was made before the release.
    let late = class(crate::spawn_with_spec(pending(), spec));
    crate::__reset_queues_for_test();

    let any = (Some(CpuSet::ALL), false);
    if held != [(Some(BOOT), false); 3] {
        return TestResult::Fail("a default task could leave the boot CPU during the initcalls");
    }
    if others[0] != any {
        return TestResult::Fail("a task that asked for any CPU was held");
    }
    if released != [any; 3] || late != any {
        return TestResult::Fail("a default task was still held after the initcalls");
    }
    if others_after != others || others[2] != (Some(BOOT), true) {
        return TestResult::Fail("the release moved a task that was not held");
    }
    if set.is_err() || moved_after != Some(online) {
        return TestResult::Fail("the release replaced an affinity that was set meanwhile");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/kthreads",
    smoke_default_task_is_held_during_the_initcalls
);

static STARTS: AtomicUsize = AtomicUsize::new(0);

/// What waits for the end of the initcalls although it names its CPU does not
/// start before it, and starts at once afterwards.
fn smoke_run_after_initcalls_waits_for_the_release() -> TestResult {
    if narf_lib::percpu::current_cpu() != 0 {
        return TestResult::Skip("runs on the boot CPU");
    }
    let start = || {
        STARTS.fetch_add(1, Ordering::AcqRel);
    };
    crate::__reset_queues_for_test();
    STARTS.store(0, Ordering::Release);
    crate::__hold_boot_tasks_for_test();
    with_default(false, || crate::run_after_initcalls(start));
    let during = STARTS.load(Ordering::Acquire);
    crate::release_boot_tasks();
    let end = narf_time::Deadline::after_ns(2_000_000_000);
    while STARTS.load(Ordering::Acquire) == 0 && !end.expired() {
        let _ = crate::poll_one_round();
    }
    let released = STARTS.load(Ordering::Acquire);
    crate::run_after_initcalls(start);
    let after = STARTS.load(Ordering::Acquire);
    crate::__reset_queues_for_test();
    if during != 0 {
        return TestResult::Fail("the start did not wait for the end of the initcalls");
    }
    if released != 1 {
        return TestResult::Fail("the start did not run once after the release");
    }
    if after != 2 {
        return TestResult::Fail("a start after the initcalls was put off");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/kthreads",
    smoke_run_after_initcalls_waits_for_the_release
);

/// The release hands the queue of the boot CPU to idle CPUs.
fn smoke_released_tasks_go_to_an_idle_cpu() -> TestResult {
    if narf_lib::smp::any_ap_ever_online() || narf_lib::percpu::current_cpu() != 0 {
        return TestResult::Skip("needs CPU 1 to itself; the next test runs on real CPUs");
    }
    crate::__reset_queues_for_test();
    let stealing = crate::STEAL_ENABLED.swap(true, Ordering::AcqRel);
    let state = cpu_state(CpuId(1));
    narf_lib::smp::__test_fake_online(1);
    __test_set_cpu_state(CpuId(1), CpuState::Idle);

    crate::__hold_boot_tasks_for_test();
    let task = with_default(false, || crate::spawn(core::future::pending()));
    let held = queued_on(0, task);
    crate::release_boot_tasks();
    let left = queued_on(0, task);

    __test_set_cpu_state(CpuId(1), state);
    narf_lib::smp::mark_offline(1);
    crate::STEAL_ENABLED.store(stealing, Ordering::Release);
    crate::__reset_queues_for_test();
    if !held {
        return TestResult::Fail("a held task was not queued on the boot CPU");
    }
    if left {
        return TestResult::Fail("a released task stayed queued beside an idle CPU");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/kthreads", smoke_released_tasks_go_to_an_idle_cpu);

const BURST: usize = 48;
static SPAWNED: AtomicUsize = AtomicUsize::new(0);
static FINISHED: AtomicUsize = AtomicUsize::new(0);
static STILL_HELD: AtomicUsize = AtomicUsize::new(0);

/// Notes whether it runs with the CPUs of a held task.
async fn note_hold() {
    if crate::task_affinity(crate::current_task_id()) == Some(BOOT) {
        STILL_HELD.fetch_add(1, Ordering::AcqRel);
    }
    FINISHED.fetch_add(1, Ordering::AcqRel);
}

async fn spawn_burst() {
    for _ in 0..BURST {
        // `default`: the caller's hook decides, for as long as this runs.
        crate::spawn(note_hold());
        SPAWNED.fetch_add(1, Ordering::AcqRel);
        crate::yield_now().await;
    }
}

/// Where another CPU runs, a released task needs no turn on the boot CPU. Tasks
/// that another CPU spawns while this one releases are either free from the
/// start or found by the release: none stays held, none is lost.
fn smoke_spawn_during_the_release_is_not_lost() -> TestResult {
    const LONG: u64 = 2_000_000_000;
    let me = narf_lib::percpu::current_cpu();
    if me != 0 {
        return TestResult::Skip("runs on the boot CPU");
    }
    let clear = || {
        crate::__reset_queues_for_test();
        for count in [&SPAWNED, &FINISHED, &STILL_HELD] {
            count.store(0, Ordering::Release);
        }
    };
    clear();
    let left = crate::__wait_off_this_cpu_for_test(
        || {
            crate::__hold_boot_tasks_for_test();
            crate::spawn(note_hold());
            crate::release_boot_tasks();
        },
        || FINISHED.load(Ordering::Acquire) != 0,
        LONG,
    );
    if !left {
        crate::__reset_queues_for_test();
        return TestResult::Fail("a released task waited for the boot CPU");
    }
    if STILL_HELD.load(Ordering::Acquire) != 0 {
        crate::__reset_queues_for_test();
        return TestResult::Fail("a released task ran with the CPUs of a held one");
    }
    clear();
    // This CPU polls nothing before the release, so a task that is held then
    // has not run yet.
    let _ = crate::__wait_off_this_cpu_for_test(
        || {
            crate::__hold_boot_tasks_for_test();
            crate::spawn(note_hold());
            crate::spawn_with_spec(spawn_burst(), TaskSpec::kernel_any());
            let end = narf_time::Deadline::after_ns(20_000_000);
            while SPAWNED.load(Ordering::Acquire) < BURST / 4 && !end.expired() {
                core::hint::spin_loop();
            }
            crate::release_boot_tasks();
        },
        || SPAWNED.load(Ordering::Acquire) == BURST,
        LONG,
    );
    let end = narf_time::Deadline::after_ns(LONG);
    while FINISHED.load(Ordering::Acquire) < BURST + 1 && !end.expired() {
        // This CPU may run masked, and a peer may wait for its answer.
        narf_lib::sync::service_masked_spin();
        let _ = crate::poll_one_round();
        let _ = narf_time::hrtimer::hrtimer_run_softirq();
    }
    let finished = FINISHED.load(Ordering::Acquire);
    crate::__reset_queues_for_test();
    if finished != BURST + 1 {
        return TestResult::Fail("a task spawned around the release did not run");
    }
    if STILL_HELD.load(Ordering::Acquire) != 0 {
        return TestResult::Fail("a task was still held after the release");
    }
    TestResult::Pass
}
kernel_test_in!(
    "scheduler/kthreads",
    smoke_spawn_during_the_release_is_not_lost
);
