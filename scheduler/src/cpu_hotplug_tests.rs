// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Where tasks go when their CPU goes offline, and an AP that really does.

use core::cell::Cell;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use narf_capabilities::{Cap, Invoke};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::cpumask::CpuMask;

use super::*;
use crate::{Placement, TaskId, TaskSpec};

const GONE: CpuId = CpuId(3);

fn entry(placement: Placement, user_mask: CpuSet, cpuset_mask: CpuSet) -> TaskAffinityEntry {
    TaskAffinityEntry {
        id: TaskId::NONE,
        placement,
        user_mask,
        cpuset_mask,
        affinity: crate::effective_affinity(user_mask, cpuset_mask, None),
        realtime_pinned: false,
        inherit_request: true,
        registered: true,
        displaced: false,
    }
}

/// `select_fallback_rq`: the CPUs 0 to 2 take tasks, and CPU 3 goes offline.
fn smoke_cpu_down_finds_other_cpus() -> TestResult {
    let set = |bits: u64| CpuSet::from_mask(CpuMask::from_u64(bits));
    let usable = |allowed: CpuSet| !allowed.intersection(set(0b0111)).is_empty();
    let bound = Placement::of_kernel_task(&Affinity::pinned(GONE));
    let all = CpuSet::ALL;

    // One that may run elsewhere is not changed, nor one that is not there.
    for allowed in [all, set(0b1100), set(0b0010)] {
        let mut task = entry(Placement::USER, allowed, all);
        if displace(&mut task, GONE, usable) || task.displaced || task.user_mask != allowed {
            return TestResult::Fail("a task with another CPU lost its affinity");
        }
    }
    // A kernel task keeps the CPU that it is bound to for later.
    let mut task = entry(bound, set(0b1000), all);
    if !displace(&mut task, GONE, usable)
        || !task.displaced
        || task.user_mask != set(0b1000)
        || task.affinity.allowed != crate::isolation::housekeeping_cpus()
        || displace(&mut task, GONE, usable)
    {
        return TestResult::Fail("a bound kernel task does not leave as a worker does");
    }
    // What a user asked for is gone, and the cpuset still counts.
    let mut task = entry(Placement::USER, set(0b1000), set(0b1010));
    if !displace(&mut task, GONE, usable)
        || task.user_mask != all
        || task.inherit_request
        || task.affinity.allowed != set(0b1010)
    {
        return TestResult::Fail("a user task did not fall back to its cpuset");
    }
    // Unless it has no other CPU either.
    let mut task = entry(Placement::USER, all, set(0b1000));
    if !displace(&mut task, GONE, usable)
        || task.affinity.allowed != all
        || task.cpuset_mask != set(0b1000)
    {
        return TestResult::Fail("a task whose cpuset went offline has no CPU");
    }
    let mut task = entry(bound, set(0b1000), all);
    task.realtime_pinned = true;
    if displace(&mut task, GONE, usable) || task.displaced {
        return TestResult::Fail("a realtime reservation lost its CPU");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/hotplug", smoke_cpu_down_finds_other_cpus);

static STOP: AtomicBool = AtomicBool::new(false);
static ROUNDS: AtomicU64 = AtomicU64::new(0);
static RAN_ON: AtomicUsize = AtomicUsize::new(usize::MAX);
static CALLS: AtomicU64 = AtomicU64::new(0);

async fn note_where() {
    while !STOP.load(Ordering::Acquire) {
        RAN_ON.store(narf_lib::percpu::current_cpu(), Ordering::Release);
        ROUNDS.fetch_add(1, Ordering::AcqRel);
        crate::yield_now().await;
    }
    ROUNDS.store(u64::MAX, Ordering::Release);
}

/// Let tasks run until `done`, for as long as a slow machine may need.
fn wait(done: impl Fn() -> bool) -> bool {
    let end = narf_time::monotonic_ns() + 20_000_000_000;
    while !done() {
        if narf_time::monotonic_ns() > end {
            return false;
        }
        let _ = crate::poll_one_round();
        narf_lib::sync::service_masked_spin();
        core::hint::spin_loop();
    }
    true
}

/// The task has run twice more, so that at least one whole poll is new.
fn runs_again() -> bool {
    let before = ROUNDS.load(Ordering::Acquire);
    wait(|| ROUNDS.load(Ordering::Acquire) >= before + 2)
}

/// [`cpu_up`] once the CPU is off. On aarch64 that may be later than Linux waits
/// for it (`cpu_psci_cpu_kill`), if the machine is slow.
fn start_when_off(cpu: CpuId, cap: &Cap<CpuLifecycle, Invoke>) -> Result<(), HotPlugError> {
    let result = Cell::new(Err(HotPlugError::Firmware));
    let _ = wait(|| {
        result.set(cpu_up(cpu, cap));
        result.get() != Err(HotPlugError::Firmware)
    });
    result.get()
}

/// An AP stops and starts again. A kernel task that is bound to it runs elsewhere
/// meanwhile, and on it afterwards.
fn smoke_cpu_down_and_up() -> TestResult {
    let online = narf_lib::smp::online_bitmap();
    let Some(cpu) = online.last().filter(|&cpu| hotpluggable(CpuId(cpu as u32))) else {
        return TestResult::Skip("no CPU of this machine can go offline");
    };
    let there = CpuId(cpu as u32);
    let cap: Cap<CpuLifecycle, Invoke> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    STOP.store(false, Ordering::Release);
    ROUNDS.store(0, Ordering::Release);
    CALLS.store(0, Ordering::Release);
    register_step(Step {
        online: |_| {
            CALLS.fetch_add(1, Ordering::AcqRel);
        },
        offline: |_| {
            CALLS.fetch_add(0x100, Ordering::AcqRel);
        },
        dead: |_| {
            CALLS.fetch_add(0x1_0000, Ordering::AcqRel);
        },
    });
    let spec = TaskSpec {
        affinity: Affinity::pinned(there),
        ..TaskSpec::kernel_any()
    };
    let task = crate::spawn_with_spec(note_where(), spec);
    let started = runs_again() && RAN_ON.load(Ordering::Acquire) == cpu;

    let down = cpu_down(there, &cap);
    let offline = !narf_lib::smp::is_online(there.0);
    let down_again = cpu_down(there, &cap);
    let away = crate::task_affinity(task);
    let ran_away = runs_again() && RAN_ON.load(Ordering::Acquire) != cpu;

    let up = start_when_off(there, &cap);
    let up_again = cpu_up(there, &cap);
    let back = crate::task_affinity(task);
    let came_back = wait(|| RAN_ON.load(Ordering::Acquire) == cpu) && runs_again();
    let stayed = RAN_ON.load(Ordering::Acquire) == cpu;
    let steps = CALLS.load(Ordering::Acquire);

    STOP.store(true, Ordering::Release);
    let ended = wait(|| ROUNDS.load(Ordering::Acquire) == u64::MAX);
    STEPS.lock().pop();

    if !started {
        return TestResult::Fail("a task did not run on the CPU that it is bound to");
    }
    if down != Ok(()) || !offline || down_again != Err(HotPlugError::NoChange) {
        return TestResult::Fail("the CPU did not go offline, once");
    }
    if away == Some(CpuSet::single(there)) || !ran_away {
        return TestResult::Fail("a task bound to an offline CPU does not run");
    }
    if up != Ok(()) || narf_lib::smp::online_bitmap() != online {
        return TestResult::Fail("the CPU did not come back");
    }
    if up_again != Err(HotPlugError::NoChange) {
        return TestResult::Fail("a CPU that is online came online");
    }
    if back != Some(CpuSet::single(there)) || !came_back || !stayed {
        return TestResult::Fail("the task did not come back to its CPU");
    }
    if steps != 0x1_0101 {
        return TestResult::Fail("a hotplug step was not called once each way");
    }
    if !ended {
        return TestResult::Fail("the task does not end");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/hotplug", smoke_cpu_down_and_up);

/// The boot CPU stays, whoever asks.
fn smoke_cpu_down_refuses_the_boot_cpu() -> TestResult {
    let cap: Cap<CpuLifecycle, Invoke> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let beyond = CpuId(MAX_CPUS as u32);
    if hotpluggable(CpuId::BOOT)
        || cpu_down(CpuId::BOOT, &cap) != Err(HotPlugError::OutOfRange)
        || cpu_down(beyond, &cap) != Err(HotPlugError::OutOfRange)
        || cpu_up(beyond, &cap) != Err(HotPlugError::OutOfRange)
    {
        return TestResult::Fail("a CPU that cannot go offline is let go");
    }
    cap.revoke();
    if cpu_down(CpuId(1), &cap) != Err(HotPlugError::AuthorityRevoked) {
        return TestResult::Fail("a revoked capability takes a CPU down");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/hotplug", smoke_cpu_down_refuses_the_boot_cpu);

/// `op_cpu_disable`: what the architecture answers for a CPU that it cannot stop,
/// which stays as it is.
fn smoke_cpu_down_asks_the_architecture() -> TestResult {
    let online = narf_lib::smp::online_bitmap();
    let (Some(hooks), Some(cpu)) = (cpu_lifecycle::physical_hooks(), online.last()) else {
        return TestResult::Skip("no CPU of this machine can go offline");
    };
    let there = CpuId(cpu as u32);
    if !hotpluggable(there) {
        return TestResult::Skip("no CPU of this machine can go offline");
    }
    let cap: Cap<CpuLifecycle, Invoke> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let refused = [
        (|_| Err(HotPlugError::Unsupported)) as fn(u32) -> Result<(), HotPlugError>,
        |_| Err(HotPlugError::Denied),
    ]
    .map(|disable| {
        cpu_lifecycle::set_physical_hooks(PhysicalHooks { disable, ..hooks });
        let can = hotpluggable(there) || cpu_lifecycle::can_stop(there);
        (can, cpu_down(there, &cap))
    });
    cpu_lifecycle::set_physical_hooks(hooks);

    if refused
        != [
            (false, Err(HotPlugError::Unsupported)),
            (false, Err(HotPlugError::Denied)),
        ]
    {
        return TestResult::Fail("a CPU that the architecture cannot stop goes offline");
    }
    if narf_lib::smp::online_bitmap() != online || !crate::cpu_schedulable(cpu) {
        return TestResult::Fail("a CPU that was refused did not stay as it was");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/hotplug", smoke_cpu_down_asks_the_architecture);
