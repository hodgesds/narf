// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Events of a CPU that stops and of one that comes back.
//!
//! A CPU leaves its counters before it stops, on its own, and gets no other
//! ones until it runs again. A CPU that is unplugged, which includes the
//! secondary CPUs in a suspend to RAM or to disk, also loses its events for
//! good, as in Linux: they are off, stay in no context, and keep their count.
//! Only where another CPU has the same counters, as those of a package or of a
//! memory controller, do the events go on there. An event of a task only waits
//! for its task to run elsewhere.
//!
//! What a CPU keeps in its registers does not have to last. Its first sampling
//! event after it came back routes the overflow interrupt again, and each event
//! writes all of a counter when it goes on it, with the filter of the branch
//! records or the interrupt entry of an IBS unit if it has one. The debug
//! registers are loaded again as soon as it runs.
//!
//! # Linux references (GPL-2.0-or-later)
//!
//! - `kernel/events/core.c`: `perf_event_init_cpu`, `perf_event_exit_cpu`,
//!   `perf_event_exit_cpu_context`, `__perf_event_exit_context`,
//!   `__perf_remove_from_context`, `perf_group_detach`,
//!   `perf_event_clear_cpumask`, `perf_pmu_migrate_context`.
//! - `arch/x86/events/core.c`: `x86_pmu_dying_cpu`, `x86_pmu_starting_cpu`,
//!   `perf_events_lapic_init`.
//! - `arch/x86/events/amd/ibs.c`: `x86_pmu_amd_ibs_starting_cpu`,
//!   `perf_ibs_resume`.
//! - `arch/x86/events/amd/uncore.c`: `amd_uncore_ctx_move`.
//! - `arch/x86/kernel/hw_breakpoint.c`: `hw_breakpoint_restore`.
//! - `drivers/perf/arm_pmu.c`: `cpu_pm_pmu_notify`, `arm_perf_starting_cpu`.

use super::*;

/// The CPUs whose `cpuctx->online` is 0: no event gets a counter there.
static DOWN: AtomicCpuMask = AtomicCpuMask::new();

/// Whether perf has left `cpu`.
pub(super) fn is_down(cpu: usize) -> bool {
    DOWN.contains(cpu, Ordering::Acquire)
}

/// Have the kernel tell perf of its CPUs.
pub(crate) fn install_hooks() {
    narf_lib::perf::set_cpu_hooks(narf_lib::perf::CpuHooks { down, up });
}

/// The event of `list` with the lowest id above `after`.
fn next_event(list: EventList, after: u64) -> Option<TcbArc<PerfEventFile>> {
    let registry = PERF_EVENT_REGISTRY.lock();
    registry
        .lists
        .range((list, after + 1)..=(list, u64::MAX))
        .find_map(|(_, event)| event.upgrade())
}

/// Whether the events of the group of `event` go on elsewhere when `cpu`, whose
/// events they are, is unplugged: the CPU that has the same counters.
#[cfg(target_arch = "x86_64")]
fn successor(event: &PerfEventFile, cpu: usize) -> Option<usize> {
    let leader = event.leader_event().unwrap_or(event);
    let members = leader.member_files();
    core::iter::once(leader)
        .chain(members.iter().filter_map(as_perf_event))
        .filter_map(PerfEventFile::registered_pmu)
        .find_map(|type_id| pmus::another_cpu_of(type_id, cpu))
}

/// Every counter of arm64 is one CPU's own.
#[cfg(not(target_arch = "x86_64"))]
fn successor(_: &PerfEventFile, _: usize) -> Option<usize> {
    None
}

/// `perf_pmu_migrate_context`: the events left to `cpu`, which has no counters
/// any more, are those of its [`successor`]s from here on.
#[cfg(target_arch = "x86_64")]
fn migrate_events(cpu: usize) {
    let mut last = 0;
    while let Some(event) = next_event(EventList::Cpu(cpu), last) {
        last = event.id;
        let Some(to) = successor(&event, cpu) else {
            // The group has changed since.
            event.detach();
            continue;
        };
        move_group(&event, cpu, to);
    }
}

/// `perf_event_remove_from_context` and `perf_pmu_install_group`: the group of
/// the leader `event`, which counts on `cpu`, counts on `to` instead.
#[cfg(target_arch = "x86_64")]
fn move_group(event: &PerfEventFile, cpu: usize, to: usize) {
    let members = event.member_files();
    // "Re-instate events in 2 passes": the leader last.
    let group = (members.iter().filter_map(as_perf_event)).chain(core::iter::once(event));
    for event in group {
        // A software event counts what happens on its CPU, by itself.
        let counts = !event.is_slot_event() && event.enabled.load(Ordering::Acquire);
        if counts {
            event.stop_counting();
        }
        PERF_EVENT_REGISTRY.lock().move_to_cpu(event.id, cpu, to);
        if counts && event.wanted.load(Ordering::Acquire) {
            let _ = event.start_counting();
        }
    }
    perf_mux_kick(to);
}

/// `perf_event_exit_cpu`, on any CPU: `cpu` is about to stop, but still takes
/// interrupts. With `unplug` its own events and those of its cgroups end, but
/// for those that have a [`successor`]; without, they go on after [`up`].
fn down(cpu: usize, unplug: bool) {
    if cpu >= narf_lib::percpu::MAX_CPUS {
        return;
    }
    {
        // An open looks at the mask with the registry locked.
        let _registry = PERF_EVENT_REGISTRY.lock();
        DOWN.set(cpu, Ordering::Release);
    }
    if unplug {
        for list in [EventList::Cpu(cpu), EventList::Cgroup(cpu)] {
            let mut last = 0;
            while let Some(event) = next_event(list, last) {
                last = event.id;
                if successor(&event, cpu).is_none() {
                    event.detach();
                }
            }
        }
    }
    // One that is off already has nothing to leave.
    let _ = cross_cpu::cpu_function_call(cpu, leave_counters, 0);
    #[cfg(target_arch = "x86_64")]
    {
        pmus::stop_updates(cpu);
        if unplug {
            migrate_events(cpu);
        }
    }
    breakpoint::on_cpu_down(cpu);
    // Whoever was about to start the timer has done it by the time this has the
    // lock, and from then on nobody does.
    drop(PERF_MUX_LOCK[cpu].lock());
    narf_time::hrtimer::hrtimer_cancel(&PERF_MUX_TIMERS[cpu]);
    for flags in [
        &PERF_MUX_ACTIVE,
        &PERF_MUX_ROTATE,
        &PERF_CGROUP_RESCHED,
        &PERF_TASK_INSTALL,
    ] {
        flags[cpu].store(false, Ordering::Release);
    }
    // Nobody is to wait for a pass that will not come.
    let asked = PERF_MUX_ASKED[cpu].load(Ordering::Acquire);
    PERF_MUX_SERVED[cpu].store(asked, Ordering::Release);
}

/// `ctx_sched_out` of the contexts on this CPU, which [`is_down`]: every counter
/// is folded and given back.
fn leave_counters(_: u64) -> u64 {
    let cpu = narf_lib::percpu::current_cpu();
    let task = CPU_CTX_TASK[cpu].load(Ordering::Acquire);
    let Some(contexts) = context::try_lock(cpu, task) else {
        return cross_cpu::AGAIN;
    };
    let out =
        cross_cpu::in_interrupt(|| contexts.all().all(|event| event.try_group_sched_out(cpu)));
    if !out {
        return cross_cpu::AGAIN;
    }
    drop(contexts);
    #[cfg(target_arch = "x86_64")]
    release_orphans(cpu);
    // `cpu_pm_pmu_notify(CPU_PM_ENTER)`, for a counter that is left without an
    // event.
    #[cfg(target_arch = "aarch64")]
    narf_arch::aarch64::pmu::cpu_pm_enter();
    0
}

/// `cpu_pm_pmu_notify(CPU_PM_EXIT)` and `arm_perf_starting_cpu` on this CPU:
/// what its PMU's registers hold is unknown.
#[cfg(target_arch = "aarch64")]
fn reset_pmu(_: u64) -> u64 {
    narf_arch::aarch64::pmu::cpu_pm_exit();
    0
}

/// `perf_event_init_cpu`, on any CPU: `cpu` runs, maybe after a reset, and its
/// events go on counters again.
fn up(cpu: usize) {
    if cpu >= narf_lib::percpu::MAX_CPUS || !is_down(cpu) {
        return;
    }
    // Its APIC may have forgotten the entry of the overflow interrupt.
    #[cfg(target_arch = "x86_64")]
    PMI_ROUTED_CPUS.clear(cpu, Ordering::Release);
    // One that does not answer resets its PMU when it comes up.
    #[cfg(target_arch = "aarch64")]
    let _ = cross_cpu::cpu_function_call(cpu, reset_pmu, 0);
    DOWN.clear(cpu, Ordering::Release);
    breakpoint::on_cpu_up(cpu);
    if ACTIVE_PERF_EVENTS.load(Ordering::Acquire) != 0 {
        perf_mux_kick(cpu);
    }
}

/// [`down`] and [`up`] for the tests of the system call.
#[cfg(feature = "kernel-test")]
pub(crate) fn cpu_down_for_test(cpu: usize, unplug: bool) {
    down(cpu, unplug);
}

#[cfg(feature = "kernel-test")]
pub(crate) fn cpu_up_for_test(cpu: usize) {
    up(cpu);
}

/// The leader `fd_num`, an event of a CPU, goes on at `to` with its group.
#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
pub(crate) fn move_event_for_test(fd_num: u32, to: usize) -> bool {
    let file = fd::with_table(current_task_id(), |table| {
        table.get(fd_num).map(|entry| TcbArc::clone(&entry.ops))
    })
    .flatten();
    let Some(event) = file.as_ref().and_then(as_perf_event) else {
        return false;
    };
    move_group(event, event.target_cpu() as usize, to);
    true
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The highest CPU there is place for, which no machine that runs the tests
    /// has.
    const ABSENT: usize = narf_lib::percpu::MAX_CPUS - 1;

    fn a_cpu_that_is_down_runs_no_pass() -> TestResult {
        if narf_lib::smp::is_online(ABSENT as u32) {
            return TestResult::Skip("the last CPU exists");
        }
        PERF_MUX_ACTIVE[ABSENT].store(true, Ordering::Release);
        PERF_MUX_ROTATE[ABSENT].store(true, Ordering::Release);
        PERF_TASK_INSTALL[ABSENT].store(true, Ordering::Release);
        PERF_MUX_ASKED[ABSENT].fetch_add(1, Ordering::AcqRel);
        down(ABSENT, true);
        let left = PERF_MUX_ACTIVE[ABSENT].load(Ordering::Acquire)
            || PERF_MUX_ROTATE[ABSENT].load(Ordering::Acquire)
            || PERF_TASK_INSTALL[ABSENT].load(Ordering::Acquire);
        let owed = PERF_MUX_ASKED[ABSENT].load(Ordering::Acquire)
            != PERF_MUX_SERVED[ABSENT].load(Ordering::Acquire);
        // A context that waits for a counter does not start the timer now, and
        // does not keep the CPU from starting it later.
        perf_mux_hrtimer_restart(ABSENT);
        let started = PERF_MUX_ACTIVE[ABSENT].load(Ordering::Acquire);
        let was_down = is_down(ABSENT);
        up(ABSENT);
        PERF_MUX_ACTIVE[ABSENT].store(false, Ordering::Release);
        PERF_MUX_ROTATE[ABSENT].store(false, Ordering::Release);
        if !was_down || is_down(ABSENT) {
            return TestResult::Fail("the CPU did not go down and up");
        }
        if left || owed {
            return TestResult::Fail("a CPU that went down kept its multiplexing state");
        }
        if started {
            return TestResult::Fail("the timer of a CPU that is down was started");
        }
        TestResult::Pass
    }
    kernel_test_in!("syscall_abi/perf", a_cpu_that_is_down_runs_no_pass);
}
