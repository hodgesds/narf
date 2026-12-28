// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux sources for portions of this file:
// - kernel/sched/cpufreq.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.0/kernel/sched/cpufreq.c
//   Original author: Rafael J. Wysocki

//! From the scheduler to the governors that follow the load (`struct
//! update_util_data`).

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, Ordering};

use narf_lib::cpumask::{AtomicCpuMask, CpuMask};
use narf_lib::percpu::MAX_CPUS;
use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::affinity::CpuId;
use narf_scheduler::CpuState;

use super::CpuPolicy;

/// A governor that follows the load of some CPUs.
pub(super) trait Follow: Send + Sync {
    /// The utilisation of `cpu` may have changed. `io_wait`: a task goes on there
    /// after it waited for I/O (`SCHED_CPUFREQ_IOWAIT`). In any context, one at a
    /// time for a CPU. It may not wake, allocate or wait.
    fn update(&self, cpu: usize, now: u64, io_wait: bool);
}

/// `cpufreq_update_util_data`. Whoever has the lock may be in any context, so
/// that nothing is dropped under it.
static FOLLOWERS: [IrqSafeSpinLock<Option<Arc<dyn Follow>>>; MAX_CPUS] =
    [const { IrqSafeSpinLock::new(None) }; MAX_CPUS];

/// The CPUs with a follower, and who changes them.
static FOLLOWED: AtomicCpuMask = AtomicCpuMask::new();
static CHANGE: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());

/// How often each CPU went idle (`tick_nohz_get_idle_calls_cpu`).
static IDLE_CALLS: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];

pub(super) fn idle_calls(cpu: usize) -> u32 {
    IDLE_CALLS
        .get(cpu)
        .map_or(0, |calls| calls.load(Ordering::Relaxed))
}

/// `cpus` have a follower now, or none. The scheduler calls [`updated`] while any
/// CPU has one.
fn change(cpus: &CpuMask, followed: bool) {
    let _one = CHANGE.lock();
    if followed {
        FOLLOWED.fetch_or(cpus, Ordering::AcqRel);
    } else {
        FOLLOWED.fetch_and_not(cpus, Ordering::AcqRel);
    }
    let hook: fn(CpuId) = updated;
    let used = !FOLLOWED.is_empty(Ordering::Acquire);
    narf_scheduler::cpufreq::set_update_hook(used.then_some(hook));
}

/// `cpufreq_add_update_util_hook` for every CPU of `cpus`.
pub(super) fn start(cpus: &CpuMask, follower: &Arc<dyn Follow>) {
    for cpu in cpus.iter() {
        let before = FOLLOWERS[cpu].lock().replace(follower.clone());
        drop(before);
    }
    change(cpus, true);
}

/// `cpufreq_remove_update_util_hook` for every CPU of `cpus`. When it returns, no
/// call goes on.
pub(super) fn stop(cpus: &CpuMask) {
    for cpu in cpus.iter() {
        let before = FOLLOWERS[cpu].lock().take();
        drop(before);
    }
    change(cpus, false);
}

/// `cpufreq_update_util`. A CPU that somebody else looks at just now needs no
/// second look: its tick comes.
fn update(cpu: usize, io_wait: bool) {
    let Some(slot) = FOLLOWERS.get(cpu) else {
        return;
    };
    if let Some(follower) = slot.try_lock() {
        if let Some(follower) = follower.as_ref() {
            follower.update(cpu, narf_time::monotonic_ns(), io_wait);
        }
    }
}

fn updated(cpu: CpuId) {
    update(cpu.0 as usize, false);
}

/// A task goes on after it waited for I/O, on this CPU.
fn io_wait_ended() {
    update(narf_lib::percpu::current_cpu(), true);
}

pub(super) fn cpu_state_changed(cpu: CpuId, before: CpuState, now: CpuState) {
    if (before, now) == (CpuState::Active, CpuState::Idle) {
        let cpu = cpu.0 as usize;
        if let Some(calls) = IDLE_CALLS.get(cpu) {
            calls.fetch_add(1, Ordering::Relaxed);
        }
        crate::freq_scale::idle_enter(cpu);
    }
}

/// A scheduling policy asks for a frequency (`scx_bpf_cpuperf_set`).
fn hinted(cpu: CpuId, hint: narf_scheduler::FreqHint) {
    crate::cpufreq_common::store_hint(cpu.0 as usize, hint);
    updated(cpu);
}

/// Have the scheduler tell of everything but the utilisation. Once, when a driver
/// is there.
pub(super) fn install_hooks() {
    narf_scheduler::set_cpu_state_hook(cpu_state_changed);
    narf_scheduler::set_io_wait_end_hook(io_wait_ended);
    narf_scheduler::set_freq_hint_hook(hinted);
}

/// `cpufreq_this_cpu_can_update`: whether this CPU may change the frequency of
/// `policy`.
pub(super) fn this_cpu_can_update(policy: &CpuPolicy) -> bool {
    let this = narf_lib::percpu::current_cpu();
    policy.online.contains(this, Ordering::Relaxed)
        || (policy.any_cpu && FOLLOWED.contains(this, Ordering::Relaxed))
}
