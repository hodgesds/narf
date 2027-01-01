// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// SPDX-FileCopyrightText: Linux kernel contributors
//
// Linux sources for portions of this file:
// - kernel/cpu.c (GPL-2.0-only), _cpu_down, _cpu_up, takedown_cpu
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/kernel/cpu.c
// - kernel/sched/core.c (GPL-2.0-only), select_fallback_rq
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/kernel/sched/core.c
// - kernel/workqueue.c (GPL-2.0-only), unbind_worker, rebind_workers
//   Derived work from Linux: https://github.com/torvalds/linux/blob/master/kernel/workqueue.c
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28. The CPU stops between two polls of its
// executor instead of in stop_machine, and a grace period of RCU stands for the
// CPUs that still count on it.

//! Taking a running CPU down and starting it again (Linux `cpu_down`,
//! `cpu_up`), behind `/sys/devices/system/cpu/cpu<N>/online`.
//!
//! [`cpu_down`] lets the CPU's executor finish its poll, moves the CPU's tasks,
//! interrupts and timers to the others, takes it out of the online CPUs and
//! stops it. [`cpu_up`] starts it with an empty queue.
//!
//! A task that may run nowhere else goes to other CPUs all the same
//! (`select_fallback_rq`). A user task loses the affinity that it asked for,
//! which it can ask for again. A kernel task that is bound to the CPU, like a
//! worker of its workqueue pool, comes back to it with the CPU
//! (`rebind_workers`). An admitted realtime reservation keeps its CPU online, as
//! deadline bandwidth without another place does in Linux.

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use narf_capabilities::{Cap, Invoke};
use narf_lib::cpumask::AtomicCpuMask;
use narf_lib::percpu::MAX_CPUS;
use narf_lib::sync::SharedRegistryLock;
use narf_lib::tcb_arena::TcbVec;

use crate::affinity::{Affinity, CpuId, CpuSet};
use crate::cpu_lifecycle::{self, CpuLifecycle, HotPlugError, PhysicalHooks};
use crate::policy::{self, CpuState};
use crate::{TaskAffinityEntry, TASK_AFFINITY, TASK_AFFINITY_GENERATION};

/// `cpu_add_remove_lock`: one CPU at a time.
static BUSY: AtomicBool = AtomicBool::new(false);
/// CPUs that are to stop: their executor does not go on ([`play_dead`]).
static DYING: AtomicCpuMask = AtomicCpuMask::new();
/// Those of them that are past the point of no return (`cpuhp_ap_report_dead`).
static DEAD: AtomicCpuMask = AtomicCpuMask::new();
/// What a CPU's time was charged to before it stopped.
static CONTEXT: [AtomicUsize; MAX_CPUS] = [const { AtomicUsize::new(0) }; MAX_CPUS];

/// How long [`cpu_down`] waits for another change to end, for the CPU to stop
/// (`cpuhp_wait_for_sync_state`), and [`cpu_up`] for its executor.
const LOCK_MS: u64 = 10_000;
const DEAD_MS: u64 = 10_000;
const ACTIVE_MS: u64 = 10_000;
/// How often [`cpu_down`] asks a CPU whose executor is in a long poll. Each time
/// takes 100 ms.
const TRIES: u32 = 20;

/// What a driver does for a CPU that comes and goes (`cpuhp_setup_state`, at the
/// `CPUHP_AP_ONLINE_DYN` states).
#[derive(Clone, Copy, Debug)]
pub struct Step {
    /// The CPU runs tasks again.
    pub online: fn(CpuId),
    /// The CPU is about to go offline and still runs tasks. If it then has to
    /// stay, `online` is called.
    pub offline: fn(CpuId),
    /// The CPU has stopped: take what it left (`CPUHP_*_DEAD`).
    pub dead: fn(CpuId),
}

static STEPS: SharedRegistryLock<TcbVec<Step>> = SharedRegistryLock::new(TcbVec::new());

/// Have `step` called for every CPU that goes down or up from here on, in a task
/// that may sleep, one CPU at a time. Not for the CPUs that are up now.
pub fn register_step(step: Step) {
    STEPS.lock().push(step);
}

fn step_at(at: usize) -> Option<Step> {
    STEPS.lock().as_slice().get(at).copied()
}

fn steps_online(cpu: CpuId) {
    let mut at = 0;
    while let Some(step) = step_at(at) {
        (step.online)(cpu);
        at += 1;
    }
}

/// The last one first.
fn steps_offline(cpu: CpuId) {
    let count = STEPS.lock().len();
    for step in (0..count).rev().filter_map(step_at) {
        (step.offline)(cpu);
    }
}

/// Holds [`BUSY`].
struct Change;

impl Change {
    fn begin() -> Result<Self, HotPlugError> {
        let free = || {
            BUSY.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
        };
        match crate::responsive_spin_until(free, narf_time::Deadline::after_ms(LOCK_MS)) {
            true => Ok(Self),
            false => Err(HotPlugError::Busy),
        }
    }
}

impl Drop for Change {
    fn drop(&mut self) {
        BUSY.store(false, Ordering::Release);
    }
}

/// Whether `cpu` can be taken down (`cpu->hotpluggable`): not the boot CPU, one
/// that has run, and only where the architecture can stop and start it.
pub fn hotpluggable(cpu: CpuId) -> bool {
    hooks_for(cpu).is_ok()
}

/// What stops and starts `cpu`, or why nothing does.
fn hooks_for(cpu: CpuId) -> Result<PhysicalHooks, HotPlugError> {
    let has_run = narf_lib::smp::ever_online_bitmap().contains(cpu.0 as usize);
    let hooks = cpu_lifecycle::physical_hooks()
        .filter(|_| cpu != CpuId::BOOT && has_run)
        .ok_or(HotPlugError::Unsupported)?;
    (hooks.disable)(cpu.0)?;
    Ok(hooks)
}

/// Change every task's entry that `change` says it changed, and move the task
/// where it may not stay. `change` has to leave alone what it changed before.
/// Takes one lock at a time.
#[inline(never)]
fn change_affinities(change: impl Fn(&mut TaskAffinityEntry) -> bool) {
    for (shard, tasks) in TASK_AFFINITY.iter().enumerate() {
        loop {
            let changed = {
                let mut entries = tasks.lock();
                let entry = entries.iter_mut().find_map(|(_, entry)| {
                    let changed = change(entry);
                    changed.then_some((entry.id, entry.affinity))
                });
                entry.map(|(id, affinity)| {
                    let generation = TASK_AFFINITY_GENERATION[shard]
                        .fetch_add(1, Ordering::Release)
                        .wrapping_add(1);
                    (id, affinity, generation)
                })
            };
            let Some((id, affinity, generation)) = changed else {
                break;
            };
            crate::publish_task_affinity(id, affinity, generation, false);
        }
    }
}

/// `select_fallback_rq`, for a task that may only run on `cpu`: first what its
/// cpuset allows, then every CPU. `usable`: whether a CPU of the set but `cpu`
/// takes tasks. Returns whether the entry changed.
fn displace(entry: &mut TaskAffinityEntry, cpu: CpuId, usable: impl Fn(CpuSet) -> bool) -> bool {
    let bound = entry.affinity.allowed.contains(cpu) && !usable(entry.affinity.allowed);
    if !bound || entry.realtime_pinned {
        return false;
    }
    let first = if entry.placement.fixed || entry.placement.housekeeping {
        // `unbind_worker`.
        crate::isolation::housekeeping_cpus()
    } else {
        entry.user_mask = CpuSet::ALL;
        entry.inherit_request = false;
        entry.cpuset_mask
    };
    let allowed = match usable(first) {
        true => first,
        false => CpuSet::ALL,
    };
    if !usable(allowed) {
        return false;
    }
    entry.displaced = true;
    entry.affinity = Affinity {
        allowed,
        preferred: None,
    };
    true
}

/// Send the tasks that may only run on `cpu` elsewhere.
pub(crate) fn displace_tasks(cpu: CpuId) {
    let source = cpu.0 as usize;
    let usable = |set| !crate::schedulable_cpu_bits(set).without(source).is_empty();
    change_affinities(|entry| displace(entry, cpu, usable));
}

/// `rebind_workers`, and `cpuset_update_active_cpus` for what a cpuset allows:
/// CPUs came back, so tasks that had to leave them return.
pub(crate) fn return_tasks() {
    change_affinities(|entry| {
        if !entry.displaced {
            return false;
        }
        let own = crate::effective_affinity(entry.user_mask, entry.cpuset_mask, None);
        if crate::schedulable_cpu_bits(own.allowed).is_empty() {
            return false;
        }
        entry.displaced = false;
        entry.affinity = own;
        true
    });
}

/// Bind the kernel task `id` to `cpu`, which may be offline: then the task goes
/// there when the CPU is back.
pub(crate) fn bind_when_online(id: crate::TaskId, cpu: CpuId) {
    let shard = crate::task_affinity_shard(id);
    let returned = {
        let mut entries = TASK_AFFINITY[shard].lock();
        let Some(entry) = entries.get_mut(&id) else {
            return;
        };
        entry.user_mask = CpuSet::single(cpu);
        entry.displaced = true;
        // Only this task is moved, not every displaced task: this is called
        // from worker creation on paths that must stay shallow, and a full
        // `return_tasks` scan would publish (and possibly migrate) unrelated
        // tasks from there.
        let own = crate::effective_affinity(entry.user_mask, entry.cpuset_mask, None);
        // It may have come back meanwhile: then it simply runs there. While
        // it is gone the task works on the housekeeping CPUs, as a worker
        // displaced by `cpu_down` does (`unbind_workers`), and returns with
        // the CPU (`return_tasks` at `cpu_up`).
        let (affinity, spread) = if crate::schedulable_cpu_bits(own.allowed).is_empty() {
            (
                Affinity {
                    allowed: crate::isolation::housekeeping_cpus(),
                    preferred: None,
                },
                true,
            )
        } else {
            entry.displaced = false;
            (own, false)
        };
        entry.affinity = affinity;
        let generation = TASK_AFFINITY_GENERATION[shard]
            .fetch_add(1, Ordering::Release)
            .wrapping_add(1);
        Some((affinity, generation, spread))
    };
    if let Some((affinity, generation, spread)) = returned {
        crate::publish_task_affinity(id, affinity, generation, spread);
    }
}

/// Whether an admitted realtime task is bound to `cpu`.
fn holds_realtime(cpu: CpuId) -> bool {
    let bound = |entry: &TaskAffinityEntry| {
        entry.realtime_pinned && entry.affinity.allowed == CpuSet::single(cpu)
    };
    TASK_AFFINITY
        .iter()
        .any(|tasks| tasks.lock().iter().any(|(_, entry)| bound(entry)))
}

/// Move everything that `cpu`, which is quiet, has queued or asleep. `false` if
/// something is bound to it.
pub(crate) fn evacuate(cpu: CpuId) -> bool {
    displace_tasks(cpu);
    !crate::cpu_running_task(cpu) && crate::drain_cpu_queue(cpu)
}

/// Have the calling task go on on another CPU than `cpu`.
fn leave(cpu: CpuId) -> bool {
    let here = || narf_lib::percpu::current_cpu() == cpu.0 as usize;
    if !here() {
        return true;
    }
    displace_tasks(cpu);
    let allowed =
        crate::task_affinity(crate::current_task_id_on(cpu.0 as usize)).unwrap_or(CpuSet::ALL);
    let usable = crate::schedulable_cpu_bits(allowed).without(cpu.0 as usize);
    let source = cpu.0 as usize;
    let target = crate::fork_balance::fallback_cpu(crate::topology::current(), source, &usable);
    if let Some(target) = target {
        let _ = crate::stackful::migrate_current(target as u32);
    }
    !here()
}

/// `sched_cpu_deactivate` and `sched_cpu_wait_empty`: `cpu` runs no task any more,
/// has none, and gets none. `false`: it goes on.
fn deactivate(cpu: CpuId) -> bool {
    for _ in 0..TRIES {
        if leave(cpu) && cpu_lifecycle::quiesce(cpu).is_ok() {
            if evacuate(cpu) {
                return true;
            }
            cpu_lifecycle::resume(cpu);
        }
        let _ = crate::stackful::sched_yield_current();
    }
    false
}

/// Take `cpu` down: Linux `cpu_down`. The caller may run on it, and is where a
/// task may sleep, with no lock held. On success the CPU is offline and stopped.
/// `Busy`: a realtime reservation is bound to it, every other CPU is isolated,
/// the other CPUs have too little bandwidth for the deadline tasks, or its executor
/// did not come to an end of its poll in time; then all is as before.
pub fn cpu_down(cpu: CpuId, cap: &Cap<CpuLifecycle, Invoke>) -> Result<(), HotPlugError> {
    cap.invoke(narf_capabilities::NoopOp)?;
    if cpu.0 as usize >= MAX_CPUS || cpu == CpuId::BOOT {
        return Err(HotPlugError::OutOfRange);
    }
    let _change = Change::begin()?;
    if !narf_lib::smp::is_online(cpu.0) {
        return Err(HotPlugError::NoChange);
    }
    let hooks = hooks_for(cpu)?;
    // `cpu_down_maps_locked`: a CPU for the kernel's own tasks has to stay.
    let isolated = crate::isolation::isolated_cpus();
    let rest = narf_lib::smp::online_bitmap()
        .without(cpu.0 as usize)
        .and_not(&isolated);
    if rest.is_empty() || holds_realtime(cpu) {
        return Err(HotPlugError::Busy);
    }
    steps_offline(cpu);
    if !deactivate(cpu) {
        return_tasks();
        steps_online(cpu);
        return Err(HotPlugError::Busy);
    }
    let id = cpu.0 as usize;
    // `perf_event_exit_cpu`, while the CPU takes interrupts and has its timers.
    narf_lib::perf::cpu_down(id, true);
    cpu_lifecycle::forget_online(cpu);
    // `fixup_irqs`. The CPU still takes those that are on their way.
    (hooks.dying)(cpu.0);
    narf_lib::smp::mark_offline(cpu.0);
    policy::notify_cpu_state(cpu, CpuState::Offline, None);
    crate::resched_remote(cpu.0);
    // Others may have seen the CPU online and send it a task, a call or a TLB
    // flush, for which they wait in the same poll. It serves them until they
    // are through.
    narf_rcu::sync();
    let _ = evacuate(cpu);
    // SAFETY: the CPU is quiet, and nothing waits for it any more.
    unsafe { stop(cpu, &hooks) };
    cpu_lifecycle::take_over(id);
    crate::deadline::nothing_runs(id);
    crate::deadline::refresh_bandwidth();
    // `page_alloc_cpu_dead`.
    narf_memory::frame::drain_all_frame_caches();
    let mut at = 0;
    while let Some(step) = step_at(at) {
        (step.dead)(cpu);
        at += 1;
    }
    Ok(())
}

/// `cpuhp_bp_sync_dead`: send `cpu` to [`play_dead`], and stop it for good.
///
/// # Safety
/// The CPU is offline and its executor between two polls, where it stays.
pub(crate) unsafe fn stop(cpu: CpuId, hooks: &PhysicalHooks) {
    let id = cpu.0 as usize;
    DYING.set(id, Ordering::SeqCst);
    crate::resched_remote(cpu.0);
    let dead = || {
        narf_lib::sync::service_masked_spin();
        DEAD.contains(id, Ordering::Acquire)
    };
    if !crate::responsive_spin_until(dead, narf_time::Deadline::after_ms(DEAD_MS)) {
        narf_console::klog!("CPU{} failed to report dead state", cpu.0);
        // Whether it still turns itself off, nobody knows. Where another CPU
        // stops it, it is stopped where it is.
        if hooks.die.is_some() {
            return;
        }
    }
    // SAFETY: the CPU has masked its interrupts; at worst it halts with them on,
    // as the caller's contract says.
    unsafe { (hooks.stop)(cpu.0) };
}

/// Start `cpu`, which [`stop`] stopped, and wait until it is online.
///
/// # Safety
/// It was stopped in this kernel or in the one that an image was taken from.
pub(crate) unsafe fn start(cpu: CpuId, hooks: &PhysicalHooks) -> Result<(), HotPlugError> {
    DYING.clear(cpu.0 as usize, Ordering::SeqCst);
    // SAFETY: the caller's contract.
    unsafe { (hooks.restart)(cpu.0) }
}

/// Start `cpu` again after [`cpu_down`]: Linux `cpu_up`. In a task that holds no
/// lock.
pub fn cpu_up(cpu: CpuId, cap: &Cap<CpuLifecycle, Invoke>) -> Result<(), HotPlugError> {
    cap.invoke(narf_capabilities::NoopOp)?;
    if cpu.0 as usize >= MAX_CPUS {
        return Err(HotPlugError::OutOfRange);
    }
    let _change = Change::begin()?;
    if narf_lib::smp::is_online(cpu.0) {
        return Err(HotPlugError::NoChange);
    }
    let hooks = hooks_for(cpu)?;
    let id = cpu.0 as usize;
    crate::prepare_cpu(id);
    policy::notify_cpu_state(cpu, CpuState::Starting, None);
    // SAFETY: `cpu_down` stopped it.
    if let Err(error) = unsafe { start(cpu, &hooks) } {
        policy::notify_cpu_state(cpu, CpuState::Offline, None);
        return Err(error);
    }
    // Its executor says that it takes tasks (`run_forever`).
    let runs = || crate::cpu_schedulable(id);
    if !crate::responsive_spin_until(runs, narf_time::Deadline::after_ms(ACTIVE_MS)) {
        return Err(HotPlugError::DidNotStart);
    }
    crate::deadline::refresh_bandwidth();
    // `perf_event_init_cpu`.
    narf_lib::perf::cpu_up(id);
    (hooks.starting)(cpu.0);
    return_tasks();
    steps_online(cpu);
    Ok(())
}

/// Whether the executor of `cpu` is not to go on.
#[inline]
pub(crate) fn is_dying(cpu: usize) -> bool {
    DYING.contains(cpu, Ordering::SeqCst)
}

/// `cpuhp_report_idle_dead` and `play_dead`: the last thing that an offline CPU
/// does. It holds no lock, and takes no interrupt from here on, so that it can be
/// stopped at any instruction, or turn itself off (`cpu_die`).
#[cold]
#[inline(never)]
pub(crate) fn play_dead(cpu: usize) -> ! {
    loop {
        if narf_lib::deferred_wake::has_pending_local() {
            let _ = narf_lib::deferred_wake::drain_and_wake();
        }
        let _ = narf_memory::heap::drain_deferred_irq_frees();
        narf_rcu::advance_epoch_if_pending();
        // SAFETY: between polls; nothing here needs an interrupt again.
        unsafe { narf_arch::disable_interrupts() };
        if !narf_lib::deferred_wake::has_pending_local() {
            break;
        }
        // SAFETY: as above, for the last wakes that an interrupt left.
        unsafe { narf_arch::enable_interrupts() };
    }
    // `slub_cpu_dead`: the free objects that this CPU has at hand.
    narf_memory::slab::flush_this_cpu();
    // What it retired waits on with the CPU that stops this one.
    narf_rcu::reenter_idle();
    narf_memory::tlb_shootdown::mark_idle(cpu as u32);
    let die = cpu_lifecycle::physical_hooks().and_then(|hooks| hooks.die);
    CONTEXT[cpu].store(crate::cputime::idle_enter(), Ordering::Relaxed);
    crate::CPU_HALTED[cpu].store(true, Ordering::SeqCst);
    DEAD.set(cpu, Ordering::Release);
    if let Some(die) = die {
        die(cpu as u32);
    }
    loop {
        core::hint::spin_loop();
    }
}

/// On `cpu`, whose executor starts: whatever [`play_dead`] left.
pub(crate) fn note_start(cpu: usize) {
    if DEAD.clear(cpu, Ordering::AcqRel) {
        crate::cputime::idle_exit(CONTEXT[cpu].load(Ordering::Relaxed));
    }
}

#[cfg(feature = "kernel-test")]
#[path = "cpu_hotplug_tests.rs"]
mod tests;
