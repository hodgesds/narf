// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The lifecycle of a CPU as the scheduler sees it.
//!
//! Spec: `scheduler/specification/spec.md` §3.5. A cap-gated control surface
//! that records each CPU's online/offline state, stops an executor between two
//! polls, and parks, stops and restarts a CPU for a system sleep. Unplugging a
//! CPU from a running system is [`crate::cpu_hotplug`], on top of this.

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use narf_lib::cpumask::{AtomicCpuMask, CpuMask};

use narf_capabilities::{Cap, CapError, CapKind, CapType, NoopOp};

use crate::affinity::CpuId;
use crate::policy::{self, CpuState};

/// Cap-type marker for the CPU hot-plug surface. `Cap<CpuLifecycle,
/// narf_capabilities::Invoke>` is the authority required by
/// `cpu_bring_up` / `cpu_take_offline`; distinct from
/// `Cap<CpuAffinity, _>` so an audit can tell "may change CPU
/// affinity of tasks" apart from "may park/unpark a CPU".
#[derive(Copy, Clone, Debug)]
pub struct CpuLifecycle;

impl CapType for CpuLifecycle {
    const KIND: CapKind = CapKind::CpuLifecycle;
}

/// Online-state set: CPU `i` is a member while it is currently online.
/// `MAX_CPUS` wide, the same ceiling as `CpuSet`. CPU 0 always starts online.
static ONLINE_MASK: AtomicCpuMask = AtomicCpuMask::from_mask(CpuMask::single(0));
static DRAIN_QUIESCED: [AtomicBool; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicBool::new(false) }; narf_lib::percpu::MAX_CPUS];

/// Target-CPU acknowledgement that its executor is between polls and will not
/// select more work until the lifecycle state returns to Active.
pub(crate) fn acknowledge_drain(cpu: usize) {
    if let Some(ack) = DRAIN_QUIESCED.get(cpu) {
        ack.store(true, Ordering::Release);
    }
}

/// Whether `cpu` has acknowledged the present request to drain.
pub(crate) fn drain_acknowledged(cpu: usize) -> bool {
    DRAIN_QUIESCED
        .get(cpu)
        .is_some_and(|ack| ack.load(Ordering::Acquire))
}

/// Errors returned by the CPU lifecycle surface.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HotPlugError {
    /// Authority cap was revoked.
    AuthorityRevoked,
    /// CPU id is outside the `0..MAX_CPUS` supported range.
    OutOfRange,
    /// CPU is already in the requested state.
    NoChange,
    /// The CPU's executor is in a long poll, a realtime reservation is bound to
    /// the CPU, or the other CPUs cannot do what deadline tasks were promised.
    Busy,
    /// The CPU cannot be stopped and started on this machine.
    Unsupported,
    /// The firmware does not let the CPU go off, or on (`-EPERM`).
    Denied,
    /// The firmware could not start the CPU (`-EINVAL`).
    Firmware,
    /// The CPU was started and does not answer.
    DidNotStart,
}

impl From<CapError> for HotPlugError {
    fn from(_: CapError) -> Self {
        HotPlugError::AuthorityRevoked
    }
}

/// Whether `cpu` was brought up with [`cpu_bring_up`] and not taken offline
/// since. Boot starts the secondary CPUs without that call, so of those this
/// knows nothing. Whether a CPU runs tasks is for `narf_lib::smp::is_online`
/// and [`policy::cpu_state`] to say (`crate::cpu_schedulable`).
#[inline]
pub fn cpu_online(cpu: CpuId) -> bool {
    ONLINE_MASK.contains(cpu.0 as usize, Ordering::Acquire)
}

/// Count of currently-online CPUs.
#[inline]
pub fn online_count() -> u32 {
    ONLINE_MASK.count(Ordering::Acquire) as u32
}

/// Bring `cpu` online. Cap-gated; idempotent on already-online cores.
///
/// Stage-4 structural — the real bring-up (INIT-SIPI-SIPI on x86_64,
/// `PSCI CPU_ON` on aarch64) happens in `arch/`; this surface
/// records the logical online state the dispatcher / `power/`
/// consult.
pub fn cpu_bring_up(
    cpu: CpuId,
    cap: &Cap<CpuLifecycle, narf_capabilities::Invoke>,
) -> Result<(), HotPlugError> {
    cap.invoke(NoopOp)?;
    let id = cpu.0;
    if id as usize >= narf_lib::percpu::MAX_CPUS {
        return Err(HotPlugError::OutOfRange);
    }
    // The target must have prepared its own counter during physical bring-up.
    // Never publish an unsupported CPU into an instruction-quantum policy.
    #[cfg(feature = "instruction-quantum")]
    if crate::active_quantum_unit() == crate::QuantumUnit::Instructions
        && !crate::instructions::cpu_available(id as usize)
    {
        return Err(HotPlugError::Busy);
    }
    // Prepare the CPU's queues, workqueue pools and timer bases
    // before publishing it online: once online, wakes and work can
    // be routed here from atomic context, where none of that may
    // allocate. Idempotent; also covers a CPU that was started by
    // boot without this call and is only now being recorded.
    crate::prepare_cpu(id as usize);
    if ONLINE_MASK.set(id as usize, Ordering::AcqRel) {
        Err(HotPlugError::NoChange)
    } else {
        if let Some(ack) = DRAIN_QUIESCED.get(id as usize) {
            ack.store(false, Ordering::Release);
        }
        policy::notify_cpu_state(cpu, CpuState::Starting, None);
        policy::notify_cpu_state(cpu, CpuState::Active, None);
        crate::resched_remote(id);
        crate::deadline::refresh_bandwidth();
        // `perf_event_init_cpu`.
        narf_lib::perf::cpu_up(id as usize);
        crate::cpu_hotplug::return_tasks();
        Ok(())
    }
}

/// Take `cpu`, which [`cpu_bring_up`] brought up, offline for the scheduler. It
/// halts, still takes interrupts and is not stopped, which is what
/// [`crate::cpu_hotplug::cpu_down`] does. Cap-gated; idempotent on
/// already-offline cores. A task that is bound to the CPU goes elsewhere.
pub fn cpu_take_offline(
    cpu: CpuId,
    cap: &Cap<CpuLifecycle, narf_capabilities::Invoke>,
) -> Result<(), HotPlugError> {
    cap.invoke(NoopOp)?;
    let id = cpu.0;
    if id as usize >= narf_lib::percpu::MAX_CPUS {
        return Err(HotPlugError::OutOfRange);
    }
    // CPU 0 is the bootstrap CPU — its offline path is a suspend
    // step, not a normal operation. Refuse outright in Stage-4 until
    // the suspend path is designed end-to-end.
    if id == 0 {
        return Err(HotPlugError::OutOfRange);
    }
    if !ONLINE_MASK.contains(id as usize, Ordering::Acquire) {
        return Err(HotPlugError::NoChange);
    }
    quiesce(cpu)?;
    if !crate::cpu_hotplug::evacuate(cpu) {
        resume(cpu);
        crate::cpu_hotplug::return_tasks();
        return Err(HotPlugError::Busy);
    }
    // `perf_event_exit_cpu`, while the CPU takes interrupts and has its timers.
    narf_lib::perf::cpu_down(id as usize, true);
    forget_online(cpu);
    take_over(id as usize);
    policy::notify_cpu_state(cpu, CpuState::Offline, None);
    crate::deadline::nothing_runs(id as usize);
    crate::deadline::refresh_bandwidth();
    // It halted while it drained; now it does the work that was left to it.
    crate::resched_remote(id);
    Ok(())
}

/// Have the executor of `cpu` stop between two polls. On `Busy` it goes on.
pub(crate) fn quiesce(cpu: CpuId) -> Result<(), HotPlugError> {
    let id = cpu.0;
    if id as usize == narf_lib::percpu::current_cpu() {
        return Err(HotPlugError::Busy);
    }
    // `dl_bw_deactivate`.
    if !crate::deadline::can_do_without(id as usize) {
        return Err(HotPlugError::Busy);
    }
    DRAIN_QUIESCED[id as usize].store(false, Ordering::Release);
    policy::notify_cpu_state(cpu, CpuState::Draining, None);
    crate::resched_remote(id);

    // A logically-created CPU in a UP test has no executor to acknowledge.
    // A physical online CPU must cross the between-polls barrier before its
    // queue can be inspected or moved. Bound the wait so a non-preemptible or
    // wedged target fails closed as Busy instead of hanging hotplug forever.
    let physical = narf_lib::smp::is_online(id);
    let deadline = narf_time::now_cycles().saturating_add(narf_time::ns_to_cycles(100_000_000));
    while physical && !DRAIN_QUIESCED[id as usize].load(Ordering::Acquire) {
        if narf_time::now_cycles() >= deadline {
            resume(cpu);
            return Err(HotPlugError::Busy);
        }
        // The target may wait for this CPU, if interrupts are masked here.
        narf_lib::sync::service_masked_spin();
        core::hint::spin_loop();
    }
    Ok(())
}

/// Let `cpu` go on after [`quiesce`].
pub(crate) fn resume(cpu: CpuId) {
    policy::notify_cpu_state(cpu, CpuState::Active, None);
    crate::resched_remote(cpu.0);
}

/// Move what else waits for an interrupt or a poll of `cpu`, which has neither
/// any more, to the calling CPU.
pub(crate) fn take_over(cpu: usize) {
    // `hrtimers_cpu_dying`: its queue is gone, so are its timers — every
    // hrtimer still queued on the CPU's base moves to this CPU's base.
    narf_time::hrtimer::hrtimers_cpu_dying(cpu);
    // `tmigr_cpu_offline`: it leaves the timer-migration hierarchy (its
    // group hands the migrator role on), then `timers_dead_cpu` moves its
    // timer-wheel timers here too.
    narf_time::timer_migration::tmigr_cpu_offline(cpu);
    narf_time::timer::timers_dead_cpu(cpu);
    // `rcutree_migrate_callbacks`: what it retired waits on here.
    narf_rcu::migrate_callbacks(cpu);
}

/// Whatever [`cpu_bring_up`] said, `cpu` is not online any more.
pub(crate) fn forget_online(cpu: CpuId) {
    ONLINE_MASK.clear(cpu.0 as usize, Ordering::AcqRel);
}

/// Hibernation's `freeze_secondary_cpus`, without a hot-unplug: stop
/// `cpu`'s executor between polls and keep it there. Its run queue stays
/// as it is, pinned work (per-CPU workers, NAPI) included. Nothing is
/// migrated, so nothing needs a CPU-offline callback.
///
/// A parked CPU is either let go again ([`cpu_unpark`]), or stopped
/// ([`stop_parked`]) and later restarted ([`restart_parked`]). A restarted
/// CPU's executor starts from the top and picks its queue back up. Any
/// online CPU but the caller's may be parked. Cap-gated.
pub fn cpu_park(
    cpu: CpuId,
    cap: &Cap<CpuLifecycle, narf_capabilities::Invoke>,
) -> Result<(), HotPlugError> {
    cap.invoke(NoopOp)?;
    let id = cpu.0;
    if id as usize >= narf_lib::percpu::MAX_CPUS {
        return Err(HotPlugError::OutOfRange);
    }
    if id as usize == narf_lib::percpu::current_cpu() {
        return Err(HotPlugError::Busy);
    }
    if !narf_lib::smp::is_online(id) {
        return Err(HotPlugError::NoChange);
    }
    DRAIN_QUIESCED[id as usize].store(false, Ordering::Release);
    policy::notify_cpu_state(cpu, CpuState::Draining, None);
    crate::resched_remote(id);
    // The same between-polls barrier `cpu_take_offline` waits for, bounded
    // so a wedged CPU fails as Busy rather than hanging the caller.
    let deadline = narf_time::now_cycles().saturating_add(narf_time::ns_to_cycles(100_000_000));
    while !DRAIN_QUIESCED[id as usize].load(Ordering::Acquire) {
        if narf_time::now_cycles() >= deadline {
            policy::notify_cpu_state(cpu, CpuState::Active, None);
            crate::resched_remote(id);
            return Err(HotPlugError::Busy);
        }
        narf_lib::sync::service_masked_spin();
        core::hint::spin_loop();
    }
    Ok(())
}

/// Let a [`cpu_park`]ed CPU that was never stopped run again.
pub fn cpu_unpark(
    cpu: CpuId,
    cap: &Cap<CpuLifecycle, narf_capabilities::Invoke>,
) -> Result<(), HotPlugError> {
    cap.invoke(NoopOp)?;
    if cpu.0 as usize >= narf_lib::percpu::MAX_CPUS {
        return Err(HotPlugError::OutOfRange);
    }
    policy::notify_cpu_state(cpu, CpuState::Active, None);
    crate::resched_remote(cpu.0);
    Ok(())
}

/// The `fn() -> bool` of [`set_parked_idle`], or 0.
static PARKED_IDLE: AtomicUsize = AtomicUsize::new(0);

/// How a parked CPU waits while the system is suspended to idle. `idle` runs on
/// the CPU, in its executor, with interrupts off. It returns with them off, once
/// an interrupt is pending or was served, or with false when a plain halt will
/// do.
pub fn set_parked_idle(idle: fn() -> bool) {
    PARKED_IDLE.store(idle as usize, Ordering::Release);
}

/// The hook of [`set_parked_idle`]; false without one.
pub(crate) fn parked_idle() -> bool {
    let raw = PARKED_IDLE.load(Ordering::Acquire);
    if raw == 0 {
        return false;
    }
    // SAFETY: only `set_parked_idle` stores here, and it stores a
    // `fn() -> bool`.
    let idle: fn() -> bool = unsafe { core::mem::transmute::<usize, fn() -> bool>(raw) };
    idle()
}

/// How the architecture stops and restarts a CPU: INIT and INIT-SIPI-SIPI on
/// x86_64, PSCI `CPU_OFF` and `CPU_ON` on aarch64. The boot code installs them
/// once it has started the secondary CPUs. `dying` and `starting` are for a
/// hot-unplug ([`crate::cpu_hotplug`]) alone.
#[derive(Clone, Copy, Debug)]
pub struct PhysicalHooks {
    /// `arch_cpu_is_hotpluggable` and `op_cpu_disable`: whether the CPU can be
    /// stopped and started, or why not. The answer stays the same.
    pub disable: fn(u32) -> Result<(), HotPlugError>,
    /// `cpu_die`: the CPU turns itself off. It is the last thing that the CPU
    /// does, with interrupts masked, and does not return. `None` where only
    /// another CPU can stop it: then it waits for that.
    pub die: Option<fn(u32)>,
    /// `arch_cpuhp_cleanup_dead_cpu`: stop a CPU that is offline, or see to it
    /// that it has turned itself off.
    pub stop: unsafe fn(u32),
    /// `__cpu_up`: start a stopped CPU again, and wait until it is online.
    pub restart: unsafe fn(u32) -> Result<(), HotPlugError>,
    /// `fixup_irqs`: the CPU, which still takes interrupts, is about to go
    /// offline. Give those of devices to others.
    pub dying: fn(u32),
    /// `irq_affinity_online_cpu`: the CPU takes interrupts again.
    pub starting: fn(u32),
    /// `cpus_stuck_in_kernel`: whether a CPU that never came online may still run
    /// in the kernel.
    pub stuck: fn() -> bool,
}

static PHYSICAL: narf_lib::sync::SharedRegistryLock<Option<PhysicalHooks>> =
    narf_lib::sync::SharedRegistryLock::new(None);

/// Install the architecture's stop and restart.
pub fn set_physical_hooks(hooks: PhysicalHooks) {
    *PHYSICAL.lock() = Some(hooks);
}

pub(crate) fn physical_hooks() -> Option<PhysicalHooks> {
    *PHYSICAL.lock()
}

/// The hooks, if `cpu` can be stopped and started with them.
fn usable_hooks(cpu: CpuId) -> Option<PhysicalHooks> {
    physical_hooks().filter(|hooks| (hooks.disable)(cpu.0).is_ok())
}

/// Whether a CPU that is not online may run kernel code all the same, which no
/// hibernation image may replace under it (`cpus_are_stuck_in_kernel`).
pub fn cpus_are_stuck() -> bool {
    physical_hooks().is_some_and(|hooks| (hooks.stuck)())
}

/// Whether [`stop_parked`] can stop `cpu`.
pub fn can_stop(cpu: CpuId) -> bool {
    usable_hooks(cpu).is_some()
}

/// Stop a parked CPU. `false` if it cannot be stopped ([`can_stop`]): it stays
/// parked.
///
/// # Safety
/// `cpu` is [`cpu_park`]ed: between polls, holding no lock and running no
/// task, so stopping it loses nothing.
pub unsafe fn stop_parked(cpu: CpuId) -> bool {
    let Some(hooks) = usable_hooks(cpu) else {
        return false;
    };
    // It may lose its counters: whoever has events on them folds them now.
    narf_lib::perf::cpu_down(cpu.0 as usize, false);
    // TLB shootdowns and IPIs stop waiting on it.
    narf_lib::smp::mark_offline(cpu.0);
    // Another CPU that runs may have seen it online and be about to wait for it,
    // as in `cpu_hotplug::cpu_down`.
    narf_rcu::sync();
    // SAFETY: the caller's contract, and it is offline.
    unsafe { crate::cpu_hotplug::stop(cpu, &hooks) };
    true
}

/// Restart a stopped CPU; `true` once it is online again, its executor
/// running its queue.
///
/// # Safety
/// `cpu` was [`stop_parked`], in this kernel or in the one an image was
/// taken from.
pub unsafe fn restart_parked(cpu: CpuId) -> bool {
    let Some(hooks) = usable_hooks(cpu) else {
        return false;
    };
    // SAFETY: the caller's contract.
    let online = unsafe { crate::cpu_hotplug::start(cpu, &hooks) }.is_ok();
    if online {
        narf_lib::perf::cpu_up(cpu.0 as usize);
    }
    online
}

/// Test helper: reset online-mask to boot state (CPU 0 only).
#[doc(hidden)]
pub fn __test_reset_online_mask() {
    ONLINE_MASK.store(&CpuMask::single(0), Ordering::Release);
    for ack in &DRAIN_QUIESCED {
        ack.store(false, Ordering::Release);
    }
    for cpu in 0..narf_lib::percpu::MAX_CPUS {
        narf_lib::perf::cpu_up(cpu);
    }
    policy::__reset_cpu_states_for_test();
    crate::cpu_hotplug::return_tasks();
}
