// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The CPUs while the system is suspended to idle: the part of
//! `cpuidle_idle_call` (`kernel/sched/idle.c`) for that state,
//! `cpuidle_enter_s2idle` (`drivers/cpuidle/cpuidle.c`), and `tick_freeze` and
//! `tick_unfreeze` (`kernel/time/tick-common.c`).
//!
//! A processor package reaches its deepest state only when each of its CPUs is
//! in a deep one. So every CPU stays online and waits in the deepest state its
//! firmware describes. Each stops its own timer, and the last one stops the
//! clocks with it, so that nothing but a real interrupt ends the wait. The first
//! one that comes back starts the clocks again.
//!
//! No task of the other CPUs runs meanwhile, not even between two waits: their
//! executors are parked ([`crate::nonboot_cpu`]), which leaves RCU, run queues
//! and per-CPU workers as they are. In Linux the tasks that are not frozen may
//! run there. NARF stops them all, as their devices sleep. While the clocks
//! stand still no stall detector can count that against them. For the time
//! between two waits [`touched`] tells it.
//!
//! A CPU without such a state halts. A halt enables interrupts, so Linux keeps
//! the clocks running then, and its timers. Here the clocks stop all the same:
//! only the handlers of the CPUs' own interrupts run in the wait, since those of
//! the devices are held back ([`narf_interrupts::wake`]), and none of them waits
//! for a clock.

use core::sync::atomic::{AtomicU32, Ordering};

use narf_lib::sync::IrqSafeSpinLock;

/// `tick_freeze_depth`, under `tick_freeze_lock`.
static DEPTH: IrqSafeSpinLock<u32> = IrqSafeSpinLock::new(0);

/// `num_online_cpus()`, which does not change during a suspend.
static ONLINE: AtomicU32 = AtomicU32::new(1);

/// What a CPU needs to start its timer again.
#[derive(Debug)]
struct FrozenTick {
    #[cfg(target_arch = "x86_64")]
    tick: narf_interrupts::x86_64::apic::SuspendedTick,
}

/// The other CPUs are parked: from now on they wait as this one does, whenever
/// suspend-to-idle has been entered.
pub(super) fn begin() {
    // Another architecture has only the model of the wait, on this CPU.
    let online = if cfg!(target_arch = "x86_64") {
        narf_lib::smp::online_count()
    } else {
        1
    };
    ONLINE.store(online.max(1), Ordering::SeqCst);
    #[cfg(target_arch = "x86_64")]
    narf_scheduler::cpu_lifecycle::set_parked_idle(parked_idle);
}

/// How a parked CPU waits, with interrupts off.
#[cfg(target_arch = "x86_64")]
fn parked_idle() -> bool {
    // `idle_should_enter_s2idle`.
    if !super::entered() {
        return false;
    }
    idle_call();
    true
}

/// Interrupt every other CPU (`wake_up_all_idle_cpus`): it looks whether to
/// enter suspend-to-idle, or starts its timer again.
pub(super) fn wake_up_all_idle_cpus() {
    #[cfg(target_arch = "x86_64")]
    {
        let here = narf_lib::percpu::current_cpu();
        for cpu in narf_lib::smp::online_bitmap().without(here).iter() {
            narf_interrupts::x86_64::apic::send_fixed_ipi_cpu(cpu, narf_interrupts::VECTOR_RESCHED);
        }
    }
}

/// `tick_freeze`: stop this CPU's timer, and the clocks if it is the last one.
/// Interrupts are off up to [`tick_unfreeze`].
fn tick_freeze() -> FrozenTick {
    let mut depth = DEPTH.lock();
    *depth += 1;
    let last = *depth == ONLINE.load(Ordering::SeqCst);
    if last {
        narf_time::timekeeping_suspend();
    }
    FrozenTick {
        #[cfg(target_arch = "x86_64")]
        tick: {
            use narf_interrupts::x86_64::timer_pump;
            // SAFETY: the APIC runs, and interrupts are off up to
            // `tick_resume_local`.
            let tick = unsafe { timer_pump::tick_suspend_local() };
            if last {
                timer_pump::tick_suspend_broadcast();
            }
            tick
        },
    }
}

/// `tick_unfreeze`: start the clocks if this is the first CPU back, then this
/// CPU's timer.
fn tick_unfreeze(frozen: FrozenTick) {
    let mut depth = DEPTH.lock();
    if *depth == ONLINE.load(Ordering::SeqCst) {
        let _slept_ns = narf_time::timekeeping_resume();
        #[cfg(target_arch = "x86_64")]
        narf_interrupts::x86_64::timer_pump::tick_resume_broadcast();
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: the CPU that suspended it, and interrupts are still off.
    unsafe {
        narf_interrupts::x86_64::timer_pump::tick_resume_local(frozen.tick);
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = frozen;
    *depth -= 1;
}

/// `call_cpuidle_s2idle`: wait for one interrupt with the timer stopped. The
/// last check for a wakeup is done, with interrupts off since then: one that
/// came after it ends the wait at once. Returns with interrupts off, and the
/// interrupt may still have to be served.
pub(super) fn idle_call() {
    let plan = narf_power_core::executor::prepare_s2idle();
    let start = narf_time::raw_cycles();
    let frozen = tick_freeze();
    // SAFETY: interrupts are off, and no lock is held.
    unsafe {
        match &plan {
            Some(plan) => narf_power_core::executor::enter_s2idle(plan),
            None => narf_arch::idle_halt_then_disable(),
        }
    }
    tick_unfreeze(frozen);
    if let Some(plan) = &plan {
        let cycles = narf_time::raw_cycles().wrapping_sub(start);
        narf_power_core::executor::account_s2idle(plan, cycles);
    }
}

/// [`idle_call`] for a test, in which nothing promises an interrupt: a short
/// spin takes the place of the wait.
pub(super) fn model_idle_call() {
    let frozen = tick_freeze();
    for _ in 0..1024 {
        core::hint::spin_loop();
    }
    tick_unfreeze(frozen);
}

/// The time up to now belongs to the sleep, for whoever looks for CPUs that do
/// not serve their tasks (`touch_softlockup_watchdog`).
pub(super) fn touched() {
    narf_scheduler::touch_stall_watchdog();
}

/// Whether every CPU can wait in a deep state, without which the hardware does
/// not reach its deepest one.
pub(super) fn all_have_a_deep_state() -> bool {
    let mut online = narf_lib::smp::online_bitmap().iter();
    online.all(narf_power_core::executor::has_s2idle_state)
}

#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
#[path = "s2idle_cpus_tests.rs"]
mod tests;
