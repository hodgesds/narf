// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Execution-context tracking — IRQ depth.
//!
//! Tracks whether the calling CPU is currently servicing an IRQ.
//! `enter_irq()` / `exit_irq()` are called by the arch IRQ
//! dispatcher around the body of each interrupt; `in_irq()`
//! returns true while the per-CPU depth counter is non-zero.
//!
//! Higher-level predicates (`is_sleepable()` etc.) compose this
//! with arch-side reads of RFLAGS.IF / DAIF.I; those live in
//! crates that can depend on `narf-arch` (e.g. `narf-memory`),
//! since `narf-lib` is below the arch crate in the dep graph.
//!
//! Per-CPU counters are `AtomicU32`s indexed by `current_cpu()`.
//! Only the owning CPU writes; cross-CPU reads (diagnostics)
//! observe `Acquire`-ordered loads.

use core::sync::atomic::{AtomicU32, Ordering};

const N_CPUS: usize = crate::percpu::MAX_CPUS;

/// Per-CPU IRQ-depth counters. Indexed by `current_cpu()`.
/// Only the owning CPU writes; cross-CPU reads (diagnostics)
/// observe `Acquire`-ordered loads.
static COUNTERS: [AtomicU32; N_CPUS] = {
    const ZERO_COUNTER: AtomicU32 = AtomicU32::new(0);
    [ZERO_COUNTER; N_CPUS]
};

/// Per-CPU "currently handling IRQ vector + 1". 0 = not in IRQ.
/// Diagnostic surface so allocator-context-check failures can
/// identify which ISR triggered them.
static CURRENT_IRQ_VECTOR: [AtomicU32; N_CPUS] = {
    const ZERO: AtomicU32 = AtomicU32::new(0);
    [ZERO; N_CPUS]
};

/// Set when an IRQ vector enters its handler. 0 means not in IRQ.
/// Called by `enter_irq_vector` from `dispatch::on_irq`.
#[inline]
pub fn set_current_irq_vector(vector: u8) {
    let cpu = crate::percpu::current_cpu();
    let cpu = if cpu < N_CPUS { cpu } else { 0 };
    CURRENT_IRQ_VECTOR[cpu].store((vector as u32) + 1, Ordering::Release);
}

#[inline]
pub fn clear_current_irq_vector() {
    let cpu = crate::percpu::current_cpu();
    let cpu = if cpu < N_CPUS { cpu } else { 0 };
    CURRENT_IRQ_VECTOR[cpu].store(0, Ordering::Release);
}

/// Read the currently-handling IRQ vector on this CPU. Returns
/// `None` if not in IRQ context. Diagnostic-only.
#[inline]
pub fn current_irq_vector() -> Option<u8> {
    let cpu = crate::percpu::current_cpu();
    let cpu = if cpu < N_CPUS { cpu } else { 0 };
    match CURRENT_IRQ_VECTOR[cpu].load(Ordering::Acquire) {
        0 => None,
        v => Some((v - 1) as u8),
    }
}

#[inline]
fn cpu_counter() -> &'static AtomicU32 {
    let id = crate::percpu::current_cpu();
    // current_cpu's hook clamps id < MAX_CPUS.
    &COUNTERS[id]
}

/// Increment this CPU's IRQ-depth counter. Called by the
/// arch-specific IRQ dispatcher on entry.
#[inline]
pub fn enter_irq() {
    cpu_counter().fetch_add(1, Ordering::Acquire);
}

/// Decrement this CPU's IRQ-depth counter. Called by the
/// arch-specific IRQ dispatcher on exit. Saturates at 0 to keep
/// a missing exit (programmer error) from corrupting future
/// `in_irq` reads — preferring quiet under-counting over
/// silent over-counting that would leak "in IRQ" forever.
#[inline]
pub fn exit_irq() {
    let c = cpu_counter();
    let cur = c.load(Ordering::Acquire);
    if cur > 0 {
        c.fetch_sub(1, Ordering::Release);
    }
}

/// True iff the calling CPU is currently servicing an IRQ
/// (enter_irq was called more times than exit_irq).
#[inline]
pub fn in_irq() -> bool {
    in_irq_on(crate::percpu::current_cpu())
}

/// [`in_irq`] for a caller that knows its CPU and stays on it.
#[inline]
pub(crate) fn in_irq_on(cpu: usize) -> bool {
    COUNTERS[cpu].load(Ordering::Acquire) > 0
}

/// Per-CPU "we're inside the trap dispatcher" flag. Set by the
/// arch trap entry (`frame::x86_64::trap::dispatch_trap` /
/// `frame::aarch64::trap::handle_irq`) and cleared on exit.
/// Distinct from `in_irq()`: `in_irq` is a depth counter set by
/// the dispatch layer regardless of caller (a smoke-test that
/// calls `on_irq` directly bumps the counter too). `in_trap_handler`
/// is true ONLY when execution actually reached us via a CPU
/// interrupt-gate vector — i.e. when sleepable allocator ops
/// must be deferred.
static IN_TRAP_HANDLER: [AtomicU32; N_CPUS] = {
    const ZERO: AtomicU32 = AtomicU32::new(0);
    [ZERO; N_CPUS]
};

/// Mark this CPU as inside a real trap-handler frame. Called by
/// the arch trap entry, NOT by `on_irq` callers.
#[inline]
pub fn enter_trap_handler() {
    let cpu = crate::percpu::current_cpu();
    let cpu = if cpu < N_CPUS { cpu } else { 0 };
    IN_TRAP_HANDLER[cpu].fetch_add(1, Ordering::Acquire);
}

/// Mark this CPU as leaving a trap-handler frame. Saturates at 0
/// to keep a stray `exit` from corrupting future reads.
#[inline]
pub fn exit_trap_handler() {
    let cpu = crate::percpu::current_cpu();
    let cpu = if cpu < N_CPUS { cpu } else { 0 };
    let c = &IN_TRAP_HANDLER[cpu];
    if c.load(Ordering::Acquire) > 0 {
        c.fetch_sub(1, Ordering::Release);
    }
}

/// True iff this CPU is currently inside a real trap-handler
/// frame (entered via a CPU interrupt-gate vector). Used by
/// `narf_interrupts::on_irq` to decide whether to defer wake
/// calls (real trap, IF=0 implied) or wake directly (synchronous
/// call, e.g. smoke tests).
#[inline]
pub fn in_trap_handler() -> bool {
    let cpu = crate::percpu::current_cpu();
    let cpu = if cpu < N_CPUS { cpu } else { 0 };
    IN_TRAP_HANDLER[cpu].load(Ordering::Acquire) > 0
}

// `irqs_enabled()` lives higher up the crate stack: narf-lib
// can't depend on narf-arch (circular). The sleep gates below do
// not need it: a held IRQ-safe lock is counted per CPU on both
// architectures (`sync::irq_safe_locks_held`), which is the fact
// the IRQ flag cannot state on its own.

/// Why this CPU may not sleep, or `None` when it may. The reasons
/// are the ones this crate can see: hard-IRQ / trap-handler
/// context, and IRQ-safe spinlocks held on this CPU. Preempt-disable
/// depth and RCU reader nesting live in the scheduler and are
/// gated there (`ParkViolation`); a caller that needs those too
/// composes this with them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtomicReason {
    /// Servicing a hard IRQ.
    InIrq,
    /// Inside a real trap-handler frame.
    InTrapHandler,
    /// This many spinlocks (plain plus IRQ-safe) are held on this CPU.
    SpinlocksHeld(u32),
}

/// [`AtomicReason`] for the calling CPU.
#[inline]
pub fn atomic_reason() -> Option<AtomicReason> {
    if in_irq() {
        return Some(AtomicReason::InIrq);
    }
    if in_trap_handler() {
        return Some(AtomicReason::InTrapHandler);
    }
    // Both lock kinds are counted: plain (IRQ-enabled) locks and
    // IRQ-safe locks. Either held makes sleeping a deadlock risk.
    let held = crate::sync::plain_spinlocks_held().unwrap_or(0)
        + crate::sync::irq_safe_locks_held().unwrap_or(0);
    if held != 0 {
        return Some(AtomicReason::SpinlocksHeld(held));
    }
    None
}

/// Whether the calling CPU may sleep, as far as this crate can
/// tell (see [`atomic_reason`]). For a path that has a safe
/// fallback -- borrow another CPU's prepared state, defer to a
/// timer -- rather than a bug to report.
#[inline]
pub fn may_sleep() -> bool {
    atomic_reason().is_none()
}

/// Linux `might_sleep`: the caller is about to sleep (park, wait,
/// block on a future or a contended mutex) and must not be in
/// atomic context. Sleeping with a spinlock held is the allocator
/// deadlock shape: the sleeper's wake, reclaim or completion path
/// wants the lock (or the allocator lock behind it) and the holder
/// is the sleeper. Panics naming the site and the reason, rather
/// than hanging silently -- the same trade `block_on` already
/// makes for a nested executor poll.
#[track_caller]
pub fn might_sleep(what: &'static str) {
    if let Some(reason) = atomic_reason() {
        panic!(
            "might_sleep: {what} may sleep in atomic context ({reason:?}) at {}",
            core::panic::Location::caller()
        );
    }
}

/// Linux `might_fault`: the caller is about to touch user memory, which can
/// fault, and the fault can wait for a page to be read or for memory to be
/// freed. With a spinlock held it waits for good when whoever it waits for
/// wants the lock, and with a lock that masks interrupts it takes the CPU
/// along. Copy what the lock guards, let it go, and then copy to or from the
/// caller.
///
/// Every copy to and from user memory asks this. Only a build with debug
/// assertions answers, with a panic that names the copy: a release build
/// goes on, as most pages are there. Interrupt context is not refused here;
/// `nofault_reader` is what may read user memory there.
#[inline]
#[track_caller]
pub fn might_fault() {
    #[cfg(debug_assertions)]
    {
        let count = || {
            crate::sync::plain_spinlocks_held().unwrap_or(0)
                + crate::sync::irq_safe_locks_held().unwrap_or(0)
        };
        // Without a lock the task can move to another CPU while it asks, and
        // see a lock there. Whoever holds one stays, so only that is asked
        // again, with interrupts off.
        let held = match count() {
            0 => 0,
            _ => crate::sync::without_interrupts(count),
        };
        assert!(
            held == 0,
            "might_fault: user memory copied with {held} spinlock(s) held at {}",
            core::panic::Location::caller()
        );
    }
}
