// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Locks for a program that may run where any lock is held.
//!
//! A `BPF_PROG_TYPE_PERF_EVENT` program runs where the counter overflowed. On
//! x86 that is an NMI, whose CPU may be the very one that holds a lock the
//! program wants, and so may be the CPU that hits a breakpoint in the kernel
//! ([`without_waiting`]). There a lock is only tried, a bounded number of times,
//! and the program gets an error for it, as from Linux's
//! `raw_res_spin_lock_irqsave` (`kernel/bpf/rqspinlock.c`).

use core::sync::atomic::{AtomicU32, Ordering};

use narf_lib::percpu::{current_cpu, MAX_CPUS};
use narf_lib::sync::{IrqSafeSpinLock, IrqSafeSpinLockGuard};

/// How often a lock is tried: long enough for a holder on another CPU to be done
/// with a short update.
const TRIES: u32 = 1024;

/// Not 0 while [`without_waiting`] runs on a CPU.
static NO_WAITING: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];

/// Run `f` as if in an NMI: what it wants a lock for fails when the lock is not
/// free. For a program that is called where this CPU may hold any lock, with
/// interrupts masked.
pub fn without_waiting<R>(f: impl FnOnce() -> R) -> R {
    let Some(depth) = NO_WAITING.get(current_cpu()) else {
        return f();
    };
    depth.fetch_add(1, Ordering::Relaxed);
    let result = f();
    depth.fetch_sub(1, Ordering::Relaxed);
    result
}

/// Whether the code that runs here can wait for a lock: whoever has one goes on
/// meanwhile.
#[must_use]
pub fn may_wait() -> bool {
    !narf_interrupts::in_nmi()
        && NO_WAITING
            .get(current_cpu())
            .is_none_or(|depth| depth.load(Ordering::Relaxed) == 0)
}

/// `lock`, held. `None` only where nothing [`may_wait`], for a lock that did not
/// come free.
pub(crate) fn lock<T>(lock: &IrqSafeSpinLock<T>) -> Option<IrqSafeSpinLockGuard<'_, T>> {
    if may_wait() {
        return Some(lock.lock());
    }
    for _ in 0..TRIES {
        if let Some(guard) = lock.try_lock() {
            return Some(guard);
        }
        core::hint::spin_loop();
    }
    None
}
