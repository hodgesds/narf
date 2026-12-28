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
use narf_lib::sync::{without_interrupts, IrqSafeSpinLock, IrqSafeSpinLockGuard};

/// How often a program finds a lock taken and tries again, for all the locks of
/// one run together: long enough for a holder on another CPU to be done with a
/// short update.
const TRIES: u32 = 1024;

#[repr(align(64))]
struct Cpu {
    /// Not 0 while [`without_waiting`] runs.
    no_waiting: AtomicU32,
    /// What the program that runs has left of [`TRIES`].
    tries: AtomicU32,
}

static CPUS: [Cpu; MAX_CPUS] = [const {
    Cpu {
        no_waiting: AtomicU32::new(0),
        tries: AtomicU32::new(0),
    }
}; MAX_CPUS];

/// Run `f` as if in an NMI: what it wants a lock for fails when the lock is not
/// free. For a program that is called where this CPU may hold any lock, with
/// interrupts masked.
pub fn without_waiting<R>(f: impl FnOnce() -> R) -> R {
    let Some(cpu) = CPUS.get(current_cpu()) else {
        return f();
    };
    cpu.no_waiting.fetch_add(1, Ordering::Relaxed);
    let result = f();
    cpu.no_waiting.fetch_sub(1, Ordering::Relaxed);
    result
}

/// A program begins to run on this CPU, where it stays, and has all its tries.
pub(crate) fn begin_run() {
    if let Some(cpu) = CPUS.get(current_cpu()) {
        cpu.tries.store(TRIES, Ordering::Relaxed);
    }
}

/// Whether the code that runs here can wait for a lock: whoever has one goes on
/// meanwhile.
#[must_use]
pub fn may_wait() -> bool {
    // Masked, so that a task in a system call, which can be switched out, stays
    // on the CPU that it asks about.
    without_interrupts(|| {
        !narf_interrupts::in_nmi()
            && CPUS
                .get(current_cpu())
                .is_none_or(|cpu| cpu.no_waiting.load(Ordering::Relaxed) == 0)
    })
}

/// `lock`, held. `None` only where nothing [`may_wait`], for a lock that did not
/// come free.
pub(crate) fn lock<T>(lock: &IrqSafeSpinLock<T>) -> Option<IrqSafeSpinLockGuard<'_, T>> {
    if may_wait() {
        return Some(lock.lock());
    }
    try_lock(lock)
}

/// `lock`, held, unless it is taken and does not come free in the tries that the
/// program has left. For what a program calls, wherever it runs.
pub fn try_lock<T>(lock: &IrqSafeSpinLock<T>) -> Option<IrqSafeSpinLockGuard<'_, T>> {
    loop {
        if let Some(guard) = lock.try_lock() {
            return Some(guard);
        }
        // No other CPU writes this, and a program that interrupts this one is
        // over before the store.
        let left = &CPUS.get(current_cpu())?.tries;
        let after = left.load(Ordering::Relaxed).checked_sub(1)?;
        left.store(after, Ordering::Relaxed);
        core::hint::spin_loop();
    }
}
