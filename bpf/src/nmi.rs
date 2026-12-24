// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Locks for a program that may run in an NMI.
//!
//! A `BPF_PROG_TYPE_PERF_EVENT` program runs where the counter overflowed. On
//! x86 that is an NMI, whose CPU may be the very one that holds a lock the
//! program wants. So there a lock is only tried, a bounded number of times, and
//! the program gets an error for it, as from Linux's `raw_res_spin_lock_irqsave`
//! (`kernel/bpf/rqspinlock.c`).

use narf_lib::sync::{IrqSafeSpinLock, IrqSafeSpinLockGuard};

/// How often an NMI tries: long enough for a holder on another CPU to be done
/// with a short update.
const TRIES: u32 = 1024;

/// `lock`, held. `None` only in an NMI, for a lock that did not come free.
pub(crate) fn lock<T>(lock: &IrqSafeSpinLock<T>) -> Option<IrqSafeSpinLockGuard<'_, T>> {
    if !narf_interrupts::in_nmi() {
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
