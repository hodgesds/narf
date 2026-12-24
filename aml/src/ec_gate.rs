// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The EC transaction mutex: Linux's `ec->mutex` and, for an EC with
//! `_GLK`, the ACPI global lock (drivers/acpi/ec.c `acpi_ec_transaction`,
//! `acpi_ec_space_handler`).
//!
//! ONE lock for every multi-step EC command stream in the tree:
//!   - the EmbeddedControl access units (`ec_read_unit` / `ec_write_unit`,
//!     the checked Field path) and `ec_query` of [`super`],
//!   - the `ec` facade's `read_byte` / `write_byte` / `query` /
//!     `burst_enable` / `burst_disable`,
//!   - the platform driver's `AcpiEc::{read_byte, write_byte, query}`.
//!
//! The EC has ONE command register and ONE data register (ACPI 6.5 §12.3)
//! and no per-caller context, so two command streams interleaved in the
//! middle are read against one state machine and corrupt each other.
//!
//! **Waiting.** A task on its own stack (a system call, a stackful kernel
//! task) sleeps until the holder is done, as `mutex_lock` does. A plain
//! kernel task is polled on the executor's stack and boot code has no task:
//! they cannot sleep and look again in a loop, letting this CPU's other
//! kernel tasks run in between ([`crate::sync::contention_yield`]). No wait
//! is longer than [`EC_TXN_TIMEOUT_MS`].
//!
//! **Holding.** Because some waiters can only spin, a holder never leaves
//! its CPU: it is not preempted, and its IBF/OBF waits poll no other task on
//! top of it. It takes interrupts throughout. A transaction is short (each
//! step gives up after 100 ms), so this is a bound on the wait too.
//!
//! **Task context only.** No interrupt handler may take it: the SCI handler
//! records its bits and wakes the task that runs the EC queries.
//!
//! Single port reads (`ec_status`, facade `status`) need no lock: there is no
//! sequence to interleave. Nothing that can use the EC again runs under it:
//! `_Qxx` methods and query handlers run after the query transaction.

use core::future::Future;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::Context;

use narf_lib::readiness::WaitQueue;
use narf_scheduler::sleep_pumps::{block_nested, NestedBlock};
use narf_scheduler::{preempt_disable, PreemptGuard};

static HELD: AtomicBool = AtomicBool::new(false);
/// Tasks asleep until the holder is done.
static WAITERS: WaitQueue = WaitQueue::new();
/// [`WAITERS`]' only event: the mutex was released.
const RELEASED: u32 = 1;

/// Whether every EC transaction also takes the ACPI global lock: the EC
/// device's `_GLK` (`acpi_ec->global_lock`), set by the platform EC driver.
static EC_GLOBAL_LOCK: AtomicBool = AtomicBool::new(false);

/// `ACPI_EC_UDELAY_GLK`: `acpi_acquire_global_lock(1000, ..)`, milliseconds.
const EC_GLK_TIMEOUT_MS: u16 = 1000;

/// Longest wait for the mutex itself. `mutex_lock` has no limit; this is the
/// limit of every other wait without one here, and far above what the
/// transactions of a working or a dead EC take.
const EC_TXN_TIMEOUT_MS: u64 = crate::sync::MAX_INDEFINITE_WAIT_MS;

/// Make EC transactions take the global lock (`_GLK` = 1) or not.
pub fn set_ec_global_lock(on: bool) {
    EC_GLOBAL_LOCK.store(on, Ordering::Release);
}

/// Whether EC transactions take the global lock.
pub fn ec_global_lock() -> bool {
    EC_GLOBAL_LOCK.load(Ordering::Acquire)
}

/// An EC transaction could not start: the global lock was not free within
/// `ACPI_EC_UDELAY_GLK` (Linux fails it with -ENODEV), or the mutex not
/// within [`EC_TXN_TIMEOUT_MS`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EcTxnTimeout;

/// The held mutex; dropping it wakes the waiters.
#[derive(Debug)]
struct Held {
    // Dropped in this order, after the mutex is free.
    _nested: NestedBlock,
    _preempt: PreemptGuard,
}

impl Held {
    fn try_acquire() -> Option<Self> {
        // Both before the attempt, so that there is no moment in which the
        // mutex is ours and the CPU is not. The preempt guard is first: the
        // nested block is counted on the CPU that takes it.
        let preempt = preempt_disable();
        let nested = block_nested();
        HELD.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()?;
        Some(Self {
            _nested: nested,
            _preempt: preempt,
        })
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        HELD.store(false, Ordering::Release);
        WAITERS.wake(RELEASED);
    }
}

/// RAII holder of the EC transaction mutex, and of the global lock when the
/// EC uses it. Only from [`acquire_ec_txn_gate`] / [`try_acquire_ec_txn_gate`].
#[derive(Debug)]
pub struct EcTxnGate {
    // Dropped first: the mutex is released before the global lock.
    _held: Held,
    _global_lock: Option<GlobalLock>,
}

/// The global lock, when the EC uses it.
#[derive(Debug)]
struct GlobalLock;

impl GlobalLock {
    /// `Ok(None)` for an EC without `_GLK`.
    fn acquire(timeout_ms: u16) -> Result<Option<Self>, EcTxnTimeout> {
        if !ec_global_lock() {
            return Ok(None);
        }
        if crate::sync::acquire_global_lock(timeout_ms) != Ok(true) {
            return Err(EcTxnTimeout);
        }
        Ok(Some(Self))
    }
}

impl Drop for GlobalLock {
    fn drop(&mut self) {
        let _ = crate::sync::release_global_lock();
    }
}

/// Take the EC for one transaction (`mutex_lock(&ec->mutex)` plus
/// `acpi_acquire_global_lock`). The global lock is taken first, not second
/// as in Linux: its wait may give the CPU away, which the holder of the
/// mutex never does, and an AML method holding `\_GL` takes the mutex for an
/// EC field with the global lock already its own.
pub fn acquire_ec_txn_gate() -> Result<EcTxnGate, EcTxnTimeout> {
    let global_lock = GlobalLock::acquire(EC_GLK_TIMEOUT_MS)?;
    let held = acquire_within(EC_TXN_TIMEOUT_MS)?;
    Ok(EcTxnGate {
        _held: held,
        _global_lock: global_lock,
    })
}

/// Take the EC only if it is free right now. `None` when another transaction
/// holds the mutex or the global lock.
pub fn try_acquire_ec_txn_gate() -> Option<EcTxnGate> {
    let global_lock = GlobalLock::acquire(0).ok()?;
    let held = Held::try_acquire()?;
    Some(EcTxnGate {
        _held: held,
        _global_lock: global_lock,
    })
}

fn acquire_within(timeout_ms: u64) -> Result<Held, EcTxnTimeout> {
    let deadline = narf_time::Deadline::after_ms(timeout_ms);
    loop {
        if let Some(held) = Held::try_acquire() {
            return Ok(held);
        }
        if deadline.expired() {
            return Err(EcTxnTimeout);
        }
        if !sleep_until_released(deadline) {
            return spin_within(deadline);
        }
    }
}

/// Put the calling task to sleep until the mutex is released or `deadline`
/// passes. False if the caller cannot sleep: interrupts masked (a lock may be
/// held), an interrupt handler, preemption disabled, or no stack of its own.
fn sleep_until_released(deadline: narf_time::Deadline) -> bool {
    if !crate::sync::may_leave_cpu() {
        return false;
    }
    let Some(waker) = narf_scheduler::stackful::current_stackful_waker() else {
        return false;
    };
    let id = narf_scheduler::current_task_id().raw();
    let released = core::future::poll_fn(|cx: &mut Context<'_>| {
        WAITERS
            .arm(id, RELEASED, cx.waker(), || {
                if HELD.load(Ordering::Acquire) {
                    0
                } else {
                    RELEASED
                }
            })
            .map(|_| ())
    });
    let mut wait = core::pin::pin!(narf_time::timeout(deadline, released));
    let mut cx = Context::from_waker(&waker);
    while wait.as_mut().poll(&mut cx).is_pending() {
        // SAFETY: `current_stackful_waker` returned this task's waker, so it
        // runs on its own stack under its executor; the wait queue and the
        // timer both hold that waker and make it runnable again.
        unsafe { narf_scheduler::stackful::yield_current_stackful() };
    }
    WAITERS.disarm(id);
    true
}

/// For a caller that cannot sleep. The holder runs on another CPU, or, for
/// boot code, in a task that the sleep pumps poll.
fn spin_within(deadline: narf_time::Deadline) -> Result<Held, EcTxnTimeout> {
    let mut held = None;
    let mut spins = 0u32;
    narf_scheduler::responsive_spin_until(
        || {
            held = Held::try_acquire();
            if held.is_none() {
                crate::sync::contention_yield();
                // A caller with interrupts masked takes no shootdown IPI.
                if spins & 0xFF == 0 {
                    narf_lib::sync::service_masked_spin();
                }
                spins = spins.wrapping_add(1);
            }
            held.is_some()
        },
        deadline,
    );
    held.ok_or(EcTxnTimeout)
}

#[cfg(feature = "kernel-test")]
#[path = "ec_gate_tests.rs"]
mod tests;
