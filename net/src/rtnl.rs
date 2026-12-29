// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The routing-netlink lock — Linux `rtnl_lock()` / `rtnl_unlock()` /
//! `rtnl_trylock()` / `rtnl_is_locked()` / `lockdep_rtnl_is_held()` /
//! `ASSERT_RTNL()` (`net/core/rtnetlink.c`).
//!
//! Linux's `rtnl_mutex` is a sleeping mutex: its holder may run driver ops
//! that sleep (firmware mailboxes, `ndo_open`, MACsec offload calls) and
//! every other configuration path waits for it. NARF's stand-in keeps those
//! two properties without masking interrupts:
//!
//! * The lock is an owner word (no `IrqSafeSpinLock`), so interrupts keep
//!   the holder's state while it is held: a driver op under it may wait for
//!   an IRQ or tick the sleep pumps. It must not be taken with an
//!   `IrqSafeSpinLock` held, nor from an interrupt handler (Linux forbids
//!   both: `might_sleep()` in `mutex_lock`).
//! * A waiter spins briefly, then yields its stackful task to the executor
//!   (`device_lock::wait_for_holder`), so a holder descheduled on the same CPU
//!   runs and releases it — the waiter "sleeps" as a mutex waiter does. A plain
//!   task has no stack to leave and polls such a holder itself. Where there
//!   is neither (boot, the test harness), it runs the sleep pumps
//!   and services masked-spin work instead.
//! * The holder takes `sleep_pumps::block_nested()` for as long as it holds
//!   the lock (AGENTS.md "Sync → async bridge"): a sync wait inside a driver
//!   op then runs only the IO/timer pumps on this CPU, never a nested
//!   executor step that could poll a contender on top of the holder's stack.
//!
//! Unlike Linux's mutex it is re-entrant for its owner. NARF's configuration
//! paths nest (a MACsec device's `ndo_set_rx_mode` running from
//! `iface::unregister` under the outer `macsec_dellink`, a stacked MACsec
//! device's open), where Linux holds one `rtnl_lock` across the whole call
//! chain; re-entrancy is that one hold. The owner is the current task, or
//! the CPU for a context outside any task (boot initcalls, the test
//! harness); an interrupt taken by the holder's CPU counts as the holder.

use core::marker::PhantomData;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use narf_lib::lockdep::{HeldSleeping, LockMap};
use narf_scheduler::lock_order;

/// The owner holding the lock; 0 while it is free.
static OWNER: AtomicU64 = AtomicU64::new(0);
/// The owner's nesting depth (written only by the owner).
static DEPTH: AtomicU32 = AtomicU32::new(0);
/// Acquisitions that found the lock held by another owner.
static CONTENDED: AtomicU64 = AtomicU64::new(0);
/// The lock, for a kernel that checks the order of locks.
static MAP: LockMap = LockMap::new();

/// Owner ids of contexts outside any task carry this bit (task ids count
/// up from 1 and never reach it).
const CPU_OWNER: u64 = 1 << 63;

/// The identity [`rtnl_lock`] records: the polling task, else the CPU.
///
/// A kernel task the timer moves during the lookup would get the id of whatever
/// runs on the CPU it left. That task could then enter as the owner, and this
/// one would wait for itself when it nests.
pub(crate) fn current_owner() -> u64 {
    let _stay = narf_scheduler::stackful::preempt_disable();
    let task = narf_scheduler::current_task_id().raw();
    if task != 0 {
        task
    } else {
        CPU_OWNER | narf_lib::percpu::current_cpu() as u64
    }
}

/// A held [`rtnl_lock`]. Not `Send`: an `async fn` that keeps it across
/// an `.await` cannot be spawned (the same compile-time guard
/// `IrqSafeSpinLockGuard` gives), since another task could then take a lock
/// its owner word says this task holds.
#[must_use = "dropping the guard releases rtnl_lock"]
#[derive(Debug)]
pub struct RtnlGuard {
    /// The outermost acquisition's nested-poll block (`None` when nested).
    _nested: Option<narf_scheduler::sleep_pumps::NestedBlock>,
    /// The outermost one's place among the locks this stack holds.
    _held: Option<HeldSleeping<'static>>,
    _not_send: PhantomData<*const ()>,
}

impl Drop for RtnlGuard {
    /// `rtnl_unlock()`: the last nested release frees the lock.
    fn drop(&mut self) {
        if DEPTH.fetch_sub(1, Ordering::AcqRel) == 1 {
            OWNER.store(0, Ordering::Release);
        }
    }
}

/// Take the lock for `owner` if it is free or already `owner`'s. `waited` is
/// whether the caller waits for it.
#[track_caller]
fn try_acquire(owner: u64, waited: bool) -> Option<RtnlGuard> {
    if OWNER.load(Ordering::Acquire) == owner {
        DEPTH.fetch_add(1, Ordering::AcqRel);
        return Some(RtnlGuard {
            _nested: None,
            _held: None,
            _not_send: PhantomData,
        });
    }
    OWNER
        .compare_exchange(0, owner, Ordering::Acquire, Ordering::Relaxed)
        .ok()?;
    DEPTH.store(1, Ordering::Release);
    Some(RtnlGuard {
        _nested: Some(narf_scheduler::sleep_pumps::block_nested()),
        // Not that of an owner a test made up.
        _held: if owner == current_owner() {
            Some(lock_order::taken(&MAP, 0, waited))
        } else {
            None
        },
        _not_send: PhantomData,
    })
}

/// Linux `rtnl_lock()`: wait until the lock is this owner's. Re-entrant
/// for the owner that holds it (see the module docs).
#[track_caller]
pub fn rtnl_lock() -> RtnlGuard {
    let owner = current_owner();
    if OWNER.load(Ordering::Acquire) != owner {
        lock_order::before(&MAP, 0);
    }
    if let Some(guard) = try_acquire(owner, true) {
        return guard;
    }
    CONTENDED.fetch_add(1, Ordering::Relaxed);
    loop {
        // A short plain spin first: most configuration paths hold the lock
        // only for a few register writes.
        for _ in 0..64 {
            if let Some(guard) = try_acquire(owner, true) {
                return guard;
            }
            core::hint::spin_loop();
        }
        // Still held: the holder may be a descheduled task homed on this
        // CPU.
        relax();
    }
}

/// One step of a wait for another task: one homed on this CPU runs
/// (`mutex_lock`'s sleep), or, with nothing to yield, the pumps and masked-spin
/// work go on.
fn relax() {
    narf_scheduler::device_lock::wait_for_holder();
}

/// Repeat `step` until it has a result, for at most about `ms` milliseconds.
/// Callable where [`rtnl_lock`] is.
pub(crate) fn wait_for<T>(ms: u64, mut step: impl FnMut() -> Option<T>) -> Option<T> {
    let now = narf_scheduler::narf_time::monotonic_ns;
    let end = now().saturating_add(ms.saturating_mul(1_000_000));
    loop {
        let result = step();
        if result.is_some() || now() >= end {
            return result;
        }
        relax();
    }
}

/// Linux `rtnl_trylock()`: the lock if no other owner holds it.
#[track_caller]
pub fn rtnl_trylock() -> Option<RtnlGuard> {
    try_acquire(current_owner(), false)
}

/// Linux `rtnl_is_locked()`: whether any owner holds the lock.
pub fn rtnl_is_locked() -> bool {
    OWNER.load(Ordering::Acquire) != 0
}

/// Linux `lockdep_rtnl_is_held()`: whether the current owner holds it.
pub fn rtnl_is_held() -> bool {
    OWNER.load(Ordering::Acquire) == current_owner()
}

/// Linux `ASSERT_RTNL()`: a debug assertion that the caller holds the lock.
#[track_caller]
pub fn assert_rtnl() {
    debug_assert!(rtnl_is_held(), "RTNL: assertion failed");
}

/// Acquisitions that had to wait for another owner (diagnostics).
pub fn rtnl_contended() -> u64 {
    CONTENDED.load(Ordering::Relaxed)
}

/// The lock as another task holds it, for tests; `None` when it stays taken
/// for 200 ms.
#[cfg(any(test, feature = "kernel-test"))]
#[doc(hidden)]
pub fn __lock_as_other_for_test() -> Option<RtnlGuard> {
    wait_for(200, || try_acquire(CPU_OWNER - 11, false))
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// An owner id no real context uses, standing in for another task.
    const OTHER: u64 = CPU_OWNER - 7;

    /// Linux `rtnl_lock` / `rtnl_trylock` / `rtnl_is_locked` semantics on
    /// the NARF lock: one owner at a time, re-entrant for that owner, the
    /// holder's CPU blocked from nested executor polls until the last
    /// release.
    fn smoke_rtnl_lock_owner_reentrancy_and_nested_block() -> TestResult {
        if rtnl_is_locked() {
            return TestResult::Fail("rtnl held at test start");
        }
        let nested_before = narf_scheduler::sleep_pumps::nested_blocked();
        let outer = rtnl_lock();
        if !rtnl_is_locked() || !rtnl_is_held() {
            return TestResult::Fail("rtnl_lock did not take the lock");
        }
        if !narf_scheduler::sleep_pumps::nested_blocked() {
            return TestResult::Fail("holder's CPU not blocked from nested polls");
        }
        // Re-entrant for the owner; another owner is refused.
        let inner = rtnl_lock();
        let tried = rtnl_trylock();
        if tried.is_none() || try_acquire(OTHER, false).is_some() {
            return TestResult::Fail("owner not re-entrant or another owner admitted");
        }
        drop(tried);
        drop(inner);
        if !rtnl_is_held() || try_acquire(OTHER, false).is_some() {
            return TestResult::Fail("a nested release freed the lock");
        }
        drop(outer);
        if rtnl_is_locked() {
            return TestResult::Fail("last release left the lock held");
        }
        if narf_scheduler::sleep_pumps::nested_blocked() != nested_before {
            return TestResult::Fail("nested-poll block outlived the lock");
        }
        // Held by another owner: trylock fails, the holder is not "me".
        let Some(other) = try_acquire(OTHER, false) else {
            return TestResult::Fail("free lock refused another owner");
        };
        if rtnl_trylock().is_some() || rtnl_is_held() || !rtnl_is_locked() {
            drop(other);
            return TestResult::Fail("another owner's hold not exclusive");
        }
        drop(other);
        if rtnl_is_locked() {
            return TestResult::Fail("other owner's release left the lock held");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "net/rtnl",
        smoke_rtnl_lock_owner_reentrancy_and_nested_block
    );
}
