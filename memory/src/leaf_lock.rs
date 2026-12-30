// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Locks that an allocator may hold only around its own bookkeeping.
//!
//! The allocators of one kernel serve each other: the TCB arena takes pages
//! from the frame allocator and rekeys them, the module heap maps pages, and
//! mapping allocates page tables. A lock that is still held on the way into
//! another allocator can therefore meet itself again further down, or meet a
//! CPU that came from the other side. Neither shows until the right two paths
//! meet, so the rule is structural: under a [`LeafLock`] a holder reads and
//! writes the data it guards, and does nothing else. It takes no other leaf
//! lock, allocates and frees nothing, maps nothing, and waits for no CPU.
//!
//! Test and debug kernels check the rule. A CPU counts the leaf locks that it
//! holds, and the ways into another allocator call [`assert_none_held`], so a
//! change that breaks the rule fails the first time the path runs, on one CPU
//! and without the race that would hang a machine. Release kernels compile the
//! count out; a `LeafLock` is then an `IrqSafeSpinLock`.

use core::ops::{Deref, DerefMut};

use narf_lib::sync::{IrqSafeSpinLock, IrqSafeSpinLockGuard};

/// Leaf locks held by the running CPU. Changed by that CPU alone, with
/// interrupts masked by the lock itself.
#[cfg(all(target_os = "none", any(debug_assertions, feature = "kernel-test")))]
mod held {
    use core::sync::atomic::{AtomicU32, Ordering};
    use narf_lib::percpu::{current_cpu, MAX_CPUS};

    static HELD: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];

    pub(super) fn count() -> u32 {
        HELD.get(current_cpu())
            .map_or(0, |held| held.load(Ordering::Relaxed))
    }
    pub(super) fn set(count: u32) {
        if let Some(held) = HELD.get(current_cpu()) {
            held.store(count, Ordering::Relaxed);
        }
    }
}

/// Host tests are threads of one process and all run on "CPU 0", so this
/// crate's own count by thread.
#[cfg(test)]
mod held {
    extern crate std;
    std::thread_local!(static HELD: core::cell::Cell<u32> = const { core::cell::Cell::new(0) });

    pub(super) fn count() -> u32 {
        HELD.get()
    }
    pub(super) fn set(count: u32) {
        HELD.set(count);
    }
}

#[cfg(not(any(
    test,
    all(target_os = "none", any(debug_assertions, feature = "kernel-test"))
)))]
mod held {
    pub(super) fn count() -> u32 {
        0
    }
    pub(super) fn set(_count: u32) {}
}

/// Refuse to go on when this CPU holds a [`LeafLock`]. `what` names the way in
/// that was reached. Nothing in a release kernel.
#[inline]
#[track_caller]
pub(crate) fn assert_none_held(what: &str) {
    if held::count() == 0 {
        return;
    }
    // A task with interrupts on can move between reading which CPU it runs on
    // and reading that CPU's count. A holder has them masked, so look again.
    let held = narf_lib::sync::without_interrupts(|| held::count() != 0);
    if held && !narf_lib::panic_cpu::on_this_cpu() {
        // Reporting may allocate.
        held::set(0);
        panic!("{what} with an allocator's leaf lock held");
    }
}

/// An [`IrqSafeSpinLock`] under which its holder does nothing but read and
/// write the guarded data. See the module documentation.
pub(crate) struct LeafLock<T>(IrqSafeSpinLock<T>);

impl<T> LeafLock<T> {
    #[track_caller]
    pub(crate) const fn new(data: T) -> Self {
        Self(IrqSafeSpinLock::new(data))
    }

    #[track_caller]
    pub(crate) fn lock(&self) -> LeafGuard<'_, T> {
        assert_none_held("leaf lock taken");
        let guard = self.0.lock();
        held::set(held::count() + 1);
        LeafGuard(guard)
    }
}

/// Holds a [`LeafLock`].
pub(crate) struct LeafGuard<'a, T>(IrqSafeSpinLockGuard<'a, T>);

impl<T> Drop for LeafGuard<'_, T> {
    fn drop(&mut self) {
        // Before the inner guard lets go: interrupts are still masked, so this
        // is the CPU that counted the lock.
        held::set(held::count().saturating_sub(1));
    }
}

impl<T> Deref for LeafGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T> DerefMut for LeafGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    #[test]
    fn a_leaf_lock_guards_its_data_and_counts() {
        let lock = LeafLock::new(1);
        *lock.lock() += 1;
        assert_eq!(*lock.lock(), 2);
        assert_none_held("test");
    }

    /// What hung: the guard of a `match` head lives through the arms, and an
    /// arm took the lock again. Written out here as two guards, because a test
    /// refuses the shape itself anywhere in the tree (`dev/lock_heads.rs`).
    #[test]
    #[should_panic(expected = "leaf lock taken with an allocator's leaf lock held")]
    fn a_leaf_lock_taken_again_is_refused() {
        let lock = LeafLock::new(0u32);
        let head = lock.lock();
        if head.checked_sub(1).is_none() {
            *lock.lock() = 1;
        }
    }

    #[test]
    #[should_panic(expected = "allocation with an allocator's leaf lock held")]
    fn a_way_into_an_allocator_is_refused_under_a_leaf_lock() {
        let lock = LeafLock::new(());
        let _guard = lock.lock();
        assert_none_held("allocation");
    }
}
