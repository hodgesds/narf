// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: kernel/locking/lockdep.c (__lock_acquire,
// validate_chain, check_deadlock, check_prev_add, check_noncircular,
// check_irq_usage, mark_lock_irq, __lock_release).

//! Finds lock orders that can deadlock, in debug and kernel-test builds.
//!
//! Two CPUs that take the same two locks in opposite orders hang only when they
//! meet. This module does not wait for that. It keeps the order in which locks
//! were ever taken, and says so the first time that a CPU takes two in the order
//! that contradicts one seen before, whether or not another CPU was there.
//!
//! **Classes.** The order is kept for classes of locks, not for single ones. A
//! class is the place in the source that makes the lock ([`LockMap::new`] is
//! `#[track_caller]`, and so is `new` of every lock type), as in Linux, where it
//! is the static key at the `spin_lock_init`. All inodes' locks are one class,
//! and what one inode shows holds for all.
//!
//! **What is refused**, each with the places of both locks and of the
//! acquisitions that contradict each other:
//!
//! * a lock that the same CPU, or for a sleeping lock the same stack, holds
//!   already. That one is certain to hang, so the kernel panics there and then;
//! * two locks of one class at a time. Nothing says which of them comes first.
//!   Where something does (their addresses, parent before child), the second is
//!   taken with `lock_nested`, which makes it a class of its own. Those who need
//!   every lock of a table take them with `lock_all`, and count as the holder of
//!   one;
//! * an order of two classes that leads back to where it began, through any
//!   number of others;
//! * a class that interrupt handlers wait for, held elsewhere with interrupts on:
//!   the handler may run on top of the holder;
//! * a class that interrupt handlers wait for, held while a lock is taken that
//!   others hold with interrupts on. The handler may then run on the CPU that
//!   holds the second one, and wait there for the first;
//! * a wait for a sleeping lock with a lock held that keeps the CPU.
//!
//! All but the first are found without a deadlock in progress, so they are
//! reported and the kernel goes on, as in Linux. The kernel test harness fails
//! the test in which one turns up ([`take_report`]); a debug kernel prints a
//! warning ([`set_report_hook`]).
//!
//! An attempt that does not wait (`try_lock`) cannot close a circle by itself.
//! It is checked against nothing, but what is taken while it is held is.
//!
//! **Not seen.** An async `Mutex` is held by a future, and one task may drive
//! several that hand it to each other, so there is no holder to keep a list for.
//! Nothing is checked in an NMI, where no lock is waited for, nor once the kernel
//! panics.
//!
//! **Cost.** In other builds [`LockMap`] has no size and every function here is
//! empty. In a checked build an acquisition looks its chain of held classes up in
//! a cache; only a chain not seen before takes the checker's own lock and walks
//! the graph. Nothing here allocates, takes one of the locks it checks, or needs
//! per-CPU data other than the CPU's number, which reads 0 until the other CPUs
//! start.

#[cfg(any(
    test,
    all(
        target_os = "none",
        any(debug_assertions, feature = "lockdep"),
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
#[path = "lockdep/checked.rs"]
mod imp;

#[cfg(not(any(
    test,
    all(
        target_os = "none",
        any(debug_assertions, feature = "lockdep"),
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
)))]
#[path = "lockdep/off.rs"]
mod imp;

pub use imp::{
    acquire, acquire_in_set, any_sleeping, before, before_sleeping, chained, chained_sleeping,
    holds, irqs_on, pause, release, resume, set_report_hook, take_report, taken, taken_sleeping,
    HeldSleeping, LockMap, Report, SleepingStack, CHECKED,
};
