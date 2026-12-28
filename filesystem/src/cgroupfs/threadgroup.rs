// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references: include/linux/cgroup-defs.h
// (`cgroup_threadgroup_change_begin`), kernel/cgroup/cgroup.c
// (`cgroup_attach_lock`, `cgroup_threadgroup_rwsem`).

//! Linux `cgroup_threadgroup_rwsem`: a process keeps its threads while it is
//! moved from one cgroup to another.
//!
//! - [`Change`] is held by a fork, an exit and an exec while a thread enters its
//!   first cgroup, leaves its last one or takes another's place. Any number of
//!   them hold it at once.
//! - [`Attach`] is held by whoever moves tasks or changes what being in a cgroup
//!   means for the ones that are there: a write to `cgroup.procs`,
//!   `cgroup.threads` or `cgroup.subtree_control`. It is held alone.
//!
//! So a move finds either no trace of a thread that is being made, which then
//! starts where the move has put the one that makes it, or the whole thread,
//! and takes it along.
//!
//! What runs under either is short and never sleeps. An exit comes here from
//! places that cannot, so neither does this: whoever waits spins, with its
//! interrupts as they were. The holder is not preempted, nor is a change that
//! waits. No interrupt handler, page fault or signal takes the lock, and nobody
//! who holds it takes it again. A lock that another task may hold while it waits
//! for this one must not be held here.
//!
//! A change of one thread happens often and a move seldom, so a change counts
//! itself on its own CPU alone, as with Linux's per-CPU semaphore. A move looks
//! at the count of every CPU. It waits for no grace period, which is what the
//! mount option `favordynmods` saves on Linux v6.17, where this lock is one for the
//! system as well (`cgroup_favor_dynmods`). A move lets the changes that wait
//! go first, so many moves in a row keep nobody from a fork or an exit.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use narf_lib::percpu::{current_cpu, MAX_CPUS};
use narf_scheduler::{preempt_disable, PreemptGuard};

/// The changes under way that began on one CPU.
#[repr(align(64))]
struct Changes(AtomicU32);

static CHANGES: [Changes; MAX_CPUS] = [const { Changes(AtomicU32::new(0)) }; MAX_CPUS];

/// A move is under way, or waits for the changes that began before it.
static ATTACHING: AtomicBool = AtomicBool::new(false);

/// The changes that wait for the end of a move.
static WAITING: AtomicU32 = AtomicU32::new(0);

/// The counts of the CPUs that there are.
fn started_on() -> &'static [Changes] {
    &CHANGES[..narf_lib::smp::cpu_id_bound().min(MAX_CPUS)]
}

/// One turn of a wait for a holder on another CPU.
fn relax() {
    // The caller may have interrupts masked, and the holder may want an answer
    // from this CPU.
    narf_lib::sync::service_masked_spin();
    core::hint::spin_loop();
}

/// `cond_resched` for whoever goes through many tasks: others run now, if the caller
/// is a task that can let them.
#[track_caller]
pub(super) fn rest() {
    if narf_scheduler::stackful::preempt_count() == 0
        && narf_lib::context::may_sleep()
        && narf_scheduler::stackful::current_stackful_waker().is_some()
    {
        crate::wait_sync(narf_scheduler::yield_now());
    }
}

/// `cgroup_threadgroup_change_begin` until it is dropped.
#[must_use = "the lock is released at once"]
pub(super) struct Change {
    cpu: usize,
    /// Dropped after the count is.
    _stay: PreemptGuard,
}

impl Change {
    pub(super) fn begin() -> Self {
        if let Some(change) = Self::try_begin() {
            return change;
        }
        // Moves wait for whoever is counted here, so it is not preempted.
        let _stay = preempt_disable();
        WAITING.fetch_add(1, Ordering::SeqCst);
        let change = loop {
            while ATTACHING.load(Ordering::Relaxed) {
                relax();
            }
            if let Some(change) = Self::try_begin() {
                break change;
            }
        };
        WAITING.fetch_sub(1, Ordering::SeqCst);
        change
    }

    pub(super) fn try_begin() -> Option<Self> {
        let stay = preempt_disable();
        let cpu = current_cpu();
        // Counted before it looks, as `Attach` is announced before it counts:
        // one of the two sees the other.
        CHANGES[cpu].0.fetch_add(1, Ordering::SeqCst);
        let change = Change { cpu, _stay: stay };
        (!ATTACHING.load(Ordering::SeqCst)).then_some(change)
    }
}

impl Drop for Change {
    fn drop(&mut self) {
        CHANGES[self.cpu].0.fetch_sub(1, Ordering::Release);
    }
}

/// `cgroup_attach_lock` until it is dropped.
#[must_use = "the lock is released at once"]
pub(super) struct Attach {
    _stay: PreemptGuard,
}

impl Attach {
    pub(super) fn lock() -> Self {
        let attach = loop {
            while ATTACHING.load(Ordering::Relaxed) || WAITING.load(Ordering::SeqCst) != 0 {
                relax();
            }
            if let Some(attach) = Self::announce() {
                break attach;
            }
        };
        for changes in started_on() {
            while changes.0.load(Ordering::SeqCst) != 0 {
                relax();
            }
        }
        attach
    }

    /// Keep new changes out, unless another move does.
    fn announce() -> Option<Self> {
        let stay = preempt_disable();
        ATTACHING
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::Relaxed)
            .ok()
            .map(|_| Attach { _stay: stay })
    }

    /// The lock, if nobody has it.
    #[cfg(feature = "kernel-test")]
    pub(super) fn try_lock() -> Option<Self> {
        let attach = Self::announce()?;
        started_on()
            .iter()
            .all(|changes| changes.0.load(Ordering::SeqCst) == 0)
            .then_some(attach)
    }
}

impl Drop for Attach {
    fn drop(&mut self) {
        ATTACHING.store(false, Ordering::Release);
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::{Attach, Change};
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Changes go on side by side, but not next to a move, and a move only by
    /// itself. Other CPUs may hold the lock for a moment, so what is free is
    /// asked for with a wait.
    fn smoke_cgroup_threadgroup_lock_keeps_moves_alone() -> TestResult {
        {
            let _one = Change::begin();
            if Attach::try_lock().is_some() {
                return TestResult::Fail("a move began next to a change");
            }
        }
        {
            let _attach = Attach::lock();
            if Change::try_begin().is_some() {
                return TestResult::Fail("a change began next to a move");
            }
            if Attach::try_lock().is_some() {
                return TestResult::Fail("two moves held the lock");
            }
        }
        // What was refused has left nothing behind.
        drop(Attach::lock());
        drop(Change::begin());
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/cgroupfs",
        smoke_cgroup_threadgroup_lock_keeps_moves_alone
    );
}
