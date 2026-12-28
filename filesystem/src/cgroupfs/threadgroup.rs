// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): include/linux/cgroup-defs.h
// (`cgroup_threadgroup_change_begin`, `enum cgroup_attach_lock_mode`),
// kernel/cgroup/cgroup.c (`cgroup_attach_lock`, `cgroup_favor_dynmods`,
// `cgroup_threadgroup_rwsem`).

//! Linux `cgroup_threadgroup_rwsem` and `signal->cgroup_threadgroup_rwsem`: a
//! process keeps its threads while it is moved from one cgroup to another.
//!
//! - [`Change`] is held by a fork, an exit and an exec while a thread enters its
//!   first cgroup, leaves its last one or takes another's place. Any number of
//!   them hold it at once.
//! - [`Attach`] is held by whoever moves tasks, or gives the ones that are there
//!   to another level of a controller: a write to `cgroup.procs`,
//!   `cgroup.threads` or `cgroup.subtree_control`. It is held alone.
//!
//! So a move finds either no trace of a thread that is being made, which then
//! starts where the move has put the one that makes it, or the whole thread,
//! and takes it along.
//!
//! An [`Attach`] keeps out the changes of every process (`CGRP_ATTACH_LOCK_GLOBAL`),
//! or, for a move once the mount option `favordynmods` was given, those of the
//! process that is moved (`CGRP_ATTACH_LOCK_PER_THREADGROUP`). As on Linux that
//! goes on when the option is taken back. `cgroup.subtree_control` is about the
//! tasks of many processes and keeps out all of them in either case.
//!
//! What an [`Attach`] is held for takes as long as there are tasks to go through.
//! Its holder may sleep, and lets others have the CPU after every few tasks
//! ([`rest`]). A fork or an exec that has to wait sleeps until the holder is done,
//! and those that wait go before the next move.
//!
//! A [`Change`] is about one thread: it is short, does not sleep and is not
//! preempted, so an [`Attach`] waits for the ones that began before it without
//! giving up the CPU. Each is counted on its own CPU alone, as with Linux's
//! per-CPU semaphore.
//!
//! An exit comes here from places that cannot sleep, so it never waits. If its
//! process is kept out, it leaves a note, and the holder of the [`Attach`] takes the
//! thread out of its cgroup before it lets go ([`Change::begin_exit`]). Until then
//! the thread stays where it is, and nobody takes its id for a new one
//! ([`Change::begin_for`]). `cgroup_task_dead` is as late on Linux: it comes after
//! the parent has heard of the exit.
//!
//! No interrupt handler, page fault or signal takes the lock, and nobody who holds it
//! takes it again. Whoever waits for it holds no lock but `CGROUP_MUTEX`.

use core::future::poll_fn;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use core::task::Poll;

use narf_lib::percpu::{current_cpu, MAX_CPUS};
use narf_lib::readiness::WaitQueue;
use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::{preempt_disable, PreemptGuard};

use crate::tcb_map::TcbMap;
use crate::POLL_IN;

/// Nothing changes on a CPU, or nobody is kept out.
const NOBODY: u64 = 0;
/// In [`KEPT_OUT`]: every process.
const EVERYBODY: u64 = u64::MAX;
/// A change of the kernel's own, for no process.
const KERNEL: u64 = u64::MAX - 1;

/// The process whose thread enters or leaves a cgroup on one CPU, by its pid.
#[repr(align(64))]
struct Changing(AtomicU64);

static CHANGING: [Changing; MAX_CPUS] = [const { Changing(AtomicU64::new(NOBODY)) }; MAX_CPUS];

/// Whose changes the [`Attach`] that is held keeps out: a pid or [`EVERYBODY`].
static KEPT_OUT: AtomicU64 = AtomicU64::new(NOBODY);

/// `cgroup_enable_per_threadgroup_rwsem`.
static PER_PROCESS: AtomicBool = AtomicBool::new(false);

/// The changes that wait for the end of a move.
static WAITING: AtomicU32 = AtomicU32::new(0);

/// Whoever waits here waits for the end of an [`Attach`].
static RELEASED: WaitQueue = WaitQueue::new();

/// What the holder of an [`Attach`] has to finish for an exit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Left {
    /// A thread that is not the leader. Its id goes back at once.
    Thread,
    /// A process. `reaped` once nothing has the id any more.
    Process { reaped: bool },
}

/// The exits that came while their process was kept out, by id.
static LEFT: IrqSafeSpinLock<TcbMap<u64, Left>> = IrqSafeSpinLock::new(TcbMap::new());

/// How long a move waits for the changes that were there first, in milliseconds.
const GIVE_WAY_MS: usize = 10;

/// `cgroup_favor_dynmods`, as far as this lock goes: from the first mount with the
/// option on, a move keeps out the process that it moves alone.
pub(super) fn favor_dynmods(favor: bool) {
    if favor {
        // A change says whose it is in either case, so that none that is under way
        // is missed.
        PER_PROCESS.store(true, Ordering::Release);
    } else if PER_PROCESS.load(Ordering::Acquire) {
        static TOLD: AtomicBool = AtomicBool::new(false);
        if !TOLD.swap(true, Ordering::Relaxed) {
            use core::fmt::Write as _;
            let _ = narf_console::Writer.write_str(
                "cgroup favordynmods: per threadgroup rwsem mechanism can't be disabled\n",
            );
        }
    }
}

/// The CPUs that there are.
fn cpus() -> &'static [Changing] {
    &CHANGING[..narf_lib::smp::cpu_id_bound().min(MAX_CPUS)]
}

/// One turn of a wait for something short on another CPU.
fn relax() {
    // The caller may have interrupts masked, and the other CPU may want an answer
    // from this one.
    narf_lib::sync::service_masked_spin();
    core::hint::spin_loop();
}

/// Sleep until `free` holds, which the end of an [`Attach`] can make true.
#[track_caller]
fn wait_until(free: impl Fn() -> bool) {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    crate::wait_sync(poll_fn(|cx| {
        let level = || if free() { POLL_IN } else { 0 };
        RELEASED.arm(id, POLL_IN, cx.waker(), level).map(|_| ())
    }));
}

/// `cond_resched` for whoever holds an [`Attach`] or goes through many tasks: others
/// run now, if the caller is a task that can let them.
#[track_caller]
pub(super) fn rest() {
    if narf_scheduler::stackful::preempt_count() == 0
        && narf_lib::context::may_sleep()
        && narf_scheduler::stackful::current_stackful_waker().is_some()
    {
        crate::wait_sync(narf_scheduler::yield_now());
    }
}

/// Is `process` kept out by the [`Attach`] that is held?
fn is_kept_out(process: u64) -> bool {
    let whom = KEPT_OUT.load(Ordering::SeqCst);
    whom == EVERYBODY || (whom == process && whom != NOBODY)
}

/// `cgroup_threadgroup_change_begin` until it is dropped.
#[must_use = "the lock is released at once"]
pub(super) struct Change {
    cpu: usize,
    /// Dropped after the CPU is free.
    _stay: PreemptGuard,
}

impl Change {
    /// For a thread of `process` (0 for the kernel's own) that forks or execs. It
    /// sleeps while a move keeps the process out.
    #[track_caller]
    pub(super) fn begin(process: u64) -> Self {
        loop {
            if let Some(change) = Self::try_begin(process) {
                return change;
            }
            // Counted, so that the next move comes after it.
            WAITING.fetch_add(1, Ordering::SeqCst);
            wait_until(|| !is_kept_out(process));
            WAITING.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// [`Self::begin`] for a thread of `process` that makes the task `child`: who had
    /// the id before has left its cgroup by then.
    #[track_caller]
    pub(super) fn begin_for(process: u64, child: u64) -> Self {
        let is_left = || LEFT.lock().contains_key(&child);
        loop {
            let change = Self::begin(process);
            if !is_left() {
                return change;
            }
            drop(change);
            wait_until(|| !is_left());
        }
    }

    /// For the task `id` of `process`, which exits. `None` if a move keeps the process
    /// out: then whoever moves it takes the task out of its cgroup, as `how` says.
    pub(super) fn begin_exit(process: u64, id: u64, how: Left) -> Option<Self> {
        loop {
            if let Some(change) = Self::try_begin(process) {
                return Some(change);
            }
            // The move ends with this lock held and no note left.
            let mut left = LEFT.lock();
            if is_kept_out(process) {
                left.insert(id, how);
                return None;
            }
        }
    }

    pub(super) fn try_begin(process: u64) -> Option<Self> {
        let process = if process == NOBODY { KERNEL } else { process };
        let stay = preempt_disable();
        let cpu = current_cpu();
        // Said before it looks, as `Attach` is announced before it goes round the
        // CPUs: one of the two sees the other.
        let other = CHANGING[cpu].0.swap(process, Ordering::SeqCst);
        debug_assert!(other == NOBODY, "a change began within another");
        let change = Change { cpu, _stay: stay };
        (!is_kept_out(process)).then_some(change)
    }
}

impl Drop for Change {
    fn drop(&mut self) {
        CHANGING[self.cpu].0.store(NOBODY, Ordering::Release);
    }
}

/// The id `id` goes back. True if the exit of the process that had it is still to be
/// finished by whoever moves it, who hears of it here.
pub(super) fn reaped_early(id: u64) -> bool {
    if KEPT_OUT.load(Ordering::SeqCst) == NOBODY {
        return false;
    }
    match LEFT.lock().get_mut(&id) {
        Some(Left::Process { reaped }) => {
            *reaped = true;
            true
        }
        _ => false,
    }
}

/// `cgroup_attach_lock` until it is dropped.
#[must_use = "the lock is released at once"]
pub(super) struct Attach(());

impl Attach {
    /// `CGRP_ATTACH_LOCK_GLOBAL`: the tasks of any process stay as they are.
    #[track_caller]
    pub(super) fn everybody() -> Self {
        Self::lock(EVERYBODY)
    }

    /// For a move of `process`, or of a thread of it.
    #[track_caller]
    pub(super) fn process(process: u64) -> Self {
        Self::lock(if PER_PROCESS.load(Ordering::Acquire) {
            process
        } else {
            EVERYBODY
        })
    }

    #[track_caller]
    fn lock(whom: u64) -> Self {
        // Those that waited for the last move go first, so that many moves in a row
        // keep nobody from a fork.
        for _ in 0..GIVE_WAY_MS {
            if WAITING.load(Ordering::SeqCst) == 0 {
                break;
            }
            crate::wait_sync(narf_time::sleep_ms(1));
        }
        let attach = loop {
            if let Some(attach) = Self::announce(whom) {
                break attach;
            }
            wait_until(|| KEPT_OUT.load(Ordering::SeqCst) == NOBODY);
        };
        for changing in cpus() {
            while Self::waits_for(changing) {
                relax();
            }
        }
        attach
    }

    /// Keep new changes out, unless another move does.
    fn announce(whom: u64) -> Option<Self> {
        KEPT_OUT
            .compare_exchange(NOBODY, whom, Ordering::SeqCst, Ordering::Relaxed)
            .ok()
            .map(|_| Attach(()))
    }

    /// Is a change under way on this CPU that began before it was kept out?
    fn waits_for(changing: &Changing) -> bool {
        let process = changing.0.load(Ordering::SeqCst);
        process != NOBODY && is_kept_out(process)
    }

    /// The lock, if nobody has it.
    #[cfg(feature = "kernel-test")]
    pub(super) fn try_lock(process: Option<u64>) -> Option<Self> {
        let attach = Self::announce(process.unwrap_or(EVERYBODY))?;
        (!cpus().iter().any(Self::waits_for)).then_some(attach)
    }

    /// The next exit to finish. The lock is free if there is none.
    fn next_left() -> Option<(u64, Left)> {
        let left = LEFT.lock();
        let next = left.last_key_value().map(|(&id, &how)| (id, how));
        if next.is_none() {
            // With `LEFT` held: an exit that still finds the move leaves its note
            // under it before this.
            KEPT_OUT.store(NOBODY, Ordering::SeqCst);
        }
        next
    }
}

impl Drop for Attach {
    fn drop(&mut self) {
        let mut done = 0_usize;
        while let Some((id, how)) = Self::next_left() {
            match how {
                Left::Thread => super::forget_thread(id),
                Left::Process { .. } => super::forget_process(id),
            }
            // It may have been reaped since.
            let how = { LEFT.lock().remove(&id) };
            if how == Some(Left::Process { reaped: true }) {
                super::release(id);
            }
            done += 1;
            if done.is_multiple_of(super::STEP) {
                rest();
            }
        }
        RELEASED.wake(POLL_IN);
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::{Attach, Change, Left, Ordering, LEFT, PER_PROCESS};
    use narf_kernel_test::{kernel_test_in, TestResult};

    const ONE: u64 = 0x7A51_0001;
    const OTHER: u64 = 0x7A51_0002;

    /// Changes go on side by side, but not next to a move, and a move only by
    /// itself. Other CPUs may hold the lock for a moment, so what is free is
    /// asked for with a wait.
    fn smoke_cgroup_threadgroup_lock_keeps_moves_alone() -> TestResult {
        {
            let _one = Change::begin(ONE);
            if Attach::try_lock(None).is_some() || Attach::try_lock(Some(ONE)).is_some() {
                return TestResult::Fail("a move began next to a change");
            }
        }
        {
            let _attach = Attach::everybody();
            if Change::try_begin(ONE).is_some() || Change::try_begin(0).is_some() {
                return TestResult::Fail("a change began next to a move");
            }
            if Attach::try_lock(None).is_some() {
                return TestResult::Fail("two moves held the lock");
            }
        }
        // What was refused has left nothing behind, and the kernel's own changes are
        // kept out by nobody.
        drop(Attach::everybody());
        drop(Change::begin(ONE));
        if super::is_kept_out(super::NOBODY) || Change::try_begin(0).is_none() {
            return TestResult::Fail("a change of the kernel's own is kept out by nobody");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/cgroupfs",
        smoke_cgroup_threadgroup_lock_keeps_moves_alone
    );

    /// With `favordynmods` a move keeps out the process that it moves, and no other.
    /// `cgroup.subtree_control` keeps out all of them still.
    fn smoke_cgroup_favordynmods_locks_one_process() -> TestResult {
        let before = PER_PROCESS.swap(true, Ordering::AcqRel);
        let moved = {
            let _attach = Attach::process(ONE);
            (
                Change::try_begin(ONE).is_none(),
                Change::try_begin(OTHER).is_some(),
            )
        };
        let all = {
            let _attach = Attach::everybody();
            Change::try_begin(OTHER).is_none()
        };
        PER_PROCESS.store(false, Ordering::Release);
        let without = {
            let _attach = Attach::process(ONE);
            Change::try_begin(OTHER).is_none()
        };
        PER_PROCESS.store(before, Ordering::Release);
        match (moved, all, without) {
            ((false, _), ..) => TestResult::Fail("a process forked while it was moved"),
            ((_, false), ..) => TestResult::Fail("the move of a process kept another one out"),
            (_, false, _) => TestResult::Fail("a process forked under cgroup.subtree_control"),
            (.., false) => TestResult::Fail("the lock of a process without favordynmods"),
            _ => TestResult::Pass,
        }
    }
    kernel_test_in!(
        "filesystem/cgroupfs",
        smoke_cgroup_favordynmods_locks_one_process
    );

    /// An exit does not wait for a move: it leaves a note, which is worked off before
    /// the lock is free, also if the process was reaped by then.
    fn smoke_cgroup_exit_does_not_wait_for_a_move() -> TestResult {
        let how = Left::Process { reaped: false };
        let left = || LEFT.lock().get(&ONE).copied();
        let attach = Attach::everybody();
        let waited = Change::begin_exit(ONE, ONE, how).is_some();
        let noted = left() == Some(how);
        let early = super::reaped_early(ONE) && !super::reaped_early(OTHER);
        let told = left() == Some(Left::Process { reaped: true });
        drop(attach);
        if waited || !noted {
            return TestResult::Fail("an exit next to a move left no note");
        }
        if !early || !told {
            return TestResult::Fail("whoever moves did not hear that the process was reaped");
        }
        if left().is_some() {
            return TestResult::Fail("the lock was free before the exit was finished");
        }
        if Change::begin_exit(ONE, ONE, how).is_none() || left().is_some() {
            return TestResult::Fail("an exit with no move under way left a note");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/cgroupfs",
        smoke_cgroup_exit_does_not_wait_for_a_move
    );

    /// The tasks that exit next to a move are in their cgroup until it is over, and in
    /// none from then on.
    fn smoke_cgroup_move_finishes_the_exits_next_to_it() -> TestResult {
        use crate::cgroupfs::{
            attach_to_root, fork_thread_inherit, placed_cgroup_id, task_exited, task_released,
            thread_exited,
        };
        const THREAD: u64 = 0x7A51_0003;
        attach_to_root(OTHER);
        fork_thread_inherit(OTHER, OTHER, THREAD);
        let placed = || [OTHER, THREAD].map(|id| placed_cgroup_id(id, id).is_some());
        let before = placed();
        let attach = Attach::everybody();
        thread_exited(THREAD);
        task_exited(OTHER);
        task_released(OTHER);
        let meanwhile = placed();
        drop(attach);
        let after = placed();
        thread_exited(THREAD);
        task_exited(OTHER);
        match (before, meanwhile, after) {
            ([true, true], [true, true], [false, false]) => TestResult::Pass,
            (_, _, [false, false]) => TestResult::Fail("a task left its cgroup next to a move"),
            _ => TestResult::Fail("a move left tasks behind that had exited"),
        }
    }
    kernel_test_in!(
        "filesystem/cgroupfs",
        smoke_cgroup_move_finishes_the_exits_next_to_it
    );
}
