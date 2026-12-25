// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.1-rc5, ecd997b0189a): fs/exec.c (`de_thread`,
// `begin_new_exec`), kernel/signal.c (`zap_other_threads`, `get_signal`),
// kernel/exit.c (`do_group_exit`, `delay_group_leader`).

//! execve of a process that has threads: Linux `de_thread`.
//!
//! An exec replaces the program of the whole process, so its other threads
//! must be gone before it does. The thread that calls it kills them and
//! waits, and the process keeps its pid whichever thread called.
//!
//! On Linux the calling thread then takes over the leader's identity
//! (`exchange_tids`, `transfer_pid`). In NARF the leader's TaskId *is* that
//! identity: process groups, sessions, terminals, the shared pending set,
//! pidfds and parent links are keyed by it or hold it. So the leader's task
//! stays, and takes over everything that belongs to the calling *thread*
//! ([`crate::handlers::exec_adopt_thread`]); the calling thread ends.
//!
//! For that the leader's task must outlive its own exit. A leader that exits
//! before its group does a thread's whole exit, gives up its address space
//! and is a zombie like any other, but sleeps on its kernel stack
//! ([`finish_exit`]) until the group is dead, or until an exec hands it a
//! new image.

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use core::task::Waker;

use narf_lib::sync::IrqSafeSpinLock;

use crate::handlers::ExecImage;
use crate::syscall::TrapContext;

/// The group is free to start an exec or an exit.
const IDLE: u64 = 0;
/// `SIGNAL_GROUP_EXIT`: the group is exiting. Final.
const EXITING: u64 = u64::MAX;

/// What the threads of a group share about an exec or exit of the group, and
/// the settings it has through `/proc`:
/// part of Linux's `signal_struct`. Every [`crate::task::Task`] of the group
/// holds it.
pub(crate) struct GroupExec {
    /// [`IDLE`], [`EXITING`], or the TaskId of the thread in [`de_thread`]
    /// (`signal->group_exec_task`).
    state: AtomicU64,
    /// The leader has done its exit and sleeps in [`finish_exit`].
    leader_parked: AtomicBool,
    /// The last thread is gone; the parked leader can leave its stack.
    dead: AtomicBool,
    /// `image` is set. Read without the lock.
    image_ready: AtomicBool,
    /// The new program, from the calling thread to the leader.
    image: IrqSafeSpinLock<Option<Box<ExecImage>>>,
    /// Wakes the parked leader. Not found through its task: the parent may
    /// reap the process, and with it the task, before the leader is woken.
    leader_waker: IrqSafeSpinLock<Option<Waker>>,
    pub(crate) settings: crate::proc_task::ProcessSettings,
    /// The leader left process-wide table rows behind when it exited before
    /// the group (`crate::handlers::release_process_tables`).
    pub(crate) rows_kept: AtomicBool,
    /// `SIGNAL_UNKILLABLE`: the init process of the system or of a pid
    /// namespace. It gets no signal that it has no handler for.
    pub(crate) unkillable: AtomicBool,
    /// The last thread has exited and the process is in no cgroup any more.
    #[cfg(feature = "cgroup")]
    pub(crate) left_cgroup: AtomicBool,
    /// `self_exec_id`: how many programs the process has run in place of its
    /// first. Changed under `TASKLIST`.
    pub(crate) self_exec_id: AtomicU32,
    /// Between an exec and who asks for access to the process.
    pub(crate) locks: Arc<crate::exec_lock::ExecLocks>,
    /// The stops of the process, whose lock is also the one for
    /// [`crate::task::Task::jobctl`] of its threads.
    pub(crate) stop: IrqSafeSpinLock<crate::jobctl::GroupStop>,
}

impl Default for GroupExec {
    fn default() -> Self {
        Self {
            state: AtomicU64::new(IDLE),
            leader_parked: AtomicBool::new(false),
            dead: AtomicBool::new(false),
            image_ready: AtomicBool::new(false),
            image: IrqSafeSpinLock::new(None),
            leader_waker: IrqSafeSpinLock::new(None),
            settings: crate::proc_task::ProcessSettings::default(),
            rows_kept: AtomicBool::new(false),
            unkillable: AtomicBool::new(false),
            #[cfg(feature = "cgroup")]
            left_cgroup: AtomicBool::new(false),
            self_exec_id: AtomicU32::new(0),
            locks: Arc::default(),
            stop: IrqSafeSpinLock::new(crate::jobctl::GroupStop::default()),
        }
    }
}

impl core::fmt::Debug for GroupExec {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GroupExec")
            .field("state", &self.state)
            .field("leader_parked", &self.leader_parked)
            .field("dead", &self.dead)
            .finish_non_exhaustive()
    }
}

impl GroupExec {
    /// Claim the group for an exec by `task`. Fails if the group is exiting
    /// or another thread got here first.
    fn begin_exec(&self, task: u64) -> bool {
        self.state
            .compare_exchange(IDLE, task, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    fn end_exec(&self, task: u64) {
        let _ = self
            .state
            .compare_exchange(task, IDLE, Ordering::SeqCst, Ordering::SeqCst);
    }

    /// The thread in [`de_thread`], if one is.
    fn exec_task(&self) -> Option<u64> {
        match self.state.load(Ordering::SeqCst) {
            IDLE | EXITING => None,
            task => Some(task),
        }
    }

    /// The group exits, or a thread of it execs: it does not stop any more.
    pub(crate) fn is_ending(&self) -> bool {
        self.state.load(Ordering::SeqCst) != IDLE
    }

    pub(crate) fn is_exiting(&self) -> bool {
        self.state.load(Ordering::SeqCst) == EXITING
    }

    /// Claim the group for an exit by `task`, as `do_group_exit` does under
    /// `siglock`. False if an exec by another thread came first: then the
    /// exec only ends `task`.
    fn begin_exit(&self, task: u64) -> bool {
        self.state
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |state| {
                (state == IDLE || state == EXITING || state == task).then_some(EXITING)
            })
            .is_ok()
    }

    /// The exit of a thread is complete and it has left the group; `dead`
    /// says whether it was the last. Wakes whoever waits for that.
    pub(crate) fn thread_gone(&self, dead: bool) {
        if dead {
            self.dead.store(true, Ordering::SeqCst);
        }
        if let Some(task) = self.exec_task() {
            crate::handlers::wake_signal(task);
        }
        if dead || self.image_ready.load(Ordering::SeqCst) {
            self.wake_leader();
        }
    }

    fn wake_leader(&self) {
        let waker = self.leader_waker.lock().clone();
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

/// The group of `task`; `None` for a task the registry does not know, as in
/// system-call tests.
pub(crate) fn of(task: u64) -> Option<Arc<GroupExec>> {
    crate::task::task_get(task).map(|t| t.group_exec.clone())
}

/// Another thread's exec has condemned `task`. It must exit without a status
/// for the process, and without taking a signal from the shared set, which is
/// the new program's (`get_signal`'s `group_exec_task` test).
pub(crate) fn condemned(task: u64) -> bool {
    crate::task::with_task_ref(task, |t| {
        t.group_exec.exec_task().is_some_and(|exec| exec != task)
    })
    .unwrap_or(false)
}

/// `task` has given its new program to the main thread's task ([`hand_over`]) and
/// only the task ends: in Linux the thread itself goes on.
pub(crate) fn handed_over(task: u64) -> bool {
    crate::task::with_task_ref(task, |t| {
        t.group_exec.image_ready.load(Ordering::SeqCst) && t.group_exec.exec_task() == Some(task)
    })
    .unwrap_or(false)
}

/// Start the exit of `task`'s whole group. False if `task` should exit alone,
/// because another thread's exec has condemned it.
pub(crate) fn begin_group_exit(task: u64) -> bool {
    let begun = crate::task::with_task_ref(task, |t| t.group_exec.begin_exit(task));
    if begun == Some(true) {
        crate::jobctl::group_exits(task);
    }
    begun.unwrap_or(true)
}

/// No thread of group `pid` is left but `task` and, if `task` is not the
/// leader, the parked leader.
fn alone(group: &GroupExec, pid: u64, task: u64, leader: u64) -> bool {
    let mut alone = true;
    crate::handlers::for_each_group_member(pid, |member| {
        alone = member == task || (member == leader && group.leader_parked.load(Ordering::SeqCst));
        alone
    });
    alone
}

/// What [`de_thread`] leaves the caller to do.
#[derive(Debug)]
pub(crate) enum Survivor {
    /// `task` is the process's only thread: go on with the exec.
    Caller,
    /// `task` is not the leader: [`hand_over`] the image.
    Leader(Arc<GroupExec>, u64),
}

/// Make `task` the only running thread of process `pid`. Fails if the group
/// is exiting, another thread's exec came first, or `task` is killed while it
/// waits; it has a SIGKILL pending or coming then and will not return to user
/// mode.
pub(crate) fn de_thread(task: u64, pid: u64) -> Result<Survivor, ()> {
    let Some(group) = of(task) else {
        return Ok(Survivor::Caller);
    };
    let leader = crate::handlers::pid_to_task_raw(pid).unwrap_or(task);
    if leader == task && alone(&group, pid, task, leader) {
        // Nothing to stop, and nobody else who could start a thread.
        return Ok(Survivor::Caller);
    }
    if !group.begin_exec(task) {
        return Err(());
    }
    crate::jobctl::group_execs(task);
    loop {
        // Again in each round: a thread that was in clone(2) when it was
        // killed has finished the clone.
        crate::handlers::zap_other_threads(task, pid);
        let settled = || {
            crate::handlers::task_fatal_signal_pending(task)
                || alone(&group, pid, task, leader)
                || crate::handlers::has_unzapped_thread(task, pid)
        };
        let slept = crate::user_task::own_stack_wait(true, settled, |waker| {
            crate::handlers::register_signal_waker(task, waker.clone());
        });
        crate::handlers::drop_signal_waker(task);
        if crate::handlers::task_fatal_signal_pending(task) {
            group.end_exec(task);
            return Err(());
        }
        if alone(&group, pid, task, leader) {
            break;
        }
        if !slept {
            // No stack to sleep on: a system-call test, whose threads are
            // table rows that never exit.
            group.end_exec(task);
            return Ok(Survivor::Caller);
        }
    }
    if leader == task {
        group.end_exec(task);
        return Ok(Survivor::Caller);
    }
    Ok(Survivor::Leader(group, leader))
}

/// Give the new program to the parked leader and end the calling thread,
/// which is not the leader. The leader goes on in [`finish_exit`] once the
/// caller is gone.
pub(crate) fn hand_over(
    ctx: &mut dyn TrapContext,
    task: u64,
    group: Arc<GroupExec>,
    leader: u64,
    mut image: Box<ExecImage>,
) -> ! {
    crate::handlers::exec_adopt_thread(task, leader);
    image.new_task = true;
    *group.image.lock() = Some(image);
    group.image_ready.store(true, Ordering::SeqCst);
    // This does not return, so nothing may be left to drop.
    drop(group);
    crate::handlers::exit_thread_for_exec(ctx)
}

/// The end of a thread's exit, on its own stack: become a zombie, tell the
/// observers, and leave the stack for good — or, for a leader whose group
/// lives on, sleep until the group is dead or an exec wants the task back.
pub(crate) fn finish_exit(ctx: &mut dyn TrapContext, pid: u64, task: u64) -> ! {
    // `do_exit` runs `perf_event_exit_task` before `exit_files`, so a ring that
    // this task's files hold has its last records.
    crate::perf_event::exit_task(pid, task);
    // `do_exit` runs `exit_files` before `exit_notify`: by the time the parent
    // sees a zombie, a pipe this was the last writer of is closed and every
    // filesystem has been told about its files.
    crate::fd::detach(task);
    let group = (crate::handlers::thread_group_live_count(pid) > 1
        && crate::handlers::pid_to_task_raw(pid) == Some(task))
    .then(|| of(task))
    .flatten();
    let Some(group) = group else {
        crate::task::mark_zombie(task);
        crate::user_task::notify_task_exited(pid, task);
        // SAFETY: on this task's own kernel stack; nothing is left to drop.
        unsafe { narf_scheduler::stackful::exit_current_stackful() }
    };
    crate::task::mark_leader_zombie(task);
    crate::user_task::notify_task_exited(pid, task);
    group.leader_parked.store(true, Ordering::SeqCst);
    if let Some(exec) = group.exec_task() {
        crate::handlers::wake_signal(exec);
    }
    let revived = || group.image_ready.load(Ordering::SeqCst) && alone(&group, pid, task, task);
    crate::user_task::own_stack_wait(
        false,
        || group.dead.load(Ordering::SeqCst) || revived(),
        |waker| *group.leader_waker.lock() = Some(waker.clone()),
    );
    drop(group.leader_waker.lock().take());
    let image = revived().then(|| group.image.lock().take()).flatten();
    if let Some(image) = image {
        group.image_ready.store(false, Ordering::SeqCst);
        group.leader_parked.store(false, Ordering::SeqCst);
        group.state.store(IDLE, Ordering::SeqCst);
        drop(group);
        crate::handlers::exec_commit(ctx, task, image);
        unreachable!("an exec on the leader's own stack returned");
    }
    drop(group);
    // SAFETY: as above.
    unsafe { narf_scheduler::stackful::exit_current_stackful() }
}

#[cfg(feature = "kernel-test")]
#[path = "group_exec_tests.rs"]
mod tests;
