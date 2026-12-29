// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.1-rc5, ecd997b0189a): include/linux/sched/signal.h
// (`cred_guard_mutex`, `exec_update_lock`), fs/exec.c (`prepare_bprm_creds`,
// `exec_mmap`, `setup_new_exec`), kernel/ptrace.c (`ptrace_attach`),
// kernel/fork.c (`mm_access`).

//! The two locks of a process that keep an exec and the `ptrace_may_access`
//! checks of others apart.
//!
//! An exec works out the credential of the new program long before it installs
//! it, and whether the thread is traced is part of that. Who asks for access to
//! the process sees the credential of the old program all the while. So:
//!
//! - [`CredGuard`] (`cred_guard_mutex`) is held by an exec from before it works
//!   out the credential until the new program is in place, and by whoever
//!   changes what the exec goes by: a new tracer, or `no_new_privs` and a
//!   seccomp filter or Landlock domain given to the other threads.
//! - [`UpdateGuard`] (`exec_update_lock`) is held alone by an exec while the
//!   credential, whether the process is dumpable, and its address space change,
//!   and shared by whoever checks access and then uses it. What such a caller
//!   gets belongs to the program that it was checked against.
//!
//! An exec holds the first one while it reads files and while the other threads
//! exit, which may take until a tracer lets them. Nobody but those who must
//! waits for that, and a signal ends their wait. The second one is held for a
//! moment only, and never while other threads are waited for. An exec that
//! wants both takes the first one first; nobody else holds one while waiting
//! for another.
//!
//! Both are sleeping locks: the holder may sleep, and the exec of a thread that
//! is not the leader takes the first one on one task and releases it on
//! another (`crate::group_exec`).

use alloc::sync::Arc;
use core::cell::Cell;
use core::task::Waker;

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::TcbChunks;

/// A signal ended the wait for a lock, which is not held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Interrupted;

struct State {
    /// Held by one who does not share it.
    alone: bool,
    /// Held by this many who share it.
    shared: usize,
    /// So many wait to hold it alone. No other sharer gets in before them.
    wanted: usize,
    waiters: TcbChunks<(u64, Waker)>,
}

impl State {
    fn take(&mut self, alone: bool) -> bool {
        if self.alone || (alone && self.shared != 0) || (!alone && self.wanted != 0) {
            return false;
        }
        if alone {
            self.alone = true;
        } else {
            self.shared += 1;
        }
        true
    }
}

/// A sleeping lock, held alone or shared.
pub(crate) struct SleepLock(IrqSafeSpinLock<State>);

impl Default for SleepLock {
    fn default() -> Self {
        Self(IrqSafeSpinLock::new(State {
            alone: false,
            shared: 0,
            wanted: 0,
            waiters: TcbChunks::new(),
        }))
    }
}

impl SleepLock {
    /// Take the lock, asleep until it is free or `ended` says so of the calling
    /// task, whose signals wake it.
    pub(crate) fn acquire(&self, alone: bool, ended: fn(u64) -> bool) -> Result<(), Interrupted> {
        if self.0.lock().take(alone) {
            return Ok(());
        }
        let task = crate::handlers::current_task_id();
        let wanted = usize::from(alone);
        self.0.lock().wanted += wanted;
        let taken = Cell::new(false);
        // Without a stack to sleep on, in a system-call test, this returns at
        // once, as after a signal.
        let _ = crate::user_task::own_stack_wait(
            true,
            || {
                if !taken.get() {
                    taken.set(self.0.lock().take(alone));
                }
                taken.get() || ended(task)
            },
            |waker| {
                crate::handlers::register_signal_waker(task, waker.clone());
                let mut state = self.0.lock();
                state.waiters.retain(|&(waiter, _)| waiter != task);
                state.waiters.push((task, waker.clone()));
            },
        );
        crate::handlers::drop_signal_waker(task);
        let mut state = self.0.lock();
        state.wanted -= wanted;
        state.waiters.retain(|&(waiter, _)| waiter != task);
        if taken.get() {
            return Ok(());
        }
        // Whoever stood back for this one may go on.
        let waiters = core::mem::take(&mut state.waiters);
        drop(state);
        wake(waiters);
        Err(Interrupted)
    }

    pub(crate) fn release(&self, alone: bool) {
        let mut state = self.0.lock();
        if alone {
            state.alone = false;
        } else {
            state.shared -= 1;
        }
        if state.shared != 0 {
            return;
        }
        let waiters = core::mem::take(&mut state.waiters);
        drop(state);
        wake(waiters);
    }
}

/// They look again, and wait on if somebody else was faster.
fn wake(waiters: TcbChunks<(u64, Waker)>) {
    for (_, waker) in waiters {
        waker.wake();
    }
}

/// The locks of one process, which every [`crate::group_exec::GroupExec`] has.
#[derive(Default)]
pub(crate) struct ExecLocks {
    cred_guard: SleepLock,
    update: SleepLock,
}

/// Those of the process of `task`. One that the registry does not know is not
/// in an exec.
fn locks_of(task: u64) -> Arc<ExecLocks> {
    crate::task::with_task_ref(task, |t| t.group_exec.locks.clone()).unwrap_or_default()
}

/// `TASK_INTERRUPTIBLE`. SIGKILL is asked for by itself: a thread of an init
/// process has it pending only when its process execs or exits, and must go
/// then, though the signal counts as ignored there.
fn signalled(task: u64) -> bool {
    crate::handlers::has_interrupting_signal(task) || killed(task)
}

/// `TASK_KILLABLE`.
fn killed(task: u64) -> bool {
    crate::handlers::task_fatal_signal_pending(task)
}

/// `cred_guard_mutex`, held. It need not be released by the task that took it.
#[must_use = "the lock is released at once"]
pub(crate) struct CredGuard(Arc<ExecLocks>);

impl CredGuard {
    /// `mutex_lock_interruptible` for the process of `task`. The system call
    /// fails with ERESTARTNOINTR if it is [`Interrupted`].
    pub(crate) fn lock_interruptible(task: u64) -> Result<Self, Interrupted> {
        Self::lock(task, signalled)
    }

    /// `mutex_lock_killable` for the process of `task`.
    pub(crate) fn lock_killable(task: u64) -> Result<Self, Interrupted> {
        Self::lock(task, killed)
    }

    fn lock(task: u64, ended: fn(u64) -> bool) -> Result<Self, Interrupted> {
        let locks = locks_of(task);
        locks.cred_guard.acquire(true, ended)?;
        Ok(Self(locks))
    }

    /// `down_write_killable(exec_update_lock)`, by the exec that holds this.
    pub(crate) fn start_update(&self) -> Result<UpdateGuard, Interrupted> {
        self.0.update.acquire(true, killed)?;
        Ok(UpdateGuard {
            locks: self.0.clone(),
            alone: true,
        })
    }
}

impl Drop for CredGuard {
    fn drop(&mut self) {
        self.0.cred_guard.release(true);
    }
}

/// `exec_update_lock`, held.
#[must_use = "the lock is released at once"]
pub(crate) struct UpdateGuard {
    locks: Arc<ExecLocks>,
    alone: bool,
}

impl UpdateGuard {
    /// `down_read_killable`: no exec of the process of `task` changes what it
    /// is while this is held. For a short time only, and with no wait for that
    /// process.
    pub(crate) fn share(task: u64) -> Result<Self, Interrupted> {
        let locks = locks_of(task);
        locks.update.acquire(false, killed)?;
        Ok(Self {
            locks,
            alone: false,
        })
    }
}

impl Drop for UpdateGuard {
    fn drop(&mut self) {
        self.locks.update.release(self.alone);
    }
}

#[cfg(feature = "kernel-test")]
#[path = "exec_lock_tests.rs"]
mod tests;
