// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.1-rc5, ecd997b0189a): include/linux/sched/jobctl.h,
// kernel/signal.c (`do_signal_stop`, `do_jobctl_trap`, `prepare_signal`,
// `ptrace_stop`, `exit_signals`), kernel/ptrace.c (`ptrace_set_stopped`,
// `__ptrace_unlink`, `ptrace_freeze_traced`).

//! The stops of a process and of its threads.
//!
//! A stop signal stops the whole process: the thread that takes it tells the
//! others, and each of them stops on its own when it gets there. How far that
//! has come is in [`GroupStop`], which the threads share. What a single thread
//! has to do is in [`Task::jobctl`]: it has a stop pending or is in one, for
//! the process or for its tracer.
//!
//! A traced thread does not stop with the others but traps to its tracer. With
//! PTRACE_ATTACH the tracer is told the stop signal and cannot tell it from a
//! signal that the thread got. A thread of PTRACE_SEIZE traps with
//! PTRACE_EVENT_STOP, and once more when SIGCONT ends the stop.
//!
//! Every change is made with the lock of the process's `GroupStop` held, which
//! is `siglock` here. It is taken after `TASKLIST` and the ptrace registry, and
//! before the sets of pending signals. Reading one word does not need it.
//! Nobody is woken or told with it held.
//!
//! A task that the registry does not know, as in system-call tests, has no
//! state: it is never stopped or traced.

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::handlers::{
    clear_pending_signal_bits, for_each_group_member, shared_pending_key,
    task_fatal_signal_pending, task_to_pid_raw,
};
use crate::task::{with_task_ref, Task};

/// The signal of the last group stop that the thread took part in.
pub(crate) const STOP_SIGMASK: u32 = 0xffff;
/// A stop signal was dequeued. A SIGCONT since then takes it back.
pub(crate) const STOP_DEQUEUED: u32 = 1 << 16;
/// The thread has to stop for its process.
pub(crate) const STOP_PENDING: u32 = 1 << 17;
/// The thread counts in [`GroupStop::count`].
pub(crate) const STOP_CONSUME: u32 = 1 << 18;
/// The thread has to trap to its tracer.
pub(crate) const TRAP_STOP: u32 = 1 << 19;
/// The same, because the group stop started or ended.
pub(crate) const TRAP_NOTIFY: u32 = 1 << 20;
/// The tracer waits in PTRACE_ATTACH for the stopped thread to trap.
pub(crate) const TRAPPING: u32 = 1 << 21;
/// PTRACE_LISTEN: the trap goes on, but the tracer is done with it.
pub(crate) const LISTENING: u32 = 1 << 22;
/// `JOBCTL_TRAP_FREEZE`: the thread's cgroup is frozen, so it goes to sleep
/// in the cgroup freezer at its next return to user mode.
pub(crate) const TRAP_FREEZE: u32 = 1 << 23;
/// A ptrace request is looking at the thread, so not even SIGKILL wakes it.
pub(crate) const FROZEN: u32 = 1 << 24;
/// The thread sleeps in the cgroup freezer (`do_freezer_trap`, which Linux
/// does in `TASK_INTERRUPTIBLE`). The sleep lasts while this is set: a thaw,
/// a fatal signal or a stop or trap that becomes pending clears it. Any other
/// signal stays pending and does not end the sleep.
pub(crate) const CGROUP_FROZEN: u32 = 1 << 25;
/// The thread sleeps in the stop of its process.
pub(crate) const STOPPED: u32 = 1 << 26;
/// The thread sleeps in a trap.
pub(crate) const TRACED: u32 = 1 << 27;
/// `PT_PTRACED`.
pub(crate) const PTRACED: u32 = 1 << 28;
/// `PT_SEIZED`.
pub(crate) const SEIZED: u32 = 1 << 29;
/// `PF_EXITING`: nothing can become pending any more.
pub(crate) const EXITING: u32 = 1 << 30;
/// `task_struct::frozen`: the thread counts as frozen for its cgroup, because it
/// sleeps in the cgroup freezer, in a stop, in a trap, or until its vfork child lets go
/// of its memory. Only the thread itself changes that.
pub(crate) const COUNTS_AS_FROZEN: u32 = 1 << 31;

pub(crate) const TRAP_MASK: u32 = TRAP_STOP | TRAP_NOTIFY;
pub(crate) const PENDING_MASK: u32 = STOP_PENDING | TRAP_MASK;

/// SIGSTOP, SIGTSTP, SIGTTIN and SIGTTOU.
const STOP_SIGNALS: u64 = 0b1111 << 18;
const SIGCONT: u64 = 1 << 17;

/// `sig_kernel_stop`.
pub(crate) const fn is_stop_signal(signum: u32) -> bool {
    matches!(signum, 19..=22)
}

/// What the threads of a process share about its stops: part of Linux's
/// `signal_struct`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct GroupStop {
    /// `SIGNAL_STOP_STOPPED`: the last thread has stopped.
    pub(crate) stopped: bool,
    /// `SIGNAL_STOP_CONTINUED`, until a wait has reported it.
    pub(crate) continued: bool,
    /// `group_stop_count`: the threads that have yet to stop.
    pub(crate) count: u32,
    /// `group_exit_code`: the signal, until a wait has reported it.
    pub(crate) code: u32,
    /// `SIGNAL_CLD_MASK`: SIGCONT ended a stop, and the next thread of the
    /// process to look at its signals tells the parent so, with this
    /// SIGCHLD code (CLD_CONTINUED or CLD_STOPPED).
    pub(crate) notify: i32,
}

/// SIGCHLD codes.
const CLD_STOPPED: i32 = 5;
const CLD_CONTINUED: i32 = 6;

/// Whom to wake once the lock is released.
#[derive(Default)]
#[must_use]
pub(crate) struct Wakes {
    threads: Vec<u64>,
    /// Threads whose tracer waits in PTRACE_ATTACH.
    trapped: Vec<u64>,
}

impl Wakes {
    pub(crate) fn fire(self) {
        for task in self.threads {
            crate::handlers::wake_signal(task);
            narf_scheduler::kick_task(task);
        }
        for task in self.trapped {
            crate::ptrace::wake_tracer_of(task);
        }
    }
}

/// `task`'s word. Zero for a task that the registry does not know.
#[inline]
pub(crate) fn flags(task: u64) -> u32 {
    with_task_ref(task, |t| t.jobctl.load(Ordering::Acquire)).unwrap_or(0)
}

/// What `recalc_sigpending` looks at besides signals.
pub(crate) const WORK_MASK: u32 = PENDING_MASK | TRAP_FREEZE | COUNTS_AS_FROZEN;

/// Has `task` anything to do about a stop, a trap or a cgroup freeze before
/// it can go on? `recalc_sigpending` counts `JOBCTL_TRAP_FREEZE` too, so a
/// freeze interrupts a sleeping system call, which restarts once it is over.
#[inline]
pub(crate) fn pending(task: u64) -> bool {
    flags(task) & WORK_MASK != 0
}

/// With the word `flags`, does a thread have to sleep in the cgroup freezer? `do_freezer_trap`
/// sleeps only while the freeze is the one thing to do: a stop or a trap
/// that is pending comes first.
#[inline]
pub(crate) const fn freezer_trap(flags: u32) -> bool {
    flags & (PENDING_MASK | TRAP_FREEZE) == TRAP_FREEZE
}

/// Is `task` parked: in a stop, in a trap, or in the cgroup freezer? The
/// executor keeps such a task off the CPU. A frozen task is not
/// "stopped" (`/proc` shows it 'S', and its parent hears nothing), so
/// this is not [`crate::handlers::is_task_stopped`].
#[inline]
pub(crate) fn parked(task: u64) -> bool {
    holds(task, STOPPED | TRACED | CGROUP_FROZEN)
}

/// Does one of `mask` ([`STOPPED`], [`TRACED`], [`CGROUP_FROZEN`]) keep
/// `task` asleep? A fatal signal ends a sleep in the cgroup freezer even
/// before [`killed`] has cleared it: the freezer sleep is interruptible and
/// any fatal signal wakes it, not only SIGKILL.
#[inline]
pub(crate) fn holds(task: u64, mask: u32) -> bool {
    let word = flags(task) & mask;
    word & !CGROUP_FROZEN != 0 || (word & CGROUP_FROZEN != 0 && !task_fatal_signal_pending(task))
}

fn with_group<R>(task: u64, f: impl FnOnce(&Task, &mut GroupStop, &mut Wakes) -> R) -> Option<R> {
    let (result, wakes) = with_group_deferred(task, f)?;
    wakes.fire();
    Some(result)
}

/// [`with_group`] for a caller that holds the ptrace registry, which waking a
/// tracer takes: it fires the wakes once it has let go of it.
fn with_group_deferred<R>(
    task: u64,
    f: impl FnOnce(&Task, &mut GroupStop, &mut Wakes) -> R,
) -> Option<(R, Wakes)> {
    let t = crate::task::task_get_local(task)?;
    let mut wakes = Wakes::default();
    let result = f(&t, &mut t.group_exec.stop.lock(), &mut wakes);
    Some((result, wakes))
}

/// The state of the process of `task`.
pub(crate) fn group_stop(task: u64) -> GroupStop {
    with_group(task, |_, group, _| *group).unwrap_or_default()
}

fn for_each_thread(task: u64, mut f: impl FnMut(u64)) {
    let mut seen = false;
    for_each_group_member(task_to_pid_raw(task).unwrap_or(task), |thread| {
        seen |= thread == task;
        f(thread);
        true
    });
    if !seen {
        f(task);
    }
}

impl Task {
    fn update_jobctl(&self, clear: u32, set: u32) {
        // The lock is held, so that nobody else writes.
        let old = self.jobctl.load(Ordering::Acquire);
        self.jobctl.store(old & !clear | set, Ordering::Release);
    }

    fn has_jobctl(&self, mask: u32) -> bool {
        self.jobctl.load(Ordering::Acquire) & mask != 0
    }

    /// `task_set_jobctl_pending`. Not for a thread that is about to die, which
    /// is `fatal` or exits already.
    fn set_jobctl_pending(&self, fatal: bool, mask: u32) -> bool {
        if fatal || self.has_jobctl(EXITING) {
            return false;
        }
        let replaced = if mask & STOP_SIGMASK != 0 {
            STOP_SIGMASK
        } else {
            0
        };
        // A stop or trap comes before the cgroup freezer: a thread that sleeps
        // there wakes to take it (`signal_wake_up` ends
        // `do_freezer_trap`'s sleep), and goes back once it is over.
        self.update_jobctl(replaced | CGROUP_FROZEN, mask);
        // It is done at the next return to user mode.
        self.uctx.sigpending.store(true, Ordering::Release);
        true
    }

    /// `task_clear_jobctl_pending`. True if the tracer waits for a trap that
    /// does not come any more.
    #[must_use]
    fn clear_jobctl_pending(&self, mask: u32) -> bool {
        let with_stop = if mask & STOP_PENDING != 0 {
            STOP_CONSUME | STOP_DEQUEUED
        } else {
            0
        };
        self.update_jobctl(mask | with_stop, 0);
        !self.has_jobctl(PENDING_MASK) && self.clear_trapping()
    }

    /// `task_clear_jobctl_trapping`.
    #[must_use]
    fn clear_trapping(&self) -> bool {
        let trapping = self.has_jobctl(TRAPPING);
        self.update_jobctl(TRAPPING, 0);
        trapping
    }

    /// `task_participate_group_stop`: the thread stops for its process. True if
    /// it was the last one.
    fn participate(&self, group: &mut GroupStop, wakes: &mut Wakes) -> bool {
        let counted = self.has_jobctl(STOP_CONSUME);
        if self.clear_jobctl_pending(STOP_PENDING) {
            wakes.trapped.push(self.tid);
        }
        if !counted {
            return false;
        }
        group.count = group.count.saturating_sub(1);
        if group.count != 0 || group.stopped {
            return false;
        }
        group.stopped = true;
        group.continued = false;
        true
    }

    /// `ptrace_trap_notify`, for a thread of PTRACE_SEIZE.
    fn trap_notify(&self, fatal: bool) {
        self.set_jobctl_pending(fatal, TRAP_NOTIFY);
        if self.has_jobctl(LISTENING) {
            self.update_jobctl(TRACED, 0);
        }
    }
}

// ── Stop signals and SIGCONT ────────────────────────────────────────────

/// `prepare_signal` for a stop signal: it takes back a SIGCONT.
pub(crate) fn prepare_stop(task: u64) {
    let discard = || {
        clear_pending_signal_bits(shared_pending_key(task), SIGCONT);
        for_each_thread(task, |thread| clear_pending_signal_bits(thread, SIGCONT));
    };
    if with_group(task, |_, _, _| discard()).is_none() {
        discard();
    }
}

/// What SIGCONT did.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Continued {
    /// The process was not stopped.
    Nothing,
    /// Its threads were about to stop: `CLD_STOPPED`.
    Stopping,
    /// `CLD_CONTINUED`.
    Stopped,
}

/// `prepare_signal` for SIGCONT: it takes back the stop signals and ends a stop,
/// whether the process ignores it, handles it or blocks it. The caller tells the
/// parent.
pub(crate) fn prepare_continue(task: u64) -> Continued {
    let discard = |thread| clear_pending_signal_bits(thread, STOP_SIGNALS);
    with_group(task, |_, group, wakes| {
        discard(shared_pending_key(task));
        let had_stop = group.stopped || group.count != 0;
        for_each_thread(task, |thread| {
            discard(thread);
            let fatal = task_fatal_signal_pending(thread);
            let done = with_task_ref(thread, |t| {
                if had_stop {
                    // One of them tells the parent (`SIGNAL_CLD_MASK`).
                    t.uctx.sigpending.store(true, Ordering::Release);
                }
                let trapped = t.clear_jobctl_pending(STOP_PENDING);
                if t.has_jobctl(SEIZED) {
                    t.trap_notify(fatal);
                    return (trapped, true);
                }
                let stopped = t.has_jobctl(STOPPED);
                t.update_jobctl(STOPPED, 0);
                (trapped, stopped)
            });
            let (trapped, wake) = done.unwrap_or((false, false));
            if trapped {
                wakes.trapped.push(thread);
            }
            if wake {
                wakes.threads.push(thread);
            }
        });
        let (was, notify) = match *group {
            GroupStop { stopped: true, .. } => (Continued::Stopped, CLD_CONTINUED),
            GroupStop { count: 1.., .. } => (Continued::Stopping, CLD_STOPPED),
            _ => return Continued::Nothing,
        };
        *group = GroupStop {
            continued: true,
            notify,
            ..GroupStop::default()
        };
        was
    })
    .unwrap_or_else(|| {
        discard(shared_pending_key(task));
        discard(task);
        Continued::Nothing
    })
}

/// `task` is about to dequeue a stop signal, or to stop for its tracer with a
/// signal that the tracer may turn into one. A SIGCONT from here on takes it
/// back: then [`stop`] does nothing.
pub(crate) fn dequeue_stop(task: u64) {
    with_group(task, |t, _, _| t.update_jobctl(0, STOP_DEQUEUED));
}

/// What [`stop`] leaves the thread to do.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Turn {
    /// There is nothing to stop for any more.
    Nothing,
    /// Sleep until [`STOPPED`] is gone. `last` says that all threads have
    /// stopped now, which the parent is to be told.
    Sleep { last: bool },
    /// The thread is traced, and has a trap pending.
    Trap,
}

/// `do_signal_stop`: the running thread stops for its process, because it took
/// the stop signal `signum` or because [`STOP_PENDING`] says so.
pub(crate) fn stop(task: u64, signum: u32) -> Turn {
    with_group(task, |t, group, wakes| {
        if task_fatal_signal_pending(task) {
            return Turn::Nothing;
        }
        if !t.has_jobctl(STOP_PENDING) {
            if !t.has_jobctl(STOP_DEQUEUED) || t.group_exec.is_ending() {
                return Turn::Nothing;
            }
            // A thread that its tracer let run can take another stop signal
            // while the process is stopped. The first one is what the parent
            // hears of.
            if !group.stopped {
                group.code = signum;
            }
            group.count = 0;
            let mask = signum | STOP_PENDING | STOP_CONSUME;
            for_each_thread(task, |thread| {
                let fatal = task_fatal_signal_pending(thread);
                let stops = with_task_ref(thread, |t| {
                    if t.has_jobctl(STOPPED) || !t.set_jobctl_pending(fatal, mask) {
                        return false;
                    }
                    if thread != task && t.has_jobctl(SEIZED) {
                        t.trap_notify(fatal);
                    }
                    true
                });
                if stops == Some(true) {
                    group.count += 1;
                    if thread != task {
                        wakes.threads.push(thread);
                    }
                }
            });
        }
        if t.has_jobctl(PTRACED) {
            t.set_jobctl_pending(false, TRAP_STOP);
            return Turn::Trap;
        }
        let last = t.participate(group, wakes);
        t.update_jobctl(0, STOPPED);
        Turn::Sleep { last }
    })
    .unwrap_or(Turn::Nothing)
}

/// `task_join_group_stop`: the new thread `child` of `parent`'s process stops
/// with the others.
pub(crate) fn join(parent: u64, child: u64) {
    with_group(parent, |t, group, _| {
        if flags(child) & (STOP_PENDING | STOPPED) != 0 {
            // It was in the process already when the stop started.
            return;
        }
        let signum = t.jobctl.load(Ordering::Acquire) & STOP_SIGMASK;
        let consume = if group.count != 0 {
            group.count += 1;
            STOP_CONSUME
        } else if group.stopped {
            0
        } else {
            return;
        };
        with_task_ref(child, |t| {
            t.set_jobctl_pending(false, signum | STOP_PENDING | consume)
        });
    });
}

/// `task` got a SIGKILL: `signal_wake_up(t, true)` and, in `complete_signal` and
/// `zap_other_threads`, `task_clear_jobctl_pending(t, JOBCTL_PENDING_MASK)`.
/// Called once the SIGKILL is pending, so that a stopped thread that this wakes
/// finds it.
///
/// A thread looks for a SIGKILL with the lock held before it stops, so that it
/// either finds this one or has its state changed here.
///
/// A timer interrupt comes here too, so nothing is allocated: [`Wakes`] would.
pub(crate) fn killed(task: u64) {
    let (trapped, held) = {
        let Some(t) = crate::task::task_get_local(task) else {
            return;
        };
        let _group = t.group_exec.stop.lock();
        let trapped = t.clear_jobctl_pending(PENDING_MASK);
        // A fatal signal ends the sleep in the cgroup freezer: `get_signal`
        // takes it before `do_freezer_trap`.
        let ends = if t.has_jobctl(FROZEN) {
            CGROUP_FROZEN
        } else {
            CGROUP_FROZEN | STOPPED | TRACED
        };
        let held = t.has_jobctl(ends);
        t.update_jobctl(ends, 0);
        (trapped, held)
    };
    if held {
        crate::handlers::wake_signal(task);
        narf_scheduler::kick_task(task);
    }
    if trapped {
        crate::ptrace::wake_tracer_of(task);
    }
}

/// `cgroup_freeze_task`: the cgroup of the thread `task` was frozen or
/// thawed, or the thread moved into or out of a frozen one. Only this thread
/// changes: the others of its process may sit in other cgroups of a threaded
/// subtree. A frozen thread sleeps in the freezer at its next return to user
/// mode, with its signals pending; SIGKILL still ends it.
#[cfg(feature = "cgroup")]
pub(crate) fn set_cgroup_freeze(task: u64, freeze: bool) {
    with_group(task, |t, _, wakes| {
        if freeze {
            if t.has_jobctl(EXITING) || t.has_jobctl(TRAP_FREEZE) {
                return;
            }
            t.update_jobctl(0, TRAP_FREEZE);
        } else {
            if !t.has_jobctl(TRAP_FREEZE | CGROUP_FROZEN) {
                return;
            }
            t.update_jobctl(TRAP_FREEZE | CGROUP_FROZEN, 0);
        }
        // `signal_wake_up`: a frozen thread looks at its signals again, and a
        // thawed one delivers what came while it slept.
        t.uctx.sigpending.store(true, Ordering::Release);
        wakes.threads.push(task);
    });
}

/// The running thread `task` goes to sleep in the cgroup freezer, if that is
/// still the one thing for it to do. False if it is not.
pub(crate) fn enter_freezer(task: u64) -> bool {
    with_group(task, |t, _, _| {
        if task_fatal_signal_pending(task) || !freezer_trap(t.jobctl.load(Ordering::Acquire)) {
            return false;
        }
        t.update_jobctl(0, CGROUP_FROZEN);
        true
    })
    .unwrap_or(false)
}

/// The running thread `task` left the cgroup freezer.
pub(crate) fn leave_freezer(task: u64) {
    with_group(task, |t, _, _| t.update_jobctl(CGROUP_FROZEN, 0));
}

/// The id that cgroups know the thread `task` by.
#[cfg(feature = "cgroup")]
fn cgroup_tid(task: u64) -> u64 {
    crate::handlers::task_to_linux_tid_raw(task)
        .or_else(|| task_to_pid_raw(task))
        .unwrap_or(task)
}

/// `cgroup_enter_frozen`: the running thread `task` is about to sleep where its cgroup
/// may count it as frozen ([`COUNTS_AS_FROZEN`]).
pub(crate) fn enter_frozen(task: u64) {
    #[cfg(feature = "cgroup")]
    {
        let entered = with_group(task, |t, _, _| {
            let entered = !t.has_jobctl(COUNTS_AS_FROZEN);
            t.update_jobctl(0, COUNTS_AS_FROZEN);
            entered
        });
        if entered == Some(true) {
            narf_filesystem::cgroupfs::enter_frozen(cgroup_tid(task));
        }
    }
    #[cfg(not(feature = "cgroup"))]
    let _ = task;
}

/// `cgroup_leave_frozen`: the running thread `task` goes on. If its cgroup is to be frozen
/// and it does not go on in any case (`always`), it counts as frozen still, and has
/// [`TRAP_FREEZE`] to do.
pub(crate) fn leave_frozen(task: u64, always: bool) {
    #[cfg(feature = "cgroup")]
    if flags(task) & COUNTS_AS_FROZEN != 0
        && narf_filesystem::cgroupfs::leave_frozen(cgroup_tid(task), always)
    {
        with_group(task, |t, _, _| t.update_jobctl(COUNTS_AS_FROZEN, 0));
    }
    #[cfg(not(feature = "cgroup"))]
    let _ = (task, always);
}

/// The process of `task` exits (`signal->flags = SIGNAL_GROUP_EXIT`): it is not
/// stopped, and will not be, and nothing about its stops is to be told.
pub(crate) fn group_exits(task: u64) {
    with_group(task, |_, group, _| *group = GroupStop::default());
}

/// `get_signal`'s look at `SIGNAL_CLD_MASK`: the SIGCHLD code that the running
/// thread is to tell its parent, once.
pub(crate) fn take_notify(task: u64) -> Option<i32> {
    with_group(task, |_, group, _| {
        let why = core::mem::take(&mut group.notify);
        (why != 0).then_some(why)
    })?
}

/// Is there a [`take_notify`] for a thread of `task`'s process to make?
pub(crate) fn notify_pending(task: u64) -> bool {
    with_group(task, |_, group, _| group.notify != 0).unwrap_or(false)
}

/// `zap_other_threads`: a thread of the process execs.
pub(crate) fn group_execs(task: u64) {
    with_group(task, |_, group, _| group.count = 0);
}

/// `exit_signals`: the others do not wait for `task` to stop. True if it was the
/// last one, which the parent is to be told.
pub(crate) fn exit_signals(task: u64) -> bool {
    with_group(task, |t, group, wakes| {
        t.update_jobctl(0, EXITING);
        t.has_jobctl(STOP_PENDING) && t.participate(group, wakes)
    })
    .unwrap_or(false)
}

/// The thread `from` goes on as `to`, the leader of its process, after an exec.
pub(crate) fn exec_transfer(from: u64, to: u64) {
    with_group(from, |t, _, _| {
        let state = t.jobctl.load(Ordering::Acquire);
        t.jobctl.store(EXITING, Ordering::Release);
        with_task_ref(to, |leader| {
            leader.jobctl.store(state & !EXITING, Ordering::Release);
            leader.exit_code.store(0, Ordering::Release);
            leader.uctx.sigpending.store(true, Ordering::Release);
        });
    });
}

// ── What a wait finds ───────────────────────────────────────────────────

/// `task_stopped_code` for the tracer of `task`: what the thread traps with,
/// unless it was reported or the tracer listens.
pub(crate) fn trap_code(task: u64, take: bool) -> Option<u32> {
    if flags(task) & TRACED == 0 {
        return None;
    }
    with_group(task, |t, _, _| {
        if !t.has_jobctl(TRACED) || t.has_jobctl(LISTENING) {
            return None;
        }
        let code = t.exit_code.load(Ordering::Acquire) as u32;
        if take {
            t.exit_code.store(0, Ordering::Release);
        }
        (code != 0).then_some(code)
    })?
}

/// `task_stopped_code` for the parent of the process of `task`.
pub(crate) fn stop_code(task: u64, take: bool) -> Option<u32> {
    with_group(task, |_, group, _| {
        let code = group.code;
        if !group.stopped || code == 0 {
            return None;
        }
        if take {
            group.code = 0;
        }
        Some(code)
    })?
}

/// `wait_task_continued`.
pub(crate) fn continued(task: u64, take: bool) -> bool {
    with_group(task, |_, group, _| {
        let continued = group.continued;
        if take {
            group.continued = false;
        }
        continued
    })
    .unwrap_or(false)
}

// ── Traps ───────────────────────────────────────────────────────────────

/// `do_jobctl_trap`: the trap that `task` has pending. The signal is the one of
/// the group stop. A thread of PTRACE_SEIZE is told SIGTRAP instead if there is
/// none, which is how it sees that the stop is over.
pub(crate) fn pending_trap(task: u64) -> Option<(u32, bool)> {
    if flags(task) & TRAP_MASK == 0 {
        return None;
    }
    with_group(task, |t, group, _| {
        let state = t.jobctl.load(Ordering::Acquire);
        if state & PTRACED == 0 {
            // The tracer went, and the traps with it (`__ptrace_unlink`).
            t.update_jobctl(TRAP_MASK, 0);
            return None;
        }
        let seized = state & SEIZED != 0;
        let signum = if seized && group.count == 0 && !group.stopped {
            SIGTRAP
        } else {
            state & STOP_SIGMASK
        };
        (state & TRAP_MASK != 0).then_some((signum, seized))
    })?
}

const SIGTRAP: u32 = 5;

/// The first half of `ptrace_stop`: the running thread traps, and its tracer sees
/// `code`. With `for_stop` it stops for its process by that, and the result says
/// if it was the last thread to. `None` if it does not trap: it is not traced, or
/// was killed.
///
/// Called with the ptrace registry locked, where the rest of the trap is. The
/// caller fires the wakes once it has let go of it.
pub(crate) fn enter_trap(
    task: u64,
    code: u32,
    for_stop: bool,
    event_stop: bool,
) -> Option<(bool, Wakes)> {
    let (entered, wakes) = with_group_deferred(task, |t, group, wakes| {
        if !t.has_jobctl(PTRACED) {
            // `__ptrace_unlink` takes the traps with the tracer.
            t.update_jobctl(TRAP_MASK, 0);
            return None;
        }
        if task_fatal_signal_pending(task) {
            return None;
        }
        t.exit_code.store(code as i32, Ordering::Release);
        // LISTENING is only for the trap that it was set in.
        t.update_jobctl(LISTENING | FROZEN, TRACED);
        let last = for_stop && t.has_jobctl(STOP_PENDING) && t.participate(group, wakes);
        let traps = if event_stop { TRAP_MASK } else { TRAP_STOP };
        if t.clear_jobctl_pending(traps) | t.clear_trapping() {
            wakes.trapped.push(task);
        }
        Some(last)
    })?;
    entered.map(|last| (last, wakes))
}

/// The second half: the thread goes on. Returns what its tracer resumed it with.
pub(crate) fn leave_trap(task: u64) -> u32 {
    with_group(task, |t, _, _| {
        t.update_jobctl(TRACED | LISTENING | FROZEN, 0);
        // `recalc_sigpending_tsk`.
        t.uctx.sigpending.store(true, Ordering::Release);
        t.exit_code.swap(0, Ordering::AcqRel) as u32
    })
    .unwrap_or(0)
}

/// `ptrace_resume`: end the trap of `task` with `signum`.
pub(crate) fn resume(task: u64, signum: u32) {
    with_group(task, |t, _, wakes| {
        t.exit_code.store(signum as i32, Ordering::Release);
        t.update_jobctl(TRACED, 0);
        wakes.threads.push(task);
    });
}

/// `ptrace_freeze_traced`: keep `task` in its trap until [`unfreeze`]. False if it
/// is in none that the tracer can look at.
pub(crate) fn freeze(task: u64) -> bool {
    with_group(task, |t, _, _| {
        if !t.has_jobctl(TRACED) || t.has_jobctl(LISTENING) || task_fatal_signal_pending(task) {
            return false;
        }
        t.update_jobctl(0, FROZEN);
        true
    })
    .unwrap_or(false)
}

/// `ptrace_unfreeze_traced`.
pub(crate) fn unfreeze(task: u64) {
    if flags(task) & FROZEN == 0 {
        return;
    }
    with_group(task, |t, _, wakes| {
        t.update_jobctl(FROZEN, 0);
        if task_fatal_signal_pending(task) && t.has_jobctl(TRACED) {
            t.update_jobctl(TRACED, 0);
            wakes.threads.push(task);
        }
    });
}

/// `ptrace_link` and `ptrace_set_stopped`: `task` has a tracer now. A thread that
/// is stopped traps. True if it was: then the tracer waits until it has, when
/// [`TRAPPING`] is gone. Under the ptrace registry, as [`enter_trap`].
pub(crate) fn attach(task: u64, seized: bool) -> (bool, Wakes) {
    with_group_deferred(task, |t, _, wakes| {
        t.update_jobctl(0, if seized { PTRACED | SEIZED } else { PTRACED });
        let fatal = task_fatal_signal_pending(task);
        if !t.has_jobctl(STOPPED) || !t.set_jobctl_pending(fatal, TRAP_STOP | TRAPPING) {
            return false;
        }
        t.update_jobctl(STOPPED, 0);
        wakes.threads.push(task);
        true
    })
    .unwrap_or_default()
}

/// `__ptrace_unlink`: `task` has no tracer any more. It leaves a trap, and stops
/// if its process is stopped or about to. `signum` is what it resumes with
/// (PTRACE_DETACH); without one, as when the tracer exits, it goes on with what
/// it trapped for. Under the ptrace registry, as [`enter_trap`].
pub(crate) fn detach(task: u64, signum: Option<u32>) -> Wakes {
    with_group_deferred(task, |t, group, wakes| {
        if let Some(signum) = signum {
            t.exit_code.store(signum as i32, Ordering::Release);
        }
        // Nobody waits for the trap any more.
        let _ = t.clear_jobctl_pending(TRAP_MASK);
        let _ = t.clear_trapping();
        t.update_jobctl(PTRACED | SEIZED, 0);
        if !t.has_jobctl(EXITING) && (group.stopped || group.count != 0) {
            t.update_jobctl(0, STOP_PENDING);
            t.uctx.sigpending.store(true, Ordering::Release);
        }
        if t.has_jobctl(STOP_PENDING | TRACED) {
            t.update_jobctl(TRACED, 0);
            wakes.threads.push(task);
        }
    })
    .map(|((), wakes)| wakes)
    .unwrap_or_default()
}

/// `ptrace_init_task`: the new thread `child` starts out traced. A thread of
/// PTRACE_SEIZE traps before it runs. For the other kind the caller makes a
/// SIGSTOP pending.
pub(crate) fn attach_new(child: u64, seized: bool) {
    with_group(child, |t, _, _| {
        if seized {
            t.update_jobctl(0, PTRACED | SEIZED);
            t.set_jobctl_pending(false, TRAP_STOP);
        } else {
            t.update_jobctl(0, PTRACED);
        }
    });
}

/// PTRACE_INTERRUPT: `task` traps wherever it is, and once more if it is in a
/// trap that the tracer listens to.
pub(crate) fn interrupt(task: u64) {
    with_group(task, |t, _, wakes| {
        if !t.set_jobctl_pending(task_fatal_signal_pending(task), TRAP_STOP) {
            return;
        }
        if t.has_jobctl(LISTENING) {
            t.update_jobctl(TRACED, 0);
        }
        wakes.threads.push(task);
    });
}

/// PTRACE_LISTEN, for a thread that is in a trap of PTRACE_EVENT_STOP. If
/// something happened to the stop meanwhile, it traps again at once.
pub(crate) fn listen(task: u64) {
    with_group(task, |t, _, wakes| {
        t.update_jobctl(0, LISTENING);
        if t.has_jobctl(TRAP_NOTIFY) {
            t.update_jobctl(TRACED, 0);
            wakes.threads.push(task);
        }
    });
}

/// Test fixture: `task` is an ordinary running thread, and its process has not
/// been stopped.
#[doc(hidden)]
pub(crate) fn __test_reset(task: u64) {
    with_group(task, |t, group, _| {
        *group = GroupStop::default();
        t.jobctl.store(0, Ordering::Release);
        t.exit_code.store(0, Ordering::Release);
    });
}

/// Test fixture: set and clear bits of `task`'s word as a stop would.
#[doc(hidden)]
pub(crate) fn __test_update(task: u64, clear: u32, set: u32) {
    with_group(task, |t, _, _| t.update_jobctl(clear, set));
}

/// Test fixture: the process of `task` is stopped by `signum`, or is not.
#[doc(hidden)]
pub(crate) fn __test_set_group(task: u64, group: GroupStop) {
    with_group(task, |_, g, _| *g = group);
}
