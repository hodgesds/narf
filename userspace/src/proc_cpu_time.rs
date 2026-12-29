// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a process has used: Linux `signal_struct::{utime, nvcsw, min_flt, ..,
//! cutime, cnvcsw, cmin_flt, ..}` and the thread-group sums built from them.
//! Its I/O is in `io_accounting`.
//!
//! Each thread's own `utime`/`stime` is the scheduler's exact per-task
//! accounting ([`narf_scheduler::TaskCputime`], `kernel/sched/cputime.c`
//! vtime), which counts its switches and faults too. A [`ProcessCputime`] is
//! shared by every thread of a thread group (inherited across `CLONE_THREAD`,
//! fresh for `fork`), as `signal_struct` is, and holds:
//!
//! * the live members, summed on read (`thread_group_cputime`);
//! * the usage of members that have been released (`__exit_signal` folds an
//!   exiting thread into `sig->utime` and the rest);
//! * the usage of reaped children, including what they had collected from
//!   their own reaped children (`wait_task_zombie` folds
//!   `tgutime + sig->cutime` into the parent's `cutime`, likewise the rest);
//! * the peak memory of the address spaces it had before (`sig->maxrss`), and
//!   of its reaped children.
//!
//! Membership changes and reads take the group's lock, so a thread being
//! released is counted exactly once: in the live sum before, in the dead
//! total after.

#[cfg(any(test, feature = "kernel-test"))]
use alloc::sync::Arc;

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::TcbChunks;
use narf_scheduler::{TaskCputime, TaskTimes};

use crate::cpu_timer::CpuTimers;

/// One thread group's CPU-time state (`signal_struct`'s cputime fields).
#[derive(Debug)]
pub(crate) struct ProcessCputime {
    inner: IrqSafeSpinLock<Inner>,
    /// POSIX timers on the process's CPU clocks
    /// (`signal_struct::posix_cputimers`).
    pub(crate) timers: CpuTimers,
}

impl Default for ProcessCputime {
    fn default() -> Self {
        Self {
            inner: IrqSafeSpinLock::new(Inner::default()),
            timers: CpuTimers::default(),
        }
    }
}

/// What threads and processes use, and adds up.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Usage {
    pub(crate) times: TaskTimes,
    pub(crate) voluntary_switches: u64,
    pub(crate) involuntary_switches: u64,
    pub(crate) minor_faults: u64,
    pub(crate) major_faults: u64,
}

impl Usage {
    /// `accumulate_thread_rusage`.
    pub(crate) fn of_thread(thread: &TaskCputime) -> Self {
        let (voluntary_switches, involuntary_switches) = thread.switches();
        let (minor_faults, major_faults) = thread.faults();
        Self {
            times: thread.sample(),
            voluntary_switches,
            involuntary_switches,
            minor_faults,
            major_faults,
        }
    }

    fn plus(self, other: Self) -> Self {
        Self {
            times: add(self.times, other.times),
            voluntary_switches: self.voluntary_switches + other.voluntary_switches,
            involuntary_switches: self.involuntary_switches + other.involuntary_switches,
            minor_faults: self.minor_faults + other.minor_faults,
            major_faults: self.major_faults + other.major_faults,
        }
    }
}

#[derive(Debug, Default)]
struct Inner {
    members: TcbChunks<narf_lib::tcb_arena::TcbArc<TaskCputime>>,
    dead: Usage,
    children: Usage,
    /// `sig->maxrss` and `sig->cmaxrss`, in pages.
    peak_pages: u64,
    children_peak_pages: u64,
}

fn add(a: TaskTimes, b: TaskTimes) -> TaskTimes {
    TaskTimes {
        utime_ns: a.utime_ns.saturating_add(b.utime_ns),
        stime_ns: a.stime_ns.saturating_add(b.stime_ns),
    }
}

impl Inner {
    fn group(&self) -> TaskTimes {
        self.members
            .iter()
            .fold(self.dead.times, |sum, member| add(sum, member.sample()))
    }

    fn group_usage(&self) -> Usage {
        self.members
            .iter()
            .fold(self.dead, |sum, member| sum.plus(Usage::of_thread(member)))
    }
}

impl ProcessCputime {
    /// A thread joined the group (fork leader or `CLONE_THREAD` sibling).
    pub(crate) fn join(&self, thread: &narf_lib::tcb_arena::TcbArc<TaskCputime>) {
        let mut inner = self.inner.lock();
        if !inner
            .members
            .iter()
            .any(|m| narf_lib::tcb_arena::TcbArc::ptr_eq(m, thread))
        {
            inner.members.push(thread.clone());
        }
    }

    /// A thread left the group (released): its usage moves to the dead
    /// total under the same lock that readers take. No timer waits for the
    /// clocks after the last one (`posix_cpu_timers_exit_group`).
    pub(crate) fn leave(&self, thread: &narf_lib::tcb_arena::TcbArc<TaskCputime>) {
        let last = {
            let mut inner = self.inner.lock();
            if let Some(index) = inner
                .members
                .iter()
                .position(|m| narf_lib::tcb_arena::TcbArc::ptr_eq(m, thread))
            {
                let gone = inner.members.swap_remove(index);
                inner.dead = inner.dead.plus(Usage::of_thread(&gone));
            }
            inner.members.is_empty()
        };
        if last {
            self.timers.close();
        }
    }

    /// `thread_group_cputime`: every member, live or released.
    pub(crate) fn group(&self) -> TaskTimes {
        self.inner.lock().group()
    }

    /// [`Self::group`] for interrupt context: `None` on lock contention.
    pub(crate) fn group_try(&self) -> Option<TaskTimes> {
        self.inner.try_lock().map(|inner| inner.group())
    }

    /// `sig->cutime`/`sig->cstime`: reaped children and their descendants.
    pub(crate) fn children(&self) -> TaskTimes {
        self.inner.lock().children.times
    }

    /// `RUSAGE_SELF`, and the peak of the address spaces before this one.
    pub(crate) fn group_usage(&self) -> (Usage, u64) {
        let inner = self.inner.lock();
        (inner.group_usage(), inner.peak_pages)
    }

    /// `RUSAGE_CHILDREN`, and the highest peak among the children.
    pub(crate) fn children_usage(&self) -> (Usage, u64) {
        let inner = self.inner.lock();
        (inner.children, inner.children_peak_pages)
    }

    /// `RUSAGE_BOTH`: the group plus its reaped children, as `wait4` reports
    /// a reaped child and as the parent's children total absorbs it.
    pub(crate) fn both_usage(&self) -> (Usage, u64) {
        let inner = self.inner.lock();
        (
            inner.group_usage().plus(inner.children),
            inner.peak_pages.max(inner.children_peak_pages),
        )
    }

    /// Fold a reaped child's `RUSAGE_BOTH` into this group's children.
    pub(crate) fn add_children(&self, (usage, peak_pages): (Usage, u64)) {
        let mut inner = self.inner.lock();
        inner.children = inner.children.plus(usage);
        inner.children_peak_pages = inner.children_peak_pages.max(peak_pages);
    }

    /// `setmax_mm_hiwater_rss(&sig->maxrss, mm)`: the process gives up an
    /// address space, by `execve` or as it ends.
    pub(crate) fn leave_address_space(&self, peak_pages: u64) {
        let mut inner = self.inner.lock();
        inner.peak_pages = inner.peak_pages.max(peak_pages);
    }

    /// Test hook: forget the reaped-children total.
    #[doc(hidden)]
    pub(crate) fn __test_reset_children(&self) {
        let mut inner = self.inner.lock();
        inner.children = Usage::default();
        inner.children_peak_pages = 0;
    }
}

#[cfg(any(test, feature = "kernel-test"))]
fn group_accounting_is_exact() -> bool {
    let group = Arc::new(ProcessCputime::default());
    let leader = narf_lib::tcb_arena::TcbArc::new(TaskCputime::new());
    let sibling = narf_lib::tcb_arena::TcbArc::new(TaskCputime::new());
    group.join(&leader);
    group.join(&sibling);
    group.join(&sibling);
    leader.__test_charge(30, 10);
    sibling.__test_charge(5, 7);
    let live = group.group();
    if live
        != (TaskTimes {
            utime_ns: 35,
            stime_ns: 17,
        })
    {
        return false;
    }
    sibling.count_faults(false, 3);
    leader.count_faults(true, 2);
    let used = group.group_usage().0;
    // A released thread keeps counting, exactly once.
    group.leave(&sibling);
    group.leave(&sibling);
    sibling.__test_charge(1_000, 1_000);
    sibling.count_faults(true, 1_000);
    if group.group() != live || group.group_usage() != (used, 0) {
        return false;
    }
    // Children fold into `both` but never into the group itself. Their peaks
    // do not add up.
    let child = |peak| {
        let usage = Usage {
            times: TaskTimes {
                utime_ns: 50,
                stime_ns: 100,
            },
            voluntary_switches: 1,
            involuntary_switches: 2,
            minor_faults: 5,
            major_faults: 6,
        };
        (usage, peak)
    };
    group.leave_address_space(7);
    group.add_children(child(30));
    group.add_children(child(20));
    let children = Usage {
        times: TaskTimes {
            utime_ns: 100,
            stime_ns: 200,
        },
        voluntary_switches: 2,
        involuntary_switches: 4,
        minor_faults: 10,
        major_faults: 12,
    };
    let both = Usage {
        times: TaskTimes {
            utime_ns: 135,
            stime_ns: 217,
        },
        minor_faults: 13,
        major_faults: 14,
        ..children
    };
    group.group() == live
        && group.group_usage() == (used, 7)
        && group.children() == children.times
        && group.children_usage() == (children, 30)
        && group.both_usage() == (both, 30)
}

#[cfg(test)]
#[test]
fn group_accounting_counts_members_dead_and_children_once() {
    assert!(group_accounting_is_exact());
}

#[cfg(feature = "kernel-test")]
fn smoke_process_cputime_group_accounting() -> narf_kernel_test::TestResult {
    if group_accounting_is_exact() {
        narf_kernel_test::TestResult::Pass
    } else {
        narf_kernel_test::TestResult::Fail("thread-group CPU time lost or double-counted a thread")
    }
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!(
    "syscall_abi/proc_snapshot",
    smoke_process_cputime_group_accounting
);
