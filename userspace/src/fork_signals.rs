// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references: include/linux/sched/signal.h (`multiprocess_signals`),
// kernel/fork.c (`copy_process`), kernel/signal.c (`__send_signal_locked`,
// `__kill_pgrp_info`).

//! A signal to several processes that meets a `fork`.
//!
//! "Collect up signals sent to multiple processes that happen during the fork
//! and delay them so that they appear to happen after the fork": the child gets
//! what its process group, or everybody, was sent while it was made.
//!
//! On Linux `tasklist_lock` lets no child appear while a signal goes round. Here
//! the sender only takes its list of targets under the lock, and sends without
//! it. So a fork that ends in the meantime stays on record for as long as a
//! sender that took its list before is on its way, and the sender goes on to the
//! child.

use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::{TcbChunks, TcbSet};

use crate::handlers::sig_bit;

const SIGCONT: u32 = 18;

/// `SIG_KERNEL_STOP_MASK`: SIGSTOP, SIGTSTP, SIGTTIN and SIGTTOU.
fn stop_mask() -> u64 {
    sig_bit(19) | sig_bit(20) | sig_bit(21) | sig_bit(22)
}

struct Row {
    id: u64,
    /// The process that forks, by its leader's task id.
    process: u64,
    /// The task of the child, once it has one.
    child: Option<u64>,
    /// When the child joined its process group, by [`Forks::clock`].
    joined: Option<u64>,
    /// `multiprocess_signals::signal`.
    delayed: u64,
}

struct Forks {
    /// Orders the joins and the lists of the senders.
    clock: u64,
    rows: TcbChunks<Row>,
    /// When each sender on its way took its list.
    senders: TcbChunks<u64>,
}

static FORKS: IrqSafeSpinLock<Forks> = IrqSafeSpinLock::new(Forks {
    clock: 0,
    rows: TcbChunks::new(),
    senders: TcbChunks::new(),
});

impl Forks {
    fn tick(&mut self) -> u64 {
        self.clock += 1;
        self.clock
    }

    /// Drop the ended forks that no sender can have missed.
    fn prune(&mut self) {
        let oldest = self.senders.iter().min().copied();
        self.rows.retain(|row| {
            row.joined
                .is_none_or(|at| oldest.is_some_and(|since| since < at))
        });
    }
}

/// A process is being made (`delayed` on `signal->multiprocess`). Threads need
/// none of this: they share the signals of their process.
pub(crate) struct ForkSignals {
    id: u64,
}

impl ForkSignals {
    /// `process` begins to fork.
    pub(crate) fn begin(process: u64) -> Self {
        let mut forks = FORKS.lock();
        let id = forks.tick();
        forks.rows.push(Row {
            id,
            process,
            child: None,
            joined: None,
            delayed: 0,
        });
        Self { id }
    }

    /// The child is the task `child`, which can be found from now on but takes
    /// no part in signals to everybody before it [joins](Self::join).
    pub(crate) fn child_is(&self, child: u64) {
        let mut forks = FORKS.lock();
        if let Some(row) = forks.rows.iter_mut().find(|row| row.id == self.id) {
            row.child = Some(child);
        }
    }

    /// `enter` puts the child into its process group, and `raise` sends it each
    /// signal that came during the fork. A sender finds either this fork or the
    /// child, and what it sends later arrives later.
    pub(crate) fn join(self, enter: impl FnOnce(), raise: impl Fn(u32)) {
        let mut forks = FORKS.lock();
        enter();
        let now = forks.tick();
        let Some(row) = forks.rows.iter_mut().find(|row| row.id == self.id) else {
            return;
        };
        row.joined = Some(now);
        let delayed = row.delayed;
        forks.prune();
        for signum in (1..=64).filter(|&signum| delayed & sig_bit(signum) != 0) {
            raise(signum);
        }
        drop(forks);
    }
}

impl Drop for ForkSignals {
    /// The fork failed, or its child has joined and is on its own.
    fn drop(&mut self) {
        FORKS
            .lock()
            .rows
            .retain(|row| row.id != self.id || row.joined.is_some());
    }
}

/// A signal on its way to several processes.
pub(crate) struct GroupSend {
    since: u64,
}

impl GroupSend {
    /// Take the list of targets. `targets` is told which tasks are children that
    /// have not joined yet, to leave them out: they get the signal through who
    /// makes them.
    pub(crate) fn begin<T>(targets: impl FnOnce(&dyn Fn(u64) -> bool) -> T) -> (Self, T) {
        let mut forks = FORKS.lock();
        let since = forks.tick();
        forks.senders.push(since);
        let joining = forks.rows.iter().filter(|row| row.joined.is_none());
        let made: TcbSet<u64> = joining.filter_map(|row| row.child).collect();
        let targets = targets(&|task| made.contains(&task));
        (Self { since }, targets)
    }

    /// `signum` was sent to `process`. A child that it is making gets it when it
    /// joins ("Let multiprocess signals appear after on-going forks"). Those that
    /// joined after the list was taken are returned, for the caller to go on to.
    pub(crate) fn sent(&self, process: u64, signum: u32) -> Vec<u64> {
        let mut missed = Vec::new();
        if signum == 0 {
            return missed;
        }
        let mut forks = FORKS.lock();
        for row in forks.rows.iter_mut().filter(|row| row.process == process) {
            match (row.joined, row.child) {
                (None, _) => {
                    // "Can't queue both a stop and a continue signal".
                    if signum == SIGCONT {
                        row.delayed &= !stop_mask();
                    } else if stop_mask() & sig_bit(signum) != 0 {
                        row.delayed &= !sig_bit(SIGCONT);
                    }
                    row.delayed |= sig_bit(signum);
                }
                (Some(at), Some(child)) if at > self.since => missed.push(child),
                _ => {}
            }
        }
        missed
    }
}

impl Drop for GroupSend {
    fn drop(&mut self) {
        let mut forks = FORKS.lock();
        if let Some(at) = forks.senders.iter().position(|&s| s == self.since) {
            forks.senders.swap_remove(at);
        }
        forks.prune();
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use core::cell::RefCell;
    use narf_kernel_test::{kernel_test_in, TestResult};

    const PARENT: u64 = 0xF05_1000;
    const CHILD: u64 = 0xF05_1001;
    const SIGTERM: u32 = 15;
    const SIGSTOP: u32 = 19;

    fn joined(fork: ForkSignals) -> Vec<u32> {
        let raised = RefCell::new(Vec::new());
        fork.child_is(CHILD);
        fork.join(|| {}, |signum| raised.borrow_mut().push(signum));
        raised.into_inner()
    }

    fn rows() -> usize {
        let forks = FORKS.lock();
        forks.rows.iter().filter(|r| r.process == PARENT).count()
    }

    /// The child gets what went to its maker's group while it was made, once,
    /// and nothing from before or after.
    fn smoke_fork_signals_reach_the_child() -> TestResult {
        let (before, ()) = GroupSend::begin(|_| ());
        let none = before.sent(PARENT, SIGTERM);
        drop(before);
        let fork = ForkSignals::begin(PARENT);
        let (during, ()) = GroupSend::begin(|_| ());
        let early = during.sent(PARENT, SIGTERM);
        let null = during.sent(PARENT, 0);
        let other = during.sent(PARENT + 1, 10);
        let got = joined(fork);
        drop(during);
        let (after, ()) = GroupSend::begin(|_| ());
        let late = after.sent(PARENT, SIGTERM);
        drop(after);
        if [none, early, null, other, late]
            .iter()
            .any(|v| !v.is_empty())
        {
            return TestResult::Fail("a sender was sent on to a child that has its signal");
        }
        if got != [SIGTERM] {
            return TestResult::Fail("the child did not get the signal of its fork");
        }
        if rows() != 0 {
            return TestResult::Fail("a fork that ended is still on record");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/process", smoke_fork_signals_reach_the_child);

    /// A sender that took its list before the child joined, and comes to the
    /// parent after that, goes on to the child. One that took it later has the
    /// child on the list.
    fn smoke_fork_signals_follow_a_child_that_joined() -> TestResult {
        let fork = ForkSignals::begin(PARENT);
        fork.child_is(CHILD);
        let (early, made) = GroupSend::begin(|made| made(CHILD));
        let got = joined(fork);
        let (late, still) = GroupSend::begin(|made| made(CHILD));
        let on = early.sent(PARENT, SIGTERM);
        let not = late.sent(PARENT, SIGTERM);
        drop(early);
        let gone = rows() == 0;
        drop(late);
        if !made || still {
            return TestResult::Fail("a child was listed before it joined, or not after");
        }
        if !got.is_empty() || on != [CHILD] || !not.is_empty() {
            return TestResult::Fail("a child was missed, or got a signal twice");
        }
        if !gone {
            return TestResult::Fail("a fork that ended is still on record");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/process",
        smoke_fork_signals_follow_a_child_that_joined
    );

    /// "Can't queue both a stop and a continue signal", and a fork that fails
    /// leaves nothing behind.
    fn smoke_fork_signals_stop_and_continue() -> TestResult {
        for (first, then) in [(SIGSTOP, SIGCONT), (SIGCONT, SIGSTOP)] {
            let fork = ForkSignals::begin(PARENT);
            let failed = ForkSignals::begin(PARENT);
            let (send, ()) = GroupSend::begin(|_| ());
            for signum in [first, SIGTERM, then] {
                let _ = send.sent(PARENT, signum);
            }
            drop(failed);
            let mut got = joined(fork);
            drop(send);
            got.sort_unstable();
            if got != [SIGTERM, then] {
                return TestResult::Fail("the last of a stop and a continue does not win");
            }
            if rows() != 0 {
                return TestResult::Fail("a fork that failed is still on record");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/process", smoke_fork_signals_stop_and_continue);
}
