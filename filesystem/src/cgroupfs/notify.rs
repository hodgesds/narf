// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): include/linux/cgroup-defs.h (`struct cgroup_file`),
// kernel/cgroup/cgroup.c (`cgroup_file_notify`, `CGROUP_FILE_NOTIFY_MIN_INTV`).

//! Whoever watches a file such as `cgroup.events` or `pids.events` is told that it
//! changed, by POLLPRI and by inotify, but not more than 100 times per second for each
//! file. What changes sooner after they were told is told once that time is over, all at
//! once: they read the file then, and find the last state.

use alloc::sync::Weak;

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;
use narf_scheduler::workqueue::{self, DelayedWork, WorkFn, WorkRef};

use super::Cgroup;
use crate::{POLL_ERR, POLL_IN, POLL_PRI};

/// `CGROUP_FILE_NOTIFY_MIN_INTV`.
const MIN_INTERVAL_NS: u64 = 10_000_000;

/// `struct cgroup_file`.
#[derive(Debug, Default)]
pub(super) struct EventFile {
    /// How often the watchers were told (`kernfs_open_node::event`).
    pub(super) generation: u64,
    /// When they were told last, if ever (`notified_at`).
    told_ns: Option<u64>,
    /// They are told again when that is long enough ago (`notify_timer` is pending).
    is_late: bool,
}

/// What is to be done about a change.
enum Turn {
    Now,
    /// It is to be told at this time.
    At(u64),
    /// That has been seen to.
    Waits,
}

impl EventFile {
    fn turn(&mut self, now_ns: u64) -> Turn {
        let due_ns = self.told_ns.map(|told_ns| told_ns + MIN_INTERVAL_NS);
        match due_ns {
            Some(due_ns) if now_ns < due_ns => {
                if core::mem::replace(&mut self.is_late, true) {
                    Turn::Waits
                } else {
                    Turn::At(due_ns)
                }
            }
            _ => {
                self.told_ns = Some(now_ns);
                self.generation += 1;
                Turn::Now
            }
        }
    }
}

/// A file that changed soon after its watchers were told.
struct Late {
    cgroup: Weak<Cgroup>,
    name: &'static str,
    due_ns: u64,
}

struct Queue {
    files: TcbVec<Late>,
    /// When [`WORK`] is to run.
    next_ns: Option<u64>,
}

static QUEUE: IrqSafeSpinLock<Queue> = IrqSafeSpinLock::new(Queue {
    files: TcbVec::new(),
    next_ns: None,
});

/// The `notify_timer` of all files.
static WORK: DelayedWork = DelayedWork::new(WorkFn::Sync(work), false);

fn work(_: WorkRef) {
    tell_the_late();
}

fn now_ns() -> u64 {
    narf_time::monotonic_ns()
}

fn wait_for_turn(late: Late) {
    let due_ns = late.due_ns;
    let is_next = {
        let mut queue = QUEUE.lock();
        queue.files.push(late);
        // It may be past already and nothing have run, as in a test that dropped the
        // workers.
        let now_ns = now_ns();
        let is_next = (queue.next_ns).is_none_or(|next_ns| due_ns < next_ns || next_ns < now_ns);
        if is_next {
            queue.next_ns = Some(due_ns);
        }
        is_next
    };
    if is_next {
        let delay = narf_time::timer::ns_to_jiffies(due_ns.saturating_sub(now_ns()));
        // SAFETY: the delayed work is a static.
        unsafe { workqueue::mod_delayed_work(workqueue::system_wq(), &WORK, delay) };
    }
}

/// Tell of what is due by now, and wait for the rest.
pub(super) fn tell_the_late() {
    let mut files = {
        let mut queue = QUEUE.lock();
        queue.next_ns = None;
        core::mem::take(&mut queue.files)
    };
    let now_ns = now_ns();
    for late in files.drain(..) {
        if late.due_ns > now_ns {
            wait_for_turn(late);
        } else if let Some(cgroup) = late.cgroup.upgrade() {
            if let Some(file) = cgroup.event_files.lock().get_mut(late.name) {
                file.is_late = false;
            }
            cgroup.notify_file(late.name);
        }
    }
}

impl Cgroup {
    /// `cgroup_file_notify`: the kernel changed what the file `name` of this cgroup says.
    /// Nobody is told of a cgroup that was removed (`cgroup_rm_file`).
    pub(super) fn notify_file(&self, name: &'static str) {
        if !self.is_online() {
            return;
        }
        let turn = {
            let mut files = self.event_files.lock();
            files.get_or_insert_default(name).turn(now_ns())
        };
        match turn {
            // The pollers compare the generation, which has moved.
            Turn::Now => {
                self.events_wait.wake(POLL_IN | POLL_PRI | POLL_ERR);
                self.file_changed(name);
            }
            Turn::At(due_ns) => wait_for_turn(Late {
                cgroup: self.me.clone(),
                name,
                due_ns,
            }),
            Turn::Waits => {}
        }
    }
}
