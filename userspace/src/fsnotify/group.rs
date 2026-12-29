// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: fs/notify/group.c, fs/notify/notification.c.

//! Groups: who is told, and the queue of events that waits for it to read.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::readiness::WaitQueue;
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::KernelCharge;

use super::mark::{self, Mark};
use super::object::Object;
use super::{fanotify, inotify};

/// `enum fsnotify_group_prio`: who is told first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Priority {
    Normal,
    Content,
    PreContent,
}

/// What kind of group it is, and what that kind keeps.
pub(crate) enum Kind {
    Inotify(inotify::Instance),
    Fanotify(fanotify::Listener),
}

/// `struct fsnotify_group`.
pub(crate) struct Group {
    id: u64,
    pub(crate) priority: Priority,
    pub(crate) kind: Kind,
    /// `group->notification_waitq`: who polls or waits to read registers here and
    /// then looks at the queue. Everything that is queued wakes it.
    pub(crate) wait: WaitQueue,
    /// `group->marks_list`, by what each is on.
    pub(crate) marks: IrqSafeSpinLock<BTreeMap<Object, Arc<Mark>>>,
    /// `group->mark_mutex`: held to look for a mark and add or change it.
    pub(crate) changing: narf_lib::mutex::Mutex<()>,
}

impl Group {
    /// The charge for a new one, which goes with its queue. `None`: the memory cgroup of the
    /// current task has no room for it.
    pub(crate) fn memory() -> Option<KernelCharge> {
        KernelCharge::current(size_of::<Self>() as u64)
    }

    pub(crate) fn new(priority: Priority, kind: Kind) -> Arc<Self> {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        Arc::new(Self {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            priority,
            kind,
            wait: WaitQueue::new(),
            marks: IrqSafeSpinLock::new(BTreeMap::new()),
            changing: narf_lib::mutex::Mutex::new(()),
        })
    }

    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    /// `fsnotify_compare_groups`: the higher priority first.
    pub(crate) fn order(&self) -> (core::cmp::Reverse<Priority>, u64) {
        (core::cmp::Reverse(self.priority), self.id)
    }

    pub(crate) fn mark_on(&self, object: &Object) -> Option<Arc<Mark>> {
        self.marks.lock().get(object).cloned()
    }

    /// All marks, in the order of what they are on.
    pub(crate) fn all_marks(&self) -> Vec<Arc<Mark>> {
        narf_lib::sync::snapshot_pre_reserved(
            || self.marks.lock(),
            |marks| marks.len(),
            |marks, all| all.extend(marks.values().cloned()),
        )
    }

    /// `ops->freeing_mark`: `mark` has just ended.
    pub(crate) fn freeing(&self, mark: &Mark) {
        match &self.kind {
            Kind::Inotify(instance) => {
                if instance.freeing(mark) {
                    self.wake();
                }
            }
            Kind::Fanotify(_) => {}
        }
    }

    /// Something was queued.
    pub(crate) fn wake(&self) {
        self.wait.wake(narf_filesystem::POLL_IN);
    }

    /// `fsnotify_destroy_group`: the last descriptor is closed.
    pub(crate) fn close(&self) {
        match &self.kind {
            Kind::Inotify(instance) => drop(instance.queue.close()),
            Kind::Fanotify(listener) => listener.close(),
        }
        for mark in self.all_marks() {
            mark::destroy(&mark);
        }
    }
}

/// What a [`Queue`] holds.
pub(crate) trait Queued: Sized {
    /// `group->overflow_event`. Allocates nothing.
    fn overflow() -> Self;
    fn is_overflow(&self) -> bool;
    /// The bytes that it takes.
    fn bytes(&self) -> usize;
    /// Have `memory`, which is charged for it, as long as it is there.
    fn hold(&mut self, memory: KernelCharge);
    /// Let an event that waits say what `self` says as well, if one can.
    fn merge_into(&self, queue: &mut VecDeque<Self>) -> bool;
}

/// What became of an event that was put in a [`Queue`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Put {
    Queued,
    Merged,
    /// The queue is full and says so from now on.
    Overflowed,
    /// The queue is full and has said so already, or it is closed.
    Lost,
}

struct Waiting<E> {
    events: VecDeque<E>,
    /// The overflow event is among them.
    overflowed: bool,
    closed: bool,
}

/// The events of a group that nobody has read yet.
pub(crate) struct Queue<E> {
    waiting: IrqSafeSpinLock<Waiting<E>>,
    /// The charge of the group. The cgroup that has it pays for the events too
    /// (`group->memcg`), whoever causes them.
    memory: KernelCharge,
    /// `group->max_events`.
    max: usize,
}

impl<E: Queued> Queue<E> {
    pub(crate) fn new(max: usize, memory: KernelCharge) -> Self {
        Self {
            memory,
            waiting: IrqSafeSpinLock::new(Waiting {
                events: VecDeque::new(),
                overflowed: false,
                closed: false,
            }),
            max,
        }
    }

    /// `fsnotify_insert_event`. Whoever puts anything but [`Put::Merged`] or
    /// [`Put::Lost`] wakes the readers. Memory is taken and given back outside the
    /// lock. An event that the cgroup of the group has no room for is lost like one that
    /// finds the queue full, unless that has no limit.
    pub(crate) fn put(&self, mut event: E) -> Put {
        let bytes = event.bytes() as u64;
        let memory = if self.max == usize::MAX {
            Some(self.memory.more_anyway(bytes))
        } else {
            self.memory.more(bytes)
        };
        let has_room = memory.is_some();
        event.hold(memory.unwrap_or_default());
        loop {
            let mut waiting = self.waiting.lock();
            if waiting.closed {
                return Put::Lost;
            }
            let is_full = !has_room || waiting.events.len() >= self.max;
            if is_full && waiting.overflowed {
                return Put::Lost;
            }
            if !is_full && event.merge_into(&mut waiting.events) {
                return Put::Merged;
            }
            let room = waiting.events.capacity();
            if waiting.events.len() == room {
                drop(waiting);
                self.make_room(room);
                continue;
            }
            if !is_full {
                waiting.events.push_back(event);
                return Put::Queued;
            }
            waiting.overflowed = true;
            waiting.events.push_back(E::overflow());
            return Put::Overflowed;
        }
    }

    /// Have room for more than the `had` events that there was room for.
    #[cold]
    fn make_room(&self, had: usize) {
        let mut roomy = VecDeque::with_capacity((had * 2).max(8));
        let mut waiting = self.waiting.lock();
        if waiting.events.len() < roomy.capacity() && waiting.events.capacity() < roomy.capacity() {
            roomy.append(&mut waiting.events);
            core::mem::swap(&mut waiting.events, &mut roomy);
        }
        drop(waiting);
        drop(roomy);
    }

    /// Take the event that waits longest, unless `check` refuses it.
    pub(crate) fn take<R>(&self, check: impl FnOnce(&E) -> Result<(), R>) -> Result<Option<E>, R> {
        let mut waiting = self.waiting.lock();
        let Some(first) = waiting.events.front() else {
            return Ok(None);
        };
        check(first)?;
        let first = waiting.events.pop_front();
        if first.as_ref().is_some_and(E::is_overflow) {
            waiting.overflowed = false;
        }
        Ok(first)
    }

    /// Take the event that `is_it` says yes to.
    pub(crate) fn take_one(&self, is_it: impl Fn(&E) -> bool) -> Option<E> {
        let mut waiting = self.waiting.lock();
        let at = waiting.events.iter().position(is_it)?;
        waiting.events.remove(at)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.waiting.lock().events.is_empty()
    }

    /// The sum of what `size` says of each event.
    pub(crate) fn total(&self, size: impl Fn(&E) -> usize) -> usize {
        let waiting = self.waiting.lock();
        waiting
            .events
            .iter()
            .fold(0, |total, event| total.saturating_add(size(event)))
    }

    /// `fsnotify_group_stop_queueing`: take no more. What nobody has read.
    pub(crate) fn close(&self) -> VecDeque<E> {
        let mut waiting = self.waiting.lock();
        waiting.closed = true;
        core::mem::take(&mut waiting.events)
    }
}
