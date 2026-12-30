// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The events of each CPU and of each task, as the scheduler's hooks, the
//! multiplexing timer and the software events walk them.
//!
//! Linux finds them in the CPU's `cpuctx->ctx` and in `task->perf_event_ctxp`,
//! each under its own `ctx->lock`. Here a CPU has one list with one lock, for
//! its own events and those of its cgroups. The tasks share [`TASK_LISTS`] lists
//! by a hash of their id, so that a switch waits only for a CPU that changes or
//! walks the events of a task with the same hash. The registry of all events
//! ([`super::EventRegistry`]) has another lock, which none of this takes.
//!
//! # Rules
//!
//! - The locks go in this order: the registry's, a CPU's list, a task's list,
//!   then those of an event (`group_members`, `sched`, the mmap slot). A walk
//!   has a CPU's and a task's ([`Contexts`]).
//! - An entry holds no reference to its event. The event takes itself out of
//!   every list before any of it goes ([`forget`]), and waits for the lock to do
//!   so. A walk may thus use each event it finds, in an interrupt too, and never
//!   has the last reference to one.
//! - So nothing that may drop an event runs with one of these locks held, and
//!   an NMI only tries them.
//! - A list makes room with its lock free. The timer's interrupt waits for that
//!   lock, maybe on top of a wait for the allocator's.
//!
//! # Linux references (GPL-2.0-or-later)
//!
//! - `kernel/events/core.c`: `struct perf_cpu_context`,
//!   `struct perf_event_context`, `perf_ctx_lock`, `list_add_event`,
//!   `list_del_event`.

use super::*;
use core::ptr::NonNull;
use narf_lib::sync::IrqSafeSpinLockGuard;

/// [`Entry::owner`] in the list of a CPU: its own events.
const OF_CPU: u64 = 0;
/// [`Entry::owner`] in the list of a CPU: the events of cgroups there.
const OF_CGROUPS: u64 = 1;

const TASK_LISTS: usize = 256;

struct Entry<T> {
    /// The task that has the event, or one of the two values above.
    owner: u64,
    id: u64,
    event: NonNull<T>,
}

impl<T> Clone for Entry<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for Entry<T> {}

impl<T> Entry<T> {
    fn event(&self) -> &T {
        // SAFETY: an entry is used only with its list locked, and its event is
        // there for as long as the entry is in the list ([`forget`]).
        unsafe { self.event.as_ref() }
    }
}

/// Events by owner, and those of each in the order of their creation.
struct EventsOf<T> {
    entries: Vec<Entry<T>>,
}

// SAFETY: the pointers stand for shared references, which any CPU may have.
unsafe impl<T: Sync> Send for EventsOf<T> {}

impl<T> EventsOf<T> {
    const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    fn find(&self, owner: u64, id: u64) -> Result<usize, usize> {
        self.entries
            .binary_search_by_key(&(owner, id), |entry| (entry.owner, entry.id))
    }

    fn of(&self, owner: u64) -> impl Iterator<Item = &T> + '_ {
        let first = self.entries.partition_point(|entry| entry.owner < owner);
        self.entries[first..]
            .iter()
            .take_while(move |entry| entry.owner == owner)
            .map(Entry::event)
    }

    /// Put `entry` in, with the space of `room` if there is none left. False if
    /// there is neither.
    fn insert_at(&mut self, at: usize, entry: Entry<T>, room: &mut Vec<Entry<T>>) -> bool {
        let len = self.entries.len();
        if len == self.entries.capacity() {
            if room.capacity() <= len {
                return false;
            }
            room.clear();
            room.extend_from_slice(&self.entries);
            core::mem::swap(room, &mut self.entries);
        }
        self.entries.insert(at, entry);
        true
    }
}

/// A list with its lock, on its own cache lines.
#[repr(align(64))]
struct List<T>(IrqSafeSpinLock<EventsOf<T>>);

impl<T> List<T> {
    // The lists of the CPUs and those of the tasks are two classes of locks: one
    // of each is held at a time (`lock`).
    #[track_caller]
    const fn new() -> Self {
        Self(IrqSafeSpinLock::new(EventsOf::new()))
    }

    /// Whether `owner` did not have the event `id` before.
    fn insert(&self, owner: u64, id: u64, event: NonNull<T>) -> bool {
        let mut room = Vec::new();
        loop {
            let len = {
                let mut list = self.0.lock();
                let Err(at) = list.find(owner, id) else {
                    return false;
                };
                if list.insert_at(at, Entry { owner, id, event }, &mut room) {
                    return true;
                }
                list.entries.len()
            };
            room = Vec::with_capacity((2 * len).max(4));
        }
    }

    /// Take the event `id` from `owner`, and pass it to `taken` if it was there.
    fn remove(&self, owner: u64, id: u64, taken: impl FnOnce(&T)) {
        let mut list = self.0.lock();
        let Ok(at) = list.find(owner, id) else {
            return;
        };
        taken(list.entries.remove(at).event());
        // An empty list keeps no memory.
        let space = if list.entries.is_empty() {
            core::mem::take(&mut list.entries)
        } else {
            Vec::new()
        };
        drop(list);
        drop(space);
    }
}

static CPUS: [List<PerfEventFile>; narf_lib::percpu::MAX_CPUS] =
    [const { List::new() }; narf_lib::percpu::MAX_CPUS];
static TASKS: [List<PerfEventFile>; TASK_LISTS] = [const { List::new() }; TASK_LISTS];

fn list_of_task(task: u64) -> &'static List<PerfEventFile> {
    // As `perf_task_filter_slot`.
    let hash = task.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> (64 - TASK_LISTS.trailing_zeros());
    &TASKS[hash as usize]
}

/// How many entries of the lists name an event.
#[derive(Debug)]
pub(super) struct Entries(AtomicUsize);

impl Entries {
    pub(super) const fn new() -> Self {
        Self(AtomicUsize::new(0))
    }
}

fn add(list: &List<PerfEventFile>, owner: u64, event: &TcbArc<PerfEventFile>) {
    if list.insert(owner, event.id, NonNull::from(&**event)) {
        event.entries.0.fetch_add(1, Ordering::Release);
    }
}

fn take(list: &List<PerfEventFile>, owner: u64, id: u64) {
    list.remove(owner, id, |event| {
        event.entries.0.fetch_sub(1, Ordering::Release);
    });
}

/// `list_add_event` for an event of the CPU `cpu`.
pub(super) fn add_to_cpu(cpu: usize, event: &TcbArc<PerfEventFile>) {
    add(&CPUS[cpu], OF_CPU, event);
}

/// `list_del_event` for the event `id` of the CPU `cpu`.
#[cfg(target_arch = "x86_64")]
pub(super) fn take_from_cpu(cpu: usize, id: u64) {
    take(&CPUS[cpu], OF_CPU, id);
}

/// `list_add_event` for an event of a cgroup on the CPU `cpu`.
pub(super) fn add_to_cgroups(cpu: usize, event: &TcbArc<PerfEventFile>) {
    add(&CPUS[cpu], OF_CGROUPS, event);
}

/// `list_add_event` for an event that tracks `task`.
pub(super) fn add_to_task(task: u64, event: &TcbArc<PerfEventFile>) {
    add(list_of_task(task), task, event);
}

/// `list_del_event` for the event `id` that tracked `task`.
pub(super) fn take_from_task(task: u64, id: u64) {
    take(list_of_task(task), task, id);
}

/// Take `event`, which is going away, out of every list. After this no walk
/// uses it.
pub(super) fn forget(event: &PerfEventFile) {
    if event.entries.0.load(Ordering::Acquire) == 0 {
        return;
    }
    if let Some(list) = usize::try_from(event.target_cpu())
        .ok()
        .and_then(|cpu| CPUS.get(cpu))
    {
        take(list, OF_CPU, event.id);
        take(list, OF_CGROUPS, event.id);
    }
    take_from_task(event.target_task(), event.id);
    let mut index = 0;
    loop {
        // The lock of a list comes before this one.
        let task = event.inherited_tasks.lock().live.get(index).copied();
        let Some(task) = task else {
            break;
        };
        take_from_task(task, event.id);
        index += 1;
    }
    if event.entries.0.load(Ordering::Acquire) == 0 {
        return;
    }
    // It was with a task that it does not track any more. No entry may stay.
    for list in &TASKS {
        loop {
            let owner = (list.0.lock().entries.iter())
                .find(|entry| entry.id == event.id)
                .map(|entry| entry.owner);
            let Some(owner) = owner else {
                break;
            };
            take(list, owner, event.id);
        }
    }
}

/// `perf_ctx_lock`: the events of a CPU and those of a task, locked.
pub(super) struct Contexts {
    // Unlocked in this order, the reverse of the one they were locked in, as the
    // interrupt state of each requires.
    task: Option<(u64, IrqSafeSpinLockGuard<'static, EventsOf<PerfEventFile>>)>,
    cpu: IrqSafeSpinLockGuard<'static, EventsOf<PerfEventFile>>,
}

/// Lock the contexts of `cpu` and, unless it is [`NO_TASK`], of `task`. Not in
/// an NMI.
pub(super) fn lock(cpu: usize, task: u64) -> Contexts {
    let cpu = CPUS[cpu].0.lock();
    let task = (task != NO_TASK).then(|| (task, list_of_task(task).0.lock()));
    Contexts { task, cpu }
}

/// [`lock`], if nothing has one of the two locks. For any context: an NMI may
/// have interrupted who has one, or stay between two others for a moment.
pub(super) fn try_lock(cpu: usize, task: u64) -> Option<Contexts> {
    let cpu = CPUS[cpu].0.try_lock()?;
    let task = if task == NO_TASK {
        None
    } else {
        Some((task, list_of_task(task).0.try_lock()?))
    };
    Some(Contexts { task, cpu })
}

impl Contexts {
    /// The CPU's own events.
    pub(super) fn of_cpu(&self) -> impl Iterator<Item = &PerfEventFile> + '_ {
        self.cpu.of(OF_CPU)
    }

    /// The events of cgroups on the CPU, which its tasks' contexts borrow.
    pub(super) fn of_cgroups(&self) -> impl Iterator<Item = &PerfEventFile> + '_ {
        self.cpu.of(OF_CGROUPS)
    }

    /// The events that track the task.
    pub(super) fn of_task(&self) -> impl Iterator<Item = &PerfEventFile> + '_ {
        self.task.iter().flat_map(|(task, list)| list.of(*task))
    }

    /// The events of one context: the CPU's, or the task's with those of the
    /// cgroups, which it may have borrowed.
    pub(super) fn events(&self, ctx: PassCtx) -> impl Iterator<Item = &PerfEventFile> + '_ {
        let own = matches!(ctx, PassCtx::Cpu).then(|| self.of_cpu());
        let task = matches!(ctx, PassCtx::Task(_)).then(|| self.of_task().chain(self.of_cgroups()));
        own.into_iter().flatten().chain(task.into_iter().flatten())
    }

    /// The events of both contexts.
    pub(super) fn all(&self) -> impl Iterator<Item = &PerfEventFile> + '_ {
        self.of_cpu().chain(self.of_task()).chain(self.of_cgroups())
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Each owner's events are found in the order of their ids, whatever the
    /// order they came in, while the list grows and shrinks.
    fn a_list_keeps_the_events_of_each_owner_in_order() -> TestResult {
        // An event here is its id.
        let events: Vec<u64> = (0..64).collect();
        let list = List::new();
        for step in 0..events.len() {
            // 37 and 64 have no common factor: every index once.
            let event = &events[step * 37 % events.len()];
            if !list.insert(*event % 3, *event, NonNull::from(event)) {
                return TestResult::Fail("a new event was not taken");
            }
        }
        if list.insert(0, 3, NonNull::from(&events[3])) {
            return TestResult::Fail("an event was taken twice");
        }
        for owner in 0..4 {
            let want = (0..64).filter(|id| id % 3 == owner);
            if !list.0.lock().of(owner).copied().eq(want) {
                return TestResult::Fail("wrong events of an owner");
            }
        }
        let mut taken = 0;
        for event in &events {
            // Another owner does not have it.
            list.remove(*event % 3 + 1, *event, |_| taken += 100);
            list.remove(*event % 3, *event, |_| taken += 1);
            list.remove(*event % 3, *event, |_| taken += 100);
        }
        if taken != events.len() {
            return TestResult::Fail("wrong events were taken out");
        }
        if list.0.lock().entries.capacity() != 0 {
            return TestResult::Fail("an empty list kept its memory");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "syscall_abi/perf",
        a_list_keeps_the_events_of_each_owner_in_order
    );
}
