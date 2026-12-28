// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `PERF_RECORD_SWITCH` and `PERF_RECORD_SWITCH_CPU_WIDE`: which task a CPU goes
//! to, from which.
//!
//! The records are staged in the middle of the switch, in a ring of the CPU that
//! has nothing else, so that a CPU that switches a lot leaves the samples their
//! room. The drain takes both in the order of their times ([`Reader`]).
//!
//! # Linux references (GPL-2.0-or-later)
//!
//! - `kernel/events/core.c`: `perf_event_switch`, `perf_event_switch_output`

use super::{
    context, queue_sample_drain, record_event_loss, time_of, trace, DrainSnapshot, PerfEventFile,
    SAMPLE_CPU_SLOTS, SAMPLE_DRAIN_CPUS,
};
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use narf_lib::deferred_wake::{self, Work};
use narf_linux_perf_uapi::{
    PERF_ATTR_FLAG_CONTEXT_SWITCH, PERF_RECORD_MISC_SWITCH_OUT, PERF_RECORD_MISC_SWITCH_OUT_PREEMPT,
};

/// Registered events with `attr.context_switch` (`nr_switch_events`).
static EVENTS: AtomicUsize = AtomicUsize::new(0);

/// An event with `attr.context_switch` is there from now on, or (`opened` is
/// false) no longer.
pub(super) fn count_event(opened: bool) {
    if !opened {
        EVENTS.fetch_sub(1, Ordering::AcqRel);
    } else if EVENTS.fetch_add(1, Ordering::AcqRel) == 0 {
        // Nobody has kept these up to date.
        for departure in &DEPARTURES {
            departure.task.store(0, Ordering::Release);
            departure.idle.store(false, Ordering::Release);
        }
    }
}

// ── The rings ────────────────────────────────────────────────────

/// Records of one CPU between two drains. A power of two.
const DEPTH: usize = 1024;

/// A staged record for the event `event`.
struct Entry {
    event: AtomicU64,
    task: AtomicU64,
    other: AtomicU64,
    /// Of the switch, on the CPU's clock and on CLOCK_MONOTONIC.
    time: AtomicU64,
    monotonic: AtomicU64,
    misc: AtomicU64,
}

/// All-zero bytes are an empty one.
struct Ring {
    /// Entries written and read, ever.
    head: AtomicUsize,
    tail: AtomicUsize,
    /// A [`Reader`] is there.
    reading: AtomicBool,
    entries: [Entry; DEPTH],
}

static RINGS: [AtomicPtr<Ring>; SAMPLE_CPU_SLOTS] =
    [const { AtomicPtr::new(core::ptr::null_mut()) }; SAMPLE_CPU_SLOTS];

/// Allocate the ring of every CPU that can run, which stays. For
/// `perf_event_open`; `false` when there is no memory.
pub(super) fn ensure() -> bool {
    deferred_wake::set_work(Work::PerfSwitches, || {
        queue_sample_drain(narf_lib::percpu::current_cpu().min(SAMPLE_CPU_SLOTS - 1));
    });
    let layout = core::alloc::Layout::new::<Ring>();
    (RINGS.iter().take(narf_lib::smp::cpu_id_bound())).all(|ring| trace::ensure(ring, layout))
}

fn ring_of(cpu: usize) -> Option<&'static Ring> {
    let ring = RINGS.get(cpu)?.load(Ordering::Acquire);
    // SAFETY: a non-null entry is a zeroed allocation, which is a valid ring,
    // published by `ensure` and never freed.
    unsafe { ring.as_ref() }
}

/// Stage a record of `end` for the event `event_id` in the ring of `cpu`, the
/// running CPU, with interrupts masked and not in one: nothing else writes to it
/// meanwhile. `time` is that of the switch, on the CPU's clock and on
/// CLOCK_MONOTONIC.
fn stage(cpu: usize, event_id: u64, end: SwitchEnd, misc: u16, time: (u64, u64)) {
    let Some(ring) = ring_of(cpu) else {
        return;
    };
    let head = ring.head.load(Ordering::Relaxed);
    if head.wrapping_sub(ring.tail.load(Ordering::Acquire)) >= DEPTH {
        record_event_loss(cpu, event_id);
        return;
    }
    let entry = &ring.entries[head % DEPTH];
    entry.event.store(event_id, Ordering::Relaxed);
    entry.task.store(end.task, Ordering::Relaxed);
    entry.other.store(end.other, Ordering::Relaxed);
    entry.time.store(time.0, Ordering::Relaxed);
    entry.monotonic.store(time.1, Ordering::Relaxed);
    entry.misc.store(u64::from(misc), Ordering::Relaxed);
    ring.head.store(head.wrapping_add(1), Ordering::Release);
}

/// Who writes the staged records of a CPU, one at a time.
pub(super) struct Reader {
    ring: &'static Ring,
    cpu: usize,
}

impl Reader {
    /// `None` when there is nothing to do or somebody does it. Then the drain
    /// task looks again, for what comes too late for them.
    pub(super) fn of(cpu: usize) -> Option<Self> {
        let ring = ring_of(cpu)?;
        if ring.head.load(Ordering::Acquire) == ring.tail.load(Ordering::Acquire) {
            return None;
        }
        if ring.reading.swap(true, Ordering::Acquire) {
            queue_sample_drain(cpu);
            return None;
        }
        Some(Self { ring, cpu })
    }

    /// Write the records of the switches until `until`, on the CPU's clock.
    /// Whether one went to a ring.
    pub(super) fn deliver(&self, until: u64, events: &mut DrainSnapshot) -> bool {
        let mut notify = false;
        loop {
            let tail = self.ring.tail.load(Ordering::Relaxed);
            if tail == self.ring.head.load(Ordering::Acquire) {
                return notify;
            }
            let entry = &self.ring.entries[tail % DEPTH];
            let time = entry.time.load(Ordering::Relaxed);
            if time > until {
                return notify;
            }
            let task = entry.task.load(Ordering::Relaxed);
            let id = entry.event.load(Ordering::Relaxed);
            if let Some(event) = events.find(self.cpu, task, id) {
                let now = time_of(event.clock, time, entry.monotonic.load(Ordering::Relaxed));
                let other = entry.other.load(Ordering::Relaxed);
                let misc = entry.misc.load(Ordering::Relaxed) as u16;
                notify |= event.switch_record(task, other, misc, now, self.cpu);
            }
            self.ring
                .tail
                .store(tail.wrapping_add(1), Ordering::Release);
        }
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        self.ring.reading.store(false, Ordering::Release);
    }
}

// ── The switches ─────────────────────────────────────────────────

/// Who left a CPU last, while it is not known who comes next. Only the CPU
/// itself writes its entry.
struct Departure {
    /// The scheduler's id of the task and 1 more; 0 when nobody is noted.
    task: AtomicU64,
    time: AtomicU64,
    monotonic: AtomicU64,
    /// The `misc` bits of its record.
    misc: AtomicU32,
    /// How long the CPU had been idle in all then.
    idle_ns: AtomicU64,
    /// The idle task has the CPU, as [`on_idle`] has told.
    idle: AtomicBool,
}

static DEPARTURES: [Departure; narf_lib::percpu::MAX_CPUS] = [const {
    Departure {
        task: AtomicU64::new(0),
        time: AtomicU64::new(0),
        monotonic: AtomicU64::new(0),
        misc: AtomicU32::new(0),
        idle_ns: AtomicU64::new(0),
        idle: AtomicBool::new(false),
    }
}; narf_lib::percpu::MAX_CPUS];

/// What [`Departure::take`] finds.
struct Left {
    task: u64,
    time: (u64, u64),
    misc: u16,
    idle_ns: u64,
}

impl Departure {
    fn note(&self, left: &Left) {
        self.time.store(left.time.0, Ordering::Relaxed);
        self.monotonic.store(left.time.1, Ordering::Relaxed);
        self.misc.store(u32::from(left.misc), Ordering::Relaxed);
        self.idle_ns.store(left.idle_ns, Ordering::Relaxed);
        self.idle.store(false, Ordering::Relaxed);
        self.task.store(left.task + 1, Ordering::Release);
    }

    fn take(&self) -> Option<Left> {
        let task = self.task.swap(0, Ordering::AcqRel).checked_sub(1)?;
        Some(Left {
            task,
            time: (
                self.time.load(Ordering::Relaxed),
                self.monotonic.load(Ordering::Relaxed),
            ),
            misc: self.misc.load(Ordering::Relaxed) as u16,
            idle_ns: self.idle_ns.load(Ordering::Relaxed),
        })
    }
}

/// The idle task's id.
const IDLE: u64 = 0;
/// `misc` of the idle task's departure: it goes on whenever nobody else runs.
const IDLE_LEAVES: u16 = PERF_RECORD_MISC_SWITCH_OUT | PERF_RECORD_MISC_SWITCH_OUT_PREEMPT;

/// One end of a context switch: `task` left its CPU, or came there, and `other`
/// is on the other side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SwitchEnd {
    task: u64,
    other: u64,
    out: bool,
}

/// The two ends of a switch from the task `from` to the task `to`.
fn ends(from: u64, to: u64) -> [SwitchEnd; 2] {
    [
        SwitchEnd {
            task: from,
            other: to,
            out: true,
        },
        SwitchEnd {
            task: to,
            other: from,
            out: false,
        },
    ]
}

/// The times now, on the CPU's clock and on CLOCK_MONOTONIC.
fn clocks() -> (u64, u64) {
    (narf_time::local_clock(), narf_time::monotonic_ns())
}

/// `perf_event_switch`: `task` leaves the current CPU, `cpu`, or comes to it
/// (`running`). A record of an event of a task is made at once. Who comes next is
/// known when it comes, or when the CPU goes idle, and those of a CPU's events
/// about `task` leaving are made then, with the time it left.
pub(super) fn on_switch(task: u64, running: bool, cpu: usize) {
    if EVENTS.load(Ordering::Acquire) == 0 {
        return;
    }
    let now = clocks();
    let misc = if running {
        0
    } else if narf_scheduler::stackful::perf_switch_preempted() {
        PERF_RECORD_MISC_SWITCH_OUT | PERF_RECORD_MISC_SWITCH_OUT_PREEMPT
    } else {
        PERF_RECORD_MISC_SWITCH_OUT
    };
    let own = SwitchEnd {
        task,
        other: IDLE,
        out: !running,
    };
    let mut staged = stage_for(cpu, own, misc, now, |event| event.owns_task_ctx(task));
    let departure = &DEPARTURES[cpu];
    let idle_ns = narf_scheduler::cpu_idle_ns(cpu);
    if !running {
        departure.note(&Left {
            task,
            time: now,
            misc,
            idle_ns,
        });
    } else if let Some(left) = departure.take() {
        if left.idle_ns != idle_ns {
            // The CPU was idle in a wait that does not come by `on_idle`.
            staged |= stage_switch(cpu, (left.task, left.misc), IDLE, [left.time; 2]);
            staged |= stage_switch(cpu, (IDLE, IDLE_LEAVES), task, [now; 2]);
        } else {
            staged |= stage_switch(cpu, (left.task, left.misc), task, [left.time, now]);
        }
    } else if departure.idle.swap(false, Ordering::AcqRel) {
        staged |= stage_switch(cpu, (IDLE, IDLE_LEAVES), task, [now; 2]);
    }
    if staged {
        queue_sample_drain(cpu.min(SAMPLE_CPU_SLOTS - 1));
    }
}

/// The current CPU is about to go idle, with interrupts masked and its last look
/// for work done. What is staged here is work again: the CPU sees to it before it
/// sleeps.
pub(crate) fn on_idle() {
    if EVENTS.load(Ordering::Acquire) == 0 {
        return;
    }
    let cpu = narf_lib::percpu::current_cpu();
    let departure = &DEPARTURES[cpu];
    let Some(left) = departure.take() else {
        return;
    };
    departure.idle.store(true, Ordering::Release);
    if stage_switch(cpu, (left.task, left.misc), IDLE, [left.time; 2]) {
        SAMPLE_DRAIN_CPUS.set(cpu.min(SAMPLE_CPU_SLOTS - 1), Ordering::Release);
        deferred_wake::raise_work(Work::PerfSwitches);
    }
}

/// Stage the switch from `from`, with the `misc` bits of its departure, to `to`
/// for the events of `cpu`, with the time of each end. Whether some event takes
/// it.
fn stage_switch(cpu: usize, (from, misc): (u64, u16), to: u64, times: [(u64, u64); 2]) -> bool {
    let mut staged = false;
    for (end, time) in ends(from, to).into_iter().zip(times) {
        let misc = if end.out { misc } else { 0 };
        // No cgroup has the idle task.
        staged |= stage_for(cpu, end, misc, time, |event| {
            !event.owns_task_ctx(end.task) && (end.task != IDLE || !event.is_cgroup_event())
        });
    }
    staged
}

/// Stage `end` for the events with `attr.context_switch` that `takes` picks.
/// Nothing is allocated here, in the middle of a switch, and the registry is not
/// locked.
fn stage_for(
    cpu: usize,
    end: SwitchEnd,
    misc: u16,
    time: (u64, u64),
    takes: impl Fn(&PerfEventFile) -> bool,
) -> bool {
    let mut staged = false;
    // Masks interrupts too.
    let contexts = context::lock(cpu, end.task);
    for event in contexts.all() {
        // The record of a departure may be made when the next task arrives.
        if event.attr.flags & PERF_ATTR_FLAG_CONTEXT_SWITCH != 0
            && event.was_enabled_at(time.0)
            && takes(event)
            && event.takes_sideband(end.task, cpu)
        {
            stage(cpu, event.id, end, misc, time);
            staged = true;
        }
    }
    staged
}

// ── Tests ───────────────────────────────────────────────────────────

/// Who is on which side of a switch, and that a departure is told once.
fn smoke_perf_switch_ends() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let end = |task, other, out| SwitchEnd { task, other, out };
    if ends(5, 6) != [end(5, 6, true), end(6, 5, false)]
        || ends(5, IDLE) != [end(5, IDLE, true), end(IDLE, 5, false)]
    {
        return TestResult::Fail("a switch has the wrong ends");
    }
    let departure = Departure {
        task: AtomicU64::new(0),
        time: AtomicU64::new(0),
        monotonic: AtomicU64::new(0),
        misc: AtomicU32::new(0),
        idle_ns: AtomicU64::new(0),
        idle: AtomicBool::new(true),
    };
    let none = departure.take().is_none();
    departure.note(&Left {
        task: 0,
        time: (7, 8),
        misc: 9,
        idle_ns: 10,
    });
    let told = departure
        .take()
        .is_some_and(|left| (left.task, left.time, left.misc, left.idle_ns) == (0, (7, 8), 9, 10));
    if !none || !told || departure.take().is_some() || departure.idle.load(Ordering::Relaxed) {
        return TestResult::Fail("a departure is not told once");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("syscall_abi/perf_records", smoke_perf_switch_ends);
