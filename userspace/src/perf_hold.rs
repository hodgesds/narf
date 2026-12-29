// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The clocks and the software events of a CPU in a throttled group. Linux
//! `perf_event_throttle` stops each event of the group with
//! `event->pmu->stop(event, 0)`, and `perf_event_unthrottle` starts them again
//! (`cpu_clock_event_stop`, `perf_swevent_stop`).
//!
//! A counter stands still while its group is throttled ([`rate`]), and whoever
//! counts something for an event asks [`rate::group_throttled`] first. But a
//! clock, and an event that reads what its CPU counts for everybody, have
//! nobody who asks: their count goes on by itself. [`Hold`] keeps what of it is
//! not theirs. The overflow handler, which may be an NMI, sets it with locks that
//! it only tries, so that such an event goes on if one is taken; the next tick
//! ends it.

use super::*;

/// What an event that counts by itself must leave out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Hold {
    /// The raw count at which the event was stopped, while it is.
    since: Option<u64>,
    /// What was counted while it was stopped before.
    held: u64,
}

impl Hold {
    /// The event is stopped at the raw count `raw`.
    fn begin(&mut self, raw: u64) {
        self.since.get_or_insert(raw);
    }

    /// The event goes on from the raw count `raw`.
    fn end(&mut self, raw: u64) {
        if let Some(since) = self.since.take() {
            self.held = self.held.wrapping_add(raw.saturating_sub(since));
        }
    }

    pub(crate) fn is_on(&self) -> bool {
        self.since.is_some()
    }

    /// What of the raw count `raw` is the event's.
    pub(crate) fn count(&self, raw: u64) -> u64 {
        self.since.unwrap_or(raw).saturating_sub(self.held)
    }
}

impl PerfEventFile {
    /// Whether the count of the event goes on without anybody who looks at
    /// [`rate::group_throttled`].
    pub(super) fn counts_by_itself(&self) -> bool {
        software_clock::is_clock(&self.attr)
            || (self.attr.type_ == PERF_TYPE_SOFTWARE
                && self.target_task() == u64::MAX
                && !excludes_a_mode(&self.attr))
    }

    /// Stop the count (`on`) or have it go on. For any context: `false`, and
    /// nothing is done, when a lock is taken or the count cannot be told now.
    fn try_hold(&self, on: bool) -> bool {
        let Some(mut state) = self.sched.try_lock() else {
            return false;
        };
        self.hold_in(&mut state, on)
    }

    fn hold_in(&self, state: &mut SchedState<ArchCounter>, on: bool) -> bool {
        if state.hold.is_on() == on {
            return true;
        }
        let raw = if self.is_cgroup_clock() {
            Some(state.times.read(narf_time::local_clock()).1)
        } else {
            self.try_unheld_count()
        };
        let Some(raw) = raw else {
            return false;
        };
        if on {
            state.hold.begin(raw);
        } else {
            state.hold.end(raw);
        }
        true
    }

    /// The event's context is switched in on `cpu`, which ends a throttle
    /// (`event_sched_in`: "Unthrottle events"). `state` is the event's own.
    pub(super) fn go_on(&self, state: &mut SchedState<ArchCounter>, cpu: usize) {
        if state.hold.is_on() && !self.hold_in(state, false) {
            rate::note_held(cpu);
        }
    }
}

/// The events of `cpu`, the running CPU, and of what runs there. For any
/// context; `None` when a lock is taken.
fn contexts_here(cpu: usize) -> Option<context::Contexts> {
    context::try_lock(cpu, CPU_CTX_TASK.get(cpu)?.load(Ordering::Acquire))
}

/// `group` was throttled on `cpu`, the running CPU: stop the events of it that
/// count by themselves. For any context.
pub(super) fn hold_group(cpu: usize, group: u64) {
    let Some(contexts) = contexts_here(cpu) else {
        return;
    };
    for event in contexts.all() {
        if event.counts_by_itself()
            && event_group_id(event) == group
            && event.enabled.load(Ordering::Acquire)
            && event.try_hold(true)
        {
            rate::note_held(cpu);
        }
    }
}

/// Have the events on `cpu`, the running CPU, whose groups are not throttled any
/// more go on. `false` when some could not. For the tick.
pub(super) fn release(cpu: usize) -> bool {
    let Some(contexts) = contexts_here(cpu) else {
        return false;
    };
    let mut all = true;
    for event in contexts.all() {
        if event.counts_by_itself() && !rate::group_throttled(cpu, event_group_id(event)) {
            all &= event.try_hold(false);
        }
    }
    all
}

// ── Tests ───────────────────────────────────────────────────────────

/// How far the count of the event `fd_num` goes with what `happens` while its
/// group is throttled on this CPU, and with the same after the next tick.
#[cfg(feature = "kernel-test")]
pub(crate) fn counted_around_throttle_for_test(
    fd_num: u32,
    happens: impl Fn(),
) -> Option<(u64, u64)> {
    let file = fd::with_table(current_task_id(), |table| {
        table.get(fd_num).map(|entry| TcbArc::clone(&entry.ops))
    })
    .flatten()?;
    let event = as_perf_event(&file)?;
    narf_lib::sync::without_interrupts(|| {
        let cpu = narf_lib::percpu::current_cpu();
        if !rate::throttle_for_test(cpu, event_group_id(event)) {
            return None;
        }
        let stopped = event.snapshot().0;
        happens();
        let held = event.snapshot().0.wrapping_sub(stopped);
        rate::tick_for_test(cpu, narf_time::local_clock());
        let going = event.snapshot().0;
        happens();
        Some((held, event.snapshot().0.wrapping_sub(going)))
    })
}

/// What passes while an event is stopped is not counted, however often it is.
fn smoke_perf_hold() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let mut hold = Hold::default();
    if hold.count(100) != 100 || hold.is_on() {
        return TestResult::Fail("an event that runs does not count everything");
    }
    hold.begin(100);
    hold.begin(120);
    if hold.count(150) != 100 || !hold.is_on() {
        return TestResult::Fail("a stopped event counts on");
    }
    hold.end(150);
    hold.end(170);
    if hold.count(170) != 120 {
        return TestResult::Fail("an event counts what passed while it was stopped");
    }
    hold.begin(180);
    if hold.count(500) != 130 {
        return TestResult::Fail("an event that stops again does not stop where it was");
    }
    hold.end(200);
    if hold.count(200) != 130 || hold.count(201) != 131 {
        return TestResult::Fail("two stops are not both left out");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("syscall_abi/perf", smoke_perf_hold);
