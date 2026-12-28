// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3):
// - kernel/events/core.c (`inherit_task_group`, `sync_child_event`,
//   `perf_event_exit_event`, `perf_group_detach`, `perf_event_read_event`,
//   `perf_output_read`, `event_enable_on_exec`)
//   https://github.com/torvalds/linux/blob/master/kernel/events/core.c
// Linux kernel credits: see LICENSES.md.

//! An event and the tasks it is on: which children inherit it, what one of
//! them counted, and what is left when a task exits or execs.
//!
//! Linux gives a child a copy of each event it inherits, with the parent's
//! event as `event->parent`. Here the tasks share one event, which lists the
//! children in `inherited_tasks` and keeps each task's part of the count in
//! [`sched::TaskCounts`].

use narf_lib::tcb_arena::TcbArc;
use super::*;
use narf_linux_perf_uapi::PERF_RECORD_READ;

const CLONE_THREAD: u64 = 0x0001_0000;
const CLONE_CLEAR_SIGHAND: u64 = 0x1_0000_0000;

/// `inherit_task_group`: whether a child made with `clone_flags` inherits the
/// group whose leader has the attribute flags `leader`.
fn group_is_inherited(leader: u64, clone_flags: u64) -> bool {
    leader & PERF_ATTR_FLAG_INHERIT != 0
        && (leader & PERF_ATTR_FLAG_INHERIT_THREAD == 0 || clone_flags & CLONE_THREAD != 0)
        // "Do not inherit if sigtrap and signal handlers were cleared."
        && (leader & PERF_ATTR_FLAG_SIGTRAP == 0 || clone_flags & CLONE_CLEAR_SIGHAND == 0)
}

/// The words of one event in a `PERF_FORMAT_*` read.
struct ReadCounts {
    value: u64,
    enabled: u64,
    running: u64,
    lost: u64,
}

impl ReadCounts {
    /// With the times of the children that `exited`.
    fn add_times(&mut self, exited: sched::TaskCount) {
        self.enabled = self.enabled.saturating_add(exited.enabled);
        self.running = self.running.saturating_add(exited.running);
    }
}

impl PerfEventFile {
    /// Children inherit the event, so it keeps what each task counted.
    fn inherits(&self) -> bool {
        self.attr.flags & PERF_ATTR_FLAG_INHERIT != 0
    }

    /// Whether a child made with `clone_flags` inherits this event. The leader
    /// decides for its group.
    pub(super) fn is_inherited_by(&self, clone_flags: u64) -> bool {
        let leader = self.leader_event().unwrap_or(self);
        group_is_inherited(leader.attr.flags, clone_flags)
    }

    /// `task` counted `count` more, which the event's total has already.
    pub(super) fn credit(&self, task: u64, count: u64) {
        if self.inherits() {
            self.sched.lock().tasks.credit(task, count);
        }
    }

    /// The words of this event in a read: its total, or with `task` what that
    /// task's own event counted (`perf_event_count(event, true)`).
    fn read_counts(&self, task: Option<u64>) -> ReadCounts {
        let own = task.and_then(|task| {
            let now = narf_time::local_clock();
            Some((task, self.sched.lock().task_count(task, now)?))
        });
        let Some((task, own)) = own else {
            let (value, enabled, running) = self.snapshot();
            return ReadCounts {
                value,
                enabled,
                running,
                lost: self.lost_samples.load(Ordering::Acquire),
            };
        };
        ReadCounts {
            value: own.count.wrapping_add(self.live_local_delta(Some(task))),
            enabled: own.enabled,
            running: own.running.min(own.enabled),
            lost: self.lost_of(task),
        }
    }

    /// [`Self::read_counts`] for an interrupt or NMI: `None` when a lock is
    /// taken, or for a count that is not kept where one can look.
    fn try_read_counts(&self, task: Option<u64>) -> Option<ReadCounts> {
        if self.trace.is_some() && task.is_some() {
            return None;
        }
        #[cfg(target_arch = "x86_64")]
        if self.topdown_leader().is_some() {
            return None;
        }
        let now = narf_time::local_clock();
        let state = self.sched.try_lock()?;
        let own = task.and_then(|task| Some((task, state.task_count(task, now)?)));
        if let Some((task, own)) = own {
            return Some(ReadCounts {
                value: (own.count).wrapping_add(self.local_delta_in(&state, Some(task))),
                enabled: own.enabled,
                running: own.running.min(own.enabled),
                lost: self.lost_of(task),
            });
        }
        let (enabled, running) = state.times.read(now);
        let more = if self.is_slot_event() {
            self.local_delta_in(&state, None)
        } else if !self.enabled.load(Ordering::Acquire) {
            0
        } else if self.is_cgroup_clock() {
            self.since_base(state.hold.count(running))
        } else {
            self.since_base(state.hold.count(self.try_unheld_count()?))
        };
        Some(ReadCounts {
            value: (self.count_accumulated.load(Ordering::Acquire)).wrapping_add(more),
            enabled,
            running,
            lost: self.lost_samples.load(Ordering::Acquire),
        })
    }

    /// [`Self::unheld_count`] of an event that is not a cgroup's clock, for an
    /// interrupt or NMI.
    pub(super) fn try_unheld_count(&self) -> Option<u64> {
        if !self.is_task_software_clock() || self.is_detached() {
            return Some(self.unheld_count());
        }
        let tasks = self.inherited_tasks.try_lock()?;
        if !tasks.live.is_empty() {
            return None;
        }
        let live = if tasks.target_software_retired {
            0
        } else {
            crate::task::cpu_times_try(self.target_task())?.total_ns()
        };
        Some(tasks.retired_software_ns.wrapping_add(live))
    }

    /// The records that the event of `task` lost: `__perf_output_begin` counts
    /// what a child loses on its parent.
    fn lost_of(&self, task: u64) -> u64 {
        if task == self.target_task() {
            self.lost_samples.load(Ordering::Acquire)
        } else {
            0
        }
    }

    /// [`Self::append_sample_read`] for an interrupt or NMI, which passes the
    /// words to `push`. `None` when it cannot tell all of them.
    pub(super) fn try_sample_read(&self, task: u64, push: &mut dyn FnMut(u64)) -> Option<()> {
        let task = self.inherits().then_some(task);
        if self.attr.read_format & PERF_FORMAT_GROUP == 0 {
            let mut own = self.try_read_counts(task)?;
            if task == Some(self.target_task()) {
                own.add_times(self.sched.try_lock()?.tasks.exited());
            }
            self.put_read_one(&own, push);
            return Some(());
        }
        let leader = self.leader_event().unwrap_or(self);
        let members = leader.group_members.try_lock()?;
        self.put_read_group(
            members.len(),
            core::iter::once(leader).chain(members.iter().map(Sibling::event)),
            |event| event.try_read_counts(task),
            push,
        )
    }

    /// `perf_output_read` for a `PERF_SAMPLE_READ` of `task`: "the combination
    /// of PERF_SAMPLE_READ and inherit will track per-thread counts rather than
    /// attempting to accumulate some value across all children on all cores."
    pub(super) fn append_sample_read(&self, payload: &mut Vec<u8>, task: u64) {
        let task = self.inherits().then_some(task);
        if self.attr.read_format & PERF_FORMAT_GROUP == 0 {
            self.append_read_one(payload, task);
            return;
        }
        let leader = self.leader_event().unwrap_or(self);
        self.append_read_group(payload, task, leader, &leader.member_files());
    }

    /// `perf_output_read_one`.
    fn append_read_one(&self, payload: &mut Vec<u8>, task: Option<u64>) {
        let mut own = self.read_counts(task);
        if task == Some(self.target_task()) {
            own.add_times(self.sched.lock().tasks.exited());
        }
        self.put_read_one(&own, &mut |value| {
            payload.extend_from_slice(&value.to_ne_bytes());
        });
    }

    /// The words of a read of this event alone.
    fn put_read_one(&self, own: &ReadCounts, push: &mut dyn FnMut(u64)) {
        let format = self.attr.read_format;
        push(own.value);
        if format & PERF_FORMAT_TOTAL_TIME_ENABLED != 0 {
            push(own.enabled);
        }
        if format & PERF_FORMAT_TOTAL_TIME_RUNNING != 0 {
            push(own.running);
        }
        if format & PERF_FORMAT_ID != 0 {
            push(self.id);
        }
        if format & PERF_FORMAT_LOST != 0 {
            push(own.lost);
        }
    }

    /// [`Self::put_read_group`] of `leader` and its siblings `members`.
    fn append_read_group(
        &self,
        payload: &mut Vec<u8>,
        task: Option<u64>,
        leader: &PerfEventFile,
        members: &[TcbArc<dyn FileOps>],
    ) {
        let _ = self.put_read_group(
            members.len(),
            core::iter::once(leader).chain(members.iter().filter_map(as_perf_event)),
            |event| Some(event.read_counts(task)),
            &mut |value| payload.extend_from_slice(&value.to_ne_bytes()),
        );
    }

    /// `perf_output_read_group`: this event's times, then the `events` of the
    /// group, which are the leader and `siblings` more, as `read` has them.
    /// `None` when it does not have one.
    fn put_read_group<'e>(
        &self,
        siblings: usize,
        events: impl Iterator<Item = &'e PerfEventFile>,
        read: impl Fn(&PerfEventFile) -> Option<ReadCounts>,
        push: &mut dyn FnMut(u64),
    ) -> Option<()> {
        let format = self.attr.read_format;
        push(1 + siblings as u64);
        if format & (PERF_FORMAT_TOTAL_TIME_ENABLED | PERF_FORMAT_TOTAL_TIME_RUNNING) != 0 {
            let own = read(self)?;
            if format & PERF_FORMAT_TOTAL_TIME_ENABLED != 0 {
                push(own.enabled);
            }
            if format & PERF_FORMAT_TOTAL_TIME_RUNNING != 0 {
                push(own.running);
            }
        }
        for event in events {
            let counts = read(event)?;
            push(counts.value);
            if format & PERF_FORMAT_ID != 0 {
                push(event.id);
            }
            if format & PERF_FORMAT_LOST != 0 {
                push(counts.lost);
            }
        }
        Some(())
    }

    /// `perf_event_read_event`: the `PERF_RECORD_READ` with what the child
    /// `task` counted, for an event with `attr.inherit_stat`. The groups that a
    /// child inherited are destroyed with their leaders, which come first, so
    /// the record of a sibling holds the sibling alone.
    fn read_record(&self, task: u64, pid: u32, tid: u32) {
        let (pid, tid) = self.ids_in_ns(pid, tid);
        let now = self.clock.now();
        let mut record = Vec::with_capacity(96);
        record.extend_from_slice(&PERF_RECORD_READ.to_ne_bytes());
        record.extend_from_slice(&0u16.to_ne_bytes());
        record.extend_from_slice(&0u16.to_ne_bytes());
        record.extend_from_slice(&pid.to_ne_bytes());
        record.extend_from_slice(&tid.to_ne_bytes());
        if self.attr.read_format & PERF_FORMAT_GROUP == 0 {
            self.append_read_one(&mut record, Some(task));
        } else {
            let members = if self.is_group_leader() {
                self.member_files()
            } else {
                Vec::new()
            };
            self.append_read_group(&mut record, Some(task), self, &members);
        }
        self.append_sample_id(&mut record, pid, tid, now);
        if Self::finish_record(&mut record, 0) {
            let _ = self.push_record(&record, RecordIdentity { pid, tid, now });
        }
    }

    /// `sync_child_event`: the child `task`, whose counters are folded, leaves
    /// this event, and its count and times are its parent's from now on.
    pub(super) fn sync_child(&self, task: u64, pid: u32, tid: u32) {
        if self.attr.flags & PERF_ATTR_FLAG_INHERIT_STAT != 0 {
            self.read_record(task, pid, tid);
        }
        let _ = self.sched.lock().tasks.sync_child(task);
    }

    /// `event_enable_on_exec`: the first exec enables an event that asked for
    /// it, unless it is enabled.
    pub(super) fn enable_for_exec(&self) {
        if self.enable_on_exec.swap(false, Ordering::AcqRel) && !self.state_at_least_inactive() {
            self.enable();
        }
    }

    /// `perf_group_detach`: a sibling leaves its group, or the group of a leader
    /// falls apart into events of their own.
    pub(super) fn detach_group(&self) {
        if let Some(leader) = self.leader_event() {
            let this = core::ptr::from_ref(self);
            leader
                .group_members
                .lock()
                .retain(|member| !core::ptr::eq(member.event.as_ptr(), this));
            self.become_leader();
            return;
        }
        let members = self.member_files();
        self.group_members.lock().clear();
        for file in &members {
            if let Some(member) = as_perf_event(file) {
                member.become_leader();
            }
        }
    }

    /// `perf_promote_sibling_to_leader`: a PERF_METRICS event cannot exist on
    /// its own (`PERF_EV_CAP_SIBLING`) and is in the ERROR state then.
    fn become_leader(&self) {
        #[cfg(target_arch = "x86_64")]
        let stranded = self.is_metric_event();
        #[cfg(not(target_arch = "x86_64"))]
        let stranded = false;
        if stranded {
            self.disable();
        }
        self.group_detached.store(true, Ordering::Release);
        if stranded {
            self.scheduling_error.store(true, Ordering::Release);
        } else if self.wanted.load(Ordering::Acquire) && !self.enabled.load(Ordering::Acquire) {
            // It was on, but its leader was not ([`Self::waits_for_leader`]).
            self.start_counting();
        }
    }

    /// `perf_event_exit_event` for the event of the current task `task`, which
    /// goes on without it and is switched out of its context. An event that was
    /// opened for `task` is in `PERF_EVENT_STATE_EXIT` with the count it has;
    /// one that `task` inherited goes on in the others.
    pub(super) fn leave_task(&self, registry: &mut EventRegistry, task: u64) {
        let (pid, tid) = perf_task_identity(task);
        registry.untrack(task, self.id);
        if let Some(clock) = &self.software_clock {
            clock.retire(task);
        }
        let inherited = self.inherited_tasks.lock().live.contains(&task);
        if inherited {
            self.sync_child(task, pid, tid);
        } else {
            self.sched.lock().tasks.rename(task, DEAD_TASK);
        }
        // A reader of the software clocks sees all of this or nothing.
        let mut inherited = self.inherited_tasks.lock();
        let registered = self.registered.load(Ordering::Acquire);
        if self.target_task() == task {
            if self.is_task_software_clock() && !inherited.target_software_retired {
                inherited.retired_software_ns = inherited
                    .retired_software_ns
                    .wrapping_add(self.selected_task_time(task));
                inherited.target_software_retired = true;
            }
            if registered {
                perf_task_filter_add(DEAD_TASK);
                perf_task_filter_remove(task);
            }
            self.target_task.store(DEAD_TASK, Ordering::Release);
            self.exited.store(true, Ordering::Release);
        }
        if let Some(index) = inherited.live.iter().position(|&live| live == task) {
            if self.is_task_software_clock() {
                inherited.retired_software_ns = inherited
                    .retired_software_ns
                    .wrapping_add(self.selected_task_time(task));
            }
            inherited.live.swap_remove(index);
            if registered {
                perf_task_filter_remove(task);
            }
            if let Some(breakpoint) = &self.breakpoint {
                breakpoint.disinherit(task);
            }
        }
        drop(inherited);
        // "Kick perf_poll() for is_event_hup()".
        self.wakeup();
    }
}

/// What a child of `inherit_task_group` gets, by the leader's attribute and the
/// flags of the clone.
fn smoke_perf_inherit_task_group_rule() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let thread = PERF_ATTR_FLAG_INHERIT | PERF_ATTR_FLAG_INHERIT_THREAD;
    let sigtrap = PERF_ATTR_FLAG_INHERIT | PERF_ATTR_FLAG_SIGTRAP;
    for (leader, clone_flags, expected) in [
        (0, 0, false),
        (0, CLONE_THREAD, false),
        (PERF_ATTR_FLAG_INHERIT, 0, true),
        (PERF_ATTR_FLAG_INHERIT, CLONE_CLEAR_SIGHAND, true),
        (thread, 0, false),
        (thread, CLONE_THREAD, true),
        (sigtrap, 0, true),
        (sigtrap, CLONE_CLEAR_SIGHAND, false),
    ] {
        if group_is_inherited(leader, clone_flags) != expected {
            return TestResult::Fail("a clone inherits other groups than inherit_task_group");
        }
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("syscall_abi/perf", smoke_perf_inherit_task_group_rule);
