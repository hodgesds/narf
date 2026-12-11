// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2007 Red Hat, Inc., Ingo Molnar <mingo@redhat.com>
// Copyright (C) 2007 Red Hat, Inc., Peter Zijlstra
// Linux sources for portions of this file:
// - kernel/sched/fair.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/kernel/sched/fair.c
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-11. task_numa_fault, task_numa_placement,
// task_numa_group and task_numa_free are adapted from that file. NARF keeps who
// last touched a page with the scan of its address space, having no
// descriptor per frame to keep it in.

//! What NUMA balancing has learned about a task: on which nodes the pages are
//! that it uses, whether it shares them, and which node would suit it best.
//!
//! The sampler (`handlers::numa_balance_tick`) and the fault that it provokes
//! (`handlers::handle_numa_hint_fault`) drive this. A fault is *private* if the
//! same task touched the page last, and *shared* if not. Tasks that share
//! pages form a group, whose faults count together. Each pass over the address
//! space halves what is known and adds what the pass found.
//!
//! Linux also counts on which nodes the task ran. That sets the pace of its
//! scan, which is fixed in NARF, and nothing reports it.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::FRAME_MAX_NUMA_NODES as NODES;

/// Faults on each node, shared and private: `task_faults_idx(NUMA_MEM, ..)`.
type Faults = [[u64; 2]; NODES];

/// `struct numa_group`.
#[derive(Debug)]
struct Group {
    /// The thread that started it, which names it.
    id: u64,
    state: IrqSafeSpinLock<GroupState>,
}

#[derive(Debug, Default)]
struct GroupState {
    tasks: usize,
    faults: Faults,
}

/// The NUMA fields of `task_struct`.
#[derive(Debug, Default)]
struct State {
    /// `numa_scan_seq`: the passes that `faults` has seen.
    passes: u64,
    migrated: u64,
    preferred: Option<usize>,
    total: u64,
    faults: Faults,
    /// Of the pass that is on (`NUMA_MEMBUF`).
    found: Faults,
    group: Option<Arc<Group>>,
}

/// `print_numa_stats`, and the lines before it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Summary {
    pub(crate) migrated: u64,
    pub(crate) preferred: Option<usize>,
    pub(crate) total: u64,
    /// 0 for none.
    pub(crate) group: u64,
    pub(crate) faults: Faults,
    pub(crate) group_faults: Faults,
}

/// What a task has, if its memory was ever sampled.
#[derive(Debug)]
pub(crate) struct TaskNuma(IrqSafeSpinLock<Option<Box<State>>>);

impl Default for TaskNuma {
    fn default() -> Self {
        Self(IrqSafeSpinLock::new(None))
    }
}

fn each_count(a: &mut Faults, b: &Faults, f: impl Fn(u64, u64) -> u64) {
    for (a, b) in a.iter_mut().flatten().zip(b.iter().flatten()) {
        *a = f(*a, *b);
    }
}

impl State {
    /// `task_numa_free`: what is known of the task goes out of its group.
    fn leave_group(&mut self) {
        if let Some(group) = self.group.take() {
            let mut state = group.state.lock();
            state.tasks -= 1;
            each_count(&mut state.faults, &self.faults, u64::saturating_sub);
        }
    }

    fn join(&mut self, group: Arc<Group>) {
        self.leave_group();
        {
            let mut state = group.state.lock();
            state.tasks += 1;
            each_count(&mut state.faults, &self.faults, u64::saturating_add);
        }
        self.group = Some(group);
    }

    /// `task_numa_placement`: the scan has begun a new pass. `with_cpus` is the
    /// nearest node that has any.
    fn place(&mut self, passes: u64, with_cpus: impl Fn(usize) -> usize) {
        if self.passes == passes {
            return;
        }
        self.passes = passes;
        let found = core::mem::take(&mut self.found);
        let before = self.faults;
        each_count(&mut self.faults, &found, |old, new| old - old / 2 + new);
        self.total = self.faults.iter().flatten().sum();
        let by_node = match &self.group {
            None => self.faults,
            Some(group) => {
                let mut state = group.state.lock();
                each_count(&mut state.faults, &before, u64::saturating_sub);
                each_count(&mut state.faults, &self.faults, u64::saturating_add);
                state.faults
            }
        };
        // The first of the nodes with the most.
        let mut most = 0;
        let mut best = None;
        for (node, [shared, private]) in by_node.iter().enumerate() {
            if shared + private > most {
                most = shared + private;
                best = Some(node);
            }
        }
        if let Some(node) = best {
            self.preferred = Some(with_cpus(node));
        }
    }
}

impl Drop for TaskNuma {
    fn drop(&mut self) {
        if let Some(mut state) = self.0.lock().take() {
            state.leave_group();
        }
    }
}

/// A sampled page that a task touches.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Touch {
    /// Where it is now, and whether it was moved there for this.
    pub(crate) node: usize,
    pub(crate) migrated: bool,
    /// The task that touched it before, if one did, and the task that runs now
    /// on the CPU where that was.
    pub(crate) last: Option<u64>,
    pub(crate) running: u64,
    /// Passes of the scan over the address space.
    pub(crate) passes: u64,
    /// Whether the page is writable: what tasks only read does not make them
    /// a group (`TNF_NO_GROUP`).
    pub(crate) writable: bool,
}

impl TaskNuma {
    fn group(&self) -> Option<Arc<Group>> {
        let slot = self.0.lock();
        slot.as_ref().and_then(|state| state.group.clone())
    }

    /// `task_numa_fault`, for the calling thread `tid`, which is `visible_tid`
    /// to users.
    pub(crate) fn fault(
        &self,
        tid: u64,
        visible_tid: u64,
        touch: &Touch,
        with_cpus: impl Fn(usize) -> usize,
    ) {
        if touch.node >= NODES {
            return;
        }
        // The first access counts as private.
        let private = touch.last.is_none_or(|last| last == tid);
        // Not under this task's lock: the other may be looking at this one.
        let other = (!private && touch.writable && touch.last == Some(touch.running))
            .then(|| crate::task::task_get(touch.running))
            .flatten()
            .and_then(|task| task.numa.group());
        let mut slot = self.0.lock();
        let state = slot.get_or_insert_with(|| {
            Box::new(State {
                passes: touch.passes,
                ..State::default()
            })
        });
        if !private && touch.writable {
            state.consider_group(visible_tid, other);
        }
        state.place(touch.passes, with_cpus);
        state.migrated += u64::from(touch.migrated);
        state.found[touch.node][usize::from(private)] += 1;
    }

    /// `task_numa_free`, as the thread executes another program.
    pub(crate) fn exec(&self) {
        if let Some(state) = self.0.lock().as_mut() {
            let (migrated, preferred) = (state.migrated, state.preferred);
            state.leave_group();
            **state = State {
                migrated,
                preferred,
                ..State::default()
            };
        }
    }

    /// `init_numa_balancing` of a thread: it starts on its parent's node, and
    /// knows nothing else.
    pub(crate) fn start_thread(&self, parent: &Self) {
        let Some((passes, preferred)) =
            (parent.0.lock().as_ref()).map(|parent| (parent.passes, parent.preferred))
        else {
            return;
        };
        *self.0.lock() = Some(Box::new(State {
            passes,
            preferred,
            ..State::default()
        }));
    }

    /// The thread that executes a program becomes the leader of its process.
    pub(crate) fn take_over(&self, thread: &Self) {
        let state = thread.0.lock().take();
        let old = core::mem::replace(&mut *self.0.lock(), state);
        if let Some(mut old) = old {
            old.leave_group();
        }
    }

    pub(crate) fn summary(&self) -> Summary {
        let slot = self.0.lock();
        let Some(state) = slot.as_ref() else {
            return Summary::default();
        };
        Summary {
            migrated: state.migrated,
            preferred: state.preferred,
            total: state.total,
            group: state.group.as_ref().map_or(0, |group| group.id),
            faults: state.faults,
            group_faults: (state.group.as_ref())
                .map_or_else(Faults::default, |group| group.state.lock().faults),
        }
    }
}

impl State {
    /// `task_numa_group`: the task shares a page. It gets a group, or joins that
    /// of the `other` one if that is the larger.
    fn consider_group(&mut self, visible_tid: u64, other: Option<Arc<Group>>) {
        let mine = match &self.group {
            Some(group) => group.clone(),
            None => {
                let group = Arc::new(Group {
                    id: visible_tid,
                    state: IrqSafeSpinLock::new(GroupState::default()),
                });
                self.join(group.clone());
                group
            }
        };
        let Some(other) = other.filter(|other| !Arc::ptr_eq(other, &mine)) else {
            return;
        };
        let tasks = |group: &Group| group.state.lock().tasks;
        // The address breaks a tie, so that two do not swap places.
        if (tasks(&mine), Arc::as_ptr(&mine)) < (tasks(&other), Arc::as_ptr(&other)) {
            self.join(other);
        }
    }
}

/// The scan of one address space: the NUMA fields of `mm_struct`.
#[derive(Debug)]
pub(crate) struct Scan {
    /// Where it goes on (`numa_scan_offset`).
    pub(crate) cursor: u64,
    /// How often it has come to the end (`numa_scan_seq`).
    pub(crate) passes: u64,
    /// The task that touched a sampled page last, and on which CPU
    /// (`folio_last_cpupid`).
    touched: BTreeMap<u64, (u64, u32)>,
}

impl Scan {
    pub(crate) const fn at(cursor: u64) -> Self {
        Self {
            cursor,
            passes: 0,
            touched: BTreeMap::new(),
        }
    }

    /// `folio_xchg_last_cpupid`.
    pub(crate) fn touch(&mut self, page: u64, tid: u64, cpu: u32) -> Option<(u64, u32)> {
        self.touched.insert(page, (tid, cpu))
    }
}

/// Two threads touch pages on two nodes: what each has is counted after each
/// pass of the scan and halved by the next, and sharing makes them a group.
fn smoke_numa_faults_follow_passes_and_groups() -> TestResult {
    const A: u64 = 99_021;
    const B: u64 = 99_022;
    let (a, b) = (
        crate::task::Task::new_registered(A, A),
        crate::task::Task::new_registered(B, A),
    );
    let touch = |node: usize, last: Option<u64>, passes: u64| Touch {
        node,
        migrated: false,
        last,
        running: last.unwrap_or(0),
        passes,
        writable: true,
    };
    // Node 2 has no CPUs, and node 0 is the nearest that has.
    let with_cpus = |node: usize| if node == 2 { 0 } else { node };
    let fault = |task: &crate::task::Task, touch: Touch| {
        task.numa
            .fault(task.tid, task.tid + 1000, &touch, with_cpus);
    };
    let outcome = (|| {
        if a.numa.summary() != Summary::default() {
            return Err("a task starts with nothing");
        }
        for last in [None, Some(A), Some(A)] {
            fault(&a, touch(1, last, 4));
        }
        if a.numa.summary() != Summary::default() {
            return Err("a pass counts when it is over");
        }
        fault(
            &a,
            Touch {
                migrated: true,
                ..touch(2, Some(A), 5)
            },
        );
        let first = a.numa.summary();
        if (first.total, first.faults[1], first.preferred) != (3, [0, 3], Some(1))
            || (first.migrated, first.group) != (1, 0)
        {
            return Err("the faults of the first pass were not counted");
        }
        for _ in 0..4 {
            fault(&a, touch(2, Some(A), 5));
        }
        fault(&a, touch(0, Some(A), 6));
        let second = a.numa.summary();
        if (second.total, second.faults[1], second.faults[2]) != (7, [0, 2], [0, 5]) {
            return Err("the next pass halves what was there, and adds what it found");
        }
        if second.preferred != Some(0) {
            return Err("a node without CPUs was preferred");
        }
        // What tasks only read does not make them a group.
        fault(
            &b,
            Touch {
                writable: false,
                ..touch(1, Some(A), 6)
            },
        );
        if b.numa.summary().group != 0 {
            return Err("reading the same page made a group");
        }
        // Each touches what the other had. The one with the lower address
        // joins the other.
        for _ in 0..2 {
            fault(&b, touch(1, Some(A), 6));
            fault(&a, touch(1, Some(B), 6));
        }
        fault(&a, touch(1, Some(A), 7));
        fault(&b, touch(1, Some(B), 7));
        let (of_a, of_b) = (a.numa.summary(), b.numa.summary());
        if of_a.group != of_b.group || ![A + 1000, B + 1000].contains(&of_a.group) {
            return Err("two tasks that share pages are not one group");
        }
        if of_b.faults[1] != [3, 0] || of_a.faults[1] != [2, 1] {
            return Err("shared faults were not told from private ones");
        }
        let mut both = of_a.faults;
        each_count(&mut both, &of_b.faults, |a, b| a + b);
        if of_a.group_faults != both {
            return Err("a group does not have the faults of its tasks");
        }
        b.numa.exec();
        let after = b.numa.summary();
        if (after.total, after.group, after.preferred) != (0, 0, of_b.preferred) {
            return Err("execve keeps the node, and nothing else");
        }
        if a.numa.summary().group_faults != of_a.faults {
            return Err("a task that executed a program left its faults in the group");
        }
        b.numa.start_thread(&a.numa);
        if b.numa.summary().preferred != of_a.preferred {
            return Err("a thread does not start on its parent's node");
        }
        Ok(())
    })();
    crate::task::release_task(B);
    crate::task::release_task(A);
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(reason) => TestResult::Fail(reason),
    }
}
kernel_test_in!("userspace", smoke_numa_faults_follow_passes_and_groups);

/// The scan remembers who touched a page last.
fn smoke_numa_scan_remembers_touches() -> TestResult {
    let mut scan = Scan::at(0x1000);
    let seen = [
        scan.touch(0x5000, 7, 1),
        scan.touch(0x5000, 8, 2),
        scan.touch(0x6000, 8, 2),
        scan.touch(0x5000, 8, 3),
    ];
    if seen == [None, Some((7, 1)), None, Some((8, 2))] {
        TestResult::Pass
    } else {
        TestResult::Fail("the last touch of a page is wrong")
    }
}
kernel_test_in!("userspace", smoke_numa_scan_remembers_touches);
