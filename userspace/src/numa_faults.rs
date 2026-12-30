// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2007 Red Hat, Inc., Ingo Molnar <mingo@redhat.com>
// Copyright (C) 2007 Red Hat, Inc., Peter Zijlstra
// Linux sources for portions of this file:
// - kernel/sched/fair.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/kernel/sched/fair.c
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-11. task_numa_fault, task_numa_placement,
// task_numa_group, task_numa_free, numa_get_avg_runtime,
// numa_group_count_active_nodes, update_task_scan_period and
// task_scan_{min,start,max} are adapted from that file. NARF keeps who last
// touched a page with the scan of its address space, having no descriptor per
// frame to keep it in, and samples one page where Linux protects a window of
// them.

//! What NUMA balancing has learned about a task: on which nodes the pages are
//! that it uses, whether it shares them, and which node would suit it best.
//!
//! The sampler (`handlers::numa_balance_tick`) and the fault that it provokes
//! (`handlers::handle_numa_hint_fault`) drive this. A fault is *private* if the
//! same task touched the page last, and *shared* if not. Tasks that share
//! pages form a group, whose faults count together. Each pass over the address
//! space halves what is known and adds what the pass found.
//!
//! The nodes that the task ran on when it faulted count too, weighed by how much
//! of the time it ran (`NUMA_CPU`). Those of a group tell on which nodes it is
//! active, and a shared fault within them counts as local. How many faults were
//! local, and how many were private, set how long the task waits until it
//! samples the next page (`numa_scan_period`).

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, Ordering};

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
    /// `NUMA_CPU`.
    cpu_faults: Faults,
    /// `max_faults_cpu` and `active_nodes`.
    max_faults_cpu: u64,
    active_nodes: usize,
}

/// `ACTIVE_NODE_FRACTION`.
const ACTIVE_NODE_FRACTION: u64 = 3;

impl GroupState {
    /// `numa_group_count_active_nodes`, over the nodes that have CPUs.
    fn count_active_nodes(&mut self, has_cpus: impl Fn(usize) -> bool) {
        let on = |node: usize| self.cpu_faults[node].iter().sum::<u64>();
        let nodes = || (0..NODES).filter(|&node| has_cpus(node));
        let max = nodes().map(on).max().unwrap_or(0);
        self.active_nodes = nodes()
            .filter(|&node| on(node) * ACTIVE_NODE_FRACTION > max)
            .count();
        self.max_faults_cpu = max;
    }

    /// `numa_is_active_node`.
    fn is_active(&self, node: usize) -> bool {
        self.cpu_faults[node].iter().sum::<u64>() * ACTIVE_NODE_FRACTION > self.max_faults_cpu
    }

    /// `group_faults_shared` and `group_faults_priv`.
    fn shared_private(&self) -> (u64, u64) {
        let sum = |kind: usize| self.faults.iter().map(|node| node[kind]).sum();
        (sum(0), sum(1))
    }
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
    /// `NUMA_CPU` and `NUMA_CPUBUF`.
    cpu_faults: Faults,
    cpu_found: Faults,
    /// `numa_faults_locality`: remote and local faults, failed migrations.
    locality: [u64; 3],
    /// `last_sum_exec_runtime` and `last_task_numa_placement`, in ns.
    last_runtime: u64,
    last_placement: u64,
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

/// What a task has, if its memory was ever sampled, and how long it waits
/// between two samples.
#[derive(Debug)]
pub(crate) struct TaskNuma {
    state: IrqSafeSpinLock<Option<Box<State>>>,
    /// `numa_scan_period` and `numa_scan_period_max`, in ms of the task's CPU
    /// time.
    scan_period: AtomicU32,
    scan_period_max: AtomicU32,
}

impl Default for TaskNuma {
    fn default() -> Self {
        Self {
            state: IrqSafeSpinLock::new(None),
            scan_period: AtomicU32::new(SCAN_DELAY_MS),
            scan_period_max: AtomicU32::new(SCAN_PERIOD_MAX_MS),
        }
    }
}

/// `sysctl_numa_balancing_scan_{period_min,period_max,size,delay}`.
const SCAN_PERIOD_MIN_MS: u32 = 1000;
const SCAN_PERIOD_MAX_MS: u32 = 60_000;
const SCAN_SIZE_MB: u32 = 256;
pub(crate) const SCAN_DELAY_MS: u32 = 1000;
/// "For sanity's sake, never scan more PTEs than MAX_SCAN_WINDOW MB/sec."
const MAX_SCAN_WINDOW: u32 = 2560;
/// `NUMA_PERIOD_SLOTS` and `NUMA_PERIOD_THRESHOLD`.
const PERIOD_SLOTS: i64 = 10;
const PERIOD_THRESHOLD: i64 = 7;
/// `LOAD_AVG_MAX`.
const LOAD_AVG_MAX: u64 = 47742;

/// `task_nr_scan_windows`: how many windows of the scan size the resident
/// memory is.
fn scan_windows(rss_pages: u64) -> u32 {
    let window = u64::from(SCAN_SIZE_MB) << (20 - 12);
    let rss = match rss_pages {
        0 => window,
        rss => rss,
    };
    rss.div_ceil(window).min(u64::from(u32::MAX)) as u32
}

/// `task_scan_min`.
fn scan_min(rss_pages: u64) -> u32 {
    let windows = match SCAN_SIZE_MB < MAX_SCAN_WINDOW {
        true => MAX_SCAN_WINDOW / SCAN_SIZE_MB,
        false => 1,
    };
    let floor = 1000 / windows;
    floor.max(SCAN_PERIOD_MIN_MS / scan_windows(rss_pages))
}

/// `period` scaled by the group: by its tasks, and by how much of what they
/// touch is shared.
fn scale_by_group(period: u64, group: Option<&Group>) -> u64 {
    match group {
        None => period,
        Some(group) => {
            let state = group.state.lock();
            let (shared, private) = state.shared_private();
            period * state.tasks as u64 * (shared + 1) / (private + shared + 1)
        }
    }
}

/// `task_scan_max`.
fn scan_max(rss_pages: u64, group: Option<&Group>) -> u32 {
    let min = scan_min(rss_pages);
    let max = SCAN_PERIOD_MAX_MS / scan_windows(rss_pages);
    let max = u64::from(max).max(scale_by_group(u64::from(max), group));
    max.max(u64::from(min)).min(u64::from(u32::MAX)) as u32
}

/// `task_scan_start`.
fn scan_start(rss_pages: u64, group: Option<&Group>) -> u32 {
    let min = scan_min(rss_pages);
    let period = scale_by_group(u64::from(min), group);
    period.max(u64::from(min)).min(u64::from(u32::MAX)) as u32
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

    /// `numa_get_avg_runtime`: the task's CPU time since the last placement,
    /// and the time that passed meanwhile, in ns.
    fn avg_runtime(&mut self, touch: &Touch) -> (u64, u64) {
        let (runtime, period) = match self.last_placement {
            0 => (touch.load_sum, LOAD_AVG_MAX),
            last => (
                touch.runtime_ns.saturating_sub(self.last_runtime),
                touch.exec_start_ns.saturating_sub(last),
            ),
        };
        self.last_runtime = touch.runtime_ns;
        self.last_placement = touch.exec_start_ns;
        (runtime, period)
    }

    /// `task_numa_placement`: the scan has begun a new pass. `with_cpus` is the
    /// nearest node that has any. Returns the new scan period if the address
    /// space should wait that long before it is sampled again.
    fn place(
        &mut self,
        touch: &Touch,
        with_cpus: impl Fn(usize) -> usize,
        periods: &TaskNuma,
    ) -> Option<u32> {
        if self.passes == touch.passes {
            return None;
        }
        self.passes = touch.passes;
        let rss = touch.rss_pages;
        let max = scan_max(rss, self.group.as_deref());
        periods.scan_period_max.store(max, Ordering::Relaxed);
        let total_faults = self.locality[0] + self.locality[1];
        let (runtime, period) = self.avg_runtime(touch);
        let found = core::mem::take(&mut self.found);
        let fault_types = [0, 1].map(|kind| found.iter().map(|node| node[kind]).sum::<u64>());
        let before = self.faults;
        each_count(&mut self.faults, &found, |old, new| old - old / 2 + new);
        self.total = self.faults.iter().flatten().sum();
        // "Normalize the faults_from, so all tasks in a group count according
        // to CPU use, instead of by the raw number of faults."
        let weight = (u128::from(runtime) << 16) / (u128::from(period) + 1);
        let cpu_found = core::mem::take(&mut self.cpu_found);
        let cpu_before = self.cpu_faults;
        each_count(&mut self.cpu_faults, &cpu_found, |old, new| {
            let weighed = weight * u128::from(new) / (u128::from(total_faults) + 1);
            (old - old / 2).saturating_add(weighed.min(u128::from(u64::MAX)) as u64)
        });
        let by_node = match &self.group {
            None => self.faults,
            Some(group) => {
                let mut state = group.state.lock();
                each_count(&mut state.faults, &before, u64::saturating_sub);
                each_count(&mut state.faults, &self.faults, u64::saturating_add);
                each_count(&mut state.cpu_faults, &cpu_before, u64::saturating_sub);
                each_count(&mut state.cpu_faults, &self.cpu_faults, u64::saturating_add);
                state.count_active_nodes(|node| with_cpus(node) == node);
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
        self.update_scan_period(fault_types, rss, periods)
    }

    /// `update_task_scan_period`: wait longer if most faults are local or
    /// private, shorter if not. Returns the period if the address space waits
    /// for it: there were no faults to go by, or migrations failed.
    fn update_scan_period(
        &mut self,
        [shared, private]: [u64; 2],
        rss: u64,
        periods: &TaskNuma,
    ) -> Option<u32> {
        let [remote, local, failed] = self.locality;
        let current = periods.scan_period.load(Ordering::Relaxed);
        let max = periods.scan_period_max.load(Ordering::Relaxed);
        if local + shared == 0 || failed != 0 {
            let period = max.min(current.saturating_mul(2));
            periods.scan_period.store(period, Ordering::Relaxed);
            self.locality = [0; 3];
            return Some(period);
        }
        let slot = i64::from(current.div_ceil(PERIOD_SLOTS as u32));
        // A pass begins in a fault, after the one before had been counted, so
        // neither sum is 0.
        let local_ratio = (local as i64 * PERIOD_SLOTS) / (local + remote).max(1) as i64;
        let private_ratio = (private as i64 * PERIOD_SLOTS) / (private + shared).max(1) as i64;
        let diff = if private_ratio >= PERIOD_THRESHOLD {
            (private_ratio - PERIOD_THRESHOLD).max(1) * slot
        } else if local_ratio >= PERIOD_THRESHOLD {
            (local_ratio - PERIOD_THRESHOLD).max(1) * slot
        } else {
            -(PERIOD_THRESHOLD - local_ratio.max(private_ratio)) * slot
        };
        let min = scan_min(rss);
        let period = (i64::from(current) + diff).clamp(i64::from(min), i64::from(max.max(min)));
        periods.scan_period.store(period as u32, Ordering::Relaxed);
        self.locality = [0; 3];
        None
    }
}

impl Drop for TaskNuma {
    fn drop(&mut self) {
        let state = self.state.lock().take();
        if let Some(mut state) = state {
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
    /// The node of the CPU that the task runs on (`task_node`), whether the page
    /// was there already (`TNF_FAULT_LOCAL`), and whether it should have moved
    /// there but could not (`TNF_MIGRATE_FAIL`).
    pub(crate) cpu_node: usize,
    pub(crate) local: bool,
    pub(crate) migrate_failed: bool,
    /// The task's CPU time (`sum_exec_runtime`), when it last came to a CPU
    /// (`exec_start`), and its `se.avg.load_sum`, in ns.
    pub(crate) runtime_ns: u64,
    pub(crate) exec_start_ns: u64,
    pub(crate) load_sum: u64,
    /// The pages of its address space that are resident (`get_mm_rss`).
    pub(crate) rss_pages: u64,
}

impl TaskNuma {
    fn group(&self) -> Option<Arc<Group>> {
        let slot = self.state.lock();
        slot.as_ref().and_then(|state| state.group.clone())
    }

    /// `numa_scan_period`, in ms.
    pub(crate) fn scan_period(&self) -> u32 {
        self.scan_period.load(Ordering::Relaxed)
    }

    /// The task samples its first page now (`node_stamp` was 0): it waits for
    /// the next one as long as `task_scan_start` says.
    pub(crate) fn start_scan(&self, rss_pages: u64) -> u32 {
        let group = self.group();
        let period = scan_start(rss_pages, group.as_deref());
        self.scan_period.store(period, Ordering::Relaxed);
        period
    }

    /// `init_numa_balancing`'s stagger of a new thread of this one, in ns of its
    /// CPU time, for `users` of the address space. Linux takes the smaller of
    /// `task_scan_max` in ms and the period in ns, and this does the same.
    pub(crate) fn thread_delay_ns(&self, users: u64, rss_pages: u64, tick_ns: u64) -> u64 {
        let group = self.group();
        let max = u64::from(scan_max(rss_pages, group.as_deref()));
        let period_ns = u64::from(self.scan_period()) * users * 1_000_000;
        max.min(period_ns) + 2 * tick_ns
    }

    /// `task_numa_fault`, for the calling thread `tid`, which is `visible_tid`
    /// to users. Returns the period to wait for if the address space should not
    /// be sampled again before then.
    pub(crate) fn fault(
        &self,
        tid: u64,
        visible_tid: u64,
        touch: &Touch,
        with_cpus: impl Fn(usize) -> usize,
    ) -> Option<u32> {
        if touch.node >= NODES || touch.cpu_node >= NODES {
            return None;
        }
        // The first access counts as private.
        let private = touch.last.is_none_or(|last| last == tid);
        // Not under this task's lock: the other may be looking at this one.
        let other = (!private && touch.writable && touch.last == Some(touch.running))
            .then(|| crate::task::task_get(touch.running))
            .flatten()
            .and_then(|task| task.numa.group());
        let mut slot = self.state.lock();
        let state = slot.get_or_insert_with(|| {
            Box::new(State {
                passes: touch.passes,
                ..State::default()
            })
        });
        if !private && touch.writable {
            state.consider_group(visible_tid, other);
        }
        // "A shared fault that occurs wholly within the set of nodes that the
        // workload is actively using should be counted as local."
        let local = touch.local
            || (!private
                && state.group.as_ref().is_some_and(|group| {
                    let group = group.state.lock();
                    group.active_nodes > 1
                        && group.is_active(touch.cpu_node)
                        && group.is_active(touch.node)
                }));
        let wait = state.place(touch, with_cpus, self);
        state.migrated += u64::from(touch.migrated);
        state.locality[2] += u64::from(touch.migrate_failed);
        state.found[touch.node][usize::from(private)] += 1;
        state.cpu_found[touch.cpu_node][usize::from(private)] += 1;
        state.locality[usize::from(local)] += 1;
        wait
    }

    /// `task_numa_free`, as the thread executes another program.
    pub(crate) fn exec(&self) {
        if let Some(state) = self.state.lock().as_mut() {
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
        let period = parent.scan_period();
        self.scan_period.store(period, Ordering::Relaxed);
        let Some((passes, preferred)) =
            (parent.state.lock().as_ref()).map(|parent| (parent.passes, parent.preferred))
        else {
            return;
        };
        *self.state.lock() = Some(Box::new(State {
            passes,
            preferred,
            ..State::default()
        }));
    }

    /// The thread that executes a program becomes the leader of its process.
    pub(crate) fn take_over(&self, thread: &Self) {
        let state = thread.state.lock().take();
        let old = core::mem::replace(&mut *self.state.lock(), state);
        if let Some(mut old) = old {
            old.leave_group();
        }
    }

    /// `numa_preferred_nid`.
    pub(crate) fn preferred(&self) -> Option<u32> {
        let state = self.state.lock();
        let node = state.as_ref().and_then(|state| state.preferred);
        node.and_then(|node| u32::try_from(node).ok())
    }

    pub(crate) fn summary(&self) -> Summary {
        let slot = self.state.lock();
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
    /// `numa_next_scan`: no thread samples before this, in ns of the monotonic
    /// clock.
    pub(crate) next_scan_ns: u64,
    /// The pages sampled in the current window, and how many of them were
    /// touched.
    sampled: u32,
    touched_samples: u32,
    /// `sched_cache_grp->footprint`: the pages that the process uses.
    footprint: u64,
}

/// How many samples tell how much of its memory a process uses.
const FOOTPRINT_WINDOW: u32 = 32;

impl Scan {
    pub(crate) const fn at(cursor: u64) -> Self {
        Self {
            cursor,
            passes: 0,
            touched: BTreeMap::new(),
            next_scan_ns: 0,
            sampled: 0,
            touched_samples: 0,
            footprint: 0,
        }
    }

    /// Another page is sampled.
    pub(crate) fn sample(&mut self) {
        self.sampled += 1;
    }

    /// Whether [`Self::end_window`] is due. Asked before the next sample, so that
    /// the last one had as long to be touched as the others.
    pub(crate) fn window_full(&self) -> bool {
        self.sampled >= FOOTPRINT_WINDOW
    }

    /// A sampled page was touched, now or in an earlier window.
    pub(crate) fn sample_touched(&mut self) {
        self.touched_samples = (self.touched_samples + 1).min(self.sampled);
    }

    /// The part of `task_numa_placement` that keeps `grp->footprint`. Returns it.
    ///
    /// Linux protects windows of 256 MiB and counts each page that is touched in
    /// one pass over the address space, half of it still in the pass after, and
    /// so on. Here one page is protected at a time, and a pass can take days. So
    /// a window of samples stands for a pass: the share of them that was touched
    /// is taken for the share of the `rss_pages` that the process uses, sampled or
    /// not. A pass that ends early ends the window, and has then sampled every
    /// page.
    pub(crate) fn end_window(&mut self, rss_pages: u64) -> u64 {
        if self.sampled != 0 {
            let used = u128::from(rss_pages) * u128::from(self.touched_samples);
            let used = (used / u128::from(self.sampled)) as u64;
            self.footprint = (self.footprint - self.footprint / 2).saturating_add(used);
            self.sampled = 0;
            self.touched_samples = 0;
        }
        self.footprint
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
        cpu_node: 0,
        local: node == 0,
        migrate_failed: false,
        runtime_ns: passes * 1_000_000,
        exec_start_ns: passes * 2_000_000,
        load_sum: 0,
        rss_pages: 0,
    };
    // Node 2 has no CPUs, and node 0 is the nearest that has.
    let with_cpus = |node: usize| if node == 2 { 0 } else { node };
    let fault = |task: &crate::task::Task, touch: Touch| {
        let _ = task
            .numa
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

/// `grp->footprint`: of what the process uses by the share of touched samples,
/// half is left in the next window.
fn smoke_numa_scan_estimates_the_pages_in_use() -> TestResult {
    let mut scan = Scan::at(0x1000);
    if scan.end_window(1000) != 0 {
        return TestResult::Fail("pages in use without a sample");
    }
    // Samples, how many are touched, and then `old - old / 2 + new`.
    for (sampled, touched, footprint) in [
        (32, 8, 250),
        (32, 0, 125),
        // More touches than samples: some are from the window before.
        (32, 40, 1063),
        // The end of a pass over few pages.
        (3, 1, 532 + 333),
    ] {
        for _ in 0..sampled {
            if scan.window_full() {
                return TestResult::Fail("a window ended early");
            }
            scan.sample();
        }
        if scan.window_full() != (sampled == 32) {
            return TestResult::Fail("a window does not end with its last sample");
        }
        for _ in 0..touched {
            scan.sample_touched();
        }
        if scan.end_window(1000) != footprint {
            return TestResult::Fail("not the pages in use");
        }
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_numa_scan_estimates_the_pages_in_use);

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

/// `update_task_scan_period` and `task_scan_{min,max,start}`.
fn smoke_numa_scan_period_follows_locality() -> TestResult {
    // Small, and four windows of 256 MiB.
    let big = 4 << (28 - 12);
    if (scan_min(0), scan_max(0, None), scan_start(0, None)) != (1000, 60_000, 1000)
        || (scan_min(big), scan_max(big, None)) != (250, 15_000)
        || scan_min(1 << 30) != 100
    {
        return TestResult::Fail("the bounds of the period differ from Linux's");
    }
    let periods = TaskNuma::default();
    let mut state = State::default();
    let update = |state: &mut State, locality: [u64; 3], types: [u64; 2]| {
        state.locality = locality;
        let wait = state.update_scan_period(types, 0, &periods);
        (periods.scan_period(), wait)
    };
    // No faults: twice as long, and the address space waits.
    if update(&mut state, [0; 3], [0, 0]) != (2000, Some(2000)) {
        return TestResult::Fail("no faults did not slow the scan");
    }
    // Private: three slots of a tenth longer.
    if update(&mut state, [5, 5, 0], [0, 10]) != (2600, None) || state.locality != [0; 3] {
        return TestResult::Fail("private faults did not slow the scan");
    }
    // Shared and remote: four tenths shorter.
    if update(&mut state, [7, 3, 0], [10, 0]) != (1560, None) {
        return TestResult::Fail("remote shared faults did not speed up the scan");
    }
    // Mostly local and shared: one slot longer.
    if update(&mut state, [3, 7, 0], [10, 0]) != (1716, None) {
        return TestResult::Fail("local shared faults did not slow the scan");
    }
    if update(&mut state, [9, 1, 0], [10, 0]) != (1000, None) {
        return TestResult::Fail("the period went below its least");
    }
    // A failed migration.
    if update(&mut state, [9, 1, 1], [10, 0]) != (2000, Some(2000)) || state.locality != [0; 3] {
        return TestResult::Fail("a failed migration did not slow the scan");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_numa_scan_period_follows_locality);

/// `NUMA_CPU`: where a group's tasks run when they fault, weighed by their CPU
/// time, makes the nodes where it is active, and a shared fault within them is
/// local.
fn smoke_numa_cpu_faults_make_active_nodes() -> TestResult {
    let mut group = GroupState::default();
    group.cpu_faults[0] = [2, 7];
    group.cpu_faults[1] = [0, 4];
    group.cpu_faults[2] = [0, 3];
    group.count_active_nodes(|node| node < NODES);
    if (group.max_faults_cpu, group.active_nodes) != (9, 2)
        || !group.is_active(1)
        || group.is_active(2)
    {
        return TestResult::Fail("the active nodes differ from Linux's");
    }
    // A pass weighs what was found by the share of the time the task ran.
    let mut state = State {
        passes: 1,
        locality: [1, 2, 0],
        last_placement: 1_000,
        last_runtime: 500,
        ..State::default()
    };
    state.cpu_found[1] = [0, 3];
    state.cpu_faults[1] = [0, 8];
    let periods = TaskNuma::default();
    let touch = Touch {
        node: 1,
        migrated: false,
        last: None,
        running: 0,
        passes: 2,
        writable: true,
        cpu_node: 1,
        local: true,
        migrate_failed: false,
        runtime_ns: 500 + 4_000,
        exec_start_ns: 1_000 + 8_000,
        load_sum: 0,
        rss_pages: 0,
    };
    let _ = state.place(&touch, |node| node, &periods);
    // It ran for half of the time, and three of the four faults were on node 1.
    let weighed = ((4_000u64 << 16) / 8_001) * 3 / 4;
    if state.cpu_faults[1] != [0, 4 + weighed] || state.cpu_found != Faults::default() {
        return TestResult::Fail("the CPU faults were not weighed by the CPU time");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_numa_cpu_faults_make_active_nodes);
