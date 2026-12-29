// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2009 Red Hat Inc, Peter Zijlstra
// Copyright (C) 2009-2010 Frederic Weisbecker <fweisbec@gmail.com>
// Linux sources for portions of this file:
// - kernel/trace/trace_event_perf.c (GPL-2.0)
// - kernel/events/core.c (GPL-2.0)
// - kernel/trace/bpf_trace.c (GPL-2.0-only)
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-24. Which events a tracepoint hit is for, what each
// makes of it and in which order (perf_tp_event, perf_tp_event_match,
// perf_swevent_event, __perf_event_overflow, perf_trace_run_bpf_submit,
// trace_call_bpf) is adapted from those files. Linux writes the sample to the
// ring from the hit itself; NARF stages what only the hit can see and writes the
// record a little later.

//! Tracepoint events: the consumer of [`narf_lib::tracepoint`].
//!
//! A tracepoint can be hit with any lock held, a run queue's too. So a hit
//! ([`hand_on`]) masks interrupts and then neither allocates nor wakes anybody,
//! and the one lock it takes is that of an event's period, which nobody holds
//! for longer than a few instructions and never while a tracepoint is hit
//! ([`unobserved`]). It counts at once and stages samples in a ring of its CPU.
//!
//! The events are found through [`EVENT_BUCKETS`]: lists that never change. A
//! writer puts another list in place and frees the old one when no hit can still
//! look at it ([`quiesce`]).
//!
//! The staged samples go to the events' rings from a task ([`read_staged`]), or
//! from the CPU that staged them as soon as it holds no lock ([`raised_work`]),
//! or from whoever wants to see them in their rings ([`drain`]). What BPF programs
//! write to events ([`output`]) goes with them.

use super::callchain::program::Place;
use super::callchain::{
    cookie_part, running_user_regs, state_of_words, state_words, Share, Site, TraceContext,
    STATE_WORDS,
};
use super::*;
#[path = "perf_bpf_output.rs"]
pub(super) mod output;
#[cfg(feature = "kernel-test")]
#[path = "perf_trace_tests.rs"]
mod tests;
use narf_bpf::interp::Outcome;
use narf_bpf::map::MapKind;
use narf_bpf::prog::BpfProg;
use narf_lib::deferred_wake::{self, Work};
use narf_lib::percpu::{current_cpu, MAX_CPUS};
use narf_lib::sync::{without_interrupts, OnceLock};
use narf_lib::tracepoint::filter::{self, Filter, FilterError};
use narf_lib::tracepoint::{self, format, Emission, TaskInfo, Tp};
use narf_linux_perf_uapi::{PERF_RECORD_THROTTLE, PERF_RECORD_UNTHROTTLE};

/// The first of the ids that are not those of [`narf_lib::tracepoint`]: the
/// typed events and named probes of `narf-tracing`, whose records have no
/// common fields.
const OWN_IDS: u64 = 0x1_0000;

/// Whose hits an event gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scope {
    /// Those on this CPU.
    Cpu(usize),
    /// Those of this task.
    Task(u64),
}

/// The part of a tracepoint event that a hit looks at.
pub(super) struct TraceEvent {
    /// [`PerfEventFile::id`].
    id: u64,
    /// `attr.config`: the tracepoint.
    config: u64,
    /// The one CPU that a task event counts on, or -1.
    cpu: i32,
    /// Counts the tasks of a cgroup below the root.
    of_cgroup: bool,
    /// The task of the cgroup that has the event in its context or, if none
    /// does now, had it last.
    holder: AtomicU64,
    held: AtomicBool,
    /// What a sample holds of the context.
    needs: Needs,
    /// `is_sampling_event`.
    sampling: bool,
    /// Samples its period and has no frequency.
    every: bool,
    exclude_kernel: bool,
    /// Has a SIGTRAP coming with each sample.
    sigtrap: bool,
    /// Uses CLOCK_MONOTONIC.
    monotonic: bool,
    /// The id of its group's leader, the one that a throttle is reported for.
    group: u64,
    /// `PERF_EVENT_STATE_ACTIVE` where it is found.
    enabled: AtomicBool,
    /// The budget of `PERF_EVENT_IOC_REFRESH` is used up: stopped, until the
    /// drain has disabled the event.
    spent: AtomicBool,
    /// `event->count`, from the open on.
    pub(super) count: AtomicU64,
    /// The samples that were not staged for want of room.
    lost: AtomicU64,
    /// `event->event_limit`.
    pub(super) limit: AtomicU32,
    /// Only to be locked in [`unobserved`].
    meter: IrqSafeSpinLock<rate::TraceMeter>,
    /// `event->filter`.
    filter: OnceLock<Filter>,
}

/// `perf_trace_init` or, for NARF's own ids, whether there is anything to
/// observe.
pub(super) fn open(
    attr: &PerfEventAttr,
    id: u64,
    (cpu, of_cgroup): (i32, bool),
    (period, frequency): (u64, u64),
    monotonic: bool,
    group: u64,
) -> Result<Arc<TraceEvent>, i64> {
    install();
    let sampling = period != 0;
    if sampling {
        if !ensure_buffers() {
            return Err(ENOMEM);
        }
        ensure_reader();
    }
    let has = |flag: u64| attr.flags & flag != 0;
    let needs = if sampling {
        Needs::of(attr)
    } else {
        Needs::default()
    };
    // Before the event exists: its Drop gives it back.
    if let Some(id) = linux_id(attr.config) {
        if !tracepoint::use_event(id, true) {
            return Err(EINVAL);
        }
    }
    let event = Arc::new(TraceEvent {
        id,
        config: attr.config,
        cpu,
        of_cgroup,
        holder: AtomicU64::new(NO_TASK),
        held: AtomicBool::new(false),
        needs,
        sampling,
        every: attr.sample_type & PERF_SAMPLE_PERIOD != 0,
        exclude_kernel: has(PERF_ATTR_FLAG_EXCLUDE_KERNEL),
        sigtrap: has(PERF_ATTR_FLAG_SIGTRAP),
        monotonic,
        group,
        enabled: AtomicBool::new(false),
        spent: AtomicBool::new(false),
        count: AtomicU64::new(0),
        lost: AtomicU64::new(0),
        limit: AtomicU32::new(0),
        meter: IrqSafeSpinLock::new(rate::TraceMeter::new(period, frequency)),
        filter: OnceLock::new(),
    });
    hold_context(event.needs);
    Ok(event)
}

/// Have hits keep what `needs` asks for, until [`release_context`].
fn hold_context(needs: Needs) {
    if needs.any() {
        let _registry = EVENTS.lock();
        CONTEXT_EVENTS.fetch_add(1, Ordering::Relaxed);
        let all = Needs::unpack(ALL_NEEDS.load(Ordering::Relaxed)).and(needs);
        ALL_NEEDS.store(all.pack(), Ordering::Release);
    }
}

/// The end of [`hold_context`] with the same `needs`. Not with [`EVENTS`]
/// locked.
fn release_context(needs: Needs) {
    if needs.any() {
        let _registry = EVENTS.lock();
        if CONTEXT_EVENTS.fetch_sub(1, Ordering::Relaxed) == 1 {
            ALL_NEEDS.store(0, Ordering::Release);
        }
    }
}

/// Whether `config` is the id of a tracepoint. There is no telling which of
/// their own ids `narf-tracing`'s events use.
pub(super) fn exists(config: u64) -> bool {
    match linux_id(config) {
        Some(id) => format::name_of(id).is_some(),
        None => config >= OWN_IDS,
    }
}

/// `config` as an id of [`narf_lib::tracepoint`].
fn linux_id(config: u64) -> Option<u16> {
    u16::try_from(config).ok()
}

/// `perf_trace_destroy`.
impl Drop for TraceEvent {
    fn drop(&mut self) {
        if let Some(id) = linux_id(self.config) {
            let _ = tracepoint::use_event(id, false);
        }
        // Nobody drops the last reference with the lock held.
        release_context(self.needs);
    }
}

impl TraceEvent {
    /// `perf_swevent_start`.
    pub(super) fn start(&self) {
        self.spent.store(false, Ordering::Release);
        self.enabled.store(true, Ordering::Release);
    }

    /// `perf_swevent_stop`.
    pub(super) fn stop(&self) {
        self.enabled.store(false, Ordering::Release);
    }

    /// `perf_cgroup_switch`: the task `holder`, or [`NO_TASK`], has this event of
    /// its cgroup in its context.
    pub(super) fn set_holder(&self, holder: u64) {
        if holder != NO_TASK {
            self.holder.store(holder, Ordering::Release);
        }
        self.held.store(holder != NO_TASK, Ordering::Release);
    }

    /// The task `task` is not in the event's cgroup any more.
    #[cfg(feature = "cgroup")]
    pub(super) fn drop_holder(&self, task: u64) {
        let _ = self
            .holder
            .compare_exchange(task, NO_TASK, Ordering::AcqRel, Ordering::Relaxed);
    }

    /// `perf_cgroup_match`: whether an event of the hit's CPU is active for it.
    /// A task that has just left the CPU counts as there still, as it does in
    /// `__schedule`.
    fn is_here(&self, hit: &Hit<'_>) -> bool {
        !self.of_cgroup
            || (hit.current.task != 0
                && self.holder.load(Ordering::Acquire) == hit.current.task
                && (hit.left || self.held.load(Ordering::Acquire)))
    }

    /// `_perf_event_period`.
    pub(super) fn set_period(&self, value: u64) {
        unobserved(|| self.meter.lock().set(value));
    }

    /// `perf_event_set_filter`.
    pub(super) fn set_filter(&self, text: &str) -> Result<(), i64> {
        let id = linux_id(self.config).ok_or(EINVAL)?;
        if self.filter.get().is_some() {
            return Err(EEXIST);
        }
        let format = format::describe(id).ok_or(EINVAL)?;
        let filter = Filter::compile(&format, text, narf_filesystem::tracefs::kernel_function)
            .map_err(|FilterError(errno)| i64::from(errno))?;
        self.filter.set(filter).map_err(|_| EEXIST)
    }
}

// ── What a hit finds its events by ──────────────────────────────────

/// An event in a list.
#[derive(Clone)]
struct Node {
    scope: Scope,
    event: Arc<TraceEvent>,
    /// The part of the event's count that was counted here.
    hits: Arc<AtomicU64>,
}

/// A program of a tracepoint (`event->tp_event->prog_array`).
#[derive(Clone)]
struct Program {
    config: u64,
    /// The event it was attached with.
    event: u64,
    prog: Arc<BpfProg>,
    /// `bpf_cookie`.
    cookie: u64,
    /// The program looks at the call stack, which a task that leaves the CPU
    /// has to be asked for before.
    _stacks: Option<Arc<KeptStacks>>,
}

/// While it lives, hits keep call stacks as long as a program may ask for.
struct KeptStacks(Needs);

impl KeptStacks {
    fn new(needs: Needs) -> Self {
        hold_context(needs);
        Self(needs)
    }
}

impl Drop for KeptStacks {
    fn drop(&mut self) {
        release_context(self.0);
    }
}

/// One list, or null for an empty one. Its content never changes.
type Bucket<T> = AtomicPtr<TcbChunks<T>>;

const EVENT_BUCKET_COUNT: usize = 4096;
static EVENT_BUCKETS: [Bucket<Node>; EVENT_BUCKET_COUNT] =
    [const { AtomicPtr::new(core::ptr::null_mut()) }; EVENT_BUCKET_COUNT];

const PROGRAM_BUCKET_COUNT: usize = 256;
static PROGRAM_BUCKETS: [Bucket<Program>; PROGRAM_BUCKET_COUNT] =
    [const { AtomicPtr::new(core::ptr::null_mut()) }; PROGRAM_BUCKET_COUNT];

/// A published event.
struct Entry {
    trace: Arc<TraceEvent>,
    file: TcbWeak<PerfEventFile>,
    /// Where hits find it, and what each place has counted ([`Node::hits`]). A
    /// task is credited with its part when it leaves the event ([`untrack`]).
    places: TcbChunks<(Scope, Arc<AtomicU64>)>,
}

impl Entry {
    fn place(&self, scope: Scope) -> Option<usize> {
        self.places.iter().position(|&(known, _)| known == scope)
    }
}

/// The published tracepoint events by id. Who holds the lock writes the
/// buckets. No hit takes it, on this CPU or another.
static EVENTS: IrqSafeSpinLock<BTreeMap<u64, Entry>> = IrqSafeSpinLock::new(BTreeMap::new());

fn event_bucket(config: u64, scope: Scope) -> &'static Bucket<Node> {
    let scope = match scope {
        Scope::Cpu(cpu) => !(cpu as u64),
        Scope::Task(task) => task,
    };
    let hash = (config ^ scope.rotate_left(32)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    &EVENT_BUCKETS[(hash >> 32) as usize % EVENT_BUCKET_COUNT]
}

fn program_bucket(config: u64) -> &'static Bucket<Program> {
    &PROGRAM_BUCKETS[config as usize % PROGRAM_BUCKET_COUNT]
}

/// The rows of the list in `bucket`.
///
/// # Safety
/// The caller hands on a hit ([`hand_on`]) or holds the lock of [`EVENTS`], and
/// does so while it uses the list.
unsafe fn list_of<T>(bucket: &Bucket<T>) -> impl Iterator<Item = &T> + Clone {
    let list = bucket.load(Ordering::SeqCst);
    // SAFETY: a list that is not null came out of a `Box`, and `edit` frees it
    // only after `quiesce`, with the lock held.
    unsafe { list.as_ref() }.into_iter().flatten()
}

/// Replace the list in `bucket` by what `change` makes of it. Returns the old
/// one, for the caller to drop once it holds no lock.
///
/// The caller holds the lock of [`EVENTS`].
fn edit<T: Clone>(
    bucket: &Bucket<T>,
    change: impl FnOnce(&mut TcbChunks<T>),
) -> Option<TcbChunks<T>> {
    // SAFETY: the lock is held, so nobody else replaces the list.
    let mut list: TcbChunks<T> = unsafe { list_of(bucket) }.cloned().collect();
    change(&mut list);
    let new = if list.is_empty() {
        core::ptr::null_mut()
    } else {
        Box::into_raw(Box::new(list))
    };
    let old = bucket.swap(new, Ordering::SeqCst);
    if old.is_null() {
        return None;
    }
    quiesce();
    // SAFETY: it came out of a `Box`, the swap took it out of the only place
    // that names it, and no hit that began before looks at it any more.
    Some(*unsafe { Box::from_raw(old) })
}

/// Wait until every hit that is being handed on now has been. For the holder of
/// the lock of [`EVENTS`], with interrupts masked by it.
fn quiesce() {
    let here = current_cpu();
    for (cpu, state) in CPUS.iter().enumerate().take(narf_lib::smp::cpu_id_bound()) {
        let sequence = state.sequence.load(Ordering::SeqCst);
        if cpu == here || sequence & 1 == 0 {
            continue;
        }
        while state.sequence.load(Ordering::SeqCst) == sequence {
            narf_lib::sync::service_masked_spin();
            core::hint::spin_loop();
        }
    }
}

/// Have hits find `file` where its context is.
pub(super) fn publish(file: &TcbArc<PerfEventFile>) {
    let target = file.target_task();
    let scope = if file.is_cgroup_event() || target == u64::MAX {
        Scope::Cpu(file.target_cpu() as usize)
    } else {
        Scope::Task(target)
    };
    add(file, scope);
}

/// `task` has the event `file` in its context from now on.
pub(super) fn track(task: u64, file: &TcbArc<PerfEventFile>) {
    add(file, Scope::Task(task));
}

fn add(file: &TcbArc<PerfEventFile>, scope: Scope) {
    let Some(trace) = &file.trace else {
        return;
    };
    let mut events = EVENTS.lock();
    let entry = events.entry(file.id).or_insert_with(|| Entry {
        trace: Arc::clone(trace),
        file: TcbArc::downgrade(file),
        places: TcbChunks::new(),
    });
    if entry.place(scope).is_some() {
        return;
    }
    let hits = Arc::new(AtomicU64::new(0));
    entry.places.push((scope, Arc::clone(&hits)));
    let old = edit(event_bucket(trace.config, scope), |list| {
        list.push(Node {
            scope,
            event: Arc::clone(trace),
            hits,
        });
    });
    drop(events);
    drop(old);
}

/// `task` does not have the event `id` in its context any more, and is credited
/// with what it counted. For a caller that holds none of the event's locks.
pub(super) fn untrack(task: u64, id: u64) {
    let scope = Scope::Task(task);
    let mut events = EVENTS.lock();
    let Some(entry) = events.get_mut(&id) else {
        return;
    };
    let Some(at) = entry.place(scope) else {
        return;
    };
    let (_, hits) = entry.places.swap_remove(at);
    let old = remove_node(entry.trace.config, scope, id);
    let file = entry.file.upgrade();
    drop(events);
    drop(old);
    if let Some(file) = file {
        // No hit adds to it any more.
        file.credit(task, hits.load(Ordering::Acquire));
    }
}

/// `task` leaves its perf context ("task_ctx_sched_out"): nothing it does from
/// here on is for the events there.
pub(super) fn leave(task: u64) {
    let scope = Scope::Task(task);
    let ids: TcbChunks<u64> = EVENTS
        .lock()
        .iter()
        .filter(|(_, entry)| entry.place(scope).is_some())
        .map(|(&id, _)| id)
        .collect();
    for id in ids {
        untrack(task, id);
    }
}

/// What `task` counted of the event `id` and has not been credited with yet.
pub(super) fn hits_of(task: u64, id: u64) -> u64 {
    let events = EVENTS.lock();
    let Some(entry) = events.get(&id) else {
        return 0;
    };
    entry.place(Scope::Task(task)).map_or(0, |at| {
        let (_, hits) = &entry.places[at];
        hits.load(Ordering::Acquire)
    })
}

/// `_perf_event_reset` of the parts of the tasks.
pub(super) fn forget_hits(id: u64) {
    if let Some(entry) = EVENTS.lock().get(&id) {
        for (_, hits) in &entry.places {
            hits.store(0, Ordering::Release);
        }
    }
}

fn remove_node(config: u64, scope: Scope, id: u64) -> Option<TcbChunks<Node>> {
    edit(event_bucket(config, scope), |list| {
        list.retain(|node| node.scope != scope || node.event.id != id);
    })
}

/// The event `id` goes away.
pub(super) fn forget(id: u64) {
    let mut events = EVENTS.lock();
    let Some(entry) = events.remove(&id) else {
        return;
    };
    for &(scope, _) in &entry.places {
        // The entry still has the event, so no list is the last to do.
        drop(remove_node(entry.trace.config, scope, id));
    }
    drop(events);
    drop(entry);
}

/// The task `task` has another cgroup.
#[cfg(feature = "cgroup")]
pub(super) fn cgroup_changed(task: u64) {
    for entry in EVENTS.lock().values() {
        entry.trace.drop_holder(task);
    }
}

/// `perf_event_attach_bpf_prog`: run `prog` at every hit of the tracepoint of
/// the event `file`, which has none yet.
pub(super) fn attach_program(
    file: &PerfEventFile,
    prog: Arc<BpfProg>,
    cookie: u64,
) -> Result<(), i64> {
    /// `BPF_TRACE_MAX_PROGS`.
    const MAX_PROGRAMS: usize = 64;
    let config = file.attr.config;
    // Before the lock, which it takes, and so dropped after it.
    let stacks = if prog.walks_stack() || prog.has_map_of(MapKind::PerfEventArray) {
        if !ensure_buffers() {
            return Err(ENOMEM);
        }
        Some(Arc::new(KeptStacks::new(Needs::of_stacks(
            prog.stack_depth(),
        ))))
    } else {
        None
    };
    let events = EVENTS.lock();
    let bucket = program_bucket(config);
    // SAFETY: the lock is held.
    let list = unsafe { list_of(bucket) };
    if list.clone().any(|known| known.event == file.id) {
        return Err(EEXIST);
    }
    let mut own = list.filter(|known| known.config == config);
    if own.clone().count() >= MAX_PROGRAMS {
        return Err(E2BIG);
    }
    // bpf_prog_array_copy: "if (existing->prog == include_prog) return -EEXIST".
    if own.any(|known| Arc::ptr_eq(&known.prog, &prog)) {
        return Err(EEXIST);
    }
    let old = edit(bucket, |list| {
        list.push(Program {
            config,
            event: file.id,
            prog,
            cookie,
            _stacks: stacks,
        });
    });
    drop(events);
    drop(old);
    Ok(())
}

/// `perf_event_detach_bpf_prog`.
pub(super) fn detach_program(config: u64, id: u64) {
    if program_bucket(config).load(Ordering::Acquire).is_null() {
        return;
    }
    let events = EVENTS.lock();
    let old = edit(program_bucket(config), |list| {
        list.retain(|known| known.event != id);
    });
    drop(events);
    drop(old);
}

/// `event->prog`.
pub(super) fn program_of(file: &PerfEventFile) -> Option<Arc<BpfProg>> {
    let _events = EVENTS.lock();
    // SAFETY: the lock is held.
    unsafe { list_of(program_bucket(file.attr.config)) }
        .find(|known| known.event == file.id)
        .map(|known| Arc::clone(&known.prog))
}

/// The ids of the programs of the tracepoint `config`, in the order they run
/// (`perf_event_query_prog_array`).
pub(super) fn program_ids(config: u64) -> Vec<u32> {
    let _events = EVENTS.lock();
    // SAFETY: the lock is held.
    unsafe { list_of(program_bucket(config)) }
        .filter(|known| known.config == config)
        .map(|known| known.prog.id)
        .collect()
}

// ── The CPUs ────────────────────────────────────────────────────────

/// Words of a CPU's ring, 512 KiB. A power of two.
const RING_WORDS: usize = 1 << 16;
/// A ring this full is emptied by its own CPU.
const RING_URGENT: usize = RING_WORDS / 4;

/// What [`raised_work`] is to do.
const EMPTY_RING: u32 = 1;
const WAKE_READER: u32 = 2;

#[repr(align(64))]
struct CpuTrace {
    /// Odd while a hit is handed on here, or [`unobserved`] runs. What
    /// `perf_swevent_get_recursion_context` is in Linux.
    sequence: AtomicU64,
    ring: AtomicPtr<u64>,
    contexts: AtomicPtr<Contexts>,
    /// Words written to the ring and read from it, ever.
    head: AtomicU64,
    tail: AtomicU64,
    /// Somebody empties the ring.
    reading: AtomicBool,
    work: AtomicU32,
}

static CPUS: [CpuTrace; MAX_CPUS] = [const {
    CpuTrace {
        sequence: AtomicU64::new(0),
        ring: AtomicPtr::new(core::ptr::null_mut()),
        contexts: AtomicPtr::new(core::ptr::null_mut()),
        head: AtomicU64::new(0),
        tail: AtomicU64::new(0),
        reading: AtomicBool::new(false),
        work: AtomicU32::new(0),
    }
}; MAX_CPUS];

/// Only the CPU looks at its own, with its sequence odd.
struct Contexts {
    /// Of the hit at hand.
    here: TraceContext,
    /// Of the task that is about to leave the CPU, with the address it did it
    /// at.
    left: TraceContext,
    left_ip: u64,
    left_task: u64,
}

/// Open events whose samples hold more of the context than its address, and
/// what they hold, all taken together. Written with [`EVENTS`] locked.
static CONTEXT_EVENTS: AtomicUsize = AtomicUsize::new(0);
static ALL_NEEDS: AtomicU64 = AtomicU64::new(0);
/// Some event has [`TraceEvent::lost`].
static LOST: AtomicBool = AtomicBool::new(false);

/// Allocate, on every CPU that can run, what a hit writes to. As with
/// [`ensure_sample_rings`], nobody takes it back.
fn ensure_buffers() -> bool {
    let Ok(ring) = core::alloc::Layout::array::<u64>(RING_WORDS) else {
        return false;
    };
    let contexts = core::alloc::Layout::new::<Contexts>();
    CPUS.iter()
        .take(narf_lib::smp::cpu_id_bound())
        .all(|cpu| ensure(&cpu.ring, ring) && ensure(&cpu.contexts, contexts))
}

/// Have `slot` point to zeroed memory of this `layout`, that of a `T` or of an
/// array of them, for which zeros must be a valid value.
pub(super) fn ensure<T>(slot: &AtomicPtr<T>, layout: core::alloc::Layout) -> bool {
    if !slot.load(Ordering::Acquire).is_null() {
        return true;
    }
    // SAFETY: no caller's `layout` has size 0.
    let memory = unsafe { alloc::alloc::alloc_zeroed(layout) }.cast::<T>();
    if memory.is_null() {
        return false;
    }
    let null = core::ptr::null_mut();
    if slot
        .compare_exchange(null, memory, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        // SAFETY: allocated above with `layout`, never published.
        unsafe { alloc::alloc::dealloc(memory.cast(), layout) };
    }
    true
}

/// Run `f` with interrupts masked and this CPU's sequence odd, or return `None`
/// when it is odd already.
fn exclusively<R>(f: impl FnOnce(usize) -> R) -> Option<R> {
    without_interrupts(|| {
        let cpu = current_cpu();
        let sequence = &CPUS.get(cpu)?.sequence;
        let before = sequence.load(Ordering::Relaxed);
        if before & 1 != 0 {
            return None;
        }
        sequence.store(before + 1, Ordering::SeqCst);
        let result = f(cpu);
        sequence.store(before + 2, Ordering::SeqCst);
        Some(result)
    })
}

/// Run `f` while this CPU's hits are dropped: `f` locks what a hit locks, and
/// the locks have tracepoints themselves.
fn unobserved<R>(mut f: impl FnMut() -> R) -> R {
    // `None`: a hit is being handed on, so others are dropped anyway.
    exclusively(|_| f()).unwrap_or_else(f)
}

// ── A hit ───────────────────────────────────────────────────────────

fn install() {
    static INSTALLED: AtomicBool = AtomicBool::new(false);
    if INSTALLED.swap(true, Ordering::AcqRel) {
        return;
    }
    deferred_wake::set_work(Work::TraceRecords, raised_work);
    tracepoint::set_context_keeper(keep_context);
    tracepoint::set_consumer(consume);
    narf_tracing::install_event_observer(observe);
    narf_tracing::install_probe_observer(observe_probe);
}

/// The frame pointer of the calling function.
#[inline(always)]
pub(super) fn frame_pointer() -> u64 {
    let frame: u64;
    // SAFETY: a register read.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("mov {}, rbp", out(reg) frame, options(nomem, nostack, preserves_flags));
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("mov {}, x29", out(reg) frame, options(nomem, nostack, preserves_flags));
    }
    frame
}

/// The task that runs here, in a kernel test the one that the test plays.
pub(super) fn running_task() -> TaskInfo {
    let running = narf_scheduler::task_trace::current_info();
    #[cfg(feature = "kernel-test")]
    {
        let played = current_task_id();
        if played != narf_scheduler::current_task_id().raw() {
            return TaskInfo {
                task: played,
                pid: played as i32,
                tgid: played as i32,
                ..running
            };
        }
    }
    running
}

/// `perf_trace_buf_submit` or `perf_trace_run_bpf_submit`.
fn consume(emission: Emission<'_>) {
    // The code that an NMI interrupted may be here itself.
    if narf_interrupts::in_nmi() {
        return;
    }
    let irqs_off = !narf_arch::interrupts_enabled();
    exclusively(|cpu| {
        let running = running_task();
        let current = emission.current.copied().unwrap_or(running);
        // One that runs on tells of itself too, of its CPU time at a tick.
        let left = current.task != running.task;
        let record = emission.record;
        // tracing_generic_entry_update.
        let (flags, preempt_count) = narf_scheduler::task_trace::context_flags(irqs_off);
        record[..2].copy_from_slice(&emission.id.to_ne_bytes());
        record[2] = flags;
        record[3] = preempt_count;
        record[4..tracepoint::COMMON_BYTES].copy_from_slice(&current.pid.to_ne_bytes());
        hand_on(&mut Hit {
            cpu,
            config: u64::from(emission.id),
            count: emission.count,
            about_reader: is_about_reader(emission.id, record, &current, emission.target),
            record,
            left,
            current,
            target: emission.target,
            user_mode: emission.user_mode,
            site: Site {
                frame: emission.frame,
                // The one in the event's function.
                skip: 1,
            },
            time: narf_time::local_clock(),
            context: None,
        });
        if left && emission.id == Tp::SchedSwitch.id() {
            // What was kept is about this departure and no later one.
            let contexts = CPUS[cpu].contexts.load(Ordering::Acquire);
            if !contexts.is_null() {
                // SAFETY: as in `Hit::find_context`.
                unsafe { (*contexts).left_task = 0 };
            }
        }
    });
}

/// A hit of one of `narf-tracing`'s own events.
#[inline(never)]
fn observe(config: u64, record: &[u8]) {
    if narf_interrupts::in_nmi() || record.len() > tracepoint::MAX_RECORD {
        return;
    }
    let frame = frame_pointer();
    exclusively(|cpu| {
        hand_on(&mut Hit {
            cpu,
            config,
            count: 1,
            about_reader: false,
            record,
            left: false,
            current: running_task(),
            target: 0,
            user_mode: false,
            site: Site { frame, skip: 1 },
            time: narf_time::local_clock(),
            context: None,
        });
    });
}

fn observe_probe(probe: u32, args: narf_tracing::ProbeArgs) {
    let mut bytes = [0; 32];
    for (chunk, value) in bytes.chunks_exact_mut(8).zip(args.words()) {
        chunk.copy_from_slice(&value.to_ne_bytes());
    }
    observe(u64::from(probe), &bytes);
}

/// One tracepoint hit.
struct Hit<'a> {
    cpu: usize,
    config: u64,
    count: u64,
    record: &'a [u8],
    /// `current` is a task that has just left the CPU.
    left: bool,
    current: TaskInfo,
    /// As [`Emission::target`].
    target: u64,
    user_mode: bool,
    site: Site,
    /// `local_clock`.
    time: u64,
    /// The address, and where its context is, once a sample has asked.
    context: Option<(u64, Option<*const TraceContext>)>,
    /// It comes from reading the samples, so it is no reason to do that.
    about_reader: bool,
}

/// `perf_tp_event`, after the programs of the tracepoint had their say. For
/// [`exclusively`].
fn hand_on(hit: &mut Hit<'_>) {
    if !programs_allow(hit) {
        return;
    }
    let cgroup = captured_cgroup_id(hit.current.task);
    let here = Scope::Cpu(hit.cpu);
    // SAFETY: a hit is being handed on.
    for node in unsafe { list_of(event_bucket(hit.config, here)) } {
        let event = &node.event;
        if node.scope == here && event.config == hit.config && event.is_here(hit) {
            hit.give(node, cgroup);
        }
    }
    if hit.current.task != 0 {
        hit.give_task(hit.current.task, cgroup, false);
    }
    if hit.target != 0 && hit.target != hit.current.task {
        hit.give_task(hit.target, cgroup, true);
    }
}

/// `trace_call_bpf`: run the tracepoint's programs, in the order they came.
/// Whether the hit is still to be counted and sampled.
fn programs_allow(hit: &Hit<'_>) -> bool {
    // SAFETY: a hit is being handed on.
    let list = unsafe { list_of(program_bucket(hit.config)) };
    let mut own = list
        .filter(|program| program.config == hit.config)
        .peekable();
    if own.peek().is_none() {
        return true;
    }
    // "since some bpf program is already running on this cpu, don't call into
    // another bpf program (same or different) and don't send kprobe event into
    // ring-buffer, so return zero here"
    let Some(_active) = narf_bpf::perf::activate() else {
        for program in own {
            program.prog.count_miss();
        }
        return false;
    };
    // bpf_prog_run_array: "u32 ret = 1;" and "ret &= run_prog(prog, ctx);".
    let mut all = 1;
    for program in own {
        all &= run_program(program, hit);
    }
    all != 0
}

fn run_program(program: &Program, hit: &Hit<'_>) -> u32 {
    let (prog, record) = (&program.prog, hit.record);
    let outcome = if prog.linux_prog_type() == Some(narf_bpf::prog::BPF_PROG_TYPE_TRACEPOINT) {
        let site = bpf::CallSite::of_hit(hit.place(), hit.current, program.cookie);
        prog.run_tracepoint_at(record, Some(&site))
    } else {
        // One of `narf-tracing`'s own events, whose context is its arguments.
        let mut ctx = [0u64; narf_bpf::interp::MAX_CTX_WORDS];
        let mut words = 0;
        for (to, from) in ctx.iter_mut().zip(record.chunks_exact(8)) {
            let mut word = [0u8; 8];
            word.copy_from_slice(from);
            *to = u64::from_ne_bytes(word);
            words += 1;
        }
        prog.run_atomic(ctx, words)
    };
    match outcome {
        Some(Outcome::Returned(value)) => value as u32,
        // A program that could not run to its end decides nothing.
        Some(Outcome::Trapped(_)) | None => u32::MAX,
    }
}

impl Hit<'_> {
    /// The events in the context of `task`. `other`: it does not run here.
    fn give_task(&mut self, task: u64, cgroup: u64, other: bool) {
        let scope = Scope::Task(task);
        // SAFETY: a hit is being handed on.
        for node in unsafe { list_of(event_bucket(self.config, scope)) } {
            let event = &node.event;
            // event_filter_match.
            if node.scope != scope
                || event.config != self.config
                || (event.cpu >= 0 && event.cpu as usize != self.cpu)
            {
                continue;
            }
            if !other {
                self.give(node, cgroup);
            } else if !event.sigtrap {
                // __perf_tp_event_target_task. It makes no sample:
                // perf_swevent_event goes on only if "event->state ==
                // PERF_EVENT_STATE_ACTIVE", and the events of a task that does
                // not run are not.
                let _ = self.counts_for(node);
            }
        }
    }

    /// `perf_tp_event_match`, and the count of `perf_swevent_event`.
    fn counts_for(&self, node: &Node) -> bool {
        let event = &node.event;
        if !event.enabled.load(Ordering::Acquire)
            || event.spent.load(Ordering::Acquire)
            // perf_tp_event_match: "if (event->hw.state & PERF_HES_STOPPED)".
            || rate::group_throttled(self.cpu, event.group)
            || (event.exclude_kernel && !self.user_mode)
        {
            return false;
        }
        if let Some(filter) = event.filter.get() {
            let context = filter::Context {
                cpu: self.cpu,
                comm: &self.current.comm,
                read_user,
            };
            if !filter.matches(self.record, &context) {
                return false;
            }
        }
        event.count.fetch_add(self.count, Ordering::AcqRel);
        node.hits.fetch_add(self.count, Ordering::AcqRel);
        true
    }

    /// `perf_swevent_event` for an event that is active here.
    fn give(&mut self, node: &Node, cgroup: u64) {
        let event = &node.event;
        if !event.sampling {
            let _ = self.counts_for(node);
            return;
        }
        let max = LIMITS.max_samples_per_tick();
        let throttled = event.meter.lock().throttled(self.time);
        if throttled.1 {
            self.stage(event, cgroup, 0, 0, UNTHROTTLE);
        }
        if throttled.0 || !self.counts_for(node) {
            return;
        }
        let (samples, period, throttle) = {
            let mut meter = event.meter.lock();
            let (over, period) = meter.hit(self.time, self.count, event.every);
            let (samples, throttle) = meter.admit(self.time, over, max);
            (samples, period, throttle)
        };
        if samples == 0 {
            return;
        }
        if throttle {
            self.stage(event, cgroup, 0, 0, THROTTLE);
        }
        // __perf_event_overflow: "if (events && atomic_dec_and_test(
        // &event->event_limit))", for each.
        let mut taken = 0;
        let mut flags = 0;
        while taken < samples {
            taken += 1;
            if rate::take_from_budget(&event.limit) {
                event.spent.store(true, Ordering::Release);
                flags = SPENT;
                break;
            }
        }
        self.stage(event, cgroup, taken, period, flags);
    }

    /// Stage `samples` equal samples for `event`, or a record of its own.
    fn stage(&mut self, event: &TraceEvent, cgroup: u64, samples: u64, period: u64, flags: u32) {
        let about_event = flags & (THROTTLE | UNTHROTTLE) != 0;
        if about_event && event.group != event.id {
            // perf_event_throttle: "if (event == event->group_leader)".
            return;
        }
        let (ip, share) = if about_event {
            (0, Share::EMPTY)
        } else {
            let (ip, context) = self.context();
            // SAFETY: the context is one of this CPU's, which nobody changes
            // before this hit is done with.
            let context = context.map(|context| unsafe { &*context });
            (
                ip,
                context.map_or(Share::EMPTY, |context| context.share(event.needs)),
            )
        };
        let mut words = [0; reads::WORDS];
        let reads: &[u64] = if event.needs.reads() && !about_event {
            let staged = StagedReads::new();
            let own = core::iter::once((0, event.id));
            staged.stage_all(self.cpu, self.current.task, None, own);
            staged.copy(0, &mut words)
        } else {
            &[]
        };
        let staged = Staged {
            event: event.id,
            task: self.current.task,
            pid: self.current.tgid as u32,
            tid: self.current.pid as u32,
            time: self.time,
            clock_time: if event.monotonic {
                narf_time::monotonic_ns()
            } else {
                0
            },
            cgroup,
            period,
            samples: u32::try_from(samples).unwrap_or(u32::MAX),
            flags: flags | if self.user_mode { USER_MODE } else { 0 },
            ip,
            // No tracepoint is about an address.
            code_page_size: event.needs.pages(ip, 0).code_page_size,
            share,
            reads,
            raw: if about_event { &[] } else { self.record },
        };
        let Some(used) = staged.write(self.cpu) else {
            event.lost.fetch_add(samples, Ordering::AcqRel);
            LOST.store(true, Ordering::Release);
            // Without a ring there is nothing that this CPU could make room in.
            // The next drain, whoever's, reports what was lost.
            if !CPUS[self.cpu].ring.load(Ordering::Relaxed).is_null() {
                announce(self.cpu, EMPTY_RING);
            }
            return;
        };
        if event.sigtrap || flags & SPENT != 0 || used >= RING_URGENT {
            announce(self.cpu, EMPTY_RING);
        }
        if !self.about_reader {
            announce_to_reader(self.cpu);
        }
    }

    /// `perf_fetch_caller_regs` and what the open events want of the context.
    fn context(&mut self) -> (u64, Option<*const TraceContext>) {
        if let Some(known) = self.context {
            return known;
        }
        let found = self.find_context();
        self.context = Some(found);
        found
    }

    /// Where a program of the tracepoint finds the code that hit it.
    fn place(&self) -> Place<'_> {
        if !self.left {
            return Place::Running(self.site);
        }
        let contexts = CPUS[self.cpu].contexts.load(Ordering::Acquire);
        // SAFETY: as in `find_context`. Nobody changes them while the programs
        // of the hit run.
        let kept = unsafe { contexts.as_ref() }
            .filter(|kept| kept.left_task == self.current.task && self.current.task != 0);
        match kept {
            Some(kept) => Place::Left(kept.left_ip, Some(&kept.left)),
            None => Place::Left(self.site.ip(), None),
        }
    }

    fn find_context(&self) -> (u64, Option<*const TraceContext>) {
        let needs = Needs::unpack(ALL_NEEDS.load(Ordering::Acquire));
        let contexts = CPUS[self.cpu].contexts.load(Ordering::Acquire);
        if contexts.is_null() || !needs.any() {
            let user = if self.user_mode {
                running_user_regs(self.site.frame)
            } else {
                None
            };
            return (user.map_or_else(|| self.site.ip(), |user| user.ip), None);
        }
        // SAFETY: published by `ensure_buffers`, never freed, and only this CPU
        // uses it, here and in `keep_context`, which both hold its sequence.
        let contexts = unsafe { &mut *contexts };
        if self.left {
            let kept = contexts.left_task == self.current.task && self.current.task != 0;
            return if kept {
                (contexts.left_ip, Some(&raw const contexts.left))
            } else {
                (self.site.ip(), None)
            };
        }
        let ip = self.site.ip();
        contexts.here.capture(needs, self.site, ip, self.user_mode);
        (contexts.here.ip(), Some(&raw const contexts.here))
    }
}

/// The running task `task` is about to leave this CPU, `sched_switch` comes when
/// its stack is no longer the running one.
#[inline(never)]
fn keep_context(task: u64) {
    let needs = Needs::unpack(ALL_NEEDS.load(Ordering::Acquire));
    if !needs.any() || narf_interrupts::in_nmi() {
        return;
    }
    let site = Site {
        frame: frame_pointer(),
        skip: 1,
    };
    exclusively(|cpu| {
        let contexts = CPUS[cpu].contexts.load(Ordering::Acquire);
        if contexts.is_null() {
            return;
        }
        // SAFETY: as in `Hit::find_context`.
        let contexts = unsafe { &mut *contexts };
        contexts.left_ip = site.ip();
        contexts.left.capture(needs, site, contexts.left_ip, false);
        contexts.left_task = task;
    });
}

/// `FILTER_PTR_STRING` of a user address: a copy that takes no fault.
fn read_user(at: u64, to: &mut [u8]) -> usize {
    let space = narf_scheduler::try_current_address_space();
    let reader = (space.as_deref()).and_then(narf_memory::AddressSpace::nofault_reader);
    let Some(mut reader) = reader else {
        return 0;
    };
    reader.read(at, to)
}

// ── The staged samples ──────────────────────────────────────────────

/// The flags of a staged sample.
const SPENT: u32 = 1 << 0;
const THROTTLE: u32 = 1 << 1;
const UNTHROTTLE: u32 = 1 << 2;
const USER_MODE: u32 = 1 << 3;
const HAS_INTERRUPTED: u32 = 1 << 4;
const HAS_USER: u32 = 1 << 5;
/// It is of [`output`].
const OUTPUT: u32 = 1 << 6;

/// The words of a staged sample before its registers.
const HEAD_WORDS: usize = 15;
/// In place of a sample: go on at the start of the ring.
const WRAP: u64 = 0;

/// One staged sample.
struct Staged<'a> {
    event: u64,
    task: u64,
    pid: u32,
    tid: u32,
    time: u64,
    clock_time: u64,
    cgroup: u64,
    period: u64,
    samples: u32,
    flags: u32,
    ip: u64,
    /// `perf_sample_data::code_page_size`
    code_page_size: u64,
    share: Share<'a>,
    /// `PERF_SAMPLE_READ`, or nothing for the reader to read it.
    reads: &'a [u64],
    raw: &'a [u8],
}

/// Two halves of a word.
fn pair(low: u32, high: u32) -> u64 {
    u64::from(low) | (u64::from(high) << 32)
}

fn halves(word: u64) -> (u32, u32) {
    (word as u32, (word >> 32) as u32)
}

/// Where the next word goes.
struct Writer(*mut u64);

impl Writer {
    /// # Safety
    /// The words are the writer's own, and there are as many left.
    unsafe fn words(&mut self, words: &[u64]) {
        // SAFETY: the caller's contract.
        unsafe {
            core::ptr::copy_nonoverlapping(words.as_ptr(), self.0, words.len());
            self.0 = self.0.add(words.len());
        }
    }

    /// `bytes` in as many words as they take, the last one filled up with
    /// zeros.
    ///
    /// # Safety
    /// As [`Self::words`].
    unsafe fn bytes(&mut self, bytes: &[u8]) {
        let words = bytes.len().div_ceil(8);
        if words == 0 {
            return;
        }
        // SAFETY: the caller's contract.
        unsafe {
            self.0.add(words - 1).write(0);
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.0.cast::<u8>(), bytes.len());
            self.0 = self.0.add(words);
        }
    }
}

/// Take `count` words off the front of `words`.
fn take<'a>(words: &mut &'a [u64], count: usize) -> &'a [u64] {
    let (taken, rest) = words.split_at(count.min(words.len()));
    *words = rest;
    taken
}

/// Take what [`Writer::bytes`] made of `count` bytes.
fn take_bytes<'a>(words: &mut &'a [u64], count: usize) -> &'a [u8] {
    let taken = take(words, count.div_ceil(8));
    // SAFETY: initialised words, and no more bytes than they have.
    unsafe { core::slice::from_raw_parts(taken.as_ptr().cast::<u8>(), count.min(taken.len() * 8)) }
}

/// Take what [`state_words`] made, if `there`.
fn take_state(words: &mut &[u64], there: bool) -> Option<narf_interrupts::InterruptedUserState> {
    if !there {
        return None;
    }
    take(words, STATE_WORDS).first_chunk().map(state_of_words)
}

impl Staged<'_> {
    /// How many words it takes, with `raw` bytes in place of its own, and its
    /// flags.
    fn measure(&self, raw: usize) -> (usize, u32) {
        let mut flags = self.flags;
        let mut words = HEAD_WORDS
            + self.share.kernel_frames.len()
            + self.share.user_frames.len()
            + self.share.user_stack.len().div_ceil(8)
            + self.reads.len()
            + raw.div_ceil(8);
        for (state, flag) in [
            (self.share.interrupted, HAS_INTERRUPTED),
            (self.share.user, HAS_USER),
        ] {
            if state.is_some() {
                flags |= flag;
                words += STATE_WORDS;
            }
        }
        (words, flags)
    }

    /// Write all but the raw bytes, which come last.
    ///
    /// # Safety
    /// As [`Writer::words`], for the words that [`Self::measure`] told with the
    /// same `raw`.
    unsafe fn put(&self, to: &mut Writer, raw: usize) {
        let (words, flags) = self.measure(raw);
        let Share {
            interrupted,
            user,
            kernel_frames,
            user_frames,
            deferred,
            user_stack,
        } = self.share;
        // SAFETY: the caller's contract; `measure` counts just these.
        unsafe {
            to.words(&[
                words as u64,
                self.event,
                self.task,
                pair(self.pid, self.tid),
                self.time,
                self.clock_time,
                self.cgroup,
                self.period,
                pair(self.samples, flags),
                self.ip,
                pair(kernel_frames.len() as u32, user_frames.len() as u32),
                pair(user_stack.len() as u32, self.reads.len() as u32),
                raw as u64,
                deferred.first().copied().unwrap_or(0),
                self.code_page_size,
            ]);
            for state in [interrupted, user].into_iter().flatten() {
                to.words(&state_words(state));
            }
            to.words(kernel_frames);
            to.words(user_frames);
            to.bytes(user_stack);
            to.words(self.reads);
        }
    }

    /// Put it in the ring of `cpu`, the running CPU. Returns how many words are
    /// in the ring, or `None` when there was no room.
    fn write(&self, cpu: usize) -> Option<usize> {
        let this = CPUS.get(cpu)?;
        let ring = this.ring.load(Ordering::Acquire);
        if ring.is_null() {
            return None;
        }
        let (words, _) = self.measure(self.raw.len());
        let head = this.head.load(Ordering::Relaxed);
        let used = head.wrapping_sub(this.tail.load(Ordering::Acquire)) as usize;
        let at = head as usize % RING_WORDS;
        // A sample is in one piece.
        let gap = if at + words > RING_WORDS {
            RING_WORDS - at
        } else {
            0
        };
        if used + gap + words > RING_WORDS {
            return None;
        }
        // SAFETY: the reader keeps to what is between `tail` and `head`, and
        // this CPU is the only writer, with its sequence held. The words written
        // are `words` from `at`, or from the start if they do not fit there.
        unsafe {
            let mut to = Writer(ring.add(at));
            if gap != 0 {
                to.words(&[WRAP]);
                to = Writer(ring);
            }
            self.put(&mut to, self.raw.len());
            to.bytes(self.raw);
        }
        // SeqCst: `announce_to_reader` looks at NEWS after this.
        this.head
            .store(head.wrapping_add((gap + words) as u64), Ordering::SeqCst);
        Some(used + gap + words)
    }
}

/// Have this CPU do `work` as soon as it holds no lock.
fn announce(cpu: usize, work: u32) {
    if CPUS[cpu].work.load(Ordering::Relaxed) & work != work {
        CPUS[cpu].work.fetch_or(work, Ordering::Release);
    }
    deferred_wake::raise_work(Work::TraceRecords);
}

fn raised_work() {
    let cpu = current_cpu();
    let Some(this) = CPUS.get(cpu) else {
        return;
    };
    let work = this.work.swap(0, Ordering::AcqRel);
    if work & WAKE_READER != 0 {
        READER.set(1, 0);
    }
    if work & EMPTY_RING != 0 {
        drain_cpus(cpu..cpu + 1);
    }
}

/// There are staged samples that the reader has not looked for.
static NEWS: AtomicBool = AtomicBool::new(false);
/// The reader has been told, or is waiting for more to come together.
static KICKED: AtomicBool = AtomicBool::new(false);
static READER: narf_lib::readiness::Readiness = narf_lib::readiness::Readiness::new(0);
/// The reader's task and pid.
static READER_TASK: AtomicU64 = AtomicU64::new(0);
static READER_PID: AtomicU32 = AtomicU32::new(0);

/// How long the reader waits for more samples to come together. The first one
/// after a pause does not wait.
const READER_PACE_MS: u64 = 10;

/// Have the reader come for what `cpu`, this CPU, staged. All accesses are
/// SeqCst: this stores the ring's head and NEWS and then looks at KICKED, while
/// the reader clears KICKED and then looks at NEWS, and clears NEWS and then
/// looks at the head.
fn announce_to_reader(cpu: usize) {
    if !NEWS.load(Ordering::SeqCst) {
        NEWS.store(true, Ordering::SeqCst);
    }
    if !KICKED.load(Ordering::SeqCst) && !KICKED.swap(true, Ordering::SeqCst) {
        announce(cpu, WAKE_READER);
    }
}

/// Where `sched_switch` has `next_pid` and `sched_migrate_task` has `pid`.
const NEXT_PID: usize = 56;
const MIGRATED_PID: usize = 12;

/// Whether the event `id` with this `record` is about the reader's own waking
/// and sleeping, which samples of it must not cause again.
fn is_about_reader(id: u16, record: &[u8], current: &TaskInfo, target: u64) -> bool {
    let reader = READER_TASK.load(Ordering::Relaxed);
    if reader == 0 {
        return false;
    }
    let names_reader = |at: usize| {
        record
            .get(at..at + 4)
            .is_some_and(|pid| pid == READER_PID.load(Ordering::Relaxed).to_ne_bytes())
    };
    current.task == reader
        || target == reader
        || (id == Tp::SchedSwitch.id() && names_reader(NEXT_PID))
        || (id == Tp::SchedMigrateTask.id() && names_reader(MIGRATED_PID))
}

fn ensure_reader() {
    static STARTED: AtomicBool = AtomicBool::new(false);
    if !STARTED.swap(true, Ordering::AcqRel) {
        narf_scheduler::spawn(read_staged());
    }
}

/// The task that moves staged samples to the events' rings.
async fn read_staged() {
    let own = narf_scheduler::task_trace::current_info();
    READER_PID.store(own.pid as u32, Ordering::Relaxed);
    READER_TASK.store(own.task, Ordering::Relaxed);
    loop {
        core::future::poll_fn(|cx| READER.arm(0, 1, cx.waker())).await;
        READER.set(0, 1);
        NEWS.store(false, Ordering::SeqCst);
        drain();
        narf_time::sleep_ms(READER_PACE_MS).await;
        KICKED.store(false, Ordering::SeqCst);
        if NEWS.load(Ordering::SeqCst) {
            KICKED.store(true, Ordering::SeqCst);
            READER.set(1, 0);
        }
    }
}

/// Whether a CPU has staged samples that nobody took.
pub(super) fn pending() -> bool {
    LOST.load(Ordering::Relaxed)
        || CPUS
            .iter()
            .take(narf_lib::smp::cpu_id_bound())
            .any(|cpu| cpu.head.load(Ordering::SeqCst) != cpu.tail.load(Ordering::Relaxed))
        || output::pending()
}

/// Put every sample staged so far in its event's ring. Not with a lock held that
/// this takes, nor in an interrupt.
pub(super) fn drain() {
    if pending() {
        drain_cpus(0..narf_lib::smp::cpu_id_bound());
    }
}

/// How far the rings of a CPU were written at some time.
pub(super) struct Mark {
    cpu: usize,
    head: u64,
    outputs: [u64; 2],
}

impl Mark {
    /// Those of `cpu` now.
    pub(super) fn of(cpu: usize) -> Self {
        Self {
            cpu,
            head: (CPUS.get(cpu)).map_or(0, |this| this.head.load(Ordering::SeqCst)),
            outputs: output::heads(cpu),
        }
    }

    /// Whether everything up to here is in the events' rings.
    fn is_reached(&self) -> bool {
        (CPUS.get(self.cpu)).is_none_or(|this| is_read(&this.tail, self.head))
            && output::are_read(self.cpu, &self.outputs)
    }

    /// Put everything up to here in the events' rings. `false` if somebody else
    /// still does. Callers as for [`drain`].
    pub(super) fn drain(&self) -> bool {
        if self.is_reached() {
            return true;
        }
        drain_cpus(self.cpu..self.cpu + 1);
        self.is_reached()
    }
}

/// Whether a ring that is read up to `tail` is read up to `head`, or past it.
/// Neither is ever set back.
fn is_read(tail: &AtomicU64, head: u64) -> bool {
    tail.load(Ordering::Acquire).wrapping_sub(head) as i64 >= 0
}

/// For a caller that holds no lock, after it made events: empty this CPU's ring
/// if it is filling up.
pub(crate) fn relieve() {
    let Some(this) = CPUS.get(current_cpu()) else {
        return;
    };
    if this.work.load(Ordering::Relaxed) & EMPTY_RING != 0 {
        raised_work();
    }
}

fn drain_cpus(cpus: core::ops::Range<usize>) {
    SAMPLE_DRAINERS.fetch_add(1, Ordering::AcqRel);
    let mut files = Files(BTreeMap::new());
    let mut notify = false;
    for cpu in cpus {
        notify |= drain_cpu(cpu, &mut files);
        notify |= output::drain_cpu(cpu, &mut files);
    }
    if LOST.swap(false, Ordering::AcqRel) {
        report_lost();
    }
    drop(files);
    SAMPLE_DRAINERS.fetch_sub(1, Ordering::AcqRel);
    if notify {
        // As in `drain_irq_samples_active`: whoever a record concerns has been
        // woken already.
        narf_net::readiness::bump_generation();
    }
}

/// The events of the samples at hand, `None` for one that is gone.
struct Files(BTreeMap<u64, Option<TcbArc<PerfEventFile>>>);

impl Files {
    fn find(&mut self, id: u64) -> Option<TcbArc<PerfEventFile>> {
        self.0
            .entry(id)
            .or_insert_with(|| {
                let traced = EVENTS.lock().get(&id).map(|entry| entry.file.clone());
                match traced {
                    Some(file) => file.upgrade(),
                    // One that a program wrote to.
                    None => PERF_EVENT_REGISTRY.lock().find(id),
                }
            })
            .clone()
    }
}

/// `perf_event::lost_samples` and the ring's own count.
fn report_lost() {
    let lost: Vec<_> = EVENTS
        .lock()
        .values()
        .filter_map(|entry| {
            let lost = entry.trace.lost.swap(0, Ordering::AcqRel);
            if lost == 0 {
                return None;
            }
            Some((entry.file.upgrade()?, lost))
        })
        .collect();
    for (file, lost) in lost {
        file.count_lost(lost);
    }
}

/// Take what is in the ring of `cpu` now. Whether a reader may see more.
fn drain_cpu(cpu: usize, files: &mut Files) -> bool {
    let Some(this) = CPUS.get(cpu) else {
        return false;
    };
    let ring = this.ring.load(Ordering::Acquire);
    if ring.is_null() {
        return false;
    }
    if this.reading.swap(true, Ordering::AcqRel) {
        // Whoever is at it leaves what came since it began. The reader, if this
        // is the reader, is to look again.
        NEWS.store(true, Ordering::SeqCst);
        return false;
    }
    let mut notify = false;
    let mut tail = this.tail.load(Ordering::Relaxed);
    // What comes meanwhile, by what this does too, waits for the next time.
    let head = this.head.load(Ordering::SeqCst);
    while tail != head {
        let at = tail as usize % RING_WORDS;
        // SAFETY: the ring has this word, and the writer is done with all up to
        // `head`.
        let words = unsafe { ring.add(at).read() } as usize;
        if words as u64 == WRAP {
            tail = tail.wrapping_add((RING_WORDS - at) as u64);
        } else {
            // SAFETY: as above, for the `words` of the sample, which is in one
            // piece. The writer leaves them alone until `tail` is past them.
            let sample = unsafe { core::slice::from_raw_parts(ring.add(at), words) };
            notify |= deliver(cpu, sample, files);
            tail = tail.wrapping_add(words as u64);
        }
        this.tail.store(tail, Ordering::Release);
    }
    this.reading.store(false, Ordering::Release);
    notify
}

/// `__perf_event_overflow` for a staged sample, from the record on. Whether a
/// record went to a ring or the event ended.
fn deliver(cpu: usize, sample: &[u64], files: &mut Files) -> bool {
    let mut rest = sample;
    let Some(head) = take(&mut rest, HEAD_WORDS).first_chunk::<HEAD_WORDS>() else {
        return false;
    };
    let &[_, id, task, ids, time, clock_time, cgroup, period, what, ip, frames, dump, raw, cookie, code_page_size] =
        head;
    let Some(event) = files.find(id) else {
        return false;
    };
    let (pid, tid) = halves(ids);
    let (samples, flags) = halves(what);
    let now = if event.clock.is_counter_clock() {
        time
    } else {
        clock_time
    };
    if flags & THROTTLE != 0 {
        return event.throttle_record(PERF_RECORD_THROTTLE, task, now, cpu);
    }
    if flags & UNTHROTTLE != 0 {
        return event.throttle_record(PERF_RECORD_UNTHROTTLE, task, now, cpu);
    }
    let interrupted = take_state(&mut rest, flags & HAS_INTERRUPTED != 0);
    let user = take_state(&mut rest, flags & HAS_USER != 0);
    let (kernel_frames, user_frames) = halves(frames);
    let kernel_frames = take(&mut rest, kernel_frames as usize);
    let user_frames = take(&mut rest, user_frames as usize);
    let (dump, reads) = halves(dump);
    let user_stack = take_bytes(&mut rest, dump as usize);
    let reads = take(&mut rest, reads as usize);
    let raw = take_bytes(&mut rest, raw as usize);
    // Without the registers, the mode they are of is still known.
    let mode = narf_interrupts::InterruptedUserState {
        user: flags & USER_MODE != 0,
        abi: 1,
        ip,
        sp: 0,
        regs: [0; 34],
    };
    let mut context = SampledContext::of_share(
        ip,
        Share {
            interrupted: interrupted
                .as_ref()
                .or((flags & USER_MODE != 0).then_some(&mode)),
            user: user.as_ref(),
            kernel_frames,
            user_frames,
            deferred: cookie_part(&cookie),
            user_stack,
        },
    )
    .with_pages(SampledPages {
        code_page_size,
        ..SampledPages::default()
    })
    .with_reads(reads);
    let cgroup = drained_cgroup_id(cgroup, task);
    let identity = RecordIdentity { pid, tid, now };
    let mut notify = false;
    context.period = period;
    if flags & OUTPUT != 0 {
        // __bpf_perf_event_output: "return perf_event_output(event, sd, regs);",
        // which is no overflow.
        let written = event.sample_record(&context, task, identity, cpu, raw, cgroup);
        event.pending_irq();
        return written;
    }
    for index in 0..samples {
        notify |= event.sample_record(&context, task, identity, cpu, raw, cgroup);
        deliver_sigtrap(&event, task, 0);
        let spent = flags & SPENT != 0 && index + 1 == samples;
        event.finish_overflow(spent);
        if spent {
            breakpoint::settle();
        }
        notify |= spent;
    }
    notify
}
