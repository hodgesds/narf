// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - include/trace/events/sched.h (GPL-2.0)
// - kernel/sched/core.c (GPL-2.0-only)
// - kernel/sched/stats.c (GPL-2.0-only)
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-24. When each event of the scheduler is made and
// what it says (try_to_wake_up, wake_up_new_task, set_task_cpu,
// __trace_sched_switch_state, __update_stats_enqueue_sleeper, update_curr) is
// adapted from those files. In NARF a task leaves its CPU for the executor
// before the next one is picked, so what `sched_switch` says of it is kept for
// the CPU meanwhile.

//! The scheduler's tracepoints, and what they need to know of a task.
//!
//! A run queue may be locked and interrupts are off where most of these events
//! are made. So all of it is in atomics that belong to the task or to the CPU.

use crate::cputime::TaskCputime;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use narf_lib::percpu::MAX_CPUS;
use narf_lib::tracepoint::{self, TaskInfo, Tp, COMM_LEN};

/// `p->prio` of a task with nice 0, and of the idle task.
const DEFAULT_PRIO: u32 = 120;

/// How a task sleeps.
const AWAKE: u32 = 0;
const ASLEEP: u32 = 1;
const BLOCKED: u32 = 2;
/// Blocked in `io_schedule`.
const IN_IO: u32 = 3;

/// What the events say of one task.
#[derive(Debug)]
pub(crate) struct TaskTrace {
    /// The scheduler's id of the task.
    task: AtomicU64,
    /// `pid`, and `tgid` above it.
    ids: AtomicU64,
    /// `comm`, eight bytes each.
    comm: [AtomicU64; 2],
    prio: AtomicU32,
    /// [`AWAKE`], or how the task sleeps, until a wake has been told of.
    sleep: AtomicU32,
    /// When it fell asleep, in cycles.
    sleep_start: AtomicU64,
    /// Its CPU time as of the last `sched_stat_runtime`, or its arrival.
    runtime_mark: AtomicU64,
    /// Uninterruptible waits that it is in.
    blocked_waits: AtomicU32,
    in_io: AtomicBool,
    /// It leaves a zombie behind when it exits.
    zombie: AtomicBool,
}

impl TaskTrace {
    pub(crate) const fn new() -> Self {
        Self {
            task: AtomicU64::new(0),
            ids: AtomicU64::new(0),
            comm: [const { AtomicU64::new(0) }; 2],
            prio: AtomicU32::new(DEFAULT_PRIO),
            sleep: AtomicU32::new(AWAKE),
            sleep_start: AtomicU64::new(0),
            runtime_mark: AtomicU64::new(0),
            blocked_waits: AtomicU32::new(0),
            in_io: AtomicBool::new(false),
            zombie: AtomicBool::new(false),
        }
    }

    /// The task gets the scheduler's id `task`, by which a kernel task is known
    /// to user space too.
    pub(crate) fn bind(&self, task: u64) {
        self.task.store(task, Ordering::Relaxed);
        if self.ids.load(Ordering::Relaxed) == 0 {
            self.set_ids(task as u32, task as u32);
            self.set_comm(&kernel_comm(task));
        }
    }

    pub(crate) fn set_ids(&self, pid: u32, tgid: u32) {
        let ids = u64::from(pid) | (u64::from(tgid) << 32);
        self.ids.store(ids, Ordering::Relaxed);
    }

    pub(crate) fn set_comm(&self, comm: &[u8; COMM_LEN]) {
        for (word, bytes) in self.comm.iter().zip(comm.chunks_exact(8)) {
            let mut value = [0u8; 8];
            value.copy_from_slice(bytes);
            word.store(u64::from_ne_bytes(value), Ordering::Relaxed);
        }
    }

    /// `p->prio`.
    pub(crate) fn set_prio(&self, prio: i32) {
        self.prio.store(prio as u32, Ordering::Relaxed);
    }

    pub(crate) fn set_zombie(&self) {
        self.zombie.store(true, Ordering::Relaxed);
    }

    /// The task as an event names it.
    pub(crate) fn info(&self) -> TaskInfo {
        let ids = self.ids.load(Ordering::Relaxed);
        let mut comm = [0u8; COMM_LEN];
        for (bytes, word) in comm.chunks_exact_mut(8).zip(&self.comm) {
            bytes.copy_from_slice(&word.load(Ordering::Relaxed).to_ne_bytes());
        }
        TaskInfo {
            task: self.task.load(Ordering::Relaxed),
            pid: ids as u32 as i32,
            tgid: (ids >> 32) as u32 as i32,
            prio: self.prio.load(Ordering::Relaxed) as i32,
            comm,
        }
    }

    /// How the task would sleep now.
    fn sleep_kind(&self) -> u32 {
        if self.in_io.load(Ordering::Relaxed) {
            IN_IO
        } else if self.blocked_waits.load(Ordering::Relaxed) != 0 {
            BLOCKED
        } else {
            ASLEEP
        }
    }

    /// The task leaves this CPU, `cpu`, at cycle `now`. `runnable`: it would
    /// have gone on.
    pub(crate) fn depart(&self, cpu: usize, runnable: bool, now: u64) {
        let state = if runnable {
            tracepoint::STATE_RUNNING
        } else {
            let kind = self.sleep_kind();
            self.sleep_start.store(now, Ordering::Relaxed);
            self.sleep.store(kind, Ordering::Release);
            if kind == ASLEEP {
                tracepoint::STATE_INTERRUPTIBLE
            } else {
                tracepoint::STATE_UNINTERRUPTIBLE
            }
        };
        OUTGOING[cpu].state.store(state, Ordering::Relaxed);
        if switch_traced() {
            tracepoint::keep_context(self.task.load(Ordering::Relaxed));
        }
    }

    /// `try_to_wake_up`: the task, if it slept, is about to be made runnable on
    /// its CPU, `cpu`. Of the wakers that race, one tells of it.
    #[inline]
    pub(crate) fn wake(&self, cpu: usize) {
        if self.sleep.load(Ordering::Acquire) != AWAKE {
            let slept = self.sleep.swap(AWAKE, Ordering::AcqRel);
            if slept != AWAKE && wake_traced() {
                self.tell_of_wake(cpu, slept);
            }
        }
    }

    #[cold]
    fn tell_of_wake(&self, cpu: usize, slept: u32) {
        let info = self.info();
        tracepoint::sched_waking(&info, cpu);
        let start = self.sleep_start.load(Ordering::Relaxed);
        let delay = narf_time::cycles_to_ns(narf_time::now_cycles().saturating_sub(start));
        if slept == ASLEEP {
            tracepoint::sched_stat_sleep(&info, delay);
        } else {
            if slept == IN_IO {
                tracepoint::sched_stat_iowait(&info, delay);
            }
            tracepoint::sched_stat_blocked(&info, delay);
        }
        tracepoint::sched_wakeup(&info, cpu);
    }

    /// The task comes to this CPU, `cpu`, with `runtime` ns of CPU time.
    #[inline]
    fn arrive(&self, cpu: usize, runtime: u64) {
        // A wake that raced with the task going to sleep saw it awake still.
        self.wake(cpu);
        self.runtime_mark.store(runtime, Ordering::Relaxed);
    }

    /// `update_curr`: the running task has had `runtime` ns of CPU time.
    fn tell_of_runtime(&self, runtime: u64) {
        let before = self.runtime_mark.swap(runtime, Ordering::Relaxed);
        let ran = runtime.saturating_sub(before);
        if ran != 0 {
            tracepoint::sched_stat_runtime(&self.info(), ran);
        }
    }
}

/// The name of a kernel task, which has none of its own: `ktask/<id>`.
fn kernel_comm(task: u64) -> [u8; COMM_LEN] {
    numbered(b"ktask/", task)
}

/// `prefix` and `number`, as a task's name.
fn numbered(prefix: &[u8], number: u64) -> [u8; COMM_LEN] {
    let mut digits = [0u8; 20];
    let mut at = digits.len();
    let mut rest = number;
    loop {
        at -= 1;
        digits[at] = b'0' + (rest % 10) as u8;
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    let mut comm = [0u8; COMM_LEN];
    let text = prefix.iter().chain(&digits[at..]);
    for (to, &from) in comm.iter_mut().take(COMM_LEN - 1).zip(text) {
        *to = from;
    }
    comm
}

/// The idle task of `cpu`.
pub fn idle_info(cpu: usize) -> TaskInfo {
    TaskInfo {
        task: 0,
        pid: 0,
        tgid: 0,
        prio: DEFAULT_PRIO as i32,
        comm: numbered(b"swapper/", cpu as u64),
    }
}

/// No departure was noted since a task came to the CPU.
const UNKNOWN: u32 = u32::MAX;

/// The task that left a CPU last, until another one, or the idle task, has it.
/// Only that CPU looks at it, with interrupts masked.
#[repr(align(64))]
struct Outgoing {
    /// The address that `cputime` knows the task by; 0 when it was not kept.
    identity: AtomicUsize,
    task: AtomicU64,
    ids: AtomicU64,
    comm: [AtomicU64; 2],
    prio: AtomicU32,
    /// `prev_state`, or [`UNKNOWN`]. Kept up also while nobody traces.
    state: AtomicU32,
    /// It exited and left a zombie.
    zombie: AtomicBool,
}

static OUTGOING: [Outgoing; MAX_CPUS] = [const {
    Outgoing {
        identity: AtomicUsize::new(0),
        task: AtomicU64::new(0),
        ids: AtomicU64::new(0),
        comm: [const { AtomicU64::new(0) }; 2],
        prio: AtomicU32::new(0),
        state: AtomicU32::new(UNKNOWN),
        zombie: AtomicBool::new(false),
    }
}; MAX_CPUS];

impl Outgoing {
    fn keep(&self, left: &TaskCputime) {
        let trace = &left.trace;
        let copy = |to: &AtomicU64, from: &AtomicU64| {
            to.store(from.load(Ordering::Relaxed), Ordering::Relaxed);
        };
        copy(&self.task, &trace.task);
        copy(&self.ids, &trace.ids);
        copy(&self.comm[0], &trace.comm[0]);
        copy(&self.comm[1], &trace.comm[1]);
        self.prio
            .store(trace.prio.load(Ordering::Relaxed), Ordering::Relaxed);
        self.zombie
            .store(trace.zombie.load(Ordering::Relaxed), Ordering::Relaxed);
        self.identity
            .store(core::ptr::from_ref(left) as usize, Ordering::Relaxed);
    }

    fn info(&self) -> TaskInfo {
        let ids = self.ids.load(Ordering::Relaxed);
        let mut comm = [0u8; COMM_LEN];
        for (bytes, word) in comm.chunks_exact_mut(8).zip(&self.comm) {
            bytes.copy_from_slice(&word.load(Ordering::Relaxed).to_ne_bytes());
        }
        TaskInfo {
            task: self.task.load(Ordering::Relaxed),
            pid: ids as u32 as i32,
            tgid: (ids >> 32) as u32 as i32,
            prio: self.prio.load(Ordering::Relaxed) as i32,
            comm,
        }
    }

    /// `__trace_sched_switch_state`. `direct`: the next task came without the
    /// executor in between.
    fn prev_state(&self, direct: bool) -> u32 {
        match self.state.load(Ordering::Relaxed) {
            // A task whose poll runs another one inside it has not left.
            UNKNOWN if direct => tracepoint::STATE_RUNNING,
            UNKNOWN if self.zombie.load(Ordering::Relaxed) => tracepoint::STATE_ZOMBIE,
            UNKNOWN => tracepoint::STATE_DEAD,
            state => state,
        }
    }
}

/// Somebody traces what happens when a CPU goes to another task.
#[inline(always)]
pub(crate) fn switch_traced() -> bool {
    tracepoint::enabled(Tp::SchedSwitch)
        || tracepoint::enabled(Tp::SchedStatRuntime)
        || tracepoint::enabled(Tp::SchedStatWait)
}

#[inline(always)]
fn wake_traced() -> bool {
    tracepoint::enabled(Tp::SchedWaking)
        || tracepoint::enabled(Tp::SchedWakeup)
        || tracepoint::enabled(Tp::SchedStatSleep)
        || tracepoint::enabled(Tp::SchedStatIowait)
        || tracepoint::enabled(Tp::SchedStatBlocked)
}

/// The kernel itself was preempted: the departure noted last on this CPU, `cpu`,
/// was not the task's doing.
#[inline]
pub(crate) fn note_preempted(cpu: usize) {
    if let Some(out) = OUTGOING.get(cpu) {
        out.state
            .store(tracepoint::STATE_PREEMPTED, Ordering::Relaxed);
    }
}

/// The task that left this CPU, `cpu`, last does not come back.
#[inline]
pub(crate) fn note_finished(cpu: usize) {
    if let Some(out) = OUTGOING.get(cpu) {
        out.state.store(UNKNOWN, Ordering::Relaxed);
    }
}

/// What changed on a CPU that goes to other work.
#[derive(Debug)]
pub(crate) struct Change<'a> {
    pub(crate) cpu: usize,
    /// The task whose code ran until now, if it was one's.
    pub(crate) left: Option<&'a TaskCputime>,
    /// The task whose code runs next.
    pub(crate) arrived: Option<&'a TaskCputime>,
    /// The CPU goes idle.
    pub(crate) idle: bool,
    /// Who had the CPU last, when now somebody else has it.
    pub(crate) from: Option<Last>,
}

/// Who had a CPU last.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Last {
    Idle,
    /// The task whose accounting is at this address. It may be gone.
    Task(usize),
}

/// This CPU goes to other work. For [`crate::cputime`], with interrupts masked
/// and both tasks still there.
#[inline]
pub(crate) fn change(change: &Change<'_>) {
    if let Some(task) = change.arrived {
        task.trace.arrive(change.cpu, task.folded().total_ns());
    }
    if switch_traced() {
        tell_of_change(change);
    }
    if change.arrived.is_some() {
        OUTGOING[change.cpu].state.store(UNKNOWN, Ordering::Relaxed);
    }
}

#[cold]
#[inline(never)]
fn tell_of_change(change: &Change<'_>) {
    let cpu = change.cpu;
    let out = &OUTGOING[cpu];
    if let Some(left) = change.left {
        if tracepoint::enabled(Tp::SchedStatRuntime) {
            left.trace.tell_of_runtime(left.folded().total_ns());
        }
        out.keep(left);
    }
    let Some(from) = change.from else {
        return;
    };
    let next = match change.arrived {
        Some(task) => task.trace.info(),
        None if change.idle => idle_info(cpu),
        None => return,
    };
    match from {
        Last::Idle => {
            tracepoint::sched_switch(&idle_info(cpu), tracepoint::STATE_RUNNING, &next);
        }
        Last::Task(identity) if out.identity.load(Ordering::Relaxed) == identity => {
            let state = out.prev_state(change.left.is_some());
            tracepoint::sched_switch(&out.info(), state, &next);
        }
        // It left before anybody traced.
        Last::Task(_) => {}
    }
}

/// `update_stats_wait_end` of `set_next_entity`: `task` waited `delay` ns for this
/// CPU, `cpu`, and gets it. Interrupts are masked.
#[cold]
pub(crate) fn tell_of_wait(cpu: usize, task: &TaskCputime, delay: u64) {
    tracepoint::sched_stat_wait(&previous_info(cpu), &task.trace.info(), delay);
}

/// `current` while this CPU, `cpu`, goes to another task: the one that had it
/// until now, though it has left for the executor.
fn previous_info(cpu: usize) -> TaskInfo {
    let mut running = None;
    crate::cputime::with_running_task(|task| running = Some(task.trace.info()));
    running.unwrap_or_else(|| {
        let out = &OUTGOING[cpu];
        if crate::cputime::had_last(cpu, out.identity.load(Ordering::Relaxed)) {
            out.info()
        } else {
            idle_info(cpu)
        }
    })
}

/// The tick of this CPU found `task` running.
pub(crate) fn tick(task: &TaskCputime) {
    task.trace.tell_of_runtime(task.sample().total_ns());
}

/// Install the hooks that tell how a task waits.
pub(crate) fn init() {
    narf_lib::hung_task::set_wait_hook(|on| {
        crate::cputime::with_current_task(|task| {
            let waits = &task.trace.blocked_waits;
            if on {
                waits.fetch_add(1, Ordering::Relaxed);
            } else {
                // One that began in another task's poll was not counted here.
                let _ = waits.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |waits| {
                    waits.checked_sub(1)
                });
            }
        });
    });
}

/// The running task's wait is, or is no longer, one for I/O.
pub(crate) fn note_iowait(on: bool) {
    crate::cputime::with_current_task(|task| task.trace.in_io.store(on, Ordering::Relaxed));
}

/// The task that runs on this CPU, the idle task's if none does. For any
/// context.
pub fn current_info() -> TaskInfo {
    let mut info = None;
    crate::cputime::with_running_task(|task| info = Some(task.trace.info()));
    info.unwrap_or_else(|| idle_info(narf_lib::percpu::current_cpu()))
}

/// `tracing_gen_ctx`, in the two bytes that a record has for it: the flags and
/// `preempt_count`. `irqs_off`: interrupts were masked before the event was
/// taken up.
pub fn context_flags(irqs_off: bool) -> (u8, u8) {
    /// `TRACE_FLAG_*` (`include/linux/trace_events.h`).
    const IRQS_OFF: u8 = 0x01;
    /// `TRACE_FLAG_NEED_RESCHED | TRACE_FLAG_PREEMPT_RESCHED`: `resched_curr`
    /// sets the flag of the task and that of the CPU.
    const NEED_RESCHED: u8 = 0x04 | 0x20;
    const HARDIRQ: u8 = 0x08;
    const SOFTIRQ: u8 = 0x10;
    let cpu = narf_lib::percpu::current_cpu();
    let mut flags = 0;
    for (on, flag) in [
        (irqs_off, IRQS_OFF),
        (crate::need_resched_pending(cpu), NEED_RESCHED),
        // The timer's interrupt does not go through `on_irq`.
        (
            narf_lib::context::in_irq() || crate::accounting::in_hard_irq(cpu),
            HARDIRQ,
        ),
        (crate::cputime::in_softirq(), SOFTIRQ),
    ] {
        if on {
            flags |= flag;
        }
    }
    (flags, crate::stackful::preempt_count().min(0xf) as u8)
}

/// What user space knows the task `id` as: its pid and tgid in the first pid
/// namespace.
pub fn set_task_ids(id: crate::TaskId, pid: u32, tgid: u32) {
    if let Some(task) = crate::user_task_cputime(id) {
        task.trace.set_ids(pid, tgid);
    }
}

/// The task `id` is called `comm` from now on. Returns its old name.
pub fn set_task_comm(id: crate::TaskId, comm: &[u8; COMM_LEN]) -> Option<[u8; COMM_LEN]> {
    let task = crate::user_task_cputime(id)?;
    let old = task.trace.info().comm;
    task.trace.set_comm(comm);
    Some(old)
}

/// The task `id` leaves a zombie behind when it is gone from its CPU.
pub fn set_task_zombie(id: crate::TaskId) {
    if let Some(task) = crate::user_task_cputime(id) {
        task.trace.set_zombie();
    }
}

/// The user task `id` as an event names it.
pub fn task_info(id: crate::TaskId) -> Option<TaskInfo> {
    crate::user_policy::with_task_cputime(id, info_of)
}

/// The user task with these accounts as an event names it.
pub fn info_of(task: &crate::TaskCputime) -> TaskInfo {
    task.trace.info()
}

// ── Tests ───────────────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

fn smoke_task_trace_names_tasks_as_linux() -> TestResult {
    let trace = TaskTrace::new();
    trace.bind(4711);
    let kernel = trace.info();
    if kernel.pid != 4711 || kernel.tgid != 4711 || kernel.prio != 120 {
        return TestResult::Fail("a kernel task is not known by its id");
    }
    if kernel.comm != *b"ktask/4711\0\0\0\0\0\0" {
        return TestResult::Fail("a kernel task has the wrong name");
    }
    trace.set_ids(12, 10);
    trace.set_comm(b"some-user-task\0\0");
    trace.set_prio(99);
    trace.bind(5000);
    let user = trace.info();
    if (user.task, user.pid, user.tgid, user.prio) != (5000, 12, 10, 99)
        || user.comm != *b"some-user-task\0\0"
    {
        return TestResult::Fail("a user task lost its ids or its name");
    }
    if idle_info(12).comm != *b"swapper/12\0\0\0\0\0\0" || idle_info(12).pid != 0 {
        return TestResult::Fail("the idle task has the wrong name");
    }
    if numbered(b"ktask/", u64::MAX) != *b"ktask/184467440\0" {
        return TestResult::Fail("a long name is not cut");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/trace", smoke_task_trace_names_tasks_as_linux);

fn smoke_task_trace_tells_of_a_sleep_once() -> TestResult {
    let trace = TaskTrace::new();
    trace.bind(1);
    if trace.sleep_kind() != ASLEEP {
        return TestResult::Fail("a plain wait counts as uninterruptible");
    }
    trace.blocked_waits.store(1, Ordering::Relaxed);
    if trace.sleep_kind() != BLOCKED {
        return TestResult::Fail("an uninterruptible wait counts as a plain one");
    }
    trace.in_io.store(true, Ordering::Relaxed);
    if trace.sleep_kind() != IN_IO {
        return TestResult::Fail("a wait for I/O is not told apart");
    }
    trace.sleep.store(IN_IO, Ordering::Relaxed);
    trace.wake(0);
    if trace.sleep.load(Ordering::Relaxed) != AWAKE {
        return TestResult::Fail("a wake did not end the sleep");
    }
    TestResult::Pass
}
kernel_test_in!("scheduler/trace", smoke_task_trace_tells_of_a_sleep_once);

/// While a task gets the CPU, the one before it is the running task still.
fn smoke_task_trace_waits_end_in_the_previous_task() -> TestResult {
    use crate::cputime;
    if !tracepoint::use_event(Tp::SchedStatWait.id(), true) {
        return TestResult::Fail("sched_stat_wait is missing");
    }
    let (first, second) = (TaskCputime::new(), TaskCputime::new());
    first.trace.bind(4711);
    second.trace.bind(4712);
    let seen = narf_lib::sync::without_interrupts(|| {
        let cpu = narf_lib::percpu::current_cpu();
        let executor = cputime::context_restore(cputime::FRESH_CONTEXT);
        let first_run = cputime::dispatch_enter(&first, false);
        let during = previous_info(cpu).task;
        cputime::dispatch_exit(first_run);
        let after = previous_info(cpu).task;
        cputime::dispatch_exit(cputime::dispatch_enter(&second, false));
        let later = previous_info(cpu).task;
        let idle = cputime::idle_enter();
        cputime::idle_exit(idle);
        let idled = previous_info(cpu).task;
        cputime::context_restore(executor);
        [during, after, later, idled]
    });
    let _ = tracepoint::use_event(Tp::SchedStatWait.id(), false);
    match seen {
        [4711, 4711, 4712, 0] => TestResult::Pass,
        [.., 0] => TestResult::Fail("the task that had the CPU before is not the running one"),
        _ => TestResult::Fail("a CPU that was idle has another running task"),
    }
}
kernel_test_in!(
    "scheduler/trace",
    smoke_task_trace_waits_end_in_the_previous_task
);
