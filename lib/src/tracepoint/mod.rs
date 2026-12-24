// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2009 Red Hat Inc, Peter Zijlstra
// Copyright (C) 2009-2010 Frederic Weisbecker <fweisbec@gmail.com>
// Linux sources for portions of this file:
// - include/trace/events/sched.h (GPL-2.0)
// - include/trace/events/syscalls.h (GPL-2.0)
// - include/trace/events/irq.h (GPL-2.0)
// - include/trace/events/timer.h (GPL-2.0)
// - include/trace/events/exceptions.h (GPL-2.0)
// - include/trace/events/signal.h (GPL-2.0)
// - include/trace/events/task.h (GPL-2.0)
// - include/trace/events/lock.h (GPL-2.0)
// - include/trace/events/power.h (GPL-2.0)
// - include/trace/perf.h (GPL-2.0)
// - kernel/trace/trace_event_perf.c (GPL-2.0)
//   Derived work from Linux v7.3
// Modified for NARF, 2026-12-24. The events, their fields and their print
// formats are those of the headers above. Linux builds a record, its `format`
// file and the function that fills it in from one macro; here a table holds the
// fields and [`Record`] lays values out by the same C rules.

//! Static tracepoints: the events the kernel can report to a tracer.
//!
//! A site calls the function named like its event. While nobody uses the event
//! that is one relaxed load and a branch. Otherwise the function lays the record
//! out as Linux does and hands it to the one consumer, perf's
//! ([`set_consumer`]). A site may be anywhere: with a run queue locked, with
//! interrupts masked, in the slow path of a lock. So the consumer takes no lock
//! it would have to wait for, does not allocate and wakes nobody.

pub mod filter;
pub mod format;
mod syscall_table;
pub mod syscalls;
mod tests;

use crate::sync::OnceLock;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

/// `TASK_COMM_LEN`.
pub const COMM_LEN: usize = 16;
/// `sizeof(struct trace_entry)`: `type`, `flags`, `preempt_count`, `pid`.
pub const COMMON_BYTES: usize = 8;
/// `PERF_MAX_TRACE_SIZE`: the most that one record has.
pub const MAX_RECORD: usize = 8192;

/// One field of an event's record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Field {
    /// The C type; of an array, that of an element.
    pub ty: &'static str,
    pub name: &'static str,
    /// Bytes the whole field has.
    pub size: u16,
    pub align: u16,
    pub signed: bool,
    /// Elements of an array, 0 for anything else.
    pub len: u16,
}

/// The type of a `__string` field: where the string is in the record.
pub const DATA_LOC: &str = "__data_loc char[]";

const fn field(ty: &'static str, name: &'static str, size: u16, signed: bool) -> Field {
    Field {
        ty,
        name,
        size,
        align: size,
        signed,
        len: 0,
    }
}

/// `__array(char, name, TASK_COMM_LEN)`. The kernel's `char` is unsigned.
const fn comm(name: &'static str) -> Field {
    Field {
        ty: "char",
        name,
        size: COMM_LEN as u16,
        align: 1,
        signed: false,
        len: COMM_LEN as u16,
    }
}

/// `__string(name, ...)`.
const fn string(name: &'static str) -> Field {
    field(DATA_LOC, name, 4, false)
}

const fn int(name: &'static str) -> Field {
    field("int", name, 4, true)
}

const fn pid(name: &'static str) -> Field {
    field("pid_t", name, 4, true)
}

const fn long(name: &'static str) -> Field {
    field("long", name, 8, true)
}

const fn ulong(name: &'static str) -> Field {
    field("unsigned long", name, 8, false)
}

const fn uint(name: &'static str) -> Field {
    field("unsigned int", name, 4, false)
}

const fn pointer(name: &'static str) -> Field {
    field("void *", name, 8, false)
}

/// A static event.
#[derive(Clone, Copy, Debug)]
pub struct Event {
    /// `TRACE_SYSTEM`.
    pub system: &'static str,
    pub name: &'static str,
    /// The fields after the common ones.
    pub fields: &'static [Field],
    /// What follows `print fmt: `.
    pub print_fmt: &'static str,
}

macro_rules! events {
    ($($(#[$meta:meta])* $variant:ident, $system:literal, $name:literal, $fields:expr, $fmt:expr;)*) => {
        /// The static events, but for those of the single system calls
        /// ([`syscalls`]).
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[repr(u16)]
        pub enum Tp {
            $($(#[$meta])* $variant,)*
        }

        /// By [`Tp`].
        pub static EVENTS: &[Event] = &[
            $($(#[$meta])* Event {
                system: $system,
                name: $name,
                fields: $fields,
                print_fmt: $fmt,
            },)*
        ];

        const EVENT_COUNT: usize = [$($(#[$meta])* Tp::$variant,)*].len();
    };
}

const WAKEUP_FIELDS: &[Field] = &[comm("comm"), pid("pid"), int("prio"), int("target_cpu")];
const WAKEUP_FMT: &str =
    r#""comm=%s pid=%d prio=%d target_cpu=%03d", REC->comm, REC->pid, REC->prio, REC->target_cpu"#;
const PROCESS_FIELDS: &[Field] = &[string("comm"), pid("pid"), int("prio")];
const PROCESS_FMT: &str = r#""comm=%s pid=%d prio=%d", __get_str(comm), REC->pid, REC->prio"#;
const STAT_FIELDS: &[Field] = &[string("comm"), pid("pid"), field("u64", "delay", 8, false)];
const STAT_FMT: &str =
    r#""comm=%s pid=%d delay=%Lu [ns]", __get_str(comm), REC->pid, (unsigned long long)REC->delay"#;
const SOFTIRQ_FIELDS: &[Field] = &[uint("vec")];
const SOFTIRQ_FMT: &str = r#""vec=%u [action=%s]", REC->vec, __print_symbolic(REC->vec, { 0, "HI" }, { 1, "TIMER" }, { 2, "NET_TX" }, { 3, "NET_RX" }, { 4, "BLOCK" }, { 5, "IRQ_POLL" }, { 6, "TASKLET" }, { 7, "SCHED" }, { 8, "HRTIMER" }, { 9, "RCU" })"#;
#[cfg(target_arch = "x86_64")]
const FAULT_FIELDS: &[Field] = &[ulong("address"), ulong("ip"), ulong("error_code")];
#[cfg(target_arch = "x86_64")]
const FAULT_FMT: &str = r#""address=%ps ip=%ps error_code=0x%lx", (void *)REC->address, (void *)REC->ip, REC->error_code"#;
const CPU_FIELDS: &[Field] = &[
    field("u32", "state", 4, false),
    field("u32", "cpu_id", 4, false),
];
const CPU_FMT: &str =
    r#""state=%lu cpu_id=%lu", (unsigned long)REC->state, (unsigned long)REC->cpu_id"#;

/// `TASK_REPORT` as the preprocessor leaves it.
macro_rules! task_report {
    () => {
        "(0x00000000 | 0x00000001 | 0x00000002 | 0x00000004 | 0x00000008 | 0x00000010 | 0x00000020 | 0x00000040)"
    };
}

macro_rules! hrtimer_mode {
    () => {
        r#"__print_symbolic(REC->mode, { HRTIMER_MODE_ABS, "ABS" }, { HRTIMER_MODE_REL, "REL" }, { HRTIMER_MODE_ABS_PINNED, "ABS|PINNED" }, { HRTIMER_MODE_REL_PINNED, "REL|PINNED" }, { HRTIMER_MODE_ABS_SOFT, "ABS|SOFT" }, { HRTIMER_MODE_REL_SOFT, "REL|SOFT" }, { HRTIMER_MODE_ABS_PINNED_SOFT, "ABS|PINNED|SOFT" }, { HRTIMER_MODE_REL_PINNED_SOFT, "REL|PINNED|SOFT" }, { HRTIMER_MODE_ABS_HARD, "ABS|HARD" }, { HRTIMER_MODE_REL_HARD, "REL|HARD" }, { HRTIMER_MODE_ABS_PINNED_HARD, "ABS|PINNED|HARD" }, { HRTIMER_MODE_REL_PINNED_HARD, "REL|PINNED|HARD" })"#
    };
}

events! {
    SysEnter, "raw_syscalls", "sys_enter",
        &[long("id"), Field { ty: "unsigned long", name: "args", size: 48, align: 8, signed: false, len: 6 }],
        r#""NR %ld (%lx, %lx, %lx, %lx, %lx, %lx)", REC->id, REC->args[0], REC->args[1], REC->args[2], REC->args[3], REC->args[4], REC->args[5]"#;
    SysExit, "raw_syscalls", "sys_exit",
        &[long("id"), long("ret")],
        r#""NR %ld = %ld", REC->id, REC->ret"#;
    SchedWaking, "sched", "sched_waking", WAKEUP_FIELDS, WAKEUP_FMT;
    SchedWakeup, "sched", "sched_wakeup", WAKEUP_FIELDS, WAKEUP_FMT;
    SchedWakeupNew, "sched", "sched_wakeup_new", WAKEUP_FIELDS, WAKEUP_FMT;
    SchedSwitch, "sched", "sched_switch",
        &[
            comm("prev_comm"), pid("prev_pid"), int("prev_prio"), long("prev_state"),
            comm("next_comm"), pid("next_pid"), int("next_prio"),
        ],
        concat!(
            r#""prev_comm=%s prev_pid=%d prev_prio=%d prev_state=%s%s ==> next_comm=%s next_pid=%d next_prio=%d", REC->prev_comm, REC->prev_pid, REC->prev_prio, (REC->prev_state & ((("#,
            task_report!(),
            r#" + 1) << 1) - 1)) ? __print_flags(REC->prev_state & ((("#,
            task_report!(),
            r#" + 1) << 1) - 1), "|", { 0x00000001, "S" }, { 0x00000002, "D" }, { 0x00000004, "T" }, { 0x00000008, "t" }, { 0x00000010, "X" }, { 0x00000020, "Z" }, { 0x00000040, "P" }, { 0x00000080, "I" }) : "R", REC->prev_state & (("#,
            task_report!(),
            r#" + 1) << 1) ? "+" : "", REC->next_comm, REC->next_pid, REC->next_prio"#,
        );
    SchedMigrateTask, "sched", "sched_migrate_task",
        &[string("comm"), pid("pid"), int("prio"), int("orig_cpu"), int("dest_cpu")],
        r#""comm=%s pid=%d prio=%d orig_cpu=%d dest_cpu=%d", __get_str(comm), REC->pid, REC->prio, REC->orig_cpu, REC->dest_cpu"#;
    SchedProcessFree, "sched", "sched_process_free", PROCESS_FIELDS, PROCESS_FMT;
    SchedProcessExit, "sched", "sched_process_exit",
        &[comm("comm"), pid("pid"), int("prio"), field("bool", "group_dead", 1, false)],
        r#""comm=%s pid=%d prio=%d group_dead=%s", REC->comm, REC->pid, REC->prio, REC->group_dead ? "true" : "false""#;
    SchedProcessWait, "sched", "sched_process_wait", PROCESS_FIELDS, PROCESS_FMT;
    SchedProcessFork, "sched", "sched_process_fork",
        &[string("parent_comm"), pid("parent_pid"), string("child_comm"), pid("child_pid")],
        r#""comm=%s pid=%d child_comm=%s child_pid=%d", __get_str(parent_comm), REC->parent_pid, __get_str(child_comm), REC->child_pid"#;
    SchedProcessExec, "sched", "sched_process_exec",
        &[string("filename"), pid("pid"), pid("old_pid")],
        r#""filename=%s pid=%d old_pid=%d", __get_str(filename), REC->pid, REC->old_pid"#;
    SchedStatWait, "sched", "sched_stat_wait", STAT_FIELDS, STAT_FMT;
    SchedStatSleep, "sched", "sched_stat_sleep", STAT_FIELDS, STAT_FMT;
    SchedStatIowait, "sched", "sched_stat_iowait", STAT_FIELDS, STAT_FMT;
    SchedStatBlocked, "sched", "sched_stat_blocked", STAT_FIELDS, STAT_FMT;
    SchedStatRuntime, "sched", "sched_stat_runtime",
        &[string("comm"), pid("pid"), field("u64", "runtime", 8, false)],
        r#""comm=%s pid=%d runtime=%Lu [ns]", __get_str(comm), REC->pid, (unsigned long long)REC->runtime"#;
    IrqHandlerEntry, "irq", "irq_handler_entry",
        &[int("irq"), string("name")],
        r#""irq=%d name=%s", REC->irq, __get_str(name)"#;
    IrqHandlerExit, "irq", "irq_handler_exit",
        &[int("irq"), int("ret")],
        r#""irq=%d ret=%s", REC->irq, REC->ret ? "handled" : "unhandled""#;
    SoftirqEntry, "irq", "softirq_entry", SOFTIRQ_FIELDS, SOFTIRQ_FMT;
    SoftirqExit, "irq", "softirq_exit", SOFTIRQ_FIELDS, SOFTIRQ_FMT;
    HrtimerStart, "timer", "hrtimer_start",
        &[
            pointer("hrtimer"), pointer("function"), field("s64", "expires", 8, true),
            field("s64", "softexpires", 8, true), field("enum hrtimer_mode", "mode", 4, false),
            field("bool", "was_armed", 1, false),
        ],
        concat!(
            r#""hrtimer=%p function=%ps expires=%llu softexpires=%llu mode=%s was_armed=%d", REC->hrtimer, REC->function, (unsigned long long) REC->expires, (unsigned long long) REC->softexpires, "#,
            hrtimer_mode!(),
            ", REC->was_armed",
        );
    HrtimerExpireEntry, "timer", "hrtimer_expire_entry",
        &[pointer("hrtimer"), field("s64", "now", 8, true), pointer("function")],
        r#""hrtimer=%p function=%ps now=%llu", REC->hrtimer, REC->function, (unsigned long long) REC->now"#;
    HrtimerExpireExit, "timer", "hrtimer_expire_exit",
        &[pointer("hrtimer")], r#""hrtimer=%p", REC->hrtimer"#;
    HrtimerCancel, "timer", "hrtimer_cancel",
        &[pointer("hrtimer")], r#""hrtimer=%p", REC->hrtimer"#;
    TimerStart, "timer", "timer_start",
        &[
            pointer("timer"), pointer("function"), ulong("expires"), ulong("bucket_expiry"),
            ulong("now"), uint("flags"),
        ],
        r#""timer=%p function=%ps expires=%lu [timeout=%ld] bucket_expiry=%lu cpu=%u idx=%u flags=%s", REC->timer, REC->function, REC->expires, (long)REC->expires - REC->now, REC->bucket_expiry, REC->flags & 0x0003FFFF, REC->flags >> 22, __print_flags(REC->flags & (0x00040000 | 0x00080000 | 0x00100000 | 0x00200000), "|", { 0x00040000, "M" }, { 0x00080000, "D" }, { 0x00100000, "P" }, { 0x00200000, "I" })"#;
    TimerExpireEntry, "timer", "timer_expire_entry",
        &[pointer("timer"), ulong("now"), pointer("function"), ulong("baseclk")],
        r#""timer=%p function=%ps now=%lu baseclk=%lu", REC->timer, REC->function, REC->now, REC->baseclk"#;
    TimerExpireExit, "timer", "timer_expire_exit",
        &[pointer("timer")], r#""timer=%p", REC->timer"#;
    TimerCancel, "timer", "timer_cancel",
        &[pointer("timer")], r#""timer=%p", REC->timer"#;
    // arm64 has no exception tracepoints.
    #[cfg(target_arch = "x86_64")]
    PageFaultUser, "exceptions", "page_fault_user", FAULT_FIELDS, FAULT_FMT;
    #[cfg(target_arch = "x86_64")]
    PageFaultKernel, "exceptions", "page_fault_kernel", FAULT_FIELDS, FAULT_FMT;
    SignalGenerate, "signal", "signal_generate",
        &[
            int("sig"), int("errno"), int("code"), comm("comm"), pid("pid"), int("group"),
            int("result"),
        ],
        r#""sig=%d errno=%d code=%d comm=%s pid=%d grp=%d res=%d", REC->sig, REC->errno, REC->code, REC->comm, REC->pid, REC->group, REC->result"#;
    SignalDeliver, "signal", "signal_deliver",
        &[int("sig"), int("errno"), int("code"), ulong("sa_handler"), ulong("sa_flags")],
        r#""sig=%d errno=%d code=%d sa_handler=%lx sa_flags=%lx", REC->sig, REC->errno, REC->code, REC->sa_handler, REC->sa_flags"#;
    TaskNewtask, "task", "task_newtask",
        &[
            pid("pid"), comm("comm"), field("u64", "clone_flags", 8, false),
            field("short", "oom_score_adj", 2, true),
        ],
        r#""pid=%d comm=%s clone_flags=%llx oom_score_adj=%hd", REC->pid, REC->comm, REC->clone_flags, REC->oom_score_adj"#;
    TaskRename, "task", "task_rename",
        &[
            pid("pid"), comm("oldcomm"), comm("newcomm"),
            field("short", "oom_score_adj", 2, true),
        ],
        r#""pid=%d oldcomm=%s newcomm=%s oom_score_adj=%hd", REC->pid, REC->oldcomm, REC->newcomm, REC->oom_score_adj"#;
    ContentionBegin, "lock", "contention_begin",
        &[pointer("lock_addr"), uint("flags")],
        r#""%p (flags=%s)", REC->lock_addr, __print_flags(REC->flags, "|", { (1U << 0), "SPIN" }, { (1U << 1), "READ" }, { (1U << 2), "WRITE" }, { (1U << 3), "RT" }, { (1U << 4), "PERCPU" }, { (1U << 5), "MUTEX" } )"#;
    ContentionEnd, "lock", "contention_end",
        &[pointer("lock_addr"), int("ret")],
        r#""%p (ret=%d)", REC->lock_addr, REC->ret"#;
    CpuIdle, "power", "cpu_idle", CPU_FIELDS, CPU_FMT;
    CpuFrequency, "power", "cpu_frequency", CPU_FIELDS, CPU_FMT;
}

/// How many use each event.
static USERS: [AtomicU32; EVENT_COUNT] = [const { AtomicU32::new(0) }; EVENT_COUNT];

/// The id of the first static event. Linux's own start behind
/// `__TRACE_LAST_TYPE`, the types of ftrace's internal records.
const FIRST_ID: u16 = 32;

impl Tp {
    /// `call->event.type`: what `events/<system>/<name>/id` shows and
    /// `perf_event_attr::config` names.
    pub const fn id(self) -> u16 {
        FIRST_ID + self as u16
    }

    /// The event with this id.
    pub fn of_id(id: u16) -> Option<&'static Event> {
        EVENTS.get(usize::from(id.checked_sub(FIRST_ID)?))
    }
}

/// Whether anybody uses the event: all that a site costs otherwise.
#[inline(always)]
pub fn enabled(event: Tp) -> bool {
    USERS[event as usize].load(Ordering::Relaxed) != 0
}

/// `perf_trace_event_reg` and `perf_trace_event_unreg`: somebody more, or less,
/// uses the event `id`. `false` when there is no such event.
pub fn use_event(id: u16, on: bool) -> bool {
    let users = match id.checked_sub(FIRST_ID).map(usize::from) {
        Some(index) if index < USERS.len() => &USERS[index],
        _ => match syscalls::users(id) {
            Some(users) => users,
            None => return false,
        },
    };
    let step = if on { 1 } else { u32::MAX };
    users.fetch_add(step, Ordering::SeqCst);
    syscalls::count_users(id, on);
    true
}

/// Every event's id.
pub fn ids() -> impl Iterator<Item = u16> {
    (0..EVENTS.len())
        .map(|index| FIRST_ID + index as u16)
        .chain(syscalls::ids())
}

/// A task as an event names it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TaskInfo {
    /// The scheduler's id of the task, 0 for an idle task.
    pub task: u64,
    /// `task->pid` in the first pid namespace.
    pub pid: i32,
    pub tgid: i32,
    pub prio: i32,
    /// `task->comm`, with zeroes behind it.
    pub comm: [u8; COMM_LEN],
}

/// `comm` as a task has it: cut to 15 bytes, with zeroes behind it.
pub fn comm_bytes(comm: &[u8]) -> [u8; COMM_LEN] {
    let mut out = [0; COMM_LEN];
    for (to, &from) in out.iter_mut().take(COMM_LEN - 1).zip(comm) {
        if from == 0 {
            break;
        }
        *to = from;
    }
    out
}

/// What a site hands to the consumer.
#[derive(Debug)]
pub struct Emission<'a> {
    pub id: u16,
    /// The record; the consumer fills in the common fields.
    pub record: &'a mut [u8],
    /// `__perf_count`: what the event counts.
    pub count: u64,
    /// `__perf_task`: a task whose own events get the record too, or 0.
    pub target: u64,
    /// The running task, where the switch to another is under way.
    pub current: Option<&'a TaskInfo>,
    /// The event is about the task's user mode (`user_mode(regs)`).
    pub user_mode: bool,
    /// The frame pointer of [`submit`]. The return address in this frame is in
    /// the event's function, and the one in the next frame at the site.
    pub frame: u64,
}

/// Takes the records.
pub type Consumer = fn(Emission<'_>);

static CONSUMER: OnceLock<Consumer> = OnceLock::new();

/// Install the consumer of all records, once.
pub fn set_consumer(consumer: Consumer) {
    let _ = CONSUMER.set(consumer);
}

/// Keeps the context that a task leaves its CPU with, for the `sched_switch`
/// that follows on another stack.
pub type ContextKeeper = fn(u64);

static KEEPER: OnceLock<ContextKeeper> = OnceLock::new();

/// Install what [`keep_context`] calls, once.
pub fn set_context_keeper(keeper: ContextKeeper) {
    let _ = KEEPER.set(keeper);
}

/// The running task `task` is about to leave this CPU.
pub fn keep_context(task: u64) {
    if let Some(keeper) = KEEPER.get() {
        keeper(task);
    }
}

/// The frame pointer of the calling function.
#[inline(always)]
fn frame_pointer() -> u64 {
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

/// How a record is handed on, besides its fields.
#[derive(Clone, Copy, Debug)]
struct Delivery<'a> {
    count: u64,
    target: u64,
    current: Option<&'a TaskInfo>,
    user_mode: bool,
}

impl Delivery<'_> {
    const PLAIN: Self = Self {
        count: 1,
        target: 0,
        current: None,
        user_mode: false,
    };
}

/// `perf_trace_buf_submit`. Out of line, as is each event's function, so that
/// both have a frame of their own.
#[inline(never)]
fn submit(id: u16, record: &mut [u8], how: Delivery<'_>) {
    let Some(consumer) = CONSUMER.get() else {
        return;
    };
    consumer(Emission {
        id,
        record,
        count: how.count,
        target: how.target,
        current: how.current,
        user_mode: how.user_mode,
        frame: frame_pointer(),
    });
}

/// `x` rounded up to a multiple of `align`, a power of two.
const fn align_up(x: usize, align: usize) -> usize {
    (x + align - 1) & !(align - 1)
}

/// The size a record is given (`perf_trace_##call`): a multiple of 8 together
/// with the `u32` that `PERF_SAMPLE_RAW` puts before it.
const fn record_size(bytes: usize) -> usize {
    align_up(bytes + 4, 8) - 4
}

/// Strings of one record.
const MAX_STRINGS: usize = 4;

/// A record under construction: the fields in their order, as C lays out a
/// `struct`, then the strings. What does not fit is left out.
#[derive(Debug)]
pub struct Record<const BYTES: usize> {
    /// Aligned for the consumer, who reads words.
    bytes: Aligned<BYTES>,
    len: usize,
    align: usize,
    /// Where the `__data_loc` words are, and the strings' bytes.
    strings: [(usize, usize); MAX_STRINGS],
    string_count: usize,
}

#[derive(Debug)]
#[repr(C, align(8))]
struct Aligned<const BYTES: usize>([u8; BYTES]);

impl<const BYTES: usize> Default for Record<BYTES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const BYTES: usize> Record<BYTES> {
    /// A record with nothing but the common fields, all zero.
    pub const fn new() -> Self {
        Self {
            bytes: Aligned([0; BYTES]),
            len: COMMON_BYTES,
            align: 4,
            strings: [(0, 0); MAX_STRINGS],
            string_count: 0,
        }
    }

    fn put(&mut self, align: usize, value: &[u8]) -> &mut Self {
        let at = align_up(self.len, align);
        if let Some(to) = self.bytes.0.get_mut(at..at + value.len()) {
            to.copy_from_slice(value);
            self.len = at + value.len();
            self.align = self.align.max(align);
        }
        self
    }

    pub fn u8(&mut self, value: u8) -> &mut Self {
        self.put(1, &[value])
    }

    pub fn i16(&mut self, value: i16) -> &mut Self {
        self.put(2, &value.to_ne_bytes())
    }

    pub fn u32(&mut self, value: u32) -> &mut Self {
        self.put(4, &value.to_ne_bytes())
    }

    pub fn i32(&mut self, value: i32) -> &mut Self {
        self.put(4, &value.to_ne_bytes())
    }

    pub fn u64(&mut self, value: u64) -> &mut Self {
        self.put(8, &value.to_ne_bytes())
    }

    pub fn i64(&mut self, value: i64) -> &mut Self {
        self.put(8, &value.to_ne_bytes())
    }

    pub fn comm(&mut self, value: &[u8; COMM_LEN]) -> &mut Self {
        self.put(1, value)
    }

    /// The place of a string that [`Self::text`] adds behind the fields.
    pub fn string(&mut self) -> &mut Self {
        let at = align_up(self.len, 4);
        self.put(4, &[0; 4]);
        if let Some(slot) = self.strings.get_mut(self.string_count) {
            *slot = (at, 0);
            self.string_count += 1;
        }
        self
    }

    /// `__assign_str`: the text, up to a zero byte, of the string `index`, with
    /// the zero that ends it. After the last field, and in the strings' order.
    pub fn text(&mut self, index: usize, text: &[u8]) -> &mut Self {
        let end = text.iter().position(|&byte| byte == 0);
        let text = &text[..end.unwrap_or(text.len())];
        // The rest has to hold at least the zero, and the padding.
        let room = (BYTES.saturating_sub(16)).saturating_sub(self.len);
        let text = &text[..text.len().min(room)];
        self.data(index, text, 1)
    }

    /// Bytes of the string `index` as they are, and `zeroes` behind them.
    fn data(&mut self, index: usize, data: &[u8], zeroes: usize) -> &mut Self {
        let Some(&(at, _)) = self.strings[..self.string_count].get(index) else {
            return self;
        };
        let start = self.len;
        let size = data.len() + zeroes;
        if start + size > BYTES {
            return self;
        }
        self.bytes.0[start..start + data.len()].copy_from_slice(data);
        self.len += size;
        self.strings[index].1 = size;
        let word = (start as u32) | ((size as u32) << 16);
        self.bytes.0[at..at + 4].copy_from_slice(&word.to_ne_bytes());
        self
    }

    /// The record with the size Linux gives it: `sizeof(*entry)`, the strings
    /// and the padding.
    pub fn finish(&mut self) -> &mut [u8] {
        let strings: usize = self.strings[..self.string_count]
            .iter()
            .map(|(_, size)| size)
            .sum();
        let entry = align_up(self.len - strings, self.align);
        let size = record_size(entry + strings).min(BYTES);
        &mut self.bytes.0[..size]
    }
}

/// `LCB_F_*`: what is waited for.
pub const LCB_F_SPIN: u32 = 1 << 0;
pub const LCB_F_READ: u32 = 1 << 1;
pub const LCB_F_WRITE: u32 = 1 << 2;
pub const LCB_F_MUTEX: u32 = 1 << 5;

/// `__trace_sched_switch_state`: how the task that is switched away from is.
pub const STATE_RUNNING: u32 = 0;
pub const STATE_INTERRUPTIBLE: u32 = 0x1;
pub const STATE_UNINTERRUPTIBLE: u32 = 0x2;
pub const STATE_STOPPED: u32 = 0x4;
pub const STATE_TRACED: u32 = 0x8;
pub const STATE_DEAD: u32 = 0x10;
pub const STATE_ZOMBIE: u32 = 0x20;
/// `TASK_REPORT_MAX`: preempted while it ran.
pub const STATE_PREEMPTED: u32 = 0x100;

/// Define the function of an event: the check, and out of line the rest.
macro_rules! emitter {
    ($(#[$meta:meta])* $name:ident, $event:ident, $bytes:literal,
     ($($arg:ident: $ty:ty),*), |$record:ident| $build:expr, $how:expr) => {
        $(#[$meta])*
        #[inline(always)]
        pub fn $name($($arg: $ty),*) {
            #[cold]
            #[inline(never)]
            fn emit($($arg: $ty),*) {
                let mut $record = Record::<$bytes>::new();
                $build;
                submit(Tp::$event.id(), $record.finish(), $how);
            }
            if enabled(Tp::$event) {
                emit($($arg),*);
            }
        }
    };
}

/// A record with the fields of `sched_wakeup_template`.
fn wakeup_record(record: &mut Record<64>, task: &TaskInfo, cpu: usize) {
    record
        .comm(&task.comm)
        .i32(task.pid)
        .i32(task.prio)
        .i32(cpu as i32);
}

/// A record with the fields of `sched_stat_template` and `sched_stat_runtime`.
fn stat_record(record: &mut Record<64>, task: &TaskInfo, time: u64) {
    record.string().i32(task.pid).u64(time).text(0, &task.comm);
}

/// A record with the fields of `sched_process_template`.
fn process_record(record: &mut Record<64>, comm: &[u8; COMM_LEN], pid: i32, prio: i32) {
    record.string().i32(pid).i32(prio).text(0, comm);
}

const fn about(task: &TaskInfo, count: u64) -> Delivery<'static> {
    Delivery {
        count,
        target: task.task,
        current: None,
        user_mode: false,
    }
}

emitter! {
    /// A task is about to be made runnable.
    sched_waking, SchedWaking, 64, (task: &TaskInfo, cpu: usize),
    |record| wakeup_record(&mut record, task, cpu), about(task, 1)
}
emitter! {
    /// A task is runnable again.
    sched_wakeup, SchedWakeup, 64, (task: &TaskInfo, cpu: usize),
    |record| wakeup_record(&mut record, task, cpu), about(task, 1)
}
emitter! {
    /// A new task is runnable for the first time.
    sched_wakeup_new, SchedWakeupNew, 64, (task: &TaskInfo, cpu: usize),
    |record| wakeup_record(&mut record, task, cpu), about(task, 1)
}
emitter! {
    /// This CPU goes from `prev` to `next`.
    sched_switch, SchedSwitch, 96, (prev: &TaskInfo, state: u32, next: &TaskInfo),
    |record| record
        .comm(&prev.comm).i32(prev.pid).i32(prev.prio).i64(i64::from(state))
        .comm(&next.comm).i32(next.pid).i32(next.prio),
    Delivery { current: Some(prev), ..Delivery::PLAIN }
}
emitter! {
    /// A task goes to another CPU's run queue.
    sched_migrate_task, SchedMigrateTask, 64, (task: &TaskInfo, from: usize, to: usize),
    |record| record
        .string().i32(task.pid).i32(task.prio).i32(from as i32).i32(to as i32)
        .text(0, &task.comm),
    Delivery::PLAIN
}
emitter! {
    /// The last of a task is freed.
    sched_process_free, SchedProcessFree, 64, (task: &TaskInfo),
    |record| process_record(&mut record, &task.comm, task.pid, task.prio), Delivery::PLAIN
}
emitter! {
    /// A thread exits; `group_dead`: as the last of its process.
    sched_process_exit, SchedProcessExit, 64, (task: &TaskInfo, group_dead: bool),
    |record| record
        .comm(&task.comm).i32(task.pid).i32(task.prio).u8(u8::from(group_dead)),
    Delivery::PLAIN
}
emitter! {
    /// The running task waits for a child, `pid` or, with 0, any.
    sched_process_wait, SchedProcessWait, 64, (task: &TaskInfo, pid: i32),
    |record| process_record(&mut record, &task.comm, pid, task.prio), Delivery::PLAIN
}
emitter! {
    /// The running task has made a new one.
    sched_process_fork, SchedProcessFork, 96, (parent: &TaskInfo, child: &TaskInfo),
    |record| record
        .string().i32(parent.pid).string().i32(child.pid)
        .text(0, &parent.comm).text(1, &child.comm),
    Delivery::PLAIN
}

/// The record of `sched_process_exec`. A path is too long for a [`Record`],
/// which is on the stack.
fn exec_record(filename: &[u8], pid: i32, old_pid: i32) -> Vec<u8> {
    /// `PATH_MAX`, with the zero that ends the path.
    const PATH_MAX: usize = 4096;
    /// The common fields and three words.
    const FIELDS: usize = COMMON_BYTES + 12;
    let end = filename.iter().position(|&byte| byte == 0);
    let filename = &filename[..end.unwrap_or(filename.len()).min(PATH_MAX - 1)];
    let size = filename.len() + 1;
    let total = record_size(FIELDS + size);
    let mut record = Vec::with_capacity(total);
    record.resize(COMMON_BYTES, 0);
    let place = (FIELDS as u32) | ((size as u32) << 16);
    record.extend_from_slice(&place.to_ne_bytes());
    record.extend_from_slice(&pid.to_ne_bytes());
    record.extend_from_slice(&old_pid.to_ne_bytes());
    record.extend_from_slice(filename);
    record.resize(total, 0);
    record
}

/// The running task runs the program `filename` from now on. Unlike the other
/// events for a caller that may allocate.
#[inline(always)]
pub fn sched_process_exec(filename: &[u8], pid: i32, old_pid: i32) {
    #[cold]
    #[inline(never)]
    fn emit(filename: &[u8], pid: i32, old_pid: i32) {
        let mut record = exec_record(filename, pid, old_pid);
        submit(Tp::SchedProcessExec.id(), &mut record, Delivery::PLAIN);
    }
    if enabled(Tp::SchedProcessExec) {
        emit(filename, pid, old_pid);
    }
}
emitter! {
    /// `task` gets the CPU of `current`, which it waited for. `current` is still
    /// the running task.
    sched_stat_wait, SchedStatWait, 64, (current: &TaskInfo, task: &TaskInfo, delay: u64),
    |record| stat_record(&mut record, task, delay),
    Delivery { current: Some(current), ..about(task, delay) }
}
emitter! {
    /// A task slept, and could have been woken by a signal.
    sched_stat_sleep, SchedStatSleep, 64, (task: &TaskInfo, delay: u64),
    |record| stat_record(&mut record, task, delay), about(task, delay)
}
emitter! {
    /// A task waited for I/O.
    sched_stat_iowait, SchedStatIowait, 64, (task: &TaskInfo, delay: u64),
    |record| stat_record(&mut record, task, delay), about(task, delay)
}
emitter! {
    /// A task slept uninterruptibly.
    sched_stat_blocked, SchedStatBlocked, 64, (task: &TaskInfo, delay: u64),
    |record| stat_record(&mut record, task, delay), about(task, delay)
}
emitter! {
    /// The running task ran for `runtime` ns since the last such event.
    sched_stat_runtime, SchedStatRuntime, 64, (task: &TaskInfo, runtime: u64),
    |record| stat_record(&mut record, task, runtime),
    Delivery { count: runtime, current: Some(task), ..Delivery::PLAIN }
}
emitter! {
    irq_handler_entry, IrqHandlerEntry, 128, (irq: u32, name: &str),
    |record| record.i32(irq as i32).string().text(0, name.as_bytes()), Delivery::PLAIN
}
emitter! {
    irq_handler_exit, IrqHandlerExit, 32, (irq: u32, handled: bool),
    |record| record.i32(irq as i32).i32(i32::from(handled)), Delivery::PLAIN
}
emitter! {
    softirq_entry, SoftirqEntry, 32, (vector: u32),
    |record| record.u32(vector), Delivery::PLAIN
}
emitter! {
    softirq_exit, SoftirqExit, 32, (vector: u32),
    |record| record.u32(vector), Delivery::PLAIN
}
emitter! {
    /// `timer`, with the callback `function`, is started.
    hrtimer_start, HrtimerStart, 64,
    (timer: usize, function: usize, expires: u64, softexpires: u64, mode: u32, was_armed: bool),
    |record| record
        .u64(timer as u64).u64(function as u64).u64(expires).u64(softexpires).u32(mode)
        .u8(u8::from(was_armed)),
    Delivery::PLAIN
}
emitter! {
    hrtimer_expire_entry, HrtimerExpireEntry, 64, (timer: usize, now: u64, function: usize),
    |record| record.u64(timer as u64).u64(now).u64(function as u64), Delivery::PLAIN
}
emitter! {
    hrtimer_expire_exit, HrtimerExpireExit, 32, (timer: usize),
    |record| record.u64(timer as u64), Delivery::PLAIN
}
emitter! {
    hrtimer_cancel, HrtimerCancel, 32, (timer: usize),
    |record| record.u64(timer as u64), Delivery::PLAIN
}
emitter! {
    /// `flags` has the CPU in its low 18 bits and the bucket above bit 22.
    timer_start, TimerStart, 64,
    (timer: usize, function: usize, expires: u64, bucket_expiry: u64, now: u64, flags: u32),
    |record| record
        .u64(timer as u64).u64(function as u64).u64(expires).u64(bucket_expiry).u64(now)
        .u32(flags),
    Delivery::PLAIN
}
emitter! {
    timer_expire_entry, TimerExpireEntry, 64,
    (timer: usize, now: u64, function: usize, baseclk: u64),
    |record| record.u64(timer as u64).u64(now).u64(function as u64).u64(baseclk),
    Delivery::PLAIN
}
emitter! {
    timer_expire_exit, TimerExpireExit, 32, (timer: usize),
    |record| record.u64(timer as u64), Delivery::PLAIN
}
emitter! {
    timer_cancel, TimerCancel, 32, (timer: usize),
    |record| record.u64(timer as u64), Delivery::PLAIN
}
#[cfg(target_arch = "x86_64")]
emitter! {
    page_fault_user, PageFaultUser, 64, (address: u64, ip: u64, error_code: u64),
    |record| record.u64(address).u64(ip).u64(error_code), Delivery::PLAIN
}
#[cfg(target_arch = "x86_64")]
emitter! {
    page_fault_kernel, PageFaultKernel, 64, (address: u64, ip: u64, error_code: u64),
    |record| record.u64(address).u64(ip).u64(error_code), Delivery::PLAIN
}
emitter! {
    /// `result` is one of `TRACE_SIGNAL_*`.
    signal_generate, SignalGenerate, 64,
    (signal: u32, errno: i32, code: i32, task: &TaskInfo, group: bool, result: SignalResult),
    |record| record
        .i32(signal as i32).i32(errno).i32(code).comm(&task.comm).i32(task.pid)
        .i32(i32::from(group)).i32(result as i32),
    Delivery::PLAIN
}
emitter! {
    signal_deliver, SignalDeliver, 64,
    (signal: u32, errno: i32, code: i32, handler: u64, flags: u64),
    |record| record.i32(signal as i32).i32(errno).i32(code).u64(handler).u64(flags),
    Delivery::PLAIN
}
emitter! {
    task_newtask, TaskNewtask, 64, (task: &TaskInfo, clone_flags: u64, oom_score_adj: i16),
    |record| record.i32(task.pid).comm(&task.comm).u64(clone_flags).i16(oom_score_adj),
    Delivery::PLAIN
}
emitter! {
    task_rename, TaskRename, 64,
    (pid: i32, old: &[u8; COMM_LEN], new: &[u8; COMM_LEN], oom_score_adj: i16),
    |record| record.i32(pid).comm(old).comm(new).i16(oom_score_adj), Delivery::PLAIN
}
emitter! {
    contention_begin, ContentionBegin, 32, (lock: usize, flags: u32),
    |record| record.u64(lock as u64).u32(flags), Delivery::PLAIN
}
emitter! {
    contention_end, ContentionEnd, 32, (lock: usize, ret: i32),
    |record| record.u64(lock as u64).i32(ret), Delivery::PLAIN
}
emitter! {
    /// `state` is [`PWR_EVENT_EXIT`] when the CPU leaves its idle state.
    cpu_idle, CpuIdle, 32, (state: u32, cpu: usize),
    |record| record.u32(state).u32(cpu as u32), Delivery::PLAIN
}
emitter! {
    /// `cpu` goes to `khz`.
    cpu_frequency, CpuFrequency, 32, (khz: u32, cpu: usize),
    |record| record.u32(khz).u32(cpu as u32), Delivery::PLAIN
}

/// `PWR_EVENT_EXIT`.
pub const PWR_EVENT_EXIT: u32 = u32::MAX;

/// What became of a generated signal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum SignalResult {
    Delivered = 0,
    Ignored = 1,
    AlreadyPending = 2,
    OverflowFail = 3,
    LoseInfo = 4,
}

/// Whether the wait for a lock is of interest to anybody. Checked once for a
/// wait, whose begin and end then both go out.
#[inline(always)]
pub fn contention_enabled() -> bool {
    enabled(Tp::ContentionBegin) || enabled(Tp::ContentionEnd)
}
