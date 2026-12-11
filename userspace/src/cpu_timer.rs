// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The CPU-time clocks as clocks for POSIX timers: Linux
//! `kernel/time/posix-cpu-timers.c` (v7.1-rc5, `ecd997b0189a`).
//!
//! A CPU clock advances only while a thread it counts runs, so no hrtimer can
//! be set for a time on it. Every thread and every process has a [`CpuTimers`]
//! instead (`struct posix_cputimers`): the timers that wait for its clock, the
//! earliest first, whichever process they belong to. The tick of a thread that
//! runs looks at its own and at its process's
//! (`crate::posix_timer::cpu_timer_tick`).
//!
//! The queue lock is a leaf.

use alloc::collections::BinaryHeap;
use alloc::sync::Arc;
use core::cmp::Reverse;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::{TaskCputime, TaskTimes};

use crate::handlers::{cpu_clock_target, CpuClockTarget, CPUCLOCK_CLOCK_MASK, CPUCLOCK_VIRT};
use crate::proc_cpu_time::ProcessCputime;

/// `(owning process, timerid)`.
pub(crate) type TimerKey = (u64, u32);

/// Timers on a CPU clock anywhere: whether a tick has anything to look for.
static TIMERS: AtomicUsize = AtomicUsize::new(0);

/// Whether any POSIX timer on a CPU clock exists.
pub(crate) fn any() -> bool {
    TIMERS.load(Ordering::Acquire) != 0
}

/// What a clock counts. Linux has a third, `CPUCLOCK_SCHED`, which reads the
/// same as `CPUCLOCK_PROF` here (`cpu_clock_sample_ns`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Which {
    /// User time (`CPUCLOCK_VIRT`).
    User = 0,
    /// User and system time.
    Total = 1,
}

impl Which {
    pub(crate) const ALL: [Self; 2] = [Self::User, Self::Total];

    pub(crate) fn of(self, times: TaskTimes) -> u64 {
        match self {
            Self::User => times.utime_ns,
            Self::Total => times.total_ns(),
        }
    }
}

/// `struct posix_cputimer_base`.
#[derive(Debug, Default)]
struct Queue {
    /// By expiry. Has room for all `timers`, so that arming one allocates
    /// nothing: a periodic timer is armed again where its signal is taken.
    armed: BinaryHeap<Reverse<(u64, TimerKey)>>,
    /// Timers on this clock, armed or not.
    timers: usize,
}

#[derive(Debug, Default)]
struct Queues {
    by_clock: [Queue; 2],
    /// The thread, or the last thread of the process, was released.
    closed: bool,
}

/// The POSIX timers on one thread's or one process's CPU clocks
/// (`struct posix_cputimers`).
#[derive(Debug)]
pub(crate) struct CpuTimers {
    queues: IrqSafeSpinLock<Queues>,
    /// The earliest expiry in each queue, `u64::MAX` for none
    /// (`posix_cputimer_base::nextevt`). Written under the lock. A tick that
    /// reads the old value acts on the new one at the next tick.
    next: [AtomicU64; 2],
}

impl Default for CpuTimers {
    fn default() -> Self {
        Self {
            queues: IrqSafeSpinLock::new(Queues::default()),
            next: [const { AtomicU64::new(u64::MAX) }; 2],
        }
    }
}

impl CpuTimers {
    /// No timer waits for these clocks (`expiry_cache_is_inactive`), so there
    /// is no need to read them.
    pub(crate) fn is_idle(&self) -> bool {
        let mut next = self.next.iter();
        next.all(|next| next.load(Ordering::Acquire) == u64::MAX)
    }

    fn update_next(&self, which: Which, queue: &Queue) {
        let next = queue.armed.peek().map_or(u64::MAX, |&Reverse((at, _))| at);
        self.next[which as usize].store(next, Ordering::Release);
    }

    /// Take the earliest timer if `now` has reached it (`collect_timerqueue`).
    /// Allocates and frees nothing.
    pub(crate) fn take_due(&self, which: Which, now: u64) -> Option<TimerKey> {
        if now < self.next[which as usize].load(Ordering::Acquire) {
            return None;
        }
        let mut queues = self.queues.lock();
        let queue = &mut queues.by_clock[which as usize];
        let &Reverse((expires, key)) = queue.armed.peek()?;
        if now < expires {
            return None;
        }
        queue.armed.pop();
        self.update_next(which, queue);
        Some(key)
    }

    /// The thread or the process is gone, and its clocks stand still
    /// (`posix_cpu_timers_exit`, `posix_cpu_timers_exit_group`). The timers
    /// remain, but cannot be armed any more.
    pub(crate) fn close(&self) {
        let armed = {
            let mut queues = self.queues.lock();
            queues.closed = true;
            Which::ALL.map(|which| {
                let queue = &mut queues.by_clock[which as usize];
                let armed = core::mem::take(&mut queue.armed);
                self.update_next(which, queue);
                armed
            })
        };
        drop(armed);
    }
}

#[derive(Debug, Clone)]
enum Source {
    Thread(Arc<TaskCputime>, Arc<CpuTimers>),
    Process(Arc<ProcessCputime>),
}

/// A POSIX timer's place on its CPU clock (`struct cpu_timer`). Dropping it
/// takes the timer off.
#[derive(Debug)]
pub(crate) struct CpuTimer {
    source: Source,
    which: Which,
    key: TimerKey,
}

impl CpuTimer {
    /// `posix_cpu_timer_create` by thread `caller`. `None` if `clock` names no
    /// thread or process that it may use.
    pub(crate) fn new(caller: u64, clock: i32, key: TimerKey) -> Option<Self> {
        let source = match cpu_clock_target(caller, clock, false)? {
            CpuClockTarget::Thread(thread) => {
                let task = crate::task::task_get(thread)?;
                Source::Thread(task.cputime.clone(), task.cpu_timers.clone())
            }
            CpuClockTarget::Process(member) => {
                Source::Process(crate::task::process_cputime_of(member)?)
            }
        };
        let which = match clock & CPUCLOCK_CLOCK_MASK {
            CPUCLOCK_VIRT => Which::User,
            _ => Which::Total,
        };
        let timer = Self { source, which, key };
        {
            let mut queues = timer.timers().queues.lock();
            let queue = &mut queues.by_clock[which as usize];
            queue.timers += 1;
            let room = queue.timers - queue.armed.len();
            queue.armed.reserve(room);
        }
        TIMERS.fetch_add(1, Ordering::Release);
        Some(timer)
    }

    fn timers(&self) -> &CpuTimers {
        match &self.source {
            Source::Thread(_, timers) => timers,
            Source::Process(process) => &process.timers,
        }
    }

    /// The time on the clock, or `None` if its thread or process is gone.
    pub(crate) fn now(&self) -> Option<u64> {
        if self.timers().queues.lock().closed {
            return None;
        }
        Some(self.which.of(match &self.source {
            Source::Thread(cputime, _) => cputime.sample(),
            Source::Process(process) => process.group(),
        }))
    }

    /// `arm_timer`: wait for `expires`. The timer must not be armed.
    pub(crate) fn arm(&self, expires: u64) {
        let timers = self.timers();
        let mut queues = timers.queues.lock();
        if queues.closed {
            return;
        }
        let queue = &mut queues.by_clock[self.which as usize];
        queue.armed.push(Reverse((expires, self.key)));
        timers.update_next(self.which, queue);
    }

    /// `disarm_timer`.
    pub(crate) fn disarm(&self) {
        let timers = self.timers();
        let mut queues = timers.queues.lock();
        let queue = &mut queues.by_clock[self.which as usize];
        queue.armed.retain(|&Reverse((_, key))| key != self.key);
        timers.update_next(self.which, queue);
    }

    pub(crate) fn is_armed(&self) -> bool {
        let queues = self.timers().queues.lock();
        let mut armed = queues.by_clock[self.which as usize].armed.iter();
        armed.any(|&Reverse((_, key))| key == self.key)
    }
}

impl Drop for CpuTimer {
    fn drop(&mut self) {
        self.disarm();
        self.timers().queues.lock().by_clock[self.which as usize].timers -= 1;
        TIMERS.fetch_sub(1, Ordering::Release);
    }
}
