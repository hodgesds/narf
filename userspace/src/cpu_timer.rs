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
//! (`crate::posix_timer::cpu_timer_tick`). A process's has its ITIMER_VIRTUAL
//! and ITIMER_PROF too (`signal_struct::it`), and a `clock_nanosleep` on a
//! CPU clock waits there like a timer.
//!
//! The queue lock is a leaf.

use alloc::collections::BinaryHeap;
use alloc::sync::Arc;
use core::cmp::Reverse;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_scheduler::narf_time::TICK_NSEC;
use narf_scheduler::{TaskCputime, TaskTimes};

use crate::handlers::{cpu_clock_target, CpuClockTarget, CPUCLOCK_CLOCK_MASK, CPUCLOCK_VIRT};
use crate::proc_cpu_time::ProcessCputime;

/// `(owning process, timerid)`, or `(sleeping task, SLEEPER)`.
pub(crate) type TimerKey = (u64, u32);

/// In a key: the wait of a `clock_nanosleep` ([`nanosleep`]). No
/// timer has this id.
pub(crate) const SLEEPER: u32 = u32::MAX;

/// POSIX timers on a CPU clock, sleepers on one and armed interval timers,
/// anywhere: whether a tick has anything to look for.
static TIMERS: AtomicUsize = AtomicUsize::new(0);

/// Whether anything waits for a CPU clock.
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

/// ITIMER_VIRTUAL or ITIMER_PROF of a process (`struct cpu_itimer`).
#[derive(Debug, Clone, Copy, Default)]
struct Itimer {
    /// On the process's clock; 0 = disarmed. Change it with [`Self::set`].
    expires: u64,
    interval: u64,
}

impl Itimer {
    fn set(&mut self, expires: u64) {
        match (self.expires != 0, expires != 0) {
            (false, true) => _ = TIMERS.fetch_add(1, Ordering::Release),
            (true, false) => _ = TIMERS.fetch_sub(1, Ordering::Release),
            _ => {}
        }
        self.expires = expires;
    }

    /// `get_cpu_itimer`: `(time left, interval)` at `now`. Past its expiry it
    /// is "about to fire" and has a tick left, as 0 would mean disarmed. At its
    /// expiry it has 0 left all the same: Linux tests `val < t` here.
    fn left(&self, now: u64) -> (u64, u64) {
        let left = match self.expires {
            0 => 0,
            expires if expires < now => TICK_NSEC,
            expires => expires - now,
        };
        (left, self.interval)
    }

    /// What `setitimer` says the timer was (`set_process_cpu_timer`): as
    /// [`Self::left`], with a tick left at its expiry too (`*oldval <= now`).
    fn replaced(&self, now: u64) -> (u64, u64) {
        match self.left(now) {
            (0, interval) if self.expires != 0 => (TICK_NSEC, interval),
            left => left,
        }
    }
}

#[derive(Debug, Default)]
struct Queues {
    by_clock: [Queue; 2],
    /// A thread's own are never armed.
    itimers: [Itimer; 2],
    /// The thread, or the last thread of the process, was released.
    closed: bool,
}

/// The POSIX timers on one thread's or one process's CPU clocks
/// (`struct posix_cputimers`).
#[derive(Debug)]
pub(crate) struct CpuTimers {
    queues: IrqSafeSpinLock<Queues>,
    /// The earliest expiry on each clock, `u64::MAX` for none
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

    fn update_next(&self, which: Which, queues: &Queues) {
        let armed = &queues.by_clock[which as usize].armed;
        let timer = armed.peek().map_or(u64::MAX, |&Reverse((at, _))| at);
        let next = match queues.itimers[which as usize].expires {
            0 => timer,
            itimer => timer.min(itimer),
        };
        self.next[which as usize].store(next, Ordering::Release);
    }

    /// `get_cpu_itimer`: `(time left, interval)` at `now`.
    pub(crate) fn itimer(&self, which: Which, now: u64) -> (u64, u64) {
        self.queues.lock().itimers[which as usize].left(now)
    }

    /// `set_cpu_itimer`: run for `value` from `now`, or stop for 0. Returns
    /// what the timer was.
    pub(crate) fn set_itimer(
        &self,
        which: Which,
        value: u64,
        interval: u64,
        now: u64,
    ) -> (u64, u64) {
        let mut queues = self.queues.lock();
        let closed = queues.closed;
        let itimer = &mut queues.itimers[which as usize];
        let old = itimer.replaced(now);
        itimer.interval = interval;
        // A tick more, as in Linux: its clocks count whole ticks, and a
        // program may compare what `getitimer` reports with that.
        itimer.set(match value {
            _ if closed => 0,
            0 => 0,
            _ => now.saturating_add(value).saturating_add(TICK_NSEC),
        });
        self.update_next(which, &queues);
        old
    }

    /// `check_cpu_itimer`: whether the interval timer is due at `now`. It then
    /// runs on for one interval, so a late tick's periods come with the next
    /// ones, one a tick. Allocates nothing.
    pub(crate) fn itimer_due(&self, which: Which, now: u64) -> bool {
        if now < self.next[which as usize].load(Ordering::Acquire) {
            return false;
        }
        let mut queues = self.queues.lock();
        let itimer = &mut queues.itimers[which as usize];
        if itimer.expires == 0 || now < itimer.expires {
            return false;
        }
        itimer.set(match itimer.interval {
            0 => 0,
            interval => itimer.expires.saturating_add(interval),
        });
        self.update_next(which, &queues);
        true
    }

    /// Take the earliest timer if `now` has reached it (`collect_timerqueue`).
    /// Allocates and frees nothing.
    pub(crate) fn take_due(&self, which: Which, now: u64) -> Option<TimerKey> {
        if now < self.next[which as usize].load(Ordering::Acquire) {
            return None;
        }
        let mut queues = self.queues.lock();
        let armed = &mut queues.by_clock[which as usize].armed;
        let &Reverse((expires, key)) = armed.peek()?;
        if now < expires {
            return None;
        }
        armed.pop();
        self.update_next(which, &queues);
        Some(key)
    }

    /// The thread or the process is gone, and its clocks stand still
    /// (`posix_cpu_timers_exit`, `posix_cpu_timers_exit_group`). The timers
    /// remain, but cannot be armed any more. The interval timers end with the
    /// process.
    pub(crate) fn close(&self) {
        let armed = {
            let mut queues = self.queues.lock();
            queues.closed = true;
            Which::ALL.map(|which| {
                let armed = core::mem::take(&mut queues.by_clock[which as usize].armed);
                queues.itimers[which as usize].set(0);
                self.update_next(which, &queues);
                armed
            })
        };
        drop(armed);
    }
}

impl Drop for CpuTimers {
    /// Stop counting the interval timers of a process that never closed.
    fn drop(&mut self) {
        self.close();
    }
}

#[derive(Debug, Clone)]
enum Source {
    Thread(narf_lib::tcb_arena::TcbArc<TaskCputime>, Arc<CpuTimers>),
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
        Some(self.time())
    }

    /// The time on the clock, also after its thread or process is gone: it
    /// stands still then.
    fn time(&self) -> u64 {
        self.which.of(match &self.source {
            Source::Thread(cputime, _) => cputime.sample(),
            Source::Process(process) => process.group(),
        })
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
        timers.update_next(self.which, &queues);
    }

    /// `disarm_timer`.
    pub(crate) fn disarm(&self) {
        let timers = self.timers();
        let mut queues = timers.queues.lock();
        let queue = &mut queues.by_clock[self.which as usize];
        queue.armed.retain(|&Reverse((_, key))| key != self.key);
        timers.update_next(self.which, &queues);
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

/// How a `clock_nanosleep` on a CPU-time clock ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Slept {
    /// The clock reached the expiry.
    Done,
    /// A signal came first: the expiry, and the time left until then.
    Interrupted { expires: u64, left: u64 },
}

/// `do_cpu_nanosleep`: wait until `clock` reaches `expires`, or for `value` from
/// now if that is `None`. `park` blocks the calling task until the closure it
/// is given is true, a signal is there, or for no reason. Returns an errno if
/// the clock is nobody's, or the task's own, which stands still while it
/// sleeps (`posix_cpu_nsleep`).
///
/// The tick that finds the clock there wakes the task, and the clock alone says
/// whether the sleep is over. One whose thread or process is gone never gets
/// there, and only a signal ends the sleep, as in Linux.
pub(crate) fn nanosleep(
    task: u64,
    clock: i32,
    value: u64,
    expires: Option<u64>,
    mut park: impl FnMut(&dyn Fn() -> bool),
) -> Result<Slept, i64> {
    let own = |target| matches!(target, CpuClockTarget::Thread(thread) if thread == task);
    if cpu_clock_target(task, clock, false).is_some_and(own) {
        return Err(crate::errno::EINVAL);
    }
    let timer = CpuTimer::new(task, clock, (task, SLEEPER)).ok_or(crate::errno::EINVAL)?;
    let now = timer.now().ok_or(crate::errno::ESRCH)?;
    let expires = expires.unwrap_or_else(|| now.saturating_add(value));
    if expires > now {
        timer.arm(expires);
    }
    loop {
        let now = timer.time();
        if now >= expires {
            return Ok(Slept::Done);
        }
        if crate::handlers::is_signal_pending(task) {
            let left = expires - now;
            return Ok(Slept::Interrupted { expires, left });
        }
        park(&|| timer.time() >= expires);
        // Taken by a tick whose reading of the clock was ahead of this one's.
        if timer.time() < expires && !timer.is_armed() {
            timer.arm(expires);
        }
    }
}
