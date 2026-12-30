// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Wave-73 — POSIX per-process timers (`timer_create` / `timer_settime`
//! / `timer_gettime` / `timer_delete`) + `clock_nanosleep`.
//!
//! Signal-delivered sibling of `timerfd_*`. A timer is a (clockid,
//! sigevent) tuple that belongs to the process, whichever thread made it;
//! arming records an `itimerspec` (initial + interval).
//!
//! An expiry queues the timer's signal, as `posixtimer_send_sigqueue` does:
//! every timer has one entry of its own in its pending set's queue, also for
//! a standard signal, and whoever takes it gets its siginfo (`si_timerid`,
//! `si_overrun`, `si_value`). The entry lives in the timer
//! ([`SignalTimers`]) and [`PendingQueue`] orders it among the siginfo
//! that senders queue. `timer_settime` and `timer_delete` take it back.
//!
//! Expiry is driven by hrtimers, as in Linux: every POSIX timer owns an
//! hrtimer on its clock's base (`k_itimer::it.real.timer`, callback
//! `posix_timer_fn`), and every process that used its ITIMER_REAL owns one on
//! the MONOTONIC base (`signal_struct::real_timer`, callback `it_real_fn`).
//! Both callbacks run in hard-IRQ context on the CPU whose base holds the
//! timer: they take only IRQ-safe locks, never allocate (the pending rows are
//! seeded when the timer is created or armed), and never restart the timer.
//!
//! A periodic timer restarts when its signal is taken ([`dequeue_signal`] and
//! [`sigalrm_dequeued`], Linux `posixtimer_deliver_signal` and
//! `posixtimer_rearm_itimer`), which "prevents a DoS with small increments in
//! the high resolution timer case" (`kernel/time/itimer.c`): a callback that
//! restarted it kept its CPU in hard IRQ for as long as the interval was
//! shorter than the callback. While the signal is blocked or ignored the
//! timer does not run at all; the periods that pass are counted as overrun
//! when it restarts.
//!
//! A timer on a CPU-time clock has no hrtimer: it waits in the queue of the
//! thread or process whose time it measures ([`crate::cpu_timer`]), and the
//! tick of a thread that advances the clock expires it ([`cpu_timer_tick`]).
//! All else is the same. The process's ITIMER_VIRTUAL and ITIMER_PROF, and a
//! `clock_nanosleep` on a CPU-time clock, wait there as well.
//!
//! Lock order: [`PendingQueue`] → `TIMERS` → the pending bits; and `TIMERS` /
//! `IT_REAL` → hrtimer base lock, CPU-clock queue lock and thread-group
//! CPU-time lock. No other signal-table lock is taken with one of them held.
//! No hrtimer is cancelled-and-waited (`hrtimer_cancel`, also run by
//! [`KTimer`]'s `Drop`) with one of those locks held: a callback may be
//! waiting for it.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::TcbMap;
use narf_lib::tracepoint::{enabled, SignalResult, Tp};
use narf_scheduler::narf_time::hrtimer::{
    self, ClockId, HrTimer, HrTimerFn, HrtimerMode, HrtimerRestart,
};

use crate::cpu_timer::{self, CpuTimer};
use crate::handlers::{current_task_id, is_cpu_clock, PendingQueue, QueuedSiginfo, SI_KERNEL};
use crate::syscall::{SyscallReturn, TrapContext};

// ── `sigevent.sigev_notify` ──────────────────────────────────────────
const SIGEV_SIGNAL: i32 = 0;
const SIGEV_NONE: i32 = 1;
const SIGEV_THREAD: i32 = 2;
/// A modifier bit, not a value: `SIGEV_SIGNAL | SIGEV_THREAD_ID` means
/// "queue the signal to the thread named in `sigev_notify_thread_id`".
/// glibc's `SIGEV_THREAD` implementation rewrites the user's sigevent to
/// exactly that before issuing `timer_create`, so rejecting it breaks
/// every `SIGEV_THREAD` timer in a glibc program.
const SIGEV_THREAD_ID: i32 = 4;

// ── `timer_settime` flags ────────────────────────────────────────────
const TIMER_ABSTIME: u64 = 1;

/// `si_code` of a timer's signal.
const SI_TIMER: i32 = -2;

const SIGALRM: u32 = 14;
/// `good_sigevent()` bounds `sigev_signo` by `SIGRTMAX`, which is 64 on
/// every Linux ABI NARF targets.
const SIGRTMAX: i32 = 64;

// ── errnos, returned the way every other Linux-compat handler does ───
//
// These used to be a bare `-1`. A `-1` return is not a sentinel once it
// crosses into libc: the syscall stub sees a value in [-4095, -1] and
// reports `-ret` as `errno`, so `-1` arrives as errno 1 = EPERM. Every
// failure in this file — a stale timer id, a faulting `itimerspec`, an
// unknown clock, an out-of-range `which` — therefore looked to a caller
// like a permission denial, which is the one diagnosis none of them
// admit: none of these syscalls has a privileged variant, so there is
// nothing for the caller to acquire and no reason for `strace` output
// to say "Operation not permitted". The errnos below are what Linux
// actually returns, and they are separable answers: EINVAL means "fix
// the argument", EFAULT means "fix the pointer", EOPNOTSUPP means "this
// kernel does not implement it, use your fallback".
use crate::errno::{to_ret as err, *};

// ── `clockid_t` as the 32-bit `int` the ABI actually delivers ────────
//
// `kernel/time/posix-timers.c::posix_clocks[]`. `timer_create` and
// `clock_nanosleep` classify the *whole* table: a clockid Linux knows but
// cannot arm a timer or sleep on is EOPNOTSUPP, while one it does not know
// at all is EINVAL, and the two are not interchangeable to a caller probing
// for clock support.
pub(crate) const CLOCKID_REALTIME: i32 = 0;
pub(crate) const CLOCKID_MONOTONIC: i32 = 1;
pub(crate) const CLOCKID_PROCESS_CPUTIME_ID: i32 = 2;
pub(crate) const CLOCKID_THREAD_CPUTIME_ID: i32 = 3;
pub(crate) const CLOCKID_MONOTONIC_RAW: i32 = 4;
pub(crate) const CLOCKID_REALTIME_COARSE: i32 = 5;
pub(crate) const CLOCKID_MONOTONIC_COARSE: i32 = 6;
pub(crate) const CLOCKID_BOOTTIME: i32 = 7;
pub(crate) const CLOCKID_REALTIME_ALARM: i32 = 8;
pub(crate) const CLOCKID_BOOTTIME_ALARM: i32 = 9;
pub(crate) const CLOCKID_TAI: i32 = 11;

/// Largest timerid `lock_timer()` will look up — see [`timer_id_arg`].
const TIMER_ID_MAX: u32 = i32::MAX as u32;

/// `kernel/time/posix-timers.c::lock_timer`:
///
/// ```text
///     /*
///      * timer_t could be any type >= int and we want to make sure any
///      * @timer_id outside positive int range fails lookup.
///      */
///     if ((unsigned long long)timer_id > INT_MAX)
///             return NULL;
/// ```
///
/// `timer_t` is `int`, so only the low 32 bits of the register reach the
/// kernel and an id with bit 31 set is a *negative* int — it can never
/// name a live timer. Returning `None` here (→ EINVAL at every call
/// site) keeps NARF from ever resolving `0xFFFF_FFFF` to a real entry
/// once the id allocator has wrapped, which Linux structurally cannot do
/// because `posix_timer_add()` only ever hands out 0..INT_MAX.
fn timer_id_arg(raw: u64) -> Option<u32> {
    let id = raw as u32;
    (id <= TIMER_ID_MAX).then_some(id)
}

/// `enum posix_timer_state`, and the one further place a periodic timer can
/// be: on its process's `ignored_posix_timers` list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    /// Not running. A SIGEV_NONE timer is never anything else.
    Disarmed,
    /// It runs.
    Armed,
    /// Periodic and expired. Not running until its signal is taken.
    RequeuePending,
    /// As `RequeuePending`, but with no signal: the process ignores it. A
    /// disposition that no longer does raises it ([`signal_unignored`]).
    Ignored,
}

/// Timers with their signal queued and in [`Status::Ignored`]: whether taking
/// or discarding a signal, or installing a handler, has a timer to look for.
/// Only [`PosixTimer::set_queued`] and [`PosixTimer::set_status`] change them.
static QUEUED: AtomicU64 = AtomicU64::new(0);
static IGNORED: AtomicU64 = AtomicU64::new(0);

/// Where a timer's signal goes, settled by `good_sigevent()` at creation.
#[derive(Debug, Clone, Copy)]
struct Destination {
    /// The thread `sigev_notify_thread_id` names (`SIGEV_THREAD_ID`), or else
    /// the process, by its leader's task: the thread that made the timer may
    /// exit before the timer goes.
    target: u64,
    /// The signal is queued to the `target` THREAD (`PIDTYPE_PID`) and not to
    /// the process (`PIDTYPE_TGID`), where any thread that does not block it
    /// may take it.
    thread_directed: bool,
    /// The pending set that makes it: `target`'s own or its process's shared
    /// one.
    key: u64,
    /// 0 for SIGEV_NONE, which never runs: only `timer_gettime` looks at its
    /// time.
    signum: u32,
}

impl Destination {
    /// The thread the signal is for first, like `kill`'s target.
    fn thread(&self) -> u64 {
        if self.thread_directed {
            self.target
        } else {
            crate::handlers::posixtimer_get_target(self.target)
        }
    }

    /// Whether the signal would be dropped as ignored right now
    /// (`prepare_signal`). Reads the signal tables, so no lock may be held.
    fn ignored(&self) -> bool {
        crate::handlers::signal_ignored_at_generation(self.thread(), self.signum, false)
    }

    /// The signal was queued, in a set that was empty before or not: wake
    /// whoever takes it. No lock may be held.
    fn notify(&self, was_empty: bool) {
        crate::handlers::irq_signal_notify(
            self.thread(),
            self.key,
            self.thread_directed,
            self.signum,
            was_empty,
        );
    }

    /// Tell a tracer what became of the signal. No lock may be held.
    fn generated(&self, code: i32, result: SignalResult) {
        if enabled(Tp::SignalGenerate) {
            let to_process = !self.thread_directed;
            crate::task_events::signal_generated(
                self.thread(),
                self.signum,
                (0, code),
                to_process,
                || result,
            );
        }
    }
}

/// `hrtimer_forward` on a stored deadline: the whole `interval`s from
/// `deadline` that bring it after `now`, and the deadline there. `(0,
/// deadline)` if it is still ahead.
pub(crate) fn forward(deadline: u64, interval: u64, now: u64) -> (u64, u64) {
    if interval == 0 || now < deadline {
        return (0, deadline);
    }
    let periods = ((now - deadline) / interval).saturating_add(1);
    let next = deadline.saturating_add(interval.saturating_mul(periods));
    (periods, next)
}

/// A timer's clock, and what expires the timer there (`k_itimer::it`).
#[derive(Debug)]
enum Clock {
    /// An hrtimer clock, and the hrtimer (`it.real.timer`,
    /// `it.alarm.alarmtimer`), which [`Self::set_absolute`] may have put on
    /// another.
    Hrtimer(ClockId, Box<KTimer>),
    /// A CPU-time clock, and the timer's place on it (`it.cpu`).
    Cpu(CpuTimer),
}

impl Clock {
    /// `None` is a thread or process that is gone, for a CPU-time clock.
    fn now(&self) -> Option<u64> {
        match self {
            Self::Hrtimer(_, node) => Some(hrtimer::clock_now(node.timer.clock())),
            Self::Cpu(timer) => timer.now(),
        }
    }

    /// `common_hrtimer_arm`: a relative CLOCK_REALTIME timer runs on
    /// CLOCK_MONOTONIC, for POSIX has it unaffected by a clock that is set. An
    /// alarm timer's clock is its own whatever the value (`alarm_timer_arm`).
    /// For a timer that is being set, with the owning table's lock held: it
    /// stops.
    fn set_absolute(&self, absolute: bool) {
        match self {
            Self::Hrtimer(ClockId::Realtime, node) if !node.timer.is_alarm() => {
                let _ = hrtimer::hrtimer_try_to_cancel(&node.timer);
                node.timer.set_clock(if absolute {
                    ClockId::Realtime
                } else {
                    ClockId::Monotonic
                });
            }
            _ => {}
        }
    }

    /// The absolute time `value` that a program set the timer to, in ns on this
    /// clock as the kernel has it (`timens_ktime_to_host`). Never 0, which
    /// would stop the timer.
    fn host_expiry(&self, value: u64) -> u64 {
        match self {
            Self::Hrtimer(clock, _) => crate::time_ns::ktime_to_host(*clock, value).max(1),
            Self::Cpu(_) => value,
        }
    }

    /// Run until `next_fire_ns`, or stop for 0, whatever the timer does now.
    fn program(&self, next_fire_ns: u64) {
        match self {
            Self::Hrtimer(_, node) => node.program(next_fire_ns),
            Self::Cpu(timer) => {
                timer.disarm();
                if next_fire_ns != 0 {
                    timer.arm(next_fire_ns);
                }
            }
        }
    }

    /// Run an expired timer until `next_fire_ns`.
    fn restart(&self, next_fire_ns: u64) {
        match self {
            Self::Hrtimer(_, node) => node.program(next_fire_ns),
            Self::Cpu(timer) => timer.arm(next_fire_ns),
        }
    }

    fn is_running(&self) -> bool {
        match self {
            Self::Hrtimer(_, node) => node.timer.is_queued(),
            Self::Cpu(timer) => timer.is_armed(),
        }
    }
}

/// One POSIX timer.
#[derive(Debug)]
struct PosixTimer {
    id: u32,
    signal: Destination,
    /// `next_fire_ns` is in this clock (a CLOCK_REALTIME `TIMER_ABSTIME` value
    /// is wall time).
    clock: Clock,
    /// `sigev_value`, which the signal carries as `si_value`.
    value: u64,
    status: Status,
    /// The timer's signal is pending: it is in [`SignalTimers`].
    queued: bool,
    /// Absolute deadline on `clock` (ns) for the next fire; 0 = disarmed. The
    /// deadline that expired while the timer waits to restart.
    next_fire_ns: u64,
    /// Re-arm interval in ns; 0 = one-shot.
    interval_ns: u64,
    /// Periods the deadline was moved forward by since the last signal was
    /// taken — Linux's `k_itimer::it_overrun`, which starts at `-1LL`
    /// because the first of them is the expiry the signal itself reports.
    overrun: u64,
    /// The overrun of the signal most recently taken for this timer —
    /// Linux's `k_itimer::it_overrun_last`, and what `timer_getoverrun(2)`
    /// reports.
    ///
    /// `__posixtimer_deliver_signal` latches one into the other:
    ///
    /// ```text
    /// timr->it_overrun_last = timr->it_overrun;
    /// timr->it_overrun = -1LL;
    /// ```
    ///
    /// Without the latch a reader would see a count that keeps climbing
    /// across deliveries, rather than "how many expiries did the signal I
    /// just handled stand for" — which is the question the syscall answers,
    /// and the only one a handler can act on.
    overrun_last: u64,
    /// Its signal has room for as long as the timer exists
    /// (`posixtimer_init_sigqueue`).
    _signal_charge: crate::ucounts::Charge,
    /// `posix_timers_cache`: the memory cgroup of the task that made it.
    _memory: narf_memory::KernelCharge,
}

impl PosixTimer {
    fn set_status(&mut self, status: Status) {
        match (self.status == Status::Ignored, status == Status::Ignored) {
            (false, true) => _ = IGNORED.fetch_add(1, Ordering::Release),
            (true, false) => _ = IGNORED.fetch_sub(1, Ordering::Release),
            _ => {}
        }
        self.status = status;
    }

    fn set_queued(&mut self, queued: bool) {
        match (self.queued, queued) {
            (false, true) => _ = QUEUED.fetch_add(1, Ordering::Release),
            (true, false) => _ = QUEUED.fetch_sub(1, Ordering::Release),
            _ => {}
        }
        self.queued = queued;
    }

    /// `common_timer_set`, `posix_cpu_timer_set`: the new value replaces
    /// whatever the timer was doing. [`Timers::withdraw`] the old one's signal
    /// first. Returns whether the caller must expire it now
    /// ([`expire_timer`]): a CPU-time clock that has passed `next_fire_ns`
    /// may never run again.
    fn set(&mut self, next_fire_ns: u64, interval_ns: u64, now: u64) -> bool {
        self.next_fire_ns = next_fire_ns;
        self.interval_ns = if next_fire_ns == 0 { 0 } else { interval_ns };
        // `timr->it_overrun_last = 0; timr->it_overrun = -1LL;` — a
        // getoverrun after a settime cannot report the previous arming's.
        self.overrun = 0;
        self.overrun_last = 0;
        // `common_hrtimer_arm` starts no timer for SIGEV_NONE.
        let runs = next_fire_ns != 0 && self.signal.signum != 0;
        self.set_status(if runs {
            Status::Armed
        } else {
            Status::Disarmed
        });
        let expired = runs && matches!(self.clock, Clock::Cpu(_)) && next_fire_ns <= now;
        let program = runs && !expired;
        self.clock.program(if program { next_fire_ns } else { 0 });
        expired
    }

    /// Move a periodic deadline that has passed after `now`.
    fn forward(&mut self, now: u64) {
        let (periods, next) = forward(self.next_fire_ns, self.interval_ns, now);
        self.overrun = self.overrun.saturating_add(periods);
        self.next_fire_ns = next;
    }

    /// `__posixtimer_deliver_signal`: the timer's signal was taken. Restart a
    /// periodic one, latch the overrun the signal stood in for, and return the
    /// signal's siginfo.
    fn deliver(&mut self, now: Option<u64>) -> QueuedSiginfo {
        self.set_queued(false);
        if self.status == Status::RequeuePending {
            if let Some(now) = now.or_else(|| self.clock.now()) {
                self.forward(now);
            }
            self.overrun_last = self.overrun.saturating_sub(1);
            self.overrun = 0;
            self.set_status(Status::Armed);
            self.clock.restart(self.next_fire_ns);
        }
        QueuedSiginfo::timer(self.id, self.value, overrun_to_int(self.overrun_last))
    }

    /// `common_timer_get`, `posix_cpu_timer_get`: `(remaining, interval)` at
    /// `now`.
    fn remaining(&mut self, now: u64) -> (u64, u64) {
        if self.next_fire_ns == 0 {
            return (0, 0);
        }
        if self.interval_ns != 0 && self.status != Status::Armed {
            self.forward(now);
        }
        let left = self.next_fire_ns.saturating_sub(now);
        // An expired one-shot SIGEV_NONE timer reports 0. One that is yet to
        // raise its signal must not: 0 means disarmed.
        let least = u64::from(self.signal.signum != 0);
        (left.max(least), self.interval_ns)
    }
}

impl Drop for PosixTimer {
    fn drop(&mut self) {
        self.set_status(Status::Disarmed);
        self.set_queued(false);
    }
}

/// `timer_overrun_to_int`.
fn overrun_to_int(overrun: u64) -> u32 {
    overrun.min(i32::MAX as u64) as u32
}

#[derive(Debug, Default)]
struct TimerTable {
    /// Monotonic timerid allocator (per process — Linux scopes
    /// timerids per process too).
    next_id: u32,
    /// Active timers keyed by timerid.
    by_id: BTreeMap<u32, PosixTimer>,
}

/// `(owner, timerid)`.
type TimerKey = (u64, u32);

/// A timer whose signal is pending, among those of its [`SignalTimers`].
#[derive(Debug)]
struct Link {
    /// Its place among what senders queued ([`PendingQueue::next_place`]).
    place: u64,
    before: Option<TimerKey>,
    after: Option<TimerKey>,
}

/// The timers that raise one signal in one pending set.
///
/// Those whose signal is pending are a list, the oldest first, that changes under
/// the pending set's lock too. The list goes through the rows of the timers, as a
/// `sigqueue` is part of its `k_itimer`: a program has any number of timers, and
/// an expiry, from an interrupt, allocates nothing.
#[derive(Debug, Default)]
struct SignalTimers {
    ids: BTreeMap<TimerKey, Option<Link>>,
    first: Option<TimerKey>,
    last: Option<TimerKey>,
    /// The signal was pending already, sent without siginfo, when the first of
    /// the list came along. That instance goes first. Means nothing while the
    /// list is empty.
    bare: bool,
}

impl SignalTimers {
    fn link(&mut self, key: TimerKey) -> Option<&mut Link> {
        self.ids.get_mut(&key)?.as_mut()
    }

    /// Put the timer at the end of the list, unless it is in it.
    fn queue(&mut self, key: TimerKey, place: u64) {
        let Some(link @ None) = self.ids.get_mut(&key) else {
            return;
        };
        let before = self.last.replace(key);
        *link = Some(Link {
            place,
            before,
            after: None,
        });
        match before.and_then(|before| self.link(before)) {
            Some(before) => before.after = Some(key),
            None => self.first = Some(key),
        }
    }

    /// Take the timer off the list.
    fn unqueue(&mut self, key: TimerKey) {
        let Some(link) = self.ids.get_mut(&key).and_then(Option::take) else {
            return;
        };
        match link.before.and_then(|before| self.link(before)) {
            Some(before) => before.after = link.after,
            None => self.first = link.after,
        }
        match link.after.and_then(|after| self.link(after)) {
            Some(after) => after.before = link.before,
            None => self.last = link.before,
        }
    }

    /// The timers in the list with their places, the oldest first.
    fn queued(&self) -> impl Iterator<Item = (u64, TimerKey)> + '_ {
        let mut next = self.first;
        core::iter::from_fn(move || {
            let key = next?;
            let link = self.ids.get(&key)?.as_ref()?;
            next = link.after;
            Some((link.place, key))
        })
    }
}

/// What a taker of a signal gets: see [`dequeue_signal`].
#[derive(Debug)]
pub(crate) enum Turn {
    /// The oldest instance is a timer's, with this siginfo.
    Timer(QueuedSiginfo),
    /// The oldest one came before any timer's and has no siginfo.
    Bare,
    /// The oldest one is whatever senders queued.
    Sender,
}

#[derive(Debug, Default)]
struct Timers {
    /// By owning process ([`owner_of`]).
    tables: BTreeMap<u64, TimerTable>,
    /// By pending set and signal.
    by_signal: BTreeMap<(u64, u32), SignalTimers>,
}

impl Timers {
    fn get_mut(&mut self, owner: u64, id: u32) -> Option<&mut PosixTimer> {
        self.tables.get_mut(&owner)?.by_id.get_mut(&id)
    }

    fn insert(&mut self, owner: u64, id: u32, timer: PosixTimer) {
        let Destination { key, signum, .. } = timer.signal;
        if signum != 0 {
            let timers = self.by_signal.entry((key, signum)).or_default();
            timers.ids.entry((owner, id)).or_default();
        }
        let table = self.tables.entry(owner).or_default();
        table.by_id.insert(id, timer);
    }

    /// Unhash a timer whose signal is [withdrawn](Self::withdraw). Drop it
    /// after the lock: an hrtimer is cancelled then, which may wait for the
    /// callback.
    fn remove(&mut self, owner: u64, id: u32) -> Option<PosixTimer> {
        let timer = self.tables.get_mut(&owner)?.by_id.remove(&id)?;
        let Destination { key, signum, .. } = timer.signal;
        if let Some(timers) = self.by_signal.get_mut(&(key, signum)) {
            timers.unqueue((owner, id));
            timers.ids.remove(&(owner, id));
            if timers.ids.is_empty() {
                self.by_signal.remove(&(key, signum));
            }
        }
        Some(timer)
    }

    /// The timer expired: what it becomes (`posix_timer_queue_signal`), and
    /// its signal, unless that is `ignored` (`posixtimer_send_sigqueue`).
    /// Returns whether the signal is pending now, and if so whether its set was
    /// empty.
    fn expire(&mut self, queue: &PendingQueue, owner: u64, id: u32, ignored: bool) -> Option<bool> {
        let timer = self.get_mut(owner, id)?;
        timer.set_status(match timer.interval_ns {
            0 => Status::Disarmed,
            _ if ignored => Status::Ignored,
            _ => Status::RequeuePending,
        });
        if timer.interval_ns == 0 {
            timer.next_fire_ns = 0;
        }
        if ignored {
            return None;
        }
        self.queue_signal(queue, owner, id)
    }

    /// `posixtimer_queue_sigqueue`, `queue` being the timer's pending set.
    fn queue_signal(&mut self, queue: &PendingQueue, owner: u64, id: u32) -> Option<bool> {
        let timer = self.tables.get_mut(&owner)?.by_id.get_mut(&id)?;
        let Destination { key, signum, .. } = timer.signal;
        let timers = self.by_signal.get_mut(&(key, signum))?;
        if timers.first.is_none() {
            timers.bare = queue.is_pending(signum) && queue.oldest(signum).is_none();
        }
        timers.queue((owner, id), queue.next_place());
        timer.set_queued(true);
        queue.raise(signum)
    }

    /// Take a timer's signal back, if it is pending: nobody is to see it once
    /// `timer_settime` or `timer_delete` returns (`it_signal_seq`). Returns
    /// whether that leaves the signal no longer pending at all.
    fn withdraw(&mut self, queue: &PendingQueue, owner: u64, id: u32) -> bool {
        let Some(timer) = self.get_mut(owner, id).filter(|timer| timer.queued) else {
            return false;
        };
        timer.set_queued(false);
        let Destination { key, signum, .. } = timer.signal;
        let Some(timers) = self.by_signal.get_mut(&(key, signum)) else {
            return false;
        };
        timers.unqueue((owner, id));
        let last = timers.first.is_none() && !timers.bare && queue.oldest(signum).is_none();
        if last {
            queue.clear(signum);
        }
        last
    }

    /// [`dequeue_signal`].
    fn dequeue(&mut self, queue: &PendingQueue, signum: u32, now: Option<u64>) -> (Turn, bool) {
        let Some(timers) = self.by_signal.get_mut(&(queue.key(), signum)) else {
            return (Turn::Sender, false);
        };
        let Some((place, (owner, id))) = timers.queued().next() else {
            return (Turn::Sender, false);
        };
        if core::mem::take(&mut timers.bare) {
            return (Turn::Bare, true);
        }
        if queue.oldest(signum).is_some_and(|sent| sent < place) {
            return (Turn::Sender, true);
        }
        timers.unqueue((owner, id));
        let more = timers.first.is_some();
        match self.get_mut(owner, id) {
            Some(timer) => (Turn::Timer(timer.deliver(now)), more),
            None => (Turn::Sender, more),
        }
    }

    /// [`queued_siginfos`]. A queued signal shows the overrun that its timer's
    /// last one was taken with, which is what its siginfo holds until it is
    /// taken in turn.
    fn queued_siginfos(&self, key: u64, queued: &mut TcbMap<u64, (u32, QueuedSiginfo)>) {
        for (&(_, signum), timers) in self.by_signal.range((key, 0)..=(key, u32::MAX)) {
            for (place, (owner, id)) in timers.queued() {
                let table = self.tables.get(&owner);
                if let Some(timer) = table.and_then(|table| table.by_id.get(&id)) {
                    let overrun = overrun_to_int(timer.overrun_last);
                    let info = QueuedSiginfo::timer(timer.id, timer.value, overrun);
                    queued.insert(place, (signum, info));
                }
            }
        }
    }

    /// [`discard_signal`].
    fn discard(&mut self, key: u64, signum: u32) {
        let Self { tables, by_signal } = self;
        let Some(timers) = by_signal.get_mut(&(key, signum)) else {
            return;
        };
        while let Some((owner, id)) = timers.first {
            timers.unqueue((owner, id));
            let table = tables.get_mut(&owner);
            if let Some(timer) = table.and_then(|table| table.by_id.get_mut(&id)) {
                timer.set_queued(false);
                if timer.status == Status::RequeuePending {
                    timer.set_status(Status::Ignored);
                }
            }
        }
    }

    /// A timer that expired while `signum` was ignored in pending set `key`.
    fn ignored(&self, key: u64, signum: u32) -> Option<(u64, u32)> {
        let timers = self.by_signal.get(&(key, signum))?;
        let mut ids = timers.ids.keys().copied();
        ids.find(|&(owner, id)| {
            let table = self.tables.get(&owner);
            let timer = table.and_then(|table| table.by_id.get(&id));
            timer.is_some_and(|timer| timer.status == Status::Ignored)
        })
    }
}

static TIMERS: IrqSafeSpinLock<Option<Timers>> = IrqSafeSpinLock::new(None);

/// The hrtimer behind one POSIX timer (`id`) or one process's ITIMER_REAL
/// (`id == ITIMER_REAL_ID`). Boxed so it keeps its address while the table
/// that names it reshapes; dropping it cancels the timer and waits out a
/// running callback, so drop it with no timer-table lock held.
#[repr(C)]
struct KTimer {
    /// First field: callbacks recover the node from it (`container_of`).
    timer: HrTimer,
    /// The process that owns the timer ([`owner_of`]).
    owner: u64,
    id: u32,
    signal: Destination,
}

const ITIMER_REAL_ID: u32 = u32::MAX;

impl core::fmt::Debug for KTimer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KTimer")
            .field("owner", &self.owner)
            .field("id", &self.id)
            .field("queued", &self.timer.is_queued())
            .finish()
    }
}

impl KTimer {
    fn new(
        owner: u64,
        id: u32,
        signal: Destination,
        clock: ClockId,
        mode: HrtimerMode,
        function: HrTimerFn,
    ) -> Box<Self> {
        Box::new(Self {
            timer: HrTimer::new(function, clock, HrtimerMode::ABS_HARD.union(mode)),
            owner,
            id,
            signal,
        })
    }

    /// (Re)arm for `next_fire_ns` in the timer's clock, or stop it for 0.
    /// Called with the owning table's lock held (lock order table → base);
    /// stopping never waits, so a callback blocked on that lock cannot
    /// deadlock with it: it re-reads the table and finds the timer disarmed.
    fn program(&self, next_fire_ns: u64) {
        if next_fire_ns == 0 {
            let _ = hrtimer::hrtimer_try_to_cancel(&self.timer);
        } else {
            // SAFETY: the node is boxed and its Drop cancels the timer before
            // the storage is freed.
            unsafe {
                hrtimer::hrtimer_start_range_ns(&self.timer, next_fire_ns, 0, HrtimerMode::ABS)
            };
        }
    }
}

impl Drop for KTimer {
    fn drop(&mut self) {
        hrtimer::hrtimer_cancel(&self.timer);
    }
}

/// CLOCK_REALTIME_ALARM and CLOCK_BOOTTIME_ALARM.
pub(crate) fn is_alarm_clock(clockid: i32) -> bool {
    matches!(clockid, CLOCKID_REALTIME_ALARM | CLOCKID_BOOTTIME_ALARM)
}

/// `clockid_t` → the hrtimer clock base it runs on, for an alarm clock
/// `alarm_bases[].base_clockid`. CPU-time clocks never reach here
/// ([`cpu_clock_of`]).
pub(crate) fn clock_base_of(clockid: i32) -> ClockId {
    match clockid {
        CLOCKID_REALTIME | CLOCKID_REALTIME_ALARM => ClockId::Realtime,
        CLOCKID_BOOTTIME | CLOCKID_BOOTTIME_ALARM => ClockId::Boottime,
        CLOCKID_TAI => ClockId::Tai,
        _ => ClockId::Monotonic,
    }
}

/// `kill_pid_info(SIGALRM, SEND_SIG_PRIV, leader_pid)` for an ITIMER_REAL, from
/// any context, hard IRQ included: the rows were seeded when it was set. An
/// ignored one is dropped, and a periodic timer then stays stopped until some
/// other SIGALRM is taken.
fn raise_sigalrm(signal: Destination) {
    if signal.ignored() {
        signal.generated(SI_KERNEL, SignalResult::Ignored);
        return;
    }
    // `kill_pid_info` sends to the leader, whose user it counts for.
    let user = || crate::cred::ucounts_irq(signal.target);
    let pending = PendingQueue::lock(signal.key).raise_bare(signal.signum, user);
    if let Some((was_empty, was_set)) = pending {
        signal.notify(was_empty);
        signal.generated(
            SI_KERNEL,
            if was_set {
                SignalResult::AlreadyPending
            } else {
                SignalResult::Delivered
            },
        );
    }
}

/// `posix_timer_fn`: a POSIX timer's hrtimer expired (hard IRQ).
///
/// The hrtimer core found it due, so the clock is not read again: a wall-clock
/// step in between would make the deadline look like the future.
fn posix_timer_fn(t: &HrTimer) -> HrtimerRestart {
    // SAFETY: only `KTimer` nodes use this callback; `timer` is the first
    // field of the repr(C) struct.
    let k = unsafe { &*(t as *const HrTimer as *const KTimer) };
    // Set or disarmed while this callback waited for the lock: this expiry was
    // the old value's, and a new one is queued already.
    expire_timer(k.owner, k.id, k.signal, |_| !t.is_queued());
    HrtimerRestart::NoRestart
}

/// Expire a running timer that is `due` and queue its signal.
fn expire_timer(owner: u64, id: u32, signal: Destination, due: impl Fn(&PosixTimer) -> bool) {
    let ignored = signal.ignored();
    let pending = {
        let queue = PendingQueue::lock(signal.key);
        let mut g = TIMERS.lock();
        let Some(timers) = g.as_mut() else {
            return;
        };
        match timers.get_mut(owner, id) {
            Some(timer) if timer.status == Status::Armed && due(timer) => {}
            _ => return,
        }
        timers.expire(&queue, owner, id, ignored)
    };
    if ignored {
        signal.generated(SI_TIMER, SignalResult::Ignored);
    }
    if let Some(was_empty) = pending {
        signal.notify(was_empty);
        signal.generated(SI_TIMER, SignalResult::Delivered);
    } else if ignored && !signal.ignored() {
        // The disposition changed since it was read, and whoever changed it
        // may have looked for ignored timers before this was one.
        raise_ignored(signal.key, signal.signum);
    }
}

/// `MAX_COLLECTED`: timers that one tick takes from one queue. The rest wait
/// for the next tick.
const CPU_TIMERS_PER_TICK: usize = 20;

/// `run_posix_cpu_timers`: expire what waits for the CPU-time clocks which the
/// running task advances, its own and its process's: POSIX timers, sleepers,
/// and the process's ITIMER_VIRTUAL and ITIMER_PROF. For the timer tick only:
/// every other check would fire a timer with a short interval again before the
/// program got to run.
pub(crate) fn cpu_timer_tick() {
    if !cpu_timer::any() {
        return;
    }
    let task = current_task_id();
    if task == 0 {
        return;
    }
    let samples = crate::task::with_task_ref(task, |task| {
        if task.state.load(Ordering::Acquire) != crate::task::TASK_RUNNING {
            return [None; 2];
        }
        let process = &task.process_cputime;
        [
            (!task.cpu_timers.is_idle()).then(|| task.cputime.sample()),
            // Another thread that holds the lock is doing the same.
            (!process.timers.is_idle())
                .then(|| process.group_try())
                .flatten(),
        ]
    });
    let [thread, process] = samples.unwrap_or_default();
    for (times, of_thread) in [(thread, true), (process, false)] {
        let Some(times) = times else {
            continue;
        };
        for which in cpu_timer::Which::ALL {
            let now = which.of(times);
            for _ in 0..CPU_TIMERS_PER_TICK {
                let due = crate::task::with_task_ref(task, |task| {
                    let timers = if of_thread {
                        &*task.cpu_timers
                    } else {
                        &task.process_cputime.timers
                    };
                    timers.take_due(which, now)
                });
                let Some((owner, id)) = due.flatten() else {
                    break;
                };
                if id == cpu_timer::SLEEPER {
                    crate::handlers::wake_signal(owner);
                    continue;
                }
                let signal = with_timers(|timers| Some(timers.get_mut(owner, id)?.signal));
                // Deleted or set anew meanwhile, if it is not due.
                if let Some(signal) = signal {
                    expire_timer(owner, id, signal, |timer| timer.next_fire_ns <= now);
                }
            }
            let itimer = !of_thread
                && crate::task::with_task_ref(task, |task| {
                    task.process_cputime.timers.itimer_due(which, now)
                })
                .unwrap_or(false);
            if itimer {
                let signum = match which {
                    cpu_timer::Which::User => SIGVTALRM,
                    cpu_timer::Which::Total => SIGPROF,
                };
                let _ = crate::handlers::raise_group_signal_irq(task, signum);
            }
        }
    }
}

/// One instance of `signum` is being taken from a pending set, by whatever
/// means (a handler, `sigtimedwait`, a signalfd, the default action). Linux
/// `__dequeue_signal` with `posixtimer_deliver_signal`: whose turn it is, and
/// whether another one is pending besides what senders queued. A timer's turn
/// takes its signal and restarts the timer, if it is periodic.
///
/// The caller holds the queue until it has cleared the pending bit, so that the
/// restarted timer cannot have its next signal cleared with this one.
pub(crate) fn dequeue_signal(queue: &PendingQueue, signum: u32, now: Option<u64>) -> (Turn, bool) {
    if QUEUED.load(Ordering::Acquire) == 0 {
        return (Turn::Sender, false);
    }
    with_timers(|timers| timers.dequeue(queue, signum, now))
}

/// `posixtimer_rearm_itimer`: if `signum` is SIGALRM, one was taken from
/// pending set `key`, so restart the ITIMER_REAL that raised one there. Call it
/// after the pending bit is cleared. `now` is for tests.
pub(crate) fn sigalrm_dequeued(key: u64, signum: u32, now: Option<u64>) {
    if signum == SIGALRM && IT_REAL_RAISED.load(Ordering::Acquire) != 0 {
        restart_it_real(key, now);
    }
}

/// The signals that timers have queued in `queue`'s pending set, with their
/// places and the siginfo that each would be taken with, are added to `queued` for
/// PTRACE_PEEKSIGINFO. Nothing is taken.
pub(crate) fn queued_siginfos(
    queue: &PendingQueue,
    queued: &mut TcbMap<u64, (u32, QueuedSiginfo)>,
) {
    if QUEUED.load(Ordering::Acquire) != 0 {
        with_timers(|timers| timers.queued_siginfos(queue.key(), queued));
    }
}

/// Pending instances of `signum` are being discarded because the process
/// ignores it, or by a stop or continue signal. A periodic POSIX timer then
/// waits for a disposition that does not ignore it (`posixtimer_sig_ignore`)
/// instead of interrupting a program that would see nothing of it. ITIMER_REAL
/// just stays stopped, as in Linux, until a SIGALRM is taken.
pub(crate) fn discard_signal(queue: &PendingQueue, signum: u32) {
    if QUEUED.load(Ordering::Acquire) == 0 {
        return;
    }
    with_timers(|timers| timers.discard(queue.key(), signum));
}

/// A disposition that ignored `signum` no longer does: raise it for `task`'s
/// process's timers that expired while it did (`posixtimer_sig_unignore`).
pub(crate) fn signal_unignored(task: u64, signum: u32) {
    if IGNORED.load(Ordering::Acquire) == 0 {
        return;
    }
    let owner = owner_of(task);
    let mut from = Some(0);
    while let Some(start) = from {
        let next = with_timers(|timers| {
            let table = timers.tables.get(&owner)?;
            let mut timers = table.by_id.range(start..);
            timers.find_map(|(&id, timer)| {
                (timer.status == Status::Ignored && timer.signal.signum == signum)
                    .then_some((id, timer.signal.key))
            })
        });
        let Some((id, key)) = next else {
            return;
        };
        raise_ignored(key, signum);
        from = id.checked_add(1);
    }
}

/// Queue the signal of every timer that expired while `signum` was ignored in
/// pending set `key`.
fn raise_ignored(key: u64, signum: u32) {
    loop {
        let (signal, pending) = {
            let queue = PendingQueue::lock(key);
            let mut g = TIMERS.lock();
            let Some(timers) = g.as_mut() else {
                return;
            };
            let Some((owner, id)) = timers.ignored(key, signum) else {
                return;
            };
            let Some(timer) = timers.get_mut(owner, id) else {
                return;
            };
            timer.set_status(Status::RequeuePending);
            let signal = timer.signal;
            (signal, timers.queue_signal(&queue, owner, id))
        };
        if let Some(was_empty) = pending {
            signal.notify(was_empty);
        }
    }
}

/// Boot-time init — call once before any user task issues a
/// `timer_create`. Idempotent.
pub fn posix_timer_init() {
    __test_reset();
}

/// Test hook — drop every timer.
#[doc(hidden)]
pub fn __test_reset() {
    // Take the tables out under their locks and drop them after: dropping a
    // node cancels its hrtimer and may wait for a callback that needs a lock.
    let timers = TIMERS.lock().replace(Timers::default());
    let real = core::mem::take(&mut *IT_REAL.lock());
    drop(timers);
    drop(real);
}

/// Test hook — stop ITIMER_VIRTUAL and ITIMER_PROF of `task`'s process, which
/// [`__test_reset`] does not know.
#[doc(hidden)]
pub fn __test_stop_cpu_itimers(task: u64) {
    for which in [ITIMER_VIRTUAL, ITIMER_PROF] {
        let _ = set_itimer(task, which, 0, 0);
    }
}

/// The process that owns the POSIX timers and the ITIMER_REAL that `task` uses
/// (`task->signal`).
fn owner_of(task: u64) -> u64 {
    crate::handlers::process_state_key(task)
}

/// Delete `owner`'s timer `id` and take back its signal. `None` if there is no
/// such timer.
fn delete_timer(owner: u64, id: u32) -> Option<()> {
    // Dropped after the locks: that cancels an hrtimer, waiting out a running
    // callback.
    let timer = with_signal_withdrawn(owner, id, |timers| timers.remove(owner, id))?;
    drop(timer);
    Some(())
}

/// Run `f` on the timers with `owner`'s timer `id` found and its signal
/// withdrawn, in one step for whoever takes or raises it. `None` if there is no
/// such timer.
fn with_signal_withdrawn<R>(
    owner: u64,
    id: u32,
    f: impl FnOnce(&mut Timers) -> Option<R>,
) -> Option<R> {
    // It never changes.
    let signal = with_timers(|timers| Some(timers.get_mut(owner, id)?.signal))?;
    let (result, cleared) = {
        let queue = PendingQueue::lock(signal.key);
        with_timers(|timers| {
            let cleared = timers.withdraw(&queue, owner, id);
            (f(timers), cleared)
        })
    };
    if cleared {
        // A SIGALRM that an ITIMER_REAL raised on top of the timer's was never
        // queued (`legacy_queue`), and now there is none to take.
        sigalrm_dequeued(signal.key, signal.signum, None);
    }
    result
}

/// `exit_itimers`: delete the POSIX timers of `task`'s process and take back
/// their signals (`flush_itimer_signals`). `begin_new_exec` does this because
/// the new program knows nothing of either, and the default action of most
/// signals would kill it. Interval timers (`setitimer`, `alarm`) and other
/// pending signals carry over.
pub(crate) fn exit_itimers(task: u64) {
    let owner = owner_of(task);
    let mut from = Some(0);
    while let Some(start) = from {
        let next = with_timers(|timers| {
            let mut ids = timers.tables.get(&owner)?.by_id.range(start..);
            ids.next().map(|(&id, _)| id)
        });
        let Some(id) = next else {
            return;
        };
        delete_timer(owner, id);
        from = id.checked_add(1);
    }
}

/// The last thread of `leader`'s process exited (`do_exit` at `group_dead`). Its
/// ITIMER_VIRTUAL and ITIMER_PROF end with its CPU clocks
/// ([`crate::cpu_timer::CpuTimers::close`]).
pub(crate) fn release_process_timers(leader: u64) {
    exit_itimers(leader);
    let owner = owner_of(leader);
    let table = with_timers(|timers| timers.tables.remove(&owner));
    let real = IT_REAL.lock().remove(&owner);
    // Dropped after the lock: that cancels the hrtimer, waiting out a running
    // callback.
    drop(table);
    drop(real);
}

/// Test hook — set the ITIMER_REAL of `task`'s process without starting its
/// hrtimer, so that a test drives `itimer_real_check_due_irq` itself.
#[doc(hidden)]
pub fn __test_arm_itimer_real(task: u64, next_fire_ns: u64, interval_ns: u64) {
    with_it_real(task, |real| real.set(next_fire_ns, interval_ns));
}

/// Test hook — when the ITIMER_REAL of `task`'s process fires (0 = disarmed).
#[doc(hidden)]
pub fn __test_itimer_real_next_fire(task: u64) -> u64 {
    let owner = owner_of(task);
    IT_REAL
        .lock()
        .get(&owner)
        .map_or(0, |real| real.next_fire_ns)
}

fn with_timers<R>(f: impl FnOnce(&mut Timers) -> R) -> R {
    // The normal boot path does not call `posix_timer_init`, so the first
    // timer_create(2) must stand the table up.
    f(TIMERS.lock().get_or_insert_with(Timers::default))
}

fn read_timespec(buf: &[u8; 16]) -> (i64, i64) {
    let s = i64::from_le_bytes(buf[..8].try_into().unwrap());
    let n = i64::from_le_bytes(buf[8..].try_into().unwrap());
    (s, n)
}

fn write_timespec(out: &mut [u8; 16], sec: i64, nsec: i64) {
    out[..8].copy_from_slice(&sec.to_le_bytes());
    out[8..].copy_from_slice(&nsec.to_le_bytes());
}

fn timespec_to_ns(sec: i64, nsec: i64) -> Option<u64> {
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        return None;
    }
    Some(
        (sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(nsec as u64),
    )
}

fn ns_to_timespec(ns: u64) -> (i64, i64) {
    ((ns / 1_000_000_000) as i64, (ns % 1_000_000_000) as i64)
}

// ── sigevent (Linux layout, first 16 bytes carry what we honour) ────
//
// struct sigevent {
//     sigval_t sigev_value;     // 8 B
//     int      sigev_signo;     // 4 B
//     int      sigev_notify;    // 4 B
//     ...                       // a union; only its first int, the tid
// };
#[derive(Debug)]
struct SigEvent {
    value: u64,
    signo: i32,
    notify: i32,
    tid: i32,
}

/// `good_sigevent()`'s thread lookup: resolve `tid` in the CALLER's pid
/// namespace and require it to name a live thread of the caller's own thread
/// group.
///
/// ```text
/// pid = find_vpid(event->sigev_notify_thread_id);
/// rtn = pid_task(pid, PIDTYPE_PID);
/// if (!rtn || !same_thread_group(rtn, current))
///         return NULL;
/// ```
///
/// `Task::pid` IS the thread-group id here, so "same thread group" is an
/// equality on it — a timer may target a sibling thread, never a stranger.
fn resolve_thread_in_group(caller: u64, tid: i32) -> Option<u64> {
    // `find_vpid` + `pid_task(PIDTYPE_PID)` is `find_task_by_vpid`: a
    // non-leader sibling's tid resolves as well as the leader's pid. glibc's
    // SIGEV_THREAD timers target their helper thread exactly this way.
    let thread = crate::handlers::find_task_by_vpid(caller, tid)?;
    crate::handlers::same_thread_group(thread, caller).then_some(thread)
}

fn parse_sigevent(buf: &[u8; 64]) -> SigEvent {
    let int = |at: usize| i32::from_le_bytes(buf[at..at + 4].try_into().unwrap());
    SigEvent {
        value: u64::from_le_bytes(buf[..8].try_into().unwrap()),
        signo: int(8),
        notify: int(12),
        // `_sigev_un._tid`, the first member of the union at offset 16. Only
        // meaningful for the SIGEV_*|SIGEV_THREAD_ID forms.
        tid: int(16),
    }
}

/// `PROCESS_CLOCK` and `THREAD_CLOCK` of `posix-cpu-timers.c`: `CPUCLOCK_SCHED`
/// of the calling process and of the calling thread.
const PROCESS_CLOCK: i32 = -6;
const THREAD_CLOCK: i32 = -2;

/// The CPU-time clock that `clockid` names, in the form that names any of them
/// ([`is_cpu_clock`]). `None` for another clock.
fn cpu_clock_of(clockid: i32) -> Option<i32> {
    match clockid {
        CLOCKID_PROCESS_CPUTIME_ID => Some(PROCESS_CLOCK),
        CLOCKID_THREAD_CPUTIME_ID => Some(THREAD_CLOCK),
        _ => is_cpu_clock(clockid).then_some(clockid),
    }
}

/// Classify a `clockid_t` the way `clockid_to_kclock()` +
/// `do_timer_create()` do:
///
/// ```text
///     if (!kc)                return -EINVAL;
///     if (!kc->timer_create)  return -EOPNOTSUPP;
/// ```
///
/// `posix_clocks[]` has a hole at index 10 and ends at `CLOCK_TAI` (11),
/// so anything outside 0..=11 — and index 10 itself — is EINVAL.
/// `CLOCK_MONOTONIC_RAW` and the two `_COARSE` clocks *are* in the table
/// but carry no `.timer_create`, which is EOPNOTSUPP, not EINVAL, and
/// not success: NARF used to accept `CLOCK_MONOTONIC_RAW` and hand back
/// a timer Linux would have refused to create.
fn timer_create_clock_ok(clockid: i32) -> Result<(), i64> {
    match clockid {
        CLOCKID_REALTIME | CLOCKID_MONOTONIC | CLOCKID_BOOTTIME | CLOCKID_TAI => Ok(()),
        // `alarm_timer_create` has its own checks, last of all
        // ([`alarm_create_ok`]).
        CLOCKID_REALTIME_ALARM | CLOCKID_BOOTTIME_ALARM => Ok(()),
        // `posix_cpu_timer_create` looks at the thread or process that the
        // clock names, last of all.
        _ if cpu_clock_of(clockid).is_some() => Ok(()),
        // In `posix_clocks[]`, no `.timer_create` — exactly Linux's
        // EOPNOTSUPP arm.
        CLOCKID_MONOTONIC_RAW | CLOCKID_REALTIME_COARSE | CLOCKID_MONOTONIC_COARSE => {
            Err(EOPNOTSUPP)
        }
        // The other negative ids are file descriptors (`CLOCKFD`):
        // `clock_posix_dynamic` has no `.timer_create`.
        _ if clockid < 0 => Err(EOPNOTSUPP),
        // Not in `posix_clocks[]` at all (index 10 is a hole, >= 12 is
        // past the end).
        _ => Err(EINVAL),
    }
}

/// `alarm_timer_create`'s checks: -EOPNOTSUPP without an RTC that can wake the
/// machine (`alarmtimer_get_rtcdev`), then -EPERM without CAP_WAKE_ALARM.
fn alarm_create_ok() -> Result<(), i64> {
    if !narf_filesystem::rtc_class::alarmtimer_rtcdev() {
        return Err(EOPNOTSUPP);
    }
    if !crate::handlers::capable(crate::handlers::CAP_WAKE_ALARM) {
        return Err(EPERM);
    }
    Ok(())
}

/// `timer_create(clockid, sigevent, timerid_out)`.
///
/// `kernel/time/posix-timers.c::sys_timer_create` +
/// `do_timer_create()`:
///
/// ```text
///     SYSCALL_DEFINE3(timer_create, const clockid_t, which_clock, ...)
///     {
///             if (timer_event_spec) {
///                     if (copy_from_user(&event, timer_event_spec, sizeof (event)))
///                             return -EFAULT;
///                     return do_timer_create(which_clock, &event, created_timer_id);
///             }
///             return do_timer_create(which_clock, NULL, created_timer_id);
///     }
///
///     static int do_timer_create(...)
///     {
///             const struct k_clock *kc = clockid_to_kclock(which_clock);
///             if (!kc)                        return -EINVAL;
///             if (!kc->timer_create)          return -EOPNOTSUPP;
///             ...
///             if (!new_timer->it_pid) { error = -EINVAL; goto out; }  /* good_sigevent() */
///             ...
///             if (copy_to_user(created_timer_id, &new_timer_id, sizeof(new_timer_id))) {
///                     error = -EFAULT;
///                     goto out;
///             }
///     }
/// ```
///
/// The ORDER is load-bearing and is not the obvious one: the sigevent
/// copy happens in the syscall wrapper, *before* `do_timer_create` has
/// looked at the clockid at all. So `timer_create(999, faulting_evp,
/// out)` is EFAULT on Linux, not EINVAL — this handler copies first for
/// the same reason. Conversely `created_timer_id` is not touched until
/// the very end, so a NULL/faulting output pointer loses to both the
/// clock check and the sigevent check.
///
/// Why the errnos matter to a caller: a program that wants a
/// CLOCK_BOOTTIME timer and is willing to settle for CLOCK_MONOTONIC has
/// to distinguish "this kernel does not do timers on that clock"
/// (EOPNOTSUPP — retry on another clock) from "you passed nonsense"
/// (EINVAL — the clockid is wrong, retrying with a different one is
/// pointless) from "your sigevent is unmapped" (EFAULT — a bug in the
/// caller). All three used to be EPERM, which says none of those things
/// and implies a privilege the caller could go acquire. Only an alarm clock
/// takes one, CAP_WAKE_ALARM, and only for that is EPERM the answer.
pub fn sys_timer_create(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    // `clockid_t` is `int`: only the low 32 bits of the register reach
    // the kernel, so 0x1_0000_0000 is CLOCK_REALTIME, not a bad clock.
    let clockid = args.arg0 as u32 as i32;
    let evp = args.arg1;
    let out_ptr = args.arg2;

    // Step 1 — the sigevent copy, ahead of every other check (above).
    //
    //     if (copy_from_user(&event, timer_event_spec, sizeof (event)))
    //             return -EFAULT;
    //
    // `sizeof(sigevent_t)` is 64 (SIGEV_MAX_SIZE), and Linux faults on ANY
    // of those bytes. Reading only the leading 16 accepted a pointer that is
    // valid for 16 bytes and faulting beyond, which is EFAULT on Linux — and
    // it also put `sigev_notify_thread_id` at offset 16 out of reach, so the
    // THREAD_ID forms below could not be honoured at all.
    const SIGEV_SIZE: usize = 64;
    let parsed = if evp == 0 {
        None
    } else {
        let mut kbuf = [0u8; SIGEV_SIZE];
        // SAFETY: handler runs in the calling task's address space;
        // `copy_from_user` validates the user pointer + SMAP brackets.
        // SAFETY: Valid memory or trusted environment
        if unsafe { crate::handlers::copy_from_user(&mut kbuf, evp) }.is_err() {
            ctx.set_return(err(EFAULT));
            return;
        }
        Some(parse_sigevent(&kbuf))
    };

    // Step 2 — the clockid: EINVAL (unknown) vs EOPNOTSUPP (known, no
    // timers on it).
    if let Err(e) = timer_create_clock_ok(clockid) {
        ctx.set_return(err(e));
        return;
    }

    // `alloc_posix_timer`: without memory for the timer it is -EAGAIN.
    if !narf_memory::kmem::charge_first(size_of::<PosixTimer>() as u64) {
        ctx.set_return(err(EAGAIN));
        return;
    }
    // It takes the room for its signal too, for SIGEV_NONE as well.
    let Some(signal_charge) = crate::handlers::charge_signal(current_task_id()) else {
        ctx.set_return(err(EAGAIN));
        return;
    };

    // Step 3 — `good_sigevent()`. Default when evp == NULL is
    // SIGEV_SIGNAL + SIGALRM, which the kernel builds without validating.
    // Who the timer's signal goes to. `good_sigevent()` returns the pid the
    // signal is queued against: `task_tgid(current)` for every form EXCEPT
    // `SIGEV_SIGNAL | SIGEV_THREAD_ID`, which resolves
    // `sigev_notify_thread_id` and targets that thread.
    let task = current_task_id();
    let mut thread = None;
    let effective_signum = match parsed {
        None => SIGALRM,
        Some(SigEvent {
            signo, notify, tid, ..
        }) => {
            // `good_sigevent()`'s switch, arm for arm. Note it switches
            // on the RAW `sigev_notify`: `SIGEV_SIGNAL | SIGEV_THREAD_ID`
            // (4) is a listed case that falls through into SIGEV_SIGNAL,
            // but `SIGEV_THREAD | SIGEV_THREAD_ID` (6) and
            // `SIGEV_NONE | SIGEV_THREAD_ID` (5) are NOT — they land in
            // `default:` and are EINVAL. Masking the bit off instead of
            // enumerating would silently accept those two.
            //
            // The signo bound is `signo <= 0 || signo > SIGRTMAX`. The RT
            // half of that range matters in practice: glibc implements
            // SIGEV_THREAD by rewriting the sigevent to
            // `SIGEV_SIGNAL | SIGEV_THREAD_ID` with signo = SIGRTMIN
            // (34), so the `signum >= 32` cap this handler used to apply
            // rejected every glibc SIGEV_THREAD timer. NARF's
            // `raise_signal_pending` already accepts 1..=64, so widening
            // to Linux's bound costs nothing and unblocks that path.
            //
            const SIGEV_SIGNAL_THREAD_ID: i32 = SIGEV_SIGNAL | SIGEV_THREAD_ID;
            match notify {
                SIGEV_SIGNAL | SIGEV_SIGNAL_THREAD_ID => {
                    // `case SIGEV_SIGNAL | SIGEV_THREAD_ID:` resolves the
                    // thread FIRST, before the signo bound it falls through
                    // to:
                    //
                    //     pid = find_vpid(event->sigev_notify_thread_id);
                    //     rtn = pid_task(pid, PIDTYPE_PID);
                    //     if (!rtn || !same_thread_group(rtn, current))
                    //             return NULL;      /* -> -EINVAL */
                    //
                    // so a bad tid is EINVAL even when the signo is also
                    // invalid. Ordering matters: reversing it would report
                    // the wrong one of two simultaneous errors.
                    if notify == SIGEV_SIGNAL_THREAD_ID {
                        thread = resolve_thread_in_group(task, tid);
                        if thread.is_none() {
                            ctx.set_return(err(EINVAL));
                            return;
                        }
                    }
                    if signo <= 0 || signo > SIGRTMAX {
                        ctx.set_return(err(EINVAL));
                        return;
                    }
                    signo as u32
                }
                // `case SIGEV_THREAD:` validates its signo the same way. The
                // thread is libc's business (glibc never passes this down):
                // the kernel sends the signal, as for SIGEV_SIGNAL.
                SIGEV_THREAD => {
                    if signo <= 0 || signo > SIGRTMAX {
                        ctx.set_return(err(EINVAL));
                        return;
                    }
                    signo as u32
                }
                SIGEV_NONE => 0,
                _ => {
                    ctx.set_return(err(EINVAL));
                    return;
                }
            }
        }
    };

    let owner = owner_of(task);
    let signal = match thread {
        Some(thread) => Destination {
            target: thread,
            thread_directed: true,
            key: thread,
            signum: effective_signum,
        },
        None => Destination {
            target: owner,
            thread_directed: false,
            key: crate::handlers::shared_pending_key(task),
            signum: effective_signum,
        },
    };
    // The expiry callback raises the signal from hard IRQ through the
    // alloc-free path: seed the pending rows now.
    crate::handlers::ensure_signal_pending_slot(thread.unwrap_or(task));
    let id = with_timers(|timers| {
        let t = timers.tables.entry(owner).or_default();
        // Stay inside 0..INT_MAX: `lock_timer()` refuses to look up
        // anything above it, so an id with bit 31 set would be
        // unaddressable the moment it was handed out.
        t.next_id = t.next_id.wrapping_add(1);
        if t.next_id == 0 || t.next_id > TIMER_ID_MAX {
            t.next_id = 1;
        }
        t.next_id
    });
    // Step 4 — publish the id. Linux writes `sizeof(new_timer_id)` where
    // `new_timer_id` is an `int`: FOUR bytes, not eight. musl and glibc
    // both pass `&(int)` here (`kernel_timer_t` is `int`) and widen the
    // result themselves, so the 8-byte write this used to do scribbled
    // four bytes past the caller's object — a stack smash in libc, not
    // just an ABI nit.
    let id_bytes = (id as i32).to_le_bytes();
    // SAFETY: `out_ptr` is a user address; `copy_to_user` range-validates it
    // and brackets the 4-byte write in the SMAP window. We run in the calling
    // task's address space from the syscall path (not IRQ context).
    // SAFETY: Valid memory or trusted environment
    if unsafe { crate::handlers::copy_to_user(out_ptr, &id_bytes) }.is_err() {
        ctx.set_return(err(EFAULT));
        return;
    }
    // Step 5 — `kc->timer_create()`, which may still refuse a CPU-time or an
    // alarm clock. Only then does the id name a timer (`it_signal` is set
    // last).
    let mode = if is_alarm_clock(clockid) {
        if let Err(errno) = alarm_create_ok() {
            ctx.set_return(err(errno));
            return;
        }
        HrtimerMode::ALARM
    } else {
        HrtimerMode::ABS
    };
    let clock = match cpu_clock_of(clockid) {
        Some(clock) => CpuTimer::new(task, clock, (owner, id)).map(Clock::Cpu),
        None => {
            let base = clock_base_of(clockid);
            let node = KTimer::new(owner, id, signal, base, mode, posix_timer_fn);
            Some(Clock::Hrtimer(base, node))
        }
    };
    let Some(clock) = clock else {
        ctx.set_return(err(EINVAL));
        return;
    };
    let timer = PosixTimer {
        id,
        signal,
        clock,
        // With no sigevent: `event.sigev_value.sival_int = new_timer->it_id`.
        value: parsed.map_or(u64::from(id), |event| event.value),
        status: Status::Disarmed,
        queued: false,
        next_fire_ns: 0,
        interval_ns: 0,
        overrun: 0,
        overrun_last: 0,
        _signal_charge: signal_charge,
        _memory: narf_memory::KernelCharge::current_anyway(size_of::<PosixTimer>() as u64),
    };
    with_timers(|timers| timers.insert(owner, id, timer));
    ctx.set_return(SyscallReturn::ok(0));
}

/// `timer_settime(timerid, flags, new, old)`.
///
/// `kernel/time/posix-timers.c::sys_timer_settime` +
/// `do_timer_settime`:
///
/// ```text
///     SYSCALL_DEFINE4(timer_settime, timer_t, timer_id, int, flags, ...)
///     {
///             if (!new_setting)
///                     return -EINVAL;
///             if (get_itimerspec64(&new_spec, new_setting))
///                     return -EFAULT;
///             error = do_timer_settime(timer_id, flags, &new_spec, rtn);
///             if (!error && old_setting) {
///                     if (put_itimerspec64(&old_spec, old_setting))
///                             error = -EFAULT;
///             }
///             return error;
///     }
///
///     static int do_timer_settime(...)
///     {
///             if (!timespec64_valid(&new_spec64->it_interval) ||
///                 !timespec64_valid(&new_spec64->it_value))
///                     return -EINVAL;
///             ...
///             scoped_timer_get_or_fail(timer_id)      /* -EINVAL on miss */
///     }
/// ```
///
/// Three orderings this pins down:
///
///  * A NULL `new_setting` is **EINVAL, not EFAULT** — Linux rejects the
///    argument before it ever tries to read it. That distinction is the
///    difference between "you forgot the argument" and "your buffer is
///    unmapped"; conflating them sends a caller looking at its memory map.
///  * The `new` copy runs before the timer lookup, so a faulting `new`
///    with a stale `timerid` is EFAULT, not EINVAL.
///  * A faulting `old` is reported as **EFAULT after the timer has
///    already been re-armed**. This handler used to swallow that error
///    (`let _ = copy_to_user`), which is the worst of both worlds: the
///    caller is told the call succeeded and then reads a stale
///    `itimerspec` out of its own buffer. Losing the old value while
///    still arming is exactly what Linux does; hiding it is not.
///
/// A missing timerid is EINVAL — the single errno Linux uses for "no
/// such timer". As EPERM it was indistinguishable from a sandbox denial,
/// so a caller that legitimately raced a `timer_delete` could not tell
/// a stale handle from a policy failure and had no reason to re-create
/// the timer.
pub fn sys_timer_settime(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    // `timer_t` is `int` and `flags` is `int`: 32 bits each, whatever the
    // caller left in the upper half of the register.
    let id_arg = args.arg0;
    let flags = args.arg1 as u32 as i32;
    let new_ptr = args.arg2;
    let old_ptr = args.arg3;

    // `if (!new_setting) return -EINVAL;` — before any dereference.
    if new_ptr == 0 {
        ctx.set_return(err(EINVAL));
        return;
    }
    let mut buf = [0u8; 32];
    // SAFETY: `new_ptr` is checked non-zero above and is a user address;
    // `copy_from_user` range-validates it and brackets the 32-byte read in the
    // SMAP window. Runs in the calling task's address space, not IRQ context.
    // SAFETY: Valid memory or trusted environment
    if unsafe { crate::handlers::copy_from_user(&mut buf, new_ptr) }.is_err() {
        ctx.set_return(err(EFAULT));
        return;
    }
    let (int_s, int_n) = read_timespec(buf[0..16].try_into().unwrap());
    let (val_s, val_n) = read_timespec(buf[16..32].try_into().unwrap());
    // `timespec64_valid`: tv_sec >= 0 and tv_nsec in [0, NSEC_PER_SEC).
    let (interval_ns, value_ns) = match (timespec_to_ns(int_s, int_n), timespec_to_ns(val_s, val_n))
    {
        (Some(i), Some(v)) => (i, v),
        _ => {
            ctx.set_return(err(EINVAL));
            return;
        }
    };
    // `scoped_timer_get_or_fail` → `lock_timer` → EINVAL on a miss.
    let id = match timer_id_arg(id_arg) {
        Some(id) => id,
        None => {
            ctx.set_return(err(EINVAL));
            return;
        }
    };

    let owner = owner_of(current_task_id());
    // Linux does not validate `flags`: `common_timer_set` only ever tests
    // `flags & TIMER_ABSTIME`, every other bit is accepted and ignored.
    // Matching that (rather than rejecting unknown bits) is deliberate —
    // a caller passing a bit from a newer ABI must not start failing.
    let set = with_signal_withdrawn(owner, id, |timers| {
        let entry = timers.get_mut(owner, id)?;
        // The value is in the timer's own clock (`common_timer_set`).
        let Some(now) = entry.clock.now() else {
            // `posix_cpu_timer_set`: the clock's thread or process is gone.
            return Some(Err(ESRCH));
        };
        let prev = entry.remaining(now);
        let next_fire = if value_ns == 0 {
            0 // disarm
        } else if flags & (TIMER_ABSTIME as i32) != 0 {
            entry.clock.set_absolute(true);
            entry.clock.host_expiry(value_ns)
        } else {
            entry.clock.set_absolute(false);
            let now = entry.clock.now().unwrap_or(now);
            now.saturating_add(value_ns)
        };
        let expired = entry.set(next_fire, interval_ns, now).then_some(now);
        Some(Ok((prev, expired, entry.signal)))
    });
    let ((remaining, prev_interval), expired, signal) = match set.unwrap_or(Err(EINVAL)) {
        Ok(set) => set,
        Err(errno) => {
            ctx.set_return(err(errno));
            return;
        }
    };
    if let Some(now) = expired {
        expire_timer(owner, id, signal, |timer| timer.next_fire_ns <= now);
    }

    if old_ptr != 0 {
        let mut out = [0u8; 32];
        let (is, in_) = ns_to_timespec(prev_interval);
        let (vs, vn) = ns_to_timespec(remaining);
        write_timespec((&mut out[0..16]).try_into().unwrap(), is, in_);
        write_timespec((&mut out[16..32]).try_into().unwrap(), vs, vn);
        // SAFETY: `old_ptr` is checked non-zero above and is a user address;
        // `copy_to_user` range-validates it and brackets the 32-byte write in
        // the SMAP window. Runs in the calling task's address space, not IRQ
        // context.
        // SAFETY: Valid memory or trusted environment
        if unsafe { crate::handlers::copy_to_user(old_ptr, &out) }.is_err() {
            // `put_itimerspec64` failing turns the whole call into EFAULT
            // even though the timer is now armed — the arm is NOT undone.
            ctx.set_return(err(EFAULT));
            return;
        }
    }
    ctx.set_return(SyscallReturn::ok(0));
}

/// `timer_gettime(timerid, cur)`.
///
/// `kernel/time/posix-timers.c::sys_timer_gettime`:
///
/// ```text
///     int ret = do_timer_gettime(timer_id, &cur_setting);
///     if (!ret) {
///             if (put_itimerspec64(&cur_setting, setting))
///                     ret = -EFAULT;
///     }
///     return ret;
/// ```
///
/// with `do_timer_gettime` = `scoped_timer_get_or_fail(timer_id)`, i.e.
/// `-EINVAL` when the lookup misses.
///
/// ORDER: the lookup runs FIRST and the copy-out only on success, so
/// `timer_gettime(stale_id, NULL)` is EINVAL, not EFAULT. This handler
/// used to check the output pointer first and would have answered the
/// other way round once both were errno-ified; a caller diagnosing a
/// stale handle would have been pointed at its buffer instead.
pub fn sys_timer_gettime(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let out_ptr = args.arg1;
    // `timer_t` is `int`; ids above INT_MAX never resolve (see
    // `timer_id_arg`), which is the same EINVAL as an unknown id.
    let id = match timer_id_arg(args.arg0) {
        Some(id) => id,
        None => {
            ctx.set_return(err(EINVAL));
            return;
        }
    };
    let owner = owner_of(current_task_id());
    let snap = with_timers(|timers| {
        let timer = timers.get_mut(owner, id)?;
        let now = timer.clock.now();
        Some(now.map_or((0, 0), |now| timer.remaining(now)))
    });
    let (remaining, interval) = match snap {
        Some(s) => s,
        None => {
            ctx.set_return(err(EINVAL));
            return;
        }
    };
    let mut out = [0u8; 32];
    let (is, in_) = ns_to_timespec(interval);
    let (vs, vn) = ns_to_timespec(remaining);
    write_timespec((&mut out[0..16]).try_into().unwrap(), is, in_);
    write_timespec((&mut out[16..32]).try_into().unwrap(), vs, vn);
    // SAFETY: `out_ptr` is a user address; `copy_to_user` range-validates it
    // (NULL included → EFAULT) and brackets the 32-byte write in the SMAP
    // window. Runs in the calling task's address space, not IRQ context.
    // SAFETY: Valid memory or trusted environment
    if unsafe { crate::handlers::copy_to_user(out_ptr, &out) }.is_err() {
        // `put_itimerspec64(...)` → `-EFAULT`.
        ctx.set_return(err(EFAULT));
        return;
    }
    ctx.set_return(SyscallReturn::ok(0));
}

/// `timer_delete(timerid)`.
///
/// `kernel/time/posix-timers.c::sys_timer_delete`:
///
/// ```text
///     SYSCALL_DEFINE1(timer_delete, timer_t, timer_id)
///     {
///             scoped_timer_get_or_fail(timer_id) {    /* -EINVAL on miss */
///                     timer = scoped_timer;
///                     posix_timer_delete(timer);
///             }
///             posix_timer_unhash_and_free(timer);
///             return 0;
///     }
/// ```
///
/// The only failure is the lookup, and it is EINVAL. This is the arm
/// where EPERM hurt most: double-free-style bugs and races against a
/// sibling thread's `timer_delete` are the normal way to reach it, and
/// "Operation not permitted" gives a caller no way to tell "already
/// gone, fine" from "the sandbox took my timers away".
pub fn sys_timer_delete(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let id = match timer_id_arg(args.arg0) {
        Some(id) => id,
        None => {
            ctx.set_return(err(EINVAL));
            return;
        }
    };
    match delete_timer(owner_of(current_task_id()), id) {
        Some(()) => ctx.set_return(SyscallReturn::ok(0)),
        None => ctx.set_return(err(EINVAL)),
    }
}

/// `kernel/time/posix-timers.c::SYSCALL_DEFINE1(timer_getoverrun, timer_t)`.
///
/// ```text
/// SYSCALL_DEFINE1(timer_getoverrun, timer_t, timer_id)
/// {
///         scoped_timer_get_or_fail(timer_id)
///                 return timer_overrun_to_int(scoped_timer);
/// }
/// ```
///
/// `scoped_timer_get_or_fail` expands to `return -EINVAL` when the lookup
/// misses, so an id this process does not own — including one already
/// `timer_delete`d — is -EINVAL, and not -ESRCH or -EBADF.
///
/// POSIX collapses a burst of missed expiries into ONE signal plus a count.
/// This syscall is the only way to recover that count, so a handler that has
/// to do work per expiry cannot be written without it; NARF tracked the
/// count all along and simply had no entry point to read it through.
///
/// `timer_overrun_to_int` saturates at `INT_MAX`. The clamp is kept explicit
/// rather than left to the cast: a count above `i32::MAX` returned verbatim
/// would arrive in userspace as a small negative number, i.e. as an errno.
///
/// Reading does not reset anything. The count is latched when the signal is
/// taken (`__posixtimer_deliver_signal`) and cleared by `timer_settime`, so
/// two reads between deliveries agree — which matters because the natural use
/// is to read it inside the handler and again afterwards.
pub fn sys_timer_getoverrun(ctx: &mut dyn TrapContext) {
    let id = match timer_id_arg(ctx.args().arg0) {
        Some(id) => id,
        None => {
            ctx.set_return(err(EINVAL));
            return;
        }
    };
    match getoverrun(current_task_id(), id) {
        Some(n) => ctx.set_return(SyscallReturn::ok(overrun_to_int(n).into())),
        None => ctx.set_return(err(EINVAL)),
    }
}

/// clock_nanosleep(clockid, flags, request, remain)
pub fn sys_clock_nanosleep(ctx: &mut dyn TrapContext) {
    // clock_nanosleep(clockid, flags, req, rem): arg0=clockid, arg1=flags,
    // arg2=req, arg3=rem.
    let args = *ctx.args();
    // `clockid_t` is an `int`.
    let clockid = args.arg0 as u32 as i32;
    nanosleep_common(ctx, clockid, args.arg1, args.arg2, args.arg3);
}

/// nanosleep(req, rem): the legacy 2-arg sleep (Linux syscall 35). POSIX
/// measures the relative interval against the monotonic clock. This is
/// NOT NARF's native `sys_sleep` (whose arg0 is a raw nanosecond count) —
/// musl passes a `struct timespec *` in arg0, so it MUST parse the
/// timespec like clock_nanosleep, or the req pointer gets misread as a
/// (years-long) nanosecond duration and the task hangs forever.
pub fn sys_nanosleep(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    nanosleep_common(ctx, CLOCKID_MONOTONIC, 0, args.arg0, args.arg1);
}

/// What a `clock_nanosleep` sleeps on: the `.nsleep` of its clock in
/// `posix_clocks[]`.
#[derive(Copy, Clone)]
enum SleepClock {
    /// `common_nsleep`, `common_nsleep_timens`: an hrtimer clock.
    Timer(ClockId),
    /// `alarm_timer_nsleep`: the alarm clock of an hrtimer clock.
    Alarm(ClockId),
    /// `posix_cpu_nsleep`, `process_cpu_nsleep`: a CPU-time clock, in the form
    /// [`is_cpu_clock`] accepts.
    Cpu(i32),
}

/// `clockid_to_kclock`, then `kc->nsleep`.
fn sleep_clock_of(clockid: i32) -> Result<SleepClock, i64> {
    match clockid {
        CLOCKID_REALTIME | CLOCKID_MONOTONIC | CLOCKID_BOOTTIME | CLOCKID_TAI => {
            Ok(SleepClock::Timer(clock_base_of(clockid)))
        }
        CLOCKID_PROCESS_CPUTIME_ID => Ok(SleepClock::Cpu(PROCESS_CLOCK)),
        CLOCKID_REALTIME_ALARM | CLOCKID_BOOTTIME_ALARM => {
            Ok(SleepClock::Alarm(clock_base_of(clockid)))
        }
        // `clock_thread` has no `.nsleep`: the sleeper's own clock stands
        // still.
        CLOCKID_THREAD_CPUTIME_ID
        | CLOCKID_MONOTONIC_RAW
        | CLOCKID_REALTIME_COARSE
        | CLOCKID_MONOTONIC_COARSE => Err(EOPNOTSUPP),
        _ if is_cpu_clock(clockid) => Ok(SleepClock::Cpu(clockid)),
        // A file descriptor's clock (`clock_posix_dynamic`).
        _ if clockid < 0 => Err(EOPNOTSUPP),
        _ => Err(EINVAL),
    }
}

/// One `clock_nanosleep` or `nanosleep` call.
struct SleepRequest {
    absolute: bool,
    req_ptr: u64,
    /// 0 for none, and always for an absolute sleep.
    rem_ptr: u64,
}

impl SleepRequest {
    /// The expiry of the sleep that this call restarts, in its own clock
    /// (`hrtimer_nanosleep_restart`, `posix_cpu_nsleep_restart`): a relative
    /// sleep re-executed after an interruption that ran no handler resumes to
    /// the expiry that the interrupted call stored, not to a fresh one.
    fn take_restart(&self) -> Option<u64> {
        if self.absolute {
            return None;
        }
        let uctx = crate::user_task::current_user_task()?;
        // SAFETY: the in-flight task's live ctx; atomic fields only.
        let uc = unsafe { &*uctx };
        if uc.nanosleep_restart_req.load(Ordering::Acquire) != self.req_ptr {
            return None;
        }
        uc.nanosleep_restart_req.store(0, Ordering::Release);
        Some(uc.nanosleep_restart_deadline_ns.load(Ordering::Acquire))
    }

    /// A signal ended the sleep `left` ns before `expires`. A relative sleep
    /// writes the time left to `rem_ptr` when that is non-NULL (-EFAULT if the
    /// write faults, `nanosleep_copyout`) and returns -ERESTART_RESTARTBLOCK,
    /// keeping its expiry for the restart; an absolute one returns
    /// -ERESTARTNOHAND. Both are -EINTR to any handler, SA_RESTART or not, and
    /// restart only when no handler runs — exactly how delivery treats a
    /// `SYSCALL_RESTART_RESTARTBLOCK` park, so both use it.
    fn interrupted(&self, ctx: &mut dyn TrapContext, expires: u64, left: u64) {
        if self.rem_ptr != 0 {
            let mut out = [0u8; 16];
            write_timespec(
                &mut out,
                (left / 1_000_000_000) as i64,
                (left % 1_000_000_000) as i64,
            );
            // SAFETY: `rem_ptr` is a user address; `copy_to_user`
            // range-validates it and SMAP-brackets the 16-byte write.
            if unsafe { crate::handlers::copy_to_user(self.rem_ptr, &out) }.is_err() {
                ctx.set_return(err(EFAULT));
                return;
            }
        }
        if let (false, Some(uctx)) = (self.absolute, crate::user_task::current_user_task()) {
            // SAFETY: the in-flight task's live ctx; atomic fields only.
            let uc = unsafe { &*uctx };
            uc.nanosleep_restart_deadline_ns
                .store(expires, Ordering::Release);
            uc.nanosleep_restart_req
                .store(self.req_ptr, Ordering::Release);
        }
        crate::handlers::restart_interrupted_syscall(
            ctx,
            crate::user_task::SYSCALL_RESTART_RESTARTBLOCK,
        );
    }
}

/// `alarm_timer_nsleep`'s checks: `alarm_timer_create`'s with -EINVAL for an
/// unknown flag in between. Every other clock ignores those.
fn alarm_nsleep_ok(flags: u64) -> Result<(), i64> {
    let checked = alarm_create_ok();
    // `flags` is an `int`.
    let unknown = flags as u32 & !(TIMER_ABSTIME as u32) != 0;
    if unknown && checked != Err(EOPNOTSUPP) {
        return Err(EINVAL);
    }
    checked
}

fn nanosleep_common(
    ctx: &mut dyn TrapContext,
    clockid: i32,
    flags: u64,
    req_ptr: u64,
    rem_ptr: u64,
) {
    // `SYSCALL_DEFINE4(clock_nanosleep)`:
    //   `kc = clockid_to_kclock(which_clock); if (!kc) return -EINVAL;`
    //   `if (!kc->nsleep) return -EOPNOTSUPP;`
    //   `if (get_timespec64(&t, rqtp)) return -EFAULT;`
    //   `if (!timespec64_valid(&t)) return -EINVAL;`
    let einval = err(EINVAL);
    let efault = err(EFAULT);
    let clock = match sleep_clock_of(clockid) {
        Ok(clock) => clock,
        Err(errno) => {
            ctx.set_return(err(errno));
            return;
        }
    };
    if req_ptr == 0 {
        ctx.set_return(efault);
        return;
    }
    let mut buf = [0u8; 16];
    // SAFETY: `req_ptr` is checked non-zero above and is a user address;
    // `copy_from_user` range-validates it and brackets the 16-byte read in the
    // SMAP window. Runs in the calling task's address space, not IRQ context.
    // SAFETY: Valid memory or trusted environment
    if unsafe { crate::handlers::copy_from_user(&mut buf, req_ptr) }.is_err() {
        ctx.set_return(efault);
        return;
    }
    let (sec, nsec) = read_timespec(&buf);
    // `timespec64_valid`: tv_sec < 0, or tv_nsec outside [0, NSEC_PER_SEC).
    let target_ns = match timespec_to_ns(sec, nsec) {
        Some(v) => v,
        None => {
            ctx.set_return(einval);
            return;
        }
    };
    let absolute = flags & TIMER_ABSTIME != 0;
    let request = SleepRequest {
        absolute,
        req_ptr,
        // `if (flags & TIMER_ABSTIME) rmtp = NULL;` — an absolute sleep never
        // reports a remainder.
        rem_ptr: if absolute { 0 } else { rem_ptr },
    };
    let (clock, alarm) = match clock {
        // POSIX: setting CLOCK_REALTIME does not move a relative sleep on it
        // (`hrtimer_setup` takes CLOCK_MONOTONIC instead).
        SleepClock::Timer(ClockId::Realtime) if !absolute => (ClockId::Monotonic, false),
        SleepClock::Timer(clock) => (clock, false),
        // A relative sleep on an alarm clock does move with it.
        SleepClock::Alarm(clock) => {
            if let Err(errno) = alarm_nsleep_ok(flags) {
                ctx.set_return(err(errno));
                return;
            }
            (clock, true)
        }
        SleepClock::Cpu(clock) => {
            cpu_nanosleep(ctx, clock, target_ns, &request);
            return;
        }
    };
    let expires = match (absolute, request.take_restart()) {
        (true, _) => crate::time_ns::ktime_to_host(clock, target_ns).max(1),
        (false, Some(expires)) => expires,
        (false, None) => hrtimer::clock_now(clock).saturating_add(target_ns),
    };
    let target = SleepTarget {
        clock,
        alarm,
        expires,
    };
    if target.passed() {
        ctx.set_return(SyscallReturn::ok(0));
        return;
    }

    if narf_scheduler::stackful::user_own_stack_enabled()
        && narf_scheduler::stackful::current_stackful_waker().is_some()
    {
        if let Some(uctx) = crate::user_task::current_user_task() {
            // SAFETY: the in-flight task's poller-pinned ctx, live for this
            // trap; the own-stack park returns here when the sleep ends.
            let uc = unsafe { &*uctx };
            nanosleep_block(ctx, uc, target, &request);
            return;
        }
    }

    if let (Some(uctx), Some(hook)) = (
        crate::user_task::current_user_task(),
        crate::user_task::yield_hook(),
    ) {
        // Legacy longjmp executor: the resumed task cannot return into this
        // handler, so the sleep ends with 0 and a signal is delivered on
        // that return. One already pending ends it with -EINTR, set BEFORE
        // delivery: the handler frame saves the registers as they are, and
        // sigreturn restores exactly those.
        if crate::handlers::has_interrupting_signal(current_task_id()) {
            ctx.set_return(err(EINTR));
            if let Some(h) = crate::signal_delivery_hook() {
                h(ctx, crate::Syscall::ClockNanosleep.raw());
            }
            return;
        }

        ctx.set_return(SyscallReturn::ok(0));
        // SAFETY: `uctx` is the `*mut UserTaskCtx` returned by
        // `current_user_task()` for the running task; it points to the live
        // per-task context owned by the scheduler and outlives this syscall.
        // We hold the task here (no concurrent mutator), so the `&*uctx`
        // borrow, the interior-mutable atomic/Cell stores, `save_user_state`
        // into `uc.state`, and the matching `yield_hook` call are sound.
        unsafe {
            let uc = &*uctx;
            target.park(uc);
            ctx.save_user_state(uc.state.get() as *mut u8);
            *uc.exit_reason.get() = crate::user_task::EXIT_REASON_YIELDED;
            hook(uctx);
        }
        // unreachable
    }

    while !target.passed() {
        narf_scheduler::sleep_pumps::run();
        core::hint::spin_loop();
    }
    ctx.set_return(SyscallReturn::ok(0));
}

/// What a sleep on an hrtimer clock waits for: `expires` on `clock`. The
/// deadline is derived anew on every pass, so that the sleep ends when that
/// clock gets there, whatever a clock step or the NTP rate did meanwhile.
#[derive(Copy, Clone, Debug)]
pub(crate) struct SleepTarget {
    clock: ClockId,
    /// The sleep is on the alarm clock of `clock`.
    alarm: bool,
    expires: u64,
}

impl SleepTarget {
    /// An expiry on CLOCK_REALTIME, or else on CLOCK_MONOTONIC.
    pub(crate) fn at(realtime: bool, expires: u64) -> Self {
        let clock = match realtime {
            true => ClockId::Realtime,
            false => ClockId::Monotonic,
        };
        Self {
            clock,
            alarm: false,
            expires,
        }
    }

    /// The expiry, on the target's own clock.
    pub(crate) fn expires(self) -> u64 {
        self.expires
    }

    /// The deadline as of now, on the kernel's counter clock.
    fn deadline(self) -> u64 {
        let offset = hrtimer::clock_base_offset(self.clock as usize);
        (i128::from(self.expires) - i128::from(offset)).clamp(0, i128::from(u64::MAX)) as u64
    }

    pub(crate) fn passed(self) -> bool {
        narf_scheduler::narf_time::monotonic_ns() >= self.deadline()
    }

    /// Have the park that is about to start end at the target. It uses a timer
    /// of the target's clock, which follows its steps (`hrtimer_nanosleep` on
    /// `kc->clock_base`).
    pub(crate) fn park(self, uc: &crate::user_task::UserTaskCtx) {
        let deadline = self.deadline();
        let note = match self.alarm {
            true => crate::user_task::note_alarm_park,
            false => crate::user_task::note_clock_park,
        };
        note(uc, self.clock, deadline, self.expires);
        uc.sleep_deadline_ns.store(deadline, Ordering::Release);
    }
}

/// Linux `do_nanosleep` on the task's own kernel stack: sleep interruptibly
/// until `target` or a signal.
///
///   expired   — 0.
///   signal    — `signal_pending(current)`: [`SleepRequest::interrupted`].
///   otherwise — a spurious wake: sleep again to the SAME target.
///
/// Only a signal this thread can take ends the sleep early: the park loop
/// re-parks on a blocked one, and an ignored one is discarded when sent.
fn nanosleep_block(
    ctx: &mut dyn TrapContext,
    uc: &crate::user_task::UserTaskCtx,
    target: SleepTarget,
    request: &SleepRequest,
) {
    let task = current_task_id();
    loop {
        target.park(uc);
        // SAFETY: `uc` is this task's live ctx; the saved frame is what the
        // own-stack park resumes from.
        unsafe {
            ctx.save_user_state(uc.state.get() as *mut u8);
            *uc.exit_reason.get() = crate::user_task::EXIT_REASON_YIELDED;
        }
        crate::handlers::own_stack_block(ctx);
        uc.sleep_deadline_ns.store(0, Ordering::Release);
        let deadline = target.deadline();
        let now = narf_scheduler::narf_time::monotonic_ns();
        if now >= deadline {
            ctx.set_return(SyscallReturn::ok(0));
            return;
        }
        if crate::handlers::is_signal_pending(task) {
            request.interrupted(ctx, target.expires, deadline - now);
            return;
        }
    }
}

/// `posix_cpu_nsleep`: sleep on the CPU-time clock `clock`, which advances
/// while other threads run. `value` is the request in ns.
fn cpu_nanosleep(ctx: &mut dyn TrapContext, clock: i32, value: u64, request: &SleepRequest) {
    let expires = match request.absolute {
        true => Some(value),
        false => request.take_restart(),
    };
    let own_stack = narf_scheduler::stackful::user_own_stack_enabled()
        && narf_scheduler::stackful::current_stackful_waker().is_some();
    let uctx = crate::user_task::current_user_task().filter(|_| own_stack);
    let slept = cpu_timer::nanosleep(current_task_id(), clock, value, expires, |completed| {
        let Some(uctx) = uctx else {
            // No executor to wait on (the kernel-test harness).
            narf_scheduler::sleep_pumps::run();
            core::hint::spin_loop();
            return;
        };
        // SAFETY: the in-flight task's poller-pinned ctx, live for this trap;
        // the saved frame is what the own-stack park resumes from.
        let uc = unsafe { &*uctx };
        uc.sleep_deadline_ns.store(u64::MAX, Ordering::Release);
        // SAFETY: as above.
        unsafe {
            ctx.save_user_state(uc.state.get() as *mut u8);
            *uc.exit_reason.get() = crate::user_task::EXIT_REASON_YIELDED;
        }
        crate::handlers::own_stack_block_until(ctx, completed);
        uc.sleep_deadline_ns.store(0, Ordering::Release);
    });
    match slept {
        Ok(cpu_timer::Slept::Done) => ctx.set_return(SyscallReturn::ok(0)),
        Ok(cpu_timer::Slept::Interrupted { expires, left }) => {
            request.interrupted(ctx, expires, left);
        }
        Err(errno) => ctx.set_return(err(errno)),
    }
}

// ── setitimer / getitimer / alarm ────────────────────────────────────
//
// `kernel/time/itimer.c`. The three timers belong to the process
// (`signal_struct`): whichever thread sets one, all of them see it, it outlives
// that thread, and any thread may take its signal. fork does not copy them, and
// execve keeps them.
//   ITIMER_REAL    (0) — wall-clock time; SIGALRM. An hrtimer (`it_real_fn`).
//   ITIMER_VIRTUAL (1) — user time of all threads; SIGVTALRM.
//   ITIMER_PROF    (2) — user and system time of all threads; SIGPROF.
// The last two are kept with the POSIX timers on the process's CPU clocks
// (`CpuTimers::set_itimer`), and the tick expires them ([`cpu_timer_tick`]).

const ITIMER_REAL: i32 = 0;
const ITIMER_VIRTUAL: i32 = 1;
const ITIMER_PROF: i32 = 2;
const SIGVTALRM: u32 = 26;
const SIGPROF: u32 = 27;

/// A process's ITIMER_REAL (`signal_struct::{real_timer, it_real_incr}`). Drop
/// it with no timer-table lock held ([`KTimer`]).
#[derive(Debug)]
struct RealTimer {
    node: Box<KTimer>,
    /// Absolute monotonic-ns deadline for the next fire; 0 = disarmed.
    next_fire_ns: u64,
    /// Re-arm interval in ns; 0 = one-shot.
    interval_ns: u64,
    /// Periodic and expired: it does not run until a SIGALRM is taken from the
    /// process's shared set. Counted in [`IT_REAL_RAISED`]; change it with
    /// [`Self::set_raised`].
    raised: bool,
}

/// Processes whose ITIMER_REAL has `raised` set: whether taking a SIGALRM has
/// one to look for.
static IT_REAL_RAISED: AtomicU64 = AtomicU64::new(0);

/// By process ([`owner_of`]), from its first `setitimer` or `alarm` on.
static IT_REAL: IrqSafeSpinLock<BTreeMap<u64, RealTimer>> = IrqSafeSpinLock::new(BTreeMap::new());

impl RealTimer {
    fn set_raised(&mut self, raised: bool) {
        match (self.raised, raised) {
            (false, true) => _ = IT_REAL_RAISED.fetch_add(1, Ordering::Release),
            (true, false) => _ = IT_REAL_RAISED.fetch_sub(1, Ordering::Release),
            _ => {}
        }
        self.raised = raised;
    }

    /// The new value, or none for 0: then `it_real_incr` is 0 as well.
    fn set(&mut self, next_fire_ns: u64, interval_ns: u64) {
        self.set_raised(false);
        self.next_fire_ns = next_fire_ns;
        self.interval_ns = if next_fire_ns == 0 { 0 } else { interval_ns };
    }

    /// `itimer_get_remtime`: `(time left, interval)` at `now`. One that waits
    /// for its SIGALRM to be taken does not run and reports 0. One that is due
    /// has a microsecond left: 0 would mean disarmed.
    fn left(&self, now: u64) -> (u64, u64) {
        let left = match self.next_fire_ns {
            0 => 0,
            _ if self.raised => 0,
            next => next.saturating_sub(now).max(1_000),
        };
        (left, self.interval_ns)
    }

    /// Whether the timer expires at `now`.
    fn is_due(&self, now: u64) -> bool {
        self.next_fire_ns != 0 && !self.raised && now >= self.next_fire_ns
    }

    /// One expiry check at `now`. Returns whether SIGALRM is due. A deadline
    /// still ahead is one that `setitimer` stored while the old one's callback
    /// was on its way.
    fn expire(&mut self, now: u64) -> bool {
        if !self.is_due(now) {
            return false;
        }
        if self.interval_ns == 0 {
            self.next_fire_ns = 0;
        } else {
            self.set_raised(true);
        }
        true
    }
}

impl Drop for RealTimer {
    fn drop(&mut self) {
        self.set_raised(false);
    }
}

/// Run `f` on the ITIMER_REAL of `task`'s process, with the table locked. Task
/// context: the first use allocates it.
fn with_it_real<R>(task: u64, f: impl FnOnce(&mut RealTimer) -> R) -> R {
    // These read the task tables, so before the lock.
    let owner = owner_of(task);
    let signal = Destination {
        target: owner,
        thread_directed: false,
        key: crate::handlers::shared_pending_key(task),
        signum: SIGALRM,
    };
    let mut table = IT_REAL.lock();
    f(table.entry(owner).or_insert_with(|| RealTimer {
        node: KTimer::new(
            owner,
            ITIMER_REAL_ID,
            signal,
            ClockId::Monotonic,
            HrtimerMode::ABS,
            it_real_fn,
        ),
        next_fire_ns: 0,
        interval_ns: 0,
        raised: false,
    }))
}

/// `it_real_fn`: a process's ITIMER_REAL hrtimer expired (hard IRQ).
fn it_real_fn(t: &HrTimer) -> HrtimerRestart {
    // SAFETY: only `KTimer` nodes use this callback; `timer` is the first
    // field of the repr(C) struct.
    let k = unsafe { &*(t as *const HrTimer as *const KTimer) };
    if itimer_real_check_due_irq(k.owner, narf_scheduler::narf_time::monotonic_ns()) {
        raise_sigalrm(k.signal);
    }
    HrtimerRestart::NoRestart
}

/// The expiry step of [`it_real_fn`] for process `owner` at `now`: disarms a
/// one-shot, leaves a periodic timer to whoever takes its SIGALRM
/// ([`sigalrm_dequeued`]), and returns whether SIGALRM is due. Allocates and
/// frees nothing.
pub fn itimer_real_check_due_irq(owner: u64, now: u64) -> bool {
    let mut table = IT_REAL.lock();
    table.get_mut(&owner).is_some_and(|real| real.expire(now))
}

/// `posixtimer_rearm_itimer`: a SIGALRM was taken from pending set `key`. If
/// that is a process's shared set, restart the ITIMER_REAL that raised one
/// there.
fn restart_it_real(key: u64, now: Option<u64>) {
    let Some(owner) = crate::handlers::shared_pending_owner(key) else {
        return;
    };
    let now = now.unwrap_or_else(narf_scheduler::narf_time::monotonic_ns);
    let mut table = IT_REAL.lock();
    let Some(real) = table.get_mut(&owner).filter(|real| real.raised) else {
        return;
    };
    real.set_raised(false);
    real.next_fire_ns = forward(real.next_fire_ns, real.interval_ns, now).1;
    real.node.program(real.next_fire_ns);
}

/// `do_setitimer` for ITIMER_REAL: run for `value` ns from now, or stop for 0.
/// Returns the old `(time left, interval)`.
fn set_it_real(task: u64, value: u64, interval: u64) -> (u64, u64) {
    if value == 0 && !IT_REAL.lock().contains_key(&owner_of(task)) {
        return (0, 0);
    }
    with_it_real(task, |real| {
        let now = narf_scheduler::narf_time::monotonic_ns();
        let old = real.left(now);
        let next_fire_ns = match value {
            0 => 0,
            _ => now.saturating_add(value),
        };
        real.set(next_fire_ns, interval);
        real.node.program(next_fire_ns);
        old
    })
}

/// The clock of ITIMER_VIRTUAL or ITIMER_PROF.
fn itimer_clock(which: i32) -> cpu_timer::Which {
    match which {
        ITIMER_VIRTUAL => cpu_timer::Which::User,
        _ => cpu_timer::Which::Total,
    }
}

/// `do_setitimer`, with `which` checked. Returns the old `(time left,
/// interval)`.
fn set_itimer(task: u64, which: i32, value: u64, interval: u64) -> (u64, u64) {
    if which == ITIMER_REAL {
        return set_it_real(task, value, interval);
    }
    let Some(process) = crate::task::process_cputime_of(task) else {
        return (0, 0);
    };
    let clock = itimer_clock(which);
    let now = clock.of(process.group());
    process.timers.set_itimer(clock, value, interval, now)
}

/// `do_getitimer`, with `which` checked: `(time left, interval)`.
fn get_itimer(task: u64, which: i32) -> (u64, u64) {
    if which == ITIMER_REAL {
        let owner = owner_of(task);
        let now = narf_scheduler::narf_time::monotonic_ns();
        let table = IT_REAL.lock();
        return table.get(&owner).map_or((0, 0), |real| real.left(now));
    }
    let Some(process) = crate::task::process_cputime_of(task) else {
        return (0, 0);
    };
    let clock = itimer_clock(which);
    process.timers.itimer(clock, clock.of(process.group()))
}

fn read_timeval(buf: &[u8; 16]) -> (i64, i64) {
    let s = i64::from_le_bytes(buf[..8].try_into().unwrap());
    let us = i64::from_le_bytes(buf[8..].try_into().unwrap());
    (s, us)
}

fn write_timeval(out: &mut [u8; 16], sec: i64, usec: i64) {
    out[..8].copy_from_slice(&sec.to_le_bytes());
    out[8..].copy_from_slice(&usec.to_le_bytes());
}

fn timeval_to_ns(sec: i64, usec: i64) -> Option<u64> {
    if sec < 0 || !(0..1_000_000).contains(&usec) {
        return None;
    }
    Some(
        (sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add((usec as u64).saturating_mul(1000)),
    )
}

fn ns_to_timeval(ns: u64) -> (i64, i64) {
    (
        (ns / 1_000_000_000) as i64,
        ((ns % 1_000_000_000) / 1000) as i64,
    )
}

/// `put_itimerval`: `(time left, interval)` as a 32-byte `struct itimerval`
/// (it_interval then it_value).
fn write_itimerval(out: &mut [u8; 32], (left, interval): (u64, u64)) {
    let (is, iu) = ns_to_timeval(interval);
    let (vs, vu) = ns_to_timeval(left);
    write_timeval((&mut out[0..16]).try_into().unwrap(), is, iu);
    write_timeval((&mut out[16..32]).try_into().unwrap(), vs, vu);
}

/// `setitimer(which, new, old)`.
///
/// `kernel/time/itimer.c::sys_setitimer` + `get_itimerval` +
/// `do_setitimer`:
///
/// ```text
///     if (value) {
///             error = get_itimerval(&set_buffer, value);   /* -EFAULT then -EINVAL */
///             if (error)
///                     return error;
///     } else {
///             memset(&set_buffer, 0, sizeof(set_buffer));
///             printk_once(KERN_WARNING "%s calls setitimer() with new_value NULL pointer."
///                         " Misfeature support will be removed\n", current->comm);
///     }
///
///     error = do_setitimer(which, &set_buffer, ovalue ? &get_buffer : NULL);
///     if (error || !ovalue)
///             return error;
///     if (put_itimerval(ovalue, &get_buffer))
///             return -EFAULT;
/// ```
///
/// with `get_itimerval` = `copy_from_user` (EFAULT) then
/// `timeval_valid` (EINVAL), and `do_setitimer`'s `switch (which)`
/// ending in `default: return -EINVAL;`.
///
/// Three divergences this fixes beyond the errno numbers themselves:
///
///  * **A NULL `value` is accepted**, not rejected. Linux treats it as a
///    zeroed `itimerval`, i.e. "disarm", and only grumbles into dmesg.
///    NARF refused it, so `setitimer(ITIMER_REAL, NULL, &old)` — the
///    documented way to read-and-clear in one call — failed where Linux
///    succeeds. Rejecting a value Linux accepts is the silent kind of
///    divergence: the caller's timer stays armed.
///  * **`which` is validated last.** `setitimer(99, faulting, NULL)` is
///    EFAULT on Linux because the value is parsed first; this handler
///    tested `which` first and would have answered EINVAL.
///  * **A faulting `ovalue` is EFAULT**, reported after the new timer is
///    already installed. The old code dropped that error on the floor and
///    returned 0, leaving the caller reading uninitialised memory as its
///    previous itimerval.
///
/// The errno itself matters because `which` and the buffer are the only
/// two things a caller can get wrong here: EINVAL says "that itimer slot
/// does not exist" (retry with ITIMER_REAL), EFAULT says "your struct is
/// not mapped". EPERM said neither, and setitimer has no permission
/// dimension at all — there is no privileged variant to escalate to.
pub fn sys_setitimer(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    // `which` is `int`: 32 bits. A caller with garbage in the top half of
    // the register still names ITIMER_REAL, as it does on Linux.
    let which = args.arg0 as u32 as i32;
    let new_ptr = args.arg1;
    let old_ptr = args.arg2;

    // Step 1 — the new value, ahead of the `which` check (see above).
    // NULL is the accepted "disarm" misfeature, not an error.
    let (interval_ns, value_ns) = if new_ptr == 0 {
        (0, 0)
    } else {
        let mut buf = [0u8; 32];
        // SAFETY: `new_ptr` is checked non-zero above and is a user address;
        // `copy_from_user` range-validates it and brackets the 32-byte read in
        // the SMAP window. Runs in the calling task's address space, not IRQ
        // context.
        if unsafe { crate::handlers::copy_from_user(&mut buf, new_ptr) }.is_err() {
            ctx.set_return(err(EFAULT));
            return;
        }
        let (int_s, int_us) = read_timeval(buf[0..16].try_into().unwrap());
        let (val_s, val_us) = read_timeval(buf[16..32].try_into().unwrap());
        // `timeval_valid`: tv_sec >= 0 and tv_usec in [0, USEC_PER_SEC).
        match (timeval_to_ns(int_s, int_us), timeval_to_ns(val_s, val_us)) {
            (Some(i), Some(v)) => (i, v),
            _ => {
                ctx.set_return(err(EINVAL));
                return;
            }
        }
    };

    // Step 2 — `do_setitimer`'s `switch (which) { ... default: -EINVAL }`.
    if !(ITIMER_REAL..=ITIMER_PROF).contains(&which) {
        ctx.set_return(err(EINVAL));
        return;
    }

    let task = current_task_id();
    // Pre-create the process's pending-signal rows now (syscall context, where
    // allocation is fine): the hard-IRQ raises only ever set a bit in an
    // existing row.
    crate::handlers::ensure_signal_pending_slot(task);
    let old = set_itimer(task, which, value_ns, interval_ns);

    if old_ptr != 0 {
        let mut out = [0u8; 32];
        write_itimerval(&mut out, old);
        // SAFETY: `old_ptr` is checked non-zero above and is a user address;
        // `copy_to_user` range-validates it and brackets the 32-byte write in
        // the SMAP window. Runs in the calling task's address space, not IRQ
        // context.
        if unsafe { crate::handlers::copy_to_user(old_ptr, &out) }.is_err() {
            // `if (put_itimerval(ovalue, &get_buffer)) return -EFAULT;` —
            // the new timer stays installed; only the report is lost.
            ctx.set_return(err(EFAULT));
            return;
        }
    }
    ctx.set_return(SyscallReturn::ok(0));
}

/// `getitimer(which, cur)`.
///
/// `kernel/time/itimer.c::sys_getitimer`:
///
/// ```text
///     int error = do_getitimer(which, &get_buffer);
///     if (!error && put_itimerval(value, &get_buffer))
///             error = -EFAULT;
///     return error;
/// ```
///
/// `do_getitimer`'s `switch (which)` ends in `default: return(-EINVAL);`,
/// and it runs BEFORE the copy-out — so `getitimer(99, NULL)` is EINVAL,
/// not EFAULT. The two checks used to share one `if` here, which made the
/// winner an accident of how the condition was written; splitting them
/// fixes the order at the same time as the errnos.
///
/// For the caller: EINVAL means the slot number is wrong (ITIMER_VIRTUAL
/// and ITIMER_PROF exist, so it is worth distinguishing), EFAULT means
/// the `struct itimerval` is not writable. EPERM meant neither, and
/// getitimer is unprivileged — there is no permission to acquire.
pub fn sys_getitimer(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    // `which` is `int`; only the low 32 bits reach the kernel.
    let which = args.arg0 as u32 as i32;
    let out_ptr = args.arg1;
    if !(ITIMER_REAL..=ITIMER_PROF).contains(&which) {
        ctx.set_return(err(EINVAL));
        return;
    }
    let mut out = [0u8; 32];
    write_itimerval(&mut out, get_itimer(current_task_id(), which));
    // SAFETY: `out_ptr` is a user address; `copy_to_user` range-validates it
    // (NULL included → EFAULT) and brackets the 32-byte write in the SMAP
    // window. Runs in the calling task's address space, not IRQ context.
    if unsafe { crate::handlers::copy_to_user(out_ptr, &out) }.is_err() {
        ctx.set_return(err(EFAULT));
        return;
    }
    ctx.set_return(SyscallReturn::ok(0));
}

/// `alarm(seconds)` — convenience wrapper over ITIMER_REAL with no
/// interval. Returns the previous alarm's remaining seconds, 0 if none
/// was armed. There is no error path: `SYSCALL_DEFINE1(alarm, unsigned
/// int, seconds)` returns an `unsigned int` and `do_setitimer` cannot
/// fail for a hardcoded `ITIMER_REAL` + a valid timespec.
///
/// `kernel/time/itimer.c::alarm_setitimer`:
///
/// ```text
///     static unsigned int alarm_setitimer(unsigned int seconds)
///     {
///             it_new.it_value.tv_sec = seconds;
///             ...
///             do_setitimer(ITIMER_REAL, &it_new, &it_old);
///
///             /*
///              * We can't return 0 if we have an alarm pending ...  And we'd
///              * better return too much than too little anyway
///              */
///             if ((!it_old.it_value.tv_sec && it_old.it_value.tv_nsec) ||
///                   it_old.it_value.tv_nsec >= (NSEC_PER_SEC / 2))
///                     it_old.it_value.tv_sec++;
///
///             return it_old.it_value.tv_sec;
///     }
/// ```
///
/// Two fixes, neither of them an errno:
///
///  * `seconds` is `unsigned int` — **32 bits**. Reading the full
///    register meant `alarm(1 << 32)` armed a ~136-year timer where
///    Linux truncates to 0 and *cancels* the alarm. A watchdog that
///    passes a computed 64-bit value would silently never fire.
///  * The rounding is round-to-nearest with a floor of 1 for any nonzero
///    sub-second remainder, not the unconditional round-up this used to
///    do: for 1.2 s remaining Linux answers 1, NARF answered 2. Callers
///    that re-arm with the returned value (the standard
///    save/restore-the-alarm idiom) drifted a second later on every hop.
pub fn sys_alarm(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    // `unsigned int seconds` — truncate, do not read the whole register.
    let secs = args.arg0 as u32 as u64;
    let task = current_task_id();
    crate::handlers::ensure_signal_pending_slot(task);
    let (left, _) = set_it_real(task, secs.saturating_mul(1_000_000_000), 0);
    // `alarm_setitimer`'s bump, verbatim: add a second only when the whole
    // remainder is sub-second-but-nonzero (so a pending alarm never reports 0
    // and looks unarmed), or when the sub-second part is at least half a
    // second.
    let sec = left / 1_000_000_000;
    let nsec = left % 1_000_000_000;
    let prev_remaining = if (sec == 0 && nsec != 0) || nsec >= 500_000_000 {
        sec.saturating_add(1)
    } else {
        sec
    };
    // The return type is `unsigned int`; Linux truncates the same way.
    ctx.set_return(SyscallReturn::ok(prev_remaining as u32 as u64));
}

/// Test hook — a SIGALRM of `task`'s process is taken at `now`.
#[doc(hidden)]
pub fn __test_sigalrm_dequeued_at(task: u64, now: u64) {
    sigalrm_dequeued(
        crate::handlers::shared_pending_key(task),
        SIGALRM,
        Some(now),
    );
}

/// Test hook — whether a timer waits to expire: `task`'s process's timer `id`,
/// or its ITIMER_REAL for `None`.
#[doc(hidden)]
pub fn __test_timer_queued(task: u64, id: Option<u32>) -> bool {
    match id {
        Some(id) => with_timers(|timers| {
            timers
                .get_mut(owner_of(task), id)
                .is_some_and(|timer| timer.clock.is_running())
        }),
        None => {
            let owner = owner_of(task);
            let table = IT_REAL.lock();
            table
                .get(&owner)
                .is_some_and(|real| real.node.timer.is_queued())
        }
    }
}

/// Run the expiry step of every timer that is due.
fn posix_timer_pump() {
    // Each POSIX timer's own clock, as its expiry reads it; ITIMER_REAL runs on
    // the kernel's counter clock.
    pump_timers(Clock::now, narf_scheduler::narf_time::monotonic_ns());
}

/// Test-only: run every POSIX timer's and ITIMER_REAL's expiry step at a
/// SUPPLIED instant, as their hrtimer callbacks would.
///
/// Lets a test drive expiry deterministically instead of racing the real
/// clock: overrun accounting is arithmetic on `(now - next_fire) / interval`,
/// so a case that waited for wall time would assert on however many
/// intervals happened to elapse. Production expiry is the callbacks.
fn posix_timer_pump_at(now: u64) {
    pump_timers(|_| Some(now), now);
}

/// The expiry step of every POSIX timer at `timer_now(its clock)` and of
/// every ITIMER_REAL at `itimer_now`.
fn pump_timers(timer_now: impl Fn(&Clock) -> Option<u64>, itimer_now: u64) {
    let due = |timer: &PosixTimer| timer_now(&timer.clock) >= Some(timer.next_fire_ns);
    // A program decides how many timers expire together: the list gets its room
    // with the timers' lock free, and is made anew if it was too short.
    let mut expired: Vec<(u64, u32, Destination)> = Vec::new();
    loop {
        let complete = with_timers(|timers| {
            let all = timers.tables.iter();
            all.flat_map(|(&owner, table)| table.by_id.iter().map(move |(&id, t)| (owner, id, t)))
                .filter(|(_, _, timer)| timer.status == Status::Armed && due(timer))
                .all(|(owner, id, timer)| {
                    let room = expired.len() < expired.capacity();
                    if room {
                        expired.push((owner, id, timer.signal));
                    }
                    room
                })
        });
        if complete {
            break;
        }
        expired.clear();
        expired.reserve((2 * expired.capacity()).max(16));
    }
    for (owner, id, signal) in expired {
        expire_timer(owner, id, signal, due);
    }
    // One that has expired is not due again at the same time, so what does not
    // fit is left for another round.
    loop {
        let room = {
            let table = IT_REAL.lock();
            table
                .values()
                .filter(|real| real.is_due(itimer_now))
                .count()
        };
        if room == 0 {
            return;
        }
        let mut expired: Vec<Destination> = Vec::with_capacity(room);
        let mut table = IT_REAL.lock();
        let due = table.values_mut().filter_map(|real| {
            let due = real.expire(itimer_now);
            due.then_some(real.node.signal)
        });
        expired.extend(due.take(room));
        drop(table);
        for signal in expired {
            raise_sigalrm(signal);
        }
    }
}

/// `timer_getoverrun(2)` — the overrun of the signal most recently taken
/// for `id`, or `None` if `task`'s process holds no such timer (the caller maps
/// that to -EINVAL).
///
/// `SYSCALL_DEFINE1(timer_getoverrun)` is `scoped_timer_get_or_fail(timer_id)
/// return timer_overrun_to_int(scoped_timer);` — the lookup failure is
/// -EINVAL, and the value is `it_overrun_last` saturated at INT_MAX:
///
/// ```text
/// if (timr->it_overrun_last > (s64)INT_MAX) return INT_MAX;
/// return (int)timr->it_overrun_last;
/// ```
///
/// Reading does NOT reset the counter. It is latched at delivery and cleared
/// by `timer_settime`, so two reads between expiries agree — a handler that
/// reads it twice must see the same answer.
pub fn getoverrun(task: u64, id: u32) -> Option<u64> {
    with_timers(|timers| Some(timers.get_mut(owner_of(task), id)?.overrun_last))
}

/// Run every timer's expiry step now — for tests that call the syscall
/// entry points directly and do not wait for the hrtimer interrupt.
#[doc(hidden)]
pub fn __test_run_pump() {
    posix_timer_pump();
}

/// Run every timer's expiry step AT a given instant.
///
/// Lets an overrun case state the elapsed time rather than wait for it, so
/// the expected count is fixed by arithmetic rather than by how long the
/// case took to reach the assertion.
#[doc(hidden)]
pub fn __test_run_pump_at(now: u64) {
    posix_timer_pump_at(now);
}

// ── ITIMER_REAL IRQ fast-path lifecycle smokes ──────────────────────
//
// `itimer_real_check_due_irq` is the expiry step of the hard-IRQ `it_real_fn`
// callback that makes a CPU-bound task's `setitimer(ITIMER_REAL)` fire. It is
// the mechanism a stress-ng worker relies on to be told to stop. These pin its three load-
// bearing behaviours — fire-when-due, one-shot-disarm, periodic-re-arm — which
// were verified live during the SMP `chroot_run` investigation but had no unit
// guard (only the syscall-ABI `setitimer`/`getitimer` smokes existed).

/// A unique task id for the smokes — well outside any real one, so it can't
/// collide with a live process's ITIMER_REAL, and below the tag bit of the
/// shared pending sets' keys (`shared_pending_owner`).
#[cfg(target_arch = "x86_64")]
const ITIMER_SMOKE_TASK: u64 = 0x0FED_0000_0000_0001;

/// One-shot ITIMER_REAL: doesn't fire before its deadline, fires exactly at/
/// after it, then DISARMS (next_fire_ns -> 0) and never re-fires.
#[cfg(target_arch = "x86_64")]
fn smoke_itimer_real_oneshot_fires_then_disarms() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let task = ITIMER_SMOKE_TASK;
    // One-shot (interval 0) due at t=1000.
    __test_arm_itimer_real(task, 1000, 0);
    if itimer_real_check_due_irq(task, 999) {
        __test_arm_itimer_real(task, 0, 0);
        return TestResult::Fail("one-shot fired before its deadline");
    }
    if !itimer_real_check_due_irq(task, 1000) {
        __test_arm_itimer_real(task, 0, 0);
        return TestResult::Fail("one-shot did not fire at its deadline");
    }
    if __test_itimer_real_next_fire(task) != 0 {
        __test_arm_itimer_real(task, 0, 0);
        return TestResult::Fail("one-shot did not disarm after firing");
    }
    if itimer_real_check_due_irq(task, 5000) {
        __test_arm_itimer_real(task, 0, 0);
        return TestResult::Fail("disarmed one-shot fired again");
    }
    // Leave the slot clean.
    __test_arm_itimer_real(task, 0, 0);
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
narf_kernel_test::kernel_test_in!(
    "userspace/posix_timer",
    smoke_itimer_real_oneshot_fires_then_disarms
);

/// Periodic ITIMER_REAL: fires once at its deadline, then waits for its
/// SIGALRM to be taken (`posixtimer_rearm_itimer`), which moves the deadline
/// to the first period after that instant, however many have passed.
#[cfg(target_arch = "x86_64")]
fn smoke_itimer_real_periodic_rearms_and_catches_up() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let task = ITIMER_SMOKE_TASK;
    let verdict = (|| {
        // First fire at 1000, interval 500.
        __test_arm_itimer_real(task, 1000, 500);
        if itimer_real_check_due_irq(task, 999) {
            return Err("periodic fired before its deadline");
        }
        if !itimer_real_check_due_irq(task, 1000) {
            return Err("periodic did not fire at first deadline");
        }
        if itimer_real_check_due_irq(task, 5_000) {
            return Err("periodic fired again with its SIGALRM still pending");
        }
        // Another process's SIGALRM, or another signal, is not its own.
        __test_sigalrm_dequeued_at(task + 0x10, 1100);
        sigalrm_dequeued(
            crate::handlers::shared_pending_key(task),
            SIGPROF,
            Some(1100),
        );
        if __test_itimer_real_next_fire(task) != 1000 {
            return Err("a signal that was not the timer's restarted it");
        }
        __test_sigalrm_dequeued_at(task, 1100);
        if __test_itimer_real_next_fire(task) != 1500 {
            return Err("periodic did not re-arm to next interval (1500)");
        }
        // A second SIGALRM must not move a running timer.
        __test_sigalrm_dequeued_at(task, 9_000);
        if __test_itimer_real_next_fire(task) != 1500 {
            return Err("taking a SIGALRM moved a timer that was running");
        }
        if itimer_real_check_due_irq(task, 1400) {
            return Err("periodic fired before its re-armed deadline");
        }
        if !itimer_real_check_due_irq(task, 1600) {
            return Err("periodic did not fire at second deadline");
        }
        // Taken many periods late: one signal, and the next deadline is the
        // first one after that instant.
        __test_sigalrm_dequeued_at(task, 10_000);
        if __test_itimer_real_next_fire(task) != 10_500 {
            return Err("a late SIGALRM did not re-arm to the next period after it");
        }
        Ok(())
    })();
    __test_arm_itimer_real(task, 0, 0);
    match verdict {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
#[cfg(target_arch = "x86_64")]
narf_kernel_test::kernel_test_in!(
    "userspace/posix_timer",
    smoke_itimer_real_periodic_rearms_and_catches_up
);

/// The expiry step of a process that has no ITIMER_REAL, or a disarmed one, is
/// a no-op (returns false) and raises no SIGALRM.
#[cfg(target_arch = "x86_64")]
fn smoke_itimer_real_unarmed_never_fires() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    // A different unique id, left unarmed.
    let task = ITIMER_SMOKE_TASK + 1;
    if itimer_real_check_due_irq(task, u64::MAX) {
        return TestResult::Fail("unarmed ITIMER_REAL spuriously fired");
    }
    // Explicitly disarmed slot (next_fire_ns == 0) also never fires.
    __test_arm_itimer_real(task, 0, 0);
    if itimer_real_check_due_irq(task, u64::MAX) {
        __test_arm_itimer_real(task, 0, 0);
        return TestResult::Fail("explicitly-disarmed ITIMER_REAL fired");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
narf_kernel_test::kernel_test_in!(
    "userspace/posix_timer",
    smoke_itimer_real_unarmed_never_fires
);

/// `it_real_fn`: an armed ITIMER_REAL raises SIGALRM from its own hrtimer —
/// no sleep pump, no tick scan — and a one-shot disarms. Process-directed,
/// so the bit lands on the group's shared set.
#[cfg(target_arch = "x86_64")]
fn smoke_itimer_real_hrtimer_raises_sigalrm() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let task = ITIMER_SMOKE_TASK + 2;
    // The kernel-test boot leaves the signal tables to the tests that use
    // them; stand them up so the seeded rows exist.
    crate::handlers::__test_signal_reset();
    crate::handlers::ensure_signal_pending_slot(task);
    let now = narf_scheduler::narf_time::monotonic_ns();
    let _ = set_it_real(task, 1_000_000, 0);
    let sig = crate::handlers::sig_bit(SIGALRM);
    let end = now + 500_000_000;
    while crate::handlers::signal_pending_of(task) & sig == 0
        && narf_scheduler::narf_time::monotonic_ns() < end
    {
        // This CPU may run tests with interrupts masked: expire its due
        // timers the way an executor round does.
        let _ = hrtimer::hrtimer_run_softirq();
        core::hint::spin_loop();
    }
    let raised = crate::handlers::signal_pending_of(task) & sig != 0;
    let disarmed = __test_itimer_real_next_fire(task) == 0;
    release_process_timers(task);
    crate::handlers::__test_signal_reset();
    if !raised {
        return TestResult::Fail("ITIMER_REAL's hrtimer never raised SIGALRM");
    }
    if !disarmed {
        return TestResult::Fail("a fired one-shot ITIMER_REAL stayed armed");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
narf_kernel_test::kernel_test_in!(
    "userspace/posix_timer",
    smoke_itimer_real_hrtimer_raises_sigalrm
);

/// `sigpending->list`: the timers of a signal are taken in the order they
/// expired in, whichever of them are stopped meanwhile.
fn smoke_posix_timer_signals_keep_their_order() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    const TIMERS: u32 = 5000;
    let mut timers = SignalTimers::default();
    for id in 0..TIMERS {
        timers.ids.insert((1, id), None);
    }
    // 7 and the number of timers have no common divisor.
    let nth = |n: u32| (1, n * 7 % TIMERS);
    for n in 0..TIMERS {
        timers.queue(nth(n), u64::from(n));
        // It is pending already, and keeps its place.
        timers.queue(nth(n / 2), u64::MAX);
    }
    let taken = |n: &u32| *n != 0 && *n != TIMERS - 1 && n % 3 != 0;
    for n in (0..TIMERS).filter(|n| !taken(n)) {
        timers.unqueue(nth(n));
        timers.unqueue(nth(n));
    }
    let left = (0..TIMERS).filter(taken);
    if !timers.queued().eq(left.map(|n| (u64::from(n), nth(n)))) {
        return TestResult::Fail("the timers left are not in the order they expired in");
    }
    // One that expires again comes last.
    timers.queue(nth(0), u64::from(TIMERS));
    if timers.queued().last() != Some((u64::from(TIMERS), nth(0))) {
        return TestResult::Fail("a timer that expired again is not the last");
    }
    while let Some(key) = timers.first {
        timers.unqueue(key);
    }
    if timers.last.is_some() || timers.ids.values().any(Option::is_some) {
        return TestResult::Fail("a timer is still queued");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!(
    "userspace/posix_timer",
    smoke_posix_timer_signals_keep_their_order
);
