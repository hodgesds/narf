// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — CLOCK_REALTIME_ALARM and
//! CLOCK_BOOTTIME_ALARM (kernel/time/alarmtimer.c), and what a set clock does
//! to timers and timerfds (fs/timerfd.c).
//!
//! The RTC that the alarm clocks need is a fake one, so that every case can say
//! whether it wakes the machine. `take_soonest` shows what a suspend would
//! program it for.
use crate::abi_test_support::*;
use crate::abi_time_tests::let_timers_run;
use crate::handlers::{sig_bit, sigwait_take, CAP_WAKE_ALARM};
use narf_filesystem::rtc_class::{self, RtcHardware};
use narf_scheduler::narf_time::alarmtimer::take_soonest;

const CLOCK_REALTIME: u64 = 0;
const CLOCK_MONOTONIC: u64 = 1;
const CLOCK_BOOTTIME: u64 = 7;
const CLOCK_REALTIME_ALARM: u64 = 8;
const CLOCK_BOOTTIME_ALARM: u64 = 9;
/// Each alarm clock and the clock it is based on.
const ALARM_CLOCKS: [(u64, u64); 2] = [
    (CLOCK_REALTIME_ALARM, CLOCK_REALTIME),
    (CLOCK_BOOTTIME_ALARM, CLOCK_BOOTTIME),
];

const TIMER_ABSTIME: u64 = 1;
const TFD_NONBLOCK: u64 = 0o4000;
const TFD_TIMER_ABSTIME: u64 = 1;
const TFD_TIMER_CANCEL_ON_SET: u64 = 2;
/// `_IOW('T', 0, __u64)`.
const TFD_IOC_SET_TICKS: u64 = 0x4008_5400;

const SIGUSR1: u32 = 10;
const SIGEV_SIGNAL: i32 = 0;
const SIGEV_NONE: i32 = 1;
const ECANCELED: i64 = -125;
const ENOTTY: i64 = -25;
const MS: u64 = 1_000_000;
const SEC: u64 = 1_000_000_000;
const HOUR: u64 = 3600 * SEC;

type Outcome = Result<(), &'static str>;

struct FakeRtc {
    can_wake: bool,
}

impl RtcHardware for FakeRtc {
    fn driver_name(&self) -> &str {
        "rtc_cmos"
    }
    fn device_name(&self) -> &str {
        "rtc_cmos"
    }
    fn set_alarm(&self, _at: i64, _now: i64, _enabled: bool) -> Result<(), i32> {
        Ok(())
    }
    fn alarm_irq_enable(&self, _enabled: bool) -> Result<(), i32> {
        Ok(())
    }
    fn can_wake(&self) -> bool {
        self.can_wake
    }
}

/// Run `body` on a machine whose RTC can wake it, or cannot.
pub(crate) fn with_rtc<R>(can_wake: bool, body: impl FnOnce() -> R) -> R {
    let old =
        rtc_class::__swap_hardware_for_test(Some(narf_lib::tcb_arena::TcbArc::new(FakeRtc {
            can_wake,
        })));
    let result = body();
    rtc_class::__swap_hardware_for_test(old);
    result
}

/// Run `body` with every capability but CAP_WAKE_ALARM.
fn without_wake_alarm<R>(body: impl FnOnce() -> R) -> R {
    let task = crate::handlers::current_task_id();
    let caps = !(1u64 << CAP_WAKE_ALARM);
    crate::handlers::__test_set_caps(task, caps, caps);
    let result = body();
    crate::handlers::__test_set_caps(task, u64::MAX, u64::MAX);
    result
}

/// `clock_gettime` or `clock_getres`.
fn read_clock(syscall: Syscall, clock: u64) -> Result<u64, i64> {
    let mut ts = [u64::MAX; 2];
    match call(syscall.raw(), a1(clock, ts.as_mut_ptr() as u64)) {
        Some(0) => Ok(ts[0] * SEC + ts[1]),
        errno => Err(errno.unwrap_or(0)),
    }
}

fn now(clock: u64) -> Result<u64, &'static str> {
    read_clock(Syscall::ClockGetTime, clock).map_err(|_| "clock_gettime failed")
}

fn create(clock: u64, notify: i32, out: u64) -> Option<i64> {
    let mut event = [0u8; 64];
    event[8..12].copy_from_slice(&SIGUSR1.to_le_bytes());
    event[12..16].copy_from_slice(&notify.to_le_bytes());
    call(
        Syscall::TimerCreate.raw(),
        a2(clock, event.as_ptr() as u64, out),
    )
}

fn timer(clock: u64, notify: i32) -> Result<u64, &'static str> {
    let mut id = [0i32; 1];
    match create(clock, notify, id.as_mut_ptr() as u64) {
        Some(0) => Ok(id[0] as u64),
        _ => Err("timer_create failed"),
    }
}

/// A `struct itimerspec`.
fn spec(value: u64, interval: u64) -> [u64; 4] {
    [interval / SEC, interval % SEC, value / SEC, value % SEC]
}

fn timer_settime(id: u64, flags: u64, value: u64, interval: u64) -> Outcome {
    let new = spec(value, interval);
    match call(
        Syscall::TimerSettime.raw(),
        a3(id, flags, new.as_ptr() as u64, 0),
    ) {
        Some(0) => Ok(()),
        _ => Err("timer_settime failed"),
    }
}

/// The time left by `timer_gettime` or `timerfd_gettime`.
fn left(syscall: Syscall, id: u64) -> Result<u64, &'static str> {
    let mut cur = [u64::MAX; 4];
    match call(syscall.raw(), a1(id, cur.as_mut_ptr() as u64)) {
        Some(0) => Ok(cur[2] * SEC + cur[3]),
        _ => Err("timer_gettime failed"),
    }
}

fn signalled() -> bool {
    crate::signal_pending_of(FAKE_TASK) & sig_bit(SIGUSR1) != 0
}

fn take_signal() -> bool {
    sigwait_take(FAKE_TASK, sig_bit(SIGUSR1)).is_some()
}

fn sleep(clock: u64, flags: u64, req: u64) -> Option<i64> {
    call(Syscall::ClockNanosleep.raw(), a3(clock, flags, req, 0))
}

fn timerfd(clock: u64) -> Result<u64, &'static str> {
    match call(Syscall::TimerfdCreate.raw(), a1(clock, TFD_NONBLOCK)) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("timerfd_create failed"),
    }
}

fn timerfd_settime(fd: u64, flags: u64, value: u64, interval: u64) -> Option<i64> {
    let new = spec(value, interval);
    call(
        Syscall::TimerfdSettime.raw(),
        a3(fd, flags, new.as_ptr() as u64, 0),
    )
}

/// What an eight-byte read of a timerfd returns, or its errno.
fn read_ticks(fd: u64) -> Result<u64, i64> {
    let mut ticks = [0u64; 1];
    match call(Syscall::Read.raw(), a2(fd, ticks.as_mut_ptr() as u64, 8)) {
        Some(8) => Ok(ticks[0]),
        errno => Err(errno.unwrap_or(0)),
    }
}

fn readable(fd: u64) -> bool {
    // struct pollfd { int fd; short events; short revents; }
    const POLLIN: u64 = 1;
    let mut pollfd = [fd | POLLIN << 32];
    let no_wait = [0u64; 2];
    let args = a3(pollfd.as_mut_ptr() as u64, 1, no_wait.as_ptr() as u64, 0);
    call(Syscall::Ppoll.raw(), args) == Some(1) && pollfd[0] >> 48 == POLLIN
}

/// Step CLOCK_REALTIME by `secs` (`adjtimex(ADJ_SETOFFSET)`) for `body`, and
/// back.
fn with_clock_step<R>(secs: i64, body: impl FnOnce() -> R) -> Result<R, &'static str> {
    let step = |secs: i64| {
        const ADJ_SETOFFSET: u64 = 0x0100;
        let mut timex = [0u64; 26];
        timex[0] = ADJ_SETOFFSET;
        timex[9] = secs as u64;
        match call(Syscall::Adjtimex.raw(), a0(timex.as_mut_ptr() as u64)) {
            Some(state) if state >= 0 => Ok(()),
            _ => Err("adjtimex(ADJ_SETOFFSET) failed"),
        }
    };
    // Boot does this (`install_user_task_hooks`), which the test image skips.
    crate::io_mux::install_clock_was_set_hook();
    step(secs)?;
    let result = body();
    step(-secs)?;
    Ok(result)
}

/// Whether a suspend now would have the machine wake after `ns`, to within a
/// second.
fn wakes_after(ns: u64) -> bool {
    take_soonest().is_some_and(|left| {
        let (left, ns, slack) = (i128::from(left), i128::from(ns), i128::from(SEC));
        left <= ns && left > ns - slack
    })
}

// ── Which error ───────────────────────────────────────────────────────

/// Without an RTC that can wake the machine: reading the clocks is EINVAL, as if
/// they did not exist, and a timer or a sleep is EOPNOTSUPP. The capability does
/// not matter then. A timerfd does not ask for the RTC at all.
fn smoke_abi_alarm_clocks_without_an_rtc() -> TestResult {
    let mut id = [-1i32; 1];
    let out = id.as_mut_ptr() as u64;
    let zero = [0u64; 2];
    let zero = zero.as_ptr() as u64;
    let bad = [0u64, SEC];
    let bad = bad.as_ptr() as u64;
    let body = || {
        for (clock, _) in ALARM_CLOCKS {
            for syscall in [Syscall::ClockGetTime, Syscall::ClockGetres] {
                if read_clock(syscall, clock) != Err(EINVAL)
                    || call(syscall.raw(), a1(clock, 0)) != Some(EINVAL)
                {
                    return Err("reading an alarm clock without an RTC must be EINVAL");
                }
            }
            if create(clock, SIGEV_SIGNAL, out) != Some(EOPNOTSUPP) {
                return Err("timer_create without an RTC must be EOPNOTSUPP");
            }
            // `kc->timer_create` comes after everything else.
            if create(clock, 77, out) != Some(EINVAL)
                || create(clock, SIGEV_SIGNAL, 0) != Some(EFAULT)
            {
                return Err("a bad sigevent or id pointer must win over the missing RTC");
            }
            if sleep(clock, 0, 0) != Some(EFAULT) || sleep(clock, 0, bad) != Some(EINVAL) {
                return Err("a bad request must win over the missing RTC");
            }
            if sleep(clock, 0, zero) != Some(EOPNOTSUPP)
                || sleep(clock, 4, zero) != Some(EOPNOTSUPP)
            {
                return Err("clock_nanosleep without an RTC must be EOPNOTSUPP");
            }
        }
        Ok(())
    };
    with_setup(|| {
        with_rtc(false, || {
            body()?;
            without_wake_alarm(body)?;
            for (clock, _) in ALARM_CLOCKS {
                let fd = timerfd(clock)?;
                if timerfd_settime(fd, 0, HOUR, 0) != Some(0) {
                    return Err("a timerfd on an alarm clock needs no RTC");
                }
                let _ = call(Syscall::Close.raw(), a0(fd));
            }
            Ok(())
        })
    })
}
kernel_test_in!("syscall_abi", smoke_abi_alarm_clocks_without_an_rtc);

/// With an RTC but without CAP_WAKE_ALARM the clocks can be read, and that is
/// all: EPERM, also for a timerfd that someone else made. An unknown
/// `clock_nanosleep` flag is EINVAL before that, on these clocks alone.
fn smoke_abi_alarm_clocks_without_the_capability() -> TestResult {
    let zero = [0u64; 2];
    let zero = zero.as_ptr() as u64;
    with_setup(|| {
        with_rtc(true, || {
            for (clock, base) in ALARM_CLOCKS {
                let fd = timerfd(clock)?;
                let checked = without_wake_alarm(|| {
                    let before = now(base)?;
                    let time = now(clock)?;
                    if time < before || time > now(base)? {
                        return Err("an alarm clock does not show its base clock's time");
                    }
                    if read_clock(Syscall::ClockGetres, clock)
                        != read_clock(Syscall::ClockGetres, base)
                        || call(Syscall::ClockGetres.raw(), a1(clock, 0)) != Some(0)
                    {
                        return Err("clock_getres on an alarm clock");
                    }
                    let mut id = [-1i32; 1];
                    if create(clock, SIGEV_SIGNAL, id.as_mut_ptr() as u64) != Some(EPERM) {
                        return Err("timer_create without CAP_WAKE_ALARM must be EPERM");
                    }
                    // Linux has written the id by then, and it names nothing.
                    let mut cur = [0u64; 4];
                    let args = a1(id[0] as u64, cur.as_mut_ptr() as u64);
                    if id[0] < 0 || call(Syscall::TimerGettime.raw(), args) != Some(EINVAL) {
                        return Err("the id of a timer that was refused");
                    }
                    if sleep(clock, 0, zero) != Some(EPERM) {
                        return Err("clock_nanosleep without CAP_WAKE_ALARM must be EPERM");
                    }
                    if sleep(clock, 4, zero) != Some(EINVAL) || sleep(base, 4, zero) != Some(0) {
                        return Err("an unknown flag is EINVAL on an alarm clock only");
                    }
                    if call(Syscall::TimerfdCreate.raw(), a1(clock, 0)) != Some(EPERM) {
                        return Err("timerfd_create without CAP_WAKE_ALARM must be EPERM");
                    }
                    if timerfd_settime(fd, 0, HOUR, 0) != Some(EPERM)
                        || timerfd_settime(fd, 4, HOUR, 0) != Some(EINVAL)
                    {
                        return Err("timerfd_settime without CAP_WAKE_ALARM must be EPERM");
                    }
                    left(Syscall::TimerfdGettime, fd).map(|_| ())
                });
                let _ = call(Syscall::Close.raw(), a0(fd));
                checked?;
                // Neither can be set, whoever asks.
                let time = [1u64, 0];
                if call(Syscall::ClockSetTime.raw(), a1(clock, time.as_ptr() as u64))
                    != Some(EINVAL)
                {
                    return Err("clock_settime on an alarm clock must be EINVAL");
                }
                let mut timex = [0u64; 26];
                let args = a1(clock, timex.as_mut_ptr() as u64);
                if call(Syscall::ClockAdjtime.raw(), args) != Some(EOPNOTSUPP) {
                    return Err("clock_adjtime on an alarm clock must be EOPNOTSUPP");
                }
            }
            Ok(())
        })
    })
}
kernel_test_in!("syscall_abi", smoke_abi_alarm_clocks_without_the_capability);

// ── What they do ──────────────────────────────────────────────────────

/// An alarm timer expires like any other, once or over and over, and while it
/// runs a suspend would wake the machine for it.
fn smoke_abi_alarm_clock_timers() -> TestResult {
    let body = || {
        let _ = take_soonest();
        for (clock, base) in ALARM_CLOCKS {
            let id = timer(clock, SIGEV_SIGNAL)?;
            for flags in [0, TIMER_ABSTIME] {
                let from = if flags == 0 { 0 } else { now(base)? };
                timer_settime(id, flags, from + HOUR, 0)?;
                let remaining = left(Syscall::TimerGettime, id)?;
                if !(HOUR - 60 * SEC..=HOUR).contains(&remaining) || !wakes_after(HOUR) {
                    return Err("an alarm timer an hour ahead");
                }
                let from = if flags == 0 { 0 } else { now(base)? };
                timer_settime(id, flags, from + 2 * MS, 0)?;
                if !let_timers_run(500 * MS, signalled) || !take_signal() {
                    return Err("an alarm timer did not expire");
                }
                if take_soonest().is_some() {
                    return Err("an alarm timer that has expired would wake the machine");
                }
            }
            // A periodic one runs again once its signal is taken.
            timer_settime(id, 0, 2 * MS, HOUR)?;
            if !let_timers_run(500 * MS, signalled) || take_soonest().is_some() {
                return Err("a periodic alarm timer must wait for its signal to be taken");
            }
            if !take_signal() || !wakes_after(HOUR) {
                return Err("a periodic alarm timer did not go on");
            }
            if call(Syscall::TimerDelete.raw(), a0(id)) != Some(0) || take_soonest().is_some() {
                return Err("a deleted alarm timer would wake the machine");
            }
            // SIGEV_NONE never starts a timer, so there is nothing to wake for.
            let id = timer(clock, SIGEV_NONE)?;
            timer_settime(id, 0, HOUR, 0)?;
            if left(Syscall::TimerGettime, id)? == 0 || take_soonest().is_some() {
                return Err("a SIGEV_NONE alarm timer");
            }
            // Nor does an ordinary timer wake the machine.
            let id = timer(base, SIGEV_SIGNAL)?;
            timer_settime(id, 0, HOUR, 0)?;
            if take_soonest().is_some() {
                return Err("a timer on the base clock would wake the machine");
            }
        }
        Ok(())
    };
    with_setup(|| with_rtc(true, body))
}
kernel_test_in!("syscall_abi", smoke_abi_alarm_clock_timers);

/// The same for timerfds, whose owner restarts a periodic one by reading it.
fn smoke_abi_alarm_clock_timerfds() -> TestResult {
    let body = || {
        let _ = take_soonest();
        for (clock, base) in ALARM_CLOCKS {
            let fd = timerfd(clock)?;
            for flags in [0, TFD_TIMER_ABSTIME] {
                let from = if flags == 0 { 0 } else { now(base)? };
                if timerfd_settime(fd, flags, from + HOUR, 0) != Some(0) || !wakes_after(HOUR) {
                    return Err("an alarm timerfd an hour ahead");
                }
                let from = if flags == 0 { 0 } else { now(base)? };
                if timerfd_settime(fd, flags, from + 2 * MS, HOUR) != Some(0) {
                    return Err("timerfd_settime failed");
                }
                let expired = let_timers_run(500 * MS, || readable(fd));
                // A poll that comes before the timer's interrupt counts the
                // expiry itself; this stands in for the interrupt.
                narf_scheduler::narf_time::hrtimer::hrtimer_run_softirq();
                if !expired || take_soonest().is_some() {
                    return Err("an alarm timerfd did not expire, or goes on unread");
                }
                if read_ticks(fd) != Ok(1) || !wakes_after(HOUR) {
                    return Err("reading an alarm timerfd did not restart it");
                }
            }
            let _ = call(Syscall::Close.raw(), a0(fd));
            if take_soonest().is_some() {
                return Err("a closed alarm timerfd would wake the machine");
            }
            let fd = timerfd(base)?;
            let set = timerfd_settime(fd, 0, HOUR, 0);
            let alarm = take_soonest().is_some();
            let _ = call(Syscall::Close.raw(), a0(fd));
            if set != Some(0) || alarm {
                return Err("a timerfd on the base clock would wake the machine");
            }
        }
        Ok(())
    };
    with_setup(|| with_rtc(true, body))
}
kernel_test_in!("syscall_abi", smoke_abi_alarm_clock_timerfds);

/// A sleep on an alarm clock ends when its base clock gets there.
fn smoke_abi_alarm_clock_sleeps() -> TestResult {
    const NAP: u64 = 5 * MS;
    let body = || {
        for (clock, base) in ALARM_CLOCKS {
            for flags in [0, TIMER_ABSTIME] {
                let until = now(base)? + NAP;
                let req = if flags == 0 {
                    [0, NAP]
                } else {
                    [until / SEC, until % SEC]
                };
                if sleep(clock, flags, req.as_ptr() as u64) != Some(0) {
                    return Err("clock_nanosleep on an alarm clock failed");
                }
                let end = now(base)?;
                if end < until || end > until + 20 * SEC {
                    return Err("clock_nanosleep on an alarm clock slept for another time");
                }
            }
            if sleep(clock, TIMER_ABSTIME, [1u64, 0].as_ptr() as u64) != Some(0) {
                return Err("a sleep until a time long past failed");
            }
        }
        Ok(())
    };
    with_setup(|| with_rtc(true, body))
}
kernel_test_in!("syscall_abi", smoke_abi_alarm_clock_sleeps);

// ── A clock that is set ───────────────────────────────────────────────

/// Setting CLOCK_REALTIME two hours ahead expires an absolute timer an hour
/// ahead. A relative one does not notice (`common_hrtimer_arm`, `timerfd_setup`
/// run it on CLOCK_MONOTONIC), except on CLOCK_REALTIME_ALARM, whose timers are
/// always on CLOCK_REALTIME.
fn smoke_abi_relative_timers_ignore_a_set_clock() -> TestResult {
    let body = || {
        for (clock, flags, expires) in [
            (CLOCK_REALTIME, 0, false),
            (CLOCK_REALTIME, TIMER_ABSTIME, true),
            (CLOCK_REALTIME_ALARM, 0, true),
            (CLOCK_REALTIME_ALARM, TIMER_ABSTIME, true),
            (CLOCK_BOOTTIME_ALARM, 0, false),
            (CLOCK_MONOTONIC, 0, false),
        ] {
            let id = timer(clock, SIGEV_SIGNAL)?;
            let fd = timerfd(clock)?;
            let value = if flags == 0 { 0 } else { now(CLOCK_REALTIME)? } + HOUR;
            // An absolute value first, so that the clock has to change back.
            timer_settime(id, TIMER_ABSTIME, now(clock)? + HOUR, 0)?;
            timer_settime(id, flags, value, 0)?;
            if timerfd_settime(fd, TFD_TIMER_ABSTIME, now(clock)? + HOUR, 0) != Some(0)
                || timerfd_settime(fd, flags, value, 0) != Some(0)
            {
                return Err("timerfd_settime failed");
            }
            let seen = with_clock_step(7200, || {
                let wait = if expires { 500 * MS } else { 5 * MS };
                let both = let_timers_run(wait, || signalled() && readable(fd));
                let times = (
                    left(Syscall::TimerGettime, id),
                    left(Syscall::TimerfdGettime, fd),
                );
                (both, signalled() || readable(fd), times)
            })?;
            let (both, either, (timer_left, fd_left)) = seen;
            let _ = take_signal();
            let _ = call(Syscall::TimerDelete.raw(), a0(id));
            let _ = call(Syscall::Close.raw(), a0(fd));
            if expires && !both {
                return Err("a timer on CLOCK_REALTIME did not follow the step");
            }
            let hour = HOUR - 60 * SEC..=HOUR;
            if !expires && (either || !hour.contains(&timer_left?) || !hour.contains(&fd_left?)) {
                return Err("a step of CLOCK_REALTIME moved a timer that it must not");
            }
        }
        Ok(())
    };
    with_setup(|| with_rtc(true, body))
}
kernel_test_in!("syscall_abi", smoke_abi_relative_timers_ignore_a_set_clock);

/// TFD_TIMER_CANCEL_ON_SET: setting the clock wakes whoever waits for the fd
/// and its next read, or `timerfd_settime`, says ECANCELED, once. The timer
/// itself goes on.
fn smoke_abi_timerfd_cancel_on_set() -> TestResult {
    const CANCEL: u64 = TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET;
    let body = || {
        for clock in [CLOCK_REALTIME, CLOCK_REALTIME_ALARM] {
            let fd = timerfd(clock)?;
            let at = now(CLOCK_REALTIME)? + 10 * HOUR;
            if timerfd_settime(fd, CANCEL, at, 0) != Some(0) || readable(fd) {
                return Err("timerfd_settime(TFD_TIMER_CANCEL_ON_SET) failed");
            }
            with_clock_step(60, || {
                if !readable(fd) || read_ticks(fd) != Err(ECANCELED) {
                    return Err("a set clock did not cancel the timer");
                }
                if readable(fd) || read_ticks(fd) != Err(EAGAIN) {
                    return Err("a cancellation is reported once");
                }
                if left(Syscall::TimerfdGettime, fd)? < 9 * HOUR {
                    return Err("a cancelled timer must go on");
                }
                Ok(())
            })??;
            // The step back cancels it again, and now `timerfd_settime` is the
            // first to hear. The new time holds.
            let at = now(CLOCK_REALTIME)? + 5 * HOUR;
            if timerfd_settime(fd, CANCEL, at, 0) != Some(ECANCELED) {
                return Err("timerfd_settime after the clock was set must be ECANCELED");
            }
            if !(4 * HOUR..=5 * HOUR).contains(&left(Syscall::TimerfdGettime, fd)?) {
                return Err("timerfd_settime did not set the timer along with ECANCELED");
            }
            if timerfd_settime(fd, CANCEL, at, 0) != Some(0) {
                return Err("timerfd_settime reported the cancellation twice");
            }
            // Only an absolute time is cancelled, and only for who asked.
            for flags in [TFD_TIMER_ABSTIME, TFD_TIMER_CANCEL_ON_SET] {
                let value = now(CLOCK_REALTIME)? + 10 * HOUR;
                if timerfd_settime(fd, flags, value, 0) != Some(0)
                    || with_clock_step(60, || readable(fd))?
                    || readable(fd)
                {
                    return Err("a set clock cancelled a timer that did not ask for it");
                }
            }
            let _ = call(Syscall::Close.raw(), a0(fd));
        }
        // Nor does it reach the clocks that nobody can set.
        for clock in [CLOCK_MONOTONIC, CLOCK_BOOTTIME, CLOCK_BOOTTIME_ALARM] {
            let fd = timerfd(clock)?;
            let set = timerfd_settime(fd, CANCEL, now(clock)? + 10 * HOUR, 0);
            let cancelled = with_clock_step(60, || readable(fd))?;
            let _ = call(Syscall::Close.raw(), a0(fd));
            if set != Some(0) || cancelled {
                return Err("a set clock cancelled a timer on another clock");
            }
        }
        Ok(())
    };
    with_setup(|| with_rtc(true, body))
}
kernel_test_in!("syscall_abi", smoke_abi_timerfd_cancel_on_set);

/// The rest of a timerfd: a read shorter than its count is EINVAL whatever the
/// timer does, TFD_IOC_SET_TICKS restores a count, and fdinfo names the clock
/// and the flags it was set with.
fn smoke_abi_timerfd_ticks_and_fdinfo() -> TestResult {
    const CANCEL: u64 = TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET;
    let ioctl = |fd: u64, cmd: u64, arg: u64| call(Syscall::Ioctl.raw(), a2(fd, cmd, arg));
    let body = || {
        let fd = timerfd(CLOCK_REALTIME_ALARM)?;
        let mut short = [0u8; 7];
        let short_read =
            |short: &mut [u8; 7]| call(Syscall::Read.raw(), a2(fd, short.as_mut_ptr() as u64, 7));
        if short_read(&mut short) != Some(EINVAL) || read_ticks(fd) != Err(EAGAIN) {
            return Err("a read of fewer than eight bytes must be EINVAL");
        }
        let (none, five) = ([0u64], [5u64]);
        if ioctl(fd, TFD_IOC_SET_TICKS, 0) != Some(EFAULT)
            || ioctl(fd, TFD_IOC_SET_TICKS, none.as_ptr() as u64) != Some(EINVAL)
            || ioctl(fd, TFD_IOC_SET_TICKS + 1, five.as_ptr() as u64) != Some(ENOTTY)
        {
            return Err("the errors of TFD_IOC_SET_TICKS");
        }
        if ioctl(fd, TFD_IOC_SET_TICKS, five.as_ptr() as u64) != Some(0) || !readable(fd) {
            return Err("TFD_IOC_SET_TICKS did not make the timerfd readable");
        }
        if short_read(&mut short) != Some(EINVAL) || read_ticks(fd) != Ok(5) {
            return Err("the ticks that TFD_IOC_SET_TICKS set");
        }
        let at = now(CLOCK_REALTIME)? + 10 * HOUR;
        if timerfd_settime(fd, CANCEL, at, 30 * SEC) != Some(0) {
            return Err("timerfd_settime failed");
        }
        let cancelled = with_clock_step(60, || ioctl(fd, TFD_IOC_SET_TICKS, five.as_ptr() as u64))?;
        if cancelled != Some(ECANCELED) {
            return Err("TFD_IOC_SET_TICKS after the clock was set must be ECANCELED");
        }
        let file = fd::lookup(FAKE_TASK, fd as u32).ok_or("the timerfd is not open")?;
        let mut info = alloc::string::String::new();
        file.ops.show_fdinfo(&mut info);
        if !info.starts_with("clockid: 8\n")
            || !info.contains("\nsettime flags: 03\n")
            || !info.contains("\nit_interval: (30, 0)\n")
        {
            return Err("the fdinfo of a timerfd");
        }
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    };
    with_setup(|| with_rtc(true, body))
}
kernel_test_in!("syscall_abi", smoke_abi_timerfd_ticks_and_fdinfo);
