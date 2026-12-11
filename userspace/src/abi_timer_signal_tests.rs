// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — a POSIX timer's signal: what it carries,
//! and when it is pending (kernel/time/posix-timers.c, and
//! `posixtimer_send_sigqueue` and `dequeue_signal` in kernel/signal.c).
use crate::abi_test_support::*;
use crate::abi_time_tests::{arm_periodic, let_timers_run, PERIOD_NS};
use crate::handlers::{shared_pending_key, sig_bit, take_signal_at};
use crate::posix_timer::__test_timer_queued as queued;

const SIGUSR1: u32 = 10;
const SIGALRM: u32 = 14;
/// glibc's SIGTIMER, the first realtime signal.
const SIGRTMIN: u32 = 32;
/// One that a program may use.
const SIGRT: u32 = 40;

const SIGEV_SIGNAL: i32 = 0;
const SIGEV_THREAD: i32 = 2;
const SIGEV_THREAD_ID: i32 = 4;

const SI_QUEUE: i32 = -1;
const SI_TIMER: i32 = -2;
const SI_KERNEL: i32 = 0x80;

/// `timer_create` on CLOCK_MONOTONIC.
pub(crate) fn create(signo: u32, notify: i32, tid: u64, value: u64) -> Result<u64, &'static str> {
    let mut event = [0u8; 64];
    event[..8].copy_from_slice(&value.to_le_bytes());
    event[8..12].copy_from_slice(&signo.to_le_bytes());
    event[12..16].copy_from_slice(&notify.to_le_bytes());
    event[16..20].copy_from_slice(&(tid as u32).to_le_bytes());
    create_raw(event.as_ptr() as u64)
}

fn create_raw(sigevent: u64) -> Result<u64, &'static str> {
    let mut id = [0i32; 1];
    match call(
        Syscall::TimerCreate.raw(),
        a2(1, sigevent, id.as_mut_ptr() as u64),
    ) {
        Some(0) => Ok(id[0] as u64),
        _ => Err("timer_create failed"),
    }
}

/// Arm one-shot timer `id` and wait until it has expired.
pub(crate) fn expire(id: u64) -> Result<(), &'static str> {
    let soon = [0u64, 0, 0, 1];
    if call(
        Syscall::TimerSettime.raw(),
        a3(id, 0, soon.as_ptr() as u64, 0),
    ) != Some(0)
    {
        return Err("timer_settime failed");
    }
    let task = crate::handlers::current_task_id();
    if !let_timers_run(500_000_000, || !queued(task, Some(id as u32))) {
        return Err("a timer did not expire");
    }
    Ok(())
}

fn delete(id: u64) -> Result<(), &'static str> {
    match call(Syscall::TimerDelete.raw(), a0(id)) {
        Some(0) => Ok(()),
        _ => Err("timer_delete failed"),
    }
}

fn pending(signum: u32) -> bool {
    crate::signal_pending_of(FAKE_TASK) & sig_bit(signum) != 0
}

/// `sigtimedwait` without waiting: the siginfo of the signal it took.
pub(crate) fn take(signum: u32) -> Option<[u8; 128]> {
    let set = 1u64 << (signum - 1);
    let zero = [0u64; 2];
    let mut info = [0u8; 128];
    let taken = call(
        Syscall::RtSigtimedwait.raw(),
        a3(
            &set as *const u64 as u64,
            info.as_mut_ptr() as u64,
            zero.as_ptr() as u64,
            8,
        ),
    );
    (taken == Some(i64::from(signum))).then_some(info)
}

pub(crate) fn int(bytes: &[u8], at: usize) -> i32 {
    i32::from_ne_bytes(bytes[at..at + 4].try_into().unwrap())
}

pub(crate) fn long(bytes: &[u8], at: usize) -> u64 {
    u64::from_ne_bytes(bytes[at..at + 8].try_into().unwrap())
}

/// `(si_code, si_value)` of the signal taken next.
fn take_value(signum: u32) -> Option<(i32, u64)> {
    take(signum).map(|info| (int(&info, 8), long(&info, 24)))
}

fn queue_value(signum: u32, value: u64) -> Result<(), &'static str> {
    let shared = shared_pending_key(FAKE_TASK);
    crate::handlers::__test_queue_signal(shared, signum, SI_QUEUE, value, 1)
        .map(|_| ())
        .ok_or("cannot queue a signal")
}

/// A `siginfo_t` says it is timer `id`'s, with `value` and the overrun that
/// `timer_getoverrun` gives.
fn check_siginfo(info: &[u8; 128], id: u64, value: u64) -> Result<i32, &'static str> {
    if int(info, 0) != SIGUSR1 as i32 || int(info, 8) != SI_TIMER {
        return Err("the siginfo is not a timer's");
    }
    if int(info, 16) as u64 != id {
        return Err("si_timerid is not the timer's id");
    }
    if long(info, 24) != value {
        return Err("si_value is not sigev_value");
    }
    let overrun = int(info, 20);
    if call(Syscall::TimerGetoverrun.raw(), a0(id)) != Some(i64::from(overrun)) {
        return Err("si_overrun is not what timer_getoverrun reports");
    }
    Ok(overrun)
}

/// Let the signal stay pending over some periods, for an overrun.
fn wait_for_overrun() -> Result<(), &'static str> {
    if !let_timers_run(500_000_000, || pending(SIGUSR1)) {
        return Err("the timer never raised its signal");
    }
    let_timers_run(4 * PERIOD_NS, || false);
    Ok(())
}

/// Takes the frame that delivery would build.
struct Frame {
    args: SyscallArgs,
    siginfo: Option<[u8; 128]>,
}

impl Frame {
    fn new() -> Self {
        Self {
            args: SyscallArgs::default(),
            siginfo: None,
        }
    }
}

impl crate::TrapContext for Frame {
    fn args(&self) -> &SyscallArgs {
        &self.args
    }
    fn set_return(&mut self, _: crate::SyscallReturn) {}
    fn user_rsp(&self) -> u64 {
        0
    }
    fn rip(&self) -> u64 {
        0
    }
    fn set_rip(&mut self, _: u64) {}
    fn redirect_to_kernel(&mut self, _: u64, _: u64) -> bool {
        false
    }
    fn returning_to_user(&self) -> bool {
        true
    }
    fn deliver_signal(&mut self, params: &crate::SigDeliveryParams) -> bool {
        self.siginfo = Some(params.siginfo_bytes());
        true
    }
}

/// Every way of taking a timer's signal gives its siginfo, overrun included.
/// NARF used to raise only the bit, so that a handler found SI_USER and a NULL
/// `si_value`, which glibc's timer thread and others dereference.
fn smoke_abi_timer_signal_carries_siginfo() -> TestResult {
    const VALUE: u64 = 0x1122_3344_5566_7788;
    with_setup(|| {
        // So that the timer's id is not 0.
        create(SIGALRM, SIGEV_SIGNAL, 0, 0)?;
        let id = create(SIGUSR1, SIGEV_SIGNAL, 0, VALUE)?;
        arm_periodic(id)?;

        wait_for_overrun()?;
        let info = take(SIGUSR1).ok_or("sigtimedwait did not take the signal")?;
        if check_siginfo(&info, id, VALUE)? < 3 {
            return Err("si_overrun does not count the periods the signal was pending");
        }

        wait_for_overrun()?;
        let mask = 1u64 << (SIGUSR1 - 1);
        let fd = call(
            Syscall::Signalfd.raw(),
            a3(u64::MAX, &mask as *const u64 as u64, 8, 0),
        )
        .filter(|&fd| fd >= 0)
        .ok_or("signalfd failed")? as u64;
        let mut ssi = [0u8; 128];
        if call(Syscall::Read.raw(), a2(fd, ssi.as_mut_ptr() as u64, 128)) != Some(128) {
            return Err("the signalfd did not take the signal");
        }
        if int(&ssi, 0) != SIGUSR1 as i32 || int(&ssi, 8) != SI_TIMER {
            return Err("the signalfd record is not a timer's");
        }
        if int(&ssi, 24) as u64 != id || int(&ssi, 44) != VALUE as i32 || long(&ssi, 48) != VALUE {
            return Err("ssi_tid, ssi_int or ssi_ptr is wrong");
        }
        let overrun = int(&ssi, 32);
        if overrun < 3 || call(Syscall::TimerGetoverrun.raw(), a0(id)) != Some(i64::from(overrun)) {
            return Err("ssi_overrun is wrong");
        }

        if call(Syscall::Sigaction.raw(), a1(u64::from(SIGUSR1), 0x40_0000)) != Some(0) {
            return Err("cannot install a handler");
        }
        wait_for_overrun()?;
        let mut frame = Frame::new();
        crate::default_signal_delivery(&mut frame, crate::handlers::SYSCALL_NUM_NONE);
        let info = frame.siginfo.ok_or("the handler was not entered")?;
        if check_siginfo(&info, id, VALUE)? < 3 {
            return Err("the handler's si_overrun is wrong");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_timer_signal_carries_siginfo);

/// A tracer sees the siginfo in PTRACE_GETSIGINFO, and the tracee still gets it
/// when the tracer lets the signal through.
fn smoke_abi_timer_signal_survives_ptrace_stop() -> TestResult {
    const VALUE: u64 = 0xabcd;
    struct Detach;
    impl Drop for Detach {
        fn drop(&mut self) {
            crate::ptrace::__test_set_tracer(FAKE_TASK, None);
            if let Some(state) = crate::ptrace::PTRACE_STATE.lock().as_mut() {
                state.stopped.remove(&FAKE_TASK);
                state.stop_signal.remove(&FAKE_TASK);
                state.stop_payload.remove(&FAKE_TASK);
                state.last_siginfo.remove(&FAKE_TASK);
            }
        }
    }
    with_setup(|| {
        create(SIGALRM, SIGEV_SIGNAL, 0, 0)?;
        let id = create(SIGUSR1, SIGEV_SIGNAL, 0, VALUE)?;
        arm_periodic(id)?;
        wait_for_overrun()?;
        crate::ptrace::__test_set_tracer(FAKE_TASK, Some(FAKE_TASK + 1));
        let _detach = Detach;
        if !crate::ptrace::ptrace_intercept_signal(&mut Frame::new(), SIGUSR1) {
            return Err("the signal did not stop the tracee");
        }
        let (seen, payload) = {
            let state = crate::ptrace::PTRACE_STATE.lock();
            let state = state.as_ref().ok_or("no ptrace state")?;
            (
                state.last_siginfo.get(&FAKE_TASK).copied(),
                state.stop_payload.get(&FAKE_TASK).copied(),
            )
        };
        let seen = seen.ok_or("the stop has no siginfo")?;
        if check_siginfo(&seen, id, VALUE)? < 3 {
            return Err("the tracer does not see the overrun");
        }
        // The timer runs again. Stop it so that the signal is the tracer's.
        delete(id)?;
        let payload = payload.ok_or("the stop did not keep the siginfo")?;
        crate::handlers::hand_back_signal(FAKE_TASK, SIGUSR1, payload);
        if take(SIGUSR1) != Some(seen) {
            return Err("the tracee did not get the siginfo that its tracer saw");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_timer_signal_survives_ptrace_stop);

/// Without a sigevent the signal is SIGALRM and its value the timer's id.
fn smoke_abi_timer_signal_null_sigevent_value_is_the_id() -> TestResult {
    with_setup(|| {
        create_raw(0)?;
        let id = create_raw(0)?;
        expire(id)?;
        if id == 0 || take_value(SIGALRM) != Some((SI_TIMER, id)) {
            return Err("a timer without a sigevent did not send its id");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_timer_signal_null_sigevent_value_is_the_id
);

/// Each timer has its own place in the queue, for a standard signal too, and in
/// order with what senders queue.
fn smoke_abi_timer_signals_queue_one_per_timer() -> TestResult {
    with_setup(|| {
        for signum in [SIGUSR1, SIGRT] {
            let first = create(signum, SIGEV_SIGNAL, 0, 1)?;
            let second = create(signum, SIGEV_SIGNAL, 0, 2)?;
            expire(second)?;
            expire(first)?;
            if take_value(signum) != Some((SI_TIMER, 2)) {
                return Err("the timer that expired first was not delivered first");
            }
            if !pending(signum) {
                return Err("taking one timer's signal dropped the other's");
            }
            if take_value(signum) != Some((SI_TIMER, 1)) {
                return Err("two timers with one signal did not give two deliveries");
            }
            if pending(signum) || take(signum).is_some() {
                return Err("a signal stayed pending that nobody sent");
            }
        }

        let timer = create(SIGRT, SIGEV_SIGNAL, 0, 2)?;
        queue_value(SIGRT, 1)?;
        expire(timer)?;
        queue_value(SIGRT, 3)?;
        for want in [(SI_QUEUE, 1), (SI_TIMER, 2), (SI_QUEUE, 3)] {
            if take_value(SIGRT) != Some(want) {
                return Err("a timer's signal is out of order with queued ones");
            }
        }
        if pending(SIGRT) {
            return Err("the signal stayed pending after the last instance");
        }

        // One from an interval timer, which has no queue entry, goes before the
        // POSIX timer's.
        let timer = create(SIGUSR1, SIGEV_SIGNAL, 0, 4)?;
        if !crate::handlers::raise_group_signal_irq(FAKE_TASK, SIGUSR1) {
            return Err("cannot raise SIGUSR1");
        }
        expire(timer)?;
        if take_value(SIGUSR1) != Some((SI_KERNEL, 0)) || take_value(SIGUSR1) != Some((SI_TIMER, 4))
        {
            return Err("a bare signal and a timer's were not both delivered, in order");
        }
        if pending(SIGUSR1) {
            return Err("SIGUSR1 stayed pending");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_timer_signals_queue_one_per_timer);

/// `timer_settime` and `timer_delete` take the timer's own pending signal back
/// and nobody else's.
fn smoke_abi_timer_settime_and_delete_drop_the_signal() -> TestResult {
    with_setup(|| {
        let disarm = |id: u64| {
            let zero = [0u64; 4];
            call(
                Syscall::TimerSettime.raw(),
                a3(id, 0, zero.as_ptr() as u64, 0),
            ) == Some(0)
        };
        let timer = create(SIGUSR1, SIGEV_SIGNAL, 0, 1)?;
        expire(timer)?;
        if !pending(SIGUSR1) || !disarm(timer) || pending(SIGUSR1) {
            return Err("timer_settime left the old value's signal pending");
        }
        expire(timer)?;
        if take_value(SIGUSR1) != Some((SI_TIMER, 1)) {
            return Err("the timer does not signal after timer_settime dropped one");
        }
        expire(timer)?;
        delete(timer)?;
        if pending(SIGUSR1) {
            return Err("timer_delete left the timer's signal pending");
        }

        let first = create(SIGUSR1, SIGEV_SIGNAL, 0, 1)?;
        let second = create(SIGUSR1, SIGEV_SIGNAL, 0, 2)?;
        expire(first)?;
        expire(second)?;
        delete(first)?;
        if take_value(SIGUSR1) != Some((SI_TIMER, 2)) || pending(SIGUSR1) {
            return Err("deleting one timer took another's signal with it");
        }

        queue_value(SIGUSR1, 7)?;
        expire(second)?;
        delete(second)?;
        if take_value(SIGUSR1) != Some((SI_QUEUE, 7)) || pending(SIGUSR1) {
            return Err("timer_delete took a signal that a process had queued");
        }

        let timer = create(SIGUSR1, SIGEV_SIGNAL, 0, 1)?;
        if !crate::handlers::raise_group_signal_irq(FAKE_TASK, SIGUSR1) {
            return Err("cannot raise SIGUSR1");
        }
        expire(timer)?;
        delete(timer)?;
        if take_value(SIGUSR1) != Some((SI_KERNEL, 0)) || pending(SIGUSR1) {
            return Err("timer_delete took a signal sent without siginfo");
        }

        // An ITIMER_REAL's SIGALRM coalesces with the pending one. It must not
        // wait forever for somebody to take that after it is gone.
        let timer = create(SIGALRM, SIGEV_SIGNAL, 0, 1)?;
        expire(timer)?;
        let period = [0u64, PERIOD_NS / 1000, 0, PERIOD_NS / 1000];
        if call(Syscall::Setitimer.raw(), a2(0, period.as_ptr() as u64, 0)) != Some(0) {
            return Err("setitimer failed");
        }
        if !let_timers_run(500_000_000, || !queued(FAKE_TASK, None)) {
            return Err("ITIMER_REAL did not expire");
        }
        delete(timer)?;
        for _ in 0..2 {
            if !let_timers_run(500_000_000, || pending(SIGALRM)) {
                return Err("ITIMER_REAL stopped when a POSIX timer was deleted");
            }
            if take(SIGALRM).is_none() {
                return Err("ITIMER_REAL's SIGALRM could not be taken");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_timer_settime_and_delete_drop_the_signal
);

/// What glibc's `timer_create(SIGEV_THREAD)` asks for: its SIGTIMER to its
/// helper thread. And a bare SIGEV_THREAD, for which the kernel signals the
/// process; NARF used to accept it and never signal.
fn smoke_abi_timer_signal_thread_forms() -> TestResult {
    with_setup(|| {
        let tid = call(Syscall::Gettid.raw(), a0(0))
            .filter(|&tid| tid > 0)
            .ok_or("gettid failed")? as u64;
        let own = create(SIGRTMIN, SIGEV_SIGNAL | SIGEV_THREAD_ID, tid, 0x5a5a)?;
        expire(own)?;
        let shared = shared_pending_key(FAKE_TASK);
        if take_signal_at(shared, sig_bit(SIGRTMIN), None).is_some() {
            return Err("a SIGEV_THREAD_ID timer signalled the process");
        }
        if take_value(SIGRTMIN) != Some((SI_TIMER, 0x5a5a)) {
            return Err("a SIGEV_THREAD_ID timer did not signal its thread");
        }

        let thread = create(SIGUSR1, SIGEV_THREAD, 0, 0xa5a5)?;
        expire(thread)?;
        if take_value(SIGUSR1) != Some((SI_TIMER, 0xa5a5)) {
            return Err("a raw SIGEV_THREAD timer did not signal the process");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_timer_signal_thread_forms);

/// A signalfd that waits for a timer's signal is woken by the expiry. It runs
/// in the timer interrupt, whose raise used to skip signalfds, so that an
/// `epoll_wait` slept on.
fn smoke_abi_timer_signal_wakes_signalfd() -> TestResult {
    use core::sync::atomic::{AtomicU32, Ordering};
    struct Count(AtomicU32);
    impl alloc::task::Wake for Count {
        fn wake(self: alloc::sync::Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    with_setup(|| {
        let tid = call(Syscall::Gettid.raw(), a0(0))
            .filter(|&tid| tid > 0)
            .ok_or("gettid failed")? as u64;
        let mask = 1u64 << (SIGUSR1 - 1);
        let fd = call(
            Syscall::Signalfd.raw(),
            a3(u64::MAX, &mask as *const u64 as u64, 8, 0),
        )
        .filter(|&fd| fd >= 0)
        .ok_or("signalfd failed")? as u32;
        let file = fd::with_table(FAKE_TASK, |table| table.get(fd).map(|e| e.ops.clone()))
            .flatten()
            .ok_or("no signalfd")?;
        let wakes = alloc::sync::Arc::new(Count(AtomicU32::new(0)));
        let waker = core::task::Waker::from(wakes.clone());
        for notify in [SIGEV_SIGNAL, SIGEV_SIGNAL | SIGEV_THREAD_ID] {
            let timer = create(SIGUSR1, notify, tid, 3)?;
            let ready = file
                .arm_readiness_persistent(0xfeed, narf_filesystem::POLL_IN, &waker)
                .ok_or("a signalfd has no readiness cell")?;
            if ready & narf_filesystem::POLL_IN != 0 {
                return Err("the signalfd is readable before the timer expired");
            }
            let before = wakes.0.load(Ordering::Relaxed);
            expire(timer)?;
            let woken = wakes.0.load(Ordering::Relaxed) != before;
            file.disarm_readiness(0xfeed);
            if !woken {
                return Err("the expiry did not wake the signalfd's waiter");
            }
            if file.poll_readiness() & narf_filesystem::POLL_IN == 0 {
                return Err("the signalfd is not readable after the expiry");
            }
            let mut ssi = [0u8; 128];
            let read = a2(u64::from(fd), ssi.as_mut_ptr() as u64, 128);
            if call(Syscall::Read.raw(), read) != Some(128) || long(&ssi, 48) != 3 {
                return Err("the signalfd did not give the timer's signal");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_timer_signal_wakes_signalfd);
