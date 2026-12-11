// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance: PTRACE_SEIZE, PTRACE_INTERRUPT and
//! PTRACE_LISTEN, and the group stops of a traced thread, as in Linux v7.1-rc5
//! `kernel/ptrace.c` (`ptrace_attach`, `ptrace_request`) and `kernel/signal.c`
//! (`do_signal_stop`, `do_jobctl_trap`, `ptrace_stop`, `prepare_signal`).
//!
//! The tracee is the first process of [`with_groups`], whose second thread is
//! traced unless a test says otherwise. The harness task is the tracer and the
//! parent of that process. Nothing here has a stack to sleep on, so a thread
//! that traps or stops stays so, for the test to look at.

use crate::abi_test_support::*;
use crate::abi_tid_lookup_tests::{
    with_groups, GROUP_PID, LEADER_TASK, OTHER_PID, OTHER_TASK, SIB_TASK, SIB_TID,
};
use crate::handlers::{sig_bit, signal_pending_of, task_fatal_signal_pending, SYSCALL_NUM_NONE};
use crate::jobctl;
use crate::ptrace::{
    PTRACE_ATTACH, PTRACE_GETEVENTMSG, PTRACE_GETSIGINFO, PTRACE_GETSIGMASK,
    PTRACE_GET_SYSCALL_INFO, PTRACE_INTERRUPT, PTRACE_LISTEN, PTRACE_O_EXITKILL,
    PTRACE_O_TRACESYSGOOD, PTRACE_PEEKSIGINFO, PTRACE_PEEKSIGINFO_SHARED, PTRACE_SEIZE,
    PTRACE_SETSIGINFO, PTRACE_SETSIGMASK, PTRACE_SYSCALL,
};

const SIGKILL: u32 = 9;
const SIGUSR1: u32 = 10;
const SIGTRAP: u32 = 5;
const SIGCONT: u32 = 18;
const SIGSTOP: u32 = 19;
const PTRACE_EVENT_STOP: u32 = 128;
const WNOHANG: u64 = 1;
const WUNTRACED: u64 = 2;
const WCONTINUED: u64 = 8;
const WNOWAIT: u64 = 0x0100_0000;
const WALL: u64 = 0x4000_0000;
const P_PID: u64 = 1;
const CLD_TRAPPED: i32 = 4;

/// A return to user mode, which takes the signals and traps of the thread that
/// [`set_task`] made the running one; or a system call of it, with `ret` its
/// result.
#[derive(Default)]
struct Frame {
    args: SyscallArgs,
    ret: Option<SyscallReturn>,
}

impl TrapContext for Frame {
    fn args(&self) -> &SyscallArgs {
        &self.args
    }
    fn set_return(&mut self, ret: SyscallReturn) {
        self.ret = Some(ret);
    }
    fn pending_return(&self) -> Option<SyscallReturn> {
        self.ret
    }
    fn user_rsp(&self) -> u64 {
        0
    }
    fn rip(&self) -> u64 {
        0
    }
    fn set_rip(&mut self, _rip: u64) {}
    fn redirect_to_kernel(&mut self, _rip: u64, _rsp: u64) -> bool {
        false
    }
    fn returning_to_user(&self) -> bool {
        true
    }
}

/// `task` returns to user mode. True if it did something there.
fn run(task: u64) -> bool {
    set_task(task);
    let mut frame = Frame::default();
    let acted = crate::default_signal_delivery(&mut frame, SYSCALL_NUM_NONE);
    set_task(FAKE_TASK);
    acted
}

fn ptrace(request: u64, pid: u64, addr: u64, data: u64) -> Option<i64> {
    call(Syscall::Ptrace.raw(), a3(request, pid, addr, data))
}

fn kill(pid: u64, signum: u32) -> bool {
    call(Syscall::Kill.raw(), a1(pid, u64::from(signum))) == Some(0)
}

/// wait4 without blocking: the pid it found, and the status.
fn wait(pid: u64, options: u64) -> (Option<i64>, i32) {
    let mut status = 0i32;
    let found = call(
        Syscall::Wait4.raw(),
        a3(pid, &mut status as *mut i32 as u64, options | WNOHANG, 0),
    );
    (found, status)
}

/// The wait status of a stop by `code`.
const fn stopped(code: u32) -> i32 {
    ((code as i32) << 8) | 0x7f
}

fn word(info: &[u8], at: usize) -> i32 {
    i32::from_ne_bytes([info[at], info[at + 1], info[at + 2], info[at + 3]])
}

fn siginfo(pid: u64) -> Result<[u8; 128], &'static str> {
    let mut info = [0u8; 128];
    if ptrace(PTRACE_GETSIGINFO, pid, 0, info.as_mut_ptr() as u64) != Some(0) {
        return Err("PTRACE_GETSIGINFO failed in a trap");
    }
    Ok(info)
}

/// [`with_groups`] with an empty ptrace registry, which it leaves empty.
fn with_tracee(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    with_groups(|| {
        crate::ptrace::ptrace_init();
        crate::handlers::__test_parent_of_set(GROUP_PID, FAKE_TASK);
        set_task(FAKE_TASK);
        let result = body();
        set_task(FAKE_TASK);
        crate::ptrace::ptrace_init();
        for task in [LEADER_TASK, SIB_TASK, OTHER_TASK] {
            jobctl::__test_reset(task);
        }
        result
    })
}

/// `ptrace_attach` for PTRACE_SEIZE: `addr` is 0 and `data` has only option
/// bits, or it is EIO. The thread goes on running: no SIGSTOP, no trap. Only
/// that thread is traced.
fn smoke_abi_ptrace_seize_checks_its_arguments() -> TestResult {
    with_tracee(|| {
        if ptrace(PTRACE_SEIZE, SIB_TID, 1, 0) != Some(EIO) {
            return Err("PTRACE_SEIZE with addr != 0 is not EIO");
        }
        if ptrace(PTRACE_SEIZE, SIB_TID, 0, 1 << 30) != Some(EIO) {
            return Err("PTRACE_SEIZE with an unknown option is not EIO");
        }
        if crate::ptrace::is_task_traced(SIB_TID) {
            return Err("a refused PTRACE_SEIZE attached");
        }
        if ptrace(PTRACE_SEIZE, SIB_TID, 0, PTRACE_O_TRACESYSGOOD) != Some(0) {
            return Err("PTRACE_SEIZE of a thread failed");
        }
        let flags = jobctl::flags(SIB_TASK);
        if flags & (jobctl::PTRACED | jobctl::SEIZED) != jobctl::PTRACED | jobctl::SEIZED {
            return Err("PTRACE_SEIZE did not mark the thread seized");
        }
        if flags & (jobctl::TRACED | jobctl::PENDING_MASK) != 0
            || signal_pending_of(SIB_TASK) & sig_bit(SIGSTOP) != 0
        {
            return Err("PTRACE_SEIZE stopped the tracee");
        }
        if crate::ptrace::is_traced(LEADER_TASK) {
            return Err("PTRACE_SEIZE of a thread traced its leader");
        }
        if ptrace(PTRACE_SEIZE, SIB_TID, 0, 0) != Some(EPERM) {
            return Err("a second PTRACE_SEIZE of a traced thread is not EPERM");
        }
        // `ptrace_check_attach`: a running tracee takes no request but
        // PTRACE_KILL and PTRACE_INTERRUPT.
        let mut message = 0u64;
        if ptrace(
            PTRACE_GETEVENTMSG,
            SIB_TID,
            0,
            &mut message as *mut u64 as u64,
        ) != Some(ESRCH)
        {
            return Err("a request to a running tracee is not ESRCH");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ptrace_seize_checks_its_arguments);

/// PTRACE_INTERRUPT: the running tracee traps on its way back to user mode,
/// with PTRACE_EVENT_STOP and SIGTRAP as its process is not stopped. waitid
/// says CLD_TRAPPED with the whole code. Another INTERRUPT in the trap does not
/// disturb it, and leaves one more trap to come.
fn smoke_abi_ptrace_interrupt_traps_with_event_stop() -> TestResult {
    with_tracee(|| {
        if ptrace(PTRACE_SEIZE, SIB_TID, 0, 0) != Some(0) {
            return Err("PTRACE_SEIZE failed");
        }
        if ptrace(PTRACE_INTERRUPT, SIB_TID, 0, 0) != Some(0) {
            return Err("PTRACE_INTERRUPT of a running tracee failed");
        }
        if jobctl::flags(SIB_TASK) & jobctl::TRAP_STOP == 0 {
            return Err("PTRACE_INTERRUPT left no trap pending");
        }
        if !run(SIB_TASK) || !crate::ptrace::is_task_ptrace_stopped(SIB_TASK) {
            return Err("the interrupted tracee did not trap");
        }
        let code = SIGTRAP | (PTRACE_EVENT_STOP << 8);
        let mut info = [0u8; 128];
        if call(
            Syscall::Waitid.raw(),
            a3(
                P_PID,
                SIB_TID,
                info.as_mut_ptr() as u64,
                WUNTRACED | WNOHANG | WNOWAIT | WALL,
            ),
        ) != Some(0)
            || word(&info, 8) != CLD_TRAPPED
            || word(&info, 16) != SIB_TID as i32
            || word(&info, 24) != code as i32
        {
            return Err("waitid did not report the trap as CLD_TRAPPED with its code");
        }
        if wait(SIB_TID, WALL) != (Some(SIB_TID as i64), stopped(code)) {
            return Err("wait4 did not report PTRACE_EVENT_STOP with SIGTRAP");
        }
        if wait(SIB_TID, WALL).0 != Some(0) {
            return Err("a trap was reported twice");
        }
        let info = siginfo(SIB_TID)?;
        if word(&info, 0) != SIGTRAP as i32 || word(&info, 8) != code as i32 {
            return Err("the siginfo of PTRACE_EVENT_STOP is wrong");
        }
        if ptrace(PTRACE_INTERRUPT, SIB_TID, 0, 0) != Some(0)
            || !crate::ptrace::is_task_ptrace_stopped(SIB_TASK)
            || jobctl::flags(SIB_TASK) & jobctl::TRAP_STOP == 0
        {
            return Err("PTRACE_INTERRUPT in a trap did not leave one more");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ptrace_interrupt_traps_with_event_stop
);

/// A group stop of a process with a seized thread: the thread traps with
/// PTRACE_EVENT_STOP and the stop signal, and is the last to stop, which the
/// parent sees in its wait. PTRACE_LISTEN lets the trap be, and SIGCONT ends
/// it with a new trap, now with SIGTRAP; the parent sees the continue.
fn smoke_abi_ptrace_group_stop_listen_and_continue() -> TestResult {
    with_tracee(|| {
        if ptrace(PTRACE_SEIZE, SIB_TID, 0, 0) != Some(0) {
            return Err("PTRACE_SEIZE failed");
        }
        if !kill(GROUP_PID, SIGSTOP) {
            return Err("kill(SIGSTOP) failed");
        }
        // The leader takes it and stops; the traced thread is to trap.
        if !run(LEADER_TASK) || jobctl::flags(LEADER_TASK) & jobctl::STOPPED == 0 {
            return Err("the leader did not stop");
        }
        let flags = jobctl::flags(SIB_TASK);
        if flags & jobctl::STOP_PENDING == 0 || flags & jobctl::TRAP_NOTIFY == 0 {
            return Err("the seized thread was not told of the stop");
        }
        if !run(SIB_TASK) || !crate::ptrace::is_task_ptrace_stopped(SIB_TASK) {
            return Err("the seized thread did not trap for the group stop");
        }
        let code = SIGSTOP | (PTRACE_EVENT_STOP << 8);
        if wait(SIB_TID, WALL) != (Some(SIB_TID as i64), stopped(code)) {
            return Err("the group-stop trap is not PTRACE_EVENT_STOP with SIGSTOP");
        }
        let info = siginfo(SIB_TID)?;
        if word(&info, 0) != SIGSTOP as i32 || word(&info, 8) != code as i32 {
            return Err("the siginfo of the group-stop trap is wrong");
        }
        if wait(GROUP_PID, WUNTRACED) != (Some(GROUP_PID as i64), stopped(SIGSTOP)) {
            return Err("the parent does not see its stopped process");
        }
        if ptrace(PTRACE_LISTEN, SIB_TID, 0, 0) != Some(0) {
            return Err("PTRACE_LISTEN in PTRACE_EVENT_STOP failed");
        }
        if !crate::ptrace::is_task_ptrace_stopped(SIB_TASK) {
            return Err("PTRACE_LISTEN resumed the tracee");
        }
        // Not in a trap that the tracer can look at.
        let mut unread = [0u8; 128];
        if ptrace(PTRACE_GETSIGINFO, SIB_TID, 0, unread.as_mut_ptr() as u64) != Some(ESRCH)
            || wait(SIB_TID, WALL).0 != Some(0)
        {
            return Err("a listening tracee is still in its trap for the tracer");
        }
        if !kill(GROUP_PID, SIGCONT) {
            return Err("kill(SIGCONT) failed");
        }
        let flags = jobctl::flags(SIB_TASK);
        if flags & jobctl::TRACED != 0 || flags & jobctl::TRAP_NOTIFY == 0 {
            return Err("SIGCONT did not end the listening trap");
        }
        if jobctl::flags(LEADER_TASK) & jobctl::STOPPED != 0 {
            return Err("SIGCONT did not continue the leader");
        }
        if !run(SIB_TASK) || !crate::ptrace::is_task_ptrace_stopped(SIB_TASK) {
            return Err("the seized thread did not trap again after SIGCONT");
        }
        let code = SIGTRAP | (PTRACE_EVENT_STOP << 8);
        if wait(SIB_TID, WALL) != (Some(SIB_TID as i64), stopped(code)) {
            return Err("the trap after SIGCONT is not PTRACE_EVENT_STOP with SIGTRAP");
        }
        if wait(GROUP_PID, WCONTINUED) != (Some(GROUP_PID as i64), 0xffff) {
            return Err("the parent does not see its continued process");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ptrace_group_stop_listen_and_continue
);

/// PTRACE_ATTACH keeps its ways: it sends SIGSTOP, which stops the thread for
/// its tracer as a signal, and a group stop traps with the bare stop signal
/// and no siginfo. INTERRUPT and LISTEN are not for it.
fn smoke_abi_ptrace_attach_reports_group_stop_the_old_way() -> TestResult {
    with_tracee(|| {
        if ptrace(PTRACE_ATTACH, SIB_TID, 0, 0) != Some(0) {
            return Err("PTRACE_ATTACH failed");
        }
        if signal_pending_of(SIB_TASK) & sig_bit(SIGSTOP) == 0 {
            return Err("PTRACE_ATTACH sent no SIGSTOP");
        }
        if !run(SIB_TASK) || !crate::ptrace::is_task_ptrace_stopped(SIB_TASK) {
            return Err("the SIGSTOP of PTRACE_ATTACH did not stop the thread");
        }
        if wait(SIB_TID, WALL) != (Some(SIB_TID as i64), stopped(SIGSTOP)) {
            return Err("the stop of PTRACE_ATTACH is not a SIGSTOP");
        }
        if word(&siginfo(SIB_TID)?, 0) != SIGSTOP as i32 {
            return Err("the signal-delivery stop has another signal");
        }
        if ptrace(PTRACE_INTERRUPT, SIB_TID, 0, 0) != Some(EIO)
            || ptrace(PTRACE_LISTEN, SIB_TID, 0, 0) != Some(EIO)
        {
            return Err("PTRACE_INTERRUPT or PTRACE_LISTEN took a PTRACE_ATTACH tracee");
        }
        // The tracer cancels the signal; a group stop comes from elsewhere.
        crate::ptrace::__test_set_tracee_stopped(SIB_TASK, false);
        if !kill(GROUP_PID, SIGSTOP) || !run(LEADER_TASK) {
            return Err("the leader did not stop");
        }
        if !run(SIB_TASK) || !crate::ptrace::is_task_ptrace_stopped(SIB_TASK) {
            return Err("the traced thread did not trap for the group stop");
        }
        if wait(SIB_TID, WALL) != (Some(SIB_TID as i64), stopped(SIGSTOP)) {
            return Err("the group-stop trap is not a bare SIGSTOP");
        }
        let mut info = [0u8; 128];
        if ptrace(PTRACE_GETSIGINFO, SIB_TID, 0, info.as_mut_ptr() as u64) != Some(EINVAL) {
            return Err("a group-stop trap of PTRACE_ATTACH has a siginfo");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ptrace_attach_reports_group_stop_the_old_way
);

/// `__ptrace_detach` when the tracer exits: a tracee seized with
/// PTRACE_O_EXITKILL gets SIGKILL, another one runs on untraced.
fn smoke_abi_ptrace_exitkill_kills_only_its_tracees() -> TestResult {
    with_tracee(|| {
        if ptrace(PTRACE_SEIZE, SIB_TID, 0, PTRACE_O_EXITKILL) != Some(0)
            || ptrace(PTRACE_SEIZE, OTHER_PID, 0, 0) != Some(0)
        {
            return Err("PTRACE_SEIZE failed");
        }
        crate::ptrace::exit_ptrace(FAKE_TASK);
        if crate::ptrace::is_task_traced(SIB_TID) || crate::ptrace::is_task_traced(OTHER_PID) {
            return Err("the tracees are still traced after their tracer exited");
        }
        if !task_fatal_signal_pending(SIB_TASK) {
            return Err("PTRACE_O_EXITKILL did not kill the tracee");
        }
        if task_fatal_signal_pending(OTHER_TASK)
            || signal_pending_of(OTHER_TASK) & sig_bit(SIGKILL) != 0
        {
            return Err("a tracee without PTRACE_O_EXITKILL was killed");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ptrace_exitkill_kills_only_its_tracees
);

/// SIGKILL ends a trap and a stop (`signal_wake_up(t, true)`), and nothing
/// waits for them any more.
fn smoke_abi_ptrace_sigkill_ends_trap_and_stop() -> TestResult {
    with_tracee(|| {
        if ptrace(PTRACE_SEIZE, SIB_TID, 0, 0) != Some(0)
            || ptrace(PTRACE_INTERRUPT, SIB_TID, 0, 0) != Some(0)
            || !run(SIB_TASK)
            || !crate::ptrace::is_task_ptrace_stopped(SIB_TASK)
        {
            return Err("the seized thread did not trap");
        }
        jobctl::__test_update(LEADER_TASK, 0, jobctl::STOPPED);
        if !kill(GROUP_PID, SIGKILL) {
            return Err("kill(SIGKILL) failed");
        }
        if jobctl::flags(SIB_TASK) & jobctl::TRACED != 0
            || jobctl::flags(LEADER_TASK) & jobctl::STOPPED != 0
        {
            return Err("SIGKILL left a thread in its trap or stop");
        }
        if !task_fatal_signal_pending(SIB_TASK) || !task_fatal_signal_pending(LEADER_TASK) {
            return Err("SIGKILL is not pending for every thread");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ptrace_sigkill_ends_trap_and_stop);

/// `task_join_group_stop`: a thread that a stopping process creates stops with
/// the others and is counted; one created in a stopped process stops without
/// being counted; and nothing happens otherwise.
fn smoke_abi_ptrace_new_thread_joins_group_stop() -> TestResult {
    with_tracee(|| {
        let stopping = jobctl::GroupStop {
            count: 1,
            code: SIGSTOP,
            ..jobctl::GroupStop::default()
        };
        jobctl::__test_set_group(LEADER_TASK, stopping);
        jobctl::__test_update(LEADER_TASK, 0, SIGSTOP | jobctl::STOP_PENDING);
        jobctl::join(LEADER_TASK, SIB_TASK);
        let flags = jobctl::flags(SIB_TASK);
        if flags & jobctl::STOP_SIGMASK != SIGSTOP
            || flags & (jobctl::STOP_PENDING | jobctl::STOP_CONSUME)
                != jobctl::STOP_PENDING | jobctl::STOP_CONSUME
            || jobctl::group_stop(LEADER_TASK).count != 2
        {
            return Err("a new thread did not join the stop of its process");
        }
        jobctl::__test_reset(SIB_TASK);
        let stopped = jobctl::GroupStop {
            stopped: true,
            code: SIGSTOP,
            ..jobctl::GroupStop::default()
        };
        jobctl::__test_set_group(LEADER_TASK, stopped);
        jobctl::join(LEADER_TASK, SIB_TASK);
        let flags = jobctl::flags(SIB_TASK);
        if flags & jobctl::STOP_PENDING == 0
            || flags & jobctl::STOP_CONSUME != 0
            || jobctl::group_stop(LEADER_TASK).count != 0
        {
            return Err("a new thread of a stopped process was counted, or did not stop");
        }
        jobctl::__test_reset(SIB_TASK);
        jobctl::__test_set_group(LEADER_TASK, jobctl::GroupStop::default());
        jobctl::join(LEADER_TASK, SIB_TASK);
        if jobctl::flags(SIB_TASK) & jobctl::STOP_PENDING != 0 {
            return Err("a new thread stopped though its process did not");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ptrace_new_thread_joins_group_stop);

/// [`SIB_TASK`] is seized with `options`, interrupted, and in that trap.
fn trap_seized(options: u64) -> Result<(), &'static str> {
    if ptrace(PTRACE_SEIZE, SIB_TID, 0, options) != Some(0)
        || ptrace(PTRACE_INTERRUPT, SIB_TID, 0, 0) != Some(0)
        || !run(SIB_TASK)
        || !crate::ptrace::is_task_ptrace_stopped(SIB_TASK)
    {
        return Err("the seized thread did not trap");
    }
    Ok(())
}

/// The tracer resumes [`SIB_TASK`] with `request`, and it leaves its trap as a
/// woken thread does.
fn resume(request: u64) -> Result<(), &'static str> {
    if ptrace(request, SIB_TID, 0, 0) != Some(0) {
        return Err("the tracer could not resume the tracee");
    }
    let _ = jobctl::leave_trap(SIB_TASK);
    Ok(())
}

/// PTRACE_GETSIGMASK and PTRACE_SETSIGMASK take the size of a sigset in `addr`,
/// and a new mask keeps SIGKILL and SIGSTOP out.
fn smoke_abi_ptrace_sigmask() -> TestResult {
    with_tracee(|| {
        trap_seized(0)?;
        let mut mask = 0u64;
        let at = &mut mask as *mut u64 as u64;
        if ptrace(PTRACE_GETSIGMASK, SIB_TID, 4, at) != Some(EINVAL)
            || ptrace(PTRACE_SETSIGMASK, SIB_TID, 16, at) != Some(EINVAL)
        {
            return Err("a sigset size other than 8 is not EINVAL");
        }
        crate::handlers::set_signal_mask_for_task(SIB_TASK, sig_bit(SIGUSR1));
        if ptrace(PTRACE_GETSIGMASK, SIB_TID, 8, at) != Some(0) || mask != sig_bit(SIGUSR1) {
            return Err("PTRACE_GETSIGMASK did not read the mask");
        }
        let all = u64::MAX;
        if ptrace(PTRACE_SETSIGMASK, SIB_TID, 8, &all as *const u64 as u64) != Some(0)
            || crate::handlers::signal_mask_of(SIB_TASK) != !(sig_bit(SIGKILL) | sig_bit(SIGSTOP))
        {
            return Err("PTRACE_SETSIGMASK did not set the mask without SIGKILL and SIGSTOP");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ptrace_sigmask);

/// PTRACE_SETSIGINFO replaces the siginfo of the trap, of which the kernel keeps
/// 48 bytes: for a code it knows the rest reads back as 0, and for one it does
/// not the rest must be 0 (`E2BIG`). Out of a trap it is ESRCH.
fn smoke_abi_ptrace_setsiginfo() -> TestResult {
    with_tracee(|| {
        let mut info = [0u8; 128];
        info[0..4].copy_from_slice(&(SIGUSR1 as i32).to_ne_bytes());
        info[16..20].copy_from_slice(&77i32.to_ne_bytes());
        info[100] = 1;
        if ptrace(PTRACE_SEIZE, SIB_TID, 0, 0) != Some(0)
            || ptrace(PTRACE_SETSIGINFO, SIB_TID, 0, info.as_ptr() as u64) != Some(ESRCH)
        {
            return Err("PTRACE_SETSIGINFO reached a running tracee");
        }
        if ptrace(PTRACE_INTERRUPT, SIB_TID, 0, 0) != Some(0) || !run(SIB_TASK) {
            return Err("the seized thread did not trap");
        }
        if ptrace(PTRACE_SETSIGINFO, SIB_TID, 0, info.as_ptr() as u64) != Some(0) {
            return Err("PTRACE_SETSIGINFO with SI_USER failed");
        }
        let back = siginfo(SIB_TID)?;
        if back[..48] != info[..48] || back[48..].iter().any(|&byte| byte != 0) {
            return Err("the siginfo read back is not the 48 bytes that were set");
        }
        // The code of PTRACE_EVENT_STOP is not one of SIGTRAP's.
        info[0..4].copy_from_slice(&(SIGTRAP as i32).to_ne_bytes());
        info[8..12].copy_from_slice(&((SIGTRAP | (PTRACE_EVENT_STOP << 8)) as i32).to_ne_bytes());
        if ptrace(PTRACE_SETSIGINFO, SIB_TID, 0, info.as_ptr() as u64) != Some(E2BIG) {
            return Err("an unknown code with more than 48 bytes is not E2BIG");
        }
        info[100] = 0;
        if ptrace(PTRACE_SETSIGINFO, SIB_TID, 0, info.as_ptr() as u64) != Some(0) {
            return Err("an unknown code within 48 bytes was refused");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ptrace_setsiginfo);

/// PTRACE_PEEKSIGINFO reads the siginfo of queued signals, the thread's or with
/// PTRACE_PEEKSIGINFO_SHARED the process's, in the order that they were queued,
/// and leaves them pending.
fn smoke_abi_ptrace_peeksiginfo() -> TestResult {
    const SI_QUEUE: i32 = -1;
    fn peek(off: u64, flags: u32, nr: i32, out: &mut [[u8; 128]; 4]) -> Option<i64> {
        let mut args = [0u8; 16];
        args[0..8].copy_from_slice(&off.to_ne_bytes());
        args[8..12].copy_from_slice(&flags.to_ne_bytes());
        args[12..16].copy_from_slice(&nr.to_ne_bytes());
        ptrace(
            PTRACE_PEEKSIGINFO,
            SIB_TID,
            args.as_ptr() as u64,
            out.as_mut_ptr() as u64,
        )
    }
    with_tracee(|| {
        trap_seized(0)?;
        let shared = crate::handlers::shared_pending_key(SIB_TASK);
        let queued = [
            (SIB_TASK, 40, 1),
            (SIB_TASK, 41, 2),
            (SIB_TASK, 40, 3),
            (shared, 42, 4),
        ];
        for (key, signum, value) in queued {
            if crate::handlers::__test_queue_signal(key, signum, SI_QUEUE, value, 1).is_none() {
                return Err("cannot queue the signals");
            }
        }
        let value = |info: &[u8; 128]| u64::from_ne_bytes(info[24..32].try_into().unwrap());
        let mut out = [[0u8; 128]; 4];
        if peek(0, 0, 4, &mut out) != Some(3) {
            return Err("PTRACE_PEEKSIGINFO did not find the thread's three signals");
        }
        for (info, &(_, signum, sent)) in out.iter().zip(&queued[..3]) {
            if word(info, 0) != signum as i32 || value(info) != sent {
                return Err("PTRACE_PEEKSIGINFO is not in the order of queueing");
            }
        }
        if peek(1, 0, 1, &mut out) != Some(1) || word(&out[0], 0) != 41 {
            return Err("PTRACE_PEEKSIGINFO did not start at its offset");
        }
        if peek(0, PTRACE_PEEKSIGINFO_SHARED, 4, &mut out) != Some(1)
            || word(&out[0], 0) != 42
            || value(&out[0]) != 4
        {
            return Err("PTRACE_PEEKSIGINFO_SHARED did not read the process's signal");
        }
        if peek(3, 0, 4, &mut out) != Some(0) {
            return Err("PTRACE_PEEKSIGINFO past the end did not return 0");
        }
        if peek(0, 2, 1, &mut out) != Some(EINVAL) || peek(0, 0, -1, &mut out) != Some(EINVAL) {
            return Err("an unknown flag or a negative count is not EINVAL");
        }
        let all = sig_bit(40) | sig_bit(41) | sig_bit(42);
        if signal_pending_of(SIB_TASK) & all != all {
            return Err("PTRACE_PEEKSIGINFO took a signal");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ptrace_peeksiginfo);

/// `syscall_get_arch`.
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000_003e;
#[cfg(not(target_arch = "x86_64"))]
const AUDIT_ARCH: u32 = 0xc000_00b7;

/// PTRACE_GET_SYSCALL_INFO: at PTRACE_EVENT_STOP only where the thread is, at a
/// syscall-entry stop the call, and at the exit stop its result. It copies what
/// fits in `addr` bytes and returns the size of all of it.
fn smoke_abi_ptrace_get_syscall_info() -> TestResult {
    const NR: u64 = 39;
    const RESULT: u64 = 0x1234;
    with_tracee(|| {
        trap_seized(PTRACE_O_TRACESYSGOOD)?;
        let mut info = [0xffu8; 88];
        let at = info.as_mut_ptr() as u64;
        if ptrace(PTRACE_GET_SYSCALL_INFO, SIB_TID, 88, at) != Some(24)
            || info[0] != 0
            || word(&info, 4) != AUDIT_ARCH as i32
            || info[24] != 0xff
        {
            return Err("PTRACE_EVENT_STOP is not a stop without a system call");
        }
        resume(PTRACE_SYSCALL)?;
        set_task(SIB_TASK);
        let skipped = crate::ptrace::syscall_entry(&mut Frame::default(), NR, false);
        set_task(FAKE_TASK);
        if skipped || !crate::ptrace::is_task_ptrace_stopped(SIB_TASK) {
            return Err("the thread did not stop at the entry of its system call");
        }
        info = [0xff; 88];
        if ptrace(PTRACE_GET_SYSCALL_INFO, SIB_TID, 1, at) != Some(80)
            || info[0] != 1
            || info[1] != 0xff
        {
            return Err("PTRACE_GET_SYSCALL_INFO did not copy only what fits");
        }
        if ptrace(PTRACE_GET_SYSCALL_INFO, SIB_TID, 88, at) != Some(80)
            || u64::from_ne_bytes(info[24..32].try_into().unwrap()) != NR
        {
            return Err("the entry stop does not show the system call");
        }
        resume(PTRACE_SYSCALL)?;
        set_task(SIB_TASK);
        let mut frame = Frame {
            ret: Some(SyscallReturn::ok(RESULT)),
            ..Frame::default()
        };
        crate::ptrace::syscall_exit(&mut frame, NR, None);
        set_task(FAKE_TASK);
        if ptrace(PTRACE_GET_SYSCALL_INFO, SIB_TID, 88, at) != Some(33)
            || info[0] != 2
            || u64::from_ne_bytes(info[24..32].try_into().unwrap()) != RESULT
            || info[32] != 0
        {
            return Err("the exit stop does not show the result");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ptrace_get_syscall_info);

/// `ptrace_setoptions`: an unknown option is EINVAL, where PTRACE_SEIZE says
/// EIO. On x86_64 PTRACE_OLDSETOPTIONS is the same request.
fn smoke_abi_ptrace_setoptions() -> TestResult {
    const PTRACE_SETOPTIONS: u64 = 0x4200;
    with_tracee(|| {
        trap_seized(0)?;
        if ptrace(PTRACE_SETOPTIONS, SIB_TID, 0, 1 << 30) != Some(EINVAL) {
            return Err("PTRACE_SETOPTIONS with an unknown option is not EINVAL");
        }
        if ptrace(PTRACE_SETOPTIONS, SIB_TID, 0, PTRACE_O_TRACESYSGOOD) != Some(0) {
            return Err("PTRACE_SETOPTIONS failed");
        }
        #[cfg(target_arch = "x86_64")]
        if ptrace(crate::ptrace::PTRACE_OLDSETOPTIONS, SIB_TID, 0, 0) != Some(0) {
            return Err("PTRACE_OLDSETOPTIONS is not PTRACE_SETOPTIONS");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ptrace_setoptions);
