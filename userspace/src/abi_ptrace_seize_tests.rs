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
    PTRACE_ATTACH, PTRACE_CONT, PTRACE_GETEVENTMSG, PTRACE_GETSIGINFO, PTRACE_GETSIGMASK,
    PTRACE_GET_SYSCALL_INFO, PTRACE_INTERRUPT, PTRACE_LISTEN, PTRACE_O_EXITKILL,
    PTRACE_O_TRACESYSGOOD, PTRACE_PEEKSIGINFO, PTRACE_PEEKSIGINFO_SHARED, PTRACE_SEIZE,
    PTRACE_SETSIGINFO, PTRACE_SETSIGMASK, PTRACE_SINGLESTEP, PTRACE_SYSCALL, PTRACE_TRACEME,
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
        // A trap shows the CPU's segment state as the tracee's. Until an exec
        // has run on it, that is the kernel's, which a tracer may not write
        // back.
        #[cfg(target_arch = "x86_64")]
        {
            use narf_arch::x86_64::segments::{UserSelectors, GDT_ENTRY_TLS_ENTRIES};
            narf_scheduler::stackful::set_current_user_segments(
                [0; GDT_ENTRY_TLS_ENTRIES],
                UserSelectors::default(),
            );
            // SAFETY: CPL0 test context with the kernel GS live, and no user
            // thread on this CPU.
            unsafe {
                narf_scheduler::set_user_fs_base(0);
                narf_arch::x86_64::user_mode::set_user_gs_base(0);
            }
        }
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

/// strace's startup probe (`sysinfo_probe.c`): a process makes its parent its
/// tracer with PTRACE_TRACEME and raises SIGSTOP at itself. The signal is a
/// signal-delivery stop, which the tracer's wait reports without WUNTRACED, by
/// the pid of the process (`do_notify_parent_cldstop`'s `task_pid_vnr`), not by
/// the id the scheduler knows its leader by. The tracer then asks for system
/// call stops, sees the entry and exit of one, and the process exits.
fn smoke_abi_ptrace_traceme_sigstop_is_a_signal_delivery_stop() -> TestResult {
    const PTRACE_SETOPTIONS: u64 = 0x4200;
    const NR: u64 = 80; // chdir
    with_tracee(|| {
        // The leader is the tracee: its pid is not its task id.
        set_task(LEADER_TASK);
        let traced = ptrace(PTRACE_TRACEME, 0, 0, 0);
        let raised = kill(GROUP_PID, SIGSTOP);
        set_task(FAKE_TASK);
        if traced != Some(0) {
            return Err("PTRACE_TRACEME failed");
        }
        if !raised || !run(LEADER_TASK) || !crate::ptrace::is_task_ptrace_stopped(LEADER_TASK) {
            return Err("the SIGSTOP of a PTRACE_TRACEME process is not a trap");
        }
        // No WUNTRACED, and the report names the pid.
        if wait(GROUP_PID, 0) != (Some(GROUP_PID as i64), stopped(SIGSTOP)) {
            return Err("wait did not report the signal-delivery stop of PTRACE_TRACEME");
        }
        if word(&siginfo(GROUP_PID)?, 0) != SIGSTOP as i32 {
            return Err("the signal-delivery stop has another signal");
        }
        if ptrace(PTRACE_SETOPTIONS, GROUP_PID, 0, PTRACE_O_TRACESYSGOOD) != Some(0)
            || ptrace(PTRACE_SYSCALL, GROUP_PID, 0, 0) != Some(0)
        {
            return Err("the tracer could not ask for system call stops");
        }
        // The thread leaves the trap with the SIGSTOP cancelled.
        set_task(LEADER_TASK);
        let _ = crate::ptrace::__test_leave_trap(&mut Frame::default());
        let entry = crate::ptrace::syscall_entry(&mut Frame::default(), NR, false);
        set_task(FAKE_TASK);
        if entry != crate::ptrace::Entry::Run(NR)
            || !crate::ptrace::is_task_ptrace_stopped(LEADER_TASK)
        {
            return Err("the thread did not stop at the entry of its system call");
        }
        if wait(GROUP_PID, 0) != (Some(GROUP_PID as i64), stopped(SIGTRAP | 0x80)) {
            return Err("the entry stop is not SIGTRAP|0x80");
        }
        if ptrace(PTRACE_SYSCALL, GROUP_PID, 0, 0) != Some(0) {
            return Err("the tracer could not resume the entry stop");
        }
        set_task(LEADER_TASK);
        let _ = crate::ptrace::__test_leave_trap(&mut Frame::default());
        crate::ptrace::syscall_exit(&mut Frame::default(), NR, None);
        set_task(FAKE_TASK);
        if !crate::ptrace::is_task_ptrace_stopped(LEADER_TASK)
            || wait(GROUP_PID, 0) != (Some(GROUP_PID as i64), stopped(SIGTRAP | 0x80))
        {
            return Err("the exit stop is not SIGTRAP|0x80");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ptrace_traceme_sigstop_is_a_signal_delivery_stop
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

/// [`SIB_TASK`] makes a timer that sends SIGKILL as `notify` says, and it
/// expires while the harness task runs.
fn kill_by_timer(notify: i32, tid: u64) -> Result<(), &'static str> {
    set_task(SIB_TASK);
    let armed = crate::abi_timer_signal_tests::create(SIGKILL, notify, tid, 0).and_then(|id| {
        let soon = [0u64, 0, 0, 1];
        let set = call(
            Syscall::TimerSettime.raw(),
            a3(id, 0, soon.as_ptr() as u64, 0),
        );
        (set == Some(0)).then_some(()).ok_or("timer_settime failed")
    });
    set_task(FAKE_TASK);
    armed?;
    let killed = || task_fatal_signal_pending(SIB_TASK);
    if crate::abi_time_tests::let_timers_run(500_000_000, killed) {
        Ok(())
    } else {
        Err("the timer did not send its SIGKILL")
    }
}

/// So does a SIGKILL from a timer, which is sent from an interrupt: to a thread
/// in a trap, and to a process that is stopped.
fn smoke_abi_ptrace_timer_sigkill_ends_trap_and_stop() -> TestResult {
    const SIGEV_SIGNAL: i32 = 0;
    const SIGEV_THREAD_ID: i32 = 4;
    let trapped = with_tracee(|| {
        trap_seized(0)?;
        kill_by_timer(SIGEV_THREAD_ID, SIB_TID)?;
        if jobctl::flags(SIB_TASK) & jobctl::TRACED != 0 {
            return Err("a timer's SIGKILL left the thread in its trap");
        }
        Ok(())
    });
    if !matches!(trapped, TestResult::Pass) {
        return trapped;
    }
    with_tracee(|| {
        for task in [LEADER_TASK, SIB_TASK] {
            jobctl::__test_update(task, 0, jobctl::STOPPED);
        }
        kill_by_timer(SIGEV_SIGNAL, 0)?;
        // One thread takes it and ends the process.
        let next = |task| crate::handlers::pick_deliverable(task, u64::MAX);
        let woken = [LEADER_TASK, SIB_TASK].into_iter().any(|task| {
            jobctl::flags(task) & jobctl::STOPPED == 0
                && next(task).is_some_and(|(signum, _)| signum == SIGKILL)
        });
        if !woken {
            return Err("a timer's SIGKILL left the process stopped");
        }
        // The thread that it was for exits instead of taking it.
        for task in [LEADER_TASK, SIB_TASK] {
            jobctl::__test_update(task, 0, jobctl::STOPPED);
        }
        crate::handlers::retarget_shared_pending(LEADER_TASK, u64::MAX);
        if jobctl::flags(SIB_TASK) & jobctl::STOPPED != 0 {
            return Err("a SIGKILL that another thread left behind did not end the stop");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ptrace_timer_sigkill_ends_trap_and_stop
);

/// SIGKILL is the next signal that a thread takes, before one with a lower
/// number (`get_signal`): a tracee that was trapped for a SIGABRT ends by the
/// SIGKILL, with that SIGABRT pending again.
fn smoke_abi_ptrace_sigkill_comes_before_lower_signals() -> TestResult {
    const SIGABRT: u32 = 6;
    let queue_abort = || crate::handlers::__test_queue_signal(SIB_TASK, SIGABRT, 0, 0, 1).is_some();
    with_tracee(|| {
        // The thread exits below, without a robust list of an earlier test.
        crate::robust_list::forget(SIB_TASK);
        if ptrace(PTRACE_SEIZE, SIB_TID, 0, 0) != Some(0) || !queue_abort() {
            return Err("cannot send a SIGABRT to a seized thread");
        }
        if crate::handlers::pick_deliverable(SIB_TASK, u64::MAX) != Some((SIGABRT, SIB_TASK)) {
            return Err("the SIGABRT is not the next signal while it is alone");
        }
        if !run(SIB_TASK) || !crate::ptrace::is_task_ptrace_stopped(SIB_TASK) {
            return Err("the thread did not trap for the SIGABRT");
        }
        if !kill(GROUP_PID, SIGKILL) {
            return Err("kill(SIGKILL) failed");
        }
        // There is no stack here on which the trap could end and `ptrace_signal`
        // put the signal back.
        if !queue_abort() {
            return Err("cannot put the SIGABRT back");
        }
        // Looked at before the thread runs, which would not come back if this
        // was wrong.
        if crate::handlers::pick_deliverable(SIB_TASK, u64::MAX) != Some((SIGKILL, SIB_TASK)) {
            return Err("the SIGKILL is not the next signal");
        }
        if !run(SIB_TASK) || crate::ptrace::is_task_ptrace_stopped(SIB_TASK) {
            return Err("the killed thread did not end");
        }
        if crate::handlers::take_pending_termination(GROUP_PID) != Some(SIGKILL as i32) {
            return Err("the process did not end by the SIGKILL");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ptrace_sigkill_comes_before_lower_signals
);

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
        let entry = crate::ptrace::syscall_entry(&mut Frame::default(), NR, false);
        set_task(FAKE_TASK);
        if entry != crate::ptrace::Entry::Run(NR)
            || !crate::ptrace::is_task_ptrace_stopped(SIB_TASK)
        {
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

/// A system call of [`SIB_TASK`] with a whole register file: the context of a
/// frame that the thread returns through, which takes what its tracer wrote.
#[derive(Default)]
struct RegFrame {
    state: crate::user_task::UserState,
    args: SyscallArgs,
    ret: Option<SyscallReturn>,
    /// The thread runs an i386 program.
    ia32: bool,
    /// The FP/SIMD state the frame holds, if any (arm64's trap frame does).
    fp: alloc::vec::Vec<u8>,
}

impl RegFrame {
    fn read_args(&mut self) {
        #[cfg(target_arch = "x86_64")]
        let a = [
            self.state.rdi,
            self.state.rsi,
            self.state.rdx,
            self.state.r10,
            self.state.r8,
            self.state.r9,
        ];
        #[cfg(not(target_arch = "x86_64"))]
        let a = [
            self.state.x[0],
            self.state.x[1],
            self.state.x[2],
            self.state.x[3],
            self.state.x[4],
            self.state.x[5],
        ];
        self.args = SyscallArgs {
            arg0: a[0],
            arg1: a[1],
            arg2: a[2],
            arg3: a[3],
            arg4: a[4],
            arg5: a[5],
        };
    }

    /// System call `nr` with `first` as its first argument.
    fn syscall(nr: u64, first: u64) -> Self {
        let mut frame = RegFrame::default();
        #[cfg(target_arch = "x86_64")]
        {
            frame.state.rax = nr;
            frame.state.rdi = first;
            frame.state.rip = 0x40_1000;
            frame.state.rflags = 0x202;
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            frame.state.x[8] = nr;
            frame.state.x[0] = first;
            frame.state.x[7] = 0x77;
            frame.state.pc = 0x40_1000;
        }
        frame.read_args();
        frame
    }
}

impl TrapContext for RegFrame {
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
        0x40_1000
    }
    fn set_rip(&mut self, _rip: u64) {}
    fn redirect_to_kernel(&mut self, _rip: u64, _rsp: u64) -> bool {
        false
    }
    unsafe fn save_user_state(&self, out: *mut u8) -> bool {
        // SAFETY: the trait's contract: `out` holds a whole `UserState`.
        unsafe { *(out as *mut crate::user_task::UserState) = self.state };
        true
    }
    unsafe fn load_user_state(&mut self, src: *const u8) -> bool {
        // SAFETY: the trait's contract: `src` is a whole `UserState`.
        self.state = unsafe { *(src as *const crate::user_task::UserState) };
        self.read_args();
        true
    }
    fn returning_to_user(&self) -> bool {
        true
    }
    fn in_compat_mode(&self) -> bool {
        self.ia32
    }
    fn user_fp_state(&self, out: &mut crate::syscall::UserFpBytes) -> bool {
        if self.fp.len() != out.len() {
            return false;
        }
        out.copy_from_slice(&self.fp);
        true
    }
    fn set_user_fp_state(&mut self, src: &crate::syscall::UserFpBytes) -> bool {
        if self.fp.len() != src.len() {
            return false;
        }
        self.fp.copy_from_slice(src);
        true
    }
}

/// The traced thread stops at the entry of system call `nr` of `frame`.
fn enter(frame: &mut RegFrame, nr: u64) -> Result<(), &'static str> {
    set_task(SIB_TASK);
    let entry = crate::ptrace::syscall_entry(frame, nr, false);
    set_task(FAKE_TASK);
    if entry != crate::ptrace::Entry::Run(nr) || !crate::ptrace::is_task_ptrace_stopped(SIB_TASK) {
        return Err("the thread did not stop at the entry of its system call");
    }
    Ok(())
}

/// The tracer lets the thread go with `request`, and it leaves the entry stop
/// of `nr` in `frame`: what its system call comes to.
fn leave_entry(
    frame: &mut RegFrame,
    nr: u64,
    request: u64,
) -> Result<crate::ptrace::Entry, &'static str> {
    if ptrace(request, SIB_TID, 0, 0) != Some(0) {
        return Err("the tracer could not resume the tracee");
    }
    set_task(SIB_TASK);
    let entry = crate::ptrace::__test_entry_after_trap(frame, nr);
    set_task(FAKE_TASK);
    Ok(entry)
}

/// The tracer lets the thread go with `request`, and it leaves its trap in
/// `frame`.
fn leave(frame: &mut RegFrame, request: u64) -> Result<(), &'static str> {
    if ptrace(request, SIB_TID, 0, 0) != Some(0) {
        return Err("the tracer could not resume the tracee");
    }
    set_task(SIB_TASK);
    let _ = crate::ptrace::__test_leave_trap(frame);
    set_task(FAKE_TASK);
    Ok(())
}

/// What the tracer writes in a trap is what the thread goes on with, through
/// the frame it returns by: at the entry of a system call the call, its
/// arguments, or none (`orig_ax` -1, with the `ax` the tracer left); at its
/// exit what it returns (x86_64 `putreg`, `syscall_trace_enter`,
/// `do_syscall_64`).
#[cfg(target_arch = "x86_64")]
fn smoke_abi_ptrace_regs_reach_the_tracee() -> TestResult {
    use crate::ptrace::{
        user_regs_struct, Entry, PTRACE_GETREGS, PTRACE_PEEKUSER, PTRACE_POKEUSER, PTRACE_SETREGS,
    };
    use core::mem::offset_of;
    const NR: u64 = 39; // getpid
    const OTHER: u64 = 102; // getuid
    let peek = |field: usize| {
        let mut word = 0u64;
        (ptrace(
            PTRACE_PEEKUSER,
            SIB_TID,
            field as u64,
            &mut word as *mut u64 as u64,
        ) == Some(0))
        .then_some(word)
    };
    let poke = |field: usize, value: u64| ptrace(PTRACE_POKEUSER, SIB_TID, field as u64, value);
    with_tracee(|| {
        trap_seized(0)?;
        resume(PTRACE_SYSCALL)?;
        let mut frame = RegFrame::syscall(NR, 1);
        enter(&mut frame, NR)?;
        let mut regs = user_regs_struct::default();
        let at = &mut regs as *mut user_regs_struct as u64;
        if ptrace(PTRACE_GETREGS, SIB_TID, 0, at) != Some(0)
            || regs.orig_rax != NR
            || regs.rax != ENOSYS as u64
            || regs.rdi != 1
            || regs.cs != 0x33
        {
            return Err("the entry stop does not show orig_rax, -ENOSYS and the arguments");
        }
        regs.orig_rax = OTHER;
        regs.rdi = 7;
        if ptrace(PTRACE_SETREGS, SIB_TID, 0, at) != Some(0) {
            return Err("PTRACE_SETREGS failed at the entry stop");
        }
        if leave_entry(&mut frame, NR, PTRACE_SYSCALL)? != Entry::Run(OTHER)
            || frame.args().arg0 != 7
            || frame.state.rdi != 7
        {
            return Err("the thread did not make the call with the arguments its tracer left");
        }
        // orig_rax -1: no call, and what the tracer left in rax.
        enter(&mut frame, OTHER)?;
        if poke(offset_of!(user_regs_struct, orig_rax), u64::MAX) != Some(0)
            || poke(offset_of!(user_regs_struct, rax), 1234) != Some(0)
        {
            return Err("PTRACE_POKEUSER failed at the entry stop");
        }
        if leave_entry(&mut frame, OTHER, PTRACE_SYSCALL)? != Entry::Skip
            || frame.ret.map(|r| r.value) != Some(1234)
        {
            return Err("orig_rax -1 did not skip the call with the tracer's rax");
        }
        // Its exit stop shows -1 and the result; what the tracer leaves in
        // rax is what it returns.
        set_task(SIB_TASK);
        crate::ptrace::syscall_exit(&mut frame, OTHER, None);
        set_task(FAKE_TASK);
        if peek(offset_of!(user_regs_struct, orig_rax)) != Some(u64::MAX)
            || peek(offset_of!(user_regs_struct, rax)) != Some(1234)
        {
            return Err("the exit stop of a skipped call does not show -1 and its rax");
        }
        if poke(offset_of!(user_regs_struct, rax), 9) != Some(0)
            || poke(offset_of!(user_regs_struct, rip), 0x40_2000) != Some(0)
        {
            return Err("PTRACE_POKEUSER failed at the exit stop");
        }
        leave(&mut frame, PTRACE_SYSCALL)?;
        if frame.ret.map(|r| r.value) != Some(9) || frame.state.rip != 0x40_2000 {
            return Err("the thread did not return what its tracer left at the exit stop");
        }
        Ok(())
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("syscall_abi", smoke_abi_ptrace_regs_reach_the_tracee);

/// x86_64 `putreg` checks what it is given: a selector must be a user one,
/// `cs` and `ss` not null, a base below `TASK_SIZE_MAX`; the flags take only
/// `FLAG_MASK`. `fs_base` and `gs_base` read back what was written, and the
/// thread loads them when it leaves its trap.
#[cfg(target_arch = "x86_64")]
fn smoke_abi_ptrace_putreg_checks_segments_and_flags() -> TestResult {
    use crate::ptrace::{user_regs_struct, PTRACE_PEEKUSER, PTRACE_POKEUSER};
    use core::mem::offset_of;
    let peek = |field: usize| {
        let mut word = 0u64;
        (ptrace(
            PTRACE_PEEKUSER,
            SIB_TID,
            field as u64,
            &mut word as *mut u64 as u64,
        ) == Some(0))
        .then_some(word)
    };
    let poke = |field: usize, value: u64| ptrace(PTRACE_POKEUSER, SIB_TID, field as u64, value);
    with_tracee(|| {
        trap_seized(0)?;
        resume(PTRACE_SYSCALL)?;
        let mut frame = RegFrame::syscall(39, 0);
        enter(&mut frame, 39)?;
        if poke(offset_of!(user_regs_struct, fs_base), 0x7f00_0000_1000) != Some(0)
            || poke(offset_of!(user_regs_struct, gs_base), 0x5000) != Some(0)
            || peek(offset_of!(user_regs_struct, fs_base)) != Some(0x7f00_0000_1000)
            || peek(offset_of!(user_regs_struct, gs_base)) != Some(0x5000)
        {
            return Err("fs_base and gs_base do not read back what was written");
        }
        if poke(offset_of!(user_regs_struct, fs_base), 1 << 47) != Some(EIO)
            || poke(offset_of!(user_regs_struct, gs_base), u64::MAX) != Some(EIO)
        {
            return Err("a base past user space is not EIO");
        }
        if poke(offset_of!(user_regs_struct, ds), 0x10) != Some(EIO)
            || poke(offset_of!(user_regs_struct, cs), 0) != Some(EIO)
            || poke(offset_of!(user_regs_struct, ss), 0) != Some(EIO)
            || poke(offset_of!(user_regs_struct, fs), 0x2b) != Some(0)
            || peek(offset_of!(user_regs_struct, fs)) != Some(0x2b)
        {
            return Err("putreg did not check the selectors");
        }
        // IOPL 3 and IF clear are not the tracer's to set.
        if poke(offset_of!(user_regs_struct, eflags), 0x3001) != Some(0)
            || peek(offset_of!(user_regs_struct, eflags)) != Some(0x203)
        {
            return Err("the flags took more than FLAG_MASK");
        }
        if poke(SIZEOF_USER_REGS as usize + 8, 1) != Some(EIO) {
            return Err("a write past the registers of struct user is not EIO");
        }
        leave(&mut frame, PTRACE_CONT)?;
        if frame.state.rflags != 0x203 {
            return Err("the thread did not go on with the flags its tracer left");
        }
        Ok(())
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ptrace_putreg_checks_segments_and_flags
);

#[cfg(target_arch = "x86_64")]
const SIZEOF_USER_REGS: u64 = core::mem::size_of::<crate::ptrace::user_regs_struct>() as u64;

/// arm64 `gpr_set`: a `pstate` that is not EL0's is EINVAL and changes
/// nothing; x7, which a system-call stop shows as 0 at the entry, keeps its
/// value whatever the tracer writes there (`report_syscall`); the other
/// registers are what the thread goes on with.
#[cfg(target_arch = "aarch64")]
fn smoke_abi_ptrace_regs_reach_the_tracee() -> TestResult {
    use crate::ptrace::{user_regs_struct, Entry, NT_PRSTATUS, PTRACE_GETREGSET, PTRACE_SETREGSET};
    const NR: u64 = 172; // getpid
    with_tracee(|| {
        trap_seized(0)?;
        resume(PTRACE_SYSCALL)?;
        let mut frame = RegFrame::syscall(NR, 1);
        enter(&mut frame, NR)?;
        let mut regs = user_regs_struct::default();
        let mut iov = [&mut regs as *mut user_regs_struct as u64, 34 * 8];
        let at = iov.as_mut_ptr() as u64;
        if ptrace(PTRACE_GETREGSET, SIB_TID, NT_PRSTATUS, at) != Some(0)
            || regs.regs[7] != 0
            || regs.regs[0] != 1
            || regs.pc != 0x40_1000
        {
            return Err("the entry stop does not show x0 and x7 = 0");
        }
        regs.pstate = 0x5; // EL1h
        if ptrace(PTRACE_SETREGSET, SIB_TID, NT_PRSTATUS, at) != Some(EINVAL) {
            return Err("a pstate that is not EL0's is not EINVAL");
        }
        regs.pstate = 0;
        regs.regs[7] = 55;
        regs.regs[1] = 3;
        iov[1] = 34 * 8 + 4;
        if ptrace(PTRACE_SETREGSET, SIB_TID, NT_PRSTATUS, at) != Some(EINVAL) {
            return Err("a length that is not whole words is not EINVAL");
        }
        iov[1] = 64 * 8;
        if ptrace(PTRACE_SETREGSET, SIB_TID, NT_PRSTATUS, at) != Some(0) || iov[1] != 34 * 8 {
            return Err("PTRACE_SETREGSET did not cut the length to the regset");
        }
        if leave_entry(&mut frame, NR, PTRACE_SYSCALL)? != Entry::Run(NR)
            || frame.state.x[7] != 0x77
            || frame.args().arg1 != 3
        {
            return Err("the thread did not go on with what its tracer left, x7 aside");
        }
        // The exit stop shows the result in x0 and 1 in x7; what the tracer
        // leaves in x0 is what the call returns.
        frame.ret = Some(SyscallReturn::ok(5));
        set_task(SIB_TASK);
        crate::ptrace::syscall_exit(&mut frame, NR, None);
        set_task(FAKE_TASK);
        iov[1] = 34 * 8;
        if ptrace(PTRACE_GETREGSET, SIB_TID, NT_PRSTATUS, at) != Some(0)
            || regs.regs[0] != 5
            || regs.regs[7] != 1
        {
            return Err("the exit stop does not show the result and x7 = 1");
        }
        regs.regs[0] = 9;
        if ptrace(PTRACE_SETREGSET, SIB_TID, NT_PRSTATUS, at) != Some(0) {
            return Err("PTRACE_SETREGSET failed at the exit stop");
        }
        leave(&mut frame, PTRACE_CONT)?;
        if frame.ret.map(|r| r.value) != Some(9) || frame.state.x[7] != 0x77 {
            return Err("the call did not return what its tracer left in x0");
        }
        Ok(())
    })
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("syscall_abi", smoke_abi_ptrace_regs_reach_the_tracee);

/// PTRACE_EVENT_EXEC shows the registers `start_thread` gives the new program
/// (x86_64 keeps execve in `orig_rax` and the -ENOSYS of its entry in `rax`;
/// arm64 clears them all), and the program starts with what the tracer leaves
/// in them.
fn smoke_abi_ptrace_exec_event_shows_the_new_image() -> TestResult {
    use crate::ptrace::{user_regs_struct, NT_PRSTATUS, PTRACE_GETREGSET, PTRACE_O_TRACEEXEC};
    const ENTRY: u64 = 0x40_5000;
    const SP: u64 = 0x7ff0_0000;
    with_tracee(|| {
        trap_seized(PTRACE_O_TRACEEXEC)?;
        resume(PTRACE_CONT)?;
        #[cfg(target_arch = "x86_64")]
        let mut frame = {
            let mut frame = RegFrame::syscall(59, 0x1234);
            frame.state.rbx = 7;
            frame.state.r12 = 9;
            frame
        };
        #[cfg(not(target_arch = "x86_64"))]
        let mut frame = RegFrame::syscall(221, 0x1234);
        set_task(SIB_TASK);
        let _ = crate::handlers::__test_report_exec_with_image(&mut frame, ENTRY, SP, SIB_TID);
        set_task(FAKE_TASK);
        if !crate::ptrace::is_task_ptrace_stopped(SIB_TASK) {
            return Err("the exec did not stop with PTRACE_EVENT_EXEC");
        }
        let mut regs = user_regs_struct::default();
        let mut iov = [
            &mut regs as *mut user_regs_struct as u64,
            core::mem::size_of::<user_regs_struct>() as u64,
        ];
        if ptrace(
            PTRACE_GETREGSET,
            SIB_TID,
            NT_PRSTATUS,
            iov.as_mut_ptr() as u64,
        ) != Some(0)
        {
            return Err("PTRACE_GETREGSET failed at the exec event");
        }
        #[cfg(target_arch = "x86_64")]
        if regs.rip != ENTRY
            || regs.rsp != SP
            || regs.rax != ENOSYS as u64
            || regs.orig_rax != 59
            || regs.rbx != 0
            || regs.r12 != 0
            || regs.rdi != 0
            || regs.eflags != 0x202
            || regs.cs != 0x33
        {
            return Err("the exec event does not show the new program's registers");
        }
        #[cfg(not(target_arch = "x86_64"))]
        if regs.pc != ENTRY
            || regs.sp != SP
            || regs.regs[0] != 0
            || regs.regs[7] != 0
            || regs.regs[8] != 0
            || regs.pstate != 0
        {
            return Err("the exec event does not show the new program's registers");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ptrace_exec_event_shows_the_new_image
);

/// The tracer's view of a syscall stop of [`SIB_TID`]: `ptrace_syscall_info`'s
/// op, arch, and its first value after the stack pointer (the number at the
/// entry, the return value at the exit).
fn syscall_info() -> Result<(u8, u32, u64), &'static str> {
    let mut info = [0u8; 88];
    if ptrace(
        PTRACE_GET_SYSCALL_INFO,
        SIB_TID,
        88,
        info.as_mut_ptr() as u64,
    )
    .is_none_or(|n| n <= 0)
    {
        return Err("PTRACE_GET_SYSCALL_INFO failed");
    }
    let mut value = [0u8; 8];
    value.copy_from_slice(&info[24..32]);
    Ok((info[0], word(&info, 4) as u32, u64::from_ne_bytes(value)))
}

/// `ptrace_syscall_info.op` of a syscall-exit stop.
const SYSCALL_INFO_EXIT: u8 = 2;

/// An `svc` of a traced arm64 thread has its syscall stops (arm64
/// `syscall_trace_enter`/`syscall_trace_exit`): the exit stop of the call, which
/// only comes after its entry, shows what it returned.
#[cfg(target_arch = "aarch64")]
fn smoke_abi_ptrace_svc_has_syscall_stops() -> TestResult {
    const NR: u64 = 172; // getpid
    with_tracee(|| {
        trap_seized(PTRACE_O_TRACESYSGOOD)?;
        resume(PTRACE_SYSCALL)?;
        let mut frame = RegFrame::syscall(NR, 0);
        set_task(SIB_TASK);
        crate::syscall::kernel_syscall_entry(NR as u32, &mut frame);
        set_task(FAKE_TASK);
        let ret = frame.ret.map(|r| r.value);
        if !crate::ptrace::is_task_ptrace_stopped(SIB_TASK)
            || syscall_info()? != (SYSCALL_INFO_EXIT, 0xc000_00b7, ret.unwrap_or(u64::MAX))
        {
            return Err("an svc of a traced thread did not stop at its exit");
        }
        Ok(())
    })
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!("syscall_abi", smoke_abi_ptrace_svc_has_syscall_stops);

/// An `int 0x80` of a traced i386 thread has its syscall stops, which say
/// `AUDIT_ARCH_I386` (`syscall_get_arch` under TS_COMPAT); the exit stop, which
/// only comes after the entry, shows what the call returned.
#[cfg(target_arch = "x86_64")]
fn smoke_abi_ptrace_int80_has_syscall_stops() -> TestResult {
    const NR: u64 = 20; // i386 getpid
    with_tracee(|| {
        trap_seized(PTRACE_O_TRACESYSGOOD)?;
        resume(PTRACE_SYSCALL)?;
        let mut frame = RegFrame::syscall(NR, 0);
        frame.ia32 = true;
        set_task(SIB_TASK);
        crate::compat32::dispatch(NR as u32, &mut frame);
        set_task(FAKE_TASK);
        let ret = frame.ret.map(|r| r.value);
        if !crate::ptrace::is_task_ptrace_stopped(SIB_TASK)
            || syscall_info()? != (SYSCALL_INFO_EXIT, 0x4000_0003, ret.unwrap_or(u64::MAX))
        {
            return Err("an int 0x80 of a traced thread did not stop at its exit as i386");
        }
        Ok(())
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("syscall_abi", smoke_abi_ptrace_int80_has_syscall_stops);

/// The syscall-exit stop of a call that waits to run again shows the restart
/// errno and the instruction pointer past the call, on both arches (Linux
/// reports it before the signal work rewinds the call).
fn smoke_abi_ptrace_restart_exit_stop() -> TestResult {
    use crate::ptrace::{user_regs_struct, NT_PRSTATUS, PTRACE_GETREGSET};
    #[cfg(target_arch = "x86_64")]
    const NR: u64 = 35; // nanosleep
    #[cfg(not(target_arch = "x86_64"))]
    const NR: u64 = 101; // nanosleep
    with_tracee(|| {
        trap_seized(PTRACE_O_TRACESYSGOOD)?;
        resume(PTRACE_SYSCALL)?;
        let mut frame = RegFrame::syscall(NR, 0);
        enter(&mut frame, NR)?;
        resume(PTRACE_SYSCALL)?;
        set_task(SIB_TASK);
        crate::ptrace::syscall_exit(
            &mut frame,
            NR,
            Some(crate::user_task::SYSCALL_RESTART_RESTARTBLOCK),
        );
        set_task(FAKE_TASK);
        let mut regs = user_regs_struct::default();
        let mut iov = [
            &mut regs as *mut user_regs_struct as u64,
            core::mem::size_of::<user_regs_struct>() as u64,
        ];
        if ptrace(
            PTRACE_GETREGSET,
            SIB_TID,
            NT_PRSTATUS,
            iov.as_mut_ptr() as u64,
        ) != Some(0)
        {
            return Err("PTRACE_GETREGSET failed at the exit stop");
        }
        #[cfg(target_arch = "x86_64")]
        let (ret, ip) = (regs.rax, regs.rip.wrapping_sub(2));
        #[cfg(not(target_arch = "x86_64"))]
        let (ret, ip) = (regs.regs[0], regs.pc.wrapping_sub(4));
        if ret != (-516i64) as u64 || ip != 0x40_1000 {
            return Err(
                "the exit stop of a restart does not show -ERESTART_RESTARTBLOCK past the call",
            );
        }
        #[cfg(not(target_arch = "x86_64"))]
        if regs.regs[7] != 1 {
            return Err("the arm64 exit stop of a restart does not show x7 = 1");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ptrace_restart_exit_stop);

/// A signal put back in the queue keeps its whole siginfo, as
/// `ptrace_signal`'s `send_signal_locked` of the tracer's siginfo does: a
/// fault's address and the members after it (`si_addr_lsb`, the bounds,
/// `si_pkey`), and `si_errno`. A sigwait takes it byte for byte.
fn smoke_abi_ptrace_requeued_siginfo_keeps_its_layout() -> TestResult {
    const SIGBUS: u32 = 7;
    const SIGSEGV: u32 = 11;
    const BUS_MCEERR_AR: i32 = 4;
    const SEGV_BNDERR: i32 = 3;
    const SEGV_PKUERR: i32 = 4;
    // (signal, code, the words after si_addr at 24, 32 and 40)
    let cases: [(u32, i32, [u64; 3]); 3] = [
        (SIGBUS, BUS_MCEERR_AR, [12, 0, 0]),
        (SIGSEGV, SEGV_BNDERR, [0, 0x7000, 0x7fff]),
        (SIGSEGV, SEGV_PKUERR, [0, 5, 0]),
    ];
    with_tracee(|| {
        for (signum, code, rest) in cases {
            let mut info = [0u8; 128];
            info[0..4].copy_from_slice(&(signum as i32).to_ne_bytes());
            info[4..8].copy_from_slice(&9i32.to_ne_bytes());
            info[8..12].copy_from_slice(&code.to_ne_bytes());
            info[16..24].copy_from_slice(&0x1234_5000u64.to_ne_bytes());
            for (i, word) in rest.iter().enumerate() {
                info[24 + 8 * i..32 + 8 * i].copy_from_slice(&word.to_ne_bytes());
            }
            set_task(SIB_TASK);
            crate::handlers::requeue_signal(SIB_TASK, SIB_TASK, signum, &info);
            let set = sig_bit(signum);
            let mut got = [0u8; 128];
            let timeout = [0u64; 2];
            let taken = call(
                Syscall::RtSigtimedwait.raw(),
                a3(
                    &set as *const u64 as u64,
                    got.as_mut_ptr() as u64,
                    timeout.as_ptr() as u64,
                    8,
                ),
            );
            set_task(FAKE_TASK);
            if taken != Some(i64::from(signum)) || got[..48] != info[..48] {
                return Err("a requeued fault signal lost members of its siginfo");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ptrace_requeued_siginfo_keeps_its_layout
);

/// `wait_task_continued` in `wait_consider_task` for a tracee: the continue is
/// the process's, and the tracer of any of its threads may take it with
/// WCONTINUED under the thread's id, not only the parent or the tracer of the
/// leader; it is taken once.
fn smoke_abi_ptrace_tracer_of_a_thread_sees_continued() -> TestResult {
    with_tracee(|| {
        if ptrace(PTRACE_SEIZE, SIB_TID, 0, 0) != Some(0) {
            return Err("PTRACE_SEIZE failed");
        }
        if !kill(GROUP_PID, SIGSTOP) || !run(LEADER_TASK) {
            return Err("the process did not stop");
        }
        if !run(SIB_TASK) || !crate::ptrace::is_task_ptrace_stopped(SIB_TASK) {
            return Err("the seized thread did not trap for the group stop");
        }
        let _ = wait(SIB_TID, WALL);
        let _ = wait(GROUP_PID, WUNTRACED);
        if !kill(GROUP_PID, SIGCONT) {
            return Err("kill(SIGCONT) failed");
        }
        if wait(SIB_TID, WCONTINUED | WALL) != (Some(SIB_TID as i64), 0xffff) {
            return Err("the tracer of a thread does not see its process continued");
        }
        if wait(GROUP_PID, WCONTINUED).0 != Some(0) {
            return Err("the continue was reported twice");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ptrace_tracer_of_a_thread_sees_continued
);

/// The numbers of two system calls with no arguments: getpid and getuid.
#[cfg(target_arch = "x86_64")]
const CALLS: (u64, u64) = (39, 102);
#[cfg(not(target_arch = "x86_64"))]
const CALLS: (u64, u64) = (172, 174);

/// `ptrace_syscall_info.op` of a syscall-entry stop.
const SYSCALL_INFO_ENTRY: u8 = 1;

/// PTRACE_SYSEMU: the next system call stops at its entry and is not made
/// (`syscall_trace_enter` returns -1 under `SYSCALL_WORK_SYSCALL_EMU`), and
/// its exit has no stop.
fn smoke_abi_ptrace_sysemu_skips_the_call() -> TestResult {
    use crate::ptrace::{Entry, PTRACE_SYSEMU};
    let (nr, _) = CALLS;
    with_tracee(|| {
        trap_seized(PTRACE_O_TRACESYSGOOD)?;
        resume(PTRACE_SYSEMU)?;
        let mut frame = RegFrame::syscall(nr, 1);
        set_task(SIB_TASK);
        let entry = crate::ptrace::syscall_entry(&mut frame, nr, false);
        set_task(FAKE_TASK);
        if entry != Entry::Skip || !crate::ptrace::is_task_ptrace_stopped(SIB_TASK) {
            return Err("PTRACE_SYSEMU did not stop at the entry and skip the call");
        }
        if syscall_info()?.0 != SYSCALL_INFO_ENTRY {
            return Err("the PTRACE_SYSEMU stop is not a syscall-entry stop");
        }
        resume(PTRACE_SYSEMU)?;
        set_task(SIB_TASK);
        crate::ptrace::syscall_exit(&mut frame, nr, None);
        set_task(FAKE_TASK);
        if crate::ptrace::is_task_ptrace_stopped(SIB_TASK) {
            return Err("PTRACE_SYSEMU stopped at the exit of the call");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ptrace_sysemu_skips_the_call);

/// PTRACE_SET_SYSCALL_INFO: at an entry stop the call and its arguments, at an
/// exit stop the return value; the op must be the stop's, `flags` and
/// `reserved` 0 and the size whole (`EINVAL`), the number an int (`ERANGE`).
fn smoke_abi_ptrace_set_syscall_info() -> TestResult {
    use crate::ptrace::{Entry, PTRACE_SET_SYSCALL_INFO};
    let (nr, other) = CALLS;
    let set = |info: &[u8; 88], size: u64| {
        ptrace(PTRACE_SET_SYSCALL_INFO, SIB_TID, size, info.as_ptr() as u64)
    };
    let entry_info = |op: u8, value: u64, arg0: u64| {
        let mut info = [0u8; 88];
        info[0] = op;
        info[24..32].copy_from_slice(&value.to_ne_bytes());
        info[32..40].copy_from_slice(&arg0.to_ne_bytes());
        info
    };
    with_tracee(|| {
        trap_seized(PTRACE_O_TRACESYSGOOD)?;
        resume(PTRACE_SYSCALL)?;
        let mut frame = RegFrame::syscall(nr, 1);
        enter(&mut frame, nr)?;
        let mut info = entry_info(SYSCALL_INFO_ENTRY, other, 7);
        if set(&info, 80) != Some(EINVAL) {
            return Err("a short ptrace_syscall_info is not EINVAL");
        }
        info[2] = 1;
        if set(&info, 88) != Some(EINVAL) {
            return Err("flags in ptrace_syscall_info are not EINVAL");
        }
        if set(&entry_info(SYSCALL_INFO_EXIT, 0, 0), 88) != Some(EINVAL) {
            return Err("an op that is not the stop's is not EINVAL");
        }
        if set(&entry_info(SYSCALL_INFO_ENTRY, 1 << 32, 0), 88) != Some(ERANGE) {
            return Err("a number that is not an int is not ERANGE");
        }
        if set(&entry_info(SYSCALL_INFO_ENTRY, other, 7), 88) != Some(0) {
            return Err("PTRACE_SET_SYSCALL_INFO failed at the entry stop");
        }
        if leave_entry(&mut frame, nr, PTRACE_SYSCALL)? != Entry::Run(other)
            || frame.args().arg0 != 7
        {
            return Err("the thread did not make the call PTRACE_SET_SYSCALL_INFO set");
        }
        frame.ret = Some(SyscallReturn::ok(1));
        set_task(SIB_TASK);
        crate::ptrace::syscall_exit(&mut frame, other, None);
        set_task(FAKE_TASK);
        if set(&entry_info(SYSCALL_INFO_EXIT, 42, 0), 88) != Some(0) {
            return Err("PTRACE_SET_SYSCALL_INFO failed at the exit stop");
        }
        leave(&mut frame, PTRACE_CONT)?;
        if frame.ret.map(|r| r.value) != Some(42) {
            return Err("the call did not return what PTRACE_SET_SYSCALL_INFO set");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ptrace_set_syscall_info);

/// A step over a system call traps at its exit (`user_single_step_report`):
/// SIGTRAP `TRAP_BRKPT` at the next instruction on x86_64, the generic
/// `SI_USER` SIGTRAP on arm64.
fn smoke_abi_ptrace_step_over_a_syscall_traps() -> TestResult {
    let (nr, _) = CALLS;
    with_tracee(|| {
        trap_seized(0)?;
        resume(PTRACE_SINGLESTEP)?;
        let mut frame = RegFrame::syscall(nr, 0);
        set_task(SIB_TASK);
        let _ = crate::ptrace::syscall_entry(&mut frame, nr, false);
        crate::ptrace::syscall_exit(&mut frame, nr, None);
        set_task(FAKE_TASK);
        if signal_pending_of(SIB_TASK) & sig_bit(SIGTRAP) == 0 {
            return Err("the step over a system call did not trap");
        }
        if !run(SIB_TASK) || !crate::ptrace::is_task_ptrace_stopped(SIB_TASK) {
            return Err("the step's SIGTRAP did not stop the tracee");
        }
        let info = siginfo(SIB_TID)?;
        #[cfg(target_arch = "x86_64")]
        let want = (1, 0x40_1000u64);
        #[cfg(not(target_arch = "x86_64"))]
        let want = (0, 0u64);
        let mut addr = [0u8; 8];
        addr.copy_from_slice(&info[16..24]);
        if word(&info, 0) != SIGTRAP as i32 || (word(&info, 8), u64::from_ne_bytes(addr)) != want {
            return Err("the step's SIGTRAP has the wrong siginfo");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ptrace_step_over_a_syscall_traps);

/// PTRACE_SECCOMP_GET_FILTER returns a filter's program as the thread gave it,
/// counted from the oldest (`ENOENT` past the newest), and its length;
/// PTRACE_SECCOMP_GET_METADATA its flags, in no fewer than 8 bytes
/// (`EINVAL`). PTRACE_GET_RSEQ_CONFIGURATION is EIO, as on a kernel without
/// rseq.
fn smoke_abi_ptrace_seccomp_filters_and_rseq() -> TestResult {
    use crate::ptrace::{
        PTRACE_GET_RSEQ_CONFIGURATION, PTRACE_SECCOMP_GET_FILTER, PTRACE_SECCOMP_GET_METADATA,
    };
    // ld [0] (nr); ret ALLOW
    let prog: [u64; 2] = [
        0x20,
        0x06 | (u64::from(crate::seccomp::SECCOMP_RET_ALLOW) << 32),
    ];
    let result = with_tracee(|| {
        set_task(SIB_TASK);
        let fprog: [u64; 2] = [2, prog.as_ptr() as u64];
        // seccomp(SECCOMP_SET_MODE_FILTER), as a thread with CAP_SYS_ADMIN.
        let attached = call(Syscall::Seccomp.raw(), a2(1, 0, fprog.as_ptr() as u64));
        set_task(FAKE_TASK);
        if attached != Some(0) {
            return Err("the thread could not attach a filter");
        }
        trap_seized(0)?;
        let mut got = [0u64; 2];
        if ptrace(PTRACE_SECCOMP_GET_FILTER, SIB_TID, 0, 0) != Some(2)
            || ptrace(
                PTRACE_SECCOMP_GET_FILTER,
                SIB_TID,
                0,
                got.as_mut_ptr() as u64,
            ) != Some(2)
            || got != prog
        {
            return Err("PTRACE_SECCOMP_GET_FILTER did not return the program as given");
        }
        if ptrace(PTRACE_SECCOMP_GET_FILTER, SIB_TID, 1, 0) != Some(ENOENT) {
            return Err("a filter past the newest is not ENOENT");
        }
        let mut md = [0u64, 7];
        if ptrace(
            PTRACE_SECCOMP_GET_METADATA,
            SIB_TID,
            4,
            md.as_mut_ptr() as u64,
        ) != Some(EINVAL)
        {
            return Err("metadata in fewer than 8 bytes is not EINVAL");
        }
        if ptrace(
            PTRACE_SECCOMP_GET_METADATA,
            SIB_TID,
            64,
            md.as_mut_ptr() as u64,
        ) != Some(16)
            || md != [0, 0]
        {
            return Err("PTRACE_SECCOMP_GET_METADATA did not give the filter's flags");
        }
        let mut conf = [0u8; 24];
        if ptrace(
            PTRACE_GET_RSEQ_CONFIGURATION,
            SIB_TID,
            24,
            conf.as_mut_ptr() as u64,
        ) != Some(EIO)
        {
            return Err("PTRACE_GET_RSEQ_CONFIGURATION is not EIO without rseq");
        }
        Ok(())
    });
    crate::seccomp::release_task(SIB_TASK);
    result
}
kernel_test_in!("syscall_abi", smoke_abi_ptrace_seccomp_filters_and_rseq);

/// Syscall user dispatch (x86_64; arm64 has no generic entry, so EINVAL): the
/// prctl's checks, a call from outside the allowed range turned into SIGSYS
/// `SYS_USER_DISPATCH` with the call rolled back, and the tracer's view and
/// change of the setting with PTRACE_{GET,SET}_SYSCALL_USER_DISPATCH_CONFIG.
fn smoke_abi_ptrace_syscall_user_dispatch() -> TestResult {
    let prctl = |mode: u64, offset: u64, len: u64, selector: u64| {
        set_task(SIB_TASK);
        let r = call(Syscall::Prctl.raw(), a4(59, mode, offset, len, selector));
        set_task(FAKE_TASK);
        r
    };
    let result = with_tracee(|| {
        #[cfg(not(target_arch = "x86_64"))]
        {
            use crate::ptrace::PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG;
            let mut cfg = [0u64; 4];
            let at = cfg.as_mut_ptr() as u64;
            trap_seized(0)?;
            if prctl(1, 0x40_0000, 0x1000, 0) != Some(EINVAL)
                || ptrace(PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG, SIB_TID, 32, at) != Some(EINVAL)
            {
                return Err("syscall user dispatch is not EINVAL without generic entry");
            }
            Ok(())
        }
        #[cfg(target_arch = "x86_64")]
        {
            use crate::ptrace::{
                PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG, PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG,
            };
            const SIGSYS: u32 = 31;
            const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
            let checks = [
                prctl(0, 1, 0, 0),
                prctl(2, 0x1000, 0, 0),
                prctl(3, 0, 0, 0),
                prctl(1, 0x40_0000, 0x1000, 1 << 47),
            ];
            if checks != [Some(EINVAL), Some(EINVAL), Some(EINVAL), Some(EFAULT)] {
                return Err("PR_SET_SYSCALL_USER_DISPATCH did not check its arguments");
            }
            let (nr, _) = CALLS;
            // The frame's call is made from 0x40_1000.
            let mut frame = RegFrame::syscall(nr, 0);
            if prctl(1, 0x40_0000, 0x2000, 0) != Some(0) {
                return Err("PR_SET_SYSCALL_USER_DISPATCH failed");
            }
            set_task(SIB_TASK);
            let inside = crate::sud::dispatch(&mut frame, nr, AUDIT_ARCH_X86_64);
            set_task(FAKE_TASK);
            if prctl(1, 0x50_0000, 0x1000, 0) != Some(0) {
                return Err("PR_SET_SYSCALL_USER_DISPATCH failed");
            }
            set_task(SIB_TASK);
            let outside = crate::sud::dispatch(&mut frame, nr, AUDIT_ARCH_X86_64);
            let marked = crate::sud::take_on_dispatch();
            set_task(FAKE_TASK);
            if inside || !outside || !marked || frame.ret.map(|r| r.value) != Some(nr) {
                return Err("dispatch did not turn the call from outside its range into SIGSYS");
            }
            if signal_pending_of(SIB_TASK) & sig_bit(SIGSYS) == 0 {
                return Err("a dispatched call queued no SIGSYS");
            }
            crate::handlers::clear_pending_signal_bits(SIB_TASK, sig_bit(SIGSYS));
            trap_seized(0)?;
            let mut cfg = [0u64; 4];
            let at = cfg.as_mut_ptr() as u64;
            if ptrace(PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG, SIB_TID, 16, at) != Some(EINVAL) {
                return Err("a config size other than 32 is not EINVAL");
            }
            if ptrace(PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG, SIB_TID, 32, at) != Some(0)
                || cfg != [1, 0x50_0000, 0x1000, 0]
            {
                return Err("PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG did not read the setting");
            }
            let off = [0u64; 4];
            let off_at = off.as_ptr() as u64;
            if ptrace(PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG, SIB_TID, 32, off_at) != Some(0)
                || crate::sud::config(SIB_TASK) != [0; 4]
            {
                return Err("PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG did not turn dispatch off");
            }
            Ok(())
        }
    });
    crate::sud::release_task(SIB_TASK);
    result
}
kernel_test_in!("syscall_abi", smoke_abi_ptrace_syscall_user_dispatch);

/// PTRACE_GETREGSET of `note` into `buf`: the result and the length used.
fn getregset(note: u64, buf: &mut [u8]) -> (Option<i64>, u64) {
    let mut iov = [buf.as_mut_ptr() as u64, buf.len() as u64];
    let r = ptrace(
        crate::ptrace::PTRACE_GETREGSET,
        SIB_TID,
        note,
        iov.as_mut_ptr() as u64,
    );
    (r, iov[1])
}

/// PTRACE_SETREGSET of `note` from `buf`: the result and the length used.
fn setregset(note: u64, buf: &[u8]) -> (Option<i64>, u64) {
    let mut iov = [buf.as_ptr() as u64, buf.len() as u64];
    let r = ptrace(
        crate::ptrace::PTRACE_SETREGSET,
        SIB_TID,
        note,
        iov.as_mut_ptr() as u64,
    );
    (r, iov[1])
}

/// The x86_64 FP regsets: PTRACE_GETFPREGS / SETFPREGS and `NT_PRFPREG` are
/// the 512-byte legacy region (`xfpregs_get`/`set`: all of it, with an MXCSR
/// the CPU has), `NT_X86_XSTATE` the standard XSAVE image with XCR0 at byte
/// 464 (`xstateregs_get`/`set`: the whole image, in the standard format), and
/// `NT_386_IOPERM` has no bitmap and no `set`. `NT_386_TLS` is not in the
/// 64-bit view.
#[cfg(target_arch = "x86_64")]
fn smoke_abi_ptrace_fp_regsets() -> TestResult {
    use crate::ptrace::{PTRACE_GETFPREGS, PTRACE_SETFPREGS};
    use narf_arch::x86_64::xsave;
    const NT_PRFPREG: u64 = 2;
    const NT_386_TLS: u64 = 0x200;
    const NT_386_IOPERM: u64 = 0x201;
    const NT_X86_XSTATE: u64 = 0x202;
    with_tracee(|| {
        crate::user_task::__test_with_task_fpu(SIB_TASK, || {
            trap_seized(0)?;
            let mut fx = [0u8; 512];
            if ptrace(PTRACE_GETFPREGS, SIB_TID, 0, fx.as_mut_ptr() as u64) != Some(0)
                || fx[0..2] != [0x7f, 0x03]
                || fx[24..28] != 0x1f80u32.to_ne_bytes()
            {
                return Err("PTRACE_GETFPREGS did not give the initial FCW and MXCSR");
            }
            fx[0..2].copy_from_slice(&0x027fu16.to_ne_bytes());
            fx[160..176].copy_from_slice(&[0xab; 16]);
            if ptrace(PTRACE_SETFPREGS, SIB_TID, 0, fx.as_ptr() as u64) != Some(0) {
                return Err("PTRACE_SETFPREGS failed");
            }
            let mut back = [0u8; 512];
            if getregset(NT_PRFPREG, &mut back) != (Some(0), 512)
                || back[0..2] != [0x7f, 0x02]
                || back[160..176] != [0xab; 16]
            {
                return Err("NT_PRFPREG did not show what PTRACE_SETFPREGS wrote");
            }
            let mut bad = fx;
            bad[24..28].copy_from_slice(&0xffff_0000u32.to_ne_bytes());
            if ptrace(PTRACE_SETFPREGS, SIB_TID, 0, bad.as_ptr() as u64) != Some(EINVAL) {
                return Err("an MXCSR the CPU does not have is not EINVAL");
            }
            if setregset(NT_PRFPREG, &fx[..256]).0 != Some(EINVAL)
                || getregset(NT_PRFPREG, &mut back[..12]).0 != Some(EINVAL)
            {
                return Err("a part of the legacy region is not EINVAL");
            }
            if getregset(NT_386_IOPERM, &mut back).0 != Some(ENXIO)
                || setregset(NT_386_IOPERM, &fx).0 != Some(EOPNOTSUPP)
                || getregset(NT_386_TLS, &mut back[..48]).0 != Some(EINVAL)
            {
                return Err("NT_386_IOPERM or NT_386_TLS is not as in the x86_64 view");
            }
            let mask = xsave::task_xfeatures();
            let mut xs = alloc::vec![0u8; 4096];
            if mask == 0 {
                return match getregset(NT_X86_XSTATE, &mut xs).0 {
                    Some(e) if e == ENODEV => Ok(()),
                    _ => Err("NT_X86_XSTATE without XSAVE is not ENODEV"),
                };
            }
            let size = xsave::area_size_for_mask(mask);
            let (r, len) = getregset(NT_X86_XSTATE, &mut xs);
            let mut word = [0u8; 8];
            word.copy_from_slice(&xs[464..472]);
            let xcr0 = u64::from_ne_bytes(word);
            word.copy_from_slice(&xs[512..520]);
            let xfeatures = u64::from_ne_bytes(word);
            if r != Some(0) || len != size as u64 || xcr0 != mask || xfeatures & 3 != 3 {
                return Err("NT_X86_XSTATE is not the standard image with XCR0 at 464");
            }
            if xs[160..176] != [0xab; 16] {
                return Err("NT_X86_XSTATE did not show the SSE state");
            }
            let mut w = xs[..size].to_vec();
            w[520] = 1;
            if setregset(NT_X86_XSTATE, &w).0 != Some(EINVAL) {
                return Err("a compacted XSAVE header is not EINVAL");
            }
            if setregset(NT_X86_XSTATE, &xs[..size - 64]).0 != Some(EFAULT) {
                return Err("a part of the XSAVE image is not EFAULT");
            }
            w[520] = 0;
            w[160..176].copy_from_slice(&[0xcd; 16]);
            if setregset(NT_X86_XSTATE, &w) != (Some(0), size as u64)
                || ptrace(PTRACE_GETFPREGS, SIB_TID, 0, fx.as_mut_ptr() as u64) != Some(0)
                || fx[160..176] != [0xcd; 16]
            {
                return Err("NT_X86_XSTATE did not write the image");
            }
            Ok(())
        })
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("syscall_abi", smoke_abi_ptrace_fp_regsets);

/// Which MXCSR a tracer may write is the CPU's say (`mxcsr_feature_mask`),
/// whatever mask an image written before carries, in the legacy region and in
/// the XSAVE image. One the CPU has is written as given.
#[cfg(target_arch = "x86_64")]
fn smoke_abi_ptrace_mxcsr_is_held_to_the_cpu() -> TestResult {
    use crate::ptrace::{PTRACE_GETFPREGS, PTRACE_SETFPREGS};
    use narf_arch::x86_64::xsave;
    const NT_X86_XSTATE: u64 = 0x202;
    // Every exception masked, flush to zero; and the same with bit 31.
    const HAS: u32 = 0x9f80;
    const LACKS: u32 = 0x8000_9f80;
    with_tracee(|| {
        crate::user_task::__test_with_task_fpu(SIB_TASK, || {
            trap_seized(0)?;
            let mut fx = [0u8; 512];
            if ptrace(PTRACE_GETFPREGS, SIB_TID, 0, fx.as_mut_ptr() as u64) != Some(0) {
                return Err("PTRACE_GETFPREGS failed");
            }
            fx[24..28].copy_from_slice(&HAS.to_ne_bytes());
            fx[28..32].copy_from_slice(&u32::MAX.to_ne_bytes());
            if ptrace(PTRACE_SETFPREGS, SIB_TID, 0, fx.as_ptr() as u64) != Some(0) {
                return Err("an MXCSR the CPU has was refused");
            }
            let mut bad = fx;
            bad[24..28].copy_from_slice(&LACKS.to_ne_bytes());
            if ptrace(PTRACE_SETFPREGS, SIB_TID, 0, bad.as_ptr() as u64) != Some(EINVAL) {
                return Err("an image's own mask let an MXCSR in that the CPU does not have");
            }
            if ptrace(PTRACE_GETFPREGS, SIB_TID, 0, bad.as_mut_ptr() as u64) != Some(0)
                || bad[24..28] != HAS.to_ne_bytes()
            {
                return Err("the MXCSR is not the last one that was accepted");
            }
            let mask = xsave::task_xfeatures();
            if mask == 0 {
                return Ok(());
            }
            let size = xsave::area_size_for_mask(mask);
            let mut xs = alloc::vec![0u8; size];
            if getregset(NT_X86_XSTATE, &mut xs).0 != Some(0) {
                return Err("NT_X86_XSTATE could not be read");
            }
            xs[28..32].copy_from_slice(&u32::MAX.to_ne_bytes());
            if setregset(NT_X86_XSTATE, &xs).0 != Some(0) {
                return Err("an XSAVE image with an MXCSR the CPU has was refused");
            }
            xs[24..28].copy_from_slice(&LACKS.to_ne_bytes());
            if setregset(NT_X86_XSTATE, &xs).0 != Some(EINVAL) {
                return Err("an XSAVE image let an MXCSR in that the CPU does not have");
            }
            Ok(())
        })
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("syscall_abi", smoke_abi_ptrace_mxcsr_is_held_to_the_cpu);

/// The i386 view of a thread that trapped in compatibility mode
/// (`task_user_regset_view`): `user_regs_struct32`, the i387 `NT_PRFPREG`
/// (`fpregs_get`/`set`), `NT_PRXFPREG` and `NT_386_TLS`; and the TLS
/// descriptors through PTRACE_{GET,SET}_THREAD_AREA (`do_get_thread_area`,
/// `do_set_thread_area`).
#[cfg(target_arch = "x86_64")]
fn smoke_abi_ptrace_i386_view() -> TestResult {
    use crate::ptrace::{
        user_regs_struct, PTRACE_GETREGS, PTRACE_GET_THREAD_AREA, PTRACE_SET_THREAD_AREA,
    };
    use narf_arch::x86_64::segments::UserDesc;
    const NT_PRSTATUS: u64 = 1;
    const NT_PRFPREG: u64 = 2;
    const NT_386_TLS: u64 = 0x200;
    const NT_PRXFPREG: u64 = 0x46e6_2b7f;
    const NR: u64 = 20; // i386 getpid
    let w32 = |b: &[u8], i: usize| {
        u32::from_ne_bytes([b[i * 4], b[i * 4 + 1], b[i * 4 + 2], b[i * 4 + 3]])
    };
    with_tracee(|| {
        crate::user_task::__test_with_task_fpu(SIB_TASK, || {
            trap_seized(PTRACE_O_TRACESYSGOOD)?;
            resume(PTRACE_SYSCALL)?;
            let mut frame = RegFrame::syscall(NR, 0);
            frame.ia32 = true;
            frame.state.rbx = 0x1234_5678_9abc_def0;
            enter(&mut frame, NR)?;
            let mut regs = [0u8; 68];
            if getregset(NT_PRSTATUS, &mut regs) != (Some(0), 68)
                || w32(&regs, 0) != 0x9abc_def0
                || w32(&regs, 11) != NR as u32
                || w32(&regs, 13) != 0x23
            {
                return Err("NT_PRSTATUS of an i386 thread is not user_regs_struct32");
            }
            regs[0..4].copy_from_slice(&0x1122_3344u32.to_ne_bytes());
            regs[24..28].copy_from_slice(&(-2i32).to_ne_bytes());
            let mut full = user_regs_struct::default();
            if setregset(NT_PRSTATUS, &regs) != (Some(0), 68)
                || ptrace(PTRACE_GETREGS, SIB_TID, 0, &mut full as *mut _ as u64) != Some(0)
                || full.rbx != 0x1122_3344
                || full.rax != (-2i64) as u64
            {
                return Err("a write of user_regs_struct32 did not reach the registers");
            }
            let desc = UserDesc {
                entry_number: 12,
                base_addr: 0x5000,
                limit: 0xfffff,
                // seg_32bit, limit_in_pages, useable
                flags: 1 | 0x10 | 0x40,
            }
            .to_bytes();
            if ptrace(
                PTRACE_SET_THREAD_AREA,
                SIB_TID,
                u64::MAX,
                desc.as_ptr() as u64,
            ) != Some(EIO)
                || ptrace(PTRACE_SET_THREAD_AREA, SIB_TID, 11, desc.as_ptr() as u64) != Some(EINVAL)
                || ptrace(PTRACE_SET_THREAD_AREA, SIB_TID, 12, desc.as_ptr() as u64) != Some(0)
            {
                return Err("PTRACE_SET_THREAD_AREA did not check its slot");
            }
            let mut got = [0u8; 16];
            if ptrace(PTRACE_GET_THREAD_AREA, SIB_TID, 12, got.as_mut_ptr() as u64) != Some(0)
                || UserDesc::from_bytes(got).base_addr != 0x5000
                || UserDesc::from_bytes(got).limit != 0xfffff
            {
                return Err("PTRACE_GET_THREAD_AREA did not read the descriptor back");
            }
            let mut tls = [0u8; 48];
            if getregset(NT_386_TLS, &mut tls) != (Some(0), 48)
                || w32(&tls, 0) != 12
                || w32(&tls, 1) != 0x5000
                || w32(&tls, 4) != 13
            {
                return Err("NT_386_TLS did not show the descriptors");
            }
            let mut env = [0u8; 108];
            if getregset(NT_PRFPREG, &mut env) != (Some(0), 108)
                || w32(&env, 0) != 0xffff_037f
                || w32(&env, 2) != 0xffff_ffff
            {
                return Err("the i387 NT_PRFPREG is not the converted FXSAVE image");
            }
            if setregset(NT_PRFPREG, &env[..100]).0 != Some(EINVAL) {
                return Err("a part of the i387 regset is not EINVAL");
            }
            let mut fx = [0u8; 512];
            if getregset(NT_PRXFPREG, &mut fx) != (Some(0), 512) || fx[0..2] != [0x7f, 0x03] {
                return Err("NT_PRXFPREG is not the legacy region");
            }
            Ok(())
        })
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("syscall_abi", smoke_abi_ptrace_i386_view);

/// PTRACE_ARCH_PRCTL (`do_arch_prctl_64` on another task): the FS and GS
/// bases, a selector of 0 with a base set, EPERM past user space, EINVAL for
/// the options only the system call has.
#[cfg(target_arch = "x86_64")]
fn smoke_abi_ptrace_arch_prctl() -> TestResult {
    use crate::ptrace::{user_regs_struct, PTRACE_ARCH_PRCTL, PTRACE_PEEKUSER};
    use core::mem::offset_of;
    const ARCH_SET_GS: u64 = 0x1001;
    const ARCH_SET_FS: u64 = 0x1002;
    const ARCH_GET_FS: u64 = 0x1003;
    const ARCH_GET_CPUID: u64 = 0x1011;
    with_tracee(|| {
        trap_seized(0)?;
        let mut out = 0u64;
        let mut fs = 1u64;
        if ptrace(PTRACE_ARCH_PRCTL, SIB_TID, 0x7000_0000, ARCH_SET_FS) != Some(0)
            || ptrace(
                PTRACE_ARCH_PRCTL,
                SIB_TID,
                &mut out as *mut u64 as u64,
                ARCH_GET_FS,
            ) != Some(0)
            || out != 0x7000_0000
            || ptrace(
                PTRACE_PEEKUSER,
                SIB_TID,
                offset_of!(user_regs_struct, fs) as u64,
                &mut fs as *mut u64 as u64,
            ) != Some(0)
            || fs != 0
        {
            return Err("PTRACE_ARCH_PRCTL did not set and read the FS base");
        }
        if ptrace(PTRACE_ARCH_PRCTL, SIB_TID, 1 << 47, ARCH_SET_GS) != Some(EPERM)
            || ptrace(PTRACE_ARCH_PRCTL, SIB_TID, 0, ARCH_GET_CPUID) != Some(EINVAL)
        {
            return Err("PTRACE_ARCH_PRCTL did not refuse a bad base or option");
        }
        Ok(())
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("syscall_abi", smoke_abi_ptrace_arch_prctl);

/// The arm64 regsets: `NT_PRFPREG` is `user_fpsimd_state` of the FP/SIMD
/// state the trap frame holds, written back into it when the thread leaves
/// the stop (`fpr_get`/`fpr_set`); `NT_ARM_TLS` is TPIDR_EL0 and a zero
/// TPIDR2_EL0; `NT_ARM_SYSTEM_CALL` the system call the thread makes
/// (`system_call_set`); `NT_ARM_PAC_MASK` the PAC bits of a user address,
/// with no `set`. The SVE, SME, FPMR, POE, GCS and tagged-address regsets are
/// EINVAL, as on a CPU or kernel without them, and so are PEEKMTETAGS of
/// memory without tags.
#[cfg(not(target_arch = "x86_64"))]
fn smoke_abi_ptrace_arm64_regsets() -> TestResult {
    use crate::ptrace::{Entry, PTRACE_PEEKMTETAGS};
    const NT_PRFPREG: u64 = 2;
    const NT_ARM_TLS: u64 = 0x401;
    const NT_ARM_SYSTEM_CALL: u64 = 0x404;
    const NT_ARM_SVE: u64 = 0x405;
    const NT_ARM_PAC_MASK: u64 = 0x406;
    const NT_ARM_TAGGED_ADDR_CTRL: u64 = 0x409;
    const NT_ARM_ZA: u64 = 0x40c;
    const NT_ARM_FPMR: u64 = 0x40e;
    const NT_ARM_POE: u64 = 0x40f;
    let (nr, other) = CALLS;
    with_tracee(|| {
        trap_seized(PTRACE_O_TRACESYSGOOD)?;
        resume(PTRACE_SYSCALL)?;
        let mut frame = RegFrame::syscall(nr, 0);
        frame.fp = alloc::vec![0u8; crate::syscall::USER_FP_BYTES];
        frame.fp[..16].copy_from_slice(&[0x11; 16]);
        frame.fp[512..520].copy_from_slice(&0x0300_0000u64.to_ne_bytes()); // fpcr
        frame.fp[520..528].copy_from_slice(&0x1fu64.to_ne_bytes()); // fpsr
        enter(&mut frame, nr)?;
        let mut st = [0u8; 528];
        let w32 =
            |b: &[u8], at: usize| u32::from_ne_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
        if getregset(NT_PRFPREG, &mut st) != (Some(0), 528)
            || st[..16] != [0x11; 16]
            || w32(&st, 512) != 0x1f
            || w32(&st, 516) != 0x0300_0000
        {
            return Err("NT_PRFPREG is not user_fpsimd_state of the trap's FP/SIMD state");
        }
        st[16..32].copy_from_slice(&[0x22; 16]);
        if setregset(NT_PRFPREG, &st[..32]) != (Some(0), 32) {
            return Err("a part of NT_PRFPREG could not be written");
        }
        let mut tls = [0u8; 16];
        if getregset(NT_ARM_TLS, &mut tls) != (Some(0), 16) || tls[8..] != [0; 8] {
            return Err("NT_ARM_TLS is not TPIDR_EL0 and a zero TPIDR2_EL0");
        }
        let mut sc = [0u8; 4];
        if getregset(NT_ARM_SYSTEM_CALL, &mut sc) != (Some(0), 4) || w32(&sc, 0) != nr as u32 {
            return Err("NT_ARM_SYSTEM_CALL is not the system call");
        }
        if setregset(NT_ARM_SYSTEM_CALL, &(other as u32).to_ne_bytes()) != (Some(0), 4) {
            return Err("NT_ARM_SYSTEM_CALL could not be written");
        }
        let mut big = [0u8; 4096];
        for note in [
            NT_ARM_SVE,
            NT_ARM_ZA,
            NT_ARM_FPMR,
            NT_ARM_POE,
            NT_ARM_TAGGED_ADDR_CTRL,
        ] {
            if getregset(note, &mut big[..16]).0 != Some(EINVAL) {
                return Err("a regset of a feature NARF has not is not EINVAL");
            }
        }
        let paca = crate::hwcap::hwcaps().0 & (1 << 30) != 0;
        let mut mask = [0u8; 16];
        match getregset(NT_ARM_PAC_MASK, &mut mask) {
            (Some(0), 16) if paca && mask[..8] == 0x007f_0000_0000_0000u64.to_ne_bytes() => {}
            (Some(e), _) if !paca && e == EINVAL => {}
            _ => return Err("NT_ARM_PAC_MASK is not the PAC bits of a 48-bit address"),
        }
        if paca && setregset(NT_ARM_PAC_MASK, &mask).0 != Some(EOPNOTSUPP) {
            return Err("NT_ARM_PAC_MASK has a set");
        }
        let mte = crate::hwcap::hwcaps().1 & (1 << 18) != 0;
        let mut tags = [0u8; 16];
        let mut iov = [tags.as_mut_ptr() as u64, 16];
        if ptrace(
            PTRACE_PEEKMTETAGS,
            SIB_TID,
            0x40_0000,
            iov.as_mut_ptr() as u64,
        ) != Some(EIO)
        {
            return Err("PTRACE_PEEKMTETAGS of memory without tags is not EIO");
        }
        iov[1] = 0;
        let empty = ptrace(
            PTRACE_PEEKMTETAGS,
            SIB_TID,
            0x40_0000,
            iov.as_mut_ptr() as u64,
        );
        if empty != Some(if mte { EFAULT } else { EIO }) {
            return Err("PTRACE_PEEKMTETAGS of no bytes is not as Linux has it");
        }
        if leave_entry(&mut frame, nr, PTRACE_SYSCALL)? != Entry::Run(other)
            || frame.fp[16..32] != [0x22; 16]
            || frame.fp[..16] != [0x11; 16]
        {
            return Err("the thread did not leave the stop with the regsets written");
        }
        Ok(())
    })
}
#[cfg(not(target_arch = "x86_64"))]
kernel_test_in!("syscall_abi", smoke_abi_ptrace_arm64_regsets);

/// arm64 `NT_ARM_HW_BREAK` / `NT_ARM_HW_WATCH` (`hw_break_get`,
/// `hw_break_set`): `dbg_info` is the debug architecture over the slot count,
/// then each slot's address and control as the hardware takes them: an A64
/// breakpoint is 4 bytes whatever its length, a watchpoint's address is
/// aligned to 8 with its byte select moved up. A control of the other kind,
/// of no length, a kernel address, a slot cut in its address and more slots
/// than the CPU has are refused; the slots before keep what they were given.
/// PTRACE_SINGLESTEP and a write both leave the thread something to arm.
#[cfg(not(target_arch = "x86_64"))]
fn smoke_abi_ptrace_arm64_hw_breakpoints() -> TestResult {
    use crate::ptrace::{hwdebug, Entry, PTRACE_SINGLESTEP};
    const BREAK: u64 = 0x402;
    const WATCH: u64 = 0x403;
    /// Enabled, EL0, the type, the byte select.
    const fn ctrl(ty: u32, bas: u32) -> u32 {
        1 | (2 << 1) | (ty << 3) | (bas << 5)
    }
    fn state(slots: &[(u64, u32)]) -> alloc::vec::Vec<u8> {
        let mut out = alloc::vec![0u8; 8];
        for (addr, ctrl) in slots {
            out.extend_from_slice(&addr.to_ne_bytes());
            out.extend_from_slice(&ctrl.to_ne_bytes());
            out.extend_from_slice(&[0; 4]);
        }
        out
    }
    let slot = |b: &[u8], n: usize| {
        let at = 8 + 16 * n;
        (
            u64::from_ne_bytes(b[at..at + 8].try_into().unwrap_or([0; 8])),
            u32::from_ne_bytes(b[at + 8..at + 12].try_into().unwrap_or([0; 4])),
        )
    };
    let (brps, wrps, arch) = narf_arch::aarch64::debug::slots();
    let (nr, _) = CALLS;
    hwdebug::release(SIB_TASK);
    let result = with_tracee(|| {
        trap_seized(PTRACE_O_TRACESYSGOOD)?;
        resume(PTRACE_SYSCALL)?;
        let mut frame = RegFrame::syscall(nr, 0);
        enter(&mut frame, nr)?;
        let mut st = [0u8; 264];
        if getregset(BREAK, &mut st) != (Some(0), 264)
            || u32::from_ne_bytes([st[0], st[1], st[2], st[3]])
                != (u32::from(arch) << 8) | brps as u32
            || st[4..].iter().any(|&b| b != 0)
        {
            return Err("NT_ARM_HW_BREAK is not the debug architecture, slots and none set");
        }
        if getregset(WATCH, &mut st[..12]) != (Some(0), 12) || st[0] as usize != wrps {
            return Err("a short NT_ARM_HW_WATCH read is not its first bytes");
        }
        // An 8-byte instruction breakpoint is a 4-byte one.
        let bp = state(&[(0x40_1000, ctrl(0, 0xff))]);
        if setregset(BREAK, &bp) != (Some(0), 24) {
            return Err("a breakpoint could not be set");
        }
        if getregset(BREAK, &mut st) != (Some(0), 264) || slot(&st, 0) != (0x40_1000, ctrl(0, 0xf))
        {
            return Err("a breakpoint is not 4 bytes at its address");
        }
        // A 4-byte store watchpoint at 4 mod 8: the high half of its word.
        let wp = state(&[(0x40_2004, ctrl(2, 0xf))]);
        if setregset(WATCH, &wp) != (Some(0), 24) {
            return Err("a watchpoint could not be set");
        }
        if getregset(WATCH, &mut st) != (Some(0), 264) || slot(&st, 0) != (0x40_2000, ctrl(2, 0xf0))
        {
            return Err("a watchpoint is not aligned with its byte select moved");
        }
        if hwdebug::__test_hw(SIB_TASK)
            != (
                alloc::vec![(0x40_1000, ctrl(0, 0xf))],
                alloc::vec![(0x40_2000, ctrl(2, 0xf0))],
            )
        {
            return Err("the slots the thread arms are not the enabled ones");
        }
        let refused = [
            (
                BREAK,
                state(&[(0x40_1000, ctrl(2, 0xf))]),
                "a breakpoint of a store",
            ),
            (
                WATCH,
                state(&[(0x40_2000, ctrl(0, 0xf))]),
                "a watchpoint of an instruction",
            ),
            (
                BREAK,
                state(&[(0x40_1000, ctrl(0, 0))]),
                "a breakpoint of no length",
            ),
            (
                BREAK,
                state(&[(0xffff_0000_0000_0000, 0)]),
                "a kernel breakpoint",
            ),
            (BREAK, alloc::vec![0u8; 12], "a slot cut in its address"),
        ];
        for (note, buf, _what) in refused {
            if setregset(note, &buf).0 != Some(EINVAL) {
                return Err("a breakpoint Linux refuses was taken");
            }
        }
        let _ = getregset(BREAK, &mut st);
        if slot(&st, 0) != (0x40_1000, ctrl(0, 0xf)) {
            return Err("a refused control changed the breakpoint");
        }
        // Slot 1 takes its address, slot 2 is cut in it: slot 1 keeps it, a
        // disabled 4-byte breakpoint.
        let mut two = state(&[(0x40_1000, ctrl(0, 0xf)), (0x40_3000, 0)]);
        two.extend_from_slice(&[0; 4]);
        if setregset(BREAK, &two).0 != Some(EINVAL) {
            return Err("a slot cut in its address was taken");
        }
        let _ = getregset(BREAK, &mut st);
        if slot(&st, 1) != (0x40_3000, ctrl(0, 0xf) & !1) {
            return Err("the slots before an error did not keep what they were given");
        }
        // More slots than the CPU has: ENOSPC at the first it has not.
        if brps < 16 {
            let all: alloc::vec::Vec<(u64, u32)> = (0..16).map(|_| (0, 0)).collect();
            if setregset(BREAK, &state(&all)).0 != Some(ENOSPC) {
                return Err("more breakpoints than the CPU has were taken");
            }
        }
        if crate::ptrace::__test_trap_debug(SIB_TID) != Some((true, false)) {
            return Err("a breakpoint write left the thread nothing to arm");
        }
        // PTRACE_SINGLESTEP: it steps (`MDSCR_EL1.SS`) when it leaves.
        if ptrace(PTRACE_SINGLESTEP, SIB_TID, 0, 0) != Some(0)
            || crate::ptrace::__test_trap_debug(SIB_TID) != Some((true, true))
        {
            return Err("PTRACE_SINGLESTEP left the thread no stepping to arm");
        }
        set_task(SIB_TASK);
        let entry = crate::ptrace::__test_entry_after_trap(&mut frame, nr);
        set_task(FAKE_TASK);
        if entry != Entry::Run(nr)
            || crate::ptrace::__test_trap_debug(SIB_TID) != Some((false, true))
        {
            return Err("the thread did not take its breakpoints and stepping when it left");
        }
        Ok(())
    });
    hwdebug::release(SIB_TASK);
    result
}
#[cfg(not(target_arch = "x86_64"))]
kernel_test_in!("syscall_abi", smoke_abi_ptrace_arm64_hw_breakpoints);

/// x86 `u_debugreg` (`ptrace_get_debugreg` / `ptrace_set_debugreg`): DR0..DR3
/// are the thread's breakpoint addresses, DR6 its virtual DR6 in the CPU's
/// polarity, DR7 what the tracer last wrote; DR4 and DR5 read 0 and are EIO to
/// write. A breakpoint must be on user addresses and aligned to its length,
/// an instruction one is one byte, and I/O breakpoints are not ptrace's: each
/// is EINVAL, and a DR7 write that fails changes nothing that is enabled.
#[cfg(target_arch = "x86_64")]
fn smoke_abi_ptrace_debug_registers() -> TestResult {
    use crate::ptrace::{PTRACE_PEEKUSER, PTRACE_POKEUSER};
    const DR: u64 = 848;
    let peek = |n: u64| {
        let mut word = 0u64;
        (ptrace(
            PTRACE_PEEKUSER,
            SIB_TID,
            DR + 8 * n,
            &mut word as *mut u64 as u64,
        ) == Some(0))
        .then_some(word)
    };
    let poke = |n: u64, value: u64| ptrace(PTRACE_POKEUSER, SIB_TID, DR + 8 * n, value);
    // Breakpoint 0: a 4-byte write watchpoint (L0, R/W 01, LEN 11).
    const WATCH0: u64 = 1 | (0xd << 16);
    let (nr, _) = CALLS;
    with_tracee(|| {
        crate::ptrace::debugreg::__test_reset(SIB_TASK);
        trap_seized(0)?;
        resume(PTRACE_SYSCALL)?;
        let mut frame = RegFrame::syscall(nr, 0);
        enter(&mut frame, nr)?;
        let all: alloc::vec::Vec<Option<u64>> = (0..8).map(peek).collect();
        if all
            != [
                Some(0),
                Some(0),
                Some(0),
                Some(0),
                Some(0),
                Some(0),
                Some(0xFFFF_0FF0),
                Some(0),
            ]
        {
            return Err("a thread's debug registers do not start as Linux's");
        }
        if poke(4, 1) != Some(EIO) || poke(5, 1) != Some(EIO) {
            return Err("DR4 or DR5 could be written");
        }
        if poke(0, 0xffff_8000_0000_0000) != Some(EINVAL)
            || poke(0, 0x7fff_ffff_f000) != Some(EINVAL)
        {
            return Err("a breakpoint on a kernel address was taken");
        }
        if poke(0, 0x40_1003) != Some(0) || poke(7, WATCH0) != Some(EINVAL) || peek(7) != Some(0) {
            return Err("a 4-byte watchpoint on an unaligned address was taken");
        }
        if poke(0, 0x40_1000) != Some(0)
            || poke(7, WATCH0) != Some(0)
            || peek(7) != Some(WATCH0)
            || peek(0) != Some(0x40_1000)
        {
            return Err("a 4-byte write watchpoint could not be set");
        }
        if poke(0, 0x40_1002) != Some(EINVAL) || peek(0) != Some(0x40_1000) {
            return Err("an enabled watchpoint moved to an unaligned address");
        }
        // Breakpoint 1, an instruction breakpoint: LEN 01 is refused.
        if poke(7, WATCH0 | (1 << 2) | (0x4 << 20)) != Some(EINVAL) {
            return Err("an instruction breakpoint longer than a byte was taken");
        }
        // Breakpoint 2 as an I/O breakpoint (R/W 10).
        if poke(7, WATCH0 | (1 << 4) | (0x2 << 24)) != Some(EINVAL) {
            return Err("an I/O breakpoint was taken");
        }
        if poke(1, 0x40_2001) != Some(0) || poke(7, WATCH0 | (1 << 2)) != Some(0) {
            return Err("an instruction breakpoint could not be set");
        }
        // The CPU runs the thread with the enabled ones, globally enabled,
        // with GE (`encode_dr7`).
        let want = ([0x40_1000, 0x40_2001, 0, 0], 0xd_0000 | 2 | 8 | 0x200);
        if crate::ptrace::debugreg::__test_hw(SIB_TASK) != want {
            return Err("the thread's DR7 is not encode_dr7 of its breakpoints");
        }
        if poke(6, 0xFFFF_0FF1) != Some(0) || peek(6) != Some(0xFFFF_0FF1) {
            return Err("DR6 did not read back what was written");
        }
        if !crate::ptrace::__test_trap_debug(SIB_TID).is_some_and(|d| d.written && d.dr6 == 1) {
            return Err("the stop does not hold the written debug state for the thread");
        }
        // Exec leaves none (`flush_ptrace_hw_breakpoint`).
        crate::ptrace::debugreg::flush_current(SIB_TASK);
        if peek(0) != Some(0) || peek(7) != Some(0) {
            return Err("exec kept the thread's breakpoints");
        }
        leave_entry(&mut frame, nr, PTRACE_CONT)?;
        Ok(())
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("syscall_abi", smoke_abi_ptrace_debug_registers);

/// `exc_debug_user`: a step is TRAP_TRACE, a breakpoint the thread has
/// enabled TRAP_HWBKPT and its bit in the virtual DR6, an instruction one
/// resumes with RF set, and is put off by a step that came with it; an icebp
/// (no reason) is TRAP_BRKPT; a #DB with no reason a signal is for raises
/// none.
#[cfg(target_arch = "x86_64")]
fn smoke_abi_ptrace_debug_trap_reasons() -> TestResult {
    use crate::ptrace::debugreg::{user_trap, UserTrap};
    const STEP: u64 = 0x4000;
    // Breakpoint 0 a write watchpoint, 1 an instruction breakpoint.
    const DR7: u64 = 2 | (0xd << 16) | 8 | 0x200;
    let t = |virtual_dr6, code, resume| UserTrap {
        virtual_dr6,
        code,
        resume,
    };
    let cases = [
        ((STEP, 0), t(STEP, Some(2), false)),
        ((1, DR7), t(1, Some(4), false)),
        ((2, DR7), t(2, Some(4), true)),
        ((2 | STEP, DR7), t(STEP, Some(2), false)),
        ((1 | STEP, DR7), t(1 | STEP, Some(2), false)),
        ((0, DR7), t(0, Some(1), false)),
        ((4, DR7), t(0, Some(4), false)),
        ((0x800, DR7), t(0, None, false)),
    ];
    for ((dr6, dr7), want) in cases {
        if user_trap(dr6, dr7) != want {
            return TestResult::Fail("a #DB was not read as exc_debug_user reads it");
        }
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("syscall_abi", smoke_abi_ptrace_debug_trap_reasons);

/// PTRACE_SINGLEBLOCK sets TF and asks for block stepping
/// (`user_enable_block_step`), which the next request ends; PTRACE_DETACH
/// clears stepping (`ptrace_disable`), and a thread let go keeps the registers
/// its tracer wrote, as Linux's `pt_regs` do.
#[cfg(target_arch = "x86_64")]
fn smoke_abi_ptrace_singleblock_and_detach() -> TestResult {
    use crate::ptrace::{
        user_regs_struct, Entry, PTRACE_DETACH, PTRACE_GETREGS, PTRACE_SETREGS, PTRACE_SINGLEBLOCK,
        PTRACE_SYSEMU_SINGLESTEP,
    };
    const TF: u64 = 0x100;
    let (nr, other) = CALLS;
    with_tracee(|| {
        trap_seized(0)?;
        resume(PTRACE_SYSCALL)?;
        let mut frame = RegFrame::syscall(nr, 0);
        enter(&mut frame, nr)?;
        if ptrace(PTRACE_SINGLEBLOCK, SIB_TID, 0, 0) != Some(0)
            || !crate::ptrace::__test_trap_debug(SIB_TID).is_some_and(|d| d.blockstep)
        {
            return Err("PTRACE_SINGLEBLOCK did not ask for block stepping");
        }
        set_task(SIB_TASK);
        let _ = crate::ptrace::__test_entry_after_trap(&mut frame, nr);
        set_task(FAKE_TASK);
        if frame.state.rflags & TF == 0 {
            return Err("PTRACE_SINGLEBLOCK did not set TF");
        }
        // It traps again, and goes on stepping into the entry stop of a
        // PTRACE_SYSEMU_SINGLESTEP, with the TF of the step.
        if ptrace(PTRACE_INTERRUPT, SIB_TID, 0, 0) != Some(0) || !run(SIB_TASK) {
            return Err("the tracee did not trap again");
        }
        resume(PTRACE_SYSEMU_SINGLESTEP)?;
        set_task(SIB_TASK);
        let entry = crate::ptrace::syscall_entry(&mut frame, nr, false);
        set_task(FAKE_TASK);
        if entry != Entry::Skip || !crate::ptrace::is_task_ptrace_stopped(SIB_TASK) {
            return Err("PTRACE_SYSEMU_SINGLESTEP did not stop at the entry");
        }
        if crate::ptrace::__test_trap_debug(SIB_TID).is_none_or(|d| d.blockstep) {
            return Err("block stepping outlived PTRACE_SINGLEBLOCK");
        }
        let mut regs = user_regs_struct::default();
        let at = &mut regs as *mut user_regs_struct as u64;
        if ptrace(PTRACE_GETREGS, SIB_TID, 0, at) != Some(0) {
            return Err("PTRACE_GETREGS failed");
        }
        regs.orig_rax = other;
        regs.rdi = 7;
        if ptrace(PTRACE_SETREGS, SIB_TID, 0, at) != Some(0)
            || ptrace(PTRACE_DETACH, SIB_TID, 0, 0) != Some(0)
        {
            return Err("the tracer could not write the registers and detach");
        }
        set_task(SIB_TASK);
        let entry = crate::ptrace::__test_entry_after_trap(&mut frame, nr);
        set_task(FAKE_TASK);
        if entry != Entry::Run(other) || frame.state.rdi != 7 {
            return Err("a thread let go lost the registers its tracer wrote");
        }
        if frame.state.rflags & TF != 0 {
            return Err("PTRACE_DETACH left the thread stepping");
        }
        Ok(())
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("syscall_abi", smoke_abi_ptrace_singleblock_and_detach);
