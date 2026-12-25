// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

pub(crate) fn sys_exit_task(ctx: &mut dyn TrapContext) {
    let exit_code = ctx.args().arg0 as u32;
    exit_current_thread_status(ctx, exit_code, ((exit_code & 0xff) << 8) as i32, true);
}

/// The tail of `exit_group(2)`: the calling thread's own exit, after
/// `sys_exit_group` already made the group's PTRACE_EVENT_EXIT report (one
/// `do_exit` per thread, so one report).
pub(crate) fn exit_group_current_thread(ctx: &mut dyn TrapContext) {
    let exit_code = ctx.args().arg0 as u32;
    exit_current_thread_status(ctx, exit_code, ((exit_code & 0xff) << 8) as i32, false);
}

/// `do_exit(signum)` for a thread killed by a signal that only ends IT, not
/// its group — a seccomp `RET_KILL_THREAD` (SIGSYS) or a strict-mode
/// violation (SIGKILL). The status is the killed-by-signal one, so if this is
/// the group's last thread its parent's `wait` sees `WIFSIGNALED`.
pub(crate) fn exit_current_thread(ctx: &mut dyn TrapContext, signum: u32) {
    exit_current_thread_status(ctx, signum, encode_signaled_status(signum, false), true);
}

/// `do_exit(0)` for a thread that another thread's exec has condemned
/// (`do_group_exit` with `group_exec_task` set): no status for the process.
pub(crate) fn exit_condemned_thread(ctx: &mut dyn TrapContext) {
    exit_current_thread_status(ctx, 0, 0, true);
}

/// The end of the thread that called execve, once the group leader's task has
/// taken over from it (`crate::group_exec::hand_over`). It exits as far as its
/// task goes, but nothing has ended for the tracer.
pub(crate) fn exit_thread_for_exec(ctx: &mut dyn TrapContext) -> ! {
    exit_current_thread_status(ctx, 0, 0, false);
    unreachable!("the exit of a thread returned")
}

fn exit_current_thread_status(
    ctx: &mut dyn TrapContext,
    exit_code: u32,
    wstatus: i32,
    report_ptrace_exit: bool,
) {
    // Only the syscall-trace report reads the raw code.
    let _ = exit_code;
    if report_ptrace_exit {
        crate::ptrace::ptrace_report_exit(ctx, wstatus);
    }
    let tid = current_task_id();
    note_traced_thread_exit(tid, wstatus);
    let pid = task_to_pid_raw(tid).unwrap_or(tid);
    #[cfg(feature = "syscall-trace")]
    if crate::syscall::syscall_trace_target_task() {
        use core::fmt::Write;
        let comm = proc_comm_of(pid).unwrap_or_else(|| alloc::string::String::from("?"));
        let _ = writeln!(
            narf_console::ConsoleOnlyWriter,
            "[process-exit] kind=exit tid={} pid={} comm={} code={} wstatus={}",
            tid,
            pid,
            comm,
            exit_code & 0xff,
            wstatus
        );
    }
    stage_thread_exit_termination(pid, tid, wstatus);
    // `do_exit` runs `perf_event_exit_task` before `exit_mm`, where
    // `mm_release` wakes who waits for this thread: a joiner finds its records
    // in the ring. Only on the diverging path, as below.
    if crate::user_task::current_user_task().is_some() && crate::user_task::exit_hook().is_some() {
        crate::perf_event::exit_task(pid, tid);
    }
    // Robust-futex owner-died walk — in-task context, before teardown
    // (see terminate_current_task).
    futex_exit_release(tid);
    // Clear child_tid + wake NOW — Linux `mm_release` order (kernel/fork.c:
    // futex_exit_release, then clear_child_tid, BEFORE exit_files/exit_notify
    // and all other teardown). This is load-bearing for throughput, not just
    // parity: musl's pthread_exit holds the GLOBAL `__thread_list_lock` from
    // userspace until this wake releases it, so everything between syscall
    // entry and this point is a process-wide exit critical section. Firing
    // it from the exit-observer fan-out (after rusage, zombie flip, and the
    // observers registered ahead of it) serialized a 1000-thread exit storm
    // at measured concurrency 1.0 across 16 CPUs. The observer still runs
    // later and no-ops (`take_clear_child_tid` empties the entry).
    // Only on the diverging path: the legacy redirect below can RETURN to
    // user code, which must not keep running on a stack the (now-woken)
    // joiner is free to munmap.
    if crate::user_task::current_user_task().is_some() && crate::user_task::exit_hook().is_some() {
        fire_clear_child_tid_on_exit(pid, tid);
    }
    // Polling-future path: if a UserTaskCtx is installed AND an
    // exit hook is registered, save the user state, mark the
    // reason, and tail-call the hook — which longjmps back into
    // the polling routine.
    if let (Some(uctx), Some(hook)) = (
        crate::user_task::current_user_task(),
        crate::user_task::exit_hook(),
    ) {
        // SAFETY: uctx is valid for as long as the polling routine
        // (its caller, on the same CPU) holds it pinned. We're
        // about to never return.
        // SAFETY: Valid memory or trusted environment
        unsafe {
            let uc = &*uctx;
            ctx.save_user_state(uc.state.get() as *mut u8);
            *uc.exit_reason.get() = crate::user_task::EXIT_REASON_EXITED;
            if narf_scheduler::stackful::user_own_stack_enabled() {
                // own-stack: the poll's EXIT_REASON_EXITED trap-back half is
                // dead — run its exit bookkeeping here before diverging: flip
                // the refcounted task to ZOMBIE (resolvable until reaped) and
                // fan out exit observers (`on_child_exit` drains wstatus +
                // WAKES a wait4-parked parent — without it the parent hangs
                // forever).
                crate::group_exec::finish_exit(ctx, pid, tid);
            }
            hook(uctx);
        }
        // unreachable
    }

    // Legacy redirect-to-landing path (testbin runner uses this).
    let rip = EXIT_LANDING_RIP.load(Ordering::Acquire);
    let rsp = EXIT_LANDING_RSP.load(Ordering::Acquire);
    if rip == 0 {
        ctx.set_return(SyscallReturn::invalid_op());
        return;
    }
    if !ctx.redirect_to_kernel(rip, rsp) {
        // The `syscall` gate cannot rewrite its return into kernel mode (it
        // always leaves through SYSRET). The landing pads installed with
        // `set_exit_landing` are test trampolines that longjmp back into
        // their runner and use no stack, so jump there directly, leaving
        // this syscall's kernel frame behind as the redirect would have.
        #[cfg(target_arch = "x86_64")]
        {
            // SAFETY: `rip` is a landing pad registered through
            // `set_exit_landing` (a `-> !` trampoline in kernel text); the
            // kernel GS is live and IRQs are masked, as at the redirect's
            // kernel-mode `iretq`.
            unsafe {
                core::arch::asm!("cli", options(nomem, nostack));
                let landing: extern "C" fn() -> ! = core::mem::transmute(rip as usize);
                landing();
            }
        }
        // Arch doesn't support redirect; best we can do is mark Ok.
        #[cfg(not(target_arch = "x86_64"))]
        ctx.set_return(SyscallReturn::ok(0));
    }
    // Redirect succeeded → frame rewritten, `iretq` lands in kernel.
}
