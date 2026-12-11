// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `rt_tgsigqueueinfo(tgid, tid, sig, info)` — queue `sig` to thread
/// `tid`. Same pending-bitmask delivery as `rt_sigqueueinfo`.
///
/// Both `tgid` and `tid` are CALLER-namespace pids, exactly like
/// `tgkill(2)`: Linux `kernel/signal.c` `do_rt_tgsigqueueinfo` resolves
/// them via `find_task_by_vpid`, a virtual lookup in the caller's pid
/// namespace. NARF keys delivery on the OUTER pid, so both arguments are
/// translated before use — including the tgid the consistency check
/// compares against, so both sides of that comparison live in outer space.
///
/// Why this is load-bearing: see `sys_rt_sigqueueinfo`. systemd runs under
/// `unshare --pid`; its udevd manager acks each worker's INOTIFY_WATCH_*
/// notification with `sigqueue(inner_pid, SIGUSR1)`. Untranslated, the ack
/// is delivered to whatever process owns that number in the OUTER pid
/// space, the call still returns 0 so nothing is logged, the worker waits
/// forever for its ack, never goes idle, is never reused, and the manager
/// forks fresh workers to the `children_max=18` ceiling.
pub(crate) fn sys_rt_tgsigqueueinfo(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let info = match import_queued_siginfo(a.arg3) {
        Ok(info) => info,
        Err(_) => {
            ctx.set_return(errno_ret(EFAULT));
            return;
        }
    };
    let user_tgid = a.arg0 as i32;
    let user_tid = a.arg1 as i32;
    // Linux rejects both zero and negative identifiers after importing uinfo.
    if user_tgid <= 0 || user_tid <= 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    if siginfo_requires_self_target(info)
        && user_tid != linux_tid_for_task(current_task_id()) as i32
    {
        ctx.set_return(errno_ret(EPERM));
        return;
    }
    let sig = a.arg2 as u32;
    let caller = current_task_id();
    let Some(tgid) = accept_pid_from(caller, user_tgid as u64) else {
        ctx.set_return(errno_ret(ESRCH));
        return;
    };
    // `do_send_specific`: `find_task_by_vpid(pid)` — any thread in the
    // caller's pid namespace, never a raw scheduler TaskId — that must belong
    // to `tgid`, else -ESRCH (see sys_tgkill).
    let Some(target) = find_task_by_vpid(caller, user_tid) else {
        ctx.set_return(errno_ret(ESRCH));
        return;
    };
    if task_to_pid_raw(target).unwrap_or(target) != tgid {
        ctx.set_return(errno_ret(ESRCH));
        return;
    }
    if let Err(errno) = check_kill_permission(caller, sig, target) {
        ctx.set_return(errno_ret(errno));
        return;
    }
    if sig == 0 {
        ctx.set_return(SyscallReturn::ok(0));
        return;
    }
    // Atomic store + pending-bit set — see sys_rt_sigqueueinfo.
    let depth = match sigqueue_deliver_imported(target, sig, info) {
        Some(d) => d,
        None => {
            ctx.set_return(errno_ret(EAGAIN));
            return;
        }
    };
    // Back-pressure — see sys_rt_sigqueueinfo. `depth` comes from the enqueue,
    // so there is no second sigqueue-bucket lock/scan on this send path.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    if depth > SIGQUEUE_BACKPRESSURE_DEPTH {
        narf_scheduler::stackful::request_syscall_backpressure_yield();
    }
    ctx.set_return(SyscallReturn::ok(0));
}
