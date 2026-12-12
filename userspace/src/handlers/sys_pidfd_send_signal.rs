// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `pidfd_send_signal(pidfd, sig, info, flags)` — deliver `sig` to the
/// process referenced by `pidfd` (resolved via the FileOps hook),
/// reusing the same pending-signal queue as `kill(2)`.
///
/// A non-NULL `info` makes this the `rt_sigqueueinfo(2)` of the pidfd world:
/// the caller's `siginfo_t` (`si_code`, `si_pid`, `si_value`) travels with the
/// signal and MUST reach the target's `signalfd` / `sigtimedwait` read. Losing
/// it is not cosmetic — systemd's `pidref_sigqueue()` sends `SI_QUEUE` with
/// `si_pid = getpid()`, and a udev worker's `on_sigusr1` drops any SIGUSR1
/// whose `ssi_pid` is not its manager. With the payload discarded the worker
/// read `ssi_pid == 0`, ignored the manager's acknowledgement, and blocked in
/// `udev_watch_end()` forever: every device event with a devname wedged its
/// worker, `/run/udev/data` stayed empty, and udevd accumulated stuck children
/// while `udevadm settle` timed out.
pub(crate) fn sys_pidfd_send_signal(ctx: &mut dyn TrapContext) {
    ctx.set_return(match pidfd_send_signal(*ctx.args()) {
        Ok(()) => SyscallReturn::ok(0),
        Err(errno) => errno_ret(errno),
    });
}

/// `enum pid_type`: whom a signal goes to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    Thread,
    Process,
    ProcessGroup,
}

fn pidfd_send_signal(a: SyscallArgs) -> Result<(), i64> {
    const PIDFD_SIGNAL_THREAD: u32 = 1 << 0;
    const PIDFD_SIGNAL_THREAD_GROUP: u32 = 1 << 1;
    const PIDFD_SIGNAL_PROCESS_GROUP: u32 = 1 << 2;

    let signum = a.arg1 as u32;
    // At most one scope, and no other flag, before the descriptor is looked at.
    let asked = match a.arg3 as u32 {
        0 => None,
        PIDFD_SIGNAL_THREAD => Some(Scope::Thread),
        PIDFD_SIGNAL_THREAD_GROUP => Some(Scope::Process),
        PIDFD_SIGNAL_PROCESS_GROUP => Some(Scope::ProcessGroup),
        _ => return Err(EINVAL),
    };
    let caller = current_task_id();
    let target = pidfd_target(caller, a.arg0 as i32)?;
    // `access_pidfd_pidns`: a process that the caller's PID namespace does not
    // have cannot be signalled through a pidfd that came from outside either.
    #[cfg(feature = "container")]
    if let Some(task) = target.task {
        let id = task_to_linux_tid_raw(task).or_else(|| task_to_pid_raw(task));
        if crate::pid_ns::ns_visible_inner(caller, id.unwrap_or(task)).is_none() {
            return Err(EINVAL);
        }
    }
    let scope = asked.unwrap_or(if target.thread {
        Scope::Thread
    } else {
        Scope::Process
    });
    let imported = if a.arg2 == 0 {
        None
    } else {
        let info = import_queued_siginfo(a.arg2).map_err(|_| EFAULT)?;
        if info.signo != signum {
            return Err(EINVAL);
        }
        // "Only allow sending arbitrary signals to yourself."
        if siginfo_requires_self_target(info)
            && (target.task != Some(caller) || scope == Scope::ProcessGroup)
        {
            return Err(EPERM);
        }
        Some(info)
    };
    if scope == Scope::ProcessGroup {
        // The members outlive the leader that the group is named after.
        return kill_pgrp_info(target.leader_key, signum, imported);
    }
    // A pidfd stays valid when its process is gone, and that is found before a
    // bad signal number is.
    let task = target.task.ok_or(ESRCH)?;
    check_kill_permission(caller, signum, task)?;
    if signum == 0 {
        return Ok(());
    }
    // `prepare_kill_siginfo`: without `info` this is a kill or a tkill.
    let info = match imported {
        Some(info) => imported_for(task, signum, info),
        None if scope == Scope::Thread => GroupSigInfo::Sender(SI_TKILL),
        None => GroupSigInfo::Sender(SI_USER),
    };
    if scope == Scope::Thread {
        return raise_thread_signal(task, signum, info)
            .map(|_| ())
            .ok_or(EAGAIN);
    }
    send_to_process(task_to_pid_raw(task).unwrap_or(task), signum, info)
}
