// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

pub(crate) fn sys_timerfd_create(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let clockid = args.arg0 as i32;
    let flags = args.arg1 as u32;

    // `fs/timerfd.c::SYSCALL_DEFINE2(timerfd_create, int, clockid, int, flags)`:
    //
    //     if ((flags & ~TFD_CREATE_FLAGS) ||
    //         (clockid != CLOCK_MONOTONIC &&
    //          clockid != CLOCK_REALTIME &&
    //          clockid != CLOCK_REALTIME_ALARM &&
    //          clockid != CLOCK_BOOTTIME &&
    //          clockid != CLOCK_BOOTTIME_ALARM))
    //             return -EINVAL;
    //
    //     if ((clockid == CLOCK_REALTIME_ALARM ||
    //          clockid == CLOCK_BOOTTIME_ALARM) &&
    //         !capable(CAP_WAKE_ALARM))
    //             return -EPERM;
    //
    // An alarm clock needs no RTC that can wake the machine here, unlike in
    // `timer_create` and `clock_nanosleep`.
    use crate::posix_timer::{
        is_alarm_clock, CLOCKID_BOOTTIME, CLOCKID_MONOTONIC, CLOCKID_REALTIME,
    };

    const TFD_CLOEXEC: u32 = crate::fd::O_CLOEXEC;
    const TFD_NONBLOCK: u32 = crate::fd::O_NONBLOCK;
    const TFD_CREATE_FLAGS: u32 = TFD_CLOEXEC | TFD_NONBLOCK;

    if flags & !TFD_CREATE_FLAGS != 0
        || !(matches!(
            clockid,
            CLOCKID_MONOTONIC | CLOCKID_REALTIME | CLOCKID_BOOTTIME
        ) || is_alarm_clock(clockid))
    {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }

    if is_alarm_clock(clockid) && !capable(CAP_WAKE_ALARM) {
        ctx.set_return(errno_ret(EPERM));
        return;
    }

    let cloexec = (flags & TFD_CLOEXEC) != 0;
    let nonblock = (flags & TFD_NONBLOCK) != 0;
    let install_flags = if cloexec { crate::fd::FD_CLOEXEC } else { 0 };
    let status_flags = if nonblock { crate::fd::O_NONBLOCK } else { 0 };

    let task = current_task_id();
    // `anon_inode_getfile`.
    if !fd::room_to_open(task, 1) {
        ctx.set_return(errno_ret(ENOMEM));
        return;
    }
    let tfd = crate::io_mux::TimerFd::with_clockid(clockid);
    timerfd_arc_register(&tfd);
    let new_fd = match fd::install(
        task,
        crate::fd::FdEntry {
            ops: tfd,
            offset: 0,
            flags: install_flags,
            status_flags,
        },
    ) {
        Some(n) => n,
        None => {
            // `fs/timerfd.c::SYSCALL_DEFINE2(timerfd_create)` finishes with
            // `anon_inode_getfd(...)`, whose descriptor comes from
            // `get_unused_fd_flags`: a table at RLIMIT_NOFILE is -EMFILE.
            ctx.set_return(errno_ret(EMFILE));
            return;
        }
    };
    ctx.set_return(SyscallReturn::ok(new_fd as u64));
}
