// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// Linux v7.3 fs/signalfd.c: the original x86_64 call never reads
/// the fourth register. Only signalfd4 passes flags to do_signalfd4.
#[cfg(target_arch = "x86_64")]
pub(crate) fn sys_signalfd_legacy(ctx: &mut dyn TrapContext) {
    do_signalfd(ctx, 0);
}

pub(crate) fn sys_signalfd(ctx: &mut dyn TrapContext) {
    let flags = ctx.args().arg3 as u32;
    do_signalfd(ctx, flags);
}

fn do_signalfd(ctx: &mut dyn TrapContext, flags: u32) {
    let args = *ctx.args();
    let fd_arg = args.arg0 as i32;
    if args.arg2 != 8 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let mut bytes = [0u8; 8];
    // SAFETY: copy_from_user validates the user range and copies exactly
    // one kernel sigset into the local buffer before the flags check.
    if args.arg1 == 0 || unsafe { copy_from_user(&mut bytes, args.arg1) }.is_err() {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    if flags & !(crate::linux_compat::SFD_CLOEXEC | crate::linux_compat::SFD_NONBLOCK) != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let mask = u64::from_ne_bytes(bytes) & !UNBLOCKABLE_MASK;
    let task = current_task_id();

    if fd_arg != -1 {
        let target = fd_arg as u32;
        if let Some(sf) = signalfd_arc_from_fd(task, target) {
            sf.set_mask(mask);
            crate::io_mux::wake_signalfds(sf.owner());
            ctx.set_return(SyscallReturn::ok(target as u64));
        } else {
            let open = fd::with_table(task, |t| t.get(target).is_some()).unwrap_or(false);
            ctx.set_return(errno_ret(if open { EINVAL } else { EBADF }));
        }
        return;
    }
    // `anon_inode_getfile`.
    if !fd::room_to_open(task, 1) {
        ctx.set_return(errno_ret(ENOMEM));
        return;
    }
    let sfd = crate::linux_compat::SignalFdFile::new(mask, task);
    signalfd_arc_register(&sfd);
    let cloexec = (flags & crate::linux_compat::SFD_CLOEXEC) != 0;
    let nonblock = (flags & crate::linux_compat::SFD_NONBLOCK) != 0;
    let install_flags = if cloexec { crate::fd::FD_CLOEXEC } else { 0 };
    let status_flags = if nonblock { crate::fd::O_NONBLOCK } else { 0 };
    let new_fd = match fd::install(
        task,
        crate::fd::FdEntry {
            ops: sfd,
            offset: 0,
            flags: install_flags,
            status_flags,
        },
    ) {
        Some(n) => n,
        None => {
            // `do_signalfd4` publishes the new signalfd with
            // `get_unused_fd_flags`, so a table at RLIMIT_NOFILE is
            // -EMFILE.
            ctx.set_return(errno_ret(EMFILE));
            return;
        }
    };
    ctx.set_return(SyscallReturn::ok(new_fd as u64));
}
