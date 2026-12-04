// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

pub(crate) fn sys_signalfd(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    // `fd` is an int: sign-extend from 32 bits so a -1 passed as 0xffffffff
    // (glibc's signalfd(-1, ...)) is recognised as "create new" rather than
    // a bogus positive fd 0xffffffff. (`args.arg0 as i64` would read +4G.)
    let fd_arg = args.arg0 as i32 as i64; // -1 = create new; else replace mask
    let mask_ptr = args.arg1;
    let sizemask = args.arg2;
    let flags = args.arg3 as u32;

    if sizemask != 8 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    if flags & !(crate::linux_compat::SFD_CLOEXEC | crate::linux_compat::SFD_NONBLOCK) != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let mut mask: u64 = 0;
    if mask_ptr != 0 {
        let mut bytes = [0u8; 8];
        // SAFETY: `mask_ptr` is the user sigset pointer (non-zero, checked above);
        // copy_from_user range-validates it and SMAP-brackets the 8-byte read.
        if unsafe { copy_from_user(&mut bytes, mask_ptr) }.is_err() {
            ctx.set_return(errno_ret(EFAULT));
            return;
        }
        mask = u64::from_le_bytes(bytes);
    }
    let task = current_task_id();

    // Wave-70: prefer the new linux-compat SignalFdFile; replace mask
    // path uses its `set_mask`. Fall back to legacy SignalFd on a non-
    // linux-compat build (skip the side-table register, mint legacy).
    {
        if fd_arg >= 0 {
            // Replace mask on existing signalfd.
            let target = fd_arg as u32;
            if let Some(sf) = signalfd_arc_from_fd(task, target) {
                sf.set_mask(mask);
                ctx.set_return(SyscallReturn::ok(target as u64));
                return;
            }
            // `do_signalfd4`'s `ufd != -1` branch REPLACES the mask on an
            // existing signalfd, and it is not an allocation at all:
            //
            //     CLASS(fd, f)(ufd);
            //     if (fd_empty(f))                        return -EBADF;
            //     if (fd_file(f)->f_op != &signalfd_fops) return -EINVAL;
            //
            // A closed descriptor and a descriptor that is simply not a
            // signalfd are different mistakes and get different answers.
            let open = fd::with_table(task, |t| t.get(fd_arg as u32).is_some()).unwrap_or(false);
            let errno: i64 = if open { -22 } else { -9 }; // -EINVAL / -EBADF
            ctx.set_return(SyscallReturn::ok(errno as u64));
            return;
        }
        let sfd = crate::linux_compat::SignalFdFile::new(mask, task);
        signalfd_arc_register(&sfd);
        let cloexec = (flags & crate::linux_compat::SFD_CLOEXEC) != 0;
        let nonblock = (flags & crate::linux_compat::SFD_NONBLOCK) != 0;
        let install_flags = if cloexec { crate::fd::FD_CLOEXEC } else { 0 };
        let status_flags = if nonblock { crate::fd::O_NONBLOCK } else { 0 };
        let new_fd = match fd::install(task, crate::fd::FdEntry {
                ops: sfd,
                offset: 0,
                flags: install_flags,
                status_flags,
            }) {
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
}
