// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

pub(crate) fn sys_dup3(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let oldfd = args.arg0 as u32;
    let newfd = args.arg1 as u32;
    let flags = args.arg2 as u32;
    // fs/file.c::ksys_dup3 accepts exactly O_CLOEXEC. FD_CLOEXEC is the
    // per-slot bit used by fcntl, not a dup3 flag, despite sharing value 1.
    if flags & !crate::fd::O_CLOEXEC != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    // Linux dup3: differ from dup2 by failing on oldfd == newfd. The
    // call exists to atomically install FD_CLOEXEC, which only makes
    // sense when actually duplicating to a different slot.
    if oldfd == newfd {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let task = current_task_id();
    let descriptor_flags = if flags & crate::fd::O_CLOEXEC != 0 {
        crate::fd::FD_CLOEXEC
    } else {
        0
    };
    // `ksys_dup3`: `if (newfd >= rlimit(RLIMIT_NOFILE)) return -EBADF;`, and
    // the -EMFILE that `expand_files` would raise for the same slot is
    // deliberately remapped to -EBADF too (`if (err == -EMFILE) goto Ebadf;`).
    // dup2/dup3 name an exact descriptor, so an out-of-range target is a bad
    // descriptor argument rather than exhaustion — unlike dup(2), which asks
    // for any free slot and does report -EMFILE.
    {
        let nofile = read_rlimit(task, RLIMIT_NOFILE_RESOURCE)
            .map(|limit| limit.cur)
            .unwrap_or_else(|| default_rlimits()[RLIMIT_NOFILE_RESOURCE].cur);
        if u64::from(newfd) >= nofile {
            ctx.set_return(errno_ret(EBADF));
            return;
        }
    }
    let outcome = fd::with_table(task, |t| t.duplicate_to(oldfd, newfd, descriptor_flags));
    match outcome {
        Some(Some(replaced)) => {
            // `do_dup2` closes the file the slot held (`filp_close`).
            fd::close_files(task, alloc::vec::Vec::from_iter(replaced));
            ctx.set_return(SyscallReturn::ok(newfd as u64));
        }
        // oldfd not open → -EBADF (was InvalidOp).
        _ => ctx.set_return(errno_ret(EBADF)),
    }
}
