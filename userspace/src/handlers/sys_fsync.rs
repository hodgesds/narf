// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use narf_lib::tcb_arena::TcbArc;
use super::*;

pub(crate) fn sys_fsync(ctx: &mut dyn TrapContext) {
    sync_fd(ctx, false);
}

pub(crate) fn sys_fdatasync(ctx: &mut dyn TrapContext) {
    sync_fd(ctx, true);
}

fn sync_fd(ctx: &mut dyn TrapContext, data_only: bool) {
    let fd = ctx.args().arg0 as u32;
    let task = current_task_id();
    // fd isn't open → -EBADF (was the -1 sentinel musl maps to EPERM). An
    // O_PATH descriptor is "not open" to `fdget` as well.
    let Some(endpoint) = copy_fd_endpoint(task, fd) else {
        ctx.set_return(errno_ret(EBADF));
        return;
    };
    match sync_file(&endpoint.ops, endpoint.description, data_only) {
        Ok(()) => ctx.set_return(SyscallReturn::ok(0)),
        Err(errno) => ctx.set_return(errno_ret(errno)),
    }
}

/// `vfs_fsync(file, datasync)`, for `fsync(2)`, `fdatasync(2)` and the
/// `io_submit(2)` FSYNC and FDSYNC commands. The error is a positive errno.
pub(super) fn sync_file(
    ops: &TcbArc<dyn narf_filesystem::FileOps>,
    hold: crate::killable_wait::Hold,
    data_only: bool,
) -> Result<(), i64> {
    // `fs/sync.c::vfs_fsync_range` opens with
    // `if (!file->f_op->fsync) return -EINVAL;`. Neither `pipefifo_fops`/
    // `pipeanon_fops` nor `socket_file_ops` defines one, so fsync on a pipe,
    // FIFO or socket is a caller error — NOT the -EIO that tells a log writer
    // its data was lost. NARF's `FileOps::fsync` defaults to `Ok(())`, so the
    // "no such operation" case has to be recognised by file type here.
    {
        use narf_filesystem::FileType;
        let ty = ops.stat().mode.file_type;
        if ty == FileType::Fifo || ty == FileType::Socket {
            return Err(EINVAL);
        }
    }
    // `file_write_and_wait_range` before `->fsync`: the file's dirty
    // `MAP_SHARED` pages are written first, whoever dirtied them, so the
    // filesystem's own fsync commits them with everything else. A write
    // failure — this call's, or a background one nobody has been told
    // about — is this fsync's result, with its own errno (ENOSPC is not
    // EIO to a database deciding whether to retry).
    crate::mapped_file::flush_current_file(ops).map_err(copy_fs_errno)?;
    // A fatal signal ends the wait for the commit; the commit itself
    // finishes without this task (`killable_wait::fsync`).
    let outcome = match crate::killable_wait::fsync(ops, Some(hold), data_only) {
        Ok(outcome) => outcome,
        Err(crate::killable_wait::Killed) => return Err(EINTR),
    };
    match outcome {
        Some(Ok(())) => Ok(()),
        // `fs/sync.c::vfs_fsync_range` opens with
        // `if (!file->f_op->fsync) return -EINVAL;`, so a descriptor whose
        // file type has no fsync operation at all — a pipe, a socket — is
        // -EINVAL, not an I/O error. Callers that fsync whatever they were
        // handed (a log writer whose output is a pipe) treat EINVAL as
        // "nothing to flush" and EIO as data loss.
        Some(Err(narf_filesystem::FsError::Unsupported)) => Err(EINVAL),
        _ => Err(EIO),
    }
}
