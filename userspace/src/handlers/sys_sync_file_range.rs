// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `sync_file_range(fd, offset, nbytes, flags)` — flush a byte range.
///
/// `fs/sync.c::ksys_sync_file_range` resolves the fd (-EBADF), then
/// `sync_file_range` applies, in order:
///
/// ```text
///   if (flags & ~VALID_FLAGS)   goto out;   /* -EINVAL */
///   endbyte = offset + nbytes;
///   if ((s64)offset < 0)        goto out;   /* -EINVAL */
///   if ((s64)endbyte < 0)       goto out;   /* -EINVAL */
///   if (endbyte < offset)       goto out;   /* -EINVAL */
///   ...
///   if (!S_ISREG && !S_ISBLK && !S_ISDIR && !S_ISLNK) return -ESPIPE;
/// ```
///
/// A valid range then goes to the file (`FileOps::sync_file_range`), which
/// for a filesystem with buffered writes starts and/or waits for writeback
/// of the range's dirty pages (`narf_filesystem::writeback::sync_file_range`)
/// and for one that writes through has nothing to do. The range is
/// inclusive, and `nbytes == 0` means "to the end of the file":
///
/// ```text
///   if (nbytes == 0) endbyte = LLONG_MAX; else endbyte--;   /* inclusive */
/// ```
pub(crate) fn sys_sync_file_range(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let fd = args.arg0 as u32;
    let offset = args.arg1;
    let nbytes = args.arg2;
    let flags = args.arg3;
    const SYNC_FILE_RANGE_WAIT_BEFORE: u64 = 1;
    const SYNC_FILE_RANGE_WRITE: u64 = 2;
    const SYNC_FILE_RANGE_WAIT_AFTER: u64 = 4;
    const VALID_FLAGS: u64 =
        SYNC_FILE_RANGE_WAIT_BEFORE | SYNC_FILE_RANGE_WRITE | SYNC_FILE_RANGE_WAIT_AFTER;
    let task = current_task_id();

    // `fdget`: an O_PATH descriptor is -EBADF, like an unopened slot.
    let Some(endpoint) = copy_fd_endpoint(task, fd) else {
        ctx.set_return(errno_ret(EBADF));
        return;
    };
    if flags & !VALID_FLAGS != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let endbyte = offset.wrapping_add(nbytes);
    if (offset as i64) < 0 || (endbyte as i64) < 0 || endbyte < offset {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    // A pipe or socket has no page cache to write back.
    use narf_filesystem::FileType;
    match endpoint.ops.stat().mode.file_type {
        FileType::File | FileType::Block | FileType::Dir | FileType::Symlink => {}
        _ => {
            ctx.set_return(errno_ret(ESPIPE));
            return;
        }
    }
    let last = if nbytes == 0 {
        i64::MAX as u64
    } else {
        endbyte - 1
    };
    match crate::killable_wait::sync_file_range(
        &endpoint.ops,
        endpoint.description,
        offset,
        last,
        flags as u32,
    ) {
        Ok(Some(Ok(()))) => ctx.set_return(SyscallReturn::ok(0)),
        Ok(Some(Err(error))) => ctx.set_return(errno_ret(copy_fs_errno(error))),
        Ok(None) => ctx.set_return(errno_ret(EIO)),
        Err(crate::killable_wait::Killed) => ctx.set_return(errno_ret(EINTR)),
    }
}
