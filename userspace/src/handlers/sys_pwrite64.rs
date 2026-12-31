// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `pwrite64(fd, buf, count, offset)` with `fs/read_write.c::ksys_pwrite64`
/// error ordering — the mirror of `sys_pread64`:
/// negative offset -EINVAL, then -EBADF for a closed fd, then -ESPIPE for a
/// stream, then `vfs_write`'s FMODE_WRITE (-EBADF) / `access_ok` (-EFAULT).
/// Write failures propagate the filesystem's errno instead of the old `-1`
/// sentinel, which surfaced to userspace as EPERM.
pub(crate) fn sys_pwrite64(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let fd = args.arg0 as u32;
    let ptr = args.arg1;
    let requested = args.arg2 as usize;
    let offset = args.arg3;

    if (offset as i64) < 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let task = current_task_id();
    let Some(endpoint) = copy_fd_endpoint(task, fd) else {
        ctx.set_return(errno_ret(EBADF));
        return;
    };
    {
        use narf_filesystem::FileType;
        let ty = endpoint.ops.stat().mode.file_type;
        if ty == FileType::Fifo || ty == FileType::Socket || !endpoint.ops.positioned() {
            ctx.set_return(errno_ret(ESPIPE));
            return;
        }
    }
    match write_at(task, &endpoint, ptr, requested, offset) {
        Ok(written) => ctx.set_return(SyscallReturn::ok(written as u64)),
        Err(errno) if handler_sys_write::waits_for_room(&endpoint, errno) => {
            handler_sys_write::wait_for_room(ctx, &endpoint);
        }
        Err(narf_lib::errno::ERESTARTSYS) => handler_sys_read::restart_read(ctx),
        Err(errno) => ctx.set_return(errno_ret(errno)),
    }
}

/// `vfs_write(file, buf, count, &pos)` with a position of the caller's own:
/// everything after `ksys_pwrite64`'s FMODE_PWRITE test. An `io_submit(2)`
/// PWRITE is the same transfer, so it runs here too. The result is the bytes
/// written or a positive errno; `ERESTARTSYS` is the caller's to act on.
pub(super) fn write_at(
    task: u64,
    endpoint: &super::CopyFdEndpoint,
    ptr: u64,
    requested: usize,
    offset: u64,
) -> Result<usize, i64> {
    if !endpoint.writable() {
        return Err(EBADF);
    }
    validate_rw_user_range(ptr, requested).map_err(|errno| errno as i64)?;
    // vfs_write -> rw_verify_area: offset + count past LLONG_MAX is -EINVAL
    // (`pwrite(fd, buf, 1, INT64_MAX)`), checked on the uncapped count.
    rw_verify_area_file(endpoint.ops.as_ref(), offset, requested)?;
    endpoint.may_write(Some(offset), requested)?;
    let count = core::cmp::min(requested, LINUX_MAX_RW_COUNT);
    if let Some(device) = endpoint.ops.message_ops() {
        return handler_sys_write::write_message(endpoint, device, count, |at, part| {
            // SAFETY: the complete source range was validated above.
            unsafe { copy_from_user(part, ptr + at as u64) }
        });
    }
    if count == 0 {
        return Ok(0);
    }

    // Bounded chunks, as in `sys_write` — see the note in `sys_pread64` for
    // why a single copy the size of the request is not an option.
    const CHUNK: usize = 64 * 1024;
    let mut total = 0usize;
    let segment = ImportedRwIovec {
        base: ptr,
        len: count,
    };
    let append = appends(endpoint, 0);
    let _append_guard = lock_append(endpoint, append)?;
    let (mut offset, count) = begin_write_at(task, endpoint, offset, count, append)?;
    direct_io_check(endpoint, offset, &[segment])?;
    while total < count {
        let want = core::cmp::min(CHUNK, count - total);
        // SAFETY: the complete source range passed validate_rw_user_range;
        // each bounded guarded copy still catches a racing unmap.
        let mut payload = match unsafe { copy_from_user_vec(ptr + total as u64, want) } {
            Ok(bytes) => bytes,
            Err(errno) => {
                if total == 0 {
                    return Err(errno as i64);
                }
                break;
            }
        };
        // `generic_perform_write`: killable, see `killable_wait::write`.
        let sync =
            crate::killable_wait::WriteSync::of_description(endpoint.description.status_flags())
                .with_sb_flags(endpoint.description.sb_flags())
                .with_inode_flags(endpoint.ops.inode_flags());
        let outcome = match write_step(endpoint, task, offset, &mut payload, sync) {
            Ok(outcome) => outcome.unwrap_or(Err(narf_filesystem::FsError::WouldBlock)),
            Err(crate::killable_wait::Killed) => return Err(EINTR),
        };
        let written = match outcome {
            Ok(0) => break,
            Ok(n) if n <= payload.len() => n,
            Ok(_) => {
                if total == 0 {
                    return Err(EINVAL);
                }
                break;
            }
            Err(narf_filesystem::FsError::WouldBlock) if total == 0 => {
                return Err(EAGAIN);
            }
            Err(narf_filesystem::FsError::WouldBlock) => break,
            Err(narf_filesystem::FsError::Restart) if total == 0 => {
                return Err(narf_lib::errno::ERESTARTSYS);
            }
            Err(narf_filesystem::FsError::BrokenPipe) => {
                if endpoint.epipe_raises_sigpipe() {
                    raise_signal_pending(task, 13); // SIGPIPE even after a prefix
                }
                if total == 0 {
                    return Err(EPIPE);
                }
                break;
            }
            Err(error) => {
                if total == 0 {
                    return Err(copy_fs_errno(error));
                }
                break;
            }
        };
        total += written;
        offset = offset.saturating_add(written as u64);
        if written < payload.len() {
            break;
        }
    }

    if total != 0 {
        endpoint.modified();
    }
    Ok(total)
}
