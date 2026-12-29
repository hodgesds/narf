// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `pread64(fd, buf, count, offset)` with `fs/read_write.c::ksys_pread64`
/// error ordering:
///
/// ```text
///   if (pos < 0) return -EINVAL;
///   f = fdget(fd); if (!fd_file(f)) return -EBADF;
///   ret = -ESPIPE; if (f->f_mode & FMODE_PREAD) ret = vfs_read(...);
/// ```
///
/// `vfs_read` then checks FMODE_READ (-EBADF) before `access_ok` (-EFAULT),
/// so a zero-length pread on a closed or write-only fd is still an error
/// rather than a 0-byte success. Read failures propagate the filesystem's
/// errno; the old blanket `-1` sentinel reached userspace as EPERM, which
/// no caller of pread(2) can interpret.
pub(crate) fn sys_pread64(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let fd = args.arg0 as u32;
    let ptr = args.arg1;
    let requested = args.arg2 as usize;
    let offset = args.arg3;

    // loff_t is signed: a negative offset is rejected before the fd lookup.
    if (offset as i64) < 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let task = current_task_id();
    let Some(endpoint) = copy_fd_endpoint(task, fd) else {
        ctx.set_return(errno_ret(EBADF));
        return;
    };
    // pread(2) on a pipe/FIFO/socket is -ESPIPE: those file types never get
    // FMODE_PREAD, so `ksys_pread64` returns its initial -ESPIPE without
    // consuming any bytes "at an offset".
    {
        use narf_filesystem::FileType;
        let ty = endpoint.ops.stat().mode.file_type;
        if ty == FileType::Fifo || ty == FileType::Socket || !endpoint.ops.positioned() {
            ctx.set_return(errno_ret(ESPIPE));
            return;
        }
    }
    match read_at(&endpoint, ptr, requested, offset) {
        Ok(read) => ctx.set_return(SyscallReturn::ok(read as u64)),
        Err(errno) if handler_sys_read::waits_for_message(&endpoint, errno) => {
            handler_sys_read::wait_for_message(ctx, &endpoint);
        }
        Err(narf_lib::errno::ERESTARTSYS) => handler_sys_read::restart_read(ctx),
        Err(errno) => ctx.set_return(errno_ret(errno)),
    }
}

/// `vfs_read(file, buf, count, &pos)` with a position of the caller's own:
/// everything after `ksys_pread64`'s FMODE_PREAD test. An `io_submit(2)`
/// PREAD is the same transfer, so it runs here too. The result is the bytes
/// read or a positive errno; `ERESTARTSYS` is the caller's to act on.
pub(super) fn read_at(
    endpoint: &super::CopyFdEndpoint,
    ptr: u64,
    requested: usize,
    offset: u64,
) -> Result<usize, i64> {
    if !endpoint.readable() {
        return Err(EBADF);
    }
    validate_rw_user_range(ptr, requested).map_err(|errno| errno as i64)?;
    // vfs_read: rw_verify_area (offset + count past LLONG_MAX -> -EINVAL,
    // on the uncapped count), then `f_op->read`, which is -EISDIR for a
    // directory even when count == 0.
    rw_verify_area_file(endpoint.ops.as_ref(), offset, requested)?;
    endpoint.may_read(Some(offset), requested)?;
    if endpoint.ops.as_dir().is_some() {
        return Err(EISDIR);
    }
    let count = core::cmp::min(requested, LINUX_MAX_RW_COUNT);
    if let Some(device) = endpoint.ops.message_ops() {
        return handler_sys_read::read_message(device, count, |at, part| {
            // SAFETY: the complete destination range was validated above.
            unsafe { copy_to_user(ptr + at as u64, part) }
        });
    }
    if count == 0 {
        return Ok(0);
    }
    let segment = ImportedRwIovec {
        base: ptr,
        len: count,
    };
    direct_io_check(endpoint, offset, &[segment])?;

    // Stage the transfer in bounded chunks, exactly as `sys_read` does.
    // `validate_rw_user_range` deliberately skips NARF's generic 16-MiB
    // single-copy cap so that a large request is not rejected outright — but
    // that only works if the handler then honours the cap by chunking. A
    // single `vec![0u8; count]` for a MAX_RW_COUNT-sized pread would ask the
    // kernel heap for 2 GiB and then fail the copy on the 16-MiB limit,
    // where Linux transfers the whole thing.
    const CHUNK: usize = 64 * 1024;
    let mut total = 0usize;
    let read_start = offset;
    let mut offset = offset;
    let mut staging = alloc::vec![0u8; core::cmp::min(CHUNK, count)];
    while total < count {
        let want = core::cmp::min(CHUNK, count - total);
        handler_sys_read::read_ahead_of(endpoint, offset, want);
        // `filemap_read`: killable, see `killable_wait::read`.
        let outcome = match crate::killable_wait::read(
            &endpoint.ops,
            offset,
            &mut staging,
            want,
            endpoint.read_options(),
        ) {
            Ok(outcome) => outcome.unwrap_or(Err(narf_filesystem::FsError::WouldBlock)),
            Err(crate::killable_wait::Killed) => return Err(EINTR),
        };
        let read = match outcome {
            Ok(0) => break,
            Ok(n) if n <= want => n,
            // A FileOps that claims more bytes than the buffer holds is a
            // driver bug, not a user error; Linux's iterators cap at the
            // iov length.
            Ok(_) => {
                if total == 0 {
                    return Err(EINVAL);
                }
                break;
            }
            Err(narf_filesystem::FsError::WouldBlock) if total == 0 => {
                return Err(EAGAIN);
            }
            Err(narf_filesystem::FsError::Restart) if total == 0 => {
                return Err(narf_lib::errno::ERESTARTSYS);
            }
            Err(narf_filesystem::FsError::WouldBlock) => break,
            Err(error) => {
                if total == 0 {
                    return Err(copy_fs_errno(error));
                }
                break;
            }
        };
        // SAFETY: the destination passed validate_rw_user_range above; the
        // guarded copy still catches a protection change racing it.
        if let Err(errno) = unsafe { copy_to_user(ptr + total as u64, &staging[..read]) } {
            if total == 0 {
                return Err(errno as i64);
            }
            break;
        }
        total += read;
        offset = offset.saturating_add(read as u64);
        if read < want {
            break; // short read / EOF
        }
    }
    // A positioned read does not move the description's offset, but it
    // is still evidence about the description's access pattern: Linux
    // keys `f_ra` off the transfer position, not `f_pos`. Feed the
    // same read(2)-path readahead state machine (#743); a `pread` at
    // an unexpected offset resets the pattern exactly as a
    // non-sequential `read` does.
    handler_sys_read::note_read_for_readahead(endpoint, read_start, total);
    endpoint.description.accessed(&*endpoint.ops);
    if total != 0 {
        endpoint.accessed();
    }
    Ok(total)
}
