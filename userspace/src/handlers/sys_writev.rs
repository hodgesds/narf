// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// Stage one byte range of an already imported vector. No user pointer is
/// retained by the socket; guarded copies still catch an unmap after import.
/// `len` is at most [`MAX_USER_COPY`].
pub(super) fn gather_iovecs(
    iovecs: &[ImportedRwIovec],
    mut offset: usize,
    len: usize,
) -> Result<alloc::vec::Vec<u8>, u64> {
    let mut payload = try_zeroed_staging(len).map_err(|errno| errno as u64)?;
    let mut filled = 0;
    for iov in iovecs {
        if offset >= iov.len {
            offset -= iov.len;
            continue;
        }
        let n = (iov.len - offset).min(len - filled);
        // SAFETY: iovec import validated the source range; the guarded
        // copy reports a racing unmap before these bytes are queued.
        unsafe { copy_from_user(&mut payload[filled..filled + n], iov.base + offset as u64) }?;
        filled += n;
        offset = 0;
        if filled == len {
            break;
        }
    }
    payload.truncate(filled);
    Ok(payload)
}

/// Fill `dst` from an imported vector, from `offset` on.
pub(super) fn fill_from_iovecs(
    iovecs: &[ImportedRwIovec],
    offset: usize,
    dst: &mut [u8],
) -> Result<(), u64> {
    // SAFETY: `dst` is valid for writes of its own length.
    unsafe { copy_from_iovecs(iovecs, offset, dst.as_mut_ptr(), dst.len()) }
}

/// Copy the `len` bytes of an imported vector from `offset` on to `dst`.
///
/// # Safety
/// `dst` must be valid for writes of `len` bytes.
unsafe fn copy_from_iovecs(
    iovecs: &[ImportedRwIovec],
    mut offset: usize,
    mut dst: *mut u8,
    mut len: usize,
) -> Result<(), u64> {
    for iov in iovecs {
        if offset >= iov.len {
            offset -= iov.len;
            continue;
        }
        let n = len.min(iov.len - offset);
        // SAFETY: imported iovecs passed access_ok; guarded copies catch
        // mapping changes and faults before buffer publication. The caller
        // gave room for `len` bytes, of which `n` go here.
        unsafe { copy_raw_from_user(dst, iov.base + offset as u64, n) }?;
        // SAFETY: `n <= len`, so this stays within the caller's buffer.
        dst = unsafe { dst.add(n) };
        len -= n;
        offset = 0;
        if len == 0 {
            return Ok(());
        }
    }
    Err(EFAULT as u64)
}

/// Pass the vector `iovecs` as one message to a device that takes messages whole
/// ([`MessageOps`](narf_filesystem::MessageOps)). The result is the length or a
/// positive errno.
pub(super) fn write_message_vector(
    endpoint: &super::CopyFdEndpoint,
    device: &dyn narf_filesystem::MessageOps,
    iovecs: &[ImportedRwIovec],
) -> Result<usize, i64> {
    let parts: alloc::vec::Vec<usize> = iovecs.iter().map(|iov| iov.len).collect();
    let written = device
        .write_message_parts(&parts, &mut |at, part| {
            fill_from_iovecs(iovecs, at, part).map_err(|_| narf_filesystem::FsError::BadAddress)
        })
        .map_err(copy_fs_errno)?;
    endpoint.modified();
    Ok(written)
}

/// Linux writev(2), flattened into bounded kernel chunks. Import validates all
/// iovecs before the first write; a small whole vector reaches a pipe as one
/// FileOps call, preserving PIPE_BUF atomicity across iovec boundaries.
pub(crate) fn sys_writev(ctx: &mut dyn TrapContext) {
    writev(ctx, 0);
}

/// [`sys_writev`] with the `RWF_*` flags of a pwritev2(2) that writes at the
/// file's own position. The caller has looked at them.
pub(super) fn writev(ctx: &mut dyn TrapContext, rwf: u64) {
    let fd = ctx.args().arg0 as u32;
    vfs_writev(ctx, rwf);
    socket_transferred(ctx, fd, crate::fsnotify::bits::MODIFY);
}

fn vfs_writev(ctx: &mut dyn TrapContext, rwf: u64) {
    let args = *ctx.args();
    let fd_num = args.arg0 as u32;
    let task = current_task_id();

    let Some(endpoint) = copy_fd_endpoint(task, fd_num) else {
        ctx.set_return(errno_ret(EBADF));
        return;
    };
    if !endpoint.writable() {
        ctx.set_return(errno_ret(EBADF));
        return;
    }
    // An i386 writev (146) carries `struct compat_iovec`s.
    let iovecs = match import_rw_iovecs_abi(args.arg1, args.arg2 as usize, ctx.in_ia32_syscall()) {
        Ok(iovecs) => iovecs,
        Err(errno) => {
            ctx.set_return(errno_ret(errno as i64));
            return;
        }
    };
    let count: usize = iovecs.iter().map(|iov| iov.len).sum();
    if count == 0 {
        ctx.set_return(SyscallReturn::ok(0));
        return;
    }

    if let Some(device) = endpoint.ops.message_ops() {
        match write_message_vector(&endpoint, device, &iovecs) {
            Ok(written) => ctx.set_return(SyscallReturn::ok(written as u64)),
            Err(errno) if handler_sys_write::waits_for_room(&endpoint, errno) => {
                handler_sys_write::wait_for_room(ctx, &endpoint);
            }
            Err(errno) => ctx.set_return(errno_ret(errno)),
        }
        return;
    }

    // A socket writev is one sendmsg with one iterator, not one send per
    // generic filesystem chunk.  Preserve AF_PACKET's frame atomicity and
    // protocol errnos (ENXIO, ENETDOWN, EMSGSIZE, ...).
    if let Some(packet) = crate::socket::packet::packet_socket_of(endpoint.ops.as_ref()) {
        // Clamped as `sendmsg` clamps it: `packet_snd` refuses a frame above
        // the device's MTU, far below this bound, with -EMSGSIZE.
        let payload = match gather_iovecs(&iovecs, 0, count.min(MAX_USER_COPY)) {
            Ok(payload) => payload,
            Err(errno) => {
                ctx.set_return(errno_ret(packet.packet_copy_errno(
                    count,
                    None,
                    errno as i64,
                )));
                return;
            }
        };
        match packet.packet_write(&payload) {
            Ok(n) => ctx.set_return(SyscallReturn::ok(n as u64)),
            Err(errno) => ctx.set_return(errno_ret(errno)),
        }
        return;
    }

    // sock_write_iter calls TCP directly, preserving its errno rather than
    // translating it through FileOps. A blocking vector shares the scalar
    // TCP send loop, including progress across waits and SO_SNDTIMEO.
    if let Some(sock) = socket_from_file_ops(endpoint.ops.clone()) {
        if sock.writes_are_messages() {
            match gather_iovecs(&iovecs, 0, count.min(MAX_USER_COPY)) {
                Ok(payload) => {
                    handler_sys_socket_send::message_write(ctx, fd_num, &sock, &payload);
                }
                Err(errno) => ctx.set_return(errno_ret(errno as i64)),
            }
            return;
        }
        // One `unix_stream_sendmsg` (or MPTCP's, AF_VSOCK's) for the whole
        // vector, as in `sys_write`.
        if sock.sends_in_units() {
            let nonblock = endpoint.nonblocking() || sock.is_nonblock();
            let resumed = if nonblock {
                None
            } else {
                handler_sys_socket_recv::sock_timeo_take(ctx, &sock)
            };
            handler_sys_socket_send::unix_send_from(
                ctx,
                0,
                &sock,
                count,
                resumed,
                nonblock,
                // SAFETY: the staging buffer has room for `len` bytes at `dst`.
                |offset, dst, len| unsafe { copy_from_iovecs(&iovecs, offset, dst, len) },
            );
            return;
        }
        if let Some(tcb) = sock.tcp_fast_path_id() {
            use handler_sys_socket_recv::SendAll;
            let resumed = handler_sys_socket_recv::sock_timeo_take(ctx, &sock);
            let nonblock = endpoint.nonblocking() || sock.is_nonblock();
            let result = if nonblock {
                match gather_iovecs(&iovecs, 0, count.min(1 << 20)) {
                    Ok(payload) => match narf_net::tcp_stack::send_errno(tcb, &payload) {
                        Ok(n) => SendAll::Done(n),
                        Err(errno) if errno == EAGAIN as i32 => SendAll::WouldBlock,
                        Err(errno) => SendAll::Err(crate::socket::SockError::from_stack(errno)),
                    },
                    Err(errno) => SendAll::Err(crate::socket::SockError::Stack(errno as i32)),
                }
            } else {
                handler_sys_socket_recv::tcp_send_all_with(
                    ctx,
                    &sock,
                    tcb,
                    count,
                    false,
                    resumed,
                    |done, want| gather_iovecs(&iovecs, done, want),
                )
            };
            match result {
                SendAll::Done(n) => ctx.set_return(SyscallReturn::ok(n as u64)),
                SendAll::WouldBlock => handler_sys_socket_send::socket_send_would_block(
                    ctx,
                    fd_num,
                    0,
                    sock.as_ref(),
                    resumed,
                ),
                SendAll::Err(error) => {
                    if error == crate::socket::SockError::Pipe {
                        raise_signal_pending(task, 13);
                    }
                    ctx.set_return(errno_ret(error.errno() as i64));
                }
            }
            return;
        }
    }

    if let Some(pipe) = crate::pipe::Endpoint::from_file(endpoint.ops.as_ref()) {
        // SAFETY: each segment is guarded-copied without forming a reference
        // over uninitialized RAM. Ok is returned only after the entire supplied
        // range was initialized; a fault leaves that page unpublished.
        unsafe {
            write_pipe_user(ctx, &endpoint, &pipe, count, |offset, dst, len| {
                copy_from_iovecs(&iovecs, offset, dst, len)
            });
        }
        return;
    }

    if let Some(lock) = endpoint.ops.tty_write_lock() {
        write_tty_user(ctx, &endpoint, lock, count, |offset, len| {
            gather_iovecs(&iovecs, offset, len)
        });
        return;
    }

    if let Err(denied) = tty_tostop_control(task, endpoint.ops.as_ref()) {
        denied.finish(ctx);
        return;
    }

    // Linux `fdget_pos`: only FMODE_ATOMIC_POS files lock their position.
    let _position_guard = if !endpoint.description.locks_position(endpoint.ops.as_ref()) {
        None
    } else {
        match poll_blocking(endpoint.description.position_lock.lock()) {
            Some(guard) => Some(guard),
            None => {
                ctx.set_return(errno_ret(EIO));
                return;
            }
        }
    };
    // vfs_writev: rw_verify_area(WRITE, file, &f_pos, tot_len), on f_pos even
    // under O_APPEND (see sys_write).
    if !endpoint.ops.is_stream() {
        let at = endpoint.description.offset();
        let verified = rw_verify_area_file(endpoint.ops.as_ref(), at, count)
            .and_then(|()| endpoint.may_write(Some(at), count));
        if let Err(errno) = verified {
            ctx.set_return(errno_ret(errno));
            return;
        }
    }
    // Not before the question above is answered: files share these locks, and whoever
    // answers may append to one.
    let append = appends(&endpoint, rwf);
    let _append_guard = match lock_append(&endpoint, append) {
        Ok(guard) => guard,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };

    const CHUNK: usize = 64 * 1024;
    let mut total = 0usize;
    let mut offset = if append {
        endpoint.ops.stat().size
    } else {
        endpoint.description.offset()
    };
    // RLIMIT_FSIZE, as `generic_write_checks` applies it to the whole iov
    // run: the limit is a property of the file position, not of any one
    // iovec, so it shortens the total and the loop below stops early.
    let checked = swapfile_check(endpoint.ops.as_ref())
        .and_then(|()| direct_io_check(&endpoint, offset, &iovecs));
    if let Err(errno) = checked {
        ctx.set_return(errno_ret(errno));
        return;
    }
    let count = match fsize_check_write(task, offset, count, || {
        endpoint.ops.stat().mode.file_type == narf_filesystem::FileType::File
    }) {
        Ok(c) => c,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    // `file_modified`, once the write may go ahead.
    if let Err(error) = endpoint_remove_privs(&endpoint, task) {
        ctx.set_return(errno_ret(copy_fs_errno(error)));
        return;
    }
    let mut iov_index = 0usize;
    let mut iov_offset = 0usize;
    while total < count {
        let want = core::cmp::min(CHUNK, count - total);
        let mut payload = alloc::vec::Vec::with_capacity(want);
        let mut copy_failed = None;
        while payload.len() < want {
            while iov_index < iovecs.len() && iov_offset == iovecs[iov_index].len {
                iov_index += 1;
                iov_offset = 0;
            }
            let Some(iovec) = iovecs.get(iov_index) else {
                break;
            };
            let n = core::cmp::min(iovec.len - iov_offset, want - payload.len());
            // SAFETY: import validated the source; guarded copy catches a
            // protection change before this chunk is submitted.
            match unsafe { copy_from_user_vec(iovec.base + iov_offset as u64, n) } {
                Ok(bytes) => payload.extend_from_slice(&bytes),
                Err(errno) => {
                    copy_failed = Some(errno);
                    break;
                }
            }
            iov_offset += n;
        }
        if let Some(errno) = copy_failed {
            if total == 0 {
                ctx.set_return(errno_ret(errno as i64));
                return;
            }
            break;
        }
        if payload.is_empty() {
            break;
        }
        if append {
            offset = endpoint.ops.stat().size;
        }
        // `generic_perform_write`: killable, see `killable_wait::write`.
        let sync =
            crate::killable_wait::WriteSync::of_description(endpoint.description.status_flags())
                .with_sb_flags(endpoint.description.sb_flags())
                .with_inode_flags(endpoint.ops.inode_flags())
                .with_rwf(rwf);
        let outcome = match write_step(&endpoint, task, offset, &mut payload, sync) {
            Ok(outcome) => outcome.unwrap_or(Err(narf_filesystem::FsError::WouldBlock)),
            Err(crate::killable_wait::Killed) => {
                ctx.set_return(errno_ret(EINTR));
                return;
            }
        };
        match outcome {
            Ok(0) if endpoint.ops.write_should_block() && total == 0 => {
                if endpoint.nonblocking() {
                    ctx.set_return(errno_ret(EAGAIN));
                } else if has_interrupting_signal(task) {
                    ctx.set_return(errno_ret(EINTR));
                } else if park_reexecute_on_fd(
                    ctx,
                    endpoint.ops.as_ref(),
                    narf_filesystem::POLL_OUT
                        | narf_filesystem::POLL_ERR
                        | narf_filesystem::POLL_HUP,
                ) {
                    return;
                } else {
                    ctx.set_return(SyscallReturn::ok(0));
                }
                return;
            }
            Ok(0) => break,
            Ok(written) if written <= payload.len() => {
                total += written;
                offset = offset.saturating_add(written as u64);
                if written < payload.len() {
                    break;
                }
            }
            Ok(_) => {
                if total == 0 {
                    ctx.set_return(errno_ret(EINVAL));
                    return;
                }
                break;
            }
            Err(narf_filesystem::FsError::WouldBlock) if total == 0 => {
                if endpoint.nonblocking() {
                    ctx.set_return(errno_ret(EAGAIN));
                } else if has_interrupting_signal(task) {
                    ctx.set_return(errno_ret(EINTR));
                } else if park_reexecute_on_fd(
                    ctx,
                    endpoint.ops.as_ref(),
                    narf_filesystem::POLL_OUT
                        | narf_filesystem::POLL_ERR
                        | narf_filesystem::POLL_HUP,
                ) {
                    return;
                } else {
                    ctx.set_return(SyscallReturn::ok(0));
                }
                return;
            }
            Err(narf_filesystem::FsError::WouldBlock) => break,
            Err(narf_filesystem::FsError::Restart) if total == 0 => {
                drop(_position_guard);
                handler_sys_read::restart_read(ctx);
                return;
            }
            Err(narf_filesystem::FsError::BrokenPipe) => {
                // Linux raises SIGPIPE only when nothing was sent
                // (`unix_stream_sendmsg` `out_pipe`); a successful
                // prefix returns its count with no signal.
                if total == 0 {
                    if endpoint.epipe_raises_sigpipe() {
                        raise_signal_pending(task, 13);
                    }
                    ctx.set_return(errno_ret(EPIPE));
                    return;
                }
                break;
            }
            Err(error) => {
                if total == 0 {
                    ctx.set_return(errno_ret(copy_fs_errno(error)));
                    return;
                }
                keep_reset(&endpoint.ops, error);
                break;
            }
        }
    }

    if !endpoint.ops.is_stream() {
        endpoint.description.set_offset(offset);
    }
    if total != 0 {
        endpoint.transferred(crate::fsnotify::bits::MODIFY);
    }
    ctx.set_return(SyscallReturn::ok(total as u64));
}
