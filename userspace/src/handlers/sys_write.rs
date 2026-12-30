// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// Pass a message of `len` bytes to a device that takes messages whole
/// ([`MessageOps`](narf_filesystem::MessageOps)). `fetch` copies the caller's
/// bytes from an offset on. The result is the length or a positive errno.
pub(super) fn write_message(
    endpoint: &super::CopyFdEndpoint,
    device: &dyn narf_filesystem::MessageOps,
    len: usize,
    mut fetch: impl FnMut(usize, &mut [u8]) -> Result<(), u64>,
) -> Result<usize, i64> {
    let written = device
        .write_message(len, &mut |at, part| {
            fetch(at, part).map_err(|_| narf_filesystem::FsError::BadAddress)
        })
        .map_err(copy_fs_errno)?;
    endpoint.modified();
    Ok(written)
}

/// Whether a write that ended with `errno` found no room for its message and
/// has to wait for it (`sock_alloc_send_pskb` of a tun file).
pub(super) fn waits_for_room(endpoint: &super::CopyFdEndpoint, errno: i64) -> bool {
    errno == EAGAIN && !endpoint.nonblocking() && endpoint.ops.message_ops().is_some()
}

/// Sleep until there is room for a message, then let the call be issued again.
#[inline(never)]
pub(super) fn wait_for_room(ctx: &mut dyn TrapContext, endpoint: &super::CopyFdEndpoint) {
    let room = narf_filesystem::POLL_OUT | narf_filesystem::POLL_ERR;
    if has_interrupting_signal(current_task_id()) {
        ctx.set_return(errno_ret(EINTR));
    } else if !park_reexecute_on_fd(ctx, endpoint.ops.as_ref(), room) {
        ctx.set_return(errno_ret(EAGAIN));
    }
}

/// `write(fd, buf, count)` with Linux `vfs_write` validation/error ordering.
/// Sleep until `ops.write_now(buf)` can make progress, then let the call be
/// issued again. The object names the condition (`FileOps::arm_write_now`);
/// without one, room to write (`POLL_OUT`) is the condition. Returns false
/// when this context cannot park.
fn park_for_write_now(
    ctx: &mut dyn TrapContext,
    ops: &dyn narf_filesystem::FileOps,
    buf: &[u8],
) -> bool {
    let wait_for_room = |ctx: &mut dyn TrapContext| {
        park_reexecute_on_fd(
            ctx,
            ops,
            narf_filesystem::POLL_OUT | narf_filesystem::POLL_ERR,
        )
    };
    if ctx.rip() == 0 {
        return false;
    }
    let task = current_task_id();
    let Some(waker) = narf_scheduler::stackful::current_stackful_waker() else {
        return wait_for_room(ctx);
    };
    match ops.arm_write_now(task, buf, &waker) {
        Some(core::task::Poll::Ready(_)) => {
            ops.disarm_readiness(task);
            #[cfg(target_arch = "x86_64")]
            const SYSCALL_INSN_LEN: u64 = 2;
            #[cfg(target_arch = "aarch64")]
            const SYSCALL_INSN_LEN: u64 = 4;
            ctx.set_rip(ctx.rip().wrapping_sub(SYSCALL_INSN_LEN));
            true
        }
        Some(core::task::Poll::Pending) => {
            let parked = park_reexecute_on_io_until(ctx, u64::MAX, true);
            ops.disarm_readiness(task);
            parked
        }
        None => wait_for_room(ctx),
    }
}

pub(crate) fn sys_write(ctx: &mut dyn TrapContext) {
    let fd = ctx.args().arg0 as u32;
    vfs_write(ctx);
    socket_transferred(ctx, fd, crate::fsnotify::bits::MODIFY);
}

fn vfs_write(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let fd_num = args.arg0 as u32;
    let user_ptr = args.arg1;
    let requested = args.arg2 as usize;
    let task = current_task_id();

    // ksys_write resolves fd first; vfs_write then checks FMODE_WRITE before
    // access_ok, including for count==0.
    let Some(endpoint) = copy_fd_endpoint(task, fd_num) else {
        ctx.set_return(errno_ret(EBADF));
        return;
    };
    if !endpoint.writable() {
        ctx.set_return(errno_ret(EBADF));
        return;
    }
    if let Err(errno) = validate_rw_user_range(user_ptr, requested) {
        ctx.set_return(errno_ret(errno as i64));
        return;
    }
    let count = core::cmp::min(requested, LINUX_MAX_RW_COUNT);
    // `vfs_write` has no zero-count shortcut: `f_op->write` sees the empty
    // request. That matters where the object refuses it (`eventfd_write`:
    // `count != sizeof(ucnt)` is -EINVAL); such an object takes its
    // synchronous entry below. `fuse_dev_write` has it refused too.
    if count == 0 && !endpoint.ops.sync_io() && endpoint.ops.message_ops().is_none() {
        ctx.set_return(if endpoint.ops.tty_hung_up() {
            errno_ret(EIO)
        } else {
            SyscallReturn::ok(0)
        });
        return;
    }

    // Resolve the pipe once, before socket-family probes and Arc cloning.
    if let Some(pipe) = crate::pipe::Endpoint::from_file(endpoint.ops.as_ref()) {
        // SAFETY: guarded copy initializes every destination byte on Ok and
        // retains no pointer. A failed page copy remains unpublished.
        unsafe {
            write_pipe_user(ctx, &endpoint, &pipe, count, |offset, dst, len| {
                copy_raw_from_user(dst, user_ptr + offset as u64, len)
            });
        }
        return;
    }

    if endpoint.ops.sync_io() {
        if let Some(io) = endpoint.ops.user_io() {
            // `sg_check_file_access`.
            if !endpoint
                .description
                .opener()
                .is_some_and(|c| c.is_current(task))
            {
                ctx.set_return(errno_ret(EPERM));
                return;
            }
            let context = handler_sys_ioctl::DeviceIoctlContext::new(endpoint.status_flags);
            match narf_filesystem::ioctl_domain::scope_user_io(
                endpoint.ops.ioctl_domain(),
                &context,
                |context| io.write_user(user_ptr, count, context),
            ) {
                Ok(written) => {
                    if written != 0 {
                        endpoint.modified();
                    }
                    ctx.set_return(SyscallReturn::ok(written));
                }
                Err(errno) => ctx.set_return(errno_ret(errno)),
            }
            return;
        }
    }

    // An object with a synchronous entry — an eventfd counter — is written
    // from a buffer on this stack: no staging `Vec`, no boxed future. Linux
    // `eventfd_write` (fs/eventfd.c) is the same straight call. A write that
    // has to wait sleeps until the object says this request can go through
    // and is then issued again.
    if count <= narf_filesystem::SYNC_IO_MAX && endpoint.ops.sync_io() {
        let mut small = [0u8; narf_filesystem::SYNC_IO_MAX];
        // SAFETY: the user range was validated above.
        if let Err(errno) = unsafe { copy_from_user(&mut small[..count], user_ptr) } {
            ctx.set_return(errno_ret(errno as i64));
            return;
        }
        match endpoint.ops.write_now(&small[..count]) {
            Ok(written) => ctx.set_return(SyscallReturn::ok(written as u64)),
            Err(narf_filesystem::FsError::WouldBlock) => {
                if endpoint.nonblocking() {
                    ctx.set_return(errno_ret(EAGAIN));
                } else if has_interrupting_signal(task) {
                    ctx.set_return(errno_ret(EINTR));
                } else if !park_for_write_now(ctx, endpoint.ops.as_ref(), &small[..count]) {
                    ctx.set_return(SyscallReturn::ok(0));
                }
            }
            Err(error) => ctx.set_return(errno_ret(copy_fs_errno(error))),
        }
        return;
    }

    if let Some(device) = endpoint.ops.message_ops() {
        let written = write_message(&endpoint, device, count, |at, part| {
            // SAFETY: the complete source range was validated above.
            unsafe { copy_from_user(part, user_ptr + at as u64) }
        });
        match written {
            Ok(written) => ctx.set_return(SyscallReturn::ok(written as u64)),
            Err(errno) if waits_for_room(&endpoint, errno) => wait_for_room(ctx, &endpoint),
            Err(errno) => ctx.set_return(errno_ret(errno)),
        }
        return;
    }

    // Preserve AF_PACKET's packet_snd errnos and datagram atomicity instead
    // of translating them through the narrower FileOps error enum/chunk loop.
    if let Some(packet) = crate::socket::packet::packet_socket_of(endpoint.ops.as_ref()) {
        // Clamped as in `writev`: a frame that long is `packet_snd`'s
        // -EMSGSIZE.
        // SAFETY: the complete source range was validated above.
        let payload = match unsafe { copy_from_user_vec(user_ptr, count.min(MAX_USER_COPY)) } {
            Ok(payload) => payload,
            Err(e) => {
                ctx.set_return(errno_ret(packet.packet_copy_errno(count, None, e as i64)));
                return;
            }
        };
        match packet.packet_write(&payload) {
            Ok(n) => ctx.set_return(SyscallReturn::ok(n as u64)),
            Err(e) => ctx.set_return(errno_ret(e)),
        }
        return;
    }

    // A blocking write() to a TCP, AF_UNIX, MPTCP or AF_VSOCK stream is its family's
    // `*_sendmsg` without flags: it returns only once the whole buffer is
    // queued. A non-blocking write() to one of the last three is the same call
    // with MSG_DONTWAIT (Linux `sock_write_iter` → `unix_stream_sendmsg`):
    // it queues what fits and returns that, or EAGAIN. `SocketFile::write`
    // would box a future around the same send.
    if let Some(sock) = socket_from_file_ops(endpoint.ops.clone()) {
        if sock.writes_are_messages() {
            // SAFETY: the complete source range was validated above; the
            // guarded copy reports a racing unmap.
            match unsafe { copy_from_user_vec(user_ptr, count.min(MAX_USER_COPY)) } {
                Ok(payload) => {
                    handler_sys_socket_send::message_write(ctx, fd_num, &sock, &payload);
                }
                Err(errno) => ctx.set_return(errno_ret(errno as i64)),
            }
            return;
        }
        let sends_in_units = sock.sends_in_units();
        if !endpoint.nonblocking() && !sock.is_nonblock() {
            let resumed = handler_sys_socket_recv::sock_timeo_take(ctx, &sock);
            if sends_in_units {
                handler_sys_socket_send::unix_blocking_send(
                    ctx, 0, &sock, user_ptr, count, resumed, false,
                );
                return;
            }
            if let Some(tcb) = sock.tcp_fast_path_id() {
                handler_sys_socket_send::tcp_blocking_send(
                    ctx, fd_num, 0, &sock, tcb, user_ptr, count, resumed,
                );
                return;
            }
        } else if sends_in_units {
            handler_sys_socket_send::unix_blocking_send(ctx, 0, &sock, user_ptr, count, None, true);
            return;
        }
    }

    // The blocking TCP path above already preserves protocol errnos.
    // Nonblocking write must do so too: FileOps::write cannot carry a TCP
    // reset/timeout and would otherwise collapse it into EINVAL.
    if let Some(sock) = socket_from_file_ops(endpoint.ops.clone()) {
        if sock.tcp_fast_path_id().is_some() {
            // SAFETY: the complete source range was validated above; this
            // bounded guarded copy still catches a racing unmap.
            let payload = match unsafe { copy_from_user_vec(user_ptr, count.min(1 << 20)) } {
                Ok(payload) => payload,
                Err(errno) => {
                    ctx.set_return(errno_ret(errno as i64));
                    return;
                }
            };
            match sock.dispatch_op(crate::socket::SocketOp::Send {
                buf: &payload,
                flags: 0,
                addr: None,
            }) {
                crate::socket::SocketOpResult::Ok(n) => ctx.set_return(SyscallReturn::ok(n)),
                crate::socket::SocketOpResult::Err(error) => {
                    if error == crate::socket::SockError::Pipe {
                        raise_signal_pending(task, 13);
                    }
                    ctx.set_return(errno_ret(error.errno() as i64));
                }
                _ => ctx.set_return(errno_ret(EINVAL)),
            }
            return;
        }
    }

    if let Some(lock) = endpoint.ops.tty_write_lock() {
        write_tty_user(ctx, &endpoint, lock, count, |offset, len| {
            // SAFETY: the complete source range was validated above; the
            // guarded copy still catches a racing unmap.
            unsafe { copy_from_user_vec(user_ptr + offset as u64, len) }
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
    // rw_verify_area(WRITE, file, &f_pos, count) runs in vfs_write before
    // the filesystem sees the write: f_pos + count past LLONG_MAX is -EINVAL.
    // It tests f_pos even for O_APPEND (i_size is only substituted later, in
    // generic_write_checks); streams pass ppos == NULL.
    if !endpoint.ops.is_stream() {
        let at = endpoint.description.offset();
        let verified = rw_verify_area_file(endpoint.ops.as_ref(), at, requested)
            .and_then(|()| endpoint.may_write(Some(at), requested));
        if let Err(errno) = verified {
            ctx.set_return(errno_ret(errno));
            return;
        }
    }
    // Not before the question above is answered: files share these locks, and whoever
    // answers may append to one.
    let append = appends(&endpoint, 0);
    let _append_guard = match lock_append(&endpoint, append) {
        Ok(guard) => guard,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };

    // An immutable file is not opened for writing. Whether a descriptor from
    // before still writes is up to the filesystem (`ext4_write_checks`).
    // `vfs_write` -> `file_remove_privs`: a write strips the set-user-ID
    // bit (and set-group-ID, when it is a privilege rather than the
    // mandatory-locking marker) and the file's capabilities. Without this,
    // anyone who can write a set-user-ID-root binary keeps it
    // set-user-ID-root.
    // The starting position is needed BEFORE `file_remove_privs`: Linux
    // reaches `generic_write_checks` (and its RLIMIT_FSIZE test) from inside
    // `generic_file_write_iter`, ahead of the `file_modified` that strips
    // set-user-ID. A write refused with -EFBIG must therefore leave the mode
    // bits alone — stripping them would let an unprivileged caller disarm a
    // set-user-ID binary with a write it is not even allowed to perform.
    //
    // For an O_APPEND write the position is `i_size`, read under the append
    // lock taken above, so the limit is tested against the offset the write
    // will actually use.
    let mut offset = if append {
        endpoint.ops.stat().size
    } else {
        endpoint.description.offset()
    };
    let segment = ImportedRwIovec {
        base: user_ptr,
        len: count,
    };
    let checked = swapfile_check(endpoint.ops.as_ref())
        .and_then(|()| direct_io_check(&endpoint, offset, &[segment]));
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

    if let Err(error) = endpoint_remove_privs(&endpoint, task) {
        ctx.set_return(errno_ret(copy_fs_errno(error)));
        return;
    }

    const CHUNK: usize = 64 * 1024;
    let mut total = 0usize;
    let pipe_write = endpoint
        .ops
        .as_any()
        .and_then(|any| any.downcast_ref::<crate::pipe::PipeWrite>());
    let fifo_write = endpoint
        .ops
        .as_any()
        .and_then(|any| any.downcast_ref::<narf_filesystem::fifo::FifoHandle>());
    while total < count {
        let want = core::cmp::min(CHUNK, count - total);
        let outcome = if let Some(pipe) = pipe_write {
            match pipe.write_from_user(user_ptr + total as u64, want) {
                Ok(outcome) => outcome,
                Err(errno) if total == 0 => {
                    ctx.set_return(errno_ret(errno as i64));
                    return;
                }
                Err(_) => break,
            }
        } else if let Some(fifo) = fifo_write {
            let mut copied_bytes = 0usize;
            let copied = poll_blocking(fifo.write_from_user(want, |dst| {
                // SAFETY: the complete original range passed
                // validate_rw_user_range; the guarded copy catches a racing
                // unmap after FIFO peer/fullness checks, as Linux does.
                unsafe { copy_from_user(dst, user_ptr + total as u64 + copied_bytes as u64) }?;
                copied_bytes += dst.len();
                Ok(())
            }))
            .unwrap_or(Err(narf_filesystem::fifo::FifoWriteError::WouldBlock));
            match copied {
                Ok(written) => Ok(written),
                Err(narf_filesystem::fifo::FifoWriteError::WouldBlock) => {
                    Err(narf_filesystem::FsError::WouldBlock)
                }
                Err(narf_filesystem::fifo::FifoWriteError::BadFd) => {
                    Err(narf_filesystem::FsError::BadFd)
                }
                Err(narf_filesystem::fifo::FifoWriteError::BrokenPipe) => {
                    Err(narf_filesystem::FsError::BrokenPipe)
                }
                Err(narf_filesystem::fifo::FifoWriteError::User(errno)) if total == 0 => {
                    ctx.set_return(errno_ret(errno as i64));
                    return;
                }
                Err(narf_filesystem::fifo::FifoWriteError::User(_)) => break,
            }
        } else {
            // SAFETY: the complete original range passed validate_rw_user_range;
            // each bounded guarded copy still catches a racing unmap.
            let mut payload = match unsafe { copy_from_user_vec(user_ptr + total as u64, want) } {
                Ok(payload) => payload,
                Err(errno) if total == 0 => {
                    ctx.set_return(errno_ret(errno as i64));
                    return;
                }
                Err(_) => break,
            };
            // `uhid_dev_create`: the request holds a pointer to the rest of it.
            if let Some((address, len)) = endpoint.ops.write_refers_to(&payload) {
                // SAFETY: the copy validates the range and contains faults;
                // nothing keeps the address.
                let written = unsafe { copy_from_user_vec(address, len) }
                    .map_err(|errno| errno as i64)
                    .and_then(|referred| {
                        poll_blocking(endpoint.ops.write_referring(&payload, &referred))
                            .unwrap_or(Err(narf_filesystem::FsError::WouldBlock))
                            .map_err(copy_fs_errno)
                    });
                ctx.set_return(match written {
                    Ok(written) => SyscallReturn::ok(written as u64),
                    Err(errno) => errno_ret(errno),
                });
                return;
            }
            if append {
                offset = endpoint.ops.stat().size;
            }
            // `generic_perform_write`: a fatal signal ends the wait; the
            // write lands whole without this task.
            // `killable_wait::write` also tells the file's cached pages.
            let sync = crate::killable_wait::WriteSync::of_description(
                endpoint.description.status_flags(),
            )
            .with_sb_flags(endpoint.description.sb_flags())
            .with_inode_flags(endpoint.ops.inode_flags());
            match write_step(&endpoint, task, offset, &mut payload, sync) {
                Ok(outcome) => outcome.unwrap_or(Err(narf_filesystem::FsError::WouldBlock)),
                Err(crate::killable_wait::Killed) => {
                    ctx.set_return(errno_ret(EINTR));
                    return;
                }
            }
        };
        match outcome {
            Ok(0) if endpoint.ops.write_should_block() && total == 0 => {
                if endpoint.nonblocking() {
                    ctx.set_return(errno_ret(EAGAIN));
                    return;
                }
                if has_interrupting_signal(task) {
                    ctx.set_return(errno_ret(EINTR));
                    return;
                }
                if park_reexecute_on_fd(
                    ctx,
                    endpoint.ops.as_ref(),
                    narf_filesystem::POLL_OUT | narf_filesystem::POLL_ERR,
                ) {
                    return;
                }
                ctx.set_return(SyscallReturn::ok(0));
                return;
            }
            Ok(0) => break,
            Ok(written) if written <= want => {
                total += written;
                offset = offset.saturating_add(written as u64);
                if written < want {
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
                    return;
                }
                if has_interrupting_signal(task) {
                    ctx.set_return(errno_ret(EINTR));
                    return;
                }
                if park_reexecute_on_fd(
                    ctx,
                    endpoint.ops.as_ref(),
                    narf_filesystem::POLL_OUT | narf_filesystem::POLL_ERR,
                ) {
                    return;
                }
                ctx.set_return(SyscallReturn::ok(0));
                return;
            }
            Err(narf_filesystem::FsError::Restart) if total == 0 => {
                drop(_position_guard);
                handler_sys_read::restart_read(ctx);
                return;
            }
            Err(narf_filesystem::FsError::BrokenPipe) => {
                if endpoint.epipe_raises_sigpipe() {
                    raise_signal_pending(task, 13); // SIGPIPE even after a prefix
                }
                if total == 0 {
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
        // Re-enqueue a FIFO reader parked on the empty buffer (see the helper).
        wake_fifo_io_waiters(endpoint.ops.as_ref());
    }
    ctx.set_return(SyscallReturn::ok(total as u64));
}
