// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `splice(fd_in, off_in*, fd_out, off_out*, len, flags)` — move data
/// between two fds, at least one of which must be a pipe. NARF reuses the
/// sendfile copy core rather than moving pipe buffers by reference.
///
/// Linux shape (`fs/splice.c::__do_splice`):
///   * neither fd a pipe → -EINVAL;
///   * an offset pointer for a pipe-side fd → -ESPIPE;
///   * an empty-but-open pipe source must BLOCK (or -EAGAIN under
///     SPLICE_F_NONBLOCK), never report a transient 0 as EOF — the same
///     lost-data class as the sendfile/copy_file_range transient-EOF bugs;
///   * symmetrically, a full pipe sink blocks or EAGAINs.
pub(crate) fn sys_splice(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let task = current_task_id();
    let fd_in = a.arg0 as u32;
    let off_in_ptr = a.arg1;
    let fd_out = a.arg2 as u32;
    let off_out_ptr = a.arg3;
    let requested = a.arg4 as usize;
    let flags = a.arg5 as u32 as u64;
    const SPLICE_F_NONBLOCK: u64 = 0x2;
    const SPLICE_F_MORE: u64 = 0x4;
    const SPLICE_F_ALL: u64 = 0xf; // MOVE | NONBLOCK | MORE | GIFT

    // fs/splice.c::splice returns 0 before validating flags, fds, or offset
    // pointers.  stress-ng intentionally probes this precedence.
    if requested == 0 {
        ctx.set_return(SyscallReturn::ok(0));
        return;
    }
    if flags & !SPLICE_F_ALL != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }

    // Linux fdget()s input then output. The paired snapshot preserves that
    // lookup order while pinning both descriptions in one table acquisition.
    let Some((input, output)) = copy_fd_endpoints(task, fd_in, fd_out) else {
        ctx.set_return(errno_ret(EBADF));
        return;
    };
    // Snapshot the endpoint kinds once. Besides avoiding repeated virtual
    // stat calls below, the source kind is NARF's analogue of Linux's
    // `file->f_op->splice_read` gate: the generic buffered implementation is
    // valid for regular and block-backed files, not character devices.
    let input_type = input.ops.stat().mode.file_type;
    let output_type = output.ops.stat().mode.file_type;
    let in_is_pipe = input_type == narf_filesystem::FileType::Fifo;
    let out_is_pipe = output_type == narf_filesystem::FileType::Fifo;

    // __do_splice identifies pipe endpoints before touching userspace.
    if (in_is_pipe && off_in_ptr != 0) || (out_is_pipe && off_out_ptr != 0) {
        ctx.set_return(errno_ret(ESPIPE));
        return;
    }

    // Linux imports off_out first, then off_in.  At most one can be useful
    // because a valid splice has a pipe on the other side.
    let import_offset = |ptr: u64| -> Result<Option<u64>, ()> {
        if ptr == 0 {
            return Ok(None);
        }
        // SAFETY: copy_from_user_vec validates the complete loff_t input.
        let bytes = unsafe { copy_from_user_vec(ptr, 8) }.map_err(|_| ())?;
        Ok(Some(u64::from_ne_bytes(bytes.try_into().unwrap())))
    };
    let explicit_out = match import_offset(off_out_ptr) {
        Ok(offset) => offset,
        Err(()) => {
            ctx.set_return(errno_ret(EFAULT));
            return;
        }
    };
    let explicit_in = match import_offset(off_in_ptr) {
        Ok(offset) => offset,
        Err(()) => {
            ctx.set_return(errno_ret(EFAULT));
            return;
        }
    };

    // do_splice checks both f_mode bits before deciding the pipe shape.
    if !input.readable() || !output.writable() {
        ctx.set_return(errno_ret(EBADF));
        return;
    }
    if !in_is_pipe && !out_is_pipe {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    if !out_is_pipe {
        if let Err(errno) = swapfile_check(output.ops.as_ref()) {
            ctx.set_return(errno_ret(errno));
            return;
        }
    }
    // kTLS `tls_sw_splice_read`: decrypted data records into a pipe.
    if !in_is_pipe && out_is_pipe {
        if let Some(sock) = socket_from_file_ops(input.ops.clone()) {
            if sock.ktls_rx_active() {
                // `do_splice`: an input offset needs FMODE_PREAD.
                if explicit_in.is_some() {
                    ctx.set_return(errno_ret(EINVAL));
                    return;
                }
                let nonblock = flags & SPLICE_F_NONBLOCK != 0 || input.nonblocking();
                ktls_splice_to_pipe(ctx, task, &sock, output.ops.as_ref(), requested, nonblock);
                return;
            }
        }
    }
    if !in_is_pipe
        && !matches!(
            input_type,
            narf_filesystem::FileType::File | narf_filesystem::FileType::Block
        )
    {
        // Character devices such as /dev/zero do not expose splice_read on
        // Linux. stress-ng probes this once and falls back to write(2).
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let positioned =
        |endpoint: &CopyFdEndpoint| !endpoint.ops.is_stream() && endpoint.ops.positioned();
    if explicit_in.is_some() && !positioned(&input)
        || explicit_out.is_some() && !positioned(&output)
    {
        ctx.set_return(errno_ret(EINVAL)); // lacks PREAD/PWRITE
        return;
    }
    if output.append() && !out_is_pipe {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    // do_splice runs rw_verify_area only on the NON-pipe side, against the
    // explicit offset or that file's f_pos: pipe->file checks (out, len),
    // file->pipe checks (in, len). pipe->pipe has no position at all, so
    // `splice(p0, NULL, q1, NULL, SIZE_MAX, 0)` is a legal "move what's
    // there" rather than the -EINVAL a blanket ssize_t test gave it.
    let verify = if in_is_pipe && !out_is_pipe {
        Some(explicit_out.unwrap_or_else(|| output.description.offset()))
    } else if out_is_pipe && !in_is_pipe {
        Some(explicit_in.unwrap_or_else(|| input.description.offset()))
    } else {
        None
    };
    if let Some(pos) = verify {
        if let Err(errno) = rw_verify_area_pos(pos, requested) {
            ctx.set_return(errno_ret(errno));
            return;
        }
    }

    // Two descriptors for the two ends of one pipe name the same
    // pipe_inode_info on Linux and must fail EINVAL rather than lock itself.
    if in_is_pipe && out_is_pipe {
        // Anonymous pipes can compare their shared queue directly. Keep the
        // readiness-cell identity fallback for other FIFO providers, but do
        // not activate readiness tracking merely for stress-ng's deliberate
        // self-splice error probe.
        let anonymous_pair = input
            .ops
            .as_any()
            .and_then(|any| any.downcast_ref::<crate::pipe::PipeRead>())
            .zip(
                output
                    .ops
                    .as_any()
                    .and_then(|any| any.downcast_ref::<crate::pipe::PipeWrite>()),
            );
        let same_pipe = anonymous_pair.map_or_else(
            || {
                input
                    .ops
                    .readiness_id()
                    .zip(output.ops.readiness_id())
                    .is_some_and(|(left, right)| left == right)
            },
            |(read, write)| read.shares_pipe_with(write),
        );
        if same_pipe {
            ctx.set_return(errno_ret(EINVAL));
            return;
        }
    }

    // A non-pipe destructive stream source has no peek/commit transaction in
    // NARF.  Fail closed instead of consuming bytes a short sink cannot take.
    let input_has_transactional_splice = crate::pipe::is_pipe(input.ops.as_ref());
    if input.ops.is_stream() && !input_has_transactional_splice {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }

    let nonblock = flags & SPLICE_F_NONBLOCK != 0
        || (in_is_pipe && input.nonblocking())
        || (out_is_pipe && output.nonblocking());
    // Full pipe sink, reader still open: EAGAIN or park+re-exec, checked
    // BEFORE any copying so nothing is consumed from fd_in (the park
    // re-executes the whole splice, which is only idempotent while the
    // source is untouched). `fs/splice.c` waits in wait_for_space().
    if !in_is_pipe
        && out_is_pipe
        && output.ops.poll_readiness() & narf_filesystem::POLL_OUT == 0
        && output.ops.write_should_block()
    {
        if nonblock {
            ctx.set_return(errno_ret(EAGAIN));
            return;
        }
        if park_reexecute_on_fd(
            ctx,
            output.ops.as_ref(),
            narf_filesystem::POLL_OUT | narf_filesystem::POLL_ERR,
        ) {
            return;
        }
        // Kernel-test context: fall through and report the 0-byte copy.
    }
    // The end of that `rw_verify_area`, once nothing makes this wait first.
    if let Some(pos) = verify {
        let asked = if in_is_pipe {
            output.may_write(Some(pos), requested)
        } else {
            input.may_read(Some(pos), requested)
        };
        if let Err(errno) = asked {
            ctx.set_return(errno_ret(errno));
            return;
        }
    }
    let more = flags & SPLICE_F_MORE != 0;
    // Use the established copy core for both directions. A destructive
    // pipe-take fast path used to publish source capacity before the sink had
    // accepted the bytes; a concurrent writer could refill that capacity and
    // the rollback then overfilled the pipe. A future zero-copy path needs an
    // explicit reservation/commit protocol before it can replace this path.
    let outcome = if in_is_pipe && out_is_pipe {
        let moved =
            crate::pipe::transfer(input.ops.as_ref(), output.ops.as_ref(), requested, false)
                .map(|result| result.map_err(CopyFdError::Fs))
                .unwrap_or_else(|| {
                    copy_fd_to_fd(&input, &output, explicit_in, explicit_out, requested, more)
                });
        Some(moved)
    } else if let Some(lock) = output.ops.tty_write_lock() {
        copy_fd_to_tty(ctx, &input, &output, lock, explicit_in, requested)
    } else {
        handler_sys_sendfile::copy_and_wait(
            ctx,
            &input,
            &output,
            explicit_in,
            explicit_out,
            requested,
            more,
        )
    };
    let Some(outcome) = outcome else {
        restart_interrupted_syscall(ctx, crate::user_task::SYSCALL_RESTART_SYS);
        return;
    };
    match outcome {
        Err(CopyFdError::Fs(narf_filesystem::FsError::WouldBlock)) => {
            // Empty source or full sink with no progress consumes nothing, so
            // EAGAIN or park+re-exec is safe. A partial transfer is returned as
            // its byte count by the copy core and is never re-executed.
            if nonblock {
                ctx.set_return(errno_ret(EAGAIN));
                return;
            }
            let (wait_ops, interest) = if in_is_pipe
                && input.ops.poll_readiness()
                    & (narf_filesystem::POLL_IN | narf_filesystem::POLL_HUP)
                    == 0
            {
                (
                    input.ops.as_ref(),
                    narf_filesystem::POLL_IN | narf_filesystem::POLL_HUP,
                )
            } else if !out_is_pipe && output.nonblocking() {
                // The sink's own answer: SPLICE_F_NONBLOCK is about pipes.
                ctx.set_return(errno_ret(EAGAIN));
                return;
            } else {
                (
                    output.ops.as_ref(),
                    narf_filesystem::POLL_OUT | narf_filesystem::POLL_ERR,
                )
            };
            if park_reexecute_on_fd(ctx, wait_ops, interest) {
                return;
            }
            ctx.set_return(SyscallReturn::ok(0));
        }
        Err(CopyFdError::Fs(narf_filesystem::FsError::BrokenPipe)) => {
            if output.epipe_raises_sigpipe() {
                raise_signal_pending(task, 13); // SIGPIPE
            }
            ctx.set_return(errno_ret(EPIPE));
        }
        // Nothing was moved.
        Err(CopyFdError::Fs(narf_filesystem::FsError::Restart)) => {
            handler_sys_read::restart_read(ctx);
        }
        Err(CopyFdError::Fs(error)) => {
            ctx.set_return(errno_ret(copy_fs_errno(error)));
        }
        Ok(total) => {
            if total != 0 {
                // In this order, so that they merge with those of a sink that says
                // the same itself.
                output.modified();
                input.accessed();
            }
            // __do_splice writes explicit offsets back only after a
            // nonnegative result, in off_out then off_in order.
            if let Some(start) = explicit_out {
                // SAFETY: guarded write-back catches a racing unmap.
                if unsafe {
                    copy_to_user(
                        off_out_ptr,
                        &start.saturating_add(total as u64).to_ne_bytes(),
                    )
                }
                .is_err()
                {
                    ctx.set_return(errno_ret(EFAULT));
                    return;
                }
            }
            if let Some(start) = explicit_in {
                // SAFETY: same complete loff_t write-back contract.
                if unsafe {
                    copy_to_user(
                        off_in_ptr,
                        &start.saturating_add(total as u64).to_ne_bytes(),
                    )
                }
                .is_err()
                {
                    ctx.set_return(errno_ret(EFAULT));
                    return;
                }
            }
            ctx.set_return(SyscallReturn::ok(total as u64));
        }
    }
}

/// Splice from a kTLS receive socket into a pipe: wait for pipe room, then
/// move one record's worth (`tls_sw_splice_read`).
fn ktls_splice_to_pipe(
    ctx: &mut dyn TrapContext,
    task: u64,
    sock: &narf_lib::tcb_arena::TcbArc<crate::socket::SocketFile>,
    pipe: &dyn narf_filesystem::FileOps,
    requested: usize,
    nonblock: bool,
) {
    use crate::socket::SockError;
    if pipe.poll_readiness() & narf_filesystem::POLL_OUT == 0 && pipe.write_should_block() {
        if nonblock {
            ctx.set_return(errno_ret(EAGAIN));
        } else if !park_reexecute_on_fd(
            ctx,
            pipe,
            narf_filesystem::POLL_OUT | narf_filesystem::POLL_ERR,
        ) {
            ctx.set_return(SyscallReturn::ok(0));
        }
        return;
    }
    let result = sock.ktls_splice_read(requested, &mut |bytes| match poll_blocking(
        pipe.write(0, bytes),
    ) {
        Some(Ok(n)) => Ok(n),
        Some(Err(narf_filesystem::FsError::BrokenPipe)) => Err(SockError::Pipe),
        Some(Err(narf_filesystem::FsError::WouldBlock)) | None => Err(SockError::WouldBlock),
        Some(Err(_)) => Err(SockError::InvalidArg),
    });
    match result {
        Ok(n) => ctx.set_return(SyscallReturn::ok(n as u64)),
        Err(SockError::WouldBlock) => {
            if nonblock {
                ctx.set_return(errno_ret(EAGAIN));
            } else if !park_reexecute_on_fd(
                ctx,
                &**sock,
                narf_filesystem::POLL_IN | narf_filesystem::POLL_HUP,
            ) {
                ctx.set_return(SyscallReturn::ok(0));
            }
        }
        Err(SockError::Pipe) => {
            raise_signal_pending(task, 13); // SIGPIPE
            ctx.set_return(errno_ret(EPIPE));
        }
        Err(e) => ctx.set_return(errno_ret(e.errno() as i64)),
    }
}
