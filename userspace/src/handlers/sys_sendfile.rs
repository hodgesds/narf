// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

const MAX_RW_COUNT: usize = 0x7fff_f000;

fn finish_sendfile(ctx: &mut dyn TrapContext, offset_ptr: u64, offset: u64, result: i64) {
    if offset_ptr != 0 {
        // Linux's syscall wrapper performs put_user() after do_sendfile even
        // when the transfer returned an error, so a write-back fault wins.
        // SAFETY: copy_to_user validates and brackets the user access.
        if unsafe { copy_to_user(offset_ptr, &offset.to_ne_bytes()) }.is_err() {
            ctx.set_return(errno_ret(EFAULT));
            return;
        }
    }
    ctx.set_return(SyscallReturn::ok(result as u64));
}

/// `sendfile(out_fd, in_fd, off*, count)` — Linux validation order and
/// kernel-buffered transfer semantics (`fs/read_write.c::do_sendfile`).
pub(crate) fn sys_sendfile(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let task = current_task_id();
    let out_fd = a.arg0 as u32;
    let in_fd = a.arg1 as u32;
    let offset_ptr = a.arg2;
    let requested = a.arg3 as usize;

    // The syscall wrapper imports the optional offset before either fd.
    let initial_offset = if offset_ptr != 0 {
        // SAFETY: copy_from_user_vec validates the complete loff_t input.
        let bytes = match unsafe { copy_from_user_vec(offset_ptr, 8) } {
            Ok(bytes) => bytes,
            Err(_) => {
                ctx.set_return(errno_ret(EFAULT));
                return;
            }
        };
        u64::from_ne_bytes(bytes.try_into().unwrap())
    } else {
        0
    };

    // Input fd and FMODE_READ precede every output-side check.
    let Some(input) = copy_fd_endpoint(task, in_fd) else {
        finish_sendfile(ctx, offset_ptr, initial_offset, -EBADF);
        return;
    };
    if !input.readable() {
        finish_sendfile(ctx, offset_ptr, initial_offset, -EBADF);
        return;
    }
    if offset_ptr != 0 && (input.ops.is_stream() || !input.ops.positioned()) {
        // Explicit offsets require FMODE_PREAD; pipes/sockets fail ESPIPE.
        finish_sendfile(ctx, offset_ptr, initial_offset, -ESPIPE);
        return;
    }

    // rw_verify_area(READ, in, &pos, count) runs on the explicit offset or,
    // without one, on `in->f_pos` — so `sendfile(out, in, NULL, SIZE_MAX)`
    // is -EINVAL (ssize_t count < 0), still ahead of any output-fd check.
    let verify_in = if offset_ptr != 0 {
        initial_offset
    } else {
        input.description.offset()
    };
    if let Err(errno) = rw_verify_area_pos(verify_in, requested) {
        finish_sendfile(ctx, offset_ptr, initial_offset, -errno);
        return;
    }
    let transfer_offset = (offset_ptr != 0).then_some(initial_offset);

    // Linux checks output only after the input fd/mode/range is valid.
    let Some(output) = copy_fd_endpoint(task, out_fd) else {
        finish_sendfile(ctx, offset_ptr, initial_offset, -EBADF);
        return;
    };
    if !output.writable() {
        finish_sendfile(ctx, offset_ptr, initial_offset, -EBADF);
        return;
    }
    if let Err(errno) = swapfile_check(output.ops.as_ref()) {
        finish_sendfile(ctx, offset_ptr, initial_offset, -errno);
        return;
    }
    let count = core::cmp::min(requested, MAX_RW_COUNT);
    // A non-pipe output goes through do_splice_direct: rw_verify_area(WRITE,
    // out, &out->f_pos, count), then O_APPEND -> -EINVAL.
    if !output.is_pipe() {
        if let Err(errno) = rw_verify_area_pos(output.description.offset(), count) {
            finish_sendfile(ctx, offset_ptr, initial_offset, -errno);
            return;
        }
    }
    if output.append() {
        finish_sendfile(ctx, offset_ptr, initial_offset, -EINVAL);
        return;
    }
    if count != 0
        && output.is_pipe()
        && output.ops.poll_readiness() & narf_filesystem::POLL_OUT == 0
        && output.ops.write_should_block()
    {
        if output.nonblocking() {
            finish_sendfile(ctx, offset_ptr, initial_offset, -EAGAIN);
            return;
        }
        if park_reexecute_on_fd(
            ctx,
            output.ops.as_ref(),
            narf_filesystem::POLL_OUT | narf_filesystem::POLL_ERR,
        ) {
            return;
        }
        finish_sendfile(ctx, offset_ptr, initial_offset, 0);
        return;
    }
    if offset_ptr == 0 && input.ops.is_stream() {
        // NARF streams do not provide Linux's splice_read/mmap source op.
        // Fail closed so an empty live pipe can never masquerade as EOF.
        // Linux 6.x also answers -EINVAL for a pipe source, but only after the
        // output fd is resolved (splice_direct_to_actor's S_ISREG test /
        // do_splice_read's missing ->splice_read): a bad out_fd is -EBADF.
        finish_sendfile(ctx, offset_ptr, initial_offset, -EINVAL);
        return;
    }
    let asked = input.may_read(Some(verify_in), count).and_then(|()| {
        if output.is_pipe() {
            Ok(())
        } else {
            output.may_write(Some(output.description.offset()), count)
        }
    });
    if let Err(errno) = asked {
        finish_sendfile(ctx, offset_ptr, initial_offset, -errno);
        return;
    }
    let copied = match output.ops.tty_write_lock() {
        Some(lock) => copy_fd_to_tty(ctx, &input, &output, lock, transfer_offset, count),
        None => copy_and_wait(ctx, &input, &output, transfer_offset, None, count, false),
    };
    let Some(copied) = copied else {
        restart_interrupted_syscall(ctx, crate::user_task::SYSCALL_RESTART_SYS);
        return;
    };
    let (result, advanced) = match copied {
        Ok(total) => {
            if total != 0 {
                input.accessed();
                output.modified();
            }
            (total as i64, total as u64)
        }
        Err(CopyFdError::Fs(narf_filesystem::FsError::WouldBlock)) => {
            if output.nonblocking() {
                (-EAGAIN, 0)
            } else {
                // No data or position was consumed, so re-execution is safe.
                if park_reexecute_on_fd(
                    ctx,
                    output.ops.as_ref(),
                    narf_filesystem::POLL_OUT | narf_filesystem::POLL_ERR,
                ) {
                    return;
                }
                // Kernel-test context cannot park.
                (0, 0)
            }
        }
        Err(CopyFdError::Fs(narf_filesystem::FsError::BrokenPipe)) => {
            if output.epipe_raises_sigpipe() {
                raise_signal_pending(task, 13); // SIGPIPE
            }
            (-EPIPE, 0)
        }
        Err(CopyFdError::Fs(narf_filesystem::FsError::Restart)) => {
            // Nothing was moved.
            handler_sys_read::restart_read(ctx);
            return;
        }
        Err(CopyFdError::Fs(error)) => (-copy_fs_errno(error), 0),
    };
    finish_sendfile(
        ctx,
        offset_ptr,
        initial_offset.saturating_add(advanced),
        result,
    );
}

/// [`copy_fd_to_fd`] for sendfile(2) and splice(2). Where a socket that may block has no room
/// for the rest, they wait for it, as each `sock_sendmsg` of `splice_to_socket` does
/// (`sk_stream_wait_memory`): the call is short only at the end of the input, or because of a
/// signal, an error or SO_SNDTIMEO. `None` if a signal came before anything was moved, for the
/// call to be made again.
#[inline(never)]
pub(super) fn copy_and_wait(
    ctx: &mut dyn TrapContext,
    input: &CopyFdEndpoint,
    output: &CopyFdEndpoint,
    explicit_in: Option<u64>,
    explicit_out: Option<u64>,
    count: usize,
    more: bool,
) -> Option<Result<usize, CopyFdError>> {
    /// 16 pages, which `splice_direct_to_actor` and `splice_to_socket` send at once.
    const MESSAGE: usize = 64 * 1024;
    let socket = socket_from_file_ops(output.ops.clone()).filter(|_| !output.nonblocking());
    let Some(socket) = socket else {
        return Some(copy_fd_to_fd(
            input,
            output,
            explicit_in,
            explicit_out,
            count,
            more,
        ));
    };
    let timeout_ns = crate::socket::timeo_ns(socket.sndtimeo());
    let interest = socket.send_wait_interest() | narf_filesystem::POLL_ERR;
    // The waits of one message have the time together, and each message anew.
    let mut left = (0, timeout_ns);
    let mut wait = |moved: usize| {
        let message = moved / MESSAGE;
        if message != left.0 {
            left = (message, timeout_ns);
        }
        let since = narf_scheduler::narf_time::monotonic_ns();
        let end = wait_for_room(ctx, output.ops.as_ref(), interest, left.1);
        let took = narf_scheduler::narf_time::monotonic_ns().saturating_sub(since);
        left.1 = left.1.map(|ns| ns.saturating_sub(took));
        end
    };
    match copy_in_turns(input, output, explicit_in, count, more, &mut wait) {
        Ok(total) => Some(Ok(total)),
        Err(Some(error)) => Some(Err(error)),
        // `sock_intr_errno`.
        Err(None) => {
            timeout_ns.map(|_| Err(CopyFdError::Fs(narf_filesystem::FsError::Interrupted)))
        }
    }
}

/// Sleep until the socket `ops` shows `interest`, for `timeout_ns` at most.
fn wait_for_room(
    ctx: &mut dyn TrapContext,
    ops: &dyn narf_filesystem::FileOps,
    interest: u32,
    timeout_ns: Option<u64>,
) -> WaitEnd {
    let task = current_task_id();
    let now = narf_scheduler::narf_time::monotonic_ns();
    let deadline = timeout_ns.map(|ns| SleepTarget::at(false, now.saturating_add(ns)));
    // Whether the socket told of room as it took the waker, or `false` if it takes none.
    let told = core::cell::Cell::new(None);
    let end = wait_event_interruptible(
        ctx,
        deadline,
        || told.get().is_some() || ops.poll_readiness() & interest != 0,
        |waker| {
            told.set(match ops.arm_readiness(task, interest, waker) {
                Some(Poll::Ready(_)) => Some(true),
                Some(Poll::Pending) => None,
                None => Some(false),
            });
        },
    );
    ops.disarm_readiness(task);
    match told.get() {
        Some(false) => WaitEnd::NoStack,
        _ => end,
    }
}

/// The part of [`copy_and_wait`] that moves the data: `wait` is called as often as the output
/// has no room, with what was moved until then. The error, or `None` for a signal, is of a
/// call that moved nothing.
fn copy_in_turns(
    input: &CopyFdEndpoint,
    output: &CopyFdEndpoint,
    explicit_in: Option<u64>,
    count: usize,
    more: bool,
    wait: &mut dyn FnMut(usize) -> WaitEnd,
) -> Result<usize, Option<CopyFdError>> {
    use narf_filesystem::{FsError, POLL_IN};
    let task = current_task_id();
    let from_pipe = crate::pipe::is_pipe(input.ops.as_ref());
    // Once something of a pipe was moved, the call does not wait for more of it.
    let is_empty = || from_pipe && input.ops.poll_readiness() & POLL_IN == 0;
    let mut total = 0usize;
    let error = loop {
        let at = explicit_in.map(|start| start.saturating_add(total as u64));
        match copy_fd_to_fd(input, output, at, None, count - total, more) {
            Ok(moved) => {
                total += moved;
                if moved == 0 || total == count || is_empty() || is_signal_pending(task) {
                    return Ok(total);
                }
                // Another turn shows whether that was the end of the input or of the room.
                continue;
            }
            Err(CopyFdError::Fs(FsError::WouldBlock)) if !is_empty() => {}
            Err(error) => break error,
        }
        // `sk_stream_wait_memory` looks for a signal before it sleeps, too.
        let end = match is_signal_pending(task) {
            true => WaitEnd::Interrupted,
            false => wait(total),
        };
        match end {
            WaitEnd::Done => {}
            WaitEnd::Interrupted if total == 0 => return Err(None),
            // Not `WouldBlock`, for which the caller would wait.
            WaitEnd::TimedOut => break CopyFdError::Fs(FsError::Other(EAGAIN as i32)),
            WaitEnd::Interrupted | WaitEnd::NoStack => break CopyFdError::Fs(FsError::WouldBlock),
        }
    };
    if total == 0 {
        return Err(Some(error));
    }
    if matches!(error, CopyFdError::Fs(FsError::BrokenPipe)) && output.epipe_raises_sigpipe() {
        // `sk_stream_error`, also where the count is what the call returns.
        raise_signal_pending(task, 13); // SIGPIPE
    }
    Ok(total)
}

#[cfg(feature = "kernel-test")]
mod kernel_smoke {
    use alloc::vec::Vec;

    use narf_filesystem::FsError;
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::{copy_fd_endpoint, copy_in_turns, poll_blocking, CopyFdError, WaitEnd, EAGAIN};
    use crate::abi_test_support::{a0, a2, a3, call, call_open, with_memfs, FAKE_TASK};
    use crate::syscall::Syscall;

    /// `splice_to_socket`: a file that is longer than the buffer of a blocking socket arrives
    /// whole, with a wait each time that the buffer is full. A signal or SO_SNDTIMEO ends that
    /// with the count so far, or with an error if nothing was moved.
    fn sendfile_waits_for_room_in_the_socket() -> TestResult {
        const AF_UNIX: u64 = 1;
        const SOCK_STREAM: u64 = 1;
        // The buffer takes 212992 bytes at most.
        let data: Vec<u8> = (0..700_000u32).map(|at| (at / 251) as u8).collect();
        with_memfs("/room", "room", &[("f", &data[..])], || {
            let path = b"/room/f\0";
            let file = call_open(path.as_ptr() as u64, u64::from(crate::fd::O_RDWR))
                .filter(|&file| file >= 0)
                .ok_or("open failed")? as u64;
            let mut ends = [0i32; 2];
            let args = a3(AF_UNIX, SOCK_STREAM, 0, ends.as_mut_ptr() as u64);
            if call(Syscall::SocketPair.raw(), args) != Some(0) {
                return Err("socketpair failed");
            }
            let ends = ends.map(|end| end as u64);
            let endpoint = |fd: u64| copy_fd_endpoint(FAKE_TASK, fd as u32).ok_or("no descriptor");
            let (input, output, reader) = (endpoint(file)?, endpoint(ends[0])?, endpoint(ends[1])?);
            let mut seen: Vec<u8> = Vec::new();
            let mut take = |most: usize| {
                let mut part = alloc::vec![0u8; most];
                let taken = poll_blocking(reader.ops.read(0, &mut part));
                let taken = taken.and_then(Result::ok).unwrap_or(0);
                seen.extend_from_slice(&part[..taken]);
                taken
            };
            let len = data.len();

            let mut waits = 0;
            let sent = copy_in_turns(&input, &output, Some(0), len, false, &mut |_| {
                waits += 1;
                match take(100_000) {
                    0 => WaitEnd::NoStack,
                    _ => WaitEnd::Done,
                }
            });
            if !matches!(sent, Ok(sent) if sent == len) || waits < 2 {
                return Err("the file was not sent whole, or without a wait");
            }
            while take(100_000) != 0 {}

            let ended =
                |end: WaitEnd| copy_in_turns(&input, &output, Some(0), len, false, &mut |_| end);
            if !matches!(ended(WaitEnd::Interrupted), Ok(sent) if (1..len).contains(&sent)) {
                return Err("a signal did not end the call with the count so far");
            }
            if !matches!(ended(WaitEnd::Interrupted), Err(None)) {
                return Err("a call that a signal ended at once is not made again");
            }
            let again = CopyFdError::Fs(FsError::Other(EAGAIN as i32));
            let timed_out = ended(WaitEnd::TimedOut).err().flatten();
            if timed_out.map(errno_of) != Some(errno_of(again)) {
                return Err("SO_SNDTIMEO did not end the call with EAGAIN");
            }
            while take(100_000) != 0 {}
            for fd in [file, ends[0], ends[1]] {
                let _ = call(Syscall::Close.raw(), a0(fd));
            }
            if seen[..len] != data[..] || seen[len..] != data[..seen.len() - len] {
                return Err("the data of the file did not arrive as it is");
            }
            Ok(())
        })
    }
    kernel_test_in!(
        "syscall_abi/sendfile",
        sendfile_waits_for_room_in_the_socket
    );

    /// `sock_sendmsg`: a socket that takes nothing says why, as to send(2).
    fn sendfile_has_the_error_of_the_socket() -> TestResult {
        const AF_INET: u64 = 2;
        const SOCK_DGRAM: u64 = 2;
        const EDESTADDRREQ: i64 = -89;
        with_memfs("/why", "why", &[("f", b"data")], || {
            let path = b"/why/f\0";
            let file = call_open(path.as_ptr() as u64, u64::from(crate::fd::O_RDWR))
                .filter(|&file| file >= 0)
                .ok_or("open failed")? as u64;
            let socket = call(Syscall::SocketOpen.raw(), a2(AF_INET, SOCK_DGRAM, 0))
                .filter(|&socket| socket >= 0)
                .ok_or("socket failed")? as u64;
            let sent = call(Syscall::Sendfile.raw(), a3(socket, file, 0, 4));
            for fd in [file, socket] {
                let _ = call(Syscall::Close.raw(), a0(fd));
            }
            if sent != Some(EDESTADDRREQ) {
                return Err("a datagram socket without a peer is not EDESTADDRREQ");
            }
            Ok(())
        })
    }
    kernel_test_in!("syscall_abi/sendfile", sendfile_has_the_error_of_the_socket);

    fn errno_of(error: CopyFdError) -> i64 {
        let CopyFdError::Fs(error) = error;
        super::copy_fs_errno(error)
    }
}
