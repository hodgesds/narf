// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

pub(crate) fn sys_socket_recv(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let fd = args.arg0 as u32;
    let buf_ptr = args.arg1;
    // `import_ubuf` clamps an oversized length to MAX_RW_COUNT rather than
    // failing; NARF's staging bound is MAX_USER_COPY.
    let buf_len = core::cmp::min(args.arg2 as usize, MAX_USER_COPY);
    let flags = args.arg3 as u32;
    // Linux __sys_recvfrom imports the destination iterator before fd lookup,
    // so a faulting non-empty buffer wins over EBADF/ENOTSOCK.
    if buf_len > 0 && validate_user_range(buf_ptr, buf_len).is_err() {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    let sock = match current_socket_result(fd) {
        Ok(s) => s,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    // SO_RCVTIMEO: pick up this call's deadline if it is re-executing.
    let resumed = sock_timeo_take(ctx, &sock);
    // A recv is non-blocking if the fd is O_NONBLOCK or the call carries
    // MSG_DONTWAIT (0x40). Such a recv must return EAGAIN the instant the ring
    // is empty-but-open — NEVER park. GLib's GSocket does exactly non-blocking
    // recv() + its own poll loop; parking here stalls its dbus auth handshake,
    // and the old "set 0 then yield" path could even surface a spurious 0 (EOF).
    const MSG_DONTWAIT: u32 = 0x40;
    // MSG_ERRQUEUE never waits either: `ip_recv_error` returns EAGAIN at once
    // when the error queue is empty (net/ipv4/ip_sockglue.c:535).
    let nonblock = (flags & (MSG_DONTWAIT | crate::socket::MSG_ERRQUEUE)) != 0
        || fd::with_table(current_task_id(), |t| {
            t.status_flags(fd)
                .map(|flags| flags & crate::fd::O_NONBLOCK != 0)
                .unwrap_or(false)
        })
        .unwrap_or(false);
    // MSG_WAITALL on a blocking kernel-TCP socket waits for the full length
    // (Linux `tcp_recvmsg_locked`: `target = sock_rcvlowat(sk, waitall, len)`).
    // With no flag but MSG_DONTWAIT and no address to report, a receive on a
    // connected AF_UNIX stream is `read(2)`: Linux `sock_read_iter` and
    // `sock_recvmsg` both end in `unix_stream_read_generic`. It takes the
    // same handler path, which stages what is queued (on the stack for a
    // small message) instead of a zeroed copy of the whole request.
    if flags & !MSG_DONTWAIT == 0
        && args.arg4 == 0
        && sock.domain == crate::socket::AF_UNIX
        && sock.kind == crate::socket::SOCK_STREAM
        && sock.is_unix_connected()
    {
        unix_blocking_recv(ctx, &sock, buf_ptr, buf_len, resumed, nonblock);
        return;
    }
    if tls_receives_in_passes(ctx, &sock, flags, nonblock) {
        let result = tls_recv(
            ctx,
            &sock,
            buf_len,
            flags,
            nonblock,
            resumed,
            (0, 0),
            |at, bytes| {
                // SAFETY: the whole destination range was validated above; the
                // guarded copy reports a racing unmap.
                unsafe { copy_to_user(buf_ptr + at as u64, bytes) }.is_ok()
            },
        );
        match result {
            None => {}
            Some(Ok(n)) => {
                // A connected stream has no source address to report.
                if args.arg4 != 0 {
                    if let Err(errno) = move_addr_to_user(None, args.arg4, args.arg5) {
                        ctx.set_return(errno_ret(errno));
                        return;
                    }
                }
                ctx.set_return(SyscallReturn::ok(n as u64));
            }
            Some(Err(e)) => ctx.set_return(SyscallReturn::ok((-(e.errno() as i64)) as u64)),
        }
        return;
    }
    const MSG_WAITALL: u32 = 0x100;
    if flags & MSG_WAITALL != 0 && flags & crate::socket::MSG_PEEK == 0 && !nonblock && buf_len > 0
    {
        if let Some(tcb) = sock.tcp_fast_path_id() {
            match tcp_recv_waitall(ctx, &sock, tcb, buf_ptr, buf_len, resumed) {
                None => {}
                Some(Ok(n)) => {
                    if args.arg4 != 0 {
                        if let Err(errno) = move_addr_to_user(None, args.arg4, args.arg5) {
                            ctx.set_return(errno_ret(errno));
                            return;
                        }
                    }
                    ctx.set_return(SyscallReturn::ok(n as u64));
                }
                Some(Err(crate::socket::SockError::WouldBlock)) => {
                    socket_recv_would_block(ctx, nonblock, sock.as_ref(), resumed);
                }
                Some(Err(e)) => ctx.set_return(SyscallReturn::ok((-(e.errno() as i64)) as u64)),
            }
            return;
        }
    }
    let mut buf = match try_zeroed_staging(buf_len) {
        Ok(buf) => buf,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    // Linux `sock_recvmsg` sleeps inside the protocol's receive
    // (`unix_stream_data_wait`, `__skb_wait_for_more_packets`,
    // `sk_wait_data`) and takes the data once woken. It does not return to
    // user mode to issue the call again, and neither does this.
    let wake_interest = narf_filesystem::POLL_IN | narf_filesystem::POLL_HUP;
    let mut resumed = resumed;
    let mut waited = false;
    let result = loop {
        // SO_RCVLOWAT: a blocking stream receive waits until the
        // low-water mark (or EOF/error) even though some bytes are
        // already buffered; a non-blocking receive takes what is there.
        if !nonblock && sock.stream_rcv_below_lowat(buf_len) {
            match lowat_wait(ctx, &sock, wake_interest, resumed) {
                LowatWait::Again(deadline) => {
                    resumed = deadline;
                    waited = true;
                    continue;
                }
                LowatWait::Proceed => {}
                LowatWait::Done => return,
            }
        }
        let result = sock.dispatch_op(crate::socket::SocketOp::Recv {
            buf: &mut buf,
            flags,
        });
        if nonblock
            || !matches!(
                result,
                crate::socket::SocketOpResult::Err(crate::socket::SockError::WouldBlock)
            )
        {
            break result;
        }
        match socket_wait_in_place(ctx, &sock, wake_interest, sock.rcvtimeo(), resumed, EAGAIN) {
            Some(deadline) => {
                resumed = deadline;
                waited = true;
            }
            None => return,
        }
    };
    if waited {
        // An AF_UNIX stream sleeper is woken one per event: pass on what
        // this call leaves behind.
        sock.unix_stream_relay(wake_interest);
    }
    let (result, truncated_full_len) = match result {
        crate::socket::SocketOpResult::ReceivedTruncated {
            copied,
            full_len,
            peer,
        } => (
            crate::socket::SocketOpResult::Received { n: copied, peer },
            Some(full_len),
        ),
        other => (other, None),
    };
    match result {
        crate::socket::SocketOpResult::Received { n, peer } => {
            // recv()/recvfrom() cannot return ancillary data. Consume and
            // drop any rights/credentials attached to this record so a later
            // recvmsg cannot steal them from the wrong message.
            drop(sock.unix_take_recv_fds());
            let _ = sock.recvmsg_cred();
            let _ = sock.take_netlink_user_recv_cred();
            let _ = sock.netlink_pktinfo();
            let _ = sock.take_packet_recv_ancillary();
            // Copy received bytes back to user under SMAP bracket.
            // SAFETY: ptr validated above; AS still active.
            // Linux permits recv(fd, NULL, 0, MSG_PEEK|MSG_TRUNC) as a
            // datagram-length probe. Do not validate/copy a zero-byte range:
            // a null pointer is valid when no payload bytes are requested.
            if n > 0 && unsafe { copy_to_user(buf_ptr, &buf[..n]) }.is_err() {
                ctx.set_return(errno_ret(EFAULT));
                return;
            }
            // recvfrom source-address output: arg4 points to sockaddr storage,
            // arg5 points to its in/out socklen_t. Plain recv passes arg4 = 0.
            // `__sys_recvfrom` runs `move_addr_to_user` whenever `addr` is
            // non-NULL, so a NULL/faulting addrlen is -EFAULT and a
            // connection-oriented socket (no source address) reports 0.
            if args.arg4 != 0 {
                if let Err(errno) = move_addr_to_user(peer.as_ref(), args.arg4, args.arg5) {
                    ctx.set_return(errno_ret(errno));
                    return;
                }
            }
            let returned = if flags & crate::socket::MSG_TRUNC != 0 {
                truncated_full_len.unwrap_or(n)
            } else {
                n
            };
            ctx.set_return(SyscallReturn::ok(returned as u64));
        }
        crate::socket::SocketOpResult::Err(crate::socket::SockError::WouldBlock) => {
            socket_recv_would_block(ctx, nonblock, sock.as_ref(), resumed);
        }
        crate::socket::SocketOpResult::Err(e) => {
            ctx.set_return(SyscallReturn::ok((-(e.errno() as i64)) as u64));
        }
        _ => ctx.set_return(errno_ret(EINVAL)), // unreachable
    }
}

/// An empty receive queue: a non-blocking receive reports -EAGAIN at once; a
/// blocking one parks on the socket's read readiness and RE-EXECUTES the
/// syscall when woken (`sock_recvmsg` sleeps in the protocol's wait loop and
/// never returns a spurious 0, which a caller would read as EOF). The sleep
/// is bounded by SO_RCVTIMEO (`sock_rcvtimeo`).
pub(super) fn socket_recv_would_block(
    ctx: &mut dyn TrapContext,
    nonblock: bool,
    sock: &crate::socket::SocketFile,
    resumed: Option<u64>,
) {
    if nonblock {
        ctx.set_return(errno_ret(EAGAIN));
        return;
    }
    socket_block(
        ctx,
        sock,
        narf_filesystem::POLL_IN | narf_filesystem::POLL_HUP,
        sock.rcvtimeo(),
        resumed,
    );
}

/// Identity of one blocking socket call across its re-executions: the
/// syscall's return address (unchanged by the RIP rewind) and the socket.
fn sock_timeo_key(ctx: &dyn TrapContext, sock: &crate::socket::SocketFile) -> u64 {
    (ctx.rip() ^ (sock as *const crate::socket::SocketFile as u64).rotate_left(17)) | 1
}

/// Take the persisted SO_RCVTIMEO/SO_SNDTIMEO deadline of a parked socket
/// call. Every socket handler that can block calls this FIRST, so the
/// deadline survives only for as long as the same call keeps re-executing;
/// a call that completes (or a different call) leaves nothing behind.
pub(super) fn sock_timeo_take(
    ctx: &dyn TrapContext,
    sock: &crate::socket::SocketFile,
) -> Option<u64> {
    use core::sync::atomic::Ordering;
    let uctx = crate::user_task::current_user_task()?;
    // SAFETY: the live per-task context of the task executing this syscall;
    // only atomics are touched.
    let uc = unsafe { &*uctx };
    let key = uc.sock_timeo_key.swap(0, Ordering::AcqRel);
    let deadline = uc.sock_timeo_deadline_ns.swap(0, Ordering::AcqRel);
    (key != 0 && key == sock_timeo_key(ctx, sock) && deadline != 0).then_some(deadline)
}

/// Persist this call's SO_*TIMEO deadline across its re-executions
/// (the store half of [`sock_timeo_take`]), for waits that park on
/// the net-I/O backstop rather than fd readiness — a fresh AF_UNIX
/// client's poll mask is always OUT|HUP, so arming readiness on it
/// would busy-re-execute (#4094).
pub(super) fn sock_timeo_store(
    ctx: &dyn TrapContext,
    sock: &crate::socket::SocketFile,
    deadline: u64,
) {
    use core::sync::atomic::Ordering;
    if let Some(uctx) = crate::user_task::current_user_task() {
        // SAFETY: as in `sock_timeo_take`.
        let uc = unsafe { &*uctx };
        uc.sock_timeo_deadline_ns.store(deadline, Ordering::Release);
        uc.sock_timeo_key
            .store(sock_timeo_key(ctx, sock), Ordering::Release);
    }
}

/// A blocking socket operation that cannot make progress. `timeo` is the
/// socket's SO_RCVTIMEO / SO_SNDTIMEO in jiffies (`None` = forever) and
/// `resumed` the deadline carried over from this call's previous
/// execution. Linux's wait loops (`sk_wait_data`, `sock_wait_for_wmem`,
/// `inet_csk_wait_for_connect`, `unix_wait_for_peer`) return -EAGAIN when
/// the timeout runs out and `sock_intr_errno(timeo)` — -EINTR for a finite
/// timeout — when a signal interrupts the wait.
pub(super) fn socket_block(
    ctx: &mut dyn TrapContext,
    sock: &crate::socket::SocketFile,
    interest: u32,
    timeo: Option<u64>,
    resumed: Option<u64>,
) {
    socket_block_with(ctx, sock, interest, timeo, resumed, EAGAIN);
}

/// [`socket_block`] with the errno a timed-out wait returns: EAGAIN for the
/// data waits, the state-switch err for `inet_wait_for_connect`.
pub(super) fn socket_block_with(
    ctx: &mut dyn TrapContext,
    sock: &crate::socket::SocketFile,
    interest: u32,
    timeo: Option<u64>,
    resumed: Option<u64>,
    timeout_errno: i64,
) {
    use core::sync::atomic::Ordering;
    let Some(timeo_ns) = crate::socket::timeo_ns(timeo) else {
        if park_reexecute_on_fd(ctx, sock, interest) {
            return;
        }
        // Kernel-test / nested (recvmmsg) context cannot sleep: surface the
        // retryable condition rather than a fabricated EOF.
        ctx.set_return(errno_ret(EAGAIN));
        return;
    };
    let now = narf_scheduler::narf_time::monotonic_ns();
    let deadline = resumed.unwrap_or_else(|| now.saturating_add(timeo_ns));
    if timeo_ns == 0 || now >= deadline {
        ctx.set_return(errno_ret(timeout_errno));
        return;
    }
    if has_interrupting_signal(current_task_id()) {
        ctx.set_return(errno_ret(EINTR));
        return;
    }
    let key = sock_timeo_key(ctx, sock);
    if let Some(uctx) = crate::user_task::current_user_task() {
        // SAFETY: as in `sock_timeo_take`.
        let uc = unsafe { &*uctx };
        uc.sock_timeo_deadline_ns.store(deadline, Ordering::Release);
        uc.sock_timeo_key.store(key, Ordering::Release);
    }
    if park_reexecute_on_fd_until(ctx, sock, interest, deadline) {
        // `sock_intr_errno(timeo)`: a signal ending a FINITE socket timeout
        // is -EINTR, never -ERESTARTSYS, so even an SA_RESTART handler sees
        // EINTR. Handing the exit trap this restart-pending frame would let
        // SA_RESTART re-run the wait; finish the call here instead.
        if has_interrupting_signal(current_task_id()) {
            resume_parked_syscall_in_place(ctx);
            let _ = sock_timeo_take(ctx, sock);
            ctx.set_return(errno_ret(EINTR));
        }
        return;
    }
    let _ = sock_timeo_take(ctx, sock);
    ctx.set_return(errno_ret(timeout_errno));
}

/// Bytes the same blocking stream call (same syscall return address and
/// socket) had already moved before it parked; 0 for a fresh call. Taken —
/// a completed call never leaves progress for the next one.
pub(super) fn sock_progress_take(ctx: &dyn TrapContext, sock: &crate::socket::SocketFile) -> usize {
    use core::sync::atomic::Ordering;
    let Some(uctx) = crate::user_task::current_user_task() else {
        return 0;
    };
    // SAFETY: the live per-task context of the task executing this syscall;
    // only atomics are touched.
    let uc = unsafe { &*uctx };
    let key = uc.sock_progress_key.swap(0, Ordering::AcqRel);
    let done = uc.sock_progress_done.swap(0, Ordering::AcqRel);
    if key != 0 && key == sock_timeo_key(ctx, sock) {
        done as usize
    } else {
        0
    }
}

fn sock_progress_store(ctx: &dyn TrapContext, sock: &crate::socket::SocketFile, done: usize) {
    use core::sync::atomic::Ordering;
    if let Some(uctx) = crate::user_task::current_user_task() {
        // SAFETY: as in `sock_progress_take`.
        let uc = unsafe { &*uctx };
        uc.sock_progress_done.store(done as u64, Ordering::Release);
        uc.sock_progress_key
            .store(sock_timeo_key(ctx, sock), Ordering::Release);
    }
}

/// Sleep inside a blocking socket call that has moved nothing yet.
///
/// Linux sleeps inside the protocol call (`unix_stream_data_wait`,
/// `__skb_wait_for_more_packets`, `sk_wait_data`, `inet_csk_wait_for_connect`,
/// `inet_wait_for_connect`) and carries on from there once woken. The
/// handler does the same. `Some(deadline)`: try the operation again, keeping
/// that SO_*TIMEO deadline for the next wait. `None`: the call is over; its
/// return value is set, or the frame is left restart-pending for a signal.
/// `timeout_errno` is what an expired timeout returns.
///
/// A task that cannot sleep on its own stack still returns to user mode and
/// issues the call again; this function does not return to its caller then.
pub(super) fn socket_wait_in_place(
    ctx: &mut dyn TrapContext,
    sock: &crate::socket::SocketFile,
    interest: u32,
    timeo: Option<u64>,
    resumed: Option<u64>,
    timeout_errno: i64,
) -> Option<Option<u64>> {
    match stream_wait_with_progress(ctx, sock, interest, timeo, resumed, 0) {
        StreamWait::Retry(deadline) => Some(deadline),
        StreamWait::Fail(crate::socket::SockError::WouldBlock) => {
            ctx.set_return(errno_ret(timeout_errno));
            None
        }
        StreamWait::Fail(err) => {
            ctx.set_return(SyscallReturn::ok((-(err.errno() as i64)) as u64));
            None
        }
        StreamWait::Return | StreamWait::Restart => None,
    }
}

/// Outcome of waiting for `SO_RCVLOWAT` with bytes already buffered.
pub(super) enum LowatWait {
    /// Woken: re-check the mark, keeping this `SO_RCVTIMEO` deadline.
    Again(Option<u64>),
    /// Timeout or signal with bytes buffered: Linux returns the partial
    /// count, so proceed to take what is queued.
    Proceed,
    /// The return value is already set (error or restart-pending).
    Done,
}

/// Wait for the low-water mark. The buffered byte count is the wait's
/// progress, so an expired `SO_RCVTIMEO` or a signal returns the partial
/// data instead of `-EAGAIN`/`-EINTR` (`tcp_recvmsg` copied > 0).
pub(super) fn lowat_wait(
    ctx: &mut dyn TrapContext,
    sock: &crate::socket::SocketFile,
    interest: u32,
    resumed: Option<u64>,
) -> LowatWait {
    match stream_wait_with_progress(
        ctx,
        sock,
        interest,
        sock.rcvtimeo(),
        resumed,
        sock.inq_bytes(),
    ) {
        StreamWait::Retry(deadline) => LowatWait::Again(deadline),
        StreamWait::Return => LowatWait::Proceed,
        StreamWait::Fail(err) => {
            ctx.set_return(SyscallReturn::ok((-(err.errno() as i64)) as u64));
            LowatWait::Done
        }
        StreamWait::Restart => LowatWait::Done,
    }
}

/// What a progress-keeping stream wait decided.
pub(super) enum StreamWait {
    /// The wait ended on this task's own stack: retry the transfer in place
    /// with the same local progress. Carries the SO_*TIMEO deadline the next
    /// wait must keep (`None` = no timeout).
    Retry(Option<u64>),
    /// `done > 0`: stop here and return the bytes already moved (Linux
    /// returns the partial count when a signal, the SO_{RCV,SND}TIMEO
    /// timeout or a non-sleeping context ends the wait after some progress).
    Return,
    /// `done == 0`: fail the call with this error — -EAGAIN for an expired
    /// SO_*TIMEO (or a context that cannot sleep), -EINTR for a signal that
    /// ends a FINITE timeout (`sock_intr_errno`).
    Fail(crate::socket::SockError),
    /// `done == 0`: a signal ended an INFINITE wait (`-ERESTARTSYS`). The
    /// frame is left rewound and restart-pending; the caller returns WITHOUT
    /// a value and the exit trap restarts the call (SA_RESTART) or completes
    /// it as -EINTR.
    Restart,
}

/// Wait inside a blocking stream call (`done` bytes moved so far) until
/// `interest` is ready. Linux `sk_stream_wait_memory` / `sock_wait_for_wmem`
/// / `sk_wait_data` sleep inside the protocol loop and return the partial
/// count instead of an error once something was copied, so this wait must
/// not hand the exit trap a restart-pending frame after progress: a signal
/// delivered over one would turn the partial count into `-EINTR` (or, with
/// SA_RESTART, keep transferring). An own-stack park returns here and the
/// caller loops in place ([`StreamWait::Retry`]); its next wait sees the
/// signal or the expired deadline first. With nothing moved, a signal is
/// `sock_intr_errno(timeo)`: [`StreamWait::Restart`] for an infinite wait,
/// -EINTR for a finite one. The legacy longjmp park never returns here; it
/// keeps `done` (and the SO_*TIMEO deadline) for the re-execution instead.
pub(super) fn stream_wait_with_progress(
    ctx: &mut dyn TrapContext,
    sock: &crate::socket::SocketFile,
    interest: u32,
    timeo: Option<u64>,
    resumed: Option<u64>,
    done: usize,
) -> StreamWait {
    use core::sync::atomic::Ordering;
    let timeout_ns = crate::socket::timeo_ns(timeo);
    let interrupted = |ctx: &mut dyn TrapContext| {
        if done > 0 {
            StreamWait::Return
        } else if timeout_ns.is_some() {
            StreamWait::Fail(crate::socket::SockError::Stack(EINTR as i32))
        } else {
            leave_syscall_restart_pending(ctx);
            StreamWait::Restart
        }
    };
    let timed_out = || {
        if done > 0 {
            StreamWait::Return
        } else {
            StreamWait::Fail(crate::socket::SockError::WouldBlock)
        }
    };
    if has_interrupting_signal(current_task_id()) {
        return interrupted(ctx);
    }
    let deadline = match timeout_ns {
        None => u64::MAX,
        Some(0) => return timed_out(),
        Some(t) => {
            let now = narf_scheduler::narf_time::monotonic_ns();
            let d = resumed.unwrap_or_else(|| now.saturating_add(t));
            if now >= d {
                return timed_out();
            }
            if let Some(uctx) = crate::user_task::current_user_task() {
                // SAFETY: as in `sock_timeo_take`.
                let uc = unsafe { &*uctx };
                uc.sock_timeo_deadline_ns.store(d, Ordering::Release);
                uc.sock_timeo_key
                    .store(sock_timeo_key(ctx, sock), Ordering::Release);
            }
            d
        }
    };
    sock_progress_store(ctx, sock, done);
    if stream_park(ctx, sock, interest, deadline) {
        // A `true` return means control is back in this handler: the
        // own-stack park already ended, or the fd was ready at arm time (a
        // legacy longjmp park never returns). RIP is still rewound. Drop the
        // re-execution state first, keyed by the original syscall return
        // address, since the caller keeps `done` and the deadline locally.
        resume_parked_syscall_in_place(ctx);
        let _ = sock_progress_take(ctx, sock);
        let _ = sock_timeo_take(ctx, sock);
        if done == 0 && has_interrupting_signal(current_task_id()) {
            // Leaving without the data or room this task may have been
            // woken for: pass the wake on.
            sock.unix_stream_relay(interest);
            return interrupted(ctx);
        }
        return StreamWait::Retry((deadline != u64::MAX).then_some(deadline));
    }
    let _ = sock_progress_take(ctx, sock);
    let _ = sock_timeo_take(ctx, sock);
    sock.unix_stream_relay(interest);
    timed_out()
}

/// Sleep until `sock` shows `interest` or `deadline` passes; the return value
/// is that of [`park_reexecute_on_fd_until`].
///
/// A connected AF_UNIX stream waits with the task's own wait entry on the
/// ring's readiness cell: Linux `unix_stream_data_wait` and
/// `sock_wait_for_wmem`, a `DEFINE_WAIT` on `sk_sleep(sk)` (net/unix/af_unix.c,
/// net/core/sock.c). The entry is exclusive, so the peer's sync wake selects
/// this task, and the wake takes it off the cell: later sends find no waiter
/// and do not wake a reader that is already runnable. Callers pass a wake
/// they do not use on with `SocketFile::unix_stream_relay`. Every other
/// socket keeps its keyed registration.
fn stream_park(
    ctx: &mut dyn TrapContext,
    sock: &crate::socket::SocketFile,
    interest: u32,
    deadline: u64,
) -> bool {
    park_on_wait_entry(
        ctx,
        || {
            let ring: alloc::sync::Arc<dyn narf_lib::readiness::ReadinessOwner> =
                sock.unix_stream_wait_ring(interest)?;
            Some(ring)
        },
        interest,
        deadline,
    )
    .unwrap_or_else(|| park_reexecute_on_fd_until(ctx, sock, interest, deadline))
}

/// The largest AF_UNIX stream transfer `read(2)` and `write(2)` stage on the
/// handler's stack instead of in a heap buffer.
pub(super) const SMALL_MESSAGE: usize = 256;

/// `read(2)` on a connected AF_UNIX stream socket — Linux `sock_read_iter` →
/// `unix_stream_read_generic` (net/unix/af_unix.c).
///
/// A blocking reader that finds the queue empty sleeps and, once woken, takes
/// the data from here. It used to return to user mode with the instruction
/// pointer rewound and run the whole system call a second time. With
/// `nonblocking` (`O_NONBLOCK`) an empty queue is `EAGAIN`.
pub(super) fn unix_blocking_recv(
    ctx: &mut dyn TrapContext,
    sock: &narf_lib::tcb_arena::TcbArc<crate::socket::SocketFile>,
    buf_ptr: u64,
    buf_len: usize,
    mut resumed: Option<u64>,
    nonblocking: bool,
) {
    use crate::socket::{SockError, SocketOp, SocketOpResult};
    const CHUNK: usize = 64 * 1024;
    let wake_interest = narf_filesystem::POLL_IN | narf_filesystem::POLL_HUP;
    // A small read goes from the ring to user memory through this stack,
    // without a staging allocation.
    let mut small = [0u8; SMALL_MESSAGE];
    let mut large = alloc::vec::Vec::new();
    let mut total = 0usize;
    let mut waited = false;
    loop {
        // SO_RCVLOWAT (`unix_stream_read_generic` target): before taking
        // anything, a blocking read waits for the mark when some bytes
        // are buffered but fewer than it; EOF ends the wait.
        if total == 0 && !nonblocking && sock.stream_rcv_below_lowat(buf_len) {
            match lowat_wait(ctx, sock, wake_interest, resumed) {
                LowatWait::Again(deadline) => {
                    resumed = deadline;
                    waited = true;
                    continue;
                }
                LowatWait::Proceed => {}
                LowatWait::Done => return,
            }
        }
        let left = buf_len - total;
        // The staging buffer is sized by what the ring holds, not by what the
        // caller asked for: a large buffer offered for a short message is
        // neither allocated nor zeroed, and a message of at most
        // `SMALL_MESSAGE` bytes stays on this stack whatever the request.
        // Linux copies each skb straight to the caller
        // (`unix_stream_read_actor`, `skb_copy_datagram_iter`) and has no
        // staging to size.
        let room = left.min(CHUNK);
        let queued = if left > SMALL_MESSAGE {
            sock.unix_stream_queued()
        } else {
            left
        };
        // An empty ring is still asked for a byte, so that the socket
        // answers "would block" or end of stream.
        let want = room.min(queued.max(1));
        // This pass takes all that was queued and the caller had room for
        // more: the read ends with it, as Linux returns once the queue is
        // empty and something was copied.
        let drained = queued != 0 && queued < room;
        let staging: &mut [u8] = if want <= SMALL_MESSAGE {
            &mut small[..want]
        } else {
            if large.len() < want {
                large.resize(want, 0u8);
            }
            &mut large[..want]
        };
        let received = match sock.dispatch_op(SocketOp::Recv {
            buf: &mut staging[..],
            flags: 0,
        }) {
            SocketOpResult::Received { n, .. } => Ok(n),
            SocketOpResult::ReceivedTruncated { copied, .. } => Ok(copied),
            SocketOpResult::Err(err) => Err(err),
            _ => Err(SockError::Stack(EINVAL as i32)),
        };
        match received {
            Ok(n) => {
                // read(2) has no ancillary output: discard the rights and the
                // credential that travelled with these bytes, as
                // `SocketFile::read` does.
                drop(sock.unix_take_recv_fds());
                let _ = sock.recvmsg_cred();
                if waited {
                    // Woken for this data; what is left is the next reader's.
                    sock.unix_stream_relay(wake_interest);
                }
                let n = n.min(want);
                // SAFETY: the caller validated the user range.
                if n > 0 && unsafe { copy_to_user(buf_ptr + total as u64, &staging[..n]) }.is_err()
                {
                    if total == 0 {
                        ctx.set_return(errno_ret(EFAULT));
                    } else {
                        ctx.set_return(SyscallReturn::ok(total as u64));
                    }
                    return;
                }
                total += n;
                if n < want || total == buf_len || drained {
                    ctx.set_return(SyscallReturn::ok(total as u64));
                    return;
                }
            }
            Err(_) if total > 0 => {
                ctx.set_return(SyscallReturn::ok(total as u64));
                return;
            }
            Err(SockError::WouldBlock) if nonblocking => {
                ctx.set_return(errno_ret(EAGAIN));
                return;
            }
            Err(SockError::WouldBlock) => {
                match stream_wait_with_progress(
                    ctx,
                    sock,
                    wake_interest,
                    sock.rcvtimeo(),
                    resumed,
                    0,
                ) {
                    StreamWait::Retry(deadline) => {
                        resumed = deadline;
                        waited = true;
                    }
                    StreamWait::Return => {
                        ctx.set_return(SyscallReturn::ok(0));
                        return;
                    }
                    StreamWait::Fail(err) => {
                        ctx.set_return(SyscallReturn::ok((-(err.errno() as i64)) as u64));
                        return;
                    }
                    StreamWait::Restart => return,
                }
            }
            Err(err) => {
                ctx.set_return(SyscallReturn::ok((-(err.errno() as i64)) as u64));
                return;
            }
        }
    }
}

/// Rewind RIP onto the syscall instruction and mark the frame
/// restart-pending, exactly as a re-executing park leaves it, so the exit
/// trap treats a signal as `-ERESTARTSYS`: SA_RESTART re-runs the call from
/// its original arguments, anything else completes it as -EINTR.
fn leave_syscall_restart_pending(ctx: &mut dyn TrapContext) {
    #[cfg(target_arch = "x86_64")]
    const SYSCALL_INSN_LEN: u64 = 2;
    #[cfg(target_arch = "aarch64")]
    const SYSCALL_INSN_LEN: u64 = 4;
    use core::sync::atomic::Ordering;
    let Some(uctx) = crate::user_task::current_user_task() else {
        // No user task (kernel-test context): nothing can restart the call.
        ctx.set_return(errno_ret(EINTR));
        return;
    };
    ctx.set_rip(ctx.rip().wrapping_sub(SYSCALL_INSN_LEN));
    // SAFETY: the in-flight task's poller-pinned ctx; atomic stores only.
    unsafe {
        (*uctx)
            .syscall_restart_kind
            .store(crate::user_task::SYSCALL_RESTART_SYS, Ordering::Release);
        (*uctx)
            .syscall_parked_restarting
            .store(true, Ordering::Release);
    }
}

/// Outcome of [`tcp_send_all`].
pub(super) enum SendAll {
    /// Return this byte count (the whole buffer, or a partial count after a
    /// signal / timeout / error that followed some progress).
    Done(usize),
    /// Nothing was sent and the send buffer is full: the caller's ordinary
    /// would-block path (EAGAIN / park / EINTR / timeout) applies.
    WouldBlock,
    /// Nothing was sent: this error (EPIPE raises SIGPIPE at the caller).
    Err(crate::socket::SockError),
}

/// Linux `tcp_sendmsg_locked` on a BLOCKING socket: queue the whole user
/// buffer, sleeping for send-buffer space as often as needed, and return the
/// full length. The send buffer holds far less than a 16 MiB write, so one
/// call spans many waits; the bytes already queued stay in `done` across
/// them (the waits run in place, see [`stream_wait_with_progress`]). A signal or SO_SNDTIMEO ends the wait
/// with the partial count, as does an error after some progress
/// (`do_error: if (copied) goto out`). `more` is MSG_MORE.
pub(super) fn tcp_send_all(
    ctx: &mut dyn TrapContext,
    sock: &crate::socket::SocketFile,
    tcb: u32,
    user_ptr: u64,
    len: usize,
    more: bool,
    resumed_timeo: Option<u64>,
) -> SendAll {
    tcp_send_all_with(ctx, sock, tcb, len, more, resumed_timeo, |done, want| {
        // SAFETY: the caller validated the whole user range; the guarded
        // copy still reports a racing unmap.
        unsafe { copy_from_user_vec(user_ptr + done as u64, want) }
    })
}

/// The same progress, timeout and signal handling for a scalar buffer or an
/// imported iovec iterator. `copy` stages only the next bounded byte range;
/// a parked retry resumes after the prefix already accepted by TCP.
pub(super) fn tcp_send_all_with(
    ctx: &mut dyn TrapContext,
    sock: &crate::socket::SocketFile,
    tcb: u32,
    len: usize,
    more: bool,
    mut resumed_timeo: Option<u64>,
    mut copy: impl FnMut(usize, usize) -> Result<alloc::vec::Vec<u8>, u64>,
) -> SendAll {
    const CHUNK: usize = 1 << 20;
    // `out`: the call ends before the range that the end of the last one waited for, so that
    // end is pushed as the flags of the call ask.
    let cut_short = |done| {
        if !more {
            narf_net::tcp_stack::push_pending(tcb);
        }
        SendAll::Done(done)
    };
    let mut done = sock_progress_take(ctx, sock).min(len);
    while done < len {
        let want = core::cmp::min(CHUNK, len - done);
        let payload = match copy(done, want) {
            Ok(p) => p,
            Err(_) if done > 0 => return cut_short(done),
            Err(e) => return SendAll::Err(crate::socket::SockError::Stack(e as i32)),
        };
        // The next range of the same call follows at once.
        let follows = done + want < len;
        match narf_net::tcp_stack::send_errno_more(tcb, &payload, more || follows) {
            Ok(n) => {
                done += n;
                if n == want {
                    continue;
                }
            }
            Err(e) if e == narf_lib::errno::EAGAIN as i32 => {}
            Err(_) if done > 0 => return cut_short(done),
            Err(e) => return SendAll::Err(crate::socket::SockError::from_stack(e)),
        }
        if done == 0 {
            return SendAll::WouldBlock;
        }
        match stream_wait_with_progress(
            ctx,
            sock,
            narf_filesystem::POLL_OUT | narf_filesystem::POLL_HUP,
            sock.sndtimeo(),
            resumed_timeo,
            done,
        ) {
            StreamWait::Retry(deadline) => resumed_timeo = deadline,
            // `done > 0` here, so the wait only ever returns the prefix.
            StreamWait::Return | StreamWait::Fail(_) | StreamWait::Restart => {
                return cut_short(done)
            }
        }
    }
    SendAll::Done(done)
}

/// Linux `tcp_recvmsg_locked` with MSG_WAITALL on a BLOCKING socket: keep
/// reading until `len` bytes arrived, EOF, an error, a signal or the
/// SO_RCVTIMEO timeout; what was copied so far is returned in the last four
/// cases. Bytes go straight to the user buffer, so a re-execution resumes at
/// `user_ptr + done`. `None`: the call parked. `Some(Err(WouldBlock))`:
/// nothing arrived yet and the caller's ordinary would-block path applies.
pub(super) fn tcp_recv_waitall(
    ctx: &mut dyn TrapContext,
    sock: &crate::socket::SocketFile,
    tcb: u32,
    user_ptr: u64,
    len: usize,
    mut resumed_timeo: Option<u64>,
) -> Option<Result<usize, crate::socket::SockError>> {
    const CHUNK: usize = 1 << 20;
    let mut done = sock_progress_take(ctx, sock).min(len);
    let Ok(mut buf) = try_zeroed_staging(core::cmp::min(CHUNK, len - done).max(1)) else {
        return Some(if done > 0 {
            Ok(done)
        } else {
            Err(crate::socket::SockError::NoMemory)
        });
    };
    while done < len {
        let want = core::cmp::min(buf.len(), len - done);
        match narf_net::tcp_stack::recv_errno(tcb, &mut buf[..want]) {
            Ok(0) => return Some(Ok(done)),
            Ok(n) => {
                // SAFETY: the caller validated the whole user range; the
                // guarded copy reports a racing unmap.
                if unsafe { copy_to_user(user_ptr + done as u64, &buf[..n]) }.is_err() {
                    return Some(if done > 0 {
                        Ok(done)
                    } else {
                        Err(crate::socket::SockError::Stack(EFAULT as i32))
                    });
                }
                done += n;
                continue;
            }
            Err(e) if e == narf_lib::errno::EAGAIN as i32 => {}
            Err(_) if done > 0 => return Some(Ok(done)),
            Err(e) => return Some(Err(crate::socket::SockError::from_stack(e))),
        }
        if done == 0 {
            return Some(Err(crate::socket::SockError::WouldBlock));
        }
        match stream_wait_with_progress(
            ctx,
            sock,
            narf_filesystem::POLL_IN | narf_filesystem::POLL_HUP,
            sock.rcvtimeo(),
            resumed_timeo,
            done,
        ) {
            StreamWait::Retry(deadline) => resumed_timeo = deadline,
            // `done > 0` here, so the wait only ever returns the prefix.
            StreamWait::Return | StreamWait::Fail(_) | StreamWait::Restart => {
                return Some(Ok(done))
            }
        }
    }
    Some(Ok(done))
}

/// Whether a receive on `sock` runs as [`tls_recv`]: a kernel TLS receiver
/// asked for data it does not keep. A blocking receive in a context that
/// cannot sleep (one message of a `recvmmsg`) does not, since it could not go
/// on after its first pass.
pub(super) fn tls_receives_in_passes(
    ctx: &dyn TrapContext,
    sock: &crate::socket::SocketFile,
    flags: u32,
    nonblock: bool,
) -> bool {
    flags & (crate::socket::MSG_PEEK | crate::socket::MSG_ERRQUEUE) == 0
        && (nonblock || ctx.rip() != 0)
        && sock.ktls_rx_active()
}

/// `tls_sw_recvmsg`: receive up to `len` bytes of kernel TLS data. `put` takes
/// each pass's bytes to the user, at their offset in the receive, before the
/// next one runs, so a receive that waits for its target (`MSG_WAITALL`,
/// `SO_RCVLOWAT`) holds no more than one pass in the kernel, and a signal or
/// `SO_RCVTIMEO` ends it with what it got. So does a `put` that fails, whose
/// bytes stay with the socket: EFAULT if they are the first. `control` is the address and size of
/// `recvmsg`'s control buffer. `None`: a signal ended the call and the frame
/// is left restart-pending.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(super) fn tls_recv(
    ctx: &mut dyn TrapContext,
    sock: &crate::socket::SocketFile,
    len: usize,
    flags: u32,
    nonblock: bool,
    mut resumed: Option<u64>,
    control: (u64, u64),
    mut put: impl FnMut(usize, &[u8]) -> bool,
) -> Option<Result<usize, crate::socket::SockError>> {
    use crate::socket::{SockError, TlsPass, TlsRecv};
    const CHUNK: usize = 64 * 1024;
    let mut done = sock_progress_take(ctx, sock).min(len);
    let Ok(mut buf) = try_zeroed_staging(len.min(CHUNK)) else {
        return Some(if done > 0 {
            Ok(done)
        } else {
            Err(SockError::NoMemory)
        });
    };
    loop {
        sock.ktls_recv_control(control.0, control.1);
        let want = buf.len().min(len - done);
        let call = TlsRecv {
            len,
            done,
            flags,
            nonblock,
        };
        let (n, again) = match sock.ktls_recv_pass(&mut buf[..want], call) {
            TlsPass::More { n, wait } => (n, Some(wait)),
            TlsPass::Done(n) => (n, None),
            TlsPass::Failed(_) if done > 0 => return Some(Ok(done)),
            TlsPass::Failed(e) => return Some(Err(e)),
        };
        if n > 0 {
            if !put(done, &buf[..n]) {
                sock.ktls_recv_undo(&buf[..n]);
                return Some(if done > 0 {
                    Ok(done)
                } else {
                    Err(SockError::Stack(EFAULT as i32))
                });
            }
            done += n;
            // `tls_rx_rec_wait` starts the timeout anew after a record.
            resumed = None;
        }
        match again {
            None => return Some(Ok(done)),
            // A pass over empty records gets nothing, and a peer can send
            // them without end: they do not keep the task from its signals.
            Some(false) if n > 0 || !has_interrupting_signal(current_task_id()) => continue,
            Some(false) if nonblock => {
                return Some(if done > 0 {
                    Ok(done)
                } else {
                    Err(SockError::Stack(EINTR as i32))
                });
            }
            Some(_) => {}
        }
        match stream_wait_with_progress(
            ctx,
            sock,
            narf_filesystem::POLL_IN | narf_filesystem::POLL_HUP,
            sock.rcvtimeo(),
            resumed,
            done,
        ) {
            StreamWait::Retry(deadline) => resumed = deadline,
            StreamWait::Return => return Some(Ok(done)),
            StreamWait::Fail(e) => return Some(Err(e)),
            StreamWait::Restart => return None,
        }
    }
}
