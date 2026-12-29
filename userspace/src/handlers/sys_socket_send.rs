// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

pub(crate) fn sys_socket_send(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let fd = args.arg0 as u32;
    let buf_ptr = args.arg1;
    // `import_ubuf` clamps an oversized length to MAX_RW_COUNT rather than
    // failing it. A stream send then transfers a prefix; every datagram
    // protocol's own size limit (UDP 65507, AF_UNIX sndbuf) is far below the
    // NARF bound and still reports -EMSGSIZE for the clamped length.
    let buf_len = core::cmp::min(args.arg2 as usize, MAX_USER_COPY);
    let flags = args.arg3 as u32;
    // arg4 / arg5: sendto's destination address (NULL/0 for
    // connected stream sockets, non-NULL for connectionless
    // datagram sends).
    let addr_ptr = args.arg4;
    let addr_len = args.arg5;
    // A blocking TCP or AF_UNIX stream send queues the WHOLE buffer before
    // returning: its protocol send loop sleeps for space and this
    // progress-keeping path never copies more of a multi-megabyte user buffer
    // than it is about to queue.
    const MSG_DONTWAIT: u32 = 0x40;
    const PLAIN_FLAGS: u32 = crate::socket::MSG_NOSIGNAL | 0x8000; // MSG_MORE
    if addr_ptr == 0
        && buf_len > 0
        && flags & !PLAIN_FLAGS == 0
        && validate_user_range(buf_ptr, buf_len).is_ok()
    {
        if let Ok(sock) = current_socket_result(fd) {
            if flags & MSG_DONTWAIT == 0
                && !socket_listener_nonblock(current_task_id(), fd, sock.as_ref())
            {
                let resumed = handler_sys_socket_recv::sock_timeo_take(ctx, &sock);
                if sock.sends_in_units() {
                    unix_blocking_send(ctx, flags, &sock, buf_ptr, buf_len, resumed, false);
                    return;
                }
                if let Some(tcb) = sock.tcp_fast_path_id() {
                    tcp_blocking_send(ctx, fd, flags, &sock, tcb, buf_ptr, buf_len, resumed);
                    return;
                }
            }
        }
    }
    // Linux `__sys_sendto()` imports the payload iterator before looking up the
    // descriptor.  NARF eagerly copies that iterator into a kernel Vec, so an
    // unreadable non-empty payload must likewise win over EBADF/ENOTSOCK.
    let buf = if buf_len > 0 {
        // SAFETY: AS active; SMAP bracket inside copy_from_user_vec.
        match unsafe { copy_from_user_vec(buf_ptr, buf_len) } {
            Ok(b) => b,
            Err(errno) => {
                let errno = copy_errno(fd, buf_ptr, buf_len, addr_ptr, addr_len, errno as i64);
                ctx.set_return(errno_ret(errno));
                return;
            }
        }
    } else {
        alloc::vec::Vec::new()
    };
    let sock = match current_socket_result(fd) {
        Ok(socket) => socket,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    // SO_SNDTIMEO: pick up this call's deadline if it is re-executing.
    let resumed = handler_sys_socket_recv::sock_timeo_take(ctx, &sock);
    // sendto's sockaddr import follows descriptor/socket validation.  Unlike
    // sendmsg, move_addr_to_kernel rejects (rather than clamps) a length above
    // sockaddr_storage, and a failed user copy is EFAULT rather than silently
    // turning the call into a connected send.
    let dest = match import_sendto_addr(addr_ptr, addr_len) {
        Ok(addr) => addr,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    match sock.dispatch_op(crate::socket::SocketOp::Send {
        buf: &buf,
        flags,
        addr: dest,
    }) {
        crate::socket::SocketOpResult::Ok(n) => ctx.set_return(SyscallReturn::ok(n)),
        // Surface the real errno (EAGAIN for a full ring — matching sendmsg and
        // recv's non-blocking branch; ECONNREFUSED for a datagram to a missing
        // name; ENOTCONN; EINVAL; …) rather than a bare -1/EPERM. A full ring
        // MUST report EAGAIN, never a bogus 0-byte "success": returning 0 for a
        // non-empty buffer makes correct clients busy-loop or treat the stream
        // as broken, and matches nothing Linux ever returns from send(2).
        crate::socket::SocketOpResult::Err(crate::socket::SockError::WouldBlock) => {
            socket_send_would_block(ctx, fd, flags, sock.as_ref(), resumed);
        }
        crate::socket::SocketOpResult::Err(crate::socket::SockError::Restart) => {
            handler_sys_read::restart_read(ctx);
        }
        crate::socket::SocketOpResult::Err(e) => {
            // A broken-pipe send raises SIGPIPE to the sender unless MSG_NOSIGNAL
            // is set, matching Linux sk_stream_error (net/core/stream.c:194) and
            // unix_stream_sendmsg (net/unix/af_unix.c:2500). SIGPIPE's default
            // action is Terminate, so a client that neither sets MSG_NOSIGNAL nor
            // ignores SIGPIPE dies here exactly as on Linux.
            // Datagram/seqpacket sockets never signal: their EPIPE comes from
            // `sock_alloc_send_pskb` (net/core/sock.c:2873), and only the
            // stream error paths raise SIGPIPE (net/core/stream.c:191).
            if e == crate::socket::SockError::Pipe
                && flags & crate::socket::MSG_NOSIGNAL == 0
                && sock.epipe_raises_sigpipe()
            {
                raise_signal_pending(current_task_id(), 13); // SIGPIPE
            }
            ctx.set_return(SyscallReturn::ok((-(e.errno() as i64)) as u64));
        }
        // Send never yields Accepted/Received/Addr; keep the match total.
        _ => ctx.set_return(errno_ret(EINVAL)),
    }
}

/// The errno of a `sendto` whose data could not be copied in, which failed with
/// `errno`: an AF_PACKET socket judges the address and the length first, but not
/// for data outside the user half (`import_ubuf`).
#[cold]
fn copy_errno(fd: u32, buf_ptr: u64, len: usize, addr_ptr: u64, addr_len: u64, errno: i64) -> i64 {
    if validate_user_range(buf_ptr, len).is_err() {
        return errno;
    }
    match current_socket_result(fd) {
        Ok(sock) if sock.domain == crate::socket::AF_PACKET => {
            match import_sendto_addr(addr_ptr, addr_len) {
                Ok(dest) => sock.packet_copy_errno(len, dest.as_ref(), errno),
                Err(address) => address,
            }
        }
        _ => errno,
    }
}

/// The blocking kernel-TCP send of `send`/`sendto`/`write`: see
/// `tcp_send_all`. Errors before any byte was queued follow the ordinary
/// send rules (EPIPE raises SIGPIPE unless MSG_NOSIGNAL).
#[allow(clippy::too_many_arguments)]
pub(super) fn tcp_blocking_send(
    ctx: &mut dyn TrapContext,
    fd: u32,
    flags: u32,
    sock: &crate::socket::SocketFile,
    tcb: u32,
    buf_ptr: u64,
    buf_len: usize,
    resumed: Option<u64>,
) {
    use handler_sys_socket_recv::SendAll;
    match handler_sys_socket_recv::tcp_send_all(ctx, sock, tcb, buf_ptr, buf_len, resumed) {
        SendAll::Done(n) => ctx.set_return(SyscallReturn::ok(n as u64)),
        SendAll::WouldBlock => socket_send_would_block(ctx, fd, flags, sock, resumed),
        SendAll::Err(e) => {
            if e == crate::socket::SockError::Pipe
                && flags & crate::socket::MSG_NOSIGNAL == 0
                && sock.epipe_raises_sigpipe()
            {
                raise_signal_pending(current_task_id(), 13); // SIGPIPE
            }
            ctx.set_return(SyscallReturn::ok((-(e.errno() as i64)) as u64));
        }
    }
}

/// The part of a stream send that has been copied in from user memory and is
/// not queued in full yet.
///
/// Linux `unix_stream_sendmsg` (net/unix/af_unix.c) copies each skb's bytes
/// once, after `sock_alloc_send_pskb` has waited for room. A send that waits
/// here keeps what it copied: it used to fetch the whole unsent rest from
/// user memory again after every wait, a megabyte at a time.
pub(super) struct SendStaging {
    small: [u8; handler_sys_socket_recv::SMALL_MESSAGE],
    large: alloc::vec::Vec<u8>,
    /// Request offset of the first staged byte.
    start: usize,
    /// Staged bytes; zero before the first fetch.
    len: usize,
    on_heap: bool,
}

impl SendStaging {
    /// The most that is copied in at a time. Linux sizes an skb at up to
    /// `sk_sndbuf / 2 - 64` bytes, about 100 KiB by default.
    const CHUNK: usize = 64 * 1024;

    pub(super) fn new() -> Self {
        Self {
            small: [0u8; handler_sys_socket_recv::SMALL_MESSAGE],
            large: alloc::vec::Vec::new(),
            start: 0,
            len: 0,
            on_heap: false,
        }
    }

    /// The staged bytes of a `total`-byte request from offset `done` on.
    ///
    /// When `done` lies outside what is staged, the next chunk is fetched
    /// with `fetch(offset, dst, len)`, which must write `len` bytes at `dst`
    /// or fail. A chunk of at most `SMALL_MESSAGE` bytes stays on the stack.
    pub(super) fn from(
        &mut self,
        done: usize,
        total: usize,
        mut fetch: impl FnMut(usize, *mut u8, usize) -> Result<(), crate::socket::SockError>,
    ) -> Result<&[u8], crate::socket::SockError> {
        if done < self.start || done >= self.start + self.len {
            let want = core::cmp::min(Self::CHUNK, total.saturating_sub(done));
            self.len = 0;
            if want <= self.small.len() {
                fetch(done, self.small.as_mut_ptr(), want)?;
                self.on_heap = false;
            } else {
                self.large.clear();
                self.large
                    .try_reserve_exact(want)
                    .map_err(|_| crate::socket::SockError::NoMemory)?;
                fetch(done, self.large.as_mut_ptr(), want)?;
                // SAFETY: the capacity is at least `want` and `fetch` wrote
                // `want` bytes there.
                unsafe { self.large.set_len(want) };
                self.on_heap = true;
            }
            self.start = done;
            self.len = want;
        }
        let at = done - self.start;
        Ok(if self.on_heap {
            &self.large[at..self.len]
        } else {
            &self.small[at..self.len]
        })
    }
}

/// The counterpart of [`tcp_blocking_send`] for AF_UNIX, MPTCP and AF_VSOCK:
/// `send`/`sendto`/`write` on a BLOCKING connected stream. See
/// [`unix_stream_send_loop`].
pub(super) fn unix_blocking_send(
    ctx: &mut dyn TrapContext,
    flags: u32,
    sock: &crate::socket::SocketFile,
    buf_ptr: u64,
    buf_len: usize,
    resumed: Option<u64>,
    nonblocking: bool,
) {
    unix_send_from(
        ctx,
        flags,
        sock,
        buf_len,
        resumed,
        nonblocking,
        |offset, dst, len| {
            // SAFETY: the caller validated the complete range and `dst` has room
            // for `len` bytes. This bounded copy still handles an unmap race;
            // after committed progress Linux returns that prefix rather than
            // replacing it with EFAULT.
            unsafe { copy_raw_from_user(dst, buf_ptr + offset as u64, len) }
        },
    );
}

/// [`unix_blocking_send`] of `total` bytes that `fetch(offset, dst, len)`
/// copies in from the caller, `len` at a time.
#[inline(never)] // The staging buffer stays out of the callers' frames.
pub(super) fn unix_send_from(
    ctx: &mut dyn TrapContext,
    flags: u32,
    sock: &crate::socket::SocketFile,
    total: usize,
    resumed: Option<u64>,
    nonblocking: bool,
    mut fetch: impl FnMut(usize, *mut u8, usize) -> Result<(), u64>,
) {
    let mut staging = SendStaging::new();
    let outcome = unix_stream_send_loop(ctx, sock, total, resumed, nonblocking, |done| {
        let bytes = staging.from(done, total, |offset, dst, len| {
            fetch(offset, dst, len).map_err(|errno| crate::socket::SockError::Stack(errno as i32))
        })?;
        sock.stream_sendmsg(bytes, alloc::vec::Vec::new(), None)
    });
    match outcome {
        UnixSend::Done(n) => ctx.set_return(SyscallReturn::ok(n as u64)),
        UnixSend::Restart => {}
        UnixSend::Err { err, out_pipe } => {
            if out_pipe && flags & crate::socket::MSG_NOSIGNAL == 0 && sock.epipe_raises_sigpipe() {
                raise_signal_pending(current_task_id(), 13); // SIGPIPE
            }
            ctx.set_return(SyscallReturn::ok((-(err.errno() as i64)) as u64));
        }
    }
}

/// Outcome of [`unix_stream_send_loop`].
pub(super) enum UnixSend {
    /// Return this byte count: the whole payload, or the prefix queued
    /// before a signal, SO_SNDTIMEO expiry or an error ended the send.
    Done(usize),
    /// Nothing was queued and a signal ended an infinite wait: the frame is
    /// restart-pending; return without a value (`-ERESTARTSYS`).
    Restart,
    /// Nothing was queued: fail with `err`. `out_pipe` is Linux's
    /// `out_pipe:` label — an EPIPE found before any wait, the only one that
    /// raises SIGPIPE (unless MSG_NOSIGNAL). After a wait the error comes
    /// from `sock_alloc_send_pskb` instead and raises nothing.
    Err {
        err: crate::socket::SockError,
        out_pipe: bool,
    },
}

/// Linux `unix_stream_sendmsg` on a BLOCKING socket. `send_unit(done)`
/// queues as much of the payload after its first `done` bytes as the
/// send buffer admits (`RingBuf::write_stream_with_fds`: whole units while
/// the charge is below `sk_sndbuf`); a short count is progress, not the
/// result. Between attempts the call waits in place for POLL_OUT, the way
/// `sock_alloc_send_pskb` sleeps in `sock_wait_for_wmem`, so `done` (and a
/// control message attached to the first unit) is never repeated:
///
/// - a signal: the prefix, or with nothing queued `sock_intr_errno` —
///   [`UnixSend::Restart`] (infinite wait) or EINTR (SO_SNDTIMEO);
/// - SO_SNDTIMEO expiry: the prefix, or EAGAIN;
/// - the peer closing: the prefix with no SIGPIPE; with nothing queued,
///   EPIPE + SIGPIPE if it was already gone when the call began (the
///   `SEND_SHUTDOWN` check ahead of the loop), else the error the woken
///   `sock_alloc_send_pskb` finds — `sock_error`'s ECONNRESET when the peer
///   closed with unread data (always, for a sender that had to wait), then
///   `SEND_SHUTDOWN`'s EPIPE — neither of which raises SIGPIPE.
///
/// Only blocking callers enter: MSG_DONTWAIT / O_NONBLOCK keep the one-shot
/// short-or-EAGAIN path.
pub(super) fn unix_stream_send_loop(
    ctx: &mut dyn TrapContext,
    sock: &crate::socket::SocketFile,
    len: usize,
    mut resumed_timeo: Option<u64>,
    nonblocking: bool,
    mut send_unit: impl FnMut(usize) -> Result<usize, crate::socket::SockError>,
) -> UnixSend {
    use crate::socket::SockError;
    use handler_sys_socket_recv::StreamWait;

    // Non-zero only after a legacy longjmp park re-executed this call.
    let mut done = handler_sys_socket_recv::sock_progress_take(ctx, sock).min(len);
    let mut waited = done > 0;
    while done < len {
        match send_unit(done) {
            Ok(n) if n > 0 => {
                done += n;
                if waited {
                    // Woken for room; what is left is the next writer's.
                    sock.unix_stream_relay(narf_filesystem::POLL_OUT | narf_filesystem::POLL_HUP);
                }
                continue;
            }
            Ok(_) | Err(SockError::WouldBlock) => {}
            Err(SockError::Pipe) if done > 0 || waited => {
                // Inside the unit loop: `sock_alloc_send_pskb` reads (and
                // clears) `sk_err` before it tests SEND_SHUTDOWN.
                let reset = sock.take_unix_reset();
                if done > 0 {
                    return UnixSend::Done(done);
                }
                let err = if reset {
                    SockError::Stack(narf_lib::errno::ECONNRESET as i32)
                } else {
                    SockError::Pipe
                };
                return UnixSend::Err {
                    err,
                    out_pipe: false,
                };
            }
            Err(_) if done > 0 => return UnixSend::Done(done),
            Err(err) => {
                return UnixSend::Err {
                    err,
                    out_pipe: err == SockError::Pipe,
                }
            }
        }
        if nonblocking {
            // MSG_DONTWAIT: what was queued, or EAGAIN.
            return if done > 0 {
                UnixSend::Done(done)
            } else {
                UnixSend::Err {
                    err: SockError::WouldBlock,
                    out_pipe: false,
                }
            };
        }
        match handler_sys_socket_recv::stream_wait_with_progress(
            ctx,
            sock,
            sock.send_wait_interest(),
            sock.sndtimeo(),
            resumed_timeo,
            done,
        ) {
            StreamWait::Retry(deadline) => {
                resumed_timeo = deadline;
                waited = true;
            }
            StreamWait::Return => return UnixSend::Done(done),
            StreamWait::Fail(err) => {
                return UnixSend::Err {
                    err,
                    out_pipe: false,
                }
            }
            StreamWait::Restart => return UnixSend::Restart,
        }
    }
    UnixSend::Done(done)
}

fn import_sendto_addr(ptr: u64, raw_len: u64) -> Result<Option<crate::socket::SockAddr>, i64> {
    if ptr == 0 {
        return Ok(None);
    }
    let len = raw_len as i32;
    if !(0..=128).contains(&len) {
        return Err(EINVAL);
    }
    if len == 0 {
        // A non-NULL address is still present when `addrlen == 0`.
        // `move_addr_to_kernel` imports an empty sockaddr and UDP rejects its
        // short length with EINVAL; it must not become a connected send.
        return Ok(Some(crate::socket::SockAddr {
            family: crate::socket::AF_UNSPEC,
            body: alloc::vec::Vec::new(),
        }));
    }
    let mut bytes = alloc::vec![0u8; len as usize];
    // SAFETY: copy_from_user validates the complete address range and opens the
    // architecture user-access window.
    unsafe { copy_from_user(&mut bytes, ptr) }.map_err(|_| EFAULT)?;
    if len < 2 {
        return Err(EINVAL); // no complete sa_family_t
    }
    Ok(Some(crate::socket::SockAddr {
        family: u16::from_ne_bytes([bytes[0], bytes[1]]),
        body: bytes[2..].to_vec(),
    }))
}

/// A `write` or `writev` of `payload` to a socket that
/// [`writes_are_messages`](crate::socket::SocketFile::writes_are_messages):
/// `send` without flags (`sock_write_iter`).
#[inline(never)] // Keeps the callers' frames small.
pub(super) fn message_write(
    ctx: &mut dyn TrapContext,
    fd: u32,
    sock: &narf_lib::tcb_arena::TcbArc<crate::socket::SocketFile>,
    payload: &[u8],
) {
    let resumed = handler_sys_socket_recv::sock_timeo_take(ctx, sock);
    match sock.dispatch_op(crate::socket::SocketOp::Send {
        buf: payload,
        flags: 0,
        addr: None,
    }) {
        crate::socket::SocketOpResult::Ok(n) => ctx.set_return(SyscallReturn::ok(n)),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::WouldBlock) => {
            socket_send_would_block(ctx, fd, 0, sock, resumed);
        }
        crate::socket::SocketOpResult::Err(crate::socket::SockError::Restart) => {
            handler_sys_read::restart_read(ctx);
        }
        crate::socket::SocketOpResult::Err(e) => {
            if e == crate::socket::SockError::Pipe && sock.epipe_raises_sigpipe() {
                raise_signal_pending(current_task_id(), 13); // SIGPIPE
            }
            ctx.set_return(errno_ret(e.errno() as i64));
        }
        _ => ctx.set_return(errno_ret(EINVAL)),
    }
}

pub(super) fn socket_send_would_block(
    ctx: &mut dyn TrapContext,
    fd: u32,
    flags: u32,
    sock: &crate::socket::SocketFile,
    resumed: Option<u64>,
) {
    const MSG_DONTWAIT: u32 = 0x40;
    let task = current_task_id();
    if flags & MSG_DONTWAIT != 0 || socket_listener_nonblock(task, fd, sock) {
        ctx.set_return(errno_ret(EAGAIN));
        return;
    }
    // Bounded by SO_SNDTIMEO (`sock_sndtimeo`). A kernel-test/non-stackful
    // context cannot sleep and gets the retryable EAGAIN, never a fabricated
    // zero-byte successful send.
    handler_sys_socket_recv::socket_block(
        ctx,
        sock,
        sock.send_wait_interest(),
        sock.sndtimeo(),
        resumed,
    );
}

#[cfg(feature = "kernel-test")]
mod staging_tests {
    use super::SendStaging;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// A send that goes out in pieces fetches each byte of the request from
    /// user memory once, however often it has to wait in between.
    fn send_in_pieces(total: usize, piece: usize) -> Result<(), &'static str> {
        let source: alloc::vec::Vec<u8> = (0..total).map(|i| (i % 251) as u8).collect();
        let mut fetched = 0usize;
        let mut staging = SendStaging::new();
        let mut done = 0usize;
        while done < total {
            let mut staged = 0usize;
            // Two looks at the same offset stand for a send that found no
            // room, waited and came back.
            for _ in 0..2 {
                let bytes = staging
                    .from(done, total, |offset, dst, len| {
                        fetched += len;
                        // SAFETY: `SendStaging::from` passes room for `len`
                        // bytes, and `offset + len` is within the request.
                        unsafe {
                            core::ptr::copy_nonoverlapping(source[offset..].as_ptr(), dst, len)
                        };
                        Ok(())
                    })
                    .map_err(|_| "staging failed")?;
                if bytes.is_empty() || bytes[0] != source[done] {
                    return Err("the staged bytes do not start at the unsent offset");
                }
                if *bytes != source[done..done + bytes.len()] {
                    return Err("the staged bytes are not the request's");
                }
                staged = bytes.len();
            }
            // The ring takes a piece of what was offered.
            done += piece.min(staged);
        }
        if fetched != total {
            return Err("a byte was fetched from user memory more than once");
        }
        Ok(())
    }

    fn smoke_unix_stream_send_copies_each_byte_once() -> TestResult {
        // A stack-staged message, one heap chunk, and several chunks.
        for (total, piece) in [(200usize, 7usize), (5_000, 1_024), (200_000, 30_000)] {
            if let Err(message) = send_in_pieces(total, piece) {
                return TestResult::Fail(message);
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/socket",
        smoke_unix_stream_send_copies_each_byte_once
    );
}
