// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

pub(crate) fn sys_socket_connect(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let fd = args.arg0 as u32;
    let addr_ptr = args.arg1;
    let addr_len = args.arg2;
    // Linux __sys_connect: fdget gives -EBADF, then move_addr_to_kernel gives
    // -EINVAL / -EFAULT, then __sys_connect_file checks sock_from_file (-ENOTSOCK),
    // and finally the family's connect op (-ECONNREFUSED / -EINPROGRESS / …).
    let task = current_task_id();
    let ops = match fd::with_table(task, |table| table.get(fd).map(|e| e.ops.clone())).flatten() {
        Some(ops) => ops,
        None => {
            ctx.set_return(errno_ret(EBADF));
            return;
        }
    };
    let addr = match copy_user_addr_result(addr_ptr, addr_len) {
        Ok(a) => a,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    let sock = match socket_from_file_ops(ops) {
        Some(s) => s,
        None => {
            ctx.set_return(errno_ret(ENOTSOCK));
            return;
        }
    };
    // `security_socket_connect`.
    let action = crate::landlock::TcpAction::Connect;
    if let Err(errno) = crate::landlock::tcp_socket(task, &sock, &addr, action) {
        ctx.set_return(errno_ret(errno));
        return;
    }
    // A blocking connect parked on the handshake re-executes this syscall;
    // pick up its SO_SNDTIMEO deadline.
    let mut resumed = super::handler_sys_socket_recv::sock_timeo_take(ctx, &sock);
    if resumed.is_none() {
        sock.syn_wait_begins();
    }
    // Linux `inet_stream_connect` sleeps in `inet_wait_for_connect` and looks
    // at the socket again once woken; it does not return to user mode to
    // issue the call again. Asking for the same connection a second time
    // reports its progress (`EALREADY` while it is still pending).
    loop {
        match sock.dispatch_op(crate::socket::SocketOp::Connect { addr: addr.clone() }) {
            crate::socket::SocketOpResult::Ok(_) => ctx.set_return(SyscallReturn::ok(0)),
            crate::socket::SocketOpResult::Err(crate::socket::SockError::AcceptQueueFull)
                if !socket_listener_nonblock(task, fd, &sock) =>
            {
                wait_for_accept_queue(ctx, &sock, resumed);
            }
            crate::socket::SocketOpResult::Err(e) => {
                let errno = e.errno() as i64;
                // AF_UNIX accept queue full (#4094): a blocking
                // connect parks on peer_wait in Linux
                // (`unix_stream_connect` / `unix_wait_for_peer`);
                // here it parks and re-executes, woken by the
                // readiness notify accept()/re-listen/listener-
                // close fire (the fresh client's poll mask is
                // always OUT|HUP, so fd readiness cannot gate
                // this wait), the client still Fresh/Bound, until
                // accept() drains a slot or the listener closes
                // (then ECONNREFUSED). Nonblocking callers keep
                // the EAGAIN. The wait is bounded by SO_SNDTIMEO:
                // expiry is -EAGAIN, a signal during a finite wait
                // is -EINTR (`sock_intr_errno`), as in
                // `unix_wait_for_peer`.
                if errno == EAGAIN && sock.is_unix() && !socket_listener_nonblock(task, fd, &sock) {
                    let mut sndtimeo_deadline = None;
                    if let Some(timeo_ns) = crate::socket::timeo_ns(sock.sndtimeo()) {
                        let now = narf_scheduler::narf_time::monotonic_ns();
                        let deadline = resumed.unwrap_or_else(|| now.saturating_add(timeo_ns));
                        if timeo_ns == 0 || now >= deadline {
                            ctx.set_return(errno_ret(EAGAIN));
                            return;
                        }
                        if has_interrupting_signal(task) {
                            ctx.set_return(errno_ret(EINTR));
                            return;
                        }
                        super::handler_sys_socket_recv::sock_timeo_store(ctx, &sock, deadline);
                        sndtimeo_deadline = Some(deadline);
                    }
                    // Wake-driven park: deadline is the
                    // SO_SNDTIMEO bound when set, else a 1 s
                    // backstop behind the peer_wait notify.
                    let park_deadline = sndtimeo_deadline.unwrap_or_else(|| {
                        narf_scheduler::narf_time::monotonic_ns().saturating_add(1_000_000_000)
                    });
                    if park_reexecute_on_io_deadline(ctx, park_deadline) {
                        return;
                    }
                    // No executor to park on (kernel-test context):
                    // surface the retryable EAGAIN.
                    ctx.set_return(errno_ret(EAGAIN));
                    return;
                }
                let waitable = (errno == EINPROGRESS || errno == EALREADY)
                    && !socket_listener_nonblock(task, fd, &sock);
                let waited = if waitable && sock.inet_connect_pending() {
                    inet_wait_for_connect(ctx, &sock, errno, resumed)
                } else if waitable && sock.bt_sco_connect_pending() {
                    sco_wait_for_connect(ctx, &sock, errno, resumed)
                } else {
                    ctx.set_return(SyscallReturn::ok((-errno) as u64));
                    None
                };
                if let Some(deadline) = waited {
                    resumed = deadline;
                    continue;
                }
            }
            _ => ctx.set_return(errno_ret(EINVAL)), // unreachable
        }
        return;
    }
}

/// A blocking connect(2) to a listener of this host whose accept queue is full.
/// Linux drops the SYN and sends it again, as often as TCP_SYNCNT or
/// `net.ipv4.tcp_syn_retries` allows; then the connect is ETIMEDOUT. This one
/// looks again when a connection was accepted, and every second. SO_SNDTIMEO and
/// signals end it as in [`inet_wait_for_connect`].
#[cold]
fn wait_for_accept_queue(
    ctx: &mut dyn TrapContext,
    sock: &crate::socket::SocketFile,
    resumed: Option<u64>,
) {
    const SECOND: u64 = 1_000_000_000;
    let ctl = narf_lib::sysctl::tcp::of(sock.net_ns_id());
    let syn_limit = narf_net::tcp::recovery::syn_timeout_ns(sock.tcp_syncnt(), &ctl);
    let timeo = crate::socket::timeo_ns(sock.sndtimeo());
    let (limit, expired) = match timeo {
        Some(timeo) if timeo < syn_limit => (timeo, EINPROGRESS),
        _ => (syn_limit, ETIMEDOUT),
    };
    let now = narf_scheduler::narf_time::monotonic_ns();
    let deadline = resumed.unwrap_or_else(|| now.saturating_add(limit));
    if now >= deadline {
        ctx.set_return(errno_ret(expired));
        return;
    }
    if timeo.is_some() && has_interrupting_signal(current_task_id()) {
        ctx.set_return(errno_ret(EINTR));
        return;
    }
    super::handler_sys_socket_recv::sock_timeo_store(ctx, sock, deadline);
    if !park_reexecute_on_io_deadline(ctx, deadline.min(now.saturating_add(SECOND))) {
        // No task to park (kernel-test context).
        ctx.set_return(errno_ret(ETIMEDOUT));
    }
}

/// `inet_wait_for_connect`: a blocking connect(2) sleeps until the handshake
/// ends — readiness (POLLOUT once established, ERR/HUP once it fails) wakes
/// it and the syscall re-executes, finding the outcome in the SS_CONNECTING
/// switch (`inet_connect_progress`). Bounded by SO_SNDTIMEO: on timeout it
/// returns the state-switch err (EINPROGRESS for the call that started the
/// connect, EALREADY for one that joined it); a signal ends a finite wait
/// with EINTR (`sock_intr_errno`). Nothing spins: the CPU idles while the SYN
/// timer and RX do the work.
///
/// `Some(deadline)`: woken on this task's stack; the caller looks at the
/// connection again and keeps that deadline (`socket_wait_in_place`). `None`:
/// the call is over.
fn inet_wait_for_connect(
    ctx: &mut dyn TrapContext,
    sock: &crate::socket::SocketFile,
    errno: i64,
    resumed: Option<u64>,
) -> Option<Option<u64>> {
    use core::sync::atomic::Ordering;
    if resumed.is_none() {
        sock.connect_timeo_errno()
            .store(errno as i32, Ordering::Release);
    }
    let timeout_errno = match sock.connect_timeo_errno().load(Ordering::Acquire) {
        0 => errno,
        e => e as i64,
    };
    if !can_park_reexecute() {
        // Kernel-test / nested context: no task to park. Wait in place.
        let syn_retries = sock.tcp_syncnt();
        let ret = match sock.kernel_tcb_id() {
            Some(id) => {
                let options = narf_net::tcp_stack::ConnectOptions {
                    syn_retries,
                    ..Default::default()
                };
                let _ = narf_net::tcp_stack::connect_wait(id, options);
                match sock.inet_connect_progress() {
                    Some(crate::socket::SocketOpResult::Ok(_)) | None => SyscallReturn::ok(0),
                    Some(crate::socket::SocketOpResult::Err(e)) => errno_ret(e.errno() as i64),
                    Some(_) => errno_ret(EINVAL),
                }
            }
            None => errno_ret(timeout_errno),
        };
        ctx.set_return(ret);
        return None;
    }
    super::handler_sys_socket_recv::socket_wait_in_place(
        ctx,
        sock,
        narf_filesystem::POLL_OUT | narf_filesystem::POLL_ERR | narf_filesystem::POLL_HUP,
        sock.sndtimeo(),
        resumed,
        timeout_errno,
    )
}

/// `sco_wait_for_connect`: a blocking SCO connect(2) sleeps until the
/// setup ends — readiness (POLLOUT once established, ERR/HUP once it
/// fails) wakes it and the syscall re-executes, finding the outcome in
/// `bt_sco_connect_progress`. Bounded by SO_SNDTIMEO: on timeout it
/// returns EINPROGRESS; a signal ends a finite wait with EINTR.
/// Nothing spins: the CPU idles while the HCI setup runs.
fn sco_wait_for_connect(
    ctx: &mut dyn TrapContext,
    sock: &alloc::sync::Arc<crate::socket::SocketFile>,
    errno: i64,
    resumed: Option<u64>,
) -> Option<Option<u64>> {
    use core::sync::atomic::Ordering;
    if resumed.is_none() {
        sock.connect_timeo_errno()
            .store(errno as i32, Ordering::Release);
    }
    let timeout_errno = match sock.connect_timeo_errno().load(Ordering::Acquire) {
        0 => errno,
        e => e as i64,
    };
    if !can_park_reexecute() {
        // Kernel-test / nested context: no task to park. Poll the
        // setup once; still-pending reports EINPROGRESS again.
        let ret = match sock.bt_sco_connect_progress() {
            crate::socket::SocketOpResult::Ok(_) => SyscallReturn::ok(0),
            crate::socket::SocketOpResult::Err(e) => errno_ret(e.errno() as i64),
            _ => errno_ret(EINVAL),
        };
        ctx.set_return(ret);
        return None;
    }
    super::handler_sys_socket_recv::socket_wait_in_place(
        ctx,
        sock,
        narf_filesystem::POLL_OUT | narf_filesystem::POLL_ERR | narf_filesystem::POLL_HUP,
        sock.sndtimeo(),
        resumed,
        timeout_errno,
    )
}
