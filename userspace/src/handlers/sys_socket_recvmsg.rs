// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// Copy `bytes` into the destinations of `iovs`, an iovec array whose ranges
/// were checked, from offset `at` of their total on.
fn scatter_to_frozen_iovecs(iovs: &[u8], mut at: usize, mut bytes: &[u8]) -> bool {
    for chunk in iovs.chunks_exact(16) {
        if bytes.is_empty() {
            break;
        }
        let base = u64::from_ne_bytes(chunk[..8].try_into().unwrap());
        let len = u64::from_ne_bytes(chunk[8..].try_into().unwrap()) as usize;
        if at >= len {
            at -= len;
            continue;
        }
        let take = core::cmp::min(len - at, bytes.len());
        // SAFETY: a user range the caller validated; the guarded copy reports
        // a racing unmap.
        if unsafe { copy_to_user(base + at as u64, &bytes[..take]) }.is_err() {
            return false;
        }
        bytes = &bytes[take..];
        at = 0;
    }
    bytes.is_empty()
}

/// `recvmsg(fd, msghdr, flags)`. Reverse of sendmsg.
pub(crate) fn sys_socket_recvmsg(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let fd = args.arg0 as u32;
    let msg_ptr = args.arg1;
    let flags = args.arg2 as u32;
    // Linux __sys_recvmsg: sockfd_lookup_light → -EBADF / -ENOTSOCK, then
    // ___sys_recvmsg's copy_msghdr_from_user faults on a NULL/bad msg → -EFAULT.
    let sock = match current_socket_result(fd) {
        Ok(s) => s,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    // SO_RCVTIMEO: pick up this call's deadline if it is re-executing.
    let resumed = handler_sys_socket_recv::sock_timeo_take(ctx, &sock);
    if msg_ptr == 0 {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    // `copy_msghdr_from_user` / `__copy_msghdr` / `import_iovec`: every
    // header check runs BEFORE the protocol dequeues anything, so a bad
    // argument never consumes a datagram.
    //   - a faulting msghdr or iovec array        → -EFAULT
    //   - msg_namelen < 0                         → -EINVAL
    //   - msg_iovlen > UIO_MAXIOV                 → -EMSGSIZE
    //   - an iov_len < 0 (as ssize_t)             → -EINVAL
    //   - an iov_base range failing access_ok    → -EFAULT
    // The iov total is clamped (MAX_RW_COUNT in Linux), never rejected.
    let mut hdr = [0u8; 56];
    // SAFETY: copy_from_user range-validates `msg_ptr` and SMAP-brackets it.
    if unsafe { copy_from_user(&mut hdr, msg_ptr) }.is_err() {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    let field = |off: usize| u64::from_ne_bytes(hdr[off..off + 8].try_into().unwrap());
    let name_ptr = field(0);
    let name_len_ptr = msg_ptr + 8; // namelen lives at offset 8
    if name_ptr != 0 && (i32::from_ne_bytes(hdr[8..12].try_into().unwrap())) < 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let iov_ptr = field(16);
    let iov_len = field(24) as usize;
    const UIO_MAXIOV: usize = 1024;
    if iov_len > UIO_MAXIOV {
        ctx.set_return(errno_ret(EMSGSIZE));
        return;
    }
    let mut iovs = match MessageBuffer::<{ 8 * 16 }>::try_new(iov_len * 16) {
        Ok(buffer) => buffer,
        Err(_) => {
            ctx.set_return(errno_ret(ENOMEM));
            return;
        }
    };
    // SAFETY: copy_from_user range-validates the iovec array (a NULL
    // `msg_iov` with a non-zero `msg_iovlen` included).
    if iov_len != 0 && unsafe { copy_from_user(&mut iovs, iov_ptr) }.is_err() {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    let mut total_cap = 0usize;
    for chunk in iovs.chunks_exact(16) {
        let base = u64::from_ne_bytes(chunk[0..8].try_into().unwrap());
        let len = u64::from_ne_bytes(chunk[8..16].try_into().unwrap());
        if (len as i64) < 0 {
            ctx.set_return(errno_ret(EINVAL));
            return;
        }
        let len = core::cmp::min(len as usize, MAX_USER_COPY - total_cap);
        if len != 0 && validate_user_range(base, len).is_err() {
            ctx.set_return(errno_ret(EFAULT));
            return;
        }
        total_cap += len;
    }
    const MSG_DONTWAIT: u32 = 0x40;
    let nonblock = (flags & (MSG_DONTWAIT | crate::socket::MSG_ERRQUEUE)) != 0
        || socket_listener_nonblock(current_task_id(), fd, sock.as_ref());
    // A kernel TLS receive goes to the user as it comes.
    let tls = handler_sys_socket_recv::tls_receives_in_passes(ctx, &sock, flags, nonblock);
    let mut staging = match MessageBuffer::<128>::try_new(if tls { 0 } else { total_cap }) {
        Ok(buffer) => buffer,
        Err(_) => {
            ctx.set_return(errno_ret(ENOMEM));
            return;
        }
    };
    // As in `recv`: a blocking call that finds nothing sleeps here and takes
    // the data once woken (Linux `sock_recvmsg`).
    let wake_interest = narf_filesystem::POLL_IN | narf_filesystem::POLL_HUP;
    let mut resumed = resumed;
    let mut waited = false;
    let result = loop {
        if tls {
            // `msg_control` and `msg_controllen`.
            let control = (field(32), field(40));
            let result = handler_sys_socket_recv::tls_recv(
                ctx,
                &sock,
                total_cap,
                flags,
                nonblock,
                resumed,
                control,
                |at, bytes| scatter_to_frozen_iovecs(&iovs, at, bytes),
            );
            match result {
                None => return,
                Some(Ok(n)) => break crate::socket::SocketOpResult::Received { n, peer: None },
                Some(Err(e)) => {
                    ctx.set_return(SyscallReturn::ok((-(e.errno() as i64)) as u64));
                    return;
                }
            }
        }
        // SO_RCVLOWAT, as in `recv`: wait for the mark on a blocking
        // stream receive that already has some bytes buffered.
        if !nonblock && sock.stream_rcv_below_lowat(total_cap) {
            match handler_sys_socket_recv::lowat_wait(ctx, &sock, wake_interest, resumed) {
                handler_sys_socket_recv::LowatWait::Again(deadline) => {
                    resumed = deadline;
                    waited = true;
                    continue;
                }
                handler_sys_socket_recv::LowatWait::Proceed => {}
                handler_sys_socket_recv::LowatWait::Done => return,
            }
        }
        // kTLS needs the control-buffer room before it reads a record.
        sock.ktls_recv_control(field(32), field(40));
        let result = sock.dispatch_op(crate::socket::SocketOp::Recv {
            buf: &mut staging,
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
        match handler_sys_socket_recv::socket_wait_in_place(
            ctx,
            &sock,
            wake_interest,
            sock.rcvtimeo(),
            resumed,
            EAGAIN,
        ) {
            Some(deadline) => {
                resumed = deadline;
                waited = true;
            }
            None => return,
        }
    };
    if waited {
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
            #[cfg(feature = "syscall-trace")]
            crate::socket::dbg_dbus_peek("RX", if tls { &[] } else { &staging[..n] });
            // Kernel output field: clear caller stack contents before
            // ancillary/data truncation paths OR their flags into it.
            write_user_u32(msg_ptr + 48, 0);
            // A fault after the record was dequeued fails the call; drop the
            // record's rights/credentials with it so a later recvmsg cannot
            // inherit ancillary data from the wrong message (as recv() does).
            let fail = |ctx: &mut dyn TrapContext, errno: i64| {
                drop(sock.unix_take_recv_fds());
                let _ = sock.recvmsg_cred();
                let _ = sock.take_netlink_user_recv_cred();
                let _ = sock.netlink_pktinfo();
                let _ = sock.take_packet_recv_ancillary();
                let _ = sock.take_inet_err_ancillary();
                let _ = sock.take_tcp_recv_tstamp();
                ctx.set_return(errno_ret(errno));
            };
            // Scatter into iovec destinations under SMAP bracket.
            let mut copied = if tls { n } else { 0 };
            // All descriptors were validated before dequeue. Scatter from
            // that same frozen array without a second parsed-vector allocation.
            for chunk in iovs.chunks_exact(16) {
                if copied >= n {
                    break;
                }
                let p = u64::from_ne_bytes(chunk[..8].try_into().unwrap());
                let l = u64::from_ne_bytes(chunk[8..].try_into().unwrap()) as usize;
                let take = core::cmp::min(l, n - copied);
                // SAFETY: p is a user VA; SMAP bracket inside copy_to_user.
                if unsafe { copy_to_user(p, &staging[copied..copied + take]) }.is_err() {
                    fail(ctx, EFAULT);
                    return;
                }
                copied += take;
            }
            // Source address: `___sys_recvmsg` runs `move_addr_to_user` only
            // when `msg_name` is non-NULL. It copies at most the caller's
            // `msg_namelen` bytes and stores the full length (0 when the
            // protocol reports no source, e.g. a connected stream) so a
            // caller never parses a stale name buffer.
            if name_ptr != 0 {
                if let Err(errno) = move_addr_to_user(peer.as_ref(), name_ptr, name_len_ptr) {
                    fail(ctx, errno);
                    return;
                }
            }

            if sock.domain == crate::socket::AF_NETLINK {
                // Kernel-originated netlink messages report zero credentials
                // only when the receiver enabled SO_PASSCRED. systemd's
                // libudev does so; sd-netlink's rtnetlink users do not and
                // reserve their control buffer for NETLINK_PKTINFO alone.
                // A userspace netlink datagram carries its sender's real
                // send-time identity; only kernel-originated queues use the
                // synthetic kernel credential. Consume the per-record stash
                // even when SO_PASSCRED is disabled so it cannot leak into a
                // later recvmsg on the same socket.
                let user_cred = sock.take_netlink_user_recv_cred();
                let cred = sock
                    .passcred()
                    .then(|| report_ucred_to(current_task_id(), user_cred.unwrap_or_default()));
                let ancillary_truncated = install_netlink_ancillary(
                    msg_ptr,
                    cred,
                    sock.netlink_pktinfo(),
                    sock.take_netlink_nsid(),
                );
                if ancillary_truncated {
                    write_user_u32(msg_ptr + 48, 0x8); // MSG_CTRUNC
                }
            } else if sock.domain == crate::socket::AF_PACKET {
                let ancillary_truncated =
                    install_packet_ancillary(msg_ptr, &sock, sock.take_packet_recv_ancillary());
                let report_flags = if ancillary_truncated { 0x8 } else { 0 }
                    | (flags & crate::socket::MSG_ERRQUEUE);
                if report_flags != 0 {
                    write_user_u32(msg_ptr + 48, report_flags);
                }
            } else {
                // SCM_RIGHTS: install any passed file objects into this task's
                // fd table and report the new fd numbers in an SOL_SOCKET/
                // SCM_RIGHTS control message. When SO_PASSCRED is set, also
                // attach an SCM_CREDENTIALS cmsg naming the message sender —
                // sd_notify's PID 1 reads $NOTIFY_SOCKET with SO_PASSCRED to
                // learn which service reported READY=1.
                let recv_fds = sock.unix_take_recv_fds();
                // Consume the per-record credential even when SO_PASSCRED is
                // off; otherwise the next recvmsg could observe stale sender
                // identity from this record.
                let message_cred = sock.recvmsg_cred();
                let cred = if sock.passcred() {
                    // The stored sender cred carries the sender's OUTER
                    // ProcessId; deliver it in the RECEIVER's PID-namespace view
                    // so it matches the pid the receiver knows. This is
                    // load-bearing for sd_notify: PID 1 rejects a READY=1
                    // datagram whose SCM_CREDENTIALS pid != the service MainPID,
                    // and MainPID is now the child's in-namespace pid (see the
                    // clone-return translation). Identity in the root namespace.
                    message_cred.map(|cred| report_ucred_to(current_task_id(), cred))
                } else {
                    None
                };
                const MSG_CMSG_CLOEXEC: u32 = 0x4000_0000;
                let mut errqueue = false;
                // kTLS: `TLS_GET_RECORD_TYPE` and `MSG_EOR`.
                let mut tls_flags = 0;
                let ancillary_truncated = if let Some((records, extra)) = sock.ktls_recv_cmsgs() {
                    tls_flags = extra;
                    put_cmsgs(msg_ptr, &records)
                } else if sock.domain == crate::socket::AF_INET {
                    let rx = sock.take_inet4_recv_ancillary();
                    // MSG_ERRQUEUE: the errqueue recv stashed a queued
                    // extended error — `ip_recv_error` emits it as the
                    // IP_RECVERR control message. It is the whole control
                    // buffer: both installers write `msg_controllen`, so
                    // running the receive-cmsg one first left a 0-byte
                    // buffer and the IP_RECVERR record was always dropped.
                    match sock.take_inet_err_ancillary() {
                        Some(crate::socket::ErrQueueEntry::Ext(ext)) => {
                            errqueue = true;
                            install_ipv4_errqueue(msg_ptr, ext)
                        }
                        Some(crate::socket::ErrQueueEntry::Ext6(ext)) => {
                            errqueue = true;
                            put_cmsgs(msg_ptr, &[ext.cmsg()])
                        }
                        // `ip_recv_error` for a timestamp report.
                        Some(crate::socket::ErrQueueEntry::Tstamp(skb)) => {
                            errqueue = true;
                            let opts = sock.inet4_cmsg_options();
                            let records = sock.ip_recv_error_tstamp_cmsgs(&skb, |rx, out| {
                                push_ip_cmsgs(out, rx, opts)
                            });
                            put_cmsgs(msg_ptr, &records)
                        }
                        None => match sock.take_tcp_recv_tstamp() {
                            // `tcp_recvmsg` → `tcp_recv_timestamp`.
                            Some(records) => put_cmsgs(msg_ptr, &records),
                            None => install_ipv4_ancillary(
                                msg_ptr,
                                &sock,
                                rx,
                                sock.inet4_cmsg_options(),
                                sock.udp_gro_enabled(),
                            ),
                        },
                    }
                } else if sock.domain == crate::socket::AF_INET6 {
                    match sock.take_inet_err_ancillary() {
                        Some(crate::socket::ErrQueueEntry::Ext(ext)) => {
                            errqueue = true;
                            install_ipv4_errqueue(msg_ptr, ext)
                        }
                        Some(crate::socket::ErrQueueEntry::Ext6(ext)) => {
                            errqueue = true;
                            put_cmsgs(msg_ptr, &[ext.cmsg()])
                        }
                        // `ipv6_recv_error` for a timestamp report.
                        Some(crate::socket::ErrQueueEntry::Tstamp(skb)) => {
                            errqueue = true;
                            put_cmsgs(msg_ptr, &sock.ipv6_recv_error_tstamp_cmsgs(&skb))
                        }
                        None => match sock.take_tcp_recv_tstamp() {
                            Some(records) => put_cmsgs(msg_ptr, &records),
                            None => {
                                let (pktinfo, hoplimit, tclass) = sock.inet6_ancillary_options();
                                install_ipv6_ancillary(
                                    msg_ptr,
                                    &sock,
                                    sock.take_inet6_recv_ancillary(),
                                    pktinfo,
                                    hoplimit,
                                    tclass,
                                    sock.udp_gro_enabled(),
                                )
                            }
                        },
                    }
                } else {
                    install_recv_ancillary(msg_ptr, recv_fds, cred, flags & MSG_CMSG_CLOEXEC != 0)
                };
                // Preserve these for the msg_flags OR below (MSG_TRUNC is added
                // there). A bare write matches the prior MSG_CTRUNC behaviour.
                let mut out_flags = if ancillary_truncated { 0x8 } else { 0 }; // MSG_CTRUNC
                out_flags |= tls_flags;
                if errqueue {
                    out_flags |= crate::socket::MSG_ERRQUEUE;
                }
                if out_flags != 0 {
                    write_user_u32(msg_ptr + 48, out_flags);
                }
            }

            // `msg_flags` (msghdr offset 48) is a kernel OUTPUT field — Linux
            // always sets it on return (0, or MSG_TRUNC/MSG_CTRUNC/MSG_EOR).
            // NARF left it untouched, so it held whatever the caller's stack
            // had. libdbus's `_dbus_read_socket_with_unix_fds` checks
            // `msg_flags & MSG_CTRUNC` and, if set, treats it as a SERIOUS error
            // ("lost fds") — corrupting the connection right after the Hello
            // reply, so the next message it marshalled/sent came out garbage
            // (a lone 0x71 byte) and the bus dropped it → no KDE session bus.
            // We deliver the whole datagram/stream chunk and never truncate
            // ancillary data here, so the correct value is 0.
            let existing_flags = read_user_u32(msg_ptr + 48);
            write_user_u32(
                msg_ptr + 48,
                existing_flags
                    | if truncated_full_len.is_some() {
                        crate::socket::MSG_TRUNC
                    } else {
                        0
                    },
            );

            let returned = if flags & crate::socket::MSG_TRUNC != 0 {
                truncated_full_len.unwrap_or(n)
            } else {
                n
            };
            ctx.set_return(SyscallReturn::ok(returned as u64));
        }
        // Map the real socket error to its errno. A non-blocking recv with no
        // data must report EAGAIN, not the bare -1 sentinel (which musl maps to
        // EPERM); libwayland's connection reader treats anything but EAGAIN as a
        // fatal "failed to process Wayland connection".
        // An empty queue on a blocking socket sleeps (`sock_recvmsg`), it
        // does not surface -EAGAIN.
        crate::socket::SocketOpResult::Err(crate::socket::SockError::WouldBlock) => {
            handler_sys_socket_recv::socket_recv_would_block(ctx, nonblock, sock.as_ref(), resumed);
        }
        crate::socket::SocketOpResult::Err(e) => {
            ctx.set_return(SyscallReturn::ok((-(e.errno() as i64)) as u64));
        }
        _ => ctx.set_return(errno_ret(EINVAL)), // unreachable
    }
}
