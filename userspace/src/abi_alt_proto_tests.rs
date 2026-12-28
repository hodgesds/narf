// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Interface constants from include/uapi/linux/vm_sockets.h and
// include/uapi/linux/in.h (GPL-2.0 WITH Linux-syscall-note).
// Related Linux source: net/vmw_vsock/af_vsock.c, net/sctp/socket.c,
// net/dccp/proto.c, net/mptcp/protocol.c.
// Linux kernel credits: see LICENSES.md.

//! The alternative-protocol socket surface through the syscall ABI:
//! `AF_VSOCK` stream/datagram, SCTP seqpacket, DCCP and MPTCP over
//! the `narf_net::alt_proto` registry. Before this surface landed,
//! `socket(AF_VSOCK, …)` was `-EAFNOSUPPORT` and the
//! SCTP/DCCP/MPTCP type/protocol pairs were `-EPROTONOSUPPORT`,
//! although the endpoint registry behind them already existed.

use crate::abi_test_support::*;

const AF_INET: u64 = 2;
const AF_INET6: u64 = 10;
const AF_VSOCK: u64 = 40;
const SOCK_STREAM: u64 = 1;
const SOCK_DGRAM: u64 = 2;
const SOCK_RAW: u64 = 3;
const SOCK_SEQPACKET: u64 = 5;
const SOCK_NONBLOCK: u64 = 0o4000;
const IPPROTO_DCCP: u64 = 33;
const IPPROTO_SCTP: u64 = 132;
const IPPROTO_MPTCP: u64 = 262;
const SOL_SOCKET: u64 = 1;
const SO_SNDBUF: u64 = 7;
const SO_RCVBUF: u64 = 8;
const SO_PROTOCOL: u64 = 38;
const SO_ACCEPTCONN: u64 = 30;
const MSG_PEEK: u64 = 0x02;
const MSG_TRUNC: u64 = 0x20;
const MSG_DONTWAIT: u64 = 0x40;
const SHUT_WR: u64 = 1;
const POLLIN: u16 = 0x1;
const POLLOUT: u16 = 0x4;
const ECONNREFUSED: i64 = -111;
const CID_LOCAL: u32 = 1;
const CID_HOST: u32 = 2;
const CID_ANY: u32 = 0xffff_ffff;
const LOOPBACK: u32 = 0x7f00_0001;

fn sys(s: Syscall, args: SyscallArgs) -> i64 {
    call(s.raw(), args).unwrap_or(i64::MIN)
}

fn close(fd: u64) {
    let _ = sys(Syscall::Close, a0(fd));
}

fn socket(family: u64, kind: u64, protocol: u64) -> i64 {
    sys(Syscall::SocketOpen, a2(family, kind, protocol))
}

fn open(family: u64, kind: u64, protocol: u64) -> Result<u64, &'static str> {
    match socket(family, kind, protocol) {
        fd if fd >= 0 => Ok(fd as u64),
        _ => Err("socket() for an alt-protocol family failed"),
    }
}

/// A 16-byte `struct sockaddr_vm`.
fn svm(cid: u32, port: u32) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..2].copy_from_slice(&(AF_VSOCK as u16).to_ne_bytes());
    b[4..8].copy_from_slice(&port.to_ne_bytes());
    b[8..12].copy_from_slice(&cid.to_ne_bytes());
    b
}

/// A 16-byte `struct sockaddr_in`.
fn sin(ip: u32, port: u16) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
    b[2..4].copy_from_slice(&port.to_be_bytes());
    b[4..8].copy_from_slice(&ip.to_be_bytes());
    b
}

fn bind(fd: u64, addr: &[u8]) -> i64 {
    sys(
        Syscall::SocketBind,
        a2(fd, addr.as_ptr() as u64, addr.len() as u64),
    )
}

fn connect(fd: u64, addr: &[u8]) -> i64 {
    sys(
        Syscall::SocketConnect,
        a2(fd, addr.as_ptr() as u64, addr.len() as u64),
    )
}

fn listen(fd: u64) -> i64 {
    sys(Syscall::SocketListen, a1(fd, 8))
}

fn accept(fd: u64) -> i64 {
    sys(Syscall::SocketAccept, a2(fd, 0, 0))
}

fn send(fd: u64, buf: &[u8], flags: u64) -> i64 {
    sys(
        Syscall::SocketSend,
        a3(fd, buf.as_ptr() as u64, buf.len() as u64, flags),
    )
}

fn sendto(fd: u64, buf: &[u8], addr: &[u8]) -> i64 {
    sys(
        Syscall::SocketSend,
        a5(
            fd,
            buf.as_ptr() as u64,
            buf.len() as u64,
            0,
            addr.as_ptr() as u64,
            addr.len() as u64,
        ),
    )
}

fn recv(fd: u64, buf: &mut [u8], flags: u64) -> i64 {
    sys(
        Syscall::SocketRecv,
        a3(fd, buf.as_mut_ptr() as u64, buf.len() as u64, flags),
    )
}

/// `recvfrom`: (result, source sockaddr bytes, source length).
fn recvfrom(fd: u64, buf: &mut [u8], flags: u64) -> (i64, [u8; 32], i32) {
    let mut out = [0u8; 32];
    let mut len = 32i32.to_ne_bytes();
    let r = sys(
        Syscall::SocketRecv,
        a5(
            fd,
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
            flags,
            out.as_mut_ptr() as u64,
            len.as_mut_ptr() as u64,
        ),
    );
    (r, out, i32::from_ne_bytes(len))
}

/// getsockname / getpeername: (result, length, bytes).
fn get_name(fd: u64, peer: bool) -> (i64, i32, [u8; 32]) {
    let mut out = [0u8; 32];
    let mut len = 32i32.to_ne_bytes();
    let n = if peer {
        Syscall::SocketGetPeerName
    } else {
        Syscall::SocketGetSockName
    };
    let r = sys(n, a2(fd, out.as_mut_ptr() as u64, len.as_mut_ptr() as u64));
    (r, i32::from_ne_bytes(len), out)
}

fn get_int_opt(fd: u64, level: u64, name: u64) -> i64 {
    let mut val = [0u8; 4];
    let mut len = 4i32.to_ne_bytes();
    let r = sys(
        Syscall::SocketGetSockOpt,
        a4(
            fd,
            level,
            name,
            val.as_mut_ptr() as u64,
            len.as_mut_ptr() as u64,
        ),
    );
    if r != 0 {
        return r;
    }
    i32::from_ne_bytes(val) as i64
}

fn revents(fd: u64) -> u16 {
    let mut pfd = [0u8; 8];
    pfd[0..4].copy_from_slice(&(fd as i32).to_ne_bytes());
    pfd[4..6].copy_from_slice(&(POLLIN | POLLOUT).to_ne_bytes());
    let _ = sys(Syscall::Poll, a2(pfd.as_mut_ptr() as u64, 1, 0));
    u16::from_ne_bytes([pfd[6], pfd[7]])
}

/// Creation validation for the alt-protocol families, in Linux's
/// order: family, then type, then protocol.
fn smoke_alt_socket_create() -> TestResult {
    with_setup(|| {
        if socket(AF_VSOCK, SOCK_RAW, 0) != ESOCKTNOSUPPORT {
            return Err("SOCK_RAW AF_VSOCK was not ESOCKTNOSUPPORT");
        }
        if socket(AF_VSOCK, SOCK_STREAM, 1) != EPROTONOSUPPORT {
            return Err("AF_VSOCK protocol 1 was not EPROTONOSUPPORT");
        }
        if socket(AF_INET, SOCK_DGRAM, IPPROTO_SCTP) != EPROTONOSUPPORT {
            return Err("SOCK_DGRAM/IPPROTO_SCTP was not EPROTONOSUPPORT");
        }
        if socket(AF_INET, SOCK_STREAM, IPPROTO_DCCP) != EPROTONOSUPPORT {
            return Err("SOCK_STREAM/IPPROTO_DCCP was not EPROTONOSUPPORT");
        }
        if socket(AF_INET, SOCK_DGRAM, IPPROTO_MPTCP) != EPROTONOSUPPORT {
            return Err("SOCK_DGRAM/IPPROTO_MPTCP was not EPROTONOSUPPORT");
        }
        let mut sv = [0u8; 8];
        if sys(
            Syscall::SocketPair,
            a3(AF_VSOCK, SOCK_STREAM, 0, sv.as_mut_ptr() as u64),
        ) != EOPNOTSUPP
        {
            return Err("socketpair(AF_VSOCK) was not EOPNOTSUPP");
        }
        // SOCK_SEQPACKET with protocol 0 resolves to SCTP.
        let sctp = open(AF_INET, SOCK_SEQPACKET, 0)?;
        if get_int_opt(sctp, SOL_SOCKET, SO_PROTOCOL) != IPPROTO_SCTP as i64 {
            return Err("SO_PROTOCOL on a seqpacket socket was not IPPROTO_SCTP");
        }
        close(sctp);
        for (family, kind, proto) in [
            (AF_VSOCK, SOCK_STREAM, 0),
            (AF_VSOCK, SOCK_DGRAM, 0),
            (AF_VSOCK, SOCK_SEQPACKET, 0),
            (AF_INET, SOCK_STREAM, IPPROTO_SCTP),
            (AF_INET, SOCK_DGRAM, IPPROTO_DCCP),
            (AF_INET, SOCK_STREAM, IPPROTO_MPTCP),
        ] {
            close(open(family, kind, proto)?);
        }
        Ok(())
    })
}
kernel_test_in!("userspace/alt_proto", smoke_alt_socket_create);

/// AF_VSOCK stream loopback: bind the local CID, connect to the
/// host CID (looped back with no transport), accept, move bytes
/// both ways, and observe EOF after a write shutdown.
fn smoke_vsock_stream() -> TestResult {
    with_setup(|| {
        let listener = open(AF_VSOCK, SOCK_STREAM | SOCK_NONBLOCK, 0)?;
        if bind(listener, &svm(CID_HOST, 25101)) != EADDRNOTAVAIL {
            return Err("bind to the host CID was not EADDRNOTAVAIL");
        }
        if bind(listener, &svm(CID_LOCAL, 25101)) != 0 {
            return Err("vsock bind to the local CID failed");
        }
        if bind(listener, &svm(CID_LOCAL, 25102)) != EINVAL {
            return Err("second vsock bind was not EINVAL");
        }
        if listen(listener) != 0 {
            return Err("vsock listen failed");
        }
        if get_int_opt(listener, SOL_SOCKET, SO_ACCEPTCONN) != 1 {
            return Err("SO_ACCEPTCONN on a vsock listener was not 1");
        }
        if accept(listener) != EAGAIN {
            return Err("accept with no pending vsock connection was not EAGAIN");
        }
        let refused = open(AF_VSOCK, SOCK_STREAM, 0)?;
        if connect(refused, &svm(CID_HOST, 25199)) != ECONNREFUSED {
            return Err("vsock connect with no listener was not ECONNREFUSED");
        }
        close(refused);

        let client = open(AF_VSOCK, SOCK_STREAM, 0)?;
        let (r, len, name) = get_name(client, false);
        if r != 0
            || len != 16
            || u32::from_ne_bytes([name[8], name[9], name[10], name[11]]) != CID_ANY
        {
            return Err("getsockname on an unbound vsock was not CID_ANY");
        }
        if connect(client, &svm(CID_HOST, 25101)) != 0 {
            return Err("vsock connect to the host CID failed");
        }
        if revents(listener) & POLLIN == 0 {
            return Err("vsock listener did not poll readable with a pending connection");
        }
        let server = match accept(listener) {
            fd if fd >= 0 => fd as u64,
            _ => return Err("vsock accept failed"),
        };
        let (r, len, peer) = get_name(server, true);
        if r != 0
            || len != 16
            || u32::from_ne_bytes([peer[8], peer[9], peer[10], peer[11]]) != CID_LOCAL
            || u32::from_ne_bytes([peer[4], peer[5], peer[6], peer[7]]) == 0
        {
            return Err("getpeername on an accepted vsock was not the client");
        }
        if send(client, b"ping", 0) != 4 {
            return Err("vsock stream send failed");
        }
        let mut buf = [0u8; 8];
        if recv(server, &mut buf, MSG_DONTWAIT) != 4 || &buf[..4] != b"ping" {
            return Err("vsock stream recv failed");
        }
        if send(server, b"pong!", 0) != 5 || recv(client, &mut buf, MSG_DONTWAIT) != 5 {
            return Err("vsock stream reply failed");
        }
        if sys(Syscall::SocketShutdown, a1(client, SHUT_WR)) != 0 {
            return Err("vsock shutdown(SHUT_WR) failed");
        }
        if recv(server, &mut buf, MSG_DONTWAIT) != 0 {
            return Err("vsock recv after peer shutdown was not EOF");
        }
        close(server);
        close(client);
        close(listener);
        Ok(())
    })
}
kernel_test_in!("userspace/alt_proto", smoke_vsock_stream);

/// AF_VSOCK datagrams: sendto/recvfrom with an autobound sender,
/// MSG_PEEK / MSG_TRUNC, connect + disconnect via AF_UNSPEC.
fn smoke_vsock_dgram() -> TestResult {
    with_setup(|| {
        let a = open(AF_VSOCK, SOCK_DGRAM, 0)?;
        let b = open(AF_VSOCK, SOCK_DGRAM, 0)?;
        if listen(b) != EOPNOTSUPP {
            return Err("listen on a vsock datagram socket was not EOPNOTSUPP");
        }
        if send(a, b"x", 0) != EDESTADDRREQ {
            return Err("unconnected vsock datagram send was not EDESTADDRREQ");
        }
        if bind(b, &svm(CID_LOCAL, 25111)) != 0 {
            return Err("vsock datagram bind failed");
        }
        if sendto(a, b"datagram!", &svm(CID_HOST, 25111)) != 9 {
            return Err("vsock datagram sendto failed");
        }
        let mut buf = [0u8; 4];
        if recv(b, &mut buf, MSG_PEEK | MSG_DONTWAIT) != 4 || &buf != b"data" {
            return Err("vsock datagram MSG_PEEK failed");
        }
        let (n, src, len) = recvfrom(b, &mut buf, MSG_TRUNC | MSG_DONTWAIT);
        if n != 9 || len != 16 {
            return Err("vsock datagram MSG_TRUNC/recvfrom failed");
        }
        let src_cid = u32::from_ne_bytes([src[8], src[9], src[10], src[11]]);
        let src_port = u32::from_ne_bytes([src[4], src[5], src[6], src[7]]);
        if src_cid != CID_LOCAL || src_port == 0 {
            return Err("vsock datagram source was not the autobound sender");
        }
        if connect(a, &svm(CID_LOCAL, 25111)) != 0 || send(a, b"two", 0) != 3 {
            return Err("connected vsock datagram send failed");
        }
        let mut buf8 = [0u8; 8];
        if recv(b, &mut buf8, MSG_DONTWAIT) != 3 || &buf8[..3] != b"two" {
            return Err("connected vsock datagram recv failed");
        }
        // connect(AF_UNSPEC) dissolves the association.
        let mut unspec = [0u8; 16];
        unspec[0..2].copy_from_slice(&0u16.to_ne_bytes());
        if connect(a, &unspec) != 0 || send(a, b"x", 0) != EDESTADDRREQ {
            return Err("vsock datagram disconnect via AF_UNSPEC failed");
        }
        close(a);
        close(b);
        Ok(())
    })
}
kernel_test_in!("userspace/alt_proto", smoke_vsock_dgram);

/// SCTP seqpacket message boundaries, DCCP datagrams over an
/// accepted connection, and an MPTCP stream, all on loopback.
fn smoke_sctp_dccp_mptcp() -> TestResult {
    with_setup(|| {
        // SCTP: two sends stay two messages.
        let listener = open(AF_INET, SOCK_SEQPACKET, IPPROTO_SCTP)?;
        if bind(listener, &sin(LOOPBACK, 25121)) != 0 || listen(listener) != 0 {
            return Err("SCTP bind/listen failed");
        }
        let client = open(AF_INET, SOCK_SEQPACKET, IPPROTO_SCTP)?;
        if connect(client, &sin(LOOPBACK, 25121)) != 0 {
            return Err("SCTP connect failed");
        }
        let server = match accept(listener) {
            fd if fd >= 0 => fd as u64,
            _ => return Err("SCTP accept failed"),
        };
        if send(client, b"one", 0) != 3 || send(client, b"two!", 0) != 4 {
            return Err("SCTP send failed");
        }
        let mut buf = [0u8; 8];
        if recv(server, &mut buf, MSG_DONTWAIT) != 3 || &buf[..3] != b"one" {
            return Err("SCTP first message boundary was lost");
        }
        if recv(server, &mut buf, MSG_DONTWAIT) != 4 || &buf[..4] != b"two!" {
            return Err("SCTP second message boundary was lost");
        }
        close(server);
        close(client);
        close(listener);

        // DCCP: connection-oriented datagrams.
        let listener = open(AF_INET, SOCK_DGRAM, IPPROTO_DCCP)?;
        if bind(listener, &sin(LOOPBACK, 25122)) != 0 || listen(listener) != 0 {
            return Err("DCCP bind/listen failed");
        }
        let client = open(AF_INET, SOCK_DGRAM, IPPROTO_DCCP)?;
        if connect(client, &sin(LOOPBACK, 25122)) != 0 {
            return Err("DCCP connect failed");
        }
        let server = match accept(listener) {
            fd if fd >= 0 => fd as u64,
            _ => return Err("DCCP accept failed"),
        };
        if send(client, b"dccp", 0) != 4 || recv(server, &mut buf, MSG_DONTWAIT) != 4 {
            return Err("DCCP datagram round trip failed");
        }
        close(server);
        close(client);
        close(listener);

        // MPTCP: a stream like TCP's.
        let listener = open(AF_INET, SOCK_STREAM, IPPROTO_MPTCP)?;
        if bind(listener, &sin(LOOPBACK, 25123)) != 0 || listen(listener) != 0 {
            return Err("MPTCP bind/listen failed");
        }
        let client = open(AF_INET, SOCK_STREAM, IPPROTO_MPTCP)?;
        if connect(client, &sin(LOOPBACK, 25123)) != 0 {
            return Err("MPTCP connect failed");
        }
        let server = match accept(listener) {
            fd if fd >= 0 => fd as u64,
            _ => return Err("MPTCP accept failed"),
        };
        if send(client, b"mptcp", 0) != 5 || recv(server, &mut buf, MSG_DONTWAIT) != 5 {
            return Err("MPTCP stream round trip failed");
        }
        close(server);
        close(client);
        close(listener);
        Ok(())
    })
}
kernel_test_in!("userspace/alt_proto", smoke_sctp_dccp_mptcp);

/// A connected pair over loopback, both ends non-blocking: client, server.
fn pair(kind: u64, protocol: u64, port: u16) -> Result<(u64, u64), &'static str> {
    let listener = open(AF_INET, kind | SOCK_NONBLOCK, protocol)?;
    let client = open(AF_INET, kind | SOCK_NONBLOCK, protocol)?;
    if bind(listener, &sin(LOOPBACK, port)) != 0
        || listen(listener) != 0
        || connect(client, &sin(LOOPBACK, port)) != 0
    {
        return Err("connecting over loopback failed");
    }
    let server = accept(listener);
    close(listener);
    if server < 0 {
        return Err("accept over loopback failed");
    }
    Ok((client, server as u64))
}

fn set_opt(fd: u64, level: u64, name: u64, value: &[u8]) -> i64 {
    let (ptr, len) = (value.as_ptr() as u64, value.len() as u64);
    sys(Syscall::SocketSetSockOpt, a4(fd, level, name, ptr, len))
}

/// Send all of `buf` over and over until nothing more is taken; the sum.
fn fill(fd: u64, buf: &[u8]) -> i64 {
    let mut sum = 0;
    loop {
        match send(fd, buf, MSG_DONTWAIT) {
            n if n > 0 => sum += n,
            EAGAIN => return sum,
            _ => return -1,
        }
    }
}

/// Receive until there is nothing; the sum, or -1 for a byte that is not
/// `byte`.
fn drain(fd: u64, buf: &mut [u8], byte: u8) -> i64 {
    let mut sum = 0;
    loop {
        let n = recv(fd, buf, MSG_DONTWAIT);
        if n <= 0 {
            return if n == EAGAIN { sum } else { -1 };
        }
        if buf[..n as usize].iter().any(|b| *b != byte) {
            return -1;
        }
        sum += n;
    }
}

/// What waits is limited by the receiver's SO_RCVBUF and the sender's
/// SO_SNDBUF: a stream takes what fits, then EAGAIN; a message is refused while
/// the send buffer is full, or if it is larger by itself. A receive makes room
/// again, which poll shows, and nothing that was accepted is lost.
fn smoke_alt_send_is_limited_by_both_buffers() -> TestResult {
    with_setup(|| {
        let big = alloc::vec![0x5au8; 1 << 20];
        let mut buf = alloc::vec![0u8; 1 << 16];

        let (client, server) = pair(SOCK_STREAM, IPPROTO_MPTCP, 25131)?;
        if set_opt(server, SOL_SOCKET, SO_RCVBUF, &8192i32.to_ne_bytes()) != 0 {
            return Err("SO_RCVBUF failed");
        }
        let sndbuf = get_int_opt(client, SOL_SOCKET, SO_SNDBUF);
        let limit = sndbuf + get_int_opt(server, SOL_SOCKET, SO_RCVBUF) / 2;
        if sndbuf <= 0 || limit >= big.len() as i64 {
            return Err("setup: the test needs a larger message than SO_SNDBUF");
        }
        if fill(client, &big) != limit {
            return Err("an MPTCP stream did not take what its buffers hold");
        }
        if revents(client) & POLLOUT != 0 {
            return Err("an MPTCP stream without room polled writable");
        }
        if recv(server, &mut buf[..100], MSG_DONTWAIT) != 100
            || revents(client) & POLLOUT == 0
            || fill(client, &big) != 100
        {
            return Err("a receive did not make room in an MPTCP stream");
        }
        if set_opt(server, SOL_SOCKET, SO_RCVBUF, &16384i32.to_ne_bytes()) != 0
            || revents(client) & POLLOUT == 0
        {
            return Err("a larger SO_RCVBUF did not make room in an MPTCP stream");
        }
        if drain(server, &mut buf, 0x5a) != limit {
            return Err("an MPTCP stream lost bytes");
        }
        close(client);
        close(server);

        let (client, server) = pair(SOCK_SEQPACKET, IPPROTO_SCTP, 25132)?;
        if send(client, &big, 0) != EMSGSIZE {
            return Err("an SCTP message over SO_SNDBUF was not EMSGSIZE");
        }
        let sndbuf = get_int_opt(client, SOL_SOCKET, SO_SNDBUF);
        let rcvbuf = get_int_opt(server, SOL_SOCKET, SO_RCVBUF);
        let sent = fill(client, &big[..1000]);
        if sent <= 0 || sent > sndbuf + rcvbuf / 2 {
            return Err("SCTP messages are not limited by the buffers");
        }
        if revents(client) & POLLOUT != 0 {
            return Err("an SCTP socket without room polled writable");
        }
        if recv(server, &mut buf, MSG_DONTWAIT) != 1000
            || revents(client) & POLLOUT == 0
            || fill(client, &big[..1000]) != 1000
        {
            return Err("a receive did not make room for an SCTP message");
        }
        if drain(server, &mut buf, 0x5a) != sent {
            return Err("an SCTP message was lost");
        }
        close(client);
        close(server);
        Ok(())
    })
}
kernel_test_in!(
    "userspace/alt_proto",
    smoke_alt_send_is_limited_by_both_buffers
);

/// An unconnected socket has one send buffer for all its destinations: what
/// waits at one receiver takes room from a send to another, and gives it back
/// when that receiver goes away.
fn smoke_alt_messages_share_the_send_buffer() -> TestResult {
    with_setup(|| {
        let message = [0x5au8; 1000];
        let ports = [25133u16, 25134];
        let mut receivers = [0u64; 2];
        for (fd, port) in receivers.iter_mut().zip(ports) {
            *fd = open(AF_INET, SOCK_SEQPACKET | SOCK_NONBLOCK, IPPROTO_SCTP)?;
            if bind(*fd, &sin(LOOPBACK, port)) != 0 {
                return Err("SCTP bind failed");
            }
        }
        let sender = open(AF_INET, SOCK_SEQPACKET | SOCK_NONBLOCK, IPPROTO_SCTP)?;
        let to = |port| sendto(sender, &message, &sin(LOOPBACK, port));
        for _ in 0..1000 {
            if to(ports[0]) != 1000 {
                break;
            }
        }
        if to(ports[0]) != EAGAIN || to(ports[1]) != EAGAIN || revents(sender) & POLLOUT != 0 {
            return Err("messages to one receiver do not take room from another send");
        }
        close(receivers[0]);
        if revents(sender) & POLLOUT == 0 || to(ports[1]) != 1000 {
            return Err("a closed receiver kept messages in the send buffer");
        }
        close(receivers[1]);
        close(sender);
        Ok(())
    })
}
kernel_test_in!(
    "userspace/alt_proto",
    smoke_alt_messages_share_the_send_buffer
);

/// `vsock_connectible_setsockopt` / `_getsockopt`: the buffer size stays within
/// its minimum and maximum, an accepted socket has that of the listener, and
/// the smaller one of the two ends is what a stream holds.
fn smoke_vsock_buffer_size() -> TestResult {
    const SIZE: u64 = 0;
    const MIN_SIZE: u64 = 1;
    const MAX_SIZE: u64 = 2;
    const CONNECT_TIMEOUT: u64 = 8;
    const DEFAULT: u64 = 256 * 1024;
    fn get(fd: u64, name: u64) -> Result<[u64; 2], i64> {
        let mut words = [0u64; 2];
        let mut len = 16u32;
        let (ptr, len_ptr) = (words.as_mut_ptr() as u64, &raw mut len as u64);
        match sys(
            Syscall::SocketGetSockOpt,
            a4(fd, AF_VSOCK, name, ptr, len_ptr),
        ) {
            0 => Ok(words),
            errno => Err(errno),
        }
    }
    let set = |fd, name, value: u64| set_opt(fd, AF_VSOCK, name, &value.to_ne_bytes());
    with_setup(|| {
        let listener = open(AF_VSOCK, SOCK_STREAM | SOCK_NONBLOCK, 0)?;
        if get(listener, SIZE) != Ok([DEFAULT, 0]) || get(listener, MIN_SIZE) != Ok([128, 0]) {
            return Err("wrong default AF_VSOCK buffer size");
        }
        if set(listener, SIZE, 1 << 20) != 0 || get(listener, SIZE) != Ok([DEFAULT, 0]) {
            return Err("the buffer size went over its maximum");
        }
        if set(listener, MAX_SIZE, 1 << 20) != 0
            || set(listener, SIZE, 1 << 20) != 0
            || get(listener, SIZE) != Ok([1 << 20, 0])
        {
            return Err("a larger maximum did not allow a larger buffer");
        }
        if set(listener, SIZE, 1) != 0 || get(listener, SIZE) != Ok([128, 0]) {
            return Err("the buffer size went under its minimum");
        }
        if set_opt(listener, AF_VSOCK, SIZE, &[0; 4]) != EINVAL
            || set(listener, 99, 0) != ENOPROTOOPT
        {
            return Err("a short value or an unknown option was accepted");
        }
        let timeout = |sec: i64, usec: i64| {
            let mut value = [0u8; 16];
            value[..8].copy_from_slice(&sec.to_ne_bytes());
            value[8..].copy_from_slice(&usec.to_ne_bytes());
            set_opt(listener, AF_VSOCK, CONNECT_TIMEOUT, &value)
        };
        if get(listener, CONNECT_TIMEOUT) != Ok([2, 0])
            || timeout(3, 500_000) != 0
            || get(listener, CONNECT_TIMEOUT) != Ok([3, 500_000])
            || timeout(-1, 0) != ERANGE
        {
            return Err("wrong AF_VSOCK connect timeout");
        }
        let datagram = open(AF_VSOCK, SOCK_DGRAM, 0)?;
        if set(datagram, SIZE, 4096) != EOPNOTSUPP {
            return Err("a datagram socket has a buffer size option");
        }
        close(datagram);

        if set(listener, SIZE, 4096) != 0
            || bind(listener, &svm(CID_LOCAL, 25135)) != 0
            || listen(listener) != 0
        {
            return Err("AF_VSOCK bind/listen failed");
        }
        let client = open(AF_VSOCK, SOCK_STREAM | SOCK_NONBLOCK, 0)?;
        if connect(client, &svm(CID_LOCAL, 25135)) != 0 {
            return Err("AF_VSOCK connect failed");
        }
        let server = match accept(listener) {
            fd if fd >= 0 => fd as u64,
            _ => return Err("AF_VSOCK accept failed"),
        };
        let bytes = alloc::vec![0x5au8; 10_000];
        if get(server, SIZE) != Ok([4096, 0]) || fill(client, &bytes) != 4096 {
            return Err("the receiver's buffer size does not limit a stream");
        }
        if revents(client) & POLLOUT != 0
            || set(server, SIZE, 8192) != 0
            || revents(client) & POLLOUT == 0
            || fill(client, &bytes) != 4096
        {
            return Err("a larger buffer did not make room");
        }
        for fd in [client, server, listener] {
            close(fd);
        }
        Ok(())
    })
}
kernel_test_in!("userspace/alt_proto", smoke_vsock_buffer_size);

/// AF_VSOCK `SOCK_SEQPACKET` keeps the boundaries of messages: a receive gets
/// one, and drops what the buffer has no room for (`virtio_transport`'s
/// `VIRTIO_VSOCK_SEQ_EOM`). A message is no larger than the buffer.
fn smoke_vsock_seqpacket_keeps_messages() -> TestResult {
    with_setup(|| {
        let listener = open(AF_VSOCK, SOCK_SEQPACKET | SOCK_NONBLOCK, 0)?;
        let client = open(AF_VSOCK, SOCK_SEQPACKET | SOCK_NONBLOCK, 0)?;
        if bind(listener, &svm(CID_LOCAL, 25137)) != 0
            || listen(listener) != 0
            || connect(client, &svm(CID_LOCAL, 25137)) != 0
        {
            return Err("connecting an AF_VSOCK SOCK_SEQPACKET socket failed");
        }
        let server = match accept(listener) {
            fd if fd >= 0 => fd as u64,
            _ => return Err("AF_VSOCK accept failed"),
        };
        let mut buf = [0u8; 16];
        for message in [&b"first"[..], b"second", b"3"] {
            if send(client, message, 0) != message.len() as i64 {
                return Err("AF_VSOCK SOCK_SEQPACKET send failed");
            }
        }
        if recv(server, &mut buf, MSG_PEEK) != 5 || recv(server, &mut buf, 0) != 5 {
            return Err("a receive does not end with the message");
        }
        if recv(server, &mut buf[..3], 0) != 3 || &buf[..3] != b"sec" {
            return Err("a message that is longer than the buffer was not cut");
        }
        if recv(server, &mut buf, 0) != 1 || buf[0] != b'3' {
            return Err("the rest of a message that was cut was not dropped");
        }
        if recv(server, &mut buf, MSG_DONTWAIT) != EAGAIN {
            return Err("a message is left");
        }
        let large = alloc::vec![0u8; (256 << 10) + 1];
        if send(client, &large, 0) != EMSGSIZE {
            return Err("a message larger than the buffer was not EMSGSIZE");
        }
        // `write` and `writev` are one message too.
        let (ptr, len) = (large.as_ptr() as u64, 100_000u64);
        let iov = [ptr, 60_000, ptr, 40_000];
        let mut received = alloc::vec![0u8; 100_001];
        for sent in [
            sys(Syscall::Write, a2(client, ptr, len)),
            sys(Syscall::Writev, a2(client, iov.as_ptr() as u64, 2)),
        ] {
            if sent != 100_000 || recv(server, &mut received, 0) != 100_000 {
                return Err("a long write to a socket with messages was divided");
            }
        }
        close(server);
        if send(client, b"x", 0x4000) != EPIPE {
            return Err("a send to a peer that closed was not EPIPE");
        }
        close(client);
        close(listener);
        Ok(())
    })
}
kernel_test_in!("userspace/alt_proto", smoke_vsock_seqpacket_keeps_messages);

/// `net.vsock.child_ns_mode` "local": the network namespaces made from this one
/// have AF_VSOCK names of their own.
#[cfg(feature = "container")]
fn smoke_vsock_local_namespace() -> TestResult {
    const CLONE_NEWNET: u64 = 0x4000_0000;
    const O_WRONLY: u64 = 1;
    const MODE: &[u8] = b"/proc/sys/net/vsock/ns_mode\0";
    const CHILD_MODE: &[u8] = b"/proc/sys/net/vsock/child_ns_mode\0";
    fn mode_is(path: &[u8], expected: &[u8]) -> bool {
        let mut buf = [0u8; 16];
        let Some(fd) = call_open(path.as_ptr() as u64, 0).filter(|fd| *fd >= 0) else {
            return false;
        };
        let read = a2(fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64);
        let n = sys(Syscall::Read, read);
        close(fd as u64);
        n == expected.len() as i64 && &buf[..expected.len()] == expected
    }
    fn set_child_mode(mode: &[u8]) -> i64 {
        let Some(fd) = call_open(CHILD_MODE.as_ptr() as u64, O_WRONLY) else {
            return i64::MIN;
        };
        if fd < 0 {
            return fd;
        }
        let write = a2(fd as u64, mode.as_ptr() as u64, mode.len() as u64);
        let n = sys(Syscall::Write, write);
        close(fd as u64);
        n
    }
    with_setup(|| {
        // The mode can be set once, so not in the initial namespace.
        if sys(Syscall::Unshare, a0(CLONE_NEWNET)) != 0 {
            return Err("unshare(CLONE_NEWNET)");
        }
        if !mode_is(MODE, b"global\n") || !mode_is(CHILD_MODE, b"global\n") {
            return Err("a namespace is not \"global\" by default");
        }
        if set_child_mode(b"none\n") != EINVAL || set_child_mode(b"local\n") != 6 {
            return Err("child_ns_mode took a wrong value, or not \"local\"");
        }
        if set_child_mode(b"global\n") != EBUSY || !mode_is(CHILD_MODE, b"local\n") {
            return Err("child_ns_mode was set twice");
        }
        let outer = open(AF_VSOCK, SOCK_STREAM | SOCK_NONBLOCK, 0)?;
        if bind(outer, &svm(CID_LOCAL, 25136)) != 0 || listen(outer) != 0 {
            return Err("AF_VSOCK bind/listen failed");
        }
        if sys(Syscall::Unshare, a0(CLONE_NEWNET)) != 0 {
            return Err("unshare(CLONE_NEWNET) again");
        }
        if !mode_is(MODE, b"local\n") || set_child_mode(b"global\n") != EPERM {
            return Err("the new namespace is not \"local\", or makes \"global\" ones");
        }
        let client = open(AF_VSOCK, SOCK_STREAM | SOCK_NONBLOCK, 0)?;
        if connect(client, &svm(CID_LOCAL, 25136)) != ECONNREFUSED {
            return Err("a \"local\" namespace reached a listener outside");
        }
        let inner = open(AF_VSOCK, SOCK_STREAM | SOCK_NONBLOCK, 0)?;
        if bind(inner, &svm(CID_LOCAL, 25136)) != 0
            || listen(inner) != 0
            || connect(client, &svm(CID_LOCAL, 25136)) != 0
            || accept(outer) != EAGAIN
            || accept(inner) < 0
        {
            return Err("AF_VSOCK does not work within a \"local\" namespace");
        }
        for fd in [outer, client, inner] {
            close(fd);
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!("userspace/alt_proto", smoke_vsock_local_namespace);

/// `__vsock_bind_connectible` / `inet_bind`: a port below 1024 needs
/// CAP_NET_BIND_SERVICE, for AF_VSOCK and for the IPv6 sockets of the inet
/// protocols too.
fn smoke_alt_reserved_ports_need_the_capability() -> TestResult {
    const CAP_NET_BIND_SERVICE: u64 = 1 << 10;
    /// `struct sockaddr_in6` for `::1`.
    fn sin6(port: u16) -> [u8; 28] {
        let mut b = [0u8; 28];
        b[0..2].copy_from_slice(&(AF_INET6 as u16).to_ne_bytes());
        b[2..4].copy_from_slice(&port.to_be_bytes());
        b[23] = 1;
        b
    }
    with_setup(|| {
        for (caps, reserved) in [(u64::MAX, 0), (!CAP_NET_BIND_SERVICE, EACCES)] {
            crate::handlers::__test_set_caps(FAKE_TASK, caps, caps);
            for (port, expected) in [(1000u16, reserved), (25141, 0)] {
                for kind in [SOCK_STREAM, SOCK_DGRAM] {
                    let fd = open(AF_VSOCK, kind, 0)?;
                    let bound = bind(fd, &svm(CID_LOCAL, u32::from(port)));
                    close(fd);
                    if bound != expected {
                        return Err("wrong result for an AF_VSOCK bind and its capability");
                    }
                }
                let fd = open(AF_INET6, SOCK_STREAM, IPPROTO_MPTCP)?;
                let bound = bind(fd, &sin6(port));
                close(fd);
                if bound != expected {
                    return Err("wrong result for an IPv6 MPTCP bind and its capability");
                }
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "userspace/alt_proto",
    smoke_alt_reserved_ports_need_the_capability
);

/// The names of SCTP, DCCP and MPTCP endpoints are those of a network
/// namespace, and a connect reaches its local addresses only. AF_VSOCK has
/// one set of names.
#[cfg(feature = "container")]
fn smoke_alt_names_are_per_network_namespace() -> TestResult {
    const CLONE_NEWNET: u64 = 0x4000_0000;
    /// TEST-NET-3 (RFC 5737): assigned to no interface.
    const NONLOCAL: u32 = 0xCB00_7109;
    const PROTOCOLS: [(u64, u64, u16); 3] = [
        (SOCK_STREAM, IPPROTO_MPTCP, 25151),
        (SOCK_SEQPACKET, IPPROTO_SCTP, 25152),
        (SOCK_DGRAM, IPPROTO_DCCP, 25153),
    ];
    with_setup(|| {
        for (kind, protocol, port) in PROTOCOLS {
            let outer = open(AF_INET, kind, protocol)?;
            if bind(outer, &sin(0, port)) != 0 || listen(outer) != 0 {
                return Err("bind/listen in the first namespace failed");
            }
        }
        let vsock = open(AF_VSOCK, SOCK_STREAM, 0)?;
        if bind(vsock, &svm(CID_LOCAL, 25154)) != 0 || listen(vsock) != 0 {
            return Err("AF_VSOCK bind/listen failed");
        }
        if sys(Syscall::Unshare, a0(CLONE_NEWNET)) != 0 {
            return Err("unshare(CLONE_NEWNET)");
        }
        for (kind, protocol, port) in PROTOCOLS {
            let client = open(AF_INET, kind, protocol)?;
            if connect(client, &sin(LOOPBACK, port)) != ECONNREFUSED {
                return Err("a listener of another network namespace was reached");
            }
            let inner = open(AF_INET, kind, protocol)?;
            if bind(inner, &sin(0, port)) != 0 || listen(inner) != 0 {
                return Err("a port is taken by a socket of another network namespace");
            }
            if connect(client, &sin(NONLOCAL, port)) != ENETUNREACH {
                return Err("a connect to an address that is not local reached a listener");
            }
            if connect(client, &sin(LOOPBACK, port)) != 0 || accept(inner) < 0 {
                return Err("connecting within a network namespace failed");
            }
        }
        let client = open(AF_VSOCK, SOCK_STREAM, 0)?;
        if connect(client, &svm(CID_HOST, 25154)) != 0 {
            return Err("AF_VSOCK names must not depend on the network namespace");
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "userspace/alt_proto",
    smoke_alt_names_are_per_network_namespace
);
