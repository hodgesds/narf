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
