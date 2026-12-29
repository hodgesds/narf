// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `sockets` test group (mechanically split from the original flat `tests` module).

#![allow(unused_imports)]
use super::*;

// ─────────────────────────────────────────────────────────────────────────────
// poll / select / pselect6 / epoll smoke tests
// ─────────────────────────────────────────────────────────────────────────────
//
// Test fixture: `ReadyFile` — a `FileOps` whose readiness mask is
// controlled by an `AtomicU32`. Tests install it as an fd, then call
// poll/epoll and verify the returned masks.

/// Connected Unix SEQPACKET pairs preserve one record per send.
fn smoke_unix_seqpacket_socketpair_preserves_records() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    setup_poll_test();
    let mut sv = [0i32; 2];
    let pair = call(
        Syscall::SocketPair,
        SyscallArgs {
            arg0: crate::socket::AF_UNIX as u64,
            arg1: crate::socket::SOCK_SEQPACKET as u64,
            arg3: sv.as_mut_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    if pair.value != 0 {
        return TestResult::Fail("SOCK_SEQPACKET socketpair failed");
    }
    for payload in [&b"first"[..], &b"second"[..]] {
        let sent = call(
            Syscall::SocketSend,
            SyscallArgs {
                arg0: sv[0] as u64,
                arg1: payload.as_ptr() as u64,
                arg2: payload.len() as u64,
                ..SyscallArgs::default()
            },
        );
        if sent.value != payload.len() as u64 {
            return TestResult::Fail("SEQPACKET send failed");
        }
    }
    let mut out = [0u8; 16];
    let first = call(
        Syscall::SocketRecv,
        SyscallArgs {
            arg0: sv[1] as u64,
            arg1: out.as_mut_ptr() as u64,
            arg2: out.len() as u64,
            ..SyscallArgs::default()
        },
    );
    if first.value != 5 || &out[..5] != b"first" {
        return TestResult::Fail("first SEQPACKET record was coalesced");
    }
    out.fill(0);
    let second = call(
        Syscall::SocketRecv,
        SyscallArgs {
            arg0: sv[1] as u64,
            arg1: out.as_mut_ptr() as u64,
            arg2: out.len() as u64,
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();
    if second.value != 6 || &out[..6] != b"second" {
        return TestResult::Fail("second SEQPACKET record was not preserved");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace",
    smoke_unix_seqpacket_socketpair_preserves_records
);

// ── AF_INET socket smokes ────────────────────────────────────────────
//
// Exercise the `SocketFile::dispatch_op` surface directly — that's the
// boundary every POSIX syscall lands on, and it doesn't require a
// full syscall-table fixture per test. The smokes cover:
// - SOCK_STREAM bind / listen / connect (loopback path)
// - SOCK_DGRAM bind / connect / sendto / recvfrom
// - SOCK_RAW (IPPROTO_ICMP) — local-loop ICMP echo path
// - Socket options: SO_REUSEADDR, SO_BROADCAST, TCP_NODELAY,
//   TCP_CONGESTION, SO_BINDTODEVICE, SO_TYPE/DOMAIN/PROTOCOL
// - Sockaddr validation: invalid family rejected
// - O_NONBLOCK: recv on empty socket returns EAGAIN
// - SO_ERROR consumes-and-clears pending_error
// - getsockname / getpeername return the bound/peer addrs
// - 16-socket concurrent fan-out

/// AF_INET SOCK_STREAM loopback: socket → bind → listen → connect
/// pairs the listener and connecter via the in-process registry.
fn smoke_socket_inet_tcp_bind_listen_connect() -> TestResult {
    let server = crate::socket::SocketFile::new(crate::socket::AF_INET, crate::socket::SOCK_STREAM);
    // Bind to 127.0.0.1:1234.
    let addr = build_sockaddr_in(0x7F00_0001, 1234);
    if !matches!(
        server.dispatch_op(crate::socket::SocketOp::Bind { addr: addr.clone() }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("bind failed");
    }
    if !matches!(
        server.dispatch_op(crate::socket::SocketOp::Listen { backlog: 8 }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("listen failed");
    }
    let client = crate::socket::SocketFile::new(crate::socket::AF_INET, crate::socket::SOCK_STREAM);
    if !matches!(
        client.dispatch_op(crate::socket::SocketOp::Connect { addr }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        server.unregister();
        return TestResult::Fail("connect failed");
    }
    // Accept the pending connection.
    match server.dispatch_op(crate::socket::SocketOp::Accept) {
        crate::socket::SocketOpResult::Accepted { .. } => {
            server.unregister();
            TestResult::Pass
        }
        _ => {
            server.unregister();
            TestResult::Fail("accept did not return Accepted")
        }
    }
}
kernel_test_in!("userspace", smoke_socket_inet_tcp_bind_listen_connect);

/// AF_INET SOCK_STREAM loopback: full send/recv round-trip after
/// a paired connect+accept.
fn smoke_socket_inet_tcp_send_recv_loopback() -> TestResult {
    let server = crate::socket::SocketFile::new(crate::socket::AF_INET, crate::socket::SOCK_STREAM);
    let addr = build_sockaddr_in(0x7F00_0001, 1235);
    let _ = server.dispatch_op(crate::socket::SocketOp::Bind { addr: addr.clone() });
    let _ = server.dispatch_op(crate::socket::SocketOp::Listen { backlog: 1 });
    let client = crate::socket::SocketFile::new(crate::socket::AF_INET, crate::socket::SOCK_STREAM);
    let _ = client.dispatch_op(crate::socket::SocketOp::Connect { addr });
    let accepted = match server.dispatch_op(crate::socket::SocketOp::Accept) {
        crate::socket::SocketOpResult::Accepted { socket, .. } => socket,
        _ => {
            server.unregister();
            return TestResult::Fail("no accept");
        }
    };
    // Client → server.
    let payload = b"hello narf";
    let r = client.dispatch_op(crate::socket::SocketOp::Send {
        buf: payload,
        flags: 0,
        addr: None,
    });
    if !matches!(r, crate::socket::SocketOpResult::Ok(n) if n == payload.len() as u64) {
        server.unregister();
        return TestResult::Fail("client send mismatch");
    }
    let mut recv_buf = [0u8; 16];
    let r = accepted.dispatch_op(crate::socket::SocketOp::Recv {
        buf: &mut recv_buf,
        flags: 0,
    });
    server.unregister();
    match r {
        crate::socket::SocketOpResult::Received { n, .. } => {
            if &recv_buf[..n] != payload {
                TestResult::Fail("recv payload mismatch")
            } else {
                TestResult::Pass
            }
        }
        _ => TestResult::Fail("recv did not return Received"),
    }
}
kernel_test_in!("userspace", smoke_socket_inet_tcp_send_recv_loopback);

/// shutdown(SHUT_WR) closes the tx half on a loopback connection.
fn smoke_socket_inet_tcp_shutdown_wr() -> TestResult {
    let server = crate::socket::SocketFile::new(crate::socket::AF_INET, crate::socket::SOCK_STREAM);
    let addr = build_sockaddr_in(0x7F00_0001, 1236);
    let _ = server.dispatch_op(crate::socket::SocketOp::Bind { addr: addr.clone() });
    let _ = server.dispatch_op(crate::socket::SocketOp::Listen { backlog: 1 });
    let client = crate::socket::SocketFile::new(crate::socket::AF_INET, crate::socket::SOCK_STREAM);
    let _ = client.dispatch_op(crate::socket::SocketOp::Connect { addr });
    let _ = server.dispatch_op(crate::socket::SocketOp::Accept);
    let r = client.dispatch_op(crate::socket::SocketOp::Shutdown {
        how: crate::socket::SHUT_WR,
    });
    server.unregister();
    if matches!(r, crate::socket::SocketOpResult::Ok(_)) {
        TestResult::Pass
    } else {
        TestResult::Fail("shutdown(SHUT_WR) failed")
    }
}
kernel_test_in!("userspace", smoke_socket_inet_tcp_shutdown_wr);

/// AF_INET SOCK_DGRAM: bind, sendto self, recvfrom returns payload.
fn smoke_socket_inet_udp_send_recv_self() -> TestResult {
    let sock = crate::socket::SocketFile::new(crate::socket::AF_INET, crate::socket::SOCK_DGRAM);
    let addr = build_sockaddr_in(0x7F00_0001, 5000);
    if !matches!(
        sock.dispatch_op(crate::socket::SocketOp::Bind { addr: addr.clone() }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("udp bind failed");
    }
    let payload = b"udp-ping";
    let _ = sock.dispatch_op(crate::socket::SocketOp::Send {
        buf: payload,
        flags: 0,
        addr: Some(addr),
    });
    let mut buf = [0u8; 32];
    let r = sock.dispatch_op(crate::socket::SocketOp::Recv {
        buf: &mut buf,
        flags: 0,
    });
    sock.unregister();
    match r {
        crate::socket::SocketOpResult::Received { n, peer } => {
            if &buf[..n] != payload {
                return TestResult::Fail("udp payload mismatch");
            }
            if peer.is_none() {
                return TestResult::Fail("udp recv did not return peer");
            }
            TestResult::Pass
        }
        _ => TestResult::Fail("udp recv did not return Received"),
    }
}
kernel_test_in!("userspace", smoke_socket_inet_udp_send_recv_self);

/// SO_BROADCAST: without it, sendto to 255.255.255.255 fails;
/// with it, the send succeeds (queue drop is OK).
fn smoke_socket_inet_udp_so_broadcast_gate() -> TestResult {
    let sock = crate::socket::SocketFile::new(crate::socket::AF_INET, crate::socket::SOCK_DGRAM);
    let addr = build_sockaddr_in(0x7F00_0001, 5001);
    let _ = sock.dispatch_op(crate::socket::SocketOp::Bind { addr });
    let bcast = build_sockaddr_in(0xFFFF_FFFF, 5002);
    let payload = b"bcast";
    // Without SO_BROADCAST: must fail.
    let r = sock.dispatch_op(crate::socket::SocketOp::Send {
        buf: payload,
        flags: 0,
        addr: Some(bcast.clone()),
    });
    if matches!(r, crate::socket::SocketOpResult::Ok(_)) {
        sock.unregister();
        return TestResult::Fail("broadcast send w/o SO_BROADCAST should fail");
    }
    // Set SO_BROADCAST = 1.
    let one = 1u32.to_ne_bytes();
    let _ = sock.dispatch_op(crate::socket::SocketOp::SetSockOpt {
        level: crate::socket::SOL_SOCKET,
        name: crate::socket::SO_BROADCAST,
        value: &one,
    });
    let r2 = sock.dispatch_op(crate::socket::SocketOp::Send {
        buf: payload,
        flags: 0,
        addr: Some(bcast),
    });
    sock.unregister();
    if matches!(r2, crate::socket::SocketOpResult::Ok(_)) {
        TestResult::Pass
    } else {
        TestResult::Fail("broadcast send w/ SO_BROADCAST should succeed")
    }
}
kernel_test_in!("userspace", smoke_socket_inet_udp_so_broadcast_gate);

/// UDP connect()'d mode filters packets from a different peer.
fn smoke_socket_inet_udp_connected_filter() -> TestResult {
    // Sock A binds to port 6001, will recv only from 127.0.0.1:6002.
    let a = crate::socket::SocketFile::new(crate::socket::AF_INET, crate::socket::SOCK_DGRAM);
    let _ = a.dispatch_op(crate::socket::SocketOp::Bind {
        addr: build_sockaddr_in(0x7F00_0001, 6001),
    });
    let peer_b = build_sockaddr_in(0x7F00_0001, 6002);
    let _ = a.dispatch_op(crate::socket::SocketOp::Connect {
        addr: peer_b.clone(),
    });
    // Sock C (different sender) shoots a packet at A.
    let c = crate::socket::SocketFile::new(crate::socket::AF_INET, crate::socket::SOCK_DGRAM);
    let _ = c.dispatch_op(crate::socket::SocketOp::Bind {
        addr: build_sockaddr_in(0x7F00_0001, 6003),
    });
    let _ = c.dispatch_op(crate::socket::SocketOp::Send {
        buf: b"stranger",
        flags: 0,
        addr: Some(build_sockaddr_in(0x7F00_0001, 6001)),
    });
    let mut buf = [0u8; 16];
    let r = a.dispatch_op(crate::socket::SocketOp::Recv {
        buf: &mut buf,
        flags: 0,
    });
    a.unregister();
    c.unregister();
    // Connected mode filter drops the unmatched packet → WouldBlock.
    match r {
        crate::socket::SocketOpResult::Err(crate::socket::SockError::WouldBlock) => {
            TestResult::Pass
        }
        _ => TestResult::Fail("connected udp did not filter wrong peer"),
    }
}
kernel_test_in!("userspace", smoke_socket_inet_udp_connected_filter);

/// MSG_PEEK on an AF_UNIX stream must not consume the bytes inspected.
fn smoke_socket_unix_stream_msg_peek_preserves_data() -> TestResult {
    let (sender, receiver) = crate::socket::SocketFile::unix_stream_pair();
    let payload = b"dbus-header";
    if !matches!(
        sender.dispatch_op(crate::socket::SocketOp::Send {
            buf: payload,
            flags: 0,
            addr: None,
        }),
        crate::socket::SocketOpResult::Ok(n) if n == payload.len() as u64
    ) {
        return TestResult::Fail("AF_UNIX stream setup send failed");
    }

    let mut peeked = [0u8; 4];
    if !matches!(
        receiver.dispatch_op(crate::socket::SocketOp::Recv {
            buf: &mut peeked,
            flags: crate::socket::MSG_PEEK,
        }),
        crate::socket::SocketOpResult::Received { n: 4, .. }
    ) || &peeked != b"dbus"
    {
        return TestResult::Fail("MSG_PEEK returned the wrong prefix");
    }

    let mut received = [0u8; 11];
    match receiver.dispatch_op(crate::socket::SocketOp::Recv {
        buf: &mut received,
        flags: 0,
    }) {
        crate::socket::SocketOpResult::Received { n, .. }
            if n == payload.len() && &received[..n] == payload =>
        {
            TestResult::Pass
        }
        _ => TestResult::Fail("MSG_PEEK consumed AF_UNIX stream bytes"),
    }
}
kernel_test_in!(
    "userspace",
    smoke_socket_unix_stream_msg_peek_preserves_data
);

/// Linux raw_local_deliver fans out the local request and kernel Echo Reply,
/// including their IPv4 headers and the caller-selected echo identifier.
fn smoke_socket_inet_raw_icmp_loopback() -> TestResult {
    use crate::socket::{
        SocketFile, SocketOp, SocketOpResult, AF_INET, IPPROTO_ICMP, MSG_PEEK, SOCK_RAW,
    };
    use narf_net::pkt::{ip_checksum, parse_ipv4, ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST};

    narf_net::iface::register_loopback_iface();
    let sender = SocketFile::with_protocol(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    let listener = SocketFile::with_protocol(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    let mut request = *b"\x08\0\0\0\xa1\xb2\0\x07ping";
    let sum = ip_checksum(&request);
    request[2..4].copy_from_slice(&sum.to_be_bytes());
    let dest = build_sockaddr_in(0x7f00_0001, 0);
    if !matches!(sender.dispatch_op(SocketOp::Send { buf: &request, flags: 0, addr: Some(dest) }),
        SocketOpResult::Ok(n) if n == request.len() as u64)
    {
        return TestResult::Fail("raw ICMP loopback send failed");
    }
    for socket in [sender, listener] {
        let mut buf = [0; 64];
        if !matches!(
            socket.dispatch_op(SocketOp::Recv {
                buf: &mut buf[..1],
                flags: MSG_PEEK
            }),
            SocketOpResult::ReceivedTruncated {
                copied: 1,
                full_len: 32,
                ..
            }
        ) {
            return TestResult::Fail("raw ICMP peek did not report the IPv4 datagram length");
        }
        for expected in [ICMP_ECHO_REQUEST, ICMP_ECHO_REPLY] {
            let SocketOpResult::Received {
                n,
                peer: Some(peer),
            } = socket.dispatch_op(SocketOp::Recv {
                buf: &mut buf,
                flags: 0,
            })
            else {
                return TestResult::Fail("raw ICMP listener missed request or reply");
            };
            let Some((ip, icmp)) = parse_ipv4(&buf[..n]) else {
                return TestResult::Fail("raw receive omitted IPv4 header");
            };
            if ip.src_ip != [127, 0, 0, 1]
                || ip.dst_ip != ip.src_ip
                || ip.protocol != 1
                || crate::socket::parse_sockaddr_in(&peer) != Some((0x7f00_0001, 0))
                || ip_checksum(&buf[..20]) != 0
                || icmp.len() != request.len()
                || icmp[0] != expected
                || icmp[4..] != request[4..]
                || ip_checksum(icmp) != 0
            {
                return TestResult::Fail("raw ICMP header, echo identifier or checksum mismatch");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("userspace/raw-icmp", smoke_socket_inet_raw_icmp_loopback);

/// mtr supplies the entire UDP segment and sets the hop limit on its raw
/// socket. A normal UDP listener also receives just the application payload.
fn smoke_socket_inet_raw_udp_probe() -> TestResult {
    use crate::socket::{
        SocketFile, SocketOp, SocketOpResult, AF_INET, IPPROTO_ICMP, IPPROTO_IP, IPPROTO_UDP,
        IP_TTL, SOCK_RAW,
    };
    use narf_filesystem::FileOps;
    use narf_net::{pkt, pkt_tcp, udp_sock};

    const LOCAL: [u8; 4] = [127, 0, 0, 1];
    let raw = SocketFile::with_protocol(AF_INET, SOCK_RAW, IPPROTO_UDP);
    let icmp = SocketFile::with_protocol(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    narf_net::iface::register_loopback_iface();
    if !matches!(
        raw.dispatch_op(SocketOp::SetSockOpt {
            level: IPPROTO_IP,
            name: IP_TTL,
            value: &1u32.to_ne_bytes(),
        }),
        SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("raw UDP set TTL");
    }
    let Ok(listener) =
        udp_sock::udp_bind(udp_sock::SocketAddrV4::new(LOCAL, 0), Default::default())
    else {
        return TestResult::Fail("UDP listener bind");
    };
    let mut probe = *b"\x00\x12\x00\x00\x00\x0c\x00\x00test";
    probe[2..4].copy_from_slice(&listener.local.port.to_be_bytes());
    let checksum = pkt_tcp::ipv4_pseudo_checksum_proto(LOCAL, LOCAL, pkt::IP_PROTO_UDP, &probe);
    probe[6..8].copy_from_slice(&checksum.to_be_bytes());
    let sent = raw.dispatch_op(SocketOp::Send {
        buf: &probe,
        flags: 0,
        addr: Some(build_sockaddr_in(u32::from_be_bytes(LOCAL), 0)),
    });
    let mut body = [0; 16];
    let delivered = udp_sock::udp_recv(&listener, &mut body);
    udp_sock::udp_close(&listener);
    if !matches!(sent, SocketOpResult::Ok(12))
        || !matches!(delivered, Ok((4, peer)) if peer.port == 18 && peer.ip == LOCAL)
        || &body[..4] != b"test"
    {
        return TestResult::Fail("raw UDP probe missed UDP port or changed its header");
    }
    let mut datagram = [0; 32];
    if !matches!(
        raw.dispatch_op(SocketOp::Recv {
            buf: &mut datagram,
            flags: 0
        }),
        SocketOpResult::Received { n: 32, .. }
    ) || datagram[8] != 1
        || datagram[9] != pkt::IP_PROTO_UDP
        || pkt::ip_checksum(&datagram[..20]) != 0
        || datagram[20..] != probe
        || icmp.poll_readiness() & narf_filesystem::POLL_IN != 0
    {
        return TestResult::Fail("raw UDP IPv4 header, transport bytes or protocol demux");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/raw-udp", smoke_socket_inet_raw_udp_probe);

/// SOL_RAW blocks the outgoing request; a locked classic filter reads the
/// Ethernet type relative to the MAC header, then trims the IP Echo Reply.
fn smoke_socket_inet_raw_icmp_input_filters() -> TestResult {
    use crate::socket::{
        SocketFile, SocketOp, SocketOpResult, AF_INET, IPPROTO_ICMP, SOCK_RAW, SOL_SOCKET,
        SO_ATTACH_FILTER,
    };
    let _kernel_ptrs = crate::handlers::kernel_buffers_guard();
    narf_net::iface::register_loopback_iface();
    let sock = SocketFile::with_protocol(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    const SOL_RAW: u32 = 255;
    const ICMP_FILTER: u32 = 1;
    const SO_LOCK_FILTER: u32 = 44;
    let set = |level, name, value: &[u8]| {
        matches!(
            sock.dispatch_op(SocketOp::SetSockOpt { level, name, value }),
            SocketOpResult::Ok(_)
        )
    };
    if !set(SOL_RAW, ICMP_FILTER, &(1u32 << 8).to_ne_bytes()) {
        return TestResult::Fail("raw ICMP type filter attach");
    }
    let mut insns = [0u8; 32];
    for (insn, (code, jf, k)) in insns.chunks_exact_mut(8).zip([
        (0x28u16, 0, (narf_net::cbpf::SKF_LL_OFF + 12) as u32),
        (0x15, 1, u32::from(narf_net::pkt::ETHERTYPE_IPV4)),
        (0x06, 0, 24),
        (0x06, 0, 0),
    ]) {
        insn[..2].copy_from_slice(&code.to_ne_bytes());
        insn[3] = jf;
        insn[4..8].copy_from_slice(&k.to_ne_bytes());
    }
    let mut program = [0u8; 16];
    program[..2].copy_from_slice(&4u16.to_ne_bytes());
    program[8..].copy_from_slice(&(insns.as_ptr() as u64).to_ne_bytes());
    if !set(SOL_SOCKET, SO_ATTACH_FILTER, &program)
        || !set(SOL_SOCKET, SO_LOCK_FILTER, &1u32.to_ne_bytes())
    {
        return TestResult::Fail("raw classic filter attach/lock");
    }
    let mut request = [8, 0, 0, 0, 0x77, 0x55, 0, 1];
    let checksum = narf_net::pkt::ip_checksum(&request);
    request[2..4].copy_from_slice(&checksum.to_be_bytes());
    if !matches!(
        sock.dispatch_op(SocketOp::Send {
            buf: &request,
            flags: 0,
            addr: Some(build_sockaddr_in(0x7f00_0001, 0))
        }),
        SocketOpResult::Ok(8)
    ) {
        return TestResult::Fail("filtered raw socket send failed");
    }
    let mut buf = [0; 32];
    if !matches!(
        sock.dispatch_op(SocketOp::Recv {
            buf: &mut buf,
            flags: 0
        }),
        SocketOpResult::Received { n: 24, .. }
    ) || buf[20] != 0
    {
        return TestResult::Fail("type filter or classic snap length mismatch");
    }
    if !matches!(
        sock.dispatch_op(SocketOp::Recv {
            buf: &mut buf,
            flags: 0
        }),
        SocketOpResult::Err(crate::socket::SockError::WouldBlock)
    ) {
        return TestResult::Fail("blocked raw request reached receiver");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/raw-icmp",
    smoke_socket_inet_raw_icmp_input_filters
);

// ── AF_INET ICMP echo sockets ──────────────────────────────────────────────

static ICMP_TX_CAPTURE: narf_lib::sync::IrqSafeSpinLock<alloc::vec::Vec<alloc::vec::Vec<u8>>> =
    narf_lib::sync::IrqSafeSpinLock::new(alloc::vec::Vec::new());

fn icmp_capture_send(frame: &[u8], _meta: narf_net::TxMeta) -> Result<(), ()> {
    ICMP_TX_CAPTURE.lock().push(frame.to_vec());
    Ok(())
}

/// A remote send reaches Ethernet and remains unreadable until RX. On a raw
/// socket IP_HDRINCL retains options, and recvfrom sees the real peer header.
fn smoke_socket_inet_raw_icmp_hdrincl_and_peer_rx() -> TestResult {
    use crate::socket::{SocketFile, SocketOp, SocketOpResult, AF_INET, IPPROTO_ICMP, SOCK_RAW};
    use narf_filesystem::FileOps;
    use narf_net::pkt::{ip_checksum, ETH_HDR_LEN, IP_PROTO_ICMP};

    const IP_HDRINCL: u32 = 3;
    const DEV: &str = "raw-icmp-test";
    const LOCAL: [u8; 4] = [192, 0, 2, 130];
    const PEER: [u8; 4] = [192, 0, 2, 129];
    const MAC: [u8; 6] = [2, 0, 0, 0, 0, 130];
    const PEER_MAC: [u8; 6] = [2, 0, 0, 0, 0, 131];
    narf_net::iface::register(DEV, MAC, icmp_capture_send);
    narf_net::iface::set_link_state(DEV, true);
    narf_net::iface::add_addr(DEV, LOCAL, 30);
    narf_net::arp_cache::insert(DEV, PEER, PEER_MAC);
    ICMP_TX_CAPTURE.lock().clear();

    let sock = SocketFile::with_protocol(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if !matches!(
        sock.dispatch_op(SocketOp::SetSockOpt {
            level: 0,
            name: IP_HDRINCL,
            value: &1u32.to_ne_bytes(),
        }),
        SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("could not enable IP_HDRINCL");
    }
    let mut datagram = [0u8; 32];
    datagram[0] = 0x46;
    datagram[4..6].copy_from_slice(&0x9876u16.to_be_bytes());
    datagram[8] = 38;
    datagram[9] = IP_PROTO_ICMP;
    datagram[16..20].copy_from_slice(&PEER);
    datagram[20..24].copy_from_slice(&[1, 1, 0, 0]);
    datagram[24..32].copy_from_slice(&[8, 0, 0, 0, 0x12, 0x35, 0, 9]);
    let checksum = ip_checksum(&datagram[24..]);
    datagram[26..28].copy_from_slice(&checksum.to_be_bytes());
    if !matches!(
        sock.dispatch_op(SocketOp::Send {
            buf: &datagram,
            flags: 0,
            addr: Some(build_sockaddr_in(u32::from_be_bytes(PEER), 0))
        }),
        SocketOpResult::Ok(32)
    ) {
        return TestResult::Fail("raw IP_HDRINCL send failed");
    }
    let Some(mut wire) = ICMP_TX_CAPTURE.lock().pop() else {
        return TestResult::Fail("raw send skipped the network device");
    };
    datagram[2..4].copy_from_slice(&32u16.to_be_bytes());
    datagram[12..16].copy_from_slice(&LOCAL);
    let sum = ip_checksum(&datagram[..24]);
    datagram[10..12].copy_from_slice(&sum.to_be_bytes());
    if wire.get(..6) != Some(&PEER_MAC)
        || wire.get(ETH_HDR_LEN..) != Some(&datagram)
        || sock.poll_readiness() & narf_filesystem::POLL_IN != 0
    {
        return TestResult::Fail("raw send changed the supplied packet or looped it back");
    }
    // `raw_send_hdrinc` does not look at the version.
    let mut other = datagram;
    other[0] = 0x56;
    let sent = sock.dispatch_op(SocketOp::Send {
        buf: &other,
        flags: 0,
        addr: Some(build_sockaddr_in(u32::from_be_bytes(PEER), 0)),
    });
    let first = ICMP_TX_CAPTURE
        .lock()
        .pop()
        .and_then(|wire| wire.get(ETH_HDR_LEN).copied());
    if !matches!(sent, SocketOpResult::Ok(32)) || first != Some(0x56) {
        return TestResult::Fail("a header of another version was not sent as it is");
    }

    wire[..6].copy_from_slice(&MAC);
    wire[6..12].copy_from_slice(&PEER_MAC);
    datagram[12..16].copy_from_slice(&PEER);
    datagram[16..20].copy_from_slice(&LOCAL);
    datagram[24] = 0;
    datagram[26..28].fill(0);
    let sum = ip_checksum(&datagram[24..]);
    datagram[26..28].copy_from_slice(&sum.to_be_bytes());
    wire[ETH_HDR_LEN..].copy_from_slice(&datagram);
    narf_net::tcp_stack::rx_handler(DEV, &mut wire);
    narf_net::iface::del_addr(DEV, LOCAL, 30);
    narf_net::iface::unregister(DEV);
    let mut received = [0; 32];
    match sock.dispatch_op(SocketOp::Recv {
        buf: &mut received,
        flags: 0,
    }) {
        SocketOpResult::Received {
            n: 32,
            peer: Some(peer),
        } if received == datagram
            && crate::socket::parse_sockaddr_in(&peer) == Some((u32::from_be_bytes(PEER), 0)) =>
        {
            TestResult::Pass
        }
        _ => TestResult::Fail("raw receive lost the peer, IP options or ICMP payload"),
    }
}
kernel_test_in!(
    "userspace/raw-icmp",
    smoke_socket_inet_raw_icmp_hdrincl_and_peer_rx
);

/// The unprivileged ping socket must take the real ICMP path, rather than the
/// UDP dispatcher that happens to share `SOCK_DGRAM`.
fn smoke_socket_inet_dgram_icmp_reaches_wire_and_receives_echo() -> TestResult {
    use narf_filesystem::FileOps;

    const IFACE: &str = "icmp-ping-test0";
    const LOCAL: [u8; 4] = [10, 77, 0, 2];
    const PEER: [u8; 4] = [10, 77, 0, 9];
    const SEQUENCE: u16 = 0x1234;
    const PAYLOAD: &[u8] = b"narf-ping";

    narf_net::iface::register(IFACE, [0x02, 0, 0, 0, 0, 0x77], icmp_capture_send);
    narf_net::iface::set_default_ipv4(LOCAL, LOCAL);
    narf_net::iface::add_addr(IFACE, LOCAL, 24);
    narf_net::arp_cache::insert(IFACE, PEER, [0x02, 0, 0, 0, 0, 0x79]);
    ICMP_TX_CAPTURE.lock().clear();

    let sock = crate::socket::SocketFile::with_protocol(
        crate::socket::AF_INET,
        crate::socket::SOCK_DGRAM,
        crate::socket::IPPROTO_ICMP,
    );
    let bound = sock.dispatch_op(crate::socket::SocketOp::Bind {
        addr: build_sockaddr_in(0, 0),
    });
    if !matches!(bound, crate::socket::SocketOpResult::Ok(_)) {
        return TestResult::Fail("ICMP echo socket was not bound");
    }
    let local = match sock.local_addr() {
        Some(local) => local,
        None => return TestResult::Fail("ICMP echo socket has no local address"),
    };
    let identifier = match crate::socket::parse_sockaddr_in(&local) {
        Some((_addr, id)) if id != 0 => id,
        _ => return TestResult::Fail("ICMP echo socket did not allocate an identifier"),
    };

    let mut request = alloc::vec![narf_net::pkt::ICMP_ECHO_REQUEST, 0, 0, 0, 0, 0];
    request.extend_from_slice(&SEQUENCE.to_be_bytes());
    request.extend_from_slice(PAYLOAD);
    let sent = sock.dispatch_op(crate::socket::SocketOp::Send {
        buf: &request,
        flags: 0,
        addr: Some(build_sockaddr_in(u32::from_be_bytes(PEER), 0)),
    });
    if !matches!(sent, crate::socket::SocketOpResult::Ok(n) if n == request.len() as u64) {
        return TestResult::Fail("ICMP echo request did not reach the net socket");
    }
    let frames = ICMP_TX_CAPTURE.lock().clone();
    let Some(frame) = frames.first() else {
        return TestResult::Fail("ICMP echo request emitted no Ethernet frame");
    };
    if frame.len() < 14 + 20 + 8 || frame[14 + 9] != narf_net::pkt::IP_PROTO_ICMP {
        return TestResult::Fail("ping socket emitted a non-ICMP frame");
    }
    if u16::from_be_bytes([frame[14 + 20 + 4], frame[14 + 20 + 5]]) != identifier {
        return TestResult::Fail("kernel did not stamp the echo-socket identifier");
    }

    // Model the reply at the network RX boundary, as a virtio-net receive
    // would. This exercises net's ICMP demux and SocketFile's datagram bridge.
    let mut reply = alloc::vec![narf_net::pkt::ICMP_ECHO_REPLY, 0, 0, 0];
    reply.extend_from_slice(&identifier.to_be_bytes());
    reply.extend_from_slice(&SEQUENCE.to_be_bytes());
    reply.extend_from_slice(PAYLOAD);
    let checksum = narf_net::pkt::ip_checksum(&reply);
    reply[2..4].copy_from_slice(&checksum.to_be_bytes());
    narf_net::icmp_sock::on_icmp_rx(PEER, LOCAL, &reply);

    if sock.poll_readiness() & narf_filesystem::POLL_IN == 0 {
        return TestResult::Fail("ICMP echo reply did not publish POLL_IN");
    }
    let mut received = [0u8; 64];
    match sock.dispatch_op(crate::socket::SocketOp::Recv {
        buf: &mut received,
        flags: 0,
    }) {
        crate::socket::SocketOpResult::Received {
            n,
            peer: Some(peer),
        } if n == reply.len()
            && received[..n] == reply
            && crate::socket::parse_sockaddr_in(&peer) == Some((u32::from_be_bytes(PEER), 0)) =>
        {
            TestResult::Pass
        }
        _ => TestResult::Fail("ICMP echo reply did not reach the ping socket"),
    }
}
kernel_test_in!(
    "userspace/net",
    smoke_socket_inet_dgram_icmp_reaches_wire_and_receives_echo
);

/// SO_REUSEADDR: stored value round-trips through get/setsockopt.
fn smoke_socket_so_reuseaddr_round_trip() -> TestResult {
    let sock = crate::socket::SocketFile::new(crate::socket::AF_INET, crate::socket::SOCK_STREAM);
    let one = 1u32.to_ne_bytes();
    let r = sock.dispatch_op(crate::socket::SocketOp::SetSockOpt {
        level: crate::socket::SOL_SOCKET,
        name: crate::socket::SO_REUSEADDR,
        value: &one,
    });
    if !matches!(r, crate::socket::SocketOpResult::Ok(_)) {
        return TestResult::Fail("setsockopt(SO_REUSEADDR) failed");
    }
    let mut out = [0u8; 4];
    let r = sock.dispatch_op(crate::socket::SocketOp::GetSockOpt {
        level: crate::socket::SOL_SOCKET,
        name: crate::socket::SO_REUSEADDR,
        buf: &mut out,
    });
    match r {
        crate::socket::SocketOpResult::OptValue { n: 4 } => {
            let v = u32::from_ne_bytes(out);
            if v == 1 {
                TestResult::Pass
            } else {
                TestResult::Fail("got != 1")
            }
        }
        _ => TestResult::Fail("getsockopt did not return OptValue"),
    }
}
kernel_test_in!("userspace", smoke_socket_so_reuseaddr_round_trip);

/// TCP_NODELAY: stored value round-trips through get/setsockopt.
fn smoke_socket_tcp_nodelay_round_trip() -> TestResult {
    let sock = crate::socket::SocketFile::new(crate::socket::AF_INET, crate::socket::SOCK_STREAM);
    let one = 1u32.to_ne_bytes();
    let _ = sock.dispatch_op(crate::socket::SocketOp::SetSockOpt {
        level: crate::socket::IPPROTO_TCP,
        name: crate::socket::TCP_NODELAY,
        value: &one,
    });
    let mut out = [0u8; 4];
    let r = sock.dispatch_op(crate::socket::SocketOp::GetSockOpt {
        level: crate::socket::IPPROTO_TCP,
        name: crate::socket::TCP_NODELAY,
        buf: &mut out,
    });
    if matches!(r, crate::socket::SocketOpResult::OptValue { n: 4 }) && u32::from_ne_bytes(out) == 1
    {
        TestResult::Pass
    } else {
        TestResult::Fail("TCP_NODELAY did not round-trip")
    }
}
kernel_test_in!("userspace", smoke_socket_tcp_nodelay_round_trip);

/// TCP_CONGESTION: round-trip "reno" then "cubic".
fn smoke_socket_tcp_congestion_round_trip() -> TestResult {
    let sock = crate::socket::SocketFile::new(crate::socket::AF_INET, crate::socket::SOCK_STREAM);
    let _ = sock.dispatch_op(crate::socket::SocketOp::SetSockOpt {
        level: crate::socket::IPPROTO_TCP,
        name: crate::socket::TCP_CONGESTION,
        value: b"reno",
    });
    let mut out = [0u8; 16];
    let r = sock.dispatch_op(crate::socket::SocketOp::GetSockOpt {
        level: crate::socket::IPPROTO_TCP,
        name: crate::socket::TCP_CONGESTION,
        buf: &mut out,
    });
    let n = match r {
        crate::socket::SocketOpResult::OptValue { n } => n,
        _ => return TestResult::Fail("TCP_CONGESTION get failed"),
    };
    if &out[..n] != b"reno" {
        return TestResult::Fail("TCP_CONGESTION 'reno' round-trip failed");
    }
    let _ = sock.dispatch_op(crate::socket::SocketOp::SetSockOpt {
        level: crate::socket::IPPROTO_TCP,
        name: crate::socket::TCP_CONGESTION,
        value: b"cubic",
    });
    let r = sock.dispatch_op(crate::socket::SocketOp::GetSockOpt {
        level: crate::socket::IPPROTO_TCP,
        name: crate::socket::TCP_CONGESTION,
        buf: &mut out,
    });
    let n = match r {
        crate::socket::SocketOpResult::OptValue { n } => n,
        _ => return TestResult::Fail("TCP_CONGESTION (cubic) get failed"),
    };
    if &out[..n] != b"cubic" {
        return TestResult::Fail("TCP_CONGESTION 'cubic' round-trip failed");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_socket_tcp_congestion_round_trip);

/// SO_BINDTODEVICE names a device that must EXIST.
///
/// `sock_setbindtodevice` (`net/core/sock.c:685`) resolves the name with
/// `dev_get_by_name_rcu` and answers -ENODEV when it misses
/// (`net/core/sock.c:719`); an empty name unbinds. This test used to bind
/// to "eth0" while discarding the setsockopt result and then assert only
/// that getsockopt echoed the string back — which passed precisely BECAUSE
/// nothing validated the name or enforced anything. A round-trip is not
/// evidence of a device binding.
fn smoke_socket_so_bindtodevice_round_trip() -> TestResult {
    let sock = crate::socket::SocketFile::new(crate::socket::AF_INET, crate::socket::SOCK_DGRAM);
    let set = |value: &[u8]| {
        sock.dispatch_op(crate::socket::SocketOp::SetSockOpt {
            level: crate::socket::SOL_SOCKET,
            name: crate::socket::SO_BINDTODEVICE,
            value,
        })
    };

    // A device that does not exist is ENODEV, not silent acceptance.
    match set(b"definitely-not-a-nic") {
        crate::socket::SocketOpResult::Err(e) if e.errno() == 19 => {}
        crate::socket::SocketOpResult::Ok(_) => {
            return TestResult::Fail("binding to a nonexistent device must fail")
        }
        _ => return TestResult::Fail("binding to a nonexistent device must be ENODEV"),
    }

    // A real interface binds and round-trips. Loopback is always present.
    let Some(dev) = narf_net::iface::snapshot_all()
        .into_iter()
        .map(|i| i.name)
        .find(|n| narf_net::iface::ifindex_of(n).is_some())
    else {
        return TestResult::Skip("no interface registered to bind to");
    };
    if !matches!(set(dev.as_bytes()), crate::socket::SocketOpResult::Ok(_)) {
        return TestResult::Fail("binding to a live interface should succeed");
    }
    let mut out = [0u8; 16];
    let r = sock.dispatch_op(crate::socket::SocketOp::GetSockOpt {
        level: crate::socket::SOL_SOCKET,
        name: crate::socket::SO_BINDTODEVICE,
        buf: &mut out,
    });
    let n = match r {
        crate::socket::SocketOpResult::OptValue { n } => n,
        _ => return TestResult::Fail("SO_BINDTODEVICE get failed"),
    };
    // Linux sock_getbindtodevice includes the terminating NUL in optlen.
    if n != dev.len() + 1 || &out[..dev.len()] != dev.as_bytes() || out[dev.len()] != 0 {
        return TestResult::Fail("SO_BINDTODEVICE round-trip mismatch");
    }

    // An empty name unbinds. The harness task is privileged, so the
    // CAP_NET_RAW re-bind gate does not block this.
    if !matches!(set(b""), crate::socket::SocketOpResult::Ok(_)) {
        return TestResult::Fail("an empty device name must unbind");
    }
    let r = sock.dispatch_op(crate::socket::SocketOp::GetSockOpt {
        level: crate::socket::SOL_SOCKET,
        name: crate::socket::SO_BINDTODEVICE,
        buf: &mut out,
    });
    match r {
        crate::socket::SocketOpResult::OptValue { n: 0 } => TestResult::Pass,
        crate::socket::SocketOpResult::OptValue { .. } => {
            TestResult::Fail("an unbound socket must report no device")
        }
        _ => TestResult::Fail("SO_BINDTODEVICE get failed after unbind"),
    }
}
kernel_test_in!("userspace", smoke_socket_so_bindtodevice_round_trip);

/// sockaddr_in with invalid family rejected by Connect: `tcp_v4_connect`
/// answers a foreign `sin_family` with -EAFNOSUPPORT.
fn smoke_socket_sockaddr_invalid_family_rejected() -> TestResult {
    let sock = crate::socket::SocketFile::new(crate::socket::AF_INET, crate::socket::SOCK_STREAM);
    let mut bogus = crate::socket::make_sockaddr_in(0x7F00_0001, 4321);
    bogus.family = 9999; // not AF_INET / AF_UNIX / AF_INET6
    let r = sock.dispatch_op(crate::socket::SocketOp::Connect { addr: bogus });
    if matches!(
        r,
        crate::socket::SocketOpResult::Err(crate::socket::SockError::AfNoSupport)
    ) {
        TestResult::Pass
    } else {
        TestResult::Fail("invalid family was not rejected with EAFNOSUPPORT")
    }
}
kernel_test_in!("userspace", smoke_socket_sockaddr_invalid_family_rejected);

/// sockaddr_in port is honored in network byte order.
fn smoke_socket_sockaddr_port_network_byte_order() -> TestResult {
    // Build an explicit body with port 0x4321 (BE) + IP 127.0.0.1.
    let body = alloc::vec![0x43u8, 0x21, 127, 0, 0, 1];
    let addr = crate::socket::SockAddr {
        family: crate::socket::AF_INET,
        body,
    };
    match crate::socket::parse_sockaddr_in(&addr) {
        Some((ip, port)) => {
            if ip == 0x7F00_0001 && port == 0x4321 {
                TestResult::Pass
            } else {
                TestResult::Fail("port/ip parse mismatch")
            }
        }
        None => TestResult::Fail("parse failed"),
    }
}
kernel_test_in!("userspace", smoke_socket_sockaddr_port_network_byte_order);

/// O_NONBLOCK: recv on empty socket returns EAGAIN immediately.
fn smoke_socket_nonblock_recv_returns_eagain() -> TestResult {
    let sock = crate::socket::SocketFile::new(crate::socket::AF_INET, crate::socket::SOCK_DGRAM);
    let _ = sock.dispatch_op(crate::socket::SocketOp::Bind {
        addr: build_sockaddr_in(0x7F00_0001, 7000),
    });
    sock.set_nonblock(true);
    if !sock.is_nonblock() {
        sock.unregister();
        return TestResult::Fail("set_nonblock didn't take");
    }
    let mut buf = [0u8; 8];
    let r = sock.dispatch_op(crate::socket::SocketOp::Recv {
        buf: &mut buf,
        flags: 0,
    });
    sock.unregister();
    match r {
        crate::socket::SocketOpResult::Err(crate::socket::SockError::WouldBlock) => {
            TestResult::Pass
        }
        _ => TestResult::Fail("nonblock recv did not return WouldBlock"),
    }
}
kernel_test_in!("userspace", smoke_socket_nonblock_recv_returns_eagain);

/// SO_ERROR consumes and clears a pending async error.
fn smoke_socket_so_error_consumes_and_clears() -> TestResult {
    let sock = crate::socket::SocketFile::new(crate::socket::AF_INET, crate::socket::SOCK_STREAM);
    sock.set_pending_error(crate::socket::SockError::ConnectionRefused);
    let mut out = [0u8; 4];
    let r = sock.dispatch_op(crate::socket::SocketOp::GetSockOpt {
        level: crate::socket::SOL_SOCKET,
        name: crate::socket::SO_ERROR,
        buf: &mut out,
    });
    if !matches!(r, crate::socket::SocketOpResult::OptValue { n: 4 }) {
        return TestResult::Fail("first SO_ERROR get failed");
    }
    let v = u32::from_ne_bytes(out);
    // ConnectionRefused → errno 111.
    if v != 111 {
        return TestResult::Fail("SO_ERROR returned wrong errno");
    }
    // Second read should return 0 (cleared).
    let r = sock.dispatch_op(crate::socket::SocketOp::GetSockOpt {
        level: crate::socket::SOL_SOCKET,
        name: crate::socket::SO_ERROR,
        buf: &mut out,
    });
    if !matches!(r, crate::socket::SocketOpResult::OptValue { n: 4 }) {
        return TestResult::Fail("second SO_ERROR get failed");
    }
    let v = u32::from_ne_bytes(out);
    if v != 0 {
        return TestResult::Fail("SO_ERROR did not clear");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_socket_so_error_consumes_and_clears);

/// getsockname after bind returns the assigned (port, ip).
fn smoke_socket_getsockname_after_bind() -> TestResult {
    let sock = crate::socket::SocketFile::new(crate::socket::AF_INET, crate::socket::SOCK_DGRAM);
    let _ = sock.dispatch_op(crate::socket::SocketOp::Bind {
        addr: build_sockaddr_in(0x7F00_0001, 4040),
    });
    let r = sock.dispatch_op(crate::socket::SocketOp::GetSockName);
    sock.unregister();
    match r {
        crate::socket::SocketOpResult::Addr(addr) => {
            match crate::socket::parse_sockaddr_in(&addr) {
                Some((ip, port)) if ip == 0x7F00_0001 && port == 4040 => TestResult::Pass,
                _ => TestResult::Fail("getsockname returned wrong addr"),
            }
        }
        _ => TestResult::Fail("getsockname did not return Addr"),
    }
}
kernel_test_in!("userspace", smoke_socket_getsockname_after_bind);

/// getpeername on a connected UDP socket returns the connect()'d peer.
fn smoke_socket_getpeername_after_connect() -> TestResult {
    let sock = crate::socket::SocketFile::new(crate::socket::AF_INET, crate::socket::SOCK_DGRAM);
    let peer = build_sockaddr_in(0x7F00_0001, 9999);
    let _ = sock.dispatch_op(crate::socket::SocketOp::Connect { addr: peer });
    let r = sock.dispatch_op(crate::socket::SocketOp::GetPeerName);
    // connect() autobound an ephemeral port; release it.
    sock.unregister();
    match r {
        crate::socket::SocketOpResult::Addr(addr) => {
            match crate::socket::parse_sockaddr_in(&addr) {
                Some((ip, port)) if ip == 0x7F00_0001 && port == 9999 => TestResult::Pass,
                _ => TestResult::Fail("getpeername returned wrong addr"),
            }
        }
        _ => TestResult::Fail("getpeername did not return Addr"),
    }
}
kernel_test_in!("userspace", smoke_socket_getpeername_after_connect);

/// SO_TYPE, SO_DOMAIN, SO_PROTOCOL all report what socket() captured.
fn smoke_socket_so_type_domain_protocol() -> TestResult {
    let sock = crate::socket::SocketFile::with_protocol(
        crate::socket::AF_INET,
        crate::socket::SOCK_DGRAM,
        crate::socket::IPPROTO_UDP,
    );
    let mut out = [0u8; 4];
    let r = sock.dispatch_op(crate::socket::SocketOp::GetSockOpt {
        level: crate::socket::SOL_SOCKET,
        name: crate::socket::SO_TYPE,
        buf: &mut out,
    });
    if !matches!(r, crate::socket::SocketOpResult::OptValue { n: 4 })
        || u32::from_ne_bytes(out) != crate::socket::SOCK_DGRAM
    {
        return TestResult::Fail("SO_TYPE mismatch");
    }
    let r = sock.dispatch_op(crate::socket::SocketOp::GetSockOpt {
        level: crate::socket::SOL_SOCKET,
        name: crate::socket::SO_DOMAIN,
        buf: &mut out,
    });
    if !matches!(r, crate::socket::SocketOpResult::OptValue { n: 4 })
        || u32::from_ne_bytes(out) != crate::socket::AF_INET as u32
    {
        return TestResult::Fail("SO_DOMAIN mismatch");
    }
    let r = sock.dispatch_op(crate::socket::SocketOp::GetSockOpt {
        level: crate::socket::SOL_SOCKET,
        name: crate::socket::SO_PROTOCOL,
        buf: &mut out,
    });
    if !matches!(r, crate::socket::SocketOpResult::OptValue { n: 4 })
        || u32::from_ne_bytes(out) != crate::socket::IPPROTO_UDP
    {
        return TestResult::Fail("SO_PROTOCOL mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_socket_so_type_domain_protocol);

/// IP_TTL is validated on the way in (0 and >255 → InvalidArg) and
/// round-trips otherwise.
fn smoke_socket_ip_ttl_validated_and_round_trip() -> TestResult {
    let sock = crate::socket::SocketFile::new(crate::socket::AF_INET, crate::socket::SOCK_DGRAM);
    // Reject 0.
    let zero = 0u32.to_ne_bytes();
    let r = sock.dispatch_op(crate::socket::SocketOp::SetSockOpt {
        level: crate::socket::IPPROTO_IP,
        name: crate::socket::IP_TTL,
        value: &zero,
    });
    if !matches!(
        r,
        crate::socket::SocketOpResult::Err(crate::socket::SockError::InvalidArg)
    ) {
        return TestResult::Fail("IP_TTL=0 should be rejected");
    }
    // Reject 300.
    let big = 300u32.to_ne_bytes();
    let r = sock.dispatch_op(crate::socket::SocketOp::SetSockOpt {
        level: crate::socket::IPPROTO_IP,
        name: crate::socket::IP_TTL,
        value: &big,
    });
    if !matches!(
        r,
        crate::socket::SocketOpResult::Err(crate::socket::SockError::InvalidArg)
    ) {
        return TestResult::Fail("IP_TTL=300 should be rejected");
    }
    // Accept 32.
    let val = 32u32.to_ne_bytes();
    let r = sock.dispatch_op(crate::socket::SocketOp::SetSockOpt {
        level: crate::socket::IPPROTO_IP,
        name: crate::socket::IP_TTL,
        value: &val,
    });
    if !matches!(r, crate::socket::SocketOpResult::Ok(_)) {
        return TestResult::Fail("IP_TTL=32 set failed");
    }
    let mut out = [0u8; 4];
    let r = sock.dispatch_op(crate::socket::SocketOp::GetSockOpt {
        level: crate::socket::IPPROTO_IP,
        name: crate::socket::IP_TTL,
        buf: &mut out,
    });
    if matches!(r, crate::socket::SocketOpResult::OptValue { n: 4 })
        && u32::from_ne_bytes(out) == 32
    {
        TestResult::Pass
    } else {
        TestResult::Fail("IP_TTL did not round-trip 32")
    }
}
kernel_test_in!("userspace", smoke_socket_ip_ttl_validated_and_round_trip);

/// 16 concurrent UDP sockets — verify no allocator pressure / state leak.
fn smoke_socket_inet_udp_16_concurrent() -> TestResult {
    let mut socks: alloc::vec::Vec<narf_lib::tcb_arena::TcbArc<crate::socket::SocketFile>> =
        alloc::vec::Vec::with_capacity(16);
    for i in 0..16u16 {
        let s = crate::socket::SocketFile::new(crate::socket::AF_INET, crate::socket::SOCK_DGRAM);
        let r = s.dispatch_op(crate::socket::SocketOp::Bind {
            addr: build_sockaddr_in(0x7F00_0001, 8000 + i),
        });
        if !matches!(r, crate::socket::SocketOpResult::Ok(_)) {
            for s in &socks {
                s.unregister();
            }
            return TestResult::Fail("16 concurrent bind failed");
        }
        socks.push(s);
    }
    // sendto self for each.
    for (i, s) in socks.iter().enumerate() {
        let payload = (i as u32).to_ne_bytes();
        let _ = s.dispatch_op(crate::socket::SocketOp::Send {
            buf: &payload,
            flags: 0,
            addr: Some(build_sockaddr_in(0x7F00_0001, 8000 + i as u16)),
        });
    }
    // recvfrom each, verify payload.
    let mut ok = true;
    for (i, s) in socks.iter().enumerate() {
        let mut buf = [0u8; 4];
        let r = s.dispatch_op(crate::socket::SocketOp::Recv {
            buf: &mut buf,
            flags: 0,
        });
        match r {
            crate::socket::SocketOpResult::Received { n: 4, .. } => {
                if u32::from_ne_bytes(buf) != i as u32 {
                    ok = false;
                }
            }
            _ => {
                ok = false;
            }
        }
    }
    for s in &socks {
        s.unregister();
    }
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("16 concurrent payload mismatch")
    }
}
kernel_test_in!("userspace", smoke_socket_inet_udp_16_concurrent);

fn smoke_socket_inet6_udp_loopback_round_trip() -> TestResult {
    let rx = crate::socket::SocketFile::new(crate::socket::AF_INET6, crate::socket::SOCK_DGRAM);
    let tx = crate::socket::SocketFile::new(crate::socket::AF_INET6, crate::socket::SOCK_DGRAM);
    let loopback = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let addr = crate::socket::make_sockaddr_in6(loopback, 8123);
    if !matches!(
        rx.dispatch_op(crate::socket::SocketOp::Bind { addr: addr.clone() }),
        crate::socket::SocketOpResult::Ok(0)
    ) {
        return TestResult::Fail("AF_INET6 UDP bind(::1) failed");
    }
    let payload = b"udp6";
    if !matches!(
        tx.dispatch_op(crate::socket::SocketOp::Send {
            buf: payload,
            flags: 0,
            addr: Some(addr),
        }),
        crate::socket::SocketOpResult::Ok(4)
    ) {
        rx.unregister();
        tx.unregister();
        return TestResult::Fail("AF_INET6 UDP sendto(::1) failed");
    }
    let mut out = [0u8; 8];
    let result = rx.dispatch_op(crate::socket::SocketOp::Recv {
        buf: &mut out,
        flags: 0,
    });
    rx.unregister();
    tx.unregister();
    if matches!(result, crate::socket::SocketOpResult::Received { n: 4, .. })
        && &out[..4] == payload
    {
        TestResult::Pass
    } else {
        TestResult::Fail("AF_INET6 UDP loopback payload mismatch")
    }
}
kernel_test_in!("userspace", smoke_socket_inet6_udp_loopback_round_trip);

static INET6_WAKES: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
fn inet6_counting_waker() -> core::task::Waker {
    use core::task::{RawWaker, RawWakerVTable};
    unsafe fn clone(_: *const ()) -> RawWaker {
        RawWaker::new(core::ptr::null(), &VTABLE)
    }
    unsafe fn wake(_: *const ()) {
        INET6_WAKES.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
    }
    unsafe fn drop(_: *const ()) {}
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, wake, wake, drop);
    // SAFETY: the vtable functions never dereference the null data pointer.
    unsafe { core::task::Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) }
}

/// `udp_poll` uses the socket's own wait queue for every family. An IPv6
/// datagram socket used to arm NOTHING (it fell to the legacy path) while its
/// receive path woke only that unarmed cell and never the generic waiter, so
/// an epoll_wait or poll over it (systemd-resolved's LLMNR and DNS-over-v6
/// sockets) slept through every datagram.
fn smoke_socket_inet6_udp_wakes_armed_waiters() -> TestResult {
    use narf_filesystem::FileOps;
    let rx = crate::socket::SocketFile::new(crate::socket::AF_INET6, crate::socket::SOCK_DGRAM);
    let tx = crate::socket::SocketFile::new(crate::socket::AF_INET6, crate::socket::SOCK_DGRAM);
    let loopback = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let addr = crate::socket::make_sockaddr_in6(loopback, 8124);
    if !matches!(
        rx.dispatch_op(crate::socket::SocketOp::Bind { addr: addr.clone() }),
        crate::socket::SocketOpResult::Ok(0)
    ) {
        return TestResult::Fail("AF_INET6 UDP bind(::1) failed");
    }
    let waker = inet6_counting_waker();
    INET6_WAKES.store(0, core::sync::atomic::Ordering::SeqCst);
    const EPOLL_ID: u64 = (1 << 63) | 0x6601;
    const POLL_ID: u64 = 0x6602;
    let interest = narf_filesystem::POLL_IN | narf_filesystem::POLL_ERR | narf_filesystem::POLL_HUP;
    let persistent = rx.arm_readiness_persistent(EPOLL_ID, interest, &waker);
    let one_shot = rx.arm_readiness(POLL_ID, interest, &waker);
    let send = tx.dispatch_op(crate::socket::SocketOp::Send {
        buf: b"llmnr",
        flags: 0,
        addr: Some(addr),
    });
    let wakes = INET6_WAKES.load(core::sync::atomic::Ordering::SeqCst);
    rx.disarm_readiness(EPOLL_ID);
    rx.disarm_readiness(POLL_ID);
    rx.unregister();
    tx.unregister();
    if persistent != Some(0) {
        return TestResult::Fail("an IPv6 datagram socket has no epoll wait queue");
    }
    if !matches!(one_shot, Some(core::task::Poll::Pending)) {
        return TestResult::Fail("an IPv6 datagram socket has no poll wait queue");
    }
    if !matches!(send, crate::socket::SocketOpResult::Ok(5)) {
        return TestResult::Fail("AF_INET6 UDP sendto(::1) failed");
    }
    if wakes < 2 {
        return TestResult::Fail("an IPv6 datagram did not wake both armed waiters");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket/wake",
    smoke_socket_inet6_udp_wakes_armed_waiters
);

/// A blocking receive that drained the queue must park on its next arm, not
/// read a stale "readable" from the cell and re-execute into EAGAIN forever.
fn smoke_socket_dgram_recv_clears_readable_when_drained() -> TestResult {
    use narf_filesystem::FileOps;
    let rx = crate::socket::SocketFile::new(crate::socket::AF_INET6, crate::socket::SOCK_DGRAM);
    let tx = crate::socket::SocketFile::new(crate::socket::AF_INET6, crate::socket::SOCK_DGRAM);
    let loopback = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let addr = crate::socket::make_sockaddr_in6(loopback, 8125);
    if !matches!(
        rx.dispatch_op(crate::socket::SocketOp::Bind { addr: addr.clone() }),
        crate::socket::SocketOpResult::Ok(0)
    ) {
        return TestResult::Fail("AF_INET6 UDP bind(::1) failed");
    }
    let _ = tx.dispatch_op(crate::socket::SocketOp::Send {
        buf: b"one",
        flags: 0,
        addr: Some(addr),
    });
    let mut out = [0u8; 8];
    let got = rx.dispatch_op(crate::socket::SocketOp::Recv {
        buf: &mut out,
        flags: 0,
    });
    let waker = inet6_counting_waker();
    let armed = rx.arm_readiness_exclusive(
        0x6603,
        narf_filesystem::POLL_IN | narf_filesystem::POLL_ERR | narf_filesystem::POLL_HUP,
        &waker,
    );
    rx.disarm_readiness(0x6603);
    rx.unregister();
    tx.unregister();
    if !matches!(got, crate::socket::SocketOpResult::Received { n: 3, .. }) {
        return TestResult::Fail("recv did not return the datagram");
    }
    if !matches!(armed, Some(core::task::Poll::Pending)) {
        return TestResult::Fail("a drained datagram socket still arms as readable");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/socket/wake",
    smoke_socket_dgram_recv_clears_readable_when_drained
);

fn make_sockaddr_in6(ip: [u8; 16], port: u16, scope_id: u32) -> crate::socket::SockAddr {
    let mut body = alloc::vec::Vec::with_capacity(26);
    body.extend_from_slice(&port.to_be_bytes());
    body.extend_from_slice(&0u32.to_be_bytes());
    body.extend_from_slice(&ip);
    body.extend_from_slice(&scope_id.to_ne_bytes());
    crate::socket::SockAddr {
        family: crate::socket::AF_INET6,
        body,
    }
}

fn smoke_socket_inet6_udp_preserves_scope_id() -> TestResult {
    const IFACE: &str = "v6-udp-scope";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x71];
    const PEER: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

    narf_net::iface::register(IFACE, MAC, |_, _| Ok(()));
    let ifindex = match narf_net::iface::ifindex_of(IFACE) {
        Some(idx) => idx,
        None => {
            narf_net::iface::unregister(IFACE);
            return TestResult::Fail("registered test iface has no ifindex");
        }
    };
    let ll = narf_net::ipv6::slaac::link_local(IFACE, MAC, 0);
    narf_net::ipv6::slaac::dad_passed(IFACE, &ll.addr);

    let sock = crate::socket::SocketFile::new(crate::socket::AF_INET6, crate::socket::SOCK_DGRAM);
    let result = (|| -> Result<(), &'static str> {
        let addr = make_sockaddr_in6(PEER, 9000, ifindex);
        if !matches!(
            sock.dispatch_op(crate::socket::SocketOp::Connect { addr }),
            crate::socket::SocketOpResult::Ok(0)
        ) {
            return Err("scoped UDP6 connect failed");
        }
        let peer = sock.peer_addr().ok_or("UDP6 getpeername returned None")?;
        if peer.body.len() != 26
            || u32::from_ne_bytes([peer.body[22], peer.body[23], peer.body[24], peer.body[25]])
                != ifindex
        {
            return Err("UDP6 getpeername lost sin6_scope_id");
        }
        let local = sock.local_addr().ok_or("UDP6 getsockname returned None")?;
        if local.body.len() < 22 || local.body[6..22] != ll.addr {
            return Err("UDP6 getsockname did not select interface link-local address");
        }
        Ok(())
    })();

    sock.unregister();
    narf_net::ipv6::addrs::remove(IFACE, &ll.addr);
    narf_net::iface::unregister(IFACE);
    match result {
        Ok(()) => TestResult::Pass,
        Err(error) => TestResult::Fail(error),
    }
}
kernel_test_in!("userspace", smoke_socket_inet6_udp_preserves_scope_id);

fn smoke_socket_inet6_udp_connect_source_selection() -> TestResult {
    const IFACE: &str = "v6-udp-srcsel";
    const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x72];
    const GLOBAL_DST: [u8; 16] = [
        0x26, 0x00, 0x48, 0x0e, 0x30, 0x00, 0x00, 0x02, 0, 0, 0, 0, 0, 0, 0, 2,
    ];
    const GATEWAY_LL: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const GLOBAL_SRC: [u8; 16] = [
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42,
    ];

    narf_net::ipv6::route::__reset_for_test();
    narf_net::ipv6::addrs::__reset_for_test();
    narf_net::iface::register(IFACE, MAC, |_, _| Ok(()));
    let ll = narf_net::ipv6::slaac::link_local(IFACE, MAC, 0);
    narf_net::ipv6::slaac::dad_passed(IFACE, &ll.addr);

    let sock = crate::socket::SocketFile::new(crate::socket::AF_INET6, crate::socket::SOCK_DGRAM);
    let result = (|| -> Result<(), &'static str> {
        // Without a route to GLOBAL_DST, UDP connect(port=0) fails with ENETUNREACH.
        if !matches!(
            sock.dispatch_op(crate::socket::SocketOp::Connect {
                addr: make_sockaddr_in6(GLOBAL_DST, 0, 0),
            }),
            crate::socket::SocketOpResult::Err(crate::socket::SockError::NetUnreach)
        ) {
            return Err("UDP6 connect without route did not return ENETUNREACH");
        }

        // With a default route and only a link-local address, connect(port=0)
        // succeeds and populates the link-local source for glibc RFC 6724.
        narf_net::ipv6::route::add(narf_net::ipv6::route::Route {
            prefix: [0u8; 16],
            prefix_len: 0,
            gateway: Some(GATEWAY_LL),
            iface: alloc::string::String::from(IFACE),
            metric: 100,
            valid_deadline_ns: 0,
            protocol: narf_net::ipv6::route::RTPROT_KERNEL,
            pref: narf_net::ipv6::route::PREF_MEDIUM,
        });
        if !matches!(
            sock.dispatch_op(crate::socket::SocketOp::Connect {
                addr: make_sockaddr_in6(GLOBAL_DST, 0, 0),
            }),
            crate::socket::SocketOpResult::Ok(0)
        ) {
            return Err("UDP6 connect(port=0) with default route failed");
        }
        let local_ll = sock
            .local_addr()
            .ok_or("getsockname failed after port=0 connect")?;
        if local_ll.body.len() < 22 || local_ll.body[6..22] != ll.addr {
            return Err("getsockname did not populate link-local source after port=0 connect");
        }

        // AF_UNSPEC disconnect clears peer and resets unbound local_addr to ::.
        if !matches!(
            sock.dispatch_op(crate::socket::SocketOp::Connect {
                addr: crate::socket::SockAddr {
                    family: crate::socket::AF_UNSPEC,
                    body: alloc::vec::Vec::new(),
                },
            }),
            crate::socket::SocketOpResult::Ok(0)
        ) {
            return Err("UDP6 AF_UNSPEC disconnect failed");
        }
        if sock.peer_addr().is_some() {
            return Err("UDP6 peer_addr remained set after AF_UNSPEC disconnect");
        }
        let local_unspec = sock
            .local_addr()
            .ok_or("getsockname failed after disconnect")?;
        if local_unspec.body.len() < 22 || local_unspec.body[6..22] != [0u8; 16] {
            return Err("getsockname did not reset to :: after AF_UNSPEC disconnect");
        }

        // Adding a preferred global address updates source selection for connect(8080).
        narf_net::ipv6::addrs::add_in(
            0,
            narf_net::ipv6::addrs::Ipv6IfAddr {
                iface: alloc::string::String::from(IFACE),
                addr: GLOBAL_SRC,
                prefix_len: 64,
                state: narf_net::ipv6::addrs::AddrState::Preferred,
                scope: narf_net::ipv6::addrs::AddrScope::Global,
                preferred_deadline_ns: u64::MAX,
                valid_deadline_ns: u64::MAX,
                temporary: false,
            },
        );
        if !matches!(
            sock.dispatch_op(crate::socket::SocketOp::Connect {
                addr: make_sockaddr_in6(GLOBAL_DST, 8080, 0),
            }),
            crate::socket::SocketOpResult::Ok(0)
        ) {
            return Err("UDP6 connect with global address failed");
        }
        let local_global = sock
            .local_addr()
            .ok_or("getsockname failed after global connect")?;
        if local_global.body.len() < 22 || local_global.body[6..22] != GLOBAL_SRC {
            return Err("getsockname did not pick preferred global source");
        }
        Ok(())
    })();

    sock.unregister();
    narf_net::ipv6::route::remove(&[0u8; 16], 0, IFACE);
    narf_net::ipv6::addrs::remove(IFACE, &GLOBAL_SRC);
    narf_net::ipv6::addrs::remove(IFACE, &ll.addr);
    narf_net::iface::unregister(IFACE);
    match result {
        Ok(()) => TestResult::Pass,
        Err(error) => TestResult::Fail(error),
    }
}
kernel_test_in!("userspace", smoke_socket_inet6_udp_connect_source_selection);

fn smoke_socket_inet6_v6only_rejects_change_after_bind() -> TestResult {
    let sock = crate::socket::SocketFile::new(crate::socket::AF_INET6, crate::socket::SOCK_DGRAM);
    let loopback = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    if !matches!(
        sock.dispatch_op(crate::socket::SocketOp::Bind {
            addr: crate::socket::make_sockaddr_in6(loopback, 8124),
        }),
        crate::socket::SocketOpResult::Ok(0)
    ) {
        return TestResult::Fail("UDP6 bind for V6ONLY test failed");
    }
    let one = 1u32.to_ne_bytes();
    let result = sock.dispatch_op(crate::socket::SocketOp::SetSockOpt {
        level: crate::socket::IPPROTO_IPV6,
        name: crate::socket::IPV6_V6ONLY,
        value: &one,
    });
    sock.unregister();
    if matches!(
        result,
        crate::socket::SocketOpResult::Err(crate::socket::SockError::InvalidArg)
    ) {
        TestResult::Pass
    } else {
        TestResult::Fail("IPV6_V6ONLY changed after UDP6 bind")
    }
}
kernel_test_in!(
    "userspace",
    smoke_socket_inet6_v6only_rejects_change_after_bind
);

fn smoke_socket_dual_stack_udp_receives_v4_as_mapped() -> TestResult {
    const PORT: u16 = 8125;
    let sock = crate::socket::SocketFile::new(crate::socket::AF_INET6, crate::socket::SOCK_DGRAM);
    if !matches!(
        sock.dispatch_op(crate::socket::SocketOp::Bind {
            addr: crate::socket::make_sockaddr_in6([0; 16], PORT),
        }),
        crate::socket::SocketOpResult::Ok(0)
    ) {
        return TestResult::Fail("dual-stack UDP6 wildcard bind failed");
    }
    if !crate::socket::deliver_wire_datagram(
        sock.net_ns_id(),
        &[192, 0, 2, 1],
        9000,
        &[127, 0, 0, 1],
        PORT,
        b"mapped",
        1,
        narf_net::udp_sock::RxIpMeta::default(),
    ) {
        sock.unregister();
        return TestResult::Fail("IPv4 datagram did not enter dual-stack UDP6 socket");
    }
    let mut out = [0u8; 16];
    let result = sock.dispatch_op(crate::socket::SocketOp::Recv {
        buf: &mut out,
        flags: 0,
    });
    sock.unregister();
    match result {
        crate::socket::SocketOpResult::Received {
            n: 6,
            peer: Some(peer),
        } if &out[..6] == b"mapped"
            && peer.body[6..18] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]
            && peer.body[18..22] == [192, 0, 2, 1] =>
        {
            TestResult::Pass
        }
        _ => TestResult::Fail("dual-stack UDP6 recvfrom address was not IPv4-mapped"),
    }
}
kernel_test_in!(
    "userspace",
    smoke_socket_dual_stack_udp_receives_v4_as_mapped
);

fn smoke_socket_udp_cross_family_bind_arbitration() -> TestResult {
    const PORT: u16 = 8126;
    let v4 = crate::socket::SocketFile::new(crate::socket::AF_INET, crate::socket::SOCK_DGRAM);
    let dual = crate::socket::SocketFile::new(crate::socket::AF_INET6, crate::socket::SOCK_DGRAM);
    let only = crate::socket::SocketFile::new(crate::socket::AF_INET6, crate::socket::SOCK_DGRAM);
    if !matches!(
        v4.dispatch_op(crate::socket::SocketOp::Bind {
            addr: build_sockaddr_in(0, PORT),
        }),
        crate::socket::SocketOpResult::Ok(0)
    ) {
        return TestResult::Fail("IPv4 wildcard bind failed");
    }
    if !matches!(
        dual.dispatch_op(crate::socket::SocketOp::Bind {
            addr: crate::socket::make_sockaddr_in6([0; 16], PORT),
        }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::AddrInUse)
    ) {
        v4.unregister();
        dual.unregister();
        return TestResult::Fail("dual-stack UDP6 wildcard did not conflict with IPv4");
    }
    let one = 1u32.to_ne_bytes();
    let _ = only.dispatch_op(crate::socket::SocketOp::SetSockOpt {
        level: crate::socket::IPPROTO_IPV6,
        name: crate::socket::IPV6_V6ONLY,
        value: &one,
    });
    let result = only.dispatch_op(crate::socket::SocketOp::Bind {
        addr: crate::socket::make_sockaddr_in6([0; 16], PORT),
    });
    v4.unregister();
    dual.unregister();
    only.unregister();
    if matches!(result, crate::socket::SocketOpResult::Ok(0)) {
        TestResult::Pass
    } else {
        TestResult::Fail("V6ONLY UDP bind incorrectly conflicted with IPv4")
    }
}
kernel_test_in!("userspace", smoke_socket_udp_cross_family_bind_arbitration);

/// SO_REUSEADDR + double-bind: the second bind to the same
/// (addr, port) succeeds when SO_REUSEADDR is set on the second
/// socket. Without it, the second bind returns EADDRINUSE.
fn smoke_socket_so_reuseaddr_double_bind_inet() -> TestResult {
    let a = crate::socket::SocketFile::new(crate::socket::AF_INET, crate::socket::SOCK_DGRAM);
    let one = 1u32.to_ne_bytes();
    let _ = a.dispatch_op(crate::socket::SocketOp::SetSockOpt {
        level: crate::socket::SOL_SOCKET,
        name: crate::socket::SO_REUSEADDR,
        value: &one,
    });
    let bound = a.dispatch_op(crate::socket::SocketOp::Bind {
        addr: build_sockaddr_in(0x7F00_0001, 9100),
    });
    if !matches!(bound, crate::socket::SocketOpResult::Ok(_)) {
        a.unregister();
        return TestResult::Fail("first bind failed");
    }
    // Second socket without SO_REUSEADDR — must reject.
    let b = crate::socket::SocketFile::new(crate::socket::AF_INET, crate::socket::SOCK_DGRAM);
    let r = b.dispatch_op(crate::socket::SocketOp::Bind {
        addr: build_sockaddr_in(0x7F00_0001, 9100),
    });
    if !matches!(
        r,
        crate::socket::SocketOpResult::Err(crate::socket::SockError::AddrInUse)
    ) {
        a.unregister();
        b.unregister();
        return TestResult::Fail("second bind without SO_REUSEADDR should fail");
    }
    // Third socket WITH SO_REUSEADDR — must succeed.
    let c = crate::socket::SocketFile::new(crate::socket::AF_INET, crate::socket::SOCK_DGRAM);
    let _ = c.dispatch_op(crate::socket::SocketOp::SetSockOpt {
        level: crate::socket::SOL_SOCKET,
        name: crate::socket::SO_REUSEADDR,
        value: &one,
    });
    let r = c.dispatch_op(crate::socket::SocketOp::Bind {
        addr: build_sockaddr_in(0x7F00_0001, 9100),
    });
    a.unregister();
    c.unregister();
    if matches!(r, crate::socket::SocketOpResult::Ok(_)) {
        TestResult::Pass
    } else {
        TestResult::Fail("second bind with SO_REUSEADDR should succeed")
    }
}
kernel_test_in!("userspace", smoke_socket_so_reuseaddr_double_bind_inet);

/// SO_RCVBUF / SO_SNDBUF store twice the request (`sk_setsockopt`), floored
/// at SOCK_MIN_RCVBUF (2304) / SOCK_MIN_SNDBUF (4608).
fn smoke_socket_so_rcvbuf_sndbuf_clamp() -> TestResult {
    let sock = crate::socket::SocketFile::new(crate::socket::AF_INET, crate::socket::SOCK_DGRAM);
    // Set RCVBUF to 100; 200 is below SOCK_MIN_RCVBUF, so it floors at 2304.
    let v = 100u32.to_ne_bytes();
    let _ = sock.dispatch_op(crate::socket::SocketOp::SetSockOpt {
        level: crate::socket::SOL_SOCKET,
        name: crate::socket::SO_RCVBUF,
        value: &v,
    });
    let mut out = [0u8; 4];
    let r = sock.dispatch_op(crate::socket::SocketOp::GetSockOpt {
        level: crate::socket::SOL_SOCKET,
        name: crate::socket::SO_RCVBUF,
        buf: &mut out,
    });
    if !matches!(r, crate::socket::SocketOpResult::OptValue { n: 4 }) {
        return TestResult::Fail("SO_RCVBUF get failed");
    }
    if u32::from_ne_bytes(out) != 2_304 {
        return TestResult::Fail("SO_RCVBUF did not clamp");
    }
    // Set SNDBUF to 64 KiB; Linux reports the doubled 128 KiB.
    let v = 65_536u32.to_ne_bytes();
    let _ = sock.dispatch_op(crate::socket::SocketOp::SetSockOpt {
        level: crate::socket::SOL_SOCKET,
        name: crate::socket::SO_SNDBUF,
        value: &v,
    });
    let r = sock.dispatch_op(crate::socket::SocketOp::GetSockOpt {
        level: crate::socket::SOL_SOCKET,
        name: crate::socket::SO_SNDBUF,
        buf: &mut out,
    });
    if !matches!(r, crate::socket::SocketOpResult::OptValue { n: 4 })
        || u32::from_ne_bytes(out) != 131_072
    {
        return TestResult::Fail("SO_SNDBUF was not doubled");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_socket_so_rcvbuf_sndbuf_clamp);

/// unshare(CLONE_NEWNET) seeds a fresh netns containing only `lo`.
#[cfg(feature = "container")]
fn smoke_wave72_net_ns_loopback_only() -> TestResult {
    crate::namespaces::__test_reset_all();
    let task: u64 = 0xB000_0001;
    crate::namespaces::unshare_net(task, Default::default());
    let ns = match crate::namespaces::current_net_ns(task) {
        Some(ns) => ns,
        None => {
            crate::namespaces::__test_reset_all();
            return TestResult::Fail("unshare_net did not install per-task entry");
        }
    };
    let names = ns.iface_names();
    if names.len() != 1 || names[0] != "lo" {
        crate::namespaces::__test_reset_all();
        return TestResult::Fail("fresh netns iface list != [lo]");
    }
    crate::namespaces::__test_reset_all();
    TestResult::Pass
}
#[cfg(feature = "container")]
kernel_test_in!("userspace", smoke_wave72_net_ns_loopback_only);

/// net-ns dual-bind: two SocketFiles stamped with DIFFERENT net-ns ids
/// can both bind the same UDP (addr, port); two in the SAME ns
/// collide with EADDRINUSE.
#[cfg(feature = "container")]
fn smoke_net_ns_dual_bind_same_port() -> TestResult {
    use crate::socket::{SockAddr, SocketFile, SocketOp, SocketOpResult};
    use crate::socket::{AF_INET, SOCK_DGRAM};

    // A full sockaddr_in (port, ip, sin_zero): `inet_bind_sk` rejects an
    // address shorter than sizeof(struct sockaddr_in). Port 7777, 0.0.0.0.
    let mk_addr = || -> SockAddr { crate::socket::make_sockaddr_in(0, 7777) };

    // ns 100 and ns 200 both bind 0.0.0.0:7777 — both succeed.
    let s1 = SocketFile::with_protocol(AF_INET, SOCK_DGRAM, 0);
    s1.set_net_ns_id(100);
    let s2 = SocketFile::with_protocol(AF_INET, SOCK_DGRAM, 0);
    s2.set_net_ns_id(200);
    let r1 = s1.dispatch_op(SocketOp::Bind { addr: mk_addr() });
    let r2 = s2.dispatch_op(SocketOp::Bind { addr: mk_addr() });
    if !matches!(r1, SocketOpResult::Ok(_)) {
        return TestResult::Fail("ns 100 bind failed");
    }
    if !matches!(r2, SocketOpResult::Ok(_)) {
        return TestResult::Fail("ns 200 dual-bind same port was rejected");
    }

    // Same ns (300) collides on the second bind.
    let s3 = SocketFile::with_protocol(AF_INET, SOCK_DGRAM, 0);
    s3.set_net_ns_id(300);
    let s4 = SocketFile::with_protocol(AF_INET, SOCK_DGRAM, 0);
    s4.set_net_ns_id(300);
    let r3 = s3.dispatch_op(SocketOp::Bind { addr: mk_addr() });
    let r4 = s4.dispatch_op(SocketOp::Bind { addr: mk_addr() });
    if !matches!(r3, SocketOpResult::Ok(_)) {
        return TestResult::Fail("ns 300 first bind failed");
    }
    if !matches!(r4, SocketOpResult::Err(_)) {
        return TestResult::Fail("same-ns second bind did NOT collide");
    }

    // Cleanup the registry entries this test left behind.
    s1.unregister();
    s2.unregister();
    s3.unregister();
    TestResult::Pass
}
#[cfg(feature = "container")]
kernel_test_in!("userspace", smoke_net_ns_dual_bind_same_port);

#[cfg(feature = "container")]
fn smoke_net_ns_loopback_delivery_and_final_teardown() -> TestResult {
    use crate::socket::{SockAddr, SocketFile, SocketOp, SocketOpResult, AF_INET, SOCK_DGRAM};

    crate::namespaces::__test_reset_all();
    let task = 0xB000_0901;
    crate::namespaces::unshare_net(task, Default::default());
    let namespace = crate::namespaces::current_net_ns(task).expect("namespace");
    let namespace_id = namespace.id();
    let receiver = SocketFile::with_protocol(AF_INET, SOCK_DGRAM, 0);
    receiver.set_net_namespace(namespace.clone());
    let sender = SocketFile::with_protocol(AF_INET, SOCK_DGRAM, 0);
    sender.set_net_namespace(namespace.clone());
    drop(namespace);

    let port = 19001u16;
    let loopback = u32::from_be_bytes([127, 0, 0, 1]);
    // A full sockaddr_in: `inet_bind_sk` / `ip4_datagram_connect` reject an
    // address shorter than sizeof(struct sockaddr_in).
    let addr: SockAddr = crate::socket::make_sockaddr_in(loopback, port);
    if !matches!(
        receiver.dispatch_op(SocketOp::Bind { addr: addr.clone() }),
        SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("namespace loopback bind failed");
    }
    if !matches!(
        sender.dispatch_op(SocketOp::Connect { addr: addr.clone() }),
        SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("namespace loopback connect failed");
    }
    if !matches!(
        sender.dispatch_op(SocketOp::Send {
            buf: b"namespace-loopback",
            flags: 0,
            addr: None,
        }),
        SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("namespace loopback send failed");
    }
    let mut received = [0u8; 32];
    if !matches!(
        receiver.dispatch_op(SocketOp::Recv {
            buf: &mut received,
            flags: 0,
        }),
        SocketOpResult::Received { n: 18, .. }
    ) || &received[..18] != b"namespace-loopback"
    {
        return TestResult::Fail("namespace loopback payload was not delivered");
    }

    narf_net::route::route_add(narf_net::route::Route {
        net_ns_id: namespace_id,
        dst: narf_net::route::Ipv4Net {
            addr: narf_net::ipv4::Ipv4Addr([198, 18, 0, 0]),
            prefix_len: 15,
        },
        gateway: None,
        iface: alloc::string::String::from("lo"),
        src_hint: Some(narf_net::ipv4::Ipv4Addr([127, 0, 0, 1])),
        metric: 0,
        scope: narf_net::route::Scope::Host,
        table: narf_net::route::TABLE_MAIN,
        protocol: narf_net::route::RTPROT_KERNEL,
    });
    crate::namespaces::release_task(task);
    if narf_net::route::route_list_in(namespace_id).is_empty() {
        return TestResult::Fail("live socket did not retain namespace state");
    }
    // Close both endpoints. The sender autobound on connect()
    // (`inet_autobind`), so it holds a port-table entry — and with it the
    // namespace — until unregistered, exactly like the bound receiver.
    receiver.unregister();
    sender.unregister();
    drop(receiver);
    drop(sender);
    if !narf_net::route::route_list_in(namespace_id).is_empty() {
        return TestResult::Fail("final namespace reference did not reclaim routes");
    }
    TestResult::Pass
}
#[cfg(feature = "container")]
kernel_test_in!(
    "userspace",
    smoke_net_ns_loopback_delivery_and_final_teardown
);

#[cfg(feature = "container")]
fn smoke_proc_net_table_lifetime() -> TestResult {
    use crate::abi_test_support::{with_setup, FAKE_TASK};
    use crate::socket::{SocketFile, AF_UNIX, SOCK_DGRAM};
    use narf_filesystem::procfs::{net, poll_once, ProcFs};
    use narf_filesystem::{FileOps, FsInstance};

    with_setup(|| {
        net::register_all();
        crate::namespaces::unshare_net(FAKE_TASK, Default::default());
        let namespace = crate::namespaces::current_net_ns(FAKE_TASK).ok_or("missing namespace")?;
        let weak = alloc::sync::Arc::downgrade(&namespace);
        drop(namespace);

        let dir = ProcFs
            .root()
            .lookup_dir("self")
            .and_then(|pid| pid.lookup_dir("net"))
            .ok_or("missing PID net directory")?;
        let names: alloc::vec::Vec<_> = dir.iter().map(|entry| entry.name).collect();
        for name in [
            "unix",
            "tcp",
            "udp",
            "raw",
            "tcp6",
            "udp6",
            "raw6",
            "arp",
            "route",
            "dev",
            "if_inet6",
            "ipv6_route",
            "igmp",
            "mcfilter",
            "igmp6",
            "mcfilter6",
            "anycast6",
            "snmp",
            "snmp6",
            "netstat",
            "sockstat",
            "sockstat6",
            "nf_conntrack",
        ] {
            if !names.iter().any(|entry| entry.as_ref() == name) || dir.lookup(name).is_none() {
                return Err("PID net directory omitted a registered table");
            }
        }
        let file = dir.lookup("unix").ok_or("missing Unix table")?;
        let socket = SocketFile::new(AF_UNIX, SOCK_DGRAM);
        let inode = alloc::format!("{:5}\n", socket.ino());
        let mut buf = [0; 512];
        if poll_once(file.read(0, &mut buf[..1])) != Some(Ok(1)) {
            return Err("first byte of namespace table was unreadable");
        }
        drop(socket);
        crate::namespaces::release_task(FAKE_TASK);
        if weak.upgrade().is_none() {
            return Err("open network table lost its namespace");
        }
        let tail = poll_once(file.read(1, &mut buf))
            .and_then(Result::ok)
            .ok_or("short read")?;
        if !buf[..tail].ends_with(inode.as_bytes()) {
            return Err("short read lost the original socket row");
        }
        let len = poll_once(file.read(0, &mut buf))
            .and_then(Result::ok)
            .ok_or("rewind")?;
        if buf[..len].ends_with(inode.as_bytes()) {
            return Err("rewind retained a closed socket");
        }
        drop(file);
        if weak.upgrade().is_some() {
            return Err("final close retained a retired namespace");
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!("userspace/socket", smoke_proc_net_table_lifetime);

/// `nf_conntrack_standalone_init_proc`: the connections of a network namespace
/// are for the root of the user namespace that it was made in, and for the
/// host's root where that one had no ids yet.
#[cfg(feature = "container")]
fn smoke_net_ns_files_have_its_root() -> TestResult {
    use crate::namespaces::{IdMapEntry, NetNamespace, UserNamespace};
    const ROOT: u32 = 100_000;
    let user = UserNamespace::new_child(UserNamespace::new_initial(), ROOT);
    let before = NetNamespace::new_with_loopback_in(Some(user.clone()), Default::default());
    let entries = || {
        alloc::vec![IdMapEntry {
            inner_start: 0,
            outer_start: ROOT,
            count: 10,
        }]
    };
    if user.write_uid_map(entries()).is_err() || user.write_gid_map(entries()).is_err() {
        return TestResult::Fail("writing the ID maps failed");
    }
    let after = NetNamespace::new_with_loopback_in(Some(user), Default::default());
    if (before.root_ids(), after.root_ids()) == ((0, 0), (ROOT, ROOT)) {
        TestResult::Pass
    } else {
        TestResult::Fail("a network namespace's files belong to somebody else")
    }
}
#[cfg(feature = "container")]
kernel_test_in!("userspace/socket", smoke_net_ns_files_have_its_root);

fn smoke_stack_admin_delegates_only_to_current_netlink_socket() -> TestResult {
    use narf_capabilities::{Cap, Invoke};
    use narf_net::{StackAttach, StackDaemon};

    const TASK: u64 = 0x4E45_544C;
    fn task_lookup() -> u64 {
        TASK
    }
    struct Cleanup;
    impl Drop for Cleanup {
        fn drop(&mut self) {
            crate::handlers::__test_reset_task_id_lookup();
        }
    }
    let _cleanup = Cleanup;

    let iface_name = "lo.userspace-admin-delegate";
    narf_scheduler::__reset_queues_for_test();
    narf_net::bypass::__reset_for_test();
    if narf_net::registry()
        .with_interface(iface_name, |_| ())
        .is_none()
    {
        let authority = narf_net::bootstrap_authority();
        if narf_net::register_loopback_named(&authority, iface_name).is_err() {
            return TestResult::Fail("failed to register delegation test interface");
        }
    }
    let iface = narf_net::registry()
        .with_handle(iface_name, |handle| *handle)
        .expect("registered interface handle");
    let request = StackAttach {
        iface,
        daemon: Cap::<StackDaemon, Invoke>::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)"),
    };
    let umem = match narf_net::bypass::Umem::register(8192, 2048) {
        Ok(umem) => umem,
        Err(_) => return TestResult::Skip("Umem::register NoMemory (no DMA in test env)"),
    };
    let parts = narf_net::bypass::XdpSocket::create(umem);
    let reply = match narf_net::stack::attach_registered(&request, parts.socket) {
        Ok(reply) => reply,
        Err(_) => return TestResult::Fail("registered stack attach failed"),
    };

    crate::install_task_id_lookup(task_lookup);
    crate::fd::__test_reset();
    let route = crate::socket::SocketFile::with_protocol(
        crate::socket::AF_NETLINK,
        crate::socket::SOCK_RAW,
        crate::socket::NETLINK_ROUTE,
    );
    let inet = crate::socket::SocketFile::new(crate::socket::AF_INET, crate::socket::SOCK_DGRAM);
    let generic = crate::socket::SocketFile::with_protocol(
        crate::socket::AF_NETLINK,
        crate::socket::SOCK_RAW,
        crate::socket::NETLINK_GENERIC,
    );
    let (route_fd, inet_fd, generic_fd) = crate::fd::with_table(TASK, |table| {
        let route_fd = table.open(crate::fd::FdEntry {
            ops: route.clone(),
            offset: 0,
            flags: 0,
            status_flags: 0,
        });
        let inet_fd = table.open(crate::fd::FdEntry {
            ops: inet,
            offset: 0,
            flags: 0,
            status_flags: 0,
        });
        let generic_fd = table.open(crate::fd::FdEntry {
            ops: generic.clone(),
            offset: 0,
            flags: 0,
            status_flags: 0,
        });
        (
            route_fd.expect("fixture fd"),
            inet_fd.expect("fixture fd"),
            generic_fd.expect("fixture fd"),
        )
    })
    .expect("current task fd table");

    if crate::delegate_stack_admin_to_route_socket(inet_fd, &reply)
        != Err(crate::socket::SockError::InvalidArg)
    {
        return TestResult::Fail("admin delegated to a non-route socket");
    }
    if crate::delegate_stack_admin_to_route_socket(route_fd, &reply).is_err() {
        return TestResult::Fail("route-socket admin delegation failed");
    }
    if !route.__test_has_netlink_admin() {
        return TestResult::Fail("route socket did not retain delegated admin");
    }
    if crate::delegate_stack_admin_to_generic_socket(route_fd, &reply)
        != Err(crate::socket::SockError::InvalidArg)
        || crate::delegate_stack_admin_to_route_socket(generic_fd, &reply)
            != Err(crate::socket::SockError::InvalidArg)
        || crate::delegate_stack_admin_to_generic_socket(inet_fd, &reply)
            != Err(crate::socket::SockError::InvalidArg)
    {
        return TestResult::Fail("launcher bridge accepted the wrong socket protocol");
    }
    if crate::delegate_stack_admin_to_generic_socket(generic_fd, &reply).is_err()
        || !generic.__test_has_netlink_admin()
    {
        return TestResult::Fail("generic socket did not retain delegated admin");
    }
    if crate::delegate_stack_admin_to_route_socket(route_fd + 1000, &reply)
        != Err(crate::socket::SockError::BadFd)
    {
        return TestResult::Fail("delegation escaped the current task fd table");
    }
    if crate::delegate_stack_admin_to_generic_socket(generic_fd + 1000, &reply)
        != Err(crate::socket::SockError::BadFd)
    {
        return TestResult::Fail("generic delegation escaped the current task fd table");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/netlink",
    smoke_stack_admin_delegates_only_to_current_netlink_socket
);

// ── AF_INET datagram sockets on the wire ─────────────────────────────────────

/// Frames the synthetic NIC captured, for the wire-UDP test below.
static UDP_TX_CAPTURE: narf_lib::sync::IrqSafeSpinLock<alloc::vec::Vec<alloc::vec::Vec<u8>>> =
    narf_lib::sync::IrqSafeSpinLock::new(alloc::vec::Vec::new());

fn udp_capture_send(frame: &[u8], _meta: narf_net::TxMeta) -> Result<(), ()> {
    UDP_TX_CAPTURE.lock().push(frame.to_vec());
    Ok(())
}

/// A userspace AF_INET datagram socket reaches the NETWORK, in both
/// directions.
///
/// `sendto` to an address no local socket owns used to look the peer up in
/// an in-kernel table and, finding nothing, `return SocketOpResult::Ok(len)`
/// — reporting every byte as written while the datagram went nowhere. TCP
/// has had a wired path (`SocketState::InetWired` into `tcp_stack`) all
/// along; UDP had no counterpart, so a userspace program could not send or
/// receive a datagram off-box at all.
fn smoke_socket_inet_dgram_reaches_the_wire() -> TestResult {
    const IFACE: &str = "udptest0";
    const LOCAL: [u8; 4] = [10, 7, 0, 2];
    const PEER: [u8; 4] = [10, 7, 0, 9];
    const LOCAL_PORT: u16 = 4242;
    const PEER_PORT: u16 = 5353;

    narf_net::iface::register(IFACE, [0x02, 0, 0, 0, 0, 0x07], udp_capture_send);
    narf_net::iface::set_default_ipv4(LOCAL, LOCAL);
    narf_net::iface::add_addr(IFACE, LOCAL, 24);
    // Seed ARP: the send path resolves without blocking, and an unresolved
    // neighbour would be dropped rather than queued.
    narf_net::arp_cache::insert(IFACE, PEER, [0x02, 0, 0, 0, 0, 0x09]);
    UDP_TX_CAPTURE.lock().clear();

    let sock = crate::socket::SocketFile::new(crate::socket::AF_INET, crate::socket::SOCK_DGRAM);
    let mut bind_addr: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    bind_addr.extend_from_slice(&LOCAL_PORT.to_be_bytes());
    bind_addr.extend_from_slice(&[0, 0, 0, 0]); // INADDR_ANY
    bind_addr.extend_from_slice(&[0; 8]); // sin_zero: a full sockaddr_in
    if !matches!(
        sock.dispatch_op(crate::socket::SocketOp::Bind {
            addr: crate::socket::SockAddr {
                family: crate::socket::AF_INET,
                body: bind_addr,
            },
        }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("bind failed");
    }

    // ── TX: a datagram for a remote peer must leave on the wire ──
    let mut to: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    to.extend_from_slice(&PEER_PORT.to_be_bytes());
    to.extend_from_slice(&PEER);
    to.extend_from_slice(&[0; 8]);
    let r = sock.dispatch_op(crate::socket::SocketOp::Send {
        buf: b"ping",
        flags: 0,
        addr: Some(crate::socket::SockAddr {
            family: crate::socket::AF_INET,
            body: to,
        }),
    });
    if !matches!(r, crate::socket::SocketOpResult::Ok(_)) {
        return TestResult::Fail("sendto to a remote peer failed");
    }
    let frames = UDP_TX_CAPTURE.lock().clone();
    if frames.is_empty() {
        return TestResult::Fail("sendto to a remote peer emitted no frame — silently dropped");
    }
    // Ethernet(14) + IPv4(20) + UDP(8); check the ports and payload landed.
    let f = &frames[0];
    if f.len() < 14 + 20 + 8 + 4 {
        return TestResult::Fail("captured frame is too short to be the datagram");
    }
    let udp = &f[34..];
    if u16::from_be_bytes([udp[0], udp[1]]) != LOCAL_PORT {
        return TestResult::Fail("datagram carries the wrong source port");
    }
    if u16::from_be_bytes([udp[2], udp[3]]) != PEER_PORT {
        return TestResult::Fail("datagram carries the wrong destination port");
    }
    if &udp[8..12] != b"ping" {
        return TestResult::Fail("datagram carries the wrong payload");
    }

    // ── RX: a datagram from the wire must reach the socket ──
    if !crate::socket::deliver_wire_datagram(
        sock.net_ns_id(),
        &PEER,
        PEER_PORT,
        &LOCAL,
        LOCAL_PORT,
        b"pong",
        0, // arrival interface unknown: matches any binding
        narf_net::udp_sock::RxIpMeta::default(),
    ) {
        return TestResult::Fail("a wire datagram was not delivered to the bound socket");
    }
    let mut out = [0u8; 32];
    match sock.dispatch_op(crate::socket::SocketOp::Recv {
        buf: &mut out,
        flags: 0,
    }) {
        crate::socket::SocketOpResult::Received { n, .. } if &out[..n] == b"pong" => {}
        _ => return TestResult::Fail("recv did not return the wire datagram"),
    }

    // A datagram for a port nobody bound is refused, so the net layer can
    // fall through to its own handling rather than silently swallowing it.
    if crate::socket::deliver_wire_datagram(
        sock.net_ns_id(),
        &PEER,
        PEER_PORT,
        &LOCAL,
        LOCAL_PORT + 1,
        b"nobody",
        0,
        narf_net::udp_sock::RxIpMeta::default(),
    ) {
        return TestResult::Fail("an unbound port must not accept a wire datagram");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_socket_inet_dgram_reaches_the_wire);

fn udp_bound_source_wire(mapped: bool) -> TestResult {
    use crate::socket::{SocketFile, SocketOp, SocketOpResult, AF_INET, AF_INET6, SOCK_DGRAM};
    const IFACE: &str = "udp-source-test0";
    const PRIMARY: [u8; 4] = [198, 18, 197, 2];
    const BOUND: [u8; 4] = [198, 18, 197, 3];
    const PEER: [u8; 4] = [198, 18, 197, 9];
    let address = |ip: [u8; 4], port| {
        if mapped {
            let mut v6 = [0; 16];
            v6[10..12].copy_from_slice(&[0xff, 0xff]);
            v6[12..].copy_from_slice(&ip);
            crate::socket::make_sockaddr_in6(v6, port)
        } else {
            build_sockaddr_in(u32::from_be_bytes(ip), port)
        }
    };
    narf_net::iface::register(IFACE, [2, 0, 0, 0, 0xc5, 2], udp_capture_send);
    narf_net::iface::add_addr(IFACE, PRIMARY, 24);
    narf_net::iface::add_addr(IFACE, BOUND, 24);
    narf_net::iface::set_link_state(IFACE, true);
    narf_net::arp_cache::insert(IFACE, PEER, [2, 0, 0, 0, 0xc5, 9]);
    UDP_TX_CAPTURE.lock().clear();
    let sock = SocketFile::new(if mapped { AF_INET6 } else { AF_INET }, SOCK_DGRAM);
    let result = (|| -> Result<(), &'static str> {
        if !matches!(
            sock.dispatch_op(SocketOp::Bind {
                addr: address(BOUND, 56767)
            }),
            SocketOpResult::Ok(0)
        ) {
            return Err("binding UDP to a local secondary address failed");
        }
        if !matches!(
            sock.dispatch_op(SocketOp::Send {
                buf: b"bound-source",
                flags: 0,
                addr: Some(address(PEER, 56768)),
            }),
            SocketOpResult::Ok(12)
        ) {
            return Err("bound-source UDP send failed");
        }
        let frames = UDP_TX_CAPTURE.lock();
        let frame = frames.last().ok_or("bound-source UDP emitted no frame")?;
        if frame.len() < 42 || frame[26..30] != BOUND || frame[30..34] != PEER {
            return Err("wire IPv4 source ignored bind and used the interface primary address");
        }
        Ok(())
    })();
    sock.unregister();
    narf_net::iface::unregister(IFACE);
    UDP_TX_CAPTURE.lock().clear();
    match result {
        Ok(()) => TestResult::Pass,
        Err(error) => TestResult::Fail(error),
    }
}

fn smoke_socket_udp_bound_source_reaches_wire() -> TestResult {
    udp_bound_source_wire(false)
}
kernel_test_in!(
    "userspace/socket_source",
    smoke_socket_udp_bound_source_reaches_wire
);

fn smoke_socket_udp_mapped_bound_source_reaches_wire() -> TestResult {
    udp_bound_source_wire(true)
}
kernel_test_in!(
    "userspace/socket_source",
    smoke_socket_udp_mapped_bound_source_reaches_wire
);

/// SO_BINDTODEVICE is enforced on RECEIVE, not just stored.
///
/// `compute_score` (`net/ipv4/udp.c:400`) drops a socket from consideration
/// entirely when it is bound to a different interface:
///
/// ```c
/// dev_match = udp_sk_bound_dev_eq(net, sk->sk_bound_dev_if, dif, sdif);
/// if (!dev_match)
///         return -1;
/// ```
///
/// Until the arrival interface was plumbed through the RX path there was
/// nothing to compare against, so a socket pinned to one NIC still received
/// traffic that came in on another — the isolation the option exists to
/// provide, silently absent.
fn smoke_socket_bindtodevice_filters_receive() -> TestResult {
    const IFACE_A: &str = "btdtest0";
    const IFACE_B: &str = "btdtest1";
    const LOCAL: [u8; 4] = [10, 8, 0, 2];
    const PEER: [u8; 4] = [10, 8, 0, 9];
    const PORT: u16 = 4343;

    narf_net::iface::register(IFACE_A, [0x02, 0, 0, 0, 1, 0], |_, _| Ok(()));
    narf_net::iface::register(IFACE_B, [0x02, 0, 0, 0, 1, 1], |_, _| Ok(()));
    let (Some(idx_a), Some(idx_b)) = (
        narf_net::iface::ifindex_of(IFACE_A),
        narf_net::iface::ifindex_of(IFACE_B),
    ) else {
        return TestResult::Skip("test interfaces did not register");
    };
    if idx_a == idx_b {
        return TestResult::Fail("the two test interfaces must have distinct indices");
    }

    let sock = crate::socket::SocketFile::new(crate::socket::AF_INET, crate::socket::SOCK_DGRAM);
    let mut bind_addr: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    bind_addr.extend_from_slice(&PORT.to_be_bytes());
    bind_addr.extend_from_slice(&[0, 0, 0, 0]);
    bind_addr.extend_from_slice(&[0; 8]);
    if !matches!(
        sock.dispatch_op(crate::socket::SocketOp::Bind {
            addr: crate::socket::SockAddr {
                family: crate::socket::AF_INET,
                body: bind_addr,
            },
        }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("bind failed");
    }
    // Pin the socket to interface A.
    if !matches!(
        sock.dispatch_op(crate::socket::SocketOp::SetSockOpt {
            level: crate::socket::SOL_SOCKET,
            name: crate::socket::SO_BINDTODEVICE,
            value: IFACE_A.as_bytes(),
        }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("SO_BINDTODEVICE to a live interface should succeed");
    }

    let ns = sock.net_ns_id();
    // Arriving on the WRONG interface: refused.
    if crate::socket::deliver_wire_datagram(
        ns,
        &PEER,
        9,
        &LOCAL,
        PORT,
        b"wrong",
        idx_b,
        narf_net::udp_sock::RxIpMeta::default(),
    ) {
        return TestResult::Fail("a datagram from another interface must not be delivered");
    }
    // Arriving on the RIGHT interface: delivered.
    if !crate::socket::deliver_wire_datagram(
        ns,
        &PEER,
        9,
        &LOCAL,
        PORT,
        b"right",
        idx_a,
        narf_net::udp_sock::RxIpMeta::default(),
    ) {
        return TestResult::Fail("a datagram from the bound interface must be delivered");
    }
    // An unknown arrival interface cannot contradict the binding.
    if !crate::socket::deliver_wire_datagram(
        ns,
        &PEER,
        9,
        &LOCAL,
        PORT,
        b"any",
        0,
        narf_net::udp_sock::RxIpMeta::default(),
    ) {
        return TestResult::Fail("an unknown arrival interface must still be delivered");
    }

    // Only the accepted datagrams are queued, in order.
    let mut out = [0u8; 32];
    for expect in [b"right".as_slice(), b"any".as_slice()] {
        match sock.dispatch_op(crate::socket::SocketOp::Recv {
            buf: &mut out,
            flags: 0,
        }) {
            crate::socket::SocketOpResult::Received { n, .. } if &out[..n] == expect => {}
            _ => return TestResult::Fail("queued datagrams do not match what was accepted"),
        }
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_socket_bindtodevice_filters_receive);

/// setsockopt of a read-only SOL_SOCKET option is ENOPROTOOPT, not EINVAL:
/// Linux `sk_setsockopt` (net/core/sock.c) — `case SO_TYPE: case
/// SO_PROTOCOL: case SO_DOMAIN: case SO_ERROR: return -ENOPROTOOPT;`.
fn smoke_socket_setsockopt_readonly_is_enoprotoopt() -> TestResult {
    use crate::socket::{SocketOp, SocketOpResult, SO_DOMAIN, SO_ERROR, SO_PROTOCOL, SO_TYPE};
    let sock = crate::socket::SocketFile::new(crate::socket::AF_INET, crate::socket::SOCK_STREAM);
    let one = 1u32.to_ne_bytes();
    for name in [SO_TYPE, SO_PROTOCOL, SO_DOMAIN, SO_ERROR] {
        let r = sock.dispatch_op(SocketOp::SetSockOpt {
            level: crate::socket::SOL_SOCKET,
            name,
            value: &one,
        });
        match r {
            SocketOpResult::Err(e) if e.errno() == crate::errno::ENOPROTOOPT as i32 => {}
            _ => return TestResult::Fail("setsockopt of a read-only option must be ENOPROTOOPT"),
        }
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_socket_setsockopt_readonly_is_enoprotoopt);

/// Kernel-TCP errnos cross into the socket layer unchanged, except that
/// EAGAIN / EPIPE / ENOTCONN fold into the variants callers act on (park,
/// SIGPIPE) — whose errno is still the same Linux value.
fn smoke_socket_stack_errno_passthrough() -> TestResult {
    use crate::errno;
    use crate::socket::SockError;
    for e in [
        errno::EAGAIN,
        errno::EPIPE,
        errno::ENOTCONN,
        errno::ECONNRESET,
        errno::ECONNREFUSED,
        errno::ETIMEDOUT,
        errno::EHOSTUNREACH,
        errno::ENETUNREACH,
        errno::EHOSTDOWN,
        errno::ENONET,
        errno::EPROTO,
    ] {
        if SockError::from_stack(e as i32).errno() != e as i32 {
            return TestResult::Fail("kernel-TCP errno changed crossing into SockError");
        }
    }
    if SockError::from_stack(errno::EAGAIN as i32) != SockError::WouldBlock
        || SockError::from_stack(errno::EPIPE as i32) != SockError::Pipe
    {
        return TestResult::Fail("EAGAIN / EPIPE must map to WouldBlock / Pipe");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_socket_stack_errno_passthrough);

// ── AF_BLUETOOTH L2CAP/RFCOMM channel sockets (issue #814) ──────────────
//
// Exercise the `SocketFile::dispatch_op` surface against a scripted
// fake bridge installed into `narf_filesystem::bluetooth`: the fake
// plays the pump's role (PSM registry, pending channels, staged
// inbound data, send recording) so the tests prove the socket state
// machine and the broker contract. The real pump is covered by the
// pump fixture tests in `narf-bluetooth` and the frame e2e fixture;
// this layer never touches a real controller.

/// Scripted fake for the L2CAP/RFCOMM bridge + HCI ioctl providers.
///
/// A scripted SCO link: (SCO handle, peer bdaddr, MTU, peer class).
type FakeScoLink = (u16, [u8; 6], u16, [u8; 3]);

struct FakeBt {
    /// The fixture controller's bdaddr (hci_dev_info bytes 10..16).
    dev_bdaddr: [u8; 6],
    /// Registered listeners: (dev, listener).
    registered: alloc::vec::Vec<(u16, narf_filesystem::bluetooth::BtListener)>,
    /// Security asked for a connected channel: (handle, local cid, level,
    /// whether the link is to be secured now).
    secured: alloc::vec::Vec<(u16, u16, u8, bool)>,
    /// What every channel's sends are said to wait for.
    sends_wait: bool,
    /// Peer-opened channels awaiting accept: (dev, psm, le, channel).
    pending: alloc::vec::Vec<(u16, u16, bool, narf_filesystem::bluetooth::BtPendingChannel)>,
    /// Peer-opened RFCOMM DLCs awaiting accept: (dev, channel, dlc).
    pending_rfcomm: alloc::vec::Vec<(u16, u8, narf_filesystem::bluetooth::BtPendingRfcomm)>,
    /// Claimed L2CAP channels: (handle, local cid).
    open: alloc::vec::Vec<(u16, u16)>,
    /// Claimed RFCOMM DLCs: (handle, local cid, dlci).
    open_rfcomm: alloc::vec::Vec<(u16, u16, u8)>,
    /// Staged inbound L2CAP SDUs: (handle, local cid, sdu).
    rx: alloc::vec::Vec<(u16, u16, alloc::vec::Vec<u8>)>,
    /// Staged inbound RFCOMM payloads: (handle, local cid, dlci, data).
    rx_rfcomm: alloc::vec::Vec<(u16, u16, u8, alloc::vec::Vec<u8>)>,
    /// Recorded L2CAP sends: (handle, local cid, payload).
    sent: alloc::vec::Vec<(u16, u16, alloc::vec::Vec<u8>)>,
    /// Recorded RFCOMM sends: (handle, local cid, dlci, payload).
    sent_rfcomm: alloc::vec::Vec<(u16, u16, u8, alloc::vec::Vec<u8>)>,
    /// Recorded L2CAP disconnects: (handle, local cid).
    disconnected: alloc::vec::Vec<(u16, u16)>,
    /// Recorded RFCOMM closes: (handle, local cid, dlci).
    closed_rfcomm: alloc::vec::Vec<(u16, u16, u8)>,
    /// Scripted outbound-connect outcomes, in call order:
    /// (dev, peer, psm, le, rfcomm, status). Each `bt_connect`
    /// call pops the first matching entry; no entry → Pending.
    connect_script: alloc::vec::Vec<(
        u16,
        [u8; 7],
        u16,
        bool,
        bool,
        narf_filesystem::bluetooth::BtConnectStatus,
    )>,
    /// Recorded outbound-connect calls: (dev, peer, psm, le, rfcomm).
    connect_calls: alloc::vec::Vec<(u16, [u8; 7], u16, bool, bool)>,
    /// Recorded outbound-connect cancels: (dev, peer, psm, le, rfcomm).
    connect_cancels: alloc::vec::Vec<(u16, [u8; 7], u16, bool, bool)>,
    /// Open SCO links: (handle, peer, mtu, dev_class).
    sco_links: alloc::vec::Vec<(u16, [u8; 6], u16, [u8; 3])>,
    /// Peer-initiated SCO links awaiting accept: (dev, link).
    sco_accept_pending: alloc::vec::Vec<(u16, FakeScoLink)>,
    /// SCO setups in flight: (dev, peer).
    sco_pending: alloc::vec::Vec<(u16, [u8; 6])>,
    /// Staged inbound SCO frames: (handle, payload).
    rx_sco: alloc::vec::Vec<(u16, alloc::vec::Vec<u8>)>,
    /// Recorded SCO sends: (handle, payload).
    sent_sco: alloc::vec::Vec<(u16, alloc::vec::Vec<u8>)>,
    /// Recorded SCO disconnects: handle.
    disconnected_sco: alloc::vec::Vec<u16>,
    /// When set, SCO connect reports NoPump (no transport).
    sco_no_pump: bool,
    /// SCO MTU the fake controller reports (64, like the pump fixture).
    sco_mtu: u16,
    /// Security level of each outbound-connect call.
    connect_levels: alloc::vec::Vec<u8>,
    /// What the fake reports of any link.
    link: narf_filesystem::bluetooth::BtLinkState,
    /// Whether any channel takes another send.
    writable: bool,
    /// Buffer sizes sockets gave their channel: (handle, CID, DLCI, sizes).
    buffers: alloc::vec::Vec<(u16, u16, u8, narf_filesystem::bluetooth::BtBuffers)>,
}

impl FakeBt {
    const fn new() -> Self {
        Self {
            dev_bdaddr: [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5],
            registered: alloc::vec::Vec::new(),
            secured: alloc::vec::Vec::new(),
            sends_wait: false,
            pending: alloc::vec::Vec::new(),
            pending_rfcomm: alloc::vec::Vec::new(),
            open: alloc::vec::Vec::new(),
            open_rfcomm: alloc::vec::Vec::new(),
            rx: alloc::vec::Vec::new(),
            rx_rfcomm: alloc::vec::Vec::new(),
            sent: alloc::vec::Vec::new(),
            sent_rfcomm: alloc::vec::Vec::new(),
            disconnected: alloc::vec::Vec::new(),
            closed_rfcomm: alloc::vec::Vec::new(),
            connect_script: alloc::vec::Vec::new(),
            connect_calls: alloc::vec::Vec::new(),
            connect_cancels: alloc::vec::Vec::new(),
            sco_links: alloc::vec::Vec::new(),
            sco_accept_pending: alloc::vec::Vec::new(),
            sco_pending: alloc::vec::Vec::new(),
            rx_sco: alloc::vec::Vec::new(),
            sent_sco: alloc::vec::Vec::new(),
            disconnected_sco: alloc::vec::Vec::new(),
            sco_no_pump: false,
            sco_mtu: 64,
            connect_levels: alloc::vec::Vec::new(),
            link: narf_filesystem::bluetooth::BtLinkState {
                sec_level: narf_filesystem::bluetooth::BT_SECURITY_MEDIUM,
                key_size: 16,
            },
            writable: true,
            buffers: alloc::vec::Vec::new(),
        }
    }
}

static FAKE_BT: IrqSafeSpinLock<FakeBt> = IrqSafeSpinLock::new(FakeBt::new());

fn fake_bt_hci_dev_count() -> usize {
    1
}

fn fake_bt_hci_dev_info(dev: u16) -> Option<alloc::vec::Vec<u8>> {
    if dev != 0 {
        return None;
    }
    let mut info = alloc::vec![0u8; 24];
    info[0..2].copy_from_slice(&0u16.to_le_bytes());
    info[2..10].copy_from_slice(b"hci0\0\0\0\0");
    info[10..16].copy_from_slice(&FAKE_BT.lock().dev_bdaddr);
    info[16..20].copy_from_slice(&1u32.to_le_bytes());
    Some(info)
}

fn fake_bt_hci_dev_power(_dev: u16, _on: bool) -> bool {
    true
}

/// Whether two listeners are for the same service.
fn fake_bt_same_service(
    a: &narf_filesystem::bluetooth::BtListener,
    b: &narf_filesystem::bluetooth::BtListener,
) -> bool {
    (a.psm, a.le, a.rfcomm) == (b.psm, b.le, b.rfcomm)
}

fn fake_bt_register_psm(
    dev: u16,
    listener: narf_filesystem::bluetooth::BtListener,
) -> narf_filesystem::bluetooth::BtRegisterStatus {
    use narf_filesystem::bluetooth::BtRegisterStatus;
    if !listener.rfcomm && (listener.psm == 0x0001 || listener.psm == 0x0003) {
        return BtRegisterStatus::InUse;
    }
    let mut fake = FAKE_BT.lock();
    if fake
        .registered
        .iter()
        .any(|(d, l)| *d == dev && fake_bt_same_service(l, &listener))
    {
        return BtRegisterStatus::InUse;
    }
    fake.registered.push((dev, listener));
    BtRegisterStatus::Registered
}

fn fake_bt_unregister_psm(dev: u16, listener: narf_filesystem::bluetooth::BtListener) {
    FAKE_BT
        .lock()
        .registered
        .retain(|(d, l)| !(*d == dev && fake_bt_same_service(l, &listener)));
}

fn fake_bt_update_listener(dev: u16, listener: narf_filesystem::bluetooth::BtListener) {
    for (d, l) in FAKE_BT.lock().registered.iter_mut() {
        if *d == dev && fake_bt_same_service(l, &listener) {
            *l = listener;
        }
    }
}

fn fake_bt_link_state(
    _dev: u16,
    _handle: u16,
    _cid: u16,
) -> Option<narf_filesystem::bluetooth::BtLinkState> {
    Some(FAKE_BT.lock().link)
}

fn fake_bt_secure_channel(_dev: u16, handle: u16, cid: u16, level: u8, ask: bool) {
    FAKE_BT.lock().secured.push((handle, cid, level, ask));
}

fn fake_bt_sends_wait(_dev: u16, _handle: u16, _cid: u16, _dlci: u8) -> bool {
    FAKE_BT.lock().sends_wait
}

fn fake_bt_take_pending_channel(
    dev: u16,
    psm: u16,
    le: bool,
) -> Option<narf_filesystem::bluetooth::BtPendingChannel> {
    let mut fake = FAKE_BT.lock();
    let idx = fake
        .pending
        .iter()
        .position(|(d, p, l, _)| *d == dev && *p == psm && *l == le)?;
    let (_, _, _, ch) = fake.pending.remove(idx);
    fake.open.push((ch.0, ch.1));
    Some(ch)
}

fn fake_bt_pending_channel(dev: u16, psm: u16, le: bool) -> bool {
    FAKE_BT
        .lock()
        .pending
        .iter()
        .any(|(d, p, l, _)| *d == dev && *p == psm && *l == le)
}

fn fake_bt_send_channel(
    _dev: u16,
    handle: u16,
    cid: u16,
    payload: &[u8],
) -> Result<usize, narf_filesystem::bluetooth::BtSendError> {
    use narf_filesystem::bluetooth::BtSendError;
    let mut fake = FAKE_BT.lock();
    if !fake.open.iter().any(|(h, c)| *h == handle && *c == cid) {
        return Err(BtSendError::NoChannel);
    }
    fake.sent.push((handle, cid, payload.to_vec()));
    Ok(payload.len())
}

fn fake_bt_drain_channel(
    _dev: u16,
    handle: u16,
    cid: u16,
) -> Option<alloc::vec::Vec<alloc::vec::Vec<u8>>> {
    let mut fake = FAKE_BT.lock();
    if !fake.open.iter().any(|(h, c)| *h == handle && *c == cid) {
        return None;
    }
    let mut out = alloc::vec::Vec::new();
    fake.rx.retain(|(h, c, p)| {
        if *h == handle && *c == cid {
            out.push(p.clone());
            false
        } else {
            true
        }
    });
    Some(out)
}

fn fake_bt_channel_ready(
    _dev: u16,
    handle: u16,
    cid: u16,
    dlci: u8,
) -> Option<narf_filesystem::bluetooth::BtChannelReady> {
    let fake = FAKE_BT.lock();
    let dlc = (handle, cid, dlci);
    let (open, readable) = if dlci == 0 {
        (
            fake.open.contains(&(handle, cid)),
            fake.rx.iter().any(|(h, c, _)| (*h, *c) == (handle, cid)),
        )
    } else {
        (
            fake.open_rfcomm.contains(&dlc),
            fake.rx_rfcomm
                .iter()
                .any(|(h, c, d, _)| (*h, *c, *d) == dlc),
        )
    };
    open.then_some(narf_filesystem::bluetooth::BtChannelReady {
        readable,
        writable: fake.writable,
    })
}

fn fake_bt_set_buffers(
    _dev: u16,
    handle: u16,
    cid: u16,
    dlci: u8,
    buffers: narf_filesystem::bluetooth::BtBuffers,
) {
    FAKE_BT.lock().buffers.push((handle, cid, dlci, buffers));
}

fn fake_bt_disconnect_channel(_dev: u16, handle: u16, cid: u16) -> bool {
    let mut fake = FAKE_BT.lock();
    let was_open = fake.open.iter().any(|(h, c)| *h == handle && *c == cid);
    fake.open.retain(|(h, c)| !(*h == handle && *c == cid));
    fake.disconnected.push((handle, cid));
    was_open
}

fn fake_bt_take_pending_rfcomm(
    dev: u16,
    channel: u8,
) -> Option<narf_filesystem::bluetooth::BtPendingRfcomm> {
    let mut fake = FAKE_BT.lock();
    let idx = fake
        .pending_rfcomm
        .iter()
        .position(|(d, c, _)| *d == dev && *c == channel)?;
    let (_, _, dlc) = fake.pending_rfcomm.remove(idx);
    fake.open_rfcomm.push((dlc.0, dlc.1, dlc.3));
    Some(dlc)
}

fn fake_bt_pending_rfcomm(dev: u16, channel: u8) -> bool {
    FAKE_BT
        .lock()
        .pending_rfcomm
        .iter()
        .any(|(d, c, _)| *d == dev && *c == channel)
}

fn fake_bt_send_rfcomm(
    _dev: u16,
    handle: u16,
    cid: u16,
    dlci: u8,
    payload: &[u8],
) -> Result<usize, narf_filesystem::bluetooth::BtSendError> {
    use narf_filesystem::bluetooth::BtSendError;
    let mut fake = FAKE_BT.lock();
    if !fake
        .open_rfcomm
        .iter()
        .any(|(h, c, d)| *h == handle && *c == cid && *d == dlci)
    {
        return Err(BtSendError::NoChannel);
    }
    fake.sent_rfcomm.push((handle, cid, dlci, payload.to_vec()));
    Ok(payload.len())
}

fn fake_bt_drain_rfcomm(
    _dev: u16,
    handle: u16,
    cid: u16,
    dlci: u8,
) -> Option<alloc::vec::Vec<alloc::vec::Vec<u8>>> {
    let mut fake = FAKE_BT.lock();
    if !fake
        .open_rfcomm
        .iter()
        .any(|(h, c, d)| *h == handle && *c == cid && *d == dlci)
    {
        return None;
    }
    let mut out = alloc::vec::Vec::new();
    fake.rx_rfcomm.retain(|(h, c, d, p)| {
        if *h == handle && *c == cid && *d == dlci {
            out.push(p.clone());
            false
        } else {
            true
        }
    });
    Some(out)
}

fn fake_bt_close_rfcomm(_dev: u16, handle: u16, cid: u16, dlci: u8) -> bool {
    let mut fake = FAKE_BT.lock();
    let was_open = fake
        .open_rfcomm
        .iter()
        .any(|(h, c, d)| *h == handle && *c == cid && *d == dlci);
    fake.open_rfcomm
        .retain(|(h, c, d)| !(*h == handle && *c == cid && *d == dlci));
    fake.closed_rfcomm.push((handle, cid, dlci));
    was_open
}

/// Outbound-connect fake (#1532): pop the first scripted outcome
/// for this open (default Pending), recording the call. An Open
/// outcome claims the channel in the fake, so send/recv work
/// after connect().
fn fake_bt_connect(
    dev: u16,
    peer: [u8; 7],
    psm: u16,
    le: bool,
    rfcomm: bool,
    sec_level: u8,
) -> narf_filesystem::bluetooth::BtConnectStatus {
    use narf_filesystem::bluetooth::BtConnectStatus;
    let mut fake = FAKE_BT.lock();
    fake.connect_calls.push((dev, peer, psm, le, rfcomm));
    fake.connect_levels.push(sec_level);
    let idx = fake.connect_script.iter().position(|(d, p, s, l, r, _)| {
        *d == dev && *p == peer && *s == psm && *l == le && *r == rfcomm
    });
    match idx {
        Some(i) => {
            let (_, _, _, _, _, st) = fake.connect_script.remove(i);
            match st {
                BtConnectStatus::Open((h, local, _, _)) => {
                    fake.open.push((h, local));
                }
                BtConnectStatus::OpenRfcomm((h, local, _, dlci, _)) => {
                    fake.open_rfcomm.push((h, local, dlci));
                }
                _ => {}
            }
            st
        }
        None => BtConnectStatus::Pending,
    }
}

/// Whether a scripted Open outcome awaits for this open
/// (non-consuming peek, mirroring the pump's `connect_ready`).
fn fake_bt_connect_ready(dev: u16, peer: [u8; 7], psm: u16, le: bool, rfcomm: bool) -> bool {
    use narf_filesystem::bluetooth::BtConnectStatus;
    FAKE_BT
        .lock()
        .connect_script
        .iter()
        .any(|(d, p, s, l, r, st)| {
            *d == dev
                && *p == peer
                && *s == psm
                && *l == le
                && *r == rfcomm
                && matches!(
                    st,
                    BtConnectStatus::Open(_) | BtConnectStatus::OpenRfcomm(_)
                )
        })
}

/// Cancel a scripted outbound open (#1532): drop its scripted
/// outcomes and record the cancel. `true` when a scripted outcome
/// was dropped, `false` when nothing was in flight.
fn fake_bt_cancel_connect(dev: u16, peer: [u8; 7], psm: u16, le: bool, rfcomm: bool) -> bool {
    let mut fake = FAKE_BT.lock();
    fake.connect_cancels.push((dev, peer, psm, le, rfcomm));
    let before = fake.connect_script.len();
    fake.connect_script.retain(|(d, p, s, l, r, _)| {
        !(*d == dev && *p == peer && *s == psm && *l == le && *r == rfcomm)
    });
    fake.connect_script.len() != before
}

/// SCO connect: NoPump when the fixture says so, AlreadyConnected
/// for a live link, Pending (and a recorded in-flight setup) else.
/// Re-entering while the setup is in flight stays Pending.
fn fake_bt_sco_connect(
    dev: u16,
    peer: [u8; 6],
    _voice_setting: u16,
) -> narf_filesystem::bluetooth::BtScoConnectResult {
    use narf_filesystem::bluetooth::BtScoConnectResult;
    let mut fake = FAKE_BT.lock();
    if fake.sco_no_pump {
        return BtScoConnectResult::NoPump;
    }
    if fake.sco_links.iter().any(|(_, p, _, _)| *p == peer) {
        return BtScoConnectResult::AlreadyConnected;
    }
    if fake
        .sco_pending
        .iter()
        .any(|(d, p)| *d == dev && *p == peer)
    {
        return BtScoConnectResult::Pending;
    }
    fake.sco_pending.push((dev, peer));
    BtScoConnectResult::Pending
}

/// SCO connect status: the first poll after the setup completes
/// the link (handle 0x0043, the fixture SCO MTU, the peer's class
/// from its inquiry record); a later poll re-reports the live
/// link; no pending setup and no link is Aborted.
fn fake_bt_sco_connect_status(
    dev: u16,
    peer: [u8; 6],
) -> narf_filesystem::bluetooth::BtScoConnectResult {
    use narf_filesystem::bluetooth::BtScoConnectResult;
    let mut fake = FAKE_BT.lock();
    if fake.sco_no_pump {
        return BtScoConnectResult::NoPump;
    }
    if let Some((handle, mtu, dev_class)) = fake
        .sco_links
        .iter()
        .find(|(_, p, _, _)| *p == peer)
        .map(|(h, _, m, c)| (*h, *m, *c))
    {
        return BtScoConnectResult::Connected {
            handle,
            mtu,
            dev_class,
        };
    }
    if fake
        .sco_pending
        .iter()
        .any(|(d, p)| *d == dev && *p == peer)
    {
        fake.sco_pending.retain(|(d, p)| !(*d == dev && *p == peer));
        let mtu = fake.sco_mtu;
        fake.sco_links.push((0x0043, peer, mtu, [0x10, 0x01, 0x00]));
        return BtScoConnectResult::Connected {
            handle: 0x0043,
            mtu,
            dev_class: [0x10, 0x01, 0x00],
        };
    }
    BtScoConnectResult::Aborted
}

fn fake_bt_send_sco(
    _dev: u16,
    handle: u16,
    payload: &[u8],
) -> Result<usize, narf_filesystem::bluetooth::BtSendError> {
    use narf_filesystem::bluetooth::BtSendError;
    let mut fake = FAKE_BT.lock();
    let Some((_, _, mtu, _)) = fake
        .sco_links
        .iter()
        .find(|(h, _, _, _)| *h == handle)
        .copied()
    else {
        return Err(BtSendError::NoChannel);
    };
    if payload.len() > mtu as usize {
        return Err(BtSendError::TooBig);
    }
    fake.sent_sco.push((handle, payload.to_vec()));
    Ok(payload.len())
}

fn fake_bt_drain_sco(_dev: u16, handle: u16) -> Option<alloc::vec::Vec<alloc::vec::Vec<u8>>> {
    let mut fake = FAKE_BT.lock();
    if !fake.sco_links.iter().any(|(h, _, _, _)| *h == handle) {
        return None;
    }
    let mut out = alloc::vec::Vec::new();
    fake.rx_sco.retain(|(h, p)| {
        if *h == handle {
            out.push(p.clone());
            false
        } else {
            true
        }
    });
    Some(out)
}

fn fake_bt_sco_rx_pending(_dev: u16, handle: u16) -> bool {
    let fake = FAKE_BT.lock();
    fake.sco_links.iter().any(|(h, _, _, _)| *h == handle)
        && fake.rx_sco.iter().any(|(h, _)| *h == handle)
}

fn fake_bt_disconnect_sco(_dev: u16, handle: u16) -> bool {
    let mut fake = FAKE_BT.lock();
    let was_open = fake.sco_links.iter().any(|(h, _, _, _)| *h == handle);
    fake.sco_links.retain(|(h, _, _, _)| *h != handle);
    if was_open {
        fake.disconnected_sco.push(handle);
    }
    was_open
}

fn fake_bt_sco_cancel_connect(_dev: u16, peer: [u8; 6]) {
    FAKE_BT.lock().sco_pending.retain(|(_, p)| *p != peer);
}

/// Script a peer-initiated SCO link awaiting accept (handle,
/// peer, the fixture SCO MTU, the peer's class from its inquiry
/// record).
fn fake_bt_script_sco_link(handle: u16, peer: [u8; 6]) {
    let mut fake = FAKE_BT.lock();
    let mtu = fake.sco_mtu;
    fake.sco_accept_pending
        .push((0, (handle, peer, mtu, [0x10, 0x01, 0x00])));
}

/// SCO accept: claim the oldest scripted peer-initiated link on
/// `dev`. The claimed link joins the open links so the accepted
/// socket's send/recv/drain reach it.
fn fake_bt_take_pending_sco(dev: u16) -> Option<FakeScoLink> {
    let mut fake = FAKE_BT.lock();
    let idx = fake
        .sco_accept_pending
        .iter()
        .position(|(d, _)| *d == dev)?;
    let (_, link) = fake.sco_accept_pending.remove(idx);
    if !fake.sco_links.iter().any(|(h, _, _, _)| *h == link.0) {
        fake.sco_links.push(link);
    }
    Some(link)
}

fn fake_bt_pending_sco(dev: u16) -> bool {
    FAKE_BT
        .lock()
        .sco_accept_pending
        .iter()
        .any(|(d, _)| *d == dev)
}

/// The Bluetooth providers [`install_fake_bt_bridge`] replaced, put back
/// when the test ends. Without it the fake's one controller outlived the
/// test, and an `AF_BLUETOOTH` test linked after it counted a controller
/// where QEMU has none.
#[must_use]
struct FakeBtBridge(narf_filesystem::bluetooth::ProviderSnapshot);

impl Drop for FakeBtBridge {
    fn drop(&mut self) {
        narf_filesystem::bluetooth::__test_restore_providers(self.0);
    }
}

/// Reset the fake and install it as the bridge + HCI providers until the
/// returned guard drops.
fn install_fake_bt_bridge() -> FakeBtBridge {
    let saved = narf_filesystem::bluetooth::__test_snapshot_providers();
    *FAKE_BT.lock() = FakeBt::new();
    narf_filesystem::bluetooth::install_hci_ioctl_handlers(
        fake_bt_hci_dev_count,
        fake_bt_hci_dev_info,
        fake_bt_hci_dev_power,
    );
    narf_filesystem::bluetooth::install_bt_l2cap_handlers(
        fake_bt_register_psm,
        fake_bt_unregister_psm,
        fake_bt_take_pending_channel,
        fake_bt_pending_channel,
        fake_bt_send_channel,
        fake_bt_drain_channel,
        fake_bt_disconnect_channel,
    );
    narf_filesystem::bluetooth::install_bt_rfcomm_handlers(
        fake_bt_take_pending_rfcomm,
        fake_bt_pending_rfcomm,
        fake_bt_send_rfcomm,
        fake_bt_drain_rfcomm,
        fake_bt_close_rfcomm,
    );
    narf_filesystem::bluetooth::install_bt_channel_handlers(
        fake_bt_channel_ready,
        fake_bt_set_buffers,
    );
    narf_filesystem::bluetooth::install_bt_connect_handlers(
        fake_bt_connect,
        fake_bt_connect_ready,
        fake_bt_cancel_connect,
    );
    narf_filesystem::bluetooth::install_bt_link_handlers(
        fake_bt_update_listener,
        fake_bt_link_state,
        fake_bt_secure_channel,
        fake_bt_sends_wait,
    );
    narf_filesystem::bluetooth::install_bt_sco_handlers(
        fake_bt_sco_connect,
        fake_bt_sco_connect_status,
        fake_bt_send_sco,
        fake_bt_drain_sco,
        fake_bt_sco_rx_pending,
        fake_bt_disconnect_sco,
        fake_bt_sco_cancel_connect,
        fake_bt_take_pending_sco,
        fake_bt_pending_sco,
    );
    FakeBtBridge(saved)
}

/// Script one outbound-connect outcome for the next matching
/// `connect()` call (#1532).
fn fake_bt_script_connect(
    dev: u16,
    peer: [u8; 7],
    psm: u16,
    le: bool,
    rfcomm: bool,
    status: narf_filesystem::bluetooth::BtConnectStatus,
) {
    FAKE_BT
        .lock()
        .connect_script
        .push((dev, peer, psm, le, rfcomm, status));
}

/// Script a peer-opened LE/BR-EDR channel for `psm` (peer bdaddr
/// B0:B1:B2:B3:B4:B5, address type 1 for LE).
fn fake_bt_script_channel(psm: u16, le: bool, handle: u16, local_cid: u16, peer_cid: u16) {
    FAKE_BT.lock().pending.push((
        0,
        psm,
        le,
        (
            handle,
            local_cid,
            peer_cid,
            [1, 0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5],
        ),
    ));
}

/// Script a peer-opened RFCOMM DLC for `channel` (DLCI `2*channel+1`).
fn fake_bt_script_rfcomm(channel: u8, handle: u16, local_cid: u16, peer_cid: u16, dlci: u8) {
    FAKE_BT.lock().pending_rfcomm.push((
        0,
        channel,
        (
            handle,
            local_cid,
            peer_cid,
            dlci,
            [0, 0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5],
        ),
    ));
}

fn fake_bt_stage_rx(handle: u16, cid: u16, payload: &[u8]) {
    FAKE_BT.lock().rx.push((handle, cid, payload.to_vec()));
}

fn fake_bt_stage_rfcomm_rx(handle: u16, cid: u16, dlci: u8, payload: &[u8]) {
    FAKE_BT
        .lock()
        .rx_rfcomm
        .push((handle, cid, dlci, payload.to_vec()));
}

fn fake_bt_stage_sco_rx(handle: u16, payload: &[u8]) {
    FAKE_BT.lock().rx_sco.push((handle, payload.to_vec()));
}

fn bt_l2cap_addr(psm: u16, bdaddr: [u8; 6], addr_type: u8) -> crate::socket::SockAddr {
    let mut body = alloc::vec![];
    body.extend_from_slice(&psm.to_le_bytes());
    body.extend_from_slice(&bdaddr);
    body.extend_from_slice(&0u16.to_le_bytes());
    body.push(addr_type);
    crate::socket::SockAddr {
        family: crate::socket::AF_BLUETOOTH,
        body,
    }
}

fn bt_rfcomm_addr(bdaddr: [u8; 6], channel: u8) -> crate::socket::SockAddr {
    let mut body = alloc::vec![];
    body.extend_from_slice(&bdaddr);
    body.push(channel);
    crate::socket::SockAddr {
        family: crate::socket::AF_BLUETOOTH,
        body,
    }
}

/// SCO peer address: `sockaddr_sco` body is just the 6-byte bdaddr.
fn bt_sco_addr(bdaddr: [u8; 6]) -> crate::socket::SockAddr {
    crate::socket::SockAddr {
        family: crate::socket::AF_BLUETOOTH,
        body: bdaddr.to_vec(),
    }
}

/// L2CAP LE CoC: bind → listen → accept (EAGAIN, then a scripted
/// peer open) → getpeername → recv a staged SDU → send → shutdown
/// disconnects. The send/recv cross the broker into the fake.
fn smoke_bt_l2cap_listen_accept_send_recv() -> TestResult {
    let _bridge = install_fake_bt_bridge();
    let server =
        crate::socket::SocketFile::new(crate::socket::AF_BLUETOOTH, crate::socket::SOCK_STREAM);
    let addr = bt_l2cap_addr(0x0080, [0; 6], 1);
    if !matches!(
        server.dispatch_op(crate::socket::SocketOp::Bind { addr }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("L2CAP bind failed");
    }
    if !matches!(
        server.dispatch_op(crate::socket::SocketOp::Listen { backlog: 8 }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("L2CAP listen failed");
    }
    if !matches!(
        server.dispatch_op(crate::socket::SocketOp::Accept),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::WouldBlock)
    ) {
        return TestResult::Fail("accept with no pending channel should be EAGAIN");
    }
    fake_bt_script_channel(0x0080, true, 0x0041, 0x0040, 0x0041);
    let child = match server.dispatch_op(crate::socket::SocketOp::Accept) {
        crate::socket::SocketOpResult::Accepted { socket, peer } => {
            let mut expected = alloc::vec![];
            expected.extend_from_slice(&0x0080u16.to_le_bytes());
            expected.extend_from_slice(&[0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5]);
            expected.extend_from_slice(&0x0041u16.to_le_bytes());
            expected.push(1);
            match peer {
                Some(crate::socket::SockAddr { family, body })
                    if family == crate::socket::AF_BLUETOOTH && body == expected => {}
                _ => return TestResult::Fail("accept peer sockaddr mismatch"),
            }
            socket
        }
        _ => return TestResult::Fail("accept did not return Accepted"),
    };
    match child.dispatch_op(crate::socket::SocketOp::GetPeerName) {
        crate::socket::SocketOpResult::Addr(addr) if addr.body.len() == 11 => {}
        _ => return TestResult::Fail("getpeername failed on accepted channel"),
    }
    fake_bt_stage_rx(0x0041, 0x0040, b"ping");
    let mut out = [0u8; 16];
    match child.dispatch_op(crate::socket::SocketOp::Recv {
        buf: &mut out,
        flags: 0,
    }) {
        crate::socket::SocketOpResult::Received { n, .. } if n == 4 && &out[..4] == b"ping" => {}
        _ => return TestResult::Fail("recv did not return the staged SDU"),
    }
    if !matches!(
        child.dispatch_op(crate::socket::SocketOp::Recv {
            buf: &mut out,
            flags: 0,
        }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::WouldBlock)
    ) {
        return TestResult::Fail("recv on empty channel should be EAGAIN");
    }
    match child.dispatch_op(crate::socket::SocketOp::Send {
        buf: b"pong",
        flags: 0,
        addr: None,
    }) {
        crate::socket::SocketOpResult::Ok(4) => {}
        _ => return TestResult::Fail("send did not report 4 bytes"),
    }
    if FAKE_BT.lock().sent != alloc::vec![(0x0041u16, 0x0040u16, b"pong".to_vec())] {
        return TestResult::Fail("send did not reach the fake bridge");
    }
    if !matches!(
        child.dispatch_op(crate::socket::SocketOp::Shutdown { how: 0 }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("shutdown failed");
    }
    if !FAKE_BT
        .lock()
        .disconnected
        .contains(&(0x0041u16, 0x0040u16))
    {
        return TestResult::Fail("shutdown did not disconnect the channel");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_bt_l2cap_listen_accept_send_recv);

/// L2CAP listen/accept/send/recv/connect error paths: unbound
/// listen, unlistened accept, send/recv without a channel,
/// connect() (in flight — #1532, EINPROGRESS until the peer
/// answers), unroutable bdaddr, service PSM, and a second
/// listener on the same PSM.
fn smoke_bt_l2cap_listen_errors() -> TestResult {
    let _bridge = install_fake_bt_bridge();
    let s = crate::socket::SocketFile::new(crate::socket::AF_BLUETOOTH, crate::socket::SOCK_STREAM);
    if !matches!(
        s.dispatch_op(crate::socket::SocketOp::Listen { backlog: 8 }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::BadFdState)
    ) {
        return TestResult::Fail("listen without bind should be EBADFD");
    }
    if !matches!(
        s.dispatch_op(crate::socket::SocketOp::Accept),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::BadFdState)
    ) {
        return TestResult::Fail("accept without listen should be EBADFD");
    }
    let mut out = [0u8; 8];
    if !matches!(
        s.dispatch_op(crate::socket::SocketOp::Send {
            buf: b"x",
            flags: 0,
            addr: None,
        }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::NotConnected)
    ) {
        return TestResult::Fail("send without a channel should be ENOTCONN");
    }
    if !matches!(
        s.dispatch_op(crate::socket::SocketOp::Recv {
            buf: &mut out,
            flags: 0,
        }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::NotConnected)
    ) {
        return TestResult::Fail("recv without a channel should be ENOTCONN");
    }
    let addr = bt_l2cap_addr(0x0080, [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5], 1);
    if !matches!(
        s.dispatch_op(crate::socket::SocketOp::Connect { addr }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::InProgress)
    ) {
        return TestResult::Fail("connect should be EINPROGRESS while the open is in flight");
    }
    // Unroutable local bdaddr: no controller — ENODEV.
    let s2 =
        crate::socket::SocketFile::new(crate::socket::AF_BLUETOOTH, crate::socket::SOCK_STREAM);
    let addr = bt_l2cap_addr(0x0080, [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5], 1);
    if !matches!(
        s2.dispatch_op(crate::socket::SocketOp::Bind { addr }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("bind for the unroutable-addr case failed");
    }
    if !matches!(
        s2.dispatch_op(crate::socket::SocketOp::Listen { backlog: 8 }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::NoDevice)
    ) {
        return TestResult::Fail("listen on an unroutable bdaddr should be ENODEV");
    }
    // Service PSM (SDP 0x0001): EADDRINUSE.
    let s3 =
        crate::socket::SocketFile::new(crate::socket::AF_BLUETOOTH, crate::socket::SOCK_STREAM);
    let addr = bt_l2cap_addr(0x0001, [0; 6], 0);
    if !matches!(
        s3.dispatch_op(crate::socket::SocketOp::Bind { addr }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("bind for the service-PSM case failed");
    }
    if !matches!(
        s3.dispatch_op(crate::socket::SocketOp::Listen { backlog: 8 }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::AddrInUse)
    ) {
        return TestResult::Fail("listen on SDP PSM 0x0001 should be EADDRINUSE");
    }
    // Second listener on the same PSM: EADDRINUSE.
    let s4 =
        crate::socket::SocketFile::new(crate::socket::AF_BLUETOOTH, crate::socket::SOCK_STREAM);
    let addr = bt_l2cap_addr(0x0080, [0; 6], 1);
    if !matches!(
        s4.dispatch_op(crate::socket::SocketOp::Bind { addr }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("bind for the second-listener case failed");
    }
    if !matches!(
        s4.dispatch_op(crate::socket::SocketOp::Listen { backlog: 8 }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("first listen on PSM 0x0080 failed");
    }
    let s5 =
        crate::socket::SocketFile::new(crate::socket::AF_BLUETOOTH, crate::socket::SOCK_STREAM);
    let addr = bt_l2cap_addr(0x0080, [0; 6], 1);
    if !matches!(
        s5.dispatch_op(crate::socket::SocketOp::Bind { addr }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("bind for the second listener failed");
    }
    if !matches!(
        s5.dispatch_op(crate::socket::SocketOp::Listen { backlog: 8 }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::AddrInUse)
    ) {
        return TestResult::Fail("second listen on the same PSM should be EADDRINUSE");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_bt_l2cap_listen_errors);

/// RFCOMM: channel 0 invalid, channel 5 listen → second listener
/// EADDRINUSE → accept a scripted DLC → recv a staged payload →
/// send → shutdown closes the DLC. Dropping the listener frees
/// the channel for a fresh listener.
fn smoke_bt_rfcomm_listen_accept_send_recv() -> TestResult {
    let _bridge = install_fake_bt_bridge();
    let server = crate::socket::SocketFile::with_protocol(
        crate::socket::AF_BLUETOOTH,
        crate::socket::SOCK_STREAM,
        crate::socket::BTPROTO_RFCOMM,
    );
    let addr = bt_rfcomm_addr([0; 6], 0);
    if !matches!(
        server.dispatch_op(crate::socket::SocketOp::Bind { addr }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("RFCOMM bind failed");
    }
    if !matches!(
        server.dispatch_op(crate::socket::SocketOp::Listen { backlog: 8 }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::InvalidArg)
    ) {
        return TestResult::Fail("listen on server channel 0 should be EINVAL");
    }
    let addr = bt_rfcomm_addr([0; 6], 5);
    if !matches!(
        server.dispatch_op(crate::socket::SocketOp::Bind { addr }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("RFCOMM bind on channel 5 failed");
    }
    if !matches!(
        server.dispatch_op(crate::socket::SocketOp::Listen { backlog: 8 }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("RFCOMM listen on channel 5 failed");
    }
    let server2 = crate::socket::SocketFile::with_protocol(
        crate::socket::AF_BLUETOOTH,
        crate::socket::SOCK_STREAM,
        crate::socket::BTPROTO_RFCOMM,
    );
    let addr = bt_rfcomm_addr([0; 6], 5);
    if !matches!(
        server2.dispatch_op(crate::socket::SocketOp::Bind { addr }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("second RFCOMM bind failed");
    }
    if !matches!(
        server2.dispatch_op(crate::socket::SocketOp::Listen { backlog: 8 }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::AddrInUse)
    ) {
        return TestResult::Fail("second RFCOMM listener on channel 5 should be EADDRINUSE");
    }
    if !matches!(
        server.dispatch_op(crate::socket::SocketOp::Accept),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::WouldBlock)
    ) {
        return TestResult::Fail("RFCOMM accept with no pending DLC should be EAGAIN");
    }
    fake_bt_script_rfcomm(5, 0x0041, 0x0040, 0x0041, 11);
    let child = match server.dispatch_op(crate::socket::SocketOp::Accept) {
        crate::socket::SocketOpResult::Accepted { socket, peer } => {
            let mut expected = alloc::vec![];
            expected.extend_from_slice(&[0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5]);
            expected.push(5);
            match peer {
                Some(crate::socket::SockAddr { family, body })
                    if family == crate::socket::AF_BLUETOOTH && body == expected => {}
                _ => return TestResult::Fail("RFCOMM accept peer sockaddr mismatch"),
            }
            socket
        }
        _ => return TestResult::Fail("RFCOMM accept did not return Accepted"),
    };
    fake_bt_stage_rfcomm_rx(0x0041, 0x0040, 11, b"hello");
    let mut out = [0u8; 16];
    match child.dispatch_op(crate::socket::SocketOp::Recv {
        buf: &mut out,
        flags: 0,
    }) {
        crate::socket::SocketOpResult::Received { n, .. } if n == 5 && &out[..5] == b"hello" => {}
        _ => return TestResult::Fail("RFCOMM recv did not return the staged payload"),
    }
    match child.dispatch_op(crate::socket::SocketOp::Send {
        buf: b"world",
        flags: 0,
        addr: None,
    }) {
        crate::socket::SocketOpResult::Ok(5) => {}
        _ => return TestResult::Fail("RFCOMM send did not report 5 bytes"),
    }
    if FAKE_BT.lock().sent_rfcomm != alloc::vec![(0x0041u16, 0x0040u16, 11u8, b"world".to_vec())] {
        return TestResult::Fail("RFCOMM send did not reach the fake bridge");
    }
    if !matches!(
        child.dispatch_op(crate::socket::SocketOp::Shutdown { how: 0 }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("RFCOMM shutdown failed");
    }
    if !FAKE_BT
        .lock()
        .closed_rfcomm
        .contains(&(0x0041u16, 0x0040u16, 11u8))
    {
        return TestResult::Fail("RFCOMM shutdown did not close the DLC");
    }
    // Dropping the listener frees the channel: a fresh listener on
    // channel 5 succeeds (dead registry entries prune on lookup).
    drop(server);
    let server3 = crate::socket::SocketFile::with_protocol(
        crate::socket::AF_BLUETOOTH,
        crate::socket::SOCK_STREAM,
        crate::socket::BTPROTO_RFCOMM,
    );
    let addr = bt_rfcomm_addr([0; 6], 5);
    if !matches!(
        server3.dispatch_op(crate::socket::SocketOp::Bind { addr }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("RFCOMM rebind after drop failed");
    }
    if !matches!(
        server3.dispatch_op(crate::socket::SocketOp::Listen { backlog: 8 }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("RFCOMM listen after drop should succeed");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_bt_rfcomm_listen_accept_send_recv);

/// Drop teardown: dropping an accepted L2CAP socket disconnects
/// its channel, and dropping the listener unregisters its PSM.
fn smoke_bt_l2cap_drop_teardown() -> TestResult {
    let _bridge = install_fake_bt_bridge();
    {
        let server =
            crate::socket::SocketFile::new(crate::socket::AF_BLUETOOTH, crate::socket::SOCK_STREAM);
        let addr = bt_l2cap_addr(0x0080, [0; 6], 1);
        if !matches!(
            server.dispatch_op(crate::socket::SocketOp::Bind { addr }),
            crate::socket::SocketOpResult::Ok(_)
        ) {
            return TestResult::Fail("bind for the drop case failed");
        }
        if !matches!(
            server.dispatch_op(crate::socket::SocketOp::Listen { backlog: 8 }),
            crate::socket::SocketOpResult::Ok(_)
        ) {
            return TestResult::Fail("listen for the drop case failed");
        }
        let listener = narf_filesystem::bluetooth::BtListener {
            psm: 0x0080,
            le: true,
            rfcomm: false,
            sec_level: narf_filesystem::bluetooth::BT_SECURITY_LOW,
            backlog: 8,
            central: false,
            exact: false,
        };
        if !FAKE_BT.lock().registered.contains(&(0u16, listener)) {
            return TestResult::Fail("listen did not register the PSM");
        }
        fake_bt_script_channel(0x0080, true, 0x0041, 0x0040, 0x0041);
        let child = match server.dispatch_op(crate::socket::SocketOp::Accept) {
            crate::socket::SocketOpResult::Accepted { socket, .. } => socket,
            _ => return TestResult::Fail("accept for the drop case failed"),
        };
        drop(child);
        if !FAKE_BT
            .lock()
            .disconnected
            .contains(&(0x0041u16, 0x0040u16))
        {
            return TestResult::Fail("dropping the accepted socket did not disconnect");
        }
    }
    if FAKE_BT
        .lock()
        .registered
        .iter()
        .any(|(_, l)| l.psm == 0x0080)
    {
        return TestResult::Fail("dropping the listener did not unregister the PSM");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_bt_l2cap_drop_teardown);

/// `L2CAP_LM_MASTER` and `RFCOMM_LM_MASTER` are kept, reported, handed to the
/// listener with whether the socket is bound to the controller's address, and
/// passed on to accepted sockets. A mode without them takes them back.
fn smoke_bt_socket_central_role() -> TestResult {
    use crate::socket::{
        SocketFile, SocketOp, SocketOpResult, AF_BLUETOOTH, BTPROTO_L2CAP, BTPROTO_RFCOMM,
        BT_LINK_MODE, SOCK_STREAM, SOL_L2CAP, SOL_RFCOMM,
    };
    let _bridge = install_fake_bt_bridge();
    let set = |s: &narf_lib::tcb_arena::TcbArc<SocketFile>, level: u32, mode: u32| {
        let value = &mode.to_ne_bytes();
        let name = BT_LINK_MODE;
        let done = s.dispatch_op(SocketOp::SetSockOpt { level, name, value });
        matches!(done, SocketOpResult::Ok(_))
    };
    let get = |s: &narf_lib::tcb_arena::TcbArc<SocketFile>, level: u32| {
        let mut buf = [0u8; 4];
        let _ = s.dispatch_op(SocketOp::GetSockOpt {
            level,
            name: BT_LINK_MODE,
            buf: &mut buf,
        });
        u32::from_ne_bytes(buf)
    };
    // Central, reliable, authenticated: RFCOMM knows no reliable link.
    let rfcomm = SocketFile::with_protocol(AF_BLUETOOTH, SOCK_STREAM, BTPROTO_RFCOMM);
    if !set(&rfcomm, SOL_RFCOMM, 0x0B) || get(&rfcomm, SOL_RFCOMM) != 0x03 {
        return TestResult::Fail("RFCOMM_LM did not keep the central's role");
    }
    let l2cap = SocketFile::with_protocol(AF_BLUETOOTH, SOCK_STREAM, BTPROTO_L2CAP);
    if !set(&l2cap, SOL_L2CAP, 0x0B) || get(&l2cap, SOL_L2CAP) != 0x0B {
        return TestResult::Fail("L2CAP_LM did not keep the modes that are no level");
    }
    let addr = bt_l2cap_addr(0x0080, [0; 6], 1);
    let _ = l2cap.dispatch_op(SocketOp::Bind { addr });
    let _ = l2cap.dispatch_op(SocketOp::Listen { backlog: 3 });
    let registered = || {
        let fake = FAKE_BT.lock();
        let found = fake.registered.iter().find(|(_, l)| l.psm == 0x0080);
        found.map(|(_, l)| (l.central, l.exact))
    };
    if registered() != Some((true, false)) {
        return TestResult::Fail("the listener was not told of the central's role");
    }
    fake_bt_script_channel(0x0080, true, 0x0041, 0x0040, 0x0041);
    let child = match l2cap.dispatch_op(SocketOp::Accept) {
        SocketOpResult::Accepted { socket, .. } => socket,
        _ => return TestResult::Fail("accept for the role case failed"),
    };
    if get(&child, SOL_L2CAP) & 0x09 != 0x09 {
        return TestResult::Fail("an accepted socket did not take over the link modes");
    }
    if !set(&l2cap, SOL_L2CAP, 0) || get(&l2cap, SOL_L2CAP) != 0x02 {
        return TestResult::Fail("L2CAP_LM did not take the modes back");
    }
    if registered() != Some((false, false)) {
        return TestResult::Fail("a listening socket's new mode did not reach the listener");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_bt_socket_central_role);

/// `BT_SECURITY`, `L2CAP_LM` and `RFCOMM_LM` store the level a service
/// asks of its links, hand it to the listener and to connects, and refuse
/// what Linux refuses.
fn smoke_bt_socket_security_level() -> TestResult {
    use crate::socket::{
        SockError, SocketFile, SocketOp, SocketOpResult, AF_BLUETOOTH, BTPROTO_L2CAP,
        BTPROTO_RFCOMM, BT_LINK_MODE, BT_SECURITY, SOCK_DGRAM, SOCK_STREAM, SOL_BLUETOOTH,
        SOL_L2CAP, SOL_RFCOMM,
    };
    use narf_filesystem::FileOps;
    let _bridge = install_fake_bt_bridge();
    let set =
        |s: &narf_lib::tcb_arena::TcbArc<SocketFile>, level: u32, name: u32, value: &[u8]| match s
            .dispatch_op(SocketOp::SetSockOpt { level, name, value })
        {
            SocketOpResult::Ok(_) => Ok(()),
            SocketOpResult::Err(e) => Err(e),
            _ => Err(SockError::NoProtoOpt),
        };
    // Four bytes of room: `n` says how many the option has.
    let get = |s: &narf_lib::tcb_arena::TcbArc<SocketFile>, level: u32, name: u32| {
        let mut buf = [0xFFu8; 4];
        match s.dispatch_op(SocketOp::GetSockOpt {
            level,
            name,
            buf: &mut buf,
        }) {
            SocketOpResult::OptValue { n } => Some((buf, n)),
            _ => None,
        }
    };
    let invalid = |r: Result<(), SockError>| matches!(r, Err(SockError::InvalidArg));

    let l2cap = SocketFile::with_protocol(AF_BLUETOOTH, SOCK_STREAM, BTPROTO_L2CAP);
    if get(&l2cap, SOL_BLUETOOTH, BT_SECURITY) != Some(([1, 0, 0xFF, 0xFF], 2)) {
        return TestResult::Fail("a new socket should be at BT_SECURITY_LOW");
    }
    // LOW..=FIPS for L2CAP, and the whole structure.
    if !invalid(set(&l2cap, SOL_BLUETOOTH, BT_SECURITY, &[0, 0]))
        || !invalid(set(&l2cap, SOL_BLUETOOTH, BT_SECURITY, &[5, 0]))
        || !invalid(set(&l2cap, SOL_BLUETOOTH, BT_SECURITY, &[2]))
        || set(&l2cap, SOL_BLUETOOTH, BT_SECURITY, &[4, 0]).is_err()
    {
        return TestResult::Fail("L2CAP BT_SECURITY took the wrong levels");
    }
    let dgram = SocketFile::with_protocol(AF_BLUETOOTH, SOCK_DGRAM, BTPROTO_L2CAP);
    if !invalid(set(&dgram, SOL_BLUETOOTH, BT_SECURITY, &[2, 0]))
        || get(&dgram, SOL_BLUETOOTH, BT_SECURITY).is_some()
    {
        return TestResult::Fail("a datagram socket should have no BT_SECURITY");
    }
    // ENCRYPT asks for MEDIUM; FIPS is not a mode to ask for.
    if set(&l2cap, SOL_L2CAP, BT_LINK_MODE, &6u32.to_ne_bytes()).is_err()
        || !invalid(set(&l2cap, SOL_L2CAP, BT_LINK_MODE, &0x40u32.to_ne_bytes()))
        || get(&l2cap, SOL_L2CAP, BT_LINK_MODE) != Some((6u32.to_ne_bytes(), 4))
        || get(&l2cap, SOL_BLUETOOTH, BT_SECURITY) != Some(([2, 0, 0xFF, 0xFF], 2))
    {
        return TestResult::Fail("L2CAP_LM and BT_SECURITY should name one level");
    }

    // The listener carries it, and follows a change.
    let addr = bt_l2cap_addr(0x0080, [0; 6], 1);
    if !matches!(
        l2cap.dispatch_op(SocketOp::Bind { addr }),
        SocketOpResult::Ok(_)
    ) || !matches!(
        l2cap.dispatch_op(SocketOp::Listen { backlog: 3 }),
        SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("bind and listen for the security case failed");
    }
    let listening = |level: u8| {
        FAKE_BT
            .lock()
            .registered
            .iter()
            .any(|(_, l)| (l.psm, l.sec_level, l.backlog) == (0x0080, level, 3))
    };
    if !listening(2) {
        return TestResult::Fail("the listener was not registered at its level");
    }
    if set(&l2cap, SOL_BLUETOOTH, BT_SECURITY, &[3, 0]).is_err() || !listening(3) {
        return TestResult::Fail("a listening socket's new level did not reach the listener");
    }

    // An accepted channel reports its level, and has the link secured where
    // that is not enough. The older option only sets the level.
    fake_bt_script_channel(0x0080, true, 0x0041, 0x0040, 0x0041);
    let child = match l2cap.dispatch_op(SocketOp::Accept) {
        SocketOpResult::Accepted { socket, .. } => socket,
        _ => return TestResult::Fail("accept for the security case failed"),
    };
    if get(&child, SOL_BLUETOOTH, BT_SECURITY) != Some(([2, 16, 0xFF, 0xFF], 2)) {
        return TestResult::Fail("a connected socket should report its channel");
    }
    if set(&child, SOL_BLUETOOTH, BT_SECURITY, &[4, 0]).is_err()
        || set(&child, SOL_L2CAP, BT_LINK_MODE, &6u32.to_ne_bytes()).is_err()
        || FAKE_BT.lock().secured != [(0x0041, 0x0040, 4, true), (0x0041, 0x0040, 2, false)]
    {
        return TestResult::Fail("a connected socket's level did not reach its channel");
    }
    FAKE_BT.lock().sends_wait = true;
    if child.poll_readiness() & narf_filesystem::POLL_OUT != 0 {
        return TestResult::Fail("a socket whose link is being secured polled writable");
    }
    FAKE_BT.lock().sends_wait = false;

    // RFCOMM stops at HIGH, and connects with its level.
    let rfcomm = SocketFile::with_protocol(AF_BLUETOOTH, SOCK_STREAM, BTPROTO_RFCOMM);
    if !invalid(set(&rfcomm, SOL_BLUETOOTH, BT_SECURITY, &[4, 0]))
        || set(&rfcomm, SOL_RFCOMM, BT_LINK_MODE, &0x26u32.to_ne_bytes()).is_err()
        || get(&rfcomm, SOL_BLUETOOTH, BT_SECURITY) != Some(([3, 0, 0xFF, 0xFF], 2))
    {
        return TestResult::Fail("RFCOMM security options took the wrong levels");
    }
    let addr = crate::socket::SockAddr {
        family: AF_BLUETOOTH,
        body: alloc::vec![0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 5],
    };
    let _ = rfcomm.dispatch_op(SocketOp::Connect { addr });
    if FAKE_BT.lock().connect_levels != [3] {
        return TestResult::Fail("connect did not carry the socket's level");
    }

    // A full transmit queue is not writable.
    FAKE_BT.lock().writable = false;
    if child.poll_readiness() & narf_filesystem::POLL_OUT != 0 {
        return TestResult::Fail("a full transmit queue should not poll writable");
    }
    FAKE_BT.lock().writable = true;
    if child.poll_readiness() & narf_filesystem::POLL_OUT == 0 {
        return TestResult::Fail("an empty transmit queue should poll writable");
    }

    // An L2CAP socket that is still connecting takes the level and says
    // EINVAL.
    let connecting = SocketFile::with_protocol(AF_BLUETOOTH, SOCK_STREAM, BTPROTO_L2CAP);
    let addr = bt_l2cap_addr(0x0080, [0xB0; 6], 1);
    let _ = connecting.dispatch_op(SocketOp::Connect { addr });
    if !invalid(set(&connecting, SOL_BLUETOOTH, BT_SECURITY, &[3, 0]))
        || get(&connecting, SOL_BLUETOOTH, BT_SECURITY) != Some(([3, 0, 0xFF, 0xFF], 2))
    {
        return TestResult::Fail("a connecting socket's BT_SECURITY went the wrong way");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_bt_socket_security_level);

/// A Bluetooth socket starts with `net.core.{w,r}mem_default`, an RFCOMM
/// one with Linux's own size. What it sets before it connects and after
/// reaches its channel.
fn smoke_bt_socket_buffer_sizes() -> TestResult {
    use crate::socket::{
        SocketFile, SocketOp, SocketOpResult, AF_BLUETOOTH, BTPROTO_L2CAP, BTPROTO_RFCOMM,
        SOCK_STREAM, SOL_SOCKET, SO_RCVBUF, SO_SNDBUF,
    };
    use narf_filesystem::bluetooth::{BtBuffers, BtConnectStatus, RFCOMM_SOCKET_BUFFER};
    use narf_filesystem::procfs::sys_net::{rmem_default, wmem_default};
    let _bridge = install_fake_bt_bridge();
    let get = |s: &narf_lib::tcb_arena::TcbArc<SocketFile>, name| {
        let mut out = [0u8; 4];
        let _ = s.dispatch_op(SocketOp::GetSockOpt {
            level: SOL_SOCKET,
            name,
            buf: &mut out,
        });
        u32::from_ne_bytes(out) as usize
    };
    let set = |s: &narf_lib::tcb_arena::TcbArc<SocketFile>, name, value: u32| {
        let _ = s.dispatch_op(SocketOp::SetSockOpt {
            level: SOL_SOCKET,
            name,
            value: &value.to_ne_bytes(),
        });
    };
    let l2cap = SocketFile::with_protocol(AF_BLUETOOTH, SOCK_STREAM, BTPROTO_L2CAP);
    let rfcomm = SocketFile::with_protocol(AF_BLUETOOTH, SOCK_STREAM, BTPROTO_RFCOMM);
    if get(&l2cap, SO_SNDBUF) != wmem_default()
        || get(&l2cap, SO_RCVBUF) != rmem_default()
        || get(&rfcomm, SO_SNDBUF) != RFCOMM_SOCKET_BUFFER
        || get(&rfcomm, SO_RCVBUF) != RFCOMM_SOCKET_BUFFER
    {
        return TestResult::Fail("a new socket has the wrong buffer sizes");
    }

    set(&l2cap, SO_RCVBUF, 5_000);
    let peer = [1, 0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
    let open = BtConnectStatus::Open((0x0041, 0x0040, 0x0041, peer));
    fake_bt_script_connect(0, peer, 0x0080, true, false, open);
    let addr = bt_l2cap_addr(0x0080, [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5], 1);
    if !matches!(
        l2cap.dispatch_op(SocketOp::Connect { addr }),
        SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("connect should complete");
    }
    set(&l2cap, SO_SNDBUF, 6_000);
    let sizes = |snd, rcv| (0x0041u16, 0x0040u16, 0u8, BtBuffers { snd, rcv });
    if FAKE_BT.lock().buffers != [sizes(wmem_default(), 10_000), sizes(12_000, 10_000)] {
        return TestResult::Fail("the channel did not get the socket's buffer sizes");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_bt_socket_buffer_sizes);

/// #1532: L2CAP LE CoC connect — first call EINPROGRESS, readiness
/// flips when the peer answers, the retry completes into the
/// channel, and send/recv/getpeername/shutdown work on it.
fn smoke_bt_l2cap_connect_pending_then_open() -> TestResult {
    let _bridge = install_fake_bt_bridge();
    let s = crate::socket::SocketFile::new(crate::socket::AF_BLUETOOTH, crate::socket::SOCK_STREAM);
    let peer6 = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
    let mut peer = [0u8; 7];
    peer[0] = 1;
    peer[1..7].copy_from_slice(&peer6);
    // First call: the fake has no scripted outcome → Pending.
    let addr = bt_l2cap_addr(0x0080, peer6, 1);
    if !matches!(
        s.dispatch_op(crate::socket::SocketOp::Connect { addr }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::InProgress)
    ) {
        return TestResult::Fail("first connect should be EINPROGRESS");
    }
    // Not ready yet: no Open outcome scripted.
    if narf_filesystem::bluetooth::bt_connect_ready(0, peer, 0x0080, true, false) {
        return TestResult::Fail("pending open must not read ready");
    }
    // The peer answers: script the Open, readiness flips, the
    // retry completes into the channel.
    fake_bt_script_connect(
        0,
        peer,
        0x0080,
        true,
        false,
        narf_filesystem::bluetooth::BtConnectStatus::Open((0x0041, 0x0040, 0x0041, peer)),
    );
    if !narf_filesystem::bluetooth::bt_connect_ready(0, peer, 0x0080, true, false) {
        return TestResult::Fail("completed open should read ready");
    }
    let addr = bt_l2cap_addr(0x0080, peer6, 1);
    if !matches!(
        s.dispatch_op(crate::socket::SocketOp::Connect { addr }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("connect retry should complete the open");
    }
    // A connected socket refuses a second connect.
    let addr = bt_l2cap_addr(0x0080, peer6, 1);
    if !matches!(
        s.dispatch_op(crate::socket::SocketOp::Connect { addr }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::AlreadyConnected)
    ) {
        return TestResult::Fail("connect on a connected socket should be EISCONN");
    }
    // getpeername reports the peer.
    match s.dispatch_op(crate::socket::SocketOp::GetPeerName) {
        crate::socket::SocketOpResult::Addr(addr) => {
            let mut expected = alloc::vec![];
            expected.extend_from_slice(&0x0080u16.to_le_bytes());
            expected.extend_from_slice(&peer6);
            expected.extend_from_slice(&0x0041u16.to_le_bytes());
            expected.push(1);
            if addr.body != expected {
                return TestResult::Fail("getpeername body mismatch after connect");
            }
        }
        _ => return TestResult::Fail("getpeername failed on a connected socket"),
    }
    fake_bt_stage_rx(0x0041, 0x0040, b"hi");
    let mut out = [0u8; 16];
    match s.dispatch_op(crate::socket::SocketOp::Recv {
        buf: &mut out,
        flags: 0,
    }) {
        crate::socket::SocketOpResult::Received { n, .. } if n == 2 && &out[..2] == b"hi" => {}
        _ => return TestResult::Fail("recv did not return the staged SDU"),
    }
    match s.dispatch_op(crate::socket::SocketOp::Send {
        buf: b"yo",
        flags: 0,
        addr: None,
    }) {
        crate::socket::SocketOpResult::Ok(2) => {}
        _ => return TestResult::Fail("send did not report 2 bytes"),
    }
    if !matches!(
        s.dispatch_op(crate::socket::SocketOp::Shutdown { how: 0 }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("shutdown failed");
    }
    if !FAKE_BT
        .lock()
        .disconnected
        .contains(&(0x0041u16, 0x0040u16))
    {
        return TestResult::Fail("shutdown did not disconnect the channel");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_bt_l2cap_connect_pending_then_open);

/// #1532: RFCOMM connect — first call EINPROGRESS, the retry
/// completes into the DLC, and send/recv/shutdown work on it.
fn smoke_bt_rfcomm_connect_open() -> TestResult {
    let _bridge = install_fake_bt_bridge();
    let s = crate::socket::SocketFile::with_protocol(
        crate::socket::AF_BLUETOOTH,
        crate::socket::SOCK_STREAM,
        crate::socket::BTPROTO_RFCOMM,
    );
    let peer6 = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
    let mut peer = [0u8; 7];
    peer[0] = 0;
    peer[1..7].copy_from_slice(&peer6);
    let addr = bt_rfcomm_addr(peer6, 5);
    if !matches!(
        s.dispatch_op(crate::socket::SocketOp::Connect { addr }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::InProgress)
    ) {
        return TestResult::Fail("first RFCOMM connect should be EINPROGRESS");
    }
    fake_bt_script_connect(
        0,
        peer,
        5,
        false,
        true,
        narf_filesystem::bluetooth::BtConnectStatus::OpenRfcomm((0x0041, 0x0040, 0x0041, 11, peer)),
    );
    let addr = bt_rfcomm_addr(peer6, 5);
    if !matches!(
        s.dispatch_op(crate::socket::SocketOp::Connect { addr }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("RFCOMM connect retry should complete the open");
    }
    // getpeername reports the peer + server channel 5.
    match s.dispatch_op(crate::socket::SocketOp::GetPeerName) {
        crate::socket::SocketOpResult::Addr(addr) => {
            let mut expected = alloc::vec![];
            expected.extend_from_slice(&peer6);
            expected.push(5);
            if addr.body != expected {
                return TestResult::Fail("RFCOMM getpeername body mismatch after connect");
            }
        }
        _ => return TestResult::Fail("RFCOMM getpeername failed on a connected socket"),
    }
    fake_bt_stage_rfcomm_rx(0x0041, 0x0040, 11, b"hello");
    let mut out = [0u8; 16];
    match s.dispatch_op(crate::socket::SocketOp::Recv {
        buf: &mut out,
        flags: 0,
    }) {
        crate::socket::SocketOpResult::Received { n, .. } if n == 5 && &out[..5] == b"hello" => {}
        _ => return TestResult::Fail("RFCOMM recv did not return the staged payload"),
    }
    match s.dispatch_op(crate::socket::SocketOp::Send {
        buf: b"world",
        flags: 0,
        addr: None,
    }) {
        crate::socket::SocketOpResult::Ok(5) => {}
        _ => return TestResult::Fail("RFCOMM send did not report 5 bytes"),
    }
    if FAKE_BT.lock().sent_rfcomm != alloc::vec![(0x0041u16, 0x0040u16, 11u8, b"world".to_vec())] {
        return TestResult::Fail("RFCOMM send did not reach the fake bridge");
    }
    if !matches!(
        s.dispatch_op(crate::socket::SocketOp::Shutdown { how: 0 }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("RFCOMM shutdown failed");
    }
    if !FAKE_BT
        .lock()
        .closed_rfcomm
        .contains(&(0x0041u16, 0x0040u16, 11u8))
    {
        return TestResult::Fail("RFCOMM shutdown did not close the DLC");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_bt_rfcomm_connect_open);

/// #1532: connect failure mapping — a refused open is
/// ECONNREFUSED, one next to another LE connect EBUSY, a failed link or an undiscovered BR/EDR peer is
/// ENETUNREACH, and a failed open leaves no pending state behind
/// (a fresh connect starts cleanly).
fn smoke_bt_connect_refused_failed() -> TestResult {
    let _bridge = install_fake_bt_bridge();
    let s = crate::socket::SocketFile::new(crate::socket::AF_BLUETOOTH, crate::socket::SOCK_STREAM);
    let peer6 = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
    let mut peer = [0u8; 7];
    peer[0] = 1;
    peer[1..7].copy_from_slice(&peer6);
    // Refusal: script it, then the first call reports it.
    fake_bt_script_connect(
        0,
        peer,
        0x0080,
        true,
        false,
        narf_filesystem::bluetooth::BtConnectStatus::Refused(0x0002),
    );
    let addr = bt_l2cap_addr(0x0080, peer6, 1);
    if !matches!(
        s.dispatch_op(crate::socket::SocketOp::Connect { addr }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::ConnectionRefused)
    ) {
        return TestResult::Fail("refused connect should be ECONNREFUSED");
    }
    // Link failure: same socket, fresh open.
    fake_bt_script_connect(
        0,
        peer,
        0x0080,
        true,
        false,
        narf_filesystem::bluetooth::BtConnectStatus::Failed,
    );
    let addr = bt_l2cap_addr(0x0080, peer6, 1);
    if !matches!(
        s.dispatch_op(crate::socket::SocketOp::Connect { addr }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::NetUnreach)
    ) {
        return TestResult::Fail("failed connect should be ENETUNREACH");
    }
    // Another LE link is being made: this socket does not wait for its turn.
    fake_bt_script_connect(
        0,
        peer,
        0x0080,
        true,
        false,
        narf_filesystem::bluetooth::BtConnectStatus::Occupied,
    );
    let addr = bt_l2cap_addr(0x0080, peer6, 1);
    if !matches!(
        s.dispatch_op(crate::socket::SocketOp::Connect { addr }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::Busy)
    ) {
        return TestResult::Fail("a connect next to another should be EBUSY");
    }
    // BR/EDR peer that cannot be reached: same mapping. The scripted peer
    // must carry addr type 0 (BR/EDR) to match the connect below;
    // phases 1-2 used type 1 (LE).
    peer[0] = 0;
    fake_bt_script_connect(
        0,
        peer,
        0x1001,
        false,
        false,
        narf_filesystem::bluetooth::BtConnectStatus::Failed,
    );
    let addr = bt_l2cap_addr(0x1001, peer6, 0);
    if !matches!(
        s.dispatch_op(crate::socket::SocketOp::Connect { addr }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::NetUnreach)
    ) {
        return TestResult::Fail("failed BR/EDR connect should be ENETUNREACH");
    }
    // A failed open leaves no pending state: a fresh connect
    // starts cleanly (EINPROGRESS, not a stale refusal).
    let addr = bt_l2cap_addr(0x0080, peer6, 1);
    if !matches!(
        s.dispatch_op(crate::socket::SocketOp::Connect { addr }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::InProgress)
    ) {
        return TestResult::Fail("connect after a failure should start a fresh open");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_bt_connect_refused_failed);

/// #1532: connect argument/state errors — bad PSM / address type /
/// server channel, a listening socket, a retry to a different peer
/// while one is in flight. SCO connect has a backend now
/// (#814); its error paths are covered by
/// smoke_bt_sco_connect_errors below.
fn smoke_bt_connect_errors() -> TestResult {
    let _bridge = install_fake_bt_bridge();
    let s = crate::socket::SocketFile::new(crate::socket::AF_BLUETOOTH, crate::socket::SOCK_STREAM);
    // PSM 0 is not a connectable PSM.
    let addr = bt_l2cap_addr(0x0000, [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5], 1);
    if !matches!(
        s.dispatch_op(crate::socket::SocketOp::Connect { addr }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::InvalidArg)
    ) {
        return TestResult::Fail("connect to PSM 0 should be EINVAL");
    }
    // Address type 3 is not a real address type.
    let addr = bt_l2cap_addr(0x0080, [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5], 3);
    if !matches!(
        s.dispatch_op(crate::socket::SocketOp::Connect { addr }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::InvalidArg)
    ) {
        return TestResult::Fail("connect with address type 3 should be EINVAL");
    }
    // RFCOMM server channel 31 is out of range.
    let r = crate::socket::SocketFile::with_protocol(
        crate::socket::AF_BLUETOOTH,
        crate::socket::SOCK_STREAM,
        crate::socket::BTPROTO_RFCOMM,
    );
    let addr = bt_rfcomm_addr([0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5], 31);
    if !matches!(
        r.dispatch_op(crate::socket::SocketOp::Connect { addr }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::InvalidArg)
    ) {
        return TestResult::Fail("connect to RFCOMM channel 31 should be EINVAL");
    }
    // A retry to a different peer while one is in flight stays
    // EINPROGRESS (it does not start a second open).
    let peer6 = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
    let addr = bt_l2cap_addr(0x0080, peer6, 1);
    if !matches!(
        s.dispatch_op(crate::socket::SocketOp::Connect { addr }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::InProgress)
    ) {
        return TestResult::Fail("first connect should be EINPROGRESS");
    }
    let other = bt_l2cap_addr(0x0080, [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5], 1);
    if !matches!(
        s.dispatch_op(crate::socket::SocketOp::Connect { addr: other }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::InProgress)
    ) {
        return TestResult::Fail(
            "connect to a different peer while in flight should be EINPROGRESS",
        );
    }
    // A listening socket refuses connect.
    let l = crate::socket::SocketFile::new(crate::socket::AF_BLUETOOTH, crate::socket::SOCK_STREAM);
    let addr = bt_l2cap_addr(0x0080, [0; 6], 1);
    if !matches!(
        l.dispatch_op(crate::socket::SocketOp::Bind { addr }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("bind for the listening-socket case failed");
    }
    if !matches!(
        l.dispatch_op(crate::socket::SocketOp::Listen { backlog: 8 }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("listen for the listening-socket case failed");
    }
    let addr = bt_l2cap_addr(0x0080, peer6, 1);
    if !matches!(
        l.dispatch_op(crate::socket::SocketOp::Connect { addr }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::BadFdState)
    ) {
        return TestResult::Fail("connect on a listening socket should be EBADFD");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_bt_connect_errors);

/// #1532: dropping a socket with an in-flight connect cancels the
/// open — no half-open channel survives the socket.
fn smoke_bt_connect_drop_cancels() -> TestResult {
    let _bridge = install_fake_bt_bridge();
    let peer6 = [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5];
    let mut peer = [0u8; 7];
    peer[0] = 1;
    peer[1..7].copy_from_slice(&peer6);
    {
        let s =
            crate::socket::SocketFile::new(crate::socket::AF_BLUETOOTH, crate::socket::SOCK_STREAM);
        let addr = bt_l2cap_addr(0x0080, peer6, 1);
        if !matches!(
            s.dispatch_op(crate::socket::SocketOp::Connect { addr }),
            crate::socket::SocketOpResult::Err(crate::socket::SockError::InProgress)
        ) {
            return TestResult::Fail("first connect should be EINPROGRESS");
        }
        drop(s);
    }
    if !FAKE_BT
        .lock()
        .connect_cancels
        .contains(&(0u16, peer, 0x0080u16, true, false))
    {
        return TestResult::Fail("dropping a connecting socket did not cancel the open");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_bt_connect_drop_cancels);

/// SCO: connect (EINPROGRESS, then re-run completes) → getpeername
/// → send → recv a staged frame → SCO_OPTIONS / SCO_CONNINFO →
/// shutdown disconnects. The send/recv cross the broker into the fake.
fn smoke_bt_sco_connect_send_recv() -> TestResult {
    let _bridge = install_fake_bt_bridge();
    let sock = crate::socket::SocketFile::with_protocol(
        crate::socket::AF_BLUETOOTH,
        crate::socket::SOCK_SEQPACKET,
        crate::socket::BTPROTO_SCO,
    );
    let peer = [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5];
    // 1. First connect starts the setup: EINPROGRESS.
    if !matches!(
        sock.dispatch_op(crate::socket::SocketOp::Connect {
            addr: bt_sco_addr(peer)
        }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::InProgress)
    ) {
        return TestResult::Fail("SCO connect did not report EINPROGRESS");
    }
    if !sock.bt_sco_connect_pending() {
        return TestResult::Fail("SCO connect did not leave a setup pending");
    }
    // 2. Re-running connect polls the setup to completion.
    if !matches!(
        sock.dispatch_op(crate::socket::SocketOp::Connect {
            addr: bt_sco_addr(peer)
        }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("SCO connect re-run did not complete");
    }
    // 3. getpeername reports the connected peer.
    match sock.dispatch_op(crate::socket::SocketOp::GetPeerName) {
        crate::socket::SocketOpResult::Addr(addr)
            if addr.family == crate::socket::AF_BLUETOOTH && addr.body == peer.to_vec() => {}
        _ => return TestResult::Fail("SCO getpeername did not report the peer"),
    }
    // 4. Send one frame; the fake bridge sees it.
    match sock.dispatch_op(crate::socket::SocketOp::Send {
        buf: b"voice",
        flags: 0,
        addr: None,
    }) {
        crate::socket::SocketOpResult::Ok(5) => {}
        _ => return TestResult::Fail("SCO send did not report 5 bytes"),
    }
    if FAKE_BT.lock().sent_sco != alloc::vec![(0x0043u16, b"voice".to_vec())] {
        return TestResult::Fail("SCO send did not reach the fake bridge");
    }
    // 5. Recv returns the staged frame.
    fake_bt_stage_sco_rx(0x0043, b"echo");
    let mut out = [0u8; 16];
    match sock.dispatch_op(crate::socket::SocketOp::Recv {
        buf: &mut out,
        flags: 0,
    }) {
        crate::socket::SocketOpResult::Received { n, .. } if n == 4 && &out[..4] == b"echo" => {}
        _ => return TestResult::Fail("SCO recv did not return the staged frame"),
    }
    // 6. SCO_OPTIONS / SCO_CONNINFO report the live link.
    let mut opt = [0u8; 2];
    match sock.dispatch_op(crate::socket::SocketOp::GetSockOpt {
        level: crate::socket::SOL_SCO,
        name: crate::socket::SCO_OPTIONS,
        buf: &mut opt,
    }) {
        crate::socket::SocketOpResult::OptValue { n } if n == 2 && opt == 64u16.to_ne_bytes() => {}
        _ => return TestResult::Fail("SCO_OPTIONS did not report mtu 64"),
    }
    let mut info = [0u8; 5];
    match sock.dispatch_op(crate::socket::SocketOp::GetSockOpt {
        level: crate::socket::SOL_SCO,
        name: crate::socket::SCO_CONNINFO,
        buf: &mut info,
    }) {
        crate::socket::SocketOpResult::OptValue { n }
            if n == 5 && info == [0x43, 0x00, 0x10, 0x01, 0x00] => {}
        _ => return TestResult::Fail("SCO_CONNINFO did not report handle/class"),
    }
    // 7. Shutdown disconnects the link; send refuses after.
    if !matches!(
        sock.dispatch_op(crate::socket::SocketOp::Shutdown { how: 0 }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("SCO shutdown failed");
    }
    if !FAKE_BT.lock().disconnected_sco.contains(&0x0043u16) {
        return TestResult::Fail("SCO shutdown did not disconnect the link");
    }
    if !matches!(
        sock.dispatch_op(crate::socket::SocketOp::Send {
            buf: b"x",
            flags: 0,
            addr: None,
        }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::NotConnected)
    ) {
        return TestResult::Fail("SCO send after shutdown should be ENOTCONN");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/bt_sco", smoke_bt_sco_connect_send_recv);

/// SCO listen/accept/send/recv (#814 remainder): bind → listen →
/// accept (EBADFD before listen, EAGAIN with no pending link, then
/// a scripted peer-initiated link) → getpeername → SCO_OPTIONS /
/// SCO_CONNINFO → recv a staged frame → send → shutdown
/// disconnects. Poll reports POLL_IN while the link awaits accept
/// and clears once accept drains it.
fn smoke_bt_sco_listen_accept_send_recv() -> TestResult {
    use narf_filesystem::FileOps;

    let _bridge = install_fake_bt_bridge();
    let server = crate::socket::SocketFile::with_protocol(
        crate::socket::AF_BLUETOOTH,
        crate::socket::SOCK_SEQPACKET,
        crate::socket::BTPROTO_SCO,
    );
    if !matches!(
        server.dispatch_op(crate::socket::SocketOp::Accept),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::BadFdState)
    ) {
        return TestResult::Fail("SCO accept without listen should be EBADFD");
    }
    if !matches!(
        server.dispatch_op(crate::socket::SocketOp::Bind {
            addr: bt_sco_addr([0; 6])
        }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("SCO bind failed");
    }
    if !matches!(
        server.dispatch_op(crate::socket::SocketOp::Listen { backlog: 8 }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("SCO listen failed");
    }
    if server.poll_readiness() & narf_filesystem::POLL_IN != 0 {
        return TestResult::Fail("SCO listener should not be readable with no pending link");
    }
    if !matches!(
        server.dispatch_op(crate::socket::SocketOp::Accept),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::WouldBlock)
    ) {
        return TestResult::Fail("accept with no pending SCO link should be EAGAIN");
    }
    let peer = [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5];
    fake_bt_script_sco_link(0x0043, peer);
    if server.poll_readiness() & narf_filesystem::POLL_IN == 0 {
        return TestResult::Fail("SCO listener should be readable with a pending link");
    }
    let child = match server.dispatch_op(crate::socket::SocketOp::Accept) {
        crate::socket::SocketOpResult::Accepted {
            socket,
            peer: Some(p),
        } if p.family == crate::socket::AF_BLUETOOTH && p.body == peer.to_vec() => socket,
        _ => return TestResult::Fail("accept did not return Accepted with the peer bdaddr"),
    };
    if server.poll_readiness() & narf_filesystem::POLL_IN != 0 {
        return TestResult::Fail("SCO listener should clear once accept drains the link");
    }
    if !matches!(
        server.dispatch_op(crate::socket::SocketOp::Accept),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::WouldBlock)
    ) {
        return TestResult::Fail("second accept with no pending SCO link should be EAGAIN");
    }
    match child.dispatch_op(crate::socket::SocketOp::GetPeerName) {
        crate::socket::SocketOpResult::Addr(addr)
            if addr.family == crate::socket::AF_BLUETOOTH && addr.body == peer.to_vec() => {}
        _ => return TestResult::Fail("SCO getpeername did not report the peer"),
    }
    let mut opt = [0u8; 2];
    match child.dispatch_op(crate::socket::SocketOp::GetSockOpt {
        level: crate::socket::SOL_SCO,
        name: crate::socket::SCO_OPTIONS,
        buf: &mut opt,
    }) {
        crate::socket::SocketOpResult::OptValue { n } if n == 2 && opt == 64u16.to_ne_bytes() => {}
        _ => return TestResult::Fail("SCO_OPTIONS did not report mtu 64 on the accepted link"),
    }
    let mut info = [0u8; 5];
    match child.dispatch_op(crate::socket::SocketOp::GetSockOpt {
        level: crate::socket::SOL_SCO,
        name: crate::socket::SCO_CONNINFO,
        buf: &mut info,
    }) {
        crate::socket::SocketOpResult::OptValue { n }
            if n == 5 && info == [0x43, 0x00, 0x10, 0x01, 0x00] => {}
        _ => {
            return TestResult::Fail(
                "SCO_CONNINFO did not report handle/class on the accepted link",
            );
        }
    }
    fake_bt_stage_sco_rx(0x0043, b"echo");
    let mut out = [0u8; 16];
    match child.dispatch_op(crate::socket::SocketOp::Recv {
        buf: &mut out,
        flags: 0,
    }) {
        crate::socket::SocketOpResult::Received { n, .. } if n == 4 && &out[..4] == b"echo" => {}
        _ => return TestResult::Fail("SCO recv did not return the staged frame"),
    }
    match child.dispatch_op(crate::socket::SocketOp::Send {
        buf: b"voice",
        flags: 0,
        addr: None,
    }) {
        crate::socket::SocketOpResult::Ok(5) => {}
        _ => return TestResult::Fail("SCO send did not report 5 bytes"),
    }
    if FAKE_BT.lock().sent_sco != alloc::vec![(0x0043u16, b"voice".to_vec())] {
        return TestResult::Fail("SCO send did not reach the fake bridge");
    }
    if !matches!(
        child.dispatch_op(crate::socket::SocketOp::Shutdown { how: 0 }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("SCO shutdown failed");
    }
    if !FAKE_BT.lock().disconnected_sco.contains(&0x0043u16) {
        return TestResult::Fail("SCO shutdown did not disconnect the link");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/bt_sco", smoke_bt_sco_listen_accept_send_recv);

/// SCO error paths: send/recv/getpeername/SCO_OPTIONS without a
/// link, connect with no pump, double connect, MSG_OOB send,
/// oversize send, and a SOCK_STREAM SCO connect.
fn smoke_bt_sco_connect_errors() -> TestResult {
    let _bridge = install_fake_bt_bridge();
    let peer = [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5];
    let sock = crate::socket::SocketFile::with_protocol(
        crate::socket::AF_BLUETOOTH,
        crate::socket::SOCK_SEQPACKET,
        crate::socket::BTPROTO_SCO,
    );
    // Send/recv/getpeername without a link: ENOTCONN.
    if !matches!(
        sock.dispatch_op(crate::socket::SocketOp::Send {
            buf: b"x",
            flags: 0,
            addr: None,
        }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::NotConnected)
    ) {
        return TestResult::Fail("SCO send without a link should be ENOTCONN");
    }
    let mut out = [0u8; 16];
    if !matches!(
        sock.dispatch_op(crate::socket::SocketOp::Recv {
            buf: &mut out,
            flags: 0,
        }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::NotConnected)
    ) {
        return TestResult::Fail("SCO recv without a link should be ENOTCONN");
    }
    if !matches!(
        sock.dispatch_op(crate::socket::SocketOp::GetPeerName),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::NotConnected)
    ) {
        return TestResult::Fail("SCO getpeername without a link should be ENOTCONN");
    }
    // SCO_OPTIONS without a link: ENOTCONN.
    let mut opt = [0u8; 2];
    if !matches!(
        sock.dispatch_op(crate::socket::SocketOp::GetSockOpt {
            level: crate::socket::SOL_SCO,
            name: crate::socket::SCO_OPTIONS,
            buf: &mut opt,
        }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::NotConnected)
    ) {
        return TestResult::Fail("SCO_OPTIONS without a link should be ENOTCONN");
    }
    // Connect with no pump: ENODEV.
    FAKE_BT.lock().sco_no_pump = true;
    if !matches!(
        sock.dispatch_op(crate::socket::SocketOp::Connect {
            addr: bt_sco_addr(peer)
        }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::NoDevice)
    ) {
        return TestResult::Fail("SCO connect without a pump should be ENODEV");
    }
    FAKE_BT.lock().sco_no_pump = false;
    // Connect, complete, then a second connect is EBADFD.
    if !matches!(
        sock.dispatch_op(crate::socket::SocketOp::Connect {
            addr: bt_sco_addr(peer)
        }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::InProgress)
    ) {
        return TestResult::Fail("SCO connect did not report EINPROGRESS");
    }
    if !matches!(
        sock.dispatch_op(crate::socket::SocketOp::Connect {
            addr: bt_sco_addr(peer)
        }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("SCO connect re-run did not complete");
    }
    if !matches!(
        sock.dispatch_op(crate::socket::SocketOp::Connect {
            addr: bt_sco_addr(peer)
        }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::BadFdState)
    ) {
        return TestResult::Fail("second SCO connect should be EBADFD");
    }
    // MSG_OOB send: EOPNOTSUPP. Oversize send (mtu 64): EINVAL.
    if !matches!(
        sock.dispatch_op(crate::socket::SocketOp::Send {
            buf: b"x",
            flags: crate::socket::MSG_OOB,
            addr: None,
        }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::NotSupported)
    ) {
        return TestResult::Fail("MSG_OOB SCO send should be EOPNOTSUPP");
    }
    let big = [0xAAu8; 65];
    if !matches!(
        sock.dispatch_op(crate::socket::SocketOp::Send {
            buf: &big,
            flags: 0,
            addr: None,
        }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::InvalidArg)
    ) {
        return TestResult::Fail("oversize SCO send should be EINVAL");
    }
    // A SOCK_STREAM SCO socket cannot connect.
    let stream = crate::socket::SocketFile::with_protocol(
        crate::socket::AF_BLUETOOTH,
        crate::socket::SOCK_STREAM,
        crate::socket::BTPROTO_SCO,
    );
    if !matches!(
        stream.dispatch_op(crate::socket::SocketOp::Connect {
            addr: bt_sco_addr(peer)
        }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::InvalidArg)
    ) {
        return TestResult::Fail("SOCK_STREAM SCO connect should be EINVAL");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/bt_sco", smoke_bt_sco_connect_errors);

/// SCO recv is SEQPACKET: a short buffer truncates one frame
/// (ReceivedTruncated) and MSG_PEEK leaves the frame queued.
fn smoke_bt_sco_recv_truncation_and_peek() -> TestResult {
    let _bridge = install_fake_bt_bridge();
    let sock = crate::socket::SocketFile::with_protocol(
        crate::socket::AF_BLUETOOTH,
        crate::socket::SOCK_SEQPACKET,
        crate::socket::BTPROTO_SCO,
    );
    let peer = [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5];
    if !matches!(
        sock.dispatch_op(crate::socket::SocketOp::Connect {
            addr: bt_sco_addr(peer)
        }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::InProgress)
    ) {
        return TestResult::Fail("SCO connect did not report EINPROGRESS");
    }
    if !matches!(
        sock.dispatch_op(crate::socket::SocketOp::Connect {
            addr: bt_sco_addr(peer)
        }),
        crate::socket::SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("SCO connect re-run did not complete");
    }
    fake_bt_stage_sco_rx(0x0043, b"abcd");
    let mut small = [0u8; 2];
    match sock.dispatch_op(crate::socket::SocketOp::Recv {
        buf: &mut small,
        flags: 0,
    }) {
        crate::socket::SocketOpResult::ReceivedTruncated {
            copied, full_len, ..
        } if copied == 2 && full_len == 4 && small == *b"ab" => {}
        _ => return TestResult::Fail("short SCO recv did not truncate the frame"),
    }
    // The truncated frame is consumed, not left staged.
    let mut out = [0u8; 16];
    if !matches!(
        sock.dispatch_op(crate::socket::SocketOp::Recv {
            buf: &mut out,
            flags: 0,
        }),
        crate::socket::SocketOpResult::Err(crate::socket::SockError::WouldBlock)
    ) {
        return TestResult::Fail("recv after a truncated frame should be EAGAIN");
    }
    fake_bt_stage_sco_rx(0x0043, b"peek");
    match sock.dispatch_op(crate::socket::SocketOp::Recv {
        buf: &mut out,
        flags: crate::socket::MSG_PEEK,
    }) {
        crate::socket::SocketOpResult::Received { n, .. } if n == 4 && &out[..4] == b"peek" => {}
        _ => return TestResult::Fail("MSG_PEEK SCO recv did not return the frame"),
    }
    match sock.dispatch_op(crate::socket::SocketOp::Recv {
        buf: &mut out,
        flags: 0,
    }) {
        crate::socket::SocketOpResult::Received { n, .. } if n == 4 && &out[..4] == b"peek" => {}
        _ => return TestResult::Fail("MSG_PEEK SCO recv consumed the frame"),
    }
    TestResult::Pass
}
kernel_test_in!("userspace/bt_sco", smoke_bt_sco_recv_truncation_and_peek);

/// Drop teardown: dropping a connected SCO socket disconnects its
/// link, and dropping one mid-setup cancels the pending setup.
fn smoke_bt_sco_drop_teardown() -> TestResult {
    let _bridge = install_fake_bt_bridge();
    let peer = [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5];
    {
        let sock = crate::socket::SocketFile::with_protocol(
            crate::socket::AF_BLUETOOTH,
            crate::socket::SOCK_SEQPACKET,
            crate::socket::BTPROTO_SCO,
        );
        if !matches!(
            sock.dispatch_op(crate::socket::SocketOp::Connect {
                addr: bt_sco_addr(peer)
            }),
            crate::socket::SocketOpResult::Err(crate::socket::SockError::InProgress)
        ) {
            return TestResult::Fail("SCO connect did not report EINPROGRESS");
        }
        if !matches!(
            sock.dispatch_op(crate::socket::SocketOp::Connect {
                addr: bt_sco_addr(peer)
            }),
            crate::socket::SocketOpResult::Ok(_)
        ) {
            return TestResult::Fail("SCO connect re-run did not complete");
        }
    }
    if !FAKE_BT.lock().disconnected_sco.contains(&0x0043u16) {
        return TestResult::Fail("dropping the connected SCO socket did not disconnect");
    }
    {
        let sock = crate::socket::SocketFile::with_protocol(
            crate::socket::AF_BLUETOOTH,
            crate::socket::SOCK_SEQPACKET,
            crate::socket::BTPROTO_SCO,
        );
        if !matches!(
            sock.dispatch_op(crate::socket::SocketOp::Connect {
                addr: bt_sco_addr(peer)
            }),
            crate::socket::SocketOpResult::Err(crate::socket::SockError::InProgress)
        ) {
            return TestResult::Fail("SCO connect did not report EINPROGRESS");
        }
        if FAKE_BT.lock().sco_pending.is_empty() {
            return TestResult::Fail("SCO connect did not leave a setup pending");
        }
    }
    if !FAKE_BT.lock().sco_pending.is_empty() {
        return TestResult::Fail("dropping a mid-setup SCO socket did not cancel the setup");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/bt_sco", smoke_bt_sco_drop_teardown);

/// Wildcard listeners (`0.0.0.0:port` and `[::]:port`) must only accept
/// in-process connections aimed at local addresses — never outbound remote
/// connections (which must route out through the TCP stack).
fn smoke_socket_wildcard_listener_does_not_intercept_remote_connect() -> TestResult {
    use crate::socket::{
        make_sockaddr_in, make_sockaddr_in6, SockError, SocketFile, SocketOp, SocketOpResult,
        AF_INET, AF_INET6, SOCK_STREAM,
    };

    // --- IPv4 ---
    let server4 = SocketFile::new(AF_INET, SOCK_STREAM);
    if !matches!(
        server4.dispatch_op(SocketOp::Bind {
            addr: make_sockaddr_in(0, 22_222),
        }),
        SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("IPv4 wildcard bind failed");
    }
    if !matches!(
        server4.dispatch_op(SocketOp::Listen { backlog: 8 }),
        SocketOpResult::Ok(_)
    ) {
        server4.unregister();
        return TestResult::Fail("IPv4 wildcard listen failed");
    }
    let remote4 = SocketFile::new(AF_INET, SOCK_STREAM);
    if matches!(
        remote4.dispatch_op(SocketOp::Connect {
            addr: make_sockaddr_in(u32::from_be_bytes([198, 51, 100, 1]), 22_222),
        }),
        SocketOpResult::Ok(_)
    ) {
        server4.unregister();
        return TestResult::Fail("IPv4 0.0.0.0 listener hijacked remote connect()");
    }
    if matches!(
        server4.dispatch_op(SocketOp::Accept),
        SocketOpResult::Accepted { .. }
    ) {
        server4.unregister();
        return TestResult::Fail("IPv4 0.0.0.0 listener queued an accepted socket for remote IP");
    }
    let local4 = SocketFile::new(AF_INET, SOCK_STREAM);
    if !matches!(
        local4.dispatch_op(SocketOp::Connect {
            addr: make_sockaddr_in(0x7F00_0001, 22_222),
        }),
        SocketOpResult::Ok(_)
    ) {
        server4.unregister();
        return TestResult::Fail("IPv4 0.0.0.0 listener stopped matching 127.0.0.1");
    }
    if !matches!(
        server4.dispatch_op(SocketOp::Accept),
        SocketOpResult::Accepted { .. }
    ) {
        server4.unregister();
        return TestResult::Fail("IPv4 0.0.0.0 listener accept failed for 127.0.0.1");
    }
    server4.unregister();

    // --- IPv6 ---
    let server6 = SocketFile::new(AF_INET6, SOCK_STREAM);
    if !matches!(
        server6.dispatch_op(SocketOp::Bind {
            addr: make_sockaddr_in6([0u8; 16], 22_223),
        }),
        SocketOpResult::Ok(_)
    ) {
        return TestResult::Fail("IPv6 wildcard bind failed");
    }
    if !matches!(
        server6.dispatch_op(SocketOp::Listen { backlog: 8 }),
        SocketOpResult::Ok(_)
    ) {
        server6.unregister();
        return TestResult::Fail("IPv6 wildcard listen failed");
    }
    let remote6 = SocketFile::new(AF_INET6, SOCK_STREAM);
    let remote6_ip = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    if matches!(
        remote6.dispatch_op(SocketOp::Connect {
            addr: make_sockaddr_in6(remote6_ip, 22_223),
        }),
        SocketOpResult::Ok(_)
    ) {
        server6.unregister();
        return TestResult::Fail("IPv6 [::] listener hijacked remote connect()");
    }
    let v4mapped_remote = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 198, 51, 100, 1];
    let remote_v4mapped6 = SocketFile::new(AF_INET6, SOCK_STREAM);
    if matches!(
        remote_v4mapped6.dispatch_op(SocketOp::Connect {
            addr: make_sockaddr_in6(v4mapped_remote, 22_223),
        }),
        SocketOpResult::Ok(_)
    ) {
        server6.unregister();
        return TestResult::Fail("IPv6 [::] listener hijacked ::ffff:remote connect()");
    }
    if !matches!(
        server6.dispatch_op(SocketOp::Accept),
        SocketOpResult::Err(SockError::WouldBlock)
    ) {
        server6.unregister();
        return TestResult::Fail("IPv6 [::] listener queued an accepted socket for remote IP");
    }
    let local6 = SocketFile::new(AF_INET6, SOCK_STREAM);
    let loopback6 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    if !matches!(
        local6.dispatch_op(SocketOp::Connect {
            addr: make_sockaddr_in6(loopback6, 22_223),
        }),
        SocketOpResult::Ok(_)
    ) {
        server6.unregister();
        return TestResult::Fail("IPv6 [::] listener stopped matching ::1");
    }
    if !matches!(
        server6.dispatch_op(SocketOp::Accept),
        SocketOpResult::Accepted { .. }
    ) {
        server6.unregister();
        return TestResult::Fail("IPv6 [::] listener accept failed for ::1");
    }
    server6.unregister();

    TestResult::Pass
}
kernel_test_in!(
    "userspace",
    smoke_socket_wildcard_listener_does_not_intercept_remote_connect
);
