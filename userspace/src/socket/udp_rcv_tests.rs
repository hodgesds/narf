// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/udp.c (udp_recvmsg, first_packet_length, udp_poll,
// udp_queue_rcv_one_skb), net/ipv6/udp.c (udpv6_recvmsg).
// Linux kernel credits: see LICENSES.md.

//! What a program sees of UDP datagrams whose checksum nobody has looked at before they are
//! read (`socket/udp_rcv.rs`), over IPv4, over IPv6, and over IPv4 to an AF_INET6 socket.

use super::*;
use narf_filesystem::POLL_IN;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_net::udp_rx::UdpSum;
use narf_net::udp_sock::RxIpMeta;

type Outcome = Result<(), &'static str>;

const RIGHT: &[u8] = b"the bytes of a datagram whose checksum is right";
const WRONG: &[u8] = b"and of one whose checksum is not";
const PEER_PORT: u16 = 4_000;
const LOOPBACK6: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const PEER6: [u8; 16] = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99];

/// The family of a socket, and whether datagrams come to it over IPv6.
type Kind = (u16, bool);
const KINDS: [Kind; 3] = [(AF_INET, false), (AF_INET6, true), (AF_INET6, false)];

/// The counter `name` of UDP over IPv6.
fn of_ipv6(name: &str) -> u64 {
    let shown = narf_net::ipv6::mib::render(0, None);
    let count = shown.lines().find_map(|line| line.strip_prefix(name));
    count
        .and_then(|count| count.trim().parse().ok())
        .unwrap_or(0)
}

/// `InCsumErrors` of UDP over IPv4 and over IPv6.
fn errors() -> [u64; 2] {
    let of_ipv4 = narf_net::udp_rx::mib_in(0).in_csum_errors;
    [of_ipv4, of_ipv6("Udp6InCsumErrors")]
}

/// A datagram with `payload` comes to `port`, and nobody has looked at its checksum.
fn arrives((_, ipv6): Kind, port: u16, payload: &[u8], right: bool) -> Outcome {
    let rest = !narf_net::pkt::ones_complement_sum(payload);
    let meta = RxIpMeta {
        ttl: 64,
        sum: UdpSum::Unknown(if right { rest } else { rest ^ 0x0100 }),
        ..Default::default()
    };
    let (src, dst): (&[u8], &[u8]) = match ipv6 {
        true => (&PEER6, &LOOPBACK6),
        false => (&[192, 0, 2, 9], &[127, 0, 0, 1]),
    };
    deliver_wire_datagram(0, src, PEER_PORT, dst, port, payload, 0, meta)
        .then_some(())
        .ok_or("a datagram came to no socket")
}

fn receive(socket: &TcbArc<SocketFile>, buf: &mut [u8], flags: u32) -> SocketOpResult {
    socket.dispatch_op(SocketOp::Recv { buf, flags })
}

fn is_empty(socket: &TcbArc<SocketFile>) -> bool {
    let mut buf = [0; 8];
    matches!(
        receive(socket, &mut buf, 0),
        SocketOpResult::Err(SockError::WouldBlock)
    )
}

/// What waits is charged to the receive buffer.
fn charged(socket: &SocketFile) -> u32 {
    let of_ipv4 = inet_dgram::snapshot_of(socket).map(|row| row.rx_queue);
    let of_ipv6 = || inet6_dgram::snapshot_of(socket).map(|row| row.rx_queue);
    of_ipv4.or_else(of_ipv6).unwrap_or(0)
}

/// Run `test` with a socket of each kind that is bound to a port from `port` on.
fn with_each(port: u16, test: impl Fn(Kind, &TcbArc<SocketFile>, u16) -> Outcome) -> TestResult {
    for (kind, port) in KINDS.into_iter().zip(port..) {
        let socket = SocketFile::new(kind.0, SOCK_DGRAM);
        let addr = match kind.0 {
            AF_INET => make_sockaddr_in(0, port),
            _ => make_sockaddr_in6([0; 16], port),
        };
        let outcome = match socket.dispatch_op(SocketOp::Bind { addr }) {
            SocketOpResult::Ok(_) => test(kind, &socket, port),
            _ => Err("no socket for the test"),
        };
        socket.unregister();
        if let Err(why) = outcome {
            return TestResult::Fail(why);
        }
    }
    TestResult::Pass
}

/// `udp_recvmsg`, `udpv6_recvmsg`: wrong datagrams wait and are charged like others. A receive
/// call drops them, whole or cut short, peeking or not, and gives the next one that is right.
fn wrong_datagrams_go_when_they_are_read() -> TestResult {
    with_each(31_981, |kind, socket, port| {
        let mut wanted = errors();
        for flags in [0, MSG_PEEK] {
            for room in [RIGHT.len(), 5] {
                arrives(kind, port, WRONG, false)?;
                arrives(kind, port, RIGHT, true)?;
                arrives(kind, port, WRONG, false)?;
                if errors() != wanted || charged(socket) as usize <= RIGHT.len() + 2 * WRONG.len() {
                    return Err("a wrong datagram does not wait, or is not charged");
                }
                let mut buf = [0; RIGHT.len()];
                let (copied, len) = match receive(socket, &mut buf[..room], flags) {
                    SocketOpResult::Received { n, .. } => (n, n),
                    SocketOpResult::ReceivedTruncated {
                        copied, full_len, ..
                    } => (copied, full_len),
                    _ => return Err("nothing was read behind a wrong datagram"),
                };
                if (copied, len) != (room, RIGHT.len()) || buf[..room] != RIGHT[..room] {
                    return Err("what was read is not the datagram that is right");
                }
                let of = usize::from(kind.1);
                wanted[of] += 1;
                if errors() != wanted {
                    return Err("a wrong datagram that a receive call drops is not counted");
                }
                let again = |buf: &mut [u8]| matches!(receive(socket, buf, 0), SocketOpResult::Received { n, .. } if n == RIGHT.len());
                if flags == MSG_PEEK && !again(&mut buf) {
                    return Err("a datagram that was peeked at is not there");
                }
                wanted[of] += 1;
                if !is_empty(socket) || errors() != wanted || charged(socket) != 0 {
                    return Err("the last wrong datagram stays, or its charge does");
                }
            }
        }
        if socket.dgram_readiness.mask() & POLL_IN != 0 {
            return Err("an empty queue is still readable");
        }
        Ok(())
    })
}
kernel_test_in!("userspace/udp_rcv", wrong_datagrams_go_when_they_are_read);

/// `udp_poll`: a socket that waits is not told of a wrong datagram, which goes and counts for
/// UDP of IPv4 whatever the socket is. One with O_NONBLOCK is told, and asks in vain.
fn a_poll_looks_at_the_checksum_for_who_waits() -> TestResult {
    with_each(31_985, |kind, socket, port| {
        let readable = || socket.poll_readiness() & POLL_IN != 0;
        let start = errors();
        arrives(kind, port, WRONG, false)?;
        if readable() || errors() != [start[0] + 1, start[1]] || charged(socket) != 0 {
            return Err("a socket that waits is readable for a wrong datagram");
        }
        arrives(kind, port, WRONG, false)?;
        arrives(kind, port, RIGHT, true)?;
        if !readable() || errors() != [start[0] + 2, start[1]] {
            return Err("a right datagram behind a wrong one is not seen");
        }
        if is_empty(socket) || readable() {
            return Err("the right datagram was not read");
        }
        socket.set_nonblock(true);
        arrives(kind, port, WRONG, false)?;
        if !readable() || errors() != [start[0] + 2, start[1]] {
            return Err("O_NONBLOCK does not leave the checksum to the receive call");
        }
        if !is_empty(socket) || readable() {
            return Err("a receive call without a right datagram does not say so");
        }
        Ok(())
    })
}
kernel_test_in!(
    "userspace/udp_rcv",
    a_poll_looks_at_the_checksum_for_who_waits
);

/// `udp_ioctl`: SIOCINQ is the length of the first datagram that is right, and drops those
/// before it.
fn the_next_length_is_of_a_right_datagram() -> TestResult {
    with_each(31_989, |kind, socket, port| {
        let start = errors();
        arrives(kind, port, WRONG, false)?;
        arrives(kind, port, WRONG, false)?;
        arrives(kind, port, RIGHT, true)?;
        if socket.inq_bytes() != RIGHT.len() || errors() != [start[0] + 2, start[1]] {
            return Err("SIOCINQ is not about the first right datagram");
        }
        if is_empty(socket) {
            return Err("SIOCINQ took the right datagram");
        }
        arrives(kind, port, WRONG, false)?;
        if socket.inq_bytes() != 0 || charged(socket) != 0 {
            return Err("SIOCINQ is not 0 with nothing to read");
        }
        Ok(())
    })
}
kernel_test_in!("userspace/udp_rcv", the_next_length_is_of_a_right_datagram);

/// `__udp_enqueue_schedule_skb`: SO_RCVBUF bounds wrong datagrams too, and there is room again
/// when they go.
fn wrong_datagrams_are_bounded_by_the_receive_buffer() -> TestResult {
    with_each(31_993, |kind, socket, port| {
        const ROOM: u32 = 4_608;
        socket.options.lock().rcvbuf = ROOM;
        let start = errors();
        for _ in 0..64 {
            arrives(kind, port, WRONG, false)?;
        }
        let full = charged(socket);
        arrives(kind, port, RIGHT, true)?;
        if full <= ROOM || full > 2 * ROOM || charged(socket) != full {
            return Err("wrong datagrams take more than the receive buffer");
        }
        if !is_empty(socket) || charged(socket) != 0 {
            return Err("the receive buffer is not given back");
        }
        let dropped = errors()[usize::from(kind.1)] - start[usize::from(kind.1)];
        if dropped == 0 || dropped >= 64 {
            return Err("not those that waited are counted");
        }
        arrives(kind, port, RIGHT, true)?;
        if is_empty(socket) {
            return Err("there is no room again");
        }
        Ok(())
    })
}
kernel_test_in!(
    "userspace/udp_rcv",
    wrong_datagrams_are_bounded_by_the_receive_buffer
);

/// `udp_queue_rcv_one_skb`, `udpv6_queue_rcv_one_skb`: for a socket with a filter the checksum
/// is looked at on arrival.
fn a_filter_wants_the_checksum_on_arrival() -> TestResult {
    with_each(31_997, |kind, socket, port| {
        // `ret #-1`, which takes all.
        let mut image = alloc::vec![6, 0, 0, 0];
        image.extend_from_slice(&u32::MAX.to_ne_bytes());
        let all = narf_net::cbpf::Program::from_bytes(&image).ok_or("no filter")?;
        socket.options.lock().classic_filter = Some(Arc::new(all));
        let mut wanted = errors();
        wanted[usize::from(kind.1)] += 1;
        arrives(kind, port, WRONG, false)?;
        if errors() != wanted || charged(socket) != 0 {
            return Err("a wrong datagram waits at a socket with a filter");
        }
        arrives(kind, port, RIGHT, true)?;
        if is_empty(socket) || errors() != wanted {
            return Err("a right datagram does not come to a socket with a filter");
        }
        Ok(())
    })
}
kernel_test_in!("userspace/udp_rcv", a_filter_wants_the_checksum_on_arrival);

/// `udpv6_rcv`: a datagram over IPv6 without a checksum is for a socket with
/// `UDP_NO_CHECK6_RX`, and counts as a wrong one at another.
fn a_datagram_without_a_checksum_has_to_be_asked_for() -> TestResult {
    with_each(32_001, |kind, socket, port| {
        if !kind.1 {
            return Ok(());
        }
        let meta = RxIpMeta {
            ttl: 64,
            sum: UdpSum::Missing,
            ..Default::default()
        };
        let arrives =
            || deliver_wire_datagram(0, &PEER6, PEER_PORT, &LOOPBACK6, port, RIGHT, 0, meta);
        let start = errors();
        if !arrives() || errors() != [start[0], start[1] + 1] || charged(socket) != 0 {
            return Err("a datagram without a checksum is not refused");
        }
        socket.options.lock().ext.udp_no_check6_rx = true;
        if !arrives() || is_empty(socket) || errors() != [start[0], start[1] + 1] {
            return Err("UDP_NO_CHECK6_RX does not let it in");
        }
        Ok(())
    })
}
kernel_test_in!(
    "userspace/udp_rcv",
    a_datagram_without_a_checksum_has_to_be_asked_for
);

/// `sk_filter_trim_cap`: a filter sees a datagram from its UDP header on. It says whether the
/// socket gets it, and how much of it. One that it refuses is in `InErrors` alone.
fn a_filter_says_what_comes_in() -> TestResult {
    with_each(32_005, |kind, socket, port| {
        // Of what begins with a `t` the header and five bytes, of the rest nothing:
        // `ldb [8]`, `jeq #'t', 0, 1`, `ret #13`, `ret #0`.
        let program: [(u16, [u8; 2], u32); 4] = [
            (0x30, [0, 0], 8),
            (0x15, [0, 1], u32::from(b't')),
            (0x06, [0, 0], 13),
            (0x06, [0, 0], 0),
        ];
        let mut image = Vec::new();
        for (code, jumps, k) in program {
            image.extend_from_slice(&code.to_ne_bytes());
            image.extend_from_slice(&jumps);
            image.extend_from_slice(&k.to_ne_bytes());
        }
        let filter = narf_net::cbpf::Program::from_bytes(&image).ok_or("no filter")?;
        socket.options.lock().classic_filter = Some(Arc::new(filter));
        let refused = || match kind.1 {
            true => of_ipv6("Udp6InErrors"),
            false => narf_net::udp_rx::mib_in(0).in_errors,
        };
        let (before, wrong) = (refused(), errors());
        arrives(kind, port, WRONG, true)?;
        if refused() != before + 1 || errors() != wrong || charged(socket) != 0 {
            return Err("a filter does not keep a datagram out");
        }
        arrives(kind, port, RIGHT, true)?;
        let mut buf = [0; RIGHT.len()];
        match receive(socket, &mut buf, 0) {
            SocketOpResult::Received { n: 5, .. } if buf[..5] == RIGHT[..5] => Ok(()),
            _ => Err("a filter does not say how much of a datagram comes in"),
        }
    })
}
kernel_test_in!("userspace/udp_rcv", a_filter_says_what_comes_in);

/// `udp_drops_inc`, `sock_recv_drops`: a socket counts what it drops, and a datagram that
/// comes after that says how many with `SO_RXQ_OVFL`.
fn a_socket_tells_what_it_dropped() -> TestResult {
    with_each(32_009, |kind, socket, port| {
        let mut buf = [0; WRONG.len()];
        arrives(kind, port, WRONG, false)?;
        if !is_empty(socket) || socket.drops() != 1 {
            return Err("a datagram that was dropped is not counted");
        }
        let mut memory = [0; 36];
        let _ = socket.handle_getsockopt(SOL_SOCKET, sockopt::SO_MEMINFO, &mut memory);
        if memory[32..] != 1u32.to_ne_bytes() {
            return Err("SO_MEMINFO does not say what was dropped");
        }
        let told = |socket: &SocketFile| match kind.0 {
            AF_INET => socket.take_inet4_recv_ancillary().map(|rx| rx.dropcount),
            _ => socket.take_inet6_recv_ancillary().map(|rx| rx.dropcount),
        };
        for (asked, wanted) in [(false, 0), (true, 1)] {
            socket.options.lock().ext.rxq_ovfl = asked;
            arrives(kind, port, RIGHT, true)?;
            let _ = receive(socket, &mut buf, 0);
            if told(socket) != Some(wanted) {
                return Err("a datagram does not say how many were dropped before it");
            }
        }
        // SOL_SOCKET and SO_RXQ_OVFL.
        let cmsg = (1, 40, 1u32.to_ne_bytes().to_vec());
        if socket.recv_drops_cmsg(1) != Some(cmsg) || socket.recv_drops_cmsg(0).is_some() {
            return Err("SO_RXQ_OVFL has not the control message of Linux");
        }
        Ok(())
    })
}
kernel_test_in!("userspace/udp_rcv", a_socket_tells_what_it_dropped);
