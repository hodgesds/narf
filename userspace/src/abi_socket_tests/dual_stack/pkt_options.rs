// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/ip_sockglue.c (do_ip_getsockopt), net/ipv6/ipv6_sockglue.c
// (do_ipv6_getsockopt), net/ipv6/tcp_ipv6.c (tcp_v6_do_rcv).
// Linux kernel credits: see LICENSES.md.

//! `IP_PKTOPTIONS` and `IPV6_2292PKTOPTIONS`: what a stream socket says of the packets that
//! it received.

use super::receive_headers::{arrives, HOP};
use super::send_messages::{one_left6, with_nic6, NIC6, PEER6};
use super::*;
use narf_net::tcp::ip_fields::Arrived;

const IP_PKTOPTIONS: u64 = 9;
const IPV6_2292PKTOPTIONS: u64 = 6;
const SOL_IPV6: i32 = 41;
/// `IP_PKTINFO`, `IP_RECVTTL`, `IP_RECVTOS`.
const ASKED4: [u64; 3] = [8, 12, 13];
/// `IPV6_RECVPKTINFO`, `IPV6_RECVHOPLIMIT`, `IPV6_FLOWINFO`, `IPV6_RECVHOPOPTS`.
const ASKED6: [u64; 4] = [49, 51, 11, 53];
const SYN: u8 = 2;
const RST: u8 = 4;
const ACK: u8 = 16;

type Messages = Vec<(i32, i32, Vec<u8>)>;

/// What getsockopt returns with room for `room` bytes, and how many it says there are.
fn ask(fd: u64, level: u64, name: u64, room: usize) -> Result<(i64, Vec<u8>), &'static str> {
    let mut value = [0u8; 256];
    let (result, len) = sockopt_get(fd, level, name, &mut value[..room])?;
    Ok((result, value[..(len as usize).min(room)].to_vec()))
}

fn told(fd: u64, level: u64, name: u64) -> Result<Messages, &'static str> {
    match ask(fd, level, name, 256)? {
        (0, value) => Ok(control_messages(&value)),
        _ => Err("an option was refused"),
    }
}

fn turn_on(fd: u64, level: u64, options: &[u64]) -> Result<(), &'static str> {
    for option in options {
        if sockopt_set_int(fd, level, *option, 1)? != 0 {
            return Err("an option was refused");
        }
    }
    Ok(())
}

fn segment(ports: (u16, u16), seq: u32, ack: u32, flags: u8, data: &[u8]) -> Vec<u8> {
    let header = narf_net::pkt_tcp::TcpHeader {
        src_port: ports.0,
        dst_port: ports.1,
        sequence: seq,
        acknowledgement: ack,
        header_len: 20,
        flags,
        window: 65535,
        ..Default::default()
    };
    let mut segment = Vec::from(&header.encode()[..]);
    segment.extend_from_slice(data);
    segment
}

/// A segment from [`PEER`] arrives on the device with the number 7.
fn arrive4(ports: (u16, u16), seq: u32, ack: u32, flags: u8, (tos, ttl): (u8, u8)) {
    let mut segment = segment(ports, seq, ack, flags, &[]);
    let sum = narf_net::pkt_tcp::ipv4_pseudo_checksum(PEER, NIC_ADDR, &segment);
    segment[16..18].copy_from_slice(&sum.to_be_bytes());
    let rx = Arrived {
        ttl,
        tos,
        ..Arrived::on(7)
    };
    narf_net::tcp::core::handle_segment_from(0, PEER, NIC_ADDR, &segment, rx);
}

/// `IP_PKTINFO`, `IP_TTL` and `IP_TOS` for a socket with the address `local`.
fn messages4(ifindex: u32, local: [u8; 4], ttl: i32, tos: i32) -> Messages {
    let index = ifindex.to_ne_bytes();
    Vec::from([
        (0, 8, [index, local, local].concat()),
        (0, 2, ttl.to_ne_bytes().to_vec()),
        (0, 1, tos.to_ne_bytes().to_vec()),
    ])
}

/// `IPV6_PKTINFO`, `IPV6_HOPLIMIT` and `IPV6_FLOWINFO`.
fn messages6(address: [u8; 16], ifindex: u32, hop_limit: i32, flowinfo: u32) -> Messages {
    let info = [&address[..], &ifindex.to_ne_bytes()].concat();
    Vec::from([
        (SOL_IPV6, 50, info),
        (SOL_IPV6, 52, hop_limit.to_ne_bytes().to_vec()),
        (SOL_IPV6, 11, flowinfo.to_be_bytes().to_vec()),
    ])
}

fn over_ipv4() -> Result<(), &'static str> {
    const PORT: u16 = 46_350;
    for (at, port) in [(At::Inet([0; 4]), PORT), (At::Inet6(ANY6), PORT + 1)] {
        let listener = listening(at, port)?;
        let ports = (710, port);
        let _ = sent(6);
        arrive4(ports, 100, 0, SYN, (0x20, 60));
        let answer = sent(6).pop().ok_or("no SYN-ACK left")?;
        let next = u32::from_be_bytes([answer[4], answer[5], answer[6], answer[7]]).wrapping_add(1);
        arrive4(ports, 101, next, ACK, (0x48, 61));
        let (conn, _) = accept(listener)?;
        if !told(conn, so::IPPROTO_IP, IP_PKTOPTIONS)?.is_empty() {
            return Err("a socket that asked for nothing is told something");
        }
        turn_on(conn, so::IPPROTO_IP, &ASKED4)?;
        if told(conn, so::IPPROTO_IP, IP_PKTOPTIONS)? != messages4(7, NIC_ADDR, 61, 0x48) {
            return Err("IP_PKTOPTIONS does not say how the connection was opened");
        }
        // One that has not enough room is cut.
        let (_, cut) = ask(conn, so::IPPROTO_IP, IP_PKTOPTIONS, 20)?;
        if cut.len() != 20 || cut[..8] != 20u64.to_ne_bytes() || cut[16..] != 7u32.to_ne_bytes() {
            return Err("a message with too little room is not cut");
        }
        if matches!(at, At::Inet6(_)) {
            turn_on(conn, so::IPPROTO_IPV6, &ASKED6)?;
            let expected = messages6(mapped(PEER), 7, 61, 0);
            if told(conn, so::IPPROTO_IPV6, IPV6_2292PKTOPTIONS)? != expected {
                return Err("an AF_INET6 socket says something else of an IPv4 connection");
            }
        }
        arrive4(ports, 101, 0, RST, (0, 64));
        sockopt_close(&[conn, listener]);
    }

    // One that this host opens has the values that a socket begins with.
    let client = bound(At::Inet(NIC_ADDR), SOCK_STREAM, PORT + 2)?;
    turn_on(client, so::IPPROTO_IP, &ASKED4)?;
    if connect_at(client, At::Inet(PEER), 80) != Some(EINPROGRESS)
        || told(client, so::IPPROTO_IP, IP_PKTOPTIONS)? != messages4(0, NIC_ADDR, 1, 0)
    {
        return Err("a socket that connects says something of packets that it did not get");
    }
    let datagrams = socket_for(At::Inet([0; 4]), SOCK_DGRAM)?;
    if ask(datagrams, so::IPPROTO_IP, IP_PKTOPTIONS, 256)?.0 != ENOPROTOOPT {
        return Err("IP_PKTOPTIONS is not for stream sockets alone");
    }
    sockopt_close(&[client, datagrams]);
    Ok(())
}
/// `do_ip_getsockopt`: a stream socket says with IP_PKTOPTIONS how the segment arrived that
/// opened its connection, as control messages for what it asked for.
fn smoke_abi_pkt_options_of_ipv4() -> TestResult {
    with_nic(over_ipv4)
}
kernel_test_in!("syscall_abi/pkt-options", smoke_abi_pkt_options_of_ipv4);

fn over_ipv6() -> Result<(), &'static str> {
    const PORT: u16 = 46_353;
    const LABEL: u32 = 0x12345;
    let ports = (711, PORT);
    let checked = |seq: u32, ack: u32, flags: u8, data: &[u8]| {
        let mut segment = segment(ports, seq, ack, flags, data);
        let sum = narf_net::pkt_ipv6::pseudo_checksum(PEER6, NIC6, 6, &segment);
        segment[16..18].copy_from_slice(&sum.to_be_bytes());
        segment
    };
    // A packet without a flow label and extension headers.
    let plain = |segment: &[u8], hop_limit: u8| {
        let mut packet = Vec::from([0x60, 0, 0, 0, 0, segment.len() as u8, 6, hop_limit]);
        packet.extend_from_slice(&PEER6);
        packet.extend_from_slice(&NIC6);
        packet.extend_from_slice(segment);
        let _ = narf_net::ipv6_stack::rx_frame(NIC, &packet);
    };
    let device = narf_net::iface::ifindex_of(NIC).ok_or("no index")?;
    // The packets of `arrives` have a hop limit of 57.
    let mut whole = messages6(NIC6, device, 57, LABEL);
    whole.push((SOL_IPV6, 54, HOP.to_vec()));

    let listener = listening(At::Inet6(NIC6), PORT)?;
    turn_on(listener, so::IPPROTO_IPV6, &ASKED6)?;
    let _ = one_left6();
    arrives(6, &checked(100, 0, SYN, &[]));
    let answer = one_left6()?;
    let next = u32::from_be_bytes([answer[44], answer[45], answer[46], answer[47]]).wrapping_add(1);
    plain(&checked(101, next, ACK, &[]), 64);
    let (conn, _) = accept(listener)?;
    let told = || told(conn, so::IPPROTO_IPV6, IPV6_2292PKTOPTIONS);
    if told()? != whole {
        return Err("the connection does not keep the options of the SYN");
    }
    plain(&checked(101, next, ACK, b"data"), 58);
    if told()? != messages6(PEER6, device, 58, 0) {
        return Err("a packet without options did not take the place of the one with them");
    }
    arrives(6, &checked(105, next, ACK, b"data"));
    if told()? != whole {
        return Err("the options of the last packet are not told");
    }
    // Not the next one.
    plain(&checked(200, next, ACK, b"data"), 59);
    if told()? != whole {
        return Err("a segment that is not the next one counted");
    }
    plain(&checked(109, 0, RST, &[]), 64);
    sockopt_close(&[conn, listener]);
    Ok(())
}
/// `tcp_v6_do_rcv`: an AF_INET6 stream socket says with IPV6_2292PKTOPTIONS what it asked
/// for of the packet of the last segment, first of the SYN.
fn smoke_abi_pkt_options_of_ipv6() -> TestResult {
    with_nic6(over_ipv6)
}
kernel_test_in!("syscall_abi/pkt-options", smoke_abi_pkt_options_of_ipv6);

/// The socket that accepts a connection within the host says what the other one's packets
/// have.
fn smoke_abi_pkt_options_within_the_host() -> TestResult {
    const PORT: u16 = 46_354;
    with_setup(|| {
        let listener = listening(At::Inet(LOOP4), PORT)?;
        let client = socket_for(At::Inet(LOOP4), SOCK_STREAM)?;
        for (name, value) in [(so::IP_TTL, 33), (1, 0x20)] {
            if sockopt_set_int(client, so::IPPROTO_IP, name, value)? != 0 {
                return Err("an option was refused");
            }
        }
        if connect_at(client, At::Inet(LOOP4), PORT) != Some(0) {
            return Err("connect within the host failed");
        }
        let (conn, _) = accept(listener)?;
        turn_on(conn, so::IPPROTO_IP, &ASKED4)?;
        turn_on(client, so::IPPROTO_IP, &ASKED4)?;
        let lo = narf_net::iface::ifindex_of("lo").ok_or("no lo")?;
        if told(conn, so::IPPROTO_IP, IP_PKTOPTIONS)? != messages4(lo, LOOP4, 33, 0x20) {
            return Err("the accepted socket does not say how its connection was opened");
        }
        if told(client, so::IPPROTO_IP, IP_PKTOPTIONS)? != messages4(0, LOOP4, 1, 0) {
            return Err("the socket that connected says something of packets");
        }
        sockopt_close(&[client, conn, listener]);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/pkt-options",
    smoke_abi_pkt_options_within_the_host
);
