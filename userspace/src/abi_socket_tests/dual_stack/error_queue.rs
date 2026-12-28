// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/ip_sockglue.c (ip_recv_error, ip_icmp_error),
// net/ipv6/datagram.c (ipv6_recv_error, ipv6_local_error, ipv6_recv_rxpmtu),
// net/ipv4/raw.c (raw_err), net/ipv4/ping.c (ping_err).
// Linux kernel credits: see LICENSES.md.

//! What `recvmsg(MSG_ERRQUEUE)` says of ICMP errors, and which sockets hear of them.

use super::send_messages::{left6, one_left6, with_nic6, NIC6, PEER6};
use super::*;
use narf_net::icmp_sock::EchoRxMeta;

const MSG_ERRQUEUE: u64 = 0x2000;
const SO_ERROR: u64 = 4;
const SOL_IP: i32 = 0;
const SOL_IPV6: i32 = 41;
const IP_RECVERR: i32 = 11;
const IPV6_RECVERR: i32 = 25;
const IPPROTO_ICMP: u64 = 1;
const EHOSTUNREACH: i32 = 113;
const EREMOTEIO: i32 = 121;

/// A router on the way to [`PEER`].
const ROUTER: [u8; 4] = [198, 18, 146, 9];

fn turn_on(fd: u64, level: u64, options: &[u64]) -> Result<(), &'static str> {
    for option in options {
        if sockopt_set_int(fd, level, *option, 1)? != 0 {
            return Err("an option was refused");
        }
    }
    Ok(())
}

/// The IPv4 packet that left last, from its IP header on.
fn last_left() -> Result<Vec<u8>, &'static str> {
    let frames = core::mem::take(&mut *TX.lock());
    let packet = frames.last().map(|f| f[14..].to_vec());
    packet.ok_or("no packet left")
}

/// An ICMP error from [`ROUTER`] about `packet` arrives on [`NIC`], with a TTL of 77 and
/// the type of service 0xc0.
fn icmp_error(kind: u8, code: u8, packet: &[u8]) {
    let mut body = Vec::from([kind, code, 0, 0, 0, 0, 0, 0]);
    body.extend_from_slice(packet);
    let checksum = narf_net::pkt::ip_checksum(&body);
    body[2..4].copy_from_slice(&checksum.to_be_bytes());
    let meta = EchoRxMeta {
        ttl: 77,
        tos: 0xc0,
        ifindex: narf_net::iface::ifindex_of(NIC).unwrap_or(0),
        dst: NIC_ADDR,
        ..Default::default()
    };
    narf_net::icmp_sock::on_icmp_rx_meta(0, ROUTER, NIC_ADDR, &body, meta);
}

/// `struct sock_extended_err` with the errno, the origin and the type and code.
fn extended(errno: i32, origin: u8, [kind, code]: [u8; 2], info: u32) -> Vec<u8> {
    let mut data = Vec::from(errno.to_ne_bytes());
    data.extend_from_slice(&[origin, kind, code, 0]);
    data.extend_from_slice(&info.to_ne_bytes());
    data.extend_from_slice(&[0; 4]);
    data
}

fn next_error(fd: u64) -> Result<Message, &'static str> {
    receive_by(fd, MSG_ERRQUEUE)?.ok_or("no error is queued")
}

/// `ip_recv_error`: with an ICMP error come the messages that the socket asked for, about
/// the packet of the error, before `IP_RECVERR`. The port of `IP_ORIGDSTADDR` is the one
/// that Linux reads behind the headers. An AF_INET6 socket has the address in its own
/// family too (`ipv6_recv_error`).
fn messages_of_an_icmp_error() -> Result<(), &'static str> {
    const PORT: u16 = 46_290;
    // IP_PKTINFO, IP_RECVTTL, IP_RECVTOS, IP_RECVORIGDSTADDR, IP_RECVERR.
    const ASKED: [u64; 5] = [8, 12, 13, 20, 11];
    let ifindex = narf_net::iface::ifindex_of(NIC).ok_or("no device")?;
    let mut pktinfo = Vec::from(ifindex.to_ne_bytes());
    pktinfo.extend_from_slice(&[0; 4]);
    pktinfo.extend_from_slice(&NIC_ADDR);
    // "question": its third and fourth byte.
    let mut origdst = Vec::from((AF_INET as u16).to_ne_bytes());
    origdst.extend_from_slice(b"es");
    origdst.extend_from_slice(&NIC_ADDR);
    origdst.resize(16, 0);
    let of_ipv4 = [
        (SOL_IP, 8, pktinfo),
        (SOL_IP, 2, 77i32.to_ne_bytes().to_vec()),
        (SOL_IP, 1, Vec::from([0xc0])),
        (SOL_IP, 20, origdst),
    ];
    let error = extended(EHOSTUNREACH, 2, [11, 0], 0);
    for (at, to) in [
        (At::Inet(NIC_ADDR), At::Inet(PEER)),
        (At::Inet6(mapped(NIC_ADDR)), At::Inet6(mapped(PEER))),
    ] {
        let v6 = matches!(at, At::Inet6(_));
        let fd = bound(at, SOCK_DGRAM, PORT)?;
        turn_on(fd, so::IPPROTO_IP, &ASKED)?;
        let mut expected = Vec::from(of_ipv4.clone());
        let mut last = error.clone();
        if v6 {
            // IPV6_RECVPKTINFO.
            turn_on(fd, so::IPPROTO_IPV6, &[49])?;
            let mut info = Vec::from(mapped(NIC_ADDR));
            info.extend_from_slice(&ifindex.to_ne_bytes());
            expected.insert(0, (SOL_IPV6, 50, info));
            last.extend_from_slice(&sockaddr_in6(mapped(ROUTER), 0, 0));
            expected.push((SOL_IPV6, IPV6_RECVERR, last));
        } else {
            last.extend_from_slice(&sockaddr_in(u32::from_be_bytes(ROUTER), 0));
            expected.push((SOL_IP, IP_RECVERR, last));
        }
        let _ = last_left();
        if send_to(fd, b"question", &sockaddr(to, 53), &[]) != Some(8) {
            return Err("a datagram was refused");
        }
        icmp_error(11, 0, &last_left()?);
        let told = next_error(fd)?;
        if told.data[..told.len] != *b"question" || told.from.1 != mapped(PEER) {
            return Err("the error does not hold the datagram and say where it went");
        }
        if told.control != expected {
            return Err("the control messages of an ICMP error are not those of Linux");
        }
        sockopt_close(&[fd]);
    }
    Ok(())
}
fn smoke_abi_error_queue_messages_of_an_icmp_error() -> TestResult {
    with_nic(messages_of_an_icmp_error)
}
kernel_test_in!(
    "syscall_abi/error-queue",
    smoke_abi_error_queue_messages_of_an_icmp_error
);

/// `ipv6_recv_error`: the same for ICMPv6.
fn messages_of_an_icmpv6_error() -> Result<(), &'static str> {
    const PORT: u16 = 46_291;
    // IPV6_RECVPKTINFO, IPV6_RECVHOPLIMIT, IPV6_RECVTCLASS, IPV6_RECVORIGDSTADDR,
    // IPV6_RECVERR.
    const ASKED: [u64; 5] = [49, 51, 66, 74, 25];
    let ifindex = narf_net::iface::ifindex_of(NIC).ok_or("no device")?;
    let fd = bound(At::Inet6(NIC6), SOCK_DGRAM, PORT)?;
    turn_on(fd, so::IPPROTO_IPV6, &ASKED)?;
    let to = sockaddr(At::Inet6(PEER6), 53);
    if send_to(fd, b"question", &to, &[]) != Some(8) {
        return Err("a datagram was refused");
    }
    let mut error = Vec::from([3, 0, 0, 0, 0, 0, 0, 0]);
    error.extend_from_slice(&one_left6()?);
    let checksum = narf_net::ipv6_stack::icmp6_checksum(PEER6, NIC6, &error);
    error[2..4].copy_from_slice(&checksum.to_be_bytes());
    // Traffic class 0x2c, hop limit 61.
    let mut packet = Vec::from([0x62, 0xc0, 0, 0, 0, error.len() as u8, 58, 61]);
    packet.extend_from_slice(&PEER6);
    packet.extend_from_slice(&NIC6);
    packet.extend_from_slice(&error);
    narf_net::ipv6_stack::rx_frame(NIC, &packet);
    let mut info = Vec::from(NIC6);
    info.extend_from_slice(&ifindex.to_ne_bytes());
    let mut origdst = sockaddr_in6(NIC6, 0, 0).to_vec();
    origdst[2..4].copy_from_slice(b"es");
    let mut last = extended(EHOSTUNREACH, 3, [3, 0], 0);
    last.extend_from_slice(&sockaddr_in6(PEER6, 0, 0));
    let expected = [
        (SOL_IPV6, 50, info),
        (SOL_IPV6, 52, 61i32.to_ne_bytes().to_vec()),
        (SOL_IPV6, 67, 0x2ci32.to_ne_bytes().to_vec()),
        (SOL_IPV6, 74, origdst),
        (SOL_IPV6, IPV6_RECVERR, last),
    ];
    let told = next_error(fd)?;
    if told.control != expected {
        return Err("the control messages of an ICMPv6 error are not those of Linux");
    }
    sockopt_close(&[fd]);
    Ok(())
}
fn smoke_abi_error_queue_messages_of_an_icmpv6_error() -> TestResult {
    with_nic6(messages_of_an_icmpv6_error)
}
kernel_test_in!(
    "syscall_abi/error-queue",
    smoke_abi_error_queue_messages_of_an_icmpv6_error
);

/// `ipv6_local_error`, `ipv6_local_rxpmtu`: a datagram that is too long for one packet
/// leaves in the error queue how long it may be, with the extension headers off. One with
/// IPV6_DONTFRAG makes the next receive say so with IPV6_PATHMTU, once.
fn too_long_over_ipv6() -> Result<(), &'static str> {
    const PORT: u16 = 46_292;
    const IPV6_RECVPATHMTU: u64 = 60;
    const IPV6_DONTFRAG: u64 = 62;
    const IPV6_DSTOPTS: i32 = 59;
    let fd = bound(At::Inet6(NIC6), SOCK_DGRAM, PORT)?;
    turn_on(fd, so::IPPROTO_IPV6, &[25, IPV6_RECVPATHMTU, IPV6_DONTFRAG])?;
    let to = sockaddr(At::Inet6(PEER6), 53);
    let options: [(i32, i32, &[u8]); 1] = [(SOL_IPV6, IPV6_DSTOPTS, &[0, 0, 1, 4, 0, 0, 0, 0])];
    let long = [b'l'; 1500];
    if send_to(fd, &long, &to, &options) != Some(EMSGSIZE_ERR) || !left6().is_empty() {
        return Err("a datagram that is too long was sent");
    }
    let told = next_error(fd)?;
    // No address with a local error.
    let mut local = extended(90, 1, [0, 0], 1492);
    local.resize(44, 0);
    if told.len != 0 || told.from != (AF_INET6, PEER6, 53) {
        return Err("the local error does not say where the datagram was to go");
    }
    if told.control != [(SOL_IPV6, IPV6_RECVERR, local)] {
        return Err("the local error does not say how long a datagram may be");
    }
    let next = receive(fd)?.ok_or("IPV6_RECVPATHMTU says nothing")?;
    let mut info = sockaddr_in6(PEER6, 0, 0).to_vec();
    info.extend_from_slice(&1492u32.to_ne_bytes());
    if next.len != 0 || next.control != [(SOL_IPV6, 61, info)] {
        return Err("IPV6_PATHMTU does not say how long a datagram may be");
    }
    if receive(fd)?.is_some() {
        return Err("IPV6_PATHMTU is said twice");
    }
    sockopt_close(&[fd]);
    Ok(())
}
fn smoke_abi_error_queue_too_long_over_ipv6() -> TestResult {
    with_nic6(too_long_over_ipv6)
}
kernel_test_in!(
    "syscall_abi/error-queue",
    smoke_abi_error_queue_too_long_over_ipv6
);

fn pending(fd: u64) -> Result<i32, &'static str> {
    sockopt_get_int(fd, SOL_SOCKET, SO_ERROR)
}

/// `raw_err`, `ping_err`: raw and ping sockets hear of errors about what they sent. With
/// IP_RECVERR all are queued, with the ICMP message that was sent; without, a connected
/// socket hears of the hard ones. A ping socket is even told of a source quench.
fn raw_and_ping() -> Result<(), &'static str> {
    let before = narf_net::icmp_sock::ping_group_range(0);
    narf_net::icmp_sock::set_ping_group_range(0, (0, u32::MAX - 1));
    let opened = socket_errno(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, IPPROTO_ICMP);
    narf_net::icmp_sock::set_ping_group_range(0, before);
    let open = |fd: i64| match fd {
        fd if fd >= 0 => Ok(fd as u64),
        _ => Err("a raw or ping socket was refused"),
    };
    let ping = open(opened?)?;
    let raw = open(socket_errno(
        AF_INET,
        SOCK_RAW | SOCK_NONBLOCK,
        IPPROTO_ICMP,
    )?)?;
    let echo = [8, 0, 0, 0, 0, 7, 0, 1, b'd', b'a', b't', b'a'];
    let to = sockaddr(At::Inet(PEER), 0);
    for (fd, is_ping) in [(ping, true), (raw, false)] {
        let _ = last_left();
        if connect_to(fd, &to) != Some(0) || send_to(fd, &echo, &to, &[]) != Some(12) {
            return Err("a message was refused");
        }
        let sent = last_left()?;
        icmp_error(11, 0, &sent);
        if pending(fd)? != 0 {
            return Err("a soft error was reported without IP_RECVERR");
        }
        icmp_error(3, 3, &sent);
        if pending(fd)? != (-ECONNREFUSED) as i32 {
            return Err("a hard error was not reported to a connected socket");
        }
        turn_on(fd, so::IPPROTO_IP, &[IP_RECVERR as u64])?;
        icmp_error(11, 0, &sent);
        if pending(fd)? != EHOSTUNREACH {
            return Err("a soft error was not reported with IP_RECVERR");
        }
        let told = next_error(fd)?;
        if told.data[..told.len] != sent[20..] || told.from != (AF_INET, mapped(PEER), 0) {
            return Err("the error does not hold the ICMP message");
        }
        let mut expected = extended(EHOSTUNREACH, 2, [11, 0], 0);
        expected.extend_from_slice(&sockaddr_in(u32::from_be_bytes(ROUTER), 0));
        if told.control != [(SOL_IP, IP_RECVERR, expected)] {
            return Err("the error is not the one that arrived");
        }
        // That a packet was not put together in time is no news.
        icmp_error(11, 1, &sent);
        icmp_error(4, 0, &sent);
        if pending(fd)? != if is_ping { EREMOTEIO } else { 0 } {
            return Err("a source quench is not for ping sockets alone");
        }
        while receive_by(fd, MSG_ERRQUEUE)?.is_some() {}
        if pending(fd)? != 0 {
            return Err("an error that was read is still pending");
        }
        // So that it does not hear of the next one's.
        sockopt_close(&[fd]);
    }
    Ok(())
}
fn smoke_abi_error_queue_of_raw_and_ping_sockets() -> TestResult {
    with_nic(raw_and_ping)
}
kernel_test_in!(
    "syscall_abi/error-queue",
    smoke_abi_error_queue_of_raw_and_ping_sockets
);
