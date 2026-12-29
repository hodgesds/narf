// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv6/ping.c, net/ipv4/ping.c.
// Linux kernel credits: see LICENSES.md.

//! `socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6)`.

use super::send_messages::{one_left6, with_nic6, NIC6, PEER6};
use super::*;
use narf_net::ipv6_stack::{icmp6_checksum, rx_frame};

const IPPROTO_ICMP: u64 = 1;
const IPPROTO_ICMPV6: u64 = 58;
const SOL_IPV6: i32 = 41;
const REQUEST: u8 = 128;
const REPLY: u8 = 129;
/// An Echo Request with sequence number 5 and a wrong identifier and checksum.
const ECHO: [u8; 12] = [REQUEST, 0, 9, 9, 7, 7, 0, 5, b'd', b'a', b't', b'a'];

/// Run `test` while every group may open ping sockets.
pub(super) fn with_ping(test: fn() -> Result<(), &'static str>) -> Result<(), &'static str> {
    let before = narf_net::icmp_sock::ping_group_range(0);
    narf_net::icmp_sock::set_ping_group_range(0, (0, u32::MAX - 1));
    let result = test();
    narf_net::icmp_sock::set_ping_group_range(0, before);
    result
}

fn opened(domain: u64, kind: u64, protocol: u64) -> Result<u64, &'static str> {
    match socket_errno(domain, kind | SOCK_NONBLOCK, protocol)? {
        fd if fd >= 0 => Ok(fd as u64),
        _ => Err("a socket was refused"),
    }
}

pub(super) fn ping6() -> Result<u64, &'static str> {
    opened(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6)
}

/// `message` of ICMPv6 from [`PEER6`] with its checksum arrives on [`NIC`], with a hop
/// limit of 57 and the traffic class 0x12.
fn arrives(message: &[u8]) {
    let mut message = message.to_vec();
    message[2..4].fill(0);
    let sum = icmp6_checksum(PEER6, NIC6, &message);
    message[2..4].copy_from_slice(&sum.to_be_bytes());
    let mut packet = Vec::from([0x61, 0x20, 0, 0, 0, message.len() as u8, 58, 57]);
    packet.extend_from_slice(&PEER6);
    packet.extend_from_slice(&NIC6);
    packet.extend_from_slice(&message);
    let _ = rx_frame(NIC, &packet);
}

/// The Echo Reply to `identifier` with [`ECHO`]'s data.
fn reply_to(identifier: u16) -> [u8; 12] {
    let mut reply = ECHO;
    reply[0] = REPLY;
    reply[4..6].copy_from_slice(&identifier.to_be_bytes());
    reply
}

/// `ping_v6_sendmsg`, `ping_rcv`, `ping_recvmsg`: a request leaves with the identifier that
/// bind(2) named and a checksum. The reply to it comes to the socket as it is, with the
/// messages that the socket asked for.
fn with_another_host() -> Result<(), &'static str> {
    const IDENTIFIER: u16 = 0x4321;
    const IPV6_HOPLIMIT: i32 = 52;
    const IPV6_TCLASS: i32 = 67;
    let fd = ping6()?;
    if bind_at(fd, At::Inet6(NIC6), IDENTIFIER) != Some(0)
        || name(fd, false)? != (AF_INET6, NIC6, IDENTIFIER)
    {
        return Err("the socket does not have the identifier that it was bound to");
    }
    let to = sockaddr(At::Inet6(PEER6), 0);
    let (hops, class) = (9i32.to_ne_bytes(), 0xb8i32.to_ne_bytes());
    let messages: [(i32, i32, &[u8]); 2] = [
        (SOL_IPV6, IPV6_HOPLIMIT, &hops),
        (SOL_IPV6, IPV6_TCLASS, &class),
    ];
    for (messages, head) in [
        (&messages[..0], [0x60, 0, 64]),
        (&messages, [0x6b, 0x80, 9]),
    ] {
        if send_to(fd, &ECHO, &to, messages) != Some(12) {
            return Err("an Echo Request was refused");
        }
        let packet = one_left6()?;
        // Without the bits of the flow label.
        if [packet[0], packet[1] & 0xf0, packet[7]] != head || packet[24..40] != PEER6 {
            return Err("a request does not have the header that was asked for");
        }
        let sent = &packet[40..];
        let mut expected = reply_to(IDENTIFIER);
        expected[0] = REQUEST;
        if packet[6] != 58 || sent[..2] != expected[..2] || sent[4..] != expected[4..] {
            return Err("a request is not the one that was sent, with the identifier");
        }
        if icmp6_checksum(NIC6, PEER6, sent) != 0 {
            return Err("the kernel did not give a request its checksum");
        }
    }
    let asked = [
        so::IPV6_RECVPKTINFO,
        so::IPV6_RECVHOPLIMIT,
        so::IPV6_RECVTCLASS,
    ];
    for option in asked {
        if sockopt_set_int(fd, so::IPPROTO_IPV6, option, 1)? != 0 {
            return Err("an option was refused");
        }
    }
    arrives(&reply_to(IDENTIFIER + 1));
    if receive(fd)?.is_some() {
        return Err("the socket got a reply to another identifier");
    }
    arrives(&reply_to(IDENTIFIER));
    const MSG_PEEK: u64 = 2;
    for flags in [MSG_PEEK, 0] {
        let got = receive_by(fd, flags)?.ok_or("the reply did not come")?;
        let reply = reply_to(IDENTIFIER);
        if got.len != 12 || got.data[..2] != reply[..2] || got.data[4..12] != reply[4..] {
            return Err("the reply is not the one that arrived");
        }
        if got.from != (AF_INET6, PEER6, 0) {
            return Err("the reply does not name who sent it");
        }
        let ifindex = narf_net::iface::ifindex_of(NIC).ok_or("no device")?;
        let mut info = NIC6.to_vec();
        info.extend_from_slice(&ifindex.to_ne_bytes());
        let hop_limit = 57i32.to_ne_bytes().to_vec();
        let class = 0x12i32.to_ne_bytes().to_vec();
        let expected = [
            (SOL_IPV6, 50, info),
            (SOL_IPV6, IPV6_HOPLIMIT, hop_limit),
            (SOL_IPV6, IPV6_TCLASS, class),
        ];
        if got.control != expected {
            return Err("the reply does not say how it arrived");
        }
    }
    if receive(fd)?.is_some() {
        return Err("a reply was received twice");
    }
    // `sk_filter`: `ret #10`.
    const SO_ATTACH_FILTER: u64 = 26;
    let program = [6u8, 0, 0, 0, 10, 0, 0, 0];
    let mut fprog = [0u8; 16];
    fprog[..2].copy_from_slice(&1u16.to_ne_bytes());
    fprog[8..].copy_from_slice(&(program.as_ptr() as u64).to_ne_bytes());
    if sockopt_set(fd, SOL_SOCKET, SO_ATTACH_FILTER, &fprog)? != 0 {
        return Err("SO_ATTACH_FILTER was refused");
    }
    arrives(&reply_to(IDENTIFIER));
    if receive(fd)?.is_none_or(|got| got.len != 10) {
        return Err("the filter does not say how much of a reply is kept");
    }
    sockopt_close(&[fd]);
    Ok(())
}
fn smoke_abi_ping6_with_another_host() -> TestResult {
    with_nic6(|| with_ping(with_another_host))
}
kernel_test_in!("syscall_abi/ping6", smoke_abi_ping6_with_another_host);

/// `ping_err`: a connected socket hears of a hard error about its request, and with
/// IPV6_RECVERR every socket of any, with the request in the error queue.
fn hears_of_errors() -> Result<(), &'static str> {
    const SO_ERROR: u64 = 4;
    const IPV6_RECVERR: u64 = 25;
    const MSG_ERRQUEUE: u64 = 0x2000;
    const EHOSTUNREACH: i32 = 113;
    let fd = ping6()?;
    if connect_at(fd, At::Inet6(PEER6), 0) != Some(0) || send_to(fd, &ECHO, &[], &[]) != Some(12) {
        return Err("a request of a connected socket was refused");
    }
    let sent = one_left6()?;
    let error = |kind: u8, code: u8| {
        let mut message = Vec::from([kind, code, 0, 0, 0, 0, 0, 0]);
        message.extend_from_slice(&sent);
        arrives(&message);
    };
    let pending = || sockopt_get_int(fd, SOL_SOCKET, SO_ERROR);
    error(3, 0);
    if pending()? != 0 {
        return Err("a soft error was reported without IPV6_RECVERR");
    }
    error(1, 4);
    if pending()? != (-ECONNREFUSED) as i32 {
        return Err("a hard error was not reported");
    }
    if sockopt_set_int(fd, so::IPPROTO_IPV6, IPV6_RECVERR, 1)? != 0 {
        return Err("IPV6_RECVERR was refused");
    }
    error(3, 0);
    if pending()? != EHOSTUNREACH {
        return Err("a soft error was not reported with IPV6_RECVERR");
    }
    let told = receive_by(fd, MSG_ERRQUEUE)?.ok_or("no error is queued")?;
    if told.data[..told.len] != sent[40..] || told.from != (AF_INET6, PEER6, 0) {
        return Err("the error does not hold the request");
    }
    sockopt_close(&[fd]);
    Ok(())
}
fn smoke_abi_ping6_hears_of_errors() -> TestResult {
    with_nic6(|| with_ping(hears_of_errors))
}
kernel_test_in!("syscall_abi/ping6", smoke_abi_ping6_hears_of_errors);

/// `icmpv6_echo_reply`, `raw6_local_deliver`: a host answers what it asks itself, on every
/// address of its own, and a raw socket sees both messages.
fn within_the_host() -> Result<(), &'static str> {
    let raw = opened(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6)?;
    for ip in [LOOP6, NIC6] {
        let fd = ping6()?;
        if sockopt_sendto(fd, &ECHO, &sockaddr_in6(ip, 0, 0)) != Some(12) {
            return Err("a request to this host was refused");
        }
        let identifier = name(fd, false)?.2;
        let got = receive(fd)?.ok_or("this host did not answer")?;
        let reply = reply_to(identifier);
        if identifier == 0 || got.from != (AF_INET6, ip, 0) {
            return Err("the reply does not come from the address that was asked");
        }
        if got.data[0] != REPLY || got.data[4..12] != reply[4..] {
            return Err("the reply is not one to the request");
        }
        for kind in [REQUEST, REPLY] {
            let seen = receive(raw)?.ok_or("the raw socket did not see a message")?;
            if seen.data[0] != kind || seen.data[4..12] != reply[4..] {
                return Err("the raw socket did not see the request and then the reply");
            }
        }
        sockopt_close(&[fd]);
    }
    if receive(raw)?.is_some() {
        return Err("the raw socket saw a message twice");
    }
    // `raw_v6_match`.
    let fd = ping6()?;
    if connect_at(raw, At::Inet6(NIC6), 0) != Some(0)
        || sockopt_sendto(fd, &ECHO, &sockaddr_in6(LOOP6, 0, 0)) != Some(12)
        || receive(raw)?.is_some()
    {
        return Err("a connected raw socket got a message of another host");
    }
    sockopt_close(&[raw, fd]);
    Ok(())
}
fn smoke_abi_ping6_within_the_host() -> TestResult {
    with_nic6(|| with_ping(within_the_host))
}
kernel_test_in!("syscall_abi/ping6", smoke_abi_ping6_within_the_host);

/// `ping_common_sendmsg`, `ping_v6_sendmsg`, `ping_check_bind_addr`,
/// `ip6_datagram_connect_v6_only`: what a ping socket does not take.
fn refused() -> Result<(), &'static str> {
    const LINK_LOCAL: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];
    const GROUP: [u8; 16] = [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let fd = ping6()?;
    let to = |ip: [u8; 16]| sockaddr_in6(ip, 0, 0);
    let mut coded = ECHO;
    coded[1] = 1;
    let sends: [(&[u8], &[u8], i64); 7] = [
        (&ECHO[..7], &to(PEER6), EINVAL),
        (&reply_to(1), &to(PEER6), EINVAL),
        (&coded, &to(PEER6), EINVAL),
        (&ECHO, &to(mapped(LOOP4)), EINVAL),
        (&ECHO, &to(LINK_LOCAL), EINVAL),
        (&ECHO, &to(PEER6)[..24], EINVAL),
        (&ECHO, &sockaddr_in(1, 0), EINVAL),
    ];
    for (message, to, errno) in sends {
        if sockopt_sendto(fd, message, to) != Some(errno) {
            return Err("a send that Linux refuses has another errno");
        }
    }
    if send_to(fd, &ECHO, &[], &[]) != Some(EDESTADDRREQ) {
        return Err("a send to nobody is not EDESTADDRREQ");
    }
    if connect_at(fd, At::Inet6(mapped(LOOP4)), 0) != Some(ENETUNREACH)
        || v6only(fd)? != 1
        || set_v6only(fd, 0)? != EINVAL
    {
        return Err("a ping socket over IPv6 takes IPv4");
    }
    // It has an identifier since its first send.
    if bind_at(fd, At::Inet6(ANY6), 0) != Some(EINVAL) {
        return Err("a socket with an identifier was bound");
    }
    sockopt_close(&[fd]);
    let fd = ping6()?;
    for (ip, errno) in [
        (mapped(LOOP4), EINVAL),
        (GROUP, EINVAL),
        (LINK_LOCAL, EINVAL),
        (PEER6, EADDRNOTAVAIL),
        (LOOP6, 0),
    ] {
        if bind_at(fd, At::Inet6(ip), 77) != Some(errno) {
            return Err("a bind has another errno than on Linux");
        }
    }
    // `inet6_getname`: a peer without a port has no name.
    if connect_at(fd, At::Inet6(LOOP6), 0) != Some(0) || name(fd, true).is_ok() {
        return Err("a peer without a port has a name");
    }
    if connect_at(fd, At::Inet6(LOOP6), 9) != Some(0)
        || name(fd, true)? != (AF_INET6, LOOP6, 9)
        || connect_to(fd, &[0; 28]) != Some(0)
        || name(fd, false)? != (AF_INET6, LOOP6, 77)
    {
        return Err("a socket does not keep what it was bound to when it is disconnected");
    }
    sockopt_close(&[fd]);
    if socket_errno(AF_INET6, SOCK_DGRAM, IPPROTO_ICMP)? != EPROTONOSUPPORT {
        return Err("IPPROTO_ICMP over IPv6 is not EPROTONOSUPPORT");
    }
    narf_net::icmp_sock::set_ping_group_range(0, narf_net::icmp_sock::NO_PING_GROUPS);
    match socket_errno(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6)? {
        EACCES => Ok(()),
        _ => Err("a group outside ping_group_range opens a socket"),
    }
}
fn smoke_abi_ping6_errnos() -> TestResult {
    with_nic6(|| with_ping(refused))
}
kernel_test_in!("syscall_abi/ping6", smoke_abi_ping6_errnos);

/// `ping_get_port`: the sockets of both families have their identifiers from one space,
/// and share one where both have SO_REUSEADDR, which a ping socket starts with.
/// `/proc/net/icmp` and `/proc/net/icmp6` list them.
fn identifiers() -> Result<(), &'static str> {
    const IDENTIFIER: u16 = 0xabcd;
    let first = ping6()?;
    if sockopt_get_int(first, SOL_SOCKET, SO_REUSEADDR)? != 1 {
        return Err("SO_REUSEADDR is not on at first");
    }
    if bind_at(first, At::Inet6(ANY6), IDENTIFIER) != Some(0) {
        return Err("bind failed");
    }
    for (reuse, errno) in [(0, EADDRINUSE), (1, 0)] {
        let other = opened(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)?;
        if sockopt_set_int(other, SOL_SOCKET, SO_REUSEADDR, reuse)? != 0
            || bind_at(other, At::Inet(LOOP4), IDENTIFIER) != Some(errno)
        {
            return Err("an identifier is not shared by SO_REUSEADDR alone");
        }
        if reuse == 1 {
            let mut text = [0u8; 2048];
            let n = read_proc_file(b"/proc/net/icmp\0", &mut text)?;
            let listed = core::str::from_utf8(&text[..n]).unwrap_or_default();
            let mut rows = listed.lines().skip(1);
            if !rows.any(|row| row.contains(" 0100007F:ABCD 00000000:0000 07 ")) {
                return Err("/proc/net/icmp does not list the socket");
            }
        }
        sockopt_close(&[other]);
    }
    let mut text = [0u8; 2048];
    let n = read_proc_file(b"/proc/net/icmp6\0", &mut text)?;
    let listed = core::str::from_utf8(&text[..n]).unwrap_or_default();
    let zeros = "00000000000000000000000000000000";
    let row = alloc::format!(" {zeros}:ABCD {zeros}:0000 07 ");
    if !listed.lines().skip(1).any(|line| line.contains(&row)) {
        return Err("/proc/net/icmp6 does not list the socket");
    }
    sockopt_close(&[first]);
    Ok(())
}
fn smoke_abi_ping_identifiers_of_both_families() -> TestResult {
    with_setup(|| with_ping(identifiers))
}
kernel_test_in!(
    "syscall_abi/ping6",
    smoke_abi_ping_identifiers_of_both_families
);
