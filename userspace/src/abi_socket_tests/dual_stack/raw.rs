// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/af_inet.c (inet_create), net/ipv6/af_inet6.c
// (inet6_create, inet6_getname), net/ipv4/raw.c (raw_sendmsg, raw_v4_input),
// net/ipv6/raw.c (rawv6_sendmsg, raw6_local_deliver).
// Linux kernel credits: see LICENSES.md.

//! The names of raw sockets, the ICMPv6 messages that they see, and their packets of other
//! protocols.

use super::send_messages::{one_left6, with_nic6, NIC6, NODE6, PEER6};
use super::*;

const IPPROTO_ICMP: u64 = 1;
const IPPROTO_UDP: u64 = 17;
const IPPROTO_ICMPV6: u64 = 58;

fn raw(domain: u64, protocol: u64) -> Result<u64, &'static str> {
    match socket_errno(domain, SOCK_RAW | SOCK_NONBLOCK, protocol)? {
        fd if fd >= 0 => Ok(fd as u64),
        _ => Err("a raw socket was refused"),
    }
}

/// `inet_create`, `inet6_create`: the port in the name of a raw socket is its protocol,
/// before a bind and after it.
fn smoke_abi_raw_socket_names() -> TestResult {
    with_setup(|| {
        for (domain, protocol, at) in [
            (AF_INET, IPPROTO_ICMP, At::Inet(LOOP4)),
            (AF_INET, IPPROTO_UDP, At::Inet(LOOP4)),
            (AF_INET6, IPPROTO_ICMPV6, At::Inet6(LOOP6)),
            (AF_INET6, IPPROTO_UDP, At::Inet6(LOOP6)),
        ] {
            let fd = raw(domain, protocol)?;
            let (any, own) = match at {
                At::Inet(ip) => (mapped([0; 4]), mapped(ip)),
                At::Inet6(ip) | At::Only6(ip) => (ANY6, ip),
            };
            if name(fd, false)? != (domain, any, protocol as u16) {
                return Err("the name of a new raw socket does not have its protocol");
            }
            if bind_at(fd, at, 0) != Some(0) || name(fd, false)? != (domain, own, protocol as u16) {
                return Err("the name of a bound raw socket is not its address and protocol");
            }
            sockopt_close(&[fd]);
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/raw", smoke_abi_raw_socket_names);

/// The ICMPv6 message `kind` with `rest` behind its checksum from [`PEER6`] arrives with
/// the hop limit `hop_limit`.
fn arrives(kind: u8, rest: &[u8], hop_limit: u8) {
    let mut message = Vec::from([kind, 0, 0, 0]);
    message.extend_from_slice(rest);
    let sum = narf_net::ipv6_stack::icmp6_checksum(PEER6, NIC6, &message);
    message[2..4].copy_from_slice(&sum.to_be_bytes());
    let mut packet = Vec::from([0x60, 0, 0, 0, 0, message.len() as u8, 58, hop_limit]);
    packet.extend_from_slice(&PEER6);
    packet.extend_from_slice(&NIC6);
    packet.extend_from_slice(&message);
    let _ = narf_net::ipv6_stack::rx_frame(NIC, &packet);
}

fn neighbour_discovery() -> Result<(), &'static str> {
    const SOLICITATION: u8 = 135;
    const ADVERTISEMENT: u8 = 136;
    const REDIRECT: u8 = 137;
    let fd = raw(AF_INET6, IPPROTO_ICMPV6)?;
    let about = |address: [u8; 16]| {
        let mut rest = Vec::from([0; 4]);
        rest.extend_from_slice(&address);
        rest
    };
    let mut redirect = about(PEER6);
    redirect.extend_from_slice(&PEER6);
    for (kind, rest, hop_limit) in [
        (SOLICITATION, about(NIC6), 255),
        // From another link: the host does not take it.
        (SOLICITATION, about(NIC6), 64),
        (ADVERTISEMENT, about(PEER6), 255),
        (REDIRECT, redirect, 255),
    ] {
        arrives(kind, &rest, hop_limit);
        let seen = receive(fd)?.ok_or("a raw socket did not see a message of the neighbour")?;
        if seen.data[0] != kind || seen.data[4..16] != rest[..12] {
            return Err("a raw socket saw another message");
        }
        if receive(fd)?.is_some() {
            return Err("a raw socket saw a message twice");
        }
    }
    sockopt_close(&[fd]);
    Ok(())
}
/// `raw6_local_deliver`: a raw socket for ICMPv6 sees the messages of neighbour discovery
/// too, also those that the host itself does not take.
fn smoke_abi_raw_socket_sees_neighbour_discovery() -> TestResult {
    with_nic6(neighbour_discovery)
}
kernel_test_in!(
    "syscall_abi/raw",
    smoke_abi_raw_socket_sees_neighbour_discovery
);

fn hop_limit_of_zero() -> Result<(), &'static str> {
    const PORT: u16 = 46_360;
    let fd = bound(At::Inet6(NIC6), SOCK_DGRAM, PORT)?;
    let to = sockaddr(At::Inet6(PEER6), 53);
    for (hops, left) in [(0, 0), (-1, 64)] {
        if sockopt_set_int(fd, so::IPPROTO_IPV6, so::IPV6_UNICAST_HOPS, hops)? != 0 {
            return Err("IPV6_UNICAST_HOPS was refused");
        }
        if send_to(fd, b"data", &to, &[]) != Some(4) || one_left6()?[7] != left {
            return Err("a datagram does not leave with the hop limit of its socket");
        }
    }
    sockopt_close(&[fd]);
    Ok(())
}
/// `udpv6_sendmsg`: a hop limit of 0 is one, and only -1 stands for the default.
fn smoke_abi_hop_limit_of_zero() -> TestResult {
    with_nic6(hop_limit_of_zero)
}
kernel_test_in!("syscall_abi/raw", smoke_abi_hop_limit_of_zero);

/// A protocol that the kernel does not know, and that of a header given by the caller.
const EXPERIMENT: u64 = 253;
const IPPROTO_RAW: u64 = 255;

/// The message that a non-blocking receive finds.
fn received(fd: u64) -> Result<Vec<u8>, &'static str> {
    let mut data = [0u8; 64];
    match sockopt_recv_nb(fd, &mut data) {
        Some(n) if n > 0 => Ok(data[..n as usize].to_vec()),
        _ => Err("a raw socket got nothing"),
    }
}

fn send_raw(fd: u64, data: &[u8], to: At) -> Option<i64> {
    send_to(fd, data, &sockaddr(to, 0), &[])
}

fn any_protocol_over_ipv4() -> Result<(), &'static str> {
    let fd = raw(AF_INET, EXPERIMENT)?;
    if send_raw(fd, b"experiment", At::Inet(PEER)) != Some(10) {
        return Err("a send to another host failed");
    }
    if sent(EXPERIMENT as u8) != [b"experiment".to_vec()] {
        return Err("a message of another protocol did not leave as it is");
    }
    // The header of the caller says the protocol.
    let whole = raw(AF_INET, IPPROTO_RAW)?;
    let mut packet = Vec::from([0x45, 0, 0, 29, 0, 0, 0, 0, 9, EXPERIMENT as u8, 0, 0]);
    packet.extend_from_slice(&NIC_ADDR);
    packet.extend_from_slice(&PEER);
    packet.extend_from_slice(b"my header");
    if send_raw(whole, &packet, At::Inet(PEER)) != Some(29)
        || sent(EXPERIMENT as u8) != [b"my header".to_vec()]
    {
        return Err("a packet with a header of its own did not leave");
    }
    // Within the host every socket of the protocol gets it, with its header.
    let other = raw(AF_INET, EXPERIMENT)?;
    if send_raw(fd, b"here", At::Inet(LOOP4)) != Some(4) {
        return Err("a send within the host failed");
    }
    for socket in [fd, other] {
        if received(socket)?.get(20..) != Some(&b"here"[..]) {
            return Err("a message within the host is not that of its sender");
        }
    }
    sockopt_close(&[fd, whole, other]);
    Ok(())
}

/// `raw_sendmsg`, `raw_local_deliver`: a raw socket sends and gets packets of whatever
/// protocol it was opened for.
fn smoke_abi_raw_socket_of_any_protocol() -> TestResult {
    with_nic(any_protocol_over_ipv4)
}
kernel_test_in!("syscall_abi/raw", smoke_abi_raw_socket_of_any_protocol);

fn any_protocol_over_ipv6() -> Result<(), &'static str> {
    let fd = raw(AF_INET6, EXPERIMENT)?;
    let other = raw(AF_INET6, EXPERIMENT)?;
    if send_raw(fd, b"experiment", At::Inet6(PEER6)) != Some(10) {
        return Err("a send to another host failed");
    }
    let packet = one_left6()?;
    if packet[6] != EXPERIMENT as u8 || packet[24..40] != PEER6 || packet[40..] != b"experiment"[..]
    {
        return Err("a message of another protocol did not leave as it is");
    }
    let mut answer = Vec::from([0x60, 0, 0, 0, 0, 6, EXPERIMENT as u8, 64]);
    answer.extend_from_slice(&PEER6);
    answer.extend_from_slice(&NIC6);
    answer.extend_from_slice(b"answer");
    let _ = narf_net::ipv6_stack::rx_frame(NIC, &answer);
    for socket in [fd, other] {
        if received(socket)? != b"answer" {
            return Err("a packet of another host is not for every socket of its protocol");
        }
    }
    if send_raw(fd, b"here", At::Inet6(LOOP6)) != Some(4) {
        return Err("a send within the host failed");
    }
    for socket in [fd, other] {
        if received(socket)? != b"here" {
            return Err("a message within the host is not for every socket of its protocol");
        }
    }
    // `sk_filter`: `ret #2` keeps two bytes, `ret #0` nothing.
    const SO_ATTACH_FILTER: u64 = 26;
    let icmp = raw(AF_INET6, IPPROTO_ICMPV6)?;
    for (socket, kept) in [(other, 2u8), (icmp, 0)] {
        let program = [6u8, 0, 0, 0, kept, 0, 0, 0];
        let mut fprog = [0u8; 16];
        fprog[..2].copy_from_slice(&1u16.to_ne_bytes());
        fprog[8..].copy_from_slice(&(program.as_ptr() as u64).to_ne_bytes());
        if sockopt_set(socket, SOL_SOCKET, SO_ATTACH_FILTER, &fprog)? != 0 {
            return Err("SO_ATTACH_FILTER was refused");
        }
    }
    if send_raw(fd, b"here", At::Inet6(LOOP6)) != Some(4)
        || received(fd)? != b"here"
        || received(other)? != b"he"
    {
        return Err("a filter does not say how much of a packet its socket keeps");
    }
    arrives(128, &[0; 4], 64);
    if received(icmp).is_ok() {
        return Err("a raw ICMPv6 socket got what its filter drops");
    }
    sockopt_close(&[fd, other, icmp]);
    Ok(())
}

/// `rawv6_sendmsg`, `raw6_local_deliver`: the same over IPv6, without the header.
fn smoke_abi_raw6_socket_of_any_protocol() -> TestResult {
    with_nic6(any_protocol_over_ipv6)
}
kernel_test_in!("syscall_abi/raw", smoke_abi_raw6_socket_of_any_protocol);

fn raw6_checksum_and_header() -> Result<(), &'static str> {
    use narf_net::pkt_ipv6::pseudo_checksum;
    const IPV6_CHECKSUM: u64 = 7;
    const IPV6_HDRINCL: u64 = 36;
    const EINVAL: i64 = -22;
    let fd = raw(AF_INET6, EXPERIMENT)?;
    let icmp = raw(AF_INET6, IPPROTO_ICMPV6)?;
    for (socket, level, value, expected) in [
        (fd, so::IPPROTO_IPV6, 3, EINVAL),
        (icmp, so::IPPROTO_IPV6, 2, EINVAL),
        (icmp, IPPROTO_RAW, 2, 0),
        (fd, so::IPPROTO_IPV6, 2, 0),
    ] {
        if sockopt_set_int(socket, level, IPV6_CHECKSUM, value)? != expected {
            return Err("IPV6_CHECKSUM has another answer");
        }
    }
    let shown = |socket: u64| sockopt_get_int(socket, so::IPPROTO_IPV6, IPV6_CHECKSUM);
    if shown(fd)? != 2 || shown(icmp)? != 2 {
        return Err("IPV6_CHECKSUM does not read as what was set");
    }
    // The port of the address names the protocol of the socket or none.
    let other = sockaddr(At::Inet6(PEER6), EXPERIMENT as u16 + 1);
    let same = sockaddr(At::Inet6(PEER6), EXPERIMENT as u16);
    if send_to(fd, b"ab??cd", &other, &[]) != Some(EINVAL)
        || send_to(fd, b"ab??cd", &same, &[]) != Some(6)
        || one_left6()?.len() != 46
    {
        return Err("a send to an address with a protocol has another answer");
    }
    // The field itself does not count.
    if send_raw(fd, b"ab??cd", At::Inet6(PEER6)) != Some(6)
        || send_raw(fd, b"abc", At::Inet6(PEER6)) != Some(EINVAL)
    {
        return Err("a send with a checksum has another answer");
    }
    let packet = one_left6()?;
    let (body, protocol) = (&packet[40..], EXPERIMENT as u8);
    if &body[..2] != b"ab" || pseudo_checksum(NIC6, PEER6, protocol, body) != 0 {
        return Err("a message did not leave with its checksum");
    }
    // One with a wrong checksum does not come in, and the same with the right one does.
    let mut answer = Vec::from([0x60, 0, 0, 0, 0, 6, protocol, 64]);
    answer.extend_from_slice(&PEER6);
    answer.extend_from_slice(&NIC6);
    answer.extend_from_slice(body);
    for right in [false, true] {
        answer[41] ^= 1;
        let _ = narf_net::ipv6_stack::rx_frame(NIC, &answer);
        if received(fd).is_ok() != right {
            return Err("the checksum of a packet does not decide whether it comes in");
        }
    }

    // `inet6_create`: the header is the sender's with IPPROTO_RAW, or by option.
    let whole = raw(AF_INET6, IPPROTO_RAW)?;
    let set = |on: i32| sockopt_set_int(fd, so::IPPROTO_IPV6, IPV6_HDRINCL, on);
    if set(1)? != 0 || sockopt_get_int(whole, so::IPPROTO_IPV6, IPV6_HDRINCL)? != 1 {
        return Err("IPV6_HDRINCL is another");
    }
    let mut packet = Vec::from([0x61, 0x23, 0x45, 0x67, 0, 4, protocol, 9]);
    packet.extend_from_slice(&NODE6);
    packet.extend_from_slice(&PEER6);
    packet.extend_from_slice(b"mine");
    // Whatever address of whose it says that it comes from.
    let left = || -> Vec<Vec<u8>> {
        let frames = core::mem::take(&mut *TX.lock());
        let to_peer = frames
            .iter()
            .filter(|f| f.len() >= 54 && f[12..14] == [0x86, 0xdd] && f[38..54] == PEER6);
        to_peer.map(|f| f[14..].to_vec()).collect()
    };
    for socket in [whole, fd] {
        if send_raw(socket, &packet, At::Inet6(PEER6)) != Some(44)
            || left() != core::slice::from_ref(&packet)
        {
            return Err("a packet with a header of its own did not leave as it is");
        }
        if send_raw(socket, &packet[..39], At::Inet6(PEER6)) != Some(EINVAL) {
            return Err("a packet without room for a header is not refused");
        }
    }
    sockopt_close(&[fd, icmp, whole]);
    Ok(())
}

/// `do_rawv6_setsockopt`, `rawv6_push_pending_frames`, `rawv6_rcv_skb`, `rawv6_send_hdrinc`:
/// the checksum that the kernel puts into what a raw socket sends and asks of what it gets,
/// and packets with a header of their own.
fn smoke_abi_raw6_checksum_and_header() -> TestResult {
    with_nic6(raw6_checksum_and_header)
}
kernel_test_in!("syscall_abi/raw", smoke_abi_raw6_checksum_and_header);

fn icmp6_checksum_at_another_offset() -> Result<(), &'static str> {
    const IPV6_CHECKSUM: u64 = 7;
    const EINVAL: i64 = -22;
    // One of the types for private experimentation, which no host answers.
    const MESSAGE: [u8; 8] = [200, 0, 0x12, 0x34, 0x56, 0x78, 1, 2];
    let sum = |body: &[u8]| narf_net::ipv6_stack::icmp6_checksum(NIC6, PEER6, body);
    let [fd, other] = [
        raw(AF_INET6, IPPROTO_ICMPV6)?,
        raw(AF_INET6, IPPROTO_ICMPV6)?,
    ];
    let set = |value: i32| sockopt_set_int(fd, IPPROTO_RAW, IPV6_CHECKSUM, value);
    let leaves = || {
        if send_raw(fd, &MESSAGE, At::Inet6(PEER6)) != Some(8) {
            return Err("a send failed");
        }
        Ok(one_left6()?[40..].to_vec())
    };
    let first = leaves()?;
    if first[4..] != MESSAGE[4..] || sum(&first) != 0 {
        return Err("a message did not leave with its checksum behind the code");
    }
    if set(4)? != 0 {
        return Err("another offset was refused");
    }
    let second = leaves()?;
    if second[..4] != MESSAGE[..4] || second[6..] != MESSAGE[6..] || sum(&second) != 0 {
        return Err("the checksum is not at the offset that was set");
    }
    if send_raw(fd, &MESSAGE[..5], At::Inet6(PEER6)) != Some(EINVAL) {
        return Err("a message without room for the checksum was not refused");
    }
    if set(-1)? != 0 || sockopt_get_int(fd, so::IPPROTO_IPV6, IPV6_CHECKSUM)? != -1 {
        return Err("the checksum was not switched off");
    }
    if leaves()? != MESSAGE {
        return Err("a message without a checksum did not leave as it is");
    }

    // One with a wrong checksum is for the socket that has none, from another host and from
    // this one.
    let mut packet = Vec::from([0x60, 0, 0, 0, 0, 8, 58, 64]);
    packet.extend_from_slice(&PEER6);
    packet.extend_from_slice(&NIC6);
    packet.extend_from_slice(&MESSAGE);
    let _ = narf_net::ipv6_stack::rx_frame(NIC, &packet);
    if received(fd)? != MESSAGE || received(other).is_ok() {
        return Err("a wrong checksum is not for the socket without one alone");
    }
    if send_raw(fd, &MESSAGE, At::Inet6(NIC6)) != Some(8) {
        return Err("a send within the host failed");
    }
    if received(fd)? != MESSAGE || received(other).is_ok() {
        return Err("a wrong checksum within the host is not for the socket without one alone");
    }
    if set(2)? != 0 {
        return Err("the first offset was refused");
    }
    let _ = narf_net::ipv6_stack::rx_frame(NIC, &packet);
    if received(fd).is_ok() {
        return Err("a socket with a checksum got a message in which it is wrong");
    }
    sockopt_close(&[fd, other]);
    Ok(())
}

/// `do_rawv6_setsockopt`, `rawv6_push_pending_frames`, `rawv6_rcv`: at the level IPPROTO_RAW,
/// IPV6_CHECKSUM moves the checksum of an ICMPv6 socket, or takes it away.
fn smoke_abi_raw6_icmp_checksum_at_another_offset() -> TestResult {
    with_nic6(icmp6_checksum_at_another_offset)
}
kernel_test_in!(
    "syscall_abi/raw",
    smoke_abi_raw6_icmp_checksum_at_another_offset
);
