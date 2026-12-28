// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/af_inet.c (inet_create), net/ipv6/af_inet6.c
// (inet6_create, inet6_getname), net/ipv6/raw.c (raw6_local_deliver).
// Linux kernel credits: see LICENSES.md.

//! The names of raw sockets, and the ICMPv6 messages that they see.

use super::send_messages::{one_left6, with_nic6, NIC6, PEER6};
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
