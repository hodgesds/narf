// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/raw.c, net/ipv6/raw.c, net/ipv6/ping.c,
// net/ipv6/ip6_output.c (__ip6_append_data).
// Linux kernel credits: see LICENSES.md.

//! SO_TIMESTAMPING of raw sockets and of ping sockets over IPv6: when a message was queued
//! for the device and when it left.

use super::ping6::{ping6, with_ping};
use super::send_messages::{with_nic6, NIC6, PEER6};
use super::*;

const SO_TIMESTAMPING: u64 = 37;
const MSG_ERRQUEUE: u64 = 0x2000;
const OPT_TSONLY: i32 = 1 << 11;
/// SOF_TIMESTAMPING_TX_SOFTWARE, _SOFTWARE, _OPT_ID and _TX_SCHED.
const ASKED: i32 = 1 << 1 | 1 << 4 | 1 << 7 | 1 << 8;
const IPV6_DONTFRAG: u64 = 62;
/// An Echo Request with sequence number 5, without its checksum.
const ECHO4: [u8; 12] = [8, 0, 0, 0, 7, 7, 0, 5, b'd', b'a', b't', b'a'];
const ECHO6: [u8; 12] = [128, 0, 0, 0, 7, 7, 0, 5, b'd', b'a', b't', b'a'];

fn ask(fd: u64, flags: i32) -> Result<(), &'static str> {
    match sockopt_set_int(fd, SOL_SOCKET, SO_TIMESTAMPING, flags)? {
        0 => Ok(()),
        _ => Err("SO_TIMESTAMPING was refused"),
    }
}

/// The next two reports of `fd` say that the send `key` was queued and that it left. Each
/// holds a frame of `ethertype`, or nothing.
fn stamped(fd: u64, key: u32, ethertype: Option<[u8; 2]>) -> Result<(), &'static str> {
    const SCM_TSTAMP_SCHED: u32 = 1;
    const SCM_TSTAMP_SND: u32 = 0;
    /// `ee_errno` ENOMSG and `ee_origin` SO_EE_ORIGIN_TIMESTAMPING.
    const REPORT: [u8; 5] = [42, 0, 0, 0, 4];
    for kind in [SCM_TSTAMP_SCHED, SCM_TSTAMP_SND] {
        let got = receive_by(fd, MSG_ERRQUEUE)?.ok_or("a send was not stamped")?;
        let held = (got.len == 16).then_some([got.data[12], got.data[13]]);
        if held != ethertype || (held.is_none() && got.len != 0) {
            return Err("a report does not hold the frame, or none with OPT_TSONLY");
        }
        // IP_RECVERR or IPV6_RECVERR.
        let [(1, 37, stamps), (0, 11, error) | (41, 25, error)] = &got.control[..] else {
            return Err("a report does not have its two messages");
        };
        if stamps.len() != 48 || stamps[..8] == [0; 8] {
            return Err("a report has no time");
        }
        if error[..5] != REPORT || error[8..12] != kind.to_ne_bytes() {
            return Err("a report does not say what was stamped");
        }
        if error[12..16] != key.to_ne_bytes() {
            return Err("a report does not have the key of its send");
        }
    }
    Ok(())
}

fn no_more(fd: u64) -> Result<(), &'static str> {
    match receive_by(fd, MSG_ERRQUEUE)? {
        Some(_) => Err("a send was stamped twice"),
        None => Ok(()),
    }
}

/// `fd` sends [`ECHO6`] to another host and to this one, on both addresses.
fn over_ipv6(fd: u64) -> Result<(), &'static str> {
    ask(fd, ASKED | OPT_TSONLY)?;
    if sockopt_set_int(fd, so::IPPROTO_IPV6, IPV6_DONTFRAG, 1)? != 0 {
        return Err("IPV6_DONTFRAG was refused");
    }
    let mut long = ECHO6.to_vec();
    long.resize(2000, 0);
    if sockopt_sendto(fd, &long, &sockaddr_in6(PEER6, 0, 0)) != Some(EMSGSIZE_ERR) {
        return Err("a message that is too long was not refused");
    }
    for (key, ip) in [PEER6, PEER6, LOOP6, NIC6].into_iter().enumerate() {
        if sockopt_sendto(fd, &ECHO6, &sockaddr_in6(ip, 0, 0)) != Some(12) {
            return Err("an Echo Request was refused");
        }
        stamped(fd, key as u32, None)?;
    }
    ask(fd, ASKED)?;
    for (key, ip) in [(4, PEER6), (5, LOOP6)] {
        if sockopt_sendto(fd, &ECHO6, &sockaddr_in6(ip, 0, 0)) != Some(12) {
            return Err("an Echo Request was refused without OPT_TSONLY");
        }
        stamped(fd, key, Some([0x86, 0xdd]))?;
    }
    no_more(fd)?;
    sockopt_close(&[fd]);
    Ok(())
}

/// `ping_v6_sendmsg`, `__ip6_append_data`: each request has the next key, one within this
/// host too, and one that is refused has none.
fn smoke_abi_ping6_transmit_timestamps() -> TestResult {
    with_nic6(|| with_ping(|| over_ipv6(ping6()?)))
}
kernel_test_in!(
    "syscall_abi/timestamps",
    smoke_abi_ping6_transmit_timestamps
);

fn raw(domain: u64, protocol: u64) -> Result<u64, &'static str> {
    match socket_errno(domain, SOCK_RAW | SOCK_NONBLOCK, protocol)? {
        fd if fd >= 0 => Ok(fd as u64),
        _ => Err("a raw socket was refused"),
    }
}

/// `rawv6_sendmsg`: as for a ping socket, and any protocol to the loopback address.
fn raw6() -> Result<(), &'static str> {
    const IPPROTO_UDP: u64 = 17;
    const IPPROTO_ICMPV6: u64 = 58;
    over_ipv6(raw(AF_INET6, IPPROTO_ICMPV6)?)?;
    let fd = raw(AF_INET6, IPPROTO_UDP)?;
    ask(fd, ASKED)?;
    if sockopt_sendto(fd, &[0; 8], &sockaddr_in6(LOOP6, 0, 0)) != Some(8) {
        return Err("a raw UDP datagram was refused");
    }
    stamped(fd, 0, Some([0x86, 0xdd]))?;
    no_more(fd)?;
    sockopt_close(&[fd]);
    Ok(())
}
fn smoke_abi_raw6_transmit_timestamps() -> TestResult {
    with_nic6(raw6)
}
kernel_test_in!("syscall_abi/timestamps", smoke_abi_raw6_transmit_timestamps);

/// `raw_sendmsg`, `raw_send_hdrinc`: with a header of the kernel and with one of the caller,
/// to another host and to this one.
fn raw4() -> Result<(), &'static str> {
    const IPPROTO_ICMP: u64 = 1;
    const IP_HDRINCL: u64 = 3;
    const IP_MTU_DISCOVER: u64 = 10;
    const IP_PMTUDISC_DO: i32 = 2;
    let _lo = crate::abi_test_support::broadcast_devices()?;
    let fd = raw(AF_INET, IPPROTO_ICMP)?;
    ask(fd, ASKED)?;
    if sockopt_set_int(fd, so::IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_DO)? != 0 {
        return Err("IP_MTU_DISCOVER was refused");
    }
    let to = |ip: [u8; 4]| sockaddr(At::Inet(ip), 0);
    let mut long = ECHO4.to_vec();
    long.resize(2000, 0);
    if sockopt_sendto(fd, &long, &to(PEER)) != Some(EMSGSIZE_ERR) {
        return Err("a message that is too long was not refused");
    }
    let mut own = Vec::from([0x45, 0, 0, 32, 0, 1, 0, 0, 64, 1, 0, 0]);
    own.extend_from_slice(&NIC_ADDR);
    own.extend_from_slice(&PEER);
    own.extend_from_slice(&ECHO4);
    for (key, header, ip) in [(0, 0, PEER), (1, 0, LOOP4), (2, 1, PEER), (3, 0, PEER)] {
        if sockopt_set_int(fd, so::IPPROTO_IP, IP_HDRINCL, header)? != 0 {
            return Err("IP_HDRINCL was refused");
        }
        let message = if header == 1 { &own[..] } else { &ECHO4 };
        if sockopt_sendto(fd, message, &to(ip)) != Some(message.len() as i64) {
            return Err("an Echo Request was refused");
        }
        stamped(fd, key, Some([8, 0]))?;
    }
    ask(fd, ASKED | OPT_TSONLY)?;
    if sockopt_sendto(fd, &ECHO4, &to(PEER)) != Some(12) {
        return Err("an Echo Request was refused with OPT_TSONLY");
    }
    stamped(fd, 4, None)?;
    no_more(fd)?;
    sockopt_close(&[fd]);
    Ok(())
}
fn smoke_abi_raw_transmit_timestamps() -> TestResult {
    with_nic(raw4)
}
kernel_test_in!("syscall_abi/timestamps", smoke_abi_raw_transmit_timestamps);
