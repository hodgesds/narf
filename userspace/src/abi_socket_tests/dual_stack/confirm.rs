// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/udp.c (udp_sendmsg), net/ipv4/raw.c (raw_sendmsg),
// net/ipv4/ping.c (ping_v4_sendmsg), and those for IPv6, of v7.4.
// Linux kernel credits: see LICENSES.md.

//! MSG_CONFIRM and MSG_PROBE.

use alloc::string::String;

use narf_net::{arp_cache, iface, ipv6::ndp};
use narf_scheduler::narf_time::monotonic_ns;

use super::ping6::with_ping;
use super::send_messages::{with_nic6, PEER6};
use super::*;

const MSG_PROBE: u64 = 0x10;
const MSG_CONFIRM: u64 = 0x800;

/// Until when the neighbour at the end of the way to `at` is there, from now on.
fn known_for(at: At) -> u64 {
    let end = match at {
        At::Inet(ip) => arp_cache::get_entry(NIC, ip).map(|entry| entry.expires_at),
        At::Inet6(ip) | At::Only6(ip) => {
            let all = ndp::neigh_list_in(0);
            let known = all.iter().find(|known| known.ip == ip);
            known.map(|known| known.deadline_ns)
        }
    };
    end.unwrap_or(0).saturating_sub(monotonic_ns())
}

/// The neighbour at the end of the way to `at` is there for one second.
fn known_shortly(at: At) {
    let end = monotonic_ns() + 1_000_000_000;
    match at {
        At::Inet(ip) => arp_cache::__insert_with_expiry(NIC, ip, PEER_MAC, end),
        At::Inet6(ip) | At::Only6(ip) => {
            let neighbour = ndp::Neigh {
                iface: String::from(NIC),
                ip,
                mac: Some(PEER_MAC),
                state: ndp::NeighState::Reachable,
                is_router: false,
                deadline_ns: end,
            };
            ndp::neigh_upsert_in(0, neighbour);
        }
    }
}

/// Send `message` to `at` with each of the flags: whoever confirms makes the time longer that
/// the neighbour is there, and nothing leaves with MSG_PROBE.
fn sends(kind: u64, protocol: u64, at: At, message: &[u8]) -> Result<(), &'static str> {
    let fd = match socket_errno(family(at), kind | SOCK_NONBLOCK, protocol)? {
        fd if fd >= 0 => fd as u64,
        _ => return Err("a socket was refused"),
    };
    let to = sockaddr(at, if kind == SOCK_RAW { 0 } else { 53 });
    let send = |message: &[u8], flags: u64| {
        known_shortly(at);
        TX.lock().clear();
        let datagram = SyscallArgs {
            arg0: fd,
            arg1: message.as_ptr() as u64,
            arg2: message.len() as u64,
            arg3: flags,
            arg4: to.as_ptr() as u64,
            arg5: to.len() as u64,
        };
        let sent = call(Syscall::SocketSend.raw(), datagram);
        let is_confirmed = known_for(at) > 2_000_000_000;
        let frames = TX.lock();
        let left = frames.iter().filter(|frame| frame.ends_with(b"narf"));
        (sent, left.count(), is_confirmed)
    };
    let len = message.len() as i64;
    let plain = send(message, 0);
    let confirms = send(message, MSG_CONFIRM);
    let probes = send(message, MSG_PROBE);
    let both = send(message, MSG_PROBE | MSG_CONFIRM);
    sockopt_close(&[fd]);
    if plain != (Some(len), 1, false) {
        return Err("a message without flags is not sent, or confirms the neighbour");
    }
    if confirms != (Some(len), 1, true) {
        return Err("a message with MSG_CONFIRM is not sent, or does not confirm the neighbour");
    }
    if probes != (Some(len), 0, false) {
        return Err("MSG_PROBE sends a message, or confirms the neighbour");
    }
    if both != (Some(len), 0, true) {
        return Err("MSG_CONFIRM with MSG_PROBE sends a message, or does not confirm");
    }
    Ok(())
}

fn every_socket() -> Result<(), &'static str> {
    const IPPROTO_ICMP: u64 = 1;
    const IPPROTO_ICMPV6: u64 = 58;
    /// One for experiments (RFC 3692).
    const OTHER: u64 = 253;
    let request = |kind: u8| [kind, 0, 0, 0, 0, 0, 0, 1, b'n', b'a', b'r', b'f'];
    iface::add_addr(NIC, NIC_ADDR, 24);
    let ends = [
        (At::Inet(PEER), IPPROTO_ICMP, 8),
        (At::Inet6(PEER6), IPPROTO_ICMPV6, 128),
    ];
    for (at, icmp, echo) in ends {
        sends(SOCK_DGRAM, 0, at, b"narf")?;
        sends(SOCK_RAW, OTHER, at, b"narf")?;
        sends(SOCK_DGRAM, icmp, at, &request(echo))?;
    }
    Ok(())
}

/// `dst_confirm_neigh`: with MSG_CONFIRM a program that has heard from the other end keeps
/// the neighbour on the way there, over UDP, raw and ping sockets. MSG_PROBE sends nothing.
fn smoke_abi_who_hears_from_the_other_end_confirms_the_way() -> TestResult {
    with_nic6(|| with_ping(every_socket))
}
kernel_test_in!(
    "syscall_abi/send-messages",
    smoke_abi_who_hears_from_the_other_end_confirms_the_way
);
