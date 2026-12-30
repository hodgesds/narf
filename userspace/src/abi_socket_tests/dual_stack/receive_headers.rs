// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv6/datagram.c (ip6_datagram_recv_specific_ctl),
// net/ipv6/reassembly.c (ip6_frag_queue, ip6_frag_reasm).
// Linux kernel credits: see LICENSES.md.

//! The control messages of a receive that show the flow label and the extension headers
//! of an IPv6 packet, and the size of its fragments.

use super::ping6::{ping6, with_ping};
use super::send_messages::{left6, with_nic6, IPV6_AUTOFLOWLABEL, NIC6, PEER6};
use super::*;
use narf_net::ipv6_stack::{icmp6_checksum, rx_frame};

const SOL_IPV6: i32 = 41;
const OLD_PKTINFO: i32 = 2;
const OLD_HOPOPTS: i32 = 3;
const OLD_DSTOPTS: i32 = 4;
const OLD_HOPLIMIT: i32 = 8;
const FLOWINFO: i32 = 11;
const HOPOPTS: i32 = 54;
const DSTOPTS: i32 = 59;
const FRAGSIZE: i32 = 77;
/// `IP_RECVFRAGSIZE`.
const FRAGSIZE4: i32 = 25;
const RECVHOPOPTS: u64 = 53;
const RECVRTHDR: u64 = 56;
const RECVDSTOPTS: u64 = 58;

/// Headers with one PadN option, which hop-by-hop options and destination options begin
/// a packet with, and what names the protocol behind each.
pub(super) const HOP: [u8; 8] = [60, 0, 1, 4, 0, 0, 0, 0];
const DST: [u8; 8] = [0, 0, 1, 4, 0, 0, 0, 0];

fn ask_for(fd: u64, options: &[u64]) -> Result<(), &'static str> {
    for option in options {
        if sockopt_set_int(fd, so::IPPROTO_IPV6, *option, 1)? != 0 {
            return Err("a receive option was refused");
        }
    }
    Ok(())
}

/// `message` of `protocol` from [`PEER6`], with the flow label 0x12345 and both of [`HOP`]
/// and [`DST`], arrives.
pub(super) fn arrives(protocol: u8, message: &[u8]) {
    let length = (16 + message.len()) as u8;
    let mut packet = Vec::from([0x60, 1, 0x23, 0x45, 0, length, 0, 57]);
    packet.extend_from_slice(&PEER6);
    packet.extend_from_slice(&NIC6);
    packet.extend_from_slice(&HOP);
    packet.extend_from_slice(&dst_before(protocol));
    packet.extend_from_slice(message);
    let _ = rx_frame(NIC, &packet);
}

fn dst_before(protocol: u8) -> [u8; 8] {
    let mut header = DST;
    header[0] = protocol;
    header
}

/// A UDP datagram with `data` from port 53 to `port`.
fn datagram(port: u16, data: &[u8]) -> Vec<u8> {
    let mut udp = Vec::from(53u16.to_be_bytes());
    udp.extend_from_slice(&port.to_be_bytes());
    udp.extend_from_slice(&(8 + data.len() as u16).to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(data);
    let sum = narf_net::pkt_ipv6::pseudo_checksum(PEER6, NIC6, 17, &udp);
    udp[6..8].copy_from_slice(&sum.to_be_bytes());
    udp
}

fn of_another_host() -> Result<(), &'static str> {
    const PORT: u16 = 46_340;
    let fd = bound(At::Inet6(NIC6), SOCK_DGRAM, PORT)?;
    arrives(17, &datagram(PORT, b"none"));
    if !receive(fd)?
        .ok_or("the datagram did not arrive")?
        .control
        .is_empty()
    {
        return Err("a socket that asked for nothing was told of the headers");
    }
    ask_for(fd, &[RECVHOPOPTS, RECVDSTOPTS, RECVRTHDR, FLOWINFO as u64])?;
    arrives(17, &datagram(PORT, b"data"));
    let got = receive(fd)?.ok_or("the datagram did not arrive")?;
    let label = Vec::from([0, 1, 0x23, 0x45]);
    let headers = |hop: i32, dst: i32, protocol: u8| {
        [
            (SOL_IPV6, hop, HOP.to_vec()),
            (SOL_IPV6, dst, dst_before(protocol).to_vec()),
        ]
    };
    let mut wanted = Vec::from([(SOL_IPV6, FLOWINFO, label.clone())]);
    wanted.extend(headers(HOPOPTS, DSTOPTS, 17));
    if got.control != wanted {
        return Err("the messages of RFC 3542 are not those of the packet");
    }

    let old = bound(At::Inet6(NIC6), SOCK_DGRAM, PORT + 1)?;
    ask_for(
        old,
        &[OLD_PKTINFO, OLD_HOPLIMIT, OLD_HOPOPTS, OLD_DSTOPTS].map(|o| o as u64),
    )?;
    arrives(17, &datagram(PORT + 1, b"data"));
    let got = receive(old)?.ok_or("the datagram did not arrive")?;
    let device = narf_net::iface::ifindex_of(NIC).ok_or("no index")?;
    let mut wanted = Vec::from([
        (
            SOL_IPV6,
            OLD_PKTINFO,
            [&NIC6[..], &device.to_ne_bytes()].concat(),
        ),
        (SOL_IPV6, OLD_HOPLIMIT, 57i32.to_ne_bytes().to_vec()),
    ]);
    wanted.extend(headers(OLD_HOPOPTS, OLD_DSTOPTS, 17));
    if got.control != wanted {
        return Err("the messages of RFC 2292 are not those of the packet");
    }

    // An Echo Reply to a ping socket.
    let ping = ping6()?;
    if bind_at(ping, At::Inet6(NIC6), 0x4322) != Some(0) {
        return Err("bind of a ping socket failed");
    }
    ask_for(ping, &[RECVHOPOPTS, RECVDSTOPTS, FLOWINFO as u64])?;
    let mut reply = [129, 0, 0, 0, 0x43, 0x22, 0, 5];
    let sum = icmp6_checksum(PEER6, NIC6, &reply);
    reply[2..4].copy_from_slice(&sum.to_be_bytes());
    arrives(58, &reply);
    let got = receive(ping)?.ok_or("the reply did not arrive")?;
    let mut wanted = Vec::from([(SOL_IPV6, FLOWINFO, label)]);
    wanted.extend(headers(HOPOPTS, DSTOPTS, 58));
    if got.control != wanted {
        return Err("a ping socket is told of other headers");
    }
    sockopt_close(&[fd, old, ping]);
    Ok(())
}
/// `ip6_datagram_recv_specific_ctl`: the flow label and the extension headers of a packet
/// come with it as they are, to a socket that asked for them, by the options of RFC 3542
/// and those of RFC 2292.
fn smoke_abi_receive_headers_of_another_host() -> TestResult {
    with_nic6(|| with_ping(of_another_host))
}
kernel_test_in!(
    "syscall_abi/receive-headers",
    smoke_abi_receive_headers_of_another_host
);

/// What this host sends to [`PEER6`] comes back from there: the checksum stays right.
fn sent_back(mut packet: Vec<u8>) {
    let (source, destination) = packet[8..40].split_at_mut(16);
    source.swap_with_slice(destination);
    let _ = rx_frame(NIC, &packet);
}

fn of_fragments() -> Result<(), &'static str> {
    const PORT: u16 = 46_342;
    let fd = bound(At::Inet6(NIC6), SOCK_DGRAM, PORT)?;
    ask_for(fd, &[RECVHOPOPTS, RECVDSTOPTS, FRAGSIZE as u64])?;
    let options: [(i32, i32, &[u8]); 2] = [
        (SOL_IPV6, HOPOPTS, &[0, 0, 1, 4, 0, 0, 0, 0]),
        (SOL_IPV6, DSTOPTS, &DST),
    ];
    let to = sockaddr(At::Inet6(PEER6), PORT);
    if send_to(fd, &[b'l'; 2000], &to, &options) != Some(2000) {
        return Err("a long datagram was refused");
    }
    let mut fragments = left6();
    let longest = fragments.iter().map(Vec::len).max().unwrap_or(0) as i32;
    if fragments.len() != 2 || fragments.iter().any(|f| f[6] != 0 || f[40] != 44) {
        return Err("the datagram is not in two fragments behind the hop-by-hop options");
    }
    // The last one first.
    fragments.reverse();
    for fragment in fragments {
        sent_back(fragment);
    }
    let got = receive(fd)?.ok_or("the fragments made no datagram")?;
    if got.data != [b'l'; 16] {
        return Err("the fragments made another datagram");
    }
    let wanted = [
        (SOL_IPV6, HOPOPTS, HOP.to_vec()),
        (SOL_IPV6, DSTOPTS, dst_before(17).to_vec()),
        (SOL_IPV6, FRAGSIZE, longest.to_ne_bytes().to_vec()),
    ];
    if got.control != wanted {
        return Err("the messages are not those of the fragments");
    }
    sockopt_close(&[fd]);
    Ok(())
}
/// `ip6_frag_reasm`: fragments are joined behind other headers too, those of the first one
/// stay, and what was cut may begin with destination options. IPV6_RECVFRAGSIZE tells the
/// size of the longest.
fn smoke_abi_receive_headers_of_fragments() -> TestResult {
    with_nic6(of_fragments)
}
kernel_test_in!(
    "syscall_abi/receive-headers",
    smoke_abi_receive_headers_of_fragments
);

fn of_ipv4_fragments() -> Result<(), &'static str> {
    const PORT: u16 = 46_344;
    let four = bound(At::Inet(NIC_ADDR), SOCK_DGRAM, PORT)?;
    let six = bound(At::Inet6(mapped(NIC_ADDR)), SOCK_DGRAM, PORT + 1)?;
    for (fd, port) in [(four, PORT), (six, PORT + 1)] {
        if sockopt_set_int(fd, so::IPPROTO_IP, so::IP_RECVFRAGSIZE, 1)? != 0 {
            return Err("IP_RECVFRAGSIZE was refused");
        }
        TX.lock().clear();
        let to = sockaddr(At::Inet(PEER), port);
        let sent = send_to(four, &[b'l'; 2000], &to, &[]);
        let fragments = core::mem::take(&mut *TX.lock());
        if sent != Some(2000) || fragments.len() != 2 {
            return Err("a long datagram did not leave in two fragments");
        }
        let longest = fragments.iter().map(|f| f.len() - 14).max().unwrap_or(0) as i32;
        for mut frame in fragments {
            // It comes back from there: the checksums stay right.
            let (destination, source) = frame[..12].split_at_mut(6);
            destination.swap_with_slice(source);
            let (source, destination) = frame[26..34].split_at_mut(4);
            source.swap_with_slice(destination);
            narf_net::tcp_stack::rx_handler(NIC, &mut frame);
        }
        let got = receive(fd)?.ok_or("the fragments made no datagram")?;
        let wanted = [(0, FRAGSIZE4, longest.to_ne_bytes().to_vec())];
        if got.data != [b'l'; 16] || got.control != wanted {
            return Err("IP_RECVFRAGSIZE is not the size of the longest fragment");
        }
    }
    sockopt_close(&[four, six]);
    Ok(())
}
/// `ip_cmsg_recv_fragsize`: the size of the longest fragment of an IPv4 datagram, also to
/// an AF_INET6 socket.
fn smoke_abi_receive_headers_of_ipv4_fragments() -> TestResult {
    with_nic(of_ipv4_fragments)
}
kernel_test_in!(
    "syscall_abi/receive-headers",
    smoke_abi_receive_headers_of_ipv4_fragments
);

/// A datagram within the host has the headers that its sender gave it.
fn smoke_abi_receive_headers_within_the_host() -> TestResult {
    const PORT: u16 = 46_343;
    with_setup(|| {
        let rx = bound(At::Inet6(LOOP6), SOCK_DGRAM, PORT)?;
        ask_for(rx, &[RECVHOPOPTS, FLOWINFO as u64])?;
        let tx = socket_for(At::Inet6(LOOP6), SOCK_DGRAM)?;
        if sockopt_set_int(tx, so::IPPROTO_IPV6, IPV6_AUTOFLOWLABEL, 0)? != 0 {
            return Err("IPV6_AUTOFLOWLABEL was refused");
        }
        let to = sockaddr(At::Inet6(LOOP6), PORT);
        let label = [0, 5, 0x43, 0x21];
        let options: [(i32, i32, &[u8]); 2] =
            [(SOL_IPV6, FLOWINFO, &label), (SOL_IPV6, HOPOPTS, &DST)];
        if send_to(tx, b"data", &to, &options) != Some(4) {
            return Err("sendmsg failed");
        }
        let got = receive(rx)?.ok_or("the datagram did not arrive")?;
        let [(_, FLOWINFO, flow), (_, HOPOPTS, hop)] = got.control.as_slice() else {
            return Err("the receiver is told of other headers");
        };
        if flow[..] != label || hop[..] != dst_before(17) {
            return Err("the receiver is told of headers that were not sent");
        }
        if send_to(tx, b"data", &to, &[]) != Some(4)
            || !receive(rx)?
                .ok_or("the datagram did not arrive")?
                .control
                .is_empty()
        {
            return Err("a packet without them has headers");
        }
        sockopt_close(&[rx, tx]);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/receive-headers",
    smoke_abi_receive_headers_within_the_host
);

/// `fl_create`, `fl6_merge_options`: a datagram with a label of its socket has the extension
/// headers that the label was asked for with, and of its own only those for the destination.
fn smoke_abi_receive_headers_of_a_label() -> TestResult {
    const PORT: u16 = 46_344;
    const FLOWLABEL_MGR: u64 = 32;
    const FLOWINFO_SEND: u64 = 33;
    const LABEL: [u8; 4] = [0, 4, 0x43, 0x21];
    // `struct in6_flowlabel_req` that makes a label for all, and behind it a control message.
    let request = |kind: i32, header: &[u8; 8]| {
        let mut request = Vec::from(LOOP6);
        request.extend_from_slice(&LABEL);
        request.extend_from_slice(&[0, 255]);
        request.extend_from_slice(&1u16.to_ne_bytes());
        request.extend_from_slice(&[0; 8]);
        request.extend_from_slice(&24u64.to_ne_bytes());
        request.extend_from_slice(&SOL_IPV6.to_ne_bytes());
        request.extend_from_slice(&kind.to_ne_bytes());
        request.extend_from_slice(header);
        request
    };
    with_setup(|| {
        let rx = bound(At::Inet6(LOOP6), SOCK_DGRAM, PORT)?;
        ask_for(rx, &[RECVHOPOPTS, RECVDSTOPTS])?;
        let tx = socket_for(At::Inet6(LOOP6), SOCK_DGRAM)?;
        let ask = |request: &[u8]| sockopt_set(tx, so::IPPROTO_IPV6, FLOWLABEL_MGR, request);
        if ask(&request(DSTOPTS, &DST))? != EINVAL {
            return Err("a label goes with options for the destination");
        }
        let mut cut = request(HOPOPTS, &HOP);
        cut.pop();
        if ask(&cut)? != EINVAL || ask(&request(HOPOPTS, &HOP))? != 0 {
            return Err("a label does not go with hop-by-hop options, or with some cut short");
        }
        if sockopt_set_int(tx, so::IPPROTO_IPV6, FLOWINFO_SEND, 1)? != 0 {
            return Err("IPV6_FLOWINFO_SEND was refused");
        }
        let mut to = sockaddr(At::Inet6(LOOP6), PORT);
        to[4..8].copy_from_slice(&LABEL);
        // Another PadN than that of the label.
        let own = [0, 0, 1, 4, 9, 9, 9, 9];
        let messages: [(i32, i32, &[u8]); 2] =
            [(SOL_IPV6, HOPOPTS, &own), (SOL_IPV6, DSTOPTS, &DST)];
        if send_to(tx, b"data", &to, &messages) != Some(4) {
            return Err("sendmsg failed");
        }
        let got = receive(rx)?.ok_or("the datagram did not arrive")?;
        let wanted = [
            (SOL_IPV6, HOPOPTS, HOP.to_vec()),
            (SOL_IPV6, DSTOPTS, dst_before(17).to_vec()),
        ];
        if got.control != wanted {
            return Err("the datagram has not the headers of its label");
        }
        sockopt_close(&[rx, tx]);
        // The label would stay for some seconds, and keep others from labels of theirs.
        narf_net::ipv6::flowlabel::__forget_unused_for_test(0);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/receive-headers",
    smoke_abi_receive_headers_of_a_label
);
