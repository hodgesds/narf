// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv6/datagram.c (ip6_datagram_send_ctl),
// net/ipv4/ip_sockglue.c (ip_cmsg_send), net/ipv4/ip_options.c.
// Linux kernel credits: see LICENSES.md.

//! What the control messages of `sendmsg(2)` and the options of a socket put into the
//! IP headers of its datagrams.

use super::*;
use alloc::string::String;
use narf_net::ipv6::{addrs, ndp, route};

pub(super) const NIC6: [u8; 16] = own(1);
pub(super) const PEER6: [u8; 16] = own(2);
/// Another node on the link.
pub(super) const NODE6: [u8; 16] = own(3);

const IPPROTO_ICMP: u64 = 1;
const IPPROTO_ICMPV6: u64 = 58;
const SOL_IPV6: i32 = 41;
const IPV6_HOPLIMIT: i32 = 52;
const IPV6_HOPOPTS: i32 = 54;
const IPV6_RTHDRDSTOPTS: i32 = 55;
const IPV6_RTHDR: i32 = 57;
const IPV6_DSTOPTS: i32 = 59;
const IPV6_DONTFRAG: i32 = 62;
const IPV6_TCLASS: i32 = 67;
const IPV6_FLOWINFO: i32 = 11;
const CAP_NET_RAW: u64 = 1 << 13;

/// `fd00:0:0:92::host`.
const fn own(host: u8) -> [u8; 16] {
    [0xfd, 0, 0, 0, 0, 0, 0, 0x92, 0, 0, 0, 0, 0, 0, 0, host]
}

/// An extension header with one PadN option.
pub(super) const PADDED: [u8; 8] = [0, 0, 1, 4, 0, 0, 0, 0];

/// A routing header of type 2 that names `node`.
pub(super) fn by_way_of(node: [u8; 16]) -> [u8; 24] {
    let mut header = [0; 24];
    header[1..4].copy_from_slice(&[2, 2, 1]);
    header[8..].copy_from_slice(&node);
    header
}

/// [`with_nic`] where the device has [`NIC6`]/64 too, and knows [`PEER6`] and
/// [`NODE6`].
pub(super) fn with_nic6(test: fn() -> Result<(), &'static str>) -> TestResult {
    with_setup(|| {
        narf_net::iface::register(NIC, [2, 0, 0, 0, 146, 1], capture);
        narf_net::iface::set_link_state(NIC, true);
        let addr = addrs::Ipv6IfAddr {
            iface: String::from(NIC),
            addr: NIC6,
            prefix_len: 64,
            state: addrs::AddrState::Preferred,
            scope: addrs::scope_of(&NIC6),
            preferred_deadline_ns: u64::MAX,
            valid_deadline_ns: u64::MAX,
            temporary: false,
        };
        addrs::add_in(0, addr);
        let link = route::Route {
            prefix: own(0),
            prefix_len: 64,
            gateway: None,
            iface: String::from(NIC),
            metric: 256,
            valid_deadline_ns: 0,
            protocol: route::RTPROT_KERNEL,
            pref: route::PREF_MEDIUM,
        };
        route::add_in(0, link);
        for ip in [PEER6, NODE6] {
            let neighbour = ndp::Neigh {
                iface: String::from(NIC),
                ip,
                mac: Some(PEER_MAC),
                state: ndp::NeighState::Reachable,
                is_router: false,
                deadline_ns: 0,
            };
            ndp::neigh_upsert_in(0, neighbour);
        }
        TX.lock().clear();
        let result = test();
        for ip in [PEER6, NODE6] {
            ndp::neigh_remove_in(0, NIC, &ip);
        }
        route::remove_in(0, &own(0), 64, NIC);
        addrs::remove_in(0, NIC, &NIC6);
        narf_net::iface::unregister(NIC);
        TX.lock().clear();
        result
    })
}

/// The IPv6 packets from [`NIC6`] that left since the last call.
pub(super) fn left6() -> Vec<Vec<u8>> {
    let frames = core::mem::take(&mut *TX.lock());
    frames
        .iter()
        .filter(|f| f.len() >= 54 && f[12..14] == [0x86, 0xdd] && f[22..38] == NIC6)
        .map(|f| f[14..].to_vec())
        .collect()
}

/// The one of [`left6`].
pub(super) fn one_left6() -> Result<Vec<u8>, &'static str> {
    let mut packets = left6();
    match packets.len() {
        1 => Ok(packets.remove(0)),
        0 => Err("no IPv6 packet left"),
        _ => Err("more than one IPv6 packet left"),
    }
}

/// The version, traffic class and flow label, and the hop limit of `packet`.
/// With 0, a packet that names no flow label has none.
pub(super) const IPV6_AUTOFLOWLABEL: u64 = 70;

fn first_word(packet: &[u8]) -> (u32, u8) {
    let word = [packet[0], packet[1], packet[2], packet[3]];
    (u32::from_be_bytes(word), packet[7])
}

/// `ip6_datagram_send_ctl`: the hop limit, the traffic class, the flow label and the
/// extension headers of one datagram, which are not those of the next. A datagram is
/// cut into fragments behind the hop-by-hop options, unless IPV6_DONTFRAG says no.
fn udp6_messages() -> Result<(), &'static str> {
    const PORT: u16 = 46_270;
    let fd = bound(At::Inet6(NIC6), SOCK_DGRAM, PORT)?;
    if sockopt_set_int(fd, so::IPPROTO_IPV6, IPV6_AUTOFLOWLABEL, 0)? != 0 {
        return Err("IPV6_AUTOFLOWLABEL was refused");
    }
    let to = sockaddr(At::Inet6(PEER6), 53);
    let (hops, class) = (9i32.to_ne_bytes(), 0xb8i32.to_ne_bytes());
    let label = 0x0001_2345u32.to_be_bytes();
    let all: [(i32, i32, &[u8]); 5] = [
        (SOL_IPV6, IPV6_HOPLIMIT, &hops),
        (SOL_IPV6, IPV6_TCLASS, &class),
        (SOL_IPV6, IPV6_FLOWINFO, &label),
        (SOL_IPV6, IPV6_DSTOPTS, &PADDED),
        (SOL_IPV6, IPV6_HOPOPTS, &PADDED),
    ];
    if send_to(fd, b"four", &to, &all) != Some(4) {
        return Err("a send with control messages failed");
    }
    let packet = one_left6()?;
    if first_word(&packet) != (0x6b81_2345, 9) {
        return Err("a message did not count for the IPv6 header");
    }
    // Hop-by-hop, then destination options, then UDP.
    if packet[6] != 0 || packet[40] != 60 || packet[48] != 17 || packet[41..48] != PADDED[1..] {
        return Err("the extension headers are not in their order");
    }
    if packet[4..6] != [0, 28] || &packet[64..] != b"four" {
        return Err("the datagram is not behind its extension headers");
    }
    if send_to(fd, b"four", &to, &[]) != Some(4) {
        return Err("a send without control messages failed");
    }
    let next = one_left6()?;
    if first_word(&next) != (0x6000_0000, 64) || next[6] != 17 {
        return Err("a control message counted for the next datagram");
    }
    let long = [b'l'; 2000];
    let whole = 1i32.to_ne_bytes();
    let dontfrag = [(SOL_IPV6, IPV6_DONTFRAG, &whole[..])];
    if send_to(fd, &long, &to, &dontfrag) != Some(EMSGSIZE_ERR) || !left6().is_empty() {
        return Err("a datagram over the MTU went out with IPV6_DONTFRAG");
    }
    if send_to(fd, &long, &to, &all[4..]) != Some(2000) {
        return Err("a long datagram was refused");
    }
    let fragments = left6();
    if fragments.len() != 2 || fragments.iter().any(|f| f[6] != 0 || f[40] != 44) {
        return Err("a fragment does not have the hop-by-hop options before its own header");
    }
    if fragments.iter().any(|f| f.len() > 1500 || f[48] != 17) {
        return Err("a fragment is too long or names another protocol");
    }
    let lengths = fragments.iter().map(|f| f.len() - 56).sum::<usize>();
    if lengths != 2008 {
        return Err("the fragments do not hold the datagram");
    }
    sockopt_close(&[fd]);
    Ok(())
}
fn smoke_abi_send_messages_in_the_ipv6_header() -> TestResult {
    with_nic6(udp6_messages)
}
kernel_test_in!(
    "syscall_abi/send-messages",
    smoke_abi_send_messages_in_the_ipv6_header
);

/// `ipv6_push_rthdr`: with a routing header the datagram goes to the node that it names,
/// and says there where it is for; `IPV6_RTHDRDSTOPTS` counts only with one. The options
/// of the same names give every packet of a socket such headers, and are read back.
fn udp6_routing() -> Result<(), &'static str> {
    const PORT: u16 = 46_271;
    let fd = bound(At::Inet6(NIC6), SOCK_DGRAM, PORT)?;
    let to = sockaddr(At::Inet6(PEER6), 53);
    let header = by_way_of(NODE6);
    let both: [(i32, i32, &[u8]); 2] = [
        (SOL_IPV6, IPV6_RTHDRDSTOPTS, &PADDED),
        (SOL_IPV6, IPV6_RTHDR, &header),
    ];
    let routed = |packet: &[u8]| {
        packet[24..40] == NODE6
            && (packet[6], packet[40], packet[48]) == (60, 43, 17)
            && packet[49..52] == [2, 2, 1]
            && packet[56..72] == PEER6
            && packet[72..76] == [PORT.to_be_bytes(), [0, 53]].concat()[..]
    };
    if send_to(fd, b"four", &to, &both) != Some(4) || !routed(&one_left6()?) {
        return Err("a datagram does not go by the node of its routing header");
    }
    if send_to(fd, b"four", &to, &both[..1]) != Some(4) || one_left6()?[6] != 17 {
        return Err("IPV6_RTHDRDSTOPTS counts without a routing header");
    }
    for (option, value) in [(IPV6_RTHDRDSTOPTS, &PADDED[..]), (IPV6_RTHDR, &header)] {
        if sockopt_set(fd, so::IPPROTO_IPV6, option as u64, value)? != 0 {
            return Err("an option for an extension header was refused");
        }
    }
    let mut out = [0; 32];
    if sockopt_get(fd, so::IPPROTO_IPV6, IPV6_RTHDR as u64, &mut out)? != (0, 24)
        || out[..24] != header
    {
        return Err("IPV6_RTHDR does not read back");
    }
    if send_to(fd, b"four", &to, &[]) != Some(4) || !routed(&one_left6()?) {
        return Err("the extension headers of a socket are not in its packets");
    }
    if sockopt_set(fd, so::IPPROTO_IPV6, IPV6_RTHDR as u64, &[])? != 0
        || sockopt_get(fd, so::IPPROTO_IPV6, IPV6_RTHDR as u64, &mut out)? != (0, 0)
    {
        return Err("an empty IPV6_RTHDR does not take the header away");
    }
    for bad in [&[0; 7][..], &[0, 0, 0, 0, 0, 0, 0, 0], &header[..16]] {
        if sockopt_set(fd, so::IPPROTO_IPV6, IPV6_RTHDR as u64, bad)? != EINVAL {
            return Err("a routing header that is none is not EINVAL");
        }
    }
    sockopt_close(&[fd]);
    Ok(())
}
fn smoke_abi_send_messages_route_a_datagram() -> TestResult {
    with_nic6(udp6_routing)
}
kernel_test_in!(
    "syscall_abi/send-messages",
    smoke_abi_send_messages_route_a_datagram
);

/// `ip6_datagram_send_ctl`: what is out of range, of another length, given twice or
/// unknown is EINVAL; options that every router looks at need CAP_NET_RAW (EPERM). Such
/// a message does not count for a datagram over IPv4.
fn smoke_abi_send_messages_refused() -> TestResult {
    const PORT: u16 = 46_272;
    with_setup(|| {
        let fd = bound(At::Inet6(ANY6), SOCK_DGRAM, PORT)?;
        let to = sockaddr(At::Inet6(LOOP6), PORT);
        let int = i32::to_ne_bytes;
        let mut other = by_way_of(NODE6);
        other[2] = 0;
        let refused: [(i32, &[u8]); 12] = [
            (IPV6_HOPLIMIT, &int(256)),
            (IPV6_HOPLIMIT, &int(-2)),
            (IPV6_HOPLIMIT, &[1]),
            (IPV6_TCLASS, &int(256)),
            (IPV6_TCLASS, &[0; 8]),
            (IPV6_DONTFRAG, &int(2)),
            (IPV6_DONTFRAG, &int(-1)),
            (IPV6_FLOWINFO, &[0; 3]),
            (IPV6_HOPOPTS, &[0, 1, 1, 4, 0, 0, 0, 0]),
            (IPV6_RTHDR, &other),
            (IPV6_RTHDR, &[0, 2, 2, 1]),
            (99, &int(0)),
        ];
        for (kind, data) in refused {
            if send_to(fd, b"x", &to, &[(SOL_IPV6, kind, data)]) != Some(EINVAL) {
                return Err("a message that Linux refuses is not EINVAL");
            }
        }
        let twice = [(SOL_IPV6, IPV6_HOPOPTS, &PADDED[..]); 2];
        if send_to(fd, b"x", &to, &twice) != Some(EINVAL) {
            return Err("hop-by-hop options are taken twice");
        }
        for value in [-1, 0, 255] {
            let value = int(value);
            for kind in [IPV6_HOPLIMIT, IPV6_TCLASS] {
                if send_to(fd, b"x", &to, &[(SOL_IPV6, kind, &value)]) != Some(1) {
                    return Err("a hop limit or traffic class in range was refused");
                }
            }
        }
        let to4 = sockaddr(At::Inet6(mapped(LOOP4)), PORT);
        if send_to(fd, b"x", &to4, &[(SOL_IPV6, 99, &int(0))]) != Some(1) {
            return Err("a message for IPv6 counts for a datagram over IPv4");
        }
        crate::handlers::__test_set_caps(FAKE_TASK, !CAP_NET_RAW, !CAP_NET_RAW);
        for kind in [IPV6_HOPOPTS, IPV6_DSTOPTS, IPV6_RTHDRDSTOPTS] {
            if send_to(fd, b"x", &to, &[(SOL_IPV6, kind, &PADDED)]) != Some(EPERM)
                || sockopt_set(fd, so::IPPROTO_IPV6, kind as u64, &PADDED)? != EPERM
            {
                return Err("options without CAP_NET_RAW are not EPERM");
            }
        }
        sockopt_close(&[fd]);
        Ok(())
    })
}
kernel_test_in!("syscall_abi/send-messages", smoke_abi_send_messages_refused);

/// `udpv6_recvmsg`: a socket of this host reads the hop limit and the traffic class that
/// the messages of the sender said.
fn smoke_abi_send_messages_within_the_host() -> TestResult {
    const PORT: u16 = 46_273;
    with_setup(|| {
        let rx = bound(At::Inet6(LOOP6), SOCK_DGRAM, PORT)?;
        for option in [so::IPV6_RECVHOPLIMIT, so::IPV6_RECVTCLASS] {
            if sockopt_set_int(rx, so::IPPROTO_IPV6, option, 1)? != 0 {
                return Err("a receive option was refused");
            }
        }
        let tx = socket_for(At::Inet6(LOOP6), SOCK_DGRAM)?;
        let to = sockaddr(At::Inet6(LOOP6), PORT);
        let (hops, class) = (7i32.to_ne_bytes(), 0x2ei32.to_ne_bytes());
        let messages: [(i32, i32, &[u8]); 2] = [
            (SOL_IPV6, IPV6_HOPLIMIT, &hops),
            (SOL_IPV6, IPV6_TCLASS, &class),
        ];
        if send_to(tx, b"data", &to, &messages) != Some(4) {
            return Err("sendmsg failed");
        }
        let got = receive(rx)?.ok_or("the datagram did not arrive")?;
        let wanted = [
            (SOL_IPV6, IPV6_HOPLIMIT, hops.to_vec()),
            (SOL_IPV6, IPV6_TCLASS, class.to_vec()),
        ];
        if got.control != wanted {
            return Err("the receiver reads another hop limit or traffic class");
        }
        sockopt_close(&[rx, tx]);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/send-messages",
    smoke_abi_send_messages_within_the_host
);

/// `rawv6_sendmsg`: the messages count for a raw ICMPv6 socket as well, and
/// IPV6_FLOWINFO_SEND gives its packets the flow label of the address.
fn raw6_messages() -> Result<(), &'static str> {
    const IPV6_FLOWINFO_SEND: u64 = 33;
    let fd = match socket_errno(AF_INET6, SOCK_RAW | SOCK_NONBLOCK, IPPROTO_ICMPV6)? {
        fd if fd >= 0 => fd as u64,
        _ => return Err("a raw ICMPv6 socket was refused"),
    };
    if sockopt_set_int(fd, so::IPPROTO_IPV6, IPV6_AUTOFLOWLABEL, 0)? != 0 {
        return Err("IPV6_AUTOFLOWLABEL was refused");
    }
    let echo = [128, 0, 0, 0, 0, 1, 0, 1];
    let mut to = sockaddr(At::Inet6(PEER6), 0);
    to[4..8].copy_from_slice(&0x000a_bcdeu32.to_be_bytes());
    let (hops, class) = (3i32.to_ne_bytes(), 0x28i32.to_ne_bytes());
    let messages: [(i32, i32, &[u8]); 2] = [
        (SOL_IPV6, IPV6_HOPLIMIT, &hops),
        (SOL_IPV6, IPV6_TCLASS, &class),
    ];
    if send_to(fd, &echo, &to, &messages) != Some(8) {
        return Err("a raw send with control messages failed");
    }
    if first_word(&one_left6()?) != (0x6280_0000, 3) {
        return Err("a message did not count for a raw packet");
    }
    if sockopt_set_int(fd, so::IPPROTO_IPV6, IPV6_FLOWINFO_SEND, 1)? != 0
        || send_to(fd, &echo, &to, &[]) != Some(8)
    {
        return Err("a raw send with IPV6_FLOWINFO_SEND failed");
    }
    if first_word(&one_left6()?) != (0x600a_bcde, 64) {
        return Err("the flow label is not that of the address");
    }
    sockopt_close(&[fd]);
    Ok(())
}
fn smoke_abi_send_messages_of_a_raw_socket() -> TestResult {
    with_nic6(raw6_messages)
}
kernel_test_in!(
    "syscall_abi/send-messages",
    smoke_abi_send_messages_of_a_raw_socket
);

/// `ip_cmsg_send`, `ip_options_build`: the options of IP_RETOPTS, else those of
/// IP_OPTIONS, are in the IPv4 header of a datagram, a ping and a raw packet, with the
/// address of this host in a record route and the destination at the end of a source
/// route. Options that are not well-formed are EINVAL.
fn ipv4_options() -> Result<(), &'static str> {
    const PORT: u16 = 46_274;
    const IP_OPTIONS: u64 = 4;
    const IP_RETOPTS: i32 = 7;
    const IP_TTL: i32 = 2;
    const VIA: [u8; 4] = [198, 18, 146, 3];
    // Record route with room for one address.
    let record = [7, 7, 4, 0, 0, 0, 0, 0];
    let headers = || -> Vec<Vec<u8>> {
        let frames = core::mem::take(&mut *TX.lock());
        let ipv4 = frames
            .iter()
            .filter(|f| f.len() > 34 && f[12..14] == [8, 0]);
        ipv4.map(|f| f[14..].to_vec()).collect()
    };
    let with_record = |packet: &[u8]| {
        packet[0] == 0x47
            && packet[20..28] == [7, 7, 8, 198, 18, 146, 1, 0]
            && packet[16..20] == PEER
            && narf_net::pkt::ip_checksum(&packet[..28]) == 0
    };
    narf_net::arp_cache::insert(NIC, VIA, PEER_MAC);
    let udp = bound(At::Inet(NIC_ADDR), SOCK_DGRAM, PORT)?;
    let ping = match socket_errno(AF_INET, SOCK_RAW | SOCK_NONBLOCK, IPPROTO_ICMP)? {
        fd if fd >= 0 => fd as u64,
        _ => return Err("a raw ICMP socket was refused"),
    };
    let echo = [8, 0, 0xf7, 0xfe, 0, 0, 0, 1];
    let to = sockaddr(At::Inet(PEER), 53);
    let ttl = 5i32.to_ne_bytes();
    for fd in [udp, ping] {
        let messages: [(i32, i32, &[u8]); 2] = [(0, IP_RETOPTS, &record), (0, IP_TTL, &ttl)];
        if send_to(fd, &echo, &to, &messages) != Some(8) {
            return Err("a send with IP_RETOPTS failed");
        }
        if !matches!(headers().as_slice(), [one] if with_record(one) && one[8] == 5) {
            return Err("IP_RETOPTS is not in the header");
        }
        if sockopt_set(fd, so::IPPROTO_IP, IP_OPTIONS, &record[..7])? != 0 {
            return Err("IP_OPTIONS was refused");
        }
        let mut out = [0xff; 40];
        if sockopt_get(fd, so::IPPROTO_IP, IP_OPTIONS, &mut out)? != (0, 8) || out[..8] != record {
            return Err("IP_OPTIONS does not read back");
        }
        if send_to(fd, &echo, &to, &[]) != Some(8)
            || !matches!(headers().as_slice(), [one] if with_record(one))
        {
            return Err("IP_OPTIONS is not in the header");
        }
        // Loose source route by way of VIA.
        let mut route = [131, 7, 4, 0, 0, 0, 0];
        route[3..].copy_from_slice(&VIA);
        if send_to(fd, &echo, &to, &[(0, IP_RETOPTS, &route)]) != Some(8) {
            return Err("a source route was refused");
        }
        let sent = headers();
        if !matches!(sent.as_slice(), [one] if one[16..20] == VIA && one[23..27] == PEER) {
            return Err("a source route does not go by its first node");
        }
        for bad in [
            &[7][..],
            &[7, 1, 4],
            &[7, 7, 3, 0, 0, 0, 0],
            &[131, 6, 4, 0, 0, 0],
        ] {
            if sockopt_set(fd, so::IPPROTO_IP, IP_OPTIONS, bad)? != EINVAL
                || send_to(fd, &echo, &to, &[(0, IP_RETOPTS, bad)]) != Some(EINVAL)
            {
                return Err("options that are not well-formed are not EINVAL");
            }
        }
    }
    sockopt_close(&[udp, ping]);
    Ok(())
}
fn smoke_abi_send_messages_ipv4_options() -> TestResult {
    with_nic(ipv4_options)
}
kernel_test_in!(
    "syscall_abi/send-messages",
    smoke_abi_send_messages_ipv4_options
);

/// `ping_v4_sendmsg`: a ping has the TTL and the type of service of its socket, or
/// those that its messages say. `SO_MARK` as a message is a u32 (`__sock_cmsg_send`).
fn ping_messages() -> Result<(), &'static str> {
    const IP_TOS: i32 = 1;
    const IP_TTL: i32 = 2;
    const SO_MARK: i32 = 36;
    let before = narf_net::icmp_sock::ping_group_range(0);
    narf_net::icmp_sock::set_ping_group_range(0, (0, u32::MAX - 1));
    let opened = socket_errno(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, IPPROTO_ICMP);
    narf_net::icmp_sock::set_ping_group_range(0, before);
    let fd = match opened? {
        fd if fd >= 0 => fd as u64,
        _ => return Err("a ping socket was refused"),
    };
    let fields = || -> Vec<[u8; 2]> {
        let frames = core::mem::take(&mut *TX.lock());
        let ipv4 = frames
            .iter()
            .filter(|f| f.len() > 34 && f[12..14] == [8, 0]);
        ipv4.map(|f| [f[15], f[22]]).collect()
    };
    let echo = [8, 0, 0, 0, 0, 0, 0, 1];
    let to = sockaddr(At::Inet(PEER), 0);
    for (option, value) in [(IP_TTL, 33), (IP_TOS, 0x10)] {
        if sockopt_set_int(fd, so::IPPROTO_IP, option as u64, value)? != 0 {
            return Err("an option of a ping socket was refused");
        }
    }
    let (ttl, tos) = (4i32.to_ne_bytes(), 0x20i32.to_ne_bytes());
    let messages: [(i32, i32, &[u8]); 3] = [
        (0, IP_TTL, &ttl),
        (0, IP_TOS, &tos),
        (1, SO_MARK, &[0, 0, 0, 1]),
    ];
    if send_to(fd, &echo, &to, &messages) != Some(8) || send_to(fd, &echo, &to, &[]) != Some(8) {
        return Err("a ping was refused");
    }
    if fields() != [[0x20, 4], [0x10, 33]] {
        return Err("a ping does not have the TTL and TOS that it was sent with");
    }
    if send_to(fd, &echo, &to, &[(1, SO_MARK, &[1; 8])]) != Some(EINVAL) {
        return Err("SO_MARK of eight bytes is not EINVAL");
    }
    sockopt_close(&[fd]);
    Ok(())
}
fn smoke_abi_send_messages_of_a_ping_socket() -> TestResult {
    with_nic(ping_messages)
}
kernel_test_in!(
    "syscall_abi/send-messages",
    smoke_abi_send_messages_of_a_ping_socket
);
