// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: drivers/net/tun.c, drivers/net/tun_vnet.h,
// include/linux/virtio_net.h, net/ipv4/udp.c, net/ipv6/udp.c,
// drivers/net/vxlan/vxlan_core.c (v7.4).
// Linux kernel credits: see LICENSES.md.

//! What a tun device says of itself and lets programs set, by its file, link
//! messages, sysfs and ethtool; and the long packets that this machine's own
//! sockets and tunnels give a reader that can take them.

use alloc::{sync::Arc, vec, vec::Vec};
use narf_kernel_test::{kernel_test_in, TestResult};

use crate::gso::{headers_of, segment, Offload};
use crate::iface::dev_change_carrier;
use crate::ip_options::IpOptions;
use crate::ipv6::tx_headers::TxHeaders;
use crate::netlink_route::link_ops::{self, LinkReq};
use crate::netlink_route::{self as rt, IFLA_CARRIER};
use crate::pkt::{ETHERTYPE_IPV6, ETH_HDR_LEN, IP_PROTO_TCP, IP_PROTO_UDP};
use crate::raw_sock::{PacketSock, ARPHRD_ETHER, ETH_P_ALL, SOCK_RAW};
use crate::tun_pi::*;
use crate::tun_vnet_tests::{
    admin, attach, frame, header, in_vxlan, ip_packet, left_whole, payload, read_all, received,
    sound_frame, tun_recv, with, ACK_PSH, ANY, FROM, INNER, TAP, TO,
};
use crate::udp_sock::{udp_send_from, SocketAddrV4, UdpOptions};
use crate::vnet_hdr::{
    VnetHdr, F_NEEDS_CSUM, F_UDP_TUNNEL_CSUM, GSO_TCPV4, GSO_UDP_L4, GSO_UDP_TUNNEL_IPV4, HDR_LEN,
    TUNNEL_HDR_LEN,
};
use crate::{iface, nic, L4CsumKind, TxMeta, TxTunnel};

const EPERM: i32 = 1;
const EINVAL: i32 = 22;
const EOPNOTSUPP: i32 = 95;
const ENOBUFS: i32 = 105;
const ESTALE: i32 = 116;
const ARPHRD_NONE: u16 = 0xfffe;

const LOCAL: [u8; 4] = [10, 0, 118, 1];
const PEER: [u8; 4] = [10, 0, 118, 2];
const SPORT: u16 = 39_401;
const DPORT: u16 = 39_402;
const USO: u64 = TUN_F_USO4 | TUN_F_USO6;

/// What the reader of `file` gets of `frame` that the stack sends on `name`.
fn sent(name: &str, file: u64, frame: &[u8], meta: TxMeta) -> Result<Vec<Vec<u8>>, &'static str> {
    let dev = iface::lookup(name).ok_or("no device")?;
    dev.xmit_meta(frame, meta)
        .map_err(|()| "the frame was dropped")?;
    Ok(read_all(file))
}

/// Whether `frames` are `count` whole ones that carry [`payload`] of `len`.
fn whole<'a>(frames: impl Iterator<Item = &'a [u8]>, count: usize, len: usize) -> bool {
    let parts: Option<Vec<&[u8]>> = frames.map(sound_frame).collect();
    parts.is_some_and(|parts| parts.len() == count && parts.concat() == payload(len))
}

/// `TUN_F_USO4` with `TUN_F_USO6`: UDP datagrams that are still one packet.
fn smoke_tun_reader_datagrams() -> TestResult {
    const NAME: &str = "tundevu0";
    with(&[NAME], || {
        let file = attach(NAME, TAP)?;
        let meta = TxMeta {
            csum_l4: Some(L4CsumKind::Udp),
            ..TxMeta::with_tso(1000)
        };
        for v6 in [false, true] {
            let big = frame(v6, IP_PROTO_UDP, 0, 2500);
            tun_set_offload(file, TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6)
                .map_err(|_| "TUNSETOFFLOAD")?;
            let got = sent(NAME, file, &big, meta)?;
            if got.iter().any(|p| p[..HDR_LEN] != [0; HDR_LEN])
                || !whole(got.iter().map(|p| &p[HDR_LEN..]), 3, 2500)
            {
                return Err("a reader without TUN_F_USO4 did not get whole datagrams");
            }
            tun_set_offload(file, TUN_F_CSUM | USO).map_err(|_| "TUNSETOFFLOAD")?;
            match sent(NAME, file, &big, meta)?.as_slice() {
                [got] if got[HDR_LEN..] == big && left_whole(got, GSO_UDP_L4, 1000, 2500) => {}
                _ => return Err("a reader with TUN_F_USO4 did not get the packet"),
            }
        }
        Ok(())
    })
}
kernel_test_in!("net/tun", smoke_tun_reader_datagrams);

/// The header for `inner`, in VXLAN with a checksum on the outside.
fn tunnel_header(inner: &[u8]) -> [u8; TUNNEL_HDR_LEN] {
    let hdr = header(inner, GSO_TCPV4 | GSO_UDP_TUNNEL_IPV4, 1000);
    VnetHdr {
        flags: F_NEEDS_CSUM | F_UDP_TUNNEL_CSUM,
        hdr_len: hdr.hdr_len + INNER as u16,
        csum_start: hdr.csum_start + INNER as u16,
        outer_th_offset: (ETH_HDR_LEN + 20) as u16,
        inner_nh_offset: (INNER + ETH_HDR_LEN) as u16,
        ..hdr
    }
    .encode_tunnel(true)
}

/// `TUN_F_UDP_TUNNEL_GSO`: a long packet inside a UDP tunnel, with the places of
/// its headers.
fn smoke_tun_reader_tunnels() -> TestResult {
    const NAME: &str = "tundevt0";
    with(&[NAME], || {
        let file = attach(NAME, TAP)?;
        tun_set_vnet(file, TUNSETVNETHDRSZ, TUNNEL_HDR_LEN as i32)
            .map_err(|_| "TUNSETVNETHDRSZ")?;
        let inner = frame(false, IP_PROTO_TCP, ACK_PSH, 2500);
        let big = in_vxlan(&inner);
        let meta = TxMeta {
            tunnel: Some(TxTunnel {
                outer_l4: 20,
                inner_l3: (20 + 8 + 8 + ETH_HDR_LEN) as u16,
                csum: true,
            }),
            ..TxMeta::with_tso(1000)
        };
        // Without the second bit no tunnel with a checksum is left whole.
        let plain = TUN_F_CSUM | TUN_F_TSO4;
        for offloads in [0, plain, plain | TUN_F_UDP_TUNNEL_GSO] {
            tun_set_offload(file, offloads).map_err(|_| "TUNSETOFFLOAD")?;
            let got = sent(NAME, file, &big, meta)?;
            let frames = || got.iter().map(|p| &p[TUNNEL_HDR_LEN..]);
            if got
                .iter()
                .any(|p| p[..TUNNEL_HDR_LEN] != [0; TUNNEL_HDR_LEN])
                || !frames().all(|frame| sound_frame(frame).is_some())
                || !whole(frames().map(|frame| &frame[INNER..]), 3, 2500)
            {
                return Err("a reader without tunnels did not get whole segments in them");
            }
        }
        let all = plain | TUN_F_UDP_TUNNEL_GSO | TUN_F_UDP_TUNNEL_GSO_CSUM;
        tun_set_offload(file, all).map_err(|_| "TUNSETOFFLOAD")?;
        let want = [&tunnel_header(&inner)[..], &big].concat();
        if sent(NAME, file, &big, meta)? != [want] {
            return Err("a reader with tunnels did not get the packet and its header");
        }
        Ok(())
    })
}
kernel_test_in!("net/tun", smoke_tun_reader_tunnels);

/// Give the tap `name` an address, and a neighbour that is known.
fn on_a_network(name: &str) -> Result<(), &'static str> {
    crate::netfilter::__reset_all_for_test();
    if !iface::set_link_state(name, true) {
        return Err("the device did not come up");
    }
    iface::set_iface_ipv4_fields(name, LOCAL, [0; 4]);
    iface::add_addr(name, LOCAL, 24);
    crate::arp_cache::insert(name, PEER, TO);
    Ok(())
}

const FROM6: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x94, 1];
const ALL_NODES: [u8; 16] = [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

/// What the reader of `file` gets of a datagram of `len` bytes over IPv4 that a
/// socket of this machine sends with `options`.
fn sent4(file: u64, len: usize, options: &UdpOptions) -> Result<Vec<Vec<u8>>, &'static str> {
    let _ = read_all(file);
    let peer = SocketAddrV4::new(PEER, DPORT);
    match udp_send_from(0, SPORT, peer, &payload(len), options, None) {
        Ok(sent) if sent == len => Ok(ours(file, false)),
        _ => Err("a datagram was not sent"),
    }
}

/// The same over IPv6, to `to` on the device `index`.
fn sent6(
    (file, index): (u64, u32),
    len: usize,
    gso_size: u16,
    to: [u8; 16],
    headers: &TxHeaders,
) -> Result<Vec<Vec<u8>>, &'static str> {
    let _ = read_all(file);
    let options = crate::ipv6_stack::Udp6TxOpts {
        gso_size,
        ..Default::default()
    };
    let sent = crate::ipv6_stack::send_udp_tstamped(
        0,
        Some(FROM6),
        SPORT,
        to,
        DPORT,
        &payload(len),
        index,
        1,
        0,
        None,
        2, // IPV6_PMTUDISC_DO
        false,
        headers,
        options,
        None,
    );
    match sent {
        Ok(sent) if sent == len => Ok(ours(file, true)),
        _ => Err("a datagram was not sent"),
    }
}

/// The datagrams to [`DPORT`] that wait for the file. The stack may say something
/// of its own there.
fn ours(file: u64, v6: bool) -> Vec<Vec<u8>> {
    let ours = |p: &Vec<u8>| {
        let frame = &p[HDR_LEN..];
        headers_of(frame).is_some_and(|at| {
            at.v6 == v6 && frame.get(at.l4 + 2..at.l4 + 4) == Some(&DPORT.to_be_bytes()[..])
        })
    };
    read_all(file).into_iter().filter(ours).collect()
}

/// `udp_send_skb` and `udp_v6_send_skb`: with `UDP_SEGMENT` the packet leaves
/// whole by a device that cuts it, and any datagram without its checksum by one
/// that sums it.
fn smoke_tun_local_datagrams() -> TestResult {
    const NAME: &str = "tundevu1";
    with(&[NAME], || {
        let file = attach(NAME, TAP)?;
        on_a_network(NAME)?;
        let index = iface::ifindex_of(NAME).ok_or("no device")?;
        let send = |v6: bool, len: usize, gso_size: u16| {
            if v6 {
                let none = TxHeaders::default();
                return sent6((file, index), len, gso_size, ALL_NODES, &none);
            }
            let options = UdpOptions {
                gso_size,
                ..UdpOptions::default()
            };
            sent4(file, len, &options)
        };
        for v6 in [false, true] {
            tun_set_offload(file, 0).map_err(|_| "TUNSETOFFLOAD")?;
            for (len, gso_size, count) in [(2500, 1000, 3), (100, 0, 1)] {
                let got = send(v6, len, gso_size)?;
                if got.iter().any(|p| p[..HDR_LEN] != [0; HDR_LEN])
                    || !whole(got.iter().map(|p| &p[HDR_LEN..]), count, len)
                {
                    return Err("a reader without offloads did not get whole datagrams");
                }
            }
            tun_set_offload(file, TUN_F_CSUM | USO).map_err(|_| "TUNSETOFFLOAD")?;
            for (len, gso_size, gso_type) in [(2500, 1000, GSO_UDP_L4), (100, 0, 0)] {
                match send(v6, len, gso_size)?.as_slice() {
                    [got] if left_whole(got, gso_type, gso_size, len) => {}
                    _ => return Err("a reader with offloads was not left the work"),
                }
            }
        }
        Ok(())
    })
}
kernel_test_in!("net/tun", smoke_tun_local_datagrams);

/// The same behind the options of an IPv4 header and behind IPv6 extension
/// headers. A datagram behind the latter has its checksum unless it is to be cut
/// (`__ip6_append_data`). With a routing header the checksum is about the last
/// node and not about the one in the header (RFC 8200, 8.1).
fn smoke_tun_local_datagrams_behind_headers() -> TestResult {
    const NAME: &str = "tundevu2";
    const LAST: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x94, 2];
    const NOT_LEFT: &str = "a reader with offloads was not left the work behind other headers";
    with(&[NAME], || {
        let file = attach(NAME, TAP)?;
        on_a_network(NAME)?;
        let device = (file, iface::ifindex_of(NAME).ok_or("no device")?);
        let all = TUN_F_CSUM | USO;
        tun_set_offload(file, all).map_err(|_| "TUNSETOFFLOAD")?;
        // Four times IPOPT_NOOP.
        let four = IpOptions::compile(&[1; 4], true, |_| true).ok_or("no options")?;
        let mut options = UdpOptions {
            ip_options: Some((Arc::new(four), PEER)),
            ..UdpOptions::default()
        };
        for (len, gso_size, gso_type) in [(2500, 1000, GSO_UDP_L4), (100, 0, 0)] {
            options.gso_size = gso_size;
            match sent4(file, len, &options)?.as_slice() {
                [got] if left_whole(got, gso_type, gso_size, len) => {}
                _ => return Err(NOT_LEFT),
            }
        }
        // Destination options with four bytes of padding.
        let padding = TxHeaders {
            dst1: vec![0, 0, 1, 4, 0, 0, 0, 0],
            ..TxHeaders::default()
        };
        match sent6(device, 2500, 1000, ALL_NODES, &padding)?.as_slice() {
            [got] if left_whole(got, GSO_UDP_L4, 1000, 2500) => {}
            _ => return Err(NOT_LEFT),
        }
        let short = sent6(device, 100, 0, ALL_NODES, &padding)?;
        if short.iter().any(|p| p[..HDR_LEN] != [0; HDR_LEN])
            || !whole(short.iter().map(|p| &p[HDR_LEN..]), 1, 100)
        {
            return Err("a datagram behind extension headers left without its checksum");
        }
        // Type 2, with one node to visit: the packet goes to the one in the header.
        let route = TxHeaders {
            routing: [&[0u8, 2, 2, 1, 0, 0, 0, 0][..], &ALL_NODES].concat(),
            ..TxHeaders::default()
        };
        let long = sent6(device, 2500, 1000, LAST, &route)?;
        let [long] = long.as_slice() else {
            return Err("a long datagram with a routing header did not leave whole");
        };
        let long = &long[HDR_LEN..];
        let meta = TxMeta {
            csum_l4: Some(L4CsumKind::Udp),
            ..TxMeta::with_tso(1000)
        };
        let left = Offload::of_tx(long, &meta).map_err(|()| "not a datagram")?;
        let left = left.gso.ok_or("nothing to cut")?;
        let mut cut = Vec::new();
        segment(long, ETH_HDR_LEN, ETHERTYPE_IPV6, &left, &mut |piece| {
            cut.push(piece);
        })
        .ok_or("the datagram was not cut")?;
        tun_set_offload(file, 0).map_err(|_| "TUNSETOFFLOAD")?;
        let pieces = sent6(device, 2500, 1000, LAST, &route)?;
        if cut.len() != 3 || !pieces.iter().map(|p| &p[HDR_LEN..]).eq(cut.iter()) {
            return Err("a device cuts a datagram with a routing header into others");
        }
        Ok(())
    })
}
kernel_test_in!("net/tun", smoke_tun_local_datagrams_behind_headers);

/// `NETIF_F_GSO_SOFTWARE` of a VXLAN device: a long packet goes into the tunnel
/// whole if the device below can cut it there, and in segments if not.
fn smoke_tun_long_packets_through_vxlan() -> TestResult {
    use crate::vxlan::{IFLA_VXLAN_GROUP, IFLA_VXLAN_ID, IFLA_VXLAN_PORT, VXLAN_LINK_OPS};
    const NAME: &str = "tundevv0";
    const VXLAN: &str = "tundevv1";
    let result = with(&[NAME], || {
        let file = attach(NAME, TAP)?;
        on_a_network(NAME)?;
        tun_set_vnet(file, TUNSETVNETHDRSZ, TUNNEL_HDR_LEN as i32)
            .map_err(|_| "TUNSETVNETHDRSZ")?;
        let mut data = Vec::new();
        for (kind, value) in [
            (IFLA_VXLAN_ID, &77u32.to_ne_bytes()[..]),
            (IFLA_VXLAN_GROUP, &PEER[..]),
            (IFLA_VXLAN_PORT, &DPORT.to_be_bytes()[..]),
        ] {
            data.extend_from_slice(&attribute(kind, value));
        }
        let request = LinkReq {
            ifname: Some(VXLAN),
            ..LinkReq::default()
        };
        (VXLAN_LINK_OPS.newlink)(&request, Some(&data)).map_err(|_| "no VXLAN device")?;
        let inner = frame(false, IP_PROTO_TCP, ACK_PSH, 2500);
        let send = || -> Result<Vec<Vec<u8>>, &'static str> {
            let _ = read_all(file);
            let mut got = sent(VXLAN, file, &inner, TxMeta::with_tso(1000))?;
            got.retain(|p| {
                p.get(TUNNEL_HDR_LEN + INNER + 6..)
                    .is_some_and(|p| p.starts_with(&FROM))
            });
            Ok(got)
        };
        let plain = TUN_F_CSUM | TUN_F_TSO4;
        for offloads in [0, plain] {
            tun_set_offload(file, offloads).map_err(|_| "TUNSETOFFLOAD")?;
            let got = send()?;
            // The checksum on the outside is one that the reader can do.
            let flags = if offloads == 0 { 0 } else { F_NEEDS_CSUM };
            if got.iter().any(|p| p[..2] != [flags, 0])
                || !whole(got.iter().map(|p| &p[TUNNEL_HDR_LEN + INNER..]), 3, 2500)
            {
                return Err("a reader without tunnels did not get whole segments in them");
            }
        }
        let all = plain | TUN_F_UDP_TUNNEL_GSO | TUN_F_UDP_TUNNEL_GSO_CSUM;
        tun_set_offload(file, all).map_err(|_| "TUNSETOFFLOAD")?;
        match send()?.as_slice() {
            [got]
                if got[..TUNNEL_HDR_LEN] == tunnel_header(&inner)
                    && got[TUNNEL_HDR_LEN + INNER..] == inner =>
            {
                Ok(())
            }
            _ => Err("a reader with tunnels did not get the long packet in its tunnel"),
        }
    });
    if let Some(dellink) = VXLAN_LINK_OPS.dellink {
        let _ = dellink(VXLAN);
    }
    result
}
kernel_test_in!("net/tun", smoke_tun_long_packets_through_vxlan);

/// A `struct rtattr` with its value.
fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(4 + value.len() as u16).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(value);
    out.resize(out.len().next_multiple_of(4), 0);
    out
}

/// The errno that an `RTM_SETLINK` for the device `name` is answered with.
fn setlink(name: &str, attrs: &[u8]) -> Option<i32> {
    let index = iface::ifindex_of(name)?;
    let mut body = vec![0u8; 16];
    body[4..8].copy_from_slice(&index.to_ne_bytes());
    body.extend_from_slice(attrs);
    let mut request = Vec::new();
    request.extend_from_slice(&(16 + body.len() as u32).to_ne_bytes());
    request.extend_from_slice(&rt::RTM_SETLINK.to_ne_bytes());
    request.extend_from_slice(&(rt::NLM_F_REQUEST | rt::NLM_F_ACK).to_ne_bytes());
    request.extend_from_slice(&[0; 8]);
    request.extend_from_slice(&body);
    let admin = crate::stack::kernel_admin(name)?;
    let replies = rt::build_replies_authorized(&request, Some(&admin)).ok()?;
    let errno = replies.first()?.get(16..20)?.first_chunk().copied()?;
    Some(-i32::from_ne_bytes(errno))
}

/// `tun_net_change_carrier`, by `IFLA_CARRIER` and by the sysfs file `carrier`.
/// Neither works for a device whose driver has no say in it.
fn smoke_tun_carrier_by_link_message_and_sysfs() -> TestResult {
    fn discard(_: &[u8], _: TxMeta) -> Result<(), ()> {
        Ok(())
    }
    const NAME: &str = "tundevc0";
    const OTHER: &str = "tundevc1";
    let result = with(&[NAME], || {
        let file = attach(NAME, IFF_TAP | IFF_NO_PI | IFF_MULTI_QUEUE)?;
        let carrier = || iface::lookup(NAME).map(|dev| dev.carrier);
        let store = |name: &str, up: bool| {
            let text: &[u8] = if up { b"1\n" } else { b"0\n" };
            iface::attrs::store(name, "carrier", text, &|_| true)
        };
        for up in [false, true] {
            if setlink(NAME, &attribute(IFLA_CARRIER, &[u8::from(up)])) != Some(0)
                || carrier() != Some(up)
            {
                return Err("IFLA_CARRIER did not set the carrier");
            }
        }
        if store(NAME, false) != Err(EINVAL) {
            return Err("sysfs set the carrier of a device that is down");
        }
        if !iface::set_link_state(NAME, true) {
            return Err("the device did not come up");
        }
        for up in [false, true] {
            if store(NAME, up) != Ok(()) || carrier() != Some(up) {
                return Err("sysfs did not set the carrier");
            }
        }
        // With no queue the device has none to give.
        tun_set_queue(file, IFF_DETACH_QUEUE).map_err(|_| "TUNSETQUEUE")?;
        if dev_change_carrier(NAME, true) != Err(EPERM) || dev_change_carrier(NAME, false) != Ok(())
        {
            return Err("the carrier of a device without a queue");
        }
        iface::register(OTHER, FROM, discard);
        if setlink(OTHER, &attribute(IFLA_CARRIER, &[0])) != Some(EOPNOTSUPP)
            || store(OTHER, false) != Err(EOPNOTSUPP)
        {
            return Err("the carrier of a device whose driver does not let it be set");
        }
        Ok(())
    });
    iface::unregister(OTHER);
    result
}
kernel_test_in!("net/tun", smoke_tun_carrier_by_link_message_and_sysfs);

/// `tun_attr_group`, `tun_fill_info`, `tun_validate` and the kind of link that
/// the two kinds of device are.
fn smoke_tun_says_what_it_is() -> TestResult {
    const TAP0: &str = "tundevi0";
    const TUN0: &str = "tundevi1";
    with(&[TAP0, TUN0], || {
        let flags = IFF_TAP | IFF_NO_PI | IFF_MULTI_QUEUE;
        let tap = attach(TAP0, flags)?;
        let tun = attach(TUN0, IFF_TUN)?;
        let kind = |name| iface::lookup(name).map(|dev| (dev.hatype(), dev.addr_len()));
        if kind(TAP0) != Some((ARPHRD_ETHER, 6)) || kind(TUN0) != Some((ARPHRD_NONE, 0)) {
            return Err("the type of the link");
        }

        let show = |attr| tun_sysfs_show(TAP0, attr);
        if show("owner").as_deref() != Some("-1\n") || show("group").as_deref() != Some("-1\n") {
            return Err("sysfs: a device that was given to nobody");
        }
        tun_set_owner_group(tap, Some(1000), None).map_err(|_| "TUNSETOWNER")?;
        tun_set_owner_group(tap, None, Some(27)).map_err(|_| "TUNSETGROUP")?;
        if show("owner").as_deref() != Some("1000\n")
            || show("group").as_deref() != Some("27\n")
            || show("tun_flags").as_deref() != Some("0x1102\n")
            || show("mtu").is_some()
            || tun_sysfs_show("lo", "owner").is_some()
        {
            return Err("sysfs: tun_flags, owner or group");
        }

        let ops = link_ops::ops_of(TAP0).ok_or("no kind of link")?;
        let info = [
            attribute(3, &[2]),
            attribute(1, &1000u32.to_ne_bytes()),
            attribute(2, &27u32.to_ne_bytes()),
            attribute(4, &[0]),
            attribute(5, &[0]),
            attribute(6, &[0]),
            attribute(7, &[1]),
            attribute(8, &1u32.to_ne_bytes()),
            attribute(9, &0u32.to_ne_bytes()),
        ]
        .concat();
        if ops.kind != "tun" || (ops.fill_info)(TAP0) != Some(info) {
            return Err("IFLA_TUN_* of a tap");
        }
        if (ops.validate)(&LinkReq::default(), None) != Err(EOPNOTSUPP) {
            return Err("a link message can make a tun device");
        }
        let dellink = ops.dellink.ok_or("no dellink")?;
        if dellink(TUN0) != Ok(()) || iface::lookup(TUN0).is_some() || tun_poll(tun).is_some() {
            return Err("a link message did not delete the device");
        }
        Ok(())
    })
}
kernel_test_in!("net/tun", smoke_tun_says_what_it_is);

/// `tun_ethtool_ops`.
fn smoke_tun_ethtool() -> TestResult {
    const NAME: &str = "tundeve0";
    with(&[NAME], || {
        let multi = IFF_TAP | IFF_NO_PI | IFF_MULTI_QUEUE;
        let file = attach(NAME, multi)?;
        let _ = attach(NAME, multi)?;
        let control = iface::device_control(NAME).ok_or("no control")?;
        let nic = control.nic().ok_or("no ethtool")?;
        let channels = nic.channels().map_err(|_| "channels")?;
        if (channels.max_combined, channels.combined_count) != (256, 2) {
            return Err("the channels are not the queues");
        }
        if tun_set_debug(file, 7) != Ok(()) || nic.msglevel() != Ok(7) {
            return Err("the message level is not that of TUNSETDEBUG");
        }
        let frames = nic::Coalesce {
            rx_max_frames: 100,
            ..nic::Coalesce::default()
        };
        nic.set_coalesce(frames).map_err(|_| "set coalesce")?;
        if nic.coalesce().map(|now| now.rx_max_frames) != Ok(64) {
            return Err("rx-frames is not at most NAPI_POLL_WEIGHT");
        }
        let link = || {
            nic.link_ksettings()
                .map(|now| (now.speed_mbps, now.full_duplex))
        };
        if link() != Ok((Some(10_000), Some(true))) {
            return Err("the link is not one of 10 Gbit/s");
        }
        let slow = nic::LinkKsettingsSet {
            speed: 100,
            duplex: nic::DUPLEX_HALF,
            ..nic::LinkKsettingsSet::default()
        };
        nic.set_link_ksettings(&slow).map_err(|_| "set link")?;
        if link() != Ok((Some(100), Some(false))) {
            return Err("the link settings were not kept");
        }
        Ok(())
    })
}
kernel_test_in!("net/tun", smoke_tun_ethtool);

/// `tun_get_user`: a header that does not fit its packet is a frame error, and
/// neither a drop nor an error of its own.
fn smoke_tun_frame_errors() -> TestResult {
    const NAME: &str = "tundevf0";
    with(&[NAME], || {
        let file = attach(NAME, TAP)?;
        if !iface::set_link_state(NAME, true) {
            return Err("the device did not come up");
        }
        let count = || {
            let stats = iface::lookup(NAME).map(|dev| dev.stats);
            stats.map(|stats| (stats.rx_frame, stats.rx_errs, stats.rx_drop))
        };
        let (frames, errors, drops) = count().ok_or("no device")?;
        let big = frame(false, IP_PROTO_TCP, ACK_PSH, 2500);
        let packet = [&header(&big, GSO_TCPV4, 0).encode(true)[..], &big].concat();
        if tun_write(file, &packet) != Err(EINVAL) || count() != Some((frames + 1, errors, drops)) {
            return Err("rx_frame_errors");
        }
        Ok(())
    })
}
kernel_test_in!("net/tun", smoke_tun_frame_errors);

/// `TUNSETVNETHDRSZ` takes any length. What is past the part of the header that
/// means something is skipped in a write and zero in a read.
fn smoke_tun_long_headers() -> TestResult {
    const NAME: &str = "tundevh0";
    const LONG: usize = 5000;
    with(&[NAME], || {
        let file = attach(NAME, TAP)?;
        let before = tun_write_layout(file).map_err(|_| "no layout")?;
        tun_set_vnet(file, TUNSETVNETHDRSZ, LONG as i32).map_err(|_| "TUNSETVNETHDRSZ")?;
        if tun_write_layout(file) != Ok((TUNNEL_HDR_LEN, LONG - TUNNEL_HDR_LEN)) {
            return Err("where the header has nothing to say");
        }
        let small = frame(false, IP_PROTO_TCP, ACK_PSH, 100);
        let mut packet = vec![0xee; LONG];
        packet[..HDR_LEN].copy_from_slice(&header(&small, 0, 0).encode(true));
        packet.extend_from_slice(&small);
        let frames = received(NAME, || match tun_write(file, &packet) {
            Ok(len) if len == packet.len() => Ok(()),
            _ => Err("a packet with a long header was refused"),
        })?;
        if !whole(frames.iter().map(Vec::as_slice), 1, 100) {
            return Err("the packet behind a long header");
        }
        if tun_write(file, &packet[..LONG - 1]) != Err(EINVAL)
            || tun_write_parts(file, before, &packet, &[packet.len()]) != Err(ESTALE)
        {
            return Err("a write that ends in the header, or that was laid out for another");
        }
        let _ = read_all(file);
        let dev = iface::lookup(NAME).ok_or("no device")?;
        dev.xmit(&small).map_err(|()| "the frame was dropped")?;
        let mut want = vec![0; LONG];
        want.extend_from_slice(&small);
        if tun_recv(file, ANY) != Ok(want) {
            return Err("a read with a long header");
        }
        Ok(())
    })
}
kernel_test_in!("net/tun", smoke_tun_long_headers);

/// `tun_set_iff`: only the first file of a device says how its packets are
/// framed and whether it has a carrier.
fn smoke_tun_later_files_change_nothing() -> TestResult {
    const NAME: &str = "tundevq0";
    with(&[NAME], || {
        let multi = IFF_TAP | IFF_MULTI_QUEUE;
        attach(NAME, multi | IFF_NO_PI | IFF_NO_CARRIER)?;
        let second = attach(NAME, multi | IFF_VNET_HDR)?;
        if tun_flags(second).is_none_or(|flags| flags & IFF_VNET_HDR != 0)
            || tun_sysfs_show(NAME, "tun_flags").as_deref() != Some("0x1102\n")
        {
            return Err("a later file changed the framing");
        }
        if iface::lookup(NAME).map(|dev| dev.carrier) != Some(false) {
            return Err("a later file brought the carrier");
        }
        // One that was given to nobody is for administrators.
        let nobody = TunCaller {
            net_admin: false,
            euid: 1000,
            ..admin()
        };
        if tun_set_iff(NAME, multi, &nobody).err() != Some(EPERM) {
            return Err("a user attached to a device that was given to nobody");
        }
        Ok(())
    })
}
kernel_test_in!("net/tun", smoke_tun_later_files_change_nothing);

/// A packet socket that is bound to the device `name`, which is up.
fn packet_socket(name: &str) -> Result<narf_lib::tcb_arena::TcbArc<PacketSock>, &'static str> {
    if !iface::set_link_state(name, true) {
        return Err("the device did not come up");
    }
    let index = iface::ifindex_of(name).ok_or("no device")?;
    let sock = PacketSock::create(0, SOCK_RAW, 0, 1 << 22);
    sock.bind(None, index as i32, ETH_P_ALL.to_be())
        .map_err(|_| "bind")?;
    Ok(sock)
}

/// `ARPHRD_NONE`: packets of a tun device have no link header for a packet
/// socket, either way.
fn smoke_tun_packet_sockets() -> TestResult {
    const NAME: &str = "tundevp0";
    with(&[NAME], || {
        let file = attach(NAME, IFF_TUN | IFF_NO_PI)?;
        let sock = packet_socket(NAME)?;
        let packet = ip_packet(false, IP_PROTO_UDP, 0, 100);
        let case = || {
            if sock.sendmsg(&packet, None) != Ok(packet.len()) || !read_all(file).contains(&packet)
            {
                return Err("the reader did not get what the socket sent");
            }
            tun_write(file, &packet).map_err(|_| "write")?;
            let mut records = core::iter::from_fn(|| sock.recv(false).ok());
            let Some(got) = records.find(|record| record.data[..] == packet[..]) else {
                return Err("the socket did not get the packet as it was written");
            };
            if (got.hatype, got.halen) != (ARPHRD_NONE, 0) {
                return Err("the socket was told of a link header");
            }
            Ok(())
        };
        let result = case();
        sock.release();
        result
    })
}
kernel_test_in!("net/tun", smoke_tun_packet_sockets);

/// `skb_tx_timestamp` in `tun_net_xmit`: a packet is stamped once it is past the
/// filters, whether the ring has room for it or not.
fn smoke_tun_transmit_time_stamps() -> TestResult {
    const NAME: &str = "tundevs0";
    let case = |flags: u16, packet: &[u8]| {
        with(&[NAME], || {
            let file = attach(NAME, flags | IFF_NO_PI)?;
            let sock = packet_socket(NAME)?;
            let send = || {
                let on = crate::sock_tstamp::SOF_TIMESTAMPING_TX_SOFTWARE;
                sock.sendmsg_tsflags(packet, None, on, None, 0)
            };
            let case = || {
                if send() != Ok(packet.len()) {
                    return Err("the packet was not sent");
                }
                // The error queue has the packet as the program knows it.
                match sock.recv_timestamp() {
                    Ok(stamp) if stamp.data[..] == packet[..] => {}
                    _ => return Err("the packet was not stamped"),
                }
                if sock.recv_timestamp().is_ok() || !read_all(file).iter().any(|p| p == packet) {
                    return Err("more than one stamp, or no packet");
                }
                if flags != IFF_TAP {
                    return Ok(());
                }
                iface::change_tx_queue_len(NAME, 1).map_err(|_| "tx_queue_len")?;
                let _ = send();
                let _ = sock.recv_timestamp();
                if send() != Err(ENOBUFS) || sock.recv_timestamp().is_err() {
                    return Err("a packet that the ring had no room for was not stamped");
                }
                tun_set_tx_filter(file, 0, &FROM).map_err(|_| "TUNSETTXFILTER")?;
                if send() != Err(ENOBUFS) || sock.recv_timestamp().is_ok() {
                    return Err("a packet that the filter dropped was stamped");
                }
                Ok(())
            };
            let result = case();
            sock.release();
            result
        })
    };
    let ethernet = frame(false, IP_PROTO_UDP, 0, 100);
    for (flags, packet) in [
        (IFF_TAP, &ethernet[..]),
        (IFF_TAP | IFF_BACKPRESSURE, &ethernet[..]),
        (IFF_TUN, &ethernet[ETH_HDR_LEN..]),
    ] {
        let result = case(flags, packet);
        if !matches!(result, TestResult::Pass) {
            return result;
        }
    }
    TestResult::Pass
}
kernel_test_in!("net/tun", smoke_tun_transmit_time_stamps);
