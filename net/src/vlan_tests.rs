// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! VLAN receive and VLAN devices (`net/8021q`, `__netif_receive_skb_core`).
//!
//! Expected values are Linux's:
//! - `skb_vlan_untag` splits an in-frame tag off on the bytes-only receive
//!   path exactly as a driver's `__vlan_hwaccel_put_tag` does; then
//!   `check_vlan_id`: VID 0 is cleared and the frame delivered, a non-zero
//!   VID with no VLAN device is `PACKET_OTHERHOST` (`ip_rcv_core` drops it
//!   and counts `rx_otherhost_dropped`), priority tags nest at most
//!   `VLAN_MAX_DEPTH` (8) deep, and a frame too short to hold the tag
//!   (`pskb_may_pull(skb, VLAN_HLEN)`) is freed before the taps.

#![allow(dead_code)]

extern crate alloc;

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use crate::iface;
use crate::pkt::{
    set_ipv4_checksum, write_eth_header, write_ipv4_header, ETHERTYPE_IPV4, ETH_HDR_LEN,
    IPV4_HDR_LEN, IP_PROTO_TCP,
};
use crate::pkt_tcp::{ipv4_pseudo_checksum, TcpHeader, FLAG_ACK, FLAG_SYN, TCP_HDR_MIN};
use crate::raw_sock::{PacketSock, ETH_P_ALL, PACKET_OUTGOING, SOCK_RAW};

const IFACE: &str = "vlantest0";
const MAC: [u8; 6] = [0x02, 0, 0, 0, 0x7a, 0x01];
const LOCAL_IP: [u8; 4] = [10, 0, 122, 1];
const PEER_IP: [u8; 4] = [10, 0, 122, 2];
const PEER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x7a, 0x02];

static TX: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());

fn capture(frame: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
    TX.lock().push(frame.to_vec());
    Ok(())
}

/// A clean stack with `IFACE` up at `LOCAL_IP` and the peer's MAC known.
fn setup() {
    crate::tcp::core::__reset_for_test();
    crate::route::__reset_for_test();
    crate::arp_cache::__reset_for_test();
    crate::ifaddr::__reset_for_test();
    crate::bypass::__reset_for_test();
    crate::netfilter::__reset_all_for_test();
    narf_lib::sysctl::ipv4::__reset_for_test();
    TX.lock().clear();
    iface::register(IFACE, MAC, capture);
    iface::set_link_state(IFACE, true);
    iface::set_iface_ipv4_fields(IFACE, LOCAL_IP, PEER_IP);
    iface::add_addr(IFACE, LOCAL_IP, 24);
    crate::arp_cache::insert(IFACE, PEER_IP, PEER_MAC);
    crate::tcp_stack::init();
}

/// A SYN from the peer to `dst_ip:port`, from `sport`, to `dst_mac`.
pub(crate) fn syn_to(
    dst_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    sport: u16,
    port: u16,
) -> Vec<u8> {
    let total = ETH_HDR_LEN + IPV4_HDR_LEN + TCP_HDR_MIN;
    let mut frame = alloc::vec![0u8; total];
    write_eth_header(&mut frame, dst_mac, PEER_MAC, ETHERTYPE_IPV4);
    write_ipv4_header(
        &mut frame[ETH_HDR_LEN..],
        (IPV4_HDR_LEN + TCP_HDR_MIN) as u16,
        IP_PROTO_TCP,
        src_ip,
        dst_ip,
    );
    set_ipv4_checksum(&mut frame[ETH_HDR_LEN..ETH_HDR_LEN + IPV4_HDR_LEN]);
    let off = ETH_HDR_LEN + IPV4_HDR_LEN;
    let mut hdr = TcpHeader {
        src_port: sport,
        dst_port: port,
        sequence: 0x1000,
        acknowledgement: 0,
        header_len: TCP_HDR_MIN as u8,
        flags: FLAG_SYN,
        window: 65535,
        checksum: 0,
        urgent_ptr: 0,
        options: Vec::new(),
    };
    frame[off..off + TCP_HDR_MIN].copy_from_slice(&hdr.encode());
    hdr.checksum = ipv4_pseudo_checksum(src_ip, dst_ip, &frame[off..]);
    frame[off..off + TCP_HDR_MIN].copy_from_slice(&hdr.encode());
    frame
}

fn syn(sport: u16, port: u16) -> Vec<u8> {
    syn_to(MAC, PEER_IP, LOCAL_IP, sport, port)
}

/// `vlan_insert_tag(skb, tpid, tci)`: a tag after the MAC addresses.
pub(crate) fn tagged(frame: &[u8], tpid: u16, tci: u16) -> Vec<u8> {
    let mut v = Vec::with_capacity(frame.len() + 4);
    v.extend_from_slice(&frame[..12]);
    v.extend_from_slice(&tpid.to_be_bytes());
    v.extend_from_slice(&tci.to_be_bytes());
    v.extend_from_slice(&frame[12..]);
    v
}

/// Whether a SYN-ACK to `sport` went out since the last call.
fn answered(sport: u16) -> bool {
    let sent = core::mem::take(&mut *TX.lock());
    sent.iter().any(|f| synack_to(f, sport))
}

/// Whether `f` is a SYN-ACK to `sport`, tagged or not.
pub(crate) fn synack_to(f: &[u8], sport: u16) -> bool {
    let mut off = ETH_HDR_LEN;
    while f.len() >= off
        && matches!(
            u16::from_be_bytes([f[off - 2], f[off - 1]]),
            0x8100 | 0x88a8
        )
    {
        off += 4;
    }
    let off = off + IPV4_HDR_LEN;
    f.len() >= off + TCP_HDR_MIN
        && u16::from_be_bytes([f[off + 2], f[off + 3]]) == sport
        && f[off + 13] & (FLAG_SYN | FLAG_ACK) == (FLAG_SYN | FLAG_ACK)
}

fn otherhost_dropped(name: &str) -> u64 {
    iface::snapshot_counters()
        .into_iter()
        .find(|c| c.name == name)
        .map_or(0, |c| c.rx_otherhost_dropped)
}

/// The bytes-only entry untags in-frame tags as `skb_vlan_untag` does:
/// VID 0 (802.1Q or 802.1ad) is delivered, VID 100 is `PACKET_OTHERHOST`
/// (`ip_rcv_core` drops and counts it), a VID 100 tag behind a priority
/// tag is still `PACKET_OTHERHOST`.
fn smoke_vlan_bytes_path_untags_in_frame_tags() -> TestResult {
    const PORT: u16 = 24110;
    setup();
    if crate::tcp::core::listen(LOCAL_IP, PORT, 8).is_err() {
        return TestResult::Fail("listen failed");
    }
    let mut f = tagged(&syn(41001, PORT), 0x8100, 0xA000);
    crate::tcp_stack::rx_handler(IFACE, &mut f);
    if !answered(41001) {
        return TestResult::Fail("an in-frame priority tag (VID 0) was not delivered");
    }
    let mut f = tagged(&syn(41002, PORT), 0x88a8, 0x0000);
    crate::tcp_stack::rx_handler(IFACE, &mut f);
    if !answered(41002) {
        return TestResult::Fail("an in-frame 802.1ad VID 0 tag was not delivered");
    }
    let before = otherhost_dropped(IFACE);
    let mut f = tagged(&syn(41003, PORT), 0x8100, 0x0064);
    crate::tcp_stack::rx_handler(IFACE, &mut f);
    if answered(41003) {
        return TestResult::Fail("an in-frame VID 100 frame with no VLAN device reached TCP");
    }
    if otherhost_dropped(IFACE) != before + 1 {
        return TestResult::Fail("ip_rcv_core did not count rx_otherhost_dropped");
    }
    let mut f = tagged(&tagged(&syn(41004, PORT), 0x8100, 0x0064), 0x8100, 0x0000);
    crate::tcp_stack::rx_handler(IFACE, &mut f);
    if answered(41004) {
        return TestResult::Fail("VID 100 behind a priority tag was delivered");
    }
    // The metadata entry with a hardware priority tag over an in-frame
    // VID 0 tag: both stripped, delivered.
    let mut f = tagged(&syn(41005, PORT), 0x8100, 0x2000);
    let meta = crate::RxMeta {
        vlan_tag: Some(0x4000),
        ..crate::RxMeta::default()
    };
    iface::on_rx_frame_meta(IFACE, &mut f, &meta, None);
    if !answered(41005) {
        return TestResult::Fail("a hardware priority tag over an in-frame one was not delivered");
    }
    iface::set_link_state(IFACE, false);
    TestResult::Pass
}
kernel_test_in!("net/vlan", smoke_vlan_bytes_path_untags_in_frame_tags);

/// `check_vlan_id`'s `priority_tag_depth`: eight stacked priority tags are
/// stripped and the frame delivered; a ninth is a
/// `SKB_DROP_REASON_RECURSION_LIMIT` drop.
fn smoke_vlan_priority_tag_depth_limit() -> TestResult {
    const PORT: u16 = 24111;
    setup();
    if crate::tcp::core::listen(LOCAL_IP, PORT, 8).is_err() {
        return TestResult::Fail("listen failed");
    }
    let stack = |n: usize, sport: u16| {
        let mut f = syn(sport, PORT);
        for _ in 0..n {
            f = tagged(&f, 0x8100, 0);
        }
        f
    };
    let mut eight = stack(8, 41011);
    crate::tcp_stack::rx_handler(IFACE, &mut eight);
    if !answered(41011) {
        return TestResult::Fail("eight priority tags were not stripped");
    }
    let mut nine = stack(9, 41012);
    crate::tcp_stack::rx_handler(IFACE, &mut nine);
    if answered(41012) {
        return TestResult::Fail("nine priority tags were delivered");
    }
    iface::set_link_state(IFACE, false);
    TestResult::Pass
}
kernel_test_in!("net/vlan", smoke_vlan_priority_tag_depth_limit);

/// Taps see the untagged frame with the tag in auxdata on the bytes path,
/// as on the hardware path. `skb_vlan_untag` pulls `VLAN_HLEN`: a frame
/// that ends right after the encapsulated type is still untagged and
/// tapped, one that ends inside the tag reaches nobody (it is freed before
/// the `ptype_all` taps).
fn smoke_vlan_bytes_path_taps_and_short_tag() -> TestResult {
    setup();
    let Some(ifindex) = iface::ifindex_of(IFACE) else {
        return TestResult::Fail("no ifindex");
    };
    let tap = PacketSock::create(0, SOCK_RAW, 0, 212_992);
    let _ = tap.bind(None, ifindex as i32, ETH_P_ALL.to_be());
    let incoming = |s: &PacketSock| {
        let mut v = Vec::new();
        while let Ok(r) = s.recv(false) {
            if r.pkttype != PACKET_OUTGOING {
                v.push(r);
            }
        }
        v
    };
    let plain = syn(41021, 24112);
    let mut f = tagged(&plain, 0x8100, 0x3064);
    crate::tcp_stack::rx_handler(IFACE, &mut f);
    let seen = incoming(&tap);
    // 14 + 4: the tag and its encapsulated type, no payload.
    let mut bare = tagged(&plain[..14], 0x8100, 0x0001);
    crate::tcp_stack::rx_handler(IFACE, &mut bare);
    let seen_bare = incoming(&tap);
    // 14 + 3: the frame ends inside the tag.
    let mut short = tagged(&plain[..14], 0x8100, 0x0001);
    short.truncate(17);
    crate::tcp_stack::rx_handler(IFACE, &mut short);
    let seen_short = incoming(&tap);
    tap.release();
    iface::set_link_state(IFACE, false);
    match seen.first() {
        Some(r) if r.vlan == Some((0x3064, 0x8100)) && r.data == plain => {}
        Some(_) => return TestResult::Fail("the tap did not see the untagged frame + tag"),
        None => return TestResult::Fail("the tap saw nothing"),
    }
    match seen_bare.first() {
        Some(r) if r.vlan == Some((0x0001, 0x8100)) && r.data == plain[..14] => {}
        _ => return TestResult::Fail("a frame holding the whole tag must be untagged and tapped"),
    }
    if !seen_short.is_empty() {
        return TestResult::Fail("a truncated tag was delivered to the tap");
    }
    TestResult::Pass
}
kernel_test_in!("net/vlan", smoke_vlan_bytes_path_taps_and_short_tag);

/// Through the stack with software GRO on: the driver's
/// `CHECKSUM_UNNECESSARY` is honoured on the GRO path (a SYN whose TCP
/// checksum field is wrong is answered), a frame without it is still
/// summed and dropped, and a hardware priority tag reaches TCP through GRO.
fn smoke_vlan_gro_path_honours_driver_verdict() -> TestResult {
    const PORT: u16 = 24113;
    setup();
    if !iface::set_software_gro(IFACE, true) {
        return TestResult::Fail("could not enable software GRO");
    }
    if crate::tcp::core::listen(LOCAL_IP, PORT, 8).is_err() {
        return TestResult::Fail("listen failed");
    }
    let off = ETH_HDR_LEN + IPV4_HDR_LEN;
    let bad = |sport| {
        let mut f = syn(sport, PORT);
        f[off + 16] ^= 0x5a;
        f
    };
    let mut unnecessary = crate::RxMeta::default();
    unnecessary.incr_checksum_unnecessary();
    let mut f = bad(41031);
    iface::on_rx_frame_meta(IFACE, &mut f, &unnecessary, None);
    crate::tcp_stack::gro_flush();
    let trusted = answered(41031);
    let mut f = bad(41032);
    crate::tcp_stack::rx_handler(IFACE, &mut f);
    crate::tcp_stack::gro_flush();
    let summed = answered(41032);
    let mut f = bad(41033);
    let tagged_meta = crate::RxMeta {
        vlan_tag: Some(0x6000),
        ..unnecessary
    };
    iface::on_rx_frame_meta(IFACE, &mut f, &tagged_meta, None);
    crate::tcp_stack::gro_flush();
    let tagged = answered(41033);
    let _ = iface::set_software_gro(IFACE, false);
    iface::set_link_state(IFACE, false);
    if !trusted {
        return TestResult::Fail("GRO re-verified a CHECKSUM_UNNECESSARY segment");
    }
    if summed {
        return TestResult::Fail("GRO let a bad checksum through without a driver verdict");
    }
    if !tagged {
        return TestResult::Fail("a priority-tagged frame did not reach TCP through GRO");
    }
    TestResult::Pass
}
kernel_test_in!("net/gro", smoke_vlan_gro_path_honours_driver_verdict);

// ── VLAN devices (`ip link add ... type vlan`) ─────────────────────────────
//
// Expected values are Linux's (`vlan_validate`, `vlan_newlink`,
// `vlan_check_real_dev`, `register_vlan_dev`, `vlan_do_receive`,
// `vlan_dev_hard_start_xmit`, `vlan_dev_open`, `vlan_dev_change_mtu`,
// `vlan_device_event`, `vlan_fill_info`).

const VLAN_IP: [u8; 4] = [10, 0, 123, 1];
const VLAN_PEER_IP: [u8; 4] = [10, 0, 123, 2];
const NLMSG_HDRLEN: usize = 16;
const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_ACK: u16 = 0x04;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_DUMP_FILTERED: u16 = 0x20;
const IFF_UP: u32 = 1;

static TX_META: IrqSafeSpinLock<Vec<(Vec<u8>, crate::TxMeta)>> = IrqSafeSpinLock::new(Vec::new());

fn capture_meta(frame: &[u8], meta: crate::TxMeta) -> Result<(), ()> {
    TX_META.lock().push((frame.to_vec(), meta));
    Ok(())
}

fn put(body: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let len = 4 + payload.len();
    body.extend_from_slice(&(len as u16).to_ne_bytes());
    body.extend_from_slice(&kind.to_ne_bytes());
    body.extend_from_slice(payload);
    body.resize(body.len() + ((len + 3) & !3) - len, 0);
}

fn nlmsg(kind: u16, flags: u16, seq: u32, body: &[u8]) -> Vec<u8> {
    let len = NLMSG_HDRLEN + body.len();
    let mut m = Vec::with_capacity(len + 3);
    m.extend_from_slice(&(len as u32).to_ne_bytes());
    m.extend_from_slice(&kind.to_ne_bytes());
    m.extend_from_slice(&flags.to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(body);
    m.resize((len + 3) & !3, 0);
    m
}

/// What an `ip link add` sends, in pieces.
#[derive(Default)]
struct NewVlan<'a> {
    name: Option<&'a str>,
    link: Option<u32>,
    id: Option<u16>,
    proto: Option<u16>,
    flags: Option<(u32, u32)>,
    mtu: Option<u32>,
    address: Option<&'a [u8]>,
    egress: &'a [(u32, u32)],
    ingress: &'a [(u32, u32)],
    up: bool,
    no_data: bool,
}

fn newlink_body(v: &NewVlan<'_>, ifindex: i32) -> Vec<u8> {
    let mut b = alloc::vec![0u8, 0, 0, 0];
    b.extend_from_slice(&ifindex.to_ne_bytes());
    b.extend_from_slice(&(if v.up { IFF_UP } else { 0 }).to_ne_bytes());
    b.extend_from_slice(&(if v.up { IFF_UP } else { 0 }).to_ne_bytes());
    if let Some(name) = v.name {
        let mut n = Vec::from(name.as_bytes());
        n.push(0);
        put(&mut b, crate::netlink_route::IFLA_IFNAME, &n);
    }
    if let Some(link) = v.link {
        put(&mut b, crate::netlink_route::IFLA_LINK, &link.to_ne_bytes());
    }
    if let Some(mtu) = v.mtu {
        put(&mut b, crate::netlink_route::IFLA_MTU, &mtu.to_ne_bytes());
    }
    if let Some(addr) = v.address {
        put(&mut b, crate::netlink_route::IFLA_ADDRESS, addr);
    }
    let mut data = Vec::new();
    if let Some(id) = v.id {
        put(&mut data, crate::vlan::IFLA_VLAN_ID, &id.to_ne_bytes());
    }
    if let Some(proto) = v.proto {
        put(
            &mut data,
            crate::vlan::IFLA_VLAN_PROTOCOL,
            &proto.to_be_bytes(),
        );
    }
    if let Some((flags, mask)) = v.flags {
        let mut f = Vec::from(flags.to_ne_bytes());
        f.extend_from_slice(&mask.to_ne_bytes());
        put(&mut data, crate::vlan::IFLA_VLAN_FLAGS, &f);
    }
    for (attr, maps) in [
        (crate::vlan::IFLA_VLAN_EGRESS_QOS, v.egress),
        (crate::vlan::IFLA_VLAN_INGRESS_QOS, v.ingress),
    ] {
        if maps.is_empty() {
            continue;
        }
        let mut nest = Vec::new();
        for (from, to) in maps {
            let mut m = Vec::from(from.to_ne_bytes());
            m.extend_from_slice(&to.to_ne_bytes());
            put(&mut nest, crate::vlan::IFLA_VLAN_QOS_MAPPING, &m);
        }
        put(&mut data, attr, &nest);
    }
    let mut info = Vec::new();
    put(
        &mut info,
        crate::netlink_route::link_ops::IFLA_INFO_KIND,
        b"vlan\0",
    );
    if !v.no_data {
        put(
            &mut info,
            crate::netlink_route::link_ops::IFLA_INFO_DATA,
            &data,
        );
    }
    put(&mut b, crate::netlink_route::IFLA_LINKINFO, &info);
    b
}

/// The reply errno (0 = ACK) and extended-ACK message of one request sent
/// with CAP_NET_ADMIN (or without, with only a delegated handle).
fn rtnl(request: &[u8], net_admin: bool) -> (i64, Option<Vec<u8>>) {
    let options = crate::netlink_route::ReplyOptions {
        ext_ack: true,
        net_admin,
        ..Default::default()
    };
    let replies = crate::netlink_route::build_replies_with_options(request, None, options)
        .unwrap_or_default();
    let Some(r) = replies.first() else {
        return (i64::MIN, None);
    };
    if r.len() < NLMSG_HDRLEN + 4 {
        return (i64::MIN, None);
    }
    let errno = -(i32::from_ne_bytes(r[16..20].try_into().unwrap()) as i64);
    // NLMSGERR_ATTR_MSG (1) after the echoed header, when present.
    let msg = r
        .windows(4)
        .position(|w| w == b"8021" || w == b"Unkn")
        .map(|at| {
            let end = r[at..]
                .iter()
                .position(|b| *b == 0)
                .map_or(r.len(), |e| at + e);
            r[at..end].to_vec()
        });
    (errno, msg)
}

fn newlink(v: &NewVlan<'_>) -> (i64, Option<Vec<u8>>) {
    rtnl(
        &nlmsg(
            crate::netlink_route::RTM_NEWLINK,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
            1,
            &newlink_body(v, 0),
        ),
        true,
    )
}

fn dellink(name: &str) -> i64 {
    let mut b = alloc::vec![0u8; 16];
    let mut n = Vec::from(name.as_bytes());
    n.push(0);
    put(&mut b, crate::netlink_route::IFLA_IFNAME, &n);
    rtnl(
        &nlmsg(
            crate::netlink_route::RTM_DELLINK,
            NLM_F_REQUEST | NLM_F_ACK,
            2,
            &b,
        ),
        true,
    )
    .0
}

fn real_ifindex() -> u32 {
    iface::ifindex_of(IFACE).unwrap_or(0)
}

fn vlan100<'a>(name: &'a str) -> NewVlan<'a> {
    NewVlan {
        name: Some(name),
        link: Some(real_ifindex()),
        id: Some(100),
        ..NewVlan::default()
    }
}

fn vlan_setup() {
    crate::vlan::__reset_for_test();
    setup();
    iface::set_offloads(IFACE, crate::OffloadCapabilities::default());
    TX_META.lock().clear();
}

/// `vlan_validate`, `vlan_newlink` and `vlan_check_real_dev` errnos and
/// extended-ACK texts, `NLM_F_EXCL` on an existing device, and
/// CAP_NET_ADMIN to create.
fn smoke_vlan_newlink_validation_errnos() -> TestResult {
    vlan_setup();
    let name = "vlantest0.100";
    let cases: [(NewVlan<'_>, i64, Option<&[u8]>, &str); 9] = [
        (
            NewVlan {
                no_data: true,
                ..vlan100(name)
            },
            22,
            Some(b"8021q: VLAN properties not specified"),
            "no IFLA_INFO_DATA must be -EINVAL",
        ),
        (
            NewVlan {
                proto: Some(0x0800),
                ..vlan100(name)
            },
            93,
            Some(b"8021q: Invalid VLAN protocol"),
            "an IPv4 VLAN protocol must be -EPROTONOSUPPORT",
        ),
        (
            NewVlan {
                id: Some(4095),
                ..vlan100(name)
            },
            34,
            Some(b"8021q: Invalid VLAN id"),
            "VID 4095 must be -ERANGE",
        ),
        (
            NewVlan {
                flags: Some((0x20, 0x20)),
                ..vlan100(name)
            },
            22,
            Some(b"8021q: Invalid VLAN flags"),
            "an unknown VLAN flag must be -EINVAL",
        ),
        (
            NewVlan {
                address: Some(&[2, 0, 0, 0, 1]),
                ..vlan100(name)
            },
            22,
            Some(b"8021q: Invalid link address"),
            "a 5-byte address must be -EINVAL",
        ),
        (
            NewVlan {
                address: Some(&[1, 0, 0, 0, 0, 1]),
                ..vlan100(name)
            },
            99,
            Some(b"8021q: Invalid link address"),
            "a multicast address must be -EADDRNOTAVAIL",
        ),
        (
            NewVlan {
                id: None,
                ..vlan100(name)
            },
            22,
            Some(b"8021q: VLAN id not specified"),
            "no IFLA_VLAN_ID must be -EINVAL",
        ),
        (
            NewVlan {
                link: Some(0x7fff_0000),
                ..vlan100(name)
            },
            19,
            Some(b"8021q: link does not exist"),
            "an unknown IFLA_LINK must be -ENODEV",
        ),
        (
            NewVlan {
                mtu: Some(9000),
                ..vlan100(name)
            },
            22,
            None,
            "an IFLA_MTU above the real device's must be -EINVAL",
        ),
    ];
    for (req, want, text, what) in &cases {
        let (got, msg) = newlink(req);
        if got != *want {
            return TestResult::Fail(what);
        }
        if let Some(text) = text {
            if msg.as_deref() != Some(*text) {
                return TestResult::Fail("the extended ACK text is not Linux's");
            }
        }
        if iface::lookup(name).is_some() {
            return TestResult::Fail("a refused VLAN device was registered");
        }
    }
    let (no_link, _) = newlink(&NewVlan {
        link: None,
        ..vlan100(name)
    });
    if no_link != 22 {
        return TestResult::Fail("no IFLA_LINK must be -EINVAL");
    }
    // A delegated handle is not CAP_NET_ADMIN.
    let req = nlmsg(
        crate::netlink_route::RTM_NEWLINK,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        3,
        &newlink_body(&vlan100(name), 0),
    );
    if rtnl(&req, false).0 != 1 {
        return TestResult::Fail("creating without CAP_NET_ADMIN must be -EPERM");
    }
    if newlink(&vlan100(name)).0 != 0 {
        return TestResult::Fail("a valid VLAN device was refused");
    }
    if newlink(&vlan100(name)).0 != 17 {
        return TestResult::Fail("NLM_F_EXCL on the existing VLAN device must be -EEXIST");
    }
    let (dup, msg) = newlink(&vlan100("vlantest0.dup"));
    if dup != 17 || msg.as_deref() != Some(&b"8021q: VLAN device already exists"[..]) {
        return TestResult::Fail("a second device for the same VID must be -EEXIST");
    }
    // 802.1ad VID 100 is another device.
    if newlink(&NewVlan {
        proto: Some(0x88a8),
        ..vlan100("vlantest0.ad")
    })
    .0 != 0
    {
        return TestResult::Fail("an 802.1ad device on a used 802.1Q VID was refused");
    }
    crate::vlan::__reset_for_test();
    iface::set_link_state(IFACE, false);
    TestResult::Pass
}
kernel_test_in!("net/vlan", smoke_vlan_newlink_validation_errnos);

/// What `register_vlan_dev` / `vlan_dev_init` leave: the real MTU and
/// address (`NET_ADDR_STOLEN`), the VID on the real device
/// (`vlan_vid_add`), `ip -d link show` attributes, the dump kind filter,
/// and `ip link add ... up` with the real device down failing with
/// `-ENETDOWN` and leaving nothing behind.
fn smoke_vlan_device_registration_and_fill_info() -> TestResult {
    vlan_setup();
    let name = "vlantest0.100";
    let _ = iface::set_mtu(IFACE, 1400);
    if newlink(&vlan100(name)).0 != 0 {
        return TestResult::Fail("creating the VLAN device failed");
    }
    let Some(dev) = iface::lookup(name) else {
        return TestResult::Fail("the VLAN device is not registered");
    };
    if dev.mtu != 1400 || dev.mac != MAC || dev.addr_assign_type != 2 || dev.link_up {
        return TestResult::Fail("MTU / address / NET_ADDR_STOLEN / down state not Linux's");
    }
    if !iface::vlan_vids(IFACE).contains(&(0x8100, 100)) {
        return TestResult::Fail("vlan_vid_add did not register VID 100 on the real device");
    }
    if iface::driver_info(name).map(|d| d.0) != Some(crate::vlan::VLAN_DRIVER) {
        return TestResult::Fail("ETHTOOL_GDRVINFO is not the 8021q driver");
    }
    // RTM_GETLINK dump filtered by kind.
    let mut b = alloc::vec![0u8; 16];
    let mut info = Vec::new();
    put(
        &mut info,
        crate::netlink_route::link_ops::IFLA_INFO_KIND,
        b"vlan\0",
    );
    put(&mut b, crate::netlink_route::IFLA_LINKINFO, &info);
    let dump = crate::netlink_route::build_dump(&nlmsg(
        crate::netlink_route::RTM_GETLINK,
        NLM_F_REQUEST | NLM_F_DUMP,
        4,
        &b,
    ));
    let links: Vec<&Vec<u8>> = dump
        .iter()
        .filter(|m| u16::from_ne_bytes([m[4], m[5]]) == crate::netlink_route::RTM_NEWLINK)
        .collect();
    if links.len() != 1 {
        return TestResult::Fail("the kind filter did not leave exactly the VLAN device");
    }
    let m = links[0];
    if u16::from_ne_bytes([m[6], m[7]]) & NLM_F_DUMP_FILTERED == 0 {
        return TestResult::Fail("a kind-filtered dump lacks NLM_F_DUMP_FILTERED");
    }
    let has = |needle: &[u8]| m.windows(needle.len()).any(|w| w == needle);
    let mut link_attr = Vec::new();
    put(
        &mut link_attr,
        crate::netlink_route::IFLA_LINK,
        &real_ifindex().to_ne_bytes(),
    );
    let mut id_attr = Vec::new();
    put(
        &mut id_attr,
        crate::vlan::IFLA_VLAN_ID,
        &100u16.to_ne_bytes(),
    );
    let mut proto_attr = Vec::new();
    put(
        &mut proto_attr,
        crate::vlan::IFLA_VLAN_PROTOCOL,
        &[0x81, 0x00],
    );
    let mut flags_attr = Vec::new();
    let mut f = Vec::from(1u32.to_ne_bytes());
    f.extend_from_slice(&u32::MAX.to_ne_bytes());
    put(&mut flags_attr, crate::vlan::IFLA_VLAN_FLAGS, &f);
    if !has(&link_attr)
        || !has(b"vlan\0")
        || !has(&id_attr)
        || !has(&proto_attr)
        || !has(&flags_attr)
    {
        return TestResult::Fail("IFLA_LINK / IFLA_LINKINFO do not match vlan_fill_info");
    }
    // `rtnl_configure_link` → `vlan_dev_open` with the real device down.
    iface::set_link_state(IFACE, false);
    let (err, _) = newlink(&NewVlan {
        id: Some(200),
        up: true,
        ..vlan100("vlantest0.200")
    });
    if err != 100 || iface::lookup("vlantest0.200").is_some() {
        return TestResult::Fail("ip link add ... up on a down real device must be -ENETDOWN");
    }
    if iface::vlan_vids(IFACE).contains(&(0x8100, 200)) {
        return TestResult::Fail("the failed device's VID stayed on the real device");
    }
    crate::vlan::__reset_for_test();
    TestResult::Pass
}
kernel_test_in!("net/vlan", smoke_vlan_device_registration_and_fill_info);

/// Bring the VLAN device `name` up with `ip` on it and the peer resolved.
fn vlan_up_with_addr(name: &str) -> bool {
    let Some(admin) = crate::stack::kernel_admin(name) else {
        return false;
    };
    if admin.set_link(true).is_err() {
        return false;
    }
    iface::add_addr(name, VLAN_IP, 24);
    crate::arp_cache::insert(name, VLAN_PEER_IP, PEER_MAC);
    true
}

fn vlan_syn(sport: u16, port: u16) -> Vec<u8> {
    syn_to(MAC, VLAN_PEER_IP, VLAN_IP, sport, port)
}

/// The frames the real device sent since the last call.
fn sent_on_real() -> Vec<(Vec<u8>, crate::TxMeta)> {
    let mut out: Vec<(Vec<u8>, crate::TxMeta)> = core::mem::take(&mut *TX_META.lock());
    let tx = core::mem::take(&mut *TX.lock());
    for f in tx {
        out.push((f, crate::TxMeta::plain()));
    }
    out
}

/// `vlan_do_receive` steers VID 100 to the VLAN device (in-frame and
/// hardware tags alike), whose stack answers out the real device with the
/// tag pushed into the frame (no NETIF_F_HW_VLAN_CTAG_TX); counters land
/// on the VLAN device with Linux's byte count; a down VLAN device drops;
/// VID 200 stays `PACKET_OTHERHOST`.
fn smoke_vlan_receive_steers_and_transmit_tags() -> TestResult {
    const PORT: u16 = 24120;
    vlan_setup();
    let name = "vlantest0.100";
    if newlink(&vlan100(name)).0 != 0 || !vlan_up_with_addr(name) {
        return TestResult::Fail("VLAN device setup failed");
    }
    if crate::tcp::core::listen(VLAN_IP, PORT, 8).is_err() {
        return TestResult::Fail("listen failed");
    }
    let tagged_reply = |sent: &[(Vec<u8>, crate::TxMeta)], sport| {
        sent.iter().any(|(f, m)| {
            f.len() > 18
                && f[12..14] == [0x81, 0x00]
                && u16::from_be_bytes([f[14], f[15]]) & 0x0fff == 100
                && m.vlan_tag.is_none()
                && synack_to(f, sport)
        })
    };
    let before = iface::snapshot_counters()
        .into_iter()
        .find(|c| c.name == name)
        .map_or((0, 0), |c| (c.rx_packets, c.rx_bytes));
    let syn = vlan_syn(42001, PORT);
    let l3_len = (syn.len() - ETH_HDR_LEN) as u64;
    let mut f = tagged(&syn, 0x8100, 0x0064);
    crate::tcp_stack::rx_handler(IFACE, &mut f);
    if !tagged_reply(&sent_on_real(), 42001) {
        return TestResult::Fail(
            "an in-frame VID 100 SYN was not answered tagged on the real device",
        );
    }
    let after = iface::snapshot_counters()
        .into_iter()
        .find(|c| c.name == name)
        .map_or((0, 0), |c| (c.rx_packets, c.rx_bytes));
    if after.0 != before.0 + 1 || after.1 != before.1 + l3_len {
        return TestResult::Fail("vlan_do_receive did not count rx_packets / skb->len bytes");
    }
    let mut f = vlan_syn(42002, PORT);
    let meta = crate::RxMeta {
        vlan_tag: Some(0x0064),
        ..crate::RxMeta::default()
    };
    iface::on_rx_frame_meta(IFACE, &mut f, &meta, None);
    if !tagged_reply(&sent_on_real(), 42002) {
        return TestResult::Fail("a hardware VID 100 SYN was not steered to the VLAN device");
    }
    // VID 200: no device, OTHERHOST on the real device.
    let other = otherhost_dropped(IFACE);
    let mut f = tagged(&vlan_syn(42003, PORT), 0x8100, 0x00c8);
    crate::tcp_stack::rx_handler(IFACE, &mut f);
    if !sent_on_real().is_empty() || otherhost_dropped(IFACE) != other + 1 {
        return TestResult::Fail("VID 200 without a device was not PACKET_OTHERHOST");
    }
    // A down VLAN device frees the frame.
    let _ = crate::stack::kernel_admin(name).map(|a| a.set_link(false));
    let mut f = tagged(&vlan_syn(42004, PORT), 0x8100, 0x0064);
    crate::tcp_stack::rx_handler(IFACE, &mut f);
    if sent_on_real().iter().any(|(f, _)| synack_to(f, 42004)) {
        return TestResult::Fail("a down VLAN device still received");
    }
    crate::vlan::__reset_for_test();
    iface::set_link_state(IFACE, false);
    TestResult::Pass
}
kernel_test_in!("net/vlan", smoke_vlan_receive_steers_and_transmit_tags);

/// With NETIF_F_HW_VLAN_CTAG_TX on the real device the tag rides in
/// `TxMeta::vlan_tag` (the frame stays untagged) and the VLAN device keeps
/// the real device's checksum offload; the egress map sets the PCP.
fn smoke_vlan_transmit_hw_tag_and_egress_map() -> TestResult {
    const PORT: u16 = 24121;
    vlan_setup();
    iface::register(IFACE, MAC, capture_meta);
    iface::set_link_state(IFACE, true);
    iface::set_offloads(
        IFACE,
        crate::OffloadCapabilities {
            tx_checksum: true,
            vlan_insert: true,
            ..Default::default()
        },
    );
    let name = "vlantest0.100";
    if newlink(&NewVlan {
        egress: &[(0, 5)],
        ..vlan100(name)
    })
    .0 != 0
        || !vlan_up_with_addr(name)
    {
        return TestResult::Fail("VLAN device setup failed");
    }
    if !iface::lookup(name).is_some_and(|d| d.offloads.tx_checksum && !d.offloads.vlan_insert) {
        return TestResult::Fail("the VLAN device did not inherit the real checksum offload");
    }
    if crate::tcp::core::listen(VLAN_IP, PORT, 8).is_err() {
        return TestResult::Fail("listen failed");
    }
    let mut f = tagged(&vlan_syn(42011, PORT), 0x8100, 0x0064);
    crate::tcp_stack::rx_handler(IFACE, &mut f);
    let sent = sent_on_real();
    let ok = sent.iter().any(|(f, m)| {
        // PCP 5 from the egress map over VID 100: 0xA064.
        m.vlan_tag == Some(0xA064) && f[12..14] == [0x08, 0x00] && synack_to(f, 42011)
    });
    crate::vlan::__reset_for_test();
    iface::set_offloads(IFACE, crate::OffloadCapabilities::default());
    iface::register(IFACE, MAC, capture);
    iface::set_link_state(IFACE, false);
    if !ok {
        return TestResult::Fail("the reply did not carry TxMeta::vlan_tag 0xA064 untagged");
    }
    TestResult::Pass
}
kernel_test_in!("net/vlan", smoke_vlan_transmit_hw_tag_and_egress_map);

/// Without `REORDER_HDR` the VLAN device's taps see the tag back in the
/// frame (`vlan_insert_inner_tag`) at network offset 18, and the stack
/// still answers; the ingress map sets `skb->priority`.
fn smoke_vlan_reorder_hdr_off_and_ingress_map() -> TestResult {
    const PORT: u16 = 24122;
    vlan_setup();
    let name = "vlantest0.100";
    if newlink(&NewVlan {
        flags: Some((0, crate::vlan::VLAN_FLAG_REORDER_HDR)),
        ingress: &[(5, 0x1234)],
        ..vlan100(name)
    })
    .0 != 0
        || !vlan_up_with_addr(name)
    {
        return TestResult::Fail("VLAN device setup failed");
    }
    let Some(vlan_ifindex) = iface::ifindex_of(name) else {
        return TestResult::Fail("no VLAN ifindex");
    };
    if crate::tcp::core::listen(VLAN_IP, PORT, 8).is_err() {
        return TestResult::Fail("listen failed");
    }
    let tap = PacketSock::create(0, SOCK_RAW, 0, 212_992);
    let _ = tap.bind(None, vlan_ifindex as i32, ETH_P_ALL.to_be());
    let plain = vlan_syn(42021, PORT);
    let mut f = tagged(&plain, 0x8100, 0xA064);
    crate::tcp_stack::rx_handler(IFACE, &mut f);
    let mut seen = None;
    while let Ok(r) = tap.recv(false) {
        if r.pkttype != PACKET_OUTGOING {
            seen = Some(r);
        }
    }
    tap.release();
    let answered = sent_on_real().iter().any(|(f, _)| synack_to(f, 42021));
    // The ingress map, through vlan_do_receive directly.
    let Some(real) = iface::lookup(IFACE) else {
        return TestResult::Fail("no real device");
    };
    let meta = crate::RxMeta {
        vlan_tag: Some(0xA064),
        ..crate::RxMeta::default()
    };
    let mut skb = crate::rx_core::RxSkb::eth_type_trans(&plain, Some(&real), &meta, None);
    let steered = matches!(
        crate::vlan::vlan_do_receive(&real, &mut skb),
        crate::vlan::VlanRx::Steered(_)
    );
    crate::vlan::__reset_for_test();
    iface::set_link_state(IFACE, false);
    match seen {
        Some(r) if r.data == f && r.vlan.is_none() => {}
        Some(_) => return TestResult::Fail("the VLAN tap did not see the tag back in the frame"),
        None => return TestResult::Fail("the VLAN device's tap saw nothing"),
    }
    if !answered {
        return TestResult::Fail("a REORDER_HDR-off VLAN device did not answer");
    }
    if !steered || skb.priority != 0x1234 || skb.net_off != 18 {
        return TestResult::Fail("the ingress map or the inner tag offset is wrong");
    }
    TestResult::Pass
}
kernel_test_in!("net/vlan", smoke_vlan_reorder_hdr_off_and_ingress_map);

/// `vlan_dev_open` refuses with `-ENETDOWN` while the real device is down;
/// `vlan_dev_work`: the real device coming up brings the VLAN device up,
/// going down takes it down (not with `LOOSE_BINDING`); carrier follows
/// (`NETDEV_CHANGE`); `vlan_dev_change_mtu` is `-ERANGE` above the real
/// MTU and a smaller real MTU shrinks the VLAN device.
fn smoke_vlan_follows_real_device() -> TestResult {
    vlan_setup();
    let name = "vlantest0.100";
    let loose = "vlantest0.101";
    if newlink(&vlan100(name)).0 != 0
        || newlink(&NewVlan {
            id: Some(101),
            flags: Some((
                crate::vlan::VLAN_FLAG_LOOSE_BINDING,
                crate::vlan::VLAN_FLAG_LOOSE_BINDING,
            )),
            ..vlan100(loose)
        })
        .0 != 0
    {
        return TestResult::Fail("VLAN device setup failed");
    }
    let up = |n: &str| iface::lookup(n).is_some_and(|d| d.link_up);
    let carrier = |n: &str| iface::lookup(n).is_some_and(|d| d.carrier);
    iface::set_link_state(IFACE, false);
    let Some(admin) = crate::stack::kernel_admin(name) else {
        return TestResult::Fail("no admin handle");
    };
    if admin.set_link(true) != Err(crate::AdminError::DeviceError(100)) {
        return TestResult::Fail("opening over a down real device must be -ENETDOWN");
    }
    let loose_admin = crate::stack::kernel_admin(loose);
    if loose_admin.as_ref().map(|a| a.set_link(true)) != Some(Ok(())) {
        return TestResult::Fail("a LOOSE_BINDING device did not open over a down real device");
    }
    iface::set_link_state(IFACE, true);
    if !up(name) || !up(loose) {
        return TestResult::Fail("the real device coming up did not bring the VLAN device up");
    }
    let _ = iface::set_link_metadata(IFACE, true, Some(1000), None);
    if !carrier(name) {
        return TestResult::Fail("carrier did not follow the real device up");
    }
    let _ = iface::set_link_metadata(IFACE, false, None, None);
    iface::linkwatch_run_queue();
    if carrier(name) {
        return TestResult::Fail("carrier did not follow the real device down");
    }
    iface::set_link_state(IFACE, false);
    if up(name) || !up(loose) {
        return TestResult::Fail("real down must close only the non-loose VLAN device");
    }
    if iface::try_set_mtu(name, 1600) != Err(34) {
        return TestResult::Fail("an MTU above the real device's must be -ERANGE");
    }
    let _ = iface::set_mtu(IFACE, 1200);
    let mtu = iface::lookup(name).map_or(0, |d| d.mtu);
    crate::vlan::__reset_for_test();
    let _ = iface::set_mtu(IFACE, 1500);
    if mtu != 1200 {
        return TestResult::Fail("a smaller real MTU did not shrink the VLAN device");
    }
    TestResult::Pass
}
kernel_test_in!("net/vlan", smoke_vlan_follows_real_device);

/// `__vlan_device_event(NETDEV_CHANGENAME)`: a VLAN device has a file of its name
/// in `/proc/net/vlan`, so it cannot be called like the `config` there.
fn smoke_vlan_device_renamed() -> TestResult {
    vlan_setup();
    let name = "vlantest0.100";
    if newlink(&vlan100(name)).0 != 0 {
        return TestResult::Fail("VLAN device setup failed");
    }
    let shown = || iface::ifname_of(name);
    let refused = iface::dev_change_name(0, name, "config") == Err(22) && *shown() == *name;
    let renamed = iface::dev_change_name(0, name, "vlanren0") == Ok(()) && *shown() == *"vlanren0";
    let real = iface::dev_change_name(0, IFACE, "vlanrealren0");
    let kept = crate::vlan::is_vlan_dev(name) && *shown() == *"vlanren0";
    let back = iface::dev_change_name(0, IFACE, IFACE);
    let deleted = dellink("vlanren0") == 0 && iface::lookup(name).is_none();
    iface::set_link_state(IFACE, false);
    if !refused {
        return TestResult::Fail("a VLAN device got the name config");
    }
    if !renamed || real.is_err() || back.is_err() || !kept || !deleted {
        return TestResult::Fail("a renamed VLAN device is not the same one");
    }
    TestResult::Pass
}
kernel_test_in!("net/vlan", smoke_vlan_device_renamed);

/// `RTM_DELLINK` removes a VLAN device and its VID; a device without link
/// ops is `-EOPNOTSUPP`, an unknown name `-ENODEV`; unregistering the real
/// device takes its VLAN devices with it.
fn smoke_vlan_dellink_and_real_unregister() -> TestResult {
    vlan_setup();
    let name = "vlantest0.100";
    if newlink(&vlan100(name)).0 != 0 {
        return TestResult::Fail("VLAN device setup failed");
    }
    if dellink(IFACE) != 95 {
        return TestResult::Fail("RTM_DELLINK of a device without link ops must be -EOPNOTSUPP");
    }
    if dellink("vlantest-none") != 19 {
        return TestResult::Fail("RTM_DELLINK of an unknown name must be -ENODEV");
    }
    if dellink(name) != 0 || iface::lookup(name).is_some() {
        return TestResult::Fail("RTM_DELLINK did not remove the VLAN device");
    }
    if iface::vlan_vids(IFACE).contains(&(0x8100, 100)) {
        return TestResult::Fail("unregister_vlan_dev did not vlan_vid_del VID 100");
    }
    if newlink(&vlan100(name)).0 != 0 {
        return TestResult::Fail("re-creating the VLAN device failed");
    }
    iface::unregister(IFACE);
    let gone = iface::lookup(name).is_none() && !crate::vlan::is_vlan_dev(name);
    setup();
    if !gone {
        return TestResult::Fail("unregistering the real device left its VLAN device");
    }
    iface::set_link_state(IFACE, false);
    TestResult::Pass
}
kernel_test_in!("net/vlan", smoke_vlan_dellink_and_real_unregister);
