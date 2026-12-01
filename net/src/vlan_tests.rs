//! VLAN receive and VLAN devices (`net/8021q`, `__netif_receive_skb_core`).
//!
//! Expected values are Linux's:
//! - `skb_vlan_untag` splits an in-frame tag off on the bytes-only receive
//!   path exactly as a driver's `__vlan_hwaccel_put_tag` does; then
//!   `check_vlan_id`: VID 0 is cleared and the frame delivered, a non-zero
//!   VID with no VLAN device is `PACKET_OTHERHOST` (`ip_rcv_core` drops it
//!   and counts `rx_otherhost_dropped`), priority tags nest at most
//!   `VLAN_MAX_DEPTH` (8) deep, and a frame too short to hold the tag
//!   (`pskb_may_pull(skb, VLAN_HLEN + 2)`) is freed before the taps.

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
    crate::tcp_stack::__arp_insert_legacy(PEER_IP, PEER_MAC);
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
/// as on the hardware path; a tagged frame too short to hold the tag plus
/// the encapsulated type reaches nobody (`skb_vlan_untag` frees it).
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
    // 14 + 4 + 1: the tag fits, its encapsulated type does not.
    let mut short = tagged(&plain[..14], 0x8100, 0x0001);
    short.push(0x08);
    crate::tcp_stack::rx_handler(IFACE, &mut short);
    let seen_short = incoming(&tap);
    tap.release();
    iface::set_link_state(IFACE, false);
    match seen.first() {
        Some(r) if r.vlan == Some((0x3064, 0x8100)) && r.data == plain => {}
        Some(_) => return TestResult::Fail("the tap did not see the untagged frame + tag"),
        None => return TestResult::Fail("the tap saw nothing"),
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
