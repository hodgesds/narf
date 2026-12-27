// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The stack's metadata receive entry (`iface::on_rx_frame_meta` /
//! `on_native_rx_meta` / `RxBatch::receive_meta`): the skb fields a Linux
//! driver sets before `napi_gro_receive` reach the protocol handlers.
//!
//! Expected values are Linux's:
//! - `skb_csum_unnecessary` skips `tcp_v4_rcv` / `udp4_csum_init` /
//!   `icmp_rcv` checksums; `ip_rcv_core` sums the IPv4 header regardless.
//! - `__netif_receive_skb_core` → `check_vlan_id`: a hardware tag with a
//!   non-zero VID and no VLAN device is `PACKET_OTHERHOST` (`ip_rcv_core`
//!   drops it); a priority tag (VID 0) is cleared and the frame delivered.
//! - `packet_rcv` sees `skb->vlan_tci` without re-parsing; cBPF
//!   `SKF_AD_QUEUE` reads `skb->queue_mapping` = rx queue + 1
//!   (`skb_record_rx_queue`), `SKF_AD_RXHASH` reads `skb->hash`;
//!   `packet_recvmsg` sets `TP_STATUS_CSUM_VALID` under
//!   `CHECKSUM_UNNECESSARY`.
//! - `xsk_rcv_check`: a socket bound to queue N takes only queue N's frames.

#![allow(dead_code)]

extern crate alloc;

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::SharedRegistryLock;

use crate::iface;
use crate::pkt::{
    set_ipv4_checksum, write_eth_header, write_ipv4_header, ETHERTYPE_IPV4, ETH_HDR_LEN,
    IPV4_HDR_LEN, IP_PROTO_TCP,
};
use crate::pkt_tcp::{ipv4_pseudo_checksum, TcpHeader, FLAG_ACK, FLAG_SYN, TCP_HDR_MIN};
use crate::RxMeta;

const IFACE: &str = "rxmeta0";
const MAC: [u8; 6] = [0x02, 0, 0, 0, 0x5d, 0x01];
const LOCAL_IP: [u8; 4] = [10, 0, 93, 1];
const PEER_IP: [u8; 4] = [10, 0, 93, 2];
const PEER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x5d, 0x02];

static TX: SharedRegistryLock<Vec<Vec<u8>>> = SharedRegistryLock::new(Vec::new());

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

/// A SYN from the peer to `LOCAL_IP:port`, from `sport`.
fn syn(sport: u16, port: u16) -> Vec<u8> {
    let total = ETH_HDR_LEN + IPV4_HDR_LEN + TCP_HDR_MIN;
    let mut frame = alloc::vec![0u8; total];
    write_eth_header(&mut frame, MAC, PEER_MAC, ETHERTYPE_IPV4);
    write_ipv4_header(
        &mut frame[ETH_HDR_LEN..],
        (IPV4_HDR_LEN + TCP_HDR_MIN) as u16,
        IP_PROTO_TCP,
        PEER_IP,
        LOCAL_IP,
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
    hdr.checksum = ipv4_pseudo_checksum(PEER_IP, LOCAL_IP, &frame[off..]);
    frame[off..off + TCP_HDR_MIN].copy_from_slice(&hdr.encode());
    frame
}

/// Whether a SYN-ACK to `sport` went out since the last call.
fn answered(sport: u16) -> bool {
    let off = ETH_HDR_LEN + IPV4_HDR_LEN;
    let sent = core::mem::take(&mut *TX.lock());
    sent.iter().any(|f| {
        f.len() >= off + TCP_HDR_MIN
            && u16::from_be_bytes([f[off + 2], f[off + 3]]) == sport
            && f[off + 13] & (FLAG_SYN | FLAG_ACK) == (FLAG_SYN | FLAG_ACK)
    })
}

fn unnecessary() -> RxMeta {
    let mut m = RxMeta::default();
    m.incr_checksum_unnecessary();
    m
}

/// `__skb_incr_checksum_unnecessary` levels and `skb_csum_unnecessary`.
fn smoke_rx_meta_checksum_levels() -> TestResult {
    let mut m = RxMeta::default();
    if m.csum_unnecessary() {
        return TestResult::Fail("a fresh RxMeta is CHECKSUM_UNNECESSARY");
    }
    // csum_l4 alone (no level set) is the usual driver mapping.
    m.csum_l4 = true;
    if !m.csum_unnecessary() {
        return TestResult::Fail("csum_l4 did not mean CHECKSUM_UNNECESSARY");
    }
    let mut m = RxMeta::default();
    m.incr_checksum_unnecessary();
    if m.csum_level != Some(0) {
        return TestResult::Fail("NONE -> UNNECESSARY is not level 0");
    }
    for _ in 0..5 {
        m.incr_checksum_unnecessary();
    }
    if m.csum_level != Some(crate::SKB_MAX_CSUM_LEVEL) {
        return TestResult::Fail("the level went past SKB_MAX_CSUM_LEVEL");
    }
    let tagged = crate::vlan_reinsert(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 8, 0], 0x2064);
    if tagged
        != [
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0x81, 0, 0x20, 0x64, 8, 0,
        ]
    {
        return TestResult::Fail("vlan_reinsert did not put 81 00 TCI after the MACs");
    }
    TestResult::Pass
}
kernel_test_in!("net/rx-meta", smoke_rx_meta_checksum_levels);

/// `CHECKSUM_UNNECESSARY` skips the TCP checksum but never the IPv4
/// header checksum; without a level, a hardware-verified IP header alone
/// (`csum_l3`) is not `CHECKSUM_UNNECESSARY`.
fn smoke_rx_meta_checksum_unnecessary_skips_tcp_only() -> TestResult {
    use crate::tcp_stack::rx_csum::{IP_HDR_ERRORS, TCP_CSUM_ERRORS};
    use core::sync::atomic::Ordering::Relaxed;
    const PORT: u16 = 24093;
    setup();
    if crate::tcp::core::listen(LOCAL_IP, PORT, 8).is_err() {
        return TestResult::Fail("listen failed");
    }
    let off = ETH_HDR_LEN + IPV4_HDR_LEN;
    let tcp_errs = TCP_CSUM_ERRORS.load(Relaxed);
    let ip_errs = IP_HDR_ERRORS.load(Relaxed);

    // A corrupted TCP checksum under CHECKSUM_UNNECESSARY is accepted.
    let mut bad_tcp = syn(40001, PORT);
    bad_tcp[off + 16] ^= 0x5a;
    iface::on_rx_frame_meta(IFACE, &mut bad_tcp, &unnecessary(), None);
    if !answered(40001) || TCP_CSUM_ERRORS.load(Relaxed) != tcp_errs {
        return TestResult::Fail("CHECKSUM_UNNECESSARY did not skip the TCP checksum");
    }

    // The IPv4 header is summed regardless (`ip_rcv_core`).
    let mut bad_ip = syn(40002, PORT);
    bad_ip[ETH_HDR_LEN + 10] ^= 0x5a;
    iface::on_rx_frame_meta(IFACE, &mut bad_ip, &unnecessary(), None);
    if answered(40002) || IP_HDR_ERRORS.load(Relaxed) != ip_errs + 1 {
        return TestResult::Fail("a bad IPv4 header checksum passed under CHECKSUM_UNNECESSARY");
    }

    // csum_l3 without a level is CHECKSUM_NONE: the TCP checksum is checked.
    let mut l3_only = syn(40003, PORT);
    l3_only[off + 16] ^= 0x5a;
    let meta = RxMeta {
        csum_l3: true,
        ..RxMeta::default()
    };
    iface::on_rx_frame_meta(IFACE, &mut l3_only, &meta, None);
    if answered(40003) || TCP_CSUM_ERRORS.load(Relaxed) != tcp_errs + 1 {
        return TestResult::Fail("csum_l3 alone skipped the TCP checksum");
    }

    // The native entry honours it the same way.
    let mut native = syn(40004, PORT);
    native[off + 16] ^= 0x5a;
    iface::on_native_rx_meta(IFACE, &mut native, &unnecessary(), Some(0));
    if !answered(40004) {
        return TestResult::Fail("the native metadata entry re-verified the TCP checksum");
    }
    let mut batch = iface::rx_batch(IFACE);
    let mut batched = syn(40005, PORT);
    batched[off + 16] ^= 0x5a;
    batch.receive_meta(&mut batched, &unnecessary(), Some(0));
    drop(batch);
    if !answered(40005) {
        return TestResult::Fail("RxBatch::receive_meta re-verified the TCP checksum");
    }
    iface::set_link_state(IFACE, false);
    TestResult::Pass
}
kernel_test_in!(
    "net/rx-meta",
    smoke_rx_meta_checksum_unnecessary_skips_tcp_only
);

/// A hardware-stripped tag: VID != 0 is `PACKET_OTHERHOST` (dropped by
/// `ip_rcv_core`), a priority tag (VID 0, PCP 5) is cleared and the SYN
/// answered.
fn smoke_rx_meta_vlan_tag_other_host_and_priority() -> TestResult {
    const PORT: u16 = 24094;
    setup();
    if crate::tcp::core::listen(LOCAL_IP, PORT, 8).is_err() {
        return TestResult::Fail("listen failed");
    }
    let vid100 = RxMeta {
        vlan_tag: Some(0x0064),
        ..RxMeta::default()
    };
    let mut f = syn(40011, PORT);
    iface::on_rx_frame_meta(IFACE, &mut f, &vid100, None);
    if answered(40011) {
        return TestResult::Fail("a VID 100 frame with no VLAN device reached TCP");
    }
    let prio = RxMeta {
        vlan_tag: Some(0xA000),
        ..RxMeta::default()
    };
    let mut f = syn(40012, PORT);
    iface::on_rx_frame_meta(IFACE, &mut f, &prio, None);
    if !answered(40012) {
        return TestResult::Fail("a priority-tagged (VID 0) frame was not delivered");
    }
    iface::set_link_state(IFACE, false);
    TestResult::Pass
}
kernel_test_in!(
    "net/rx-meta",
    smoke_rx_meta_vlan_tag_other_host_and_priority
);

/// `struct sock_filter` image from `(code, jt, jf, k)`.
fn cbpf(insns: &[(u16, u8, u8, u32)]) -> Option<alloc::sync::Arc<crate::cbpf::Program>> {
    let mut image = Vec::new();
    for &(code, jt, jf, k) in insns {
        image.extend_from_slice(&code.to_ne_bytes());
        image.push(jt);
        image.push(jf);
        image.extend_from_slice(&k.to_ne_bytes());
    }
    crate::cbpf::Program::from_bytes(&image).map(alloc::sync::Arc::new)
}

/// AF_PACKET sees the skb the driver built: the hardware tag in
/// `tp_vlan_tci` with the frame left as received, `TP_STATUS_CSUM_VALID`,
/// `SKF_AD_QUEUE` = queue + 1 and `SKF_AD_RXHASH` = the hash.
fn smoke_rx_meta_packet_tap_sees_skb_fields() -> TestResult {
    use crate::cbpf::{SKF_AD_OFF, SKF_AD_QUEUE, SKF_AD_RXHASH};
    use crate::raw_sock::{PacketSock, ETH_P_ALL, PACKET_OUTGOING, SOCK_RAW};
    setup();
    let Some(ifindex) = iface::ifindex_of(IFACE) else {
        return TestResult::Fail("no ifindex");
    };
    let open = || {
        let s = PacketSock::create(0, SOCK_RAW, 0, 212_992);
        let _ = s.bind(None, ifindex as i32, ETH_P_ALL.to_be());
        s
    };
    let plain = open();
    // `ld [SKF_AD_QUEUE]; ret a`: the snap length is queue_mapping.
    let queue = open();
    let Some(q_prog) = cbpf(&[(0x20, 0, 0, SKF_AD_OFF + SKF_AD_QUEUE), (0x16, 0, 0, 0)]) else {
        return TestResult::Fail("queue filter refused");
    };
    queue.set_filter(Some(q_prog));
    // `ld [SKF_AD_RXHASH]; jeq #0x5eed1234, accept, drop`.
    let hash = open();
    let Some(h_prog) = cbpf(&[
        (0x20, 0, 0, SKF_AD_OFF + SKF_AD_RXHASH),
        (0x15, 0, 1, 0x5eed_1234),
        (0x06, 0, 0, 0xffff),
        (0x06, 0, 0, 0),
    ]) else {
        return TestResult::Fail("hash filter refused");
    };
    hash.set_filter(Some(h_prog));

    // Received records only: the RSTs the stack sends back are tapped too.
    let incoming = |s: &PacketSock| {
        let mut v = Vec::new();
        while let Ok(r) = s.recv(false) {
            if r.pkttype != PACKET_OUTGOING {
                v.push(r);
            }
        }
        v
    };

    let mut frame = syn(40021, 24095);
    let sent = frame.clone();
    let mut meta = unnecessary();
    meta.vlan_tag = Some(0xA000);
    meta.rx_hash = 0x5eed_1234;
    meta.rx_hash_type = crate::RxHashType::L4;
    iface::on_rx_frame_meta(IFACE, &mut frame, &meta, Some(3));
    let p = incoming(&plain);
    let q = incoming(&queue);
    let h = incoming(&hash);
    // A hash the filter does not match is dropped by it.
    let mut other = syn(40022, 24095);
    meta.rx_hash = 7;
    iface::on_rx_frame_meta(IFACE, &mut other, &meta, Some(3));
    let h2 = incoming(&hash);
    let _ = incoming(&plain);
    let _ = incoming(&queue);
    // The bytes-only entry: no queue recorded, no checksum verdict.
    let mut bytes = syn(40023, 24095);
    crate::tcp_stack::rx_handler(IFACE, &mut bytes);
    let q0 = incoming(&queue);
    let p0 = incoming(&plain);
    for s in [&plain, &queue, &hash] {
        s.release();
    }
    iface::set_link_state(IFACE, false);
    match p.first() {
        Some(r) if r.vlan == Some((0xA000, 0x8100)) && r.data == sent && r.csum_valid => {}
        Some(_) => return TestResult::Fail("tap record lost the tag, the bytes or CSUM_VALID"),
        None => return TestResult::Fail("ETH_P_ALL tap received nothing"),
    }
    if q.len() != 1 || q[0].data.len() != 4 {
        return TestResult::Fail("SKF_AD_QUEUE was not rx queue + 1");
    }
    if h.len() != 1 || !h2.is_empty() {
        return TestResult::Fail("SKF_AD_RXHASH did not read the driver's hash");
    }
    if !q0.is_empty() {
        return TestResult::Fail("SKF_AD_QUEUE was not 0 with no queue recorded");
    }
    if p0.len() != 1 || p0[0].csum_valid || p0[0].vlan.is_some() {
        return TestResult::Fail("the bytes-only entry reported CSUM_VALID or a tag");
    }
    TestResult::Pass
}
kernel_test_in!("net/rx-meta", smoke_rx_meta_packet_tap_sees_skb_fields);

/// `xsk_rcv_check`: a socket bound to queue 1 takes only queue 1's frames;
/// a frame without a recorded queue (bytes-only drivers) still matches.
fn smoke_rx_meta_xsk_queue_binding() -> TestResult {
    use crate::bypass::{classifier, FlowKey, UmemSlot, Verdict, XdpSocket};
    setup();
    let umem = match crate::bypass::Umem::register(8192, 2048) {
        Ok(u) => u,
        Err(_) => return TestResult::Skip("Umem::register NoMemory (no DMA in test env)"),
    };
    let mut parts = XdpSocket::create(umem);
    for i in 0..4 {
        let _ = parts.fill_prod.try_send(
            UmemSlot {
                frame_idx: i,
                len: 0,
            }
            .pack(),
        );
    }
    if parts
        .socket
        .bind(alloc::string::String::from(IFACE), 1)
        .is_err()
    {
        return TestResult::Fail("bind to queue 1 failed");
    }
    if classifier::register_flow(FlowKey::default(), parts.socket.clone()).is_err() {
        return TestResult::Fail("register_flow failed");
    }
    let frame = syn(40031, 24096);
    let other_queue = classifier::classify_after_xdp_on(0, IFACE, &frame, Some(0));
    let own_queue = classifier::classify_after_xdp_on(0, IFACE, &frame, Some(1));
    let unrecorded = classifier::classify_after_xdp_on(0, IFACE, &frame, None);
    crate::bypass::__reset_for_test();
    iface::set_link_state(IFACE, false);
    if other_queue != Verdict::PassThrough {
        return TestResult::Fail("a queue-1 socket took a queue-0 frame");
    }
    if own_queue != Verdict::Consumed || unrecorded != Verdict::Consumed {
        return TestResult::Fail("a queue-1 socket missed its own (or an unrecorded) frame");
    }
    TestResult::Pass
}
kernel_test_in!("net/rx-meta", smoke_rx_meta_xsk_queue_binding);

/// An XSK map entry takes frames of the device its socket is bound to: one of
/// that name in another namespace is another device.
fn smoke_rx_meta_xsk_map_device_binding() -> TestResult {
    use crate::bypass::{xsk, UmemSlot, XdpSocket};
    const OTHER_NS: u64 = 0x5d23;
    setup();
    let umem = match crate::bypass::Umem::register(8192, 2048) {
        Ok(u) => u,
        Err(_) => return TestResult::Skip("Umem::register NoMemory (no DMA in test env)"),
    };
    let mut parts = XdpSocket::create(umem);
    let _ = parts.fill_prod.try_send(
        UmemSlot {
            frame_idx: 0,
            len: 0,
        }
        .pack(),
    );
    let bound = parts
        .socket
        .bind(alloc::string::String::from(IFACE), 0)
        .is_ok();
    let id = xsk::xsk_map_id(&parts.socket);
    let namesake = xsk::xsk_generic_rcv(id, OTHER_NS, IFACE, 0, &[0x5a; 64]);
    let own = xsk::xsk_generic_rcv(id, 0, IFACE, 0, &[0x5a; 64]);
    parts.socket.close();
    crate::bypass::__reset_for_test();
    iface::set_link_state(IFACE, false);
    if !bound {
        return TestResult::Fail("bind failed");
    }
    if namesake != Err(-22) {
        return TestResult::Fail("a frame of a device in another namespace was not -EINVAL");
    }
    if own != Ok(()) {
        return TestResult::Fail("a frame of the socket's own device was refused");
    }
    TestResult::Pass
}
kernel_test_in!("net/rx-meta", smoke_rx_meta_xsk_map_device_binding);

/// `Interface::rx_queue_ring`: a device that publishes RX queue 1 on its
/// own ring hands that consumer out through the registry; queues without
/// one, and devices that publish every queue on `rx_ring` (the default),
/// answer `None`.
fn smoke_rx_meta_per_queue_ring_contract() -> TestResult {
    use crate::{Consumer, Frame, Producer, RX_RING_N, TX_RING_N};
    struct TwoQueues {
        rx: SharedRegistryLock<Option<Consumer<Frame, RX_RING_N>>>,
        tx: SharedRegistryLock<Option<Producer<Frame, TX_RING_N>>>,
        q1: SharedRegistryLock<Option<Consumer<Frame, RX_RING_N>>>,
    }
    impl crate::Interface for TwoQueues {
        fn name(&self) -> &str {
            "rxq.smoke-2q"
        }
        fn mac(&self) -> [u8; 6] {
            [0x02, 0, 0, 0, 0x5d, 0x22]
        }
        fn mtu(&self) -> u32 {
            1500
        }
        fn link_up(&self) -> bool {
            true
        }
        fn rx_ring(&self) -> &SharedRegistryLock<Option<Consumer<Frame, RX_RING_N>>> {
            &self.rx
        }
        fn tx_ring(&self) -> &SharedRegistryLock<Option<Producer<Frame, TX_RING_N>>> {
            &self.tx
        }
        fn num_rx_queues(&self) -> u16 {
            2
        }
        fn rx_queue_ring(
            &self,
            q: u16,
        ) -> Option<&SharedRegistryLock<Option<Consumer<Frame, RX_RING_N>>>> {
            (q == 1).then_some(&self.q1)
        }
    }
    let authority = crate::bootstrap_authority();
    if crate::registry()
        .with_interface("rxq.smoke-2q", |_| ())
        .is_none()
    {
        let (_p0, c0) = narf_ipc::channel::<Frame, RX_RING_N>();
        let (t, _tc) = narf_ipc::channel::<Frame, TX_RING_N>();
        let (_p1, c1) = narf_ipc::channel::<Frame, RX_RING_N>();
        let dev = TwoQueues {
            rx: SharedRegistryLock::new(Some(c0)),
            tx: SharedRegistryLock::new(Some(t)),
            q1: SharedRegistryLock::new(Some(c1)),
        };
        if crate::registry().register(&authority, dev).is_err() {
            return TestResult::Fail("registration failed");
        }
    }
    let took = crate::registry().with_interface("rxq.smoke-2q", |i| {
        (
            i.rx_queue_ring(0).is_some(),
            i.rx_queue_ring(1)
                .is_some_and(|r| r.lock().take().is_some()),
            i.rx_ring().lock().is_some(),
        )
    });
    if took != Some((false, true, true)) {
        return TestResult::Fail("queue 1's ring was not handed out alone");
    }
    if crate::registry()
        .with_interface("rxq.smoke-1q", |_| ())
        .is_none()
    {
        let (t, _tc) = narf_ipc::channel::<Frame, TX_RING_N>();
        let (_p, c) = narf_ipc::channel::<Frame, RX_RING_N>();
        let nic = crate::virtio_net::VirtioNet::new(
            alloc::string::String::from("rxq.smoke-1q"),
            [0x02, 0, 0, 0, 0x5d, 0x23],
            1500,
            true,
            t,
            c,
        );
        if crate::registry().register(&authority, nic).is_err() {
            return TestResult::Fail("single-queue registration failed");
        }
    }
    if crate::registry().with_interface("rxq.smoke-1q", |i| i.rx_queue_ring(0).is_none())
        != Some(true)
    {
        return TestResult::Fail("the default publishes a per-queue ring");
    }
    TestResult::Pass
}
kernel_test_in!("net/rx-meta", smoke_rx_meta_per_queue_ring_contract);

// ── Native XDP devices: ndo_bpf / ndo_xdp_xmit ──────────────────────

/// A test stand-in for `narf_bpf::prog::BpfAttach` (net cannot name it).
struct TestAttach;
impl narf_capabilities::CapType for TestAttach {
    const KIND: narf_capabilities::CapKind = narf_capabilities::CapKind::BpfAttach;
}

/// A program that passes everything, single- or multi-buffer.
struct PassProg(bool);
impl crate::bypass::classifier::XdpProgram for PassProg {
    fn name(&self) -> &str {
        "pass"
    }
    fn run(&self, _iface: &str, frame: &mut [u8]) -> (crate::bypass::classifier::XdpAction, usize) {
        (crate::bypass::classifier::XdpAction::Pass, frame.len())
    }
    fn xdp_has_frags(&self) -> bool {
        self.0
    }
}

/// A native-XDP driver that records `ndo_bpf` (as the program's
/// `xdp_has_frags`, `None` for a detach) and `ndo_xdp_xmit` calls.
struct RecDev {
    setups: SharedRegistryLock<Vec<Option<bool>>>,
    xmits: SharedRegistryLock<Vec<(Vec<u8>, u32)>>,
    refuse: core::sync::atomic::AtomicI32,
    xmit: bool,
    features: u64,
}

impl crate::bypass::classifier::XdpDevice for RecDev {
    fn xdp_setup(&self, prog: Option<crate::bypass::classifier::XdpProgInfo>) -> Result<(), i32> {
        self.setups.lock().push(prog.map(|p| p.has_frags));
        match self.refuse.load(core::sync::atomic::Ordering::Relaxed) {
            0 => Ok(()),
            e => Err(e),
        }
    }
    fn xdp_xmit(
        &self,
        frames: &[crate::bypass::classifier::XdpFrame<'_>],
        flags: u32,
    ) -> Result<u32, i32> {
        if !self.xmit {
            return Err(95);
        }
        let mut g = self.xmits.lock();
        for f in frames {
            g.push((f.to_vec(), flags));
        }
        Ok(frames.len() as u32)
    }
    fn xdp_features(&self) -> u64 {
        self.features
    }
}

fn rec_dev(xmit: bool) -> alloc::sync::Arc<RecDev> {
    use crate::bypass::classifier::{NETDEV_XDP_ACT_BASIC, NETDEV_XDP_ACT_NDO_XMIT};
    alloc::sync::Arc::new(RecDev {
        setups: SharedRegistryLock::new(Vec::new()),
        xmits: SharedRegistryLock::new(Vec::new()),
        refuse: core::sync::atomic::AtomicI32::new(0),
        xmit,
        features: if xmit {
            NETDEV_XDP_ACT_BASIC | NETDEV_XDP_ACT_NDO_XMIT
        } else {
            NETDEV_XDP_ACT_BASIC
        },
    })
}

/// `dev_xdp_install` → `ndo_bpf(XDP_SETUP_PROG)`: the driver sees each
/// attach (with `xdp_has_frags`) before it takes effect and each detach; a
/// refusal returns its errno and leaves the old state; a replacement driver
/// is handed the native program; `unregister_netdevice` →
/// `dev_xdp_uninstall` takes it off and leaves no program on the interface.
fn smoke_rx_meta_xdp_setup_notifies_driver() -> TestResult {
    use crate::bypass::classifier::{
        dev_xdp_prog, install_xdp, register_xdp_device, remove_xdp, unregister_xdp_device,
        xdp_attached, ClassifyError, XdpMode,
    };
    use alloc::boxed::Box;
    use narf_capabilities::{Cap, Grant};
    setup();
    let cap = Cap::<TestAttach, Grant>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let _ = remove_xdp(&cap, IFACE);
    let dev = rec_dev(true);
    if register_xdp_device(IFACE, dev.clone()).is_err() || !dev.setups.lock().is_empty() {
        return TestResult::Fail("registering with no program called ndo_bpf");
    }
    let single = Some(false);
    let frags = Some(true);
    let mut r = TestResult::Pass;
    if install_xdp(
        &cap,
        alloc::string::String::from(IFACE),
        Box::new(PassProg(false)),
    )
    .is_err()
        || *dev.setups.lock() != [single]
        || !xdp_attached(IFACE)
    {
        r = TestResult::Fail("attach did not reach ndo_bpf as a single-buffer program");
    }
    // A refused replacement keeps the old program and returns the errno.
    dev.refuse.store(95, core::sync::atomic::Ordering::Relaxed);
    let refused = install_xdp(
        &cap,
        alloc::string::String::from(IFACE),
        Box::new(PassProg(true)),
    );
    if r == TestResult::Pass
        && (refused != Err(ClassifyError::Device(95))
            || dev_xdp_prog(IFACE, XdpMode::Drv).map(|p| p.xdp_has_frags()) != single)
    {
        r = TestResult::Fail("a refused program replaced the old one");
    }
    dev.refuse.store(0, core::sync::atomic::Ordering::Relaxed);
    let _ = install_xdp(
        &cap,
        alloc::string::String::from(IFACE),
        Box::new(PassProg(true)),
    );
    if r == TestResult::Pass && dev.setups.lock()[1..] != [frags, frags] {
        r = TestResult::Fail("xdp_has_frags did not reach ndo_bpf");
    }
    // A replacement driver is handed the native program; detach sends NULL.
    let again = rec_dev(true);
    let _ = register_xdp_device(IFACE, again.clone());
    if r == TestResult::Pass && *again.setups.lock() != [frags] {
        r = TestResult::Fail("a replacement driver was not handed the native program");
    }
    if r == TestResult::Pass
        && (remove_xdp(&cap, IFACE) != Ok(true) || again.setups.lock()[1..] != [None])
    {
        r = TestResult::Fail("detach did not reach ndo_bpf with NULL");
    }
    // dev_xdp_uninstall: the driver sees NULL and the interface keeps
    // nothing.
    let _ = install_xdp(
        &cap,
        alloc::string::String::from(IFACE),
        Box::new(PassProg(false)),
    );
    unregister_xdp_device(IFACE);
    if r == TestResult::Pass && again.setups.lock()[2..] != [single, None] {
        r = TestResult::Fail("unregister did not detach the program from the driver");
    }
    if r == TestResult::Pass && xdp_attached(IFACE) {
        r = TestResult::Fail("dev_xdp_uninstall left a program on the interface");
    }
    if r == TestResult::Pass && remove_xdp(&cap, IFACE) != Ok(false) {
        r = TestResult::Fail("a detach after dev_xdp_uninstall removed something");
    }
    if r == TestResult::Pass && again.setups.lock().len() != 4 {
        r = TestResult::Fail("an unregistered driver was still notified");
    }
    iface::set_link_state(IFACE, false);
    r
}
kernel_test_in!("net/rx-meta", smoke_rx_meta_xdp_setup_notifies_driver);

/// `xdp_do_redirect` (`bpf_redirect`) into a device: `__xdp_enqueue` needs
/// `NETDEV_XDP_ACT_NDO_XMIT` in the target's `xdp_features` (`-EOPNOTSUPP`
/// otherwise — a device without a native XDP driver has none, so its send
/// hook is never used), `_NDO_XMIT_SG` for a multi-buffer frame, then
/// `xdp_ok_fwd_dev` (`-ENETDOWN` while down, `-EMSGSIZE` past MTU +
/// `ETH_HLEN` + `VLAN_HLEN`); an unknown ifindex is `-EINVAL`
/// (`__xdp_do_redirect_frame`); `xdp_do_flush` calls `ndo_xdp_xmit` with
/// `XDP_XMIT_FLUSH`.
fn smoke_rx_meta_xdp_redirect_uses_ndo_xdp_xmit() -> TestResult {
    use crate::bypass::classifier::{
        register_xdp_device, unregister_xdp_device, xdp_redirect, xdp_redirect_frame, XdpFrame,
        XDP_XMIT_FLUSH,
    };
    setup();
    let Some(ifindex) = iface::ifindex_of(IFACE) else {
        return TestResult::Fail("no ifindex");
    };
    let mtu = iface::lookup(IFACE).map_or(1500, |e| e.mtu) as usize;
    let dev = rec_dev(true);
    let _ = register_xdp_device(IFACE, dev.clone());
    let frame = syn(40041, 24097);
    let ok = xdp_redirect(ifindex, &frame);
    let fits = xdp_redirect(ifindex, &alloc::vec![0u8; mtu + 18]);
    let too_long = xdp_redirect(ifindex, &alloc::vec![0u8; mtu + 19]);
    let tail = [0u8; 8];
    let mut sg = XdpFrame::linear(&frame);
    sg.frags[0] = &tail;
    sg.nr_frags = 1;
    let no_sg = xdp_redirect_frame(ifindex, &sg);
    iface::set_link_state(IFACE, false);
    let down = xdp_redirect(ifindex, &frame);
    iface::set_link_state(IFACE, true);
    let sent_to_hook = TX.lock().contains(&frame);
    unregister_xdp_device(IFACE);
    let no_xmit = rec_dev(false);
    let _ = register_xdp_device(IFACE, no_xmit);
    let unsupported = xdp_redirect(ifindex, &frame);
    unregister_xdp_device(IFACE);
    TX.lock().clear();
    let no_driver = xdp_redirect(ifindex, &frame);
    let via_send = TX.lock().contains(&frame);
    let unknown = xdp_redirect(0x7fff_fff0, &frame);
    iface::set_link_state(IFACE, false);
    let xmits = dev.xmits.lock();
    if ok.is_err() || xmits.first() != Some(&(frame.clone(), XDP_XMIT_FLUSH)) {
        return TestResult::Fail("redirect did not reach ndo_xdp_xmit with XDP_XMIT_FLUSH");
    }
    if fits.is_err() || too_long != Err(-90) || xmits.len() != 2 {
        return TestResult::Fail("xdp_ok_fwd_dev's MTU + ETH_HLEN + VLAN_HLEN bound wrong");
    }
    if no_sg != Err(-95) {
        return TestResult::Fail("a multi-buffer frame went to a device without NDO_XMIT_SG");
    }
    if down != Err(-100) {
        return TestResult::Fail("redirect into a down device was not -ENETDOWN");
    }
    if sent_to_hook {
        return TestResult::Fail("a native redirect went out the send hook");
    }
    if unsupported != Err(-95) {
        return TestResult::Fail("redirect into a device without NDO_XMIT was not -EOPNOTSUPP");
    }
    if no_driver != Err(-95) || via_send {
        return TestResult::Fail("redirect into a device without ndo_xdp_xmit was not -EOPNOTSUPP");
    }
    if unknown != Err(-22) {
        return TestResult::Fail("redirect to an unknown ifindex was not -EINVAL");
    }
    TestResult::Pass
}
kernel_test_in!("net/rx-meta", smoke_rx_meta_xdp_redirect_uses_ndo_xdp_xmit);

/// `eth_type_trans`: a unicast destination other than the device's address
/// is `PACKET_OTHERHOST`, which `ip_rcv_core` drops (counting
/// `rx_otherhost_dropped`) after the `ptype_all` taps saw it; the device's
/// own address is delivered.
fn smoke_rx_meta_otherhost_mac_dropped_at_l3() -> TestResult {
    const PORT: u16 = 24160;
    setup();
    if crate::tcp::core::listen(LOCAL_IP, PORT, 8).is_err() {
        return TestResult::Fail("listen failed");
    }
    let otherhost = || {
        iface::snapshot_counters()
            .into_iter()
            .find(|c| c.name == IFACE)
            .map_or(0, |c| c.rx_otherhost_dropped)
    };
    let ifindex = iface::ifindex_of(IFACE).unwrap_or(0) as i32;
    let tap = crate::raw_sock::PacketSock::create(
        0,
        crate::raw_sock::SOCK_RAW,
        crate::raw_sock::ETH_P_ALL.to_be(),
        1 << 20,
    );
    let _ = tap.bind(None, ifindex, crate::raw_sock::ETH_P_ALL.to_be());
    let before = otherhost();
    let mut other = syn(41040, PORT);
    other[..6].copy_from_slice(&[0x02, 0, 0, 0, 0x5d, 0x77]);
    iface::on_rx_frame_meta(IFACE, &mut other, &RxMeta::default(), None);
    let dropped = !answered(41040) && otherhost() == before + 1;
    let tapped = tap
        .recv(false)
        .is_ok_and(|r| r.pkttype == crate::raw_sock::PACKET_OTHERHOST);
    let mut own = syn(41041, PORT);
    iface::on_rx_frame_meta(IFACE, &mut own, &RxMeta::default(), None);
    let own_ok = answered(41041);
    tap.release();
    iface::set_link_state(IFACE, false);
    if !dropped {
        return TestResult::Fail("a frame to another host's MAC reached TCP or was not counted");
    }
    if !tapped {
        return TestResult::Fail("the tap did not see the PACKET_OTHERHOST frame");
    }
    if !own_ok {
        return TestResult::Fail("a frame to this host's MAC was not delivered");
    }
    TestResult::Pass
}
kernel_test_in!("net/rx-meta", smoke_rx_meta_otherhost_mac_dropped_at_l3);
