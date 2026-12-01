//! Fixture tests for wave 2 lane rx: the skb metadata on the stack's
//! receive entry, per-queue RX publication and the XDP `ndo_bpf` /
//! `ndo_xdp_xmit` hooks. Expected values come from the Linux 7.4-rc5
//! sources named next to each check.

#![cfg(target_arch = "x86_64")]

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_net::{RxHashType, RxMeta};

use crate::hw::{netif_f, AqHw, AqNicCfg, RegIo};
use crate::hw_atl::b0::ring as b0ring;
use crate::pci::HW_ATL_B0_CAPS_AQC107;
use crate::ring::{AqRing, AqRingBuff, AqRxFrame, AtlRingType};

// ── fixtures ────────────────────────────────────────────────────────

/// A register file that reads 0 and drops writes.
struct NullRegs;

impl RegIo for NullRegs {
    fn read32(&self, _off: u64) -> u32 {
        0
    }
    fn write32(&self, _off: u64, _value: u32) {}
}

fn b0_hw() -> AqHw {
    let regs: Arc<dyn RegIo + Send + Sync> = Arc::new(NullRegs);
    AqHw::new(regs, &HW_ATL_B0_CAPS_AQC107)
}

fn rx_ring(rxds: u32) -> Option<AqRing> {
    let mut cfg = AqNicCfg::new(&HW_ATL_B0_CAPS_AQC107);
    cfg.rxds = rxds;
    let mut r = AqRing::rx_alloc(0, &cfg, false).ok()?;
    r.init(AtlRingType::Rx);
    r.rx_fill().ok()?;
    Some(r)
}

/// Slot `i`'s B0 writeback: type, RSS hash, status | pkt_len << 16,
/// next_desc_ptr | vlan << 16.
fn wb(r: &AqRing, i: u32, type_: u32, hash: u32, status: u32, pkt_len: u32, vlan: u16) {
    r.write_desc_dword(i, 0, type_);
    r.write_desc_dword(i, 1, hash);
    r.write_desc_dword(i, 3, u32::from(vlan) << 16);
    r.write_desc_dword(i, 2, status | (pkt_len << 16));
}

/// An Ethernet + IPv4 frame of `len` bytes to `dst`.
fn eth_ipv4(dst: [u8; 6], len: usize) -> Vec<u8> {
    let mut f = alloc::vec![0u8; len];
    f[0..6].copy_from_slice(&dst);
    f[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0x77, 0x02]);
    f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    f[14] = 0x45;
    f[16..18].copy_from_slice(&((len - 14) as u16).to_be_bytes());
    f[22] = 64;
    f[23] = 17;
    f[26..30].copy_from_slice(&[192, 0, 2, 2]);
    f[30..34].copy_from_slice(&[192, 0, 2, 1]);
    f
}

fn write_window(r: &AqRing, i: u32, bytes: &[u8]) {
    if let Some(p) = r.rxdata[i as usize].page.as_ref() {
        p.write(r.rxdata[i as usize].pg_off, bytes);
    }
}

// ── aq_rx_checksum / skb_set_hash ───────────────────────────────────

/// `aq_rx_checksum`: IP + L4 verified is `CHECKSUM_UNNECESSARY` level 1
/// (two `__skb_incr_checksum_unnecessary` calls), either alone level 0 —
/// an IP-header-only verdict counts, Linux's quirk — and a checksum error
/// is `CHECKSUM_NONE` plus one RX error; without `NETIF_F_RXCSUM` the
/// skb keeps `CHECKSUM_NONE` and nothing is counted.
fn smoke_aqc_w2_rx_checksum_verdict() -> TestResult {
    let Some(mut ring) = rx_ring(8) else {
        return TestResult::Fail("RX ring alloc failed");
    };
    let buff = |ip: bool, tcp: bool, udp: bool, err: bool| AqRingBuff {
        is_ip_cso: ip,
        is_tcp_cso: tcp,
        is_udp_cso: udp,
        is_cso_err: err,
        ..AqRingBuff::default()
    };
    let verdict = |ring: &mut AqRing, features: u64, b: AqRingBuff| {
        let mut m = RxMeta::default();
        ring.aq_rx_checksum(features, &b, &mut m);
        m
    };
    let on = netif_f::RXCSUM;
    let both = verdict(&mut ring, on, buff(true, true, false, false));
    if both.csum_level != Some(1) || !both.csum_l3 || !both.csum_l4 {
        return TestResult::Fail("IP + TCP verified is not CHECKSUM_UNNECESSARY level 1");
    }
    let ip = verdict(&mut ring, on, buff(true, false, false, false));
    if ip.csum_level != Some(0) || !ip.csum_unnecessary() || ip.csum_l4 {
        return TestResult::Fail("IP-only verified is not CHECKSUM_UNNECESSARY level 0");
    }
    let udp = verdict(&mut ring, on, buff(false, false, true, false));
    if udp.csum_level != Some(0) || udp.csum_l3 || !udp.csum_l4 {
        return TestResult::Fail("UDP-only verified is not CHECKSUM_UNNECESSARY level 0");
    }
    let none = verdict(&mut ring, on, buff(false, false, false, false));
    if none.csum_unnecessary() {
        return TestResult::Fail("nothing verified is not CHECKSUM_NONE");
    }
    let errors = ring.stats.rx.errors;
    let err = verdict(&mut ring, on, buff(true, true, false, true));
    if err.csum_unnecessary() || err.csum_l3 || ring.stats.rx.errors != errors + 1 {
        return TestResult::Fail("a checksum error is not CHECKSUM_NONE + one RX error");
    }
    let off = verdict(&mut ring, 0, buff(true, true, false, true));
    if off != RxMeta::default() || ring.stats.rx.errors != errors + 1 {
        return TestResult::Fail("RXCSUM off still set a verdict or counted an error");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_w2_rx_checksum_verdict);

/// `__aq_ring_rx_clean`: `skb_set_hash(skb, rss_hash, is_hash_l4 ?
/// PKT_HASH_TYPE_L4 : PKT_HASH_TYPE_NONE)` (B0 RSS types 4 / 5 are L4),
/// `__vlan_hwaccel_put_tag` for a stripped tag, `aq_rx_checksum` levels.
fn smoke_aqc_w2_rx_clean_skb_fields() -> TestResult {
    let mut hw = b0_hw();
    hw.cfg.is_rss = true;
    hw.cfg.is_vlan_rx_strip = true;
    let Some(mut ring) = rx_ring(8) else {
        return TestResult::Fail("RX ring alloc failed");
    };
    let csum_en = 0x3 << 19;
    // Slot 0: TCPv4, RSS type 4, DD | EOP | L4-valid (rx_stat bit 3).
    wb(&ring, 0, csum_en | 0x4, 0x1111_2222, 0x23, 100, 0);
    // Slot 1: VLAN-stripped (pkt_type VLAN bit), RSS type 1 (IPv4 only),
    // no L4 verdict.
    wb(
        &ring,
        1,
        csum_en | (1 << 9) | 0x1,
        0x3333_4444,
        0x03,
        100,
        0x2064,
    );
    // Slot 2: IP checksum error (rx_stat bit 1).
    wb(&ring, 2, csum_en | 0x4, 0x5555_6666, 0x0B, 100, 0);
    for i in 3..8 {
        ring.write_desc_dword(i, 2, 0);
    }
    for i in 0..3 {
        write_window(&ring, i, &eth_ipv4([0x02, 0, 0, 0, 0x77, 0x01], 100));
    }
    if b0ring::hw_atl_b0_hw_ring_rx_receive(&mut hw, &mut ring).is_err() || ring.hw_head != 3 {
        return TestResult::Fail("rx_receive did not take three writebacks");
    }
    let mut out = Vec::new();
    let mut wd = 0;
    if ring
        .rx_clean(netif_f::RXCSUM, &mut wd, 64, false, 5, &mut out)
        .is_err()
        || out.len() != 3
    {
        return TestResult::Fail("rx_clean did not deliver three frames");
    }
    let m = out[0].meta;
    if m.rx_hash != 0x1111_2222 || m.rx_hash_type != RxHashType::L4 || m.csum_level != Some(1) {
        return TestResult::Fail("TCPv4 frame: hash / L4 type / level 1 wrong");
    }
    let m = out[1].meta;
    if m.rx_hash != 0x3333_4444
        || m.rx_hash_type != RxHashType::None
        || m.vlan_tag != Some(0x2064)
        || m.csum_level != Some(0)
    {
        return TestResult::Fail("VLAN frame: hash / NONE type / tag / level 0 wrong");
    }
    let m = out[2].meta;
    if m.csum_unnecessary() || m.rx_hash_type != RxHashType::L4 {
        return TestResult::Fail("checksum-error frame is not CHECKSUM_NONE");
    }
    if out.iter().any(|f| f.queue != 5) {
        return TestResult::Fail("skb_record_rx_queue lost RING2QMAP");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_w2_rx_clean_skb_fields);

// ── napi_gro_receive with the skb fields ────────────────────────────

fn refuse_send(_: &[u8], _: narf_net::TxMeta) -> Result<(), ()> {
    Err(())
}

/// An AQC113 `AqNic` (no PCI function, no tasks) published as a stand-in
/// interface from `template`, up.
fn published_nic(template: &str) -> (Arc<crate::nic::AqNic>, alloc::string::String) {
    let regs: Arc<dyn RegIo + Send + Sync> = Arc::new(NullRegs);
    let board = crate::pci::aq_pci_probe_get_hw_by_id(0x1D6A, 0x04C0, 0).expect("AQC113 board");
    let nic = Arc::new(crate::nic::AqNic::new(
        board,
        AqHw::new(regs, board.caps),
        None,
        1,
    ));
    nic.disable_timer_tasks();
    let name = narf_net::iface::register(template, [0x02, 0, 0, 0, 0x77, 0x01], refuse_send);
    nic.ndev.ifname.set(name.clone());
    narf_net::iface::set_link_state(&name, true);
    (nic, name)
}

/// A linear frame on a fresh page with `meta`, on `queue`.
fn frame_with(bytes: &[u8], meta: RxMeta, queue: u16) -> Option<AqRxFrame> {
    let page = crate::ring::AqPage::alloc(0)?;
    page.write(0, bytes);
    Some(AqRxFrame {
        head: crate::ring::AqRxFrag {
            page,
            off: 0,
            len: bytes.len() as u32,
        },
        frags: Vec::new(),
        meta,
        queue,
        ring_idx: u32::from(queue),
        xdp: false,
        xdp_prog: false,
        cso_err: false,
    })
}

fn cbpf(insns: &[(u16, u8, u8, u32)]) -> Option<Arc<narf_net::cbpf::Program>> {
    let mut image = Vec::new();
    for &(code, jt, jf, k) in insns {
        image.extend_from_slice(&code.to_ne_bytes());
        image.push(jt);
        image.push(jf);
        image.extend_from_slice(&k.to_ne_bytes());
    }
    narf_net::cbpf::Program::from_bytes(&image).map(Arc::new)
}

/// `aq_ndev_rx` → `napi_gro_receive`: the stack sees the frame without
/// the stripped tag put back (the tag is `skb->vlan_tci`), the
/// `CHECKSUM_UNNECESSARY` verdict (`TP_STATUS_CSUM_VALID`) and the
/// recorded queue (`SKF_AD_QUEUE` = queue + 1).
fn smoke_aqc_w2_rx_delivery_carries_skb_fields() -> TestResult {
    use narf_net::cbpf::{SKF_AD_OFF, SKF_AD_QUEUE};
    use narf_net::raw_sock::{PacketSock, ETH_P_ALL, PACKET_OUTGOING, SOCK_RAW};
    narf_net::iface::install_rx_meta_handler(narf_net::tcp_stack::rx_handler_meta);
    let (nic, name) = published_nic("aqw2rx%d");
    let Some(ifindex) = narf_net::iface::ifindex_of(&name) else {
        return TestResult::Fail("no ifindex");
    };
    let open = || {
        let s = PacketSock::create(0, SOCK_RAW, 0, 212_992);
        let _ = s.bind(None, ifindex as i32, ETH_P_ALL.to_be());
        s
    };
    let plain = open();
    let queue = open();
    let Some(q_prog) = cbpf(&[(0x20, 0, 0, SKF_AD_OFF + SKF_AD_QUEUE), (0x16, 0, 0, 0)]) else {
        return TestResult::Fail("queue filter refused");
    };
    queue.set_filter(Some(q_prog));
    let bytes = eth_ipv4([0x02, 0, 0, 0, 0x77, 0x01], 100);
    let mut meta = RxMeta {
        vlan_tag: Some(0x2064),
        rx_hash: 0xABCD_0123,
        rx_hash_type: RxHashType::L4,
        ..RxMeta::default()
    };
    meta.incr_checksum_unnecessary();
    meta.incr_checksum_unnecessary();
    let Some(f) = frame_with(&bytes, meta, 6) else {
        return TestResult::Fail("page alloc failed");
    };
    crate::netdev::aq_ndev_rx(&nic, alloc::vec![f]);
    let take = |s: &PacketSock| {
        let mut v = Vec::new();
        while let Ok(r) = s.recv(false) {
            if r.pkttype != PACKET_OUTGOING {
                v.push(r);
            }
        }
        v
    };
    let p = take(&plain);
    let q = take(&queue);
    plain.release();
    queue.release();
    narf_net::iface::set_link_state(&name, false);
    let _ = narf_net::iface::unregister(&name);
    match p.first() {
        Some(r) if r.data == bytes && r.vlan == Some((0x2064, 0x8100)) && r.csum_valid => {}
        Some(r) if r.data.len() == bytes.len() + 4 => {
            return TestResult::Fail("the stripped tag was re-inserted into the frame")
        }
        Some(_) => return TestResult::Fail("the tap lost the tag or CSUM_VALID"),
        None => return TestResult::Fail("the stack received nothing"),
    }
    if q.len() != 1 || q[0].data.len() != 7 {
        return TestResult::Fail("skb_record_rx_queue(6) did not reach SKF_AD_QUEUE as 7");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_w2_rx_delivery_carries_skb_fields
);

// ── per-queue RX publication ────────────────────────────────────────

/// Each RX queue publishes on its own ring once a consumer takes it (one
/// NAPI context per vector, `skb_record_rx_queue`); the other queues stay
/// on the aggregate ring with `Frame::queue` naming them; no ring exists
/// past `real_num_rx_queues`.
fn smoke_aqc_w2_rx_per_queue_rings() -> TestResult {
    use narf_net::Interface;
    let (nic, name) = published_nic("aqw2rq%d");
    nic.lock().ndev.real_num_rx_queues = 4;
    let netif = crate::netdev::AqNetIf { nic: nic.clone() };
    let Some(mut q1) = netif.rx_queue_ring(1).and_then(|r| r.lock().take()) else {
        return TestResult::Fail("queue 1's ring was not handed out");
    };
    if netif.rx_queue_ring(4).is_some() {
        return TestResult::Fail("a ring exists past real_num_rx_queues");
    }
    let Some(mut all) = netif.rx_ring().lock().take() else {
        return TestResult::Fail("the aggregate ring was already taken");
    };
    let bytes = eth_ipv4([0x02, 0, 0, 0, 0x77, 0x01], 80);
    let meta = RxMeta {
        rx_hash: 0x0102_0304,
        rx_hash_type: RxHashType::L4,
        ..RxMeta::default()
    };
    let mut frames = Vec::new();
    for q in [1u16, 2, 1] {
        match frame_with(&bytes, meta, q) {
            Some(f) => frames.push(f),
            None => return TestResult::Fail("page alloc failed"),
        }
    }
    crate::netdev::aq_ndev_rx(&nic, frames);
    let drain = |c: &mut narf_ipc::Consumer<narf_net::Frame, { narf_net::RX_RING_N }>| {
        let mut v = Vec::new();
        while let Ok(Some(f)) = c.try_recv() {
            v.push(f);
        }
        v
    };
    let on_q1 = drain(&mut q1);
    let on_all = drain(&mut all);
    narf_net::iface::set_link_state(&name, false);
    crate::publish::clear_rx_mirror_attached(nic.ifname());
    let _ = narf_net::iface::unregister(&name);
    if on_q1.len() != 2
        || on_q1
            .iter()
            .any(|f| f.queue() != 1 || f.payload() != &bytes[..] || f.rx_meta() != meta)
    {
        return TestResult::Fail("queue 1's ring did not carry exactly its two frames");
    }
    if on_all.len() != 1 || on_all[0].queue() != 2 {
        return TestResult::Fail("the aggregate ring did not carry queue 2 alone");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_w2_rx_per_queue_rings);

// ── XDP: ndo_bpf (aq_xdp_setup) and ndo_xdp_xmit (aq_xdp_xmit) ──────

/// A stand-in for `narf_bpf::prog::BpfAttach` (the attach authority).
struct TestAttach;
impl narf_capabilities::CapType for TestAttach {
    const KIND: narf_capabilities::CapKind = narf_capabilities::CapKind::BpfAttach;
}

/// A program that passes everything; `.0` is `xdp_has_frags`.
struct PassProg(bool);
impl narf_net::bypass::classifier::XdpProgram for PassProg {
    fn name(&self) -> &str {
        "w2-rx-pass"
    }
    fn run(
        &self,
        _iface: &str,
        frame: &mut [u8],
    ) -> (narf_net::bypass::classifier::XdpAction, usize) {
        (narf_net::bypass::classifier::XdpAction::Pass, frame.len())
    }
    fn xdp_has_frags(&self) -> bool {
        self.0
    }
}

fn attach(
    cap: &narf_capabilities::Cap<TestAttach, narf_capabilities::Grant>,
    name: &str,
    frags: bool,
) -> Result<(), narf_net::bypass::classifier::ClassifyError> {
    narf_net::bypass::classifier::install_xdp(
        cap,
        alloc::string::String::from(name),
        alloc::boxed::Box::new(PassProg(frags)),
    )
}

/// `aq_xdp_setup` reached through `ndo_bpf`: a single-buffer program is
/// `-EOPNOTSUPP` above `AQ_CFG_RX_FRAME_MAX`, a frags-capable one is
/// taken; a single-buffer one at MTU 1500 turns LRO off in
/// `ndev->features`; the program arms the MTU (`aq_ndev_change_mtu`) and
/// LRO (`aq_ndev_fix_features`) interlocks; `aq_xdp_locking_key` counts
/// devices with a program; detach and `unregister_netdev` take it off.
fn smoke_aqc_w2_rx_xdp_setup_via_ndo_bpf() -> TestResult {
    use crate::netdev::{aq_ndev_change_mtu, aq_ndev_fix_features, aq_xdp_locking_count};
    use crate::nic::AqXdpProg;
    use narf_net::bypass::classifier::{remove_xdp, unregister_xdp_device, ClassifyError};
    let (nic, name) = published_nic("aqw2xd%d");
    crate::netdev::aq_xdp_register(&nic);
    let cap = narf_capabilities::Cap::<TestAttach, narf_capabilities::Grant>::bootstrap();
    {
        let mut g = nic.lock();
        g.ndev.mtu = 9000;
        g.ndev.max_mtu = 16334;
        g.ndev.features |= netif_f::LRO | netif_f::RXCSUM;
    }
    let key = aq_xdp_locking_count();
    let lro = |nic: &crate::nic::AqNic| nic.lock().ndev.features & netif_f::LRO != 0;
    let prog = |nic: &crate::nic::AqNic| nic.lock().xdp_prog;
    let mut r = TestResult::Pass;
    let fail = |r: &mut TestResult, why: &'static str| {
        if *r == TestResult::Pass {
            *r = TestResult::Fail(why);
        }
    };
    // "prog does not support XDP frags".
    if attach(&cap, &name, false) != Err(ClassifyError::Device(95))
        || prog(&nic).is_some()
        || narf_net::bypass::classifier::xdp_attached(&name)
    {
        fail(&mut r, "a single-buffer program was taken at MTU 9000");
    }
    if attach(&cap, &name, true).is_err()
        || prog(&nic) != Some(AqXdpProg { has_frags: true })
        || !lro(&nic)
        || aq_xdp_locking_count() != key + 1
    {
        fail(&mut r, "a frags-capable program was not set up at MTU 9000");
    }
    // Replace with a single-buffer program at MTU 1500: LRO goes, the key
    // stays (one device).
    nic.lock().ndev.mtu = 1500;
    if attach(&cap, &name, false).is_err()
        || prog(&nic) != Some(AqXdpProg { has_frags: false })
        || lro(&nic)
        || aq_xdp_locking_count() != key + 1
    {
        fail(&mut r, "a single-buffer program did not turn LRO off");
    }
    if aq_ndev_change_mtu(&nic, 9000) != Err(crate::hw::NicError::NotSupported) {
        fail(
            &mut r,
            "MTU 9000 under a single-buffer program was not -EOPNOTSUPP",
        );
    }
    if aq_ndev_fix_features(&nic, netif_f::LRO | netif_f::RXCSUM) & netif_f::LRO != 0 {
        fail(
            &mut r,
            "fix_features kept LRO under a single-buffer program",
        );
    }
    if remove_xdp(&cap, &name) != Ok(true) || prog(&nic).is_some() || aq_xdp_locking_count() != key
    {
        fail(&mut r, "detach did not reach aq_xdp_setup(NULL)");
    }
    let _ = attach(&cap, &name, true);
    unregister_xdp_device(&name);
    if prog(&nic).is_some() || aq_xdp_locking_count() != key {
        fail(&mut r, "unregister left the program on the device");
    }
    let _ = remove_xdp(&cap, &name);
    narf_net::iface::set_link_state(&name, false);
    let _ = narf_net::iface::unregister(&name);
    r
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_w2_rx_xdp_setup_via_ndo_bpf);

/// One vector with its TC-0 TX + RX ring (hardware queue 0), initialised.
fn with_rings(nic: &crate::nic::AqNic) -> bool {
    let mut g = nic.lock();
    g.hw.cfg.vecs = 1;
    g.hw.cfg.tcs = 1;
    g.hw.cfg.txds = 64;
    g.hw.cfg.rxds = 64;
    let cfg = g.hw.cfg.clone();
    let ops = g.aq_hw_ops;
    let mut v = crate::vec::AqVec::alloc(0, &cfg);
    let crate::nic::AqNicInner { aq_ring_tx, hw, .. } = &mut *g;
    if v.ring_alloc(0, &cfg, aq_ring_tx, false).is_err() || v.init(ops, hw).is_err() {
        return false;
    }
    g.aq_vec.clear();
    g.aq_vec.push(v);
    true
}

/// `xdp_do_redirect` into an Atlantic device is `aq_xdp_xmit`: the frame
/// goes on the TC-0 ring of vector `cpu % vecs` (`aq_nic_xmit_xdpf`), not
/// through the send hook (which refuses here); with no TX ring the driver
/// takes nothing and the frame is dropped after a successful redirect
/// (`bq_xmit_all`).
fn smoke_aqc_w2_rx_xdp_xmit_via_redirect() -> TestResult {
    let (nic, name) = published_nic("aqw2xx%d");
    crate::netdev::aq_xdp_register(&nic);
    let Some(ifindex) = narf_net::iface::ifindex_of(&name) else {
        return TestResult::Fail("no ifindex");
    };
    let frame = eth_ipv4([0x02, 0, 0, 0, 0x77, 0x09], 64);
    let (_, drops) = narf_net::bypass::classifier::xdp_tx_stats();
    let no_ring = narf_net::bypass::classifier::xdp_redirect(ifindex, &frame);
    let (_, drops_after) = narf_net::bypass::classifier::xdp_tx_stats();
    let rings = with_rings(&nic);
    let tail0 = nic.with_ring0(true, |r| r.sw_tail);
    let sent = narf_net::bypass::classifier::xdp_redirect(ifindex, &frame);
    let tail1 = nic.with_ring0(true, |r| r.sw_tail);
    narf_net::bypass::classifier::unregister_xdp_device(&name);
    narf_net::iface::set_link_state(&name, false);
    let _ = narf_net::iface::unregister(&name);
    if no_ring.is_err() || drops_after != drops + 1 {
        return TestResult::Fail("a frame the driver could not take was not a counted drop");
    }
    if !rings {
        return TestResult::Fail("TX ring setup failed");
    }
    if sent.is_err() || tail0.map(|t| t + 1) != tail1 {
        return TestResult::Fail("aq_xdp_xmit did not put the frame on the TC-0 ring");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_w2_rx_xdp_xmit_via_redirect);

/// `aq_xdp_run_prog` per frame: a ring without a program only builds the
/// skb (no XDP counter); a multi-buffer frame under a single-buffer
/// program is ABORTED; a linear one runs the program (PASS here).
fn smoke_aqc_w2_rx_xdp_run_prog_per_ring() -> TestResult {
    let (nic, name) = published_nic("aqw2xr%d");
    if !with_rings(&nic) {
        return TestResult::Fail("ring setup failed");
    }
    nic.lock().xdp_prog = Some(crate::nic::AqXdpProg { has_frags: false });
    let bytes = eth_ipv4([0x02, 0, 0, 0, 0x77, 0x01], 100);
    let mk = |ring_prog: bool, chain: bool| {
        let mut f = frame_with(&bytes, RxMeta::default(), 0)?;
        f.ring_idx = 0;
        f.xdp = true;
        f.xdp_prog = ring_prog;
        if chain {
            let page = crate::ring::AqPage::alloc(0)?;
            page.write(0, &[0u8; 40]);
            f.frags.push(crate::ring::AqRxFrag {
                page,
                off: 0,
                len: 40,
            });
        }
        Some(f)
    };
    let (Some(multi), Some(no_prog), Some(linear)) =
        (mk(true, true), mk(false, false), mk(true, false))
    else {
        return TestResult::Fail("page alloc failed");
    };
    crate::netdev::aq_ndev_rx(&nic, alloc::vec![multi]);
    let after_multi = nic.lock().aq_vec[0].rx[0].stats.rx;
    crate::netdev::aq_ndev_rx(&nic, alloc::vec![no_prog]);
    let after_none = nic.lock().aq_vec[0].rx[0].stats.rx;
    crate::netdev::aq_ndev_rx(&nic, alloc::vec![linear]);
    let after_linear = nic.lock().aq_vec[0].rx[0].stats.rx;
    nic.lock().xdp_prog = None;
    narf_net::iface::set_link_state(&name, false);
    let _ = narf_net::iface::unregister(&name);
    if after_multi.xdp_aborted != 1 || after_multi.xdp_pass != 0 {
        return TestResult::Fail(
            "a multi-buffer frame under a single-buffer program was not ABORTED",
        );
    }
    if after_none.xdp_pass != 0 || after_none.xdp_aborted != 1 {
        return TestResult::Fail("a ring without a program counted an XDP verdict");
    }
    if after_linear.xdp_pass != 1 {
        return TestResult::Fail("a linear frame under the program was not PASS");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_w2_rx_xdp_run_prog_per_ring);
