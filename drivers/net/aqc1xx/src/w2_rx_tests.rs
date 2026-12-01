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
