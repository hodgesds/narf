// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! Fixture tests for the datapath (lane data): descriptor encodings
//! (LSO / VLAN context, checksum requests, the A0 builder), RX chain
//! assembly and the page flip / reuse model, RSS register programming,
//! interrupt-moderation words, offload registers, vector layout per
//! board, and the netdev helpers. Every expected value below is worked
//! out by hand from the Linux 7.4-rc5 sources (the formula is in the
//! comment next to it), not taken from the driver's own helpers.

#![cfg(target_arch = "x86_64")]

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_net::{L4CsumKind, TxMeta};

use crate::hw::{netif_f, AqHw, AqHwCaps, AqNicCfg, AqTcMode, RegIo};
use crate::hw_atl::b0::ring as b0ring;
use crate::nic::{aq_nic_map_skb, aq_skb_info, aq_tx_chunks, AqNicInner};
use crate::pci::{
    aq_pci_probe_numvecs, HW_ATL2_CAPS_AQC113, HW_ATL_A0_CAPS_AQC107, HW_ATL_B0_CAPS_AQC107,
};
use crate::ring::{AqRing, AqRxFrame, AtlRingType, MAX_SKB_FRAGS};

// ── Fake register file ──────────────────────────────────────────────

/// Register file that remembers writes (unwritten registers read 0)
/// and plays the RSS write handshakes: a write setting the key
/// (`0x54D0` bit 5) or redirection (`0x54E0` bit 4) write-enable latches
/// `(addr, data)` and clears the bit, as the hardware does.
struct DataFake {
    regs: IrqSafeSpinLock<BTreeMap<u64, u32>>,
    key: IrqSafeSpinLock<Vec<(u32, u32)>>,
    redir: IrqSafeSpinLock<Vec<(u32, u32)>>,
}

impl DataFake {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            regs: IrqSafeSpinLock::new(BTreeMap::new()),
            key: IrqSafeSpinLock::new(Vec::new()),
            redir: IrqSafeSpinLock::new(Vec::new()),
        })
    }
    fn get(&self, off: u64) -> u32 {
        self.regs.lock().get(&off).copied().unwrap_or(0)
    }
    fn set(&self, off: u64, v: u32) {
        self.regs.lock().insert(off, v);
    }
}

impl RegIo for DataFake {
    fn read32(&self, off: u64) -> u32 {
        self.get(off)
    }
    fn write32(&self, off: u64, value: u32) {
        let mut v = value;
        let mut regs = self.regs.lock();
        if off == 0x54D0 && v & 0x20 != 0 {
            let data = regs.get(&0x54D4).copied().unwrap_or(0);
            self.key.lock().push((v & 0x1F, data));
            v &= !0x20;
        }
        if off == 0x54E0 && v & 0x10 != 0 {
            let data = regs.get(&0x54E4).copied().unwrap_or(0) & 0xFFFF;
            self.redir.lock().push((v & 0xF, data));
            v &= !0x10;
        }
        regs.insert(off, v);
    }
}

fn hw_on(fake: &Arc<DataFake>, caps: &'static AqHwCaps) -> AqHw {
    let regs: Arc<dyn RegIo + Send + Sync> = fake.clone();
    AqHw::new(regs, caps)
}

// ── Frame builders ──────────────────────────────────────────────────

/// Ethernet + IPv4 (IHL 5) + TCP (data offset 8 words = 32 bytes) +
/// `payload` bytes.
fn eth_ipv4_tcp(payload: usize) -> Vec<u8> {
    let mut f = alloc::vec![0u8; 14 + 20 + 32 + payload];
    f[12] = 0x08;
    f[13] = 0x00;
    f[14] = 0x45;
    f[23] = 6;
    f[14 + 20 + 12] = 8 << 4;
    f
}

/// Ethernet + IPv4 + UDP + `payload` bytes.
fn eth_ipv4_udp(payload: usize) -> Vec<u8> {
    let mut f = alloc::vec![0u8; 14 + 20 + 8 + payload];
    f[12] = 0x08;
    f[14] = 0x45;
    f[23] = 17;
    f
}

/// Ethernet + IPv6 (next header UDP) + UDP + `payload` bytes.
fn eth_ipv6_udp(payload: usize) -> Vec<u8> {
    let mut f = alloc::vec![0u8; 14 + 40 + 8 + payload];
    f[12] = 0x86;
    f[13] = 0xDD;
    f[14] = 0x60;
    f[20] = 17;
    f
}

fn tx_ring(cfg: &AqNicCfg) -> Option<AqRing> {
    let mut r = AqRing::tx_alloc(0, cfg).ok()?;
    r.init(AtlRingType::Tx);
    Some(r)
}

fn desc(r: &AqRing, i: u32) -> [u32; 4] {
    [0, 1, 2, 3].map(|d| r.read_desc_dword(i, d))
}

// TXD bits (`hw_atl_b0_internal.h`): DESC_TYPE_TXD 1, TXC 2, EOP 1<<21,
// CMD_IPV6 1<<21 (ctx), CMD_VLAN / CMD_TCP 1<<22, IPCSO 1<<24, TUCSO
// 1<<25, LSO 1<<26, WB 1<<27; ctl2 CTX_EN 0x2000, LEN = pay_len << 14.

// ── TX descriptor encodings ─────────────────────────────────────────

fn smoke_aqc_data_tx_lso_vlan_context() -> TestResult {
    let fake = DataFake::new();
    let mut hw = hw_on(&fake, &HW_ATL_B0_CAPS_AQC107);
    let mut cfg = AqNicCfg::new(&HW_ATL_B0_CAPS_AQC107);
    cfg.txds = 16;
    cfg.is_vlan_tx_insert = true;
    let Some(mut ring) = tx_ring(&cfg) else {
        return TestResult::Fail("TX ring alloc failed");
    };
    // IPv4 TCP, 3000 payload bytes (len 3066), MSS 1448, VLAN 0x2005.
    let frame = eth_ipv4_tcp(3000);
    let meta = TxMeta {
        csum_l4: Some(L4CsumKind::Tcp),
        tso_mss: Some(1448),
        vlan_tag: Some(0x2005),
        more: false,
        xfrm: None,
        tunnel: None,
        csum_valid: false,
    };
    let frags = aq_nic_map_skb(&cfg, &mut ring, &frame, &meta);
    if frags != 2 {
        return TestResult::Fail("LSO+VLAN frame did not take context + one data descriptor");
    }
    if b0ring::hw_atl_b0_hw_ring_tx_xmit(&mut hw, &mut ring, frags).is_err() {
        return TestResult::Fail("hw_ring_tx_xmit failed");
    }
    // Context: ctl = TCP | TXC | (len_l3 20 << 31 -> 0) | (len_l2 14 <<
    // 24) | (0x2005 << 4) = 0x0040_0000 | 2 | 0x0E00_0000 | 0x0002_0050;
    // ctl2 = 1448 << 16 | 32 << 8 | 20 >> 1 = 0x05A8_200A.
    let c = desc(&ring, 0);
    if c != [0, 0, 0x0E42_0052, 0x05A8_200A] {
        return TestResult::Fail("LSO+VLAN context descriptor wrong");
    }
    // Data: BLEN 3066 << 4 = 0xBFA0 | TXD | LSO | IPCSO | TUCSO | VLAN |
    // EOP | WB = 0x0F60_BFA1; PAY_LEN 3066 - 66 = 3000 << 14 =
    // 0x02EE_0000 | CTX_EN.
    let d = desc(&ring, 1);
    let pa = ring.buf_pa(1);
    if d != [pa as u32, (pa >> 32) as u32, 0x0F60_BFA1, 0x02EE_2000] || pa == 0 {
        return TestResult::Fail("LSO+VLAN data descriptor wrong");
    }
    // Tail register of queue 0 (0x7C10) = 2; first data buffer points at
    // its EOP (itself).
    if fake.get(0x7C10) != 2 || ring.buff_ring[1].eop_index != 1 {
        return TestResult::Fail("tail / eop_index wrong after LSO frame");
    }
    if ring.copy_from_slot(1, 16)[12..14] != [0x08, 0x00] {
        return TestResult::Fail("TX copy does not hold the frame");
    }

    // IPv6 UDP GSO, 1200 payload (len 1262), MSS 1000, no VLAN tag.
    let frame = eth_ipv6_udp(1200);
    let meta = TxMeta {
        csum_l4: Some(L4CsumKind::Udp),
        tso_mss: Some(1000),
        vlan_tag: None,
        more: false,
        xfrm: None,
        tunnel: None,
        csum_valid: false,
    };
    let frags = aq_nic_map_skb(&cfg, &mut ring, &frame, &meta);
    let _ = b0ring::hw_atl_b0_hw_ring_tx_xmit(&mut hw, &mut ring, frags);
    // Context: TXC | (40 << 31 -> 0) | 14 << 24 | IPV6 1 << 21 =
    // 0x0E20_0002; ctl2 = 1000 << 16 | 8 << 8 | 40 >> 1 = 0x03E8_0814.
    if frags != 2 || desc(&ring, 2)[2..] != [0x0E20_0002, 0x03E8_0814] {
        return TestResult::Fail("UDP-GSO IPv6 context descriptor wrong");
    }
    // Data: 1262 << 4 = 0x4EE0 | TXD | LSO | TUCSO | EOP | WB (no IPCSO:
    // skb->protocol is IPv6) = 0x0E20_4EE1; PAY_LEN 1200 << 14 =
    // 0x012C_0000 | CTX_EN.
    if desc(&ring, 3)[2..] != [0x0E20_4EE1, 0x012C_2000] {
        return TestResult::Fail("UDP-GSO IPv6 data descriptor wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_data_tx_lso_vlan_context);

fn smoke_aqc_data_tx_plain_split_and_vlan_only() -> TestResult {
    let fake = DataFake::new();
    let mut hw = hw_on(&fake, &HW_ATL_B0_CAPS_AQC107);
    let mut cfg = AqNicCfg::new(&HW_ATL_B0_CAPS_AQC107);
    cfg.txds = 16;
    cfg.is_vlan_tx_insert = true;
    let Some(mut ring) = tx_ring(&cfg) else {
        return TestResult::Fail("TX ring alloc failed");
    };
    // UDP checksum only, 100 bytes: one data descriptor, BLEN 100 << 4 =
    // 0x640 | TXD | IPCSO | TUCSO | EOP | WB = 0x0B20_0641; PAY_LEN
    // 100 << 14 = 0x0019_0000.
    let f = eth_ipv4_udp(100 - 42);
    let meta = TxMeta::with_csum(L4CsumKind::Udp);
    let n = aq_nic_map_skb(&cfg, &mut ring, &f, &meta);
    let _ = b0ring::hw_atl_b0_hw_ring_tx_xmit(&mut hw, &mut ring, n);
    if n != 1 || desc(&ring, 0)[2..] != [0x0B20_0641, 0x0019_0000] {
        return TestResult::Fail("checksum-only descriptor wrong");
    }
    // VLAN tag only, 60-byte plain frame: context ctl = TXC | 0x2005 <<
    // 4 = 0x0002_0052, ctl2 0; data 60 << 4 = 0x3C0 | TXD | VLAN | EOP |
    // WB = 0x0860_03C1, ctl2 = 60 << 14 | CTX_EN = 0x000F_2000.
    let f = alloc::vec![0u8; 60];
    let meta = TxMeta {
        vlan_tag: Some(0x2005),
        ..TxMeta::plain()
    };
    let n = aq_nic_map_skb(&cfg, &mut ring, &f, &meta);
    let _ = b0ring::hw_atl_b0_hw_ring_tx_xmit(&mut hw, &mut ring, n);
    if n != 2
        || desc(&ring, 1)[2..] != [0x0002_0052, 0]
        || desc(&ring, 2)[2..] != [0x0860_03C1, 0x000F_2000]
    {
        return TestResult::Fail("VLAN-only context / data descriptors wrong");
    }
    // A 40000-byte TCP TSO frame: context + data pieces of 16384, 16384,
    // 7232 (AQ_CFG_TX_FRAME_MAX); only the last has EOP | WB; the first
    // data buffer points at the last.
    let f = eth_ipv4_tcp(40000 - 66);
    let meta = TxMeta::with_tso(1448);
    if aq_tx_chunks(f.len()) != 3 {
        return TestResult::Fail("aq_tx_chunks(40000) != 3");
    }
    let n = aq_nic_map_skb(&cfg, &mut ring, &f, &meta);
    let _ = b0ring::hw_atl_b0_hw_ring_tx_xmit(&mut hw, &mut ring, n);
    if n != 4 {
        return TestResult::Fail("40000-byte TSO frame did not take 4 descriptors");
    }
    let base = ring.buf_pa(4);
    let ok = desc(&ring, 4)[2] & 0x000F_FFF0 == 16384 << 4
        && desc(&ring, 5)[2] & 0x000F_FFF0 == 16384 << 4
        && desc(&ring, 6)[2] & 0x000F_FFF0 == 7232 << 4
        && desc(&ring, 4)[2] & (1 << 21) == 0
        && desc(&ring, 5)[2] & (1 << 21) == 0
        && desc(&ring, 6)[2] & ((1 << 21) | (1 << 27)) == (1 << 21) | (1 << 27)
        && ring.buf_pa(5) == base + 16384
        && ring.buf_pa(6) == base + 32768
        && ring.buff_ring[4].eop_index == 6;
    if !ok {
        return TestResult::Fail("TSO frame not split at AQ_CFG_TX_FRAME_MAX");
    }
    // Every data piece of an LSO frame carries LSO | CTX_EN and PAY_LEN
    // 40000 - 66 = 39934.
    if desc(&ring, 5)[3] != ((39934 << 14) | 0x2000) || desc(&ring, 5)[2] & (1 << 26) == 0 {
        return TestResult::Fail("middle TSO piece lost PAY_LEN / LSO");
    }
    // A GSO frame that is neither TCP nor UDP maps nothing ("Bad GSO").
    let mut f = eth_ipv4_tcp(100);
    f[23] = 1;
    if aq_nic_map_skb(&cfg, &mut ring, &f, &TxMeta::with_tso(100)) != 0 {
        return TestResult::Fail("non-TCP/UDP GSO frame was mapped");
    }
    // tx_clean releases the packets in order: head 7 → 7 descriptors
    // done, 3 packets, bytes 100 + 60 + 40000.
    ring.hw_head = 7;
    ring.tx_clean();
    if ring.sw_head != 7 || ring.stats.tx.packets != 3 || ring.stats.tx.bytes != 40160 {
        return TestResult::Fail("tx_clean did not account the three packets");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_data_tx_plain_split_and_vlan_only
);

fn smoke_aqc_data_tx_a0_builder() -> TestResult {
    let fake = DataFake::new();
    let mut hw = hw_on(&fake, &HW_ATL_A0_CAPS_AQC107);
    let mut cfg = AqNicCfg::new(&HW_ATL_A0_CAPS_AQC107);
    cfg.txds = 16;
    let Some(mut ring) = tx_ring(&cfg) else {
        return TestResult::Fail("TX ring alloc failed");
    };
    let frame = eth_ipv4_tcp(3000);
    let n = aq_nic_map_skb(&cfg, &mut ring, &frame, &TxMeta::with_tso(1448));
    if crate::hw_atl::a0::hw_atl_a0_hw_ring_tx_xmit(&mut hw, &mut ring, n).is_err() {
        return TestResult::Fail("A0 tx_xmit failed");
    }
    // A0 context: (20 << 31 -> 0) | 14 << 24 | TCP | TXC = 0x0E40_0002;
    // ctl2 = 1448 << 16 | 32 << 8 | 10 = 0x05A8_200A. Data: no VLAN bit:
    // 0xBFA1 | LSO | IPCSO | TUCSO | EOP | WB = 0x0F20_BFA1.
    if desc(&ring, 0)[2..] != [0x0E40_0002, 0x05A8_200A]
        || desc(&ring, 1)[2..] != [0x0F20_BFA1, 0x02EE_2000]
    {
        return TestResult::Fail("A0 LSO descriptors wrong");
    }
    // A0 has no UDP LSO context: the GSO-UDP buffer is written as a data
    // descriptor (Linux hw_atl_a0_hw_ring_tx_xmit), so no TXC type.
    let n = aq_nic_map_skb(&cfg, &mut ring, &eth_ipv6_udp(500), &TxMeta::with_tso(400));
    let _ = crate::hw_atl::a0::hw_atl_a0_hw_ring_tx_xmit(&mut hw, &mut ring, n);
    if desc(&ring, 2)[2] & 0x3 != 0x1 {
        return TestResult::Fail("A0 treated a UDP-GSO buffer as a context");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_data_tx_a0_builder);

// ── RX chains and pages ─────────────────────────────────────────────

fn rx_ring(cfg: &AqNicCfg, xdp: bool) -> Option<AqRing> {
    let mut r = AqRing::rx_alloc(0, cfg, xdp).ok()?;
    r.init(AtlRingType::Rx);
    r.rx_fill().ok()?;
    Some(r)
}

/// Write slot `i`'s writeback: type, RSS hash, status | pkt_len << 16,
/// next_desc_ptr | vlan << 16.
fn wb(r: &AqRing, i: u32, type_: u32, hash: u32, status: u32, pkt_len: u32, next: u32) {
    r.write_desc_dword(i, 0, type_);
    r.write_desc_dword(i, 1, hash);
    r.write_desc_dword(i, 3, next);
    r.write_desc_dword(i, 2, status | (pkt_len << 16));
}

fn fill_window(r: &AqRing, i: u32, byte: u8, len: usize) {
    if let Some(p) = r.rxdata[i as usize].page.as_ref() {
        p.write(r.rxdata[i as usize].pg_off, &alloc::vec![byte; len]);
    }
}

fn smoke_aqc_data_rx_jumbo_chain_and_flip() -> TestResult {
    let fake = DataFake::new();
    let mut hw = hw_on(&fake, &HW_ATL_B0_CAPS_AQC107);
    hw.cfg.is_rss = true;
    let mut cfg = AqNicCfg::new(&HW_ATL_B0_CAPS_AQC107);
    cfg.rxds = 8;
    let Some(mut ring) = rx_ring(&cfg, false) else {
        return TestResult::Fail("RX ring alloc / fill failed");
    };
    // frame_max 2048 → one 4 KiB page per slot (order 0); 7 of 8 slots
    // filled, tail 7.
    if ring.page_order != 0 || ring.frame_max != 2048 || ring.sw_tail != 7 {
        return TestResult::Fail("RX ring layout / first fill wrong");
    }
    // Slots 0-2: one 5000-byte jumbo frame (DD, L4-csum good: rx_stat
    // bit 3 = status bit 5; csum_en 3 << 19; RSS type 4 = TCPv4).
    // Slot 3: a 60-byte single frame. Slot 4: not done.
    let ty = (0x3 << 19) | 0x4;
    wb(&ring, 0, ty, 0xDEAD_BEEF, 0x21, 5000, 0);
    wb(&ring, 1, ty, 0xDEAD_BEEF, 0x21, 5000, 0);
    wb(&ring, 2, ty, 0xDEAD_BEEF, 0x23, 5000, 0);
    wb(&ring, 3, 0, 0, 0x3, 60, 0);
    for i in 4..8 {
        ring.write_desc_dword(i, 2, 0);
    }
    fill_window(&ring, 0, 0x11, 2048);
    fill_window(&ring, 1, 0x22, 2048);
    fill_window(&ring, 2, 0x33, 904);
    fill_window(&ring, 3, 0x44, 60);
    if b0ring::hw_atl_b0_hw_ring_rx_receive(&mut hw, &mut ring).is_err() || ring.hw_head != 4 {
        return TestResult::Fail("rx_receive did not stop at the first undone slot");
    }
    // Non-EOP buffers are min(pkt_len, frame_max), next = next slot; EOP
    // len = 5000 % 2048 = 904.
    let b = &ring.buff_ring;
    if b[0].len != 2048 || b[0].next != 1 || b[1].next != 2 || b[2].len != 904 || !b[2].is_eop {
        return TestResult::Fail("jumbo writebacks decoded wrong");
    }
    let mut out = Vec::new();
    let mut wd = 0;
    if ring
        .rx_clean(netif_f::RXCSUM, &mut wd, 64, false, 3, &mut out)
        .is_err()
    {
        return TestResult::Fail("rx_clean failed");
    }
    if wd != 4 || ring.sw_head != 4 || out.len() != 2 {
        return TestResult::Fail("rx_clean did not take 4 buffers as 2 frames");
    }
    let f: &AqRxFrame = &out[0];
    let bytes = f.to_vec();
    if f.len() != 5000
        || f.frags.len() != 2
        || bytes[..2048].iter().any(|&x| x != 0x11)
        || bytes[2048..4096].iter().any(|&x| x != 0x22)
        || bytes[4096..].iter().any(|&x| x != 0x33)
    {
        return TestResult::Fail("jumbo chain assembled wrong");
    }
    if !f.meta.csum_l3 || !f.meta.csum_l4 || f.meta.rx_hash != 0xDEAD_BEEF || f.queue != 3 {
        return TestResult::Fail("jumbo frame metadata wrong");
    }
    if out[1].len() != 60 || out[1].meta.csum_l3 || out[1].to_vec()[0] != 0x44 {
        return TestResult::Fail("single frame after the chain wrong");
    }
    let s = ring.stats.rx;
    if s.packets != 2 || s.bytes != 5060 || s.jumbo_packets != 2 || s.errors != 0 {
        return TestResult::Fail("RX ring counters wrong");
    }
    // Refill (4 free ≥ min(32, 8 / 2)): slots 7, 0, 1, 2. Slot 7 gets a
    // page; 0-2 are still referenced by `out[0]` → flip to pg_off 2048.
    if ring.rx_fill().is_err() || ring.sw_tail != 3 {
        return TestResult::Fail("refill did not cover slots 7, 0, 1, 2");
    }
    let r0 = &ring.rxdata[0];
    if ring.stats.rx.pg_flips != 3
        || ring.stats.rx.pg_reuses != 0
        || r0.pg_off != 2048
        || ring.buff_ring[0].pa != r0.daddr + 2048
        || ring.rxdata[7].page.is_none()
    {
        return TestResult::Fail("referenced pages did not flip to their second window");
    }
    drop(out);
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_data_rx_jumbo_chain_and_flip);

fn smoke_aqc_data_rx_page_reuse_and_loss() -> TestResult {
    let mut cfg = AqNicCfg::new(&HW_ATL_B0_CAPS_AQC107);
    cfg.rxds = 8;
    let Some(mut ring) = rx_ring(&cfg, false) else {
        return TestResult::Fail("RX ring alloc / fill failed");
    };
    let Some(first) = ring.rxdata[0].page.clone() else {
        return TestResult::Fail("slot 0 has no page");
    };
    drop(first);
    // Only the ring holds it: reuse at page_offset 0.
    let _ = ring.aq_get_rxpages(0);
    if ring.stats.rx.pg_reuses != 1 || ring.rxdata[0].pg_off != 0 {
        return TestResult::Fail("unreferenced page not reused");
    }
    // A frame holds it: flip to 0 + 2048 (2048 + 2048 <= 4096).
    let held = ring.rxdata[0].page.clone();
    let _ = ring.aq_get_rxpages(0);
    if ring.stats.rx.pg_flips != 1 || ring.rxdata[0].pg_off != 2048 {
        return TestResult::Fail("referenced page did not flip");
    }
    // Held again: 2048 + 2048 = 4096, 4096 + 2048 > 4096 → dropped and a
    // fresh page at offset 0.
    let _ = ring.aq_get_rxpages(0);
    let replaced = match (held.as_ref(), ring.rxdata[0].page.as_ref()) {
        (Some(h), Some(n)) => !Arc::ptr_eq(h, n),
        _ => false,
    };
    if ring.stats.rx.pg_losts != 1 || ring.rxdata[0].pg_off != 0 || !replaced {
        return TestResult::Fail("exhausted page not replaced");
    }
    drop(held);
    // XDP layout: order 2, headroom 256, tailroom 320; a flip steps
    // 2048 + 256 + 320 = 2624 from 256.
    let Some(mut x) = rx_ring(&cfg, true) else {
        return TestResult::Fail("XDP RX ring alloc failed");
    };
    if x.page_order != 2 || x.page_offset != 256 || x.tail_size != 320 || x.rxdata[0].pg_off != 256
    {
        return TestResult::Fail("XDP page layout wrong");
    }
    let held = x.rxdata[0].page.clone();
    let _ = x.aq_get_rxpages(0);
    if x.rxdata[0].pg_off != 256 + 2624 || x.stats.rx.pg_flips != 1 {
        return TestResult::Fail("XDP flip step wrong");
    }
    drop(held);
    // aq_ring_rx_deinit releases every page.
    x.rx_deinit();
    if x.rxdata.iter().any(|r| r.page.is_some()) {
        return TestResult::Fail("rx_deinit left a page");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_data_rx_page_reuse_and_loss);

fn smoke_aqc_data_rx_chain_edges() -> TestResult {
    let fake = DataFake::new();
    let mut hw = hw_on(&fake, &HW_ATL_B0_CAPS_AQC107);
    let mut cfg = AqNicCfg::new(&HW_ATL_B0_CAPS_AQC107);
    cfg.rxds = 8;
    // (a) Incomplete chain: slot 0 done without EOP, slot 1 not done →
    // nothing taken, sw_head stays (retried next poll).
    let Some(mut r) = rx_ring(&cfg, false) else {
        return TestResult::Fail("RX ring alloc failed");
    };
    wb(&r, 0, 0, 0, 0x1, 3000, 0);
    for i in 1..8 {
        r.write_desc_dword(i, 2, 0);
    }
    let _ = b0ring::hw_atl_b0_hw_ring_rx_receive(&mut hw, &mut r);
    let (mut out, mut wd) = (Vec::new(), 0);
    let _ = r.rx_clean(0, &mut wd, 64, false, 0, &mut out);
    if r.hw_head != 1 || r.sw_head != 0 || wd != 0 || !out.is_empty() {
        return TestResult::Fail("incomplete chain was consumed");
    }
    // Completing slot 1 delivers 2048 + (3000 % 2048 = 952).
    wb(&r, 1, 0, 0, 0x3, 3000, 0);
    let _ = b0ring::hw_atl_b0_hw_ring_rx_receive(&mut hw, &mut r);
    let _ = r.rx_clean(0, &mut wd, 64, false, 0, &mut out);
    if out.len() != 1 || out[0].len() != 3000 || r.sw_head != 2 {
        return TestResult::Fail("completed chain not delivered");
    }
    // (b) A MAC error on the EOP buffer (rx_stat bit 0 = status bit 2):
    // the chain is cleaned and counted as one error.
    let Some(mut r) = rx_ring(&cfg, false) else {
        return TestResult::Fail("RX ring alloc failed");
    };
    wb(&r, 0, 0, 0, 0x1, 3000, 0);
    wb(&r, 1, 0, 0, 0x3 | 0x4, 3000, 0);
    for i in 2..8 {
        r.write_desc_dword(i, 2, 0);
    }
    let _ = b0ring::hw_atl_b0_hw_ring_rx_receive(&mut hw, &mut r);
    let (mut out, mut wd) = (Vec::new(), 0);
    let _ = r.rx_clean(0, &mut wd, 64, false, 0, &mut out);
    if !out.is_empty() || r.stats.rx.errors != 1 || wd != 2 || !r.buff_ring[1].is_cleaned {
        return TestResult::Fail("errored chain not dropped as one error");
    }
    // (c) LRO: slot 0 (RSC count set) continues at next_desc_ptr 2;
    // slot 1 is a separate frame. Order: the LRO frame, then slot 1.
    let Some(mut r) = rx_ring(&cfg, false) else {
        return TestResult::Fail("RX ring alloc failed");
    };
    wb(&r, 0, 0, 0, 0x1 | 0x1000, 2048, 2);
    wb(&r, 1, 0, 0, 0x3, 100, 0);
    wb(&r, 2, 0, 0, 0x3, 2548, 0);
    for i in 3..8 {
        r.write_desc_dword(i, 2, 0);
    }
    let _ = b0ring::hw_atl_b0_hw_ring_rx_receive(&mut hw, &mut r);
    let (mut out, mut wd) = (Vec::new(), 0);
    let _ = r.rx_clean(0, &mut wd, 64, false, 0, &mut out);
    if r.stats.rx.lro_packets != 1
        || out.len() != 2
        || out[0].len() != 2048 + 500
        || out[1].len() != 100
        || wd != 3
    {
        return TestResult::Fail("LRO chain via next_desc_ptr assembled wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_data_rx_chain_edges);

fn smoke_aqc_data_rx_chain_invalid_next() -> TestResult {
    let fake = DataFake::new();
    let mut hw = hw_on(&fake, &HW_ATL_B0_CAPS_AQC107);
    let mut cfg = AqNicCfg::new(&HW_ATL_B0_CAPS_AQC107);
    cfg.rxds = 8;
    // (a) Cyclic LRO chain, both paths: slot 0 -> 2 -> 0, slot 1 a
    // separate frame. The invalid links drop their head buffers (one
    // error each) instead of looping / wedging sw_head; slot 1 arrives.
    for xdp in [false, true] {
        let Some(mut r) = rx_ring(&cfg, xdp) else {
            return TestResult::Fail("RX ring alloc failed");
        };
        wb(&r, 0, 0, 0, 0x1 | 0x1000, 2048, 2);
        wb(&r, 1, 0, 0, 0x3, 100, 0);
        wb(&r, 2, 0, 0, 0x1 | 0x1000, 2048, 0);
        for i in 3..8 {
            r.write_desc_dword(i, 2, 0);
        }
        let _ = b0ring::hw_atl_b0_hw_ring_rx_receive(&mut hw, &mut r);
        let (mut out, mut wd) = (Vec::new(), 0);
        if r.rx_clean(0, &mut wd, 64, xdp, 0, &mut out).is_err()
            || out.len() != 1
            || out[0].len() != 100
            || wd != 3
            || r.sw_head != 3
            || r.stats.rx.errors != 2
        {
            return TestResult::Fail("cyclic LRO chain not dropped + counted");
        }
    }
    // (b) next_desc_ptr outside the ring: receive marks the buffer
    // errored and links it to the next slot; the chain drops as one
    // error and nothing is delivered.
    let Some(mut r) = rx_ring(&cfg, false) else {
        return TestResult::Fail("RX ring alloc failed");
    };
    wb(&r, 0, 0, 0, 0x1 | 0x1000, 2048, 99);
    wb(&r, 1, 0, 0, 0x3, 2548, 0);
    for i in 2..8 {
        r.write_desc_dword(i, 2, 0);
    }
    let _ = b0ring::hw_atl_b0_hw_ring_rx_receive(&mut hw, &mut r);
    if !r.buff_ring[0].is_error || r.buff_ring[0].next != 1 {
        return TestResult::Fail("out-of-ring next_desc_ptr not errored at receive");
    }
    let (mut out, mut wd) = (Vec::new(), 0);
    let _ = r.rx_clean(0, &mut wd, 64, false, 0, &mut out);
    if !out.is_empty() || wd != 2 || r.stats.rx.errors != 1 {
        return TestResult::Fail("out-of-ring LRO chain not dropped as one error");
    }
    // (c) Tagged TSO: len_l2 is the actual network-header offset (18
    // with one inline tag, 22 with two), and the IP checksum request
    // keys on the IP version, not the outer ethertype (0x8100 here).
    cfg.txds = 16;
    for tags in 1..=2usize {
        let Some(mut ring) = tx_ring(&cfg) else {
            return TestResult::Fail("TX ring alloc failed");
        };
        let plain = eth_ipv4_tcp(3000);
        let mut frame = Vec::new();
        frame.extend_from_slice(&plain[..12]);
        for _ in 0..tags {
            frame.extend_from_slice(&[0x81, 0x00, 0x01, 0x23]);
        }
        frame.extend_from_slice(&plain[12..]);
        if aq_skb_info(&frame).network_offset != (14 + 4 * tags) as u8 {
            return TestResult::Fail("tagged network_offset wrong");
        }
        let n = aq_nic_map_skb(&cfg, &mut ring, &frame, &TxMeta::with_tso(1448));
        if n != 2
            || ring.buff_ring[0].len_l2 != (14 + 4 * tags) as u8
            || !ring.buff_ring[1].is_ip_cso
        {
            return TestResult::Fail("tagged TSO len_l2 / IP-csum wrong");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_data_rx_chain_invalid_next);

fn smoke_aqc_data_rx_frag_limits() -> TestResult {
    let fake = DataFake::new();
    let mut hw = hw_on(&fake, &HW_ATL_B0_CAPS_AQC107);
    let mut cfg = AqNicCfg::new(&HW_ATL_B0_CAPS_AQC107);
    cfg.rxds = 32;
    // A 19-buffer chain: 18 x 2048 without EOP, then EOP.
    let build = |xdp: bool| -> Option<AqRing> {
        let r = rx_ring(&cfg, xdp)?;
        for i in 0..18 {
            wb(&r, i, 0, 0, 0x1, 40000, 0);
        }
        wb(&r, 18, 0, 0, 0x3, 18 * 2048 + 100, 0);
        for i in 19..32 {
            r.write_desc_dword(i, 2, 0);
        }
        Some(r)
    };
    // skb path: head split (2048 > AQ_CFG_RX_HDR_SIZE) + 18 frags = 19 >
    // MAX_SKB_FRAGS (17) → stop without consuming.
    let Some(mut r) = build(false) else {
        return TestResult::Fail("RX ring alloc failed");
    };
    let _ = b0ring::hw_atl_b0_hw_ring_rx_receive(&mut hw, &mut r);
    let (mut out, mut wd) = (Vec::new(), 0);
    let _ = r.rx_clean(0, &mut wd, 64, false, 0, &mut out);
    if wd != 0 || r.sw_head != 0 || !out.is_empty() || MAX_SKB_FRAGS != 17 {
        return TestResult::Fail("over-long chain consumed on the skb path");
    }
    // XDP path: no walk limit; aq_add_rx_fragment holds 17 frags, so the
    // frame is aborted (counted: 18 x 2048 bytes so far) and slot 18 —
    // never added — then arrives as a frame of its own (Linux).
    let Some(mut r) = build(true) else {
        return TestResult::Fail("RX ring alloc failed");
    };
    let _ = b0ring::hw_atl_b0_hw_ring_rx_receive(&mut hw, &mut r);
    let (mut out, mut wd) = (Vec::new(), 0);
    let _ = r.rx_clean(0, &mut wd, 64, true, 0, &mut out);
    let s = r.stats.rx;
    if s.xdp_aborted != 1
        || s.packets != 2
        || s.bytes != 18 * 2048 + 100
        || out.len() != 1
        || !out[0].xdp
        || out[0].len() != 100
        || wd != 19
    {
        return TestResult::Fail("XDP-path frag overflow not aborted like Linux");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_data_rx_frag_limits);

// ── RSS ─────────────────────────────────────────────────────────────

/// Linux's `aq_nic_rss_init` key.
const RSS_KEY: [u8; 40] = [
    0x1e, 0xad, 0x71, 0x87, 0x65, 0xfc, 0x26, 0x7d, 0x0d, 0x45, 0x67, 0x74, 0xcd, 0x06, 0x1a, 0x18,
    0xb6, 0xc1, 0xf0, 0xc7, 0xbb, 0x18, 0xbe, 0xf8, 0x19, 0x13, 0x4b, 0xa9, 0xd0, 0x3e, 0xfe, 0x70,
    0x25, 0x03, 0xab, 0x50, 0x6a, 0x8b, 0x82, 0x0c,
];

fn smoke_aqc_data_rss_b0() -> TestResult {
    let fake = DataFake::new();
    let regs: Arc<dyn RegIo + Send + Sync> = fake.clone();
    let mut n = AqNicInner::new(
        AqHw::new(regs, &HW_ATL_B0_CAPS_AQC107),
        &crate::hw_atl::b0::HW_ATL_OPS_B0,
        10,
    );
    n.hw.cfg.is_rss = true;
    n.hw.cfg.num_rss_queues = 4;
    n.aq_nic_rss_init(4);
    let rss = n.hw.cfg.aq_rss;
    if crate::hw_atl::b0::rss::hw_atl_b0_hw_rss_hash_set(&mut n.hw, &rss).is_err() {
        return TestResult::Fail("rss_hash_set timed out on a handshaking fake");
    }
    // Address a gets __swab32(key word 9 - a): the big-endian value of
    // key bytes 4 * (9 - a) .. + 4.
    let key = fake.key.lock().clone();
    let expect: Vec<(u32, u32)> = (0..10u32)
        .map(|a| {
            let k = 4 * (9 - a) as usize;
            (
                a,
                u32::from_be_bytes([RSS_KEY[k], RSS_KEY[k + 1], RSS_KEY[k + 2], RSS_KEY[k + 3]]),
            )
        })
        .collect();
    if key != expect {
        return TestResult::Fail("RSS key words / order wrong");
    }
    if crate::hw_atl::b0::rss::hw_atl_b0_hw_rss_set(&mut n.hw, &rss).is_err() {
        return TestResult::Fail("rss_set timed out on a handshaking fake");
    }
    // Table entry i = i & 3, 3 bits at bit 3i of a 208-bit stream, cut
    // into 13 16-bit words, written word 12 first.
    let mut words = [0u16; 13];
    for bit in 0..64 * 3 {
        let entry = (bit / 3) as u32 & 3;
        if (entry >> (bit % 3)) & 1 != 0 {
            words[bit / 16] |= 1 << (bit % 16);
        }
    }
    let expect: Vec<(u32, u32)> = (0..13u32)
        .rev()
        .map(|a| (a, u32::from(words[a as usize])))
        .collect();
    if *fake.redir.lock() != expect {
        return TestResult::Fail("RSS redirection words / order wrong");
    }
    // RSS off: the key words are written as zero.
    fake.key.lock().clear();
    n.hw.cfg.is_rss = false;
    let _ = crate::hw_atl::b0::rss::hw_atl_b0_hw_rss_hash_set(&mut n.hw, &rss);
    if fake.key.lock().iter().any(|&(_, d)| d != 0) || fake.key.lock().len() != 10 {
        return TestResult::Fail("RSS key not zeroed with RSS off");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_data_rss_b0);

fn smoke_aqc_data_rss_a2() -> TestResult {
    let fake = DataFake::new();
    let regs: Arc<dyn RegIo + Send + Sync> = fake.clone();
    let mut n = AqNicInner::new(
        AqHw::new(regs, &HW_ATL2_CAPS_AQC113),
        &crate::hw_atl2::hw::HW_ATL2_OPS,
        10,
    );
    n.aq_nic_rss_init(4);
    let rss = n.hw.cfg.aq_rss;
    // 8-TC mode: 8 TCs x 4 queues; second table selected (0x54C8 bit 12).
    n.hw.cfg.tc_mode = AqTcMode::Tcs8;
    let _ = crate::hw_atl2::hw::rss::hw_atl2_hw_rss_set(&mut n.hw, &rss);
    if fake.get(0x54C8) & (1 << 12) == 0 {
        return TestResult::Fail("A2 redirection table 2 not selected for 8 TCs");
    }
    // Entry 5 (table 5 & 3 = 1) at 0x6200 + 5 * 4 holds TCs 0-3 in 5-bit
    // fields: tc * 4 + 1 = 1, 5, 9, 13; at 0x6300 + 20 TCs 4-7: 17, 21,
    // 25, 29.
    let lo = 1 | (5 << 5) | (9 << 10) | (13 << 15);
    let hi = 17 | (21 << 5) | (25 << 10) | (29 << 15);
    if fake.get(0x6200 + 20) != lo || fake.get(0x6300 + 20) != hi {
        return TestResult::Fail("A2 8-TC redirection entry 5 wrong");
    }
    // 4-TC mode: 4 TCs x 8 queues, table 1 deselected; entry 7 (7 & 3 =
    // 3): 3, 11, 19, 27.
    let fake = DataFake::new();
    let regs: Arc<dyn RegIo + Send + Sync> = fake.clone();
    let mut hw = AqHw::new(regs, &HW_ATL2_CAPS_AQC113);
    hw.cfg.tc_mode = AqTcMode::Tcs4;
    fake.set(0x54C8, 1 << 12);
    let _ = crate::hw_atl2::hw::rss::hw_atl2_hw_rss_set(&mut hw, &rss);
    let e7 = 3 | (11 << 5) | (19 << 10) | (27 << 15);
    if fake.get(0x54C8) & (1 << 12) != 0
        || fake.get(0x6200 + 28) != e7
        || fake.get(0x6300 + 28) != 0
    {
        return TestResult::Fail("A2 4-TC redirection wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_data_rss_a2);

// ── Interrupt moderation ────────────────────────────────────────────

fn smoke_aqc_data_interrupt_moderation() -> TestResult {
    // B0 AUTO at 10G: tx {0xF, 0xFF} → 2 | 0xF << 8 | 0xFF << 16 =
    // 0x00FF_0F02; rx {0x6, 0x38} → 0x0038_0602; tx_itr = 510, rx_itr =
    // 112. TX words at 0x8980 + 4q, RX at 0x5A40 + 4q, all 32 rings.
    let fake = DataFake::new();
    let mut hw = hw_on(&fake, &HW_ATL_B0_CAPS_AQC107);
    hw.cfg.itr = 0xFFFF;
    hw.aq_link_status.mbps = 10000;
    let _ = crate::hw_atl::b0::irq::hw_atl_b0_hw_interrupt_moderation_set(&mut hw);
    for q in [0u64, 31] {
        if fake.get(0x8980 + 4 * q) != 0x00FF_0F02 || fake.get(0x5A40 + 4 * q) != 0x0038_0602 {
            return TestResult::Fail("B0 AUTO 10G moderation words wrong");
        }
    }
    // WRB IRQs off (0x7B40 bit 1, 0x5A30 bit 2), moderation on (bit 4,
    // bit 3).
    if fake.get(0x7B40) & 0x12 != 0x10 || fake.get(0x5A30) & 0xC != 0x8 {
        return TestResult::Fail("B0 AUTO enables wrong");
    }
    if hw.cfg.tx_itr != 510 || hw.cfg.rx_itr != 112 {
        return TestResult::Fail("B0 AUTO did not report tx_itr / rx_itr");
    }
    // AUTO at 1G: rx {0x30, 0x80} → 0x0080_3002, tx {0xF, 0x1FF} →
    // 0x01FF_0F02.
    hw.aq_link_status.mbps = 1000;
    let _ = crate::hw_atl::b0::irq::hw_atl_b0_hw_interrupt_moderation_set(&mut hw);
    if fake.get(0x8980) != 0x01FF_0F02 || fake.get(0x5A40) != 0x0080_3002 {
        return TestResult::Fail("B0 AUTO 1G moderation words wrong");
    }
    // ON, tx_itr 100 / rx_itr 1000: tx max 50 min 25 → 0x0032_1902; rx
    // max min(511, 500) = 500, min min(255, 250) = 250 → 0x01F4_FA02.
    hw.cfg.itr = 1;
    hw.cfg.tx_itr = 100;
    hw.cfg.rx_itr = 1000;
    let _ = crate::hw_atl::b0::irq::hw_atl_b0_hw_interrupt_moderation_set(&mut hw);
    if fake.get(0x8980 + 4 * 7) != 0x0032_1902 || fake.get(0x5A40 + 4 * 7) != 0x01F4_FA02 {
        return TestResult::Fail("B0 ON moderation words wrong");
    }
    // ON, tx_itr 2000: max 1000 → 0x1FF, min 500 → 0xFF: 0x01FF_FF02.
    hw.cfg.tx_itr = 2000;
    let _ = crate::hw_atl::b0::irq::hw_atl_b0_hw_interrupt_moderation_set(&mut hw);
    if fake.get(0x8980) != 0x01FF_FF02 {
        return TestResult::Fail("B0 ON caps not applied");
    }
    // OFF: words 0, WRB IRQs on, moderation off.
    hw.cfg.itr = 0;
    let _ = crate::hw_atl::b0::irq::hw_atl_b0_hw_interrupt_moderation_set(&mut hw);
    if fake.get(0x8980) != 0
        || fake.get(0x5A40) != 0
        || fake.get(0x7B40) & 0x12 != 0x2
        || fake.get(0x5A30) & 0xC != 0x4
    {
        return TestResult::Fail("B0 OFF moderation wrong");
    }
    // A2: TX words at 0x7C28 + 0x40 q; AUTO 2.5G: tx {0xF, 0x1FF},
    // rx {0x18, 0xE0} → 0x00E0_1802.
    let fake = DataFake::new();
    let mut hw = hw_on(&fake, &HW_ATL2_CAPS_AQC113);
    hw.cfg.itr = 0xFFFF;
    hw.aq_link_status.mbps = 2500;
    let _ = crate::hw_atl2::hw::irq::hw_atl2_hw_interrupt_moderation_set(&mut hw);
    if fake.get(0x7C28 + 0x40 * 31) != 0x01FF_0F02 || fake.get(0x5A40 + 4 * 31) != 0x00E0_1802 {
        return TestResult::Fail("A2 AUTO 2.5G moderation words wrong");
    }
    // A0: fixed itr 100 → 0x8000_0000 | 50 << 16 at 0x2800 + 4q.
    let fake = DataFake::new();
    let mut hw = hw_on(&fake, &HW_ATL_A0_CAPS_AQC107);
    hw.cfg.itr = 100;
    let _ = crate::hw_atl::a0::hw_atl_a0_hw_interrupt_moderation_set(&mut hw);
    if fake.get(0x2800) != 0x8032_0000 || fake.get(0x2800 + 4 * 31) != 0x8032_0000 {
        return TestResult::Fail("A0 fixed throttle wrong");
    }
    // A0 AUTO at 10G with the 0x2A00 counter >= the speed: table 0x1C →
    // 0x801C_0000, counter re-armed (last write 0x8D00_0000).
    fake.set(0x2A00, 0xFFFF);
    hw.cfg.itr = 0xFFFF;
    hw.aq_link_status.mbps = 10000;
    let _ = crate::hw_atl::a0::hw_atl_a0_hw_interrupt_moderation_set(&mut hw);
    if fake.get(0x2800) != 0x801C_0000 || fake.get(0x2A00) != 0x8D00_0000 {
        return TestResult::Fail("A0 AUTO throttle wrong");
    }
    // Counter below the link speed: no throttle.
    fake.set(0x2A00, 100);
    let _ = crate::hw_atl::a0::hw_atl_a0_hw_interrupt_moderation_set(&mut hw);
    if fake.get(0x2800) != 0 {
        return TestResult::Fail("A0 AUTO throttle not dropped below the speed");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_data_interrupt_moderation);

// ── Offloads ────────────────────────────────────────────────────────

fn smoke_aqc_data_offload_set() -> TestResult {
    // B0 with RXCSUM + LRO: RX checksum (0x5580 bits 1, 0) on, LRO
    // (0x5590) and RSC (0x2200) all queues, LSO (0x7810) all queues.
    let fake = DataFake::new();
    let mut hw = hw_on(&fake, &HW_ATL_B0_CAPS_AQC107);
    hw.cfg.features = netif_f::RXCSUM | netif_f::LRO;
    hw.cfg.is_lro = true;
    let _ = crate::hw_atl::b0::offload::hw_atl_b0_hw_offload_set(&mut hw);
    if fake.get(0x5580) & 0x3 != 0x3
        || fake.get(0x5590) != 0xFFFF_FFFF
        || fake.get(0x2200) != 0xFFFF_FFFF
        || fake.get(0x7810) != 0xFFFF_FFFF
    {
        return TestResult::Fail("B0 offload_set with RXCSUM + LRO wrong");
    }
    // Without them: RX checksum and LRO / RSC off, LSO still on.
    hw.cfg.features = 0;
    hw.cfg.is_lro = false;
    let _ = crate::hw_atl::b0::offload::hw_atl_b0_hw_offload_set(&mut hw);
    if fake.get(0x5580) & 0x3 != 0
        || fake.get(0x5590) != 0
        || fake.get(0x2200) != 0
        || fake.get(0x7810) != 0xFFFF_FFFF
    {
        return TestResult::Fail("B0 offload_set without RXCSUM / LRO wrong");
    }
    // A0 ignores the features: RX checksum always on.
    let fake = DataFake::new();
    let mut hw = hw_on(&fake, &HW_ATL_A0_CAPS_AQC107);
    let _ = crate::hw_atl::a0::hw_atl_a0_hw_offload_set(&mut hw);
    if fake.get(0x5580) & 0x3 != 0x3 || fake.get(0x7810) != 0xFFFF_FFFF {
        return TestResult::Fail("A0 offload_set wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_data_offload_set);

// ── Vector layout per board ─────────────────────────────────────────

fn smoke_aqc_data_vector_layout() -> TestResult {
    // aq_pci_probe: min(AQ_CFG_VECS_DEF 8, msix_irqs, CPUs) + PTP + link.
    let cases: [(&'static AqHwCaps, u32, u32); 5] = [
        (&HW_ATL_B0_CAPS_AQC107, 16, 10),
        (&HW_ATL_B0_CAPS_AQC107, 4, 6),
        (&HW_ATL_A0_CAPS_AQC107, 16, 6),
        (&HW_ATL2_CAPS_AQC113, 8, 10),
        (&HW_ATL2_CAPS_AQC113, 1, 3),
    ];
    for (caps, cpus, want) in cases {
        if aq_pci_probe_numvecs(caps, cpus) != want {
            return TestResult::Fail("aq_pci_probe numvecs wrong");
        }
    }
    let regs = || -> Arc<dyn RegIo + Send + Sync> { DataFake::new() };
    let start = |caps: &'static AqHwCaps, irqvecs: u32, irq_type: u32, cpus: u32| {
        let mut n = AqNicInner::new(
            AqHw::new(regs(), caps),
            &crate::hw_atl::b0::HW_ATL_OPS_B0,
            irqvecs,
        );
        n.aq_nic_cfg_start(irq_type, cpus, (0xFFFF, 0, 0), true);
        let c = &n.hw.cfg;
        (
            c.vecs,
            c.tc_mode,
            c.is_rss,
            c.link_irq_vec,
            c.num_rss_queues,
        )
    };
    // B0, 10 MSI-X vectors, 8 CPUs: vecs min(8, 8, 10 - 2) = 8 → 4-TC
    // mode, RSS on 8 queues, link vector 8.
    if start(&HW_ATL_B0_CAPS_AQC107, 10, 3, 8) != (8, AqTcMode::Tcs4, true, 8, 8) {
        return TestResult::Fail("B0 10-vector layout wrong");
    }
    // A0 (msix_irqs 4): probe asks 6; vecs min(8, 8, 6 - 2) = 4 → 8-TC
    // mode, link vector 4.
    if start(&HW_ATL_A0_CAPS_AQC107, 6, 3, 8) != (4, AqTcMode::Tcs8, true, 4, 4) {
        return TestResult::Fail("A0 6-vector layout wrong");
    }
    // A2 with 4 MSI vectors granted: vecs min(8, 8, 4 - 2) = 2, link 2.
    if start(&HW_ATL2_CAPS_AQC113, 4, 2, 8) != (2, AqTcMode::Tcs8, true, 2, 2) {
        return TestResult::Fail("A2 4-vector MSI layout wrong");
    }
    // Three vectors (one CPU): 3 > 2 → min(1, 1) = 1 → RSS off, one
    // vector, link vector = vecs = 1.
    if start(&HW_ATL2_CAPS_AQC113, 3, 3, 1) != (1, AqTcMode::Tcs8, false, 1, 1) {
        return TestResult::Fail("single-CPU layout wrong");
    }
    // INTx: one vector, no RSS, no link vector (1 <= PTP + service).
    if start(&HW_ATL_B0_CAPS_AQC107, 1, 1, 8) != (1, AqTcMode::Tcs8, false, 0, 1) {
        return TestResult::Fail("INTx layout wrong");
    }
    // Antigua with more than two TCs caps the vectors at 4.
    let mut n = AqNicInner::new(
        AqHw::new(regs(), &HW_ATL2_CAPS_AQC113),
        &crate::hw_atl2::hw::HW_ATL2_OPS,
        10,
    );
    n.hw.chip_features = crate::hw::ATL_HW_CHIP_ANTIGUA;
    n.hw.cfg.tcs = 4;
    n.aq_nic_cfg_update_num_vecs(8);
    if n.hw.cfg.vecs != 4 || n.hw.cfg.tc_mode != AqTcMode::Tcs8 {
        return TestResult::Fail("Antigua TC vector cap wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_data_vector_layout);

// ── netdev helpers ──────────────────────────────────────────────────

fn smoke_aqc_data_netdev_helpers() -> TestResult {
    use crate::netdev::{aq_ndev_offloads, netdev_pick_tx};
    use narf_net::vlan_reinsert;
    // Offload contract: B0 has HW_CSUM, RXCSUM, TSO + TSO6, CTAG_TX.
    let b0 = aq_ndev_offloads(HW_ATL_B0_CAPS_AQC107.hw_features);
    if !b0.tx_checksum || !b0.rx_checksum || b0.max_tso_bytes != 65536 || !b0.vlan_insert {
        return TestResult::Fail("B0 offload contract wrong");
    }
    // A0: no TSO6 (the contract has one IPv4+IPv6 TSO) and no CTAG_TX.
    let a0 = aq_ndev_offloads(HW_ATL_A0_CAPS_AQC107.hw_features);
    if !a0.tx_checksum || a0.max_tso_bytes != 0 || a0.vlan_insert {
        return TestResult::Fail("A0 offload contract wrong");
    }
    // Linux NETIF_F_*_BIT positions.
    if netif_f::LRO != 1 << 15 || netif_f::RXCSUM != 1 << 40 || netif_f::HW_VLAN_CTAG_RX != 1 << 8 {
        return TestResult::Fail("netif_f bit numbering is not Linux's");
    }
    // Header parse: IPv4 TCP (IHL 5, doff 8); inline-tagged IPv6 UDP.
    let i = aq_skb_info(&eth_ipv4_tcp(10));
    if (
        i.protocol,
        i.ipver,
        i.l4proto,
        i.network_header_len,
        i.tcp_hdrlen,
    ) != (0x0800, 4, 6, 20, 32)
    {
        return TestResult::Fail("IPv4 TCP header parse wrong");
    }
    let mut v6 = eth_ipv6_udp(10);
    let tagged = vlan_reinsert(&v6, 0x0123);
    let i = aq_skb_info(&tagged);
    if (i.protocol, i.ipver, i.l4proto, i.network_header_len) != (0x8100, 6, 17, 40) {
        return TestResult::Fail("tagged IPv6 UDP header parse wrong");
    }
    // vlan_reinsert puts 81 00 01 23 after the MAC addresses.
    if tagged.len() != v6.len() + 4 || tagged[12..18] != [0x81, 0x00, 0x01, 0x23, 0x86, 0xDD] {
        return TestResult::Fail("vlan_reinsert wrong");
    }
    v6.clear();
    // Queue pick: one queue → 0; 8 queues → the flow hash; TCs → the
    // range of priority 0's TC.
    let mut n = AqNicInner::new(
        AqHw::new(DataFake::new(), &HW_ATL_B0_CAPS_AQC107),
        &crate::hw_atl::b0::HW_ATL_OPS_B0,
        10,
    );
    let mut f = eth_ipv4_tcp(10);
    f[26..30].copy_from_slice(&[10, 0, 0, 1]);
    f[30..34].copy_from_slice(&[10, 0, 0, 2]);
    f[34..38].copy_from_slice(&[0x12, 0x34, 0x00, 0x50]);
    n.ndev.real_num_tx_queues = 1;
    if netdev_pick_tx(&n, &f) != 0 {
        return TestResult::Fail("single-queue pick != 0");
    }
    n.ndev.real_num_tx_queues = 8;
    if netdev_pick_tx(&n, &f) != narf_net::rss::tx_queue_for_frame(&f, 8) as u32 {
        return TestResult::Fail("8-queue pick is not the flow hash");
    }
    n.ndev.num_tc = 2;
    n.hw.cfg.prio_tc_map[0] = 1;
    n.ndev.tc_queue[1] = (4, 4);
    if netdev_pick_tx(&n, &f) != 4 + narf_net::rss::tx_queue_for_frame(&f, 4) as u32 {
        return TestResult::Fail("TC pick not inside the TC's queue range");
    }
    // A frame with no IP header still has one data descriptor.
    if aq_tx_chunks(0) != 1 || aq_tx_chunks(16384) != 1 || aq_tx_chunks(16385) != 2 {
        return TestResult::Fail("aq_tx_chunks boundaries wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_data_netdev_helpers);
