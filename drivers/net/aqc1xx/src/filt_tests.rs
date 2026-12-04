// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! RX-filter smokes (lane filt): `aq_filters.c`, the `hw_atl_b0.c` /
//! `hw_atl_a0.c` / `hw_atl2.c` filter ops (+ the hw_atl2 Action Resolver
//! Table), and the rx-mode paths of `aq_nic.c` / `aq_main.c`.
//!
//! Fixture discipline: every expected register image and errno below was
//! produced by **Linux's own code**, not by this port. Linux 7.4-rc5
//! `aq_filters.c`, `hw_atl/hw_atl_llh.c`, `hw_atl2/hw_atl2_llh.c` and the
//! filter functions of `hw_atl_b0.c`, `hw_atl_a0.c`, `hw_atl2.c`,
//! `aq_nic.c` (`aq_nic_set_packet_filter`, `aq_nic_set_multicast_list`,
//! `aq_nic_reserve_filter`) and `aq_main.c` (`aq_ndo_vlan_rx_{add,kill}_vid`)
//! were compiled with gcc over a zeroed fake register file (the ART
//! semaphore always granted) and driven through the same scenarios; the
//! tables are that run's output: every register the scenario wrote, with
//! its final value. Each smoke replays the scenario against this port over
//! the same kind of fake and requires the identical register image — no
//! register more, none less, every value equal.
//!
//! Every scenario starts from the same NIC (`nic()`): NTUPLE +
//! CTAG_FILTER on, 8 RSS queues × 1 TC, and on hw_atl2 the firmware filter
//! caps ART base 40 / count 64, L2 base 2, ethertype base 2 (14 filters,
//! tag top 7), L3v4 base 1 count 4, L3v6 base 0 count 2, L4 base 2
//! count 4, `prio_tc_map` 0,0,1,1,2,2,3,3, and the L3/L4 indices at -1
//! (as `hw_atl2_hw_reset` leaves them).

#![cfg(target_arch = "x86_64")]

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;
use narf_net::nic::{
    FlowExtFields, FlowHeader, FlowRule, FlowSpec, Ip4Header, Ip6Header, ETHER_FLOW, FLOW_EXT,
    FLOW_MAC_EXT, IPV4_FLOW, IPV4_USER_FLOW, SCTP_V6_FLOW, TCP_V4_FLOW, TCP_V6_FLOW, UDP_V4_FLOW,
    UDP_V6_FLOW,
};

use crate::filters::{
    aq_add_rxnfc_rule, aq_del_rxnfc_rule, aq_filters_vlan_offload_off, aq_get_rxnfc_all_rules,
    aq_get_rxnfc_count_all_rules, aq_get_rxnfc_rule, aq_ndo_vlan_rx_add_vid,
    aq_ndo_vlan_rx_kill_vid, AQ_RXNFC_CAPS,
};
use crate::hw::{
    netif_f, AqHw, AqHwCaps, AqHwPriv, AqResult, AqRxFilterType, HwOps, RegIo, AQ_HW_MC_MAX,
    IFF_ALLMULTI, IFF_BROADCAST, IFF_MULTICAST, IFF_PROMISC,
};
use crate::hw_atl::a0::HW_ATL_OPS_A0;
use crate::hw_atl::b0::HW_ATL_OPS_B0;
use crate::hw_atl2::hw::HW_ATL2_OPS;
use crate::hw_atl2::internal::hw_atl2_priv;
use crate::nic::AqNicInner;
use crate::pci::{HW_ATL2_CAPS_AQC113, HW_ATL_A0_CAPS_AQC107, HW_ATL_B0_CAPS_AQC107};

// ── The fake register file ─────────────────────────────────────────

/// `HW_ATL_GLB_CPU_SEM_ADR(HW_ATL2_FW_SM_ACT_RSLVR)` (0x3A0 + 3 * 4):
/// reads 1 (the semaphore is granted), as in the reference run.
const FAKE_SEM_ACT_RSLVR: u64 = 0x3AC;

/// Zeroed registers; remembers every register written.
struct Fake {
    regs: IrqSafeSpinLock<BTreeMap<u64, u32>>,
}

impl Fake {
    fn new() -> Self {
        Self {
            regs: IrqSafeSpinLock::new(BTreeMap::new()),
        }
    }

    fn reg(&self, off: u32) -> u32 {
        self.regs.lock().get(&u64::from(off)).copied().unwrap_or(0)
    }

    /// Exactly the written registers `expect` lists, with its values.
    fn image_is(&self, expect: &[(u32, u32)]) -> bool {
        let regs = self.regs.lock();
        regs.len() == expect.len()
            && regs
                .iter()
                .zip(expect)
                .all(|((a, v), (ea, ev))| *a == u64::from(*ea) && v == ev)
    }

    /// The unicast-filter enable bits (`0x5114 + 8 * i`, bit 31), i < 38.
    fn uc_enables(&self) -> u64 {
        (0..38u32).fold(0, |m, i| {
            if self.reg(0x5114 + 8 * i) & (1 << 31) != 0 {
                m | 1 << i
            } else {
                m
            }
        })
    }

    /// ART record `i` (`0x14000 + 0x10 * i`): tag, mask, action.
    fn art(&self, i: u32) -> [u32; 3] {
        let base = 0x14000 + 0x10 * i;
        [self.reg(base), self.reg(base + 4), self.reg(base + 8)]
    }
}

impl RegIo for Fake {
    fn read32(&self, off: u64) -> u32 {
        if off == FAKE_SEM_ACT_RSLVR {
            return 1;
        }
        self.regs.lock().get(&off).copied().unwrap_or(0)
    }

    fn write32(&self, off: u64, value: u32) {
        self.regs.lock().insert(off, value);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Chip {
    A0,
    B0,
    A2,
}

/// The NIC every scenario starts from (see the module header).
fn nic(chip: Chip) -> (Arc<Fake>, AqNicInner) {
    let fake = Arc::new(Fake::new());
    let regs: Arc<dyn RegIo + Send + Sync> = fake.clone();
    let (ops, caps): (&'static dyn HwOps, &'static AqHwCaps) = match chip {
        Chip::A0 => (&HW_ATL_OPS_A0, &HW_ATL_A0_CAPS_AQC107),
        Chip::B0 => (&HW_ATL_OPS_B0, &HW_ATL_B0_CAPS_AQC107),
        Chip::A2 => (&HW_ATL2_OPS, &HW_ATL2_CAPS_AQC113),
    };
    let mut n = AqNicInner::new(AqHw::new(regs, caps), ops, 1);
    n.ndev.features = netif_f::NTUPLE | netif_f::HW_VLAN_CTAG_FILTER;
    n.hw.cfg.num_rss_queues = 8;
    n.hw.cfg.tcs = 1;
    n.hw.cfg.prio_tc_map = [0, 0, 1, 1, 2, 2, 3, 3];
    if let AqHwPriv::Atl2(p) = &mut n.hw.priv_data {
        p.art_base_index = 40;
        p.art_count = 64;
        p.l2_filters_base_index = 2;
        p.l2_filter_count = 38;
        p.etype_filter_base_index = 2;
        p.etype_filter_count = 14;
        p.etype_filter_tag_top = 7;
        p.vlan_filter_base_index = 0;
        p.vlan_filter_count = 14;
        p.l3_v4_filter_base_index = 1;
        p.l3_v4_filter_count = 4;
        p.l3_v6_filter_base_index = 0;
        p.l3_v6_filter_count = 2;
        p.l4_filter_base_index = 2;
        p.l4_filter_count = 4;
        for f in p.l3l4_filters.iter_mut() {
            f.l3_index = -1;
            f.l4_index = -1;
        }
    }
    (fake, n)
}

fn a2_priv(n: &AqNicInner) -> &hw_atl2_priv {
    match &n.hw.priv_data {
        AqHwPriv::Atl2(p) => p,
        AqHwPriv::None => panic!("not an hw_atl2 NIC"),
    }
}

/// Linux's return convention: 0 or `-errno`.
fn rc(r: AqResult) -> i32 {
    match r {
        Ok(()) => 0,
        Err(e) => -e.errno(),
    }
}

/// `IFF_*` set of a 4-bit rx-mode index (PROMISC, ALLMULTI, MULTICAST,
/// BROADCAST).
fn rx_mode(pf: u32) -> u32 {
    [IFF_PROMISC, IFF_ALLMULTI, IFF_MULTICAST, IFF_BROADCAST]
        .iter()
        .enumerate()
        .filter(|(i, _)| pf & (1 << i) != 0)
        .fold(0, |f, (_, b)| f | b)
}

/// `01:00:5E:00:01:i`.
const fn mac(i: u8) -> [u8; 6] {
    [0x01, 0x00, 0x5E, 0x00, 0x01, i]
}

fn mc_table() -> [[u8; 6]; AQ_HW_MC_MAX] {
    core::array::from_fn(|i| mac(i as u8))
}

// ── ethtool rules (`struct ethtool_rx_flow_spec`, extended mode) ────

const NO_EXT: FlowExtFields = FlowExtFields {
    h_dest: [0; 6],
    vlan_etype: 0,
    vlan_tci: 0,
    data: [0; 8],
};

const fn tci(t: u16) -> FlowExtFields {
    FlowExtFields {
        vlan_tci: t,
        ..NO_EXT
    }
}

const fn ether(proto: u16) -> FlowHeader {
    FlowHeader::Ether {
        dst: [0; 6],
        src: [0; 6],
        proto,
    }
}

/// `ring_cookie` = `q`, or `RX_CLS_FLOW_DISC` for `q < 0`.
fn rule(
    loc: u16,
    q: i32,
    flow_type: u32,
    value: FlowHeader,
    mask: FlowHeader,
    ext: FlowExtFields,
    ext_mask: FlowExtFields,
) -> FlowRule {
    FlowRule {
        location: loc,
        queue: if q < 0 { 0 } else { q as u16 },
        drop: q < 0,
        spec: Some(FlowSpec {
            flow_type,
            value,
            mask,
            ext,
            ext_mask,
        }),
        ..FlowRule::default()
    }
}

/// `ETHER_FLOW`, ethertype with a full mask.
fn r_ether(loc: u16, proto: u16, q: i32) -> FlowRule {
    rule(
        loc,
        q,
        ETHER_FLOW,
        ether(proto),
        ether(0xFFFF),
        NO_EXT,
        NO_EXT,
    )
}

/// `ETHER_FLOW | FLOW_EXT` user-priority rule (`m_ext.vlan_tci` =
/// `VLAN_PRIO_MASK`).
fn r_prio(loc: u16, proto: u16, proto_mask: u16, t: u16, q: i32) -> FlowRule {
    rule(
        loc,
        q,
        ETHER_FLOW | FLOW_EXT,
        ether(proto),
        ether(proto_mask),
        tci(t),
        tci(0xE000),
    )
}

/// `ETHER_FLOW | FLOW_EXT` VLAN rule.
fn r_vlan(loc: u16, vid: u16, mask: u16, q: i32) -> FlowRule {
    rule(
        loc,
        q,
        ETHER_FLOW | FLOW_EXT,
        ether(0),
        ether(0),
        tci(vid),
        tci(mask),
    )
}

const fn full4(v: u32) -> [u8; 4] {
    if v != 0 {
        [0xFF; 4]
    } else {
        [0; 4]
    }
}

const fn full16(v: u16) -> u16 {
    if v != 0 {
        0xFFFF
    } else {
        0
    }
}

/// TCP / UDP / SCTP over IPv4.
#[allow(clippy::too_many_arguments)]
fn r_ip4(ft: u32, loc: u16, src: u32, dst: u32, sp: u16, dp: u16, tos: u8, q: i32) -> FlowRule {
    let value = Ip4Header {
        src: src.to_be_bytes(),
        dst: dst.to_be_bytes(),
        src_port: sp,
        dst_port: dp,
        tos,
        ..Ip4Header::default()
    };
    let mask = Ip4Header {
        src: full4(src),
        dst: full4(dst),
        src_port: full16(sp),
        dst_port: full16(dp),
        ..Ip4Header::default()
    };
    rule(
        loc,
        q,
        ft,
        FlowHeader::Ip4(value),
        FlowHeader::Ip4(mask),
        NO_EXT,
        NO_EXT,
    )
}

/// `IP_USER_FLOW` with `ip_ver` `ETH_RX_NFC_IP4` and `proto`.
fn r_usr4(loc: u16, src: u32, dst: u32, proto: u8, q: i32) -> FlowRule {
    let value = Ip4Header {
        src: src.to_be_bytes(),
        dst: dst.to_be_bytes(),
        ip_ver: 1,
        proto,
        ..Ip4Header::default()
    };
    let mask = Ip4Header {
        src: full4(src),
        dst: full4(dst),
        proto: if proto != 0 { 0xFF } else { 0 },
        ..Ip4Header::default()
    };
    rule(
        loc,
        q,
        IPV4_USER_FLOW,
        FlowHeader::Ip4(value),
        FlowHeader::Ip4(mask),
        NO_EXT,
        NO_EXT,
    )
}

fn v6(w: [u32; 4]) -> [u8; 16] {
    let mut b = [0u8; 16];
    for (i, w) in w.iter().enumerate() {
        b[4 * i..4 * i + 4].copy_from_slice(&w.to_be_bytes());
    }
    b
}

/// TCP / UDP / SCTP over IPv6, full address masks.
fn r_ip6(ft: u32, loc: u16, src: [u32; 4], dst: [u32; 4], sp: u16, dp: u16, q: i32) -> FlowRule {
    let value = Ip6Header {
        src: v6(src),
        dst: v6(dst),
        src_port: sp,
        dst_port: dp,
        ..Ip6Header::default()
    };
    let mask = Ip6Header {
        src: [0xFF; 16],
        dst: [0xFF; 16],
        src_port: full16(sp),
        dst_port: full16(dp),
        ..Ip6Header::default()
    };
    rule(
        loc,
        q,
        ft,
        FlowHeader::Ip6(value),
        FlowHeader::Ip6(mask),
        NO_EXT,
        NO_EXT,
    )
}

/// 2001:db8::1 / 2001:db8::2.
const V6_A: [u32; 4] = [0x2001_0DB8, 0, 0, 1];
const V6_B: [u32; 4] = [0x2001_0DB8, 0, 0, 2];
/// 2001:db8::1234:5678 — byte 12 of `h_u` (`tcp_ip4_spec.tos`) is 0x12.
const V6_TOS_ALIAS: [u32; 4] = [0x2001_0DB8, 0, 0, 0x1234_5678];
const IPPROTO_ICMP: u8 = 1;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const ETH_P_8021Q: u16 = 0x8100;

fn add(n: &mut AqNicInner, r: &FlowRule) -> i32 {
    rc(aq_add_rxnfc_rule(n, r))
}

fn del(n: &mut AqNicInner, loc: u32) -> i32 {
    rc(aq_del_rxnfc_rule(n, loc))
}

fn add_vid(n: &mut AqNicInner, vid: u16) -> i32 {
    rc(aq_ndo_vlan_rx_add_vid(n, ETH_P_8021Q, vid))
}

fn kill_vid(n: &mut AqNicInner, vid: u16) -> i32 {
    rc(aq_ndo_vlan_rx_kill_vid(n, ETH_P_8021Q, vid))
}

// ── Reference data (Linux 7.4-rc5 run, see the module header) ──────

/// `hw_atl_b0_hw_packet_filter_set` for every (`IFF_*` combination, `is_vlan_force_promisc`,
/// DMA-network loopback): `0x5100`, `0x5280`, `0x5250`, `0x5270`, unicast-enable mask.
/// (`IFF_*`, vlan force promisc, DMA-net loopback, 0x5100, 0x5280, 0x5250, 0x5270, uc mask).
type PfB0Row = (u32, bool, bool, u32, u32, u32, u32, u64);
const PF_B0: [PfB0Row; 64] = [
    (0, false, false, 0x0, 0x0, 0x0, 0x0, 0x6),
    (0, false, true, 0x8, 0x2, 0x0, 0x0, 0x6),
    (0, true, false, 0x0, 0x2, 0x0, 0x0, 0x6),
    (0, true, true, 0x8, 0x2, 0x0, 0x0, 0x6),
    (1, false, false, 0x8, 0x2, 0x0, 0x0, 0x6),
    (1, false, true, 0x8, 0x2, 0x0, 0x0, 0x6),
    (1, true, false, 0x8, 0x2, 0x0, 0x0, 0x6),
    (1, true, true, 0x8, 0x2, 0x0, 0x0, 0x6),
    (2, false, false, 0x0, 0x0, 0x0, 0x0, 0x6),
    (2, false, true, 0x8, 0x2, 0x0, 0x0, 0x6),
    (2, true, false, 0x0, 0x2, 0x0, 0x0, 0x6),
    (2, true, true, 0x8, 0x2, 0x0, 0x0, 0x6),
    (3, false, false, 0x8, 0x2, 0x0, 0x0, 0x6),
    (3, false, true, 0x8, 0x2, 0x0, 0x0, 0x6),
    (3, true, false, 0x8, 0x2, 0x0, 0x0, 0x6),
    (3, true, true, 0x8, 0x2, 0x0, 0x0, 0x6),
    (4, false, false, 0x0, 0x0, 0x0, 0x0, 0x6),
    (4, false, true, 0x8, 0x2, 0x0, 0x0, 0x6),
    (4, true, false, 0x0, 0x2, 0x0, 0x0, 0x6),
    (4, true, true, 0x8, 0x2, 0x0, 0x0, 0x6),
    (5, false, false, 0x8, 0x2, 0x0, 0x0, 0x6),
    (5, false, true, 0x8, 0x2, 0x0, 0x0, 0x6),
    (5, true, false, 0x8, 0x2, 0x0, 0x0, 0x6),
    (5, true, true, 0x8, 0x2, 0x0, 0x0, 0x6),
    (6, false, false, 0x0, 0x0, 0x80000000, 0x4000, 0x6),
    (6, false, true, 0x8, 0x2, 0x80000000, 0x4000, 0x6),
    (6, true, false, 0x0, 0x2, 0x80000000, 0x4000, 0x6),
    (6, true, true, 0x8, 0x2, 0x80000000, 0x4000, 0x6),
    (7, false, false, 0x8, 0x2, 0x80000000, 0x4000, 0x6),
    (7, false, true, 0x8, 0x2, 0x80000000, 0x4000, 0x6),
    (7, true, false, 0x8, 0x2, 0x80000000, 0x4000, 0x6),
    (7, true, true, 0x8, 0x2, 0x80000000, 0x4000, 0x6),
    (8, false, false, 0x1, 0x0, 0x0, 0x0, 0x6),
    (8, false, true, 0x9, 0x2, 0x0, 0x0, 0x6),
    (8, true, false, 0x1, 0x2, 0x0, 0x0, 0x6),
    (8, true, true, 0x9, 0x2, 0x0, 0x0, 0x6),
    (9, false, false, 0x9, 0x2, 0x0, 0x0, 0x6),
    (9, false, true, 0x9, 0x2, 0x0, 0x0, 0x6),
    (9, true, false, 0x9, 0x2, 0x0, 0x0, 0x6),
    (9, true, true, 0x9, 0x2, 0x0, 0x0, 0x6),
    (10, false, false, 0x1, 0x0, 0x0, 0x0, 0x6),
    (10, false, true, 0x9, 0x2, 0x0, 0x0, 0x6),
    (10, true, false, 0x1, 0x2, 0x0, 0x0, 0x6),
    (10, true, true, 0x9, 0x2, 0x0, 0x0, 0x6),
    (11, false, false, 0x9, 0x2, 0x0, 0x0, 0x6),
    (11, false, true, 0x9, 0x2, 0x0, 0x0, 0x6),
    (11, true, false, 0x9, 0x2, 0x0, 0x0, 0x6),
    (11, true, true, 0x9, 0x2, 0x0, 0x0, 0x6),
    (12, false, false, 0x1, 0x0, 0x0, 0x0, 0x6),
    (12, false, true, 0x9, 0x2, 0x0, 0x0, 0x6),
    (12, true, false, 0x1, 0x2, 0x0, 0x0, 0x6),
    (12, true, true, 0x9, 0x2, 0x0, 0x0, 0x6),
    (13, false, false, 0x9, 0x2, 0x0, 0x0, 0x6),
    (13, false, true, 0x9, 0x2, 0x0, 0x0, 0x6),
    (13, true, false, 0x9, 0x2, 0x0, 0x0, 0x6),
    (13, true, true, 0x9, 0x2, 0x0, 0x0, 0x6),
    (14, false, false, 0x1, 0x0, 0x80000000, 0x4000, 0x6),
    (14, false, true, 0x9, 0x2, 0x80000000, 0x4000, 0x6),
    (14, true, false, 0x1, 0x2, 0x80000000, 0x4000, 0x6),
    (14, true, true, 0x9, 0x2, 0x80000000, 0x4000, 0x6),
    (15, false, false, 0x9, 0x2, 0x80000000, 0x4000, 0x6),
    (15, false, true, 0x9, 0x2, 0x80000000, 0x4000, 0x6),
    (15, true, false, 0x9, 0x2, 0x80000000, 0x4000, 0x6),
    (15, true, true, 0x9, 0x2, 0x80000000, 0x4000, 0x6),
];
/// `hw_atl_a0_hw_packet_filter_set`: `0x5100`, `0x5250`, `is_mc_list_enabled`, `0x5270`, unicast-enable mask.
const PF_A0: [(u32, u32, u32, bool, u32, u64); 16] = [
    (0, 0x0, 0x0, false, 0x0, 0x0),
    (1, 0x8, 0x0, false, 0x0, 0x0),
    (2, 0x0, 0x0, false, 0x0, 0x0),
    (3, 0x8, 0x0, false, 0x0, 0x0),
    (4, 0x0, 0x80000000, true, 0x0, 0x6),
    (5, 0x8, 0x80000000, true, 0x0, 0x6),
    (6, 0x0, 0x80000000, true, 0x0, 0x6),
    (7, 0x8, 0x80000000, true, 0x0, 0x6),
    (8, 0x1, 0x0, false, 0x0, 0x0),
    (9, 0x9, 0x0, false, 0x0, 0x0),
    (10, 0x1, 0x0, false, 0x0, 0x0),
    (11, 0x9, 0x0, false, 0x0, 0x0),
    (12, 0x1, 0x80000000, true, 0x0, 0x6),
    (13, 0x9, 0x80000000, true, 0x0, 0x6),
    (14, 0x1, 0x80000000, true, 0x0, 0x6),
    (15, 0x9, 0x80000000, true, 0x0, 0x6),
];
/// `hw_atl2_hw_packet_filter_set`: the B0 registers plus ART records 40 and 41 (tag, mask, action).
/// (`IFF_*`, vlan force promisc, B0 registers…, uc mask, ART records 40/41).
type PfA2Row = (u32, bool, u32, u32, u32, u32, u64, [u32; 6]);
const PF_A2: [PfA2Row; 32] = [
    (
        0,
        false,
        0x0,
        0x0,
        0x0,
        0x0,
        0x6,
        [0x0, 0x7F, 0x1, 0x0, 0x7C00, 0x1],
    ),
    (
        0,
        true,
        0x0,
        0x2,
        0x0,
        0x0,
        0x6,
        [0x0, 0x7F, 0x1, 0x0, 0x7C00, 0x1],
    ),
    (
        1,
        false,
        0x8,
        0x2,
        0x0,
        0x0,
        0x6,
        [0x0, 0x7F, 0x0, 0x0, 0x7C00, 0x0],
    ),
    (
        1,
        true,
        0x8,
        0x2,
        0x0,
        0x0,
        0x6,
        [0x0, 0x7F, 0x0, 0x0, 0x7C00, 0x0],
    ),
    (
        2,
        false,
        0x0,
        0x0,
        0x0,
        0x0,
        0x6,
        [0x0, 0x7F, 0x1, 0x0, 0x7C00, 0x1],
    ),
    (
        2,
        true,
        0x0,
        0x2,
        0x0,
        0x0,
        0x6,
        [0x0, 0x7F, 0x1, 0x0, 0x7C00, 0x1],
    ),
    (
        3,
        false,
        0x8,
        0x2,
        0x0,
        0x0,
        0x6,
        [0x0, 0x7F, 0x0, 0x0, 0x7C00, 0x0],
    ),
    (
        3,
        true,
        0x8,
        0x2,
        0x0,
        0x0,
        0x6,
        [0x0, 0x7F, 0x0, 0x0, 0x7C00, 0x0],
    ),
    (
        4,
        false,
        0x0,
        0x0,
        0x0,
        0x0,
        0x6,
        [0x0, 0x7F, 0x1, 0x0, 0x7C00, 0x1],
    ),
    (
        4,
        true,
        0x0,
        0x2,
        0x0,
        0x0,
        0x6,
        [0x0, 0x7F, 0x1, 0x0, 0x7C00, 0x1],
    ),
    (
        5,
        false,
        0x8,
        0x2,
        0x0,
        0x0,
        0x6,
        [0x0, 0x7F, 0x0, 0x0, 0x7C00, 0x0],
    ),
    (
        5,
        true,
        0x8,
        0x2,
        0x0,
        0x0,
        0x6,
        [0x0, 0x7F, 0x0, 0x0, 0x7C00, 0x0],
    ),
    (
        6,
        false,
        0x0,
        0x0,
        0x80000000,
        0x4000,
        0x6,
        [0x0, 0x7F, 0x1, 0x0, 0x7C00, 0x1],
    ),
    (
        6,
        true,
        0x0,
        0x2,
        0x80000000,
        0x4000,
        0x6,
        [0x0, 0x7F, 0x1, 0x0, 0x7C00, 0x1],
    ),
    (
        7,
        false,
        0x8,
        0x2,
        0x80000000,
        0x4000,
        0x6,
        [0x0, 0x7F, 0x0, 0x0, 0x7C00, 0x0],
    ),
    (
        7,
        true,
        0x8,
        0x2,
        0x80000000,
        0x4000,
        0x6,
        [0x0, 0x7F, 0x0, 0x0, 0x7C00, 0x0],
    ),
    (
        8,
        false,
        0x1,
        0x0,
        0x0,
        0x0,
        0x6,
        [0x0, 0x7F, 0x1, 0x0, 0x7C00, 0x1],
    ),
    (
        8,
        true,
        0x1,
        0x2,
        0x0,
        0x0,
        0x6,
        [0x0, 0x7F, 0x1, 0x0, 0x7C00, 0x1],
    ),
    (
        9,
        false,
        0x9,
        0x2,
        0x0,
        0x0,
        0x6,
        [0x0, 0x7F, 0x0, 0x0, 0x7C00, 0x0],
    ),
    (
        9,
        true,
        0x9,
        0x2,
        0x0,
        0x0,
        0x6,
        [0x0, 0x7F, 0x0, 0x0, 0x7C00, 0x0],
    ),
    (
        10,
        false,
        0x1,
        0x0,
        0x0,
        0x0,
        0x6,
        [0x0, 0x7F, 0x1, 0x0, 0x7C00, 0x1],
    ),
    (
        10,
        true,
        0x1,
        0x2,
        0x0,
        0x0,
        0x6,
        [0x0, 0x7F, 0x1, 0x0, 0x7C00, 0x1],
    ),
    (
        11,
        false,
        0x9,
        0x2,
        0x0,
        0x0,
        0x6,
        [0x0, 0x7F, 0x0, 0x0, 0x7C00, 0x0],
    ),
    (
        11,
        true,
        0x9,
        0x2,
        0x0,
        0x0,
        0x6,
        [0x0, 0x7F, 0x0, 0x0, 0x7C00, 0x0],
    ),
    (
        12,
        false,
        0x1,
        0x0,
        0x0,
        0x0,
        0x6,
        [0x0, 0x7F, 0x1, 0x0, 0x7C00, 0x1],
    ),
    (
        12,
        true,
        0x1,
        0x2,
        0x0,
        0x0,
        0x6,
        [0x0, 0x7F, 0x1, 0x0, 0x7C00, 0x1],
    ),
    (
        13,
        false,
        0x9,
        0x2,
        0x0,
        0x0,
        0x6,
        [0x0, 0x7F, 0x0, 0x0, 0x7C00, 0x0],
    ),
    (
        13,
        true,
        0x9,
        0x2,
        0x0,
        0x0,
        0x6,
        [0x0, 0x7F, 0x0, 0x0, 0x7C00, 0x0],
    ),
    (
        14,
        false,
        0x1,
        0x0,
        0x80000000,
        0x4000,
        0x6,
        [0x0, 0x7F, 0x1, 0x0, 0x7C00, 0x1],
    ),
    (
        14,
        true,
        0x1,
        0x2,
        0x80000000,
        0x4000,
        0x6,
        [0x0, 0x7F, 0x1, 0x0, 0x7C00, 0x1],
    ),
    (
        15,
        false,
        0x9,
        0x2,
        0x80000000,
        0x4000,
        0x6,
        [0x0, 0x7F, 0x0, 0x0, 0x7C00, 0x0],
    ),
    (
        15,
        true,
        0x9,
        0x2,
        0x80000000,
        0x4000,
        0x6,
        [0x0, 0x7F, 0x0, 0x0, 0x7C00, 0x0],
    ),
];
/// Register image after `mc_b0`.
const MAP_MC_B0: &[(u32, u32)] = &[
    (0x5118, 0x5E000100),
    (0x511C, 0x80000100),
    (0x5120, 0x5E000101),
    (0x5124, 0x80000100),
    (0x5128, 0x5E000102),
    (0x512C, 0x80000100),
];
/// Register image after `mc_b0_over`.
const MAP_MC_B0_OVER: &[(u32, u32)] = &[];
/// Register image after `mc_a0`.
const MAP_MC_A0: &[(u32, u32)] = &[
    (0x5118, 0x5E000100),
    (0x511C, 0x100),
    (0x5120, 0x5E000101),
    (0x5124, 0x100),
];
/// Register image after `mc_a2`.
const MAP_MC_A2: &[(u32, u32)] = &[
    (0x5128, 0x5E000100),
    (0x512C, 0x80400100),
    (0x5130, 0x5E000101),
    (0x5134, 0x80400100),
    (0x5138, 0x5E000102),
    (0x513C, 0x80400100),
];
/// Register image after `b0_l2`.
const MAP_B0_L2: &[(u32, u32)] = &[(0x5300, 0xA02188F7), (0x5304, 0xD4000800)];
/// Register image after `b0_l2_l3v4`.
const MAP_B0_L2_L3V4: &[(u32, u32)] = &[
    (0x5300, 0xA02188F7),
    (0x5304, 0xD4000800),
    (0x5384, 0xBE810300),
    (0x5388, 0x90000000),
    (0x53B4, 0xA000001),
    (0x53B8, 0x0),
    (0x53D4, 0xA000002),
    (0x53D8, 0xC0A80001),
    (0x5404, 0x3E8),
    (0x5424, 0x50),
];
/// Register image after `b0_after_del`.
const MAP_B0_AFTER_DEL: &[(u32, u32)] = &[
    (0x5300, 0x20210000),
    (0x5304, 0xD4000800),
    (0x5384, 0x0),
    (0x5388, 0x90000000),
    (0x53B4, 0x0),
    (0x53B8, 0x0),
    (0x53D4, 0x0),
    (0x53D8, 0xC0A80001),
    (0x5404, 0x0),
    (0x5424, 0x0),
];
/// Register image after `b0_l3v6`.
const MAP_B0_L3V6: &[(u32, u32)] = &[
    (0x5390, 0xFE810101),
    (0x5394, 0x0),
    (0x5398, 0x0),
    (0x539C, 0x0),
    (0x53C0, 0x1),
    (0x53C4, 0x0),
    (0x53C8, 0x0),
    (0x53CC, 0x20010DB8),
    (0x53E0, 0x2),
    (0x53E4, 0x0),
    (0x53E8, 0x0),
    (0x53EC, 0x20010DB8),
    (0x5410, 0x1388),
    (0x5430, 0x35),
];
/// Register image after `b0_vlan_2`.
const MAP_B0_VLAN_2: &[(u32, u32)] = &[(0x5280, 0x0), (0x5290, 0x80010064), (0x5294, 0x800100C8)];
/// Register image after `b0_vlan_rule`.
const MAP_B0_VLAN_RULE: &[(u32, u32)] = &[
    (0x5280, 0x0),
    (0x5290, 0x80010064),
    (0x5294, 0x100C8),
    (0x529C, 0x905100C8),
];
/// Register image after `b0_vlan_kill`.
const MAP_B0_VLAN_KILL: &[(u32, u32)] = &[
    (0x5280, 0x0),
    (0x5290, 0x80010064),
    (0x5294, 0x100C8),
    (0x529C, 0x5100C8),
];
/// Register image after `b0_vlan_none`.
const MAP_B0_VLAN_NONE: &[(u32, u32)] = &[
    (0x5280, 0x2),
    (0x5290, 0x10064),
    (0x5294, 0x100C8),
    (0x529C, 0x5100C8),
];
/// Register image after `vlan16`.
const MAP_VLAN16: &[(u32, u32)] = &[
    (0x5280, 0x0),
    (0x5290, 0x8001000A),
    (0x5294, 0x80010014),
    (0x5298, 0x8001001E),
    (0x529C, 0x80010028),
    (0x52A0, 0x80010032),
    (0x52A4, 0x8001003C),
    (0x52A8, 0x80010046),
    (0x52AC, 0x80010050),
    (0x52B0, 0x8001005A),
    (0x52B4, 0x80010064),
    (0x52B8, 0x8001006E),
    (0x52BC, 0x80010078),
    (0x52C0, 0x80010082),
    (0x52C4, 0x8001008C),
    (0x52C8, 0x80010096),
    (0x52CC, 0x800100A0),
];
/// Register image after `vlan17`.
const MAP_VLAN17: &[(u32, u32)] = &[
    (0x5280, 0x2),
    (0x5290, 0x8001000A),
    (0x5294, 0x80010014),
    (0x5298, 0x8001001E),
    (0x529C, 0x80010028),
    (0x52A0, 0x80010032),
    (0x52A4, 0x8001003C),
    (0x52A8, 0x80010046),
    (0x52AC, 0x80010050),
    (0x52B0, 0x8001005A),
    (0x52B4, 0x80010064),
    (0x52B8, 0x8001006E),
    (0x52BC, 0x80010078),
    (0x52C0, 0x80010082),
    (0x52C4, 0x8001008C),
    (0x52C8, 0x80010096),
    (0x52CC, 0x800100A0),
];
/// Register image after `vlan_off`.
const MAP_VLAN_OFF: &[(u32, u32)] = &[(0x5280, 0x2), (0x5290, 0x10007)];
/// Register image after `e_state`.
const MAP_E_STATE: &[(u32, u32)] = &[
    (0x5300, 0xA0110806),
    (0x5380, 0xBE810701),
    (0x5384, 0x90810100),
    (0x53B0, 0x1),
    (0x53B4, 0x0),
    (0x53D0, 0x2),
    (0x53D4, 0xA000001),
    (0x5400, 0x3),
    (0x5420, 0x4),
];
/// Register image after `a0_l3`.
const MAP_A0_L3: &[(u32, u32)] = &[
    (0x5394, 0xA6810201),
    (0x53C4, 0xA000001),
    (0x53E4, 0x0),
    (0x5434, 0x12B5),
];
/// Register image after `a2_init`.
const MAP_A2_INIT: &[(u32, u32)] = &[
    (0x3AC, 0x1),
    (0x50F0, 0x1),
    (0x5124, 0x400000),
    (0x6500, 0x800000),
    (0x6FF0, 0x1FE0),
    (0x14280, 0x0),
    (0x14284, 0x7F),
    (0x14288, 0x1),
    (0x14290, 0x0),
    (0x14294, 0x7C00),
    (0x14298, 0x1),
    (0x14600, 0x0),
    (0x14604, 0xE0000000),
    (0x14608, 0x181),
    (0x14610, 0x20000000),
    (0x14614, 0xE0000000),
    (0x14618, 0x181),
    (0x14620, 0x40000000),
    (0x14624, 0xE0000000),
    (0x14628, 0x185),
    (0x14630, 0x60000000),
    (0x14634, 0xE0000000),
    (0x14638, 0x185),
    (0x14640, 0x80000000),
    (0x14644, 0xE0000000),
    (0x14648, 0x189),
    (0x14650, 0xA0000000),
    (0x14654, 0xE0000000),
    (0x14658, 0x189),
    (0x14660, 0xC0000000),
    (0x14664, 0xE0000000),
    (0x14668, 0x18D),
    (0x14670, 0xE0000000),
    (0x14674, 0xE0000000),
    (0x14678, 0x18D),
];
/// Register image after `a2_l2`.
const MAP_A2_L2: &[(u32, u32)] = &[
    (0x3AC, 0x1),
    (0x5308, 0xA02188F7),
    (0x530C, 0xA02188CC),
    (0x5310, 0x80000806),
    (0x5314, 0xEC418100),
    (0x5348, 0x1),
    (0x534C, 0x1),
    (0x5350, 0x2),
    (0x5354, 0x3),
    (0x14400, 0x80),
    (0x14404, 0x380),
    (0x14408, 0x109),
    (0x14410, 0x80),
    (0x14414, 0x380),
    (0x14418, 0x109),
    (0x14420, 0x100),
    (0x14424, 0x380),
    (0x14428, 0x1),
    (0x14430, 0x60000180),
    (0x14434, 0xE0000380),
    (0x14438, 0x111),
];
/// Register image after `a2_l2_del`.
const MAP_A2_L2_DEL: &[(u32, u32)] = &[
    (0x3AC, 0x1),
    (0x5308, 0x20210000),
    (0x530C, 0xA02188CC),
    (0x5310, 0x80000806),
    (0x5314, 0xEC418100),
    (0x5348, 0x1),
    (0x534C, 0x1),
    (0x5350, 0x2),
    (0x5354, 0x3),
    (0x14400, 0x0),
    (0x14404, 0x0),
    (0x14408, 0x0),
    (0x14410, 0x80),
    (0x14414, 0x380),
    (0x14418, 0x109),
    (0x14420, 0x100),
    (0x14424, 0x380),
    (0x14428, 0x1),
    (0x14430, 0x60000180),
    (0x14434, 0xE0000380),
    (0x14438, 0x111),
];
/// Register image after `a2_l3v4`.
const MAP_A2_L3V4: &[(u32, u32)] = &[
    (0x3AC, 0x1),
    (0x5428, 0x50),
    (0x6464, 0xA000001),
    (0x6468, 0xA000001),
    (0x64E4, 0xA000002),
    (0x64E8, 0xA000003),
    (0x6504, 0x62F),
    (0x6508, 0x63F),
    (0x6528, 0x33),
    (0x14300, 0x610000),
    (0x14304, 0xE38000),
    (0x14308, 0x10D),
    (0x14310, 0x618000),
    (0x14314, 0xE38000),
    (0x14318, 0x1),
];
/// Register image after `a2_l3v4_del`.
const MAP_A2_L3V4_DEL: &[(u32, u32)] = &[
    (0x3AC, 0x1),
    (0x5428, 0x50),
    (0x6464, 0xA000001),
    (0x6468, 0xA000001),
    (0x64E4, 0xA000002),
    (0x64E8, 0xA000003),
    (0x6504, 0x0),
    (0x6508, 0x63F),
    (0x6528, 0x33),
    (0x14300, 0x0),
    (0x14304, 0x0),
    (0x14308, 0x0),
    (0x14310, 0x618000),
    (0x14314, 0xE38000),
    (0x14318, 0x1),
];
/// Register image after `a2_l3v6`.
const MAP_A2_L3V6: &[(u32, u32)] = &[
    (0x3AC, 0x1),
    (0x5428, 0x26AB),
    (0x6400, 0x1),
    (0x6404, 0x0),
    (0x6408, 0x0),
    (0x640C, 0x20010DB8),
    (0x6480, 0x2),
    (0x6484, 0x0),
    (0x6488, 0x0),
    (0x648C, 0x20010DB8),
    (0x6500, 0x841F0000),
    (0x6528, 0x33),
    (0x14340, 0x640000),
    (0x14344, 0xFC0000),
    (0x14348, 0x119),
];
/// Register image after `a2_vlan`.
const MAP_A2_VLAN: &[(u32, u32)] = &[
    (0x3AC, 0x1),
    (0x5280, 0x0),
    (0x5290, 0x80011064),
    (0x5294, 0x110C8),
    (0x529C, 0x905150C8),
    (0x14290, 0x0),
    (0x14294, 0x7C00),
    (0x14298, 0x1),
    (0x14500, 0x0),
    (0x14504, 0x0),
    (0x14508, 0x0),
    (0x14510, 0x0),
    (0x14514, 0x0),
    (0x14518, 0x0),
    (0x14520, 0x0),
    (0x14524, 0x0),
    (0x14528, 0x0),
    (0x14530, 0x1400),
    (0x14534, 0x3C00),
    (0x14538, 0x115),
    (0x14540, 0x0),
    (0x14544, 0x0),
    (0x14548, 0x0),
    (0x14550, 0x0),
    (0x14554, 0x0),
    (0x14558, 0x0),
    (0x14560, 0x0),
    (0x14564, 0x0),
    (0x14568, 0x0),
    (0x14570, 0x0),
    (0x14574, 0x0),
    (0x14578, 0x0),
    (0x14580, 0x0),
    (0x14584, 0x0),
    (0x14588, 0x0),
    (0x14590, 0x0),
    (0x14594, 0x0),
    (0x14598, 0x0),
    (0x145A0, 0x0),
    (0x145A4, 0x0),
    (0x145A8, 0x0),
    (0x145B0, 0x0),
    (0x145B4, 0x0),
    (0x145B8, 0x0),
    (0x145C0, 0x0),
    (0x145C4, 0x0),
    (0x145C8, 0x0),
    (0x145D0, 0x0),
    (0x145D4, 0x0),
    (0x145D8, 0x0),
    (0x145E0, 0x0),
    (0x145E4, 0x0),
    (0x145E8, 0x0),
    (0x145F0, 0x0),
    (0x145F4, 0x0),
    (0x145F8, 0x0),
];

// ── rx mode ─────────────────────────────────────────────────────────

fn smoke_aqc_filt_packet_filter_b0_every_rx_mode() -> TestResult {
    for &(pf, force, lb, r5100, r5280, r5250, r5270, uc) in PF_B0.iter() {
        let (fake, mut n) = nic(Chip::B0);
        n.hw.cfg.is_mc_list_enabled = true;
        n.hw.cfg.mc_list_count = 2;
        n.hw.cfg.is_vlan_force_promisc = force;
        // BIT(AQ_HW_LOOPBACK_DMA_NET).
        n.hw.cfg.priv_flags = if lb { 1 << 2 } else { 0 };
        if crate::hw_atl::b0::filter::hw_atl_b0_hw_packet_filter_set(&mut n.hw, rx_mode(pf))
            .is_err()
        {
            return TestResult::Fail("B0 packet filter refused a rx mode");
        }
        if fake.reg(0x5100) != r5100 {
            return TestResult::Fail("B0 0x5100 (promisc / broadcast) differs from Linux");
        }
        if fake.reg(0x5280) != r5280 {
            return TestResult::Fail("B0 0x5280 (VLAN promisc) differs from Linux");
        }
        if fake.reg(0x5250) != r5250 || fake.reg(0x5270) != r5270 {
            return TestResult::Fail("B0 multicast filter / accept-all differs from Linux");
        }
        if fake.uc_enables() != uc {
            return TestResult::Fail("B0 unicast filter enables differ from Linux");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_filt_packet_filter_b0_every_rx_mode
);

fn smoke_aqc_filt_packet_filter_a0_a2_every_rx_mode() -> TestResult {
    for &(pf, r5100, r5250, mc_en, r5270, uc) in PF_A0.iter() {
        let (fake, mut n) = nic(Chip::A0);
        n.hw.cfg.mc_list_count = 2;
        if crate::hw_atl::a0::hw_atl_a0_hw_packet_filter_set(&mut n.hw, rx_mode(pf)).is_err() {
            return TestResult::Fail("A0 packet filter refused a rx mode");
        }
        if fake.reg(0x5100) != r5100 || fake.reg(0x5250) != r5250 || fake.reg(0x5270) != r5270 {
            return TestResult::Fail("A0 rx-mode registers differ from Linux");
        }
        if n.hw.cfg.is_mc_list_enabled != mc_en || fake.uc_enables() != uc {
            return TestResult::Fail("A0 is_mc_list_enabled / unicast enables differ from Linux");
        }
    }
    for &(pf, force, r5100, r5280, r5250, r5270, uc, art) in PF_A2.iter() {
        let (fake, mut n) = nic(Chip::A2);
        n.hw.cfg.is_mc_list_enabled = true;
        n.hw.cfg.mc_list_count = 2;
        n.hw.cfg.is_vlan_force_promisc = force;
        if crate::hw_atl2::hw::filter::hw_atl2_hw_packet_filter_set(&mut n.hw, rx_mode(pf)).is_err()
        {
            return TestResult::Fail("A2 packet filter refused a rx mode");
        }
        if fake.reg(0x5100) != r5100
            || fake.reg(0x5280) != r5280
            || fake.reg(0x5250) != r5250
            || fake.reg(0x5270) != r5270
            || fake.uc_enables() != uc
        {
            return TestResult::Fail("A2 rx-mode registers differ from Linux");
        }
        let (l2, vlan) = (fake.art(40), fake.art(41));
        if l2 != [art[0], art[1], art[2]] {
            return TestResult::Fail("A2 L2-promisc-off ART record differs from Linux");
        }
        if vlan != [art[3], art[4], art[5]] {
            return TestResult::Fail("A2 VLAN-promisc-off ART record differs from Linux");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_filt_packet_filter_a0_a2_every_rx_mode
);

fn smoke_aqc_filt_multicast_lists_and_overflow() -> TestResult {
    let ar = mc_table();

    let (fake, mut n) = nic(Chip::B0);
    n.hw.cfg.is_mc_list_enabled = true;
    let r = crate::hw_atl::b0::filter::hw_atl_b0_hw_multicast_list_set(&mut n.hw, &ar, 3);
    if rc(r) != 0 || n.hw.cfg.mc_list_count != 3 || !fake.image_is(MAP_MC_B0) {
        return TestResult::Fail("B0 multicast list of 3 differs from Linux");
    }
    // More than HW_ATL_B0_MAC_MAX - MIN addresses: -EBADRQC, nothing written.
    let (fake, mut n) = nic(Chip::B0);
    n.hw.cfg.mc_list_count = 7;
    let r = crate::hw_atl::b0::filter::hw_atl_b0_hw_multicast_list_set(&mut n.hw, &ar, 33);
    if rc(r) != -56 || n.hw.cfg.mc_list_count != 7 || !fake.image_is(MAP_MC_B0_OVER) {
        return TestResult::Fail("B0 multicast overflow is not -EBADRQC with no writes");
    }
    let (fake, mut n) = nic(Chip::A0);
    let r = crate::hw_atl::a0::hw_atl_a0_hw_multicast_list_set(&mut n.hw, &ar, 2);
    if rc(r) != 0 || n.hw.cfg.mc_list_count != 2 || !fake.image_is(MAP_MC_A0) {
        return TestResult::Fail("A0 multicast list differs from Linux");
    }
    // hw_atl2: after the firmware's L2 base (2), with UC tag 1.
    let (fake, mut n) = nic(Chip::A2);
    n.hw.cfg.is_mc_list_enabled = true;
    let r = crate::hw_atl2::hw::filter::hw_atl2_hw_multicast_list_set(&mut n.hw, &ar, 3);
    if rc(r) != 0 || n.hw.cfg.mc_list_count != 3 || !fake.image_is(MAP_MC_A2) {
        return TestResult::Fail("A2 multicast list differs from Linux");
    }
    let (_fake, mut n) = nic(Chip::A2);
    n.hw.cfg.is_mc_list_enabled = true;
    let r = crate::hw_atl2::hw::filter::hw_atl2_hw_multicast_list_set(&mut n.hw, &ar, 38);
    if rc(r) != -56 {
        return TestResult::Fail("A2 multicast overflow is not -EBADRQC");
    }

    // aq_nic_set_multicast_list: (uc, mc, flags) → (packet_filter,
    // mc_list.count, cfg.mc_list_count, is_mc_list_enabled, 0x5100,
    // 0x5250, 0x5270, unicast enables).
    let cases: [(usize, usize, u32, [u32; 7], u64); 5] = [
        (2, 3, 0x1002, [0x1002, 5, 5, 1, 0x1, 0, 0], 0x3E),
        // 2 + 31 > AQ_HW_MULTICAST_ADDRESS_MAX: all-multicast.
        (
            2,
            31,
            0x1002,
            [0x1202, 2, 2, 1, 0x1, 0x8000_0000, 0x4000],
            0x6,
        ),
        // 33 unicast addresses: promiscuous.
        (33, 3, 0x1002, [0x1102, 3, 3, 1, 0x9, 0, 0], 0xE),
        (2, 3, 0x0002, [0x0002, 2, 2, 0, 0x1, 0, 0], 0x0),
        (0, 0, 0x1102, [0x1102, 0, 0, 1, 0x9, 0, 0], 0x0),
    ];
    for &(uc, mc, flags, want, uc_en) in cases.iter() {
        let (fake, mut n) = nic(Chip::B0);
        n.ndev.flags = flags;
        n.ndev.uc = (0..uc)
            .map(|i| {
                let mut m = mac(i as u8);
                m[0] = 0x02;
                m
            })
            .collect();
        n.ndev.mc = (0..mc).map(|i| mac(i as u8)).collect();
        if n.aq_nic_set_multicast_list().is_err() {
            return TestResult::Fail("aq_nic_set_multicast_list failed");
        }
        let got = [
            n.packet_filter,
            n.mc_list.count,
            u32::from(n.hw.cfg.mc_list_count),
            u32::from(n.hw.cfg.is_mc_list_enabled),
            fake.reg(0x5100),
            fake.reg(0x5250),
            fake.reg(0x5270),
        ];
        if got != want || fake.uc_enables() != uc_en {
            return TestResult::Fail("aq_nic_set_multicast_list rx mode differs from Linux");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_filt_multicast_lists_and_overflow
);

// ── B0 rxnfc rules ──────────────────────────────────────────────────

fn smoke_aqc_filt_b0_l2_l3l4_images() -> TestResult {
    let (fake, mut n) = nic(Chip::B0);
    if add(&mut n, &r_ether(16, 0x88F7, 2)) != 0
        || add(&mut n, &r_prio(17, 0x0800, 0xFFFF, 0xA000, -1)) != 0
    {
        return TestResult::Fail("B0 ethertype / user-priority rules refused");
    }
    if !fake.image_is(MAP_B0_L2) {
        return TestResult::Fail("B0 ethertype filter image differs from Linux");
    }
    let r = r_ip4(TCP_V4_FLOW, 33, 0x0A00_0001, 0x0A00_0002, 1000, 80, 0, 3);
    if add(&mut n, &r) != 0 || n.aq_hw_rx_fltrs.fl3l4.active_ipv4 != 0x2 {
        return TestResult::Fail("B0 TCPv4 rule refused or active_ipv4 wrong");
    }
    if add(&mut n, &r_usr4(34, 0, 0xC0A8_0001, IPPROTO_TCP, -1)) != 0
        || n.aq_hw_rx_fltrs.fl3l4.active_ipv4 != 0x6
        || aq_get_rxnfc_count_all_rules(&n) != 4
    {
        return TestResult::Fail("B0 IP_USER_FLOW rule refused or counts wrong");
    }
    if !fake.image_is(MAP_B0_L2_L3V4) {
        return TestResult::Fail("B0 L2 + L3/L4 v4 image differs from Linux");
    }
    // GRXCLSRULE returns what was inserted (aq_get_rxnfc_rule memcpy).
    if aq_get_rxnfc_rule(&n, 33).ok() != Some(r) {
        return TestResult::Fail("GRXCLSRULE does not return the inserted rule");
    }
    if del(&mut n, 33) != 0
        || n.aq_hw_rx_fltrs.fl3l4.active_ipv4 != 0x4
        || aq_get_rxnfc_count_all_rules(&n) != 3
    {
        return TestResult::Fail("B0 L3/L4 delete wrong");
    }
    if del(&mut n, 16) != 0 || aq_get_rxnfc_count_all_rules(&n) != 2 {
        return TestResult::Fail("B0 ethertype delete wrong");
    }
    if !fake.image_is(MAP_B0_AFTER_DEL) {
        return TestResult::Fail("B0 image after deletes differs from Linux");
    }

    // UDPv6 at 36: register location 4, four command slots.
    let (fake, mut n) = nic(Chip::B0);
    if add(&mut n, &r_ip6(UDP_V6_FLOW, 36, V6_A, V6_B, 5000, 53, 1)) != 0
        || n.aq_hw_rx_fltrs.fl3l4.active_ipv6 != 0x2
        || n.aq_hw_rx_fltrs.fl3l4.is_ipv6 != 1
    {
        return TestResult::Fail("B0 UDPv6 rule refused or active_ipv6 wrong");
    }
    if !fake.image_is(MAP_B0_L3V6) {
        return TestResult::Fail("B0 L3/L4 v6 image differs from Linux");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_filt_b0_l2_l3l4_images);

fn smoke_aqc_filt_b0_vlan_filters_and_promisc_fallback() -> TestResult {
    let (fake, mut n) = nic(Chip::B0);
    if add_vid(&mut n, 100) != 0 || n.hw.cfg.is_vlan_force_promisc {
        return TestResult::Fail("VLAN 100 add failed or left forced promisc");
    }
    if add_vid(&mut n, 200) != 0 || !fake.image_is(MAP_B0_VLAN_2) {
        return TestResult::Fail("two-VLAN filter image differs from Linux");
    }
    // A queue rule for VLAN 200 takes precedence over the plain filter.
    if add(&mut n, &r_vlan(3, 200, 0x0FFF, 5)) != 0 || !fake.image_is(MAP_B0_VLAN_RULE) {
        return TestResult::Fail("VLAN queue rule image differs from Linux");
    }
    // Killing VLAN 200 deletes its rule (aq_del_fvlan_by_vlan).
    if kill_vid(&mut n, 200) != 0
        || aq_get_rxnfc_count_all_rules(&n) != 0
        || !fake.image_is(MAP_B0_VLAN_KILL)
    {
        return TestResult::Fail("VLAN kill with a rule differs from Linux");
    }
    if kill_vid(&mut n, 100) != 0
        || !n.hw.cfg.is_vlan_force_promisc
        || !fake.image_is(MAP_B0_VLAN_NONE)
    {
        return TestResult::Fail("last VLAN kill did not fall back to VLAN promisc");
    }

    // 16 VLANs fit the filters; the 17th forces VLAN promiscuous mode.
    let (fake, mut n) = nic(Chip::B0);
    for i in 1..=16u16 {
        let _ = add_vid(&mut n, i * 10);
    }
    if n.hw.cfg.is_vlan_force_promisc || fake.reg(0x5280) != 0 || !fake.image_is(MAP_VLAN16) {
        return TestResult::Fail("16 VLANs did not leave VLAN promiscuous mode");
    }
    let _ = add_vid(&mut n, 170);
    if !n.hw.cfg.is_vlan_force_promisc || fake.reg(0x5280) != 0x2 || !fake.image_is(MAP_VLAN17) {
        return TestResult::Fail("17 VLANs did not fall back to VLAN promiscuous mode");
    }
    // An IFF_PROMISC interface keeps the VLAN filter in promisc mode.
    let (fake, mut n) = nic(Chip::B0);
    n.packet_filter = IFF_PROMISC;
    let _ = add_vid(&mut n, 7);
    if n.hw.cfg.is_vlan_force_promisc || fake.reg(0x5280) != 0x2 {
        return TestResult::Fail("promiscuous interface left the VLAN filter on");
    }
    // HW_VLAN_CTAG_FILTER off: aq_filters_vlan_offload_off.
    if rc(aq_filters_vlan_offload_off(&mut n)) != 0
        || !n.hw.cfg.is_vlan_force_promisc
        || n.active_vlans.iter().any(|w| *w != 0)
        || !fake.image_is(MAP_VLAN_OFF)
    {
        return TestResult::Fail("aq_filters_vlan_offload_off differs from Linux");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_filt_b0_vlan_filters_and_promisc_fallback
);

fn smoke_aqc_filt_rule_validation_errors() -> TestResult {
    let (fake, mut n) = nic(Chip::B0);
    let both = netif_f::NTUPLE | netif_f::HW_VLAN_CTAG_FILTER;
    let mut steps: Vec<(&'static str, i32, i32)> = Vec::new();
    let mut step = |name: &'static str, got: i32, want: i32| steps.push((name, got, want));

    step(
        "location 40",
        add(&mut n, &r_ip4(TCP_V4_FLOW, 40, 1, 2, 3, 4, 0, 0)),
        -22,
    );
    n.ndev.features = netif_f::HW_VLAN_CTAG_FILTER;
    step(
        "NTUPLE off",
        add(&mut n, &r_ip4(TCP_V4_FLOW, 32, 1, 2, 3, 4, 0, 0)),
        -95,
    );
    n.ndev.features = both;
    step(
        "tos",
        add(&mut n, &r_ip4(TCP_V4_FLOW, 32, 1, 2, 3, 4, 4, 0)),
        -95,
    );
    let mut mac_ext = r_ether(16, 0x0806, 0);
    if let Some(s) = mac_ext.spec.as_mut() {
        s.flow_type |= FLOW_MAC_EXT;
    }
    step("FLOW_MAC_EXT", add(&mut n, &mac_ext), -22);
    step("ethertype", add(&mut n, &r_ether(16, 0x0806, 0)), 0);
    step("duplicate", add(&mut n, &r_ether(18, 0x0806, 0)), -17);
    step("replace", add(&mut n, &r_ether(16, 0x0806, 1)), 0);
    step(
        "count after replace",
        i32::from(aq_get_rxnfc_count_all_rules(&n)),
        1,
    );
    step(
        "queue 8",
        add(&mut n, &r_ip4(UDP_V4_FLOW, 32, 1, 2, 3, 4, 0, 8)),
        -22,
    );
    step(
        "queue 7",
        add(&mut n, &r_ip4(UDP_V4_FLOW, 32, 1, 2, 3, 4, 0, 7)),
        0,
    );
    step(
        "v6 after v4",
        add(&mut n, &r_ip6(TCP_V6_FLOW, 36, V6_A, V6_B, 1, 2, 0)),
        -22,
    );
    step(
        "is_ipv6 flipped back",
        i32::from(n.aq_hw_rx_fltrs.fl3l4.is_ipv6),
        0,
    );
    // IPV4_FLOW passes every check, then aq_add_del_rule refuses it and
    // the rule is dropped again.
    let ipv4_flow = rule(
        35,
        0,
        IPV4_FLOW,
        FlowHeader::Ip4(Ip4Header {
            dst: [10, 0, 0, 9],
            ..Ip4Header::default()
        }),
        FlowHeader::Ip4(Ip4Header {
            dst: [0xFF; 4],
            ..Ip4Header::default()
        }),
        NO_EXT,
        NO_EXT,
    );
    step("IPV4_FLOW", add(&mut n, &ipv4_flow), -22);
    step(
        "count after IPV4_FLOW",
        i32::from(aq_get_rxnfc_count_all_rules(&n)),
        2,
    );
    step("unknown VLAN", add(&mut n, &r_vlan(2, 300, 0x0FFF, 1)), -22);
    step("VLAN mask", add(&mut n, &r_vlan(2, 300, 0x0FF0, 1)), -22);
    let vlan9 = r_vlan(2, 300, 0x0FFF, 9);
    n.ndev.features = netif_f::NTUPLE;
    step("VLAN queue 9", add(&mut n, &vlan9), -22);
    n.ndev.features = both;
    step(
        "priority without proto",
        add(&mut n, &r_prio(20, 0x0800, 0, 0x2000, 1)),
        -22,
    );
    step(
        "user flow ICMP",
        add(&mut n, &r_usr4(33, 0, 0x0A00_0001, IPPROTO_ICMP, 1)),
        -95,
    );
    step(
        "user flow UDP",
        add(&mut n, &r_usr4(33, 0, 0x0A00_0001, IPPROTO_UDP, 1)),
        0,
    );
    step(
        "get missing",
        rc(aq_get_rxnfc_rule(&n, 21).map(|_| ())),
        -22,
    );
    step("del missing", del(&mut n, 21), -22);
    step(
        "all, rule_cnt too small",
        rc(aq_get_rxnfc_all_rules(&n, 2).map(|_| ())),
        -90,
    );
    // The failing step's name is the message.
    if let Some((name, _, _)) = steps.iter().find(|(_, got, want)| got != want) {
        return TestResult::Fail(name);
    }
    match aq_get_rxnfc_all_rules(&n, 3) {
        Ok(locs) if locs == [16, 32, 33] => {}
        _ => return TestResult::Fail("GRXCLSRLALL locations differ from Linux"),
    }
    if !fake.image_is(MAP_E_STATE) {
        return TestResult::Fail("register image after the refusals differs from Linux");
    }

    // IPv6: h_u byte 12 doubles as tcp_ip4_spec.tos; v6 sits at 32 / 36
    // only; v4 cannot join an active v6 rule.
    let (_fake, mut n) = nic(Chip::B0);
    let got = [
        add(&mut n, &r_ip6(TCP_V6_FLOW, 32, V6_TOS_ALIAS, V6_B, 1, 2, 0)),
        add(&mut n, &r_ip6(TCP_V6_FLOW, 33, V6_A, V6_B, 1, 2, 0)),
        add(&mut n, &r_ip6(TCP_V6_FLOW, 32, V6_A, V6_B, 1, 2, 0)),
        add(&mut n, &r_ip4(TCP_V4_FLOW, 34, 1, 2, 3, 4, 0, 0)),
        i32::from(n.aq_hw_rx_fltrs.fl3l4.is_ipv6),
    ];
    if got != [-95, -22, 0, -22, 1] {
        return TestResult::Fail("IPv6 location / tos-alias / mixing results differ from Linux");
    }

    // PTP reservations shrink the user ranges from the top.
    let (_fake, mut n) = nic(Chip::B0);
    if n.aq_nic_reserve_filter(AqRxFilterType::Ethertype) != 15 {
        return TestResult::Fail("ethertype reservation location != 15");
    }
    if n.aq_nic_reserve_filter(AqRxFilterType::L3l4) != 7
        || n.aq_hw_rx_fltrs.fl3l4.active_ipv4 != 0x80
    {
        return TestResult::Fail("L3/L4 reservation location / active_ipv4 wrong");
    }
    let got = [
        add(&mut n, &r_ether(31, 0x88F7, 0)),
        add(&mut n, &r_ether(30, 0x88F7, 0)),
        add(&mut n, &r_ip4(TCP_V4_FLOW, 39, 1, 2, 3, 4, 0, 0)),
        add(&mut n, &r_ip6(TCP_V6_FLOW, 36, V6_A, V6_B, 1, 2, 0)),
    ];
    if got != [-22, 0, -22, -22] {
        return TestResult::Fail("reserved-location results differ from Linux");
    }
    if AQ_RXNFC_CAPS.max_rules != 40 || !AQ_RXNFC_CAPS.extended || AQ_RXNFC_CAPS.table_size_in_data
    {
        return TestResult::Fail("AQ_RXNFC_CAPS is not {40, extended, data untouched}");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_filt_rule_validation_errors);

fn smoke_aqc_filt_a0_l3l4_and_refusals() -> TestResult {
    let (fake, mut n) = nic(Chip::A0);
    let r = r_ip4(UDP_V4_FLOW, 37, 0x0A00_0001, 0, 0, 4789, 0, 2);
    if add(&mut n, &r) != 0 || !fake.image_is(MAP_A0_L3) {
        return TestResult::Fail("A0 L3/L4 image differs from Linux");
    }
    // hw_atl_ops_a0 has no L2 or VLAN filter ops.
    if add(&mut n, &r_ether(16, 0x88F7, 0)) != -95 || add_vid(&mut n, 5) != -95 {
        return TestResult::Fail("A0 L2 / VLAN filters are not -EOPNOTSUPP");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_filt_a0_l3l4_and_refusals);

// ── hw_atl2 ─────────────────────────────────────────────────────────

fn smoke_aqc_filt_a2_art_init_and_l2_tags() -> TestResult {
    let (fake, n) = nic(Chip::A2);
    crate::hw_atl2::hw::filter::hw_atl2_hw_init_new_rx_filters(&n.hw);
    if !fake.image_is(MAP_A2_INIT) {
        return TestResult::Fail("hw_atl2_hw_init_new_rx_filters image differs from Linux");
    }

    let (fake, mut n) = nic(Chip::A2);
    let got = [
        add(&mut n, &r_ether(16, 0x88F7, 2)),
        add(&mut n, &r_ether(17, 0x88CC, 2)),
        add(&mut n, &r_ether(18, 0x0806, -1)),
        add(&mut n, &r_prio(19, 0x8100, 0xFFFF, 0x6000, 4)),
    ];
    if got != [0; 4] {
        return TestResult::Fail("A2 ethertype rules refused");
    }
    let usage: Vec<u16> = (1..=4).map(|i| a2_priv(&n).etype_policy[i].usage).collect();
    // The two queue-2 rules share tag 1.
    if usage != [2, 1, 1, 0] || !fake.image_is(MAP_A2_L2) {
        return TestResult::Fail("A2 ethertype tags / image differ from Linux");
    }
    let t1 = a2_priv(&n).etype_policy[1];
    if del(&mut n, 16) != 0 || a2_priv(&n).etype_policy[1].usage != 1 || t1.action != 0x109 {
        return TestResult::Fail("A2 ethertype delete did not return its tag");
    }
    if !fake.image_is(MAP_A2_L2_DEL) {
        return TestResult::Fail("A2 image after the ethertype delete differs from Linux");
    }

    // Tag top 7: an eighth distinct action is -ENOSPC and the rule is
    // dropped again.
    let (_fake, mut n) = nic(Chip::A2);
    for i in 0..8u16 {
        let r = add(&mut n, &r_ether(16 + i, 0x9000 + i, i32::from(i)));
        let count = aq_get_rxnfc_count_all_rules(&n);
        let (want_rc, want_count) = if i < 7 { (0, i + 1) } else { (-28, 7) };
        if r != want_rc || count != want_count {
            return TestResult::Fail("A2 ethertype tag exhaustion differs from Linux");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_filt_a2_art_init_and_l2_tags);

fn smoke_aqc_filt_a2_l3l4_and_vlan() -> TestResult {
    // Two TCPv4 rules on port 80: two L3 filters, one shared L4 filter.
    let (fake, mut n) = nic(Chip::A2);
    let a = r_ip4(TCP_V4_FLOW, 32, 0x0A00_0001, 0x0A00_0002, 0, 80, 0, 3);
    let b = r_ip4(TCP_V4_FLOW, 33, 0x0A00_0001, 0x0A00_0003, 0, 80, 0, -1);
    if add(&mut n, &a) != 0 || add(&mut n, &b) != 0 {
        return TestResult::Fail("A2 TCPv4 rules refused");
    }
    let p = a2_priv(&n);
    let state = [
        i32::from(p.l3_v4_filters[1].usage),
        i32::from(p.l3_v4_filters[2].usage),
        i32::from(p.l4_filters[2].usage),
        i32::from(p.l4_filters[3].usage),
        i32::from(p.l3l4_filters[0].l3_index),
        i32::from(p.l3l4_filters[0].l4_index),
        i32::from(p.l3l4_filters[1].l3_index),
        i32::from(p.l3l4_filters[1].l4_index),
    ];
    if state != [1, 1, 2, 0, 1, 2, 2, 2] || !fake.image_is(MAP_A2_L3V4) {
        return TestResult::Fail("A2 L3/L4 v4 filter sharing / image differ from Linux");
    }
    if del(&mut n, 32) != 0 {
        return TestResult::Fail("A2 L3/L4 delete failed");
    }
    let p = a2_priv(&n);
    let state = [
        i32::from(p.l3_v4_filters[1].usage),
        i32::from(p.l3_v4_filters[2].usage),
        i32::from(p.l4_filters[2].usage),
        i32::from(p.l3l4_filters[0].l3_index),
    ];
    if state != [0, 1, 1, -1] || !fake.image_is(MAP_A2_L3V4_DEL) {
        return TestResult::Fail("A2 L3/L4 release / image differ from Linux");
    }

    let (fake, mut n) = nic(Chip::A2);
    if add(&mut n, &r_ip6(SCTP_V6_FLOW, 36, V6_A, V6_B, 0, 9899, 6)) != 0
        || !fake.image_is(MAP_A2_L3V6)
    {
        return TestResult::Fail("A2 L3/L4 v6 image differs from Linux");
    }

    let (fake, mut n) = nic(Chip::A2);
    let _ = add_vid(&mut n, 100);
    let _ = add_vid(&mut n, 200);
    if add(&mut n, &r_vlan(3, 200, 0x0FFF, 5)) != 0 || !fake.image_is(MAP_A2_VLAN) {
        return TestResult::Fail("A2 VLAN filter / ART image differs from Linux");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_filt_a2_l3l4_and_vlan);
