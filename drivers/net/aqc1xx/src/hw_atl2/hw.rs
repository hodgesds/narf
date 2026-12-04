// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! Antigua (AQC113 family) hardware ops — Linux `hw_atl2/hw_atl2.c`
//! (`hw_atl2_ops`).
//!
//! Like Linux, the ring, IRQ, start, offload, RSS-hash, loopback and
//! flow-control ops are the `hw_atl_b0_*` ones. The `hw_atl2`-specific
//! pieces are split so wave-1 lanes own disjoint files:
//!
//! | file | Linux functions |
//! |---|---|
//! | `hw.rs` | `hw_atl2_hw_reset`, `_hw_init`, `_hw_init_tx_path`, `_hw_init_rx_path`, `_hw_mac_addr_set`, `_hw_stop`, `_hw_ring_{tx,rx}_init`, the ops table, `struct hw_atl2_priv` |
//! | `hw/filter.rs` | `_hw_init_new_rx_filters`, `_act_rslvr_table_set`, `_filter_tag_{get,put}`, `_hw_new_rx_filter_{promisc,vlan_promisc}`, `_hw_packet_filter_set`, `_hw_multicast_list_set`, `_hw_fl3l4_set` + L3/L4 helpers, `_hw_fl2_{set,clear}`, `_hw_vlan_{set,ctrl}` (lane filt) |
//! | `hw/rss.rs` | `_hw_rss_set` (lane data) |
//! | `hw/tc.rs` | `_hw_qos_set`, `_hw_queue_to_tc_map_set`, `_tc_ptp_set`, `_hw_init_tx_tc_rate_limit`, `hw_atl2_init_launchtime` (lane life) |
//! | `hw/irq.rs` | `_hw_interrupt_moderation_set` (lane data) |
//! | `hw/ptp.rs` | `_enable_ptp`, `aq_get_ptp_ts`, `_hw_ring_tx_ptp_get_ts`, `_hw_rx_extract_ts`, `_adj_sys_clock`, `_adj_clock_freq`, `_hw_{tx,rx}_ptp_ring_init`, `_hw_get_clk_sel`, `_gpio_pulse` (lane ptp) |

#![allow(dead_code)]

pub mod filter;
pub mod irq;
pub mod ptp;
pub mod rss;
pub mod tc;

use crate::hw::{
    AqHw, AqHwCaps, AqHwPriv, AqResult, AqRssParameters, AqRxFilterL2, AqRxFilterL3l4,
    AqRxFilterVlan, AqStats, FwOps, FwState, HwOp, HwOps, NicError, RegIo, AQ_HW_MC_MAX,
    AQ_HW_PTP_AVAILABLE, AQ_VLAN_FILTERS,
};
use crate::hw_atl::b0::{
    self, init_interrupts, irq as b0irq, misc as b0misc, offload as b0offload, ring as b0ring,
    rss as b0rss, tc as b0tc, GEN_IRQ_MAP0_B0,
};
use crate::hw_atl::llh;
use crate::hw_atl2::llh as llh2;
use crate::hw_atl2::utils;
use crate::ring::{AqRing, AqRingParam};

pub(crate) use crate::hw_atl2::internal::*;

/// RPF new-filter enable (`HW_ATL2_RPF_NEW_EN_ADR`, bit 11).
pub(crate) const REG_RPF_NEW_EN: u64 = 0x5104;
pub(crate) const RPF_NEW_EN: u32 = 1 << 11;
/// TX packet-buffer clock-gate enable (`HW_ATL2_TPB_TX_BUF_CLK_GATE_EN_MSK`).
pub(crate) const TPB_TX_BUF_CLK_GATE_EN: u32 = 1 << 5;
/// L2 unicast filter tag field (`HW_ATL2_RPFL2UC_TAG_MSK`, bits [27:22]).
pub(crate) const RPF_UC_TAG_MSK: u32 = 0x0FC0_0000;
pub(crate) const RPF_UC_TAG_SHIFT: u32 = 22;

/// `aq_hw->priv` as `struct hw_atl2_priv`.
pub(crate) fn priv_of(hw: &AqHw) -> AqResult<&hw_atl2_priv> {
    match &hw.priv_data {
        AqHwPriv::Atl2(p) => Ok(p),
        AqHwPriv::None => Err(NicError::Invalid),
    }
}

// ── Register sequences ──────────────────────────────────────────────

/// `hw_atl2_hw_init_tx_path`: TC mode, LSO TCP flag words,
/// descriptor-writeback IRQs, TX DCA off, scope insert on, TX buffer
/// clock gate off, and — with PCIe extended tags — the TX data /
/// descriptor read-request limits (0x7F / 0x0F).
pub(crate) fn init_tx_path(regs: &dyn RegIo, tc_mode: u32) {
    llh::tpb_tps_tx_tc_mode_set(regs, tc_mode);
    llh::thm_lso_tcp_flag_of_first_pkt_set(regs, 0x0FF6);
    llh::thm_lso_tcp_flag_of_middle_pkt_set(regs, 0x0FF6);
    llh::thm_lso_tcp_flag_of_last_pkt_set(regs, 0x0F7F);
    llh::tdm_tx_desc_wr_wb_irq_en_set(regs, 1);
    llh::tdm_tx_dca_en_set(regs, 0);
    llh::tdm_tx_dca_mode_set(regs, 0);
    llh::tpb_tx_path_scp_ins_en_set(regs, 1);
    llh2::tpb_tx_buf_clk_gate_en_set(regs, 0);
    if llh2::phi_ext_tag_get(regs) != 0 {
        llh2::tdm_tx_data_read_req_limit_set(regs, 0x7F);
        llh2::tdm_tx_desc_read_req_limit_set(regs, 0x0F);
    }
}

/// `hw_atl2_hw_init_rx_path`: RX TC mode, flow-control mode 1, RSS
/// hash type ALL, RSS control 1, the L2 unicast filters (only the
/// firmware's base filter enabled, all HOST), multicast mask 0 +
/// ANY_TO_HOST, VLAN TPIDs, VLAN promiscuous + accept untagged with the
/// HOST action, the new-filter ART block
/// ([`filter::hw_atl2_hw_init_new_rx_filters`]), descriptor-writeback
/// IRQs, broadcast HOST + threshold `0xFFFF`, RX DCA off.
pub(crate) fn init_rx_path(regs: &AqHw, tc_mode: u32, rss_ctrl1: u32, l2_base: u32) {
    llh::rpb_rpf_rx_traf_class_mode_set(regs, tc_mode);
    llh::rpb_rx_flow_ctl_mode_set(regs, 1);
    llh2::rpf_rss_hash_type_set(regs, HW_ATL2_RPF_RSS_HASH_TYPE_ALL);
    llh::reg_rx_flr_rss_control1set(regs, rss_ctrl1);
    for i in (0..HW_ATL2_MAC_MAX).rev() {
        llh::rpfl2_uc_flr_en_set(regs, u32::from(i == l2_base), i);
        llh::rpfl2unicast_flr_act_set(regs, 1, i);
    }
    llh::reg_rx_flr_mcst_flr_msk_set(regs, 0);
    llh::reg_rx_flr_mcst_flr_set(regs, HW_ATL_MCAST_FLT_ANY_TO_HOST, 0);
    llh::rpf_vlan_outer_etht_set(regs, 0x88A8);
    llh::rpf_vlan_inner_etht_set(regs, 0x8100);
    llh::rpf_vlan_prom_mode_en_set(regs, 1);
    // Always accept untagged packets.
    llh::rpf_vlan_accept_untagged_packets_set(regs, 1);
    llh::rpf_vlan_untagged_act_set(regs, 1);
    filter::hw_atl2_hw_init_new_rx_filters(regs);
    llh::rdm_rx_desc_wr_wb_irq_en_set(regs, 1);
    llh::rpfl2broadcast_flr_act_set(regs, 1);
    llh::rpfl2broadcast_count_threshold_set(regs, 0xFFFF & (!0u32 / 256));
    llh::rdm_rx_dca_en_set(regs, 0);
    llh::rdm_rx_dca_mode_set(regs, 0);
}

/// `hw_atl2_hw_mac_addr_set`: disable the filter at `location`, write
/// the address words, HOST action + unicast tag, re-enable.
pub(crate) fn mac_addr_set(regs: &dyn RegIo, location: u32, mac: [u8; 6]) {
    let (l, h) = b0::mac_filter_words(mac);
    llh::rpfl2_uc_flr_en_set(regs, 0, location);
    llh::rpfl2unicast_dest_addresslsw_set(regs, l, location);
    llh::rpfl2unicast_dest_addressmsw_set(regs, h, location);
    llh::rpfl2unicast_flr_act_set(regs, 1, location);
    llh2::rpfl2_uc_flr_tag_set(regs, HW_ATL2_RPF_TAG_BASE_UC, location);
    llh::rpfl2_uc_flr_en_set(regs, 1, location);
}

// ── The ops table ───────────────────────────────────────────────────

/// `hw_atl2_ops`.
#[derive(Debug)]
pub struct HwAtl2;

/// `hw_atl2_ops`.
pub static HW_ATL2_OPS: HwAtl2 = HwAtl2;

impl HwOps for HwAtl2 {
    fn name(&self) -> &'static str {
        "hw_atl2_ops"
    }

    fn supports(&self, op: HwOp) -> bool {
        use HwOp::*;
        matches!(
            op,
            SoftReset
                | Prepare
                | SetMacAddress
                | Init
                | Reset
                | Start
                | RingTxStart
                | RingTxStop
                | RingRxStart
                | RingRxStop
                | Stop
                | RingTxXmit
                | RingTxHeadUpdate
                | RingRxReceive
                | RingRxFill
                | IrqEnable
                | IrqDisable
                | IrqRead
                | RingRxInit
                | RingTxInit
                | PacketFilterSet
                | FilterL2Set
                | FilterL2Clear
                | FilterL3l4Set
                | FilterVlanSet
                | FilterVlanCtrl
                | MulticastListSet
                | InterruptModerationSet
                | RssSet
                | RssHashSet
                | TcRateLimitSet
                | GetRegs
                | GetHwStats
                | GetFwVersion
                | SetOffload
                | SetLoopback
                | SetFc
                | GetPtpTs
                | AdjClockFreq
                | AdjSysClock
                | GpioPulse
                | EnablePtp
                | RingTxPtpGetTs
                | RxExtractTs
                | TxPtpRingInit
                | RxPtpRingInit
                | GetClkSel
        )
    }

    fn hw_soft_reset(&self, hw: &mut AqHw) -> AqResult {
        utils::hw_atl2_utils_soft_reset(hw)
    }

    fn hw_prepare(&self, hw: &mut AqHw) -> AqResult<&'static dyn FwOps> {
        utils::hw_atl2_utils_initfw(hw)
    }

    /// `hw_atl2_hw_mac_addr_set` at `priv->l2_filters_base_index`.
    fn hw_set_mac_address(&self, hw: &mut AqHw, mac: &[u8; 6]) -> AqResult {
        let location = priv_of(hw)?.l2_filters_base_index;
        mac_addr_set(hw, location, *mac);
        hw.err_from_flags()
    }

    /// `hw_atl2_hw_reset`: MIF reboot (+ `fw_ops->init`), forget the
    /// software filter state, re-arm PTP when a clock was selected,
    /// firmware `MPI_RESET`.
    fn hw_reset(&self, hw: &mut AqHw) -> AqResult {
        utils::hw_atl2_utils_soft_reset(hw)?;
        if let AqHwPriv::Atl2(p) = &mut hw.priv_data {
            let z = hw_atl2_priv::ZERO;
            p.last_stats = z.last_stats;
            p.l3_v4_filters = z.l3_v4_filters;
            p.l3_v6_filters = z.l3_v6_filters;
            p.l4_filters = z.l4_filters;
            p.etype_policy = z.etype_policy;
            for f in p.l3l4_filters.iter_mut() {
                f.l3_index = -1;
                f.l4_index = -1;
            }
        }
        let clk_sel = hw.clk_select;
        if clk_sel != -1 {
            let enable = hw.flags_test(AQ_HW_PTP_AVAILABLE);
            ptp::hw_atl2_enable_ptp(hw, clk_sel as u32, enable);
        }
        let fw = hw.fw()?;
        let _ = fw.set_state(hw, FwState::Reset);
        hw.err_from_flags()
    }

    /// `hw_atl2_hw_init`.
    fn hw_init(&self, hw: &mut AqHw, mac: &[u8; 6]) -> AqResult {
        let _ = tc::hw_atl2_init_launchtime(hw);
        let tc_mode = hw.cfg.tc_mode.hw_value();
        init_tx_path(hw, tc_mode);
        let l2_base = priv_of(hw)?.l2_filters_base_index;
        let rss_ctrl1 = crate::hw_atl::b0::rss::hw_atl_b0_rss_ctrl1_value(&hw.cfg);
        init_rx_path(hw, tc_mode, rss_ctrl1, l2_base);
        let _ = self.hw_set_mac_address(hw, mac);

        let fw = hw.fw()?;
        let speed = hw.cfg.link_speed_msk;
        let _ = fw.set_link_speed(hw, speed);
        let _ = fw.set_state(hw, FwState::Init);

        let _ = tc::hw_atl2_hw_qos_set(hw);
        let rss = hw.cfg.aq_rss;
        let _ = rss::hw_atl2_hw_rss_set(hw, &rss);
        let _ = b0rss::hw_atl_b0_hw_rss_hash_set(hw, &rss);
        llh2::rpf_new_enable_set(hw, 1);

        // Reset link status and read out initial hardware counters.
        hw.aq_link_status.mbps = 0;
        let _ = fw.update_stats(hw);

        hw.err_from_flags()?;

        let (irq_type, vecs, irq_mask) = (hw.cfg.irq_type, hw.cfg.vecs, hw.caps().irq_mask);
        init_interrupts(hw, irq_type, vecs, irq_mask, GEN_IRQ_MAP0_B0, 0);

        let _ = b0offload::hw_atl_b0_hw_offload_set(hw);
        Ok(())
    }

    fn hw_start(&self, hw: &mut AqHw) -> AqResult {
        b0::HW_ATL_OPS_B0.hw_start(hw)
    }

    /// `hw_atl2_hw_stop`.
    fn hw_stop(&self, hw: &mut AqHw) -> AqResult {
        let _ = b0irq::hw_atl_b0_hw_irq_disable(hw, u64::from(HW_ATL2_INT_MASK));
        b0::invalidate_descriptor_cache(hw)
    }

    fn hw_ring_tx_xmit(&self, hw: &mut AqHw, ring: &mut AqRing, frags: u32) -> AqResult {
        b0ring::hw_atl_b0_hw_ring_tx_xmit(hw, ring, frags)
    }
    fn hw_ring_tx_head_update(&self, hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
        b0ring::hw_atl_b0_hw_ring_tx_head_update(hw, ring)
    }
    fn hw_ring_rx_receive(&self, hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
        b0ring::hw_atl_b0_hw_ring_rx_receive(hw, ring)
    }
    fn hw_ring_rx_fill(&self, hw: &mut AqHw, ring: &mut AqRing, sw_tail_old: u32) -> AqResult {
        b0ring::hw_atl_b0_hw_ring_rx_fill(hw, ring, sw_tail_old)
    }
    /// `hw_atl2_hw_ring_tx_init`: the B0 init, then the PTP ring init
    /// on the PTP ring (`aq_ptp_ring`).
    fn hw_ring_tx_init(&self, hw: &mut AqHw, ring: &mut AqRing, param: &AqRingParam) -> AqResult {
        b0ring::hw_atl_b0_hw_ring_tx_init(hw, ring, param)?;
        if crate::ptp::aq_ptp_ring(ring) {
            return ptp::hw_atl2_hw_tx_ptp_ring_init(hw, ring);
        }
        Ok(())
    }
    /// `hw_atl2_hw_ring_rx_init`.
    fn hw_ring_rx_init(&self, hw: &mut AqHw, ring: &mut AqRing, param: &AqRingParam) -> AqResult {
        let strip = hw.cfg.is_vlan_rx_strip;
        b0ring::hw_atl_b0_hw_ring_rx_init(hw, ring, param, strip)?;
        if crate::ptp::aq_ptp_ring(ring) {
            return ptp::hw_atl2_hw_rx_ptp_ring_init(hw, ring);
        }
        Ok(())
    }
    fn hw_ring_tx_start(&self, hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
        b0ring::hw_atl_b0_hw_ring_tx_start(hw, ring)
    }
    fn hw_ring_rx_start(&self, hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
        b0ring::hw_atl_b0_hw_ring_rx_start(hw, ring)
    }
    fn hw_ring_tx_stop(&self, hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
        b0ring::hw_atl_b0_hw_ring_tx_stop(hw, ring)
    }
    fn hw_ring_rx_stop(&self, hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
        b0ring::hw_atl_b0_hw_ring_rx_stop(hw, ring)
    }

    fn hw_irq_enable(&self, hw: &mut AqHw, mask: u64) -> AqResult {
        b0irq::hw_atl_b0_hw_irq_enable(hw, mask)
    }
    fn hw_irq_disable(&self, hw: &mut AqHw, mask: u64) -> AqResult {
        b0irq::hw_atl_b0_hw_irq_disable(hw, mask)
    }
    fn hw_irq_read(&self, hw: &mut AqHw) -> AqResult<u64> {
        b0irq::hw_atl_b0_hw_irq_read(hw)
    }
    fn hw_interrupt_moderation_set(&self, hw: &mut AqHw) -> AqResult {
        irq::hw_atl2_hw_interrupt_moderation_set(hw)
    }

    fn hw_packet_filter_set(&self, hw: &mut AqHw, packet_filter: u32) -> AqResult {
        filter::hw_atl2_hw_packet_filter_set(hw, packet_filter)
    }
    fn hw_multicast_list_set(
        &self,
        hw: &mut AqHw,
        ar_mac: &[[u8; 6]; AQ_HW_MC_MAX],
        count: u32,
    ) -> AqResult {
        filter::hw_atl2_hw_multicast_list_set(hw, ar_mac, count)
    }
    fn hw_filter_l2_set(&self, hw: &mut AqHw, data: &AqRxFilterL2) -> AqResult {
        filter::hw_atl2_hw_fl2_set(hw, data)
    }
    fn hw_filter_l2_clear(&self, hw: &mut AqHw, data: &AqRxFilterL2) -> AqResult {
        filter::hw_atl2_hw_fl2_clear(hw, data)
    }
    fn hw_filter_l3l4_set(&self, hw: &mut AqHw, data: &AqRxFilterL3l4) -> AqResult {
        filter::hw_atl2_hw_fl3l4_set(hw, data)
    }
    fn hw_filter_vlan_set(
        &self,
        hw: &mut AqHw,
        vlans: &[AqRxFilterVlan; AQ_VLAN_FILTERS],
    ) -> AqResult {
        filter::hw_atl2_hw_vlan_set(hw, vlans)
    }
    fn hw_filter_vlan_ctrl(&self, hw: &mut AqHw, enable: bool) -> AqResult {
        filter::hw_atl2_hw_vlan_ctrl(hw, enable)
    }

    fn hw_rss_set(&self, hw: &mut AqHw, rss: &AqRssParameters) -> AqResult {
        rss::hw_atl2_hw_rss_set(hw, rss)
    }
    fn hw_rss_hash_set(&self, hw: &mut AqHw, rss: &AqRssParameters) -> AqResult {
        b0rss::hw_atl_b0_hw_rss_hash_set(hw, rss)
    }
    fn hw_tc_rate_limit_set(&self, hw: &mut AqHw) -> AqResult {
        tc::hw_atl2_hw_init_tx_tc_rate_limit(hw)
    }
    fn hw_set_fc(&self, hw: &mut AqHw, fc: u32, tc: u32) -> AqResult {
        b0tc::hw_atl_b0_set_fc(hw, fc, tc)
    }
    fn hw_set_offload(&self, hw: &mut AqHw) -> AqResult {
        b0offload::hw_atl_b0_hw_offload_set(hw)
    }
    fn hw_set_loopback(&self, hw: &mut AqHw, mode: u32, enable: bool) -> AqResult {
        b0misc::hw_atl_b0_set_loopback(hw, mode, enable)
    }

    fn hw_get_regs(&self, hw: &mut AqHw, caps: &AqHwCaps, regs: &mut [u32]) -> AqResult {
        utils::hw_atl2_utils_hw_get_regs(hw, caps, regs)
    }
    /// `hw_atl2_utils_get_hw_stats`: `&self->curr_stats`.
    fn hw_get_hw_stats(&self, hw: &mut AqHw) -> Option<AqStats> {
        Some(hw.curr_stats)
    }
    fn hw_get_fw_version(&self, hw: &mut AqHw) -> u32 {
        crate::hw_atl2::fw::hw_atl2_utils_get_fw_version(hw)
    }

    fn hw_get_ptp_ts(&self, hw: &mut AqHw) -> u64 {
        ptp::aq_get_ptp_ts(hw)
    }
    fn hw_adj_clock_freq(&self, hw: &mut AqHw, ppb: i32) -> AqResult {
        ptp::hw_atl2_adj_clock_freq(hw, ppb)
    }
    fn hw_adj_sys_clock(&self, hw: &mut AqHw, delta: i64) -> AqResult {
        ptp::hw_atl2_adj_sys_clock(hw, delta)
    }
    fn hw_gpio_pulse(
        &self,
        hw: &mut AqHw,
        index: u32,
        clk_sel: u32,
        start: u64,
        period: u32,
        hightime: u32,
    ) -> AqResult {
        ptp::hw_atl2_gpio_pulse(hw, index, clk_sel, start, period, hightime)
    }
    fn enable_ptp(&self, hw: &mut AqHw, param: u32, enable: bool) {
        ptp::hw_atl2_enable_ptp(hw, param, enable)
    }
    fn hw_ring_tx_ptp_get_ts(&self, ring: &AqRing) -> u64 {
        ptp::hw_atl2_hw_ring_tx_ptp_get_ts(ring)
    }
    fn rx_extract_ts(&self, hw: &mut AqHw, p: &[u8], timestamp: &mut u64) -> u16 {
        ptp::hw_atl2_hw_rx_extract_ts(hw, p, timestamp)
    }
    fn hw_tx_ptp_ring_init(&self, hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
        ptp::hw_atl2_hw_tx_ptp_ring_init(hw, ring)
    }
    fn hw_rx_ptp_ring_init(&self, hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
        ptp::hw_atl2_hw_rx_ptp_ring_init(hw, ring)
    }
    fn hw_get_clk_sel(&self, hw: &mut AqHw) -> u32 {
        ptp::hw_atl2_hw_get_clk_sel(hw)
    }
}
