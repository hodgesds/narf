// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! Atlantic B0/B1 hardware ops — Linux `hw_atl/hw_atl_b0.c`
//! (`hw_atl_ops_b0`; `hw_atl_ops_b1` is a `#define` alias in
//! `hw_atl_b0.h`). `hw_atl2` reuses the ring, IRQ, offload and RSS-hash
//! ops from here, exactly as `hw_atl2_ops` points at the
//! `hw_atl_b0_*` functions.
//!
//! The ops are split so wave-1 lanes own disjoint files:
//!
//! | file | Linux functions |
//! |---|---|
//! | `b0.rs` | `hw_atl_b0_hw_reset`, `_hw_init`, `_hw_init_tx_path`, `_hw_init_rx_path`, `_hw_mac_addr_set`, `_hw_start`, `_hw_stop`, the ops table |
//! | `b0/ring.rs` | descriptors, `_hw_ring_{tx,rx}_{init,start,stop}`, `_hw_ring_tx_xmit`, `_hw_ring_tx_head_update`, `_hw_ring_rx_{fill,receive}` (lane data) |
//! | `b0/irq.rs` | `_hw_irq_{enable,disable,read}`, `_hw_interrupt_moderation_set` (lane data) |
//! | `b0/offload.rs` | `_hw_offload_set` (lane data) |
//! | `b0/rss.rs` | `_hw_rss_set`, `_hw_rss_hash_set`, `_hw_init_rx_rss_ctrl1` (lane data) |
//! | `b0/filter.rs` | `_hw_packet_filter_set`, `_hw_multicast_list_set`, `_hw_fl3l4_{set,clear}`, `_hw_fl2_{set,clear}`, `_hw_vlan_{set,ctrl}` (lane filt) |
//! | `b0/tc.rs` | `_hw_qos_set`, `_tc_ptp_set`, `_hw_init_tx_tc_rate_limit`, `_set_fc` (lane life) |
//! | `b0/ptp.rs` | `_get_ptp_ts`, `_adj_*`, `_set_sys_clock`, `_ts_to_sys_clock`, `_gpio_pulse`, `_extts_gpio_enable`, `_get_sync_ts`, `_rx_extract_ts`, `_extract_hwts`, `_hw_ring_hwts_rx_{fill,receive}` (lane ptp) |
//! | `b0/misc.rs` | `_set_loopback`, `_get_mac_temp`, `_read_module_eeprom` + SMBus helpers (lane fw) |
//!
//! Register addresses below are the `hw_atl_llh_internal.h` ones this
//! lane needs before lane llh's accessors land; each cites its name.

#![allow(dead_code)]

pub mod filter;
pub mod irq;
pub mod misc;
pub mod offload;
pub mod ptp;
pub mod ring;
pub mod rss;
pub mod tc;

// The kernel services, through the OS facade (`crate::os`).
use crate::os::{narf_scheduler, narf_time};

use crate::hw::{read_reg, write_reg};
use crate::hw::{
    AqHw, AqHwCaps, AqResult, AqRssParameters, AqRxFilterL2, AqRxFilterL3l4, AqRxFilterVlan,
    AqStats, FwOps, FwState, HwOp, HwOps, RegIo, AQ_HW_IRQ_INTX, AQ_HW_IRQ_INVALID, AQ_HW_IRQ_MSI,
    AQ_HW_IRQ_MSIX, AQ_HW_MC_MAX, AQ_VLAN_FILTERS, ATL_HW_CHIP_RPF2, ATL_HW_CHIP_TPO2,
};
use crate::hw_atl::{llh, llh_internal, utils};
use crate::ring::{AqRing, AqRingParam};

// ── Register offsets (`hw_atl_llh_internal.h`) ──────────────────────
// Per-queue strides: TX DMA 0x40, RX DMA 0x20, RPF L2 unicast 0x8.

/// Alive-check / flush read address (`hw_alive_check_addr`,
/// `HW_ATL_B0_FLUSH`).
pub(crate) const REG_ALIVE_CHECK: u64 = 0x0010;
/// TX DMA descriptor base LSW (`HW_ATL_TX_DMA_DESC_BASE_ADDRLSW_ADR(q)`).
pub(crate) const fn reg_tx_dma_base_lsw(q: u64) -> u64 {
    0x7C00 + q * 0x40
}
/// TX DMA descriptor base MSW (`HW_ATL_TX_DMA_DESC_BASE_ADDRMSW_ADR(q)`).
pub(crate) const fn reg_tx_dma_base_msw(q: u64) -> u64 {
    0x7C04 + q * 0x40
}
/// TX DMA descriptor control — EN (bit 31) + LEN (bits [12:3])
/// (`HW_ATL_TDM_DESCDEN_ADR` / `HW_ATL_TDM_DESCDLEN_ADR`).
pub(crate) const fn reg_tx_dma_ctl(q: u64) -> u64 {
    0x7C08 + q * 0x40
}
/// TX DMA descriptor head pointer (`HW_ATL_TDM_DESCDHD_ADR(q)`, bits [12:0]).
pub(crate) const fn reg_tx_dma_head(q: u64) -> u64 {
    0x7C0C + q * 0x40
}
/// TX DMA descriptor tail pointer (`HW_ATL_TX_DMA_DESC_TAIL_PTR_ADR(q)`).
pub(crate) const fn reg_tx_dma_tail(q: u64) -> u64 {
    0x7C10 + q * 0x40
}
/// TX DMA descriptor writeback threshold (`HW_ATL_TDM_DESCDWRB_THRESH_ADR(q)`).
pub(crate) const fn reg_tx_dma_wrb_thresh(q: u64) -> u64 {
    0x7C18 + q * 0x40
}
/// TX descriptor writeback IRQ enable (`HW_ATL_TDM_INT_DESC_WRB_EN_ADR`, bit 1).
pub(crate) const REG_TDM_INT_DESC_WRB_EN: u64 = 0x7B40;
/// RX DMA descriptor base LSW (`HW_ATL_RX_DMA_DESC_BASE_ADDRLSW_ADR(q)`).
pub(crate) const fn reg_rx_dma_base_lsw(q: u64) -> u64 {
    0x5B00 + q * 0x20
}
/// RX DMA descriptor base MSW (`HW_ATL_RX_DMA_DESC_BASE_ADDRMSW_ADR(q)`).
pub(crate) const fn reg_rx_dma_base_msw(q: u64) -> u64 {
    0x5B04 + q * 0x20
}
/// RX DMA descriptor control — EN (bit 31) + reset (bit 25) + LEN
/// (bits [12:3]) + header-split (bit 28) + VLAN-strip (bit 29)
/// (`HW_ATL_RDM_DESCDEN_ADR` / `_DESCDRESET_ADR` / `_DESCDLEN_ADR` /
/// `_DESCDHDR_SPLIT_ADR` / `HW_ATL_RPO_DESCDVL_STRIP_ADR`).
pub(crate) const fn reg_rx_dma_ctl(q: u64) -> u64 {
    0x5B08 + q * 0x20
}
/// RX DMA descriptor head pointer (`HW_ATL_RDM_DESCDHD_ADR(q)`, bits [12:0]).
pub(crate) const fn reg_rx_dma_head_ptr(q: u64) -> u64 {
    0x5B0C + q * 0x20
}
/// RX DMA descriptor tail pointer (`HW_ATL_RX_DMA_DESC_TAIL_PTR_ADR(q)`).
pub(crate) const fn reg_rx_dma_tail(q: u64) -> u64 {
    0x5B10 + q * 0x20
}
/// RX DMA descriptor status (`HW_ATL_RX_DMA_DESC_STAT_ADR(q)`).
pub(crate) const fn reg_rx_dma_stat(q: u64) -> u64 {
    0x5B14 + q * 0x20
}
/// RX DMA descriptor buffer sizes — data size (bits [4:0], 1 KiB
/// units) + header size (bits [12:8])
/// (`HW_ATL_RDM_DESCDDATA_SIZE_ADR` / `HW_ATL_RDM_DESCDHDR_SIZE_ADR`).
pub(crate) const fn reg_rx_dma_buf_size(q: u64) -> u64 {
    0x5B18 + q * 0x20
}
/// RX descriptor writeback IRQ enable (`HW_ATL_RDM_INT_DESC_WRB_EN_ADR`, bit 2).
pub(crate) const REG_RDM_INT_DESC_WRB_EN: u64 = 0x5A30;
/// RX descriptor cache init toggle (`HW_ATL_RDM_RX_DMA_DESC_CACHE_INIT_ADR`).
pub(crate) const REG_RDM_RX_DMA_DESC_CACHE_INIT: u64 = 0x5A00;
/// RX descriptor cache init done, bit 0 (`RDM_RX_DMA_DESC_CACHE_INIT_DONE_ADR`).
pub(crate) const REG_RDM_RX_DMA_DESC_CACHE_INIT_DONE: u64 = 0x5A10;
/// TX packet-buffer enable, bit 0 (`HW_ATL_TPB_TX_BUF_EN_ADR`).
pub(crate) const REG_TPB_TX_BUF: u64 = 0x7900;
/// RX packet-buffer enable bit 0 + RX flow-control mode bits [5:4]
/// (`HW_ATL_RPB_RX_BUF_EN_ADR` == `HW_ATL_RPB_RX_FC_MODE_ADR`).
pub(crate) const REG_RPB_RX_BUF: u64 = 0x5700;
/// IRQ global control (`HW_ATL_INTR_GLB_CTL_ADR`).
pub(crate) const REG_IRQ_GLB_CTL: u64 = 0x2300;
/// IRQ status LSW (`HW_ATL_ITR_ISRLSW_ADR`).
pub(crate) const REG_ITR_ISRLSW: u64 = 0x2000;
/// IRQ status clear LSW (`HW_ATL_ITR_ISCRLSW_ADR`).
pub(crate) const REG_ITR_ISCRLSW: u64 = 0x2050;
/// IRQ mask set LSW (`HW_ATL_ITR_IMSRLSW_ADR`).
pub(crate) const REG_ITR_IMSRLSW: u64 = 0x2060;
/// IRQ mask clear LSW (`HW_ATL_ITR_IMCRLSW_ADR`).
pub(crate) const REG_ITR_IMCRLSW: u64 = 0x2070;
/// IRQ auto-mask LSW (`HW_ATL_ITR_IAMRLSW_ADR`).
pub(crate) const REG_ITR_IAMRLSW: u64 = 0x2090;
/// General IRQ map `idx` (`HW_ATL_GEN_INTR_MAP_ADR(idx)` = `0x2180 + idx*4`).
pub(crate) const fn reg_gen_irq_map(idx: u64) -> u64 {
    0x2180 + idx * 4
}
/// General IRQ map 0.
pub(crate) const REG_GEN_IRQ_MAP_BASE: u64 = 0x2180;
/// ITR IRQ map register for a queue pair
/// (`itr_imr_txt_adr` / `itr_imr_rxr_adr`: `0x2100 + (q/2)*4`).
pub(crate) const fn reg_itr_map(q: u64) -> u64 {
    0x2100 + (q / 2) * 4
}
/// RPF L2 unicast filter destination-address LSW (`HW_ATL_RPFL2UC_DAFLSW_ADR(f)`).
pub(crate) const fn reg_rpf_uc_daflsw(f: u64) -> u64 {
    0x5110 + f * 0x8
}
/// RPF L2 unicast filter control — DAFMSW (bits [15:0]) + action
/// (bits [18:16]) + hw_atl2 tag (bits [27:22]) + enable (bit 31).
pub(crate) const fn reg_rpf_uc_ctl(f: u64) -> u64 {
    0x5114 + f * 0x8
}
/// RPF multicast filter mask (`HW_ATL_RX_FLR_MCST_FLR_MSK_ADR`).
pub(crate) const REG_RPF_MCST_MSK: u64 = 0x5270;
/// RPF multicast filter 0 (`HW_ATL_RX_FLR_MCST_FLR_ADR(0)`).
pub(crate) const REG_RPF_MCST_FLR_BASE: u64 = 0x5250;
/// RPF VLAN TPIDs — inner [15:0], outer [31:16]
/// (`HW_ATL_RPF_VL_INNER_TPID_ADR` / `HW_ATL_RPF_VL_OUTER_TPID_ADR`).
pub(crate) const REG_RPF_VLAN_TPID: u64 = 0x5284;
/// RPF VLAN control — promiscuous (bit 1), accept-untagged (bit 2),
/// untagged action (bits [5:3]).
pub(crate) const REG_RPF_VLAN_CTL: u64 = 0x5280;
/// RPF broadcast filter — threshold [31:16] + action [14:12]
/// (`HW_ATL_RPFL2BC_THRESH_ADR` / `HW_ATL_RPFL2BC_ACT_ADR`).
pub(crate) const REG_RPF_BC: u64 = 0x5100;
/// TPO2 TX-path control (`0x7040`, raw in `hw_atl_b0_hw_init_tx_path`).
pub(crate) const REG_TPO2_CTL: u64 = 0x7040;
/// RPF2 RX-path control (`0x5040`, raw in `hw_atl_b0_hw_init_rx_path`).
pub(crate) const REG_RPF2_CTL: u64 = 0x5040;
/// RSS control 1 (`HW_ATL_RX_FLR_RSS_CONTROL1_ADR`).
pub(crate) const REG_RX_FLR_RSS_CONTROL1: u64 = 0x54C0;
/// PCI register control 6 — MRRS limit (`HW_ATL_PCI_REG_CONTROL6_ADR`).
pub(crate) const REG_PCI_REG_CONTROL6: u64 = 0x1014;
/// TX DMA total request limit (`HW_ATL_TX_DMA_TOTAL_REQ_LIMIT_ADR`).
pub(crate) const REG_TX_DMA_TOTAL_REQ_LIMIT: u64 = 0x7B20;

// ── Register bitfields ──────────────────────────────────────────────

/// Descriptor enable (`HW_ATL_TDM_DESCDEN` / `HW_ATL_RDM_DESCDEN`).
pub(crate) const DESC_EN: u32 = 1 << 31;
/// Descriptor ring length field (bits [12:3]).
pub(crate) const DESC_LEN_MSK: u32 = 0x0000_1FF8;
pub(crate) const DESC_LEN_SHIFT: u32 = 3;
/// RX descriptor header-split bit (`HW_ATL_RDM_DESCDHDR_SPLIT_MSK`).
pub(crate) const RXD_HDR_SPLIT: u32 = 1 << 28;
/// RX descriptor VLAN-strip bit (`HW_ATL_RPO_DESCDVL_STRIP_MSK`).
pub(crate) const RXD_VL_STRIP: u32 = 1 << 29;
/// RX descriptor reset bit (`HW_ATL_RDM_DESCDRESET_MSK`).
pub(crate) const RXD_RESET: u32 = 1 << 25;
/// Descriptor head-pointer mask (`HW_ATL_TDM_DESCDHD_MSK` / `HW_ATL_RDM_DESCDHD_MSK`).
pub(crate) const DESC_HEAD_PTR_MSK: u32 = 0x1FFF;
/// TX descriptor writeback-IRQ-enable bit (`HW_ATL_TDM_INT_DESC_WRB_EN_MSK`).
pub(crate) const TDM_WRB_IRQ_EN: u32 = 1 << 1;
/// RX descriptor writeback-IRQ-enable bit (`HW_ATL_RDM_INT_DESC_WRB_EN_MSK`).
pub(crate) const RDM_WRB_IRQ_EN: u32 = 1 << 2;
/// TX packet-buffer enable bit (`HW_ATL_TPB_TX_BUF_EN_MSK`).
pub(crate) const TPB_TX_BUF_EN: u32 = 1 << 0;
/// RX packet-buffer enable bit (`HW_ATL_RPB_RX_BUF_EN_MSK`).
pub(crate) const RPB_RX_BUF_EN: u32 = 1 << 0;
/// RX flow-control mode field (`HW_ATL_RPB_RX_FC_MODE_MSK`, shift 4).
pub(crate) const RPB_RX_FC_MODE_MSK: u32 = 0x30;
pub(crate) const RPB_RX_FC_MODE_SHIFT: u32 = 4;
/// RPF VLAN promiscuous-mode bit (`HW_ATL_RPF_VL_PROMIS_MODE_MSK`).
pub(crate) const RPF_VL_PROMIS_MODE: u32 = 1 << 1;
/// RPF VLAN accept-untagged bit (`HW_ATL_RPF_VL_ACCEPT_UNTAGGED_MODE_MSK`).
pub(crate) const RPF_VL_ACCEPT_UNTAGGED: u32 = 1 << 2;
/// RPF VLAN untagged-action field (`HW_ATL_RPF_VL_UNTAGGED_ACT_MSK`).
pub(crate) const RPF_VL_UNTAGGED_ACT_MSK: u32 = 0x38;
pub(crate) const RPF_VL_UNTAGGED_ACT_SHIFT: u32 = 3;
/// RPF broadcast action field (`HW_ATL_RPFL2BC_ACT_MSK`).
pub(crate) const RPF_BC_ACT_MSK: u32 = 0x7000;
pub(crate) const RPF_BC_ACT_SHIFT: u32 = 12;
/// RPF broadcast threshold field (`HW_ATL_RPFL2BC_THRESH_MSK`).
pub(crate) const RPF_BC_THRESH_MSK: u32 = 0xFFFF_0000;
pub(crate) const RPF_BC_THRESH_SHIFT: u32 = 16;
/// RPF L2 unicast enable bit (`HW_ATL_RPFL2UC_ENF_MSK`).
pub(crate) const RPF_UC_EN: u32 = 1 << 31;
/// RPF L2 unicast destination-MSW field (`HW_ATL_RPFL2UC_DAFMSW_MSK`).
pub(crate) const RPF_UC_DAFMSW_MSK: u32 = 0xFFFF;
/// RPF L2 unicast action field (`HW_ATL_RPFL2UC_ACTF_MSK`).
pub(crate) const RPF_UC_ACT_MSK: u32 = 0x70000;
pub(crate) const RPF_UC_ACT_SHIFT: u32 = 16;
/// `L2_FILTER_ACTION_HOST`.
pub(crate) const L2_ACT_HOST: u32 = 1;
/// `HW_ATL_MCAST_FLT_ANY_TO_HOST`.
pub(crate) const MCST_FLT_ANY_TO_HOST: u32 = 0x0001_0FFF;
/// Broadcast threshold (`0xFFFFU & (~0U / 256U)`).
pub(crate) const RPF_BC_THRESH: u32 = 0xFFFF;
/// TPO2 value (`0x00010000` when `ATL_HW_CHIP_TPO2`).
pub(crate) const TPO2_CTL_VALUE: u32 = 0x0001_0000;
/// RPF2 value (`0x000F0000` when `ATL_HW_CHIP_RPF2`).
pub(crate) const RPF2_CTL_VALUE: u32 = 0x000F_0000;
/// PCI control-6 MRRS rewrite (`(val & ~0x707) | 0x404`).
pub(crate) const PCI_CTL6_MRRSMASK: u32 = 0x707;
pub(crate) const PCI_CTL6_MRRSVAL: u32 = 0x404;
/// TX DMA total request limit (`24`, 256-byte units).
pub(crate) const TX_DMA_TOTAL_REQ_LIMIT: u32 = 24;

pub(crate) use crate::hw_atl::b0_internal::*;

/// `aq_hw_atl_igcr_table_[irq_type][vecs > 1]` (`hw_atl_b0_hw_init`,
/// identical in `hw_atl_a0_hw_init` and `hw_atl2_hw_init`).
pub(crate) const fn igcr(irq_type: u32, multi_vec: bool) -> u32 {
    let t = match irq_type {
        AQ_HW_IRQ_INVALID => [0x2000_0000, 0x2000_0000],
        AQ_HW_IRQ_INTX => [0x2000_0080, 0x2000_0080],
        AQ_HW_IRQ_MSI => [0x2000_0021, 0x2000_0025],
        AQ_HW_IRQ_MSIX => [0x2000_0022, 0x2000_0026],
        _ => [0x2000_0000, 0x2000_0000],
    };
    t[multi_vec as usize]
}

/// General IRQ map 0 for B0/B1/A2: the error interrupt in the two
/// high fields (`(ERR_INT << 0x18) | BIT(0x1F) | (ERR_INT << 0x10) | BIT(0x17)`).
pub(crate) const GEN_IRQ_MAP0_B0: u32 =
    (HW_ATL_B0_ERR_INT << 0x18) | (1 << 0x1F) | (HW_ATL_B0_ERR_INT << 0x10) | (1 << 0x17);

/// Split a MAC into the RPF L2 unicast filter words
/// (`hw_atl_b0_hw_mac_addr_set` / `hw_atl2_hw_mac_addr_set`):
/// `h = mac[0] << 8 | mac[1]`, `l = mac[2..6]` big-endian. Returns `(l, h)`.
pub const fn mac_filter_words(mac: [u8; 6]) -> (u32, u32) {
    let h = ((mac[0] as u32) << 8) | mac[1] as u32;
    let l =
        ((mac[2] as u32) << 24) | ((mac[3] as u32) << 16) | ((mac[4] as u32) << 8) | mac[5] as u32;
    (l, h)
}

// ── Register sequences ──────────────────────────────────────────────

/// `hw_atl_b0_hw_init_tx_path` (and `hw_atl_a0_hw_init_tx_path` with
/// `a0 = true`: no TC-mode write, `0x7040` always 0): TC mode, the LSO
/// TCP flag words, descriptor-writeback IRQs, the TPO2 word (`0x7040`),
/// TX DCA off, TX-path scope insert on.
pub(crate) fn init_tx_path(regs: &dyn RegIo, a0: bool, tc_mode: u32, tpo2: bool) {
    if !a0 {
        llh::tpb_tps_tx_tc_mode_set(regs, tc_mode);
    }
    llh::thm_lso_tcp_flag_of_first_pkt_set(regs, 0x0FF6);
    llh::thm_lso_tcp_flag_of_middle_pkt_set(regs, 0x0FF6);
    llh::thm_lso_tcp_flag_of_last_pkt_set(regs, 0x0F7F);
    llh::tdm_tx_desc_wr_wb_irq_en_set(regs, 1);
    write_reg(regs, 0x7040, if tpo2 { TPO2_CTL_VALUE } else { 0 });
    llh::tdm_tx_dca_en_set(regs, 0);
    llh::tdm_tx_dca_mode_set(regs, 0);
    llh::tpb_tx_path_scp_ins_en_set(regs, 1);
}

/// `hw_atl_b0_hw_init_rx_path` (and `hw_atl_a0_hw_init_rx_path` with
/// `a0 = true`: TC mode 1, no accept-untagged, no RPF2): RX TC mode,
/// flow-control mode 1, RSS control 1 (`rss_ctrl1`), the L2 unicast
/// filters (only filter 0 enabled, all HOST, walked downwards like
/// Linux), multicast mask 0 + ANY_TO_HOST, VLAN TPIDs, VLAN
/// promiscuous (+ accept-untagged + untagged HOST), descriptor-writeback
/// IRQs, the RPF2 word (`0x5040`), broadcast HOST + threshold `0xFFFF`,
/// RX DCA off.
pub(crate) fn init_rx_path(regs: &dyn RegIo, a0: bool, tc_mode: u32, rpf2: bool, rss_ctrl1: u32) {
    llh::rpb_rpf_rx_traf_class_mode_set(regs, if a0 { 1 } else { tc_mode });
    llh::rpb_rx_flow_ctl_mode_set(regs, 1);
    llh::reg_rx_flr_rss_control1set(regs, rss_ctrl1);
    for i in (0..HW_ATL_B0_MAC_MAX).rev() {
        llh::rpfl2_uc_flr_en_set(regs, u32::from(i == 0), i);
        llh::rpfl2unicast_flr_act_set(regs, 1, i);
    }
    llh::reg_rx_flr_mcst_flr_msk_set(regs, 0);
    llh::reg_rx_flr_mcst_flr_set(regs, MCST_FLT_ANY_TO_HOST, 0);
    llh::rpf_vlan_outer_etht_set(regs, 0x88A8);
    llh::rpf_vlan_inner_etht_set(regs, 0x8100);
    llh::rpf_vlan_prom_mode_en_set(regs, 1);
    if !a0 {
        // Always accept untagged packets.
        llh::rpf_vlan_accept_untagged_packets_set(regs, 1);
        llh::rpf_vlan_untagged_act_set(regs, 1);
    }
    llh::rdm_rx_desc_wr_wb_irq_en_set(regs, 1);
    if !a0 {
        write_reg(regs, 0x5040, if rpf2 { RPF2_CTL_VALUE } else { 0 });
    }
    llh::rpfl2broadcast_flr_act_set(regs, 1);
    llh::rpfl2broadcast_count_threshold_set(regs, 0xFFFF & (!0u32 / 256));
    llh::rdm_rx_dca_en_set(regs, 0);
    llh::rdm_rx_dca_mode_set(regs, 0);
}

/// `hw_atl_b0_hw_mac_addr_set` / `hw_atl_a0_hw_mac_addr_set`: disable
/// the filter at `location`, write the address words, re-enable (the
/// HOST action was set by the RX-path init; the tag field is
/// `hw_atl2`-only).
pub(crate) fn mac_addr_set(regs: &dyn RegIo, location: u32, mac: [u8; 6]) {
    let (l, h) = mac_filter_words(mac);
    llh::rpfl2_uc_flr_en_set(regs, 0, location);
    llh::rpfl2unicast_dest_addresslsw_set(regs, l, location);
    llh::rpfl2unicast_dest_addressmsw_set(regs, h, location);
    llh::rpfl2_uc_flr_en_set(regs, 1, location);
}

/// The interrupt tail of `hw_atl_b0_hw_init` / `hw_atl2_hw_init` /
/// `hw_atl_a0_hw_init`: global control from the IGCR table, auto-mask =
/// `caps.irq_mask`, general IRQ map 0, and (with a link vector) general
/// IRQ map 3 = `BIT(7) | link_irq_vec`.
pub(crate) fn init_interrupts(
    regs: &dyn RegIo,
    irq_type: u32,
    vecs: u32,
    irq_mask: u32,
    gen_map0: u32,
    link_irq_vec: u32,
) {
    llh::reg_irq_glb_ctl_set(regs, igcr(irq_type, vecs > 1));
    llh::itr_irq_auto_masklsw_set(regs, irq_mask);
    llh::reg_gen_irq_map_set(regs, gen_map0, 0);
    if link_irq_vec != 0 {
        llh::reg_gen_irq_map_set(regs, (1 << 7) | link_irq_vec, 3);
    }
}

/// `aq_hw_invalidate_descriptor_cache` (`aq_hw_utils.c`): toggle the
/// RX descriptor-cache init word, then wait (10 ms) for init-done.
pub(crate) fn invalidate_descriptor_cache(hw: &AqHw) -> AqResult {
    llh::rdm_rx_dma_desc_cache_init_tgl(hw);
    hw.err_from_flags()?;
    let _ = narf_scheduler::responsive_spin_until(
        || llh::rdm_rx_dma_desc_cache_init_done_get(hw) == 1,
        narf_time::Deadline::after_ms(10),
    );
    Ok(())
}

/// `hw_atl_b0_hw_start`: TX then RX packet buffers on.
pub(crate) fn hw_atl_b0_hw_start(hw: &AqHw) -> AqResult {
    llh::tpb_tx_buff_en_set(hw, 1);
    llh::rpb_rx_buff_en_set(hw, 1);
    hw.err_from_flags()
}

// ── The ops table ───────────────────────────────────────────────────

/// `hw_atl_ops_b0` (and `hw_atl_ops_b1`).
#[derive(Debug)]
pub struct HwAtlB0;

/// `hw_atl_ops_b0`.
pub static HW_ATL_OPS_B0: HwAtlB0 = HwAtlB0;
/// `hw_atl_ops_b1` (`#define hw_atl_ops_b1 hw_atl_ops_b0`).
pub static HW_ATL_OPS_B1: &HwAtlB0 = &HW_ATL_OPS_B0;

/// `hw_atl_b0_hw_init_rx_rss_ctrl1`'s value for the current cfg.
pub(crate) fn rss_ctrl1(hw: &AqHw) -> u32 {
    rss::hw_atl_b0_rss_ctrl1_value(&hw.cfg)
}

impl HwOps for HwAtlB0 {
    fn name(&self) -> &'static str {
        "hw_atl_ops_b0"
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
                | RingHwtsRxFill
                | RingHwtsRxReceive
                | GetPtpTs
                | AdjSysClock
                | SetSysClock
                | TsToSysClock
                | AdjClockFreq
                | GpioPulse
                | ExttsGpioEnable
                | GetSyncTs
                | RxExtractTs
                | ExtractHwts
                | SetOffload
                | SetLoopback
                | SetFc
                | GetMacTemp
                | ReadModuleEeprom
        )
    }

    fn hw_soft_reset(&self, hw: &mut AqHw) -> AqResult {
        utils::hw_atl_utils_soft_reset(hw)
    }

    fn hw_prepare(&self, hw: &mut AqHw) -> AqResult<&'static dyn FwOps> {
        utils::hw_atl_utils_initfw(hw)
    }

    fn hw_set_mac_address(&self, hw: &mut AqHw, mac: &[u8; 6]) -> AqResult {
        hw_atl_b0_hw_mac_addr_set(hw, mac)
    }

    /// `hw_atl_b0_hw_reset`: FLB/RBL soft reset, then firmware
    /// `MPI_RESET` (its result ignored, as in Linux).
    fn hw_reset(&self, hw: &mut AqHw) -> AqResult {
        utils::hw_atl_utils_soft_reset(hw)?;
        let fw = hw.fw()?;
        let _ = fw.set_state(hw, FwState::Reset);
        hw.err_from_flags()
    }

    fn hw_init(&self, hw: &mut AqHw, mac: &[u8; 6]) -> AqResult {
        hw_atl_b0_hw_init(hw, mac)
    }

    fn hw_start(&self, hw: &mut AqHw) -> AqResult {
        hw_atl_b0_hw_start(hw)
    }

    /// `hw_atl_b0_hw_stop`: mask every interrupt, then invalidate the
    /// RX descriptor cache.
    fn hw_stop(&self, hw: &mut AqHw) -> AqResult {
        let _ = irq::hw_atl_b0_hw_irq_disable(hw, u64::from(HW_ATL_B0_INT_MASK));
        invalidate_descriptor_cache(hw)
    }

    fn hw_ring_tx_xmit(&self, hw: &mut AqHw, ring: &mut AqRing, frags: u32) -> AqResult {
        ring::hw_atl_b0_hw_ring_tx_xmit(hw, ring, frags)
    }
    fn hw_ring_tx_head_update(&self, hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
        ring::hw_atl_b0_hw_ring_tx_head_update(hw, ring)
    }
    fn hw_ring_rx_receive(&self, hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
        ring::hw_atl_b0_hw_ring_rx_receive(hw, ring)
    }
    fn hw_ring_rx_fill(&self, hw: &mut AqHw, ring: &mut AqRing, sw_tail_old: u32) -> AqResult {
        ring::hw_atl_b0_hw_ring_rx_fill(hw, ring, sw_tail_old)
    }
    fn hw_ring_tx_init(&self, hw: &mut AqHw, ring: &mut AqRing, param: &AqRingParam) -> AqResult {
        ring::hw_atl_b0_hw_ring_tx_init(hw, ring, param)
    }
    fn hw_ring_rx_init(&self, hw: &mut AqHw, ring: &mut AqRing, param: &AqRingParam) -> AqResult {
        let strip = hw.cfg.is_vlan_rx_strip;
        ring::hw_atl_b0_hw_ring_rx_init(hw, ring, param, strip)
    }
    fn hw_ring_tx_start(&self, hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
        ring::hw_atl_b0_hw_ring_tx_start(hw, ring)
    }
    fn hw_ring_rx_start(&self, hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
        ring::hw_atl_b0_hw_ring_rx_start(hw, ring)
    }
    fn hw_ring_tx_stop(&self, hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
        ring::hw_atl_b0_hw_ring_tx_stop(hw, ring)
    }
    fn hw_ring_rx_stop(&self, hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
        ring::hw_atl_b0_hw_ring_rx_stop(hw, ring)
    }

    fn hw_irq_enable(&self, hw: &mut AqHw, mask: u64) -> AqResult {
        irq::hw_atl_b0_hw_irq_enable(hw, mask)
    }
    fn hw_irq_disable(&self, hw: &mut AqHw, mask: u64) -> AqResult {
        irq::hw_atl_b0_hw_irq_disable(hw, mask)
    }
    fn hw_irq_read(&self, hw: &mut AqHw) -> AqResult<u64> {
        irq::hw_atl_b0_hw_irq_read(hw)
    }
    fn hw_interrupt_moderation_set(&self, hw: &mut AqHw) -> AqResult {
        irq::hw_atl_b0_hw_interrupt_moderation_set(hw)
    }

    fn hw_packet_filter_set(&self, hw: &mut AqHw, packet_filter: u32) -> AqResult {
        filter::hw_atl_b0_hw_packet_filter_set(hw, packet_filter)
    }
    fn hw_multicast_list_set(
        &self,
        hw: &mut AqHw,
        ar_mac: &[[u8; 6]; AQ_HW_MC_MAX],
        count: u32,
    ) -> AqResult {
        filter::hw_atl_b0_hw_multicast_list_set(hw, ar_mac, count)
    }
    fn hw_filter_l2_set(&self, hw: &mut AqHw, data: &AqRxFilterL2) -> AqResult {
        filter::hw_atl_b0_hw_fl2_set(hw, data)
    }
    fn hw_filter_l2_clear(&self, hw: &mut AqHw, data: &AqRxFilterL2) -> AqResult {
        filter::hw_atl_b0_hw_fl2_clear(hw, data)
    }
    fn hw_filter_l3l4_set(&self, hw: &mut AqHw, data: &AqRxFilterL3l4) -> AqResult {
        filter::hw_atl_b0_hw_fl3l4_set(hw, data)
    }
    fn hw_filter_vlan_set(
        &self,
        hw: &mut AqHw,
        vlans: &[AqRxFilterVlan; AQ_VLAN_FILTERS],
    ) -> AqResult {
        filter::hw_atl_b0_hw_vlan_set(hw, vlans)
    }
    fn hw_filter_vlan_ctrl(&self, hw: &mut AqHw, enable: bool) -> AqResult {
        filter::hw_atl_b0_hw_vlan_ctrl(hw, enable)
    }

    fn hw_rss_set(&self, hw: &mut AqHw, rss: &AqRssParameters) -> AqResult {
        rss::hw_atl_b0_hw_rss_set(hw, rss)
    }
    fn hw_rss_hash_set(&self, hw: &mut AqHw, rss: &AqRssParameters) -> AqResult {
        rss::hw_atl_b0_hw_rss_hash_set(hw, rss)
    }
    fn hw_tc_rate_limit_set(&self, hw: &mut AqHw) -> AqResult {
        tc::hw_atl_b0_hw_init_tx_tc_rate_limit(hw)
    }
    fn hw_set_fc(&self, hw: &mut AqHw, fc: u32, tc: u32) -> AqResult {
        tc::hw_atl_b0_set_fc(hw, fc, tc)
    }
    fn hw_set_offload(&self, hw: &mut AqHw) -> AqResult {
        offload::hw_atl_b0_hw_offload_set(hw)
    }

    fn hw_get_regs(&self, hw: &mut AqHw, caps: &AqHwCaps, regs: &mut [u32]) -> AqResult {
        utils::hw_atl_utils_hw_get_regs(hw, caps, regs)
    }
    fn hw_get_hw_stats(&self, hw: &mut AqHw) -> Option<AqStats> {
        Some(utils::hw_atl_utils_get_hw_stats(hw))
    }
    fn hw_get_fw_version(&self, hw: &mut AqHw) -> u32 {
        utils::hw_atl_utils_get_fw_version(hw)
    }

    fn hw_ring_hwts_rx_fill(&self, hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
        ptp::hw_atl_b0_hw_ring_hwts_rx_fill(hw, ring)
    }
    fn hw_ring_hwts_rx_receive(&self, hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
        ptp::hw_atl_b0_hw_ring_hwts_rx_receive(hw, ring)
    }
    fn hw_get_ptp_ts(&self, hw: &mut AqHw) -> u64 {
        ptp::hw_atl_b0_get_ptp_ts(hw)
    }
    fn hw_adj_sys_clock(&self, hw: &mut AqHw, delta: i64) -> AqResult {
        ptp::hw_atl_b0_adj_sys_clock(hw, delta)
    }
    fn hw_set_sys_clock(&self, hw: &mut AqHw, time: u64, ts: u64) -> AqResult {
        ptp::hw_atl_b0_set_sys_clock(hw, time, ts)
    }
    fn hw_ts_to_sys_clock(&self, hw: &mut AqHw, ts: u64) -> AqResult<u64> {
        ptp::hw_atl_b0_ts_to_sys_clock(hw, ts)
    }
    fn hw_adj_clock_freq(&self, hw: &mut AqHw, ppb: i32) -> AqResult {
        ptp::hw_atl_b0_adj_clock_freq(hw, ppb)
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
        ptp::hw_atl_b0_gpio_pulse(hw, index, clk_sel, start, period, hightime)
    }
    fn hw_extts_gpio_enable(
        &self,
        hw: &mut AqHw,
        index: u32,
        channel: u32,
        enable: bool,
    ) -> AqResult {
        ptp::hw_atl_b0_extts_gpio_enable(hw, index, channel, enable)
    }
    fn hw_get_sync_ts(&self, hw: &mut AqHw) -> AqResult<u64> {
        ptp::hw_atl_b0_get_sync_ts(hw)
    }
    fn rx_extract_ts(&self, hw: &mut AqHw, p: &[u8], timestamp: &mut u64) -> u16 {
        ptp::hw_atl_b0_rx_extract_ts(hw, p, timestamp)
    }
    fn extract_hwts(&self, hw: &mut AqHw, p: &[u8]) -> AqResult<u64> {
        ptp::hw_atl_b0_extract_hwts(hw, p)
    }

    fn hw_set_loopback(&self, hw: &mut AqHw, mode: u32, enable: bool) -> AqResult {
        misc::hw_atl_b0_set_loopback(hw, mode, enable)
    }
    fn hw_get_mac_temp(&self, hw: &mut AqHw) -> AqResult<u32> {
        misc::hw_atl_b0_get_mac_temp(hw)
    }
    fn hw_read_module_eeprom(
        &self,
        hw: &mut AqHw,
        dev_addr: u8,
        reg_start_addr: u8,
        data: &mut [u8],
    ) -> AqResult {
        misc::hw_atl_b0_read_module_eeprom(hw, dev_addr, reg_start_addr, data)
    }
}

/// `hw_atl_b0_hw_mac_addr_set` on [`HW_ATL_B0_MAC`].
pub fn hw_atl_b0_hw_mac_addr_set(hw: &mut AqHw, mac: &[u8; 6]) -> AqResult {
    mac_addr_set(hw, HW_ATL_B0_MAC, *mac);
    hw.err_from_flags()
}

/// `hw_atl_b0_hw_init`: TX + RX path, MAC filter, firmware link speed
/// + `MPI_INIT` (results ignored, as in Linux), QoS + RSS, the PCI MRRS
///   limit and TX DMA request limit, link status reset + an initial
///   statistics read, the interrupt block, then offloads.
pub fn hw_atl_b0_hw_init(hw: &mut AqHw, mac: &[u8; 6]) -> AqResult {
    let tpo2 = hw.is_chip_feature(ATL_HW_CHIP_TPO2);
    let rpf2 = hw.is_chip_feature(ATL_HW_CHIP_RPF2);
    let tc_mode = hw.cfg.tc_mode.hw_value();
    init_tx_path(hw, false, tc_mode, tpo2);
    let ctrl1 = rss_ctrl1(hw);
    init_rx_path(hw, false, tc_mode, rpf2, ctrl1);
    let _ = hw_atl_b0_hw_mac_addr_set(hw, mac);

    let fw = hw.fw()?;
    let speed = hw.cfg.link_speed_msk;
    let _ = fw.set_link_speed(hw, speed);
    let _ = fw.set_state(hw, FwState::Init);

    let _ = tc::hw_atl_b0_hw_qos_set(hw);
    let rss = hw.cfg.aq_rss;
    let _ = rss::hw_atl_b0_hw_rss_set(hw, &rss);
    let _ = rss::hw_atl_b0_hw_rss_hash_set(hw, &rss);

    // Force limit MRRS on RDM/TDM to 2K.
    let val = read_reg(hw, llh_internal::PCI_REG_CONTROL6_ADR);
    write_reg(
        hw,
        llh_internal::PCI_REG_CONTROL6_ADR,
        (val & !PCI_CTL6_MRRSMASK) | PCI_CTL6_MRRSVAL,
    );
    // TX DMA total request limit: B0 handles at most (8K - MRRS) of
    // incoming DMA data; 24 in 256-byte units.
    write_reg(
        hw,
        llh_internal::TX_DMA_TOTAL_REQ_LIMIT_ADR,
        TX_DMA_TOTAL_REQ_LIMIT,
    );

    // Reset link status and read out initial hardware counters.
    hw.aq_link_status.mbps = 0;
    let _ = fw.update_stats(hw);

    hw.err_from_flags()?;

    let (irq_type, vecs, irq_mask, link_irq_vec) = (
        hw.cfg.irq_type,
        hw.cfg.vecs,
        hw.caps().irq_mask,
        hw.cfg.link_irq_vec,
    );
    init_interrupts(hw, irq_type, vecs, irq_mask, GEN_IRQ_MAP0_B0, link_irq_vec);

    let _ = offload::hw_atl_b0_hw_offload_set(hw);
    Ok(())
}
