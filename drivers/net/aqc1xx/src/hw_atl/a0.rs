// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! Atlantic A0 hardware ops — Linux `hw_atl/hw_atl_a0.c`
//! (`hw_atl_ops_a0`, D-series revision 1).
//!
//! A0 shares the B0 register map for rings, filters and interrupts;
//! it differs in reset (GLB soft-reset dance, no firmware reboot), the
//! RX path (no accept-untagged, no RPF2), the TX DMA debug writes, the
//! four-field error-interrupt map, the IRQ enable (error interrupt
//! always on) and the descriptor-0 RX errata.

#![allow(dead_code)]

// The kernel services, through the OS facade (`crate::os`).
use crate::os::{narf_scheduler, narf_time};
use narf_driver_macros::barrier::{dma_rmb, dma_wmb};

use crate::hw::{read_reg, write_reg};
use crate::hw::{
    AqHw, AqHwCaps, AqResult, AqRssParameters, AqRxFilterL3l4, AqStats, FwOps, FwState, HwOp,
    HwOps, NicError, RegIo, AQ_CFG_INTERRUPT_MODERATION_AUTO, AQ_CFG_IRQ_MASK, AQ_HW_MC_MAX,
    IFF_BROADCAST, IFF_MULTICAST, IFF_PROMISC,
};
use crate::hw_atl::b0::ring::{RxdWb, RXD_WB_DD};
use crate::hw_atl::b0::{
    self, init_interrupts, init_rx_path, init_tx_path, mac_addr_set, ring as b0ring,
};
use crate::hw_atl::llh;
use crate::hw_atl::utils;
use crate::ring::{AqRing, AqRingParam};

pub(crate) use crate::hw_atl::a0_internal::*;

/// TX DMA debug control (`HW_ATL_TX_DMA_DEBUG_CTL_ADR`).
pub(crate) const REG_TX_DMA_DEBUG_CTL: u64 = 0x8920;
pub(crate) const TX_DMA_DEBUG_CTL_SET: u32 = 0x8000_00B8;
pub(crate) const TX_DMA_DEBUG_CTL_CLEAR: u32 = 0x0000_00B8;
/// General IRQ status (`HW_ATL_GEN_INTR_STAT_ADR`).
pub(crate) const REG_GEN_INTR_STAT: u64 = 0x21A4;
/// General IRQ map 0, A0: the error interrupt in all four fields.
pub(crate) const GEN_IRQ_MAP0_A0: u32 = (HW_ATL_A0_ERR_INT << 0x18)
    | (1 << 0x1F)
    | (HW_ATL_A0_ERR_INT << 0x10)
    | (1 << 0x17)
    | (HW_ATL_A0_ERR_INT << 8)
    | (1 << 0xF)
    | HW_ATL_A0_ERR_INT
    | (1 << 0x7);
/// A0 RSS control 1 when RSS is on (`0xB3333333`).
pub(crate) const A0_RSS_CTRL1_ENABLED: u32 = 0xB333_3333;
/// A0 RX completion test (`status & 0x5`).
pub(crate) const RXD_WB_DONE_A0: u16 = 0x0005;
/// RX DMA descriptor status bit 4 — the descriptor-engine reset trigger.
pub(crate) const RX_DMA_STAT_BIT4: u32 = 1 << 4;

/// `hw_atl_a0_hw_reset` register sequence (no firmware state change):
/// register-reset-disable dance, flush, GLB soft reset (10 x 1 ms),
/// ITR reset (10 x 1 ms).
pub(crate) fn a0_reset_regs(regs: &dyn RegIo) -> AqResult {
    llh::glb_glb_reg_res_dis_set(regs, 1);
    llh::pci_pci_reg_res_dis_set(regs, 0);
    llh::rx_rx_reg_res_dis_set(regs, 0);
    llh::tx_tx_reg_res_dis_set(regs, 0);
    // HW_ATL_FLUSH().
    let _ = regs.read32(b0::REG_ALIVE_CHECK);
    llh::glb_soft_res_set(regs, 1);
    let reset_done = narf_scheduler::responsive_spin_until(
        || llh::glb_soft_res_get(regs) == 0,
        narf_time::Deadline::after_ms(10),
    );
    if !reset_done {
        return Err(NicError::FwTimeout);
    }
    llh::itr_irq_reg_res_dis_set(regs, 0);
    llh::itr_res_irq_set(regs, 1);
    let itr_done = narf_scheduler::responsive_spin_until(
        || llh::itr_res_irq_get(regs) == 0,
        narf_time::Deadline::after_ms(10),
    );
    if !itr_done {
        return Err(NicError::FwTimeout);
    }
    Ok(())
}

/// Decode an A0 writeback, mirroring `hw_atl_a0_hw_ring_rx_receive`'s
/// summary: DMA-error only, L4 trusted on the enable bit + a clear
/// error bit, no `Fail`.
pub fn decode_rx_wb_a0(wb: &RxdWb, frame_max: u32) -> b0ring::RxDecode {
    use b0ring::{
        RxCsumResult, RXD_WB_CSUM_EN_SHIFT, RXD_WB_DMA_ERR, RXD_WB_EOP, RXD_WB_PKTTYPE_MSK,
        RXD_WB_PKTTYPE_SHIFT, RXD_WB_RXSTAT_MSK, RXD_WB_RXSTAT_SHIFT,
    };
    let status = wb.status;
    let type_ = wb.type_;
    let rx_stat = (status & RXD_WB_RXSTAT_MSK) >> RXD_WB_RXSTAT_SHIFT;
    let pkt_type = (type_ & RXD_WB_PKTTYPE_MSK) >> RXD_WB_PKTTYPE_SHIFT;
    let csum_en = (type_ >> RXD_WB_CSUM_EN_SHIFT) & 0x3;
    let is_eop = status & RXD_WB_EOP != 0;
    let error = (type_ & RXD_WB_DMA_ERR) != 0;
    let pkt_len = u32::from(wb.pkt_len);
    let mut l4_ok = false;
    if csum_en & 0x2 != 0 && ((pkt_type & 0x1C) == 0x04 || (pkt_type & 0x1C) == 0x00) {
        l4_ok = (rx_stat & 0x4) == 0;
    }
    let csum = if l4_ok {
        RxCsumResult::Ok
    } else {
        RxCsumResult::None
    };
    let len = if is_eop {
        let r = pkt_len % frame_max;
        if r == 0 {
            frame_max as usize
        } else {
            r as usize
        }
    } else {
        core::cmp::min(pkt_len, frame_max) as usize
    };
    b0ring::RxDecode {
        len,
        csum,
        error,
        is_eop,
    }
}

/// Sample an A0 RX slot (completion test `status & 0x5`).
#[inline]
pub(crate) fn sample_a0_wb(mut dword: impl FnMut(usize) -> u32) -> Option<RxdWb> {
    RxdWb::sample_with(&mut dword, RXD_WB_DONE_A0)
}

/// `hw_atl_ops_a0`.
#[derive(Debug)]
pub struct HwAtlA0;

/// `hw_atl_ops_a0`.
pub static HW_ATL_OPS_A0: HwAtlA0 = HwAtlA0;

impl dyn HwOps {
    /// Whether this is `hw_atl_ops_a0`. Asked of the type: the tables have no
    /// size, so two of them may lie at one address.
    pub fn is_a0(&self) -> bool {
        let ops: &dyn core::any::Any = self;
        ops.is::<HwAtlA0>()
    }
}

impl HwOps for HwAtlA0 {
    fn name(&self) -> &'static str {
        "hw_atl_ops_a0"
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
                | FilterL3l4Set
                | MulticastListSet
                | InterruptModerationSet
                | RssSet
                | RssHashSet
                | GetRegs
                | GetHwStats
                | GetFwVersion
        )
    }

    fn hw_soft_reset(&self, hw: &mut AqHw) -> AqResult {
        utils::hw_atl_utils_soft_reset(hw)
    }

    fn hw_prepare(&self, hw: &mut AqHw) -> AqResult<&'static dyn FwOps> {
        utils::hw_atl_utils_initfw(hw)
    }

    /// `hw_atl_a0_hw_mac_addr_set`.
    fn hw_set_mac_address(&self, hw: &mut AqHw, mac: &[u8; 6]) -> AqResult {
        mac_addr_set(hw, HW_ATL_A0_MAC, *mac);
        hw.err_from_flags()
    }

    /// `hw_atl_a0_hw_reset`: GLB soft-reset + ITR reset dance, then
    /// firmware `MPI_RESET` (result ignored, as in Linux).
    fn hw_reset(&self, hw: &mut AqHw) -> AqResult {
        a0_reset_regs(hw)?;
        let fw = hw.fw()?;
        let _ = fw.set_state(hw, FwState::Reset);
        hw.err_from_flags()
    }

    /// `hw_atl_a0_hw_init`.
    fn hw_init(&self, hw: &mut AqHw, mac: &[u8; 6]) -> AqResult {
        init_tx_path(hw, true, 0, false);
        let rss_ctrl1 = if hw.cfg.is_rss {
            A0_RSS_CTRL1_ENABLED
        } else {
            0
        };
        init_rx_path(hw, true, 0, false, rss_ctrl1);
        let _ = self.hw_set_mac_address(hw, mac);

        let fw = hw.fw()?;
        let speed = hw.cfg.link_speed_msk;
        let _ = fw.set_link_speed(hw, speed);
        let _ = fw.set_state(hw, FwState::Init);

        llh::reg_tx_dma_debug_ctl_set(hw, TX_DMA_DEBUG_CTL_SET);
        llh::reg_tx_dma_debug_ctl_set(hw, TX_DMA_DEBUG_CTL_CLEAR);

        let _ = hw_atl_a0_hw_qos_set(hw);
        let rss = hw.cfg.aq_rss;
        let _ = self.hw_rss_set(hw, &rss);
        let _ = self.hw_rss_hash_set(hw, &rss);

        hw.aq_link_status.mbps = 0;
        let _ = fw.update_stats(hw);

        hw.err_from_flags()?;

        let (irq_type, vecs, irq_mask) = (hw.cfg.irq_type, hw.cfg.vecs, hw.caps().irq_mask);
        init_interrupts(hw, irq_type, vecs, irq_mask, GEN_IRQ_MAP0_A0, 0);
        let _ = hw_atl_a0_hw_offload_set(hw);
        Ok(())
    }

    /// `hw_atl_a0_hw_start`.
    fn hw_start(&self, hw: &mut AqHw) -> AqResult {
        b0::hw_atl_b0_hw_start(hw)
    }

    /// `hw_atl_a0_hw_stop`.
    fn hw_stop(&self, hw: &mut AqHw) -> AqResult {
        let _ = self.hw_irq_disable(hw, u64::from(HW_ATL_A0_INT_MASK));
        hw.err_from_flags()
    }

    fn hw_ring_tx_xmit(&self, hw: &mut AqHw, ring: &mut AqRing, frags: u32) -> AqResult {
        hw_atl_a0_hw_ring_tx_xmit(hw, ring, frags)
    }

    /// `hw_atl_a0_hw_ring_tx_head_update` (no range check on A0).
    fn hw_ring_tx_head_update(&self, hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
        let hw_head = llh::tdm_tx_desc_head_ptr_get(hw, ring.idx);
        if hw.flags_test(crate::hw::AQ_HW_FLAG_ERR_UNPLUG) {
            return Err(NicError::Unplugged);
        }
        ring.hw_head = hw_head;
        hw.err_from_flags()
    }

    fn hw_ring_rx_fill(&self, hw: &mut AqHw, ring: &mut AqRing, sw_tail_old: u32) -> AqResult {
        b0ring::hw_atl_b0_hw_ring_rx_fill(hw, ring, sw_tail_old)
    }

    /// `hw_atl_a0_hw_ring_rx_receive` with the descriptor-0 errata.
    fn hw_ring_rx_receive(&self, hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
        let is_rss = hw.cfg.is_rss;
        while ring.hw_head != ring.sw_tail {
            let head = ring.hw_head;
            let wb = match sample_a0_wb(|d| ring.read_desc_dword(head, d)) {
                Some(wb) => wb,
                None => {
                    // RxD is not done.
                    if llh::reg_rx_dma_desc_status_get(hw, ring.idx) & RX_DMA_STAT_BIT4 != 0 {
                        llh::rdm_rx_desc_en_set(hw, 0, ring.idx);
                        llh::rdm_rx_desc_res_set(hw, 1, ring.idx);
                        llh::rdm_rx_desc_res_set(hw, 0, ring.idx);
                        llh::rdm_rx_desc_en_set(hw, 1, ring.idx);
                    }
                    if head != 0 || llh::rdm_rx_desc_head_ptr_get(hw, ring.idx) < 2 {
                        break;
                    }
                    // Descriptor 1 done while descriptor 0 never was:
                    // synthesise descriptor 0's completion in place.
                    if ring.read_desc_dword(1, 2) as u16 & RXD_WB_DD == 0 {
                        break;
                    }
                    dma_rmb();
                    let status_len = (1514u32 << 16) | 3;
                    ring.write_desc_dword(head, 2, status_len);
                    RxdWb {
                        type_: ring.read_desc_dword(head, 0),
                        rss_hash: ring.read_desc_dword(head, 1),
                        status: 3,
                        pkt_len: 1514,
                        next_desc_ptr: 0,
                        vlan: 0,
                    }
                }
            };
            let mut status = wb.status;
            let frame_max = u32::from(ring.frame_max);
            let next = ring.next_dx(head);
            let buff = &mut ring.buff_ring[head as usize];
            if status & 0x3 != 0x3 {
                status |= 4;
            }
            let mut is_err = u32::from(status) & 0x1C;
            let csum_en = wb.type_ & (0x3 << 19);
            let pkt_type = 0xFF & (wb.type_ >> 4);
            if csum_en != 0 {
                if pkt_type & 0x3 == 0 {
                    buff.is_ip_cso = is_err & 0x08 == 0;
                }
                if pkt_type & 0x1C == 0x4 {
                    buff.is_udp_cso = is_err & 0x10 == 0;
                } else if pkt_type & 0x1C == 0 {
                    buff.is_tcp_cso = is_err & 0x10 == 0;
                }
                // Checksum offload workaround for small packets.
                if wb.pkt_len <= 60 {
                    buff.is_ip_cso = false;
                    buff.is_cso_err = false;
                }
            }
            is_err &= !0x18;
            is_err &= !0x04;
            if is_err != 0 || wb.type_ & 0x1000 != 0 {
                buff.is_error = true;
            } else {
                if is_rss {
                    let rss_type = wb.type_ & 0xF;
                    if rss_type != 0 && rss_type < 0x8 {
                        buff.is_hash_l4 = rss_type == 0x4 || rss_type == 0x5;
                        buff.rss_hash = wb.rss_hash;
                    }
                }
                if status & 0x2 != 0 {
                    let len = u32::from(wb.pkt_len) % frame_max;
                    buff.len = if len != 0 {
                        len as u16
                    } else {
                        frame_max as u16
                    };
                    buff.next = 0;
                    buff.is_eop = true;
                } else {
                    buff.next = next as u16;
                    ring.stats.rx.jumbo_packets += 1;
                }
            }
            ring.hw_head = next;
        }
        hw.err_from_flags()
    }

    fn hw_ring_tx_init(&self, hw: &mut AqHw, ring: &mut AqRing, param: &AqRingParam) -> AqResult {
        b0ring::hw_atl_b0_hw_ring_tx_init(hw, ring, param)
    }
    /// `hw_atl_a0_hw_ring_rx_init` (VLAN stripping always off on A0).
    fn hw_ring_rx_init(&self, hw: &mut AqHw, ring: &mut AqRing, param: &AqRingParam) -> AqResult {
        b0ring::hw_atl_b0_hw_ring_rx_init(hw, ring, param, false)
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

    /// `hw_atl_a0_hw_irq_enable`: the error interrupt stays enabled.
    fn hw_irq_enable(&self, hw: &mut AqHw, mask: u64) -> AqResult {
        llh::itr_irq_msk_setlsw_set(hw, (mask as u32) | (1 << HW_ATL_A0_ERR_INT));
        hw.err_from_flags()
    }
    /// `hw_atl_a0_hw_irq_disable`: `dpc++` only when the general
    /// interrupt status shows bit 16.
    fn hw_irq_disable(&self, hw: &mut AqHw, mask: u64) -> AqResult {
        llh::itr_irq_msk_clearlsw_set(hw, mask as u32);
        llh::itr_irq_status_clearlsw_set(hw, mask as u32);
        if llh::reg_gen_irq_status_get(hw) & (1 << 16) != 0 {
            hw.dpc.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
        hw.err_from_flags()
    }
    fn hw_irq_read(&self, hw: &mut AqHw) -> AqResult<u64> {
        let mask = u64::from(llh::itr_irq_statuslsw_get(hw));
        hw.err_from_flags().map(|()| mask)
    }

    /// `hw_atl_a0_hw_packet_filter_set`.
    fn hw_packet_filter_set(&self, hw: &mut AqHw, packet_filter: u32) -> AqResult {
        hw_atl_a0_hw_packet_filter_set(hw, packet_filter)
    }
    /// `hw_atl_a0_hw_multicast_list_set`.
    fn hw_multicast_list_set(
        &self,
        hw: &mut AqHw,
        ar_mac: &[[u8; 6]; AQ_HW_MC_MAX],
        count: u32,
    ) -> AqResult {
        hw_atl_a0_hw_multicast_list_set(hw, ar_mac, count)
    }
    /// `hw_atl_a0_hw_fl3l4_set`.
    fn hw_filter_l3l4_set(&self, hw: &mut AqHw, data: &AqRxFilterL3l4) -> AqResult {
        hw_atl_a0_hw_fl3l4_set(hw, data)
    }
    fn hw_interrupt_moderation_set(&self, hw: &mut AqHw) -> AqResult {
        hw_atl_a0_hw_interrupt_moderation_set(hw)
    }
    /// `hw_atl_a0_hw_rss_set`: the B0 algorithm over
    /// `HW_ATL_A0_RSS_REDIRECTION_MAX` 3-bit entries (both are 64 x 3).
    fn hw_rss_set(&self, hw: &mut AqHw, rss: &AqRssParameters) -> AqResult {
        const _: () = assert!(
            HW_ATL_A0_RSS_REDIRECTION_MAX
                == crate::hw_atl::b0_internal::HW_ATL_B0_RSS_REDIRECTION_MAX
                && HW_ATL_A0_RSS_REDIRECTION_BITS
                    == crate::hw_atl::b0_internal::HW_ATL_B0_RSS_REDIRECTION_BITS
        );
        crate::hw_atl::b0::rss::hw_atl_b0_hw_rss_set(hw, rss)
    }
    /// `hw_atl_a0_hw_rss_hash_set` (the B0 body).
    fn hw_rss_hash_set(&self, hw: &mut AqHw, rss: &AqRssParameters) -> AqResult {
        crate::hw_atl::b0::rss::hw_atl_b0_hw_rss_hash_set(hw, rss)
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
}

/// `hw_timers_tbl_` of `hw_atl_a0_hw_interrupt_moderation_set`: the RX
/// throttle per `hw_atl_utils_mbps_2_speed_index` row.
pub(crate) const HW_ATL_A0_TIMERS_TBL: [u32; 6] = [0x01C, 0x039, 0x039, 0x073, 0x120, 0x1FF];

/// `hw_atl_a0_hw_interrupt_moderation_set`: a fixed `itr` (us) becomes
/// throttle `0x80000000 | min(AQ_CFG_IRQ_MASK, itr / 2) << 16`; AUTO
/// takes the speed table (or no throttle while the counter at `0x2A00`
/// is below the link speed) and re-arms that counter; 0 turns
/// throttling off. Every ring gets the word, highest first.
pub fn hw_atl_a0_hw_interrupt_moderation_set(hw: &mut AqHw) -> AqResult {
    let itr = hw.cfg.itr;
    let itr_rx = if itr != 0 {
        if itr != AQ_CFG_INTERRUPT_MODERATION_AUTO {
            let itr_ = core::cmp::min(AQ_CFG_IRQ_MASK, itr >> 1);
            0x8000_0000 | (itr_ << 0x10)
        } else {
            let n = 0xFFFF & read_reg(hw, 0x0000_2A00);
            let itr_rx = if n < hw.aq_link_status.mbps {
                0
            } else {
                let speed_index = utils::hw_atl_utils_mbps_2_speed_index(hw.aq_link_status.mbps);
                0x8000_0000 | (HW_ATL_A0_TIMERS_TBL[speed_index as usize] << 0x10)
            };
            write_reg(hw, 0x0000_2A00, 0x4000_0000);
            write_reg(hw, 0x0000_2A00, 0x8D00_0000);
            itr_rx
        }
    } else {
        0
    };
    for i in (0..HW_ATL_A0_RINGS_MAX).rev() {
        llh::reg_irq_thr_set(hw, itr_rx, i);
    }
    hw.err_from_flags()
}

/// `hw_atl_a0_hw_offload_set`: TX and RX IPv4 header + TCP/UDP checksum
/// offload on (A0 ignores `NETIF_F_RXCSUM`), LSO on every queue. A0
/// has no LRO and no `hw_set_offload` op.
pub fn hw_atl_a0_hw_offload_set(hw: &mut AqHw) -> AqResult {
    // TX checksums offloads.
    llh::tpo_ipv4header_crc_offload_en_set(hw, 1);
    llh::tpo_tcp_udp_crc_offload_en_set(hw, 1);
    // RX checksums offloads.
    llh::rpo_ipv4header_crc_offload_en_set(hw, 1);
    llh::rpo_tcp_udp_crc_offload_en_set(hw, 1);
    // LSO offloads.
    llh::tdm_large_send_offload_en_set(hw, 0xFFFF_FFFF);
    hw.err_from_flags()
}

/// `hw_atl_a0_hw_ring_tx_xmit`: A0's descriptor builder — a TCP LSO
/// context (L2/L3/L4 lengths, MSS, IPv6) is the only context A0 knows
/// (no UDP LSO, no VLAN insertion, no timestamp request); data
/// descriptors carry PAY_LEN, LSO + context-enable after a context, the
/// checksum requests, and EOP + writeback on the last buffer. Then the
/// tail (`hw_atl_a0_hw_tx_ring_tail_update`).
pub fn hw_atl_a0_hw_ring_tx_xmit(hw: &mut AqHw, ring: &mut AqRing, frags: u32) -> AqResult {
    let first = ring.buff_ring[ring.sw_tail as usize];
    let mut pkt_len = if first.is_eop && first.is_sop {
        u32::from(first.len)
    } else {
        first.len_pkt
    };
    let mut is_gso = false;
    for _ in 0..frags {
        let buff = ring.buff_ring[ring.sw_tail as usize];
        let mut txd = b0ring::TxDesc::default();
        if buff.is_gso_tcp {
            txd.ctl |= (u32::from(buff.len_l3) << 31)
                | (u32::from(buff.len_l2) << 24)
                | HW_ATL_A0_TXD_CTL_CMD_TCP
                | HW_ATL_A0_TXD_CTL_DESC_TYPE_TXC;
            txd.ctl2 |=
                (buff.mss << 16) | (u32::from(buff.len_l4) << 8) | (u32::from(buff.len_l3) >> 1);
            pkt_len = pkt_len.wrapping_sub(
                u32::from(buff.len_l4) + u32::from(buff.len_l3) + u32::from(buff.len_l2),
            );
            is_gso = true;
            if buff.is_ipv6 {
                txd.ctl |= HW_ATL_A0_TXD_CTL_CMD_IPV6;
            }
        } else {
            txd.buf_addr = buff.pa;
            txd.ctl |= HW_ATL_A0_TXD_CTL_BLEN & (u32::from(buff.len) << 4);
            txd.ctl |= HW_ATL_A0_TXD_CTL_DESC_TYPE_TXD;
            // PAY_LEN
            txd.ctl2 |= HW_ATL_A0_TXD_CTL2_LEN & (pkt_len << 14);
            if is_gso {
                txd.ctl |= HW_ATL_A0_TXD_CTL_CMD_LSO;
                txd.ctl2 |= HW_ATL_A0_TXD_CTL2_CTX_EN;
            }
            // Tx checksum offloads.
            if buff.is_ip_cso {
                txd.ctl |= HW_ATL_A0_TXD_CTL_CMD_IPCSO;
            }
            if buff.is_udp_cso || buff.is_tcp_cso {
                txd.ctl |= HW_ATL_A0_TXD_CTL_CMD_TUCSO;
            }
            if buff.is_eop {
                txd.ctl |= HW_ATL_A0_TXD_CTL_EOP;
                txd.ctl |= HW_ATL_A0_TXD_CTL_CMD_WB;
                is_gso = false;
            }
        }
        ring.write_desc(ring.sw_tail, txd.words());
        ring.sw_tail = ring.next_dx(ring.sw_tail);
    }
    dma_wmb();
    b0ring::tx_ring_tail_update(hw, ring);
    hw.err_from_flags()
}

// ── RX filters (lane filt) ──────────────────────────────────────────
// `hw_atl_ops_a0` has no L2 (ethertype) or VLAN filter ops: those are
// NULL in Linux, so the `HwOps` defaults refuse with `-EOPNOTSUPP`.

/// `hw_atl_a0_hw_packet_filter_set`: L2 promiscuous = `IFF_PROMISC`,
/// multicast filter 0 = `IFF_MULTICAST`, broadcast = `IFF_BROADCAST`;
/// `is_mc_list_enabled` follows `IFF_MULTICAST`, and the unicast
/// filters `HW_ATL_A0_MAC_MIN..MAX` are enabled up to `mc_list_count`
/// while it is set.
pub fn hw_atl_a0_hw_packet_filter_set(hw: &mut AqHw, packet_filter: u32) -> AqResult {
    let is = |f: u32| b0::filter::is_filter_enabled(packet_filter, f);

    llh::rpfl2promiscuous_mode_en_set(hw, is(IFF_PROMISC));
    llh::rpfl2multicast_flr_en_set(hw, is(IFF_MULTICAST), 0);
    llh::rpfl2broadcast_en_set(hw, is(IFF_BROADCAST));

    hw.cfg.is_mc_list_enabled = is(IFF_MULTICAST) != 0;

    let (mc_enabled, mc_count) = (hw.cfg.is_mc_list_enabled, u32::from(hw.cfg.mc_list_count));
    for i in HW_ATL_A0_MAC_MIN..HW_ATL_A0_MAC_MAX {
        llh::rpfl2_uc_flr_en_set(hw, u32::from(mc_enabled && i <= mc_count), i);
    }

    hw.err_from_flags()
}

/// `hw_atl_a0_hw_multicast_list_set`: `-EBADRQC` above
/// `HW_ATL_A0_MAC_MAX - HW_ATL_A0_MAC_MIN` addresses; otherwise each
/// address goes to unicast filter `HW_ATL_A0_MAC_MIN + i` (disable,
/// address words, enable = `is_mc_list_enabled`), counting
/// `mc_list_count` up as it goes.
pub fn hw_atl_a0_hw_multicast_list_set(
    hw: &mut AqHw,
    ar_mac: &[[u8; 6]; AQ_HW_MC_MAX],
    count: u32,
) -> AqResult {
    if count > HW_ATL_A0_MAC_MAX - HW_ATL_A0_MAC_MIN {
        return Err(NicError::BadRqc);
    }
    hw.cfg.mc_list_count = 0;
    while u32::from(hw.cfg.mc_list_count) < count {
        let i = u32::from(hw.cfg.mc_list_count);
        let (l, h) = b0::mac_filter_words(ar_mac[i as usize]);

        llh::rpfl2_uc_flr_en_set(hw, 0, HW_ATL_A0_MAC_MIN + i);

        llh::rpfl2unicast_dest_addresslsw_set(hw, l, HW_ATL_A0_MAC_MIN + i);

        llh::rpfl2unicast_dest_addressmsw_set(hw, h, HW_ATL_A0_MAC_MIN + i);

        let en = u32::from(hw.cfg.is_mc_list_enabled);
        llh::rpfl2_uc_flr_en_set(hw, en, HW_ATL_A0_MAC_MIN + i);

        hw.cfg.mc_list_count += 1;
    }

    hw.err_from_flags()
}

/// `hw_atl_a0_hw_fl3l4_clear` (static in Linux): the same sequence as
/// `hw_atl_b0_hw_fl3l4_clear`.
pub fn hw_atl_a0_hw_fl3l4_clear(hw: &mut AqHw, data: &AqRxFilterL3l4) -> AqResult {
    b0::filter::hw_atl_b0_hw_fl3l4_clear(hw, data)
}

/// `hw_atl_a0_hw_fl3l4_set`: clear the slot; with any command bit set
/// write both addresses; then both ports (unconditionally, unlike B0)
/// and the command word.
pub fn hw_atl_a0_hw_fl3l4_set(hw: &mut AqHw, data: &AqRxFilterL3l4) -> AqResult {
    let location = data.location;

    let _ = hw_atl_a0_hw_fl3l4_clear(hw, data);

    if data.cmd != 0 {
        if data.is_ipv6 == 0 {
            llh::rpfl3l4_ipv4_dest_addr_set(hw, location, data.ip_dst[0]);
            llh::rpfl3l4_ipv4_src_addr_set(hw, location, data.ip_src[0]);
        } else {
            llh::rpfl3l4_ipv6_dest_addr_set(hw, location, &data.ip_dst);
            llh::rpfl3l4_ipv6_src_addr_set(hw, location, &data.ip_src);
        }
    }
    llh::rpf_l4_dpd_set(hw, u32::from(data.p_dst), u32::from(location));
    llh::rpf_l4_spd_set(hw, u32::from(data.p_src), u32::from(location));
    llh::rpfl3l4_cmd_set(hw, location, data.cmd);

    hw.err_from_flags()
}

/// `hw_atl_a0_hw_qos_set`: descriptor-rate timer (reset 0, limit 0xA),
/// VM / descriptor / data arbitration RR, TC0's data credit 0xFFF and
/// weight 0x64, descriptor credit 0x50 and weight 0x1E, TC0 TX buffer
/// `HW_ATL_A0_TXBUF_MAX` and RX buffer `HW_ATL_A0_RXBUF_MAX` (KiB) with
/// 66 % / 50 % thresholds, RX XOFF from the requested flow control, and
/// every 802.1p priority on TC0 (A0 has one TC).
pub fn hw_atl_a0_hw_qos_set(hw: &mut AqHw) -> AqResult {
    use crate::hw_atl::b0::tc::buff_threshold;
    let tc = 0u32;

    // TPS Descriptor rate init.
    llh::tps_tx_pkt_shed_desc_rate_curr_time_res_set(hw, 0x0);
    llh::tps_tx_pkt_shed_desc_rate_lim_set(hw, 0xA);

    // TPS VM init.
    llh::tps_tx_pkt_shed_desc_vm_arb_mode_set(hw, 0);

    // TPS TC credits init.
    llh::tps_tx_pkt_shed_desc_tc_arb_mode_set(hw, 0);
    llh::tps_tx_pkt_shed_data_arb_mode_set(hw, 0);

    llh::tps_tx_pkt_shed_tc_data_max_credit_set(hw, 0, 0xFFF);
    llh::tps_tx_pkt_shed_tc_data_weight_set(hw, 0, 0x64);
    llh::tps_tx_pkt_shed_desc_tc_max_credit_set(hw, 0, 0x50);
    llh::tps_tx_pkt_shed_desc_tc_weight_set(hw, 0, 0x1E);

    // Tx buf size.
    let buff_size = HW_ATL_A0_TXBUF_MAX;
    llh::tpb_tx_pkt_buff_size_per_tc_set(hw, buff_size, tc);
    llh::tpb_tx_buff_hi_threshold_per_tc_set(hw, buff_threshold(buff_size, 66), tc);
    llh::tpb_tx_buff_lo_threshold_per_tc_set(hw, buff_threshold(buff_size, 50), tc);

    // QoS Rx buf size per TC.
    let is_rx_flow_control = crate::hw::AQ_NIC_FC_RX & hw.cfg.fc.req != 0;
    let buff_size = HW_ATL_A0_RXBUF_MAX;
    llh::rpb_rx_pkt_buff_size_per_tc_set(hw, buff_size, tc);
    llh::rpb_rx_buff_hi_threshold_per_tc_set(hw, buff_threshold(buff_size, 66), tc);
    llh::rpb_rx_buff_lo_threshold_per_tc_set(hw, buff_threshold(buff_size, 50), tc);
    llh::rpb_rx_xoff_en_per_tc_set(hw, u32::from(is_rx_flow_control), tc);

    // QoS 802.1p priority -> TC mapping (priorities 7 down to 0).
    for i_priority in (0..8u32).rev() {
        llh::rpf_rpb_user_priority_tc_map_set(hw, i_priority, 0);
    }

    hw.err_from_flags()
}
