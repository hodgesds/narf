// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! B0 descriptor rings — Linux `hw_atl_b0.c` ring ops and the
//! `hw_atl_txd_s` / `hw_atl_rxd_s` / `hw_atl_rxd_wb_s` descriptor
//! layouts (`hw_atl_utils.h`). `hw_atl2` and (for init/start/stop) A0
//! use the same ops.
//!
//! Owner in wave 1: lane data (multi-queue, LSO/VLAN context
//! descriptors in use, PTP timestamp bits, cpu-id/DCA programming).

#![allow(dead_code)]

use core::sync::atomic::{compiler_fence, Ordering};

use super::*;
use crate::hw::{
    AqHw, AqResult, NicError, RegIo, AQ_HW_FLAG_ERR_UNPLUG, ATL_HW_CHIP_ANTIGUA,
    ATL_TSG_CLOCK_SEL_1,
};
use crate::hw_atl::llh;
use crate::ring::{AqRing, AqRingParam};

// ── Descriptors ─────────────────────────────────────────────────────

/// Hardware TX descriptor (`struct __packed hw_atl_txd_s`):
/// `buf_addr` (u64), `ctl` (u32), `ctl2` (u32).
#[repr(C, align(16))]
#[derive(Copy, Clone, Debug, Default)]
pub struct TxDesc {
    pub buf_addr: u64,
    pub ctl: u32,
    pub ctl2: u32,
}
const _: () = assert!(core::mem::size_of::<TxDesc>() == 16);

impl TxDesc {
    /// The four little-endian dwords of the descriptor.
    pub const fn words(&self) -> [u32; 4] {
        [
            self.buf_addr as u32,
            (self.buf_addr >> 32) as u32,
            self.ctl,
            self.ctl2,
        ]
    }
}

/// Hardware RX descriptor (`struct __packed hw_atl_rxd_s`).
#[repr(C, align(16))]
#[derive(Copy, Clone, Debug, Default)]
pub struct RxDesc {
    pub buf_addr: u64,
    pub hdr_addr: u64,
}
const _: () = assert!(core::mem::size_of::<RxDesc>() == 16);

impl RxDesc {
    /// The four little-endian dwords of the descriptor.
    pub const fn words(&self) -> [u32; 4] {
        [
            self.buf_addr as u32,
            (self.buf_addr >> 32) as u32,
            self.hdr_addr as u32,
            (self.hdr_addr >> 32) as u32,
        ]
    }
}

/// Hardware RX descriptor writeback (`struct __packed hw_atl_rxd_wb_s`):
/// `type`, `rss_hash`, `status`, `pkt_len`, `next_desc_ptr`, `vlan`.
#[repr(C, align(16))]
#[derive(Copy, Clone, Debug, Default)]
pub struct RxdWb {
    pub type_: u32,
    pub rss_hash: u32,
    pub status: u16,
    pub pkt_len: u16,
    pub next_desc_ptr: u16,
    pub vlan: u16,
}
const _: () = assert!(core::mem::size_of::<RxdWb>() == 16);

impl RxdWb {
    /// Sample an RX slot the NIC may be completing right now.
    /// `dword(i)` reads little-endian dword `i` of the 16-byte slot.
    ///
    /// Dword 2 carries `status` (DD, EOP, RX status) and `pkt_len`: it
    /// is taken first and as ONE load, so a set DD always comes with
    /// the length written with it; `type`, the RSS hash and the VLAN
    /// dword are loaded only after DD was seen. `None` means "not
    /// completed" and nothing else of the slot was read. Linux
    /// `hw_atl_b0_hw_ring_rx_receive` tests `rxd_wb->status & 1` first.
    #[inline]
    pub(crate) fn sample(mut dword: impl FnMut(usize) -> u32) -> Option<Self> {
        Self::sample_with(&mut dword, RXD_WB_DD)
    }

    /// [`RxdWb::sample`] with a caller-chosen completion mask (A0 uses
    /// `status & 0x5`).
    #[inline]
    pub(crate) fn sample_with(
        dword: &mut impl FnMut(usize) -> u32,
        done_mask: u16,
    ) -> Option<Self> {
        let status_len = dword(2);
        if status_len as u16 & done_mask == 0 {
            return None;
        }
        // Pair the NIC's completion write with the loads that follow it.
        compiler_fence(Ordering::SeqCst);
        let type_ = dword(0);
        let rss_hash = dword(1);
        let next_vlan = dword(3);
        Some(Self {
            type_,
            rss_hash,
            status: status_len as u16,
            pkt_len: (status_len >> 16) as u16,
            next_desc_ptr: next_vlan as u16,
            vlan: (next_vlan >> 16) as u16,
        })
    }
}

// TXD `ctl` / `ctl2` bits (`hw_atl_b0_internal.h`).
pub(crate) const TXD_CTL_DESC_TYPE_TXD: u32 = 0x0000_0001;
pub(crate) const TXD_CTL_DESC_TYPE_TXC: u32 = 0x0000_0002;
pub(crate) const TXD_CTL_BLEN: u32 = 0x000F_FFF0;
pub(crate) const TXD_CTL_DD: u32 = 0x0010_0000;
pub(crate) const TXD_CTL_EOP: u32 = 0x0020_0000;
pub(crate) const TXD_CTL_CMD_IPV6: u32 = 1 << 21;
pub(crate) const TXD_CTL_CMD_VLAN: u32 = 1 << 22;
pub(crate) const TXD_CTL_CMD_TCP: u32 = 1 << 22;
pub(crate) const TXD_CTL_CMD_IPCSO: u32 = 1 << 24;
pub(crate) const TXD_CTL_CMD_TUCSO: u32 = 1 << 25;
pub(crate) const TXD_CTL_CMD_LSO: u32 = 1 << 26;
pub(crate) const TXD_CTL_CMD_WB: u32 = 1 << 27;
pub(crate) const TXD_CTL2_LEN: u32 = 0xFFFF_C000;
pub(crate) const TXD_CTL2_CTX_EN: u32 = 0x0000_2000;
/// `AQ_HW_TXD_CTL_TS_EN` / `AQ_HW_TXD_CTL_TS_TSG0` (`aq_hw.h`).
pub(crate) const AQ_HW_TXD_CTL_TS_EN: u32 = 0x4000_0000;
pub(crate) const AQ_HW_TXD_CTL_TS_TSG0: u32 = 0x8000_0000;

// RXD writeback bits (`HW_ATL_B0_RXD_WB_*`).
pub(crate) const RXD_WB_DD: u16 = 0x0001;
pub(crate) const RXD_WB_EOP: u16 = 0x0002;
pub(crate) const RXD_WB_RXSTAT_MSK: u16 = 0x003C;
pub(crate) const RXD_WB_RXSTAT_SHIFT: u16 = 2;
pub(crate) const RXD_WB_RSCCNT: u16 = 0xF000;
pub(crate) const RXD_WB_PKTTYPE_MSK: u32 = 0x0000_0FF0;
pub(crate) const RXD_WB_PKTTYPE_SHIFT: u32 = 4;
pub(crate) const RXD_WB_PKTTYPE_VLAN: u32 = 1 << 5;
pub(crate) const RXD_WB_PKTTYPE_VLAN_DOUBLE: u32 = 1 << 6;
pub(crate) const RXD_WB_DMA_ERR: u32 = 0x1000;
pub(crate) const RXD_WB_CSUM_EN_SHIFT: u32 = 19;

/// A single-buffer, no-offload TX descriptor for `len` bytes at `phys`
/// (the `hw_atl_b0_hw_ring_tx_xmit` plain-TXD path with SOP = EOP).
pub const fn build_tx_desc(slot: usize, phys: u64, len: u32) -> TxDesc {
    let _ = slot;
    TxDesc {
        buf_addr: phys,
        ctl: ((len << 4) & TXD_CTL_BLEN) | TXD_CTL_DESC_TYPE_TXD | TXD_CTL_EOP | TXD_CTL_CMD_WB,
        ctl2: (len << 14) & TXD_CTL2_LEN,
    }
}

/// An RX descriptor pointing at `phys`, no header buffer
/// (`hw_atl_b0_hw_ring_rx_fill`).
pub const fn build_rx_desc(slot: usize, phys: u64) -> RxDesc {
    let _ = slot;
    RxDesc {
        buf_addr: phys,
        hdr_addr: 0,
    }
}

/// RX checksum decode result (pure summary of the writeback).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RxCsumResult {
    None,
    Ok,
    Fail,
}

/// Decoded RX writeback: length, checksum verdict, error, EOP.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RxDecode {
    pub len: usize,
    pub csum: RxCsumResult,
    pub error: bool,
    pub is_eop: bool,
}

/// Pure summary of one writeback, following
/// `hw_atl_b0_hw_ring_rx_receive`'s field decode (L4 verdict, small
/// packet workaround, EOP length rule).
pub fn decode_rx_wb(wb: &RxdWb, frame_max: u32) -> RxDecode {
    let status = wb.status;
    let type_ = wb.type_;
    let rx_stat = (status & RXD_WB_RXSTAT_MSK) >> RXD_WB_RXSTAT_SHIFT;
    let pkt_type = (type_ & RXD_WB_PKTTYPE_MSK) >> RXD_WB_PKTTYPE_SHIFT;
    let csum_en = (type_ >> RXD_WB_CSUM_EN_SHIFT) & 0x3;
    let is_eop = status & RXD_WB_EOP != 0;
    let error = (rx_stat & 0x1) != 0 || (type_ & RXD_WB_DMA_ERR) != 0;
    let pkt_len = wb.pkt_len as u32;

    let mut l4_ok = false;
    if csum_en & 0x2 != 0 && ((pkt_type & 0x1C) == 0x04 || (pkt_type & 0x1C) == 0x00) {
        l4_ok = (rx_stat & 0x4) == 0 && (rx_stat & 0x8) != 0;
    }
    let mut cso_err = (rx_stat & 0x6) != 0;
    if pkt_len <= 60 {
        cso_err = false;
    }
    let csum = if l4_ok {
        RxCsumResult::Ok
    } else if cso_err {
        RxCsumResult::Fail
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
    RxDecode {
        len,
        csum,
        error,
        is_eop,
    }
}

// ── ITR map fields ──────────────────────────────────────────────────

/// ITR map field for a TX queue: (register, mask, shift) —
/// bits [28:24] even / [20:16] odd (`itr_imr_txt_*`).
pub const fn itr_map_tx_field(q: u32) -> (u64, u32, u32) {
    let reg = reg_itr_map(q as u64);
    if q % 2 == 0 {
        (reg, 0x1F00_0000, 24)
    } else {
        (reg, 0x001F_0000, 16)
    }
}

/// ITR map field for an RX queue: bits [12:8] even / [4:0] odd.
pub const fn itr_map_rx_field(q: u32) -> (u64, u32, u32) {
    let reg = reg_itr_map(q as u64);
    if q % 2 == 0 {
        (reg, 0x0000_1F00, 8)
    } else {
        (reg, 0x0000_001F, 0)
    }
}

/// ITR map-enable bit for a TX queue: bit 31 even / 23 odd.
pub const fn itr_map_tx_en_bit(q: u32) -> u32 {
    if q % 2 == 0 {
        1 << 31
    } else {
        1 << 23
    }
}

/// ITR map-enable bit for an RX queue: bit 15 even / 7 odd.
pub const fn itr_map_rx_en_bit(q: u32) -> u32 {
    if q % 2 == 0 {
        1 << 15
    } else {
        1 << 7
    }
}

// ── Ring register sequences ─────────────────────────────────────────

/// `hw_atl_b0_hw_ring_tx_init` register writes: 64-bit base, ring
/// length `size / 8`, tail = `sw_tail`, writeback threshold 0, IRQ map
/// to `vec` + enable, DCA CPU id, descriptor DCA off.
pub(crate) fn ring_tx_init_regs(
    regs: &dyn RegIo,
    q: u32,
    pa: u64,
    size: u32,
    sw_tail: u32,
    vec: u32,
    cpu: u32,
) {
    llh::reg_tx_dma_desc_base_addresslswset(regs, pa as u32, q);
    llh::reg_tx_dma_desc_base_addressmswset(regs, (pa >> 32) as u32, q);
    llh::tdm_tx_desc_len_set(regs, size / 8, q);
    llh::reg_tx_dma_desc_tail_ptr_set(regs, sw_tail, q);
    llh::tdm_tx_desc_wr_wb_threshold_set(regs, 0, q);
    llh::itr_irq_map_tx_set(regs, vec, q);
    llh::itr_irq_map_en_tx_set(regs, 1, q);
    llh::tdm_cpu_id_set(regs, cpu, q);
    llh::tdm_tx_desc_dca_en_set(regs, 0, q);
}

/// `hw_atl_b0_hw_ring_rx_init` register writes: descriptor engine off,
/// header split off, 64-bit base, length `size / 8`, data buffer
/// `frame_max / 1024` KiB, header buffer 0, VLAN strip per
/// `vlan_strip`, IRQ map to `vec` + enable, DCA CPU id, DCA off.
#[allow(clippy::too_many_arguments)]
pub(crate) fn ring_rx_init_regs(
    regs: &dyn RegIo,
    q: u32,
    pa: u64,
    size: u32,
    frame_max: u32,
    vec: u32,
    cpu: u32,
    vlan_strip: bool,
) {
    llh::rdm_rx_desc_en_set(regs, 0, q);
    llh::rdm_rx_desc_head_splitting_set(regs, 0, q);
    llh::reg_rx_dma_desc_base_addresslswset(regs, pa as u32, q);
    llh::reg_rx_dma_desc_base_addressmswset(regs, (pa >> 32) as u32, q);
    llh::rdm_rx_desc_len_set(regs, size / 8, q);
    llh::rdm_rx_desc_data_buff_size_set(regs, frame_max / 1024, q);
    llh::rdm_rx_desc_head_buff_size_set(regs, 0, q);
    llh::rdm_rx_desc_head_splitting_set(regs, 0, q);
    llh::rpo_rx_desc_vlan_stripping_set(regs, u32::from(vlan_strip), q);
    llh::itr_irq_map_rx_set(regs, vec, q);
    llh::itr_irq_map_en_rx_set(regs, 1, q);
    llh::rdm_cpu_id_set(regs, cpu, q);
    llh::rdm_rx_desc_dca_en_set(regs, 0, q);
    llh::rdm_rx_head_dca_en_set(regs, 0, q);
    llh::rdm_rx_pld_dca_en_set(regs, 0, q);
}

/// Queue-0 TX + RX ring programming for a `ring_len`-slot pair
/// (fixture helper: the conversation `aq_vec_init` issues for vector 0).
pub(crate) fn program_rings(regs: &dyn RegIo, tx_phys: u64, rx_phys: u64, ring_len: u32) {
    ring_tx_init_regs(regs, 0, tx_phys, ring_len, 0, 0, 0);
    ring_rx_init_regs(
        regs,
        0,
        rx_phys,
        ring_len,
        crate::hw::AQ_CFG_RX_FRAME_MAX,
        0,
        0,
        false,
    );
}

/// RX tail publication (`hw_atl_reg_rx_dma_desc_tail_ptr_set`).
pub(crate) fn set_rx_tail(regs: &dyn RegIo, q: u32, tail: u32) {
    llh::reg_rx_dma_desc_tail_ptr_set(regs, tail, q);
}

/// Queue-0 enable + packet buffers (`aq_vec_start` then
/// `hw_atl_b0_hw_start`; fixture helper).
pub(crate) fn start_hw(regs: &dyn RegIo) {
    llh::tdm_tx_desc_en_set(regs, 1, 0);
    llh::rdm_rx_desc_en_set(regs, 1, 0);
    llh::tpb_tx_buff_en_set(regs, 1);
    llh::rpb_rx_buff_en_set(regs, 1);
}

// ── Ring ops ────────────────────────────────────────────────────────

/// `hw_atl_b0_hw_ring_tx_init`.
pub fn hw_atl_b0_hw_ring_tx_init(
    hw: &mut AqHw,
    ring: &mut AqRing,
    param: &AqRingParam,
) -> AqResult {
    ring_tx_init_regs(
        hw,
        ring.idx,
        ring.dx_ring_pa,
        ring.size,
        ring.sw_tail,
        param.vec_idx,
        param.cpu,
    );
    hw.err_from_flags()
}

/// `hw_atl_b0_hw_ring_rx_init`.
pub fn hw_atl_b0_hw_ring_rx_init(
    hw: &mut AqHw,
    ring: &mut AqRing,
    param: &AqRingParam,
    vlan_strip: bool,
) -> AqResult {
    ring_rx_init_regs(
        hw,
        ring.idx,
        ring.dx_ring_pa,
        ring.size,
        u32::from(ring.frame_max),
        param.vec_idx,
        param.cpu,
        vlan_strip,
    );
    hw.err_from_flags()
}

/// `hw_atl_b0_hw_ring_tx_start`.
pub fn hw_atl_b0_hw_ring_tx_start(hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
    llh::tdm_tx_desc_en_set(hw, 1, ring.idx);
    hw.err_from_flags()
}

/// `hw_atl_b0_hw_ring_rx_start`.
pub fn hw_atl_b0_hw_ring_rx_start(hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
    llh::rdm_rx_desc_en_set(hw, 1, ring.idx);
    hw.err_from_flags()
}

/// `hw_atl_b0_hw_ring_tx_stop`.
pub fn hw_atl_b0_hw_ring_tx_stop(hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
    llh::tdm_tx_desc_en_set(hw, 0, ring.idx);
    hw.err_from_flags()
}

/// `hw_atl_b0_hw_ring_rx_stop`.
pub fn hw_atl_b0_hw_ring_rx_stop(hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
    llh::rdm_rx_desc_en_set(hw, 0, ring.idx);
    hw.err_from_flags()
}

/// `hw_atl_b0_hw_tx_ring_tail_update`.
pub(crate) fn tx_ring_tail_update(hw: &AqHw, ring: &AqRing) {
    llh::reg_tx_dma_desc_tail_ptr_set(hw, ring.sw_tail, ring.idx);
}

/// `hw_atl_b0_hw_ring_tx_xmit`: build `frags` descriptors from
/// `buff_ring[sw_tail..]` — context descriptors for GSO / VLAN, data
/// descriptors with PAY_LEN, LSO / checksum / VLAN command bits and
/// EOP + writeback (or the A2 timestamp request) — then publish the
/// tail.
pub fn hw_atl_b0_hw_ring_tx_xmit(hw: &mut AqHw, ring: &mut AqRing, frags: u32) -> AqResult {
    let first = ring.buff_ring[ring.sw_tail as usize];
    let mut pkt_len = if first.is_eop && first.is_sop {
        u32::from(first.len)
    } else {
        first.len_pkt
    };
    let mut is_vlan = false;
    let mut is_gso = false;
    let antigua = hw.is_chip_feature(ATL_HW_CHIP_ANTIGUA);
    for _ in 0..frags {
        let buff = ring.buff_ring[ring.sw_tail as usize];
        let mut txd = TxDesc::default();
        if buff.is_gso_tcp || buff.is_gso_udp {
            if buff.is_gso_tcp {
                txd.ctl |= TXD_CTL_CMD_TCP;
            }
            txd.ctl |= TXD_CTL_DESC_TYPE_TXC;
            txd.ctl |= (u32::from(buff.len_l3) << 31) | (u32::from(buff.len_l2) << 24);
            txd.ctl2 |= buff.mss << 16;
            is_gso = true;
            pkt_len = pkt_len.wrapping_sub(
                u32::from(buff.len_l4) + u32::from(buff.len_l3) + u32::from(buff.len_l2),
            );
            if buff.is_ipv6 {
                txd.ctl |= TXD_CTL_CMD_IPV6;
            }
            txd.ctl2 |= (u32::from(buff.len_l4) << 8) | (u32::from(buff.len_l3) >> 1);
        }
        if buff.is_vlan {
            txd.ctl |= TXD_CTL_DESC_TYPE_TXC;
            txd.ctl |= u32::from(buff.vlan_tx_tag) << 4;
            is_vlan = true;
        }
        if !buff.is_gso_tcp && !buff.is_gso_udp && !buff.is_vlan {
            txd.buf_addr = buff.pa;
            txd.ctl |= TXD_CTL_BLEN & (u32::from(buff.len) << 4);
            txd.ctl |= TXD_CTL_DESC_TYPE_TXD;
            txd.ctl2 |= TXD_CTL2_LEN & (pkt_len << 14);
            if is_gso || is_vlan {
                txd.ctl2 |= TXD_CTL2_CTX_EN;
            }
            if is_gso {
                txd.ctl |= TXD_CTL_CMD_LSO;
            }
            if buff.is_ip_cso {
                txd.ctl |= TXD_CTL_CMD_IPCSO;
            }
            if buff.is_udp_cso || buff.is_tcp_cso {
                txd.ctl |= TXD_CTL_CMD_TUCSO;
            }
            if is_vlan {
                txd.ctl |= TXD_CTL_CMD_VLAN;
            }
            if buff.is_eop {
                txd.ctl |= TXD_CTL_EOP;
                txd.ctl |= TXD_CTL_CMD_WB;
                is_gso = false;
                is_vlan = false;
                if antigua && buff.request_ts {
                    txd.ctl |= AQ_HW_TXD_CTL_TS_EN;
                    if u32::from(buff.clk_sel) != ATL_TSG_CLOCK_SEL_1 {
                        txd.ctl |= AQ_HW_TXD_CTL_TS_TSG0;
                    }
                    // The only DD+TS is required.
                    txd.ctl &= !TXD_CTL_CMD_WB;
                }
            }
        }
        ring.write_desc(ring.sw_tail, txd.words());
        ring.sw_tail = ring.next_dx(ring.sw_tail);
    }
    compiler_fence(Ordering::SeqCst);
    tx_ring_tail_update(hw, ring);
    hw.err_from_flags()
}

/// `hw_atl_b0_hw_ring_tx_head_update`: read the hardware head pointer;
/// `-ENXIO` once unplugged or when the head is out of range.
pub fn hw_atl_b0_hw_ring_tx_head_update(hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
    let hw_head = llh::tdm_tx_desc_head_ptr_get(hw, ring.idx);
    if hw.flags_test(AQ_HW_FLAG_ERR_UNPLUG) {
        return Err(NicError::Unplugged);
    }
    if hw_head >= ring.size {
        return Err(NicError::Unplugged);
    }
    ring.hw_head = hw_head;
    hw.err_from_flags()
}

/// `hw_atl_b0_hw_ring_rx_fill`: write RXDs for `sw_tail_old..sw_tail`,
/// then publish the tail.
pub fn hw_atl_b0_hw_ring_rx_fill(
    hw: &mut AqHw,
    ring: &mut AqRing,
    mut sw_tail_old: u32,
) -> AqResult {
    while sw_tail_old != ring.sw_tail {
        let pa = ring.buff_ring[sw_tail_old as usize].pa;
        ring.write_desc(sw_tail_old, build_rx_desc(sw_tail_old as usize, pa).words());
        sw_tail_old = ring.next_dx(sw_tail_old);
    }
    compiler_fence(Ordering::SeqCst);
    set_rx_tail(hw, ring.idx, sw_tail_old);
    hw.err_from_flags()
}

/// `hw_atl_b0_hw_ring_rx_receive`: walk `hw_head` to `sw_tail` over
/// completed (DD) writebacks, decoding checksum, VLAN, error, RSS,
/// LRO and the EOP / chain length rule into `buff_ring`.
pub fn hw_atl_b0_hw_ring_rx_receive(hw: &mut AqHw, ring: &mut AqRing) -> AqResult {
    let is_vlan_rx_strip = hw.cfg.is_vlan_rx_strip;
    let is_rss = hw.cfg.is_rss;
    while ring.hw_head != ring.sw_tail {
        let head = ring.hw_head;
        let Some(wb) = RxdWb::sample(|d| ring.read_desc_dword(head, d)) else {
            break;
        };
        let frame_max = u32::from(ring.frame_max);
        let next = ring.next_dx(head);
        let buff = &mut ring.buff_ring[head as usize];
        buff.clear_flags();
        buff.is_hash_l4 = false;

        let rx_stat = ((u32::from(wb.status) & 0x3C) >> 2) as u8;
        let csum_en = (wb.type_ >> 19) & 0x3;
        let pkt_type = (wb.type_ & RXD_WB_PKTTYPE_MSK) >> RXD_WB_PKTTYPE_SHIFT;

        if csum_en & 0x1 != 0 && (pkt_type & 0x3) == 0 {
            buff.is_ip_cso = rx_stat & (1 << 1) == 0;
        }
        if csum_en & 0x2 != 0 {
            if (pkt_type & 0x1C) == 0x4 {
                buff.is_udp_cso = rx_stat & (1 << 2) == 0 && rx_stat & (1 << 3) != 0;
            } else if (pkt_type & 0x1C) == 0 {
                buff.is_tcp_cso = rx_stat & (1 << 2) == 0 && rx_stat & (1 << 3) != 0;
            }
        }
        buff.is_cso_err = rx_stat & 0x6 != 0;
        // Checksum offload workaround for small packets.
        if wb.pkt_len <= 60 {
            buff.is_ip_cso = false;
            buff.is_cso_err = false;
        }
        if is_vlan_rx_strip
            && (pkt_type & RXD_WB_PKTTYPE_VLAN != 0 || pkt_type & RXD_WB_PKTTYPE_VLAN_DOUBLE != 0)
        {
            buff.is_vlan = true;
            buff.vlan_rx_tag = wb.vlan;
        }
        if rx_stat & 1 != 0 || wb.type_ & RXD_WB_DMA_ERR != 0 {
            // MAC error or DMA error.
            buff.is_error = true;
        }
        if is_rss {
            let rss_type = wb.type_ & 0xF;
            if rss_type != 0 && rss_type < 0x8 {
                buff.is_hash_l4 = rss_type == 0x4 || rss_type == 0x5;
                buff.rss_hash = wb.rss_hash;
            }
        }
        buff.is_lro = wb.status & RXD_WB_RSCCNT != 0;
        if wb.status & RXD_WB_EOP != 0 {
            let len = u32::from(wb.pkt_len) % frame_max;
            buff.len = if len != 0 {
                len as u16
            } else {
                frame_max as u16
            };
            buff.next = 0;
            buff.is_eop = true;
        } else {
            buff.len = core::cmp::min(u32::from(wb.pkt_len), frame_max) as u16;
            if buff.is_lro {
                // next_desc_ptr is hardware-written: a value outside the
                // ring must not become a chain link the clean walk
                // follows. Mark the buffer errored and link it to the
                // next slot so the walk terminates and drops the chain.
                if u32::from(wb.next_desc_ptr) >= ring.size {
                    buff.is_error = true;
                    buff.next = next as u16;
                } else {
                    buff.next = wb.next_desc_ptr;
                }
                ring.stats.rx.lro_packets += 1;
            } else {
                buff.next = next as u16;
                ring.stats.rx.jumbo_packets += 1;
            }
        }
        ring.hw_head = next;
    }
    hw.err_from_flags()
}
