// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! B0 interrupt ops — Linux `hw_atl_b0.c`: `hw_atl_b0_hw_irq_enable`,
//! `_hw_irq_disable`, `_hw_irq_read`, `_hw_interrupt_moderation_set`.
//!
//! Owner in wave 1: lane data.

#![allow(dead_code)]

use crate::hw::{
    AqHw, AqResult, AQ_CFG_INTERRUPT_MODERATION_AUTO, AQ_CFG_INTERRUPT_MODERATION_OFF,
    AQ_CFG_INTERRUPT_MODERATION_ON,
};
use crate::hw_atl::b0_internal::{
    HW_ATL_B0_RINGS_MAX, HW_ATL_INTR_MODER_MAX, HW_ATL_INTR_MODER_MIN,
};
use crate::hw_atl::llh;
use crate::hw_atl::utils::hw_atl_utils_mbps_2_speed_index;

/// `hw_atl_b0_hw_irq_enable`: `hw_atl_itr_irq_msk_setlsw_set(LODWORD(mask))`.
pub fn hw_atl_b0_hw_irq_enable(hw: &mut AqHw, mask: u64) -> AqResult {
    llh::itr_irq_msk_setlsw_set(hw, mask as u32);
    hw.err_from_flags()
}

/// `hw_atl_b0_hw_irq_disable`: mask clear + status clear, `dpc++`.
pub fn hw_atl_b0_hw_irq_disable(hw: &mut AqHw, mask: u64) -> AqResult {
    llh::itr_irq_msk_clearlsw_set(hw, mask as u32);
    llh::itr_irq_status_clearlsw_set(hw, mask as u32);
    hw.dpc.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    hw.err_from_flags()
}

/// `hw_atl_b0_hw_irq_read`: `hw_atl_itr_irq_statuslsw_get`.
pub fn hw_atl_b0_hw_irq_read(hw: &mut AqHw) -> AqResult<u64> {
    let mask = u64::from(llh::itr_irq_statuslsw_get(hw));
    hw.err_from_flags().map(|()| mask)
}

/// `hw_atl_b0_timers_table_tx_` / `_rx_`: (min, max) moderation timers
/// in 2 us units per `hw_atl_utils_mbps_2_speed_index` row (10G, 5G,
/// 5G 5GS, 2.5G, 1G, 100M).
pub(crate) const HW_ATL_B0_TIMERS_TABLE_TX: [[u32; 2]; 6] = [
    [0xF, 0xFF],
    [0xF, 0x1FF],
    [0xF, 0x1FF],
    [0xF, 0x1FF],
    [0xF, 0x1FF],
    [0xF, 0x1FF],
];
pub(crate) const HW_ATL_B0_TIMERS_TABLE_RX: [[u32; 2]; 6] = [
    [0x6, 0x38],
    [0xC, 0x70],
    [0xC, 0x70],
    [0x18, 0xE0],
    [0x30, 0x80],
    [0x4, 0x50],
];

/// The moderation-control words of `hw_atl_b0_hw_interrupt_moderation_set`
/// / `hw_atl2_hw_interrupt_moderation_set` for the current cfg: `None`
/// leaves the enables alone (an `itr` value Linux's switch has no case
/// for), `Some(on)` writes them (`on`: descriptor-writeback IRQs off +
/// moderation on). AUTO also refreshes the user-visible `tx_itr` /
/// `rx_itr` from the table.
pub(crate) fn interrupt_moderation_words(
    hw: &mut AqHw,
    moder_max: u32,
    moder_min: u32,
    table_tx: &[[u32; 2]; 6],
    table_rx: &[[u32; 2]; 6],
) -> (Option<bool>, u32, u32) {
    let mut itr_tx: u32 = 2;
    let mut itr_rx: u32 = 2;
    let itr = hw.cfg.itr;
    let enables = match itr {
        AQ_CFG_INTERRUPT_MODERATION_ON | AQ_CFG_INTERRUPT_MODERATION_AUTO => {
            if itr == AQ_CFG_INTERRUPT_MODERATION_ON {
                // HW timers are in 2 us units.
                let tx_max_timer = i32::from(hw.cfg.tx_itr) / 2;
                let tx_min_timer = tx_max_timer / 2;
                let rx_max_timer = i32::from(hw.cfg.rx_itr) / 2;
                let rx_min_timer = rx_max_timer / 2;
                let tx_max_timer = core::cmp::min(moder_max as i32, tx_max_timer);
                let tx_min_timer = core::cmp::min(moder_min as i32, tx_min_timer);
                let rx_max_timer = core::cmp::min(moder_max as i32, rx_max_timer);
                let rx_min_timer = core::cmp::min(moder_min as i32, rx_min_timer);
                itr_tx |= (tx_min_timer as u32) << 0x8;
                itr_tx |= (tx_max_timer as u32) << 0x10;
                itr_rx |= (rx_min_timer as u32) << 0x8;
                itr_rx |= (rx_max_timer as u32) << 0x10;
            } else {
                let speed_index = hw_atl_utils_mbps_2_speed_index(hw.aq_link_status.mbps) as usize;
                // Update user visible ITR settings.
                hw.cfg.tx_itr = (table_tx[speed_index][1] * 2) as u16;
                hw.cfg.rx_itr = (table_rx[speed_index][1] * 2) as u16;
                itr_tx |= table_tx[speed_index][0] << 0x8;
                itr_tx |= table_tx[speed_index][1] << 0x10;
                itr_rx |= table_rx[speed_index][0] << 0x8;
                itr_rx |= table_rx[speed_index][1] << 0x10;
            }
            Some(true)
        }
        AQ_CFG_INTERRUPT_MODERATION_OFF => {
            itr_tx = 0;
            itr_rx = 0;
            Some(false)
        }
        _ => None,
    };
    (enables, itr_tx, itr_rx)
}

/// The enable half of the moderation ops: descriptor-writeback IRQs and
/// the TDM / RDM moderation enables, in Linux order.
pub(crate) fn interrupt_moderation_enables(hw: &AqHw, on: bool) {
    let (wb, moder) = if on { (0, 1) } else { (1, 0) };
    llh::tdm_tx_desc_wr_wb_irq_en_set(hw, wb);
    llh::tdm_tdm_intr_moder_en_set(hw, moder);
    llh::rdm_rx_desc_wr_wb_irq_en_set(hw, wb);
    llh::rdm_rdm_intr_moder_en_set(hw, moder);
}

/// `hw_atl_b0_hw_interrupt_moderation_set`: ON programs `tx_itr` /
/// `rx_itr` (us, halved into 2 us timer units, max capped at
/// `HW_ATL_INTR_MODER_MAX`, min = max / 2 capped at
/// `HW_ATL_INTR_MODER_MIN`); AUTO takes the timers from the link-speed
/// table and reports them back in `tx_itr` / `rx_itr`; OFF turns the
/// writeback interrupts back on. Every ring gets the words, highest
/// first.
pub fn hw_atl_b0_hw_interrupt_moderation_set(hw: &mut AqHw) -> AqResult {
    let (enables, itr_tx, itr_rx) = interrupt_moderation_words(
        hw,
        HW_ATL_INTR_MODER_MAX,
        HW_ATL_INTR_MODER_MIN,
        &HW_ATL_B0_TIMERS_TABLE_TX,
        &HW_ATL_B0_TIMERS_TABLE_RX,
    );
    if let Some(on) = enables {
        interrupt_moderation_enables(hw, on);
    }
    for i in (0..HW_ATL_B0_RINGS_MAX).rev() {
        llh::reg_tx_intr_moder_ctrl_set(hw, itr_tx, i);
        llh::reg_rx_intr_moder_ctrl_set(hw, itr_rx, i);
    }
    hw.err_from_flags()
}
