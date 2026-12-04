// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! Antigua interrupt moderation — Linux `hw_atl2_hw_interrupt_moderation_set`.
//!
//! Owner in wave 1: lane data.

#![allow(dead_code)]

use crate::hw::{AqHw, AqResult};
use crate::hw_atl::b0::irq::{interrupt_moderation_enables, interrupt_moderation_words};
use crate::hw_atl::llh;
use crate::hw_atl2::internal::{HW_ATL2_INTR_MODER_MAX, HW_ATL2_INTR_MODER_MIN, HW_ATL2_RINGS_MAX};
use crate::hw_atl2::llh as llh2;

/// `hw_atl2_timers_table_tx_` / `_rx_` (the B0 values).
pub(crate) const HW_ATL2_TIMERS_TABLE_TX: [[u32; 2]; 6] = [
    [0xF, 0xFF],
    [0xF, 0x1FF],
    [0xF, 0x1FF],
    [0xF, 0x1FF],
    [0xF, 0x1FF],
    [0xF, 0x1FF],
];
pub(crate) const HW_ATL2_TIMERS_TABLE_RX: [[u32; 2]; 6] = [
    [0x6, 0x38],
    [0xC, 0x70],
    [0xC, 0x70],
    [0x18, 0xE0],
    [0x30, 0x80],
    [0x4, 0x50],
];

/// `hw_atl2_hw_interrupt_moderation_set`: the B0 algorithm with the
/// `HW_ATL2_INTR_MODER_*` caps, the TX words through the A2 TX
/// moderation register (`hw_atl2_reg_tx_intr_moder_ctrl_set`) and the
/// RX words through the shared one, every ring highest first.
pub fn hw_atl2_hw_interrupt_moderation_set(hw: &mut AqHw) -> AqResult {
    let (enables, itr_tx, itr_rx) = interrupt_moderation_words(
        hw,
        HW_ATL2_INTR_MODER_MAX,
        HW_ATL2_INTR_MODER_MIN,
        &HW_ATL2_TIMERS_TABLE_TX,
        &HW_ATL2_TIMERS_TABLE_RX,
    );
    if let Some(on) = enables {
        interrupt_moderation_enables(hw, on);
    }
    for i in (0..HW_ATL2_RINGS_MAX).rev() {
        llh2::reg_tx_intr_moder_ctrl_set(hw, itr_tx, i);
        llh::reg_rx_intr_moder_ctrl_set(hw, itr_rx, i);
    }
    hw.err_from_flags()
}
