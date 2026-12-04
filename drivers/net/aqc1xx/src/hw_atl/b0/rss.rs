// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! B0 RSS — Linux `hw_atl_b0_hw_rss_hash_set`, `hw_atl_b0_hw_rss_set`,
//! `hw_atl_b0_hw_init_rx_rss_ctrl1`. `hw_atl2` uses the key half
//! (`hw_atl2_ops.hw_rss_hash_set`); A0's ops are the same algorithm
//! (`hw_atl_a0_hw_rss_{hash_,}set`).
//!
//! Owner in wave 1: lane data.

#![allow(dead_code)]

// The kernel services, through the OS facade (`crate::os`).
use crate::os::{narf_scheduler, narf_time};

use crate::hw::{AqHw, AqNicCfg, AqResult, AqRssParameters, AqTcMode, NicError, RegIo};
use crate::hw_atl::b0_internal::{HW_ATL_B0_RSS_REDIRECTION_BITS, HW_ATL_B0_RSS_REDIRECTION_MAX};
use crate::hw_atl::llh;

/// `HW_ATL_RSS_DISABLED`.
pub const HW_ATL_RSS_DISABLED: u32 = 0x0000_0000;
/// `HW_ATL_RSS_ENABLED_8TCS_2INDEX_BITS`.
pub const HW_ATL_RSS_ENABLED_8TCS_2INDEX_BITS: u32 = 0xA222_2222;
/// `HW_ATL_RSS_ENABLED_4TCS_3INDEX_BITS`.
pub const HW_ATL_RSS_ENABLED_4TCS_3INDEX_BITS: u32 = 0x8000_3333;

/// Words of the packed redirection table:
/// `1 + HW_ATL_B0_RSS_REDIRECTION_MAX * HW_ATL_B0_RSS_REDIRECTION_BITS / 16`
/// (the spare word takes the last entry's 32-bit store).
pub const HW_ATL_B0_RSS_BITARY_LEN: usize =
    1 + (HW_ATL_B0_RSS_REDIRECTION_MAX * HW_ATL_B0_RSS_REDIRECTION_BITS / 16) as usize;

/// The `rss_ctrl1` word `hw_atl_b0_hw_init_rx_rss_ctrl1` programs.
pub fn hw_atl_b0_rss_ctrl1_value(cfg: &AqNicCfg) -> u32 {
    if !cfg.is_rss {
        return HW_ATL_RSS_DISABLED;
    }
    if cfg.tc_mode == AqTcMode::Tcs8 {
        HW_ATL_RSS_ENABLED_8TCS_2INDEX_BITS
    } else {
        HW_ATL_RSS_ENABLED_4TCS_3INDEX_BITS
    }
}

/// `hw_atl_b0_hw_init_rx_rss_ctrl1`.
pub fn hw_atl_b0_hw_init_rx_rss_ctrl1(hw: &AqHw) {
    llh::reg_rx_flr_rss_control1set(hw, hw_atl_b0_rss_ctrl1_value(&hw.cfg));
}

/// `readx_poll_timeout_atomic(op, self, val, val == 0, delay_us,
/// timeout_us)`: read until the bit clears, re-reading once after the
/// timeout; `-ETIMEDOUT` if it never does.
pub(crate) fn readx_poll_timeout_atomic(
    mut op: impl FnMut() -> u32,
    _delay_us: u32,
    timeout_us: u32,
) -> AqResult {
    let deadline = narf_time::Deadline::after_ms(u64::from(timeout_us.div_ceil(1000)));
    if narf_scheduler::responsive_spin_until(|| op() == 0, deadline) || op() == 0 {
        Ok(())
    } else {
        Err(NicError::FwTimeout)
    }
}

/// `hw_atl_b0_hw_rss_hash_set` (and `hw_atl_a0_hw_rss_hash_set`): the
/// ten key words, last word first to address 0, byte-swapped
/// (`__swab32`), all zero while RSS is off; each write waits for the
/// write-enable bit to clear (1 ms polls, 10 ms).
pub fn hw_atl_b0_hw_rss_hash_set(hw: &mut AqHw, rss: &AqRssParameters) -> AqResult {
    let is_rss = hw.cfg.is_rss;
    for (addr, i) in (0..10usize).rev().enumerate() {
        let key_data = if is_rss {
            rss.hash_secret_key[i].swap_bytes()
        } else {
            0
        };
        llh::rpf_rss_key_wr_data_set(hw, key_data);
        llh::rpf_rss_key_addr_set(hw, addr as u32);
        llh::rpf_rss_key_wr_en_set(hw, 1);
        readx_poll_timeout_atomic(|| llh::rpf_rss_key_wr_en_get(hw), 1000, 10000)?;
    }
    hw.err_from_flags()
}

/// The redirection table packed 3 bits per entry
/// (`indirection_table[i] % num_rss_queues` at bit `3 * i`), as the
/// little-endian 16-bit words `hw_atl_b0_hw_rss_set` writes.
pub fn hw_atl_b0_rss_bitary(
    rss: &AqRssParameters,
    num_rss_queues: u32,
) -> [u16; HW_ATL_B0_RSS_BITARY_LEN] {
    let num_rss_queues = core::cmp::max(1, num_rss_queues);
    let mut bitary = [0u16; HW_ATL_B0_RSS_BITARY_LEN];
    for i in (0..HW_ATL_B0_RSS_REDIRECTION_MAX as usize).rev() {
        let k = (i * 3) / 16;
        let v = (u32::from(rss.indirection_table[i]) % num_rss_queues) << ((i * 3) & 0xF);
        // The `*(u32 *)(bitary + k) |= v` store over two words.
        let w = (u32::from(bitary[k]) | (u32::from(bitary[k + 1]) << 16)) | v;
        bitary[k] = w as u16;
        bitary[k + 1] = (w >> 16) as u16;
    }
    bitary
}

/// Write the packed table, last word first, each through the
/// redirection write-enable handshake.
pub(crate) fn rss_redir_write(regs: &dyn RegIo, bitary: &[u16]) -> AqResult {
    for i in (0..bitary.len()).rev() {
        llh::rpf_rss_redir_tbl_wr_data_set(regs, u32::from(bitary[i]));
        llh::rpf_rss_redir_tbl_addr_set(regs, i as u32);
        llh::rpf_rss_redir_wr_en_set(regs, 1);
        readx_poll_timeout_atomic(|| llh::rpf_rss_redir_wr_en_get(regs), 1000, 10000)?;
    }
    Ok(())
}

/// `hw_atl_b0_hw_rss_set` (and `hw_atl_a0_hw_rss_set`): the
/// redirection table, entries reduced modulo `max(1, num_rss_queues)`.
pub fn hw_atl_b0_hw_rss_set(hw: &mut AqHw, rss: &AqRssParameters) -> AqResult {
    let bitary = hw_atl_b0_rss_bitary(rss, hw.cfg.num_rss_queues);
    rss_redir_write(hw, &bitary)?;
    hw.err_from_flags()
}
