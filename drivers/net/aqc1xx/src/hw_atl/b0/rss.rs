//! B0 RSS — Linux `hw_atl_b0_hw_rss_hash_set`, `hw_atl_b0_hw_rss_set`,
//! `hw_atl_b0_hw_init_rx_rss_ctrl1`.
//!
//! Owner in wave 1: lane data.

#![allow(dead_code)]

use crate::hw::{AqHw, AqNicCfg, AqResult, AqRssParameters, AqTcMode};

/// `HW_ATL_RSS_DISABLED`.
pub const HW_ATL_RSS_DISABLED: u32 = 0x0000_0000;
/// `HW_ATL_RSS_ENABLED_8TCS_2INDEX_BITS`.
pub const HW_ATL_RSS_ENABLED_8TCS_2INDEX_BITS: u32 = 0xA222_2222;
/// `HW_ATL_RSS_ENABLED_4TCS_3INDEX_BITS`.
pub const HW_ATL_RSS_ENABLED_4TCS_3INDEX_BITS: u32 = 0x8000_3333;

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

/// `hw_atl_b0_hw_rss_hash_set` (key words through the RSS key
/// address/data registers).
// PORT(data): 10 key words, hw_atl_rpf_rss_key_wr_data_set /
// _key_addr_set / _key_wr_en_set + 1000-iteration wr_en poll.
pub fn hw_atl_b0_hw_rss_hash_set(_hw: &mut AqHw, _rss: &AqRssParameters) -> AqResult {
    Ok(())
}

/// `hw_atl_b0_hw_rss_set` (redirection table, 3 bits per entry).
// PORT(data): bitary packing of indirection_table into 16-bit words,
// hw_atl_rpf_rss_redir_tbl_wr_data_set / _addr_set / _wr_en poll.
pub fn hw_atl_b0_hw_rss_set(_hw: &mut AqHw, _rss: &AqRssParameters) -> AqResult {
    Ok(())
}
