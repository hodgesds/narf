//! Antigua RSS — Linux `hw_atl2_hw_rss_set` (per-TC redirection via
//! `hw_atl2_new_rpf_rss_redir_set`).
//!
//! Owner in wave 1: lane data.

#![allow(dead_code)]

use crate::hw::{AqHw, AqResult, AqRssParameters};

/// `hw_atl2_hw_rss_set`.
// PORT(data): for each tc (aq_hw_num_tcs) and each of the 64 entries,
// hw_atl2_new_rpf_rss_redir_set(tc, i, tc * q_per_tc + indirection_table[i]),
// then hw_atl_b0_hw_init_rx_rss_ctrl1-equivalent.
pub fn hw_atl2_hw_rss_set(_hw: &mut AqHw, _rss: &AqRssParameters) -> AqResult {
    Ok(())
}
