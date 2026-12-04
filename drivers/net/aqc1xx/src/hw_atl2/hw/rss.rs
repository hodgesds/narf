// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! Antigua RSS — Linux `hw_atl2_hw_rss_set` (per-TC redirection via
//! `hw_atl2_new_rpf_rss_redir_set`). The key goes through
//! `hw_atl_b0_hw_rss_hash_set`.
//!
//! Owner in wave 1: lane data.

#![allow(dead_code)]

use crate::hw::{AqHw, AqResult, AqRssParameters};
use crate::hw_atl2::internal::HW_ATL2_RSS_REDIRECTION_MAX;
use crate::hw_atl2::llh as llh2;

/// `hw_atl2_hw_rss_set`: select the second redirection table when more
/// than four TCs are in use, then for every entry (highest first) and
/// every TC point the entry at that TC's queue
/// `tc * aq_hw_q_per_tc + indirection_table[i]`.
pub fn hw_atl2_hw_rss_set(hw: &mut AqHw, rss: &AqRssParameters) -> AqResult {
    let num_tcs = hw.num_tcs();
    let q_per_tc = hw.q_per_tc();
    let rpf_redir2_enable = u32::from(num_tcs > 4);
    llh2::rpf_redirection_table2_select_set(hw, rpf_redir2_enable);
    for i in (0..HW_ATL2_RSS_REDIRECTION_MAX).rev() {
        for tc in 0..num_tcs {
            let queue = tc * q_per_tc + u32::from(rss.indirection_table[i as usize]);
            llh2::new_rpf_rss_redir_set(hw, tc, i, queue);
        }
    }
    hw.err_from_flags()
}
