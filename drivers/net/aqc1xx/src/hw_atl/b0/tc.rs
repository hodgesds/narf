// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! B0 traffic classes / QoS — Linux `hw_atl/hw_atl_b0.c`:
//! `hw_atl_b0_set_fc`, `hw_atl_b0_tc_ptp_set`, `hw_atl_b0_hw_qos_set`,
//! `hw_atl_b0_hw_init_tx_tc_rate_limit` (the `hw_tc_rate_limit_set`
//! op). `hw_atl2` reuses `hw_atl_b0_set_fc` as its `hw_set_fc`, as
//! `hw_atl2_ops` does.
//!
//! Every register write goes through the `hw_atl_llh` accessors in
//! Linux order. Per-TC flow control is `hw_atl_b0_set_fc` (Linux has no
//! other per-TC FC path).

#![allow(dead_code)]

use crate::hw::{AqHw, AqResult, AQ_CFG_TCS, AQ_HW_PTP_TC, AQ_NIC_FC_RX};
use crate::hw_atl::b0_internal::{
    HW_ATL_B0_PTP_RXBUF_SIZE, HW_ATL_B0_PTP_TXBUF_SIZE, HW_ATL_B0_RXBUF_MAX, HW_ATL_B0_TXBUF_MAX,
};
use crate::hw_atl::llh;
use crate::hw_atl::llh_internal::{
    TPS_DATA_TCTWEIGHT_WIDTH, TPS_DESC_RATE_Y_MSK, TPS_DESC_RATE_Y_SHIFT, TPS_DESC_RATE_Y_WIDTH,
};

/// `hw_atl_b0_set_fc`: `hw_atl_rpb_rx_xoff_en_per_tc_set(!!(fc &
/// AQ_NIC_FC_RX), tc)`. Always 0.
pub fn hw_atl_b0_set_fc(hw: &mut AqHw, fc: u32, tc: u32) -> AqResult {
    llh::rpb_rx_xoff_en_per_tc_set(hw, u32::from(fc & AQ_NIC_FC_RX != 0), tc);
    Ok(())
}

/// `hw_atl_b0_tc_ptp_set`: TC2 (`AQ_HW_PTP_TC`) gets the PTP TX/RX
/// packet buffers (`HW_ATL_B0_PTP_TXBUF_SIZE` / `_RXBUF_SIZE` KiB) and
/// no flow control.
pub fn hw_atl_b0_tc_ptp_set(hw: &mut AqHw) -> AqResult {
    // Init TC2 for PTP_TX.
    llh::tpb_tx_pkt_buff_size_per_tc_set(hw, HW_ATL_B0_PTP_TXBUF_SIZE, AQ_HW_PTP_TC);
    // Init TC2 for PTP_RX.
    llh::rpb_rx_pkt_buff_size_per_tc_set(hw, HW_ATL_B0_PTP_RXBUF_SIZE, AQ_HW_PTP_TC);
    // No flow control for PTP.
    llh::rpb_rx_xoff_en_per_tc_set(hw, 0, AQ_HW_PTP_TC);
    hw.err_from_flags()
}

/// `(size * (1024 / 32) * pct) / 100`: a packet-buffer threshold in
/// 32-byte units from a size in KiB (the expression `hw_atl_b0_hw_qos_set`,
/// `hw_atl2_hw_qos_set` and `hw_atl_a0_hw_qos_set` repeat inline).
pub(crate) const fn buff_threshold(size: u32, pct: u32) -> u32 {
    (size * (1024 / 32) * pct) / 100
}

/// `hw_atl_b0_hw_qos_set`: descriptor-rate timer (reset 0, limit 0xA),
/// VM arbitration RR, then the TX/RX packet buffers split evenly over
/// `cfg.tcs` (less the PTP share when `is_ptp`) with hi/lo thresholds
/// at 66 % / 50 % and the requested RX flow control per TC, the PTP TC,
/// and the 802.1p priority → TC map.
pub fn hw_atl_b0_hw_qos_set(hw: &mut AqHw) -> AqResult {
    let mut tx_buff_size = HW_ATL_B0_TXBUF_MAX;
    let mut rx_buff_size = HW_ATL_B0_RXBUF_MAX;
    let is_ptp = hw.cfg.is_ptp;
    let tcs = u32::from(hw.cfg.tcs);

    if is_ptp {
        tx_buff_size -= HW_ATL_B0_PTP_TXBUF_SIZE;
        rx_buff_size -= HW_ATL_B0_PTP_RXBUF_SIZE;
    }

    // TPS Descriptor rate init.
    llh::tps_tx_pkt_shed_desc_rate_curr_time_res_set(hw, 0x0);
    llh::tps_tx_pkt_shed_desc_rate_lim_set(hw, 0xA);

    // TPS VM init.
    llh::tps_tx_pkt_shed_desc_vm_arb_mode_set(hw, 0);

    // `cfg->tcs` is at least 1 once `aq_nic_cfg_start` ran.
    tx_buff_size /= tcs.max(1);
    rx_buff_size /= tcs.max(1);
    for tc in 0..tcs {
        // Tx buf size TC0.
        llh::tpb_tx_pkt_buff_size_per_tc_set(hw, tx_buff_size, tc);
        llh::tpb_tx_buff_hi_threshold_per_tc_set(hw, buff_threshold(tx_buff_size, 66), tc);
        llh::tpb_tx_buff_lo_threshold_per_tc_set(hw, buff_threshold(tx_buff_size, 50), tc);

        // QoS Rx buf size per TC.
        llh::rpb_rx_pkt_buff_size_per_tc_set(hw, rx_buff_size, tc);
        llh::rpb_rx_buff_hi_threshold_per_tc_set(hw, buff_threshold(rx_buff_size, 66), tc);
        llh::rpb_rx_buff_lo_threshold_per_tc_set(hw, buff_threshold(rx_buff_size, 50), tc);

        let fc = hw.cfg.fc.req;
        let _ = hw_atl_b0_set_fc(hw, fc, tc);
    }

    if is_ptp {
        let _ = hw_atl_b0_tc_ptp_set(hw);
    }

    // QoS 802.1p priority -> TC mapping.
    for prio in 0..8u32 {
        let tc = u32::from(hw.cfg.prio_tc_map[prio as usize]);
        llh::rpf_rpb_user_priority_tc_map_set(hw, prio, tc);
    }

    hw.err_from_flags()
}

/// The data weight of a TC with a minimum rate:
/// `min((-1L + link_speed + min_rate * max_weight) / link_speed,
/// max_weight)`. Linux evaluates the numerator in `long` after a `u32`
/// product; this is the same arithmetic.
pub(crate) fn tc_min_rate_weight(link_speed: u32, min_rate: u32, max_weight: u32) -> u32 {
    let num = -1i64 + i64::from(link_speed) + i64::from(min_rate.wrapping_mul(max_weight));
    let w = (num / i64::from(link_speed.max(1))) as u32;
    core::cmp::min(w, max_weight)
}

/// `hw_atl_b0_hw_init_tx_tc_rate_limit`: weighted-strict-priority data
/// arbitration when a TC has a minimum rate (left to the MAC firmware
/// while PTP is on), descriptor arbitration RR, descriptor rate mode
/// on with QoS, then per TC the descriptor credit / weight, the data
/// weight and credit (from the minimum rates at the current link
/// speed), and the descriptor rate limiter of the TC's first ring
/// (`10000 * 2^14 / max_rate` in X.Y fixed point; X = 1 means
/// unlimited). TCs past `cfg.tcs` get their limiter off.
pub fn hw_atl_b0_hw_init_tx_tc_rate_limit(hw: &mut AqHw) -> AqResult {
    let max_weight: u32 = (1 << TPS_DATA_TCTWEIGHT_WIDTH) - 1;
    // Scale factor is based on the number of bits in fractional portion.
    let scale: u32 = 1 << TPS_DESC_RATE_Y_WIDTH;
    let frac_msk: u32 = TPS_DESC_RATE_Y_MSK >> TPS_DESC_RATE_Y_SHIFT;
    let link_speed = hw.aq_link_status.mbps;
    let tcs = u32::from(hw.cfg.tcs);
    let mut tc_weight = [0u32; AQ_CFG_TCS];
    let mut num_min_rated_tcs = 0u32;
    let mut min_rate_msk: u8 = 0;
    let mut sum_weight = 0u32;

    // By default max_credit is based upon MTU (in unit of 64b).
    let fixed_max_credit = hw.caps().mtu / 64;

    if link_speed != 0 {
        min_rate_msk = (hw.cfg.tc_min_rate_msk & (1u32 << tcs).wrapping_sub(1)) as u8;
        num_min_rated_tcs = min_rate_msk.count_ones();
    }

    // First, calculate weights where min_rate is specified.
    if num_min_rated_tcs != 0 {
        for (weight, &min_rate) in tc_weight
            .iter_mut()
            .zip(hw.cfg.tc_min_rate.iter())
            .take(tcs as usize)
        {
            if min_rate == 0 {
                *weight = 0;
                continue;
            }
            *weight = tc_min_rate_weight(link_speed, min_rate, max_weight);
            sum_weight += *weight;
        }
    }

    // WSP, if min_rate is set for at least one TC; RR otherwise. The MAC
    // firmware sets the arbitration mode itself while PTP is enabled.
    if !hw.cfg.is_ptp {
        llh::tps_tx_pkt_shed_data_arb_mode_set(hw, u32::from(min_rate_msk != 0));
    }

    // Data TC Arbiter takes precedence over Descriptor TC Arbiter,
    // leave Descriptor TC Arbiter as RR.
    llh::tps_tx_pkt_shed_desc_tc_arb_mode_set(hw, 0);

    let is_qos = hw.cfg.is_qos;
    llh::tps_tx_desc_rate_mode_set(hw, u32::from(is_qos));

    for tc in 0..tcs {
        let max_rate = hw.cfg.tc_max_rate[tc as usize];
        let en = u32::from(max_rate != 0);
        let desc = hw.cfg.tcvec2ring(tc, 0);

        llh::tps_tx_pkt_shed_desc_tc_max_credit_set(hw, tc, fixed_max_credit);
        llh::tps_tx_pkt_shed_desc_tc_weight_set(hw, tc, 0x1E);

        let (weight, max_credit) = if num_min_rated_tcs != 0 {
            let mut weight = tc_weight[tc as usize];
            if weight == 0 && sum_weight < max_weight {
                // A TC without a minimum rate keeps the divisor nonzero.
                weight = (max_weight - sum_weight)
                    .checked_div(tcs - num_min_rated_tcs)
                    .unwrap_or(0);
            } else if weight == 0 {
                weight = 0x64;
            }
            (weight, core::cmp::max(8 * weight, fixed_max_credit))
        } else {
            (0x64, 0xFFF)
        };

        llh::tps_tx_pkt_shed_tc_data_weight_set(hw, tc, weight);
        llh::tps_tx_pkt_shed_tc_data_max_credit_set(hw, tc, max_credit);

        llh::tps_tx_desc_rate_en_set(hw, desc, en);

        if en != 0 {
            // Nominal rate is always 10G.
            let rate = 10000 * scale / max_rate;
            let rate_int = rate >> TPS_DESC_RATE_Y_WIDTH;
            let rate_frac = rate & frac_msk;
            llh::tps_tx_desc_rate_x_set(hw, desc, rate_int);
            llh::tps_tx_desc_rate_y_set(hw, desc, rate_frac);
        } else {
            // A value of 1 indicates the queue is not rate controlled.
            llh::tps_tx_desc_rate_x_set(hw, desc, 1);
            llh::tps_tx_desc_rate_y_set(hw, desc, 0);
        }
    }
    for tc in tcs..AQ_CFG_TCS as u32 {
        let desc = hw.cfg.tcvec2ring(tc, 0);
        llh::tps_tx_desc_rate_en_set(hw, desc, 0);
        llh::tps_tx_desc_rate_x_set(hw, desc, 1);
        llh::tps_tx_desc_rate_y_set(hw, desc, 0);
    }

    hw.err_from_flags()
}
