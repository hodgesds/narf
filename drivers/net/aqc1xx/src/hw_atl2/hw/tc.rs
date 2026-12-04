// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! Antigua TC / QoS — Linux `hw_atl2/hw_atl2.c`: `hw_atl2_tc_ptp_set`,
//! `hw_atl2_hw_queue_to_tc_map_set`, `hw_atl2_hw_qos_set`,
//! `hw_atl2_hw_init_tx_tc_rate_limit` (the `hw_tc_rate_limit_set` op),
//! plus `hw_atl2_init_launchtime` (`hw_atl2_llh.c`). The 802.1p
//! priority → TC map of the new RX filters (the ART PCP records) is
//! `hw_atl2_hw_init_new_rx_filters` (lane filt); `hw_set_fc` is
//! `hw_atl_b0_set_fc`.

#![allow(dead_code)]

use crate::hw::{write_reg, AqHw, AqResult, AqTcMode, NicError, AQ_CFG_TCS, AQ_HW_PTP_TC};
use crate::hw_atl::b0::tc::{buff_threshold, hw_atl_b0_set_fc, tc_min_rate_weight};
use crate::hw_atl::llh;
use crate::hw_atl::llh_internal::{
    TPS_DESC_RATE_Y_MSK, TPS_DESC_RATE_Y_SHIFT, TPS_DESC_RATE_Y_WIDTH,
};
use crate::hw_atl2::internal::{
    HW_ATL2_PTP_RXBUF_SIZE, HW_ATL2_PTP_TXBUF_SIZE, HW_ATL2_RXBUF_MAX, HW_ATL2_TXBUF_MAX,
};
use crate::hw_atl2::llh as llh2;
use crate::hw_atl2::llh_internal as llh2_internal;

/// `hw_atl2_init_launchtime` (`hw_atl2_llh.c`: the launch-time clock
/// divider from the PCIe link speed).
pub fn hw_atl2_init_launchtime(hw: &mut AqHw) -> AqResult {
    crate::hw_atl2::llh::init_launchtime(hw);
    Ok(())
}

/// `hw_atl2_tc_ptp_set`: TC2 (`AQ_HW_PTP_TC`) gets the PTP TX/RX packet
/// buffers and no flow control, and becomes the TPS highest-priority TC.
pub fn hw_atl2_tc_ptp_set(hw: &mut AqHw) -> AqResult {
    // Init TC2 for PTP_TX.
    llh::tpb_tx_pkt_buff_size_per_tc_set(hw, HW_ATL2_PTP_TXBUF_SIZE, AQ_HW_PTP_TC);
    // Init TC2 for PTP_RX.
    llh::rpb_rx_pkt_buff_size_per_tc_set(hw, HW_ATL2_PTP_RXBUF_SIZE, AQ_HW_PTP_TC);
    // No flow control for PTP.
    llh::rpb_rx_xoff_en_per_tc_set(hw, 0, AQ_HW_PTP_TC);
    llh2::tpb_tps_highest_priority_tc_set(hw, AQ_HW_PTP_TC);
    hw.err_from_flags()
}

/// `hw_atl2_hw_queue_to_tc_map_set`: random TC→queue mapping on, then
/// queue `q` of TC `tc` (8 TCs × 4 queues or 4 TCs × 8 queues by
/// `tc_mode`) maps to `tc` in the RX and TX queue→TC registers, each
/// register written once all its queues are packed. `-EINVAL` for an
/// invalid `tc_mode`.
pub fn hw_atl2_hw_queue_to_tc_map_set(hw: &mut AqHw) -> AqResult {
    use llh2_internal::{RX_Q_TC_MAP_ADR, RX_Q_TC_MAP_SHIFT, TX_Q_TC_MAP_ADR, TX_Q_TC_MAP_SHIFT};

    llh2::tpb_tx_tc_q_rand_map_en_set(hw, 1);

    let (tcs, q_per_tc) = match hw.cfg.tc_mode {
        AqTcMode::Tcs8 => (8u32, 4u32),
        AqTcMode::Tcs4 => (4, 8),
        AqTcMode::Invalid => return Err(NicError::Invalid),
    };

    let mut rx_map = 0u32;
    let mut tx_map = 0u32;
    for tc in 0..tcs {
        let tc_q_offset = tc * q_per_tc;
        for q in tc_q_offset..tc_q_offset + q_per_tc {
            rx_map |= tc << RX_Q_TC_MAP_SHIFT(q);
            if RX_Q_TC_MAP_ADR(q) != RX_Q_TC_MAP_ADR(q + 1) {
                write_reg(hw, RX_Q_TC_MAP_ADR(q), rx_map);
                rx_map = 0;
            }

            tx_map |= tc << TX_Q_TC_MAP_SHIFT(q);
            if TX_Q_TC_MAP_ADR(q) != TX_Q_TC_MAP_ADR(q + 1) {
                write_reg(hw, TX_Q_TC_MAP_ADR(q), tx_map);
                tx_map = 0;
            }
        }
    }

    hw.err_from_flags()
}

/// `hw_atl2_hw_qos_set`: as `hw_atl_b0_hw_qos_set` with the Antigua
/// packet-buffer sizes (`HW_ATL2_TXBUF_MAX` / `_RXBUF_MAX`), the
/// Antigua PTP TC, then the ring → TC map
/// (`hw_atl2_hw_queue_to_tc_map_set`, result ignored as in Linux).
pub fn hw_atl2_hw_qos_set(hw: &mut AqHw) -> AqResult {
    let mut tx_buff_size = HW_ATL2_TXBUF_MAX;
    let mut rx_buff_size = HW_ATL2_RXBUF_MAX;
    let is_ptp = hw.cfg.is_ptp;
    let tcs = u32::from(hw.cfg.tcs);

    if is_ptp {
        tx_buff_size -= HW_ATL2_PTP_TXBUF_SIZE;
        rx_buff_size -= HW_ATL2_PTP_RXBUF_SIZE;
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
        let _ = hw_atl2_tc_ptp_set(hw);
    }

    // QoS 802.1p priority -> TC mapping.
    for prio in 0..8u32 {
        let tc = u32::from(hw.cfg.prio_tc_map[prio as usize]);
        llh::rpf_rpb_user_priority_tc_map_set(hw, prio, tc);
    }

    // ATL2 Apply ring to TC mapping.
    let _ = hw_atl2_hw_queue_to_tc_map_set(hw);

    hw.err_from_flags()
}

/// `hw_atl2_hw_init_tx_tc_rate_limit`: as
/// `hw_atl_b0_hw_init_tx_tc_rate_limit` with Antigua's wider data
/// weight (`HW_ATL2_TPS_DATA_TCTWEIGHT_WIDTH` 15 bits) and credit
/// fields: defaults 0x640 / 0xFFF0, minimum-rate credits
/// `max(2 * weight, mtu / 4)`, and the data arbitration mode always
/// written (Antigua honours minimum rates with PTP on).
pub fn hw_atl2_hw_init_tx_tc_rate_limit(hw: &mut AqHw) -> AqResult {
    let max_weight: u32 = (1 << llh2_internal::TPS_DATA_TCTWEIGHT_WIDTH) - 1;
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
    // In unit of 4b.
    let fixed_max_credit_4b = hw.caps().mtu / 4;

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

    // WSP, if min_rate is set for at least one TC; RR otherwise.
    llh2::tps_tx_pkt_shed_data_arb_mode_set(hw, u32::from(min_rate_msk != 0));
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
                weight = 0x640;
            }
            (weight, core::cmp::max(2 * weight, fixed_max_credit_4b))
        } else {
            (0x640, 0xFFF0)
        };

        llh2::tps_tx_pkt_shed_tc_data_weight_set(hw, tc, weight);
        llh2::tps_tx_pkt_shed_tc_data_max_credit_set(hw, tc, max_credit);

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
