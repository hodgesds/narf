//! B0 traffic classes / QoS — Linux `hw_atl_b0_hw_qos_set`,
//! `hw_atl_b0_tc_ptp_set`, `hw_atl_b0_hw_init_tx_tc_rate_limit`,
//! `hw_atl_b0_set_fc`.
//!
//! Owner in wave 1: lane life (mqprio, rate limits, flow control).

#![allow(dead_code)]

use crate::hw::{AqHw, AqResult};

/// `hw_atl_b0_hw_qos_set`.
// PORT(life): TPS desc rate (curr time res 0, lim 0xA, vm arb 0), per-TC
// TX/RX packet buffer sizes (HW_ATL_B0_TXBUF_MAX 160 / RXBUF_MAX 320,
// minus the PTP TC2 share when is_ptp) with hi/lo thresholds 66%/50%,
// hw_atl_b0_set_fc per tc, hw_atl_b0_tc_ptp_set, the TC weights/credits,
// prio→tc map (hw_atl_rpf_rpb_user_priority_tc_map_set). Until ported the
// reset-default single-TC buffers stay.
pub fn hw_atl_b0_hw_qos_set(_hw: &mut AqHw) -> AqResult {
    Ok(())
}

/// `hw_atl_b0_tc_ptp_set`.
// PORT(life): TC2 TX/RX buffer sizes (8/16 KiB), xoff disabled on TC2.
pub fn hw_atl_b0_tc_ptp_set(_hw: &mut AqHw) -> AqResult {
    Ok(())
}

/// `hw_atl_b0_hw_init_tx_tc_rate_limit` (`hw_tc_rate_limit_set`).
// PORT(life): link-speed based TPS rate limiter + per-TC max/min rates.
pub fn hw_atl_b0_hw_init_tx_tc_rate_limit(_hw: &mut AqHw) -> AqResult {
    Ok(())
}

/// `hw_atl_b0_set_fc`: `hw_atl_rpb_rx_xoff_en_per_tc_set(!!(fc & RX), tc)`.
// PORT(life): HW_ATL_RPB_RXBXOFF_EN_ADR(tc) bit write.
pub fn hw_atl_b0_set_fc(_hw: &mut AqHw, _fc: u32, _tc: u32) -> AqResult {
    Ok(())
}
