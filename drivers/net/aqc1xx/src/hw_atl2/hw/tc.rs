//! Antigua TC / QoS — Linux `hw_atl2_hw_qos_set`,
//! `hw_atl2_hw_queue_to_tc_map_set`, `hw_atl2_tc_ptp_set`,
//! `hw_atl2_hw_init_tx_tc_rate_limit`, `hw_atl2_init_launchtime`.
//!
//! Owner in wave 1: lane life.

#![allow(dead_code)]

use crate::hw::{AqHw, AqResult};

/// `hw_atl2_init_launchtime` (`hw_atl2_llh.c`: the launch-time clock
/// divider from the PCIe link speed).
pub fn hw_atl2_init_launchtime(hw: &mut AqHw) -> AqResult {
    crate::hw_atl2::llh::init_launchtime(hw);
    Ok(())
}

/// `hw_atl2_hw_qos_set`.
// PORT(life): TPS desc rate, per-TC buffers (HW_ATL2_TXBUF_MAX 128 /
// RXBUF_MAX 172 minus the PTP share), thresholds, per-TC weights/credits,
// hw_atl2_hw_queue_to_tc_map_set, prio→tc via ART PCP records.
pub fn hw_atl2_hw_qos_set(_hw: &mut AqHw) -> AqResult {
    Ok(())
}

/// `hw_atl2_hw_queue_to_tc_map_set`.
// PORT(life).
pub fn hw_atl2_hw_queue_to_tc_map_set(_hw: &mut AqHw) -> AqResult {
    Ok(())
}

/// `hw_atl2_tc_ptp_set`.
// PORT(life).
pub fn hw_atl2_tc_ptp_set(_hw: &mut AqHw) -> AqResult {
    Ok(())
}

/// `hw_atl2_hw_init_tx_tc_rate_limit` (`hw_tc_rate_limit_set`).
// PORT(life).
pub fn hw_atl2_hw_init_tx_tc_rate_limit(_hw: &mut AqHw) -> AqResult {
    Ok(())
}
