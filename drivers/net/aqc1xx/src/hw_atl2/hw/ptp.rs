//! Antigua PTP — Linux `hw_atl2.c`: `hw_atl2_enable_ptp`,
//! `aq_get_ptp_ts`, `hw_atl2_hw_ring_tx_ptp_get_ts`,
//! `hw_atl2_hw_rx_extract_ts`, `hw_atl2_adj_sys_clock`,
//! `hw_atl2_adj_clock_freq`, `hw_atl2_hw_{tx,rx}_ptp_ring_init`,
//! `hw_atl2_hw_get_clk_sel`, `hw_atl2_gpio_pulse`.
//!
//! Owner in wave 1: lane ptp.

#![allow(dead_code)]

use crate::hw::{AqHw, AqResult, NicError};
use crate::ring::AqRing;

/// `hw_atl2_enable_ptp`.
// PORT(ptp): TSG clock select / enable (hw_atl2_tsg_clock_en, ptp ext tag).
pub fn hw_atl2_enable_ptp(_hw: &mut AqHw, _param: u32, _enable: bool) {}

/// `aq_get_ptp_ts`.
// PORT(ptp).
pub fn aq_get_ptp_ts(_hw: &mut AqHw) -> u64 {
    0
}

/// `hw_atl2_hw_ring_tx_ptp_get_ts`.
// PORT(ptp).
pub fn hw_atl2_hw_ring_tx_ptp_get_ts(_ring: &AqRing) -> u64 {
    0
}

/// `hw_atl2_hw_rx_extract_ts`.
// PORT(ptp).
pub fn hw_atl2_hw_rx_extract_ts(_hw: &mut AqHw, _p: &[u8], _timestamp: &mut u64) -> u16 {
    0
}

/// `hw_atl2_adj_sys_clock`.
// PORT(ptp).
pub fn hw_atl2_adj_sys_clock(_hw: &mut AqHw, _delta: i64) -> AqResult {
    Err(NicError::NotSupported)
}

/// `hw_atl2_adj_clock_freq`.
// PORT(ptp).
pub fn hw_atl2_adj_clock_freq(_hw: &mut AqHw, _ppb: i32) -> AqResult {
    Err(NicError::NotSupported)
}

/// `hw_atl2_hw_tx_ptp_ring_init`.
// PORT(ptp).
pub fn hw_atl2_hw_tx_ptp_ring_init(_hw: &mut AqHw, _ring: &mut AqRing) -> AqResult {
    Ok(())
}

/// `hw_atl2_hw_rx_ptp_ring_init`.
// PORT(ptp).
pub fn hw_atl2_hw_rx_ptp_ring_init(_hw: &mut AqHw, _ring: &mut AqRing) -> AqResult {
    Ok(())
}

/// `hw_atl2_hw_get_clk_sel`.
// PORT(ptp).
pub fn hw_atl2_hw_get_clk_sel(_hw: &mut AqHw) -> u32 {
    0
}

/// `hw_atl2_gpio_pulse`.
// PORT(ptp).
pub fn hw_atl2_gpio_pulse(
    _hw: &mut AqHw,
    _index: u32,
    _clk_sel: u32,
    _start: u64,
    _period: u32,
    _hightime: u32,
) -> AqResult {
    Err(NicError::NotSupported)
}
