//! B0 PTP / timestamp ops — Linux `hw_atl_b0.c`: `hw_atl_b0_get_ptp_ts`,
//! `_adj_sys_clock`, `_set_sys_clock`, `_ts_to_sys_clock`,
//! `_adj_clock_freq`, `_gpio_pulse`, `_extts_gpio_enable`,
//! `_get_sync_ts`, `_rx_extract_ts`, `_extract_hwts`,
//! `_hw_ring_hwts_rx_{fill,receive}`.
//!
//! Owner in wave 1: lane ptp. Every body refuses with `-EOPNOTSUPP`
//! until ported; `aq_ptp_init` keeps PTP off meanwhile.

#![allow(dead_code)]

use crate::hw::{AqHw, AqResult, NicError};
use crate::ring::AqRing;

/// `hw_atl_b0_get_ptp_ts`.
// PORT(ptp): FW3x ptp clock latch through hw_atl_pcs_ptp_clock_{read_enable,get}.
pub fn hw_atl_b0_get_ptp_ts(_hw: &mut AqHw) -> u64 {
    0
}

/// `hw_atl_b0_adj_sys_clock`.
// PORT(ptp): ptp_clk_offset += delta.
pub fn hw_atl_b0_adj_sys_clock(_hw: &mut AqHw, _delta: i64) -> AqResult {
    Err(NicError::NotSupported)
}

/// `hw_atl_b0_set_sys_clock`.
// PORT(ptp).
pub fn hw_atl_b0_set_sys_clock(_hw: &mut AqHw, _time: u64, _ts: u64) -> AqResult {
    Err(NicError::NotSupported)
}

/// `hw_atl_b0_ts_to_sys_clock`.
// PORT(ptp).
pub fn hw_atl_b0_ts_to_sys_clock(_hw: &mut AqHw, _ts: u64) -> AqResult<u64> {
    Err(NicError::NotSupported)
}

/// `hw_atl_b0_adj_clock_freq` (via `hw_atl_b0_adj_params_get` + FW request).
// PORT(ptp).
pub fn hw_atl_b0_adj_clock_freq(_hw: &mut AqHw, _ppb: i32) -> AqResult {
    Err(NicError::NotSupported)
}

/// `hw_atl_b0_gpio_pulse`.
// PORT(ptp).
pub fn hw_atl_b0_gpio_pulse(
    _hw: &mut AqHw,
    _index: u32,
    _clk_sel: u32,
    _start: u64,
    _period: u32,
    _hightime: u32,
) -> AqResult {
    Err(NicError::NotSupported)
}

/// `hw_atl_b0_extts_gpio_enable`.
// PORT(ptp).
pub fn hw_atl_b0_extts_gpio_enable(
    _hw: &mut AqHw,
    _index: u32,
    _channel: u32,
    _enable: bool,
) -> AqResult {
    Err(NicError::NotSupported)
}

/// `hw_atl_b0_get_sync_ts`.
// PORT(ptp).
pub fn hw_atl_b0_get_sync_ts(_hw: &mut AqHw) -> AqResult<u64> {
    Err(NicError::NotSupported)
}

/// `hw_atl_b0_rx_extract_ts`: the 12-byte timestamp trailer length.
// PORT(ptp).
pub fn hw_atl_b0_rx_extract_ts(_hw: &mut AqHw, _p: &[u8], _timestamp: &mut u64) -> u16 {
    0
}

/// `hw_atl_b0_extract_hwts` (`hw_atl_rxd_hwts_wb_s` → ns + ptp_clk_offset).
// PORT(ptp).
pub fn hw_atl_b0_extract_hwts(_hw: &mut AqHw, _p: &[u8]) -> AqResult<u64> {
    Err(NicError::NotSupported)
}

/// `hw_atl_b0_hw_ring_hwts_rx_fill`.
// PORT(ptp).
pub fn hw_atl_b0_hw_ring_hwts_rx_fill(_hw: &mut AqHw, _ring: &mut AqRing) -> AqResult {
    Err(NicError::NotSupported)
}

/// `hw_atl_b0_hw_ring_hwts_rx_receive`.
// PORT(ptp).
pub fn hw_atl_b0_hw_ring_hwts_rx_receive(_hw: &mut AqHw, _ring: &mut AqRing) -> AqResult {
    Err(NicError::NotSupported)
}
