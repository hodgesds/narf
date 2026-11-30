//! B0 loopback, MAC temperature and SFP module EEPROM — Linux
//! `hw_atl_b0_set_loopback`, `hw_atl_b0_get_mac_temp`,
//! `hw_atl_b0_read_module_eeprom` and the `hw_atl_b0_smb0_*` SMBus
//! helpers.
//!
//! Owner in wave 1: lane fw (ethtool/hwmon surface).

#![allow(dead_code)]

use crate::hw::{AqHw, AqResult, NicError};

/// `hw_atl_b0_set_loopback` (DMA_SYS / PKT_SYS / DMA_NET).
// PORT(fw): hw_atl_tpb_tx_dma_sys_lbk_en_set, hw_atl_rpb_dma_sys_lbk_set,
// hw_atl_rpf_tpo_to_rpf_sys_lbk_set, hw_atl_rpb_dma_net_lbk_set,
// hw_atl_rpb_tpo_rpf_sys_lbk_set.
pub fn hw_atl_b0_set_loopback(_hw: &mut AqHw, _mode: u32, _enable: bool) -> AqResult {
    Err(NicError::NotSupported)
}

/// `hw_atl_b0_get_mac_temp`.
// PORT(fw): hw_atl_ts_reset/power_down, ready+latch poll, temp = code*1000 conversion.
pub fn hw_atl_b0_get_mac_temp(_hw: &mut AqHw) -> AqResult<u32> {
    Err(NicError::NotSupported)
}

/// `hw_atl_b0_read_module_eeprom`.
// PORT(fw): SMBus0 start/write/read/stop sequence.
pub fn hw_atl_b0_read_module_eeprom(
    _hw: &mut AqHw,
    _dev_addr: u8,
    _reg_start_addr: u8,
    _data: &mut [u8],
) -> AqResult {
    Err(NicError::NotSupported)
}
