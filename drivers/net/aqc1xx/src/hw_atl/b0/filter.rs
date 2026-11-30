//! B0 RX filters — Linux `hw_atl_b0_hw_packet_filter_set`,
//! `_hw_multicast_list_set`, `_hw_fl3l4_{set,clear}`, `_hw_fl2_{set,clear}`,
//! `_hw_vlan_{set,ctrl}`.
//!
//! Owner in wave 1: lane filt.

#![allow(dead_code)]

use crate::hw::{
    AqHw, AqResult, AqRxFilterL2, AqRxFilterL3l4, AqRxFilterVlan, NicError, AQ_HW_MC_MAX,
    AQ_VLAN_FILTERS,
};

/// `hw_atl_b0_hw_packet_filter_set`.
// PORT(filt): promiscuous / vlan-promiscuous / broadcast / all-multicast
// bits from IFF_*, the unicast filters HW_ATL_B0_MAC_MIN..MAX enable per
// IFF_UNICAST_FLT, hw_atl_b0_hw_vlan_ctrl. Until ported the rx-path init
// defaults stay (unicast to the MAC + broadcast + all multicast).
pub fn hw_atl_b0_hw_packet_filter_set(_hw: &mut AqHw, _packet_filter: u32) -> AqResult {
    Ok(())
}

/// `hw_atl_b0_hw_multicast_list_set`.
// PORT(filt): `count > HW_ATL_B0_MAC_MAX - HW_ATL_B0_MAC_MIN` → -EBADRQC,
// else program filters MAC_MIN.. with the list and disable the rest.
pub fn hw_atl_b0_hw_multicast_list_set(
    _hw: &mut AqHw,
    _ar_mac: &[[u8; 6]; AQ_HW_MC_MAX],
    _count: u32,
) -> AqResult {
    Ok(())
}

/// `hw_atl_b0_hw_fl3l4_clear`.
// PORT(filt).
pub fn hw_atl_b0_hw_fl3l4_clear(_hw: &mut AqHw, _data: &AqRxFilterL3l4) -> AqResult {
    Err(NicError::NotSupported)
}

/// `hw_atl_b0_hw_fl3l4_set`.
// PORT(filt).
pub fn hw_atl_b0_hw_fl3l4_set(_hw: &mut AqHw, _data: &AqRxFilterL3l4) -> AqResult {
    Err(NicError::NotSupported)
}

/// `hw_atl_b0_hw_fl2_set`.
// PORT(filt).
pub fn hw_atl_b0_hw_fl2_set(_hw: &mut AqHw, _data: &AqRxFilterL2) -> AqResult {
    Err(NicError::NotSupported)
}

/// `hw_atl_b0_hw_fl2_clear`.
// PORT(filt).
pub fn hw_atl_b0_hw_fl2_clear(_hw: &mut AqHw, _data: &AqRxFilterL2) -> AqResult {
    Err(NicError::NotSupported)
}

/// `hw_atl_b0_hw_vlan_set`.
// PORT(filt).
pub fn hw_atl_b0_hw_vlan_set(
    _hw: &mut AqHw,
    _vlans: &[AqRxFilterVlan; AQ_VLAN_FILTERS],
) -> AqResult {
    Err(NicError::NotSupported)
}

/// `hw_atl_b0_hw_vlan_ctrl`: `hw_atl_rpf_vlan_prom_mode_en_set(!enable)`.
// PORT(filt).
pub fn hw_atl_b0_hw_vlan_ctrl(_hw: &mut AqHw, _enable: bool) -> AqResult {
    Err(NicError::NotSupported)
}
