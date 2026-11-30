//! Antigua RX filters — Linux `hw_atl2.c`: the Action Resolver Table
//! (`hw_atl2_act_rslvr_table_set`, `hw_atl2_hw_init_new_rx_filters`),
//! tag policies (`hw_atl2_filter_tag_{get,put}`), promiscuous records
//! (`hw_atl2_hw_new_rx_filter_{promisc,vlan_promisc}`),
//! `hw_atl2_hw_packet_filter_set`, `hw_atl2_hw_multicast_list_set`,
//! the L3/L4 filter engine (`hw_atl2_hw_fl3l4_set` and its
//! `_new_fl3l4_*` / `_rxf_l3_*` / `_rxf_l4_*` helpers),
//! `hw_atl2_hw_fl2_{set,clear}`, `hw_atl2_hw_vlan_{set,ctrl}`.
//!
//! Owner in wave 1: lane filt.

#![allow(dead_code)]

use crate::hw::{
    AqHw, AqResult, AqRxFilterL2, AqRxFilterL3l4, AqRxFilterVlan, NicError, AQ_HW_MC_MAX,
    AQ_VLAN_FILTERS,
};

/// `hw_atl2_hw_packet_filter_set`.
// PORT(filt): hw_atl2_hw_new_rx_filter_promisc / _vlan_promisc + the
// hw_atl_b0 packet-filter body. Until ported the rx-path defaults stay.
pub fn hw_atl2_hw_packet_filter_set(_hw: &mut AqHw, _packet_filter: u32) -> AqResult {
    Ok(())
}

/// `hw_atl2_hw_multicast_list_set`.
// PORT(filt): unicast filters HW_ATL2_MAC_MIN.. with the UC tag.
pub fn hw_atl2_hw_multicast_list_set(
    _hw: &mut AqHw,
    _ar_mac: &[[u8; 6]; AQ_HW_MC_MAX],
    _count: u32,
) -> AqResult {
    Ok(())
}

/// `hw_atl2_hw_fl3l4_set`.
// PORT(filt).
pub fn hw_atl2_hw_fl3l4_set(_hw: &mut AqHw, _data: &AqRxFilterL3l4) -> AqResult {
    Err(NicError::NotSupported)
}

/// `hw_atl2_hw_fl2_set` (ethertype filter + tag policy + ART record).
// PORT(filt).
pub fn hw_atl2_hw_fl2_set(_hw: &mut AqHw, _data: &AqRxFilterL2) -> AqResult {
    Err(NicError::NotSupported)
}

/// `hw_atl2_hw_fl2_clear`.
// PORT(filt).
pub fn hw_atl2_hw_fl2_clear(_hw: &mut AqHw, _data: &AqRxFilterL2) -> AqResult {
    Err(NicError::NotSupported)
}

/// `hw_atl2_hw_vlan_set`.
// PORT(filt).
pub fn hw_atl2_hw_vlan_set(_hw: &mut AqHw, _vlans: &[AqRxFilterVlan; AQ_VLAN_FILTERS]) -> AqResult {
    Err(NicError::NotSupported)
}

/// `hw_atl2_hw_vlan_ctrl`.
// PORT(filt).
pub fn hw_atl2_hw_vlan_ctrl(_hw: &mut AqHw, _enable: bool) -> AqResult {
    Err(NicError::NotSupported)
}
