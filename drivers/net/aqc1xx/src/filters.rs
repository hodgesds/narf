//! RX flow / VLAN filters — Linux `atlantic/aq_filters.c`.
//!
//! Owner in wave 1: lane filt. The state Linux keeps in
//! `struct aq_hw_rx_fltrs_s` lives in [`AqHwRxFltrs`]; the entry points
//! `aq_nic.c` / `aq_main.c` / `aq_pci_func.c` call are here with their
//! Linux names. Until ported there are no rules, so the reapply /
//! update paths have nothing to do.

#![allow(dead_code)]

use alloc::vec::Vec;

use crate::hw::{AqResult, AqRxFilterType, AqRxFilterVlan, NicError, AQ_VLAN_FILTERS};
use crate::nic::AqNicInner;

/// `struct aq_rx_filter` (`type` + the ethtool flow spec). Lane filt
/// adds the flow spec.
#[derive(Clone, Debug)]
pub struct AqRxFilter {
    pub type_: AqRxFilterType,
    pub location: u32,
}

/// `struct aq_hw_rx_fl3l4`.
#[derive(Copy, Clone, Debug, Default)]
pub struct AqHwRxFl3l4 {
    pub active_ipv4: u8,
    pub active_ipv6: u8,
    pub is_ipv6: u8,
    pub reserved_count: u8,
}

/// `struct aq_hw_rx_fltrs_s`.
#[derive(Clone, Debug, Default)]
pub struct AqHwRxFltrs {
    pub filter_list: Vec<AqRxFilter>,
    pub active_filters: u16,
    /// `fl2.aq_vlans`.
    pub fl2_vlans: [AqRxFilterVlan; AQ_VLAN_FILTERS],
    pub fl3l4: AqHwRxFl3l4,
    pub fet_reserved_count: u8,
}

/// `aq_reapply_rxnfc_all_rules`.
// PORT(filt).
pub fn aq_reapply_rxnfc_all_rules(_nic: &mut AqNicInner) -> AqResult {
    Ok(())
}
/// `aq_clear_rxnfc_all_rules`.
// PORT(filt).
pub fn aq_clear_rxnfc_all_rules(nic: &mut AqNicInner) -> AqResult {
    nic.aq_hw_rx_fltrs.filter_list.clear();
    nic.aq_hw_rx_fltrs.active_filters = 0;
    Ok(())
}
/// `aq_filters_vlans_update`.
// PORT(filt).
pub fn aq_filters_vlans_update(_nic: &mut AqNicInner) -> AqResult {
    Ok(())
}
/// `aq_filters_vlan_offload_off`.
// PORT(filt).
pub fn aq_filters_vlan_offload_off(_nic: &mut AqNicInner) -> AqResult {
    Ok(())
}
/// `aq_del_fvlan_by_vlan`.
// PORT(filt).
pub fn aq_del_fvlan_by_vlan(_nic: &mut AqNicInner, _vlan_id: u16) -> AqResult {
    Err(NicError::NotSupported)
}
/// `aq_get_rxnfc_count_all_rules`.
pub fn aq_get_rxnfc_count_all_rules(nic: &AqNicInner) -> u16 {
    nic.aq_hw_rx_fltrs.active_filters
}
/// `aq_add_rxnfc_rule`.
// PORT(filt).
pub fn aq_add_rxnfc_rule(_nic: &mut AqNicInner) -> AqResult {
    Err(NicError::NotSupported)
}
/// `aq_del_rxnfc_rule`.
// PORT(filt).
pub fn aq_del_rxnfc_rule(_nic: &mut AqNicInner, _location: u32) -> AqResult {
    Err(NicError::NotSupported)
}
