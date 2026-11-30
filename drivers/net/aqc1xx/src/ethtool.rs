//! ethtool operations — Linux `atlantic/aq_ethtool.c` over NARF's
//! `narf_net::nic::NicControl`.
//!
//! Owner in wave 1: lane fw. The adapter is wired (the registry reaches
//! it through `DeviceControl::nic`); every method keeps the trait's
//! `-EOPNOTSUPP` default until ported. The nic-level helpers it will
//! call are in `nic.rs`: `aq_nic_get_link_ksettings` /
//! `aq_nic_set_link_ksettings`, `aq_nic_get_stats`, `aq_nic_get_regs` /
//! `_count`, `aq_nic_get_fw_version`, `aq_nic_set_loopback`
//! (priv flags), `aq_nic_set_downshift`, `aq_nic_set_media_detect`,
//! `aq_nic_reserve_filter` / `release_filter` (rxnfc), plus
//! `ring::AqRing::fill_stats_data` / `vec::AqVec::get_sw_stats`.

#![allow(dead_code)]

use crate::netdev::AqNetIf;

/// `aq_ethtool_ops`.
// PORT(fw): get_link_ksettings / set_link_ksettings (Settings), get_drvinfo,
// get_regs_len / get_regs, get_wol / set_wol, get_link, get_ringparam /
// set_ringparam, get_pauseparam / set_pauseparam, get_eee / set_eee,
// nway_reset, get_coalesce / set_coalesce, get_strings / get_sset_count /
// get_ethtool_stats, get_rxnfc / set_rxnfc (lane filt), get_rxfh /
// set_rxfh (lane data), get_ts_info (lane ptp), get_priv_flags /
// set_priv_flags, get_tunable / set_tunable / get_phy_tunable /
// set_phy_tunable, set_phys_id, get_module_info / get_module_eeprom.
impl narf_net::nic::NicControl for AqNetIf {
    fn permanent_mac(&self) -> narf_net::nic::Result<[u8; 6]> {
        Ok(self.nic.lock().ndev.perm_addr)
    }
}
