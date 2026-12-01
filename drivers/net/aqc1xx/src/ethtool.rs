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

    // ── lane ptp: get_ts_info + the ndo_hwtstamp_{get,set} hooks ────
    fn timestamp_info(&self) -> (u32, u32, u32) {
        let i = aq_ethtool_get_ts_info(&self.nic);
        (i.so_timestamping, i.tx_types, i.rx_filters)
    }
    fn clock_index(&self) -> i32 {
        aq_ethtool_get_ts_info(&self.nic).phc_index
    }
    fn hwtstamp_get(&self) -> narf_net::nic::Result<narf_net::nic::HwTstampConfig> {
        crate::netdev::aq_ndev_hwtstamp_get(&self.nic).map_err(crate::hw::NicError::errno)
    }
    fn hwtstamp_set(
        &self,
        c: narf_net::nic::HwTstampConfig,
    ) -> narf_net::nic::Result<narf_net::nic::HwTstampConfig> {
        crate::netdev::aq_ndev_hwtstamp_set(&self.nic, c).map_err(crate::hw::NicError::errno)
    }
}

/// `struct kernel_ethtool_ts_info` (the fields Atlantic fills).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AqTsInfo {
    pub so_timestamping: u32,
    pub phc_index: i32,
    pub tx_types: u32,
    pub rx_filters: u32,
}

// `SOF_TIMESTAMPING_*` (uapi `linux/net_tstamp.h`).
const SOF_TIMESTAMPING_TX_HARDWARE: u32 = 1 << 0;
const SOF_TIMESTAMPING_TX_SOFTWARE: u32 = 1 << 1;
const SOF_TIMESTAMPING_RX_HARDWARE: u32 = 1 << 2;
const SOF_TIMESTAMPING_RX_SOFTWARE: u32 = 1 << 3;
const SOF_TIMESTAMPING_SOFTWARE: u32 = 1 << 4;
const SOF_TIMESTAMPING_RAW_HARDWARE: u32 = 1 << 6;

/// `aq_ethtool_get_ts_info` (lane ptp): `ethtool_op_get_ts_info`'s
/// software timestamping, plus — with PTP — hardware TX / RX / raw
/// timestamps, TX OFF / ON, the NONE / PTPv2 L4 / L2 / any-layer EVENT
/// filters, and the PHC index.
pub fn aq_ethtool_get_ts_info(nic: &crate::nic::AqNic) -> AqTsInfo {
    use narf_net::nic::{
        HWTSTAMP_FILTER_NONE, HWTSTAMP_FILTER_PTP_V2_EVENT, HWTSTAMP_FILTER_PTP_V2_L2_EVENT,
        HWTSTAMP_FILTER_PTP_V2_L4_EVENT, HWTSTAMP_TX_OFF, HWTSTAMP_TX_ON,
    };
    // ethtool_op_get_ts_info
    let mut info = AqTsInfo {
        so_timestamping: SOF_TIMESTAMPING_TX_SOFTWARE
            | SOF_TIMESTAMPING_RX_SOFTWARE
            | SOF_TIMESTAMPING_SOFTWARE,
        phc_index: -1,
        tx_types: 0,
        rx_filters: 0,
    };

    let g = nic.lock();
    let Some(ptp) = g.aq_ptp.as_ref() else {
        return info;
    };

    info.so_timestamping |=
        SOF_TIMESTAMPING_TX_HARDWARE | SOF_TIMESTAMPING_RX_HARDWARE | SOF_TIMESTAMPING_RAW_HARDWARE;

    info.tx_types = (1 << HWTSTAMP_TX_OFF) | (1 << HWTSTAMP_TX_ON);

    info.rx_filters = 1 << HWTSTAMP_FILTER_NONE;

    info.rx_filters |= (1 << HWTSTAMP_FILTER_PTP_V2_L4_EVENT)
        | (1 << HWTSTAMP_FILTER_PTP_V2_L2_EVENT)
        | (1 << HWTSTAMP_FILTER_PTP_V2_EVENT);

    info.phc_index = crate::ptp::aq_ptp_get_ptp_clock(ptp).map_or(-1, |i| i as i32);

    info

    // PORT(fw): thin ndo hooks added by lane data — the bodies are
    // aq_main.c's (`netdev.rs`); lane fw keeps or folds them into its
    // full NicControl.

    /// `ndo_fix_features` = `aq_ndev_fix_features`.
    fn fix_features(&self, features: u64) -> u64 {
        crate::netdev::aq_ndev_fix_features(&self.nic, features)
    }

    /// `ndo_set_features` = `aq_ndev_set_features`.
    fn set_features(&self, features: u64, _changed: u64) -> narf_net::nic::Result<()> {
        crate::netdev::aq_ndev_set_features(&self.nic, features).map_err(crate::hw::NicError::errno)
    }

    /// `ndo_vlan_rx_add_vid` = `aq_ndo_vlan_rx_add_vid`.
    fn vlan_rx_add_vid(&self, _proto: u16, vid: u16) -> narf_net::nic::Result<()> {
        crate::netdev::aq_ndo_vlan_rx_add_vid(&self.nic, vid).map_err(crate::hw::NicError::errno)
    }

    /// `ndo_vlan_rx_kill_vid` = `aq_ndo_vlan_rx_kill_vid`.
    fn vlan_rx_kill_vid(&self, _proto: u16, vid: u16) -> narf_net::nic::Result<()> {
        crate::netdev::aq_ndo_vlan_rx_kill_vid(&self.nic, vid).map_err(crate::hw::NicError::errno)
    }
}
