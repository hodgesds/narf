//! MACsec offload (AQC107 FW 2.x/3.x) — Linux `atlantic/aq_macsec.c`
//! and `atlantic/macsec/macsec_api.c` (+ `macsec_struct.h`,
//! `MSS_{Ingress,Egress}_registers.h`).
//!
//! Owner in wave 1: lane macsec. The entry points `aq_nic.c` calls are
//! here with their Linux names; until ported they behave like Linux
//! with `CONFIG_MACSEC` off (no `macsec_cfg`).

#![allow(dead_code)]

pub(crate) mod macsec_api;
pub(crate) mod macsec_struct;
pub(crate) mod mss_egress_registers;
pub(crate) mod mss_ingress_registers;

use crate::hw::AqResult;
use crate::nic::AqNicInner;

/// `struct aq_macsec_txsc` — the members `aq_ethtool_get_strings`
/// reads.
// PORT(macsec): stub added by fw — lane macsec owns the full struct.
#[derive(Copy, Clone, Debug, Default)]
pub struct AqMacsecTxsc {
    pub hw_sc_idx: u32,
    /// `unsigned long tx_sa_idx_busy`.
    pub tx_sa_idx_busy: u64,
}

/// `struct aq_macsec_rxsc` — the members `aq_ethtool_get_strings`
/// reads.
// PORT(macsec): stub added by fw — lane macsec owns the full struct.
#[derive(Copy, Clone, Debug, Default)]
pub struct AqMacsecRxsc {
    pub hw_sc_idx: u32,
    /// `unsigned long rx_sa_idx_busy`.
    pub rx_sa_idx_busy: u64,
}

/// `struct aq_macsec_cfg` (TX/RX SC tables, SA keys, stats). Lane
/// macsec defines the contents.
// PORT(macsec): busy maps + SC tables stubbed by fw for
// aq_ethtool_get_strings (Linux names and widths).
#[derive(Debug, Default)]
pub struct AqMacsecCfg {
    /// `unsigned long txsc_idx_busy`.
    pub txsc_idx_busy: u64,
    /// `struct aq_macsec_txsc aq_txsc[AQ_MACSEC_MAX_SC]`.
    pub aq_txsc: [AqMacsecTxsc; crate::hw::AQ_MACSEC_MAX_SC as usize],
    /// `unsigned long rxsc_idx_busy`.
    pub rxsc_idx_busy: u64,
    /// `struct aq_macsec_rxsc aq_rxsc[AQ_MACSEC_MAX_SC]`.
    pub aq_rxsc: [AqMacsecRxsc; crate::hw::AQ_MACSEC_MAX_SC as usize],
}

/// `aq_macsec_init`.
// PORT(macsec): only when fw_ops->send_macsec_req and the FW caps carry
// CAPS_LO_MACSEC; allocate aq_macsec_cfg, ndev->macsec_ops.
pub fn aq_macsec_init(nic: &mut AqNicInner) -> AqResult {
    nic.macsec_cfg = None;
    Ok(())
}
/// `aq_macsec_free`.
pub fn aq_macsec_free(nic: &mut AqNicInner) {
    nic.macsec_cfg = None;
}
/// `aq_macsec_enable` (on carrier up).
pub fn aq_macsec_enable(_nic: &mut AqNicInner) -> AqResult {
    Ok(())
}
/// `aq_macsec_work` (service task: SA expiry / stats).
pub fn aq_macsec_work(_nic: &mut AqNicInner) {}
/// `aq_macsec_rx_sa_cnt`.
pub fn aq_macsec_rx_sa_cnt(_nic: &AqNicInner) -> u32 {
    0
}
/// `aq_macsec_tx_sc_cnt`.
pub fn aq_macsec_tx_sc_cnt(_nic: &AqNicInner) -> u32 {
    0
}
/// `aq_macsec_tx_sa_cnt`.
pub fn aq_macsec_tx_sa_cnt(_nic: &AqNicInner) -> u32 {
    0
}
/// `aq_macsec_get_stats`.
pub fn aq_macsec_get_stats(_nic: &AqNicInner, _data: &mut alloc::vec::Vec<u64>) {}
