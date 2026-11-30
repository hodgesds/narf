//! MACsec offload (AQC107 FW 2.x/3.x) — Linux `atlantic/aq_macsec.c`
//! and `atlantic/macsec/macsec_api.c` (+ `macsec_struct.h`,
//! `MSS_{Ingress,Egress}_registers.h`).
//!
//! Owner in wave 1: lane macsec. The entry points `aq_nic.c` calls are
//! here with their Linux names; until ported they behave like Linux
//! with `CONFIG_MACSEC` off (no `macsec_cfg`).

#![allow(dead_code)]

use crate::hw::AqResult;
use crate::nic::AqNicInner;

/// `struct aq_macsec_cfg` (TX/RX SC tables, SA keys, stats). Lane
/// macsec defines the contents.
#[derive(Debug, Default)]
pub struct AqMacsecCfg {}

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
