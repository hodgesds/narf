//! `aq_macsec.h` with `CONFIG_MACSEC=n`: the module build's `crate::macsec`.
//!
//! The offload registers with `narf_net::macsec`, which no KABI reaches, so
//! the module is atlantic without MACsec: `aq_nic_s::aq_macsec` is absent
//! (`None`; [`AqMacsecCfg`] has no values) and the calls Linux compiles out
//! under `#if IS_ENABLED(CONFIG_MACSEC)` do nothing.

use alloc::sync::Arc;

use crate::hw::AqResult;
use crate::nic::{AqNic, AqNicInner};

/// `struct aq_macsec_cfg` (never allocated without MACsec).
#[derive(Debug)]
pub enum AqMacsecCfg {}

pub fn aq_macsec_init(_nic: &mut AqNicInner) -> AqResult {
    Ok(())
}
pub fn aq_macsec_free(_nic: &mut AqNicInner) {}
pub fn aq_macsec_enable(_nic: &mut AqNicInner) -> AqResult {
    Ok(())
}
pub fn aq_macsec_work(_nic: &mut AqNicInner) {}
/// `ndev->macsec_ops = &aq_macsec_ops` (compiled out).
pub fn aq_macsec_register_ops(_nic: &Arc<AqNic>) {}
