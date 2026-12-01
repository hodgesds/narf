//! `aq_ptp.h` with `CONFIG_PTP_1588_CLOCK=n` (its `#else` branch): the
//! module build's `crate::ptp`.
//!
//! A module cannot register a PHC (no KABI reaches `narf_time::phc`), so
//! it is built as Linux builds atlantic without PTP clock support:
//! `aq_ptp_init` returns 0 without allocating `aq_ptp`, every ring and IRQ
//! hook is a no-op, and `aq_ptp_xmit` is `-EOPNOTSUPP`. `aq_nic_s::aq_ptp`
//! therefore stays `NULL` (`None`); [`AqPtp`] has no values.

// The whole `#else` set is kept, used or not.
#![allow(dead_code)]

use alloc::sync::{Arc, Weak};

use crate::hw::{AqResult, NicError};
use crate::nic::{AqNic, AqNicInner};
use crate::ring::AqRing;

/// `struct aq_ptp_s` (never allocated without PTP clock support).
#[derive(Debug)]
pub enum AqPtp {}

/// `enum aq_ptp_state`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AqPtpState {
    NoLink,
    FirstInit,
    LinkUp,
}

pub fn aq_ptp_init(_nic: &mut AqNicInner, _idx_ptp_vec: u32, _owner: Weak<AqNic>) -> AqResult {
    Ok(())
}
pub fn aq_ptp_unregister(_nic: &mut AqNicInner) {}
pub fn aq_ptp_free(_nic: &mut AqNicInner) {}
pub fn aq_ptp_irq_alloc(_nic: &Arc<AqNic>) -> AqResult {
    Ok(())
}
pub fn aq_ptp_irq_free(_nic: &AqNic, _inner: &AqNicInner) {}
pub fn aq_ptp_ring_alloc(_nic: &mut AqNicInner) -> AqResult {
    Ok(())
}
pub fn aq_ptp_ring_free(_nic: &mut AqNicInner) {}
pub fn aq_ptp_ring_init(_nic: &mut AqNicInner) -> AqResult {
    Ok(())
}
pub fn aq_ptp_ring_start(_nic: &mut AqNicInner) -> AqResult {
    Ok(())
}
pub fn aq_ptp_ring_stop(_nic: &mut AqNicInner) {}
pub fn aq_ptp_ring_deinit(_nic: &mut AqNicInner) {}
pub fn aq_ptp_service_task(_nic: &mut AqNicInner) {}
pub fn aq_ptp_tm_offset_set(_nic: &mut AqNicInner, _mbps: u32) {}
pub fn aq_ptp_clock_init(_nic: &mut AqNicInner, _state: AqPtpState) {}
pub fn aq_ptp_tx_skb_drop_head(_nic: &mut AqNicInner) {}
pub fn aq_ptp_xmit(_nic: &mut AqNicInner, _frame: &[u8], _cookie: Option<u64>) -> AqResult {
    Err(NicError::NotSupported)
}
/// `aq_ptp_xmit` for an skb (`-EOPNOTSUPP`; the frame is dropped).
pub fn aq_ptp_xmit_skb<'a>(
    _nic: &mut AqNicInner,
    _skb: crate::nic::AqSkb<'a>,
) -> Result<(), (NicError, Option<crate::nic::AqSkb<'a>>)> {
    Err((NicError::NotSupported, None))
}
pub fn aq_ptp_tx_hwtstamp(_nic: &mut AqNicInner, _timestamp: u64) {}
pub fn aq_ptp_ring(_ring: &AqRing) -> bool {
    false
}
/// The PTP NAPI instance (none without `aq_ptp`).
pub fn aq_ptp_napi(_nic: &AqNicInner) -> Option<(Arc<crate::vec::AqNapi>, u32)> {
    None
}
/// `aq_ptp_poll` (never scheduled without `aq_ptp`).
pub fn aq_ptp_napi_poll_work(_nic: &AqNic) -> i32 {
    0
}
pub fn aq_ptp_link_change(_nic: &mut AqNicInner) -> AqResult {
    Ok(())
}
