//! PTP hardware clock and timestamping — Linux `atlantic/aq_ptp.c`.
//!
//! Owner in wave 1: lane ptp. Every function `aq_nic.c` /
//! `aq_main.c` / `aq_ring.c` call is here with its Linux name; until
//! ported they behave like Linux built without
//! `CONFIG_PTP_1588_CLOCK` (the `aq_ptp.h` inline stubs): init leaves
//! `aq_ptp` NULL and every other entry point is a no-op.

#![allow(dead_code)]

use crate::hw::{AqResult, AqTcMode, NicError};
use crate::nic::AqNicInner;
use crate::ring::{AqRing, AtlRingType};

/// `enum aq_ptp_state`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AqPtpState {
    /// `AQ_PTP_NO_LINK`.
    NoLink,
    /// `AQ_PTP_FIRST_INIT`.
    FirstInit,
    /// `AQ_PTP_LINK_UP`.
    LinkUp,
}

/// `PTP_8TC_RING_IDX` / `PTP_4TC_RING_IDX` / `PTP_HWST_RING_IDX`.
pub const PTP_8TC_RING_IDX: u32 = 8;
pub const PTP_4TC_RING_IDX: u32 = 16;
pub const PTP_HWST_RING_IDX: u32 = 31;

/// `aq_ptp_ring_idx`.
pub const fn aq_ptp_ring_idx(tc_mode: AqTcMode) -> u32 {
    match tc_mode {
        AqTcMode::Tcs8 => PTP_8TC_RING_IDX,
        _ => PTP_4TC_RING_IDX,
    }
}

/// `struct aq_ptp_s` (PHC, PTP TX/RX/HWTS rings, skb ring, GPIO
/// state, IRQ vector). Lane ptp defines the contents.
#[derive(Debug, Default)]
pub struct AqPtp {}

/// `aq_ptp_init(aq_nic, idx_ptp_vec)`.
// PORT(ptp): bail out (aq_ptp = NULL) when !hw_get_ptp_ts or the PHY
// quirks say no PTP; allocate aq_ptp_s, ptp_clock_register, FW enable_ptp.
pub fn aq_ptp_init(
    nic: &mut AqNicInner,
    _idx_ptp_vec: u32,
    _owner: alloc::sync::Weak<crate::nic::AqNic>,
) -> AqResult {
    nic.aq_ptp = None;
    Ok(())
}

/// `aq_ptp_unregister`.
pub fn aq_ptp_unregister(_nic: &mut AqNicInner) {}
/// `aq_ptp_free`.
pub fn aq_ptp_free(nic: &mut AqNicInner) {
    nic.aq_ptp = None;
}
/// `aq_ptp_irq_alloc`.
pub fn aq_ptp_irq_alloc(_nic: &mut AqNicInner) -> AqResult {
    Ok(())
}
/// `aq_ptp_irq_free`.
pub fn aq_ptp_irq_free(_nic: &mut AqNicInner) {}
/// `aq_ptp_ring_alloc`.
pub fn aq_ptp_ring_alloc(_nic: &mut AqNicInner) -> AqResult {
    Ok(())
}
/// `aq_ptp_ring_free`.
pub fn aq_ptp_ring_free(_nic: &mut AqNicInner) {}
/// `aq_ptp_ring_init`.
pub fn aq_ptp_ring_init(_nic: &mut AqNicInner) -> AqResult {
    Ok(())
}
/// `aq_ptp_ring_start`.
pub fn aq_ptp_ring_start(_nic: &mut AqNicInner) -> AqResult {
    Ok(())
}
/// `aq_ptp_ring_stop`.
pub fn aq_ptp_ring_stop(_nic: &mut AqNicInner) {}
/// `aq_ptp_ring_deinit`.
pub fn aq_ptp_ring_deinit(_nic: &mut AqNicInner) {}
/// `aq_ptp_service_task` (GPIO / extts polling).
pub fn aq_ptp_service_task(_nic: &mut AqNicInner) {}
/// `aq_ptp_tm_offset_set(aq_nic, mbps)`.
pub fn aq_ptp_tm_offset_set(_nic: &mut AqNicInner, _mbps: u32) {}
/// `aq_ptp_clock_init(aq_nic, state)`.
pub fn aq_ptp_clock_init(_nic: &mut AqNicInner, _state: AqPtpState) {}
/// `aq_ptp_tx_skb_drop_head`.
pub fn aq_ptp_tx_skb_drop_head(_nic: &mut AqNicInner) {}
/// `aq_ptp_xmit(aq_nic, skb)` — the PTP TX ring path (`NETDEV_TX_OK`
/// when PTP is off, the frame is dropped like the inline stub).
pub fn aq_ptp_xmit(_nic: &mut AqNicInner, _frame: &[u8]) -> AqResult {
    Err(NicError::NotSupported)
}
/// `aq_ptp_tx_hwtstamp(aq_nic, timestamp)`.
pub fn aq_ptp_tx_hwtstamp(_nic: &mut AqNicInner, _timestamp: u64) {}
/// `aq_ptp_ring(aq_nic, ring)`: whether `ring` is the PTP TX/RX ring.
pub fn aq_ptp_ring(ring: &AqRing) -> bool {
    ring.is_ptp
}
/// `aq_ptp_extract_ts(aq_nic, shhwtstamps, p, len)`: the trailer
/// length to strip from a PTP-ring frame (0 when PTP is off).
pub fn aq_ptp_extract_ts(_nic: &mut AqNicInner, _p: &[u8], _ts: &mut u64) -> u16 {
    0
}
/// `aq_ptp_link_change`.
pub fn aq_ptp_link_change(_nic: &mut AqNicInner) -> AqResult {
    Ok(())
}
/// `aq_ptp_get_ring_cnt(aq_nic, ring_type)`.
pub fn aq_ptp_get_ring_cnt(_nic: &AqNicInner, _ring_type: AtlRingType) -> u32 {
    0
}
/// `aq_ptp_get_stats(aq_nic, data)`.
pub fn aq_ptp_get_stats(_nic: &AqNicInner, _data: &mut alloc::vec::Vec<u64>) {}
/// `aq_ptp_hwtstamp_config_set` / `_get` — `-EOPNOTSUPP` while no PHC.
pub fn aq_ptp_hwtstamp_config_set(
    _nic: &mut AqNicInner,
    _tx_on: bool,
    _rx_filter: u32,
) -> AqResult {
    Err(NicError::NotSupported)
}
