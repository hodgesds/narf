// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! rtw88 RX descriptor status decode (Refs #2947).
//!
//! The rtw RX audit found the poll loop and index handling
//! diverging; underneath both sits the per-descriptor status
//! decode — CRC error, ICV error, decryption state, rate/MCS,
//! channel, and the A-MPDU reference — which decides whether
//! a frame is delivered, dropped, or delivered with error
//! flags for monitor mode. Linux rtw88 `rtw_rx_query_desc`
//! decodes all of it and drops CRC/ICV failures for station
//! mode while still surfacing them to monitor captures.
//!
//! This module is that decode + disposition, pure over the
//! descriptor words: given the raw status fields and the
//! interface mode, it decides deliver/drop and the metadata
//! the stack receives. The RX wiring slice feeds it descriptor
//! words; the error-disposition matrix lives here.

/// Interface mode for disposition decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RxMode {
    /// Station / AP data path: errored frames drop.
    Data,
    /// Monitor capture: errored frames surface with flags.
    Monitor,
}

/// Raw RX descriptor status fields, as extracted from the
/// descriptor words by the transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxDescStatus {
    /// CRC error flag.
    pub crc_error: bool,
    /// ICV (integrity check) error flag.
    pub icv_error: bool,
    /// Frame was decrypted by hardware.
    pub hw_decrypted: bool,
    /// Frame is encrypted and needs software decryption.
    pub sw_decrypt_needed: bool,
    /// A-MPDU reference number (aggregation grouping).
    pub ampdu_ref: u8,
    /// Whether this is the first subframe of an A-MPDU.
    pub ampdu_first: bool,
    /// Rate index as reported (MCS/legacy encoding).
    pub rate_index: u8,
    /// Channel the frame was received on.
    pub channel: u8,
    /// RSSI in dBm (negative), when reported.
    pub rssi_dbm: Option<i8>,
    /// Frame length in bytes including FCS.
    pub frame_len: u32,
}

/// What the RX path does with the frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RxDisposition {
    /// Deliver to the stack with the decoded metadata.
    Deliver(RxMetadata),
    /// Drop: errored frame on the data path.
    DropError,
    /// Drop: runt/oversize frame no mode should see.
    DropMalformed,
}

/// Metadata delivered with the frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxMetadata {
    /// Frame arrived with CRC error (monitor only).
    pub crc_error: bool,
    /// Frame arrived with ICV error (monitor only).
    pub icv_error: bool,
    /// Payload is already decrypted.
    pub decrypted: bool,
    /// Software decryption required before delivery upward.
    pub needs_sw_decrypt: bool,
    /// A-MPDU reference for aggregation accounting.
    pub ampdu_ref: u8,
    /// First subframe of its A-MPDU.
    pub ampdu_first: bool,
    /// Rate index.
    pub rate_index: u8,
    /// Receive channel.
    pub channel: u8,
    /// RSSI dBm when reported.
    pub rssi_dbm: Option<i8>,
    /// Payload length with FCS stripped.
    pub payload_len: u32,
}

/// Minimum plausible 802.11 frame length including FCS.
pub const RX_MIN_FRAME_LEN: u32 = 14;
/// Maximum frame length the RX buffer accepts.
pub const RX_MAX_FRAME_LEN: u32 = 4096;
/// FCS length stripped before delivery.
pub const RX_FCS_LEN: u32 = 4;

/// Decode status and decide disposition.
///
/// Rules, mirroring Linux rtw88:
/// - runt/oversize frames drop in every mode;
/// - CRC/ICV errors drop on the data path, surface flagged
///   in monitor mode;
/// - hardware-decrypted frames deliver as decrypted;
///   software-decrypt frames deliver marked for the crypto
///   path, never as plaintext.
pub fn decode_rx_status(status: RxDescStatus, mode: RxMode) -> RxDisposition {
    if status.frame_len < RX_MIN_FRAME_LEN || status.frame_len > RX_MAX_FRAME_LEN {
        return RxDisposition::DropMalformed;
    }
    let errored = status.crc_error || status.icv_error;
    if errored && matches!(mode, RxMode::Data) {
        return RxDisposition::DropError;
    }
    RxDisposition::Deliver(RxMetadata {
        crc_error: status.crc_error,
        icv_error: status.icv_error,
        decrypted: status.hw_decrypted,
        needs_sw_decrypt: status.sw_decrypt_needed && !status.hw_decrypted,
        ampdu_ref: status.ampdu_ref,
        ampdu_first: status.ampdu_first,
        rate_index: status.rate_index,
        channel: status.channel,
        rssi_dbm: status.rssi_dbm,
        payload_len: status.frame_len - RX_FCS_LEN,
    })
}

/// RX error accounting: the counters the audit wants visible
/// instead of silent drops.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RxCounters {
    /// Frames delivered.
    pub delivered: u64,
    /// Frames dropped for CRC/ICV error.
    pub dropped_error: u64,
    /// Frames dropped as malformed.
    pub dropped_malformed: u64,
}

impl RxCounters {
    /// Record one disposition.
    pub fn record(&mut self, disposition: &RxDisposition) {
        match disposition {
            RxDisposition::Deliver(_) => self.delivered += 1,
            RxDisposition::DropError => self.dropped_error += 1,
            RxDisposition::DropMalformed => self.dropped_malformed += 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status() -> RxDescStatus {
        RxDescStatus {
            crc_error: false,
            icv_error: false,
            hw_decrypted: true,
            sw_decrypt_needed: false,
            ampdu_ref: 7,
            ampdu_first: true,
            rate_index: 12,
            channel: 36,
            rssi_dbm: Some(-55),
            frame_len: 1500,
        }
    }

    #[test]
    fn clean_frame_delivers_with_metadata() {
        match decode_rx_status(status(), RxMode::Data) {
            RxDisposition::Deliver(meta) => {
                assert!(meta.decrypted);
                assert!(!meta.needs_sw_decrypt);
                assert_eq!(meta.payload_len, 1496);
                assert_eq!(meta.channel, 36);
                assert_eq!(meta.rssi_dbm, Some(-55));
            }
            other => panic!("expected deliver, got {other:?}"),
        }
    }

    #[test]
    fn errored_frame_drops_on_data_surfaces_on_monitor() {
        let mut s = status();
        s.crc_error = true;
        assert_eq!(decode_rx_status(s, RxMode::Data), RxDisposition::DropError);
        match decode_rx_status(s, RxMode::Monitor) {
            RxDisposition::Deliver(meta) => assert!(meta.crc_error),
            other => panic!("expected monitor deliver, got {other:?}"),
        }
        let mut s = status();
        s.icv_error = true;
        assert_eq!(decode_rx_status(s, RxMode::Data), RxDisposition::DropError);
    }

    #[test]
    fn malformed_lengths_drop_everywhere() {
        let mut s = status();
        s.frame_len = 10;
        assert_eq!(
            decode_rx_status(s, RxMode::Monitor),
            RxDisposition::DropMalformed
        );
        s.frame_len = RX_MAX_FRAME_LEN + 1;
        assert_eq!(
            decode_rx_status(s, RxMode::Data),
            RxDisposition::DropMalformed
        );
    }

    #[test]
    fn sw_decrypt_marked_never_plaintext() {
        let mut s = status();
        s.hw_decrypted = false;
        s.sw_decrypt_needed = true;
        match decode_rx_status(s, RxMode::Data) {
            RxDisposition::Deliver(meta) => {
                assert!(!meta.decrypted);
                assert!(meta.needs_sw_decrypt);
            }
            other => panic!("expected deliver, got {other:?}"),
        }
    }

    #[test]
    fn counters_account_every_frame() {
        let mut counters = RxCounters::default();
        counters.record(&decode_rx_status(status(), RxMode::Data));
        let mut s = status();
        s.crc_error = true;
        counters.record(&decode_rx_status(s, RxMode::Data));
        s.frame_len = 1;
        counters.record(&decode_rx_status(s, RxMode::Data));
        assert_eq!(counters.delivered, 1);
        assert_eq!(counters.dropped_error, 1);
        assert_eq!(counters.dropped_malformed, 1);
    }
}
