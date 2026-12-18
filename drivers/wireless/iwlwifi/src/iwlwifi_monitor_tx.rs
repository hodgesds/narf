// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! iwlwifi monitor TX injection header validation (Refs #2982).
//!
//! Monitor injection means userspace hands the driver a
//! radiotap header plus a raw 802.11 frame to transmit. The
//! radiotap TX fields (rate, retries, RTS/CTS protection,
//! no-ACK) are requests, not commands: firmware applies what
//! it can, and the driver must validate the frame shape before
//! it reaches the TX queue — a truncated 802.11 header, a
//! radiotap length that overruns the buffer, or an injection
//! attempt on a non-monitor interface must fail at admission.
//! Linux mac80211 + iwlwifi validate all of this in the TX
//! path; the `.ko` KABI hook needs the same gate in-driver.
//!
//! This module is that validation, pure over the supplied
//! buffer: radiotap header parse, 802.11 frame shape check,
//! and the TX parameters firmware will be asked for.

/// Minimum 802.11 header length (control frames are shorter,
/// but injection of control frames is refused: they are
/// firmware-generated in iwlwifi).
pub const MIN_INJECT_FRAME_LEN: usize = 24;
/// Maximum injected frame length.
pub const MAX_INJECT_FRAME_LEN: usize = 2346;

/// TX parameters extracted from the radiotap header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InjectTxParams {
    /// Requested rate in 500 kbit/s units, when specified.
    pub rate_500kbps: Option<u8>,
    /// Requested retry count, when specified.
    pub retries: Option<u8>,
    /// RTS/CTS protection requested.
    pub rts_cts: bool,
    /// No-ACK requested (do not wait for acknowledgement).
    pub no_ack: bool,
    /// Offset of the 802.11 frame within the buffer.
    pub frame_offset: usize,
    /// Length of the 802.11 frame.
    pub frame_len: usize,
}

/// Why an injection was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InjectError {
    /// Interface is not in monitor mode.
    NotMonitor,
    /// Buffer too short for a radiotap header.
    BufferTooShort,
    /// Radiotap version not understood.
    BadRadiotapVersion,
    /// Radiotap length overruns the buffer.
    RadiotapOverrun,
    /// 802.11 frame too short / too long.
    BadFrameLength,
    /// Frame control type is control/reserved: refused.
    ControlFrameRefused,
    /// Retry count beyond firmware maximum.
    RetriesTooMany,
}

/// Firmware maximum retry count for injected frames.
pub const MAX_INJECT_RETRIES: u8 = 15;

// Radiotap TX-relevant present bits.
const RT_RATE: u32 = 1 << 2;
const RT_TX_FLAGS: u32 = 1 << 15;
const RT_DATA_RETRIES: u32 = 1 << 17;
// TX flags bits.
const TX_FLAG_NO_ACK: u16 = 1 << 3;
const TX_FLAG_RTS_CTS: u16 = 1 << 1;

/// Validate an injection buffer and extract TX parameters.
///
/// The radiotap walk handles the fields injection uses
/// (rate, TX flags, retries) at their standard offsets for
/// the common present-bitmap shapes; unknown present bits
/// before those fields make offsets unknowable, so such
/// headers are refused rather than misparsed — matching the
/// conservative end of Linux behaviour.
pub fn validate_injection(
    buffer: &[u8],
    monitor_mode: bool,
) -> Result<InjectTxParams, InjectError> {
    if !monitor_mode {
        return Err(InjectError::NotMonitor);
    }
    if buffer.len() < 8 {
        return Err(InjectError::BufferTooShort);
    }
    if buffer[0] != 0 {
        return Err(InjectError::BadRadiotapVersion);
    }
    let radiotap_len = u16::from_le_bytes([buffer[2], buffer[3]]) as usize;
    if radiotap_len < 8 || radiotap_len > buffer.len() {
        return Err(InjectError::RadiotapOverrun);
    }
    let present = u32::from_le_bytes([buffer[4], buffer[5], buffer[6], buffer[7]]);
    // Extended present bitmaps shift every field; refuse.
    if present & (1 << 31) != 0 {
        return Err(InjectError::RadiotapOverrun);
    }
    let frame = &buffer[radiotap_len..];
    if frame.len() < MIN_INJECT_FRAME_LEN || frame.len() > MAX_INJECT_FRAME_LEN {
        return Err(InjectError::BadFrameLength);
    }
    // Frame control: type bits 2..4 of the first byte.
    // 0=management, 1=control (refused), 2=data, 3=reserved.
    let frame_type = (frame[0] >> 2) & 0x03;
    if frame_type == 1 || frame_type == 3 {
        return Err(InjectError::ControlFrameRefused);
    }

    // Walk fields in bit order for the bits we understand,
    // tracking offsets with radiotap alignment. Bits before
    // TX_FLAGS with unknown sizes abort the walk: parameters
    // stay default rather than wrong.
    let mut params = InjectTxParams {
        rate_500kbps: None,
        retries: None,
        rts_cts: false,
        no_ack: false,
        frame_offset: radiotap_len,
        frame_len: frame.len(),
    };
    // (bit, size, alignment) for fields up to DATA_RETRIES.
    const FIELDS: [(u32, usize, usize); 10] = [
        (1 << 0, 8, 8),  // TSFT
        (1 << 1, 1, 1),  // Flags
        (RT_RATE, 1, 1), // Rate
        (1 << 3, 4, 2),  // Channel
        (1 << 4, 2, 2),  // FHSS
        (1 << 5, 1, 1),  // Antenna signal
        (1 << 6, 1, 1),  // Antenna noise
        (1 << 7, 2, 2),  // Lock quality
        (1 << 8, 2, 2),  // TX attenuation
        (1 << 9, 2, 2),  // DB TX attenuation
    ];
    let mut pos = 8usize;
    for (bit, size, alignment) in FIELDS {
        if present & bit == 0 {
            continue;
        }
        let rem = pos % alignment;
        if rem != 0 {
            pos += alignment - rem;
        }
        if pos + size > radiotap_len {
            return Err(InjectError::RadiotapOverrun);
        }
        if bit == RT_RATE {
            params.rate_500kbps = Some(buffer[pos]);
        }
        pos += size;
    }
    // Remaining known fields between bit 10 and DATA_RETRIES:
    // 10: dBm TX power (1), 11: antenna (1), 12: dB signal
    // (1), 13: dB noise (1), 14: RX flags (2), 15: TX flags
    // (2), 16: RTS retries (1), 17: data retries (1).
    const TAIL_FIELDS: [(u32, usize, usize); 8] = [
        (1 << 10, 1, 1),
        (1 << 11, 1, 1),
        (1 << 12, 1, 1),
        (1 << 13, 1, 1),
        (1 << 14, 2, 2),
        (RT_TX_FLAGS, 2, 2),
        (1 << 16, 1, 1),
        (RT_DATA_RETRIES, 1, 1),
    ];
    for (bit, size, alignment) in TAIL_FIELDS {
        if present & bit == 0 {
            continue;
        }
        let rem = pos % alignment;
        if rem != 0 {
            pos += alignment - rem;
        }
        if pos + size > radiotap_len {
            return Err(InjectError::RadiotapOverrun);
        }
        match bit {
            RT_TX_FLAGS => {
                let flags = u16::from_le_bytes([buffer[pos], buffer[pos + 1]]);
                params.no_ack = flags & TX_FLAG_NO_ACK != 0;
                params.rts_cts = flags & TX_FLAG_RTS_CTS != 0;
            }
            RT_DATA_RETRIES => {
                let retries = buffer[pos];
                if retries > MAX_INJECT_RETRIES {
                    return Err(InjectError::RetriesTooMany);
                }
                params.retries = Some(retries);
            }
            _ => {}
        }
        pos += size;
    }
    Ok(params)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn injection(present: u32, fields: &[u8], frame_type: u8) -> alloc::vec::Vec<u8> {
        let radiotap_len = 8 + fields.len();
        let mut buffer = alloc::vec![0u8; radiotap_len];
        buffer[2..4].copy_from_slice(&(radiotap_len as u16).to_le_bytes());
        buffer[4..8].copy_from_slice(&present.to_le_bytes());
        buffer[8..].copy_from_slice(fields);
        let mut frame = alloc::vec![0u8; 24];
        frame[0] = frame_type << 2;
        buffer.extend_from_slice(&frame);
        buffer
    }

    #[test]
    fn data_frame_with_rate_admitted() {
        let buffer = injection(RT_RATE, &[108], 2);
        let params = validate_injection(&buffer, true).unwrap();
        assert_eq!(params.rate_500kbps, Some(108));
        assert_eq!(params.frame_offset, 9);
        assert_eq!(params.frame_len, 24);
    }

    #[test]
    fn management_frame_admitted_control_refused() {
        assert!(validate_injection(&injection(0, &[], 0), true).is_ok());
        assert_eq!(
            validate_injection(&injection(0, &[], 1), true),
            Err(InjectError::ControlFrameRefused)
        );
        assert_eq!(
            validate_injection(&injection(0, &[], 3), true),
            Err(InjectError::ControlFrameRefused)
        );
    }

    #[test]
    fn not_monitor_and_shape_refusals() {
        let buffer = injection(0, &[], 2);
        assert_eq!(
            validate_injection(&buffer, false),
            Err(InjectError::NotMonitor)
        );
        assert_eq!(
            validate_injection(&[0u8; 4], true),
            Err(InjectError::BufferTooShort)
        );
        let mut bad = injection(0, &[], 2);
        bad[0] = 1;
        assert_eq!(
            validate_injection(&bad, true),
            Err(InjectError::BadRadiotapVersion)
        );
        let mut overrun = injection(0, &[], 2);
        overrun[2..4].copy_from_slice(&9999u16.to_le_bytes());
        assert_eq!(
            validate_injection(&overrun, true),
            Err(InjectError::RadiotapOverrun)
        );
    }

    #[test]
    fn tx_flags_and_retries_extracted() {
        // Present: TX_FLAGS + DATA_RETRIES. Fields: flags u16
        // (2-aligned at offset 8), retries u8 at offset 10.
        let flags = TX_FLAG_NO_ACK | TX_FLAG_RTS_CTS;
        let mut fields = alloc::vec![];
        fields.extend_from_slice(&flags.to_le_bytes());
        fields.push(7);
        let buffer = injection(RT_TX_FLAGS | RT_DATA_RETRIES, &fields, 2);
        let params = validate_injection(&buffer, true).unwrap();
        assert!(params.no_ack && params.rts_cts);
        assert_eq!(params.retries, Some(7));
    }

    #[test]
    fn excessive_retries_refused() {
        let mut fields = alloc::vec![];
        fields.extend_from_slice(&0u16.to_le_bytes());
        fields.push(99);
        let buffer = injection(RT_TX_FLAGS | RT_DATA_RETRIES, &fields, 2);
        assert_eq!(
            validate_injection(&buffer, true),
            Err(InjectError::RetriesTooMany)
        );
    }
}
