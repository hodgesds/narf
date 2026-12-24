// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! rtw88 monitor radiotap header encode (Refs #2979).
//!
//! Capture without radiotap is half a capture: tools need the
//! per-frame metadata — channel, rate, signal, antenna, FCS
//! presence, timestamp — in the radiotap header prepended to
//! each monitor frame. The capture gate decides which frames
//! may be captured; this module encodes the header for the
//! frames it admits. Radiotap is a present-bitmap format with
//! alignment rules per field; a misaligned field makes every
//! capture tool misparse the frame, so the encoder is exact
//! and total over the fields rtw88 reports.
//!
//! Field layout follows the radiotap standard: version,
//! pad, length, present bitmap (extended as needed), then
//! fields in bit order at their natural alignment.

/// Radiotap present bit: TSFT (timestamp).
pub const RT_TSFT: u32 = 1 << 0;
/// Radiotap present bit: Flags.
pub const RT_FLAGS: u32 = 1 << 1;
/// Radiotap present bit: Rate.
pub const RT_RATE: u32 = 1 << 2;
/// Radiotap present bit: Channel.
pub const RT_CHANNEL: u32 = 1 << 3;
/// Radiotap present bit: Antenna signal (dBm).
pub const RT_ANTSIGNAL: u32 = 1 << 5;
/// Radiotap present bit: Antenna index.
pub const RT_ANTENNA: u32 = 1 << 11;
/// Radiotap present bit: RX flags.
pub const RT_RX_FLAGS: u32 = 1 << 14;

/// Radiotap Flags byte bit: FCS present at frame end.
pub const RT_FLAG_FCS: u8 = 1 << 4;
/// Radiotap Flags byte bit: frame has bad FCS.
pub const RT_FLAG_BAD_FCS: u8 = 1 << 6;
/// RX flags bit: frame failed FCS check.
pub const RT_RX_BAD_FCS: u16 = 1 << 1;

/// Per-frame capture metadata from the RX descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureMetadata {
    /// MAC timestamp in microseconds, when available.
    pub tsft_us: Option<u64>,
    /// Data rate in 500 kbit/s units, when known.
    pub rate_500kbps: Option<u8>,
    /// Channel frequency in MHz.
    pub channel_mhz: Option<u16>,
    /// Channel flags (band/type), radiotap encoding.
    pub channel_flags: u16,
    /// Antenna signal in dBm.
    pub signal_dbm: Option<i8>,
    /// Antenna index.
    pub antenna: Option<u8>,
    /// FCS present at the end of the captured frame.
    pub fcs_present: bool,
    /// FCS check failed (monitor errored frame).
    pub bad_fcs: bool,
}

/// Maximum radiotap header this encoder emits.
pub const RADIOTAP_MAX_LEN: usize = 64;

/// Encode the radiotap header into `out`, returning its
/// length. `out` must hold at least [`RADIOTAP_MAX_LEN`]
/// bytes; smaller buffers return `None` rather than a
/// truncated header.
pub fn encode_radiotap(meta: &CaptureMetadata, out: &mut [u8]) -> Option<usize> {
    if out.len() < RADIOTAP_MAX_LEN {
        return None;
    }
    let mut present = 0u32;
    if meta.tsft_us.is_some() {
        present |= RT_TSFT;
    }
    // Flags always present: FCS state is always known.
    present |= RT_FLAGS;
    if meta.rate_500kbps.is_some() {
        present |= RT_RATE;
    }
    if meta.channel_mhz.is_some() {
        present |= RT_CHANNEL;
    }
    if meta.signal_dbm.is_some() {
        present |= RT_ANTSIGNAL;
    }
    if meta.antenna.is_some() {
        present |= RT_ANTENNA;
    }
    if meta.bad_fcs {
        present |= RT_RX_FLAGS;
    }

    out[0] = 0; // version
    out[1] = 0; // pad
    out[4..8].copy_from_slice(&present.to_le_bytes());
    let mut pos = 8usize;
    let align = |pos: usize, alignment: usize| {
        let rem = pos % alignment;
        if rem == 0 {
            pos
        } else {
            pos + (alignment - rem)
        }
    };
    if let Some(tsft) = meta.tsft_us {
        pos = align(pos, 8);
        out[pos..pos + 8].copy_from_slice(&tsft.to_le_bytes());
        pos += 8;
    }
    // Flags (1 byte).
    let mut flags = 0u8;
    if meta.fcs_present {
        flags |= RT_FLAG_FCS;
    }
    if meta.bad_fcs {
        flags |= RT_FLAG_BAD_FCS;
    }
    out[pos] = flags;
    pos += 1;
    if let Some(rate) = meta.rate_500kbps {
        out[pos] = rate;
        pos += 1;
    }
    if let Some(mhz) = meta.channel_mhz {
        pos = align(pos, 2);
        out[pos..pos + 2].copy_from_slice(&mhz.to_le_bytes());
        pos += 2;
        out[pos..pos + 2].copy_from_slice(&meta.channel_flags.to_le_bytes());
        pos += 2;
    }
    if let Some(signal) = meta.signal_dbm {
        out[pos] = signal as u8;
        pos += 1;
    }
    if let Some(antenna) = meta.antenna {
        out[pos] = antenna;
        pos += 1;
    }
    if meta.bad_fcs {
        pos = align(pos, 2);
        out[pos..pos + 2].copy_from_slice(&RT_RX_BAD_FCS.to_le_bytes());
        pos += 2;
    }
    out[2..4].copy_from_slice(&(pos as u16).to_le_bytes());
    Some(pos)
}

/// Channel frequency in MHz for a 2.4/5 GHz channel number;
/// `None` for channels outside the usual ranges.
pub const fn channel_to_mhz(channel: u8) -> Option<u16> {
    match channel {
        1..=13 => Some(2407 + channel as u16 * 5),
        14 => Some(2484),
        32..=177 => Some(5000 + channel as u16 * 5),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta() -> CaptureMetadata {
        CaptureMetadata {
            tsft_us: Some(0x1122_3344_5566_7788),
            rate_500kbps: Some(108),
            channel_mhz: Some(5180),
            channel_flags: 0x0140,
            signal_dbm: Some(-55),
            antenna: Some(1),
            fcs_present: true,
            bad_fcs: false,
        }
    }

    #[test]
    fn full_header_layout_and_alignment() {
        let mut out = [0u8; RADIOTAP_MAX_LEN];
        let len = encode_radiotap(&meta(), &mut out).unwrap();
        assert_eq!(out[0], 0);
        assert_eq!(u16::from_le_bytes([out[2], out[3]]) as usize, len);
        let present = u32::from_le_bytes([out[4], out[5], out[6], out[7]]);
        assert_eq!(
            present,
            RT_TSFT | RT_FLAGS | RT_RATE | RT_CHANNEL | RT_ANTSIGNAL | RT_ANTENNA
        );
        // TSFT at offset 8 (8-aligned), flags after it.
        assert_eq!(
            u64::from_le_bytes(out[8..16].try_into().unwrap()),
            0x1122_3344_5566_7788
        );
        assert_eq!(out[16], RT_FLAG_FCS);
        assert_eq!(out[17], 108);
        // Channel 2-aligned at 18.
        assert_eq!(u16::from_le_bytes([out[18], out[19]]), 5180);
        assert_eq!(out[22] as i8, -55);
        assert_eq!(out[23], 1);
        assert_eq!(len, 24);
    }

    #[test]
    fn minimal_header_is_flags_only() {
        let meta = CaptureMetadata {
            tsft_us: None,
            rate_500kbps: None,
            channel_mhz: None,
            channel_flags: 0,
            signal_dbm: None,
            antenna: None,
            fcs_present: false,
            bad_fcs: false,
        };
        let mut out = [0u8; RADIOTAP_MAX_LEN];
        let len = encode_radiotap(&meta, &mut out).unwrap();
        assert_eq!(len, 9);
        assert_eq!(out[8], 0);
    }

    #[test]
    fn bad_fcs_sets_flags_and_rx_flags() {
        let mut m = meta();
        m.bad_fcs = true;
        let mut out = [0u8; RADIOTAP_MAX_LEN];
        let len = encode_radiotap(&m, &mut out).unwrap();
        assert_eq!(out[16], RT_FLAG_FCS | RT_FLAG_BAD_FCS);
        // RX flags 2-aligned after antenna.
        assert_eq!(len, 26);
        assert_eq!(u16::from_le_bytes([out[24], out[25]]), RT_RX_BAD_FCS);
    }

    #[test]
    fn small_buffer_refused() {
        let mut out = [0u8; 16];
        assert_eq!(encode_radiotap(&meta(), &mut out), None);
    }

    #[test]
    fn channel_frequencies() {
        assert_eq!(channel_to_mhz(1), Some(2412));
        assert_eq!(channel_to_mhz(6), Some(2437));
        assert_eq!(channel_to_mhz(14), Some(2484));
        assert_eq!(channel_to_mhz(36), Some(5180));
        assert_eq!(channel_to_mhz(0), None);
        assert_eq!(channel_to_mhz(200), None);
    }
}
