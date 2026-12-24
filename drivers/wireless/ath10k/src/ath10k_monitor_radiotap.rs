// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ath10k monitor capture radiotap encode (Refs #2981).
//!
//! The monitor vdev primitive and set_iftype admission exist;
//! capture wiring remains, and capture means radiotap: ath10k
//! RX descriptors carry per-frame rate (legacy/MCS/VHT),
//! bandwidth, spatial streams, signal, and timestamp, which
//! Linux ath10k encodes into radiotap including the MCS and
//! VHT fields that simpler drivers omit. Encoding MCS/VHT
//! wrong makes capture tools report nonsense rates for exactly
//! the high-throughput frames people capture to debug.
//!
//! This module encodes the ath10k radiotap header, including
//! MCS (bit 19) and VHT (bit 21) fields with their known/
//! flags subfields, from decoded RX descriptor facts. Pure
//! and alignment-exact; the capture wiring slice prepends the
//! header to admitted frames.

/// Present bit: TSFT.
pub const RT_TSFT: u32 = 1 << 0;
/// Present bit: Flags.
pub const RT_FLAGS: u32 = 1 << 1;
/// Present bit: Rate (legacy).
pub const RT_RATE: u32 = 1 << 2;
/// Present bit: Channel.
pub const RT_CHANNEL: u32 = 1 << 3;
/// Present bit: Antenna signal.
pub const RT_ANTSIGNAL: u32 = 1 << 5;
/// Present bit: Antenna.
pub const RT_ANTENNA: u32 = 1 << 11;
/// Present bit: MCS.
pub const RT_MCS: u32 = 1 << 19;
/// Present bit: VHT.
pub const RT_VHT: u32 = 1 << 21;

/// Flags byte: FCS present.
pub const RT_FLAG_FCS: u8 = 1 << 4;
/// MCS known bits: bandwidth + MCS index + guard interval.
pub const MCS_KNOWN_BW: u8 = 1 << 0;
/// MCS known: index known.
pub const MCS_KNOWN_INDEX: u8 = 1 << 1;
/// MCS known: guard interval known.
pub const MCS_KNOWN_GI: u8 = 1 << 2;
/// MCS flags: short guard interval.
pub const MCS_FLAG_SGI: u8 = 1 << 2;
/// VHT known bits: STBC, TXOP, bandwidth, group, partial AID.
pub const VHT_KNOWN_BANDWIDTH: u16 = 1 << 2;

/// PHY rate kind from the RX descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PhyRate {
    /// Legacy OFDM/CCK rate in 500 kbit/s units.
    Legacy {
        /// Rate in 500 kbit/s units.
        rate_500kbps: u8,
    },
    /// HT MCS index.
    HtMcs {
        /// MCS index 0..=31.
        index: u8,
        /// 40 MHz channel.
        bw40: bool,
        /// Short guard interval.
        sgi: bool,
    },
    /// VHT MCS + spatial streams.
    Vht {
        /// MCS index 0..=9.
        mcs: u8,
        /// Spatial streams 1..=8.
        nss: u8,
        /// Bandwidth code (0=20, 1=40, 4=80, 11=160).
        bandwidth: u8,
        /// Short guard interval.
        sgi: bool,
    },
}

/// Per-frame capture facts from the ath10k RX descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ath10kCapture {
    /// MAC timestamp microseconds.
    pub tsft_us: Option<u64>,
    /// PHY rate.
    pub rate: PhyRate,
    /// Channel frequency MHz.
    pub channel_mhz: u16,
    /// Channel flags, radiotap encoding.
    pub channel_flags: u16,
    /// Signal dBm.
    pub signal_dbm: i8,
    /// Antenna index.
    pub antenna: u8,
    /// FCS present at frame end.
    pub fcs_present: bool,
}

/// Maximum header length this encoder emits.
pub const ATH10K_RADIOTAP_MAX: usize = 64;

fn align(pos: usize, alignment: usize) -> usize {
    let rem = pos % alignment;
    if rem == 0 {
        pos
    } else {
        pos + (alignment - rem)
    }
}

/// Encode the radiotap header into `out`; returns its length,
/// or `None` when `out` is too small.
pub fn encode_ath10k_radiotap(meta: &Ath10kCapture, out: &mut [u8]) -> Option<usize> {
    if out.len() < ATH10K_RADIOTAP_MAX {
        return None;
    }
    let mut present = RT_FLAGS | RT_CHANNEL | RT_ANTSIGNAL | RT_ANTENNA;
    if meta.tsft_us.is_some() {
        present |= RT_TSFT;
    }
    match meta.rate {
        PhyRate::Legacy { .. } => present |= RT_RATE,
        PhyRate::HtMcs { .. } => present |= RT_MCS,
        PhyRate::Vht { .. } => present |= RT_VHT,
    }
    out[0] = 0;
    out[1] = 0;
    out[4..8].copy_from_slice(&present.to_le_bytes());
    let mut pos = 8usize;
    if let Some(tsft) = meta.tsft_us {
        pos = align(pos, 8);
        out[pos..pos + 8].copy_from_slice(&tsft.to_le_bytes());
        pos += 8;
    }
    out[pos] = if meta.fcs_present { RT_FLAG_FCS } else { 0 };
    pos += 1;
    if let PhyRate::Legacy { rate_500kbps } = meta.rate {
        out[pos] = rate_500kbps;
        pos += 1;
    }
    pos = align(pos, 2);
    out[pos..pos + 2].copy_from_slice(&meta.channel_mhz.to_le_bytes());
    pos += 2;
    out[pos..pos + 2].copy_from_slice(&meta.channel_flags.to_le_bytes());
    pos += 2;
    out[pos] = meta.signal_dbm as u8;
    pos += 1;
    out[pos] = meta.antenna;
    pos += 1;
    match meta.rate {
        PhyRate::HtMcs { index, bw40, sgi } => {
            // MCS field: known, flags, index (1-byte aligned).
            out[pos] = MCS_KNOWN_BW | MCS_KNOWN_INDEX | MCS_KNOWN_GI;
            let mut flags = if bw40 { 1 } else { 0 };
            if sgi {
                flags |= MCS_FLAG_SGI;
            }
            out[pos + 1] = flags;
            out[pos + 2] = index;
            pos += 3;
        }
        PhyRate::Vht {
            mcs,
            nss,
            bandwidth,
            sgi,
        } => {
            // VHT field: known u16, flags u8, bandwidth u8,
            // mcs_nss[4], coding u8, group u8, partial_aid u16.
            pos = align(pos, 2);
            out[pos..pos + 2].copy_from_slice(&VHT_KNOWN_BANDWIDTH.to_le_bytes());
            out[pos + 2] = if sgi { 1 << 2 } else { 0 };
            out[pos + 3] = bandwidth;
            // User 0 MCS/NSS byte: mcs in high nibble, nss low.
            out[pos + 4] = (mcs << 4) | (nss & 0x0f);
            out[pos + 5] = 0;
            out[pos + 6] = 0;
            out[pos + 7] = 0;
            out[pos + 8] = 0; // coding
            out[pos + 9] = 0; // group id
            out[pos + 10] = 0; // partial aid lo
            out[pos + 11] = 0; // partial aid hi
            pos += 12;
        }
        PhyRate::Legacy { .. } => {}
    }
    out[2..4].copy_from_slice(&(pos as u16).to_le_bytes());
    Some(pos)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn capture(rate: PhyRate) -> Ath10kCapture {
        Ath10kCapture {
            tsft_us: Some(123_456),
            rate,
            channel_mhz: 5180,
            channel_flags: 0x0140,
            signal_dbm: -60,
            antenna: 0,
            fcs_present: true,
        }
    }

    fn present(out: &[u8]) -> u32 {
        u32::from_le_bytes([out[4], out[5], out[6], out[7]])
    }

    #[test]
    fn legacy_rate_header() {
        let mut out = [0u8; ATH10K_RADIOTAP_MAX];
        let len = encode_ath10k_radiotap(&capture(PhyRate::Legacy { rate_500kbps: 108 }), &mut out)
            .unwrap();
        assert!(present(&out) & RT_RATE != 0);
        assert!(present(&out) & RT_MCS == 0);
        assert_eq!(u16::from_le_bytes([out[2], out[3]]) as usize, len);
    }

    #[test]
    fn ht_mcs_field_encoded() {
        let mut out = [0u8; ATH10K_RADIOTAP_MAX];
        let len = encode_ath10k_radiotap(
            &capture(PhyRate::HtMcs {
                index: 15,
                bw40: true,
                sgi: true,
            }),
            &mut out,
        )
        .unwrap();
        assert!(present(&out) & RT_MCS != 0);
        // MCS field is the last 3 bytes.
        assert_eq!(out[len - 3], MCS_KNOWN_BW | MCS_KNOWN_INDEX | MCS_KNOWN_GI);
        assert_eq!(out[len - 2], 1 | MCS_FLAG_SGI);
        assert_eq!(out[len - 1], 15);
    }

    #[test]
    fn vht_field_encoded_and_aligned() {
        let mut out = [0u8; ATH10K_RADIOTAP_MAX];
        let len = encode_ath10k_radiotap(
            &capture(PhyRate::Vht {
                mcs: 9,
                nss: 2,
                bandwidth: 4,
                sgi: false,
            }),
            &mut out,
        )
        .unwrap();
        assert!(present(&out) & RT_VHT != 0);
        // VHT field 12 bytes, 2-aligned start.
        let start = len - 12;
        assert_eq!(start % 2, 0);
        assert_eq!(
            u16::from_le_bytes([out[start], out[start + 1]]),
            VHT_KNOWN_BANDWIDTH
        );
        assert_eq!(out[start + 3], 4);
        assert_eq!(out[start + 4], (9 << 4) | 2);
    }

    #[test]
    fn no_tsft_and_small_buffer() {
        let mut meta = capture(PhyRate::Legacy { rate_500kbps: 12 });
        meta.tsft_us = None;
        let mut out = [0u8; ATH10K_RADIOTAP_MAX];
        encode_ath10k_radiotap(&meta, &mut out).unwrap();
        assert!(present(&out) & RT_TSFT == 0);
        let mut small = [0u8; 8];
        assert_eq!(encode_ath10k_radiotap(&meta, &mut small), None);
    }
}
