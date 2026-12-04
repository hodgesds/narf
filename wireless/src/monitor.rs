// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Raw monitor capture helpers. This module formats observed metadata; it
//! grants neither monitor mode nor device/receive authority.
use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Frame,
    Frequency,
    Length,
    Allocation,
}

/// Receive-only channel definition using nl80211 width values (0 = 20NOHT,
/// 1 = 20, 2 = 40, 3 = 80, 5 = 160). Drivers validate hardware, geometry
/// and current receive policy before enabling capture. Zero center2 means a
/// contiguous channel; unsupported widths are refused, never narrowed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Channel {
    pub frequency_mhz: u32,
    pub width: u32,
    pub center1_mhz: u32,
    pub center2_mhz: u32,
}

/// Original receive facts. Absent PHY fields remain absent from radiotap;
/// callers must not substitute a configured channel or a guessed signal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Metadata {
    pub frequency_mhz: u32,
    pub signal_dbm: Option<i8>,
}

/// Minimum IEEE802.11 MAC-header bounds (ieee80211_hdrlen). In particular
/// ACK/CTS are ten-octet control frames; optional DATA fields remain raw.
pub fn header_len(frame: &[u8]) -> Option<usize> {
    let fc = u16::from_le_bytes(frame.get(..2)?.try_into().ok()?);
    if fc & 3 != 0 {
        return None;
    }
    let length = match fc & 0x0c {
        0 => 24,
        4 => {
            if fc & 0xe0 == 0xc0 {
                10
            } else {
                16
            }
        }
        8 => {
            24 + usize::from(fc & 0x0300 == 0x0300) * 6
                + usize::from(fc & 0x0080 != 0) * (2 + usize::from(fc & 0x8000 != 0) * 4)
        }
        _ => return None,
    };
    (frame.len() >= length).then_some(length)
}

/// A version-0 radiotap header plus the exact original MPDU. Only FLAGS,
/// CHANNEL and an actually observed dBm signal are present. No timestamp,
/// rate, GI, FCS or decryption validity is synthesized. The native capture
/// adapter must supply an MPDU with no trailing FCS.
pub fn encode(frame: &[u8], metadata: Metadata) -> Result<Vec<u8>, Error> {
    header_len(frame).ok_or(Error::Frame)?;
    let (band, channel) = crate::association::channel::from_frequency_band(metadata.frequency_mhz)
        .ok_or(Error::Frequency)?;
    if band == crate::association::channel::Band::Ghz6 && channel != 2 && channel % 4 != 1 {
        return Err(Error::Frequency);
    }
    let frequency = u16::try_from(metadata.frequency_mhz).map_err(|_| Error::Frequency)?;
    let length = 14 + usize::from(metadata.signal_dbm.is_some());
    let total = frame
        .len()
        .checked_add(length)
        .filter(|n| *n <= u16::MAX as usize)
        .ok_or(Error::Length)?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(total)
        .map_err(|_| Error::Allocation)?;
    bytes.resize(length, 0);
    bytes[2..4].copy_from_slice(&(length as u16).to_le_bytes());
    let present = (1u32 << 1)
        | (1 << 3)
        | if metadata.signal_dbm.is_some() {
            1 << 5
        } else {
            0
        };
    bytes[4..8].copy_from_slice(&present.to_le_bytes());
    bytes[8] = if frame[1] & 0x40 != 0 { 4 } else { 0 }
        | if frame[1] & 4 != 0
            || matches!(frame[0] & 0x0c, 0 | 8) && frame.get(22).is_some_and(|sc| sc & 15 != 0)
        {
            8
        } else {
            0
        };
    // CHANNEL is naturally aligned at offset10. Six-GHz has no legacy
    // radiotap 2GHz/5GHz flag: its exact frequency carries that identity.
    bytes[10..12].copy_from_slice(&frequency.to_le_bytes());
    let flags: u16 = match band {
        crate::association::channel::Band::Ghz2 => 0x0080,
        crate::association::channel::Band::Ghz5 => 0x0100,
        crate::association::channel::Band::Ghz6 => 0,
    };
    bytes[12..14].copy_from_slice(&flags.to_le_bytes());
    if let Some(signal) = metadata.signal_dbm {
        bytes[14] = signal as u8;
    }
    bytes.extend_from_slice(frame);
    Ok(bytes)
}

/// mac80211 `enum mac80211_rx_encoding` with its `ieee80211_rx_status`
/// rate fields. Only what the receiver actually reported belongs here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    /// Legacy CCK/OFDM. `bitrate_100kbps` is the band table's
    /// `ieee80211_rate.bitrate`; `None` means the PHY reported a rate the
    /// band table cannot name (RATE is then absent, never guessed).
    /// `erp_g` is that table entry's `IEEE80211_RATE_ERP_G` flag.
    Legacy {
        bitrate_100kbps: Option<u16>,
        erp_g: bool,
    },
    /// HT MCS index 0..=31 (`RX_ENC_HT`).
    Ht { mcs: u8, greenfield: bool },
    /// VHT MCS/NSS (`RX_ENC_VHT`).
    Vht { mcs: u8, nss: u8 },
    /// HE MCS/NSS, DCM, `NL80211_RATE_INFO_HE_GI_*` and an optional
    /// `NL80211_RATE_INFO_HE_RU_ALLOC_*` (`RATE_INFO_BW_HE_RU`).
    He {
        mcs: u8,
        nss: u8,
        dcm: bool,
        gi: u8,
        ru: Option<u8>,
    },
    /// EHT MCS/NSS (`RX_ENC_EHT`); its radiotap data is driver TLVs.
    Eht { mcs: u8, nss: u8 },
}

/// `RX_FLAG_AMPDU_*` details of one A-MPDU subframe.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ampdu {
    /// Nonzero reference shared by the subframes of one A-MPDU.
    pub reference: u32,
    pub last_known: bool,
    pub is_last: bool,
    pub delim_crc_error: bool,
    pub eof_known: bool,
    pub eof: bool,
}

/// `hw->radiotap_timestamp`: the receiver's own timestamp unit/position
/// and accuracy, plus the device timestamp of this PPDU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timestamp {
    /// `status->device_timestamp` (32-bit) or a 64-bit host-adjusted value.
    pub value: u64,
    pub sixty_four_bit: bool,
    /// `IEEE80211_RADIOTAP_TIMESTAMP_UNIT_*` | `_SPOS_*`.
    pub units_pos: u8,
    pub accuracy: Option<u16>,
}

/// The `struct ieee80211_rx_status` subset mac80211's
/// `ieee80211_add_rx_radiotap_header` serializes. Driver-filled VHT/HE/
/// HE-MU/L-SIG structures and TLVs are passed exactly as the driver pushed
/// them (`RX_FLAG_RADIOTAP_*`); mac80211's own fill rules are applied here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RxStatus {
    pub frequency_mhz: u32,
    /// `status->signal`; `None` is `RX_FLAG_NO_SIGNAL_VAL`.
    pub signal_dbm: Option<i8>,
    /// `status->chains` / `chain_signal[]`, indexed by chain.
    pub chain_signal_dbm: [Option<i8>; 4],
    /// `status->antenna`, emitted only without per-chain data.
    pub antenna: u8,
    /// `RX_FLAG_MACTIME_PLCP_START` mactime (TSF at PLCP start).
    pub mactime_plcp_start: Option<u64>,
    pub timestamp: Option<Timestamp>,
    /// The MPDU carries its trailing FCS (`IEEE80211_HW_RX_INCLUDES_FCS`).
    pub fcs: bool,
    /// `RX_ENC_FLAG_SHORTPRE`.
    pub short_preamble: bool,
    pub encoding: Encoding,
    /// `status->bw` as 20/40/80/160/320 MHz.
    pub width_mhz: u16,
    pub short_gi: bool,
    pub ldpc: bool,
    /// `RX_ENC_FLAG_STBC_MASK` value.
    pub stbc: u8,
    /// `hw->radiotap_mcs_details` / `hw->radiotap_vht_details`.
    pub mcs_details: u8,
    pub vht_details: u16,
    pub ampdu: Option<Ampdu>,
    pub vht: Option<[u8; 12]>,
    pub he: Option<[u8; 12]>,
    pub he_mu: Option<[u8; 12]>,
    pub lsig: Option<[u8; 4]>,
    /// Complete radiotap TLVs (`RX_FLAG_RADIOTAP_TLV_AT_END`), each already
    /// padded to four octets.
    pub tlvs: Vec<u8>,
    /// `RX_FLAG_NO_PSDU` and its `zero_length_psdu_type`
    /// (`IEEE80211_RADIOTAP_ZERO_LEN_PSDU_*`): a PPDU without a captured
    /// MPDU, encoded with an empty frame.
    pub zero_length_psdu: Option<u8>,
    /// `RX_FLAG_FAILED_PLCP_CRC` (radiotap RX_FLAGS `BADPLCP`).
    pub failed_plcp: bool,
}

/// `IEEE80211_RADIOTAP_ZERO_LEN_PSDU_SOUNDING`.
pub const ZERO_LEN_PSDU_SOUNDING: u8 = 0;
/// `IEEE80211_RADIOTAP_ZERO_LEN_PSDU_NOT_CAPTURED`.
pub const ZERO_LEN_PSDU_NOT_CAPTURED: u8 = 1;
/// `IEEE80211_RADIOTAP_ZERO_LEN_PSDU_VENDOR`.
pub const ZERO_LEN_PSDU_VENDOR: u8 = 0xff;

impl RxStatus {
    /// mac80211's defaults: no signal, 20MHz, no optional fields.
    pub fn new(frequency_mhz: u32, encoding: Encoding) -> Self {
        Self {
            frequency_mhz,
            signal_dbm: None,
            chain_signal_dbm: [None; 4],
            antenna: 0,
            mactime_plcp_start: None,
            timestamp: None,
            fcs: false,
            short_preamble: false,
            encoding,
            width_mhz: 20,
            short_gi: false,
            ldpc: false,
            stbc: 0,
            mcs_details: MCS_HAVE_MCS | MCS_HAVE_GI | MCS_HAVE_BW,
            vht_details: VHT_KNOWN_GI | VHT_KNOWN_BANDWIDTH,
            ampdu: None,
            vht: None,
            he: None,
            he_mu: None,
            lsig: None,
            tlvs: Vec::new(),
            zero_length_psdu: None,
            failed_plcp: false,
        }
    }

    /// `ieee80211_calculate_rx_timestamp(..., mpdu_offset = 0)` for a
    /// PLCP-start mactime. A rate cfg80211 cannot compute leaves TSFT
    /// absent instead of mac80211's warned zero.
    fn tsft(&self) -> Option<u64> {
        let mut ts = self.mactime_plcp_start?;
        let mut offset = 0u64;
        let rate = match self.encoding {
            Encoding::Eht { .. } => return None,
            Encoding::He { mcs, nss, ru, .. } => {
                offset += 2;
                ts += 36;
                crate::rate::he_bitrate_100kbps(mcs, nss, 0, self.width_mhz, ru)?
            }
            Encoding::Ht { mcs, greenfield } => {
                offset += 2;
                ts += if greenfield { 24 } else { 32 };
                let ltf = ((mcs >> 3) & 3) + 1;
                ts += u64::from(if ltf == 3 { 4 } else { ltf }) * 4;
                crate::rate::ht_bitrate_100kbps(
                    mcs & 7,
                    (mcs >> 3) + 1,
                    self.width_mhz,
                    self.short_gi,
                )?
            }
            Encoding::Vht { mcs, nss } => {
                offset += 2;
                ts += 36;
                let ltf = if nss != 1 && nss % 2 != 0 {
                    nss + 1
                } else {
                    nss
                };
                ts += 4 * u64::from(ltf);
                crate::rate::vht_bitrate_100kbps(mcs, nss, self.width_mhz, self.short_gi)?
            }
            Encoding::Legacy {
                bitrate_100kbps, ..
            } => {
                let rate = u32::from(bitrate_100kbps?);
                // Only NL80211_BAND_5GHZ takes the OFDM preamble branch;
                // mac80211 treats 2.4GHz and 6GHz by preamble length.
                let five = matches!(
                    crate::association::channel::from_frequency_band(self.frequency_mhz),
                    Some((crate::association::channel::Band::Ghz5, _))
                );
                if five {
                    ts += 20;
                    offset += 2;
                } else {
                    ts += if self.short_preamble { 96 } else { 192 };
                }
                rate
            }
        };
        if rate == 0 {
            return None;
        }
        Some(ts + offset * 8 * 10 / u64::from(rate))
    }
}

pub const MCS_HAVE_BW: u8 = 0x01;
pub const MCS_HAVE_MCS: u8 = 0x02;
pub const MCS_HAVE_GI: u8 = 0x04;
pub const MCS_HAVE_FMT: u8 = 0x08;
pub const MCS_HAVE_FEC: u8 = 0x10;
pub const MCS_HAVE_STBC: u8 = 0x20;
pub const VHT_KNOWN_STBC: u16 = 0x0001;
pub const VHT_KNOWN_GI: u16 = 0x0004;
pub const VHT_KNOWN_BEAMFORMED: u16 = 0x0020;
pub const VHT_KNOWN_BANDWIDTH: u16 = 0x0040;

struct Writer {
    bytes: Vec<u8>,
}
impl Writer {
    fn align(&mut self, to: usize) {
        while self.bytes.len() % to != 0 {
            self.bytes.push(0);
        }
    }
    fn put(&mut self, data: &[u8]) {
        self.bytes.extend_from_slice(data);
    }
}

/// A complete radiotap header followed by the original MPDU, field for
/// field as mac80211's `ieee80211_add_rx_radiotap_header` writes it for a
/// `SIGNAL_DBM` receiver (net/mac80211/rx.c), including its quirks: FLAGS,
/// CHANNEL and RX_FLAGS are always present, the RATE byte is padding when
/// absent, and per-chain antenna fields close the fixed area.
pub fn encode_rx(frame: &[u8], status: &RxStatus) -> Result<Vec<u8>, Error> {
    if status.zero_length_psdu.is_some() {
        // RX_FLAG_NO_PSDU: radiotap only, no MPDU and no FCS.
        if !frame.is_empty() || status.fcs {
            return Err(Error::Frame);
        }
    } else {
        let header = header_len(frame).ok_or(Error::Frame)?;
        let need = header + if status.fcs { 4 } else { 0 };
        if frame.len() < need {
            return Err(Error::Frame);
        }
    }
    let (band, channel) = crate::association::channel::from_frequency_band(status.frequency_mhz)
        .ok_or(Error::Frequency)?;
    if band == crate::association::channel::Band::Ghz6 && channel != 2 && channel % 4 != 1 {
        return Err(Error::Frequency);
    }
    let frequency = u16::try_from(status.frequency_mhz).map_err(|_| Error::Frequency)?;
    let chains: Vec<(u8, i8)> = status
        .chain_signal_dbm
        .iter()
        .enumerate()
        .filter_map(|(chain, signal)| signal.map(|signal| (chain as u8, signal)))
        .collect();
    let mut w = Writer { bytes: Vec::new() };
    w.bytes
        .try_reserve(96 + status.tlvs.len() + frame.len())
        .map_err(|_| Error::Allocation)?;
    w.put(&[0, 0, 0, 0]);
    let mut words: Vec<u32> = Vec::new();
    let mut word = (1u32 << 1) | (1 << 3) | (1 << 14);
    if chains.is_empty() {
        word |= 1 << 11;
    }
    for _ in &chains {
        words.push(word | (1 << 31) | (1 << 29));
        word = (1 << 11) | (1 << 5);
    }
    if !status.tlvs.is_empty() {
        word |= 1 << 28;
    }
    words.push(word);
    for word in &words {
        w.put(&word.to_le_bytes());
    }
    let mut present = 0u32;
    if let Some(tsft) = status.tsft() {
        w.align(8);
        w.put(&tsft.to_le_bytes());
        present |= 1;
    }
    let mut flags = 0u8;
    if status.fcs {
        flags |= 0x10;
    }
    if status.short_preamble {
        flags |= 0x02;
    }
    w.put(&[flags]);
    let legacy_rate = match status.encoding {
        Encoding::Legacy {
            bitrate_100kbps, ..
        } => bitrate_100kbps,
        _ => None,
    };
    match legacy_rate {
        Some(rate) => {
            w.put(&[rate.div_ceil(5) as u8]);
            present |= 1 << 2;
        }
        None => w.put(&[0]),
    }
    w.put(&frequency.to_le_bytes());
    let channel_flags: u16 = match (band, status.encoding) {
        (crate::association::channel::Band::Ghz5 | crate::association::channel::Band::Ghz6, _) => {
            0x0040 | 0x0100
        }
        (
            _,
            Encoding::Legacy {
                bitrate_100kbps: Some(_),
                erp_g: true,
            },
        ) => 0x0040 | 0x0080,
        (
            _,
            Encoding::Legacy {
                bitrate_100kbps: Some(_),
                erp_g: false,
            },
        ) => 0x0020 | 0x0080,
        (
            _,
            Encoding::Legacy {
                bitrate_100kbps: None,
                ..
            },
        ) => 0x0080,
        _ => 0x0400 | 0x0080,
    };
    w.put(&channel_flags.to_le_bytes());
    if let Some(signal) = status.signal_dbm {
        w.put(&[signal as u8]);
        present |= 1 << 5;
    }
    if chains.is_empty() {
        w.put(&[status.antenna]);
    }
    // RX_FLAGS: IEEE80211_RADIOTAP_F_RX_BADPLCP for RX_FLAG_FAILED_PLCP_CRC.
    w.align(2);
    w.put(&(if status.failed_plcp { 0x0002u16 } else { 0 }).to_le_bytes());
    if let Encoding::Ht { mcs, greenfield } = status.encoding {
        present |= 1 << 19;
        let mut known = status.mcs_details;
        if greenfield {
            known |= MCS_HAVE_FMT;
        }
        if status.ldpc {
            known |= MCS_HAVE_FEC;
        }
        let mut f = 0u8;
        if status.short_gi {
            f |= 0x04;
        }
        if status.width_mhz == 40 {
            f |= 0x01;
        }
        if greenfield {
            f |= 0x08;
        }
        if status.ldpc {
            f |= 0x10;
        }
        f |= (status.stbc & 3) << 5;
        w.put(&[known, f, mcs]);
    }
    if let Some(ampdu) = status.ampdu {
        w.align(4);
        present |= 1 << 20;
        w.put(&ampdu.reference.to_le_bytes());
        let mut f = 0u16;
        if ampdu.last_known {
            f |= 0x0004;
        }
        if ampdu.is_last {
            f |= 0x0008;
        }
        if ampdu.delim_crc_error {
            f |= 0x0010;
        }
        if ampdu.eof_known {
            f |= 0x0080;
        }
        if ampdu.eof {
            f |= 0x0040;
        }
        w.put(&f.to_le_bytes());
        w.put(&[0, 0]);
    }
    if let Encoding::Vht { mcs, nss } = status.encoding {
        let mut vht = status.vht.unwrap_or([0; 12]);
        let driver_known = u16::from_le_bytes([vht[0], vht[1]]);
        let fill = status.vht_details & !driver_known;
        vht[0..2].copy_from_slice(&(driver_known | fill).to_le_bytes());
        if fill & VHT_KNOWN_GI != 0 && status.short_gi {
            vht[2] |= 0x04;
        }
        if fill & VHT_KNOWN_STBC != 0 && status.stbc != 0 {
            vht[2] |= 0x01;
        }
        // mac80211 writes the beamformed fill through the field cursor and
        // the copied driver structure overwrites it: never set here.
        if fill & VHT_KNOWN_BANDWIDTH != 0 {
            vht[3] = match status.width_mhz {
                40 => 1,
                80 => 4,
                160 => 11,
                _ => 0,
            };
        }
        if vht[4] == 0 {
            vht[4] = (mcs << 4) | nss;
            if status.ldpc {
                vht[8] |= 0x01;
            }
        }
        w.align(2);
        present |= 1 << 21;
        w.put(&vht);
    }
    if let Some(ts) = status.timestamp {
        present |= 1 << 22;
        w.align(8);
        w.put(&ts.value.to_le_bytes());
        w.put(&ts.accuracy.unwrap_or(0).to_le_bytes());
        let flags =
            if ts.sixty_four_bit { 0 } else { 1 } | if ts.accuracy.is_some() { 2 } else { 0 };
        w.put(&[ts.units_pos, flags]);
    }
    if let (
        Encoding::He {
            mcs,
            nss,
            dcm,
            gi,
            ru,
        },
        Some(mut he),
    ) = (status.encoding, status.he)
    {
        let mut data = [0u16; 6];
        for (i, value) in data.iter_mut().enumerate() {
            *value = u16::from_le_bytes([he[2 * i], he[2 * i + 1]]);
        }
        if status.stbc != 0 {
            data[5] |= u16::from(status.stbc) & 0xf;
            data[2] |= 0x8000;
        } else {
            data[5] |= u16::from(nss) & 0xf;
        }
        data[2] |= (u16::from(mcs) & 0xf) << 8;
        data[2] |= u16::from(dcm) << 12;
        data[2] |= u16::from(status.ldpc) << 13;
        data[4] |= (u16::from(gi) & 3) << 4;
        data[4] |= match ru {
            Some(ru) => u16::from(ru) + 4,
            None => match status.width_mhz {
                40 => 1,
                80 => 2,
                160 => 3,
                _ => 0,
            },
        } & 0xf;
        for (i, value) in data.iter().enumerate() {
            he[2 * i..2 * i + 2].copy_from_slice(&value.to_le_bytes());
        }
        w.align(2);
        present |= 1 << 23;
        w.put(&he);
    }
    if let (Encoding::He { .. }, Some(he_mu)) = (status.encoding, status.he_mu) {
        w.align(2);
        present |= 1 << 24;
        w.put(&he_mu);
    }
    if let Some(kind) = status.zero_length_psdu {
        present |= 1 << 26;
        w.put(&[kind]);
    }
    if let Some(lsig) = status.lsig {
        w.align(2);
        present |= 1 << 27;
        w.put(&lsig);
    }
    for (chain, signal) in &chains {
        w.put(&[*signal as u8, *chain]);
    }
    if !status.tlvs.is_empty() {
        if status.tlvs.len() % 4 != 0 {
            return Err(Error::Length);
        }
        w.align(4);
        w.put(&status.tlvs);
    }
    let length = u16::try_from(w.bytes.len()).map_err(|_| Error::Length)?;
    if w.bytes.len() + frame.len() > usize::from(u16::MAX) {
        return Err(Error::Length);
    }
    w.bytes[2..4].copy_from_slice(&length.to_le_bytes());
    let first = words[0] | present;
    w.bytes[4..8].copy_from_slice(&first.to_le_bytes());
    w.put(frame);
    Ok(w.bytes)
}

/// One radiotap TLV (`struct ieee80211_radiotap_tlv`) padded to four octets.
pub fn tlv(kind: u16, data: &[u8]) -> Result<Vec<u8>, Error> {
    let len = u16::try_from(data.len()).map_err(|_| Error::Length)?;
    let mut out = Vec::new();
    out.try_reserve(4 + data.len().next_multiple_of(4))
        .map_err(|_| Error::Allocation)?;
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(data);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    Ok(out)
}

#[path = "monitor_tx.rs"]
mod tx;
pub use tx::{hdrlen, parse_tx, TxInjection, TxRate, TxRateKind};

#[cfg(feature = "kernel-test")]
#[path = "monitor_tests.rs"]
mod tests;
