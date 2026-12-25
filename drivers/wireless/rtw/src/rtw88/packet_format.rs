// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// Copyright(c) 2018-2019 Realtek Corporation
// Linux driver family: drivers/net/wireless/realtek/rtw88/. See LICENSES.md.
//! RTL8822CE PCI legacy packet formats, from Linux rtw88/{pci,tx,rx,fw}.
//! Parsing supplies no DMA, channel, peer, key or controlled-port authority.
#[cfg(feature = "module")]
#[allow(unused_imports)]
use crate::rtw88::platform::narf_wireless;
use alloc::vec::Vec;
use core::ops::Range;

pub(super) const TX_DESC: usize = 48;
pub(super) const TX_BD: usize = 16;
pub(super) const RX_DESC: usize = 24;
pub(super) const RX_BD: usize = 8;
pub(super) const MAX_MPDU: usize = 2304;
/// TX allocation bound for one QoS A-MSDU MPDU without FCS: the smallest
/// VHT maximum MPDU length (`IEEE80211_MAX_MPDU_LEN_VHT_3895`) less the
/// hardware FCS. It also covers the default HT 3839-byte A-MSDU body plus
/// the 26-byte QoS header and CCMP header/MIC (3881). Peers advertising a
/// larger A-MSDU/MPDU length are narrowed to it; only a 5GHz HT/VHT QoS
/// MPDU with the A-MSDU-present bit may exceed `MAX_MPDU`.
pub(super) const MAX_TX_MPDU: usize = 3895 - 4;
pub(super) const MAX_HT_RX: usize = 26 + 16 + narf_wireless::amsdu::MAX_BYTES;
/// VHT RX MPDU bound including FCS. Linux `rtw_rx_query_rx_desc`
/// (rtw88/rx.c) admits up to `IEEE80211_MAX_MPDU_LEN_VHT_11454`
/// regardless of the smaller advertised maximum MPDU length.
/// `RX_BYTES` holds that MPDU only without driver info: a PHY status
/// and shift bytes ahead of it count against the same buffer.
/// Audit #2947 rtw88 D5.
pub(super) const MAX_VHT_RX: usize = 11454;
pub(super) const RX_BYTES: usize = 11454 + RX_DESC;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Aggregation {
    pub density: u8,
    pub count: u8,
    pub bytes: u16,
    pub airtime: u16,
}
impl Aggregation {
    pub(super) fn valid(self) -> bool {
        self.density <= 7
            && (1..=4).contains(&self.count)
            && (1560..=8191).contains(&self.bytes)
            && (2500..=4000).contains(&self.airtime)
    }
    /// Conservative complete HT20/1SS BCC PPDU bound. Include delimiter,
    /// hardware FCS, pad-to4, mixed preamble and density allowance. LGI bounds
    /// either negotiated GI; no firmware aggregate length or ACK is inferred.
    pub(super) fn admits(self, profile: DataProfile, frames: &[Vec<u8>]) -> bool {
        self.admits_lengths(profile, frames.iter().map(Vec::len))
    }
    pub(super) fn admits_lengths(
        self,
        profile: DataProfile,
        frames: impl ExactSizeIterator<Item = usize>,
    ) -> bool {
        const NDBPS: [usize; 16] = [
            26, 52, 78, 104, 156, 208, 234, 260, 52, 104, 156, 208, 312, 416, 468, 520,
        ];
        if !self.valid()
            || !profile.valid()
            || profile.mcs == 0
            || frames.len() == 0
            || frames.len() > usize::from(self.count)
        {
            return false;
        }
        let count = frames.len();
        let bytes = frames.into_iter().try_fold(0usize, |sum, length| {
            let aligned = length.checked_add(7)? & !3;
            sum.checked_add(4)?.checked_add(aligned)
        });
        let Some(bytes) = bytes else {
            return false;
        };
        if bytes > usize::from(self.bytes) {
            return false;
        }
        // A VHT descriptor rate is bounded by the HT20 MCS of the same stream
        // count (MCS8/9 by MCS7), which never undercounts its airtime.
        let rate = match profile.rate() {
            r @ 0x2c..=0x35 => 12 + (r - 0x2c).min(7),
            r @ 0x36.. => 20 + (r - 0x36).min(7),
            r => r,
        };
        let symbols = (16 + bytes * 8 + 6).div_ceil(NDBPS[usize::from(rate - 12)]);
        bytes <= usize::from(self.bytes)
            && (if rate >= 20 || profile.stbc { 40 } else { 36 }) + symbols * 4 + count * 16
                <= usize::from(self.airtime)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Error {
    Frame,
    Address,
    Metadata,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Queue {
    Management,
    /// Best effort (`RTW_TX_QUEUE_BE`, TIDs 0 and 3).
    Data,
    /// Background (`RTW_TX_QUEUE_BK`, TIDs 1 and 2).
    Background,
    /// Video (`RTW_TX_QUEUE_VI`, TIDs 4 and 5).
    Video,
    /// Voice (`RTW_TX_QUEUE_VO`, TIDs 6 and 7).
    Voice,
}
impl Queue {
    /// Source `pci.h` `RTK_PCI_TXBD_IDX_*`.
    pub(super) fn index(self) -> u16 {
        match self {
            Self::Management => 0x3b0,
            Self::Data => 0x3a8,
            Self::Background => 0x3ac,
            Self::Video => 0x3a4,
            Self::Voice => 0x3a0,
        }
    }
    /// Retained ring depths set up by `pci_firmware.rs` (source `pci.c::max_num_of_tx_queue`).
    pub(super) fn depth(self) -> usize {
        match self {
            Self::Data => 256,
            _ => 128,
        }
    }
    pub(super) fn data(self) -> bool {
        self != Self::Management
    }
    /// `mac80211 ieee802_1d_to_ac` then `tx.c::rtw_tx_ac_to_hwq`.
    pub(super) fn of_tid(tid: u8) -> Self {
        match tid & 7 {
            1 | 2 => Self::Background,
            0 | 3 => Self::Data,
            4 | 5 => Self::Video,
            _ => Self::Voice,
        }
    }
    /// Separately qualified extra-AC bit in `DataProfile::acs`.
    pub(super) fn ac_bit(self) -> u8 {
        match self {
            Self::Background => ACS_BK,
            Self::Video => ACS_VI,
            Self::Voice => ACS_VO,
            _ => 0,
        }
    }
}
pub(super) const ACS_BK: u8 = 1 << 0;
pub(super) const ACS_VI: u8 = 1 << 1;
pub(super) const ACS_VO: u8 = 1 << 2;
fn word(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}
fn put(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}
fn unicast(address: &[u8]) -> bool {
    address.len() == 6 && address != [0; 6] && address[0] & 1 == 0
}
pub(super) fn classify(frame: &[u8], own: [u8; 6]) -> Result<Queue, Error> {
    classify_profile(frame, own, DataProfile::LEGACY)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DataProfile {
    pub rates: u16,
    pub qos: bool,
    pub mcs: u16,
    /// Locally advertised receive MCS mask, independent of peer TX selection.
    pub rx_mcs: u16,
    pub sgi: bool,
    /// Source `tx.c::rtw_tx_pkt_info_update`: `si->ldpc_en` (W5 bit7).
    pub ldpc: bool,
    /// Source `si->stbc_en` unless `hal.txrx_1ss` (W5 bits9:8 = 1).
    pub stbc: bool,
    /// Separately qualified (N2xQ) QoS routing: nonzero admits every TID,
    /// with BK/VI/VO TIDs limited to these `ACS_*` rings.
    pub acs: u8,
    /// Separately qualified (N2xF) firmware RA fallback: DATA clears
    /// W3 USE_RATE/DISDATAFB.
    pub fallback: bool,
    /// Separately qualified (N2xB) 40MHz HT DATA: `si->bw_mode` 40, TX
    /// descriptor W5_DATA_BW 1, RA BW_MODE 1 and BGN_40M rate ids; `sgi`
    /// then means SGI40.
    pub bw40: bool,
    /// 5GHz operation (`hal.current_band_type == RTW_BAND_5G`): no CCK
    /// rate is admitted, management uses OFDM6 with `RTW_RATEID_G`
    /// (`tx.c::rtw_tx_pkt_info_update_rate`) and response rates come from
    /// `RRSR_INIT_5G` (0x150) instead of `RRSR_INIT_2G` (0x15f).
    pub band5: bool,
    /// Separately qualified (N2xV) VHT DATA at 80MHz: `si->vht_enable`,
    /// `si->bw_mode` 80, RA_INFO VHT_EN / BW_MODE 2, rate id
    /// `RTW_RATEID_ARFR1_AC_1SS` (10) / `ARFR0_AC_2SS` (9), descriptor
    /// W5_DATA_BW 2 and the highest VHT TX rate; `sgi` then means SGI80.
    pub vht: Option<VhtRates>,
}
/// VHT rate sets in the `ra_mask >> 12` layout of `main.c::get_vht_ra_mask`:
/// 1SS MCS0..9 in bits 0..9, 2SS MCS0..9 in bits 10..19.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct VhtRates {
    /// Negotiated TX/RA set (local N2xV selection within the peer's RX map).
    pub tx: u32,
    /// Locally advertised RX set (`rtw_init_vht_cap` RX MCS map).
    pub rx: u32,
}
impl VhtRates {
    /// One stream group is MCS0..7, 0..8 or 0..9
    /// (`IEEE80211_VHT_MCS_SUPPORT_0_{7,8,9}`) or absent (2SS only).
    fn group_ok(g: u32, required: bool) -> bool {
        matches!(g, 0xff | 0x1ff | 0x3ff) || !required && g == 0
    }
    pub(super) fn valid(self) -> bool {
        let ok = |m: u32| {
            m & !0xfffff == 0 && Self::group_ok(m & 0x3ff, true) && Self::group_ok(m >> 10, false)
        };
        ok(self.tx) && ok(self.rx) && self.tx & !self.rx == 0
    }
    /// `get_vht_ra_mask` over a VHT MCS map's first two streams.
    pub(super) fn from_map(map: u16) -> u32 {
        (0..2).fold(0, |mask, s| {
            let group: u32 = match map >> (2 * s) & 3 {
                0 => 0xff,
                1 => 0x1ff,
                2 => 0x3ff,
                _ => 0,
            };
            mask | group << (10 * s)
        })
    }
}
impl DataProfile {
    pub(super) const LEGACY: Self = Self {
        rates: 1,
        qos: false,
        mcs: 0,
        rx_mcs: 0,
        sgi: false,
        ldpc: false,
        stbc: false,
        acs: 0,
        fallback: false,
        bw40: false,
        band5: false,
        vht: None,
    };
    /// The 5GHz base profile: OFDM6 only (`get_rate_id` WIRELESS_OFDM =
    /// `RTW_RATEID_G`).
    pub(super) const LEGACY5: Self = Self {
        rates: 1 << 4,
        band5: true,
        ..Self::LEGACY
    };
    /// Management/control rate id and descriptor rate:
    /// `rtw_tx_pkt_info_update_rate` (2.4GHz `RTW_RATEID_B_20M` at
    /// DESC_RATE1M, 5GHz `RTW_RATEID_G` at DESC_RATE6M), with the lowest
    /// rate forced like `RTW_FLAG_FORCE_LOWEST_RATE`.
    pub(super) const fn management(self) -> (u8, u8) {
        if self.band5 {
            (7, 4)
        } else {
            (8, 0)
        }
    }
    /// `RRSR_INIT_5G` / `RRSR_INIT_2G` (`main.c::rtw_update_sta_info`).
    pub(super) const fn rrsr_init(self) -> u32 {
        if self.band5 {
            0x150
        } else {
            0x15f
        }
    }
    pub(super) fn valid(self) -> bool {
        self.rates != 0
            && self.rates & !0xfff == 0
            && (self.mcs == 0 && !self.sgi || self.mcs != 0 && self.qos)
            && (self.mcs == 0 && self.rx_mcs == 0
                || self.mcs != 0
                    && matches!(self.rx_mcs, 0xff | 0xffff)
                    && self.mcs & !self.rx_mcs == 0)
            && (self.mcs != 0 || !self.ldpc && !self.stbc)
            && (!self.stbc || self.mcs & 0xff00 == 0)
            && self.acs & !(ACS_BK | ACS_VI | ACS_VO) == 0
            && (self.acs == 0 || self.qos)
            && (!self.bw40 || self.mcs != 0)
            && (!self.band5 || self.rates & 15 == 0)
            && self
                .vht
                .is_none_or(|v| v.valid() && self.band5 && !self.bw40 && self.mcs != 0)
    }
    /// `rtw_init_vht_cap` RX set for the HT RX mask's streams (MCS0..9).
    pub(super) fn vht_rx_for(rx_mcs: u16) -> u32 {
        if rx_mcs == 0xffff {
            0xfffff
        } else {
            0x3ff
        }
    }
    /// `si->bw_mode`: 0 (20MHz), 1 (N2xB 40MHz) or 2 (N2xV 80MHz).
    pub(super) fn bw_mode(self) -> u8 {
        if self.vht.is_some() {
            2
        } else {
            u8::from(self.bw40)
        }
    }
    /// RA_INFO mask (`rtw_update_sta_info`): legacy rates plus HT MCS, or on
    /// a VHT association `RA_MASK_VHT_RATES | RA_MASK_OFDM_IN_VHT` (HT
    /// rates dropped).
    pub(super) fn ra_mask(self) -> u32 {
        match self.vht {
            Some(v) => u32::from(self.rates) | v.tx << 12,
            None => u32::from(self.rates) | u32::from(self.mcs) << 12,
        }
    }
    /// The QoS ring for `tid`, if this profile admits it.
    pub(super) fn tid_queue(self, tid: u8) -> Option<Queue> {
        if tid > 7 || !self.qos || tid != 0 && self.acs == 0 {
            return None;
        }
        let q = Queue::of_tid(tid);
        (q == Queue::Data || self.acs & q.ac_bit() != 0).then_some(q)
    }
    /// The same profile without separately qualified TX coding.
    pub(super) fn uncoded(self) -> Self {
        Self {
            ldpc: false,
            stbc: false,
            ..self
        }
    }
    /// `main.c::get_rate_id`: BGN at BW40 uses BGN_40M_1SS (1) / 2SS (0);
    /// GN (no CCK) does not depend on the bandwidth.
    pub(super) fn rate_id(self) -> u8 {
        // WIRELESS_OFDM | WIRELESS_VHT: ARFR1_AC_1SS (10) / ARFR0_AC_2SS (9).
        if let Some(v) = self.vht {
            return if v.tx >> 10 != 0 { 9 } else { 10 };
        }
        if self.mcs != 0 {
            return match (self.rates & 15 == 0, self.mcs & 0xff00 != 0) {
                (false, false) if self.bw40 => 1,
                (false, true) if self.bw40 => 0,
                (false, false) => 3,
                (false, true) => 2,
                (true, false) => 5,
                (true, true) => 4,
            };
        }
        if self.rates & 0xff0 == 0 {
            8
        } else if self.rates & 15 == 0 {
            7
        } else {
            6
        }
    }
    pub(super) fn rate(self) -> u8 {
        // tx.c::get_highest_vht_tx_rate: DESC_RATEVHT1SS_MCS0 (0x2c) + the
        // highest negotiated stream/MCS.
        if let Some(v) = self.vht {
            return 0x2c + (31 - v.tx.leading_zeros()) as u8;
        }
        if self.mcs != 0 {
            return 12 + (15 - self.mcs.leading_zeros() as u8);
        }
        const KBPS: [u32; 12] = [
            1000, 2000, 5500, 11000, 6000, 9000, 12000, 18000, 24000, 36000, 48000, 54000,
        ];
        KBPS.iter()
            .enumerate()
            .filter(|(i, _)| self.rates & (1 << i) != 0)
            .max_by_key(|(_, r)| **r)
            .map_or(0, |(i, _)| i as u8)
    }
    pub(super) fn response_mask(self) -> u32 {
        // A VHT rate solicits responses like the HT MCS of the same
        // modulation and stream count (VHT MCS0..7 = HT MCS0..7 per stream).
        let rate = match self.rate() {
            r @ 0x2c..=0x35 => 12 + (r - 0x2c).min(7),
            r @ 0x36.. => 20 + (r - 0x36).min(7),
            r => r,
        };
        if rate >= 20 {
            // A second spatial stream doubles N_DBPS, not the modulation
            // order. MCS8 is13Mbps: it cannot solicit a24Mbps basic ACK.
            const DBPS: [u32; 8] = [52, 104, 156, 208, 312, 416, 468, 520];
            const KBPS: [u32; 12] = [
                1000, 2000, 5500, 11000, 6000, 9000, 12000, 18000, 24000, 36000, 48000, 54000,
            ];
            let kbps = DBPS[usize::from(rate - 20)] * 250;
            return KBPS.iter().enumerate().fold(0, |mask, (i, basic)| {
                mask | if (self.rrsr_init() & (1 << i)) != 0 && *basic <= kbps {
                    1 << i
                } else {
                    0
                }
            });
        }
        let mut order = if rate >= 12 {
            rate - 12
        } else if rate >= 4 {
            rate - 4
        } else {
            rate
        };
        if rate >= 12 || order == 0 {
            order += 1;
        }
        ((1u32 << (u32::from(order) + 4)) - 1) & self.rrsr_init()
    }
}
fn classify_profile(frame: &[u8], own: [u8; 6], profile: DataProfile) -> Result<Queue, Error> {
    if !profile.valid() {
        return Err(Error::Metadata);
    }
    if profile.mcs != 0 && native_bar(frame) && originator_control(frame) && frame[10..16] == own {
        return Ok(Queue::Management);
    }
    // `mac80211.c::rtw_ops_can_aggregate_in_amsdu`: TX A-MSDU only outside
    // 2.4GHz, on an HT/VHT QoS profile.
    let amsdu = profile.band5
        && profile.qos
        && profile.mcs != 0
        && frame.len() >= 26
        && frame[0] == 0x88
        && frame[24] & 0x80 != 0;
    if !(24..=if amsdu { MAX_TX_MPDU } else { MAX_MPDU }).contains(&frame.len())
        || !unicast(&own)
        || frame[10..16] != own
        || frame[0] & 3 != 0
        || frame[1] & (4 | 16 | 32 | 128) != 0
        || frame[22] & 15 != 0
    {
        return Err(Error::Frame);
    }
    match frame[0] {
        // Management stays legacy. The separate qualified branch below may
        // admit only BE/TID0 QoS, without aggregation or fragmentation.
        0x00 | 0xb0 | 0xa0 | 0xc0 if frame[1] & (3 | 64) == 0 => Ok(Queue::Management),
        // mac80211 software-scan Probe Request: broadcast DA (W0 BMC) and
        // wildcard BSSID only; the caller requests no CCX report.
        0x40 if frame[1] == 0 && frame[4..10] == [255; 6] && frame[16..22] == [255; 6] => {
            Ok(Queue::Management)
        }
        0xd0 if profile.mcs != 0
            && frame.len() == 33
            && frame[1] == 0
            && frame[24..26] == [3, 1]
            && matches!(frame[27..29], [37 | 38, 0]) =>
        {
            Ok(Queue::Management)
        }
        0xd0 if profile.mcs != 0 && smps_action(frame) => Ok(Queue::Management),
        0xd0 if profile.mcs != 0 && recipient_control(frame) => Ok(Queue::Management),
        0xd0 if profile.mcs != 0 && originator_control(frame) => Ok(Queue::Management),
        0x08 if frame[1] & 3 == 1 && unicast(&frame[4..10]) => Ok(Queue::Data),
        // The Null frame of a connection poll. `ieee80211_nullfunc_get` gives
        // it priority 7, so it takes the VO ring where that is open.
        0x48 | 0xc8
            if narf_wireless::conn_monitor::null_frame_qos(frame)
                .is_some_and(|qos| !qos || profile.qos) =>
        {
            Ok(profile.tid_queue(7).unwrap_or(Queue::Data))
        }
        // QoS Control: TID (normal ack, no EOSP), byte1 zero; the A-MSDU
        // present bit only under the 5GHz `amsdu` admission above.
        0x88 if profile.qos
            && frame.len() >= 26
            && frame[24] & 0x70 == 0
            && (frame[24] & 0x80 == 0 || amsdu)
            && frame[25] == 0
            && frame[1] & 3 == 1
            && unicast(&frame[4..10]) =>
        {
            profile.tid_queue(frame[24] & 15).ok_or(Error::Frame)
        }
        _ => Err(Error::Frame),
    }
}
/// `mac80211 ht.c::ieee80211_send_smps_action` from a station: HT category
/// (7), `WLAN_HT_ACTION_SMPS` (1), SM Power Control disabled (0) or static
/// (1); `rtw88` sets no `NL80211_FEATURE_DYNAMIC_SMPS`, so never dynamic.
pub(super) fn smps_action(b: &[u8]) -> bool {
    b.len() == 27
        && b[..2] == [0xd0, 0]
        && unicast(&b[4..10])
        && b[4..10] == b[16..22]
        && b[22] & 15 == 0
        && b[24..26] == [7, 1]
        && b[26] <= 1
}
pub(super) fn originator_control(b: &[u8]) -> bool {
    originator_control_tid(b).is_some()
}
/// Literal source control shape only. The native Core separately requires
/// this exact TID in its actual current T1/T2 owner's admission mask.
pub(super) fn originator_control_tid(b: &[u8]) -> Option<u8> {
    if native_bar(b) {
        let tid = b[17] >> 4;
        return (tid < 6).then_some(tid);
    }
    if b.len() < 30 || b[..2] != [0xd0, 0] || b[24] != 3 {
        return None;
    }
    match (b.len(), b[25]) {
        (33, 0) => {
            let p = u16::from_le_bytes([b[27], b[28]]);
            let tid = ((p >> 2) & 15) as u8;
            // Policy immediate; the A-MSDU-supported bit is the 5GHz
            // producer's request (`agg-tx.c::ieee80211_send_addba_request`).
            (p & 2 == 2 && tid < 6 && (1..=64).contains(&(p >> 6)) && b[31] & 15 == 0)
                .then_some(tid)
        }
        (30, 2) => {
            let p = u16::from_le_bytes([b[26], b[27]]);
            let tid = (p >> 12) as u8;
            (p & 0x0fff == 0x0800 && tid < 6 && b[28..30] == [39, 0]).then_some(tid)
        }
        _ => None,
    }
}
/// Newly emitting recipient control is separately qualified by the retained
/// native Port, beyond the H data profile that only permits status37 decline.
pub(super) fn recipient_control(b: &[u8]) -> bool {
    if b.len() < 30 || b[..2] != [0xd0, 0] || b[24] != 3 {
        return false;
    }
    match (b.len(), b[25]) {
        (33, 1) => {
            let p = u16::from_le_bytes([b[29], b[30]]);
            b[27..29] == [0, 0] && p & 3 == 3 && (p >> 2) & 15 < 8 && (1..=64).contains(&(p >> 6))
        }
        (30, 2) => {
            let p = u16::from_le_bytes([b[26], b[27]]);
            p & 0xfff == 0 && p >> 12 < 8 && matches!(b[28..30], [38 | 39, 0])
        }
        _ => false,
    }
}
pub(super) fn native_bar(b: &[u8]) -> bool {
    b.len() == 20
        && b[..2] == [0x84, 0]
        && unicast(&b[4..10])
        && unicast(&b[10..16])
        && u16::from_le_bytes([b[16], b[17]]) & 0xfff == 4
        && b[17] >> 4 < 8
        && b[18] & 15 == 0
}
/// Source PCI descriptors have no host checksum callback. Both PCI BD
/// segments refer to this one retained contiguous descriptor/body allocation.
pub(super) fn transmit(
    frame: &[u8],
    own: [u8; 6],
    mac_id: u8,
    report: Option<u8>,
) -> Result<([u8; TX_DESC], Queue), Error> {
    transmit_profile(frame, own, mac_id, report, DataProfile::LEGACY)
}
pub(super) fn transmit_profile(
    frame: &[u8],
    own: [u8; 6],
    mac_id: u8,
    report: Option<u8>,
    profile: DataProfile,
) -> Result<([u8; TX_DESC], Queue), Error> {
    let queue = classify_profile(frame, own, profile)?;
    if mac_id > 127 || report.is_some_and(|sequence| sequence & 3 != 0) {
        return Err(Error::Metadata);
    }
    let mut bytes = [0; TX_DESC];
    put(
        &mut bytes,
        0,
        frame.len() as u32
            | (TX_DESC as u32) << 16
            | u32::from(frame[4] & 1 != 0) << 24
            | 1 << 26
            | 1 << 31,
    );
    // Source tx.c: QSEL_MGMT 18; QoS DATA uses `skb->priority` (the TID).
    let qsel = match queue {
        Queue::Management => 18,
        _ if frame[0] == 0x88 => u32::from(frame[24] & 7),
        Queue::Voice if matches!(frame[0], 0x48 | 0xc8) => 7,
        _ => 0,
    };
    let ordinary = queue.data() && (report.is_none() || frame[0] == 0x88);
    if frame[0] == 0x88 && !ordinary {
        return Err(Error::Frame);
    }
    // A Null frame is sent for its ACK, at the lowest rate
    // (`IEEE80211_TX_CTL_USE_MINRATE`).
    if matches!(frame[0], 0x48 | 0xc8) && report.is_none() {
        return Err(Error::Frame);
    }
    let (management_id, management_rate) = profile.management();
    let rate_id = if ordinary {
        profile.rate_id()
    } else {
        management_id
    };
    // Source fixed-rate/no-fallback; management/EAPOL stay at the band's
    // lowest rate (CCK1 / OFDM6). QoS comes
    // from the actual26-byte frame, with TID0 selecting the same BE queue.
    put(
        &mut bytes,
        4,
        u32::from(mac_id) | qsel << 8 | u32::from(rate_id) << 16,
    );
    put(&mut bytes, 8, u32::from(report.is_some()) << 19);
    // Source rtw_tx_pkt_info_update: firmware RA chooses and falls back for
    // station DATA; everything else keeps USE_RATE|DISDATAFB.
    if !(ordinary && profile.fallback) {
        put(&mut bytes, 12, 1 << 8 | 1 << 10);
    }
    put(
        &mut bytes,
        16,
        if ordinary {
            u32::from(profile.rate())
        } else {
            u32::from(management_rate)
        },
    );
    put(&mut bytes, 24, u32::from(report.unwrap_or(0)));
    if ordinary && profile.mcs != 0 {
        // Source W5_DATA_SHORT bit4, W5_DATA_BW bits6:5, W5_DATA_LDPC bit7,
        // W5_DATA_STBC bits9:8.
        put(
            &mut bytes,
            20,
            u32::from(profile.sgi) << 4
                | u32::from(profile.bw_mode()) << 5
                | u32::from(profile.ldpc) << 7
                | u32::from(profile.stbc) << 8,
        );
    }
    let sequence = if frame.len() == 20 {
        0
    } else {
        u16::from_le_bytes([frame[22], frame[23]]) >> 4
    };
    put(&mut bytes, 36, u32::from(sequence) << 12);
    Ok((bytes, queue))
}
pub(super) fn buffer_descriptor(address: u64, length: usize) -> Result<[u8; TX_BD], Error> {
    let extent = TX_DESC.checked_add(length).ok_or(Error::Address)?;
    if (!(24..=MAX_TX_MPDU).contains(&length) && length != 20)
        || address == 0
        || address & 3 != 0
        || address
            .checked_add(extent as u64 - 1)
            .is_none_or(|last| last > u64::from(u32::MAX))
    {
        return Err(Error::Address);
    }
    let mut bytes = [0; TX_BD];
    put(
        &mut bytes,
        0,
        TX_DESC as u32 | (extent.div_ceil(128) as u32) << 16,
    );
    put(&mut bytes, 4, address as u32);
    put(&mut bytes, 8, length as u32);
    put(&mut bytes, 12, address as u32 + TX_DESC as u32);
    Ok(bytes)
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Receive {
    /// Includes FCS for native Wi-Fi, exactly the control body for C2H.
    pub(super) payload: Range<usize>,
    pub(super) c2h: bool,
    pub(super) rate: u8,
}
pub(super) fn receive(descriptor: &[u8; RX_DESC]) -> Result<Receive, Error> {
    receive_profile(descriptor, false)
}
/// Call only after successful descriptor admission. Linux rx.c places the
/// single status record before driver-info bytes, after native shift bytes.
pub(super) fn phy_status(descriptor: &[u8; RX_DESC]) -> Option<Range<usize>> {
    if word(descriptor, 0) & (1 << 26) == 0 || word(descriptor, 8) & (1 << 28) != 0 {
        return None;
    }
    let start = RX_DESC + ((word(descriptor, 0) >> 24) & 3) as usize;
    Some(start..start + 32)
}
pub(super) fn receive_profile(descriptor: &[u8; RX_DESC], ht: bool) -> Result<Receive, Error> {
    receive_mcs(descriptor, if ht { 0xff } else { 0 })
}
pub(super) fn receive_mcs(descriptor: &[u8; RX_DESC], mcs: u16) -> Result<Receive, Error> {
    receive_rates(descriptor, mcs, 0)
}
/// [`receive_mcs`] also admitting the locally advertised VHT RX set `vht`
/// (`VhtRates::rx`, DESC_RATEVHT1SS_MCS0 0x2c onward) up to the Linux
/// VHT RX bound 11454 (`IEEE80211_MAX_MPDU_LEN_VHT_11454`, #2947 D5).
pub(super) fn receive_rates(
    descriptor: &[u8; RX_DESC],
    mcs: u16,
    vht: u32,
) -> Result<Receive, Error> {
    let ht = mcs != 0;
    let maximum = if vht != 0 {
        MAX_VHT_RX
    } else if ht {
        MAX_HT_RX + 4
    } else {
        MAX_MPDU + 4
    };
    let first = word(descriptor, 0);
    let length = (first & 0x3fff) as usize;
    let info = ((first >> 16) & 15) as usize;
    let shift = ((first >> 24) & 3) as usize;
    let c2h = word(descriptor, 8) & (1 << 28) != 0;
    let rate = (word(descriptor, 12) & 127) as u8;
    // Native driver allows exactly PHY_STATUS_SIZE (4) eight-byte blocks.
    if length == 0
        || info != 0 && info != 4
        || first & (1 << 26) != 0 && info == 0
        || first & (3 << 14) != 0
    {
        return Err(Error::Metadata);
    }
    if c2h {
        if length > 512 {
            return Err(Error::Metadata);
        }
    } else {
        let encryption = (first >> 20) & 7;
        let software = first & (1 << 27) != 0;
        let vht_rate = (0x2c..0x40).contains(&rate) && vht & (1 << (rate - 0x2c)) != 0;
        if !(if ht { 24 } else { 28 }..=maximum).contains(&length)
            || rate >= 28 && !vht_rate
            || (12..28).contains(&rate) && mcs & (1u16 << (rate - 12)) == 0
            || word(descriptor, 16) & 0x30 != 0
            || encryption != 0 && !(encryption == 4 && software)
        {
            return Err(Error::Metadata);
        }
    }
    let start = RX_DESC + info * 8 + shift;
    let end = start.checked_add(length).ok_or(Error::Metadata)?;
    if end > RX_BYTES {
        return Err(Error::Metadata);
    }
    Ok(Receive {
        payload: start..end,
        c2h,
        rate,
    })
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Report {
    pub(super) sequence: u8,
    pub(super) acknowledged: bool,
}
/// CCX is the firmware's radio result. A PCI TXBD read pointer alone is only
/// host-buffer consumption and cannot commit a WPA2 terminal reply.
pub(super) fn report(body: &[u8]) -> Result<Option<Report>, Error> {
    let payload = body.get(2..).ok_or(Error::Metadata)?;
    let (sequence, status) = match body[0] {
        0x03 => (*payload.get(6).ok_or(Error::Metadata)?, payload[0]),
        0xff => match *payload.first().ok_or(Error::Metadata)? {
            0x0f => (
                *payload.get(8).ok_or(Error::Metadata)?,
                *payload.get(9).ok_or(Error::Metadata)?,
            ),
            _ => return Ok(None),
        },
        _ => return Ok(None),
    };
    Ok(Some(Report {
        sequence: sequence & 0xfc,
        acknowledged: status & 0xc0 == 0,
    }))
}

#[cfg(feature = "kernel-test")]
#[path = "packet_format/tests.rs"]
mod tests;
