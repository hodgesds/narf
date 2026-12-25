// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/mediatek/mt76/. See LICENSES.md.

//! CONNAC2 cut-through management TX and two-phase token retirement.
//! Linux ecd997b0189a: mt76_connac_mac.c, mt7921/{pci_mac,mac}.c.
use super::firmware_transport::Error;
use alloc::{collections::VecDeque, vec::Vec};

pub(super) const HEADER: usize = 64; // 32-byte TXD + 32-byte hardware TXP.
const TOKEN_LIMIT: u16 = 8192; // Linux MT7921_TOKEN_SIZE; zero is unused here.

/// Native WMM queue index, in reverse order from mac80211's `ieee802_1d_to_ac`.
pub(super) fn qos_queue(tid: u8) -> u32 {
    const UP_TO_AC: [u8; 8] = [2, 3, 3, 2, 1, 1, 0, 0];
    3 - u32::from(UP_TO_AC[usize::from(tid)])
}

// mt76_tx_status_skb_add: acknowledged packets without a requested HOST
// status use NO_SKB (1). PID 0 is reserved for NO_ACK, not "no TXS request".
const PACKET_ID_NO_SKB: u32 = 1;
/// Less than the16-entry physical ring: producer equality never means a
/// completely full ring, and each submitted payload keeps its own dual proof.
pub(super) const PIPELINE: usize = 8;
pub(super) const RING_SLOTS: usize = 16;

/// mt7925_mac_write_txwi sets TXD1_TGID from the vif's DBDC band.
pub(super) fn connac3_set_band(header: &mut [u8; HEADER], band: u8) {
    header[5] = (header[5] & !0x30) | ((band & 3) << 4);
}

/// Encode an unencrypted native frame at the selected AP basic rate.
/// Publication remains private to the hardware backend until association
/// supplies verified channel/power permission. This is not an injection API.
pub(super) fn management(
    frame: &[u8],
    payload: u64,
    token: u16,
    wcid: u16,
    rate: crate::mt7921::association::LegacyRate,
) -> Result<[u8; HEADER], Error> {
    management_on(
        super::vif_slots::Vif::HOME,
        false,
        frame,
        payload,
        token,
        wcid,
        rate,
    )
}

pub(super) fn management_on(
    vif: super::vif_slots::Vif,
    modern: bool,
    frame: &[u8],
    payload: u64,
    token: u16,
    wcid: u16,
    rate: crate::mt7921::association::LegacyRate,
) -> Result<[u8; HEADER], Error> {
    if !(24..=4032).contains(&frame.len()) {
        return Err(Error::Bounds);
    }
    if payload
        .checked_add(frame.len() as u64 - 1)
        .is_none_or(|end| end > u64::from(u32::MAX))
    {
        return Err(Error::DmaAddress);
    }
    let fc = u16::from_le_bytes([frame[0], frame[1]]);
    let is_data = (fc & 0x0f == 0x08) && ((fc >> 4) & 15 == 0);
    let is_mgmt = (fc & 0x0f == 0x00) && matches!((fc >> 4) & 15, 0 | 2 | 4 | 10 | 11 | 12 | 13);
    if (!is_data && !is_mgmt) || token == 0 || token >= TOKEN_LIMIT || wcid >= 20 {
        return Err(Error::Bounds);
    }
    let subtype = u32::from((fc >> 4) & 15);
    let multicast = frame[4] & 1 != 0;
    // A unicast frame with the Protected bit takes the peer WCID's installed
    // PTK: mt76_connac2_mac_write_txwi / mt7925_mac_write_txwi set
    // MT_TXD3_PROTECT_FRAME (bit 1) whenever mac80211 selected a hardware
    // key (`ieee80211_tx_h_select_key`), and with no GENERATE_IV key flag
    // the hardware inserts the CCMP header and MIC. That is a PMF robust
    // management frame, or EAPOL sent once the PTK is installed. A group
    // frame never names a pairwise key.
    let protected = fc & 0x4000 != 0;
    if protected && multicast {
        return Err(Error::Bounds);
    }
    // mt76_connac2_mac_write_txwi_80211: ADDBA needs its target
    // QoS TID and ADD_BA metadata even though the frame is management.
    let add_ba = is_mgmt && subtype == 13 && frame.len() >= 33 && frame[24..26] == [3, 0];
    let tid = if add_ba {
        (u16::from_le_bytes([frame[27], frame[28]]) >> 2) & 15
    } else {
        0
    };
    if tid >= 8 {
        return Err(Error::Bounds);
    }
    // mt7925_mac_write_txwi_80211: CONNAC3 uses a rate-table index,
    // different TXD1 header fields, and a single-link MSDU count in TXD6.
    let words = if modern {
        let kind = if add_ba { 2 } else { 0 };
        [
            (frame.len() as u32 + 32) | (0x10 << 25),
            (1 << 31)
                | (u32::from(vif.omac()) << 25)
                | (kind << 21)
                | (12 << 16)
                | (2 << 14)
                | u32::from(wcid),
            subtype | if is_data { 2 << 4 } else { 0 },
            (1 << 28)
                | (15 << 11)
                | (u32::from(multicast) << 4)
                | (u32::from(protected) << 1)
                | u32::from(multicast),
            0,
            if multicast { 0 } else { PACKET_ID_NO_SKB },
            (u32::from(rate.table_index()) << 16) | (1 << 4) | (1 << 3) | (1 << 2),
            0,
        ]
    } else {
        [
            (frame.len() as u32 + 32) | (0x10 << 25), // CT, LMAC ALTX0.
            (1 << 31) | (u32::from(tid) << 20) | (2 << 16) | (12 << 11) | u32::from(wcid),
            // Linux sets HTC_VLD whenever FIX_RATE is selected, including raw
            // management/EAPOL frames without an HT-Control field.
            (1 << 31)
                | (1 << 13)
                | (u32::from(multicast) << 10)
                | subtype
                | if is_data { 2 << 4 } else { 0 },
            (1 << 28) | (15 << 11) | (u32::from(protected) << 1) | u32::from(multicast),
            0,
            (if multicast { 0 } else { PACKET_ID_NO_SKB }) | if add_ba { 1 << 14 } else { 0 },
            4 | (u32::from(rate.hardware()) << 16),
            (if is_data { 2 << 20 } else { 0 }) | (subtype << 16),
        ]
    };
    let mut bytes = [0; HEADER];
    for (i, word) in words.iter().enumerate() {
        bytes[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    bytes[32..34].copy_from_slice(&(token | 0x8000).to_le_bytes());
    bytes[40..44].copy_from_slice(&(payload as u32).to_le_bytes());
    bytes[44..46].copy_from_slice(&((frame.len() as u16) | 0x8000).to_le_bytes());
    if !modern {
        on_vif(&mut bytes, vif)?;
    }
    Ok(bytes)
}

/// Encode one software fragment of a station data MSDU (Linux v7.2
/// mt76_connac_mac.c `mt76_connac2_mac_write_txwi` +
/// `mt76_connac2_mac_write_txwi_80211`): an 802.11 (QoS) DATA MPDU from
/// mac80211 `ieee80211_fragment`, `MT_HDR_FORMAT_802_11` with the header
/// length in `MT_TXD1_HDR_INFO`, the TID, `MT_TXD2_FRAG` FIRST (1) / MID (2)
/// / LAST (3) from MoreFrags and the fragment number, the AC queue of the
/// TID, no fixed rate (not management, not multicast) and
/// `MT_TXD3_PROTECT_FRAME` when the frame carries the Protected bit.
pub(super) fn fragment(
    frame: &[u8],
    payload: u64,
    token: u16,
    wcid: u16,
) -> Result<[u8; HEADER], Error> {
    if !(24..=2346).contains(&frame.len()) {
        return Err(Error::Bounds);
    }
    if payload
        .checked_add(frame.len() as u64 - 1)
        .is_none_or(|end| end > u64::from(u32::MAX))
    {
        return Err(Error::DmaAddress);
    }
    let qos = match frame[0] {
        0x08 => false,
        0x88 => true,
        _ => return Err(Error::Bounds),
    };
    let header = if qos { 26 } else { 24 };
    let more = frame[1] & 0x04 != 0;
    let number = frame[22] & 15;
    // ToDS only, never Order/A-MSDU; a fragment carries payload.
    if frame.len() <= header
        || frame[1] & !0x44 != 0x01
        || frame[4] & 1 != 0
        || qos && frame[24] & 0xf0 != 0
        || !more && number == 0
        || token == 0
        || token >= TOKEN_LIMIT
        || wcid >= 20
    {
        return Err(Error::Bounds);
    }
    let tid = if qos { frame[24] & 7 } else { 0 };
    let queue = if qos { qos_queue(tid) } else { 0 };
    let position = match (more, number) {
        (true, 0) => 1,
        (true, _) => 2,
        (false, _) => 3,
    };
    let protected = frame[1] & 0x40 != 0;
    let subtype = if qos { 8 } else { 0 };
    let words = [
        (frame.len() as u32 + 32) | (queue << 25),
        (1 << 31)
            | (u32::from(tid) << 20)
            | (2 << 16)
            | ((header as u32 / 2) << 11)
            | u32::from(wcid),
        (position << 14) | (2 << 4) | subtype,
        (15 << 11) | (u32::from(protected) << 1),
        0,
        PACKET_ID_NO_SKB,
        0,
        (2 << 20) | (subtype << 16),
    ];
    let mut bytes = [0; HEADER];
    for (i, word) in words.iter().enumerate() {
        bytes[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    bytes[32..34].copy_from_slice(&(token | 0x8000).to_le_bytes());
    bytes[40..44].copy_from_slice(&(payload as u32).to_le_bytes());
    bytes[44..46].copy_from_slice(&((frame.len() as u16) | 0x8000).to_le_bytes());
    Ok(bytes)
}

/// Encode an Ethernet II or 802.3 frame for transmission on the WFDMA data
/// queue. The hardware builds the 802.11 and LLC/SNAP headers.
pub(super) fn ethernet(
    frame: &[u8],
    payload: u64,
    token: u16,
    wcid: u16,
    protected: bool,
) -> Result<[u8; HEADER], Error> {
    ethernet_qos(frame, payload, token, wcid, protected, false)
}

/// The retained WMM profile maps every Ethernet frame to BE/TID 0.
/// Linux mt76_connac2_mac_write_txwi_8023 supplies QoS subtype in both
/// TXD2/TXD7, while mt76_connac_lmac_mapping(IEEE80211_AC_BE) is queue 1.
pub(super) fn ethernet_qos(
    frame: &[u8],
    payload: u64,
    token: u16,
    wcid: u16,
    protected: bool,
    qos: bool,
) -> Result<[u8; HEADER], Error> {
    ethernet_txd(frame, payload, token, wcid, protected, qos.then_some(0))
}

/// QoS data on 802.1D user priority `tid`: mt76_connac2_mac_write_txwi_8023
/// puts the TID in TXD1, and mt76_connac2_mac_write_txwi selects
/// `Q_IDX = mt76_connac_lmac_mapping(ac)` (3 - mac80211 AC) for the TID's
/// ieee802_1d_to_ac queue.
pub(super) fn ethernet_tid(
    frame: &[u8],
    payload: u64,
    token: u16,
    wcid: u16,
    protected: bool,
    tid: u8,
) -> Result<[u8; HEADER], Error> {
    ethernet_txd(frame, payload, token, wcid, protected, Some(tid))
}

fn ethernet_txd(
    frame: &[u8],
    payload: u64,
    token: u16,
    wcid: u16,
    protected: bool,
    tid: Option<u8>,
) -> Result<[u8; HEADER], Error> {
    ethernet_for(None, frame, payload, token, wcid, protected, tid)
}

/// An MT7925 data queue is selected from the same VIF and access category
/// as MT7921. Its TXD1 header and TXD6 MSDU fields have different layouts.
#[allow(clippy::too_many_arguments)]
pub(super) fn connac3_station_data(
    link: super::vif_slots::Link,
    frame: &[u8],
    payload: u64,
    token: u16,
    protected: bool,
    tid: Option<u8>,
    aggregated: bool,
    amsdu: bool,
) -> Result<[u8; HEADER], Error> {
    if aggregated && tid.is_none() {
        return Err(Error::Bounds);
    }
    let mut bytes = ethernet_for(
        Some(link.vif()),
        frame,
        payload,
        token,
        u16::from(link.peer()),
        protected,
        tid,
    )?;
    if aggregated {
        bytes[15] &= !(1 << 4);
    }
    if amsdu {
        bytes[12] |= 1 << 5;
    }
    Ok(bytes)
}

fn ethernet_for(
    modern_vif: Option<super::vif_slots::Vif>,
    frame: &[u8],
    payload: u64,
    token: u16,
    wcid: u16,
    protected: bool,
    tid: Option<u8>,
) -> Result<[u8; HEADER], Error> {
    let qos = tid.is_some();
    let tid = tid.unwrap_or(0);
    if tid >= 8 {
        return Err(Error::Bounds);
    }
    let queue = if qos { qos_queue(tid) } else { 0 };
    if !(14..=1514).contains(&frame.len()) {
        return Err(Error::Bounds);
    }
    if payload
        .checked_add(frame.len() as u64 - 1)
        .is_none_or(|end| end > u64::from(u32::MAX))
    {
        return Err(Error::DmaAddress);
    }
    if token == 0 || token >= TOKEN_LIMIT || wcid >= 20 {
        return Err(Error::Bounds);
    }
    // `MT_TXD1_ETH_802_3`: the field after the addresses is an EtherType, not
    // the length of an 802.3 frame.
    let ethernet = u32::from(u16::from_be_bytes([frame[12], frame[13]]) >= 0x0600);
    let subtype = if qos { 8 } else { 0 };
    let mut words = [
        (frame.len() as u32 + 32) | (queue << 25),
        (1 << 31) | (u32::from(tid) << 20) | (ethernet << 15) | u32::from(wcid),
        (2 << 4) | subtype,
        (1 << 28) | (15 << 11) | (u32::from(protected) << 1),
        0,
        PACKET_ID_NO_SKB,
        0,
        (2 << 20) | (subtype << 16),
    ];
    if let Some(vif) = modern_vif {
        words[0] += (u32::from(vif.wmm()) * 4) << 25;
        words[1] = (u32::from(vif.omac()) << 25)
            | (u32::from(tid) << 21)
            | (ethernet << 20)
            | u32::from(wcid);
        words[6] = (1 << 4) | (1 << 3) | (1 << 2); // MSDU count, DIS_MAT, DAS.
        words[7] = 0;
    }
    let mut bytes = [0; HEADER];
    for (i, word) in words.iter().enumerate() {
        bytes[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    bytes[32..34].copy_from_slice(&(token | 0x8000).to_le_bytes());
    bytes[40..44].copy_from_slice(&(payload as u32).to_le_bytes());
    bytes[44..46].copy_from_slice(&((frame.len() as u16) | 0x8000).to_le_bytes());
    Ok(bytes)
}

/// Retarget one HOME (OMAC0/WMM0) TXD to `vif`, as Linux
/// mt76_connac2_mac_write_txwi derives both from `mvif`: TXD1 `OWN_MAC`
/// (bits 24..=29) = `omac_idx`, and an LMAC AC queue (TXD0 `Q_IDX` below
/// `MT_LMAC_ALTX0`) becomes `wmm_idx * MT76_CONNAC_MAX_WMM_SETS + ac`.
/// ALTX/beacon queues are per-band and unchanged. `Vif::HOME` is a no-op,
/// so the physical interface's descriptors stay byte-identical.
pub(super) fn on_vif(header: &mut [u8; HEADER], vif: super::vif_slots::Vif) -> Result<(), Error> {
    let mut word0 = u32::from_le_bytes(header[0..4].try_into().unwrap());
    let mut word1 = u32::from_le_bytes(header[4..8].try_into().unwrap());
    if word1 & (0x3f << 24) != 0 {
        return Err(Error::Bounds); // already retargeted / not a HOME TXD
    }
    let queue = word0 >> 25;
    if queue < 4 {
        word0 = (word0 & !(0x7f << 25)) | ((u32::from(vif.wmm()) * 4 + queue) << 25);
    } else if queue < 0x10 {
        return Err(Error::Bounds);
    }
    word1 |= u32::from(vif.omac()) << 24;
    header[0..4].copy_from_slice(&word0.to_le_bytes());
    header[4..8].copy_from_slice(&word1.to_le_bytes());
    Ok(())
}

/// One station data TXD for `link` (Linux mt76_connac2_mac_write_txwi with
/// `mvif`/`wcid` of that vif): WCID = the link's peer, then `on_vif`.
/// `tid` None is the non-QoS BE descriptor. `Link::HOME` reproduces the
/// historical WCID 1 / OMAC0 / WMM0 bytes exactly.
pub(super) fn station_data(
    link: super::vif_slots::Link,
    frame: &[u8],
    payload: u64,
    token: u16,
    protected: bool,
    tid: Option<u8>,
    aggregated: bool,
) -> Result<[u8; HEADER], Error> {
    let wcid = u16::from(link.peer());
    let mut header = match tid {
        Some(tid) if aggregated => {
            ethernet_tid_aggregated(frame, payload, token, wcid, protected, tid)?
        }
        Some(tid) => ethernet_tid(frame, payload, token, wcid, protected, tid)?,
        None if aggregated => return Err(Error::Bounds),
        None => ethernet(frame, payload, token, wcid, protected)?,
    };
    on_vif(&mut header, link.vif())?;
    Ok(header)
}

/// mt76_connac2_mac_write_txwi: `MT_TXD7_HW_AMSDU` (bit 10) when the peer's
/// `wcid->amsdu` is set; firmware aggregates up to STA_REC_HW_AMSDU's count.
pub(super) fn set_hw_amsdu(header: &mut [u8; HEADER]) {
    let word = u32::from_le_bytes(header[28..32].try_into().unwrap()) | (1 << 10);
    header[28..32].copy_from_slice(&word.to_le_bytes());
}

/// Only the completed originator owner selects this native eligibility.
/// Firmware still chooses rate/sequence/aggregation and owns CCMP PN; the
/// TX A-MSDU bit follows the peer's `wcid->amsdu` and each MSDU keeps its own
/// token/terminal status.
pub(super) fn ethernet_aggregated(
    frame: &[u8],
    payload: u64,
    token: u16,
    protected: bool,
) -> Result<[u8; HEADER], Error> {
    ethernet_tid_aggregated(frame, payload, token, 1, protected, 0)
}
pub(super) fn ethernet_tid_aggregated(
    frame: &[u8],
    payload: u64,
    token: u16,
    wcid: u16,
    protected: bool,
    tid: u8,
) -> Result<[u8; HEADER], Error> {
    let mut out = ethernet_tid(frame, payload, token, wcid, protected, tid)?;
    let word = u32::from_le_bytes(out[12..16].try_into().unwrap()) & !(1 << 28);
    out[12..16].copy_from_slice(&word.to_le_bytes());
    Ok(out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Completion {
    pub token: u16,
    pub status: u8,
}

/// Validate the whole variable-length release event before changing ownership.
/// The event is a `PKT_TYPE_TXRX_NOTIFY` packet (`mt7921_mac_tx_free`):
/// `struct mt76_connac_tx_free` then one `tx_info` dword per entry.
pub(super) fn releases(bytes: &[u8]) -> Result<Vec<Completion>, Error> {
    use crate::mt7921::txrx::{rx_packet, RxPacket};
    if bytes.len() < 8 {
        return Err(Error::MalformedEvent);
    }
    let header = u32::from_le_bytes(bytes[..4].try_into().unwrap());
    let len = (header & 0xffff) as usize;
    if rx_packet(header) != RxPacket::TxFree || len < 8 || len > bytes.len() || len > 4096 {
        return Err(Error::MalformedEvent);
    }
    let count = ((header >> 16) & 0x3ff) as usize;
    if count > (len - 8) / 4 {
        return Err(Error::MalformedEvent);
    }
    let mut records = Vec::with_capacity(count);
    let mut offset = 8;
    while records.len() < count {
        let value = bytes
            .get(offset..offset + 4)
            .filter(|_| offset + 4 <= len)
            .ok_or(Error::MalformedEvent)?;
        let value = u32::from_le_bytes(value.try_into().unwrap());
        offset += 4;
        if value & (1 << 31) != 0 {
            continue;
        } // WCID pair, not an MSDU.
        records.push(Completion {
            token: ((value >> 16) & 0x7fff) as u16,
            status: ((value >> 13) & 3) as u8,
        });
    }
    Ok(records)
}

/// mt7925_mac_tx_free v4. Pair/header words carry no token. Each following
/// word holds up to two 15-bit MSDU IDs, with 0x7fff marking an unused slot.
pub(super) fn connac3_releases(bytes: &[u8]) -> Result<Vec<Completion>, Error> {
    let head = bytes.get(..8).ok_or(Error::MalformedEvent)?;
    let descriptor = u32::from_le_bytes(head[..4].try_into().unwrap());
    let len = (descriptor & 0xffff) as usize;
    let body = bytes.get(8..len).ok_or(Error::MalformedEvent)?;
    let count = ((descriptor >> 16) & 0x3ff) as usize;
    if super::txrx::connac3_rx_packet(descriptor) != super::txrx::RxPacket::TxFree
        || head[6] & 15 < 4
        || len > 4096
        || body.len() % 4 != 0
        || count > body.len() / 2
    {
        return Err(Error::MalformedEvent);
    }
    let mut records = Vec::with_capacity(count);
    let mut status = 0;
    for word in body.chunks_exact(4) {
        if records.len() == count {
            break;
        }
        let info = u32::from_le_bytes(word.try_into().unwrap());
        if info & (1 << 31) != 0 {
            status = 0;
        } else if info & (1 << 30) != 0 {
            status = ((info >> 28) & 3) as u8;
        } else {
            for shift in [0, 15] {
                let token = ((info >> shift) & 0x7fff) as u16;
                if token != 0x7fff {
                    if records.len() == count {
                        return Err(Error::MalformedEvent);
                    }
                    records.push(Completion { token, status });
                }
            }
        }
    }
    if records.len() != count {
        return Err(Error::MalformedEvent);
    }
    Ok(records)
}

#[derive(Debug)]
struct Pending {
    token: u16,
    slot: usize,
    dma: bool,
    firmware: Option<u8>,
}
/// No token/slot reuse before BOTH DMA and native firmware terminal proofs.
#[derive(Debug)]
pub(super) struct Tokens {
    next: u16,
    pending: VecDeque<Pending>,
}
impl Tokens {
    pub fn new() -> Self {
        Self {
            next: 1,
            pending: VecDeque::with_capacity(PIPELINE),
        }
    }
    pub fn available(&self) -> Result<u16, Error> {
        if !self.pending.is_empty() {
            Err(Error::Busy)
        } else {
            Ok(self.next)
        }
    }
    pub fn available_pipelined(&self) -> Result<u16, Error> {
        if self.pending.len() >= PIPELINE || self.pending.iter().any(|p| p.token == self.next) {
            Err(Error::Busy)
        } else {
            Ok(self.next)
        }
    }
    pub fn owns_slot(&self, slot: usize) -> bool {
        self.pending.iter().any(|p| p.slot == slot)
    }
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }
    pub(super) fn pending_head(&self) -> Option<(usize, u16, usize, bool, Option<u8>)> {
        let front = self.pending.front()?;
        Some((
            self.pending.len(),
            front.token,
            front.slot,
            front.dma,
            front.firmware,
        ))
    }
    pub fn begin(&mut self, token: u16) -> Result<(), Error> {
        self.available()?;
        self.begin_at(token, 0)
    }
    pub fn begin_at(&mut self, token: u16, slot: usize) -> Result<(), Error> {
        if self.available_pipelined()? != token || slot >= RING_SLOTS || self.owns_slot(slot) {
            return Err(Error::Ring);
        }
        self.pending.push_back(Pending {
            token,
            slot,
            dma: false,
            firmware: None,
        });
        self.next = if token == TOKEN_LIMIT - 1 {
            1
        } else {
            token + 1
        };
        Ok(())
    }
    pub fn dma_done(&mut self) -> Result<(), Error> {
        self.pending.front_mut().ok_or(Error::Ring)?.dma = true;
        Ok(())
    }
    pub fn dma_done_at(&mut self, slot: usize) -> Result<(), Error> {
        self.pending
            .iter_mut()
            .find(|p| p.slot == slot)
            .ok_or(Error::Ring)?
            .dma = true;
        Ok(())
    }
    pub fn firmware_done(&mut self, records: &[Completion]) -> Result<(), Error> {
        // Validate the entire event against every owned token before updating
        // any record. A contradictory later entry cannot partially retire an
        // earlier payload from the same native TX-free packet.
        for pending in &self.pending {
            let mut status = pending.firmware;
            for record in records.iter().filter(|r| r.token == pending.token) {
                if status.is_some_and(|old| old != record.status) {
                    return Err(Error::MalformedEvent);
                }
                status = Some(record.status);
            }
        }
        for pending in &mut self.pending {
            if let Some(record) = records.iter().find(|r| r.token == pending.token) {
                pending.firmware = Some(record.status);
            }
        }
        Ok(())
    }
    pub fn finish(&mut self) -> Option<Completion> {
        let pending = self.pending.front()?;
        if !pending.dma {
            return None;
        }
        let result = Completion {
            token: pending.token,
            status: pending.firmware?,
        };
        self.pending.pop_front();
        Some(result)
    }
}
