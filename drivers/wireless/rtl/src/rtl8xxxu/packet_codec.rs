// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtl8xxxu/. See LICENSES.md.

//! RTL8188EU native MPDU/descriptor framing, from Linux rtl8xxxu/{core.c,rtl8xxxu.h}.
//! The rxdesc16 name is a generation identifier: its physical size is 24,
//! including DW4 and TSFL. Packet aggregation uses 128-byte record alignment.
use alloc::vec::Vec;

pub const RX_DESC: usize = 24;
pub const TX_DESC: usize = 32;
pub const MAX_TRANSFER: usize = 4096;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Length,
    Header,
    Descriptor,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Management,
    Data,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mpdu {
    pub bytes: Vec<u8>,
    pub phy: Vec<u8>,
    pub rate: u8,
    pub ht: bool,
    pub bandwidth40: bool,
    pub tid: u8,
    pub decrypted: bool,
    pub timestamp: u32,
    pub(super) native: Option<[u32; 4]>,
    pub(super) wide: Option<super::ht_runtime::RxSeal>,
    /// Set only by the station's recipient BA gate for a QoS MPDU on a TID
    /// with an accepted ADDBA session; then (and only for HT MPDUs without
    /// the A-MSDU bit, since the ADDBA response clears A-MSDU permission)
    /// rxdesc16 PAGGR/FAGGR are admissible.
    pub(super) ba: bool,
}
impl Mpdu {
    /// Native rxdesc16 is authoritative for encoding/width. Its old PHY block
    /// contains SGI/RXSC, not a C21/C22 page or an independently reported channel.
    pub(super) fn admitted(&self, ht_profile: bool) -> bool {
        self.admitted_with(ht_profile, self.ba)
    }
    /// Radio-level admission: also passes an HT QoS MPDU that would be valid
    /// inside a recipient BA session. The station's BA gate alone marks the
    /// MPDU `ba`; without a session it fails `admitted` there and is dropped.
    pub(super) fn admitted_or_aggregate(&self, ht_profile: bool) -> bool {
        self.admitted_with(ht_profile, self.ba) || ht_profile && self.admitted_with(true, true)
    }
    fn admitted_with(&self, ht_profile: bool, ba: bool) -> bool {
        if self.decrypted
            || self.bandwidth40 && !self.wide.as_ref().is_some_and(|proof| proof.admits(true))
        {
            return false;
        }
        if self
            .wide
            .as_ref()
            .is_some_and(|proof| !proof.admits(self.bandwidth40))
        {
            return false;
        }
        let aggregation = self.aggregation_mask(ba);
        if let Some([d0, d1, d2, d3]) = self.native {
            if d1 & aggregation != 0 || d2 & 0xf000 != 0 {
                return false;
            }
            let qos = self.bytes.first() == Some(&0x88);
            if qos != (d0 & (1 << 23) != 0) || d3 & ((1 << 10) | (1 << 11)) != 0 {
                return false;
            }
            if qos {
                let Some(q) = self.bytes.get(24..26) else {
                    return false;
                };
                if q[0] & 15 != self.tid
                    || q[0] & 0x70 != 0
                    || q[1] != 0
                    || (q[0] & 0x80 != 0) != (d1 & (1 << 13) != 0)
                {
                    return false;
                }
            } else if d1 & (1 << 13) != 0 {
                return false;
            }
        }
        if !self.ht {
            return !self.bandwidth40 && self.rate <= 11;
        }
        if !ht_profile || !(12..=19).contains(&self.rate) {
            return false;
        }
        let Some([d0, d1, d2, d3]) = self.native else {
            return false;
        };
        let wide = self
            .wide
            .as_ref()
            .is_some_and(|proof| proof.admits(self.bandwidth40));
        if d3 & (if wide { 0xd80 } else { 0xf80 }) != 0 || d1 & aggregation != 0 || d2 & 0xf000 != 0
        {
            return false;
        }
        if (d0 & (1 << 26) != 0) == self.phy.is_empty()
            || !self.phy.is_empty()
                && (self.phy.len() != 32 || self.phy[27] & (if wide { 2 } else { 0x0e }) != 0)
        {
            return false;
        }
        let b = &self.bytes;
        if b.len() < 24 || b[22] & 15 != 0 || b[1] & 4 != 0 {
            return false;
        }
        true
    }
}
impl Mpdu {
    /// rxdesc16 DW1 bits that must be clear: MF always; PAGGR/FAGGR unless
    /// this HT QoS MPDU was admitted by an active recipient BA session and
    /// carries no A-MSDU (A-MSDU-in-A-MPDU is never granted).
    fn aggregation_mask(&self, ba: bool) -> u32 {
        let base = (1 << 14) | (1 << 15) | (1 << 27);
        match self.native {
            Some([_, d1, _, _])
                if ba && self.ht && d1 & (1 << 13) == 0 && self.bytes.first() == Some(&0x88) =>
            {
                1 << 27
            }
            _ => base,
        }
    }
}
impl narf_wireless::station_security::RawFrame for Mpdu {
    fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    fn unmodified(&self) -> bool {
        self.admitted(true)
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    Frame(Mpdu),
    /// A non-MPDU record (rxdesc16 `rpt_sel` != 0). `length` is the raw
    /// `pktlen` and `valid` the DW5:DW4 `macid_valid` words that
    /// `rtl8188e_handle_ra_tx_report2` reads from the descriptor.
    Report {
        kind: u8,
        bytes: Vec<u8>,
        length: usize,
        valid: u64,
    },
}
fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

/// Parse one completed bulk transfer. Bad CRC/ICV frames are dropped, reports
/// never enter native 802.11 dispatch, and all descriptor extents are checked
/// before a callback can see bytes. The enclosing transport is single-channel.
pub fn receive(bytes: &[u8]) -> Result<Vec<Record>, Error> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.len() > MAX_TRANSFER || bytes.len() < RX_DESC {
        return Err(Error::Length);
    }
    let first_count = ((word(bytes, 8) >> 16) & 255) as usize;
    // RX aggregation is disabled at init. Some single-packet descriptors
    // leave pkt_cnt zero; Linux still consumes the first record.
    let count = first_count.max(1);
    if count > MAX_TRANSFER / RX_DESC {
        return Err(Error::Descriptor);
    }
    let mut records = Vec::new();
    let mut at = 0;
    for index in 0..count {
        let desc = bytes.get(at..at + RX_DESC).ok_or(Error::Length)?;
        let d0 = word(desc, 0);
        let d1 = word(desc, 4);
        let d3 = word(desc, 12);
        let length = (d0 & 0x3fff) as usize;
        let info = ((d0 >> 16) & 15) as usize * 8;
        let shift = ((d0 >> 24) & 3) as usize;
        let start = at + RX_DESC + info + shift;
        let end = start.checked_add(length).ok_or(Error::Length)?;
        let body = bytes.get(start..end).ok_or(Error::Length)?;
        let report = ((d3 >> 14) & 3) as u8;
        if length == 0 {
            return Err(Error::Descriptor);
        }
        if report != 0 {
            // Reports carry no MPDU and cannot be interpreted as Ethernet,
            // EAPOL or association responses, even when their bytes resemble it.
            records.push(Record::Report {
                kind: report,
                // Linux queues the bytes immediately after rxdesc16 for
                // report handling; drvinfo/shift removal is MPDU-only.
                bytes: bytes[at + RX_DESC..end].to_vec(),
                length,
                valid: u64::from(word(desc, 20)) << 32 | u64::from(word(desc, 16)),
            });
        } else if d0 & ((1 << 14) | (1 << 15)) == 0 {
            // No multi-descriptor reassembly is enabled in this profile.
            if d0 & ((1 << 28) | (1 << 29)) != ((1 << 28) | (1 << 29)) || length < 10 {
                return Err(Error::Descriptor);
            }
            records.push(Record::Frame(Mpdu {
                bytes: body.to_vec(),
                phy: if d0 & (1 << 26) != 0 {
                    bytes[at + RX_DESC..at + RX_DESC + info].to_vec()
                } else {
                    Vec::new()
                },
                rate: (d3 & 63) as u8,
                ht: d3 & (1 << 6) != 0,
                bandwidth40: d3 & (1 << 9) != 0,
                tid: ((d1 >> 5) & 15) as u8,
                decrypted: d0 & (1 << 27) == 0 && d0 & (7 << 20) != 0,
                timestamp: word(desc, 20),
                native: Some([d0, d1, word(desc, 8), d3]),
                wide: None,
                ba: false,
            }));
        }
        if index + 1 < count {
            at = at + (end - at).next_multiple_of(128);
        } else if bytes.len() - end >= 128 {
            return Err(Error::Descriptor);
        }
    }
    Ok(records)
}

/// Native legacy 1Mbps, no hardware cipher and no aggregation. The station
/// admission policy must require a 2.4GHz/20MHz AP supporting the 1Mbps rate.
/// USB completion only acknowledges host delivery, not an on-air radio ACK.
pub fn transmit(frame: &[u8], kind: Kind) -> Result<Vec<u8>, Error> {
    transmit_rate(frame, kind, 0)
}
pub(super) fn transmit_rate(frame: &[u8], kind: Kind, rate: u8) -> Result<Vec<u8>, Error> {
    if rate > 19 || kind == Kind::Management && rate != 0 {
        return Err(Error::Header);
    }
    if frame.len() < 24 || frame.len() > MAX_TRANSFER - TX_DESC {
        return Err(Error::Length);
    }
    let fc = u16::from_le_bytes([frame[0], frame[1]]);
    if fc & 3 != 0 || frame[22] & 15 != 0 || fc & 0x0400 != 0 {
        return Err(Error::Header);
    }
    let management = fc & 0x0c == 0;
    match kind {
        Kind::Management
            if !management
                || fc & 0x0300 != 0
                || !matches!(frame[0], 0x00 | 0x20 | 0xa0 | 0xb0 | 0xc0 | 0xd0) =>
        {
            return Err(Error::Header)
        }
        Kind::Data
            if !matches!(frame[0], 0x08 | 0x88)
                || frame[1] & 3 != 1
                || frame[0] == 0x88
                    && !matches!(frame.get(24..26), Some(&[tid, 0]) if tid & 0xf8 == 0) =>
        {
            return Err(Error::Header)
        }
        _ => (),
    }
    Ok(encode_transmit(frame, kind, rate))
}

/// The ordinary Management entry point never accepts broadcast probes. This
/// separate path consumes only the internally prepared scan frame type.
pub(super) fn transmit_probe(probe: &super::probe_runtime::Prepared) -> Vec<u8> {
    encode_transmit(probe.bytes(), Kind::Management, 0)
}
/// Only the internal payload-free Null type reaches this DATA exception.
/// The descriptor preserves the supplied SN: HW_SEQ_ENABLE remains clear,
/// including after a cold MAC restart (rtl8xxxu.h TXDESC32_HW_SEQ_ENABLE).
pub(super) fn transmit_null(null: &super::ps_null::Prepared) -> Vec<u8> {
    encode_transmit(null.bytes(), Kind::Data, 0)
}
fn encode_transmit(frame: &[u8], kind: Kind, rate: u8) -> Vec<u8> {
    let fc = u16::from_le_bytes([frame[0], frame[1]]);
    let management = kind == Kind::Management;
    let mut out = alloc::vec![0;TX_DESC+frame.len()];
    out[..2].copy_from_slice(&(frame.len() as u16).to_le_bytes());
    out[2] = TX_DESC as u8;
    // Linux tests native DA (A3 for ToDS), not the AP receiver address.
    let destination = if fc & 0x0300 == 0x0100 {
        frame[16]
    } else {
        frame[4]
    };
    out[3] = 0x8c | destination & 1;
    // rtl8xxxu_queue_select: MGNT0x12, else the AC's TXDESC_QUEUE_*.
    let queue = if management {
        0x12
    } else {
        access_category(data_tid(frame)).0
    };
    out[4..8].copy_from_slice(&(u32::from(queue) << 8).to_le_bytes());
    out[8..12].copy_from_slice(&(1u32 << 16 | 1 << 24 | 1 << 25).to_le_bytes());
    out[12..16].copy_from_slice(
        &(u32::from(u16::from_le_bytes([frame[22], frame[23]]) >> 4) << 16).to_le_bytes(),
    );
    out[16..20].copy_from_slice(
        &((1u32 << 8)
            | if rate >= 12 { 1 << 10 } else { 0 }
            | if matches!(frame[0], 0x88 | 0xc8) {
                1 << 6
            } else {
                0
            })
        .to_le_bytes(),
    ); // USE_DRIVER_RATE/DISABLE_DATA_FB/QOS
    out[20..24].copy_from_slice(
        &(if management {
            6u32 << 18 | 1 << 17
        } else {
            0x0001ff00 | u32::from(rate)
        })
        .to_le_bytes(),
    );
    out[30..32].copy_from_slice(&(1u16 << 13).to_le_bytes()); // ANTENNA_SELECT_C
    let checksum = out[..TX_DESC]
        .chunks_exact(2)
        .fold(0u16, |v, b| v ^ u16::from_le_bytes([b[0], b[1]]));
    out[28..30].copy_from_slice(&checksum.to_le_bytes());
    out[TX_DESC..].copy_from_slice(frame);
    out
}

/// `rtl8xxxu_tx` + `rtl8xxxu_fill_txdesc_v3` for QoS DATA to an HT peer
/// (`ampdu_enable`): the peer's MPDU density in txdw2, RTS/CTS + HW RTS at
/// DESC_RATE_24M in txdw4, and TXDESC40_AGG_ENABLE instead of AGG_BREAK only
/// on a TID whose originator BA session is operational. The descriptor
/// checksum is recomputed.
pub(super) fn aggregate_fields(packet: &mut [u8], density: u8, operational: bool) {
    let mut dw2 = word(packet, 8) | u32::from(density & 7) << 20;
    if operational {
        dw2 = (dw2 & !(1 << 16)) | 1 << 12;
    }
    packet[8..12].copy_from_slice(&dw2.to_le_bytes());
    let dw4 = word(packet, 16) | 0x08 | 1 << 12 | 1 << 13;
    packet[16..20].copy_from_slice(&dw4.to_le_bytes());
    packet[28..30].fill(0);
    let checksum = packet[..TX_DESC]
        .chunks_exact(2)
        .fold(0u16, |v, b| v ^ u16::from_le_bytes([b[0], b[1]]));
    packet[28..30].copy_from_slice(&checksum.to_le_bytes());
}

/// `rtl8xxxu_fill_txdesc_v3` DATA under host rate adaptation: rate =
/// `ra->decision_rate` with the 0x0001ff00 data/RTS fallback limits (already
/// in txdw5), PT_STAGE in txdw4[17:15] and hardware fallback enabled (no
/// TXDESC_DISABLE_DATA_FB). The descriptor checksum is recomputed.
pub(super) fn adaptive_fields(packet: &mut [u8], pt_stage: u8) {
    let dw4 = (word(packet, 16) & !(1 << 10) & !(7 << 15)) | u32::from(pt_stage & 7) << 15;
    packet[16..20].copy_from_slice(&dw4.to_le_bytes());
    packet[28..30].fill(0);
    let checksum = packet[..TX_DESC]
        .chunks_exact(2)
        .fold(0u16, |v, b| v ^ u16::from_le_bytes([b[0], b[1]]));
    packet[28..30].copy_from_slice(&checksum.to_le_bytes());
}
/// QoS TID of a DATA frame; non-QoS DATA uses mac80211's BE priority0.
pub(super) fn data_tid(frame: &[u8]) -> u8 {
    if matches!(frame.first(), Some(0x88 | 0xc8)) {
        frame.get(24).map_or(0, |q| q & 7)
    } else {
        0
    }
}
/// Linux `ieee802_1d_to_ac` then `rtl8xxxu_80211_to_rtl_queue`: the
/// TXDESC_QUEUE_{BK2,BE0,VI5,VO7} selector and the
/// `rtl8xxxu_init_queue_priority` pipe class (0 VO, 1 VI, 2 BE/BK).
pub(super) const fn access_category(tid: u8) -> (u8, u8) {
    match tid & 7 {
        1 | 2 => (2, 2),
        4 | 5 => (5, 1),
        6 | 7 => (7, 0),
        _ => (0, 2),
    }
}
/// `rtl8xxxu_init_queue_priority` bulk-out index for a DATA pipe class and
/// `ep_tx_count`. One endpoint carries everything; two put VO/VI on
/// out_ep[0] and BE/BK on out_ep[1]; three put BE/BK on out_ep[2] and VI on
/// out_ep[1]. Upstream derives three-endpoint `vop` from `viq ^ 3`, so VO
/// shares VI's out_ep[1] even though TRXDMA_CTRL maps VOQ to HIGH.
pub(super) const fn data_endpoint(class: u8, count: u8) -> usize {
    match (count, class) {
        (2, 0 | 1) => 0,
        (2, _) => 1,
        (3, 0 | 1) => 1,
        (3, _) => 2,
        _ => 0,
    }
}

/// Only a current private native program selects these source v3 fields.
pub(super) fn width_fields(packet: &mut [u8], geometry: super::ht_runtime::Geometry) {
    let value = u32::from_le_bytes(packet[16..20].try_into().unwrap()) | geometry.data_width_bits();
    packet[16..20].copy_from_slice(&value.to_le_bytes());
    packet[28..30].fill(0);
    let checksum = packet[..TX_DESC]
        .chunks_exact(2)
        .fold(0u16, |sum, b| sum ^ u16::from_le_bytes([b[0], b[1]]));
    packet[28..30].copy_from_slice(&checksum.to_le_bytes());
}
