// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/mediatek/mt76/. See LICENSES.md.

//! Bounded CONNAC2/CONNAC3 hardware-deaggregated A-MSDU receive ownership.
//! Source: mt7921/mac.c::mt7921_mac_fill_rx, mt7925/mac.c::mt7925_mac_fill_rx,
//! mt76/mac80211.c::{
//! mt76_rx_release_burst, mt76_rx_release_amsdu, mt76_check_ccmp_pn} and
//! net/wireless/util.c::ieee80211_amsdu_to_8023s. A prepared receiver alone
//! never enables HT peer programming or packet/carrier admission.
use super::{scan::NativeRx, Error, RadioInfo, ScanBss};
use alloc::{collections::VecDeque, vec::Vec};

const MAX_BYTES: usize = 3839;
// The smallest admitted subframe has its 14-byte header and an eight-byte
// body (`narf_wireless::amsdu::decode`). Bound memory and work per MPDU.
const MAX_SUBFRAMES: usize = MAX_BYTES / 22;
/// Linux holds a burst until the next frame on its queue. This bound only
/// keeps a burst whose successor never arrives from waiting forever: an
/// older burst is released (delivered), not discarded.
const MAX_AGE_NS: u64 = 100_000_000;

/// Linux `ieee80211_hdrlen` for a data frame: three or four addresses, the
/// QoS Control field and, for a QoS frame with the Order bit, HT Control.
pub(super) fn data_header_len(fc: u16) -> usize {
    let mut len = if fc & 0x0300 == 0x0300 { 30 } else { 24 };
    if fc & 0x0080 != 0 {
        len += 2;
        if fc & 0x8000 != 0 {
            len += 4;
        }
    }
    len
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Geometry of an inactive receive preparation. This is not an associated
/// PHY, an advertised station capability, or permission to transmit.
pub struct Ht20ReceiveInfo {
    pub channel: u8,
    pub peer: [u8; 6],
    pub receive_mcs: u8,
    pub max_amsdu_bytes: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Replay {
    pub tid: usize,
    pub pn: u64,
}

#[derive(Debug)]
struct Pending {
    /// The MPDU's 802.11 header, repeated on every hardware subframe.
    header: Vec<u8>,
    sequence: u16,
    replay: Option<Replay>,
    started: u64,
    wire: Vec<u8>,
    /// `wire` through the last subframe, without its trailing padding.
    end: usize,
    subframes: usize,
    ampdu: bool,
    wcid: u16,
    tid: u8,
    block_ack: bool,
}

#[derive(Debug)]
pub(super) struct Receiver {
    info: Ht20ReceiveInfo,
    own: [u8; 6],
    // Preparation remains inactive; only the complete bound HT/WMM/peer/
    // security receipt path activates it. Older tests may also exercise the
    // explicit model-only post-admission seam.
    pub(super) active: bool,
    pending: Option<Pending>,
    /// Released bursts, drained by the station with `take`.
    released: VecDeque<Complete>,
    /// The sequence number of an MPDU whose burst was discarded: its
    /// remaining hardware subframes are discarded with it.
    poisoned: Option<u16>,
    /// Rejected subframes and bursts, for `rx_drop` accounting.
    failures: u32,
}

#[derive(Debug)]
pub(super) struct Complete {
    pub frames: VecDeque<Vec<u8>>,
    pub replay: Option<Replay>,
    /// The QoS TID and sequence number of the original MPDU.
    pub tid: u8,
    pub sequence: u16,
    /// The MPDU belongs to the TID's recipient BA reorder buffer.
    pub block_ack: bool,
}

impl Receiver {
    pub(super) fn prepare(info: RadioInfo, bss: &ScanBss) -> Result<Self, Error> {
        Self::prepare_with_streams(info, bss, 1)
    }
    pub(super) fn prepare_with_streams(
        info: RadioInfo,
        bss: &ScanBss,
        rx_streams: u8,
    ) -> Result<Self, Error> {
        if !info.capabilities.phy.ht
            || info.capabilities.phy.spatial_streams == 0
            || !(1..=2).contains(&rx_streams)
            || rx_streams > info.capabilities.phy.spatial_streams
            || bss.bssid == [0; 6]
            || bss.bssid[0] & 1 != 0
            || bss.bssid == info.capabilities.mac
            || bss.capability & 3 != 1
            || bss.beacon_interval == 0
            || bss.information_elements.len() > 2048
            || crate::mt7921::channel::band(bss.channel)
                .is_none_or(|band| info.capabilities.phy.bands & band.capability() == 0)
        {
            return Err(Error::InvalidIdentity);
        }
        let mut ies = bss.information_elements.as_slice();
        let (mut ht, mut operation) = (None, None);
        while !ies.is_empty() {
            let header = ies.get(..2).ok_or(Error::Bounds)?;
            let body = ies
                .get(2..2 + usize::from(header[1]))
                .ok_or(Error::Bounds)?;
            match header[0] {
                45 => {
                    if ht.is_some() || body.len() != 26 {
                        return Err(Error::Bounds);
                    }
                    ht = Some(body);
                }
                61 => {
                    if operation.is_some() || body.len() != 22 || body[0] != bss.channel {
                        return Err(Error::Bounds);
                    }
                    operation = Some(body);
                }
                _ => {}
            }
            ies = &ies[2 + body.len()..];
        }
        let ht = ht.ok_or(Error::UnsupportedFirmware)?;
        let operation = operation.ok_or(Error::UnsupportedFirmware)?;
        // Rate/NSS do not change the native MSDU layout. The typed5GHz
        // HT/VHT companion can promise RX2 after actual NIC qualification.
        // Take that bound from the completed typed profile: received_ies()
        // is intentionally a sanitized HT pair, not the original VHT offer.
        // Older standalone preparation retains its first-stream bound.
        if ht[3] == 0
            || rx_streams == 1 && operation[7] != 0
            || operation[8..].iter().any(|&byte| byte != 0)
        {
            return Err(Error::UnsupportedFirmware);
        }
        Ok(Self {
            info: Ht20ReceiveInfo {
                peer: bss.bssid,
                channel: bss.channel,
                receive_mcs: 0xff,
                max_amsdu_bytes: MAX_BYTES as u16,
            },
            own: info.capabilities.mac,
            active: false,
            pending: None,
            released: VecDeque::new(),
            poisoned: None,
            failures: 0,
        })
    }

    pub(super) fn info(&self) -> Ht20ReceiveInfo {
        self.info
    }
    /// A receive fence or a rejected frame of the held MPDU: discard the
    /// held and any undrained released burst. The held MPDU's remaining
    /// subframes are discarded with it.
    pub(super) fn clear(&mut self) {
        self.discard(None);
        self.released.clear();
    }
    fn discard(&mut self, sequence: Option<u16>) {
        if let Some(pending) = self.pending.take() {
            self.poisoned = Some(pending.sequence);
        } else if sequence.is_some() {
            self.poisoned = sequence;
        }
    }
    /// The association followed its AP to `channel` (a channel switch).
    pub(super) fn retune(&mut self, channel: u8) {
        self.info.channel = channel;
        self.pending = None;
        self.released.clear();
        self.poisoned = None;
    }
    pub(super) fn matches(&self, own: [u8; 6], peer: [u8; 6], channel: u8) -> bool {
        self.active && self.own == own && self.info.peer == peer && self.info.channel == channel
    }

    /// The oldest released burst.
    pub(super) fn take(&mut self) -> Option<Complete> {
        self.released.pop_front()
    }
    /// Subframes and bursts rejected since the last call (drop accounting).
    pub(super) fn take_failures(&mut self) -> u32 {
        core::mem::take(&mut self.failures)
    }

    /// mt76_rx_release_burst: a frame that is not an A-MSDU subframe ends
    /// the held burst, which is released as received (also without its
    /// last subframe). Whether a burst became available to `take`.
    pub(super) fn release(&mut self) -> bool {
        self.poisoned = None;
        let Some(pending) = self.pending.take() else {
            return false;
        };
        self.finish(pending)
    }
    /// Release a burst held for `MAX_AGE_NS` without a successor frame.
    pub(super) fn release_expired(&mut self, now: u64) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|pending| now.saturating_sub(pending.started) >= MAX_AGE_NS)
            && self.release()
    }

    /// mt76_rx_release_amsdu + ieee80211_amsdu_to_8023s over the burst.
    /// A bad subframe (including an RFC1042-looking first DA) drops it.
    fn finish(&mut self, mut pending: Pending) -> bool {
        pending.wire.truncate(pending.end);
        let receiver: [u8; 6] = pending.header[4..10].try_into().unwrap();
        let Ok(frames) = narf_wireless::amsdu::decode(&pending.wire, self.own, receiver) else {
            self.failures += 1;
            return false;
        };
        self.released.push_back(Complete {
            frames: frames.into_iter().collect(),
            replay: pending.replay,
            tid: pending.header[24] & 15,
            sequence: pending.sequence,
            block_ack: pending.block_ack,
        });
        true
    }

    pub(super) fn observe(&mut self, native: &NativeRx<'_>, floor: Option<u64>, now: u64) -> bool {
        self.observe_with_ba(native, floor, now, false)
    }
    /// Add one hardware-deaggregated subframe. `block_ack`: the MPDU goes
    /// through its TID's reorder buffer. A completed or displaced burst is
    /// queued for `take`. False when the subframe was rejected; the held
    /// burst of its MPDU is discarded with it.
    pub(super) fn observe_with_ba(
        &mut self,
        native: &NativeRx<'_>,
        floor: Option<u64>,
        now: u64,
        block_ack: bool,
    ) -> bool {
        if self.observe_inner(native, floor, now, block_ack).is_err() {
            self.failures += 1;
            self.discard(sequence(native.frame));
            return false;
        }
        true
    }

    fn observe_inner(
        &mut self,
        native: &NativeRx<'_>,
        floor: Option<u64>,
        now: u64,
        block_ack: bool,
    ) -> Result<(), ()> {
        if !self.active || native.channel != self.info.channel || !matches!(native.amsdu, 1..=3) {
            return Err(());
        }
        let frame = native.frame;
        let first = native.amsdu == 3;
        let sequence = sequence(frame);
        // mt76_rx_release_burst: a new first subframe or another sequence
        // number releases the held burst before this subframe is added.
        if self.pending.as_ref().is_some_and(|pending| {
            first
                || Some(pending.sequence) != sequence
                || now.saturating_sub(pending.started) >= MAX_AGE_NS
        }) {
            self.release();
        }
        let sequence = sequence.ok_or(())?;
        if self.pending.is_none() {
            // The rest of a discarded MPDU; a new first subframe or MPDU
            // (Linux also starts a burst at a middle or last subframe)
            // ends the discard.
            if !first && self.poisoned == Some(sequence) {
                return Err(());
            }
            self.poisoned = None;
        }
        let fc = u16::from_le_bytes([frame[0], frame[1]]);
        // The Order bit adds HT Control; four addresses are not FromDS-only.
        let header = frame.get(..data_header_len(fc)).ok_or(())?;
        // QoS Data from the AP (FromDS only, unfragmented) to this station,
        // with A-MSDU Present (QoS Control follows the three addresses).
        if header[0] != 0x88
            || fc & 0x0700 != 0x0200
            || header[22] & 15 != 0
            || header[4..10] != self.own
            || header[10..16] != self.info.peer
            || header[16..22] == [0; 6]
            || header[16] & 1 != 0
            || header[24] & 0x80 == 0
        {
            return Err(());
        }
        let protected = fc & 0x4000 != 0;
        let replay = match (native.ccmp, floor) {
            (Some(ccmp), Some(floor)) if protected && ccmp.key_id == 0 && ccmp.pn > floor => {
                Some(Replay {
                    tid: usize::from(header[24] & 15),
                    pn: ccmp.pn,
                })
            }
            (None, None) if !protected => None,
            _ => return Err(()),
        };
        // Linux moves the native header over the two hardware padding bytes
        // that follow it before stripping them; borrow the payload span.
        let bytes = frame.get(header.len() + 2..).ok_or(())?;
        let subheader = bytes.get(..14).ok_or(())?;
        let length = usize::from(u16::from_be_bytes([subheader[12], subheader[13]]));
        let extent = 14 + length;
        let padding = (4 - extent % 4) % 4;
        // The LLC/SNAP of each subframe, and the RFC1042-looking first DA
        // (ieee80211_amsdu_to_8023s), are checked when the burst converts.
        if length < 8
            || bytes.len() < extent
            || bytes.len() > extent + padding
            || subheader[0] & 1 == 0 && subheader[..6] != self.own
            || subheader[6..12] == [0; 6]
            || subheader[6] & 1 != 0
            || subheader[6..12] == self.own
        {
            return Err(());
        }
        let pending = self.pending.get_or_insert_with(|| Pending {
            header: header.to_vec(),
            sequence,
            replay,
            started: now,
            wire: Vec::new(),
            end: 0,
            subframes: 0,
            ampdu: native.ampdu,
            wcid: native.wcid,
            tid: native.tid,
            block_ack,
        });
        if pending.header != header
            || pending.replay != replay
            || pending.subframes >= MAX_SUBFRAMES
            || pending.ampdu != native.ampdu
            || pending.wcid != native.wcid
            || pending.tid != native.tid
            || pending.block_ack != block_ack
            || pending.wire.len() + extent > MAX_BYTES
        {
            return Err(());
        }
        pending
            .wire
            .try_reserve_exact(extent + padding)
            .map_err(|_| ())?;
        pending.wire.extend_from_slice(&bytes[..extent]);
        pending.end = pending.wire.len();
        // CONNAC2 may strip inter-subframe padding. Its uninterpreted
        // alignment bytes are reconstructed only in this logical plaintext
        // aggregate; native MAC/CCMP metadata and subframes stay unchanged.
        pending.wire.resize(pending.end + padding, 0);
        pending.subframes += 1;
        // The last subframe releases the burst, a single-subframe A-MSDU
        // included.
        if native.amsdu == 1 {
            self.release();
        }
        Ok(())
    }
}

/// The 12-bit sequence number of an 802.11 MPDU.
fn sequence(frame: &[u8]) -> Option<u16> {
    frame
        .get(22..24)
        .map(|s| u16::from_le_bytes([s[0], s[1]]) >> 4)
}
