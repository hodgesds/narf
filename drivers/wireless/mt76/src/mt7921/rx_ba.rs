// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/mediatek/mt76/. See LICENSES.md.

//! Bounded recipient BA protocol/reorder owner. Source: Linux mt76/agg-rx.c,
//! mt76_connac_mcu.{c,h}, mt7921/mcu.c, mt7925/mcu.c; mac80211/agg-rx.c;
//! IEEE ADDBA/DELBA/compressed BAR.
use super::Error;
use crate::mt7921::vif_slots::Link;
use alloc::{collections::VecDeque, vec, vec::Vec};

pub(super) const TIDS: usize = 8; // Native STA_REC_BA.ba_en is one octet.

// CONNAC2 WTBL/STA_REC_BA carry the actual16-bit window, without CONNAC1's
// discrete range index. mac80211 agg-rx.c bounds a non-HE peer at
// IEEE80211_MAX_AMPDU_BUF_HT (64) and an HE peer at IEEE80211_MAX_AMPDU_BUF_HE
// (256, also mt792x's max_rx_aggregation_subframes); EHT/MLO is not admitted.
pub(super) const HT_WINDOW: u16 = 64;
pub(super) const HE_WINDOW: u16 = crate::mt7921::he::MAX_AMPDU_BUF_HE;
/// mt792x_core.c `max_rx_aggregation_subframes = IEEE80211_MAX_AMPDU_BUF_HE`.
const DRIVER_WINDOW: u16 = HE_WINDOW;
const MAX_WINDOW: u16 = HE_WINDOW;
const MAX_READY: usize = TIDS * MAX_WINDOW as usize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Request {
    pub dialog: u8,
    pub tid: u8,
    pub ssn: u16,
    pub window: u16,
    pub timeout: u16,
    pub amsdu: bool,
    /// MT7925 (CONNAC3): this agreement is programmed with one UNI
    /// `STA_REC_BA` (`mt7925_mcu_uni_rx_ba`), never a WTBL TLV. Set by
    /// the station from its radio, not parsed from the frame.
    pub uni: bool,
    /// The answer to an HE peer ends with this ADDBA Extension data.
    pub ext: Option<u8>,
}
/// `ieee80211_add_addbaext`: the answer permits no fragments in the A-MPDU,
/// unless the request's own element does not set that bit.
pub(super) fn answer_extension(request: &[u8]) -> u8 {
    const NO_FRAG: u8 = 1;
    let mut elements = request.get(33..).unwrap_or(&[]);
    while let [id, length, rest @ ..] = elements {
        let Some(body) = rest.get(..usize::from(*length)) else {
            break;
        };
        if *id == EID_ADDBA_EXT {
            return match body.first() {
                None | Some(0) => NO_FRAG,
                Some(data) => NO_FRAG & data,
            };
        }
        elements = &rest[body.len()..];
    }
    NO_FRAG
}
/// `WLAN_EID_ADDBA_EXT`.
pub(super) const EID_ADDBA_EXT: u8 = 159;
impl Request {
    /// `limit` is the peer's mac80211 `max_buf_size`: `HE_WINDOW` for a
    /// negotiated HE peer, otherwise `HT_WINDOW`.
    pub fn parse(frame: &[u8], limit: u16) -> Option<Self> {
        if frame.len() < 33 || frame[24..26] != [3, 0] {
            return None;
        }
        let parameters = u16::from_le_bytes([frame[27], frame[28]]);
        let tid = ((parameters >> 2) & 15) as u8;
        let requested = parameters >> 6;
        let sequence = u16::from_le_bytes([frame[31], frame[32]]);
        if parameters & 2 == 0 || usize::from(tid) >= TIDS {
            return None;
        }
        if !matches!(limit, HT_WINDOW | HE_WINDOW) || requested > limit {
            return None; // Oversize: declined, see `oversize`.
        }
        // Zero selects max_buf_size; only then does mac80211 clamp to the
        // driver's max_rx_aggregation_subframes (mt792x: HE_WINDOW).
        let window = if requested == 0 { limit } else { requested }.min(DRIVER_WINDOW);
        Some(Self {
            dialog: frame[26],
            tid,
            ssn: sequence >> 4,
            window,
            timeout: u16::from_le_bytes([frame[29], frame[30]]),
            amsdu: parameters & 1 != 0,
            uni: false,
            ext: (limit == HE_WINDOW).then(|| answer_extension(frame)),
        })
    }
    /// mac80211 `__ieee80211_start_rx_ba_session` (agg-rx.c:337-357):
    /// after the TID check (REQUEST_DECLINED), `buf_size > max_buf_size`
    /// is declined with WLAN_STATUS_INVALID_QOS_PARAM, never clamped.
    pub fn oversize(frame: &[u8], limit: u16) -> bool {
        if frame.len() < 33 || frame[24..26] != [3, 0] {
            return false;
        }
        let parameters = u16::from_le_bytes([frame[27], frame[28]]);
        usize::from((parameters >> 2) & 15) < TIDS && parameters >> 6 > limit
    }
    pub fn response(self, own: [u8; 6], peer: [u8; 6]) -> Vec<u8> {
        let mut frame = action(own, peer, 33);
        frame[24..29].copy_from_slice(&[3, 1, self.dialog, 0, 0]);
        // Permit nested A-MSDU only when the actual request offers it; the
        // host still assembles/checks a whole MPDU before reorder/PN commit.
        frame[29..31].copy_from_slice(
            &(2 | u16::from(self.amsdu) | u16::from(self.tid) << 2 | self.window << 6)
                .to_le_bytes(),
        );
        frame[31..33].copy_from_slice(&self.timeout.to_le_bytes());
        if let Some(data) = self.ext {
            frame.extend_from_slice(&[EID_ADDBA_EXT, 1, data]);
        }
        frame
    }
    /// Linux `mt76_connac_mcu_alloc_sta_req`: `bss_idx = mvif->idx`,
    /// `wlan_idx` = the link's peer WCID, `muar_idx = omac_idx`.
    pub fn wtbl(self, link: Link, peer: [u8; 6], enable: bool) -> Vec<u8> {
        // STA_REC_UPDATE: one outer WTBL TLV, WTBL_SET, one WTBL_BA.
        let mut body = vec![0; 48];
        body[..8].copy_from_slice(&[link.bss(), link.peer(), 1, 0, 1, link.omac(), 0, 0]);
        body[8..20].copy_from_slice(&[13, 0, 40, 0, 1, 2, 1, 0, 0, 0, 0, 0]);
        // mt76_connac_mcu_alloc_wtbl_req uses this same peer WCID,
        // independently of the outer STA_REC_UPDATE WLAN index.
        body[12] = link.peer();
        body[20..24].copy_from_slice(&[8, 0, 28, 0]);
        body[24] = self.tid;
        body[25] = 2; // MT_BA_TYPE_RECIPIENT.
        body[32..34].copy_from_slice(&if enable { self.window } else { 0 }.to_le_bytes());
        body[34..40].copy_from_slice(&peer);
        body[40] = self.tid; // rst_ba_tid.
        body[42] = 1; // rst_ba_sel MAC_TID_MATCH=0; rst_ba_sb=1.
        body
    }
    pub fn station(self, link: Link, enable: bool) -> Vec<u8> {
        let mut body = vec![0; 20];
        body[..8].copy_from_slice(&[link.bss(), link.peer(), 1, 0, 1, link.omac(), 0, 0]);
        body[8..12].copy_from_slice(&[6, 0, 12, 0]); // STA_REC_BA.
        body[12] = self.tid;
        body[13] = 2;
        body[14] = u8::from(self.amsdu); // Source STA_REC_BA.amsdu, independently of enable.
        body[15] = if enable { 1 << self.tid } else { 0 };
        body[16..18].copy_from_slice(&self.ssn.to_le_bytes());
        body[18..20].copy_from_slice(&self.window.to_le_bytes());
        body
    }
    /// The firmware records for RX_START (`enable`) or RX_STOP, in send
    /// order. CONNAC2 (mt7921_mcu_uni_rx_ba -> mt76_connac_mcu_sta_ba):
    /// WTBL_SET/WTBL_BA, then STA_REC_BA. CONNAC3 (mt7925_mcu_uni_rx_ba ->
    /// mt7925_mcu_sta_ba, mt7925/mcu.c:625-679): exactly one
    /// STA_REC_UPDATE carrying the 16-byte `sta_rec_ba_uni`, no WTBL TLV.
    pub fn records(self, link: Link, peer: [u8; 6], enable: bool) -> Result<Vec<Vec<u8>>, Error> {
        if self.uni {
            Ok(vec![self.uni_record(link, enable)?])
        } else {
            Ok(vec![
                self.wtbl(link, peer, enable),
                self.station(link, enable),
            ])
        }
    }
    /// `mt7925_mcu_sta_ba(tx = false)`. mac80211 agg-rx.c builds RX_START
    /// with `amsdu = false`, `ssn = start_seq_num` and the clamped
    /// `buf_size`; RX_STOP with `amsdu = false`, `ssn = 0`, `buf_size = 0`.
    pub fn uni_record(self, link: Link, enable: bool) -> Result<Vec<u8>, Error> {
        crate::mt7925::mcu::build_uni_rx_ba_req(
            link.bss(),
            u16::from(link.peer()),
            link.omac(),
            self.tid,
            false,
            enable,
            if enable { self.ssn } else { 0 },
            if enable { self.window } else { 0 },
        )
        .ok_or(Error::Bounds)
    }
    /// The recipient DELBA for this agreement with `reason`.
    pub fn delba_reason(self, own: [u8; 6], peer: [u8; 6], reason: u16) -> Vec<u8> {
        let mut frame = action(own, peer, 30);
        frame[24..26].copy_from_slice(&[3, 2]);
        frame[26..28].copy_from_slice(&(u16::from(self.tid) << 12).to_le_bytes()); // Recipient, initiator=0.
        frame[28..30].copy_from_slice(&reason.to_le_bytes());
        frame
    }
}
fn action(own: [u8; 6], peer: [u8; 6], length: usize) -> Vec<u8> {
    let mut frame = vec![0; length];
    frame[0] = 0xd0;
    frame[4..10].copy_from_slice(&peer);
    frame[10..16].copy_from_slice(&own);
    frame[16..22].copy_from_slice(&peer);
    frame
}

#[derive(Debug)]
pub(super) struct Packet {
    pub sequence: u16,
    pub pn: Option<u64>,
    pub frames: VecDeque<Vec<u8>>,
    pub eapol: Option<Vec<u8>>,
    at: u64,
}
impl Packet {
    pub fn new(
        sequence: u16,
        pn: Option<u64>,
        frames: VecDeque<Vec<u8>>,
        eapol: Option<Vec<u8>>,
    ) -> Self {
        Self {
            sequence,
            pn,
            frames,
            eapol,
            at: 0,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Reserved,
    Active,
    Retiring,
}
#[derive(Debug)]
struct Agreement {
    request: Request,
    epoch: u64,
    phase: Phase,
    head: u16,
    /// mt76 `mt76_rx_tid.started`: set by the first subframe at or ahead
    /// of the head. Until then a subframe behind the head is delivered
    /// unreordered instead of dropped (agg-rx.c `mt76_rx_aggr_reorder`).
    started: bool,
    /// A new ADDBA (another dialog token, or one after a DELBA) that
    /// replaces this agreement once its local stop's firmware disable
    /// completes: agg-rx.c `__ieee80211_start_rx_ba_session` calls
    /// `__ieee80211_stop_rx_ba_session(.., tx = false)` and then RX_START.
    replacement: Option<Request>,
    slots: Vec<Option<Packet>>,
}
impl Agreement {
    fn new(request: Request, epoch: u64) -> Self {
        Self {
            request,
            epoch,
            phase: Phase::Reserved,
            head: request.ssn,
            started: false,
            replacement: None,
            slots: (0..request.window).map(|_| None).collect(),
        }
    }
}
/// Firmware work for one TID: program a reserved agreement (then answer
/// its ADDBA), or disable a retiring one. A TID has at most one queued job.
#[derive(Clone, Copy, Debug)]
pub(super) enum Work {
    Start(u8, u64),
    Stop(u8, u64),
}
#[derive(Debug)]
struct Ready {
    tid: u8,
    epoch: u64,
    packet: Packet,
}
#[derive(Debug)]
pub(super) struct Owner {
    epoch: u64,
    agreements: [Option<Agreement>; TIDS],
    work: VecDeque<Work>,
    ready: VecDeque<Ready>,
    /// mac80211 `sta->ampdu_mlme.unexpected_agg`: TIDs that already got a
    /// DELBA for aggregation without an agreement, until one activates.
    unexpected: u8,
}
impl Default for Owner {
    fn default() -> Self {
        Self {
            epoch: 1,
            agreements: core::array::from_fn(|_| None),
            work: VecDeque::new(),
            ready: VecDeque::new(),
            unexpected: 0,
        }
    }
}
impl Owner {
    /// Admit an ADDBA request (mac80211 `__ieee80211_start_rx_ba_session`
    /// with SUPPORTS_REORDERING_BUFFER, which mt76 sets). False declines it
    /// (WLAN_STATUS_REQUEST_DECLINED, or the caller's INVALID_QOS_PARAM).
    ///
    /// On a TID with a valid session (agg-rx.c:355-384) the same dialog
    /// token is an "updated AddBA Req": mt76 keeps no `tid_rx`, so it is
    /// declined and the session stays as it is. Another dialog token tears
    /// the old session down locally, with no DELBA, and accepts the new one
    /// with its own SSN and window.
    pub fn reserve(&mut self, request: Request) -> bool {
        if usize::from(request.tid) >= TIDS
            || request.window == 0
            || request.window > MAX_WINDOW
            || request.ssn >= 4096
            || self.epoch == u64::MAX
        {
            return false;
        }
        let epoch = self.epoch;
        let tid = request.tid;
        if let Some(previous) = self.agreements[usize::from(tid)].as_mut() {
            if previous.epoch != epoch {
                // Fenced: the old records are still being retired.
                return false;
            }
            match previous.phase {
                Phase::Reserved => {
                    // Nothing is programmed or answered yet; the queued Start
                    // takes whichever request is current when it runs.
                    if previous.request != request {
                        *previous = Agreement::new(request, epoch);
                    }
                    if !self
                        .work
                        .iter()
                        .any(|w| matches!(w, Work::Start(t, e) if *t == tid && *e == epoch))
                    {
                        self.work.push_back(Work::Start(tid, epoch));
                    }
                    return true;
                }
                Phase::Active if previous.request.dialog == request.dialog => return false,
                Phase::Active => {
                    previous.replacement = Some(request);
                    self.stop(tid);
                    return true;
                }
                Phase::Retiring => {
                    // mac80211 stops a session synchronously, so a request
                    // that follows its DELBA starts a new one.
                    previous.replacement = Some(request);
                    return true;
                }
            }
        }
        if self.work.len() >= 4 {
            return false;
        }
        self.agreements[usize::from(tid)] = Some(Agreement::new(request, epoch));
        self.work.push_back(Work::Start(tid, epoch));
        true
    }
    /// Firmware work is queued. mt76 has no recipient inactivity timer:
    /// with SUPPORTS_REORDERING_BUFFER mac80211 leaves
    /// `__ieee80211_start_rx_ba_session` before arming `session_timer`
    /// (agg-rx.c:386-394), so an idle agreement never retires itself.
    pub fn pending(&self, _now: u64) -> bool {
        !self.work.is_empty()
    }
    /// The earliest time [`Self::tick`] or [`Self::pending`] changes with
    /// no frame received: queued work or released frames (now), or a held
    /// frame's reorder release (mt76 `mt76_aggr_tid_to_timeo`: HZ/25 for
    /// TIDs 4..7, HZ/10 otherwise).
    pub fn next_deadline(&self) -> Option<u64> {
        if !self.work.is_empty() || !self.ready.is_empty() {
            return Some(0);
        }
        let mut next: Option<u64> = None;
        let mut at = |deadline: u64| next = Some(next.map_or(deadline, |n| n.min(deadline)));
        for (tid, a) in self.agreements.iter().enumerate() {
            let Some(a) = a
                .as_ref()
                .filter(|a| a.phase == Phase::Active && a.epoch == self.epoch)
            else {
                continue;
            };
            let reorder = if tid >= 4 { 40_000_000 } else { 100_000_000 };
            for packet in a.slots.iter().flatten() {
                at(packet.at.saturating_add(reorder));
            }
        }
        next
    }
    pub fn request(&self, tid: u8, epoch: u64) -> Option<Request> {
        self.agreements
            .get(usize::from(tid))?
            .as_ref()
            .filter(|a| a.epoch == epoch)
            .map(|a| a.request)
    }
    pub fn next(&mut self) -> Option<Work> {
        self.work.pop_front()
    }
    pub fn activate(&mut self, tid: u8, epoch: u64) -> bool {
        let Some(a) = self
            .agreements
            .get_mut(usize::from(tid))
            .and_then(Option::as_mut)
        else {
            return false;
        };
        if a.epoch != epoch || a.epoch != self.epoch || a.phase != Phase::Reserved {
            return false;
        }
        a.phase = Phase::Active;
        // agg-rx.c `__ieee80211_start_rx_ba_session`: a valid session
        // re-arms the one-shot DELBA for unexpected aggregation.
        self.unexpected &= !(1u8 << tid);
        true
    }
    /// mac80211 `ieee80211_rx_reorder_ampdu` (`rx.c`): a Block Ack policy
    /// subframe on `tid` with no agreement (`!agg_session_valid`) asks the
    /// originator to stop or set one up with one DELBA per TID
    /// (`test_and_set_bit(tid, unexpected_agg)`). True when the caller sends it.
    pub fn unexpected(&mut self, tid: u8) -> bool {
        if usize::from(tid) >= TIDS || self.owns(tid) {
            return false;
        }
        let bit = 1u8 << tid;
        let first = self.unexpected & bit == 0;
        self.unexpected |= bit;
        first
    }
    /// The recipient DELBA for aggregation on `tid` without an agreement:
    /// initiator 0 (recipient), WLAN_REASON_QSTA_REQUIRE_SETUP (38).
    pub fn unexpected_delba(tid: u8, own: [u8; 6], peer: [u8; 6]) -> Vec<u8> {
        let mut frame = action(own, peer, 30);
        frame[24..26].copy_from_slice(&[3, 2]);
        frame[26..28].copy_from_slice(&(u16::from(tid) << 12).to_le_bytes());
        frame[28..30].copy_from_slice(&38u16.to_le_bytes());
        frame
    }
    pub fn active(&self, tid: u8) -> bool {
        self.agreements
            .get(usize::from(tid))
            .and_then(Option::as_ref)
            .is_some_and(|a| a.phase == Phase::Active && a.epoch == self.epoch)
    }
    pub fn owns(&self, tid: u8) -> bool {
        self.agreements
            .get(usize::from(tid))
            .is_some_and(Option::is_some)
    }
    pub fn amsdu(&self, tid: u8) -> bool {
        self.active(tid)
            && self.agreements[usize::from(tid)]
                .as_ref()
                .is_some_and(|agreement| agreement.request.amsdu)
    }
    /// Stop `tid` locally: drop its held subframes (mt76
    /// `mt76_rx_aggr_shutdown`) and queue the firmware disable. No DELBA.
    pub fn stop(&mut self, tid: u8) {
        let Some(a) = self
            .agreements
            .get_mut(usize::from(tid))
            .and_then(Option::as_mut)
        else {
            return;
        };
        if a.phase == Phase::Retiring {
            return;
        }
        a.phase = Phase::Retiring;
        a.slots.iter_mut().for_each(|s| *s = None);
        self.ready.retain(|ready| ready.tid != tid);
        // One job per TID: this Stop replaces a still queued Start.
        self.work
            .retain(|w| !matches!(w, Work::Start(t, _) if *t == tid));
        self.work.push_back(Work::Stop(tid, a.epoch));
    }
    /// The firmware disabled `tid`'s agreement. A replacement request
    /// (another ADDBA during the stop) becomes a new reserved agreement
    /// whose Start follows at once, as mac80211's RX_STOP -> RX_START.
    pub fn finish_stop(&mut self, tid: u8, epoch: u64) {
        if self.request(tid, epoch).is_none() {
            return;
        }
        let replacement = self.agreements[usize::from(tid)]
            .take()
            .and_then(|a| a.replacement);
        if let Some(request) = replacement.filter(|_| epoch == self.epoch) {
            self.agreements[usize::from(tid)] = Some(Agreement::new(request, epoch));
            self.work.push_back(Work::Start(tid, epoch));
        }
    }
    pub fn fence(&mut self) {
        self.epoch = self.epoch.saturating_add(1);
        self.work.clear();
        self.ready.clear();
        for a in self.agreements.iter_mut().flatten() {
            a.phase = Phase::Retiring;
            a.replacement = None;
            a.slots.iter_mut().for_each(|s| *s = None);
        }
    }
    pub fn records(&self) -> Vec<(u8, u64, Request)> {
        self.agreements
            .iter()
            .flatten()
            .map(|a| (a.request.tid, a.epoch, a.request))
            .collect()
    }
    pub fn reset_after_quiescence(&mut self) {
        self.fence();
        self.agreements = core::array::from_fn(|_| None);
        self.unexpected = 0;
    }
    pub fn begin_connection(&mut self) -> bool {
        if self.agreements.iter().any(Option::is_some) || self.epoch == u64::MAX {
            return false;
        }
        self.fence();
        // A new association starts with a fresh `sta->ampdu_mlme`.
        self.unexpected = 0;
        true
    }
    fn distance(sequence: u16, head: u16) -> u16 {
        sequence.wrapping_sub(head) & 4095
    }
    fn release(a: &mut Agreement, ready: &mut VecDeque<Ready>) {
        let index = a.slots.iter().position(|slot| {
            slot.as_ref()
                .is_some_and(|packet| packet.sequence == a.head)
        });
        if let Some(packet) = index.and_then(|index| a.slots[index].take()) {
            if ready.len() < MAX_READY {
                ready.push_back(Ready {
                    tid: a.request.tid,
                    epoch: a.epoch,
                    packet,
                });
            }
        }
        a.head = (a.head + 1) & 4095;
    }
    fn advance(a: &mut Agreement, ready: &mut VecDeque<Ready>, target: u16) {
        let delta = Self::distance(target, a.head);
        if delta >= 2048 {
            return;
        }
        for _ in 0..delta.min(a.request.window) {
            Self::release(a, ready);
        }
        a.head = target;
    }
    fn contiguous(a: &mut Agreement, ready: &mut VecDeque<Ready>) {
        for _ in 0..a.request.window {
            if !a
                .slots
                .iter()
                .flatten()
                .any(|packet| packet.sequence == a.head)
            {
                break;
            }
            Self::release(a, ready);
        }
    }
    pub fn insert(&mut self, tid: u8, mut packet: Packet, now: u64) {
        if !self.active(tid) {
            return;
        }
        let a = self.agreements[usize::from(tid)].as_mut().unwrap();
        let delta = Self::distance(packet.sequence, a.head);
        // mt76_rx_aggr_reorder: before the session's first in-window
        // subframe (`!tid->started`) one behind the head is delivered as
        // it is, unreordered; it still meets the PN check after reorder.
        if !a.started {
            if delta >= 2048 {
                if self.ready.len() < MAX_READY {
                    self.ready.push_back(Ready {
                        tid,
                        epoch: a.epoch,
                        packet,
                    });
                }
                return;
            }
            a.started = true;
        }
        if delta >= 2048
            || a.slots
                .iter()
                .flatten()
                .any(|p| p.sequence == packet.sequence || packet.pn.is_some() && p.pn == packet.pn)
            || self
                .ready
                .iter()
                .any(|p| p.tid == tid && packet.pn.is_some() && p.packet.pn == packet.pn)
        {
            return;
        }
        if delta >= a.request.window {
            Self::advance(
                a,
                &mut self.ready,
                packet
                    .sequence
                    .wrapping_sub(a.request.window)
                    .wrapping_add(1)
                    & 4095,
            );
        }
        // Sequence modulo window aliases different live SNs when an
        // arbitrary negotiated window crosses4095->0. Store the exact SN
        // in one of at most64 independent slots instead.
        let Some(slot) = a.slots.iter_mut().find(|slot| slot.is_none()) else {
            return;
        };
        packet.at = now;
        *slot = Some(packet);
        Self::contiguous(a, &mut self.ready);
    }
    pub fn bar(&mut self, tid: u8, ssn: u16) {
        if !self.active(tid) {
            return;
        }
        let a = self.agreements[usize::from(tid)].as_mut().unwrap();
        Self::advance(a, &mut self.ready, ssn);
        Self::contiguous(a, &mut self.ready);
    }
    /// Release held subframes whose reorder timeout passed. True when an
    /// agreement retired, which never happens here since mt76 has no
    /// recipient session timer (see [`Self::pending`]); callers keep the
    /// flag to clear partial aggregate state on a retirement.
    pub fn tick(&mut self, now: u64) -> bool {
        for tid in 0..TIDS {
            if !self.active(tid as u8) {
                continue;
            }
            let a = self.agreements[tid].as_mut().unwrap();
            let timeout = if tid >= 4 { 40_000_000 } else { 100_000_000 };
            let mut target = None;
            for offset in 0..a.request.window {
                let sequence = (a.head + offset) & 4095;
                if a.slots.iter().flatten().any(|packet| {
                    packet.sequence == sequence && now.saturating_sub(packet.at) >= timeout
                }) {
                    target = Some((sequence + 1) & 4095);
                }
            }
            if let Some(target) = target {
                Self::advance(a, &mut self.ready, target);
                Self::contiguous(a, &mut self.ready);
            }
        }
        false
    }
    pub fn pop(&mut self) -> Option<(u8, Packet)> {
        while let Some(ready) = self.ready.pop_front() {
            if ready.epoch == self.epoch && self.active(ready.tid) {
                return Some((ready.tid, ready.packet));
            }
        }
        None
    }
}
