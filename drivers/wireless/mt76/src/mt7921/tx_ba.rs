// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/mediatek/mt76/. See LICENSES.md.

//! Independent fresh-peer originator agreements for TIDs0..7.
//! Linux mac80211/agg-tx.c and
//! mt76_connac_mcu.c::mt76_connac_mcu_{wtbl,sta}_ba_tlv (CONNAC2), or
//! mt7925/mcu.c::mt7925_mcu_sta_ba (CONNAC3).
use super::{scan::NativeRx, Error};
use crate::mt7921::vif_slots::Link;
use alloc::{vec, vec::Vec};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Fresh,
    Requested,
    Offered,
    Configuring,
    Active,
    Stopping,
    Fallback,
}
#[derive(Debug)]
pub(super) struct Agreement {
    phase: Phase,
    /// The last token used (`ampdu_mlme.dialog_token_allocator`).
    last_dialog: u8,
    dialog: u8,
    own: [u8; 6],
    peer: [u8; 6],
    channel: u8,
    window: u16,
    timeout: u16,
    activity: u64,
    published: bool,
    remote: bool,
    notify: bool,
    /// The response's A-MSDU-in-A-MPDU bit (mac80211 `tid_tx->amsdu`).
    amsdu: bool,
    tid: u8,
    ssn: u16,
    /// MT7925 (CONNAC3): the agreement is programmed with one UNI
    /// `STA_REC_BA` (`mt7925_mcu_uni_tx_ba`), never a WTBL TLV.
    uni: bool,
    /// Requests since the last accepted one (`ampdu_mlme.addba_req_num`).
    requests: u8,
    /// Time of the last request (`ampdu_mlme.last_addba_req_time`).
    requested_at: u64,
}
impl Default for Agreement {
    fn default() -> Self {
        Self {
            phase: Phase::Fresh,
            last_dialog: 0,
            dialog: 0,
            own: [0; 6],
            peer: [0; 6],
            channel: 0,
            window: 0,
            timeout: 0,
            activity: 0,
            published: false,
            remote: false,
            notify: false,
            amsdu: false,
            tid: 0,
            ssn: 0,
            uni: false,
            requests: 0,
            requested_at: 0,
        }
    }
}
impl Agreement {
    /// `ieee80211_start_tx_ba_session`: more than `HT_AGG_BURST_RETRIES`
    /// requests without success leave `HT_AGG_RETRIES_PERIOD` before the next,
    /// and more than `HT_AGG_MAX_RETRIES` end them for this connection.
    pub fn may_request(&self, now: u64) -> bool {
        const MAX_RETRIES: u8 = 15;
        const BURST_RETRIES: u8 = 3;
        const RETRIES_PERIOD_NS: u64 = 15_000_000_000;
        matches!(self.phase, Phase::Fresh | Phase::Fallback)
            && !self.published
            && !self.remote
            && self.requests <= MAX_RETRIES
            && (self.requests <= BURST_RETRIES
                || now.saturating_sub(self.requested_at) >= RETRIES_PERIOD_NS)
    }
    pub fn count_request(&mut self, now: u64) {
        self.requests = self.requests.saturating_add(1);
        self.requested_at = now;
    }
    /// No more requests on this connection.
    pub fn give_up(&mut self) {
        self.requests = u8::MAX;
    }
    pub fn begin_connection(&mut self) -> bool {
        if self.published || self.remote {
            return false;
        }
        self.phase = Phase::Fresh;
        self.ssn = 0;
        self.dialog = 0;
        self.window = 0;
        self.timeout = 0;
        self.notify = false;
        self.amsdu = false;
        true
    }
    pub fn start(&mut self, own: [u8; 6], peer: [u8; 6], channel: u8) -> Result<(), Error> {
        if self.phase != Phase::Fresh || self.published {
            return Err(Error::Busy);
        }
        // `ieee80211_tx_ba_session_handle_start`: the token is a `u8` that
        // wraps, so a long connection never runs out of requests.
        self.last_dialog = self.last_dialog.wrapping_add(1);
        self.dialog = self.last_dialog;
        self.own = own;
        self.peer = peer;
        self.channel = channel;
        self.phase = Phase::Requested;
        self.remote = true;
        Ok(())
    }
    pub fn restart(
        &mut self,
        own: [u8; 6],
        peer: [u8; 6],
        channel: u8,
        ssn: u16,
    ) -> Result<(), Error> {
        if ssn >= 4096 {
            return Err(Error::Bounds);
        }
        if !self.begin_connection() {
            return Err(Error::Busy);
        }
        self.start(own, peer, channel)?;
        self.ssn = ssn;
        Ok(())
    }
    /// The request is out and its answer is still to come.
    pub fn requested(&self) -> bool {
        self.phase == Phase::Requested
    }
    pub fn offered(&self) -> bool {
        self.phase == Phase::Offered
    }
    pub fn abandoned(&self) -> bool {
        self.phase == Phase::Fallback
    }
    pub fn active(&self) -> bool {
        self.phase == Phase::Active
    }
    pub fn published(&self) -> bool {
        self.published
    }
    /// Whether the active agreement permits A-MSDU inside the A-MPDU.
    pub fn amsdu(&self) -> bool {
        self.amsdu
    }
    pub fn remote(&self) -> bool {
        self.remote
    }
    pub fn capacity(&self) -> usize {
        usize::from(self.window).min(crate::mt7921::packet_tx::PIPELINE)
    }
    pub fn request(&self) -> Vec<u8> {
        let mut frame = self.action(33, 0);
        frame[26] = self.dialog;
        // Source HT compatibility window64. Fresh TIDs use SSN0; a
        // restart uses only the completed native sample's next sequence,
        // independently of the native TX_OPERATIONAL field (still SN0).
        frame[27..29].copy_from_slice(&(0x1003 | u16::from(self.tid) << 2).to_le_bytes());
        frame[31..33].copy_from_slice(&(self.ssn << 4).to_le_bytes());
        frame
    }
    fn action(&self, length: usize, action: u8) -> Vec<u8> {
        let mut frame = vec![0; length];
        frame[0] = 0xd0;
        frame[4..10].copy_from_slice(&self.peer);
        frame[10..16].copy_from_slice(&self.own);
        frame[16..22].copy_from_slice(&self.peer);
        frame[24..26].copy_from_slice(&[3, action]);
        frame
    }
    /// The originator DELBA for a locally stopped session. mac80211 sends it
    /// from `ieee80211_stop_tx_ba_cb` with WLAN_REASON_QSTA_NOT_USE (37) for
    /// every local stop: inactivity, an ADDBA response timeout or teardown.
    pub fn delba(&self) -> Vec<u8> {
        const WLAN_REASON_QSTA_NOT_USE: u16 = 37;
        let mut frame = self.action(30, 2);
        frame[26..28].copy_from_slice(&(u16::from(self.tid) << 12 | 0x0800).to_le_bytes());
        frame[28..30].copy_from_slice(&WLAN_REASON_QSTA_NOT_USE.to_le_bytes());
        frame
    }
    /// `peer_wcid` is the owning link's AP WCID (Linux `wcid->idx`).
    pub fn receive(&mut self, native: &NativeRx<'_>, peer_wcid: u16) -> bool {
        let frame = native.frame;
        if native.wcid != peer_wcid
            || native.channel != self.channel
            || native.ccmp.is_some()
            || native.ampdu
            || native.amsdu != 0
            || frame.len() < 26
            || frame[0] != 0xd0
            || frame[1] & 0xc7 != 0
            || frame[22] & 15 != 0
            || frame[4..10] != self.own
            || frame[10..16] != self.peer
            || frame[16..22] != self.peer
            || frame[24] != 3
        {
            return false;
        }
        // An HE peer's answer ends with the ADDBA Extension element.
        if frame[25] == 1 && frame.len() >= 33 {
            let parameters = u16::from_le_bytes([frame[29], frame[30]]);
            if parameters >> 2 & 15 != u16::from(self.tid) {
                return false;
            }
            if self.phase != Phase::Requested || frame[26] != self.dialog {
                return true;
            }
            let window = parameters >> 6;
            if frame[27..29] != [0, 0] {
                self.remote = false;
                self.phase = Phase::Fallback;
                return true;
            }
            if parameters & 2 != 2 || !(1..=64).contains(&window) {
                self.phase = Phase::Fallback;
                return true;
            }
            // agg-tx.c ieee80211_process_addba_resp keeps the responder's
            // A-MSDU bit; mt7921_mcu_uni_tx_ba clears wcid->amsdu without it.
            self.amsdu = parameters & 1 != 0;
            self.window = window;
            self.timeout = u16::from_le_bytes([frame[31], frame[32]]);
            self.phase = Phase::Offered;
            return true;
        }
        if frame[25] == 2
            && frame.len() >= 30
            && u16::from_le_bytes([frame[26], frame[27]]) == u16::from(self.tid) << 12
            && frame[28..30] != [0, 0]
        {
            // The recipient initiates this DELBA; an originator DELBA belongs
            // to the independent recipient RX BA owner instead.
            self.remote = false;
            if self.published {
                self.stop(false);
            } else if self.phase != Phase::Fresh {
                self.phase = Phase::Fallback;
            }
            return true;
        }
        false
    }
    pub fn configuring(&mut self) {
        self.phase = Phase::Configuring;
        self.published = true;
    }
    pub fn activate(&mut self, now: u64) -> Result<(), Error> {
        if self.phase != Phase::Configuring || !self.published {
            return Err(Error::Busy);
        }
        self.phase = Phase::Active;
        self.activity = now;
        self.requests = 0;
        Ok(())
    }
    pub fn touch(&mut self, now: u64) {
        if self.active() {
            self.activity = now;
        }
    }
    fn expired(&self, now: u64) -> bool {
        self.active()
            && self.timeout != 0
            && now.saturating_sub(self.activity) >= u64::from(self.timeout) * 1_024_000
    }
    pub fn pending(&self, now: u64) -> bool {
        self.phase == Phase::Stopping || self.expired(now)
    }
    /// When [`Self::pending`] next turns true without traffic: now for a
    /// stopping agreement, else its inactivity timeout (`session_timer`).
    pub fn next_deadline(&self) -> Option<u64> {
        if self.phase == Phase::Stopping {
            Some(0)
        } else if self.active() && self.timeout != 0 {
            Some(
                self.activity
                    .saturating_add(u64::from(self.timeout) * 1_024_000),
            )
        } else {
            None
        }
    }
    pub fn tick(&mut self, now: u64) {
        if self.expired(now) {
            self.stop(true);
        }
    }
    pub fn stop(&mut self, notify: bool) {
        self.phase = Phase::Stopping;
        self.notify = notify;
    }
    pub fn notify(&self) -> bool {
        self.notify
    }
    pub fn abandon(&mut self) {
        self.phase = Phase::Fallback;
    }
    pub fn fallback(&mut self) {
        self.phase = Phase::Fallback;
        self.published = false;
        self.remote = false;
        self.notify = false;
    }
    pub fn fence(&mut self) {
        if self.published || self.remote {
            self.stop(false);
        } else {
            self.phase = Phase::Fallback;
        }
    }
    pub fn reset_after_quiescence(&mut self) {
        self.published = false;
        self.remote = false;
        self.fallback();
    }
    /// Linux `mt76_connac_mcu_alloc_sta_req`: `bss_idx = mvif->idx`,
    /// `wlan_idx` = the link's peer WCID, `muar_idx = omac_idx`.
    pub fn wtbl(&self, link: Link, enable: bool) -> Vec<u8> {
        let mut out = vec![0; 48];
        out[..20].copy_from_slice(&[0, 1, 1, 0, 1, 0, 0, 0, 13, 0, 40, 0, 1, 2, 1, 0, 0, 0, 0, 0]);
        out[0] = link.bss();
        out[1] = link.peer();
        out[5] = link.omac();
        // alloc_wtbl_req receives the same WCID as alloc_sta_req; its
        // nested wlan_idx_lo must name this link's peer too.
        out[12] = link.peer();
        out[20..26].copy_from_slice(&[8, 0, 28, 0, 0, 1]);
        out[24] = self.tid;
        // mac80211's TX_OPERATIONAL callback has native SN0; no guessed
        // midstream hardware sequence or CONNAC1 window-index programming.
        out[30] = u8::from(enable);
        if enable {
            out[32..34].copy_from_slice(&self.window.to_le_bytes());
        }
        out
    }
    /// Select the radio's BA record format: `true` for an MT7925
    /// (CONNAC3) radio (`crate::mt7921::mlo::is_connac3`).
    pub fn set_uni(&mut self, uni: bool) {
        self.uni = uni;
    }
    /// The firmware records for TX_OPERATIONAL (`enable`) or a TX stop, in
    /// send order. CONNAC2 (mt7921_mcu_uni_tx_ba -> mt76_connac_mcu_sta_ba):
    /// WTBL_SET/WTBL_BA, then STA_REC_BA. CONNAC3 (mt7925_mcu_uni_tx_ba ->
    /// mt7925_mcu_sta_ba, mt7925/mcu.c:625-668): exactly one STA_REC_UPDATE
    /// carrying the 16-byte `sta_rec_ba_uni` and no WTBL TLV.
    pub fn records(&self, link: Link, enable: bool) -> Result<Vec<Vec<u8>>, Error> {
        if self.uni {
            Ok(vec![self.uni_record(link, enable)?])
        } else {
            Ok(vec![self.wtbl(link, enable), self.station(link, enable)])
        }
    }
    /// `mt7925_mcu_sta_ba(tx = true)`. agg-tx.c builds the TX_OPERATIONAL
    /// params with `ssn = 0`, `buf_size = tid_tx->buf_size` and
    /// `amsdu = tid_tx->amsdu`; every TX stop (`___ieee80211_stop_tx_ba_session`)
    /// has `buf_size = 0`, `amsdu = false`, `ssn = 0`.
    pub fn uni_record(&self, link: Link, enable: bool) -> Result<Vec<u8>, Error> {
        crate::mt7925::mcu::build_uni_tx_ba_req(
            link.bss(),
            u16::from(link.peer()),
            link.omac(),
            self.tid,
            enable && self.amsdu,
            enable,
            0,
            if enable { self.window } else { 0 },
        )
        .ok_or(Error::Bounds)
    }
    pub fn station(&self, link: Link, enable: bool) -> Vec<u8> {
        let mut out = vec![0; 20];
        out[..14].copy_from_slice(&[0, 1, 1, 0, 1, 0, 0, 0, 6, 0, 12, 0, 0, 1]);
        out[0] = link.bss();
        out[1] = link.peer();
        out[5] = link.omac();
        out[12] = self.tid;
        // mt76_connac_mcu_sta_ba_tlv: ba->amsdu = params->amsdu.
        out[14] = u8::from(enable && self.amsdu);
        out[15] = if enable { 1 << self.tid } else { 0 };
        if enable {
            out[18..20].copy_from_slice(&self.window.to_le_bytes());
        }
        out
    }
}

/// Per-TID protocol/native-record lifetime. Every response binds its TID, and
/// each request of a TID has the next dialog token, across peers too.
#[derive(Debug)]
pub(super) struct Owner {
    agreements: [Agreement; 8],
}
impl Default for Owner {
    fn default() -> Self {
        Self {
            agreements: core::array::from_fn(|tid| Agreement {
                tid: tid as u8,
                ..Agreement::default()
            }),
        }
    }
}
impl Owner {
    pub fn get(&self, tid: u8) -> Result<&Agreement, Error> {
        self.agreements.get(usize::from(tid)).ok_or(Error::Bounds)
    }
    pub fn get_mut(&mut self, tid: u8) -> Result<&mut Agreement, Error> {
        self.agreements
            .get_mut(usize::from(tid))
            .ok_or(Error::Bounds)
    }
    pub fn begin_connection(&mut self) -> bool {
        if self.published() || self.remote() {
            return false;
        }
        self.agreements.iter_mut().all(|agreement| {
            agreement.requests = 0;
            agreement.begin_connection()
        })
    }
    pub fn active(&self) -> bool {
        self.active_tid(0)
    }
    pub fn amsdu(&self) -> bool {
        self.amsdu_tid(0)
    }
    pub fn active_tid(&self, tid: u8) -> bool {
        self.get(tid).is_ok_and(Agreement::active)
    }
    pub fn published(&self) -> bool {
        self.agreements.iter().any(Agreement::published)
    }
    pub fn remote(&self) -> bool {
        self.agreements.iter().any(Agreement::remote)
    }
    pub fn pending(&self, now: u64) -> bool {
        self.agreements.iter().any(|a| a.pending(now))
    }
    pub fn next_deadline(&self) -> Option<u64> {
        self.agreements
            .iter()
            .filter_map(Agreement::next_deadline)
            .min()
    }
    pub fn capacity(&self) -> usize {
        self.agreements
            .iter()
            .filter(|a| a.active())
            .map(Agreement::capacity)
            .min()
            .unwrap_or(crate::mt7921::packet_tx::PIPELINE)
    }
    pub fn amsdu_tid(&self, tid: u8) -> bool {
        self.get(tid).is_ok_and(Agreement::amsdu)
    }
    pub fn receive(&mut self, native: &NativeRx<'_>, peer_wcid: u16) -> bool {
        self.agreements
            .iter_mut()
            .any(|a| a.receive(native, peer_wcid))
    }
    pub fn touch_tid(&mut self, tid: u8, now: u64) {
        if let Ok(a) = self.get_mut(tid) {
            a.touch(now);
        }
    }
    pub fn fence(&mut self) {
        self.agreements.iter_mut().for_each(Agreement::fence);
    }
    pub fn tick(&mut self, now: u64) {
        self.agreements.iter_mut().for_each(|a| a.tick(now));
    }
    pub fn reset_after_quiescence(&mut self) {
        self.agreements
            .iter_mut()
            .for_each(Agreement::reset_after_quiescence);
    }
    // TID0 adapters retain the original diagnostic/test API.
    pub fn start(&mut self, own: [u8; 6], peer: [u8; 6], channel: u8) -> Result<(), Error> {
        self.agreements[0].start(own, peer, channel)
    }
    pub fn fallback(&mut self) {
        self.agreements[0].fallback();
    }
}
