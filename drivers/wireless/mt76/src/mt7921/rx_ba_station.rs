// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/mediatek/mt76/. See LICENSES.md.

//! Native recipient BA control receipts. Linux mt7921_mcu_uni_rx_ba calls
//! mt76_connac_mcu_sta_ba: WTBL_SET/WTBL_BA first, then STA_REC_BA; on
//! MT7925 mt7925_mcu_uni_rx_ba sends one UNI STA_REC_BA (no WTBL).
use super::{ba, scan::NativeRx, station::Command, Backend, Error, Session, State};
use alloc::vec;

impl<B: Backend> Session<B> {
    /// A unicast A-MPDU subframe from the AP on `tid` with no active
    /// recipient agreement; `qos` is its first QoS control octet. mt76
    /// delivers it unreordered (`mt76_rx_aggr_reorder`), and mac80211
    /// `ieee80211_rx_reorder_ampdu` answers a Block Ack policy subframe on a
    /// TID with no session with one recipient DELBA
    /// (WLAN_REASON_QSTA_REQUIRE_SETUP) per TID until a session starts, so
    /// the originator stops aggregating or negotiates again.
    pub(super) fn unexpected_aggregate(&mut self, tid: u8, qos: u8, own: [u8; 6], peer: [u8; 6]) {
        const IEEE80211_QOS_CTL_ACK_POLICY_MASK: u8 = 0x60;
        const IEEE80211_QOS_CTL_ACK_POLICY_BLOCKACK: u8 = 0x60;
        if qos & IEEE80211_QOS_CTL_ACK_POLICY_MASK != IEEE80211_QOS_CTL_ACK_POLICY_BLOCKACK {
            return;
        }
        self.without_agreement(tid, own, peer);
    }
    fn without_agreement(&mut self, tid: u8, own: [u8; 6], peer: [u8; 6]) {
        if self.station.control_pending.len() < 4 && self.station.rx_ba.unexpected(tid) {
            self.station
                .control_pending
                .push_back(ba::Owner::unexpected_delba(tid, own, peer));
        }
    }

    /// Process only this AP's exact, unfragmented native action/BAR profile.
    pub(super) fn receive_ba_control(
        &mut self,
        native: &NativeRx<'_>,
        own: [u8; 6],
        peer: [u8; 6],
    ) -> bool {
        let peer_wcid = u16::from(self.station.link.peer());
        if self.station.tx_ba.receive(native, peer_wcid) {
            return true;
        }
        if self.station.ht20_profile.is_none() || native.ccmp.is_some() || native.wcid != peer_wcid
        {
            return false;
        }
        let frame = native.frame;
        if frame.len() == 20
            && frame[0] == 0x84
            && frame[1] & 0xc7 == 0
            && frame[4..10] == own
            && frame[10..16] == peer
        {
            let control = u16::from_le_bytes([frame[16], frame[17]]);
            let sequence = u16::from_le_bytes([frame[18], frame[19]]);
            if control & 0x0ffe == 4 && sequence & 15 == 0 {
                let tid = (control >> 12) as u8;
                self.station.rx_ba.bar(tid, sequence >> 4);
                // ieee80211_rx_h_ctrl: without a session, one DELBA as for data.
                self.without_agreement(tid, own, peer);
            }
            return true;
        }
        let Some(header) = frame.get(..26) else {
            return false;
        };
        if header[0] != 0xd0
            || header[1] & 0xc7 != 0
            || header[22] & 15 != 0
            || header[4..10] != own
            || header[10..16] != peer
            || header[16..22] != peer
            || header[24] != 3
        {
            return false;
        }
        // Elements, such as ADDBA Extension, may follow the fixed fields.
        if header[25] == 0 && frame.len() >= 33 {
            let limit = if self.station.he_profile.is_some() {
                ba::HE_WINDOW
            } else {
                ba::HT_WINDOW
            };
            // The record format follows the association's radio, as the join
            // path's own MCU records do; outside Associated (a control pass
            // or scan holding the session) the probed firmware decides.
            let uni = match self.state {
                State::Associated { info, .. } => crate::mt7921::mlo::is_connac3(info),
                _ => self.firmware.connac3,
            };
            if ba::Request::parse(frame, limit)
                .is_some_and(|r| self.station.rx_ba.reserve(ba::Request { uni, ..r }))
            {
                return true;
            }
            // agg-rx.c __ieee80211_start_rx_ba_session: a delayed policy needs
            // both HT DELAY_BA and the S1G HT_DELAYED_BA capability, so a
            // non-S1G CONNAC2 peer is always refused with INVALID_QOS_PARAM
            // (38), as is a buffer size above max_buf_size (64 HT / 256 HE);
            // other refusals are REQUEST_DECLINED (37). The response always
            // carries the immediate policy (policy argument 1).
            let status = if frame[27] & 2 == 0 || ba::Request::oversize(frame, limit) {
                38
            } else {
                37
            };
            if self.station.control_pending.len() < 4 {
                let mut response = vec![0; 33];
                response[0] = 0xd0;
                response[4..10].copy_from_slice(&peer);
                response[10..16].copy_from_slice(&own);
                response[16..22].copy_from_slice(&peer);
                response[24..29].copy_from_slice(&[3, 1, frame[26], status, 0]);
                response[29] = (frame[27] & 0x3c) | 2;
                if self.station.he_profile.is_some() {
                    let data = ba::answer_extension(frame);
                    response.extend_from_slice(&[ba::EID_ADDBA_EXT, 1, data]);
                }
                self.station.control_pending.push_back(response);
            }
            return true;
        }
        if header[25] == 2 && frame.len() >= 30 {
            let parameters = u16::from_le_bytes([frame[26], frame[27]]);
            if parameters & 0x0fff == 0x0800 && frame[28..30] != [0, 0] {
                self.station.rx_ba.stop((parameters >> 12) as u8);
                self.clear_aggregate_receive();
            }
            return true;
        }
        false
    }

    /// Called under the station's retained running control owner. Success is
    /// not published until both exact firmware receipts and management TX end.
    pub(super) async fn service_receive_ba(
        &mut self,
        own: [u8; 6],
        peer: [u8; 6],
    ) -> Result<(), Error> {
        let link = self.station.link;
        let peer_wcid = u16::from(link.peer());
        if self.station.rx_ba.tick(self.backend.now_ns()) {
            self.clear_aggregate_receive();
        }
        for _ in 0..12 {
            let Some(work) = self.station.rx_ba.next() else {
                break;
            };
            let (tid, epoch) = match work {
                ba::Work::Start(t, e) | ba::Work::Stop(t, e) => (t, e),
            };
            let Some(request) = self.station.rx_ba.request(tid, epoch) else {
                continue;
            };
            match work {
                ba::Work::Start(..) => {
                    for record in request.records(link, peer, true)? {
                        self.exchange_station(Command::Unified { id: 3 }, &record)
                            .await?;
                    }
                    self.send_management(&request.response(own, peer), peer_wcid)
                        .await?;
                    self.check_station_tx()?;
                    if !self.station.rx_ba.activate(tid, epoch) {
                        return Err(Error::Busy);
                    }
                }
                ba::Work::Stop(..) => {
                    // Receive/WTBL retirement is non-RF cleanup, including
                    // after policy loss. Current device authority still applies.
                    // A DELBA or a re-offer stop sends no DELBA of its own
                    // (`__ieee80211_stop_rx_ba_session(.., tx = false)`).
                    for record in request.records(link, peer, false)? {
                        self.exchange(Command::Unified { id: 3 }, &record).await?;
                    }
                    self.station.rx_ba.finish_stop(tid, epoch);
                }
            }
            self.check_station_tx()?;
        }
        Ok(())
    }

    /// Close delivery before the first wait and retain each native BA record
    /// until both terminal disable receipts. Key/WCID reuse follows this fence.
    /// [`Self::retire_receive_ba`] for a PTK rekey: after the firmware stops
    /// each agreement, its originator gets a recipient DELBA with
    /// WLAN_REASON_QSTA_LEAVE_QBSS (`ieee80211_sta_tear_down_BA_sessions` →
    /// `__ieee80211_stop_rx_ba_session(.., tx = true)`).
    pub(super) async fn retire_receive_ba_notify(
        &mut self,
        own: [u8; 6],
        peer: [u8; 6],
    ) -> Result<(), Error> {
        const WLAN_REASON_QSTA_LEAVE_QBSS: u16 = 36;
        let link = self.station.link;
        self.station.rx_ba.fence();
        self.clear_aggregate_receive();
        for (tid, epoch, request) in self.station.rx_ba.records() {
            for record in request.records(link, peer, false)? {
                self.exchange(Command::Unified { id: 3 }, &record).await?;
            }
            self.station.rx_ba.finish_stop(tid, epoch);
            let delba = request.delba_reason(own, peer, WLAN_REASON_QSTA_LEAVE_QBSS);
            self.send_management(&delba, u16::from(link.peer())).await?;
        }
        Ok(())
    }

    pub(super) async fn retire_receive_ba(&mut self, peer: [u8; 6]) -> Result<(), Error> {
        let link = self.station.link;
        self.station.rx_ba.fence();
        self.clear_aggregate_receive();
        for (tid, epoch, request) in self.station.rx_ba.records() {
            for record in request.records(link, peer, false)? {
                self.exchange(Command::Unified { id: 3 }, &record).await?;
            }
            self.station.rx_ba.finish_stop(tid, epoch);
        }
        Ok(())
    }
}
