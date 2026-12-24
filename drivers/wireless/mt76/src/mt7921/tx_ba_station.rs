// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/mediatek/mt76/. See LICENSES.md.

//! Completed originator protocol/control before native aggregate eligibility.
use super::{station::Command, Backend, Error, Session, Stage, State, StationLink};
use alloc::{boxed::Box, collections::VecDeque, vec::Vec};
use core::{future::Future, pin::Pin};

/// Ethernet frames received while an originator setup polls the RX path,
/// with the receive epoch each was decoded under.
pub(super) type Held = VecDeque<(u64, Vec<u8>)>;
/// Bound on [`Held`]: one second of ADDBA wait at a modest data rate. A
/// frame beyond it is dropped, as an overflowing socket queue would.
const HELD: usize = 512;

/// `ADDBA_RESP_INTERVAL` (HZ).
const ANSWER_NS: u64 = 1_000_000_000;
/// Frames of a TID kept while its answer is awaited. With more, the next one
/// stays with its sender, and the other TIDs behind it.
const WAITING: usize = 256;

/// An ADDBA request that waits for its answer. mac80211 stops the queue of its
/// TID meanwhile (`ieee80211_agg_stop_txq`), but no other TID, and it goes on
/// with all that is received.
#[derive(Clone, Copy, Debug)]
pub(super) struct Asked {
    tid: u8,
    since: u64,
}
impl StationLink {
    /// The wait for the answer is over: it is there, it did not come in time
    /// (`sta_addba_resp_timer_expired`), or a key exchange ends it.
    pub(super) fn transmit_ba_answered(&self, now: u64) -> bool {
        self.tx_ba_asked.is_some_and(|asked| {
            now.saturating_sub(asked.since) >= ANSWER_NS
                || self
                    .tx_ba
                    .get(asked.tid)
                    .is_ok_and(|agreement| !agreement.requested())
                || self
                    .security
                    .as_ref()
                    .is_some_and(|security| security.has_pending())
        })
    }
    pub(super) fn transmit_ba_deadline(&self) -> Option<u64> {
        self.tx_ba_asked
            .map(|asked| asked.since.saturating_add(ANSWER_NS))
    }
    /// Frames that waited for an answer can go out now.
    pub(super) fn transmit_waits(&self) -> bool {
        self.tx_ba_asked.is_none() && !self.tx_ba_waiting.is_empty()
    }
    /// An uplink session has control work, or may have soon.
    pub(super) fn transmit_ba_work(&self) -> bool {
        self.tx_ba_asked.is_some() || self.tx_ba_wanted.is_some() || self.tx_restart.is_some()
    }
    /// `tid` waits for the answer to its request.
    pub(super) fn transmit_ba_asks(&self, tid: u8) -> bool {
        self.tx_ba_asked.is_some_and(|asked| asked.tid == tid)
    }
    /// Drop what is still to be sent to the peer.
    pub(super) fn clear_transmit(&mut self) {
        self.tx_fragments.clear();
        self.tx_ba_waiting.clear();
        self.tx_ba_wanted = None;
        self.tx_ba_asked = None;
    }
    /// cfg80211_classify8021d + ieee80211_downgrade_queue: QoS stations
    /// transmit on the frame's user priority/AC; non-QoS uses TID 0.
    pub(super) fn data_tid(&self, frame: &[u8]) -> u8 {
        self.wmm.map_or(0, |wmm| {
            narf_wireless::wmm::station_tx_priority(frame, wmm.acm())
        })
    }
    /// Keep `frame` if its TID waits for an answer, or still has frames that
    /// waited for one. False: it does not. `None`: there is no room.
    pub(super) fn hold_transmit(&mut self, frame: &[u8]) -> Option<bool> {
        if !(14..=1514).contains(&frame.len()) {
            return Some(false);
        }
        let tid = self.data_tid(frame);
        let waits = match (self.tx_ba_asked, self.tx_ba_waiting.front()) {
            (Some(asked), _) => asked.tid == tid,
            (None, Some(first)) => self.data_tid(first) == tid,
            (None, None) => false,
        };
        if !waits {
            return Some(false);
        }
        (self.tx_ba_waiting.len() < WAITING).then(|| {
            self.tx_ba_waiting.push_back(frame.to_vec());
            true
        })
    }
}
impl<B: Backend> Session<B> {
    /// First fresh-peer TID0 agreement only. Existing QoS sequence state is
    /// never guessed or reset by a midstream retry of this entry point.
    pub(super) async fn negotiate_transmit_ba(&mut self) -> Result<bool, Error> {
        self.negotiate_transmit_ba_tid(0).await
    }
    /// The checks of `ieee80211_start_tx_ba_session`, and the request's state.
    /// False: this association has no sessions.
    fn prepare_transmit_ba(
        &mut self,
        associated: State,
        tid: u8,
        ssn: Option<u16>,
    ) -> Result<bool, Error> {
        if tid >= 8 {
            return Err(Error::Bounds);
        }
        let State::Associated {
            info,
            peer,
            channel,
            ..
        } = associated
        else {
            return Err(Error::Busy);
        };
        if self.station.ht20_profile.is_none() || self.station.wmm.is_none() {
            return Ok(false);
        }
        if (ssn.is_none() && self.station.used_tids & (1 << tid) != 0)
            || !self.data_pending.is_empty()
            || self.data_controls_pending()
        {
            return Err(Error::Busy);
        }
        self.check_station_tx()?;
        let now = self.backend.now_ns();
        let own = info.capabilities.mac;
        let agreement = self.station.tx_ba.get_mut(tid)?;
        match ssn {
            Some(ssn) => agreement.restart(own, peer, channel, ssn)?,
            None => agreement.start(own, peer, channel)?,
        }
        agreement.count_request(now);
        agreement.set_uni(crate::mt7921::mlo::is_connac3(info));
        Ok(true)
    }
    async fn send_transmit_ba_request(&mut self, tid: u8) -> Result<(), Error> {
        let request = self.station.tx_ba.get(tid)?.request();
        let peer = u16::from(self.station.link.peer());
        self.send_action(&request, peer).await
    }
    /// `ieee80211_agg_tx_operational` for an accepted request: the native
    /// records, then the session. Otherwise end the request. True: started.
    async fn confirm_transmit_ba(
        &mut self,
        associated: State,
        tid: u8,
        held: &mut Held,
    ) -> Result<bool, Error> {
        if !self.station.tx_ba.get(tid)?.offered() {
            self.retire_transmit_ba_tid(tid, true).await?;
            return Ok(false);
        }
        self.station.tx_ba.get_mut(tid)?.configuring(); // retain uncertainty before first native wait.
        for record in self
            .station
            .tx_ba
            .get(tid)?
            .records(self.station.link, true)?
        {
            self.exchange_station(Command::Unified { id: 3 }, &record)
                .await?;
        }
        self.station
            .tx_ba
            .get_mut(tid)?
            .activate(self.backend.now_ns())?;
        // Control waits may have collected a later peer close, DELBA or
        // key challenge. Process those before handing packets to firmware.
        self.poll_originator_frames(associated, held)?;
        if self.station.tx_ba.get(tid)?.pending(self.backend.now_ns())
            || self
                .station
                .security
                .as_ref()
                .is_some_and(|s| s.has_pending())
        {
            self.retire_transmit_ba_tid(tid, true).await?;
            return Ok(false);
        }
        self.check_station_tx()?;
        Ok(true)
    }
    /// A separate immediate agreement for each admitted QoS TID. A TID
    /// whose hardware sequence has already advanced is still refused. This
    /// explicit call waits for the answer; traffic starts sessions without
    /// (`service_transmit_ba_start`).
    pub(super) async fn negotiate_transmit_ba_tid(&mut self, tid: u8) -> Result<bool, Error> {
        let associated = self.state;
        if !self.prepare_transmit_ba(associated, tid, None)? {
            return Ok(false);
        }
        self.stage(Stage::StaRecord);
        let mut held = Held::new();
        let result = async {
            self.send_transmit_ba_request(tid).await?;
            let started = self.backend.now_ns();
            for _ in 0..2500 {
                self.check_station_tx()?;
                self.poll_originator_frames(associated, &mut held)?;
                let rekey = self
                    .station
                    .security
                    .as_ref()
                    .is_some_and(|s| s.has_pending());
                let agreement = self.station.tx_ba.get_mut(tid)?;
                if rekey {
                    agreement.abandon();
                }
                if agreement.offered() || agreement.abandoned() {
                    break;
                }
                if self.backend.now_ns().saturating_sub(started) >= ANSWER_NS {
                    break;
                }
                crate::platform::yield_now().await;
            }
            self.confirm_transmit_ba(associated, tid, &mut held).await
        }
        .await;
        match result {
            Ok(active) => {
                self.state = associated;
                self.deliver_originator_frames(associated, held)?;
                Ok(active)
            }
            Err(error) => Err(self.fail_data(error)),
        }
    }
    /// Send a request and leave: as in mac80211, the answer, or its absence, is
    /// work of its own (`service_transmit_ba_answer`).
    pub(super) async fn ask_transmit_ba(
        &mut self,
        associated: State,
        restore: State,
        tid: u8,
        ssn: u16,
    ) -> Result<(), Error> {
        if !self.prepare_transmit_ba(associated, tid, Some(ssn))? {
            return Ok(());
        }
        self.stage(Stage::StaRecord);
        if let Err(error) = self.send_transmit_ba_request(tid).await {
            return Err(self.fail_data(error));
        }
        self.station.tx_ba_asked = Some(Asked {
            tid,
            since: self.backend.now_ns(),
        });
        self.state = restore;
        Ok(())
    }
    /// Start the session whose answer came, or end the request that got none.
    async fn service_transmit_ba_answer(
        &mut self,
        associated: State,
        restore: State,
    ) -> Result<(), Error> {
        if self.station.peer_lost
            || !self.data_pending.is_empty()
            || !self.station.transmit_ba_answered(self.backend.now_ns())
        {
            return Ok(());
        }
        let Some(Asked { tid, .. }) = self.station.tx_ba_asked.take() else {
            return Ok(());
        };
        if self
            .station
            .security
            .as_ref()
            .is_some_and(|security| security.has_pending())
        {
            self.station.tx_ba.get_mut(tid)?.abandon();
        }
        self.stage(Stage::StaRecord);
        let mut held = Held::new();
        match self.confirm_transmit_ba(associated, tid, &mut held).await {
            Ok(active) => {
                if !active {
                    self.station.tx_ba_failed = Some(tid);
                }
                self.state = restore;
                self.deliver_originator_frames(associated, held)
            }
            Err(error) => Err(self.fail_data(error)),
        }
    }
    /// The control work of uplink sessions that traffic starts. It is boxed
    /// here, so that the pass that runs it holds only a pointer.
    #[inline(never)]
    pub(super) fn service_transmit_ba_work(
        &mut self,
        associated: State,
        restore: State,
    ) -> Pin<Box<impl Future<Output = Result<(), Error>> + '_>> {
        Box::pin(async move {
            self.service_transmit_ba_answer(associated, restore).await?;
            self.service_transmit_ba_restart(associated, restore)
                .await?;
            self.service_transmit_ba_start(associated, restore).await
        })
    }
    /// Run the station RX path while an originator setup waits. Its
    /// Ethernet frames are held in `held`, not dropped: their sequence/PN
    /// state has already advanced, and mac80211 keeps delivering RX while a
    /// TX aggregation session is set up (agg-tx.c never stops RX).
    /// [`Self::deliver_originator_frames`] hands them over afterwards.
    pub(super) fn poll_originator_frames(
        &mut self,
        associated: State,
        held: &mut Held,
    ) -> Result<(), Error> {
        let running = self.state;
        // Exclusive borrowed owner: this transient state is never held over
        // an await or published to another producer. RX uses the same genuine
        // peer/HT/security/recipient BA parser as ordinary retained service.
        for _ in 0..64 {
            self.state = associated;
            let result = self.receive_ethernet();
            if self.state == associated {
                self.state = running;
            }
            if let Some(frame) = result? {
                if held.len() < HELD {
                    held.push_back((self.receive_epoch, frame));
                }
            }
            if self.backend.receive_idle()? {
                break;
            }
        }
        // A busy ring is not an error. As at the end of a NAPI budget, the
        // rest waits for the next pass.
        Ok(())
    }
    /// Queue the frames [`Self::poll_originator_frames`] held for the next
    /// receive, in arrival order, as `wait_associated_scan` hands over its
    /// own. A frame decoded before a key or association fence is dropped.
    pub(super) fn deliver_originator_frames(
        &mut self,
        associated: State,
        held: Held,
    ) -> Result<(), Error> {
        if held.is_empty() {
            return Ok(());
        }
        let running = self.state;
        self.state = associated;
        let mut result = Ok(());
        for (epoch, frame) in held {
            match self.receive_current(epoch) {
                Ok(true) => self.station.received_msdu.push_back(frame),
                Ok(false) => {}
                Err(error) => {
                    result = Err(error);
                    break;
                }
            }
        }
        self.state = running;
        result
    }
    /// Whether `tid` should ask for a session before its next frame goes out
    /// (`mt76_connac2_tx_check_aggr`). One TID asks at a time; the others go on
    /// without a session until then.
    pub(super) fn wants_transmit_ba(&self, tid: u8) -> bool {
        self.station.tx_ba_on_traffic
            && self.station.ht20_profile.is_some()
            && self.station.wmm.is_some()
            && self.station.tx_restart.is_none()
            && self.station.tx_ba_asked.is_none()
            && self
                .station
                .tx_ba_waiting
                .front()
                .is_none_or(|frame| self.station.data_tid(frame) == tid)
            && self.station.tx_ba_failed != Some(tid)
            && self
                .station
                .tx_ba
                .get(tid)
                .is_ok_and(|agreement| agreement.may_request(self.backend.now_ns()))
    }
    /// Ask for the session that a waiting frame wants.
    async fn service_transmit_ba_start(
        &mut self,
        associated: State,
        restore: State,
    ) -> Result<(), Error> {
        // A frame that still waits sets this again.
        let Some(tid) = self.station.tx_ba_wanted.take() else {
            return Ok(());
        };
        if associated != restore
            || self.station.tx_ba_asked.is_some()
            || !self.data_pending.is_empty()
            || self.data_controls_pending()
        {
            return Ok(());
        }
        if self.station.used_tids & (1 << tid) == 0 {
            // The hardware sequence of an unused TID starts at 0.
            return self.ask_transmit_ba(associated, restore, tid, 0).await;
        }
        match self.request_transmit_ba_restart_tid(tid).await {
            Err(Error::Busy) => Ok(()),
            // No free packet identity to sample the sequence number with.
            Err(Error::EventOverflow) if self.state == associated => {
                self.station.tx_ba.get_mut(tid)?.give_up();
                Ok(())
            }
            other => other,
        }
    }
    pub(super) async fn service_transmit_ba(&mut self) -> Result<(), Error> {
        self.station.tx_ba.tick(self.backend.now_ns());
        for tid in 0..8 {
            if self.station.tx_ba.get(tid)?.pending(self.backend.now_ns()) {
                let notify = self.station.tx_ba.get(tid)?.notify();
                self.retire_transmit_ba_tid(tid, notify).await?;
            }
        }
        Ok(())
    }
    pub(super) async fn retire_transmit_ba(&mut self, notify: bool) -> Result<(), Error> {
        for tid in 0..8 {
            self.retire_transmit_ba_tid(tid, notify).await?;
        }
        Ok(())
    }
    pub(super) async fn retire_transmit_ba_tid(
        &mut self,
        tid: u8,
        notify: bool,
    ) -> Result<(), Error> {
        let agreement = self.station.tx_ba.get_mut(tid)?;
        if !agreement.published() && !agreement.remote() {
            agreement.fallback();
            return Ok(());
        }
        agreement.stop(notify);
        // Caller has stopped replenishment and drained every packet proof.
        if !self.data_pending.is_empty() {
            return Err(Error::Busy);
        }
        if self.station.tx_ba.get(tid)?.published() {
            for record in self
                .station
                .tx_ba
                .get(tid)?
                .records(self.station.link, false)?
            {
                self.exchange(Command::Unified { id: 3 }, &record).await?;
            }
        }
        if self.station.tx_ba.get(tid)?.notify() && self.station.tx_ba.get(tid)?.remote() {
            let delba = self.station.tx_ba.get(tid)?.delba();
            let peer = u16::from(self.station.link.peer());
            self.send_action(&delba, peer).await?;
        }
        self.station.tx_ba.get_mut(tid)?.fallback();
        Ok(())
    }
}
