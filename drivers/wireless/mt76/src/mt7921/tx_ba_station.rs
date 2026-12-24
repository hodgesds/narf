// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/mediatek/mt76/. See LICENSES.md.

//! Completed originator protocol/control before native aggregate eligibility.
use super::{station::Command, Backend, Error, Session, Stage, State};
use alloc::{collections::VecDeque, vec::Vec};

/// Ethernet frames received while an originator setup polls the RX path,
/// with the receive epoch each was decoded under.
pub(super) type Held = VecDeque<(u64, Vec<u8>)>;
/// Bound on [`Held`]: one second of ADDBA wait at a modest data rate. A
/// frame beyond it is dropped, as an overflowing socket queue would.
const HELD: usize = 512;

impl<B: Backend> Session<B> {
    /// First fresh-peer TID0 agreement only. Existing QoS sequence state is
    /// never guessed or reset by a midstream retry of this entry point.
    pub(super) async fn negotiate_transmit_ba(&mut self) -> Result<bool, Error> {
        self.negotiate_transmit_ba_tid(0).await
    }
    /// A separate immediate agreement for each admitted QoS TID. A TID
    /// whose hardware sequence has already advanced is still refused.
    pub(super) async fn negotiate_transmit_ba_tid(&mut self, tid: u8) -> Result<bool, Error> {
        let associated = self.state;
        self.negotiate_transmit_ba_tid_at(associated, associated, tid, None)
            .await
    }
    /// `ssn` exists only after the retained native sample owner completed.
    pub(super) async fn negotiate_transmit_ba_tid_at(
        &mut self,
        associated: State,
        restore: State,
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
        let started = match ssn {
            Some(ssn) => self.station.tx_ba.get_mut(tid)?.restart(
                info.capabilities.mac,
                peer,
                channel,
                ssn,
            )?,
            None => self
                .station
                .tx_ba
                .get_mut(tid)?
                .start(info.capabilities.mac, peer, channel)?,
        };
        if !started {
            return Ok(false);
        }
        self.station
            .tx_ba
            .get_mut(tid)?
            .set_uni(crate::mt7921::mlo::is_connac3(info));
        self.stage(Stage::StaRecord);
        let mut held = Held::new();
        let result = async {
            self.send_management(
                &self.station.tx_ba.get(tid)?.request(),
                u16::from(self.station.link.peer()),
            )
            .await?;
            let started = self.backend.now_ns();
            for _ in 0..2500 {
                self.check_station_tx()?;
                self.poll_originator_frames(associated, &mut held)?;
                if self
                    .station
                    .security
                    .as_ref()
                    .is_some_and(|s| s.has_pending())
                {
                    self.station.tx_ba.get_mut(tid)?.abandon();
                    break;
                }
                if self.station.tx_ba.get(tid)?.offered()
                    || self.station.tx_ba.get(tid)?.abandoned()
                {
                    break;
                }
                if self.backend.now_ns().saturating_sub(started) >= 1_000_000_000 {
                    self.station.tx_ba.get_mut(tid)?.abandon();
                    break;
                }
                crate::platform::yield_now().await;
            }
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
            self.poll_originator_frames(associated, &mut held)?;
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
        .await;
        match result {
            Ok(active) => {
                self.state = restore;
                self.deliver_originator_frames(associated, held)?;
                Ok(active)
            }
            Err(error) => Err(self.fail_data(error)),
        }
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
            self.send_management(
                &self.station.tx_ba.get(tid)?.delba(),
                u16::from(self.station.link.peer()),
            )
            .await?;
        }
        self.station.tx_ba.get_mut(tid)?.fallback();
        Ok(())
    }
}
