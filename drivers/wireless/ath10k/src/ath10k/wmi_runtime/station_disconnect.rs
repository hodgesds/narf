// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath10k/. See LICENSES.md.

//! One-shot native peer/vdev retirement, and the radio's reuse after it.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Disconnected {
    pub bssid: [u8; 6],
    pub frequency: u16,
    /// The advertised TLV SYNC_DELETE_CMDS service required its separate ACK.
    pub synchronous_delete: bool,
}

impl<T: Hif + HostMemory + HttMemory> Radio<T> {
    /// Retire this station's peer and stop its vdev. No command receipt is a
    /// firmware ACK. Success requires every owned HTT peer ID to unmap, the
    /// advertised TLV delete ACK, and the matching VDEV_STOPPED event. The
    /// home station's radio then stays closed until `release_station`.
    pub async fn disconnect_station(&mut self) -> Result<Disconnected, Error> {
        self.disconnect_station_inner(true).await
    }
    /// The same retirement for a link that is already lost, or whose RF
    /// policy may be: nothing is sent on the air.
    pub(in crate::ath10k::wmi_runtime) async fn disconnect_lost(
        &mut self,
    ) -> Result<Disconnected, Error> {
        self.disconnect_station_inner(false).await
    }
    async fn disconnect_station_inner(&mut self, announce: bool) -> Result<Disconnected, Error> {
        let prepared = if announce {
            self.prepared_peer()
        } else {
            self.prepared_peer_snapshot()
        }
        .ok_or(Error::Failed)?;
        let synchronous_delete = self
            .wire
            .sync_delete_required(self.htt.wmi.caps.as_ref().ok_or(Error::Failed)?);
        let peer = self.station.peer.as_ref().ok_or(Error::Failed)?;
        // DOWN/DELETE/STOP are never repeated for one peer.
        if peer.retiring {
            return Err(Error::Failed);
        }
        // `mac.c::ath10k_bss_disassoc`/`ath10k_vdev_stop` on the peer's vdev.
        let vdev = peer.vdev;
        let down = self.wire.down_station(vdev)?;
        let delete = self.wire.delete_peer(vdev, prepared.bssid)?;
        let stop = self.wire.stop_station(vdev)?;
        // Protected with the still-installed PTK before the owner fails.
        let deauthentication = if announce {
            self.deauthentication()?
        } else {
            None
        };
        // This happens before any await, including receive quiescence. A
        // cancelled waiter can never restore association or replay DELETE.
        // A P2P client slot (`client_scope`) restores the radio only after
        // the whole retirement below succeeded.
        let client_slot = self.in_client_scope && announce;
        let healthy = !self.failed;
        self.failed = true;
        if let Some(data) = &mut self.station.data {
            data.fail();
        }
        let peer = self.station.peer.as_mut().ok_or(Error::Failed)?;
        peer.associated = None;
        peer.retiring = true;
        if let Some(frame) = deauthentication {
            // Best effort, as mac80211 proceeds with teardown regardless; under
            // PMF it is already encrypted, so no key outlives `fail()`.
            if frame[1] != 0 {
                management::validate(&frame, self.station_own()?, prepared.bssid)?;
            }
            let _ = self.send_management_frame(&frame).await;
        }

        // Drain events received before DELETE. In particular, a stale STOPPED
        // or TLV delete response must never satisfy this new transaction.
        self.drain_before_delete().await?;
        // `ath10k_mac_txq_unref`: frames firmware never fetched go first.
        let peer = self.station.peer.as_ref().ok_or(Error::Failed)?;
        let unpublished = self.htt.retire_pfc_peer(peer.pfc_ids())?;
        if let Some(data) = &mut self.station.data {
            data.forget_msdus(&unpublished);
        }
        for command in [&down, &delete] {
            self.htt
                .wmi
                .htc
                .send_wmi(command)
                .await
                .map_err(htt::Error::from)?;
        }
        self.wait_peer_deleted(vdev, prepared.bssid, synchronous_delete)
            .await?;
        self.htt
            .wmi
            .htc
            .send_wmi(&stop)
            .await
            .map_err(htt::Error::from)?;
        self.wait_vdev_stopped(vdev, prepared.bssid).await?;
        self.station.peer = None;
        self.station.retired = Some(healthy);
        if client_slot {
            // `mac.c::ath10k_remove_interface` tears only this vif down and
            // the other vifs keep running.
            self.reuse_station()?;
        }
        Ok(Disconnected {
            bssid: prepared.bssid,
            frequency: prepared.frequency,
            synchronous_delete,
        })
    }

    /// Whether the other station slot has a peer of its own.
    pub(in crate::ath10k) fn sibling_has_peer(&self) -> bool {
        self.p2p_client.as_deref().is_some_and(|s| s.peer.is_some())
    }
    /// Whether the other station slot lost its link, or a join of it failed,
    /// and its owner has not retired it yet. This slot only waits for that.
    pub(in crate::ath10k) fn sibling_lost(&self) -> bool {
        let lost = |slot: &StationSlot| {
            slot.data
                .as_ref()
                .map_or(slot.peer.is_some(), data::State::lost)
        };
        self.failed && !lost(&self.station) && self.p2p_client.as_deref().is_some_and(lost)
    }
    /// The end of a closed station: retire a peer that is still there, then
    /// make the radio usable again.
    pub(in crate::ath10k) async fn release_station(&mut self) -> Result<(), Error> {
        // Its own scan is stopped first (`abort_failed_scan`).
        if self.scan_pending.is_some() && !self.scan_on_sibling() {
            return Err(Error::Failed);
        }
        if self.station.peer.is_some() {
            // Boxed: the teardown is rare, and its state is large.
            alloc::boxed::Box::pin(self.disconnect_lost()).await?;
        }
        self.reuse_station()
    }
    /// Linux joins again on the same vdev once `ath10k_bss_disassoc`, the
    /// peer delete and `ath10k_vdev_stop` are through. Every peer id of this
    /// slot was unmapped, its delete acknowledged and its vdev STOPPED; the
    /// HTT TX table (`htt_runtime::tx`) still owns the DMA of any MSDU id the
    /// dropped data owner published until firmware completes it (a completion
    /// no slot owns is foreign and only frees that DMA). Without that proof
    /// the radio stays closed and only a full reset brings it back.
    fn reuse_station(&mut self) -> Result<(), Error> {
        let unresolved = |slot: &StationSlot| {
            slot.peer
                .as_ref()
                .is_some_and(|p| p.retiring || p.mapped().is_none())
        };
        let others = (self.scan_pending.is_none() || self.scan_dwell.is_some())
            && !self.roc_active()
            && !self.wow_armed
            && !self.p2p_client.as_deref().is_some_and(unresolved);
        let usable = match self.station.retired {
            // The radio was fine until this retirement, which is through.
            Some(true) => true,
            // It had failed before: this station's part is settled, so no
            // other owner may have an unsettled one.
            Some(false) => others,
            // This station had no part in it.
            None => !self.failed || self.sibling_lost() && others,
        };
        if !usable || self.station.peer.is_some() {
            return Err(Error::Failed);
        }
        self.drop_station_data()?;
        self.station.retired = None;
        self.station.peer_pmf_offload = false;
        self.station.power_save = None;
        self.station.coexistence = None;
        // Nothing the old association left behind reaches the next one.
        // What belongs to the other slot goes there.
        self.station.inbox.clear();
        while let Some(event) = self.pending.pop_front() {
            self.drop_retired(event);
        }
        if !self.roc_active() {
            // A running remain-on-channel still waits for its own.
            self.management_done.clear();
            while self.take_station_receipt().is_some() {}
        }
        self.beacon_hints.renew();
        self.failed = false;
        Ok(())
    }

    /// Drop the data owner of a retired station. Each MSDU id it still has in
    /// flight is disowned at the HTT layer unless a sibling already handed its
    /// receipt to this slot (then its DMA is already free).
    fn drop_station_data(&mut self) -> Result<(), Error> {
        let Some(data) = self.station.data.take() else {
            return Ok(());
        };
        for id in data.pending_ids() {
            if !self.station.receipts.iter().any(|r| r.id == id) {
                self.htt.orphan_tx(id)?;
            }
        }
        self.station.receipts.clear();
        Ok(())
    }

    /// An event of the station being retired has no later reader; a sibling
    /// slot's goes to that slot.
    fn drop_retired(&mut self, event: htt::Event) {
        let _ = self.route_sibling(event);
    }

    async fn drain_before_delete(&mut self) -> Result<(), Error> {
        let deadline = crate::ath10k::platform::time::Deadline::after_ms(3000);
        for _ in 0..4096 {
            crate::ath10k::platform::yield_now().await;
            if deadline.expired() {
                return Err(Error::Timeout);
            }
            let event = self.station_progress().await?;
            if self.station.peer.as_ref().and_then(Peer::mapped).is_none() {
                return Err(Error::Failed);
            }
            match event {
                htt::Event::Idle => return Ok(()),
                htt::Event::Progress => {}
                htt::Event::Wmi(bytes) => {
                    let id = wire::word(&bytes, 0)? & 0xffffff;
                    if id != self.wire.stopped_event_id() && Some(id) != self.wire.delete_event_id()
                    {
                        self.drop_retired(htt::Event::Wmi(bytes));
                    }
                }
                other => self.drop_retired(other),
            }
        }
        Err(Error::Timeout)
    }

    async fn wait_peer_deleted(
        &mut self,
        vdev: u8,
        bssid: [u8; 6],
        sync: bool,
    ) -> Result<(), Error> {
        let deadline = crate::ath10k::platform::time::Deadline::after_ms(5000);
        let mut acknowledged = !sync;
        for _ in 0..65536 {
            crate::ath10k::platform::yield_now().await;
            if deadline.expired() {
                return Err(Error::Timeout);
            }
            let event = self.station_progress().await?;
            match event {
                htt::Event::Idle
                    if acknowledged
                        && self.station.peer.as_ref().and_then(Peer::mapped).is_none() =>
                {
                    return Ok(())
                }
                htt::Event::Idle | htt::Event::Progress => {}
                htt::Event::Wmi(bytes) => {
                    let id = wire::word(&bytes, 0)? & 0xffffff;
                    if Some(id) == self.wire.delete_event_id() {
                        acknowledged |= self.wire.delete_response(vdev, &bytes[4..], bssid)?;
                    } else if id == self.wire.stopped_event_id() {
                        // STOP has not been sent; discard unsolicited/stale
                        // STOPPED instead of caching an apparent completion.
                    } else {
                        self.drop_retired(htt::Event::Wmi(bytes));
                    }
                }
                other => self.drop_retired(other),
            }
        }
        Err(Error::Timeout)
    }

    async fn wait_vdev_stopped(&mut self, vdev: u8, bssid: [u8; 6]) -> Result<(), Error> {
        let deadline = crate::ath10k::platform::time::Deadline::after_ms(5000);
        let mut stopped = false;
        for _ in 0..65536 {
            crate::ath10k::platform::yield_now().await;
            if deadline.expired() {
                return Err(Error::Timeout);
            }
            let event = self.station_progress().await?;
            // A late matching MAP after DELETE completion invalidates the
            // retirement proof, even when STOPPED is in the same receive batch.
            if self.station.peer.as_ref().and_then(Peer::mapped).is_some() {
                return Err(Error::Malformed);
            }
            match event {
                // No request for the old peer is left for the next one.
                htt::Event::Idle if stopped && !self.htt.pfc_requested() => return Ok(()),
                htt::Event::Idle | htt::Event::Progress => {}
                htt::Event::Wmi(bytes) => {
                    let id = wire::word(&bytes, 0)? & 0xffffff;
                    if id == self.wire.stopped_event_id() {
                        stopped |= self.wire.stopped_response(vdev, &bytes[4..])?;
                    } else if Some(id) == self.wire.delete_event_id() {
                        // Validate repeated delete envelopes; they confer no
                        // additional ownership or ability to restart this vdev.
                        let _ = self.wire.delete_response(vdev, &bytes[4..], bssid)?;
                    } else {
                        self.drop_retired(htt::Event::Wmi(bytes));
                    }
                }
                other => self.drop_retired(other),
            }
        }
        Err(Error::Timeout)
    }
}
