// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/mediatek/mt76/. See LICENSES.md.

//! Native userspace-SME management TX. A matching terminal TXS, not token
//! release or a queued cookie, supplies the peer-ACK observation.
use super::*;

impl<B: Backend> Session<B> {
    /// The TX status report of a freed management frame. Like
    /// `mt76_tx_status_check`, a report that does not come within
    /// `MT_TX_STATUS_SKB_TIMEOUT` (HZ / 4) means "not acknowledged".
    pub(in crate::mt7921::firmware_transport) async fn wait_management_ack(
        &mut self,
        poll: fn(&mut B) -> Result<Option<bool>, Error>,
    ) -> Result<bool, Error> {
        match self.wait(250, poll).await {
            Err(Error::Timeout) => {
                self.backend.give_up_management_ack()?;
                Ok(false)
            }
            ack => ack,
        }
    }
    pub(in crate::mt7921::firmware_transport) async fn ap_send_management(
        &mut self,
        authority: Arc<ApControlAuthority>,
        frame: &[u8],
    ) -> Result<bool, Error> {
        if !matches!(self.state, State::AccessPoint { .. }) || !authority.has_reservation() {
            return Err(Error::Busy);
        }
        self.check_ap_request(&authority)?;
        let owner = self.ap_owner.as_ref().ok_or(Error::Busy)?;
        if !owner.activated
            || frame.len() < 24
            || frame[0] & 15 != 0
            || frame[1] & 0x47 != 0
            || frame[4..10] == [0; 6]
            || frame[10..16] != owner.plan.own
            || frame[16..22] != owner.plan.own
        {
            return Err(Error::Bounds);
        }
        let destination: [u8; 6] = frame[4..10].try_into().unwrap();
        // mt792x_tx uses the vif BMC WCID when no actual peer is supplied.
        let wcid = owner
            .peers
            .get(destination)
            .filter(|p| p.associated)
            .map_or(owner.plan.vif.bmc(), |p| p.wcid);
        let rate = owner.plan.rate;
        self.ap_transmit_control_frame(authority, frame, wcid, rate, true)
            .await
    }
    pub(super) async fn ap_transmit_control_frame(
        &mut self,
        authority: Arc<ApControlAuthority>,
        frame: &[u8],
        wcid: u8,
        rate: crate::mt7921::association::LegacyRate,
        request_ack: bool,
    ) -> Result<bool, Error> {
        self.check_ap_request(&authority)?;
        let destination: [u8; 6] = frame.get(4..10).ok_or(Error::Bounds)?.try_into().unwrap();
        let vif = self.ap_owner.as_ref().ok_or(Error::Busy)?.plan.vif;
        super::super::ap_packet::descriptor_on(vif, frame, 0, 1, wcid, rate)?;
        // No key, peer or port changes here: retain the current copy epoch,
        // including management received while this TX is waiting for ACK.
        self.ap_owner.as_mut().unwrap().pending = Some(authority.clone());
        self.stage(Stage::ApPeer);
        self.boot_started = Some(self.backend.now_ns());
        let result = async {
            self.ap_drain_packets().await?;
            self.check_ap_request(&authority)?;
            let report = destination[0] & 1 == 0 && request_ack;
            if report {
                self.backend.arm_ap_management(vif, wcid)?;
            }
            self.backend.submit_ap_management(vif, frame, wcid, rate)?;
            self.push_ap_pending(destination);
            let status = self
                .wait(super::super::TIMEOUT_MS, |b| b.management_complete())
                .await?
                .status;
            self.data_pending.pop_front();
            // A no-ACK multicast frame cannot produce a positive peer ACK.
            // Its actual packet completion still bounds native ownership;
            // the TX status in it is not an error of the BSS.
            let ack = if report {
                self.wait_management_ack(B::poll_ap_management_ack).await?
            } else {
                false
            };
            let now = self.backend.now_ns();
            if let Some(owner) = self.ap_owner.as_mut() {
                owner.frame_done(status, if report { ack } else { status == 0 }, now);
            }
            self.finish_ap_peer_request(&authority)?;
            Ok(ack)
        }
        .await;
        match result {
            Ok(ack) => Ok(ack),
            Err(e) => Err(self.ap_peer_failure(e).await),
        }
    }
}
