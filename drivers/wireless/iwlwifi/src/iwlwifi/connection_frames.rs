// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Userspace management frames of the Gen3 station connection (AX210 mvm
//! API89 MLD-API and Bz/Sc mld; station_frames.rs): the received frames
//! mac80211 hands to `cfg80211_rx_mgmt` (rx.c `ieee80211_rx_h_userspace_mgmt`
//! after `ieee80211_rx_h_action`), collected for the built-in device, and
//! `ieee80211_mgmt_tx` through the AP station on the operating channel.
// The module build collects no userspace management frames.
#![cfg_attr(not(feature = "builtin"), allow(dead_code))]
use super::super::station_frames::{self as frames, Received};
use super::*;

impl Connection {
    /// Collect declined frames from now on; the built-in device drains them
    /// after every receive pass.
    pub(in crate::iwlwifi) fn collect_management_rx(&mut self, time_sync: Option<[u8; 6]>) {
        self.management_rx
            .get_or_insert_with(alloc::boxed::Box::default)
            .set_time_sync(time_sync);
    }

    /// LEGACY_GROUP time-sync notifications: a measurement releases its
    /// held frame (`iwl_mld_handle_time_msmt_notif`); a confirmation no
    /// transmit waits for any more is dropped. Returns whether taken.
    pub(super) fn time_sync_notification(
        &mut self,
        packet: &super::super::runtime::Packet,
    ) -> bool {
        match packet.header.cmd {
            super::super::time_sync::MEASUREMENT => {
                if let (Some(times), Some(inbox)) = (
                    super::super::time_sync::parse_measurement(&packet.payload),
                    self.management_rx.as_mut(),
                ) {
                    inbox.measured(&times);
                }
                true
            }
            super::super::time_sync::CONFIRM => true,
            _ => false,
        }
    }

    pub(in crate::iwlwifi) fn take_management_rx(&mut self) -> Vec<Received> {
        self.management_rx
            .as_mut()
            .map_or_else(Vec::new, |inbox| inbox.take())
    }

    fn push_management_rx(&mut self, mpdu: &scan_api::Mpdu<'_>, frame: Vec<u8>) {
        let Some(channel) =
            super::super::native_band::Channel::received(mpdu.channel, mpdu.raw_band, true)
        else {
            return;
        };
        let link_id = self.mld.as_ref().and_then(|mld| mld.receiving_link(mpdu));
        if let Some(inbox) = self.management_rx.as_mut() {
            inbox.push(Received {
                frame,
                frequency_mhz: channel.frequency(),
                signal_dbm: mpdu.rssi,
                link_id,
                times: None,
            });
        }
    }

    /// An Action frame from the AP that no station handler consumed, with
    /// its decrypted body. An MLO AP's link addresses become the MLD
    /// addresses (`ieee80211_prepare_and_rx_handle`).
    pub(super) fn queue_management_rx(&mut self, mpdu: &scan_api::Mpdu<'_>, body: &[u8]) {
        if self.management_rx.is_none() || frames::kernel_action(body, true) {
            return;
        }
        let mut frame = frames::reassemble(mpdu.frame, body);
        if self.mld.is_some() {
            let (own, ap) = self.management_addresses();
            frame[4..10].copy_from_slice(&own);
            frame[10..16].copy_from_slice(&ap);
            frame[16..22].copy_from_slice(&ap);
        }
        self.push_management_rx(mpdu, frame);
    }

    /// An unprotected Action frame from the AP that the PMF receive rule
    /// refused (`robust_unicast_body`): only a non-robust category passes
    /// `ieee80211_drop_unencrypted_mgmt`.
    pub(super) fn queue_unprotected_management_rx(&mut self, mpdu: &scan_api::Mpdu<'_>) {
        if self.management_rx.is_none()
            || !(self.pmf_negotiated || self.mfp_active)
            || mpdu.frame[1] & 0x40 != 0
            || mpdu.amsdu
        {
            return;
        }
        let Some(body) = mpdu.body(24, 0) else {
            return;
        };
        if body
            .first()
            .is_some_and(|category| !frames::robust(*category))
        {
            self.queue_management_rx(mpdu, body);
        }
    }

    /// A Public, Self-Protected or Spectrum Management Action frame, or a
    /// PASN Authentication frame, to this station from a transmitter other
    /// than the AP. Returns whether it was taken.
    pub(super) fn queue_foreign_management_rx(
        &mut self,
        mpdu: &scan_api::Mpdu<'_>,
        local: [u8; 6],
        peer: [u8; 6],
    ) -> bool {
        let f = mpdu.frame;
        if self.management_rx.is_none()
            || !self.authorized
            || f.len() < 26
            || f[1] & 0x87 != 0
            || f[22] & 15 != 0
            || mpdu.amsdu
            || f[10..16] == peer
            || f[10] & 1 != 0
            || !(f[4..10] == local || f[0] == 0xd0 && f[4..10] == [0xff; 6])
            || !frames::foreign_eligible(f)
        {
            return false;
        }
        let Some(body) = mpdu.body(24, 0) else {
            return false;
        };
        let frame = frames::reassemble(f, body);
        self.push_management_rx(mpdu, frame);
        true
    }

    /// `ieee80211_mgmt_tx`'s station routing for this association.
    #[cfg(feature = "builtin")]
    pub(in crate::iwlwifi) fn management_route(
        &self,
        request: &narf_wireless::MgmtTxRequest,
        mvm: bool,
    ) -> Result<frames::Route, i32> {
        let (_, ap) = self.management_addresses();
        let frequencies: Vec<u32> = match &self.mld {
            Some(mld) => mld
                .owners()
                .map(|owner| owner.channel.frequency())
                .collect(),
            None => alloc::vec![super::super::native_band::Channel {
                band: self.beacon.band,
                number: self.beacon.channel,
            }
            .frequency()],
        };
        frames::route(
            &request.frame,
            request.frequency_mhz,
            self.authorized.then_some(ap),
            &frequencies,
            self.mld.is_some(),
            mvm,
        )
    }

    /// A routed userspace frame on the AP station's management queue
    /// (`ieee80211_tx_skb_tid` -> `iwl_mvm_mac_tx` / `iwl_mld_mac80211_tx`);
    /// the result is the firmware's ACK status.
    #[cfg(feature = "builtin")]
    pub(in crate::iwlwifi) async fn station_management(
        &mut self,
        hw: &mut Hardware,
        request: &narf_wireless::MgmtTxRequest,
    ) -> Result<(bool, Option<(u64, u64)>), &'static str> {
        if !self.authorized {
            return Err("station FRAME association retired");
        }
        let mut frame = frames::prepare(
            &request.frame,
            self.sequence,
            self.pmf_negotiated && self.pairwise_key.is_some(),
        );
        let (_, ap) = self.management_addresses();
        if let Some(mld) = self.mld.as_ref().filter(|_| frame[4..10] == ap) {
            mld.project_management(&mut frame);
        }
        self.service_power(hw).await?;
        self.sequence = self.sequence.wrapping_add(1);
        let no_cck = request.no_cck && self.beacon.band == super::super::native_band::Band::Two;
        let rate = frames::rate(self.rates, self.tx_antenna, no_cck);
        let acked = match hw
            .transmit(self.management_queue, &frame, 24, Some(rate))
            .await
        {
            Ok(()) => true,
            Err(super::super::runtime::TX_FAILED) => false,
            Err(reason) => return Err(reason),
        };
        let peer = self
            .management_rx
            .as_ref()
            .and_then(|inbox| inbox.time_sync_peer());
        Ok((
            acked,
            Self::time_sync_confirm(hw, &request.frame, peer).await,
        ))
    }

    /// `iwl_mld_handle_time_sync_confirm_notif`: a TM/FTM frame sent to the
    /// time-sync peer reports its status with the confirmation's t1/t4 (10
    /// ns GP2), or without timestamps when none arrives in time.
    #[cfg(feature = "builtin")]
    async fn time_sync_confirm(
        hw: &mut Hardware,
        frame: &[u8],
        peer: Option<[u8; 6]>,
    ) -> Option<(u64, u64)> {
        use super::super::time_sync as sync;
        if peer.is_none_or(|peer| frame.get(4..10) != Some(&peer[..]))
            || sync::measurement_token(frame).is_none()
        {
            return None;
        }
        let deadline = narf_time::Deadline::after_ms(sync::CONFIRM_WAIT_MS);
        while !deadline.expired() {
            let packet = hw
                .wait_notification(0, sync::CONFIRM, sync::CONFIRM_WAIT_MS)
                .await
                .ok()?;
            if let Some(times) =
                sync::parse_confirm(&packet.payload).filter(|t| sync::matches(frame, t))
            {
                return Some((times.first, times.second));
            }
        }
        None
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "connection_frames_tests.rs"]
mod tests;
