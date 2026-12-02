// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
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
    pub(in crate::iwlwifi) fn collect_management_rx(&mut self) {
        if self.management_rx.is_none() {
            self.management_rx = Some(alloc::boxed::Box::default());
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
    ) -> Result<bool, &'static str> {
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
        match hw
            .transmit(self.management_queue, &frame, 24, Some(rate))
            .await
        {
            Ok(()) => Ok(true),
            Err(super::super::runtime::TX_FAILED) => Ok(false),
            Err(reason) => Err(reason),
        }
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "connection_frames_tests.rs"]
mod tests;
