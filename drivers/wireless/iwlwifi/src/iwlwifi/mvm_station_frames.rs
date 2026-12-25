// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Userspace management frames of the API77 (AX200/AX201 mvm) station
//! owner (station_frames.rs): the received Action frames mac80211 passes
//! to `cfg80211_rx_mgmt` (rx.c `ieee80211_rx_h_userspace_mgmt`), collected
//! in the data owner, and `ieee80211_mgmt_tx` through the AP station
//! (`iwl_mvm_mac_tx`: without a station and not off-channel, the frame
//! goes through the AP's station and queue).
use super::super::native_band::Channel;
use super::super::rates::Rates;
use super::super::station_frames::{self as frames, Received, Route};
use super::{Owner, Phase};
use alloc::vec::Vec;
use narf_wireless::reg::RegulatoryDomain;

impl Owner {
    pub(in crate::iwlwifi) fn station_take_management_rx(&mut self) -> Vec<Received> {
        self.power
            .prepared
            .as_mut()
            .and_then(|p| p.mlme.data.as_mut())
            .and_then(|data| data.management_rx.as_mut())
            .map_or_else(Vec::new, |inbox| inbox.take())
    }

    fn push_management_rx(&mut self, channel: u8, rssi: i8, frame: Vec<u8>) {
        let Some(frequency_mhz) = Channel::legacy(channel).map(Channel::frequency) else {
            return;
        };
        if let Some(inbox) = self
            .power
            .prepared
            .as_mut()
            .and_then(|p| p.mlme.data.as_mut())
            .and_then(|data| data.management_rx.as_mut())
        {
            inbox.push(Received {
                frame,
                frequency_mhz,
                signal_dbm: rssi,
                link_id: None,
                times: None,
            });
        }
    }

    /// An Action frame from the AP that the CSA and Block Ack handlers
    /// did not take. Under PMF a robust frame counts only when firmware
    /// decrypted it with the station key and its PN advances (as
    /// `channel_switch_action`); an unprotected robust frame is dropped
    /// (`ieee80211_drop_unencrypted_mgmt`). Returns true when the frame was
    /// an Action frame of the AP (taken or dropped).
    pub(super) fn station_management_rx(
        &mut self,
        mpdu: &super::super::scan_api::Mpdu<'_>,
        local: [u8; 6],
        bssid: [u8; 6],
    ) -> bool {
        let f = mpdu.frame;
        if f.len() < 25
            || f[0] != 0xd0
            || f[1] & 0x87 != 0
            || f[22] & 15 != 0
            || mpdu.amsdu
            || f[4..10] != local
            || f[10..16] != bssid
            || f[16..22] != bssid
        {
            return false;
        }
        let Some(data) = self
            .power
            .prepared
            .as_mut()
            .and_then(|p| p.mlme.data.as_mut())
        else {
            return false;
        };
        let pmf = data.status.pmf;
        let body = if f[1] & 0x40 != 0 {
            // CCMP header: PN0 PN1 rsvd (ExtIV|KeyID0) PN2..PN5.
            let Some(iv) = f.get(24..32).filter(|iv| iv[3] == 0x20) else {
                return true;
            };
            if !pmf || !super::pmf::decrypted_station0(mpdu.status) {
                return true;
            }
            let pn = u64::from_le_bytes([iv[0], iv[1], iv[4], iv[5], iv[6], iv[7], 0, 0]);
            if pn <= data.pmf.mgmt_pn {
                return true;
            }
            let Some(body) = mpdu.body(24, 8) else {
                return true;
            };
            data.pmf.mgmt_pn = pn;
            body
        } else {
            let Some(body) = mpdu.body(24, 0) else {
                return true;
            };
            if pmf
                && body
                    .first()
                    .is_none_or(|category| frames::robust(*category))
            {
                return true;
            }
            body
        };
        if !frames::kernel_action(body, true) {
            let frame = frames::reassemble(f, body);
            self.push_management_rx(mpdu.channel, mpdu.rssi, frame);
        }
        true
    }

    /// A Public, Self-Protected or Spectrum Management Action frame, or a
    /// PASN Authentication frame, to this station from another transmitter
    /// on the operating channel. Returns whether it was taken.
    pub(super) fn station_foreign_management_rx(
        &mut self,
        mpdu: &super::super::scan_api::Mpdu<'_>,
        local: [u8; 6],
        bssid: [u8; 6],
        channel: u8,
    ) -> bool {
        let f = mpdu.frame;
        if mpdu.channel != channel
            || f.len() < 26
            || f[1] & 0x87 != 0
            || f[22] & 15 != 0
            || mpdu.amsdu
            || f[10..16] == bssid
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
        self.push_management_rx(channel, mpdu.rssi, frame);
        true
    }

    /// `ieee80211_mgmt_tx` for the associated station: route, then send on
    /// the AP station's management queue. An errno refuses the frame; the
    /// boolean is the firmware's ACK status.
    pub(in crate::iwlwifi) async fn station_management(
        &mut self,
        request: &narf_wireless::MgmtTxRequest,
        mut policy: impl FnMut() -> Result<RegulatoryDomain, &'static str> + Send,
    ) -> Result<Result<(bool, Option<(u64, u64)>), i32>, &'static str> {
        if self.phase != Phase::DataPrepared {
            return Ok(Err(frames::EBUSY));
        }
        let status = self
            .associated_station()
            .ok_or("API77 station FRAME association retired")?;
        let operating = Channel::legacy(status.channel)
            .ok_or("API77 station FRAME channel invalid")?
            .frequency();
        match frames::route(
            &request.frame,
            request.frequency_mhz,
            Some(status.bssid),
            &[operating],
            false,
            true,
        ) {
            Err(errno) => return Ok(Err(errno)),
            Ok(Route::Drop) => return Ok(Ok((false, None))),
            Ok(Route::Ap) => {}
        }
        let queue = self
            .prepared_management_queue()
            .ok_or("API77 station FRAME queue absent")?;
        let chains = self
            .nvm
            .as_ref()
            .ok_or("API77 station FRAME NVM absent")?
            .tx_chains;
        let keyed = self.security.has_pairwise();
        let data = self
            .power
            .prepared
            .as_mut()
            .and_then(|p| p.mlme.data.as_mut())
            .ok_or("API77 station FRAME data owner absent")?;
        let rates = Rates {
            supported: data.status.supported_rates,
            basic: data.status.basic_rates,
        };
        let rate = frames::rate(
            rates,
            chains & chains.wrapping_neg(),
            request.no_cck && status.channel <= 14,
        );
        let frame = frames::prepare(&request.frame, data.sequence, data.status.pmf && keyed);
        let peer = data
            .management_rx
            .as_ref()
            .and_then(|inbox| inbox.time_sync_peer());
        data.sequence = data.sequence.wrapping_add(1) & 4095;
        self.fresh_data_policy(&mut policy).await?;
        self.phase = Phase::TransmittingData;
        let acked = match self
            .qualified_management_transmit(queue, &frame, rate, &mut policy)
            .await
        {
            Ok(()) => true,
            Err(super::super::runtime::TX_FAILED) => false,
            Err(reason) => return self.data_failed(reason),
        };
        self.phase = Phase::DataPrepared;
        Ok(Ok((
            acked,
            self.time_sync_confirm(&request.frame, peer).await,
        )))
    }
}
