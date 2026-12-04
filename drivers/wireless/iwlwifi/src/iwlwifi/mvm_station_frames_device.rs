// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Gen2 (AX200/AX201, API77 mvm) station NL80211_CMD_FRAME /
//! FRAME_TX_STATUS and the `cfg80211_rx_mgmt` hand-off
//! (station_frames.rs, mvm_station_frames.rs). nl80211 owns the
//! REGISTER_FRAME registrations (`mgmt_rx_stypes`); a FRAME is an ordered
//! owner operation on the associated station, on-channel through the AP.
use super::super::station_frames::{self as frames, Received};
use super::*;

impl Device {
    /// `wiphy->mgmt_stypes[NL80211_IFTYPE_STATION].rx` while managed.
    pub(super) fn station_rx_stypes(&self) -> u16 {
        if self.current_iftype() == 2 {
            frames::RX_STYPES
        } else {
            0
        }
    }

    /// `ieee80211_mgmt_tx` on the station vif.
    pub(super) async fn station_frame(
        &self,
        authority: &narf_wireless::ap_control::RadioControlAuthority,
        cookie: u64,
        request: narf_wireless::MgmtTxRequest,
    ) -> Result<bool, WirelessError> {
        authority.check_for(self)?;
        authority.require_mode(2)?;
        authority.require_link()?;
        if !authority.has_reservation() {
            return Err(WirelessError::Denied);
        }
        // nl80211 refuses both: no WIPHY_FLAG_OFFCHAN_TX on a station.
        if request.offchannel_ok || request.duration != 0 {
            return Err(WirelessError::NotSupported);
        }
        let request = Arc::new(request);
        // The owner runs one operation at a time: wait for it, as
        // mac80211 queues the frame behind earlier work.
        let mut attempts = 0u32;
        let reply = loop {
            // !associated: need_offchan (EINVAL without a channel, else
            // EBUSY without the off-channel flag).
            if !self.port.load(Ordering::Acquire) {
                let errno = frames::route(
                    &request.frame,
                    request.frequency_mhz,
                    None,
                    &[],
                    false,
                    true,
                )
                .err()
                .unwrap_or(frames::EBUSY);
                return Err(super::super::ap_host::error(errno));
            }
            match self.begin(Operation::Frame(request.clone())) {
                Ok(reply) => break reply,
                Err("MVM control busy") if attempts < 1024 => {
                    attempts += 1;
                    poll_fn(|cx| progress::poll_work(&self.control, cx)).await;
                    narf_scheduler::yield_now().await;
                    authority.require_link()?;
                }
                Err(_) => return Err(WirelessError::Busy),
            }
        };
        let outcome = self.wait(reply).await;
        authority.check_for(self)?;
        authority.require_link()?;
        match outcome {
            Ok(Outcome::Frame(Ok((acked, times)))) => {
                // cfg80211_mgmt_tx_status_ext's timestamps.
                self.time_sync_stamp(cookie, times);
                Ok(acked)
            }
            Ok(Outcome::Frame(Err(errno))) => Err(super::super::ap_host::error(errno)),
            Ok(_) => Ok(false),
            Err(_) => Err(WirelessError::HardwareError),
        }
    }

    /// `cfg80211_rx_mgmt_ext` for the frames the station declined, outside
    /// every native lock. An unclaimed frame is dropped (mac80211 would
    /// return an unknown Action frame with the 0x80 category bit).
    pub(super) fn deliver_management_rx(&self, received: Vec<Received>) {
        if received.is_empty() || self.current_iftype() != 2 || !self.up.load(Ordering::Acquire) {
            return;
        }
        for frame in received {
            let _ = narf_wireless::nl80211::rx_mgmt(
                self.name(),
                &narf_wireless::nl80211::RxMgmt {
                    frequency_mhz: frame.frequency_mhz,
                    signal_dbm: i32::from(frame.signal_dbm),
                    frame: &frame.frame,
                    link_id: None,
                    rx_timestamp_ns: frame.times.map_or(0, |(rx, _)| self.time_sync_ns(rx)),
                    ack_timestamp_ns: frame.times.map_or(0, |(_, ack)| self.time_sync_ns(ack)),
                },
            );
        }
    }
}
