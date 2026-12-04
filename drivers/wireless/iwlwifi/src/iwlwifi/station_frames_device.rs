// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Gen3 station NL80211_CMD_FRAME / FRAME_TX_STATUS and the
//! `cfg80211_rx_mgmt` hand-off (station_frames.rs, connection_frames.rs).
//! nl80211 owns the REGISTER_FRAME registrations (`mgmt_rx_stypes`); a
//! FRAME runs as ordered control work on the station owner, on-channel
//! through the AP station, and its ACK status completes the request.
use super::super::ap_host as host;
use super::super::station_frames::{self as frames, Received, Route};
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
        let device = self.me.upgrade().ok_or(WirelessError::Denied)?;
        let reply = Arc::new(IrqSafeSpinLock::new(host::Reply {
            result: None,
            waker: None,
        }));
        let completed = reply.clone();
        let retained = authority.clone();
        let mut pending = Some(Work::new(async move {
            let mut state = device.state.lock().await;
            let result = device
                .station_frame_locked(&mut state, &request)
                .await
                .map(|outcome| {
                    outcome.map(|(acked, times)| {
                        // cfg80211_mgmt_tx_status_ext's timestamps.
                        device.time_sync_stamp(cookie, times);
                        acked
                    })
                });
            if result.is_err() {
                // As a failed maintenance pass: the transmit's outcome is
                // uncertain, so the owner restarts.
                state.hardware.fail();
                if let Some(connection) = &mut state.connection {
                    connection.authorized = false;
                }
                state.clear_transmit();
                device.stop_locked(&mut state).await;
            }
            drop(state);
            let wake = {
                let mut reply = completed.lock();
                reply.result = Some(result.unwrap_or(Err(5)));
                reply.waker.take()
            };
            if let Some(wake) = wake {
                wake.wake();
            }
            drop(retained);
        }));
        // One ordered control owner: wait for the slot rather than refuse
        // (mac80211 queues the frame behind earlier work).
        let result = poll_fn(|cx| {
            if let Some(work) = pending.take() {
                match self.control.try_lock() {
                    Some(mut slot) if slot.is_none() => *slot = Some(work),
                    _ => pending = Some(work),
                }
            }
            let idle = self.poll_control(cx).is_ready();
            {
                let mut reply = reply.lock();
                if let Some(result) = reply.result.take() {
                    return Poll::Ready(result);
                }
                reply.waker = Some(cx.waker().clone());
            }
            if pending.is_some() {
                // Not yet admitted: a retired request never runs.
                if authority.require_link().is_err() {
                    return Poll::Ready(Err(1));
                }
                if idle {
                    cx.waker().wake_by_ref();
                }
            }
            Poll::Pending
        })
        .await;
        authority.check_for(self)?;
        authority.require_link()?;
        result.map_err(host::error)
    }

    /// The owner half: route as `ieee80211_mgmt_tx` does, then send. An
    /// errno refuses the frame; `Err` is an uncertain transport.
    async fn station_frame_locked(
        &self,
        state: &mut State,
        request: &narf_wireless::MgmtTxRequest,
    ) -> Result<Result<(bool, Option<(u64, u64)>), i32>, &'static str> {
        if state.needs_reset || state.hardware.is_failed() || !self.current_owner() {
            return Ok(Err(frames::EBUSY));
        }
        let State {
            hardware,
            connection,
            ..
        } = state;
        let mvm = hardware.is_mvm89();
        let route = match connection.as_ref().filter(|c| c.authorized) {
            Some(connection) => connection.management_route(request, mvm),
            None => frames::route(&request.frame, request.frequency_mhz, None, &[], false, mvm),
        };
        match route {
            Err(errno) => Ok(Err(errno)),
            // mld drops it unsent: the status reports no ACK.
            Ok(Route::Drop) => Ok(Ok((false, None))),
            Ok(Route::Ap) => connection
                .as_mut()
                .ok_or("station FRAME association retired")?
                .station_management(hardware, request)
                .await
                .map(Ok),
        }
    }

    /// `cfg80211_rx_mgmt_ext` for the frames the station declined, outside
    /// every native lock. An unclaimed frame is dropped (mac80211 would
    /// return an unknown Action frame with the 0x80 category bit).
    pub(super) fn deliver_management_rx(&self, received: Vec<Received>) {
        if received.is_empty() || self.current_iftype() != 2 || !self.current_owner() {
            return;
        }
        for frame in received {
            let _ = narf_wireless::nl80211::rx_mgmt(
                self.name(),
                &narf_wireless::nl80211::RxMgmt {
                    frequency_mhz: frame.frequency_mhz,
                    signal_dbm: i32::from(frame.signal_dbm),
                    frame: &frame.frame,
                    link_id: frame.link_id,
                    rx_timestamp_ns: frame.times.map_or(0, |(rx, _)| self.time_sync_ns(rx)),
                    ack_timestamp_ns: frame.times.map_or(0, |(_, ack)| self.time_sync_ns(ack)),
                },
            );
        }
    }
}
