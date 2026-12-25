// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtw89/. See LICENSES.md.

//! One retained native startup owner, shared by Device control and packet work.
//! Firmware/radio setup mutably borrows `Owner::io`; it never exports Native.
use super::{
    station::{self, Io},
    station_control::Admission,
};
use alloc::sync::Arc;
use narf_lib::mutex::Mutex;
pub(super) struct Owner<I: Io> {
    pub(super) io: I,
    station: Option<station::State>,
    active: bool,
}
impl<I: Io> Owner<I> {
    pub(super) async fn start_station(
        &mut self,
        environment: alloc::sync::Arc<dyn super::station::Environment>,
        admission: super::station_control::Admission,
    ) -> Result<super::station_control::Admission, super::station::Error> {
        if self.station.is_some() || self.active {
            return Err(super::station::Error::State);
        }
        self.io.station_allowed()?;
        let own = self.io.station_own()?;
        self.active = false; // State is retained before the first await
        self.station = Some(super::station::State::new(own, environment, admission));
        let station = self.station.as_mut().ok_or(super::station::Error::State)?;
        station.start(&mut self.io).await?;
        self.active = true;
        Ok(station.admission())
    }
    pub(super) fn station_local(&self) -> Option<[u8; 6]> {
        self.station.as_ref().map(super::station::State::local)
    }
    /// Station primary and accepted CSA state (test observation only).
    #[cfg(any(test, feature = "kernel-test"))]
    pub(super) fn station_channel_switch(&self) -> Option<(u8, Option<station::Switch>)> {
        self.station
            .as_ref()
            .map(|station| (station.channel(), station.channel_switch()))
    }
    pub(super) fn station_peer(&self) -> Option<[u8; 6]> {
        self.station.as_ref().and_then(super::station::State::peer)
    }
    pub(super) fn station_ready(&self) -> bool {
        self.station
            .as_ref()
            .is_some_and(super::station::State::ready)
    }
    pub(super) fn station_wow_settled(&self) -> bool {
        self.station
            .as_ref()
            .is_some_and(super::station::State::wow_settled)
    }
    pub(super) fn station_check(&mut self) -> Result<(), super::station::Error> {
        let station = self.station.as_ref().ok_or(super::station::Error::State)?;
        if !self.active
            || matches!(
                station.phase(),
                super::station::Phase::Prepared
                    | super::station::Phase::Failed
                    | super::station::Phase::Stopped
            )
        {
            return Err(super::station::Error::State);
        }
        self.io
            .station_allowed()
            .map_err(super::station::Error::Native)
    }
    pub(super) fn station_phase(&self) -> Option<super::station::Phase> {
        self.station.as_ref().map(super::station::State::phase)
    }
    pub(super) fn station_candidates(
        &self,
    ) -> alloc::vec::Vec<narf_wireless::association::ObservedBss> {
        self.station
            .as_ref()
            .map_or_else(alloc::vec::Vec::new, super::station::State::candidates)
    }
    pub(super) fn station_information_elements(
        &self,
        peer: [u8; 6],
    ) -> Option<alloc::vec::Vec<u8>> {
        self.station.as_ref()?.information_elements(peer)
    }
    /// One worker pass: recognize interrupts (when armed), drain RPQ/RXQ
    /// through the station, then re-enable the mask (`rtw89_pci_napi_poll`).
    pub(super) fn station_poll(
        &mut self,
    ) -> Result<alloc::vec::Vec<alloc::vec::Vec<u8>>, super::station::Error> {
        if self.io.station_sleep_blocked() {
            return Ok(alloc::vec::Vec::new());
        }
        let station = self.station.as_mut().ok_or(super::station::Error::State)?;
        let events = self
            .io
            .irq_service()
            .map_err(super::station::Error::Native)?;
        if events.fatal() {
            return Err(super::station::Error::Halted);
        }
        let frames = station.poll(&mut self.io)?;
        self.io.irq_rearm().map_err(super::station::Error::Native)?;
        Ok(frames)
    }
    /// `ieee80211_cqm_beacon_loss_notify` is owed since the last call.
    pub(super) fn station_take_beacon_loss(&mut self) -> bool {
        self.station
            .as_mut()
            .is_some_and(super::station::State::take_beacon_loss)
    }
    pub(super) fn station_receive_left(&self) -> bool {
        self.station
            .as_ref()
            .is_some_and(super::station::State::receive_left)
    }
    pub(super) fn station_sleep_blocked(&self) -> bool {
        self.io.station_sleep_blocked()
    }
    pub(super) async fn station_sleep_service(
        &mut self,
        identity: Option<narf_net::native_emission::Lifetime>,
        enabled: bool,
        host_idle: bool,
        force: bool,
        admission: &Admission,
    ) -> Result<bool, station::Error> {
        let idle = host_idle
            && self
                .station
                .as_ref()
                .is_some_and(station::State::sleep_idle);
        let (sleeping, wake) = self
            .io
            .station_sleep_service(identity, enabled, idle, force, admission)
            .await
            .map_err(station::Error::Native)?;
        if let Some(station) = self.station.as_mut() {
            if let Some(wake) = wake {
                station.sleep_restored(wake);
            }
            if sleeping {
                station.sleep_entered();
            }
        }
        Ok(sleeping)
    }
    /// `rtw89_ops_suspend` -> `rtw89_wow_suspend` on the started station.
    pub(super) async fn station_wow_suspend(
        &mut self,
        config: &narf_wireless::WowlanConfig,
        admission: &Admission,
    ) -> Result<(), station::Error> {
        if !self.active {
            return Err(station::Error::State);
        }
        let station = self.station.as_ref().ok_or(station::Error::State)?;
        let (keys, floors) = station.wow_snapshot()?;
        self.io
            .station_wow_suspend(config, keys.as_ref(), floors.as_ref(), admission)
            .await
            .map_err(station::Error::Native)
    }
    /// `rtw89_ops_resume` -> `rtw89_wow_resume`. Success keeps the same
    /// association only when the wake reason keeps the link; an AP-gone or
    /// unknown reason is an error so the caller drops it (cold path).
    pub(super) async fn station_wow_resume(
        &mut self,
        admission: &Admission,
    ) -> (
        Option<super::wow_wire::WakeReport>,
        Result<(), station::Error>,
    ) {
        let (report, result) = self.io.station_wow_resume(admission).await;
        let result = result.map_err(station::Error::Native).and_then(|()| {
            if !report.as_ref().is_some_and(super::wow_wire::keeps_link) {
                return Err(station::Error::State);
            }
            self.station
                .as_mut()
                .ok_or(station::Error::State)?
                .wow_resumed()
        });
        (report, result)
    }
    pub(super) fn station_wow_capable(&mut self) -> bool {
        self.active && self.io.station_wow_capable()
    }
    pub(super) fn station_sleep_capable(&mut self) -> Result<bool, station::Error> {
        self.io
            .station_sleep_capable()
            .map_err(station::Error::Native)
    }
    pub(super) fn station_qos_all(&self) -> bool {
        self.station
            .as_ref()
            .is_some_and(super::station::State::qos_all)
    }
    pub(super) fn station_edca_pending(&self) -> bool {
        self.station
            .as_ref()
            .is_some_and(super::station::State::async_pending)
    }
    pub(super) async fn station_apply_edca(&mut self) -> Result<(), super::station::Error> {
        self.station
            .as_mut()
            .ok_or(super::station::Error::State)?
            .apply_async(&mut self.io)
            .await
    }
    pub(super) fn station_block_ack_sessions(&self) -> u8 {
        self.station
            .as_ref()
            .map_or(0, super::station::State::block_ack_sessions)
    }
    /// Arm interrupt delivery for the started station.
    pub(super) fn station_irq(
        &mut self,
        line: &Arc<super::irq::Line>,
    ) -> Result<u8, super::station::Error> {
        if !self.active || self.station.is_none() {
            return Err(super::station::Error::State);
        }
        self.io
            .irq_start(line)
            .map_err(super::station::Error::Native)
    }
    #[cfg(feature = "kernel-test")]
    pub(super) fn station_model_management(
        &mut self,
        bytes: alloc::vec::Vec<u8>,
    ) -> Result<(), station::Error> {
        self.station
            .as_mut()
            .ok_or(station::Error::State)?
            .model_management(&mut self.io, bytes)
    }
    pub(super) fn station_fragment_policy(&mut self, policy: Option<Arc<super::monitor::Desired>>) {
        if let Some(station) = self.station.as_mut() {
            station.set_fragment_policy(policy);
        }
    }
    pub(super) fn station_send(&mut self, frame: &[u8]) -> Result<(), super::station::Error> {
        self.station
            .as_mut()
            .ok_or(super::station::Error::State)?
            .send(&mut self.io, frame)
    }
    pub(super) fn station_send_prefix(
        &mut self,
        frames: &[&[u8]],
    ) -> Result<usize, super::station::Error> {
        self.station
            .as_mut()
            .ok_or(super::station::Error::State)?
            .send_prefix(&mut self.io, frames)
    }
    pub(super) fn station_stop(&mut self) -> Result<(), super::station::Error> {
        if self.io.monitor_active() {
            return self
                .io
                .monitor_stop()
                .map_err(super::station::Error::Native);
        }
        match self.station.as_mut() {
            Some(station) => station.stop(&mut self.io),
            None => self
                .io
                .packet_stop()
                .map_err(super::station::Error::Transport),
        }
    }
    /// Device removal: stop the station (or private CH12/RX), close the
    /// owner and release published DMA behind the stop proof. Returns true
    /// only when nothing remains pinned. The owner never restarts.
    pub(super) fn retire(&mut self) -> bool {
        let _ = self.station_stop();
        self.active = false;
        self.io.retire_dma()
    }
    pub(super) async fn station_disconnect(&mut self) -> Result<(), super::station::Error> {
        self.station
            .as_mut()
            .ok_or(super::station::Error::State)?
            .disconnect(&mut self.io)
            .await
    }
    pub(super) async fn station_scan_channels(
        &mut self,
        channels: &[u8],
        dwell_ms: u64,
        probe: impl Fn() -> Option<super::station::Probe>,
    ) -> Result<alloc::vec::Vec<narf_wireless::association::ObservedBss>, super::station::Error>
    {
        self.station
            .as_mut()
            .ok_or(super::station::Error::State)?
            .scan_channels(&mut self.io, channels, dwell_ms, probe)
            .await
    }
    /// `station::State::scan_six_ghz` over admitted RTL8852C 6GHz channels.
    pub(super) async fn station_scan_six_ghz(
        &mut self,
        channels: &[super::command_native::SixGhzChannel],
        dwell_ms: u64,
        probe: impl Fn(&super::command_native::SixGhzChannel) -> Option<super::station::Probe>,
    ) -> Result<alloc::vec::Vec<narf_wireless::association::ObservedBss>, super::station::Error>
    {
        self.station
            .as_mut()
            .ok_or(super::station::Error::State)?
            .scan_six_ghz(&mut self.io, channels, dwell_ms, probe)
            .await
    }
    pub(super) async fn station_associate(
        &mut self,
        bssid: [u8; 6],
        ssid: &[u8],
        credential: super::station::Credential,
        ies: &[u8],
    ) -> Result<(), super::station::Error> {
        self.station
            .as_mut()
            .ok_or(super::station::Error::State)?
            .associate(&mut self.io, bssid, ssid, credential, ies)
            .await
    }
}
impl<I: Io> Drop for Owner<I> {
    fn drop(&mut self) {
        if let Some(station) = self.station.as_mut() {
            let _ = station.stop(&mut self.io);
        }
    }
}
pub(super) struct Lifecycle<I: Io> {
    pub(super) retained: Mutex<Option<Owner<I>>>,
}
impl<I: Io> Lifecycle<I> {
    /// Construct before the first firmware or packet DMA attempt. Production
    /// wraps the actual Startup, whose Firmware permanently retains Native.
    pub(super) fn new(io: I) -> Self {
        Self {
            retained: Mutex::new(Some(Owner {
                io,
                station: None,
                active: false,
            })),
        }
    }
    pub(super) async fn start_station(
        &self,
        environment: Arc<dyn station::Environment>,
        admission: Admission,
    ) -> Result<(), station::Error> {
        self.retained
            .lock()
            .await
            .as_mut()
            .ok_or(station::Error::State)?
            .start_station(environment, admission)
            .await
            .map(|_| ())
    }
}
