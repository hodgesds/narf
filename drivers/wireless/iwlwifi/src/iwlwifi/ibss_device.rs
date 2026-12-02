// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
//! Gen3 (Sc/Bz MLD, API89) NL80211_IFTYPE_ADHOC netdev mode. Like AP and
//! monitor, IBSS is an alternative role of this single netdev, switched
//! while down. JOIN_IBSS selects a cached IBSS (`ieee80211_sta_find_ibss`)
//! or creates one (`ieee80211_sta_create_ibss`), the native owner beacons
//! and answers probes, peers are added from received frames and expire
//! after inactivity, and a heard IBSS with a later TSF is merged into
//! (`ieee80211_rx_bss_info`). Open IBSS only: IBSS_RSN, static WEP and
//! HT/VHT IBSS stay unadvertised.
use super::super::ibss_session::{Event, Session};
use super::*;
use narf_wireless::ibss::{self, Bss, Frame as IbssFrame, IbssParams};

pub(super) const IFTYPE: u32 = ibss::IFTYPE_ADHOC;

enum IbssWork {
    Leave,
    Maintain,
}

fn now_ms() -> u64 {
    narf_time::wall::monotonic_ns() / 1_000_000
}

/// A scan-cache record as the IBSS selection rules read it.
fn cached_frame(beacon: &Beacon) -> IbssFrame {
    let mut rates = Vec::new();
    let mut wmm = false;
    let mut ds_channel = None;
    let mut ies = beacon.information_elements.as_slice();
    while ies.len() >= 2 && ies.len() >= 2 + usize::from(ies[1]) {
        let body = &ies[2..2 + usize::from(ies[1])];
        match ies[0] {
            1 | 50 => rates.extend_from_slice(body),
            3 if body.len() == 1 => ds_channel = Some(body[0]),
            221 if body.len() >= 5 && body[..4] == [0, 0x50, 0xf2, 2] && body[4] <= 1 => wmm = true,
            _ => {}
        }
        ies = &ies[2 + usize::from(ies[1])..];
    }
    IbssFrame {
        source: beacon.bssid,
        bssid: beacon.bssid,
        timestamp: 0,
        beacon_interval: beacon.interval,
        capability: beacon.capabilities,
        ssid: beacon.ssid.clone(),
        rates,
        wmm,
        ds_channel,
    }
}

impl Device {
    /// The IBSS owner drives exactly the retained AP command consumers.
    pub(super) fn ibss_capable(&self) -> bool {
        self.ap_capable
    }

    /// `NL80211_CMD_SET_INTERFACE` into or out of ADHOC while down.
    pub(super) fn ibss_set_mode(&self, mode: u32) -> Result<(), WirelessError> {
        let entering = mode == IFTYPE;
        if entering && !self.ibss_capable()
            || !entering
                && !(mode == 2
                    || mode == 3 && self.ap_capable
                    || matches!(mode, 8 | 9) && self.go_capable
                    || mode == super::super::monitor_wire::IFTYPE && self.monitor.capable)
        {
            return Err(WirelessError::NotSupported);
        }
        if self.p2p.active() {
            return Err(WirelessError::Busy);
        }
        {
            let _lease = self.radio_control.try_reserve()?;
            if self.link_up()
                || narf_net::iface::lookup(self.name()).is_some_and(|link| link.link_up)
            {
                return Err(WirelessError::Busy);
            }
            let state = self.state.try_lock().ok_or(WirelessError::Busy)?;
            if state.ap.is_some()
                || state.ibss.is_some()
                || state.connection.is_some()
                || state.scheduled.is_some()
                || state.monitor.is_some()
                || state.hardware.p2p_started()
            {
                return Err(WirelessError::Busy);
            }
            self.source
                .invoke(|| Ok(()))
                .map_err(|_| WirelessError::Denied)?;
            if (self.current_iftype() == IFTYPE) != entering {
                let generation = self
                    .mode_generation
                    .load(Ordering::Acquire)
                    .checked_add(1)
                    .ok_or(WirelessError::Denied)?;
                let native = {
                    let _admission = self.admission.lock();
                    let native = {
                        let mut role = self.ap_host.role.lock();
                        let retired = role.retire();
                        *role = narf_net::native_emission::ProviderLifetime::new();
                        retired
                    };
                    self.mode_generation.store(generation, Ordering::Release);
                    self.mode
                        .store(if entering { IFTYPE } else { 2 }, Ordering::Release);
                    self.ap_host.early.lock().clear();
                    self.set_link_locked(false);
                    native
                };
                drop(state);
                native.notify();
            }
        }
        if entering || mode == 2 {
            Ok(())
        } else {
            // Leave ADHOC through the station role, then take the target.
            self.set_iftype(mode)
        }
    }

    pub(super) fn retire_ibss(&self, state: &mut State) {
        state.ibss = None;
    }

    /// Bind the session's emission program, raise carrier and open RX IPC.
    fn ibss_install(&self, state: &mut State, session: Session) -> Result<(), &'static str> {
        let fence = self.policy.bind(session.program.clone())?;
        *self.policy_fence.lock() = Some(fence);
        state.ibss = Some(Box::new(session));
        state.stop_completed = false;
        {
            let _admission = self.admission.lock();
            self.source.invoke(|| {
                self.policy_current()?;
                if self.quarantined.load(Ordering::Acquire) || !self.current_owner() {
                    return Err("Intel IBSS publication retired before carrier");
                }
                self.up.store(true, Ordering::Release);
                narf_net::iface::set_link_metadata(self.name(), true, None, None);
                Ok(())
            })?;
        }
        self.ibss_refresh_ipc(state)
    }

    async fn ibss_start_locked(
        &self,
        state: &mut State,
        params: IbssParams,
        bss: Bss,
        peer: Option<IbssFrame>,
    ) -> Result<(), WirelessError> {
        let short_beacon_notif = state.hardware.uses_mld_station_protocol()
            || super::super::parse_ucode(&self.firmware)
                .is_ok_and(|parsed| parsed.api.api_changes[1] & (1 << 16) != 0);
        let result = crate::future_heap::build(|| {
            Session::start(
                &mut state.hardware,
                params,
                bss,
                self.mac,
                self.tx_chains,
                &self.policy,
                short_beacon_notif,
                now_ms(),
            )
        })
        .await;
        let mut session = match result {
            Ok(session) => session,
            Err(_) => {
                self.stop_locked(state).await;
                return Err(WirelessError::HardwareError);
            }
        };
        if let Some(peer) = peer {
            // ieee80211_rx_bss_info after a merge: add the heard station.
            session.admit(peer.source, &peer.rates, peer.wmm);
        }
        if self.ibss_install(state, session).is_err() {
            self.stop_locked(state).await;
            return Err(WirelessError::HardwareError);
        }
        Ok(())
    }

    /// `rdev_join_ibss` (mac80211 `ieee80211_ibss_join` and the following
    /// `ieee80211_sta_find_ibss`).
    pub(super) async fn ibss_join(&self, params: IbssParams) -> Result<(), WirelessError> {
        if self.current_iftype() != IFTYPE || !self.ibss_capable() {
            return Err(WirelessError::NotSupported);
        }
        if params.privacy || params.control_port || params.channel_width != 0 {
            // No IBSS_RSN key path, WEP cipher or HT_IBSS is implemented.
            return Err(WirelessError::NotSupported);
        }
        let channel = ibss::channel_number(params.frequency_mhz)
            .filter(|number| self.channels.contains(number))
            .ok_or(WirelessError::InvalidArgs)?;
        if channel == 14 {
            return Err(WirelessError::InvalidArgs);
        }
        self.finish_control().await;
        let mut state = self.state.lock().await;
        if state.ibss.is_some() {
            return Err(WirelessError::Busy);
        }
        if state.ap.is_some()
            || state.connection.is_some()
            || state.scheduled.is_some()
            || state.monitor.is_some()
            || state.hardware.p2p_started()
            || self.closing.load(Ordering::Acquire)
        {
            return Err(WirelessError::Busy);
        }
        if !narf_net::iface::lookup(self.name()).is_some_and(|link| link.link_up) {
            return Err(WirelessError::Busy);
        }
        if state.needs_reset || state.hardware.is_failed() {
            self.recover(&mut state).await?;
        }
        // ieee80211_sta_find_ibss over the scan cache.
        let cached = state.beacons.iter().find_map(|beacon| {
            let frequency = super::super::native_band::Channel::legacy(beacon.channel)
                .filter(|c| c.band == beacon.band && self.channels.contains(&c.number))?
                .frequency();
            let frame = cached_frame(beacon);
            ibss::selectable(&params, &frame, frequency).then_some((frame, frequency))
        });
        let bss = if let Some((frame, frequency)) = cached {
            Bss::join(&frame, frequency)
        } else {
            let bssid = match params.bssid {
                Some(bssid) => bssid,
                None => {
                    let bytes = super::super::security::fresh_nonce()
                        .map_err(|_| WirelessError::HardwareError)?;
                    let mut random = [0; 6];
                    random.copy_from_slice(&bytes[..6]);
                    ibss::create_bssid(self.mac, random)
                }
            };
            Bss::create(&params, bssid)
        };
        let result = self.ibss_start_locked(&mut state, params, bss, None).await;
        drop(state);
        self.ibss_publish();
        result
    }

    /// `rdev_leave_ibss` (`ieee80211_ibss_leave`): the ordinary bounded
    /// transport stop retires every IBSS context.
    pub(super) async fn ibss_leave(&self) -> Result<(), WirelessError> {
        if self.current_iftype() != IFTYPE {
            return Err(WirelessError::NotSupported);
        }
        self.finish_control().await;
        let mut state = self.state.lock().await;
        if state.ibss.is_none() {
            return Ok(());
        }
        self.retire_ibss(&mut state);
        self.stop_locked(&mut state).await;
        if self.quarantined.load(Ordering::Acquire) {
            Err(WirelessError::HardwareError)
        } else {
            Ok(())
        }
    }

    /// Publish queued `cfg80211_ibss_joined` / station events outside State.
    fn ibss_publish(&self) {
        let events: Vec<Event> = {
            let Some(mut state) = self.state.try_lock() else {
                return;
            };
            match state.ibss.as_mut() {
                Some(session) => session.events.drain(..).collect(),
                None => return,
            }
        };
        if !self.current_owner() {
            return;
        }
        for event in events {
            match event {
                Event::Joined(bssid) => {
                    self.store_bssid(bssid);
                    narf_wireless::nl80211::notify_ibss_joined(self.name(), bssid);
                }
                Event::Station(peer, added) => {
                    narf_wireless::nl80211::notify_station(self.name(), peer, added)
                }
            }
        }
    }

    pub(super) fn ibss_station_macs(&self) -> Vec<[u8; 6]> {
        if self.current_iftype() != IFTYPE {
            return Vec::new();
        }
        self.state
            .try_lock()
            .and_then(|state| {
                state
                    .ibss
                    .as_ref()
                    .map(|s| s.peers.iter().map(|p| p.mac).collect())
            })
            .unwrap_or_default()
    }

    pub(super) fn ibss_station_info(&self, peer: [u8; 6]) -> Option<narf_wireless::StationInfo> {
        if self.current_iftype() != IFTYPE {
            return None;
        }
        let state = self.state.try_lock()?;
        let peer = state.ibss.as_ref()?.peers.iter().find(|p| p.mac == peer)?;
        Some(narf_wireless::StationInfo {
            inactive_time_ms: u32::try_from(now_ms().saturating_sub(peer.last_rx_ms)).ok(),
            ..Default::default()
        })
    }

    async fn ibss_maintain_locked(&self, state: &mut State) {
        let Some(mut session) = state.ibss.take() else {
            return;
        };
        if let Some(target) = session.merge.take() {
            // ieee80211_sta_join_ibss: leave this IBSS for the heard one on
            // the same channel; peers of the old BSSID are flushed.
            let params = session.params.clone();
            let frequency = session.bss.frequency_mhz;
            drop(session);
            self.stop_locked(state).await;
            if self.recover(state).await.is_err() {
                return;
            }
            let bss = Bss::join(&target, frequency);
            let _ = self
                .ibss_start_locked(state, params, bss, Some(target))
                .await;
            return;
        }
        let result = session.maintain(&mut state.hardware, now_ms()).await;
        state.ibss = Some(session);
        if result.is_err() {
            self.retire_ibss(state);
            self.stop_locked(state).await;
        }
    }

    fn start_ibss_control(self: &Arc<Self>, work: IbssWork) {
        let Some(mut slot) = self.control.try_lock() else {
            return;
        };
        if slot.is_some() {
            return;
        }
        let device = self.clone();
        *slot = Some(Work::new(async move {
            let mut state = device.state.lock().await;
            match work {
                IbssWork::Leave => {
                    device.retire_ibss(&mut state);
                    device.stop_locked(&mut state).await;
                }
                IbssWork::Maintain => device.ibss_maintain_locked(&mut state).await,
            }
        }));
    }

    /// Called under the native state owner. RX IPC follows the IBSS owner's
    /// receive generation exactly as the station/AP owners' does.
    fn ibss_refresh_ipc(&self, state: &mut State) -> Result<(), &'static str> {
        let _admission = self.admission.lock();
        if state.needs_reset
            || state.ibss.is_none()
            || !self.up.load(Ordering::Acquire)
            || self.quarantined.load(Ordering::Acquire)
            || !self.current_owner()
        {
            self.retire_receive_ipc(state);
            return Ok(());
        }
        let Some(receive) = state.hardware.receive_publication() else {
            self.retire_receive_ipc(state);
            return Ok(());
        };
        let result = self.source.invoke(|| {
            self.policy_current()?;
            if !receive.current() {
                return Err("Intel IBSS RX IPC epoch closed");
            }
            if state
                .receive_ipc
                .as_ref()
                .is_none_or(|old| !old.same_epoch(&receive))
                || state.producer.is_none()
            {
                let (producer, consumer) = narf_ipc::channel();
                state.producer = Some(producer);
                *self.rx.lock() = Some(consumer);
                state.receive_ipc = Some(receive);
                state.receive_ap_data = None;
            }
            Ok(())
        });
        if result.is_err() {
            self.retire_receive_ipc(state);
        }
        result
    }

    /// The pump's IBSS step: follow administrative DOWN/close/source loss,
    /// copy received DATA and management out of State, send probe
    /// responses and netdev frames, and publish after the guards drop.
    pub(super) fn ibss_step(self: &Arc<Self>, mut cx: Option<&mut Context<'_>>) -> Vec<Delivery> {
        let mut fallback = Context::from_waker(Waker::noop());
        if self
            .poll_control(cx.as_deref_mut().unwrap_or(&mut fallback))
            .is_pending()
        {
            return Vec::new();
        }
        self.ibss_publish();
        let epoch = self.generation.load(Ordering::Acquire);
        if !self.current_owner() {
            return Vec::new();
        }
        let source_lost = self.source.invoke(|| Ok(())).is_err();
        let admin_up = narf_net::iface::lookup(self.name()).is_some_and(|link| link.link_up);
        let policy_lost = self.policy_current().is_err();
        let Some(mut state) = self.state.try_lock() else {
            return Vec::new();
        };
        state.hardware.platform_step(self.wiphy_id());
        if state.ibss.is_none() {
            if !state.needs_reset && !state.stop_completed && !state.hardware.is_failed() {
                let _ = state.hardware.poll();
            }
            state.hardware.notifications.clear();
            return Vec::new();
        }
        if source_lost
            || policy_lost
            || !admin_up
            || self.closing.load(Ordering::Acquire)
            || self.quarantined.load(Ordering::Acquire)
            || state.needs_reset
            || state.hardware.is_failed()
            || state.hardware.poll().is_err()
        {
            drop(state);
            self.start_ibss_control(IbssWork::Leave);
            return Vec::new();
        }
        state.hardware.retire_transmits();
        let now = now_ms();
        let mut output = Vec::new();
        let management = {
            let State { hardware, ibss, .. } = &mut *state;
            let session = ibss.as_mut().unwrap();
            for _ in 0..64 {
                let Some(packet) = hardware.notifications.pop_front() else {
                    break;
                };
                if let Some(ethernet) = session.receive(&packet, hardware, now) {
                    output.push(ethernet);
                }
            }
            session.drain_management(hardware)
        };
        let maintenance = state
            .ibss
            .as_ref()
            .is_some_and(|session| session.maintenance_pending(now));
        if management.is_err() || state.progress_ibss_transmit(cx.as_deref_mut()).is_err() {
            state.hardware.fail();
            state.needs_reset = true;
            state.clear_transmit();
            drop(state);
            self.start_ibss_control(IbssWork::Leave);
            return Vec::new();
        }
        if self.ibss_refresh_ipc(&mut state).is_err() {
            self.source_failed(epoch);
            return Vec::new();
        }
        let mut deliveries = Vec::new();
        let receive = state.hardware.receive_publication();
        let policy = self.policy_fence.lock().clone();
        for bytes in output {
            let (Some(policy), Some(receive)) = (policy.clone(), receive.clone()) else {
                break;
            };
            let delivery = Delivery {
                bytes,
                source: self.source.clone(),
                generation: self.generation.clone(),
                epoch,
                receive,
                ap_data: None,
                policy,
            };
            let published = {
                let _admission = self.admission.lock();
                delivery.invoke(|| {
                    if !self.link_up()
                        || self.quarantined.load(Ordering::Acquire)
                        || !self.current_owner()
                    {
                        return Err("Intel IBSS RX publication closed");
                    }
                    if let (Some(producer), Ok(buffer)) = (
                        &mut state.producer,
                        super::super::runtime::dma_alloc(delivery.bytes.len()),
                    ) {
                        let mut frame = Frame::new(buffer, delivery.bytes.len() as u32);
                        frame.payload_mut().copy_from_slice(&delivery.bytes);
                        frame.set_rx_meta(narf_net::RxMeta::default());
                        let _ = producer.try_send(frame);
                    }
                    Ok(())
                })
            };
            if published.is_ok() {
                deliveries.push(delivery);
            } else if delivery.current() {
                self.source_failed(epoch);
                break;
            }
        }
        drop(state);
        if maintenance {
            self.start_ibss_control(IbssWork::Maintain);
        }
        deliveries
    }
}

impl State {
    /// `ieee80211_subif_start_xmit` for the IBSS owner: the netdev's four
    /// AC rings into [`Session::try_enqueue`].
    fn progress_ibss_transmit(
        &mut self,
        mut cx: Option<&mut Context<'_>>,
    ) -> Result<(), &'static str> {
        self.tx_progress = false;
        let Some(session) = self.ibss.as_mut() else {
            return Ok(());
        };
        for category in 0..4 {
            if self.pending[category].is_none() {
                if let Some(consumer) = &mut self.tx[category] {
                    let frame = if let Some(cx) = cx.as_deref_mut() {
                        match Pin::new(&mut consumer.recv()).poll(cx) {
                            Poll::Ready(Ok(frame)) => Some(frame),
                            _ => None,
                        }
                    } else {
                        consumer.try_recv().ok().flatten()
                    };
                    self.pending[category] = frame.map(PendingTx::new);
                }
            }
            if let Some(pending) = &self.pending[category] {
                match pending.progress(|frame| {
                    let mut bytes = frame.payload().to_vec();
                    let assist =
                        super::super::csum::prepare_tx(&mut bytes, frame.tx_meta().csum_l4)?;
                    session.try_enqueue(&mut self.hardware, &bytes, category, assist)
                })? {
                    Transmit::Sent => {
                        self.pending[category] = None;
                        self.tx_progress = true;
                    }
                    Transmit::Busy => {}
                    Transmit::Expired => return Err("IBSS native TX credit timed out"),
                }
            }
        }
        Ok(())
    }
}
