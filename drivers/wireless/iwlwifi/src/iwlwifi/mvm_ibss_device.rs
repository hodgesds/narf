// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Gen2 (API77, AX200/AX201) NL80211_IFTYPE_ADHOC netdev mode. As on the
//! Gen3 netdev (ibss_device.rs), IBSS is an alternative role of this single
//! netdev, switched while down (mvm advertises ADHOC in
//! `iwl_mvm_mac_setup_register`; an IBSS is single-vif). JOIN_IBSS selects
//! a cached IBSS (`ieee80211_sta_find_ibss`) or creates one
//! (`ieee80211_sta_create_ibss`); the retained owner (mvm_ibss.rs) prepares
//! the role power and emission program and the shared `ibss_session` owner
//! beacons, answers probes, adds and expires peers and asks for a merge
//! (`ieee80211_rx_bss_info`). The merge is a transport stop, a firmware
//! restart (`Operation::Recover`) and a rejoin driven by the pump. Every
//! operation runs as retained control work; nl80211 waiters only observe.
//! Open IBSS only: IBSS_RSN, static WEP and HT/VHT IBSS stay unadvertised.
use super::super::ibss_session::Event;
use super::*;
use narf_wireless::ibss::{self, Bss, Frame as IbssFrame, IbssParams};

pub(super) const IFTYPE: u32 = ibss::IFTYPE_ADHOC;

pub(super) struct Host {
    /// `Owner::ibss_capable` at registration.
    pub(super) capable: bool,
    /// The heard IBSS to rejoin once the restarted owner is idle.
    rejoin: IrqSafeSpinLock<Option<Box<Rejoin>>>,
}

struct Rejoin {
    params: IbssParams,
    bss: Bss,
    peer: IbssFrame,
}

enum Control {
    Leave,
    Maintain,
}

enum Join {
    /// JOIN_IBSS: find a cached IBSS or create one.
    Request(IbssParams),
    /// A merge into a heard IBSS after the restart.
    Merge(Box<Rejoin>),
}

fn now_ms() -> u64 {
    narf_time::wall::monotonic_ns() / 1_000_000
}

impl Device {
    pub(super) fn ibss_host(owner: &Owner) -> Box<Host> {
        Box::new(Host {
            capable: owner.ibss_capable(),
            rejoin: IrqSafeSpinLock::new(None),
        })
    }

    /// `NL80211_CMD_SET_INTERFACE` into or out of ADHOC while down. Leaving
    /// takes the station role; the caller then selects any other target.
    pub(super) fn ibss_set_mode(&self, mode: u32) -> Result<(), WirelessError> {
        let entering = mode == IFTYPE;
        if entering && !self.ibss.capable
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
        let _lease = self.radio_control.try_reserve()?;
        if self.link_up() || narf_net::iface::lookup(self.name()).is_some_and(|l| l.link_up) {
            return Err(WirelessError::Busy);
        }
        let state = self.state.try_lock().ok_or(WirelessError::Busy)?;
        let owner = state.owner.as_ref().ok_or(WirelessError::HardwareError)?;
        if state.ap.is_some()
            || state.ibss.is_some()
            || state.scheduled.is_some()
            || state.monitor.is_some()
            || !self.ap_stopped.load(Ordering::Acquire)
            || owner.phase() != Phase::Configured && !owner.station_failed()
        {
            return Err(WirelessError::Busy);
        }
        owner
            .station_source(self.source.firmware, false)
            .invoke(|| Ok(()))
            .map_err(|_| WirelessError::Denied)?;
        let target = if entering { IFTYPE } else { 2 };
        let _admission = self.admission.lock();
        if self.mode.load(Ordering::Acquire) == target {
            return Ok(());
        }
        let generation = self
            .mode_generation
            .load(Ordering::Acquire)
            .checked_add(1)
            .ok_or(WirelessError::Denied)?;
        let retired = {
            let mut role = self.ap_host.role.lock();
            let old = role.retire();
            *role = narf_net::native_emission::ProviderLifetime::new();
            old
        };
        self.mode_generation.store(generation, Ordering::Release);
        self.mode.store(target, Ordering::Release);
        self.ap_host.early.lock().clear();
        self.ibss.rejoin.lock().take();
        self.down_locked(false);
        drop(_admission);
        drop(state);
        retired.notify();
        Ok(())
    }

    /// `rdev_join_ibss` (mac80211 `ieee80211_ibss_join` and the following
    /// `ieee80211_sta_find_ibss`), as retained control work.
    pub(super) async fn ibss_join(&self, params: IbssParams) -> Result<(), WirelessError> {
        if self.current_iftype() != IFTYPE || !self.ibss.capable {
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
        if self.p2p.active()
            || !narf_net::iface::lookup(self.name()).is_some_and(|link| link.link_up)
        {
            return Err(WirelessError::Busy);
        }
        self.ibss.rejoin.lock().take();
        if self.terminal.load(Ordering::Acquire) {
            self.recover_failed()
                .await
                .map_err(|_| WirelessError::HardwareError)?;
        }
        let reply = self
            .ibss_control(move |device, state| {
                Box::pin(async move { device.ibss_join_locked(state, Join::Request(params)).await })
            })
            .map_err(error)?;
        let result = self.wait(reply).await;
        self.ibss_publish();
        result.map(|_| ()).map_err(|e| match e {
            "MVM control busy" | "MVM IBSS role busy" => WirelessError::Busy,
            _ => WirelessError::HardwareError,
        })
    }

    /// `rdev_leave_ibss` (`ieee80211_ibss_leave`): the ordinary bounded
    /// transport stop retires every IBSS context.
    pub(super) async fn ibss_leave(&self) -> Result<(), WirelessError> {
        if self.current_iftype() != IFTYPE {
            return Err(WirelessError::NotSupported);
        }
        self.ibss.rejoin.lock().take();
        let reply = self
            .ibss_control(|device, state| {
                Box::pin(async move {
                    if state.ibss.is_some() {
                        device.ibss_stop_locked(state).await;
                    }
                    Ok(())
                })
            })
            .map_err(error)?;
        self.wait(reply).await.map(|_| ()).map_err(error)
    }

    /// System suspend: leave the IBSS before the transport stop, as the
    /// Gen3 netdev does (mac80211 would rejoin it from `ieee80211_reconfig`).
    pub(super) async fn ibss_hold(&self) -> Result<(), &'static str> {
        self.ibss.rejoin.lock().take();
        if self.current_iftype() != IFTYPE {
            return Ok(());
        }
        let reply = self.ibss_control(|device, state| {
            Box::pin(async move {
                if state.ibss.is_some() {
                    device.ibss_stop_locked(state).await;
                }
                Ok(())
            })
        })?;
        self.wait(reply).await.map(|_| ())
    }

    /// One retained control work whose result an nl80211 waiter observes.
    fn ibss_control<F>(&self, work: F) -> Result<Reply, &'static str>
    where
        F: for<'a> FnOnce(
                &'a Device,
                &'a mut State,
            )
                -> Pin<Box<dyn Future<Output = Result<(), &'static str>> + Send + 'a>>
            + Send
            + 'static,
    {
        let device = self.me.upgrade().ok_or("MVM native owner disappeared")?;
        let mut slot = self.control.try_lock().ok_or("MVM control busy")?;
        if slot.is_some() {
            return Err("MVM control busy");
        }
        let reply = Arc::new(IrqSafeSpinLock::new(Completion {
            result: None,
            waiter: None,
        }));
        let completion = reply.clone();
        *slot = Some(Work::new(async move {
            let mut state = device.state.lock().await;
            let result = work(&device, &mut state).await.map(|()| Outcome::Done);
            drop(state);
            let wake = {
                let mut completion = completion.lock();
                completion.result = Some(result);
                completion.waiter.take()
            };
            if let Some(wake) = wake {
                wake.wake();
            }
        }));
        Ok(reply)
    }

    /// The tag12 program's power source (§3.11): Linux by default; with
    /// signed role power, the netdev's loaded tag12 record.
    fn ibss_power_source(&self, owner: &mut Owner) -> Result<TxPowerSource, &'static str> {
        if !self.environment.signed_power {
            return Ok(TxPowerSource::Linux);
        }
        let request = owner.ibss_power_request()?;
        let asset = (self.environment.ap_power)(&request)?;
        Ok(TxPowerSource::Signed(asset, request.binding))
    }

    async fn ibss_join_locked(&self, state: &mut State, join: Join) -> Result<(), &'static str> {
        if self.current_iftype() != IFTYPE
            || state.ibss.is_some()
            || state.ap.is_some()
            || state.scheduled.is_some()
            || state.monitor.is_some()
            || self.terminal.load(Ordering::Acquire)
            || self.stopping.load(Ordering::Acquire)
        {
            return Err("MVM IBSS role busy");
        }
        let owner = state.owner.as_mut().ok_or("MVM native owner absent")?;
        if owner.phase() != Phase::Configured || owner.station_failed() {
            return Err("MVM IBSS role busy");
        }
        let (params, bss, peer) = match join {
            Join::Merge(rejoin) => {
                let Rejoin { params, bss, peer } = *rejoin;
                (params, bss, Some(peer))
            }
            Join::Request(params) => {
                let bss = if let Some((frame, frequency)) = owner.ibss_find(&params) {
                    Bss::join(&frame, frequency)
                } else {
                    let bssid = match params.bssid {
                        Some(bssid) => bssid,
                        None => {
                            let bytes = (self.environment.nonce)()?;
                            let mut random = [0; 6];
                            random.copy_from_slice(&bytes[..6]);
                            ibss::create_bssid(self.mac, random)
                        }
                    };
                    Bss::create(&params, bssid)
                };
                (params, bss, None)
            }
        };
        let source = self.ibss_power_source(owner)?;
        let policy = &self.environment.ap_policy;
        let result =
            crate::future_heap::build(|| owner.ibss_prepare(params, bss, policy, source, now_ms()))
                .await;
        let mut session = match result {
            Ok(session) => session,
            Err(error) => {
                self.ibss_stop_locked(state).await;
                return Err(error);
            }
        };
        if let Some(peer) = peer {
            // ieee80211_rx_bss_info after a merge: add the heard station.
            session.admit(peer.source, &peer.rates, peer.wmm);
        }
        state.ibss = Some(session);
        let published = {
            let _admission = self.admission.lock();
            match self.generation.load(Ordering::Acquire).checked_add(1) {
                Some(next) if !self.stopping.load(Ordering::Acquire) => {
                    self.generation.store(next, Ordering::Release);
                    self.up.store(true, Ordering::Release);
                    self.port.store(true, Ordering::Release);
                    narf_net::iface::set_link_metadata(self.name(), true, None, None);
                    true
                }
                _ => false,
            }
        };
        if !published || self.ibss_refresh(state).is_err() {
            self.ibss_stop_locked(state).await;
            return Err("MVM IBSS publication refused");
        }
        Ok(())
    }

    /// Drop the IBSS owner, its queued frames and the port, then run the
    /// bounded transport stop. The next join restarts the firmware
    /// (`Operation::Recover`), as after a retained AP stop.
    async fn ibss_stop_locked(&self, state: &mut State) {
        state.ibss = None;
        state.ap_pending = None;
        if let Some(tx) = &mut state.transmit {
            for _ in 0..TX_RING_N {
                if !matches!(tx.try_recv(), Ok(Some(_))) {
                    break;
                }
            }
        }
        self.down(true);
        if let Some(owner) = state.owner.as_mut() {
            let _ = owner.ibss_stop().await;
        }
    }

    async fn ibss_maintain_locked(&self, state: &mut State) {
        let Some(session) = state.ibss.as_mut() else {
            return;
        };
        if let Some(target) = session.merge.take() {
            // ieee80211_sta_join_ibss: leave this IBSS for the heard one on
            // the same channel; peers of the old BSSID are flushed.
            let rejoin = Box::new(Rejoin {
                params: session.params.clone(),
                bss: Bss::join(&target, session.bss.frequency_mhz),
                peer: target,
            });
            self.ibss_stop_locked(state).await;
            *self.ibss.rejoin.lock() = Some(rejoin);
            return;
        }
        let State { owner, ibss, .. } = &mut *state;
        let (Some(owner), Some(session)) = (owner.as_mut(), ibss.as_mut()) else {
            return;
        };
        if session
            .maintain(owner.ap_hardware(), now_ms())
            .await
            .is_err()
        {
            self.ibss_stop_locked(state).await;
        }
    }

    /// Close, DOWN or a stale publication: leave on the control slot (the
    /// pump retries while the slot is busy).
    pub(super) fn ibss_request_leave(&self) {
        self.ibss.rejoin.lock().take();
        self.start_ibss_control(Control::Leave);
    }

    fn start_ibss_control(&self, work: Control) {
        let Some(mut slot) = self.control.try_lock() else {
            return;
        };
        if slot.is_some() {
            return;
        }
        let Some(device) = self.me.upgrade() else {
            return;
        };
        *slot = Some(Work::new(async move {
            let mut state = device.state.lock().await;
            match work {
                Control::Leave => device.ibss_stop_locked(&mut state).await,
                Control::Maintain => device.ibss_maintain_locked(&mut state).await,
            }
        }));
    }

    /// A merge's rejoin: restart the stopped firmware, then join the heard
    /// IBSS once the restarted owner is idle.
    fn ibss_rejoin_step(&self) {
        if self.ibss.rejoin.lock().is_none() {
            return;
        }
        if self.current_iftype() != IFTYPE
            || self.suspended.load(Ordering::Acquire)
            || self.wowlan_d3.load(Ordering::Acquire)
            || !narf_net::iface::lookup(self.name()).is_some_and(|link| link.link_up)
        {
            self.ibss.rejoin.lock().take();
            return;
        }
        if self.terminal.load(Ordering::Acquire) {
            if self.begin(Operation::Recover).is_err() {
                self.ibss.rejoin.lock().take();
            }
            return;
        }
        let Some(rejoin) = self.ibss.rejoin.lock().take() else {
            return;
        };
        let _ = self.ibss_control(move |device, state| {
            Box::pin(async move {
                let result = device.ibss_join_locked(state, Join::Merge(rejoin)).await;
                device.ibss_publish_locked(state);
                result
            })
        });
    }

    /// Bind the session's emission program and receive generation as the
    /// netdev's data authority (`mvm_publication::Power::Ibss`).
    fn ibss_refresh(&self, state: &mut State) -> Result<Publication, &'static str> {
        let session = state.ibss.as_ref().ok_or("MVM IBSS session absent")?;
        let policy = self.environment.ap_policy.bind(session.program.clone())?;
        policy.check()?;
        let hw = state
            .owner
            .as_mut()
            .ok_or("MVM IBSS original transport absent")?
            .ap_hardware();
        let source = hw.source_fence()?;
        let receive = hw
            .receive_publication()
            .ok_or("MVM IBSS receive epoch closed")?;
        let _admission = self.admission.lock();
        if !receive.current() {
            return Err("MVM IBSS receive epoch retired before refresh");
        }
        let replace = self
            .fence
            .lock()
            .as_ref()
            .is_none_or(|old| match old.power.as_ref() {
                super::super::mvm_publication::Power::Ibss(old) => !old.same_epoch(&receive),
                _ => true,
            });
        if replace || state.receive.is_none() {
            let (producer, consumer) = narf_ipc::channel();
            state.receive = Some(producer);
            *self.rx.lock() = Some(consumer);
        }
        let publication = Publication {
            source: self.source.clone(),
            power: Arc::new(super::super::mvm_publication::Power::Ibss(
                super::super::mvm_publication::Ibss::new(source, receive, policy),
            )),
            generation: (
                self.generation.clone(),
                self.generation.load(Ordering::Acquire),
            ),
        };
        *self.fence.lock() = Some(publication.clone());
        Ok(publication)
    }

    /// Publish queued `cfg80211_ibss_joined` / station events outside State.
    fn ibss_publish(&self) {
        if let Some(mut state) = self.state.try_lock() {
            self.ibss_publish_locked(&mut state);
        }
    }

    fn ibss_publish_locked(&self, state: &mut State) {
        let Some(session) = state.ibss.as_mut() else {
            return;
        };
        for event in session.events.drain(..) {
            match event {
                Event::Joined(bssid) => {
                    self.bssid.store(
                        u64::from_le_bytes([
                            bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5], 0, 1,
                        ]),
                        Ordering::Release,
                    );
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

    /// The pump's IBSS step: follow administrative DOWN, close and source
    /// or policy loss, copy received DATA and management out of State,
    /// send probe responses and netdev frames, and return the DATA for
    /// stack delivery under the IBSS publication.
    pub(super) fn ibss_step(
        &self,
        mut cx: Option<&mut Context<'_>>,
    ) -> Vec<(Vec<u8>, Publication)> {
        let mut fallback = Context::from_waker(Waker::noop());
        if progress::poll_work(&self.control, cx.as_deref_mut().unwrap_or(&mut fallback))
            .is_pending()
        {
            return Vec::new();
        }
        self.ibss_publish();
        self.ibss_rejoin_step();
        let source_lost = self.source.invoke(|| Ok(())).is_err();
        let admin_up = narf_net::iface::lookup(self.name()).is_some_and(|link| link.link_up);
        let Some(mut state) = self.state.try_lock() else {
            return Vec::new();
        };
        if let Some(owner) = state.owner.as_mut() {
            owner.platform_step(self.wiphy_id());
        }
        if state.ibss.is_none() {
            if let Some(owner) = state.owner.as_mut() {
                if !owner.station_failed() {
                    let _ = owner.station_poll_idle();
                }
                owner.ap_hardware().notifications.clear();
            }
            return Vec::new();
        }
        if source_lost
            || !admin_up
            || self.terminal.load(Ordering::Acquire)
            || self.stopping.load(Ordering::Acquire)
        {
            drop(state);
            self.start_ibss_control(Control::Leave);
            return Vec::new();
        }
        let result = (|| {
            let State {
                owner,
                ibss,
                transmit,
                ap_pending,
                ..
            } = &mut *state;
            let hw = owner
                .as_mut()
                .ok_or("MVM IBSS original transport absent")?
                .ap_hardware();
            let session = ibss.as_mut().unwrap();
            session.program.emission_ready()?;
            hw.poll()?;
            hw.retire_transmits();
            let now = now_ms();
            let mut output = Vec::new();
            for _ in 0..64 {
                let Some(packet) = hw.notifications.pop_front() else {
                    break;
                };
                if let Some(ethernet) = session.receive(&packet, hw, now) {
                    output.push(ethernet);
                }
            }
            session.drain_management(hw)?;
            if ap_pending.is_none() {
                if let Some(tx) = transmit {
                    let frame = if let Some(cx) = cx.as_deref_mut() {
                        match Pin::new(&mut tx.recv()).poll(cx) {
                            Poll::Ready(Ok(frame)) => Some(frame),
                            _ => None,
                        }
                    } else {
                        tx.try_recv().ok().flatten()
                    };
                    *ap_pending = frame.map(super::super::progress::PendingTx::new);
                }
            }
            if let Some(pending) = ap_pending.as_ref() {
                match pending.progress(|frame| {
                    let mut bytes = frame.payload().to_vec();
                    let assist =
                        super::super::csum::prepare_tx(&mut bytes, frame.tx_meta().csum_l4)?;
                    let category = super::super::qos::Parameters::default()
                        .classify(&bytes)
                        .ok_or("MVM IBSS Ethernet priority malformed")?;
                    session.try_enqueue(hw, &bytes, category, assist)
                })? {
                    super::super::progress::Transmit::Sent => *ap_pending = None,
                    super::super::progress::Transmit::Busy => {}
                    super::super::progress::Transmit::Expired => {
                        return Err("MVM IBSS native TX credit deadline")
                    }
                }
            }
            Ok::<_, &'static str>((output, session.maintenance_pending(now)))
        })();
        let (output, maintenance) = match result {
            Ok(value) => value,
            Err(_) => {
                drop(state);
                self.start_ibss_control(Control::Leave);
                return Vec::new();
            }
        };
        let publication = match self.ibss_refresh(&mut state) {
            Ok(publication) => publication,
            Err(_) => {
                drop(state);
                self.start_ibss_control(Control::Leave);
                return Vec::new();
            }
        };
        let domain = match self.environment.ap_policy.snapshot() {
            Ok(domain) => domain,
            Err(_) => {
                drop(state);
                self.start_ibss_control(Control::Leave);
                return Vec::new();
            }
        };
        for bytes in &output {
            if let (Some(rx), Ok(memory)) = (
                &mut state.receive,
                super::super::runtime::staging_alloc(bytes.len()),
            ) {
                let mut frame = Frame::new(memory, bytes.len() as u32);
                frame.payload_mut().copy_from_slice(bytes);
                if publication
                    .invoke(&domain, || {
                        if !self.port.load(Ordering::Acquire) {
                            return Err("MVM IBSS IPC publication closed");
                        }
                        let _ = rx.try_send(frame);
                        Ok(())
                    })
                    .is_err()
                {
                    drop(state);
                    self.start_ibss_control(Control::Leave);
                    return Vec::new();
                }
            }
        }
        drop(state);
        if maintenance {
            self.start_ibss_control(Control::Maintain);
        }
        output
            .into_iter()
            .map(|bytes| (bytes, publication.clone()))
            .collect()
    }
}
