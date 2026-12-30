// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Gen2 (API77, AX200/AX201) NL80211_IFTYPE_MONITOR netdev mode. As on the
//! Gen3 netdev (monitor_device.rs), iwlwifi's interface limits never pair a
//! monitor with another vif, so the netdev switches its single role while
//! down, keeps the selected channel and runs the retained owner's listener
//! (mvm_monitor.rs) while administratively UP. Captures follow mvm/rxmq.c
//! with the 22000 `iwl_rx_mpdu_desc_v1` geometry; injected radiotap frames
//! go to the sniffer station's queue (mvm/tx.c `iwl_mvm_tx_skb_non_sta`).
use super::super::{
    monitor_rx::{Capture, Decoder, Layout},
    monitor_session::{Host, Session},
    monitor_wire,
};
use super::*;
use narf_lib::tcb_arena::TcbWeak;
use narf_wireless::monitor::Channel;

/// Gen2 netdevs whose listener bound the `narf_net` injection hook, by the
/// hook cookie (`Host::open_injection` cookies are unique across hosts).
static INJECTING: IrqSafeSpinLock<Vec<(u64, TcbWeak<Device>)>> = IrqSafeSpinLock::new(Vec::new());

/// The `narf_net` radiotap injection hook (`ieee80211_monitor_start_xmit`).
fn monitor_inject(cookie: u64, frame: &[u8]) -> Result<(), ()> {
    let device = INJECTING
        .lock()
        .iter()
        .find(|(bound, _)| *bound == cookie)
        .and_then(|(_, device)| device.upgrade())
        .ok_or(())?;
    device.monitor.inject(cookie, frame)
}

impl Device {
    pub(super) fn monitor_host(owner: &Owner) -> Box<Host> {
        Box::new(Host::new(owner.monitor_capable()))
    }

    fn monitor_plan(
        &self,
        owner: &Owner,
        channel: Channel,
    ) -> Result<monitor_wire::Plan, WirelessError> {
        let (_, nvm) = owner.identity().ok_or(WirelessError::HardwareError)?;
        monitor_wire::Plan::new(channel, nvm.phy, &self.channels, &[])
    }

    /// cfg80211's default chandef: the first channel of the first band.
    fn default_monitor_channel(&self) -> Option<Channel> {
        let first = super::super::native_band::Channel::legacy(*self.channels.first()?)?;
        Some(Channel {
            frequency_mhz: first.frequency(),
            width: 0,
            center1_mhz: first.frequency(),
            center2_mhz: 0,
        })
    }

    /// `NL80211_CMD_SET_INTERFACE` into or out of MONITOR while down.
    pub(super) fn monitor_set_mode(&self, mode: u32) -> Result<(), WirelessError> {
        let entering = mode == monitor_wire::IFTYPE;
        if entering && !self.monitor.capable
            || !entering
                && !(mode == 2
                    || mode == 3 && self.ap_capable
                    || mode == super::ibss::IFTYPE && self.ibss.capable
                    || matches!(mode, 8 | 9) && self.go_capable)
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
        if (self.current_iftype() == monitor_wire::IFTYPE) == entering {
            return Ok(());
        }
        let generation = self
            .mode_generation
            .load(Ordering::Acquire)
            .checked_add(1)
            .ok_or(WirelessError::Denied)?;
        narf_net::iface::set_link_layer(
            self.name(),
            if entering {
                narf_net::iface::LinkLayer::Ieee80211Radiotap
            } else {
                narf_net::iface::LinkLayer::Ethernet
            },
        )
        .map_err(|_| WirelessError::Busy)?;
        if entering {
            let default = self.default_monitor_channel();
            let mut channel = self.monitor.channel.lock();
            if channel.is_none() {
                *channel = default;
            }
        }
        self.monitor.refused.store(false, Ordering::Release);
        let _admission = self.admission.lock();
        let retired = {
            let mut role = self.ap_host.role.lock();
            let old = role.retire();
            *role = narf_net::native_emission::ProviderLifetime::new();
            old
        };
        self.mode_generation.store(generation, Ordering::Release);
        self.mode.store(
            if entering { monitor_wire::IFTYPE } else { 2 },
            Ordering::Release,
        );
        self.ap_host.early.lock().clear();
        self.down_locked(false);
        drop(_admission);
        drop(state);
        retired.notify();
        Ok(())
    }

    pub(super) fn monitor_validate_flags(&self, flags: u32) -> Result<(), WirelessError> {
        if self.monitor.capable && monitor_wire::flags_supported(flags) {
            Ok(())
        } else {
            Err(WirelessError::NotSupported)
        }
    }

    pub(super) fn monitor_set_channel(&self, channel: Channel) -> Result<(), WirelessError> {
        if !self.monitor.capable || self.current_iftype() != monitor_wire::IFTYPE {
            return Err(WirelessError::NotSupported);
        }
        if narf_net::iface::lookup(self.name()).is_some_and(|link| link.link_up) {
            return Err(WirelessError::Busy);
        }
        {
            let state = self.state.try_lock().ok_or(WirelessError::Busy)?;
            let owner = state.owner.as_ref().ok_or(WirelessError::HardwareError)?;
            self.monitor_plan(owner, channel)?;
        }
        *self.monitor.channel.lock() = Some(channel);
        self.monitor.refused.store(false, Ordering::Release);
        Ok(())
    }

    /// Drop the AF_PACKET generation, the injection hook and the listener
    /// session. The caller's transport stop retires the firmware contexts.
    fn retire_monitor(&self, state: &mut State) {
        self.monitor.close_injection();
        INJECTING
            .lock()
            .retain(|(_, device)| !TcbWeak::ptr_eq(device, &self.me));
        let token = self.monitor.token.lock().take();
        if let Some(token) = token {
            narf_net::iface::end_monitor_rx(token);
        }
        state.monitor = None;
    }

    async fn monitor_stop_locked(&self, state: &mut State) {
        self.retire_monitor(state);
        // The next station or listener start restarts the firmware
        // (`Operation::Recover`), as after a retained AP stop.
        self.down(true);
        if let Some(owner) = state.owner.as_mut() {
            let _ = owner.monitor_stop().await;
        }
    }

    async fn monitor_start_locked(&self, state: &mut State) {
        if state.monitor.is_some() || self.current_iftype() != monitor_wire::IFTYPE {
            return;
        }
        let channel = *self.monitor.channel.lock();
        let Some(owner) = state.owner.as_mut() else {
            return;
        };
        let Some(plan) = channel.and_then(|c| self.monitor_plan(owner, c).ok()) else {
            self.monitor.refused.store(true, Ordering::Release);
            return;
        };
        let source = self.monitor_power_source(owner);
        let policy = &self.environment.ap_policy;
        let started = crate::future_heap::build(|| owner.monitor_start(plan, source, policy)).await;
        let rates = owner.monitor_rates();
        let hw = owner.ap_hardware();
        let (band_in_rx, no_data) = (
            hw.band_in_rx_supported(),
            hw.version(5, 0xf5).map_or(0, |v| v.1),
        );
        let capture = rates.and_then(|rates| {
            Capture::new(Decoder::Mvm, Layout::V1, rates, band_in_rx)
                .map(|capture| capture.with_no_data_version(no_data))
        });
        let tx_chains = owner.identity().map(|(_, nvm)| nvm.tx_chains);
        let (Ok((queue, injecting)), Some(capture)) = (started, capture) else {
            self.monitor.refused.store(true, Ordering::Release);
            self.monitor_stop_locked(state).await;
            return;
        };
        // Begin the capture generation only after the native receipts.
        let token = narf_net::iface::lookup(self.name())
            .filter(|link| link.link_up)
            .and_then(|link| narf_net::iface::begin_monitor_rx(&link));
        let Some(token) = token else {
            self.monitor_stop_locked(state).await;
            return;
        };
        let injector = match (injecting, tx_chains, rates) {
            (true, Some(tx_chains), Some(rates_version)) => {
                Some(super::super::monitor_inject::Injector {
                    width_mhz: plan.width_mhz(),
                    two_ghz: plan.primary.band == super::super::native_band::Band::Two,
                    tx_chains,
                    rates_version,
                })
            }
            _ => None,
        };
        state.monitor = Some(Box::new(Session {
            capture,
            queue,
            injector,
        }));
        *self.monitor.token.lock() = Some(token);
        // BSS_CHANGED_MU_GROUPS for the new listener.
        self.monitor.mu.lock().resend();
        if injector.is_some() {
            if let Some(cookie) = self.monitor.open_injection() {
                INJECTING.lock().push((cookie, self.me.clone()));
                narf_net::iface::enable_monitor_tx(token, cookie, monitor_inject);
            }
        }
    }

    /// The injection program's power source (§3.11): Linux by default; with
    /// signed role power, the tag11 program, whose absence leaves the
    /// listener receive-only.
    fn monitor_power_source(&self, owner: &mut Owner) -> Option<TxPowerSource> {
        if !self.environment.signed_power {
            return Some(TxPowerSource::Linux);
        }
        let request = owner.monitor_power_request().ok()?;
        let asset = (self.environment.ap_power)(&request).ok()?;
        Some(TxPowerSource::Signed(asset, request.binding))
    }

    /// `iwl_mvm_update_mu_groups` on the ordered control slot.
    fn send_mu_groups(&self) {
        let Some(mut slot) = self.control.try_lock() else {
            return;
        };
        if slot.is_some() {
            return;
        }
        let Some(device) = self.me.upgrade() else {
            return;
        };
        let Some(body) = self.monitor.mu.lock().take() else {
            return;
        };
        *slot = Some(Work::new(async move {
            let mut state = device.state.lock().await;
            if state.monitor.is_some() {
                if let Some(owner) = state.owner.as_mut() {
                    use super::super::monitor_mu::{COMMAND, GROUP};
                    let _ = owner.ap_hardware().command(GROUP, COMMAND, &body).await;
                }
            }
        }));
    }

    fn start_monitor_control(&self, start: bool) {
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
            if start {
                device.monitor_start_locked(&mut state).await;
            } else {
                device.monitor_stop_locked(&mut state).await;
            }
        }));
    }

    /// System suspend: hold the listener down and retire it.
    pub(super) async fn monitor_hold(&self) {
        self.monitor.held.store(true, Ordering::Release);
        poll_fn(|cx| {
            if progress::poll_work(&self.control, cx).is_pending() {
                return Poll::Pending;
            }
            match self.state.try_lock() {
                Some(state) if state.monitor.is_none() => Poll::Ready(()),
                Some(state) => {
                    drop(state);
                    self.start_monitor_control(false);
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                None => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            }
        })
        .await
    }

    pub(super) fn monitor_release(&self) {
        self.monitor.held.store(false, Ordering::Release);
    }

    /// The pump's monitor step: follow administrative UP/DOWN, restart a
    /// stopped firmware before a new listener, then copy REPLY_RX_MPDU_CMD
    /// captures out of State and publish them after every guard is gone.
    pub(super) fn monitor_step(&self, cx: Option<&mut Context<'_>>) {
        let mut fallback = Context::from_waker(Waker::noop());
        if progress::poll_work(&self.control, cx.unwrap_or(&mut fallback)).is_pending() {
            return;
        }
        let want = self.source.invoke(|| Ok(())).is_ok()
            && !self.monitor.held.load(Ordering::Acquire)
            && !self.suspended.load(Ordering::Acquire)
            && !self.wowlan_d3.load(Ordering::Acquire)
            && narf_net::iface::lookup(self.name()).is_some_and(|link| {
                link.link_up && link.link_layer == narf_net::iface::LinkLayer::Ieee80211Radiotap
            });
        if !want {
            self.monitor.refused.store(false, Ordering::Release);
        }
        let Some(mut state) = self.state.try_lock() else {
            return;
        };
        let running = state.monitor.is_some();
        if want != running {
            if want && self.monitor.refused.load(Ordering::Acquire) {
                return;
            }
            let failed = state.owner.as_ref().is_none_or(|o| o.station_failed());
            drop(state);
            if want && failed {
                // `Operation::Recover` requires the terminal station flag.
                if !self.terminal.load(Ordering::Acquire) {
                    self.down(true);
                }
                if self.begin(Operation::Recover).is_err() {
                    self.monitor.refused.store(true, Ordering::Release);
                }
                return;
            }
            self.start_monitor_control(want);
            return;
        }
        if !running {
            if let Some(owner) = state.owner.as_mut() {
                if !owner.station_failed() {
                    let _ = owner.station_poll_idle();
                }
                owner.ap_hardware().notifications.clear();
            }
            return;
        }
        let State { owner, monitor, .. } = &mut *state;
        let (Some(owner), Some(session)) = (owner.as_mut(), monitor.as_mut()) else {
            return;
        };
        let hw = owner.ap_hardware();
        if hw.poll().is_err() {
            self.monitor.refused.store(true, Ordering::Release);
            drop(state);
            self.start_monitor_control(false);
            return;
        }
        hw.retire_transmits();
        let mut frames = Vec::new();
        for _ in 0..64 {
            let Some(packet) = hw.notifications.pop_front() else {
                break;
            };
            if (packet.header.group_id, packet.header.cmd) == (0, 0xc1) {
                if let Some(mpdu) = hw.ap_mpdu(&packet.payload) {
                    self.monitor.mu.lock().on_frame(mpdu.frame);
                }
            }
            let frame = match (packet.header.group_id, packet.header.cmd) {
                (0, 0xc1) => session
                    .capture
                    .capture(&packet.payload, packet.receive_queue),
                // RX_NO_DATA_NOTIF, default queue only (iwl_mvm_rx_mq).
                (5, 0xf5) if packet.receive_queue == 0 => session.capture.no_data(&packet.payload),
                _ => None,
            };
            frames.extend(frame);
        }
        let injected =
            super::super::monitor_session::drain_injection(&self.monitor.inject_queue, hw, session);
        drop(state);
        if injected.is_err() {
            self.monitor.refused.store(true, Ordering::Release);
            self.start_monitor_control(false);
            return;
        }
        if self.monitor.mu.lock().pending() {
            self.send_mu_groups();
        }
        let token = *self.monitor.token.lock();
        if let Some(token) = token {
            for frame in frames {
                if !narf_net::iface::on_monitor_frame_from(token, &frame) {
                    break;
                }
            }
        }
    }
}
