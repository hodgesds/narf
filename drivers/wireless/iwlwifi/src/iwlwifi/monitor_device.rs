// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Gen3 (Sc/Bz MLD, API89) NL80211_IFTYPE_MONITOR netdev mode. Linux
//! iwlwifi sets WANT_MONITOR_VIF and never combines a monitor with another
//! interface, so this netdev switches its single role down-only, keeps the
//! selected channel (`local->monitor_chanreq`), starts the native listener
//! when the interface is administratively UP and publishes radiotap only
//! to AF_PACKET. RX metadata follows mld/rx.c or mvm/rxmq.c.
pub(super) use super::super::monitor_session::Host;
use super::super::{
    monitor_session::{self, Session},
    monitor_wire,
};
use super::*;
use narf_lib::tcb_arena::TcbArc;
use narf_wireless::monitor::Channel;

impl Device {
    pub(super) fn monitor_capable(hardware: &Hardware) -> bool {
        monitor_session::supported(hardware)
    }

    /// cfg80211's default chandef: the first channel of the first band,
    /// 20MHz without HT.
    fn default_monitor_channel(&self) -> Option<Channel> {
        let first = super::super::native_band::Channel::legacy(*self.channels.first()?)?;
        Some(Channel {
            frequency_mhz: first.frequency(),
            width: 0,
            center1_mhz: first.frequency(),
            center2_mhz: 0,
        })
    }

    fn monitor_plan(&self, channel: Channel) -> Result<monitor_wire::Plan, WirelessError> {
        monitor_wire::Plan::new(channel, self.phy, &self.channels, &self.six_channels)
    }

    /// `NL80211_CMD_SET_INTERFACE` into or out of MONITOR while down.
    pub(super) fn monitor_set_mode(&self, mode: u32) -> Result<(), WirelessError> {
        let entering = mode == monitor_wire::IFTYPE;
        if entering && !self.monitor.capable
            || !(entering
                || mode == 2
                || mode == 3 && self.ap_capable
                || matches!(mode, 8 | 9) && self.go_capable)
        {
            return Err(WirelessError::NotSupported);
        }
        if self.p2p.active() {
            return Err(WirelessError::Busy);
        }
        let _lease = self.radio_control.try_reserve()?;
        if self.link_up() || narf_net::iface::lookup(self.name()).is_some_and(|link| link.link_up) {
            return Err(WirelessError::Busy);
        }
        let state = self.state.try_lock().ok_or(WirelessError::Busy)?;
        if state.ap.is_some()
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
        let native = {
            let _admission = self.admission.lock();
            let native = {
                let mut role = self.ap_host.role.lock();
                let retired = role.retire();
                *role = narf_net::native_emission::ProviderLifetime::new();
                retired
            };
            self.mode_generation.store(generation, Ordering::Release);
            self.mode.store(
                if entering { monitor_wire::IFTYPE } else { 2 },
                Ordering::Release,
            );
            self.ap_host.early.lock().clear();
            self.set_link_locked(false);
            native
        };
        drop(state);
        native.notify();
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
        self.monitor_plan(channel)?;
        *self.monitor.channel.lock() = Some(channel);
        self.monitor.refused.store(false, Ordering::Release);
        Ok(())
    }

    /// Drop the AF_PACKET generation and the native owner. The caller's
    /// transport stop or restart retires the firmware contexts.
    pub(super) fn retire_monitor(&self, state: &mut State) {
        self.monitor.close_injection();
        let token = self.monitor.token.lock().take();
        if let Some(token) = token {
            narf_net::iface::end_monitor_rx(token);
        }
        state.monitor = None;
    }

    async fn monitor_start_locked(&self, state: &mut State) {
        if state.monitor.is_some() || self.current_iftype() != monitor_wire::IFTYPE {
            return;
        }
        let channel = *self.monitor.channel.lock();
        let Some(plan) = channel.and_then(|channel| self.monitor_plan(channel).ok()) else {
            self.monitor.refused.store(true, Ordering::Release);
            return;
        };
        if (state.needs_reset || state.hardware.is_failed()) && self.recover(state).await.is_err() {
            self.monitor.refused.store(true, Ordering::Release);
            return;
        }
        let result = crate::future_heap::build(|| {
            Session::start(
                &mut state.hardware,
                plan,
                self.mac,
                &self.policy,
                self.tx_chains,
            )
        })
        .await;
        let Ok(session) = result else {
            self.monitor.refused.store(true, Ordering::Release);
            self.stop_locked(state).await;
            return;
        };
        // Begin the capture generation only after the native receipts.
        let token = narf_net::iface::lookup(self.name())
            .filter(|link| link.link_up)
            .and_then(|link| narf_net::iface::begin_monitor_rx(&link));
        let Some(token) = token else {
            self.stop_locked(state).await;
            return;
        };
        let injecting = session.injector.is_some();
        state.monitor = Some(Box::new(session));
        *self.monitor.token.lock() = Some(token);
        // BSS_CHANGED_MU_GROUPS for the new listener.
        self.monitor.mu.lock().resend();
        if injecting {
            if let Some(cookie) = self.monitor.open_injection() {
                narf_net::iface::enable_monitor_tx(token, cookie, monitor_inject);
            }
        }
    }

    /// `iwl_mld_update_mu_groups` / `iwl_mvm_update_mu_groups` on the
    /// ordered control slot.
    fn send_mu_groups(self: &TcbArc<Self>) {
        let Some(mut slot) = self.control.try_lock() else {
            return;
        };
        if slot.is_some() {
            return;
        }
        let Some(body) = self.monitor.mu.lock().take() else {
            return;
        };
        let device = self.clone();
        *slot = Some(Work::new(async move {
            let mut state = device.state.lock().await;
            if state.monitor.is_some() {
                use super::super::monitor_mu::{COMMAND, GROUP};
                let _ = state.hardware.command(GROUP, COMMAND, &body).await;
            }
        }));
    }

    fn start_monitor_control(self: &TcbArc<Self>, start: bool) {
        let Some(mut slot) = self.control.try_lock() else {
            return;
        };
        if slot.is_some() {
            return;
        }
        let device = self.clone();
        *slot = Some(Work::new(async move {
            let mut state = device.state.lock().await;
            if start {
                device.monitor_start_locked(&mut state).await;
            } else {
                device.retire_monitor(&mut state);
                device.stop_locked(&mut state).await;
            }
        }));
    }

    /// The pump's monitor step: follow administrative UP/DOWN, then copy
    /// REPLY_RX_MPDU_CMD captures out of State and publish them after
    /// every native guard is released.
    pub(super) fn monitor_step(self: &TcbArc<Self>, cx: Option<&mut Context<'_>>) {
        let mut fallback = Context::from_waker(Waker::noop());
        if self.poll_control(cx.unwrap_or(&mut fallback)).is_pending() {
            return;
        }
        let source = self.source.invoke(|| Ok(())).is_ok();
        let want = source
            && self.current_owner()
            && !self.quarantined.load(Ordering::Acquire)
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
            drop(state);
            self.start_monitor_control(want);
            return;
        }
        if !running {
            if !state.needs_reset && !state.stop_completed && !state.hardware.is_failed() {
                let _ = state.hardware.poll();
            }
            state.hardware.notifications.clear();
            return;
        }
        let State {
            hardware, monitor, ..
        } = state.as_mut();
        if hardware.poll().is_err() {
            self.monitor.refused.store(true, Ordering::Release);
            drop(state);
            self.start_monitor_control(false);
            return;
        }
        hardware.retire_transmits();
        let session = monitor.as_mut().unwrap();
        let mut frames = Vec::new();
        for _ in 0..64 {
            let Some(packet) = hardware.notifications.pop_front() else {
                break;
            };
            if (packet.header.group_id, packet.header.cmd) == (0, 0xc1) {
                if let Some(mpdu) = hardware.ap_mpdu(&packet.payload) {
                    self.monitor.mu.lock().on_frame(mpdu.frame);
                }
            }
            let frame = match (packet.header.group_id, packet.header.cmd) {
                (0, 0xc1) => session
                    .capture
                    .capture(&packet.payload, packet.receive_queue),
                // mvm RX_NO_DATA_NOTIF, default queue only (iwl_mvm_rx_mq);
                // the MLD decoder refuses it.
                (5, 0xf5) if packet.receive_queue == 0 => session.capture.no_data(&packet.payload),
                _ => None,
            };
            frames.extend(frame);
        }
        let injected = super::super::monitor_session::drain_injection(
            &self.monitor.inject_queue,
            hardware,
            session,
        );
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

/// The `narf_net` radiotap injection hook (`ieee80211_monitor_start_xmit`).
fn monitor_inject(cookie: u64, frame: &[u8]) -> Result<(), ()> {
    let device = ACTIVE.lock().clone().ok_or(())?;
    device.monitor.inject(cookie, frame)
}
