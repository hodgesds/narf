// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath10k/. See LICENSES.md.

//! Receive-only monitor role on the home netdev (issue #2981).
//! The role switch is down-only; the selected channel is retained
//! while down, administrative UP starts the monitor vdev through
//! the service worker (`wmi_runtime::monitor`), and capture is
//! published only to the AF_PACKET generation (link type 803).
//! Injection is refused: no monitor TX hook is ever installed and
//! the Ethernet enqueue path refuses mode 6.
use super::*;

pub(super) const IFTYPE_MONITOR: u8 = 6;

impl<T: Hif + HostMemory + HttMemory + Send + 'static> Device<T> {
    pub(super) fn monitor_mode(&self) -> bool {
        self.mode.load(Ordering::Acquire) == IFTYPE_MONITOR
    }
    /// End the AF_PACKET capture generation, if any. The generation
    /// fence is the token: frames from a stale generation are never
    /// published after DOWN, a mode switch or closure.
    pub(super) fn close_monitor_capture(&self) {
        let token = self.monitor_token.lock().take();
        if let Some(token) = token {
            narf_net::iface::end_monitor_rx(token);
        }
    }
    pub(super) fn monitor_validate_flags(&self, flags: u32) -> Result<(), WirelessError> {
        if self.client || self.go {
            return Err(WirelessError::NotSupported);
        }
        wmi_runtime::monitor::validate_flags(flags).map_err(|_| WirelessError::NotSupported)
    }
    /// Retain a receive-only channel while down
    /// (`NL80211_CMD_SET_WIPHY` monitor channel / `iw set channel`).
    /// Geometry is validated here and again against regulatory
    /// policy at start; widths above 80 MHz are refused.
    pub(super) fn monitor_set_channel(
        &self,
        channel: narf_wireless::monitor::Channel,
    ) -> Result<(), WirelessError> {
        if self.client || self.go || !self.monitor_mode() {
            return Err(WirelessError::NotSupported);
        }
        if self.closed.load(Ordering::Acquire) || self.retired.load(Ordering::Acquire) {
            return Err(WirelessError::HardwareError);
        }
        if narf_net::iface::lookup(&self.name).is_some_and(|entry| entry.link_up) {
            return Err(WirelessError::Busy);
        }
        let frequency =
            u16::try_from(channel.frequency_mhz).map_err(|_| WirelessError::InvalidArgs)?;
        if !self.frequencies.contains(&frequency) || channel.width > 3 {
            return Err(WirelessError::NotSupported);
        }
        let domain = self.policy.current().map_err(error)?;
        wmi_runtime::receive_permission(&domain, &[frequency]).map_err(error)?;
        *self.monitor_channel.lock() = Some(channel);
        self.monitor_refused.store(false, Ordering::Release);
        self.kick();
        Ok(())
    }
    /// Monitor service for one worker pass, following
    /// administrative UP/DOWN exactly (`ath10k_monitor_recalc`):
    /// DOWN or leaving the role ends the capture generation first,
    /// then stops/deletes the vdev; UP with a selected channel and
    /// a free radio creates/starts it and only then begins the
    /// AF_PACKET generation.
    pub(super) async fn service_monitor(&self) {
        if self.client || self.go {
            return;
        }
        let entry = narf_net::iface::lookup(&self.name);
        let link_up = entry.as_ref().is_some_and(|entry| {
            entry.link_up && entry.link_layer == narf_net::iface::LinkLayer::Ieee80211Radiotap
        });
        let channel = *self.monitor_channel.lock();
        // A token whose generation is no longer current (DOWN, mode
        // switch, re-registration) closes capture before any stop.
        let token_current = self
            .monitor_token
            .lock()
            .is_some_and(narf_net::iface::monitor_rx_current);
        if self.monitor_token.lock().is_some() && !token_current {
            self.close_monitor_capture();
        }
        let radio_free = self
            .radio
            .try_lock()
            .is_some_and(|radio| radio.monitor_radio_free() || radio.monitor_active());
        match wmi_runtime::monitor::recalc(
            self.monitor_mode() && !self.closed.load(Ordering::Acquire),
            link_up,
            channel.is_some(),
            radio_free,
        ) {
            wmi_runtime::monitor::Recalc::Stop => {
                self.close_monitor_capture();
                self.monitor_refused.store(false, Ordering::Release);
                let exists = self
                    .radio
                    .try_lock()
                    .is_some_and(|radio| radio.monitor_exists());
                if exists {
                    let mut radio = self.radio.lock().await;
                    let validate = || {
                        if self.retired.load(Ordering::Acquire) {
                            Err(Error::Failed)
                        } else {
                            Ok(())
                        }
                    };
                    if radio.stop_monitor(&validate).await.is_err() {
                        self.close();
                    }
                }
            }
            wmi_runtime::monitor::Recalc::Refused => {
                self.close_monitor_capture();
                if channel.is_none() {
                    // No channel context: Linux has nothing to bind
                    // the monitor vdev to; the interface stays down.
                    narf_net::iface::set_link_state(&self.name, false);
                }
            }
            wmi_runtime::monitor::Recalc::Start => {
                if self.monitor_refused.load(Ordering::Acquire) {
                    return;
                }
                let active = self
                    .radio
                    .try_lock()
                    .is_some_and(|radio| radio.monitor_active());
                if !active {
                    let Some(channel) = channel else {
                        return;
                    };
                    let domain = match self.policy.current() {
                        Ok(domain) => domain,
                        Err(_) => {
                            self.monitor_refused.store(true, Ordering::Release);
                            narf_net::iface::set_link_state(&self.name, false);
                            return;
                        }
                    };
                    let mut radio = self.radio.lock().await;
                    // Re-check under the radio lock: a role/link
                    // change while waiting must not start capture.
                    if !self.monitor_mode()
                        || self.closed.load(Ordering::Acquire)
                        || !narf_net::iface::lookup(&self.name).is_some_and(|entry| entry.link_up)
                    {
                        return;
                    }
                    let validate = || {
                        if self.closed.load(Ordering::Acquire)
                            || self.retired.load(Ordering::Acquire)
                            || !self.monitor_mode()
                        {
                            Err(Error::Failed)
                        } else {
                            self.policy.current().map(|_| ())
                        }
                    };
                    match radio
                        .start_monitor(self.mac, channel, &domain, &validate)
                        .await
                    {
                        Ok(()) => {}
                        Err(_) => {
                            drop(radio);
                            self.monitor_refused.store(true, Ordering::Release);
                            narf_net::iface::set_link_state(&self.name, false);
                            return;
                        }
                    }
                    drop(radio);
                }
                // Capture generation begins only after the vdev is
                // started, on the current netdev registration.
                if self.monitor_token.lock().is_none() {
                    let Some(entry) = narf_net::iface::lookup(&self.name) else {
                        return;
                    };
                    match narf_net::iface::begin_monitor_rx(&entry) {
                        Some(token) => *self.monitor_token.lock() = Some(token),
                        None => return,
                    }
                }
                let frames = {
                    let Some(mut radio) = self.radio.try_lock() else {
                        return;
                    };
                    match radio.poll_monitor_now() {
                        Ok(frames) => frames,
                        Err(_) => {
                            drop(radio);
                            self.close_monitor_capture();
                            self.monitor_refused.store(true, Ordering::Release);
                            narf_net::iface::set_link_state(&self.name, false);
                            return;
                        }
                    }
                };
                let current_token = *self.monitor_token.lock();
                if let Some(token) = current_token {
                    if !self.monitor_mode() || self.closed.load(Ordering::Acquire) {
                        self.close_monitor_capture();
                        return;
                    }
                    for frame in &frames {
                        if !narf_net::iface::on_monitor_frame_from(token, frame) {
                            self.close_monitor_capture();
                            break;
                        }
                    }
                }
            }
        }
    }
}
