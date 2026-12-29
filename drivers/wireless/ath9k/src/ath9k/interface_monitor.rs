// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath9k/. See LICENSES.md.

//! Receive-only monitor mode (`NL80211_IFTYPE_MONITOR`) on the shared
//! netdev. Linux ath9k accepts a monitor vif and mac80211 adds the mode
//! to every wiphy; here the single netdev switches its role down-only,
//! keeps the selected channel across radio generations, starts capture
//! on administrative UP and publishes radiotap only to AF_PACKET
//! (link type 803). Injection is refused: no monitor TX hook is ever
//! installed. Built-in only; the `.ko` netif bridge carries no monitor
//! surface yet, so the module never advertises the mode.
#[cfg(feature = "builtin")]
use super::ChannelIface;
use super::{Device, Netdev};
use crate::ath9k::packet::Port;
#[cfg(feature = "module")]
use crate::ath9k::platform::compat::narf_lib;
use crate::ath9k::station::{Engine, Environment, Phase};
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use narf_lib::sync::IrqSafeSpinLock;
use narf_wireless::WirelessError;

pub(super) const IFTYPE_STATION: u32 = 2;
pub(super) const IFTYPE_MONITOR: u32 = 6;
/// `NL80211_MNTR_FLAG_CONTROL | NL80211_MNTR_FLAG_OTHER_BSS`: the passive
/// capture profile. ACTIVE (injection), FCSFAIL, PLCPFAIL, COOK_FRAMES
/// and SKIP_TX are refused rather than silently weakened.
const FLAGS_SUPPORTED: u32 = (1 << 3) | (1 << 4);

/// Mode state shared by the netdev and every radio generation behind
/// it, so a retune/reset successor resumes the selected role and the
/// capture generation is fenced by the AF_PACKET token, never by a
/// stale generation's say-so.
pub(in crate::ath9k) struct MonitorState {
    mode: AtomicU32,
    channel: IrqSafeSpinLock<Option<narf_wireless::monitor::Channel>>,
    #[cfg(feature = "builtin")]
    token: IrqSafeSpinLock<Option<narf_net::iface::MonitorRxToken>>,
    /// The promiscuous filter may still be programmed on the current
    /// radio and must be restored before station service resumes.
    filter_dirty: AtomicBool,
    /// Capture failed on this UP period; do not retry until DOWN.
    refused: AtomicBool,
}

impl MonitorState {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            mode: AtomicU32::new(IFTYPE_STATION),
            channel: IrqSafeSpinLock::new(None),
            #[cfg(feature = "builtin")]
            token: IrqSafeSpinLock::new(None),
            filter_dirty: AtomicBool::new(false),
            refused: AtomicBool::new(false),
        })
    }
    pub(super) fn mode(&self) -> u32 {
        self.mode.load(Ordering::Acquire)
    }
    pub(super) fn is_monitor(&self) -> bool {
        self.mode() == IFTYPE_MONITOR
    }
    pub(super) fn validate_flags(flags: u32) -> Result<(), WirelessError> {
        if flags & !FLAGS_SUPPORTED == 0 {
            Ok(())
        } else {
            Err(WirelessError::NotSupported)
        }
    }
    /// End the AF_PACKET capture generation, if any.
    pub(super) fn close_capture(&self) {
        #[cfg(feature = "builtin")]
        let token = self.token.lock().take();
        #[cfg(feature = "builtin")]
        if let Some(token) = token {
            narf_net::iface::end_monitor_rx(token);
        }
    }
}

impl<P: Port + Send + 'static, E: Environment + 'static, K: Engine + Send + 'static>
    Device<P, E, K>
{
    pub(super) fn monitor_mode(&self) -> u32 {
        self.monitor.mode()
    }

    /// Down-only role switch (`NL80211_CMD_SET_INTERFACE`). Refused
    /// while administratively UP, associated, or on a radio that is
    /// not passive; the link layer moves with the mode.
    pub(super) fn set_monitor_iftype(&self, mode: u32) -> Result<(), WirelessError> {
        if !matches!(mode, IFTYPE_STATION | IFTYPE_MONITOR) {
            return Err(WirelessError::NotSupported);
        }
        #[cfg(not(feature = "builtin"))]
        if mode == IFTYPE_MONITOR {
            return Err(WirelessError::NotSupported);
        }
        if mode == self.monitor.mode() {
            return Ok(());
        }
        if self.closed.load(Ordering::Acquire) || !self.current() {
            return Err(WirelessError::Busy);
        }
        #[cfg(feature = "builtin")]
        if narf_net::iface::lookup(&self.name).is_some_and(|entry| entry.link_up || entry.carrier) {
            return Err(WirelessError::Busy);
        }
        {
            let radio = super::lock_radio(&self.radio).ok_or(WirelessError::Busy)?;
            if !matches!(radio.phase(), Phase::Prepared | Phase::Passive) || radio.peer().is_some()
            {
                return Err(WirelessError::Busy);
            }
        }
        // Close any capture generation before the representation moves.
        self.monitor.close_capture();
        #[cfg(feature = "builtin")]
        narf_net::iface::set_link_layer(
            &self.name,
            if mode == IFTYPE_MONITOR {
                narf_net::iface::LinkLayer::Ieee80211Radiotap
            } else {
                narf_net::iface::LinkLayer::Ethernet
            },
        )
        .map_err(|_| WirelessError::Busy)?;
        self.monitor.mode.store(mode, Ordering::Release);
        self.monitor.refused.store(false, Ordering::Release);
        self.clear_rx();
        Ok(())
    }

    /// Retain a receive-only channel while down. Only a 20 MHz primary
    /// this radio's mask and current regulatory policy admit; wider
    /// geometries need the qualified HT40 owner and are refused, never
    /// narrowed. The retune itself happens on administrative UP, in
    /// the generation worker, through the same cold-generation path
    /// as a station channel change.
    pub(super) fn set_monitor_channel(
        &self,
        channel: narf_wireless::monitor::Channel,
    ) -> Result<(), WirelessError> {
        if !self.monitor.is_monitor() {
            return Err(WirelessError::NotSupported);
        }
        #[cfg(feature = "builtin")]
        if narf_net::iface::lookup(&self.name).is_some_and(|entry| entry.link_up) {
            return Err(WirelessError::Busy);
        }
        if !matches!(channel.width, 0 | 1)
            || channel.center1_mhz != channel.frequency_mhz
            || channel.center2_mhz != 0
        {
            return Err(WirelessError::NotSupported);
        }
        let frequency =
            u16::try_from(channel.frequency_mhz).map_err(|_| WirelessError::InvalidArgs)?;
        crate::ath9k::channels::channel(frequency).map_err(|_| WirelessError::InvalidArgs)?;
        let radio = super::lock_radio(&self.radio).ok_or(WirelessError::Busy)?;
        // The channel1-only reference selector, as in scan admission.
        let reference = radio.channel_mask() == 1 && frequency == 2412;
        if !crate::ath9k::channels::admits(radio.channel_mask(), frequency)
            || !reference && !super::permitted(frequency)
        {
            return Err(WirelessError::NotSupported);
        }
        drop(radio);
        *self.monitor.channel.lock() = Some(channel);
        self.monitor.refused.store(false, Ordering::Release);
        Ok(())
    }

    /// The cold retune the worker must run before capture can start on
    /// the selected channel, if the radio is not already there.
    #[cfg(feature = "builtin")]
    pub(super) fn monitor_transition(&self) -> Option<crate::ath9k::channels::Transition> {
        if !self.monitor.is_monitor()
            || self.closed.load(Ordering::Acquire)
            || !self.current()
            || self.monitor.refused.load(Ordering::Acquire)
        {
            return None;
        }
        let entry = narf_net::iface::lookup(&self.name)?;
        if !entry.link_up || entry.link_layer != narf_net::iface::LinkLayer::Ieee80211Radiotap {
            return None;
        }
        let channel = (*self.monitor.channel.lock())?;
        let frequency = u16::try_from(channel.frequency_mhz).ok()?;
        let current = self.radio.try_lock()?.frequency_mhz();
        if current == frequency {
            return None;
        }
        match self.retune_channel(frequency) {
            Ok(transition) => Some(transition),
            Err(_) => {
                self.monitor.refused.store(true, Ordering::Release);
                narf_net::iface::set_link_state(&self.name, false);
                None
            }
        }
    }

    /// Restore the station receive filter if a capture left the
    /// promiscuous one programmed. Runs before station service.
    pub(super) fn restore_station_filter(&self) {
        if !self.monitor.filter_dirty.load(Ordering::Acquire) {
            return;
        }
        if let Some(mut radio) = self.radio.try_lock() {
            if radio.set_monitor_filter(false).is_ok() {
                self.monitor.filter_dirty.store(false, Ordering::Release);
            }
        }
    }

    /// Capture service for one worker pass. Follows administrative
    /// UP/DOWN exactly: DOWN (or a stale generation, or a mode switch)
    /// ends the token and restores the station filter; UP on the
    /// selected channel programs the promiscuous filter first and
    /// only then begins the AF_PACKET generation.
    #[cfg(feature = "builtin")]
    pub(super) fn drain_monitor(&self) -> bool {
        if !self.current() || self.closed.load(Ordering::Acquire) {
            self.monitor.close_capture();
            return false;
        }
        let entry = narf_net::iface::lookup(&self.name);
        let want = entry.as_ref().is_some_and(|entry| {
            entry.link_up && entry.link_layer == narf_net::iface::LinkLayer::Ieee80211Radiotap
        });
        if !want {
            self.monitor.close_capture();
            self.monitor.refused.store(false, Ordering::Release);
            self.restore_station_filter();
            return false;
        }
        if self.monitor.refused.load(Ordering::Acquire) {
            return false;
        }
        let entry = entry.unwrap();
        // A selected channel the radio has not retuned to yet is the
        // worker's transition; never capture on the wrong channel.
        let channel = *self.monitor.channel.lock();
        if let Some(channel) = channel {
            let frequency = self
                .radio
                .try_lock()
                .map(|radio| u32::from(radio.frequency_mhz()));
            if frequency != Some(channel.frequency_mhz) {
                return false;
            }
        }
        let token = *self.monitor.token.lock();
        if token.is_none() {
            let started = (|| -> Result<narf_net::iface::MonitorRxToken, WirelessError> {
                let mut radio = self.radio.try_lock().ok_or(WirelessError::Busy)?;
                self.start(&mut radio)
                    .map_err(|_| WirelessError::HardwareError)?;
                radio
                    .set_monitor_filter(true)
                    .map_err(|_| WirelessError::HardwareError)?;
                self.monitor.filter_dirty.store(true, Ordering::Release);
                drop(radio);
                narf_net::iface::begin_monitor_rx(&entry).ok_or(WirelessError::Busy)
            })();
            match started {
                Ok(token) => *self.monitor.token.lock() = Some(token),
                Err(WirelessError::Busy) => return false,
                Err(_) => {
                    self.monitor.refused.store(true, Ordering::Release);
                    self.restore_station_filter();
                    narf_net::iface::set_link_state(&self.name, false);
                    return false;
                }
            }
        }
        let frames = {
            let Some(mut radio) = self.radio.try_lock() else {
                return false;
            };
            match radio.poll_monitor() {
                Ok(frames) => frames,
                Err(_) => {
                    drop(radio);
                    self.monitor.close_capture();
                    self.monitor.refused.store(true, Ordering::Release);
                    narf_net::iface::set_link_state(&self.name, false);
                    return false;
                }
            }
        };
        let progress = !frames.is_empty();
        let current_token = *self.monitor.token.lock();
        if let Some(token) = current_token {
            if !self.current() {
                self.monitor.close_capture();
                return progress;
            }
            for frame in &frames {
                if !narf_net::iface::on_monitor_frame_from(token, frame) {
                    self.monitor.close_capture();
                    break;
                }
            }
        }
        progress
    }
}

impl<P: Port + Send + 'static, E: Environment + 'static, K: Engine + Send + 'static>
    Netdev<P, E, K>
{
    pub(super) fn monitor_mode(&self) -> u32 {
        self.monitor.mode()
    }
}
