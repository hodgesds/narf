// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath10k/. See LICENSES.md.

//! Receive-only monitor mode (`NL80211_IFTYPE_MONITOR`, issue #2981).
//!
//! Linux ath10k keeps a dedicated monitor vdev beside the managed
//! vdevs: `ath10k_monitor_vdev_create` sends `WMI_VDEV_CREATE` with
//! `WMI_VDEV_TYPE_MONITOR`, `ath10k_monitor_vdev_start` binds it to
//! the channel context (`WMI_VDEV_START` + `WMI_VDEV_UP`, AID 0),
//! and `ath10k_monitor_recalc` starts it only when needed (a monitor
//! vif exists) and allowed (a channel context is present, no
//! multi-channel CAC). The monitor vdev type itself is the
//! promiscuous filter: firmware delivers other-BSS, multicast,
//! management and control frames on it that the managed vdev's
//! directed receive refuses. Capture is published as radiotap
//! (link type 803) to authorized AF_PACKET readers only; it never
//! enters Ethernet/IP ingress or the station RX epoch, and no
//! monitor TX hook is installed, so injection is refused.
//!
//! Here the single home netdev switches role down-only (the ath9k /
//! mt76 in-tree monitor contract), so the monitor vdev runs
//! exclusively: no station peer, AP, P2P role, scan or ROC may share
//! the radio while it is started. That is stricter than Linux's
//! concurrent monitor vif, never weaker capture. Built-in first;
//! the `.ko` netif bridge carries no monitor surface, so the module
//! never advertises the mode.
use super::*;
use crate::ath10k::regulatory::Permission;
use alloc::boxed::Box;

/// `NL80211_MNTR_FLAG_CONTROL | NL80211_MNTR_FLAG_OTHER_BSS`: the
/// passive capture profile. ACTIVE (injection), FCSFAIL, PLCPFAIL,
/// COOK_FRAMES and SKIP_TX are refused rather than silently weakened.
pub(in crate::ath10k) const FLAGS_SUPPORTED: u32 = (1 << 3) | (1 << 4);

/// Validate an explicitly supplied MONITOR_FLAGS mask.
pub(in crate::ath10k) fn validate_flags(flags: u32) -> Result<(), Error> {
    if flags & !FLAGS_SUPPORTED == 0 {
        Ok(())
    } else {
        Err(Error::Unsupported)
    }
}

/// Linux `ath10k_monitor_recalc` in this driver's exclusive-role
/// form: needed is a monitor netdev administratively UP with a
/// selected channel; allowed is a radio with no other owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::ath10k) enum Recalc {
    /// Start (or keep) the monitor vdev.
    Start,
    /// Stop and delete the monitor vdev.
    Stop,
    /// Needed but not allowed; capture must not start.
    Refused,
}

pub(in crate::ath10k) fn recalc(
    monitor_mode: bool,
    link_up: bool,
    channel_selected: bool,
    radio_free: bool,
) -> Recalc {
    if !monitor_mode || !link_up {
        Recalc::Stop
    } else if !channel_selected || !radio_free {
        Recalc::Refused
    } else {
        Recalc::Start
    }
}

/// The started monitor vdev and its bounded capture queue.
#[derive(Debug)]
pub(super) struct Monitor {
    vdev: p2p::Vdev,
    frequency: u16,
    started: bool,
    frames: VecDeque<Vec<u8>>,
}

const CAPTURE_FRAMES: usize = 256;

impl Monitor {
    fn push(&mut self, frame: Vec<u8>) {
        if self.frames.len() == CAPTURE_FRAMES {
            // Capture loss under overload is dropped, never back-pressured
            // into firmware RX buffer ownership.
            return;
        }
        if self.frames.try_reserve(1).is_ok() {
            self.frames.push_back(frame);
        }
    }
}

/// One RAW HTT MSDU as radiotap + original MPDU. The native RAW
/// image carries FCS, which is stripped; descriptor error bits
/// (including FCS/PLCP failure, which the flags profile refuses)
/// drop the frame. No RA/BSSID filter is applied: other-BSS and
/// multicast frames are the point of the monitor vdev. Only the
/// actually-observed channel is reported; no signal, rate or
/// timestamp is synthesized from descriptor fields this driver
/// does not decode.
pub(super) fn capture_msdu(frequency: u16, status: u8, msdu: &htt::rx::Msdu) -> Option<Vec<u8>> {
    if msdu.offload.is_some() || !matches!(status, 1 | 6 | 10) {
        return None;
    }
    let descriptor = &msdu.descriptor;
    let word = |at: usize| u32::from_le_bytes(descriptor[at..at + 4].try_into().unwrap());
    let attention = word(4);
    // The same descriptor error mask the station RAW path refuses
    // (`data::raw_frame`): FCS, PLCP, decrypt and peer-index errors
    // never reach capture under the passive flags profile.
    let errors = (1 << 3)
        | (1 << 4)
        | (1 << 7)
        | (1 << 8)
        | (1 << 13)
        | (1 << 16)
        | (1 << 17)
        | (1 << 27)
        | (1 << 28)
        | (1 << 30);
    if attention & (1 << 31) == 0
        || attention & errors != 0
        || (word(24) & 0x3fff) as usize != msdu.payload.len()
        || !(14..=4096).contains(&msdu.payload.len())
    {
        return None;
    }
    let frame = &msdu.payload[..msdu.payload.len() - 4];
    narf_wireless::monitor::encode(
        frame,
        narf_wireless::monitor::Metadata {
            frequency_mhz: u32::from(frequency),
            signal_dbm: None,
        },
    )
    .ok()
}

/// One WMI management-receive copy (beacons and other management
/// frames firmware reports off the HTT ring) as radiotap + MPDU.
/// The copy carries no FCS. Channel must be the monitor channel;
/// RA is not filtered, so broadcast/multicast management capture
/// the managed-vdev path refuses is admitted here.
pub(super) fn capture_management(frequency: u16, native: &Management) -> Option<Vec<u8>> {
    if native.status & !0x40 != 0
        || wire::channel_to_frequency(native.channel) != Some(frequency)
        || !(24..=2304).contains(&native.frame.len())
        || native.frame[0] & 0x0c != 0
    {
        return None;
    }
    narf_wireless::monitor::encode(
        &native.frame,
        narf_wireless::monitor::Metadata {
            frequency_mhz: u32::from(frequency),
            signal_dbm: None,
        },
    )
    .ok()
}

impl<T: Hif + HostMemory + HttMemory> Radio<T> {
    pub(in crate::ath10k) fn monitor_active(&self) -> bool {
        self.monitor.as_ref().is_some_and(|m| m.started)
    }
    pub(in crate::ath10k) fn monitor_exists(&self) -> bool {
        self.monitor.is_some()
    }
    /// No other owner may share the radio with the monitor vdev.
    pub(in crate::ath10k) fn monitor_radio_free(&self) -> bool {
        !self.failed
            && self.ready.is_some()
            && self.ap.is_none()
            && self.scan_pending.is_none()
            && self.roc.is_none()
            && self.station.peer.is_none()
            && self.p2p_client.is_none()
            && self.p2p_device.is_none()
    }
    /// Create and start the monitor vdev on `channel`
    /// (`ath10k_monitor_vdev_create` + `ath10k_monitor_vdev_start`).
    /// Widths above 80 MHz are refused, never narrowed. Any failure
    /// after create attempts the Linux stop/delete sequence; an
    /// ambiguous cleanup leaves the radio failed, no id reused.
    pub(in crate::ath10k) async fn start_monitor(
        &mut self,
        mac: [u8; 6],
        channel: narf_wireless::monitor::Channel,
        domain: &narf_wireless::reg::RegulatoryDomain,
        validate: &impl Fn() -> Result<(), Error>,
    ) -> Result<(), Error> {
        if self.monitor.is_some() || !self.monitor_radio_free() {
            return Err(Error::Unsupported);
        }
        // Raw MPDU capture needs the RAW decap profile selected at
        // INIT; a native-WiFi/decapped image is not a monitor frame.
        if !self.htt.wmi.raw_mode() {
            return Err(Error::Unsupported);
        }
        let frequency = u16::try_from(channel.frequency_mhz).map_err(|_| Error::Unsupported)?;
        if !self.channels.contains(&frequency) {
            return Err(Error::Unsupported);
        }
        associated_scan::receive_permission(domain, &[frequency])?;
        let caps = self.htt.wmi.caps.as_ref().ok_or(Error::Failed)?.clone();
        let permission = match channel.width {
            0 | 1 => {
                if channel.center1_mhz != channel.frequency_mhz || channel.center2_mhz != 0 {
                    return Err(Error::Unsupported);
                }
                Permission::from_domain(&caps, domain, frequency)?
            }
            2 => {
                let center = u16::try_from(channel.center1_mhz).map_err(|_| Error::Unsupported)?;
                let secondary = match center.checked_sub(frequency) {
                    Some(10) => frequency + 20,
                    _ if frequency.checked_sub(center) == Some(10) => frequency - 20,
                    _ => return Err(Error::Unsupported),
                };
                if channel.center2_mhz != 0 {
                    return Err(Error::Unsupported);
                }
                Permission::occupied(&caps, domain, frequency, Some(secondary))?
            }
            3 => {
                let center = Permission::center80(frequency).ok_or(Error::Unsupported)?;
                if channel.center1_mhz != u32::from(center) || channel.center2_mhz != 0 {
                    return Err(Error::Unsupported);
                }
                // The HT40 pair inside the segment, as station VHT80.
                let secondary = if frequency < center {
                    frequency + 20
                } else {
                    frequency - 20
                };
                Permission::occupied_width(&caps, domain, frequency, Some(secondary), true)?
            }
            _ => return Err(Error::Unsupported),
        };
        permission.check(domain)?;
        let chains = self.chains.ok_or(Error::Failed)?;
        let id = self.vdev_map.as_mut().ok_or(Error::Failed)?.allocate()?;
        let vdev = p2p::Vdev::new(id, p2p::Role::Monitor);
        let commands = (|| -> Result<Vec<Vec<u8>>, Error> {
            Ok(alloc::vec![
                vdev.create(&self.wire, mac)?,
                chains.vdev_nss_for(self.wire.dialect, id)?,
                self.wire.domain(&permission)?,
                self.wire.power(&permission)?,
            ])
        })();
        let commands = match commands {
            Ok(commands) => commands,
            Err(error) => {
                self.vdev_map.as_mut().ok_or(Error::Failed)?.release(id)?;
                return Err(error);
            }
        };
        self.monitor = Some(Box::new(Monitor {
            vdev,
            frequency,
            started: false,
            frames: VecDeque::new(),
        }));
        let result = self
            .start_monitor_vdev(mac, &permission, &commands, validate)
            .await;
        if result.is_err() {
            // Linux deletes the vdev again on start failure. If that
            // cleanup is itself ambiguous the radio stays failed and
            // the id is never reused.
            if self.stop_monitor(validate).await.is_err() {
                self.failed = true;
            }
        }
        result
    }
    async fn start_monitor_vdev(
        &mut self,
        mac: [u8; 6],
        permission: &Permission,
        commands: &[Vec<u8>],
        validate: &impl Fn() -> Result<(), Error>,
    ) -> Result<(), Error> {
        let vdev = self.monitor.as_ref().ok_or(Error::Failed)?.vdev;
        self.failed = true;
        for command in commands {
            self.send_scan_command(command, validate).await?;
        }
        let start = self.wire.start_monitor(vdev.id(), permission)?;
        self.send_scan_command(&start, validate).await?;
        let deadline = crate::ath10k::platform::time::Deadline::after_ms(5_000);
        let mut started = false;
        for _ in 0..65_536 {
            crate::ath10k::platform::yield_now().await;
            if deadline.expired() {
                return Err(Error::Timeout);
            }
            let event = checked_policy(async { Ok(self.htt.poll().await?) }, validate).await?;
            match event {
                htt::Event::Wmi(bytes)
                    if wire::word(&bytes, 0)? & 0xffffff == self.wire.start_response_id() =>
                {
                    if self.wire.start_response(vdev.id(), &bytes[4..])?.is_some() {
                        started = true;
                        break;
                    }
                }
                htt::Event::Idle | htt::Event::Progress => {}
                other => self.queue(other)?,
            }
        }
        if !started {
            return Err(Error::Timeout);
        }
        if let Some(monitor) = &mut self.monitor {
            monitor.started = true;
        }
        let up = self.wire.up_monitor(vdev.id(), mac)?;
        self.send_scan_command(&up, validate).await?;
        validate()?;
        self.failed = false;
        Ok(())
    }
    /// Stop and delete the monitor vdev
    /// (`ath10k_monitor_vdev_stop` + `ath10k_monitor_vdev_delete`):
    /// VDEV_DOWN, VDEV_STOP with its stopped receipt, VDEV_DELETE
    /// (sync-acknowledged where firmware requires it). The id
    /// returns to the map only after the delete is published.
    pub(in crate::ath10k) async fn stop_monitor(
        &mut self,
        validate: &impl Fn() -> Result<(), Error>,
    ) -> Result<(), Error> {
        let Some(monitor) = self.monitor.as_ref() else {
            return Ok(());
        };
        let (vdev, started) = (monitor.vdev, monitor.started);
        let caps = self.htt.wmi.caps.as_ref().ok_or(Error::Failed)?;
        let sync = self.wire.sync_delete_required(caps);
        self.failed = true;
        if started {
            let down = self.wire.down_station(vdev.id())?;
            self.send_scan_command(&down, validate).await?;
            let stop = self.wire.stop_station(vdev.id())?;
            self.send_scan_command(&stop, validate).await?;
            let deadline = crate::ath10k::platform::time::Deadline::after_ms(5_000);
            let mut stopped = false;
            for _ in 0..65_536 {
                crate::ath10k::platform::yield_now().await;
                if deadline.expired() {
                    return Err(Error::Timeout);
                }
                let event = checked_policy(async { Ok(self.htt.poll().await?) }, validate).await?;
                match event {
                    htt::Event::Wmi(bytes)
                        if wire::word(&bytes, 0)? & 0xffffff == self.wire.stopped_event_id() =>
                    {
                        if self.wire.stopped_response(vdev.id(), &bytes[4..])? {
                            stopped = true;
                            break;
                        }
                    }
                    htt::Event::Idle | htt::Event::Progress => {}
                    other => self.queue(other)?,
                }
            }
            if !stopped {
                return Err(Error::Timeout);
            }
            if let Some(monitor) = &mut self.monitor {
                monitor.started = false;
                monitor.frames.clear();
            }
        }
        let delete = vdev.delete(&self.wire)?;
        self.send_scan_command(&delete, validate).await?;
        if sync {
            self.wait_vdev_delete(validate).await?;
        }
        self.monitor = None;
        self.vdev_map
            .as_mut()
            .ok_or(Error::Failed)?
            .release(vdev.id())?;
        self.failed = false;
        Ok(())
    }
    /// One bounded capture pass: HTT RX/InOrder MSDUs and WMI
    /// management copies on the monitor channel become radiotap
    /// frames for AF_PACKET. Every other event is retained for its
    /// owner; nothing here reaches station/AP ingress.
    pub(in crate::ath10k) fn poll_monitor_now(&mut self) -> Result<Vec<Vec<u8>>, Error> {
        if !self.monitor_active() {
            return Ok(Vec::new());
        }
        let frequency = self.monitor.as_ref().unwrap().frequency;
        for _ in 0..64 {
            let event = self.htt.poll_now()?;
            match event {
                htt::Event::Idle => break,
                htt::Event::Progress => {}
                htt::Event::Rx(batch) => {
                    for (status, msdu) in &batch.frames {
                        if let Some(frame) = capture_msdu(frequency, *status, msdu) {
                            self.monitor.as_mut().unwrap().push(frame);
                        }
                    }
                }
                htt::Event::InOrder(indication, frames) => {
                    if indication.vdev == self.monitor.as_ref().unwrap().vdev.id() {
                        for msdu in &frames {
                            if let Some(frame) = capture_msdu(frequency, 1, msdu) {
                                self.monitor.as_mut().unwrap().push(frame);
                            }
                        }
                    }
                }
                htt::Event::Wmi(bytes)
                    if wire::word(&bytes, 0)? & 0xffffff == self.wire.management_event =>
                {
                    if let Ok(native) = self.wire.management(&bytes[4..], self.features) {
                        if let Some(frame) = capture_management(frequency, &native) {
                            self.monitor.as_mut().unwrap().push(frame);
                        }
                    }
                }
                other => self.queue(other)?,
            }
        }
        let monitor = self.monitor.as_mut().unwrap();
        let mut frames = Vec::new();
        frames
            .try_reserve_exact(monitor.frames.len())
            .map_err(|_| Error::NoMemory)?;
        frames.extend(monitor.frames.drain(..));
        Ok(frames)
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "monitor_tests.rs"]
mod tests;
