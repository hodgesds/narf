// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/mediatek/mt76/. See LICENSES.md.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! Retained MT76 station interface and bounded network service.
//! Registration requires real NIC/EFUSE/MAC initialization. Packet progress
//! uses the same bounded step from both the executor and synchronous waiters.
#[allow(unused_imports)]
pub(crate) use crate::iface_station::{
    active_channels, bss_info, scan_channels, scan_frequency, scan_security, six_ghz_scan_ids,
    transmit_admitted,
};
use crate::mt7921::firmware_transport::{RadioInfo, ScanBss};
use alloc::sync::Arc;
use alloc::{boxed::Box, string::String, vec, vec::Vec};
use async_trait::async_trait;
use core::sync::atomic::Ordering;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};
use narf_ipc::{Consumer, Producer};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;
use narf_net::{Frame, Interface, RX_RING_N, TX_RING_N};
use narf_wireless::iface::{HwCaps, WirelessBand, WirelessIfaceInfo, WirelessModes};
use narf_wireless::{
    scan::BssInfo, AssociateRequest, ScanRequest, WirelessConfig, WirelessError, WirelessNetIface,
};

#[path = "iface_ap.rs"]
mod ap;
#[cfg(any(test, feature = "builtin"))]
#[path = "iface_ap_tests.rs"]
pub(crate) mod ap_tests;
#[path = "iface_monitor.rs"]
mod monitor;
#[cfg(any(test, feature = "builtin"))]
#[path = "iface_nm_tests.rs"]
mod nm_tests;
#[path = "iface_p2p.rs"]
pub(crate) mod p2p;
#[path = "iface_p2p_go.rs"]
pub(crate) mod p2p_go;
#[path = "iface_p2p_group.rs"]
pub(crate) mod p2p_group;
#[path = "iface_sched_scan.rs"]
mod sched_scan;
#[path = "iface_wowlan.rs"]
mod wowlan;

/// Publish physical carrier while preserving operator-controlled IFF_UP.
/// No administrative open/stop callback runs under the caller's driver locks.
/// Shared by production and its composition fixture.
pub(crate) fn publish_link(name: &str, up: bool) -> bool {
    narf_net::iface::set_link_metadata(name, up, None, None)
}

/// Shared by production delivery and native reentrant-callback fixtures.
/// Each callback starts with current authority, releases all native locks,
/// then revalidates before non-reentrant IPC publication or the next frame.
pub(crate) fn deliver_received_batch(
    step: crate::mt7921::firmware_transport::PacketStep,
    mut current: impl FnMut(u64) -> Result<bool, WirelessError>,
    mut callback: impl FnMut(&mut Vec<u8>),
    mut publish: impl FnMut(Vec<u8>, u64) -> Result<(), WirelessError>,
) -> Result<(), WirelessError> {
    for mut data in step.received {
        if !current(step.receive_epoch)? {
            break;
        }
        callback(&mut data);
        if !current(step.receive_epoch)? {
            break;
        }
        publish(data, step.receive_epoch)?;
    }
    Ok(())
}

/// One retained legacy 2.4/5 GHz station, with carrier gated by association.
#[derive(Debug)]
pub struct Mt76Iface {
    name: String,
    radio: RadioInfo,
    p2p_profile: Option<crate::mt7921::firmware_transport::P2pProfile>,
    registration_cap: IrqSafeSpinLock<
        Option<narf_capabilities::Cap<narf_net::NetIface, narf_capabilities::Write>>,
    >,
    p2p_device: IrqSafeSpinLock<Option<TcbArc<p2p::P2pDeviceIface>>>,
    /// The one concurrent P2P-client group netdev (`NEW_INTERFACE` type 8).
    p2p_group: IrqSafeSpinLock<Option<TcbArc<p2p_group::P2pGroupIface>>>,
    /// The concurrent P2P GO netdev (one group netdev: client or GO).
    p2p_go: IrqSafeSpinLock<Option<TcbArc<p2p_go::P2pGoIface>>>,
    vif_slots: IrqSafeSpinLock<crate::mt7921::vif_slots::Slots>,
    /// cfg80211's BSS table as the driver sees it: results of every scan
    /// merged and aged by `iface_station::merge_scan_results`.
    scan_cache: IrqSafeSpinLock<Vec<ScanBss>>,
    /// `(bssid, channel)` of the cached results whose Beacon a scan
    /// received (`ScanReport::beaconed`), kept while the entry is cached.
    scan_beaconed: IrqSafeSpinLock<Vec<([u8; 6], u8)>>,
    /// When each cached result was last reported (cfg80211 `bss->ts`).
    scan_seen: IrqSafeSpinLock<Vec<crate::iface_station::ScanStamp>>,
    rx_ring: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    tx_ring: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
    rx_prod: IrqSafeSpinLock<Option<Producer<Frame, RX_RING_N>>>,
    tx_cons: IrqSafeSpinLock<Option<Consumer<Frame, TX_RING_N>>>,
    associated_bssid: IrqSafeSpinLock<Option<[u8; 6]>>,
    /// The operating channel's centre frequency of that association.
    associated_frequency: AtomicU32,
    /// The station link's statistics from the latest packet step, for
    /// NL80211_CMD_GET_STATION (`station_info`); cleared with the link.
    link_stats: IrqSafeSpinLock<Option<crate::mt7921::link_stats::LinkStats>>,
    /// NL80211_CMD_SET_CQM and mac80211's software monitor over the AP's
    /// Beacons; the monitor restarts with each association.
    cqm: IrqSafeSpinLock<Cqm>,
    pending_tx: IrqSafeSpinLock<Option<Frame>>,
    control: narf_lib::mutex::Mutex<()>,
    teardown_needed: AtomicBool,
    /// A packet step moved frames since the worker last looked: it runs
    /// again at once (NAPI repolls while its budget is used up).
    serviced: AtomicBool,
    recovery_attempts: AtomicU32,
    recovery_after_ns: AtomicU64,
    receive_epoch: AtomicU64,
    iftype: AtomicU32,
    ap_generation: AtomicU64,
    ap_serial: Arc<narf_wireless::ap_control::ExclusiveControl>,
    ap_started: AtomicBool,
    ap_owned: AtomicBool,
    ap_host: IrqSafeSpinLock<ap::Host>,
    monitor_channel: IrqSafeSpinLock<Option<narf_wireless::monitor::Channel>>,
    monitor_started: AtomicBool,
    monitor_token: IrqSafeSpinLock<Option<narf_net::iface::MonitorRxToken>>,
    sleeping: AtomicBool,
    /// A positively proven implementation/platform profile for stable
    /// capability reporting. Every actual configuration and handoff still
    /// obtains a fresh native wake-route receipt.
    wake_reported: AtomicBool,
    wowlan: IrqSafeSpinLock<Option<narf_wireless::WowlanConfig>>,
    /// The running scheduled scan's event source (its START request).
    sched_scan: IrqSafeSpinLock<Option<narf_wireless::ap_control::RadioEventAuthority>>,
}
impl Mt76Iface {
    /// Build from validated radio identity, without disconnected frame rings.
    pub fn new(name: String, radio: RadioInfo) -> Result<Self, WirelessError> {
        if radio.capabilities.mac == [0; 6]
            || radio.capabilities.mac[0] & 1 != 0
            || radio.capabilities.phy.bands & 3 == 0
        {
            return Err(WirelessError::InvalidArgs);
        }
        Ok(Self {
            name,
            radio,
            p2p_profile: None,
            registration_cap: IrqSafeSpinLock::new(None),
            p2p_device: IrqSafeSpinLock::new(None),
            p2p_group: IrqSafeSpinLock::new(None),
            p2p_go: IrqSafeSpinLock::new(None),
            vif_slots: IrqSafeSpinLock::new(crate::mt7921::vif_slots::Slots::default()),
            scan_cache: IrqSafeSpinLock::new(Vec::new()),
            scan_beaconed: IrqSafeSpinLock::new(Vec::new()),
            scan_seen: IrqSafeSpinLock::new(Vec::new()),
            rx_ring: IrqSafeSpinLock::new(None),
            tx_ring: IrqSafeSpinLock::new(None),
            rx_prod: IrqSafeSpinLock::new(None),
            tx_cons: IrqSafeSpinLock::new(None),
            associated_bssid: IrqSafeSpinLock::new(None),
            associated_frequency: AtomicU32::new(0),
            link_stats: IrqSafeSpinLock::new(None),
            cqm: IrqSafeSpinLock::new(Cqm::default()),
            pending_tx: IrqSafeSpinLock::new(None),
            control: narf_lib::mutex::Mutex::new(()),
            teardown_needed: AtomicBool::new(false),
            serviced: AtomicBool::new(false),
            recovery_attempts: AtomicU32::new(0),
            recovery_after_ns: AtomicU64::new(0),
            receive_epoch: AtomicU64::new(0),
            iftype: AtomicU32::new(2),
            ap_generation: AtomicU64::new(1),
            ap_serial: Arc::new(narf_wireless::ap_control::ExclusiveControl::new()),
            ap_started: AtomicBool::new(false),
            ap_owned: AtomicBool::new(false),
            ap_host: IrqSafeSpinLock::new(ap::Host::default()),
            monitor_channel: IrqSafeSpinLock::new(None),
            monitor_started: AtomicBool::new(false),
            monitor_token: IrqSafeSpinLock::new(None),
            sleeping: AtomicBool::new(false),
            wake_reported: AtomicBool::new(false),
            wowlan: IrqSafeSpinLock::new(None),
            sched_scan: IrqSafeSpinLock::new(None),
        })
    }
    /// Legacy 20 MHz channels on firmware-reported bands.
    pub fn bands(&self) -> Vec<WirelessBand> {
        crate::iface_station::bands(self.radio)
    }

    /// Forget the cached scan results and which of them were beaconed.
    pub(crate) fn clear_scan_cache(&self) {
        self.scan_cache.lock().clear();
        self.scan_beaconed.lock().clear();
        self.scan_seen.lock().clear();
    }

    /// Merge a completed scan's results into the cache and age it
    /// (`cfg80211_bss_update` per result, then `cfg80211_bss_expire`); the
    /// connected BSS is held (`cfg80211_hold_bss`).
    pub(crate) fn merge_scan(&self, found: Vec<ScanBss>, beaconed: Vec<([u8; 6], u8)>) {
        let held = *self.associated_bssid.lock();
        let now = narf_time::wall::monotonic_ns();
        let mut cache = self.scan_cache.lock();
        let mut cached_beacons = self.scan_beaconed.lock();
        let mut stamps = self.scan_seen.lock();
        crate::iface_station::merge_scan_results(
            &mut cache,
            &mut cached_beacons,
            &mut stamps,
            found,
            beaconed,
            held,
            now,
        );
    }

    /// STATION or P2P_CLIENT: mac80211 runs both as a STATION vif
    /// (`ieee80211_setup_sdata`), sharing the native station owner.
    pub(crate) fn station_role(&self) -> bool {
        matches!(self.current_iftype(), 2 | 8)
    }
    /// AP or P2P_GO: one AP vif, `vif->p2p` only selecting the GO BSS type.
    pub(crate) fn ap_role(&self) -> bool {
        matches!(self.current_iftype(), 3 | 9)
    }

    /// Transmit an 802.3 Ethernet frame over the associated wireless datapath.
    pub async fn transmit_frame(&self, frame: &[u8]) -> Result<(), WirelessError> {
        if !self.station_role() {
            return Err(WirelessError::NotSupported);
        }
        if !self.link_up() {
            return Err(WirelessError::Denied);
        }
        {
            use crate::mt7921::firmware_transport::transmit_boot_frame;
            transmit_boot_frame(frame)
                .await
                .map_err(|_| WirelessError::HardwareError)
        }
    }

    /// Negotiate a fresh per-TID originator agreement on this registered
    /// radio under the same control mutex used for scan and association.
    pub async fn negotiate_transmit_ba_tid(&self, tid: u8) -> Result<bool, WirelessError> {
        if tid >= 8 {
            return Err(WirelessError::InvalidArgs);
        }
        let _control = self.control.lock().await;
        if !self.link_up() {
            return Err(WirelessError::Denied);
        }
        use crate::mt7921::firmware_transport::{negotiate_boot_transmit_ba_tid, Error};
        negotiate_boot_transmit_ba_tid(tid)
            .await
            .map_err(|error| match error {
                Error::Bounds => WirelessError::InvalidArgs,
                Error::Busy => WirelessError::Busy,
                Error::Authority => WirelessError::Denied,
                Error::Timeout => WirelessError::Timeout,
                _ => WirelessError::HardwareError,
            })
    }

    /// Restart an originator after real midstream traffic. The next queued
    /// user MPDU supplies the sequence sample; no extra RF traffic is made.
    pub async fn request_transmit_ba_restart_tid(&self, tid: u8) -> Result<(), WirelessError> {
        if tid >= 8 {
            return Err(WirelessError::InvalidArgs);
        }
        let _control = self.control.lock().await;
        if !self.link_up() {
            return Err(WirelessError::Denied);
        }
        use crate::mt7921::firmware_transport::{request_boot_transmit_ba_restart_tid, Error};
        request_boot_transmit_ba_restart_tid(tid)
            .await
            .map_err(|error| match error {
                Error::Bounds => WirelessError::InvalidArgs,
                Error::Busy | Error::EventOverflow => WirelessError::Busy,
                Error::Authority => WirelessError::Denied,
                Error::Timeout => WirelessError::Timeout,
                _ => WirelessError::HardwareError,
            })
    }

    /// Receive an 802.3 Ethernet frame from the wireless datapath.
    pub async fn receive_frame(&self) -> Result<Option<Vec<u8>>, WirelessError> {
        if !self.station_role() {
            return Err(WirelessError::NotSupported);
        }
        if !self.link_up() {
            return Err(WirelessError::Denied);
        }
        {
            use crate::mt7921::firmware_transport::receive_boot_data;
            receive_boot_data()
                .await
                .map_err(|_| WirelessError::HardwareError)
        }
    }

    /// Advance bounded packet work, then service authenticated rekeys. No
    /// IRQ-safe lock survives an await; hardware ownership uses a regular mutex.
    pub async fn poll_data(&self) -> Result<(), WirelessError> {
        // Retained native cleanup is independent of carrier and role. A
        // dropped callback must not strand autonomous AP beaconing.
        match crate::mt7921::firmware_transport::boot_ap::progress() {
            Ok(false) => return Ok(()),
            Ok(true) => (),
            Err(_) if self.ap_owned.load(Ordering::Acquire) => return self.poll_ap().await,
            Err(_) => (),
        }
        if !self.sleeping.load(Ordering::Acquire) && self.poll_p2p().await? {
            return Ok(());
        }
        if !self.sleeping.load(Ordering::Acquire) {
            self.poll_p2p_group().await;
            self.poll_p2p_go().await;
        }
        if self.ap_owned.load(Ordering::Acquire) || self.ap_role() {
            return self.poll_ap().await;
        }
        if self.sleeping.load(Ordering::Acquire) {
            return Ok(());
        }
        if self.current_iftype() == 6 {
            return self.poll_monitor().await;
        }
        {
            if self.teardown_needed.load(Ordering::Acquire) || radio_needs_recovery() {
                let Some(_control) = self.control.try_lock() else {
                    return Ok(());
                };
                self.finish_teardown(false).await?;
            }
            // The station data queue is the data pump's (`data_pump`), as
            // Linux polls `napi[MT_RXQ_MAIN]` apart from the MCU queue.
            if !self.link_up() {
                self.poll_sched_scan().await;
            }
            if self.link_up() {
                let Some(_control) = self.control.try_lock() else {
                    return Ok(());
                };
                use crate::mt7921::firmware_transport::{service_boot_keys, Error};
                self.refresh_receive_epoch()?;
                match service_boot_keys().await {
                    Ok(()) | Err(Error::Busy) => {}
                    Err(error) => {
                        if error != Error::DeviceGone {
                            note_failure("key/control service", &error);
                        }
                        self.lose_link();
                        return Err(WirelessError::HardwareError);
                    }
                }
                self.refresh_receive_epoch()?;
            }
        }
        Ok(())
    }

    /// One service-worker pass, then the wait until the next one.
    ///
    /// Linux mt7921e does no periodic device work on an idle link:
    /// `mt792x_irq_handler` -> `mt792x_irq_tasklet` -> NAPI services the
    /// rings when the device interrupts, and timed work (RX reorder and BA
    /// session timers, the channel-switch time) runs from timers. The pass
    /// is the tasklet + NAPI poll: the device sources are masked and
    /// acknowledged, the rings and host queues serviced, the sources
    /// unmasked (`interrupts_end`). A pass that moved frames repolls at
    /// once. Otherwise the worker sleeps until an interrupt or a host kick
    /// (`irq::kick`) raises the line, or until the station's next timed
    /// work, at most `MT792x_WATCHDOG_TIME`. A polled owner (no MSI vector,
    /// or a role still sampled by polling) keeps the 1 ms pass period.
    pub(crate) async fn service_pass(&self) {
        use crate::mt7921::firmware_transport::{boot_interrupts_begin, boot_interrupts_end};
        use crate::mt7921::irq::LINE;
        let seen = LINE.raised();
        let owned = boot_interrupts_begin().is_ok();
        let _ = self.poll_data().await;
        let owned = owned && boot_interrupts_end().is_ok();
        if self.serviced.swap(false, Ordering::AcqRel) {
            narf_scheduler::yield_now().await;
            return;
        }
        let period = self.idle_period_ns(owned);
        let _ = narf_time::timeout(narf_time::Deadline::after_ns(period), LINE.wait(seen)).await;
    }

    /// How long the worker may sleep after a pass that moved no frames.
    fn idle_period_ns(&self, owned: bool) -> u64 {
        let interrupts = owned && crate::mt7921::irq::LINE.bound() && !self.polled_role();
        let deadline = if interrupts {
            crate::mt7921::firmware_transport::boot_service_deadline().map_err(|_| ())
        } else {
            Err(())
        };
        idle_period(interrupts, deadline, narf_time::wall::monotonic_ns())
    }

    /// Roles and transitions whose timers the owner still samples on each
    /// pass rather than scheduling: AP, P2P device/group/GO, monitor and
    /// scheduled scan, and a teardown or recovery in progress.
    fn polled_role(&self) -> bool {
        self.ap_owned.load(Ordering::Acquire)
            || self.ap_role()
            || self.current_iftype() == 6
            || self.teardown_needed.load(Ordering::Acquire)
            || self.sched_scan_running()
            || self
                .p2p_device
                .lock()
                .as_ref()
                .is_some_and(|child| child.running())
            || self.p2p_group.lock().is_some()
            || self.p2p_go.lock().is_some()
            || radio_needs_recovery()
    }

    /// The synchronous path never waits on a future or another executor task.
    fn drain_network(&self) -> Result<bool, WirelessError> {
        let progressed = crate::mt7921::firmware_transport::boot_ap::progress()
            .map_err(|_| WirelessError::HardwareError)?;
        if !progressed {
            return Ok(false);
        }
        if self.ap_owned.load(Ordering::Acquire) || self.ap_role() {
            return self.drain_ap_network();
        }
        let moved = self.station_step()?.unwrap_or(0);
        if moved != 0 {
            self.serviced.store(true, Ordering::Release);
        }
        Ok(moved != 0)
    }

    /// Whether the station data queue is the data pump's: an associated
    /// station link that is not asleep, being torn down, or in an AP or
    /// monitor role (the service worker polls those).
    fn station_data_ready(&self) -> bool {
        self.link_up()
            && !self.sleeping.load(Ordering::Acquire)
            && !self.ap_owned.load(Ordering::Acquire)
            && !self.ap_role()
            && self.current_iftype() != 6
            && !self.teardown_needed.load(Ordering::Acquire)
            && !radio_needs_recovery()
    }

    /// One data-queue poll: a station step. Returns the frames it moved and
    /// whether more may be waiting; `busy` records that the owner was held by
    /// control work.
    fn data_poll(&self, busy: &mut bool) -> (u32, bool) {
        match self.station_step() {
            Ok(Some(moved)) => (moved, moved != 0),
            Ok(None) => {
                *busy = true;
                (0, false)
            }
            Err(_) => (0, false),
        }
    }

    /// One station packet step: a queued TX frame and up to a batch of
    /// received frames. Returns the frames moved, or `None` when the owner
    /// was busy or control work is due, so that the caller polls again soon.
    fn station_step(&self) -> Result<Option<u32>, WirelessError> {
        if !self.link_up() {
            return Ok(Some(0));
        }
        let result = {
            let mut pending = self.pending_tx.lock();
            if pending.is_none() {
                *pending = self.next_tx();
            }
            let result = crate::mt7921::firmware_transport::step_boot_network(
                pending.as_ref().map(Frame::payload),
            );
            if result.as_ref().is_ok_and(|step| step.transmitted) {
                *pending = None;
            }
            result
        };
        let step = match result {
            Ok(step) => step,
            Err(crate::mt7921::firmware_transport::Error::Busy) => return Ok(None),
            Err(error) => {
                if error != crate::mt7921::firmware_transport::Error::DeviceGone {
                    note_failure("packet service", &error);
                }
                self.lose_link();
                return Err(WirelessError::HardwareError);
            }
        };
        self.refresh_receive_epoch()?;
        if let Some(link) = step.link {
            *self.link_stats.lock() = Some(link);
            let events = self.cqm.lock().beacons(&link);
            for (high, level_dbm) in events {
                narf_wireless::nl80211::notify_cqm_rssi(&self.name, high, level_dbm);
            }
        }
        let moved = u32::from(step.transmitted) + step.received.len() as u32;
        let again = step.again && moved == 0;
        deliver_received_batch(
            step,
            |epoch| self.receive_current(epoch),
            |data| narf_net::iface::on_rx_frame_from(&self.name, data),
            |data, epoch| {
                if let Ok(mut buffer) =
                    narf_io::alloc_staging(data.len(), narf_lib::id::DomainId::DRIVER_0)
                {
                    buffer.as_mut_slice()[..data.len()].copy_from_slice(&data);
                    let frame = Frame::new(buffer, data.len() as u32);
                    let published =
                        crate::mt7921::firmware_transport::boot_receive_publish(epoch, || {
                            if self.link_up() {
                                self.ensure_receive_epoch(epoch);
                                if let Some(producer) = self.rx_prod.lock().as_mut() {
                                    let _ = producer.try_send(frame);
                                }
                            }
                        });
                    if let Err(error) = published {
                        note_failure("RX publication", &error);
                        self.lose_link();
                        return Err(WirelessError::HardwareError);
                    }
                }
                Ok(())
            },
        )?;
        Ok((!again).then_some(moved))
    }

    fn receive_current(&self, epoch: u64) -> Result<bool, WirelessError> {
        if !self.link_up() {
            return Ok(false);
        }
        match crate::mt7921::firmware_transport::boot_receive_current(epoch) {
            Ok(current) => Ok(current),
            Err(error) => {
                note_failure("RX authority", &error);
                self.lose_link();
                Err(WirelessError::HardwareError)
            }
        }
    }
    fn ensure_receive_epoch(&self, epoch: u64) {
        if self.receive_epoch.load(Ordering::Acquire) != epoch {
            let (producer, consumer) = narf_ipc::channel::<Frame, RX_RING_N>();
            *self.rx_ring.lock() = Some(consumer);
            *self.rx_prod.lock() = Some(producer);
            self.receive_epoch.store(epoch, Ordering::Release);
        }
    }
    fn retire_receive_ipc(&self) {
        *self.rx_ring.lock() = None;
        *self.rx_prod.lock() = None;
        self.receive_epoch.store(0, Ordering::Release);
    }
    fn refresh_receive_epoch(&self) -> Result<(), WirelessError> {
        use crate::mt7921::firmware_transport::{boot_refresh_receive_epoch, Error};
        match boot_refresh_receive_epoch(|epoch| {
            if let Some(epoch) = epoch {
                if self.link_up() {
                    self.ensure_receive_epoch(epoch);
                }
            } else {
                self.retire_receive_ipc();
            }
        }) {
            Ok(()) => {}
            Err(Error::Busy) => {}
            Err(error) => {
                note_failure("RX epoch refresh", &error);
                self.lose_link();
                return Err(WirelessError::HardwareError);
            }
        }
        Ok(())
    }

    fn next_tx(&self) -> Option<Frame> {
        let mut slot = self.tx_cons.lock();
        let consumer = slot.as_mut()?;
        for _ in 0..16 {
            let frame = consumer.try_recv().ok().flatten()?;
            if transmit_admitted(frame.payload(), self.mac()) {
                return Some(frame);
            }
        }
        None
    }

    fn clear_link(&self) {
        let ap = self.ap_role() || self.ap_owned.load(Ordering::Acquire);
        self.close_ap_host();
        self.close_monitor();
        self.receive_epoch.store(0, Ordering::Release);
        *self.associated_bssid.lock() = None;
        *self.link_stats.lock() = None;
        self.cqm.lock().restart();
        if !ap {
            publish_link(&self.name, false);
        }
        *self.pending_tx.lock() = None;
        *self.tx_ring.lock() = None;
        *self.rx_ring.lock() = None;
        *self.tx_cons.lock() = None;
        *self.rx_prod.lock() = None;
    }

    /// The link ended without an operator request: `__cfg80211_disconnected`
    /// with the reason and origin mac80211 reported. A peer loss carries the
    /// AP's own Deauthentication / Disassociation reason (`from_ap`) or the
    /// station's local decision; a firmware or transport failure is
    /// mac80211's `ieee80211_sta_connection_lost(WLAN_REASON_UNSPECIFIED)`.
    /// The firmware teardown follows in `finish_teardown`.
    fn lose_link(&self) {
        let connected = self.station_role() && self.link_up();
        let bssid = *self.associated_bssid.lock();
        let loss = connected
            .then(crate::mt7921::firmware_transport::boot_link_loss)
            .flatten();
        if connected {
            self.teardown_needed.store(true, Ordering::Release);
        }
        self.clear_link();
        if connected {
            let (reason, from_ap) = loss.map_or((1, false), |loss| (loss.reason, loss.from_ap));
            if loss.is_none() {
                note_connection_lost(&self.name, bssid.unwrap_or([0; 6]));
            }
            narf_wireless::nl80211::notify_disconnect(&self.name, reason, from_ap);
        }
    }

    async fn finish_teardown(&self, operator_request: bool) -> Result<(), WirelessError> {
        self.finish_teardown_inner(operator_request, true).await
    }

    async fn finish_teardown_inner(
        &self,
        operator_request: bool,
        clear_scan: bool,
    ) -> Result<(), WirelessError> {
        if self.teardown_needed.load(Ordering::Acquire) {
            match crate::mt7921::firmware_transport::disassociate_boot_station().await {
                Ok(()) => {
                    self.teardown_needed.store(false, Ordering::Release);
                    self.recovery_attempts.store(0, Ordering::Release);
                    self.recovery_after_ns.store(0, Ordering::Release);
                }
                Err(_) if radio_needs_recovery() => {}
                Err(crate::mt7921::firmware_transport::Error::Busy) => {
                    return Err(WirelessError::Busy)
                }
                Err(_) => return Err(WirelessError::HardwareError),
            }
        }
        if !radio_needs_recovery() {
            return Ok(());
        }
        let now = narf_time::wall::monotonic_ns();
        let attempts = self.recovery_attempts.load(Ordering::Acquire);
        if !operator_request
            && (attempts >= 3 || now < self.recovery_after_ns.load(Ordering::Acquire))
        {
            return Err(WirelessError::Busy);
        }
        self.recovery_attempts
            .store(attempts.saturating_add(1), Ordering::Release);
        let delay = match attempts {
            0 => 1_000_000_000,
            1 => 5_000_000_000,
            _ => 30_000_000_000,
        };
        self.recovery_after_ns
            .store(now.saturating_add(delay), Ordering::Release);
        self.lose_link();
        self.teardown_needed.store(true, Ordering::Release);
        if clear_scan {
            self.clear_scan_cache();
        }
        crate::mt7921::firmware_transport::recover_boot_radio(self.mac())
            .await
            .map_err(|_| WirelessError::HardwareError)?;
        self.sleeping.store(false, Ordering::Release);
        self.teardown_needed.store(false, Ordering::Release);
        self.recovery_attempts.store(0, Ordering::Release);
        self.recovery_after_ns.store(0, Ordering::Release);
        Ok(())
    }

    /// cfg80211 `wiphy_suspend` without WoWLAN: leave the BSS (locally
    /// generated DEAUTH_LEAVING), then the PCIe low-power handoff.
    async fn prepare_suspend(&self) -> Result<(), WirelessError> {
        self.prepare_suspend_target(narf_power::system_pm::SystemSleepState::S3)
            .await
    }

    async fn resume_from_suspend(&self) -> Result<(), WirelessError> {
        let _control = self.control.lock().await;
        suspend_result(crate::mt7921::firmware_transport::resume_boot_radio(self.mac()).await)?;
        self.commit_p2p_stopped();
        if self.ap_owned.load(Ordering::Acquire) {
            self.commit_ap_stopped();
        }
        self.sleeping.store(false, Ordering::Release);
        self.recovery_attempts.store(0, Ordering::Release);
        self.recovery_after_ns.store(0, Ordering::Release);
        Ok(())
    }

    /// Request validation shared by the home station and the concurrent
    /// P2P-client group netdev; returns whether the target is 6 GHz. Runs
    /// before any recovery I/O.
    pub(super) fn validate_join(&self, req: &AssociateRequest) -> Result<bool, WirelessError> {
        crate::iface_station::validate_join(self.radio, req)
    }

    /// Resolve the cached scan target and the native security owner, and
    /// require a current transmit permission for it.
    ///
    /// `follow_heard_ap` (the infrastructure station only) admits a radar or
    /// NO_IR channel when a cached scan received the BSS's own Beacon;
    /// the returned flag says whether the grant depends on that.
    pub(super) fn resolve_join(
        &self,
        req: &AssociateRequest,
        security: narf_wireless::SecurityConfig,
        six: bool,
        follow_heard_ap: bool,
    ) -> Result<(ScanBss, crate::mt7921::association::Security, bool), WirelessError> {
        let scan = self.scan_cache.lock().clone();
        let beaconed = self.scan_beaconed.lock().clone();
        crate::iface_station::resolve_join(
            self.radio,
            &scan,
            &beaconed,
            req,
            security,
            six,
            follow_heard_ap,
        )
    }

    fn enqueue(&self, bytes: &[u8]) -> Result<(), ()> {
        let admitted = match self.current_iftype() {
            2 | 8 => transmit_admitted(bytes, self.mac()),
            3 | 9 => self.ap_transmit_admitted(bytes),
            _ => false,
        };
        if !admitted {
            return Err(());
        }
        if !self.link_up() {
            return Err(());
        }
        let mut buffer = narf_io::alloc_staging(bytes.len(), narf_lib::id::DomainId::DRIVER_0)
            .map_err(|_| ())?;
        buffer.as_mut_slice()[..bytes.len()].copy_from_slice(bytes);
        self.tx_ring
            .lock()
            .as_mut()
            .ok_or(())?
            .try_send(Frame::new(buffer, bytes.len() as u32))
            .map_err(|_| ())?;
        // `ieee80211_tx` -> `mt76_tx` -> `mt76_worker_schedule`: the queued
        // frame is serviced now, not on the next timer.
        crate::mt7921::irq::kick();
        Ok(())
    }
}

fn suspend_result(
    result: Result<(), crate::mt7921::firmware_transport::Error>,
) -> Result<(), WirelessError> {
    use crate::mt7921::firmware_transport::Error;
    result.map_err(|error| match error {
        Error::Busy => WirelessError::Busy,
        Error::Timeout => WirelessError::Timeout,
        Error::Authority => WirelessError::Denied,
        _ => WirelessError::HardwareError,
    })
}

/// System-PM prepare phase (Linux `mt7921_pci_suspend` after cfg80211 and
/// mac80211 suspend). Runs in executor context with no IRQ lock held; the
/// started transition is retained across caller cancellation.
pub async fn system_prepare_suspend() -> Result<(), WirelessError> {
    system_prepare_suspend_for(narf_power::system_pm::SystemSleepState::S3).await
}

pub async fn system_prepare_suspend_for(
    target: narf_power::system_pm::SystemSleepState,
) -> Result<(), WirelessError> {
    let iface = ACTIVE.lock().clone();
    match iface {
        Some(iface) => iface.prepare_suspend_target(target).await,
        None => suspend_result(crate::mt7921::firmware_transport::suspend_boot_radio().await),
    }
}

/// System-PM resume phase, after synchronous device resume restored config
/// space. The station is idle afterwards; userspace re-scans/reconnects.
pub async fn system_resume() -> Result<(), WirelessError> {
    let iface = ACTIVE.lock().clone();
    match iface {
        Some(iface) => iface.resume_from_suspend().await,
        // A radio suspended before interface publication resumes against
        // the identity its own owner validated at initialization.
        None => {
            use crate::mt7921::firmware_transport::{boot_status, BootStatus, State};
            match boot_status() {
                BootStatus::Retained(State::Suspended(info) | State::WowSuspended { info, .. }) => {
                    suspend_result(
                        crate::mt7921::firmware_transport::resume_boot_radio(info.capabilities.mac)
                            .await,
                    )
                }
                _ => Ok(()),
            }
        }
    }
}

/// Kernel-log lines [`note_failure`] may print for one stage this boot. The
/// budget is per stage, so a stage that fails over and over (a scan, a
/// packet service) cannot use up the lines a later, different failure (the
/// one that ends a link) needs to name its cause.
const FAILURE_NOTES_PER_STAGE: u8 = 8;
/// Distinct stages with their own budget; [`note_failure`] names a fixed set
/// of literal stages, far below this.
const FAILURE_STAGES: usize = 64;
/// Lines printed so far, per stage.
static FAILURE_NOTES: IrqSafeSpinLock<Vec<(&'static str, u8)>> = IrqSafeSpinLock::new(Vec::new());

/// Name the stage and native error behind a failed scan or association.
/// cfg80211 reports only NL80211_CMD_SCAN_ABORTED or a CONNECT status code to
/// userspace, and the `WirelessError` this driver returns folds every
/// firmware/transport error into a handful of classes, so without this line
/// a hardware boot cannot tell a regulatory refusal from an MCU timeout.
/// Operator-driven and bounded for the boot.
/// mac80211 `Connection to AP %pM lost`: the link ended on a firmware or
/// transport failure rather than an AP frame or a local decision.
#[cold]
#[inline(never)]
fn note_connection_lost(name: &str, bssid: [u8; 6]) {
    use core::fmt::Write;
    let _ = writeln!(
        narf_console::Writer,
        "mt76: {name}: connection to AP {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} lost",
        bssid[0],
        bssid[1],
        bssid[2],
        bssid[3],
        bssid[4],
        bssid[5]
    );
}

/// `%pM`.
struct MacAddr([u8; 6]);
impl core::fmt::Display for MacAddr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let m = self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            m[0], m[1], m[2], m[3], m[4], m[5]
        )
    }
}

/// `deauthenticating from %pM by local choice (Reason: %u=%s)`.
#[cold]
#[inline(never)]
fn note_local_deauth(name: &str, bssid: [u8; 6], reason: u16) {
    use core::fmt::Write;
    let _ = writeln!(
        narf_console::Writer,
        "mt76: {name}: deauthenticating from {} by local choice (Reason: {reason})",
        MacAddr(bssid)
    );
}

/// A failed reassociation also ends the old association (cfg80211 reports a
/// failed CONNECT): name both BSSes and the cause.
#[cold]
#[inline(never)]
fn note_roam_failed(name: &str, current: [u8; 6], target: [u8; 6], error: &dyn core::fmt::Debug) {
    use core::fmt::Write;
    let _ = writeln!(
        narf_console::Writer,
        "mt76: {name}: roam from {} to {} failed ({error:?}); the old association is gone too",
        MacAddr(current),
        MacAddr(target)
    );
}

fn note_failure(stage: &'static str, error: &dyn core::fmt::Debug) {
    let print = {
        let mut notes = FAILURE_NOTES.lock();
        let index = match notes.iter().position(|(known, _)| *known == stage) {
            Some(index) => Some(index),
            None if notes.len() < FAILURE_STAGES => {
                notes.push((stage, 0));
                Some(notes.len() - 1)
            }
            None => None,
        };
        index.is_some_and(|index| {
            let printed = &mut notes[index].1;
            let print = *printed < FAILURE_NOTES_PER_STAGE;
            *printed = printed.saturating_add(u8::from(print));
            print
        })
    };
    if print {
        use core::fmt::Write;
        let _ = writeln!(narf_console::Writer, "mt76: {stage} failed: {error:?}");
    }
}

/// The CQM configuration and its software monitor.
#[derive(Debug, Default)]
struct Cqm {
    config: Option<narf_wireless::CqmRssiConfig>,
    monitor: narf_wireless::cqm::SoftwareCqm,
    /// `LinkStats::beacons` already fed to the monitor.
    seen: u32,
}
impl Cqm {
    fn configure(&mut self, config: Option<narf_wireless::CqmRssiConfig>) {
        self.config = config;
        self.monitor.reconfigured();
    }
    /// A new association: no beacon average, no previous event.
    fn restart(&mut self) {
        self.monitor = Default::default();
        self.seen = 0;
    }
    /// Feed the Beacons `link` counted since the last step (each at the
    /// latest Beacon's signal; at most eight per step) and return the
    /// crossings to report as `(high, level_dbm)`.
    fn beacons(&mut self, link: &crate::mt7921::link_stats::LinkStats) -> Vec<(bool, i32)> {
        let mut events = Vec::new();
        let new = link.beacons.wrapping_sub(self.seen).min(8);
        self.seen = link.beacons;
        let Some(signal) = link.beacon_signal_dbm else {
            return events;
        };
        for _ in 0..new {
            if let Some(high) = self.monitor.beacon(i32::from(signal), self.config.as_ref()) {
                events.push((high, self.monitor.level_dbm().unwrap_or(i32::from(signal))));
            }
        }
        events
    }
}

/// GET_STATION's view of `link` and the netdev counters.
fn station_info_from(
    link: &crate::mt7921::link_stats::LinkStats,
    counters: Option<&narf_net::iface::IfaceCounterSnapshot>,
) -> narf_wireless::StationInfo {
    let mut chain_signal_dbm = [None; 8];
    chain_signal_dbm[..2].copy_from_slice(&link.chain_signal_dbm);
    let clamp = |value: u64| u32::try_from(value).unwrap_or(u32::MAX);
    narf_wireless::StationInfo {
        signal_dbm: link.signal_dbm,
        signal_avg_dbm: link.signal_avg_dbm(),
        chain_signal_dbm,
        rx_bitrate: link.rx_rate,
        tx_bitrate: link.tx_rate,
        // `mt792x_sta_statistics`: `wcid->stats.tx_failed` (released
        // failures) and the sampled TX status failures.
        tx_failed: match (link.tx_failed, link.tx_free_failed) {
            (None, 0) => None,
            (sampled, released) => Some(sampled.unwrap_or(0).saturating_add(released)),
        },
        rx_packets: counters.map(|c| clamp(c.rx_packets)),
        tx_packets: counters.map(|c| clamp(c.tx_packets)),
        ..Default::default()
    }
}

/// `MT792x_WATCHDOG_TIME` (HZ / 4), the `mt792x_mac_work` period: the
/// longest an interrupt-driven owner sleeps with nothing timed.
const WATCHDOG_NS: u64 = 250_000_000;
/// The pass period of a polled owner (no MSI vector, or a role whose
/// timers this owner still samples) and the retry period while another
/// operation holds the transport.
const POLL_NS: u64 = 1_000_000;

/// The worker's sleep after an idle pass: an interrupt-driven owner sleeps
/// until its next timed work (`deadline`, monotonic ns), at least one poll
/// period and at most `MT792x_WATCHDOG_TIME`; a polled owner, or one whose
/// transport another operation held, polls.
fn idle_period(interrupts: bool, deadline: Result<Option<u64>, ()>, now: u64) -> u64 {
    match deadline {
        _ if !interrupts => POLL_NS,
        Ok(Some(at)) => at.saturating_sub(now).clamp(POLL_NS, WATCHDOG_NS),
        Ok(None) => WATCHDOG_NS,
        Err(()) => POLL_NS,
    }
}

fn radio_needs_recovery() -> bool {
    use crate::mt7921::firmware_transport::{boot_status, BootStatus, State};
    matches!(
        boot_status(),
        BootStatus::Retained(State::Failed { .. } | State::Running(_) | State::Stopped)
    )
}
impl Interface for Mt76Iface {
    fn name(&self) -> &str {
        &self.name
    }
    fn mac(&self) -> [u8; 6] {
        self.radio.capabilities.mac
    }
    fn mtu(&self) -> u32 {
        1500
    }
    fn link_up(&self) -> bool {
        if self.ap_role() {
            self.ap_link_up()
        } else {
            self.associated_bssid.lock().is_some()
        }
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        &self.rx_ring
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.tx_ring
    }
}
#[async_trait]
impl WirelessNetIface for Mt76Iface {
    /// A mac80211 driver in Linux.
    fn mac80211_hw(&self) -> bool {
        true
    }
    fn async_control_interfaces(&self) -> bool {
        self.p2p_profile.is_some()
    }
    async fn new_control_interface_async(
        &self,
        authority: &narf_wireless::ap_control::RadioControlAuthority,
        name: &str,
        iftype: u32,
        mac: Option<[u8; 6]>,
    ) -> Result<TcbArc<dyn WirelessNetIface>, WirelessError> {
        if iftype != 10 {
            return Err(WirelessError::NotSupported);
        }
        self.new_p2p_device(authority, name, mac)
    }
    /// Only P2P_DEVICE (10) is a control-only WDEV; the P2P-client group
    /// netdev (8) stays on the legacy `new_virtual_interface` path.
    fn async_control_iftypes(&self) -> u32 {
        1 << 10
    }
    fn supports_virtual_interfaces(&self) -> bool {
        self.p2p_profile.is_some()
    }
    /// P2P_CLIENT (group netdev or physical role), P2P_GO (group netdev
    /// beside the home station or physical role) and P2P_DEVICE.
    fn p2p_interface_types(&self) -> Vec<u32> {
        if self.p2p_profile.is_some() {
            vec![8, 9, 10]
        } else {
            Vec::new()
        }
    }
    /// The combination NARF enforces: Linux `if_comb_chanctx_base`
    /// (mt792x_core.c) limits — at most two STATION|P2P_CLIENT, one
    /// AP|P2P_GO, one P2P_DEVICE, three interfaces — but on ONE channel.
    /// Linux advertises `num_different_channels = 2` for the GO set (CNM
    /// multi-channel concurrency); NARF keeps every owner on the home
    /// station's channel context (`shares_channel_context`,
    /// `shares_go_channel`), so it advertises 1. NARF also admits only one
    /// concurrent group netdev (client or GO) beside the home interface.
    fn interface_combinations(&self) -> Vec<narf_wireless::InterfaceCombination> {
        if self.p2p_profile.is_none() {
            return Vec::new();
        }
        vec![narf_wireless::InterfaceCombination {
            limits: vec![
                narf_wireless::InterfaceTypeLimit {
                    max: 2,
                    iftypes: vec![2, 8],
                },
                narf_wireless::InterfaceTypeLimit {
                    max: 1,
                    iftypes: vec![3, 9],
                },
                narf_wireless::InterfaceTypeLimit {
                    max: 1,
                    iftypes: vec![10],
                },
            ],
            max_interfaces: 3,
            max_channels: 1,
            sta_ap_beacon_interval_match: false,
            beacon_interval_min_gcd: None,
            radar_detect_widths: None,
        }]
    }
    fn new_virtual_interface(
        &self,
        name: &str,
        iftype: u32,
        mac: Option<[u8; 6]>,
    ) -> Result<TcbArc<dyn WirelessNetIface>, WirelessError> {
        if iftype == 9 {
            return self
                .new_p2p_go(name, mac)
                .map(|go| go as TcbArc<dyn WirelessNetIface>);
        }
        self.new_p2p_group(name, iftype, mac)
            .map(|group| group as TcbArc<dyn WirelessNetIface>)
    }
    fn radio_control_generation(&self) -> Option<core::num::NonZeroU64> {
        self.ap_generation()
    }
    fn reserve_radio_control(
        &self,
    ) -> Result<Option<Arc<dyn narf_wireless::ap_control::ApControlReservation>>, WirelessError>
    {
        self.ap_serial.try_reserve().map(Some)
    }
    fn supports_ap(&self) -> bool {
        true
    }
    fn supports_ap_userspace_mlme(&self) -> bool {
        true
    }
    fn supports_ap_authenticator(&self) -> bool {
        true
    }
    fn supports_control_port_no_preauth(&self) -> bool {
        true
    }
    fn supports_control_port_tx_status(&self) -> bool {
        true
    }
    fn ap_station_macs(&self) -> Vec<[u8; 6]> {
        if self.ap_link_up() {
            crate::mt7921::firmware_transport::boot_ap::stations()
        } else {
            Vec::new()
        }
    }
    fn ap_station_info(&self, peer: [u8; 6]) -> Option<narf_wireless::StationInfo> {
        // `mt792x_sta_statistics`.
        self.ap_station_macs()
            .contains(&peer)
            .then(|| narf_wireless::StationInfo {
                tx_failed: crate::mt7921::firmware_transport::boot_ap::station_tx_failed(peer),
                ..Default::default()
            })
    }
    fn ap_control_generation(&self) -> Option<core::num::NonZeroU64> {
        self.ap_generation()
    }
    fn reserve_ap_control(
        &self,
    ) -> Result<Option<Arc<dyn narf_wireless::ap_control::ApControlReservation>>, WirelessError>
    {
        self.ap_serial.try_reserve().map(Some)
    }
    async fn start_ap_with_settings_async(
        &self,
        authority: &narf_wireless::ap_control::ApControlAuthority,
        config: narf_wireless::ApConfig,
        settings: narf_wireless::ApStartSettings,
    ) -> Result<(), WirelessError> {
        self.ap_start(authority, config, settings).await
    }
    async fn stop_ap_async(
        &self,
        authority: &narf_wireless::ap_control::ApControlAuthority,
    ) -> Result<(), WirelessError> {
        self.ap_stop(authority).await
    }
    async fn set_beacon_async(
        &self,
        authority: &narf_wireless::ap_control::ApControlAuthority,
        head: Option<Vec<u8>>,
        tail: Option<Vec<u8>>,
        probe: Option<Vec<u8>>,
    ) -> Result<(), WirelessError> {
        self.ap_beacon(authority, head, tail, probe).await
    }
    async fn add_station_async(
        &self,
        authority: &narf_wireless::ap_control::ApControlAuthority,
        config: narf_wireless::StationConfig,
    ) -> Result<(), WirelessError> {
        self.ap_add_station(authority, config).await
    }
    async fn set_station_async(
        &self,
        authority: &narf_wireless::ap_control::ApControlAuthority,
        config: narf_wireless::StationConfig,
    ) -> Result<(), WirelessError> {
        self.ap_set_station(authority, config).await
    }
    async fn del_station_async(
        &self,
        authority: &narf_wireless::ap_control::ApControlAuthority,
        peer: Option<[u8; 6]>,
        _reason: u16,
    ) -> Result<(), WirelessError> {
        self.ap_del_station(authority, peer).await
    }
    async fn add_key_ap_async(
        &self,
        authority: &narf_wireless::ap_control::ApControlAuthority,
        key: narf_wireless::OwnedKey,
    ) -> Result<(), i32> {
        self.ap_add_key(authority, key).await
    }
    async fn del_key_ap_async(
        &self,
        authority: &narf_wireless::ap_control::ApControlAuthority,
        index: u8,
        pairwise: bool,
        peer: Option<[u8; 6]>,
    ) -> Result<(), i32> {
        self.ap_del_key(authority, index, pairwise, peer).await
    }
    async fn default_key_ap_async(
        &self,
        authority: &narf_wireless::ap_control::ApControlAuthority,
        index: u8,
        unicast: bool,
        multicast: bool,
        management: bool,
        beacon: bool,
    ) -> Result<(), i32> {
        self.ap_default_key(authority, index, unicast, multicast, management, beacon)
            .await
    }
    async fn mgmt_tx_ap_async(
        &self,
        authority: &narf_wireless::ap_control::ApControlAuthority,
        _cookie: u64,
        request: narf_wireless::MgmtTxRequest,
    ) -> Result<bool, WirelessError> {
        self.ap_management(authority, request).await
    }
    async fn register_mgmt_frame_ap_async(
        &self,
        authority: &narf_wireless::ap_control::ApControlAuthority,
        frame_type: u16,
        prefix: Vec<u8>,
    ) -> Result<(), WirelessError> {
        self.ap_register_frame(authority, frame_type, prefix).await
    }
    async fn tx_control_port_ap_async(
        &self,
        authority: &narf_wireless::ap_control::ApControlAuthority,
        request: narf_wireless::ControlPortTxRequest,
    ) -> Result<bool, i32> {
        self.ap_control_tx(authority, request).await
    }
    fn wowlan_support(&self) -> Option<narf_wireless::WowlanSupport> {
        self.native_wowlan_support()
    }
    /// mt7921 `wiphy->max_sched_scan_*`: the network-list offload request
    /// (one plan, MT76_CONNAC_MAX_SCHED_SCAN_SSID probe SSIDs,
    /// MT76_CONNAC_MAX_SCAN_MATCH match sets).
    fn sched_scan_support(&self) -> Option<narf_wireless::SchedScanSupport> {
        Some(crate::mt7921::wowlan_nlo::SCHED_LIMITS)
    }
    fn async_sched_scan_control(&self) -> bool {
        true
    }
    async fn start_sched_scan_async(
        &self,
        authority: &narf_wireless::ap_control::RadioControlAuthority,
        request: narf_wireless::SchedScanRequest,
    ) -> Result<(), i32> {
        self.start_sched_scan_native(authority, request).await
    }
    async fn stop_sched_scan_async(
        &self,
        authority: &narf_wireless::ap_control::RadioControlAuthority,
    ) -> Result<(), i32> {
        self.stop_sched_scan_native(authority).await
    }
    fn wowlan_net_detect_limits(&self) -> Option<narf_wireless::SchedScanSupport> {
        Some(crate::mt7921::wowlan_nlo::LIMITS)
    }
    fn set_wowlan(&self, config: Option<narf_wireless::WowlanConfig>) -> Result<(), i32> {
        self.configure_wowlan(config)
    }
    fn wowlan_config(&self) -> Option<narf_wireless::WowlanConfig> {
        self.wowlan.lock().clone()
    }
    fn supports_gtk_rekey_offload(&self) -> bool {
        self.native_wowlan_support().is_some()
    }
    fn set_gtk_rekey_data(&self, data: narf_wireless::GtkRekeyData) -> Result<(), i32> {
        self.validate_rekey_data(data)
    }
    fn current_iftype(&self) -> u32 {
        self.iftype.load(Ordering::Acquire)
    }
    fn set_iftype(&self, iftype: u32) -> Result<(), WirelessError> {
        self.change_iftype(iftype)
    }
    fn set_monitor_channel(
        &self,
        channel: narf_wireless::monitor::Channel,
    ) -> Result<(), WirelessError> {
        self.configure_monitor(channel)
    }
    fn max_scan_ssids(&self) -> u8 {
        4
    }
    fn max_scan_ie_len(&self) -> u16 {
        crate::mt7921::firmware_transport::MAX_SCAN_IE_LEN
    }
    fn supports_scan_random_mac(&self) -> bool {
        true
    }
    fn get_wireless_info(&self) -> WirelessIfaceInfo {
        WirelessIfaceInfo {
            base_name: self.name.clone(),
            base_mac: self.mac(),
            bands: self.bands(),
            modes: WirelessModes::STATION
                | WirelessModes::AP
                | WirelessModes::MONITOR
                | if self.p2p_profile.is_some() {
                    WirelessModes::P2P
                } else {
                    WirelessModes::empty()
                },
            hw_caps: HwCaps {
                ht_supported: self.radio.capabilities.phy.ht,
                vht_supported: crate::mt7921::vht::qualified(self.radio),
                he_supported: false,
                // MT7925 (either band qualified) advertises EHT; the
                // native HE path stays out of scope, so `he_supported`
                // remains false.
                eht_supported: crate::mt7921::eht::qualified(self.radio, true)
                    || crate::mt7921::eht::qualified(self.radio, false),
            },
        }
    }
    fn phy_capabilities(&self, band_mhz: u32) -> Option<narf_wireless::iface::PhyCapabilities> {
        let band = match band_mhz {
            2400 => 1,
            5000 => 2,
            _ => return None,
        };
        (self.radio.capabilities.phy.ht && self.radio.capabilities.phy.bands & band != 0).then_some(
            narf_wireless::iface::PhyCapabilities {
                ht: crate::mt7921::vht::ht_capability(self.radio),
                vht: (band == 2)
                    .then(|| crate::mt7921::vht::capability(self.radio))
                    .flatten(),
            },
        )
    }
    fn scan_information_elements(&self, bssid: [u8; 6]) -> Option<Vec<u8>> {
        self.scan_cache
            .lock()
            .iter()
            .find(|entry| entry.bssid == bssid)
            .map(|entry| entry.information_elements.clone())
    }

    async fn scan(&self, req: ScanRequest) -> Result<Vec<BssInfo>, WirelessError> {
        if !self.station_role() {
            return Err(WirelessError::NotSupported);
        }
        let six = crate::mt7921::six_ghz::qualified(self.radio);
        let mut channels = scan_channels(&req, self.radio.capabilities.phy.bands, six)?;
        // WIPHY_FLAG_SPLIT_SCAN_6GHZ (mt792x_core.c:711): the 2.4/5 GHz
        // channels are scanned first, then the 6 GHz channels that
        // cfg80211_scan_6ghz selects from their Reduced Neighbor Reports.
        let requested_6ghz: Vec<u8> = channels.iter().copied().filter(|&id| id > 180).collect();
        channels.retain(|&id| id <= 180);
        let mut passive_channels = Vec::new();
        let ssids = if req.active && !channels.is_empty() {
            let domain =
                narf_wireless::reg::db::ensure_domain().map_err(|_| WirelessError::Denied)?;
            (channels, passive_channels) = active_channels(&req, channels, &domain)?;
            if req.ssids.is_empty() {
                vec![Vec::new()]
            } else {
                req.ssids.clone()
            }
        } else {
            Vec::new()
        };
        let _control = self.control.lock().await;
        self.end_sched_scan().await?;
        if self.link_up() {
            if req.random_mac.is_some() {
                return Err(WirelessError::Busy);
            }
        } else {
            self.finish_teardown(true).await?;
        }
        let result = async {
            use crate::mt7921::firmware_transport::{scan_boot_with_options, Error, ScanOptions};
            let map_error = |error: Error| {
                note_failure("scan", &error);
                match error {
                    Error::Bounds => WirelessError::InvalidArgs,
                    Error::Busy => WirelessError::Busy,
                    Error::Timeout => WirelessError::Timeout,
                    Error::Authority => WirelessError::Denied,
                    _ => WirelessError::HardwareError,
                }
            };
            let mut found = Vec::new();
            let mut beaconed = Vec::new();
            if !channels.is_empty() {
                let report = scan_boot_with_options(
                    &channels,
                    &ssids,
                    ScanOptions {
                        extra_ies: &req.extra_ies,
                        random_mac: req.random_mac,
                    },
                )
                .await
                .map_err(map_error)?;
                found = report.bss;
                beaconed = report.beaconed;
            }
            if !passive_channels.is_empty() {
                // The request's NO_IR / radar channels: listened to, never
                // probed (see `active_channels`).
                let report = scan_boot_with_options(
                    &passive_channels,
                    &[],
                    ScanOptions {
                        extra_ies: &[],
                        random_mac: req.random_mac,
                    },
                )
                .await
                .map_err(map_error)?;
                found.extend(report.bss);
                beaconed.extend(report.beaconed);
            }
            let six_ids = six_ghz_scan_ids(&req, &requested_6ghz, &found);
            if !six_ids.is_empty() {
                // 6 GHz channels are scanned passively under a NO_IR domain.
                let report = scan_boot_with_options(
                    &six_ids,
                    &[],
                    ScanOptions {
                        extra_ies: &[],
                        random_mac: req.random_mac,
                    },
                )
                .await
                .map_err(map_error)?;
                found.extend(report.bss);
                beaconed.extend(report.beaconed);
            }
            // This scan's results go to nl80211 (cfg80211_inform_bss); the
            // driver's table keeps earlier still-fresh BSSes beside them.
            let results = found.iter().map(bss_info).collect();
            self.merge_scan(found, beaconed);
            Ok(results)
        }
        .await;
        if result.is_err() && radio_needs_recovery() {
            self.lose_link();
        }
        result
    }

    fn connected_bssid(&self) -> Option<[u8; 6]> {
        *self.associated_bssid.lock()
    }

    /// The radio-wide threshold the native station fragments under.
    fn fragmentation_threshold(&self) -> Option<u32> {
        Some(
            crate::mt7921::firmware_transport::BOOT_FRAG_THRESHOLD
                .load(core::sync::atomic::Ordering::Relaxed),
        )
    }

    /// mac80211 `ieee80211_set_wiphy_params(WIPHY_PARAM_FRAG_THRESHOLD)`:
    /// mt7921 has no `set_frag_threshold` op, so `drv_set_frag_threshold`
    /// succeeds and mac80211 itself fragments (with 802.3 encap offload off)
    /// from the next frame. nl80211 already validated the value.
    fn set_fragmentation_threshold(&self, threshold: u32) -> Result<(), i32> {
        if threshold != u32::MAX && (threshold < 256 || threshold & 1 != 0) {
            return Err(22); // EINVAL
        }
        crate::mt7921::firmware_transport::BOOT_FRAG_THRESHOLD
            .store(threshold, core::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    async fn associate(&self, mut req: AssociateRequest) -> Result<(), WirelessError> {
        let _control = self.control.lock().await;
        if !self.station_role() {
            return Err(WirelessError::NotSupported);
        }
        self.end_sched_scan()
            .await
            .inspect_err(|error| note_failure("associate: scheduled-scan stop", error))?;
        let six = self
            .validate_join(&req)
            .inspect_err(|error| note_failure("associate: join validation", error))?;
        // Preserve cached BSS scan results across failed-association recovery
        // so immediate retries on another BSS/band still find scan entries.
        self.finish_teardown_inner(true, false)
            .await
            .inspect_err(|error| note_failure("associate: previous-link teardown", error))?;
        if self.link_up() {
            return Err(WirelessError::Busy);
        }
        let security = core::mem::replace(&mut req.security, narf_wireless::SecurityConfig::Open);
        let (bss, security, heard_beacon) = self
            .resolve_join(&req, security, six, true)
            .inspect_err(|error| note_failure("associate: BSS/security resolution", error))?;
        {
            use crate::mt7921::firmware_transport::{associate_boot_station_as, Error};
            // Stable under `control`: SET_INTERFACE also takes that lock.
            let p2p_client = self.current_iftype() == 8;
            let aid = associate_boot_station_as(
                &bss,
                &req.ssid,
                security,
                &req.ie,
                p2p_client,
                heard_beacon,
            )
            .await
            .map_err(|error| {
                note_failure("associate: firmware join/handshake", &error);
                match error {
                    Error::Bounds => WirelessError::InvalidArgs,
                    Error::Busy => WirelessError::Busy,
                    Error::Timeout => WirelessError::Timeout,
                    Error::Authority => WirelessError::Denied,
                    _ => WirelessError::HardwareError,
                }
            })?;
            let _ = aid;
            let (tx_prod, tx_cons) = narf_ipc::channel::<Frame, TX_RING_N>();
            let (rx_prod, rx_cons) = narf_ipc::channel::<Frame, RX_RING_N>();
            *self.tx_ring.lock() = Some(tx_prod);
            *self.rx_ring.lock() = Some(rx_cons);
            *self.tx_cons.lock() = Some(tx_cons);
            *self.rx_prod.lock() = Some(rx_prod);
            *self.associated_bssid.lock() = Some(req.bssid);
            self.associated_frequency
                .store(req.frequency_mhz, Ordering::Release);
            publish_link(&self.name, true);
            Ok(())
        }
    }

    async fn disassociate(&self) -> Result<(), WirelessError> {
        let _control = self.control.lock().await;
        self.finish_teardown(true).await?;
        let Some(bssid) = *self.associated_bssid.lock() else {
            return Ok(());
        };
        // mac80211 `ieee80211_mgd_deauth`: "deauthenticating from %pM by
        // local choice (Reason: %u=%s)". The trait carries no reason, so
        // the closing frame is WLAN_REASON_DEAUTH_LEAVING whatever
        // userspace asked for (nl80211 logs that request).
        note_local_deauth(&self.name, bssid, 3);
        {
            use crate::mt7921::firmware_transport::{disassociate_boot_station, Error};
            self.teardown_needed.store(true, Ordering::Release);
            self.clear_link();
            disassociate_boot_station()
                .await
                .map_err(|error| match error {
                    Error::Busy => WirelessError::Busy,
                    Error::Timeout => WirelessError::Timeout,
                    Error::Authority => WirelessError::Denied,
                    _ => WirelessError::HardwareError,
                })?;
            self.teardown_needed.store(false, Ordering::Release);
            *self.tx_ring.lock() = None;
            *self.rx_ring.lock() = None;
            *self.tx_cons.lock() = None;
            *self.rx_prod.lock() = None;
            *self.associated_bssid.lock() = None;
            publish_link(&self.name, false);
            Ok(())
        }
    }

    fn supports_handshake_offload(&self) -> bool {
        true
    }

    /// cfg80211 CONNECT on a connected station with PREV_BSSID: mac80211
    /// reassociates. The netdev stays up through the move; the new
    /// association completes with its own SAE/4-way handshake.
    fn supports_roam(&self) -> bool {
        true
    }

    async fn roam(&self, mut req: AssociateRequest) -> Result<(), WirelessError> {
        let _control = self.control.lock().await;
        if !self.station_role() {
            return Err(WirelessError::NotSupported);
        }
        let current = (*self.associated_bssid.lock()).ok_or(WirelessError::InvalidArgs)?;
        let six = self
            .validate_join(&req)
            .inspect_err(|error| note_failure("roam: join validation", error))?;
        let security = core::mem::replace(&mut req.security, narf_wireless::SecurityConfig::Open);
        let (bss, security, heard_beacon) = self
            .resolve_join(&req, security, six, true)
            .inspect_err(|error| note_failure("roam: BSS/security resolution", error))?;
        let result = crate::mt7921::firmware_transport::reassociate_boot_station(
            &bss,
            &req.ssid,
            security,
            &req.ie,
            heard_beacon,
            current,
        )
        .await;
        match result {
            Ok(_) => {
                *self.associated_bssid.lock() = Some(req.bssid);
                self.associated_frequency
                    .store(req.frequency_mhz, Ordering::Release);
                *self.link_stats.lock() = None;
                self.cqm.lock().restart();
                Ok(())
            }
            Err(error) => {
                note_failure("roam: reassociation", &error);
                note_roam_failed(&self.name, current, req.bssid, &error);
                // The old association is gone too: a failed roam is a
                // link loss (cfg80211 reports it as a failed CONNECT).
                self.teardown_needed.store(true, Ordering::Release);
                self.clear_link();
                use crate::mt7921::firmware_transport::Error;
                Err(match error {
                    Error::Bounds => WirelessError::InvalidArgs,
                    Error::Busy => WirelessError::Busy,
                    Error::Timeout => WirelessError::Timeout,
                    Error::Authority => WirelessError::Denied,
                    _ => WirelessError::HardwareError,
                })
            }
        }
    }

    /// The owner caches the SAE PMKSA itself (as a full-offload firmware
    /// does), so userspace can delete or flush it but supplies none:
    /// SET_PMKSA stays -EOPNOTSUPP.
    fn del_pmksa(&self, entry: narf_wireless::PmksaEntry) -> Result<(), i32> {
        use crate::mt7921::firmware_transport::{PmksaRequest, BOOT_PMKSA_REQUESTS};
        let request = match (entry.bssid, entry.pmkid) {
            (Some(bssid), _) => PmksaRequest::Bssid(bssid),
            (None, Some(pmkid)) => PmksaRequest::Pmkid(pmkid),
            (None, None) => return Err(22), // EINVAL
        };
        BOOT_PMKSA_REQUESTS.lock().push(request);
        crate::mt7921::irq::kick();
        Ok(())
    }
    fn flush_pmksa(&self) -> Result<(), i32> {
        use crate::mt7921::firmware_transport::{PmksaRequest, BOOT_PMKSA_REQUESTS};
        let mut requests = BOOT_PMKSA_REQUESTS.lock();
        requests.clear();
        requests.push(PmksaRequest::Flush);
        Ok(())
    }

    /// mac80211's software CQM (`ieee80211_rx_bss_info`) over the AP's
    /// Beacon signal, for one threshold or a cfg80211 threshold list.
    fn supports_cqm_rssi(&self) -> bool {
        true
    }

    /// mac80211 `ieee80211_dump_survey` -> `mt76_get_survey`: the channel
    /// in use while associated. This owner samples no MIB channel times
    /// (`mt792x_mac_work`'s survey update is not run on an idle link) and
    /// measures no noise floor, so the record carries neither.
    fn supports_survey(&self) -> bool {
        self.station_role()
    }
    fn survey_info(&self) -> Vec<narf_wireless::SurveyInfo> {
        let frequency_mhz = self.associated_frequency.load(Ordering::Acquire);
        if !self.station_role() || !self.link_up() || frequency_mhz == 0 {
            return Vec::new();
        }
        alloc::vec![narf_wireless::SurveyInfo {
            frequency_mhz,
            noise_dbm: None,
            in_use: true,
            time_ms: None,
            time_busy_ms: None,
            time_rx_ms: None,
            time_tx_ms: None,
            time_scan_ms: None,
        }]
    }
    fn supports_cqm_rssi_list(&self) -> bool {
        true
    }
    fn set_cqm_rssi(&self, config: Option<narf_wireless::CqmRssiConfig>) -> Result<(), i32> {
        self.cqm.lock().configure(config);
        Ok(())
    }

    /// mac80211 `SUPPORTS_PS | SUPPORTS_DYNAMIC_PS` (mt792x_init_wiphy)
    /// with `WIPHY_FLAG_PS_ON_BY_DEFAULT`: power save starts on.
    fn power_save_default(&self) -> Option<bool> {
        Some(true)
    }

    /// `ieee80211_set_power_mgmt` -> `BSS_CHANGED_PS` ->
    /// `mt7921_mcu_uni_bss_ps`: the owner applies it to the associated BSS
    /// on its next packet step, and to every later association.
    fn set_power_save(&self, enabled: bool) -> Result<(), i32> {
        crate::mt7921::firmware_transport::BOOT_POWER_SAVE.store(enabled, Ordering::Relaxed);
        crate::mt7921::irq::kick();
        Ok(())
    }

    /// mac80211 `sta_set_sinfo` for the AP: last and averaged signal and
    /// per-chain signal of its frames, the last data-frame receive rate,
    /// and the netdev's packet counters (the station's only traffic).
    fn station_info(&self) -> Option<narf_wireless::StationInfo> {
        if !self.station_role() || !self.link_up() {
            return None;
        }
        let link = (*self.link_stats.lock())?;
        let counters = narf_net::iface::lookup(&self.name).map(|iface| iface.stats);
        Some(station_info_from(&link, counters.as_ref()))
    }

    /// The native owner runs WPA2-PSK with required or optional PMF (BIP
    /// IGTK, protected robust management frames, SA Query) from the PMK
    /// (`Security::Wpa2PskSelected`), so CONNECT may carry
    /// NL80211_MFP_REQUIRED or _OPTIONAL with the matching RSNE.
    fn supports_wpa2_mfp_offload(&self) -> bool {
        true
    }
    fn supports_optional_mfp(&self) -> bool {
        true
    }
    /// PSK-SHA256 (AKM 6) runs through the same owner (AES-128-CMAC EAPOL
    /// MIC, SHA-256 KDF in the shared supplicant).
    fn supports_psk_sha256_offload(&self) -> bool {
        true
    }

    /// The ciphers the owner implements, as Linux mt7921 lists them
    /// (mt76 `cipher_suites` minus WEP/TKIP, which the owner does not run):
    /// CCMP-128/256 and GCMP-128/256 data keys in hardware
    /// (`MCU_CIPHER_AES_CCMP`/`CCMP_256`/`GCMP`/`GCMP_256`), the AES-CMAC
    /// IGTK in hardware, and BIP-CMAC-256 / BIP-GMAC-128/256 verified in
    /// software, as mac80211 does when mt7921_set_key refuses them.
    /// Advertising AES-CMAC is what gives wpa_supplicant
    /// WPA_DRIVER_CAPA_ENC_BIP, without which a profile with the default
    /// `pmf` never asks for PMF.
    fn cipher_suites(&self) -> &'static [u32] {
        crate::iface_station::CIPHER_SUITES
    }

    /// The native station owner runs SAE (hunting-and-pecking and
    /// hash-to-element), the 4-way handshake and management-frame protection
    /// from a password (`Security::Wpa3Sae`), which is what
    /// NL80211_EXT_FEATURE_SAE_OFFLOAD promises: wpa_supplicant then keeps
    /// SAE for this wiphy and passes NL80211_ATTR_SAE_PASSWORD in CONNECT.
    fn supports_sae_offload(&self) -> bool {
        true
    }

    async fn set_config(&self, _cfg: WirelessConfig) -> Result<(), WirelessError> {
        Err(WirelessError::NotSupported)
    }
}

/// Register one boot-owned radio with both network registries. The same
/// bounded packet step services executor and synchronous network callers.
pub(crate) fn register_scan_iface(info: RadioInfo) -> Result<TcbArc<Mt76Iface>, WirelessError> {
    register_scan_iface_profile(info, None)
}
pub(crate) fn register_scan_iface_profile(
    info: RadioInfo,
    profile: Option<crate::mt7921::firmware_transport::P2pProfile>,
) -> Result<TcbArc<Mt76Iface>, WirelessError> {
    // Reusing our retained interface grants no new registry access and must
    // not depend on the authority used for its original publication.
    if let Some(existing) = ACTIVE.lock().as_ref() {
        return if existing.radio.chip_id == info.chip_id
            && existing.radio.capabilities == info.capabilities
            && existing.radio.hardware_type == info.hardware_type
            && profile.is_none_or(|profile| existing.p2p_profile == Some(profile))
        {
            Ok(existing.clone())
        } else {
            Err(WirelessError::InvalidArgs)
        };
    }
    let authority = narf_net::trusted_net_authority()
        .and_then(|a| a.derive().ok())
        .ok_or(WirelessError::Denied)?;
    let mut iface = Mt76Iface::new(String::new(), info)?;
    iface.p2p_profile = profile;
    // Bootstrap before control-plane discovery/association can query the
    // domain. Missing deployment policy still permits the receive-only scan
    // interface; TX admission retries the same signed bootstrap and fails shut.
    if let Err(error) = narf_wireless::reg::db::ensure_domain() {
        use core::fmt::Write;
        let _ = writeln!(narf_console::Writer, "mt76: regulatory policy: {}", error);
    }
    let bus_info = match crate::mt7921::pci::bound_bus_addr() {
        Some(narf_bus::BusAddr::Pcie(pci)) => alloc::format!("{pci:?}"),
        _ => alloc::string::String::new(),
    };
    let _setup = narf_net::iface::DriverSetup::begin();
    iface.name = narf_net::iface::register_with_driver(
        "wlan%d",
        info.capabilities.mac,
        send_frame,
        "mt7921e",
        Some("0.1.0"),
        bus_info,
    );
    publish_link(&iface.name, false);
    let iface = TcbArc::new(iface);
    let cap = match narf_net::registry().register(&authority, RegisteredIface(iface.clone())) {
        Ok(cap) => cap,
        Err(_) => {
            narf_net::iface::unregister(&iface.name);
            return Err(WirelessError::HardwareError);
        }
    };
    *iface.registration_cap.lock() = Some(cap);
    *ACTIVE.lock() = Some(iface.clone());
    narf_net::iface::set_device_control(
        &iface.name,
        TcbArc::new(EthtoolControl(TcbArc::downgrade(&iface))),
    );
    let version = info.firmware.version;
    let end = version
        .iter()
        .position(|b| *b == 0)
        .unwrap_or(version.len());
    narf_net::iface::set_driver_fw_version(
        &iface.name,
        String::from_utf8_lossy(&version[..end]).into_owned(),
    );
    narf_wireless::registry::register(iface.clone());
    narf_net::iface::install_rx_drain(drain_network);
    let worker = iface.clone();
    let service = async move {
        // Removal withdraws ACTIVE; a removed generation's worker never
        // touches a reprobed radio.
        while is_active(&worker) {
            worker.service_pass().await;
        }
    };
    // The worker is `mt792x_irq_tasklet`, which runs on the CPU that took
    // the interrupt: it follows the bound vector's placement.
    match crate::mt7921::irq::LINE.vector() {
        Some(vector) => {
            narf_interrupts::irq_thread::spawn_irq_thread(vector, service);
        }
        // Polled: any one CPU. The owner lock keeps the worker and the data
        // pump apart, and only one of the two delivers frames in a given role.
        None => {
            narf_scheduler::spawn_with_spec(service, narf_net::napi::polled_pump_spec());
        }
    }
    let (spec, deferral) = data_task_specs();
    let handoff = Arc::new(narf_net::napi::SoftirqHandoff::new());
    let deferral_task = deferral.is_some();
    if let Some(deferral) = deferral {
        let (iface, handoff) = (iface.clone(), handoff.clone());
        narf_scheduler::spawn_with_spec(
            async move {
                data_deferral(iface, handoff).await;
            },
            deferral,
        );
    }
    let pump = iface.clone();
    narf_scheduler::spawn_with_spec(
        async move {
            data_pump(pump, deferral_task, handoff).await;
        },
        spec,
    );
    Ok(iface)
}

/// The station data queue's poll (Linux `napi[MT_RXQ_MAIN]`, with the TX it
/// frees room for): one bounded `softirq_run` per line raise ahead of the
/// tasks of the CPU the vector reaches ([`data_task_specs`]), and work left
/// after the softirq bound to the deferral task. The service worker keeps the tasklet's acknowledge and the MCU,
/// key and control work, so control never waits behind data receive in one
/// pass; the owner is held only for one packet step at a time.
async fn data_pump(
    iface: TcbArc<Mt76Iface>,
    deferral_task: bool,
    handoff: Arc<narf_net::napi::SoftirqHandoff>,
) {
    use crate::mt7921::irq::LINE;
    use narf_net::napi::{deferral_run, softirq_run, SoftirqEnd};
    while is_active(&iface) {
        let seen = LINE.raised();
        let mut busy = false;
        if iface.station_data_ready() {
            let end = softirq_run(
                || iface.data_poll(&mut busy),
                || false,
                &handoff,
                narf_time::wall::monotonic_ns,
            )
            .await;
            if end == SoftirqEnd::Deferred {
                if deferral_task {
                    handoff.returned().await;
                } else {
                    let poll = || iface.data_poll(&mut busy);
                    deferral_run(poll, &handoff, narf_time::wall::monotonic_ns).await;
                }
                continue;
            }
        }
        // A busy owner (control work) is retried at the poll period; an idle
        // queue waits for the next raise.
        let period = if LINE.bound() && !busy {
            WATCHDOG_NS
        } else {
            POLL_NS
        };
        let deadline = narf_time::Deadline::after_ns(period);
        let _ = narf_time::timeout(deadline, LINE.wait_data(seen)).await;
    }
    // Release a deferral task parked for the queue: it finds the link gone
    // and ends.
    handoff.defer();
}

/// The data queue's deferral task (ksoftirqd): takes the queue over when the
/// pump's softirq run ends with work left, polls it in bounded runs while
/// sharing the CPU, and hands it back.
async fn data_deferral(iface: TcbArc<Mt76Iface>, handoff: Arc<narf_net::napi::SoftirqHandoff>) {
    while is_active(&iface) {
        handoff.taken().await;
        let mut busy = false;
        let poll = || iface.data_poll(&mut busy);
        narf_net::napi::deferral_run(poll, &handoff, narf_time::wall::monotonic_ns).await;
    }
}

static ACTIVE: IrqSafeSpinLock<Option<TcbArc<Mt76Iface>>> = IrqSafeSpinLock::new(None);

/// The task specs of the station data-queue poll (Linux `napi[MT_RXQ_MAIN]`)
/// and of its deferral task, on the CPU the function's MSI vector is
/// delivered to (the tasklet's `napi_schedule` runs there; the interrupt
/// core placed it). A polled owner stays on one CPU, whichever.
pub(crate) fn data_task_specs() -> (narf_scheduler::TaskSpec, Option<narf_scheduler::TaskSpec>) {
    let cpu = crate::mt7921::irq::LINE
        .vector()
        .and_then(narf_interrupts::affinity::irq_effective_cpu)
        .map_or_else(narf_net::napi::polled_pump_cpu, |cpu| cpu as u32);
    data_task_specs_on(cpu)
}

/// [`data_task_specs`] on `cpu`.
fn data_task_specs_on(cpu: u32) -> (narf_scheduler::TaskSpec, Option<narf_scheduler::TaskSpec>) {
    let pump = narf_net::napi::rx_pump_spec(cpu);
    (pump, narf_net::napi::rx_deferral_spec(cpu))
}

/// PCI removal (Linux `mt76_unregister_device` → `ieee80211_unregister_hw`):
/// close carrier, report the lost link, and withdraw every publication of
/// this generation's interface. Its service worker exits on its next turn.
/// A later probe registers a fresh interface from a fresh identity query.
pub(crate) fn remove_scan_iface() {
    let Some(iface) = ACTIVE.lock().take() else {
        return;
    };
    iface.lose_link();
    iface.withdraw_p2p_group();
    iface.withdraw_p2p_go();
    iface.withdraw_p2p_metadata();
    iface.clear_scan_cache();
    narf_wireless::registry::unregister(&iface.name);
    let cap = iface.registration_cap.lock().take();
    if let Some(cap) = cap {
        narf_net::registry().unregister_for_handle(&cap);
    }
    narf_net::iface::unregister(&iface.name);
}

/// `cfg80211_assoc_comeback` (from mac80211 `ieee80211_rx_mgmt_assoc_resp`)
/// for the active station: NL80211_CMD_ASSOC_COMEBACK with the AP and its
/// comeback time in TUs.
pub(crate) fn report_assoc_comeback(bssid: [u8; 6], timeout_tu: u32) {
    let Some(iface) = ACTIVE.lock().clone() else {
        return;
    };
    narf_wireless::nl80211::notify_assoc_comeback(&iface.name, bssid, timeout_tu);
}

pub(crate) fn is_active(iface: &TcbArc<Mt76Iface>) -> bool {
    ACTIVE
        .lock()
        .as_ref()
        .is_some_and(|active| TcbArc::ptr_eq(active, iface))
}

fn send_frame(bytes: &[u8], _meta: narf_net::TxMeta) -> Result<(), ()> {
    let iface = ACTIVE.lock().clone().ok_or(())?;
    iface.enqueue(bytes)
}

fn drain_network() -> bool {
    let iface = ACTIVE.lock().clone();
    iface.is_some_and(|iface| iface.drain_network().unwrap_or(false))
}

/// Read-only diagnostics retain the exact radio publication, never a name
/// that could be reused by a reprobed device. No MCU command runs here.
#[derive(Debug)]
struct EthtoolControl(narf_lib::tcb_arena::TcbWeak<Mt76Iface>);
impl EthtoolControl {
    fn with_live<T>(
        &self,
        f: impl FnOnce(&Mt76Iface) -> narf_net::nic::Result<T>,
    ) -> narf_net::nic::Result<T> {
        let iface = self.0.upgrade().ok_or(19)?;
        let active = ACTIVE.lock();
        if !active.as_ref().is_some_and(|a| TcbArc::ptr_eq(a, &iface)) {
            return Err(19);
        }
        f(&iface)
    }
}
impl narf_net::iface::DeviceControl for EthtoolControl {
    fn configure(&self, _: &narf_net::iface::DeviceConfig) -> Result<(), i32> {
        Err(95)
    }
    fn nic(&self) -> Option<&dyn narf_net::nic::NicControl> {
        Some(self)
    }
}
impl narf_net::nic::NicControl for EthtoolControl {
    fn permanent_mac(&self) -> narf_net::nic::Result<[u8; 6]> {
        self.with_live(|iface| Ok(iface.radio.capabilities.mac))
    }
    fn statistics(&self) -> narf_net::nic::Result<Vec<narf_net::nic::Statistic>> {
        self.with_live(|iface| {
            let stats = narf_net::iface::lookup(&iface.name).ok_or(19)?.stats;
            Ok([
                ("rx_packets", stats.rx_packets),
                ("rx_bytes", stats.rx_bytes),
                ("rx_dropped", stats.rx_drop),
                ("tx_packets", stats.tx_packets),
                ("tx_bytes", stats.tx_bytes),
                ("tx_dropped", stats.tx_drop),
            ]
            .into_iter()
            .map(|(name, value)| narf_net::nic::Statistic {
                name: String::from(name),
                value,
            })
            .collect())
        })
    }
}

struct RegisteredIface(TcbArc<Mt76Iface>);
impl Interface for RegisteredIface {
    fn name(&self) -> &str {
        self.0.name()
    }
    fn mac(&self) -> [u8; 6] {
        self.0.mac()
    }
    fn mtu(&self) -> u32 {
        self.0.mtu()
    }
    fn link_up(&self) -> bool {
        self.0.link_up()
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        self.0.rx_ring()
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        self.0.tx_ring()
    }
}

#[cfg(any(test, feature = "builtin"))]
mod tests {
    use super::*;
    use crate::mt7921::firmware_transport::{NicCapabilities, PhyCapabilities, Report};
    use narf_kernel_test::{kernel_test_in, TestResult};
    static ADMIN_CALLS: AtomicU32 = AtomicU32::new(0);
    static ADMIN_BLOCKED: AtomicBool = AtomicBool::new(false);
    static DRIVER_LOCK: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());
    fn admin_hook(_: &str, _: bool) {
        ADMIN_CALLS.fetch_add(1, Ordering::AcqRel);
        if DRIVER_LOCK.try_lock().is_none() {
            ADMIN_BLOCKED.store(true, Ordering::Release);
        }
    }
    fn reject(_: &[u8], _: narf_net::TxMeta) -> Result<(), ()> {
        Err(())
    }
    struct Registration;
    impl Drop for Registration {
        fn drop(&mut self) {
            narf_net::iface::unregister("mt76-carrier-admin-model");
        }
    }
    fn mt76_physical_carrier_preserves_admin_and_never_calls_hook_under_driver_lock() -> TestResult
    {
        let name = "mt76-carrier-admin-model";
        narf_net::iface::register(name, [2, 0, 0, 0, 0, 7], reject);
        let _registration = Registration;
        ADMIN_CALLS.store(0, Ordering::Release);
        ADMIN_BLOCKED.store(false, Ordering::Release);
        if !narf_net::iface::set_open_stop(name, admin_hook) {
            return TestResult::Fail("MT76 could not install actual administrative hook");
        }
        {
            let _driver = DRIVER_LOCK.lock();
            if !publish_link(name, true) {
                return TestResult::Fail("MT76 could not publish carrier on registered interface");
            }
        }
        if narf_net::iface::lookup(name).is_none_or(|i| i.link_up || !i.carrier)
            || ADMIN_CALLS.load(Ordering::Acquire) != 0
        {
            return TestResult::Fail("MT76 carrier-up changed IFF_UP or reentered driver lock");
        }
        narf_net::iface::set_link_state(name, true); // operator transition
        if ADMIN_CALLS.load(Ordering::Acquire) != 1 || ADMIN_BLOCKED.load(Ordering::Acquire) {
            return TestResult::Fail(
                "MT76 real administrative hook could not reenter unlocked gate",
            );
        }
        {
            let _driver = DRIVER_LOCK.lock();
            if !publish_link(name, false) || !publish_link(name, false) {
                return TestResult::Fail(
                    "MT76 carrier-down failed on retained registered interface",
                );
            }
        }
        if narf_net::iface::lookup(name).is_none_or(|i| {
            !i.link_up || i.carrier || i.carrier_up_count != 1 || i.carrier_down_count != 1
        }) || ADMIN_CALLS.load(Ordering::Acquire) != 1
            || ADMIN_BLOCKED.load(Ordering::Acquire)
        {
            return TestResult::Fail(
                "MT76 carrier-down changed admin state or duplicated transition",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/mt7921/scan",
        mt76_physical_carrier_preserves_admin_and_never_calls_hook_under_driver_lock
    );

    /// A stage that fails over and over uses up only its own lines: a later
    /// failure of another stage (the one that ends a link) is still named.
    fn mt76_failure_notes_are_budgeted_per_stage() -> TestResult {
        let printed = |stage: &str| {
            FAILURE_NOTES
                .lock()
                .iter()
                .find(|(known, _)| *known == stage)
                .map_or(0, |(_, printed)| *printed)
        };
        for _ in 0..3 * FAILURE_NOTES_PER_STAGE {
            note_failure("test: repeating stage", &"fixture");
        }
        note_failure("test: later stage", &"fixture");
        if printed("test: repeating stage") != FAILURE_NOTES_PER_STAGE
            || printed("test: later stage") != 1
        {
            return TestResult::Fail("one stage's failures used up another stage's budget");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/mt7921/scan",
        mt76_failure_notes_are_budgeted_per_stage
    );

    /// mt7921e on an idle link: no pass until an interrupt, a host kick or
    /// timed work, and never longer than `MT792x_WATCHDOG_TIME`; queued or
    /// overdue work waits one poll period, not a busy loop. A polled owner
    /// (no MSI) or a held transport keeps the 1 ms period.
    fn mt76_worker_sleeps_until_interrupt_or_timed_work() -> TestResult {
        let now = 10_000_000_000;
        let cases = [
            (true, Ok(None), WATCHDOG_NS),
            (true, Ok(Some(now + 40_000_000)), 40_000_000),
            (true, Ok(Some(now + 3_000_000_000)), WATCHDOG_NS),
            (true, Ok(Some(0)), POLL_NS),
            (true, Ok(Some(now + 10)), POLL_NS),
            (true, Err(()), POLL_NS),
            (false, Ok(None), POLL_NS),
        ];
        for (interrupts, deadline, expected) in cases {
            if idle_period(interrupts, deadline, now) != expected {
                return TestResult::Fail("worker sleep differs from the interrupt-driven plan");
            }
        }
        if WATCHDOG_NS != 250_000_000 {
            return TestResult::Fail("watchdog period is not MT792x_WATCHDOG_TIME (HZ / 4)");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/mt7921/irq",
        mt76_worker_sleeps_until_interrupt_or_timed_work
    );

    /// The station data queue has its own poll on the softirq model
    /// (`narf_net::napi`), as Linux polls `napi[MT_RXQ_MAIN]` apart from the
    /// MCU queue and the tasklet: an Interactive-class pump with a
    /// Default-class deferral task, both on the CPU the MSI reaches (without
    /// a bound vector on the one picked for polled queues, in a test build
    /// this one).
    fn mt76_data_queue_polls_like_napi_in_softirq() -> TestResult {
        use narf_scheduler::affinity::{Affinity, CpuId};
        use narf_scheduler::SchedClass;
        let expected = crate::mt7921::irq::LINE
            .vector()
            .and_then(narf_interrupts::affinity::irq_effective_cpu)
            .map_or_else(narf_net::napi::polled_pump_cpu, |cpu| cpu as u32);
        for (cpu, (pump, deferral)) in [
            (CpuId(expected), data_task_specs()),
            (CpuId(1), data_task_specs_on(1)),
        ] {
            if pump.class != SchedClass::Interactive || pump.affinity != Affinity::pinned(cpu) {
                return TestResult::Fail(
                    "the data-queue poll does not run ahead of the IRQ CPU's tasks",
                );
            }
            let Some(deferral) = deferral else {
                return TestResult::Fail("the data-queue poll has no deferral task");
            };
            if deferral.class != SchedClass::Default || deferral.affinity != pump.affinity {
                return TestResult::Fail("the deferral task is not Default class on the IRQ CPU");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/mt7921/data-napi",
        mt76_data_queue_polls_like_napi_in_softirq
    );
    fn radio() -> RadioInfo {
        RadioInfo {
            chip_id: 0x7961,
            firmware: Report {
                version: [0; 10],
                build_date: [0; 15],
                patch_already_loaded: false,
                bytes_transferred: 0,
            },
            capabilities: NicCapabilities {
                mac: [2, 0, 0xde, 0xad, 0xbe, 0xef],
                phy: PhyCapabilities {
                    ht: true,
                    vht: true,
                    he: true,
                    max_bandwidth: 3,
                    spatial_streams: 2,
                    bands: 3,
                    tx_ldpc: true,
                    rx_ldpc: true,
                    tx_stbc: true,
                    rx_stbc: true,
                },
                has_6ghz: true,
                chip_capabilities: 0,
            },
            hardware_type: 1,
            world_limit_commands: 3,
            channel_configuration: Some(0),
        }
    }
    static REPEAT_ADMIN_CALLS: AtomicU32 = AtomicU32::new(0);
    fn repeat_admin_hook(_: &str, _: bool) {
        REPEAT_ADMIN_CALLS.fetch_add(1, Ordering::AcqRel);
    }
    struct RepeatedRegistration {
        iface: TcbArc<Mt76Iface>,
        name: String,
    }
    impl Drop for RepeatedRegistration {
        fn drop(&mut self) {
            {
                let mut active = ACTIVE.lock();
                if active
                    .as_ref()
                    .is_some_and(|owner| TcbArc::ptr_eq(owner, &self.iface))
                {
                    *active = None;
                }
            }
            narf_net::iface::unregister(&self.name);
        }
    }
    fn mt76_ethtool_uses_current_radio_publication() -> TestResult {
        use narf_net::nic::NicControl;
        if ACTIVE.lock().is_some() {
            return TestResult::Skip("live MT76 interface owns registration slot");
        }
        let info = radio();
        let name = narf_net::iface::register("mt76-ethtool%d", info.capabilities.mac, reject);
        let iface = TcbArc::new(Mt76Iface::new(name.clone(), info).unwrap());
        let _fixture = RepeatedRegistration {
            iface: iface.clone(),
            name: name.clone(),
        };
        let control = EthtoolControl(TcbArc::downgrade(&iface));
        {
            let mut active = ACTIVE.lock();
            if active.is_some() {
                return TestResult::Skip("live MT76 interface owns registration slot");
            }
            *active = Some(iface.clone());
        }
        narf_net::iface::set_device_control(
            &name,
            TcbArc::new(EthtoolControl(TcbArc::downgrade(&iface))),
        );
        let mut perm = [0u8; 14];
        perm[..4].copy_from_slice(&0x20u32.to_ne_bytes());
        perm[4..8].copy_from_slice(&6u32.to_ne_bytes());
        if narf_net::ethtool::execute(&name, &mut perm).is_err()
            || perm[8..] != info.capabilities.mac
        {
            return TestResult::Fail("MT76 ethtool permanent MAC not wired");
        }
        if control.statistics().is_err()
            || control.settings() != Err(95)
            || control.timestamp_info() != (0x1a, 1, 1)
        {
            return TestResult::Fail("MT76 diagnostics unavailable or invented wired capabilities");
        }
        *ACTIVE.lock() = None;
        if control.permanent_mac() != Err(19) || control.statistics().err() != Some(19) {
            return TestResult::Fail("removed MT76 radio still accepted ethtool diagnostics");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/mt7921/ethtool",
        mt76_ethtool_uses_current_radio_publication
    );

    fn mt76_repeat_scan_registration_preserves_same_associated_owner_and_admin() -> TestResult {
        if ACTIVE.lock().is_some() {
            return TestResult::Skip("live MT76 interface owns registration slot");
        }
        let info = radio();
        let name = narf_net::iface::register("mt76-repeat-model%d", info.capabilities.mac, reject);
        let iface = match Mt76Iface::new(name.clone(), info) {
            Ok(iface) => TcbArc::new(iface),
            Err(_) => {
                narf_net::iface::unregister(&name);
                return TestResult::Fail("repeat-registration fixture identity");
            }
        };
        let _fixture = RepeatedRegistration {
            iface: iface.clone(),
            name: name.clone(),
        };
        {
            let mut active = ACTIVE.lock();
            if active.is_some() {
                return TestResult::Skip("MT76 interface became live before fixture installation");
            }
            *active = Some(iface.clone());
        }
        let (mut tx, tx_cons) = narf_ipc::channel::<Frame, TX_RING_N>();
        let (mut rx, rx_cons) = narf_ipc::channel::<Frame, RX_RING_N>();
        for (producer, value) in [(&mut tx, 0x55u8), (&mut rx, 0xaau8)] {
            let Ok(buffer) = narf_io::alloc_staging(32, narf_lib::id::DomainId::DRIVER_0) else {
                return TestResult::Fail("repeat-registration frame allocation");
            };
            let mut frame = Frame::new(buffer, 32);
            frame.payload_mut().fill(value);
            if producer.try_send(frame).is_err() {
                return TestResult::Fail("repeat-registration sentinel queue");
            }
        }
        *iface.tx_ring.lock() = Some(tx);
        *iface.tx_cons.lock() = Some(tx_cons);
        *iface.rx_prod.lock() = Some(rx);
        *iface.rx_ring.lock() = Some(rx_cons);
        let peer = [2, 0, 0, 0, 0, 9];
        *iface.associated_bssid.lock() = Some(peer);
        REPEAT_ADMIN_CALLS.store(0, Ordering::Release);
        if !narf_net::iface::set_open_stop(&name, repeat_admin_hook) {
            return TestResult::Fail("repeat-registration administrative hook");
        }
        narf_net::iface::set_link_state(&name, true); // actual operator IFF_UP
        publish_link(&name, true);
        let before = narf_net::iface::lookup(&name).unwrap();
        let admin_calls = REPEAT_ADMIN_CALLS.load(Ordering::Acquire);
        for _ in 0..2 {
            match register_scan_iface(info) {
                Ok(existing) if TcbArc::ptr_eq(&existing, &iface) => {}
                _ => {
                    return TestResult::Fail(
                        "repeat registration replaced/refused the same retained interface",
                    )
                }
            }
        }
        for changed in [
            RadioInfo {
                hardware_type: info.hardware_type ^ 1,
                ..info
            },
            RadioInfo {
                capabilities: NicCapabilities {
                    mac: [2, 0, 0, 0, 0, 10],
                    ..info.capabilities
                },
                ..info
            },
        ] {
            if !matches!(
                register_scan_iface(changed),
                Err(WirelessError::InvalidArgs)
            ) {
                return TestResult::Fail("changed radio identity reused existing registration");
            }
        }
        let after = narf_net::iface::lookup(&name).unwrap();
        if !iface.link_up()
            || iface.connected_bssid() != Some(peer)
            || !after.link_up
            || !after.carrier
            || after.link_up != before.link_up
            || after.carrier != before.carrier
            || after.carrier_changes != before.carrier_changes
            || REPEAT_ADMIN_CALLS.load(Ordering::Acquire) != admin_calls
            || !ACTIVE
                .lock()
                .as_ref()
                .is_some_and(|owner| TcbArc::ptr_eq(owner, &iface))
        {
            return TestResult::Fail(
                "repeat registration changed association/admin/carrier or called admin hook",
            );
        }
        let tx = iface.tx_cons.lock().as_mut().unwrap().try_recv();
        let rx = iface.rx_ring.lock().as_mut().unwrap().try_recv();
        if !matches!(tx, Ok(Some(frame)) if frame.payload() == [0x55;32])
            || !matches!(rx, Ok(Some(frame)) if frame.payload() == [0xaa;32])
            || iface.tx_ring.lock().is_none()
            || iface.rx_prod.lock().is_none()
        {
            return TestResult::Fail(
                "repeat registration discarded/recreated retained frame rings",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/mt7921/scan",
        mt76_repeat_scan_registration_preserves_same_associated_owner_and_admin
    );
    /// `mt76_get_survey` for wpa_supplicant's `signal_poll`: the channel in
    /// use while associated, nothing while the station is idle.
    fn mt76_survey_reports_the_channel_in_use() -> TestResult {
        let iface = Mt76Iface::new(String::from("mt76-survey"), radio()).unwrap();
        if !iface.supports_survey() || !iface.survey_info().is_empty() {
            return TestResult::Fail("an idle station reported a channel in use");
        }
        *iface.associated_bssid.lock() = Some([2, 1, 2, 3, 4, 5]);
        iface.associated_frequency.store(5805, Ordering::Release);
        let survey = iface.survey_info();
        if survey.len() != 1
            || survey[0].frequency_mhz != 5805
            || !survey[0].in_use
            || survey[0].noise_dbm.is_some()
        {
            return TestResult::Fail("the associated channel was not reported in use");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/mt7921/scan",
        mt76_survey_reports_the_channel_in_use
    );
    fn mt76_wow_capability_busy_reporting_does_not_cache_authority() -> TestResult {
        use crate::mt7921::firmware_transport::Error;
        let iface = Mt76Iface::new(String::from("mt76-wake-report"), radio()).unwrap();
        let config = narf_wireless::WowlanConfig {
            magic_packet: true,
            ..narf_wireless::WowlanConfig::default()
        };
        if iface.wowlan_support_with(|| Ok(false)).is_some()
            || iface.wowlan_support_with(|| Err(Error::Busy)).is_some()
            || iface.wake_reported.load(Ordering::Acquire)
        {
            return TestResult::Fail("absent/busy route invented a wake capability");
        }
        let Some(expected) = iface.wowlan_support_with(|| Ok(true)) else {
            return TestResult::Fail("actual positive route was not reported");
        };
        let mut calls = 0;
        let reported = iface.wowlan_support_with(|| {
            calls += 1;
            Err(Error::Busy)
        });
        if reported != Some(expected) || calls != 0 {
            return TestResult::Fail("temporary transport ownership changed reported capability");
        }
        iface.iftype.store(6, Ordering::Release);
        if iface.wowlan_support_with(|| Ok(true)).is_some() {
            return TestResult::Fail("station wake profile leaked into monitor mode");
        }
        iface.iftype.store(2, Ordering::Release);
        for (receipt, expected_errno) in [
            (Err(Error::Busy), -16),
            (Err(Error::Authority), -1),
            (Ok(false), -95),
        ] {
            if iface.configure_wowlan_with(Some(config.clone()), || receipt) != Err(expected_errno)
                || iface.wowlan.lock().is_some()
            {
                return TestResult::Fail("capability cache authorized stale wake configuration");
            }
        }
        if iface.configure_wowlan_with(Some(config.clone()), || Ok(true)) != Ok(())
            || *iface.wowlan.lock() != Some(config.clone())
        {
            return TestResult::Fail("fresh wake route did not admit host configuration");
        }
        iface.sleeping.store(true, Ordering::Release);
        if iface.configure_wowlan_with(None, || Ok(true)) != Err(-16)
            || *iface.wowlan.lock() != Some(config)
        {
            return TestResult::Fail("sleeping owner allowed a configuration replacement");
        }
        iface.sleeping.store(false, Ordering::Release);
        if iface.configure_wowlan_with(None, || Err(Error::Authority)) != Ok(())
            || iface.wowlan.lock().is_some()
        {
            return TestResult::Fail("host wake configuration could not be cleared without arming");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/mt7921/wowlan",
        mt76_wow_capability_busy_reporting_does_not_cache_authority
    );
    fn mt76_scan_interface_reports_implemented_profile() -> TestResult {
        let iface = Mt76Iface::new(String::from("wlan7"), radio()).unwrap();
        let info = iface.get_wireless_info();
        if iface.name() != "wlan7"
            || iface.mac() != radio().capabilities.mac
            || iface.link_up()
            || iface.rx_ring().lock().is_some()
            || iface.tx_ring().lock().is_some()
            || info.base_name != "wlan7"
            // MT_NIC_CAP_6G is reported: the 6 GHz band (1, 5, ..., 233).
            || info.bands.len() != 3
            || info.bands[2].freq_mhz != 6000
            || info.bands[2].channels != (1..=233).step_by(4).collect::<Vec<_>>()
            || info.bands[0].channels != (1..=11).collect::<Vec<_>>()
            || !info.hw_caps.ht_supported
            || iface
                .phy_capabilities(2400)
                .is_none_or(|caps| caps.ht[..5] != [255, 1, 28, 255, 255] || caps.vht.is_some())
            || iface.phy_capabilities(6000).is_some()
            || !info.hw_caps.vht_supported
            || iface.phy_capabilities(5000).is_none_or(|caps| {
                caps.vht != Some([176, 113, 16, 0, 250, 255, 0, 0, 250, 255, 0, 32])
            })
            || info.hw_caps.he_supported
            || info.hw_caps.eht_supported
            || !iface.supports_handshake_offload()
            || !iface.supports_ap()
            || !iface.supports_ap_authenticator()
            || !iface.supports_ap_userspace_mlme()
            || iface.supports_ap_uapsd()
            || iface.supports_external_supplicant()
            || iface.supports_userspace_mlme()
            || !info.modes.contains(WirelessModes::AP)
            || !iface.supports_sae_offload()
            || iface.max_scan_ssids() != 4
            || iface.max_scan_ie_len() != 600
            || !iface.supports_scan_random_mac()
        {
            return TestResult::Fail("passive interface claims unfinished data/PHY support");
        }
        let mut invalid = radio();
        invalid.capabilities.mac = [0; 6];
        if Mt76Iface::new(String::new(), invalid).is_ok() {
            return TestResult::Fail("zero MAC registered");
        }
        invalid.capabilities.mac = [1; 6];
        if Mt76Iface::new(String::new(), invalid).is_ok() {
            return TestResult::Fail("multicast MAC registered");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/mt7921/scan",
        mt76_scan_interface_reports_implemented_profile
    );

    fn mt76_receive_ipc_preserves_current_epoch_and_retires_queued_old_frames() -> TestResult {
        fn frame(value: u8) -> Frame {
            let mut buffer = narf_io::alloc_staging(60, narf_lib::id::DomainId::DRIVER_0).unwrap();
            buffer.as_mut_slice()[..60].fill(value);
            Frame::new(buffer, 60)
        }
        let iface = Mt76Iface::new(String::from("mt76-ipc-epoch"), radio()).unwrap();
        iface.ensure_receive_epoch(41);
        if iface
            .rx_prod
            .lock()
            .as_mut()
            .unwrap()
            .try_send(frame(1))
            .is_err()
        {
            return TestResult::Fail("current epoch native IPC fixture publication");
        }
        iface.ensure_receive_epoch(41);
        if iface
            .rx_ring
            .lock()
            .as_mut()
            .unwrap()
            .try_recv()
            .ok()
            .flatten()
            .is_none_or(|frame| frame.payload() != [1; 60])
        {
            return TestResult::Fail("unchanged receive epoch dropped a current packet");
        }
        let _ = iface.rx_prod.lock().as_mut().unwrap().try_send(frame(2));
        iface.ensure_receive_epoch(42);
        if iface
            .rx_ring
            .lock()
            .as_mut()
            .unwrap()
            .try_recv()
            .ok()
            .flatten()
            .is_some()
        {
            return TestResult::Fail("new receive epoch inherited an old queued IPC frame");
        }
        let _ = iface.rx_prod.lock().as_mut().unwrap().try_send(frame(3));
        iface.retire_receive_ipc();
        if iface.rx_ring.lock().is_some()
            || iface.rx_prod.lock().is_some()
            || iface.receive_epoch.load(Ordering::Acquire) != 0
        {
            return TestResult::Fail(
                "closed receive epoch retained an IPC producer or queued frame",
            );
        }
        iface.ensure_receive_epoch(43);
        if iface
            .rx_ring
            .lock()
            .as_mut()
            .unwrap()
            .try_recv()
            .ok()
            .flatten()
            .is_some()
        {
            return TestResult::Fail("reopened IPC receive owner inherited a closed epoch");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/mt7921/receive_epoch",
        mt76_receive_ipc_preserves_current_epoch_and_retires_queued_old_frames
    );
    fn mt76_scan_policy_validates_active_ssids_and_channel_geometry() -> TestResult {
        let mut req = ScanRequest {
            ssids: Vec::new(),
            frequencies_mhz: Vec::new(),
            channels: vec![1, 6, 11],
            active: false,
            random_mac: None,
            colocated_6ghz: false,
            duration_tu: None,
            duration_mandatory: false,
            extra_ies: Vec::new(),
        };
        if scan_channels(&req, 3, false) != Ok(vec![1, 6, 11]) {
            return TestResult::Fail("valid passive request");
        }
        req.active = true;
        if scan_channels(&req, 3, false) != Ok(vec![1, 6, 11]) {
            return TestResult::Fail("active wildcard geometry rejected");
        }
        req.extra_ies = vec![221, 3, 0x50, 0x6f, 0x9a];
        if scan_channels(&req, 3, false) != Ok(vec![1, 6, 11]) {
            return TestResult::Fail("native active probe IE profile rejected");
        }
        req.active = false;
        if scan_channels(&req, 3, false) != Err(WirelessError::InvalidArgs) {
            return TestResult::Fail("passive scan accepted probe IEs");
        }
        req.extra_ies.clear();
        req.random_mac = Some(narf_wireless::ScanRandomMac {
            addr: [2, 0, 0, 0, 0, 0],
            mask: [3, 0, 0, 0, 0, 0],
        });
        if scan_channels(&req, 3, false) != Ok(vec![1, 6, 11]) {
            return TestResult::Fail("native passive random scan geometry rejected");
        }
        req.random_mac.as_mut().unwrap().mask[0] = 0;
        if scan_channels(&req, 3, false) != Err(WirelessError::InvalidArgs) {
            return TestResult::Fail("unbounded multicast random address mask accepted");
        }
        req.random_mac = None;
        req.ssids.push(Vec::new());
        if scan_channels(&req, 3, false) != Err(WirelessError::InvalidArgs) {
            return TestResult::Fail("inconsistent passive request with probe SSIDs accepted");
        }
        req.ssids.clear();
        req.channels = vec![35];
        if scan_channels(&req, 3, false) != Err(WirelessError::InvalidArgs) {
            return TestResult::Fail("unimplemented band exposed");
        }
        req.channels = vec![1, 1];
        if scan_channels(&req, 3, false) != Err(WirelessError::InvalidArgs) {
            return TestResult::Fail("duplicate channel");
        }
        req.channels.clear();
        if scan_channels(&req, 3, false) != Ok(crate::mt7921::channel::channels(3))
            || scan_channels(&req, 3, true) != Ok(crate::mt7921::channel::channels(3))
        {
            return TestResult::Fail("default scan channels");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/mt7921/scan",
        mt76_scan_policy_validates_active_ssids_and_channel_geometry
    );

    /// cfg80211_scan_6ghz / WIPHY_FLAG_SPLIT_SCAN_6GHZ policy: 6 GHz scan
    /// ids, the colocated flag and the RNR-selected 6 GHz phase.
    fn mt76_colocated_6ghz_scan_selects_rnr_and_psc_channels() -> TestResult {
        use crate::mt7921::firmware_transport::ScanBss;
        let mut req = ScanRequest {
            ssids: Vec::new(),
            frequencies_mhz: Vec::new(),
            channels: Vec::new(),
            active: false,
            random_mac: None,
            colocated_6ghz: true,
            duration_tu: None,
            duration_mandatory: false,
            extra_ies: Vec::new(),
        };
        // A default colocated scan adds the whole 6 GHz sband (ids 181..).
        let Ok(all) = scan_channels(&req, 3, true) else {
            return TestResult::Fail("default colocated scan refused");
        };
        if all.len() != 39 + 59 || all[39] != 181 || all[97] != 239 {
            return TestResult::Fail("colocated default 6 GHz sband");
        }
        if scan_channels(&req, 3, false) != Err(WirelessError::NotSupported) {
            return TestResult::Fail("colocated scan without MT_NIC_CAP_6G");
        }
        // 6 GHz is selected by frequency (6 GHz channel 37 = 6135 MHz) only.
        req.colocated_6ghz = false;
        req.frequencies_mhz = vec![2437, 6135];
        if scan_channels(&req, 3, true) != Ok(vec![6, 190])
            || scan_channels(&req, 3, false) != Err(WirelessError::NotSupported)
        {
            return TestResult::Fail("6 GHz frequency to scan id");
        }
        req.channels = vec![6, 37];
        if scan_channels(&req, 3, true) != Ok(vec![6, 190]) {
            return TestResult::Fail("legacy selector names 6 GHz channel numbers");
        }
        req.frequencies_mhz.clear();
        req.channels = vec![190];
        if scan_channels(&req, 3, true) != Err(WirelessError::InvalidArgs) {
            return TestResult::Fail("a bare number selected a 6 GHz scan id");
        }
        // A 2.4 GHz beacon whose RNR names a colocated AP on 6 GHz channel 33
        // (operating class 131, TBTT length 13, colocated + same SSID).
        let mut ies = vec![0, 4];
        ies.extend_from_slice(b"narf");
        ies.extend_from_slice(&[201, 17, 0x00, 13, 131, 33, 0]);
        ies.extend_from_slice(&[2, 9, 8, 7, 6, 5]);
        ies.extend_from_slice(&[0, 0, 0, 0, 0x42, 0xfe]);
        let found = [ScanBss {
            bssid: [2, 1, 2, 3, 4, 5],
            ssid: b"narf".to_vec(),
            channel: 6,
            band: None,
            signal_dbm: Some(-40),
            capability: 0x11,
            beacon_interval: 100,
            information_elements: ies,
        }];
        let six: Vec<u8> = crate::mt7921::channel::channels_6ghz()
            .filter_map(|n| {
                crate::mt7921::channel::rx_channel(crate::mt7921::channel::Band::Ghz6, n)
            })
            .collect();
        req.channels.clear();
        req.colocated_6ghz = true;
        let ids = six_ghz_scan_ids(&req, &six, &found);
        // PSC channels (5, 21, ..., 229) are scanned blind, plus the RNR's non-PSC 33.
        let psc: Vec<u8> = (0..15u8).map(|k| 181 + (5 + 16 * k - 1) / 4).collect();
        if !ids.contains(&189)
            || !psc.iter().all(|id| ids.contains(id))
            || ids.len() != psc.len() + 1
        {
            return TestResult::Fail("cfg80211_scan_6ghz colocated selection");
        }
        // Without the flag every requested 6 GHz channel is scanned, and
        // nothing is scanned when no 6 GHz channel was requested.
        req.colocated_6ghz = false;
        if six_ghz_scan_ids(&req, &six, &found) != six
            || !six_ghz_scan_ids(&req, &[], &found).is_empty()
        {
            return TestResult::Fail("non-colocated 6 GHz phase");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/mt7921/scan",
        mt76_colocated_6ghz_scan_selects_rnr_and_psc_channels
    );

    fn mt76_active_scan_default_filters_policy_and_explicit_denial_is_closed() -> TestResult {
        use narf_wireless::reg::{RegFlags, RegRule, RegulatoryDomain};
        let mut request = ScanRequest {
            ssids: vec![b"hidden".to_vec()],
            frequencies_mhz: Vec::new(),
            channels: Vec::new(),
            active: true,
            random_mac: None,
            colocated_6ghz: false,
            duration_tu: None,
            duration_mandatory: false,
            extra_ies: Vec::new(),
        };
        let mut domain = RegulatoryDomain {
            country_code: *b"US",
            rules: vec![
                RegRule {
                    freq_start_mhz: 2402,
                    freq_end_mhz: 2472,
                    max_bandwidth_mhz: 20,
                    max_power_dbm: 17,
                    flags: RegFlags::empty(),
                    dfs_cac_ms: 0,
                },
                RegRule {
                    freq_start_mhz: 5170,
                    freq_end_mhz: 5895,
                    max_bandwidth_mhz: 20,
                    max_power_dbm: 14,
                    flags: RegFlags::empty(),
                    dfs_cac_ms: 0,
                },
                RegRule {
                    freq_start_mhz: 5250,
                    freq_end_mhz: 5730,
                    max_bandwidth_mhz: 20,
                    max_power_dbm: 14,
                    flags: RegFlags::DFS,
                    dfs_cac_ms: 0,
                },
            ],
        };
        let hardware = scan_channels(&request, 3, false).unwrap();
        let Ok((channels, passive)) = active_channels(&request, hardware, &domain) else {
            return TestResult::Fail("implicit active scan refused");
        };
        if channels.len() != 23
            || !channels.contains(&6)
            || !channels.contains(&36)
            || channels.contains(&52)
            || channels.contains(&144)
        {
            return TestResult::Fail(
                "implicit active scan did not probe exactly the non-DFS hardware channels",
            );
        }
        // nl80211_trigger_scan keeps radar channels (only DISABLED ones
        // go): they are scanned, passively.
        if passive.len() != 16 || !passive.contains(&52) || !passive.contains(&144) {
            return TestResult::Fail("implicit active scan dropped its DFS channels");
        }
        request.channels = vec![52];
        if active_channels(&request, vec![52], &domain) != Ok((Vec::new(), vec![52])) {
            return TestResult::Fail("explicit DFS channel was probed or refused, not listened to");
        }
        domain.rules[2] = RegRule {
            freq_start_mhz: 2427,
            freq_end_mhz: 2447,
            max_bandwidth_mhz: 20,
            max_power_dbm: 17,
            flags: RegFlags::NO_IR,
            dfs_cac_ms: 0,
        };
        request.channels = vec![6, 1];
        if active_channels(&request, vec![6, 1], &domain) != Ok((vec![1], vec![6])) {
            return TestResult::Fail("explicit NO_IR channel obtained probe authority");
        }
        // A channel no rule covers is IEEE80211_CHAN_DISABLED.
        domain.rules.truncate(1);
        request.channels = vec![36];
        if active_channels(&request, vec![36], &domain) != Err(WirelessError::Denied) {
            return TestResult::Fail("explicit disabled channel was scanned");
        }
        request.channels.clear();
        if active_channels(&request, vec![1, 36], &domain) != Ok((vec![1], Vec::new())) {
            return TestResult::Fail("implicit disabled channel was not skipped");
        }
        request.channels = vec![6];
        request.active = false;
        request.ssids.clear();
        if scan_channels(&request, 3, false) != Ok(vec![6]) {
            return TestResult::Fail(
                "NO_IR deployment restriction disabled passive receive geometry",
            );
        }
        request.active = true;
        request.ssids = vec![Vec::new(); 5];
        if scan_channels(&request, 3, false) != Err(WirelessError::InvalidArgs) {
            return TestResult::Fail("active scan accepted more than Linux's four SSIDs");
        }
        request.ssids = vec![vec![0; 33]];
        if scan_channels(&request, 3, false) != Err(WirelessError::InvalidArgs) {
            return TestResult::Fail("oversized active scan SSID accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/mt7921/scan",
        mt76_active_scan_default_filters_policy_and_explicit_denial_is_closed
    );
    fn mt76_iface_association_validation_and_link_state() -> TestResult {
        let iface = Mt76Iface::new(String::from("wlan0"), radio()).unwrap();
        if iface.link_up() || iface.connected_bssid().is_some() {
            return TestResult::Fail("initial state should be unassociated");
        }
        let bad_req = AssociateRequest {
            bssid: [0; 6],
            ssid: Vec::new(),
            frequency_mhz: 2437,
            channel: 6,
            security: narf_wireless::SecurityConfig::Open,
            ie: Vec::new(),
        };
        let err = narf_scheduler::block_on_spin(iface.associate(bad_req));
        if err != Err(WirelessError::InvalidArgs) {
            return TestResult::Fail("invalid BSSID/SSID accepted");
        }
        let req = AssociateRequest {
            bssid: [2, 0, 0, 0, 0, 2],
            ssid: b"narf".to_vec(),
            frequency_mhz: 2437,
            channel: 6,
            security: narf_wireless::SecurityConfig::Open,
            ie: Vec::new(),
        };
        let err = narf_scheduler::block_on_spin(iface.associate(req));
        if err != Err(WirelessError::InvalidArgs) {
            return TestResult::Fail("non-scanned BSS accepted");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/mt7921/association",
        mt76_iface_association_validation_and_link_state
    );
    fn mt76_iface_rejects_frequency_and_security_before_recovery_io() -> TestResult {
        let iface = Mt76Iface::new(String::from("wlan0"), radio()).unwrap();
        iface.teardown_needed.store(true, Ordering::Release);
        for (frequency_mhz, ie, expected) in [
            (5180, Vec::new(), WirelessError::InvalidArgs),
            (2437, vec![244, 1, 0], WirelessError::NotSupported),
            (2437, vec![48, 20, 1], WirelessError::InvalidArgs),
        ] {
            let req = AssociateRequest {
                bssid: [2, 1, 2, 3, 4, 5],
                ssid: b"narf".to_vec(),
                frequency_mhz,
                channel: 6,
                security: narf_wireless::SecurityConfig::Open,
                ie,
            };
            if narf_scheduler::block_on_spin(iface.associate(req)) != Err(expected)
                || !iface.teardown_needed.load(Ordering::Acquire)
                || iface.link_up()
            {
                return TestResult::Fail("invalid association reached recovery or opened carrier");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/mt7921/association",
        mt76_iface_rejects_frequency_and_security_before_recovery_io
    );
    fn mt76_iface_ring_admission_and_link_cleanup() -> TestResult {
        let iface = Mt76Iface::new(String::from("wlan0"), radio()).unwrap();
        if iface.link_up() || iface.rx_ring().lock().is_some() || iface.tx_ring().lock().is_some() {
            return TestResult::Fail("initial datapath state");
        }
        let (tx_p, tx_c) = narf_ipc::channel::<Frame, TX_RING_N>();
        let (rx_p, rx_c) = narf_ipc::channel::<Frame, RX_RING_N>();
        *iface.tx_ring.lock() = Some(tx_p);
        *iface.rx_ring.lock() = Some(rx_c);
        *iface.tx_cons.lock() = Some(tx_c);
        *iface.rx_prod.lock() = Some(rx_p);
        *iface.associated_bssid.lock() = Some([2, 0, 0, 0, 0, 2]);

        if !iface.link_up() || iface.rx_ring().lock().is_none() || iface.tx_ring().lock().is_none()
        {
            return TestResult::Fail("associated datapath ring state");
        }

        let tx_payload = [2, 0, 0, 0, 0, 2, 2, 0, 0xde, 0xad, 0xbe, 0xef, 0x08, 0x00];
        // Capability ring producers bypass enqueue(). Their malformed frames
        // must be discarded without closing carrier or blocking the next one.
        let mut forged_source = tx_payload;
        forged_source[6] = 4;
        let mut eapol = tx_payload;
        eapol[12..14].copy_from_slice(&[0x88, 0x8e]);
        let mut length_frame = tx_payload;
        length_frame[12..14].copy_from_slice(&[0, 8]);
        for bytes in [
            forged_source.as_slice(),
            &eapol,
            &length_frame,
            &tx_payload[..13],
        ] {
            let Ok(mut buffer) =
                narf_io::alloc_staging(bytes.len(), narf_lib::id::DomainId::DRIVER_0)
            else {
                return TestResult::Skip("alloc_coherent unavailable");
            };
            buffer.as_mut_slice()[..bytes.len()].copy_from_slice(bytes);
            if iface
                .tx_ring()
                .lock()
                .as_mut()
                .unwrap()
                .try_send(Frame::new(buffer, bytes.len() as u32))
                .is_err()
            {
                return TestResult::Fail("malformed fixture ring push");
            }
        }
        let mut tx_buf =
            match narf_io::alloc_staging(tx_payload.len(), narf_lib::id::DomainId::DRIVER_0) {
                Ok(b) => b,
                Err(_) => return TestResult::Skip("alloc_coherent unavailable"),
            };
        tx_buf.as_mut_slice()[..tx_payload.len()].copy_from_slice(&tx_payload);
        let frame = Frame::new(tx_buf, tx_payload.len() as u32);
        if iface
            .tx_ring()
            .lock()
            .as_mut()
            .unwrap()
            .try_send(frame)
            .is_err()
        {
            return TestResult::Fail("tx_ring push failed");
        }
        let Some(popped_frame) = iface.next_tx() else {
            return TestResult::Fail("tx_cons pop failed");
        };
        if popped_frame.len() != 14
            || popped_frame.payload() != tx_payload
            || !iface.link_up()
            || iface.next_tx().is_some()
        {
            return TestResult::Fail("tx_cons pop mismatch");
        }

        let rx_payload = [2, 0, 0xde, 0xad, 0xbe, 0xef, 2, 0, 0, 0, 0, 2, 0x08, 0x00];
        let mut rx_buf =
            match narf_io::alloc_staging(rx_payload.len(), narf_lib::id::DomainId::DRIVER_0) {
                Ok(b) => b,
                Err(_) => return TestResult::Skip("alloc_coherent unavailable"),
            };
        rx_buf.as_mut_slice()[..rx_payload.len()].copy_from_slice(&rx_payload);
        let rx_frame = Frame::new(rx_buf, rx_payload.len() as u32);
        if iface
            .rx_prod
            .lock()
            .as_mut()
            .unwrap()
            .try_send(rx_frame)
            .is_err()
        {
            return TestResult::Fail("rx_prod push failed");
        }
        let received = iface.rx_ring().lock().as_mut().unwrap().try_recv();
        let Ok(Some(received_frame)) = received else {
            return TestResult::Fail("rx_ring pop failed");
        };
        if received_frame.len() != 14 || received_frame.payload() != rx_payload {
            return TestResult::Fail("rx_ring pop mismatch");
        }

        *iface.tx_ring.lock() = None;
        *iface.rx_ring.lock() = None;
        *iface.tx_cons.lock() = None;
        *iface.rx_prod.lock() = None;
        *iface.associated_bssid.lock() = None;

        if iface.link_up() || iface.rx_ring().lock().is_some() || iface.tx_ring().lock().is_some() {
            return TestResult::Fail("post-disassociate datapath cleanup");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/mt7921/association",
        mt76_iface_ring_admission_and_link_cleanup
    );
    fn mt76_associate_recovery_preserves_scan_cache() -> TestResult {
        let iface = Mt76Iface::new(String::from("wlan0"), radio()).unwrap();
        let bssid = [0x80, 0x2a, 0xa8, 0x58, 0x9c, 0xec];
        let bss = ScanBss {
            bssid,
            ssid: b"narf".to_vec(),
            channel: 6,
            band: None,
            signal_dbm: Some(-55),
            capability: 0x0401,
            beacon_interval: 100,
            information_elements: Vec::new(),
        };
        *iface.scan_cache.lock() = vec![bss];
        *iface.scan_beaconed.lock() = vec![(bssid, 6)];
        iface.teardown_needed.store(true, Ordering::Release);

        let req = AssociateRequest {
            bssid,
            ssid: b"narf".to_vec(),
            frequency_mhz: 2437,
            channel: 6,
            security: narf_wireless::SecurityConfig::Open,
            ie: Vec::new(),
        };
        // No hardware radio is bound here, so teardown exits with HardwareError
        // after running the associate recovery entry path.
        let _ = narf_scheduler::block_on_spin(iface.associate(AssociateRequest {
            bssid: req.bssid,
            ssid: req.ssid.clone(),
            frequency_mhz: req.frequency_mhz,
            channel: req.channel,
            security: narf_wireless::SecurityConfig::Open,
            ie: req.ie.clone(),
        }));
        if iface.scan_cache.lock().len() != 1 || iface.scan_beaconed.lock().len() != 1 {
            return TestResult::Fail("associate recovery cleared cached scan entries");
        }
        if iface
            .resolve_join(&req, narf_wireless::SecurityConfig::Open, false, true)
            .is_err()
        {
            return TestResult::Fail("cached BSS no longer resolves after associate recovery");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/mt7921/association",
        mt76_associate_recovery_preserves_scan_cache
    );

    fn scan_bss(bssid: [u8; 6], ssid: &[u8], channel: u8, six: bool) -> ScanBss {
        ScanBss {
            bssid,
            ssid: ssid.to_vec(),
            channel,
            band: six.then_some(narf_wireless::association::channel::Band::Ghz6),
            signal_dbm: Some(-55),
            capability: 0x0401,
            beacon_interval: 100,
            information_elements: Vec::new(),
        }
    }

    /// The hardware sequence: a 2.4 GHz scan reports the BSS, the split
    /// 6 GHz PSC pass (or any later scan of other channels) does not, and
    /// the join userspace sends next must still find it
    /// (`cfg80211_bss_update` + `cfg80211_bss_expire`).
    fn mt76_later_scan_keeps_fresh_bss_for_join() -> TestResult {
        let iface = Mt76Iface::new(String::from("wlan0"), radio()).unwrap();
        let home = [0x80, 0x2a, 0xa8, 0x57, 0x9c, 0xec];
        let other = [0x02, 0, 0, 0, 0, 9];
        iface.merge_scan(
            vec![
                scan_bss(home, b"hi", 6, false),
                scan_bss(other, b"x", 1, false),
            ],
            vec![(home, 6)],
        );
        iface.merge_scan(
            vec![scan_bss([0x02, 0, 0, 0, 0, 7], b"y", 37, true)],
            Vec::new(),
        );
        if iface.scan_cache.lock().len() != 3
            || iface.scan_beaconed.lock().as_slice() != [(home, 6)]
        {
            return TestResult::Fail("a later scan evicted still-fresh BSSes");
        }
        let req = AssociateRequest {
            bssid: home,
            ssid: b"hi".to_vec(),
            frequency_mhz: 2437,
            channel: 6,
            security: narf_wireless::SecurityConfig::Open,
            ie: Vec::new(),
        };
        if iface
            .resolve_join(&req, narf_wireless::SecurityConfig::Open, false, true)
            .is_err()
        {
            return TestResult::Fail("BSS of an earlier scan did not resolve for the join");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/mt7921/scan",
        mt76_later_scan_keeps_fresh_bss_for_join
    );

    fn mt76_scan_cache_expires_by_age_and_holds_connected_bss() -> TestResult {
        use crate::iface_station::{merge_scan_results, SCAN_RESULT_EXPIRE_NS};
        let a = [0x02, 0, 0, 0, 0, 1];
        let b = [0x02, 0, 0, 0, 0, 2];
        let held = [0x02, 0, 0, 0, 0, 3];
        let (mut cache, mut beacons, mut stamps) = (Vec::new(), Vec::new(), Vec::new());
        let t0 = 1_000;
        merge_scan_results(
            &mut cache,
            &mut beacons,
            &mut stamps,
            vec![
                scan_bss(a, b"a", 6, false),
                scan_bss(held, b"h", 36, false),
                scan_bss(b, b"b", 11, false),
            ],
            vec![(a, 6), (held, 36)],
            Some(held),
            t0,
        );
        // Same BSSID on the same channel: updated in place, not duplicated;
        // a hidden-SSID Beacon keeps the revealed SSID.
        merge_scan_results(
            &mut cache,
            &mut beacons,
            &mut stamps,
            vec![scan_bss(b, b"", 11, false)],
            Vec::new(),
            Some(held),
            t0 + SCAN_RESULT_EXPIRE_NS - 1,
        );
        if cache.len() != 3 || cache.iter().any(|bss| bss.bssid == b && bss.ssid != b"b") {
            return TestResult::Fail("re-report duplicated an entry or erased its SSID");
        }
        // 30 s after the first scan, `a` expires; `b` was re-stamped and
        // the connected BSS is held.
        merge_scan_results(
            &mut cache,
            &mut beacons,
            &mut stamps,
            Vec::new(),
            Vec::new(),
            Some(held),
            t0 + SCAN_RESULT_EXPIRE_NS,
        );
        let left: Vec<_> = cache.iter().map(|bss| bss.bssid).collect();
        if left != [held, b] {
            return TestResult::Fail("scan cache did not expire by IEEE80211_SCAN_RESULT_EXPIRE");
        }
        if beacons != [(held, 36)] || stamps.len() != 2 {
            return TestResult::Fail("beacon or age records outlived their BSS");
        }
        // Same BSSID on another channel is a separate entry.
        merge_scan_results(
            &mut cache,
            &mut beacons,
            &mut stamps,
            vec![scan_bss(b, b"b", 40, false)],
            Vec::new(),
            Some(held),
            t0 + SCAN_RESULT_EXPIRE_NS + 1,
        );
        if cache.len() != 3 {
            return TestResult::Fail("a BSSID's second channel replaced its first");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/mt7921/scan",
        mt76_scan_cache_expires_by_age_and_holds_connected_bss
    );
}
