// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/mediatek/mt76/. See LICENSES.md.

//! The module build's netdev (`mt76.ko`): the station data path and control
//! plane behind the KABI.
//!
//! Built in, [`crate::iface`] is the full mac80211-shaped netdev (frame rings,
//! AP/P2P/monitor roles, WoW and system PM, scheduled scan, CQM, survey). A
//! module reaches the network stack only through the netif bridge and the
//! `WIFI` family host (`wireless/src/module_host.rs`, version 2), so this is
//! the station subset over the same retained firmware owner
//! (`mt7921::firmware_transport`) the built-in netdev drives, through the same
//! boot-owner entry points and the same scan/join helpers
//! ([`crate::iface_station`]):
//!
//! - **netdev** — `narf_netif_register_with_context` (the bridge names it
//!   `wlan%d` because the device has a wireless session); TX frames arrive in
//!   [`tx_callback`], RX leaves through `narf_netif_rx`;
//! - **wiphy** — `REGISTER_WIPHY` binds the shell to that netdev and
//!   advertises the firmware-reported bands, HT/VHT, the eight cipher suites
//!   and the in-driver SME (PSK and SAE offload, disconnect reports);
//! - **control** — the host's `SCAN_REQUEST` / `CONNECT` / `DISCONNECT`
//!   events run [`ModuleNetdev::scan`] / [`ModuleNetdev::associate`] /
//!   [`ModuleNetdev::disassociate`] (the station owner does WPA2-PSK and
//!   WPA3-SAE with PMF itself), answered with `SCAN_RESULT` / `SCAN_DONE` /
//!   `CONNECT_RESULT` / `DISCONNECTED`; `SET_IFTYPE` / `SET_MONITOR_CHANNEL`
//!   run the down-only mode change and monitor channel selection below;
//! - **monitor** — the passive capture the built-in netdev owns, carried
//!   here: `REGISTER_WIPHY` advertises MONITOR beside STATION, the host
//!   refuses any explicit MONITOR_FLAGS mask, and the service pass starts
//!   the native sniffer on admin-UP (UNI DEV/BSS records, NO_IR-only
//!   domain, OTHER_BSS/CONTROL filters, UNI SNIFFER enable) and publishes
//!   radiotap+MPDU frames to AF_PACKET under a kernel-minted token, never
//!   into the station RX epoch or Ethernet/IP. ACTIVE/injection,
//!   error-frame and cooked/control flag requests are refused exactly as
//!   built in (any explicit mask);
//! - **p2p** — the P2P-client role the built-in netdev owns, carried here:
//!   `REGISTER_WIPHY` advertises P2P beside STATION and MONITOR, the host
//!   renders the P2P device/client/GO interface types and the one
//!   combination (at most two STATION|P2P_CLIENT, one AP|P2P_GO, one
//!   P2P_DEVICE, three interfaces on one channel), and the down-only mode
//!   change admits P2P client (8) as a station role: the join carries the
//!   P2P network flag into the retained boot owner, so the BSS-basic
//!   record retargets to `CONNECTION_P2P_CLIENT` exactly as built in. P2P
//!   GO (9) needs the AP owner and P2P device (10) is a control-only
//!   interface, never a mode of this netdev, so both are refused; NoA
//!   offload stays unadvertised (a remainder), and no second interface can
//!   be created under this wiphy;
//! - **ap** — the AP role the built-in netdev owns, carried here:
//!   `REGISTER_WIPHY` advertises AP beside STATION, MONITOR and P2P (with
//!   the `ext::AP` extension bit), the host renders the AP interface type
//!   and the one combination (at most two STATION|P2P_CLIENT, one
//!   AP|P2P_GO, one P2P_DEVICE, three interfaces on one channel), and the
//!   down-only mode change admits AP (3): entering AP installs the module
//!   AP grant (bumped generation) the netdev mints its authority from, and
//!   the AP control plane rides the `EVENT_AP_*` events — START/STOP,
//!   beacon, stations, keys, management/control TX, frame registration —
//!   each completing as `OP_AP_RESULT` and native AP receive events
//!   arriving as `OP_AP_EVENT` after the module's registration/control-port
//!   filter. The AP data step runs in the service pass (`step_boot_ap_network`,
//!   epoch-fenced Ethernet delivery, `ApRxEvent` drain). The auth/assoc
//!   state machine stays userspace (hostapd), as built in. P2P GO (9)
//!   still needs the AP owner plus P2P device/ROC and stays refused; no
//!   second interface can be created under this wiphy;
//! - **system PM** — `narf_register_device_pm` (`mt7921/pci_kabi.rs`)
//!   delivers suspend/resume to [`device_pm`]: the cold, non-WoW cycle
//!   the built-in netdev runs without a WoWLAN configuration (leave the
//!   BSS, stop monitor/AP, then the retained owner's
//!   `Session::suspend` PCIe low-power handoff; resume is
//!   `Session::resume`, station idle afterwards). While sleeping, scan,
//!   connect, mode changes, AP start and TX are refused and the service
//!   pass does no radio work. WoWLAN stays built-in only: it is not
//!   advertised, no wake source is armed, and suspend never takes the
//!   WoW path (the wake side fails closed);
//! - **data** — the service task is the built-in worker pass: mask and
//!   acknowledge the device sources, one packet step (queued TX, a batch of
//!   RX), key service, unmask; a peer or firmware loss is reported as
//!   `DISCONNECTED` with mac80211's reason, and the built-in recovery
//!   schedule (1 s, 5 s, 30 s) resets the radio.
//!
//! Not carried (built-in only): WoW; scheduled scan; roaming;
//! CQM, survey and station statistics; power-save control; the
//! association-comeback event; the userspace SME.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use core::task::{Context, Poll};

use narf_wireless::scan::BssSecurity;
use narf_wireless::{AssociateRequest, ScanRequest, SecurityConfig, WirelessError};

use crate::iface_station::{
    active_channels, bss_info, resolve_join, scan_channels, scan_frequency, six_ghz_scan_ids,
    transmit_admitted, validate_join, CIPHER_SUITES,
};
use crate::mt7921::firmware_transport::{self as transport, Error, RadioInfo, ScanBss};
use crate::mt7921::irq::LINE;
use crate::platform::{self, Console, IrqSafeSpinLock, Mutex};

/// KABI exports the netdev glue calls.
mod ffi {
    unsafe extern "C" {
        pub fn narf_netif_register_with_context(
            dev: u64,
            mac: *const u8,
            tx_callback: usize,
            out_ifindex: *mut u32,
        ) -> i32;
        pub fn narf_netif_rx(dev: u64, ifindex: u32, frame: *mut u8, len: usize) -> i32;
        pub fn narf_wireless_open_with_event(
            dev: u64,
            family: u32,
            version: u32,
            event_callback: usize,
            out_session: *mut u64,
        ) -> i32;
        pub fn narf_wireless_submit(
            dev: u64,
            session: u64,
            opcode: u32,
            request: *const u8,
            len: usize,
            out_op: *mut u64,
        ) -> i32;
        pub fn narf_wireless_poll(
            dev: u64,
            session: u64,
            op: u64,
            reply: *mut u8,
            len: usize,
            out_len: *mut usize,
        ) -> i32;
        pub fn narf_netif_link_state(dev: u64, ifindex: u32, out_state: *mut u32) -> i32;
        pub fn narf_netif_set_link_layer(dev: u64, ifindex: u32, layer: u32) -> i32;
        pub fn narf_netif_monitor_begin(dev: u64, ifindex: u32, out_token: *mut u64) -> i32;
        pub fn narf_netif_monitor_frame(dev: u64, token: u64, frame: *const u8, len: usize) -> i32;
        pub fn narf_netif_monitor_end(dev: u64, token: u64) -> i32;
    }
}

/// `WIFI` family host, version 2 (`modules/DATAPATH_ABI_DESIGN.md`).
mod wifi {
    pub const FAMILY: u32 = 0x7769_6669;
    pub const VERSION: u32 = 2;
    pub const OP_REGISTER_WIPHY: u32 = 0x01;
    pub const OP_SCAN_RESULT: u32 = 0x02;
    pub const OP_SCAN_DONE: u32 = 0x03;
    pub const OP_CONNECT_RESULT: u32 = 0x04;
    pub const OP_DISCONNECTED: u32 = 0x05;
    pub const EVENT_SCAN_REQUEST: u32 = 0x01;
    pub const EVENT_CONNECT: u32 = 0x02;
    pub const EVENT_DISCONNECT: u32 = 0x03;
    pub const EVENT_SCAN_ABORT: u32 = 0x04;
    pub const EVENT_SET_IFTYPE: u32 = 0x05;
    pub const EVENT_SET_MONITOR_CHANNEL: u32 = 0x06;
    /// AP control plane (`wireless/src/module_wire.rs`, only with
    /// `ext::AP`): START/STOP/BEACON, station add/set/del, key add/del/
    /// default, management TX, frame registration, control-port TX. Each
    /// payload starts with the shell's `seq u64`, echoed in `OP_AP_RESULT`.
    pub const EVENT_AP_START: u32 = 0x13;
    pub const EVENT_AP_STOP: u32 = 0x14;
    pub const EVENT_AP_SET_BEACON: u32 = 0x15;
    pub const EVENT_AP_ADD_STA: u32 = 0x16;
    pub const EVENT_AP_SET_STA: u32 = 0x17;
    pub const EVENT_AP_DEL_STA: u32 = 0x18;
    pub const EVENT_AP_ADD_KEY: u32 = 0x19;
    pub const EVENT_AP_DEL_KEY: u32 = 0x1a;
    pub const EVENT_AP_DEFAULT_KEY: u32 = 0x1b;
    pub const EVENT_AP_MGMT_TX: u32 = 0x1c;
    pub const EVENT_AP_REGISTER_FRAME: u32 = 0x1d;
    pub const EVENT_AP_CONTROL_TX: u32 = 0x1e;
    /// One AP operation's terminal result (`seq u64 | op u8 | status i32 |
    /// ack u8 | reserved u8[2]`).
    pub const OP_AP_RESULT: u32 = 0x14;
    /// One native AP receive event (management frame or control-port PDU).
    pub const OP_AP_EVENT: u32 = 0x15;
    pub const MODE_STATION: u32 = 1;
    /// `WirelessModes::AP` (`wireless/src/iface.rs`): the module advertises
    /// the AP interface type through this bit; the host renders it and the
    /// one interface combination from it.
    pub const MODE_AP: u32 = 2;
    pub const MODE_MONITOR: u32 = 4;
    /// `WirelessModes::P2P` (`wireless/src/iface.rs`): the module advertises
    /// the P2P device/client/GO interface types through this bit; the host
    /// renders them and the one interface combination from it.
    pub const MODE_P2P: u32 = 8;
    /// `narf_netif_link_state` bits: link-up, carrier, radiotap link layer.
    pub const LINK_UP: u32 = 1;
    pub const LINK_CARRIER: u32 = 1 << 1;
    pub const LINK_RADIOTAP: u32 = 1 << 2;
    /// `narf_netif_set_link_layer` values: Ethernet, radiotap.
    pub const LINK_LAYER_ETHERNET: u32 = 0;
    pub const LINK_LAYER_RADIOTAP: u32 = 1;
    pub const HW_HT: u8 = 1;
    pub const HW_VHT: u8 = 2;
    pub const FLAG_PSK_OFFLOAD: u8 = 0x01;
    pub const FLAG_SAE_OFFLOAD: u8 = 0x02;
    pub const FLAG_REPORTS_DISCONNECT: u8 = 0x04;
    pub const SECURITY_OPEN: u8 = 0;
    pub const SECURITY_PSK: u8 = 1;
    pub const SECURITY_SAE: u8 = 2;
    /// IEEE 802.11 status: unspecified failure.
    pub const STATUS_UNSPECIFIED_FAILURE: u16 = 1;
    /// IEEE 802.11 reasons: unspecified; deauthenticated because leaving.
    pub const REASON_UNSPECIFIED: u16 = 1;
    pub const REASON_DEAUTH_LEAVING: u16 = 3;
}

/// TX frames queued between the stack and the service task.
const TX_QUEUE_MAX: usize = 512;
/// The built-in worker's polled period and watchdog (`MT792x_WATCHDOG_TIME`).
const POLL_NS: u64 = 1_000_000;
const WATCHDOG_NS: u64 = 250_000_000;
/// The built-in `max_scan_ssids`.
const MAX_SCAN_SSIDS: u8 = 4;
const ENOBUFS: i32 = -105;

/// The station netdev of the module build.
#[allow(missing_debug_implementations)]
pub struct ModuleNetdev {
    radio: RadioInfo,
    ifindex: u32,
    session: u64,
    /// Serializes scan / connect / disconnect / teardown, as the built-in
    /// netdev's `control` mutex does.
    control: Mutex<()>,
    /// Every scan's results, merged and aged as cfg80211's BSS table
    /// (`iface_station::merge_scan_results`).
    scan_cache: IrqSafeSpinLock<Vec<ScanBss>>,
    scan_beaconed: IrqSafeSpinLock<Vec<([u8; 6], u8)>>,
    /// When each cached result was last reported (cfg80211 `bss->ts`).
    scan_seen: IrqSafeSpinLock<Vec<crate::iface_station::ScanStamp>>,
    bssid: IrqSafeSpinLock<Option<[u8; 6]>>,
    frequency: AtomicU32,
    /// The firmware still holds a station BSS to leave (built-in
    /// `teardown_needed`).
    teardown_needed: AtomicBool,
    /// Module exit: stop servicing.
    dead: AtomicBool,
    /// System sleep: the radio is quiesced (`device_pm`); no scan,
    /// connect, mode change, AP start, TX or service-pass radio work
    /// until resume (the built-in netdev's `sleeping`).
    sleeping: AtomicBool,
    tx: IrqSafeSpinLock<VecDeque<Vec<u8>>>,
    pending_tx: IrqSafeSpinLock<Option<Vec<u8>>>,
    /// A packet step moved frames: run the pass again at once.
    serviced: AtomicBool,
    recovery_attempts: AtomicU32,
    recovery_after_ns: AtomicU64,
    /// Current `NL80211_IFTYPE_*` (station = 2 until a `SET_IFTYPE` the
    /// host accepted moves it to AP = 3, monitor = 6 or P2P client = 8).
    iftype: AtomicU32,
    /// Native AP running on the retained boot owner.
    ap_started: AtomicBool,
    /// Receive epoch of the running AP (`commit_ap_start`).
    ap_epoch: AtomicU64,
    /// AP authority generation, starting at 1 and bumped on every entry
    /// into AP mode (the shell bumps its own generation the same way).
    ap_generation: AtomicU64,
    /// Frame registrations for AP management delivery (`frame_type`, prefix).
    ap_registrations: IrqSafeSpinLock<Vec<(u16, Vec<u8>)>>,
    /// The started AP's control port, if any.
    ap_control_port: IrqSafeSpinLock<Option<narf_wireless::ControlPort>>,
    /// Retained receive-only monitor channel, selected while down.
    monitor_channel: IrqSafeSpinLock<Option<narf_wireless::monitor::Channel>>,
    /// Native sniffer running and publication live.
    monitor_started: AtomicBool,
    /// Opaque kernel-minted AF_PACKET publication token, if any.
    monitor_token: IrqSafeSpinLock<Option<u64>>,
}

/// The one radio. Callbacks find it here.
static NETDEV: IrqSafeSpinLock<Option<Arc<ModuleNetdev>>> = IrqSafeSpinLock::new(None);

fn netdev() -> Option<Arc<ModuleNetdev>> {
    NETDEV.lock().clone()
}

fn log(args: core::fmt::Arguments<'_>) {
    let _ = writeln!(Console, "  mt76.ko: {}", args);
}

/// A transport failure as the device-PM callback's negative errno.
/// `-EBUSY` and `-ETIMEDOUT` are the retryable suspend aborts
/// (`modules/src/module_pm.rs`).
fn pm_errno(error: Error) -> i32 {
    match error {
        Error::Busy => -16,
        Error::Timeout => -110,
        Error::Authority => -13,
        Error::DeviceGone => -19,
        _ => -5,
    }
}

fn wireless_error(error: Error) -> WirelessError {
    match error {
        Error::Bounds => WirelessError::InvalidArgs,
        Error::Busy => WirelessError::Busy,
        Error::Timeout => WirelessError::Timeout,
        Error::Authority => WirelessError::Denied,
        _ => WirelessError::HardwareError,
    }
}

/// The built-in `radio_needs_recovery`.
fn radio_needs_recovery() -> bool {
    use transport::{boot_status, BootStatus, State};
    matches!(
        boot_status(),
        BootStatus::Retained(State::Failed { .. } | State::Running(_) | State::Stopped)
    )
}

impl ModuleNetdev {
    fn mac(&self) -> [u8; 6] {
        self.radio.capabilities.mac
    }

    fn link_up(&self) -> bool {
        self.bssid.lock().is_some()
    }

    fn dead(&self) -> bool {
        self.dead.load(Ordering::Acquire)
    }

    fn sleeping(&self) -> bool {
        self.sleeping.load(Ordering::Acquire)
    }

    /// The cold, non-WoW system suspend (the built-in
    /// `prepare_suspend_target` without a WoWLAN configuration):
    /// cfg80211 leaves the station (locally generated disconnect), the
    /// monitor capture stops, then the retained owner's
    /// `Session::suspend` stops any AP/P2P owner and the station vif
    /// and hands the PCIe function to firmware low power. Returns 0 or
    /// a negative errno (`-EBUSY`/`-ETIMEDOUT` retryable). A failed
    /// suspend leaves the netdev awake and usable.
    async fn system_suspend(&self) -> i32 {
        let _control = self.control.lock().await;
        if self.dead() || self.sleeping() {
            return 0;
        }
        if self.monitor_started.load(Ordering::Acquire) {
            self.close_monitor();
            if let Err(error) = transport::stop_boot_monitor().await {
                return pm_errno(error);
            }
            self.monitor_started.store(false, Ordering::Release);
        }
        let connected = self.link_up();
        self.sleeping.store(true, Ordering::Release);
        self.clear_link();
        self.scan_cache.lock().clear();
        self.scan_beaconed.lock().clear();
        self.scan_seen.lock().clear();
        if connected {
            let _ = self.report(
                wifi::OP_DISCONNECTED,
                &encode_disconnected(wifi::REASON_DEAUTH_LEAVING, true),
            );
        }
        match transport::suspend_boot_radio().await {
            Ok(()) => {
                self.clear_ap();
                self.teardown_needed.store(false, Ordering::Release);
                self.recovery_attempts.store(0, Ordering::Release);
                self.recovery_after_ns.store(0, Ordering::Release);
                log(format_args!("suspended (radio quiesced)"));
                0
            }
            Err(error) => {
                self.sleeping.store(false, Ordering::Release);
                pm_errno(error)
            }
        }
    }

    /// System resume (the built-in `resume_from_suspend`): the retained
    /// owner's `Session::resume`, with its verified-reset fallback. The
    /// station is idle afterwards; userspace re-scans/reconnects. A
    /// failed resume keeps the netdev sleeping so a retry can run.
    async fn system_resume(&self) -> i32 {
        let _control = self.control.lock().await;
        if self.dead() || !self.sleeping() {
            return 0;
        }
        match transport::resume_boot_radio(self.mac()).await {
            Ok(()) => {
                self.clear_ap();
                self.sleeping.store(false, Ordering::Release);
                self.teardown_needed.store(false, Ordering::Release);
                self.recovery_attempts.store(0, Ordering::Release);
                self.recovery_after_ns.store(0, Ordering::Release);
                log(format_args!("resumed"));
                0
            }
            Err(error) => pm_errno(error),
        }
    }

    /// Submit a report to the family host and collect its status (every v2
    /// report completes at submit).
    fn report(&self, opcode: u32, request: &[u8]) -> i32 {
        let mut op = 0u64;
        // SAFETY: `request` names `len` readable bytes; `op` is a live local.
        let rc = unsafe {
            ffi::narf_wireless_submit(
                platform::device(),
                self.session,
                opcode,
                request.as_ptr(),
                request.len(),
                &mut op,
            )
        };
        if rc != 0 {
            return rc;
        }
        let mut reply = [0u8; 16];
        let mut len = 0usize;
        // SAFETY: `reply` names 16 writable bytes; `len` is a live local.
        unsafe {
            ffi::narf_wireless_poll(
                platform::device(),
                self.session,
                op,
                reply.as_mut_ptr(),
                reply.len(),
                &mut len,
            )
        }
    }

    /// The built-in `clear_link`, station subset.
    fn clear_link(&self) {
        *self.bssid.lock() = None;
        self.frequency.store(0, Ordering::Release);
        *self.pending_tx.lock() = None;
        self.tx.lock().clear();
    }

    /// The built-in `lose_link`: the link ended without an operator request,
    /// reported with the reason and origin the station owner recorded (a peer
    /// loss), or mac80211's `WLAN_REASON_UNSPECIFIED` for a firmware or
    /// transport failure. The firmware teardown follows in the service pass.
    fn lose_link(&self) {
        let connected = self.link_up();
        let loss = connected.then(transport::boot_link_loss).flatten();
        if connected {
            self.teardown_needed.store(true, Ordering::Release);
        }
        self.clear_link();
        if connected {
            let (reason, from_ap) =
                loss.map_or((wifi::REASON_UNSPECIFIED, false), |l| (l.reason, l.from_ap));
            if loss.is_none() {
                log(format_args!("connection lost"));
            }
            let _ = self.report(
                wifi::OP_DISCONNECTED,
                &encode_disconnected(reason, !from_ap),
            );
        }
    }

    /// The built-in `finish_teardown_inner`: leave a BSS the firmware still
    /// holds, and reset a failed radio on the built-in recovery schedule
    /// (`operator_request` skips the schedule, as a new scan or connect does).
    async fn finish_teardown(&self, operator_request: bool) -> Result<(), WirelessError> {
        if self.teardown_needed.load(Ordering::Acquire) {
            match transport::disassociate_boot_station().await {
                Ok(()) => {
                    self.teardown_needed.store(false, Ordering::Release);
                    self.recovery_attempts.store(0, Ordering::Release);
                    self.recovery_after_ns.store(0, Ordering::Release);
                }
                Err(_) if radio_needs_recovery() => {}
                Err(Error::Busy) => return Err(WirelessError::Busy),
                Err(_) => return Err(WirelessError::HardwareError),
            }
        }
        if !radio_needs_recovery() {
            return Ok(());
        }
        let now = platform::time::monotonic_ns();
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
        self.scan_cache.lock().clear();
        self.scan_beaconed.lock().clear();
        self.scan_seen.lock().clear();
        log(format_args!(
            "radio failed; recovering (attempt {})",
            attempts + 1
        ));
        transport::recover_boot_radio(self.mac())
            .await
            .map_err(|_| WirelessError::HardwareError)?;
        self.teardown_needed.store(false, Ordering::Release);
        self.recovery_attempts.store(0, Ordering::Release);
        self.recovery_after_ns.store(0, Ordering::Release);
        Ok(())
    }

    /// The built-in netdev's `scan`, station subset.
    pub async fn scan(&self, req: ScanRequest) -> Result<Vec<ScanBss>, WirelessError> {
        if self.dead() {
            return Err(WirelessError::HardwareError);
        }
        if self.sleeping() {
            return Err(WirelessError::Busy);
        }
        let six = crate::mt7921::six_ghz::qualified(self.radio);
        let mut channels = scan_channels(&req, self.radio.capabilities.phy.bands, six)?;
        // WIPHY_FLAG_SPLIT_SCAN_6GHZ: 2.4/5 GHz first, then the 6 GHz
        // channels their Reduced Neighbor Reports select.
        let requested_6ghz: Vec<u8> = channels.iter().copied().filter(|&id| id > 180).collect();
        channels.retain(|&id| id <= 180);
        let mut passive_channels = Vec::new();
        let ssids = if req.active && !channels.is_empty() {
            let domain = platform::reg_db::ensure_domain().map_err(|_| WirelessError::Denied)?;
            (channels, passive_channels) = active_channels(&req, channels, &domain)?;
            if req.ssids.is_empty() {
                alloc::vec![Vec::new()]
            } else {
                req.ssids.clone()
            }
        } else {
            Vec::new()
        };
        let _control = self.control.lock().await;
        if self.link_up() {
            if req.random_mac.is_some() {
                return Err(WirelessError::Busy);
            }
        } else {
            self.finish_teardown(true).await?;
        }
        let result = async {
            use transport::{scan_boot_with_options, ScanOptions};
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
                .map_err(wireless_error)?;
                found = report.bss;
                beaconed = report.beaconed;
            }
            if !passive_channels.is_empty() {
                // NO_IR / radar channels: listened to, never probed
                // (`iface_station::active_channels`).
                let report = scan_boot_with_options(
                    &passive_channels,
                    &[],
                    ScanOptions {
                        extra_ies: &[],
                        random_mac: req.random_mac,
                    },
                )
                .await
                .map_err(wireless_error)?;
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
                .map_err(wireless_error)?;
                found.extend(report.bss);
                beaconed.extend(report.beaconed);
            }
            // cfg80211_bss_update per result, then cfg80211_bss_expire: a
            // later scan keeps the earlier scans' still-fresh BSSes.
            let held = *self.bssid.lock();
            let now = platform::time::monotonic_ns();
            {
                let mut cache = self.scan_cache.lock();
                let mut cached_beacons = self.scan_beaconed.lock();
                let mut stamps = self.scan_seen.lock();
                crate::iface_station::merge_scan_results(
                    &mut cache,
                    &mut cached_beacons,
                    &mut stamps,
                    found.clone(),
                    beaconed,
                    held,
                    now,
                );
            }
            Ok(found)
        }
        .await;
        if result.is_err() && radio_needs_recovery() {
            self.lose_link();
        }
        result
    }

    /// A `CONNECT` that left the BSS or its frequency to the driver: the
    /// strongest matching network of the last scan (`cfg80211_get_bss`).
    fn resolve_bss(&self, mut req: AssociateRequest) -> Option<AssociateRequest> {
        let scan = self.scan_cache.lock();
        let wanted = |bss: &ScanBss| {
            let security = crate::iface_station::scan_security(bss);
            bss.ssid == req.ssid
                && (req.bssid == [0; 6] || bss.bssid == req.bssid)
                && (req.frequency_mhz == 0 || scan_frequency(bss) == Some(req.frequency_mhz))
                && match &req.security {
                    SecurityConfig::Open => matches!(security, BssSecurity::Open),
                    SecurityConfig::Wpa2 { .. } => matches!(security, BssSecurity::Wpa2),

                    SecurityConfig::Wpa3 { .. } => {
                        matches!(security, BssSecurity::Wpa3 | BssSecurity::Wpa2)
                    }
                    SecurityConfig::External(_) => false,
                }
        };
        let bss = scan
            .iter()
            .filter(|bss| wanted(bss))
            .max_by_key(|bss| bss.signal_dbm.unwrap_or(-128))?;
        req.bssid = bss.bssid;
        req.frequency_mhz = scan_frequency(bss)?;
        req.channel = u32::from(bss.channel);
        Some(req)
    }

    /// The built-in netdev's `associate`: validation, the previous link's
    /// teardown, BSS/security resolution against the scan cache and the
    /// current regulatory grant, then the station owner's join (open, or the
    /// in-driver WPA2-PSK / WPA3-SAE handshake). In P2P-client mode (8) the
    /// join carries the P2P network flag, so the BSS-basic record retargets
    /// to `CONNECTION_P2P_CLIENT` exactly as built in (`p2p_wire::group_bss`).
    pub async fn associate(&self, mut req: AssociateRequest) -> Result<(), WirelessError> {
        if self.sleeping() {
            return Err(WirelessError::Busy);
        }
        let _control = self.control.lock().await;
        if self.sleeping() {
            return Err(WirelessError::Busy);
        }
        let six = validate_join(self.radio, &req)?;
        self.finish_teardown(true).await?;
        if self.link_up() {
            return Err(WirelessError::Busy);
        }
        let security = core::mem::replace(&mut req.security, SecurityConfig::Open);
        let (bss, security, heard_beacon) = {
            let scan = self.scan_cache.lock().clone();
            let beaconed = self.scan_beaconed.lock().clone();
            resolve_join(self.radio, &scan, &beaconed, &req, security, six, true)?
        };
        transport::associate_boot_station_as(
            &bss,
            &req.ssid,
            security,
            &req.ie,
            // P2P client (8) joins as a P2P network; station (2) as
            // infrastructure. The transport retargets the BSS-basic record
            // only on the P2P flag (`p2p_wire::group_bss`).
            self.iftype.load(Ordering::Acquire) == 8,
            heard_beacon,
        )
        .await
        .map_err(|error| {
            log(format_args!("join failed: {error:?}"));
            wireless_error(error)
        })?;
        *self.bssid.lock() = Some(req.bssid);
        self.frequency.store(req.frequency_mhz, Ordering::Release);
        let _ = self.report(
            wifi::OP_CONNECT_RESULT,
            &encode_connect_result(0, req.bssid, req.frequency_mhz),
        );
        LINE.raise();
        Ok(())
    }

    /// The built-in netdev's `disassociate`.
    pub async fn disassociate(&self) -> Result<(), WirelessError> {
        if self.sleeping() {
            // Suspend already left the BSS; nothing to tear down.
            return Ok(());
        }
        let _control = self.control.lock().await;
        self.finish_teardown(true).await?;
        if !self.link_up() {
            return Ok(());
        }
        self.teardown_needed.store(true, Ordering::Release);
        self.clear_link();
        transport::disassociate_boot_station()
            .await
            .map_err(wireless_error)?;
        self.teardown_needed.store(false, Ordering::Release);
        Ok(())
    }

    /// Admin state of this netdev, read through the KABI (bit 0 link-up,
    /// bit 1 carrier, bit 2 radiotap). Zero when the call fails, so a
    /// failed query reads as down — never as up.
    fn link_state(&self) -> u32 {
        let mut state = 0u32;
        // SAFETY: `state` is a live local.
        let rc =
            unsafe { ffi::narf_netif_link_state(platform::device(), self.ifindex, &mut state) };
        if rc == 0 {
            state
        } else {
            0
        }
    }

    /// The built-in `change_iftype`, module subset: station (2), AP (3),
    /// monitor (6) and P2P client (8) only — P2P GO (9) stays built-in-only
    /// (it needs the AP owner plus P2P device/ROC), and P2P device (10) is
    /// a control-only interface, never a mode of this netdev (the built-in
    /// `change_iftype` likewise never accepts 10). Synchronous: the host
    /// drives it through `EVENT_SET_IFTYPE` and records the new type only
    /// on 0. The link-layer switch is the KABI `narf_netif_set_link_layer`
    /// call, which bumps the packet generation and retires bound packet
    /// hooks; a monitor capture already running, a running AP, an
    /// association, a pending station teardown, or an up/carrier netdev
    /// refuses with `-16`. A P2P client keeps the Ethernet link layer:
    /// mac80211 runs it as a STATION vif, so the station data path below
    /// serves it unchanged; an AP likewise keeps Ethernet. Entering AP
    /// installs the module AP grant (bumped generation) the netdev mints
    /// its authority from; leaving AP retires it, so an authority minted
    /// for the previous AP visit can never be reused.
    fn change_iftype(&self, iftype: u32) -> i32 {
        if !matches!(iftype, 2 | 3 | 6 | 8) {
            return -95;
        }
        if self.sleeping() {
            return -16;
        }
        let _control = match self.control.try_lock() {
            Some(guard) => guard,
            None => return -16,
        };
        if self.teardown_needed.load(Ordering::Acquire)
            || self.link_up()
            || self.monitor_started.load(Ordering::Acquire)
            || self.ap_started.load(Ordering::Acquire)
            || radio_needs_recovery()
            || matches!(transport::boot_status(), transport::BootStatus::Running)
        {
            return -16;
        }
        if self.link_state() & (wifi::LINK_UP | wifi::LINK_CARRIER) != 0 {
            return -16;
        }
        let layer = if iftype == 6 {
            wifi::LINK_LAYER_RADIOTAP
        } else {
            wifi::LINK_LAYER_ETHERNET
        };
        // SAFETY: no pointers cross; `dev`/`ifindex` are this module's own.
        let rc = unsafe { ffi::narf_netif_set_link_layer(platform::device(), self.ifindex, layer) };
        if rc != 0 {
            return rc;
        }
        self.iftype.store(iftype, Ordering::Release);
        if iftype == 3 {
            let generation = self.ap_generation.fetch_add(1, Ordering::AcqRel);
            let generation = core::num::NonZeroU64::new(generation)
                .unwrap_or(core::num::NonZeroU64::new(1).unwrap());
            crate::platform::ap_control::install_ap_grant(self.mac(), generation);
        } else {
            crate::platform::ap_control::retire_ap_grant();
        }
        self.scan_cache.lock().clear();
        self.scan_beaconed.lock().clear();
        0
    }

    /// The built-in `configure_monitor`, module subset: retain a receive-only
    /// monitor channel while down. The channel is validated against the
    /// radio and the current regulatory domain, exactly as built in (20/40/
    /// 80 MHz, MT7922-only contiguous 160, 6 GHz only with the real NIC
    /// capability). No default channel is assumed.
    fn configure_monitor(&self, channel: narf_wireless::monitor::Channel) -> i32 {
        let _control = match self.control.try_lock() {
            Some(guard) => guard,
            None => return -16,
        };
        if self.iftype.load(Ordering::Acquire) != 6 {
            return -95;
        }
        if self.sleeping() {
            return -16;
        }
        if self.link_state() & wifi::LINK_UP != 0 || self.monitor_started.load(Ordering::Acquire) {
            return -16;
        }
        let domain = match platform::reg_db::ensure_domain() {
            Ok(domain) => domain,
            Err(_) => return -13,
        };
        if transport::validate_monitor_channel(self.radio, &domain, channel).is_err() {
            return -22;
        }
        *self.monitor_channel.lock() = Some(channel);
        0
    }

    /// End AF_PACKET publication under the issued token, if any. The firmware
    /// sniffer stop is the poll path's job (async); this only retires the
    /// kernel-side token, so a stale setup can never publish again.
    fn close_monitor(&self) {
        let token = self.monitor_token.lock().take();
        if let Some(token) = token {
            // SAFETY: `token` is a handle this module's begin call returned.
            let _ = unsafe { ffi::narf_netif_monitor_end(platform::device(), token) };
        }
    }

    /// The built-in `poll_monitor`, module subset: on admin-UP in monitor
    /// mode, start the native sniffer after the current receive-policy and
    /// silicon validation, begin AF_PACKET publication under a kernel-minted
    /// token, and step the bounded capture; on DOWN, a stale token, or radio
    /// failure, close the token and stop the sniffer. Frames publish only
    /// through the token — never into the station RX epoch or Ethernet/IP.
    async fn poll_monitor(&self) {
        if radio_needs_recovery() {
            self.close_monitor();
            let _ = self.finish_teardown(false).await;
            self.monitor_started.store(false, Ordering::Release);
        }
        let state = self.link_state();
        let running = self.monitor_started.load(Ordering::Acquire);
        let token = *self.monitor_token.lock();
        if running && (state & wifi::LINK_UP == 0 || token.is_none()) {
            self.close_monitor();
            let _ = transport::stop_boot_monitor().await;
            self.monitor_started.store(false, Ordering::Release);
            return;
        }
        if state & wifi::LINK_UP == 0 {
            return;
        }
        if !running {
            let Some(channel) = *self.monitor_channel.lock() else {
                log(format_args!(
                    "monitor up without a channel; configure one while down"
                ));
                return;
            };
            match transport::start_boot_monitor(channel).await {
                Ok(()) => {}
                Err(Error::Busy) => return,
                Err(error) => {
                    log(format_args!("monitor start failed: {error:?}"));
                    return;
                }
            }
            let mut handle = 0u64;
            // SAFETY: `handle` is a live local.
            let rc = unsafe {
                ffi::narf_netif_monitor_begin(platform::device(), self.ifindex, &mut handle)
            };
            if rc != 0 {
                log(format_args!("monitor publication refused ({rc})"));
                let _ = transport::stop_boot_monitor().await;
                return;
            }
            *self.monitor_token.lock() = Some(handle);
            self.monitor_started.store(true, Ordering::Release);
        }
        let report = match transport::step_boot_monitor() {
            Ok(report) => report,
            Err(Error::Busy) => return,
            Err(error) => {
                log(format_args!("monitor step failed: {error:?}"));
                self.close_monitor();
                if !radio_needs_recovery() {
                    let _ = transport::stop_boot_monitor().await;
                    self.monitor_started.store(false, Ordering::Release);
                }
                return;
            }
        };
        // The guard must not survive an await: the module executor requires
        // `Send` futures, and the spinlock guard is `!Send`.
        let token = *self.monitor_token.lock();
        if let Some(token) = token {
            for frame in report.frames {
                // SAFETY: `frame` names `len` readable bytes for the call.
                let rc = unsafe {
                    ffi::narf_netif_monitor_frame(
                        platform::device(),
                        token,
                        frame.as_ptr(),
                        frame.len(),
                    )
                };
                if rc != 0 {
                    // A stale token (rebind, namespace move): stop publishing
                    // under it and retire the sniffer; the next pass restarts
                    // cleanly if the interface is still up in monitor mode.
                    log(format_args!("monitor publication refused ({rc})"));
                    self.close_monitor();
                    let _ = transport::stop_boot_monitor().await;
                    self.monitor_started.store(false, Ordering::Release);
                    break;
                }
            }
        }
    }

    /// Deliver one received Ethernet frame to the stack (`narf_netif_rx`).
    fn deliver(&self, mut frame: Vec<u8>) {
        // SAFETY: `frame` names `len` bytes the call may rewrite in place.
        let _ = unsafe {
            ffi::narf_netif_rx(
                platform::device(),
                self.ifindex,
                frame.as_mut_ptr(),
                frame.len(),
            )
        };
    }

    /// Mint the module AP authority for the installed grant. The caller
    /// holds the control lock, so the authority is reserved.
    fn ap_authority(&self) -> Result<Arc<crate::platform::ap_control::ApControlAuthority>, Error> {
        crate::platform::ap_control::mint_ap_authority(self.mac())
            .map(Arc::new)
            .map_err(|_| Error::Authority)
    }

    /// Map a transport failure to the negative errno the shell reports for
    /// the AP operation (the same mapping `scan_and_report` uses).
    fn ap_status(error: Error) -> i32 {
        match error {
            Error::Bounds => -22,
            Error::Busy => -16,
            Error::Authority => -13,
            Error::DeviceGone => -19,
            _ => -5,
        }
    }

    /// Report one AP operation's terminal result, echoing the payload's
    /// leading `seq u64`.
    fn report_ap_result(&self, seq: u64, op: u32, status: i32, ack: bool) {
        let Some(payload) = narf_wireless::module_wire::encode_ap_result(seq, op, status, ack)
        else {
            return;
        };
        let _ = self.report(wifi::OP_AP_RESULT, &payload);
    }

    /// Clear the module AP state: the AP owner is gone (transport failure
    /// or radio recovery). The grant stays installed — the mode hasn't
    /// changed, so a later START mints a fresh authority from it.
    fn clear_ap(&self) {
        self.ap_started.store(false, Ordering::Release);
        self.ap_epoch.store(0, Ordering::Release);
        self.ap_registrations.lock().clear();
        *self.ap_control_port.lock() = None;
    }

    /// Report one native AP receive event, filtered by the module's frame
    /// registrations (mgmt) and stored control port (control) — the same
    /// rule as the built-in `deliver_ap_event_with`: the event epoch must
    /// still be current, the frame is ≥ 24 bytes,
    /// `frame_type = le16(frame[0..2]) & 0x00fc`, and the prefix matches
    /// the frame past its 24-byte management header; control only for the
    /// started AP's control port. Unmatched events are dropped, never
    /// reported.
    fn report_ap_event(&self, event: transport::ApRxEvent) {
        use transport::ApEvent;
        if !self.ap_started.load(Ordering::Acquire) {
            return;
        }
        if !matches!(transport::boot_ap_receive_current(event.epoch), Ok(true)) {
            return;
        }
        match event.event {
            ApEvent::Management {
                frequency_mhz,
                signal_dbm,
                frame,
            } => {
                if frame.len() < 24 {
                    return;
                }
                let frame_type = u16::from_le_bytes([frame[0], frame[1]]) & 0x00fc;
                let admitted = self
                    .ap_registrations
                    .lock()
                    .iter()
                    .any(|(registered, prefix)| {
                        *registered == frame_type && frame[24..].starts_with(prefix)
                    });
                if !admitted {
                    return;
                }
                let Some(payload) = narf_wireless::module_wire::encode_ap_event(
                    &narf_wireless::module_wire::ApEvent::Management {
                        frequency_mhz,
                        signal_dbm,
                        frame,
                    },
                ) else {
                    return;
                };
                let _ = self.report(wifi::OP_AP_EVENT, &payload);
            }
            ApEvent::Control {
                peer,
                ethertype,
                pdu,
                unencrypted,
            } => {
                let Some(port) = *self.ap_control_port.lock() else {
                    return;
                };
                if !port.enabled || port.ethertype != ethertype {
                    return;
                }
                let Some(payload) = narf_wireless::module_wire::encode_ap_event(
                    &narf_wireless::module_wire::ApEvent::Control {
                        peer,
                        ethertype,
                        unencrypted,
                        pdu,
                    },
                ) else {
                    return;
                };
                let _ = self.report(wifi::OP_AP_EVENT, &payload);
            }
            ApEvent::PacketLoss { peer, packets } => {
                let Some(payload) = narf_wireless::module_wire::encode_ap_event(
                    &narf_wireless::module_wire::ApEvent::PacketLoss { peer, packets },
                ) else {
                    return;
                };
                let _ = self.report(wifi::OP_AP_EVENT, &payload);
            }
        }
    }

    /// AP START: run the native start and commit in one owner hold and, on
    /// success, install the started state, the receive epoch and the
    /// control port. A second START while running is `-16`.
    async fn ap_start(
        &self,
        seq: u64,
        config: narf_wireless::ApConfig,
        settings: narf_wireless::ApStartSettings,
    ) {
        let _control = self.control.lock().await;
        if self.sleeping()
            || self.iftype.load(Ordering::Acquire) != 3
            || self.ap_started.load(Ordering::Acquire)
        {
            self.report_ap_result(seq, wifi::EVENT_AP_START, -16, false);
            return;
        }
        let authority = match self.ap_authority() {
            Ok(authority) => authority,
            Err(error) => {
                self.report_ap_result(seq, wifi::EVENT_AP_START, Self::ap_status(error), false);
                return;
            }
        };
        let control_port = settings.control_port;
        match transport::start_boot_ap(authority, config, settings).await {
            Ok(epoch) => {
                self.ap_epoch.store(epoch, Ordering::Release);
                self.ap_started.store(true, Ordering::Release);
                *self.ap_control_port.lock() = Some(control_port);
                self.report_ap_result(seq, wifi::EVENT_AP_START, 0, false);
            }
            Err(error) => {
                self.report_ap_result(seq, wifi::EVENT_AP_START, Self::ap_status(error), false);
            }
        }
    }

    /// AP STOP: idempotent — a STOP while not started completes at once,
    /// as a disconnect while not associated does.
    async fn ap_stop(&self, seq: u64) {
        let _control = self.control.lock().await;
        if !self.ap_started.load(Ordering::Acquire) {
            self.report_ap_result(seq, wifi::EVENT_AP_STOP, 0, false);
            return;
        }
        let authority = match self.ap_authority() {
            Ok(authority) => authority,
            Err(error) => {
                self.report_ap_result(seq, wifi::EVENT_AP_STOP, Self::ap_status(error), false);
                return;
            }
        };
        match transport::stop_boot_ap(authority).await {
            Ok(()) => {
                self.clear_ap();
                self.report_ap_result(seq, wifi::EVENT_AP_STOP, 0, false);
            }
            Err(error) => {
                self.report_ap_result(seq, wifi::EVENT_AP_STOP, Self::ap_status(error), false);
            }
        }
    }

    /// AP SET_BEACON: replace the supplied pieces of the running template.
    async fn ap_beacon(
        &self,
        seq: u64,
        head: Option<Vec<u8>>,
        tail: Option<Vec<u8>>,
        probe: Option<Vec<u8>>,
    ) {
        let _control = self.control.lock().await;
        if !self.ap_started.load(Ordering::Acquire) {
            self.report_ap_result(seq, wifi::EVENT_AP_SET_BEACON, -107, false);
            return;
        }
        let authority = match self.ap_authority() {
            Ok(authority) => authority,
            Err(error) => {
                self.report_ap_result(
                    seq,
                    wifi::EVENT_AP_SET_BEACON,
                    Self::ap_status(error),
                    false,
                );
                return;
            }
        };
        match transport::boot_ap_beacon(authority, head, tail, probe).await {
            Ok(()) => self.report_ap_result(seq, wifi::EVENT_AP_SET_BEACON, 0, false),
            Err(error) => self.report_ap_result(
                seq,
                wifi::EVENT_AP_SET_BEACON,
                Self::ap_status(error),
                false,
            ),
        }
    }

    /// AP NEW_STATION.
    async fn ap_add_station(&self, seq: u64, station: narf_wireless::StationConfig) {
        let _control = self.control.lock().await;
        if !self.ap_started.load(Ordering::Acquire) {
            self.report_ap_result(seq, wifi::EVENT_AP_ADD_STA, -107, false);
            return;
        }
        let authority = match self.ap_authority() {
            Ok(authority) => authority,
            Err(error) => {
                self.report_ap_result(seq, wifi::EVENT_AP_ADD_STA, Self::ap_status(error), false);
                return;
            }
        };
        match transport::boot_ap_add_station(authority, station).await {
            Ok(()) => self.report_ap_result(seq, wifi::EVENT_AP_ADD_STA, 0, false),
            Err(error) => {
                self.report_ap_result(seq, wifi::EVENT_AP_ADD_STA, Self::ap_status(error), false)
            }
        }
    }

    /// AP SET_STATION.
    async fn ap_set_station(&self, seq: u64, station: narf_wireless::StationConfig) {
        let _control = self.control.lock().await;
        if !self.ap_started.load(Ordering::Acquire) {
            self.report_ap_result(seq, wifi::EVENT_AP_SET_STA, -107, false);
            return;
        }
        let authority = match self.ap_authority() {
            Ok(authority) => authority,
            Err(error) => {
                self.report_ap_result(seq, wifi::EVENT_AP_SET_STA, Self::ap_status(error), false);
                return;
            }
        };
        match transport::boot_ap_set_station(authority, station).await {
            Ok(()) => self.report_ap_result(seq, wifi::EVENT_AP_SET_STA, 0, false),
            Err(error) => {
                self.report_ap_result(seq, wifi::EVENT_AP_SET_STA, Self::ap_status(error), false)
            }
        }
    }

    /// AP DEL_STATION (`None` deletes every station).
    async fn ap_del_station(&self, seq: u64, peer: Option<[u8; 6]>) {
        let _control = self.control.lock().await;
        if !self.ap_started.load(Ordering::Acquire) {
            self.report_ap_result(seq, wifi::EVENT_AP_DEL_STA, -107, false);
            return;
        }
        let authority = match self.ap_authority() {
            Ok(authority) => authority,
            Err(error) => {
                self.report_ap_result(seq, wifi::EVENT_AP_DEL_STA, Self::ap_status(error), false);
                return;
            }
        };
        match transport::boot_ap_del_station(authority, peer).await {
            Ok(()) => self.report_ap_result(seq, wifi::EVENT_AP_DEL_STA, 0, false),
            Err(error) => {
                self.report_ap_result(seq, wifi::EVENT_AP_DEL_STA, Self::ap_status(error), false)
            }
        }
    }

    /// AP NEW_KEY (CCMP only, via the owned staging).
    async fn ap_add_key(&self, seq: u64, key: narf_wireless::OwnedKey) {
        let _control = self.control.lock().await;
        if !self.ap_started.load(Ordering::Acquire) {
            self.report_ap_result(seq, wifi::EVENT_AP_ADD_KEY, -107, false);
            return;
        }
        let authority = match self.ap_authority() {
            Ok(authority) => authority,
            Err(error) => {
                self.report_ap_result(seq, wifi::EVENT_AP_ADD_KEY, Self::ap_status(error), false);
                return;
            }
        };
        match transport::boot_ap_add_key(authority, key).await {
            Ok(()) => self.report_ap_result(seq, wifi::EVENT_AP_ADD_KEY, 0, false),
            Err(error) => {
                self.report_ap_result(seq, wifi::EVENT_AP_ADD_KEY, Self::ap_status(error), false)
            }
        }
    }

    /// AP DEL_KEY.
    async fn ap_del_key(&self, seq: u64, index: u8, pairwise: bool, peer: Option<[u8; 6]>) {
        let _control = self.control.lock().await;
        if !self.ap_started.load(Ordering::Acquire) {
            self.report_ap_result(seq, wifi::EVENT_AP_DEL_KEY, -107, false);
            return;
        }
        let authority = match self.ap_authority() {
            Ok(authority) => authority,
            Err(error) => {
                self.report_ap_result(seq, wifi::EVENT_AP_DEL_KEY, Self::ap_status(error), false);
                return;
            }
        };
        match transport::boot_ap_del_key(authority, index, pairwise, peer).await {
            Ok(()) => self.report_ap_result(seq, wifi::EVENT_AP_DEL_KEY, 0, false),
            Err(error) => {
                self.report_ap_result(seq, wifi::EVENT_AP_DEL_KEY, Self::ap_status(error), false)
            }
        }
    }

    /// AP SET_KEY default: only the index crosses the wire, as the
    /// built-in `Request::DefaultKey` carries no flags either.
    async fn ap_default_key(&self, seq: u64, index: u8) {
        let _control = self.control.lock().await;
        if !self.ap_started.load(Ordering::Acquire) {
            self.report_ap_result(seq, wifi::EVENT_AP_DEFAULT_KEY, -107, false);
            return;
        }
        let authority = match self.ap_authority() {
            Ok(authority) => authority,
            Err(error) => {
                self.report_ap_result(
                    seq,
                    wifi::EVENT_AP_DEFAULT_KEY,
                    Self::ap_status(error),
                    false,
                );
                return;
            }
        };
        match transport::boot_ap_default_key(authority, index).await {
            Ok(()) => self.report_ap_result(seq, wifi::EVENT_AP_DEFAULT_KEY, 0, false),
            Err(error) => self.report_ap_result(
                seq,
                wifi::EVENT_AP_DEFAULT_KEY,
                Self::ap_status(error),
                false,
            ),
        }
    }

    /// AP management TX: the native peer ACK is the completion's ack bit.
    async fn ap_mgmt_tx(&self, seq: u64, request: narf_wireless::MgmtTxRequest) {
        let _control = self.control.lock().await;
        if !self.ap_started.load(Ordering::Acquire) {
            self.report_ap_result(seq, wifi::EVENT_AP_MGMT_TX, -107, false);
            return;
        }
        let authority = match self.ap_authority() {
            Ok(authority) => authority,
            Err(error) => {
                self.report_ap_result(seq, wifi::EVENT_AP_MGMT_TX, Self::ap_status(error), false);
                return;
            }
        };
        match transport::boot_ap_mgmt_tx(authority, request).await {
            Ok(ack) => self.report_ap_result(seq, wifi::EVENT_AP_MGMT_TX, 0, ack),
            Err(error) => {
                self.report_ap_result(seq, wifi::EVENT_AP_MGMT_TX, Self::ap_status(error), false)
            }
        }
    }

    /// AP REGISTER_FRAME: retain the registration for `OP_AP_EVENT`
    /// filtering on success.
    async fn ap_register_frame(&self, seq: u64, frame_type: u16, prefix: Vec<u8>) {
        let _control = self.control.lock().await;
        if !self.ap_started.load(Ordering::Acquire) {
            self.report_ap_result(seq, wifi::EVENT_AP_REGISTER_FRAME, -107, false);
            return;
        }
        let authority = match self.ap_authority() {
            Ok(authority) => authority,
            Err(error) => {
                self.report_ap_result(
                    seq,
                    wifi::EVENT_AP_REGISTER_FRAME,
                    Self::ap_status(error),
                    false,
                );
                return;
            }
        };
        // The registration is host-side only (the native owner reports
        // every AP receive event and the module filters); the authority
        // only proves this AP visit is still current.
        if authority.current().is_err() {
            self.report_ap_result(seq, wifi::EVENT_AP_REGISTER_FRAME, -13, false);
            return;
        }
        let mut registrations = self.ap_registrations.lock();
        if !registrations.iter().any(|(registered, registered_prefix)| {
            *registered == frame_type && *registered_prefix == prefix
        }) {
            registrations.push((frame_type, prefix));
        }
        self.report_ap_result(seq, wifi::EVENT_AP_REGISTER_FRAME, 0, false);
    }

    /// AP control-port TX: the native peer ACK is the completion's ack bit.
    async fn ap_control_tx(&self, seq: u64, request: narf_wireless::ControlPortTxRequest) {
        let _control = self.control.lock().await;
        if !self.ap_started.load(Ordering::Acquire) {
            self.report_ap_result(seq, wifi::EVENT_AP_CONTROL_TX, -107, false);
            return;
        }
        let authority = match self.ap_authority() {
            Ok(authority) => authority,
            Err(error) => {
                self.report_ap_result(
                    seq,
                    wifi::EVENT_AP_CONTROL_TX,
                    Self::ap_status(error),
                    false,
                );
                return;
            }
        };
        match transport::boot_ap_control_tx(authority, request).await {
            Ok(ack) => self.report_ap_result(seq, wifi::EVENT_AP_CONTROL_TX, 0, ack),
            Err(error) => self.report_ap_result(
                seq,
                wifi::EVENT_AP_CONTROL_TX,
                Self::ap_status(error),
                false,
            ),
        }
    }

    /// The AP data step, module subset: teardown/recovery handling like
    /// `poll_monitor`, then the AP data step when started — Ethernet
    /// frames to the stack under per-frame epoch re-checks mirroring
    /// `station_step`, and `ApRxEvent`s filtered by the module's frame
    /// registrations (mgmt) and stored control port (control), reported
    /// as `OP_AP_EVENT`.
    async fn poll_ap(&self) {
        if self.teardown_needed.load(Ordering::Acquire) || radio_needs_recovery() {
            if let Some(_control) = self.control.try_lock() {
                let _ = self.finish_teardown(false).await;
            }
            // The recovery reset the radio; the AP owner is gone with it.
            if radio_needs_recovery() {
                self.clear_ap();
            }
        }
        if !self.ap_started.load(Ordering::Acquire) {
            return;
        }
        let result = {
            let mut pending = self.pending_tx.lock();
            if pending.is_none() {
                *pending = self.tx.lock().pop_front();
            }
            let result = transport::step_boot_ap_network(pending.as_deref());
            if result
                .as_ref()
                .is_ok_and(|(step, _)| step.transmitted || step.dropped)
            {
                *pending = None;
            }
            result
        };
        let (step, events) = match result {
            Ok((step, events)) => (step, events),
            Err(Error::Busy) => return,
            Err(error) => {
                if error != Error::DeviceGone {
                    log(format_args!("AP packet service failed: {error:?}"));
                }
                self.clear_ap();
                return;
            }
        };
        let moved = u32::from(step.transmitted || step.dropped) + step.received.len() as u32;
        if moved != 0 {
            self.serviced.store(true, Ordering::Release);
        }
        let epoch = step.receive_epoch;
        for frame in step.received {
            // A key or association fence since the step retires the batch
            // (the built-in `deliver_received_batch` epoch rule).
            match transport::boot_ap_receive_current(epoch) {
                Ok(true) => {}
                Ok(false) => break,
                Err(_) => {
                    self.clear_ap();
                    return;
                }
            }
            self.deliver(frame);
        }
        for event in events {
            self.report_ap_event(event);
        }
    }

    /// The built-in `station_step`: one queued TX frame and a batch of
    /// received frames. `None` when the owner was busy with control work.
    fn station_step(&self) -> Result<Option<u32>, WirelessError> {
        if !self.link_up() {
            return Ok(Some(0));
        }
        let result = {
            let mut pending = self.pending_tx.lock();
            if pending.is_none() {
                *pending = self.tx.lock().pop_front();
            }
            let result = transport::step_boot_network(pending.as_deref());
            if result.as_ref().is_ok_and(|step| step.transmitted) {
                *pending = None;
            }
            result
        };
        let step = match result {
            Ok(step) => step,
            Err(Error::Busy) => return Ok(None),
            Err(error) => {
                if error != Error::DeviceGone {
                    log(format_args!("packet service failed: {error:?}"));
                }
                self.lose_link();
                return Err(WirelessError::HardwareError);
            }
        };
        let moved = u32::from(step.transmitted) + step.received.len() as u32;
        let epoch = step.receive_epoch;
        for frame in step.received {
            // A key or association fence since the step retires the batch
            // (the built-in `deliver_received_batch` epoch rule).
            match transport::boot_receive_current(epoch) {
                Ok(true) => {}
                Ok(false) => break,
                Err(_) => {
                    self.lose_link();
                    return Err(WirelessError::HardwareError);
                }
            }
            let mut slot = Some(frame);
            match transport::boot_receive_publish(epoch, || {
                if let Some(frame) = slot.take() {
                    self.deliver(frame);
                }
            }) {
                Ok(_) => {}
                Err(_) => {
                    self.lose_link();
                    return Err(WirelessError::HardwareError);
                }
            }
        }
        Ok(Some(moved))
    }

    /// The built-in `poll_data`, station subset: teardown/recovery, the
    /// packet step and the key/control service of an associated link.
    /// Monitor mode returns into `poll_monitor` first, before any station
    /// work: no station BSS, key service, or TX queue runs under a monitor
    /// capture. AP mode returns into `poll_ap` first, before any station
    /// work: no station BSS, key service, or TX queue runs under the AP.
    /// P2P client (8) runs the station path: mac80211 runs it as
    /// a STATION vif, so no branch is needed here.
    async fn poll_data(&self) {
        if self.iftype.load(Ordering::Acquire) == 6 {
            self.poll_monitor().await;
            return;
        }
        if self.iftype.load(Ordering::Acquire) == 3 {
            self.poll_ap().await;
            return;
        }
        if self.teardown_needed.load(Ordering::Acquire) || radio_needs_recovery() {
            if let Some(_control) = self.control.try_lock() {
                let _ = self.finish_teardown(false).await;
            }
        }
        if !self.link_up() {
            return;
        }
        if let Ok(Some(moved)) = self.station_step() {
            if moved != 0 {
                self.serviced.store(true, Ordering::Release);
            }
        }
        if self.link_up() {
            let Some(_control) = self.control.try_lock() else {
                return;
            };
            match transport::service_boot_keys().await {
                Ok(()) | Err(Error::Busy) => {}
                Err(error) => {
                    if error != Error::DeviceGone {
                        log(format_args!("key/control service failed: {error:?}"));
                    }
                    self.lose_link();
                }
            }
        }
    }

    /// The built-in `service_pass`: mask and acknowledge the sources, poll,
    /// unmask; repoll at once after moving frames, else sleep until the line
    /// is raised or the station's next timed work (polled: 1 ms).
    async fn service_pass(&self) {
        let seen = LINE.raised();
        if self.sleeping() {
            // The radio is handed to firmware low power: no interrupt
            // masking, packet, monitor, AP or recovery work until
            // resume. Sleep the polled period and re-check.
            RaiseOrSleep {
                wait: LINE.wait(seen),
                sleep: platform::time::sleep_ns(POLL_NS),
            }
            .await;
            return;
        }
        let owned = transport::boot_interrupts_begin().is_ok();
        self.poll_data().await;
        let owned = owned && transport::boot_interrupts_end().is_ok();
        if self.serviced.swap(false, Ordering::AcqRel) {
            platform::yield_now().await;
            return;
        }
        let period = if owned && LINE.bound() {
            match transport::boot_service_deadline() {
                Ok(Some(at)) => at
                    .saturating_sub(platform::time::monotonic_ns())
                    .clamp(POLL_NS, WATCHDOG_NS),
                Ok(None) => WATCHDOG_NS,
                Err(_) => POLL_NS,
            }
        } else {
            POLL_NS
        };
        RaiseOrSleep {
            wait: LINE.wait(seen),
            sleep: platform::time::sleep_ns(period),
        }
        .await;
    }

    async fn run(self: Arc<Self>) {
        while !self.dead() {
            self.service_pass().await;
        }
    }
}

/// The line's next raise or a timeout, whichever comes first (the built-in
/// `narf_time::timeout(deadline, LINE.wait(seen))`).
struct RaiseOrSleep<'a> {
    wait: crate::mt7921::irq::Wait<'a>,
    sleep: platform::time::SleepUntil,
}

impl Future for RaiseOrSleep<'_> {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if Pin::new(&mut self.wait).poll(cx).is_ready() {
            return Poll::Ready(());
        }
        Pin::new(&mut self.sleep).poll(cx)
    }
}

/// The device PM callback's suspend/resume state (`mt7921/pci_kabi.rs`
/// registers the callback with `narf_register_device_pm`).
static PM: crate::module_pm::PolledPm = crate::module_pm::PolledPm::new();

/// `narf_register_device_pm` events for the bound radio. Suspend and
/// resume run on the executor and are polled
/// ([`crate::module_pm::PolledPm`], the ath11k contract); each poll
/// drives the executor so the work runs to completion between the
/// kernel's calls. Before the netdev is published the retained
/// transport is suspended/resumed directly, as the built-in
/// `system_prepare_suspend_for`/`system_resume` do with no active
/// interface. SHUTDOWN does nothing: the built-in driver registers no
/// shutdown hook. Unknown events fail closed with `-EINVAL`.
pub fn device_pm(event: u32, _target: u32) -> i32 {
    use crate::module_pm::{action, Action, IN_PROGRESS};
    match action(event) {
        Action::Suspend | Action::Resume => {
            let rc = PM.poll(event, || {
                let spawned = platform::EXEC.spawn(async move {
                    let rc = match netdev() {
                        Some(dev) if event == crate::module_pm::event::SUSPEND => {
                            dev.system_suspend().await
                        }
                        Some(dev) => dev.system_resume().await,
                        None if event == crate::module_pm::event::SUSPEND => {
                            transport::suspend_boot_radio()
                                .await
                                .map_or_else(pm_errno, |()| 0)
                        }
                        None => {
                            use transport::{boot_status, BootStatus, State};
                            match boot_status() {
                                BootStatus::Retained(
                                    State::Suspended(info) | State::WowSuspended { info, .. },
                                ) => transport::resume_boot_radio(info.capabilities.mac)
                                    .await
                                    .map_or_else(pm_errno, |()| 0),
                                _ => 0,
                            }
                        }
                    };
                    PM.finish(event, rc);
                });
                if spawned.is_err() {
                    PM.finish(event, -16);
                }
            });
            if rc == IN_PROGRESS {
                let _ = platform::EXEC.run();
            }
            rc
        }
        Action::Shutdown => 0,
        Action::Reject => crate::module_pm::reject_errno(),
    }
}

/// Netif TX: the stack hands one Ethernet frame (borrowed for this call).
extern "C" fn tx_callback(_dev: u64, frame: *const u8, len: usize) -> i32 {
    let Some(dev) = netdev() else {
        return -19;
    };
    if frame.is_null() || !(14..=1514).contains(&len) {
        return ENOBUFS;
    }
    // SAFETY: the bridge lends `len` readable bytes for the call.
    let bytes = unsafe { core::slice::from_raw_parts(frame, len) };
    // A running AP admits frames without the station `link_up()` gate;
    // ordinary AP Ethernet allows bridged source addresses, so the
    // station `transmit_admitted` source-MAC check is skipped in AP mode
    // — the native peer/port/CCMP admission enforces the AP policy.
    if dev.sleeping() {
        return ENOBUFS;
    }
    let ap = dev.iftype.load(Ordering::Acquire) == 3 && dev.ap_started.load(Ordering::Acquire);
    if !ap && (!dev.link_up() || !transmit_admitted(bytes, dev.mac())) {
        return ENOBUFS;
    }
    {
        let mut queue = dev.tx.lock();
        if queue.len() >= TX_QUEUE_MAX {
            return ENOBUFS;
        }
        queue.push_back(bytes.to_vec());
    }
    // `ieee80211_tx` -> `mt76_worker_schedule`: service the frame now.
    LINE.raise();
    0
}

/// Family-host events: queue the work on the executor and accept it; the
/// outcome is reported when it completes.
extern "C" fn event_callback(_dev: u64, event: u32, payload: *const u8, len: usize) -> i32 {
    let Some(dev) = netdev() else {
        return -19;
    };
    let bytes = if len == 0 || payload.is_null() {
        Vec::new()
    } else {
        // SAFETY: the gate lends `len` readable bytes for the call.
        unsafe { core::slice::from_raw_parts(payload, len) }.to_vec()
    };
    match event {
        wifi::EVENT_SCAN_REQUEST => {
            let Some(req) = decode_scan_request(&bytes) else {
                return -22;
            };
            platform::spawn(async move { scan_and_report(&dev, req).await });
            0
        }
        wifi::EVENT_CONNECT => {
            let Some(req) = decode_connect(&bytes) else {
                return -22;
            };
            platform::spawn(async move {
                let (bssid, frequency) = (req.bssid, req.frequency_mhz);
                let result = match dev.resolve_bss(req) {
                    Some(req) => dev.associate(req).await,
                    None => Err(WirelessError::InvalidArgs),
                };
                if let Err(error) = result {
                    log(format_args!("connect failed: {error:?}"));
                    let _ = dev.report(
                        wifi::OP_CONNECT_RESULT,
                        &encode_connect_result(wifi::STATUS_UNSPECIFIED_FAILURE, bssid, frequency),
                    );
                }
            });
            0
        }
        wifi::EVENT_DISCONNECT => {
            platform::spawn(async move {
                let _ = dev.disassociate().await;
                // A disconnect while not associated still completes the
                // host's wait.
                let _ = dev.report(
                    wifi::OP_DISCONNECTED,
                    &encode_disconnected(wifi::REASON_DEAUTH_LEAVING, true),
                );
            });
            0
        }
        // A firmware scan runs to its end; the host discards an aborted
        // scan's results.
        wifi::EVENT_SCAN_ABORT => 0,
        wifi::EVENT_SET_IFTYPE => {
            if bytes.len() != 4 {
                return -22;
            }
            dev.change_iftype(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        }
        wifi::EVENT_SET_MONITOR_CHANNEL => {
            if bytes.len() != 16 {
                return -22;
            }
            let word = |at: usize| {
                u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
            };
            dev.configure_monitor(narf_wireless::monitor::Channel {
                frequency_mhz: word(0),
                width: word(4),
                center1_mhz: word(8),
                center2_mhz: word(12),
            })
        }
        wifi::EVENT_AP_START => {
            let Some((seq, config, settings)) = narf_wireless::module_wire::decode_ap_start(&bytes)
            else {
                return -22;
            };
            platform::spawn(async move {
                dev.ap_start(seq, config, settings).await;
            });
            0
        }
        wifi::EVENT_AP_STOP => {
            if bytes.len() != 8 {
                return -22;
            }
            let seq = u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]);
            platform::spawn(async move {
                dev.ap_stop(seq).await;
            });
            0
        }
        wifi::EVENT_AP_SET_BEACON => {
            let Some((seq, head, tail, probe)) =
                narf_wireless::module_wire::decode_ap_beacon(&bytes)
            else {
                return -22;
            };
            platform::spawn(async move {
                dev.ap_beacon(seq, head, tail, probe).await;
            });
            0
        }
        wifi::EVENT_AP_ADD_STA => {
            let Some((seq, station)) = narf_wireless::module_wire::decode_ap_station(&bytes) else {
                return -22;
            };
            platform::spawn(async move {
                dev.ap_add_station(seq, station).await;
            });
            0
        }
        wifi::EVENT_AP_SET_STA => {
            let Some((seq, station)) = narf_wireless::module_wire::decode_ap_station(&bytes) else {
                return -22;
            };
            platform::spawn(async move {
                dev.ap_set_station(seq, station).await;
            });
            0
        }
        wifi::EVENT_AP_DEL_STA => {
            let Some((seq, peer, _reason)) =
                narf_wireless::module_wire::decode_ap_del_station(&bytes)
            else {
                return -22;
            };
            platform::spawn(async move {
                dev.ap_del_station(seq, peer).await;
            });
            0
        }
        wifi::EVENT_AP_ADD_KEY => {
            let Some((seq, params)) = narf_wireless::module_wire::decode_ap_key(&bytes) else {
                return -22;
            };
            platform::spawn(async move {
                dev.ap_add_key(seq, narf_wireless::OwnedKey::new(params))
                    .await;
            });
            0
        }
        wifi::EVENT_AP_DEL_KEY => {
            let Some((seq, index, pairwise, peer)) =
                narf_wireless::module_wire::decode_ap_del_key(&bytes)
            else {
                return -22;
            };
            platform::spawn(async move {
                dev.ap_del_key(seq, index, pairwise, peer).await;
            });
            0
        }
        wifi::EVENT_AP_DEFAULT_KEY => {
            let Some((seq, index, _unicast, _multicast, _management, _beacon)) =
                narf_wireless::module_wire::decode_ap_default_key(&bytes)
            else {
                return -22;
            };
            platform::spawn(async move {
                dev.ap_default_key(seq, index).await;
            });
            0
        }
        wifi::EVENT_AP_MGMT_TX => {
            let Some((seq, _cookie, request)) =
                narf_wireless::module_wire::decode_ap_mgmt_tx(&bytes)
            else {
                return -22;
            };
            platform::spawn(async move {
                dev.ap_mgmt_tx(seq, request).await;
            });
            0
        }
        wifi::EVENT_AP_REGISTER_FRAME => {
            let Some((seq, frame_type, prefix)) =
                narf_wireless::module_wire::decode_ap_register_frame(&bytes)
            else {
                return -22;
            };
            platform::spawn(async move {
                dev.ap_register_frame(seq, frame_type, prefix).await;
            });
            0
        }
        wifi::EVENT_AP_CONTROL_TX => {
            let Some((seq, request)) = narf_wireless::module_wire::decode_ap_control_tx(&bytes)
            else {
                return -22;
            };
            platform::spawn(async move {
                dev.ap_control_tx(seq, request).await;
            });
            0
        }
        _ => -95,
    }
}

async fn scan_and_report(dev: &ModuleNetdev, req: ScanRequest) {
    let status = match dev.scan(req).await {
        Ok(results) => {
            for bss in &results {
                let _ = dev.report(wifi::OP_SCAN_RESULT, &encode_scan_result(bss));
            }
            0i32
        }
        Err(WirelessError::Busy) => -16,
        Err(WirelessError::InvalidArgs) => -22,
        Err(WirelessError::NotSupported) => -95,
        Err(WirelessError::Denied) => -13,
        Err(_) => -5,
    };
    let _ = dev.report(wifi::OP_SCAN_DONE, &status.to_le_bytes());
}

// ── Wire records (`WIFI` v2, little-endian) ───────────────────────────

fn encode_connect_result(status: u16, bssid: [u8; 6], frequency_mhz: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    out.extend_from_slice(&status.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&bssid);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&frequency_mhz.to_le_bytes());
    out
}

fn encode_disconnected(reason: u16, local: bool) -> [u8; 4] {
    let r = reason.to_le_bytes();
    [r[0], r[1], u8::from(local), 0]
}

fn security_wire(s: BssSecurity) -> u8 {
    match s {
        BssSecurity::Open => 0,
        BssSecurity::Wep => 1,
        BssSecurity::Wpa => 2,
        BssSecurity::Wpa2 => 3,
        BssSecurity::Wpa3 => 4,
    }
}

fn encode_scan_result(bss: &ScanBss) -> Vec<u8> {
    let info = bss_info(bss);
    let ssid = &info.ssid[..info.ssid.len().min(32)];
    let ies = &bss.information_elements[..bss.information_elements.len().min(2048)];
    let mut out = Vec::with_capacity(20 + ssid.len() + ies.len());
    out.extend_from_slice(&info.bssid);
    out.push(bss.channel);
    out.push(security_wire(info.security));
    out.extend_from_slice(&info.frequency_mhz.to_le_bytes());
    out.push(info.rssi.clamp(-128, 127) as i8 as u8);
    out.push(0);
    out.push(ssid.len() as u8);
    out.push(0);
    out.extend_from_slice(&(ies.len() as u16).to_le_bytes());
    out.extend_from_slice(ssid);
    out.extend_from_slice(ies);
    out
}

fn decode_scan_request(b: &[u8]) -> Option<ScanRequest> {
    if b.len() < 8 {
        return None;
    }
    let active = b[0] & 1 != 0;
    let (n_freq, n_ssid) = (usize::from(b[1]), usize::from(b[2]));
    let ie_len = usize::from(u16::from_le_bytes([b[4], b[5]]));
    let mut at = 8;
    let mut frequencies_mhz = Vec::with_capacity(n_freq);
    for _ in 0..n_freq {
        let f = b.get(at..at + 4)?;
        frequencies_mhz.push(u32::from_le_bytes([f[0], f[1], f[2], f[3]]));
        at += 4;
    }
    let mut ssids = Vec::with_capacity(n_ssid);
    for _ in 0..n_ssid {
        let len = usize::from(*b.get(at)?);
        ssids.push(b.get(at + 1..at + 1 + len)?.to_vec());
        at += 1 + len;
    }
    let extra_ies = b.get(at..at + ie_len)?.to_vec();
    Some(ScanRequest {
        ssids,
        frequencies_mhz,
        channels: Vec::new(),
        active,
        random_mac: None,
        colocated_6ghz: false,
        duration_tu: None,
        duration_mandatory: false,
        extra_ies,
    })
}

fn decode_connect(b: &[u8]) -> Option<AssociateRequest> {
    if b.len() < 20 {
        return None;
    }
    let mut bssid = [0u8; 6];
    bssid.copy_from_slice(&b[..6]);
    let security = b[6];
    let frequency_mhz = u32::from_le_bytes([b[8], b[9], b[10], b[11]]);
    let ssid_len = usize::from(b[12]);
    let ie_len = usize::from(u16::from_le_bytes([b[14], b[15]]));
    let secret_len = usize::from(u16::from_le_bytes([b[16], b[17]]));
    let ssid = b.get(20..20 + ssid_len)?.to_vec();
    let ie = b.get(20 + ssid_len..20 + ssid_len + ie_len)?.to_vec();
    let secret = b.get(20 + ssid_len + ie_len..20 + ssid_len + ie_len + secret_len)?;
    let security = match security {
        wifi::SECURITY_OPEN => SecurityConfig::Open,
        wifi::SECURITY_PSK => SecurityConfig::Wpa2 {
            psk: secret.try_into().ok()?,
        },
        wifi::SECURITY_SAE => SecurityConfig::Wpa3 {
            password: secret.to_vec(),
        },
        _ => return None,
    };
    let channel = crate::mt7921::channel::from_frequency(frequency_mhz).map_or(0, u32::from);
    Some(AssociateRequest {
        bssid,
        ssid,
        frequency_mhz,
        channel,
        security,
        ie,
    })
}

/// `REGISTER_WIPHY` from the firmware-reported radio (the built-in
/// `get_wireless_info` / `cipher_suites` / `max_scan_*`, station subset).
/// The AP mode bit rides the modes word and the `ext::AP` capability rides
/// the extension word (`FLAG_EXTENDED`), so the host renders the AP
/// interface type and the one interface combination from them.
fn encode_register_wiphy(ifindex: u32, radio: RadioInfo) -> Vec<u8> {
    let bands = crate::iface_station::bands(radio);
    let mut hw = 0u8;
    if radio.capabilities.phy.ht {
        hw |= wifi::HW_HT;
    }
    if crate::mt7921::vht::qualified(radio) {
        hw |= wifi::HW_VHT;
    }
    let mut out = Vec::new();
    out.extend_from_slice(&ifindex.to_le_bytes());
    out.extend_from_slice(&radio.capabilities.mac);
    out.extend_from_slice(
        &(wifi::MODE_STATION | wifi::MODE_AP | wifi::MODE_MONITOR | wifi::MODE_P2P).to_le_bytes(),
    );
    out.push(hw);
    out.push(CIPHER_SUITES.len() as u8);
    out.push(bands.len() as u8);
    out.push(
        wifi::FLAG_PSK_OFFLOAD
            | wifi::FLAG_SAE_OFFLOAD
            | wifi::FLAG_REPORTS_DISCONNECT
            | narf_wireless::module_wire::FLAG_EXTENDED,
    );
    out.push(MAX_SCAN_SSIDS);
    out.push(0);
    out.extend_from_slice(&transport::MAX_SCAN_IE_LEN.to_le_bytes());
    for suite in CIPHER_SUITES {
        out.extend_from_slice(&suite.to_le_bytes());
    }
    for band in &bands {
        let channels: Vec<u8> = band
            .channels
            .iter()
            .filter_map(|&c| u8::try_from(c).ok())
            .take(64)
            .collect();
        out.extend_from_slice(&band.freq_mhz.to_le_bytes());
        out.push(channels.len() as u8);
        out.push(0);
        out.extend_from_slice(&channels);
    }
    out.extend_from_slice(&narf_wireless::module_wire::ext::AP.to_le_bytes());
    out
}

/// Publish the initialized radio's netdev and wiphy (the built-in
/// `register_scan_iface_profile`): session, netdev, wiphy, then the service
/// task. A repeat (provisioning after a verified recovery) of the same radio
/// keeps the published netdev.
pub fn register(info: RadioInfo) -> Result<(), WirelessError> {
    if let Some(existing) = netdev() {
        return if existing.mac() == info.capabilities.mac {
            Ok(())
        } else {
            Err(WirelessError::Busy)
        };
    }
    let mac = info.capabilities.mac;
    if mac == [0; 6] || mac[0] & 1 != 0 {
        return Err(WirelessError::InvalidArgs);
    }
    let dev_token = platform::device();
    let mut session = 0u64;
    // SAFETY: `event_callback` is a valid extern "C" fn in this image;
    // `session` is a live local.
    let rc = unsafe {
        ffi::narf_wireless_open_with_event(
            dev_token,
            wifi::FAMILY,
            wifi::VERSION,
            event_callback as usize,
            &mut session,
        )
    };
    if rc != 0 {
        log(format_args!(
            "wireless session refused ({rc}); no wlan interface"
        ));
        return Err(WirelessError::Denied);
    }
    let mut ifindex = 0u32;
    // SAFETY: `mac` names six readable bytes; `tx_callback` is a valid
    // extern "C" fn in this image; `ifindex` is a live local.
    let rc = unsafe {
        ffi::narf_netif_register_with_context(
            dev_token,
            mac.as_ptr(),
            tx_callback as usize,
            &mut ifindex,
        )
    };
    if rc != 0 {
        log(format_args!("netdev registration refused ({rc})"));
        return Err(WirelessError::Denied);
    }
    let dev = Arc::new(ModuleNetdev {
        radio: info,
        ifindex,
        session,
        control: Mutex::new(()),
        scan_cache: IrqSafeSpinLock::new(Vec::new()),
        scan_beaconed: IrqSafeSpinLock::new(Vec::new()),
        scan_seen: IrqSafeSpinLock::new(Vec::new()),
        bssid: IrqSafeSpinLock::new(None),
        frequency: AtomicU32::new(0),
        teardown_needed: AtomicBool::new(false),
        dead: AtomicBool::new(false),
        sleeping: AtomicBool::new(false),
        tx: IrqSafeSpinLock::new(VecDeque::new()),
        pending_tx: IrqSafeSpinLock::new(None),
        serviced: AtomicBool::new(false),
        recovery_attempts: AtomicU32::new(0),
        recovery_after_ns: AtomicU64::new(0),
        iftype: AtomicU32::new(2),
        ap_started: AtomicBool::new(false),
        ap_epoch: AtomicU64::new(0),
        ap_generation: AtomicU64::new(1),
        ap_registrations: IrqSafeSpinLock::new(Vec::new()),
        ap_control_port: IrqSafeSpinLock::new(None),
        monitor_channel: IrqSafeSpinLock::new(None),
        monitor_started: AtomicBool::new(false),
        monitor_token: IrqSafeSpinLock::new(None),
    });
    let rc = dev.report(
        wifi::OP_REGISTER_WIPHY,
        &encode_register_wiphy(ifindex, info),
    );
    if rc != 0 {
        log(format_args!("wiphy registration refused ({rc})"));
    }
    *NETDEV.lock() = Some(dev.clone());
    platform::spawn(dev.run());
    log(format_args!(
        "wlan (ifindex {ifindex}) mac {:02x?}, bands {:#x}",
        mac, info.capabilities.phy.bands
    ));
    Ok(())
}

/// Module exit: stop servicing and forget the netdev. Device teardown closes
/// the session (reporting the disconnect and the interface removal) and
/// unregisters the netdev.
pub fn withdraw() {
    let dev = NETDEV.lock().take();
    if let Some(dev) = dev {
        dev.dead.store(true, Ordering::Release);
        // Retire AF_PACKET publication first: the netdev goes away with the
        // device, and a live token must never outlive it. The firmware
        // sniffer itself is retired by the transport removal that follows
        // (`retire_for_removal`).
        dev.close_monitor();
        // Retire the AP grant with the netdev, so an authority minted for
        // this AP visit can never be reused after the module is gone.
        crate::platform::ap_control::retire_ap_grant();
        dev.clear_ap();
        dev.clear_link();
    }
    LINE.raise();
}
