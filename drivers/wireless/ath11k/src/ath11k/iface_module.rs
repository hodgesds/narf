// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath11k/. See LICENSES.md.
// Modified 2026-12-05: per-frame TX ownership follows Linux ath11k
// dp_tx.c::ath11k_dp_tx_completion_handler and mac80211/status.c skb free,
// Linux b90c984d615e8ce2af96f5b1411a962d83fed2ad. Reuses NARF's owned-frame
// ABI (modules/src/kabi_data.rs), https://github.com/hodgesds/narf,
// revision 8e16087caf54b97590fd0bb1ed7710d6ce8f2b80.
// Modified 2026-12-05: independent bounded RX delivery and lifecycle control
// exclusion follow Linux pcic.c::ath11k_pcic_ext_grp_napi_poll,
// net/mac80211/pm.c::__ieee80211_suspend and net/wireless/sysfs.c::wiphy_resume,
// Linux b90c984d615e8ce2af96f5b1411a962d83fed2ad. Builds on NARF
// iface_module.rs MAC/runtime separation, https://github.com/hodgesds/narf,
// revision 207e833c0650a522e6a6c32f4b0338830d362425.

//! The module build's netdev (`ath11k.ko`): the station data path and
//! control plane behind the KABI.
//!
//! Built in, [`super::iface`] is a full mac80211-shaped netdev (frame
//! rings, AP/P2P/monitor roles, WoW and system PM, virtual interfaces,
//! external-SME MLME and control port). A module reaches the network stack
//! only through the netif bridge and the `WIFI` family host
//! (`wireless/src/module_host.rs`, version 2), so this is the station
//! subset over the same runtime ([`Shared`]) and MAC ([`Mac`]) the built-in
//! netdev drives, call for call:
//!
//! - **netdev** — `narf_netif_register_with_context` (the bridge names it
//!   `wlan%d` because the device has a wireless session); TX frames arrive
//!   in [`tx_callback`], RX goes out through `narf_netif_rx`;
//! - **wiphy** — `REGISTER_WIPHY` binds the shell to that netdev and
//!   advertises the radio's bands, HT/VHT/HE, ciphers and the in-driver SME
//!   (PSK and SAE offload);
//! - **control** — the host's `SCAN_REQUEST` / `CONNECT` / `DISCONNECT`
//!   events run [`ModuleNetdev::scan`] / [`ModuleNetdev::associate_kernel`]
//!   / [`ModuleNetdev::disassociate`] (the in-driver supplicant does
//!   WPA2-PSK and WPA3-SAE), whose outcomes go back as `SCAN_RESULT` /
//!   `SCAN_DONE` / `CONNECT_RESULT` / `DISCONNECTED`;
//! - **link** — carrier follows those reports; a link loss the MAC detects
//!   in its poll is reported as `DISCONNECTED`;
//! - **recovery** — a firmware crash or restart notice runs the runtime's
//!   own reset/restart ([`Shared::recover_device`], with the RDDM coredump
//!   on an `EE_RDDM` reset), rebuilds the MAC and reopens the station, then
//!   disconnects it as Linux does for WCN6855 ([`super::ko_policy`]).
//!
//! - **system PM** — `narf_register_device_pm` (`pci_kabi.rs`) delivers
//!   suspend/resume to [`device_pm`]: Linux's `ATH11K_PM_DEFAULT` cold
//!   cycle (the station leaves and the HIF powers down; resume powers it up,
//!   rebuilds firmware/CE/DP/WMI and reopens the station), and shutdown /
//!   module exit power the device down into reset ([`shutdown_netdev`],
//!   [`remove_netdev`]).
//!
//! - **power save** — nl80211 `SET_POWER_SAVE` arrives as the host's
//!   `SET_POWER_SAVE` and runs the MAC's `set_power_save`.
//!
//! - **userspace supplicant** — a `CONNECT` with `SECURITY_EXTERNAL`
//!   associates without the in-driver handshake; wpa_supplicant's keys,
//!   port authorization and EAPOL arrive as `ADD_KEY` / `DEL_KEY` /
//!   `SET_AUTHORIZED` / `CONTROL_PORT_TX` and received EAPOL goes back as
//!   `CONTROL_PORT_RX` (or up the netdev), so WPA2/WPA3-Enterprise works.
//!
//! Not carried yet (built-in only): AP/P2P/monitor, WoW, checksum offload
//! and the frame-level userspace MLME (AUTHENTICATE/ASSOCIATE).

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use narf_wireless::scan::BssSecurity;
use narf_wireless::{AssociateRequest, BssInfo, ScanRequest, SecurityConfig, WirelessError};

use super::ce::CeIrq as _;
use super::core::FwNotice;
use super::mac::{Disconnect, Mac};
use super::mac_frame::{self as frame, freq_band, Band};
use super::mac_reg::chan_flag;
use super::platform::{self, Console, IrqSafeSpinLock, Mutex};
use super::runtime::{Port, ScanLease, Shared};
#[cfg(not(feature = "builtin"))]
use alloc::sync::Arc as TcbArc;
#[cfg(feature = "builtin")]
use narf_lib::tcb_arena::TcbArc;

type Io = super::core::Bar0;
type Irq = super::ce::MsiCeIrq;
type Q = super::pci::Wlfw;
/// The PCI runtime.
pub type PciShared = Shared<Io, Irq, Q>;
/// The PCI MAC.
pub type PciMac = Mac<Port<Io, Irq, Q>, Port<Io, Irq, Q>>;

/// KABI exports the netdev glue calls.
mod ffi {
    unsafe extern "C" {
        pub fn narf_netif_register_with_context(
            dev: u64,
            mac: *const u8,
            tx_callback: usize,
            out_ifindex: *mut u32,
        ) -> i32;
        pub fn narf_netif_set_tx_frame_callback(dev: u64, ifindex: u32, callback: usize) -> i32;
        pub fn narf_netif_set_tx_backpressure(
            dev: u64,
            ifindex: u32,
            query: usize,
            select: usize,
            flags: u32,
        ) -> i32;
        pub fn narf_txq_create(ring_len: u32, max_frame_descs: u32) -> u64;
        pub fn narf_txq_op(queue: u64, op: u32, a: u64, b: u64) -> i64;
        pub fn narf_txq_release(queue: u64) -> i32;
        pub fn narf_txf_free(dev: u64, frame: u64) -> i32;
        pub fn narf_tx_tstamp_op(dev: u64, timestamp: u64, op: u32, out: *mut u64) -> i32;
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
    }
}

/// `WIFI` family host, version 2 (`wireless/src/module_host.rs`).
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
    pub const FLAG_PSK_OFFLOAD: u8 = 0x01;
    pub const FLAG_SAE_OFFLOAD: u8 = 0x02;
    pub const FLAG_REPORTS_DISCONNECT: u8 = 0x04;
    pub const FLAG_SCAN_RANDOM_MAC: u8 = 0x08;
    pub const FLAG_POWER_SAVE: u8 = 0x10;
    pub const FLAG_EXTERNAL_SME: u8 = 0x20;
    pub const EVENT_SET_POWER_SAVE: u32 = 0x07;
    pub const EVENT_ADD_KEY: u32 = 0x08;
    pub const EVENT_DEL_KEY: u32 = 0x09;
    pub const EVENT_SET_AUTHORIZED: u32 = 0x0a;
    pub const EVENT_CONTROL_PORT_TX: u32 = 0x0b;
    pub const OP_CONTROL_PORT_RX: u32 = 0x06;
    pub const SECURITY_EXTERNAL: u8 = 3;
    pub const SECURITY_OPEN: u8 = 0;
    pub const SECURITY_PSK: u8 = 1;
    pub const SECURITY_SAE: u8 = 2;
    /// IEEE 802.11 status: unspecified failure.
    pub const STATUS_UNSPECIFIED_FAILURE: u16 = 1;
}

/// A userspace-supplicant operation, queued by its event and applied in
/// order by the runtime loop (the built-in netdev's `ExtOp`, station
/// subset).
enum ExtOp {
    AddKey(narf_wireless::KeyParams),
    DelKey {
        idx: u8,
        pairwise: bool,
    },
    Authorize(bool),
    /// A control-port 802.3 frame; `no_encrypt` =
    /// `IEEE80211_TX_INTFL_DONT_ENCRYPT`.
    Tx {
        eth: Vec<u8>,
        no_encrypt: bool,
    },
}

/// The station netdev of the module build.
#[allow(missing_debug_implementations)]
pub struct ModuleNetdev {
    mac_addr: [u8; 6],
    vdev_id: u32,
    ifindex: u32,
    session: u64,
    shared: Arc<PciShared>,
    mac: Mutex<PciMac>,
    /// bit 63 = associated, low 48 bits = BSSID (LE).
    bssid: AtomicU64,
    /// Centre frequency of the association.
    frequency: AtomicU32,
    up: AtomicBool,
    /// Stop servicing: a firmware recovery or resume failed (the runtime
    /// parked the device), or the device was powered down for shutdown or
    /// removal.
    dead: AtomicBool,
    /// The HIF is powered down for system sleep ([`Self::system_suspend`]).
    suspended: AtomicBool,
    /// Lifecycle owns TX gate before excluding new MAC control operations.
    /// Remains set until resume/recovery has reconstructed the station.
    control_paused: AtomicBool,
    /// Invalidates deferred configuration accepted before a lifecycle phase.
    control_epoch: AtomicU64,
    /// The station was open when system suspend closed it; resume reopens
    /// it (`ieee80211_reconfig` for an interface still IFF_UP).
    reopen: AtomicBool,
    tx: IrqSafeSpinLock<super::ko_tx::CopyTx>,
    tx_queue: u64,
    /// Serializes async submission/completion with lifecycle queue resets.
    tx_gate: Mutex<()>,
    tx_paused: AtomicBool,
    /// Rung by [`tx_callback`] (and on teardown) for the parked TX pump.
    tx_bell: super::ko_policy::Doorbell,
    /// Rung by the host's `SCAN_ABORT` for the scan in flight.
    scan_abort: super::ko_policy::Doorbell,
    /// `wdev->ps` as nl80211 last set it (`SET_POWER_SAVE`); on by default
    /// (`WIPHY_FLAG_PS_ON_BY_DEFAULT`). A rebuilt MAC starts from it.
    power_save: AtomicBool,
    /// The userspace supplicant's keys and control port, for the
    /// synchronous checks of its `ADD_KEY` / `DEL_KEY` / `SET_AUTHORIZED`
    /// / `CONTROL_PORT_TX` events.
    sme: IrqSafeSpinLock<super::ko_policy::ext_sme::StationSme>,
    /// Those operations, applied in order by the runtime loop (the
    /// built-in netdev's `ext_ops`).
    ext_ops: IrqSafeSpinLock<VecDeque<ExtOp>>,
    /// The last scan's networks and when it completed (monotonic ms), for
    /// a `CONNECT` without a BSSID.
    last_scan: IrqSafeSpinLock<(Vec<BssInfo>, u64)>,
}

/// The one radio (WCN6855 has one pdev). Callbacks find it here.
static NETDEV: IrqSafeSpinLock<Option<TcbArc<ModuleNetdev>>> = IrqSafeSpinLock::new(None);

fn netdev() -> Option<TcbArc<ModuleNetdev>> {
    NETDEV.lock().clone()
}

fn log(args: core::fmt::Arguments<'_>) {
    let _ = writeln!(Console, "  ath11k.ko: {}", args);
}

impl ModuleNetdev {
    fn link_up(&self) -> bool {
        self.up.load(Ordering::Acquire)
    }

    fn connected(&self) -> Option<[u8; 6]> {
        let packed = self.bssid.load(Ordering::Acquire);
        (packed >> 63 == 1).then(|| {
            let mut b = [0u8; 6];
            for (i, byte) in b.iter_mut().enumerate() {
                *byte = (packed >> (8 * i)) as u8;
            }
            b
        })
    }

    fn check_control(&self) -> Result<(), WirelessError> {
        if self.dead.load(Ordering::Acquire) || self.shared.is_dead() {
            Err(WirelessError::HardwareError)
        } else if self.control_paused.load(Ordering::Acquire)
            || self.suspended.load(Ordering::Acquire)
        {
            Err(WirelessError::Busy)
        } else {
            Ok(())
        }
    }

    fn check_control_epoch(&self, expected: u64) -> Result<(), WirelessError> {
        self.check_control()?;
        if self.control_epoch.load(Ordering::Acquire) != expected {
            return Err(WirelessError::Busy);
        }
        Ok(())
    }

    /// Caller owns TX gate, before waiting for MAC. Dropping the scan future
    /// releases MAC; firmware cancellation follows under MAC in do_stop.
    fn pause_control(&self) {
        {
            // Serialize publication with synchronous event admission. A PS
            // setting accepted before this point is visible to reconstruction.
            let _admission = self.sme.lock();
            self.control_paused.store(true, Ordering::Release);
            self.control_epoch.fetch_add(1, Ordering::AcqRel);
        }
        // No IRQ-safe guard crosses a wake, which may reenter the host.
        self.scan_abort.ring();
    }

    /// Caller still owns TX gate and has finished firmware reconstruction.
    fn resume_control(&self) {
        self.scan_abort.clear();
        self.control_paused.store(false, Ordering::Release);
    }

    /// Reset and synchronous validation/enqueue share SME -> ext_ops order.
    /// No reset can leave a key validated on the old association queued later.
    fn reset_ext_state(&self, port: Option<narf_wireless::ControlPort>) {
        let mut sme = self.sme.lock();
        self.ext_ops.lock().clear();
        sme.reset(port);
    }

    fn enqueue_ext_op(
        &self,
        expected: u64,
        validate: impl FnOnce(
            &mut super::ko_policy::ext_sme::StationSme,
            Option<[u8; 6]>,
        ) -> Result<ExtOp, i32>,
    ) -> i32 {
        let mut sme = self.sme.lock();
        if let Err(error) = self.check_control_epoch(expected) {
            return if error == WirelessError::HardwareError {
                -19
            } else {
                -16
            };
        }
        match validate(&mut sme, self.connected()) {
            Ok(op) => {
                self.ext_ops.lock().push_back(op);
                0
            }
            Err(errno) => -errno,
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

    /// Carrier on with the association (`ieee80211_set_associated`).
    fn link_up_to(&self, bssid: [u8; 6], frequency_mhz: u32) {
        let mut packed = 1u64 << 63;
        for (i, byte) in bssid.iter().enumerate() {
            packed |= (*byte as u64) << (8 * i);
        }
        self.bssid.store(packed, Ordering::Release);
        self.frequency.store(frequency_mhz, Ordering::Release);
        self.up.store(true, Ordering::Release);
        let _ = self.report(
            wifi::OP_CONNECT_RESULT,
            &encode_connect_result(0, bssid, frequency_mhz),
        );
        platform::diag::set_wifi_stage(platform::diag::WifiStage::Connected);
    }

    /// Carrier off (`ieee80211_set_disassoc`), reporting why. The
    /// association's keys and queued key/port operations go with it.
    fn link_down(&self, why: Option<Disconnect>) {
        let was = self.up.swap(false, Ordering::AcqRel);
        self.bssid.store(0, Ordering::Release);
        self.frequency.store(0, Ordering::Release);
        self.reset_ext_state(None);
        self.shared.clear_operating_channel(self.vdev_id);
        if was {
            let (reason, local) = why.map_or((frame::WLAN_REASON_DEAUTH_LEAVING, true), |d| {
                (d.reason, !d.from_ap)
            });
            let _ = self.report(wifi::OP_DISCONNECTED, &encode_disconnected(reason, local));
        }
    }

    /// `ieee80211_do_open` for the station: start the hardware when this is
    /// the first vdev, then add the station interface.
    async fn ensure_open(&self, m: &mut PciMac) -> bool {
        if m.vif().is_some() {
            return true;
        }
        if let Some(((tx, rx), _generation)) = self.shared.antenna_config() {
            m.configure_antenna(tx, rx);
        }
        let (rts_threshold, _generation) = self.shared.rts_config();
        m.configure_rts_threshold(rts_threshold);
        let started_here = self.shared.acquire_radio_mac();
        if started_here {
            if let Err(e) = m.start().await {
                self.shared.release_radio_mac();
                e.report("ath11k.ko start");
                return false;
            }
            if let Some(table) = self.shared.bios_sar_table() {
                if let Err(e) = m.set_bios_sar_table(&table).await {
                    m.stop().await;
                    self.shared.release_radio_mac();
                    e.report("ath11k.ko BIOS SAR");
                    return false;
                }
            }
        } else {
            m.adopt_shared_start();
        }
        if let Err(e) = m.add_interface().await {
            if started_here {
                m.stop().await;
            } else {
                m.leave_shared_start();
            }
            self.shared.release_radio_mac();
            e.report("ath11k.ko add interface");
            return false;
        }
        true
    }

    /// One scan (the built-in netdev's `scan`): the radio-wide scan lease,
    /// then the MAC's scan.
    pub async fn scan(&self, req: ScanRequest) -> Result<Vec<BssInfo>, WirelessError> {
        let expected = self.control_epoch.load(Ordering::Acquire);
        self.scan_admitted(req, expected).await
    }

    async fn scan_admitted(
        &self,
        req: ScanRequest,
        expected: u64,
    ) -> Result<Vec<BssInfo>, WirelessError> {
        self.check_control_epoch(expected)?;
        let mut lease =
            ScanLease::acquire(self.shared.clone(), self.vdev_id).ok_or(WirelessError::Busy)?;
        let scan = async {
            let mut m = self.mac.lock().await;
            self.check_control_epoch(expected)?;
            if !self.ensure_open(&mut m).await {
                Err(WirelessError::HardwareError)
            } else {
                m.scan(&req).await
            }
        };
        let Some(result) = self.scan_abort.until_rung(scan).await else {
            // Aborted (reported as a timeout: the host has already given the
            // scan up). The dropped lease requests the firmware scan stop.
            drop(lease);
            return Err(WirelessError::Timeout);
        };
        lease.complete();
        if let Ok(list) = &result {
            let now = platform::time::monotonic_ns() / 1_000_000;
            *self.last_scan.lock() = (list.clone(), now);
        }
        result
    }

    /// Associate (the built-in `associate_from`): WPA2-PSK from a PMK or
    /// WPA3-SAE from a password run inside the driver, or — for a userspace
    /// supplicant (`SecurityConfig::External`, 802.1X / FT / OWE) — the
    /// association alone, with the port closed until userspace authorizes
    /// it and its keys arriving as `ADD_KEY` (cfg80211 SME + mac80211).
    pub async fn associate_kernel(&self, req: AssociateRequest) -> Result<(), WirelessError> {
        let expected = self.control_epoch.load(Ordering::Acquire);
        self.associate_admitted(req, expected).await
    }

    async fn associate_admitted(
        &self,
        req: AssociateRequest,
        expected: u64,
    ) -> Result<(), WirelessError> {
        self.check_control_epoch(expected)?;
        self.tx_paused.store(true, Ordering::Release);
        let _tx_gate = self.tx_gate.lock().await;
        // Recovery, suspend or removal may have won the gate while we waited.
        self.check_control_epoch(expected)?;
        if self.tx_quiesce() != 0 {
            self.tx_fail("quiescing TX for association failed").await;
            return Err(WirelessError::HardwareError);
        }
        // Frames admitted on the old association cannot cross into new keys.
        self.tx_cancel().await;
        let result = self.associate_mac(req, expected).await;
        if self.tx_reset(1) != 0 {
            self.tx_fail("reopening TX after association failed").await;
            return Err(WirelessError::HardwareError);
        }
        result
    }

    async fn associate_mac(
        &self,
        req: AssociateRequest,
        expected: u64,
    ) -> Result<(), WirelessError> {
        let mut m = self.mac.lock().await;
        self.check_control_epoch(expected)?;
        if m.connected_bssid().is_some() {
            return Err(WirelessError::Busy);
        }
        if !self.ensure_open(&mut m).await {
            return Err(WirelessError::HardwareError);
        }
        let Some(previous_frequency) = self
            .shared
            .reserve_operating_channel(self.vdev_id, req.frequency_mhz)
        else {
            return Err(WirelessError::Busy);
        };
        // A new association has no keys; its control port is what this
        // CONNECT configured (`cfg80211_crypto_settings`).
        self.reset_ext_state(match &req.security {
            SecurityConfig::External(ext) => Some(ext.control_port),
            _ => None,
        });
        let result = m.associate(&req).await;
        let bssid = m.connected_bssid();
        drop(m);
        if let Err(error) = result {
            self.shared
                .restore_operating_channel(self.vdev_id, previous_frequency);
            return Err(error);
        }
        match bssid {
            Some(b) => {
                self.link_up_to(b, req.frequency_mhz);
                Ok(())
            }
            None => {
                self.shared
                    .restore_operating_channel(self.vdev_id, previous_frequency);
                Err(WirelessError::Denied)
            }
        }
    }

    /// Disconnect (the built-in netdev's `disassociate`).
    pub async fn disassociate(&self) -> Result<(), WirelessError> {
        let expected = self.control_epoch.load(Ordering::Acquire);
        self.disassociate_admitted(expected).await
    }

    async fn disassociate_admitted(&self, expected: u64) -> Result<(), WirelessError> {
        self.check_control_epoch(expected)?;
        self.tx_paused.store(true, Ordering::Release);
        let _tx_gate = self.tx_gate.lock().await;
        self.check_control_epoch(expected)?;
        if self.tx_quiesce() != 0 {
            self.tx_fail("quiescing TX for disconnect failed").await;
            return Err(WirelessError::HardwareError);
        }
        self.tx_cancel().await;
        let mut m = self.mac.lock().await;
        self.check_control_epoch(expected)?;
        if m.link().is_some() {
            self.shared.flush_queues_for(self.vdev_id, true).await;
        }
        let r = m.disassociate().await;
        let why = m.take_disconnect();
        drop(m);
        self.link_down(why);
        if self.tx_reset(1) != 0 {
            self.tx_fail("reopening TX after disconnect failed").await;
            return Err(WirelessError::HardwareError);
        }
        r
    }

    /// A `CONNECT` that left the BSS to the driver (all-zero BSSID, or no
    /// frequency): cfg80211's `cfg80211_get_conn_bss` over the module's
    /// last scan when it is fresh enough, else after a scan for the SSID
    /// (`cfg80211_conn_scan`), restricted to the requested frequency when
    /// one was given ([`super::ko_policy::select_bss`]). A BSSID with no
    /// frequency takes the frequency it was last seen on.
    async fn resolve_bss(
        &self,
        mut req: AssociateRequest,
        expected: u64,
    ) -> Option<AssociateRequest> {
        self.check_control_epoch(expected).ok()?;
        if req.bssid != [0; 6] && req.frequency_mhz != 0 {
            return Some(req);
        }
        let pick = |scan: &[BssInfo], req: &AssociateRequest| -> Option<([u8; 6], u32)> {
            if req.bssid != [0; 6] {
                return scan
                    .iter()
                    .find(|b| b.bssid == req.bssid)
                    .map(|b| (b.bssid, b.frequency_mhz));
            }
            let security = match req.security {
                SecurityConfig::Open => super::ko_policy::ConnSecurity::Open,
                SecurityConfig::Wpa3 { .. } => super::ko_policy::ConnSecurity::Sae,
                _ => super::ko_policy::ConnSecurity::Psk,
            };
            super::ko_policy::select_bss(scan, &req.ssid, req.frequency_mhz, security, |b| {
                self.offers_sae(b.bssid)
            })
        };
        let fresh = {
            let (scan, at_ms) = &*self.last_scan.lock();
            let age = (platform::time::monotonic_ns() / 1_000_000).saturating_sub(*at_ms);
            (age <= super::ko_policy::SCAN_RESULT_EXPIRE_MS)
                .then(|| pick(scan, &req))
                .flatten()
        };
        let bss = match fresh {
            Some(bss) => bss,
            None => {
                // cfg80211_conn_scan: the SSID, on the one channel when given.
                let scan = ScanRequest {
                    ssids: alloc::vec![req.ssid.clone()],
                    frequencies_mhz: if req.frequency_mhz != 0 {
                        alloc::vec![req.frequency_mhz]
                    } else {
                        Vec::new()
                    },
                    channels: Vec::new(),
                    active: true,
                    random_mac: None,
                    colocated_6ghz: false,
                    duration_tu: None,
                    duration_mandatory: false,
                    extra_ies: Vec::new(),
                };
                let results = self.scan_admitted(scan, expected).await.ok()?;
                pick(&results, &req)?
            }
        };
        req.bssid = bss.0;
        req.frequency_mhz = bss.1;
        req.channel = frame::freq_to_channel(bss.1);
        Some(req)
    }

    /// Whether the scanned BSS's RSNE offers SAE (AKM 8).
    fn offers_sae(&self, bssid: [u8; 6]) -> bool {
        let Some(ies) = super::autoconnect::KernelConnect::scan_information_elements(self, bssid)
        else {
            return false;
        };
        super::mac_frame::find_elem(&ies, super::mac_frame::eid::RSN)
            .and_then(narf_wireless::rsn::RsnIe::decode_body)
            .is_some_and(|r| {
                r.akms.contains(&narf_wireless::rsn::Suite::standard(
                    narf_wireless::rsn::AKM_SAE,
                ))
            })
    }

    /// Deliver received frames to the stack (`narf_netif_rx`).
    fn deliver(&self, frames: Vec<(Vec<u8>, bool)>) -> usize {
        let n = frames.len();
        for (mut f, _csum_ok) in frames {
            // SAFETY: `f` names `len` bytes the call may rewrite in place.
            let _ = unsafe {
                ffi::narf_netif_rx(platform::device(), self.ifindex, f.as_mut_ptr(), f.len())
            };
        }
        n
    }

    /// The userspace supplicant's queued operations, in order (the
    /// built-in `run_ext_ops`, station subset): keys, port authorization
    /// and control-port frames, built and protected by the key state at
    /// this point.
    async fn run_ext_ops(&self, m: &mut PciMac, expected: u64) {
        loop {
            if self.check_control_epoch(expected).is_err() {
                return;
            }
            let Some(op) = self.ext_ops.lock().pop_front() else {
                return;
            };
            match op {
                ExtOp::AddKey(k) => {
                    let _ = m.ext_add_key(&k).await;
                }
                ExtOp::DelKey { idx, pairwise } => {
                    let _ = m.ext_del_key(idx, pairwise).await;
                }
                ExtOp::Authorize(on) => {
                    let _ = m.ext_set_authorized(on).await;
                }
                ExtOp::Tx { eth, no_encrypt } => {
                    let _ = self
                        .shared
                        .tx_control_port_for(self.vdev_id, eth, no_encrypt)
                        .await;
                }
            }
        }
    }

    /// Received control-port frames: to nl80211's connection owner through
    /// the host (`cfg80211_rx_control_port`), or up the netdev (PF_PACKET
    /// on ETH_P_PAE) — the built-in `deliver_control_port`.
    fn deliver_control_port(&self, frames: Vec<super::mac::ext::ControlPortRx>) {
        let mut up = Vec::new();
        for f in frames {
            if f.over_nl80211 {
                if let Some(rec) =
                    super::ko_policy::ext_sme::encode_control_port_rx(&f.eth, f.decrypted)
                {
                    let _ = self.report(wifi::OP_CONTROL_PORT_RX, &rec);
                }
            } else {
                up.push((f.eth, false));
            }
        }
        if !up.is_empty() {
            self.deliver(up);
        }
    }

    /// The built-in station_info's existing completion/rate/signal sample.
    /// Both locks are observational try-locks, dropped before any report.
    /// Missing firmware samples remain absent rather than invented values.
    fn station_record(&self) -> Option<narf_wireless::module_wire::StationRecord> {
        let rt = self.shared.try_lock()?;
        let stats = rt.stats;
        let vdev = rt.vdev(self.vdev_id)?;
        let ack_signal_dbm = vdev.link.last_ack_signal.map(|s| s.clamp(-128, 127) as i8);
        let last_tx_rate = vdev.link.last_tx_rate;
        let last_ppdu_tx_rate = vdev.link.last_ppdu_tx_rate;
        let last_rx_rate = vdev.link.last_rx_rate;
        let tx_duration_us = vdev.link.tx_duration_us;
        let last_ppdu_signal_dbm = vdev.link.last_ppdu_signal_dbm;
        let ppdu_signal_avg_dbm = vdev.link.ppdu_signal_avg_dbm;
        let chain_signal_dbm = vdev.link.chain_signal_dbm;
        let rx_duration_us = vdev.link.rx_duration_us;
        drop(rt);
        let m = self.mac.try_lock()?;
        let bssid = m.connected_bssid()?;
        let l = m.link()?;
        let beacon_signal_avg_dbm = if l.beacon_signal_count >= 4 {
            l.beacon_signal_ewma
                .map(|ewma| -((ewma / 16) as i32))
                .map(|signal| signal.clamp(-128, 127) as i8)
        } else {
            None
        };
        Some(narf_wireless::module_wire::StationRecord {
            bssid,
            info: narf_wireless::StationInfo {
                signal_dbm: last_ppdu_signal_dbm
                    .or_else(|| l.last_signal.map(|s| s.clamp(-128, 127) as i8)),
                signal_avg_dbm: ppdu_signal_avg_dbm.or(beacon_signal_avg_dbm),
                chain_signal_dbm,
                ack_signal_dbm,
                tx_bitrate: last_ppdu_tx_rate.or_else(|| {
                    last_tx_rate.and_then(|raw| super::runtime::tx_rate_info(raw, l.sta.rx_nss))
                }),
                rx_bitrate: last_rx_rate.and_then(super::runtime::rx_rate_info),
                tx_packets: Some(stats.tx_status_acked.saturating_add(stats.tx_status_noack)),
                tx_retries: Some(stats.tx_retries),
                tx_failed: Some(stats.tx_status_noack),
                tx_duration_us: Some(tx_duration_us),
                rx_duration_us: Some(rx_duration_us),
                rx_packets: Some(stats.rx_data.saturating_add(stats.rx_eapol)),
                ..Default::default()
            },
            connected_ms: None,
        })
    }

    /// Publish cached station observations at a bounded diagnostic cadence,
    /// through the existing WIFI-v2 extension. Never requests hardware stats,
    /// changes power save or polls a register. No serial logging on this path.
    async fn station_reports(self: TcbArc<Self>) {
        use narf_wireless::module_wire as wire;
        loop {
            narf_module_rt::time::sleep_ms(5_000).await;
            if self.dead.load(Ordering::Acquire) || self.shared.is_dead() {
                return;
            }
            if self.suspended.load(Ordering::Acquire) || !self.link_up() {
                continue;
            }
            let Some(record) = self.station_record() else {
                continue;
            };
            let _ = self.report(wire::OP_STATION_INFO, &wire::encode_station_record(&record));
            let in_use = self.shared.operating_channels();
            let survey: Vec<_> = self
                .shared
                .bss_surveys()
                .into_iter()
                .map(|sample| narf_wireless::SurveyInfo {
                    frequency_mhz: sample.frequency_mhz,
                    noise_dbm: Some(sample.noise_dbm),
                    in_use: in_use.contains(&sample.frequency_mhz),
                    time_ms: Some(sample.time_ms),
                    time_busy_ms: Some(sample.time_busy_ms),
                    time_rx_ms: sample.time_rx_ms,
                    time_tx_ms: sample.time_tx_ms,
                    time_scan_ms: None,
                })
                .collect();
            let _ = self.report(wire::OP_SURVEY, &wire::encode_survey(&survey));
        }
    }

    /// A bounded data turn, independent of MAC/WMI configuration waits.
    /// Linux services RX through NAPI rather than its configuration mutex.
    /// One runtime service stages up to a full `DP_SERVICE_BUDGET`
    /// batch; drain all of it here in `NAPI_POLL_WEIGHT` chunks with
    /// executor yields between chunks (the built-in path's
    /// `receive`), instead of 64 frames per turn and three
    /// extra service passes for the rest (#3721 slice 5). The runtime
    /// lock is released before delivery, so yielding holds nothing.
    pub async fn service_once(&self) -> usize {
        let mut frames: Vec<(Vec<u8>, bool)> = {
            let mut rt = self.shared.lock().await;
            // Recheck after waiting for runtime: a lifecycle task may have
            // powered the HIF down while this turn was waiting for the lock.
            if self.check_control().is_err() {
                return 0;
            }
            rt.service();
            rt.vdev_mut(self.vdev_id)
                .map(|vdev| vdev.link.data_rx.drain(..).collect())
                .unwrap_or_default()
        };
        let mut n = 0;
        while !frames.is_empty() {
            let take = super::runtime::rx_chunk_len(frames.len());
            let rest = frames.split_off(take);
            n += self.deliver(core::mem::replace(&mut frames, rest));
            if !frames.is_empty() {
                narf_module_rt::time::yield_now().await;
            }
        }
        // Lifecycle holds this gate across WMI waits. Never park RX behind
        // it; its owner cancels/drains terminals during the transition.
        if let Some(_gate) = self.tx_gate.try_lock() {
            if !self.tx_paused.load(Ordering::Acquire)
                && self.check_control().is_ok()
                && self.tx_complete_ready().await.is_err()
            {
                self.tx_fail("TX frame ownership release failed").await;
            }
        }
        n
    }

    /// MAC configuration, recovery and MLME have their own worker; none of
    /// their waits can stop the independent Ethernet RX/terminal worker.
    async fn service_mac_once(&self) {
        let expected = self.control_epoch.load(Ordering::Acquire);
        if self.check_control_epoch(expected).is_err() {
            return;
        }
        if self.shared.take_scan_cancel(self.vdev_id) {
            let mut m = self.mac.lock().await;
            if self.check_control_epoch(expected).is_err() {
                return;
            }
            m.cancel_scan().await;
            drop(m);
            self.shared.release_scan(self.vdev_id);
        }
        let notice = {
            let mut rt = self.shared.lock().await;
            // Do not consume a notice from a later lifecycle generation.
            if self.check_control_epoch(expected).is_err() {
                return;
            }
            rt.fw_notice.take()
        };
        if let Some(notice) = notice {
            self.recover(notice, expected).await;
            return;
        }
        if let Some(mut m) = self.mac.try_lock() {
            if self.check_control_epoch(expected).is_err() {
                return;
            }
            self.run_ext_ops(&mut m, expected).await;
            if self.check_control_epoch(expected).is_err() {
                return;
            }
            let loss = m.poll().await;
            if self.check_control_epoch(expected).is_err() {
                return;
            }
            let ctrl = m.take_control_port_rx();
            let surveys = m.take_bss_survey();
            let linked = m.connected_bssid();
            let scan_idle = m.scan_state() == super::mac::ScanState::Idle;
            let why = if linked.is_none() {
                m.take_disconnect()
            } else {
                None
            };
            let lost = linked.is_none() && self.link_up();
            if lost {
                // Publish loss before dropping MAC: a gated association may
                // already be waiting for that guard and must observe the loss.
                self.tx_paused.store(true, Ordering::Release);
                self.link_down(why);
            } else if loss.is_some() {
                self.shared.lock().await.purge_txqs_for(self.vdev_id);
            }
            drop(m);
            if !ctrl.is_empty() {
                self.deliver_control_port(ctrl);
            }
            for survey in surveys {
                self.shared.update_bss_survey(survey);
            }
            if scan_idle && self.shared.owns_scan(self.vdev_id) {
                self.shared.release_scan(self.vdev_id);
            }
            if lost {
                // Preserve gate→MAC order. A newer association or suspend may
                // win this gate; stale loss cleanup must not cancel that link
                // or reopen its suspended queue.
                let _tx_gate = self.tx_gate.lock().await;
                if self.check_control_epoch(expected).is_ok()
                    && super::ko_tx::link_loss_cleanup_needed(
                        self.link_up(),
                        self.suspended.load(Ordering::Acquire)
                            || self.control_paused.load(Ordering::Acquire),
                        self.dead.load(Ordering::Acquire) || self.shared.is_dead(),
                    )
                {
                    if self.tx_quiesce() != 0 {
                        self.tx_fail("quiescing TX after link loss failed").await;
                        return;
                    }
                    self.tx_cancel().await;
                    if self.tx_reset(1) != 0 {
                        self.tx_fail("reopening TX after link loss failed").await;
                    }
                }
            }
        }
    }

    /// Firmware crash recovery: Linux `ath11k_core_reset` (MHI `EE_RDDM`:
    /// coredump, then `ath11k_hif_power_down` + `_power_up`) or the QMI
    /// `SERVER_EXIT` / `FW_INIT_DONE` restart, then `ath11k_core_restart` →
    /// `ath11k_core_reconfigure_on_crash` (core.c:2511-2603, qmi.c:3234-3267)
    /// — all of it the runtime's shared [`Shared::recover_device`], which
    /// also applies the reset failure gate and parks the device on failure.
    /// Then `ath11k_core_post_reconfigure_recovery` → `ieee80211_restart_hw`
    /// (core.c:2466-2509): the MAC is rebuilt over the new pdev and the
    /// station reopened as `ieee80211_reconfig` does, and
    /// `ath11k_mac_op_reconfig_complete` disconnects an associated station
    /// ([`super::ko_policy::restart_disconnect`]). `true` when the radio came
    /// back.
    async fn recover(&self, notice: FwNotice, expected: u64) -> bool {
        self.tx_paused.store(true, Ordering::Release);
        let _tx_gate = self.tx_gate.lock().await;
        // A notice observed before suspend/remove cannot restart a dead HIF,
        // or reset a newly resumed generation after waiting for the gate.
        if self.check_control_epoch(expected).is_err() {
            return false;
        }
        self.pause_control();
        if self.tx_quiesce() != 0 {
            self.tx_fail("quiescing TX for recovery failed").await;
            return false;
        }
        self.tx_cancel().await;
        log(format_args!("firmware crashed ({:?}), recovering", notice));
        let mut m = self.mac.lock().await;
        let was_open = m.vif().is_some();
        let pdev_id = m.pdev_id();
        let dev =
            match super::future_heap::build(|| self.shared.recover_device(notice, pdev_id)).await {
                Ok(dev) => dev,
                Err(_) => {
                    // The runtime latched the failed step and parked the
                    // device (Linux: "failed to reconfigure driver on crash
                    // recovery"); nothing can reach the firmware any more.
                    drop(m);
                    self.tx_fail("firmware recovery failed").await;
                    return false;
                }
            };
        self.report_crash_dump();
        let mut config = m.config();
        config.powersave = self.power_save.load(Ordering::Acquire);
        let mut caps = dev.caps;
        caps.mac_addr = self.mac_addr;
        let mut mac = Mac::new(
            Port(self.shared.clone(), self.vdev_id, pdev_id),
            Port(self.shared.clone(), self.vdev_id, pdev_id),
            caps,
            config,
            dev.reg_info.as_deref(),
        );
        // ieee80211_reconfig: drv_start + drv_add_interface for the
        // interface that was up.
        let opened = !was_open || super::future_heap::build(|| self.ensure_open(&mut mac)).await;
        *m = mac;
        drop(m);
        if !opened {
            self.shared.park(Box::new(()));
            self.tx_fail("reopening the station after recovery failed")
                .await;
            return false;
        }
        super::future_heap::build(|| self.shared.reconfig_complete()).await;
        let bssid = self.connected().unwrap_or([0; 6]);
        if let Some(why) = super::ko_policy::restart_disconnect(self.link_up(), bssid) {
            self.link_down(Some(why));
        }
        if self.tx_reset(1) != 0 {
            self.tx_fail("reopening TX after recovery failed").await;
            return false;
        }
        self.resume_control();
        platform::diag::note_wifi_recovered();
        true
    }

    /// A recovery failed: the radio is gone until the module is reloaded.
    fn give_up(&self, why: &str) {
        log(format_args!(
            "{why}; the radio is down until the module is reloaded"
        ));
        self.dead.store(true, Ordering::Release);
        self.pause_control();
        self.tx_bell.ring();
        let bssid = self.connected().unwrap_or([0; 6]);
        self.link_down(super::ko_policy::restart_disconnect(true, bssid));
    }

    /// Linux `ath11k_coredump_collect` hands the dump the reset captured to
    /// `dev_coredumpv` (coredump.c:51), which userspace reads from
    /// devcoredump. The module has no devcoredump export: the dump's
    /// sections are logged and it is freed.
    fn report_crash_dump(&self) {
        if let Some(dump) = self.shared.take_firmware_crash_dump() {
            log(format_args!(
                "firmware coredump (not exported): paging {} rddm {} remote {} pageable {} \
                 m3 {} bytes",
                dump.paging.len(),
                dump.rddm.len(),
                dump.remote_mem.len(),
                dump.pageable.len(),
                dump.m3.len()
            ));
        }
    }

    /// `ieee80211_do_stop` for the station (the built-in netdev's
    /// `do_stop`, station subset): leave the BSS, flush and purge TX,
    /// delete the vdev, then stop the radio when this was its last user.
    async fn do_stop(&self, m: &mut PciMac) {
        m.cancel_scan().await;
        self.shared.release_scan(self.vdev_id);
        if m.link().is_some() {
            self.shared.flush_queues_for(self.vdev_id, true).await;
            let _ = m.disassociate().await;
        }
        let why = m.take_disconnect();
        self.link_down(why);
        self.shared.lock().await.purge_txqs_for(self.vdev_id);
        if let Err(e) = m.remove_interface().await {
            log(format_args!(
                "failed to delete vdev: (-{}) (step {})",
                e,
                super::runtime::step::IF_DOWN_VDEV_DELETE
            ));
        }
        {
            let mut g = self.shared.lock().await;
            // Linux net/mac80211/iface.c::ieee80211_do_stop (reference
            // b90c984d615e8ce2af96f5b1411a962d83fed2ad) also discards queued
            // receive ownership before this vif's consumer is stopped.
            g.detach_vdev(self.vdev_id);
        }
        if self.shared.release_radio_mac() {
            m.stop().await;
        } else {
            m.leave_shared_start();
        }
    }

    /// Linux's system suspend for WCN6855 without WoWLAN. The 21ME is not
    /// in `ath11k_pm_quirk_table` (core.c:931-1045), so the policy is
    /// `ATH11K_PM_DEFAULT`. cfg80211 `wiphy_suspend` → `cfg80211_leave_all`
    /// disconnects the station (net/wireless/sysfs.c:104-106). mac80211's
    /// suspend removes the interface and stops the hardware
    /// (`ieee80211_stop_device`). `ath11k_core_suspend_default` waited for
    /// TX completion and stopped the shadow timers, and
    /// `ath11k_core_suspend_late` disables interrupts and powers the HIF
    /// down (core.c:1204-1283) — the runtime's
    /// [`Shared::system_hif_power_down`]. A radio already given up has
    /// nothing to save and does not hold the machine awake. A failed
    /// suspend (positive errno, as the runtime reports it) leaves the
    /// station as it was.
    pub async fn system_suspend(&self) -> Result<(), i32> {
        if self.shared.is_dead() || self.dead.load(Ordering::Acquire) {
            return Ok(());
        }
        if self.suspended.load(Ordering::Acquire) {
            return Err(super::mac::errno::EBUSY);
        }
        self.tx_paused.store(true, Ordering::Release);
        let _tx_gate = self.tx_gate.lock().await;
        if self.dead.load(Ordering::Acquire) || self.shared.is_dead() {
            return Ok(());
        }
        if self.suspended.load(Ordering::Acquire) {
            return Err(super::mac::errno::EBUSY);
        }
        self.pause_control();
        if self.tx_quiesce() != 0 {
            self.tx_fail("quiescing TX for suspend failed").await;
            return Err(super::runtime::EIO);
        }
        self.tx_cancel().await;
        let open = {
            let mut m = self.mac.lock().await;
            let open = m.vif().is_some();
            if open {
                super::future_heap::build(|| self.do_stop(&mut m)).await;
            }
            open
        };
        if let Err(errno) = super::future_heap::build(|| self.shared.system_hif_power_down()).await
        {
            if open {
                let mut m = self.mac.lock().await;
                let _ = self.ensure_open(&mut m).await;
            }
            if self.tx_reset(1) != 0 {
                self.tx_fail("reopening TX after suspend abort failed")
                    .await;
            }
            if !self.dead.load(Ordering::Acquire) && !self.shared.is_dead() {
                self.resume_control();
            }
            return Err(errno);
        }
        if self.tx_reset(2) != 0 {
            self.tx_fail("suspending TX accounting failed").await;
            return Err(super::runtime::EIO);
        }
        self.reopen.store(open, Ordering::Release);
        self.suspended.store(true, Ordering::Release);
        log(format_args!("suspended (HIF powered down)"));
        Ok(())
    }

    /// `ath11k_core_resume_early` (`ath11k_hif_power_up`), the restart that
    /// follows FW_READY, and `ath11k_core_resume_default` waiting for it
    /// (core.c:1285-1345): the runtime's
    /// [`Shared::resume_after_system_suspend`] rebuilds firmware, CE, DP and
    /// WMI. Then mac80211's `ieee80211_reconfig` restarts the hardware and
    /// reopens the station if it was up; association is userspace's, as
    /// cfg80211 left it at suspend. A failed resume gives the radio up.
    pub async fn system_resume(&self) -> Result<(), i32> {
        let _tx_gate = self.tx_gate.lock().await;
        if self.dead.load(Ordering::Acquire) || self.shared.is_dead() {
            return Err(super::runtime::EIO);
        }
        if !self.suspended.load(Ordering::Acquire) {
            return Ok(());
        }
        let dev =
            match super::future_heap::build(|| self.shared.resume_after_system_suspend()).await {
                Ok(dev) => dev,
                Err(e) => {
                    self.tx_fail("firmware restart after resume failed").await;
                    return Err(e.errno);
                }
            };
        let reopen = self.reopen.swap(false, Ordering::AcqRel);
        let mut m = self.mac.lock().await;
        let mut config = m.config();
        config.powersave = self.power_save.load(Ordering::Acquire);
        let pdev_id = m.pdev_id();
        let mut caps = dev.caps;
        caps.mac_addr = self.mac_addr;
        let mut mac = Mac::new(
            Port(self.shared.clone(), self.vdev_id, pdev_id),
            Port(self.shared.clone(), self.vdev_id, pdev_id),
            caps,
            config,
            dev.reg_info.as_deref(),
        );
        let opened = !reopen || super::future_heap::build(|| self.ensure_open(&mut mac)).await;
        *m = mac;
        drop(m);
        if !opened {
            self.shared.park(Box::new(()));
            self.tx_fail("reopening the station after resume failed")
                .await;
            return Err(super::runtime::EIO);
        }
        super::future_heap::build(|| self.shared.reconfig_complete()).await;
        if self.tx_reset(1) != 0 {
            self.tx_fail("reopening TX after resume failed").await;
            return Err(super::runtime::EIO);
        }
        self.suspended.store(false, Ordering::Release);
        self.resume_control();
        log(format_args!("resumed"));
        Ok(())
    }

    /// The device into reset: Linux `ath11k_pci_power_down(ab, false)`
    /// (pci.c:842-856, aspm restore, force wake, MSI off, `mhi_stop`,
    /// `sw_reset(false)`). With `deinit` (module removal), first the rest of
    /// `ath11k_core_deinit` (core.c:2720-2734): `ath11k_core_pdev_destroy`
    /// unregisters the MAC, which closes the station, and
    /// `ath11k_core_stop` sends `wlan_mode OFF` unless the firmware crashed.
    /// Servicing stops for good. `true` when the device is powered down
    /// (now, or already for system sleep); `false` when the runtime gave
    /// the device up and only the register reset is left.
    async fn power_down(&self, deinit: bool) -> bool {
        self.tx_paused.store(true, Ordering::Release);
        let _tx_gate = self.tx_gate.lock().await;
        self.dead.store(true, Ordering::Release);
        self.pause_control();
        let _ = self.tx_quiesce();
        self.tx_cancel().await;
        let _ = self.tx_reset(0);
        // The parked TX pump sees `dead` and ends.
        self.tx_bell.ring();
        if self.shared.is_dead() {
            return false;
        }
        if deinit {
            {
                let mut m = self.mac.lock().await;
                if m.vif().is_some() {
                    super::future_heap::build(|| self.do_stop(&mut m)).await;
                }
            }
            if !self.suspended.load(Ordering::Acquire) {
                let mut rt = self.shared.lock().await;
                if !rt.crash_flush {
                    use super::core::QmiFw as _;
                    super::future_heap::build(|| rt.core.qmi.firmware_stop()).await;
                }
            }
        }
        self.suspended.load(Ordering::Acquire)
            || super::future_heap::build(|| self.shared.system_hif_power_down())
                .await
                .is_ok()
    }

    /// Independent data delivery; a full batch cooperates then drains the
    /// remaining software backlog without waiting for another hardware IRQ.
    async fn run_data(self: TcbArc<Self>) {
        loop {
            let n = self.service_once().await;
            if self.shared.is_dead() || self.dead.load(Ordering::Acquire) {
                return;
            }
            narf_module_rt::time::yield_now().await;
            if self.check_control().is_err() {
                // Paused service cannot consume a latched CE pending bit.
                // Do not spin on an IRQ that is intentionally not serviced.
                narf_module_rt::time::sleep_ms(u64::from(self.shared.slice_ms)).await;
            } else if n < 64 {
                self.shared.irq.wait(self.shared.slice_ms).await;
            }
        }
    }

    /// The MAC control loop task.
    async fn run(self: TcbArc<Self>) {
        loop {
            self.service_mac_once().await;
            if self.shared.is_dead() || self.dead.load(Ordering::Acquire) {
                return;
            }
            // A continuously pending CE/DP interrupt makes wait() ready
            // immediately. Return Pending once per service pass so the
            // module executor's MAX_PASSES also bounds a busy radio.
            narf_module_rt::time::yield_now().await;
            if self.check_control().is_err() {
                narf_module_rt::time::sleep_ms(u64::from(self.shared.slice_ms)).await;
            } else {
                self.shared.irq.wait(self.shared.slice_ms).await;
            }
        }
    }

    /// Admission and sent accounting share this short lock. No stack wake
    /// occurs here; waiting callbacks finish before lifecycle changes proceed.
    fn tx_quiesce(&self) -> i32 {
        self.tx_paused.store(true, Ordering::Release);
        let _admission = self.tx.lock();
        // SAFETY: this queue belongs to our module; STOP never reenters it.
        unsafe { ffi::narf_txq_op(self.tx_queue, 1, 0, 0) as i32 }
    }

    async fn tx_fail(&self, why: &str) {
        self.give_up(why);
        let _ = self.tx_quiesce();
        self.tx_cancel().await;
        let _ = self.tx_reset(0);
    }

    async fn tx_cancel(&self) {
        if !self.shared.is_dead() {
            self.shared.cancel_host_tx_for(self.vdev_id).await;
        }
        let owners = self.tx.lock().cancel();
        for owner in owners {
            if owner.handle != 0 {
                // SAFETY: cancel removed the sole pending host handle. DP's
                // separate coherent DMA buffer remains pinned by its runtime.
                let _ = unsafe { ffi::narf_txf_free(platform::device(), owner.handle) };
            }
        }
    }

    fn tx_reset(&self, running: u32) -> i32 {
        if running == 1 {
            self.tx_paused.store(false, Ordering::Release);
        }
        // SAFETY: lifecycle holds TX gate, admission was quiesced. RESET and
        // STOP only update host queue state; RUN_WAKEUPS is outside our locks.
        let mut rc = unsafe { ffi::narf_txq_op(self.tx_queue, 4, 0, 0) };
        if rc >= 0 && running != 1 {
            // SAFETY: this owned queue is quiesced; STOP only updates host atomics.
            rc = unsafe { ffi::narf_txq_op(self.tx_queue, 1, 0, 0) };
        }
        if rc < 0 {
            self.tx_paused.store(true, Ordering::Release);
            return rc as i32;
        }
        // SAFETY: the owned queue is valid and no IRQ-safe/runtime lock crosses wakeups.
        unsafe { ffi::narf_txq_op(self.tx_queue, 5, 0, 0) };
        if running == 1 {
            self.tx_bell.ring();
        }
        0
    }

    /// Remove each terminal owner independently before freeing its exact
    /// Frame/Charge handle. Original Ethernet bytes, not padded Wi-Fi DMA
    /// length, feed host queue accounting. Caller holds only the async TX gate.
    async fn tx_complete_ready(&self) -> Result<(), ()> {
        let tickets = self.shared.take_host_tx_done_for(self.vdev_id).await;
        let owners: Vec<_> = {
            let mut q = self.tx.lock();
            tickets
                .into_iter()
                .filter_map(|ticket| q.complete(ticket))
                .collect()
        };
        let packets = owners.len() as u32;
        let bytes: u64 = owners.iter().map(|owner| u64::from(owner.len)).sum();
        let mut failed = false;
        for owner in owners {
            if owner.handle != 0 {
                // SAFETY: q.complete transferred this sole generation-checked
                // handle. No module queue/runtime lock crosses the export.
                if unsafe { ffi::narf_txf_free(platform::device(), owner.handle) } != 0 {
                    failed = true;
                }
            }
        }
        if failed {
            return Err(());
        }
        if packets != 0 {
            let q = self.tx.lock();
            let count_free = u64::from(packets) | (u64::from(q.free()) << 32);
            // SAFETY: COMPLETED only updates queue accounting. The lock makes
            // its free-slot sample current with concurrent enqueue/sent.
            if unsafe { ffi::narf_txq_op(self.tx_queue, 12, count_free, bytes) } < 0 {
                return Err(());
            }
        }
        // tcp_wfree may schedule a TSQ wake even without a queue stop.
        // SAFETY: no IRQ-safe lock or runtime guard is held; wake may enqueue.
        unsafe { ffi::narf_txq_op(self.tx_queue, 5, 0, 0) };
        Ok(())
    }

    async fn tx_pump(self: TcbArc<Self>) {
        loop {
            let (queued, pending) = {
                let _gate = self.tx_gate.lock().await;
                if self.dead.load(Ordering::Acquire) || self.shared.is_dead() {
                    let _ = self.tx_quiesce();
                    self.tx_cancel().await;
                    let _ = self.tx_reset(0);
                    return;
                }
                if self.tx_paused.load(Ordering::Acquire) {
                    (false, false)
                } else {
                    let batch = self.tx.lock().take_batch();
                    if !batch.is_empty() {
                        self.shared
                            .enqueue_host_tx_batch_for(
                                self.vdev_id,
                                batch.into_iter().map(|q| (q.ticket, q.frame)).collect(),
                            )
                            .await;
                    }
                    if self.tx_complete_ready().await.is_err() {
                        self.tx_fail("TX frame ownership release failed").await;
                        return;
                    }
                    let q = self.tx.lock();
                    (q.has_queued(), q.has_pending())
                }
            };
            narf_module_rt::time::yield_now().await;
            if queued {
                continue;
            }
            if pending {
                self.shared.irq.wait(self.shared.slice_ms).await;
            } else {
                self.tx_bell.wait().await;
            }
        }
    }
}

#[async_trait::async_trait]
impl super::autoconnect::KernelConnect for ModuleNetdev {
    fn name(&self) -> &str {
        "wlan"
    }
    fn connected_bssid(&self) -> Option<[u8; 6]> {
        self.connected()
    }
    fn scan_information_elements(&self, bssid: [u8; 6]) -> Option<Vec<u8>> {
        self.mac
            .try_lock()?
            .bss_table()
            .iter()
            .find(|b| b.bssid == bssid)
            .map(|b| b.ies.clone())
    }
    async fn scan(&self, req: ScanRequest) -> Result<Vec<BssInfo>, WirelessError> {
        ModuleNetdev::scan(self, req).await
    }
    async fn associate_kernel(&self, req: AssociateRequest) -> Result<(), WirelessError> {
        ModuleNetdev::associate_kernel(self, req).await
    }
}

/// Netif TX: the stack hands one Ethernet frame (borrowed for this call).
/// Short borrowed-byte admission used by both the legacy fallback and the
/// existing owned-frame ABI. Sent accounting is published before completion
/// can remove a pending owner; no completion/wake runs under this lock.
fn tx_admit(dev_token: u64, bytes: &[u8], handle: u64) -> Result<(), i32> {
    let dev = netdev().ok_or(-19)?;
    if dev_token != platform::device() || dev.dead.load(Ordering::Acquire) {
        return Err(-19);
    }
    if bytes.len() < 14 {
        return Err(-22);
    }
    let mut q = dev.tx.lock();
    let paused = dev.tx_paused.load(Ordering::Acquire);
    // SAFETY: IS_STOPPED reads this module's owned queue; it cannot reenter admission.
    let stopped = !paused && unsafe { ffi::narf_txq_op(dev.tx_queue, 0, 0, 0) } != 0;
    if paused || stopped || !q.admit(bytes, handle) {
        // SAFETY: REFUSED only updates this owned queue and schedules no wakeup.
        unsafe { ffi::narf_txq_op(dev.tx_queue, 3, 0, 0) };
        return Err(-11);
    }
    // SAFETY: SENT updates the owned queue with this admitted frame and locked free count.
    unsafe { ffi::narf_txq_op(dev.tx_queue, 11, bytes.len() as u64, u64::from(q.free())) };
    drop(q);
    dev.tx_bell.ring();
    Ok(())
}

extern "C" fn tx_callback(dev: u64, frame: *const u8, len: usize) -> i32 {
    if frame.is_null() || len == 0 {
        return -22;
    }
    // SAFETY: the legacy host lends these bytes for the call.
    tx_admit(dev, unsafe { core::slice::from_raw_parts(frame, len) }, 0)
        .map_or_else(|errno| errno, |()| 0)
}

extern "C" fn tx_frame_callback(
    dev: u64,
    q: u32,
    mode: u32,
    handle: u64,
    rec: *const u8,
    rec_len: usize,
    meta: u64,
) -> i32 {
    const COPY: u32 = 3;
    const RETURNED: i32 = 4;
    if mode < COPY && !rec.is_null() && rec_len >= 64 {
        // The host parks a separate timestamp-reference handle, even when
        // the Frame itself is returned Busy. This driver advertises no HW
        // timestamp support; release only that extra reference. The Frame
        // retains its own request throughout admission/return/free.
        let mut output = 0;
        // SAFETY: an owned-frame offer lends its complete TXF64 record.
        let record = unsafe { core::slice::from_raw_parts(rec, 64) };
        let timestamp = u64::from_le_bytes(record[56..64].try_into().unwrap());
        if timestamp != 0 {
            // SAFETY: TXF64 lends this separate timestamp reference; output is writable.
            unsafe { ffi::narf_tx_tstamp_op(dev, timestamp, 4, &mut output) };
        }
    }
    let result = (|| {
        if q != 0 || mode > COPY || rec.is_null() || meta & !4 != 0 {
            return Err(-22);
        }
        // SAFETY: the host lends either TXF64 or copied payload bytes.
        let record = unsafe { core::slice::from_raw_parts(rec, rec_len) };
        let bytes = if mode == COPY {
            record
        } else {
            let (address, len) = super::ko_tx::frame_window(record).ok_or(-22)?;
            // SAFETY: validated window of the kernel-owned Frame record.
            unsafe { core::slice::from_raw_parts(address as *const u8, len) }
        };
        tx_admit(dev, bytes, handle)
    })();
    match result {
        Ok(()) => 0,
        Err(errno) => {
            let rc = if errno == -11 { 1 } else { 2 };
            if mode == COPY {
                // offer_copy transfers a charge handle even on refusal;
                // owned frame modes instead return the original for requeue.
                if handle != 0 {
                    // SAFETY: copy mode transferred this sole charge handle on entry.
                    unsafe { ffi::narf_txf_free(dev, handle) };
                }
                rc
            } else {
                rc | RETURNED
            }
        }
    }
}

extern "C" fn tx_queue_query(dev: u64, op: u32, q: u32) -> u64 {
    let Some(netdev) = netdev() else {
        return 0;
    };
    if dev != platform::device() {
        return 0;
    }
    match op {
        0 => 1,
        1 if q == 0 => netdev.tx_queue,
        _ => 0,
    }
}
extern "C" fn tx_queue_select(_: u64, _: *const u8, _: usize, _: u32, _: u32, _: u32) -> u32 {
    0
}

/// Family-host events: queue the work on the executor and accept it; the
/// outcome is reported when it completes.
extern "C" fn event_callback(_dev: u64, event: u32, payload: *const u8, len: usize) -> i32 {
    let Some(dev) = netdev() else {
        return -19;
    };
    let expected = {
        let _admission = dev.sme.lock();
        if event != wifi::EVENT_SCAN_ABORT {
            if let Err(error) = dev.check_control() {
                return if error == WirelessError::HardwareError {
                    -19
                } else {
                    -16
                };
            }
        }
        dev.control_epoch.load(Ordering::Acquire)
    };
    let bytes = if len == 0 || payload.is_null() {
        Vec::new()
    } else {
        // SAFETY: the gate lends `len` readable bytes for the call.
        unsafe { core::slice::from_raw_parts(payload, len) }.to_vec()
    };
    match event {
        wifi::EVENT_SCAN_REQUEST => {
            let Some(req) = super::ko_policy::decode_scan_request(&bytes) else {
                return -22;
            };
            {
                let _admission = dev.sme.lock();
                if let Err(error) = dev.check_control_epoch(expected) {
                    return if error == WirelessError::HardwareError {
                        -19
                    } else {
                        -16
                    };
                }
                // Ordered before lifecycle's pause+ring: clearing a new scan
                // must never erase cancellation of an already-running scan.
                dev.scan_abort.clear();
            }
            platform::spawn(async move { scan_and_report(&dev, req, expected).await });
            0
        }
        wifi::EVENT_CONNECT => {
            let Some(req) = decode_connect(&bytes) else {
                return -22;
            };
            platform::spawn(async move {
                let (bssid, frequency) = (req.bssid, req.frequency_mhz);
                let result = match dev.resolve_bss(req, expected).await {
                    Some(req) => dev.associate_admitted(req, expected).await,
                    None => Err(WirelessError::InvalidArgs),
                };
                if let Err(e) = result {
                    log(format_args!("connect failed: {:?}", e));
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
                let _ = dev.disassociate_admitted(expected).await;
                // A disconnect while not associated still completes the
                // host's wait.
                let _ = dev.report(
                    wifi::OP_DISCONNECTED,
                    &encode_disconnected(frame::WLAN_REASON_DEAUTH_LEAVING, true),
                );
            });
            0
        }
        // cfg80211 aborted the scan (`ath11k_mac_op_cancel_hw_scan` →
        // `ath11k_scan_abort`): the running scan is dropped, which leaves
        // its lease to have the runtime loop stop the firmware scan.
        wifi::EVENT_SCAN_ABORT => {
            dev.scan_abort.ring();
            0
        }
        // nl80211 SET_POWER_SAVE → `ieee80211_set_power_mgmt` →
        // `ieee80211_recalc_ps_vif` (BSS_CHANGED_PS →
        // `ath11k_mac_vif_setup_ps`): the MAC applies it once associated
        // and authorized, and turns it off at once.
        wifi::EVENT_ADD_KEY => {
            let Some(key) = super::ko_policy::ext_sme::decode_add_key(&bytes) else {
                return -22;
            };
            dev.enqueue_ext_op(expected, move |sme, ap| {
                sme.add_key(ap, &key)?;
                Ok(ExtOp::AddKey(key))
            })
        }
        wifi::EVENT_DEL_KEY => {
            let Some((idx, pairwise, peer)) = super::ko_policy::ext_sme::decode_del_key(&bytes)
            else {
                return -22;
            };
            dev.enqueue_ext_op(expected, move |sme, ap| {
                sme.del_key(ap, idx, pairwise, peer)?;
                Ok(ExtOp::DelKey { idx, pairwise })
            })
        }
        wifi::EVENT_SET_AUTHORIZED => {
            let Some((peer, on)) = super::ko_policy::ext_sme::decode_authorized(&bytes) else {
                return -22;
            };
            dev.enqueue_ext_op(expected, move |sme, ap| {
                sme.authorize(ap, peer)?;
                Ok(ExtOp::Authorize(on))
            })
        }
        wifi::EVENT_CONTROL_PORT_TX => {
            let Some((dest, proto, no_encrypt, pdu)) =
                super::ko_policy::ext_sme::decode_control_port_tx(&bytes)
            else {
                return -22;
            };
            let mut eth = Vec::with_capacity(14 + pdu.len());
            eth.extend_from_slice(&dest);
            eth.extend_from_slice(&dev.mac_addr);
            eth.extend_from_slice(&proto.to_be_bytes());
            eth.extend_from_slice(pdu);
            dev.enqueue_ext_op(expected, move |sme, _ap| {
                sme.control_port_tx(proto)?;
                Ok(ExtOp::Tx { eth, no_encrypt })
            })
        }
        wifi::EVENT_SET_POWER_SAVE => {
            let Some(&enabled) = bytes.first() else {
                return -22;
            };
            if enabled > 1 {
                return -22;
            }
            let enabled = enabled == 1;
            {
                let _admission = dev.sme.lock();
                if let Err(error) = dev.check_control_epoch(expected) {
                    return if error == WirelessError::HardwareError {
                        -19
                    } else {
                        -16
                    };
                }
                dev.power_save.store(enabled, Ordering::Release);
            }
            platform::spawn(async move {
                let mut m = dev.mac.lock().await;
                if dev.check_control_epoch(expected).is_ok() {
                    m.set_power_save(enabled).await;
                }
            });
            0
        }
        _ => -95,
    }
}

async fn scan_and_report(dev: &ModuleNetdev, req: ScanRequest, expected: u64) {
    let status = match dev.scan_admitted(req, expected).await {
        Ok(results) => {
            let table: Vec<(BssInfo, Vec<u8>)> = {
                let ies = |b: [u8; 6]| {
                    super::autoconnect::KernelConnect::scan_information_elements(dev, b)
                };
                results
                    .into_iter()
                    .map(|b| {
                        let i = ies(b.bssid).unwrap_or_default();
                        (b, i)
                    })
                    .collect()
            };
            for (bss, ies) in table {
                let _ = dev.report(wifi::OP_SCAN_RESULT, &encode_scan_result(&bss, &ies));
            }
            0i32
        }
        Err(WirelessError::Busy) => -16,
        // An aborted (or timed-out) scan; the host ignores a SCAN_DONE for a
        // scan it aborted.
        Err(WirelessError::Timeout) => -110,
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

fn encode_scan_result(bss: &BssInfo, ies: &[u8]) -> Vec<u8> {
    let ssid = &bss.ssid[..bss.ssid.len().min(32)];
    let ies = &ies[..ies.len().min(2048)];
    let mut out = Vec::with_capacity(20 + ssid.len() + ies.len());
    out.extend_from_slice(&bss.bssid);
    out.push(bss.channel.min(255) as u8);
    out.push(security_wire(bss.security));
    out.extend_from_slice(&bss.frequency_mhz.to_le_bytes());
    out.push(bss.rssi as u8);
    out.push(0);
    out.push(ssid.len() as u8);
    out.push(0);
    out.extend_from_slice(&(ies.len() as u16).to_le_bytes());
    out.extend_from_slice(ssid);
    out.extend_from_slice(ies);
    out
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
        wifi::SECURITY_EXTERNAL => {
            SecurityConfig::External(super::ko_policy::ext_sme::decode_external_security(secret)?)
        }
        _ => return None,
    };
    Some(AssociateRequest {
        bssid,
        ssid,
        frequency_mhz,
        channel: frame::freq_to_channel(frequency_mhz),
        security,
        ie,
    })
}

/// `REGISTER_WIPHY` from the MAC's channel table and capabilities (the
/// built-in `RadioInfo::from_mac`, station subset).
fn encode_register_wiphy(ifindex: u32, mac_addr: [u8; 6], m: &PciMac) -> Vec<u8> {
    let (mut b2, mut b5, mut b6) = (Vec::new(), Vec::new(), Vec::new());
    for c in m.wiphy().iter() {
        if c.flags & chan_flag::DISABLED != 0 {
            continue;
        }
        let ch = frame::freq_to_channel(c.center_freq);
        if ch == 0 || ch > 233 {
            continue;
        }
        let list = match freq_band(c.center_freq) {
            Band::Ghz2 => &mut b2,
            Band::Ghz5 => &mut b5,
            Band::Ghz6 => &mut b6,
        };
        if list.len() < 64 && !list.contains(&(ch as u8)) {
            list.push(ch as u8);
        }
    }
    let own = m.own_caps();
    let mut hw = 0u8;
    if own.ht_2g.ht_supported || own.ht_5g.ht_supported {
        hw |= 1;
    }
    if own.vht_5g.vht_supported {
        hw |= 2;
    }
    if m.own_he(Band::Ghz2).is_some()
        || m.own_he(Band::Ghz5).is_some()
        || m.own_he(Band::Ghz6).is_some()
    {
        hw |= 4;
    }
    // ath11k's `cipher_suites[]`, the built-in netdev's list too.
    let ciphers = super::mac::CIPHER_SUITES;
    let bands: Vec<(u32, &Vec<u8>)> = [(2412u32, &b2), (5180, &b5), (5955, &b6)]
        .into_iter()
        .filter(|(_, list)| !list.is_empty())
        .collect();
    let mut out = Vec::new();
    out.extend_from_slice(&ifindex.to_le_bytes());
    out.extend_from_slice(&mac_addr);
    out.extend_from_slice(&1u32.to_le_bytes()); // STATION
    out.push(hw);
    out.push(ciphers.len() as u8);
    out.push(bands.len() as u8);
    // `ath11k_mac_register` sets SUPPORTS_PS / SUPPORTS_DYNAMIC_PS
    // (mac.c:10508-10509); station power save itself is gated on
    // `supports_sta_ps`, true for WCN6855.
    // The userspace supplicant path the built-in netdev carries through
    // `mac/ext.rs` (`supports_external_supplicant`).
    let mut flags = wifi::FLAG_PSK_OFFLOAD
        | wifi::FLAG_SAE_OFFLOAD
        | wifi::FLAG_REPORTS_DISCONNECT
        | wifi::FLAG_POWER_SAVE
        | wifi::FLAG_EXTERNAL_SME
        | narf_wireless::module_wire::FLAG_EXTENDED;
    // `ath11k_mac_register`: NL80211_FEATURE_SCAN_RANDOM_MAC_ADDR when the
    // firmware has WMI_TLV_SERVICE_SPOOF_MAC_SUPPORT.
    if m.supports_scan_random_mac() {
        flags |= wifi::FLAG_SCAN_RANDOM_MAC;
    }
    out.push(flags);
    out.push(16); // max scan SSIDs (the built-in netdev's)
    out.push(0);
    out.extend_from_slice(&512u16.to_le_bytes());
    for c in ciphers {
        out.extend_from_slice(&c.to_le_bytes());
    }
    for (freq, list) in bands {
        out.extend_from_slice(&freq.to_le_bytes());
        out.push(list.len() as u8);
        out.push(0);
        out.extend_from_slice(list);
    }
    out.extend_from_slice(&narf_wireless::module_wire::ext::STATION_STATS.to_le_bytes());
    out
}

/// Publish the PCI radio's netdev and wiphy (the module build's
/// `iface::register_pci`): session, netdev, wiphy, then the runtime loop,
/// the TX pump and, if `ath11k.ssid=` / `ath11k.scan=` were given, the
/// autoconnect. Returns the name used in logs.
pub fn register_pci_module(
    shared: Arc<PciShared>,
    mac: alloc::boxed::Box<PciMac>,
    mac_addr: [u8; 6],
    vdev_id: u32,
) -> String {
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
        return String::from("wlan?");
    }
    let mut ifindex = 0u32;
    // SAFETY: `mac_addr` names six readable bytes; `tx_callback` is a valid
    // extern "C" fn in this image; `ifindex` is a live local.
    let rc = unsafe {
        ffi::narf_netif_register_with_context(
            dev_token,
            mac_addr.as_ptr(),
            tx_callback as usize,
            &mut ifindex,
        )
    };
    if rc != 0 {
        log(format_args!("netdev registration refused ({rc})"));
        return String::from("wlan?");
    }
    // SAFETY: existing generic TX queue ABI, one descriptor per copied skb.
    let tx_queue = unsafe { ffi::narf_txq_create(super::ko_tx::RING_LEN, 1) };
    if tx_queue == 0 {
        return String::from("wlan?");
    }
    let wiphy = encode_register_wiphy(ifindex, mac_addr, &mac);
    let dev = TcbArc::new(ModuleNetdev {
        mac_addr,
        vdev_id,
        ifindex,
        session,
        shared,
        mac: Mutex::new(*mac),
        bssid: AtomicU64::new(0),
        frequency: AtomicU32::new(0),
        up: AtomicBool::new(false),
        dead: AtomicBool::new(false),
        suspended: AtomicBool::new(false),
        control_paused: AtomicBool::new(false),
        control_epoch: AtomicU64::new(0),
        reopen: AtomicBool::new(false),
        tx: IrqSafeSpinLock::new(super::ko_tx::CopyTx::new()),
        tx_queue,
        tx_gate: Mutex::new(()),
        tx_paused: AtomicBool::new(false),
        tx_bell: super::ko_policy::Doorbell::new(),
        scan_abort: super::ko_policy::Doorbell::new(),
        power_save: AtomicBool::new(true),
        sme: IrqSafeSpinLock::new(super::ko_policy::ext_sme::StationSme::default()),
        ext_ops: IrqSafeSpinLock::new(VecDeque::new()),
        last_scan: IrqSafeSpinLock::new((Vec::new(), 0)),
    });
    *NETDEV.lock() = Some(dev.clone());
    // SAFETY: callbacks remain mapped for this module's lifetime. Existing
    // ABI flags choose the picked queue and lend copy-mode bytes/charge.
    let mut rc = unsafe {
        ffi::narf_netif_set_tx_frame_callback(dev_token, ifindex, tx_frame_callback as usize)
    };
    if rc == 0 {
        // SAFETY: this registered netdev owns the queue; callbacks remain mapped.
        rc = unsafe {
            ffi::narf_netif_set_tx_backpressure(
                dev_token,
                ifindex,
                tx_queue_query as usize,
                tx_queue_select as usize,
                3,
            )
        };
    }
    if rc != 0 {
        dev.dead.store(true, Ordering::Release);
        *NETDEV.lock() = None;
        // SAFETY: registration failed; no published module producer retains this queue.
        unsafe { ffi::narf_txq_release(tx_queue) };
        log(format_args!("TX ownership registration refused ({rc})"));
        return String::from("wlan?");
    }
    let rc = dev.report(wifi::OP_REGISTER_WIPHY, &wiphy);
    if rc != 0 {
        log(format_args!("wiphy registration refused ({rc})"));
    }
    *NETDEV.lock() = Some(dev.clone());
    let d = dev.clone();
    let initial_epoch = dev.control_epoch.load(Ordering::Acquire);
    platform::spawn(async move {
        // Like `ip link set wlan0 up`: open the station now (the module has
        // no IFF_UP event), then service the radio.
        {
            let mut m = d.mac.lock().await;
            if d.check_control_epoch(initial_epoch).is_ok() {
                let _ = d.ensure_open(&mut m).await;
            }
        }
        d.run().await;
    });
    platform::spawn(dev.clone().run_data());
    platform::spawn(dev.clone().tx_pump());
    platform::spawn(dev.clone().station_reports());
    match super::autoconnect::parse_params() {
        Ok(Some(cfg)) => {
            log(format_args!("autoconnect {:?}", cfg));
            platform::spawn(super::autoconnect::run(dev, cfg));
        }
        Ok(None) => {}
        Err(e) => log(format_args!("ignoring ath11k.* parameters: {:?}", e)),
    }
    alloc::format!("wlan (ifindex {ifindex})")
}

/// The device PM callback's suspend/resume state (`pci_kabi.rs` registers
/// the callback with `narf_register_device_pm`).
static PM: super::ko_policy::PolledPm = super::ko_policy::PolledPm::new();

/// `narf_register_device_pm` events for the bound radio. Suspend and resume
/// run on the executor and are polled ([`super::ko_policy::PolledPm`]).
/// Before the netdev exists (firmware still booting) there is nothing to
/// suspend, as Linux's `ath11k_core_continue_suspend_resume` returns 0
/// while `ab->pdevs[0].ar` is unset (core.c:1138-1153).
pub fn device_pm(event: u32, _target: u32) -> i32 {
    use super::ko_policy::pm;
    match event {
        pm::SUSPEND | pm::RESUME => {
            let Some(dev) = netdev() else {
                return 0;
            };
            let rc = PM.poll(event, || {
                platform::spawn(async move {
                    let r = if event == pm::SUSPEND {
                        dev.system_suspend().await
                    } else {
                        dev.system_resume().await
                    };
                    // The runtime's errnos are positive; the KABI's negative.
                    PM.finish(event, r.map_or_else(|e| -e.abs(), |()| 0));
                })
            });
            if rc == pm::IN_PROGRESS {
                let _ = platform::EXEC.run();
            }
            rc
        }
        pm::SHUTDOWN => {
            super::pci::shutdown();
            0
        }
        _ => -22,
    }
}

/// How long shutdown and removal drive the executor for the power-down
/// before falling back to the register-only reset. MHI's graceful power
/// down polls RESET / READY for up to the controller timeout; a device that
/// stops answering must not hold reboot or `rmmod` forever.
const POWER_DOWN_BUDGET_MS: u64 = 10_000;

/// Run [`ModuleNetdev::power_down`] to completion from a synchronous
/// upcall (module exit or the kernel's shutdown hook, where nothing else
/// may run the executor for us). `true` when the device was powered down
/// in time.
fn power_down_sync(dev: TcbArc<ModuleNetdev>, deinit: bool) -> bool {
    let done = Arc::new(AtomicU32::new(0));
    let flag = done.clone();
    platform::spawn(async move {
        let powered = dev.power_down(deinit).await;
        flag.store(if powered { 1 } else { 2 }, Ordering::Release);
    });
    platform::run_until(|| done.load(Ordering::Acquire) != 0, POWER_DOWN_BUDGET_MS)
        && done.load(Ordering::Acquire) == 1
}

/// Linux `ath11k_pci_shutdown` (pci.c:1207-1214): the radio into reset
/// before reboot or power-off. `true` when the runtime powered it down; the
/// caller resets it by register otherwise.
pub fn shutdown_netdev() -> bool {
    netdev().is_some_and(|dev| power_down_sync(dev, false))
}

/// Linux `ath11k_pci_remove` (pci.c:1173-1205) on module exit:
/// `ath11k_core_deinit` and the HIF power-down, so unload leaves the device
/// in reset rather than only with bus mastering off. `true` when the
/// runtime powered it down; the caller resets it by register otherwise.
pub fn remove_netdev() -> bool {
    let dev = NETDEV.lock().take();
    dev.is_some_and(|dev| power_down_sync(dev, true))
}
