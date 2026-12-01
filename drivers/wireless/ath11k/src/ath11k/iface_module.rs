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

/// Frames the TX pump hands the TXQs per runtime step (`NAPI_POLL_WEIGHT`).
const TX_BATCH: usize = 64;
/// TX frames queued between the stack and the pump.
const TX_QUEUE_MAX: usize = 512;
const ENOBUFS: i32 = -105;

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
    /// The station was open when system suspend closed it; resume reopens
    /// it (`ieee80211_reconfig` for an interface still IFF_UP).
    reopen: AtomicBool,
    tx: IrqSafeSpinLock<VecDeque<Vec<u8>>>,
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
static NETDEV: IrqSafeSpinLock<Option<Arc<ModuleNetdev>>> = IrqSafeSpinLock::new(None);

fn netdev() -> Option<Arc<ModuleNetdev>> {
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
        self.ext_ops.lock().clear();
        self.sme.lock().reset(None);
        let was = self.up.swap(false, Ordering::AcqRel);
        self.bssid.store(0, Ordering::Release);
        self.frequency.store(0, Ordering::Release);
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
        if self.shared.is_dead() || self.dead.load(Ordering::Acquire) {
            return Err(WirelessError::HardwareError);
        }
        let mut lease =
            ScanLease::acquire(self.shared.clone(), self.vdev_id).ok_or(WirelessError::Busy)?;
        let scan = async {
            let mut m = self.mac.lock().await;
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
        if self.shared.is_dead() || self.dead.load(Ordering::Acquire) {
            return Err(WirelessError::HardwareError);
        }
        let mut m = self.mac.lock().await;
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
        self.ext_ops.lock().clear();
        self.sme.lock().reset(match &req.security {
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
        let mut m = self.mac.lock().await;
        if m.link().is_some() {
            self.shared.flush_queues_for(self.vdev_id, true).await;
        }
        let r = m.disassociate().await;
        let why = m.take_disconnect();
        drop(m);
        self.link_down(why);
        r
    }

    /// A `CONNECT` that left the BSS to the driver (all-zero BSSID, or no
    /// frequency): cfg80211's `cfg80211_get_conn_bss` over the module's
    /// last scan when it is fresh enough, else after a scan for the SSID
    /// (`cfg80211_conn_scan`), restricted to the requested frequency when
    /// one was given ([`super::ko_policy::select_bss`]). A BSSID with no
    /// frequency takes the frequency it was last seen on.
    async fn resolve_bss(&self, mut req: AssociateRequest) -> Option<AssociateRequest> {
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
                let results = self.scan(scan).await.ok()?;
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
    async fn run_ext_ops(&self, m: &mut PciMac) {
        loop {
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

    /// One pass of the runtime loop (the built-in `service_once`, station
    /// subset): RX delivery, firmware notices, MAC housekeeping, link loss.
    pub async fn service_once(&self) -> usize {
        if self.shared.take_scan_cancel(self.vdev_id) {
            let mut m = self.mac.lock().await;
            m.cancel_scan().await;
            drop(m);
            self.shared.release_scan(self.vdev_id);
        }
        let frames = self.shared.take_rx_for(self.vdev_id).await;
        let n = self.deliver(frames);
        if let Some(notice) = self.shared.take_fw_notice().await {
            self.recover(notice).await;
            return n;
        }
        if let Some(mut m) = self.mac.try_lock() {
            self.run_ext_ops(&mut m).await;
            let loss = m.poll().await;
            let ctrl = m.take_control_port_rx();
            if !ctrl.is_empty() {
                self.deliver_control_port(ctrl);
            }
            let linked = m.connected_bssid();
            let scan_idle = m.scan_state() == super::mac::ScanState::Idle;
            let why = if linked.is_none() {
                m.take_disconnect()
            } else {
                None
            };
            drop(m);
            if loss.is_some() {
                self.shared.lock().await.purge_txqs_for(self.vdev_id);
            }
            if scan_idle && self.shared.owns_scan(self.vdev_id) {
                self.shared.release_scan(self.vdev_id);
            }
            if linked.is_none() && self.link_up() {
                self.link_down(why);
            }
        }
        n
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
    async fn recover(&self, notice: FwNotice) -> bool {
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
                    self.give_up("firmware recovery failed");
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
            self.give_up("reopening the station after recovery failed");
            return false;
        }
        super::future_heap::build(|| self.shared.reconfig_complete()).await;
        let bssid = self.connected().unwrap_or([0; 6]);
        if let Some(why) = super::ko_policy::restart_disconnect(self.link_up(), bssid) {
            self.link_down(Some(why));
        }
        platform::diag::note_wifi_recovered();
        true
    }

    /// A recovery failed: the radio is gone until the module is reloaded.
    fn give_up(&self, why: &str) {
        log(format_args!(
            "{why}; the radio is down until the module is reloaded"
        ));
        self.dead.store(true, Ordering::Release);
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
            g.drop_vdev_mgmt(self.vdev_id);
            if let Some(vdev) = g.vdev_mut(self.vdev_id) {
                vdev.link.vif = None;
                let pending: Vec<u32> = vdev.ack_frames.ids().collect();
                for id in pending {
                    vdev.ack_frames.remove(id);
                    vdev.ack_status
                        .push_back((id, super::txq::TxStatus::DROPPED));
                }
            }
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
            return Err(errno);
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
        if !self.suspended.swap(false, Ordering::AcqRel) {
            return Ok(());
        }
        let dev =
            match super::future_heap::build(|| self.shared.resume_after_system_suspend()).await {
                Ok(dev) => dev,
                Err(e) => {
                    self.give_up("firmware restart after resume failed");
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
            self.give_up("reopening the station after resume failed");
            return Err(super::runtime::EIO);
        }
        super::future_heap::build(|| self.shared.reconfig_complete()).await;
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
        self.dead.store(true, Ordering::Release);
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

    /// The runtime loop task.
    async fn run(self: Arc<Self>) {
        loop {
            self.service_once().await;
            if self.shared.is_dead() || self.dead.load(Ordering::Acquire) {
                return;
            }
            self.shared.irq.wait(self.shared.slice_ms).await;
        }
    }

    /// The TX pump: frames the stack queued → the runtime's per-AC TXQs,
    /// at most [`TX_BATCH`] per step. With nothing queued it parks on the
    /// doorbell [`tx_callback`] rings (dp audit F12: it used to re-arm a
    /// 1 ms sleep forever).
    async fn tx_pump(self: Arc<Self>) {
        loop {
            if self.dead.load(Ordering::Acquire) {
                return;
            }
            let batch: Vec<(Vec<u8>, bool, bool)> = {
                let mut q = self.tx.lock();
                let n = q.len().min(TX_BATCH);
                q.drain(..n).map(|f| (f, false, false)).collect()
            };
            if batch.is_empty() {
                self.tx_bell.wait().await;
                continue;
            }
            if !self.link_up() {
                continue;
            }
            let _ = self
                .shared
                .tx_frames_with_flags_for(self.vdev_id, batch)
                .await;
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
extern "C" fn tx_callback(_dev: u64, frame: *const u8, len: usize) -> i32 {
    let Some(dev) = netdev() else {
        return -19;
    };
    if frame.is_null() || len < 14 || !dev.link_up() {
        return ENOBUFS;
    }
    // SAFETY: the bridge lends `len` readable bytes for the call.
    let bytes = unsafe { core::slice::from_raw_parts(frame, len) }.to_vec();
    let mut q = dev.tx.lock();
    if q.len() >= TX_QUEUE_MAX {
        return ENOBUFS;
    }
    q.push_back(bytes);
    drop(q);
    dev.tx_bell.ring();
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
            let Some(req) = super::ko_policy::decode_scan_request(&bytes) else {
                return -22;
            };
            // A SCAN_ABORT after this request is for this scan.
            dev.scan_abort.clear();
            platform::spawn(async move { scan_and_report(&dev, req).await });
            0
        }
        wifi::EVENT_CONNECT => {
            let Some(req) = decode_connect(&bytes) else {
                return -22;
            };
            platform::spawn(async move {
                let (bssid, frequency) = (req.bssid, req.frequency_mhz);
                let result = match dev.resolve_bss(req).await {
                    Some(req) => dev.associate_kernel(req).await,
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
                let _ = dev.disassociate().await;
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
            let ap = dev.connected();
            if let Err(errno) = dev.sme.lock().add_key(ap, &key) {
                return -errno;
            }
            dev.ext_ops.lock().push_back(ExtOp::AddKey(key));
            0
        }
        wifi::EVENT_DEL_KEY => {
            let Some((idx, pairwise, peer)) = super::ko_policy::ext_sme::decode_del_key(&bytes)
            else {
                return -22;
            };
            let ap = dev.connected();
            if let Err(errno) = dev.sme.lock().del_key(ap, idx, pairwise, peer) {
                return -errno;
            }
            dev.ext_ops
                .lock()
                .push_back(ExtOp::DelKey { idx, pairwise });
            0
        }
        wifi::EVENT_SET_AUTHORIZED => {
            let Some((peer, on)) = super::ko_policy::ext_sme::decode_authorized(&bytes) else {
                return -22;
            };
            if let Err(errno) = dev.sme.lock().authorize(dev.connected(), peer) {
                return -errno;
            }
            dev.ext_ops.lock().push_back(ExtOp::Authorize(on));
            0
        }
        wifi::EVENT_CONTROL_PORT_TX => {
            let Some((dest, proto, no_encrypt, pdu)) =
                super::ko_policy::ext_sme::decode_control_port_tx(&bytes)
            else {
                return -22;
            };
            if let Err(errno) = dev.sme.lock().control_port_tx(proto) {
                return -errno;
            }
            let mut eth = Vec::with_capacity(14 + pdu.len());
            eth.extend_from_slice(&dest);
            eth.extend_from_slice(&dev.mac_addr);
            eth.extend_from_slice(&proto.to_be_bytes());
            eth.extend_from_slice(pdu);
            dev.ext_ops.lock().push_back(ExtOp::Tx { eth, no_encrypt });
            0
        }
        wifi::EVENT_SET_POWER_SAVE => {
            let Some(&enabled) = bytes.first() else {
                return -22;
            };
            if enabled > 1 {
                return -22;
            }
            let enabled = enabled == 1;
            dev.power_save.store(enabled, Ordering::Release);
            platform::spawn(async move {
                dev.mac.lock().await.set_power_save(enabled).await;
            });
            0
        }
        _ => -95,
    }
}

async fn scan_and_report(dev: &ModuleNetdev, req: ScanRequest) {
    let status = match dev.scan(req).await {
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
    // `ath11k_mac_register`'s suites the host recognises (TKIP left out:
    // the host advertises at most eight, and TKIP is the one to drop).
    let ciphers = [
        narf_wireless::CIPHER_SUITE_CCMP,
        narf_wireless::CIPHER_SUITE_GCMP,
        narf_wireless::CIPHER_SUITE_CCMP_256,
        narf_wireless::CIPHER_SUITE_GCMP_256,
        narf_wireless::CIPHER_SUITE_AES_CMAC,
        narf_wireless::CIPHER_SUITE_BIP_CMAC_256,
        narf_wireless::CIPHER_SUITE_BIP_GMAC_128,
        narf_wireless::CIPHER_SUITE_BIP_GMAC_256,
    ];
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
        | wifi::FLAG_EXTERNAL_SME;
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
    out
}

/// Publish the PCI radio's netdev and wiphy (the module build's
/// `iface::register_pci`): session, netdev, wiphy, then the runtime loop,
/// the TX pump and, if `ath11k.ssid=` / `ath11k.scan=` were given, the
/// autoconnect. Returns the name used in logs.
pub fn register_pci_module(
    shared: Arc<PciShared>,
    mac: PciMac,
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
    let wiphy = encode_register_wiphy(ifindex, mac_addr, &mac);
    let dev = Arc::new(ModuleNetdev {
        mac_addr,
        vdev_id,
        ifindex,
        session,
        shared,
        mac: Mutex::new(mac),
        bssid: AtomicU64::new(0),
        frequency: AtomicU32::new(0),
        up: AtomicBool::new(false),
        dead: AtomicBool::new(false),
        suspended: AtomicBool::new(false),
        reopen: AtomicBool::new(false),
        tx: IrqSafeSpinLock::new(VecDeque::new()),
        tx_bell: super::ko_policy::Doorbell::new(),
        scan_abort: super::ko_policy::Doorbell::new(),
        power_save: AtomicBool::new(true),
        sme: IrqSafeSpinLock::new(super::ko_policy::ext_sme::StationSme::default()),
        ext_ops: IrqSafeSpinLock::new(VecDeque::new()),
        last_scan: IrqSafeSpinLock::new((Vec::new(), 0)),
    });
    let rc = dev.report(wifi::OP_REGISTER_WIPHY, &wiphy);
    if rc != 0 {
        log(format_args!("wiphy registration refused ({rc})"));
    }
    *NETDEV.lock() = Some(dev.clone());
    let d = dev.clone();
    platform::spawn(async move {
        // Like `ip link set wlan0 up`: open the station now (the module has
        // no IFF_UP event), then service the radio.
        {
            let mut m = d.mac.lock().await;
            let _ = d.ensure_open(&mut m).await;
        }
        d.run().await;
    });
    platform::spawn(dev.clone().tx_pump());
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
fn power_down_sync(dev: Arc<ModuleNetdev>, deinit: bool) -> bool {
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
