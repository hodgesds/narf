// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! The module build's station netdev and wiphy (`iwlwifi.ko`).
//!
//! Built in, `device::Device` is the MLD station: a `WirelessNetIface` with
//! frame rings, scan, association, the in-driver WPA2/WPA3 supplicant, AP and
//! P2P roles, scheduled scan and system PM. A module reaches the network
//! stack only through the netif bridge and the `WIFI` family host
//! (`wireless/src/module_host.rs`, version 2), so this is `Device`'s station
//! subset over the same transport ([`Hardware`]) and the same station
//! ([`Connection`]), step for step:
//!
//! - **netdev** — `narf_netif_register_with_context` (the bridge names it
//!   `wlan%d` because the device has a wireless session); TX frames arrive in
//!   [`tx_callback`] and are queued to the station's data queues, RX goes out
//!   through `narf_netif_rx`.
//! - **wiphy** — `REGISTER_WIPHY` advertises the NVM's channels (6 GHz when
//!   the firmware reports band-in-RX and HE), HT/VHT/HE/EHT from the NVM SKU,
//!   CCMP, and the in-driver SME (`PSK_OFFLOAD | SAE_OFFLOAD |
//!   REPORTS_DISCONNECT`).
//! - **scan** — `SCAN_REQUEST` runs `Device::scan`'s firmware jobs: the
//!   legacy bands, then the 6 GHz RNR plan; active (probe requests at the
//!   regulatory TX ceiling) when the request asks for it and a regulatory
//!   domain is installed, passive otherwise. Results carry their IEs.
//! - **connect** — `CONNECT` runs `Device::associate_links` for one link:
//!   the policy transaction, `Connection::associate_links_in_domain` (open,
//!   WPA2-PSK from the PMK, or WPA3-SAE from the password, with 802.11w), the
//!   station policy fence, then carrier and `CONNECT_RESULT`. A `CONNECT`
//!   without a BSSID takes the strongest matching network of the last scan.
//! - **service** — `Device::step`'s station branch: RX through
//!   `receive_packet_checked` and the reorder timer, EAPOL rekeying and BA
//!   aggregation maintenance, TX publication with queue credit, beacon-loss
//!   and policy-loss detection (reported as `DISCONNECTED`), and a transport
//!   stop with firmware restart before the next operation on any failure.
//! - **disconnect** — `DISCONNECT` runs `Device::close_locked`.
//! - **roam** — `ROAM` (`ext::ROAM`) runs `Device::roam`: leave the current
//!   AP, then reassociate to another BSS of the last scan with `roam_from`.
//! - **system sleep** (`module/system_pm.rs`) — `Device::system_suspend` /
//!   `system_resume`: an associated station with a WoWLAN configuration
//!   enters D3 (`mld_wowlan_device.rs`'s branches, module `wowlan.rs`), an
//!   idle one with `nd_config` runs net-detect (`module/net_detect.rs`);
//!   otherwise leave the BSS, stop the transport, restart the firmware on
//!   resume.
//! - **station extensions** (`module/station_ext.rs`) — CQM, channel
//!   switch and Michael MIC failure events, station statistics and survey,
//!   the user TX power, as the built-in service step raises and applies
//!   them.
//! - **scheduled scan** (`module/scheduled.rs`) — `sc_scheduled.rs`'s
//!   firmware owner for an idle station (`ext::SCHED_SCAN`): START/STOP
//!   events, the match/complete notifications reported as results and
//!   stops.
//! - **monitor** (`module/monitor.rs`) — `monitor_device.rs`'s down-only
//!   role switch and channel, and on administrative UP the
//!   `monitor_session` listener with its captures published to AF_PACKET
//!   and, when its emission program is installed, radiotap injection
//!   through the KABI monitor-TX hook onto the monitor station queue.
//!
//! Not carried (built-in only): AP, P2P and virtual
//! interfaces; the scheduled scan beside an association; MLO (the v2
//! `CONNECT` has no MLO request); checksum offload (the bridge carries no
//! frame metadata); BIOS SAR/PPAG (`module/platform_power.rs`).

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use narf_wireless::scan::{BssSecurity, ColocatedAp};
use narf_wireless::{BssInfo, ScanRequest, SchedScanRequest, WirelessError};

use super::super::connection::wowlan::Handoff;
use super::super::connection::{AuthMethod, Beacon, Connection};
use super::super::mld_d3;
use super::super::mld_policy::{self, Fence};
use super::super::native_band::{Band, Channel};
use super::super::progress::{PendingTx, Transmit};
use super::super::runtime::Hardware;
use super::super::{
    boot_context, ht_vht, mld_start, mlme, monitor_session, monitor_wire, parse_ucode, scan_api,
    six_ghz_scan, station_api,
};
use super::kernel::narf_console::Writer;
use super::kernel::narf_lib::mutex::Mutex;
use super::kernel::narf_lib::sync::IrqSafeSpinLock;
use super::kernel::narf_time;
use super::monitor;
use super::regulatory;
use super::scheduled;
use super::station_ext;
use super::wowlan;

#[path = "net_detect.rs"]
mod net_detect;

/// KABI exports the netdev glue calls.
pub(super) mod ffi {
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
pub(super) mod wifi {
    pub const FAMILY: u32 = 0x7769_6669;
    pub const VERSION: u32 = 2;
    pub const OP_REGISTER_WIPHY: u32 = 0x01;
    pub const OP_SCAN_RESULT: u32 = 0x02;
    pub const OP_SCAN_DONE: u32 = 0x03;
    pub const OP_CONNECT_RESULT: u32 = 0x04;
    pub const OP_DISCONNECTED: u32 = 0x05;
    /// Received control-port frame (`FLAG_EXTERNAL_SME` only).
    pub const OP_CONTROL_PORT_RX: u32 = 0x06;
    pub const EVENT_SCAN_REQUEST: u32 = 0x01;
    pub const EVENT_CONNECT: u32 = 0x02;
    pub const EVENT_DISCONNECT: u32 = 0x03;
    pub const EVENT_SCAN_ABORT: u32 = 0x04;
    pub const EVENT_SET_POWER_SAVE: u32 = 0x07;
    pub const EVENT_ADD_KEY: u32 = 0x08;
    pub const EVENT_DEL_KEY: u32 = 0x09;
    pub const EVENT_SET_AUTHORIZED: u32 = 0x0a;
    pub const EVENT_CONTROL_PORT_TX: u32 = 0x0b;
    pub const FLAG_PSK_OFFLOAD: u8 = 0x01;
    pub const FLAG_SAE_OFFLOAD: u8 = 0x02;
    pub const FLAG_REPORTS_DISCONNECT: u8 = 0x04;
    /// `SUPPORTS_PS`: the host serves SET/GET_POWER_SAVE (default on).
    pub const FLAG_POWER_SAVE: u8 = 0x10;
    /// A `CONNECT` without a module handshake (external supplicant): keys,
    /// authorization and control-port frames arrive as events.
    pub const FLAG_EXTERNAL_SME: u8 = 0x20;
    pub const SECURITY_OPEN: u8 = 0;
    pub const SECURITY_PSK: u8 = 1;
    pub const SECURITY_SAE: u8 = 2;
    pub const SECURITY_EXTERNAL: u8 = 3;
    /// `WirelessModes::STATION`.
    pub const MODE_STATION: u32 = 1;
    /// IEEE 802.11 status: unspecified failure.
    pub const STATUS_UNSPECIFIED_FAILURE: u16 = 1;
    /// IEEE 802.11 reasons: unspecified; leaving.
    pub const REASON_UNSPECIFIED: u16 = 1;
    pub const REASON_DEAUTH_LEAVING: u16 = 3;
    /// Host limits (`module_host.rs`).
    pub const MAX_SCAN_SSIDS: u8 = 16;
    pub const MAX_SCAN_IE_LEN: u16 = 512;
    pub const MAX_CHANNELS_PER_BAND: usize = 64;
}

const ENOBUFS: i32 = -105;
const ECANCELED: i32 = -125;
const EBUSY: i32 = -16;
const EIO: i32 = -5;
const EINVAL: i32 = -22;
const ENODEV: i32 = -19;
const EOPNOTSUPP: i32 = -95;
/// The built-in scan job's bound (`Device::scan`).
const SCAN_TIMEOUT_MS: u64 = 15_000;
/// Results and beacon records kept per scan (the built-in's, and the host's).
const SCAN_RESULTS_MAX: usize = 256;
/// Received frames handled per service step (`Device::step_owned`).
const RECEIVE_BUDGET: usize = 64;
/// Frames queued between the stack and the station.
const TX_QUEUE_MAX: usize = 512;
/// The built-in beacon-loss bound (`Device::step_owned`): 10 s.
const BEACON_LOSS_NS: u64 = 10_000_000_000;
/// How often the service re-reads the kernel's regulatory domain.
const REGULATORY_REFRESH_NS: u64 = 1_000_000_000;

/// The executable and the PNVM the transport booted, retained for a restart
/// (`Device::recover`).
pub(crate) struct Firmware {
    pub executable: Vec<u8>,
    pub pnvm: Option<Vec<u8>>,
}

/// The station state, serialized like the built-in `Device`'s.
struct State {
    hardware: Hardware,
    /// The last scan's beacons: association needs the exact record.
    beacons: Vec<Beacon>,
    connection: Option<Connection>,
    eapol: VecDeque<Vec<u8>>,
    /// The next frame to publish, kept across a lack of queue credit.
    pending: Option<PendingTx<Vec<u8>>>,
    /// The last firmware job failed: restart before the next one.
    needs_reset: bool,
    /// The transport stop after a failure already ran.
    stop_completed: bool,
    /// The running monitor listener (`monitor_device.rs`).
    monitor: Option<Box<monitor_session::Session>>,
    /// The running scheduled scan (`sc_scheduled.rs`'s owner).
    scheduled: Option<Box<scheduled::Owner>>,
    /// The net-detect scan firmware runs in D3 (`Host::net_detect` built in).
    net_detect: Option<Box<super::super::mld_net_detect_d3::NetDetect>>,
}

impl State {
    fn clear_transmit(&mut self, queue: &IrqSafeSpinLock<VecDeque<Vec<u8>>>) {
        self.pending = None;
        queue.lock().clear();
    }
}

/// One bound radio (module build).
struct Radio {
    mac: [u8; 6],
    ifindex: u32,
    session: u64,
    channels: Vec<u8>,
    six_channels: Vec<Channel>,
    tx_chains: u32,
    rx_chains: u32,
    phy: ht_vht::Local,
    firmware: Firmware,
    state: Mutex<State>,
    policy: mld_policy::Source,
    /// The association's regulatory fence, checked at every publication.
    policy_fence: IrqSafeSpinLock<Option<Fence>>,
    /// Carrier: the association is complete and its port authorized.
    up: AtomicBool,
    /// bit 63 = associated, low 48 bits = BSSID (LE).
    bssid: AtomicU64,
    /// A transport stop could not prove DMA stopped, or a restart failed:
    /// the radio stays down until the module is reloaded.
    dead: AtomicBool,
    /// The host aborted the running scan.
    abort: AtomicBool,
    /// System sleep stopped the transport (system_pm.rs); scan and connect
    /// wait for resume.
    suspended: AtomicBool,
    /// `wdev->ps` from the host's SET_POWER_SAVE (ps.rs).
    power_save: AtomicBool,
    /// External-supplicant key/port/control-port requests (external_sme.rs).
    external: Box<super::super::external_sme::Requests>,
    /// The host's CQM and TX power requests (station_ext.rs).
    ext: Box<station_ext::Settings>,
    /// `wiphy->wowlan` (`Device::wowlan_admit`) and the WoWLAN host state.
    wowlan_api: Option<mld_d3::Api>,
    wowlan: Box<wowlan::Host>,
    /// What the last D3 entry handed firmware (`Host::handoff` built in).
    handoff: IrqSafeSpinLock<Option<Handoff>>,
    /// Ethernet frames from the stack, for the TX publication.
    tx: IrqSafeSpinLock<VecDeque<Vec<u8>>>,
    /// The last scan's results, for a `CONNECT` without a BSSID.
    last_scan: IrqSafeSpinLock<Vec<BssInfo>>,
    /// Monitor mode (`monitor_device.rs`'s netdev state).
    monitor: Box<monitor::Host>,
    /// The host's scheduled-scan request (`ext::SCHED_SCAN`).
    sched: Box<scheduled::Host>,
}

/// The radio callbacks find.
static RADIO: IrqSafeSpinLock<Option<Arc<Radio>>> = IrqSafeSpinLock::new(None);

fn radio() -> Option<Arc<Radio>> {
    RADIO.lock().clone()
}

pub(super) fn log(args: core::fmt::Arguments<'_>) {
    let _ = writeln!(Writer, "  iwlwifi.ko: {}", args);
}

/// Why a scan stopped early.
enum ScanError {
    Wireless(WirelessError),
    Aborted,
}

impl From<WirelessError> for ScanError {
    fn from(error: WirelessError) -> Self {
        ScanError::Wireless(error)
    }
}

/// A `CONNECT` event, decoded.
pub(super) struct ConnectRequest {
    pub(super) bssid: [u8; 6],
    pub(super) frequency_mhz: u32,
    pub(super) ssid: Vec<u8>,
    /// The request's extra association IEs.
    pub(super) ie: Vec<u8>,
    pub(super) auth: AuthMethod,
}

/// `Device::step_owned`'s station-branch output.
#[derive(Default)]
struct Step {
    /// Ethernet frames for the stack.
    output: Vec<Vec<u8>>,
    /// Control-port frames for the owner (`CONTROL_PORT_RX`).
    control: Vec<super::super::external_sme::ControlRx>,
    /// Carrier went down: report `DISCONNECTED`.
    lost: bool,
    /// More work is ready without waiting.
    progress: bool,
    /// Station-extension reports (station_ext.rs), sent after the step.
    reports: Vec<station_ext::Report>,
}

impl Radio {
    /// Submit a report to the family host and collect its status (every v2
    /// report completes at submit).
    fn report(&self, opcode: u32, request: &[u8]) -> i32 {
        let mut op = 0u64;
        // SAFETY: `request` names `len` readable bytes; `op` is a live local.
        let rc = unsafe {
            ffi::narf_wireless_submit(
                super::device(),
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
                super::device(),
                self.session,
                op,
                reply.as_mut_ptr(),
                reply.len(),
                &mut len,
            )
        }
    }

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

    /// `Device::set_link(false)`: drop carrier and forget the BSSID. `true`
    /// when carrier was up (the caller reports the loss).
    fn link_down(&self) -> bool {
        self.bssid.store(0, Ordering::Release);
        self.external.end();
        self.ext.link_down();
        self.up.swap(false, Ordering::AcqRel)
    }

    /// `Device::publish_link`: carrier on for `bssid`, under the current
    /// regulatory fence.
    fn publish_link(&self, bssid: [u8; 6]) -> Result<(), &'static str> {
        self.policy_current()?;
        let mut packed = 1u64 << 63;
        for (i, byte) in bssid.iter().enumerate() {
            packed |= (*byte as u64) << (8 * i);
        }
        self.bssid.store(packed, Ordering::Release);
        self.up.store(true, Ordering::Release);
        Ok(())
    }

    /// `Device::policy_current`.
    fn policy_current(&self) -> Result<(), &'static str> {
        match self.policy_fence.lock().as_ref() {
            Some(fence) => fence.check(),
            None if !self.link_up() => Ok(()),
            None => Err("Intel station publication lacks current RF policy"),
        }
    }

    /// `Device::install_station_policy`.
    fn install_station_policy(&self, state: &mut State) -> Result<(), &'static str> {
        let program = state
            .connection
            .as_ref()
            .ok_or("Intel station policy lacks association")?
            .regulatory_program();
        let fence = self.policy.bind(program)?;
        state
            .hardware
            .install_rf_policy(mld_policy::Authority::Station(fence.clone()))?;
        *self.policy_fence.lock() = Some(fence);
        Ok(())
    }

    /// `Device::stop_locked`: stop autonomous firmware emission and pin
    /// uncertain DMA. `true` when carrier was up.
    async fn stop_locked(&self, state: &mut State) -> bool {
        let lost = self.link_down();
        // The stop ends a running scheduled scan (`cfg80211_sched_scan_stopped`).
        if let Some(owner) = state.scheduled.take() {
            self.sched.end_epoch(owner.epoch);
            let (opcode, record) = scheduled::stopped_report();
            let _ = self.report(opcode, &record);
        }
        state.needs_reset = true;
        state.clear_transmit(&self.tx);
        state.eapol.clear();
        if let Some(connection) = state.connection.as_mut() {
            connection.authorized = false;
        }
        if !state.stop_completed {
            if state.hardware.stop_for_suspend().await.is_err() {
                log(format_args!(
                    "DMA stop not acknowledged; allocations pinned, radio down until reload"
                ));
                self.dead.store(true, Ordering::Release);
            }
            state.stop_completed = true;
        }
        lost
    }

    /// `Device::recover`: restart the firmware from the retained images and
    /// re-run the configuration; the MAC, chains, channels and PHY must come
    /// back unchanged.
    async fn recover(&self, state: &mut State) -> Result<(), WirelessError> {
        if self.dead.load(Ordering::Acquire) {
            return Err(WirelessError::HardwareError);
        }
        let _ = self.link_down();
        *self.policy_fence.lock() = None;
        state.hardware.clear_rf_policy();
        state.needs_reset = true;
        state.stop_completed = false;
        state.connection = None;
        state.clear_transmit(&self.tx);
        state.eapol.clear();
        let mut parsed =
            parse_ucode(&self.firmware.executable).map_err(|_| WirelessError::HardwareError)?;
        parsed.api.pnvm = self.firmware.pnvm.as_deref();
        let mac = state
            .hardware
            .restart(&parsed)
            .await
            .map_err(|_| WirelessError::HardwareError)?;
        if mac != self.mac {
            state.hardware.fail();
            return Err(WirelessError::HardwareError);
        }
        let nvm = mld_start::configure(&mut state.hardware, mac)
            .await
            .map_err(|_| WirelessError::HardwareError)?;
        if nvm.tx_chains != self.tx_chains
            || nvm.rx_chains != self.rx_chains
            || nvm.channels != self.channels
            || nvm.six_channels != self.six_channels
            || nvm.phy != self.phy
        {
            state.hardware.fail();
            return Err(WirelessError::HardwareError);
        }
        state.needs_reset = false;
        Ok(())
    }

    /// Recover first when the last job failed or the port is closed.
    async fn ready(&self, state: &mut State) -> Result<(), WirelessError> {
        if state.needs_reset
            || state.hardware.is_failed()
            || state
                .connection
                .as_ref()
                .is_some_and(|connection| !connection.authorized)
        {
            if let Err(error) = self.recover(state).await {
                log(format_args!("firmware restart failed: {:?}", error));
                return Err(error);
            }
        }
        Ok(())
    }

    // ── Scan (`Device::scan`) ─────────────────────────────────────────

    /// The channels a request selects: frequencies are authoritative,
    /// numeric-only selectors keep the legacy 2.4/5 GHz meaning, and an empty
    /// request scans every NVM channel.
    fn select_channels(&self, request: &ScanRequest) -> Result<Vec<Channel>, WirelessError> {
        let mut supported: Vec<Channel> = self
            .channels
            .iter()
            .filter_map(|&ch| Channel::legacy(ch))
            .collect();
        supported.extend_from_slice(&self.six_channels);
        let mut channels = Vec::new();
        if !request.frequencies_mhz.is_empty() {
            for &frequency in &request.frequencies_mhz {
                let channel = supported
                    .iter()
                    .find(|ch| ch.frequency() == frequency)
                    .copied()
                    .ok_or(WirelessError::InvalidArgs)?;
                if !channels.contains(&channel) {
                    channels.push(channel);
                }
            }
        } else if request.channels.is_empty() {
            channels = supported;
        } else {
            for &number in &request.channels {
                let number = u8::try_from(number).map_err(|_| WirelessError::InvalidArgs)?;
                let channel = Channel::legacy(number)
                    .filter(|ch| supported.contains(ch))
                    .ok_or(WirelessError::InvalidArgs)?;
                if !channels.contains(&channel) {
                    channels.push(channel);
                }
            }
        }
        if channels.is_empty() {
            return Err(WirelessError::InvalidArgs);
        }
        Ok(channels)
    }

    async fn scan(&self, mut request: ScanRequest) -> Result<Vec<(BssInfo, Vec<u8>)>, ScanError> {
        if request.ssids.len() > 20 || request.ssids.iter().any(|ssid| ssid.len() > 32) {
            return Err(WirelessError::InvalidArgs.into());
        }
        let channels = self.select_channels(&request)?;
        // Shared RNR planning consumes canonical frequencies.
        request.frequencies_mhz = channels.iter().map(|ch| ch.frequency()).collect();
        let legacy: Vec<Channel> = channels
            .iter()
            .copied()
            .filter(|ch| ch.band != Band::Six)
            .collect();
        let six: Vec<Channel> = channels
            .iter()
            .copied()
            .filter(|ch| ch.band == Band::Six)
            .collect();
        let mut state = self.state.try_lock().ok_or(WirelessError::Busy)?;
        // `Device::scan`: no host scan beside the scheduled one.
        if state.scheduled.is_some() {
            return Err(WirelessError::Busy.into());
        }
        self.ready(&mut state).await?;
        if state.connection.is_some() {
            return Err(WirelessError::Busy.into());
        }
        state.hardware.clear_rf_policy();
        *self.policy_fence.lock() = None;
        state.needs_reset = true;
        state.stop_completed = false;
        self.abort.store(false, Ordering::Release);
        let outcome = {
            let State {
                hardware, beacons, ..
            } = &mut *state;
            self.scan_jobs(hardware, beacons, &request, &legacy, &six)
                .await
        };
        state.needs_reset = outcome.is_err();
        if outcome.is_ok() {
            state.hardware.clear_rf_policy();
        } else {
            let _ = self.stop_locked(&mut state).await;
        }
        outcome
    }

    /// The scan's firmware jobs (the built-in `Device::scan` body).
    async fn scan_jobs(
        &self,
        hw: &mut Hardware,
        beacons: &mut Vec<Beacon>,
        request: &ScanRequest,
        legacy: &[Channel],
        six: &[Channel],
    ) -> Result<Vec<(BssInfo, Vec<u8>)>, ScanError> {
        // Only one scan runs at a time; firmware scan slot zero.
        let uid = 0u32;
        let version = hw.version(1, 0xd).ok_or(WirelessError::NotSupported)?.0;
        let mut result: Vec<(BssInfo, Vec<u8>)> = Vec::new();
        let mut colocated: Vec<ColocatedAp> = Vec::new();
        for phase in 0..2 {
            let plan = (phase == 1)
                .then(|| narf_wireless::scan::plan_6ghz_scan(request, &colocated, None));
            let channels: Vec<Channel> = if let Some(plan) = &plan {
                six.iter()
                    .copied()
                    .filter(|ch| plan.frequencies_mhz.contains(&ch.frequency()))
                    .collect()
            } else {
                legacy.to_vec()
            };
            if channels.is_empty() {
                continue;
            }
            let mut body = scan_api::passive_channels(version, uid, &channels)
                .map_err(|_| WirelessError::NotSupported)?;
            if channels[0].band == Band::Six && hw.scan_fixed_antenna_supported() {
                body[17] = 1 << 2; // MLD, or MVM's actual capability111.
            }
            if request.active {
                if let Ok(domain) = self.policy.snapshot() {
                    hw.install_rf_policy(mld_policy::Authority::Transaction(
                        self.policy
                            .transaction(&domain)
                            .map_err(|_| WirelessError::HardwareError)?,
                    ))
                    .map_err(|_| WirelessError::HardwareError)?;
                    let permissions =
                        super::super::connection::regulatory_channels_in_domain(hw, &domain)
                            .await
                            .map_err(|_| WirelessError::HardwareError)?;
                    let powers: Vec<_> = channels
                        .iter()
                        .map(|&channel| {
                            if channel.band == Band::Six {
                                six_ghz_scan::power(self.phy, &domain, channel, &permissions)
                            } else {
                                super::super::connection::channel_power(
                                    &domain,
                                    channel.number,
                                    &permissions.channels,
                                    true,
                                )
                            }
                        })
                        .collect();
                    if let Some(power) = powers.iter().flatten().min() {
                        hw.ensure_platform_power()
                            .await
                            .map_err(|_| WirelessError::HardwareError)?;
                        let mut command = station_api::tx_power(
                            hw.version(1, 0x9f).ok_or(WirelessError::NotSupported)?.0,
                            *power,
                        )
                        .map_err(|_| WirelessError::NotSupported)?;
                        command[0] = 1; // Actual SET_DEVICE ceiling for unbound scan probes.
                        let receipt = hw
                            .command(1, 0x9f, &command)
                            .await
                            .map_err(|_| WirelessError::HardwareError)?;
                        if !receipt.payload.is_empty() {
                            return Err(WirelessError::HardwareError.into());
                        }
                    }
                    let permitted: Vec<_> = powers.iter().map(Option::is_some).collect();
                    let mut phy = self.phy;
                    phy.he &= permissions.he_allowed;
                    phy.eht &= phy.he && permissions.eht_allowed && hw.eht_supported();
                    if channels[0].band == Band::Six {
                        body = six_ghz_scan::request(
                            version,
                            uid,
                            &channels,
                            self.mac,
                            &six_ghz_scan::Active {
                                permitted: &permitted,
                                ssids: &request.ssids,
                                targets: plan.as_ref().map_or(&[][..], |p| p.targets.as_slice()),
                                phy,
                                hidden: hw.scan_hidden_six_supported(),
                                tpc: hw.scan_tpc_supported(),
                                fixed: hw.scan_fixed_antenna_supported(),
                                extra_ies: &request.extra_ies,
                                min_content: false,
                            },
                        )
                        .map_err(|_| WirelessError::InvalidArgs)?;
                    } else {
                        let numbers: Vec<_> = channels.iter().map(|ch| ch.number).collect();
                        body = scan_api::active(
                            version,
                            uid,
                            &numbers,
                            &permitted,
                            self.mac,
                            &request.ssids,
                        )
                        .map_err(|_| WirelessError::InvalidArgs)?;
                        scan_api::with_phy_capabilities(version, &mut body, phy)
                            .map_err(|_| WirelessError::InvalidArgs)?;
                        super::super::scan_features::with_extra_ies(
                            version,
                            &mut body,
                            &request.extra_ies,
                        )
                        .map_err(|_| WirelessError::InvalidArgs)?;
                    }
                }
            }
            hw.notifications
                .retain(|p| !(p.header.group_id == 0 && matches!(p.header.cmd, 0xf | 0xc1)));
            hw.command(1, 0xd, &body)
                .await
                .map_err(|_| WirelessError::HardwareError)?;
            let deadline = narf_time::Deadline::after_ms(SCAN_TIMEOUT_MS);
            'native_job: loop {
                let activity = hw.activity();
                hw.poll().map_err(|_| WirelessError::HardwareError)?;
                while let Some(packet) = hw.notifications.pop_front() {
                    if packet.header.group_id != 0 {
                        continue;
                    }
                    if packet.header.cmd == 0xf {
                        if packet.payload.len() != 16 {
                            return Err(WirelessError::HardwareError.into());
                        }
                        if packet.payload[..4] != uid.to_le_bytes() {
                            continue;
                        }
                        if packet.payload[6] != 1 {
                            return Err(WirelessError::HardwareError.into());
                        }
                        break 'native_job;
                    }
                    if packet.receive_queue != 0 || packet.header.cmd != 0xc1 {
                        continue;
                    }
                    let Some(mpdu) = scan_api::mpdu(&packet.payload) else {
                        continue;
                    };
                    let Some(channel) =
                        Channel::received(mpdu.channel, mpdu.raw_band, hw.band_in_rx_supported())
                            .filter(|channel| channels.contains(channel))
                    else {
                        continue;
                    };
                    if mpdu.frame.len() < 36 || !matches!(mpdu.frame[0], 0x80 | 0x50) {
                        continue;
                    }
                    let mut bssid = [0u8; 6];
                    bssid.copy_from_slice(&mpdu.frame[16..22]);
                    let Some(body) = mpdu.body(24, 0) else {
                        continue;
                    };
                    let Some(beacon) = mlme::parse_beacon_to_bss(bssid, body) else {
                        continue;
                    };
                    if phase == 0 && request.colocated_6ghz {
                        for ap in narf_wireless::scan::parse_colocated_aps(&body[12..]) {
                            if colocated.len() < 256
                                && !colocated.iter().any(|old| {
                                    old.bssid == ap.bssid && old.frequency_mhz == ap.frequency_mhz
                                })
                            {
                                colocated.push(ap);
                            }
                        }
                    }
                    if !request.ssids.is_empty()
                        && !request.ssids.iter().any(Vec::is_empty)
                        && !request.ssids.contains(&beacon.ssid)
                    {
                        continue;
                    }
                    let record = Beacon {
                        bssid,
                        ssid: beacon.ssid.clone(),
                        channel: mpdu.channel,
                        band: channel.band,
                        interval: u16::from_le_bytes([body[8], body[9]]),
                        dtim: scan_api::dtim_period(body),
                        rsn: beacon.rsn_ie_body.clone(),
                        privacy: body[10] & 0x10 != 0,
                        capabilities: u16::from_le_bytes([body[10], body[11]]),
                        information_elements: body[12..].to_vec(),
                        beacon_rate: (mpdu.frame[0] == 0x80).then_some(mpdu.rate_n_flags),
                    };
                    if let Some(old) = beacons.iter_mut().find(|old| {
                        old.bssid == bssid
                            && old.band == channel.band
                            && old.channel == channel.number
                    }) {
                        old.update(record);
                    } else if beacons.len() < SCAN_RESULTS_MAX {
                        beacons.push(record);
                    }
                    let security = if channel.band == Band::Six
                        && beacon
                            .rsn_ie_body
                            .as_deref()
                            .and_then(narf_wireless::rsn::RsnIe::decode_body)
                            .is_some_and(|rsn| {
                                rsn.akms.iter().any(|suite| {
                                    suite.oui == narf_wireless::rsn::RSN_OUI
                                        && matches!(suite.suite_type, 8 | 24)
                                })
                            }) {
                        BssSecurity::Wpa3
                    } else if beacon.rsn_ie_body.is_some() {
                        BssSecurity::Wpa2
                    } else if u16::from_le_bytes([mpdu.frame[34], mpdu.frame[35]]) & 0x10 != 0 {
                        BssSecurity::Wep
                    } else {
                        BssSecurity::Open
                    };
                    let bss = BssInfo {
                        bssid,
                        ssid: beacon.ssid,
                        frequency_mhz: channel.frequency(),
                        channel: u32::from(mpdu.channel),
                        rssi: mpdu.rssi,
                        security,
                    };
                    let ies = body[12..].to_vec();
                    if let Some(old) = result.iter_mut().find(|(entry, _)| {
                        entry.bssid == bssid && entry.frequency_mhz == channel.frequency()
                    }) {
                        *old = (bss, ies);
                    } else if result.len() < SCAN_RESULTS_MAX {
                        result.push((bss, ies));
                    }
                }
                let aborted = self.abort.swap(false, Ordering::AcqRel);
                if aborted || deadline.expired() {
                    let mut abort = [0; 8];
                    boot_context::put32(&mut abort, 0, uid);
                    hw.command(1, 0xe, &abort)
                        .await
                        .map_err(|_| WirelessError::HardwareError)?;
                    hw.wait_notification(0, 0xf, 2000)
                        .await
                        .map_err(|_| WirelessError::HardwareError)?;
                    return Err(if aborted {
                        ScanError::Aborted
                    } else {
                        WirelessError::Timeout.into()
                    });
                }
                activity.await;
            }
        }
        Ok(result)
    }

    // ── Association (`Device::associate_links`, one link) ────────────

    /// A `CONNECT` that left the BSS to the driver (all-zero BSSID): the
    /// strongest matching network of the last scan
    /// (`cfg80211_get_bss` in `cfg80211_sme_get_conn_ies`).
    fn resolve_bss(&self, mut request: ConnectRequest) -> Option<ConnectRequest> {
        if request.bssid != [0; 6] && request.frequency_mhz != 0 {
            return Some(request);
        }
        let scan = self.last_scan.lock();
        let fits = |bss: &&BssInfo| {
            bss.ssid == request.ssid
                && (request.bssid == [0; 6] || bss.bssid == request.bssid)
                && match request.auth {
                    AuthMethod::Open => matches!(bss.security, BssSecurity::Open),
                    AuthMethod::Wpa2Psk(_) => {
                        matches!(bss.security, BssSecurity::Wpa2 | BssSecurity::Wpa3)
                    }
                    AuthMethod::Wpa3Sae { .. } => {
                        matches!(bss.security, BssSecurity::Wpa2 | BssSecurity::Wpa3)
                    }
                    AuthMethod::External(_) => !matches!(bss.security, BssSecurity::Open),
                }
        };
        let bss = scan.iter().filter(fits).max_by_key(|bss| bss.rssi)?;
        request.bssid = bss.bssid;
        request.frequency_mhz = bss.frequency_mhz;
        Some(request)
    }

    async fn associate(&self, request: ConnectRequest) -> Result<[u8; 6], WirelessError> {
        if request.ssid.is_empty() || request.ssid.len() > 32 || request.bssid[0] & 1 != 0 {
            return Err(WirelessError::InvalidArgs);
        }
        let domain = self
            .policy
            .request_snapshot()
            .map_err(|_| WirelessError::HardwareError)?;
        let mut state = self.state.try_lock().ok_or(WirelessError::Busy)?;
        // `Device::associate_links`: not beside a scheduled scan.
        if state.scheduled.is_some() {
            return Err(WirelessError::Busy);
        }
        self.ready(&mut state).await?;
        if state.connection.is_some() {
            return Err(WirelessError::Busy);
        }
        let beacon = state
            .beacons
            .iter()
            .find(|b| {
                b.bssid == request.bssid
                    && b.ssid == request.ssid
                    && Channel {
                        band: b.band,
                        number: b.channel,
                    }
                    .frequency()
                        == request.frequency_mhz
            })
            .cloned()
            .ok_or(WirelessError::InvalidArgs)?;
        // Cancellation leaves this set: the service fails closed rather
        // than driving partially configured station/queue state.
        state.needs_reset = true;
        state.stop_completed = false;
        state
            .hardware
            .install_rf_policy(mld_policy::Authority::Transaction(
                self.policy
                    .transaction(&domain)
                    .map_err(|_| WirelessError::HardwareError)?,
            ))
            .map_err(|_| WirelessError::HardwareError)?;
        let bssid = request.bssid;
        state
            .hardware
            .set_user_power_save(self.power_save.load(Ordering::Acquire));
        state.hardware.set_user_tx_power(self.ext.user_tx_limit());
        self.external.end();
        let control_port = match &request.auth {
            AuthMethod::External(join) => Some(join.security.control_port),
            _ => None,
        };
        match Connection::associate_links_in_domain(
            &mut state.hardware,
            self.mac,
            beacon,
            request.auth,
            self.tx_chains,
            self.phy,
            None,
            &domain,
            None,
            Vec::new(),
        )
        .await
        {
            Ok(connection) => {
                if let Some(port) = &control_port {
                    self.external.begin(bssid, port);
                }
                state.connection = Some(*connection);
                if self.install_station_policy(&mut state).is_err() {
                    let _ = self.stop_locked(&mut state).await;
                    return Err(WirelessError::HardwareError);
                }
                state.needs_reset = false;
                if self.publish_link(bssid).is_err() {
                    let _ = self.stop_locked(&mut state).await;
                    return Err(WirelessError::HardwareError);
                }
                Ok(bssid)
            }
            Err(error) => {
                log(format_args!("association failed: {}", error));
                let _ = self.stop_locked(&mut state).await;
                if error == "iwlwifi DMA allocation failed" {
                    Err(WirelessError::DmaAllocationFailed)
                } else {
                    Err(WirelessError::HardwareError)
                }
            }
        }
    }

    /// `Device::roam`: reassociate to `request`'s BSS of the current ESS
    /// (Reassociation Request with the current AP, `roam_from`). The old
    /// association is left first; any failure after that stops the
    /// transport and loses the station (`Err(true)`), while a refusal
    /// before it keeps the current link (`Err(false)`).
    async fn roam(&self, request: ConnectRequest) -> Result<[u8; 6], (WirelessError, bool)> {
        let refuse = |error| Err((error, false));
        if request.ssid.len() > 32 || request.bssid[0] & 1 != 0 {
            return refuse(WirelessError::InvalidArgs);
        }
        // The MLD firmware path runs the handshake itself (no external
        // supplicant on a roam, as built in).
        if matches!(request.auth, AuthMethod::External(_)) {
            return refuse(WirelessError::NotSupported);
        }
        let mut state = match self.state.try_lock() {
            Some(state) => state,
            None => return refuse(WirelessError::Busy),
        };
        let Some(current_ap) = state
            .connection
            .as_ref()
            .filter(|connection| connection.authorized)
            .map(|connection| connection.beacon.bssid)
        else {
            return refuse(WirelessError::InvalidArgs);
        };
        if current_ap == request.bssid {
            return Ok(current_ap);
        }
        let Some(beacon) = state
            .beacons
            .iter()
            .find(|b| {
                b.bssid == request.bssid
                    && b.ssid == request.ssid
                    && Channel {
                        band: b.band,
                        number: b.channel,
                    }
                    .frequency()
                        == request.frequency_mhz
            })
            .cloned()
        else {
            // Target not in the scan cache: keep the current link.
            return refuse(WirelessError::InvalidArgs);
        };
        // Close the carrier before replacing peer/queue/key authority.
        let _ = self.link_down();
        state.clear_transmit(&self.tx);
        state.eapol.clear();
        state.needs_reset = true;
        state.stop_completed = false;
        let old = state.connection.take();
        if let Some(old) = old {
            if old.disconnect(&mut state.hardware).await.is_err() {
                let _ = self.stop_locked(&mut state).await;
                return Err((WirelessError::HardwareError, true));
            }
        }
        state.hardware.clear_rf_policy();
        *self.policy_fence.lock() = None;
        let lost = |error| Err((error, true));
        let Ok(domain) = self.policy.snapshot() else {
            let _ = self.stop_locked(&mut state).await;
            return lost(WirelessError::HardwareError);
        };
        let installed = match self.policy.transaction(&domain) {
            Ok(transaction) => state
                .hardware
                .install_rf_policy(mld_policy::Authority::Transaction(transaction))
                .is_ok(),
            Err(_) => false,
        };
        if !installed {
            let _ = self.stop_locked(&mut state).await;
            return lost(WirelessError::HardwareError);
        }
        state
            .hardware
            .set_user_power_save(self.power_save.load(Ordering::Acquire));
        state.hardware.set_user_tx_power(self.ext.user_tx_limit());
        let bssid = request.bssid;
        match Connection::associate_links_in_domain(
            &mut state.hardware,
            self.mac,
            beacon,
            request.auth,
            self.tx_chains,
            self.phy,
            Some(current_ap),
            &domain,
            None,
            Vec::new(),
        )
        .await
        {
            Ok(connection) => {
                state.connection = Some(*connection);
                if self.install_station_policy(&mut state).is_err()
                    || self.publish_link(bssid).is_err()
                {
                    let _ = self.stop_locked(&mut state).await;
                    return lost(WirelessError::HardwareError);
                }
                state.needs_reset = false;
                Ok(bssid)
            }
            Err(error) => {
                log(format_args!("roam failed: {}", error));
                let _ = self.stop_locked(&mut state).await;
                if error == "iwlwifi DMA allocation failed" {
                    lost(WirelessError::DmaAllocationFailed)
                } else {
                    lost(WirelessError::HardwareError)
                }
            }
        }
    }

    /// `Device::disassociate` / `close_locked`.
    async fn disassociate(&self) -> Result<(), WirelessError> {
        let _ = self.link_down();
        let mut state = self.state.lock().await;
        state.clear_transmit(&self.tx);
        state.eapol.clear();
        if state.connection.is_none() && (state.needs_reset || state.hardware.is_failed()) {
            let _ = self.stop_locked(&mut state).await;
            return if self.dead.load(Ordering::Acquire) {
                Err(WirelessError::HardwareError)
            } else {
                Ok(())
            };
        }
        if let Some(connection) = state.connection.take() {
            state.needs_reset = true;
            if connection.disconnect(&mut state.hardware).await.is_err() {
                let _ = self.stop_locked(&mut state).await;
                return Err(WirelessError::HardwareError);
            }
            state.hardware.clear_rf_policy();
            *self.policy_fence.lock() = None;
            state.needs_reset = false;
        }
        Ok(())
    }

    // ── System sleep (`Device::system_suspend` / `system_resume`) ─────

    /// Linux non-WoWLAN suspend (`iwl_mld_suspend` without WoWLAN):
    /// mac80211 quiesces the station with the ordinary disconnect (cfg80211
    /// reports it as locally generated), then `iwl_mld_mac80211_stop`
    /// stops the transport.
    async fn system_suspend(&self, wow_allowed: bool) -> Result<(), WirelessError> {
        if self.suspended.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        // WoWLAN: an associated station enters D3. Freeze never arms it.
        match if wow_allowed {
            self.wowlan_system_suspend().await
        } else {
            Ok(false)
        } {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(error) => {
                self.suspended.store(false, Ordering::Release);
                return Err(error);
            }
        }
        self.abort.store(true, Ordering::Release);
        let associated = self.connected().is_some();
        let left = self.disassociate().await;
        if associated {
            let _ = self.report(
                wifi::OP_DISCONNECTED,
                &encode_disconnected(wifi::REASON_DEAUTH_LEAVING, true),
            );
        }
        let mut state = self.state.lock().await;
        state.beacons.clear();
        self.retire_monitor(&mut state);
        // `iwl_mvm_suspend`: a running scheduled scan stops with the device.
        if let Some(owner) = state.scheduled.take() {
            self.sched.end_epoch(owner.epoch);
            let (opcode, record) = scheduled::stopped_report();
            let _ = self.report(opcode, &record);
        }
        let _ = self.stop_locked(&mut state).await;
        if left.is_err() || self.dead.load(Ordering::Acquire) {
            // A failed suspend is not resumed: leave the radio usable.
            self.suspended.store(false, Ordering::Release);
            return Err(WirelessError::HardwareError);
        }
        Ok(())
    }

    /// Resume: `iwl_mld_mac80211_start` -> firmware restart and the runtime
    /// configuration through the recovery owner. The station starts
    /// unassociated. A failed restart is retried by the next scan or
    /// connect (`ready`).
    async fn system_resume(&self) -> Result<(), WirelessError> {
        if !self.suspended.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut state = self.state.lock().await;
        if self.wowlan.in_d3() {
            if self.wowlan_system_resume(&mut state).await {
                self.suspended.store(false, Ordering::Release);
                return Ok(());
            }
            // ieee80211_resume_disconnect, then the restart below.
            if self.link_down() {
                self.report_loss();
            }
        }
        let result = self.recover(&mut state).await;
        self.suspended.store(false, Ordering::Release);
        result
    }

    /// `iwl_mvm_suspend` / `iwl_mld_suspend` with a WoWLAN configuration
    /// (`Device::wowlan_system_suspend`). `Ok(false)`: no associated
    /// eligible station, so the ordinary suspend runs. `Err`: D3 entry
    /// failed; the suspend aborts and the station is lost.
    async fn wowlan_system_suspend(&self) -> Result<bool, WirelessError> {
        let Some(api) = self.wowlan_api else {
            return Ok(false);
        };
        let Some(mut wake) = self.wowlan.wake(self.connected()) else {
            return Ok(false);
        };
        if !self.link_up() {
            // "if we're not associated, this must be netdetect".
            return match wake.net_detect.take() {
                Some(request) if !self.dead.load(Ordering::Acquire) => {
                    crate::future_heap::build(|| self.net_detect_suspend(&api, *request)).await
                }
                _ => Ok(false),
            };
        }
        let external = wake.rekey.take();
        let mut state = self.state.lock().await;
        if state.needs_reset
            || state.hardware.is_failed()
            || !state
                .connection
                .as_ref()
                .is_some_and(Connection::wowlan_eligible)
        {
            return Ok(false);
        }
        let entered = {
            let State {
                hardware,
                connection,
                ..
            } = &mut *state;
            match connection.as_mut() {
                Some(connection) => {
                    connection
                        .wowlan_suspend(hardware, &wake, &api, external.as_deref(), self.mac)
                        .await
                }
                None => Err("Gen3 WoWLAN without its association"),
            }
        };
        match entered {
            Ok(handoff) => {
                *self.handoff.lock() = Some(handoff);
                self.wowlan.set_in_d3(true);
                Ok(true)
            }
            Err(_) => {
                state.hardware.fail();
                if self.stop_locked(&mut state).await {
                    self.report_loss();
                }
                Err(WirelessError::HardwareError)
            }
        }
    }

    /// `iwl_mvm_resume` / `iwl_mld_resume` (`Device::wowlan_system_resume`).
    /// `true`: the connection was kept; `false`: the caller restarts and
    /// reports the disconnection.
    async fn wowlan_system_resume(&self, state: &mut State) -> bool {
        if let Some(detect) = state.net_detect.take() {
            return crate::future_heap::build(|| self.net_detect_resume(state, detect)).await;
        }
        let handoff = self.handoff.lock().take();
        let resumed = {
            let State {
                hardware,
                connection,
                ..
            } = &mut *state;
            match (self.wowlan_api, handoff, connection.as_mut()) {
                (Some(api), Some(handoff), Some(connection)) => {
                    connection.wowlan_resume(hardware, &api, handoff).await
                }
                _ => Err("Gen3 WoWLAN resume without its suspend"),
            }
        };
        self.wowlan.set_in_d3(false);
        let resumed = match resumed {
            Ok(resumed) => resumed,
            Err(_) => {
                self.wowlan.set_wakeup_report(None);
                state.hardware.fail();
                return false;
            }
        };
        let replay = resumed.rekey_replay;
        // cfg80211_report_wowlan_wakeup to the family host.
        if let Some((opcode, record)) = wowlan::wowlan_wakeup(&resumed.report) {
            let _ = self.report(opcode, &record);
        }
        self.wowlan.set_wakeup_report(Some(resumed.report));
        if !resumed.keep {
            state.hardware.fail();
            return false;
        }
        // ieee80211_gtk_rekey_notify -> cfg80211_gtk_rekey_notify.
        if let Some((replay, bssid)) = replay.zip(self.connected()) {
            let (opcode, record) = wowlan::gtk_rekey(bssid, replay);
            let _ = self.report(opcode, &record);
        }
        true
    }

    // ── Service (`Device::step_owned`, station branch) ───────────────

    async fn step(&self, state: &mut State) -> Step {
        let mut step = Step::default();
        // Nothing touches the transport while suspended (in D3 firmware
        // owns the device).
        if self.dead.load(Ordering::Acquire) || self.suspended.load(Ordering::Acquire) {
            return step;
        }
        // CT-kill / RF-kill reach cfg80211 even while the device is down
        // (the built-in `platform_step`).
        if let Some(killed) = state.hardware.radio_kill_changed() {
            step.reports.push(station_ext::rfkill(killed));
        }
        // Monitor mode runs the listener only: no station work.
        if self.monitor.active() {
            crate::future_heap::build(|| self.monitor_step(state)).await;
            return step;
        }
        if self.link_up() && self.policy_current().is_err() {
            step.lost = self.stop_locked(state).await;
            return step;
        }
        if state.needs_reset {
            // A failure ran (or must run) the bounded transport stop; the
            // next scan or connect restarts the firmware.
            if !state.stop_completed {
                step.lost = self.stop_locked(state).await;
            }
            return step;
        }
        if state.hardware.poll().is_err() {
            step.lost = self.stop_locked(state).await;
            return step;
        }
        let mut receive_failed = false;
        let mut sched_pass = None;
        {
            let State {
                hardware,
                connection,
                eapol,
                scheduled,
                beacons,
                ..
            } = &mut *state;
            hardware.retire_transmits();
            if let Some(connection) = connection {
                for _ in 0..RECEIVE_BUDGET {
                    let Some(packet) = hardware.notifications.pop_front() else {
                        break;
                    };
                    match connection
                        .receive_packet_checked(&packet, hardware.rx_checksum_includes_snap())
                    {
                        Ok(frames) => {
                            for (bytes, _meta) in frames {
                                queue_ethernet(bytes, connection.authorized, eapol, &mut step);
                            }
                        }
                        Err(_) => {
                            connection.authorized = false;
                            receive_failed = true;
                            break;
                        }
                    }
                }
                for rx in connection.take_control_port_rx() {
                    if rx.to_owner {
                        step.control.push(rx);
                    } else {
                        step.output.push(rx.ethernet);
                    }
                }
                // link.c iwl_mld_handle_missed_beacon_notif ->
                // ieee80211_cqm_beacon_loss_notify; the loss itself is
                // reported below once the beacon bound expires.
                if connection.take_cqm_beacon_loss() {
                    step.reports.push(station_ext::beacon_loss());
                }
                // wpa.c ieee80211_rx_h_michael_mic_verify (TKIP, §3.89).
                if let Some((source, failure)) = connection.take_michael_failure() {
                    step.reports
                        .push(station_ext::michael_failure(source, &failure));
                }
                // mvm/rx.c iwl_mvm_update_link_sig, mld/stats.c
                // iwl_mld_update_link_sig -> ieee80211_cqm_rssi_notify.
                if let Some((high, level)) = connection.take_cqm_rssi() {
                    step.reports.push(station_ext::cqm_rssi(high, level));
                }
                // cfg80211_ch_switch_started_notify / cfg80211_ch_switch_notify.
                while let Some(event) = connection.take_channel_switch_event() {
                    step.reports.push(station_ext::channel_switch(&event));
                }
                // The built-in `publish_statistics`, at the report period.
                let now_ms = narf_time::wall::monotonic_ns() / 1_000_000;
                if connection.authorized && self.ext.stats_due(now_ms) {
                    if let Some(snapshot) = connection.station_snapshot(hardware) {
                        step.reports.push(station_ext::station(&snapshot, now_ms));
                    }
                    if hardware.is_mvm89() {
                        if let Some(survey) =
                            hardware.station_radio().survey(hardware.firmware_capa(
                                super::super::station_stats::CAPA_RADIO_BEACON_STATS,
                            ))
                        {
                            step.reports.push(station_ext::survey(survey));
                        }
                    }
                }
                match connection.reorder_tick() {
                    Ok(frames) => {
                        for bytes in frames {
                            queue_ethernet(bytes, connection.authorized, eapol, &mut step);
                        }
                    }
                    Err(_) => {
                        connection.authorized = false;
                        receive_failed = true;
                    }
                }
                if narf_time::now_cycles().wrapping_sub(connection.last_beacon)
                    > narf_time::wall::ns_to_cycles(BEACON_LOSS_NS)
                {
                    connection.authorized = false;
                    receive_failed = true;
                }
            } else if let Some(owner) = scheduled.as_deref_mut() {
                sched_pass = Some(super::super::scheduled_start::drain(
                    hardware,
                    false,
                    &owner.channels,
                    &owner.request,
                    beacons,
                    &mut owner.results,
                ));
            } else {
                hardware.notifications.clear();
            }
        }
        if let Some(pass) = sched_pass {
            self.scheduled_pass(state, pass, &mut step).await;
        }
        if receive_failed {
            // Closing carrier alone leaves firmware's autonomous station and
            // DMA alive: run the bounded transport stop.
            step.output.clear();
            step.lost = self.stop_locked(state).await;
            return step;
        }
        state
            .hardware
            .set_user_power_save(self.power_save.load(Ordering::Acquire));
        state.hardware.set_user_tx_power(self.ext.user_tx_limit());
        let user_power = state.hardware.take_user_tx_power_pending();
        if let Some(connection) = state.connection.as_mut() {
            connection.set_station_power(self.power_save.load(Ordering::Acquire), self.ext.cqm());
            if user_power {
                // BSS_CHANGED_TXPOWER: re-send the link power.
                connection.request_power_update();
            }
            // ieee80211_get_tx_power: the associated link's power.
            let power = connection
                .authorized
                .then(|| i32::from(connection.link_power_dbm()));
            if let Some(report) = self.ext.power_report(power) {
                step.reports.push(report);
            }
        }
        let maintenance = state.connection.as_ref().is_some_and(|connection| {
            connection.authorized
                && (!state.eapol.is_empty()
                    || connection.maintenance_pending()
                    || connection.external() && self.external.pending())
        });
        if maintenance {
            // `Device::start_control`'s work, inline: this task owns State.
            let result = async {
                let State {
                    hardware,
                    connection,
                    eapol,
                    ..
                } = &mut *state;
                if let Some(connection) = connection {
                    connection.set_scheduled_scan_busy(false);
                    for _ in 0..16 {
                        let Some(frame) = eapol.pop_front() else {
                            break;
                        };
                        connection.handle_eapol(hardware, &frame).await?;
                    }
                    if connection.external() {
                        // The WIFI v2 host carries no control-port TX
                        // status (no cookie reaches the module).
                        for request in self.external.take(16) {
                            let _ = connection.apply_external(hardware, request).await?;
                        }
                    }
                    connection.service_aggregation(hardware).await?;
                } else {
                    eapol.clear();
                }
                Ok::<(), &'static str>(())
            }
            .await;
            if result.is_err() {
                state.hardware.fail();
                step.output.clear();
                step.lost = self.stop_locked(state).await;
                return step;
            }
            step.progress = true;
        } else if !self.link_up() {
            state.clear_transmit(&self.tx);
        } else {
            match self.progress_transmit(state) {
                Ok(progress) => step.progress |= progress,
                Err(_) => {
                    state.hardware.fail();
                    step.output.clear();
                    step.lost = self.stop_locked(state).await;
                    return step;
                }
            }
        }
        // RX publication fence (`Device::refresh_receive_ipc` + delivery):
        // carrier, the authorized port, the current receive epoch and the
        // current regulatory fence.
        let current = self.link_up()
            && state.eapol.is_empty()
            && state.connection.as_ref().is_some_and(|c| c.authorized)
            && state
                .hardware
                .receive_publication()
                .is_some_and(|receive| receive.current())
            && self.policy_current().is_ok();
        if !current {
            step.output.clear();
            step.control.clear();
        }
        step.progress |=
            state.hardware.has_pending_rx() || !state.hardware.notifications.is_empty();
        step
    }

    /// `State::progress_transmit`, one category queue: publish the pending
    /// frame when the station has queue credit (the connection classifies
    /// its access category). `true` when a frame went out.
    fn progress_transmit(&self, state: &mut State) -> Result<bool, &'static str> {
        let State {
            hardware,
            connection,
            pending,
            ..
        } = &mut *state;
        let Some(connection) = connection.as_mut().filter(|c| c.authorized) else {
            *pending = None;
            self.tx.lock().clear();
            return Ok(false);
        };
        // iface.c ieee80211_vif_block_queues_csa: frames wait in the queue.
        if connection.channel_switch_blocks_tx() {
            return Ok(false);
        }
        let mut sent = false;
        for _ in 0..64 {
            if pending.is_none() {
                *pending = self.tx.lock().pop_front().map(PendingTx::new);
            }
            let Some(frame) = pending.as_ref() else {
                break;
            };
            match frame
                .progress(|bytes| connection.try_enqueue_assisted(hardware, bytes, None, 0))?
            {
                Transmit::Sent => {
                    *pending = None;
                    sent = true;
                }
                Transmit::Busy => break,
                Transmit::Expired => return Err("TX queue credit timed out"),
            }
        }
        Ok(sent)
    }

    /// Deliver received frames to the stack (`narf_netif_rx`).
    fn deliver(&self, frames: Vec<Vec<u8>>) {
        for mut frame in frames {
            // SAFETY: `frame` names `len` bytes the call may rewrite in place.
            let _ = unsafe {
                ffi::narf_netif_rx(
                    super::device(),
                    self.ifindex,
                    frame.as_mut_ptr(),
                    frame.len(),
                )
            };
        }
    }

    /// The radio's service task (`Device::pump`).
    async fn service(self: Arc<Self>) {
        let mut refreshed = narf_time::now_cycles();
        loop {
            if self.dead.load(Ordering::Acquire) {
                if self.link_down() {
                    self.report_loss();
                }
                return;
            }
            let now = narf_time::now_cycles();
            if now.wrapping_sub(refreshed) >= narf_time::wall::ns_to_cycles(REGULATORY_REFRESH_NS) {
                // A changed kernel domain replaces the snapshot; the station
                // fence then fails and carrier drops, as built in.
                regulatory::refresh();
                refreshed = now;
            }
            let (activity, step) = match self.state.try_lock() {
                Some(mut state) => {
                    let activity = state.hardware.activity();
                    let step = self.step(&mut state).await;
                    (Some(activity), step)
                }
                None => (None, Step::default()),
            };
            let Step {
                output,
                control,
                lost,
                progress,
                reports,
            } = step;
            self.deliver(output);
            for rx in control {
                self.report_control_port(&rx);
            }
            for (opcode, record) in reports {
                let _ = self.report(opcode, &record);
            }
            if lost {
                self.report_loss();
            }
            if progress {
                narf_module_rt::time::yield_now().await;
                continue;
            }
            match activity {
                Some(activity) => activity.await,
                None => narf_time::sleep_cycles(narf_time::wall::ns_to_cycles(1_000_000)).await,
            }
        }
    }

    /// `CONTROL_PORT_RX`: `src[6] | proto u16 (BE) | unencrypted u8 |
    /// reserved u8 | pdu` (`cfg80211_rx_control_port`).
    fn report_control_port(&self, rx: &super::super::external_sme::ControlRx) {
        if let Some(record) = encode_control_port_rx(rx) {
            let _ = self.report(wifi::OP_CONTROL_PORT_RX, &record);
        }
    }

    // ── Scheduled scan (`sc_scheduled.rs`) ────────────────────────────

    /// `start_scheduled`'s checks that need no firmware: an idle station
    /// (the module carries the idle-only owner), no monitor, no running or
    /// pending request, the channels and match profiles, and the
    /// SCAN_REQ_UMAC preflight. `Ok` is the request's epoch.
    fn scheduled_admit(&self, request: &SchedScanRequest) -> Result<u64, i32> {
        if self.monitor.active()
            || self.suspended.load(Ordering::Acquire)
            || self.dead.load(Ordering::Acquire)
            || self.link_up()
            || self.connected().is_some()
        {
            return Err(EBUSY);
        }
        let state = self.state.try_lock().ok_or(EBUSY)?;
        if state.connection.is_some() || state.scheduled.is_some() {
            return Err(EBUSY);
        }
        let channels =
            super::super::scheduled_start::channels(&self.channels, &self.six_channels, request)
                .map_err(|errno| -errno)?;
        super::super::scheduled_wire::profiles(&request.matches).map_err(|_| EINVAL)?;
        let version = state.hardware.version(1, 0xd).ok_or(EOPNOTSUPP)?.0;
        super::super::scheduled_wire::request_channels(
            version,
            &channels,
            &alloc::vec![false; channels.len()],
            self.mac,
            self.phy,
            request,
        )
        .map_err(|_| EINVAL)?;
        drop(state);
        self.sched.begin().ok_or(EBUSY)
    }

    /// `Device::start_scheduled` for an idle station: restart a stopped
    /// transport, then the firmware start. A failure stops the transport
    /// and ends the request (`SCHED_SCAN_STOPPED`); a request the host
    /// already stopped is not started.
    async fn scheduled_start(&self, epoch: u64, request: SchedScanRequest) {
        let mut state = self.state.lock().await;
        if !self.sched.current(epoch) {
            return;
        }
        let started = self
            .scheduled_start_locked(&mut state, epoch, request)
            .await;
        if !started && self.sched.current(epoch) {
            self.sched.end_epoch(epoch);
            let (opcode, record) = scheduled::stopped_report();
            let _ = self.report(opcode, &record);
        }
    }

    async fn scheduled_start_locked(
        &self,
        state: &mut State,
        epoch: u64,
        request: SchedScanRequest,
    ) -> bool {
        if state.connection.is_some()
            || state.scheduled.is_some()
            || state.monitor.is_some()
            || self.monitor.active()
            || self.suspended.load(Ordering::Acquire)
        {
            return false;
        }
        if (state.needs_reset || state.hardware.is_failed()) && self.recover(state).await.is_err() {
            return false;
        }
        let Ok(channels) =
            super::super::scheduled_start::channels(&self.channels, &self.six_channels, &request)
        else {
            return false;
        };
        let Ok(local) = super::super::scheduled_start::address(self.mac, &request) else {
            return false;
        };
        let Ok(profile) = super::super::scheduled_wire::profiles(&request.matches) else {
            return false;
        };
        let Some(version) = state.hardware.version(1, 0xd).map(|v| v.0) else {
            return false;
        };
        state.needs_reset = true;
        state.stop_completed = false;
        let result = crate::future_heap::build(|| {
            super::super::scheduled_start::firmware_start(
                &mut state.hardware,
                &self.policy,
                self.phy,
                &channels,
                &request,
                local,
                &profile,
                version,
                None,
            )
        })
        .await;
        if result.is_err() {
            log(format_args!("scheduled scan start failed"));
            let _ = self.stop_locked(state).await;
            return false;
        }
        state.needs_reset = false;
        state.scheduled = Some(Box::new(scheduled::Owner {
            epoch,
            request,
            channels,
            results: Vec::new(),
        }));
        // A STOP during the firmware start: retire at once.
        if !self.sched.current(epoch) {
            self.retire_scheduled(state).await;
        }
        true
    }

    /// `Device::retire_scheduled` (idle owner): SCAN_ABORT_UMAC of the
    /// scheduled UID; a failed abort runs the bounded transport stop.
    async fn retire_scheduled(&self, state: &mut State) {
        if state.scheduled.take().is_none() {
            return;
        }
        state.hardware.clear_rf_policy();
        let result = crate::future_heap::build(|| {
            super::super::scheduled_start::abort(&mut state.hardware, false)
        })
        .await;
        if result.is_err() {
            let _ = self.stop_locked(state).await;
        }
    }

    /// The step's scheduled-scan outcome (`scheduled_step_with_budget`):
    /// a request the host dropped is retired; a malformed notification
    /// stops the transport and ends the request; matches are published;
    /// a firmware completion ends the request.
    async fn scheduled_pass(
        &self,
        state: &mut State,
        pass: super::super::scheduled_start::Pass,
        step: &mut Step,
    ) {
        let Some(epoch) = state.scheduled.as_ref().map(|owner| owner.epoch) else {
            return;
        };
        if !self.sched.current(epoch) {
            self.retire_scheduled(state).await;
            return;
        }
        if pass.malformed {
            state.scheduled = None;
            state.hardware.clear_rf_policy();
            let _ = self.stop_locked(state).await;
            self.sched.end_epoch(epoch);
            step.reports.push(scheduled::stopped_report());
            return;
        }
        if let Some(owner) = state.scheduled.as_ref() {
            if pass.publish && !owner.results.is_empty() && !pass.stopped {
                step.reports
                    .extend(scheduled::results_reports(&owner.results));
            }
        }
        if pass.stopped {
            state.scheduled = None;
            state.hardware.clear_rf_policy();
            self.sched.end_epoch(epoch);
            step.reports.push(scheduled::stopped_report());
        }
    }

    // ── Monitor (`monitor_device.rs`) ─────────────────────────────────

    fn monitor_plan(
        &self,
        channel: narf_wireless::monitor::Channel,
    ) -> Result<monitor_wire::Plan, WirelessError> {
        monitor_wire::Plan::new(channel, self.phy, &self.channels, &self.six_channels)
    }

    /// `Device::retire_monitor`: drop the capture token and the listener;
    /// the caller's transport stop or restart retires the firmware contexts.
    fn retire_monitor(&self, state: &mut State) {
        self.monitor.end();
        state.monitor = None;
    }

    /// `Device::monitor_start_locked`: restart a stopped transport, run
    /// the listener's firmware sequence (with the injection emission
    /// program when policy and MCC permit, as built in), and only after
    /// its receipts begin the capture and register the injection hook.
    async fn monitor_start(&self, state: &mut State) {
        let Some(plan) = self
            .monitor
            .channel()
            .and_then(|channel| self.monitor_plan(channel).ok())
        else {
            self.monitor.refuse();
            return;
        };
        if (state.needs_reset || state.hardware.is_failed()) && self.recover(state).await.is_err() {
            self.monitor.refuse();
            return;
        }
        let result = crate::future_heap::build(|| {
            monitor_session::Session::start_listener(
                &mut state.hardware,
                plan,
                self.mac,
                Some((&self.policy, self.tx_chains)),
            )
        })
        .await;
        let Ok(session) = result else {
            log(format_args!("monitor listener start failed"));
            self.monitor.refuse();
            let _ = self.stop_locked(state).await;
            return;
        };
        if !self
            .monitor
            .begin(session.injector.is_some(), monitor_tx_callback)
        {
            let _ = self.stop_locked(state).await;
            return;
        }
        state.monitor = Some(Box::new(session));
    }

    /// `Device::monitor_step`: follow administrative UP/DOWN, then copy
    /// REPLY_RX_MPDU_CMD (and mvm RX_NO_DATA_NOTIF) captures as radiotap to
    /// AF_PACKET.
    async fn monitor_step(&self, state: &mut State) {
        let want = self.monitor.wanted();
        let running = state.monitor.is_some();
        if want != running {
            if !want {
                self.retire_monitor(state);
                let _ = self.stop_locked(state).await;
            } else if !self.monitor.refused() {
                self.monitor_start(state).await;
            }
            return;
        }
        if !running {
            if !state.needs_reset && !state.stop_completed && !state.hardware.is_failed() {
                let _ = state.hardware.poll();
            }
            state.hardware.notifications.clear();
            return;
        }
        let frames = {
            let State {
                hardware, monitor, ..
            } = &mut *state;
            let Some(session) = monitor.as_mut() else {
                return;
            };
            if hardware.poll().is_err() {
                None
            } else {
                hardware.retire_transmits();
                let mut frames = Vec::new();
                for _ in 0..RECEIVE_BUDGET {
                    let Some(packet) = hardware.notifications.pop_front() else {
                        break;
                    };
                    let frame = match (packet.header.group_id, packet.header.cmd) {
                        (0, 0xc1) => session
                            .capture
                            .capture(&packet.payload, packet.receive_queue),
                        // mvm RX_NO_DATA_NOTIF, default queue only
                        // (iwl_mvm_rx_mq); the MLD decoder refuses it.
                        (5, 0xf5) if packet.receive_queue == 0 => {
                            session.capture.no_data(&packet.payload)
                        }
                        _ => None,
                    };
                    frames.extend(frame);
                }
                // Drain buffered injections onto the monitor station
                // queue, as the built-in pump does; a failed transport
                // stops the listener.
                match monitor_session::drain_injection(
                    &self.monitor.inject_queue,
                    hardware,
                    session,
                ) {
                    Ok(()) => Some(frames),
                    Err(_) => None,
                }
            }
        };
        match frames.map(|frames| self.monitor.publish(frames)) {
            Some(true) => {}
            // A stale token: stop; the next pass restarts while still UP.
            Some(false) => {
                self.retire_monitor(state);
                let _ = self.stop_locked(state).await;
            }
            None => {
                self.monitor.refuse();
                self.retire_monitor(state);
                let _ = self.stop_locked(state).await;
            }
        }
    }

    /// Unsolicited carrier loss (`notify_disconnect(name, 1, false)` built in).
    fn report_loss(&self) {
        let _ = self.report(
            wifi::OP_DISCONNECTED,
            &encode_disconnected(wifi::REASON_UNSPECIFIED, false),
        );
    }
}

/// `Device`'s `queue_ethernet`: EAPOL to the in-driver supplicant, data to
/// the stack once the port is authorized.
fn queue_ethernet(
    bytes: Vec<u8>,
    authorized: bool,
    eapol: &mut VecDeque<Vec<u8>>,
    step: &mut Step,
) {
    if bytes.len() >= 14 && bytes[12..14] == [0x88, 0x8e] {
        if eapol.len() < 16 {
            eapol.push_back(bytes);
        }
    } else if authorized {
        step.output.push(bytes);
    }
}

/// Netif TX: the stack hands one Ethernet frame (borrowed for this call).
/// The KABI monitor-TX hook (`ieee80211_monitor_start_xmit`): buffer one
/// radiotap frame for the current capture generation; the service step
/// drains it onto the monitor station queue.
extern "C" fn monitor_tx_callback(_dev: u64, frame: *const u8, len: usize) -> i32 {
    let Some(radio) = radio() else {
        return ENODEV;
    };
    if frame.is_null() || len == 0 {
        return EINVAL;
    }
    // SAFETY: the kernel lends `len` readable bytes for the call.
    let bytes = unsafe { core::slice::from_raw_parts(frame, len) };
    radio.monitor.inject_frame(bytes)
}

extern "C" fn tx_callback(_dev: u64, frame: *const u8, len: usize) -> i32 {
    let Some(radio) = radio() else {
        return ENODEV;
    };
    if frame.is_null() || len < 14 || !radio.link_up() {
        return ENOBUFS;
    }
    // SAFETY: the bridge lends `len` readable bytes for the call.
    let bytes = unsafe { core::slice::from_raw_parts(frame, len) }.to_vec();
    let mut queue = radio.tx.lock();
    if queue.len() >= TX_QUEUE_MAX {
        return ENOBUFS;
    }
    queue.push_back(bytes);
    0
}

/// Family-host events: queue the work on the executor and accept it; the
/// outcome is reported when it completes.
extern "C" fn event_callback(dev: u64, event: u32, payload: *const u8, len: usize) -> i32 {
    // One session per device: a Gen2 (MVM) radio takes the same events.
    let Some(radio) = radio() else {
        return super::mvm_netdev::event_callback(dev, event, payload, len);
    };
    let bytes = if len == 0 || payload.is_null() {
        Vec::new()
    } else {
        // SAFETY: the gate lends `len` readable bytes for the call.
        unsafe { core::slice::from_raw_parts(payload, len) }.to_vec()
    };
    // A monitor netdev scans and joins nothing (`Device::scan` built in).
    if (radio.suspended.load(Ordering::Acquire) || radio.monitor.active())
        && matches!(
            event,
            wifi::EVENT_SCAN_REQUEST | wifi::EVENT_CONNECT | narf_wireless::module_wire::EVENT_ROAM
        )
    {
        return EBUSY;
    }
    match event {
        monitor::EVENT_SET_IFTYPE => {
            let busy = radio.link_up()
                || radio.connected().is_some()
                || radio.suspended.load(Ordering::Acquire)
                || radio.dead.load(Ordering::Acquire)
                || radio
                    .state
                    .try_lock()
                    .is_none_or(|state| state.connection.is_some() || state.monitor.is_some());
            radio
                .monitor
                .set_mode(&bytes, busy, monitor::default_channel(&radio.channels))
        }
        monitor::EVENT_SET_MONITOR_CHANNEL => radio
            .monitor
            .set_channel(&bytes, |channel| radio.monitor_plan(channel)),
        narf_wireless::module_wire::EVENT_SCHED_SCAN_START => {
            let Ok(request) = narf_wireless::module_wire::decode_sched_scan_request(&bytes) else {
                return EINVAL;
            };
            match radio.scheduled_admit(&request) {
                Ok(epoch) => {
                    let _ = super::EXEC.spawn(async move {
                        radio.scheduled_start(epoch, request).await;
                    });
                    0
                }
                Err(errno) => errno,
            }
        }
        narf_wireless::module_wire::EVENT_SCHED_SCAN_STOP => {
            radio.sched.end();
            let _ = super::EXEC.spawn(async move {
                let mut state = radio.state.lock().await;
                radio.retire_scheduled(&mut state).await;
            });
            0
        }
        wifi::EVENT_SCAN_REQUEST => {
            let Some(request) = decode_scan_request(&bytes) else {
                return EINVAL;
            };
            let _ = super::EXEC.spawn(async move { scan_and_report(&radio, request).await });
            0
        }
        wifi::EVENT_CONNECT => {
            let Some(request) = decode_connect(&bytes) else {
                return EINVAL;
            };
            let _ = super::EXEC.spawn(async move { connect_and_report(&radio, request).await });
            0
        }
        narf_wireless::module_wire::EVENT_ROAM => {
            let Some(request) = decode_connect(&bytes) else {
                return EINVAL;
            };
            let _ = super::EXEC.spawn(async move { roam_and_report(&radio, request).await });
            0
        }
        wifi::EVENT_DISCONNECT => {
            let _ = super::EXEC.spawn(async move {
                if radio.disassociate().await.is_err() {
                    log(format_args!("disconnect stopped the transport"));
                }
                // Reported after the native teardown, and also when not
                // associated, so the host's wait completes.
                let _ = radio.report(
                    wifi::OP_DISCONNECTED,
                    &encode_disconnected(wifi::REASON_DEAUTH_LEAVING, true),
                );
            });
            0
        }
        wifi::EVENT_SCAN_ABORT => {
            radio.abort.store(true, Ordering::Release);
            0
        }
        // ieee80211_set_power_mgmt: the next worker step applies it.
        wifi::EVENT_SET_POWER_SAVE if bytes.len() == 4 && bytes[0] <= 1 => {
            radio.power_save.store(bytes[0] == 1, Ordering::Release);
            0
        }
        wifi::EVENT_SET_POWER_SAVE => EINVAL,
        // The built-in `add_key` list: WEP and TKIP keys through the
        // external supplicant (§3.89).
        wifi::EVENT_ADD_KEY
        | wifi::EVENT_DEL_KEY
        | wifi::EVENT_SET_AUTHORIZED
        | wifi::EVENT_CONTROL_PORT_TX => external_event(
            &radio.external,
            radio.mac,
            super::super::sc_security::station_key_ciphers(true),
            event,
            &bytes,
        ),
        _ => radio
            .ext
            .event(event, &bytes)
            .or_else(|| radio.wowlan.event(event, &bytes, radio.connected()))
            .unwrap_or(EOPNOTSUPP),
    }
}

async fn scan_and_report(radio: &Radio, request: ScanRequest) {
    let status = match radio.scan(request).await {
        Ok(results) => {
            *radio.last_scan.lock() = results.iter().map(|(bss, _)| bss.clone()).collect();
            for (bss, ies) in results {
                let _ = radio.report(wifi::OP_SCAN_RESULT, &encode_scan_result(&bss, &ies));
            }
            0i32
        }
        Err(ScanError::Aborted) => ECANCELED,
        Err(ScanError::Wireless(WirelessError::Busy)) => EBUSY,
        Err(ScanError::Wireless(WirelessError::InvalidArgs)) => EINVAL,
        Err(ScanError::Wireless(WirelessError::NotSupported)) => EOPNOTSUPP,
        Err(ScanError::Wireless(_)) => EIO,
    };
    let _ = radio.report(wifi::OP_SCAN_DONE, &status.to_le_bytes());
}

async fn connect_and_report(radio: &Radio, request: ConnectRequest) {
    let (bssid, frequency) = (request.bssid, request.frequency_mhz);
    let result = match radio.resolve_bss(request) {
        Some(request) => {
            let frequency = request.frequency_mhz;
            radio
                .associate(request)
                .await
                .map(|bssid| (bssid, frequency))
        }
        None => Err(WirelessError::InvalidArgs),
    };
    match result {
        Ok((bssid, frequency)) => {
            let _ = radio.report(
                wifi::OP_CONNECT_RESULT,
                &encode_connect_result(0, bssid, frequency),
            );
        }
        Err(error) => {
            log(format_args!("connect failed: {:?}", error));
            let _ = radio.report(
                wifi::OP_CONNECT_RESULT,
                &encode_connect_result(wifi::STATUS_UNSPECIFIED_FAILURE, bssid, frequency),
            );
        }
    }
}

/// `ROAM`: `CONNECT_RESULT`, then `DISCONNECTED` when the failed
/// reassociation had already left the old AP (cfg80211 reports the lost
/// connection).
async fn roam_and_report(radio: &Radio, request: ConnectRequest) {
    let (bssid, frequency) = (request.bssid, request.frequency_mhz);
    match radio.roam(request).await {
        Ok(bssid) => {
            let _ = radio.report(
                wifi::OP_CONNECT_RESULT,
                &encode_connect_result(0, bssid, frequency),
            );
        }
        Err((error, lost)) => {
            log(format_args!("roam failed: {:?}", error));
            let _ = radio.report(
                wifi::OP_CONNECT_RESULT,
                &encode_connect_result(wifi::STATUS_UNSPECIFIED_FAILURE, bssid, frequency),
            );
            if lost {
                radio.report_loss();
            }
        }
    }
}

// ── Wire records (`WIFI` v2, little-endian; `module_host.rs`) ─────────────

pub(super) fn encode_connect_result(status: u16, bssid: [u8; 6], frequency_mhz: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    out.extend_from_slice(&status.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&bssid);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&frequency_mhz.to_le_bytes());
    out
}

pub(super) fn encode_disconnected(reason: u16, local: bool) -> [u8; 4] {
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

pub(super) fn encode_scan_result(bss: &BssInfo, ies: &[u8]) -> Vec<u8> {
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

pub(super) fn decode_scan_request(b: &[u8]) -> Option<ScanRequest> {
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

/// Decode `CONNECT` (`module_host::encode_connect`): Open, a 32-byte PMK, or
/// an SAE password.
pub(super) fn decode_connect(b: &[u8]) -> Option<ConnectRequest> {
    if b.len() < 20 || b[7] != 0 || b[13] != 0 || b[18..20] != [0, 0] {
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
    let secret_at = 20 + ssid_len + ie_len;
    let secret = b.get(secret_at..secret_at + secret_len)?;
    if secret_at + secret_len != b.len() {
        return None;
    }
    let auth = match security {
        wifi::SECURITY_OPEN if secret.is_empty() => AuthMethod::Open,
        wifi::SECURITY_PSK => AuthMethod::Wpa2Psk(secret.try_into().ok()?),
        wifi::SECURITY_SAE if !secret.is_empty() => AuthMethod::Wpa3Sae {
            password: secret.to_vec(),
        },
        wifi::SECURITY_EXTERNAL => AuthMethod::External(Box::new(
            super::super::external_sme::Join::new(
                decode_external_security(secret)?,
                &ie,
                &super::super::sc_security::EXTERNAL_DATA_CIPHERS,
                &super::super::sc_security::MGMT_CIPHERS,
            )
            .ok()?,
        )),
        _ => return None,
    };
    Some(ConnectRequest {
        bssid,
        frequency_mhz,
        ssid,
        ie,
        auth,
    })
}

/// `SECURITY_EXTERNAL`'s secret (`module_host::encode_external_security`):
/// `use_mfp | privacy | control_port | no_encrypt | over_nl80211 |
/// no_preauth | ethertype u16 (LE)`, each flag 0 or 1.
pub(super) fn decode_external_security(b: &[u8]) -> Option<narf_wireless::ExternalSecurity> {
    let b: &[u8; 8] = b.try_into().ok()?;
    if b[..6].iter().any(|&flag| flag > 1) {
        return None;
    }
    Some(narf_wireless::ExternalSecurity {
        use_mfp: b[0] == 1,
        privacy: b[1] == 1,
        control_port: narf_wireless::ControlPort {
            enabled: b[2] == 1,
            no_encrypt: b[3] == 1,
            over_nl80211: b[4] == 1,
            no_preauth: b[5] == 1,
            ethertype: u16::from_le_bytes([b[6], b[7]]),
        },
    })
}

/// `ADD_KEY` (`module_host::encode_add_key`): `idx | pairwise | has_peer |
/// default_mgmt | cipher u32 | peer[6] | key_len | seq_len | key | seq`.
pub(super) fn decode_add_key(b: &[u8]) -> Option<narf_wireless::KeyParams> {
    if b.len() < 16 || b[1] > 1 || b[2] > 1 || b[3] > 1 {
        return None;
    }
    let (key_len, seq_len) = (usize::from(b[14]), usize::from(b[15]));
    if key_len > 32 || seq_len > 16 || b.len() != 16 + key_len + seq_len {
        return None;
    }
    let mut peer = [0u8; 6];
    peer.copy_from_slice(&b[8..14]);
    Some(narf_wireless::KeyParams {
        idx: b[0],
        pairwise: b[1] == 1,
        peer: (b[2] == 1).then_some(peer),
        cipher: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        key: b[16..16 + key_len].to_vec(),
        seq: b[16 + key_len..].to_vec(),
        default_mgmt: b[3] == 1,
    })
}

/// `CONTROL_PORT_RX`: `src[6] | proto u16 (BE) | unencrypted u8 |
/// reserved u8 | pdu` (`cfg80211_rx_control_port`), from the 802.3 frame.
pub(super) fn encode_control_port_rx(
    rx: &super::super::external_sme::ControlRx,
) -> Option<Vec<u8>> {
    if rx.ethernet.len() < 14 {
        return None;
    }
    let mut record = Vec::with_capacity(rx.ethernet.len() - 4);
    record.extend_from_slice(&rx.ethernet[6..14]);
    record.push(u8::from(rx.unencrypted));
    record.push(0);
    record.extend_from_slice(&rx.ethernet[14..]);
    Some(record)
}

/// External-supplicant events (`FLAG_EXTERNAL_SME`): the same synchronous
/// admission as the built-in device, applied by the service in order.
/// `ciphers` are the RSN suite types the radio's firmware installs; `mac`
/// is the station address control-port frames are sent from. Returns 0 or
/// a negative errno.
pub(super) fn external_event(
    requests: &super::super::external_sme::Requests,
    mac: [u8; 6],
    ciphers: &[u8],
    event: u32,
    b: &[u8],
) -> i32 {
    let result = match event {
        wifi::EVENT_ADD_KEY => match decode_add_key(b) {
            Some(key) => requests.add_key(key, ciphers),
            None => return EINVAL,
        },
        wifi::EVENT_DEL_KEY if b.len() == 10 && b[1] <= 1 && b[2] <= 1 && b[3] == 0 => {
            let mut peer = [0u8; 6];
            peer.copy_from_slice(&b[4..10]);
            requests.del_key(b[0], b[1] == 1, (b[2] == 1).then_some(peer))
        }
        wifi::EVENT_SET_AUTHORIZED if b.len() == 8 && b[6] <= 1 && b[7] == 0 => {
            let mut peer = [0u8; 6];
            peer.copy_from_slice(&b[..6]);
            requests.authorize(peer, b[6] == 1)
        }
        wifi::EVENT_CONTROL_PORT_TX if b.len() >= 10 && b[8] <= 1 && b[9] == 0 => {
            let mut dest = [0u8; 6];
            dest.copy_from_slice(&b[..6]);
            let proto = u16::from_be_bytes([b[6], b[7]]);
            requests.transmit(mac, dest, proto, b[10..].to_vec(), b[8] == 1, None)
        }
        _ => return EINVAL,
    };
    match result {
        Ok(()) => 0,
        Err(errno) => -errno,
    }
}

/// `REGISTER_WIPHY` from the NVM (the built-in `get_wireless_info`, station
/// subset): station mode, the NVM's channels per band, HT/VHT/HE/EHT, the
/// built-in cipher list, the in-driver SME and the station extensions.
fn encode_register_wiphy(radio: &Radio) -> Vec<u8> {
    let (mut b2, mut b5, mut b6) = (Vec::new(), Vec::new(), Vec::new());
    for &ch in &radio.channels {
        let list = if ch <= 14 { &mut b2 } else { &mut b5 };
        if list.len() < wifi::MAX_CHANNELS_PER_BAND && !list.contains(&ch) {
            list.push(ch);
        }
    }
    for ch in &radio.six_channels {
        if b6.len() < wifi::MAX_CHANNELS_PER_BAND && !b6.contains(&ch.number) {
            b6.push(ch.number);
        }
    }
    let phy = radio.phy;
    let hw =
        u8::from(phy.ht) | u8::from(phy.vht) << 1 | u8::from(phy.he) << 2 | u8::from(phy.eht) << 3;
    // The built-in wiphy's list (mld/mac80211.c `mld_ciphers`): WEP and
    // TKIP need the Michael MIC failure report (station_ext.rs).
    let ciphers = super::super::sc_security::station_cipher_suites(true, true);
    let bands: Vec<(u32, &Vec<u8>)> = [(2412u32, &b2), (5180, &b5), (5955, &b6)]
        .into_iter()
        .filter(|(_, list)| !list.is_empty())
        .collect();
    let mut out = Vec::new();
    out.extend_from_slice(&radio.ifindex.to_le_bytes());
    out.extend_from_slice(&radio.mac);
    let modes = if radio.monitor.capable {
        wifi::MODE_STATION | monitor::MODE_MONITOR
    } else {
        wifi::MODE_STATION
    };
    out.extend_from_slice(&modes.to_le_bytes());
    out.push(hw);
    out.push(ciphers.len() as u8);
    out.push(bands.len() as u8);
    out.push(
        wifi::FLAG_PSK_OFFLOAD
            | wifi::FLAG_SAE_OFFLOAD
            | wifi::FLAG_REPORTS_DISCONNECT
            | wifi::FLAG_POWER_SAVE
            | wifi::FLAG_EXTERNAL_SME
            | narf_wireless::module_wire::FLAG_EXTENDED,
    );
    out.push(wifi::MAX_SCAN_SSIDS);
    out.push(0);
    out.extend_from_slice(&wifi::MAX_SCAN_IE_LEN.to_le_bytes());
    for c in ciphers {
        out.extend_from_slice(&c.to_le_bytes());
    }
    for (freq, list) in bands {
        out.extend_from_slice(&freq.to_le_bytes());
        out.push(list.len() as u8);
        out.push(0);
        out.extend_from_slice(list);
    }
    // `Device::supports_roam` (station iftype).
    let mut ext = station_ext::EXT
        | narf_wireless::module_wire::ext::ROAM
        | narf_wireless::module_wire::ext::SCHED_SCAN;
    if radio.wowlan_api.is_some() {
        ext |= narf_wireless::module_wire::ext::WOWLAN;
    }
    // `monitor_wire::flags_supported`: CONTROL and OTHER_BSS.
    if radio.monitor.capable {
        ext |= narf_wireless::module_wire::ext::MONITOR_FLAGS;
    }
    out.extend_from_slice(&ext.to_le_bytes());
    out
}

/// `wiphy->wowlan` registration (`Device::wowlan_admit`): the exact D3
/// surface of the image on an AX210+ D3 transport, with the op-mode Linux
/// drives it with.
fn wowlan_admit(hardware: &Hardware, executable: &[u8]) -> Option<mld_d3::Api> {
    if !hardware.gen3_d3_transport() {
        return None;
    }
    let parsed = parse_ucode(executable).ok()?;
    let op = if hardware.is_mvm89() {
        mld_d3::OpMode::Mvm
    } else {
        mld_d3::OpMode::Mld
    };
    mld_d3::Api::admit(&parsed.api, op).ok()
}

/// Open the device's `WIFI` session (before the netdev, so the bridge names
/// it `wlan%d`). `None` when refused.
pub(crate) fn open_session() -> Option<u64> {
    let mut session = 0u64;
    // SAFETY: `event_callback` is a valid extern "C" fn in this image;
    // `session` is a live local.
    let rc = unsafe {
        ffi::narf_wireless_open_with_event(
            super::device(),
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
        return None;
    }
    Some(session)
}

/// Publish the radio (the module build's `start_pumps` + registration):
/// netdev, wiphy, then the service task.
pub(crate) fn publish(
    session: u64,
    hardware: Hardware,
    mac: [u8; 6],
    nvm: station_api::Nvm,
    firmware: Firmware,
) {
    let mut ifindex = 0u32;
    // SAFETY: `mac` names six readable bytes; `tx_callback` is a valid extern
    // "C" fn in this image; `ifindex` is a live local.
    let rc = unsafe {
        ffi::narf_netif_register_with_context(
            super::device(),
            mac.as_ptr(),
            tx_callback as usize,
            &mut ifindex,
        )
    };
    if rc != 0 {
        log(format_args!("netdev registration refused ({rc})"));
        return;
    }
    let wowlan_api = wowlan_admit(&hardware, &firmware.executable);
    let monitor_capable = monitor_session::supported(&hardware);
    let sched = scheduled::Host::boxed(Some(scheduled::gen3_support(
        nvm.channels.len() + nvm.six_channels.len(),
    )));
    let radio = Arc::new(Radio {
        mac,
        ifindex,
        session,
        channels: nvm.channels,
        six_channels: nvm.six_channels,
        tx_chains: nvm.tx_chains,
        rx_chains: nvm.rx_chains,
        phy: nvm.phy,
        firmware,
        state: Mutex::new(State {
            hardware,
            beacons: Vec::new(),
            connection: None,
            eapol: VecDeque::new(),
            pending: None,
            needs_reset: false,
            stop_completed: false,
            monitor: None,
            scheduled: None,
            net_detect: None,
        }),
        policy: mld_policy::Source::native(),
        policy_fence: IrqSafeSpinLock::new(None),
        up: AtomicBool::new(false),
        bssid: AtomicU64::new(0),
        dead: AtomicBool::new(false),
        abort: AtomicBool::new(false),
        suspended: AtomicBool::new(false),
        power_save: AtomicBool::new(super::super::ps::ps_on_by_default(
            super::super::ps::POWER_SCHEME,
        )),
        external: Box::new(super::super::external_sme::Requests::new()),
        ext: Box::new(station_ext::Settings::new()),
        wowlan_api,
        wowlan: wowlan::Host::boxed(wowlan_api.map(|api| api.base)),
        handoff: IrqSafeSpinLock::new(None),
        tx: IrqSafeSpinLock::new(VecDeque::new()),
        last_scan: IrqSafeSpinLock::new(Vec::new()),
        monitor: monitor::Host::boxed(monitor_capable, ifindex),
        sched,
    });
    let rc = radio.report(wifi::OP_REGISTER_WIPHY, &encode_register_wiphy(&radio));
    if let Some((opcode, record)) = radio
        .wowlan
        .support_report(wowlan_api.map(|api| api.support()))
        .filter(|_| rc == 0)
    {
        let _ = radio.report(opcode, &record);
    }
    if let Some((opcode, record)) = radio.sched.support_report().filter(|_| rc == 0) {
        let _ = radio.report(opcode, &record);
    }
    if rc != 0 {
        log(format_args!("wiphy registration refused ({rc})"));
    } else {
        log(format_args!("wlan (ifindex {ifindex}) up"));
    }
    *RADIO.lock() = Some(radio.clone());
    let _ = super::EXEC.spawn(radio.service());
}

/// System suspend of a Gen3 radio: `None` when none is bound.
pub(super) async fn system_suspend(wow_allowed: bool) -> Option<i32> {
    let radio = radio()?;
    Some(match radio.system_suspend(wow_allowed).await {
        Ok(()) => 0,
        Err(WirelessError::Busy) => EBUSY,
        Err(_) => EIO,
    })
}

/// System resume of a Gen3 radio: `None` when none is bound.
pub(super) async fn system_resume() -> Option<i32> {
    let radio = radio()?;
    Some(match radio.system_resume().await {
        Ok(()) => 0,
        Err(_) => EIO,
    })
}

/// The associated BSSID, for diagnostics.
pub(crate) fn connected_bssid() -> Option<[u8; 6]> {
    radio().and_then(|radio| radio.connected())
}
