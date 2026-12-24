// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! The module build's Gen2 (AX200/AX201) station netdev and wiphy.
//!
//! Built in, `mvm_device::Device` publishes the retained API77 MVM owner
//! ([`Owner`]) as a `WirelessNetIface` with frame rings, AP/P2P roles,
//! scheduled scan, WoWLAN and system PM. This is its station subset, over
//! the same owner and the same publication fences, through the netif bridge
//! and the `WIFI` family host (version 2):
//!
//! - **scan** — `Operation::Scan`: passive (`station_scan`) or, when asked,
//!   active at the signed scan-power program (`active_scan_using`), then the
//!   same post-scan policy re-check and SSID filter;
//! - **connect** — `Operation::Join`: the 10 s scan-freshness bound, the
//!   station offer, the policy restriction, the signed platform-power
//!   program (`Environment::native`'s selection: feature, nested-BA, then
//!   station program), `station_join` with the native WPA2-PSK four-way owner
//!   or host SAE plus PMF, then the controlled-port publication fence;
//! - **service** — `step_native`'s station branch: idle polling, RX with the
//!   rekey hand-off (`Operation::Maintain`), beacon/data liveness, TX
//!   publication with the BA-pipeline / A-MSDU batching (`Operation::Transmit`);
//! - **external supplicant** — `FLAG_EXTERNAL_SME`: a `SECURITY_EXTERNAL`
//!   CONNECT joins with `Credential::External` and the supplicant's
//!   elements; ADD_KEY/DEL_KEY/SET_AUTHORIZED/CONTROL_PORT_TX are admitted
//!   by external_sme.rs and applied by `Operation::Maintain`
//!   (`apply_external_using`), received control-port frames are reported as
//!   CONTROL_PORT_RX;
//! - **disconnect** — `Operation::Close`;
//! - **recovery** — a failed owner is restarted (`Operation::Recover`)
//!   before the next scan;
//! - **system sleep** (`module/system_pm.rs`) — `system_suspend` /
//!   `system_resume`: an associated station with a WoWLAN configuration
//!   enters D3 (`Operation::WowlanSuspend` / `WowlanResume`, module
//!   `wowlan.rs`), an idle one with `nd_config` runs net-detect
//!   (`Operation::NetDetectSuspend`, `module/mvm_net_detect.rs`); otherwise
//!   leave the BSS, `Operation::Suspend`, and the retained restart on
//!   resume;
//! - **station extensions** (`module/station_ext.rs`) — CQM, channel
//!   switch and Michael MIC failure events, station statistics and survey,
//!   the user TX power, as `step_native` raises and applies them;
//! - **monitor** (`module/monitor.rs`) — `mvm_monitor_device.rs`'s
//!   down-only role switch and channel, and on administrative UP the
//!   API77 listener (`Owner::monitor_start` with the injection power
//!   source) with its captures published to AF_PACKET and, when its
//!   emission program is installed, radiotap injection through the KABI
//!   monitor-TX hook onto the sniffer queue;
//! - **scheduled scan** (`module/mvm_scheduled.rs`) — the idle station's
//!   API77 periodic scan (`mvm_scheduled_device.rs`'s owner) over
//!   `ext::SCHED_SCAN`; a host scan, join or close stops it first.
//!
//! Every operation runs under `begin`'s fence: the executable/PCI source,
//! the current regulatory domain's channel policy and, for maintenance and
//! TX, the current power qualification. Signed power programs are read
//! through the module's firmware loader with their verified signer, as built
//! in. Not carried: AP/P2P; no control-port TX status (the WIFI v2 host
//! has no record for it).

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::{poll_fn, Future};
use core::pin::pin;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::task::Poll;

use narf_wireless::reg::RegulatoryDomain;
use narf_wireless::scan::BssSecurity;
use narf_wireless::{BssInfo, ScanRequest, WirelessError};
use zeroize::Zeroizing;

use super::super::connection::AuthMethod;
use super::super::monitor_rx::{Capture, Decoder, Layout};
use super::super::monitor_session::{self, Session};
use super::super::mvm_boot::{
    self, Credential, LegacyReceive, Owner, Phase, PowerEmission, TxPowerSource,
};
use super::super::mvm_publication::{Power, Publication, Source};
use super::super::runtime::Hardware;
use super::firmware_asset::{self, Asset};
use super::kernel::narf_capabilities::{Cap, Read};
use super::kernel::narf_firmware::{self, FirmwareBlob};
use super::kernel::narf_lib::mutex::Mutex;
use super::kernel::narf_lib::sync::IrqSafeSpinLock;
use super::kernel::narf_time;
use super::monitor;
use super::netdev::{self, ffi, wifi, ConnectRequest};
use super::scheduled;
use super::station_ext;
use super::wowlan;

#[path = "mvm_net_detect.rs"]
mod gen2_net_detect;
#[path = "mvm_scheduled.rs"]
mod gen2_scheduled;

const ENOBUFS: i32 = -105;
const EBUSY: i32 = -16;
const EIO: i32 = -5;
const EINVAL: i32 = -22;
const ENODEV: i32 = -19;
const EOPNOTSUPP: i32 = -95;
/// Frames queued between the stack and the station.
const TX_QUEUE_MAX: usize = 512;
/// The built-in scan-freshness bound for a join (10 s).
const SCAN_FRESH_NS: u64 = 10_000_000_000;
/// How often the service re-reads the kernel's regulatory domain.
const REGULATORY_REFRESH_NS: u64 = 1_000_000_000;
/// The largest signed power program (`mvm_device`'s loads).
const POWER_RECORD_MAX: usize = 64;

/// `Environment::native().policy`.
fn policy() -> Result<RegulatoryDomain, &'static str> {
    super::super::reg_source::get_domain().ok_or("MVM authenticated policy unavailable")
}

/// `Environment::native().nonce`.
fn nonce() -> Result<[u8; 32], &'static str> {
    super::super::security::fresh_nonce()
}

fn load_signed(name: &str) -> Result<Asset, narf_firmware::FirmwareError> {
    let authority = narf_firmware::trusted_loader_authority()
        .and_then(|cap| cap.derive().ok())
        .ok_or(narf_firmware::FirmwareError::AuthorityRevoked)?;
    firmware_asset::load(&authority, name, POWER_RECORD_MAX, true)
}

/// `Environment::native().scan_power`: Linux unless the
/// `signed-tx-qualification` crate feature requires the signed program.
fn scan_power(owner: &mut Owner, channels: &[u8]) -> Result<TxPowerSource, &'static str> {
    if !TxPowerSource::REQUIRED {
        return Ok(TxPowerSource::Linux);
    }
    let request = owner.scan_power_request(channels)?;
    let source = load_signed(&request.name)
        .map_err(|_| "MVM signed active-scan power source unavailable")?;
    Ok(TxPowerSource::Signed(source, request.binding))
}

/// `Environment::native().power`. Linux (default): the widest offered
/// feature set, no signed program. With `signed-tx-qualification`: the
/// widest signed program present — a feature program, else the nested-BA
/// program, else the station program. An absent optional program falls
/// back; an invalid one never downgrades.
fn station_power(owner: &mut Owner) -> Result<TxPowerSource, &'static str> {
    if !TxPowerSource::REQUIRED {
        owner.select_linux_features();
        return Ok(TxPowerSource::Linux);
    }
    for bits in owner.feature_offers() {
        let request = owner.transmit_power_request_for(PowerEmission::Features(bits))?;
        match load_signed(&request.name) {
            Ok(source) => {
                owner.select_feature_power(&source, request.binding, bits)?;
                return Ok(TxPowerSource::Signed(source, request.binding));
            }
            Err(narf_firmware::FirmwareError::NotFound) => {}
            Err(_) => return Err("MVM signed feature power source invalid"),
        }
    }
    if owner.nested_ba_offer() {
        let request = owner.transmit_power_request_for(PowerEmission::Ht20NestedBa)?;
        match load_signed(&request.name) {
            Ok(source) => {
                owner.select_nested_power(&source, request.binding)?;
                return Ok(TxPowerSource::Signed(source, request.binding));
            }
            Err(narf_firmware::FirmwareError::NotFound) => {}
            Err(_) => return Err("MVM signed nested BA power source invalid"),
        }
    }
    let request = owner.station_power_request()?;
    let source =
        load_signed(&request.name).map_err(|_| "MVM signed platform power source unavailable")?;
    Ok(TxPowerSource::Signed(source, request.binding))
}

/// `mvm_device::admitted`, for frames without offload metadata.
fn admitted(bytes: &[u8], mac: [u8; 6]) -> bool {
    (14..=1514).contains(&bytes.len())
        && bytes[6..12] == mac
        && u16::from_be_bytes([bytes[12], bytes[13]]) >= 0x600
        && !matches!(
            u16::from_be_bytes([bytes[12], bytes[13]]),
            0x888e | 0x80f3 | 0x8137
        )
}

/// `mvm_device::channel_frequency`.
fn channel_frequency(channel: u8) -> u32 {
    if channel == 14 {
        2484
    } else if channel <= 13 {
        2407 + u32::from(channel) * 5
    } else {
        5000 + u32::from(channel) * 5
    }
}

struct State {
    owner: Box<Owner>,
    /// The next frame to publish.
    pending: Option<Vec<u8>>,
    /// When the last scan started (its observations' age bound).
    scan_time: Option<u64>,
    /// The running monitor listener (`mvm_monitor_device.rs`).
    monitor: Option<Box<Session>>,
    /// The running scheduled scan (`mvm_device` `state.scheduled`).
    scheduled: Option<Box<gen2_scheduled::Running>>,
    /// The net-detect scan firmware runs in D3 (`mvm_device` `d3_scan`).
    d3_scan: Option<Box<mvm_boot::scheduled::Scheduled>>,
}

/// One bound Gen2 radio (module build).
struct Radio {
    mac: [u8; 6],
    ifindex: u32,
    session: u64,
    channels: Vec<u8>,
    wpa2: bool,
    sae: bool,
    /// The firmware installs GCMP/GCMP-256/BIP-GMAC (new RX API).
    aead: bool,
    ht20: bool,
    vht: bool,
    he: bool,
    irq: Option<u8>,
    firmware: Cap<FirmwareBlob, Read>,
    source: Source,
    state: Mutex<State>,
    /// `wdev->ps` from the host's SET_POWER_SAVE (ps.rs).
    power_save: AtomicBool,
    /// The owner failed: restart before the next scan.
    terminal: AtomicBool,
    /// System sleep stopped the transport (system_pm.rs).
    suspended: AtomicBool,
    /// A close is in progress (`Owner::bind_station_stop`).
    stopping: Arc<AtomicBool>,
    /// Carrier and the controlled port.
    up: AtomicBool,
    port: AtomicBool,
    /// bit 56 = associated, low 48 bits = BSSID (LE), as built in.
    bssid: AtomicU64,
    generation: Arc<AtomicU64>,
    /// The controlled port's publication authority.
    fence: IrqSafeSpinLock<Option<Publication>>,
    /// External-supplicant key/port/control-port requests (external_sme.rs).
    external: Box<super::super::external_sme::Requests>,
    /// The host's CQM and TX power requests (station_ext.rs).
    ext: Box<station_ext::Settings>,
    /// WoWLAN (`wowlan_capable`, `wowlan`, `rekey_data` built in).
    wowlan: Box<wowlan::Host>,
    tx: IrqSafeSpinLock<VecDeque<Vec<u8>>>,
    last_scan: IrqSafeSpinLock<Vec<BssInfo>>,
    /// Monitor mode (`mvm_monitor_device.rs`'s netdev state).
    monitor: Box<monitor::Host>,
    /// The host's scheduled-scan request (`ext::SCHED_SCAN`).
    sched: Box<scheduled::Host>,
}

static RADIO: IrqSafeSpinLock<Option<Arc<Radio>>> = IrqSafeSpinLock::new(None);

fn radio() -> Option<Arc<Radio>> {
    RADIO.lock().clone()
}

/// One service pass: frames for the stack, control-port frames for the
/// owner, carrier lost, more work ready.
type Step = (
    Vec<Vec<u8>>,
    Vec<super::super::external_sme::ControlRx>,
    bool,
    bool,
);

/// How an operation is fenced (`mvm_device::begin`).
#[derive(Clone, Copy)]
enum Fence<'a> {
    /// Close: only the executable/PCI source.
    Source,
    /// Scan/join: the source and the current channel policy (`transmit`:
    /// the join's host TX power must exist on the channel).
    Policy { channels: &'a [u8], transmit: bool },
    /// Maintenance/TX: the source, and the power qualification of the port.
    Qualified,
}

impl Radio {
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

    /// The associated BSSID (`mvm_device::connected_bssid`).
    fn connected_bssid(&self) -> Option<[u8; 6]> {
        let v = self.bssid.load(Ordering::Acquire);
        (v >> 56 != 0).then(|| core::array::from_fn(|i| (v >> (8 * i)) as u8))
    }

    fn link_up(&self) -> bool {
        self.up.load(Ordering::Acquire)
    }

    /// Netdev TX admission (`mvm_device::Device::admitted_tx`): an external
    /// supplicant may also send its control port protocol on the netdev
    /// (tx.c `ieee80211_build_hdr`).
    fn admitted_tx(&self, bytes: &[u8]) -> bool {
        admitted(bytes, self.mac)
            || (14..=1514).contains(&bytes.len())
                && bytes[6..12] == self.mac
                && self.external.control_protocol()
                    == Some(u16::from_be_bytes([bytes[12], bytes[13]]))
    }

    /// The RSN suite types an external supplicant's keys may use (the
    /// built-in `add_key` list: WEP and TKIP (§3.89), AEAD suites under the
    /// new RX API).
    fn key_ciphers(&self) -> &'static [u8] {
        const LEGACY: [u8; 5] = [
            narf_wireless::rsn::CIPHER_WEP40,
            narf_wireless::rsn::CIPHER_WEP104,
            narf_wireless::rsn::CIPHER_TKIP,
            narf_wireless::rsn::CIPHER_CCMP_128,
            narf_wireless::rsn::CIPHER_BIP_CMAC_128,
        ];
        if self.aead {
            &super::super::sc_security::EXTERNAL_KEY_CIPHERS
        } else {
            &LEGACY
        }
    }

    /// `retire_port_locked`: a new generation closes the old port.
    fn retire_port(&self) {
        match self.generation.load(Ordering::Acquire).checked_add(1) {
            Some(next) => self.generation.store(next, Ordering::Release),
            None => self.terminal.store(true, Ordering::Release),
        }
        self.port.store(false, Ordering::Release);
    }

    /// `down_locked`: carrier off. `true` when carrier was up.
    fn down(&self, terminal: bool) -> bool {
        self.external.end();
        self.ext.link_down();
        self.retire_port();
        if terminal {
            self.terminal.store(true, Ordering::Release);
        }
        self.bssid.store(0, Ordering::Release);
        *self.fence.lock() = None;
        self.tx.lock().clear();
        self.up.swap(false, Ordering::AcqRel)
    }

    /// `admit_port`: open the controlled port under the power fence.
    fn admit_port(&self, owner: &mut Owner, bssid: [u8; 6]) -> Result<(), &'static str> {
        let power = owner.station_power_fence(&policy()?)?;
        if self.terminal.load(Ordering::Acquire) || self.stopping.load(Ordering::Acquire) {
            return Err("MVM station publication cancelled by close");
        }
        let generation = self
            .generation
            .load(Ordering::Acquire)
            .checked_add(1)
            .ok_or("MVM publication generation exhausted")?;
        self.generation.store(generation, Ordering::Release);
        let authority = Publication {
            source: self.source.clone(),
            power: Arc::new(Power::Station(power)),
            generation: (self.generation.clone(), generation),
        };
        authority.invoke(&policy()?, || {
            *self.fence.lock() = Some(authority.clone());
            self.bssid.store(
                u64::from_le_bytes([
                    bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5], 0, 1,
                ]),
                Ordering::Release,
            );
            self.up.store(true, Ordering::Release);
            self.port.store(true, Ordering::Release);
            Ok(())
        })
    }

    /// Poll `future` under `fence` (`mvm_device::begin`'s wrapper).
    async fn fenced<T>(
        &self,
        fence: Fence<'_>,
        qualification: Option<Publication>,
        future: impl Future<Output = Result<T, &'static str>>,
    ) -> Result<T, &'static str> {
        let mut future = pin!(future);
        poll_fn(|cx| {
            match self.source.invoke(|| {
                let domain = match fence {
                    Fence::Source => return Ok(future.as_mut().poll(cx)),
                    Fence::Policy { channels, transmit } => {
                        let domain = policy()?;
                        if channels.iter().any(|&channel| {
                            if transmit {
                                super::super::connection::host_channel_power(&domain, channel, true)
                                    .is_none()
                            } else {
                                !mvm_boot::passive_channel(&domain, channel)
                            }
                        }) {
                            return Err("MVM live operation channel policy revoked");
                        }
                        domain
                    }
                    Fence::Qualified => policy()?,
                };
                match qualification
                    .as_ref()
                    .filter(|_| !self.stopping.load(Ordering::Acquire))
                {
                    Some(qualification) => qualification
                        .power
                        .invoke(&domain, || Ok(future.as_mut().poll(cx))),
                    None => Ok(future.as_mut().poll(cx)),
                }
            }) {
                Ok(result) => result,
                Err(error) => Poll::Ready(Err(error)),
            }
        })
        .await
    }

    /// The common failure tail of an operation (`begin`'s): a scan the fence
    /// interrupted is stopped first; any failure outside a clean Configured
    /// owner is terminal for the station.
    async fn settle(&self, state: &mut State, failed: bool) -> bool {
        if !failed {
            return false;
        }
        if state.owner.phase() == Phase::Scanning {
            state.owner.station_fail();
            let _ = state.owner.suspend_transport().await;
        }
        if state.owner.phase() != Phase::Configured || self.source.invoke(|| Ok(())).is_err() {
            state.owner.station_fail();
            state.pending = None;
            return self.down(true);
        }
        false
    }

    /// `Operation::Recover` (`recover_failed`): restart a failed owner,
    /// polled under the boot (non-master) authority.
    async fn recover(&self, state: &mut State) -> Result<(), WirelessError> {
        if !self.terminal.load(Ordering::Acquire) {
            return Ok(());
        }
        if !state.owner.station_failed() {
            return Err(WirelessError::HardwareError);
        }
        state.pending = None;
        state.scan_time = None;
        state.scheduled = None;
        state.d3_scan = None;
        self.tx.lock().clear();
        let boot = state.owner.station_source(self.firmware, false);
        let result = {
            let mut future = pin!(state.owner.recover());
            poll_fn(|cx| match boot.invoke(|| Ok(future.as_mut().poll(cx))) {
                Ok(result) => result,
                Err(error) => Poll::Ready(Err(error)),
            })
            .await
        };
        if result.is_ok()
            && state.owner.phase() == Phase::Configured
            && !state.owner.station_failed()
            && self.source.invoke(|| Ok(())).is_ok()
            && !self.stopping.load(Ordering::Acquire)
        {
            self.terminal.store(false, Ordering::Release);
            return Ok(());
        }
        Err(WirelessError::HardwareError)
    }

    /// `WirelessNetIface::scan` + `Operation::Scan`.
    async fn scan(&self, request: ScanRequest) -> Result<Vec<BssInfo>, WirelessError> {
        if request.random_mac.is_some()
            || request.colocated_6ghz
            || request.duration_mandatory
            || !request.extra_ies.is_empty()
            || request.ssids.len() > 20
            || request.ssids.iter().any(|s| s.len() > 32)
            || request.duration_tu.is_some()
        {
            return Err(WirelessError::NotSupported);
        }
        let channels = if !request.frequencies_mhz.is_empty() {
            let mut channels = Vec::new();
            for frequency in &request.frequencies_mhz {
                let ch = self
                    .channels
                    .iter()
                    .copied()
                    .find(|&ch| channel_frequency(ch) == *frequency)
                    .ok_or(WirelessError::InvalidArgs)?;
                if channels.contains(&ch) {
                    return Err(WirelessError::InvalidArgs);
                }
                channels.push(ch);
            }
            channels
        } else {
            self.channels.clone()
        };
        let mut state = self.state.try_lock().ok_or(WirelessError::Busy)?;
        // `ensure_scheduled_stopped` (`iwl_mvm_check_running_scans`).
        if self.scheduled_end(&mut state).await {
            self.report_loss();
        }
        self.recover(&mut state).await?;
        if self.stopping.load(Ordering::Acquire) || state.owner.phase() != Phase::Configured {
            return Err(WirelessError::Busy);
        }
        let started = narf_time::now_cycles();
        state.scan_time = None;
        let ssids = request.ssids;
        let active = request.active;
        let result = {
            let State { owner, .. } = &mut *state;
            let fence = Fence::Policy {
                channels: &channels,
                transmit: false,
            };
            self.fenced(fence, None, async {
                let mut result = if active {
                    let source = scan_power(owner, &channels)?;
                    owner
                        .active_scan_using(&channels, &ssids, source, policy)
                        .await?
                } else {
                    owner.station_scan(&channels, &policy()?).await?
                };
                let current = policy()?;
                if channels
                    .iter()
                    .any(|&ch| !mvm_boot::passive_channel(&current, ch))
                {
                    return Err("MVM scan policy tightened before result publication");
                }
                result.retain(|bss| {
                    ssids.is_empty() || ssids.iter().any(Vec::is_empty) || ssids.contains(&bss.ssid)
                });
                Ok(result)
            })
            .await
        };
        let lost = self.settle(&mut state, result.is_err()).await;
        drop(state);
        if lost {
            self.report_loss();
        }
        match result {
            Ok(result) => {
                if let Some(mut state) = self.state.try_lock() {
                    state.scan_time = Some(started);
                }
                Ok(result)
            }
            Err(error) => {
                netdev::log(format_args!("scan failed: {error}"));
                Err(match error {
                    "MVM control busy" | "MVM station is closing" => WirelessError::Busy,
                    _ => WirelessError::HardwareError,
                })
            }
        }
    }

    /// `WirelessNetIface::associate` + `Operation::Join`.
    async fn associate(&self, request: ConnectRequest) -> Result<[u8; 6], WirelessError> {
        let channel = self
            .channels
            .iter()
            .copied()
            .find(|&ch| channel_frequency(ch) == request.frequency_mhz)
            .ok_or(WirelessError::InvalidArgs)?;
        if request.ssid.is_empty()
            || request.ssid.len() > 32
            || request.bssid == [0; 6]
            || request.bssid[0] & 1 != 0
        {
            return Err(WirelessError::InvalidArgs);
        }
        let credential = match request.auth {
            AuthMethod::Open => Credential::Open,
            AuthMethod::Wpa2Psk(psk) if self.wpa2 => Credential::Psk(Zeroizing::new(psk)),
            AuthMethod::Wpa3Sae { password } if self.sae => {
                Credential::Sae(Zeroizing::new(password))
            }
            // The built-in `SecurityConfig::External` gate: the station key
            // path (ADD_STA_KEY v2/v3) exists.
            AuthMethod::External(join) if self.wpa2 => {
                Credential::External(Box::new(join.security))
            }
            _ => return Err(WirelessError::NotSupported),
        };
        let control_port = match &credential {
            Credential::External(security) => Some(security.control_port),
            _ => None,
        };
        let mut state = self.state.try_lock().ok_or(WirelessError::Busy)?;
        // `ensure_scheduled_stopped` before `Operation::Join`.
        if self.scheduled_end(&mut state).await {
            self.report_loss();
        }
        if self.terminal.load(Ordering::Acquire)
            || self.stopping.load(Ordering::Acquire)
            || state.owner.phase() != Phase::Configured
        {
            return Err(WirelessError::Busy);
        }
        self.external.end();
        let bssid = request.bssid;
        let ssid = request.ssid;
        let elements = request.ie;
        let channels = [channel];
        let result = {
            let State {
                owner, scan_time, ..
            } = &mut *state;
            let fresh = scan_time.is_some_and(|time| {
                narf_time::now_cycles().wrapping_sub(time)
                    <= narf_time::wall::ns_to_cycles(SCAN_FRESH_NS)
            });
            let fence = Fence::Policy {
                channels: &channels,
                transmit: true,
            };
            self.fenced(fence, None, async {
                if !fresh {
                    return Err("MVM scan observation expired");
                }
                owner.select_station_offer(bssid, &ssid, channel, &elements, credential.mode())?;
                owner.restrict_offer(&policy()?);
                let source = station_power(owner)?;
                crate::future_heap::build(|| {
                    owner.station_join(
                        bssid,
                        &ssid,
                        channel,
                        &elements,
                        credential,
                        source,
                        self.stopping.clone(),
                        policy,
                        nonce,
                    )
                })
                .await
            })
            .await
            .and_then(|()| {
                if self.stopping.load(Ordering::Acquire) {
                    return Ok(());
                }
                self.admit_port(owner, bssid)
            })
        };
        let lost = self.settle(&mut state, result.is_err()).await;
        drop(state);
        if lost {
            self.report_loss();
        }
        match result {
            Ok(()) if self.link_up() => {
                if let Some(port) = &control_port {
                    self.external.begin(bssid, port);
                }
                Ok(bssid)
            }
            Ok(()) => Err(WirelessError::Busy),
            Err(error) => {
                netdev::log(format_args!("association failed: {error}"));
                if error == "iwlwifi DMA allocation failed" {
                    Err(WirelessError::DmaAllocationFailed)
                } else {
                    Err(WirelessError::HardwareError)
                }
            }
        }
    }

    /// `WirelessNetIface::disassociate` + `Operation::Close`.
    async fn disassociate(&self) -> Result<(), WirelessError> {
        self.stopping.store(true, Ordering::Release);
        let _ = self.down(false);
        let mut state = self.state.lock().await;
        state.pending = None;
        // `Operation::Close` stops a scheduled scan first.
        let _ = self.scheduled_end(&mut state).await;
        let result = {
            let State { owner, .. } = &mut *state;
            self.fenced(Fence::Source, None, owner.station_close(policy))
                .await
        };
        let _ = self.settle(&mut state, result.is_err()).await;
        self.stopping.store(false, Ordering::Release);
        result.map_err(|_| WirelessError::HardwareError)
    }

    /// Linux non-WoWLAN system suspend (`mvm_device::system_suspend`):
    /// mac80211 `ieee80211_mgd_quiesce` leaves the BSS with the ordinary
    /// close owner (cfg80211 reports a locally generated disconnect), then
    /// `iwl_mvm_mac_stop` stops the transport (`Operation::Suspend`).
    async fn system_suspend(&self, wow_allowed: bool) -> Result<(), &'static str> {
        if self.suspended.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        // `monitor_hold`: a running listener stops first (terminal), so the
        // stopped owner is restarted on resume.
        {
            let mut state = self.state.lock().await;
            if state.monitor.is_some() {
                self.monitor_stop(&mut state).await;
            }
        }
        // `__iwl_mvm_suspend` with a WoWLAN configuration: an associated
        // station enters D3; an idle one (no net-detect here) takes the
        // ordinary quiesce/stop below. A D3 entry failure aborts suspend.
        // Freeze never arms WoWLAN or net-detect.
        if let Some(wake) = wow_allowed
            .then(|| self.wowlan.wake(self.connected_bssid()))
            .flatten()
            .filter(|_| self.link_up())
        {
            let mut state = self.state.lock().await;
            let result = {
                let State { owner, .. } = &mut *state;
                self.fenced(Fence::Source, None, owner.wowlan_suspend(&wake))
                    .await
            };
            if result.is_ok() {
                // The port closes with the D3 hand-off; carrier stays.
                self.retire_port();
                *self.fence.lock() = None;
                self.wowlan.set_in_d3(true);
                state.pending = None;
                state.scan_time = None;
                return Ok(());
            }
            if state.owner.phase() != Phase::Configured || self.source.invoke(|| Ok(())).is_err() {
                state.owner.station_fail();
                state.pending = None;
                if self.down(true) {
                    self.report_loss();
                }
            }
            self.suspended.store(false, Ordering::Release);
            return Err("MVM WoWLAN suspend did not enter D3");
        }
        // No AP station: `iwl_mvm_netdetect_config` when nd_config is set.
        if let Some(request) = wow_allowed
            .then(|| self.wowlan.wake(None))
            .flatten()
            .and_then(|wake| wake.net_detect)
            .filter(|_| !self.link_up() && !self.terminal.load(Ordering::Acquire))
        {
            return crate::future_heap::build(|| self.net_detect_suspend(*request)).await;
        }
        let associated = self.link_up();
        if !self.terminal.load(Ordering::Acquire) && self.disassociate().await.is_err() {
            self.suspended.store(false, Ordering::Release);
            return Err("MVM suspend could not leave the BSS");
        }
        if associated {
            let _ = self.report(
                wifi::OP_DISCONNECTED,
                &netdev::encode_disconnected(wifi::REASON_DEAUTH_LEAVING, true),
            );
        }
        let mut state = self.state.lock().await;
        state.pending = None;
        state.scan_time = None;
        self.tx.lock().clear();
        if self.terminal.load(Ordering::Acquire) {
            // Already stopped by a failure; resume restarts it.
            return Ok(());
        }
        let result = {
            let State { owner, .. } = &mut *state;
            self.fenced(Fence::Source, None, owner.suspend_transport())
                .await
        };
        // The stopped owner is restarted on resume (`recover_failed`).
        state.owner.station_fail();
        let _ = self.down(true);
        if result.is_err() {
            self.suspended.store(false, Ordering::Release);
        }
        result
    }

    /// Resume: `ieee80211_reconfig` -> `iwl_mvm_up` through the retained
    /// restart; the station starts unassociated. A failed restart is
    /// retried before the next scan.
    async fn system_resume(&self) -> Result<(), WirelessError> {
        if !self.suspended.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut state = self.state.lock().await;
        if self.wowlan.in_d3() {
            if self.wowlan_resume(&mut state).await {
                self.suspended.store(false, Ordering::Release);
                return Ok(());
            }
            // ieee80211_resume_disconnect, then the restart below.
            if self.down(true) {
                self.report_loss();
            }
        }
        let result = self.recover(&mut state).await;
        self.suspended.store(false, Ordering::Release);
        result
    }

    /// `iwl_mvm_resume`: the wake report, and the connection kept when
    /// Linux keeps it (`iwl_mvm_d3_disconnect_iter`: the port reopens).
    /// `false`: the station is lost and the caller restarts.
    async fn wowlan_resume(&self, state: &mut State) -> bool {
        self.wowlan.set_in_d3(false);
        let result = {
            let State { owner, d3_scan, .. } = &mut *state;
            match d3_scan.take() {
                Some(scan) => {
                    self.fenced(Fence::Source, None, owner.net_detect_resume(*scan))
                        .await
                }
                None => {
                    self.fenced(Fence::Source, None, owner.wowlan_resume())
                        .await
                }
            }
        };
        let Ok(resumed) = result else {
            self.wowlan.set_wakeup_report(None);
            state.owner.station_fail();
            return false;
        };
        let rekey = resumed.rekey_replay;
        // cfg80211_report_wowlan_wakeup to the family host.
        if let Some((opcode, record)) = wowlan::wowlan_wakeup(&resumed.report) {
            let _ = self.report(opcode, &record);
        }
        self.wowlan.set_wakeup_report(Some(resumed.report));
        // Net-detect (`idle`): the idle station continues, no port reopens.
        let mut keep = resumed.keep;
        if keep && !resumed.idle {
            let bssid = state
                .owner
                .prepared_legacy_data()
                .ok_or("MVM WoWLAN data identity missing")
                .map(|data| data.bssid);
            match bssid.and_then(|bssid| self.admit_port(&mut state.owner, bssid).map(|()| bssid)) {
                Ok(bssid) => {
                    // ieee80211_gtk_rekey_notify -> cfg80211_gtk_rekey_notify.
                    if let Some(replay) = rekey {
                        let (opcode, record) = wowlan::gtk_rekey(bssid, replay);
                        let _ = self.report(opcode, &record);
                    }
                }
                Err(_) => keep = false,
            }
        }
        if !keep {
            state.owner.station_fail();
        }
        keep
    }

    /// One `step_native` station pass with its follow-up operation; the
    /// station-extension reports go to `reports`.
    async fn step(&self, state: &mut State, reports: &mut Vec<station_ext::Report>) -> Step {
        // Nothing touches the transport while suspended (in D3 firmware
        // owns the device).
        if self.suspended.load(Ordering::Acquire) {
            return (Vec::new(), Vec::new(), false, false);
        }
        // CT-kill / RF-kill reach cfg80211 even while the station is down
        // (the built-in `platform_step`).
        if let Some(killed) = state.owner.radio_kill_changed() {
            reports.push(station_ext::rfkill(killed));
        }
        // Monitor mode runs the listener only: no station work.
        if self.monitor.active() {
            crate::future_heap::build(|| self.monitor_step(state)).await;
            return (Vec::new(), Vec::new(), false, false);
        }
        if self.terminal.load(Ordering::Acquire) || self.stopping.load(Ordering::Acquire) {
            return (Vec::new(), Vec::new(), false, false);
        }
        // `step_native`: a running scheduled scan is all the idle owner does.
        if state.scheduled.is_some() {
            let lost = self.scheduled_step(state, reports).await;
            return (Vec::new(), Vec::new(), lost, false);
        }
        let result: Result<Step, &'static str> = (|| {
            self.source.invoke(|| Ok(()))?;
            state
                .owner
                .set_user_power_save(self.power_save.load(Ordering::Acquire));
            state
                .owner
                .station_set_tx_power_limit(self.ext.user_tx_limit());
            // BT coex sees the station link, or its absence (mvm_ps.rs).
            state.owner.station_coex();
            if state.owner.phase() != Phase::DataPrepared {
                state.owner.station_poll_idle()?;
                return Ok((Vec::new(), Vec::new(), false, false));
            }
            let mut output = Vec::new();
            for _ in 0..64 {
                match state.owner.station_receive(policy)? {
                    Some(LegacyReceive::Ethernet(frame)) => output.push(frame),
                    Some(LegacyReceive::Checked(frame, _meta)) => output.push(frame),
                    Some(LegacyReceive::Eapol(_)) => {
                        return Err("MVM secured station lost its native RSNA owner")
                    }
                    None => break,
                }
            }
            let mut control = Vec::new();
            for rx in state.owner.station_take_control_rx() {
                if rx.to_owner {
                    control.push(rx);
                } else {
                    output.push(rx.ethernet);
                }
            }
            state
                .owner
                .station_set_power(self.power_save.load(Ordering::Acquire), self.ext.cqm());
            // mvm/rx.c iwl_mvm_update_link_sig -> ieee80211_cqm_rssi_notify.
            if let Some((high, level)) = state.owner.station_take_cqm_rssi() {
                reports.push(station_ext::cqm_rssi(high, level));
            }
            // wpa.c ieee80211_rx_h_michael_mic_verify (TKIP, §3.89).
            if let Some((source, failure)) = state.owner.station_take_michael_failure() {
                reports.push(station_ext::michael_failure(source, &failure));
            }
            // The built-in statistics publication, at the report period.
            let now_ms = narf_time::wall::monotonic_ns() / 1_000_000;
            if self.ext.stats_due(now_ms) {
                if let Some(snapshot) = state.owner.station_snapshot() {
                    reports.push(station_ext::station(&snapshot, now_ms));
                }
                if let Some(survey) = state.owner.station_survey() {
                    reports.push(station_ext::survey(survey));
                }
            }
            // cfg80211_ch_switch_started_notify / cfg80211_ch_switch_notify.
            while let Some(event) = state.owner.station_take_channel_switch_event() {
                reports.push(station_ext::channel_switch(&event));
            }
            // ieee80211_get_tx_power: the associated link's power.
            if let Some(report) = self.ext.power_report(state.owner.station_tx_power_dbm()) {
                reports.push(report);
            }
            // mac80211 ieee80211_vif_block_queues_csa: frames wait queued.
            let tx_blocked = state.owner.station_tx_blocked();
            if state.owner.station_needs_security()
                || state.owner.station_external() && self.external.pending()
            {
                for frame in output.into_iter().rev() {
                    state.owner.station_defer_packet(frame);
                }
                self.retire_port();
                return Ok((Vec::new(), control, true, false));
            }
            if state.owner.station_expired() {
                return Err("MVM current AP beacon/data liveness expired");
            }
            let authority = Publication {
                source: self.source.clone(),
                power: Arc::new(Power::Station(state.owner.station_power_fence(&policy()?)?)),
                generation: (
                    self.generation.clone(),
                    self.generation.load(Ordering::Acquire),
                ),
            };
            let mut delivered = Vec::new();
            for frame in output {
                authority.invoke(&policy()?, || {
                    if !self.port.load(Ordering::Acquire) || self.stopping.load(Ordering::Acquire) {
                        return Err("MVM RX publication closed");
                    }
                    Ok(())
                })?;
                delivered.push(frame);
            }
            if state.pending.is_none() && !tx_blocked {
                let mut tx = self.tx.lock();
                while let Some(frame) = tx.pop_front() {
                    if self.admitted_tx(&frame) {
                        state.pending = Some(frame);
                        break;
                    }
                }
            }
            Ok((
                delivered,
                control,
                false,
                state.pending.is_some() && !tx_blocked,
            ))
        })();
        let (output, control, maintenance, transmit) = match result {
            Ok(step) => step,
            Err(_) => {
                state.owner.station_fail();
                return (Vec::new(), Vec::new(), self.down(true), false);
            }
        };
        if maintenance {
            // `Operation::Maintain`: the native rekey, then the port reopens.
            let qualification = self.fence.lock().clone();
            let result = {
                let State { owner, .. } = &mut *state;
                self.fenced(Fence::Qualified, qualification, async {
                    crate::future_heap::build(|| owner.station_security(nonce, policy)).await?;
                    if owner.station_external() {
                        // The WIFI v2 host has no control-port TX status
                        // record (no cookie reaches the module).
                        for request in self.external.take(16) {
                            let _ = crate::future_heap::build(|| {
                                owner.apply_external_using(request, policy)
                            })
                            .await?;
                        }
                    }
                    Ok(())
                })
                .await
                .and_then(|()| {
                    if owner.phase() != Phase::DataPrepared {
                        return Ok(());
                    }
                    let bssid = owner
                        .prepared_legacy_data()
                        .ok_or("MVM terminal data identity missing")?
                        .bssid;
                    self.admit_port(owner, bssid)
                })
            };
            let lost = self.settle(state, result.is_err()).await;
            return (Vec::new(), control, lost, result.is_ok());
        }
        if transmit {
            let qualification = self.fence.lock().clone();
            let result = self.transmit(state, qualification).await;
            let lost = self.settle(state, result.is_err()).await;
            return (output, control, lost, result.is_ok());
        }
        (output, control, false, false)
    }

    /// `Operation::Transmit`: the pending frame, batched with queued frames
    /// of the same TID on the BA pipeline or as an A-MSDU.
    async fn transmit(
        &self,
        state: &mut State,
        qualification: Option<Publication>,
    ) -> Result<(), &'static str> {
        let State { owner, pending, .. } = state;
        let frame = pending.take().ok_or("MVM pending Ethernet missing")?;
        if self.stopping.load(Ordering::Acquire) {
            return Err("MVM data stopped before native publication");
        }
        let tid = owner.data_tid(&frame);
        let amsdu = owner.station_can_amsdu_batch(tid);
        if ((owner.station_can_pipeline() && tid == 0) || amsdu)
            && owner.station_batch_allowed(&frame)
        {
            let mut packets = alloc::vec![(frame, 0u32)];
            {
                let mut tx = self.tx.lock();
                while packets.len() < 8 {
                    let Some(next) = tx.pop_front() else {
                        break;
                    };
                    if !self.admitted_tx(&next) {
                        continue;
                    }
                    if owner.data_tid(&next) != tid || !owner.station_batch_allowed(&next) {
                        // Keep order within this TID: it is the next single send.
                        *pending = Some(next);
                        break;
                    }
                    packets.push((next, 0));
                }
            }
            if amsdu {
                self.fenced(
                    Fence::Qualified,
                    qualification,
                    owner.transmit_amsdu_batch_using(&packets, policy),
                )
                .await
            } else {
                self.fenced(
                    Fence::Qualified,
                    qualification,
                    owner.transmit_data_batch_using(&packets, policy),
                )
                .await
            }
        } else {
            self.fenced(
                Fence::Qualified,
                qualification,
                owner.station_send(&frame, 0, policy),
            )
            .await
        }
    }

    fn deliver(&self, frames: Vec<Vec<u8>>) {
        let authority = self.fence.lock().clone();
        for mut frame in frames {
            let Some(authority) = authority.as_ref().filter(|a| a.current()) else {
                return;
            };
            let open = policy().and_then(|domain| {
                authority.invoke(&domain, || {
                    if self.terminal.load(Ordering::Acquire)
                        || self.stopping.load(Ordering::Acquire)
                        || !self.port.load(Ordering::Acquire)
                    {
                        return Err("MVM stack RX closed");
                    }
                    Ok(())
                })
            });
            if open.is_err() {
                if self.down(true) {
                    self.report_loss();
                }
                return;
            }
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

    // ── Monitor (`mvm_monitor_device.rs`) ─────────────────────────────

    fn monitor_plan(
        &self,
        owner: &Owner,
        channel: narf_wireless::monitor::Channel,
    ) -> Result<super::super::monitor_wire::Plan, WirelessError> {
        let (_, nvm) = owner.identity().ok_or(WirelessError::HardwareError)?;
        super::super::monitor_wire::Plan::new(channel, nvm.phy, &self.channels, &[])
    }

    /// `monitor_stop_locked`: drop the capture and the listener, then the
    /// owner's bounded transport stop; the failed owner is restarted
    /// (`Operation::Recover`) by the next listener or station operation.
    async fn monitor_stop(&self, state: &mut State) {
        self.monitor.end();
        state.monitor = None;
        let _ = self.down(true);
        let _ = state.owner.monitor_stop().await;
    }

    /// `monitor_start_locked`: the listener's firmware sequence with the
    /// injection power source (absent leaves it receive-only, as built
    /// in), then the capture and injection hook only after its receipts.
    async fn monitor_start(&self, state: &mut State) {
        let plan = self
            .monitor
            .channel()
            .and_then(|channel| self.monitor_plan(&state.owner, channel).ok());
        let Some(plan) = plan else {
            self.monitor.refuse();
            return;
        };
        let policy = super::super::mld_policy::Source::native();
        let source = monitor_power_source(&mut state.owner);
        let started = {
            let owner = &mut state.owner;
            crate::future_heap::build(|| owner.monitor_start(plan, source, &policy)).await
        };
        let rates = state.owner.monitor_rates();
        let hw = state.owner.monitor_hardware();
        let (band_in_rx, no_data) = (
            hw.band_in_rx_supported(),
            hw.version(5, 0xf5).map_or(0, |v| v.1),
        );
        let capture = rates.and_then(|rates| {
            Capture::new(Decoder::Mvm, Layout::V1, rates, band_in_rx)
                .map(|capture| capture.with_no_data_version(no_data))
        });
        let tx_chains = state.owner.identity().map(|(_, nvm)| nvm.tx_chains);
        let (Ok((queue, injecting)), Some(capture)) = (started, capture) else {
            netdev::log(format_args!("Gen2 monitor listener start failed"));
            self.monitor.refuse();
            self.monitor_stop(state).await;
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
        if !self.monitor.begin(injector.is_some(), monitor_tx_callback) {
            self.monitor_stop(state).await;
            return;
        }
        state.monitor = Some(Box::new(Session {
            capture,
            queue,
            injector,
        }));
    }

    /// `monitor_step` built in: follow administrative UP/DOWN (restarting a
    /// failed owner first), then copy REPLY_RX_MPDU_CMD and RX_NO_DATA_NOTIF
    /// captures as radiotap to AF_PACKET.
    async fn monitor_step(&self, state: &mut State) {
        let want = self.monitor.wanted() && self.source.invoke(|| Ok(())).is_ok();
        let running = state.monitor.is_some();
        if want != running {
            if !want {
                self.monitor_stop(state).await;
            } else if !self.monitor.refused() {
                if state.owner.station_failed() {
                    // `Operation::Recover` requires the terminal station flag.
                    if !self.terminal.load(Ordering::Acquire) {
                        let _ = self.down(true);
                    }
                    if self.recover(state).await.is_err() {
                        self.monitor.refuse();
                    }
                    return;
                }
                self.monitor_start(state).await;
            }
            return;
        }
        if !running {
            if !state.owner.station_failed() {
                let _ = state.owner.station_poll_idle();
            }
            state.owner.monitor_hardware().notifications.clear();
            return;
        }
        let frames = {
            let State { owner, monitor, .. } = &mut *state;
            let Some(session) = monitor.as_mut() else {
                return;
            };
            let hw = owner.monitor_hardware();
            if hw.poll().is_err() {
                None
            } else {
                hw.retire_transmits();
                let mut frames = Vec::new();
                for _ in 0..64 {
                    let Some(packet) = hw.notifications.pop_front() else {
                        break;
                    };
                    let frame = match (packet.header.group_id, packet.header.cmd) {
                        (0, 0xc1) => session
                            .capture
                            .capture(&packet.payload, packet.receive_queue),
                        // RX_NO_DATA_NOTIF, default queue only (iwl_mvm_rx_mq).
                        (5, 0xf5) if packet.receive_queue == 0 => {
                            session.capture.no_data(&packet.payload)
                        }
                        _ => None,
                    };
                    frames.extend(frame);
                }
                // Drain buffered injections onto the sniffer queue, as
                // the built-in pump does; a failed transport stops the
                // listener.
                match monitor_session::drain_injection(&self.monitor.inject_queue, hw, session) {
                    Ok(()) => Some(frames),
                    Err(_) => None,
                }
            }
        };
        match frames.map(|frames| self.monitor.publish(frames)) {
            Some(true) => {}
            // A stale token: stop; the next pass restarts while still UP.
            Some(false) => self.monitor_stop(state).await,
            None => {
                self.monitor.refuse();
                self.monitor_stop(state).await;
            }
        }
    }

    /// Unsolicited carrier loss (`notify_disconnect(name, 1, false)`).
    fn report_loss(&self) {
        let _ = self.report(
            wifi::OP_DISCONNECTED,
            &netdev::encode_disconnected(wifi::REASON_UNSPECIFIED, false),
        );
    }

    /// The radio's service task (`mvm_device::pump`).
    async fn service(self: Arc<Self>) {
        let mut refreshed = narf_time::now_cycles();
        loop {
            let now = narf_time::now_cycles();
            if now.wrapping_sub(refreshed) >= narf_time::wall::ns_to_cycles(REGULATORY_REFRESH_NS) {
                super::regulatory::refresh();
                refreshed = now;
            }
            let activity = super::super::iwl_msix::Activity::new(self.irq, 20);
            let mut reports = Vec::new();
            let (output, control, lost, progress) = match self.state.try_lock() {
                Some(mut state) => self.step(&mut state, &mut reports).await,
                None => (Vec::new(), Vec::new(), false, false),
            };
            self.deliver(output);
            // The host refuses association reports once the station is
            // gone; RFKILL goes out whatever the link state.
            for (opcode, record) in reports {
                let _ = self.report(opcode, &record);
            }
            for rx in control {
                // cfg80211_rx_control_port while the station is current.
                if let Some(record) = netdev::encode_control_port_rx(&rx).filter(|_| self.link_up())
                {
                    let _ = self.report(wifi::OP_CONTROL_PORT_RX, &record);
                }
            }
            if lost {
                self.report_loss();
            }
            if progress {
                narf_module_rt::time::yield_now().await;
                continue;
            }
            activity.await;
        }
    }
}

/// The injection program's power source (`monitor_power_source` built
/// in): Linux by default; with signed role power, the tag11 program,
/// whose absence leaves the listener receive-only.
fn monitor_power_source(owner: &mut Owner) -> Option<TxPowerSource> {
    if !TxPowerSource::REQUIRED {
        return Some(TxPowerSource::Linux);
    }
    let request = owner.monitor_power_request().ok()?;
    let source = load_signed(&request.name).ok()?;
    Some(TxPowerSource::Signed(source, request.binding))
}

/// The KABI monitor-TX hook (`ieee80211_monitor_start_xmit`): buffer one
/// radiotap frame for the current capture generation; the service step
/// drains it onto the sniffer queue.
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

/// Netif TX: one Ethernet frame (borrowed for this call).
extern "C" fn tx_callback(_dev: u64, frame: *const u8, len: usize) -> i32 {
    let Some(radio) = radio() else {
        return ENODEV;
    };
    if frame.is_null() || len < 14 || !radio.port.load(Ordering::Acquire) {
        return ENOBUFS;
    }
    // SAFETY: the bridge lends `len` readable bytes for the call.
    let bytes = unsafe { core::slice::from_raw_parts(frame, len) }.to_vec();
    if !radio.admitted_tx(&bytes) {
        return EINVAL;
    }
    let mut queue = radio.tx.lock();
    if queue.len() >= TX_QUEUE_MAX {
        return ENOBUFS;
    }
    queue.push_back(bytes);
    0
}

/// Family-host events for a Gen2 radio (dispatched from `netdev`'s callback,
/// one session per device).
pub(super) fn event_callback(_dev: u64, event: u32, payload: *const u8, len: usize) -> i32 {
    let Some(radio) = radio() else {
        return ENODEV;
    };
    let bytes = if len == 0 || payload.is_null() {
        Vec::new()
    } else {
        // SAFETY: the gate lends `len` readable bytes for the call.
        unsafe { core::slice::from_raw_parts(payload, len) }.to_vec()
    };
    // A monitor netdev scans and joins nothing (`Device::scan` built in).
    if (radio.suspended.load(Ordering::Acquire) || radio.monitor.active())
        && matches!(event, wifi::EVENT_SCAN_REQUEST | wifi::EVENT_CONNECT)
    {
        return EBUSY;
    }
    match event {
        monitor::EVENT_SET_IFTYPE => {
            let busy = radio.link_up()
                || radio.connected_bssid().is_some()
                || radio.suspended.load(Ordering::Acquire)
                || radio.state.try_lock().is_none_or(|state| {
                    state.monitor.is_some()
                        || state.scheduled.is_some()
                        || state.owner.phase() != Phase::Configured && !state.owner.station_failed()
                });
            radio
                .monitor
                .set_mode(&bytes, busy, monitor::default_channel(&radio.channels))
        }
        monitor::EVENT_SET_MONITOR_CHANNEL => match radio.state.try_lock() {
            Some(state) => radio
                .monitor
                .set_channel(&bytes, |channel| radio.monitor_plan(&state.owner, channel)),
            None => EBUSY,
        },
        wifi::EVENT_SCAN_REQUEST => {
            let Some(request) = netdev::decode_scan_request(&bytes) else {
                return EINVAL;
            };
            let _ = super::EXEC.spawn(async move {
                let status = match radio.scan(request).await {
                    Ok(results) => {
                        *radio.last_scan.lock() = results.clone();
                        let ies: Vec<Vec<u8>> = {
                            let state = radio.state.lock().await;
                            results
                                .iter()
                                .map(|bss| {
                                    state
                                        .owner
                                        .station_information(bss.bssid)
                                        .unwrap_or_default()
                                })
                                .collect()
                        };
                        for (bss, ies) in results.into_iter().zip(ies) {
                            let _ = radio.report(
                                wifi::OP_SCAN_RESULT,
                                &netdev::encode_scan_result(&bss, &ies),
                            );
                        }
                        0i32
                    }
                    Err(WirelessError::Busy) => EBUSY,
                    Err(WirelessError::InvalidArgs) => EINVAL,
                    Err(WirelessError::NotSupported) => EOPNOTSUPP,
                    Err(_) => EIO,
                };
                let _ = radio.report(wifi::OP_SCAN_DONE, &status.to_le_bytes());
            });
            0
        }
        wifi::EVENT_CONNECT => {
            let Some(request) = netdev::decode_connect(&bytes) else {
                return EINVAL;
            };
            let _ = super::EXEC.spawn(async move {
                let (bssid, frequency) = (request.bssid, request.frequency_mhz);
                let result = match resolve_bss(&radio, request) {
                    Some(request) => {
                        let frequency = request.frequency_mhz;
                        radio
                            .associate(request)
                            .await
                            .map(|bssid| (bssid, frequency))
                    }
                    None => Err(WirelessError::InvalidArgs),
                };
                let (status, bssid, frequency) = match result {
                    Ok((bssid, frequency)) => (0, bssid, frequency),
                    Err(error) => {
                        netdev::log(format_args!("connect failed: {:?}", error));
                        (wifi::STATUS_UNSPECIFIED_FAILURE, bssid, frequency)
                    }
                };
                let _ = radio.report(
                    wifi::OP_CONNECT_RESULT,
                    &netdev::encode_connect_result(status, bssid, frequency),
                );
            });
            0
        }
        wifi::EVENT_DISCONNECT => {
            let _ = super::EXEC.spawn(async move {
                if radio.disassociate().await.is_err() {
                    netdev::log(format_args!("disconnect failed the station"));
                }
                let _ = radio.report(
                    wifi::OP_DISCONNECTED,
                    &netdev::encode_disconnected(wifi::REASON_DEAUTH_LEAVING, true),
                );
            });
            0
        }
        narf_wireless::module_wire::EVENT_SCHED_SCAN_START => {
            let Ok(request) = narf_wireless::module_wire::decode_sched_scan_request(&bytes) else {
                return EINVAL;
            };
            match radio.scheduled_admit(&request) {
                Ok((epoch, channels)) => {
                    let _ = super::EXEC.spawn(async move {
                        radio.scheduled_start(epoch, request, channels).await;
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
                if radio.scheduled_retire(&mut state).await {
                    drop(state);
                    radio.report_loss();
                }
            });
            0
        }
        // The MVM scan owner has no host abort; the host discards results.
        wifi::EVENT_SCAN_ABORT => 0,
        // ieee80211_set_power_mgmt: the next worker step applies it.
        wifi::EVENT_SET_POWER_SAVE if bytes.len() == 4 && bytes[0] <= 1 => {
            radio.power_save.store(bytes[0] == 1, Ordering::Release);
            0
        }
        wifi::EVENT_SET_POWER_SAVE => EINVAL,
        wifi::EVENT_ADD_KEY
        | wifi::EVENT_DEL_KEY
        | wifi::EVENT_SET_AUTHORIZED
        | wifi::EVENT_CONTROL_PORT_TX
            if radio.wpa2 =>
        {
            netdev::external_event(
                &radio.external,
                radio.mac,
                radio.key_ciphers(),
                event,
                &bytes,
            )
        }
        _ => radio
            .ext
            .event(event, &bytes)
            .or_else(|| radio.wowlan.event(event, &bytes, radio.connected_bssid()))
            .unwrap_or(EOPNOTSUPP),
    }
}

/// System suspend of a Gen2 radio: `None` when none is bound.
pub(super) async fn system_suspend(wow_allowed: bool) -> Option<i32> {
    let radio = radio()?;
    Some(match radio.system_suspend(wow_allowed).await {
        Ok(()) => 0,
        Err(error) => {
            netdev::log(format_args!("suspend failed: {error}"));
            EIO
        }
    })
}

/// System resume of a Gen2 radio: `None` when none is bound.
pub(super) async fn system_resume() -> Option<i32> {
    let radio = radio()?;
    Some(match radio.system_resume().await {
        Ok(()) => 0,
        Err(_) => EIO,
    })
}

/// A `CONNECT` without a BSSID: the strongest matching network of the last
/// scan.
fn resolve_bss(radio: &Radio, mut request: ConnectRequest) -> Option<ConnectRequest> {
    if request.bssid != [0; 6] && request.frequency_mhz != 0 {
        return Some(request);
    }
    let scan = radio.last_scan.lock();
    let bss = scan
        .iter()
        .filter(|bss| {
            bss.ssid == request.ssid
                && (request.bssid == [0; 6] || bss.bssid == request.bssid)
                && match request.auth {
                    AuthMethod::Open => matches!(bss.security, BssSecurity::Open),
                    _ => matches!(bss.security, BssSecurity::Wpa2 | BssSecurity::Wpa3),
                }
        })
        .max_by_key(|bss| bss.rssi)?;
    request.bssid = bss.bssid;
    request.frequency_mhz = bss.frequency_mhz;
    Some(request)
}

/// `REGISTER_WIPHY` for the Gen2 station (`mvm_device::get_wireless_info`,
/// station subset): 2.4/5 GHz NVM channels, HT/VHT/HE, CCMP, and the
/// in-driver SME the owner supports.
fn encode_register_wiphy(radio: &Radio) -> Vec<u8> {
    let (mut b2, mut b5) = (Vec::new(), Vec::new());
    for &ch in &radio.channels {
        let list = if ch <= 14 { &mut b2 } else { &mut b5 };
        if list.len() < wifi::MAX_CHANNELS_PER_BAND && !list.contains(&ch) {
            list.push(ch);
        }
    }
    let hw = u8::from(radio.ht20) | u8::from(radio.vht) << 1 | u8::from(radio.he) << 2;
    let mut flags = wifi::FLAG_REPORTS_DISCONNECT
        | wifi::FLAG_POWER_SAVE
        | narf_wireless::module_wire::FLAG_EXTENDED;
    if radio.wpa2 {
        flags |= wifi::FLAG_PSK_OFFLOAD | wifi::FLAG_EXTERNAL_SME;
    }
    if radio.sae {
        flags |= wifi::FLAG_SAE_OFFLOAD;
    }
    // The built-in wiphy's list (mvm/mac80211.c, new-RX-API gated; WEP and
    // TKIP with the external key path, §3.89).
    let ciphers = super::super::sc_security::station_cipher_suites(radio.aead, radio.wpa2);
    let bands: Vec<(u32, &Vec<u8>)> = [(2412u32, &b2), (5180, &b5)]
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
    out.push(flags);
    out.push(wifi::MAX_SCAN_SSIDS);
    out.push(0);
    // Built in the MVM scan refuses probe IEs (`extra_ies`).
    out.extend_from_slice(&0u16.to_le_bytes());
    for c in ciphers {
        out.extend_from_slice(&c.to_le_bytes());
    }
    for (freq, list) in bands {
        out.extend_from_slice(&freq.to_le_bytes());
        out.push(list.len() as u8);
        out.push(0);
        out.extend_from_slice(list);
    }
    let mut ext = station_ext::EXT;
    if radio.wowlan.api().is_some() {
        ext |= narf_wireless::module_wire::ext::WOWLAN;
    }
    // `monitor_wire::flags_supported`: CONTROL and OTHER_BSS.
    if radio.monitor.capable {
        ext |= narf_wireless::module_wire::ext::MONITOR_FLAGS;
    }
    if radio.sched.support.is_some() {
        ext |= narf_wireless::module_wire::ext::SCHED_SCAN;
    }
    out.extend_from_slice(&ext.to_le_bytes());
    out
}

/// `mvm_device::Device::initialize` + `configured` + publication: boot the
/// owner (firmware, NVM, runtime defaults) under the boot authority, then
/// register the netdev and wiphy and start the service.
pub(crate) async fn start(
    session: u64,
    hardware: Hardware,
    firmware: Asset,
) -> Result<(), &'static str> {
    let mut owner = Owner::new_boxed(Box::new(hardware), &firmware.bytes)?;
    let boot = owner.station_source(firmware.cap, false);
    {
        let mut future = pin!(owner.initialize());
        poll_fn(|cx| match boot.invoke(|| Ok(future.as_mut().poll(cx))) {
            Ok(result) => result,
            Err(error) => Poll::Ready(Err(error)),
        })
        .await?;
    }
    let source = owner.station_source(firmware.cap, true);
    source.invoke(|| Ok(()))?;
    if owner.phase() != Phase::Configured || owner.station_failed() {
        return Err("MVM native configured owner missing");
    }
    let (mac, nvm) = owner.identity().ok_or("MVM native identity missing")?;
    let channels = nvm.channels.clone();
    let vht_nvm = nvm.phy.vht;
    let irq = owner.station_irq();
    let wpa2 = owner.station_wpa2_supported();
    let sae = owner.station_sae_supported();
    let aead = owner.security_ciphers().0.len() > 1;
    let ht20 = owner.supports_native_ht20();
    let vht = ht20 && vht_nvm;
    let he = owner.supports_native_he_contract();
    // `wiphy->wowlan` (`mvm_device`'s `wowlan_capable`).
    let wowlan_api = owner.wowlan_capable();
    let monitor_capable = owner.monitor_capable();
    // `Device::scheduled_support` (built in: `schedule_profiles`).
    let sched = scheduled::Host::boxed(Some(gen2_scheduled::support(
        owner.scheduled_profile()?.0 as u8,
        channels.len(),
    )));
    let stopping = Arc::new(AtomicBool::new(false));
    owner.bind_station_stop(stopping.clone());
    netdev::log(format_args!(
        "Gen2 firmware up: MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, {} channels, WPA2 {wpa2} \
         SAE {sae} HT20 {ht20} VHT {vht} HE {he}",
        mac[0],
        mac[1],
        mac[2],
        mac[3],
        mac[4],
        mac[5],
        channels.len(),
    ));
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
        return Err("netdev registration refused");
    }
    let radio = Arc::new(Radio {
        mac,
        ifindex,
        session,
        channels,
        wpa2,
        sae,
        aead,
        ht20,
        vht,
        he,
        irq,
        firmware: firmware.cap,
        source,
        state: Mutex::new(State {
            owner,
            pending: None,
            scan_time: None,
            monitor: None,
            scheduled: None,
            d3_scan: None,
        }),
        terminal: AtomicBool::new(false),
        suspended: AtomicBool::new(false),
        power_save: AtomicBool::new(super::super::ps::ps_on_by_default(
            super::super::ps::POWER_SCHEME,
        )),
        stopping,
        up: AtomicBool::new(false),
        port: AtomicBool::new(false),
        bssid: AtomicU64::new(0),
        generation: Arc::new(AtomicU64::new(0)),
        fence: IrqSafeSpinLock::new(None),
        external: Box::new(super::super::external_sme::Requests::new()),
        ext: Box::new(station_ext::Settings::new()),
        wowlan: wowlan::Host::boxed(wowlan_api),
        tx: IrqSafeSpinLock::new(VecDeque::new()),
        last_scan: IrqSafeSpinLock::new(Vec::new()),
        monitor: monitor::Host::boxed(monitor_capable, ifindex),
        sched,
    });
    let rc = radio.report(wifi::OP_REGISTER_WIPHY, &encode_register_wiphy(&radio));
    if let Some((opcode, record)) = radio
        .wowlan
        .support_report(wowlan_api.as_ref().map(super::super::mvm_d3::support))
        .filter(|_| rc == 0)
    {
        let _ = radio.report(opcode, &record);
    }
    if let Some((opcode, record)) = radio.sched.support_report().filter(|_| rc == 0) {
        let _ = radio.report(opcode, &record);
    }
    if rc != 0 {
        netdev::log(format_args!("wiphy registration refused ({rc})"));
    } else {
        netdev::log(format_args!(
            "wlan (ifindex {ifindex}) up (Gen2 MVM station)"
        ));
    }
    *RADIO.lock() = Some(radio.clone());
    let _ = super::EXEC.spawn(radio.service());
    Ok(())
}
