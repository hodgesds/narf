// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! Native API77 netdev and driver-retained station/control work. External
//! waiters never own the hardware future or its logical/DMA cancellation.
use super::{
    mvm_boot::{LegacyReceive, Owner, Phase, TxPowerSource},
    mvm_publication::{Publication, Source},
    progress::{self, Work},
    runtime::Hardware,
};
use crate::firmware_asset::Asset;
use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::{
    future::{poll_fn, Future},
    pin::{pin, Pin},
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    task::{Context, Poll, Waker},
};
use narf_capabilities::{Cap, Grant};
use narf_ipc::{Consumer, Producer};
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_arena::TcbWeak;
use narf_lib::{mutex::Mutex, sync::IrqSafeSpinLock};
use narf_net::{Frame, Interface, RX_RING_N, TX_RING_N};
use narf_wireless::{
    reg::RegulatoryDomain, AssociateRequest, BssInfo, ScanRequest, WirelessConfig, WirelessError,
    WirelessIfaceInfo, WirelessNetIface,
};
use zeroize::{Zeroize, Zeroizing};

type Policy = Arc<dyn Fn() -> Result<RegulatoryDomain, &'static str> + Send + Sync>;
type Nonce = Arc<dyn Fn() -> Result<[u8; 32], &'static str> + Send + Sync>;
type Power = Arc<dyn Fn(&mut Owner) -> Result<TxPowerSource, &'static str> + Send + Sync>;
type ScanPower =
    Arc<dyn Fn(&mut Owner, &[u8]) -> Result<TxPowerSource, &'static str> + Send + Sync>;
type ApPower =
    Arc<dyn Fn(&super::Gen2TransmitPowerRequest) -> Result<Asset, &'static str> + Send + Sync>;
#[derive(Clone)]
struct Environment {
    observation_clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    policy: Policy,
    nonce: Nonce,
    power: Power,
    scan_power: ScanPower,
    ap_power: ApPower,
    p2p_power: ApPower,
    /// Whether AP/GO/P2P roles load a signed program through `ap_power` /
    /// `p2p_power` (§3.11). Production: the `signed-tx-qualification`
    /// crate feature; otherwise Linux power and those loaders are unused.
    signed_power: bool,
    ap_policy: super::mld_policy::Source,
}
impl Environment {
    fn native() -> Self {
        if !TxPowerSource::REQUIRED {
            return Self::linux();
        }
        Self {
            signed_power: true,
            observation_clock: Arc::new(narf_time::now_cycles),
            policy: Arc::new(|| {
                narf_wireless::reg::db::get_domain().ok_or("MVM authenticated policy unavailable")
            }),
            nonce: Arc::new(super::security::fresh_nonce),
            ap_policy: super::mld_policy::Source::native(),
            ap_power: Arc::new(|request| {
                let authority = narf_firmware::trusted_loader_authority()
                    .and_then(|c| c.derive().ok())
                    .ok_or("MVM AP power loader authority unavailable")?;
                crate::firmware_asset::load(&authority, &request.name, 64, true)
                    .map_err(|_| "MVM signed AP tag7 program unavailable")
            }),
            p2p_power: Arc::new(|request| {
                let authority = narf_firmware::trusted_loader_authority()
                    .and_then(|cap| cap.derive().ok())
                    .ok_or("MVM P2P power loader authority unavailable")?;
                crate::firmware_asset::load(&authority, &request.name, 64, true)
                    .map_err(|_| "MVM original signed P2P tag8 program unavailable")
            }),
            scan_power: Arc::new(|owner, channels| {
                let request = owner.scan_power_request(channels)?;
                let authority = narf_firmware::trusted_loader_authority()
                    .and_then(|c| c.derive().ok())
                    .ok_or("MVM active-scan power loader authority unavailable")?;
                let source = crate::firmware_asset::load(&authority, &request.name, 64, true)
                    .map_err(|_| "MVM signed active-scan power source unavailable")?;
                Ok(TxPowerSource::Signed(source, request.binding))
            }),
            power: Arc::new(|owner| {
                let authority = narf_firmware::trusted_loader_authority()
                    .and_then(|c| c.derive().ok())
                    .ok_or("MVM power loader authority unavailable")?;
                for bits in owner.feature_offers() {
                    let request = owner.transmit_power_request_for(
                        super::mvm_boot::PowerEmission::Features(bits),
                    )?;
                    match crate::firmware_asset::load(&authority, &request.name, 64, true) {
                        Ok(source) => {
                            owner.select_feature_power(&source, request.binding, bits)?;
                            return Ok(TxPowerSource::Signed(source, request.binding));
                        }
                        // An absent optional program keeps the narrower
                        // BE-only program; an invalid one never downgrades.
                        Err(narf_firmware::FirmwareError::NotFound) => {}
                        Err(_) => return Err("MVM signed feature power source invalid"),
                    }
                }
                if owner.nested_ba_offer() {
                    let request = owner
                        .transmit_power_request_for(super::mvm_boot::PowerEmission::Ht20NestedBa)?;
                    match crate::firmware_asset::load(&authority, &request.name, 64, true) {
                        Ok(source) => {
                            owner.select_nested_power(&source, request.binding)?;
                            return Ok(TxPowerSource::Signed(source, request.binding));
                        }
                        // Only an absent optional program retains tag3. A bad,
                        // unsigned or revoked tag4 cannot silently downgrade.
                        Err(narf_firmware::FirmwareError::NotFound) => {}
                        Err(_) => return Err("MVM signed nested BA power source invalid"),
                    }
                }
                let request = owner.station_power_request()?;
                let source = crate::firmware_asset::load(&authority, &request.name, 64, true)
                    .map_err(|_| "MVM signed platform power source unavailable")?;
                Ok(TxPowerSource::Signed(source, request.binding))
            }),
        }
    }
    /// Linux mvm power (the default): firmware/NVM calibration and the BIOS
    /// tables from boot bound the radio; a station takes the widest offered
    /// feature set as mac80211 would, and no signed program is loaded.
    fn linux() -> Self {
        let unused: ApPower = Arc::new(|_| Err("MVM signed role power is not configured"));
        Self {
            signed_power: false,
            observation_clock: Arc::new(narf_time::now_cycles),
            policy: Arc::new(|| {
                narf_wireless::reg::db::get_domain().ok_or("MVM authenticated policy unavailable")
            }),
            nonce: Arc::new(super::security::fresh_nonce),
            ap_policy: super::mld_policy::Source::native(),
            ap_power: unused.clone(),
            p2p_power: unused,
            scan_power: Arc::new(|_, _| Ok(TxPowerSource::Linux)),
            power: Arc::new(|owner| {
                owner.select_linux_features();
                Ok(TxPowerSource::Linux)
            }),
        }
    }
}
struct State {
    owner: Option<Box<Owner>>,
    receive: Option<Producer<Frame, RX_RING_N>>,
    transmit: Option<Consumer<Frame, TX_RING_N>>,
    pending: Option<Frame>,
    scan_time: Option<u64>,
    scheduled: Option<scheduled::Control>,
    /// The net-detect scan firmware runs in D3 (mvm_d3_device.rs).
    d3_scan: Option<Box<super::mvm_boot::scheduled::Scheduled>>,
    ap: Option<Box<super::ap_session::Session>>,
    ap_probes: alloc::collections::VecDeque<Vec<u8>>,
    ap_pending: Option<super::progress::PendingTx<Frame>>,
    monitor: Option<Box<super::monitor_session::Session>>,
    /// The IBSS owner (mvm_ibss_device.rs).
    ibss: Option<Box<super::ibss_session::Session>>,
}
enum Operation {
    StartScheduled(Box<scheduled::Start>),
    StopScheduled,
    Scan(Vec<u8>, Vec<Vec<u8>>, bool),
    Join(Join),
    Maintain,
    Transmit,
    Close,
    /// Firmware/transport restart of a failed owner (`Owner::recover`).
    Recover,
    /// System-suspend transport stop (`Owner::suspend_transport`).
    Suspend,
    /// Associated WoWLAN entry into D3 (`__iwl_mvm_suspend`).
    WowlanSuspend(super::mvm_d3::Wake),
    /// Unassociated WoWLAN net-detect entry into D3 (mvm_d3_device.rs).
    NetDetectSuspend(Box<d3_device::NetDetect>),
    /// D3 exit and wake-reason query (`__iwl_mvm_resume`).
    WowlanResume,
    QuerySharedMemory,
    /// Runtime thermal commands: cooling-state cTDP, host TX backoff.
    Thermal,
    /// `iwl_mvm_ftm_start` / `iwl_mvm_ftm_abort` (mvm_ftm_device.rs).
    Ftm(Box<narf_wireless::pmsr::Request>),
    FtmAbort([u8; 4]),
    /// Userspace MLME (mvm_mlme_device.rs): one AUTHENTICATE, one
    /// ASSOCIATE, and the release of the authentication state (with the
    /// reason of a Deauthentication to send first).
    MlmeAuth(Box<mlme::Auth>),
    MlmeAssoc(Box<mlme::Assoc>),
    MlmeRelease(Option<u16>),
    /// `ieee80211_mgmt_tx` (mvm_station_frames_device.rs).
    Frame(Arc<narf_wireless::MgmtTxRequest>),
    /// `iwl_mvm_time_sync_config` (mvm_time_sync_device.rs).
    TimeSync(super::time_sync::Config),
}
struct Join {
    client_role: Option<narf_net::native_emission::Lifetime>,
    bssid: [u8; 6],
    ssid: Vec<u8>,
    channel: u8,
    elements: Vec<u8>,
    credential: super::mvm_boot::Credential,
}
enum Outcome {
    Scan(Vec<BssInfo>),
    /// The port opens; a userspace ASSOCIATE carries its response frame.
    Joined([u8; 6], Option<Vec<u8>>),
    Mlme(mlme::Reply),
    Done,
    SharedMemory(super::mvm_boot::SharedMemory),
    Wowlan(super::mvm_boot::WowlanResumed),
    /// The TOF_RANGE_REQ_CMD result (an errno for cfg80211).
    Ftm(Result<(), i32>),
    /// A userspace frame's ACK status with its time-sync TX/ACK times, or
    /// the errno refusing it.
    Frame(Result<(bool, Option<(u64, u64)>), i32>),
    /// The time-sync configuration command's result.
    TimeSync(Result<(), i32>),
}
struct Completion {
    result: Option<Result<Outcome, &'static str>>,
    waiter: Option<Waker>,
}
type Reply = Arc<IrqSafeSpinLock<Completion>>;

pub(super) struct Device {
    me: TcbWeak<Self>,
    state: Mutex<State>,
    control: Mutex<Option<Work>>,
    radio_control: Arc<narf_wireless::ap_control::ExclusiveControl>,
    mode: AtomicU32,
    mode_generation: AtomicU64,
    ap_capable: bool,
    /// `IWL_UCODE_TLV_CAPA_PROTECTED_TWT` (twt.rs).
    protected_twt: bool,
    /// The firmware installs GCMP/GCMP-256/BIP-GMAC (new RX API).
    aead_ciphers: bool,
    go_capable: bool,
    p2p_capable: bool,
    p2p: super::device::p2p::Host,
    ap_host: super::ap_host::Host,
    monitor: Box<super::monitor_session::Host>,
    ibss: Box<ibss::Host>,
    ap_stopped: AtomicBool,
    ap_cleanup: AtomicBool,
    scan_generation: Arc<super::scheduled_epoch::Epoch>,
    schedule_profiles: u8,
    source: Source,
    environment: Environment,
    mac: [u8; 6],
    channels: Vec<u8>,
    wpa2: bool,
    sae: bool,
    ht20: bool,
    vht: bool,
    he: bool,
    irq: Option<u8>,
    publication: AtomicBool,
    terminal: AtomicBool,
    /// Set by a completed system-suspend stop until resume restarts it.
    suspended: AtomicBool,
    /// The retained executable admits the exact API77 D3 surface on a
    /// 22000 transport (`wiphy->wowlan` registration).
    wowlan_capable: Option<super::mvm_d3::D3Api>,
    /// `iwl_mvm_set_rekey_data` from an external supplicant, bound to the
    /// BSS it was set for.
    rekey_data: IrqSafeSpinLock<Option<([u8; 6], Box<super::mvm_d3::RekeyMaterial>)>>,
    /// cfg80211's retained `SET_WOWLAN` configuration.
    wowlan: IrqSafeSpinLock<Option<narf_wireless::WowlanConfig>>,
    /// Firmware owns the association in D3 until the resume conversation.
    wowlan_d3: AtomicBool,
    /// `wdev->ps` (SET_POWER_SAVE), applied by maintenance (ps.rs).
    power_save: AtomicBool,
    /// `local->user_power_level` in dBm (`i32::MIN`: AUTOMATIC).
    user_tx_power: core::sync::atomic::AtomicI32,
    /// GET_STATION / GET_SURVEY records (station_stats.rs).
    statistics: Box<super::station_stats::Published>,
    /// Scan facts fixed at registration (scan_features.rs).
    scan_caps: super::scan_features::Caps,
    /// `wiphy->rts_threshold` (SET_WIPHY RTS_THRESHOLD; `u32::MAX` off).
    rts_threshold: core::sync::atomic::AtomicU32,
    /// External-supplicant key/port/control-port requests (external_sme.rs).
    external: Box<super::external_sme::Requests>,
    /// Userspace MLME state (mvm_mlme_device.rs).
    mlme: Box<mlme::Host>,
    /// `bss_conf.cqm_rssi_thold/hyst` (SET_CQM), applied by maintenance.
    cqm: IrqSafeSpinLock<Option<(i32, u32)>>,
    /// The last resume's `ieee80211_report_wowlan_wakeup` report.
    wowlan_wakeup: IrqSafeSpinLock<Option<super::mvm_d3::WakeReport>>,
    /// The FTM initiator (mvm_ftm_device.rs).
    ftm: Box<ftm::Ftm>,
    /// `set_hw_timestamp` (mvm_time_sync_device.rs); None when unsupported.
    time_sync: Option<Box<super::time_sync::Host>>,
    /// TDLS admission and the actions the worker applies (tdls.rs,
    /// mvm_tdls.rs).
    tdls: Box<super::tdls::Control>,
    tdls_capable: bool,
    stopping: Arc<AtomicBool>,
    generation: Arc<AtomicU64>,
    up: AtomicBool,
    port: AtomicBool,
    bssid: AtomicU64,
    fence: IrqSafeSpinLock<Option<Publication>>,
    admission: IrqSafeSpinLock<()>,
    rx: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    tx: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
    #[cfg(any(test, feature = "kernel-test"))]
    test_name: IrqSafeSpinLock<Option<&'static str>>,
}
impl core::fmt::Debug for Device {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IwlMvmDevice")
            .field("mac", &self.mac)
            .field("up", &self.up)
            .finish()
    }
}
impl Device {
    pub(super) async fn shared_memory(&self) -> Result<super::Gen2SharedMemory, &'static str> {
        let reply = self.begin(Operation::QuerySharedMemory)?;
        match self.wait(reply).await? {
            Outcome::SharedMemory(memory) => Ok(memory),
            _ => Err("MVM shared-memory operation returned another outcome"),
        }
    }
    pub(super) async fn scan_power_request(
        &self,
        channels: &[u8],
    ) -> Result<super::Gen2TransmitPowerRequest, &'static str> {
        let mut state = self.state.lock().await;
        self.source.invoke(|| {
            state
                .owner
                .as_mut()
                .ok_or("MVM native owner absent")?
                .scan_power_request(channels)
        })
    }
    pub(super) async fn power_request(
        &self,
    ) -> Result<super::Gen2TransmitPowerRequest, &'static str> {
        let mut state = self.state.lock().await;
        self.source.invoke(|| {
            state
                .owner
                .as_mut()
                .ok_or("MVM native owner absent")?
                .transmit_power_request()
        })
    }
    /// Metadata for the separate AP emission qualification. Holding the
    /// returned binding/name never grants a role or permits radiation.
    pub(super) async fn ap_power_request(
        &self,
    ) -> Result<super::Gen2TransmitPowerRequest, &'static str> {
        let mut state = self.state.lock().await;
        self.source.invoke(|| {
            state
                .owner
                .as_mut()
                .ok_or("MVM native owner absent")?
                .transmit_power_request_for(super::mvm_boot::PowerEmission::ApLegacy)
        })
    }
    /// Exact proposed GO9 metadata; no native role or power receipt is made.
    pub(super) async fn go_power_request(
        &self,
        device: [u8; 6],
        frequency_mhz: u32,
    ) -> Result<super::Gen2TransmitPowerRequest, &'static str> {
        if device == [0; 6] || device[0] & 1 != 0 {
            return Err("GO P2P device address invalid");
        }
        let channel = (1..=196)
            .filter_map(super::native_band::Channel::legacy)
            .find(|channel| channel.frequency() == frequency_mhz)
            .ok_or("GO native frequency absent")?;
        let mut state = self.state.lock().await;
        self.source.invoke(|| {
            state
                .owner
                .as_mut()
                .ok_or("MVM native owner absent")?
                .go_power_request(super::p2p_go::Identity { device }, channel)
        })
    }
    pub(super) async fn client_power_request(
        &self,
        bssid: [u8; 6],
        ssid: &[u8],
        frequency: u32,
        elements: &[u8],
    ) -> Result<super::Gen2TransmitPowerRequest, &'static str> {
        let mut state = self.state.lock().await;
        self.source.invoke(|| {
            state
                .owner
                .as_mut()
                .ok_or("MVM native client metadata owner absent")?
                .client_power_request_for_bss(bssid, ssid, frequency, elements)
        })
    }
    pub(super) async fn ht20_power_request(
        &self,
    ) -> Result<super::Gen2TransmitPowerRequest, &'static str> {
        let mut state = self.state.lock().await;
        self.source.invoke(|| {
            let owner = state.owner.as_mut().ok_or("MVM native owner absent")?;
            if !owner.supports_native_ht20() {
                return Err("MVM native HT20 contract unavailable");
            }
            owner.transmit_power_request_for(super::mvm_boot::PowerEmission::Ht20)
        })
    }
    pub(super) async fn ba_power_request(
        &self,
    ) -> Result<super::Gen2TransmitPowerRequest, &'static str> {
        let mut state = self.state.lock().await;
        self.source.invoke(|| {
            let owner = state.owner.as_mut().ok_or("MVM native owner absent")?;
            if !owner.supports_native_ba() {
                return Err("MVM native BA contract unavailable");
            }
            owner.transmit_power_request_for(super::mvm_boot::PowerEmission::Ht20Ba)
        })
    }
    pub(super) async fn nested_ba_power_request(
        &self,
    ) -> Result<super::Gen2TransmitPowerRequest, &'static str> {
        let mut state = self.state.lock().await;
        self.source.invoke(|| {
            let owner = state.owner.as_mut().ok_or("MVM native owner absent")?;
            if !owner.supports_native_ba() {
                return Err("MVM native nested BA contract unavailable");
            }
            owner.transmit_power_request_for(super::mvm_boot::PowerEmission::Ht20NestedBa)
        })
    }
    pub(super) async fn initialize(
        // Boxed: never carried by value through the boot chain.
        hardware: Box<Hardware>,
        firmware: Asset,
    ) -> Result<TcbArc<Self>, &'static str> {
        let mut owner = Owner::new_boxed(hardware, &firmware.bytes)?;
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
        Self::configured(owner, source, Environment::native())
    }
    fn configured(
        mut owner: Box<Owner>,
        source: Source,
        environment: Environment,
    ) -> Result<TcbArc<Self>, &'static str> {
        if owner.phase() != Phase::Configured || owner.station_failed() {
            return Err("MVM native configured owner missing");
        }
        let (mac, nvm) = owner.identity().ok_or("MVM native identity missing")?;
        let channels = nvm.channels.clone();
        let scan_phy = nvm.phy;
        let irq = owner.station_irq();
        let wpa2 = owner.station_wpa2_supported();
        let sae = owner.station_sae_supported();
        let ht20 = owner.supports_native_ht20();
        let vht = ht20 && nvm.phy.vht;
        let he = owner.supports_native_he_contract();
        let schedule_profiles = owner.scheduled_profile()?.0 as u8;
        let ap_capable = owner.ap_capable();
        let protected_twt = owner.ap_hardware().protected_twt();
        let scan_caps = super::scan_features::Caps::gen2(owner.ap_hardware(), &scan_phy);
        let aead_ciphers = owner.security_ciphers().0.len() > 1;
        let wowlan_capable = owner.wowlan_capable();
        let p2p_capable = owner.p2p_capable();
        let go_capable = ap_capable
            && matches!(
                owner
                    .ap_hardware()
                    .version(3, 0xfc)
                    .map(|version| version.1),
                None | Some(1 | 99)
            );
        let monitor = Self::monitor_host(&owner);
        let ibss = Self::ibss_host(&owner);
        // The signed qualification (§3.11) has no TDLS emission program.
        let tdls_capable = owner.station_tdls_capable() && !environment.signed_power;
        let ftm = ftm::Ftm::boxed(&owner, environment.signed_power);
        let time_sync = Self::time_sync_host(&owner);
        let stopping = Arc::new(AtomicBool::new(false));
        owner.bind_station_stop(stopping.clone());
        Ok(TcbArc::new_cyclic(|me| Self {
            me: me.clone(),
            state: Mutex::new(State {
                owner: Some(owner),
                receive: None,
                transmit: None,
                pending: None,
                scan_time: None,
                scheduled: None,
                d3_scan: None,
                ap: None,
                ap_probes: alloc::collections::VecDeque::new(),
                ap_pending: None,
                monitor: None,
                ibss: None,
            }),
            control: Mutex::new(None),
            radio_control: Arc::new(narf_wireless::ap_control::ExclusiveControl::new()),
            mode: AtomicU32::new(2),
            mode_generation: AtomicU64::new(1),
            ap_capable,
            protected_twt,
            aead_ciphers,
            go_capable,
            p2p_capable,
            p2p: super::device::p2p::Host::new(),
            ap_host: super::ap_host::Host::new(),
            monitor,
            ibss,
            ap_stopped: AtomicBool::new(true),
            ap_cleanup: AtomicBool::new(false),
            scan_generation: Arc::new(super::scheduled_epoch::Epoch::new()),
            schedule_profiles,
            source,
            environment,
            mac,
            channels,
            wpa2,
            sae,
            ht20,
            vht,
            he,
            irq,
            publication: AtomicBool::new(false),
            terminal: AtomicBool::new(false),
            suspended: AtomicBool::new(false),
            wowlan_capable,
            rekey_data: IrqSafeSpinLock::new(None),
            wowlan: IrqSafeSpinLock::new(None),
            wowlan_d3: AtomicBool::new(false),
            power_save: AtomicBool::new(super::ps::ps_on_by_default(super::ps::POWER_SCHEME)),
            user_tx_power: core::sync::atomic::AtomicI32::new(i32::MIN),
            statistics: Box::new(super::station_stats::Published::new()),
            scan_caps,
            rts_threshold: core::sync::atomic::AtomicU32::new(u32::MAX),
            external: Box::new(super::external_sme::Requests::new()),
            mlme: mlme::Host::new(),
            cqm: IrqSafeSpinLock::new(None),
            wowlan_wakeup: IrqSafeSpinLock::new(None),
            ftm,
            time_sync,
            tdls: Box::new(super::tdls::Control::new()),
            tdls_capable,
            stopping,
            generation: Arc::new(AtomicU64::new(0)),
            up: AtomicBool::new(false),
            port: AtomicBool::new(false),
            bssid: AtomicU64::new(0),
            fence: IrqSafeSpinLock::new(None),
            admission: IrqSafeSpinLock::new(()),
            rx: IrqSafeSpinLock::new(None),
            tx: IrqSafeSpinLock::new(None),
            #[cfg(any(test, feature = "kernel-test"))]
            test_name: IrqSafeSpinLock::new(None),
        }))
    }
    fn down(&self, terminal: bool) {
        let _publication = self.admission.lock();
        self.down_locked(terminal);
    }
    fn down_current(&self, authority: &Publication) {
        let stop_ap = {
            let _publication = self.admission.lock();
            if authority.current() && !self.stopping.load(Ordering::Acquire) {
                self.down_locked(true);
                matches!(self.current_iftype(), ibss::IFTYPE | 3 | 9)
            } else {
                false
            }
        };
        if stop_ap && self.current_iftype() == ibss::IFTYPE {
            self.ibss_request_leave();
        } else if stop_ap {
            self.ap_request_stop();
        }
    }
    // Caller holds admission, serializing generation and ring publication.
    fn retire_port_locked(&self) {
        if let Some(next) = self.generation.load(Ordering::Acquire).checked_add(1) {
            self.generation.store(next, Ordering::Release);
        } else {
            self.terminal.store(true, Ordering::Release);
        }
        self.port.store(false, Ordering::Release);
        // The same admission lock serializes native RX publication. Do not
        // leave packets from this port available to a later station owner.
        if let Some(rx) = self.rx.lock().as_mut() {
            for _ in 0..RX_RING_N {
                if !matches!(rx.try_recv(), Ok(Some(_))) {
                    break;
                }
            }
        }
    }
    fn down_locked(&self, terminal: bool) {
        let bssid = self.connected_bssid();
        super::mei::disassociated(self.mac);
        self.external.end();
        self.retire_port_locked();
        if terminal {
            self.terminal.store(true, Ordering::Release);
            self.ftm_restart();
            self.time_sync_lost();
        }
        self.bssid.store(0, Ordering::Release);
        *self.fence.lock() = None;
        let was_up = self.up.swap(false, Ordering::AcqRel);
        narf_net::iface::set_link_metadata(self.name(), false, None, None);
        if was_up && !matches!(self.current_iftype(), ibss::IFTYPE | 3 | 9) {
            self.report_link_down(bssid);
        }
    }
    fn admit_port(&self, owner: &mut Owner, bssid: [u8; 6]) -> Result<(), &'static str> {
        let power = owner.station_power_fence(&(self.environment.policy)()?)?;
        let _publication = self.admission.lock();
        if self.terminal.load(Ordering::Acquire) || self.stopping.load(Ordering::Acquire) {
            return Err("MVM station publication cancelled by close");
        }
        let generation = self
            .generation
            .load(Ordering::Acquire)
            .checked_add(1)
            .ok_or("MVM publication generation exhausted")?;
        self.generation.store(generation, Ordering::Release);
        if owner.ap_hardware().p2p_client_native().is_some() {
            owner
                .ap_hardware()
                .client_receive_power(super::p2p_client_rx::MvmPower {
                    power: power.clone(),
                    policy: self.environment.ap_policy.clone(),
                    source: self.source.clone(),
                    generation: (self.generation.clone(), generation),
                });
        }
        let authority = Publication {
            source: self.source.clone(),
            power: Arc::new(super::mvm_publication::Power::Station(power)),
            generation: (self.generation.clone(), generation),
        };
        authority.invoke(&(self.environment.policy)()?, || {
            *self.fence.lock() = Some(authority.clone());
            self.bssid.store(
                u64::from_le_bytes([
                    bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5], 0, 1,
                ]),
                Ordering::Release,
            );
            self.up.store(true, Ordering::Release);
            self.port.store(true, Ordering::Release);
            narf_net::iface::set_link_metadata(self.name(), true, None, None);
            Ok(())
        })
    }
    fn begin(&self, operation: Operation) -> Result<Reply, &'static str> {
        if self.p2p.active() && !matches!(operation, Operation::Recover) {
            return Err("MVM control busy");
        }
        if matches!(self.current_iftype(), ibss::IFTYPE | 3 | 6 | 9)
            && !matches!(
                operation,
                Operation::Recover | Operation::Suspend | Operation::Close
            )
        {
            return Err("MVM station control while actual AP role selected");
        }
        if !self.publication.load(Ordering::Acquire) {
            return Err("MVM native interface is not published");
        }
        let wowlan_resuming = matches!(operation, Operation::WowlanResume);
        if self.wowlan_d3.load(Ordering::Acquire) != wowlan_resuming {
            return Err("MVM WoWLAN D3 ownership mismatch");
        }
        let wowlan_suspending = matches!(operation, Operation::WowlanSuspend(_));
        let net_detecting = matches!(operation, Operation::NetDetectSuspend(_));
        let recovering = matches!(operation, Operation::Recover);
        let suspending = matches!(operation, Operation::Suspend);
        // Scans and joins drain every notification while they run.
        if matches!(
            operation,
            Operation::Scan(..) | Operation::StartScheduled(_) | Operation::Join(_)
        ) && self.ftm_busy()
        {
            return Err("MVM control busy");
        }
        if wowlan_suspending || net_detecting || suspending || matches!(operation, Operation::Close)
        {
            // The firmware stops under a measurement (iwl_mvm_ftm_restart).
            self.ftm_restart();
            self.time_sync_lost();
        }
        let terminal = self.terminal.load(Ordering::Acquire);
        if recovering && !terminal {
            return Err("MVM recovery requires a terminal station");
        }
        if terminal && !recovering && !suspending && !wowlan_resuming {
            return Err("MVM station is terminal");
        }
        if self.stopping.load(Ordering::Acquire) && !matches!(operation, Operation::Close) {
            return Err("MVM station is closing");
        }
        // Generation exhaustion is terminal for the publication itself.
        if recovering && self.generation.load(Ordering::Acquire) == u64::MAX {
            return Err("MVM publication generation exhausted");
        }
        let mut slot = self.control.try_lock().ok_or("MVM control busy")?;
        if slot.is_some() {
            return Err("MVM control busy");
        }
        let restart = {
            let state = self.state.try_lock().ok_or("MVM control busy")?;
            let owner = state.owner.as_ref().ok_or("MVM native owner absent")?;
            let phase = owner.phase();
            if (matches!(
                operation,
                Operation::Scan(..)
                    | Operation::Join(_)
                    | Operation::QuerySharedMemory
                    | Operation::StartScheduled(_)
            ) && phase != Phase::Configured)
                || (matches!(
                    operation,
                    Operation::Maintain | Operation::Transmit | Operation::Frame(_)
                ) && phase != Phase::DataPrepared)
                || (matches!(
                    operation,
                    Operation::Thermal
                        | Operation::Ftm(_)
                        | Operation::FtmAbort(_)
                        | Operation::TimeSync(_)
                ) && !matches!(phase, Phase::Configured | Phase::DataPrepared))
                || (recovering && !owner.station_failed())
                || (suspending && phase != Phase::Configured && !owner.station_failed())
                || (wowlan_suspending && phase != Phase::DataPrepared)
                || (net_detecting && phase != Phase::Configured)
                || (wowlan_resuming && !matches!(phase, Phase::DataPrepared | Phase::Scanning))
                || mlme::admits(&operation, phase) == Some(false)
            {
                return Err("MVM control busy");
            }
            // The restart clears bus mastering before ALIVE re-enables it,
            // so it is polled under the boot (non-master) authority.
            recovering.then(|| owner.station_source(self.source.firmware, false))
        };
        let device = self.me.upgrade().ok_or("MVM native owner disappeared")?;
        let reply = Arc::new(IrqSafeSpinLock::new(Completion {
            result: None,
            waiter: None,
        }));
        let result_slot = reply.clone();
        let closing = matches!(operation, Operation::Close);
        let stopping_schedule = matches!(operation, Operation::StopScheduled);
        let scheduled_request = match &operation {
            Operation::StartScheduled(start) => {
                Some((start.authority.clone(), start.cancel.clone()))
            }
            _ => None,
        };
        // None reads emission policy: geometry, thermal and time-sync
        // commands radiate nothing.
        let reading_geometry = matches!(
            operation,
            Operation::QuerySharedMemory | Operation::Thermal | Operation::TimeSync(_)
        );
        // Like a close: its one optional frame is qualified by the owner.
        let releasing = matches!(operation, Operation::MlmeRelease(_));
        let port_commit = matches!(operation, Operation::Join(_) | Operation::Maintain);
        let channels = match &operation {
            Operation::Scan(channels, _, _) => channels.clone(),
            Operation::StartScheduled(start) => start.channels.clone(),
            Operation::NetDetectSuspend(detect) => detect.channels.clone(),
            Operation::Join(request) => alloc::vec![request.channel],
            Operation::MlmeAuth(auth) => alloc::vec![auth.channel],
            Operation::MlmeAssoc(assoc) => alloc::vec![assoc.channel],
            _ => Vec::new(),
        };
        let transmit_policy = matches!(
            operation,
            Operation::Join(_) | Operation::MlmeAuth(_) | Operation::MlmeAssoc(_)
        );
        let qualification = if matches!(
            operation,
            Operation::Maintain | Operation::Transmit | Operation::Frame(_)
        ) {
            self.fence.lock().clone()
        } else {
            None
        };
        *slot = Some(Work::new(async move {
            let mut state = device.state.lock().await;
            let result = {
                let mut future = pin!(device.execute(&mut state, operation));
                poll_fn(|cx| {
                    if scheduled_request
                        .as_ref()
                        .is_some_and(|(authority, cancel)| {
                            cancel.load(Ordering::Acquire)
                                || authority.check_for(device.as_ref()).is_err()
                                || authority.require_link().is_err()
                        })
                    {
                        return Poll::Ready(Err("MVM scheduled start request retired"));
                    }
                    if let Some(boot) = restart.as_ref() {
                        return match boot.invoke(|| Ok(future.as_mut().poll(cx))) {
                            Ok(result) => result,
                            Err(error) => Poll::Ready(Err(error)),
                        };
                    }
                    match device.source.invoke(|| {
                        if closing
                            || suspending
                            || wowlan_resuming
                            || reading_geometry
                            || stopping_schedule
                            || releasing
                        {
                            return Ok(future.as_mut().poll(cx));
                        }
                        let domain = (device.environment.policy)()?;
                        if channels.iter().any(|&channel| {
                            if transmit_policy {
                                super::connection::host_channel_power(&domain, channel, true)
                                    .is_none()
                            } else {
                                !super::mvm_boot::passive_channel(&domain, channel)
                            }
                        }) {
                            return Err("MVM live operation channel policy revoked");
                        }
                        if let Some(qualification) = qualification
                            .as_ref()
                            .filter(|_| !device.stopping.load(Ordering::Acquire))
                        {
                            qualification
                                .power
                                .invoke(&domain, || Ok(future.as_mut().poll(cx)))
                        } else {
                            Ok(future.as_mut().poll(cx))
                        }
                    }) {
                        Ok(result) => result,
                        Err(error) => Poll::Ready(Err(error)),
                    }
                })
                .await
            };
            let scheduled_failed = stopping_schedule && state.scheduled.is_some();
            let mut wowlan_lost = false;
            let owner = state.owner.as_mut().unwrap();
            if result.is_err() && (owner.phase() == Phase::Scanning || scheduled_failed) {
                // The outer executable/PCI/receive-policy fence can stop
                // polling execute while firmware still owns a scan. Retain
                // and stop that owner before reporting its terminal error.
                owner.station_fail();
                let _ = owner.suspend_transport().await;
            }
            let result = match result {
                Ok(_) if !closing && device.stopping.load(Ordering::Acquire) => Ok(Outcome::Done),
                Ok(Outcome::Joined(bssid, frame)) => device.admit_port(owner, bssid).map(|()| {
                    // iwl_mvm_mei_host_associated once the port is open.
                    if let (Some((pairwise, akm)), Some(data)) =
                        (owner.mei_suites(), owner.prepared_legacy_data())
                    {
                        super::mei::joined(device.mac, bssid, data.channel, pairwise, akm);
                    }
                    frame.map_or(Outcome::Done, |frame| {
                        Outcome::Mlme(mlme::Reply::Associated(frame))
                    })
                }),
                Ok(Outcome::Wowlan(mut resumed)) => {
                    // iwl_mvm_d3_disconnect_iter: only a kept connection
                    // reopens its port; anything else is torn down and
                    // restarted by the caller.
                    if resumed.keep && !resumed.idle {
                        let bssid = owner
                            .prepared_legacy_data()
                            .ok_or("MVM WoWLAN data identity missing")
                            .map(|s| s.bssid);
                        if bssid
                            .and_then(|bssid| device.admit_port(owner, bssid))
                            .is_err()
                        {
                            resumed.keep = false;
                        }
                    }
                    if !resumed.keep {
                        owner.station_fail();
                        wowlan_lost = true;
                    }
                    Ok(Outcome::Wowlan(resumed))
                }
                Ok(Outcome::Done)
                    if !closing && port_commit && owner.phase() == Phase::DataPrepared =>
                {
                    let bssid = owner
                        .prepared_legacy_data()
                        .ok_or("MVM terminal data identity missing")
                        .map(|s| s.bssid);
                    bssid
                        .and_then(|bssid| device.admit_port(owner, bssid))
                        .map(|()| Outcome::Done)
                }
                result => result,
            };
            if result.is_err() {
                // Missing board input before I/O remains retryable. Any
                // uncertain native transaction stays quarantined/pinned.
                if owner.phase() != Phase::Configured || device.source.invoke(|| Ok(())).is_err() {
                    owner.station_fail();
                    device.down(true);
                    state.pending = None;
                    state.scheduled = None;
                }
            } else if closing {
                let _publication = device.admission.lock();
                device.stopping.store(false, Ordering::Release);
            } else if wowlan_suspending || net_detecting {
                let _publication = device.admission.lock();
                device.retire_port_locked();
                *device.fence.lock() = None;
                device.wowlan_d3.store(true, Ordering::Release);
                device.suspended.store(true, Ordering::Release);
                state.pending = None;
                state.scan_time = None;
            } else if wowlan_lost {
                device.down(true);
                state.pending = None;
                state.scan_time = None;
            } else if suspending {
                owner.station_fail();
                device.down(true);
                state.pending = None;
                state.scan_time = None;
                device.suspended.store(true, Ordering::Release);
            } else if restart.is_some() {
                // The restarted owner is Configured with no port; reopen
                // control only while the publication itself stays current.
                let _publication = device.admission.lock();
                if owner.phase() == Phase::Configured
                    && !owner.station_failed()
                    && device.source.invoke(|| Ok(())).is_ok()
                    && !device.stopping.load(Ordering::Acquire)
                {
                    state.pending = None;
                    state.scan_time = None;
                    device.terminal.store(false, Ordering::Release);
                }
            }
            if wowlan_resuming {
                device.wowlan_d3.store(false, Ordering::Release);
            }
            let wake = {
                let mut completion = result_slot.lock();
                completion.result = Some(result);
                completion.waiter.take()
            };
            if let Some(wake) = wake {
                wake.wake();
            }
        }));
        Ok(reply)
    }
    /// A terminal station whose native owner failed is restarted before the
    /// next scan (Linux restarts from the error path; NARF defers it to the
    /// next control request so the retained worker owns it). The restart
    /// runs as retained control work: dropping this waiter cannot cancel it.
    async fn recover_failed(&self) -> Result<(), &'static str> {
        if !self.terminal.load(Ordering::Acquire) {
            return Ok(());
        }
        let reply = self.begin(Operation::Recover)?;
        self.wait(reply).await?;
        if self.terminal.load(Ordering::Acquire) {
            return Err("MVM recovery did not reopen the station");
        }
        Ok(())
    }
    /// Linux non-WoWLAN system suspend: mac80211 `ieee80211_mgd_quiesce`
    /// leaves the BSS with a deauthentication (the ordinary close owner),
    /// then `iwl_mvm_mac_stop` stops the transport. Idempotent while
    /// suspended.
    pub(super) async fn system_suspend(&self) -> Result<(), &'static str> {
        self.system_suspend_target(true).await
    }

    /// Target-aware [`Self::system_suspend`]: `wow_allowed` false
    /// (S4 freeze/S5) refuses WoWLAN/net-detect D3 and takes the cold
    /// quiesce/stop.
    pub(super) async fn system_suspend_target(
        &self,
        wow_allowed: bool,
    ) -> Result<(), &'static str> {
        if self.suspended.load(Ordering::Acquire) {
            return Ok(());
        }
        self.monitor_hold().await;
        self.ibss_hold().await?;
        self.p2p
            .stop_retained()
            .await
            .map_err(|_| "MVM suspend could not retire P2P native owner")?;
        // mac80211 `__ieee80211_suspend` -> `drv_suspend` with a WoWLAN
        // configuration: an associated station enters D3; an idle one makes
        // `__iwl_mvm_suspend` return 1 (no net-detect) and falls through to
        // the ordinary quiesce/stop below. A D3 entry failure aborts suspend.
        // Freeze never arms WoWLAN or net-detect; neither does an
        // rfkill-blocked radio (including the net-detect wake).
        let wake = if wow_allowed
            && narf_wireless::rfkill::wowlan_arm_allowed(WirelessNetIface::wiphy_id(self))
        {
            self.wowlan_capable.as_ref().and_then(|api| {
                let config = self.wowlan.lock();
                let mut wake = super::mvm_d3::Wake::from_config(config.as_ref()?, api).ok()?;
                wake.rekey = self
                    .rekey_data
                    .lock()
                    .as_ref()
                    .filter(|(bssid, _)| Some(*bssid) == self.connected_bssid())
                    .map(|(_, material)| material.clone());
                wake.addresses = super::mvm_d3::HostAddresses::of_interface(self.name());
                Some(wake)
            })
        } else {
            None
        };
        if let Some(wake) = wake {
            if self.link_up() {
                let reply = self.begin(Operation::WowlanSuspend(wake))?;
                self.wait(reply).await?;
                if !self.wowlan_d3.load(Ordering::Acquire) {
                    return Err("MVM WoWLAN suspend did not enter D3");
                }
                return Ok(());
            }
            // No AP station: `iwl_mvm_netdetect_config` when nd_config is set.
            if let Some(request) = wake
                .net_detect
                .as_ref()
                .filter(|_| !self.terminal.load(Ordering::Acquire))
            {
                WirelessNetIface::disassociate(self)
                    .await
                    .map_err(|_| "MVM net-detect could not leave the BSS")?;
                let channels = self.net_detect_channels(request)?;
                let detect = d3_device::NetDetect { wake, channels };
                let reply = self.begin(Operation::NetDetectSuspend(Box::new(detect)))?;
                self.wait(reply).await?;
                if !self.wowlan_d3.load(Ordering::Acquire) {
                    return Err("MVM net-detect suspend did not enter D3");
                }
                return Ok(());
            }
        }
        if !self.terminal.load(Ordering::Acquire) {
            WirelessNetIface::disassociate(self)
                .await
                .map_err(|_| "MVM suspend could not leave the BSS")?;
        }
        let reply = self.begin(Operation::Suspend)?;
        self.wait(reply).await?;
        if !self.suspended.load(Ordering::Acquire) {
            return Err("MVM suspend did not stop the transport");
        }
        Ok(())
    }
    /// Resume: `ieee80211_reconfig` -> `iwl_mvm_up` on the stopped device,
    /// through the same retained restart as firmware recovery. The station
    /// starts unassociated; the SME rejoins after a new scan.
    pub(super) async fn system_resume(&self) -> Result<(), &'static str> {
        if !self.suspended.load(Ordering::Acquire) {
            return Ok(());
        }
        if self.wowlan_d3.load(Ordering::Acquire) {
            // `iwl_mvm_resume`: report the wake, keep the connection when
            // Linux would; otherwise the firmware restart below replaces
            // `IWL_MVM_STATUS_HW_RESTART_REQUESTED` + `ieee80211_reconfig`.
            let reply = self.begin(Operation::WowlanResume)?;
            let kept = match self.wait(reply).await {
                Ok(Outcome::Wowlan(resumed)) => {
                    let keep = resumed.keep;
                    // cfg80211_report_wowlan_wakeup.
                    narf_wireless::nl80211::report_wowlan_wakeup(
                        self.name(),
                        resumed.report.cfg80211().as_ref(),
                    );
                    *self.wowlan_wakeup.lock() = Some(resumed.report);
                    // ieee80211_gtk_rekey_notify -> cfg80211_gtk_rekey_notify.
                    if let Some((replay, bssid)) = resumed.rekey_replay.zip(self.connected_bssid())
                    {
                        narf_wireless::nl80211::notify_gtk_rekey(
                            self.name(),
                            bssid,
                            replay.to_be_bytes(),
                        );
                    }
                    keep
                }
                _ => {
                    *self.wowlan_wakeup.lock() = None;
                    false
                }
            };
            if kept {
                self.suspended.store(false, Ordering::Release);
                return Ok(());
            }
        }
        let result = self.recover_failed().await;
        if result.is_ok() {
            self.suspended.store(false, Ordering::Release);
            self.monitor_release();
        }
        result
    }
    /// The last WoWLAN resume's wake report (cfg80211
    /// `struct cfg80211_wowlan_wakeup`); `None` after a resume that never
    /// reached the firmware's report.
    pub(super) fn wowlan_wakeup(&self) -> Option<super::mvm_d3::WakeReport> {
        self.wowlan_wakeup.lock().clone()
    }
    async fn wait(&self, reply: Reply) -> Result<Outcome, &'static str> {
        poll_fn(|cx| {
            {
                let mut completion = reply.lock();
                completion.waiter = Some(cx.waker().clone());
            }
            let _ = progress::poll_work(&self.control, cx);
            if let Some(result) = reply.lock().result.take() {
                Poll::Ready(result)
            } else {
                Poll::Pending
            }
        })
        .await
    }
    async fn execute(
        &self,
        state: &mut State,
        operation: Operation,
    ) -> Result<Outcome, &'static str> {
        let State {
            owner,
            pending,
            scan_time,
            transmit,
            scheduled,
            d3_scan,
            ..
        } = state;
        let owner = owner.as_mut().ok_or("MVM native owner absent")?;
        match operation {
            Operation::StartScheduled(start) => {
                let result = self
                    .execute_scheduled_start(owner, scheduled, *start)
                    .await?;
                *scan_time = None;
                Ok(result)
            }
            Operation::StopScheduled => self.execute_scheduled_stop(owner, scheduled).await,
            Operation::Scan(channels, ssids, active) => {
                // A beacon can arrive at any point during this bounded scan.
                // Start time conservatively bounds every retained observation;
                // completion must not refresh an early beacon's age.
                let started = (self.environment.observation_clock)();
                *scan_time = None;
                let mut result = if active {
                    let source = (self.environment.scan_power)(owner, &channels)?;
                    owner
                        .active_scan_using(&channels, &ssids, source, || {
                            (self.environment.policy)()
                        })
                        .await?
                } else {
                    owner
                        .station_scan(&channels, &(self.environment.policy)()?)
                        .await?
                };
                let current = (self.environment.policy)()?;
                if channels
                    .iter()
                    .any(|&ch| !super::mvm_boot::passive_channel(&current, ch))
                {
                    return Err("MVM scan policy tightened before result publication");
                }
                result.retain(|bss| {
                    ssids.is_empty() || ssids.iter().any(Vec::is_empty) || ssids.contains(&bss.ssid)
                });
                *scan_time = Some(started);
                Ok(Outcome::Scan(result))
            }
            Operation::Join(request) => {
                super::mei::join_started(self.mac, &request.ssid);
                if scan_time.is_none_or(|time| {
                    (self.environment.observation_clock)().wrapping_sub(time)
                        > narf_time::wall::ns_to_cycles(10_000_000_000)
                }) {
                    return Err("MVM scan observation expired");
                }
                if let Some(role) = request.client_role {
                    owner.select_client(
                        request.bssid,
                        &request.ssid,
                        request.channel,
                        &request.elements,
                        role,
                    )?;
                }
                owner.select_station_offer(
                    request.bssid,
                    &request.ssid,
                    request.channel,
                    &request.elements,
                    request.credential.mode(),
                )?;
                owner.restrict_offer(&(self.environment.policy)()?);
                let source = (self.environment.power)(owner)?;
                crate::future_heap::build(|| {
                    owner.station_join(
                        request.bssid,
                        &request.ssid,
                        request.channel,
                        &request.elements,
                        request.credential,
                        source,
                        self.stopping.clone(),
                        || (self.environment.policy)(),
                        || (self.environment.nonce)(),
                    )
                })
                .await?;
                Ok(Outcome::Joined(request.bssid, None))
            }
            Operation::Thermal => {
                crate::future_heap::build(|| owner.service_thermal()).await?;
                Ok(Outcome::Done)
            }
            Operation::Ftm(request) => {
                crate::future_heap::build(|| self.ftm_execute(owner, *request)).await
            }
            Operation::FtmAbort(command) => {
                owner.ftm_range_abort(command).await;
                Ok(Outcome::Done)
            }
            Operation::TimeSync(config) => {
                Ok(Outcome::TimeSync(owner.time_sync_command(config).await))
            }
            Operation::Frame(request) => crate::future_heap::build(|| {
                owner.station_management(&request, || (self.environment.policy)())
            })
            .await
            .map(Outcome::Frame),
            operation @ (Operation::MlmeAuth(_)
            | Operation::MlmeAssoc(_)
            | Operation::MlmeRelease(_)) => {
                let scan_time = *scan_time;
                crate::future_heap::build(|| self.execute_mlme(owner, scan_time, operation)).await
            }
            Operation::Maintain => {
                crate::future_heap::build(|| {
                    owner.station_security(
                        || (self.environment.nonce)(),
                        || (self.environment.policy)(),
                    )
                })
                .await?;
                if owner.station_external() {
                    for request in self.external.take(16) {
                        let status = crate::future_heap::build(|| {
                            owner.apply_external_using(request, || (self.environment.policy)())
                        })
                        .await?;
                        if let Some((cookie, frame, acked)) = status {
                            narf_wireless::nl80211::notify_control_port_tx_status(
                                self.name(),
                                cookie,
                                &frame,
                                acked,
                            );
                        }
                    }
                }
                // mvm/fw.c: an active time sync after a restart.
                self.time_sync_resend(owner).await?;
                // mac80211's TDLS driver callbacks, in order (mvm_tdls.rs).
                if self.tdls.pending() {
                    let actions = self.tdls.take(16);
                    crate::future_heap::build(|| {
                        owner.station_tdls(actions, &self.tdls, || (self.environment.policy)())
                    })
                    .await?;
                }
                Ok(Outcome::Done)
            }
            Operation::Transmit => {
                let frame = pending.take().ok_or("MVM pending Ethernet missing")?;
                if self.stopping.load(Ordering::Acquire) {
                    return Err("MVM data stopped before native publication");
                }
                let prepare = |frame: &Frame| {
                    let mut bytes = frame.payload().to_vec();
                    super::csum::prepare_tx(&mut bytes, frame.tx_meta().csum_l4)
                        .map(|assist| (bytes, assist))
                };
                // The BA pipeline carries only BE/TID0; other QoS TIDs use
                // their own DQA queue singly.
                let tid = owner.data_tid(frame.payload());
                let amsdu = owner.station_can_amsdu_batch(tid);
                if ((owner.station_can_pipeline() && tid == 0) || amsdu)
                    && owner.station_batch_allowed(frame.payload())
                    && !owner.station_tdls_routed(frame.payload())
                {
                    let mut packets = alloc::vec![prepare(&frame)?];
                    if let Some(tx) = transmit.as_mut() {
                        for _ in 1..8 {
                            let Some(next) =
                                tx.try_recv().map_err(|_| "MVM batch input ring failed")?
                            else {
                                break;
                            };
                            if !self.admitted_tx(next.payload(), next.tx_meta()) {
                                continue;
                            }
                            if owner.data_tid(next.payload()) != tid
                                || owner.station_tdls_routed(next.payload())
                            {
                                // Keep order within this TID: it is the next
                                // single send.
                                *pending = Some(next);
                                break;
                            }
                            packets.push(prepare(&next)?);
                        }
                    }
                    if amsdu {
                        owner
                            .transmit_amsdu_batch_using(&packets, || (self.environment.policy)())
                            .await?;
                    } else {
                        owner
                            .transmit_data_batch_using(&packets, || (self.environment.policy)())
                            .await?;
                    }
                } else {
                    let (bytes, assist) = prepare(&frame)?;
                    owner
                        .station_send(&bytes, assist, || (self.environment.policy)())
                        .await?;
                }
                Ok(Outcome::Done)
            }
            Operation::Close => {
                self.execute_scheduled_stop(owner, scheduled).await?;
                *pending = None;
                if let Some(tx) = transmit.as_mut() {
                    for _ in 0..TX_RING_N {
                        if !matches!(tx.try_recv(), Ok(Some(_))) {
                            break;
                        }
                    }
                }
                // A userspace DEAUTHENTICATE/DISASSOCIATE names its frame.
                if let Some(leave) = self.mlme.take_leave() {
                    owner.set_mlme_leave(leave);
                }
                owner.station_close(|| (self.environment.policy)()).await?;
                Ok(Outcome::Done)
            }
            Operation::Recover => {
                *scheduled = None;
                *d3_scan = None;
                // Host frames queued for the failed station never reach the
                // restarted instance (mac80211 drops them on restart).
                *pending = None;
                *scan_time = None;
                if let Some(tx) = transmit.as_mut() {
                    for _ in 0..TX_RING_N {
                        if !matches!(tx.try_recv(), Ok(Some(_))) {
                            break;
                        }
                    }
                }
                owner.recover().await?;
                Ok(Outcome::Done)
            }
            Operation::Suspend => {
                *pending = None;
                *scan_time = None;
                if let Some(tx) = transmit.as_mut() {
                    for _ in 0..TX_RING_N {
                        if !matches!(tx.try_recv(), Ok(Some(_))) {
                            break;
                        }
                    }
                }
                owner.suspend_transport().await?;
                Ok(Outcome::Done)
            }
            Operation::QuerySharedMemory => {
                owner.query_shared_memory().await.map(Outcome::SharedMemory)
            }
            Operation::WowlanSuspend(wake) => {
                *pending = None;
                *scan_time = None;
                owner.wowlan_suspend(&wake).await?;
                Ok(Outcome::Done)
            }
            Operation::WowlanResume => match d3_scan.take() {
                Some(scan) => owner.net_detect_resume(*scan).await,
                None => owner.wowlan_resume().await,
            }
            .map(Outcome::Wowlan),
            Operation::NetDetectSuspend(detect) => {
                *pending = None;
                *scan_time = None;
                // Inline like the scheduled-start arm (a heap future of this
                // chain would be a new >8 KiB frame); the arm's own
                // temporaries stay boxed (build/frame-budget.txt).
                self.execute_net_detect(owner, scheduled, d3_scan, detect)
                    .await
            }
        }
    }
    fn request_close(&self) {
        if matches!(self.current_iftype(), 3 | 9) {
            self.ap_request_stop();
            return;
        }
        if self.current_iftype() == ibss::IFTYPE {
            self.ibss_request_leave();
            return;
        }
        {
            let _publication = self.admission.lock();
            self.stopping.store(true, Ordering::Release);
        }
        self.down(false);
        let _ = self.begin(Operation::Close);
    }
    fn step(&self, cx: Option<&mut Context<'_>>) -> Vec<(Vec<u8>, Publication)> {
        let output = self.step_native(cx);
        // cfg80211_pmsr_report / _complete, outside the native owner.
        self.ftm_flush();
        for publication in self.client_publications() {
            publication.publish();
        }
        output
    }
    fn step_native(&self, cx: Option<&mut Context<'_>>) -> Vec<(Vec<u8>, Publication)> {
        if self.current_iftype() == super::monitor_wire::IFTYPE {
            self.monitor_step(cx);
            return Vec::new();
        }
        if self.current_iftype() == ibss::IFTYPE {
            return self.ibss_step(cx);
        }
        if matches!(self.current_iftype(), 3 | 9) {
            return self.ap_step(cx);
        }
        let mut cx = cx;
        let mut fallback = Context::from_waker(Waker::noop());
        let root_pending =
            progress::poll_work(&self.control, cx.as_deref_mut().unwrap_or(&mut fallback))
                .is_pending();
        // Either retained owner can hold State while the other awaits it.
        // Both must progress before any early return or ordinary idle RX.
        let p2p_busy = self.p2p.step(cx);
        if root_pending || p2p_busy {
            return Vec::new();
        }
        // CT-kill / RF-kill reach cfg80211 even while the station is down.
        if let Some(mut state) = self.state.try_lock() {
            if let Some(owner) = state.owner.as_mut() {
                owner.platform_step(self.wiphy_id());
            }
        }
        // Firmware owns the device in D3; the transport is not touched
        // until the resume conversation (`IWL_MVM_STATUS_IN_D3`).
        if self.terminal.load(Ordering::Acquire) || self.wowlan_d3.load(Ordering::Acquire) {
            return Vec::new();
        }
        if self.stopping.load(Ordering::Acquire) {
            let _ = self.begin(Operation::Close);
            return Vec::new();
        }
        if self.mlme_step() {
            return Vec::new();
        }
        let Some(mut state) = self.state.try_lock() else {
            return Vec::new();
        };
        if state.scheduled.is_some() {
            let (deliveries, retire) = self.scheduled_tick(&mut state);
            drop(state);
            if retire {
                let _ = self.begin(Operation::StopScheduled);
            }
            for delivery in deliveries {
                delivery.publish();
            }
            return Vec::new();
        }
        let result = (|| {
            let owner = state.owner.as_mut().ok_or("MVM retained owner missing")?;
            self.source.invoke(|| Ok(()))?;
            owner.set_user_power_save(self.power_save.load(Ordering::Acquire));
            owner.station_set_tx_power_limit(match self.user_tx_power.load(Ordering::Acquire) {
                i32::MIN => None,
                dbm => Some(dbm.clamp(0, 127) as i8),
            });
            // BT coex sees the station link, or its absence (mvm_ps.rs).
            owner.station_coex();
            self.ftm_poll(owner)?;
            owner.station_set_time_sync(self.time_sync_peer());
            // The TDLS view of the association and the setup timeout (tdls.rs).
            let tdls_bssid = owner.station_tdls_bssid().filter(|_| self.tdls_capable);
            self.tdls.sync(tdls_bssid, || {
                owner
                    .station_tdls_local()
                    .unwrap_or_else(|| narf_wireless::tdls::Local {
                        own: self.mac,
                        bssid: [0; 6],
                        frequency_mhz: 0,
                        rates: Vec::new(),
                        channels: Vec::new(),
                        oper_class: None,
                        wmm: true,
                        edca: super::tdls::edca(None),
                    })
            });
            self.tdls
                .expire(narf_time::wall::monotonic_ns() / 1_000_000);
            if owner.phase() != Phase::DataPrepared {
                owner.station_poll_idle()?;
                return Ok((Vec::new(), false, false, Vec::new()));
            }
            let mut output = Vec::new();
            for _ in 0..64 {
                match owner.station_receive(|| (self.environment.policy)())? {
                    Some(LegacyReceive::Ethernet(frame)) => {
                        output.push((frame, narf_net::RxMeta::default()))
                    }
                    Some(LegacyReceive::Checked(frame, meta)) => output.push((frame, meta)),
                    Some(LegacyReceive::Eapol(_)) => {
                        return Err("MVM secured station lost its native RSNA owner")
                    }
                    None => break,
                }
            }
            let mut control = Vec::new();
            for rx in owner.station_take_control_rx() {
                if rx.to_owner {
                    control.push(rx);
                } else {
                    output.push((rx.ethernet, narf_net::RxMeta::default()));
                }
            }
            owner.station_set_power(self.power_save.load(Ordering::Acquire), *self.cqm.lock());
            owner.station_thermal_smps();
            // mvm/rx.c iwl_mvm_update_link_sig -> ieee80211_cqm_rssi_notify.
            if let Some((high, level)) = owner.station_take_cqm_rssi() {
                narf_wireless::nl80211::notify_cqm_rssi(self.name(), high, level);
            }
            // wpa.c ieee80211_rx_h_michael_mic_verify ->
            // cfg80211_michael_mic_failure (TKIP, §3.89).
            if let Some((source, failure)) = owner.station_take_michael_failure() {
                narf_wireless::nl80211::notify_michael_mic_failure(
                    self.name(),
                    source,
                    failure.group,
                    Some(failure.key_idx),
                );
            }
            self.statistics
                .publish(owner.station_snapshot(), owner.station_survey());
            // cfg80211_ch_switch_started_notify / cfg80211_ch_switch_notify.
            while let Some(event) = owner.station_take_channel_switch_event() {
                let (frequency, width, center) = event.chandef;
                narf_wireless::nl80211::notify_channel_switch(
                    self.name(),
                    frequency,
                    width,
                    center,
                    0,
                    event.count,
                    event.block_tx,
                    event.started,
                );
            }
            // iface.c ieee80211_vif_block_queues_csa: frames wait queued.
            let tx_blocked = owner.station_tx_blocked();
            if owner.station_needs_security() || owner.station_external() && self.external.pending()
            {
                for (frame, _) in output.into_iter().rev() {
                    owner.station_defer_packet(frame);
                }
                let _publication = self.admission.lock();
                self.retire_port_locked();
                return Ok((Vec::new(), true, false, control));
            }
            if owner.station_expired() {
                return Err("MVM current AP beacon/data liveness expired");
            }
            let authority = Publication {
                source: self.source.clone(),
                power: Arc::new(super::mvm_publication::Power::Station(
                    owner.station_power_fence(&(self.environment.policy)()?)?,
                )),
                generation: (
                    self.generation.clone(),
                    self.generation.load(Ordering::Acquire),
                ),
            };
            for (bytes, meta) in &output {
                if let (Some(rx), Ok(memory)) = (
                    &mut state.receive,
                    super::runtime::staging_alloc(bytes.len()),
                ) {
                    let mut frame = Frame::new(memory, bytes.len() as u32);
                    frame.payload_mut().copy_from_slice(bytes);
                    frame.set_rx_meta(*meta);
                    let _publication = self.admission.lock();
                    authority.invoke(&(self.environment.policy)()?, || {
                        if !self.port.load(Ordering::Acquire)
                            || self.stopping.load(Ordering::Acquire)
                        {
                            return Err("MVM RX publication closed");
                        }
                        let _ = rx.try_send(frame);
                        Ok(())
                    })?;
                }
            }
            if state.pending.is_none() && !tx_blocked {
                if let Some(tx) = &mut state.transmit {
                    for _ in 0..16 {
                        let Some(frame) =
                            tx.try_recv().map_err(|_| "MVM Ethernet TX ring failed")?
                        else {
                            break;
                        };
                        if self.admitted_tx(frame.payload(), frame.tx_meta()) {
                            state.pending = Some(frame);
                            break;
                        }
                    }
                }
            }
            let send = state.pending.is_some() && !tx_blocked;
            Ok((
                output
                    .into_iter()
                    .map(|(frame, _)| (frame, authority.clone()))
                    .collect(),
                self.tdls.pending() || self.time_sync_pending(),
                send,
                control,
            ))
        })();
        let thermal = state
            .owner
            .as_ref()
            .is_some_and(|owner| owner.thermal_pending());
        let management = state
            .owner
            .as_mut()
            .map_or_else(Vec::new, |owner| owner.station_take_management_rx());
        match result {
            Ok((output, maintenance, transmit, control)) => {
                drop(state);
                // cfg80211_rx_mgmt (mvm_station_frames_device.rs).
                self.deliver_management_rx(management);
                for rx in control {
                    // cfg80211_rx_control_port while the station is current.
                    if self.up.load(Ordering::Acquire) && rx.ethernet.len() >= 14 {
                        let mut src = [0; 6];
                        src.copy_from_slice(&rx.ethernet[6..12]);
                        let proto = u16::from_be_bytes([rx.ethernet[12], rx.ethernet[13]]);
                        narf_wireless::nl80211::rx_control_port(
                            self.name(),
                            src,
                            proto,
                            &rx.ethernet[14..],
                            rx.unencrypted,
                        );
                    }
                }
                if maintenance {
                    let _ = self.begin(Operation::Maintain);
                } else if transmit {
                    let _ = self.begin(Operation::Transmit);
                } else if thermal {
                    let _ = self.begin(Operation::Thermal);
                }
                output
            }
            Err(_) => {
                if self.stopping.load(Ordering::Acquire) {
                    // Close won the publication race. Its retained native
                    // cleanup owns the existing transaction and DMA.
                    drop(state);
                    let _ = self.begin(Operation::Close);
                    return Vec::new();
                }
                let owner = state.owner.as_mut().unwrap();
                owner.platform_step(self.wiphy_id());
                owner.station_fail();
                drop(state);
                self.down(true);
                Vec::new()
            }
        }
    }
    fn drain(&self) -> bool {
        self.dispatch(self.step(None))
    }
    fn dispatch(&self, output: Vec<(Vec<u8>, Publication)>) -> bool {
        let progressed = !output.is_empty();
        for (mut bytes, authority) in output {
            if !authority.current() {
                continue;
            }
            let result = (self.environment.policy)().and_then(|domain| {
                authority.invoke(&domain, || {
                    if self.terminal.load(Ordering::Acquire)
                        || self.stopping.load(Ordering::Acquire)
                        || !self.port.load(Ordering::Acquire)
                    {
                        return Err("MVM stack RX closed");
                    }
                    // No owner/ring/admission guard survives this callback.
                    // iwl_mei_rx_handler: CSME's frames stop here.
                    if !super::mei::rx_consumed(self.mac, &bytes) {
                        narf_net::iface::on_rx_frame_from(self.name(), &mut bytes);
                    }
                    Ok(())
                })
            });
            if result.is_err() {
                self.down_current(&authority);
                break;
            }
        }
        progressed
    }
    fn enqueue(&self, bytes: &[u8], meta: narf_net::TxMeta) -> Result<(), ()> {
        let valid = if matches!(self.current_iftype(), ibss::IFTYPE | 3 | 9) {
            (14..=1514).contains(&bytes.len())
                && bytes[6] & 1 == 0
                && bytes[6..12] != [0; 6]
                && u16::from_be_bytes([bytes[12], bytes[13]]) >= 0x600
                && !matches!(
                    u16::from_be_bytes([bytes[12], bytes[13]]),
                    0x888e | 0x80f3 | 0x8137
                )
                && super::csum::tx_admissible(bytes, meta)
        } else {
            self.admitted_tx(bytes, meta)
        };
        if !valid {
            return Err(());
        }
        super::mei::tx_copy(self.mac, bytes);
        let authority = self.fence.lock().clone().ok_or(())?;
        let result = (|| {
            let memory = super::runtime::staging_alloc(bytes.len())?;
            let mut frame = Frame::new(memory, bytes.len() as u32);
            frame.payload_mut().copy_from_slice(bytes);
            frame.set_tx_meta(narf_net::TxMeta {
                more: false,
                ..meta
            });
            let _publication = self.admission.lock();
            authority.invoke(&(self.environment.policy)()?, || {
                if self.terminal.load(Ordering::Acquire)
                    || self.stopping.load(Ordering::Acquire)
                    || !self.port.load(Ordering::Acquire)
                {
                    return Err("MVM TX publication closed");
                }
                Ok(self
                    .tx
                    .lock()
                    .as_mut()
                    .ok_or("MVM TX ring absent")?
                    .try_send(frame)
                    .map_err(|_| ()))
            })
        })();
        match result {
            Ok(result) => result,
            Err(_) => {
                self.down_current(&authority);
                Err(())
            }
        }
    }
    pub(super) fn start_pumps(self: &TcbArc<Self>) -> Result<(), &'static str> {
        let authority = narf_net::trusted_net_authority()
            .and_then(|c| c.derive().ok())
            .ok_or("MVM network authority unavailable")?;
        self.publish(&authority, true)
    }
    fn publish(
        self: &TcbArc<Self>,
        authority: &Cap<narf_net::NetIface, Grant>,
        worker: bool,
    ) -> Result<(), &'static str> {
        self.publication
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| "MVM publication already attempted")?;
        let mut active = ACTIVE.lock();
        if active.is_some()
            || narf_net::iface::lookup(self.name()).is_some()
            || narf_wireless::registry::list()
                .iter()
                .any(|i| i.name() == self.name())
        {
            return Err("MVM interface name already occupied");
        }
        let mut state = self.state.try_lock().ok_or("MVM unpublished state busy")?;
        let (rxp, rxc) = narf_ipc::channel::<Frame, RX_RING_N>();
        let (txp, txc) = narf_ipc::channel::<Frame, TX_RING_N>();
        self.source.invoke(|| {
            let original = narf_net::registry()
                .register(authority, Registered(self.clone()))
                .map_err(|_| "MVM net capability registration failed")?;
            self.p2p.registered(*authority, original);
            state.receive = Some(rxp);
            state.transmit = Some(txc);
            *self.rx.lock() = Some(rxc);
            *self.tx.lock() = Some(txp);
            *active = Some(self.clone());
            drop(state);
            drop(active);
            let _setup = narf_net::iface::DriverSetup::begin();
            narf_net::iface::register(self.name(), self.mac, send_frame);
            super::mei::set_netdev(self.mac, send_frame);
            narf_net::iface::set_link_metadata(self.name(), false, None, None);
            narf_net::iface::set_offloads(self.name(), super::csum::OFFLOADS);
            narf_net::iface::set_driver_info(
                self.name(),
                "iwlwifi-mvm",
                None,
                alloc::string::String::new(),
            );
            narf_net::iface::install_rx_drain(drain_network);
            narf_wireless::registry::register(self.clone());
            Ok(())
        })?;
        if worker {
            narf_power::system_pm::register_async_system_pm(
                "iwlwifi-mvm",
                TcbArc::new(SystemPm(self.clone())),
            );
            super::ptp::register(&(self.clone() as TcbArc<dyn super::ptp::Gp2>));
            let device = self.clone();
            let pump = async move {
                device.pump().await;
            };
            // The vector's bottom half (Linux `request_threaded_irq` →
            // `iwl_pcie_irq_msix_handler`, then NAPI on that CPU): it runs
            // where the vector is delivered and follows it.
            match self.irq {
                Some(vector) => {
                    narf_interrupts::irq_thread::spawn_irq_thread(vector, pump);
                }
                None => {
                    narf_scheduler::spawn(pump);
                }
            }
        }
        Ok(())
    }
    async fn pump(self: TcbArc<Self>) {
        loop {
            let mut activity = super::iwl_msix::Activity::new(
                self.irq,
                if matches!(self.current_iftype(), ibss::IFTYPE | 3 | 6 | 9) || self.p2p.active() {
                    1
                } else {
                    20
                },
            );
            let frames = poll_fn(|cx| {
                let frames = self.step(Some(cx));
                if !frames.is_empty() || Pin::new(&mut activity).poll(cx).is_ready() {
                    Poll::Ready(frames)
                } else {
                    Poll::Pending
                }
            })
            .await;
            self.dispatch(frames);
        }
    }
}
impl Interface for Device {
    fn name(&self) -> &str {
        #[cfg(any(test, feature = "kernel-test"))]
        if let Some(name) = *self.test_name.lock() {
            return name;
        }
        super::iwl_ifname()
    }
    fn mac(&self) -> [u8; 6] {
        self.mac
    }
    fn mtu(&self) -> u32 {
        1500
    }
    fn link_up(&self) -> bool {
        self.up.load(Ordering::Acquire)
            && self.port.load(Ordering::Acquire)
            && !self.terminal.load(Ordering::Acquire)
            && !self.stopping.load(Ordering::Acquire)
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        &self.rx
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.tx
    }
}
fn error(error: &'static str) -> WirelessError {
    match error {
        "MVM control busy" | "MVM station is closing" => WirelessError::Busy,
        _ => WirelessError::HardwareError,
    }
}
#[async_trait::async_trait]
impl WirelessNetIface for Device {
    /// A mac80211 driver in Linux.
    fn mac80211_hw(&self) -> bool {
        true
    }
    fn supports_virtual_interfaces(&self) -> bool {
        self.p2p_capable
    }
    fn async_control_interfaces(&self) -> bool {
        self.p2p_capable
    }
    fn p2p_interface_types(&self) -> Vec<u32> {
        let mut types = Vec::new();
        if self.go_capable {
            types.push(8);
            types.push(9);
        }
        if self.p2p_capable {
            types.push(10);
        }
        types
    }
    async fn new_control_interface_async(
        &self,
        authority: &narf_wireless::ap_control::RadioControlAuthority,
        name: &str,
        mode: u32,
        mac: Option<[u8; 6]>,
    ) -> Result<TcbArc<dyn WirelessNetIface>, WirelessError> {
        // iwlwifi's interface limits never pair a monitor with another vif.
        if self.current_iftype() == super::monitor_wire::IFTYPE {
            return Err(WirelessError::Busy);
        }
        self.new_p2p_control(authority, name, mode, mac).await
    }
    fn current_iftype(&self) -> u32 {
        self.mode.load(Ordering::Acquire)
    }
    fn set_iftype(&self, mode: u32) -> Result<(), WirelessError> {
        if mode == super::monitor_wire::IFTYPE
            || self.current_iftype() == super::monitor_wire::IFTYPE
        {
            self.monitor_set_mode(mode)?;
            if matches!(mode, 2 | 6) {
                return Ok(());
            }
        }
        if mode == ibss::IFTYPE || self.current_iftype() == ibss::IFTYPE {
            self.ibss_set_mode(mode)?;
            if matches!(mode, ibss::IFTYPE | 2) {
                return Ok(());
            }
        }
        self.ap_set_mode(mode)
    }
    fn supports_ibss(&self) -> bool {
        self.ibss.capable
    }
    fn supports_tdls(&self) -> bool {
        self.tdls_capable
    }
    /// mac80211 tdls.c / cfg.c through tdls.rs; the worker applies the
    /// firmware side (mvm_tdls.rs).
    fn tdls(&self, request: narf_wireless::tdls::Request) -> Result<(), i32> {
        use narf_wireless::rsn::{CIPHER_CCMP_128, CIPHER_GCMP_128, CIPHER_GCMP_256};
        super::tdls::admit(self.tdls_capable, self.current_iftype(), &request)?;
        let ciphers: &[u8] = if self.aead_ciphers {
            &[CIPHER_CCMP_128, CIPHER_GCMP_128, CIPHER_GCMP_256]
        } else {
            &[CIPHER_CCMP_128]
        };
        self.tdls.request(
            request,
            narf_time::wall::monotonic_ns() / 1_000_000,
            ciphers,
        )
    }
    async fn join_ibss(
        &self,
        params: narf_wireless::ibss::IbssParams,
    ) -> Result<(), WirelessError> {
        self.ibss_join(params).await
    }
    async fn leave_ibss(&self) -> Result<(), WirelessError> {
        self.ibss_leave().await
    }
    fn ap_station_macs(&self) -> Vec<[u8; 6]> {
        self.ibss_station_macs()
    }
    fn ap_station_info(&self, peer: [u8; 6]) -> Option<narf_wireless::StationInfo> {
        self.ibss_station_info(peer)
    }
    fn validate_monitor_flags(&self, flags: u32) -> Result<(), WirelessError> {
        self.monitor_validate_flags(flags)
    }
    fn supports_mu_mimo_air_sniffer(&self) -> bool {
        // mld sets MU_MIMO_AIR_SNIFFER unconditionally; mvm for every
        // vht_mu_mimo_supported RF (hr, gf), i.e. each NARF family.
        self.monitor.capable
    }
    fn set_monitor_mu_mimo(
        &self,
        groups: Option<[u8; 24]>,
        follow: Option<[u8; 6]>,
    ) -> Result<(), WirelessError> {
        if !self.monitor.capable || self.current_iftype() != super::monitor_wire::IFTYPE {
            return Err(WirelessError::NotSupported);
        }
        self.monitor.mu.lock().configure(groups, follow);
        Ok(())
    }
    fn set_monitor_channel(
        &self,
        channel: narf_wireless::monitor::Channel,
    ) -> Result<(), WirelessError> {
        self.monitor_set_channel(channel)
    }
    fn pmsr_capabilities(&self) -> Option<narf_wireless::pmsr::Capabilities> {
        self.ftm_capabilities()
    }
    async fn start_pmsr(&self, request: narf_wireless::pmsr::Request) -> Result<(), i32> {
        self.ftm_start(request).await
    }
    fn abort_pmsr(&self, cookie: u64) {
        self.ftm_abort(cookie)
    }
    fn supports_ftm_responder(&self) -> bool {
        self.ftm_responder_firmware().is_some()
    }
    async fn set_ap_ftm_responder_async(
        &self,
        authority: &narf_wireless::ap_control::ApControlAuthority,
        config: narf_wireless::FtmResponderConfig,
    ) -> Result<(), WirelessError> {
        self.ap_control(authority, ap::Operation::FtmResponder(Box::new(config)))
            .await
            .map(|_| ())
            .map_err(ap::error)
    }
    fn supports_ap(&self) -> bool {
        self.ap_capable
    }
    fn supports_ap_uapsd(&self) -> bool {
        self.ap_capable
    }
    fn max_ap_assoc_sta(&self) -> u32 {
        if self.ap_capable {
            super::ap_wire::MAX_PEERS as u32
        } else {
            0
        }
    }
    fn supports_ap_userspace_mlme(&self) -> bool {
        self.ap_capable
    }
    fn supports_ap_authenticator(&self) -> bool {
        self.ap_capable
    }
    fn supports_control_port_tx_status(&self) -> bool {
        self.ap_capable || self.supports_external_supplicant()
    }
    fn supports_ap_key_sequence(&self) -> bool {
        self.current_iftype() == 9 && self.go_capable
    }
    async fn key_sequence_ap_async(
        &self,
        authority: &narf_wireless::ap_control::ApControlAuthority,
        index: u8,
        pairwise: bool,
        peer: Option<[u8; 6]>,
    ) -> Result<narf_wireless::KeySequence, i32> {
        self.ap_key_sequence(authority, index, pairwise, peer)
    }
    fn supports_control_port_no_preauth(&self) -> bool {
        self.ap_capable || self.supports_external_supplicant()
    }
    /// mac80211 without an in-driver supplicant (external_sme.rs): needs the
    /// station key path (`self.wpa2`, ADD_STA_KEY v2/v3).
    /// mac80211 `ieee80211_set_tx_power` -> BSS_CHANGED_TXPOWER ->
    /// `iwl_mvm_set_tx_power`: the user level bounds the station link power
    /// (mvm_txpower.rs), re-sent by maintenance when it changes.
    fn set_tx_power(&self, setting: u32, mbm: i32) -> Result<(), i32> {
        let level = narf_wireless::user_power_level(setting, mbm)?;
        self.user_tx_power
            .store(level.unwrap_or(i32::MIN), Ordering::Release);
        Ok(())
    }
    /// `iwl_mvm_max_scan_ie_len` less mac80211's own `scan_ies_len`.
    fn max_scan_ie_len(&self) -> u16 {
        self.scan_caps.max_scan_ie_len()
    }
    /// NL80211_FEATURE_SCAN_RANDOM_MAC_ADDR; the scheduled scan randomizes
    /// its probes (mvm_scheduled.rs), the passive triggered scan has none.
    fn supports_scan_random_mac(&self) -> bool {
        self.current_iftype() == 2
    }
    fn scan_features(&self) -> narf_wireless::ScanFeatures {
        self.scan_caps.features()
    }
    /// `wiphy->rts_threshold`. mvm keeps it in `mvm->rts_threshold`, which
    /// only the pre-22000 TX command consumes (TX_CMD_FLG_PROT_REQUIRE);
    /// mld ignores it (`iwl_mld_mac80211_set_rts_threshold` returns 0).
    fn rts_threshold(&self) -> Option<u32> {
        Some(self.rts_threshold.load(Ordering::Acquire))
    }
    fn set_rts_threshold(&self, threshold: u32) -> Result<(), i32> {
        self.rts_threshold.store(threshold, Ordering::Release);
        Ok(())
    }
    /// mac80211 `sta_set_sinfo` with mvm `iwl_mvm_mac_sta_statistics`
    /// (station_stats.rs).
    fn station_info(&self) -> Option<narf_wireless::StationInfo> {
        self.statistics.station(
            self.connected_bssid(),
            narf_time::wall::monotonic_ns() / 1_000_000,
        )
    }
    /// `iwl_mvm_mac_get_survey`: the radio-wide record; the ACS channel
    /// survey of an AP passive scan is not collected.
    fn supports_survey(&self) -> bool {
        true
    }
    fn survey_info(&self) -> Vec<narf_wireless::SurveyInfo> {
        self.statistics.survey()
    }
    /// `ieee80211_get_tx_power`: the associated station link's power.
    fn tx_power_dbm(&self) -> Option<i32> {
        let state = self.state.try_lock()?;
        state.owner.as_ref()?.station_tx_power_dbm()
    }
    fn supports_external_supplicant(&self) -> bool {
        self.wpa2
    }
    /// mac80211 drives the station MLME (mlme.c) for wpa_supplicant's SME
    /// (mvm_mlme_device.rs); CONNECT keeps the in-driver PSK/SAE owners.
    fn supports_userspace_mlme(&self) -> bool {
        self.mlme_capable()
    }
    async fn mlme_authenticate(
        &self,
        req: narf_wireless::MlmeAuthRequest,
    ) -> Result<Vec<u8>, WirelessError> {
        self.mlme_auth(req).await
    }
    async fn mlme_associate(
        &self,
        req: narf_wireless::MlmeAssocRequest,
    ) -> Result<Vec<u8>, WirelessError> {
        self.mlme_assoc(req).await
    }
    async fn mlme_deauthenticate(
        &self,
        peer: [u8; 6],
        reason: u16,
    ) -> Result<Vec<u8>, WirelessError> {
        self.mlme_leave(peer, reason, 0xc0, true).await
    }
    async fn mlme_disassociate(
        &self,
        peer: [u8; 6],
        reason: u16,
    ) -> Result<Vec<u8>, WirelessError> {
        self.mlme_leave(peer, reason, 0xa0, true).await
    }
    fn add_key(&self, key: narf_wireless::KeyParams) -> Result<(), i32> {
        if self.current_iftype() != 2 || !self.wpa2 {
            return Err(narf_wireless::EOPNOTSUPP);
        }
        let ciphers: &[u8] = if self.aead_ciphers {
            &super::sc_security::EXTERNAL_KEY_CIPHERS
        } else {
            &[
                narf_wireless::rsn::CIPHER_WEP40,
                narf_wireless::rsn::CIPHER_WEP104,
                narf_wireless::rsn::CIPHER_TKIP,
                narf_wireless::rsn::CIPHER_CCMP_128,
                narf_wireless::rsn::CIPHER_BIP_CMAC_128,
            ]
        };
        self.external.add_key(key, ciphers)
    }
    fn set_default_key(&self, idx: u8, unicast: bool, multicast: bool) -> Result<(), i32> {
        if self.current_iftype() != 2 || !self.wpa2 {
            return Ok(());
        }
        self.external.default_key(idx, unicast, multicast)
    }
    fn del_key(&self, idx: u8, pairwise: bool, peer: Option<[u8; 6]>) -> Result<(), i32> {
        if self.current_iftype() != 2 || !self.wpa2 {
            return Err(narf_wireless::EOPNOTSUPP);
        }
        self.external.del_key(idx, pairwise, peer)
    }
    fn set_port_authorized(&self, peer: [u8; 6], authorized: bool) -> Result<(), i32> {
        if self.current_iftype() != 2 || !self.wpa2 {
            return Err(narf_wireless::EOPNOTSUPP);
        }
        self.external.authorize(peer, authorized)
    }
    fn tx_control_port(
        &self,
        dest: [u8; 6],
        proto: u16,
        frame: Vec<u8>,
        no_encrypt: bool,
    ) -> Result<(), i32> {
        self.tx_control_port_with_status(dest, proto, frame, no_encrypt, None)
    }
    fn tx_control_port_with_status(
        &self,
        dest: [u8; 6],
        proto: u16,
        frame: Vec<u8>,
        no_encrypt: bool,
        cookie: Option<u64>,
    ) -> Result<(), i32> {
        if self.current_iftype() != 2 || !self.wpa2 {
            return Err(narf_wireless::EOPNOTSUPP);
        }
        self.external
            .transmit(self.mac, dest, proto, frame, no_encrypt, cookie)
    }
    /// mvm/mac80211.c `iwl_mvm_mac_setup_register`: WEP-40, WEP-104, TKIP,
    /// CCMP and AES-CMAC, with GCMP/GCMP-256/BIP-GMAC-128/256 under the new
    /// RX API. TKIP/WEP keys need the external-supplicant path (§3.89), so
    /// they are listed only with it.
    fn cipher_suites(&self) -> &'static [u32] {
        super::sc_security::station_cipher_suites(self.aead_ciphers, self.wpa2)
    }
    fn ap_control_generation(&self) -> Option<core::num::NonZeroU64> {
        self.ap_capable
            .then(|| core::num::NonZeroU64::new(self.mode_generation.load(Ordering::Acquire)))
            .flatten()
    }
    fn reserve_ap_control(
        &self,
    ) -> Result<Option<Arc<dyn narf_wireless::ap_control::ApControlReservation>>, WirelessError>
    {
        self.radio_control.try_reserve().map(Some)
    }
    async fn start_ap_async(
        &self,
        authority: &narf_wireless::ap_control::ApControlAuthority,
        config: narf_wireless::ApConfig,
    ) -> Result<(), WirelessError> {
        self.start_ap_with_settings_async(
            authority,
            config,
            narf_wireless::ApStartSettings::default(),
        )
        .await
    }
    async fn start_ap_with_settings_async(
        &self,
        authority: &narf_wireless::ap_control::ApControlAuthority,
        config: narf_wireless::ApConfig,
        settings: narf_wireless::ApStartSettings,
    ) -> Result<(), WirelessError> {
        self.ap_control(
            authority,
            ap::Operation::Start(Box::new(config), Box::new(settings)),
        )
        .await
        .map(|_| ())
        .map_err(ap::error)
    }
    async fn stop_ap_async(
        &self,
        authority: &narf_wireless::ap_control::ApControlAuthority,
    ) -> Result<(), WirelessError> {
        self.ap_control(authority, ap::Operation::Stop)
            .await
            .map(|_| ())
            .map_err(ap::error)
    }
    async fn set_beacon_async(
        &self,
        authority: &narf_wireless::ap_control::ApControlAuthority,
        head: Option<Vec<u8>>,
        tail: Option<Vec<u8>>,
        probe: Option<Vec<u8>>,
    ) -> Result<(), WirelessError> {
        self.ap_control(authority, ap::Operation::Beacon(head, tail, probe))
            .await
            .map(|_| ())
            .map_err(ap::error)
    }
    fn supports_p2p_go_power_save(&self) -> bool {
        true
    }
    async fn set_p2p_go_power_save_ap_async(
        &self,
        authority: &narf_wireless::ap_control::ApControlAuthority,
        settings: narf_wireless::P2pGoPowerSave,
    ) -> Result<(), WirelessError> {
        authority.check_for(self)?;
        authority.require_up()?;
        settings.validate()?;
        self.ap_control(authority, ap::Operation::SetGoPowerSave(settings))
            .await
            .map(|_| ())
            .map_err(ap::error)
    }
    async fn add_station_async(
        &self,
        authority: &narf_wireless::ap_control::ApControlAuthority,
        station: narf_wireless::StationConfig,
    ) -> Result<(), WirelessError> {
        self.ap_control(authority, ap::Operation::Add(station))
            .await
            .map(|_| ())
            .map_err(ap::error)
    }
    async fn set_station_async(
        &self,
        authority: &narf_wireless::ap_control::ApControlAuthority,
        station: narf_wireless::StationConfig,
    ) -> Result<(), WirelessError> {
        self.ap_control(authority, ap::Operation::Set(station))
            .await
            .map(|_| ())
            .map_err(ap::error)
    }
    async fn del_station_async(
        &self,
        authority: &narf_wireless::ap_control::ApControlAuthority,
        peer: Option<[u8; 6]>,
        _reason: u16,
    ) -> Result<(), WirelessError> {
        self.ap_control(authority, ap::Operation::Delete(peer))
            .await
            .map(|_| ())
            .map_err(ap::error)
    }
    async fn add_key_ap_async(
        &self,
        authority: &narf_wireless::ap_control::ApControlAuthority,
        key: narf_wireless::OwnedKey,
    ) -> Result<(), i32> {
        self.ap_control(authority, ap::Operation::Key(key))
            .await
            .map(|_| ())
    }
    async fn del_key_ap_async(
        &self,
        authority: &narf_wireless::ap_control::ApControlAuthority,
        index: u8,
        pairwise: bool,
        peer: Option<[u8; 6]>,
    ) -> Result<(), i32> {
        self.ap_control(authority, ap::Operation::DeleteKey(index, pairwise, peer))
            .await
            .map(|_| ())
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
        self.ap_control(
            authority,
            ap::Operation::DefaultKey(index, unicast, multicast, management, beacon),
        )
        .await
        .map(|_| ())
    }
    async fn tx_control_port_ap_async(
        &self,
        authority: &narf_wireless::ap_control::ApControlAuthority,
        request: narf_wireless::ControlPortTxRequest,
    ) -> Result<bool, i32> {
        self.ap_control(authority, ap::Operation::Control(request))
            .await
    }
    async fn mgmt_tx_ap_async(
        &self,
        authority: &narf_wireless::ap_control::ApControlAuthority,
        _cookie: u64,
        request: narf_wireless::MgmtTxRequest,
    ) -> Result<bool, WirelessError> {
        self.ap_control(authority, ap::Operation::Management(request))
            .await
            .map_err(ap::error)
    }
    async fn register_mgmt_frame_ap_async(
        &self,
        authority: &narf_wireless::ap_control::ApControlAuthority,
        frame_type: u16,
        prefix: Vec<u8>,
    ) -> Result<(), WirelessError> {
        self.ap_register(authority, frame_type, prefix)
    }
    fn async_p2p_netdev_management_tx_control(&self) -> bool {
        matches!(self.current_iftype(), 8 | 9) && self.go_capable
    }
    // Station FRAME / REGISTER_FRAME / FRAME_WAIT_CANCEL
    // (mvm_station_frames_device.rs).
    fn async_radio_management_tx_control(&self) -> bool {
        self.current_iftype() == 2
    }
    fn mgmt_rx_stypes(&self) -> u16 {
        self.station_rx_stypes()
    }
    fn supports_mgmt_tx_cancel_wait(&self) -> bool {
        self.current_iftype() == 2
    }
    /// `ieee80211_cancel_roc`: no station frame waits off-channel.
    fn mgmt_tx_cancel_wait(&self, _cookie: u64) -> Result<(), i32> {
        Err(2)
    }
    // set_hw_timestamp (mvm_time_sync_device.rs).
    fn hw_timestamp_max_peers(&self) -> u16 {
        self.hw_timestamp_peers()
    }
    async fn set_hw_timestamp(&self, peer: Option<[u8; 6]>, enable: bool) -> Result<(), i32> {
        self.time_sync_set(peer, enable).await
    }
    fn take_mgmt_tx_timestamps(&self, cookie: u64) -> Option<(u64, u64)> {
        self.take_time_sync_stamp(cookie)
    }
    fn async_p2p_netdev_management_rx_control(&self) -> bool {
        matches!(self.current_iftype(), 8 | 9) && self.go_capable
    }
    async fn mgmt_tx_radio_async(
        &self,
        authority: &narf_wireless::ap_control::RadioControlAuthority,
        cookie: u64,
        request: narf_wireless::MgmtTxRequest,
    ) -> Result<bool, WirelessError> {
        if self.current_iftype() == 2 {
            return self.station_frame(authority, cookie, request).await;
        }
        if self.current_iftype() == 8 {
            return self.client_frame(authority, cookie, request).await;
        }
        let original = authority.go_ap_control_for(self)?;
        self.mgmt_tx_ap_async(&original, cookie, request).await
    }
    async fn register_mgmt_frame_radio_async(
        &self,
        authority: &narf_wireless::ap_control::RadioControlAuthority,
        frame_type: u16,
        prefix: &[u8],
    ) -> Result<(), i32> {
        if self.current_iftype() == 8 {
            return self.client_register(authority, frame_type, prefix);
        }
        let original = authority.go_ap_control_for(self).map_err(|_| 1)?;
        self.register_mgmt_frame_ap_async(&original, frame_type, prefix.to_vec())
            .await
            .map_err(|error| match error {
                WirelessError::Busy => 16,
                WirelessError::InvalidArgs => 22,
                WirelessError::NotSupported => 95,
                WirelessError::Denied => 1,
                _ => 5,
            })
    }
    fn radio_control_generation(&self) -> Option<core::num::NonZeroU64> {
        if matches!(self.current_iftype(), 3 | 8 | 9) {
            return self.ap_control_generation();
        }
        core::num::NonZeroU64::new(self.generation.load(Ordering::Acquire).checked_add(1)?)
    }
    fn reserve_radio_control(
        &self,
    ) -> Result<Option<Arc<dyn narf_wireless::ap_control::ApControlReservation>>, WirelessError>
    {
        self.radio_control.try_reserve().map(Some)
    }
    fn sched_scan_support(&self) -> Option<narf_wireless::SchedScanSupport> {
        (self.current_iftype() == 2)
            .then(|| self.scheduled_support())
            .flatten()
    }
    fn async_sched_scan_control(&self) -> bool {
        true
    }
    fn sched_scan_pass_all(&self) -> bool {
        true
    }
    async fn start_sched_scan_async(
        &self,
        authority: &narf_wireless::ap_control::RadioControlAuthority,
        request: narf_wireless::SchedScanRequest,
    ) -> Result<(), i32> {
        self.scheduled_control(authority, Some(request)).await
    }
    async fn stop_sched_scan_async(
        &self,
        authority: &narf_wireless::ap_control::RadioControlAuthority,
    ) -> Result<(), i32> {
        self.scheduled_control(authority, None).await
    }
    fn supports_handshake_offload(&self) -> bool {
        matches!(self.current_iftype(), 2 | 8) && self.wpa2
    }
    /// Host SAE plus the native PMF key owner (§3.33).
    fn supports_sae_offload(&self) -> bool {
        matches!(self.current_iftype(), 2 | 8) && self.sae
    }
    fn reports_disconnect_events(&self) -> bool {
        true
    }
    fn phy_capabilities(&self, band_mhz: u32) -> Option<narf_wireless::iface::PhyCapabilities> {
        (!matches!(self.current_iftype(), 3 | 8 | 9)
            && self.ht20
            && matches!(band_mhz, 2400 | 5000))
        .then(|| narf_wireless::iface::PhyCapabilities {
            ht: if self.vht && band_mhz == 5000 {
                super::mvm_boot::local_ht_for(super::mvm_boot::feature_bits::HT40)
            } else {
                super::mvm_boot::local_ht()
            }
            .capability_body(),
            vht: (self.vht && band_mhz == 5000)
                .then(|| super::mvm_boot::local_vht_for(0).capability_body()),
        })
    }
    fn get_wireless_info(&self) -> WirelessIfaceInfo {
        use narf_wireless::iface::*;
        WirelessIfaceInfo {
            base_name: self.name().into(),
            base_mac: self.mac,
            bands: [2400, 5000]
                .into_iter()
                .map(|freq_mhz| WirelessBand {
                    freq_mhz,
                    channels: self
                        .channels
                        .iter()
                        .copied()
                        .filter(|&ch| (ch <= 14) == (freq_mhz == 2400))
                        .map(u32::from)
                        .collect(),
                })
                .collect(),
            modes: (if self.ap_capable {
                WirelessModes::STATION | WirelessModes::AP
            } else {
                WirelessModes::STATION
            }) | if self.go_capable || self.p2p_capable {
                WirelessModes::P2P
            } else {
                WirelessModes::empty()
            } | if self.monitor.capable {
                WirelessModes::MONITOR
            } else {
                WirelessModes::empty()
            } | if self.ibss.capable {
                WirelessModes::ADHOC
            } else {
                WirelessModes::empty()
            },
            hw_caps: HwCaps {
                ht_supported: !matches!(self.current_iftype(), 1 | 3 | 8 | 9) && self.ht20,
                vht_supported: !matches!(self.current_iftype(), 1 | 3 | 8 | 9) && self.vht,
                he_supported: !matches!(self.current_iftype(), 1 | 3 | 8 | 9) && self.he,
                eht_supported: false,
            },
        }
    }
    fn scan_information_elements(&self, bssid: [u8; 6]) -> Option<Vec<u8>> {
        self.state
            .try_lock()?
            .owner
            .as_ref()?
            .station_information(bssid)
    }
    async fn scan(&self, request: ScanRequest) -> Result<Vec<BssInfo>, WirelessError> {
        if !matches!(self.current_iftype(), 2 | 8) {
            return Err(WirelessError::Busy);
        }
        // The owner scans passively (no SSIDs are admitted): a random
        // probe source and caller probe elements have no probe to change.
        if request.colocated_6ghz
            || request.duration_mandatory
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
            if !request.channels.is_empty()
                && (request.channels.len() != channels.len()
                    || request
                        .channels
                        .iter()
                        .any(|ch| u8::try_from(*ch).map_or(true, |ch| !channels.contains(&ch))))
            {
                return Err(WirelessError::InvalidArgs);
            }
            channels
        } else if request.channels.is_empty() {
            self.channels.clone()
        } else {
            let mut channels = Vec::new();
            for channel in request.channels {
                let ch = u8::try_from(channel).map_err(|_| WirelessError::InvalidArgs)?;
                if !self.channels.contains(&ch) || channels.contains(&ch) {
                    return Err(WirelessError::InvalidArgs);
                }
                channels.push(ch);
            }
            channels
        };
        self.ensure_scheduled_stopped().await.map_err(error)?;
        self.recover_failed().await.map_err(error)?;
        let reply = self
            .begin(Operation::Scan(channels, request.ssids, request.active))
            .map_err(error)?;
        match self.wait(reply).await.map_err(error)? {
            Outcome::Scan(result) => Ok(result),
            _ => Err(WirelessError::HardwareError),
        }
    }
    async fn associate(&self, mut request: AssociateRequest) -> Result<(), WirelessError> {
        if !matches!(self.current_iftype(), 2 | 8) {
            return Err(WirelessError::Busy);
        }
        let channel = u8::try_from(request.channel).map_err(|_| WirelessError::InvalidArgs)?;
        let frequency = channel_frequency(channel);
        if !self.channels.contains(&channel)
            || request.frequency_mhz != frequency
            || request.ssid.is_empty()
            || request.ssid.len() > 32
            || request.bssid == [0; 6]
            || request.bssid[0] & 1 != 0
        {
            return Err(WirelessError::InvalidArgs);
        }
        use super::mvm_boot::Credential;
        let credential = match &mut request.security {
            narf_wireless::SecurityConfig::Open => Credential::Open,
            narf_wireless::SecurityConfig::Wpa2 { psk } if self.wpa2 => {
                let key = Zeroizing::new(*psk);
                psk.zeroize();
                Credential::Psk(key)
            }
            narf_wireless::SecurityConfig::Wpa3 { password } if self.sae => {
                let secret = Zeroizing::new(core::mem::take(password));
                Credential::Sae(secret)
            }
            narf_wireless::SecurityConfig::External(security)
                if self.wpa2 && self.current_iftype() == 2 =>
            {
                Credential::External(Box::new(*security))
            }
            _ => return Err(WirelessError::NotSupported),
        };
        self.external.end();
        let control_port = match &credential {
            Credential::External(security) => Some(security.control_port),
            _ => None,
        };
        let join = Join {
            client_role: (self.current_iftype() == 8).then(|| self.ap_host.role.lock().observe()),
            bssid: request.bssid,
            ssid: request.ssid,
            channel,
            elements: request.ie,
            credential,
        };
        self.ensure_scheduled_stopped().await.map_err(error)?;
        let bssid = join.bssid;
        let reply = self.begin(Operation::Join(join)).map_err(error)?;
        self.wait(reply).await.map_err(error)?;
        if let Some(port) = &control_port {
            if self.connected_bssid() == Some(bssid) {
                self.external.begin(bssid, port);
            }
        }
        Ok(())
    }
    async fn disassociate(&self) -> Result<(), WirelessError> {
        if self.p2p.active() {
            return Err(WirelessError::Busy);
        }
        if matches!(self.current_iftype(), 3 | 9) {
            return self
                .stop_ap_retained()
                .await
                .map_err(|_| WirelessError::HardwareError);
        }
        if self.current_iftype() == ibss::IFTYPE {
            return self.ibss_leave().await;
        }
        self.request_close();
        poll_fn(|cx| {
            let _ = progress::poll_work(&self.control, cx);
            if self.terminal.load(Ordering::Acquire) {
                return Poll::Ready(Err(WirelessError::HardwareError));
            }
            if !self.stopping.load(Ordering::Acquire) {
                return Poll::Ready(Ok(()));
            }
            let _ = self.begin(Operation::Close);
            cx.waker().wake_by_ref();
            Poll::Pending
        })
        .await
    }
    fn wowlan_support(&self) -> Option<narf_wireless::WowlanSupport> {
        self.wowlan_capable.as_ref().map(super::mvm_d3::support)
    }
    fn wowlan_net_detect_limits(&self) -> Option<narf_wireless::SchedScanSupport> {
        self.net_detect_limits()
    }
    /// `.set_rekey_data`, once WOWLAN_KEK_KCK_MATERIAL v4 is admitted.
    fn supports_gtk_rekey_offload(&self) -> bool {
        self.wowlan_capable.is_some_and(|api| api.rekey)
    }
    /// `WIPHY_FLAG_SUPPORTS_EXT_KEK_KCK`: KEK/KCK command version >= 3.
    fn supports_ext_kek_kck(&self) -> bool {
        self.supports_gtk_rekey_offload()
    }
    fn set_gtk_rekey_material(&self, data: narf_wireless::GtkRekeyMaterial) -> Result<(), i32> {
        let bssid = self
            .connected_bssid()
            .filter(|_| self.supports_gtk_rekey_offload());
        let material = super::mvm_d3::RekeyMaterial::from_nl80211(&data);
        let (Some(bssid), Some(material)) = (bssid, material) else {
            return Err(narf_wireless::EOPNOTSUPP);
        };
        *self.rekey_data.lock() = Some((bssid, Box::new(material)));
        Ok(())
    }
    /// mvm sets `SUPPORTS_PS` + `SUPPORTS_DYNAMIC_PS` and
    /// `WIPHY_FLAG_PS_ON_BY_DEFAULT` outside the CAM power scheme.
    fn power_save_default(&self) -> Option<bool> {
        Some(super::ps::ps_on_by_default(super::ps::POWER_SCHEME))
    }
    /// `ieee80211_set_power_mgmt`: the next step recomputes `vif->cfg.ps`
    /// and maintenance sends the MAC power / beacon filter update.
    fn set_power_save(&self, enabled: bool) -> Result<(), i32> {
        self.power_save.store(enabled, Ordering::Release);
        Ok(())
    }
    /// mvm sets `IEEE80211_VIF_BEACON_FILTER |
    /// IEEE80211_VIF_SUPPORTS_CQM_RSSI` on the non-P2P station vif.
    fn supports_cqm_rssi(&self) -> bool {
        self.current_iftype() == 2
    }
    /// No `NL80211_EXT_FEATURE_CQM_RSSI_LIST`; mac80211 refuses range
    /// configuration on a `VIF_BEACON_FILTER` vif.
    fn supports_cqm_rssi_list(&self) -> bool {
        false
    }
    /// mvm/mac80211.c: NL80211_EXT_FEATURE_PROTECTED_TWT with
    /// CAPA_PROTECTED_TWT (twt.rs).
    fn supports_protected_twt(&self) -> bool {
        self.protected_twt
    }
    /// BSS_CHANGED_CQM: maintenance resends the beacon filter thresholds.
    fn set_cqm_rssi(&self, config: Option<narf_wireless::CqmRssiConfig>) -> Result<(), i32> {
        if !self.supports_cqm_rssi() {
            return Err(narf_wireless::EOPNOTSUPP);
        }
        let cqm = match config {
            None => None,
            Some(config) if config.thresholds_dbm.len() == 1 => {
                Some((config.thresholds_dbm[0], config.hysteresis_db))
            }
            Some(_) => return Err(narf_wireless::EOPNOTSUPP),
        };
        *self.cqm.lock() = cqm;
        Ok(())
    }
    fn set_wowlan(&self, config: Option<narf_wireless::WowlanConfig>) -> Result<(), i32> {
        let Some(api) = self.wowlan_capable else {
            return Err(narf_wireless::EOPNOTSUPP);
        };
        if let Some(config) = &config {
            super::mvm_d3::Wake::from_config(config, &api).map_err(|_| 22)?; // EINVAL, like nl80211 parse_wowlan
        }
        let enabled = config.is_some();
        let previous = core::mem::replace(&mut *self.wowlan.lock(), config).is_some();
        // nl80211_set_wowlan -> rdev_set_wakeup on a change -> drv_set_wakeup.
        if previous != enabled {
            self.source.pci.set_wakeup(enabled);
        }
        Ok(())
    }
    fn wowlan_config(&self) -> Option<narf_wireless::WowlanConfig> {
        self.wowlan.lock().clone()
    }
    fn connected_bssid(&self) -> Option<[u8; 6]> {
        let v = self.bssid.load(Ordering::Acquire);
        (v >> 56 != 0).then(|| core::array::from_fn(|i| (v >> (8 * i)) as u8))
    }
    async fn set_config(&self, config: WirelessConfig) -> Result<(), WirelessError> {
        if matches!(self.current_iftype(), 3 | 9) {
            return Err(WirelessError::NotSupported);
        }
        if config.tx_power_dbm.is_some() || config.channel != 0 {
            return Err(WirelessError::NotSupported);
        }
        self.source.invoke(|| Ok(())).map_err(error)
    }
}
struct Registered(TcbArc<Device>);
/// Interrupt-driven half of Linux `iwl_pci_suspend`/`iwl_pci_resume`
/// (`mvm/d3.c` without WoWLAN): it needs the scheduler and device
/// interrupts, so it runs in the asynchronous system-PM phase rather than
/// the interrupt-gated `DevicePmOps` fan-out.
/// The PHC's GP2 source (`iwl_mvm_get_systime`) under the State owner.
impl super::ptp::Gp2 for Device {
    fn read_gp2(&self) -> Result<u32, i32> {
        if self.terminal.load(Ordering::Acquire)
            || self.wowlan_d3.load(Ordering::Acquire)
            || self.suspended.load(Ordering::Acquire)
        {
            return Err(19);
        }
        let mut state = self.state.try_lock().ok_or(16)?;
        state.owner.as_mut().ok_or(19)?.ap_hardware().read_gp2()
    }
}

struct SystemPm(TcbArc<Device>);
fn pm_error(error: &'static str) -> narf_power::device_pm::DevicePmError {
    if error == "MVM control busy" || error == "MVM station is closing" {
        narf_power::device_pm::DevicePmError::Busy
    } else {
        narf_power::device_pm::DevicePmError::DriverError
    }
}
impl narf_power::system_pm::AsyncSystemPm for SystemPm {
    fn prepare_suspend<'a>(&'a self) -> narf_power::system_pm::SystemPmFuture<'a> {
        self.prepare_suspend_target(narf_power::system_pm::SystemSleepState::S3)
    }
    fn prepare_suspend_target<'a>(
        &'a self,
        target: narf_power::system_pm::SystemSleepState,
    ) -> narf_power::system_pm::SystemPmFuture<'a> {
        Box::pin(async move {
            self.0
                .system_suspend_target(target.wowlan_allowed())
                .await
                .map_err(pm_error)
        })
    }
    fn resume_from_suspend<'a>(&'a self) -> narf_power::system_pm::SystemPmFuture<'a> {
        Box::pin(async move { self.0.system_resume().await.map_err(pm_error) })
    }
}
impl Device {
    /// Netdev TX admission; an external supplicant may also send its
    /// control port protocol on the netdev (tx.c `ieee80211_build_hdr`).
    fn admitted_tx(&self, bytes: &[u8], meta: narf_net::TxMeta) -> bool {
        admitted(bytes, self.mac, meta)
            || (14..=1514).contains(&bytes.len())
                && bytes[6..12] == self.mac
                && self.external.control_protocol()
                    == Some(u16::from_be_bytes([bytes[12], bytes[13]]))
                && super::csum::tx_admissible(bytes, meta)
    }
}
fn admitted(bytes: &[u8], mac: [u8; 6], meta: narf_net::TxMeta) -> bool {
    (14..=1514).contains(&bytes.len())
        && bytes[6..12] == mac
        && u16::from_be_bytes([bytes[12], bytes[13]]) >= 0x600
        && !matches!(
            u16::from_be_bytes([bytes[12], bytes[13]]),
            0x888e | 0x80f3 | 0x8137
        )
        && super::csum::tx_admissible(bytes, meta)
}
fn channel_frequency(channel: u8) -> u32 {
    if channel == 14 {
        2484
    } else if channel <= 13 {
        2407 + u32::from(channel) * 5
    } else {
        5000 + u32::from(channel) * 5
    }
}
impl Interface for Registered {
    fn name(&self) -> &str {
        self.0.name()
    }
    fn offloads(&self) -> narf_net::OffloadCapabilities {
        super::csum::OFFLOADS
    }
    fn mac(&self) -> [u8; 6] {
        self.0.mac()
    }
    fn mtu(&self) -> u32 {
        1500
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
static ACTIVE: IrqSafeSpinLock<Option<TcbArc<Device>>> = IrqSafeSpinLock::new(None);
fn send_frame(bytes: &[u8], meta: narf_net::TxMeta) -> Result<(), ()> {
    ACTIVE.lock().clone().ok_or(())?.enqueue(bytes, meta)
}
fn drain_network() -> bool {
    let device = ACTIVE.lock().clone();
    device.is_some_and(|d| d.drain())
}
#[cfg(any(test, feature = "kernel-test"))]
#[path = "mvm_device_tests.rs"]
mod tests;

#[path = "mvm_d3_device.rs"]
mod d3_device;
#[path = "mvm_mlme_device.rs"]
mod mlme;
#[path = "mvm_scheduled_device.rs"]
mod scheduled;

#[path = "mvm_ap_device.rs"]
mod ap;
#[path = "mvm_ftm_device.rs"]
mod ftm;
#[path = "mvm_ibss_device.rs"]
mod ibss;
#[path = "mvm_monitor_device.rs"]
mod monitor;
#[path = "mvm_p2p_device.rs"]
mod p2p;

#[path = "mvm_client_device.rs"]
mod client_control;
#[path = "mvm_station_frames_device.rs"]
mod station_frames;
#[path = "mvm_time_sync_device.rs"]
mod time_sync;
