//! Live MLD device, serialized with an async mutex. Firmware command
//! waits drain RX themselves and never depend on another executor task.

use super::connection::{Beacon, Connection};
use super::progress::{PendingTx, Transmit, Work};
use super::{runtime::Hardware, scan_api, station_api};
use alloc::{
    boxed::Box,
    collections::VecDeque,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    future::{poll_fn, Future},
    pin::Pin,
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    task::{Context, Poll, Waker},
};
use narf_ipc::{Consumer, Producer};
use narf_lib::{mutex::Mutex, sync::IrqSafeSpinLock};
use narf_net::{Frame, Interface, RX_RING_N, TX_RING_N};
use narf_wireless::{
    AssociateRequest, BssInfo, ScanRequest, WirelessConfig, WirelessError, WirelessIfaceInfo,
    WirelessNetIface,
};

pub struct Device {
    #[cfg(any(test, feature = "kernel-test"))]
    test_name: Option<&'static str>,
    me: Weak<Self>,
    radio_control: Arc<narf_wireless::ap_control::ExclusiveControl>,
    scan_generation: Arc<super::scheduled_epoch::Epoch>,
    mode: AtomicU32,
    mode_generation: AtomicU64,
    ap_capable: bool,
    /// `IWL_UCODE_TLV_CAPA_PROTECTED_TWT` (twt.rs).
    protected_twt: bool,
    go_capable: bool,
    ap_host: ap::Host,
    p2p: p2p::Host,
    monitor: Box<monitor::Host>,
    state: Mutex<State>,
    control: Mutex<Option<Work>>,
    publication: AtomicBool,
    source: super::runtime::source::Fence,
    policy: super::mld_policy::Source,
    policy_fence: IrqSafeSpinLock<Option<super::mld_policy::Fence>>,
    generation: Arc<AtomicU64>,
    quarantined: AtomicBool,
    /// A terminal close request survives a dropped state-lock waiter.
    closing: AtomicBool,
    /// A completed system-suspend stop awaiting its resume restart.
    suspended: AtomicBool,
    admission: IrqSafeSpinLock<()>,
    mac: [u8; 6],
    irq_vector: Option<u8>,
    channels: Vec<u8>,
    six_channels: Vec<super::native_band::Channel>,
    tx_chains: u32,
    rx_chains: u32,
    phy: super::ht_vht::Local,
    firmware: Vec<u8>,
    pnvm: Option<Vec<u8>>,
    up: AtomicBool,
    /// Current association BSSID, cached for a lock-free sync read by the
    /// control plane (bit 63 = associated, low 48 bits = BSSID LE). Lets a
    /// CONNECT to a different BSS of the same ESS be routed as a roam.
    bssid: AtomicU64,
    /// The multi-link view of the current association when CONNECT
    /// carried NL80211_ATTR_MLO_SUPPORT (`associate_mlo`); cleared by
    /// every new association or roam attempt.
    mlo_report: IrqSafeSpinLock<Option<narf_wireless::MloConnection>>,
    /// `wdev->ps` (SET_POWER_SAVE), applied by the worker (ps.rs).
    power_save: AtomicBool,
    /// `bss_conf.cqm_rssi_thold/hyst` (SET_CQM), applied by the worker.
    cqm: IrqSafeSpinLock<Option<(i32, u32)>>,
    /// External-supplicant key/port/control-port requests
    /// (external_sme.rs), applied in order by the maintenance worker.
    external: Box<super::external_sme::Requests>,
    /// How the carrier's loss is reported (device_mlme.rs `LINK_*`).
    mlme_link: core::sync::atomic::AtomicU8,
    /// `local->user_power_level` in dBm (`i32::MIN`: AUTOMATIC).
    user_tx_power: core::sync::atomic::AtomicI32,
    /// Scan facts fixed at registration (scan_features.rs).
    scan_caps: super::scan_features::Caps,
    /// `wiphy->rts_threshold` (SET_WIPHY RTS_THRESHOLD; `u32::MAX` off).
    rts_threshold: core::sync::atomic::AtomicU32,
    /// GET_STATION / GET_SURVEY records (station_stats.rs).
    statistics: Box<super::station_stats::Published>,
    /// WoWLAN registration and D3 state (mld_wowlan_device.rs).
    wowlan: Box<wowlan::Host>,
    /// TDLS admission and the actions the worker applies (tdls.rs).
    tdls: Box<super::tdls::Control>,
    /// `WIPHY_FLAG_SUPPORTS_TDLS`: mld unconditionally; mvm (API89) with
    /// IWL_UCODE_TLV_CAPA_TDLS_SUPPORT.
    tdls_capable: bool,
    /// nl80211 MLD link-control requests (mlo_requests.rs).
    mlo_requests: Box<super::mlo_requests::Requests>,
    /// The FTM initiator (ftm_device.rs).
    ftm: Box<ftm::Ftm>,
    rx: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    tx: [IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>; 4],
}

impl core::fmt::Debug for Device {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IwlMldDevice")
            .field("mac", &self.mac)
            .field("up", &self.up)
            .finish()
    }
}

struct State {
    hardware: Hardware,
    scan_uid: u32,
    scheduled: Option<scheduled::Owner>,
    beacons: Vec<Beacon>,
    /// `beacons` entries received by the most recent scan (bssid, band,
    /// channel): the MLO scan freshness further links require.
    scan_seen: Vec<([u8; 6], super::native_band::Band, u8)>,
    connection: Option<Connection>,
    ap: Option<super::ap_session::Session>,
    ap_probes: VecDeque<Vec<u8>>,
    monitor: Option<Box<super::monitor_session::Session>>,
    /// The IBSS owner (ibss_device.rs).
    ibss: Option<Box<super::ibss_session::Session>>,
    needs_reset: bool,
    stop_completed: bool,
    producer: Option<Producer<Frame, RX_RING_N>>,
    receive_ipc: Option<super::runtime::rx_epoch::Publication>,
    receive_ap_data: Option<super::ap_owner::DataPublication>,
    eapol: VecDeque<Vec<u8>>,
    tx: [Option<Consumer<Frame, TX_RING_N>>; 4],
    pending: [Option<PendingTx<Frame>>; 4],
    pending_next: [Option<PendingTx<Frame>>; 4],
    tx_progress: bool,
    /// Userspace MLME authentication state (`ifmgd->auth_data`).
    mlme: Option<Box<userspace_mlme::Pending>>,
}

#[derive(Default)]
struct StepOutcome {
    data: Vec<Delivery>,
    /// External-supplicant control-port frames for the interface owner.
    control: Vec<super::external_sme::ControlRx>,
    radio: Vec<scheduled::Publication>,
    ap: Vec<ap::Publication>,
    /// Declined management frames for cfg80211_rx_mgmt
    /// (station_frames_device.rs).
    management: Vec<super::station_frames::Received>,
}

#[derive(Clone)]
struct Delivery {
    bytes: Vec<u8>,
    source: super::runtime::source::Fence,
    generation: Arc<AtomicU64>,
    epoch: u64,
    receive: super::runtime::rx_epoch::Publication,
    ap_data: Option<super::ap_owner::DataPublication>,
    policy: super::mld_policy::Fence,
}
impl core::ops::Deref for Delivery {
    type Target = Vec<u8>;
    fn deref(&self) -> &Vec<u8> {
        &self.bytes
    }
}
impl Delivery {
    fn current(&self) -> bool {
        self.generation.load(Ordering::Acquire) == self.epoch
            && self.receive.current()
            && self.ap_data.as_ref().is_none_or(|data| data.current())
    }
    fn invoke<T>(
        &self,
        operation: impl FnOnce() -> Result<T, &'static str>,
    ) -> Result<T, &'static str> {
        self.source.invoke(|| {
            self.policy.invoke(|| {
                if !self.current() {
                    return Err("stale Intel station publication generation");
                }
                operation()
            })
        })
    }
}

impl State {
    fn clear_transmit(&mut self) {
        self.pending = core::array::from_fn(|_| None);
        self.pending_next = core::array::from_fn(|_| None);
        self.tx_progress = false;
        for consumer in self.tx.iter_mut().flatten() {
            for _ in 0..TX_RING_N {
                if !matches!(consumer.try_recv(), Ok(Some(_))) {
                    break;
                }
            }
        }
    }

    fn progress_transmit(&mut self, mut cx: Option<&mut Context<'_>>) -> Result<(), &'static str> {
        if self.ap.is_some() {
            return self.progress_ap_transmit(cx);
        }
        self.tx_progress = false;
        let Some(connection) = self.connection.as_mut().filter(|c| c.authorized) else {
            self.clear_transmit();
            return Ok(());
        };
        // iface.c ieee80211_vif_block_queues_csa: frames wait in the queues.
        if connection.channel_switch_blocks_tx() {
            return Ok(());
        }
        for category in 0..4 {
            if self.pending[category].is_none() {
                self.pending[category] = self.pending_next[category].take();
            }
            if self.pending[category].is_none() {
                if let Some(consumer) = &mut self.tx[category] {
                    let frame = if let Some(cx) = cx.as_deref_mut() {
                        match Pin::new(&mut consumer.recv()).poll(cx) {
                            Poll::Ready(Ok(frame)) => Some(frame),
                            _ => None,
                        }
                    } else {
                        consumer.try_recv().ok().flatten()
                    };
                    self.pending[category] = frame.map(PendingTx::new);
                }
            }
            if connection.can_batch(category)
                && self.pending[category].is_some()
                && self.pending_next[category].is_none()
            {
                self.pending_next[category] = self.tx[category]
                    .as_mut()
                    .and_then(|consumer| consumer.try_recv().ok().flatten())
                    .map(PendingTx::new);
            }
            if let (Some(first), Some(second)) =
                (&self.pending[category], &self.pending_next[category])
            {
                if first.expired() || second.expired() {
                    return Err("TX batch queue credit timed out");
                }
                let first = first.frame();
                let second = second.frame();
                // A partial checksum retains the existing single-frame HW
                // offload. Both original IPC frames/deadlines stay owned
                // while an otherwise valid aggregate lacks native credit.
                let result =
                    if first.tx_meta().csum_l4.is_some() || second.tx_meta().csum_l4.is_some() {
                        super::connection::tx_amsdu::Batch::Unsuited
                    } else {
                        connection.try_enqueue_batch(
                            &mut self.hardware,
                            first.payload(),
                            second.payload(),
                            category,
                        )?
                    };
                match result {
                    super::connection::tx_amsdu::Batch::Sent => {
                        self.pending[category] = None;
                        self.pending_next[category] = None;
                        self.tx_progress = true;
                        continue;
                    }
                    super::connection::tx_amsdu::Batch::Busy => continue,
                    super::connection::tx_amsdu::Batch::Unsuited => {}
                }
            }
            if let Some(pending) = &self.pending[category] {
                match pending.progress(|frame| {
                    let mut bytes = frame.payload().to_vec();
                    let assist = super::csum::prepare_tx(&mut bytes, frame.tx_meta().csum_l4)?;
                    connection.try_enqueue_assisted(
                        &mut self.hardware,
                        &bytes,
                        Some(category),
                        assist,
                    )
                })? {
                    Transmit::Sent => {
                        self.pending[category] = self.pending_next[category].take();
                        self.tx_progress = true;
                    }
                    Transmit::Busy => {}
                    Transmit::Expired => return Err("TX queue credit timed out"),
                }
            }
        }
        Ok(())
    }
}

/// Move a boxed association result into the state slot in a frame of its
/// own: unboxing the several-KiB Connection inline would reserve it in the
/// caller's async poll frame (roam, associate; build/frame-budget.txt).
#[inline(never)]
fn install_connection(slot: &mut Option<Connection>, connection: Box<Connection>) {
    *slot = Some(*connection);
}
/// The inverse of [`install_connection`]: take the station Connection out
/// of its slot straight into a box, outside the caller's poll frame.
#[inline(never)]
fn take_connection(slot: &mut Option<Connection>) -> Option<Box<Connection>> {
    slot.take().map(Box::new)
}

impl Device {
    /// Shared with the module build (`mld_start.rs`).
    fn validate_station_profile(hardware: &Hardware) -> Result<(), &'static str> {
        super::mld_start::validate_station_profile(hardware)
    }

    pub async fn initialize(
        // Boxed: never carried by value through the boot chain.
        mut hardware: Box<Hardware>,
        parsed: &super::ParsedUcode<'_>,
        firmware: &[u8],
    ) -> Result<Arc<Self>, &'static str> {
        hardware.prepare_station_profile(parsed)?;
        Self::validate_station_profile(&hardware)?;
        let mac = hardware.start(parsed).await?;
        let nvm = Self::configure(&mut hardware, mac).await?;
        let irq_vector = hardware.irq_vector();
        let source = hardware.source_fence()?;
        let ap_capable = super::ap_session::supported(&hardware);
        let protected_twt = hardware.protected_twt();
        let scan_caps =
            super::scan_features::Caps::new(&hardware, &nvm.phy, !nvm.six_channels.is_empty());
        let monitor_capable = Self::monitor_capable(&hardware);
        let wowlan = wowlan::Host::boxed(Self::wowlan_admit(&hardware, parsed));
        // mvm/mac80211.c: IWL_UCODE_TLV_CAPA_TDLS_SUPPORT (6); mld always.
        let tdls_capable = !hardware.is_mvm89() || parsed.api.has_capability(6);
        let ftm = ftm::Ftm::boxed(&hardware);
        let go_capable = ap_capable
            && matches!(
                hardware.version(3, 0xfc).map(|version| version.1),
                None | Some(1 | 99)
            );
        Ok(Arc::new_cyclic(|me| Self {
            #[cfg(any(test, feature = "kernel-test"))]
            test_name: None,
            me: me.clone(),
            radio_control: Arc::new(narf_wireless::ap_control::ExclusiveControl::new()),
            scan_generation: Arc::new(super::scheduled_epoch::Epoch::new()),
            mode: AtomicU32::new(2),
            mode_generation: AtomicU64::new(1),
            ap_capable,
            protected_twt,
            go_capable,
            ap_host: ap::Host::new(),
            p2p: p2p::Host::new(),
            monitor: Box::new(monitor::Host::new(monitor_capable)),
            state: Mutex::new(State {
                hardware: *hardware,
                scan_uid: 0,
                scheduled: None,
                beacons: Vec::new(),
                scan_seen: Vec::new(),
                connection: None,
                ap: None,
                ap_probes: VecDeque::new(),
                monitor: None,
                ibss: None,
                needs_reset: false,
                stop_completed: false,
                producer: None,
                receive_ipc: None,
                receive_ap_data: None,
                eapol: VecDeque::new(),
                tx: core::array::from_fn(|_| None),
                pending: core::array::from_fn(|_| None),
                pending_next: core::array::from_fn(|_| None),
                tx_progress: false,
                mlme: None,
            }),
            control: Mutex::new(None),
            publication: AtomicBool::new(false),
            source,
            policy: super::mld_policy::Source::native(),
            policy_fence: IrqSafeSpinLock::new(None),
            generation: Arc::new(AtomicU64::new(0)),
            quarantined: AtomicBool::new(false),
            closing: AtomicBool::new(false),
            suspended: AtomicBool::new(false),
            admission: IrqSafeSpinLock::new(()),
            mac,
            irq_vector,
            channels: nvm.channels,
            six_channels: nvm.six_channels,
            tx_chains: nvm.tx_chains,
            rx_chains: nvm.rx_chains,
            phy: nvm.phy,
            firmware: firmware.to_vec(),
            pnvm: parsed.api.pnvm.map(|bytes| bytes.to_vec()),
            up: AtomicBool::new(false),
            bssid: AtomicU64::new(0),
            mlo_report: IrqSafeSpinLock::new(None),
            power_save: AtomicBool::new(super::ps::ps_on_by_default(super::ps::POWER_SCHEME)),
            cqm: IrqSafeSpinLock::new(None),
            external: Box::new(super::external_sme::Requests::new()),
            mlme_link: core::sync::atomic::AtomicU8::new(userspace_mlme::LINK_CONNECT),
            user_tx_power: core::sync::atomic::AtomicI32::new(i32::MIN),
            scan_caps,
            rts_threshold: core::sync::atomic::AtomicU32::new(u32::MAX),
            statistics: Box::new(super::station_stats::Published::new()),
            wowlan,
            tdls: Box::new(super::tdls::Control::new()),
            tdls_capable,
            mlo_requests: Box::new(super::mlo_requests::Requests::new()),
            ftm,
            rx: IrqSafeSpinLock::new(None),
            tx: core::array::from_fn(|_| IrqSafeSpinLock::new(None)),
        }))
    }

    /// Shared with the module build (`mld_start.rs`).
    async fn configure(
        hardware: &mut Hardware,
        mac: [u8; 6],
    ) -> Result<station_api::Nvm, &'static str> {
        super::mld_start::configure(hardware, mac).await
    }

    async fn recover(&self, state: &mut State) -> Result<(), WirelessError> {
        if self.quarantined.load(Ordering::Acquire) {
            return Err(WirelessError::HardwareError);
        }
        self.set_link(false);
        self.ftm_restart();
        *self.policy_fence.lock() = None;
        state.hardware.clear_rf_policy();
        state.needs_reset = true;
        state.stop_completed = false;
        state.connection = None;
        self.retire_ibss(state);
        self.retire_ap(state);
        self.retire_monitor(state);
        self.abandon_scheduled(state);
        state.clear_transmit();
        state.eapol.clear();
        // RAM fixture: no PCI function or embedded CPU to restart.
        #[cfg(any(test, feature = "kernel-test"))]
        let model = if super::runtime::model::is_model(&state.hardware) {
            super::runtime::model::restart(&mut state.hardware)
                .map_err(|_| WirelessError::HardwareError)?;
            Some(self.mac)
        } else {
            None
        };
        #[cfg(not(any(test, feature = "kernel-test")))]
        let model: Option<[u8; 6]> = None;
        let mac = if let Some(mac) = model {
            mac
        } else {
            let mut parsed =
                super::parse_ucode(&self.firmware).map_err(|_| WirelessError::HardwareError)?;
            parsed.api.pnvm = self.pnvm.as_deref();
            state
                .hardware
                .restart(&parsed)
                .await
                .map_err(|_| WirelessError::HardwareError)?
        };
        if mac != self.mac {
            state.hardware.fail();
            return Err(WirelessError::HardwareError);
        }
        let nvm = Self::configure(&mut state.hardware, mac)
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

    pub fn start_pumps(self: &Arc<Self>) -> Result<(), &'static str> {
        let authority =
            narf_net::trusted_net_authority().and_then(|authority| authority.derive().ok());
        self.start_pumps_with_authority(authority.as_ref())
    }

    fn start_pumps_with_authority(
        self: &Arc<Self>,
        authority: Option<&narf_capabilities::Cap<narf_net::NetIface, narf_capabilities::Grant>>,
    ) -> Result<(), &'static str> {
        self.publish_with_registration(authority, |authority, interface| {
            narf_net::registry()
                .register(authority, interface)
                .map_err(|_| "iwlwifi capability registry registration failed")
        })
    }

    fn publish_with_registration(
        self: &Arc<Self>,
        authority: Option<&narf_capabilities::Cap<narf_net::NetIface, narf_capabilities::Grant>>,
        register: impl FnOnce(
            &narf_capabilities::Cap<narf_net::NetIface, narf_capabilities::Grant>,
            RegisteredDevice,
        ) -> Result<
            narf_capabilities::Cap<narf_net::NetIface, narf_capabilities::Write>,
            &'static str,
        >,
    ) -> Result<(), &'static str> {
        // Claim before replacing any endpoint, checking global publication, or
        // obtaining a registry entry. A failed attempt requires a fresh owner.
        self.publication
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| "iwlwifi publication already attempted")?;
        let authority = authority.ok_or("iwlwifi has no network publication authority")?;
        authority
            .check_live()
            .map_err(|_| "iwlwifi network publication authority revoked")?;
        let mut active = ACTIVE.lock();
        if active.is_some()
            || narf_net::iface::lookup(self.name()).is_some()
            || narf_wireless::registry::list()
                .iter()
                .any(|interface| interface.name() == self.name())
        {
            return Err("iwlwifi interface already registered");
        }
        let mut state = self
            .state
            .try_lock()
            .ok_or("iwlwifi unpublished device busy")?;
        let (rx_producer, rx_consumer) = narf_ipc::channel::<Frame, RX_RING_N>();
        let tx_channels = narf_wireless::AccessCategory::ALL.map(|category| {
            let (producer, consumer) = narf_ipc::channel::<Frame, TX_RING_N>();
            (category, producer, consumer)
        });
        // This is the final fallible publication step. Failure leaves all
        // staged channels private and never exposes ACTIVE/netdev/workers.
        self.source.invoke(|| {
            let parent = register(authority, RegisteredDevice(self.clone()))?;
            self.p2p.registered(*authority, parent);
            state.producer = Some(rx_producer);
            *self.rx.lock() = Some(rx_consumer);
            for (category, producer, consumer) in tx_channels {
                *self.tx[category as usize].lock() = Some(producer);
                state.tx[category as usize] = Some(consumer);
            }
            *active = Some(self.clone());
            Ok(())
        })?;
        drop(state);
        drop(active);
        self.source.invoke(|| {
            if !self.current_owner() {
                return Err("Intel publication owner replaced");
            }
            narf_net::iface::register(self.name(), self.mac, send_frame);
            super::mei::set_netdev(self.mac, send_frame);
            narf_net::iface::set_link_metadata(self.name(), false, None, None);
            narf_net::iface::set_offloads(self.name(), super::csum::OFFLOADS);
            narf_net::iface::set_link_state(self.name(), false);
            narf_net::iface::install_rx_drain(drain_network);
            Ok(())
        })?;
        narf_power::system_pm::register_async_system_pm(
            "iwlwifi-mld",
            Arc::new(SystemPm(self.clone())),
        );
        super::ptp::register(&(self.clone() as Arc<dyn super::ptp::Gp2>));
        let device = self.clone();
        narf_scheduler::spawn(async move {
            device.pump().await;
        });
        Ok(())
    }

    /// Linux non-WoWLAN system suspend (`iwl_mld_suspend` without WoWLAN):
    /// mac80211 quiesces the station with a deauthentication (the ordinary
    /// disconnect), then `iwl_mld_mac80211_stop` stops the transport.
    pub(super) async fn system_suspend(&self) -> Result<(), WirelessError> {
        if self.suspended.load(Ordering::Acquire) {
            return Ok(());
        }
        self.p2p.stop_retained().await?;
        // WoWLAN: an associated station enters D3 (mld_wowlan_device.rs).
        if self.wowlan_system_suspend().await? {
            return Ok(());
        }
        if matches!(self.current_iftype(), 3 | 9) {
            let mut state = self.state.lock().await;
            self.stop_locked(&mut state).await;
            self.suspended.store(true, Ordering::Release);
            return if self.quarantined.load(Ordering::Acquire) {
                Err(WirelessError::HardwareError)
            } else {
                Ok(())
            };
        } else {
            WirelessNetIface::disassociate(self).await?;
        }
        let mut state = self.state.lock().await;
        if state.connection.is_some() || state.scheduled.is_some() {
            return Err(WirelessError::Busy);
        }
        state.needs_reset = true;
        state.clear_transmit();
        state.eapol.clear();
        state.beacons.clear();
        state.scan_seen.clear();
        #[cfg(any(test, feature = "kernel-test"))]
        let model = super::runtime::model::is_model(&state.hardware);
        #[cfg(not(any(test, feature = "kernel-test")))]
        let model = false;
        if model {
            state.hardware.fail();
        } else {
            state
                .hardware
                .stop_for_suspend()
                .await
                .map_err(|_| WirelessError::HardwareError)?;
        }
        self.set_link(false);
        self.suspended.store(true, Ordering::Release);
        Ok(())
    }

    /// Resume: `iwl_mld_mac80211_start` -> firmware restart and runtime
    /// configuration replay through the existing recovery owner. The
    /// station starts unassociated.
    pub(super) async fn system_resume(&self) -> Result<(), WirelessError> {
        if !self.suspended.load(Ordering::Acquire) {
            return Ok(());
        }
        if self.wowlan_system_resume().await {
            self.suspended.store(false, Ordering::Release);
            return Ok(());
        }
        let mut state = self.state.lock().await;
        self.recover(&mut state).await?;
        self.suspended.store(false, Ordering::Release);
        Ok(())
    }

    /// The user TX power limit (`set_tx_power`), clamped to the i8 dBm range.
    fn user_tx_limit(&self) -> Option<i8> {
        match self.user_tx_power.load(Ordering::Acquire) {
            i32::MIN => None,
            dbm => Some(dbm.clamp(0, 127) as i8),
        }
    }
    fn set_link(&self, up: bool) {
        let _admission = self.admission.lock();
        self.set_link_locked(up);
    }
    fn set_link_locked(&self, up: bool) {
        if !up {
            super::mei::disassociated(self.mac);
            if let Some(next) = self.generation.load(Ordering::Acquire).checked_add(1) {
                self.generation.store(next, Ordering::Release);
            } else {
                self.quarantined.store(true, Ordering::Release);
            }
            if let Some(rx) = self.rx.lock().as_mut() {
                for _ in 0..RX_RING_N {
                    if !matches!(rx.try_recv(), Ok(Some(_))) {
                        break;
                    }
                }
            }
        }
        let was_up = self.up.swap(up, Ordering::AcqRel);
        let current = self.current_owner();
        let left = if up { None } else { self.cached_bssid() };
        if current {
            narf_net::iface::set_link_metadata(self.name(), up, None, None);
        }
        // Physical carrier preserves operator-controlled IFF_UP and never
        // invokes an administrative open/stop hook under retained locks.
        if !up {
            self.bssid.store(0, Ordering::Release);
            self.external.end();
        }
        if was_up && !up && current && self.current_iftype() == 2 {
            self.report_link_down(left);
        }
    }
    fn current_owner(&self) -> bool {
        if !self.publication.load(Ordering::Acquire) {
            return true;
        }
        ACTIVE
            .lock()
            .as_ref()
            .is_some_and(|d| core::ptr::eq(Arc::as_ptr(d), self))
    }
    fn policy_current(&self) -> Result<(), &'static str> {
        match self.policy_fence.lock().as_ref() {
            Some(fence) => fence.check(),
            None if !self.up.load(Ordering::Acquire) => Ok(()),
            None => Err("Intel station publication lacks current RF policy"),
        }
    }
    fn install_station_policy(&self, state: &mut State) -> Result<(), &'static str> {
        let program = state
            .connection
            .as_ref()
            .ok_or("Intel station policy lacks association")?
            .regulatory_program();
        let fence = self.policy.bind(program)?;
        let authority = self.station_policy_with_scan(state, fence.clone());
        state.hardware.install_rf_policy(authority)?;
        *self.policy_fence.lock() = Some(fence);
        Ok(())
    }
    /// The retained transport owner stops autonomous firmware emission and
    /// pins uncertain DMA. It does not need continuing RF/source authority.
    async fn stop_locked(&self, state: &mut State) {
        state.mlme = None;
        self.ftm_restart();
        self.retire_ibss(state);
        self.retire_ap(state);
        self.retire_monitor(state);
        self.set_link(false);
        self.retire_receive_ipc(state);
        state.needs_reset = true;
        self.abandon_scheduled(state);
        state.clear_transmit();
        state.eapol.clear();
        if let Some(connection) = state.connection.as_mut() {
            connection.authorized = false;
        }
        if !state.stop_completed {
            if state.hardware.stop_for_suspend().await.is_err() {
                self.quarantined.store(true, Ordering::Release);
            }
            state.stop_completed = true;
        }
        self.closing.store(false, Ordering::Release);
    }
    fn start_repair(self: &Arc<Self>, state: &mut State) {
        state.mlme = None;
        self.ftm_restart();
        self.retire_ibss(state);
        self.retire_ap(state);
        self.set_link(false);
        // Copied scan callbacks leave State before the retained physical
        // stop runs. Close their private owner at repair admission too.
        self.abandon_scheduled(state);
        self.retire_receive_ipc(state);
        state.needs_reset = true;
        state.hardware.fail();
        state.clear_transmit();
        state.eapol.clear();
        if let Some(connection) = state.connection.as_mut() {
            connection.authorized = false;
        }
        if state.stop_completed {
            return;
        }
        let Some(mut slot) = self.control.try_lock() else {
            return;
        };
        if slot.is_some() {
            return;
        }
        let device = self.clone();
        *slot = Some(Work::new(async move {
            let mut state = device.state.lock().await;
            device.stop_locked(&mut state).await;
        }));
    }

    /// Runtime thermal commands (cooling-state cTDP, host TX backoff) on
    /// the ordered control slot (thermal.rs).
    fn start_thermal(self: &Arc<Self>) {
        let Some(mut slot) = self.control.try_lock() else {
            return;
        };
        if slot.is_some() {
            return;
        }
        let device = self.clone();
        *slot = Some(Work::new(async move {
            let mut state = device.state.lock().await;
            if state.hardware.service_thermal().await.is_err() {
                state.hardware.fail();
            }
        }));
    }
    fn healthy_close_pending(&self, state: &State) -> bool {
        self.closing.load(Ordering::Acquire)
            && !self.quarantined.load(Ordering::Acquire)
            && !state.hardware.is_failed()
            && self.current_owner()
            && self.source.invoke(|| Ok(())).is_ok()
            && self.policy_current().is_ok()
    }
    async fn close_locked(&self, state: &mut State) -> Result<(), WirelessError> {
        if state.ap.is_some() {
            self.stop_locked(state).await;
            return if self.quarantined.load(Ordering::Acquire) {
                Err(WirelessError::HardwareError)
            } else {
                Ok(())
            };
        }
        self.retire_scheduled(state)
            .await
            .map_err(|_| WirelessError::HardwareError)?;
        self.set_link(false);
        self.retire_receive_ipc(state);
        state.clear_transmit();
        state.eapol.clear();
        if state.connection.is_none()
            && (state.needs_reset || state.hardware.is_failed() || state.mlme.is_some())
        {
            self.stop_locked(state).await;
            return if self.quarantined.load(Ordering::Acquire) {
                Err(WirelessError::HardwareError)
            } else {
                Ok(())
            };
        }
        if let Some(connection) = state.connection.take() {
            state.needs_reset = true;
            if connection.disconnect(&mut state.hardware).await.is_err() {
                self.stop_locked(state).await;
                return Err(WirelessError::HardwareError);
            }
            state.hardware.clear_rf_policy();
            *self.policy_fence.lock() = None;
            state.needs_reset = false;
        }
        self.closing.store(false, Ordering::Release);
        Ok(())
    }
    fn start_close(self: &Arc<Self>, state: &mut State) {
        state.clear_transmit();
        state.eapol.clear();
        self.retire_receive_ipc(state);
        if let Some(connection) = state.connection.as_mut() {
            connection.authorized = false;
        }
        let Some(mut slot) = self.control.try_lock() else {
            return;
        };
        if slot.is_some() {
            return;
        }
        let device = self.clone();
        *slot = Some(Work::new(async move {
            let mut state = device.state.lock().await;
            if device.closing.load(Ordering::Acquire) {
                let _ = device.close_locked(&mut state).await;
            }
        }));
    }

    /// `iwl_mvm_mei_host_associated` once the station's carrier is up
    /// (association and roam).
    fn mei_associated(&self, state: &State) {
        let Some(c) = state.connection.as_ref() else {
            return;
        };
        if let Some((pairwise, akm)) = c.mei_suites() {
            let b = &c.beacon;
            super::mei::associated(self.mac, &b.ssid, b.bssid, b.channel, pairwise, akm);
        }
    }

    fn publish_link(&self, bssid: [u8; 6], epoch: u64) -> Result<(), &'static str> {
        let _admission = self.admission.lock();
        self.source.invoke(|| {
            self.policy_current()?;
            if self.generation.load(Ordering::Acquire) != epoch
                || self.quarantined.load(Ordering::Acquire)
                || self.closing.load(Ordering::Acquire)
                || !self.current_owner()
            {
                return Err("Intel station publication retired before carrier");
            }
            self.store_bssid(bssid);
            self.up.store(true, Ordering::Release);
            narf_net::iface::set_link_metadata(self.name(), true, None, None);
            Ok(())
        })
    }
    fn source_failed(&self, epoch: u64) {
        let _admission = self.admission.lock();
        if self.generation.load(Ordering::Acquire) != epoch {
            return;
        }
        self.quarantined.store(true, Ordering::Release);
        self.set_link_locked(false);
    }

    fn retire_receive_ipc(&self, state: &mut State) {
        state.receive_ipc = None;
        state.receive_ap_data = None;
        state.producer = None;
        *self.rx.lock() = None;
    }

    /// Called under the native state owner, never a stack callback. Replacing
    /// both endpoints discards queued old-key copies as well as stale outputs.
    fn refresh_receive_ipc(&self, state: &mut State) -> Result<(), &'static str> {
        let _admission = self.admission.lock();
        if state.needs_reset
            || !state.eapol.is_empty()
            || !(state.connection.as_ref().is_some_and(|c| c.authorized)
                || state.ap.as_ref().is_some_and(|ap| ap.current().is_ok()))
            || !self.up.load(Ordering::Acquire)
            || self.quarantined.load(Ordering::Acquire)
            || !self.current_owner()
        {
            self.retire_receive_ipc(state);
            return Ok(());
        }
        let Some(receive) = state.hardware.receive_publication() else {
            self.retire_receive_ipc(state);
            return Ok(());
        };
        let ap_data = state.ap.as_ref().map(|ap| ap.data_publication());
        let source = if state.ap.is_some() {
            state.hardware.source_fence()?
        } else {
            self.source.clone()
        };
        let result = source.invoke(|| {
            self.policy_current()?;
            if !receive.current() || ap_data.as_ref().is_some_and(|data| !data.current()) {
                return Err("Intel RX IPC key epoch closed");
            }
            let ap_changed = match (&state.receive_ap_data, &ap_data) {
                (None, None) => false,
                (Some(old), Some(new)) => !old.same_epoch(new),
                _ => true,
            };
            if state
                .receive_ipc
                .as_ref()
                .is_none_or(|old| !old.same_epoch(&receive))
                || ap_changed
                || state.producer.is_none()
            {
                let (producer, consumer) = narf_ipc::channel();
                state.producer = Some(producer);
                *self.rx.lock() = Some(consumer);
                state.receive_ipc = Some(receive);
                state.receive_ap_data = ap_data;
            }
            Ok(())
        });
        if result.is_err() {
            self.retire_receive_ipc(state);
        }
        result
    }

    /// Cache the associated BSSID for a lock-free `connected_bssid` read.
    fn store_bssid(&self, bssid: [u8; 6]) {
        let mut packed = 1u64 << 63;
        for (i, byte) in bssid.iter().enumerate() {
            packed |= (*byte as u64) << (8 * i);
        }
        self.bssid.store(packed, Ordering::Release);
    }

    fn cached_bssid(&self) -> Option<[u8; 6]> {
        let packed = self.bssid.load(Ordering::Acquire);
        (packed & (1 << 63) != 0).then(|| core::array::from_fn(|i| (packed >> (8 * i)) as u8))
    }

    /// Nonblocking drain used both by the executor and synchronous IP
    /// waits. Dispatch to the network stack only after releasing state:
    /// an ARP/ICMP response can call send_frame synchronously.
    fn step(self: &Arc<Self>, cx: Option<&mut Context<'_>>) -> Vec<Delivery> {
        if self.current_iftype() == super::monitor_wire::IFTYPE {
            self.monitor_step(cx);
            return Vec::new();
        }
        if self.current_iftype() == ibss::IFTYPE {
            return self.ibss_step(cx);
        }
        let outcome = self.step_owned(cx);
        // cfg80211_pmsr_report / _complete, outside the native owner.
        self.ftm_flush();
        // Every native State/control guard is gone before a source/cache
        // callback can run, including receive/transport error paths.
        for publication in outcome.radio {
            publication.publish();
        }
        for publication in outcome.ap {
            publication.publish();
        }
        for publication in self.client_publications() {
            publication.publish();
        }
        self.deliver_management_rx(outcome.management);
        for rx in outcome.control {
            // cfg80211_rx_control_port; mac80211 frees the frame when the
            // owner is gone.
            if self.current_owner() && self.link_up() && rx.ethernet.len() >= 14 {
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
        outcome.data
    }

    fn step_owned(self: &Arc<Self>, mut cx: Option<&mut Context<'_>>) -> StepOutcome {
        let mut outcome = StepOutcome::default();
        let mut output = Vec::new();
        let epoch = self.generation.load(Ordering::Acquire);
        // Firmware owns the device in WoWLAN D3.
        if !self.current_owner() || self.wowlan.in_d3() {
            return outcome;
        }
        let mut fallback = Context::from_waker(Waker::noop());
        let ap_lost = self.ap_currentness(cx.as_deref_mut().map(|cx| cx.waker()));
        let control_pending = self
            .poll_control(cx.as_deref_mut().unwrap_or(&mut fallback))
            .is_pending();
        // Either retained future may own State while the other awaits it.
        // Drive both slots before returning, including after waiter drops.
        let p2p_busy = self.p2p.step(cx.as_deref_mut());
        if control_pending || p2p_busy {
            return outcome;
        }
        let source_lost = self.source.invoke(|| Ok(())).is_err();
        let policy_lost = self.policy_current().is_err();
        if source_lost {
            self.source_failed(epoch);
        }
        if policy_lost && self.up.load(Ordering::Acquire) {
            self.set_link(false);
        }
        let Some(mut state) = self.state.try_lock() else {
            return outcome;
        };
        // CT-kill / RF-kill reach cfg80211 even while the device is down.
        state.hardware.platform_step(self.wiphy_id());
        if source_lost
            || ap_lost
            || policy_lost
            || state.needs_reset
            || state.mlme.as_ref().is_some_and(|pending| pending.expired())
            || self.quarantined.load(Ordering::Acquire)
        {
            self.start_repair(&mut state);
            return outcome;
        }
        if self.closing.load(Ordering::Acquire) {
            self.start_close(&mut state);
            return outcome;
        }
        if let Some(check) = self.scheduled_currentness(&state) {
            // Source/socket callbacks may consult shared state. Never invoke
            // them under the native owner mutex; revalidate the exact private
            // owner and device generation after reacquiring it.
            drop(state);
            let current = check.current(self.as_ref());
            let Some(reacquired) = self.state.try_lock() else {
                return outcome;
            };
            state = reacquired;
            if self.generation.load(Ordering::Acquire) != epoch || !check.matches(&state) {
                return outcome;
            }
            if !current {
                self.start_scheduled_retirement();
                return outcome;
            }
        }
        let ap_data = state.ap.as_ref().map(|ap| ap.data_publication());
        if state.hardware.poll().is_err() {
            state.hardware.platform_step(self.wiphy_id());
            self.start_repair(&mut state);
            return outcome;
        }
        let mut receive_budget = 64;
        if state.scheduled.is_some() {
            let (publications, inspected) = self.scheduled_step_with_budget(&mut state);
            outcome.radio = publications;
            receive_budget = inspected;
            if state.connection.is_none() || state.needs_reset {
                return outcome;
            }
        }
        let mut receive_failed = false;
        let State {
            hardware,
            connection,
            eapol,
            ap,
            ap_probes,
            ..
        } = &mut *state;
        hardware.retire_transmits();
        self.ftm_receive(hardware);
        if let Some(ap) = ap {
            for _ in 0..receive_budget {
                let Some(packet) = hardware.notifications.pop_front() else {
                    break;
                };
                match ap.receive(&packet, hardware) {
                    Ok(received) => {
                        if let Some(data) = received.data {
                            output.push((data, narf_net::RxMeta::default()));
                        }
                        if let Some(event) = received.event {
                            outcome.ap.extend(self.ap_publications(ap, hardware, event));
                        }
                        if let Some(probe) = received.probe {
                            if ap_probes.len() < 8 {
                                ap_probes.push_back(probe);
                            }
                        }
                    }
                    Err(_) => {
                        receive_failed = true;
                        break;
                    }
                }
            }
        } else if let Some(connection) = connection {
            connection.collect_management_rx();
            for _ in 0..receive_budget {
                let Some(packet) = hardware.notifications.pop_front() else {
                    break;
                };
                connection.stats_notification(hardware, &packet);
                match connection
                    .receive_packet_checked(&packet, hardware.rx_checksum_includes_snap())
                {
                    Ok(frames) => {
                        for (bytes, meta) in frames {
                            queue_ethernet(bytes, meta, connection.authorized, eapol, &mut output);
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
                    outcome.control.push(rx);
                } else {
                    output.push((rx.ethernet, narf_net::RxMeta::default()));
                }
            }
            outcome.management = connection.take_management_rx();
            // link.c iwl_mld_handle_missed_beacon_notif ->
            // ieee80211_cqm_beacon_loss_notify (as set_link_locked emits
            // its nl80211 event under the owner lock).
            if connection.take_cqm_beacon_loss() && self.current_owner() {
                narf_wireless::nl80211::notify_cqm_beacon_loss(self.name());
            }
            // wpa.c ieee80211_rx_h_michael_mic_verify ->
            // cfg80211_michael_mic_failure (TKIP, §3.89).
            if let Some((source, failure)) = connection.take_michael_failure() {
                if self.current_owner() {
                    narf_wireless::nl80211::notify_michael_mic_failure(
                        self.name(),
                        source,
                        failure.group,
                        Some(failure.key_idx),
                    );
                }
            }
            // mvm/rx.c iwl_mvm_update_link_sig, mld/stats.c
            // iwl_mld_update_link_sig -> ieee80211_cqm_rssi_notify.
            if let Some((high, level)) = connection.take_cqm_rssi() {
                if self.current_owner() {
                    narf_wireless::nl80211::notify_cqm_rssi(self.name(), high, level);
                }
            }
            self.publish_statistics(connection, hardware);
            // mlme.c ieee80211_ml_reconf_work -> cfg80211_links_removed.
            let removed = connection.take_links_removed();
            if removed != 0 {
                if let Some(mlo) = self.mlo_report.lock().as_mut() {
                    mlo.links.retain(|link| removed & (1 << link.link_id) == 0);
                }
                if self.current_owner() {
                    narf_wireless::nl80211::notify_links_removed(self.name(), removed);
                }
            }
            // cfg80211_ch_switch_started_notify / cfg80211_ch_switch_notify
            // (the latter also updates the link's BSS entry).
            while let Some(event) = connection.take_channel_switch_event() {
                if !event.started && event.link_id.is_some() {
                    *self.mlo_report.lock() = connection.mlo_report();
                }
                if self.current_owner() {
                    let (frequency, width, center) = event.chandef;
                    narf_wireless::nl80211::notify_link_channel_switch(
                        self.name(),
                        event.link_id,
                        frequency,
                        width,
                        center,
                        0,
                        event.count,
                        event.block_tx,
                        event.started,
                    );
                }
            }
            match connection.reorder_tick() {
                Ok(frames) => {
                    for bytes in frames {
                        queue_ethernet(
                            bytes,
                            narf_net::RxMeta::default(),
                            connection.authorized,
                            eapol,
                            &mut output,
                        );
                    }
                }
                Err(_) => {
                    connection.authorized = false;
                    receive_failed = true;
                }
            }
            if narf_time::now_cycles().wrapping_sub(connection.last_beacon)
                > narf_time::wall::ns_to_cycles(10_000_000_000)
            {
                connection.authorized = false;
                receive_failed = true;
            }
        } else {
            hardware.notifications.clear();
        }
        if receive_failed {
            // Closing carrier alone leaves firmware's autonomous station
            // and DMA alive. The retained owner must perform the ordinary
            // bounded transport stop, preserving allocations on ambiguity.
            self.start_repair(&mut state);
            return outcome;
        }
        if ap_data.as_ref().is_some_and(|data| !data.current()) {
            // A real peer-loss management notification can follow DATA in the
            // same drain. Preserve its typed event, but never rebind older DATA
            // to the new host authorization generation at final publication.
            output.clear();
        }
        state
            .hardware
            .set_user_power_save(self.power_save.load(Ordering::Acquire));
        state.hardware.set_user_tx_power(self.user_tx_limit());
        let user_power = state.hardware.take_user_tx_power_pending();
        let thermal_smps = state.hardware.thermal_smps();
        // BT coexistence sees the station link (runtime_coex.rs).
        let coex_link = state.connection.as_ref().map(|c| c.coex_link());
        let bt_coex = (
            state.hardware.coex_station(coex_link),
            state.hardware.bt_active(),
        );
        // The TDLS view of the association and the setup timeout (tdls.rs).
        let tdls_bssid = state
            .connection
            .as_ref()
            .and_then(|connection| connection.tdls_bssid());
        self.tdls.sync(tdls_bssid, || {
            state
                .connection
                .as_ref()
                .and_then(|connection| connection.tdls_local())
                .unwrap()
        });
        self.tdls
            .expire(narf_time::wall::monotonic_ns() / 1_000_000);
        // ieee80211_req_neg_ttlm's synchronous facts (mlo_requests.rs).
        self.mlo_requests.publish(
            state
                .connection
                .as_ref()
                .map_or(0, |connection| connection.ttlm_view()),
        );
        if let Some(connection) = state.connection.as_mut() {
            connection.set_bt_coex(bt_coex);
            connection.set_station_power(self.power_save.load(Ordering::Acquire), *self.cqm.lock());
            connection.set_thermal_smps(thermal_smps);
            if user_power {
                // BSS_CHANGED_TXPOWER: re-send the link power.
                connection.request_power_update();
            }
        }
        let maintenance = !state.needs_reset
            && !state.hardware.is_failed()
            && state.connection.as_ref().is_some_and(|connection| {
                connection.authorized
                    && (!state.eapol.is_empty()
                        || connection.maintenance_pending()
                        || self.tdls.pending()
                        || self.mlo_requests.pending()
                        || connection.external() && self.external.pending())
            });
        if user_power {
            if let Some(ap) = state.ap.as_mut() {
                // BSS_CHANGED_TXPOWER for the AP/GO link (ap_device.rs).
                ap.request_power_update();
            }
        }
        if state.ap.as_ref().is_some_and(|ap| ap.power_pending()) {
            self.start_ap_power();
        }
        if !maintenance && state.hardware.thermal_pending() {
            self.start_thermal();
        }
        if maintenance {
            self.start_control(&mut state);
        } else if !self.link_up() {
            state.clear_transmit();
        } else if state.progress_transmit(cx.as_deref_mut()).is_err() {
            state.hardware.fail();
            state.needs_reset = true;
            state.clear_transmit();
            self.set_link(false);
        }
        if self.refresh_receive_ipc(&mut state).is_err() {
            self.source_failed(epoch);
            return outcome;
        }
        let mut deliveries = Vec::new();
        let receive = state.hardware.receive_publication();
        let policy = self.policy_fence.lock().clone();
        for (bytes, meta) in output {
            let Some(policy) = policy.clone() else {
                break;
            };
            let Some(receive) = receive.clone() else {
                break;
            };
            let delivery = Delivery {
                bytes,
                source: if state.ap.is_some() {
                    match state.hardware.source_fence() {
                        Ok(fence) => fence,
                        Err(_) => break,
                    }
                } else {
                    self.source.clone()
                },
                generation: self.generation.clone(),
                epoch,
                receive,
                ap_data: ap_data.clone(),
                policy,
            };
            let published = {
                let _admission = self.admission.lock();
                delivery.invoke(|| {
                    if !self.link_up()
                        || self.quarantined.load(Ordering::Acquire)
                        || !self.current_owner()
                    {
                        return Err("Intel RX publication closed");
                    }
                    if let (Some(producer), Ok(buffer)) = (
                        &mut state.producer,
                        super::runtime::dma_alloc(delivery.bytes.len()),
                    ) {
                        let mut frame = Frame::new(buffer, delivery.bytes.len() as u32);
                        frame.payload_mut().copy_from_slice(&delivery.bytes);
                        frame.set_rx_meta(meta);
                        let _ = producer.try_send(frame);
                    }
                    Ok(())
                })
            };
            if published.is_ok() {
                deliveries.push(delivery);
            } else if delivery.current() {
                if self.policy_current().is_err() {
                    self.set_link(false);
                } else {
                    self.source_failed(epoch);
                }
                break;
            }
        }
        drop(state);
        if maintenance {
            let _ = self.poll_control(cx.unwrap_or(&mut fallback));
        }
        outcome.data = deliveries;
        outcome
    }
    /// The slot owns the complete future, including its device-state guard.
    /// Polling an external waiter is never required for firmware progress.
    fn poll_control(&self, cx: &mut Context<'_>) -> Poll<()> {
        super::progress::poll_work(&self.control, cx)
    }

    async fn finish_control(&self) {
        poll_fn(|cx| self.poll_control(cx)).await;
    }

    fn start_control(self: &Arc<Self>, state: &mut State) {
        let Some(mut slot) = self.control.try_lock() else {
            return;
        };
        if slot.is_some() {
            return;
        }
        // Close the actual consumer before publishing retained EAPOL work,
        // even if it must wait to acquire state or native M4/key receipts.
        if !state.eapol.is_empty() {
            self.retire_receive_ipc(state);
        }
        let device = self.clone();
        *slot = Some(Work::new(async move {
            let mut state = device.state.lock().await;
            if state.needs_reset || state.hardware.is_failed() {
                return;
            }
            // An unexpected drop of the retained owner also fails closed.
            state.needs_reset = true;
            let mut statuses = Vec::new();
            let result = async {
                let State {
                    hardware,
                    connection,
                    eapol,
                    scheduled,
                    ..
                } = &mut *state;
                if let Some(connection) = connection {
                    connection.set_scheduled_scan_busy(scheduled.is_some());
                    for _ in 0..16 {
                        let Some(frame) = eapol.pop_front() else {
                            break;
                        };
                        connection.handle_eapol(hardware, &frame).await?;
                    }
                    if connection.external() {
                        for request in device.external.take(16) {
                            statuses.extend(connection.apply_external(hardware, request).await?);
                        }
                    }
                    if device.tdls.pending() {
                        let actions = device.tdls.take(16);
                        let chains = device.tx_chains;
                        crate::future_heap::build(|| {
                            connection.service_tdls(hardware, actions, chains)
                        })
                        .await?;
                    }
                    if let Some(params) = device.mlo_requests.take_ttlm() {
                        crate::future_heap::build(|| connection.request_neg_ttlm(hardware, params))
                            .await?;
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
                if let Some(connection) = &mut state.connection {
                    connection.authorized = false;
                }
                state.clear_transmit();
                device.stop_locked(&mut state).await;
            } else {
                state.needs_reset = false;
                // cfg80211_control_port_tx_status for each requested ACK.
                for (cookie, frame, acked) in statuses {
                    narf_wireless::nl80211::notify_control_port_tx_status(
                        device.name(),
                        cookie,
                        &frame,
                        acked,
                    );
                }
                if device.refresh_receive_ipc(&mut state).is_err() {
                    state.hardware.fail();
                    state.needs_reset = true;
                    state.clear_transmit();
                    device.stop_locked(&mut state).await;
                }
            }
        }));
    }

    async fn pump(self: Arc<Self>) {
        loop {
            // Provider retirement wakes this owner immediately. The bounded
            // AP timer also re-invokes generic cap epochs, which have no wake
            // callback, and drives physical beacon stop after revocation.
            let mut activity = super::iwl_msix::Activity::new(
                self.irq_vector,
                if matches!(self.current_iftype(), 3 | 9) || self.p2p.active() {
                    1
                } else {
                    100
                },
            );
            // Re-enter step on every wake, including IPC producer and retained
            // control wakes. Awaiting Activity alone would swallow those wakes
            // until the next unrelated radio interrupt or fallback timer.
            let frames = poll_fn(|cx| {
                let frames = self.step(Some(cx));
                let pending = !self.wowlan.in_d3()
                    && self.state.try_lock().is_some_and(|state| {
                        !state.hardware.is_failed()
                            && (state.hardware.has_pending_rx()
                                || !state.hardware.notifications.is_empty()
                                || state.tx_progress)
                    });
                if !frames.is_empty() || pending || Pin::new(&mut activity).poll(cx).is_ready() {
                    Poll::Ready(frames)
                } else {
                    Poll::Pending
                }
            })
            .await;
            self.dispatch(frames);
            narf_scheduler::yield_now().await;
        }
    }
    fn dispatch(&self, deliveries: Vec<Delivery>) -> bool {
        self.dispatch_with(deliveries, |bytes| {
            // iwl_mei_rx_handler: CSME's frames stop here.
            if !super::mei::rx_consumed(self.mac, bytes) {
                narf_net::iface::on_rx_frame_from(self.name(), bytes);
            }
        })
    }
    fn dispatch_with(
        &self,
        deliveries: Vec<Delivery>,
        mut callback: impl FnMut(&mut Vec<u8>),
    ) -> bool {
        let progress = !deliveries.is_empty();
        for mut delivery in deliveries {
            let fence = delivery.clone();
            if !fence.current() {
                continue;
            }
            if fence
                .invoke(|| {
                    if !self.link_up()
                        || self.quarantined.load(Ordering::Acquire)
                        || !self.current_owner()
                    {
                        return Err("Intel stack publication closed");
                    }
                    // No owner, admission or ring lock is held by this callback.
                    callback(&mut delivery.bytes);
                    Ok(())
                })
                .is_err()
                && fence.current()
            {
                if self.policy_current().is_err() {
                    self.set_link(false);
                } else {
                    self.source_failed(fence.epoch);
                }
                break;
            }
        }
        progress
    }
}

fn queue_ethernet(
    bytes: Vec<u8>,
    meta: narf_net::RxMeta,
    authorized: bool,
    eapol: &mut VecDeque<Vec<u8>>,
    output: &mut Vec<(Vec<u8>, narf_net::RxMeta)>,
) {
    if bytes[12..14] == [0x88, 0x8e] {
        if eapol.len() < 16 {
            eapol.push_back(bytes);
        }
    } else if authorized {
        output.push((bytes, meta));
    }
}

impl Interface for Device {
    fn name(&self) -> &str {
        #[cfg(any(test, feature = "kernel-test"))]
        if let Some(name) = self.test_name {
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
            && !self.closing.load(Ordering::Acquire)
            && !self.quarantined.load(Ordering::Acquire)
            && self.current_owner()
            && self.source.invoke(|| Ok(())).is_ok()
            && self.policy_current().is_ok()
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        &self.rx
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.tx[1]
    }
}

impl Device {
    async fn associate_in_domain(
        &self,
        request: AssociateRequest,
        domain: &narf_wireless::reg::RegulatoryDomain,
    ) -> Result<(), WirelessError> {
        self.associate_links(request, domain, false).await
    }

    /// A fresh station association. `mlo` is cfg80211's
    /// `CONNECT_REQ_MLO_SUPPORT`: only then are further affiliated links
    /// of the AP MLD requested and the connection reported as MLO.
    async fn associate_links(
        &self,
        request: AssociateRequest,
        domain: &narf_wireless::reg::RegulatoryDomain,
        mlo: bool,
    ) -> Result<(), WirelessError> {
        use super::connection::AuthMethod;
        *self.mlo_report.lock() = None;
        self.external.end();
        let client_role = (self.current_iftype() == 8).then(|| self.ap_host.role.lock().observe());
        let mut control_port = None;
        let auth = match request.security {
            narf_wireless::SecurityConfig::Open => AuthMethod::Open,
            narf_wireless::SecurityConfig::Wpa2 { psk } => AuthMethod::Wpa2Psk(psk),
            narf_wireless::SecurityConfig::Wpa3 { password } => AuthMethod::Wpa3Sae { password },
            // A P2P client keeps the in-driver owner (p2p_client.rs).
            narf_wireless::SecurityConfig::External(_) if client_role.is_some() => {
                return Err(WirelessError::NotSupported)
            }
            narf_wireless::SecurityConfig::External(security) => {
                control_port = Some(security.control_port);
                AuthMethod::External(Box::new(
                    super::external_sme::Join::new(
                        security,
                        &request.ie,
                        &super::sc_security::EXTERNAL_DATA_CIPHERS,
                        &super::sc_security::MGMT_CIPHERS,
                    )
                    .map_err(|_| WirelessError::InvalidArgs)?,
                ))
            }
        };
        if request.ssid.len() > 32 || request.bssid[0] & 1 != 0 {
            return Err(WirelessError::InvalidArgs);
        }
        self.finish_control().await;
        if self.closing.load(Ordering::Acquire) {
            return Err(WirelessError::Busy);
        }
        let mut state = self.state.try_lock().ok_or(WirelessError::Busy)?;
        if state.hardware.p2p_started() {
            return Err(WirelessError::Busy);
        }
        // A CONNECT replaces a userspace authentication state.
        self.drop_pending(&mut state).await;
        if state.needs_reset
            || state.hardware.is_failed()
            || state
                .connection
                .as_ref()
                .is_some_and(|connection| !connection.authorized)
        {
            self.recover(&mut state).await?;
            if self.closing.load(Ordering::Acquire) {
                return Err(WirelessError::Busy);
            }
        }
        if state.connection.is_some() || state.scheduled.is_some() {
            return Err(WirelessError::Busy);
        }
        let epoch = self.generation.load(Ordering::Acquire);
        self.source
            .invoke(|| Ok(()))
            .map_err(|_| WirelessError::HardwareError)?;
        let beacon = state
            .beacons
            .iter()
            .find(|b| {
                b.bssid == request.bssid
                    && b.ssid == request.ssid
                    && b.channel as u32 == request.channel
                    && super::native_band::Channel::from_frequency(b.channel, request.frequency_mhz)
                        == Some(super::native_band::Channel {
                            band: b.band,
                            number: b.channel,
                        })
            })
            .cloned()
            .ok_or(WirelessError::InvalidArgs)?;
        let client = client_role
            .map(|role| {
                super::p2p_client::Plan::new(self.mac, &beacon, &request.ie)
                    .map(|plan| (plan, role))
            })
            .transpose()
            .map_err(|_| WirelessError::InvalidArgs)?;
        // Cancellation leaves this set. The pump fails closed rather
        // than driving partially configured station/queue state.
        state.needs_reset = true;
        state.stop_completed = false;
        state
            .hardware
            .install_rf_policy(super::mld_policy::Authority::Transaction(
                self.policy
                    .transaction(domain)
                    .map_err(|_| WirelessError::HardwareError)?,
            ))
            .map_err(|_| WirelessError::HardwareError)?;
        // An MLO-permitted station association requests every other
        // affiliated link of the same AP MLD seen in the latest scan; the
        // native owner then admits or drops each one (a P2P client never
        // does MLO). Without CONNECT_REQ_MLO_SUPPORT the driver "shall
        // disable MLO features": no further link is requested.
        let further = if client.is_none() && mlo {
            super::sc_mlo_assoc::scan_candidates(
                &beacon,
                &state.beacons,
                |b| state.scan_seen.contains(&(b.bssid, b.band, b.channel)),
                self.mac,
                || {
                    let bytes = super::security::fresh_nonce()?;
                    let mut address = [0; 6];
                    address.copy_from_slice(&bytes[..6]);
                    Ok(address)
                },
            )
            // Without a link address nothing further is requested.
            .unwrap_or_default()
        } else {
            Vec::new()
        };
        let bssid = request.bssid;
        state
            .hardware
            .set_user_power_save(self.power_save.load(Ordering::Acquire));
        state.hardware.set_user_tx_power(self.user_tx_limit());
        match Connection::associate_links_in_domain(
            &mut state.hardware,
            self.mac,
            beacon,
            auth,
            self.tx_chains,
            self.phy,
            None,
            domain,
            client,
            further,
        )
        .await
        {
            Ok(connection) => {
                if mlo {
                    *self.mlo_report.lock() = connection.mlo_report();
                }
                if let Some(port) = &control_port {
                    self.external.begin(bssid, port);
                }
                install_connection(&mut state.connection, connection);
                if self.install_station_policy(&mut state).is_err() {
                    self.stop_locked(&mut state).await;
                    return Err(WirelessError::HardwareError);
                }
                state.needs_reset = false;
                let result = self
                    .publish_link(bssid, epoch)
                    .and_then(|()| self.refresh_receive_ipc(&mut state));
                if result.is_ok() {
                    self.mei_associated(&state);
                }
                if result.is_err() {
                    if self.healthy_close_pending(&state) {
                        // The terminal M4/key owner is still valid. Close
                        // owns its ordered native retirement; never publish
                        // data while that close waits for this state guard.
                        state.connection.as_mut().unwrap().authorized = false;
                    } else {
                        self.stop_locked(&mut state).await;
                    }
                }
                result.map_err(|_| WirelessError::HardwareError)
            }
            Err(error) => {
                use core::fmt::Write;
                let _ = writeln!(
                    narf_console::Writer,
                    "iwlwifi: association failed: {}",
                    error
                );
                self.stop_locked(&mut state).await;
                Err(WirelessError::HardwareError)
            }
        }
    }
}

impl Device {
    /// Publish the AP station's record and mvm's radio-wide survey record
    /// (`iwl_mvm_mac_get_survey` index 0) for the synchronous nl80211
    /// handlers; mld has no radio record.
    fn publish_statistics(&self, connection: &Connection, hardware: &Hardware) {
        let survey = if hardware.is_mvm89() {
            hardware
                .station_radio()
                .survey(hardware.firmware_capa(super::station_stats::CAPA_RADIO_BEACON_STATS))
        } else {
            None
        };
        self.statistics
            .publish(connection.station_snapshot(hardware), survey);
    }
}

#[async_trait::async_trait]
impl WirelessNetIface for Device {
    fn async_control_interfaces(&self) -> bool {
        self.p2p_capable()
    }
    fn supports_virtual_interfaces(&self) -> bool {
        self.p2p_capable()
    }
    fn p2p_interface_types(&self) -> Vec<u32> {
        let mut types = Vec::new();
        if self.go_capable {
            types.push(8);
            types.push(9);
        }
        if self.p2p_capable() {
            types.push(10);
        }
        types
    }
    async fn new_control_interface_async(
        &self,
        authority: &narf_wireless::ap_control::RadioControlAuthority,
        name: &str,
        iftype: u32,
        mac: Option<[u8; 6]>,
    ) -> Result<Arc<dyn WirelessNetIface>, WirelessError> {
        // iwlwifi's interface limits never pair a monitor with another vif.
        if self.current_iftype() == super::monitor_wire::IFTYPE {
            return Err(WirelessError::Busy);
        }
        self.new_p2p_control(authority, name, iftype, mac).await
    }
    fn current_iftype(&self) -> u32 {
        self.mode.load(Ordering::Acquire)
    }
    fn set_iftype(&self, mode: u32) -> Result<(), WirelessError> {
        if mode == ibss::IFTYPE || self.current_iftype() == ibss::IFTYPE {
            return self.ibss_set_mode(mode);
        }
        if mode == super::monitor_wire::IFTYPE
            || self.current_iftype() == super::monitor_wire::IFTYPE
        {
            self.monitor_set_mode(mode)?;
            if matches!(mode, 2 | 6) {
                return Ok(());
            }
        }
        self.ap_set_mode(mode)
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
    fn supports_ibss(&self) -> bool {
        self.ibss_capable()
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
    fn set_monitor_channel(
        &self,
        channel: narf_wireless::monitor::Channel,
    ) -> Result<(), WirelessError> {
        self.monitor_set_channel(channel)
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
        // The station control port reports every requested ACK too
        // (external_sme.rs); mac80211 sets this unconditionally.
        true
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
        true
    }
    /// mld/mac80211.c `iwl_mld_hw_set_security` (`mld_ciphers`) and the
    /// API89 mvm path's new-RX-API list: WEP-40, WEP-104, TKIP, CCMP, GCMP,
    /// GCMP-256, AES-CMAC, BIP-GMAC-128/256. WEP and TKIP keys come only
    /// through the external supplicant (§3.89).
    fn cipher_suites(&self) -> &'static [u32] {
        super::sc_security::station_cipher_suites(true, true)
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
    // (station_frames_device.rs).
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
            return self.station_frame(authority, request).await;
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
            return core::num::NonZeroU64::new(self.mode_generation.load(Ordering::Acquire));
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
        Some(self.scheduled_support())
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
    fn max_scan_ssids(&self) -> u8 {
        20
    }
    /// mvm `iwl_mvm_max_scan_ie_len` / mld `iwl_mld_scan_max_template_size`
    /// less mac80211's own `scan_ies_len`.
    fn max_scan_ie_len(&self) -> u16 {
        self.scan_caps.max_scan_ie_len()
    }
    /// NL80211_FEATURE_SCAN_RANDOM_MAC_ADDR (mvm and mld).
    fn supports_scan_random_mac(&self) -> bool {
        true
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

    fn phy_capabilities(&self, band_mhz: u32) -> Option<narf_wireless::iface::PhyCapabilities> {
        if band_mhz == 6000 || matches!(self.current_iftype(), 3 | 8 | 9) {
            None
        } else {
            self.phy.capabilities(band_mhz)
        }
    }
    fn tx_ring_for_ac(
        &self,
        category: narf_wireless::AccessCategory,
    ) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.tx[category as usize]
    }

    fn supports_handshake_offload(&self) -> bool {
        true
    }
    fn supports_sae_offload(&self) -> bool {
        // The driver runs the SAE exchange and the AKM-SAE 4-way handshake
        // in-kernel (WPA3-Personal), so nl80211 advertises SAE_OFFLOAD.
        true
    }
    /// mac80211 (no in-driver supplicant): CONNECT without a PMK/password
    /// leaves the 4-way handshake, 802.1X and FT/OWE to userspace.
    fn supports_external_supplicant(&self) -> bool {
        true
    }
    /// mac80211 `ieee80211_set_tx_power`: the user level bounds every link
    /// (`__ieee80211_recalc_txpower`); the pump re-sends the link power
    /// (mld/power.c `iwl_mld_set_tx_power` SET_LINK) when it changes.
    fn set_tx_power(&self, setting: u32, mbm: i32) -> Result<(), i32> {
        let level = narf_wireless::user_power_level(setting, mbm)?;
        self.user_tx_power
            .store(level.unwrap_or(i32::MIN), Ordering::Release);
        Ok(())
    }
    /// mac80211 `sta_set_sinfo` with mvm `iwl_mvm_mac_sta_statistics` /
    /// mld `iwl_mld_mac80211_sta_statistics` (station_stats.rs).
    fn station_info(&self) -> Option<narf_wireless::StationInfo> {
        self.statistics.station(
            self.connected_bssid(),
            narf_time::wall::monotonic_ns() / 1_000_000,
        )
    }
    /// Both op-modes implement `get_survey`; mld's ACS channel survey is
    /// only collected by an AP passive scan, which NARF does not run.
    fn supports_survey(&self) -> bool {
        true
    }
    fn survey_info(&self) -> Vec<narf_wireless::SurveyInfo> {
        self.statistics.survey()
    }
    /// `ieee80211_get_tx_power`: the associated link's power (`bss_conf.txpower`).
    fn tx_power_dbm(&self) -> Option<i32> {
        let state = self.state.try_lock()?;
        state
            .connection
            .as_ref()
            .filter(|connection| connection.authorized)
            .map(|connection| i32::from(connection.link_power_dbm()))
    }
    /// mac80211 drives the station MLME (mlme.c) for wpa_supplicant's SME;
    /// device_mlme.rs. An MLO-capable wiphy keeps the in-driver CONNECT.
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
        if self.current_iftype() != 2 {
            return Err(narf_wireless::EOPNOTSUPP);
        }
        self.external
            .add_key(key, super::sc_security::station_key_ciphers(true))
    }
    fn set_default_key(&self, idx: u8, unicast: bool, multicast: bool) -> Result<(), i32> {
        if self.current_iftype() != 2 {
            return Ok(());
        }
        self.external.default_key(idx, unicast, multicast)
    }
    fn supports_tdls(&self) -> bool {
        self.tdls_capable
    }
    /// mac80211 tdls.c / cfg.c through tdls.rs; the worker applies the
    /// firmware side (connection_tdls.rs).
    fn tdls(&self, request: narf_wireless::tdls::Request) -> Result<(), i32> {
        super::tdls::admit(self.tdls_capable, self.current_iftype(), &request)?;
        self.tdls.request(
            request,
            narf_time::wall::monotonic_ns() / 1_000_000,
            &super::sc_security::STATION_KEY_CIPHERS,
        )
    }
    fn del_key(&self, idx: u8, pairwise: bool, peer: Option<[u8; 6]>) -> Result<(), i32> {
        if self.current_iftype() != 2 {
            return Err(narf_wireless::EOPNOTSUPP);
        }
        self.external.del_key(idx, pairwise, peer)
    }
    fn set_port_authorized(&self, peer: [u8; 6], authorized: bool) -> Result<(), i32> {
        if self.current_iftype() != 2 {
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
        if self.current_iftype() != 2 {
            return Err(narf_wireless::EOPNOTSUPP);
        }
        self.external
            .transmit(self.mac, dest, proto, frame, no_encrypt, cookie)
    }
    /// mld/mac80211.c `iwl_mac_hw_set_wiphy`: WIPHY_FLAG_SUPPORTS_MLO when
    /// the NVM enables 11be (here: the admitted native EHT PHY, which the
    /// multiple-link request path requires).
    fn supports_mlo(&self) -> bool {
        self.phy.eht
    }
    /// mld/mac80211.c `iwl_mac_hw_set_wiphy` station `ext_capab[0]` on an
    /// 11be NVM: IWL_MLD_EMLSR_CAPA as EML capabilities, exactly what the
    /// native multiple-link request carries, and from IWL_MLD_CAPA_OPS the
    /// TID-to-link mapping negotiation field (SAME), which mac80211
    /// services through `ieee80211_process_neg_ttlm_req`/`_res`,
    /// `ieee80211_req_neg_ttlm` and `iwl_mld_can_neg_ttlm`
    /// (connection_ttlm.rs). `LINK_RECONF_SUPPORT` is not claimed: no
    /// station link reconfiguration path exists. There is no UHR ML power
    /// management, so `ext_mld_capa_and_ops` stays 0, and no Extended
    /// Capabilities bit (ext_capa_base) is claimed because the native
    /// request carries no Extended Capabilities element.
    fn iftype_extended_capabilities(&self) -> Vec<narf_wireless::IftypeExtendedCapability> {
        if !self.supports_mlo() {
            return Vec::new();
        }
        alloc::vec![narf_wireless::IftypeExtendedCapability {
            iftype: 2, // NL80211_IFTYPE_STATION
            capabilities: Vec::new(),
            mask: Vec::new(),
            eml_capabilities: narf_wireless::association::mlo::EmlCapabilities::INTEL_MLD_LOCAL.0,
            mld_capa_and_ops: super::sc_ttlm_neg::MLD_CAP_OP_TTLM_NEG_SAME,
            ext_mld_capa_and_ops: 0,
        }]
    }
    fn reports_disconnect_events(&self) -> bool {
        true
    }

    /// mac80211 `ieee80211_set_ttlm` -> `ieee80211_req_neg_ttlm`
    /// (connection_ttlm.rs, mlo_requests.rs).
    fn set_ttlm(&self, params: narf_wireless::TtlmParams) -> Result<(), i32> {
        self.mlo_requests.set_ttlm(params)
    }

    /// mvm/mld set `SUPPORTS_PS` + `SUPPORTS_DYNAMIC_PS` and
    /// `WIPHY_FLAG_PS_ON_BY_DEFAULT` outside the CAM power scheme.
    fn power_save_default(&self) -> Option<bool> {
        Some(super::ps::ps_on_by_default(super::ps::POWER_SCHEME))
    }

    /// `ieee80211_set_power_mgmt`: the next worker step recomputes
    /// `vif->cfg.ps` and sends the MAC power / beacon filter update.
    fn set_power_save(&self, enabled: bool) -> Result<(), i32> {
        self.power_save.store(enabled, Ordering::Release);
        Ok(())
    }

    /// mvm/mld set `IEEE80211_VIF_BEACON_FILTER |
    /// IEEE80211_VIF_SUPPORTS_CQM_RSSI` on a non-P2P station vif: the
    /// firmware beacon filter carries the threshold and the statistics
    /// path reports crossings.
    fn supports_cqm_rssi(&self) -> bool {
        self.current_iftype() == 2
    }

    /// mac80211 refuses `set_cqm_rssi_range_config` for a
    /// `VIF_BEACON_FILTER` vif and iwlwifi does not advertise
    /// `NL80211_EXT_FEATURE_CQM_RSSI_LIST`.
    fn supports_cqm_rssi_list(&self) -> bool {
        false
    }

    /// mvm/mac80211.c and mld/mac80211.c set
    /// NL80211_EXT_FEATURE_PROTECTED_TWT with CAPA_PROTECTED_TWT (twt.rs).
    fn supports_protected_twt(&self) -> bool {
        self.protected_twt
    }

    /// `ieee80211_set_cqm_rssi_config` -> BSS_CHANGED_CQM: the worker
    /// resends the beacon filter with the new threshold.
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

    fn scan_information_elements(&self, bssid: [u8; 6]) -> Option<Vec<u8>> {
        self.state
            .try_lock()?
            .beacons
            .iter()
            .find(|b| b.bssid == bssid)
            .map(|b| b.information_elements.clone())
    }
    fn get_wireless_info(&self) -> WirelessIfaceInfo {
        use narf_wireless::iface::*;
        WirelessIfaceInfo {
            base_name: self.name().into(),
            base_mac: self.mac,
            bands: [2400, 5000, 6000]
                .into_iter()
                .filter(|&band| band != 6000 || !self.six_channels.is_empty())
                .map(|freq_mhz| WirelessBand {
                    freq_mhz,
                    channels: if freq_mhz == 6000 {
                        self.six_channels
                            .iter()
                            .map(|ch| u32::from(ch.number))
                            .collect()
                    } else {
                        self.channels
                            .iter()
                            .copied()
                            .filter(|&ch| (ch <= 14) == (freq_mhz == 2400))
                            .map(u32::from)
                            .collect()
                    },
                })
                .collect(),
            modes: (if self.ap_capable {
                WirelessModes::STATION | WirelessModes::AP
            } else {
                WirelessModes::STATION
            }) | if self.go_capable || self.p2p_capable() {
                WirelessModes::P2P
            } else {
                WirelessModes::empty()
            } | if self.monitor.capable {
                WirelessModes::MONITOR
            } else {
                WirelessModes::empty()
            } | if self.ibss_capable() {
                WirelessModes::ADHOC
            } else {
                WirelessModes::empty()
            },
            hw_caps: HwCaps {
                ht_supported: !matches!(self.current_iftype(), 3 | 8 | 9) && self.phy.ht,
                vht_supported: !matches!(self.current_iftype(), 3 | 8 | 9) && self.phy.vht,
                he_supported: !matches!(self.current_iftype(), 3 | 8 | 9) && self.phy.he,
                eht_supported: !matches!(self.current_iftype(), 3 | 8 | 9) && self.phy.eht,
            },
        }
    }

    async fn scan(&self, request: ScanRequest) -> Result<Vec<BssInfo>, WirelessError> {
        self.scan_with_flags(request, narf_wireless::ScanFlags::default())
            .await
    }

    /// The scan flags reach the template as mvm/mld build it
    /// (scan_features.rs): random source, MIN_PREQ_CONTENT, OCE.
    async fn scan_with_flags(
        &self,
        mut request: ScanRequest,
        flags: narf_wireless::ScanFlags,
    ) -> Result<Vec<BssInfo>, WirelessError> {
        if !matches!(self.current_iftype(), 2 | 8) {
            return Err(WirelessError::Busy);
        }
        if request.ssids.len() > 20 || request.ssids.iter().any(|ssid| ssid.len() > 32) {
            return Err(WirelessError::InvalidArgs);
        }
        let source = super::scan_features::probe_source(request.random_mac.as_ref(), self.mac)
            .map_err(|_| WirelessError::HardwareError)?;
        // Frequencies are authoritative; numeric-only selectors retain the
        // legacy2.4/5GHz interpretation. Keep separate bounded native jobs.
        let mut supported: Vec<_> = self
            .channels
            .iter()
            .filter_map(|&ch| super::native_band::Channel::legacy(ch))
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
                let channel = super::native_band::Channel::legacy(number)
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
        // Shared RNR planning consumes canonical frequencies even when the
        // caller selected the complete default native channel set.
        request.frequencies_mhz = channels.iter().map(|ch| ch.frequency()).collect();
        let legacy: Vec<_> = channels
            .iter()
            .copied()
            .filter(|ch| ch.band != super::native_band::Band::Six)
            .collect();
        let six: Vec<_> = channels
            .iter()
            .copied()
            .filter(|ch| ch.band == super::native_band::Band::Six)
            .collect();
        self.finish_control().await;
        if self.closing.load(Ordering::Acquire) {
            return Err(WirelessError::Busy);
        }
        let mut state = self.state.try_lock().ok_or(WirelessError::Busy)?;
        if state.hardware.p2p_started() {
            return Err(WirelessError::Busy);
        }
        // The scan resets the transport afterwards (ftm_device.rs).
        if state.mlme.is_some() || self.ftm_busy() {
            return Err(WirelessError::Busy);
        }
        if state.needs_reset
            || state.hardware.is_failed()
            || state
                .connection
                .as_ref()
                .is_some_and(|connection| !connection.authorized)
        {
            self.recover(&mut state).await?;
            if self.closing.load(Ordering::Acquire) {
                return Err(WirelessError::Busy);
            }
        }
        if state.connection.is_some() || state.scheduled.is_some() {
            return Err(WirelessError::Busy);
        }
        state.hardware.clear_rf_policy();
        *self.policy_fence.lock() = None;
        state.needs_reset = true;
        state.stop_completed = false;
        // Only one scan runs at a time; firmware scan slot zero.
        state.scan_uid = 0;
        let uid = state.scan_uid;
        let outcome = async {
            let State {
                hardware: hw,
                beacons,
                scan_seen,
                ..
            } = &mut *state;
            scan_seen.clear();
            let version = hw.version(1, 0xd).ok_or(WirelessError::NotSupported)?.0;
            let mut result: Vec<BssInfo> = Vec::new();
            let mut colocated: Vec<narf_wireless::scan::ColocatedAp> = Vec::new();
            for phase in 0..2 {
                let plan = if phase == 1 {
                    Some(narf_wireless::scan::plan_6ghz_scan(
                        &request, &colocated, None,
                    ))
                } else {
                    None
                };
                let channels: Vec<_> = if let Some(plan) = &plan {
                    six.iter()
                        .copied()
                        .filter(|ch| plan.frequencies_mhz.contains(&ch.frequency()))
                        .collect()
                } else {
                    legacy.clone()
                };
                if channels.is_empty() {
                    continue;
                }
                let mut body = scan_api::passive_channels(version, uid, &channels)
                    .map_err(|_| WirelessError::NotSupported)?;
                if channels[0].band == super::native_band::Band::Six
                    && hw.scan_fixed_antenna_supported()
                {
                    body[17] = 1 << 2; // MLD, or MVM's actual capability111.
                }
                if request.active {
                    if let Ok(domain) = self.policy.snapshot() {
                        hw.install_rf_policy(super::mld_policy::Authority::Transaction(
                            self.policy
                                .transaction(&domain)
                                .map_err(|_| WirelessError::HardwareError)?,
                        ))
                        .map_err(|_| WirelessError::HardwareError)?;
                        let permissions =
                            super::connection::regulatory_channels_in_domain(hw, &domain)
                                .await
                                .map_err(|_| WirelessError::HardwareError)?;
                        let powers: Vec<_> = channels
                            .iter()
                            .map(|&channel| {
                                if channel.band == super::native_band::Band::Six {
                                    super::six_ghz_scan::power(
                                        self.phy,
                                        &domain,
                                        channel,
                                        &permissions,
                                    )
                                } else {
                                    super::connection::channel_power(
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
                                return Err(WirelessError::HardwareError);
                            }
                        }
                        let permitted: Vec<_> = powers.iter().map(Option::is_some).collect();
                        let mut phy = self.phy;
                        phy.he &= permissions.he_allowed;
                        phy.eht &= phy.he && permissions.eht_allowed && hw.eht_supported();
                        if channels[0].band == super::native_band::Band::Six {
                            body = super::six_ghz_scan::request(
                                version,
                                uid,
                                &channels,
                                source,
                                &super::six_ghz_scan::Active {
                                    permitted: &permitted,
                                    ssids: &request.ssids,
                                    targets: plan
                                        .as_ref()
                                        .map_or(&[][..], |p| p.targets.as_slice()),
                                    phy,
                                    hidden: hw.scan_hidden_six_supported(),
                                    tpc: hw.scan_tpc_supported(),
                                    fixed: hw.scan_fixed_antenna_supported(),
                                    extra_ies: &request.extra_ies,
                                    min_content: flags.min_preq_content,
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
                                source,
                                &request.ssids,
                            )
                            .map_err(|_| WirelessError::InvalidArgs)?;
                            if !flags.min_preq_content {
                                scan_api::with_phy_capabilities(version, &mut body, phy)
                                    .map_err(|_| WirelessError::InvalidArgs)?;
                            }
                            super::scan_features::with_extra_ies(
                                version,
                                &mut body,
                                &request.extra_ies,
                            )
                            .map_err(|_| WirelessError::InvalidArgs)?;
                        }
                    }
                }
                self.scan_caps.apply_flags(&mut body, &flags);
                hw.notifications
                    .retain(|p| !(p.header.group_id == 0 && matches!(p.header.cmd, 0xf | 0xc1)));
                hw.command(1, 0xd, &body)
                    .await
                    .map_err(|_| WirelessError::HardwareError)?;
                let deadline = narf_time::Deadline::after_ms(15_000);
                'native_job: loop {
                    let activity = hw.activity();
                    hw.poll().map_err(|_| WirelessError::HardwareError)?;
                    while let Some(packet) = hw.notifications.pop_front() {
                        if packet.header.group_id != 0 {
                            continue;
                        }
                        if packet.header.cmd == 0xf {
                            if packet.payload.len() != 16 {
                                return Err(WirelessError::HardwareError);
                            }
                            if packet.payload[..4] != uid.to_le_bytes() {
                                continue;
                            }
                            if packet.payload[6] != 1 {
                                return Err(WirelessError::HardwareError);
                            }
                            break 'native_job;
                        }
                        if packet.receive_queue != 0 || packet.header.cmd != 0xc1 {
                            continue;
                        }
                        let Some(mpdu) = scan_api::mpdu(&packet.payload) else {
                            continue;
                        };
                        let Some(channel) = super::native_band::Channel::received(
                            mpdu.channel,
                            mpdu.raw_band,
                            hw.band_in_rx_supported(),
                        )
                        .filter(|channel| channels.contains(channel)) else {
                            continue;
                        };
                        if mpdu.frame.len() < 36 || !matches!(mpdu.frame[0], 0x80 | 0x50) {
                            continue;
                        }
                        let bssid = mpdu.frame[16..22].try_into().unwrap();
                        let Some(body) = mpdu.body(24, 0) else {
                            continue;
                        };
                        let Some(beacon) = super::mlme::parse_beacon_to_bss(bssid, body) else {
                            continue;
                        };
                        if phase == 0 && request.colocated_6ghz {
                            for ap in narf_wireless::scan::parse_colocated_aps(&body[12..]) {
                                if colocated.len() < 256
                                    && !colocated.iter().any(|old| {
                                        old.bssid == ap.bssid
                                            && old.frequency_mhz == ap.frequency_mhz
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
                            dtim: super::scan_api::dtim_period(body),
                            rsn: beacon.rsn_ie_body.clone(),
                            privacy: body[10] & 0x10 != 0,
                            capabilities: u16::from_le_bytes([body[10], body[11]]),
                            information_elements: body[12..].to_vec(),
                            beacon_rate: (mpdu.frame[0] == 0x80).then_some(mpdu.rate_n_flags),
                        };
                        let stored = if let Some(old) = beacons.iter_mut().find(|old| {
                            old.bssid == bssid
                                && old.band == channel.band
                                && old.channel == channel.number
                        }) {
                            old.update(record);
                            true
                        } else if beacons.len() < 256 {
                            beacons.push(record);
                            true
                        } else {
                            false
                        };
                        let key = (bssid, channel.band, channel.number);
                        if stored && !scan_seen.contains(&key) {
                            scan_seen.push(key);
                        }
                        let security = if channel.band == super::native_band::Band::Six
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
                            narf_wireless::scan::BssSecurity::Wpa3
                        } else if beacon.rsn_ie_body.is_some() {
                            narf_wireless::scan::BssSecurity::Wpa2
                        } else if u16::from_le_bytes(mpdu.frame[34..36].try_into().unwrap()) & 0x10
                            != 0
                        {
                            narf_wireless::scan::BssSecurity::Wep
                        } else {
                            narf_wireless::scan::BssSecurity::Open
                        };
                        let bss = BssInfo {
                            bssid,
                            ssid: beacon.ssid,
                            frequency_mhz: channel.frequency(),
                            channel: mpdu.channel as u32,
                            rssi: mpdu.rssi,
                            security,
                        };
                        if let Some(old) = result.iter_mut().find(|entry| {
                            entry.bssid == bssid && entry.frequency_mhz == channel.frequency()
                        }) {
                            *old = bss;
                        } else if result.len() < 256 {
                            result.push(bss);
                        }
                    }
                    if deadline.expired() {
                        let mut abort = [0; 8];
                        super::boot_context::put32(&mut abort, 0, uid);
                        hw.command(1, 0xe, &abort)
                            .await
                            .map_err(|_| WirelessError::HardwareError)?;
                        hw.wait_notification(0, 0xf, 2000)
                            .await
                            .map_err(|_| WirelessError::HardwareError)?;
                        return Err(WirelessError::Timeout);
                    }
                    activity.await;
                }
            }
            Ok(result)
        }
        .await;
        state.needs_reset = outcome.is_err();
        if outcome.is_ok() {
            state.hardware.clear_rf_policy();
        } else {
            self.stop_locked(&mut state).await;
        }
        outcome
    }

    async fn associate(&self, request: AssociateRequest) -> Result<(), WirelessError> {
        if !matches!(self.current_iftype(), 2 | 8) {
            return Err(WirelessError::Busy);
        }
        let domain = self
            .policy
            .request_snapshot()
            .map_err(|_| WirelessError::HardwareError)?;
        self.associate_in_domain(request, domain.as_ref()).await
    }

    async fn disassociate(&self) -> Result<(), WirelessError> {
        self.closing.store(true, Ordering::Release);
        self.set_link(false);
        self.finish_control().await;
        // The close request is retained independently of this state-lock
        // waiter. The pump completes it if the public future is dropped.
        let mut state = self.state.lock().await;
        if !self.closing.load(Ordering::Acquire) {
            return Ok(());
        }
        self.close_locked(&mut state).await
    }

    fn wowlan_support(&self) -> Option<narf_wireless::WowlanSupport> {
        self.wowlan_support_gen3()
    }
    fn wowlan_net_detect_limits(&self) -> Option<narf_wireless::SchedScanSupport> {
        self.net_detect_limits_gen3()
    }
    fn supports_gtk_rekey_offload(&self) -> bool {
        self.rekey_offload_gen3()
    }
    fn supports_ext_kek_kck(&self) -> bool {
        self.rekey_offload_gen3()
    }
    fn set_gtk_rekey_material(&self, data: narf_wireless::GtkRekeyMaterial) -> Result<(), i32> {
        self.set_rekey_data_gen3(data)
    }
    fn set_wowlan(&self, config: Option<narf_wireless::WowlanConfig>) -> Result<(), i32> {
        self.set_wowlan_gen3(config)
    }
    fn wowlan_config(&self) -> Option<narf_wireless::WowlanConfig> {
        self.wowlan_config_gen3()
    }
    fn connected_bssid(&self) -> Option<[u8; 6]> {
        self.link_up().then(|| self.cached_bssid()).flatten()
    }

    async fn associate_mlo(&self, request: AssociateRequest) -> Result<(), WirelessError> {
        // A P2P client (iftype 8) never does MLO.
        if self.current_iftype() != 2 {
            return self.associate(request).await;
        }
        let domain =
            narf_wireless::reg::db::ensure_domain().map_err(|_| WirelessError::HardwareError)?;
        self.associate_links(request, &domain, true).await
    }

    fn mlo_connection(&self) -> Option<narf_wireless::MloConnection> {
        // Only while the association link it describes is the carrier.
        let current = self.connected_bssid()?;
        self.mlo_report.lock().clone().filter(|mlo| {
            mlo.links
                .iter()
                .any(|link| link.link_id == mlo.assoc_link_id && link.bssid == current)
        })
    }

    fn supports_roam(&self) -> bool {
        true
    }

    async fn roam(&self, request: AssociateRequest) -> Result<(), WirelessError> {
        if self.current_iftype() != 2 {
            return Err(WirelessError::Busy);
        }
        use super::connection::AuthMethod;
        if request.ssid.len() > 32 || request.bssid[0] & 1 != 0 {
            return Err(WirelessError::InvalidArgs);
        }
        let auth = match request.security {
            narf_wireless::SecurityConfig::Open => AuthMethod::Open,
            narf_wireless::SecurityConfig::Wpa2 { psk } => AuthMethod::Wpa2Psk(psk),
            narf_wireless::SecurityConfig::Wpa3 { password } => AuthMethod::Wpa3Sae { password },
            // No external-supplicant mode (the MLD firmware path runs the
            // handshake itself; nl80211 never builds this for it).
            narf_wireless::SecurityConfig::External(_) => return Err(WirelessError::NotSupported),
        };
        self.finish_control().await;
        if self.closing.load(Ordering::Acquire) {
            return Err(WirelessError::Busy);
        }
        let mut state = self.state.try_lock().ok_or(WirelessError::Busy)?;
        // A roam reassociates over one link: no MLO view survives it.
        *self.mlo_report.lock() = None;
        // Roaming requires an existing association to reassociate away from.
        // Boxed in a frame of its own: a by-value Connection would occupy
        // this poll frame (build/frame-budget.txt).
        let Some(old) = take_connection(&mut state.connection) else {
            return Err(WirelessError::InvalidArgs);
        };
        let current_ap = old.beacon.bssid;
        if current_ap == request.bssid {
            // Already on the requested BSS — restore and report success.
            install_connection(&mut state.connection, old);
            return Ok(());
        }
        let beacon = match state.beacons.iter().find(|b| {
            b.bssid == request.bssid
                && b.ssid == request.ssid
                && b.channel as u32 == request.channel
                && super::native_band::Channel::from_frequency(b.channel, request.frequency_mhz)
                    == Some(super::native_band::Channel {
                        band: b.band,
                        number: b.channel,
                    })
        }) {
            Some(beacon) => beacon.clone(),
            None => {
                // Target not in the scan cache: keep the current link.
                install_connection(&mut state.connection, old);
                return Err(WirelessError::InvalidArgs);
            }
        };
        // Close the carrier before replacing peer/queue/key authority.
        // Reassociation still carries the previous AP address.
        self.set_link(false);
        state.clear_transmit();
        state.eapol.clear();
        state.needs_reset = true;
        // Heap-held child futures keep roam's poll frame inside
        // build/frame-budget.txt; both are infrequent control paths.
        let hardware = &mut state.hardware;
        let leave = crate::future_heap::build(|| (*old).disconnect(hardware));
        if leave.await.is_err() {
            crate::future_heap::build(|| self.stop_locked(&mut state)).await;
            return Err(WirelessError::HardwareError);
        }
        state.hardware.clear_rf_policy();
        *self.policy_fence.lock() = None;
        if self.closing.load(Ordering::Acquire) {
            state.needs_reset = false;
            return Err(WirelessError::Busy);
        }
        let bssid = request.bssid;
        let epoch = self.generation.load(Ordering::Acquire);
        let domain = self
            .policy
            .snapshot()
            .map_err(|_| WirelessError::HardwareError)?;
        state
            .hardware
            .install_rf_policy(super::mld_policy::Authority::Transaction(
                self.policy
                    .transaction(&domain)
                    .map_err(|_| WirelessError::HardwareError)?,
            ))
            .map_err(|_| WirelessError::HardwareError)?;
        let hardware = &mut state.hardware;
        let (mac, tx_chains, phy) = (self.mac, self.tx_chains, self.phy);
        let join = crate::future_heap::build(|| {
            Connection::associate_in_domain(
                hardware,
                mac,
                beacon,
                auth,
                tx_chains,
                phy,
                Some(current_ap),
                &domain,
            )
        });
        match join.await {
            Ok(connection) => {
                install_connection(&mut state.connection, connection);
                if self.install_station_policy(&mut state).is_err() {
                    crate::future_heap::build(|| self.stop_locked(&mut state)).await;
                    return Err(WirelessError::HardwareError);
                }
                state.needs_reset = false;
                let result = self
                    .publish_link(bssid, epoch)
                    .and_then(|()| self.refresh_receive_ipc(&mut state));
                if result.is_ok() {
                    self.mei_associated(&state);
                }
                if result.is_err() {
                    if self.healthy_close_pending(&state) {
                        // The terminal M4/key owner is still valid. Close
                        // owns its ordered native retirement; never publish
                        // data while that close waits for this state guard.
                        state.connection.as_mut().unwrap().authorized = false;
                    } else {
                        crate::future_heap::build(|| self.stop_locked(&mut state)).await;
                    }
                }
                result.map_err(|_| WirelessError::HardwareError)
            }
            Err(error) => {
                use core::fmt::Write;
                let _ = writeln!(narf_console::Writer, "iwlwifi: roam failed: {}", error);
                crate::future_heap::build(|| self.stop_locked(&mut state)).await;
                Err(WirelessError::HardwareError)
            }
        }
    }

    async fn set_config(&self, config: WirelessConfig) -> Result<(), WirelessError> {
        if config.tx_power_dbm.is_some() {
            return Err(WirelessError::NotSupported);
        }
        self.finish_control().await;
        if self.closing.load(Ordering::Acquire) {
            return Err(WirelessError::Busy);
        }
        let state = self.state.try_lock().ok_or(WirelessError::Busy)?;
        if state
            .connection
            .as_ref()
            .is_some_and(|c| c.beacon.channel as u32 == config.channel)
        {
            Ok(())
        } else {
            Err(WirelessError::InvalidArgs)
        }
    }
}

// The kernel's routing API uses function pointers. Keep the interface
// owner alive; the PCI function remains bound until kernel shutdown.
static ACTIVE: IrqSafeSpinLock<Option<Arc<Device>>> = IrqSafeSpinLock::new(None);

fn send_frame(bytes: &[u8], meta: narf_net::TxMeta) -> Result<(), ()> {
    let device = ACTIVE.lock().clone().ok_or(())?;
    device.enqueue(bytes, meta)
}
impl Device {
    fn enqueue(&self, bytes: &[u8], meta: narf_net::TxMeta) -> Result<(), ()> {
        // Refuse offload requests this frame cannot satisfy before queueing;
        // it is never sent with a partial checksum.
        if !super::csum::tx_admissible(bytes, meta) {
            return Err(());
        }
        super::mei::tx_copy(self.mac, bytes);
        let epoch = self.generation.load(Ordering::Acquire);
        let result = self.source.invoke(|| {
            let _admission = self.admission.lock();
            if !self.link_up()
                || self.quarantined.load(Ordering::Acquire)
                || !self.current_owner()
                || self.generation.load(Ordering::Acquire) != epoch
            {
                return Ok(Err(()));
            }
            // All ordinary data follows the same bounded queue/credit path. In
            // particular, no direct send may overtake a pending packet or a rekey.
            let Ok(buffer) = super::runtime::dma_alloc(bytes.len()) else {
                return Ok(Err(()));
            };
            let mut frame = Frame::new(buffer, bytes.len() as u32);
            frame.payload_mut().copy_from_slice(bytes);
            frame.set_tx_meta(narf_net::TxMeta {
                more: false,
                ..meta
            });
            let category = super::qos::Parameters::default().classify(bytes).ok_or(());
            let Ok(category) = category else {
                return Ok(Err(()));
            };
            let mut producer = self.tx[category].lock();
            Ok(producer
                .as_mut()
                .ok_or(())
                .and_then(|p| p.try_send(frame).map_err(|_| ())))
        });
        match result {
            Ok(inner) => inner,
            Err(_) => {
                self.source_failed(epoch);
                Err(())
            }
        }
    }
}

fn drain_network() -> bool {
    let Some(device) = ACTIVE.lock().clone() else {
        return false;
    };
    let frames = device.step(None);
    device.dispatch(frames)
}

/// Interrupt-driven half of Linux `iwl_pci_suspend`/`iwl_pci_resume`; it
/// needs the scheduler and device interrupts, so it runs in the
/// asynchronous system-PM phase.
/// The PHC's GP2 source (`iwl_mld_get_systime`) under the State owner.
impl super::ptp::Gp2 for Device {
    fn read_gp2(&self) -> Result<u32, i32> {
        if self.suspended.load(Ordering::Acquire) || self.quarantined.load(Ordering::Acquire) {
            return Err(19);
        }
        let mut state = self.state.try_lock().ok_or(16)?;
        if state.stop_completed || state.needs_reset {
            return Err(19);
        }
        state.hardware.read_gp2()
    }
}

struct SystemPm(Arc<Device>);
fn pm_error(error: WirelessError) -> narf_power::device_pm::DevicePmError {
    if error == WirelessError::Busy {
        narf_power::device_pm::DevicePmError::Busy
    } else {
        narf_power::device_pm::DevicePmError::DriverError
    }
}
impl narf_power::system_pm::AsyncSystemPm for SystemPm {
    fn prepare_suspend<'a>(&'a self) -> narf_power::system_pm::SystemPmFuture<'a> {
        Box::pin(async move { self.0.system_suspend().await.map_err(pm_error) })
    }
    fn resume_from_suspend<'a>(&'a self) -> narf_power::system_pm::SystemPmFuture<'a> {
        Box::pin(async move { self.0.system_resume().await.map_err(pm_error) })
    }
}

struct RegisteredDevice(Arc<Device>);
impl Interface for RegisteredDevice {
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

#[cfg(any(test, feature = "kernel-test"))]
#[path = "device_tests.rs"]
mod tests;

#[cfg(any(test, feature = "kernel-test"))]
#[path = "dhcp_composition_tests.rs"]
mod dhcp_composition;

#[path = "ap_device.rs"]
mod ap;
#[path = "ftm_device.rs"]
mod ftm;
#[path = "ibss_device.rs"]
mod ibss;
#[path = "monitor_device.rs"]
mod monitor;
#[path = "p2p_parent.rs"]
pub(in crate::iwlwifi) mod p2p;
#[path = "sc_scheduled.rs"]
mod scheduled;
#[path = "station_frames_device.rs"]
mod station_frames_device;
#[path = "device_mlme.rs"]
mod userspace_mlme;
#[path = "mld_wowlan_device.rs"]
mod wowlan;

#[path = "client_device.rs"]
mod client_control;
