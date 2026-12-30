// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/broadcom/brcm80211/. See LICENSES.md.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! Common station publication for booted SDIO-BCDC and PCIe-msgbuf owners.
//! SDIO/gSPI discovery supplies a PacketTransport; PCIe supplies its retained runtime.

use super::{
    fullmac::{Family, Fullmac},
    runtime::{Error, Runtime},
    station::Station,
    PacketTransport,
};
use crate::brcmfmac::irq::Signal;
#[cfg(any(test, feature = "kernel-test"))]
use alloc::vec;
use alloc::{boxed::Box, collections::VecDeque, string::String, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use core::task::{Poll, Waker};
use narf_ipc::{Consumer, Producer};
use narf_lib::tcb_arena::TcbArc;
use narf_lib::{mutex::Mutex, sync::IrqSafeSpinLock};
use narf_net::{Frame, Interface, RX_RING_N, TX_RING_N};
use narf_wireless::{
    AssociateRequest, BssInfo, ScanRequest, WirelessConfig, WirelessError, WirelessNetIface,
};
#[path = "interface_ap.rs"]
mod ap;
#[path = "interface_monitor.rs"]
mod monitor;
#[path = "interface_vif.rs"]
mod vif;

struct State<R: Fullmac> {
    station: Station<R>,
    rx: Producer<Frame, RX_RING_N>,
    tx: Consumer<Frame, TX_RING_N>,
    pending: Option<PendingTx>,
    telemetry: Arc<super::telemetry::Counters>,
    ap: Option<Box<crate::brcmfmac::ap::Session>>,
    ap_data_generation: u64,
    ap_epoch_changed: bool,
    monitor: Option<Box<crate::brcmfmac::monitor::Session>>,
    /// Secondary interface owner (`None` without demux or `cap`).
    vif: Option<crate::brcmfmac::vif_owner::Owner>,
    /// Per-bsscfg secondary station roles (`interface_vif.rs`).
    secondaries: Vec<vif::Secondary<R>>,
    /// P2P discovery bsscfg owner of the control-only P2P_DEVICE WDEV
    /// (`interface_p2p.rs`), from `NEW_INTERFACE` until `DEL_INTERFACE`.
    p2p: Option<crate::brcmfmac::p2p::Device>,
}
struct PendingTx {
    frame: Frame,
    deadline: narf_time::Deadline,
    original: Option<crate::brcmfmac::ap_scope::Capture>,
}
struct Received {
    epoch: u64,
    peer: [u8; 6],
    bytes: Vec<u8>,
    /// EAPOL for the host supplicant's control port.
    control: bool,
    /// It is in the netdev ring already, and only the stack still waits for it.
    queued: bool,
}
/// Ordered host-supplicant control operations, applied by the worker.
enum ExternalOp {
    Key(narf_wireless::KeyParams),
    DeleteKey(u8),
    Authorize([u8; 6], bool),
    /// `gtk_key_info` (`struct brcmf_gtk_keyinfo_le`), wiped on drop.
    Rekey(zeroize::Zeroizing<[u8; super::station::wowl::GTK_KEYINFO_LEN]>),
}
#[cfg(any(test, feature = "kernel-test"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReceivePoint {
    AfterFrameAllocation,
    BeforeCallback,
}
#[cfg(any(test, feature = "kernel-test"))]
type ReceiveHook = Arc<dyn Fn(ReceivePoint) + Send + Sync>;
impl<R: Fullmac> State<R> {
    fn clear_transmit(&mut self) {
        if let Some(pending) = self.pending.take() {
            self.drop_frame(&pending.frame);
        }
        // A ring has finite capacity. Bound cleanup even if its producer
        // runs concurrently; a disconnected interface admits no new TX.
        for _ in 0..TX_RING_N {
            match self.tx.try_recv() {
                Ok(Some(frame)) => self.drop_frame(&frame),
                _ => break,
            }
        }
    }
    #[cfg(any(test, feature = "kernel-test"))]
    fn tx_queue_for_test(&mut self, bytes: Vec<u8>) {
        let buffer = narf_io::alloc_staging(bytes.len(), narf_lib::id::DomainId::DRIVER_0)
            .expect("test frame");
        let mut frame = Frame::new(buffer, bytes.len() as u32);
        frame.payload_mut().copy_from_slice(&bytes);
        self.pending = Some(PendingTx {
            frame,
            deadline: narf_time::Deadline::after_ms(2000),
            original: None,
        });
    }
    fn drop_frame(&self, frame: &Frame) {
        self.telemetry
            .dropped(narf_drivers_wireless_ath_core::eth::classify8021d(
                frame.payload(),
            ));
    }

    /// One synchronous progress step, shared by the timer and kernel
    /// network drains. Waiting for credits never retains the async mutex.
    /// Returns the transport records consumed, as [`Station::poll`].
    fn progress(&mut self) -> Result<usize, Error> {
        if self.ap.is_some() {
            return self.ap_progress().map(|()| 0);
        }
        let consumed = match self.station.poll() {
            Ok(consumed) => consumed,
            Err(error) => {
                self.clear_transmit();
                return Err(error);
            }
        };
        if self.station.bssid.is_none() || self.station.external_port() == Some(false) {
            // An unauthorized host-supplicant port passes only EAPOL, which
            // uses the control-port path, never the netdev rings.
            self.clear_transmit();
            return Ok(consumed);
        }
        if self.pending.is_none() {
            if let Ok(Some(frame)) = self.tx.try_recv() {
                if transmit_admitted(frame.payload(), self.station.mac) {
                    self.pending = Some(PendingTx {
                        frame,
                        deadline: narf_time::Deadline::after_ms(2000),
                        original: None,
                    });
                }
            }
        }
        let Some(pending) = self.pending.as_ref() else {
            return Ok(consumed);
        };
        // Linux brcmf_netdev_start_xmit: cfg80211_classify8021d.
        let priority = narf_drivers_wireless_ath_core::eth::classify8021d(pending.frame.payload());
        let length = pending.frame.payload().len();
        let result = if pending.deadline.expired() {
            Err(Error::Timeout)
        } else {
            self.station.send_data(pending.frame.payload(), priority)
        };
        match result {
            Ok(()) => {
                self.pending = None;
                self.telemetry.transmitted(priority, length);
                // One frame per step: more may wait, and nothing announces them.
                return Ok(consumed + 1);
            }
            Err(Error::Busy) => {}
            Err(error) => {
                self.station.runtime.fail();
                self.station.bssid = None;
                self.clear_transmit();
                return Err(error);
            }
        }
        Ok(consumed)
    }
}
pub struct Device<R: Fullmac> {
    state: Mutex<State<R>>,
    name: String,
    mac: [u8; 6],
    channels: Vec<u32>,
    supplicant: bool,
    mfp_supported: bool,
    sae_offload: bool,
    telemetry: Arc<super::telemetry::Counters>,
    external_ops: IrqSafeSpinLock<alloc::collections::VecDeque<ExternalOp>>,
    /// Desired firmware PMKID list (nl80211 SET/DEL/FLUSH_PMKSA); the
    /// worker and each association reconcile firmware with it.
    pmksa: IrqSafeSpinLock<super::station::pmksa::Cache>,
    ht_capabilities: [Option<[u8; 26]>; 2],
    vht_capabilities: [Option<[u8; 12]>; 2],
    /// Firmware WoWL features (`wiphy->wowlan`), fixed per generation.
    wowl: Option<super::station::wowl::Features>,
    /// nl80211 SET_WOWLAN triggers armed at the next system suspend.
    wowlan: IrqSafeSpinLock<Option<narf_wireless::WowlanConfig>>,
    /// Sync-readable mirror of the station's WoWL-armed state, for the
    /// PCI bus PM shim (the station itself sits behind the async mutex).
    wowl_armed: AtomicBool,
    /// Wake report of the last WoWL resume (`cfg80211_report_wowlan_wakeup`).
    wakeup: IrqSafeSpinLock<Option<super::station::wowl::Wakeup>>,
    up: AtomicBool,
    // Requested PS policy: 0=awake, 1=PM_FAST, 2=terminal failure. The
    // retained worker serializes firmware commands with scan/join/packets.
    power_save: AtomicU8,
    bssid: AtomicU64,
    epoch: AtomicU64,
    closing: AtomicBool,
    /// A firmware roam holds the port closed; carrier loss is not reported
    /// as a disconnect unless the roam fails.
    roaming: AtomicBool,
    publication: IrqSafeSpinLock<()>,
    #[cfg(any(test, feature = "kernel-test"))]
    receive_hook: IrqSafeSpinLock<Option<ReceiveHook>>,
    rx: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    tx: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
    lifecycle: Lifecycle,
}
/// Teardown state of one published shell (one transport generation).
pub(crate) struct Lifecycle {
    /// Set by [`Device::withdraw`]: registrations are gone and the worker
    /// exits; the shell never publishes again.
    withdrawn: AtomicBool,
    /// Held from taking a batch of received frames until all are delivered. If
    /// the station is in use meanwhile, the rest stays here for the next pass.
    receive_turn: Mutex<VecDeque<Received>>,
    /// What the worker sleeps on: the transport's interrupt signal, or one of
    /// its own without a delivered vector. A sender raises it.
    service: IrqSafeSpinLock<Arc<Signal>>,
    /// The worker, while another caller has that turn.
    receive_waiting: IrqSafeSpinLock<Option<Waker>>,
    /// The last step read from the bus, or took as many frames as it may.
    receive_left: AtomicBool,
    /// The last association the operator requested and the firmware
    /// completed; a transport reset replays it on the next generation.
    /// Cleared by a disconnect. Host-supplicant (`External`) associations
    /// are not retained: their keys live in userspace.
    request: IrqSafeSpinLock<Option<AssociateRequest>>,
    /// This generation completed a scan, an association of any kind or an AP
    /// start, whether or not it still stands: its firmware booted and works.
    worked: AtomicBool,
    ap: ap::Host,
    monitor: monitor::Host,
    /// The primary's own `narf_net` registration handle: the typed parent
    /// of a control-only P2P_DEVICE child (`register_control_child`).
    registration: IrqSafeSpinLock<
        Option<narf_capabilities::Cap<narf_net::NetIface, narf_capabilities::Write>>,
    >,
    /// The booted firmware's `cap` lists `p2p` (`BRCMF_FEAT_P2P`).
    p2p: AtomicBool,
}
impl Default for Lifecycle {
    fn default() -> Self {
        Self {
            withdrawn: AtomicBool::new(false),
            receive_turn: Mutex::new(VecDeque::new()),
            service: IrqSafeSpinLock::new(Signal::new()),
            receive_waiting: IrqSafeSpinLock::new(None),
            receive_left: AtomicBool::new(false),
            request: IrqSafeSpinLock::new(None),
            worked: AtomicBool::new(false),
            ap: ap::Host::new(),
            monitor: monitor::Host::new(),
            registration: IrqSafeSpinLock::new(None),
            p2p: AtomicBool::new(false),
        }
    }
}
fn retained_request(request: &AssociateRequest) -> Option<AssociateRequest> {
    use narf_wireless::SecurityConfig;
    let security = match &request.security {
        SecurityConfig::Open => SecurityConfig::Open,
        SecurityConfig::Wpa2 { psk } => SecurityConfig::Wpa2 { psk: *psk },
        SecurityConfig::Wpa3 { password } => SecurityConfig::Wpa3 {
            password: password.clone(),
        },
        SecurityConfig::External(_) => return None,
    };
    Some(AssociateRequest {
        bssid: request.bssid,
        ssid: request.ssid.clone(),
        frequency_mhz: request.frequency_mhz,
        channel: request.channel,
        security,
        ie: request.ie.clone(),
    })
}
impl<R: Fullmac> core::fmt::Debug for Device<R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FullmacDevice")
            .field("name", &self.name)
            .field("mac", &self.mac)
            .finish_non_exhaustive()
    }
}

type PmFuture<'a> = core::pin::Pin<
    alloc::boxed::Box<dyn core::future::Future<Output = Result<(), Error>> + Send + 'a>,
>;
trait Endpoint: Send + Sync {
    fn enqueue(&self, bytes: &[u8]) -> Result<(), ()>;
    fn drain(&self) -> bool;
    fn suspend(&self, wow_allowed: bool) -> PmFuture<'_>;
    fn resume(&self) -> PmFuture<'_>;
    fn wowlan_wakeup(&self) -> Option<super::station::wowl::Wakeup>;
    fn wowl_armed(&self) -> bool {
        false
    }
}
/// System-suspend prepare for the attached PCIe FullMAC owner, if any:
/// Linux `brcmf_cfg80211_suspend` without WoWL (`brcmf_link_down` on a
/// connected station) followed by the bus `suspend` op.
pub async fn suspend_pcie() -> Result<(), Error> {
    suspend_pcie_target(true).await
}
/// Target-aware [`suspend_pcie`]: `wow_allowed` false (S4 freeze/S5)
/// refuses WoWL and takes the cold `brcmf_link_down` path.
pub async fn suspend_pcie_target(wow_allowed: bool) -> Result<(), Error> {
    let active = ACTIVE_PCIE.lock().clone();
    match active {
        Some(active) => active.suspend(wow_allowed).await,
        None => Ok(()),
    }
}
/// The firmware wake report of the attached PCIe owner's last WoWL resume
/// (Linux `cfg80211_report_wowlan_wakeup`; `None` for a NULL report or no
/// WoWL resume). The shared contract has no wake event, so this is a
/// driver accessor.
pub fn last_wowlan_wakeup_pcie() -> Option<super::station::wowl::Wakeup> {
    ACTIVE_PCIE.lock().clone()?.wowlan_wakeup()
}
/// Paired resume for [`suspend_pcie`].
/// Whether the PCIe owner's WoWL is armed (PCI bus PM gating).
pub fn pcie_wowl_armed() -> bool {
    ACTIVE_PCIE
        .lock()
        .clone()
        .is_some_and(|active| active.wowl_armed())
}
pub async fn resume_pcie() -> Result<(), Error> {
    let active = ACTIVE_PCIE.lock().clone();
    match active {
        Some(active) => active.resume().await,
        None => Ok(()),
    }
}
/// System-suspend prepare for the attached SDIO FullMAC owner (CYW43439),
/// if any: Linux `brcmf_cfg80211_suspend` (WoWL armed when configured and
/// offered, else `brcmf_link_down`), then the bus suspend
/// (`brcmf_ops_sdio_suspend` keep-power branch, `sdio_pm.rs`).
pub async fn suspend_sdio() -> Result<(), Error> {
    suspend_sdio_target(true).await
}
/// Target-aware [`suspend_sdio`]: `wow_allowed` false (S4 freeze/S5)
/// refuses WoWL; the bus keep-power suspend still runs, unarmed.
pub async fn suspend_sdio_target(wow_allowed: bool) -> Result<(), Error> {
    let active = ACTIVE_SDIO.lock().clone();
    match active {
        Some(active) => active.suspend(wow_allowed).await,
        None => Ok(()),
    }
}
/// Paired resume for [`suspend_sdio`] (`brcmf_ops_sdio_resume`, then
/// `brcmf_cfg80211_resume` reporting the WoWL wake reason).
pub async fn resume_sdio() -> Result<(), Error> {
    let active = ACTIVE_SDIO.lock().clone();
    match active {
        Some(active) => active.resume().await,
        None => Ok(()),
    }
}
/// The firmware wake report of the attached SDIO owner's last WoWL resume
/// (see [`last_wowlan_wakeup_pcie`]).
pub fn last_wowlan_wakeup_sdio() -> Option<super::station::wowl::Wakeup> {
    ACTIVE_SDIO.lock().clone()?.wowlan_wakeup()
}
static ACTIVE_SDIO: IrqSafeSpinLock<Option<TcbArc<dyn Endpoint>>> = IrqSafeSpinLock::new(None);
static ACTIVE_PCIE: IrqSafeSpinLock<Option<TcbArc<dyn Endpoint>>> = IrqSafeSpinLock::new(None);
fn active_slot(family: Family) -> &'static IrqSafeSpinLock<Option<TcbArc<dyn Endpoint>>> {
    match family {
        Family::Sdio => &ACTIVE_SDIO,
        Family::Pcie => &ACTIVE_PCIE,
    }
}

/// Attach to a platform-owned, already booted FIFO adapter. All firmware
/// initialization succeeds before any netdev, frame rings or worker appears.
/// There is deliberately no SDIO/gSPI auto-probe without a live host driver.
pub async fn attach<T: PacketTransport + 'static>(
    name: &str,
    transport: T,
    clm: &[u8],
) -> Result<TcbArc<Device<Runtime<T>>>, Error> {
    crate::future_heap::build(move || attach_runtime(name, Box::new(Runtime::new(transport)), clm))
        .await
}
/// Common station publication for an already booted, retained firmware runtime.
/// All initialization/key capabilities and authenticated policy checks still run.
pub async fn attach_runtime<R: Fullmac + 'static>(
    name: &str,
    runtime: Box<R>,
    clm: &[u8],
) -> Result<TcbArc<Device<R>>, Error> {
    let slot = active_slot(R::FAMILY);
    if name.is_empty()
        || name.len() > 15
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        || slot.lock().is_some()
        || narf_net::iface::lookup(name).is_some()
        || narf_wireless::registry::list()
            .iter()
            .any(|iface| iface.name() == name)
    {
        return Err(Error::Busy);
    }
    let authority = narf_net::trusted_net_authority()
        .and_then(|cap| cap.derive().ok())
        .ok_or(Error::Unsupported)?;
    narf_wireless::reg::db::ensure_snapshot().map_err(|_| Error::Authority)?;
    let mut station = crate::future_heap::build(move || {
        Station::initialize_live(runtime, clm, Arc::new(super::station::GlobalPolicy))
    })
    .await?;
    let monitor_capable = match crate::future_heap::build(|| {
        crate::brcmfmac::monitor_native::discovery(&mut station.runtime)
    })
    .await
    {
        Ok(capable) => capable,
        Err(Error::Unsupported | Error::Malformed | Error::Firmware(_)) => false,
        Err(error) => return Err(error),
    };
    // No discovery IOCTL is issued for a family that does not advertise AP.
    let ap_capable = if !R::PRIMARY_AP {
        false
    } else if R::FAMILY == Family::Sdio {
        match crate::future_heap::build(|| super::sdio_ap_discovery::discover(&mut station.runtime))
            .await
        {
            Ok(capable) => capable,
            Err(Error::Unsupported | Error::Malformed | Error::Firmware(_)) => false,
            Err(error) => return Err(error),
        }
    } else {
        station
            .runtime
            .ap_source()
            .is_some_and(|source| source.current().is_ok())
    };
    let vif =
        crate::future_heap::build(|| vif::discover(&mut station.runtime, station.mac)).await?;
    let p2p_firmware = vif.as_ref().is_some_and(|owner| owner.features().p2p);
    let wake = station.runtime.wake_source();
    let telemetry = Arc::new(super::telemetry::Counters::default());
    let (rx_producer, rx_consumer) = narf_ipc::channel();
    let (tx_producer, tx_consumer) = narf_ipc::channel();
    let device = TcbArc::new(Device {
        name: name.into(),
        mac: station.mac,
        channels: station.channels.iter().map(|&ch| u32::from(ch)).collect(),
        supplicant: station.supplicant,
        mfp_supported: station.supports_management_protection(),
        sae_offload: station.supports_sae_offload(),
        telemetry: telemetry.clone(),
        external_ops: IrqSafeSpinLock::new(Default::default()),
        pmksa: IrqSafeSpinLock::new(Default::default()),
        ht_capabilities: station.ht_capabilities(),
        vht_capabilities: station.vht_capabilities(),
        wowl: station.wowl(),
        wowlan: IrqSafeSpinLock::new(None),
        wowl_armed: AtomicBool::new(false),
        wakeup: IrqSafeSpinLock::new(None),
        state: Mutex::new(State {
            station,
            rx: rx_producer,
            tx: tx_consumer,
            pending: None,
            telemetry,
            ap: None,
            ap_data_generation: 0,
            ap_epoch_changed: false,
            monitor: None,
            vif,
            secondaries: Vec::new(),
            p2p: None,
        }),
        up: AtomicBool::new(false),
        power_save: AtomicU8::new(0),
        bssid: AtomicU64::new(0),
        roaming: AtomicBool::new(false),
        epoch: AtomicU64::new(0),
        closing: AtomicBool::new(false),
        publication: IrqSafeSpinLock::new(()),
        #[cfg(any(test, feature = "kernel-test"))]
        receive_hook: IrqSafeSpinLock::new(None),
        rx: IrqSafeSpinLock::new(Some(rx_consumer)),
        tx: IrqSafeSpinLock::new(Some(tx_producer)),
        lifecycle: Lifecycle::default(),
    });
    device.lifecycle.p2p.store(p2p_firmware, Ordering::Release);
    {
        let mut active = slot.lock();
        // Firmware setup awaited bus transactions. Another driver may have
        // claimed this name in that interval; never replace its netdev.
        if active.is_some()
            || narf_net::iface::lookup(name).is_some()
            || narf_wireless::registry::list()
                .iter()
                .any(|iface| iface.name() == name)
        {
            return Err(Error::Busy);
        }
        // Registration may reject a revoked authority or duplicate name.
        // Fail before publishing ACTIVE, a kernel netdev, or any worker.
        let registration = narf_net::registry()
            .register(&authority, Registered(device.clone()))
            .map_err(|error| match error {
                narf_net::RegisterError::DuplicateName => Error::Busy,
                narf_net::RegisterError::AuthorityRevoked => Error::Unsupported,
            })?;
        *device.lifecycle.registration.lock() = Some(registration);
        *active = Some(device.clone());
    }
    vif::register_primary(&device);
    let send = match R::FAMILY {
        Family::Sdio => send_sdio as fn(&[u8], narf_net::TxMeta) -> Result<(), ()>,
        Family::Pcie => send_pcie,
    };
    narf_net::iface::register(name, device.mac, send);
    *device.lifecycle.ap.identity.lock() = narf_net::iface::lookup(name);
    device
        .lifecycle
        .ap
        .capable
        .store(ap_capable, Ordering::Release);
    let monitor_bound = narf_net::iface::lookup(name).is_some_and(|receiver| {
        narf_net::iface::set_open_stop_target(&receiver, device.monitor_target())
    });
    device
        .lifecycle
        .monitor
        .capable
        .store(monitor_capable && monitor_bound, Ordering::Release);
    narf_net::iface::set_link_state(name, false);
    narf_net::iface::install_rx_drain(drain);
    narf_wireless::registry::register(device.clone());
    let worker = device.clone();
    crate::brcmfmac::irq::spawn_service(
        wake.as_ref().map(|(signal, _)| signal.as_ref()),
        crate::future_heap::build(move || async move {
            worker.receive_worker().await;
        }),
    );
    Ok(device)
}

impl<R: Fullmac + 'static> Device<R> {
    /// Wake report of this shell's last WoWL resume (see
    /// [`last_wowlan_wakeup_pcie`]).
    pub fn last_wowlan_wakeup(&self) -> Option<super::station::wowl::Wakeup> {
        *self.wakeup.lock()
    }
    /// Interface name of this shell.
    pub fn interface_name(&self) -> &str {
        &self.name
    }
    /// The transport generation is terminal and needs a reset. `false`
    /// while another path holds the station mutex.
    pub fn transport_failed(&self) -> bool {
        self.state
            .try_lock()
            .is_some_and(|state| state.station.runtime.transport_failed())
    }
    /// Whether [`Self::withdraw`] has run.
    pub fn withdrawn(&self) -> bool {
        self.lifecycle.withdrawn.load(Ordering::Acquire)
    }
    /// Linux `brcmf_detach` for this shell: close host admission, drop the
    /// carrier and withdraw the wireless, network-registry and kernel
    /// netdev publications. The netdev is retired, not unregistered
    /// (`narf_net::iface::retire_for_rebind`), so a later generation of the
    /// same function reclaims its name, ifindex and configuration. The
    /// receive worker exits at its next iteration. The transport itself is
    /// stopped by [`Self::teardown`].
    pub fn withdraw(self: &TcbArc<Self>) {
        if self.lifecycle.withdrawn.swap(true, Ordering::AcqRel) {
            return;
        }
        self.lifecycle.ap.retire();
        self.lifecycle.monitor.close();
        self.close_host();
        {
            let mut active = active_slot(R::FAMILY).lock();
            let this = TcbArc::as_ptr(self) as *const ();
            if active
                .as_ref()
                .is_some_and(|owner| TcbArc::as_ptr(owner) as *const () == this)
            {
                *active = None;
            }
        }
        // brcmf_detach removes every secondary interface first.
        vif::withdraw_family(R::FAMILY);
        narf_wireless::registry::unregister(&self.name);
        narf_net::registry().unregister(&self.name);
        narf_net::iface::retire_for_rebind(&self.name);
    }
    /// Withdraw the shell, then stop and release the transport generation
    /// under the station mutex (Linux `brcmf_pcie_remove`: `brcmf_detach`,
    /// release IRQ, then the ring/scratch buffers). Returns true only when
    /// the confirmed stop proved every published mapping reclaimable and
    /// they were freed; otherwise they stay pinned.
    pub async fn teardown(self: &TcbArc<Self>) -> bool {
        self.withdraw();
        let mut state = self.state.lock().await;
        state.clear_transmit();
        if let Some(ap) = state.ap.as_mut() {
            ap.fail();
        }
        if let Some(monitor) = state.monitor.as_ref() {
            monitor.retire();
        }
        state.station.bssid = None;
        let proof = state.station.runtime.stop_transport().await.is_ok();
        let released = state.station.runtime.release_transport();
        self.power_save.store(2, Ordering::Release);
        proof && released
    }
    fn link(&self, peer: Option<[u8; 6]>) {
        let _publication = self.publication.lock();
        self.publish_link(peer);
    }
    fn clear_rx(&self) {
        if let Some(rx) = self.rx.lock().as_mut() {
            for _ in 0..RX_RING_N {
                if !matches!(rx.try_recv(), Ok(Some(_))) {
                    break;
                }
            }
        }
    }
    fn advance_epoch(&self) -> bool {
        self.epoch
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |e| e.checked_add(1))
            .is_ok()
    }
    fn close_host(&self) -> u64 {
        let _publication = self.publication.lock();
        self.closing.store(true, Ordering::Release);
        self.advance_epoch();
        self.publish_link(None);
        self.clear_rx();
        self.epoch.load(Ordering::Acquire)
    }
    fn publish_link(&self, peer: Option<[u8; 6]>) {
        let peer = peer.filter(|_| {
            !self.closing.load(Ordering::Acquire) && self.epoch.load(Ordering::Acquire) != u64::MAX
        });
        let mut packed = [0; 8];
        if let Some(peer) = peer {
            packed[..6].copy_from_slice(&peer);
            packed[7] = 1;
        }
        if self
            .bssid
            .swap(u64::from_le_bytes(packed), Ordering::AcqRel)
            != u64::from_le_bytes(packed)
            && !self.advance_epoch()
        {
            self.closing.store(true, Ordering::Release);
            self.bssid.store(0, Ordering::Release);
        }
        let up = peer.is_some() && !self.closing.load(Ordering::Acquire);
        let was_up = self.up.swap(up, Ordering::AcqRel);
        // Physical carrier preserves operator-controlled IFF_UP and never
        // invokes an administrative open/stop hook under retained locks.
        narf_net::iface::set_link_metadata(&self.name, up, None, None);
        if was_up && !up {
            self.clear_rx();
            if self.ap_mode() == 2 && !self.roaming.load(Ordering::Acquire) {
                narf_wireless::nl80211::notify_disconnect(&self.name, 1, false);
            }
        }
    }

    /// Frames delivered from the runtime per `step` (Linux
    /// `NAPI_POLL_WEIGHT`; Linux errors on any weight above 64 since commit
    /// `82dc3c63`, so never raise this). A closing step delivers nothing and
    /// discards the whole bounded queue instead.
    const RX_STEP_BUDGET: usize = 64;

    fn step(&self) -> Vec<Received> {
        if matches!(self.ap_mode(), 3 | 6) {
            return Vec::new();
        }
        let Some(mut state) = self.state.try_lock() else {
            return Vec::new();
        };
        if self.closing.load(Ordering::Acquire) {
            if state.station.poll().is_err() {
                self.power_save.store(2, Ordering::Release);
            }
            state.clear_transmit();
            while state.station.runtime.pop_data().is_some() {}
            self.link(None);
            return Vec::new();
        }
        let result = {
            let _publication = self.publication.lock();
            if self.closing.load(Ordering::Acquire) {
                state.clear_transmit();
                state.station.poll()
            } else {
                state.progress()
            }
        };
        let roaming = state.station.roam_pending().is_some();
        if self.roaming.swap(roaming, Ordering::AcqRel) && !roaming && state.station.bssid.is_none()
        {
            // The firmware roam failed after its carrier loss was withheld.
            narf_wireless::nl80211::notify_disconnect(&self.name, 1, false);
        }
        let Ok(consumed) = result else {
            self.power_save.store(2, Ordering::Release);
            self.link(None);
            return Vec::new();
        };
        self.lifecycle
            .receive_left
            .store(consumed != 0, Ordering::Release);
        self.link(state.station.bssid);
        let Some(peer) = state.station.bssid else {
            return Vec::new();
        };
        let epoch = self.epoch.load(Ordering::Acquire);
        let mut output = Vec::new();
        let mut more = true;
        for _ in 0..Self::RX_STEP_BUDGET {
            if state.station.check_connection_policy().is_err() {
                state.clear_transmit();
                self.power_save.store(2, Ordering::Release);
                self.link(None);
                return Vec::new();
            }
            let Some(bytes) = state.station.runtime.pop_data() else {
                more = false;
                break;
            };
            if state.station.external_port().is_some() && eapol_admitted(&bytes, self.mac, peer) {
                output.push(Received {
                    epoch,
                    peer,
                    bytes,
                    control: true,
                    queued: false,
                });
                continue;
            }
            if !self.up.load(Ordering::Acquire)
                || state.station.external_port() == Some(false)
                || !receive_admitted(&bytes)
            {
                continue;
            }
            output.push(Received {
                epoch,
                peer,
                bytes,
                control: false,
                queued: false,
            });
        }
        if more {
            self.lifecycle.receive_left.store(true, Ordering::Release);
        }
        output
    }
    fn current_receive(&self, state: &mut State<R>, received: &Received) -> bool {
        if self.closing.load(Ordering::Acquire)
            || !self.up.load(Ordering::Acquire)
            || self.epoch.load(Ordering::Acquire) != received.epoch
            || state.station.bssid != Some(received.peer)
        {
            return false;
        }
        // Reinvoke the retained native source/bus owner and consume current
        // bounded link/key events after allocation and again before callback.
        // A cached policy/peer alone cannot authorize a later publication.
        // With a whole step of frames queued already, leave the rest on the
        // bus: polls for each frame would read far more than the queue holds.
        // The same goes for the smaller queue of the secondary interfaces.
        // The next step polls whatever they hold, before it takes any frame.
        let runtime = &state.station.runtime;
        let full = runtime.data_pending() >= Self::RX_STEP_BUDGET
            || runtime.vif_data_pending() > crate::brcmfmac::vif_demux::DATA_POLL_LIMIT;
        if !full && state.station.poll().is_err()
            || state.station.bssid != Some(received.peer)
            || state.station.check_connection_policy().is_err()
            || state.station.channel_width_mhz().is_none()
        {
            state.clear_transmit();
            self.power_save.store(2, Ordering::Release);
            self.publish_link(None);
            return false;
        }
        true
    }
    /// Put a frame in the netdev ring and say whether the stack may have it.
    /// Only the station can tell, so there is no answer while it is in use.
    fn publish_received(&self, received: &mut Received) -> Option<bool> {
        if !received.queued {
            let frame =
                narf_io::alloc_staging(received.bytes.len(), narf_lib::id::DomainId::DRIVER_0)
                    .ok()
                    .map(|buffer| {
                        let mut frame = Frame::new(buffer, received.bytes.len() as u32);
                        frame.payload_mut().copy_from_slice(&received.bytes);
                        frame
                    });
            #[cfg(any(test, feature = "kernel-test"))]
            self.receive_hook(ReceivePoint::AfterFrameAllocation);
            let mut state = self.state.try_lock()?;
            let _publication = self.publication.lock();
            if !self.current_receive(&mut state, received) {
                return Some(false);
            }
            if let Some(frame) = frame {
                let _ = state.rx.try_send(frame);
            }
            received.queued = true;
        }
        #[cfg(any(test, feature = "kernel-test"))]
        self.receive_hook(ReceivePoint::BeforeCallback);
        let mut state = self.state.try_lock()?;
        let _publication = self.publication.lock();
        Some(self.current_receive(&mut state, received))
    }
    #[cfg(any(test, feature = "kernel-test"))]
    fn receive_hook(&self, point: ReceivePoint) {
        let hook = self.receive_hook.lock().clone();
        if let Some(hook) = hook {
            hook(point);
        }
    }
    /// Deliver a batch in order; true if it delivered any. What it leaves could
    /// not be checked, because the station is in use, and stays current.
    fn deliver(&self, batch: &mut VecDeque<Received>) -> bool {
        let mut progress = false;
        while let Some(mut frame) = batch.pop_front() {
            if frame.control {
                if !self.deliver_control(&frame) {
                    batch.push_front(frame);
                    break;
                }
                progress = true;
                continue;
            }
            match self.publish_received(&mut frame) {
                Some(true) => {}
                Some(false) => {
                    batch.clear();
                    break;
                }
                None => {
                    batch.push_front(frame);
                    break;
                }
            }
            self.telemetry.received(
                narf_drivers_wireless_ath_core::eth::classify8021d(&frame.bytes),
                frame.bytes.len(),
            );
            // No state/publication/ring guard survives the final admission.
            narf_net::iface::on_rx_frame_from(&self.name, &mut frame.bytes);
            progress = true;
        }
        progress
    }
    #[cfg(any(test, feature = "kernel-test"))]
    fn deliver_received(&self, frames: Vec<Received>) -> bool {
        self.deliver(&mut VecDeque::from(frames))
    }

    /// `cfg80211_rx_control_port` for the current host-supplicant peer, or
    /// the netdev when the owner did not request control port over nl80211.
    /// False while the station is in use: the frame has to be tried again.
    fn deliver_control(&self, received: &Received) -> bool {
        let authorized = {
            let Some(state) = self.state.try_lock() else {
                return false;
            };
            if self.epoch.load(Ordering::Acquire) != received.epoch
                || state.station.bssid != Some(received.peer)
            {
                return true;
            }
            state.station.external_port() == Some(true)
        };
        if narf_wireless::nl80211::control_port_over_nl80211(&self.name) {
            narf_wireless::nl80211::rx_control_port(
                &self.name,
                received.peer,
                0x888e,
                &received.bytes[14..],
                !authorized,
            );
        } else {
            let mut bytes = received.bytes.clone();
            narf_net::iface::on_rx_frame_from(&self.name, &mut bytes);
        }
        true
    }

    /// Apply queued host-supplicant key/port operations in order.
    async fn apply_external(&self) {
        if self.external_ops.lock().is_empty() {
            return;
        }
        let Some(mut state) = self.state.try_lock() else {
            return;
        };
        loop {
            let Some(op) = self.external_ops.lock().pop_front() else {
                break;
            };
            let result = match op {
                ExternalOp::Key(key) => {
                    state
                        .station
                        .install_key(
                            key.idx,
                            key.pairwise,
                            key.peer,
                            key.cipher,
                            &key.key,
                            &key.seq,
                        )
                        .await
                }
                ExternalOp::DeleteKey(index) => state.station.delete_key(index).await,
                ExternalOp::Authorize(peer, authorized) => {
                    state.station.authorize_port(peer, authorized)
                }
                ExternalOp::Rekey(keyinfo) => state.station.set_rekey_data(&keyinfo).await,
            };
            if let Err(error) = result {
                self.external_ops.lock().clear();
                state.clear_transmit();
                if state.station.bssid.is_none() {
                    self.link(None);
                }
                narf_console::klog!(
                    "{}: FullMAC host-supplicant operation failed: {:?}\n",
                    self.name,
                    error
                );
                break;
            }
        }
    }

    async fn apply_power_save(&self) {
        let policy = self.power_save.load(Ordering::Acquire);
        if policy > 1 {
            return;
        }
        let Some(mut state) = self.state.try_lock() else {
            return;
        };
        if state.station.power_save() == (policy == 1) {
            return;
        }
        if let Err(error) = state.station.set_power_save(policy == 1).await {
            self.power_save.store(2, Ordering::Release);
            state.clear_transmit();
            self.link(None);
            narf_console::klog!(
                "{}: FullMAC power-save transition failed: {:?}\n",
                self.name,
                error
            );
        } else if state.station.bssid.is_none() {
            // A concurrent disconnect closes host admission before waiting
            // for this mutex. A PS receipt has no authority to reopen it
            // using the station's earlier peer; it may only publish loss.
            self.link(None);
        }
    }

    async fn apply_pmksa(&self) {
        let desired = self.pmksa.lock().clone();
        let Some(mut state) = self.state.try_lock() else {
            return;
        };
        if state.station.programmed_pmksa() == Some(&desired) {
            return;
        }
        if let Err(error) = state.station.sync_pmksa(&desired).await {
            if state.station.bssid.is_none() {
                self.link(None);
            }
            narf_console::klog!(
                "{}: FullMAC pmkid_info update failed: {:?}\n",
                self.name,
                error
            );
        }
    }

    /// Confirm a pending firmware roam and report `cfg80211_roamed`.
    async fn apply_roam(&self) {
        let Some(mut state) = self.state.try_lock() else {
            return;
        };
        if state.station.roam_pending().is_none() {
            return;
        }
        match state.station.complete_roam().await {
            Ok(Some(roamed)) => {
                state.clear_transmit();
                self.link(state.station.bssid);
                self.roaming.store(false, Ordering::Release);
                narf_wireless::nl80211::notify_roamed(
                    &self.name,
                    roamed.bssid,
                    roamed.frequency_mhz,
                    &roamed.request_ies,
                    &roamed.response_ies,
                );
            }
            Ok(None) => {}
            Err(error) => {
                state.clear_transmit();
                self.power_save.store(2, Ordering::Release);
                self.link(None);
                narf_console::klog!("{}: FullMAC firmware roam failed: {:?}\n", self.name, error);
            }
        }
    }

    /// Per-AC host queue/traffic counters (VO, VI, BE, BK).
    pub fn ac_statistics(&self) -> [super::telemetry::AcStats; 4] {
        self.telemetry.snapshot()
    }

    /// Platform roaming policy (Linux brcmfmac `roamoff`): enable or
    /// disable the firmware roaming engine while disconnected.
    pub async fn set_firmware_roaming(&self, enabled: bool) -> Result<(), WirelessError> {
        if self.ap_mode() != 2 {
            return Err(WirelessError::NotSupported);
        }
        let mut state = self.state.lock().await;
        state
            .station
            .set_firmware_roaming(enabled)
            .await
            .map_err(wireless_error)
    }

    /// One step and its delivery; true if it delivered frames. `None` while
    /// another caller is at it: a socket wait pumps receive too, also on
    /// another CPU than the worker, and a later batch must not overtake an
    /// earlier one.
    fn receive_pass(&self) -> Option<bool> {
        let mut batch = self.lifecycle.receive_turn.try_lock()?;
        // What the last pass left goes first. Until it is gone, no step takes more.
        let mut delivered = self.deliver(&mut batch);
        if batch.is_empty() {
            batch.extend(self.step());
            delivered |= self.deliver(&mut batch);
        }
        if !batch.is_empty() {
            // Try again at once if the station is free by now. While it is not,
            // the worker's fallback timer tries again.
            if let Some((signal, _)) = self
                .state
                .try_lock()
                .and_then(|state| state.station.runtime.wake_source())
            {
                signal.raise();
            }
        }
        drop(batch);
        let waiting = self.lifecycle.receive_waiting.lock().take();
        if let Some(worker) = waiting {
            worker.wake();
        }
        Some(delivered)
    }

    /// Wait until no caller delivers received frames. Each frame of a delivery
    /// needs the station, so the worker stays off its lock until then.
    async fn receive_free(&self) {
        core::future::poll_fn(|cx| {
            if !self.lifecycle.receive_turn.is_locked() {
                return Poll::Ready(());
            }
            *self.lifecycle.receive_waiting.lock() = Some(cx.waker().clone());
            // `receive_pass` wakes after it gave up the turn: it finds the waker,
            // or the turn is free here.
            if self.lifecycle.receive_turn.is_locked() {
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        })
        .await;
    }

    async fn receive_worker(self: TcbArc<Self>) {
        let mut wake = None;
        while !self.withdrawn() {
            // A transport generation may rebind its vector; re-read the wake
            // source whenever the state is uncontended. The count is sampled
            // before service so a vector raised during service re-runs it.
            if let Some(state) = self.state.try_lock() {
                wake = state.station.runtime.wake_source();
            }
            let signal = {
                let mut service = self.lifecycle.service.lock();
                if let Some((interrupt, _)) = &wake {
                    *service = interrupt.clone();
                }
                service.clone()
            };
            let seen = signal.count();
            let mut left = false;
            if self.ap_mode() == 6 {
                self.monitor_worker().await;
            } else if self.ap_mode() == 3 {
                self.ap_worker().await;
                self.ap_drain();
                // Primary AP + secondary STA is Linux combo0; the secondary
                // keeps its own ifidx data and bsscfg events.
                self.vif_worker().await;
            } else {
                let Some(delivered) = self.receive_pass() else {
                    // Another caller has the turn. Work on what it leaves after it.
                    self.receive_free().await;
                    continue;
                };
                self.apply_roam().await;
                self.apply_external().await;
                self.apply_power_save().await;
                self.apply_pmksa().await;
                self.vif_worker().await;
                left = self.lifecycle.receive_left.swap(false, Ordering::AcqRel) || delivered;
            }
            if left {
                // Nothing raises a new interrupt for what a step leaves on the
                // bus or in the queue. An idle bus ends this.
                narf_scheduler::yield_now().await;
                continue;
            }
            // brcmf_pcie_isr_thread wakes msgbuf service; the timer is a
            // missed-edge backstop (or the poll without MSI).
            let delivered = wake.as_ref().is_some_and(|(_, delivered)| *delivered);
            let ms = crate::brcmfmac::irq::fallback_ms(delivered);
            let fallback = core::pin::pin!(narf_time::sleep_cycles(narf_time::wall::ns_to_cycles(
                ms * 1_000_000
            )));
            signal.wait(seen, fallback).await;
        }
    }
}
impl<R: Fullmac + 'static> Endpoint for Device<R> {
    fn enqueue(&self, bytes: &[u8]) -> Result<(), ()> {
        if self.ap_mode() == 6 {
            return Err(());
        }
        if !self.up.load(Ordering::Acquire)
            || if self.ap_mode() == 3 {
                !ap::ethernet(bytes)
            } else {
                !transmit_admitted(bytes, self.mac)
            }
        {
            return Err(());
        }
        let epoch = self.epoch.load(Ordering::Acquire);
        let buffer = narf_io::alloc_staging(bytes.len(), narf_lib::id::DomainId::DRIVER_0)
            .map_err(|_| ())?;
        let mut frame = Frame::new(buffer, bytes.len() as u32);
        frame.payload_mut().copy_from_slice(bytes);
        {
            let _publication = self.publication.lock();
            if self.closing.load(Ordering::Acquire)
                || !self.up.load(Ordering::Acquire)
                || self.epoch.load(Ordering::Acquire) != epoch
            {
                return Err(());
            }
            self.tx
                .lock()
                .as_mut()
                .ok_or(())?
                .try_send(frame)
                .map_err(|_| ())?;
        }
        // brcmf_netdev_start_xmit queues to the bus at once; here the worker does.
        let signal = self.lifecycle.service.lock().clone();
        signal.raise();
        Ok(())
    }
    fn drain(&self) -> bool {
        if self.ap_mode() == 6 {
            self.monitor_drain()
        } else if self.ap_mode() == 3 {
            self.ap_drain()
        } else {
            self.receive_pass().unwrap_or(false)
        }
    }
    fn suspend(&self, wow_allowed: bool) -> PmFuture<'_> {
        alloc::boxed::Box::pin(async move {
            if self.ap_mode() == 6 {
                return self.monitor_suspend().await;
            }
            if self.ap_mode() == 3 {
                self.ap_carrier(false);
                let mut state = self.state.lock().await;
                state.clear_transmit();
                let State { station, ap, .. } = &mut *state;
                if let Some(session) = ap.as_mut() {
                    if let Err(error) = session.stop(station, true).await {
                        station.runtime.fail();
                        let _ = station.runtime.stop_transport().await;
                        return Err(error);
                    }
                }
                *ap = None;
                self.ap_retire_staging();
                return station.runtime.suspend_transport().await;
            }
            // brcmf_cfg80211_suspend with a cfg80211_wowlan: configure WoWL
            // and keep the association; a refused programming falls back
            // to the no-WoWL path below (Linux ignores those errors).
            // Freeze never arms WoWL: cold link-down below.
            let wowlan = if wow_allowed {
                self.wowlan.lock().clone()
            } else {
                None
            };
            // An rfkill-blocked radio must not arm WoWL: fall through
            // to the ordinary suspend below.
            if let Some(config) = wowlan.filter(|_| {
                self.wowl.is_some()
                    && narf_wireless::rfkill::wowlan_arm_allowed(WirelessNetIface::wiphy_id(self))
            }) {
                let mut state = self.state.lock().await;
                state.clear_transmit();
                if state.station.wowl_suspend(&config).await.is_ok() {
                    let result = state.station.runtime.suspend_transport().await;
                    if result.is_err() {
                        // The transport stays UP; undo WoWL for the unwind.
                        let _ = state.station.wowl_resume().await;
                    } else {
                        self.wowl_armed.store(true, Ordering::Release);
                    }
                    return result;
                }
            }
            let connected = self.state.lock().await.station.bssid.is_some();
            if connected {
                let _ = WirelessNetIface::disassociate(self).await;
            }
            let mut state = self.state.lock().await;
            state.clear_transmit();
            state.station.runtime.suspend_transport().await
        })
    }
    fn wowlan_wakeup(&self) -> Option<super::station::wowl::Wakeup> {
        self.last_wowlan_wakeup()
    }
    fn wowl_armed(&self) -> bool {
        self.wowl_armed.load(Ordering::Acquire)
    }
    fn resume(&self) -> PmFuture<'_> {
        alloc::boxed::Box::pin(async move {
            let mut state = self.state.lock().await;
            let result = state.station.runtime.resume_transport().await;
            if result.is_err() {
                self.power_save.store(2, Ordering::Release);
                self.link(None);
                return result;
            }
            self.wowl_armed.store(false, Ordering::Release);
            if state.station.wowl_armed() {
                // brcmf_cfg80211_resume: report and clear the wake reason.
                match state.station.wowl_resume().await {
                    Ok(wakeup) => {
                        *self.wakeup.lock() = wakeup;
                        // cfg80211_report_wowlan_wakeup (None = NULL).
                        narf_wireless::nl80211::report_wowlan_wakeup(
                            &self.name,
                            wakeup.map(|w| w.cfg80211()).as_ref(),
                        );
                    }
                    Err(error) => {
                        *self.wakeup.lock() = None;
                        narf_console::klog!("{}: FullMAC WoWL resume: {:?}\n", self.name, error);
                    }
                }
            }
            result
        })
    }
}
fn send_sdio(bytes: &[u8], _: narf_net::TxMeta) -> Result<(), ()> {
    let active = ACTIVE_SDIO.lock().clone().ok_or(())?;
    active.enqueue(bytes)
}
fn send_pcie(bytes: &[u8], _: narf_net::TxMeta) -> Result<(), ()> {
    let active = ACTIVE_PCIE.lock().clone().ok_or(())?;
    active.enqueue(bytes)
}
fn drain() -> bool {
    let owners = [ACTIVE_SDIO.lock().clone(), ACTIVE_PCIE.lock().clone()];
    let mut progress = false;
    for owner in owners.into_iter().flatten() {
        progress |= owner.drain();
    }
    progress
}

impl<R: Fullmac + 'static> Interface for Device<R> {
    fn name(&self) -> &str {
        &self.name
    }
    fn mac(&self) -> [u8; 6] {
        self.mac
    }
    fn mtu(&self) -> u32 {
        1500
    }
    fn link_up(&self) -> bool {
        self.up.load(Ordering::Acquire)
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        &self.rx
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.tx
    }
}
#[async_trait::async_trait]
impl<R: Fullmac + 'static> WirelessNetIface for Device<R> {
    fn supports_ap(&self) -> bool {
        self.ap_capable()
    }
    fn supports_ap_userspace_mlme(&self) -> bool {
        false
    }
    fn supports_ap_authenticator(&self) -> bool {
        self.ap_capable()
    }
    fn ap_sme_capabilities(&self) -> Option<u32> {
        self.ap_capable().then_some(0)
    }
    fn max_ap_assoc_sta(&self) -> u32 {
        if self.ap_capable() {
            8
        } else {
            0
        }
    }
    fn validate_monitor_flags(&self, flags: u32) -> Result<(), WirelessError> {
        if self.monitor_capable() && flags == 0 {
            Ok(())
        } else {
            Err(WirelessError::NotSupported)
        }
    }
    fn set_monitor_channel(
        &self,
        channel: narf_wireless::monitor::Channel,
    ) -> Result<(), WirelessError> {
        self.monitor_channel(channel)
    }
    fn current_iftype(&self) -> u32 {
        self.ap_mode()
    }
    /// Advertised with the per-bsscfg STA/AP role owners and a firmware
    /// `cap` set that admits one more interface.
    fn supports_virtual_interfaces(&self) -> bool {
        VIF_ROLES && self.vif_composable()
    }
    /// The firmware-reported STA/AP combinations (`brcmf_setup_ifmodes`).
    fn interface_combinations(&self) -> Vec<narf_wireless::InterfaceCombination> {
        if !VIF_ROLES {
            return Vec::new();
        }
        self.vif_combinations()
    }
    fn new_virtual_interface(
        &self,
        name: &str,
        iftype: u32,
        mac: Option<[u8; 6]>,
    ) -> Result<TcbArc<dyn WirelessNetIface>, WirelessError> {
        if !VIF_ROLES {
            return Err(WirelessError::NotSupported);
        }
        Ok(self.vif_new(name, iftype, mac)? as TcbArc<dyn WirelessNetIface>)
    }
    /// Only P2P_DEVICE (10) is a control-only WDEV (`interface_p2p.rs`);
    /// STA/AP/P2P_CLIENT/P2P_GO stay on `new_virtual_interface`.
    fn async_control_interfaces(&self) -> bool {
        self.p2p_device_enabled()
    }
    fn async_control_iftypes(&self) -> u32 {
        1 << 10
    }
    async fn new_control_interface_async(
        &self,
        authority: &narf_wireless::ap_control::RadioControlAuthority,
        name: &str,
        iftype: u32,
        mac: Option<[u8; 6]>,
    ) -> Result<TcbArc<dyn WirelessNetIface>, WirelessError> {
        if iftype != 10 || !self.p2p_device_enabled() {
            return Err(WirelessError::NotSupported);
        }
        vif::p2p_device_create(self, authority, name, mac).await
    }
    /// The P2P_DEVICE parent's radio control shares the AP serialization
    /// lease: one firmware command owner serves both.
    fn radio_control_generation(&self) -> Option<core::num::NonZeroU64> {
        if !self.p2p_device_enabled() {
            return None;
        }
        if self.ap_capable() {
            self.ap_generation()
        } else {
            core::num::NonZeroU64::new(1).filter(|_| !self.withdrawn())
        }
    }
    fn reserve_radio_control(
        &self,
    ) -> Result<Option<Arc<dyn narf_wireless::ap_control::ApControlReservation>>, WirelessError>
    {
        if !self.p2p_device_enabled() {
            return Ok(None);
        }
        self.lifecycle.ap.control.try_reserve().map(Some)
    }
    fn set_iftype(&self, mode: u32) -> Result<(), WirelessError> {
        self.ap_set_mode(mode)
    }
    fn ap_control_generation(&self) -> Option<core::num::NonZeroU64> {
        self.ap_generation()
    }
    fn reserve_ap_control(
        &self,
    ) -> Result<Option<Arc<dyn narf_wireless::ap_control::ApControlReservation>>, WirelessError>
    {
        if !self.ap_capable() {
            return Err(WirelessError::NotSupported);
        }
        self.lifecycle.ap.control.try_reserve().map(Some)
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
    }
    async fn stop_ap_async(
        &self,
        authority: &narf_wireless::ap_control::ApControlAuthority,
    ) -> Result<(), WirelessError> {
        self.ap_control(authority, ap::Operation::Stop)
            .await
            .map(|_| ())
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
    }
    async fn set_station_async(
        &self,
        authority: &narf_wireless::ap_control::ApControlAuthority,
        station: narf_wireless::StationConfig,
    ) -> Result<(), WirelessError> {
        self.ap_control(authority, ap::Operation::Set(station))
            .await
            .map(|_| ())
    }
    async fn del_station_async(
        &self,
        authority: &narf_wireless::ap_control::ApControlAuthority,
        peer: Option<[u8; 6]>,
        reason: u16,
    ) -> Result<(), WirelessError> {
        self.ap_control(authority, ap::Operation::Delete(peer, reason))
            .await
            .map(|_| ())
    }
    async fn add_key_ap_async(
        &self,
        authority: &narf_wireless::ap_control::ApControlAuthority,
        key: narf_wireless::OwnedKey,
    ) -> Result<(), i32> {
        self.ap_control(authority, ap::Operation::Key(key))
            .await
            .map(|_| ())
            .map_err(ap::errno)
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
            .map_err(ap::errno)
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
            ap::Operation::DefaultKey(index, (unicast, multicast, management, beacon)),
        )
        .await
        .map(|_| ())
        .map_err(ap::errno)
    }
    async fn tx_control_port_ap_async(
        &self,
        authority: &narf_wireless::ap_control::ApControlAuthority,
        request: narf_wireless::ControlPortTxRequest,
    ) -> Result<bool, i32> {
        self.ap_control(authority, ap::Operation::Control(request))
            .await
            .map_err(ap::errno)
    }
    fn phy_capabilities(&self, band: u32) -> Option<narf_wireless::iface::PhyCapabilities> {
        if !self
            .channels
            .iter()
            .any(|channel| band == 2400 && *channel <= 14 || band == 5000 && *channel > 14)
        {
            return None;
        }
        Some(narf_wireless::iface::PhyCapabilities {
            ht: self.ht_capabilities[usize::from(band == 5000)]?,
            vht: self.vht_capabilities[usize::from(band == 5000)],
        })
    }
    fn cipher_suites(&self) -> &'static [u32] {
        if self.mfp_supported {
            &[
                narf_wireless::CIPHER_SUITE_CCMP,
                narf_wireless::CIPHER_SUITE_AES_CMAC,
            ]
        } else if self.supplicant {
            &[narf_wireless::CIPHER_SUITE_CCMP]
        } else {
            &[]
        }
    }
    fn power_save_default(&self) -> Option<bool> {
        Some(false)
    }

    fn set_power_save(&self, enabled: bool) -> Result<(), i32> {
        if self.ap_mode() != 2 {
            return Err(95);
        }
        // The synchronous control plane accepts a desired policy, like the
        // ath11k control worker. Coalesce changes while an IOCTL is in flight;
        // never overwrite terminal failure with a new request.
        self.power_save
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |old| {
                (old < 2).then_some(u8::from(enabled))
            })
            .map(|_| ())
            .map_err(|_| 19) // ENODEV
    }

    fn max_scan_ssids(&self) -> u8 {
        16
    }

    fn supports_handshake_offload(&self) -> bool {
        self.supplicant
    }
    fn supports_wpa2_mfp_offload(&self) -> bool {
        self.mfp_supported
    }
    fn supports_optional_mfp(&self) -> bool {
        self.mfp_supported
    }
    fn supports_sae_offload(&self) -> bool {
        self.sae_offload
    }
    fn supports_external_supplicant(&self) -> bool {
        true
    }
    fn wowlan_support(&self) -> Option<narf_wireless::WowlanSupport> {
        self.wowl.map(super::station::wowl::Features::support)
    }
    fn set_wowlan(&self, config: Option<narf_wireless::WowlanConfig>) -> Result<(), i32> {
        let features = self.wowl.ok_or(95)?;
        if let Some(config) = config.as_ref() {
            features.validate(config)?;
        }
        *self.wowlan.lock() = config;
        Ok(())
    }
    fn wowlan_config(&self) -> Option<narf_wireless::WowlanConfig> {
        self.wowl.and(self.wowlan.lock().clone())
    }
    fn supports_gtk_rekey_offload(&self) -> bool {
        self.wowl.is_some_and(|features| features.gtk)
    }
    fn set_gtk_rekey_data(&self, data: narf_wireless::GtkRekeyData) -> Result<(), i32> {
        // brcmf_cfg80211_set_rekey_data exists only with BRCMF_FEAT_WOWL_GTK.
        if !self.supports_gtk_rekey_offload() || self.ap_mode() != 2 {
            return Err(95);
        }
        self.connected_bssid().ok_or(107)?; // ENOTCONN
        self.external_ops
            .lock()
            .push_back(ExternalOp::Rekey(super::station::wowl::gtk_keyinfo(&data)));
        Ok(())
    }
    fn add_key(&self, key: narf_wireless::KeyParams) -> Result<(), i32> {
        if self.ap_mode() != 2 {
            return Err(95);
        }
        // brcmf_cfg80211_add_key: index < BRCMF_MAX_DEFAULT_KEYS; this
        // profile installs CCMP-128 only.
        if key.idx >= super::station::external::MAX_DEFAULT_KEYS
            || key.cipher != narf_wireless::CIPHER_SUITE_CCMP
            || key.key.len() != 16
            || !(key.seq.is_empty() || key.seq.len() == 6)
        {
            return Err(22);
        }
        let current = self.connected_bssid().ok_or(2)?;
        if key.pairwise && key.peer != Some(current) {
            return Err(2); // ENOENT: not the associated AP.
        }
        self.external_ops.lock().push_back(ExternalOp::Key(key));
        Ok(())
    }
    fn del_key(&self, idx: u8, _pairwise: bool, _peer: Option<[u8; 6]>) -> Result<(), i32> {
        if self.ap_mode() != 2 {
            return Err(95);
        }
        if idx >= super::station::external::MAX_DEFAULT_KEYS {
            return Err(22);
        }
        self.connected_bssid().ok_or(2)?;
        self.external_ops
            .lock()
            .push_back(ExternalOp::DeleteKey(idx));
        Ok(())
    }
    fn set_port_authorized(&self, peer: [u8; 6], authorized: bool) -> Result<(), i32> {
        if self.ap_mode() != 2 {
            return Err(95);
        }
        if self.connected_bssid() != Some(peer) {
            return Err(if authorized { 22 } else { 2 });
        }
        self.external_ops
            .lock()
            .push_back(ExternalOp::Authorize(peer, authorized));
        Ok(())
    }
    fn tx_control_port(
        &self,
        dest: [u8; 6],
        proto: u16,
        frame: Vec<u8>,
        _no_encrypt: bool,
    ) -> Result<(), i32> {
        if self.ap_mode() != 2 {
            return Err(95);
        }
        // EAPOL (and RSN pre-authentication) to the associated AP only.
        if !matches!(proto, 0x888e | 0x88c7) || frame.len() > 1500 {
            return Err(22);
        }
        let peer = self.connected_bssid().ok_or(107)?; // ENOTCONN
        if dest != peer {
            return Err(22);
        }
        let mut state = self.state.try_lock().ok_or(16)?; // EBUSY
        if state.station.external_port().is_none() {
            return Err(95);
        }
        let mut bytes = Vec::with_capacity(14 + frame.len());
        bytes.extend_from_slice(&dest);
        bytes.extend_from_slice(&self.mac);
        bytes.extend_from_slice(&proto.to_be_bytes());
        bytes.extend_from_slice(&frame);
        // mac80211 sends control-port frames as VO (802.1D 7).
        match state.station.send_data(&bytes, 7) {
            Ok(()) => Ok(()),
            Err(Error::Busy) => Err(16),
            Err(_) => Err(5),
        }
    }
    fn station_info(&self) -> Option<narf_wireless::StationInfo> {
        self.connected_bssid()?;
        let (tx, rx, failed) = self.telemetry.totals();
        Some(narf_wireless::StationInfo {
            tx_packets: Some(tx),
            rx_packets: Some(rx),
            tx_failed: Some(failed),
            ..Default::default()
        })
    }
    fn set_pmksa(&self, entry: narf_wireless::PmksaEntry) -> Result<(), i32> {
        if self.ap_mode() != 2 {
            return Err(95);
        }
        // Linux v1 list rows are {bssid, pmkid}; FILS/SSID-only caching is
        // not a profile here. Full list or missing BSSID is -EINVAL.
        let (Some(bssid), Some(pmkid)) = (entry.bssid, entry.pmkid) else {
            return Err(22);
        };
        self.pmksa
            .lock()
            .set(super::station::pmksa::Entry {
                bssid,
                pmkid,
                ssid: entry.ssid.unwrap_or_default(),
            })
            .map_err(|_| 22)
    }
    fn del_pmksa(&self, entry: narf_wireless::PmksaEntry) -> Result<(), i32> {
        if self.ap_mode() != 2 {
            return Err(95);
        }
        let bssid = entry.bssid.ok_or(22)?;
        self.pmksa.lock().delete(bssid).map_err(|_| 22)
    }
    fn flush_pmksa(&self) -> Result<(), i32> {
        if self.ap_mode() != 2 {
            return Err(95);
        }
        self.pmksa.lock().flush();
        Ok(())
    }
    fn reports_disconnect_events(&self) -> bool {
        true
    }
    fn connected_bssid(&self) -> Option<[u8; 6]> {
        let packed = self.bssid.load(Ordering::Acquire).to_le_bytes();
        (packed[7] != 0).then(|| packed[..6].try_into().unwrap())
    }
    fn scan_information_elements(&self, bssid: [u8; 6]) -> Option<Vec<u8>> {
        self.state
            .try_lock()?
            .station
            .cache
            .iter()
            .find(|b| b.info.bssid == bssid)
            .map(|b| b.ies.clone())
    }
    fn get_wireless_info(&self) -> narf_wireless::WirelessIfaceInfo {
        use narf_wireless::iface::*;
        let mut bands = Vec::new();
        for (freq_mhz, five_ghz) in [(2400, false), (5000, true)] {
            let channels: Vec<u32> = self
                .channels
                .iter()
                .copied()
                .filter(|&channel| (channel > 14) == five_ghz)
                .collect();
            if !channels.is_empty() {
                bands.push(WirelessBand { freq_mhz, channels });
            }
        }
        WirelessIfaceInfo {
            base_name: self.name.clone(),
            base_mac: self.mac,
            bands,
            modes: (if self.ap_capable() {
                WirelessModes::STATION | WirelessModes::AP
            } else {
                WirelessModes::STATION
            }) | if self.monitor_capable() {
                WirelessModes::MONITOR
            } else {
                WirelessModes::empty()
            } | if self.p2p_device_enabled() {
                // brcmf_setup_ifmodes: P2P_CLIENT, P2P_GO, P2P_DEVICE
                // with `p2p` (the default `p2p_interface_types`).
                WirelessModes::P2P
            } else {
                WirelessModes::empty()
            },
            hw_caps: HwCaps {
                ht_supported: self.ht_capabilities.iter().any(Option::is_some),
                vht_supported: self.vht_capabilities.iter().any(Option::is_some),
                he_supported: false,
                eht_supported: false,
            },
        }
    }
    async fn scan(&self, request: ScanRequest) -> Result<Vec<BssInfo>, WirelessError> {
        if self.ap_mode() != 2 {
            return Err(WirelessError::NotSupported);
        }
        let mut state = self.state.lock().await;
        if self.ap_mode() != 2 {
            return Err(WirelessError::NotSupported);
        }
        // `brcmf_p2p_scan_prep`: a `DIRECT-` wildcard request is a P2P
        // escan on the discovery bsscfg, which must exist (`-EPERM`).
        if self.p2p_device_enabled() && Station::<R>::is_p2p_scan(&request) {
            let go = state
                .vif
                .as_ref()
                .is_some_and(|owner| owner.has_role(crate::brcmfmac::vif_owner::Role::P2pGo));
            let State {
                station, vif, p2p, ..
            } = &mut *state;
            let (Some(owner), Some(device)) = (vif.as_mut(), p2p.as_mut()) else {
                return Err(WirelessError::Denied);
            };
            let results = station
                .p2p_scan(owner, device, go, request)
                .await
                .map_err(wireless_error)?;
            self.lifecycle.worked.store(true, Ordering::Release);
            return Ok(results);
        }
        let results = state.station.scan(request).await.map_err(wireless_error)?;
        self.lifecycle.worked.store(true, Ordering::Release);
        Ok(results)
    }
    async fn associate(&self, request: AssociateRequest) -> Result<(), WirelessError> {
        if self.ap_mode() != 2 {
            return Err(WirelessError::NotSupported);
        }
        let mut state = self.state.lock().await;
        if self.ap_mode() != 2 {
            return Err(WirelessError::NotSupported);
        }
        if state.station.bssid.is_some() {
            return Err(WirelessError::Busy);
        }
        let retained = retained_request(&request);
        let ticket = self.close_host();
        state.clear_transmit();
        if ticket == u64::MAX {
            return Err(WirelessError::HardwareError);
        }
        // Firmware inserts cached PMKIDs into its (re)association RSNE;
        // the list must be current before the join is issued.
        let desired = self.pmksa.lock().clone();
        let result = match state.station.sync_pmksa(&desired).await {
            Ok(()) => state.station.associate(request).await,
            Err(error) => Err(error),
        };
        {
            let _publication = self.publication.lock();
            if self.epoch.load(Ordering::Acquire) != ticket {
                state.station.runtime.fail();
                state.station.bssid = None;
                self.publish_link(None);
                return Err(WirelessError::Denied);
            }
            if result.is_ok() {
                if let Err(error) = state.station.check_connection_policy() {
                    self.publish_link(None);
                    return Err(wireless_error(error));
                }
                self.closing.store(false, Ordering::Release);
            }
            self.publish_link(state.station.bssid);
        }
        if result.is_ok() {
            *self.lifecycle.request.lock() = retained;
            self.lifecycle.worked.store(true, Ordering::Release);
        }
        result.map_err(wireless_error)
    }
    async fn disassociate(&self) -> Result<(), WirelessError> {
        if self.ap_mode() != 2 {
            return Err(WirelessError::NotSupported);
        }
        self.lifecycle.request.lock().take();
        self.close_host();
        let mut state = self.state.lock().await;
        if self.ap_mode() != 2 {
            return Err(WirelessError::NotSupported);
        }
        // Close again under the same lock as association/progress publication:
        // an earlier owner may have published up while disconnect waited.
        self.close_host();
        state.clear_transmit();
        state.station.disconnect().await.map_err(wireless_error)
    }
    async fn set_config(&self, _: WirelessConfig) -> Result<(), WirelessError> {
        Err(WirelessError::NotSupported)
    }
}
fn wireless_error(error: Error) -> WirelessError {
    match error {
        Error::Busy => WirelessError::Busy,
        Error::Timeout => WirelessError::Timeout,
        Error::Unsupported => WirelessError::NotSupported,
        Error::Authority => WirelessError::Denied,
        Error::Malformed => WirelessError::InvalidArgs,
        _ => WirelessError::HardwareError,
    }
}
/// Secondary STA (`interface_vif.rs`) and firmware-SME AP
/// (`interface_vif_ap.rs`) shells carry their per-bsscfg role owners.
const VIF_ROLES: bool = true;
struct Registered<R: Fullmac>(TcbArc<Device<R>>);
/// What the stack gets of a received packet: any type, length and source, as
/// from Linux `brcmf_netif_rx`, so 802.3 length frames too. A unicast packet
/// for another address goes up as well: the stack knows it by
/// `PACKET_OTHERHOST`. Not EAPOL, which belongs to the port's owner.
fn receive_admitted(bytes: &[u8]) -> bool {
    bytes.len() >= 14 && bytes[12..14] != [0x88, 0x8e]
}
/// EAPOL from the associated AP to this station (host-supplicant mode).
fn eapol_admitted(bytes: &[u8], local: [u8; 6], peer: [u8; 6]) -> bool {
    (18..=1514).contains(&bytes.len())
        && bytes[12..14] == [0x88, 0x8e]
        && bytes[..6] == local
        && bytes[6..12] == peer
}
/// Linux `brcmf_netdev_start_xmit` takes any type; also an 802.3 length.
fn transmit_admitted(bytes: &[u8], local: [u8; 6]) -> bool {
    (14..=crate::brcmfmac::vif_demux::TX_FRAME_MAX).contains(&bytes.len())
        && bytes[6..12] == local
        && bytes[12..14] != [0x88, 0x8e]
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use crate::cyw43439::{station::tests as station_tests, Function, Transport, TransportError};
    use core::{
        future::Future,
        pin::pin,
        sync::atomic::AtomicUsize,
        task::{Context, Poll, Waker},
    };
    use narf_kernel_test::{kernel_test_in, TestResult};

    #[derive(Clone)]
    struct Bus {
        inner: Arc<IrqSafeSpinLock<station_tests::Bus>>,
        reads: Arc<AtomicUsize>,
    }
    impl Transport for Bus {
        fn read32(&mut self, f: Function, a: u32) -> Result<u32, TransportError> {
            self.inner.lock().read32(f, a)
        }
        fn write32(&mut self, f: Function, a: u32, v: u32) -> Result<(), TransportError> {
            self.inner.lock().write32(f, a, v)
        }
        fn read_burst(
            &mut self,
            f: Function,
            a: u32,
            bytes: &mut [u8],
        ) -> Result<(), TransportError> {
            self.inner.lock().read_burst(f, a, bytes)
        }
        fn write_burst(&mut self, f: Function, a: u32, bytes: &[u8]) -> Result<(), TransportError> {
            self.inner.lock().write_burst(f, a, bytes)
        }
    }
    impl PacketTransport for Bus {
        fn receive_packet(&mut self, bytes: &mut [u8]) -> Result<usize, TransportError> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            self.inner.lock().receive_packet(bytes)
        }
        fn transmit_packet(&mut self, bytes: &[u8]) -> Result<(), TransportError> {
            self.inner.lock().transmit_packet(bytes)
        }
    }

    fn frame(bytes: &[u8]) -> Frame {
        let buffer = narf_io::alloc_staging(bytes.len(), narf_lib::id::DomainId::DRIVER_0).unwrap();
        let mut frame = Frame::new(buffer, bytes.len() as u32);
        frame.payload_mut().copy_from_slice(bytes);
        frame
    }

    fn smoke_cyw_sync_credit_wait_allows_rx_and_disconnect_cleanup() -> TestResult {
        let bus = Bus {
            inner: Arc::new(IrqSafeSpinLock::new(station_tests::Bus::new())),
            reads: Arc::new(AtomicUsize::new(0)),
        };
        let mut initialize = pin!(Station::initialize(
            Box::new(Runtime::new(bus.clone())),
            &[1],
            station_tests::domain()
        ));
        let Poll::Ready(Ok(mut station)) = initialize
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        else {
            return TestResult::Fail("CYW synchronous progress fixture did not initialize");
        };
        let local = station.mac;
        station.bssid = Some([2, 1, 2, 3, 4, 5]);
        let (rx, _rx_consumer) = narf_ipc::channel();
        let (mut producer, tx) = narf_ipc::channel();
        let mut state = State {
            station,
            rx,
            tx,
            pending: None,
            telemetry: Default::default(),
            ap: None,
            ap_data_generation: 0,
            ap_epoch_changed: false,
            monitor: None,
            vif: None,
            secondaries: Vec::new(),
            p2p: None,
        };
        let mut bytes = vec![0; 14];
        bytes[..6].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
        bytes[6..12].copy_from_slice(&local);
        bytes[12..14].copy_from_slice(&[8, 0]);
        producer.try_send(frame(&bytes)).unwrap();
        {
            let mut bus = bus.inner.lock();
            let maximum = bus.credit_window(2); // Only reserved control credits.
            bus.queue(0, maximum, &[]);
            let mut rx = vec![0x20, 0, 0, 0];
            rx.extend_from_slice(&bytes);
            for _ in 0..20 {
                bus.queue(2, maximum, &rx);
            }
        }
        bus.reads.store(0, Ordering::Relaxed);
        if state.progress().is_err()
            || state.pending.is_none()
            || bus.reads.load(Ordering::Relaxed) != 16
            || bus.inner.lock().sent_data() != 0
        {
            return TestResult::Fail(
                "credit wait retained TX owner, transmitted early, or exceeded RX bound",
            );
        }
        let mut received = 0;
        while state.station.runtime.pop_data().is_some() {
            received += 1;
        }
        if received != 15 || state.progress().is_err() {
            return TestResult::Fail("bounded credit-wait step did not deliver first RX batch");
        }
        while state.station.runtime.pop_data().is_some() {
            received += 1;
        }
        if received != 20 || state.pending.is_none() {
            return TestResult::Fail("synchronous credit wait blocked remaining RX progress");
        }
        {
            let mut bus = bus.inner.lock();
            let maximum = bus.credit_window(5);
            bus.queue(0, maximum, &[]);
        }
        producer.try_send(frame(&bytes)).unwrap();
        if state.progress().is_err() || state.pending.is_some() || bus.inner.lock().sent_data() != 1
        {
            return TestResult::Fail("credit update did not release exactly one pending TX");
        }
        {
            let mut bus = bus.inner.lock();
            let maximum = bus.credit_window(2);
            bus.queue(0, maximum, &[]);
        }
        if state.progress().is_err() || state.pending.is_none() {
            return TestResult::Fail("second frame did not retain bounded credit wait");
        }
        producer.try_send(frame(&bytes)).unwrap();
        {
            let mut bus = bus.inner.lock();
            let maximum = bus.credit_window(2);
            bus.event(16, 0, 0, &[], maximum);
        }
        if state.progress().is_err()
            || state.station.bssid.is_some()
            || state.pending.is_some()
            || !matches!(state.tx.try_recv(), Ok(None))
            || bus.inner.lock().sent_data() != 1
        {
            return TestResult::Fail(
                "link loss retained pending/queued TX or released an unauthorized frame",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/cyw43439/interface",
        smoke_cyw_sync_credit_wait_allows_rx_and_disconnect_cleanup
    );
    fn smoke_cyw_interface_ethernet_address_and_control_port() -> TestResult {
        let local = [2, 1, 2, 3, 4, 5];
        let mut bytes = vec![2, 1, 2, 3, 4, 5, 2, 6, 7, 8, 9, 10, 8, 0];
        if !receive_admitted(&bytes) || transmit_admitted(&bytes, local) {
            return TestResult::Fail("valid RX or foreign-source TX admission");
        }
        bytes[..6].copy_from_slice(&[4, 1, 2, 3, 5, 5]);
        if !receive_admitted(&bytes) {
            return TestResult::Fail("a packet for another address was kept from the stack");
        }
        bytes[..6].copy_from_slice(&[1, 1, 2, 3, 4, 5]);
        if !receive_admitted(&bytes) {
            return TestResult::Fail("multicast destination rejected");
        }
        bytes[6..12].copy_from_slice(&local);
        if !transmit_admitted(&bytes, local) {
            return TestResult::Fail("own-source multicast TX rejected");
        }
        let mut zero = bytes.clone();
        zero[..6].fill(0);
        if !transmit_admitted(&zero, local) {
            return TestResult::Fail("a packet was refused for its destination");
        }
        // 802.3 lengths, the lowest Ethernet-II type and a VLAN tag.
        for kind in [[0, 0], [0x05, 0xff], [0x06, 0], [0x81, 0]] {
            bytes[12..14].copy_from_slice(&kind);
            if !transmit_admitted(&bytes, local) || !receive_admitted(&bytes) {
                return TestResult::Fail("a packet was refused for its type field");
            }
        }
        // A full MTU behind one VLAN tag, and past the longest frame.
        let longest = crate::brcmfmac::vif_demux::TX_FRAME_MAX;
        for (length, sent) in [(1518, true), (longest, true), (longest + 1, false)] {
            let mut long = bytes.clone();
            long.resize(length, 0);
            if transmit_admitted(&long, local) != sent || !receive_admitted(&long) {
                return TestResult::Fail("VLAN-tagged full-size packet refused, or TX unbounded");
            }
        }
        let mut nobody = bytes.clone();
        nobody[6..12].fill(0);
        if !receive_admitted(&nobody) || transmit_admitted(&nobody, local) {
            return TestResult::Fail("a received packet was refused for its source");
        }
        bytes[12..14].copy_from_slice(&[0x88, 0x8e]);
        if transmit_admitted(&bytes, local) || receive_admitted(&bytes) {
            return TestResult::Fail("firmware-owned EAPOL escaped controlled port");
        }
        for end in 0..14 {
            if transmit_admitted(&bytes[..end], local) || receive_admitted(&bytes[..end]) {
                return TestResult::Fail("truncated Ethernet admitted");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/wireless/cyw43439/interface",
        smoke_cyw_interface_ethernet_address_and_control_port
    );
}
impl<R: Fullmac + 'static> Interface for Registered<R> {
    fn name(&self) -> &str {
        self.0.name()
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

#[path = "generation.rs"]
pub mod generation;

#[cfg(any(test, feature = "kernel-test"))]
#[path = "interface_dhcp_tests.rs"]
mod dhcp_composition_tests;

#[cfg(any(test, feature = "kernel-test"))]
#[path = "../brcmfmac/station_dhcp_tests.rs"]
mod pcie_dhcp_composition_tests;

#[cfg(any(test, feature = "kernel-test"))]
#[path = "optional_mfp_common.rs"]
mod optional_mfp_common;
