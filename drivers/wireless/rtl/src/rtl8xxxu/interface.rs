// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtl8xxxu/. See LICENSES.md.
// Modified 2026-12-26: requester-scoped DMA and CPU/device address separation.

//! Channel1 legacy station publication over one retained native USB owner.
//! Signed board qualification and deployment policy precede any publication.
use super::{
    firmware_transport::{ControlIo, Owner as Firmware, UsbControl},
    management_runtime::{Candidate, SecurityMode},
    packet_transport::{Io as PacketIo, UsbIo},
    power_policy,
    receive_runtime::{Permission as ReceivePermission, Receiver},
    service_runtime::{self, Environment, Service},
};
use crate::platform::ipc::{Consumer, Producer};
use crate::platform::lib::tcb_arena::TcbArc;
use crate::platform::lib::{mutex::Mutex, sync::IrqSafeSpinLock};
use crate::platform::net::{Frame, Interface, RX_RING_N, TX_RING_N};
use crate::platform::wireless::WirelessNetIface;
use alloc::{boxed::Box, string::String, sync::Arc, vec, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use narf_wireless::{
    AssociateRequest, BssInfo, ScanRequest, SecurityConfig, WirelessConfig, WirelessError,
};
use zeroize::Zeroizing;
#[path = "interface_power.rs"]
mod interface_power;
#[derive(Debug)]
pub struct NativeEnvironment;
impl Environment for NativeEnvironment {
    fn now_ms(&self) -> u64 {
        crate::platform::time::wall::monotonic_ns() / 1_000_000
    }
    fn fresh_nonce(&self) -> Result<[u8; 32], service_runtime::Error> {
        let mut nonce = [0; 32];
        narf_crypto::try_fill_random_bytes(&mut nonce)
            .map_err(|_| service_runtime::Error::Entropy)?;
        Ok(nonce)
    }
    async fn pause(&self) {
        crate::platform::time::sleep_cycles(crate::platform::time::wall::ns_to_cycles(1_000_000))
            .await;
    }
}
struct State<C: ControlIo, B: PacketIo, E: Environment> {
    service: Box<Service<C, B, E>>,
    rx: Producer<Frame, RX_RING_N>,
    tx: Consumer<Frame, TX_RING_N>,
    pending: Option<Frame>,
    epoch: u64,
}
struct Delivery {
    frames: Vec<Vec<u8>>,
    epoch: Arc<AtomicU64>,
    generation: u64,
    authority: super::receive_runtime::Authority,
}
struct ScanPublication<F: Fn()>(F);
impl<F: Fn()> Drop for ScanPublication<F> {
    fn drop(&mut self) {
        (self.0)();
    }
}
impl<C: ControlIo, B: PacketIo, E: Environment> State<C, B, E> {
    fn clear_transmit(&mut self) {
        self.pending = None;
        for _ in 0..TX_RING_N {
            if !matches!(self.tx.try_recv(), Ok(Some(_))) {
                break;
            }
        }
    }
    fn progress(&mut self) -> Result<Vec<Vec<u8>>, service_runtime::Error> {
        let frames = match self.service.poll() {
            Ok(frames) => frames,
            Err(error) => {
                self.clear_transmit();
                return Err(error);
            }
        };
        if self.service.connected_peer().is_none() {
            self.clear_transmit();
            return Ok(frames);
        }
        if self.pending.is_none() {
            for _ in 0..16 {
                let Ok(Some(frame)) = self.tx.try_recv() else {
                    break;
                };
                if transmit_admitted(frame.payload(), self.service.local())
                    && offloads_admitted(frame.tx_meta())
                {
                    self.pending = Some(frame);
                    break;
                }
            }
        }
        if self.service.transmit_ready() {
            if let Some(pending) = self.pending.take() {
                if let Err(error) = self.service.transmit(pending.payload()) {
                    self.clear_transmit();
                    return Err(error);
                }
            }
        }
        Ok(frames)
    }
}
pub struct Device<C: ControlIo, B: PacketIo, E: Environment> {
    state: Mutex<State<C, B, E>>,
    name: String,
    mac: [u8; 6],
    up: AtomicBool,
    bssid: AtomicU64,
    closed: AtomicBool,
    failed: Arc<AtomicBool>,
    ht: bool,
    ht40: bool,
    rx: Arc<IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>>,
    tx: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
    admin: IrqSafeSpinLock<interface_power::Admin>,
}
impl<C: ControlIo, B: PacketIo, E: Environment> core::fmt::Debug for Device<C, B, E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Rtl8188euDevice")
            .field("name", &self.name)
            .field("mac", &self.mac)
            .finish_non_exhaustive()
    }
}
impl<C: ControlIo, B: PacketIo, E: Environment> Device<C, B, E> {
    #[cfg(feature = "kernel-test")]
    pub(super) fn new(name: &str, service: Service<C, B, E>) -> Self {
        Self::from_boxed_service(name, Box::new(service))
    }

    /// Keep the retained service in its final allocation while publishing
    /// the frontend, rather than copy its packet/station state into callers.
    #[inline(never)]
    fn from_boxed_service(name: &str, mut service: Box<Service<C, B, E>>) -> Self {
        let parked = service.phase() == service_runtime::Phase::Parked;
        let mac = service.local();
        let (rx, rx_consumer) = crate::platform::ipc::channel();
        let (tx_producer, tx) = crate::platform::ipc::channel();
        let rx_consumer = Arc::new(IrqSafeSpinLock::new(Some(rx_consumer)));
        let retire = rx_consumer.clone();
        service.set_retirement(Arc::new(move || {
            *retire.lock() = None;
        }));
        let failed = service.close_flag();
        let ht40 = service.wide_supported();
        let ht = service.ht_enabled() || ht40;
        Self {
            state: Mutex::new(State {
                service,
                rx,
                tx,
                pending: None,
                epoch: 0,
            }),
            name: name.into(),
            mac,
            up: AtomicBool::new(false),
            bssid: AtomicU64::new(0),
            closed: AtomicBool::new(parked),
            failed,
            ht,
            ht40,
            rx: rx_consumer,
            tx: IrqSafeSpinLock::new(Some(tx_producer)),
            admin: IrqSafeSpinLock::new(interface_power::Admin::new()),
        }
    }
    fn link(&self, peer: Option<[u8; 6]>) {
        let peer = peer.filter(|_| {
            !self.closed.load(Ordering::Acquire) && !self.failed.load(Ordering::Acquire)
        });
        let mut packed = [0; 8];
        if let Some(peer) = peer {
            packed[..6].copy_from_slice(&peer);
            packed[7] = 1;
        }
        self.bssid
            .store(u64::from_le_bytes(packed), Ordering::Release);
        let up = peer.is_some();
        let was_up = self.up.swap(up, Ordering::AcqRel);
        // Physical carrier preserves operator-controlled IFF_UP and never
        // invokes an administrative open/stop hook under retained locks.
        let published = self.publish_carrier(up);
        if was_up && !up && published {
            crate::platform::wireless::nl80211::notify_disconnect(&self.name, 1, false);
        }
        // A close on another CPU can fall between the look at the flags and
        // the store: its own link-down then came first and is undone here.
        if up && (self.closed.load(Ordering::Acquire) || self.failed.load(Ordering::Acquire)) {
            self.link(None);
        }
    }
    /// Locks are released before stack dispatch: ARP/ND may immediately call
    /// the same device's transmit callback from this synchronous drain.
    pub(super) fn progress(&self) -> Vec<Vec<u8>> {
        self.progress_batch()
            .map(|batch| batch.frames)
            .unwrap_or_default()
    }
    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.failed.store(true, Ordering::Release);
        *self.rx.lock() = None;
        self.link(None);
    }
    fn refresh_receive(&self, state: &mut State<C, B, E>) {
        if let Some((_, generation)) = state.service.receive_epoch() {
            if state.epoch != generation {
                let (producer, consumer) = crate::platform::ipc::channel();
                state.rx = producer;
                *self.rx.lock() = Some(consumer);
                state.epoch = generation;
            }
        }
    }
    fn progress_batch(&self) -> Option<Delivery> {
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        let mut state = self.state.try_lock()?;
        let frames = match state.progress() {
            Ok(frames) => frames,
            Err(_) => {
                self.close();
                return None;
            }
        };
        let authority = match state.service.current() {
            Ok(p) => p,
            Err(_) => {
                self.close();
                return None;
            }
        };
        if authority
            .invoke(|| self.link(state.service.connected_peer()))
            .is_err()
        {
            self.close();
            return None;
        }
        let (epoch, generation) = state.service.receive_epoch()?;
        self.refresh_receive(&mut state);
        if !state.service.receive_open() {
            return None;
        }
        for bytes in &frames {
            if let Ok(buffer) = crate::platform::io::alloc_staging(
                bytes.len(),
                crate::platform::lib::id::DomainId::DRIVER_0,
            ) {
                let mut frame = Frame::new(buffer, bytes.len() as u32);
                frame.payload_mut().copy_from_slice(bytes);
                if authority
                    .invoke(|| {
                        if !self.closed.load(Ordering::Acquire)
                            && !self.failed.load(Ordering::Acquire)
                            && epoch.load(Ordering::Acquire) == generation
                        {
                            let _ = state.rx.try_send(frame);
                        }
                    })
                    .is_err()
                {
                    self.close();
                    return None;
                }
            }
        }
        Some(Delivery {
            frames,
            epoch,
            generation,
            authority,
        })
    }
    pub(super) fn enqueue(
        &self,
        bytes: &[u8],
        meta: crate::platform::net::TxMeta,
    ) -> Result<(), ()> {
        if !self.up.load(Ordering::Acquire)
            || self.closed.load(Ordering::Acquire)
            || self.failed.load(Ordering::Acquire)
            || !transmit_admitted(bytes, self.mac)
            || !offloads_admitted(meta)
        {
            return Err(());
        }
        let (authority, epoch, generation) = {
            let state = self.state.try_lock().ok_or(())?;
            if !state.service.receive_open() {
                return Err(());
            }
            let authority = state.service.current().map_err(|_| self.close())?;
            let (epoch, generation) = state.service.receive_epoch().ok_or(())?;
            (authority, epoch, generation)
        };
        let buffer = crate::platform::io::alloc_staging(
            bytes.len(),
            crate::platform::lib::id::DomainId::DRIVER_0,
        )
        .map_err(|_| ())?;
        let mut frame = Frame::new(buffer, bytes.len() as u32);
        frame.payload_mut().copy_from_slice(bytes);
        frame.set_tx_meta(meta);
        authority
            .invoke(|| {
                if self.closed.load(Ordering::Acquire)
                    || self.failed.load(Ordering::Acquire)
                    || epoch.load(Ordering::Acquire) != generation
                {
                    return Err(());
                }
                self.tx
                    .lock()
                    .as_mut()
                    .ok_or(())?
                    .try_send(frame)
                    .map_err(|_| ())
            })
            .map_err(|_| self.close())?
    }
    /// Worker-only async maintenance. The owner is taken without waiting so
    /// a synchronous network drain is never blocked behind this task; the
    /// guard is held across the EP0 writes so no publication interleaves.
    pub(super) async fn maintain(&self) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        let Some(mut state) = self.state.try_lock() else {
            return;
        };
        if !state.service.maintenance_pending() {
            return;
        }
        if state.service.maintain().await.is_err() {
            state.clear_transmit();
            drop(state);
            self.close();
        }
    }
    /// `priv->ra_watchdog` (`rtl8xxxu_watchdog_callback`): the host RA
    /// refresh for the connected station, under the owner lock. Run from
    /// the device's watchdog work every 2 s.
    pub(super) async fn watchdog(&self) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        let mut state = self.state.lock().await;
        if state.service.rate_watchdog().is_err() {
            state.clear_transmit();
            drop(state);
            self.close();
        }
    }
    /// The owner lock, as the watchdog or a sender on another CPU holds it.
    #[cfg(any(test, feature = "kernel-test"))]
    pub(super) fn busy_for_test(&self) -> Option<impl Sized + '_> {
        self.state.try_lock()
    }
    pub(super) fn drain(&self) -> bool {
        self.dispatch_with(|frame| crate::platform::net::iface::on_rx_frame_from(&self.name, frame))
    }
    pub(super) fn dispatch_with(&self, mut callback: impl FnMut(&mut [u8])) -> bool {
        let Some(batch) = self.progress_batch() else {
            return false;
        };
        let mut progress = false;
        for mut frame in batch.frames {
            // The owner may be busy on another CPU (the watchdog, a sender).
            // The received frames are not lost for that: every way out of
            // the association retires the receive epoch, which is looked at
            // again below.
            if let Some(state) = self.state.try_lock() {
                let current = state
                    .service
                    .receive_epoch()
                    .is_some_and(|(epoch, generation)| {
                        Arc::ptr_eq(&epoch, &batch.epoch) && generation == batch.generation
                    })
                    && state.service.receive_open();
                if !current {
                    break;
                }
                if state.service.current().is_err() {
                    self.close();
                    break;
                }
            }
            // No owner/ring/admission lock survives into a reentrant stack callback.
            let result = batch.authority.invoke(|| {
                if self.closed.load(Ordering::Acquire)
                    || self.failed.load(Ordering::Acquire)
                    || batch.epoch.load(Ordering::Acquire) != batch.generation
                {
                    return false;
                }
                callback(&mut frame);
                true
            });
            match result {
                Ok(delivered) => progress |= delivered,
                Err(_) => {
                    self.close();
                    break;
                }
            }
        }
        progress
    }
}
type PmFuture<'a> =
    core::pin::Pin<Box<dyn core::future::Future<Output = Result<(), WirelessError>> + Send + 'a>>;
trait Endpoint: Send + Sync {
    fn send(&self, bytes: &[u8], meta: crate::platform::net::TxMeta) -> Result<(), ()>;
    fn drain(&self) -> bool;
    fn system_park(&self) -> PmFuture<'static>;
    fn system_resume(&self) -> PmFuture<'static>;
    /// Disconnect: close admission terminally, return the netdev name
    /// for registry withdrawal.
    fn withdraw(&self) -> String;
    /// Identity of the wrapped device allocation, for retract checks
    /// against the published adapter.
    fn device_ptr(&self) -> *const ();
}
struct EndpointDevice<C: ControlIo, B: PacketIo, E: Environment>(TcbArc<Device<C, B, E>>);
impl<C: ControlIo + 'static, B: PacketIo + 'static, E: Environment + 'static> Endpoint
    for EndpointDevice<C, B, E>
{
    fn send(&self, bytes: &[u8], meta: crate::platform::net::TxMeta) -> Result<(), ()> {
        self.0.enqueue(bytes, meta)
    }
    fn drain(&self) -> bool {
        Device::drain(&self.0)
    }
    fn system_park(&self) -> PmFuture<'static> {
        let device = self.0.clone();
        Box::pin(async move { Device::system_park(&device).await })
    }
    fn system_resume(&self) -> PmFuture<'static> {
        let device = self.0.clone();
        Box::pin(async move { Device::system_resume(&device).await })
    }
    fn withdraw(&self) -> String {
        self.0.close();
        self.0.name.clone()
    }
    fn device_ptr(&self) -> *const () {
        TcbArc::as_ptr(&self.0).cast()
    }
}
static ACTIVE: IrqSafeSpinLock<Option<TcbArc<dyn Endpoint>>> = IrqSafeSpinLock::new(None);
static CLAIMED: AtomicBool = AtomicBool::new(false);
/// The USB function (controller, slot) the claim belongs to, built in:
/// a disconnect of any other dongle must not withdraw this station.
#[cfg(feature = "builtin")]
static ACTIVE_IDENTITY: IrqSafeSpinLock<Option<(u8, u8)>> = IrqSafeSpinLock::new(None);

/// System-sleep prepare of the published RTL8188EU station, if any
/// (`system_sleep.rs` fan-out).
pub(crate) async fn system_park_active() -> Result<(), WirelessError> {
    // Bind first: a match-scrutinee temporary would hold the
    // !Send IrqSafeSpinLockGuard across the await.
    let active = ACTIVE.lock().clone();
    match active {
        Some(active) => active.system_park().await,
        None => Ok(()),
    }
}
/// Paired resume of the published RTL8188EU station, if it is still
/// bound (a re-enumeration disconnect withdraws it first, and the fresh
/// probe publishes a new DOWN netdev instead).
pub(crate) async fn system_resume_active() -> Result<(), WirelessError> {
    // Bind first: a match-scrutinee temporary would hold the
    // !Send IrqSafeSpinLockGuard across the await.
    let active = ACTIVE.lock().clone();
    match active {
        Some(active) => active.system_resume().await,
        None => Ok(()),
    }
}
/// USB disconnect of `(controller, slot)`: if the claim is that
/// function's, withdraw the station and release the singleton so a
/// re-probe (replug or sleep re-enumeration) attaches fresh. Returns
/// the netdev name to unregister, if one was published. The caller
/// removes the `DEVICES` entry first, so an attach still in flight
/// fails its publication check instead of publishing a stale station.
#[cfg(feature = "builtin")]
pub(crate) fn withdraw_active(controller: u8, slot_id: u8) -> Option<String> {
    {
        let mut identity = ACTIVE_IDENTITY.lock();
        if *identity != Some((controller, slot_id)) {
            return None;
        }
        *identity = None;
    }
    let active = ACTIVE.lock().take();
    // Last: from here on a fresh attach may claim and publish.
    CLAIMED.store(false, Ordering::Release);
    active.map(|active| active.withdraw())
}
/// The disconnect came on another CPU while `device` was being published:
/// take back what it may have missed. Harmless where it found everything.
#[cfg(feature = "builtin")]
fn retract<D>(device: &TcbArc<D>, name: &str) {
    let stale = {
        let mut active = ACTIVE.lock();
        let ours = active
            .as_ref()
            .is_some_and(|active| active.device_ptr() == TcbArc::as_ptr(device).cast::<()>());
        if ours {
            active.take()
        } else {
            None
        }
    };
    drop(stale);
    super::unpublish(name);
}
fn send(bytes: &[u8], meta: crate::platform::net::TxMeta) -> Result<(), ()> {
    let active = ACTIVE.lock().clone().ok_or(())?;
    active.send(bytes, meta)
}
fn drain() -> bool {
    let active = ACTIVE.lock().clone();
    active.is_some_and(|owner| owner.drain())
}
fn authenticated_domain() -> Result<narf_wireless::reg::RegulatoryDomain, service_runtime::Error> {
    // This profile requires a fresh signed deployment artifact per attach;
    // preserve that stronger contract instead of consulting the shared cache.
    crate::platform::regpolicy::load().map_err(|_| service_runtime::Error::Profile)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Admission {
    Ready,
    PendingAssets,
}
pub(super) fn classify_attach_admission(
    has_net_authority: bool,
    has_loader_authority: bool,
    domain: Result<narf_wireless::reg::RegulatoryDomain, crate::platform::regpolicy::Error>,
    calibration: Result<power_policy::Calibration, power_policy::Error>,
) -> Result<Admission, service_runtime::Error> {
    let domain = match domain {
        Ok(_) => true,
        Err(crate::platform::regpolicy::Error::Firmware(
            crate::platform::firmware::FirmwareError::NotFound,
        )) => false,
        Err(crate::platform::regpolicy::Error::Authority) if !has_loader_authority => false,
        Err(_) => return Err(service_runtime::Error::Profile),
    };
    let calibration = match calibration {
        Ok(_) => true,
        Err(power_policy::Error::Firmware(crate::platform::firmware::FirmwareError::NotFound)) => {
            false
        }
        Err(power_policy::Error::Firmware(
            crate::platform::firmware::FirmwareError::AuthorityRevoked,
        )) if !has_loader_authority => false,
        Err(_) => return Err(service_runtime::Error::Profile),
    };
    if has_net_authority && domain && calibration {
        Ok(Admission::Ready)
    } else {
        Ok(Admission::PendingAssets)
    }
}
pub async fn wait_attach(
    firmware: Arc<Firmware<UsbControl>>,
) -> Result<TcbArc<Device<UsbControl, UsbIo, NativeEnvironment>>, service_runtime::Error> {
    loop {
        if firmware.status().stage != super::firmware_transport::Stage::RadioReady
            || firmware.calibration().is_none()
            || CLAIMED.load(Ordering::Acquire)
            || !super::still_bound(&firmware)
        {
            return Err(service_runtime::Error::State);
        }
        let factory = firmware.factory().ok_or(service_runtime::Error::State)?;
        let (vid, pid) = firmware
            .usb_identity()
            .ok_or(service_runtime::Error::State)?;
        let has_loader = crate::platform::firmware::trusted_loader_authority().is_some();
        let has_net = crate::platform::net::trusted_net_authority().is_some();
        match classify_attach_admission(
            has_net,
            has_loader,
            crate::platform::regpolicy::load(),
            power_policy::Calibration::load_registered(factory, vid, pid),
        )? {
            Admission::Ready => return crate::future_heap::build(|| attach(firmware)).await,
            Admission::PendingAssets => {
                crate::platform::time::sleep_cycles(crate::platform::time::wall::ns_to_cycles(
                    500_000_000,
                ))
                .await;
            }
        }
    }
}
/// Publish only after actual firmware/IQK, signed board-power data and signed
/// deployment policy have admitted this exact device. No real curve is shipped.
/// The initial profile retains one association per firmware claim; reset and
/// broader channel/rate profiles remain separate explicit software stages.
pub async fn attach(
    firmware: Arc<Firmware<UsbControl>>,
) -> Result<TcbArc<Device<UsbControl, UsbIo, NativeEnvironment>>, service_runtime::Error> {
    if firmware.status().stage != super::firmware_transport::Stage::RadioReady
        || firmware.calibration().is_none()
    {
        return Err(service_runtime::Error::State);
    }
    let usb = firmware.usb_device();
    #[cfg(feature = "builtin")]
    let authority = crate::platform::net::trusted_net_authority()
        .and_then(|cap| cap.derive().ok())
        .ok_or(service_runtime::Error::Profile)?;
    let domain = authenticated_domain()?;
    let factory = firmware.factory().ok_or(service_runtime::Error::State)?;
    let (vid, pid) = firmware
        .usb_identity()
        .ok_or(service_runtime::Error::State)?;
    let calibration = power_policy::Calibration::load_registered(factory, vid, pid)
        .map_err(|_| service_runtime::Error::Profile)?;
    let power = calibration
        .permission(&domain, 1)
        .map_err(|_| service_runtime::Error::Profile)?;
    let receive = ReceivePermission::from_domain(&domain).map_err(service_runtime::Error::Radio)?;
    let profile = Receiver::<UsbControl, UsbIo>::resolve_profile(&firmware, power)
        .map_err(service_runtime::Error::Radio)?;
    // Reserve the singleton before claiming firmware or posting persistent RX.
    // A failed/cancelled claim is terminal; a new software object cannot retry.
    #[cfg(feature = "module")]
    CLAIMED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .map_err(|_| service_runtime::Error::State)?;
    // A disconnect removes the DEVICES entry and then looks at the identity.
    // With the claim taken and named under one lock, either it finds the
    // claim and releases it, or no claim is made for the lost function.
    #[cfg(feature = "builtin")]
    {
        let mut identity = ACTIVE_IDENTITY.lock();
        if !super::still_bound(&firmware) {
            return Err(service_runtime::Error::State);
        }
        CLAIMED
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| service_runtime::Error::State)?;
        *identity = Some((usb.controller_id(), usb.slot_id()));
    }
    let _bound = firmware.clone();
    let mut receiver =
        Receiver::new(firmware, UsbIo::new(usb), receive).map_err(service_runtime::Error::Radio)?;
    crate::future_heap::build(|| receiver.prepare_profile(profile))
        .await
        .map_err(service_runtime::Error::Radio)?;
    let mut service = crate::future_heap::build(|| async {
        Service::start(receiver, power, NativeEnvironment)
            .await
            .map(Box::new)
    })
    .await?;
    // register_netdevice starts IFF_DOWN. Finish actual USB/MAC/card park
    // before publication, rather than leave an RX stream running under DOWN.
    crate::future_heap::build(|| service.park()).await?;
    let name = crate::platform::net::iface::reserve_name("wlan%d");
    let device = TcbArc::new(Device::from_boxed_service(name, service));
    #[cfg(feature = "builtin")]
    {
        // A disconnect during attach removed the DEVICES entry (and
        // released the claim): never publish the stale station.
        if !super::still_bound(&_bound) {
            device.close();
            return Err(service_runtime::Error::State);
        }
        crate::platform::net::registry()
            .register(&authority, Registered(device.clone()))
            .map_err(|_| service_runtime::Error::Profile)?;
        *ACTIVE.lock() = Some(TcbArc::new(EndpointDevice(device.clone())));
        crate::platform::net::iface::register(name, device.mac, send);
        crate::platform::net::iface::set_link_state(name, false);
        let registration =
            crate::platform::net::iface::lookup(name).ok_or(service_runtime::Error::State)?;
        device.bind_admin(registration)?;
        crate::platform::net::iface::install_rx_drain(drain);
        narf_wireless::registry::register(device.clone());
        // Again, now that a disconnect finds the station: one that came
        // since the look above may have found none.
        if !super::still_bound(&_bound) {
            device.close();
            retract(&device, name);
            return Err(service_runtime::Error::State);
        }
    }
    // `rtl.ko`: the module netdev (no wiphy for a USB function), its TX
    // entering through the same send hook; the device stays unbound from
    // an administrative target, so it is open from publication on.
    #[cfg(feature = "module")]
    {
        *ACTIVE.lock() = Some(TcbArc::new(EndpointDevice(device.clone())));
        crate::platform::scheduler::spawn(device.clone().module_open());
        crate::module_netdev::attach_usb(
            device.clone(),
            alloc::boxed::Box::new(|bytes| send(bytes, crate::platform::net::TxMeta::default())),
        )
        .map_err(|_| service_runtime::Error::Profile)?;
    }
    crate::watchdog_work::start(&device, WATCHDOG_MS);
    let worker = device.clone();
    crate::platform::spawn_polled(async move {
        // A withdrawn/terminal station releases its worker so a
        // re-probe does not accumulate dead owners.
        while !worker.failed.load(Ordering::Acquire) {
            worker.drain();
            worker.maintain().await;
            crate::platform::time::sleep_cycles(crate::platform::time::wall::ns_to_cycles(
                1_000_000,
            ))
            .await;
        }
    });
    Ok(device)
}
/// `schedule_delayed_work(&priv->ra_watchdog, 2 * HZ)`.
const WATCHDOG_MS: u64 = 2000;
/// `priv->ra_watchdog`; a failed device is terminal and stops it.
impl<C: ControlIo + 'static, B: PacketIo + 'static, E: Environment + 'static>
    crate::watchdog_work::Watchdog for Device<C, B, E>
where
    Self: Send + Sync,
{
    fn watchdog_stopped(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }
    fn watchdog_step(
        self: TcbArc<Self>,
    ) -> core::pin::Pin<Box<dyn core::future::Future<Output = ()> + Send>> {
        Box::pin(async move { self.watchdog().await })
    }
}
impl<C: ControlIo + 'static, B: PacketIo + 'static, E: Environment + 'static> Interface
    for Device<C, B, E>
{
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
impl<C: ControlIo + 'static, B: PacketIo + 'static, E: Environment + 'static> WirelessNetIface
    for Device<C, B, E>
{
    fn supports_handshake_offload(&self) -> bool {
        true
    }
    fn reports_disconnect_events(&self) -> bool {
        true
    }
    fn supports_scan_dwell(&self) -> bool {
        true
    }
    fn max_scan_ssids(&self) -> u8 {
        1
    }
    fn max_scan_ie_len(&self) -> u16 {
        super::probe_runtime::MAX_IE as u16
    }
    fn connected_bssid(&self) -> Option<[u8; 6]> {
        let packed = self.bssid.load(Ordering::Acquire).to_le_bytes();
        (packed[7] != 0).then(|| packed[..6].try_into().unwrap())
    }
    fn cipher_suites(&self) -> &'static [u32] {
        &[0x000fac04]
    }
    fn scan_information_elements(&self, bssid: [u8; 6]) -> Option<Vec<u8>> {
        self.state
            .try_lock()?
            .service
            .candidates()
            .into_iter()
            .find(|b| b.bssid() == bssid)
            .map(|b| b.information_elements().to_vec())
    }
    fn get_wireless_info(&self) -> narf_wireless::WirelessIfaceInfo {
        use narf_wireless::iface::*;
        WirelessIfaceInfo {
            base_name: self.name.clone(),
            base_mac: self.mac,
            bands: vec![WirelessBand {
                freq_mhz: 2400,
                channels: (1..=13).collect(),
            }],
            modes: WirelessModes::STATION,
            hw_caps: HwCaps {
                ht_supported: self.ht && !self.closed.load(Ordering::Acquire),
                vht_supported: false,
                he_supported: false,
                eht_supported: false,
            },
        }
    }
    fn phy_capabilities(&self, band: u32) -> Option<narf_wireless::iface::PhyCapabilities> {
        (band == 2400 && self.ht && !self.closed.load(Ordering::Acquire)).then(|| {
            narf_wireless::iface::PhyCapabilities {
                ht: if self.ht40 {
                    super::ht_runtime::wide_ht()
                } else {
                    narf_wireless::association::phy::LocalHt::siso20(false, false)
                }
                .capability_body(),
                vht: None,
            }
        })
    }
    async fn scan(&self, request: ScanRequest) -> Result<Vec<BssInfo>, WirelessError> {
        let (mut channels, dwell) = validate_scan(&request)?;
        let mut state = self.control_state(false).await?;
        if !matches!(
            state.service.phase(),
            service_runtime::Phase::Passive | service_runtime::Phase::Connected
        ) {
            return Err(WirelessError::Busy);
        }
        // The retained Service/Station attempts set this shared failure flag
        // before the awaiting future is dropped. Withdraw the original
        // registration immediately; never wait for a later network drain to
        // notice cancellation. Pure request refusal leaves the flag clear.
        let _publication = ScanPublication(|| {
            if self.failed.load(Ordering::Acquire) {
                self.close();
            }
        });
        if channels.is_empty() {
            channels = state.service.scan_channels().map_err(wireless_error)?;
        }
        if request.active {
            let ssid = request.ssids.first().map_or(&[][..], Vec::as_slice);
            state
                .service
                .active_scan(
                    &channels,
                    dwell,
                    request.duration_mandatory,
                    ssid,
                    &request.extra_ies,
                )
                .await
                .map_err(wireless_error)?;
        } else {
            state
                .service
                .passive_scan(&channels, dwell, request.duration_mandatory)
                .await
                .map_err(wireless_error)?;
        }
        Ok(state
            .service
            .candidates()
            .into_iter()
            .filter(|b| {
                channels.contains(&b.channel())
                    && (request.ssids.is_empty()
                        || request
                            .ssids
                            .iter()
                            .any(|ssid| ssid.is_empty() || ssid == b.ssid()))
            })
            .map(bss_info)
            .collect())
    }
    async fn associate(&self, request: AssociateRequest) -> Result<(), WirelessError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(WirelessError::HardwareError);
        }
        if !(1..=13).contains(&request.channel)
            || request.frequency_mhz != 2407 + request.channel * 5
        {
            return Err(WirelessError::NotSupported);
        }
        let (mode, pmk) = match request.security {
            SecurityConfig::Open => (SecurityMode::Open, None),
            SecurityConfig::Wpa2 { psk } => (SecurityMode::Wpa2Psk, Some(Zeroizing::new(psk))),
            _ => return Err(WirelessError::NotSupported),
        };
        let mut state = self.control_state(false).await?;
        if state.service.phase() != service_runtime::Phase::Passive {
            return Err(WirelessError::Busy);
        }
        if !state.service.candidates().iter().any(|bss| {
            bss.bssid() == request.bssid
                && u32::from(bss.channel()) == request.channel
                && bss.ssid() == request.ssid
        }) {
            return Err(WirelessError::InvalidArgs);
        }
        state.clear_transmit();
        let result = crate::future_heap::build(|| {
            state
                .service
                .connect(request.bssid, &request.ssid, mode, pmk, &request.ie)
        })
        .await;
        if result.is_ok() {
            self.refresh_receive(&mut state);
            match state.service.current().and_then(|authority| {
                authority
                    .invoke(|| self.link(state.service.connected_peer()))
                    .map_err(service_runtime::Error::Radio)
            }) {
                Ok(()) => (),
                Err(_) => {
                    self.close();
                    return Err(WirelessError::HardwareError);
                }
            }
        } else {
            self.close();
        }
        result.map_err(wireless_error)
    }
    async fn disassociate(&self) -> Result<(), WirelessError> {
        self.closed.store(true, Ordering::Release);
        *self.rx.lock() = None;
        self.link(None);
        let mut state = self.control_state(true).await?;
        // A previous association/progress owner may have published up while
        // this caller waited. Serialize the final close with those publishers.
        self.link(None);
        state.clear_transmit();
        let result = state.service.disconnect().await.map_err(wireless_error);
        // Safe rejoin: a completed disconnect leaves a Passive service with a
        // fresh receive owner. Reopen admission under the same state guard;
        // any stale publisher re-reads the (absent) peer and the next station
        // gets a new RX Narf-Ring generation. A failed teardown stays closed.
        if result.is_ok()
            && state.service.phase() == service_runtime::Phase::Passive
            && !self.failed.load(Ordering::Acquire)
            && self.administratively_open()
        {
            state.epoch = 0;
            self.closed.store(false, Ordering::Release);
        }
        result
    }
    async fn set_config(&self, cfg: WirelessConfig) -> Result<(), WirelessError> {
        if cfg.tx_power_dbm.is_some() || !(1..=13).contains(&cfg.channel) {
            return Err(WirelessError::NotSupported);
        }
        let mut state = self.control_state(false).await?;
        state
            .service
            .select_channel(u8::try_from(cfg.channel).map_err(|_| WirelessError::InvalidArgs)?)
            .await
            .map_err(wireless_error)
    }
}

#[cfg(any(test, feature = "kernel-test"))]
pub(super) mod publication_test {
    use super::*;
    use core::{future::Future, pin::pin, task::Context};

    /// The composed USB fixture supplies the joined production service. Keep
    /// private state access here rather than exposing it to sibling fixtures.
    pub(in crate::rtl8xxxu) async fn disconnect_after_old_publication<
        C: ControlIo + 'static,
        B: PacketIo + 'static,
        E: Environment + 'static,
    >(
        device: &Device<C, B, E>,
        peer: [u8; 6],
    ) -> Result<(), &'static str> {
        let state = device.state.try_lock().ok_or("EU fixture state busy")?;
        let mut disconnect = pin!(device.disassociate());
        if disconnect
            .as_mut()
            .poll(&mut Context::from_waker(core::task::Waker::noop()))
            .is_ready()
            || device.link_up()
            || device.connected_bssid().is_some()
        {
            return Err("EU disconnect did not close before waiting for state");
        }
        if state.service.connected_peer() != Some(peer) {
            return Err("EU fixture lacks the previous authorized publisher");
        }
        // The same publication as progress(), still under its state guard.
        device.link(state.service.connected_peer());
        if device.link_up() || device.connected_bssid().is_some() {
            return Err("EU terminal publication fence admitted the old publisher");
        }
        drop(state);
        disconnect
            .await
            .map_err(|_| "EU interleaved USB disconnect")
    }
}
fn validate_scan(request: &ScanRequest) -> Result<(Vec<u8>, u64), WirelessError> {
    if request.random_mac.is_some()
        || request.colocated_6ghz
        || !request.active && !request.extra_ies.is_empty()
        || request.active && request.ssids.len() > 1
        || request.ssids.iter().any(|s| s.len() > 32)
        || request.ssids.len() > 32
    {
        return Err(WirelessError::NotSupported);
    }
    let mut channels = Vec::<u8>::new();
    if request.frequencies_mhz.is_empty() {
        for channel in &request.channels {
            if !(1..=13).contains(channel) {
                return Err(WirelessError::NotSupported);
            }
            let channel = u8::try_from(*channel).map_err(|_| WirelessError::InvalidArgs)?;
            if !channels.contains(&channel) {
                channels.push(channel);
            }
        }
    } else {
        for frequency in &request.frequencies_mhz {
            if !(2412..=2472).contains(frequency) || (*frequency - 2407) % 5 != 0 {
                return Err(WirelessError::NotSupported);
            }
            let channel = ((*frequency - 2407) / 5) as u8;
            if !channels.contains(&channel) {
                channels.push(channel);
            }
        }
    }
    let dwell = match request.duration_tu {
        Some(duration @ 1..=1000) => (u64::from(duration) * 1024).div_ceil(1000),
        Some(_) => return Err(WirelessError::InvalidArgs),
        None if request.duration_mandatory => return Err(WirelessError::InvalidArgs),
        None => 200,
    };
    Ok((channels, dwell))
}
fn bss_info(b: Candidate) -> BssInfo {
    let security = if b.ap_rsne().is_some() {
        narf_wireless::scan::BssSecurity::Wpa2
    } else if b.capability() & 0x10 != 0 {
        narf_wireless::scan::BssSecurity::Wep
    } else {
        narf_wireless::scan::BssSecurity::Open
    };
    BssInfo {
        bssid: b.bssid(),
        ssid: b.ssid().to_vec(),
        frequency_mhz: 2407 + u32::from(b.channel()) * 5,
        channel: u32::from(b.channel()),
        rssi: i8::MIN,
        security,
    }
}
fn offloads_admitted(meta: crate::platform::net::TxMeta) -> bool {
    meta.csum_l4.is_none() && meta.tso_mss.is_none() && meta.vlan_tag.is_none()
}
fn transmit_admitted(bytes: &[u8], own: [u8; 6]) -> bool {
    (14..=1514).contains(&bytes.len())
        && bytes[6..12] == own
        && bytes[..6] != [0; 6]
        && u16::from_be_bytes([bytes[12], bytes[13]]) >= 0x600
        && !matches!(&bytes[12..14], [0x88, 0x8e] | [0x80, 0xf3] | [0x81, 0x37])
}
fn wireless_error(error: service_runtime::Error) -> WirelessError {
    match error {
        service_runtime::Error::State => WirelessError::Busy,
        service_runtime::Error::Profile | service_runtime::Error::Management(_) => {
            WirelessError::InvalidArgs
        }
        service_runtime::Error::Entropy => WirelessError::NotSupported,
        service_runtime::Error::Station(super::station_runtime::Error::Timeout) => {
            WirelessError::Timeout
        }
        _ => WirelessError::HardwareError,
    }
}
struct Registered<C: ControlIo, B: PacketIo, E: Environment>(TcbArc<Device<C, B, E>>);
impl<C: ControlIo + 'static, B: PacketIo + 'static, E: Environment + 'static> Interface
    for Registered<C, B, E>
{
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
