// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file:
// - drivers/net/usb/usbnet.c (GPL-2.0+): rx_submit, rx_complete,
//   usbnet_status_start, usbnet_terminate_urbs, usbnet_suspend, usbnet_resume.
// Linux kernel credits: see LICENSES.md.

//! What the drivers of USB network adapters share: how their tasks receive,
//! and what happens to them in a system sleep.
//!
//! The tasks of an adapter use it in [`Turn`]s. A sleep ends the transfers that
//! wait for the device, waits until no turn is left, and has the [`Chip`] do
//! what the driver's `suspend` does. No turn starts before the chip has
//! resumed, so a frame to be sent meanwhile is refused.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::{poll_fn, Future};
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use core::task::{Poll, Waker};

use async_trait::async_trait;
use narf_bus::wakeup;
use narf_lib::sync::IrqSafeSpinLock;
use narf_power::system_pm::{AsyncSystemPm, SystemPmFuture};
use narf_time::Deadline;

use crate::attach::NicPumpAction;
use crate::device::{BulkToken, USBDevice, UsbError};
use crate::xhci::EndpointKind;

/// The most that a host controller driver takes at once, which is a whole
/// number of packets of any size.
const PIECE: usize = 4096;
/// How long a transfer may be over without anyone hearing of it.
const BACKSTOP_MS: u64 = 250;
/// How long the turns of an adapter may take to end once it is to sleep.
const QUIET_MS: u64 = 2_000;
/// How long the device may take for a frame.
const TX_MS: u64 = 250;

/// The events of Wake-on-LAN (`include/uapi/linux/ethtool.h`).
pub(crate) const WAKE_PHY: u32 = 1 << 0;
pub(crate) const WAKE_UCAST: u32 = 1 << 1;
pub(crate) const WAKE_MCAST: u32 = 1 << 2;
pub(crate) const WAKE_BCAST: u32 = 1 << 3;
pub(crate) const WAKE_ARP: u32 = 1 << 4;
pub(crate) const WAKE_MAGIC: u32 = 1 << 5;

// ── waiting ───────────────────────────────────────────────────────────

/// The tasks to wake when something changes.
#[derive(Debug)]
pub(crate) struct Wakers(IrqSafeSpinLock<Vec<Waker>>);

impl Wakers {
    pub(crate) const fn new() -> Self {
        Self(IrqSafeSpinLock::new(Vec::new()))
    }

    pub(crate) fn add(&self, waker: &Waker) {
        let mut all = self.0.lock();
        if !all.iter().any(|w| w.will_wake(waker)) {
            all.push(waker.clone());
        }
    }

    /// Wake them all. Call after the change is there to be seen.
    pub(crate) fn wake(&self) {
        let all = core::mem::take(&mut *self.0.lock());
        all.into_iter().for_each(Waker::wake);
    }

    /// Wait until `ready` has something; `None` at the time `until`.
    pub(crate) async fn wait<T>(
        &self,
        until: Option<Deadline>,
        mut ready: impl FnMut() -> Option<T>,
    ) -> Option<T> {
        let mut nap = until.map(narf_time::sleep_until);
        poll_fn(|cx| {
            if let Some(found) = ready() {
                return Poll::Ready(Some(found));
            }
            self.add(cx.waker());
            // It may have come before the registration.
            if let Some(found) = ready() {
                return Poll::Ready(Some(found));
            }
            match &mut nap {
                Some(nap) => Future::poll(Pin::new(nap), cx).map(|()| None),
                None => Poll::Pending,
            }
        })
        .await
    }
}

// ── the adapter ───────────────────────────────────────────────────────

/// What a driver does with its chip over a system sleep.
#[async_trait]
pub(crate) trait Chip: core::fmt::Debug + Send + Sync {
    /// Whether the driver has a `reset_resume`.
    fn has_reset_resume(&self) -> bool {
        true
    }

    /// The first part of `reset_resume`, while the bus resumes: the device has
    /// its address and its `config` again, and nothing more. The interface
    /// settings and the endpoints are set. False if that fails.
    async fn restart(&self, device: &USBDevice, config: &[u8]) -> bool;

    /// The part of the driver's `suspend` after `usbnet_suspend`.
    async fn suspend(&self, _device: &USBDevice) {}

    /// The part of `resume`, or of `reset_resume` if the device was `reset`,
    /// before `usbnet_resume`.
    async fn resume(&self, _device: &USBDevice, _reset: bool) {}
}

/// Whether the tasks of an adapter may use it.
#[derive(Debug)]
struct Gate {
    /// `EVENT_DEV_ASLEEP`, for a sleep of the system.
    asleep: AtomicBool,
    /// Its port is to sleep, or does. The tasks see that in their record.
    parked: AtomicBool,
    gone: AtomicBool,
    /// The turns under way.
    turns: AtomicU32,
    /// Something changed that decides whether the tasks go on.
    changed: Wakers,
}

/// The use of an adapter by one of its tasks, or by a sender.
#[derive(Debug)]
pub(crate) struct Turn(Arc<Gate>);

impl Drop for Turn {
    fn drop(&mut self) {
        let gate = &self.0;
        let last = gate.turns.fetch_sub(1, Ordering::SeqCst) == 1;
        let awaited = gate.asleep.load(Ordering::SeqCst) || gate.parked.load(Ordering::SeqCst);
        if last && awaited {
            gate.changed.wake();
        }
    }
}

impl Gate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            asleep: AtomicBool::new(false),
            parked: AtomicBool::new(false),
            gone: AtomicBool::new(false),
            turns: AtomicU32::new(0),
            changed: Wakers::new(),
        })
    }

    fn stopped(&self) -> bool {
        self.asleep.load(Ordering::SeqCst) || self.gone.load(Ordering::SeqCst)
    }

    /// A turn, unless the adapter sleeps or is gone.
    fn try_turn(self: &Arc<Self>) -> Option<Turn> {
        self.turns.fetch_add(1, Ordering::SeqCst);
        // Counted before the look, so that whoever stops the adapter either
        // sees this turn or is seen here.
        let turn = Turn(self.clone());
        (!self.stopped()).then_some(turn)
    }

    async fn turn(self: &Arc<Self>, action: impl Fn() -> NicPumpAction) -> Option<Turn> {
        let next = || {
            if self.gone.load(Ordering::SeqCst) {
                return Some(None);
            }
            match action() {
                NicPumpAction::Exit => Some(None),
                NicPumpAction::Park => None,
                NicPumpAction::Transfer => self.try_turn().map(Some),
            }
        };
        self.changed.wait(None, next).await.flatten()
    }

    /// Wait until no turn is left (`usbnet_terminate_urbs`). False if one is
    /// still there at the end of the time.
    async fn quiet(&self, limit_ms: u64) -> bool {
        self.changed.wake();
        let until = Deadline::after_ms(limit_ms);
        let quiet = || (self.turns.load(Ordering::SeqCst) == 0).then_some(());
        self.changed.wait(Some(until), quiet).await.is_some()
    }

    fn set(&self, what: &AtomicBool, to: bool) {
        what.store(to, Ordering::SeqCst);
        self.changed.wake();
    }
}

/// One bound network adapter.
#[derive(Debug)]
pub(crate) struct Adapter {
    device: Arc<USBDevice>,
    chip: Box<dyn Chip>,
    /// The device was reset since the last resume.
    reset: AtomicBool,
    gate: Arc<Gate>,
}

impl Adapter {
    pub(crate) fn device(&self) -> &USBDevice {
        &self.device
    }

    /// Do `work` with the device for a caller outside of the executor. `None`
    /// while the adapter sleeps, or once it is gone.
    pub(crate) fn run<F: Future>(&self, work: F) -> Option<F::Output> {
        let _turn = self.gate.try_turn()?;
        Some(narf_scheduler::block_on(work))
    }

    fn is(&self, controller: u8, slot: u8) -> bool {
        (self.device.controller_id(), self.device.slot_id()) == (controller, slot)
    }

    /// Wait for a turn, as long as `action` says to park. `None` once the task
    /// is to end.
    pub(crate) async fn turn(&self, action: impl Fn() -> NicPumpAction) -> Option<Turn> {
        self.gate.turn(action).await
    }

    /// `usbnet_suspend`, and the chip's part.
    async fn suspend(&self) {
        self.gate.set(&self.gate.asleep, true);
        let _ = self.gate.quiet(QUIET_MS).await;
        self.chip.suspend(&self.device).await;
    }

    /// The chip's part, and `usbnet_resume`.
    async fn resume(&self) {
        let reset = self.reset.swap(false, Ordering::SeqCst);
        self.chip.resume(&self.device, reset).await;
        self.gate.set(&self.gate.asleep, false);
    }
}

/// The adapters of the drivers that use this module.
static ADAPTERS: IrqSafeSpinLock<Vec<Arc<Adapter>>> = IrqSafeSpinLock::new(Vec::new());

/// The adapter in `(controller, slot)`.
pub(crate) fn of(controller: u8, slot: u8) -> Option<Arc<Adapter>> {
    let all = ADAPTERS.lock();
    all.iter().find(|a| a.is(controller, slot)).cloned()
}

/// The device in `(controller, slot)`, for a driver that is not given one.
pub(crate) fn device_in(controller: u8, slot: u8) -> Option<Arc<USBDevice>> {
    let dev = crate::usbdev::find(controller, slot)?;
    let mut device = crate::device::in_slot(controller, slot, dev.root_port, dev.speed())?;
    device.set_ids(dev.vendor(), dev.product_id());
    Some(Arc::new(device))
}

/// `usbnet_probe`, for what this module does.
pub(crate) fn attach(device: Arc<USBDevice>, chip: Box<dyn Chip>) -> Arc<Adapter> {
    detach(device.controller_id(), device.slot_id());
    let adapter = Arc::new(Adapter {
        device,
        chip,
        reset: AtomicBool::new(false),
        gate: Gate::new(),
    });
    ADAPTERS.lock().push(adapter.clone());
    adapter
}

/// `usbnet_disconnect`: the adapter's tasks end.
pub(crate) fn detach(controller: u8, slot: u8) {
    let gone = {
        let mut all = ADAPTERS.lock();
        let at = all.iter().position(|a| a.is(controller, slot));
        at.map(|at| all.swap_remove(at))
    };
    if let Some(gone) = gone {
        gone.gate.set(&gone.gate.gone, true);
    }
}

/// The record of the adapter in `(controller, slot)` says now that its tasks
/// are to park, since the port is to be suspended. Wait until they do.
pub(crate) async fn park(controller: u8, slot: u8) {
    if let Some(adapter) = of(controller, slot) {
        adapter.gate.set(&adapter.gate.parked, true);
        let _ = adapter.gate.quiet(QUIET_MS).await;
    }
}

/// The record says now that the tasks go on.
pub(crate) fn unpark(controller: u8, slot: u8) {
    if let Some(adapter) = of(controller, slot) {
        adapter.gate.set(&adapter.gate.parked, false);
    }
}

/// `usbnet_start_xmit`: hand `data` to the endpoint `dci` of the adapter in
/// `(controller, slot)`. Not while it sleeps, and not from a task that the
/// executor polls.
pub(crate) fn send(controller: u8, slot: u8, dci: u8, data: &[u8]) -> Result<usize, UsbError> {
    let adapter = of(controller, slot).ok_or(UsbError::StaleSlot)?;
    let _turn = adapter.gate.try_turn().ok_or(UsbError::NotConfigured)?;
    narf_scheduler::block_on(async {
        match adapter.device.controller() {
            Some(xhci) => xhci
                .bulk_out_by(slot, dci, data, Deadline::after_ms(TX_MS))
                .await
                .map_err(UsbError::from_xhci),
            None => adapter.device.bulk_out(dci, data).await,
        }
    })
}

/// Whether the adapter in `(controller, slot)` sleeps. It may not even resume
/// its port then.
pub(crate) fn is_asleep(controller: u8, slot: u8) -> bool {
    of(controller, slot).is_some_and(|a| a.gate.asleep.load(Ordering::SeqCst))
}

// ── receiving ─────────────────────────────────────────────────────────

/// An endpoint that a task of an adapter receives from: the frames, or the
/// status.
#[derive(Debug)]
pub(crate) struct Receiver {
    adapter: Arc<Adapter>,
    address: u8,
    buf: Vec<u8>,
    /// What the pieces of the transfer so far have brought.
    filled: usize,
    /// The piece under way.
    token: Option<BulkToken>,
}

impl Receiver {
    /// Transfers of up to `length` bytes from the endpoint `address`.
    pub(crate) fn new(adapter: &Arc<Adapter>, address: u8, length: usize) -> Self {
        Self {
            adapter: adapter.clone(),
            address,
            buf: alloc::vec![0; length],
            filled: 0,
            token: None,
        }
    }

    /// The first `n` bytes of what was received last.
    pub(crate) fn data(&self, n: usize) -> &[u8] {
        &self.buf[..n]
    }

    fn dci(&self) -> u8 {
        crate::bulk::dci_for(self.address)
    }

    /// The next transfer, which may take for ever. `None` if the turn has to
    /// end, for the reasons of [`Adapter::turn`]: the transfer was taken back.
    pub(crate) async fn receive(
        &mut self,
        _turn: &Turn,
        action: impl Fn() -> NicPumpAction,
    ) -> Result<Option<usize>, UsbError> {
        self.filled = 0;
        let result = loop {
            let piece = self.filled..self.buf.len().min(self.filled + PIECE);
            match self.receive_piece(piece.clone(), &action).await {
                Ok(Some(n)) => {
                    self.filled += n;
                    // A piece that is not full ends with a short packet.
                    if n < piece.len() || self.filled == self.buf.len() {
                        break Ok(Some(self.filled));
                    }
                }
                ended => break ended,
            }
        };
        self.adapter.unwatch(self.dci());
        if !matches!(result, Ok(Some(_))) {
            self.cancel().await;
        }
        result
    }

    async fn receive_piece(
        &mut self,
        piece: core::ops::Range<usize>,
        action: &impl Fn() -> NicPumpAction,
    ) -> Result<Option<usize>, UsbError> {
        let dci = self.dci();
        let device = &self.adapter.device;
        let mut nap: Option<(u64, narf_time::SleepUntil)> = None;
        poll_fn(|cx| {
            // Registered first: what comes after the look wakes us.
            self.adapter.watch(dci, cx.waker());
            self.adapter.gate.changed.add(cx.waker());
            loop {
                if self.token.is_none() {
                    let status = device.endpoint_kind(dci) == Some(EndpointKind::InterruptIn);
                    let begun = if status {
                        device.begin_interrupt_in(dci, piece.len())
                    } else {
                        device.begin_bulk_in(dci, piece.len())
                    };
                    match begun {
                        Ok(token) => self.token = Some(token),
                        // Others use the device.
                        Err(e) if e.is_busy() => {}
                        Err(e) => return Poll::Ready(Err(e)),
                    }
                }
                if let Some(token) = &self.token {
                    match device.poll_bulk_in(token, &mut self.buf[piece.clone()]) {
                        Ok(Some(n)) => {
                            self.token = None;
                            return Poll::Ready(Ok(Some(n)));
                        }
                        Ok(None) => {}
                        Err(e) => return Poll::Ready(Err(e)),
                    }
                }
                if self.adapter.gate.stopped() || action() != NicPumpAction::Transfer {
                    return Poll::Ready(Ok(None));
                }
                let heard = self.token.is_some() && self.adapter.hears();
                let every = if heard { BACKSTOP_MS } else { 1 };
                if nap.as_ref().is_none_or(|(was, _)| *was != every) {
                    nap = Some((every, narf_time::sleep_ms(every)));
                }
                if let Some((_, nap)) = &mut nap {
                    if Future::poll(Pin::new(nap), cx).is_pending() {
                        return Poll::Pending;
                    }
                }
                nap = None;
            }
        })
        .await
    }

    /// `unlink_urbs`, and the end of a halt (`EVENT_RX_HALT`), so that the
    /// endpoint can be used again.
    async fn cancel(&mut self) {
        let device = &self.adapter.device;
        let token = self.token.take();
        if device.endpoint_halted(self.dci()) {
            // The transfer goes with the halt.
            let _ = device.clear_endpoint_halt(self.address).await;
        } else if let Some(token) = token {
            let _ = device.retire_bulk(&token).await;
        }
    }
}

/// After so many failed transfers in a row a task gives up: the device is gone.
pub(crate) const MAX_ERRORS: u32 = 16;

/// Give `take` every transfer of up to `length` bytes from the endpoint
/// `address`, until the task is to end (`rx_complete`, `intr_complete`).
pub(crate) async fn pump(
    adapter: &Arc<Adapter>,
    address: u8,
    length: usize,
    action: impl Fn() -> NicPumpAction,
    mut take: impl FnMut(&[u8]),
) {
    let mut receiver = Receiver::new(adapter, address, length);
    let mut errors = 0;
    while let Some(turn) = adapter.turn(&action).await {
        match receiver.receive(&turn, &action).await {
            Ok(Some(n)) => {
                errors = 0;
                take(receiver.data(n));
            }
            Ok(None) => {}
            Err(_) if errors + 1 >= MAX_ERRORS => break,
            Err(_) => {
                errors += 1;
                narf_scheduler::yield_now().await;
            }
        }
    }
}

impl Adapter {
    fn watch(&self, dci: u8, waker: &Waker) {
        if let Some(xhci) = self.device.controller() {
            xhci.set_endpoint_waker(self.device.slot_id(), dci, waker);
        }
    }

    fn unwatch(&self, dci: u8) {
        if let Some(xhci) = self.device.controller() {
            xhci.clear_endpoint_waker(self.device.slot_id(), dci);
        }
    }

    /// Whether the end of a transfer wakes its task.
    fn hears(&self) -> bool {
        let xhci = self.device.controller();
        xhci.is_some_and(|xhci| xhci.has_event_interrupt())
    }
}

// ── the system sleep ──────────────────────────────────────────────────

/// Whether the driver of `(controller, slot)` uses this module and has a
/// `reset_resume`.
pub(crate) fn is_bound(controller: u8, slot: u8) -> bool {
    of(controller, slot).is_some_and(|a| a.chip.has_reset_resume())
}

/// `reset_resume` of the adapter in `(controller, slot)`, up to what waits for
/// the resume of the drivers.
pub(crate) async fn reset_resume(controller: u8, slot: u8, config: &[u8]) -> bool {
    let Some(adapter) = of(controller, slot) else {
        return false;
    };
    adapter.reset.store(true, Ordering::SeqCst);
    adapter.chip.restart(&adapter.device, config).await
}

struct UsbnetPm;

async fn for_each_adapter(suspend: bool) {
    let all: Vec<Arc<Adapter>> = ADAPTERS.lock().clone();
    for adapter in all {
        if suspend {
            adapter.suspend().await;
        } else {
            adapter.resume().await;
        }
    }
}

impl AsyncSystemPm for UsbnetPm {
    // An adapter that does not answer does not keep the system awake.
    fn prepare_suspend<'a>(&'a self) -> SystemPmFuture<'a> {
        Box::pin(async {
            for_each_adapter(true).await;
            Ok(())
        })
    }

    fn resume_from_suspend<'a>(&'a self) -> SystemPmFuture<'a> {
        Box::pin(async {
            for_each_adapter(false).await;
            Ok(())
        })
    }
}

/// Register the adapters' part of a system sleep. Called once from the
/// Stage::Subsys initcalls of this crate.
pub(crate) fn register_pm() {
    narf_power::system_pm::register_async_system_pm("usbnet", Arc::new(UsbnetPm));
}

/// `device_can_wakeup(&udev->dev)`.
pub(crate) fn can_wakeup(controller: u8, slot: u8) -> bool {
    // `power/wakeup` of one that cannot is an empty line.
    crate::usb_power::wakeup_device(controller, slot)
        .is_some_and(|device| wakeup::wakeup_show(device) != "\n")
}

/// `device_set_wakeup_enable(&udev->dev, on)` of a driver whose Wake-on-LAN
/// setting decides about the `power/wakeup` of its device.
pub(crate) fn set_wakeup_enable(controller: u8, slot: u8, on: bool) {
    if let Some(device) = crate::usb_power::wakeup_device(controller, slot) {
        let state: &[u8] = if on { b"enabled" } else { b"disabled" };
        // One that cannot wake stays off.
        let _ = wakeup::wakeup_store(device, state);
    }
}

#[cfg(feature = "kernel-test")]
#[path = "usbnet_tests.rs"]
mod tests;
