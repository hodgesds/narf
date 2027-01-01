// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2003-2006 David Hollis <dhollis@davehollis.com>
// Copyright (C) 2005 Phil Chang <pchang23@sbcglobal.net>
// Copyright (C) 2006 James Painter <jamie.painter@iname.com>
// Copyright (c) 2002-2003 TiVo Inc.
// Copyright (C) 2000-2005 by David Brownell
// Linux sources for this file:
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/usb/asix_devices.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/usb/usbnet.c
// Modified 2026-12-24: rewritten in Rust over NARF's USB host stack.
// Linux kernel credits: see LICENSES.md.

//! ASIX USB 2.0 Ethernet adapters: AX88172, AX88772 (with A, B and C),
//! AX88172A and AX88178, Linux's `asix` driver.
//!
//! - `hw`: the registers, the framing and the table of adapters.
//! - `phy`: the PHY behind the adapter's MII bus.
//! - `chip`: bringing an adapter up and following its link.
//! - `net`: the network interface and its tasks.
//! - `selftest`: `ethtool -t`.
//!
//! This module finds the adapters and carries their transfers.

pub mod chip;
pub mod hw;
pub mod net;
pub mod phy;
pub mod selftest;
#[cfg(any(test, feature = "kernel-test"))]
mod tests;

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::Waker;

use async_trait::async_trait;
use narf_lib::sync::IrqSafeSpinLock;

use crate::class_registry::{
    register_class_driver_with_unbind, register_suspend_hook, SuspendFuture, SuspendOutcome,
    UsbClassMatch, UsbProbeError,
};
use crate::control::{clear_feature, set_configuration, FEATURE_ENDPOINT_HALT, RT_RECIP_ENDPOINT};
use crate::device::{BulkToken, USBDevice, UsbError};
use crate::xhci::{EndpointConfig, EndpointKind, PortSpeed};
use chip::{AsixError, Bus, Chip, Pipe};
use narf_lib::tcb_arena::TcbArc;
use net::{Place, Port};

// ── the way to the device ─────────────────────────────────────────────

/// The endpoints of an adapter (`usbnet_get_endpoints`).
#[derive(Clone, Copy, Debug)]
struct Endpoints {
    /// The setting of the interface that has them.
    interface: u8,
    setting: u8,
    data_in: EndpointConfig,
    data_out: EndpointConfig,
    status: Option<EndpointConfig>,
}

impl Endpoints {
    /// The first setting with an endpoint for each direction.
    fn find(config: &[u8]) -> Option<Self> {
        const INTERFACE: u8 = 4;
        const ENDPOINT: u8 = 5;
        let mut found = None;
        let mut at = 0;
        let (mut interface, mut setting) = (0, 0);
        let (mut data_in, mut data_out, mut status) = (None, None, None);
        while at + 2 <= config.len() {
            let len = usize::from(config[at]);
            let Some(d) = config.get(at..at + len).filter(|d| d.len() >= 2) else {
                break;
            };
            at += len;
            match d[1] {
                INTERFACE if d.len() >= 9 => {
                    if found.is_some() {
                        break;
                    }
                    (interface, setting) = (d[2], d[3]);
                    (data_in, data_out, status) = (None, None, None);
                }
                ENDPOINT if d.len() >= 7 => {
                    let ep = |kind| EndpointConfig {
                        ep_addr: d[2],
                        max_packet: u16::from_le_bytes([d[4], d[5]]) & 0x07ff,
                        kind,
                        interval: d[6],
                        companion: None,
                    };
                    let slot = match (d[3] & 3, d[2] & 0x80 != 0) {
                        (2, true) => &mut data_in,
                        (2, false) => &mut data_out,
                        (3, true) => &mut status,
                        _ => continue,
                    };
                    let kind = match (d[3] & 3, d[2] & 0x80 != 0) {
                        (2, true) => EndpointKind::BulkIn,
                        (2, false) => EndpointKind::BulkOut,
                        _ => EndpointKind::InterruptIn,
                    };
                    slot.get_or_insert(ep(kind));
                }
                _ => {}
            }
            if let (Some(data_in), Some(data_out)) = (data_in, data_out) {
                found = Some(Self {
                    interface,
                    setting,
                    data_in,
                    data_out,
                    status,
                });
            }
        }
        found
    }
}

impl Endpoints {
    /// Select the setting and tell the host controller of the endpoints, once
    /// the device has its configuration.
    async fn set_up(&self, device: &USBDevice) -> Result<(), UsbError> {
        if self.setting != 0 {
            // USB_RECIP_INTERFACE, USB_REQ_SET_INTERFACE
            let (setting, interface) = (self.setting, self.interface);
            device
                .control_out(0x01, 0x0b, setting.into(), interface.into(), &[])
                .await?;
        }
        let mut all = vec![self.data_in, self.data_out];
        all.extend(self.status);
        device.configure_endpoints(&all).await
    }
}

/// The most the host controller drivers take at once, which is a whole number
/// of packets of any size.
const PIECE: usize = 4096;

/// How far a transfer is, which goes to the controller in pieces.
#[derive(Clone, Copy, Debug)]
struct Progress {
    length: usize,
    moved: usize,
}

impl Progress {
    /// The next piece.
    fn piece(&self) -> core::ops::Range<usize> {
        self.moved..self.length.min(self.moved + PIECE)
    }
    /// The piece ended after `n` bytes. The bytes of the whole transfer, if
    /// that is over: a piece that isn't full has ended with a short packet.
    fn ended(&mut self, n: usize) -> Option<usize> {
        let full = n >= self.piece().len();
        self.moved += n;
        (!full || self.moved >= self.length).then_some(self.moved)
    }
}

/// A transfer of a pipe.
#[derive(Debug)]
struct Transfer {
    progress: Progress,
    /// What is sent, as long as it may have to be handed over again.
    data: Vec<u8>,
    /// The piece under way. `None` while the controller has no time for it.
    token: Option<BulkToken>,
}

/// An adapter on NARF's USB stack.
#[derive(Debug)]
struct UsbBus {
    device: Arc<USBDevice>,
    endpoints: Endpoints,
    transfers: [IrqSafeSpinLock<Option<Transfer>>; 3],
}

impl UsbBus {
    fn endpoint(&self, pipe: Pipe) -> Option<u8> {
        match pipe {
            Pipe::In => Some(self.endpoints.data_in.ep_addr),
            Pipe::Out => Some(self.endpoints.data_out.ep_addr),
            Pipe::Status => self.endpoints.status.map(|e| e.ep_addr),
        }
    }
    fn dci(&self, pipe: Pipe) -> Result<u8, UsbError> {
        self.endpoint(pipe)
            .map(crate::bulk::dci_for)
            .ok_or(UsbError::NotConfigured)
    }
    fn transfer(&self, pipe: Pipe) -> &IrqSafeSpinLock<Option<Transfer>> {
        &self.transfers[pipe as usize]
    }

    /// Hand a piece to the controller, if that has time for it: one of `data`
    /// or of up to `length` bytes.
    fn submit(
        &self,
        pipe: Pipe,
        data: &[u8],
        length: usize,
    ) -> Result<Option<BulkToken>, UsbError> {
        let dci = self.dci(pipe)?;
        let token = match pipe {
            Pipe::In => self.device.begin_bulk_in(dci, length),
            Pipe::Out => self.device.begin_bulk_out(dci, data),
            Pipe::Status => self.device.begin_interrupt_in(dci, length),
        };
        match token {
            Err(e) if e.is_busy() => Ok(None),
            token => token.map(Some),
        }
    }

    async fn control_out(
        &self,
        request_type: u8,
        request: u8,
        value: u16,
        index: u16,
        data: &[u8],
    ) -> Result<(), UsbError> {
        patiently(|| {
            self.device
                .control_out(request_type, request, value, index, data)
        })
        .await
        .map(|_| ())
    }
}

/// How long others may use the device before a request gives up.
const BUSY_MS: u64 = 2_000;

/// Carry out `request`, waiting for others' use of the device.
async fn patiently<T, F>(mut request: impl FnMut() -> F) -> Result<T, UsbError>
where
    F: core::future::Future<Output = Result<T, UsbError>>,
{
    let patience = narf_time::Deadline::after_ms(BUSY_MS);
    loop {
        match request().await {
            Err(e) if e.is_busy() && !patience.expired() => narf_time::sleep_ms(1).await,
            r => return r,
        }
    }
}

#[async_trait]
impl Bus for UsbBus {
    async fn read(
        &self,
        request: u8,
        value: u16,
        index: u16,
        data: &mut [u8],
    ) -> Result<usize, UsbError> {
        let patience = narf_time::Deadline::after_ms(BUSY_MS);
        loop {
            // USB_DIR_IN | USB_TYPE_VENDOR | USB_RECIP_DEVICE
            let r = self.device.control_in(0xc0, request, value, index, data);
            match r.await {
                Err(e) if e.is_busy() && !patience.expired() => narf_time::sleep_ms(1).await,
                r => return r,
            }
        }
    }
    async fn write(
        &self,
        request: u8,
        value: u16,
        index: u16,
        data: &[u8],
    ) -> Result<(), UsbError> {
        self.control_out(0x40, request, value, index, data).await
    }
    async fn sleep_ms(&self, ms: u64) {
        narf_time::sleep_ms(ms).await;
    }
    async fn restart(&self) -> Result<(), UsbError> {
        for transfer in &self.transfers {
            // The controller has forgotten it.
            *transfer.lock() = None;
        }
        self.endpoints.set_up(&self.device).await
    }

    fn max_packet(&self) -> usize {
        usize::from(self.endpoints.data_out.max_packet)
    }
    /// `usbnet_update_max_qlen`.
    fn queue_bytes(&self) -> usize {
        const MAX_QUEUE_MEMORY: usize = 60 * 1518;
        match self.device.speed() {
            PortSpeed::High => MAX_QUEUE_MEMORY,
            PortSpeed::Super | PortSpeed::SuperPlus => 5 * MAX_QUEUE_MEMORY,
            PortSpeed::Full | PortSpeed::Low => 0,
        }
    }
    fn has_status(&self) -> bool {
        self.endpoints.status.is_some()
    }

    fn begin(&self, pipe: Pipe, data: &[u8], length: usize) -> Result<(), UsbError> {
        let mut slot = self.transfer(pipe).lock();
        if slot.is_some() {
            return Err(UsbError::HardwareError(0));
        }
        let length = match pipe {
            Pipe::Out => data.len(),
            _ => length,
        };
        let progress = Progress { length, moved: 0 };
        let first = progress.piece();
        let token = self.submit(pipe, data.get(first.clone()).unwrap_or(&[]), first.len())?;
        let keep = token.is_none() || length > PIECE;
        *slot = Some(Transfer {
            progress,
            data: if keep { data.to_vec() } else { Vec::new() },
            token,
        });
        Ok(())
    }
    fn poll(&self, pipe: Pipe, into: &mut [u8]) -> Result<Option<usize>, UsbError> {
        let mut slot = self.transfer(pipe).lock();
        let transfer = slot.as_mut().ok_or(UsbError::NotConfigured)?;
        loop {
            let piece = transfer.progress.piece();
            let Some(token) = &transfer.token else {
                let data = transfer.data.get(piece.clone()).unwrap_or(&[]);
                transfer.token = self.submit(pipe, data, piece.len())?;
                if transfer.token.is_none() {
                    return Ok(None);
                }
                continue;
            };
            // One that failed is kept, to be stopped.
            let moved = match pipe {
                Pipe::Out => self.device.poll_bulk_out(token)?,
                _ => {
                    let into = into.get_mut(piece).ok_or(UsbError::BufferTooSmall)?;
                    self.device.poll_bulk_in(token, into)?
                }
            };
            let Some(n) = moved else {
                return Ok(None);
            };
            transfer.token = None;
            if let Some(all) = transfer.progress.ended(n) {
                *slot = None;
                return Ok(Some(all));
            }
        }
    }
    async fn stop(&self, pipe: Pipe) -> Result<(), UsbError> {
        if self.halted(pipe) {
            return Ok(());
        }
        let Some(mut transfer) = self.transfer(pipe).lock().take() else {
            return Ok(());
        };
        let Some(token) = transfer.token.take() else {
            return Ok(());
        };
        match self.device.retire_bulk(&token).await {
            Ok(()) | Err(UsbError::StaleSlot) => Ok(()),
            Err(e) => {
                // The controller still has it, and nothing else can start.
                transfer.token = Some(token);
                *self.transfer(pipe).lock() = Some(transfer);
                Err(e)
            }
        }
    }
    fn halted(&self, pipe: Pipe) -> bool {
        self.dci(pipe)
            .is_ok_and(|dci| self.device.endpoint_halted(dci))
    }
    async fn clear_halt(&self, pipe: Pipe) -> Result<(), UsbError> {
        // `USBDevice::clear_endpoint_halt`, but for one that failed halfway.
        let ep = self.endpoint(pipe).ok_or(UsbError::NotConfigured)?;
        let dci = self.dci(pipe)?;
        let legacy = self.device.is_legacy();
        if legacy || self.halted(pipe) {
            patiently(|| self.device.reset_host_endpoint(dci)).await?;
            // It went with the halt.
            *self.transfer(pipe).lock() = None;
        }
        let s = clear_feature(RT_RECIP_ENDPOINT, FEATURE_ENDPOINT_HALT, ep.into());
        self.control_out(s.bm_request_type, s.b_request, s.w_value, s.w_index, &[])
            .await?;
        if legacy {
            self.device.reset_host_endpoint(dci).await?;
        }
        Ok(())
    }
    fn watch(&self, pipe: Pipe, waker: &Waker) {
        if let (Some(xhci), Ok(dci)) = (self.device.controller(), self.dci(pipe)) {
            xhci.set_endpoint_waker(self.device.slot_id(), dci, waker);
        }
    }
    fn heard(&self, pipe: Pipe) -> bool {
        // The older controllers' events are seen by looking, and what waits
        // for the controller has none.
        let begun = matches!(&*self.transfer(pipe).lock(), Some(t) if t.token.is_some());
        begun && matches!(self.device.controller(), Some(c) if c.has_event_interrupt())
    }
    fn unwatch(&self, pipe: Pipe) {
        if let (Some(xhci), Ok(dci)) = (self.device.controller(), self.dci(pipe)) {
            xhci.clear_endpoint_waker(self.device.slot_id(), dci);
        }
    }
}

// ── binding ───────────────────────────────────────────────────────────

/// Adapters that are being bound, numbered. One that goes away meanwhile is
/// taken off, and another may be in its place by the time that is noticed.
static BINDING: IrqSafeSpinLock<Vec<(u64, Place)>> = IrqSafeSpinLock::new(Vec::new());
static NEXT_BINDING: AtomicU64 = AtomicU64::new(0);

async fn configure(device: &Arc<USBDevice>) -> Result<UsbBus, AsixError> {
    let mut header = [0u8; 9];
    device.get_config_descriptor(0, &mut header).await?;
    let total = usize::from(u16::from_le_bytes([header[2], header[3]]));
    if !(9..=4096).contains(&total) {
        return Err(AsixError::Short);
    }
    let mut config = vec![0u8; total];
    device.get_config_descriptor(0, &mut config).await?;
    let mut endpoints = Endpoints::find(&config).ok_or(AsixError::Unsupported)?;
    let s = set_configuration(config[5]);
    device
        .control_out(s.bm_request_type, s.b_request, s.w_value, s.w_index, &[])
        .await?;
    if let Some(status) = &mut endpoints.status {
        // "avoid 1 msec chatter:  min 8 msec poll rate"
        let least = if device.speed() == PortSpeed::High {
            7
        } else {
            3
        };
        status.interval = status.interval.max(least);
    }
    endpoints.set_up(device).await?;
    Ok(UsbBus {
        device: device.clone(),
        endpoints,
        transfers: [const { IrqSafeSpinLock::new(None) }; 3],
    })
}

/// `usbnet_probe`.
async fn bind(device: Arc<USBDevice>, place: Place) -> Result<TcbArc<Port>, AsixError> {
    let model =
        hw::model_of(device.vendor_id(), device.product_id()).ok_or(AsixError::Unsupported)?;
    let bus = configure(&device).await?;
    let chip = Chip::bind(Arc::new(bus), model).await?;
    let bus_info = alloc::format!("usb-{}-{}", place.controller, device.port());
    Ok(net::publish_port(chip, Some(place), bus_info))
}

fn probe(device: Arc<USBDevice>, hub: Option<(u8, u8)>) -> Result<(), UsbProbeError> {
    let place = Place {
        controller: device.controller_id(),
        slot: device.slot_id(),
        hub,
    };
    let number = NEXT_BINDING.fetch_add(1, Ordering::Relaxed);
    BINDING.lock().push((number, place));
    // The registry's probe can't wait, and the chip has to be asked much.
    narf_scheduler::spawn_stackful(async move {
        let r = bind(device, place).await;
        let still_there = {
            let mut binding = BINDING.lock();
            let at = binding.iter().position(|(n, _)| *n == number);
            at.map(|at| binding.swap_remove(at)).is_some()
        };
        match r {
            Ok(port) if still_there => {
                let mac = port.station_address();
                narf_console::write_str(&alloc::format!(
                    "  asix: {}: {}, {mac:02x?}\n",
                    port.name(),
                    port.model.description
                ));
            }
            Ok(port) => port.forget(),
            Err(e) if still_there => {
                narf_console::write_str(&alloc::format!("  asix: could not bind: {e:?}\n"));
            }
            Err(_) => {}
        }
    });
    Ok(())
}

/// `usbnet_disconnect` for every adapter `which` picks.
fn detach_where(which: impl Fn(&Place) -> bool) {
    BINDING.lock().retain(|(_, p)| !which(p));
    for port in net::ports() {
        if port.place.as_ref().is_some_and(&which) {
            port.forget();
        }
    }
}

/// The detach hook of the class registry. Repeating it does nothing.
pub fn detach_slot(controller: u8, slot: u8) -> Result<(), ()> {
    detach_where(|p| p.controller == controller && p.slot == slot);
    Ok(())
}

/// Whether an adapter is bound to `slot`.
pub(crate) fn is_bound(controller: u8, slot: u8) -> bool {
    port_in(controller, slot).is_some()
}

fn port_in(controller: u8, slot: u8) -> Option<TcbArc<Port>> {
    let here = |p: &Place| (p.controller, p.slot) == (controller, slot);
    let mut ports = net::ports().into_iter();
    ports.find(|port| port.place.as_ref().is_some_and(here))
}

/// The first part of `asix_resume` as `reset_resume`, while the bus resumes.
/// The chip gets its registers when the adapter resumes, as after any sleep.
pub(crate) async fn reset_resume(controller: u8, slot: u8) -> bool {
    match port_in(controller, slot) {
        Some(port) => port.reset_resume().await,
        None => false,
    }
}

/// Every adapter of a controller that is reset, but for those in the slots
/// `keep`.
pub fn detach_all(controller: u8, keep: &[u8]) {
    detach_where(|p| p.controller == controller && !keep.contains(&p.slot));
}

/// The hub's idle suspend. A network adapter has to hear what comes for it,
/// so its port stays on (Linux's `usbnet` holds the interface awake while it
/// is open, unless the minidriver has a `manage_power`; `asix` has none).
fn suspend_port(controller: u8, hub: u8, port: u8) -> SuspendFuture {
    Box::pin(async move {
        let here = |p: &Place| p.controller == controller && p.hub == Some((hub, port));
        let ours = net::ports()
            .iter()
            .any(|p| p.place.as_ref().is_some_and(here));
        if ours || BINDING.lock().iter().any(|(_, p)| here(p)) {
            SuspendOutcome::ParkFailed
        } else {
            SuspendOutcome::NotMine
        }
    })
}

static MATCHES: [UsbClassMatch; hw::DEVICES.len()] = {
    let mut all = [UsbClassMatch::vid_pid(0, 0); hw::DEVICES.len()];
    let mut i = 0;
    while i < all.len() {
        all[i] = UsbClassMatch::vid_pid(hw::DEVICES[i].0, hw::DEVICES[i].1);
        i += 1;
    }
    all
};

pub fn register() {
    let _ = register_class_driver_with_unbind("asix", &MATCHES, probe, detach_slot);
    let _ = register_suspend_hook("asix", suspend_port);
}
