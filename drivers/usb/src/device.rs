// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Class-driver-facing [`USBDevice`] abstraction.
//!
//! `USBDevice` is the handle a USB class driver (rtl8xxxu, btusb,
//! cdc-acm, usb-mass-storage, etc.) gets after the host controller's
//! enumerator finishes address assignment + endpoint configuration.
//! It hides the controller flavour (xHCI, EHCI, OHCI or UHCI) and
//! exposes only the transfer-level primitives a class driver needs:
//! control / bulk / interrupt / isochronous.
//!
//! ## Lifetime
//!
//! A `USBDevice` is a cheap handle with a retained controller and
//! slot generation. Clones share the same controller handle and
//! slot. Drop does NOT tear down the slot — slot lifetime is owned
//! by the supervisor / hub teardown logic. A class driver hands its
//! `USBDevice` back via `detach()` when it has no further use for
//! it. Legacy (EHCI/OHCI/UHCI) slot ids are USB addresses; legacy
//! controller ids start above the xHCI id space so
//! `(controller, slot)` keys never alias.

#![allow(dead_code)]

use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::legacy::{LegacyController, LegacyToken};
use crate::xhci::{self, ControlLimit, EndpointConfig, EndpointKind, PortSpeed, Xhci, XhciError};

/// Receipt for one posted bulk / interrupt / isochronous transfer,
/// on either backend. Poll it until terminal or stop it; dropping
/// it preserves endpoint DMA ownership (xHCI retained-TD contract;
/// legacy one-outstanding-transfer-per-endpoint contract).
#[derive(Debug)]
pub enum BulkToken {
    Xhci(xhci::BulkToken),
    Legacy(LegacyToken),
}

impl BulkToken {
    pub fn slot(&self) -> u8 {
        match self {
            BulkToken::Xhci(t) => t.slot(),
            BulkToken::Legacy(t) => t.slot(),
        }
    }
    pub fn generation(&self) -> u64 {
        match self {
            BulkToken::Xhci(t) => t.generation(),
            BulkToken::Legacy(t) => t.generation(),
        }
    }
}

#[derive(Clone, Debug)]
enum Backend {
    Xhci(Arc<Xhci>),
    Legacy(Arc<LegacyController>),
}

/// Errors surfaced to USB class drivers. Either a controller-level
/// fault that we want to keep distinct (so a class driver can decide
/// whether to retry or give up), or a USB-level fault (stall, NAK,
/// short-packet on unexpected endpoint).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UsbError {
    /// The slot or endpoint was not configured before the transfer.
    NotConfigured,
    /// The transfer was issued against a slot the controller doesn't
    /// know about (likely race with disconnect).
    StaleSlot,
    /// Caller-supplied buffer was too small for the descriptor / data
    /// stage residue.
    BufferTooSmall,
    /// USB device stalled (Completion Code 6 — STALL Error).
    Stall,
    /// USB device gave a Babble error.
    Babble,
    /// USB-level transaction error (CRC, retries exhausted, …).
    TransactionError,
    /// Transfer timed out waiting for a Transfer Event.
    Timeout,
    /// xHCI completion code we don't model individually.
    HardwareError(u8),
}

impl UsbError {
    /// Whether nothing was done because something else holds the device's
    /// endpoints for the moment, such as the stop of a transfer. Trying again
    /// helps.
    pub const fn is_busy(self) -> bool {
        matches!(self, Self::HardwareError(0xFE))
    }

    /// Translate the controller-level [`XhciError`] into a class-driver
    /// friendly [`UsbError`]. Completion-code 0x06 is Stall; 0x07
    /// Babble; 0x04 USB Transaction Error; everything else falls into
    /// `HardwareError`.
    pub fn from_xhci(e: XhciError) -> Self {
        match e {
            XhciError::CmdFailed(code) => match code {
                4 => UsbError::TransactionError,
                6 => UsbError::Stall,
                7 => UsbError::Babble,
                0xFD => UsbError::StaleSlot,
                _ => UsbError::HardwareError(code),
            },
            XhciError::CmdTimeout => UsbError::Timeout,
            XhciError::PortResetTimeout => UsbError::Timeout,
            XhciError::NotReady => UsbError::HardwareError(0xFE),
            XhciError::BadPort => UsbError::StaleSlot,
            XhciError::CmdRingFull => UsbError::HardwareError(0xFC),
            XhciError::ResetTimeout => UsbError::Timeout,
            XhciError::NoMemory => UsbError::HardwareError(0xFB),
            XhciError::BarMapFailed => UsbError::HardwareError(0xFA),
            XhciError::StartFailed => UsbError::HardwareError(0xF9),
        }
    }
}

/// How long a control request on an xHCI waits for the one before it.
const CONTROL_TURN_MS: u64 = 1_000;

/// Whether to ask again after `error`, a moment later: endpoint 0 has a
/// request of somebody else's. Linux queues the next one, and the xHCI driver
/// here refuses it ([`LegacyController::submit_control`] waits by itself).
pub(crate) async fn next_turn(error: UsbError, patience: &narf_time::Deadline) -> bool {
    if error != UsbError::from_xhci(XhciError::NotReady) || patience.expired() {
        return false;
    }
    narf_time::sleep_ms(1).await;
    true
}

/// How long a legacy controller is asked for the end of a control transfer, in
/// milliseconds, and a request with a limit of its own waits for its turn. Without a
/// limit that is longer than any device is there.
fn patience_ms(limit: ControlLimit) -> u64 {
    match limit {
        ControlLimit::Stages => 5_000,
        ControlLimit::Until(None) => u64::from(u32::MAX),
        ControlLimit::Until(Some(deadline)) => {
            narf_time::cycles_to_ns(deadline.remaining_cycles()).div_ceil(1_000_000)
        }
    }
}

/// The time to give [`next_turn`].
pub(crate) fn control_patience() -> narf_time::Deadline {
    narf_time::Deadline::after_ms(CONTROL_TURN_MS)
}

/// Class-driver-facing handle to one configured USB device.
///
/// Construct via [`USBDevice::new`] / [`USBDevice::new_legacy`]
/// (enumerators) or [`USBDevice::attach`] (xHCI class-driver path).
#[derive(Clone)]
pub struct USBDevice {
    backend: Backend,
    slot_id: u8,
    generation: u64,
    port: u8,
    speed: PortSpeed,
    vendor_id: u16,
    product_id: u16,
}

impl core::fmt::Debug for USBDevice {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("USBDevice")
            .field("controller", &self.controller_id())
            .field("slot_id", &self.slot_id)
            .field("port", &self.port)
            .field("speed", &self.speed)
            .field("vendor_id", &self.vendor_id)
            .field("product_id", &self.product_id)
            .finish()
    }
}

impl USBDevice {
    pub fn new(controller: Arc<Xhci>, slot_id: u8, port: u8, speed: PortSpeed) -> Self {
        let generation = controller.device_generation(slot_id).unwrap_or(0);
        Self {
            backend: Backend::Xhci(controller),
            slot_id,
            generation,
            port,
            speed,
            vendor_id: 0,
            product_id: 0,
        }
    }

    /// Legacy (EHCI/OHCI/UHCI) enumerator constructor. `slot_id`
    /// is the USB address (0 transiently during enumeration).
    pub fn new_legacy(
        controller: Arc<LegacyController>,
        slot_id: u8,
        port: u8,
        speed: PortSpeed,
    ) -> Self {
        let generation = controller.device_generation(slot_id).unwrap_or(0);
        Self {
            backend: Backend::Legacy(controller),
            slot_id,
            generation,
            port,
            speed,
            vendor_id: 0,
            product_id: 0,
        }
    }

    pub async fn attach(
        controller: Arc<Xhci>,
        slot_id: u8,
        port: u8,
        speed: PortSpeed,
    ) -> Result<Self, UsbError> {
        let generation = controller
            .device_generation(slot_id)
            .ok_or(UsbError::StaleSlot)?;
        let desc = controller
            .get_device_descriptor(slot_id)
            .await
            .map_err(UsbError::from_xhci)?;
        if controller.device_generation(slot_id) != Some(generation) {
            return Err(UsbError::StaleSlot);
        }
        let vendor_id = u16::from_le_bytes([desc[8], desc[9]]);
        let product_id = u16::from_le_bytes([desc[10], desc[11]]);
        Ok(Self {
            backend: Backend::Xhci(controller),
            slot_id,
            generation,
            port,
            speed,
            vendor_id,
            product_id,
        })
    }

    pub fn set_ids(&mut self, vendor_id: u16, product_id: u16) {
        self.vendor_id = vendor_id;
        self.product_id = product_id;
    }
    pub fn slot_id(&self) -> u8 {
        self.slot_id
    }
    pub fn port(&self) -> u8 {
        self.port
    }
    pub fn speed(&self) -> PortSpeed {
        self.speed
    }
    pub fn vendor_id(&self) -> u16 {
        self.vendor_id
    }
    pub fn product_id(&self) -> u16 {
        self.product_id
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Whether the slot still holds the device that this handle is for.
    pub fn is_current(&self) -> bool {
        let generation = match &self.backend {
            Backend::Xhci(c) => c.device_generation(self.slot_id),
            Backend::Legacy(c) => c.device_generation(self.slot_id),
        };
        generation == Some(self.generation)
    }

    /// Controller id in the unified space: xHCI ids below
    /// `xhci::MAX_CONTROLLERS`, legacy ids above it.
    pub fn controller_id(&self) -> u8 {
        match &self.backend {
            Backend::Xhci(c) => c.id(),
            Backend::Legacy(c) => c.id(),
        }
    }

    /// The xHCI controller, when this device sits on one.
    /// `None` on EHCI/OHCI/UHCI — prefer the transfer helpers
    /// and [`Self::controller_id`].
    pub fn controller(&self) -> Option<&Arc<Xhci>> {
        match &self.backend {
            Backend::Xhci(c) => Some(c),
            Backend::Legacy(_) => None,
        }
    }

    pub fn is_legacy(&self) -> bool {
        matches!(self.backend, Backend::Legacy(_))
    }

    fn setup(bm: u8, req: u8, value: u16, index: u16, len: usize) -> [u8; 8] {
        let mut s = [0u8; 8];
        s[0] = bm;
        s[1] = req;
        s[2..4].copy_from_slice(&value.to_le_bytes());
        s[4..6].copy_from_slice(&index.to_le_bytes());
        s[6..8].copy_from_slice(&(len as u16).to_le_bytes());
        s
    }

    /// `usb_control_msg` from the device, after the requests before it.
    pub async fn control_in(
        &self,
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        out: &mut [u8],
    ) -> Result<usize, UsbError> {
        let patience = control_patience();
        loop {
            let limit = ControlLimit::Stages;
            let result = self
                .control_in_now(bm_request_type, b_request, w_value, w_index, out, limit)
                .await;
            let Err(e) = result else {
                return result;
            };
            if !next_turn(e, &patience).await {
                return result;
            }
        }
    }

    /// `usb_control_msg` from the device with a `timeout` of its own: all of it, the wait
    /// for the requests before it included, takes no longer than `timeout_ms`. 0 is no
    /// limit. The caller sleeps.
    pub async fn control_in_within(
        &self,
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        out: &mut [u8],
        timeout_ms: u32,
    ) -> Result<usize, UsbError> {
        let limit = ControlLimit::after_ms(timeout_ms);
        let patience = narf_time::Deadline::after_ms(patience_ms(limit));
        loop {
            let result = self
                .control_in_now(bm_request_type, b_request, w_value, w_index, out, limit)
                .await;
            let Err(e) = result else {
                return result;
            };
            if !next_turn(e, &patience).await {
                let waited = e == UsbError::from_xhci(XhciError::NotReady);
                return if waited && limit.is_over() {
                    Err(UsbError::Timeout)
                } else {
                    result
                };
            }
        }
    }

    async fn control_in_now(
        &self,
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        out: &mut [u8],
        limit: ControlLimit,
    ) -> Result<usize, UsbError> {
        match &self.backend {
            Backend::Xhci(c) => c
                .control_in_limited(
                    self.slot_id,
                    self.generation,
                    bm_request_type,
                    b_request,
                    w_value,
                    w_index,
                    out,
                    limit,
                )
                .await
                .map_err(UsbError::from_xhci),
            Backend::Legacy(c) => {
                let setup = Self::setup(bm_request_type, b_request, w_value, w_index, out.len());
                let token = c
                    .submit_control(self.slot_id, self.generation, setup, true, out.len(), &[])
                    .await?;
                c.wait_token(&token, Some(out), patience_ms(limit)).await
            }
        }
    }

    /// `usb_control_msg` to the device, after the requests before it.
    pub async fn control_out(
        &self,
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        data: &[u8],
    ) -> Result<usize, UsbError> {
        let patience = control_patience();
        loop {
            let limit = ControlLimit::Stages;
            let result = self
                .control_out_now(bm_request_type, b_request, w_value, w_index, data, limit)
                .await;
            let Err(e) = result else {
                return result;
            };
            if !next_turn(e, &patience).await {
                return result;
            }
        }
    }

    /// `usb_control_msg` to the device with a `timeout` of its own, as
    /// [`Self::control_in_within`] is for one from it.
    pub async fn control_out_within(
        &self,
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        data: &[u8],
        timeout_ms: u32,
    ) -> Result<usize, UsbError> {
        let limit = ControlLimit::after_ms(timeout_ms);
        let patience = narf_time::Deadline::after_ms(patience_ms(limit));
        loop {
            let result = self
                .control_out_now(bm_request_type, b_request, w_value, w_index, data, limit)
                .await;
            let Err(e) = result else {
                return result;
            };
            if !next_turn(e, &patience).await {
                let waited = e == UsbError::from_xhci(XhciError::NotReady);
                return if waited && limit.is_over() {
                    Err(UsbError::Timeout)
                } else {
                    result
                };
            }
        }
    }

    async fn control_out_now(
        &self,
        bm_request_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        data: &[u8],
        limit: ControlLimit,
    ) -> Result<usize, UsbError> {
        match &self.backend {
            Backend::Xhci(c) => c
                .control_out_limited(
                    self.slot_id,
                    self.generation,
                    bm_request_type,
                    b_request,
                    w_value,
                    w_index,
                    data,
                    limit,
                )
                .await
                .map_err(UsbError::from_xhci),
            Backend::Legacy(c) => {
                let setup = Self::setup(bm_request_type, b_request, w_value, w_index, data.len());
                let token = c
                    .submit_control(
                        self.slot_id,
                        self.generation,
                        setup,
                        false,
                        data.len(),
                        data,
                    )
                    .await?;
                c.wait_token(&token, None, patience_ms(limit)).await
            }
        }
    }

    /// Recover a halted endpoint end to end: host-side reset,
    /// then CLEAR_FEATURE(ENDPOINT_HALT) for non-control
    /// endpoints so host and device toggles restart together.
    pub async fn clear_endpoint_halt(&self, endpoint: u8) -> Result<(), UsbError> {
        let number = endpoint & 0x0f;
        let dci = if number == 0 {
            1
        } else {
            crate::bulk::dci_for(endpoint)
        };
        self.reset_host_endpoint(dci).await?;
        if number != 0 {
            let setup = crate::control::clear_feature(
                crate::control::RT_RECIP_ENDPOINT,
                crate::control::FEATURE_ENDPOINT_HALT,
                u16::from(endpoint),
            );
            self.control_out(
                setup.bm_request_type,
                setup.b_request,
                setup.w_value,
                setup.w_index,
                &[],
            )
            .await?;
            // Legacy toggle was reset host-side before the
            // device clear; reset again so both sides agree
            // even if the clear raced a queued TD.
            if self.is_legacy() {
                self.reset_host_endpoint(dci).await?;
            }
        }
        Ok(())
    }

    fn validate_bulk_token(&self, token: &BulkToken) -> Result<(), UsbError> {
        if token.slot() != self.slot_id || token.generation() != self.generation {
            return Err(UsbError::StaleSlot);
        }
        match (&self.backend, token) {
            (Backend::Xhci(_), BulkToken::Xhci(_)) | (Backend::Legacy(_), BulkToken::Legacy(_)) => {
                Ok(())
            }
            _ => Err(UsbError::StaleSlot),
        }
    }

    pub fn begin_bulk_in(&self, dci: u8, length: usize) -> Result<BulkToken, UsbError> {
        match &self.backend {
            Backend::Xhci(c) => c
                .begin_bulk_in(self.slot_id, dci, self.generation, length)
                .map(BulkToken::Xhci)
                .map_err(UsbError::from_xhci),
            Backend::Legacy(c) => c
                .post(self.slot_id, self.generation, dci, None, true, length, &[])
                .map(BulkToken::Legacy),
        }
    }

    pub fn begin_bulk_out(&self, dci: u8, data: &[u8]) -> Result<BulkToken, UsbError> {
        match &self.backend {
            Backend::Xhci(c) => c
                .begin_bulk_out(self.slot_id, dci, self.generation, data)
                .map(BulkToken::Xhci)
                .map_err(UsbError::from_xhci),
            Backend::Legacy(c) => c
                .post(
                    self.slot_id,
                    self.generation,
                    dci,
                    None,
                    false,
                    data.len(),
                    data,
                )
                .map(BulkToken::Legacy),
        }
    }

    pub fn poll_bulk_in(
        &self,
        token: &BulkToken,
        out: &mut [u8],
    ) -> Result<Option<usize>, UsbError> {
        self.validate_bulk_token(token)?;
        match (&self.backend, token) {
            (Backend::Xhci(c), BulkToken::Xhci(t)) => {
                c.poll_bulk_in(t, out).map_err(UsbError::from_xhci)
            }
            (Backend::Legacy(c), BulkToken::Legacy(t)) => c.poll_token(t, Some(out)),
            _ => Err(UsbError::StaleSlot),
        }
    }

    pub fn poll_bulk_out(&self, token: &BulkToken) -> Result<Option<usize>, UsbError> {
        self.validate_bulk_token(token)?;
        match (&self.backend, token) {
            (Backend::Xhci(c), BulkToken::Xhci(t)) => {
                c.poll_bulk_out(t).map_err(UsbError::from_xhci)
            }
            (Backend::Legacy(c), BulkToken::Legacy(t)) => c.poll_token(t, None),
            _ => Err(UsbError::StaleSlot),
        }
    }

    pub async fn stop_bulk(&self, token: &BulkToken) -> Result<(), UsbError> {
        self.validate_bulk_token(token)?;
        match (&self.backend, token) {
            (Backend::Xhci(c), BulkToken::Xhci(t)) => {
                c.stop_bulk(t).await.map_err(UsbError::from_xhci)
            }
            (Backend::Legacy(c), BulkToken::Legacy(t)) => c.stop_token(t).await,
            _ => Err(UsbError::StaleSlot),
        }
    }

    /// [`Self::stop_bulk`] for usbfs: `Ok` says that the transfer had not
    /// completed. One that had stays, and its result can be polled.
    pub(crate) async fn stop_urb(&self, token: &BulkToken) -> Result<(), UsbError> {
        self.validate_bulk_token(token)?;
        match (&self.backend, token) {
            (Backend::Legacy(c), BulkToken::Legacy(t)) => c.stop_unfinished(t).await,
            _ => self.stop_bulk(token).await,
        }
    }

    /// Take a bulk or interrupt transfer back, whether it is under way or its
    /// endpoint has halted (`Xhci::retire_bulk`). Waits for others' use of the
    /// device.
    pub async fn retire_bulk(&self, token: &BulkToken) -> Result<(), UsbError> {
        self.validate_bulk_token(token)?;
        match (&self.backend, token) {
            (Backend::Xhci(c), BulkToken::Xhci(t)) => {
                c.retire_bulk(t).await.map_err(UsbError::from_xhci)
            }
            (Backend::Legacy(c), BulkToken::Legacy(t)) => c.stop_token(t).await,
            _ => Err(UsbError::StaleSlot),
        }
    }

    pub fn begin_isoch_in(&self, dci: u8, length: usize) -> Result<BulkToken, UsbError> {
        match &self.backend {
            Backend::Xhci(c) => c
                .begin_isoch_in(self.slot_id, dci, self.generation, length)
                .map(BulkToken::Xhci)
                .map_err(UsbError::from_xhci),
            Backend::Legacy(c) => c
                .post(self.slot_id, self.generation, dci, None, true, length, &[])
                .map(BulkToken::Legacy),
        }
    }

    pub fn begin_isoch_out(&self, dci: u8, data: &[u8]) -> Result<BulkToken, UsbError> {
        match &self.backend {
            Backend::Xhci(c) => c
                .begin_isoch_out(self.slot_id, dci, self.generation, data)
                .map(BulkToken::Xhci)
                .map_err(UsbError::from_xhci),
            Backend::Legacy(c) => c
                .post(
                    self.slot_id,
                    self.generation,
                    dci,
                    None,
                    false,
                    data.len(),
                    data,
                )
                .map(BulkToken::Legacy),
        }
    }

    pub fn poll_isoch_in(
        &self,
        token: &BulkToken,
        out: &mut [u8],
    ) -> Result<Option<usize>, UsbError> {
        self.validate_bulk_token(token)?;
        match (&self.backend, token) {
            (Backend::Xhci(c), BulkToken::Xhci(t)) => {
                c.poll_isoch_in(t, out).map_err(UsbError::from_xhci)
            }
            (Backend::Legacy(c), BulkToken::Legacy(t)) => c.poll_token(t, Some(out)),
            _ => Err(UsbError::StaleSlot),
        }
    }

    pub fn poll_isoch_out(&self, token: &BulkToken) -> Result<Option<usize>, UsbError> {
        self.poll_bulk_out(token)
    }

    pub async fn stop_isoch(&self, token: &BulkToken) -> Result<(), UsbError> {
        self.validate_bulk_token(token)?;
        match (&self.backend, token) {
            (Backend::Xhci(c), BulkToken::Xhci(t)) => {
                c.stop_isoch(t).await.map_err(UsbError::from_xhci)
            }
            (Backend::Legacy(c), BulkToken::Legacy(t)) => c.stop_token(t).await,
            _ => Err(UsbError::StaleSlot),
        }
    }

    pub async fn bulk_out(&self, dci: u8, data: &[u8]) -> Result<usize, UsbError> {
        let token = self.begin_bulk_out(dci, data)?;
        match (&self.backend, &token) {
            (Backend::Xhci(c), BulkToken::Xhci(t)) => {
                c.wait_bulk_out(t).await.map_err(UsbError::from_xhci)
            }
            (Backend::Legacy(c), BulkToken::Legacy(t)) => c.wait_token(t, None, 10000).await,
            _ => Err(UsbError::StaleSlot),
        }
    }

    pub async fn bulk_in(&self, dci: u8, out: &mut [u8]) -> Result<usize, UsbError> {
        let token = self.begin_bulk_in(dci, out.len())?;
        match (&self.backend, &token) {
            (Backend::Xhci(c), BulkToken::Xhci(t)) => {
                c.wait_bulk_in(t, out).await.map_err(UsbError::from_xhci)
            }
            (Backend::Legacy(c), BulkToken::Legacy(t)) => c.wait_token(t, Some(out), 10000).await,
            _ => Err(UsbError::StaleSlot),
        }
    }

    pub async fn isoch_out(&self, dci: u8, data: &[u8]) -> Result<usize, UsbError> {
        match &self.backend {
            Backend::Xhci(c) => c
                .isoch_out(self.slot_id, dci, data)
                .await
                .map_err(UsbError::from_xhci),
            Backend::Legacy(c) => {
                let token = c.post(
                    self.slot_id,
                    self.generation,
                    dci,
                    None,
                    false,
                    data.len(),
                    data,
                )?;
                c.wait_token(&token, None, 1000).await
            }
        }
    }

    pub async fn isoch_in(&self, dci: u8, out: &mut [u8]) -> Result<usize, UsbError> {
        match &self.backend {
            Backend::Xhci(c) => c
                .isoch_in(self.slot_id, dci, out)
                .await
                .map_err(UsbError::from_xhci),
            Backend::Legacy(c) => {
                let token = c.post(
                    self.slot_id,
                    self.generation,
                    dci,
                    None,
                    true,
                    out.len(),
                    &[],
                )?;
                c.wait_token(&token, Some(out), 1000).await
            }
        }
    }

    pub fn arm_interrupt_in(&self, dci: u8, len: u32) -> Result<u64, UsbError> {
        match &self.backend {
            Backend::Xhci(c) => c
                .arm_interrupt_in(self.slot_id, dci, len)
                .map_err(UsbError::from_xhci),
            Backend::Legacy(c) => {
                c.arm_interrupt_in(self.slot_id, self.generation, dci, len as usize)
            }
        }
    }

    pub fn poll_interrupt_in(&self, dci: u8, out: &mut [u8]) -> Result<Option<usize>, UsbError> {
        match &self.backend {
            Backend::Xhci(c) => c
                .poll_interrupt_in(self.slot_id, dci, out)
                .map_err(UsbError::from_xhci),
            Backend::Legacy(c) => c.poll_interrupt_in(self.slot_id, self.generation, dci, out),
        }
    }

    pub fn arm_interrupt_out(&self, dci: u8, data: &[u8]) -> Result<(), UsbError> {
        match &self.backend {
            Backend::Xhci(c) => c
                .arm_interrupt_out(self.slot_id, dci, data)
                .map_err(UsbError::from_xhci),
            Backend::Legacy(c) => c.arm_interrupt_out(self.slot_id, self.generation, dci, data),
        }
    }

    pub fn poll_interrupt_out(&self, dci: u8, len: u32) -> Result<Option<usize>, UsbError> {
        match &self.backend {
            Backend::Xhci(c) => c
                .poll_interrupt_out(self.slot_id, dci, len)
                .map_err(UsbError::from_xhci),
            Backend::Legacy(c) => {
                let _ = len;
                c.poll_interrupt_out(self.slot_id, self.generation, dci)
            }
        }
    }

    /// Take back the interrupt transfer that is posted on endpoint `dci`
    /// (`usb_kill_urb`). On an xHCI it goes with its endpoint.
    pub async fn disarm_interrupt(&self, dci: u8) {
        if let Backend::Legacy(c) = &self.backend {
            if let Some(token) = c.pending_token(self.slot_id, self.generation, dci) {
                let _ = c.stop_token(&token).await;
            }
        }
    }

    pub async fn configure_endpoints(&self, eps: &[EndpointConfig]) -> Result<(), UsbError> {
        match &self.backend {
            Backend::Xhci(c) => c
                .configure_endpoints_generation(self.slot_id, self.generation, eps)
                .await
                .map_err(UsbError::from_xhci),
            Backend::Legacy(c) => {
                c.configure_endpoints(self.slot_id, self.generation, eps)
                    .await
            }
        }
    }

    pub async fn drop_endpoints(&self, dcis: &[u8]) -> Result<(), UsbError> {
        match &self.backend {
            Backend::Xhci(c) => c
                .drop_endpoints_generation(self.slot_id, self.generation, dcis)
                .await
                .map_err(UsbError::from_xhci),
            Backend::Legacy(c) => c.drop_endpoints(self.slot_id, self.generation, dcis).await,
        }
    }

    pub fn endpoint_kind(&self, dci: u8) -> Option<EndpointKind> {
        match &self.backend {
            Backend::Xhci(c) => c.endpoint_kind(self.slot_id, self.generation, dci),
            Backend::Legacy(c) => c.endpoint_kind(self.slot_id, self.generation, dci),
        }
    }

    pub fn endpoint_halted(&self, dci: u8) -> bool {
        match &self.backend {
            Backend::Xhci(c) => c.endpoint_halted(self.slot_id, self.generation, dci),
            Backend::Legacy(c) => c.endpoint_halted(self.slot_id, self.generation, dci),
        }
    }

    pub async fn reset_host_endpoint(&self, dci: u8) -> Result<(), UsbError> {
        match &self.backend {
            Backend::Xhci(c) => c
                .reset_endpoint(self.slot_id, self.generation, dci)
                .await
                .map_err(UsbError::from_xhci),
            Backend::Legacy(c) => c.reset_endpoint(self.slot_id, self.generation, dci).await,
        }
    }

    pub fn begin_interrupt_in(&self, dci: u8, length: usize) -> Result<BulkToken, UsbError> {
        match &self.backend {
            Backend::Xhci(c) => c
                .begin_interrupt_in(self.slot_id, dci, self.generation, length)
                .map(BulkToken::Xhci)
                .map_err(UsbError::from_xhci),
            Backend::Legacy(c) => c
                .post(self.slot_id, self.generation, dci, None, true, length, &[])
                .map(BulkToken::Legacy),
        }
    }

    pub fn begin_interrupt_out(&self, dci: u8, data: &[u8]) -> Result<BulkToken, UsbError> {
        match &self.backend {
            Backend::Xhci(c) => c
                .begin_interrupt_out(self.slot_id, dci, self.generation, data)
                .map(BulkToken::Xhci)
                .map_err(UsbError::from_xhci),
            Backend::Legacy(c) => c
                .post(
                    self.slot_id,
                    self.generation,
                    dci,
                    None,
                    false,
                    data.len(),
                    data,
                )
                .map(BulkToken::Legacy),
        }
    }

    pub(crate) fn begin_urb_td(
        &self,
        dci: u8,
        is_in: bool,
        interrupt: bool,
        length: usize,
        data: &[u8],
    ) -> Result<BulkToken, UsbError> {
        match &self.backend {
            Backend::Xhci(c) => {
                let direction = if is_in {
                    xhci::BulkDirection::In
                } else {
                    xhci::BulkDirection::Out
                };
                c.begin_urb_td(
                    self.slot_id,
                    dci,
                    self.generation,
                    direction,
                    length,
                    data,
                    interrupt,
                )
                .map(BulkToken::Xhci)
                .map_err(UsbError::from_xhci)
            }
            Backend::Legacy(c) => {
                let _ = interrupt;
                c.submit(
                    self.slot_id,
                    self.generation,
                    dci,
                    None,
                    is_in,
                    length,
                    data,
                )
                .map(BulkToken::Legacy)
            }
        }
    }

    pub async fn get_device_descriptor(&self) -> Result<[u8; 18], UsbError> {
        match &self.backend {
            Backend::Xhci(c) => c
                .get_device_descriptor_generation(self.slot_id, self.generation)
                .await
                .map_err(UsbError::from_xhci),
            Backend::Legacy(_) => {
                let mut desc = [0u8; 18];
                let n = self.control_in(0x80, 6, 0x0100, 0, &mut desc).await?;
                if n < 18 {
                    return Err(UsbError::BufferTooSmall);
                }
                Ok(desc)
            }
        }
    }

    pub async fn get_config_descriptor(
        &self,
        cfg_idx: u8,
        out: &mut [u8],
    ) -> Result<usize, UsbError> {
        match &self.backend {
            Backend::Xhci(c) => c
                .get_config_descriptor_generation(self.slot_id, self.generation, cfg_idx, out)
                .await
                .map_err(UsbError::from_xhci),
            Backend::Legacy(_) => {
                self.control_in(0x80, 6, 0x0200 | u16::from(cfg_idx), 0, out)
                    .await
            }
        }
    }
}

pub fn bulk_in_ep(ep_num: u8, max_packet: u16) -> EndpointConfig {
    EndpointConfig {
        ep_addr: ep_num | 0x80,
        max_packet,
        kind: EndpointKind::BulkIn,
        interval: 0,
        companion: None,
    }
}

pub fn bulk_out_ep(ep_num: u8, max_packet: u16) -> EndpointConfig {
    EndpointConfig {
        ep_addr: ep_num & 0x0F,
        max_packet,
        kind: EndpointKind::BulkOut,
        interval: 0,
        companion: None,
    }
}

pub fn interrupt_in_ep(ep_num: u8, max_packet: u16) -> EndpointConfig {
    EndpointConfig {
        ep_addr: ep_num | 0x80,
        max_packet,
        kind: EndpointKind::InterruptIn,
        interval: 1,
        companion: None,
    }
}

pub fn interrupt_out_ep(ep_num: u8, max_packet: u16) -> EndpointConfig {
    EndpointConfig {
        ep_addr: ep_num & 0x0F,
        max_packet,
        kind: EndpointKind::InterruptOut,
        interval: 1,
        companion: None,
    }
}

/// Look up the device on root-hub `port` of controller
/// `controller` (unified id space; see
/// [`USBDevice::controller_id`]).
pub fn find_by_port(controller: u8, port: u8) -> Option<USBDevice> {
    if let Some(c) = xhci::controller_by_id(controller) {
        let slot_id = c.slot_for_port(port)?;
        let (port, speed, _) = c.device_info(slot_id)?;
        return Some(USBDevice::new(c, slot_id, port, speed));
    }
    let c = crate::legacy::controller_by_id(controller)?;
    let slot_id = c.slot_for_port(port)?;
    let (port, speed) = c.device_info(slot_id)?;
    Some(USBDevice::new_legacy(c, slot_id, port, speed))
}

/// The device addressed in `slot` of controller `controller` (unified id
/// space).
pub(crate) fn in_slot(
    controller: u8,
    slot_id: u8,
    port: u8,
    speed: PortSpeed,
) -> Option<USBDevice> {
    if let Some(c) = xhci::controller_by_id(controller) {
        return Some(USBDevice::new(c, slot_id, port, speed));
    }
    let c = crate::legacy::controller_by_id(controller)?;
    Some(USBDevice::new_legacy(c, slot_id, port, speed))
}

/// Enumerate every currently-bound device on every controller
/// (xHCI and legacy) as a [`USBDevice`].
pub fn enumerate() -> Vec<USBDevice> {
    let mut out = Vec::new();
    for c in xhci::controllers() {
        for slot_id in 1u8..=255 {
            if let Some((port, speed, _)) = c.device_info(slot_id) {
                out.push(USBDevice::new(c.clone(), slot_id, port, speed));
            }
        }
    }
    for c in crate::legacy::controllers() {
        for slot_id in 1u8..=127 {
            if let Some((port, speed)) = c.device_info(slot_id) {
                out.push(USBDevice::new_legacy(c.clone(), slot_id, port, speed));
            }
        }
    }
    out
}
