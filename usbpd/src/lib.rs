// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Daniel Hodges
// Related Linux source (v7.4-rc5): drivers/usb/typec/tcpm/tcpm.c.
//   https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/usb/typec/tcpm/tcpm.c

//! narf-usbpd — USB Power Delivery + Type-C Port Manager (clean-room).
//!
//! Spec sources (public only):
//! - USB Power Delivery Specification 3.1 v1.8 (USB-IF).
//!   <https://www.usb.org/document-library/usb-power-delivery>
//! - USB Type-C Cable and Connector Specification 2.2 (USB-IF).
//!   <https://www.usb.org/document-library/usb-type-c-cable-and-connector-specification-revision-22>
//! - USB Type-C Port Controller Interface Specification 2.0 (USB-IF).
//!   <https://www.usb.org/document-library/usb-type-c-port-controller-interface-specification-revision-20>
//!
//! No GPL / Linux source consulted.
//!
//! ## Surface
//!
//! - [`message`] — PD message header + Power/Request Data Object
//!   encode/decode.
//! - [`extended`] — Extended Header codec, chunked-message
//!   transport (sender + reassembler), and the EPR capabilities
//!   PDO-list codec.
//! - [`tcpc`] — `Tcpc` trait: register-level Type-C Port Controller
//!   interface (CC pin status, transmit/receive PD frames, role
//!   switch). Vendor TCPC drivers (FUSB302, TPS6598x) implement it.
//! - [`tcpm`] — sink-role state machine that drives a `Tcpc` to a
//!   negotiated power contract.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

mod creator;
pub mod extended;
pub mod message;
pub mod sop_prime;
pub mod tcpc;
pub mod tcpm;
pub mod vdm;

mod tests;

use narf_capabilities::{Cap, CapKind, CapType, Grant};

/// Cap-type marker for the USB-PD control surface.
#[derive(Copy, Clone, Debug)]
pub struct UsbPd;

impl CapType for UsbPd {
    const KIND: CapKind = CapKind::UsbPd;
}

/// Mint a USB-PD authority cap. TCB-only entry.
pub fn bootstrap_usbpd_authority() -> Cap<UsbPd, Grant> {
    Cap::<UsbPd, Grant>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)")
}
