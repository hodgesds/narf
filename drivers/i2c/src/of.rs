// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/i2c/i2c-core-of.c (GPL-2.0-only)
//   of_i2c_register_devices / i2c_of_get_board_info: one client
//   per available child node, modalias from the first
//   compatible with the vendor prefix dropped, address from
//   the first `reg` cell.
// Modified for NARF.

//! Devicetree I2C client instantiation.
//!
//! An adapter whose controller node is in the Devicetree
//! ([`I2cBus::of_node`]) gets a client for every available
//! child node when it registers — Linux's
//! `of_i2c_register_devices`, called from
//! `i2c_register_adapter` beside the ACPI enumeration in
//! [`crate::acpi`]. This is how DT-described parts behind the
//! GS201 Exynos HSI2C adapters (Pixel 7 `panther`, tracker
//! #5676: MAX77759 at `pmic@66`, the ST21NFC NFCC) become
//! clients a consumer driver can bind; before this, only ACPI
//! and scanned/userspace instantiation created clients, so a
//! DT-only board's I2C parts were unreachable.
//!
//! Honest limits, fail-closed:
//! - 7-bit addresses only. A `reg` cell above `0x7f` (a
//!   10-bit address encoding or a wide cell) makes no client;
//!   no adapter here claims 10-bit addressing.
//! - A child with no `compatible` or no `reg` makes no
//!   client. Disabled children are skipped by the
//!   `available_children` walk itself.
//! - The client's kind is the modalias (first compatible,
//!   vendor prefix dropped), matching `clients_of_kind`
//!   consumers. The full compatible list is not retained;
//!   the node path is ([`crate::client::I2cClient::of_path`]).
//! - Interrupts named by the child node are not bound here;
//!   IRQ wiring stays with the consumer driver.
//! - Silicon UNRUN: no device interaction validates this on
//!   panther yet.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use core::fmt::Write as _;

use narf_bus::of_bus::OfChild;

use crate::registry::I2cAdapter;
use crate::I2cBus;

/// Why a Devicetree child makes no client.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum OfError {
    /// No `compatible`: no modalias to name the client.
    NoCompatible,
    /// No `reg` cell: no address.
    NoReg,
    /// `reg` above the 7-bit range (10-bit encoding or wide).
    AddressOutOfRange,
}

/// `i2c_of_get_board_info`: the client's 7-bit address and
/// modalias from one available child node.
pub fn parse_of_child(child: &OfChild) -> Result<(u8, String), OfError> {
    let kind = String::from(child.alias().ok_or(OfError::NoCompatible)?);
    let reg = child.u32("reg").ok_or(OfError::NoReg)?;
    let addr = u8::try_from(reg)
        .ok()
        .filter(|a| crate::client::addr_valid(*a))
        .ok_or(OfError::AddressOutOfRange)?;
    Ok((addr, kind))
}

/// `of_i2c_register_devices(adapter)`: a client for every
/// available child of the adapter's Devicetree node. Nothing
/// for an adapter with no node or no boot blob. Re-running
/// adds nothing: an address that already has a client is
/// busy and skipped, as in Linux.
pub fn register_devices(adapter: &Arc<I2cAdapter>) {
    let Some(path) = adapter.bus().of_node() else {
        return;
    };
    let Some(blob) = narf_bus::of_bus::boot_blob() else {
        return;
    };
    register_of_devices(adapter.bus(), blob, &path);
}

/// [`register_devices`] over an explicit blob and node path,
/// so fixture trees can drive it.
pub fn register_of_devices(bus: &Arc<dyn I2cBus>, blob: &'static [u8], path: &str) {
    for child in narf_bus::of_bus::available_children(blob, path) {
        let (addr, kind) = match parse_of_child(&child) {
            Ok(parsed) => parsed,
            Err(e) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  i2c: {}: no client ({:?})",
                    child.node.path,
                    e
                );
                continue;
            }
        };
        // i2c_new_client_device failing (-EINVAL, -EBUSY)
        // leaves the node without a client; a second walk
        // over the same tree is all -EBUSY and adds nothing.
        if let Err(e) =
            crate::client::new_of_client_device(bus, addr, kind, child.node.path.clone())
        {
            let _ = writeln!(
                narf_console::Writer,
                "  i2c: {}: no client at {:#04x} ({:?})",
                child.node.path,
                addr,
                e
            );
        }
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "of_tests.rs"]
mod tests;
