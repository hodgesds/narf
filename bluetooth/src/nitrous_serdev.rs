// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! BCM4389 Bluetooth (`goog,nitrous`) serdev binding for
//! panther (D4 tracker #5694, tracker #5676).
//!
//! The bring-up model lives in [`crate::nitrous_bcm4389`]:
//! GPIO power sequencing, a patchram name gate, a
//! BD-address source gate and a UART-identity gate stand
//! between the UART and any HCI byte, and plain H4
//! discovery already refuses this compatible
//! (`Discovery::NeedsSequencing`). This binding registers
//! the serdev driver that claims the Devicetree device
//! behind the Exynos UART: probe parses and admits the
//! node's configuration from the device's own Devicetree
//! blob and holds the [`BringUp`] machine, powered off.
//!
//! Bound is not started. The shutdown/wakeup GPIOs are
//! described but not wired, no baud or patchram name is
//! described on panther, the BD-address source is
//! undeclared and the UART identity is still the
//! `serial_18` inference, so every model gate stays shut
//! and no HCI bytes are emitted. Claiming the device here
//! is what keeps a generic H4 bind from ever taking the
//! port instead.
//!
//! Named remainder: GPIO wiring, UART confirmation, baud
//! and patchram name from extraction, BD-address source,
//! H4 handoff, silicon validation. Silicon UNRUN: no
//! device interaction in this lane.

extern crate alloc;

use alloc::sync::Arc;
use core::fmt::Write as _;

use narf_bus::ProbeError;
use narf_drivers_serial::serdev::{SerdevDevice, SerdevDriver};
use narf_lib::sync::IrqSafeSpinLock;

use crate::nitrous_bcm4389::{admit, parse_dt, BringUp, BringUpState, NitrousConfig, COMPATIBLE};

/// The bound controller: its serdev device and bring-up
/// machine, powered off (module docs).
#[derive(Debug)]
pub struct BoundNitrous {
    pub device: Arc<SerdevDevice>,
    bring_up: BringUp,
}

static BOUND: IrqSafeSpinLock<Option<BoundNitrous>> = IrqSafeSpinLock::new(None);

/// Whether a nitrous device is bound.
pub fn is_bound() -> bool {
    BOUND.lock().is_some()
}

/// The bound bring-up state, if bound.
pub fn state() -> Option<BringUpState> {
    BOUND.lock().as_ref().map(|b| b.bring_up.state())
}

/// The admitted configuration held for the wiring slice,
/// if bound.
pub fn config() -> Option<NitrousConfig> {
    BOUND.lock().as_ref().map(|b| b.bring_up.config().clone())
}

fn probe(device: &Arc<SerdevDevice>) -> Result<(), ProbeError> {
    if BOUND.lock().is_some() {
        return Err(ProbeError::NotForThisDriver);
    }
    let child = device.of_child().ok_or(ProbeError::NotForThisDriver)?;
    let dt = parse_dt(child.node.blob).ok_or(ProbeError::BadDevice)?;
    let config = admit(&dt).map_err(|_| ProbeError::BadDevice)?;
    let _ = writeln!(
        narf_console::Writer,
        "  nitrous: bound {} at {} (off, GPIO/patchram wiring owed)",
        device.name(),
        child.node.path,
    );
    *BOUND.lock() = Some(BoundNitrous {
        device: device.clone(),
        bring_up: BringUp::new(config),
    });
    Ok(())
}

/// The `goog,nitrous` serdev driver. Registered before the
/// plain-H4 driver so this port is claimed by the
/// sequencing model, never by generic discovery.
pub const NITROUS_DRIVER: SerdevDriver = SerdevDriver {
    name: "nitrous-bcm4389",
    matches: |dev| dev.matches(&[], &[COMPATIBLE]),
    probe,
};

/// Register the serdev driver. Returns how many devices it
/// bound.
pub fn register() -> usize {
    narf_drivers_serial::serdev::register_driver(NITROUS_DRIVER)
}

/// Test-only: forget the bound device so a fixture bind
/// does not leak into the boot's real registry state.
#[cfg(any(test, feature = "kernel-test"))]
#[doc(hidden)]
pub fn __reset_for_test() {
    *BOUND.lock() = None;
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "nitrous_serdev_tests.rs"]
mod tests;
