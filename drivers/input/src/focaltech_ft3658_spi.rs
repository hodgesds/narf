// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! FT3658 SPI client binding for panther (#5685, tracker
//! #5676).
//!
//! The touch model lives in [`crate::focaltech_ft3658`]
//! over an abstract [`Ft3658Spi`] seam. This binding
//! registers a [`SpiDriver`] for `focaltech,ts` so the
//! Devicetree-instantiated SPI client behind the Exynos
//! SPI controller is offered here: probe parses and admits
//! the node's configuration from the client's own
//! Devicetree blob, checks it against the client (chip
//! select, clock ceiling), and holds the model unpowered.
//!
//! Bound is not powered. Supplies, reset/IRQ GPIOs and
//! pinctrl states are described but not wired, the
//! expected chip ID is silicon evidence that does not
//! exist yet, and the model's framed reads are
//! full-duplex transfers the claimed-session seam
//! (`SpiDevice::transaction`, write phase then read phase)
//! does not express. Power-on therefore cannot run and
//! IRQs stay refused by the model's own lifecycle gate;
//! nothing is clocked into the part at probe.
//!
//! Named remainder: supply/reset/IRQ/pinctrl wiring,
//! full-duplex session transport, chip-ID expectation,
//! evdev registration, silicon validation. Silicon UNRUN:
//! no device interaction in this lane.

extern crate alloc;

use alloc::sync::Arc;
use core::fmt::Write as _;

use narf_bus::ProbeError;
use narf_drivers_spi::client::{SpiClient, SpiDriver};
use narf_lib::sync::IrqSafeSpinLock;

use crate::focaltech_ft3658::{admit, parse_dt, Ft3658, Ft3658Config, Ft3658State, COMPATIBLE};

/// The bound touch controller: its SPI client and model,
/// unpowered (module docs).
#[derive(Debug)]
pub struct BoundFt3658 {
    pub client: Arc<SpiClient>,
    model: Ft3658,
}

static BOUND: IrqSafeSpinLock<Option<BoundFt3658>> = IrqSafeSpinLock::new(None);

/// Whether an FT3658 client is bound.
pub fn is_bound() -> bool {
    BOUND.lock().is_some()
}

/// The bound model's lifecycle state, if bound.
pub fn state() -> Option<Ft3658State> {
    BOUND.lock().as_ref().map(|b| b.model.state())
}

/// The admitted configuration held for the wiring slice,
/// if bound.
pub fn config() -> Option<Ft3658Config> {
    BOUND.lock().as_ref().map(|b| b.model.config().clone())
}

/// Check an admitted configuration against the client the
/// SPI core created for the same node: chip select must
/// agree, and the client's clock must be described and no
/// faster than the DT ceiling the model admitted.
fn check_client(client: &SpiClient, config: &Ft3658Config) -> Result<(), ProbeError> {
    if u32::from(client.cs()) != config.chip_select {
        return Err(ProbeError::BadDevice);
    }
    let hz = client.info().max_speed_hz;
    if hz == 0 || hz > config.spi_max_frequency {
        return Err(ProbeError::BadDevice);
    }
    Ok(())
}

fn probe(client: &Arc<SpiClient>) -> Result<(), ProbeError> {
    if BOUND.lock().is_some() {
        return Err(ProbeError::NotForThisDriver);
    }
    let node = client.of_node().ok_or(ProbeError::NotForThisDriver)?;
    let dt = parse_dt(node.blob).ok_or(ProbeError::BadDevice)?;
    let config = admit(&dt).map_err(|_| ProbeError::BadDevice)?;
    check_client(client, &config)?;
    let _ = writeln!(
        narf_console::Writer,
        "  ft3658: bound {} cs{} (unpowered, GPIO/supply wiring owed)",
        client.name(),
        client.cs(),
    );
    *BOUND.lock() = Some(BoundFt3658 {
        client: client.clone(),
        model: Ft3658::new(config),
    });
    Ok(())
}

/// The `focaltech,ts` SPI driver.
pub const SPI_DRIVER: SpiDriver = SpiDriver {
    name: "ft3658",
    of_match: &[COMPATIBLE],
    acpi_match: &[],
    id_table: &["ts"],
    probe,
};

/// Register the SPI driver. Devices already created are
/// offered it, and later controllers offer theirs, so
/// registration order against the Exynos SPI controller
/// does not matter.
pub fn register() {
    narf_drivers_spi::client::register_driver(SPI_DRIVER);
}

/// Test-only: forget the bound part so a fixture bind does
/// not leak into the boot's real registry state.
#[cfg(any(test, feature = "kernel-test"))]
#[doc(hidden)]
pub fn __reset_for_test() {
    *BOUND.lock() = None;
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "focaltech_ft3658_spi_tests.rs"]
mod tests;
