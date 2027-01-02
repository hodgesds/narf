// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! BCM4775 GNSS SPI client binding for panther (D4 tracker
//! #5694, tracker #5676).
//!
//! The GNSS model lives in [`crate::bcm4775_gnss`]: GPIO
//! handshake, an opaque-SSP gate that refuses without
//! protocol evidence, and NMEA fix decode. Admission there
//! requires board-supplied GPIO polarity with no default,
//! because guessing nstandby polarity could hold the part
//! in reset or wake it spuriously. This binding registers
//! a [`SpiDriver`] for `ssp-spi,bcm4775` so the
//! Devicetree-instantiated SPI client behind the Exynos
//! SPI controller is claimed here: probe validates the
//! client against the panther DT shape the model admits
//! (CS0, 26 MHz, CPOL+CPHA) and holds it pending polarity.
//!
//! Bound is not admitted, and admitted is not active.
//! Until the wiring slice supplies polarity and the
//! Samsung controller-data from board evidence through
//! [`supply_board_data`], no model exists and nothing is
//! clocked into the part. After that the model sits in
//! standby over a refusing transport: the SSP protocol is
//! undocumented, so `send_opaque` refuses by the model's
//! own gate regardless.
//!
//! Named remainder: GPIO polarity and wiring, controller
//! data, SSP protocol evidence, NMEA stream surface,
//! silicon validation. Silicon UNRUN: no device
//! interaction in this lane.

extern crate alloc;

use alloc::sync::Arc;
use core::fmt::Write as _;

use narf_bus::ProbeError;
use narf_drivers_spi::client::{SpiClient, SpiDriver};
use narf_drivers_spi::spidev::mode;
use narf_lib::sync::IrqSafeSpinLock;

use crate::bcm4775_gnss::{
    Bcm4775, Bcm4775Config, Bcm4775Error, Bcm4775Polarity, Bcm4775Spi, Bcm4775State,
    BCM4775_COMPATIBLE, BCM4775_PANTHER_SPI_HZ,
};

/// Transport until a full-duplex claimed session and SSP
/// protocol evidence exist: every transfer refuses, so no
/// guessed wire bytes can occur through this binding.
#[derive(Debug, Default)]
pub struct RefusingBcm4775Spi;

impl Bcm4775Spi for RefusingBcm4775Spi {
    fn transfer(&self, _cs: u32, _tx: &[u8], _rx: &mut [u8]) -> Result<(), Bcm4775Error> {
        Err(Bcm4775Error::Io)
    }
}

/// The bound GNSS part: its SPI client, and the model once
/// board data has been supplied.
#[derive(Debug)]
pub struct BoundBcm4775 {
    pub client: Arc<SpiClient>,
    model: Option<Bcm4775<RefusingBcm4775Spi>>,
}

static BOUND: IrqSafeSpinLock<Option<BoundBcm4775>> = IrqSafeSpinLock::new(None);

/// Whether a BCM4775 client is bound.
pub fn is_bound() -> bool {
    BOUND.lock().is_some()
}

/// The model state, once board data supplied it. `None`
/// while bound-pending-polarity.
pub fn state() -> Option<Bcm4775State> {
    let guard = BOUND.lock();
    guard
        .as_ref()
        .and_then(|b| b.model.as_ref().map(|m| m.state()))
}

/// Supply the board data admission requires: GPIO polarity
/// and the Samsung `spi-feedback-delay` controller-data,
/// both from board evidence, never defaulted here.
/// Constructs the model in standby. Returns false when
/// nothing is bound or the model already exists. GPIO
/// presence admission stays with the wiring slice, which
/// owns the property names and banks.
pub fn supply_board_data(polarity: Bcm4775Polarity, feedback_delay: u32) -> bool {
    let mut guard = BOUND.lock();
    let Some(bound) = guard.as_mut() else {
        return false;
    };
    if bound.model.is_some() {
        return false;
    }
    let config = Bcm4775Config {
        chip_select: u32::from(bound.client.cs()),
        spi_max_frequency_hz: bound.client.info().max_speed_hz,
        feedback_delay,
        polarity,
    };
    bound.model = Some(Bcm4775::new(RefusingBcm4775Spi, config));
    true
}

/// Validate the client against the panther shape the model
/// admits: CS0, the DT clock, CPOL+CPHA and nothing else
/// in the mode bits.
fn check_client(client: &SpiClient) -> Result<(), ProbeError> {
    if client.cs() != 0 {
        return Err(ProbeError::BadDevice);
    }
    if client.info().max_speed_hz != BCM4775_PANTHER_SPI_HZ {
        return Err(ProbeError::BadDevice);
    }
    if client.info().mode != mode::CPOL | mode::CPHA {
        return Err(ProbeError::BadDevice);
    }
    Ok(())
}

fn probe(client: &Arc<SpiClient>) -> Result<(), ProbeError> {
    if BOUND.lock().is_some() {
        return Err(ProbeError::NotForThisDriver);
    }
    if client.of_node().is_none() {
        return Err(ProbeError::NotForThisDriver);
    }
    check_client(client)?;
    let _ = writeln!(
        narf_console::Writer,
        "  bcm4775: bound {} cs{} (pending GPIO polarity, nothing clocked)",
        client.name(),
        client.cs(),
    );
    *BOUND.lock() = Some(BoundBcm4775 {
        client: client.clone(),
        model: None,
    });
    Ok(())
}

/// The `ssp-spi,bcm4775` SPI driver.
pub const SPI_DRIVER: SpiDriver = SpiDriver {
    name: "bcm4775",
    of_match: &[BCM4775_COMPATIBLE],
    acpi_match: &[],
    id_table: &["bcm4775"],
    probe,
};

/// Register the SPI driver. Devices already created are
/// offered it, and later controllers offer theirs.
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
#[path = "bcm4775_spi_tests.rs"]
mod tests;
