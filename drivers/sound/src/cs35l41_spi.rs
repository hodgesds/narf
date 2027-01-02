// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! CS35L41 speaker-amp SPI client binding for panther
//! (D4 tracker #5694, tracker #5676).
//!
//! The amp model lives in [`crate::aoc_machine`]: pair
//! admission against the panther DT evidence (amps
//! `cirrus,cs35l41@0/@1` on SPI at 25 MHz, boost ceilings,
//! `right-channel-amp` on @1 only, Samsung controller-data),
//! protection/volume ceilings, and a register-access gate
//! that refuses without a sourced register map. This
//! binding registers a [`SpiDriver`] for `cirrus,cs35l41`
//! so the Devicetree-instantiated SPI clients behind the
//! Exynos SPI controller are claimed here: probe validates
//! each client against the evidenced shape (chip-select
//! 0 or 1, the 25 MHz DT clock) and holds the pair
//! unpowered, one slot per chip-select.
//!
//! Bound is not admitted, and admitted is not playing.
//! The DT property names for the boost/hibernate/supply/
//! GPIO fields pair admission consumes are not evidenced
//! in-tree, so probe does not parse or invent them: the
//! wiring slice supplies both nodes through
//! [`admit_bound_pair`], which cross-checks them against
//! the bound clients before delegating to the model's
//! admission. Nothing is clocked into either amp at
//! probe, and no playback or register path opens here —
//! speaker damage is the failure mode the model gates.
//!
//! Named remainder: DT property parsing from sourced
//! binding evidence, supply/reset/IRQ GPIO wiring,
//! sourced CS35L41 register map, AoC PCM wiring,
//! calibration extraction, silicon validation. Silicon
//! UNRUN: no device interaction in this lane.

extern crate alloc;

use alloc::sync::Arc;
use core::fmt::Write as _;

use narf_bus::ProbeError;
use narf_drivers_spi::client::{SpiClient, SpiDriver};
use narf_lib::sync::IrqSafeSpinLock;

use crate::aoc_machine::{
    admit_amps, Cs35l41AdmitError, Cs35l41DtNode, CS35L41_COMPATIBLE, CS35L41_SPI_HZ,
};

/// One bound amp: its SPI client and channel side.
/// `right_channel` is the evidenced `@1`-only
/// `right-channel-amp` shape, derived from chip-select
/// at probe and cross-checked at pair admission.
#[derive(Debug)]
pub struct BoundAmp {
    pub client: Arc<SpiClient>,
    pub right_channel: bool,
}

/// Binding state: one slot per evidenced chip-select,
/// plus whether pair admission has passed.
#[derive(Debug)]
struct Binding {
    amps: [Option<BoundAmp>; 2],
    admitted: bool,
}

static BOUND: IrqSafeSpinLock<Binding> = IrqSafeSpinLock::new(Binding {
    amps: [None, None],
    admitted: false,
});

/// Whether the amp at `cs` (0 or 1) is bound.
pub fn is_bound(cs: u8) -> bool {
    BOUND
        .lock()
        .amps
        .get(usize::from(cs))
        .is_some_and(Option::is_some)
}

/// Whether both evidenced amps (@0 and @1) are bound.
/// A single amp is never a stereo pair.
pub fn pair_complete() -> bool {
    let guard = BOUND.lock();
    guard.amps[0].is_some() && guard.amps[1].is_some()
}

/// Whether pair admission has passed for the bound pair.
pub fn pair_admitted() -> bool {
    BOUND.lock().admitted
}

/// Why [`admit_bound_pair`] refused; every variant
/// fail-closed, and a refusal leaves the pair unadmitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cs35l41BindError {
    /// One or both amps are not bound yet.
    NotBound,
    /// A supplied node disagrees with the bound client
    /// it claims to describe (chip-select, channel side,
    /// or SPI clock).
    ClientMismatch,
    /// The model's pair admission refused the nodes.
    Admit(Cs35l41AdmitError),
}

/// Admit the bound pair against wiring-supplied DT
/// nodes. Both amps must be bound, each node must agree
/// with its bound client, and the model's admission
/// (boost ceilings, hibernate/supplies/GPIOs,
/// controller-data) must pass. Admission opens no
/// playback or register path; those stay gated in the
/// model. Returns `Ok(())` once, and on repeat calls
/// while the same pair stays admitted.
pub fn admit_bound_pair(
    left: &Cs35l41DtNode<'_>,
    right: &Cs35l41DtNode<'_>,
) -> Result<(), Cs35l41BindError> {
    let mut guard = BOUND.lock();
    for (slot, node) in guard.amps.iter().zip([left, right]) {
        let amp = slot.as_ref().ok_or(Cs35l41BindError::NotBound)?;
        if node.chip_select != amp.client.cs()
            || node.right_channel_amp != amp.right_channel
            || node.spi_hz != amp.client.info().max_speed_hz
        {
            return Err(Cs35l41BindError::ClientMismatch);
        }
    }
    admit_amps(left, right).map_err(Cs35l41BindError::Admit)?;
    guard.admitted = true;
    Ok(())
}

/// Validate a client against the evidenced panther
/// shape: chip-select 0 or 1 and the 25 MHz DT clock.
/// SPI mode is not evidenced in-tree and is not guessed.
fn check_client(client: &SpiClient) -> Result<(), ProbeError> {
    if client.cs() > 1 {
        return Err(ProbeError::BadDevice);
    }
    if client.info().max_speed_hz != CS35L41_SPI_HZ {
        return Err(ProbeError::BadDevice);
    }
    Ok(())
}

fn probe(client: &Arc<SpiClient>) -> Result<(), ProbeError> {
    if client.of_node().is_none() {
        return Err(ProbeError::NotForThisDriver);
    }
    check_client(client)?;
    let cs = usize::from(client.cs());
    let mut guard = BOUND.lock();
    if guard.amps[cs].is_some() {
        return Err(ProbeError::NotForThisDriver);
    }
    let _ = writeln!(
        narf_console::Writer,
        "  cs35l41: bound {} cs{} ({} channel, unpowered, pair admission owed)",
        client.name(),
        client.cs(),
        if client.cs() == 1 { "right" } else { "left" },
    );
    guard.amps[cs] = Some(BoundAmp {
        client: client.clone(),
        right_channel: client.cs() == 1,
    });
    Ok(())
}

/// The `cirrus,cs35l41` SPI driver.
pub const SPI_DRIVER: SpiDriver = SpiDriver {
    name: "cs35l41",
    of_match: &[CS35L41_COMPATIBLE],
    acpi_match: &[],
    id_table: &["cs35l41"],
    probe,
};

/// Register the SPI driver. Devices already created are
/// offered it, and later controllers offer theirs, so
/// registration order against the Exynos SPI controller
/// does not matter.
pub fn register() {
    narf_drivers_spi::client::register_driver(SPI_DRIVER);
}

/// Test-only: forget the bound amps so a fixture bind
/// does not leak into the boot's real registry state.
#[cfg(any(test, feature = "kernel-test"))]
#[doc(hidden)]
pub fn __reset_for_test() {
    let mut guard = BOUND.lock();
    guard.amps = [None, None];
    guard.admitted = false;
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "cs35l41_spi_tests.rs"]
mod tests;
