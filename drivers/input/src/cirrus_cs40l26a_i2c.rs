// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! CS40L26A I2C client binding for panther (D4 tracker
//! #5694, tracker #5676).
//!
//! The haptics model lives in [`crate::cirrus_cs40l26a`]
//! over an abstract [`Cs40l26aBus`] seam: the register map,
//! DSP firmware format and IRQ status encoding are unknown,
//! so its operations are not registers. This binding
//! connects the model to the I2C client registry now that
//! Devicetree child clients are instantiated at adapter
//! registration: it binds a client of kind `cs40l26a` (the
//! modalias of `cirrus,cs40l26a`) whose address matches the
//! admitted Devicetree configuration parsed from the boot
//! blob, and holds the [`Player`] for it.
//!
//! Bound is not armed. The bus seam here refuses every
//! operation, because mapping `apply_ceilings` /
//! `set_level` / `stop` / `reset_pulse` onto the part needs
//! register and GPIO evidence that does not exist yet;
//! guessing registers to make playback appear to work is
//! exactly what the model refuses. Bring-up therefore
//! faults closed and playback stays refused, with the
//! admitted DT ceilings held unchanged for the wiring
//! slice.
//!
//! Named remainder: register map and ceiling programming,
//! reset GPIO and IRQ binding, evdev FF registration, DSP
//! firmware load, silicon validation. Silicon UNRUN: no
//! device interaction in this lane.

extern crate alloc;

use alloc::sync::Arc;
use core::fmt::Write as _;

use narf_drivers_i2c::client::I2cClient;
use narf_lib::sync::IrqSafeSpinLock;

use crate::cirrus_cs40l26a::{
    admit, parse_dt, BusFault, Ceilings, Cs40l26aBus, Cs40l26aConfig, PlayState, Player,
};

/// I2C client kind this driver binds (modalias of
/// `cirrus,cs40l26a`).
pub const CS40L26A_I2C_KIND: &str = "cs40l26a";

/// The bus seam until register/GPIO evidence exists: every
/// operation refuses, so no guessed register write and no
/// LRA drive can occur through this binding.
#[derive(Debug, Default)]
pub struct RefusingCs40l26aBus;

impl Cs40l26aBus for RefusingCs40l26aBus {
    fn apply_ceilings(&mut self, _ceilings: &Ceilings) -> Result<(), BusFault> {
        Err(BusFault::Controller)
    }

    fn set_level(&mut self, _level: u16) -> Result<(), BusFault> {
        Err(BusFault::Controller)
    }

    fn stop(&mut self) -> Result<(), BusFault> {
        Err(BusFault::Controller)
    }

    fn reset_pulse(&mut self) -> Result<(), BusFault> {
        Err(BusFault::Controller)
    }
}

/// The bound haptics part: its client and player. The
/// player is unarmed and cannot arm through the refusing
/// bus seam (module docs).
#[derive(Debug)]
pub struct BoundCs40l26a {
    pub client: Arc<I2cClient>,
    player: Player,
}

static BOUND: IrqSafeSpinLock<Option<BoundCs40l26a>> = IrqSafeSpinLock::new(None);

/// Whether a CS40L26A client is bound.
pub fn is_bound() -> bool {
    BOUND.lock().is_some()
}

/// The bound player's state, if bound.
pub fn play_state() -> Option<PlayState> {
    BOUND.lock().as_ref().map(|b| b.player.state())
}

/// The admitted DT ceilings held for the wiring slice,
/// unchanged, if bound.
pub fn ceilings() -> Option<Ceilings> {
    BOUND.lock().as_ref().map(|b| b.player.config().ceilings)
}

/// Attempt bring-up through the refusing bus seam. This
/// faults closed today; it exists so the wiring slice
/// swaps the seam, not the call shape.
pub fn bring_up() -> Result<(), BusFault> {
    let mut bound = BOUND.lock().take().ok_or(BusFault::Controller)?;
    let result = bound.player.bring_up(&mut RefusingCs40l26aBus);
    *BOUND.lock() = Some(bound);
    result
}

/// The admitted configuration from the boot Devicetree, if
/// the node exists and admits.
fn dt_config() -> Option<Cs40l26aConfig> {
    let blob = narf_bus::of_bus::boot_blob()?;
    admit(&parse_dt(blob)?).ok()
}

/// Bind the unbound `cs40l26a` client whose address matches
/// the admitted Devicetree configuration. Returns how many
/// bound (0 or 1: one haptics part per board). Idempotent;
/// safe to re-run as adapters appear. Binding sends
/// nothing to the part.
pub fn bind_clients() -> usize {
    bind_clients_with(dt_config)
}

/// [`bind_clients`] with the DT configuration injected, so
/// fixture clients without a boot blob can drive it.
fn bind_clients_with(config: fn() -> Option<Cs40l26aConfig>) -> usize {
    if BOUND.lock().is_some() {
        return 0;
    }
    let Some(config) = config() else {
        return 0;
    };
    for client in narf_drivers_i2c::client::clients_of_kind(CS40L26A_I2C_KIND) {
        if client.is_bound() || u32::from(client.addr()) != config.i2c_addr {
            continue;
        }
        client.mark_bound();
        let _ = writeln!(
            narf_console::Writer,
            "  cs40l26a: bound on {} addr {:#04x} (unarmed, register/GPIO wiring owed)",
            client.bus().name(),
            client.addr(),
        );
        *BOUND.lock() = Some(BoundCs40l26a {
            client,
            player: Player::new(config),
        });
        return 1;
    }
    0
}

/// Register the deferred-probe hook and the Stage::Device
/// bind attempt. The hook re-offers clients as adapters
/// (and their DT children) appear after this crate's
/// initcalls.
pub fn register() {
    narf_bus::register_deferred_probe("cs40l26a-i2c", bind_clients);
    narf_init::register(narf_init::Stage::Device, "cs40l26a-i2c", || {
        if bind_clients() == 0 {
            narf_init::InitResult::NotPresent
        } else {
            narf_init::InitResult::Ok
        }
    });
}

/// Test-only: forget the bound part so a fixture bind does
/// not leak into the boot's real registry state.
#[cfg(any(test, feature = "kernel-test"))]
#[doc(hidden)]
pub fn __reset_for_test() {
    *BOUND.lock() = None;
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "cirrus_cs40l26a_i2c_tests.rs"]
mod tests;
