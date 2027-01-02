// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `gpio-keys` DT binding for panther (#5685, tracker
//! #5676).
//!
//! The consumer model lives in [`crate::gpio_keys`] and
//! the DT parse in `narf_pinctrl::gs201`; until now
//! nothing bound them at boot, so admission ran only in
//! fixtures. This binding registers the `gpio-keys`
//! DtMatch: probe parses the node and the pinctrl
//! controllers from the same blob, admits every button
//! against its bank, requires every referenced pinmux
//! state to resolve, and holds the admitted set for the
//! wiring slice.
//!
//! Bound is not armed. Probe applies no pinmux state,
//! routes no EINT, reads no pin level and registers no
//! evdev device: the consumer state machines need
//! probe-time raw levels only the wiring slice can read,
//! and a button held during boot must not be guessed at.
//! On panther the admitted set is the two volume keys;
//! the power key is a PMIC key (`s2mpg12-keys`) and
//! [`bound_power_key_source`] keeps reporting that rather
//! than inventing a power GPIO.
//!
//! Named remainder: pinmux-state application, EINT
//! routing and wakeup arming, probe-time level read,
//! evdev registration, silicon validation. Silicon
//! UNRUN: no device interaction in this lane.

extern crate alloc;

use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_bus::ProbeError;
use narf_lib::sync::IrqSafeSpinLock;
use narf_pinctrl::gs201::{parse_controllers, parse_gpio_keys};

use crate::gpio_keys::{admit, power_key_source, AdmittedKey, PowerKeySource};

/// The `gpio-keys` compatible the DtMatch claims.
pub const COMPATIBLE: &str = "gpio-keys";

/// The bound, admitted buttons plus the power-key source
/// the description states.
#[derive(Debug)]
pub struct BoundGpioKeys {
    keys: Vec<AdmittedKey>,
    power: PowerKeySource,
    states_resolved: usize,
}

static BOUND: IrqSafeSpinLock<Option<BoundGpioKeys>> = IrqSafeSpinLock::new(None);

/// Whether a `gpio-keys` node is bound.
pub fn is_bound() -> bool {
    BOUND.lock().is_some()
}

/// The admitted buttons in DT order, cloned for the
/// wiring slice.
pub fn bound_keys() -> Option<Vec<AdmittedKey>> {
    BOUND.lock().as_ref().map(|b| b.keys.clone())
}

/// Where the power key comes from on the bound
/// description (`NotGpio` on panther: PMIC-owned).
pub fn bound_power_key_source() -> Option<PowerKeySource> {
    BOUND.lock().as_ref().map(|b| b.power)
}

/// How many `pinctrl-0` states resolved at bind; equal
/// to the stated count, or probe refused.
pub fn bound_states_resolved() -> Option<usize> {
    BOUND.lock().as_ref().map(|b| b.states_resolved)
}

fn dt_probe(blob: &'static [u8], _path: &str) -> Result<(), ProbeError> {
    if BOUND.lock().is_some() {
        return Ok(());
    }
    let described = parse_gpio_keys(blob).ok_or(ProbeError::NotForThisDriver)?;
    let controllers = parse_controllers(blob);
    let keys = admit(&described, &controllers).map_err(|_| ProbeError::BadDevice)?;
    let states_resolved = described.resolve_states(&controllers).len();
    if states_resolved != described.pinctrl_0.len() {
        return Err(ProbeError::BadDevice);
    }
    let power = power_key_source(&described);
    let wakeup = keys.iter().filter(|k| k.wakeup_source).count();
    let _ = writeln!(
        narf_console::Writer,
        "  gpio-keys: {} button(s) admitted ({} wakeup-source, {} pinmux state(s) \
         resolved); held unarmed, EINT/evdev wiring owed",
        keys.len(),
        wakeup,
        states_resolved,
    );
    let mut bound = BOUND.lock();
    if bound.is_none() {
        *bound = Some(BoundGpioKeys {
            keys,
            power,
            states_resolved,
        });
    }
    Ok(())
}

/// Register the DT match. The Stage::Device walk binds
/// the `gpio-keys` node; on a tree without one nothing
/// binds. Registration rides the input crate's existing
/// initcalls, so the composition census is unchanged.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "gpio-keys",
        compatible: &[COMPATIBLE],
        probe: dt_probe,
    });
}

/// Test-only: forget the bound buttons so a fixture bind
/// does not leak into the boot's real registry state.
#[cfg(any(test, feature = "kernel-test"))]
#[doc(hidden)]
pub fn __reset_for_test() {
    *BOUND.lock() = None;
}

#[cfg(feature = "kernel-test")]
#[path = "gpio_keys_dt_tests.rs"]
mod tests;
