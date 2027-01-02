// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! GS201 pinctrl DT binding for panther (#5678, tracker
//! #5676).
//!
//! The controller/bank/pinmux-state model and its DT parse
//! live in `narf_pinctrl::gs201`; until now nothing bound
//! them at boot, so the parse ran only in fixtures. This
//! binding registers the `google,gs201-pinctrl` DtMatch:
//! the first probe censuses every controller in the tree
//! (bases, banks, wakeup-EINT children, pinmux states),
//! validates the census structurally, and holds it for
//! the wiring slices (gpio-keys admission, EINT routing,
//! pinmux application).
//!
//! Bound is not driven. Probe claims no MMIO, applies no
//! pinmux state, arms no EINT and touches no wakeup mask:
//! the bootloader's pin configuration stays exactly as
//! handed over until a wiring slice applies a state it
//! has audited as a co-applied set. The whole-tree state
//! audit is recorded as census information only, never a
//! bind gate: mutually exclusive states (sleep vs
//! default) legitimately conflict in one set, and the
//! model audits co-applied sets separately.
//!
//! Named remainder: pinmux-state application, GPIO/EINT
//! consumer wiring, wakeup-mask programming, silicon
//! validation (bank stride, EINT windows, FLTCON packing,
//! wakeup-mask polarity). Silicon UNRUN: no device
//! interaction in this lane.

extern crate alloc;

use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_bus::ProbeError;
use narf_lib::sync::IrqSafeSpinLock;
use narf_pinctrl::gs201::{audit_controller_states, parse_controllers, DtController, COMPATIBLE};

/// The bound census: every parsed controller plus whether
/// the whole-tree pinmux-state audit passed (census
/// information, module docs).
#[derive(Debug)]
pub struct BoundPinctrl {
    controllers: Vec<DtController>,
    states_audit_ok: bool,
}

static BOUND: IrqSafeSpinLock<Option<BoundPinctrl>> = IrqSafeSpinLock::new(None);

/// Whether the pinctrl census is bound.
pub fn is_bound() -> bool {
    BOUND.lock().is_some()
}

/// The bound controllers, cloned for a wiring slice to
/// resolve banks and states against.
pub fn bound_controllers() -> Option<Vec<DtController>> {
    BOUND.lock().as_ref().map(|b| b.controllers.clone())
}

/// Whether the whole-tree pinmux-state audit passed at
/// bind. `false` is expected on trees carrying mutually
/// exclusive states; it is not a defect by itself.
pub fn states_audit_ok() -> Option<bool> {
    BOUND.lock().as_ref().map(|b| b.states_audit_ok)
}

/// Structural admission of a parsed census, fail-closed:
/// a controller with no window, a duplicated base, or a
/// bank phandle two banks claim would make every later
/// resolution ambiguous, so the census does not bind.
fn admit(controllers: &[DtController]) -> Result<(), ProbeError> {
    if controllers.is_empty() {
        return Err(ProbeError::NotForThisDriver);
    }
    for (i, ctrl) in controllers.iter().enumerate() {
        if ctrl.base == 0 || ctrl.size == 0 || ctrl.base.checked_add(ctrl.size).is_none() {
            return Err(ProbeError::BadDevice);
        }
        if controllers[..i].iter().any(|c| c.base == ctrl.base) {
            return Err(ProbeError::BadDevice);
        }
        if ctrl.banks.is_empty() && ctrl.states.is_empty() {
            return Err(ProbeError::BadDevice);
        }
    }
    let mut phandles: Vec<u32> = Vec::new();
    for ctrl in controllers {
        for bank in &ctrl.banks {
            if let Some(phandle) = bank.phandle {
                if phandles.contains(&phandle) {
                    return Err(ProbeError::BadDevice);
                }
                phandles.push(phandle);
            }
        }
    }
    Ok(())
}

fn dt_probe(blob: &'static [u8], _path: &str) -> Result<(), ProbeError> {
    if BOUND.lock().is_some() {
        return Ok(());
    }
    let controllers = parse_controllers(blob);
    admit(&controllers)?;
    let banks: usize = controllers.iter().map(|c| c.banks.len()).sum();
    let states: usize = controllers.iter().map(|c| c.states.len()).sum();
    let wakeup = controllers.iter().filter(|c| c.wakeup_eint).count();
    let states_audit_ok = audit_controller_states(&controllers).is_ok();
    let _ = writeln!(
        narf_console::Writer,
        "  gs201-pinctrl: {} controller(s), {} bank(s), {} pinmux state(s), \
         {} wakeup-EINT child(ren); census only, no state applied",
        controllers.len(),
        banks,
        states,
        wakeup,
    );
    let mut bound = BOUND.lock();
    if bound.is_none() {
        *bound = Some(BoundPinctrl {
            controllers,
            states_audit_ok,
        });
    }
    Ok(())
}

/// Register the DT match. The Stage::Device walk binds
/// the first `google,gs201-pinctrl` node; that probe
/// censuses every controller in the tree and later probes
/// are no-ops. On a tree without the node nothing binds.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "gs201-pinctrl",
        compatible: &[COMPATIBLE],
        probe: dt_probe,
    });
}

/// Test-only: forget the bound census so a fixture bind
/// does not leak into the boot's real registry state.
#[cfg(any(test, feature = "kernel-test"))]
#[doc(hidden)]
pub fn __reset_for_test() {
    *BOUND.lock() = None;
}

#[cfg(feature = "kernel-test")]
#[path = "gs201_pinctrl_tests.rs"]
mod tests;
