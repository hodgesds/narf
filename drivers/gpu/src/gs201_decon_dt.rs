// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! GS201 DECON DT binding for panther (#5684, tracker
//! #5676).
//!
//! The DECON0/DSIM0/S6E3FC3 KMS model lives in
//! [`crate::gs201_decon`]; until now nothing bound it at
//! boot, so its probe admission ran only in fixtures.
//! This binding registers the `samsung,exynos-decon`
//! DtMatch: probe parses the DECON, DSIM and panel nodes
//! from the received tree (reg windows by `reg-names`,
//! ids, `max_win`, disp power-domain, panel supplies,
//! clock statement), admits them through
//! [`DeconKms::probe`], and holds the admitted model
//! for the wiring slices.
//!
//! Bound is not lit. Probe claims no MMIO, writes no
//! trigger, runs no panel sequence and registers no DRM
//! card: simpledrm keeps owning the firmware scanout
//! until the handoff slice evicts it, and the panel
//! stays in whatever state the bootloader left it.
//! A tree stating `clocks` must also state
//! `clock-names` so the clock count is read, never
//! guessed from specifier cells; the evidenced panther
//! tree states neither and binds as
//! [`ClockBinding::AbsentInDt`].
//!
//! Named remainder: simpledrm handoff and DRM card
//! registration, DECON/DSIM register programming beyond
//! the trigger lead, TE IRQ wiring, panel revision
//! readback, SysMMU binding, clock/PD readback, silicon
//! validation. Silicon UNRUN: no device interaction in
//! this lane.

extern crate alloc;

use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_bus::ProbeError;
use narf_firmware_fdt as fdt;
use narf_lib::sync::IrqSafeSpinLock;

use crate::gs201_decon::{
    ClockBinding, DeconKms, DtWindow, KmsState, Probe, Supply, DECON_COMPATIBLE, DSIM_COMPATIBLE,
    PANEL_COMPATIBLE,
};

/// DECON window names the model admits, in the evidenced
/// `reg-names` order.
const DECON_WINDOW_NAMES: [&str; 6] = ["main", "win", "sub", "wincon", "dqe", "cgc-dma"];
/// DSIM window names the model admits, in the evidenced
/// `reg-names` order.
const DSIM_WINDOW_NAMES: [&str; 3] = ["dsi", "dphy", "dphy-extra"];

static BOUND: IrqSafeSpinLock<Option<DeconKms>> = IrqSafeSpinLock::new(None);

/// Whether the DECON0/DSIM0/panel set is bound.
pub fn is_bound() -> bool {
    BOUND.lock().is_some()
}

/// The bound model, cloned for a wiring slice. The
/// clone is `Disabled` with an uninitialised panel
/// until that slice drives it; binding alone lights
/// nothing.
pub fn bound_kms() -> Option<DeconKms> {
    BOUND.lock().as_ref().cloned()
}

/// KMS state of the bound model (`Disabled` at bind).
pub fn bound_state() -> Option<KmsState> {
    BOUND.lock().as_ref().map(|kms| kms.state())
}

fn cell(value: &[u8], index: usize) -> Option<u32> {
    let bytes = value.get(index * 4..index * 4 + 4)?;
    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn prop<'a>(props: fdt::PropIter<'a>, name: &str) -> Option<&'a [u8]> {
    props.into_iter().find(|(n, _)| *n == name).map(|(_, v)| v)
}

fn prop_cell(props: fdt::PropIter<'_>, name: &str) -> Option<u32> {
    cell(prop(props, name)?, 0)
}

fn string_list(value: &[u8]) -> Option<Vec<&str>> {
    value
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
        .map(|entry| core::str::from_utf8(entry).ok())
        .collect()
}

/// Decode `reg`/`reg-names` into model windows. Every
/// stated name must be one the model admits: an unknown
/// window is refused, never dropped, because a dropped
/// window could be the one a later write must not land
/// in.
fn parse_windows(
    props: fdt::PropIter<'_>,
    cells: fdt::Cells,
    known: &[&'static str],
) -> Result<Vec<DtWindow>, ProbeError> {
    let reg = prop(props, "reg").ok_or(ProbeError::BadDevice)?;
    let names = string_list(prop(props, "reg-names").ok_or(ProbeError::BadDevice)?)
        .ok_or(ProbeError::BadDevice)?;
    let entry = cells.entry_bytes();
    if entry == 0 || reg.is_empty() || reg.len() % entry != 0 {
        return Err(ProbeError::BadDevice);
    }
    if names.len() != reg.len() / entry {
        return Err(ProbeError::BadDevice);
    }
    let mut windows = Vec::new();
    for (index, name) in names.iter().enumerate() {
        let name = known
            .iter()
            .copied()
            .find(|candidate| candidate == name)
            .ok_or(ProbeError::BadDevice)?;
        let (base, size) = cells
            .read_one_reg(reg, index * entry)
            .ok_or(ProbeError::BadDevice)?;
        windows.push(DtWindow { name, base, size });
    }
    Ok(windows)
}

struct DeconNode {
    windows: Vec<DtWindow>,
    max_win: u32,
    power_domain: u32,
    clocks: ClockBinding,
}

fn parse_decon(
    props: fdt::PropIter<'_>,
    cells: fdt::Cells,
) -> Result<Option<DeconNode>, ProbeError> {
    // Only DECON0 is evidenced; another id is not this
    // binding's node, not a malformed DECON0.
    match prop_cell(props, "decon,id") {
        Some(0) => {}
        Some(_) => return Ok(None),
        None => return Err(ProbeError::BadDevice),
    }
    let clocks = match (prop(props, "clocks"), prop(props, "clock-names")) {
        (None, None) => ClockBinding::AbsentInDt,
        (Some(_), Some(names)) => {
            let count = string_list(names).ok_or(ProbeError::BadDevice)?.len();
            if count == 0 {
                return Err(ProbeError::BadDevice);
            }
            ClockBinding::DtGeneric {
                count: count as u32,
            }
        }
        _ => return Err(ProbeError::BadDevice),
    };
    Ok(Some(DeconNode {
        windows: parse_windows(props, cells, &DECON_WINDOW_NAMES)?,
        max_win: prop_cell(props, "max_win").ok_or(ProbeError::BadDevice)?,
        power_domain: prop_cell(props, "power-domains").ok_or(ProbeError::BadDevice)?,
        clocks,
    }))
}

fn parse_dsim(
    props: fdt::PropIter<'_>,
    cells: fdt::Cells,
) -> Result<Option<Vec<DtWindow>>, ProbeError> {
    match prop_cell(props, "dsim,id") {
        Some(0) => {}
        Some(_) => return Ok(None),
        None => return Err(ProbeError::BadDevice),
    }
    Ok(Some(parse_windows(props, cells, &DSIM_WINDOW_NAMES)?))
}

fn parse_panel(props: fdt::PropIter<'_>) -> Result<Option<Vec<Supply>>, ProbeError> {
    match prop_cell(props, "channel") {
        Some(0) => {}
        Some(_) => return Ok(None),
        None => return Err(ProbeError::BadDevice),
    }
    let mut supplies = Vec::new();
    for name in ["vci", "vddi"] {
        let property = if name == "vci" {
            "vci-supply"
        } else {
            "vddi-supply"
        };
        supplies.push(Supply {
            name,
            phandle: prop_cell(props, property).ok_or(ProbeError::BadDevice)?,
        });
    }
    Ok(Some(supplies))
}

/// Parse and admit the DECON0/DSIM0/panel set from one
/// tree. Exactly one enabled node of each kind must
/// state the evidenced id/channel: a duplicate makes
/// the set ambiguous and a missing partner leaves the
/// model unadmittable, so both refuse.
fn admit(blob: &[u8]) -> Result<DeconKms, ProbeError> {
    let mut decon: Vec<DeconNode> = Vec::new();
    let mut dsim: Vec<Vec<DtWindow>> = Vec::new();
    let mut panel: Vec<Vec<Supply>> = Vec::new();
    let mut refused = false;
    fdt::walk_with_cells(blob, |_path, props, cells| {
        if refused || fdt::node_status(props) != fdt::Status::Okay {
            return;
        }
        let Some(compatible) = prop(props, "compatible") else {
            return;
        };
        let parsed = if fdt::compatible_matches(compatible, DECON_COMPATIBLE) {
            parse_decon(props, cells).map(|node| {
                if let Some(node) = node {
                    decon.push(node);
                }
            })
        } else if fdt::compatible_matches(compatible, DSIM_COMPATIBLE) {
            parse_dsim(props, cells).map(|node| {
                if let Some(node) = node {
                    dsim.push(node);
                }
            })
        } else if fdt::compatible_matches(compatible, PANEL_COMPATIBLE) {
            parse_panel(props).map(|node| {
                if let Some(node) = node {
                    panel.push(node);
                }
            })
        } else {
            Ok(())
        };
        if parsed.is_err() {
            refused = true;
        }
    });
    if refused {
        return Err(ProbeError::BadDevice);
    }
    if decon.is_empty() && dsim.is_empty() && panel.is_empty() {
        return Err(ProbeError::NotForThisDriver);
    }
    if decon.len() != 1 || dsim.len() != 1 || panel.len() != 1 {
        return Err(ProbeError::BadDevice);
    }
    let decon = decon.into_iter().next().unwrap();
    let probe = Probe {
        decon_compatible: DECON_COMPATIBLE,
        decon_id: 0,
        decon_windows: decon.windows,
        max_win: decon.max_win,
        dsim_compatible: DSIM_COMPATIBLE,
        dsim_id: 0,
        dsim_windows: dsim.into_iter().next().unwrap(),
        panel_compatible: PANEL_COMPATIBLE,
        panel_channel: 0,
        supplies: panel.into_iter().next().unwrap(),
        power_domain: decon.power_domain,
        clocks: decon.clocks,
    };
    DeconKms::probe(probe).map_err(|_| ProbeError::BadDevice)
}

fn dt_probe(blob: &'static [u8], _path: &str) -> Result<(), ProbeError> {
    if BOUND.lock().is_some() {
        return Ok(());
    }
    let kms = admit(blob)?;
    let main = kms.decon_main();
    let dsi = kms.dsim_dsi();
    let _ = writeln!(
        narf_console::Writer,
        "  gs201-decon: DECON0 main {:#x}+{:#x}, DSIM0 dsi {:#x}+{:#x}, \
         panel admitted; held unlit, simpledrm keeps scanout",
        main.base,
        main.size,
        dsi.base,
        dsi.size,
    );
    let mut bound = BOUND.lock();
    if bound.is_none() {
        *bound = Some(kms);
    }
    Ok(())
}

/// Register the DT match. The Stage::Device walk binds
/// the `samsung,exynos-decon` node; on a tree without
/// one nothing binds. Registration rides the GPU
/// crate's existing initcalls, so the composition
/// census is unchanged.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: "gs201-decon",
        compatible: &[DECON_COMPATIBLE],
        probe: dt_probe,
    });
}

/// Test-only: forget the bound model so a fixture bind
/// does not leak into the boot's real registry state.
#[cfg(any(test, feature = "kernel-test"))]
#[doc(hidden)]
pub fn __reset_for_test() {
    *BOUND.lock() = None;
}

#[cfg(feature = "kernel-test")]
#[path = "gs201_decon_dt_tests.rs"]
mod tests;
