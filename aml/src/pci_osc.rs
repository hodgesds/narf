// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PCI host bridge `_OSC` negotiation (Linux `drivers/acpi/pci_root.c`:
//! `negotiate_os_control`, `acpi_pci_osc_control_set`,
//! `acpi_pci_query_osc`; `drivers/acpi/bus.c`: `acpi_run_osc`).
//!
//! For each ACPI PCI root the OS tells firmware what it supports, asks
//! which PCIe features it may take over, and commits to the features
//! firmware offered:
//!
//! 1. Query (`OSC_QUERY_ENABLE` set) with the requested control mask,
//!    repeating with firmware's answer until the answer stops shrinking.
//! 2. If the final offer lacks PCI Express Capability Structure control,
//!    stop: Linux never commits without it, and firmware keeps control.
//! 3. Commit (query bit clear) with the offered mask. Firmware's returned
//!    control dword is the grant.
//!
//! A query or commit that fails, or that returns an error bit, leaves
//! firmware in control, as does a root with no `_OSC` at all. A
//! "capabilities masked" bit is expected on a query and an error on a
//! commit, as in `acpi_run_osc`.
//!
//! This module only negotiates. Recording the grant against the root's
//! bus range and gating the PCIe port services on it lives in
//! `narf_bus::pci_osc` and `narf_bus::pcie_port`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::resource::ResourceItem;
use crate::{AmlError, Value};

/// PCI host bridge `_OSC` UUID `33DB4D5B-1FF7-401C-9657-7441C03DD766`
/// in ACPI buffer byte order.
pub const PCI_HOST_BRIDGE_UUID: [u8; 16] = [
    0x5b, 0x4d, 0xdb, 0x33, 0xf7, 0x1f, 0x1c, 0x40, 0x96, 0x57, 0x74, 0x41, 0xc0, 0x3d, 0xd7, 0x66,
];

/// `_OSC` revision for the PCI host bridge UUID.
pub const OSC_REVISION: u64 = 1;

/// Status dword (capabilities dword 1) bits (`OSC_*`).
pub mod status {
    /// Set by the OS on a query: report, don't commit.
    pub const QUERY_ENABLE: u32 = 1 << 0;
    /// `_OSC` failure.
    pub const REQUEST_ERROR: u32 = 1 << 1;
    /// Unrecognized UUID.
    pub const INVALID_UUID: u32 = 1 << 2;
    /// Unrecognized revision.
    pub const INVALID_REVISION: u32 = 1 << 3;
    /// Firmware cleared some requested capability bits.
    pub const CAPABILITIES_MASKED: u32 = 1 << 4;
}

/// Support Field bits (`OSC_PCI_*_SUPPORT`).
pub mod support {
    /// Extended (ECAM) configuration space.
    pub const EXT_CONFIG: u32 = 1 << 0;
    /// Active State Power Management.
    pub const ASPM: u32 = 1 << 1;
    /// Clock power management.
    pub const CLOCK_PM: u32 = 1 << 2;
    /// PCI segment groups.
    pub const SEGMENTS: u32 = 1 << 3;
    /// MSI / MSI-X.
    pub const MSI: u32 = 1 << 4;
}

/// Control Field bits (`OSC_PCI_EXPRESS_*_CONTROL`).
pub mod control {
    pub const NATIVE_HOTPLUG: u32 = 1 << 0;
    pub const SHPC_HOTPLUG: u32 = 1 << 1;
    pub const PME: u32 = 1 << 2;
    pub const AER: u32 = 1 << 3;
    pub const PCIE_CAPABILITY: u32 = 1 << 4;
    pub const LTR: u32 = 1 << 5;
    pub const DPC: u32 = 1 << 7;
}

/// What NARF tells firmware it supports: ECAM config space, ASPM and
/// clock PM (`pci_express::apply_aspm_policy_downstream`,
/// `apply_link_power_downstream`), segment groups and MSI. These are the
/// four Linux requires before asking for control (`ACPI_PCIE_REQ_SUPPORT`)
/// plus segments.
pub const NARF_SUPPORT: u32 =
    support::EXT_CONFIG | support::ASPM | support::CLOCK_PM | support::SEGMENTS | support::MSI;

/// What NARF asks to control: the features `pcieport` turns on (native
/// hot-plug, AER) plus PCIe Capability Structure control, which Linux
/// always requests. DPC is not requested: Linux asks for it only with EDR,
/// which NARF lacks, and lets DPC follow the port's AER service.
pub const NARF_REQUEST: u32 = control::NATIVE_HOTPLUG | control::AER | control::PCIE_CAPABILITY;

/// How one root's negotiation ended.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum OscOutcome {
    /// Firmware committed this control mask to the OS.
    Granted(u32),
    /// The query offered this mask, which lacks PCIe Capability control,
    /// so the OS did not commit and firmware keeps control.
    Refused(u32),
    /// `_OSC` exists but failed: an evaluation error, a malformed return
    /// or an error bit in the status dword.
    Failed,
    /// The root has no `_OSC`.
    Absent,
}

impl OscOutcome {
    /// The control mask the OS now owns: zero unless granted.
    pub fn control(self) -> u32 {
        match self {
            Self::Granted(mask) => mask,
            _ => 0,
        }
    }
}

/// Why one `_OSC` call failed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RunError {
    /// No `_OSC` method.
    Absent,
    /// Evaluation failed or returned something other than a buffer of at
    /// least three dwords.
    Failed,
}

/// Check a returned status dword the way `acpi_run_osc` does: UUID,
/// revision and request errors always fail; "capabilities masked" is
/// fine on a query and a failure on a commit.
pub fn status_ok(query: bool, returned_status: u32) -> bool {
    let errors = returned_status
        & (status::REQUEST_ERROR
            | status::INVALID_UUID
            | status::INVALID_REVISION
            | status::CAPABILITIES_MASKED);
    errors == 0 || (query && errors == status::CAPABILITIES_MASKED)
}

/// Upper bound on query rounds. Linux loops until the offer is stable;
/// a stable offer never takes more than one shrink per control bit, and
/// this bound only guards against firmware that oscillates.
const MAX_QUERY_ROUNDS: usize = 8;

/// The negotiation as a pure decision over a `_OSC` runner. `run(query,
/// support, control)` evaluates `_OSC` once and returns the returned
/// status and control dwords.
pub fn negotiate_with(
    mut run: impl FnMut(bool, u32, u32) -> Result<(u32, u32), RunError>,
    support: u32,
    request: u32,
) -> OscOutcome {
    let fail = |e: RunError| match e {
        RunError::Absent => OscOutcome::Absent,
        RunError::Failed => OscOutcome::Failed,
    };
    let mut offer = request;
    let mut stable = false;
    for _ in 0..MAX_QUERY_ROUNDS {
        let (st, ctrl) = match run(true, support, offer) {
            Ok(r) => r,
            Err(e) => return fail(e),
        };
        if !status_ok(true, st) {
            return OscOutcome::Failed;
        }
        // Firmware can only take bits away from what was asked.
        let answer = ctrl & offer;
        if answer == offer {
            stable = true;
            break;
        }
        offer = answer;
        if offer == 0 {
            stable = true;
            break;
        }
    }
    if !stable {
        return OscOutcome::Failed;
    }
    if offer & control::PCIE_CAPABILITY == 0 {
        return OscOutcome::Refused(offer);
    }
    match run(false, support, offer) {
        Ok((st, ctrl)) if status_ok(false, st) => OscOutcome::Granted(ctrl & offer),
        Ok(_) => OscOutcome::Failed,
        Err(e) => fail(e),
    }
}

/// Evaluate `<root>._OSC` once with the PCI host bridge UUID.
pub fn run_osc(
    root: &str,
    query: bool,
    support: u32,
    control: u32,
) -> Result<(u32, u32), RunError> {
    let mut path = String::from(root);
    path.push_str("._OSC");
    if crate::find_node(&path).is_none() {
        return Err(RunError::Absent);
    }
    let caps = [u32::from(query), support, control];
    let bytes: Vec<u8> = caps.iter().flat_map(|v| v.to_le_bytes()).collect();
    let value = crate::eval::evaluate_method_value(
        &path,
        &[
            Value::Buffer(PCI_HOST_BRIDGE_UUID.to_vec()),
            Value::Integer(OSC_REVISION),
            Value::Integer(caps.len() as u64),
            Value::Buffer(bytes),
        ],
    )
    .map_err(|e| match e {
        AmlError::MethodNotFound => RunError::Absent,
        _ => RunError::Failed,
    })?;
    let Value::Buffer(out) = value else {
        return Err(RunError::Failed);
    };
    if out.len() < 12 {
        return Err(RunError::Failed);
    }
    let dword = |i: usize| u32::from_le_bytes([out[i], out[i + 1], out[i + 2], out[i + 3]]);
    Ok((dword(0), dword(8)))
}

/// One ACPI PCI root's negotiation result.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RootOsc {
    pub segment: u16,
    pub bus_start: u8,
    pub bus_end: u8,
    pub outcome: OscOutcome,
}

fn integer(root: &str, name: &str) -> Option<u64> {
    let mut path = String::from(root);
    path.push('.');
    path.push_str(name);
    match crate::eval::evaluate_object(&path, &[]) {
        Ok(Value::Integer(n)) => Some(n),
        _ => None,
    }
}

/// The root's bus-number range: the first bus-number address space in
/// `_CRS` (Linux `acpi_pci_root_add` → `try_get_root_bridge_busnr`),
/// else `_BBN` up to 255 (`root->secondary.end = 0xFF`).
pub fn root_bus_range(root: &str) -> (u8, u8) {
    const BUS_NUMBER: u8 = 2;
    if let Ok(items) = crate::prt_crs::evaluate_crs_for(root) {
        for item in items {
            let range = match item {
                ResourceItem::AddressSpace16 { kind, min, max, .. } if kind == BUS_NUMBER => {
                    Some((u64::from(min), u64::from(max)))
                }
                ResourceItem::AddressSpace32 { kind, min, max, .. } if kind == BUS_NUMBER => {
                    Some((u64::from(min), u64::from(max)))
                }
                ResourceItem::AddressSpace64 { kind, min, max, .. }
                | ResourceItem::ExtendedAddressSpace { kind, min, max, .. }
                    if kind == BUS_NUMBER =>
                {
                    Some((min, max))
                }
                _ => None,
            };
            if let Some((min, max)) = range {
                if min <= max && max <= 0xff {
                    return (min as u8, max as u8);
                }
            }
        }
    }
    let bbn = integer(root, "_BBN").unwrap_or(0).min(0xff) as u8;
    (bbn, 0xff)
}

/// Negotiate `_OSC` for the PCI root at `root` (an absolute namespace
/// path such as `\_SB.PCI0`) with NARF's support and request masks.
pub fn negotiate_root(root: &str) -> RootOsc {
    let segment = integer(root, "_SEG").unwrap_or(0).min(0xffff) as u16;
    let (bus_start, bus_end) = root_bus_range(root);
    let outcome = negotiate_with(
        |query, support, control| run_osc(root, query, support, control),
        NARF_SUPPORT,
        NARF_REQUEST,
    );
    RootOsc {
        segment,
        bus_start,
        bus_end,
        outcome,
    }
}

#[cfg(feature = "kernel-test")]
#[path = "pci_osc_tests.rs"]
mod tests;
