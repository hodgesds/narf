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
//!    An empty final offer (or an empty request) succeeds with nothing
//!    granted and no commit, as Linux's query loop does.
//! 2. If the final offer lacks PCI Express Capability Structure control,
//!    stop: Linux never commits without it, and firmware keeps control.
//! 3. Commit (query bit clear) with the offered mask. Firmware's returned
//!    control dword is the grant.
//!
//! A query that fails or returns an error bit leaves firmware in
//! control, as does a root with no `_OSC` at all. On a commit only an
//! unrecognized UUID fails: firmware has already handed over what it
//! acknowledged, so the returned control dword stands (Linux
//! `acpi_osc_error_check`). "Capabilities masked" is expected on a
//! query.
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

/// What NARF asks to control (`calculate_control`): the features `pcieport`
/// turns on (native hot-plug, PME, AER), LTR (Linux requests it whenever ASPM
/// is built, and NARF enables LTR on endpoints), and PCIe Capability Structure
/// control, which Linux always requests. DPC is not requested: Linux asks for
/// it only with EDR, which NARF lacks, and lets DPC follow the AER grant.
///
/// Linux does not ask on an Apple machine and leaves PME alone there: that
/// firmware fails `_OSC` once the system said that it is Darwin. NARF does not
/// say so.
pub const NARF_REQUEST: u32 =
    control::NATIVE_HOTPLUG | control::PME | control::AER | control::PCIE_CAPABILITY | control::LTR;

/// How one root's negotiation ended.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum OscOutcome {
    /// Negotiation succeeded with this control mask: what firmware
    /// committed, or 0 when the offer drained to nothing and no commit
    /// was needed.
    Granted(u32),
    /// The query offered this non-empty mask, which lacks PCIe
    /// Capability control, so the OS did not commit and firmware keeps
    /// control.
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
    /// exactly three dwords.
    Failed,
}

/// Check a returned status dword the way Linux `acpi_osc_error_check`
/// does. A query fails on a request, UUID or revision error and ignores
/// "capabilities masked". A commit fails only on an unrecognized UUID:
/// the features firmware acknowledged are now the OS's to control.
pub fn status_ok(query: bool, returned_status: u32) -> bool {
    if query {
        returned_status & (status::REQUEST_ERROR | status::INVALID_UUID | status::INVALID_REVISION)
            == 0
    } else {
        returned_status & status::INVALID_UUID == 0
    }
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
    // Nothing on offer (or nothing asked, `pcie_ports=compat`): Linux
    // has nothing to commit and treats the negotiation as a success,
    // so ASPM stays the OS's.
    if offer == 0 {
        return OscOutcome::Granted(0);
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
            Value::Buffer(crate::shared::shared_bytes(&PCI_HOST_BRIDGE_UUID)),
            Value::Integer(OSC_REVISION),
            Value::Integer(caps.len() as u64),
            Value::Buffer(crate::shared::shared_bytes(&bytes)),
        ],
    )
    // The method exists, so any error, even a missing callee inside it,
    // is a failure rather than an absent `_OSC`.
    .map_err(|_: AmlError| RunError::Failed)?;
    // Linux requires a buffer exactly as long as the one passed in.
    let Value::Buffer(out) = value else {
        return Err(RunError::Failed);
    };
    if out.len() != 12 {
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

/// `acpi_evaluate_integer`: `Ok(None)` when the object is absent,
/// `Err` when it exists but doesn't evaluate to an integer.
fn integer(root: &str, name: &str) -> Result<Option<u64>, ()> {
    let mut path = String::from(root);
    path.push('.');
    path.push_str(name);
    if crate::find_node(&path).is_none() {
        return Ok(None);
    }
    match crate::eval::evaluate_object(&path, &[]) {
        Ok(Value::Integer(n)) => Ok(Some(n)),
        _ => Err(()),
    }
}

/// The bus-number range of one decoded `_CRS`, as Linux
/// `get_root_bridge_busnr_callback`: the last bus-number address space
/// with a non-zero length, ending at `min + length - 1`.
pub fn bus_range_from_crs(items: &[ResourceItem]) -> Option<(u8, u8)> {
    const BUS_NUMBER: u8 = 2;
    let mut found = None;
    for item in items {
        let range = match *item {
            ResourceItem::AddressSpace16 {
                kind, min, length, ..
            } if kind == BUS_NUMBER => Some((u64::from(min), u64::from(length))),
            ResourceItem::AddressSpace32 {
                kind, min, length, ..
            } if kind == BUS_NUMBER => Some((u64::from(min), u64::from(length))),
            ResourceItem::AddressSpace64 {
                kind, min, length, ..
            }
            | ResourceItem::ExtendedAddressSpace {
                kind, min, length, ..
            } if kind == BUS_NUMBER => Some((min, length)),
            _ => None,
        };
        if let Some((min, length)) = range {
            if length > 0 && min <= 0xff {
                let end = min.saturating_add(length - 1).min(0xff);
                found = Some((min as u8, end as u8));
            }
        }
    }
    found
}

/// The root's bus-number range: from `_CRS` (Linux `acpi_pci_root_add`
/// → `try_get_root_bridge_busnr`), else `_BBN` up to 255
/// (`root->secondary.end = 0xFF`), `_BBN` defaulting to 0. `Err` when
/// `_BBN` exists but fails to evaluate.
pub fn root_bus_range(root: &str) -> Result<(u8, u8), ()> {
    if let Some(range) = crate::prt_crs::evaluate_crs_for(root)
        .ok()
        .and_then(|items| bus_range_from_crs(&items))
    {
        return Ok(range);
    }
    let bbn = integer(root, "_BBN")?.unwrap_or(0).min(0xff) as u8;
    Ok((bbn, 0xff))
}

/// Negotiate `_OSC` for the PCI root at `root` (an absolute namespace
/// path such as `\_SB.PCI0`) with NARF's support mask, asking for
/// `request` (normally [`NARF_REQUEST`]; 0 under `pcie_ports=compat`,
/// where Linux still queries to report support). `None` when `_SEG` or
/// `_BBN` exists but fails to evaluate, where Linux refuses to add the
/// root.
pub fn negotiate_root(root: &str, request: u32) -> Option<RootOsc> {
    let segment = integer(root, "_SEG").ok()?.unwrap_or(0).min(0xffff) as u16;
    let (bus_start, bus_end) = root_bus_range(root).ok()?;
    let outcome = negotiate_with(
        |query, support, control| run_osc(root, query, support, control),
        NARF_SUPPORT,
        request,
    );
    Some(RootOsc {
        segment,
        bus_start,
        bus_end,
        outcome,
    })
}

/// Every present ACPI PCI host bridge: a device whose `_HID` or `_CID`
/// is `PNP0A03` or `PNP0A08` (so CXL host bridges, `ACPI0016` with a
/// `PNP0A08` `_CID`, count too) and whose `_STA` reports it present or
/// functional (Linux `acpi_device_is_present`).
///
/// LINUX-GAP: a `_STA` that fails to evaluate counts as present here (as
/// `pnp::device_present` does), so the root is negotiated rather than
/// left fully native; Linux sets the status to 0 and never adds the root.
pub fn pci_roots() -> Vec<String> {
    const STA_PRESENT: u64 = 1 << 0;
    const STA_FUNCTIONING: u64 = 1 << 3;
    let is_root = |id: &str| id == "PNP0A03" || id == "PNP0A08";
    let mut paths = Vec::new();
    crate::for_each_device(|n| paths.push(n.path.to_string()));
    paths
        .into_iter()
        .filter(|path| {
            crate::device_hid(path).is_some_and(|h| is_root(&h))
                || crate::device_cids(path).iter().any(|c| is_root(c))
        })
        .filter(|path| !matches!(crate::device_status(path), Ok(sta) if sta & (STA_PRESENT | STA_FUNCTIONING) == 0))
        .collect()
}

#[cfg(feature = "kernel-test")]
#[path = "pci_osc_tests.rs"]
mod tests;
