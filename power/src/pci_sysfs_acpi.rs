// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What a PCI function's ACPI companion says about it, for the bus
//! crate's sysfs-facing hooks:
//!
//! - the PCI Firmware `_DSM` device name (function 7) behind `label` /
//!   `acpi_index` (`device_has_acpi_name`, `dsm_get_label`,
//!   `drivers/pci/pci-label.c`);
//! - `_RST`, the `acpi` reset method (`pci_dev_acpi_reset`,
//!   `drivers/pci/pci-acpi.c`);
//! - the video-device test the VGA arbiter uses to prefer an integrated
//!   GPU (`acpi_is_video_device`, `drivers/acpi/scan.c`).
//!
//! The companion is the exact namespace node of the function, matched
//! through the host bridge's `_ADR` chain (`pci_wake::match_namespace`),
//! under the delegated platform authority. Without one (no ACPI, no node)
//! every answer is "absent".

extern crate alloc;

use alloc::{format, string::String, vec::Vec};

use narf_aml::Value;
use narf_bus::pci_firmware::{self, AcpiName};
use narf_bus::{BusDevice, BusKind, PciOpError};

use crate::pci_wake::{self, Aml, Namespace, PowerOp};

/// `pci_acpi_dsm_guid` (E5C937D0-3553-4D7A-9117-EA4D19C3434D) in `_DSM`
/// buffer byte order.
pub(crate) const PCI_ACPI_DSM_GUID: [u8; 16] = [
    0xd0, 0x37, 0xc9, 0xe5, 0x53, 0x35, 0x7a, 0x4d, 0x91, 0x17, 0xea, 0x4d, 0x19, 0xc3, 0x43, 0x4d,
];
/// `DSM_PCI_DEVICE_NAME`.
const DSM_PCI_DEVICE_NAME: u64 = 7;

/// The devfn of every hop from the root bus to `d` (the function last),
/// the root bus and the segment: the walk `pci_wake`'s `Topology` makes.
fn hops(d: &BusDevice) -> Option<(u16, u8, Vec<u8>)> {
    let BusKind::Pcie { addr, .. } = d.kind else {
        return None;
    };
    let devices = narf_bus::registry::devices();
    let mut current = *d;
    let mut hops = Vec::new();
    let mut visited = Vec::new();
    loop {
        let BusKind::Pcie { addr: cur, .. } = current.kind else {
            return None;
        };
        if cur.segment != addr.segment || hops.len() == 256 || visited.contains(&cur) {
            return None;
        }
        visited.push(cur);
        hops.push(cur.device << 3 | cur.function);
        let mut parents = devices.iter().filter(|candidate| {
            let BusKind::Pcie { addr: parent, .. } = candidate.kind else {
                return false;
            };
            parent.segment == addr.segment
                && parent != cur
                && narf_bus::pci::bridge_bus_range(candidate)
                    .is_some_and(|(secondary, _)| secondary == cur.bus)
        });
        match (parents.next(), parents.next()) {
            (Some(parent), None) => current = *parent,
            (None, None) => {
                hops.reverse();
                return Some((addr.segment, cur.bus, hops));
            }
            _ => return None,
        }
    }
}

/// `ACPI_COMPANION(&pdev->dev)`: the function's own namespace node, by
/// absolute path. `None` until the platform delegates its power authority.
pub fn companion(d: &BusDevice) -> Option<String> {
    let platform = pci_wake::delegated_authority().ok()?;
    let (segment, root_bus, hops) = hops(d)?;
    platform
        .invoke(PowerOp(|| {
            pci_wake::match_namespace(&Aml, segment, root_bus, &hops)
        }))
        .ok()?
        .ok()?
        .exact_endpoint
}

/// `acpi_evaluate_dsm(handle, &pci_acpi_dsm_guid, 2, func, NULL)`.
fn dsm(path: &str, func: u64) -> Option<Value> {
    narf_aml::eval::evaluate_dsm(
        path,
        PCI_ACPI_DSM_GUID,
        2,
        func,
        Value::Package(narf_aml::shared_vec()),
    )
    .ok()
}

/// `acpi_check_dsm(handle, &pci_acpi_dsm_guid, 2, 1 << func)`: function 0's
/// bitmap (an integer from old firmware, else a little-endian buffer)
/// has bit 0 and the function's bit.
fn check_dsm(path: &str, func: u64) -> bool {
    let mask = match dsm(path, 0) {
        Some(Value::Integer(v)) => v,
        Some(Value::Buffer(b)) => b
            .iter()
            .take(8)
            .enumerate()
            .fold(0u64, |m, (i, &byte)| m | (u64::from(byte) << (i * 8))),
        _ => return false,
    };
    mask & 1 != 0 && mask & (1 << func) != 0
}

/// [`pci_firmware::AcpiNameHook`].
fn acpi_name(d: &BusDevice) -> Option<AcpiName> {
    let path = companion(d)?;
    if !check_dsm(&path, DSM_PCI_DEVICE_NAME) {
        return None;
    }
    let mut name = AcpiName {
        index: None,
        label: None,
    };
    if let Some(Value::Package(elements)) = dsm(&path, DSM_PCI_DEVICE_NAME) {
        if let [Value::Integer(index), second] = elements.as_slice() {
            name.index = Some(*index);
            name.label = match second {
                Value::String(s) => Some(s.to_string()),
                Value::Buffer(b) => Some(pci_firmware::utf16le_to_string(b)),
                _ => None,
            };
        }
    }
    Some(name)
}

/// [`narf_bus::pci_reset::AcpiResetHook`]: `_RST` present (probe), then
/// run.
fn acpi_reset(d: &BusDevice, probe: bool) -> Result<(), PciOpError> {
    let path = companion(d).ok_or(PciOpError::NotSupported)?;
    let rst = format!("{path}._RST");
    if !Aml.exists(&rst) {
        return Err(PciOpError::NotSupported);
    }
    if probe {
        return Ok(());
    }
    match Aml.execute(&rst, &[]) {
        Ok(true) => Ok(()),
        _ => Err(PciOpError::NotSupported),
    }
}

/// [`narf_bus::vgaarb::IntegratedGpuHook`]: `acpi_is_video_device` finds
/// output switching (`_DOD` / `_DOS`), a video ROM (`_ROM`) or POST
/// configuration (`_VPO` + `_GPD` + `_SPD`) on the companion.
fn integrated_gpu(d: &BusDevice) -> bool {
    let Some(path) = companion(d) else {
        return false;
    };
    let has = |m: &str| Aml.exists(&format!("{path}.{m}"));
    has("_DOD") || has("_DOS") || has("_ROM") || (has("_VPO") && has("_GPD") && has("_SPD"))
}

/// The platform delegated its power authority, so companions resolve:
/// install the three hooks, then (re)publish the companion-dependent PCI
/// attributes of every function (Linux has the companion at device add).
pub(crate) fn companions_ready() {
    pci_firmware::set_acpi_name_hook(acpi_name);
    narf_bus::pci_reset::set_acpi_reset_hook(acpi_reset);
    narf_bus::vgaarb::set_integrated_gpu_hook(integrated_gpu);
    narf_filesystem::sysfs::install_pci_function_hook(
        narf_filesystem::sysfs::pci_dev::firmware_attrs,
    );
}
