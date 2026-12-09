// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Firmware naming of PCI functions: the ACPI `_DSM` device name
//! (function 7 of the PCI Firmware `_DSM`) behind `label` / `acpi_index`.
//!
//! Linux: `device_has_acpi_name`, `dsm_get_label`, `acpi_attr_is_visible`
//! (`drivers/pci/pci-label.c`). The bus crate does not evaluate AML; the
//! ACPI namespace owner installs [`set_acpi_name_hook`].

use alloc::string::String;

use narf_lib::sync::IrqSafeSpinLock;

use crate::device::BusDevice;

/// `_DSM` function 7 of a function's ACPI companion, decoded as
/// `dsm_get_label` reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcpiName {
    /// Element 0 when the package is two elements with an integer first
    /// (`acpi_index`), else `None`.
    pub index: Option<u64>,
    /// Element 1 when it is a string, or a UTF-16LE buffer converted to
    /// UTF-8 (`label`), else `None`.
    pub label: Option<String>,
}

/// `None` when the companion does not implement `_DSM` function 7
/// (`device_has_acpi_name` false); otherwise the evaluated name, with
/// both fields `None` when the evaluation fails.
pub type AcpiNameHook = fn(&BusDevice) -> Option<AcpiName>;

static HOOK: IrqSafeSpinLock<Option<AcpiNameHook>> = IrqSafeSpinLock::new(None);

/// Install the ACPI `_DSM` device-name provider.
pub fn set_acpi_name_hook(hook: AcpiNameHook) {
    *HOOK.lock() = Some(hook);
}

/// The function's ACPI device name (see [`AcpiNameHook`]).
pub fn acpi_name(d: &BusDevice) -> Option<AcpiName> {
    let hook = *HOOK.lock();
    hook.and_then(|h| h(d))
}

/// `utf16s_to_utf8s(…, UTF16_LITTLE_ENDIAN, …)` for `dsm_label_utf16s_to_utf8s`:
/// every whole UTF-16 unit of `buf`, stopping at a NUL, invalid surrogates
/// dropped.
pub fn utf16le_to_string(buf: &[u8]) -> String {
    let units = buf
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0);
    char::decode_utf16(units).filter_map(Result::ok).collect()
}
