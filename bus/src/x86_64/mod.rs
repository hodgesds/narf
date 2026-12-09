// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! x86_64 PCIe enumeration uses the bus range decoded by ACPI MCFG.
//! Explicit q35 fixtures can also supply their known 256 MiB ECAM window.

use alloc::vec::Vec;

use narf_memory::PhysAddr;

use crate::device::BusDevice;

/// QEMU `q35` default PCIe ECAM base. The `pcie-mmcfg` region sits at
/// 0xb000_0000 and is 256 MiB wide (`0x1000_0000`). This lives in the
/// low-4-GiB identity map the MMU brings up, so raw reads are safe
/// without a separate translation.
pub const ECAM_DEFAULT_BASE: PhysAddr = PhysAddr::new(0xb000_0000);

/// Re-export the architecturally-shared bus count so existing callers
/// keep working without an import shuffle.
pub use crate::pcie::MAX_BUSES;

/// Walk the ECAM and return every function whose vendor ID is valid.
///
/// # Safety
/// The base must name the parsed segment-zero MCFG window, or an explicit
/// ECAM window of 256 buses when firmware describes none.
pub unsafe fn enumerate(ecam_base: PhysAddr) -> Vec<BusDevice> {
    if let Some(window) = narf_acpi::mcfg_window() {
        if window.base != ecam_base.raw() {
            return Vec::new();
        }
        crate::pci_remove::record_host_window(ecam_base, 0, window.first_bus, window.last_bus);
        // SAFETY: map and walk exactly the decoded firmware window.
        return unsafe {
            crate::pcie::enumerate_bus_range(ecam_base, 0, window.first_bus, window.last_bus)
        };
    }
    crate::pci_remove::record_host_window(ecam_base, 0, 0, (crate::pcie::MAX_BUSES - 1) as u8);
    // SAFETY: caller explicitly supplied the full window.
    unsafe { crate::pcie::enumerate(ecam_base) }
}
