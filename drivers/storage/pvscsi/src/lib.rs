// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! VMware PVSCSI host adapter (Linux `vmw_pvscsi`): the paravirtual SCSI
//! controller of VMware guests, also emulated by QEMU (`-device pvscsi`)
//! and VirtualBox-compatible appliances.
//!
//! * [`ring`] — the shared-memory and register layout, pure.
//! * [`adapter`] — rings, command slots, error recovery, the
//!   [`ScsiHost`](narf_drivers_storage_core::scsi_disk::ScsiHost) it offers
//!   the shared SCSI disk layer, hot-plug and power management.
//! * [`pci`] — probe and interrupt setup.
#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

pub mod adapter;
pub mod pci;
pub mod ring;
#[cfg(feature = "kernel-test")]
mod tests;

pub use adapter::{adapters, spawn_monitor_task};

/// Add the driver to the PCI match table.
pub fn register() {
    pci::register_pci_driver();
}

/// Whether any adapter was brought up.
pub fn is_probed() -> bool {
    !adapters().is_empty()
}
