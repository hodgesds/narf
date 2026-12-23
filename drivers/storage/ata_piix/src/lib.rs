// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Intel PIIX and ICH IDE controllers (Linux `ata_piix`): parallel ATA, and
//! the SATA ports of an ICH whose firmware chose IDE mode. The IDE
//! controller of QEMU's `pc` machine, VirtualBox and VMware.
//!
//! * [`chip`] — controller generations, port maps, timing registers; pure.
//! * [`id`] — IDENTIFY data beyond the shared decoders, known-bad devices,
//!   the slow-down policy; pure.
//! * [`sff`] — the taskfile, packet and bus-master protocols.
//! * [`channel`] — a channel and its devices: identification, transfer
//!   modes, commands with retry, recovery.
//! * [`disk`] — the block and SCSI interfaces on top.
//! * `pci` — probe, interrupts, power management. x86_64 only: these are
//!   PC chipset functions behind I/O ports.
#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

pub mod channel;
pub mod chip;
pub mod disk;
pub mod id;
#[cfg(target_arch = "x86_64")]
pub mod pci;
pub mod sff;
#[cfg(feature = "kernel-test")]
mod tests;

/// Add the driver to the PCI match table.
pub fn register() {
    #[cfg(target_arch = "x86_64")]
    pci::register_pci_driver();
}

/// Whether any controller was brought up.
pub fn is_probed() -> bool {
    #[cfg(target_arch = "x86_64")]
    return !pci::controllers().is_empty();
    #[cfg(not(target_arch = "x86_64"))]
    false
}
