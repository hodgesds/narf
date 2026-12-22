// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AHCI SATA host controller — dual-build (built-in or loadable `.ko`).
//!
//! * [`codec`] — pure AHCI/ATA wire encoders, compiled in both
//!   builds and host-fixture-tested.
//! * `ahci` (built-in) — the full driver: IRQ completion, NCQ,
//!   ATAPI/PMP, hot-plug, runtime PM.
//! * `module_probe` (`.ko`) — a polled SATA host over KSYMTAB
//!   exports only: HBA bring-up, per-port COMRESET + IDENTIFY, and
//!   READ/WRITE DMA EXT publishing each ATA disk as `sata<N>`
//!   through `narf_blk_register` (the nvme/virtio-blk pattern).
#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]
use narf_driver_macros::narf_driver;
#[cfg(feature = "builtin")]
extern crate alloc;
pub mod codec;
#[cfg(feature = "builtin")]
pub use narf_drivers_storage_core::*;
#[cfg(feature = "builtin")]
pub mod ahci;
#[cfg(feature = "module")]
mod module_probe;
#[cfg(feature = "builtin")]
pub mod satl;
#[cfg(feature = "builtin")]
mod satl_tests;
narf_driver! {
    name: "ahci",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "AHCI SATA host controller (polled module datapath)",
        target_domain: "block",
        required_caps: "DmaBuffer:Write,BusDevice:Write,BlockDevice:Write",
    },
    register: do_register => i32,
    exit: module_probe::exit,
}
#[cfg(feature = "builtin")]
fn do_register() -> i32 {
    ahci::register_pci_driver();
    0
}
#[cfg(feature = "module")]
fn do_register() -> i32 {
    module_probe::register()
}
