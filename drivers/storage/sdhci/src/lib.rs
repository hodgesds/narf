// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! SDHCI SD/MMC host controller — dual-build (built-in or loadable `.ko`).
//!
//! * [`codec`] — pure SDHCI/SD wire encoders, compiled in both
//!   builds and host-fixture-tested.
//! * `sdhci` (built-in) — the full driver: SD + eMMC, 4-bit/UHS,
//!   SDMA/ADMA2, IRQ completion, DT hosts, runtime PM.
//! * `module_probe` (`.ko`) — a polled SD host over KSYMTAB
//!   exports only: identification sequence, CMD17/CMD24 PIO, and
//!   card-detect polling, publishing the card as `sd<N>` through
//!   `narf_blk_register` (the nvme/virtio-blk pattern). No DMA is
//!   allocated; data crosses via `narf_blk_fill`/`narf_blk_fetch`.
#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]
use narf_driver_macros::narf_driver;
#[cfg(feature = "builtin")]
extern crate alloc;
pub mod codec;
#[cfg(feature = "builtin")]
pub use narf_drivers_storage_core::*;
#[cfg(feature = "module")]
mod module_probe;
#[cfg(feature = "builtin")]
pub mod sdhci;
narf_driver! {
    name: "sdhci",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "SDHCI SD host controller (polled module datapath)",
        target_domain: "block",
        required_caps: "BusDevice:Write,BlockDevice:Write",
    },
    register: do_register => i32,
    exit: module_probe::exit,
}
#[cfg(feature = "builtin")]
fn do_register() -> i32 {
    sdhci::register_pci_driver();
    sdhci::dt::register_dt_driver();
    0
}
/// Take the hosts in the ACPI tables, once those are read.
#[cfg(feature = "builtin")]
pub fn probe_acpi() {
    sdhci::acpi::probe();
}
#[cfg(feature = "module")]
fn do_register() -> i32 {
    module_probe::register()
}
