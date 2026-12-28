// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! virtio-blk over modern virtio-PCI — dual-build.
//!
//! * [`defs`] — the virtio-PCI, split-virtqueue and virtio-blk wire
//!   definitions. Compiled in both builds: the built-in driver in
//!   `narf-drivers-virtio` (`blk_pci`, `blk`, `pci`, `queue` and its crate
//!   root) re-exports them, so both builds program identical values.
//! * [`codec`] — pure transport and request logic (capability discovery,
//!   feature negotiation, geometry, ring layout, request encoding), host
//!   tested and used by the module.
//! * `module_probe` — the `.ko` (`feature = "module"`, `virtio_blk.ko`): a
//!   working driver for virtio-blk PCI functions built only on KSYMTAB
//!   exports. It drives one polled split virtqueue in module-owned DMA and
//!   publishes `/dev/vd<letter>` through `narf_blk_register`.
//!
//! In the built-in build [`register`] does nothing: `narf-drivers-virtio`
//! registers its own `virtio-blk-pci` match from its `Stage::Subsys`
//! initcall (withdrawn by its `virtio-blk-module-only` feature).

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

use narf_driver_macros::narf_driver;

pub mod codec;
pub mod defs;

#[cfg(feature = "module")]
mod module_probe;

#[cfg(test)]
mod tests;

#[cfg(all(test, feature = "module"))]
extern crate std;
#[cfg(all(test, feature = "module"))]
mod module_tests;

narf_driver! {
    name: "virtio_blk",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-only",
        author: "narf",
        description: "virtio-blk over PCI (polled split virtqueue)",
        target_domain: "block",
        required_caps: "DmaBuffer:Write,BusDevice:Write,BlockDevice:Write",
    },
    register: do_register,
    exit: module_probe::exit,
}

/// Built-in: `narf-drivers-virtio` binds virtio-blk itself.
#[cfg(feature = "builtin")]
fn do_register() {}

/// Module: register the virtio-blk PCI matches against the module driver.
#[cfg(feature = "module")]
fn do_register() {
    module_probe::register();
}
