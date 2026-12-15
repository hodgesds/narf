// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AMD GPU PCI registration for the built-in driver and the NARF module ABI.
//!
//! The amdgpu half of the #1027 module split, mirroring
//! `drivers/gpu/intel`: the built-in form forwards to the facade's
//! `amdgpu::register_pci_driver`, and the loadable form registers the
//! same exact-match identity set (`amdgpu_pci_ids.rs`, included by
//! both) through the `narf_register_pci_driver` KSYMTAB export.
//!
//! Registration-only, honestly: the GPU-class datapath ABI (BAR
//! mapping, DMA, modeset/scanout, submission, console handoff) does
//! not exist yet, so the module probe declines with `-ENODEV` and the
//! device stays available to the built-in driver. Nothing allocates
//! at load; the identity tables are `const` and are walked only
//! during registration. Unload identity is the loader's owner sweep:
//! every row registered here is withdrawn when the module unloads or
//! its init fails part-way, so no row can outlive the module text.
#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]

#[cfg(feature = "module")]
#[path = "../../src/amdgpu_pci_ids.rs"]
pub mod pci;

narf_driver_macros::narf_driver! {
    name: "amdgpu",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "AMD GPU PCI registration",
        target_domain: "graphics",
    },
    register: register_driver => i32,
}

#[cfg(feature = "builtin")]
fn register_driver() -> i32 {
    narf_drivers_gpu::amdgpu::register_pci_driver();
    0
}

#[cfg(feature = "module")]
unsafe extern "C" {
    fn narf_register_pci_driver(
        name: *const u8,
        name_len: usize,
        vendor: u16,
        device: u16,
        probe: usize,
    ) -> i32;
}

#[cfg(feature = "module")]
extern "C" fn probe(_device: u64, _reserved: u64) -> i32 {
    // The native KMS/GFX services still live in the kernel. Leave the
    // device available to another matching driver until this image
    // can drive it.
    -19 // ENODEV
}

#[cfg(feature = "module")]
fn register_driver() -> i32 {
    // A distinct name lets the built-in match coexist through load and unload.
    const NAME: &[u8] = b"amdgpu-module";
    for device in pci::pci_matches() {
        // SAFETY: NAME and the C probe remain mapped through loader teardown.
        let status = unsafe {
            narf_register_pci_driver(
                NAME.as_ptr(),
                NAME.len(),
                pci::AMD_VENDOR,
                device,
                probe as usize,
            )
        };
        if status != 0 {
            // Failed init makes the loader withdraw this owner's earlier rows.
            return status;
        }
    }
    0
}
