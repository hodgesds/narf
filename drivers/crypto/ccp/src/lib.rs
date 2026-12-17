// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): drivers/crypto/ccp/sp-pci.c,
// drivers/crypto/ccp/ccp-dev-v5.c, drivers/crypto/ccp/ccp-crypto-main.c.
// Linux kernel credits: see LICENSES.md.

//! AMD CCP (Crypto Co-Processor) v5 driver crate, built in or as a
//! loadable module.
//!
//! Always built:
//!
//! - `amd_ccp`: CCP v5 register map, command descriptors and the RSA
//!   and ECC descriptor builders.
//! - `engine`: a synchronous engine with no allocator — queue
//!   bring-up, polled commands and every command flow — over a host
//!   [`engine::Platform`]; the module's driver core.
//! - `algs`: the crypto API algorithm table and the module ABI
//!   callbacks over the engine.
//!
//! Built in (`builtin`, the default):
//!
//! - `ccp`: the CCP v5 PCI driver: every command queue with an LSB
//!   region, a request queue with Linux's backlog rules, completion
//!   by MSI-X / MSI interrupt (polling without one), and the
//!   passthrough engine as a memcpy channel in the DMA engine (Linux
//!   `ccp-dev*.c`, `sp-pci.c`, `ccp-dmaengine`).
//! - `ccp_ops`: the engine command flows as futures (AES, XTS, CMAC,
//!   GCM, 3DES, SHA, RSA, ECC; Linux `ccp-ops.c`).
//! - `ccp_crypto`: the crypto API bindings at offload priority
//!   (Linux `ccp-crypto-*.c`).
//! - `ccp_rng`: the CCP TRNG as an hwrng source (Linux
//!   `ccp_trng_read`).
//!
//! `narf-drivers-crypto` re-exports these modules and registers the
//! PCI driver from its Stage::Subsys initcall.
//!
//! As a module (`module`): `module_probe` binds the same PCI IDs
//! through the KSYMTAB exports and offers the same algorithms, TRNG
//! and memcpy channel through the module crypto and DMA engine ABIs.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

use narf_driver_macros::narf_driver;

#[cfg(feature = "builtin")]
extern crate alloc;

pub mod algs;
pub mod amd_ccp;
pub mod engine;

#[cfg(feature = "builtin")]
pub mod ccp;
#[cfg(feature = "builtin")]
pub mod ccp_crypto;
#[cfg(feature = "kernel-test")]
pub mod ccp_model;
#[cfg(feature = "builtin")]
pub mod ccp_ops;
#[cfg(feature = "builtin")]
pub mod ccp_rng;
#[cfg(feature = "kernel-test")]
mod ccp_tests;
#[cfg(feature = "kernel-test")]
mod engine_tests;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "ccp",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-only",
        author: "narf",
        description: "AMD CCP v5 crypto co-processor: crypto API offload, hwrng and DMA memcpy",
        target_domain: "crypto",
        required_caps: "BusDevice:Write,DmaBuffer:Write,HwCrypto:Write",
    },
    register: do_register => i32,
    exit: module_probe::exit,
}

#[cfg(feature = "builtin")]
fn do_register() -> i32 {
    ccp::register_pci_driver();
    0
}

#[cfg(feature = "module")]
fn do_register() -> i32 {
    module_probe::register()
}

/// Register the PCI match entries for every v5 CCP (Linux
/// `sp_pci_table`).
#[cfg(feature = "builtin")]
pub fn register_pci_driver() {
    ccp::register_pci_driver();
}
