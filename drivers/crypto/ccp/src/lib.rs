// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): drivers/crypto/ccp/sp-pci.c,
// drivers/crypto/ccp/ccp-dev-v5.c, drivers/crypto/ccp/ccp-crypto-main.c.
// Linux kernel credits: see LICENSES.md.

//! AMD CCP (Crypto Co-Processor) v5 driver crate.
//!
//! - `amd_ccp`: CCP v5 register map, command descriptors and the RSA
//!   and ECC descriptor builders.
//! - `ccp`: the CCP v5 PCI driver: every command queue with an LSB
//!   region, a request queue with Linux's backlog rules, completion
//!   by MSI-X / MSI interrupt (polling without one), and the
//!   passthrough engine as a memcpy channel in the DMA engine (Linux
//!   `ccp-dev*.c`, `sp-pci.c`, `ccp-dmaengine`).
//! - `ccp_ops`: the engine command flows (AES, XTS, CMAC, GCM, 3DES,
//!   SHA, RSA, ECC; Linux `ccp-ops.c`).
//! - `ccp_crypto`: the crypto API bindings at offload priority
//!   (Linux `ccp-crypto-*.c`).
//! - `ccp_rng`: the CCP TRNG as an hwrng source (Linux
//!   `ccp_trng_read`).
//!
//! `narf-drivers-crypto` re-exports these modules and registers the
//! PCI driver from its Stage::Subsys initcall.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

pub mod amd_ccp;
pub mod ccp;
pub mod ccp_crypto;
#[cfg(feature = "kernel-test")]
pub mod ccp_model;
pub mod ccp_ops;
pub mod ccp_rng;
#[cfg(feature = "kernel-test")]
mod ccp_tests;

/// Register the PCI match entries for every v5 CCP (Linux
/// `sp_pci_table`).
pub fn register_pci_driver() {
    ccp::register_pci_driver();
}
