// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Crypto hardware driver crate.
//!
//! - `amd_ccp`, `ccp`, `ccp_ops`, `ccp_crypto`, `ccp_rng`: the AMD
//!   CCP v5, re-exported from its own crate
//!   (`narf-drivers-crypto-ccp`, which also builds as a loadable
//!   module) so the kernel binds it exactly as before the split.
//! - `bcm2711_rng200`: the BCM2711 (Pi 4) iProc RNG200
//!   hardware RNG, an hwrng source (`iproc-rng200`).
//! - `smccc_trng` (aarch64): the Arm SMCCC TRNG firmware interface,
//!   an hwrng source (`smccc_trng`) when the firmware has one.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

pub mod bcm2711_rng200;
#[cfg(feature = "kernel-test")]
pub use narf_drivers_crypto_ccp::ccp_model;
pub use narf_drivers_crypto_ccp::{amd_ccp, ccp, ccp_crypto, ccp_ops, ccp_rng};
#[cfg(target_arch = "aarch64")]
pub mod smccc_trng;

/// Register this crate's Stage::Subsys initcalls. Frame calls
/// this next to the watchdog crate; the RNG200 DT match binds at
/// the Stage::Device `probe_all_dt` walk where the tree carries
/// the node.
pub fn register_initcalls() {
    use narf_init::{InitResult, Stage};
    narf_init::register(Stage::Subsys, "rng200-bcm2711", || {
        bcm2711_rng200::register_dt_driver();
        InitResult::Ok
    });
    narf_init::register(Stage::Subsys, "amd-ccp", || {
        narf_drivers_crypto_ccp::register_pci_driver();
        InitResult::Ok
    });
    // Arm SMCCC TRNG (DEN0098): firmware discovery after PSCI has
    // negotiated the conduit; absent firmware leaves it unregistered.
    #[cfg(target_arch = "aarch64")]
    narf_init::register(Stage::Device, "smccc-trng", || {
        let _ = smccc_trng::probe();
        InitResult::Ok
    });
}
