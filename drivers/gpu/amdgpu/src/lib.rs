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

/// amdgpu class-match bind core for the module-split remainder: a non-AMD
/// vendor never matches, an exact id binds directly, a display-class match
/// binds only when IP discovery can identify the hardware, and a class
/// match without discovery is refused rather than guessed.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmdgpuClassMatchInput {
    /// vendor amd.
    pub vendor_amd: bool,
    /// exact id match.
    pub exact_id_match: bool,
    /// class match.
    pub class_match: bool,
    /// ip discovery.
    pub ip_discovery: bool,
}

/// Outcome of the class-match bind decision core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AmdgpuClassMatchDecision {
    /// BindExact.
    BindExact,
    /// BindClassDiscovery.
    BindClassDiscovery,
    /// RefuseNoDiscovery.
    RefuseNoDiscovery,
    /// NoMatch.
    NoMatch,
}

/// Decide the amdgpu class match outcome. Rules are ordered: the first
/// matching guard wins, so refusal and deferral states take precedence over
/// the admitting outcome.
#[allow(dead_code)]
pub fn decide_amdgpu_class_match(input: AmdgpuClassMatchInput) -> AmdgpuClassMatchDecision {
    if !input.vendor_amd {
        return AmdgpuClassMatchDecision::NoMatch;
    }
    if input.exact_id_match {
        return AmdgpuClassMatchDecision::BindExact;
    }
    if input.class_match && input.ip_discovery {
        return AmdgpuClassMatchDecision::BindClassDiscovery;
    }
    if input.class_match {
        return AmdgpuClassMatchDecision::RefuseNoDiscovery;
    }
    AmdgpuClassMatchDecision::NoMatch
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn amdgpu_class_match_decision_code(decision: AmdgpuClassMatchDecision) -> u32 {
    match decision {
        AmdgpuClassMatchDecision::BindExact => 0,
        AmdgpuClassMatchDecision::BindClassDiscovery => 1,
        AmdgpuClassMatchDecision::RefuseNoDiscovery => 2,
        AmdgpuClassMatchDecision::NoMatch => 3,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn amdgpu_class_match_is_refusal(decision: AmdgpuClassMatchDecision) -> bool {
    matches!(decision, AmdgpuClassMatchDecision::RefuseNoDiscovery)
}

#[cfg(test)]
mod amdgpu_class_match_wave3700_tests {
    use super::*;

    #[test]
    fn amdgpu_class_match_decision_table() {
        assert_eq!(
            decide_amdgpu_class_match(AmdgpuClassMatchInput {
                vendor_amd: false,
                exact_id_match: true,
                class_match: true,
                ip_discovery: true
            }),
            AmdgpuClassMatchDecision::NoMatch
        );
        assert_eq!(
            decide_amdgpu_class_match(AmdgpuClassMatchInput {
                vendor_amd: true,
                exact_id_match: true,
                class_match: true,
                ip_discovery: false
            }),
            AmdgpuClassMatchDecision::BindExact
        );
        assert_eq!(
            decide_amdgpu_class_match(AmdgpuClassMatchInput {
                vendor_amd: true,
                exact_id_match: false,
                class_match: true,
                ip_discovery: true
            }),
            AmdgpuClassMatchDecision::BindClassDiscovery
        );
        assert_eq!(
            decide_amdgpu_class_match(AmdgpuClassMatchInput {
                vendor_amd: true,
                exact_id_match: false,
                class_match: true,
                ip_discovery: false
            }),
            AmdgpuClassMatchDecision::RefuseNoDiscovery
        );
        assert_eq!(
            decide_amdgpu_class_match(AmdgpuClassMatchInput {
                vendor_amd: true,
                exact_id_match: false,
                class_match: false,
                ip_discovery: true
            }),
            AmdgpuClassMatchDecision::NoMatch
        );
        assert_eq!(
            amdgpu_class_match_decision_code(AmdgpuClassMatchDecision::BindExact),
            0
        );
        assert!(amdgpu_class_match_is_refusal(
            AmdgpuClassMatchDecision::RefuseNoDiscovery
        ));
    }
}
