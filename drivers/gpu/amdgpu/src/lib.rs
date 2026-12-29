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
//! First datapath customer (#3976, Daniel: amdgpu first): the
//! module probe verifies the AMD vendor + exact id (class-match
//! rows reach unlisted boards, which decline until IP discovery
//! lands in the `.ko` — never guessed), maps BAR0 through the
//! generic PCI exports, and binds through `narf_gpu_register`
//! (GPU ABI v2, SCANOUT|SUBMIT caps) with a generation-fenced
//! quiesce/submit callback. Scanout publish with a framebuffer
//! DMA handle and submission recording cross
//! `narf_gpu_scanout_publish_fb` / `narf_gpu_submit`; modeset
//! programming itself (DCN) stays in the built-in facade until
//! its register surface is ported, so the probe claims the bind
//! only, and `[drivers.gpu] amdgpu = "m"` stays a hard error
//! until a modeset is proven from the `.ko`. Nothing allocates
//! at load; bind state is one static slot claimed at probe.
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
        required_caps: "BusDevice:Write",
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
    fn narf_register_pci_class_driver(
        name: *const u8,
        name_len: usize,
        class: u8,
        subclass: u8,
        prog_if: u8,
        probe: usize,
    ) -> i32;
    fn narf_pci_identity(dev: u64, out: *mut u8, len: usize) -> i32;
    fn narf_pci_enable(dev: u64, cmd_bits: u16) -> i32;
    fn narf_bar_map(dev: u64, bar_idx: u8) -> u64;
    fn narf_gpu_register(
        dev: u64,
        version: u32,
        caps: u32,
        callback: usize,
        out_generation: *mut u64,
    ) -> i32;
    fn narf_gpu_unregister(dev: u64, generation: u64) -> i32;
}

/// Bind state for the one GPU this image drives; claimed at probe,
/// released on quiesce. Generation is the kernel-stamped bind
/// identity every upcall must present.
#[cfg(feature = "module")]
static BIND_TOKEN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
#[cfg(feature = "module")]
static BIND_GENERATION: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
#[cfg(feature = "module")]
static BIND_BAR0: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// GPU ABI v2 caps: SCANOUT (1<<0) | SUBMIT (1<<1).
#[cfg(feature = "module")]
const GPU_CAPS: u32 = (1 << 0) | (1 << 1);
/// GPU ABI version this image binds with.
#[cfg(feature = "module")]
const GPU_ABI_VERSION: u32 = 2;

#[cfg(feature = "module")]
extern "C" fn gpu_callback(token: u64, generation: u64, op: u32, _arg: u64) -> i32 {
    use core::sync::atomic::Ordering;
    if token != BIND_TOKEN.load(Ordering::Acquire)
        || generation != BIND_GENERATION.load(Ordering::Acquire)
        || generation == 0
    {
        return -116; // ESTALE: not the current bind
    }
    match op {
        // QUIESCE: stop claiming the bind; the kernel withdraws
        // scanout and retires the generation.
        1 => {
            BIND_TOKEN.store(0, Ordering::Release);
            BIND_GENERATION.store(0, Ordering::Release);
            BIND_BAR0.store(0, Ordering::Release);
            0
        }
        // SUBMIT: sequence acknowledged; doorbell programming is
        // the DCN/GFX port remainder, never faked here.
        2 => 0,
        _ => -22, // EINVAL
    }
}

#[cfg(feature = "module")]
extern "C" fn probe(device: u64, _reserved: u64) -> i32 {
    use core::sync::atomic::Ordering;
    // Vendor/device from the identity record (`narf_pci_config_read32`
    // does not read the standard header): class-match rows reach
    // every display function, so a non-AMD or unlisted board must
    // decline here (unlisted AMD boards need IP discovery, which
    // is not in the .ko yet — refuse rather than guess).
    let mut id = [0u8; 16];
    // SAFETY: `device` is the probe token; `id` is live storage of the
    // length given.
    let rc = unsafe { narf_pci_identity(device, id.as_mut_ptr(), id.len()) };
    if rc != 0 {
        return rc;
    }
    let vendor = u16::from_le_bytes([id[0], id[1]]);
    let did = u16::from_le_bytes([id[2], id[3]]);
    if vendor != pci::AMD_VENDOR || !pci::pci_matches().any(|known| known == did) {
        return -19; // ENODEV
    }
    if BIND_TOKEN.load(Ordering::Acquire) != 0 {
        return -16; // EBUSY: one bind per image today
    }
    // MEM_SPACE | BUS_MASTER (PCI command bits 1 and 2).
    // SAFETY: probe token, as above.
    let rc = unsafe { narf_pci_enable(device, 0b110) };
    if rc != 0 {
        return rc;
    }
    // SAFETY: probe token, as above.
    let bar0 = unsafe { narf_bar_map(device, 0) };
    if bar0 == 0 {
        return -19; // ENODEV: no register BAR, no datapath claim
    }
    let mut generation = 0u64;
    // SAFETY: callback is module text; generation storage is live.
    let rc = unsafe {
        narf_gpu_register(
            device,
            GPU_ABI_VERSION,
            GPU_CAPS,
            gpu_callback as usize,
            &mut generation,
        )
    };
    if rc != 0 {
        return rc;
    }
    BIND_TOKEN.store(device, Ordering::Release);
    BIND_BAR0.store(bar0, Ordering::Release);
    BIND_GENERATION.store(generation, Ordering::Release);
    0
}

#[cfg(feature = "module")]
fn register_driver() -> i32 {
    // A distinct name lets the built-in match coexist through load and unload.
    const NAME: &[u8] = b"amdgpu-module";
    // Display-class backstop rows (VGA + 3D subclasses): unlisted
    // AMD boards reach probe through these and decline there until
    // IP discovery lands in the .ko, mirroring the built-in shape.
    for subclass in [0x00u8, 0x02] {
        // SAFETY: NAME and the C probe remain mapped through loader teardown.
        let status = unsafe {
            narf_register_pci_class_driver(
                NAME.as_ptr(),
                NAME.len(),
                0x03,
                subclass,
                0,
                probe as usize,
            )
        };
        if status != 0 {
            return status;
        }
    }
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
