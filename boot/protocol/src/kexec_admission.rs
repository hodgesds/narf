// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kexec image admission: signing-manifest verification
//! (#4008 slice 5) and EFI runtime adoption mapping plan
//! (#4269 remainder).
//!
//! Signing: an image is admitted only when a manifest signed
//! by an allowlisted key names the exact SHA-256 digests of
//! the kernel and initramfs being staged. Unsigned images,
//! unknown keys, and digest mismatches refuse by name — there
//! is no unsigned fallback path. Signature *verification*
//! itself stays with the crypto layer; this module consumes
//! its verdict (`signature_valid`) so admission policy is
//! decidable and testable without inventing a key or a
//! signature scheme here. Which keys are allowlisted is
//! Daniel's call (#4008 slice 5); an empty allowlist admits
//! nothing.
//!
//! EFI runtime adoption: after Linux ran
//! `SetVirtualAddressMap`, runtime regions live at the virtual
//! addresses Linux chose and SVAM must never re-run. Adoption
//! is admitted only as a complete mapping plan — every
//! runtime region mapped at its recorded `virtual_start`,
//! page-aligned, non-overlapping in both spaces, systab taken
//! from the converted pointer — and efivars stay refused
//! until such a plan exists. A partial plan refuses by name
//! rather than adopting half the runtime services.

/// Why a kexec image or adoption plan was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionRefusal {
    /// No manifest at all: unsigned images never stage.
    Unsigned,
    /// Manifest key is not on the allowlist.
    UnknownKey,
    /// Crypto layer did not verify the manifest signature.
    BadSignature,
    /// Kernel digest differs from the signed manifest.
    KernelDigestMismatch,
    /// Initramfs digest differs (or presence disagrees).
    InitramfsDigestMismatch,
    /// Runtime region lacks a virtual address (SVAM never ran
    /// or the memmap was not carried over).
    RuntimeRegionUnmapped,
    /// Region bounds unaligned, empty, or overflowing.
    RuntimeRegionMalformed,
    /// Two runtime regions overlap physically or virtually.
    RuntimeRegionOverlap,
    /// Converted systab pointer absent or outside every
    /// runtime region.
    SystabOutsideRuntime,
    /// Caller asked to re-run SetVirtualAddressMap.
    SvamRerun,
}

/// Signed manifest over the staged payloads. Digests are the
/// SHA-256 of the exact bytes being staged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageManifest {
    pub key_id: u64,
    pub kernel_sha256: [u8; 32],
    pub initramfs_sha256: Option<[u8; 32]>,
    /// Verdict from the crypto layer over the manifest bytes.
    pub signature_valid: bool,
}

fn digest_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    // Constant-time: digest comparison must not leak how many
    // leading bytes matched.
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Admit a staged image against its signed manifest.
/// `allowlisted_keys` empty admits nothing.
pub fn admit_image(
    manifest: Option<&ImageManifest>,
    allowlisted_keys: &[u64],
    kernel_sha256: &[u8; 32],
    initramfs_sha256: Option<&[u8; 32]>,
) -> Result<u64, AdmissionRefusal> {
    let manifest = manifest.ok_or(AdmissionRefusal::Unsigned)?;
    if !allowlisted_keys.contains(&manifest.key_id) {
        return Err(AdmissionRefusal::UnknownKey);
    }
    if !manifest.signature_valid {
        return Err(AdmissionRefusal::BadSignature);
    }
    if !digest_eq(&manifest.kernel_sha256, kernel_sha256) {
        return Err(AdmissionRefusal::KernelDigestMismatch);
    }
    match (&manifest.initramfs_sha256, initramfs_sha256) {
        (Some(want), Some(got)) if digest_eq(want, got) => {}
        (None, None) => {}
        _ => return Err(AdmissionRefusal::InitramfsDigestMismatch),
    }
    Ok(manifest.key_id)
}

/// One EFI runtime memory region as carried over from the
/// previous kernel's memmap (`virtual_start` is the address
/// Linux assigned via SetVirtualAddressMap).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeRegion {
    pub phys_start: u64,
    pub virtual_start: u64,
    pub pages: u64,
}

/// A complete, validated adoption plan: map each region at
/// its recorded virtual address, never re-run SVAM, and only
/// then may efivars/runtime services be published.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdoptionPlan {
    pub regions: usize,
    pub total_pages: u64,
    pub systab_virtual: u64,
}

const PAGE: u64 = 4096;

/// Validate an EFI runtime adoption plan. `systab_virtual` is
/// the converted (virtual) system-table pointer from the
/// carried-over systab; it must land inside a runtime region.
pub fn plan_runtime_adoption(
    regions: &[RuntimeRegion],
    systab_virtual: u64,
    rerun_svam: bool,
) -> Result<AdoptionPlan, AdmissionRefusal> {
    if rerun_svam {
        return Err(AdmissionRefusal::SvamRerun);
    }
    if regions.is_empty() {
        return Err(AdmissionRefusal::RuntimeRegionUnmapped);
    }
    let mut total_pages = 0u64;
    for region in regions {
        if region.virtual_start == 0 {
            return Err(AdmissionRefusal::RuntimeRegionUnmapped);
        }
        let bytes = region
            .pages
            .checked_mul(PAGE)
            .ok_or(AdmissionRefusal::RuntimeRegionMalformed)?;
        if region.pages == 0
            || region.phys_start % PAGE != 0
            || region.virtual_start % PAGE != 0
            || region.phys_start.checked_add(bytes).is_none()
            || region.virtual_start.checked_add(bytes).is_none()
        {
            return Err(AdmissionRefusal::RuntimeRegionMalformed);
        }
        total_pages = total_pages
            .checked_add(region.pages)
            .ok_or(AdmissionRefusal::RuntimeRegionMalformed)?;
    }
    for (i, a) in regions.iter().enumerate() {
        for b in &regions[i + 1..] {
            let overlap = |x: u64, xlen: u64, y: u64, ylen: u64| x < y + ylen && y < x + xlen;
            if overlap(a.phys_start, a.pages * PAGE, b.phys_start, b.pages * PAGE)
                || overlap(
                    a.virtual_start,
                    a.pages * PAGE,
                    b.virtual_start,
                    b.pages * PAGE,
                )
            {
                return Err(AdmissionRefusal::RuntimeRegionOverlap);
            }
        }
    }
    let systab_inside = regions.iter().any(|r| {
        systab_virtual >= r.virtual_start && systab_virtual < r.virtual_start + r.pages * PAGE
    });
    if systab_virtual == 0 || !systab_inside {
        return Err(AdmissionRefusal::SystabOutsideRuntime);
    }
    Ok(AdoptionPlan {
        regions: regions.len(),
        total_pages,
        systab_virtual,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest() -> ImageManifest {
        ImageManifest {
            key_id: 7,
            kernel_sha256: [1; 32],
            initramfs_sha256: Some([2; 32]),
            signature_valid: true,
        }
    }

    #[test]
    fn unsigned_unknown_and_mismatched_images_refuse() {
        assert_eq!(
            admit_image(None, &[7], &[1; 32], Some(&[2; 32])),
            Err(AdmissionRefusal::Unsigned)
        );
        assert_eq!(
            admit_image(Some(&manifest()), &[], &[1; 32], Some(&[2; 32])),
            Err(AdmissionRefusal::UnknownKey)
        );
        assert_eq!(
            admit_image(Some(&manifest()), &[7], &[9; 32], Some(&[2; 32])),
            Err(AdmissionRefusal::KernelDigestMismatch)
        );
        assert_eq!(
            admit_image(Some(&manifest()), &[7], &[1; 32], None),
            Err(AdmissionRefusal::InitramfsDigestMismatch)
        );
        let mut bad_sig = manifest();
        bad_sig.signature_valid = false;
        assert_eq!(
            admit_image(Some(&bad_sig), &[7], &[1; 32], Some(&[2; 32])),
            Err(AdmissionRefusal::BadSignature)
        );
        assert_eq!(
            admit_image(Some(&manifest()), &[7], &[1; 32], Some(&[2; 32])),
            Ok(7)
        );
    }

    fn region(phys: u64, virt: u64, pages: u64) -> RuntimeRegion {
        RuntimeRegion {
            phys_start: phys,
            virtual_start: virt,
            pages,
        }
    }

    #[test]
    fn adoption_requires_complete_nonoverlapping_plan() {
        let regions = [
            region(0x10_0000, 0xffff_8000_0010_0000, 4),
            region(0x20_0000, 0xffff_8000_0020_0000, 2),
        ];
        let plan = plan_runtime_adoption(&regions, 0xffff_8000_0010_0100, false).unwrap();
        assert_eq!(plan.total_pages, 6);
        assert_eq!(
            plan_runtime_adoption(&regions, 0xffff_8000_0010_0100, true),
            Err(AdmissionRefusal::SvamRerun)
        );
        let unmapped = [region(0x10_0000, 0, 4)];
        assert_eq!(
            plan_runtime_adoption(&unmapped, 0x1000, false),
            Err(AdmissionRefusal::RuntimeRegionUnmapped)
        );
        let overlapping = [
            region(0x10_0000, 0xffff_8000_0010_0000, 4),
            region(0x30_0000, 0xffff_8000_0010_2000, 4),
        ];
        assert_eq!(
            plan_runtime_adoption(&overlapping, 0xffff_8000_0010_0100, false),
            Err(AdmissionRefusal::RuntimeRegionOverlap)
        );
        assert_eq!(
            plan_runtime_adoption(&regions, 0xdead_0000, false),
            Err(AdmissionRefusal::SystabOutsideRuntime)
        );
    }
}
