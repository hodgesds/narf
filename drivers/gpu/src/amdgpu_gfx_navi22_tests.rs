// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use crate::amdgpu_gfx_firmware::tests::container;
use alloc::{vec, vec::Vec};
use narf_kernel_test::{kernel_test_in, TestResult};

pub(crate) fn fixture() -> Firmware {
    fixture_with_vcn(1)
}
/// Complete set for a board exposing the VCN instances in `mask`.
pub(crate) fn fixture_with_vcn(mask: u8) -> Firmware {
    Firmware {
        profile: &crate::amdgpu_rdna2::NAVI22,
        bytes: core::array::from_fn(|i| Some(container(Source::ORDER[i]))),
        vcn: mask,
    }
}
pub(crate) fn fixture_for(profile: &'static crate::amdgpu_rdna2::Profile) -> Firmware {
    Firmware {
        profile,
        ..fixture()
    }
}
/// Raphael's set: Navi22's synthetic containers, with the DMCUB declaring
/// DCN 3.1 as `dcn_3_1_5_dmcub.bin` does.
pub(crate) fn raphael_fixture() -> Firmware {
    let mut firmware = fixture_for(&crate::amdgpu_rdna2::RAPHAEL);
    let dmcub = Source::ORDER
        .iter()
        .position(|s| *s == Source::Dmcub)
        .unwrap();
    crate::amdgpu_gfx_firmware::tests::put(firmware.bytes[dmcub].as_mut().unwrap(), 12, 0x10003);
    firmware
}
/// DMCUB's container identity follows the profile's DCN: Raphael's 3.1 blob
/// parses under Raphael only, and a DCN 3.0 blob only under a discrete part.
fn rdna2_dmcub_container_identity_follows_the_profile_dcn() -> TestResult {
    if raphael_fixture().images().is_err() || fixture().images().is_err() {
        return TestResult::Fail("matching DMCUB identity refused");
    }
    let swapped = Firmware {
        profile: &crate::amdgpu_rdna2::NAVI22,
        ..raphael_fixture()
    };
    let dcn30_on_raphael = fixture_for(&crate::amdgpu_rdna2::RAPHAEL);
    if swapped.images().is_ok() || dcn30_on_raphael.images().is_ok() {
        return TestResult::Fail("DMCUB accepted for another DCN");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/rdna2",
    rdna2_dmcub_container_identity_follows_the_profile_dcn
);
fn rdna2_registry_opens_dmcub_for_the_selected_profile() -> TestResult {
    use crate::amdgpu_rdna2::{self, Profile, NAVI22, RAPHAEL};

    // Keep synthetic firmware out of the names used by real adapters.
    const NAME: &str = "narf-tests/rdna2-dmcub.bin";
    const APU: Profile = Profile {
        firmware: amdgpu_rdna2::Firmware {
            dmcub: NAME,
            ..RAPHAEL.firmware
        },
        ..RAPHAEL
    };
    const DISCRETE: Profile = Profile {
        firmware: amdgpu_rdna2::Firmware {
            dmcub: NAME,
            ..NAVI22.firmware
        },
        ..NAVI22
    };
    let mut blob = container(Source::Dmcub);
    crate::amdgpu_gfx_firmware::tests::put(&mut blob, 12, 0x10003);
    let payload_len = blob.len();
    // Ed25519 signature over BLAKE3 of the synthetic DCN 3.1 container above.
    // Only the public half of the one-use fixture signing key is retained.
    const PUBLIC: [u8; 32] = [
        25, 67, 51, 109, 129, 13, 97, 91, 185, 29, 254, 164, 21, 226, 218, 211, 97, 222, 149, 191,
        215, 25, 177, 209, 125, 96, 92, 58, 113, 117, 110, 32,
    ];
    const FINGERPRINT: [u8; 32] = [
        2, 12, 86, 82, 104, 98, 215, 201, 239, 88, 239, 226, 100, 177, 194, 97, 211, 190, 42, 106,
        26, 73, 180, 242, 15, 31, 52, 159, 71, 140, 212, 29,
    ];
    const SIGNATURE: [u8; 64] = [
        196, 19, 12, 229, 127, 244, 8, 3, 42, 78, 156, 33, 67, 255, 108, 29, 141, 240, 174, 180,
        224, 153, 129, 212, 242, 160, 163, 170, 187, 254, 232, 211, 11, 9, 163, 110, 228, 246, 154,
        212, 49, 163, 155, 225, 212, 42, 156, 234, 228, 126, 116, 39, 75, 44, 166, 251, 53, 134,
        208, 154, 208, 2, 240, 11,
    ];
    narf_firmware::register_trusted_signer(FINGERPRINT, PUBLIC);
    blob.extend_from_slice(&SIGNATURE);
    blob.extend_from_slice(&FINGERPRINT);
    blob.extend_from_slice(&0u32.to_le_bytes()); // No registry metadata.
    blob.extend_from_slice(&narf_firmware::BLOB_TRAILER_MAGIC);
    if narf_firmware::register_in_tree(NAME, &blob).is_err() {
        return TestResult::Fail("signed DMCUB registry fixture installation failed");
    }
    let (_, registry) = narf_firmware::bootstrap_authority();
    match registry.invoke(Open(Source::Dmcub, &APU)) {
        Ok(Ok(bytes)) if bytes == blob[..payload_len] => {}
        _ => return TestResult::Fail("registry failed to copy Raphael's DMCUB"),
    }
    match registry.invoke(Open(Source::Dmcub, &DISCRETE)) {
        Ok(Err(Error::Image(Source::Dmcub, crate::amdgpu_gfx_firmware::Error::Unsupported))) => {
            TestResult::Pass
        }
        _ => TestResult::Fail("registry accepted a DMCUB for another DCN"),
    }
}
kernel_test_in!(
    "drivers/gpu/amdgpu/rdna2",
    rdna2_registry_opens_dmcub_for_the_selected_profile
);
fn navi22_graphics_set_requires_all_images_except_missing_mec2() -> TestResult {
    for i in 0..Source::ORDER.len() {
        let mut firmware = fixture();
        firmware.bytes[i] = None;
        if firmware.images().is_ok() != (Source::ORDER[i] == Source::Mec2) {
            return TestResult::Fail(
                "missing required firmware accepted or optional MEC2 required",
            );
        }
    }
    for source in Source::ORDER {
        for error in [
            narf_firmware::FirmwareError::NotFound,
            narf_firmware::FirmwareError::SignatureInvalid,
            narf_firmware::FirmwareError::BadFormat,
            narf_firmware::FirmwareError::AuthorityRevoked,
        ] {
            let missing = optional(source, Err(Error::Registry(source, error)));
            if missing.is_ok()
                != (source == Source::Mec2 && error == narf_firmware::FirmwareError::NotFound)
            {
                return TestResult::Fail("firmware failure hidden as optional absence");
            }
        }
    }
    let mut firmware = fixture();
    firmware.bytes[5].as_mut().unwrap()[0] = 0xff;
    if firmware.images().is_ok() {
        return TestResult::Fail("corrupt optional MEC2 silently skipped");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gfx-firmware",
    navi22_graphics_set_requires_all_images_except_missing_mec2
);

pub(crate) fn gpu() -> AmdGpu {
    let map = narf_bus::MmioRegion {
        phys: narf_memory::PhysAddr::new(0),
        virt: 0,
        len: 0x10000,
        kind: narf_bus::BarKind::Mmio32 {
            prefetchable: false,
        },
    };
    let ip = |id, v: (u8, u8, u8)| discovery::IpBlock {
        hw_id: id,
        instance: 0,
        major: v.0,
        minor: v.1,
        revision: v.2,
        sub_revision: 0,
        variant: 0,
        base_addrs: [0; discovery::MAX_BASE_ADDRS],
        num_bases: 1,
    };
    AmdGpu {
        regs: map,
        fb_bar: map,
        chip: crate::amdgpu::__test_chip_info_for_pci_id(
            crate::amdgpu::AMD_VENDOR,
            crate::amdgpu::NAVI22,
        )
        .unwrap(),
        vram: crate::amdgpu::VramInfo {
            base: 0,
            size: 12 << 30,
            visible_size: 256 << 20,
        },
        mode: None,
        backlight_percent: None,
        fw_loaded: false,
        gc_info: None,
        vbios: None,
        ip_blocks: vec![
            ip(discovery::HW_ID_GC, (10, 3, 2)),
            ip(discovery::HW_ID_MP1, (11, 0, 11)),
            ip(discovery::HW_ID_SDMA0, (5, 2, 2)),
            ip(discovery::HW_ID_VCN, (3, 0, 0)),
            ip(discovery::HW_ID_DCN, (3, 0, 0)),
        ],
    }
}
/// Navy Flounder discovery: VCN 3.0.0 instance 0 plus 3.0.1 instance 1.
fn navi22_graphics_set_accepts_both_vcn_instances() -> TestResult {
    let mut two = gpu();
    let mut second = two.ip_blocks[3];
    second.instance = 1;
    second.revision = 1;
    two.ip_blocks.push(second);
    if check_device(&two).is_err() || vcn_instances(&two) != Ok(3) || vcn_instances(&gpu()) != Ok(1)
    {
        return TestResult::Fail("two-instance Navi22 VCN discovery refused");
    }
    for case in 0..3 {
        let mut bad = gpu();
        let mut extra = bad.ip_blocks[3];
        match case {
            0 => extra.instance = 2,
            1 => {
                extra.instance = 1;
                extra.minor = 1;
            }
            _ => {
                // Instance 1 without instance 0.
                bad.ip_blocks.remove(3);
                extra.instance = 1;
            }
        }
        bad.ip_blocks.push(extra);
        if check_device(&bad).is_ok() {
            return TestResult::Fail("foreign VCN instance layout accepted");
        }
    }
    let mut firmware = fixture_with_vcn(3);
    firmware.harvest_vcn(2);
    let images = firmware.images().unwrap();
    let vcn: Vec<u32> = images[7]
        .unwrap()
        .payloads()
        .map(|p| p.firmware_type())
        .collect();
    if firmware.vcn_instances() != 1
        || vcn != [13]
        || firmware.vcn_size() != Some(container(Source::Vcn).len())
    {
        return TestResult::Fail("VCN harvest not applied to PSP payloads");
    }
    firmware.harvest_vcn(1);
    if images_count(&firmware) != 0 {
        return TestResult::Fail("fully harvested VCN still uploaded");
    }
    TestResult::Pass
}
fn images_count(firmware: &Firmware) -> usize {
    firmware.images().unwrap()[7].unwrap().payloads().count()
}
kernel_test_in!(
    "drivers/gpu/gfx-firmware",
    navi22_graphics_set_accepts_both_vcn_instances
);

fn navi22_graphics_set_checks_ip_and_live_registry_authority() -> TestResult {
    for case in 0..10 {
        let mut bad = gpu();
        match case {
            0 => bad.chip.did = crate::amdgpu::PHOENIX1,
            1 => bad.ip_blocks[0].revision = 0,
            2 => bad.ip_blocks[1].revision = 7,
            3 => bad.ip_blocks[2].revision = 0,
            4 => bad.ip_blocks.push(bad.ip_blocks[2]),
            5 => bad.ip_blocks[3].revision = 16,
            6 => bad.ip_blocks.push(bad.ip_blocks[3]),
            7 => bad.ip_blocks[4].minor = 1,
            8 => bad.ip_blocks.push(bad.ip_blocks[4]),
            _ => bad.ip_blocks.pop().map(|_| ()).unwrap(),
        }
        if check_device(&bad).is_ok() {
            return TestResult::Fail("foreign/missing/duplicate graphics IP accepted");
        }
    }
    let authority =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    authority.revoke();
    if !matches!(Firmware::open(&gpu(), &authority), Err(Error::Revoked)) {
        return TestResult::Fail("firmware read ignored registry revocation");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/gfx-firmware",
    navi22_graphics_set_checks_ip_and_live_registry_authority
);

fn rdna2_graphics_preparation_checks_every_asic_and_discovered_block() -> TestResult {
    for profile in crate::amdgpu_rdna2::PROFILES {
        for &did in profile.pci_ids {
            let mut gpu = self::gpu();
            gpu.chip = crate::amdgpu::__test_chip_info_for_pci_id(0x1002, did).unwrap();
            for (ip, version) in gpu.ip_blocks.iter_mut().zip([
                profile.gc_version,
                profile.psp_version,
                profile.sdma_version,
                profile.vcn_versions[0],
                profile.dcn_version,
            ]) {
                (ip.major, ip.minor, ip.revision) = version;
            }
            if check_rdna2_device(&gpu) != Ok(profile) {
                return TestResult::Fail("RDNA2 graphics preparation refused matching IPs");
            }
            let authority = Cap::bootstrap_with(&crate::creator::creator())
                .expect("creator-gated mint (#1538)");
            authority.revoke();
            if !matches!(Firmware::open_rdna2(&gpu, &authority), Err(Error::Revoked)) {
                return TestResult::Fail("RDNA2 graphics preparation bypassed registry authority");
            }
            if did != crate::amdgpu::NAVI22 && check_device(&gpu).is_ok() {
                return TestResult::Fail("shared firmware preparation enabled native startup");
            }
            for block in 0..gpu.ip_blocks.len() {
                for change in 0..4 {
                    let original = gpu.ip_blocks.clone();
                    match change {
                        0 => gpu.ip_blocks[block].major = 0xff,
                        1 => gpu.ip_blocks.push(gpu.ip_blocks[block]),
                        2 => gpu.ip_blocks[block].num_bases = 0,
                        _ => {
                            gpu.ip_blocks.remove(block);
                        }
                    }
                    if check_rdna2_device(&gpu).is_ok()
                        || !matches!(
                            Firmware::open_rdna2(&gpu, &authority),
                            Err(Error::Unsupported)
                        )
                    {
                        return TestResult::Fail("RDNA2 firmware accepted invalid discovery");
                    }
                    gpu.ip_blocks = original;
                }
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/rdna2",
    rdna2_graphics_preparation_checks_every_asic_and_discovered_block
);

fn rdna2_graphics_names_and_prepared_target_remain_chip_specific() -> TestResult {
    for (profile, prefix) in crate::amdgpu_rdna2::PROFILES.iter().zip([
        "sienna_cichlid",
        "navy_flounder",
        "dimgrey_cavefish",
        "beige_goby",
    ]) {
        for (source, suffix) in Source::ORDER.into_iter().zip([
            "sdma", "ce", "pfp", "me", "mec", "mec2", "rlc", "vcn", "dmcub",
        ]) {
            if source.name_for(profile) != alloc::format!("amdgpu/{prefix}_{suffix}.bin") {
                return TestResult::Fail("graphics firmware source selected another ASIC");
            }
        }
        let mut prepared = fixture();
        prepared.profile = profile;
        if prepared.profile() != profile
            || prepared.is_navi22() != (profile == &crate::amdgpu_rdna2::NAVI22)
            || prepared.images().is_err()
        {
            return TestResult::Fail("prepared RDNA2 graphics target lost its ASIC identity");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/amdgpu/rdna2",
    rdna2_graphics_names_and_prepared_target_remain_chip_specific
);
