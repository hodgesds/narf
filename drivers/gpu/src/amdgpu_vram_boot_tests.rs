// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use alloc::vec;
use narf_bus::BarKind;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_memory::PhysAddr;

const MIB: u64 = 1024 * 1024;
const GPU_BASE: u64 = 0x2_0000_0000;
const BAR_BASE: u64 = 0x6000_0000;
/// Exercise the real inventory/MC translation for cross-module PSP/DMUB models.
pub(crate) fn secure_plan(
    base: u64,
    size: u64,
    offset: u64,
    windows: [Option<Range<u64>>; 2],
) -> Plan {
    let mut regs = vec![0; 0x500];
    for (index, window) in windows.into_iter().enumerate() {
        if let Some(window) = window {
            let physical = window.start - base + offset;
            regs[0x1a5 + index] = (index as u32) << 24;
            regs[0x1ad + index] =
                ENABLE | ((index as u32) << 24) | (window.end - window.start - 1) as u32;
            regs[0x1b5 + index * 2] = physical as u32;
            regs[0x1b6 + index * 2] = (physical >> 32) as u32;
        }
    }
    snapshot_with_layout(
        mapping(size.min(256 * MIB)),
        &bios(),
        None,
        &[],
        SnapshotLayout {
            reset_foreign_stack: None,
            fields: [
                (base >> 24) as u32,
                ((base + size - 1) >> 24) as u32,
                (offset >> 24) as u32,
            ],
            region6: false,
            dcn30: true,
            apu: false,
            size: Some(size),
        },
        &mut InventoryCheck::Aperture,
        |reg| regs[reg as usize],
    )
    .unwrap()
}

fn vram_secure_dmub_inventory_keeps_disjoint_windows_above_bar() -> TestResult {
    let base = 0x8000000000;
    let windows = [
        Some(0x82fee00000..0x82feec0000),
        Some(0x82fef00000..0x82fefa0000),
    ];
    let plan = secure_plan(base, 12 << 30, 1 << 32, windows.clone());
    let secure = plan.secure_dmub();
    if !secure.matches_aperture(base, 12 << 30)
        || secure.matches_aperture(base, 16 << 30)
        || !secure.contains(0, &(0x82fee00100..0x82fee00104))
        || secure.contains(0, &(0x82fee00000..0x82fefa0000))
        || secure.contains(0, &(0x82fef00100..0x82fef00104))
        || secure.contains(1, &(0x82fef00100..0x82fef00100))
    {
        return TestResult::Fail("secure CW identity, aperture or range bounds lost");
    }
    for window in windows.into_iter().flatten() {
        if !plan
            .protected()
            .iter()
            .any(|p| p.owner == Owner::Dmub && p.range == (window.start - base..window.end - base))
        {
            return TestResult::Fail("authorized secure window not permanently excluded");
        }
    }
    // SAFETY: model allocation bookkeeping only; the BAR is not dereferenced.
    let unmapped = unsafe { plan.unmapped_pool() }.unwrap().unwrap();
    let mut held = Vec::new();
    while let Ok(r) = unmapped.reserve_aligned(MIB, MIB) {
        if secure.contains(0, &(r.address()..r.address() + r.size()))
            || r.address() < 0x82fefa0000 && r.address() + r.size() > 0x82fee00000
        {
            return TestResult::Fail("unmapped allocator reused secure memory");
        }
        held.push(r);
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vram",
    vram_secure_dmub_inventory_keeps_disjoint_windows_above_bar
);
fn navi22_plan(visible: u64, image: &[u8], clients: &[Range<u64>]) -> Result<Plan, Error> {
    let size = 12 << 30;
    let mut plan = snapshot_with_fields(
        mapping(visible),
        image,
        None,
        clients,
        [
            (GPU_BASE >> 24) as u32,
            ((GPU_BASE + size) >> 24) as u32 - 1,
            0x80,
        ],
        |_| 0,
    )?;
    plan.reserve_training(image)?;
    Ok(plan)
}
fn navi22_vram_training_reservations_survive_bar_clipping() -> TestResult {
    let mut image = bios();
    put32(&mut image, 0x110, 0x400);
    let size = 12 << 30;
    for visible in [256 * MIB, size] {
        let plan = navi22_plan(visible, &image, &[]).unwrap();
        let t = plan.training().unwrap();
        if t != (Training {
            p2c: size - 0x8000,
            c2p: size - 9 * MIB,
            size: 4096,
        }) || plan.vram_size() != size
            || plan.visible_size() != visible
        {
            return TestResult::Fail(
                "training buffers located relative to BAR rather than physical VRAM",
            );
        }
        let exclusions = plan.protected.clone();
        // SAFETY: model-only allocators; no hardware memory is accessed.
        let unmapped = unsafe { plan.unmapped_pool() }.unwrap();
        match (&unmapped, visible == size) {
            (None, true) => {}
            (Some(p), false) if p.address() == GPU_BASE + visible && p.size() == size - visible => {
                let mut held = Vec::new();
                while let Ok(r) = p.reserve_aligned(64 * MIB, MIB) {
                    held.push(r);
                }
                while let Ok(r) = p.reserve_aligned(MIB, MIB) {
                    held.push(r);
                }
                if held.iter().any(|r| {
                    let start = r.address() - GPU_BASE;
                    exclusions
                        .iter()
                        .any(|e| start < e.range.end && e.range.start < start + r.size())
                }) || held.iter().map(|r| r.size()).sum::<u64>() == 0
                {
                    return TestResult::Fail("unmapped VRAM overlapped firmware memory");
                }
            }
            _ => return TestResult::Fail("unmapped VRAM not the range past the BAR"),
        }
        // SAFETY: as above.
        let pool = unsafe { plan.into_pool() }.unwrap();
        let mut allocations = Vec::new();
        while let Ok(r) = pool.reserve(MIB) {
            let start = r.address() - GPU_BASE;
            if exclusions
                .iter()
                .any(|e| start < e.range.end && e.range.start < start + r.size())
            {
                return TestResult::Fail("allocator reused firmware/training/client memory");
            }
            allocations.push(r);
        }
    }
    if navi22_plan(256 * MIB, &bios(), &[])
        .unwrap()
        .training()
        .is_some()
    {
        return TestResult::Fail("training inferred without firmware capability");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vram",
    navi22_vram_training_reservations_survive_bar_clipping
);

fn navi22_vram_training_rejects_collisions_and_bounds() -> TestResult {
    let mut image = bios();
    put32(&mut image, 0x110, 0x400);
    let c2p = GPU_BASE + (12 << 30) - 9 * MIB;
    if navi22_plan(256 * MIB, &image, core::slice::from_ref(&(c2p..c2p + 1))).err()
        != Some(Error::Invalid)
    {
        return TestResult::Fail("training exchange overlaps another client");
    }
    // Non-MiB-aligned firmware tails round the C2P address upwards; the 4 KiB
    // exchange must fit below the tail and above the VGA/scanout prefix.
    put32(&mut image, 0x154, 8193);
    let p = navi22_plan(256 * MIB, &image, &[]).unwrap();
    if p.training().unwrap().c2p != (12 << 30) - 9 * MIB {
        return TestResult::Fail("training C2P alignment differs from PSP ABI");
    }
    put32(&mut image, 0x154, 12 * 1024 * 1024);
    if navi22_plan(256 * MIB, &image, &[]).err() != Some(Error::Invalid) {
        return TestResult::Fail("training reservation underflow accepted");
    }
    for reg in [0x19e, 0x19f, 0x1a0, 0x1a4] {
        let mut regs = registers();
        regs[reg] = ENABLE | 4095;
        if plan(128 * MIB, &bios(), &regs, &[]).err() != Some(Error::Unsupported) {
            return TestResult::Fail("unknown live DMUB region omitted from inventory");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vram",
    navi22_vram_training_rejects_collisions_and_bounds
);
fn put16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}
fn put32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}
fn bios() -> Vec<u8> {
    let mut image = vec![0; 1024];
    image[..2].copy_from_slice(&[0x55, 0xaa]);
    put16(&mut image, 0x48, 0x80);
    image[0x80..0x88].copy_from_slice(&[40, 0, 2, 1, b'A', b'T', b'O', b'M']);
    put16(&mut image, 0xa0, 0xc0);
    image[0xc0..0xc4].copy_from_slice(&[28, 0, 2, 1]);
    put16(&mut image, 0xcc, 0x100); // directory index 4: FirmwareInfo
    put16(&mut image, 0xda, 0x200); // index 11: VRAM usage
    image[0x100..0x104].copy_from_slice(&[108, 0, 3, 4]);
    put32(&mut image, 0x154, 8192); // 8 MiB reserved at VRAM top
    image[0x200..0x204].copy_from_slice(&[48, 0, 2, 2]);
    put32(&mut image, 0x204, 40 * 1024);
    put16(&mut image, 0x208, 2048);
    put32(&mut image, 0x20c, 48 * 1024);
    put32(&mut image, 0x210, 2048);
    image
}
fn mapping(visible: u64) -> MmioRegion {
    MmioRegion {
        phys: PhysAddr::new(BAR_BASE),
        virt: 0,
        len: visible,
        kind: BarKind::Mmio64 { prefetchable: true },
    }
}
fn registers() -> Vec<u32> {
    let mut regs = vec![0; 0x478];
    regs[0x475] = (GPU_BASE >> 24) as u32;
    regs[0x476] = ((GPU_BASE + 128 * MIB) >> 24) as u32 - 1;
    regs[0x477] = 0x80;
    regs
}
fn plan(visible: u64, bios: &[u8], regs: &[u32], extra: &[Range<u64>]) -> Result<Plan, Error> {
    snapshot(
        mapping(visible),
        bios,
        BAR_BASE + MIB..BAR_BASE + 5 * MIB,
        extra,
        |reg| regs[reg as usize],
    )
}

fn vram_boot_pool_excludes_firmware_windows_and_clients() -> TestResult {
    let mut regs = registers();
    // CW0's address is translated MC space, not GPU space.
    regs[0x1ad] = ENABLE | 0xffff;
    regs[0x1b5] = 0x8000_0000 + (24 * MIB) as u32;
    // CW4 and Region5 point directly into GPU VRAM.
    regs[0x1a9] = 0x6400_0000;
    regs[0x1b1] = ENABLE | 0x0400_4000;
    regs[0x1bd] = (32 * MIB) as u32;
    regs[0x1be] = 2;
    regs[0x1a2] = ENABLE | 0x3fff;
    regs[0x198] = (56 * MIB) as u32;
    regs[0x199] = 2;
    let plan = plan(
        128 * MIB,
        &bios(),
        &regs,
        core::slice::from_ref(&(GPU_BASE + 12 * MIB..GPU_BASE + 20 * MIB)),
    )
    .unwrap();
    let excluded = plan.protected.clone();
    if !excluded
        .iter()
        .any(|r| r.owner == Owner::Dmub && r.range == (24 * MIB..24 * MIB + 65536))
    {
        return TestResult::Fail("CW0 translation lost reserved memory");
    }
    // SAFETY: model-only allocator bookkeeping; no physical access occurs.
    let pool = unsafe { plan.into_pool() }.unwrap();
    let first = pool.reserve(3 * MIB).unwrap();
    let second = pool.reserve(4 * MIB).unwrap();
    if first.address() != GPU_BASE + 9 * MIB || second.address() != GPU_BASE + 20 * MIB {
        return TestResult::Fail("boot prefix or explicit client allocation reused");
    }
    let mut reservations = vec![first, second];
    while let Ok(allocation) = pool.reserve(MIB) {
        let start = allocation.address() - GPU_BASE;
        let end = start + allocation.size();
        if excluded
            .iter()
            .any(|r| start < r.range.end && r.range.start < end)
        {
            return TestResult::Fail("firmware allocation overlaps a protected range");
        }
        reservations.push(allocation);
    }
    drop(reservations);
    let first = pool.reserve(3 * MIB).unwrap();
    if first.address() != GPU_BASE + 9 * MIB {
        return TestResult::Fail("released allocations destroyed permanent exclusions");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vram",
    vram_boot_pool_excludes_firmware_windows_and_clients
);

fn vram_boot_uses_full_aperture_for_tail_and_clips_visible_bar() -> TestResult {
    let plan = plan(
        16 * MIB,
        &bios(),
        &registers(),
        core::slice::from_ref(&(GPU_BASE + 80 * MIB..GPU_BASE + 81 * MIB)),
    )
    .unwrap();
    if plan.vram_size() != 128 * MIB
        || plan.visible_size() != 16 * MIB
        || !plan
            .protected()
            .iter()
            .any(|r| r.owner == Owner::FirmwareTail && r.range == (120 * MIB..128 * MIB))
    {
        return TestResult::Fail("firmware tail inferred from CPU BAR size");
    }
    // SAFETY: model-only ownership and range bookkeeping.
    let pool = unsafe { plan.into_pool() }.unwrap();
    if pool.available() != 7 * MIB || pool.reserve(7 * MIB).unwrap().address() != GPU_BASE + 9 * MIB
    {
        return TestResult::Fail("out-of-BAR reservations consumed visible memory");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vram",
    vram_boot_uses_full_aperture_for_tail_and_clips_visible_bar
);

fn vram_boot_v21_driver_area_and_v35_protection() -> TestResult {
    let mut image = bios();
    image[0x103] = 5;
    put32(&mut image, 0x114, 16 * 1024); // write protection larger than FW reserve
    image[0x200..0x204].copy_from_slice(&[12, 0, 2, 1]);
    put32(&mut image, 0x204, 40 * 1024);
    put16(&mut image, 0x208, 2048);
    put16(&mut image, 0x20a, 1024);
    let plan = plan(128 * MIB, &image, &registers(), &[]).unwrap();
    if !plan
        .protected()
        .iter()
        .any(|r| r.owner == Owner::DriverUsage && r.range == (39 * MIB..40 * MIB))
        || !plan
            .protected()
            .iter()
            .any(|r| r.owner == Owner::FirmwareTail && r.range == (112 * MIB..128 * MIB))
    {
        return TestResult::Fail("firmware revision reservation semantics");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vram",
    vram_boot_v21_driver_area_and_v35_protection
);

fn phoenix_vram_accepts_observed_reservation_metadata() -> TestResult {
    // Synthesized from the laptop's reported table revisions and sizes; no
    // published VBIOS bytes are embedded. FirmwareInfo 3.4 reserves 2 MiB,
    // while VRAMUsage 2.1 reports no firmware/driver allocation.
    let mut image = bios();
    put32(&mut image, 0x154, 2048);
    image[0x200..0x20c].fill(0);
    image[0x200..0x204].copy_from_slice(&[12, 0, 2, 1]);
    let Ok(plan) = plan(128 * MIB, &image, &registers(), &[]) else {
        return TestResult::Fail("observed Phoenix firmware reservations refused");
    };
    if !plan
        .protected()
        .iter()
        .any(|r| r.owner == Owner::FirmwareTail && r.range == (126 * MIB..128 * MIB))
        || plan
            .protected()
            .iter()
            .any(|r| matches!(r.owner, Owner::FirmwareUsage | Owner::DriverUsage))
    {
        return TestResult::Fail("observed firmware tail or zero-usage semantics lost");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vram",
    phoenix_vram_accepts_observed_reservation_metadata
);

fn vram_boot_rejects_unknown_or_impossible_metadata() -> TestResult {
    for (offset, value) in [(0xc2, 1), (0x102, 2), (0x103, 6), (0x203, 3), (0x200, 12)] {
        let mut image = bios();
        image[offset] = value;
        if plan(128 * MIB, &image, &registers(), &[]).is_ok() {
            return TestResult::Fail("unknown/truncated firmware reservation layout");
        }
    }
    for (offset, value) in [
        (0x154, u32::MAX),
        (0x204, 127 * 1024),
        (0x204, 0x8000_0000),
        (0x210, u32::MAX),
    ] {
        let mut image = bios();
        put32(&mut image, offset, value);
        if plan(128 * MIB, &image, &registers(), &[]).is_ok() {
            return TestResult::Fail("overflow/SR-IOV reservation accepted");
        }
    }
    let mut image = bios();
    put16(&mut image, 0xcc, 0);
    if plan(128 * MIB, &image, &registers(), &[]).err() != Some(Error::MissingMetadata) {
        return TestResult::Fail("missing FirmwareInfo treated as free VRAM");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vram",
    vram_boot_rejects_unknown_or_impossible_metadata
);

fn vram_boot_rejects_invalid_addresses_and_register_reads() -> TestResult {
    for index in [0x1af, 0x1b4, 0x1a1, 0x1a3] {
        let mut regs = registers();
        regs[index] = ENABLE | 0xfff;
        if plan(128 * MIB, &bios(), &regs, &[]).err() != Some(Error::Unsupported) {
            return TestResult::Fail("unsupported active window translated by guess");
        }
    }
    for index in [0x475, 0x476, 0x477, 0x1ad, 0x1a2] {
        let mut regs = registers();
        regs[index] = u32::MAX;
        if plan(128 * MIB, &bios(), &regs, &[]).is_ok() {
            return TestResult::Fail("absent hardware accepted");
        }
    }
    let mut regs = registers();
    regs[0x1ad] = ENABLE | 0xffff;
    regs[0x1b5] = 0x1000; // underflows FB_OFFSET translation
    if plan(128 * MIB, &bios(), &regs, &[]).is_ok() {
        return TestResult::Fail("untranslatable cache window accepted");
    }
    for range in [
        BAR_BASE - 1..BAR_BASE + 4096,
        BAR_BASE..BAR_BASE,
        BAR_BASE..BAR_BASE + 129 * MIB,
    ] {
        if snapshot(mapping(128 * MIB), &bios(), range, &[], |reg| {
            registers()[reg as usize]
        })
        .is_ok()
        {
            return TestResult::Fail("boot framebuffer outside mapped GPU accepted");
        }
    }
    if plan(
        128 * MIB,
        &bios(),
        &registers(),
        core::slice::from_ref(&(GPU_BASE - 4096..GPU_BASE)),
    )
    .is_ok()
    {
        return TestResult::Fail("other client uses wrong GPU address space");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vram",
    vram_boot_rejects_invalid_addresses_and_register_reads
);

fn vram_exclusions_round_merge_and_survive_drop() -> TestResult {
    let ranges = [0x1001..0x2fff, 0..0x1001, 0x2fff..0x3100, 0x9001..0x9ffe];
    // SAFETY: pure bookkeeping; this model has no mapped hardware clients.
    let pool = unsafe { Pool::from_owned_aperture(mapping(65536), GPU_BASE, &ranges) }.unwrap();
    if pool.available() != 11 * 4096 {
        return TestResult::Fail("overlapping exclusions counted twice or rounded inward");
    }
    let first = pool.reserve(5 * 4096).unwrap();
    let second = pool.clone().reserve(6 * 4096).unwrap();
    if first.address() != GPU_BASE + 0x4000
        || second.address() != GPU_BASE + 0xa000
        || pool.reserve(1).is_ok()
    {
        return TestResult::Fail("allocator crossed protected hole");
    }
    drop(first);
    drop(second);
    if pool.available() != 11 * 4096 {
        return TestResult::Fail("allocation drop freed permanent protection");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vram",
    vram_exclusions_round_merge_and_survive_drop
);

fn vram_boot_revalidates_pci_authority_before_mmio() -> TestResult {
    use crate::amdgpu::{ChipInfo, Family};
    use crate::amdgpu_discovery::{IpBlock, HW_ID_DCN, MAX_BASE_ADDRS};
    let gpu = AmdGpu {
        fb_bar: mapping(128 * MIB),
        regs: MmioRegion {
            len: 0x478 * 4,
            ..mapping(0)
        },
        chip: ChipInfo {
            vid: 0x1002,
            did: 0x1900,
            family: Family::Phoenix,
            asic: "phoenix",
            fw_name: "",
            fw_list: &[],
            revision: 0,
            rev_id: 0,
            mall_size: 0,
        },
        vram: Default::default(),
        mode: None,
        backlight_percent: None,
        fw_loaded: false,
        ip_blocks: vec![IpBlock {
            hw_id: HW_ID_DCN,
            instance: 0,
            major: 3,
            minor: 1,
            revision: 4,
            sub_revision: 0,
            variant: 0,
            base_addrs: [0; MAX_BASE_ADDRS],
            num_bases: 3,
        }],
        vbios: Some(crate::amdgpu_vbios::tests::fixture()),
        // Synthetic fixture: no discovery blob, so no GC table.
        gc_info: None,
    };
    let cap = Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    cap.revoke();
    // SAFETY: revoked authority prevents MMIO to the deliberately null mapping.
    if unsafe { Plan::read(&gpu, &cap, BAR_BASE..BAR_BASE + MIB, &[]) }.err()
        != Some(Error::Revoked)
    {
        return TestResult::Fail("revoked authority reached aperture registers");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vram",
    vram_boot_revalidates_pci_authority_before_mmio
);

fn navi22_vram_checks_gmc_dcn_size_and_authority() -> TestResult {
    use crate::amdgpu::{ChipInfo, Family, VramInfo, NAVI22};
    use crate::amdgpu_discovery::{IpBlock, HW_ID_DCN, HW_ID_GC, HW_ID_MMHUB, MAX_BASE_ADDRS};
    let mut regs = vec![0; 0x2000];
    regs[0x16fc] = (GPU_BASE >> 24) as u32;
    regs[0x16fd] = ((GPU_BASE + (12 << 30)) >> 24) as u32 - 1;
    regs[0x16e7] = 0x80;
    // dcn_3_0_0_offset.h: DCN_VM_FB_LOCATION_BASE/TOP and DCN_VM_FB_OFFSET
    // are 0x493..0x495 (BASE_IDX 2); 0x475..0x477 is DCN3.1+.
    regs[0x493] = regs[0x16fc];
    regs[0x494] = regs[0x16fd];
    regs[0x495] = regs[0x16e7];
    for pipe in 0..6 {
        regs[0x5f3 + pipe * 0xdc] = 1;
    }
    let before = regs.clone();
    let mut gpu = AmdGpu {
        fb_bar: mapping(256 * MIB),
        regs: MmioRegion {
            virt: regs.as_mut_ptr() as u64,
            len: regs.len() as u64 * 4,
            ..mapping(0)
        },
        chip: ChipInfo {
            vid: 0x1002,
            did: NAVI22,
            family: Family::Navi2,
            asic: "navi22",
            fw_name: "",
            fw_list: &[],
            revision: 0,
            rev_id: 0,
            mall_size: 0,
        },
        vram: VramInfo {
            base: BAR_BASE,
            size: 12 << 30,
            visible_size: 256 * MIB,
        },
        mode: None,
        backlight_percent: None,
        fw_loaded: false,
        gc_info: None,
        ip_blocks: [
            (HW_ID_GC, 10, 3, 2),
            (HW_ID_DCN, 3, 0, 0),
            (HW_ID_MMHUB, 2, 1, 0),
        ]
        .iter()
        .map(|&(hw_id, major, minor, revision)| IpBlock {
            hw_id,
            instance: 0,
            major,
            minor,
            revision,
            sub_revision: 0,
            variant: 0,
            base_addrs: {
                let mut bases = [0; MAX_BASE_ADDRS];
                if hw_id == HW_ID_MMHUB {
                    bases[0] = 0x1000;
                }
                bases
            },
            num_bases: 3,
        })
        .collect(),
        vbios: Some(crate::amdgpu_vbios::tests::with_image(bios())),
    };
    let cap = Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    // SAFETY: owned RAM registers; BAR0 is never dereferenced by inventory.
    if unsafe { Plan::read_navi22(&gpu, &cap, None, &[]) }.is_err() || regs != before {
        return TestResult::Fail("GMC10/DCN30 inventory modified hardware or rejected a valid map");
    }
    for reg in [0x160b, 0x16cf] {
        regs[reg] = 1;
        // SAFETY: private RAM model; an active inherited VM must prevent allocation.
        if unsafe { Plan::read_navi22(&gpu, &cap, None, &[]) }.err() != Some(Error::Busy) {
            return TestResult::Fail("live GFXHUB/MMHUB context admitted into boot pool");
        }
        regs[reg] = 0;
    }
    // GOP leaves the kernel context VMID0 enabled; gmc_v10 reprograms it.
    regs[0x15fc] = 1;
    regs[0x16c0] = 1;
    // SAFETY: same RAM-only read fixture.
    if unsafe { Plan::read_navi22(&gpu, &cap, None, &[]) }.is_err() {
        return TestResult::Fail("GOP-enabled VMID0 refused");
    }
    regs[0x15fc] = 0;
    regs[0x16c0] = 0;
    // The final cursor must be excluded even when caller supplies no clients.
    regs[0x1dc1] = 1; // OTG5 running
    regs[0xac4] = 1 | (2 << 8);
    regs[0xac5] = 24 * MIB as u32;
    regs[0xac6] = 2;
    regs[0xac7] = (64 << 16) | 64;
    // SAFETY: same read-only fixture; no BAR0 dereference occurs.
    let plan = unsafe { Plan::read_navi22(&gpu, &cap, None, &[]) }.unwrap();
    if !plan
        .protected()
        .iter()
        .any(|r| r.range == (24 * MIB..24 * MIB + 16384))
    {
        return TestResult::Fail("inherited sixth-pipe cursor omitted from automatic exclusions");
    }
    regs[0xac4] = 0;
    regs[0x1dc1] = 0;
    regs[0x495] += 1;
    // SAFETY: same RAM-only read fixture.
    if unsafe { Plan::read_navi22(&gpu, &cap, None, &[]) }.err() != Some(Error::Invalid) {
        return TestResult::Fail("inconsistent GMC/DCN translation accepted");
    }
    // A DCN3.1 layout read (0x475..0x477) must not be used on DCN3.0.
    regs[0x495] -= 1;
    regs[0x477] = 0x7f;
    // SAFETY: same RAM-only read fixture.
    if unsafe { Plan::read_navi22(&gpu, &cap, None, &[]) }.is_err() {
        return TestResult::Fail("DCN3.1 FB register offsets read on DCN3.0");
    }
    regs[0x477] = 0;
    // Before DC init the display copy may be unprogrammed; Linux never reads it.
    regs[0x493..0x496].fill(0);
    // SAFETY: same RAM-only read fixture.
    if unsafe { Plan::read_navi22(&gpu, &cap, None, &[]) }.is_err() {
        return TestResult::Fail("unprogrammed DCN_VM_FB copy refused");
    }
    // Host's Linux log: VRAM 12272M at 0x8000000000-0x82FEFFFFFF. The size
    // comes from RCC_CONFIG_MEMSIZE, not FB_LOCATION_TOP.
    gpu.vram.size = 12272 * MIB;
    regs[0x16fd] = 0x1234;
    // SAFETY: same RAM-only read fixture.
    match unsafe { Plan::read_navi22(&gpu, &cap, None, &[]) } {
        Ok(plan) if plan.vram_size() == 12272 * MIB => {}
        _ => return TestResult::Fail("12272 MiB VRAM not inventoried from MEMSIZE"),
    }
    // GOP-lit DCN3.0: dmub_dcn30_setup_windows' CW2 (direct GPU address) and
    // the uncached REGION4 inbox are inventoried as DMUB-owned, not refused.
    regs[0x1af] = (1 << 31) | 0x7fff; // CW2 top
    regs[0x1a7] = 0;
    regs[0x1b9] = 40 * MIB as u32;
    regs[0x1ba] = (GPU_BASE >> 32) as u32;
    regs[0x1a1] = (1 << 31) | 0x3fff; // REGION4 top (size - 1)
    regs[0x196] = 48 * MIB as u32;
    regs[0x197] = (GPU_BASE >> 32) as u32;
    regs[0x19e] = 1 << 31; // REGION0 has no VRAM offset to inventory
                           // SAFETY: same RAM-only read fixture.
    let Ok(plan) = (unsafe { Plan::read_navi22(&gpu, &cap, None, &[]) }) else {
        return TestResult::Fail("GOP DMUB CW2/REGION4/REGION0 refused on DCN3.0");
    };
    for range in [40 * MIB..40 * MIB + 0x8000, 48 * MIB..48 * MIB + 0x4000] {
        if !plan
            .protected()
            .iter()
            .any(|r| r.owner == Owner::Dmub && r.range == range)
        {
            return TestResult::Fail("inherited DMUB window not protected");
        }
    }
    // Warm boot after Linux: dm_dmub_sw_init's VRAM|GTT BO landed in GART
    // (GART: 512M 0x0-0x1FFFFFFF), outside [fb_start, fb_end): no VRAM to
    // reserve, so the windows are skipped rather than failing the plan.
    regs[0x1b9] = 0x0010_0000;
    regs[0x1ba] = 0;
    regs[0x196] = 0x0020_0000;
    regs[0x197] = 0;
    // SAFETY: same RAM-only read fixture.
    let Ok(plan) = (unsafe { Plan::read_navi22(&gpu, &cap, None, &[]) }) else {
        return TestResult::Fail("GART-resident inherited DMUB windows failed the plan");
    };
    if plan
        .protected()
        .iter()
        .filter(|r| r.owner == Owner::Dmub)
        .count()
        != 0
    {
        return TestResult::Fail("GART DMUB window reserved as VRAM");
    }
    // A window straddling the end of VRAM is still refused.
    let fb_end = GPU_BASE + 12272 * MIB;
    regs[0x1b9] = (fb_end - 0x4000) as u32;
    regs[0x1ba] = ((fb_end - 0x4000) >> 32) as u32;
    // SAFETY: same RAM-only read fixture.
    if unsafe { Plan::read_navi22(&gpu, &cap, None, &[]) }.is_ok() {
        return TestResult::Fail("DMUB window straddling VRAM end accepted");
    }
    for reg in [0x1af, 0x1b9, 0x1ba, 0x1a1, 0x196, 0x197, 0x19e] {
        regs[reg] = 0;
    }
    cap.revoke();
    gpu.regs.virt = 0;
    // SAFETY: revoked authority must reject before dereferencing null MMIO.
    if unsafe { Plan::read_navi22(&gpu, &cap, None, &[]) }.err() != Some(Error::Revoked) {
        return TestResult::Fail("Navi22 inventory bypassed capability invocation");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vram",
    navi22_vram_checks_gmc_dcn_size_and_authority
);

/// The Raphael boot geometry from Linux on the 7940HX: 2 GiB of UMA,
/// of which only the first 256 MiB are mapped through the PCI framebuffer BAR.
/// Geometry and VBIOS reservation fields from physical boot 0007, with the
/// window readback from Linux after its PSP/DMUB initialization on that board.
/// Keep only the numeric fields consumed by the inventory.
fn raphael_inventory_reports_the_rejecting_firmware_window() -> TestResult {
    let mut image = bios();
    put32(&mut image, 0x154, 2048);
    image[0x200..0x20c].fill(0);
    image[0x200..0x204].copy_from_slice(&[12, 0, 2, 1]);
    let mut regs = vec![0; 0x200];
    for (index, (base, top, low, high)) in [
        (0x0000000, 0x8003a51f, 0x36300000, 0x08),
        (0x1000000, 0x810c5adf, 0x3633a600, 0x08),
        (0, 0, 0, 0),
        (0x3000000, 0x8300ae00, 0x7f8da600, 0xf4),
        (0x4000000, 0x84004000, 0x7f8e5400, 0xf4),
        (0x5000000, 0x85010040, 0x7f8e9400, 0xf4),
        (0x6000000, 0x8600c880, 0x7f8f9500, 0xf4),
        (0x7000000, 0, 0, 0),
    ]
    .into_iter()
    .enumerate()
    {
        regs[0x1a5 + index] = base;
        regs[0x1ad + index] = top;
        regs[0x1b5 + index * 2] = low;
        regs[0x1b6 + index * 2] = high;
    }
    regs[0x196..0x19a].copy_from_slice(&[0x7fe00000, 0xf4, 0x7f8e9400, 0xf4]);
    regs[0x1a1..0x1a3].copy_from_slice(&[0x8000ffff, 0x8001003f]);
    let run = |regs: &[u32],
               check: &mut InventoryCheck,
               reset_foreign_stack: Option<&dyn Fn() -> bool>| {
        snapshot_with_layout(
            MmioRegion {
                phys: PhysAddr::new(0xfce0000000),
                ..mapping(256 * MIB)
            },
            &image,
            None,
            &[],
            SnapshotLayout {
                reset_foreign_stack,
                fields: [0xf400, 0xf47f, 0x7b8],
                size: Some(2048 * MIB),
                apu: true,
                region6: false,
                dcn30: false,
            },
            check,
            |reg| regs[reg as usize],
        )
    };
    let mut check = InventoryCheck::Aperture;
    let Ok(plan) = run(&regs, &mut check, None) else {
        return TestResult::Fail("Raphael Linux window/firmware reservation snapshot rejected");
    };
    if !plan
        .secure_dmub()
        .contains(0, &(0xf47e300000..0xf47e33a520))
        || !plan
            .protected()
            .iter()
            .any(|r| r.owner == Owner::Dmub && r.range == (0x7fe00000..0x7fe10000))
    {
        return TestResult::Fail("Raphael secure image or mailbox alias lost");
    }
    // Attribute malformed readbacks to the exact window that rejected them.
    regs[0x1b6] = 0;
    if run(&regs, &mut check, None).err() != Some(Error::Invalid)
        || check
            != (InventoryCheck::Cache {
                index: 0,
                base: 0,
                top: 0x8003a51f,
                low: 0x36300000,
                high: 0,
            })
    {
        return TestResult::Fail("missing secure CW0 offset on failed translation");
    }
    regs[0x1b6] = 8;
    regs[0x197] = 0;
    if run(&regs, &mut check, None).err() != Some(Error::Invalid)
        || check
            != (InventoryCheck::Region {
                number: 4,
                top: 0x8000ffff,
                low: 0x7fe00000,
                high: 0,
            })
    {
        return TestResult::Fail("missing Region4 offset on failed inventory");
    }
    // Physical boot 0008, before Linux's PSP load. CW1 starts in the ATOM
    // tail and ends in host System RAM. No inherited access can adopt it.
    regs[0x197] = 0xf4;
    regs[0x1ae] = 0x810dff6f;
    regs[0x1b7] = 0x37fd0100;
    if run(&regs, &mut check, None).err() != Some(Error::Invalid)
        || run(&regs, &mut check, Some(&|| false)).err() != Some(Error::Busy)
    {
        return TestResult::Fail("foreign CW1 escaped without verified reset");
    }
    let resets = core::cell::Cell::new(0);
    let reset = || {
        resets.set(resets.get() + 1);
        true
    };
    let Ok(plan) = run(&regs, &mut check, Some(&reset)) else {
        return TestResult::Fail("PSP replacement of boot 0008 stack refused");
    };
    if resets.get() != 1
        || plan.secure_dmub.windows[1].is_some()
        || !plan
            .protected
            .iter()
            .any(|r| r.owner == Owner::FirmwareTail && r.range == (0x7fe00000..0x80000000))
    {
        return TestResult::Fail("retired CW1 trusted, or its UMA tail released");
    }
    // Even for a PSP replacement, do not accept a foreign window that can
    // reach unreserved VRAM, or a foreign instruction window.
    regs[0x1ae] = 0x813fffff;
    regs[0x1b7] = 0x37d00000;
    if run(&regs, &mut check, Some(&reset)).err() != Some(Error::Invalid) {
        return TestResult::Fail("unreserved crossing VRAM accepted");
    }
    regs[0x1ad] = 0x800dff6f;
    regs[0x1b5] = 0x37fd0100;
    if run(&regs, &mut check, Some(&reset)).err() != Some(Error::Invalid) || resets.get() != 1 {
        return TestResult::Fail("crossing instruction window accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vram",
    raphael_inventory_reports_the_rejecting_firmware_window
);

fn raphael_vram_initializes_only_an_idle_display_aperture() -> TestResult {
    use crate::{
        amdgpu::{ChipInfo, Family, VramInfo, RAPHAEL},
        amdgpu_discovery::{IpBlock, HW_ID_DCN, HW_ID_GC, MAX_BASE_ADDRS},
    };
    const FIELDS: [u32; 3] = [0xf400, 0xf47f, 0x7b8];
    let mut regs = vec![0; 0x1700];
    regs[0x16fc] = FIELDS[0];
    regs[0x16e7] = FIELDS[2];
    let gpu = AmdGpu {
        fb_bar: mapping(256 * MIB),
        regs: MmioRegion {
            virt: regs.as_mut_ptr() as u64,
            len: regs.len() as u64 * 4,
            ..mapping(0)
        },
        chip: ChipInfo {
            vid: 0x1002,
            did: RAPHAEL,
            family: Family::Navi2,
            asic: "raphael",
            fw_name: "",
            fw_list: &[],
            revision: 0,
            rev_id: 0,
            mall_size: 0,
        },
        vram: VramInfo {
            base: BAR_BASE,
            size: 2048 * MIB,
            visible_size: 256 * MIB,
        },
        mode: None,
        backlight_percent: None,
        fw_loaded: false,
        gc_info: None,
        ip_blocks: [(HW_ID_DCN, 3, 1, 5), (HW_ID_GC, 10, 3, 6)]
            .map(|(hw_id, major, minor, revision)| IpBlock {
                hw_id,
                major,
                minor,
                revision,
                instance: 0,
                sub_revision: 0,
                variant: 0,
                base_addrs: [0; MAX_BASE_ADDRS],
                num_bases: 3,
            })
            .to_vec(),
        vbios: Some(crate::amdgpu_vbios::tests::with_image(bios())),
    };
    let cap = Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    // SAFETY: exclusive RAM-backed register fixture; no VRAM is dereferenced.
    let read = |boot| unsafe { Plan::read_optional(&gpu, &cap, boot, &[]) };
    regs[amdgpu_dmub::Regs::DCN314.cntl as usize] = 1 << 16;
    if read(None).err() != Some(Error::Busy) {
        return TestResult::Fail("reprogrammed aperture beneath active DMUB");
    }
    regs[amdgpu_dmub::Regs::DCN314.cntl as usize] = 0;
    let Ok(plan) = read(None) else {
        return TestResult::Fail("no VRAM on headless firmware boot");
    };
    if plan.gpu_base() != 0xf400000000
        || plan.vram_size() != 2048 * MIB
        || plan.visible_size() != 256 * MIB
        || regs[0x475..0x478] != [0; 3]
    {
        return TestResult::Fail("wrong MC geometry or read-only plan changed DCN");
    }
    // SAFETY: sole fixture owner; all mappings and client state remain stable.
    if unsafe { plan.into_display_pool(&cap) }.is_err() || regs[0x475..0x478] != FIELDS {
        return TestResult::Fail("idle DCN did not receive verified GMC framebuffer fields");
    }
    // Values read from Raphael's REGION4 after a Linux boot.
    regs[0x1a1] = ENABLE | 0xffff;
    regs[0x196] = 0x7fe00000;
    regs[0x197] = 0xf4;
    let Ok(plan) = read(None) else {
        return TestResult::Fail("firmware mailbox alias blocked takeover");
    };
    if !plan
        .protected()
        .iter()
        .any(|r| r.owner == Owner::Dmub && r.range == (0x7fe00000..0x7fe10000))
    {
        return TestResult::Fail("firmware mailbox alias left allocatable");
    }
    #[cfg(target_arch = "x86_64")]
    {
        let uma = u64::from(FIELDS[2]) << 24;
        let Ok(plan) = read(Some(uma + 16 * MIB..uma + 20 * MIB)) else {
            return TestResult::Fail("CPU UMA GOP framebuffer rejected");
        };
        if !plan.protected().iter().any(|r| {
            r.owner == Owner::BootFramebuffer
                && r.range.start <= 16 * MIB
                && r.range.end >= 20 * MIB
        }) {
            return TestResult::Fail("GOP UMA alias not retained");
        }
    }
    // Exercise the platform entry and actual reset registers, including the
    // restriction to a machine with no GOP or scanout client.
    let dcn = amdgpu_dmub::Regs::DCN314;
    regs[dcn.cntl as usize] = 1 << 16;
    regs[0x1a6] = 0x01000000;
    regs[0x1ae] = 0x810dff6f;
    regs[0x1b7] = 0x37fd0100;
    regs[0x1b8] = 8;
    // SAFETY: same exclusive RAM-backed register fixture and no device DMA.
    let replace =
        |boot, clients: &[Range<u64>]| unsafe { Plan::read_for_psp(&gpu, &cap, boot, clients) };
    let scanout = 0xf401000000..0xf401100000;
    if replace(Some(BAR_BASE..BAR_BASE + MIB), &[]).err() != Some(Error::Invalid)
        || replace(None, core::slice::from_ref(&scanout)).err() != Some(Error::Invalid)
        || regs[dcn.cntl as usize] != 1 << 16
    {
        return TestResult::Fail("reset a DMCUB supporting a live display");
    }
    if replace(None, &[]).is_err()
        || regs[dcn.cntl as usize] & (1 << 16) != 0
        || regs[dcn.cntl2.unwrap() as usize] & 1 == 0
        || regs[dcn.hub_reset as usize] & (1 << 8) == 0
        || regs[0x1ae] != 0x810dff6f
    {
        return TestResult::Fail("foreign stack was not held in verified reset for the PSP");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vram",
    raphael_vram_initializes_only_an_idle_display_aperture
);

fn vram_boot_loader_construction_does_not_modify_hardware() -> TestResult {
    use crate::amdgpu::{ChipInfo, Family};
    use crate::amdgpu_discovery::{IpBlock, HW_ID_DCN, HW_ID_MMHUB, MAX_BASE_ADDRS};
    use crate::amdgpu_dmub_boot::{Loader, State};
    if crate::amdgpu::is_probed() {
        return TestResult::Skip("requires no physical AMD GPU mailbox owner");
    }
    let mut vram = vec![0xa5u8; 16 * MIB as usize + 4095];
    let aligned = (vram.as_mut_ptr() as u64 + 4095) & !4095;
    let mut regs = registers();
    regs.resize(0x1700, 0);
    regs[0x1678] = regs[0x475];
    regs[0x15a7] = regs[0x477];
    // Phoenix reads FB geometry from MMHUB 3.0.1 BASE_IDX 1, not the GC
    // registers above: regMMMC_VM_FB_LOCATION_BASE 0x08ec and
    // regMMMC_VM_FB_OFFSET 0x08d7 (MMHUB bank base 0 here).
    regs[0x08ec] = regs[0x475];
    regs[0x08d7] = regs[0x477];
    regs[0xca] = 1 << 16; // DMCUB supported fuse
    let before = regs.clone();
    let gpu = AmdGpu {
        fb_bar: MmioRegion {
            virt: aligned,
            ..mapping(16 * MIB)
        },
        regs: MmioRegion {
            virt: regs.as_mut_ptr() as u64,
            len: regs.len() as u64 * 4,
            ..mapping(0)
        },
        chip: ChipInfo {
            vid: 0x1002,
            did: 0x1900,
            family: Family::Phoenix,
            asic: "phoenix",
            fw_name: "",
            fw_list: &[],
            revision: 0,
            rev_id: 0,
            mall_size: 0,
        },
        vram: crate::amdgpu::VramInfo {
            size: 128 * MIB,
            visible_size: 16 * MIB,
            base: BAR_BASE,
        },
        mode: None,
        backlight_percent: None,
        fw_loaded: false,
        ip_blocks: vec![
            IpBlock {
                hw_id: crate::amdgpu_discovery::HW_ID_GC,
                instance: 0,
                major: 11,
                minor: 0,
                revision: 1,
                sub_revision: 0,
                variant: 0,
                base_addrs: [0; MAX_BASE_ADDRS],
                num_bases: 1,
            },
            IpBlock {
                hw_id: HW_ID_MMHUB,
                instance: 0,
                major: 3,
                minor: 0,
                revision: 1,
                sub_revision: 0,
                variant: 0,
                base_addrs: [0; MAX_BASE_ADDRS],
                num_bases: 2,
            },
            IpBlock {
                hw_id: HW_ID_DCN,
                instance: 0,
                major: 3,
                minor: 1,
                revision: 4,
                sub_revision: 0,
                variant: 0,
                base_addrs: [0; MAX_BASE_ADDRS],
                num_bases: 3,
            },
        ],
        vbios: Some(crate::amdgpu_vbios::tests::with_image(bios())),
        // Synthetic fixture: no discovery blob, so no GC table.
        gc_info: None,
    };
    let firmware = crate::amdgpu_dmub::tests::fixture_firmware();
    let authority =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    // SAFETY: RAM-backed model owns the complete register/VRAM mappings. They
    // outlive the loader; only construction/drop run, never hardware boot.
    let loader = match unsafe {
        Loader::from_boot_memory(
            &gpu,
            authority,
            &firmware,
            BAR_BASE + MIB..BAR_BASE + 5 * MIB,
            &[],
        )
    } {
        Ok(loader) => loader,
        Err(_) => return TestResult::Fail("boot inventory did not construct a loader"),
    };
    if loader.state() != State::Prepared {
        return TestResult::Fail("constructor started firmware");
    }
    drop(loader);
    if regs != before || vram.iter().any(|byte| *byte != 0xa5) {
        return TestResult::Fail("construction/drop wrote registers or VRAM before boot");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vram",
    vram_boot_loader_construction_does_not_modify_hardware
);

fn navi48_vram_checks_gmc12_dcn4_and_training() -> TestResult {
    use crate::amdgpu::{ChipInfo, Family, VramInfo, NAVI48};
    use crate::amdgpu_discovery::{IpBlock, HW_ID_DCN, HW_ID_GC, HW_ID_MMHUB, MAX_BASE_ADDRS};
    let mut regs = vec![0; 0x2000];
    regs[0x1614] = (GPU_BASE >> 24) as u32;
    regs[0x1615] = ((GPU_BASE + (16 << 30)) >> 24) as u32 - 1;
    regs[0x15a7] = 0x80;
    regs[0x475] = regs[0x1614];
    regs[0x476] = regs[0x1615];
    regs[0x477] = regs[0x15a7];
    for pipe in 0..4 {
        regs[0x5f4 + pipe * 0xdc] = 1;
        // OTGn_OTG_CONTROL.OTG_MASTER_EN: every timing generator runs.
        regs[0x1b43 + pipe * 0x80] = 1;
    }
    regs[0x1a3] = (1 << 31) | 0x3fff;
    regs[0x19a] = (40 * MIB) as u32;
    regs[0x19b] = (GPU_BASE >> 32) as u32;
    let before = regs.clone();
    let mut gpu = AmdGpu {
        fb_bar: mapping(256 * MIB),
        regs: MmioRegion {
            virt: regs.as_mut_ptr() as u64,
            len: regs.len() as u64 * 4,
            ..mapping(0)
        },
        chip: ChipInfo {
            vid: 0x1002,
            did: NAVI48,
            family: Family::Navi4,
            asic: "navi48",
            fw_name: "",
            fw_list: &[],
            revision: 0,
            rev_id: 0,
            mall_size: 0,
        },
        vram: VramInfo {
            base: BAR_BASE,
            size: 16 << 30,
            visible_size: 256 * MIB,
        },
        mode: None,
        backlight_percent: None,
        fw_loaded: false,
        gc_info: None,
        ip_blocks: [
            (HW_ID_GC, 12, 0, 1),
            (HW_ID_DCN, 4, 1, 0),
            (HW_ID_MMHUB, 4, 1, 0),
        ]
        .iter()
        .map(|&(hw_id, major, minor, revision)| IpBlock {
            hw_id,
            instance: 0,
            major,
            minor,
            revision,
            sub_revision: 0,
            variant: 0,
            base_addrs: {
                let mut bases = [0; MAX_BASE_ADDRS];
                if hw_id == HW_ID_MMHUB {
                    bases[0] = 0x1000;
                }
                bases
            },
            num_bases: 3,
        })
        .collect(),
        vbios: Some(crate::amdgpu_vbios::tests::with_image(bios())),
    };
    let cap = Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    // SAFETY: owned RAM registers; BAR0 is never dereferenced by inventory.
    if unsafe { Plan::read_navi48(&gpu, &cap, None, &[]) }.is_err() || regs != before {
        return TestResult::Fail("GMC12/DCN4 inventory modified hardware or rejected a valid map");
    }
    for reg in [0x1624, 0x1633, 0x1564, 0x1573] {
        regs[reg] = 1;
        // SAFETY: private RAM model; an active inherited VM must prevent allocation.
        if unsafe { Plan::read_navi48(&gpu, &cap, None, &[]) }.err() != Some(Error::Busy) {
            return TestResult::Fail("live GFXHUB/MMHUB context admitted into boot pool");
        }
        regs[reg] = 0;
    }
    // The final cursor must be excluded even when caller supplies no clients.
    regs[0x90d] = 1 | (2 << 8);
    regs[0x90e] = 24 * MIB as u32;
    regs[0x90f] = 2;
    regs[0x910] = (64 << 16) | 64;
    // SAFETY: same read-only fixture; no BAR0 dereference occurs.
    let plan = unsafe { Plan::read_navi48(&gpu, &cap, None, &[]) }.unwrap();
    if !plan
        .protected()
        .iter()
        .any(|r| r.owner == Owner::Dmub && r.range == (40 * MIB..40 * MIB + 0x4000))
    {
        return TestResult::Fail("DCN4 Region6 shared state was not reserved");
    }
    if !plan
        .protected()
        .iter()
        .any(|r| r.range == (24 * MIB..24 * MIB + 16384))
    {
        return TestResult::Fail("inherited fourth-pipe cursor omitted from automatic exclusions");
    }
    regs[0x90d] = 0;
    // DCN4 has 16-bit viewport-start/pitch fields, but 14-bit dimensions.
    // Truncating these to DCN3 widths would under-reserve an inherited surface.
    regs[0x5f4] = 0;
    regs[0x5e5] = 8;
    regs[0x5e9] = 0x4000 << 16;
    regs[0x5eb] = (1 << 16) | 1;
    regs[0x607] = 0xffff;
    regs[0x60a] = (32 * MIB) as u32;
    regs[0x60b] = (GPU_BASE >> 32) as u32;
    // SAFETY: read-only, array-backed register model.
    let plan = unsafe { Plan::read_navi48(&gpu, &cap, None, &[]) }.unwrap();
    let end = 32 * MIB + 65536 * 16385 * 4;
    if !plan.protected().iter().any(|r| r.range == (32 * MIB..end)) {
        return TestResult::Fail("DCN4 pitch/start truncated to DCN3 field widths");
    }
    regs[0x5f4] = 1;
    regs[0x477] += 1;
    // SAFETY: same RAM-only read fixture.
    if unsafe { Plan::read_navi48(&gpu, &cap, None, &[]) }.err() != Some(Error::Invalid) {
        return TestResult::Fail("inconsistent GMC/DCN translation accepted");
    }
    regs[0x477] -= 1;
    gpu.vram.size -= 16 * MIB;
    // SAFETY: same RAM-only read fixture.
    if unsafe { Plan::read_navi48(&gpu, &cap, None, &[]) }.err() != Some(Error::Invalid) {
        return TestResult::Fail("GMC aperture not checked against physical memory");
    }
    cap.revoke();
    gpu.regs.virt = 0;
    // SAFETY: revoked authority must reject before dereferencing null MMIO.
    if unsafe { Plan::read_navi48(&gpu, &cap, None, &[]) }.err() != Some(Error::Revoked) {
        return TestResult::Fail("Navi48 inventory bypassed capability invocation");
    }
    TestResult::Pass
}
fn navi31_vram_checks_gmc11_dcn32_and_training() -> TestResult {
    use crate::amdgpu::{ChipInfo, Family, VramInfo, NAVI31};
    use crate::amdgpu_discovery::{IpBlock, HW_ID_DCN, HW_ID_GC, HW_ID_MMHUB, MAX_BASE_ADDRS};
    let mut regs = vec![0; 0x2000];
    regs[0x1678] = (GPU_BASE >> 24) as u32;
    regs[0x1679] = ((GPU_BASE + (16 << 30)) >> 24) as u32 - 1;
    regs[0x15a7] = 0x80;
    // DCN 3.2.0 copies the same triplet at 0x475..0x477.
    regs[0x475] = regs[0x1678];
    regs[0x476] = regs[0x1679];
    regs[0x477] = regs[0x15a7];
    for pipe in 0..4 {
        // DCN 3.1.4 window: HUBP blank at 0x05f3, OTG_CONTROL at 0x1b41.
        regs[0x05f3 + pipe * 0xdc] = 1;
        regs[0x1b41 + pipe * 0x80] = 1;
    }
    // Region5 alias to the DMUB image: offset 40 MiB, 16 KiB shared state.
    // (Region6 is RDNA4-only; Navi31 must not enable it.)
    regs[0x1a2] = (1 << 31) | 0x3fff;
    regs[0x198] = (40 * MIB) as u32;
    regs[0x199] = (GPU_BASE >> 32) as u32;
    let before = regs.clone();
    let mut gpu = AmdGpu {
        fb_bar: mapping(256 * MIB),
        regs: MmioRegion {
            virt: regs.as_mut_ptr() as u64,
            len: regs.len() as u64 * 4,
            ..mapping(0)
        },
        chip: ChipInfo {
            vid: 0x1002,
            did: NAVI31,
            family: Family::Navi3,
            asic: "navi31",
            fw_name: "",
            fw_list: &[],
            revision: 0,
            rev_id: 0,
            mall_size: 0,
        },
        vram: VramInfo {
            base: BAR_BASE,
            size: 16 << 30,
            visible_size: 256 * MIB,
        },
        mode: None,
        backlight_percent: None,
        fw_loaded: false,
        gc_info: None,
        ip_blocks: [
            (HW_ID_GC, 11, 0, 0),
            (HW_ID_DCN, 3, 2, 0),
            (HW_ID_MMHUB, 3, 0, 0),
        ]
        .iter()
        .map(|&(hw_id, major, minor, revision)| IpBlock {
            hw_id,
            instance: 0,
            major,
            minor,
            revision,
            sub_revision: 0,
            variant: 0,
            base_addrs: {
                let mut bases = [0; MAX_BASE_ADDRS];
                if hw_id == HW_ID_MMHUB {
                    bases[0] = 0x1000;
                }
                bases
            },
            num_bases: 3,
        })
        .collect(),
        vbios: Some(crate::amdgpu_vbios::tests::with_image(bios())),
    };
    let cap = Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    // SAFETY: owned RAM registers; BAR0 is never dereferenced by inventory.
    if unsafe { Plan::read_navi31(&gpu, &cap, None, &[]) }.is_err() || regs != before {
        return TestResult::Fail("GMC11/DCN32 inventory modified hardware or rejected a valid map");
    }
    // A live VM context in either hub is inherited state, not a free pool:
    // GFX 0x1688..0x1697 at base 0, MMHUB 0x0740..0x074f at base 0x1000 dwords.
    for reg in [0x1688, 0x1697, 0x1740, 0x174f] {
        regs[reg] = 1;
        // SAFETY: private RAM model; an active inherited VM must prevent allocation.
        if unsafe { Plan::read_navi31(&gpu, &cap, None, &[]) }.err() != Some(Error::Busy) {
            return TestResult::Fail("Navi31 plan accepted a live VM context");
        }
        regs[reg] = 0;
    }
    // The GMC and DCN triplets must agree, and the bar must cover the plan.
    regs[0x477] += 1;
    // SAFETY: same RAM-only read fixture.
    if unsafe { Plan::read_navi31(&gpu, &cap, None, &[]) }.err() != Some(Error::Invalid) {
        return TestResult::Fail("Navi31 plan accepted mismatched FB geometry");
    }
    regs[0x477] -= 1;
    // The size comes from RCC_CONFIG_MEMSIZE, not FB_LOCATION_TOP: Linux
    // amdgpu_gmc_vram_location derives fb_end = fb_start + mc_vram_size - 1
    // and never consults FB TOP, so a MEMSIZE smaller than the FB triplet's
    // implied aperture is accepted with a MEMSIZE-sized plan, exactly as
    // the Navi22 sibling test documents for the same arm.
    gpu.vram.size = 8 << 30;
    // SAFETY: same RAM-only read fixture.
    match unsafe { Plan::read_navi31(&gpu, &cap, None, &[]) } {
        Ok(plan) if plan.vram_size() == 8 << 30 => {}
        _ => return TestResult::Fail("8 GiB VRAM not inventoried from MEMSIZE"),
    }
    gpu.vram.size = 16 << 30;
    // A fourth-pipe cursor is a protected client, not a free page. DCN 3.1.4
    // window: cursor_control 0x0678, address 0x0679, size 0x067b; pipe 3
    // strides by 3 * 0xdc.
    regs[0x090c] = 1 | (2 << 8);
    regs[0x090d] = (24 * MIB) as u32;
    regs[0x090e] = (GPU_BASE >> 32) as u32;
    regs[0x090f] = (64 << 16) | 64;
    // SAFETY: same RAM-only read fixture.
    let plan = match unsafe { Plan::read_navi31(&gpu, &cap, None, &[]) } {
        Ok(plan) => plan,
        Err(_) => return TestResult::Fail("Navi31 plan rejected a live cursor"),
    };
    if !plan
        .protected()
        .iter()
        .any(|r| r.range == (24 * MIB..24 * MIB + 16384))
    {
        return TestResult::Fail("Navi31 plan dropped the fourth-pipe cursor");
    }
    // A live surface on pipe 0 is protected at its 14-bit viewport pitch:
    // 4097-byte pitch, 100 rows, 4 bytes per pixel.
    regs[0x05f3] = 0;
    regs[0x05e5] = 8;
    regs[0x05e7] = 0;
    regs[0x05e9] = 0;
    regs[0x05ea] = (100 << 16) | 1920;
    regs[0x0607] = 0x1000;
    regs[0x0609] = 0;
    regs[0x060a] = (32 * MIB) as u32;
    regs[0x060b] = (GPU_BASE >> 32) as u32;
    regs[0x060e] = 0;
    regs[0x060f] = 0;
    regs[0x061a] = 0;
    regs[0x0621] = 0;
    regs[0x0622] = 0;
    regs[0x0625] = 0;
    regs[0x0626] = 0;
    // SAFETY: same RAM-only read fixture.
    let plan = match unsafe { Plan::read_navi31(&gpu, &cap, None, &[]) } {
        Ok(plan) => plan,
        Err(_) => return TestResult::Fail("Navi31 plan rejected a live surface"),
    };
    let size = 0x1001u64 * 100 * 4;
    if !plan
        .protected()
        .iter()
        .any(|r| r.range == (32 * MIB..32 * MIB + size))
    {
        return TestResult::Fail("Navi31 plan mismeasured the pipe-0 surface");
    }
    if !plan
        .protected()
        .iter()
        .any(|r| r.owner == Owner::Dmub && r.range == (40 * MIB..40 * MIB + 0x4000))
    {
        return TestResult::Fail("Navi31 plan misplaced the DMUB Region5 window");
    }
    // Revoked authority refuses the plan before any register is read.
    cap.revoke();
    // SAFETY: revoked authority must reject before dereferencing MMIO.
    if unsafe { Plan::read_navi31(&gpu, &cap, None, &[]) }.err() != Some(Error::Revoked) {
        return TestResult::Fail("Navi31 inventory bypassed capability invocation");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vram",
    navi31_vram_checks_gmc11_dcn32_and_training
);

/// Each Navi3 die carries its own GC framebuffer triplet: Navi31/33 at
/// 0x1678/0x1679 (GC 11.0.0/11.0.2), Navi32 at 0x1688/0x1689 (GC 11.0.3,
/// whose whole GCMC block sits 0x10 higher). A die driven with another
/// die's triplet must fail closed.
fn navi31_vram_per_die_fb_triplets() -> TestResult {
    use crate::amdgpu::{ChipInfo, Family, VramInfo, NAVI31};
    use crate::amdgpu_discovery::{IpBlock, HW_ID_DCN, HW_ID_GC, HW_ID_MMHUB, MAX_BASE_ADDRS};
    // DIDs from the KNOWN_DEVICES table (`amdgpu.rs`: Navi32 0x747E,
    // Navi33 0x7480).
    for (did, asic, gc, triplet) in [
        (NAVI31, "navi31", (11u8, 0u8, 0u8), (0x1678u32, 0x1679u32)),
        (
            0x747Eu16,
            "navi32",
            (11u8, 0u8, 3u8),
            (0x1688u32, 0x1689u32),
        ),
        (
            0x7480u16,
            "navi33",
            (11u8, 0u8, 2u8),
            (0x1678u32, 0x1679u32),
        ),
    ] {
        let mut regs = vec![0; 0x2000];
        regs[triplet.0 as usize] = (GPU_BASE >> 24) as u32;
        regs[triplet.1 as usize] = ((GPU_BASE + (16 << 30)) >> 24) as u32 - 1;
        regs[0x15a7] = 0x80;
        regs[0x475] = regs[triplet.0 as usize];
        regs[0x476] = regs[triplet.1 as usize];
        regs[0x477] = regs[0x15a7];
        for pipe in 0..4 {
            regs[0x05f3 + pipe * 0xdc] = 1;
            regs[0x1b41 + pipe * 0x80] = 1;
        }
        let gpu = AmdGpu {
            fb_bar: mapping(256 * MIB),
            regs: MmioRegion {
                virt: regs.as_mut_ptr() as u64,
                len: regs.len() as u64 * 4,
                ..mapping(0)
            },
            chip: ChipInfo {
                vid: 0x1002,
                did,
                family: Family::Navi3,
                asic,
                fw_name: "",
                fw_list: &[],
                revision: 0,
                rev_id: 0,
                mall_size: 0,
            },
            vram: VramInfo {
                base: BAR_BASE,
                size: 16 << 30,
                visible_size: 256 * MIB,
            },
            mode: None,
            backlight_percent: None,
            fw_loaded: false,
            gc_info: None,
            ip_blocks: [
                (HW_ID_GC, gc.0, gc.1, gc.2),
                (HW_ID_DCN, 3, 2, 0),
                (HW_ID_MMHUB, 3, 0, 0),
            ]
            .iter()
            .map(|&(hw_id, major, minor, revision)| IpBlock {
                hw_id,
                instance: 0,
                major,
                minor,
                revision,
                sub_revision: 0,
                variant: 0,
                base_addrs: {
                    let mut bases = [0; MAX_BASE_ADDRS];
                    if hw_id == HW_ID_MMHUB {
                        bases[0] = 0x1000;
                    }
                    bases
                },
                num_bases: 3,
            })
            .collect(),
            vbios: Some(crate::amdgpu_vbios::tests::with_image(bios())),
        };
        let cap =
            Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
        // SAFETY: owned RAM registers; BAR0 is never dereferenced by inventory.
        if unsafe { Plan::read_navi31(&gpu, &cap, None, &[]) }.is_err() {
            return TestResult::Fail("Navi3 die rejected its own framebuffer triplet");
        }
    }
    // Navi32 driven with the Navi31 triplet: the GC bank reads zeros at
    // 0x1688/0x1689 while DCN reports the Navi31 geometry.
    let mut regs = vec![0; 0x2000];
    regs[0x1678] = (GPU_BASE >> 24) as u32;
    regs[0x1679] = ((GPU_BASE + (16 << 30)) >> 24) as u32 - 1;
    regs[0x15a7] = 0x80;
    regs[0x475] = regs[0x1678];
    regs[0x476] = regs[0x1679];
    regs[0x477] = regs[0x15a7];
    for pipe in 0..4 {
        regs[0x05f3 + pipe * 0xdc] = 1;
        regs[0x1b41 + pipe * 0x80] = 1;
    }
    let gpu = AmdGpu {
        fb_bar: mapping(256 * MIB),
        regs: MmioRegion {
            virt: regs.as_mut_ptr() as u64,
            len: regs.len() as u64 * 4,
            ..mapping(0)
        },
        chip: ChipInfo {
            vid: 0x1002,
            did: 0x747E,
            family: Family::Navi3,
            asic: "navi32",
            fw_name: "",
            fw_list: &[],
            revision: 0,
            rev_id: 0,
            mall_size: 0,
        },
        vram: VramInfo {
            base: BAR_BASE,
            size: 16 << 30,
            visible_size: 256 * MIB,
        },
        mode: None,
        backlight_percent: None,
        fw_loaded: false,
        gc_info: None,
        ip_blocks: [
            (HW_ID_GC, 11, 0, 3),
            (HW_ID_DCN, 3, 2, 0),
            (HW_ID_MMHUB, 3, 0, 0),
        ]
        .iter()
        .map(|&(hw_id, major, minor, revision)| IpBlock {
            hw_id,
            instance: 0,
            major,
            minor,
            revision,
            sub_revision: 0,
            variant: 0,
            base_addrs: {
                let mut bases = [0; MAX_BASE_ADDRS];
                if hw_id == HW_ID_MMHUB {
                    bases[0] = 0x1000;
                }
                bases
            },
            num_bases: 3,
        })
        .collect(),
        vbios: Some(crate::amdgpu_vbios::tests::with_image(bios())),
    };
    let cap = Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    // SAFETY: same RAM-only read fixture.
    if unsafe { Plan::read_navi31(&gpu, &cap, None, &[]) }.err() != Some(Error::Invalid) {
        return TestResult::Fail("Navi32 accepted the Navi31 framebuffer triplet");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/vram", navi31_vram_per_die_fb_triplets);

kernel_test_in!(
    "drivers/gpu/vram",
    navi48_vram_checks_gmc12_dcn4_and_training
);
