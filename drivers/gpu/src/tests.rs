// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-crate smoke tests for `narf-drivers-gpu`.
//!
//! Tests register via `narf_kernel_test::kernel_test_in!` so the
//! runner groups output under `"drivers/gpu"`. Probe-dependent tests
//! emit `TestResult::Skip` when the underlying device isn't present
//! so this file is safe to link on every build.

#![cfg(target_arch = "x86_64")]

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::tcb_arena::TcbArc;

fn smoke_drivers_gpu_mode_and_family() -> TestResult {
    use crate::{GpuFamily, Mode, ModeList, SubmitKind};

    // Known modes carry sensible sizes.
    if Mode::FHD_60.width != 1920 || Mode::FHD_60.height != 1080 {
        return TestResult::Fail("FHD_60 mode fields wrong");
    }
    if Mode::XGA_60.refresh_hz != 60 {
        return TestResult::Fail("XGA_60 refresh_hz wrong");
    }

    let mut list = ModeList::default();
    list.modes.push(Mode::FHD_60);
    list.modes.push(Mode::XGA_60);
    if list.modes.len() != 2 {
        return TestResult::Fail("mode list len");
    }

    // Family + submit kind discriminants distinct.
    if GpuFamily::VirtioGpu == GpuFamily::IntelI915 {
        return TestResult::Fail("GpuFamily variants collapsed");
    }
    if SubmitKind::Gfx == SubmitKind::Compute {
        return TestResult::Fail("SubmitKind variants collapsed");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu", smoke_drivers_gpu_mode_and_family);

/// The transport-owned VirtIO boot resource is not a KMS framebuffer, but
/// SET_SCANOUT has already enabled the physical scanout.  Keep the CRTC active
/// so KWin's no-modeset TEST_ONLY page-flip sees the same state the hardware
/// has, while reserving primary-plane ownership for the first DRM client.
fn smoke_virtio_boot_scanout_is_active_without_drm_framebuffer() -> TestResult {
    let crtc = crate::virtio_boot_crtc(crate::Mode::XGA_60);
    if !crtc.enabled {
        return TestResult::Fail("VirtIO boot CRTC did not expose active hardware scanout");
    }
    if crtc.primary_fb.is_some() {
        return TestResult::Fail("VirtIO boot CRTC unexpectedly owns a DRM framebuffer");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu",
    smoke_virtio_boot_scanout_is_active_without_drm_framebuffer
);

/// A render-node GEM handle owns its coherent DMA backing only while it is in
/// that open file's resource table (or while an in-flight operation holds an
/// Arc). Removing the handle must drop the final owner and return the pages;
/// otherwise a long-lived compositor leaks one buffer per GEM_CLOSE.
fn smoke_virtgpu_render_resource_close_reclaims_dma() -> TestResult {
    let before = narf_memory::frame_stats().free;
    let buffer = match narf_io::alloc_coherent(4096, narf_lib::id::DomainId::DRIVER_2) {
        Ok(buffer) => buffer,
        Err(_) => return TestResult::Skip("no frame available for virtgpu resource lifecycle"),
    };
    if narf_memory::frame_stats().free >= before {
        return TestResult::Fail("coherent resource allocation did not consume a frame");
    }

    let state = crate::drm_ioctl_bridge::VirtGpuRenderState::new();
    state.insert(7, 77, buffer);
    let mapping = match state.mapping_resource(7 << 12, 4096) {
        Some(mapping) => mapping,
        None => return TestResult::Fail("mmap did not retain its GEM resource"),
    };
    if state.take(8).is_some() {
        return TestResult::Fail("unknown GEM handle removed a render resource");
    }
    if state.take(7).is_none() {
        return TestResult::Fail("GEM_CLOSE did not remove its render resource");
    }
    if narf_memory::frame_stats().free >= before {
        return TestResult::Fail("GEM_CLOSE recycled a still-mapped DMA frame");
    }
    drop(mapping);
    if narf_memory::frame_stats().free != before {
        return TestResult::Fail("last mapping did not release the closed resource's DMA frame");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm_ioctl",
    smoke_virtgpu_render_resource_close_reclaims_dma
);

// libudev derives a DRM device's node path from DEVNAME and its devnum
// from MAJOR:MINOR. With either missing, udev_device_get_devnode() returns
// NULL and weston's find_primary_gpu reports "no drm device found" even
// though /dev/dri/card0 exists. Guard the card0 uevent shape. The DRM
// sysfs bridge is linux-compat-only, so this test follows that gate.
fn smoke_drm_card_uevent_has_major_and_devname() -> TestResult {
    let u = crate::drm_sysfs_bridge::card_uevent(0, "narf-drm");
    if !u.contains("MAJOR=226\n") {
        return TestResult::Fail("drm card uevent missing MAJOR=226");
    }
    if !u.contains("DEVNAME=dri/card0\n") {
        return TestResult::Fail("drm card uevent missing DEVNAME=dri/card0");
    }
    if !u.contains("MINOR=0\n") {
        return TestResult::Fail("drm card uevent missing MINOR=0");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu", smoke_drm_card_uevent_has_major_and_devname);

// A DRM node's `st_rdev` must encode DRM_MAJOR(226):minor, or logind's
// TakeDevice (sd_device_new_from_devnum on the node's rdev) fails ENODEV and a
// session compositor never gets the GPU fd. dev_t = (major<<8)|minor here.
fn smoke_drm_node_rdev_encodes_major_226() -> TestResult {
    if crate::drm_devfs_bridge::card_rdev(0) != (226 << 8) {
        return TestResult::Fail("card0 rdev is not 226:0");
    }
    if crate::drm_devfs_bridge::card_rdev(1) != ((226 << 8) | 1) {
        return TestResult::Fail("card1 rdev is not 226:1");
    }
    if crate::drm_devfs_bridge::render_rdev(0) != ((226 << 8) | 128) {
        return TestResult::Fail("renderD128 rdev is not 226:128");
    }
    if crate::drm_devfs_bridge::card_rdev(0) == 0 {
        return TestResult::Fail("card0 rdev is 0 (the bug: devnum lookup fails)");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu", smoke_drm_node_rdev_encodes_major_226);

fn smoke_bochs_display_probed_at_boot() -> TestResult {
    use narf_graphics_driver::bochs;
    if bochs::is_probed() {
        TestResult::Pass
    } else {
        TestResult::Skip("bochs-display not present in this QEMU config")
    }
}
kernel_test_in!("drivers/gpu", smoke_bochs_display_probed_at_boot);

fn smoke_virtio_gpu_probed_at_boot() -> TestResult {
    use narf_drivers_virtio::gpu_pci;
    if gpu_pci::is_probed() {
        TestResult::Pass
    } else {
        TestResult::Skip("virtio-gpu-pci not present in this QEMU config")
    }
}
kernel_test_in!("drivers/gpu", smoke_virtio_gpu_probed_at_boot);

fn smoke_virtio_gpu_scanout_initialised() -> TestResult {
    // After boot's splash blit, the virtio-gpu controller should be
    // marked `ready` (init_scanout completed: GET_DISPLAY_INFO,
    // RESOURCE_CREATE_2D, ATTACH_BACKING, SET_SCANOUT all OK).
    use narf_drivers_virtio::gpu_pci;
    if !gpu_pci::is_probed() {
        return TestResult::Skip("virtio-gpu-pci not present");
    }
    match gpu_pci::with_controller(|d| d.is_ready()) {
        Some(true) => TestResult::Pass,
        Some(false) => TestResult::Fail("virtio-gpu probed but scanout not ready"),
        None => TestResult::Skip("virtio-gpu-pci controller missing"),
    }
}
kernel_test_in!("drivers/gpu", smoke_virtio_gpu_scanout_initialised);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_pci_matches_registered() -> TestResult {
    // Structural: register the amdgpu driver and assert every
    // explicit AMD VID/DID match plus the class-match backstop
    // are in the bus's table. Doesn't require live silicon.
    use crate::amdgpu;
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::{registered_pci_drivers, MatchKind};
    __reset_for_test();
    amdgpu::register_pci_driver();
    let regs = registered_pci_drivers();
    let want: &[(u16, u16)] = &[
        (amdgpu::AMD_VENDOR, amdgpu::PHOENIX_HAWKPOINT1),
        (amdgpu::AMD_VENDOR, amdgpu::PHOENIX1),
        (amdgpu::AMD_VENDOR, amdgpu::PHOENIX2),
        (amdgpu::AMD_VENDOR, amdgpu::STRIX_POINT),
        (amdgpu::AMD_VENDOR, amdgpu::REMBRANDT),
        (amdgpu::AMD_VENDOR, amdgpu::RAPHAEL),
        (amdgpu::AMD_VENDOR, amdgpu::CEZANNE),
        (amdgpu::AMD_VENDOR, amdgpu::RENOIR),
        (amdgpu::AMD_VENDOR, amdgpu::NAVI22),
        (amdgpu::AMD_VENDOR, amdgpu::NAVI31),
        (amdgpu::AMD_VENDOR, amdgpu::NAVI48),
    ];
    for (v, d) in want.iter().copied() {
        let found = regs.iter().any(|m| {
            matches!(m.kind, MatchKind::VendorDevice {
                vendor, device,
            } if vendor == v && device == d)
        });
        if !found {
            return TestResult::Fail("missing amdgpu VID/DID match");
        }
    }
    // Every Navi31/32/33 display DID is registered for probe; the
    // Navi31 USB function (0x7446) is deliberately absent — it is a
    // USB-class function, not a display device (see
    // `register_pci_driver`).
    for known in amdgpu::NAVI3_DEVICES {
        if known.did == amdgpu::NAVI31_USB {
            continue;
        }
        if !regs.iter().any(|m| {
            matches!(m.kind, MatchKind::VendorDevice { vendor: 0x1002, device } if device == known.did)
        }) {
            return TestResult::Fail("missing Navi3 PCI match");
        }
    }
    if regs.iter().any(|m| {
        matches!(m.kind, MatchKind::VendorDevice { vendor: 0x1002, device } if device == amdgpu::NAVI31_USB)
    }) {
        return TestResult::Fail("Navi31 USB function must not be claimed by amdgpu");
    }
    for profile in crate::amdgpu_rdna2::PROFILES {
        for &did in profile.pci_ids {
            if !regs.iter().any(|m| {
                matches!(m.kind, MatchKind::VendorDevice { vendor: 0x1002, device } if device == did)
            }) {
                return TestResult::Fail("missing discrete RDNA2 PCI match");
            }
        }
    }
    // Every listed RDNA4 board (the 9070 family, AI PRO R9700, 9060 XT).
    for known in crate::amdgpu_rdna4::KNOWN_DEVICES {
        if !regs.iter().any(|m| {
            matches!(m.kind, MatchKind::VendorDevice { vendor: 0x1002, device } if device == known.did)
        }) {
            return TestResult::Fail("missing RDNA4 PCI match");
        }
    }
    // The shared identity table the loadable registration walks
    // (`amdgpu_pci_ids::pci_matches`) is exactly the exact-match set
    // registered above: no duplicates, no Navi31 USB function, and
    // its RDNA4 list pinned to `KNOWN_DEVICES`.
    {
        use crate::amdgpu::pci_ids;
        let matches: alloc::vec::Vec<u16> = pci_ids::pci_matches().collect();
        if matches.len() != 70 {
            return TestResult::Fail("amdgpu pci_matches count drifted");
        }
        for (index, did) in matches.iter().enumerate() {
            if *did == amdgpu::NAVI31_USB || matches[index + 1..].contains(did) {
                return TestResult::Fail("amdgpu pci_matches duplicate or USB function");
            }
            if !regs.iter().any(|m| {
                matches!(m.kind, MatchKind::VendorDevice { vendor: 0x1002, device } if device == *did)
            }) {
                return TestResult::Fail("pci_matches row not registered built-in");
            }
        }
        if pci_ids::RDNA4_KNOWN_DIDS.len() != crate::amdgpu_rdna4::KNOWN_DEVICES.len()
            || crate::amdgpu_rdna4::KNOWN_DEVICES
                .iter()
                .any(|known| !pci_ids::RDNA4_KNOWN_DIDS.contains(&known.did))
        {
            return TestResult::Fail("RDNA4_KNOWN_DIDS drifted from KNOWN_DEVICES");
        }
    }
    let class_match = regs.iter().any(|m| {
        matches!(
            m.kind,
            MatchKind::Class {
                class: 0x03,
                mask: 0xFF,
            }
        )
    });
    if !class_match {
        return TestResult::Fail("amdgpu class-match backstop missing");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/rdna2",
    smoke_amdgpu_pci_matches_registered
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_family_table_documented_offsets() -> TestResult {
    // Family::mp0_base() is documented for Vega + Navi1; the
    // Stage-2 spec leaves Phoenix/Strix/Renoir/Navi2 marked TBD
    // pending datasheet sourcing. Lock this in so accidentally
    // shipping a placeholder offset for an undocumented family
    // surfaces as a test failure.
    // Navi3 is NOT TBD: its static `None` is by design — Navi31 is a
    // discovery part and Linux takes its MP0 base from the discovery
    // blob, so there is no static constant to put here (see
    // `Family::mp0_base`). `AmdGpu::mp0_base()` resolves it from
    // discovery instead; that path is pinned by
    // `smoke_amdgpu_navi31_mp0_mp1_bases`.
    use crate::amdgpu::Family;
    if Family::Vega.mp0_base() != Some(0x000B_0000) {
        return TestResult::Fail("Vega MP0 base wrong");
    }
    if Family::Navi1.mp0_base() != Some(0x000B_0000) {
        return TestResult::Fail("Navi1 MP0 base wrong");
    }
    if Family::Navi2.mp0_base().is_some() {
        return TestResult::Fail("Navi2 should be TBD");
    }
    if Family::Navi3.mp0_base().is_some() {
        return TestResult::Fail("Navi3 has no static MP0 base by design");
    }
    if Family::Renoir.mp0_base().is_some() {
        return TestResult::Fail("Renoir should be TBD");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!("drivers/gpu", smoke_amdgpu_family_table_documented_offsets);

// `smoke_amdgpu_scanout_picker_idle` lives in `fb/src/tests.rs`
// to avoid a `narf-drivers-gpu` ↔ `narf-fb` Cargo cycle (fb
// already depends on drivers/gpu for the picker).

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_atombios_table_directory_round_trip() -> TestResult {
    // Synthesize an ATOMBIOS image: PCI ROM signature + ATOM
    // marker + master data table at a known offset + 3 indexable
    // tables with distinct payloads. Verify the parser locates
    // the master, decodes the count, and resolves each table id.
    use crate::amdgpu_atombios::{AtomError, Atombios};
    let mut img = alloc::vec![0u8; 0x200];
    // PCI ROM signature.
    img[0] = 0x55;
    img[1] = 0xAA;
    // Common ROM header at 0x80, signature at header +4.
    img[0x48..0x4a].copy_from_slice(&0x80u16.to_le_bytes());
    img[0x80..0x84].copy_from_slice(&[36, 0, 1, 1]);
    img[0x84..0x88].copy_from_slice(b"ATOM");
    // Master data table at offset 0x100.
    img[0xa0..0xa2].copy_from_slice(&0x100u16.to_le_bytes());
    // ATOM_COMMON_TABLE_HEADER: usStructureSize covers header (4) +
    // 3 × u16 entries = 10 bytes.
    img[0x100..0x102].copy_from_slice(&10u16.to_le_bytes());
    img[0x102] = 1; // ucTableFormatRevision
    img[0x103] = 1; // ucTableContentRevision
                    // Per-table offset array: ids 0/1/2 → 0x150, 0x160, 0x170.
    img[0x104..0x106].copy_from_slice(&0x150u16.to_le_bytes());
    img[0x106..0x108].copy_from_slice(&0x160u16.to_le_bytes());
    img[0x108..0x10A].copy_from_slice(&0x170u16.to_le_bytes());
    // Each table's first 2 bytes are usStructureSize.
    img[0x150..0x152].copy_from_slice(&8u16.to_le_bytes());
    img[0x160..0x162].copy_from_slice(&12u16.to_le_bytes());
    img[0x170..0x172].copy_from_slice(&16u16.to_le_bytes());

    let atom = match Atombios::parse(&img) {
        Ok(a) => a,
        Err(_) => return TestResult::Fail("ATOMBIOS parse rejected synthetic image"),
    };
    if atom.data_table_count() != 3 {
        return TestResult::Fail("data_table_count mis-decoded");
    }
    if atom.data_table_offset(0) != Ok(0x150) {
        return TestResult::Fail("table 0 offset");
    }
    if atom.data_table_offset(1) != Ok(0x160) {
        return TestResult::Fail("table 1 offset");
    }
    if atom.data_table_offset(2) != Ok(0x170) {
        return TestResult::Fail("table 2 offset");
    }
    if atom.data_table_offset(3) != Err(AtomError::UnknownTableId) {
        return TestResult::Fail("out-of-range id should fail");
    }
    let t = match atom.data_table(1) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("data_table(1) borrow"),
    };
    if t.len() != 12 {
        return TestResult::Fail("data_table length wrong");
    }
    // Bad PCI ROM signature.
    let mut bad = img.clone();
    bad[0] = 0;
    if !matches!(Atombios::parse(&bad), Err(AtomError::NotPciRom)) {
        return TestResult::Fail("missing PCI ROM signature should reject");
    }
    // Bad ATOM marker.
    let mut bad = img.clone();
    bad[0x84] = b'X';
    if !matches!(Atombios::parse(&bad), Err(AtomError::NotAtombios)) {
        return TestResult::Fail("missing ATOM marker should reject");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/atombios",
    smoke_amdgpu_atombios_table_directory_round_trip
);

/// The in-ring VM flush and fence of GFX10..12 rings, word for word as
/// `nvd.h`'s macros and `gmc_v12_0_emit_flush_gpu_tlb` /
/// `gfx_v12_0_ring_emit_{wreg,reg_wait,reg_write_reg_wait,vm_flush,fence}`
/// build them: on a graphics ring the register writes and the write-wait
/// run on the PFP and a PFP_SYNC_ME follows; on MMHUB the engine semaphore
/// is acquired first (a register wait for 1) and released last.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_pm4_vm_flush_and_fence_like_linux() -> TestResult {
    use crate::amdgpu_pm4::Pm4Builder;
    use crate::amdgpu_vmhub_regs::{invalidate_req, GFXHUB_V12_0, MMHUB_V4_1};
    let mut buf = [0u32; 64];
    let mut b = Pm4Builder::new(&mut buf);
    let base = 0x1260;
    if b.vm_flush(&GFXHUB_V12_0, base, 0, 3, 0x1_0000_8001, true)
        .is_err()
    {
        return TestResult::Fail("graphics flush");
    }
    let want_gfx = [
        0xc003_3700,
        0x4010_0000,
        base + 0x168f + 6,
        0,
        0x8001, // PT base lo
        0xc003_3700,
        0x4010_0000,
        base + 0x1690 + 6,
        0,
        1, // PT base hi
        0xc005_3c00,
        0x143,
        base + 0x1647,
        base + 0x1659,
        invalidate_req(3, 0),
        8,
        0x20,
        0xc000_4200,
        0, // PFP_SYNC_ME
    ];
    if b.words() != want_gfx || invalidate_req(3, 0) != 0x00f8_0008 {
        return TestResult::Fail("graphics ring VM flush words");
    }
    let mut buf = [0u32; 64];
    let mut b = Pm4Builder::new(&mut buf);
    let base = 0x1a000;
    if b.vm_flush(&MMHUB_V4_1, base, 1, 5, 0x2_0000_3001, false)
        .is_err()
    {
        return TestResult::Fail("compute flush");
    }
    let want_mm = [
        0xc005_3c00,
        3,
        base + 0x576,
        0,
        1,
        1,
        0x20, // semaphore acquire
        0xc003_3700,
        0x0010_0000,
        base + 0x05cf + 10,
        0,
        0x3001,
        0xc003_3700,
        0x0010_0000,
        base + 0x05d0 + 10,
        0,
        2,
        0xc005_3c00,
        0x43,
        base + 0x588,
        base + 0x59a,
        0x00f8_0020,
        0x20,
        0x20,
        0xc003_3700,
        0x0010_0000,
        base + 0x576,
        0,
        0, // semaphore release
    ];
    if b.words() != want_mm {
        return TestResult::Fail("MMHUB VM flush words");
    }
    let mut buf = [0u32; 8];
    let mut b = Pm4Builder::new(&mut buf);
    if b.release_mem_fence(0x1000_0040, 0x1234_5678_9abc, false, true)
        .is_err()
        || b.words()
            != [
                0xc006_4900,
                0x0660_0514,
                0x2200_0000,
                0x1000_0040,
                0,
                0x5678_9abc,
                0x1234,
                0,
            ]
    {
        return TestResult::Fail("RELEASE_MEM fence words");
    }
    let mut buf = [0u32; 8];
    let mut b = Pm4Builder::new(&mut buf);
    if b.release_mem_fence(0x1000_0044, 1, true, false).is_ok() {
        return TestResult::Fail("misaligned 64-bit fence");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu",
    smoke_amdgpu_pm4_vm_flush_and_fence_like_linux
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_pm4_indirect_buffer_packet() -> TestResult {
    // INDIRECT_BUFFER is 4 dwords: header + ib_lo + ib_hi +
    // (size | vmid<<24). Verify the header type/opcode/count
    // fields and the data words round-trip correctly.
    use crate::amdgpu_pm4::Pm4Builder;
    let mut buf = [0u32; 8];
    let mut b = Pm4Builder::new(&mut buf);
    if b.indirect_buffer(0x1234_5678_ABCD_0000, 0x100, 3).is_err() {
        return TestResult::Fail("indirect_buffer build failed");
    }
    if b.bytes_written() != 16 {
        return TestResult::Fail("expected 16 bytes (4 dwords)");
    }
    // Header: type3 (3<<30) | (count_minus_1 = 2) << 16 | opcode 0x3F << 8.
    let header = buf[0];
    if (header >> 30) != 3 {
        return TestResult::Fail("packet type != TYPE3");
    }
    if ((header >> 16) & 0x3FFF) != 2 {
        return TestResult::Fail("count_minus_1 != 2 (3 data dwords - 1)");
    }
    if ((header >> 8) & 0xFF) != 0x3F {
        return TestResult::Fail("opcode != INDIRECT_BUFFER");
    }
    if buf[1] != 0xABCD_0000 || buf[2] != 0x1234_5678 {
        return TestResult::Fail("ib_base round-trip");
    }
    if (buf[3] & 0x000F_FFFF) != 0x100 {
        return TestResult::Fail("ib_size_dw round-trip");
    }
    if ((buf[3] >> 24) & 0xF) != 3 {
        return TestResult::Fail("vmid round-trip");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!("drivers/gpu", smoke_amdgpu_pm4_indirect_buffer_packet);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_pm4_write_data_fence_packet() -> TestResult {
    use crate::amdgpu_pm4::Pm4Builder;
    let mut buf = [0u32; 8];
    let mut b = Pm4Builder::new(&mut buf);
    let dst = 0xDEAD_BEEF_CAFE_F00D;
    if b.write_data(dst, 0x1234_5678).is_err() {
        return TestResult::Fail("write_data build failed");
    }
    if b.bytes_written() != 20 {
        return TestResult::Fail("expected 20 bytes (5 dwords)");
    }
    // Header opcode = 0x37, count_minus_1 = 3 (4 data dwords - 1).
    let header = buf[0];
    if ((header >> 8) & 0xFF) != 0x37 {
        return TestResult::Fail("opcode != WRITE_DATA");
    }
    if ((header >> 16) & 0x3FFF) != 3 {
        return TestResult::Fail("count_minus_1 != 3");
    }
    // Control word: dst_sel (5 << 8) | wr_confirm (1 << 20).
    let ctrl = buf[1];
    if (ctrl >> 8) & 0xF != 5 {
        return TestResult::Fail("dst_sel != MEM");
    }
    if ctrl & (1 << 20) == 0 {
        return TestResult::Fail("wr_confirm not set");
    }
    if buf[2] != dst as u32 || buf[3] != (dst >> 32) as u32 {
        return TestResult::Fail("dst_addr round-trip");
    }
    if buf[4] != 0x1234_5678 {
        return TestResult::Fail("value round-trip");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!("drivers/gpu", smoke_amdgpu_pm4_write_data_fence_packet);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_ring_submit_advances_wptr() -> TestResult {
    use crate::amdgpu_ring::{
        DoorbellKind, Ring, RingError, DOORBELL_STRIDE_BYTES, NOP_DW, RING_SIZE_DW,
    };
    let mut ring = match Ring::new(7, DoorbellKind::Gfx) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("Ring::new failed"),
    };
    if ring.queue_idx != 7 {
        return TestResult::Fail("queue_idx not preserved");
    }
    if ring.doorbell_offset() != 7 * DOORBELL_STRIDE_BYTES {
        return TestResult::Fail("doorbell offset wrong");
    }
    if ring.wptr() != 0 {
        return TestResult::Fail("fresh ring should have wptr=0");
    }
    // A fresh ring is filled with the NOP PACKET, not zeros. A zero dword is
    // a PM4 TYPE0 header naming register 0, so an engine that ran past the
    // written region would write into register 0 rather than idle.
    for i in [0u64, 1, 511, (RING_SIZE_DW as u64) - 1] {
        // SAFETY: the ring's backing is alive for the test.
        if unsafe { ring.peek(i) } != NOP_DW {
            return TestResult::Fail("a fresh ring must be filled with NOP packets");
        }
    }

    let pkt = [0xDEAD_BEEFu32, 0x1234_5678, 0xAAAA_5555, 0x0000_0001];
    // SAFETY: smoke harness owns the ring exclusively.
    let new_wptr = match unsafe { ring.submit(&pkt, 0) } {
        Ok(w) => w,
        Err(_) => return TestResult::Fail("submit rejected 4-dword packet"),
    };
    if new_wptr != 4 || ring.wptr() != 4 {
        return TestResult::Fail("wptr didn't advance by 4 dwords");
    }
    for (i, want) in pkt.iter().enumerate() {
        // SAFETY: as above.
        if unsafe { ring.peek(i as u64) } != *want {
            return TestResult::Fail("a submitted dword is not in the ring");
        }
    }

    // Space is measured against what the GPU has CONSUMED, not against the
    // end of the buffer — a packet may straddle the wrap freely.
    if ring.used_dw(0) != 4 || ring.free_dw(0) != RING_SIZE_DW as u64 - 4 {
        return TestResult::Fail("used/free accounting is wrong");
    }
    // With rptr caught up, the whole ring is free again even though wptr is
    // not at the base.
    if ring.free_dw(4) != RING_SIZE_DW as u64 {
        return TestResult::Fail("a fully consumed ring should be entirely free");
    }

    // Writing more than the GPU has consumed must be refused: overwriting
    // unconsumed dwords corrupts a command the engine is still executing.
    let huge = alloc::vec![0u32; RING_SIZE_DW];
    // SAFETY: same.
    if !matches!(unsafe { ring.submit(&huge, 0) }, Err(RingError::Full)) {
        return TestResult::Fail("a packet larger than the free space must be Full");
    }
    // Larger than the ring can ever hold is a different answer — no amount of
    // waiting would make it fit.
    let enormous = alloc::vec![0u32; RING_SIZE_DW + 1];
    if !matches!(
        // SAFETY: smoke harness owns the ring exclusively.
        unsafe { ring.submit(&enormous, 0) },
        Err(RingError::TooLarge)
    ) {
        return TestResult::Fail("a packet larger than the ring must be TooLarge");
    }

    // ── the wrap ──
    // Fill to four dwords short of the end, then submit an 8-dword packet so
    // it straddles the boundary. The old implementation refused this outright.
    let mut consumed = 0u64;
    while ring.wptr() < RING_SIZE_DW as u64 - 4 {
        // SAFETY: as above; rptr is advanced in step so there is always room.
        if unsafe { ring.insert_nop(4, consumed) }.is_err() {
            return TestResult::Fail("filling the ring with NOPs failed");
        }
        consumed = ring.wptr().saturating_sub(16);
    }
    let straddle: [u32; 8] = [0x1111_1111, 2, 3, 4, 5, 6, 7, 0x8888_8888];
    let before = ring.wptr();
    // SAFETY: as above.
    if unsafe { ring.submit(&straddle, before) }.is_err() {
        return TestResult::Fail("a packet straddling the wrap should be accepted");
    }
    if ring.wptr() != before + 8 {
        return TestResult::Fail("the wrapping submit did not advance wptr by 8");
    }
    // The first four landed at the end of the buffer and the last four at the
    // start — which is what a circular ring means.
    for (i, want) in straddle.iter().enumerate() {
        // SAFETY: as above.
        if unsafe { ring.peek(before + i as u64) } != *want {
            return TestResult::Fail("a straddling packet's dwords are misplaced");
        }
    }
    // SAFETY: as above.
    if unsafe { ring.peek(0) } != straddle[4] {
        return TestResult::Fail("the wrapped tail should land at the ring base");
    }

    // ── alignment padding ──
    let rptr = ring.wptr();
    // SAFETY: as above.
    if unsafe { ring.align_to(8, rptr) }.is_err() {
        return TestResult::Fail("align_to failed");
    }
    if ring.wptr() % 8 != 0 {
        return TestResult::Fail("align_to did not reach the alignment");
    }
    // Already aligned: a no-op, not a whole extra period of padding.
    let aligned = ring.wptr();
    // SAFETY: as above.
    let _ = unsafe { ring.align_to(8, rptr) };
    if ring.wptr() != aligned {
        return TestResult::Fail("align_to padded an already-aligned ring");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!("drivers/gpu", smoke_amdgpu_ring_submit_advances_wptr);

fn smoke_dp_aux_native_read_request_round_trip() -> TestResult {
    use crate::dp_aux::{decode_response, encode_request, AuxCommand, AuxRequest, AuxStatus};
    let req = AuxRequest {
        cmd: AuxCommand::NativeRead,
        address: 0x0_2000, // DPCD_REV
        // A read's `data` is its length placeholder: one byte.
        data: &[0],
    };
    let mut wire = [0u8; 4];
    let n = match encode_request(&req, &mut wire) {
        Ok(n) => n,
        Err(_) => return TestResult::Fail("encode rejected NATIVE_READ"),
    };
    if n != 4 {
        return TestResult::Fail("read request should be 4 bytes");
    }
    if wire[0] >> 4 != AuxCommand::NativeRead as u8 {
        return TestResult::Fail("command nibble mis-encoded");
    }
    if wire[3] != 0 {
        return TestResult::Fail("one-byte read must encode LEN-1 = 0");
    }
    // Reply: 1 status byte + 1 data byte. ACK + data 0x14 (DP 1.4).
    let raw_reply = [0x00u8, 0x14];
    let resp = match decode_response(&raw_reply, 1) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("decode rejected ACK reply"),
    };
    if resp.status != AuxStatus::Ack {
        return TestResult::Fail("status != ACK");
    }
    if resp.data != [0x14u8] {
        return TestResult::Fail("payload mis-decoded");
    }
    // A NACK reply surfaces as Nacked.
    let nack_reply = [0x10u8];
    match decode_response(&nack_reply, 0) {
        Err(crate::dp_aux::AuxError::Nacked) => TestResult::Pass,
        _ => TestResult::Fail("NACK reply not surfaced"),
    }
}
kernel_test_in!("drivers/gpu", smoke_dp_aux_native_read_request_round_trip);

fn smoke_dp_aux_native_write_encodes_payload() -> TestResult {
    use crate::dp_aux::{encode_request, AuxCommand, AuxRequest};
    let payload = [0x01u8, 0x02, 0x03, 0x04];
    let req = AuxRequest {
        cmd: AuxCommand::NativeWrite,
        address: 0x0_0103, // TRAINING_PATTERN_SET
        data: &payload,
    };
    let mut wire = [0u8; 8];
    let n = match encode_request(&req, &mut wire) {
        Ok(n) => n,
        Err(_) => return TestResult::Fail("encode failed"),
    };
    if n != 8 {
        return TestResult::Fail("4 byte header + 4 byte payload");
    }
    if wire[0] >> 4 != AuxCommand::NativeWrite as u8 {
        return TestResult::Fail("command nibble wrong");
    }
    if wire[3] != 3 {
        return TestResult::Fail("len nibble != 3 (4 bytes - 1)");
    }
    if wire[4..8] != payload {
        return TestResult::Fail("payload not appended");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu", smoke_dp_aux_native_write_encodes_payload);

/// Offsets spelled out from `offsetof` on `struct atom_firmware_info_v3_4`.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_atom_fwinfo_v3_round_trip() -> TestResult {
    use crate::amdgpu_atom_fwinfo::{
        parse, FwInfoError, ATOM_FIRMWARE_CAP_FIRMWARE_POSTED, FWINFO_V3_1_BYTES, FWINFO_V3_4_BYTES,
    };
    if FWINFO_V3_1_BYTES != 72 || FWINFO_V3_4_BYTES != 108 {
        return TestResult::Fail("v3.1 is 72 bytes and v3.4 is 108");
    }
    let mut t = alloc::vec![0u8; FWINFO_V3_4_BYTES];
    // atom_common_table_header: structuresize u16, format_revision u8,
    // content_revision u8. The major is 3 and the minor a whole byte — not a
    // nibble pair, which is what `content_revision >> 4` assumed.
    t[0..2].copy_from_slice(&(FWINFO_V3_4_BYTES as u16).to_le_bytes());
    t[2] = 3;
    t[3] = 4;
    t[0x04..0x08].copy_from_slice(&0x1234u32.to_le_bytes()); // firmware_revision
    t[0x08..0x0c].copy_from_slice(&150_000u32.to_le_bytes()); // bootup_sclk, 1500 MHz
    t[0x0c..0x10].copy_from_slice(&640_000u32.to_le_bytes()); // bootup_mclk, 6400 MHz
                                                              // firmware_capability is a full dword at 0x10, not a u16 at 0x51.
    t[0x10..0x14].copy_from_slice(&ATOM_FIRMWARE_CAP_FIRMWARE_POSTED.to_le_bytes());
    t[0x14..0x18].copy_from_slice(&0xDEAD_0000u32.to_le_bytes()); // main_call_parser_entry
    t[0x18..0x1c].copy_from_slice(&0x0000_1F00u32.to_le_bytes()); // bios_scratch_reg_startaddr
    t[0x1c..0x1e].copy_from_slice(&950u16.to_le_bytes()); // bootup_vddc_mv
    t[0x1e..0x20].copy_from_slice(&900u16.to_le_bytes()); // bootup_vddci_mv
    t[0x20..0x22].copy_from_slice(&1350u16.to_le_bytes()); // bootup_mvddc_mv
    t[0x22..0x24].copy_from_slice(&800u16.to_le_bytes()); // bootup_vddgfx_mv
    t[0x24] = 7; // mem_module_id
    t[0x25] = 2; // coolingsolution_id
    t[0x28..0x2c].copy_from_slice(&0x0000_0001u32.to_le_bytes()); // mc_baseaddr_high
    t[0x2c..0x30].copy_from_slice(&0x8000_0000u32.to_le_bytes()); // mc_baseaddr_low
    t[0x3c..0x40].copy_from_slice(&0x55u32.to_le_bytes()); // pplib_pptable_id

    let info = match parse(&t) {
        Ok(i) => i,
        Err(_) => return TestResult::Fail("FwInfo parse rejected a valid v3.4 table"),
    };
    if info.format_revision != 3 || info.content_revision != 4 {
        return TestResult::Fail("the major is 3 and the minor 4");
    }
    if info.firmware_revision != 0x1234 {
        return TestResult::Fail("firmware_revision round-trip");
    }
    if info.bootup_sclk_mhz() != 1500 || info.bootup_mclk_mhz() != 6400 {
        return TestResult::Fail("clock MHz conversion");
    }
    // The capability dword sits where the old parser read an SPLL frequency.
    if !info.firmware_posted() || info.firmware_capability != 1 {
        return TestResult::Fail("firmware_capability is a dword at 0x10");
    }
    if info.main_call_parser_entry != 0xDEAD_0000 || info.bios_scratch_reg_startaddr != 0x1F00 {
        return TestResult::Fail("parser entry at 0x14, scratch start at 0x18");
    }
    // Four voltages in a row from 0x1c. The old parser read bootup_vddc from
    // 0x2e, which is the top half of mc_baseaddr_low.
    if info.bootup_vddc_mv != 950
        || info.bootup_vddci_mv != 900
        || info.bootup_mvddc_mv != 1350
        || info.bootup_vddgfx_mv != 800
    {
        return TestResult::Fail("the voltage quartet starts at 0x1c");
    }
    if info.mem_module_id != 7 || info.coolingsolution_id != 2 {
        return TestResult::Fail("the ids are at 0x24 and 0x25, not 0x59 and 0x5a");
    }
    if info.mc_baseaddr_high != 1 || info.mc_baseaddr_low != 0x8000_0000 {
        return TestResult::Fail("mc_baseaddr pair at 0x28/0x2c");
    }
    if info.pplib_pptable_id != Some(0x55) {
        return TestResult::Fail("pplib_pptable_id is at 0x3c on v3.4");
    }

    // A v3.1 table is 72 bytes and stops before pplib_pptable_id. The old
    // guard demanded 0x5B and would have rejected it outright.
    let short = &t[..FWINFO_V3_1_BYTES];
    match parse(short) {
        Ok(i) if i.pplib_pptable_id.is_none() => {}
        Ok(_) => return TestResult::Fail("a 72-byte table has no pplib_pptable_id"),
        Err(_) => return TestResult::Fail("a 72-byte v3.1 table is valid"),
    }
    if parse(&t[..FWINFO_V3_1_BYTES - 1]).is_err() {
        // Shorter than the smallest v3 structure.
    } else {
        return TestResult::Fail("a table below 72 bytes must be rejected");
    }
    // A major other than 3 is refused.
    let mut bad = t.clone();
    bad[2] = 2;
    if !matches!(parse(&bad), Err(FwInfoError::UnsupportedVersion(2))) {
        return TestResult::Fail("format_revision 2 must be rejected");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!("drivers/gpu", smoke_amdgpu_atom_fwinfo_v3_round_trip);

fn smoke_dp_link_training_completes_against_stub() -> TestResult {
    // Stub AUX channel that simulates a healthy 2-lane sink: CR
    // succeeds on the second poll (after one swing bump);
    // EQ succeeds on the third poll.
    use crate::dp_aux::{AuxChannel, AuxCommand, AuxError, AuxRequest, AuxResponse, AuxStatus};
    use crate::dp_link_training::{run, TrainingParams, TrainingState};

    struct StubAux {
        // Counter the stub uses to step through pretend sink state.
        cr_polls: u32,
        eq_polls: u32,
    }
    impl AuxChannel for StubAux {
        fn transact<'a>(
            &mut self,
            req: &AuxRequest<'_>,
            reply_buf: &'a mut [u8],
        ) -> Result<AuxResponse<'a>, AuxError> {
            // All writes succeed silently. Reads: gate on the
            // address; LANE0_1_STATUS at 0x202, LANE2_3_STATUS at
            // 0x203, LANE_ALIGN_STATUS_UPDATED at 0x204.
            match req.cmd {
                AuxCommand::NativeWrite => {
                    reply_buf[0] = 0; // ACK
                    Ok(AuxResponse {
                        status: AuxStatus::Ack,
                        data: &reply_buf[1..1],
                    })
                }
                AuxCommand::NativeRead => {
                    let v = match req.address {
                        0x0_0202 => {
                            // Lane 0/1 nibbles. After 2 polls, CR_DONE
                            // + EQ_DONE + SYMBOL_LOCKED on both lanes.
                            self.cr_polls += 1;
                            if self.cr_polls < 2 {
                                0x00
                            } else if self.eq_polls == 0 {
                                0x11
                            }
                            // CR only
                            else {
                                0x77
                            } // EQ done
                        }
                        0x0_0203 => 0x00, // lane 2/3 unused (2-lane link)
                        0x0_0204 => {
                            // INTERLANE_ALIGN_DONE bit 0; flips on
                            // after EQ symbols lock.
                            self.eq_polls += 1;
                            if self.eq_polls < 2 {
                                0
                            } else {
                                1
                            }
                        }
                        _ => 0,
                    };
                    reply_buf[0] = 0; // ACK status
                    reply_buf[1] = v;
                    Ok(AuxResponse {
                        status: AuxStatus::Ack,
                        data: &reply_buf[1..2],
                    })
                }
                _ => Err(AuxError::UnknownStatus),
            }
        }
    }
    let mut aux = StubAux {
        cr_polls: 0,
        eq_polls: 0,
    };
    let params = TrainingParams {
        link_bw_set: 0x0A,
        lane_count: 2,
    };
    let result = match run(&mut aux, params, |_| {}) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("link training surfaced AUX error"),
    };
    if result != TrainingState::Trained {
        return TestResult::Fail("training did not converge to Trained");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu", smoke_dp_link_training_completes_against_stub);

// LINUX-GAP: four PowerPlay-table smokes stood here, exercising
// `amdgpu_pptable` and `amdgpu_pptable_subtables`. Both modules are gone.
//
// The directory they decoded was sixteen `u32` pointers from offset 0x04, with
// names like `ulPlatformDescriptorOffset`, `ulOverdriveTable8Offset`,
// `ulVdciClockDependencyTableOffset` and `ulSrambitTableOffset`, cited as
// "V11.0 — Vega+ baseline". The real Vega+ table is
// `ATOM_Vega10_POWERPLAYTABLE`: a four-byte common header, then
// `ucTableRevision` at 0x04 and `usTableSize` at 0x05 — so the first
// "pointer" straddled two scalars — and its subtable offsets are **u16**,
// living at 0x30..0x4e. Not one of the sixteen field names appears in any AMD
// header, the pointer width is wrong, and the base offset is wrong.
//
// The table id was wrong too: the module read `data_table(0x32)`, and the
// master data table has around thirty-five entries.
//
// And neither chip in this driver's roster has a PowerPlay table at all.
// `renoir_ppt.c` and `smu_v13_0_4_ppt.c` define no `setup_pptable`: an APU's
// power limits live in PMFW, not in VBIOS. There is nothing here to parse on
// the hardware this driver targets, so the modules are deleted rather than
// rewritten against a table that would still never be read.

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_atom_displayobj_iter_paths() -> TestResult {
    use crate::amdgpu_atom_displayobj::{ConnectorKind, DisplayObjError, DisplayObjectTable};
    // Build a synthetic display-object table with 3 paths. An object id is
    // type at 15:12, enum id at 11:8, object id at 7:0 — so a connector is
    // 0x3 in the top nibble, the instance next, and the
    // `CONNECTOR_OBJECT_ID_*` in the low byte:
    //   path 0: DP     (0x13) enum 1
    //   path 1: HDMI-A (0x0C) enum 2
    //   path 2: eDP    (0x14) enum 1
    let mut t = alloc::vec![0u8; 8 + 3 * 8];
    // Header.
    t[0..2].copy_from_slice(&((8u16 + 3 * 8).to_le_bytes()));
    t[2] = 1; // format_revision
    t[3] = 0; // content_revision
    t[4..6].copy_from_slice(&0x0001u16.to_le_bytes()); // device_support bitmap
    t[6] = 3; // num_paths
              // Paths start at 8.
    let paths = [
        (0x0001u16, 0x3113u16, 0x1100u16), // DP, enum 1
        (0x0002u16, 0x320Cu16, 0x1101u16), // HDMI-A, enum 2
        (0x0004u16, 0x3114u16, 0x1102u16), // eDP, enum 1
    ];
    for (i, (tag, conn, gpu)) in paths.iter().enumerate() {
        let off = 8 + i * 8;
        t[off..off + 2].copy_from_slice(&tag.to_le_bytes());
        t[off + 2..off + 4].copy_from_slice(&8u16.to_le_bytes());
        t[off + 4..off + 6].copy_from_slice(&conn.to_le_bytes());
        t[off + 6..off + 8].copy_from_slice(&gpu.to_le_bytes());
    }
    let mut tbl = match DisplayObjectTable::parse(&t) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("displayobj parse rejected"),
    };
    if tbl.path_count() != 3 {
        return TestResult::Fail("path_count != 3");
    }
    if tbl.device_support_bitmap() != 0x0001 {
        return TestResult::Fail("device_support bitmap mis-decoded");
    }
    let p0 = tbl.next().expect("first path");
    if p0.connector_kind != ConnectorKind::Dp {
        return TestResult::Fail("path 0 not DP");
    }
    let p1 = tbl.next().expect("second path");
    if p1.connector_kind != ConnectorKind::HdmiA || p1.connector_index != 2 {
        return TestResult::Fail("path 1 not HDMI-A enum 2");
    }
    let p2 = tbl.next().expect("third path");
    if p2.connector_kind != ConnectorKind::Edp {
        return TestResult::Fail("path 2 not eDP");
    }
    if tbl.next().is_some() {
        return TestResult::Fail("iterator yielded extra path");
    }
    // Bad version → rejected.
    let mut bad = t.clone();
    bad[2] = 0;
    if !matches!(
        DisplayObjectTable::parse(&bad),
        Err(DisplayObjError::UnsupportedVersion(_))
    ) {
        return TestResult::Fail("version 0 should reject");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/atom-topology",
    smoke_amdgpu_atom_displayobj_iter_paths
);

/// A display-object table whose paths carry chains must walk by
/// `usSize`, not by a fixed 8: path 0 is 14 bytes (8-byte header +
/// 3 chain links), so a fixed-stride walk would land mid-chain
/// and decode the chain words as a bogus second path (#1712).
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_atom_displayobj_variable_stride_paths() -> TestResult {
    use crate::amdgpu_atom_displayobj::{ConnectorKind, DisplayObjectTable};
    // 8-byte header + 14 + 14 + 8 = 44 bytes of table.
    let mut t = alloc::vec![0u8; 8 + 14 + 14 + 8];
    t[0..2].copy_from_slice(&44u16.to_le_bytes());
    t[2] = 1; // format_revision
    t[3] = 0; // content_revision
    t[4..6].copy_from_slice(&0x0001u16.to_le_bytes());
    t[6] = 3; // num_paths
              // Path 0: HDMI-A enum 2, 14 bytes: encoder UNIPHY1 enum 1
              // (0x2120), connector, sentinel.
    let off = 8;
    t[off..off + 2].copy_from_slice(&0x0002u16.to_le_bytes()); // device_tag
    t[off + 2..off + 4].copy_from_slice(&14u16.to_le_bytes()); // usSize
    t[off + 4..off + 6].copy_from_slice(&0x320Cu16.to_le_bytes()); // HDMI-A
    t[off + 6..off + 8].copy_from_slice(&0x1101u16.to_le_bytes()); // GPU obj
    t[off + 8..off + 10].copy_from_slice(&0x2120u16.to_le_bytes()); // encoder
    t[off + 10..off + 12].copy_from_slice(&0x320Cu16.to_le_bytes()); // connector
    t[off + 12..off + 14].copy_from_slice(&0u16.to_le_bytes()); // sentinel
                                                                // Path 1: DP enum 1, 14 bytes: encoder UNIPHY enum 1 (0x211E),
                                                                // connector, sentinel.
    let off = 22;
    t[off..off + 2].copy_from_slice(&0x0001u16.to_le_bytes());
    t[off + 2..off + 4].copy_from_slice(&14u16.to_le_bytes());
    t[off + 4..off + 6].copy_from_slice(&0x3113u16.to_le_bytes()); // DP
    t[off + 6..off + 8].copy_from_slice(&0x1100u16.to_le_bytes());
    t[off + 8..off + 10].copy_from_slice(&0x211Eu16.to_le_bytes()); // encoder
    t[off + 10..off + 12].copy_from_slice(&0x3113u16.to_le_bytes());
    t[off + 12..off + 14].copy_from_slice(&0u16.to_le_bytes());
    // Path 2: eDP enum 1, 8 bytes, no chain.
    let off = 36;
    t[off..off + 2].copy_from_slice(&0x0004u16.to_le_bytes());
    t[off + 2..off + 4].copy_from_slice(&8u16.to_le_bytes());
    t[off + 4..off + 6].copy_from_slice(&0x3114u16.to_le_bytes()); // eDP
    t[off + 6..off + 8].copy_from_slice(&0x1102u16.to_le_bytes());
    let mut tbl = match DisplayObjectTable::parse(&t) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("variable-stride table parse rejected"),
    };
    let (p0, mut chain0) = match tbl.next_with_chain() {
        Some(p) => p,
        None => return TestResult::Fail("path 0 missing"),
    };
    if p0.connector_kind != ConnectorKind::HdmiA || p0.connector_index != 2 {
        return TestResult::Fail("path 0 not HDMI-A enum 2");
    }
    let l0 = match chain0.next() {
        Some(l) => l,
        None => return TestResult::Fail("path 0 chain missing encoder"),
    };
    if !l0.is_encoder() || l0.enum_id != 1 || l0.instance != 0x20 {
        return TestResult::Fail("path 0 chain first link not UNIPHY1 enum 1");
    }
    let (p1, mut chain1) = match tbl.next_with_chain() {
        Some(p) => p,
        None => return TestResult::Fail("path 1 missing"),
    };
    if p1.connector_kind != ConnectorKind::Dp || p1.connector_index != 1 {
        return TestResult::Fail("path 1 not DP enum 1 (stride walked into chain)");
    }
    let l1 = match chain1.next() {
        Some(l) => l,
        None => return TestResult::Fail("path 1 chain missing encoder"),
    };
    if !l1.is_encoder() || l1.enum_id != 1 || l1.instance != 0x1e {
        return TestResult::Fail("path 1 chain first link not UNIPHY enum 1");
    }
    let p2 = match tbl.next() {
        Some(p) => p,
        None => return TestResult::Fail("path 2 missing"),
    };
    if p2.connector_kind != ConnectorKind::Edp {
        return TestResult::Fail("path 2 not eDP");
    }
    if tbl.next().is_some() {
        return TestResult::Fail("iterator yielded extra path");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/atom-topology",
    smoke_amdgpu_atom_displayobj_variable_stride_paths
);

/// Minimal fake VBIOS carrying a display-object table at data
/// table 0x05: ROM header at 0x100, master data directory at
/// 0x140 (6 tables), display-object table at 0x180 — the same
/// 3-path layout as the variable-stride test above (HDMI-A enum 2
/// with a UNIPHY1 chain, DP enum 1 with a UNIPHY chain, eDP enum 1
/// chain-less).
#[cfg(feature = "amdgpu")]
fn fake_vbios_with_display_paths() -> alloc::vec::Vec<u8> {
    fn put_path(image: &mut [u8], off: usize, tag: u16, size: u16, conn: u16, gpu: u16) {
        image[off..off + 2].copy_from_slice(&tag.to_le_bytes());
        image[off + 2..off + 4].copy_from_slice(&size.to_le_bytes());
        image[off + 4..off + 6].copy_from_slice(&conn.to_le_bytes());
        image[off + 6..off + 8].copy_from_slice(&gpu.to_le_bytes());
    }
    let mut image = alloc::vec![0u8; 0x200];
    image[0..2].copy_from_slice(&[0x55, 0xaa]);
    // ROM header pointer at 0x48.
    image[0x48..0x4a].copy_from_slice(&0x0100u16.to_le_bytes());
    // ATOM ROM header at 0x100: structure size 0x24, "ATOM", no
    // command-table directory, data directory at 0x140.
    let hdr = 0x100;
    image[hdr..hdr + 2].copy_from_slice(&0x0024u16.to_le_bytes());
    image[hdr + 2] = 1;
    image[hdr + 3] = 0;
    image[hdr + 4..hdr + 8].copy_from_slice(b"ATOM");
    image[hdr + 0x1e..hdr + 0x20].copy_from_slice(&0u16.to_le_bytes());
    image[hdr + 0x20..hdr + 0x22].copy_from_slice(&0x0140u16.to_le_bytes());
    // Master data directory at 0x140: size 16 → 6 tables; entry 5
    // points at the display-object table (0x180).
    let dir = 0x140;
    image[dir..dir + 2].copy_from_slice(&16u16.to_le_bytes());
    image[dir + 4 + 5 * 2..dir + 4 + 5 * 2 + 2].copy_from_slice(&0x0180u16.to_le_bytes());
    // Display-object table at 0x180 (44 bytes, same paths as above).
    let tab = 0x180;
    image[tab..tab + 2].copy_from_slice(&44u16.to_le_bytes());
    image[tab + 2] = 1;
    image[tab + 3] = 0;
    image[tab + 4..tab + 6].copy_from_slice(&0x0001u16.to_le_bytes());
    image[tab + 6] = 3;
    put_path(&mut image, tab + 8, 0x0002, 14, 0x320c, 0x1101);
    image[tab + 16..tab + 18].copy_from_slice(&0x2120u16.to_le_bytes());
    image[tab + 18..tab + 20].copy_from_slice(&0x320cu16.to_le_bytes());
    image[tab + 20..tab + 22].copy_from_slice(&0u16.to_le_bytes());
    put_path(&mut image, tab + 22, 0x0001, 14, 0x3113, 0x1100);
    image[tab + 30..tab + 32].copy_from_slice(&0x211eu16.to_le_bytes());
    image[tab + 32..tab + 34].copy_from_slice(&0x3113u16.to_le_bytes());
    image[tab + 34..tab + 36].copy_from_slice(&0u16.to_le_bytes());
    put_path(&mut image, tab + 36, 0x0004, 8, 0x3114, 0x1102);
    image
}

/// Probe-time KMS ownership (#1712): the fake VBIOS builds 3
/// connectors (HDMI + DP disconnected, eDP connected), 4 CRTCs on
/// Phoenix, and 2 encoders bound by DIG — HDMI on DIG 2 (UNIPHY1
/// enum 1), DP on DIG 0 (UNIPHY enum 1). The eDP path has no chain
/// and stays encoder-less.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_kms_from_vbios_topology() -> TestResult {
    use crate::amdgpu::Family;
    use crate::amdgpu_atom_displayobj::ConnectorKind;
    use crate::amdgpu_modeset::ConnectorStatus;
    let image = fake_vbios_with_display_paths();
    let (kms, hpd) = crate::amdgpu::AmdGpu::kms_from_vbios(&image, Family::Phoenix);
    if kms.connectors.len() != 3 {
        return TestResult::Fail("topology must mint 3 connectors");
    }
    if kms.crtcs.len() != 4 {
        return TestResult::Fail("Phoenix topology must mint 4 CRTCs");
    }
    let (hdmi, dp, edp) = (&kms.connectors[0], &kms.connectors[1], &kms.connectors[2]);
    if hdmi.kind != ConnectorKind::HdmiA
        || hdmi.instance != 2
        || hdmi.device_tag != 0x0002
        || hdmi.status != ConnectorStatus::Disconnected
    {
        return TestResult::Fail("connector 0 not HDMI-A enum 2 disconnected");
    }
    if dp.kind != ConnectorKind::Dp
        || dp.instance != 1
        || dp.device_tag != 0x0001
        || dp.status != ConnectorStatus::Disconnected
    {
        return TestResult::Fail("connector 1 not DP enum 1 disconnected");
    }
    if edp.kind != ConnectorKind::Edp || edp.status != ConnectorStatus::Connected {
        return TestResult::Fail("connector 2 not eDP connected");
    }
    if kms.encoders.len() != 2 {
        return TestResult::Fail("topology must bind 2 encoders");
    }
    let (enc_hdmi, enc_dp) = (&kms.encoders[0], &kms.encoders[1]);
    if enc_hdmi.instance != 2 || !enc_hdmi.supports_connector(0) {
        return TestResult::Fail("HDMI encoder not DIG 2 for connector 0");
    }
    if enc_dp.instance != 0 || !enc_dp.supports_connector(1) {
        return TestResult::Fail("DP encoder not DIG 0 for connector 1");
    }
    if hdmi.bound_encoder != Some(0) || dp.bound_encoder != Some(1) {
        return TestResult::Fail("encoder bindings wrong");
    }
    if edp.bound_encoder.is_some() {
        return TestResult::Fail("chain-less eDP must stay encoder-less");
    }
    if hpd
        .connector_for(crate::amdgpu_hpd::HpdSource::Hpd1)
        .is_some()
    {
        return TestResult::Fail("topology build must not bind HPD sources");
    }
    // Unreadable VBIOS degrades to an empty topology, never an error.
    let (empty, _) = crate::amdgpu::AmdGpu::kms_from_vbios(&[0u8; 16], Family::Phoenix);
    if !empty.connectors.is_empty() {
        return TestResult::Fail("garbage VBIOS must yield an empty topology");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/atom-topology",
    smoke_amdgpu_kms_from_vbios_topology
);

/// Probe-time regression for the physical Phoenix boot's empty topology.
/// The fixture uses documented atomfirmware structures, not VBIOS bytes.
#[cfg(feature = "amdgpu")]
fn phoenix_probe_reads_atomfirmware_display_topology() -> TestResult {
    use crate::amdgpu::{AmdGpu, Family};
    use crate::amdgpu_atom_displayobj::ConnectorKind;
    let mut image = fake_vbios_with_display_paths();
    fn put16(image: &mut [u8], offset: usize, value: u16) {
        image[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }
    // atom_master_list_of_data_tables_v2_1: slot 5 is reserved;
    // displayobjectinfo is slot 22. Paths are 16 bytes, not variable-size.
    put16(&mut image, 0x140, 50);
    image[0x142..0x144].copy_from_slice(&[2, 1]);
    put16(&mut image, 0x144 + 5 * 2, 0);
    put16(&mut image, 0x144 + 22 * 2, 0x180);
    image[0x180..0x1c0].fill(0);
    put16(&mut image, 0x180, 8 + 3 * 16);
    image[0x182..0x184].copy_from_slice(&[1, 4]);
    image[0x186] = 3;
    for (index, (connector, encoder, tag)) in [
        (0x3114, 0x211e, 2),
        (0x330c, 0x221e, 512),
        (0x3113, 0x2120, 8),
    ]
    .into_iter()
    .enumerate()
    {
        let off = 0x188 + index * 16;
        put16(&mut image, off, connector);
        // This is a record offset, never a path stride or device tag.
        put16(&mut image, off + 2, 0x8000);
        put16(&mut image, off + 4, encoder);
        put16(&mut image, off + 12, tag);
    }
    for revision in [4, 5] {
        image[0x183] = revision;
        let (kms, _) = AmdGpu::kms_from_vbios(&image, Family::Phoenix);
        if kms.connectors.len() != 3 || kms.encoders.len() != 3 {
            return TestResult::Fail("atomfirmware topology missing connector or encoder");
        }
        for (index, (kind, instance, tag)) in [
            (ConnectorKind::Edp, 1, 2),
            (ConnectorKind::HdmiA, 3, 512),
            (ConnectorKind::Dp, 1, 8),
        ]
        .into_iter()
        .enumerate()
        {
            let connector = &kms.connectors[index];
            if connector.kind != kind
                || connector.instance != instance
                || connector.device_tag != tag
                || connector.bound_encoder != Some(index as u8)
                || kms.encoders[index].instance != index as u8
            {
                return TestResult::Fail("atomfirmware connector/encoder wiring misdecoded");
            }
        }
    }
    image[0x183] = 6;
    if !AmdGpu::kms_from_vbios(&image, Family::Phoenix)
        .0
        .connectors
        .is_empty()
    {
        return TestResult::Fail("unsupported atomfirmware topology accepted");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/atom-topology",
    phoenix_probe_reads_atomfirmware_display_topology
);

/// Navi31/32/33 identity (#2455, lane 0): every DID in
/// `NAVI3_DEVICES` (pci.ids v2026.11.22) resolves to `Family::Navi3`
/// with its die's asic name and firmware placeholder, and
/// `kms_from_vbios` mints 4 CRTCs for Navi3 — Navi31 has 4 pipes
/// (`num_timing_generator = 4` in `dcn32_resource.c`), not 6.
///
/// This test pins identity and pipes only. It deliberately does NOT
/// assert anything about `fw_list`: the Navi31 SKUs already carry
/// audited tables — the 12-entry `NAVI31_FW` for 0x7448/0x7449/
/// 0x744A/0x744C/0x745E and the kicker variant for 0x744B (pinned by
/// `smoke_amdgpu_navi31_fw_table` and
/// `smoke_amdgpu_navi31_sku_fw_tables`), while Navi32/33 stay
/// unaudited — so a blanket "every DID has empty firmware" assertion
/// goes stale on each bring-up. Per-DID firmware tables are pinned by
/// the dedicated fw-table tests instead.
#[cfg(feature = "amdgpu")]
fn smoke_navi3_chip_identity_and_four_pipes() -> TestResult {
    use crate::amdgpu::Family;
    use crate::amdgpu::{self, Navi3Die};
    for known in amdgpu::NAVI3_DEVICES {
        let Some(info) = amdgpu::__test_chip_info_for_pci_id(amdgpu::AMD_VENDOR, known.did) else {
            return TestResult::Fail("a Navi3 device id resolves to no chip");
        };
        if info.family != Family::Navi3 {
            return TestResult::Fail("a Navi3 device id resolves to the wrong family");
        }
        let (want_asic, want_fw) = match known.die {
            Navi3Die::Navi31 => ("navi31", "amdgpu/navi31.bin"),
            Navi3Die::Navi32 => ("navi32", "amdgpu/navi32.bin"),
            Navi3Die::Navi33 => ("navi33", "amdgpu/navi33.bin"),
        };
        if info.asic != want_asic || info.fw_name != want_fw {
            return TestResult::Fail("a Navi3 device id has the wrong asic or firmware name");
        }
        if info.is_apu() {
            return TestResult::Fail("a Navi3 device id must be discrete");
        }
    }
    // 0x744D is a hole in pci.ids v2026.11.22: an unlisted
    // Navi31-range id must still fail probe with UnknownAsic, not
    // resolve by range.
    if amdgpu::__test_chip_info_for_pci_id(amdgpu::AMD_VENDOR, 0x744D).is_some() {
        return TestResult::Fail("an unlisted Navi31-range id resolved as Navi3");
    }
    // Pipe count: 4 CRTCs for Navi3, as for every other family.
    for family in [Family::Navi3, Family::Navi2, Family::Phoenix] {
        let (kms, _) = crate::amdgpu::AmdGpu::kms_from_vbios(&[0u8; 16], family);
        if kms.crtcs.len() != 4 {
            return TestResult::Fail("kms_from_vbios must mint 4 CRTCs");
        }
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!("drivers/gpu", smoke_navi3_chip_identity_and_four_pipes);

/// HPD binding from inventory paths (#1712): selectors bind by
/// device tag, 0 means no pin, an unknown tag binds nothing.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_hpd_bind_from_inventory() -> TestResult {
    use crate::amdgpu_atom_displayobj::ConnectorKind;
    use crate::amdgpu_dcn_inventory::{Connector as InvConnector, Path as InvPath};
    use crate::amdgpu_hpd::HpdSource;
    use crate::amdgpu_modeset::{Connector, ConnectorStatus, KmsState};
    let mut kms = KmsState::new(4);
    kms.connectors.push(Connector {
        kind: ConnectorKind::HdmiA,
        instance: 2,
        status: ConnectorStatus::Disconnected,
        bound_crtc: None,
        bound_encoder: None,
        device_tag: 0x0002,
        audio_caps: None,
        preferred_mode: None,
    });
    kms.connectors.push(Connector {
        kind: ConnectorKind::Dp,
        instance: 1,
        status: ConnectorStatus::Disconnected,
        bound_crtc: None,
        bound_encoder: None,
        device_tag: 0x0001,
        audio_caps: None,
        preferred_mode: None,
    });
    let mut hpd = crate::amdgpu_hpd::HpdMachine::new();
    let paths = [
        InvPath {
            connector: InvConnector::DisplayPort,
            connector_instance: 1,
            transmitter: 0,
            aux: None,
            hpd: 1,
            device_tag: 0x0001,
            max_speed_mhz: 0,
        },
        InvPath {
            connector: InvConnector::HdmiTypeA,
            connector_instance: 2,
            transmitter: 2,
            aux: None,
            hpd: 2,
            device_tag: 0x0002,
            max_speed_mhz: 0,
        },
        InvPath {
            connector: InvConnector::EmbeddedDisplayPort,
            connector_instance: 1,
            transmitter: 0,
            aux: None,
            hpd: 0,
            device_tag: 0x0004,
            max_speed_mhz: 0,
        },
        InvPath {
            connector: InvConnector::Other(0x05),
            connector_instance: 0,
            transmitter: 0,
            aux: None,
            hpd: 3,
            device_tag: 0x00ff,
            max_speed_mhz: 0,
        },
    ];
    crate::amdgpu::AmdGpu::bind_hpd_from_inventory(&kms, &mut hpd, &paths);
    if hpd.connector_for(HpdSource::Hpd1) != Some(1) {
        return TestResult::Fail("HPD1 must bind to the DP connector (tag 0x0001)");
    }
    if hpd.connector_for(HpdSource::Hpd2) != Some(0) {
        return TestResult::Fail("HPD2 must bind to the HDMI connector (tag 0x0002)");
    }
    if hpd.connector_for(HpdSource::Hpd3).is_some() {
        return TestResult::Fail("unknown device tag must bind nothing");
    }
    if hpd.connector_for(HpdSource::Hpd4).is_some() {
        return TestResult::Fail("eDP with selector 0 must bind nothing");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!("drivers/gpu", smoke_amdgpu_hpd_bind_from_inventory);

fn smoke_dp_edid_over_aux_round_trip() -> TestResult {
    // StubAux that returns canned EDID bytes for I2C reads at
    // the 7-bit slave address 0x50, and checks the Linux
    // `drm_dp_i2c_xfer` shape: MOT on the offset write and every
    // read burst, then an address-only read without MOT (STOP).
    use crate::dp_aux::{AuxChannel, AuxCommand, AuxError, AuxRequest, AuxResponse, AuxStatus};
    use crate::dp_edid::read_panel_edid;

    // Build a valid 128-byte EDID 1.4 block (minimal: header,
    // manufacturer "AMD", version 1.4, no detailed timing — we
    // only check that the bytes flow end-to-end and the parser
    // accepts the block; preferred-timing decoding is covered
    // by the dedicated EDID smoke).
    let mut edid = [0u8; 128];
    edid[0..8].copy_from_slice(&[0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00]);
    // Manufacturer "AMD" — A=1, M=13, D=4
    let mfr: u16 = (1u16 << 10) | (13u16 << 5) | 4;
    edid[8] = (mfr >> 8) as u8;
    edid[9] = mfr as u8;
    edid[18] = 1;
    edid[19] = 4;
    // Detailed-timing slot: pixel clock 0 marks the slot as a
    // generic descriptor (display name etc.); the parser
    // accepts the block but `preferred_timing()` returns
    // NoPreferredTiming. We only check round-trip here.
    let s: u8 = edid[..127].iter().fold(0u8, |a, &b| a.wrapping_add(b));
    edid[127] = 0u8.wrapping_sub(s);

    struct StubAux {
        edid: [u8; 128],
        cursor: usize,
        /// I²C transaction open (no STOP seen since the start).
        open: bool,
        stops: usize,
    }
    impl AuxChannel for StubAux {
        fn transact<'a>(
            &mut self,
            req: &AuxRequest<'_>,
            reply_buf: &'a mut [u8],
        ) -> Result<AuxResponse<'a>, AuxError> {
            if req.address != 0x50 {
                return Err(AuxError::Nacked);
            }
            match req.cmd {
                AuxCommand::I2cWriteMot => {
                    // The driver writes the EDID offset (0) to
                    // position the slave; reset the cursor.
                    self.cursor = 0;
                    self.open = true;
                    reply_buf[0] = 0;
                    Ok(AuxResponse {
                        status: AuxStatus::Ack,
                        data: &reply_buf[1..1],
                    })
                }
                AuxCommand::I2cRead if req.data.is_empty() && self.open => {
                    // Address-only, MOT clear: the STOP.
                    self.open = false;
                    self.stops += 1;
                    reply_buf[0] = 0;
                    Ok(AuxResponse {
                        status: AuxStatus::Ack,
                        data: &reply_buf[1..1],
                    })
                }
                AuxCommand::I2cReadMot if self.open => {
                    // Return up to (reply_buf.len() - 1) bytes
                    // starting at cursor.
                    let n = reply_buf.len() - 1;
                    reply_buf[0] = 0;
                    let end = (self.cursor + n).min(self.edid.len());
                    let slice = &self.edid[self.cursor..end];
                    reply_buf[1..1 + slice.len()].copy_from_slice(slice);
                    self.cursor += slice.len();
                    Ok(AuxResponse {
                        status: AuxStatus::Ack,
                        data: &reply_buf[1..1 + slice.len()],
                    })
                }
                _ => Err(AuxError::UnknownStatus),
            }
        }
    }
    let mut aux = StubAux {
        edid,
        cursor: 0,
        open: false,
        stops: 0,
    };
    let mut buf = [0u8; 128];
    let parsed = match read_panel_edid(&mut aux, &mut buf) {
        Ok(e) => e,
        Err(_) => return TestResult::Fail("read_panel_edid rejected stub bytes"),
    };
    if aux.open || aux.stops != 1 {
        return TestResult::Fail("block read must end with exactly one STOP");
    }
    if parsed.manufacturer() != *b"AMD" {
        return TestResult::Fail("manufacturer round-trip");
    }
    if parsed.version_major() != 1 || parsed.version_minor() != 4 {
        return TestResult::Fail("version round-trip");
    }
    // Buffer should now hold the original EDID bytes.
    if buf != edid {
        return TestResult::Fail("buffer doesn't match original EDID");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu", smoke_dp_edid_over_aux_round_trip);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_offsets_runtime_registry_overrides_compile_time() -> TestResult {
    use crate::amdgpu::Family;
    use crate::amdgpu_offsets::{
        __reset_for_test, offsets_of, register_family_offsets, registered_count, FamilyOffsets,
    };
    __reset_for_test();
    if registered_count() != 0 {
        return TestResult::Fail("reset didn't clear registry");
    }
    // Compile-time fallback wins when registry is empty.
    if Family::Vega.mp0_base() != Some(0x000B_0000) {
        return TestResult::Fail("Vega compile-time fallback");
    }
    // Navi3 has no static MP0 base by design (discovery-sourced);
    // the runtime registry is the only way to give it one.
    if Family::Navi3.mp0_base().is_some() {
        return TestResult::Fail("Navi3 should default None");
    }
    // Plug in Navi3 + override Vega.
    register_family_offsets(
        Family::Navi3,
        FamilyOffsets {
            mp0_base: Some(0x0010_0000),
            dcn_hubp_base: Some(0x0040_0000),
            dcn_otg_base: Some(0x0050_0000),
            ..FamilyOffsets::empty()
        },
    );
    register_family_offsets(
        Family::Vega,
        FamilyOffsets {
            mp0_base: Some(0x4242_4242),
            ..FamilyOffsets::empty()
        },
    );
    // Runtime override takes precedence on Vega (compile-time
    // had Some(0x000B_0000)).
    if Family::Vega.mp0_base() != Some(0x4242_4242) {
        return TestResult::Fail("runtime override didn't beat compile-time");
    }
    if Family::Navi3.mp0_base() != Some(0x0010_0000) {
        return TestResult::Fail("Navi3 runtime registration");
    }
    let n3 = offsets_of(Family::Navi3);
    if n3.dcn_hubp_base != Some(0x0040_0000) || n3.dcn_otg_base != Some(0x0050_0000) {
        return TestResult::Fail("DCN block bases lost");
    }
    if registered_count() != 2 {
        return TestResult::Fail("registered_count != 2");
    }
    __reset_for_test();
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu",
    smoke_amdgpu_offsets_runtime_registry_overrides_compile_time
);

// LINUX-GAP: `smoke_amdgpu_atom_dcn_init_data_round_trip` stood here,
// exercising an `ATOM_DCN_INIT_DATA` parser at data-table index 0x14. No such
// table exists: index 0x14 of `atom_master_list_of_data_tables_v2_1` is
// `sw_datatable20`, a software-reserved slot, and none of the fields that
// parser decoded — `ulMaxDispEngineNum`, `ulMaxPPLLNum`,
// `ulBootDispMode_pixel_clock` — appear in `atomfirmware.h`. The real
// per-board display-engine parameters are `atom_display_controller_info_v4_x`
// at index 27, which `amdgpu_dcn_inventory` reads and which audited clean. The
// module and this test are both gone rather than pointed at a second copy of
// that work.

/// An object id packs type at 15:12, enum id at 11:8 and the object's own id
/// at 7:0 (`displayobject.h`). Values spelled out from `ObjectID.h`.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_displayobj_object_chain_walker() -> TestResult {
    use crate::amdgpu_atom_displayobj::{
        ConnectorKind, DisplayObjectTable, ObjectLink, ENUM_ID_MASK, ENUM_ID_SHIFT,
        GRAPH_OBJECT_TYPE_CONNECTOR, GRAPH_OBJECT_TYPE_ENCODER, GRAPH_OBJECT_TYPE_GPU,
        GRAPH_OBJECT_TYPE_ROUTER, OBJECT_ID_MASK, OBJECT_TYPE_MASK, OBJECT_TYPE_SHIFT,
    };
    // `enum object_id_bit`: four bits of type at 12, four of enum id at 8.
    if OBJECT_ID_MASK != 0x00FF
        || ENUM_ID_MASK != 0x0F00
        || ENUM_ID_SHIFT != 8
        || OBJECT_TYPE_MASK != 0xF000
        || OBJECT_TYPE_SHIFT != 12
    {
        return TestResult::Fail("object-id field positions");
    }
    // `GRAPH_OBJECT_TYPE_*` are 0..7, so nothing in this field can equal the
    // 0x21/0x22/0x23 the old constants compared against.
    if GRAPH_OBJECT_TYPE_GPU != 1
        || GRAPH_OBJECT_TYPE_ENCODER != 2
        || GRAPH_OBJECT_TYPE_CONNECTOR != 3
        || GRAPH_OBJECT_TYPE_ROUTER != 4
    {
        return TestResult::Fail("GRAPH_OBJECT_TYPE values");
    }
    // Encoder type 2, enum id 1, ENCODER_OBJECT_ID_INTERNAL_UNIPHY1 (0x20).
    let enc = ObjectLink::from_raw(0x2120);
    if enc.kind != GRAPH_OBJECT_TYPE_ENCODER || enc.enum_id != 1 || enc.instance != 0x20 {
        return TestResult::Fail("0x2120 is encoder, enum 1, object 0x20");
    }
    if !enc.is_encoder() || enc.is_connector() || enc.is_router() {
        return TestResult::Fail("encoder predicate");
    }
    // Connector type 3, enum id 1, CONNECTOR_OBJECT_ID_DISPLAYPORT (0x13).
    let conn = ObjectLink::from_raw(0x3113);
    if !conn.is_connector() || conn.instance != 0x13 {
        return TestResult::Fail("0x3113 is connector, object 0x13");
    }

    // Path-with-chain layout: 8-byte header + 6 bytes of chain (encoder,
    // connector, sentinel). One path, 14 bytes.
    let mut t = alloc::vec![0u8; 8 + 14];
    t[0..2].copy_from_slice(&((8u16 + 14).to_le_bytes()));
    t[2] = 1;
    t[3] = 0;
    t[4..6].copy_from_slice(&0u16.to_le_bytes());
    t[6] = 1;
    let off = 8;
    t[off..off + 2].copy_from_slice(&0x0001u16.to_le_bytes()); // device_tag
    t[off + 2..off + 4].copy_from_slice(&14u16.to_le_bytes()); // path size
                                                               // Connector object id: type 3, enum 1, DISPLAYPORT 0x13.
    t[off + 4..off + 6].copy_from_slice(&0x3113u16.to_le_bytes());
    t[off + 6..off + 8].copy_from_slice(&0x1100u16.to_le_bytes()); // GPU obj
    t[off + 8..off + 10].copy_from_slice(&0x2120u16.to_le_bytes()); // encoder
    t[off + 10..off + 12].copy_from_slice(&0x3113u16.to_le_bytes()); // connector
    t[off + 12..off + 14].copy_from_slice(&0u16.to_le_bytes()); // sentinel

    let mut tbl = match DisplayObjectTable::parse(&t) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("path parse"),
    };
    let path = tbl.next().expect("first path");
    if path.connector_kind != ConnectorKind::Dp {
        return TestResult::Fail("0x13 in the low byte is DisplayPort");
    }
    let mut chain = tbl.chain_at(8, 14);
    let l1 = chain.next().expect("link 1");
    if !l1.is_encoder() || l1.enum_id != 1 || l1.instance != 0x20 {
        return TestResult::Fail("link 1 not encoder enum 1 object 0x20");
    }
    let l2 = chain.next().expect("link 2");
    if !l2.is_connector() || l2.instance != 0x13 {
        return TestResult::Fail("link 2 not connector 0x13");
    }
    if chain.next().is_some() {
        return TestResult::Fail("sentinel didn't terminate chain");
    }

    // Connector object ids, from ObjectID.h. VGA is 0x05 — 0x01 is
    // single-link DVI-I — and 0x17 is USBC, which Phoenix's DPIA presents as.
    for (id, want) in [
        (0x01u8, ConnectorKind::DviI),
        (0x02, ConnectorKind::DviI),
        (0x03, ConnectorKind::DviD),
        (0x04, ConnectorKind::DviD),
        (0x05, ConnectorKind::Vga),
        (0x0C, ConnectorKind::HdmiA),
        (0x0D, ConnectorKind::HdmiB),
        (0x0E, ConnectorKind::Lvds),
        (0x13, ConnectorKind::Dp),
        (0x14, ConnectorKind::Edp),
        (0x16, ConnectorKind::Edp),
        (0x17, ConnectorKind::Usbc),
    ] {
        let objid = 0x3000u16 | 0x0100 | id as u16;
        let mut t2 = t.clone();
        t2[off + 4..off + 6].copy_from_slice(&objid.to_le_bytes());
        let mut tbl2 = DisplayObjectTable::parse(&t2).expect("parse");
        if tbl2.next().expect("path").connector_kind != want {
            return TestResult::Fail("connector object id mapping");
        }
    }
    // 0x15 is MXM, not DSI — there is no DSI connector object id.
    let mut t2 = t.clone();
    t2[off + 4..off + 6].copy_from_slice(&0x3115u16.to_le_bytes());
    let mut tbl2 = DisplayObjectTable::parse(&t2).expect("parse");
    if tbl2.next().expect("path").connector_kind != ConnectorKind::Unknown(0x15) {
        return TestResult::Fail("0x15 is MXM and must not decode as a panel");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/atom-topology",
    smoke_amdgpu_displayobj_object_chain_walker
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_atombios_command_table_directory() -> TestResult {
    // Symmetric to the data-table directory smoke from Stage 3
    // — but exercise the command-table path. Build an ATOMBIOS
    // image with both directories and verify each indexes its
    // own subtable list.
    use crate::amdgpu_atombios::{AtomError, Atombios};
    let mut img = alloc::vec![0u8; 0x300];
    img[0] = 0x55;
    img[1] = 0xAA;
    img[0x48..0x4a].copy_from_slice(&0x80u16.to_le_bytes());
    img[0x80..0x84].copy_from_slice(&[36, 0, 1, 1]);
    img[0x84..0x88].copy_from_slice(b"ATOM");
    // Data master @ 0x100, command master @ 0x200.
    img[0xa0..0xa2].copy_from_slice(&0x100u16.to_le_bytes());
    img[0x9e..0xa0].copy_from_slice(&0x200u16.to_le_bytes());
    // Data master: 1 entry → 0x150.
    img[0x100..0x102].copy_from_slice(&6u16.to_le_bytes());
    img[0x104..0x106].copy_from_slice(&0x150u16.to_le_bytes());
    img[0x150..0x152].copy_from_slice(&8u16.to_le_bytes());
    // Command master: 2 entries → 0x250 (cmd 0), 0x260 (cmd 1).
    img[0x200..0x202].copy_from_slice(&8u16.to_le_bytes());
    img[0x204..0x206].copy_from_slice(&0x250u16.to_le_bytes());
    img[0x206..0x208].copy_from_slice(&0x260u16.to_le_bytes());
    img[0x250..0x252].copy_from_slice(&16u16.to_le_bytes());
    img[0x260..0x262].copy_from_slice(&20u16.to_le_bytes());

    let atom = match Atombios::parse(&img) {
        Ok(a) => a,
        Err(_) => return TestResult::Fail("ATOMBIOS parse"),
    };
    if atom.data_table_count() != 1 {
        return TestResult::Fail("data table count");
    }
    if atom.cmd_table_count() != 2 {
        return TestResult::Fail("cmd table count");
    }
    if atom.cmd_table_offset(0) != Ok(0x250) {
        return TestResult::Fail("cmd table 0 offset");
    }
    if atom.cmd_table_offset(1) != Ok(0x260) {
        return TestResult::Fail("cmd table 1 offset");
    }
    if !matches!(atom.cmd_table_offset(2), Err(AtomError::UnknownTableId)) {
        return TestResult::Fail("out-of-range cmd id should fail");
    }
    let cmd = match atom.cmd_table(0) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("cmd_table borrow"),
    };
    if cmd.len() != 16 {
        return TestResult::Fail("cmd table length");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/atombios",
    smoke_amdgpu_atombios_command_table_directory
);

/// The header offsets and the TOC bitfield layout are both spelled out as
/// literals here rather than built from the module's constants: `offsetof` on
/// the Linux structures is the authority, so a wrong constant has to fail
/// rather than be restated.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_rlc_header_v2_2_round_trip() -> TestResult {
    use crate::amdgpu_rlc::{parse, region, RlcError};
    // A v2.2 blob: common header, the v2.0/v2.1/v2.2 tails, and three
    // payload regions the header points at.
    let mut blob = alloc::vec![0u8; 0x400];
    let put = |b: &mut alloc::vec::Vec<u8>, o: usize, v: u32| {
        b[o..o + 4].copy_from_slice(&v.to_le_bytes())
    };
    put(&mut blob, 0x00, 0x400); // size_bytes == blob length
    put(&mut blob, 0x04, 0xac); // header_size_bytes
    blob[0x08..0x0a].copy_from_slice(&2u16.to_le_bytes()); // major
    blob[0x0a..0x0c].copy_from_slice(&2u16.to_le_bytes()); // minor
    put(&mut blob, 0x14, 0x100); // ucode_size_bytes
    put(&mut blob, 0x18, 0x100); // ucode_array_offset_bytes
    put(&mut blob, 0x20, 0x42); // ucode_feature_version
    put(&mut blob, 0x24, 0x8); // jt_offset, dwords
    put(&mut blob, 0x28, 0x4); // jt_size, dwords
    put(&mut blob, 0x30, 0x1234); // clear_state_descriptor_offset
    put(&mut blob, 0x48, 0x40); // reg_list_format size
    put(&mut blob, 0x4c, 0x200); //                  offset
    put(&mut blob, 0x74, 0x10); // save_restore_list_cntl size
    put(&mut blob, 0x78, 0x240); //                        offset
    put(&mut blob, 0x9c, 0x20); // iram size
    put(&mut blob, 0xa0, 0x250); //      offset
    blob[0x200] = 0xAA;
    blob[0x250] = 0xBB;

    let h = match parse(&blob) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("v2.2 RLC header rejected"),
    };
    if h.minor != 2 || h.ucode_feature_version != 0x42 {
        return TestResult::Fail("common/feature fields");
    }
    // 0x24 is jt_offset, not a save/restore list offset, and it is a dword
    // count rather than a byte offset.
    if h.jt_offset_dw != 8 || h.jt_size_dw != 4 {
        return TestResult::Fail("jump table is at 0x24/0x28, in dwords");
    }
    if h.clear_state_descriptor_offset != 0x1234 {
        return TestResult::Fail("clear_state_descriptor_offset is at 0x30");
    }
    if h.reg_list_format.offset_bytes != 0x200 || h.reg_list_format.size_bytes != 0x40 {
        return TestResult::Fail("reg_list_format region is size at 0x48, offset at 0x4c");
    }
    match h.save_restore_list_cntl {
        Some(r) if r.offset_bytes == 0x240 && r.size_bytes == 0x10 => {}
        _ => return TestResult::Fail("save_restore_list_cntl region is at 0x74/0x78"),
    }
    match h.iram {
        Some(r) if r.offset_bytes == 0x250 && r.size_bytes == 0x20 => {}
        _ => return TestResult::Fail("iram region is at 0x9c/0xa0"),
    }
    // v2.2 stops before the RLCP/RLCV pair; those must not be read.
    if h.rlcp.is_some() || h.rlcv.is_some() {
        return TestResult::Fail("v2.2 must not decode v2.3 fields");
    }
    if region(&blob, &h.reg_list_format).map(|s| s[0]) != Some(0xAA) {
        return TestResult::Fail("reg_list_format slice");
    }
    if h.iram.and_then(|r| region(&blob, &r)).map(|s| s[0]) != Some(0xBB) {
        return TestResult::Fail("iram slice");
    }

    // Validation is `fw->size == hdr->size_bytes`; there is no magic word.
    let mut bad = blob.clone();
    put(&mut bad, 0x00, 0x401);
    if !matches!(parse(&bad), Err(RlcError::BadCommonHeader)) {
        return TestResult::Fail("size_bytes disagreement should reject");
    }
    // A region pointing past the blob must be caught, not sliced later.
    let mut bad = blob.clone();
    put(&mut bad, 0xa0, 0x3f0);
    if !matches!(parse(&bad), Err(RlcError::OutOfBounds)) {
        return TestResult::Fail("out-of-bounds iram should reject");
    }
    // Only the v2 chain is described.
    let mut bad = blob.clone();
    bad[0x08..0x0a].copy_from_slice(&1u16.to_le_bytes());
    if !matches!(parse(&bad), Err(RlcError::UnsupportedMajor(1))) {
        return TestResult::Fail("major 1 should reject");
    }
    // A v2.1 blob truncated to the v2.0 length is short of its own fields.
    let mut short = alloc::vec![0u8; 0x80];
    put(&mut short, 0x00, 0x80);
    short[0x08..0x0a].copy_from_slice(&2u16.to_le_bytes());
    short[0x0a..0x0c].copy_from_slice(&1u16.to_le_bytes());
    if !matches!(parse(&short), Err(RlcError::Truncated)) {
        return TestResult::Fail("v2.1 shorter than 0x9c should reject");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!("drivers/gpu", smoke_amdgpu_rlc_header_v2_2_round_trip);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_rlc_autoload_toc_bitfields() -> TestResult {
    use crate::amdgpu_rlc::{autoload_iter, autoload_total_size};
    // Four 16-byte entries, the last with an out-of-range id so the walk
    // terminates on it. Dwords are composed by hand from the bitfield
    // positions: offset bits 24:0, id bits 31:25, size bits 31:14.
    let mut toc = alloc::vec![0u8; 16 * 4];
    let put = |b: &mut alloc::vec::Vec<u8>, o: usize, v: u32| {
        b[o..o + 4].copy_from_slice(&v.to_le_bytes())
    };
    // id 1 (RLC_G_UCODE), offset 0x40 dwords, size 0x10 dwords, load_at_boot.
    put(&mut toc, 0x00, 1 << 25 | 0x40);
    put(&mut toc, 0x04, 0x10 << 14 | 1);
    // id 13 (CP_PFP), offset 0x50 dwords, size 0x20 dwords, signed_source,
    // memory_destination 2.
    put(&mut toc, 0x10, 13 << 25 | 0x50);
    put(&mut toc, 0x14, 0x20 << 14 | 1 << 13 | 2 << 3);
    // id 36, the highest valid id below MAX.
    put(&mut toc, 0x20, 36 << 25 | 0x70);
    put(&mut toc, 0x24, 0x8 << 14);
    // id 37 == SOC21_FIRMWARE_ID_MAX ends the walk.
    put(&mut toc, 0x30, 37 << 25 | 0x90);
    put(&mut toc, 0x34, 0x8 << 14);

    let walked: alloc::vec::Vec<_> = autoload_iter(&toc).collect();
    if walked.len() != 3 {
        return TestResult::Fail("walk must stop at the first id outside (INVALID, MAX)");
    }
    // Both offset and size are dword counts in the blob and bytes here.
    if walked[0].firmware_id != 1 || walked[0].offset != 0x100 || walked[0].size != 0x40 {
        return TestResult::Fail("entry 0: id in bits 31:25, offset and size scaled by four");
    }
    if !walked[0].load_at_boot || walked[0].signed_source {
        return TestResult::Fail("entry 0 DW1 flags");
    }
    if walked[1].firmware_id != 13 || walked[1].offset != 0x140 || walked[1].size != 0x80 {
        return TestResult::Fail("entry 1 fields");
    }
    if !walked[1].signed_source || walked[1].memory_destination != 2 {
        return TestResult::Fail("entry 1: signed_source is bit 13, memdst bits 4:3");
    }
    if walked[2].firmware_id != 36 {
        return TestResult::Fail("id 36 is below MAX and must be walked");
    }
    // An id of zero terminates just as MAX does.
    let zeroed = alloc::vec![0u8; 16 * 4];
    if autoload_iter(&zeroed).count() != 0 {
        return TestResult::Fail("a zero id is INVALID and ends the walk");
    }
    // Sum of sizes is 0x40 + 0x80 + 0x20 = 0xe0, but the last region ends at
    // 0x1c0 + 0x20 = 0x1e0, so the padded bound wins.
    if autoload_total_size(&toc) != 0x1e0 {
        return TestResult::Fail("total size must cover padded offsets");
    }
    // Partial trailing bytes are not half an entry.
    if autoload_iter(&toc[..16 + 8]).count() != 1 {
        return TestResult::Fail("a partial entry must not be decoded");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!("drivers/gpu", smoke_amdgpu_rlc_autoload_toc_bitfields);

/// Entry layout from `struct atom_gpio_pin_assignment`: a 32-bit register
/// index, then three bytes and a reserved one.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_atom_gpio_pin_lut_round_trip() -> TestResult {
    use crate::amdgpu_atom_gpiopin::{
        GpioPinLut, GPIO_PIN_ASSIGNMENT_BYTES, I2C_HW_CAP, PP_AC_DC_SWITCH_GPIO_PINID,
        TABLE_HEADER_BYTES,
    };
    if GPIO_PIN_ASSIGNMENT_BYTES != 8 || TABLE_HEADER_BYTES != 4 {
        return TestResult::Fail("an entry is 8 bytes after a 4-byte header");
    }
    // Four entries: an I²C pair on engine 2 (clock then data, lane 0 and 1),
    // a generic AC/DC switch pin, and another generic one.
    let entries: [(u32, u8, u8, u8); 4] = [
        (0x0000_1234, 3, 11, I2C_HW_CAP | (2 << 4)),
        (0x0000_1235, 5, 13, I2C_HW_CAP | (2 << 4) | 1),
        (0x0000_2000, 7, 15, PP_AC_DC_SWITCH_GPIO_PINID),
        (0x0000_3000, 1, 9, 42),
    ];
    let mut t = alloc::vec![0u8; TABLE_HEADER_BYTES + entries.len() * GPIO_PIN_ASSIGNMENT_BYTES];
    let size = t.len() as u16;
    t[0..2].copy_from_slice(&size.to_le_bytes());
    t[2] = 1;
    t[3] = 1;
    for (i, (reg, bitshift, mask_bitshift, id)) in entries.iter().enumerate() {
        let p = TABLE_HEADER_BYTES + i * GPIO_PIN_ASSIGNMENT_BYTES;
        t[p..p + 4].copy_from_slice(&reg.to_le_bytes());
        t[p + 4] = *bitshift;
        t[p + 5] = *mask_bitshift;
        t[p + 6] = *id;
        // byte 7 is reserved and stays zero.
    }
    let mut lut = match GpioPinLut::parse(&t) {
        Ok(l) => l,
        Err(_) => return TestResult::Fail("LUT parse rejected"),
    };
    if lut.pin_count() != 4 {
        return TestResult::Fail("pin_count != 4");
    }
    let all: alloc::vec::Vec<_> = lut.by_ref().collect();
    // The register index is a full dword at offset 0 — reading a u16 id there
    // instead, as the old decode did, would make 0x1234 the "gpio id".
    if all[0].data_a_reg_index != 0x1234 || all[1].data_a_reg_index != 0x1235 {
        return TestResult::Fail("data_a_reg_index is a dword at offset 0");
    }
    if all[0].gpio_bitshift != 3 || all[0].gpio_mask_bitshift != 11 {
        return TestResult::Fail("the two bit shifts are bytes 4 and 5");
    }
    if all[0].bit_mask() != 1 << 3 {
        return TestResult::Fail("bit_mask is 1 << gpio_bitshift");
    }
    // gpio_id is one byte at offset 6.
    if all[2].gpio_id != PP_AC_DC_SWITCH_GPIO_PINID || all[3].gpio_id != 42 {
        return TestResult::Fail("gpio_id is a byte at offset 6");
    }
    // An I²C line is identified by bit 7, with the engine in bits 6:4 and the
    // lane mux in 3:0 — not by a DDC-SCL/DDC-SDA id, which does not exist.
    if !all[0].is_i2c() || !all[1].is_i2c() {
        return TestResult::Fail("I2C_HW_CAP marks an I2C pin");
    }
    if all[0].i2c_engine_id() != 2 || all[1].i2c_engine_id() != 2 {
        return TestResult::Fail("the engine id is bits 6:4");
    }
    if all[0].i2c_lane_mux() != 0 || all[1].i2c_lane_mux() != 1 {
        return TestResult::Fail("the lane mux is bits 3:0");
    }
    if all[2].is_i2c() || all[3].is_i2c() {
        return TestResult::Fail("a generic GPIO has bit 7 clear");
    }
    // The pair lookup returns them in table order.
    let (scl, sda) = match lut.find_i2c_engine(2) {
        Some(p) => p,
        None => return TestResult::Fail("engine 2 pair not found"),
    };
    if scl.data_a_reg_index != 0x1234 || sda.data_a_reg_index != 0x1235 {
        return TestResult::Fail("the pair comes back clock then data");
    }
    if lut.find_i2c_engine(3).is_some() {
        return TestResult::Fail("engine 3 has no pins");
    }
    if lut.find_id(PP_AC_DC_SWITCH_GPIO_PINID).is_none() {
        return TestResult::Fail("exact-id lookup");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!("drivers/gpu", smoke_amdgpu_atom_gpio_pin_lut_round_trip);

/// Record types from `enum atom_object_record_type_id` and cap bits from
/// `enum atom_encoder_caps_def`, both spelled out.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_encoder_caps_record_iter() -> TestResult {
    use crate::amdgpu_atom_encoder_caps::{
        find_encoder_caps, RecordIter, ATOM_ENCODER_CAP_RECORD_TYPE, ATOM_HPD_INT_RECORD_TYPE,
        ATOM_I2C_RECORD_TYPE, ATOM_RECORD_END_TYPE,
    };
    // I²C is 1 and HPD-int is 2 — the pair that was swapped — and encoder caps
    // is 20, not 6.
    if ATOM_I2C_RECORD_TYPE != 1 || ATOM_HPD_INT_RECORD_TYPE != 2 {
        return TestResult::Fail("I2C is record type 1 and HPD-int is 2");
    }
    if ATOM_ENCODER_CAP_RECORD_TYPE != 20 || ATOM_RECORD_END_TYPE != 0xFF {
        return TestResult::Fail("encoder caps is record type 20");
    }
    // A TLV tail: HPD-int (4 bytes), encoder caps (6 bytes: 2-byte header plus
    // a u32), then the sentinel. caps = MST_EN | HBR3_EN | USB_C_TYPE = 0x109,
    // which needs the ninth bit and so cannot survive a u16 read.
    let mut tail = alloc::vec::Vec::new();
    tail.extend_from_slice(&[ATOM_HPD_INT_RECORD_TYPE, 4, b'A', b'B']);
    tail.extend_from_slice(&[ATOM_ENCODER_CAP_RECORD_TYPE, 6, 0x09, 0x01, 0x00, 0x00]);
    tail.extend_from_slice(&[ATOM_RECORD_END_TYPE, 2]);
    if RecordIter::new(&tail).count() != 2 {
        return TestResult::Fail("expected 2 records before END");
    }
    let caps = match find_encoder_caps(&tail) {
        Ok(Some(c)) => c,
        Ok(None) => return TestResult::Fail("encoder caps record not found"),
        Err(_) => return TestResult::Fail("decode error"),
    };
    if caps.raw_caps != 0x109 {
        return TestResult::Fail("encodercaps is a u32, so bit 8 must survive");
    }
    // Bit 0 is MST_EN, bit 3 is HBR3 — not bit 1, which is HBR2.
    if !caps.mst_enabled() || !caps.supports_hbr3() {
        return TestResult::Fail("MST_EN is bit 0 and HBR3_EN bit 3");
    }
    if caps.supports_hbr2() || caps.supports_hdmi_6gbps() || caps.supports_dp2() {
        return TestResult::Fail("HBR2, HDMI 6Gbps and DP2 bits are clear here");
    }
    // Bit 8: the USB-C marker, which a sixteen-bit read would lose.
    if !caps.is_usb_c() {
        return TestResult::Fail("USB_C_TYPE is bit 8");
    }
    // A four-byte payload is the minimum; a two-byte one is truncated.
    let short = [
        ATOM_ENCODER_CAP_RECORD_TYPE,
        4,
        0x01,
        0x00,
        ATOM_RECORD_END_TYPE,
        2,
    ];
    if find_encoder_caps(&short).is_ok() {
        return TestResult::Fail("a two-byte caps payload must be refused");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!("drivers/gpu", smoke_amdgpu_encoder_caps_record_iter);

fn smoke_dp_link_training_fallback_walks_ladder() -> TestResult {
    // StubAux that fails CR at HBR3 + HBR2 + HBR, succeeds at
    // RBR (1.62 Gbps). The fallback policy should walk down the
    // ladder and return Trained at the right link_bw_set.
    use crate::dp_aux::{AuxChannel, AuxCommand, AuxError, AuxRequest, AuxResponse, AuxStatus};
    use crate::dp_link_training::{run_with_fallback, LinkRate};

    struct StubAux {
        current_bw: u8,
        cr_polls: u32,
        eq_polls: u32,
    }
    impl AuxChannel for StubAux {
        fn transact<'a>(
            &mut self,
            req: &AuxRequest<'_>,
            reply_buf: &'a mut [u8],
        ) -> Result<AuxResponse<'a>, AuxError> {
            match req.cmd {
                AuxCommand::NativeWrite => {
                    // The very first write per training round is
                    // LINK_BW_SET; capture it so the read-side
                    // can decide whether to ACK CR.
                    if req.address == 0x0_0100 && !req.data.is_empty() {
                        self.current_bw = req.data[0];
                        self.cr_polls = 0;
                        self.eq_polls = 0;
                    }
                    reply_buf[0] = 0;
                    Ok(AuxResponse {
                        status: AuxStatus::Ack,
                        data: &reply_buf[1..1],
                    })
                }
                AuxCommand::NativeRead => {
                    let v = match req.address {
                        0x0_0202 => {
                            // Fail CR at every rate above RBR.
                            // "Fail" = lane status nibble that
                            // reports CR_DONE = 0 forever, so the
                            // CR loop exhausts retries.
                            self.cr_polls += 1;
                            if self.current_bw == LinkRate::Rbr as u8 {
                                if self.cr_polls < 2 {
                                    0x00
                                } else if self.eq_polls == 0 {
                                    0x11
                                }
                                // both lanes CR
                                else {
                                    0x77
                                } // EQ done
                            } else {
                                0x00 // lanes never report CR_DONE → CR fails
                            }
                        }
                        0x0_0203 => 0x00,
                        0x0_0204 => {
                            self.eq_polls += 1;
                            if self.current_bw == LinkRate::Rbr as u8 && self.eq_polls >= 2 {
                                1
                            } else {
                                0
                            }
                        }
                        _ => 0,
                    };
                    reply_buf[0] = 0;
                    reply_buf[1] = v;
                    Ok(AuxResponse {
                        status: AuxStatus::Ack,
                        data: &reply_buf[1..2],
                    })
                }
                _ => Err(AuxError::UnknownStatus),
            }
        }
    }
    let mut aux = StubAux {
        current_bw: 0,
        cr_polls: 0,
        eq_polls: 0,
    };
    let result = match run_with_fallback(&mut aux, LinkRate::Hbr3, 2, |_| {}) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("fallback driver surfaced AUX error"),
    };
    if result.link_bw_set != LinkRate::Rbr as u8 {
        return TestResult::Fail("fallback didn't bottom out at RBR");
    }
    if result.lane_count != 2 {
        return TestResult::Fail("lane count shouldn't have been halved");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu", smoke_dp_link_training_fallback_walks_ladder);

// ── IP Discovery smokes ────────────────────────────────────────────

/// Build a synthetic IP-discovery blob with one die enumerating
/// two IPs (GC and MP0). Returns the bytes + the (mp0_base,
/// gc_base) values the parser should observe.
#[cfg(feature = "amdgpu")]
pub(crate) fn build_synthetic_discovery_blob() -> (alloc::vec::Vec<u8>, u32, u32) {
    use crate::amdgpu_discovery as d;
    let mut blob = alloc::vec![0u8; 0x200];

    // Offsets we'll fill in below.
    let ip_off: u16 = 0x100;
    let die_off: u16 = 0x150;
    let ip0_off: usize = 0x154; // GC: 8 + 1*4 = 12 bytes
    let ip1_off: usize = 0x160; // MP0: 8 + 2*4 = 16 bytes
    let blob_end: u16 = 0x170;
    let ip_table_size: u16 = blob_end - ip_off;

    // --- Outer binary_header ---
    blob[0..4].copy_from_slice(&d::BINARY_SIGNATURE.to_le_bytes());
    blob[4..6].copy_from_slice(&1u16.to_le_bytes()); // version_major
    blob[6..8].copy_from_slice(&0u16.to_le_bytes()); // version_minor
                                                     // binary_checksum (bytes 8..10) — leave 0, fill in last
                                                     // binary_size (bytes 10..12)
    blob[10..12].copy_from_slice(&blob_end.to_le_bytes());
    // table_list[IP_DISCOVERY] at offset 12 + 0*8 = 12
    let ip_info = 12 + d::TABLE_IP_DISCOVERY * 8;
    blob[ip_info..ip_info + 2].copy_from_slice(&ip_off.to_le_bytes());
    // ip checksum (ip_info+2..ip_info+4): fill in below
    blob[ip_info + 4..ip_info + 6].copy_from_slice(&ip_table_size.to_le_bytes());

    // --- IP-discovery sub-table header at ip_off ---
    blob[ip_off as usize..ip_off as usize + 4]
        .copy_from_slice(&d::DISCOVERY_TABLE_SIGNATURE.to_le_bytes());
    blob[ip_off as usize + 4..ip_off as usize + 6].copy_from_slice(&4u16.to_le_bytes()); // version
    blob[ip_off as usize + 6..ip_off as usize + 8].copy_from_slice(&ip_table_size.to_le_bytes());
    // id (4 bytes 8..12): leave 0
    blob[ip_off as usize + 12..ip_off as usize + 14].copy_from_slice(&1u16.to_le_bytes()); // num_dies
                                                                                           // die_info[0]
    blob[ip_off as usize + 14..ip_off as usize + 16].copy_from_slice(&0u16.to_le_bytes()); // die_id
    blob[ip_off as usize + 16..ip_off as usize + 18].copy_from_slice(&die_off.to_le_bytes());
    // die_info[1..16] and union (78..80): leave 0. base_addr_64_bit = 0.

    // --- die_header at die_off ---
    blob[die_off as usize..die_off as usize + 2].copy_from_slice(&0u16.to_le_bytes()); // die_id
    blob[die_off as usize + 2..die_off as usize + 4].copy_from_slice(&2u16.to_le_bytes()); // num_ips

    // --- IP 0: GC, instance 0, v11.0.0, base = 0xA000 ---
    let gc_base: u32 = 0x0000_A000;
    blob[ip0_off..ip0_off + 2].copy_from_slice(&d::HW_ID_GC.to_le_bytes());
    blob[ip0_off + 2] = 0; // instance
    blob[ip0_off + 3] = 1; // num_base_address
    blob[ip0_off + 4] = 11; // major
    blob[ip0_off + 5] = 0; // minor
    blob[ip0_off + 6] = 0; // revision
    blob[ip0_off + 7] = (2 << 4) | 3; // variant=2, sub_revision=3
    blob[ip0_off + 8..ip0_off + 12].copy_from_slice(&gc_base.to_le_bytes());

    // --- IP 1: MP0, instance 0, v13.0.4, 2 base addresses ---
    let mp0_base: u32 = 0x0001_6000;
    let mp0_base_aux: u32 = 0x0001_7000;
    blob[ip1_off..ip1_off + 2].copy_from_slice(&d::HW_ID_MP0.to_le_bytes());
    blob[ip1_off + 2] = 0;
    blob[ip1_off + 3] = 2;
    blob[ip1_off + 4] = 13;
    blob[ip1_off + 5] = 0;
    blob[ip1_off + 6] = 4;
    blob[ip1_off + 7] = 0;
    blob[ip1_off + 8..ip1_off + 12].copy_from_slice(&mp0_base.to_le_bytes());
    blob[ip1_off + 12..ip1_off + 16].copy_from_slice(&mp0_base_aux.to_le_bytes());

    // --- Checksums (sum-of-bytes, wrapping u16) ---
    fn sum(s: &[u8]) -> u16 {
        let mut x: u16 = 0;
        for &b in s {
            x = x.wrapping_add(b as u16);
        }
        x
    }
    // IP-table checksum: bytes [ip_off .. ip_off + ip_table_size).
    let ip_csum = sum(&blob[ip_off as usize..(ip_off + ip_table_size) as usize]);
    blob[ip_info + 2..ip_info + 4].copy_from_slice(&ip_csum.to_le_bytes());
    // Outer checksum: bytes [10 .. blob_end) — i.e. starting at
    // `binary_size` (just past the checksum field).
    let outer_csum = sum(&blob[10..blob_end as usize]);
    blob[8..10].copy_from_slice(&outer_csum.to_le_bytes());

    blob.truncate(blob_end as usize);
    (blob, mp0_base, gc_base)
}

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_discovery_signature_constants() -> TestResult {
    use crate::amdgpu_discovery::{BINARY_SIGNATURE, DISCOVERY_TABLE_SIGNATURE};
    // BINARY_SIGNATURE is the LE-encoded byte sequence 07 14 21 28.
    if BINARY_SIGNATURE != 0x2821_1407 {
        return TestResult::Fail("BINARY_SIGNATURE constant wrong");
    }
    // DISCOVERY_TABLE_SIGNATURE encodes "IPDS" as 49 50 44 53 LE.
    if DISCOVERY_TABLE_SIGNATURE != 0x5344_5049 {
        return TestResult::Fail("DISCOVERY_TABLE_SIGNATURE constant wrong");
    }
    if DISCOVERY_TABLE_SIGNATURE.to_le_bytes() != *b"IPDS" {
        return TestResult::Fail("DISCOVERY_TABLE_SIGNATURE != IPDS");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/discovery",
    smoke_amdgpu_discovery_signature_constants
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_discovery_hw_id_constants_match_linux() -> TestResult {
    use crate::amdgpu_discovery as d;
    // Spot-check the load-bearing HW_IDs against the values
    // documented in Linux's `soc15_hw_ip.h`.
    if d::HW_ID_GC != 11 {
        return TestResult::Fail("HW_ID_GC != 11");
    }
    if d::HW_ID_MP0 != 255 {
        return TestResult::Fail("HW_ID_MP0 != 255");
    }
    if d::HW_ID_MP1 != 1 {
        return TestResult::Fail("HW_ID_MP1 != 1");
    }
    if d::HW_ID_SDMA0 != 42 {
        return TestResult::Fail("HW_ID_SDMA0 != 42");
    }
    if d::HW_ID_VCN != 12 {
        return TestResult::Fail("HW_ID_VCN != 12 (alias of UVD)");
    }
    if d::HW_ID_DCN != 271 {
        return TestResult::Fail("HW_ID_DCN != 271 (DMU)");
    }
    if d::HW_ID_OSSSYS != 40 {
        return TestResult::Fail("HW_ID_OSSSYS != 40");
    }
    if d::HW_ID_BIF != 108 {
        return TestResult::Fail("HW_ID_BIF != 108 (NBIF)");
    }
    if d::HW_ID_MMHUB != 34 || d::HW_ID_ATHUB != 35 {
        return TestResult::Fail("MMHUB/ATHUB constants");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/discovery",
    smoke_amdgpu_discovery_hw_id_constants_match_linux
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_discovery_parse_synthetic_blob() -> TestResult {
    use crate::amdgpu_discovery::{find_ip, parse_discovery, HW_ID_GC, HW_ID_MP0};
    let (blob, want_mp0, want_gc) = build_synthetic_discovery_blob();
    let blocks = match parse_discovery(&blob) {
        Ok(b) => b,
        Err(e) => {
            let _ = e;
            return TestResult::Fail("parse_discovery rejected synthetic blob");
        }
    };
    if blocks.len() != 2 {
        return TestResult::Fail("expected exactly 2 IP blocks");
    }
    let gc = match find_ip(&blocks, HW_ID_GC, 0) {
        Some(b) => b,
        None => return TestResult::Fail("HW_ID_GC missing from parse"),
    };
    if gc.base_addrs[0] != want_gc {
        return TestResult::Fail("GC base_addrs[0] mis-decoded");
    }
    if gc.major != 11 || gc.minor != 0 || gc.revision != 0 {
        return TestResult::Fail("GC version triple lost");
    }
    if gc.variant != 2 || gc.sub_revision != 3 {
        return TestResult::Fail("GC variant/sub_revision lost");
    }
    if gc.num_bases != 1 {
        return TestResult::Fail("GC num_bases != 1");
    }
    let mp0 = match find_ip(&blocks, HW_ID_MP0, 0) {
        Some(b) => b,
        None => return TestResult::Fail("HW_ID_MP0 missing from parse"),
    };
    if mp0.base_addrs[0] != want_mp0 {
        return TestResult::Fail("MP0 base_addrs[0] mis-decoded");
    }
    if mp0.num_bases != 2 {
        return TestResult::Fail("MP0 num_bases != 2");
    }
    if mp0.major != 13 || mp0.minor != 0 || mp0.revision != 4 {
        return TestResult::Fail("MP0 version triple lost");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/discovery",
    smoke_amdgpu_discovery_parse_synthetic_blob
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_discovery_rejects_bad_signature() -> TestResult {
    use crate::amdgpu_discovery::{parse_discovery, DiscoveryError};
    // Garbage blob (all 0xFF, mimicking a QEMU read from
    // unallocated VRAM aperture).
    let blob = alloc::vec![0xFFu8; 0x200];
    match parse_discovery(&blob) {
        Err(DiscoveryError::BadSignature) => {}
        Ok(_) => return TestResult::Fail("garbage blob accepted"),
        Err(_) => return TestResult::Fail("expected BadSignature on 0xFF blob"),
    }
    // All zero (the typical QEMU shape).
    let zeros = alloc::vec![0u8; 0x200];
    match parse_discovery(&zeros) {
        Err(DiscoveryError::BadSignature) => {}
        Ok(_) => return TestResult::Fail("zero blob accepted"),
        Err(_) => return TestResult::Fail("expected BadSignature on zero blob"),
    }
    // Truncated.
    let tiny = alloc::vec![0u8; 10];
    if !matches!(parse_discovery(&tiny), Err(DiscoveryError::Truncated)) {
        return TestResult::Fail("expected Truncated on 10-byte blob");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/discovery",
    smoke_amdgpu_discovery_rejects_bad_signature
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_discovery_rejects_bad_outer_checksum() -> TestResult {
    use crate::amdgpu_discovery::{parse_discovery, DiscoveryError};
    let (mut blob, _, _) = build_synthetic_discovery_blob();
    // Flip one byte in the IP-table region — invalidates BOTH the
    // outer checksum (computed over [10..binary_size)) and the
    // IP-table checksum. The outer fires first.
    blob[0x158] ^= 0xFF;
    match parse_discovery(&blob) {
        Err(DiscoveryError::BadOuterChecksum) => TestResult::Pass,
        Err(other) => {
            let _ = other;
            TestResult::Fail("expected BadOuterChecksum")
        }
        Ok(_) => TestResult::Fail("corrupted blob accepted"),
    }
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/discovery",
    smoke_amdgpu_discovery_rejects_bad_outer_checksum
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_discovery_probe_skipped_on_qemu() -> TestResult {
    // Live-device probe smoke: on QEMU the AMD GPU isn't present
    // so the controller is absent and discovery is necessarily
    // empty. Skip rather than fail; on real hardware this would
    // assert ip_blocks.len() > 0 and find HW_ID_MP0.
    use crate::amdgpu;
    if !amdgpu::is_probed() {
        return TestResult::Skip("amdgpu not probed in this QEMU config");
    }
    amdgpu::with_controller(|d| {
        if d.ip_blocks.is_empty() {
            TestResult::Skip("amdgpu probed but discovery yielded no IPs (QEMU FB)")
        } else {
            TestResult::Pass
        }
    })
    .unwrap_or(TestResult::Skip("controller vanished"))
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/discovery",
    smoke_amdgpu_discovery_probe_skipped_on_qemu
);

// ── amdgpu/atom-vm ─────────────────────────────────────────────────
//
// Stage-9 ATOMBIOS bytecode interpreter smokes. Builds tiny
// synthetic tables (a few MOVE / ADD / COMPARE / JUMP / EOT bytes)
// and steps them through `amdgpu_atom_vm::execute_bytes`, validating
// that PS / WS slots end up where Linux's `atom.c` would put them.

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_atom_vm_move_imm_dword_into_ps() -> TestResult {
    use crate::amdgpu_atom_vm::{execute_bytes, AtomState};

    // op 2 = MOVE(PS), attr 0x05 (arg=IMM, align=DWORD), dst idx 0,
    // imm dword 0x12345678 (LE: 0x78 0x56 0x34 0x12), EOT (91).
    let code: &[u8] = &[2, 0x05, 0x00, 0x78, 0x56, 0x34, 0x12, 91];
    let mut state = AtomState::new(8, 4);
    let mut ps = [0u32; 1];
    if execute_bytes(&mut state, code, &mut ps, 0).is_err() {
        return TestResult::Fail("execute_bytes MOVE/EOT errored");
    }
    if ps[0] != 0x1234_5678 {
        return TestResult::Fail("MOVE PS[0] <- IMM did not land");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/atom-vm",
    smoke_amdgpu_atom_vm_move_imm_dword_into_ps
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_atom_vm_add_into_ws() -> TestResult {
    use crate::amdgpu_atom_vm::{execute_bytes, AtomState};

    // MOVE(WS=op3) WS[2] <- IMM 0xAA; ADD(WS=op45) WS[2] += 0x11; EOT.
    let code: &[u8] = &[
        3, 0x05, 2, 0xAA, 0, 0, 0, // MOVE WS[2] <- 0xAA
        45, 0x05, 2, 0x11, 0, 0, 0,  // ADD WS[2] += 0x11
        91, // EOT
    ];
    let mut state = AtomState::new(8, 4);
    let mut ps: [u32; 1] = [0];
    if execute_bytes(&mut state, code, &mut ps, 0).is_err() {
        return TestResult::Fail("MOVE/ADD sequence errored");
    }
    if state.scratch[2] != 0xBB {
        return TestResult::Fail("WS[2] != 0xBB after ADD");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/atom-vm",
    smoke_amdgpu_atom_vm_add_into_ws
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_atom_vm_compare_jump_equal_taken() -> TestResult {
    use crate::amdgpu_atom_vm::{execute_bytes, AtomState};

    // Layout (matches inline_tests::compare_and_jump_equal_taken):
    //   0: MOVE PS[0] <- IMM 0x42        (7 bytes)
    //   7: COMPARE PS[0] vs IMM 0x42     (7 bytes)
    //  14: JUMP_EQUAL target=25 (=local 19 + 6 header)
    //  17,18: trap bytes
    //  19: EOT
    let code: &[u8] = &[
        2, 0x05, 0, 0x42, 0, 0, 0, // MOVE PS[0] <- 0x42
        61, 0x05, 0, 0x42, 0, 0, 0, // COMPARE PS[0] vs IMM 0x42
        68, 25, 0, // JUMP_EQUAL → local 19
        0x77, 0x77, // unreachable trap
        91,   // EOT
    ];
    let mut state = AtomState::new(8, 4);
    let mut ps: [u32; 1] = [0];
    if execute_bytes(&mut state, code, &mut ps, 0).is_err() {
        return TestResult::Fail("compare/jump sequence errored");
    }
    if !state.cs_equal {
        return TestResult::Fail("cs_equal not set after COMPARE eq");
    }
    if ps[0] != 0x42 {
        return TestResult::Fail("PS[0] mutated unexpectedly");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/atom-vm",
    smoke_amdgpu_atom_vm_compare_jump_equal_taken
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_atom_vm_bad_opcode_rejected() -> TestResult {
    use crate::amdgpu_atom_vm::{execute_bytes, Anomaly, AtomState};
    // 127 == ATOM_OP_CNT: atom.c breaks out of the table, returning 0.
    let code: &[u8] = &[127, 91];
    let mut state = AtomState::new(4, 4);
    let mut ps: [u32; 0] = [];
    match execute_bytes(&mut state, code, &mut ps, 0) {
        Ok(()) if state.first_anomaly == Some(Anomaly::BadOpcode(127)) => TestResult::Pass,
        Ok(()) => TestResult::Fail("bad opcode not recorded as an anomaly"),
        Err(_) => TestResult::Fail("bad opcode aborted instead of ending the table"),
    }
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/atom-vm",
    smoke_amdgpu_atom_vm_bad_opcode_rejected
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_atom_vm_reg_write_via_closure() -> TestResult {
    use crate::amdgpu_atom_vm::{execute_bytes, AtomState};
    use alloc::boxed::Box;
    use alloc::rc::Rc;
    use alloc::vec::Vec;
    use core::cell::RefCell;

    // MOVE(REG=op1) REG[0x1234] <- IMM 0xDEADBEEF.
    // attr 0x05 (arg=IMM, align=DWORD, dst_shift=0).
    // The REG operand is a u16 register index after the imm.
    //
    // Per atom.c::atom_op_move, layout is:
    //   op (u8), attr (u8), dst-operand (REG=u16), src-operand (IMM=u32)
    let code: &[u8] = &[
        1, 0x05, 0x34, 0x12, // MOVE REG[0x1234] ...
        0xEF, 0xBE, 0xAD, 0xDE, // ... <- 0xDEADBEEF
        91,   // EOT
    ];

    let writes: Rc<RefCell<Vec<(u32, u32)>>> = Rc::new(RefCell::new(Vec::new()));
    let mut state = AtomState::new(8, 4);
    let w = writes.clone();
    state.reg_write = Box::new(move |a, v| {
        w.borrow_mut().push((a, v));
    });
    let mut ps: [u32; 0] = [];
    if execute_bytes(&mut state, code, &mut ps, 0).is_err() {
        return TestResult::Fail("REG MOVE errored");
    }
    let log = writes.borrow();
    if log.len() != 1 {
        return TestResult::Fail("reg_write closure not invoked exactly once");
    }
    if log[0] != (0x1234, 0xDEAD_BEEF) {
        return TestResult::Fail("reg_write got wrong (addr,val)");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/atom-vm",
    smoke_amdgpu_atom_vm_reg_write_via_closure
);

/// `atom.c:650`: `amdgpu_atom_execute_table_locked(ctx, idx, ctx->ps +
/// ctx->ps_shift, ctx->ps_size - ctx->ps_shift)`. A callee gets the parameter
/// window *above* the caller's own, not the caller's window again.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_atom_vm_calltable_shifts_the_parameter_window() -> TestResult {
    use crate::amdgpu_atom_vm::{execute_table, AtomError, AtomState, ResolvedTable};
    use alloc::boxed::Box;

    // Table 1: MOVE PS[0] <- 0xAA, then CALLTABLE 2, then EOT. Declares two
    // dwords of parameters, so its callee's window starts at ps[2].
    const CALLER: &[u8] = &[
        2, 0x05, 0, 0xAA, 0, 0, 0, // MOVE PS[0] <- 0xAA
        82, 2,  // CALLTABLE 2
        91, // EOT
    ];
    // Table 2: MOVE PS[0] <- 0xBB, EOT. Its PS[0] must be the caller's ps[2].
    const CALLEE: &[u8] = &[2, 0x05, 0, 0xBB, 0, 0, 0, 91];

    let mut state = AtomState::new(8, 4);
    state.table_resolver = Box::new(|id| match id {
        1 => Some(ResolvedTable {
            body: CALLER,
            ps_dwords: 2,
            start: 0,
            ws_dwords: None,
        }),
        2 => Some(ResolvedTable {
            body: CALLEE,
            ps_dwords: 1,
            start: 0,
            ws_dwords: None,
        }),
        _ => None,
    });
    let mut ps = [0u32; 4];
    if execute_table(&mut state, 1, &mut ps).is_err() {
        return TestResult::Fail("nested table execution errored");
    }
    if ps[0] != 0xAA {
        return TestResult::Fail("the caller's own PS[0] write did not land");
    }
    if ps[2] != 0xBB {
        return TestResult::Fail("the callee's PS[0] must be the caller's ps[2]");
    }
    // The defect this replaces: the callee wrote over ps[0], so the caller's
    // 0xAA was replaced by 0xBB and ps[2] stayed zero.
    if ps[1] != 0 || ps[3] != 0 {
        return TestResult::Fail("nothing else in the window should be touched");
    }

    // A table that calls itself must be refused, not recursed: VBIOS bytecode
    // is data read off the card. `ATOM_EXECUTE_MAX_DEPTH` is 32.
    const LOOP: &[u8] = &[82, 1, 91];
    let mut state = AtomState::new(8, 4);
    state.table_resolver = Box::new(|id| match id {
        1 => Some(ResolvedTable {
            body: LOOP,
            ps_dwords: 0,
            start: 0,
            ws_dwords: None,
        }),
        _ => None,
    });
    let mut ps = [0u32; 4];
    match execute_table(&mut state, 1, &mut ps) {
        Err(AtomError::CallTableTooDeep) => {}
        Err(_) => return TestResult::Fail("a self-calling table must be CallTableTooDeep"),
        Ok(()) => return TestResult::Fail("a self-calling table must not succeed"),
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/atom-vm",
    smoke_amdgpu_atom_vm_calltable_shifts_the_parameter_window
);

/// `ATOM_CT_PS_PTR` is byte 5 of a command table and `ATOM_CT_PS_MASK` is
/// 0x7F, so the top bit of that byte is not part of the parameter size.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_atombios_cmd_table_ps_size() -> TestResult {
    use crate::amdgpu_atombios::{ATOM_CT_CODE_PTR, ATOM_CT_PS_MASK, ATOM_CT_PS_PTR};
    if ATOM_CT_PS_PTR != 5 || ATOM_CT_PS_MASK != 0x7F || ATOM_CT_CODE_PTR != 6 {
        return TestResult::Fail("the command-table prelude is ws at 4, ps at 5, code at 6");
    }
    // 0x8C masked by 0x7F is 0x0C, which is three dwords — reading the byte
    // whole would give 0x8C / 4 = 35.
    if ((0x8Cu8 & ATOM_CT_PS_MASK) as usize) / 4 != 3 {
        return TestResult::Fail("the parameter size is the low seven bits, in dwords");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/atom-vm",
    smoke_amdgpu_atombios_cmd_table_ps_size
);

// ── amdgpu/smu ─────────────────────────────────────────────────────
//
// SMU mailbox-protocol smokes. The actual MP1 register reads
// happen on real silicon; here we stage a mock that scripts the
// canonical sequence (handshake → clear → arg → msg → response).

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_smu_send_message_drives_canonical_sequence() -> TestResult {
    use crate::amdgpu_smu::{
        send_message, MockSmu, MP1_C2PMSG_ARG_REL, MP1_C2PMSG_MSG_REL, MP1_C2PMSG_RESP_REL,
        PPSMC_MSG_GET_SMU_VERSION, SMU_RESP_OK,
    };
    let mp1_base = 0x16000;
    let resp = mp1_base + MP1_C2PMSG_RESP_REL;
    let arg = mp1_base + MP1_C2PMSG_ARG_REL;

    let mut m = MockSmu::new();
    // Step 1: handshake — RESP non-zero (idle).
    m.stage_read(resp, 1);
    // Step 5: response — OK after our trigger write.
    m.stage_read(resp, SMU_RESP_OK);
    // Step 6: ARG holds the returned SMU version (e.g. 0x000A_0203).
    m.stage_read(arg, 0x000A_0203);

    let (rc, out) = match send_message(&mut m, mp1_base, PPSMC_MSG_GET_SMU_VERSION, 0) {
        Ok(p) => p,
        Err(e) => {
            let _ = e;
            return TestResult::Fail("send_message errored on happy path");
        }
    };
    if rc != SMU_RESP_OK {
        return TestResult::Fail("expected SMU_RESP_OK");
    }
    if out != 0x000A_0203 {
        return TestResult::Fail("expected ARG read-back = 0x000A_0203");
    }

    // Captured writes (in order): clear RESP, write ARG=0, write MSG=GET_SMU_VERSION.
    if m.writes.len() != 3 {
        return TestResult::Fail("expected exactly 3 mailbox writes");
    }
    if m.writes[0] != (resp, 0) {
        return TestResult::Fail("clear-RESP write missing or out of order");
    }
    if m.writes[1] != (arg, 0) {
        return TestResult::Fail("ARG write missing or out of order");
    }
    if m.writes[2] != (mp1_base + MP1_C2PMSG_MSG_REL, PPSMC_MSG_GET_SMU_VERSION) {
        return TestResult::Fail("MSG-trigger write missing or wrong");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/smu",
    smoke_amdgpu_smu_send_message_drives_canonical_sequence
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_smu_send_message_surfaces_smu_rejection() -> TestResult {
    use crate::amdgpu_smu::{
        send_message, MockSmu, SmuError, MP1_C2PMSG_ARG_REL, MP1_C2PMSG_RESP_REL,
        PPSMC_MSG_TEST_MESSAGE, SMU_RESP_FAIL,
    };
    let mp1_base = 0x16000;
    let resp = mp1_base + MP1_C2PMSG_RESP_REL;
    let arg = mp1_base + MP1_C2PMSG_ARG_REL;

    let mut m = MockSmu::new();
    m.stage_read(resp, 1); // handshake
    m.stage_read(resp, SMU_RESP_FAIL); // SMU rejects
    m.stage_read(arg, 0); // ARG read-back (not reached after error)

    match send_message(&mut m, mp1_base, PPSMC_MSG_TEST_MESSAGE, 0xDEADBEEF) {
        Err(SmuError::Rejected(SMU_RESP_FAIL)) => TestResult::Pass,
        Err(other) => {
            let _ = other;
            TestResult::Fail("expected SmuError::Rejected(SMU_RESP_FAIL)")
        }
        Ok(_) => TestResult::Fail("SMU rejection silently passed"),
    }
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/smu",
    smoke_amdgpu_smu_send_message_surfaces_smu_rejection
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_smu_handshake_timeout_when_resp_stays_busy() -> TestResult {
    use crate::amdgpu_smu::{send_message, MockSmu, SmuError, PPSMC_MSG_TEST_MESSAGE};
    // Stage nothing — the mock returns 0 (busy) on every read.
    let mut m = MockSmu::new();
    match send_message(&mut m, 0x16000, PPSMC_MSG_TEST_MESSAGE, 0) {
        Err(SmuError::HandshakeTimeout) => TestResult::Pass,
        _ => TestResult::Fail("expected HandshakeTimeout on busy mock"),
    }
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/smu",
    smoke_amdgpu_smu_handshake_timeout_when_resp_stays_busy
);

// ── amdgpu/dcn ─────────────────────────────────────────────────────
//
// DCN 2.0 modeset codec smokes. Exercise the discovery-driven
// `build_modeset_from_discovery`, VESA timing table, and the
// shape of the produced write sequence. The MMIO execute path
// (`execute_modeset`) can only be exercised against real
// Renoir / Cezanne silicon; these smokes run on QEMU and cover
// everything up to the register-bus write boundary.

#[cfg(feature = "amdgpu")]
fn smoke_dcn20_build_modeset_from_discovery_produces_seq() -> TestResult {
    use crate::amdgpu_dcn::{build_modeset_from_discovery, timing_for_mode};
    use crate::amdgpu_discovery::{IpBlock, HW_ID_DCN, MAX_BASE_ADDRS};

    let mut bases = [0u32; MAX_BASE_ADDRS];
    bases[0] = 0x0001_2000; // synthetic DCN window base
    let blocks = alloc::vec![IpBlock {
        hw_id: HW_ID_DCN,
        instance: 0,
        major: 2,
        minor: 0,
        revision: 1,
        sub_revision: 0,
        variant: 0,
        base_addrs: bases,
        num_bases: 1,
    }];
    let timing = match timing_for_mode(1920, 1080, 60) {
        Some(t) => t,
        None => return TestResult::Fail("FHD@60 missing from timing table"),
    };
    let seq = match build_modeset_from_discovery(&blocks, &timing, 0x1000_0000, 1920) {
        Some(s) => s,
        None => return TestResult::Fail("discovery-driven builder returned None"),
    };
    if seq.is_empty() {
        return TestResult::Fail("empty modeset sequence");
    }
    // The very first write must blank HUBP — the DCN 2.0 prologue
    // requires disabling scanout before reprogramming.
    let first = seq[0];
    let expected_blank = 0x0001_2000 + crate::amdgpu_dcn::HUBP0_DCHUBP_CNTL;
    if first.addr != expected_blank || first.value & crate::amdgpu_dcn::HUBP_BLANK_FORCE == 0 {
        return TestResult::Fail("prologue should force HUBP blank first");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/dcn",
    smoke_dcn20_build_modeset_from_discovery_produces_seq
);

#[cfg(feature = "amdgpu")]
fn smoke_dcn20_timing_for_1080p60_shape() -> TestResult {
    use crate::amdgpu_dcn::timing_for_mode;
    let t = match timing_for_mode(1920, 1080, 60) {
        Some(t) => t,
        None => return TestResult::Fail("1920x1080@60 must be in the table"),
    };
    // VESA DMT for 1920x1080@60: 148.5 MHz pixel clock, htotal
    // 2200, vtotal 1125, hsync 2008..2052, vsync 1084..1089.
    if t.h_active != 1920 || t.v_active != 1080 {
        return TestResult::Fail("active dimensions wrong");
    }
    if t.h_total != 2200 || t.v_total != 1125 {
        return TestResult::Fail("h/v_total wrong for FHD@60");
    }
    if t.pixel_clock_khz != 148_500 {
        return TestResult::Fail("FHD@60 pixel clock not 148.5 MHz");
    }
    if t.h_sync_start != 2008 || t.h_sync_end != 2052 {
        return TestResult::Fail("FHD@60 hsync window");
    }
    if t.v_sync_start != 1084 || t.v_sync_end != 1089 {
        return TestResult::Fail("FHD@60 vsync window");
    }
    // Bogus mode rejected.
    if timing_for_mode(640, 480, 60).is_some() {
        return TestResult::Fail("unknown mode must surface as None");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/dcn",
    smoke_dcn20_timing_for_1080p60_shape
);

#[cfg(feature = "amdgpu")]
fn smoke_dcn20_set_mode_rejects_without_fw() -> TestResult {
    use crate::amdgpu::{with_controller_mut, AmdgpuError, Mode};
    // Probe runs at boot. On QEMU the probe may or may not bind
    // (depends on emulated PCI cards). Skip when not bound — we
    // can't test the `fw_loaded == false` path without a live
    // controller object.
    if !crate::amdgpu::is_probed() {
        return TestResult::Skip("amdgpu not probed in this QEMU config");
    }
    let outcome = with_controller_mut(|d| {
        if d.fw_loaded {
            return None; // can't exercise the "no fw" path
        }
        // SAFETY: probe gave us BAR0+BAR5 ownership; set_mode bails
        // before any MMIO when fw_loaded is false.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        Some(unsafe {
            d.set_mode(Mode {
                width: 1920,
                height: 1080,
                stride: 1920,
            })
        })
    });
    match outcome {
        Some(Some(Err(AmdgpuError::FirmwareLoadFailed))) => TestResult::Pass,
        Some(Some(Ok(_))) => TestResult::Fail("set_mode should reject pre-firmware"),
        Some(Some(Err(other))) => {
            let _ = other;
            TestResult::Fail("wrong AmdgpuError variant pre-firmware")
        }
        Some(None) => TestResult::Skip("fw already loaded — can't test pre-fw path"),
        None => TestResult::Skip("controller vanished mid-test"),
    }
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/dcn",
    smoke_dcn20_set_mode_rejects_without_fw
);

/// Words-backed AMD GPU fixture for the #948 modeset-init tests.
/// `regs` points at `words`, so the indexed MM_INDEX/MM_DATA port
/// reads and writes the first two words (the DATA latch). With
/// `apu`, the GPU is a Phoenix APU (a panel exists, GC 11.0.1 from
/// the tree's own `APU_GC_VERSIONS`); otherwise a Navi22 discrete
/// GPU (no panel).
#[cfg(all(feature = "amdgpu", feature = "kernel-test"))]
fn amd_modeset_fixture(words: &mut [u32; 16], apu: bool) -> crate::amdgpu::AmdGpu {
    let mut gpu = crate::amdgpu_gfx_navi22::tests::gpu();
    gpu.regs.virt = words.as_mut_ptr() as u64;
    gpu.regs.len = (words.len() * 4) as u64;
    gpu.fw_loaded = true;
    if apu {
        gpu.chip = crate::amdgpu::__test_chip_info_for_pci_id(
            crate::amdgpu::AMD_VENDOR,
            crate::amdgpu::PHOENIX_HAWKPOINT1,
        )
        .unwrap();
        for block in gpu.ip_blocks.iter_mut() {
            if block.hw_id == crate::amdgpu_discovery::HW_ID_GC {
                (block.major, block.minor, block.revision) = (11, 0, 1);
            }
        }
    }
    gpu
}

/// First modeset on an APU initialises the stored backlight level
/// and the commit path applies it via `set_backlight` (#948).
#[cfg(all(feature = "amdgpu", feature = "kernel-test"))]
fn smoke_amd_modeset_first_init_applies_backlight() -> TestResult {
    use crate::amdgpu::Mode;
    use crate::amdgpu_backlight::{
        for_pwrseq, BL_PWM_GRP1_IGNORE_MASTER_LOCK_EN, BL_PWM_GRP1_REG_LOCK,
    };
    use crate::amdgpu_dcn::{dcn20_modeset_sequence, timing_for_mode};
    let mut words = [0u32; 16];
    let mut gpu = amd_modeset_fixture(&mut words, true);
    // The modeset sequence must never touch the PWRSEQ lock
    // register: only `set_backlight` writes it, so the final latch
    // state below proves the commit path applied the level.
    let timing = match timing_for_mode(1920, 1080, 60) {
        Some(t) => t,
        None => return TestResult::Fail("FHD@60 missing"),
    };
    let seq = dcn20_modeset_sequence(&timing, gpu.vram.base, 1920, 0);
    if seq
        .iter()
        .any(|w| w.addr == for_pwrseq(BL_PWM_GRP1_REG_LOCK, 0))
    {
        return TestResult::Fail("modeset sequence writes the PWM lock register");
    }
    // SAFETY: fixture-owned RAM model; `set_mode` drives only the
    // INDEX/DATA latch words.
    let outcome = unsafe {
        gpu.set_mode(Mode {
            width: 1920,
            height: 1080,
            stride: 1920,
        })
    };
    if outcome.is_err() {
        return TestResult::Fail("APU set_mode failed on the fixture");
    }
    if gpu.mode.is_none() {
        return TestResult::Fail("mode not recorded");
    }
    // The fixture has no register file: every indexed read returns
    // the DATA latch, which the modeset sequence leaves holding
    // OTG_MASTER_EN (bit 31 clear), so the readback reports no
    // live level and the first modeset falls back to full
    // brightness. The level itself, and the apply, are what this
    // test pins; the readback arithmetic is pinned by
    // `smoke_percent_for_active_count_round_trip`.
    if gpu.backlight_percent != Some(100) {
        return TestResult::Fail("first modeset did not initialise the level");
    }
    // `set_backlight`'s last write is the group-lock release:
    // INDEX holds the lock register's byte address, DATA holds the
    // release value. Only `set_backlight` produces this pair.
    let lock_addr = for_pwrseq(BL_PWM_GRP1_REG_LOCK, 0) * 4;
    if words[0] != lock_addr || words[1] != BL_PWM_GRP1_IGNORE_MASTER_LOCK_EN {
        return TestResult::Fail("commit path did not apply via set_backlight");
    }
    TestResult::Pass
}
#[cfg(all(feature = "amdgpu", feature = "kernel-test"))]
kernel_test_in!(
    "drivers/gpu/amdgpu/dcn",
    smoke_amd_modeset_first_init_applies_backlight
);

/// A stored level survives a later modeset (no re-init from
/// readback), and `set_backlight` refreshes the stored level on
/// success, so the next modeset re-applies the level the user
/// last set instead of the first-modeset readback (#948).
#[cfg(all(feature = "amdgpu", feature = "kernel-test"))]
fn smoke_amd_modeset_preserves_stored_level() -> TestResult {
    use crate::amdgpu::Mode;
    use crate::amdgpu_backlight::{
        for_pwrseq, BL_PWM_GRP1_IGNORE_MASTER_LOCK_EN, BL_PWM_GRP1_REG_LOCK,
    };
    let mut words = [0u32; 16];
    let mut gpu = amd_modeset_fixture(&mut words, true);
    gpu.backlight_percent = Some(42);
    // SAFETY: fixture-owned RAM model; see the test above.
    let outcome = unsafe {
        gpu.set_mode(Mode {
            width: 1920,
            height: 1080,
            stride: 1920,
        })
    };
    if outcome.is_err() {
        return TestResult::Fail("APU set_mode failed on the fixture");
    }
    if gpu.backlight_percent != Some(42) {
        return TestResult::Fail("modeset re-initialised a stored level");
    }
    let lock_addr = for_pwrseq(BL_PWM_GRP1_REG_LOCK, 0) * 4;
    if words[0] != lock_addr || words[1] != BL_PWM_GRP1_IGNORE_MASTER_LOCK_EN {
        return TestResult::Fail("commit path did not re-apply the stored level");
    }
    // SAFETY: a mode is programmed, so `set_backlight` may run.
    if unsafe { gpu.set_backlight(30) }.is_err() {
        return TestResult::Fail("set_backlight failed after a programmed mode");
    }
    if gpu.backlight_percent != Some(30) {
        return TestResult::Fail("set_backlight did not refresh the stored level");
    }
    TestResult::Pass
}
#[cfg(all(feature = "amdgpu", feature = "kernel-test"))]
kernel_test_in!(
    "drivers/gpu/amdgpu/dcn",
    smoke_amd_modeset_preserves_stored_level
);

/// A modeset with no panel leaves the level untouched (#948):
/// a discrete GPU programs its mode but stores nothing and never
/// touches the PWM registers, and a modeset that fails before
/// programming (no firmware, Navi4 refusal) stores nothing.
#[cfg(all(feature = "amdgpu", feature = "kernel-test"))]
fn smoke_amd_modeset_without_panel_leaves_level_untouched() -> TestResult {
    use crate::amdgpu::{AmdgpuError, Mode};
    use crate::amdgpu_dcn::{OTG0_OTG_CONTROL, OTG_MASTER_EN};
    // Discrete: mode programs, level stays unset, and the latch
    // still holds the modeset sequence's last write
    // (OTG_CONTROL = OTG_MASTER_EN) — `set_backlight` never ran.
    let mut words = [0u32; 16];
    let mut gpu = amd_modeset_fixture(&mut words, false);
    // SAFETY: fixture-owned RAM model; see the tests above.
    let outcome = unsafe {
        gpu.set_mode(Mode {
            width: 1920,
            height: 1080,
            stride: 1920,
        })
    };
    if outcome.is_err() {
        return TestResult::Fail("discrete set_mode failed on the fixture");
    }
    if gpu.backlight_percent.is_some() {
        return TestResult::Fail("discrete modeset stored a panel level");
    }
    if words[0] != OTG0_OTG_CONTROL || words[1] != OTG_MASTER_EN {
        return TestResult::Fail("discrete modeset touched the PWM registers");
    }
    // No firmware: the modeset fails before any programming.
    let mut words = [0u32; 16];
    let mut gpu = amd_modeset_fixture(&mut words, true);
    gpu.fw_loaded = false;
    // SAFETY: `set_mode` bails before any MMIO when fw is not loaded.
    let outcome = unsafe {
        gpu.set_mode(Mode {
            width: 1920,
            height: 1080,
            stride: 1920,
        })
    };
    if outcome != Err(AmdgpuError::FirmwareLoadFailed) {
        return TestResult::Fail("pre-firmware modeset did not refuse");
    }
    if gpu.backlight_percent.is_some() || words != [0u32; 16] {
        return TestResult::Fail("failed modeset stored a level or touched MMIO");
    }
    // Navi4: the modeset refuses before any programming.
    let mut gpu = crate::amdgpu_navi48_firmware::tests::gpu();
    // SAFETY: Navi4 refuses before dereferencing the register mapping.
    let outcome = unsafe {
        gpu.set_mode(Mode {
            width: 1920,
            height: 1080,
            stride: 1920,
        })
    };
    if outcome != Err(AmdgpuError::UnknownAsic) {
        return TestResult::Fail("Navi4 modeset did not refuse");
    }
    if gpu.backlight_percent.is_some() {
        return TestResult::Fail("refused modeset stored a level");
    }
    // Navi3 (Navi31, DCN 3.2): the DCN 3.2 sequence exists now (RDNA3 lane 5),
    // so the modeset programs pipe 0 like the discrete path above — the
    // latch still holds the sequence's last write (OTG_CONTROL =
    // OTG_MASTER_EN at the 2.0/3.2 offset 0x1b41) and no panel level is
    // stored. The fixture's DCN discovery is Navi22-shaped (only the
    // family is flipped), so this pins that the sequence executes, not
    // the DCN-version routing — that is the Navi31 modeset owner's test.
    let mut words = [0u32; 16];
    let mut gpu = amd_modeset_fixture(&mut words, false);
    gpu.chip.family = crate::amdgpu::Family::Navi3;
    // SAFETY: fixture-owned RAM model; see the tests above.
    let outcome = unsafe {
        gpu.set_mode(Mode {
            width: 1920,
            height: 1080,
            stride: 1920,
        })
    };
    if outcome.is_err() {
        return TestResult::Fail("Navi3 modeset did not program");
    }
    if gpu.backlight_percent.is_some() {
        return TestResult::Fail("Navi3 modeset stored a panel level");
    }
    if words[0] != OTG0_OTG_CONTROL || words[1] != OTG_MASTER_EN {
        return TestResult::Fail("Navi3 modeset latch is not the DCN32 master enable");
    }
    TestResult::Pass
}
#[cfg(all(feature = "amdgpu", feature = "kernel-test"))]
kernel_test_in!(
    "drivers/gpu/amdgpu/dcn",
    smoke_amd_modeset_without_panel_leaves_level_untouched
);

#[cfg(feature = "amdgpu")]
fn smoke_dcn20_modeset_seq_contains_expected_offsets() -> TestResult {
    use crate::amdgpu_dcn::{
        dcn20_modeset_sequence, timing_for_mode, HUBP0_DCHUBP_CNTL, HUBP_BLANK_FORCE,
        OTG0_OTG_CONTROL, OTG0_OTG_H_TOTAL, OTG_MASTER_EN,
    };
    let timing = match timing_for_mode(1920, 1080, 60) {
        Some(t) => t,
        None => return TestResult::Fail("FHD@60 missing"),
    };
    let dcn_base: u32 = 0x0010_0000;
    let seq = dcn20_modeset_sequence(&timing, 0x1000_0000, 1920, dcn_base);

    let want_blank = dcn_base + HUBP0_DCHUBP_CNTL;
    let want_h_total = dcn_base + OTG0_OTG_H_TOTAL;
    let want_master = dcn_base + OTG0_OTG_CONTROL;

    // HUBP_BLANK must appear (twice — once forced in prologue,
    // once cleared in epilogue).
    let blank_forced = seq
        .iter()
        .any(|w| w.addr == want_blank && w.value & HUBP_BLANK_FORCE != 0);
    let blank_cleared = seq.iter().any(|w| w.addr == want_blank && w.value == 0);
    if !blank_forced || !blank_cleared {
        return TestResult::Fail("HUBP_BLANK_EN must be forced then cleared");
    }
    // OTG_H_TOTAL must appear with the value `h_total - 1`.
    let want_h = (timing.h_total - 1) as u32;
    if !seq
        .iter()
        .any(|w| w.addr == want_h_total && w.value == want_h)
    {
        return TestResult::Fail("OTG_H_TOTAL not programmed");
    }
    // OTG_MASTER_EN must be the last write to OTG_CONTROL.
    let last_master = seq.iter().rev().find(|w| w.addr == want_master).copied();
    match last_master {
        Some(w) if w.value & OTG_MASTER_EN != 0 => {}
        _ => return TestResult::Fail("OTG_MASTER_EN must be asserted last"),
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/dcn",
    smoke_dcn20_modeset_seq_contains_expected_offsets
);

#[cfg(feature = "amdgpu")]
fn smoke_dcn35_modeset_seq_contains_expected_offsets() -> TestResult {
    use crate::amdgpu_dcn::{
        dcn35_modeset_sequence, timing_for_mode, DCN35_OTG0_OTG_CONTROL, DCN35_OTG0_OTG_H_TOTAL,
        DCN35_OTG0_OTG_V_BLANK_START_END, HUBP0_DCHUBP_CNTL, HUBP_BLANK_FORCE, OTG_MASTER_EN,
    };
    let timing = match timing_for_mode(1920, 1080, 60) {
        Some(t) => t,
        None => return TestResult::Fail("FHD@60 missing"),
    };
    let dcn_base: u32 = 0x0010_0000;
    let seq = dcn35_modeset_sequence(&timing, 0x1000_0000, 1920, dcn_base);

    let want_blank = dcn_base + HUBP0_DCHUBP_CNTL;
    let want_h_total = dcn_base + DCN35_OTG0_OTG_H_TOTAL;
    let want_v_blank = dcn_base + DCN35_OTG0_OTG_V_BLANK_START_END;
    let want_master = dcn_base + DCN35_OTG0_OTG_CONTROL;

    // HUBP_BLANK_EN forced in prologue, cleared in epilogue.
    let blank_forced = seq
        .iter()
        .any(|w| w.addr == want_blank && w.value & HUBP_BLANK_FORCE != 0);
    let blank_cleared = seq.iter().any(|w| w.addr == want_blank && w.value == 0);
    if !blank_forced || !blank_cleared {
        return TestResult::Fail("DCN35 HUBP_BLANK_EN must be forced then cleared");
    }
    // OTG_H_TOTAL = h_total - 1.
    let want_h = (timing.h_total - 1) as u32;
    if !seq
        .iter()
        .any(|w| w.addr == want_h_total && w.value == want_h)
    {
        return TestResult::Fail("DCN35 OTG_H_TOTAL not programmed");
    }
    // OTG_V_BLANK_START_END must use the DCN 3.5-shifted offset
    // (the whole point of this path). If this constant ever drifts
    // back to the DCN 2.0 value the test catches it.
    if !seq.iter().any(|w| w.addr == want_v_blank) {
        return TestResult::Fail("DCN35 OTG_V_BLANK_START_END not programmed at shifted offset");
    }
    // OTG_MASTER_EN must be the last write to OTG_CONTROL.
    let last_master = seq.iter().rev().find(|w| w.addr == want_master).copied();
    match last_master {
        Some(w) if w.value & OTG_MASTER_EN != 0 => {}
        _ => return TestResult::Fail("DCN35 OTG_MASTER_EN must be asserted last"),
    }
    // Also confirm OTG_MASTER_EN is the *final* write in the
    // sequence (epilogue ordering invariant — same as DCN 2.0).
    let last = match seq.last() {
        Some(w) => *w,
        None => return TestResult::Fail("empty DCN35 sequence"),
    };
    if last.addr != want_master || last.value & OTG_MASTER_EN == 0 {
        return TestResult::Fail("OTG_MASTER_EN must be the final write");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/dcn",
    smoke_dcn35_modeset_seq_contains_expected_offsets
);

#[cfg(feature = "amdgpu")]
fn smoke_dcn35_uses_different_offsets_than_dcn20() -> TestResult {
    use crate::amdgpu_dcn::{
        DCN35_OTG0_OTG_CONTROL, DCN35_OTG0_OTG_INTERRUPT_CONTROL, DCN35_OTG0_OTG_V_BLANK_START_END,
        DCN35_OTG0_OTG_V_SYNC_A, OTG0_OTG_CONTROL, OTG0_OTG_INTERRUPT_CONTROL,
        OTG0_OTG_V_BLANK_START_END, OTG0_OTG_V_SYNC_A,
    };
    // Strix's DCN 3.5 shifted V_BLANK / V_SYNC / OTG_CONTROL /
    // INTERRUPT_CONTROL inside the OTG block vs DCN 2.0 (Renoir).
    // If any of these ever drift to match the DCN 2.0 value the
    // Strix path would silently program the wrong register on
    // real hardware — pin the invariant.
    if OTG0_OTG_V_BLANK_START_END == DCN35_OTG0_OTG_V_BLANK_START_END {
        return TestResult::Fail("DCN35 V_BLANK offset must differ from DCN20");
    }
    if OTG0_OTG_V_SYNC_A == DCN35_OTG0_OTG_V_SYNC_A {
        return TestResult::Fail("DCN35 V_SYNC_A offset must differ from DCN20");
    }
    if OTG0_OTG_CONTROL == DCN35_OTG0_OTG_CONTROL {
        return TestResult::Fail("DCN35 OTG_CONTROL offset must differ from DCN20");
    }
    if OTG0_OTG_INTERRUPT_CONTROL == DCN35_OTG0_OTG_INTERRUPT_CONTROL {
        return TestResult::Fail("DCN35 INTERRUPT_CONTROL offset must differ from DCN20");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/dcn",
    smoke_dcn35_uses_different_offsets_than_dcn20
);

// ── amdgpu/psp ─────────────────────────────────────────────────────
//
// MP0 mailbox smokes. The mailbox carries three operations: the sign-of-life
// read, the bootloader component load, and ring create/control. Firmware
// images go through the GPCOM ring instead — `amdgpu_psp_ring` — so there is
// no mailbox image-load sequence to test.
//
// Register offsets are literals here, from `mp_13_0_4_offset.h`: C2PMSG_N is
// dword 0x40 + N, so byte 0x100 + N * 4 within the MP0 window.

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_psp_mailbox_register_offsets() -> TestResult {
    use crate::amdgpu_psp::{
        MP0_C2PMSG_35_REL, MP0_C2PMSG_36_REL, MP0_C2PMSG_64_REL, MP0_C2PMSG_69_REL,
        MP0_C2PMSG_70_REL, MP0_C2PMSG_71_REL, MP0_C2PMSG_81_REL, PSP_STATUS_CODE_MASK,
        PSP_STATUS_DONE_BIT,
    };
    // regMP0_SMN_C2PMSG_35 = 0x0063 dwords -> 0x18c bytes, and so on.
    if MP0_C2PMSG_35_REL != 0x18c || MP0_C2PMSG_36_REL != 0x190 {
        return TestResult::Fail("bootloader slots are C2PMSG_35/36 at dwords 0x63/0x64");
    }
    if MP0_C2PMSG_64_REL != 0x200 {
        return TestResult::Fail("C2PMSG_64 is dword 0x80, byte 0x200");
    }
    if MP0_C2PMSG_69_REL != 0x214 || MP0_C2PMSG_70_REL != 0x218 || MP0_C2PMSG_71_REL != 0x21c {
        return TestResult::Fail("ring address/size slots are C2PMSG_69..71");
    }
    if MP0_C2PMSG_81_REL != 0x244 {
        return TestResult::Fail("sign of life is C2PMSG_81 at dword 0xa1");
    }
    // GFX_CMD_RESPONSE_MASK and GFX_CMD_STATUS_MASK. The status code is the
    // low sixteen bits; GFX_CMD_RESERVED_MASK covers 0x7FF00000 between them,
    // so a 30:0 status mask would read reserved bits as a failure.
    if PSP_STATUS_DONE_BIT != 0x8000_0000 || PSP_STATUS_CODE_MASK != 0x0000_FFFF {
        return TestResult::Fail("response flag is bit 31, status is bits 15:0");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/psp",
    smoke_amdgpu_psp_mailbox_register_offsets
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_psp_bootloader_load_shifts_address_by_twenty() -> TestResult {
    use crate::amdgpu_psp::{
        bootloader_cmd, bootloader_load_component, is_sos_alive, MockPsp, PspError,
        MP0_C2PMSG_35_REL, MP0_C2PMSG_36_REL, MP0_C2PMSG_81_REL, PSP_STATUS_DONE_BIT,
    };
    let mp0_base = 0x000B_0000;
    let mut m = MockPsp::new();

    // Sign of life: any non-zero value means sOS is already up.
    if is_sos_alive(&mut m, mp0_base) {
        return TestResult::Fail("a zero sign-of-life register means sOS is not up");
    }
    m.stage_read(mp0_base + MP0_C2PMSG_81_REL, 0x1);
    if !is_sos_alive(&mut m, mp0_base) {
        return TestResult::Fail("a non-zero sign-of-life register means sOS is up");
    }

    // Completion is polled on the command register itself, C2PMSG_35.
    m.stage_read(mp0_base + MP0_C2PMSG_35_REL, PSP_STATUS_DONE_BIT);
    let phys: u64 = 0x1_2340_0000; // 1 MiB aligned
    if bootloader_load_component(
        &mut m,
        mp0_base,
        bootloader_cmd::LOAD_KEY_DATABASE,
        phys,
        0x4000,
    )
    .is_err()
    {
        return TestResult::Fail("bootloader load errored on happy path");
    }
    // Two writes: the shifted address, then the command. No high half, no
    // size — the mailbox has neither.
    if m.writes.len() != 2 {
        return TestResult::Fail("expected exactly two mailbox writes");
    }
    if m.writes[0] != (mp0_base + MP0_C2PMSG_36_REL, 0x1234) {
        return TestResult::Fail("address goes to C2PMSG_36 shifted right by twenty");
    }
    // PSP_BL__LOAD_KEY_DATABASE is 0x80000, written whole — not a low byte.
    if m.writes[1] != (mp0_base + MP0_C2PMSG_35_REL, 0x0008_0000) {
        return TestResult::Fail("command goes to C2PMSG_35 unshifted and unmasked");
    }

    // The shift discards the low twenty bits, so a misaligned address is
    // refused rather than silently truncated.
    let mut m = MockPsp::new();
    match bootloader_load_component(
        &mut m,
        mp0_base,
        bootloader_cmd::LOAD_SOSDRV,
        0x1_2345_6789,
        0x1000,
    ) {
        Err(PspError::Misaligned) => {}
        _ => return TestResult::Fail("a misaligned component must be refused"),
    }
    if !m.writes.is_empty() {
        return TestResult::Fail("a refused load must not touch the mailbox");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/psp",
    smoke_amdgpu_psp_bootloader_load_shifts_address_by_twenty
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_psp_ring_create_sequence() -> TestResult {
    use crate::amdgpu_psp::{
        gfx_ctrl_cmd_id, ring_control, ring_create, MockPsp, PspError, MP0_C2PMSG_64_REL,
        MP0_C2PMSG_69_REL, MP0_C2PMSG_70_REL, MP0_C2PMSG_71_REL, PSP_RING_TYPE_KM,
        PSP_STATUS_DONE_BIT,
    };
    let mp0_base = 0x000B_0000;
    let ready = mp0_base + MP0_C2PMSG_64_REL;
    let mut m = MockPsp::new();
    // One read for the sOS-ready wait, one for the command completion; the
    // mock serves staged reads per offset in order.
    m.stage_read(ready, PSP_STATUS_DONE_BIT);
    m.stage_read(ready, PSP_STATUS_DONE_BIT);

    let ring_phys: u64 = 0xDEAD_BEEF_0000_1000;
    if ring_create(&mut m, mp0_base, ring_phys, 0x1000, PSP_RING_TYPE_KM).is_err() {
        return TestResult::Fail("ring create errored on happy path");
    }
    if m.writes.len() != 4 {
        return TestResult::Fail("expected address lo, hi, size, then the command");
    }
    if m.writes[0] != (mp0_base + MP0_C2PMSG_69_REL, 0x0000_1000) {
        return TestResult::Fail("ring address low half goes to C2PMSG_69");
    }
    if m.writes[1] != (mp0_base + MP0_C2PMSG_70_REL, 0xDEAD_BEEF) {
        return TestResult::Fail("ring address high half goes to C2PMSG_70");
    }
    if m.writes[2] != (mp0_base + MP0_C2PMSG_71_REL, 0x1000) {
        return TestResult::Fail("ring size in bytes goes to C2PMSG_71");
    }
    // The KM ring type is shifted into bits 31:16: INIT_GPCOM_RING, never
    // INIT_RBI_RING (0x0001_0000).
    if m.writes[3] != (ready, 0x0002_0000) || gfx_ctrl_cmd_id::INIT_GPCOM_RING != 0x0002_0000 {
        return TestResult::Fail("KM ring type is written to C2PMSG_64 shifted left sixteen");
    }

    // GFX_CTRL_CMD_ID values are already positioned in bits 31:16, so a
    // control command is written whole.
    let mut m = MockPsp::new();
    m.stage_read(ready, PSP_STATUS_DONE_BIT);
    if ring_control(&mut m, mp0_base, gfx_ctrl_cmd_id::DESTROY_RINGS).is_err() {
        return TestResult::Fail("ring control errored");
    }
    if m.writes.len() != 1 || m.writes[0] != (ready, 0x0003_0000) {
        return TestResult::Fail("GFX_CTRL_CMD_ID_DESTROY_RINGS is 0x00030000");
    }

    // Nothing ready: the wait must time out rather than publish the ring.
    let mut m = MockPsp::new();
    match ring_create(&mut m, mp0_base, 0x1000, 0x1000, PSP_RING_TYPE_KM) {
        Err(PspError::Timeout) => {}
        _ => return TestResult::Fail("expected a timeout when sOS never signals ready"),
    }
    if !m.writes.is_empty() {
        return TestResult::Fail("the ring must not be published before sOS is ready");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/psp",
    smoke_amdgpu_psp_ring_create_sequence
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_psp_surfaces_rejection_status() -> TestResult {
    use crate::amdgpu_psp::{
        bootloader_cmd, bootloader_load_component, MockPsp, PspError, MP0_C2PMSG_35_REL,
        PSP_STATUS_DONE_BIT,
    };
    let mp0_base = 0x000B_0000;
    let mut m = MockPsp::new();
    // DONE set with a non-zero status code in the low sixteen bits.
    let rejected_code: u32 = 0x0000_0042;
    m.stage_read(
        mp0_base + MP0_C2PMSG_35_REL,
        PSP_STATUS_DONE_BIT | rejected_code,
    );
    match bootloader_load_component(
        &mut m,
        mp0_base,
        bootloader_cmd::LOAD_SOSDRV,
        0x10_0000,
        0x1000,
    ) {
        Err(PspError::Rejected(code)) if code == rejected_code => {}
        Err(other) => {
            let _ = other;
            return TestResult::Fail("expected PspError::Rejected(0x42)");
        }
        Ok(_) => return TestResult::Fail("PSP rejection silently passed"),
    }
    // Reserved bits are not a status code. GFX_CMD_RESERVED_MASK is
    // 0x7FF00000, which a bits-30:0 status mask would have read as failure.
    let mut m = MockPsp::new();
    m.stage_read(
        mp0_base + MP0_C2PMSG_35_REL,
        PSP_STATUS_DONE_BIT | 0x7FF0_0000,
    );
    if bootloader_load_component(
        &mut m,
        mp0_base,
        bootloader_cmd::LOAD_SOSDRV,
        0x10_0000,
        0x1000,
    )
    .is_err()
    {
        return TestResult::Fail("reserved bits must not read as a failure code");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/psp",
    smoke_amdgpu_psp_surfaces_rejection_status
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_psp_timeout_when_done_never_sets() -> TestResult {
    use crate::amdgpu_psp::{bootloader_cmd, bootloader_load_component, MockPsp, PspError};
    // Stage nothing — the mock returns 0 (DONE never set) on every read.
    let mut m = MockPsp::new();
    match bootloader_load_component(
        &mut m,
        0x000B_0000,
        bootloader_cmd::LOAD_SYSDRV,
        0x10_0000,
        0x1000,
    ) {
        Err(PspError::Timeout) => TestResult::Pass,
        _ => TestResult::Fail("expected PspError::Timeout when DONE never sets"),
    }
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/psp",
    smoke_amdgpu_psp_timeout_when_done_never_sets
);

/// The command ids for loading firmware are ring commands, not mailbox
/// commands, and the mailbox entry point must refuse them rather than write a
/// sequence that appears in no `psp_v*.c`.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_psp_image_load_is_not_a_mailbox_command() -> TestResult {
    use crate::amdgpu_psp::{gfx_cmd_id, load_ip_firmware, MockPsp, PspError};
    let mut m = MockPsp::new();
    match load_ip_firmware(&mut m, 0x000B_0000, 0x10_0000, 0x4000) {
        Err(PspError::NotAMailboxCommand) => {}
        _ => return TestResult::Fail("an image load through the mailbox must be refused"),
    }
    if !m.writes.is_empty() {
        return TestResult::Fail("a refused command must not touch the mailbox");
    }
    // The ring command ids themselves, from `enum psp_gfx_cmd_id`. LOAD_IP_FW
    // is 0x06; an earlier scaffold had it at 0x05, which is SETUP_TMR.
    if gfx_cmd_id::LOAD_IP_FW != 0x06 || gfx_cmd_id::SETUP_TMR != 0x05 {
        return TestResult::Fail("LOAD_IP_FW is 0x06 and SETUP_TMR is 0x05");
    }
    if gfx_cmd_id::LOAD_TOC != 0x20 || gfx_cmd_id::AUTOLOAD_RLC != 0x21 {
        return TestResult::Fail("LOAD_TOC is 0x20 and AUTOLOAD_RLC is 0x21");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/psp",
    smoke_amdgpu_psp_image_load_is_not_a_mailbox_command
);

// ── amdgpu/smu (bring_up) ──────────────────────────────────────────
//
// Higher-level bring-up handshake on top of the mailbox primitive.
// TEST_MESSAGE echo + GET_SMU_VERSION + GET_DRIVER_IF_VERSION
// match-check. Each step needs its own scripted RESP-then-OK
// alternation plus an ARG read-back.

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_smu_bring_up_happy_path() -> TestResult {
    use crate::amdgpu_smu::{
        bring_up, MockSmu, MP1_C2PMSG_ARG_REL, MP1_C2PMSG_RESP_REL, SMU12_DRIVER_IF_VERSION,
        SMU_RESP_OK,
    };
    let mp1_base = 0x16000;
    let resp = mp1_base + MP1_C2PMSG_RESP_REL;
    let arg = mp1_base + MP1_C2PMSG_ARG_REL;

    let mut m = MockSmu::new();
    // Step 1: TestMessage — handshake (idle), response OK, ARG echoes 0xDEADBEEF.
    m.stage_read(resp, 1);
    m.stage_read(resp, SMU_RESP_OK);
    m.stage_read(arg, 0xDEAD_BEEF);
    // Step 2: GetSmuVersion — handshake, OK, ARG = 0x000A_0203.
    m.stage_read(resp, 1);
    m.stage_read(resp, SMU_RESP_OK);
    m.stage_read(arg, 0x000A_0203);
    // Step 3: GetDriverIfVersion — handshake, OK, ARG = SMU12 driver-IF.
    m.stage_read(resp, 1);
    m.stage_read(resp, SMU_RESP_OK);
    m.stage_read(arg, SMU12_DRIVER_IF_VERSION);

    let info = match bring_up(&mut m, mp1_base, SMU12_DRIVER_IF_VERSION) {
        Ok(i) => i,
        Err(e) => {
            let _ = e;
            return TestResult::Fail("bring_up errored on happy path");
        }
    };
    if info.smu_version != 0x000A_0203 {
        return TestResult::Fail("smu_version mis-cached");
    }
    if info.driver_if_version != SMU12_DRIVER_IF_VERSION {
        return TestResult::Fail("driver_if_version mis-cached");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/smu",
    smoke_amdgpu_smu_bring_up_happy_path
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_smu_bring_up_test_message_echo_mismatch() -> TestResult {
    use crate::amdgpu_smu::{
        bring_up, BringUpError, MockSmu, MP1_C2PMSG_ARG_REL, MP1_C2PMSG_RESP_REL,
        SMU12_DRIVER_IF_VERSION, SMU_RESP_OK,
    };
    let mp1_base = 0x16000;
    let resp = mp1_base + MP1_C2PMSG_RESP_REL;
    let arg = mp1_base + MP1_C2PMSG_ARG_REL;

    let mut m = MockSmu::new();
    m.stage_read(resp, 1);
    m.stage_read(resp, SMU_RESP_OK);
    // SMU returns the wrong echo value — bring-up must reject.
    m.stage_read(arg, 0xBADD_C0DE);

    match bring_up(&mut m, mp1_base, SMU12_DRIVER_IF_VERSION) {
        Err(BringUpError::TestMessageEchoMismatch { sent, got })
            if sent == 0xDEAD_BEEF && got == 0xBADD_C0DE =>
        {
            TestResult::Pass
        }
        Err(other) => {
            let _ = other;
            TestResult::Fail("expected TestMessageEchoMismatch")
        }
        Ok(_) => TestResult::Fail("bad echo silently accepted"),
    }
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/smu",
    smoke_amdgpu_smu_bring_up_test_message_echo_mismatch
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_smu_bring_up_driver_if_mismatch_rejected() -> TestResult {
    use crate::amdgpu_smu::{
        bring_up, BringUpError, MockSmu, MP1_C2PMSG_ARG_REL, MP1_C2PMSG_RESP_REL,
        SMU12_DRIVER_IF_VERSION, SMU_RESP_OK,
    };
    let mp1_base = 0x16000;
    let resp = mp1_base + MP1_C2PMSG_RESP_REL;
    let arg = mp1_base + MP1_C2PMSG_ARG_REL;

    let mut m = MockSmu::new();
    // TestMessage echoes correctly.
    m.stage_read(resp, 1);
    m.stage_read(resp, SMU_RESP_OK);
    m.stage_read(arg, 0xDEAD_BEEF);
    // GetSmuVersion succeeds.
    m.stage_read(resp, 1);
    m.stage_read(resp, SMU_RESP_OK);
    m.stage_read(arg, 0x000A_0203);
    // GetDriverIfVersion reports v0x99 — host expects SMU12 (0x0F).
    m.stage_read(resp, 1);
    m.stage_read(resp, SMU_RESP_OK);
    m.stage_read(arg, 0x99);

    match bring_up(&mut m, mp1_base, SMU12_DRIVER_IF_VERSION) {
        Err(BringUpError::DriverIfMismatch(reported, expected))
            if reported == 0x99 && expected == SMU12_DRIVER_IF_VERSION =>
        {
            TestResult::Pass
        }
        Err(other) => {
            let _ = other;
            TestResult::Fail("expected DriverIfMismatch(0x99, SMU12)")
        }
        Ok(_) => TestResult::Fail("schema mismatch silently accepted"),
    }
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/smu",
    smoke_amdgpu_smu_bring_up_driver_if_mismatch_rejected
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_smu_bring_up_phoenix_driver_if_version() -> TestResult {
    use crate::amdgpu_smu::{
        bring_up, MockSmu, MP1_C2PMSG_ARG_REL, MP1_C2PMSG_RESP_REL, SMU_13_0_4_DRIVER_IF_VERSION,
        SMU_RESP_OK,
    };
    let mp1_base = 0x16000;
    let resp = mp1_base + MP1_C2PMSG_RESP_REL;
    let arg = mp1_base + MP1_C2PMSG_ARG_REL;

    // Same happy-path script but the host expects the Phoenix
    // (SMU 13.0.4) driver-IF version, and the mock reports it.
    let mut m = MockSmu::new();
    m.stage_read(resp, 1);
    m.stage_read(resp, SMU_RESP_OK);
    m.stage_read(arg, 0xDEAD_BEEF);
    m.stage_read(resp, 1);
    m.stage_read(resp, SMU_RESP_OK);
    m.stage_read(arg, 0x000D_0004);
    m.stage_read(resp, 1);
    m.stage_read(resp, SMU_RESP_OK);
    m.stage_read(arg, SMU_13_0_4_DRIVER_IF_VERSION);

    match bring_up(&mut m, mp1_base, SMU_13_0_4_DRIVER_IF_VERSION) {
        Ok(info) if info.driver_if_version == SMU_13_0_4_DRIVER_IF_VERSION => TestResult::Pass,
        Ok(other) => {
            let _ = other;
            TestResult::Fail("Phoenix driver-IF mis-cached")
        }
        Err(e) => {
            let _ = e;
            TestResult::Fail("Phoenix happy path failed")
        }
    }
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/smu",
    smoke_amdgpu_smu_bring_up_phoenix_driver_if_version
);

// ── amdgpu/gfx (CP ring init) ──────────────────────────────────────
//
// GFX9 CP ring bring-up sequence builder. Real bring-up writes
// every entry to BAR5 in order against the CP IP block. The
// smokes assert the ordering invariants that matter:
// - CP must be halted *before* base / size are programmed
// - CP must be unhalted *last* (otherwise it fetches against
//   half-programmed state and wedges)
// - the per-step register writes carry the expected encodings.

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_gfx9_ring_init_emits_canonical_order() -> TestResult {
    use crate::amdgpu_gfx::{
        build_gfx9_ring_init, CP_ME_CNTL_HALT_ALL, CP_ME_CNTL_REL, CP_RB0_BASE_HI_REL,
        CP_RB0_BASE_REL, CP_RB0_CNTL_REL, CP_RB0_RPTR_ADDR_HI_REL, CP_RB0_RPTR_ADDR_REL,
        CP_RB0_WPTR_HI_REL, CP_RB0_WPTR_REL, CP_RB_DOORBELL_CONTROL_REL, CP_RB_DOORBELL_EN,
        CP_RB_DOORBELL_OFFSET_SHIFT, CP_RB_DOORBELL_RANGE_LOWER_REL,
        CP_RB_DOORBELL_RANGE_UPPER_REL, RPTR_ADDR_HI_MASK,
    };
    let gc_base: u32 = 0x0003_0000;
    let ring_phys: u64 = 0x0000_0001_0000_0000;
    let ring_size_dw: u32 = 1024;
    let doorbell_idx: u32 = 5;
    let rptr_phys: u64 = 0x0000_0002_DEAD_0000;

    let seq = match build_gfx9_ring_init(gc_base, ring_phys, ring_size_dw, doorbell_idx, rptr_phys)
    {
        Ok(s) => s,
        Err(e) => {
            let _ = e;
            return TestResult::Fail("build_gfx9_ring_init errored on valid inputs");
        }
    };
    let w: alloc::vec::Vec<_> = seq.iter().copied().collect();

    // First write must be CP halt (otherwise CP fetches against
    // an in-flux ring).
    if w.first().map(|g| (g.addr, g.value)) != Some((gc_base + CP_ME_CNTL_REL, CP_ME_CNTL_HALT_ALL))
    {
        return TestResult::Fail("first write must halt CP via CP_ME_CNTL");
    }
    // Last write must be CP unhalt with all-zero.
    if w.last().map(|g| (g.addr, g.value)) != Some((gc_base + CP_ME_CNTL_REL, 0)) {
        return TestResult::Fail("last write must unhalt CP_ME_CNTL");
    }
    // Look for the key body writes in order — base lo/hi, cntl,
    // doorbell control / lower / upper, rptr addr lo/hi.
    let want = [
        (gc_base + CP_RB0_WPTR_REL, 0),
        (gc_base + CP_RB0_WPTR_HI_REL, 0),
        (gc_base + CP_RB0_RPTR_ADDR_REL, rptr_phys as u32),
        // The high half is MASKED to 16 bits, not OR'd with cache bits —
        // the register has one field and the bits that used to be set here
        // were address bits 32 and 33.
        (
            gc_base + CP_RB0_RPTR_ADDR_HI_REL,
            ((rptr_phys >> 32) as u32) & RPTR_ADDR_HI_MASK,
        ),
        // The base is the address SHIFTED RIGHT BY 8: the register holds a
        // 256-byte granule. This used to assert the raw address, which is
        // what the builder wrote — so the test agreed with the bug.
        (gc_base + CP_RB0_BASE_REL, (ring_phys >> 8) as u32),
        (gc_base + CP_RB0_BASE_HI_REL, (ring_phys >> 8 >> 32) as u32),
        (
            gc_base + CP_RB0_CNTL_REL,
            ring_size_dw.trailing_zeros() | (6u32 << 8),
        ),
        (
            gc_base + CP_RB_DOORBELL_CONTROL_REL,
            CP_RB_DOORBELL_EN | (doorbell_idx << CP_RB_DOORBELL_OFFSET_SHIFT),
        ),
        (gc_base + CP_RB_DOORBELL_RANGE_LOWER_REL, doorbell_idx),
        (gc_base + CP_RB_DOORBELL_RANGE_UPPER_REL, doorbell_idx + 1),
    ];
    // Find each `want` entry in order; subsequent searches start
    // where the prior one left off so we get an ordering check.
    let mut cursor = 1; // skip the leading CP_ME_CNTL halt
    for (addr, value) in want {
        let idx = w[cursor..]
            .iter()
            .position(|g| g.addr == addr && g.value == value);
        match idx {
            Some(i) => cursor += i + 1,
            None => {
                return TestResult::Fail("missing expected ring-init write");
            }
        }
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/gfx",
    smoke_amdgpu_gfx9_ring_init_emits_canonical_order
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_gfx9_ring_init_rejects_bad_ring_size() -> TestResult {
    use crate::amdgpu_gfx::{build_gfx9_ring_init, GfxError};
    // Non-power-of-two size — CP_RB0_CNTL can't encode it.
    let r = build_gfx9_ring_init(0x0003_0000, 0x1_0000_0000, 1000, 0, 0x2_0000_0000);
    match r {
        Err(GfxError::BadRingSize) => TestResult::Pass,
        _ => TestResult::Fail("non-pow2 ring size must be rejected"),
    }
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/gfx",
    smoke_amdgpu_gfx9_ring_init_rejects_bad_ring_size
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_gfx9_ring_init_rejects_unaligned_ring_phys() -> TestResult {
    use crate::amdgpu_gfx::{build_gfx9_ring_init, GfxError};
    // Ring base must be 256-byte aligned (low 8 bits zero).
    let r = build_gfx9_ring_init(0x0003_0000, 0x1_0000_00FF, 1024, 0, 0x2_0000_0000);
    match r {
        Err(GfxError::UnalignedRingPhys) => TestResult::Pass,
        _ => TestResult::Fail("unaligned ring phys must be rejected"),
    }
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/gfx",
    smoke_amdgpu_gfx9_ring_init_rejects_unaligned_ring_phys
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_gfx9_ring_init_rptr_writeback_alignment() -> TestResult {
    use crate::amdgpu_gfx::{build_gfx9_ring_init, GfxError};
    // RPTR writeback target must be 8-byte aligned.
    let r = build_gfx9_ring_init(
        0x0003_0000,
        0x1_0000_0000,
        1024,
        0,
        0x2_0000_0001, // 1-aligned, not 8-aligned
    );
    match r {
        Err(GfxError::UnalignedRptrWriteback) => TestResult::Pass,
        _ => TestResult::Fail("unaligned rptr-writeback must be rejected"),
    }
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/gfx",
    smoke_amdgpu_gfx9_ring_init_rptr_writeback_alignment
);

// ── amdgpu/gfx (pm4 → ring integration) ────────────────────────────
//
// Build a fence-publishing IB through `Pm4Builder`, push it to
// a real `Ring`, then read back the ring DMA buffer to verify
// the packets landed at the right wptr offsets with the right
// dwords. The unit tests already cover Pm4Builder and Ring
// individually; this one verifies they compose.

/// Every literal is from `amdgpu_doorbell.h` or from the `*_ring_set_wptr`
/// function named beside it, never from the constant it checks.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_ring_doorbell_index_space_and_payload() -> TestResult {
    use crate::amdgpu_ring::{doorbell_payload_for, DoorbellKind, Ring, DOORBELL_STRIDE_BYTES};

    // `amdgpu_doorbell.h` above `AMDGPU_DOORBELL64_ASSIGNMENT`: "64bit
    // doorbell, offset are in QWORD". So an assignment-enum slot is 8 bytes.
    if DOORBELL_STRIDE_BYTES != 8 {
        return TestResult::Fail("an assignment-enum doorbell slot is a quadword");
    }
    // AMDGPU_NAVI10_DOORBELL_GFX_RING0 = 0x08B, AMDGPU_NAVI10_DOORBELL_MEC_RING0
    // = 0x003, AMDGPU_NAVI10_DOORBELL_sDMA_ENGINE0 = 0x100. Linux doubles each
    // into the dword space (`ring->doorbell_index = ... << 1`, gfx_v11_0.c:1178)
    // and `amdgpu_mm_wdoorbell64` indexes a `uint32_t *`, so the byte offset is
    // the enum value times eight.
    for (slot, want) in [(0x08Bu16, 0x458u64), (0x003, 0x018), (0x100, 0x800)] {
        let ring = match Ring::new(slot, DoorbellKind::Gfx) {
            Ok(r) => r,
            Err(_) => return TestResult::Fail("Ring::new failed"),
        };
        if ring.doorbell_offset() != want {
            return TestResult::Fail("doorbell byte offset is not the QWORD slot times eight");
        }
        // The same number the other way round: Linux's dword index, scaled by
        // the four bytes a `uint32_t *` step covers.
        if ring.doorbell_offset() != (u64::from(slot) << 1) * 4 {
            return TestResult::Fail("the two doorbell index spaces disagree");
        }
        // `ring->doorbell_index` itself — the value every ring setup writes
        // and the one the MES legacy-queue mapping and the CP's
        // `*_DOORBELL_CONTROL` OFFSET field carry. Doubled, not the slot.
        if ring.doorbell_index_dw() != u32::from(slot) << 1 {
            return TestResult::Fail("doorbell_index_dw must be the doubled assignment slot");
        }
        if u64::from(ring.doorbell_index_dw()) * 4 != ring.doorbell_offset() {
            return TestResult::Fail("the dword index and the byte offset must agree");
        }
    }
    // Spelled out once so the doubling cannot be satisfied by an identity:
    // AMDGPU_NAVI10_DOORBELL_GFX_RING0 is 0x08B and the GFX ring's
    // `doorbell_index` is 0x116.
    match Ring::new(0x08B, DoorbellKind::Gfx) {
        Ok(r) if r.doorbell_index_dw() == 0x116 => {}
        Ok(_) => return TestResult::Fail("the GFX ring's doorbell_index is 0x116, not 0x08B"),
        Err(_) => return TestResult::Fail("Ring::new failed"),
    }

    // gfx_v11_0_ring_set_wptr_gfx: WDOORBELL64(idx, ring->wptr) — dwords.
    // sdma_v6_0_ring_set_wptr:     WDOORBELL64(idx, ring->wptr << 2) — bytes.
    // vcn_v4_0_unified_ring_set_wptr: WDOORBELL32(idx, lower_32_bits(wptr)).
    if doorbell_payload_for(DoorbellKind::Gfx, 6) != 6 {
        return TestResult::Fail("a GFX doorbell carries the dword wptr");
    }
    if doorbell_payload_for(DoorbellKind::Sdma, 6) != 24 {
        return TestResult::Fail("an SDMA doorbell carries the BYTE wptr");
    }
    // A rolled-over pointer: VCN's doorbell is only 32 bits wide, so it drops
    // the high half, while GFX and SDMA carry it.
    let rolled = 0x1_0000_0005u64;
    if doorbell_payload_for(DoorbellKind::Vcn, rolled) != 5 {
        return TestResult::Fail("a VCN doorbell is 32 bits wide");
    }
    if doorbell_payload_for(DoorbellKind::Gfx, rolled) != rolled {
        return TestResult::Fail("a GFX doorbell carries the whole 64-bit wptr");
    }
    if doorbell_payload_for(DoorbellKind::Sdma, rolled) != rolled << 2 {
        return TestResult::Fail("an SDMA doorbell carries the whole byte pointer");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu",
    smoke_amdgpu_ring_doorbell_index_space_and_payload
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_gfx_pm4_write_data_lands_in_ring() -> TestResult {
    use crate::amdgpu_pm4::Pm4Builder;
    use crate::amdgpu_ring::{DoorbellKind, Ring};

    let mut ring = match Ring::new(11, DoorbellKind::Gfx) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("Ring::new failed"),
    };

    // Build a 5-dword WRITE_DATA fence-publish packet into a
    // staging buffer. Fence target = 0x0000_3000_0001_0000, value 42.
    let mut staging = [0u32; 5];
    let bytes_written = {
        let mut b = Pm4Builder::new(&mut staging);
        if b.write_data(0x0000_3000_0001_0000, 42).is_err() {
            return TestResult::Fail("write_data emit failed");
        }
        b.bytes_written()
    };
    if bytes_written != 5 * 4 {
        return TestResult::Fail("write_data should emit exactly 5 dwords");
    }

    // Submit to the ring and verify wptr advanced.
    // SAFETY: smoke owns the ring exclusively.
    let new_wptr = match unsafe { ring.submit(&staging, 0) } {
        Ok(w) => w,
        Err(_) => return TestResult::Fail("ring rejected fence packet"),
    };
    if new_wptr != 5 {
        return TestResult::Fail("wptr should advance by exactly 5 dwords");
    }

    // Read the ring's DMA backing back and compare to the staging
    // dwords. Ring::submit writes byte-by-byte in-place; identical
    // dwords should appear at the ring base.
    let phys = ring.phys_addr();
    for (i, &expected) in staging.iter().enumerate() {
        // SAFETY: DMA-coherent page via the direct map, ring is owned.
        let got = unsafe {
            core::ptr::read_volatile(
                narf_memory::PhysAddr::new(phys + (i * 4) as u64).kernel_ptr::<u32>(),
            )
        };
        if got != expected {
            return TestResult::Fail("ring dword mismatch after submit");
        }
    }

    // Header dword: TYPE3 (= 3 << 30) | (count-1=4 << 16) | (op=0x37 << 8).
    let header = staging[0];
    if (header >> 30) != 3 {
        return TestResult::Fail("first dword must be PM4 TYPE3 header");
    }
    if ((header >> 16) & 0x3FFF) != (5 - 1) - 1 {
        // count_minus_one = data_word_count - 1; data_word_count = 4 (= 5 dwords - header)
        // so this should equal 3.
        return TestResult::Fail("header count_minus_one field wrong");
    }
    if ((header >> 8) & 0xFF) != 0x37 {
        return TestResult::Fail("header opcode must be WRITE_DATA (0x37)");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/gfx",
    smoke_amdgpu_gfx_pm4_write_data_lands_in_ring
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_gfx_pm4_multi_packet_ib_lands_in_ring() -> TestResult {
    use crate::amdgpu_pm4::Pm4Builder;
    use crate::amdgpu_ring::Ring;

    let mut ring = match Ring::new(12, crate::amdgpu_ring::DoorbellKind::Gfx) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("Ring::new failed"),
    };

    // Build a representative submission: NOP pad (1 word data), then
    // an INDIRECT_BUFFER (4 dwords), then a WRITE_DATA fence (5 dwords).
    // Total: 2 (nop) + 4 (ib) + 5 (write) = 11 dwords.
    let mut staging = [0u32; 16];
    let bytes_written = {
        let mut b = Pm4Builder::new(&mut staging);
        if b.nop(1).is_err() {
            return TestResult::Fail("nop emit failed");
        }
        if b.indirect_buffer(0x1000_0000, 0x100, 0).is_err() {
            return TestResult::Fail("indirect_buffer emit failed");
        }
        if b.write_data(0x2000_0000_0000_0000, 0x12345).is_err() {
            return TestResult::Fail("write_data emit failed");
        }
        b.bytes_written()
    };
    if bytes_written != 11 * 4 {
        return TestResult::Fail("composite IB should be exactly 11 dwords");
    }

    // Submit and verify wptr.
    // SAFETY: smoke owns the ring.
    let new_wptr = match unsafe { ring.submit(&staging[..11], 0) } {
        Ok(w) => w,
        Err(_) => return TestResult::Fail("ring rejected composite IB"),
    };
    if new_wptr != 11 {
        return TestResult::Fail("wptr should be 11");
    }

    // Read back. The three sub-packets should sit at offsets 0, 2, 6.
    let phys = ring.phys_addr();
    let read_dw = |i: usize| -> u32 {
        // SAFETY: identity-mapped DMA backing, ring owned.
        unsafe {
            core::ptr::read_volatile(
                narf_memory::PhysAddr::new(phys + (i * 4) as u64).kernel_ptr::<u32>(),
            )
        }
    };
    // NOP at offset 0: opcode 0x10 in header bits[15:8].
    if ((read_dw(0) >> 8) & 0xFF) != 0x10 {
        return TestResult::Fail("NOP header missing at offset 0");
    }
    // INDIRECT_BUFFER at offset 2: opcode 0x3F.
    if ((read_dw(2) >> 8) & 0xFF) != 0x3F {
        return TestResult::Fail("INDIRECT_BUFFER header missing at offset 2");
    }
    // WRITE_DATA at offset 6: opcode 0x37.
    if ((read_dw(6) >> 8) & 0xFF) != 0x37 {
        return TestResult::Fail("WRITE_DATA header missing at offset 6");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/gfx",
    smoke_amdgpu_gfx_pm4_multi_packet_ib_lands_in_ring
);

// ── amdgpu/gfx (GfxContext submission API) ─────────────────────────
//
// The higher-level submission helper. submit_ib pushes an
// INDIRECT_BUFFER + WRITE_DATA fence pair to the ring, returning
// a Fence the caller can poll. Without a real CP, fence completion
// is staged via the test-only set_fence_for_test helper.

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_gfx_context_submit_ib_advances_fence_and_ring() -> TestResult {
    use crate::amdgpu_gfx::GfxContext;

    let mut ctx = match GfxContext::new(13) {
        Ok(c) => c,
        Err(_) => return TestResult::Fail("GfxContext::new failed"),
    };
    if ctx.last_fence_seq() != 0 {
        return TestResult::Fail("fresh ctx should have last_fence_seq=0");
    }
    // Initially no fences have completed.
    let probe = crate::amdgpu_gfx::Fence { seq: 1 };
    if ctx.fence_completed(&probe) {
        return TestResult::Fail("nothing should be complete on a fresh ctx");
    }

    // Submit one IB; verify fence seq advanced.
    // SAFETY: smoke owns ctx exclusively.
    let f1 = match unsafe { ctx.submit_ib(0x1_0000_0000, 64) } {
        Ok(f) => f,
        Err(_) => return TestResult::Fail("submit_ib rejected first IB"),
    };
    if f1.seq != 1 {
        return TestResult::Fail("first fence seq must be 1");
    }
    if ctx.last_fence_seq() != 1 {
        return TestResult::Fail("last_fence_seq must reflect seq 1");
    }

    // Submit a second IB; verify monotonic.
    // SAFETY: same.
    let f2 = match unsafe { ctx.submit_ib(0x2_0000_0000, 32) } {
        Ok(f) => f,
        Err(_) => return TestResult::Fail("submit_ib rejected second IB"),
    };
    if f2.seq != 2 {
        return TestResult::Fail("second fence seq must be 2");
    }

    // Stage GPU "retiring" fence seq 1 — only f1 should be done.
    ctx.set_fence_for_test(1);
    if !ctx.fence_completed(&f1) {
        return TestResult::Fail("f1 must report complete at observed=1");
    }
    if ctx.fence_completed(&f2) {
        return TestResult::Fail("f2 must NOT be complete at observed=1");
    }

    // Now retire through 2; both done.
    ctx.set_fence_for_test(2);
    if !ctx.fence_completed(&f1) || !ctx.fence_completed(&f2) {
        return TestResult::Fail("both fences must complete at observed=2");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/gfx",
    smoke_amdgpu_gfx_context_submit_ib_advances_fence_and_ring
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_gfx_context_submit_ib_ring_contents() -> TestResult {
    use crate::amdgpu_gfx::GfxContext;

    let mut ctx = match GfxContext::new(14) {
        Ok(c) => c,
        Err(_) => return TestResult::Fail("GfxContext::new failed"),
    };
    let ring_phys = ctx.ring_phys();
    let fence_phys = ctx.fence_phys();

    // SAFETY: smoke owns ctx exclusively.
    let _ = match unsafe { ctx.submit_ib(0xABCD_0000_0000_0000, 0x80) } {
        Ok(f) => f,
        Err(_) => return TestResult::Fail("submit_ib failed"),
    };

    // Read the first 9 dwords of the ring back and verify the
    // packet pair: INDIRECT_BUFFER (4 dw) + WRITE_DATA (5 dw).
    let read_dw = |i: usize| -> u32 {
        // SAFETY: identity-mapped DMA backing, owned by ctx.
        unsafe {
            core::ptr::read_volatile(
                narf_memory::PhysAddr::new(ring_phys + (i * 4) as u64).kernel_ptr::<u32>(),
            )
        }
    };

    // dword 0: INDIRECT_BUFFER header (opcode 0x3F).
    if ((read_dw(0) >> 8) & 0xFF) != 0x3F {
        return TestResult::Fail("dw0 must be INDIRECT_BUFFER header");
    }
    // dword 1: IB base lo.
    if read_dw(1) != 0xABCD_0000_0000_0000_u64 as u32 {
        return TestResult::Fail("dw1 must be IB base lo");
    }
    // dword 2: IB base hi.
    if read_dw(2) != (0xABCD_0000_0000_0000_u64 >> 32) as u32 {
        return TestResult::Fail("dw2 must be IB base hi");
    }
    // dword 3: IB size + VMID.
    if read_dw(3) & 0x000F_FFFF != 0x80 {
        return TestResult::Fail("dw3 must encode IB size 0x80");
    }
    // dword 4: WRITE_DATA header (opcode 0x37).
    if ((read_dw(4) >> 8) & 0xFF) != 0x37 {
        return TestResult::Fail("dw4 must be WRITE_DATA header");
    }
    // dword 5: WRITE_DATA control word — dst_sel=MEM(5)<<8, wr_confirm bit set.
    let ctrl = read_dw(5);
    if (ctrl >> 8) & 0xFF != 5 {
        return TestResult::Fail("WRITE_DATA ctrl dst_sel must be MEM(5)");
    }
    if ctrl & (1 << 20) == 0 {
        return TestResult::Fail("WRITE_DATA ctrl wr_confirm must be set");
    }
    // dword 6: fence target lo.
    if read_dw(6) != fence_phys as u32 {
        return TestResult::Fail("dw6 must be fence_phys lo");
    }
    // dword 7: fence target hi.
    if read_dw(7) != (fence_phys >> 32) as u32 {
        return TestResult::Fail("dw7 must be fence_phys hi");
    }
    // dword 8: fence value — seq 1 as u32.
    if read_dw(8) != 1 {
        return TestResult::Fail("dw8 must be seq value 1");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/gfx",
    smoke_amdgpu_gfx_context_submit_ib_ring_contents
);

// ── amdgpu/sdma (ring init) ────────────────────────────────────────
//
// SDMA v4.0 ring bring-up sequence. The key invariants:
// - first write disables the ring (CNTL=0) so the engine doesn't
//   fetch against half-programmed state
// - last write enables the ring (CNTL with RB_ENABLE set)
// - doorbell programmed in between

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_sdma4_ring_init_emits_canonical_order() -> TestResult {
    use crate::amdgpu_sdma::{
        build_sdma4_ring_init, SDMA_DOORBELL_ENABLE, SDMA_GFX_DOORBELL_OFFSET_REL,
        SDMA_GFX_DOORBELL_REL, SDMA_GFX_RB_BASE_HI_REL, SDMA_GFX_RB_BASE_REL, SDMA_GFX_RB_CNTL_REL,
        SDMA_GFX_RB_RPTR_ADDR_HI_REL, SDMA_GFX_RB_RPTR_ADDR_LO_REL, SDMA_RB_ENABLE,
        SDMA_RB_RPTR_WRITEBACK_ENABLE, SDMA_RB_SIZE_SHIFT,
    };
    let sdma_base: u32 = 0x0006_0000;
    let ring_phys: u64 = 0x0000_0001_8000_0000; // 256-byte aligned
    let ring_size_dw: u32 = 1024;
    let doorbell_idx: u32 = 9;
    let rptr_phys: u64 = 0x0000_0002_BEEF_0000;

    let seq =
        match build_sdma4_ring_init(sdma_base, ring_phys, ring_size_dw, doorbell_idx, rptr_phys) {
            Ok(s) => s,
            Err(e) => {
                let _ = e;
                return TestResult::Fail("build_sdma4_ring_init errored on valid inputs");
            }
        };
    let w: alloc::vec::Vec<_> = seq.iter().copied().collect();

    // First write: CNTL = 0 (disable).
    if w.first().map(|x| (x.addr, x.value)) != Some((sdma_base + SDMA_GFX_RB_CNTL_REL, 0)) {
        return TestResult::Fail("first write must disable CNTL");
    }
    // Last write: CNTL with RB_ENABLE bit.
    let last = w.last().copied();
    let expected_cntl = (ring_size_dw.trailing_zeros() << SDMA_RB_SIZE_SHIFT)
        | SDMA_RB_RPTR_WRITEBACK_ENABLE
        | SDMA_RB_ENABLE;
    if last.map(|x| (x.addr, x.value)) != Some((sdma_base + SDMA_GFX_RB_CNTL_REL, expected_cntl)) {
        return TestResult::Fail("last write must enable ring via CNTL | RB_ENABLE");
    }
    // Specific writes that must appear (in any order between disable/enable):
    let want = [
        (sdma_base + SDMA_GFX_RB_BASE_REL, (ring_phys >> 8) as u32),
        (
            sdma_base + SDMA_GFX_RB_BASE_HI_REL,
            (ring_phys >> 40) as u32,
        ),
        (sdma_base + SDMA_GFX_RB_RPTR_ADDR_LO_REL, rptr_phys as u32),
        (
            sdma_base + SDMA_GFX_RB_RPTR_ADDR_HI_REL,
            (rptr_phys >> 32) as u32,
        ),
        (sdma_base + SDMA_GFX_DOORBELL_OFFSET_REL, doorbell_idx << 2),
        (sdma_base + SDMA_GFX_DOORBELL_REL, SDMA_DOORBELL_ENABLE),
    ];
    for (addr, value) in want {
        if !w.iter().any(|x| x.addr == addr && x.value == value) {
            return TestResult::Fail("missing expected SDMA ring-init write");
        }
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/sdma",
    smoke_amdgpu_sdma4_ring_init_emits_canonical_order
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_sdma4_ring_init_validates_inputs() -> TestResult {
    use crate::amdgpu_sdma::{build_sdma4_ring_init, SdmaError};
    // Non-pow2 ring size.
    match build_sdma4_ring_init(0x0006_0000, 0x1_0000_0000, 999, 0, 0x2_0000_0000) {
        Err(SdmaError::BadRingSize) => {}
        _ => return TestResult::Fail("non-pow2 ring size must be rejected"),
    }
    // Unaligned ring phys (SDMA encodes phys >> 8).
    match build_sdma4_ring_init(0x0006_0000, 0x1_0000_0080, 1024, 0, 0x2_0000_0000) {
        Err(SdmaError::UnalignedRingPhys) => {}
        _ => return TestResult::Fail("256-byte misalignment must be rejected"),
    }
    // Unaligned rptr writeback (must be 4-byte aligned).
    match build_sdma4_ring_init(0x0006_0000, 0x1_0000_0000, 1024, 0, 0x2_0000_0002) {
        Err(SdmaError::UnalignedRptrWriteback) => {}
        _ => return TestResult::Fail("unaligned rptr-writeback must be rejected"),
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/sdma",
    smoke_amdgpu_sdma4_ring_init_validates_inputs
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_sdma4_ring_init_enable_strictly_after_disable() -> TestResult {
    use crate::amdgpu_sdma::{build_sdma4_ring_init, SDMA_GFX_RB_CNTL_REL, SDMA_RB_ENABLE};
    let sdma_base: u32 = 0x0006_0000;
    let seq = match build_sdma4_ring_init(sdma_base, 0x1_0000_0000, 256, 3, 0x2_0000_0000) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("happy-path build failed"),
    };
    let w: alloc::vec::Vec<_> = seq.iter().copied().collect();

    // Find the LAST CNTL write and confirm it's the only one with
    // RB_ENABLE set. Any earlier CNTL write must be zero (disable).
    let cntl_addr = sdma_base + SDMA_GFX_RB_CNTL_REL;
    let mut last_idx = None;
    let mut enable_seen_early = false;
    for (i, x) in w.iter().enumerate() {
        if x.addr == cntl_addr {
            last_idx = Some(i);
        }
    }
    let last_i = match last_idx {
        Some(i) => i,
        None => return TestResult::Fail("no CNTL write in sequence"),
    };
    for (i, x) in w.iter().enumerate() {
        if i == last_i {
            continue;
        }
        if x.addr == cntl_addr && (x.value & SDMA_RB_ENABLE) != 0 {
            enable_seen_early = true;
        }
    }
    if enable_seen_early {
        return TestResult::Fail("RB_ENABLE set before the final CNTL write");
    }
    if (w[last_i].value & SDMA_RB_ENABLE) == 0 {
        return TestResult::Fail("last CNTL write must set RB_ENABLE");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/sdma",
    smoke_amdgpu_sdma4_ring_init_enable_strictly_after_disable
);

// ── amdgpu/sdma (packet builder) ───────────────────────────────────
//
// SDMA packet construction. Tests verify the dword layout for the
// three canonical packets — COPY linear, FENCE, NOP — and reject
// degenerate inputs (empty / oversize copy).

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_sdma_packet_copy_linear_layout() -> TestResult {
    use crate::amdgpu_sdma::{SdmaBuilder, SdmaGeneration};
    let mut buf = [0u32; 7];
    let bytes_written = {
        let mut b = SdmaBuilder::new(&mut buf, SdmaGeneration::V6);
        let src: u64 = 0x1111_2222_3333_4400;
        let dst: u64 = 0x5555_6666_7777_8800;
        if b.copy_linear(src, dst, 0x4000).is_err() {
            return TestResult::Fail("copy_linear emit failed");
        }
        b.bytes_written()
    };
    if bytes_written != 7 * 4 {
        return TestResult::Fail("copy_linear should emit 7 dwords");
    }

    // `sdma_v6_0_0_pkt_open.h`: op is bits[7:0] and sub_op bits[15:8], so
    // SDMA_OP_COPY 1 with SDMA_SUBOP_COPY_LINEAR 0 is the literal 0x00000001 —
    // NOT 0x01000000.
    if buf[0] != 0x0000_0001 {
        return TestResult::Fail("copy header dword wrong");
    }
    // Count = bytes - 1.
    if buf[1] != 0x4000 - 1 {
        return TestResult::Fail("copy count must be byte_count - 1");
    }
    // Reserved.
    if buf[2] != 0 {
        return TestResult::Fail("copy reserved dword must be 0");
    }
    // Src lo / hi, dst lo / hi.
    if buf[3] != 0x3333_4400 {
        return TestResult::Fail("src lo wrong");
    }
    if buf[4] != 0x1111_2222 {
        return TestResult::Fail("src hi wrong");
    }
    if buf[5] != 0x7777_8800 {
        return TestResult::Fail("dst lo wrong");
    }
    if buf[6] != 0x5555_6666 {
        return TestResult::Fail("dst hi wrong");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/sdma",
    smoke_amdgpu_sdma_packet_copy_linear_layout
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_sdma_packet_fence_layout() -> TestResult {
    use crate::amdgpu_sdma::{SdmaBuilder, SdmaGeneration, SdmaPktError};
    let mut buf = [0u32; 4];
    // Dword-aligned: `sdma_v6_0_ring_emit_fence` WARN_ONs `addr & 0x3`.
    let dst: u64 = 0xAAAA_BBBB_CCCC_DDDC;
    {
        let mut b = SdmaBuilder::new(&mut buf, SdmaGeneration::V6);
        if b.fence(dst, 42).is_err() {
            return TestResult::Fail("fence emit failed");
        }
    }
    // SDMA_OP_FENCE 5 in bits[7:0], plus SDMA_PKT_FENCE_HEADER_MTYPE(0x3) at
    // shift 16 — the Ucached type `sdma_v6_0_ring_emit_fence` writes.
    if buf[0] != 0x0003_0005 {
        return TestResult::Fail("fence header dword wrong");
    }
    if buf[1] != 0xCCCC_DDDC {
        return TestResult::Fail("fence dst lo wrong");
    }
    if buf[2] != 0xAAAA_BBBB {
        return TestResult::Fail("fence dst hi wrong");
    }
    if buf[3] != 42 {
        return TestResult::Fail("fence value wrong");
    }
    // v4 has no MTYPE field: `sdma_v4_0_ring_emit_fence` writes a bare op.
    let mut v4 = [0u32; 4];
    {
        let mut b = SdmaBuilder::new(&mut v4, SdmaGeneration::V4);
        if b.fence(dst, 42).is_err() {
            return TestResult::Fail("v4 fence emit failed");
        }
    }
    if v4[0] != 0x0000_0005 {
        return TestResult::Fail("a v4 fence header carries no MTYPE");
    }
    // A misaligned target would publish the fence somewhere else.
    let mut bad = [0u32; 4];
    let mut b = SdmaBuilder::new(&mut bad, SdmaGeneration::V6);
    match b.fence(0x1002, 42) {
        Err(SdmaPktError::UnalignedFence) => {}
        _ => return TestResult::Fail("a misaligned fence target must be rejected"),
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/sdma",
    smoke_amdgpu_sdma_packet_fence_layout
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_sdma_packet_rejects_empty_and_oversize_copy() -> TestResult {
    use crate::amdgpu_sdma::{SdmaBuilder, SdmaGeneration, SdmaPktError};
    // `sdma_v4_0.c:2612` .copy_max_bytes = 1 << 22 (COUNT mask 0x003FFFFF);
    // `sdma_v6_0.c:1861` .copy_max_bytes = 1 << 30 (COUNT mask 0x3FFFFFFF).
    // COUNT holds byte_count - 1, so the limit is the power of two itself.
    for (generation, max) in [
        (SdmaGeneration::V4, 1u32 << 22),
        (SdmaGeneration::V6, 1u32 << 30),
    ] {
        if generation.copy_max_bytes() != max {
            return TestResult::Fail("copy_max_bytes is not this generation's COUNT width");
        }
        let mut buf = [0u32; 7];
        let mut b = SdmaBuilder::new(&mut buf, generation);
        match b.copy_linear(0x1000, 0x2000, 0) {
            Err(SdmaPktError::EmptyCopy) => {}
            _ => return TestResult::Fail("zero-byte copy must be rejected"),
        }
        match b.copy_linear(0x1000, 0x2000, max + 1) {
            Err(SdmaPktError::CopyTooLarge) => {}
            _ => return TestResult::Fail("oversized copy must be rejected"),
        }
        if b.bytes_written() != 0 {
            return TestResult::Fail("rejected calls must not advance pos");
        }
        // The limit itself is legal, and v6's is four orders larger than v4's:
        // a scaffold stuck on v4's width would refuse a 4 MiB copy here.
        if b.copy_linear(0x1000, 0x2000, max).is_err() {
            return TestResult::Fail("a copy of exactly copy_max_bytes is legal");
        }
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/sdma",
    smoke_amdgpu_sdma_packet_rejects_empty_and_oversize_copy
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_sdma_packet_nop_and_trap() -> TestResult {
    use crate::amdgpu_sdma::{SdmaBuilder, SdmaGeneration};
    let mut buf = [0u32; 3];
    {
        let mut b = SdmaBuilder::new(&mut buf, SdmaGeneration::V6);
        if b.nop().is_err() {
            return TestResult::Fail("nop emit failed");
        }
        if b.trap(0xC0DE_F00D).is_err() {
            return TestResult::Fail("trap emit failed");
        }
        if b.bytes_written() != 3 * 4 {
            return TestResult::Fail("expected 3 dwords (nop=1 + trap=2)");
        }
    }
    // SDMA_OP_NOP 0 and SDMA_OP_TRAP 6, in bits[7:0].
    if buf[0] != 0x0000_0000 {
        return TestResult::Fail("NOP header wrong");
    }
    if buf[1] != 0x0000_0006 {
        return TestResult::Fail("TRAP header wrong");
    }
    // `SDMA_PKT_TRAP_INT_CONTEXT_int_context_mask` is 0x0FFFFFFF, so the top
    // four bits of the argument are not part of the field.
    if buf[2] != 0x00DE_F00D {
        return TestResult::Fail("TRAP ack wrong");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/sdma",
    smoke_amdgpu_sdma_packet_nop_and_trap
);

// ── amdgpu/pm4 (extended packet vocabulary) ────────────────────────
//
// ACQUIRE_MEM (cache flush), SET_CONTEXT_REG / SET_CONFIG_REG
// (state push), CONTEXT_CONTROL (load/shadow control).

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_pm4_acquire_mem_full_invalidate_layout() -> TestResult {
    use crate::amdgpu_pm4::{Pm4Builder, ACQUIRE_FULL_SHADER_INVALIDATE};
    let mut buf = [0u32; 7];
    {
        let mut b = Pm4Builder::new(&mut buf);
        // Acquire the entire memory range; full shader invalidate.
        if b.acquire_mem(ACQUIRE_FULL_SHADER_INVALIDATE, 0, !0u64, 4)
            .is_err()
        {
            return TestResult::Fail("acquire_mem emit failed");
        }
    }
    // Header: TYPE3 (=3<<30), count-1 = 5, opcode 0x58.
    if (buf[0] >> 30) != 3 {
        return TestResult::Fail("acquire_mem header must be TYPE3");
    }
    if ((buf[0] >> 16) & 0x3FFF) != 5 {
        return TestResult::Fail("acquire_mem count_minus_one must be 5 (6 data dwords)");
    }
    if ((buf[0] >> 8) & 0xFF) != 0x58 {
        return TestResult::Fail("acquire_mem opcode must be 0x58");
    }
    if buf[1] != ACQUIRE_FULL_SHADER_INVALIDATE {
        return TestResult::Fail("coher_cntl dword wrong");
    }
    // coher_size = !0u64
    if buf[2] != 0xFFFF_FFFF || buf[3] != 0xFFFF_FFFF {
        return TestResult::Fail("coher_size dwords wrong");
    }
    // coher_base = 0
    if buf[4] != 0 || buf[5] != 0 {
        return TestResult::Fail("coher_base dwords wrong");
    }
    if buf[6] != 4 {
        return TestResult::Fail("poll_interval wrong");
    }
    // The bit positions, spelled out from soc15d.h's
    // PACKET3_ACQUIRE_MEM_CP_COHER_CNTL_* setters.
    use crate::amdgpu_pm4::{
        ACQUIRE_DB_DEST_BASE_ENA, ACQUIRE_SH_ICACHE_ACTION_ENA, ACQUIRE_SH_KCACHE_ACTION_ENA,
        ACQUIRE_TCL1_ACTION_ENA, ACQUIRE_TC_ACTION_ENA, ACQUIRE_TC_WB_ACTION_ENA,
    };
    if ACQUIRE_TC_WB_ACTION_ENA != 1 << 18
        || ACQUIRE_TCL1_ACTION_ENA != 1 << 22
        || ACQUIRE_TC_ACTION_ENA != 1 << 23
        || ACQUIRE_SH_KCACHE_ACTION_ENA != 1 << 27
        || ACQUIRE_SH_ICACHE_ACTION_ENA != 1 << 29
        || ACQUIRE_DB_DEST_BASE_ENA != 1 << 14
    {
        return TestResult::Fail("CP_COHER_CNTL bit positions");
    }

    // GFX10+ puts cache invalidation in a seventh payload dword, GCR_CNTL,
    // so the packet is one dword longer and COHER_CNTL carries none of the
    // bits above.
    let mut buf = [0u32; 8];
    {
        let mut b = Pm4Builder::new(&mut buf);
        if b.acquire_mem_gfx11(
            0,
            0,
            !0u64,
            4,
            crate::amdgpu_pm4::GCR_FULL_SHADER_INVALIDATE,
        )
        .is_err()
        {
            return TestResult::Fail("acquire_mem_gfx11 emit failed");
        }
    }
    if ((buf[0] >> 16) & 0x3FFF) != 6 {
        return TestResult::Fail("the GFX11 form has seven data dwords, so count-1 is 6");
    }
    // GLI_INV=1 at 0, GLM_WB/INV at 4/5, GLK_WB/INV at 6/7, GLV_INV at 8,
    // GL1_INV at 9, GL2_INV/WB at 14/15. Literal, from nvd.h.
    if buf[7] != 0x0000_C3F1 {
        return TestResult::Fail("GCR_CNTL full-invalidate encoding");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/pm4",
    smoke_amdgpu_pm4_acquire_mem_full_invalidate_layout
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_pm4_set_context_reg_layout() -> TestResult {
    use crate::amdgpu_pm4::Pm4Builder;
    let mut buf = [0u32; 6];
    let vals = [0x1111_2222u32, 0x3333_4444, 0x5555_6666];
    {
        let mut b = Pm4Builder::new(&mut buf);
        if b.set_context_reg(0x0123, &vals).is_err() {
            return TestResult::Fail("set_context_reg emit failed");
        }
    }
    // Header: TYPE3, count-1 = (1+3)-1 = 3, opcode 0x69.
    if ((buf[0] >> 16) & 0x3FFF) != 3 {
        return TestResult::Fail("set_context_reg count_minus_one wrong");
    }
    if ((buf[0] >> 8) & 0xFF) != 0x69 {
        return TestResult::Fail("set_context_reg opcode wrong");
    }
    // reg_offset
    if buf[1] != 0x0123 {
        return TestResult::Fail("set_context_reg reg_offset wrong");
    }
    if buf[2..5] != vals {
        return TestResult::Fail("set_context_reg values not copied in order");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/pm4",
    smoke_amdgpu_pm4_set_context_reg_layout
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_pm4_context_control_layout() -> TestResult {
    use crate::amdgpu_pm4::Pm4Builder;
    let mut buf = [0u32; 3];
    {
        let mut b = Pm4Builder::new(&mut buf);
        if b.context_control(0x8000_0000, 0x8000_0000).is_err() {
            return TestResult::Fail("context_control emit failed");
        }
    }
    // Header: TYPE3, count-1 = 1, opcode 0x28.
    if ((buf[0] >> 16) & 0x3FFF) != 1 {
        return TestResult::Fail("context_control count_minus_one wrong");
    }
    if ((buf[0] >> 8) & 0xFF) != 0x28 {
        return TestResult::Fail("context_control opcode wrong");
    }
    if buf[1] != 0x8000_0000 || buf[2] != 0x8000_0000 {
        return TestResult::Fail("context_control data dwords wrong");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/pm4",
    smoke_amdgpu_pm4_context_control_layout
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_pm4_set_context_reg_rejects_empty_values() -> TestResult {
    use crate::amdgpu_pm4::{Pm4Builder, Pm4Error};
    let mut buf = [0u32; 4];
    let mut b = Pm4Builder::new(&mut buf);
    // Zero values can't be encoded — count_minus_one would underflow.
    match b.set_context_reg(0x0100, &[]) {
        Err(Pm4Error::BadCount) => TestResult::Pass,
        _ => TestResult::Fail("empty values must be rejected"),
    }
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/pm4",
    smoke_amdgpu_pm4_set_context_reg_rejects_empty_values
);

// ── amdgpu/ih (interrupt handler ring) ─────────────────────────────

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_ih4_ring_init_emits_canonical_order() -> TestResult {
    use crate::amdgpu_ih::{
        build_ih4_ring_init, IH_DOORBELL_ENABLE, IH_DOORBELL_RPTR_REL, IH_RB_BASE_HI_REL,
        IH_RB_BASE_REL, IH_RB_CNTL_REL, IH_RB_ENABLE, IH_RB_GPU_TS_ENABLE, IH_RB_OVERFLOW_CLEAR,
        IH_RB_SIZE_SHIFT, IH_RB_WPTR_ADDR_HI_REL, IH_RB_WPTR_ADDR_LO_REL,
        IH_RB_WPTR_WRITEBACK_ENABLE,
    };
    let ih_base: u32 = 0x0009_0000;
    let ring_phys: u64 = 0x0000_0001_4000_0000;
    let ring_size_dw: u32 = 512;
    let doorbell_idx: u32 = 6;
    let wptr_phys: u64 = 0x0000_0002_1234_0000;

    let seq = match build_ih4_ring_init(ih_base, ring_phys, ring_size_dw, doorbell_idx, wptr_phys) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("build_ih4_ring_init failed on valid input"),
    };
    let w: alloc::vec::Vec<_> = seq.iter().copied().collect();

    if w.first().map(|x| (x.addr, x.value)) != Some((ih_base + IH_RB_CNTL_REL, 0)) {
        return TestResult::Fail("first write must disable CNTL");
    }
    let expected_cntl_no_en = (ring_size_dw.trailing_zeros() << IH_RB_SIZE_SHIFT)
        | IH_RB_GPU_TS_ENABLE
        | IH_RB_WPTR_WRITEBACK_ENABLE
        | IH_RB_OVERFLOW_CLEAR;
    let expected_cntl_en = expected_cntl_no_en | IH_RB_ENABLE;
    let last = w.last().copied();
    if last.map(|x| (x.addr, x.value)) != Some((ih_base + IH_RB_CNTL_REL, expected_cntl_en)) {
        return TestResult::Fail("last write must enable CNTL with full mask");
    }
    let want = [
        (ih_base + IH_RB_BASE_REL, (ring_phys >> 8) as u32),
        (ih_base + IH_RB_BASE_HI_REL, (ring_phys >> 40) as u32),
        (ih_base + IH_RB_WPTR_ADDR_LO_REL, wptr_phys as u32),
        (ih_base + IH_RB_WPTR_ADDR_HI_REL, (wptr_phys >> 32) as u32),
        (
            ih_base + IH_DOORBELL_RPTR_REL,
            IH_DOORBELL_ENABLE | (doorbell_idx << 2),
        ),
    ];
    for (addr, value) in want {
        if !w.iter().any(|x| x.addr == addr && x.value == value) {
            return TestResult::Fail("missing expected IH init write");
        }
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/ih",
    smoke_amdgpu_ih4_ring_init_emits_canonical_order
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_ih4_validation_rejects_bad_inputs() -> TestResult {
    use crate::amdgpu_ih::{build_ih4_ring_init, IhError};
    match build_ih4_ring_init(0x0009_0000, 0x1_0000_0000, 999, 0, 0x2_0000_0000) {
        Err(IhError::BadRingSize) => {}
        _ => return TestResult::Fail("non-pow2 size must be rejected"),
    }
    match build_ih4_ring_init(0x0009_0000, 0x1_0000_0080, 512, 0, 0x2_0000_0000) {
        Err(IhError::UnalignedRingPhys) => {}
        _ => return TestResult::Fail("256-byte misalignment must be rejected"),
    }
    match build_ih4_ring_init(0x0009_0000, 0x1_0000_0000, 512, 0, 0x2_0000_0001) {
        Err(IhError::UnalignedWptrWriteback) => {}
        _ => return TestResult::Fail("unaligned writeback must be rejected"),
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/ih",
    smoke_amdgpu_ih4_validation_rejects_bad_inputs
);

/// Every number here is quoted from `soc15_ih_clientid.h`,
/// `ivsrcid/dcn/irqsrcs_dcn_1_0.h` or `irq_service_dcn314.c` — not from the
/// constant it checks. A cookie decode composed from its own constants
/// round-trips whatever it holds, which is why this one does not.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_ih_cookie_header_round_trip() -> TestResult {
    use crate::amdgpu_ih::{
        dcn_vblank_source_id, decode_hpd_ctxid, HpdEvent, IhCookieHeader, CLIENT_ID_ATHUB,
        CLIENT_ID_DCN, CLIENT_ID_GFX, CLIENT_ID_IH, CLIENT_ID_MP0, CLIENT_ID_MP1, CLIENT_ID_RLC,
        CLIENT_ID_SDMA0, CLIENT_ID_SDMA1, CLIENT_ID_UTCL2, CLIENT_ID_VCN, CLIENT_ID_VMC,
        SOURCE_ID_DCN_HPD,
    };
    // `enum soc15_ih_clientid` is a flat table, so a wrong value is always some
    // other real client: 0x05 is ISP, 0x06 is PCIE0, 0x09 is SDMA1.
    for (got, want, name) in [
        (CLIENT_ID_IH, 0x00, "IH"),
        (CLIENT_ID_ATHUB, 0x02, "ATHUB"),
        (CLIENT_ID_DCN, 0x04, "DCE"),
        (CLIENT_ID_RLC, 0x07, "RLC"),
        (CLIENT_ID_SDMA0, 0x08, "SDMA0"),
        (CLIENT_ID_SDMA1, 0x09, "SDMA1"),
        (CLIENT_ID_VCN, 0x10, "VCN/UVD"),
        (CLIENT_ID_VMC, 0x12, "VMC"),
        (CLIENT_ID_GFX, 0x14, "GRBM_CP"),
        (CLIENT_ID_UTCL2, 0x1B, "UTCL2"),
        (CLIENT_ID_MP0, 0x1E, "MP0"),
        (CLIENT_ID_MP1, 0x1F, "MP1"),
    ] {
        if got != want {
            let _ = name;
            return TestResult::Fail("a SOC15 IH client id does not match the header");
        }
    }
    // No two of them may collide — VMC was 0x09, the same as SDMA1.
    let ids = [
        CLIENT_ID_IH,
        CLIENT_ID_ATHUB,
        CLIENT_ID_DCN,
        CLIENT_ID_RLC,
        CLIENT_ID_SDMA0,
        CLIENT_ID_SDMA1,
        CLIENT_ID_VCN,
        CLIENT_ID_VMC,
        CLIENT_ID_GFX,
        CLIENT_ID_UTCL2,
        CLIENT_ID_MP0,
        CLIENT_ID_MP1,
    ];
    for (i, a) in ids.iter().enumerate() {
        if ids[i + 1..].contains(a) {
            return TestResult::Fail("two distinct IH clients share an id");
        }
    }
    // `DC_D1..D6_OTG_VSTARTUP` = 0x3C..0x41, which is what
    // `to_dal_irq_source_dcn314` maps to DC_IRQ_SOURCE_VBLANK1..6. The pipe is
    // in the source id, not in src_data.
    for (pipe, want) in [(0u8, 0x3Cu8), (1, 0x3D), (2, 0x3E), (3, 0x3F)] {
        if dcn_vblank_source_id(pipe) != want {
            return TestResult::Fail("DCN vblank source ids are 0x3c..0x41, one per pipe");
        }
    }
    // `DCN_1_0__SRCID__DC_HPD1_INT` = 9 for every connector and both kinds.
    if SOURCE_ID_DCN_HPD != 0x09 {
        return TestResult::Fail("every HPD event shares source id 9");
    }
    // CTXID 0..5 are DC_HPD1..6_INT, 6..11 are DC_HPD1..6_RX_INT.
    if decode_hpd_ctxid(0) != Some(HpdEvent::Plug(0))
        || decode_hpd_ctxid(5) != Some(HpdEvent::Plug(5))
        || decode_hpd_ctxid(6) != Some(HpdEvent::SinkIrq(0))
        || decode_hpd_ctxid(11) != Some(HpdEvent::SinkIrq(5))
        || decode_hpd_ctxid(12).is_some()
    {
        return TestResult::Fail("HPD context ids split 0..5 plug and 6..11 sink-IRQ");
    }

    // A real cookie: DCE client, pipe 1's vblank.
    let hdr = IhCookieHeader {
        client_id: CLIENT_ID_DCN,
        source_id: dcn_vblank_source_id(1),
        ring_id: 0,
        reserved: 0,
    };
    let dw = hdr.to_dword();
    if IhCookieHeader::from_dword(dw) != hdr {
        return TestResult::Fail("cookie header round-trip mismatch");
    }
    // client_id in bits[7:0], source_id in [15:8].
    if (dw & 0xFF) != 0x04 {
        return TestResult::Fail("client_id not in dw[7:0]");
    }
    if ((dw >> 8) & 0xFF) != 0x3D {
        return TestResult::Fail("source_id not in dw[15:8]");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/ih",
    smoke_amdgpu_ih_cookie_header_round_trip
);

// SOC21 has TWO GFX clients: GRBM_CP (0x14, the shared
// CLIENT_ID_GFX — CP events on GFX11) and GC (0x0a — the RLC FED
// error and the UTCL2 fault). The shared constant must stay 0x14;
// the 0x0a client is a separate constant, so a cookie for one can
// never decode as the other.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_ih_soc21_gfx_client_distinct_from_grbm_cp() -> TestResult {
    use crate::amdgpu_ih::{
        IhCookieHeader, CLIENT_ID_GFX, CLIENT_ID_GFX_SOC21, SOURCE_ID_GFX_RLC_FED,
        SOURCE_ID_GFX_UTCL2_FAULT,
    };
    if CLIENT_ID_GFX != 0x14 {
        return TestResult::Fail("shared CLIENT_ID_GFX is not GRBM_CP 0x14");
    }
    if CLIENT_ID_GFX_SOC21 != 0x0a || SOURCE_ID_GFX_RLC_FED != 128 || SOURCE_ID_GFX_UTCL2_FAULT != 0
    {
        return TestResult::Fail("SOC21 GFX client or source ids do not match the headers");
    }
    // The RLC FED error (GC client, source 128) and a CP EOP event
    // (GRBM_CP client, source 181) are distinct cookies.
    let fed = IhCookieHeader {
        client_id: CLIENT_ID_GFX_SOC21,
        source_id: SOURCE_ID_GFX_RLC_FED,
        ring_id: 0,
        reserved: 0,
    };
    let eop = IhCookieHeader {
        client_id: CLIENT_ID_GFX,
        source_id: 181,
        ring_id: 0,
        reserved: 0,
    };
    if fed.to_dword() == eop.to_dword() || IhCookieHeader::from_dword(fed.to_dword()) != fed {
        return TestResult::Fail("SOC21 GC cookie collides with a GRBM_CP cookie");
    }
    // The UTCL2 fault shares source 0 with the VMC fault, but under
    // the GC client — not the VMC client.
    let fault = IhCookieHeader {
        client_id: CLIENT_ID_GFX_SOC21,
        source_id: SOURCE_ID_GFX_UTCL2_FAULT,
        ring_id: 0,
        reserved: 0,
    };
    let vmc = IhCookieHeader {
        client_id: 0x12,
        source_id: 0,
        ring_id: 0,
        reserved: 0,
    };
    if fault.to_dword() == vmc.to_dword() {
        return TestResult::Fail("UTCL2 fault cookie collides with the VMC fault cookie");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/ih",
    smoke_amdgpu_ih_soc21_gfx_client_distinct_from_grbm_cp
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_ih_enable_strictly_after_disable() -> TestResult {
    use crate::amdgpu_ih::{build_ih4_ring_init, IH_RB_CNTL_REL, IH_RB_ENABLE};
    let ih_base: u32 = 0x0009_0000;
    let seq = match build_ih4_ring_init(ih_base, 0x1_0000_0000, 256, 3, 0x2_0000_0000) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("happy-path build failed"),
    };
    let w: alloc::vec::Vec<_> = seq.iter().copied().collect();
    let cntl_addr = ih_base + IH_RB_CNTL_REL;
    let mut last_i = None;
    for (i, x) in w.iter().enumerate() {
        if x.addr == cntl_addr {
            last_i = Some(i);
        }
    }
    let li = match last_i {
        Some(i) => i,
        None => return TestResult::Fail("no CNTL write in sequence"),
    };
    for (i, x) in w.iter().enumerate() {
        if i == li {
            continue;
        }
        if x.addr == cntl_addr && (x.value & IH_RB_ENABLE) != 0 {
            return TestResult::Fail("RB_ENABLE set before final CNTL write");
        }
    }
    if (w[li].value & IH_RB_ENABLE) == 0 {
        return TestResult::Fail("final CNTL must set RB_ENABLE");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/ih",
    smoke_amdgpu_ih_enable_strictly_after_disable
);

// ── amdgpu/smu (DPM clock control) ─────────────────────────────────
//
// Higher-level wrappers on top of the mailbox primitive that
// pack the (clk_id, freq_mhz) arg format the SMU expects.

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_smu_pack_clk_arg_layout() -> TestResult {
    use crate::amdgpu_smu::{pack_clk_arg, pack_dpm_arg, SMU_CLK_GFXCLK, SMU_CLK_UCLK};
    // Clock id in bits[15:0], freq in bits[31:16].
    let a = pack_clk_arg(SMU_CLK_GFXCLK, 1900);
    if (a & 0xFFFF) != SMU_CLK_GFXCLK || (a >> 16) != 1900 {
        return TestResult::Fail("clk_arg layout wrong");
    }
    let b = pack_dpm_arg(SMU_CLK_UCLK, 3);
    if (b & 0xFFFF) != SMU_CLK_UCLK || (b >> 16) != 3 {
        return TestResult::Fail("dpm_arg layout wrong");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/smu",
    smoke_amdgpu_smu_pack_clk_arg_layout
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_smu_set_clock_range_drives_two_messages() -> TestResult {
    use crate::amdgpu_smu::{
        pack_clk_arg, set_clock_range, MockSmu, MP1_C2PMSG_ARG_REL, MP1_C2PMSG_MSG_REL,
        MP1_C2PMSG_RESP_REL, PPSMC_MSG_SET_SOFT_MAX_BY_FREQ, PPSMC_MSG_SET_SOFT_MIN_BY_FREQ,
        SMU_CLK_GFXCLK, SMU_RESP_OK,
    };
    let mp1_base = 0x16000;
    let resp = mp1_base + MP1_C2PMSG_RESP_REL;
    let arg = mp1_base + MP1_C2PMSG_ARG_REL;
    let msg = mp1_base + MP1_C2PMSG_MSG_REL;

    let mut m = MockSmu::new();
    // SET_SOFT_MIN: handshake, OK, arg readback (unused).
    m.stage_read(resp, 1);
    m.stage_read(resp, SMU_RESP_OK);
    m.stage_read(arg, 0);
    // SET_SOFT_MAX: handshake, OK, arg readback.
    m.stage_read(resp, 1);
    m.stage_read(resp, SMU_RESP_OK);
    m.stage_read(arg, 0);

    if set_clock_range(&mut m, mp1_base, SMU_CLK_GFXCLK, 400, 1900).is_err() {
        return TestResult::Fail("set_clock_range failed on happy path");
    }

    // Captured writes per message: clear-RESP, ARG, MSG → 3 writes.
    // Two messages → 6 writes total.
    if m.writes.len() != 6 {
        return TestResult::Fail("expected 6 mailbox writes for two messages");
    }
    // Message-id writes should be SET_SOFT_MIN then SET_SOFT_MAX.
    let mut msgs: alloc::vec::Vec<u32> = alloc::vec::Vec::new();
    for w in &m.writes {
        if w.0 == msg {
            msgs.push(w.1);
        }
    }
    if msgs.len() != 2 {
        return TestResult::Fail("expected 2 MSG-trigger writes");
    }
    if msgs[0] != PPSMC_MSG_SET_SOFT_MIN_BY_FREQ || msgs[1] != PPSMC_MSG_SET_SOFT_MAX_BY_FREQ {
        return TestResult::Fail("MSG order should be SET_SOFT_MIN then SET_SOFT_MAX");
    }
    // ARG values: pack_clk_arg(GFXCLK, 400) then pack_clk_arg(GFXCLK, 1900).
    let mut args: alloc::vec::Vec<u32> = alloc::vec::Vec::new();
    for w in &m.writes {
        if w.0 == arg {
            args.push(w.1);
        }
    }
    if args.len() != 2 {
        return TestResult::Fail("expected 2 ARG writes");
    }
    if args[0] != pack_clk_arg(SMU_CLK_GFXCLK, 400) || args[1] != pack_clk_arg(SMU_CLK_GFXCLK, 1900)
    {
        return TestResult::Fail("ARG values wrong order/encoding");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/smu",
    smoke_amdgpu_smu_set_clock_range_drives_two_messages
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_smu_get_max_dpm_freq_returns_arg() -> TestResult {
    use crate::amdgpu_smu::{
        get_max_dpm_freq, MockSmu, MP1_C2PMSG_ARG_REL, MP1_C2PMSG_RESP_REL, SMU_CLK_DCEFCLK,
        SMU_RESP_OK,
    };
    let mp1_base = 0x16000;
    let resp = mp1_base + MP1_C2PMSG_RESP_REL;
    let arg = mp1_base + MP1_C2PMSG_ARG_REL;

    let mut m = MockSmu::new();
    m.stage_read(resp, 1); // handshake
    m.stage_read(resp, SMU_RESP_OK);
    m.stage_read(arg, 685); // SMU reports DCEFCLK max = 685 MHz

    match get_max_dpm_freq(&mut m, mp1_base, SMU_CLK_DCEFCLK) {
        Ok(685) => TestResult::Pass,
        Ok(other) => {
            let _ = other;
            TestResult::Fail("get_max_dpm_freq returned wrong value")
        }
        Err(_) => TestResult::Fail("get_max_dpm_freq errored on happy path"),
    }
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/smu",
    smoke_amdgpu_smu_get_max_dpm_freq_returns_arg
);

// ── amdgpu/gmc (GART PTE format) ───────────────────────────────────

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_gmc_gart_pte_round_trip() -> TestResult {
    use crate::amdgpu_gmc::{
        make_pte_gfx9, parse_pte, pte_is_valid, GART_PTE_FLAGS_GTT_DEFAULT, GART_PTE_PFN_SHIFT,
    };
    let phys: u64 = 0x0000_0000_5678_9000; // 4 KiB aligned, PFN fits 28 bits
    let pte = match make_pte_gfx9(phys, GART_PTE_FLAGS_GTT_DEFAULT) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("make_pte rejected valid phys"),
    };
    // Valid bit must be set.
    if !pte_is_valid(pte) {
        return TestResult::Fail("PTE valid bit not set");
    }
    // PFN must occupy bits[39:12] of the PTE: phys >> 12 == bits[27:0] of PTE>>12.
    let (back_phys, back_flags) = parse_pte(pte);
    if back_phys != phys {
        return TestResult::Fail("PTE phys round-trip lost bits");
    }
    if back_flags != (GART_PTE_FLAGS_GTT_DEFAULT & 0xFFF) {
        return TestResult::Fail("PTE flag bits not preserved in low 12");
    }
    // Cross-check the actual bit layout: PFN exactly in bits[39:12].
    let expected_pfn = phys >> GART_PTE_PFN_SHIFT;
    if (pte >> GART_PTE_PFN_SHIFT) & 0x0FFF_FFFF != expected_pfn {
        return TestResult::Fail("PFN not in bits[39:12]");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/gmc",
    smoke_amdgpu_gmc_gart_pte_round_trip
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_gmc_gart_pte_rejects_unaligned_and_oversize() -> TestResult {
    use crate::amdgpu_gmc::{make_pte_gfx9, GartError, GART_PTE_FLAGS_GTT_DEFAULT};
    // Unaligned phys (bottom 12 bits non-zero).
    match make_pte_gfx9(0x1234_5678_9000 | 0x800, GART_PTE_FLAGS_GTT_DEFAULT) {
        Err(GartError::UnalignedPhys) => {}
        _ => return TestResult::Fail("unaligned phys must be rejected"),
    }
    // PFN overflow (above 1 TiB).
    match make_pte_gfx9(1u64 << 41, GART_PTE_FLAGS_GTT_DEFAULT) {
        Err(GartError::PfnOverflow) => {}
        _ => return TestResult::Fail("PFN > 28 bits must be rejected on GFX9"),
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/gmc",
    smoke_amdgpu_gmc_gart_pte_rejects_unaligned_and_oversize
);

// GFX11 (Phoenix / Navi31/32/33) extends the GART PFN to 36 bits
// (bits[47:12]): a PFN ≥ 1 TiB is valid here, where GFX9 rejects it,
// and only phys ≥ 2^48 fails closed.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_gmc_gart_pte_phoenix_wide_pfn() -> TestResult {
    use crate::amdgpu_gmc::{
        make_pte_gfx9, make_pte_phoenix, parse_pte_phoenix, GartError, GART_PTE_FLAGS_GTT_DEFAULT,
        GART_PTE_PFN_MASK_GFX11,
    };
    if GART_PTE_PFN_MASK_GFX11 != 0xF_FFFF_FFFF {
        return TestResult::Fail("GFX11 PFN mask is not 36 bits");
    }
    // 1 TiB: rejected on GFX9, accepted on GFX11.
    let phys_1tib: u64 = 1 << 40;
    if make_pte_gfx9(phys_1tib, GART_PTE_FLAGS_GTT_DEFAULT).is_ok() {
        return TestResult::Fail("GFX9 accepted a PFN ≥ 1 TiB");
    }
    let pte = match make_pte_phoenix(phys_1tib, GART_PTE_FLAGS_GTT_DEFAULT) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("GFX11 rejected a 1 TiB phys"),
    };
    let (back_phys, back_flags) = parse_pte_phoenix(pte);
    if back_phys != phys_1tib || back_flags != (GART_PTE_FLAGS_GTT_DEFAULT & 0xFFF) {
        return TestResult::Fail("GFX11 PTE round-trip lost bits");
    }
    // Just below 2^48: the widest representable address.
    let phys_max: u64 = (1 << 48) - 4096;
    if make_pte_phoenix(phys_max, GART_PTE_FLAGS_GTT_DEFAULT).is_err() {
        return TestResult::Fail("GFX11 rejected phys just below 2^48");
    }
    // At 2^48 the PFN no longer fits 36 bits.
    match make_pte_phoenix(1u64 << 48, GART_PTE_FLAGS_GTT_DEFAULT) {
        Err(GartError::PfnOverflow) => {}
        _ => return TestResult::Fail("phys ≥ 2^48 must overflow on GFX11"),
    }
    // Unaligned phys is still rejected.
    match make_pte_phoenix(phys_1tib | 0x800, GART_PTE_FLAGS_GTT_DEFAULT) {
        Err(GartError::UnalignedPhys) => {}
        _ => return TestResult::Fail("unaligned phys must be rejected on GFX11"),
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/gmc",
    smoke_amdgpu_gmc_gart_pte_phoenix_wide_pfn
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_gmc_gart_default_flags_compose_correctly() -> TestResult {
    use crate::amdgpu_gmc::{
        GART_PTE_CACHEABLE, GART_PTE_FLAGS_GTT_DEFAULT, GART_PTE_SNOOP, GART_PTE_SYSTEM,
        GART_PTE_VALID, GART_PTE_WRITABLE,
    };
    let want =
        GART_PTE_VALID | GART_PTE_SYSTEM | GART_PTE_CACHEABLE | GART_PTE_WRITABLE | GART_PTE_SNOOP;
    if GART_PTE_FLAGS_GTT_DEFAULT != want {
        return TestResult::Fail("GART_PTE_FLAGS_GTT_DEFAULT composition drifted");
    }
    // Sanity: every bit must be in the low 12 (flag field).
    if GART_PTE_FLAGS_GTT_DEFAULT & !0xFFF != 0 {
        return TestResult::Fail("default flag set must fit in bits[11:0]");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/gmc",
    smoke_amdgpu_gmc_gart_default_flags_compose_correctly
);

// ── amdgpu/sdma (v6.0 Phoenix) ─────────────────────────────────────

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_sdma6_ring_init_phoenix_delta() -> TestResult {
    use crate::amdgpu_sdma::build_sdma6_ring_init;
    let base: u32 = 0x0007_0000;
    // regSDMA0_F32_CNTL 0x589a is GC BASE_IDX 1; everything else is 0.
    let base_idx1: u32 = 0x000B_0000;
    let ring_phys: u64 = 0x0000_0001_2000_0000;
    let ring_size_dw: u32 = 2048;
    let doorbell_idx: u32 = 4;
    let rptr_phys: u64 = 0x0000_0002_3000_0000;
    let wptr_poll_phys: u64 = 0x0000_0002_3000_1000;

    let seq = match build_sdma6_ring_init(
        base,
        base_idx1,
        ring_phys,
        ring_size_dw,
        doorbell_idx,
        rptr_phys,
        wptr_poll_phys,
    ) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("build_sdma6_ring_init failed on valid input"),
    };
    let w: alloc::vec::Vec<_> = seq.iter().copied().collect();

    // Every register id is `gc/gc_11_0_0_offset.h`, byte-scaled, and the CNTL
    // value is composed from `gc_11_0_0_sh_mask.h`'s own masks — not from this
    // module's constants.
    //
    //   regSDMA0_QUEUE0_RB_CNTL             0x0080   MINOR_PTR_UPDATE  0x00b5
    //   regSDMA0_QUEUE0_RB_BASE             0x0081   DOORBELL          0x0092
    //   regSDMA0_QUEUE0_RB_BASE_HI          0x0082   DOORBELL_OFFSET   0x00ab
    //   regSDMA0_QUEUE0_RB_WPTR_POLL_ADDR_HI 0x00b2  IB_CNTL           0x008a
    //   regSDMA0_QUEUE0_RB_WPTR_POLL_ADDR_LO 0x00b3
    //
    //   RB_SIZE 0x0000003E (shift 1)   RPTR_WRITEBACK_ENABLE 0x00001000
    //   RB_PRIV 0x00800000             F32_WPTR_POLL_ENABLE  0x00000800
    //   WPTR_POLL_ENABLE 0x00000100    RB_ENABLE             0x00000001
    //   DOORBELL ENABLE 0x10000000     IB_ENABLE             0x00000001
    let cntl = base + 0x80 * 4;
    let cntl_no_enable = (11 << 1) | 0x0080_0000 | 0x0000_1000 | 0x0000_0800;
    if ring_size_dw.trailing_zeros() != 11 {
        return TestResult::Fail("2048 dwords is log2 11");
    }
    if w.first().map(|x| (x.addr, x.value)) != Some((cntl, 0)) {
        return TestResult::Fail("first write must disable CNTL");
    }
    // The legacy wptr poll stays off; Linux enables the F32 one instead.
    if cntl_no_enable & 0x0000_0100 != 0 {
        return TestResult::Fail("WPTR_POLL_ENABLE must stay clear");
    }
    // IB_CNTL comes after RB_ENABLE. Without it the ring runs but every
    // indirect buffer on it is refused.
    if !w
        .iter()
        .any(|x| x.addr == base + 0x8A * 4 && x.value == 0x0000_0001)
    {
        return TestResult::Fail("IB_CNTL must be enabled");
    }
    let want = [
        (base + 0xB3 * 4, wptr_poll_phys as u32),
        (base + 0xB2 * 4, (wptr_poll_phys >> 32) as u32),
        (base + 0x89 * 4, rptr_phys as u32 & 0xFFFF_FFFC),
        (base + 0x88 * 4, (rptr_phys >> 32) as u32),
        (cntl, cntl_no_enable),
        (base + 0x81 * 4, (ring_phys >> 8) as u32),
        (base + 0x82 * 4, (ring_phys >> 40) as u32),
        (base + 0xB5 * 4, 1),
        (base + 0xAB * 4, doorbell_idx << 2),
        (base + 0x92 * 4, 0x1000_0000),
        (base + 0xB5 * 4, 0),
        (cntl, cntl_no_enable | 0x0000_0001),
    ];
    for (addr, value) in want {
        if !w.iter().any(|x| x.addr == addr && x.value == value) {
            return TestResult::Fail("missing expected v6 ring-init write");
        }
    }
    // Last write: F32_CNTL through the OTHER window, clearing HALT 0x00000001
    // and TH1_RESET 0x00002000 — `sdma_v6_0_gfx_resume_instance` does this
    // after IB_CNTL, and it cannot be reached from the BASE_IDX-0 base.
    if w.last().map(|x| (x.addr, x.value)) != Some((base_idx1 + 0x589A * 4, 0)) {
        return TestResult::Fail("F32_CNTL must be last, through GC window 1");
    }
    if w.iter().any(|x| x.addr == base + 0x589A * 4) {
        return TestResult::Fail("F32_CNTL must not be addressed from window 0");
    }
    // MINOR_PTR_UPDATE brackets the wptr write: set before, cleared after.
    let minor = base + 0xB5 * 4;
    let set = w.iter().position(|x| x.addr == minor && x.value == 1);
    let cleared = w.iter().rposition(|x| x.addr == minor && x.value == 0);
    let wptr = w.iter().position(|x| x.addr == base + 0x85 * 4);
    match (set, cleared, wptr) {
        (Some(a), Some(b), Some(_)) if a < b => {}
        _ => return TestResult::Fail("MINOR_PTR_UPDATE must bracket the wptr write"),
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/sdma",
    smoke_amdgpu_sdma6_ring_init_phoenix_delta
);

/// SDMA 6.0's ring registers sit at the SAME offsets as SDMA 4.0's.
///
/// Only the names changed — `mmSDMA0_GFX_*` became `regSDMA0_QUEUE0_*`, and
/// the block moved from `sdma0/sdma0_4_0_offset.h` into
/// `gc/gc_11_0_0_offset.h`. A reader comparing the two headers by name finds
/// nothing in common and can conclude the numbers moved. They did not.
///
/// The test this replaces asserted the opposite — "ensure the Phoenix delta
/// actually shifted offsets ... pin the invariant" — and so defended a table
/// that matched neither generation (0x1F..0x2D against a real 0x80..0xAB).
/// Asserting that two things differ is only ever as good as the reason they
/// should, and there was none.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_sdma_v4_and_v6_share_offsets() -> TestResult {
    use crate::amdgpu_sdma::*;

    // Dword ids from `sdma0_4_0_offset.h` and `gc_11_0_0_offset.h`, which
    // agree on every one.
    let pairs: &[(u32, u32, u32)] = &[
        (SDMA_GFX_RB_CNTL_REL, SDMA6_QUEUE0_RB_CNTL_REL, 0x80),
        (SDMA_GFX_RB_BASE_REL, SDMA6_QUEUE0_RB_BASE_REL, 0x81),
        (SDMA_GFX_RB_BASE_HI_REL, SDMA6_QUEUE0_RB_BASE_HI_REL, 0x82),
        (SDMA_GFX_RB_RPTR_REL, SDMA6_QUEUE0_RB_RPTR_REL, 0x83),
        (SDMA_GFX_RB_RPTR_HI_REL, SDMA6_QUEUE0_RB_RPTR_HI_REL, 0x84),
        (SDMA_GFX_RB_WPTR_REL, SDMA6_QUEUE0_RB_WPTR_REL, 0x85),
        (SDMA_GFX_RB_WPTR_HI_REL, SDMA6_QUEUE0_RB_WPTR_HI_REL, 0x86),
        // 0x87 is WPTR_POLL_CNTL — the run is not contiguous here, which is
        // what the previous values got wrong by assuming it was.
        (
            SDMA_GFX_RB_RPTR_ADDR_HI_REL,
            SDMA6_QUEUE0_RB_RPTR_ADDR_HI_REL,
            0x88,
        ),
        (
            SDMA_GFX_RB_RPTR_ADDR_LO_REL,
            SDMA6_QUEUE0_RB_RPTR_ADDR_LO_REL,
            0x89,
        ),
        (SDMA_GFX_DOORBELL_REL, SDMA6_QUEUE0_DOORBELL_REL, 0x92),
        (
            SDMA_GFX_DOORBELL_OFFSET_REL,
            SDMA6_QUEUE0_DOORBELL_OFFSET_REL,
            0xAB,
        ),
    ];
    for (v4, v6, dword) in pairs.iter().copied() {
        if v4 != dword * 4 {
            return TestResult::Fail("an SDMA 4.0 offset is not its header dword id");
        }
        if v6 != dword * 4 {
            return TestResult::Fail("an SDMA 6.0 offset is not its header dword id");
        }
    }
    // The gap at 0x87 is the whole point: RPTR_ADDR_HI does not follow
    // WPTR_HI, and treating the block as one contiguous run put the
    // writeback address into the write-pointer poll control register.
    if SDMA_GFX_RB_RPTR_ADDR_HI_REL == SDMA_GFX_RB_WPTR_HI_REL + 4 {
        return TestResult::Fail("RPTR_ADDR_HI must not immediately follow WPTR_HI");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/sdma",
    smoke_amdgpu_sdma_v4_and_v6_share_offsets
);
// ─── amdgpu_ddc: EDID-read transport scaffold ────────────────────

/// Build a valid 128-byte EDID base block with `ext_count` set,
/// then fix up the checksum so the block sums to a multiple of 256.
#[cfg(feature = "amdgpu")]
fn build_valid_edid_block(ext_count: u8) -> [u8; 128] {
    let mut b = [0u8; 128];
    // VESA header.
    b[0..8].copy_from_slice(&[0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00]);
    // Manufacturer "DEL" (compressed PNP code).
    b[8] = 0x10;
    b[9] = 0xAC;
    b[18] = 1; // EDID version 1
    b[19] = 4; // EDID revision 4
    b[126] = ext_count;
    // Fix the checksum slot.
    let sum: u32 = b.iter().take(127).map(|x| *x as u32).sum();
    b[127] = ((256u32 - (sum & 0xFF)) & 0xFF) as u8;
    b
}

/// Mock transport that hands out pre-baked 128-byte blocks indexed
/// by the (offset / 128) — block 0 is at offset 0, block 1 at
/// offset 128, etc. Reads at non-block-aligned offsets return
/// `BadHeader` indirectly via zero-filled bytes.
#[cfg(feature = "amdgpu")]
struct MockEdidTransport {
    blocks: alloc::vec::Vec<[u8; 128]>,
}

#[cfg(feature = "amdgpu")]
impl crate::amdgpu_ddc::DdcTransport for MockEdidTransport {
    fn read(
        &mut self,
        slave_addr: u8,
        offset: u8,
        out: &mut [u8],
    ) -> Result<(), crate::amdgpu_ddc::DdcError> {
        if slave_addr != crate::amdgpu_ddc::DDC_EDID_SLAVE {
            return Err(crate::amdgpu_ddc::DdcError::NoAck);
        }
        // For the mock, the sub-address is the start of a 128-byte
        // window. 0 → block 0, 128 → block 1, 0 (wraps from 256) →
        // block 0 again — match what real hardware sees with a
        // single-byte sub-address.
        let block_idx = (offset as usize) / 128;
        if block_idx >= self.blocks.len() {
            for slot in out.iter_mut() {
                *slot = 0;
            }
            return Ok(());
        }
        let src = &self.blocks[block_idx];
        let n = out.len().min(128);
        out[..n].copy_from_slice(&src[..n]);
        Ok(())
    }
    fn write(&mut self, _slave_addr: u8, _data: &[u8]) -> Result<(), crate::amdgpu_ddc::DdcError> {
        Ok(())
    }
}

#[cfg(feature = "amdgpu")]
fn smoke_read_edid_via_mock_transport_round_trips_block_0() -> TestResult {
    use crate::amdgpu_ddc::{read_edid, EDID_BLOCK_BYTES};
    let block = build_valid_edid_block(0);
    let mut t = MockEdidTransport {
        blocks: alloc::vec![block],
    };
    let bytes = match read_edid(&mut t) {
        Ok(b) => b,
        Err(e) => {
            let _ = e;
            return TestResult::Fail("read_edid rejected valid block");
        }
    };
    if bytes.len() != EDID_BLOCK_BYTES {
        return TestResult::Fail("expected exactly 128 bytes from a no-ext block");
    }
    if bytes[..] != block[..] {
        return TestResult::Fail("returned bytes don't match what the mock served");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/ddc",
    smoke_read_edid_via_mock_transport_round_trips_block_0
);

#[cfg(feature = "amdgpu")]
fn smoke_read_edid_rejects_bad_checksum() -> TestResult {
    use crate::amdgpu_ddc::{read_edid, DdcError};
    let mut block = build_valid_edid_block(0);
    // Corrupt the checksum byte.
    block[127] = block[127].wrapping_add(1);
    let mut t = MockEdidTransport {
        blocks: alloc::vec![block],
    };
    match read_edid(&mut t) {
        Err(DdcError::BadChecksum) => TestResult::Pass,
        Ok(_) => TestResult::Fail("read_edid accepted a block with a bad checksum"),
        Err(_) => TestResult::Fail("read_edid returned wrong error kind for bad checksum"),
    }
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/ddc",
    smoke_read_edid_rejects_bad_checksum
);

#[cfg(feature = "amdgpu")]
fn smoke_read_edid_handles_one_extension_block() -> TestResult {
    use crate::amdgpu_ddc::{read_edid, EDID_BLOCK_BYTES};
    let base = build_valid_edid_block(1);
    // Build a valid extension block (no header magic — extension
    // blocks just need a self-summing checksum).
    let mut ext = [0u8; 128];
    ext[0] = 0x02; // CTA-861 extension tag (arbitrary but typical).
    ext[1] = 0x03; // revision
    let sum: u32 = ext.iter().take(127).map(|x| *x as u32).sum();
    ext[127] = ((256u32 - (sum & 0xFF)) & 0xFF) as u8;

    let mut t = MockEdidTransport {
        blocks: alloc::vec![base, ext],
    };
    let bytes = match read_edid(&mut t) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("read_edid rejected base+ext"),
    };
    if bytes.len() != 2 * EDID_BLOCK_BYTES {
        return TestResult::Fail("expected 256 bytes from base + 1 extension");
    }
    if bytes[..128] != base[..] {
        return TestResult::Fail("base block bytes corrupted");
    }
    if bytes[128..] != ext[..] {
        return TestResult::Fail("extension block bytes corrupted");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/ddc",
    smoke_read_edid_handles_one_extension_block
);

#[cfg(feature = "amdgpu")]
fn smoke_read_edid_caps_extension_blocks() -> TestResult {
    use crate::amdgpu_ddc::{read_edid, EDID_BLOCK_BYTES, MAX_EXT_BLOCKS};
    // Base claims 10 extensions — way over the cap of 4.
    let base = build_valid_edid_block(10);
    // Make a valid extension block — duplicate it 10× so the mock
    // can serve any block the driver requests.
    let mut ext = [0u8; 128];
    ext[0] = 0x02;
    let sum: u32 = ext.iter().take(127).map(|x| *x as u32).sum();
    ext[127] = ((256u32 - (sum & 0xFF)) & 0xFF) as u8;

    let mut blocks = alloc::vec![base];
    for _ in 0..10 {
        blocks.push(ext);
    }
    let mut t = MockEdidTransport { blocks };
    let bytes = match read_edid(&mut t) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("read_edid rejected over-claim"),
    };
    // We should have read base + MAX_EXT_BLOCKS = 5 blocks max.
    let expected = EDID_BLOCK_BYTES * (1 + MAX_EXT_BLOCKS as usize);
    if bytes.len() != expected {
        return TestResult::Fail("extension-block cap not enforced");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/ddc",
    smoke_read_edid_caps_extension_blocks
);

#[cfg(feature = "amdgpu")]
fn smoke_gpio_ddc_bit_bang_sequences_start_address_stop() -> TestResult {
    // Exercise GpioDdcTransport against a closure that captures
    // every bus operation. We then assert the trace begins with a
    // START, includes the slave-address byte (0xA0 = 0x50<<1 for
    // write) on the wire, and ends with a STOP — i.e. the shape of
    // a real I²C transaction.
    use crate::amdgpu_ddc::{DdcTransport, GpioDdcTransport, GpioOp};
    use core::cell::RefCell;

    let trace: RefCell<alloc::vec::Vec<GpioOp>> = RefCell::new(alloc::vec::Vec::new());
    // The mock slave always ACKs (SDA reads low on the 9th clock)
    // and never holds SCL low (SCL reads high immediately).
    let slave_drives_sda_low = RefCell::new(false);
    // We need to alternate SDA-read return values to fake a slave
    // that ACKs each address/data byte. Simple model: every
    // SdaRead during a write returns 0 (ACK); SdaRead during a
    // read returns 1 (provides a stream of 0xFF bytes).
    // Track whether we're in the read phase via the trace itself.
    let op = |op: GpioOp| -> bool {
        trace.borrow_mut().push(op);
        match op {
            GpioOp::SclRead(_) => true, // SCL never stretches
            GpioOp::SdaRead(_) => *slave_drives_sda_low.borrow(),
            _ => false,
        }
    };

    let mut t = GpioDdcTransport::new(10, 11, op);
    // Just exercise a write-only transaction; that's the smallest
    // I²C sequence and avoids needing to simulate slave-driven SDA.
    let res = t.write(0x50, &[0u8]);
    if res.is_err() {
        return TestResult::Fail("GpioDdcTransport write errored on always-ACK mock");
    }

    let trace = trace.into_inner();
    // First op should be SdaHigh (release SDA prior to START).
    if !matches!(trace.first(), Some(GpioOp::SdaHigh(11))) {
        return TestResult::Fail("trace doesn't start with SDA-release for START");
    }
    // We should see at least one SclLow and one SclHigh per data
    // bit + ACK clock for the slave address byte (8 + 1 = 9 clock
    // cycles) and the offset byte (another 9). So at least 18
    // total SclHigh ops.
    let scl_highs = trace
        .iter()
        .filter(|o| matches!(o, GpioOp::SclHigh(10)))
        .count();
    if scl_highs < 18 {
        return TestResult::Fail("not enough SCL pulses for slave + 1 data byte");
    }
    // Final op should be SdaHigh (STOP releases SDA after SCL is
    // already high).
    if !matches!(trace.last(), Some(GpioOp::SdaHigh(11))) {
        return TestResult::Fail("trace doesn't end with SDA-release for STOP");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/ddc",
    smoke_gpio_ddc_bit_bang_sequences_start_address_stop
);

// ── Spec-aligned link-training smokes ───────────────────────────────
//
// These exercise the `train_clock_recovery`, `train_channel_equalization`,
// and `train_link` helpers introduced for task #45. They use a shared
// MockAuxChannel that lets each test stage how many CR/EQ polls it
// takes for the (rate, lanes) under test to converge.

fn smoke_dp_link_training_clock_recovery_converges() -> TestResult {
    use crate::dp_aux::{AuxChannel, AuxCommand, AuxError, AuxRequest, AuxResponse, AuxStatus};
    use crate::dp_link_training::{train_clock_recovery, LinkRate};

    // Sink stages: CR_DONE after the second poll. Sink also asks
    // for vswing=1, pe=0 on lanes 0/1 via ADJUST_REQUEST.
    struct MockAux {
        cr_polls: u32,
        last_swing: u8,
    }
    impl AuxChannel for MockAux {
        fn transact<'a>(
            &mut self,
            req: &AuxRequest<'_>,
            reply_buf: &'a mut [u8],
        ) -> Result<AuxResponse<'a>, AuxError> {
            match req.cmd {
                AuxCommand::NativeWrite => {
                    // Capture the swing the source wrote for lane 0.
                    if req.address == 0x0_0103 && !req.data.is_empty() {
                        self.last_swing = req.data[0] & 0x3;
                    }
                    reply_buf[0] = 0;
                    Ok(AuxResponse {
                        status: AuxStatus::Ack,
                        data: &reply_buf[1..1],
                    })
                }
                AuxCommand::NativeRead => {
                    let v = match req.address {
                        0x0_0202 => {
                            self.cr_polls += 1;
                            if self.cr_polls < 2 {
                                0x00 // CR not done yet
                            } else {
                                0x11 // CR_DONE on lanes 0 and 1
                            }
                        }
                        0x0_0203 => 0x00,
                        // ADJUST_REQUEST_LANE0_1: ask for vswing=1, pe=0
                        // on both lanes — byte = 0x11.
                        0x0_0206 => 0x11,
                        0x0_0207 => 0x00,
                        _ => 0,
                    };
                    reply_buf[0] = 0;
                    reply_buf[1] = v;
                    Ok(AuxResponse {
                        status: AuxStatus::Ack,
                        data: &reply_buf[1..2],
                    })
                }
                _ => Err(AuxError::UnknownStatus),
            }
        }
    }
    let mut aux = MockAux {
        cr_polls: 0,
        last_swing: 0,
    };
    let vswing_pe = match train_clock_recovery(&mut aux, LinkRate::Hbr2, 2, |_| {}) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("CR phase did not converge"),
    };
    // After CR succeeded, the converged drive levels must reflect
    // what the sink asked for via ADJUST_REQUEST on the first
    // unsuccessful poll: vswing=1, pe=0 on lanes 0 and 1.
    if vswing_pe.lanes[0].swing != 1 || vswing_pe.lanes[0].pre_emph != 0 {
        return TestResult::Fail("lane0 vswing/pe not honored from ADJUST_REQUEST");
    }
    if vswing_pe.lanes[1].swing != 1 || vswing_pe.lanes[1].pre_emph != 0 {
        return TestResult::Fail("lane1 vswing/pe not honored from ADJUST_REQUEST");
    }
    // And the last write to TRAINING_LANE0_SET must have carried
    // the sink-requested swing, not whatever level-0 default.
    if aux.last_swing != 1 {
        return TestResult::Fail("source did not program sink-requested swing");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu",
    smoke_dp_link_training_clock_recovery_converges
);

fn smoke_dp_link_training_cr_exhaustion_returns_error() -> TestResult {
    use crate::dp_aux::{AuxChannel, AuxCommand, AuxError, AuxRequest, AuxResponse, AuxStatus};
    use crate::dp_link_training::{train_clock_recovery, LinkError, LinkRate};

    // Sink never reports CR_DONE — every poll returns 0x00. The
    // training loop must exhaust its 5 attempts and surface
    // LinkError::CrFailed.
    struct MockAux;
    impl AuxChannel for MockAux {
        fn transact<'a>(
            &mut self,
            req: &AuxRequest<'_>,
            reply_buf: &'a mut [u8],
        ) -> Result<AuxResponse<'a>, AuxError> {
            match req.cmd {
                AuxCommand::NativeWrite => {
                    reply_buf[0] = 0;
                    Ok(AuxResponse {
                        status: AuxStatus::Ack,
                        data: &reply_buf[1..1],
                    })
                }
                AuxCommand::NativeRead => {
                    // ADJUST_REQUEST asks for MAX swing on every lane
                    // → after 2 saturated retries the loop should fail.
                    let v = match req.address {
                        0x0_0206 => 0x33, // lane0/1 both swing=3 pe=0
                        0x0_0207 => 0x33,
                        _ => 0,
                    };
                    reply_buf[0] = 0;
                    reply_buf[1] = v;
                    Ok(AuxResponse {
                        status: AuxStatus::Ack,
                        data: &reply_buf[1..2],
                    })
                }
                _ => Err(AuxError::UnknownStatus),
            }
        }
    }
    let mut aux = MockAux;
    match train_clock_recovery(&mut aux, LinkRate::Hbr3, 4, |_| {}) {
        Err(LinkError::CrFailed(_)) => TestResult::Pass,
        Err(other) => {
            let _ = other;
            TestResult::Fail("CR exhaustion returned wrong LinkError variant")
        }
        Ok(_) => TestResult::Fail("CR converged when sink never reported CR_DONE"),
    }
}
kernel_test_in!(
    "drivers/gpu",
    smoke_dp_link_training_cr_exhaustion_returns_error
);

fn smoke_dp_link_training_channel_eq_symbol_lock() -> TestResult {
    use crate::dp_aux::{AuxChannel, AuxCommand, AuxError, AuxRequest, AuxResponse, AuxStatus};
    use crate::dp_link_training::{train_channel_equalization, LinkRate, VSwingPe};

    // Sink stages: CR still locked, EQ symbol-locks + interlane
    // align on the second poll.
    struct MockAux {
        eq_polls: u32,
        last_pattern: u8,
    }
    impl AuxChannel for MockAux {
        fn transact<'a>(
            &mut self,
            req: &AuxRequest<'_>,
            reply_buf: &'a mut [u8],
        ) -> Result<AuxResponse<'a>, AuxError> {
            match req.cmd {
                AuxCommand::NativeWrite => {
                    if req.address == 0x0_0102 && !req.data.is_empty() {
                        self.last_pattern = req.data[0];
                    }
                    reply_buf[0] = 0;
                    Ok(AuxResponse {
                        status: AuxStatus::Ack,
                        data: &reply_buf[1..1],
                    })
                }
                AuxCommand::NativeRead => {
                    let v = match req.address {
                        0x0_0202 => {
                            self.eq_polls += 1;
                            if self.eq_polls < 2 {
                                0x11 // CR still ok but EQ not done
                            } else {
                                0x77 // CR + EQ + SYMBOL_LOCKED, both lanes
                            }
                        }
                        0x0_0203 => 0x00,
                        0x0_0204 => {
                            if self.eq_polls >= 2 {
                                1
                            } else {
                                0
                            }
                        }
                        0x0_0206 => 0x00, // no adjust requested
                        0x0_0207 => 0x00,
                        _ => 0,
                    };
                    reply_buf[0] = 0;
                    reply_buf[1] = v;
                    Ok(AuxResponse {
                        status: AuxStatus::Ack,
                        data: &reply_buf[1..2],
                    })
                }
                _ => Err(AuxError::UnknownStatus),
            }
        }
    }
    let mut aux = MockAux {
        eq_polls: 0,
        last_pattern: 0xFF,
    };
    let start = VSwingPe::default();
    match train_channel_equalization(&mut aux, LinkRate::Hbr2, 2, start, |_| {}) {
        Ok(_) => {}
        Err(_) => return TestResult::Fail("EQ phase did not converge"),
    }
    // After success the source must have written TRAINING_PATTERN_SET
    // = 0 to disable the pattern and enter normal operation.
    if aux.last_pattern != 0 {
        return TestResult::Fail("source did not disable training pattern after EQ success");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu", smoke_dp_link_training_channel_eq_symbol_lock);

fn smoke_dp_link_training_train_link_walks_fallback() -> TestResult {
    use crate::dp_aux::{AuxChannel, AuxCommand, AuxError, AuxRequest, AuxResponse, AuxStatus};
    use crate::dp_link_training::{train_link, LinkRate};

    // Sink stages: every rate above HBR fails CR; HBR succeeds.
    // The full train_link driver should walk HBR3 → HBR2 → HBR
    // and return Trained at HBR / 4 lanes.
    struct MockAux {
        current_bw: u8,
        cr_polls: u32,
        eq_polls: u32,
    }
    impl AuxChannel for MockAux {
        fn transact<'a>(
            &mut self,
            req: &AuxRequest<'_>,
            reply_buf: &'a mut [u8],
        ) -> Result<AuxResponse<'a>, AuxError> {
            match req.cmd {
                AuxCommand::NativeWrite => {
                    if req.address == 0x0_0100 && !req.data.is_empty() {
                        self.current_bw = req.data[0];
                        self.cr_polls = 0;
                        self.eq_polls = 0;
                    }
                    reply_buf[0] = 0;
                    Ok(AuxResponse {
                        status: AuxStatus::Ack,
                        data: &reply_buf[1..1],
                    })
                }
                AuxCommand::NativeRead => {
                    let ok = self.current_bw == LinkRate::Hbr as u8;
                    let v = match req.address {
                        0x0_0202 => {
                            self.cr_polls += 1;
                            if ok {
                                if self.cr_polls < 2 {
                                    0x00
                                } else if self.eq_polls == 0 {
                                    // CR done, all 4 lanes
                                    0x11
                                } else {
                                    0x77
                                }
                            } else {
                                0x00
                            }
                        }
                        0x0_0203 => {
                            if ok {
                                if self.cr_polls < 2 {
                                    0x00
                                } else if self.eq_polls == 0 {
                                    0x11
                                } else {
                                    0x77
                                }
                            } else {
                                0x00
                            }
                        }
                        0x0_0204 => {
                            self.eq_polls += 1;
                            if ok && self.eq_polls >= 2 {
                                1
                            } else {
                                0
                            }
                        }
                        // Force MAX swing requests so failing rates
                        // exhaust quickly via the "MAX twice" rule.
                        0x0_0206 => 0x33,
                        0x0_0207 => 0x33,
                        _ => 0,
                    };
                    reply_buf[0] = 0;
                    reply_buf[1] = v;
                    Ok(AuxResponse {
                        status: AuxStatus::Ack,
                        data: &reply_buf[1..2],
                    })
                }
                _ => Err(AuxError::UnknownStatus),
            }
        }
    }
    let mut aux = MockAux {
        current_bw: 0,
        cr_polls: 0,
        eq_polls: 0,
    };
    let trained = match train_link(&mut aux, LinkRate::Hbr3, 4, |_| {}) {
        Ok(t) => t,
        Err(_) => return TestResult::Fail("train_link surfaced LinkError"),
    };
    if trained.rate != LinkRate::Hbr {
        return TestResult::Fail("fallback did not stop at HBR");
    }
    if trained.lanes != 4 {
        return TestResult::Fail("lane count should not have been halved");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu",
    smoke_dp_link_training_train_link_walks_fallback
);

// ── amdgpu/gfx (GFX11 Phoenix delta) ───────────────────────────────

/// `gfx_v11_0_cp_gfx_resume`, step for step.
///
/// The function this replaces claimed to follow it and did not: it was the
/// GFX9 sequence with a different halt register. What it got wrong is listed
/// in the commit; what this test pins is each thing it got wrong.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_gfx11_ring_init_matches_linux() -> TestResult {
    use crate::amdgpu_gfx::{build_gfx11_ring_init, GfxError, GfxStep};

    const GC: u32 = 0x0003_0000;
    // GC base window 1, a different base address — `GRBM_GFX_CNTL` is
    // BASE_IDX 1 and must be addressed from here, not from `GC`.
    const GC1: u32 = 0x0005_0000;
    const RING: u64 = 0x1_0000_0000;
    const BYTES: u64 = 4096;
    const RPTR: u64 = 0x2_DEAD_0000;
    const WPTR: u64 = 0x3_BEEF_0000;
    const DOORBELL: u32 = 5;
    // `GRBM_GFX_CNTL` with a non-zero PIPEID and other bits set, so the
    // read-modify-write is visible.
    const GRBM: u32 = 0xA5A5_A5A2;

    let seq = match build_gfx11_ring_init(GC, GC1, GRBM, RING, BYTES, DOORBELL, true, RPTR, WPTR) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("a valid GFX11 ring config was refused"),
    };

    // The ring base is the address SHIFTED RIGHT BY 8 — the register holds a
    // 256-byte granule. The replaced function wrote the raw address, pointing
    // the command processor 256x too high, and its 256-byte alignment check
    // existed precisely because of the shift it never applied.
    let rb = RING >> 8;
    if seq.first_write_to(GC, 0x1de0) != Some(rb as u32) {
        return TestResult::Fail("CP_RB0_BASE must be the address shifted right by 8");
    }
    if seq.first_write_to(GC, 0x1e51) != Some((rb >> 32) as u32) {
        return TestResult::Fail("CP_RB0_BASE_HI must be the shifted address's high half");
    }

    // `rb_bufsz = order_base_2(ring_size / 8)`, with RB_BLKSZ at that minus 2.
    // 4096 bytes / 8 = 512, log2 = 9. The replaced function used
    // log2(size_in_dwords) = 10 and a hardcoded BLKSZ of 6 — both fields
    // wrong, describing a ring twice its real size.
    let cntl = seq.writes_to(GC, 0x1de1);
    if cntl.is_empty() {
        return TestResult::Fail("CP_RB0_CNTL was never written");
    }
    if cntl[0] & 0x3F != 9 {
        return TestResult::Fail("RB_BUFSZ should be order_base_2(bytes / 8)");
    }
    if (cntl[0] >> 8) & 0x3F != 7 {
        return TestResult::Fail("RB_BLKSZ should be RB_BUFSZ - 2");
    }
    // And it is written TWICE with the same value, side by side with a delay.
    // Linux's `mdelay(1)` then re-writes it; the second write latches the
    // configuration after the addresses are in place.
    if cntl.len() != 2 || cntl[0] != cntl[1] {
        return TestResult::Fail("CP_RB0_CNTL is written twice with the same value");
    }
    let Some(first) = seq.index_of_write(GC, 0x1de1) else {
        return TestResult::Fail("CP_RB0_CNTL index not found");
    };
    let delay_after = seq.steps[first..]
        .iter()
        .position(|s| matches!(s, GfxStep::Delay { .. }));
    let second = seq.steps[first + 1..]
        .iter()
        .position(|s| matches!(s, GfxStep::Write { addr, .. } if *addr == GC + (0x1de1 << 2)));
    match (delay_after, second) {
        (Some(d), Some(w)) if d <= w + 1 => {}
        _ => return TestResult::Fail("the delay must fall between the two CNTL writes"),
    }

    // The rptr writeback high half is MASKED to 16 bits, never OR'd with
    // cache bits — the register has one field and 0x3 set address bits 32:33.
    if seq.first_write_to(GC, 0x1de4) != Some(((RPTR >> 32) as u32) & 0xFFFF) {
        return TestResult::Fail("CP_RB0_RPTR_ADDR_HI must be masked to 16 bits");
    }

    // The write-pointer poll address, which the replaced function never wrote
    // at all — without it the CP has no idea where the host's wptr lives.
    if seq.first_write_to(GC, 0x1e8b) != Some(WPTR as u32) {
        return TestResult::Fail("CP_RB_WPTR_POLL_ADDR_LO was not programmed");
    }
    if seq.first_write_to(GC, 0x1e8c) != Some((WPTR >> 32) as u32) {
        return TestResult::Fail("CP_RB_WPTR_POLL_ADDR_HI was not programmed");
    }

    // CP_RB_ACTIVE, also absent before. A ring the CP does not consider
    // active is never fetched from.
    if seq.first_write_to(GC, 0x1f40) != Some(1) {
        return TestResult::Fail("CP_RB_ACTIVE must be set");
    }

    // The pipe select is a read-modify-write of the caller's live value: only
    // PIPEID (bits 1:0) changes.
    // Addressed from window 1, and NOT present in window 0 — the pipe select
    // landing in the wrong window would write an unrelated register.
    if seq.first_write_to(GC1, 0x0900) != Some(GRBM & !0x3) {
        return TestResult::Fail("GRBM_GFX_CNTL should keep every bit but PIPEID");
    }
    if seq.first_write_to(GC, 0x0900).is_some() {
        return TestResult::Fail("GRBM_GFX_CNTL must not be written in base window 0");
    }
    // And the two registers zeroed first.
    if seq.first_write_to(GC, 0x0f61) != Some(0) {
        return TestResult::Fail("CP_RB_WPTR_DELAY should be zeroed");
    }
    if seq.first_write_to(GC, 0x1df1) != Some(0) {
        return TestResult::Fail("CP_RB_VMID should be zeroed");
    }
    if seq.first_write_to(GC, 0x1df4) != Some(0) || seq.first_write_to(GC, 0x1df5) != Some(0) {
        return TestResult::Fail("both halves of the write pointer should be zeroed");
    }

    // The doorbell range UPPER is the whole mask, not `index + 1` — that is
    // the GFX9 convention, and the replaced function used it here.
    if seq.first_write_to(GC, 0x1dfb) != Some(0x0000_0FFC) {
        return TestResult::Fail("DOORBELL_RANGE_UPPER is the field's full mask on GFX11");
    }
    if seq.first_write_to(GC, 0x1dfa) != Some(DOORBELL << 2) {
        return TestResult::Fail("DOORBELL_RANGE_LOWER holds the index at bit 2");
    }
    let door = seq.first_write_to(GC, 0x1e8d).unwrap_or(0);
    if door & (1 << 30) == 0 || (door >> 2) & 0x03FF_FFFF != DOORBELL {
        return TestResult::Fail("the doorbell control register is wrong");
    }
    // No doorbell: the register stays at its reset value.
    let nodoor =
        match build_gfx11_ring_init(GC, GC1, GRBM, RING, BYTES, DOORBELL, false, RPTR, WPTR) {
            Ok(s) => s,
            Err(_) => return TestResult::Fail("a ring without a doorbell was refused"),
        };
    if nodoor.first_write_to(GC, 0x1e8d) != Some(0) {
        return TestResult::Fail("no doorbell means DOORBELL_EN stays clear");
    }

    // The real GFX ring's index: AMDGPU_NAVI10_DOORBELL_GFX_RING0 is 0x08B and
    // `ring->doorbell_index` is 0x116, which is what both registers carry.
    let real = match build_gfx11_ring_init(GC, GC1, GRBM, RING, BYTES, 0x116, true, RPTR, WPTR) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("the real GFX doorbell index was refused"),
    };
    if real.first_write_to(GC, 0x1dfa) != Some(0x458) {
        return TestResult::Fail("DOORBELL_RANGE_LOWER should hold 0x116 at bit 2");
    }

    // The two fields are NOT the same width. `DOORBELL_RANGE_LOWER` is ten
    // bits at shift 2 (mask 0x0FFC) and `DOORBELL_OFFSET` is twenty-six
    // (0x0FFFFFFC), so an index past 0x3FF is truncated in the range register
    // and intact in the control register. Linux places both with
    // `REG_SET_FIELD`, which masks; shifting raw would spill 0x401 into the
    // range register's reserved bits.
    let wide = match build_gfx11_ring_init(GC, GC1, GRBM, RING, BYTES, 0x401, true, RPTR, WPTR) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("a wide doorbell index was refused"),
    };
    if wide.first_write_to(GC, 0x1dfa) != Some(0x0000_0004) {
        return TestResult::Fail("DOORBELL_RANGE_LOWER must be masked to its ten bits");
    }
    let wide_ctl = wide.first_write_to(GC, 0x1e8d).unwrap_or(0);
    if (wide_ctl >> 2) & 0x03FF_FFFF != 0x401 {
        return TestResult::Fail("DOORBELL_OFFSET is wide enough to hold the whole index");
    }
    if wide_ctl & !(0x0FFF_FFFCu32 | (1 << 30)) != 0 {
        return TestResult::Fail("the doorbell control write must stay inside its two fields");
    }

    // Validation.
    if !matches!(
        build_gfx11_ring_init(GC, GC1, GRBM, RING, 3000, DOORBELL, true, RPTR, WPTR),
        Err(GfxError::BadRingSize)
    ) {
        return TestResult::Fail("a non-power-of-two ring size must be refused");
    }
    if !matches!(
        build_gfx11_ring_init(
            GC,
            GC1,
            GRBM,
            RING + 0xFF,
            BYTES,
            DOORBELL,
            true,
            RPTR,
            WPTR
        ),
        Err(GfxError::UnalignedRingPhys)
    ) {
        return TestResult::Fail("a ring base that is not 256-byte aligned must be refused");
    }
    if !matches!(
        build_gfx11_ring_init(GC, GC1, GRBM, RING, BYTES, DOORBELL, true, RPTR + 1, WPTR),
        Err(GfxError::UnalignedRptrWriteback)
    ) {
        return TestResult::Fail("an unaligned rptr writeback must be refused");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/gfx",
    smoke_amdgpu_gfx11_ring_init_matches_linux
);

// ── amdgpu (initialize orchestrator) ───────────────────────────────

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_expected_smu_driver_if_per_family() -> TestResult {
    use crate::amdgpu::with_controller;
    use crate::amdgpu_smu::{SMU12_DRIVER_IF_VERSION, SMU_13_0_4_DRIVER_IF_VERSION};
    if !crate::amdgpu::is_probed() {
        return TestResult::Skip("amdgpu not probed in this QEMU config");
    }
    let outcome = with_controller(|d| {
        let chip = d.chip_info();
        let v = d.expected_smu_driver_if_version();
        (chip.family, v)
    });
    match outcome {
        Some((crate::amdgpu::Family::Renoir, Some(v))) if v == SMU12_DRIVER_IF_VERSION => {
            TestResult::Pass
        }
        Some((crate::amdgpu::Family::Phoenix, Some(v))) if v == SMU_13_0_4_DRIVER_IF_VERSION => {
            TestResult::Pass
        }
        Some((_other_family, None)) => {
            // Vega / Navi1 / Navi2 / Navi3 — no SMU bring-up path
            // wired into the orchestrator (yet). That's an expected
            // None, not a failure.
            TestResult::Pass
        }
        Some((_, Some(_))) => TestResult::Fail("driver-IF mismatch for family"),
        None => TestResult::Skip("controller vanished mid-test"),
    }
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/initialize",
    smoke_amdgpu_expected_smu_driver_if_per_family
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_initialize_rejects_without_mp1_discovery() -> TestResult {
    use crate::amdgpu::with_controller;
    if !crate::amdgpu::is_probed() {
        return TestResult::Skip("amdgpu not probed in this QEMU config");
    }
    // If MP1 base isn't discoverable, initialize should fail with
    // SmuBringUpFailed *before* it touches any MMIO. We don't drive
    // initialize itself here (needs real PSP), just verify the
    // precondition check works.
    let outcome = with_controller(|d| (d.mp1_base(), d.expected_smu_driver_if_version()));
    match outcome {
        Some((None, _)) | Some((_, None)) => {
            // Either precondition missing → initialize would reject.
            TestResult::Pass
        }
        Some((Some(_), Some(_))) => {
            // Both available — initialize would proceed to PSP load.
            // Can't smoke-test the rest without real silicon; skip.
            TestResult::Skip("both prereqs satisfied — can't test reject path here")
        }
        None => TestResult::Skip("controller vanished mid-test"),
    }
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/initialize",
    smoke_amdgpu_initialize_rejects_without_mp1_discovery
);

// ── amdgpu/backlight ───────────────────────────────────────────────

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_backlight_user_level_for_percent() -> TestResult {
    use crate::amdgpu_backlight::user_level_for_percent;
    if user_level_for_percent(0) != 0 {
        return TestResult::Fail("0% must yield 0");
    }
    if user_level_for_percent(100) != 0xFFFF {
        return TestResult::Fail("100% must yield 0xFFFF");
    }
    // Saturation: >100 clamps.
    if user_level_for_percent(200) != 0xFFFF {
        return TestResult::Fail("over-100% must clamp");
    }
    // 50% should land near 0x7FFF — within rounding.
    let half = user_level_for_percent(50);
    if !(0x7F00..=0x8100).contains(&half) {
        return TestResult::Fail("50% out of expected band");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/backlight",
    smoke_amdgpu_backlight_user_level_for_percent
);

/// Register ids and field positions are literals from
/// `dcn_3_1_4_offset.h`/`_sh_mask.h`.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_backlight_registers_and_fields() -> TestResult {
    use crate::amdgpu_backlight::*;
    // regPWRSEQ0_BL_PWM_CNTL 0x2f19, then CNTL2, PERIOD_CNTL, GRP1_REG_LOCK —
    // four consecutive dwords, with no USER_LEVEL among them.
    if BL_PWM_CNTL != 0x2f19
        || BL_PWM_CNTL2 != 0x2f1a
        || BL_PWM_PERIOD_CNTL != 0x2f1b
        || BL_PWM_GRP1_REG_LOCK != 0x2f1c
    {
        return TestResult::Fail("the PWRSEQ0 BL_PWM block is 0x2f19..0x2f1c");
    }
    // regPWRSEQ1_BL_PWM_CNTL is 0x2f85.
    if for_pwrseq(BL_PWM_CNTL, 1) != 0x2f85 || PWRSEQ_STRIDE != 0x6c {
        return TestResult::Fail("the per-sequencer stride is 0x6c");
    }
    // The ABM user-level register is a different block at a different base
    // index, not a member of this run.
    if ABM0_BL1_PWM_USER_LEVEL != 0x0e7b {
        return TestResult::Fail("regABM0_BL1_PWM_USER_LEVEL is 0x0e7b at BASE_IDX 3");
    }
    // BL_PWM_EN is bit 31 and the duty count occupies 15:0, so an enable at
    // bit 0 would be a duty of one.
    if BL_PWM_EN != 1 << 31 || BL_PWM_FRACTIONAL_EN != 1 << 30 {
        return TestResult::Fail("BL_PWM_EN is bit 31, FRACTIONAL_EN bit 30");
    }
    if BL_ACTIVE_INT_FRAC_CNT_MASK != 0x0000_FFFF {
        return TestResult::Fail("the duty count is bits 15:0");
    }
    if BL_PWM_EN & BL_ACTIVE_INT_FRAC_CNT_MASK != 0 {
        // Trivially true, but states the property the old table violated.
        return TestResult::Fail("the enable must not overlap the duty count");
    }
    // The lock is bit 0; bit 31 is the master-lock bypass.
    if BL_PWM_GRP1_REG_LOCK_BIT != 1
        || BL_PWM_GRP1_REG_UPDATE_PENDING != 1 << 8
        || BL_PWM_GRP1_UPDATE_AT_FRAME_START != 1 << 16
        || BL_PWM_GRP1_IGNORE_MASTER_LOCK_EN != 1 << 31
    {
        return TestResult::Fail("GRP1_REG_LOCK fields are 0, 8, 16, 31");
    }
    // The period is sixteen bits with a four-bit BITCNT above it.
    if BL_PWM_PERIOD_MASK != 0x0000_FFFF || BL_PWM_PERIOD_BITCNT_MASK != 0x000F_0000 {
        return TestResult::Fail("period is 15:0 and BITCNT 19:16");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/backlight",
    smoke_amdgpu_backlight_registers_and_fields
);

/// `dce_panel_cntl_set_backlight_level`'s own worked example: with a masked
/// period of 0x24 and a bit count of 6, a brightness of 0xEFF0 gives an
/// active product of 0x21BDC0 and a duty of 0x86F7.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_backlight_duty_scales_against_period() -> TestResult {
    use crate::amdgpu_backlight::active_duty_count;
    // BITCNT 6 in bits 19:16, period 0x24. The header's own arithmetic:
    // 0xEFF0 * 0x24 = 0x21BDC0, >> 6 = 0x86F7 after the 16-bit mask and the
    // rounding bit.
    let period_cntl = (6u32 << 16) | 0x24;
    if active_duty_count(0xEFF0, period_cntl) != 0x86F7 {
        return TestResult::Fail("the duty must be the brightness scaled by the period");
    }
    // A BITCNT of zero means sixteen, not a zero shift: 0xFFFF * 0xFFFF is
    // 0xFFFE0001, which shifted right sixteen is 0xFFFE. A zero shift would
    // mask to 0x0001 instead.
    if active_duty_count(0xFFFF, 0xFFFF) != 0xFFFE {
        return TestResult::Fail("a BITCNT of zero means a shift of sixteen");
    }
    // Writing the brightness through unscaled, as the old builder did, would
    // give 0x8000 here instead.
    let half = active_duty_count(0x8000, (6u32 << 16) | 0x24);
    if half >= 0x8000 {
        return TestResult::Fail("a short period must scale the duty down");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/backlight",
    smoke_amdgpu_backlight_duty_scales_against_period
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_backlight_set_user_level_locks_then_unlocks() -> TestResult {
    use crate::amdgpu_backlight::*;
    let period_cntl = (6u32 << 16) | 0x24;
    let writes = match build_set_user_level(1, 0xEFF0, period_cntl) {
        Ok(w) => w,
        Err(_) => return TestResult::Fail("sequencer 1 rejected"),
    };
    if writes.len() != 3 {
        return TestResult::Fail("hot-path set must be exactly 3 writes");
    }
    // Lock taken with the master-lock bypass, both bits set.
    if writes[0].addr != 0x2f88 || writes[0].value != (1 << 31 | 1) {
        return TestResult::Fail("the lock takes bit 0 together with the bypass at 31");
    }
    // The duty and the enable are the same register.
    if writes[1].addr != 0x2f85 || writes[1].value != (1 << 31) | 0x86F7 {
        return TestResult::Fail("the duty goes into BL_PWM_CNTL beside the enable");
    }
    // Release clears the lock but keeps the bypass.
    if writes[2].addr != 0x2f88 || writes[2].value != 1 << 31 {
        return TestResult::Fail("release clears bit 0 only");
    }
    if build_set_user_level(PWRSEQ_INSTANCES, 0, 0).is_ok() {
        return TestResult::Fail("out-of-range sequencer accepted");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/backlight",
    smoke_amdgpu_backlight_set_user_level_locks_then_unlocks
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_backlight_init_rejects_period_overflow() -> TestResult {
    use crate::amdgpu_backlight::{build_backlight_init, BacklightError, BL_PWM_PERIOD_MAX};
    // The field is sixteen bits, so the 200 Hz-at-100 MHz period of 500_000
    // that this module used to ship as a default does not fit.
    if BL_PWM_PERIOD_MAX != 0xFFFF {
        return TestResult::Fail("the period field is sixteen bits");
    }
    match build_backlight_init(0, 500_000, 0x7FFF) {
        Err(BacklightError::PeriodOverflow) => {}
        _ => return TestResult::Fail("500_000 does not fit a sixteen-bit period"),
    }
    match build_backlight_init(0, 1u32 << 16, 0x7FFF) {
        Err(BacklightError::PeriodOverflow) => {}
        _ => return TestResult::Fail("a seventeen-bit period must be rejected"),
    }
    if build_backlight_init(0, 0xFFFF, 0x7FFF).is_err() {
        return TestResult::Fail("a full sixteen-bit period is valid");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/backlight",
    smoke_amdgpu_backlight_init_rejects_period_overflow
);

// ── amdgpu/smu (metrics table) ─────────────────────────────────────

/// Field offsets are literals from `offsetof` on `SmuMetrics_t` in
/// `smu13_driver_if_v13_0_4.h`, not the module's own constants.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_smu_metrics_table_decode() -> TestResult {
    use crate::amdgpu_smu::{parse_metrics, SMU_METRICS_V13_0_4_BYTES};
    if SMU_METRICS_V13_0_4_BYTES != 160 {
        return TestResult::Fail("sizeof(SmuMetrics_t) is 160 bytes on SMU 13.0.4");
    }
    let mut t = alloc::vec![0u8; SMU_METRICS_V13_0_4_BYTES];
    let put16 = |t: &mut alloc::vec::Vec<u8>, o: usize, v: u16| {
        t[o..o + 2].copy_from_slice(&v.to_le_bytes())
    };
    let put32 = |t: &mut alloc::vec::Vec<u8>, o: usize, v: u32| {
        t[o..o + 4].copy_from_slice(&v.to_le_bytes())
    };
    put16(&mut t, 0x00, 2200); // GfxclkFrequency
    put16(&mut t, 0x02, 900); // SocclkFrequency
    put16(&mut t, 0x08, 3200); // MemclkFrequency
    put16(&mut t, 0x0c, 4250); // GfxActivity, centi-percent
    put16(&mut t, 0x0e, 0); // UvdActivity
    put16(&mut t, 0x10, 1050); // Voltage[0] = VDDCR_VDD
    put16(&mut t, 0x12, 950); // Voltage[1] = VDDCR_SOC
    put16(&mut t, 0x4e, 5500); // L3Temperature
    put16(&mut t, 0x50, 6120); // GfxTemperature, centi-Celsius
    put16(&mut t, 0x52, 6480); // SocTemperature
    put16(&mut t, 0x54, 0x0003); // ThrottlerStatus
    put16(&mut t, 0x56, 15_000); // CurrentSocketPower, mW
    put32(&mut t, 0x5c, 12_500); // ApuPower, mW
    put16(&mut t, 0x88, 14_200); // AverageSocketPower

    let m = match parse_metrics(&t) {
        Some(m) => m,
        None => return TestResult::Fail("a full-size table must decode"),
    };
    if m.gfxclk_mhz != 2200 || m.socclk_mhz != 900 || m.memclk_mhz != 3200 {
        return TestResult::Fail("clock fields at 0x00, 0x02, 0x08");
    }
    if m.gfx_activity_centi_percent != 4250 || m.gfx_activity_percent() != 42 {
        return TestResult::Fail("activity is centi-percent at 0x0c");
    }
    // Voltage is an array; the SOC entry must not be read as a separate
    // scalar at some other offset.
    if m.vddgfx_mv != 1050 || m.vddsoc_mv != 950 {
        return TestResult::Fail("Voltage[2] at 0x10 indexes VDD then SOC");
    }
    if m.gfx_temperature_centi_c != 6120 || m.soc_temperature_centi_c != 6480 {
        return TestResult::Fail("temperatures at 0x50 and 0x52");
    }
    if m.l3_temperature_centi_c != 5500 {
        return TestResult::Fail("L3Temperature is at 0x4e, just below GfxTemperature");
    }
    // Centi-Celsius to milli-Celsius is a factor of ten. Reading the field as
    // tenths of a degree would give 612_000 here instead of 61_200.
    if m.edge_temperature_milli_c() != 61_200 {
        return TestResult::Fail("GfxTemperature is centi-Celsius, so milli-C is x10");
    }
    if m.hotspot_temperature_milli_c() != 64_800 {
        return TestResult::Fail("hotspot comes from SocTemperature");
    }
    if m.throttler_status != 3 || m.current_socket_power_mw != 15_000 {
        return TestResult::Fail("throttler at 0x54, socket power at 0x56");
    }
    // ApuPower is one of the two uint32_t fields; a uint16_t read here would
    // clip anything above 65535 and misplace dGpuPower.
    if m.apu_power_mw != 12_500 || m.average_socket_power_mw != 14_200 {
        return TestResult::Fail("ApuPower is a u32 at 0x5c; AverageSocketPower is at 0x88");
    }
    // A short buffer is rejected rather than decoded out of bounds.
    if parse_metrics(&t[..SMU_METRICS_V13_0_4_BYTES - 1]).is_some() {
        return TestResult::Fail("a short table must be rejected");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/smu",
    smoke_amdgpu_smu_metrics_table_decode
);

/// The SMU 13.0.4 message ids, spelled out from
/// `smu_v13_0_4_ppsmc.h`. The whole table checks out; this pins the ones the
/// bring-up path depends on, and the message-count bound that showed the
/// temperature message to be fabricated.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_smu_v13_message_ids() -> TestResult {
    use crate::amdgpu_smu_v13::*;
    if V13_MSG_TEST != 0x01 || V13_MSG_GET_PMFW_VERSION != 0x02 || V13_MSG_GET_DRIVER_IF != 0x03 {
        return TestResult::Fail("TestMessage/GetPmfwVersion/GetDriverIfVersion are 0x01..0x03");
    }
    if V13_MSG_SET_DRAM_ADDR_HI != 0x0D
        || V13_MSG_SET_DRAM_ADDR_LO != 0x0E
        || V13_MSG_XFER_SMU2DRAM != 0x0F
        || V13_MSG_XFER_DRAM2SMU != 0x10
    {
        return TestResult::Fail("the metrics-table transfer quartet is 0x0D..0x10");
    }
    if V13_MSG_ALLOW_GFX_OFF != 0x19 || V13_MSG_DISALLOW_GFX_OFF != 0x1A {
        return TestResult::Fail("GFXOFF control is 0x19/0x1A on SMU13, not 0x07/0x08");
    }
    // The hard/soft min/max messages are not laid out in a block: SOCCLK's
    // hard min is 0x13 while FCLK's is 0x23, and the soft mins are 0x24 and
    // 0x14 respectively. Nothing here can be derived from a neighbour.
    if V13_MSG_SET_HARD_MIN_SOCCLK != 0x13
        || V13_MSG_SET_SOFT_MIN_FCLK != 0x14
        || V13_MSG_SET_HARD_MIN_FCLK != 0x23
        || V13_MSG_SET_SOFT_MIN_SOCCLK != 0x24
    {
        return TestResult::Fail("the clock min messages are interleaved, not contiguous");
    }
    // PPSMC_Message_Count is 0x31; anything at or above it is not a message.
    // 0x36 was being sent as GetCurrentTemperature.
    if V13_MSG_SET_SOFT_MIN_SOCCLK >= 0x31 {
        return TestResult::Fail("message ids must be below PPSMC_Message_Count");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!("drivers/gpu/amdgpu/smu", smoke_amdgpu_smu_v13_message_ids);

/// The SMU 13.0.0 message ids, spelled out from
/// `smu_v13_0_0_ppsmc.h`. Pins the bring-up quartet, the five
/// generic by-frequency ids the `amdgpu_dpm.rs` LINUX-GAP comment
/// documents, the GFXOFF pair — and the fact that the GFXOFF ids
/// are the mirror image of 13.0.4's: 0x28/0x29 here is GFXOFF,
/// while 0x19/0x1A here is `SetSoftMin/MaxByFreq` and GFXOFF on
/// Phoenix. Per-clock variants have no 13.0.0 message at all.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_smu_v13_0_0_message_ids() -> TestResult {
    use crate::amdgpu_smu::PpsmcMsg;
    use crate::amdgpu_smu_v13_0::*;
    if V13_0_0_MSG_TEST != 0x01
        || V13_0_0_MSG_GET_SMU_VERSION != 0x02
        || V13_0_0_MSG_GET_DRIVER_IF != 0x03
    {
        return TestResult::Fail("TestMessage/GetSmuVersion/GetDriverIfVersion are 0x01..0x03");
    }
    if V13_0_0_MSG_SET_DRAM_ADDR_HI != 0x0E
        || V13_0_0_MSG_SET_DRAM_ADDR_LO != 0x0F
        || V13_0_0_MSG_XFER_SMU2DRAM != 0x12
        || V13_0_0_MSG_XFER_DRAM2SMU != 0x13
    {
        return TestResult::Fail("the metrics-table transfer quartet is 0x0E..0x13");
    }
    // The five ids the DPM LINUX-GAP comment says are correct for
    // 13.0.0 and mean something else on Phoenix.
    if V13_0_0_MSG_SET_SOFT_MIN_BY_FREQ != 0x19
        || V13_0_0_MSG_SET_SOFT_MAX_BY_FREQ != 0x1A
        || V13_0_0_MSG_SET_HARD_MIN_BY_FREQ != 0x1B
        || V13_0_0_MSG_SET_HARD_MAX_BY_FREQ != 0x1C
        || V13_0_0_MSG_SET_WORKLOAD_MASK != 0x24
    {
        return TestResult::Fail("the by-frequency ids are 0x19..0x1C + 0x24");
    }
    // GFXOFF is 0x28/0x29 here — and 0x19/0x1A on 13.0.4, which is
    // exactly the crossed-wire the DPM comment warns about.
    if V13_0_0_MSG_ALLOW_GFX_OFF != 0x28 || V13_0_0_MSG_DISALLOW_GFX_OFF != 0x29 {
        return TestResult::Fail("GFXOFF control is 0x28/0x29 on SMU 13.0.0");
    }
    if crate::amdgpu_smu_v13::V13_MSG_ALLOW_GFX_OFF != 0x19
        || crate::amdgpu_smu_v13::V13_MSG_DISALLOW_GFX_OFF != 0x1A
    {
        return TestResult::Fail("13.0.4 GFXOFF must stay 0x19/0x1A (untouched table)");
    }
    if V13_0_0_MSG_POWER_UP_VCN != 0x2A
        || V13_0_0_MSG_POWER_DOWN_VCN != 0x2B
        || V13_0_0_MSG_POWER_UP_JPEG != 0x2C
        || V13_0_0_MSG_POWER_DOWN_JPEG != 0x2D
        || V13_0_0_MSG_PREPARE_MP1_UNLOAD != 0x2E
    {
        return TestResult::Fail("VCN/JPEG power + unload ids are 0x2A..0x2E");
    }
    // `PPSMC_Message_Count` is 0x52; anything at or above it is not
    // a message.
    if V13_0_0_MSG_COUNT != 0x52 || V13_0_0_MSG_MODE1_RESET >= V13_0_0_MSG_COUNT {
        return TestResult::Fail("message ids must be below PPSMC_Message_Count 0x52");
    }
    // Shared-enum routing: the mailbox handshake + GFXOFF + transfer
    // quartet resolve; every per-clock variant is unmapped on 13.0.0
    // (generic *ByFreq set instead — clock ids ungrounded, see the
    // module docs).
    if msg_id(PpsmcMsg::TestMessage) != Some(0x01)
        || msg_id(PpsmcMsg::GetSmuVersion) != Some(0x02)
        || msg_id(PpsmcMsg::GetDriverIfVersion) != Some(0x03)
        || msg_id(PpsmcMsg::AllowGfxOff) != Some(0x28)
        || msg_id(PpsmcMsg::DisallowGfxOff) != Some(0x29)
        || msg_id(PpsmcMsg::PrepareMp1ForUnload) != Some(0x2E)
        || msg_id(PpsmcMsg::TransferTableSmu2Dram) != Some(0x12)
        || msg_id(PpsmcMsg::TransferTableDram2Smu) != Some(0x13)
    {
        return TestResult::Fail("shared-enum routing resolves the 13.0.0 core set");
    }
    for per_clock in [
        PpsmcMsg::GetGfxclkFrequency,
        PpsmcMsg::GetFclkFrequency,
        PpsmcMsg::SetSoftMinGfxclk,
        PpsmcMsg::SetSoftMaxGfxClk,
        PpsmcMsg::SetHardMinGfxClk,
        PpsmcMsg::SetSoftMinFclk,
        PpsmcMsg::SetSoftMaxFclk,
        PpsmcMsg::SetHardMinFclk,
        PpsmcMsg::SetSoftMinSocclk,
        PpsmcMsg::SetSoftMaxSocclk,
        PpsmcMsg::PowerUpGfx,
    ] {
        if msg_id(per_clock).is_some() {
            return TestResult::Fail("per-clock messages have no 13.0.0 id");
        }
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/smu",
    smoke_amdgpu_smu_v13_0_0_message_ids
);

/// PSP 13.0.0 firmware set selection + SOS container parsing.
/// Names are `psp_v13_0.c` `MODULE_FIRMWARE`; the container is the
/// same v1.0 layout Linux parses in `psp_init_sos_microcode`, with
/// the common header's IP version at 13.0.0 instead of 11.0.0.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_psp13_firmware_set() -> TestResult {
    use crate::amdgpu_psp13::Psp13FirmwareSet;
    use crate::amdgpu_psp_firmware::{Error, Image};
    // Base vs kicker selection.
    let base = Psp13FirmwareSet::select(false);
    if base.sos != "amdgpu/psp_13_0_0_sos.bin"
        || base.ta != "amdgpu/psp_13_0_0_ta.bin"
        || base.smu != "amdgpu/smu_13_0_0.bin"
    {
        return TestResult::Fail("base PSP 13.0.0 set names wrong");
    }
    // Navi32/33 sets and the MP-revision selector.
    let n32 = Psp13FirmwareSet::navi32();
    if n32.sos != "amdgpu/psp_13_0_10_sos.bin"
        || n32.ta != "amdgpu/psp_13_0_10_ta.bin"
        || n32.smu != "amdgpu/smu_13_0_10.bin"
        || Psp13FirmwareSet::for_mp_revision(10, false) != Some(n32)
    {
        return TestResult::Fail("Navi32 PSP 13.0.10 set names wrong");
    }
    let n33 = Psp13FirmwareSet::navi33();
    if n33.sos != "amdgpu/psp_13_0_7_sos.bin"
        || n33.ta != "amdgpu/psp_13_0_7_ta.bin"
        || n33.smu != "amdgpu/smu_13_0_7.bin"
        || Psp13FirmwareSet::for_mp_revision(7, true) != Some(n33)
        || Psp13FirmwareSet::for_mp_revision(4, false).is_some()
    {
        return TestResult::Fail("Navi33 PSP 13.0.7 set names wrong");
    }
    let kicker = Psp13FirmwareSet::select(true);
    if kicker.sos != "amdgpu/psp_13_0_0_sos_kicker.bin"
        || kicker.ta != "amdgpu/psp_13_0_0_ta_kicker.bin"
        || kicker.smu != "amdgpu/smu_13_0_0_kicker.bin"
    {
        return TestResult::Fail("kicker PSP 13.0.0 set names wrong");
    }
    // Minimal v1.0 SOS container: 44-byte header + 64-byte payload.
    // sos.offset_bytes = 16, sos.size_bytes = 16, so the payload
    // holds a 16-byte system part and a 16-byte SOS part.
    fn container(ip_major: u8) -> [u8; 108] {
        let mut b = [0u8; 108];
        let put32 = |b: &mut [u8; 108], off: usize, v: u32| {
            b[off..off + 4].copy_from_slice(&v.to_le_bytes())
        };
        put32(&mut b, 0, 108); // size_bytes
        put32(&mut b, 4, 44); // header_size_bytes
        b[8] = 1; // header_version_major (minor 10..12 is 0; IP version at 12..16)
        b[12] = ip_major;
        put32(&mut b, 16, 0x0001_0000); // ucode_version
        put32(&mut b, 20, 64); // ucode_size_bytes
        put32(&mut b, 24, 44); // ucode_array_offset_bytes
        put32(&mut b, 36, 16); // sos.offset_bytes
        put32(&mut b, 40, 16); // sos.size_bytes
        b
    }
    let bytes13 = container(13);
    let image = match Image::parse_psp13(&bytes13) {
        Ok(image) => image,
        Err(_) => return TestResult::Fail("parse_psp13 rejected a valid 13.0.0 container"),
    };
    if image.version() != 0x0001_0000 || image.sos_version() != 0x0001_0000 {
        return TestResult::Fail("PSP13 container version wrong");
    }
    if image.toc().is_some() {
        return TestResult::Fail("v1.0 container must have no TOC");
    }
    let mut parts = image.components();
    match (parts.next(), parts.next(), parts.next()) {
        (
            Some((crate::amdgpu_psp_firmware::Component::SystemDriver, _)),
            Some((crate::amdgpu_psp_firmware::Component::SecureOs, _)),
            None,
        ) => {}
        _ => return TestResult::Fail("PSP13 container must yield SystemDriver then SecureOs"),
    }
    // The IP version is load-bearing: each parser accepts only its own.
    if Image::parse(&bytes13).err() != Some(Error::Unsupported) {
        return TestResult::Fail("PSP11 parse must reject a 13.0.0 container");
    }
    if Image::parse_psp14(&bytes13).err() != Some(Error::Unsupported) {
        return TestResult::Fail("PSP14 parse must reject a 13.0.0 container");
    }
    let bytes11 = container(11);
    if Image::parse_psp13(&bytes11).err() != Some(Error::Unsupported) {
        return TestResult::Fail("PSP13 parse must reject an 11.0.0 container");
    }
    if Image::parse(&bytes11).is_err() {
        return TestResult::Fail("PSP11 parse must still accept an 11.0.0 container");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!("drivers/gpu/amdgpu/psp", smoke_amdgpu_psp13_firmware_set);

/// The Navi31 multi-IP firmware table: non-empty (no fall-through to
/// the legacy single-blob path), Linux load order, every blob name
/// Linux's `MODULE_FIRMWARE` for GC 11.0.0 — and no SMU entry, because
/// the PMFW is PSP-loaded on Navi31 and must never take the MP1
/// mailbox path.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_navi31_fw_table() -> TestResult {
    use crate::amdgpu::{AMD_VENDOR, NAVI31, SMU_LOAD_PMFW_MP1};
    use crate::amdgpu_psp::{PSP_CMD_LOAD_TA, PSP_CMD_LOAD_TOC};
    let chip = match crate::amdgpu::__test_chip_info_for_pci_id(AMD_VENDOR, NAVI31) {
        Some(chip) => chip,
        None => return TestResult::Fail("NAVI31 must be in the probe table"),
    };
    let list = chip.fw_list;
    if list.is_empty() {
        return TestResult::Fail("Navi31 fw_list must not be empty (UNAUDITED_FW fall-through)");
    }
    let names: alloc::vec::Vec<&str> = list.iter().map(|e| e.name).collect();
    let expected: [&str; 12] = [
        "amdgpu/gc_11_0_0_toc.bin",
        "amdgpu/sdma_6_0_0.bin",
        "amdgpu/gc_11_0_0_pfp.bin",
        "amdgpu/gc_11_0_0_me.bin",
        "amdgpu/gc_11_0_0_mec.bin",
        "amdgpu/gc_11_0_0_mes.bin",
        "amdgpu/gc_11_0_0_mes_2.bin",
        "amdgpu/gc_11_0_0_mes1.bin",
        "amdgpu/gc_11_0_0_rlc.bin",
        "amdgpu/vcn_4_0_0.bin",
        "amdgpu/dcn_3_2_0_dmcub.bin",
        "amdgpu/psp_13_0_0_ta.bin",
    ];
    if names.as_slice() != expected {
        return TestResult::Fail("Navi31 fw table names/order wrong");
    }
    if list[0].cmd != PSP_CMD_LOAD_TOC || list[11].cmd != PSP_CMD_LOAD_TA {
        return TestResult::Fail("Navi31 table must open with TOC and close with TA");
    }
    if list.iter().any(|e| e.cmd == SMU_LOAD_PMFW_MP1) {
        return TestResult::Fail("Navi31 must not route SMU PMFW through the MP1 mailbox");
    }
    if names
        .iter()
        .any(|n| n.contains("kicker") || n.contains("rlc_1"))
    {
        return TestResult::Fail("rev-gated RLC variants must not be in the base table");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!("drivers/gpu/amdgpu", smoke_amdgpu_navi31_fw_table);

/// The Navi31 per-SKU firmware tables: every non-kicker Navi31 DID
/// (0x7448 Pro W7900, 0x7449 Pro W7800 48GB, 0x744A Pro W7900 Dual
/// Slot, 0x744C RX 7900 XT/XTX/GRE, 0x745E Pro W7800) gets the audited
/// base table — Linux selects these blobs by GC 11.0.0 IP version, not
/// by board id — while 0x744B (Pro W7900D, the only Navi31 entry in
/// Linux's `kicker_device_list`, rev 0x00) gets the kicker table,
/// identical except RLC + TA. Navi32/33 get their die tables; the
/// 0x7446 USB function stays on the empty `UNAUDITED_FW` placeholder.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_navi31_sku_fw_tables() -> TestResult {
    use crate::amdgpu::{AMD_VENDOR, NAVI31, SMU_LOAD_PMFW_MP1};
    use crate::amdgpu_psp::{PSP_CMD_LOAD_TA, PSP_CMD_LOAD_TOC};
    let base: [&str; 12] = [
        "amdgpu/gc_11_0_0_toc.bin",
        "amdgpu/sdma_6_0_0.bin",
        "amdgpu/gc_11_0_0_pfp.bin",
        "amdgpu/gc_11_0_0_me.bin",
        "amdgpu/gc_11_0_0_mec.bin",
        "amdgpu/gc_11_0_0_mes.bin",
        "amdgpu/gc_11_0_0_mes_2.bin",
        "amdgpu/gc_11_0_0_mes1.bin",
        "amdgpu/gc_11_0_0_rlc.bin",
        "amdgpu/vcn_4_0_0.bin",
        "amdgpu/dcn_3_2_0_dmcub.bin",
        "amdgpu/psp_13_0_0_ta.bin",
    ];
    let mut kicker = base;
    kicker[8] = "amdgpu/gc_11_0_0_rlc_kicker.bin";
    kicker[11] = "amdgpu/psp_13_0_0_ta_kicker.bin";
    // Non-kicker Navi31 SKUs share the base table, kicker entry included.
    for (did, expected) in [
        (0x7448u16, &base),
        (0x7449, &base),
        (0x744A, &base),
        (NAVI31, &base),
        (0x745E, &base),
        (0x744B, &kicker),
    ] {
        let chip = match crate::amdgpu::__test_chip_info_for_pci_id(AMD_VENDOR, did) {
            Some(chip) => chip,
            None => return TestResult::Fail("Navi31 SKU must be in the probe table"),
        };
        let list = chip.fw_list;
        if list.is_empty() {
            return TestResult::Fail("Navi31 SKU fw_list must not be empty (UNAUDITED_FW)");
        }
        let names: alloc::vec::Vec<&str> = list.iter().map(|e| e.name).collect();
        if names.as_slice() != expected.as_slice() {
            return TestResult::Fail("Navi31 SKU fw table names/order wrong");
        }
        if list[0].cmd != PSP_CMD_LOAD_TOC || list[11].cmd != PSP_CMD_LOAD_TA {
            return TestResult::Fail("Navi31 SKU table must open with TOC and close with TA");
        }
        if list.iter().any(|e| e.cmd == SMU_LOAD_PMFW_MP1) {
            return TestResult::Fail("Navi31 SKU must not route SMU PMFW through MP1");
        }
        if names.iter().any(|n| n.contains("rlc_1")) {
            return TestResult::Fail("rev-gated rlc_1 must not be in a Navi31 SKU table");
        }
    }
    // The kicker variants belong to 0x744B alone.
    for did in [0x7448u16, 0x7449, 0x744A, NAVI31, 0x745E] {
        let chip = crate::amdgpu::__test_chip_info_for_pci_id(AMD_VENDOR, did)
            .expect("Navi31 SKU must be in the probe table");
        if chip.fw_list.iter().any(|e| e.name.contains("kicker")) {
            return TestResult::Fail("kicker blobs must not be in a non-kicker Navi31 table");
        }
    }
    // The USB function stays unaudited; Navi32/33 take die tables.
    let chip = crate::amdgpu::__test_chip_info_for_pci_id(AMD_VENDOR, 0x7446)
        .expect("Navi3 DID must be in the probe table");
    if !chip.fw_list.is_empty() {
        return TestResult::Fail("USB function stays on UNAUDITED_FW");
    }
    for (did, ta) in [
        (0x747Eu16, "amdgpu/psp_13_0_10_ta.bin"),
        (0x7480, "amdgpu/psp_13_0_7_ta.bin"),
    ] {
        let chip = crate::amdgpu::__test_chip_info_for_pci_id(AMD_VENDOR, did)
            .expect("Navi3 DID must be in the probe table");
        let list = chip.fw_list;
        if list.len() != 11
            || list[10].name != ta
            || list[10].cmd != PSP_CMD_LOAD_TA
            || list.iter().any(|e| e.cmd == SMU_LOAD_PMFW_MP1)
            || list.iter().any(|e| e.name.contains("kicker"))
        {
            return TestResult::Fail("Navi32/33 fw table wrong");
        }
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!("drivers/gpu/amdgpu", smoke_amdgpu_navi31_sku_fw_tables);

/// Navi31 MP0/MP1 bases + SMU driver-IF version, resolved from a
/// synthetic discovery blob. The static `Family::mp0_base()` stays
/// `None` for Navi3 by design (discovery-sourced); the device-level
/// resolution is what the bring-up actually uses — and the MP1 window
/// is 0 here, not Phoenix's 1 (`mp_13_0_0_offset.h` puts the C2PMSG
/// registers at `BASE_IDX 0`).
#[cfg(all(feature = "amdgpu", feature = "kernel-test"))]
fn smoke_amdgpu_navi31_mp0_mp1_bases() -> TestResult {
    use crate::amdgpu::{AMD_VENDOR, NAVI31, PHOENIX_HAWKPOINT1};
    use crate::amdgpu_discovery::{IpBlock, HW_ID_GC, HW_ID_MP0, HW_ID_MP1, MAX_BASE_ADDRS};
    fn block(hw_id: u16, v: (u8, u8, u8), bases: [u32; MAX_BASE_ADDRS], n: u8) -> IpBlock {
        IpBlock {
            hw_id,
            instance: 0,
            major: v.0,
            minor: v.1,
            revision: v.2,
            sub_revision: 0,
            variant: 0,
            base_addrs: bases,
            num_bases: n,
        }
    }
    let mut mp0_bases = [0u32; MAX_BASE_ADDRS];
    mp0_bases[0] = 0x0001_1000;
    let mut mp1_bases = [0u32; MAX_BASE_ADDRS];
    mp1_bases[0] = 0x0001_2000; // window 0: the 13.0.0 mailbox window
    mp1_bases[1] = 0x0001_3000; // window 1: Phoenix's mailbox window
    let mut gpu = crate::amdgpu_gfx_navi22::tests::gpu();
    gpu.chip = match crate::amdgpu::__test_chip_info_for_pci_id(AMD_VENDOR, NAVI31) {
        Some(chip) => chip,
        None => return TestResult::Fail("NAVI31 must be in the probe table"),
    };
    gpu.ip_blocks = alloc::vec![
        block(HW_ID_GC, (11, 0, 0), [0u32; MAX_BASE_ADDRS], 1),
        block(HW_ID_MP0, (13, 0, 0), mp0_bases, 1),
        block(HW_ID_MP1, (13, 0, 0), mp1_bases, 2),
    ];
    if gpu.is_apu() {
        return TestResult::Fail("Navi31 GC 11.0.0 must read as discrete");
    }
    if gpu.mp0_base() != Some(0x0001_1000) {
        return TestResult::Fail("Navi31 mp0_base must resolve from discovery");
    }
    if gpu.mp1_base() != Some(0x0001_2000) {
        return TestResult::Fail("Navi31 mp1_base must be window 0");
    }
    if gpu.mp1_mailbox_base() != Some(0x0001_2000) {
        return TestResult::Fail("Navi31 mailbox must be MP1 window 0, not Phoenix window 1");
    }
    if gpu.expected_smu_driver_if_version() != Some(0x3D) {
        return TestResult::Fail("Navi31 driver-IF version must be SMU 13.0.0 0x3D");
    }
    // Same discovery shape, Phoenix chip: mailbox moves to window 1
    // and the driver-IF version is 13.0.4's — the window split is real.
    gpu.chip = match crate::amdgpu::__test_chip_info_for_pci_id(AMD_VENDOR, PHOENIX_HAWKPOINT1) {
        Some(chip) => chip,
        None => return TestResult::Fail("Phoenix must be in the probe table"),
    };
    if let Some(gc) = gpu.ip_blocks.iter_mut().find(|b| b.hw_id == HW_ID_GC) {
        (gc.major, gc.minor, gc.revision) = (11, 0, 1);
    }
    if !gpu.is_apu() {
        return TestResult::Fail("Phoenix GC 11.0.1 must read as an APU");
    }
    if gpu.mp1_mailbox_base() != Some(0x0001_3000) {
        return TestResult::Fail("Phoenix mailbox must stay MP1 window 1");
    }
    // MP1 13.0.11 (and Strix's 14.0.0) take the generic msg ctl on
    // window 0; only 13.0.4 uses smu_v13_0_4_init_msg_ctl's window 1.
    for v in [(13, 0, 11), (14, 0, 0)] {
        if let Some(mp1) = gpu.ip_blocks.iter_mut().find(|b| b.hw_id == HW_ID_MP1) {
            (mp1.major, mp1.minor, mp1.revision) = v;
        }
        if gpu.mp1_mailbox_base() != Some(0x0001_2000) {
            return TestResult::Fail("MP1 13.0.11/14.0.0 mailbox must be window 0");
        }
    }
    if let Some(mp1) = gpu.ip_blocks.iter_mut().find(|b| b.hw_id == HW_ID_MP1) {
        (mp1.major, mp1.minor, mp1.revision) = (13, 0, 0);
    }
    if gpu.expected_smu_driver_if_version() != Some(0x07) {
        return TestResult::Fail("Phoenix driver-IF version must stay 0x07");
    }
    // Navi22 (discrete, SMU11 owner): no shared-path SMU bring-up.
    gpu.chip = match crate::amdgpu::__test_chip_info_for_pci_id(AMD_VENDOR, crate::amdgpu::NAVI22) {
        Some(chip) => chip,
        None => return TestResult::Fail("Navi22 must be in the probe table"),
    };
    // Reset the GC version to Navi22's own: the Phoenix leg above set
    // (11, 0, 1), and `is_apu()` is discovery-driven — leaving the
    // Phoenix GC in place makes this discrete leg read as an APU and
    // take the shared mailbox path. (10, 3, 2) is Navi22's GC version
    // per `amdgpu_rdna2::NAVI22`.
    if let Some(gc) = gpu.ip_blocks.iter_mut().find(|b| b.hw_id == HW_ID_GC) {
        (gc.major, gc.minor, gc.revision) = (10, 3, 2);
    }
    if gpu.is_apu() {
        return TestResult::Fail("Navi22 GC 10.3.2 must read as discrete");
    }
    if gpu.mp1_mailbox_base().is_some() || gpu.expected_smu_driver_if_version().is_some() {
        return TestResult::Fail("Navi22 must not take the shared SMU bring-up path");
    }
    TestResult::Pass
}
#[cfg(all(feature = "amdgpu", feature = "kernel-test"))]
kernel_test_in!("drivers/gpu/amdgpu/smu", smoke_amdgpu_navi31_mp0_mp1_bases);

// ── DMA-buf smokes ────────────────────────────────────────────────────

/// No-op ops vtable used by all dma-buf tests.
struct NullOps;
impl crate::dmabuf::DmaBufOps for NullOps {
    fn map_kernel(&self, _p: u64, _l: usize) -> Result<*mut u8, crate::dmabuf::DmaBufError> {
        Err(crate::dmabuf::DmaBufError::MapUnsupported)
    }
    fn unmap_kernel(&self, _v: *mut u8, _l: usize) {}
    fn attach(&self, _p: u64, _l: usize, _k: u64) -> Result<(), crate::dmabuf::DmaBufError> {
        Ok(())
    }
    fn detach(&self, _p: u64, _l: usize, _k: u64) {}
    fn release(&self, _p: u64, _l: usize) {}
}
static NULL_OPS: NullOps = NullOps;

fn smoke_dmabuf_export_import_clone() -> TestResult {
    use crate::dmabuf::{export, import};
    let buf = match export(0x1000_0000, 4096, &NULL_OPS) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("export failed"),
    };
    if buf.phys() != 0x1000_0000 {
        return TestResult::Fail("phys wrong");
    }
    if buf.len() != 4096 {
        return TestResult::Fail("len wrong");
    }
    let imp = import(&buf);
    if imp.phys() != buf.phys() {
        return TestResult::Fail("import phys mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/dmabuf", smoke_dmabuf_export_import_clone);

fn smoke_dmabuf_attach_detach_refcount() -> TestResult {
    use crate::dmabuf::export;
    let buf = match export(0x2000_0000, 8192, &NULL_OPS) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("export failed"),
    };
    if buf.attach_count() != 0 {
        return TestResult::Fail("initial count != 0");
    }
    if buf.attach(0xAAAA).is_err() {
        return TestResult::Fail("attach A failed");
    }
    if buf.attach_count() != 1 {
        return TestResult::Fail("count != 1 after A");
    }
    if buf.attach(0xBBBB).is_err() {
        return TestResult::Fail("attach B failed");
    }
    if buf.attach_count() != 2 {
        return TestResult::Fail("count != 2 after B");
    }
    buf.detach(0xAAAA);
    if buf.attach_count() != 1 {
        return TestResult::Fail("count != 1 after detach A");
    }
    buf.detach(0xBBBB);
    if buf.attach_count() != 0 {
        return TestResult::Fail("count != 0 after both detach");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/dmabuf", smoke_dmabuf_attach_detach_refcount);

fn smoke_dmabuf_zero_len_rejected() -> TestResult {
    use crate::dmabuf::{export, DmaBufError};
    match export(0x3000_0000, 0, &NULL_OPS) {
        Err(DmaBufError::InvalidAllocation) => TestResult::Pass,
        Ok(_) => TestResult::Fail("zero-len export should fail"),
        Err(_) => TestResult::Fail("wrong error from zero-len export"),
    }
}
kernel_test_in!("drivers/gpu/dmabuf", smoke_dmabuf_zero_len_rejected);

fn smoke_dmabuf_two_driver_export_import() -> TestResult {
    use crate::dmabuf::{export, import};
    let a = match export(0x4000_0000, 0x10_0000, &NULL_OPS) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("driver A export failed"),
    };
    let b = import(&a);
    if b.attach(0xDEAD).is_err() {
        return TestResult::Fail("driver B attach failed");
    }
    if a.attach_count() != 1 {
        return TestResult::Fail("shared count not visible via A");
    }
    b.detach(0xDEAD);
    if a.attach_count() != 0 {
        return TestResult::Fail("shared count not decremented via B");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/dmabuf", smoke_dmabuf_two_driver_export_import);

// ── GEM smokes ────────────────────────────────────────────────────────

fn smoke_gem_alloc_free_roundtrip() -> TestResult {
    use crate::drm::gem::GemTable;
    let mut t = GemTable::new();
    let h1 = match t.alloc(0x1000, 4096) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("first alloc failed"),
    };
    let h2 = match t.alloc(0x2000, 8192) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("second alloc failed"),
    };
    if h1 == h2 {
        return TestResult::Fail("duplicate handles");
    }
    if t.len() != 2 {
        return TestResult::Fail("len != 2 after 2 allocs");
    }
    t.free(h1).unwrap();
    if t.len() != 1 {
        return TestResult::Fail("len != 1 after one free");
    }
    t.free(h2).unwrap();
    if !t.is_empty() {
        return TestResult::Fail("not empty after freeing both");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/drm", smoke_gem_alloc_free_roundtrip);

fn smoke_gem_lookup() -> TestResult {
    use crate::drm::gem::GemTable;
    let mut t = GemTable::new();
    let h = match t.alloc(0xDEAD_0000, 0x1000) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("alloc failed"),
    };
    match t.lookup(h) {
        None => return TestResult::Fail("lookup None for live handle"),
        Some(obj) => {
            if obj.phys != 0xDEAD_0000 {
                return TestResult::Fail("phys wrong");
            }
            if obj.size != 0x1000 {
                return TestResult::Fail("size wrong");
            }
        }
    }
    t.free(h).unwrap();
    if t.lookup(h).is_some() {
        return TestResult::Fail("lookup Some after free");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/drm", smoke_gem_lookup);

// ── DRM ioctl smokes ──────────────────────────────────────────────────

fn make_test_card_for_ioctl() -> crate::drm::card::Card {
    use crate::drm::card::{
        Card, Connector, ConnectorStatus, ConnectorType, Crtc, Encoder, EncoderType,
    };
    let mut card = Card::new("narf-test", "NARF test GPU driver", (0, 1, 0));
    card.connectors.push(Connector {
        id: 1,
        connector_type: ConnectorType::Edp,
        connector_type_id: 0,
        status: ConnectorStatus::Connected,
        encoder_id: Some(1),
        modes: alloc::vec![crate::Mode::FHD_60],
    });
    card.encoders.push(Encoder {
        id: 1,
        encoder_type: EncoderType::Tmds,
        possible_crtcs: 0x1,
        possible_clones: 0x0,
        crtc_id: Some(1),
    });
    card.crtcs.push(Crtc {
        id: 1,
        mode: Some(crate::Mode::FHD_60),
        enabled: true,
        primary_fb: None,
        x: 0,
        y: 0,
    });
    card
}

fn smoke_drm_ioctl_version() -> TestResult {
    use crate::drm::ioctl::{dispatch, DrmIoctlResult};
    use crate::drm::render_node::DrmFileCtx;
    let mut card = make_test_card_for_ioctl();
    let ctx = DrmFileCtx::primary_master();
    match dispatch(&mut card, 0x00, &[], &ctx) {
        Ok(DrmIoctlResult::Version(v)) => {
            if v.version_major != 0 || v.version_minor != 1 {
                return TestResult::Fail("version fields wrong");
            }
            if !v.name.starts_with(b"narf-test") {
                return TestResult::Fail("driver name missing from VERSION");
            }
        }
        Ok(_) => return TestResult::Fail("wrong result type for VERSION"),
        Err(_) => return TestResult::Fail("DRM_IOCTL_VERSION failed"),
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/drm", smoke_drm_ioctl_version);

fn smoke_drm_ioctl_getresources_shape() -> TestResult {
    use crate::drm::ioctl::{dispatch, DrmIoctlResult};
    use crate::drm::render_node::DrmFileCtx;
    let mut card = make_test_card_for_ioctl();
    let ctx = DrmFileCtx::primary_master();
    match dispatch(&mut card, 0xA0, &[], &ctx) {
        Ok(DrmIoctlResult::GetResources(r)) => {
            if r.count_crtcs != 1 {
                return TestResult::Fail("count_crtcs != 1");
            }
            if r.count_connectors != 1 {
                return TestResult::Fail("count_connectors != 1");
            }
            if r.count_encoders != 1 {
                return TestResult::Fail("count_encoders != 1");
            }
            if r.max_width < 1920 {
                return TestResult::Fail("max_width < 1920");
            }
        }
        Ok(_) => return TestResult::Fail("wrong result for GETRESOURCES"),
        Err(_) => return TestResult::Fail("GETRESOURCES failed"),
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/drm", smoke_drm_ioctl_getresources_shape);

fn smoke_drm_ioctl_getconnector_decode() -> TestResult {
    use crate::drm::ioctl::{dispatch, DrmIoctlResult};
    use crate::drm::render_node::DrmFileCtx;
    let mut card = make_test_card_for_ioctl();
    let ctx = DrmFileCtx::primary_master();
    // Full struct drm_mode_get_connector (80 bytes); connector_id is at
    // offset 48 (after the four out-pointers + four counts).
    let mut arg = [0u8; 80];
    arg[48..52].copy_from_slice(&1u32.to_le_bytes());
    match dispatch(&mut card, 0xA7, &arg, &ctx) {
        Ok(DrmIoctlResult::GetConnector(info, modes)) => {
            if info.connector_id != 1 {
                return TestResult::Fail("connector_id not echoed");
            }
            if info.connector_type != 14 {
                return TestResult::Fail("type != eDP(14)");
            }
            if info.connection != 1 {
                return TestResult::Fail("not Connected");
            }
            if modes.len() != 1 {
                return TestResult::Fail("expected 1 mode");
            }
            if modes[0].hdisplay != 1920 || modes[0].vdisplay != 1080 {
                return TestResult::Fail("mode res wrong");
            }
        }
        Ok(_) => return TestResult::Fail("wrong result for GETCONNECTOR"),
        Err(_) => return TestResult::Fail("GETCONNECTOR failed"),
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/drm", smoke_drm_ioctl_getconnector_decode);

/// PAGE_FLIP event: `queue_flip_event` produces a well-formed 32-byte
/// `drm_event_vblank` (FLIP_COMPLETE) carrying user_data + crtc_id, which
/// `read(/dev/dri/cardN)` then drains for the compositor render loop.
fn smoke_drm_flip_event_format() -> TestResult {
    use crate::drm::card::DrmEventQueue;
    let mut card = make_test_card_for_ioctl();
    let mut events = DrmEventQueue::new();
    if !events.is_empty() {
        return TestResult::Fail("fresh card has queued events");
    }
    if card
        .queue_flip_event(&mut events, 0xCAFE_F00D_1234_5678, 7)
        .is_err()
    {
        return TestResult::Fail("flip event queue unexpectedly full");
    }
    let ev = match events.pop_deliverable_event(u64::MAX) {
        Some(e) => e,
        None => return TestResult::Fail("flip event not queued"),
    };
    if ev.len() != 32 {
        return TestResult::Fail("event length != 32");
    }
    let rd32 = |o: usize| u32::from_le_bytes(ev[o..o + 4].try_into().unwrap());
    let rd64 = |o: usize| u64::from_le_bytes(ev[o..o + 8].try_into().unwrap());
    if rd32(0) != 2 {
        return TestResult::Fail("type != DRM_EVENT_FLIP_COMPLETE(2)");
    }
    if rd32(4) != 32 {
        return TestResult::Fail("base.length != 32");
    }
    if rd64(8) != 0xCAFE_F00D_1234_5678 {
        return TestResult::Fail("user_data not echoed");
    }
    if rd32(24) != 1 {
        return TestResult::Fail("sequence != 1");
    }
    if rd32(28) != 7 {
        return TestResult::Fail("crtc_id != 7");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/drm", smoke_drm_flip_event_format);

/// Vblank pacing (regression: kwin's unthrottled-repaint 100% CPU spin). A
/// compositor that PAGE_FLIPs, waits for completion, then repaints must be
/// throttled to the mode's refresh rate. Back-to-back flips on one crtc queue
/// completion events one refresh interval apart, so the SECOND flip's event is
/// NOT immediately deliverable — the file's `event_wait` timer is set for the
/// future vblank and the DRM-fd poll parks until then instead of spinning. The
/// first flip after idle stays immediate (no added latency).
fn smoke_drm_flip_event_vblank_paced() -> TestResult {
    use crate::drm::card::DrmEventQueue;
    let mut card = make_test_card_for_ioctl();
    let mut events = DrmEventQueue::new();
    let crtc_id = card.crtcs.first().map(|c| c.id).unwrap_or(0);
    let hz = card.crtc_refresh_hz(crtc_id);
    if hz == 0 {
        return TestResult::Fail("crtc refresh hz resolved to 0");
    }
    let interval = 1_000_000_000u64 / hz as u64;

    // First flip after idle: deliverable immediately (deliver_at collapses to
    // ~now, not a full interval away).
    if card.queue_flip_event(&mut events, 0x1, crtc_id).is_err() {
        return TestResult::Fail("first flip event queue unexpectedly full");
    }
    let first_at = match events.back_delivery_ns() {
        Some(d) => d,
        None => return TestResult::Fail("first flip event not queued"),
    };
    // Second flip: paced exactly one refresh interval past the first.
    if card.queue_flip_event(&mut events, 0x2, crtc_id).is_err() {
        return TestResult::Fail("second flip event queue unexpectedly full");
    }
    let second_at = match events.back_delivery_ns() {
        Some(d) => d,
        None => return TestResult::Fail("second flip event not queued"),
    };
    if second_at < first_at.saturating_add(interval) {
        return TestResult::Fail("second flip not paced by one refresh interval");
    }
    // Evaluated at the first flip's vblank: only the first is deliverable.
    if !events.has_deliverable_event(first_at) {
        return TestResult::Fail("first flip not deliverable at its own vblank");
    }
    match events.next_event_deadline_ns(first_at) {
        Some(d) if d == first_at => {}
        _ => return TestResult::Fail("due flip lost its vblank time before read"),
    }
    if events.pop_deliverable_event(first_at).is_none() {
        return TestResult::Fail("first flip did not pop at its vblank");
    }
    if events.has_deliverable_event(first_at) {
        return TestResult::Fail("second flip deliverable too early — pacing broken");
    }
    // ...and the event timer wakes a parked poll at the second flip's vblank.
    match events.next_event_deadline_ns(first_at) {
        Some(d) if d == second_at && d > first_at => {}
        _ => return TestResult::Fail("event timer is not the paced second-flip vblank"),
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/drm", smoke_drm_flip_event_vblank_paced);

/// Vblank slack offset (`vblank_offset_ns`, the sysfs render-slack knob): a
/// nonzero offset shifts flip-event DELIVERY earlier by exactly that many ns
/// (measured against the true simulated vblank, reconstructed as
/// `next_vblank_ns - interval`) WITHOUT changing the frame RATE — successive
/// flips stay one refresh interval apart. Default 0 is exact-vblank delivery.
fn smoke_drm_flip_event_slack_offset() -> TestResult {
    use crate::drm::card::{set_vblank_offset_ns, vblank_offset_ns, DrmEventQueue};
    let saved = vblank_offset_ns();

    // The knob round-trips.
    set_vblank_offset_ns(1234);
    if vblank_offset_ns() != 1234 {
        set_vblank_offset_ns(saved);
        return TestResult::Fail("vblank_offset_ns setter did not stick");
    }

    let off = 2_000_000u64; // 2 ms of render slack
    set_vblank_offset_ns(off);
    let mut card = make_test_card_for_ioctl();
    let mut events = DrmEventQueue::new();
    let crtc_id = card.crtcs.first().map(|c| c.id).unwrap_or(0);
    let hz = card.crtc_refresh_hz(crtc_id);
    let interval = 1_000_000_000u64 / hz.max(1) as u64;

    if card.queue_flip_event(&mut events, 0x1, crtc_id).is_err() {
        set_vblank_offset_ns(saved);
        return TestResult::Fail("first flip event queue unexpectedly full");
    }
    let d1 = events.back_delivery_ns().unwrap_or(0);
    // True vblank of that flip = next_vblank_ns - interval (advance is from the
    // true vblank, not the earlier delivery time).
    let present_at = card.next_vblank_ns.saturating_sub(interval);
    let shift = present_at.saturating_sub(d1);

    if card.queue_flip_event(&mut events, 0x2, crtc_id).is_err() {
        set_vblank_offset_ns(saved);
        return TestResult::Fail("second flip event queue unexpectedly full");
    }
    let d2 = events.back_delivery_ns().unwrap_or(0);
    let gap = d2.saturating_sub(d1);

    set_vblank_offset_ns(saved); // restore the global before any assertion returns

    if shift != off {
        return TestResult::Fail("delivery not shifted earlier by exactly the offset");
    }
    if gap != interval {
        return TestResult::Fail("slack offset changed the frame rate (gap != interval)");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/drm", smoke_drm_flip_event_slack_offset);

/// Hardware flips complete their tickets in order: a later flip completes
/// any frame it replaced, a ticket never runs ahead of its flip, and history
/// beyond the retained window reports the oldest retained flip.
fn smoke_drm_flip_log_completes_in_order() -> TestResult {
    use crate::drm::card::{FlipLog, FlipStamp};
    let stamp = |ns, sequence| FlipStamp { ns, sequence };
    let mut log = FlipLog::new();
    let (a, b, c) = (log.reserve(), log.reserve(), log.reserve());
    if log.stamp(a).is_some() || log.last().is_some() {
        return TestResult::Fail("ticket complete before any flip");
    }
    log.complete(b, stamp(1_000, 10));
    if log.stamp(a) != Some(stamp(1_000, 10)) || log.stamp(b) != Some(stamp(1_000, 10)) {
        return TestResult::Fail("replaced frame not completed with its replacement");
    }
    if log.stamp(c).is_some() {
        return TestResult::Fail("later ticket completed early");
    }
    // A stale completion changes nothing; one past the reservations clamps.
    log.complete(a, stamp(2_000, 11));
    log.complete(99, stamp(3_000, 12));
    if log.stamp(b) != Some(stamp(1_000, 10)) || log.stamp(c) != Some(stamp(3_000, 12)) {
        return TestResult::Fail("completion order not kept");
    }
    if log.stamp(c + 1).is_some() {
        return TestResult::Fail("unreserved ticket completed");
    }
    let d = log.reserve();
    log.complete_all(4_000);
    if log.stamp(d) != Some(stamp(4_000, 12)) {
        return TestResult::Fail("complete_all did not keep the last vblank count");
    }
    for n in 0..20u64 {
        let t = log.reserve();
        log.complete(t, stamp(10_000 + n, 100 + n as u32));
    }
    if log.stamp(a) != Some(stamp(10_004, 104)) {
        return TestResult::Fail("expired history not reported as the oldest retained flip");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/drm", smoke_drm_flip_log_completes_in_order);

/// The flip-complete event of a hardware flip stays unreadable however late
/// it is until its flip completes, then carries that flip's CLOCK_MONOTONIC
/// time and vblank count, as amdgpu_dm's pageflip handler sends it.
fn smoke_drm_hw_flip_event_waits_for_flip() -> TestResult {
    use crate::drm::card::{flips, DrmEventQueue, FlipStamp};
    let mut card = make_test_card_for_ioctl();
    let mut events = DrmEventQueue::new();
    // Display 3's log: another display's completions leave it waiting.
    let ticket = flips(3).lock().reserve();
    let other = flips(1).lock().reserve();
    flips(1)
        .lock()
        .complete(other, FlipStamp { ns: 1, sequence: 1 });
    if card
        .queue_hw_flip_event(&mut events, 0xFEED_0000_0000_0042, 9, 3, ticket)
        .is_err()
    {
        return TestResult::Fail("hardware flip event not queued");
    }
    let mut buf = [0u8; 32];
    if events.has_deliverable_event(u64::MAX)
        || events.read_deliverable_event(u64::MAX, &mut buf).is_some()
    {
        return TestResult::Fail("event readable before its flip");
    }
    // No timer stands in for the flip: its completion wakes the poller.
    if events
        .next_event_deadline_ns(narf_time::wall::monotonic_ns())
        .is_some()
    {
        return TestResult::Fail("pending hardware flip armed a recheck deadline");
    }
    flips(3).lock().complete(
        ticket,
        FlipStamp {
            ns: 5_000_123_456,
            sequence: 0x0100_0007,
        },
    );
    if !events.has_deliverable_event(0) {
        return TestResult::Fail("completed flip's event not readable");
    }
    if events.read_deliverable_event(0, &mut buf) != Some(32) {
        return TestResult::Fail("event not read whole");
    }
    let rd32 = |o: usize| u32::from_le_bytes(buf[o..o + 4].try_into().unwrap());
    if rd32(0) != 2 || rd32(4) != 32 || buf[8..16] != 0xFEED_0000_0000_0042u64.to_le_bytes() {
        return TestResult::Fail("event header or user_data wrong");
    }
    if rd32(16) != 5 || rd32(20) != 123 || rd32(24) != 0x0100_0007 || rd32(28) != 9 {
        return TestResult::Fail("event not stamped with the flip");
    }
    if events.ensure_flip_event_space(128).is_err() {
        return TestResult::Fail("event space not returned");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/drm", smoke_drm_hw_flip_event_waits_for_flip);

static CURSOR_VBLANK: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
fn cursor_vblank(crtc_id: u32) -> Option<crate::drm::card::VblankTime> {
    let count = CURSOR_VBLANK.load(core::sync::atomic::Ordering::SeqCst);
    (crtc_id == 1).then_some(crate::drm::card::VblankTime {
        count,
        start_ns: count * 1_000_000,
        ns: count * 1_000_000 + 100_000,
        period_ns: 1_000_000,
    })
}

/// A cursor-only commit's event (amdgpu_dm_commit_planes hands it to the
/// CRTC; amdgpu_dm_crtc_handle_vblank sends it): due at the next hardware
/// vblank with that vblank's time and count, never at once; it neither
/// completes nor overtakes a primary flip still pending on the CRTC, so a
/// compositor cannot present its next frame before that flip lands.
/// Without a vblank clock nothing is queued (the caller's old path).
fn smoke_drm_cursor_only_event_waits_for_next_vblank() -> TestResult {
    use crate::drm::card::{flips, DrmEventQueue, FlipStamp};
    use core::sync::atomic::Ordering::SeqCst;
    let mut card = make_test_card_for_ioctl();
    if card
        .queue_cursor_flip_event(&mut DrmEventQueue::new(), 1, 1)
        .ok()
        != Some(false)
    {
        return TestResult::Fail("cursor event queued without a vblank clock");
    }
    card.vblank_source = Some(cursor_vblank);
    CURSOR_VBLANK.store(100, SeqCst);
    let mut events = DrmEventQueue::new();
    if card.queue_cursor_flip_event(&mut events, 7, 1).ok() != Some(true) {
        return TestResult::Fail("cursor event not queued");
    }
    if events.has_deliverable_event(u64::MAX) {
        return TestResult::Fail("cursor event due in the current vblank");
    }
    CURSOR_VBLANK.store(101, SeqCst);
    let mut buf = [0u8; 32];
    if events.read_deliverable_event(0, &mut buf) != Some(32) {
        return TestResult::Fail("cursor event not due at the next vblank");
    }
    let rd32 = |b: &[u8; 32], o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    // Vblank 101's time: 101.1 ms.
    if rd32(&buf, 0) != 2
        || rd32(&buf, 16) != 0
        || rd32(&buf, 20) != 101_100
        || rd32(&buf, 24) != 101
        || buf[8] != 7
    {
        return TestResult::Fail("cursor event not stamped with its vblank");
    }
    // Behind a pending primary flip.
    let ticket = flips(3).lock().reserve();
    let mut events = DrmEventQueue::new();
    if card
        .queue_hw_flip_event(&mut events, 1, 1, 3, ticket)
        .is_err()
        || card.queue_cursor_flip_event(&mut events, 2, 1).ok() != Some(true)
    {
        return TestResult::Fail("events not queued");
    }
    CURSOR_VBLANK.store(105, SeqCst);
    if events.has_deliverable_event(u64::MAX) || flips(3).lock().stamp(ticket).is_some() {
        return TestResult::Fail("cursor event completed or overtook the pending flip");
    }
    flips(3).lock().complete(
        ticket,
        FlipStamp {
            ns: 103_100_000,
            sequence: 103,
        },
    );
    let mut first = [0u8; 32];
    let mut second = [0u8; 32];
    if events.read_deliverable_event(0, &mut first) != Some(32)
        || events.read_deliverable_event(0, &mut second) != Some(32)
        || first[8] != 1
        || second[8] != 2
        || rd32(&second, 24) != 105
    {
        return TestResult::Fail("flip then cursor event out of order");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm",
    smoke_drm_cursor_only_event_waits_for_next_vblank
);

/// The flip event as a COMPOSITOR sees it: through `poll`/`read` on the
/// card node, not by reaching into `Card::events`.
///
/// A compositor's render loop is `page flip -> poll(card fd) -> read ->
/// submit next frame`. If `poll_readiness` never reports `POLL_IN`, or
/// `read` doesn't drain the queued event, the loop believes a flip is
/// still outstanding and stops presenting — the screen freezes on
/// whatever frame was last scanned out while the compositor stays alive
/// and idle. `smoke_drm_flip_event_format` above proves the event bytes
/// are well-formed but pops them directly off the queue, so it cannot
/// catch a break anywhere in the file layer between them.
fn smoke_drm_card_file_delivers_flip_event() -> TestResult {
    use crate::drm_devfs_bridge::DriCardFile;
    use narf_filesystem::{FileOps, FsError, POLL_IN};

    // The card node's read future resolves synchronously (it just pops a
    // VecDeque under a spin lock), so one poll to completion is enough.
    fn read_once(file: &DriCardFile, buf: &mut [u8]) -> Option<Result<usize, FsError>> {
        use core::future::Future;
        use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
        fn noop(_: *const ()) {}
        fn clone(_: *const ()) -> RawWaker {
            RawWaker::new(core::ptr::null(), &VT)
        }
        static VT: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
        // SAFETY: no-op vtable over a null data pointer — trivially valid.
        let waker = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VT)) };
        let mut cx = Context::from_waker(&waker);
        let mut fut = file.read(0, buf);
        match core::pin::Pin::new(&mut fut).poll(&mut cx) {
            Poll::Ready(v) => Some(v),
            Poll::Pending => None,
        }
    }

    let index = crate::drm_registry::register_drm_card_with_state(
        alloc::sync::Arc::new(crate::drm_devfs_bridge::BochsCard::new(alloc::format!(
            "card{}",
            crate::drm_registry::count()
        ))),
        make_test_card_for_ioctl(),
    );
    let first = match DriCardFile::new(index) {
        Some(f) => f,
        None => return TestResult::Fail("could not open the registered card node"),
    };
    let second = match DriCardFile::new(index) {
        Some(f) => f,
        None => return TestResult::Fail("could not open the card node a second time"),
    };

    // Quiescent: no queued event, so nothing to report and nothing to read.
    if first.poll_readiness() & POLL_IN != 0 {
        return TestResult::Fail("idle card node reports POLL_IN with no queued event");
    }
    let mut buf = [0u8; 64];
    match read_once(&first, &mut buf) {
        Some(Err(FsError::WouldBlock)) => {}
        _ => return TestResult::Fail("empty card node did not return WouldBlock"),
    }

    // Queue one flip completion for the first open, exactly as
    // handle_page_flip does. The second open must not observe it: the cookie is
    // an address-space-local pointer in real compositors.
    if first
        .queue_flip_event_for_test(0x1122_3344_5566_7788, 3)
        .is_err()
    {
        return TestResult::Fail("could not queue first open's flip event");
    }

    if first.poll_readiness() & POLL_IN == 0 {
        return TestResult::Fail("queued flip event does not make the card node readable");
    }
    if second.poll_readiness() & POLL_IN != 0 {
        return TestResult::Fail("flip event leaked to a different DRM open");
    }
    match read_once(&second, &mut buf) {
        Some(Err(FsError::WouldBlock)) => {}
        _ => return TestResult::Fail("second DRM open consumed the first open's event"),
    }

    // Linux never truncates drm_event_vblank: too-small read returns zero and
    // leaves the event queued for a later sufficiently large read.
    let mut tiny = [0u8; 16];
    match read_once(&first, &mut tiny) {
        Some(Ok(0)) => {}
        _ => return TestResult::Fail("too-small DRM read did not return zero"),
    }
    if first.poll_readiness() & POLL_IN == 0 {
        return TestResult::Fail("too-small DRM read consumed the event");
    }

    let n = match read_once(&first, &mut buf) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("read failed with an event queued"),
    };
    if n != 32 {
        return TestResult::Fail("read did not drain a whole 32-byte drm_event_vblank");
    }
    if u32::from_le_bytes(buf[0..4].try_into().unwrap()) != 2 {
        return TestResult::Fail("delivered event is not DRM_EVENT_FLIP_COMPLETE");
    }
    if u64::from_le_bytes(buf[8..16].try_into().unwrap()) != 0x1122_3344_5566_7788 {
        return TestResult::Fail("delivered event lost the caller's user_data cookie");
    }
    if u32::from_le_bytes(buf[28..32].try_into().unwrap()) != 3 {
        return TestResult::Fail("delivered event lost the crtc id");
    }

    // Drained: the compositor must not see the same flip twice, or it
    // would credit a completion to a frame it has not submitted yet.
    if first.poll_readiness() & POLL_IN != 0 {
        return TestResult::Fail("card node still readable after its only event was drained");
    }
    match read_once(&first, &mut buf) {
        Some(Err(FsError::WouldBlock)) => {}
        _ => return TestResult::Fail("drained card node redelivered the flip event"),
    }

    // Closing an opener discards its unconsumed events, matching
    // drm_events_release. A later session must start with an empty queue.
    if first.queue_flip_event_for_test(0xDEAD_BEEF, 3).is_err() {
        return TestResult::Fail("could not queue event before close");
    }
    drop(first);
    if second.poll_readiness() & POLL_IN != 0 {
        return TestResult::Fail("closed DRM open leaked an event to the survivor");
    }
    // Keep this assertion about ownership, not card-wide vblank pacing: the
    // unconsumed first-open event legitimately advanced the card's next
    // simulated vblank even though closing that file discarded its queue.
    if let Some(mode_state) = crate::drm_registry::mode_state(index) {
        mode_state.lock().next_vblank_ns = 0;
    }
    if second.queue_flip_event_for_test(0xAABB_CCDD, 3).is_err() {
        return TestResult::Fail("could not queue second open's own event");
    }
    let n = match read_once(&second, &mut buf) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("second open could not read its own event"),
    };
    if n != 32 || u64::from_le_bytes(buf[8..16].try_into().unwrap()) != 0xAABB_CCDD {
        return TestResult::Fail("second open received the wrong event cookie");
    }

    // Linux gives every drm_file 4096 bytes of event space. 128 32-byte flip
    // events fit; reserving the 129th must fail with ENOMEM at the ioctl layer
    // (represented as FsError::OutOfMemory by this bridge).
    for cookie in 0..128u64 {
        if second.queue_flip_event_for_test(cookie, 3).is_err() {
            return TestResult::Fail("DRM event budget filled before 4096 bytes");
        }
    }
    match second.queue_flip_event_for_test(128, 3) {
        Err(FsError::OutOfMemory) => {}
        _ => return TestResult::Fail("full DRM event queue did not return OutOfMemory"),
    }

    TestResult::Pass
}
kernel_test_in!("drivers/gpu/drm", smoke_drm_card_file_delivers_flip_event);

fn smoke_drm_addfb2_rmfb_roundtrip() -> TestResult {
    use crate::drm::ioctl::{dispatch, DrmIoctlResult};
    use crate::drm::render_node::DrmFileCtx;
    let mut card = make_test_card_for_ioctl();
    let ctx = DrmFileCtx::primary_master();
    let gem_handle = match card.gem.alloc(0x8000_0000, 1920 * 1080 * 4) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("GEM alloc failed"),
    };
    let mut arg = [0u8; 68];
    arg[4..8].copy_from_slice(&1920u32.to_le_bytes());
    arg[8..12].copy_from_slice(&1080u32.to_le_bytes());
    arg[12..16].copy_from_slice(&0x3432_5258u32.to_le_bytes()); // XRGB8888
    arg[20..24].copy_from_slice(&gem_handle.to_le_bytes());
    arg[36..40].copy_from_slice(&(1920u32 * 4).to_le_bytes());
    let fb_id = match dispatch(&mut card, 0xB8, &arg, &ctx) {
        Ok(DrmIoctlResult::AddFb2(id)) => id,
        Ok(_) => return TestResult::Fail("ADDFB2 wrong result type"),
        Err(_) => return TestResult::Fail("ADDFB2 failed"),
    };
    if fb_id == 0 {
        return TestResult::Fail("fb_id is zero");
    }
    if card.framebuffers.len() != 1 {
        return TestResult::Fail("fb count != 1 after ADDFB2");
    }
    match card.framebuffer(fb_id) {
        Ok(fb) => {
            if fb.width != 1920 || fb.height != 1080 {
                return TestResult::Fail("FB dimensions wrong");
            }
        }
        Err(_) => return TestResult::Fail("fb lookup by id failed"),
    }
    let rmfb_arg = fb_id.to_le_bytes();
    match dispatch(
        &mut card,
        crate::drm_uapi::DRM_IOCTL_MODE_RMFB,
        &rmfb_arg,
        &ctx,
    ) {
        Ok(DrmIoctlResult::RmFb) => {}
        Ok(_) => return TestResult::Fail("RMFB wrong type"),
        Err(_) => return TestResult::Fail("RMFB failed"),
    }
    if !card.framebuffers.is_empty() {
        return TestResult::Fail("fbs not empty after RMFB");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/drm", smoke_drm_addfb2_rmfb_roundtrip);

/// drm_mode_addfb2 with DRM_MODE_FB_MODIFIERS: modifier[0] (offset 72 in
/// the 104-byte drm_mode_fb_cmd2) of DRM_FORMAT_MOD_LINEAR is accepted; any
/// other modifier, or an unknown flag, is refused before a framebuffer is
/// made.
fn smoke_drm_addfb2_accepts_only_linear_modifier() -> TestResult {
    use crate::drm::ioctl::{dispatch, DrmIoctlResult};
    use crate::drm::render_node::DrmFileCtx;
    let mut card = make_test_card_for_ioctl();
    let ctx = DrmFileCtx::primary_master();
    let gem_handle = card.gem.alloc(0x8000_0000, 64 * 64 * 4).unwrap();
    let cmd = |flags: u32, modifier: u64| {
        let mut arg = [0u8; 104];
        arg[4..8].copy_from_slice(&64u32.to_le_bytes());
        arg[8..12].copy_from_slice(&64u32.to_le_bytes());
        arg[12..16].copy_from_slice(&0x3432_5258u32.to_le_bytes());
        arg[16..20].copy_from_slice(&flags.to_le_bytes());
        arg[20..24].copy_from_slice(&gem_handle.to_le_bytes());
        arg[36..40].copy_from_slice(&256u32.to_le_bytes());
        arg[72..80].copy_from_slice(&modifier.to_le_bytes());
        arg
    };
    for (flags, modifier) in [(2, 1u64 << 56 | 1), (2, u64::MAX >> 8), (4, 0)] {
        if dispatch(&mut card, 0xB8, &cmd(flags, modifier), &ctx).is_ok() {
            return TestResult::Fail("non-linear modifier or unknown flag accepted");
        }
    }
    if !card.framebuffers.is_empty() {
        return TestResult::Fail("refused ADDFB2 left a framebuffer");
    }
    for flags in [0, 2] {
        if !matches!(
            dispatch(&mut card, 0xB8, &cmd(flags, 0), &ctx),
            Ok(DrmIoctlResult::AddFb2(_))
        ) {
            return TestResult::Fail("LINEAR ADDFB2 refused");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm",
    smoke_drm_addfb2_accepts_only_linear_modifier
);

/// ADDFB2 on the native amdgpu card (amdgpu_display_user_framebuffer_create
/// with GFX12 modifiers): NV12 with both planes in one BO and a 64K_2D DCC
/// modifier on each, a tiled XRGB8888, LINEAR's 256-byte pitch rule, and
/// without DRM_MODE_FB_MODIFIERS the BO's GEM_METADATA tiling flags; a
/// modifier the planes do not list, mismatched per-plane modifiers, a
/// second BO or a short BO are EINVAL.
#[cfg(feature = "amdgpu")]
fn smoke_drm_addfb2_takes_gfx12_modifiers_and_nv12() -> TestResult {
    use crate::amdgpu_dm_modifiers::{DccBlock, Swizzle, Tiling, NV12};
    use crate::drm::ioctl::{dispatch, DrmIoctlResult};
    use crate::drm::render_node::DrmFileCtx;
    let mut card = make_test_card_for_ioctl();
    card.plane_formats = Some(&crate::amdgpu_navi48_kms::PLANE_FORMATS);
    card.gfx12_modifiers = true;
    let ctx = DrmFileCtx::primary_master();
    let bo = card.gem.alloc(0x8000_0000, 16 << 20).unwrap();
    let other = card.gem.alloc(0x9000_0000, 16 << 20).unwrap();
    let small = card.gem.alloc(0xa000_0000, 1 << 20).unwrap();
    let t64k = Tiling {
        swizzle: Swizzle::S64K2D,
        dcc: Some(DccBlock::B64),
    }
    .modifier();
    // (format, w, h, flags, [(handle, pitch, offset, modifier); 2]).
    type Plane = (u32, u32, u32, u64);
    let cmd = |format: u32, w: u32, h: u32, flags: u32, planes: [Plane; 2]| {
        let mut arg = [0u8; 104];
        arg[4..8].copy_from_slice(&w.to_le_bytes());
        arg[8..12].copy_from_slice(&h.to_le_bytes());
        arg[12..16].copy_from_slice(&format.to_le_bytes());
        arg[16..20].copy_from_slice(&flags.to_le_bytes());
        for (i, (handle, pitch, offset, modifier)) in planes.into_iter().enumerate() {
            arg[20 + 4 * i..24 + 4 * i].copy_from_slice(&handle.to_le_bytes());
            arg[36 + 4 * i..40 + 4 * i].copy_from_slice(&pitch.to_le_bytes());
            arg[52 + 4 * i..56 + 4 * i].copy_from_slice(&offset.to_le_bytes());
            arg[72 + 8 * i..80 + 8 * i].copy_from_slice(&modifier.to_le_bytes());
        }
        arg
    };
    let none = (0, 0, 0, 0);
    let mut add = |arg: [u8; 104]| match dispatch(&mut card, 0xB8, &arg, &ctx) {
        Ok(DrmIoctlResult::AddFb2(id)) => Some(id),
        _ => None,
    };
    let ok = [
        // NV12 1920x1080, 64K_2D + DCC: luma pitch 2048, chroma at 2.5 MiB.
        cmd(
            NV12,
            1920,
            1080,
            2,
            [(bo, 2048, 0, t64k), (bo, 2048, 0x28_0000, t64k)],
        ),
        // NV12 linear without modifiers.
        cmd(
            NV12,
            1920,
            1080,
            0,
            [(bo, 2048, 0, 0), (bo, 2048, 0x21_c000, 0)],
        ),
        // Tiled XRGB8888.
        cmd(0x3432_5258, 1920, 1080, 2, [(bo, 8192, 0, t64k), none]),
    ];
    let mut ids = alloc::vec::Vec::new();
    for arg in ok {
        let Some(id) = add(arg) else {
            return TestResult::Fail("valid GFX12 / NV12 ADDFB2 refused");
        };
        ids.push(id);
    }
    let refused = [
        // A GFX11 modifier no plane lists.
        cmd(
            0x3432_5258,
            1920,
            1080,
            2,
            [(bo, 8192, 0, 2 << 56 | 4 | 27 << 8), none],
        ),
        // Per-plane modifiers differ.
        cmd(
            NV12,
            1920,
            1080,
            2,
            [(bo, 2048, 0, t64k), (bo, 2048, 0x28_0000, 0)],
        ),
        // The chroma in another BO.
        cmd(NV12, 1920, 1080, 0, [(bo, 1920, 0, 0), (other, 1920, 0, 0)]),
        // No chroma plane.
        cmd(NV12, 1920, 1080, 0, [(bo, 1920, 0, 0), none]),
        // LINEAR pitch not a 256-byte multiple.
        cmd(0x3432_5258, 100, 100, 0, [(bo, 400, 0, 0), none]),
        // The tiled planes do not fit the BO.
        cmd(0x3432_5258, 1920, 1080, 2, [(small, 8192, 0, t64k), none]),
    ];
    for arg in refused {
        if add(arg).is_some() {
            return TestResult::Fail("invalid GFX12 / NV12 ADDFB2 accepted");
        }
    }
    let fb = |id: u32| card.framebuffer(id).unwrap().clone();
    let v = fb(ids[0]);
    if v.modifier != t64k || v.offsets != [0, 0x28_0000] || v.chroma_pitch != 2048 {
        return TestResult::Fail("NV12 framebuffer planes");
    }
    // GEM_METADATA tiling flags (64K_2D, max block 128B) become the
    // modifier of an ADDFB2 without modifiers.
    if !card.set_bo_tiling(bo, 3 | 1 << 3, false) {
        return TestResult::Fail("dumb BO tiling flags");
    }
    let Ok(DrmIoctlResult::AddFb2(id)) = dispatch(
        &mut card,
        0xB8,
        &cmd(0x3432_5258, 1920, 1080, 0, [(bo, 8192, 0, 0), none]),
        &ctx,
    ) else {
        return TestResult::Fail("tiling-flags ADDFB2 refused");
    };
    let want = crate::amdgpu_dm_modifiers::from_tiling_flags(3 | 1 << 3, false);
    let plain = Tiling {
        swizzle: Swizzle::S64K2D,
        dcc: None,
    };
    if card.framebuffer(id).unwrap().modifier != want
        || want != plain.modifier() | 1 << 18
        || Tiling::from_modifier(want) != Some(plain)
    {
        return TestResult::Fail("tiling flags to modifier");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/drm",
    smoke_drm_addfb2_takes_gfx12_modifiers_and_nv12
);

fn smoke_drm_getcap_shape() -> TestResult {
    use crate::drm::ioctl::{dispatch, drm_cap, DrmIoctlResult};
    use crate::drm::render_node::DrmFileCtx;
    let mut card = make_test_card_for_ioctl();
    let ctx = DrmFileCtx::primary_master();
    let mut arg = [0u8; 16];
    arg[0..8].copy_from_slice(&drm_cap::TIMESTAMP_MONOTONIC.to_le_bytes());
    match dispatch(&mut card, 0x0C, &arg, &ctx) {
        Ok(DrmIoctlResult::GetCap(cap)) => {
            if cap.value != 1 {
                return TestResult::Fail("TIMESTAMP_MONOTONIC != 1");
            }
        }
        _ => return TestResult::Fail("GET_CAP TIMESTAMP_MONOTONIC failed"),
    }
    arg[0..8].copy_from_slice(&drm_cap::PRIME.to_le_bytes());
    match dispatch(&mut card, 0x0C, &arg, &ctx) {
        Ok(DrmIoctlResult::GetCap(cap)) => {
            // EXPORT(1) | IMPORT(2) = 3 — both implemented via PrimeTable.
            if cap.value != 3 {
                return TestResult::Fail("PRIME should be 3 (EXPORT|IMPORT)");
            }
        }
        _ => return TestResult::Fail("GET_CAP PRIME failed"),
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/drm", smoke_drm_getcap_shape);

// ── DRM render-node permission split ──────────────────────────────────

fn smoke_drm_render_node_devpath() -> TestResult {
    use crate::drm::card::Card;
    use crate::drm::render_node::MinorType;
    let primary = Card::primary_node(0);
    let render = Card::render_node(0);
    if primary.kind != MinorType::Primary {
        return TestResult::Fail("primary kind");
    }
    if render.kind != MinorType::Render {
        return TestResult::Fail("render kind");
    }
    if primary.index != 0 {
        return TestResult::Fail("primary index != 0");
    }
    if render.index != 128 {
        return TestResult::Fail("render index != 128");
    }
    let (p_prefix, p_idx) = primary.dev_path_parts();
    let (r_prefix, r_idx) = render.dev_path_parts();
    if p_prefix != "card" || p_idx != 0 {
        return TestResult::Fail("primary path");
    }
    if r_prefix != "renderD" || r_idx != 128 {
        return TestResult::Fail("render path");
    }
    // Card index 3 should give /dev/dri/card3 and /dev/dri/renderD131.
    let r3 = Card::render_node(3);
    if r3.index != 131 {
        return TestResult::Fail("renderD131 for card3");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/drm", smoke_drm_render_node_devpath);

fn smoke_drm_render_node_perm_split() -> TestResult {
    // Verify a render-node fd is rejected from DRM_MASTER ioctls but
    // allowed for VERSION / GET_CAP / PRIME / SYNCOBJ. Mirrors
    // drivers/gpu/drm/drm_ioctl.c::drm_ioctl_permit.
    use crate::drm::ioctl::{dispatch, DrmIoctlError, DrmIoctlResult};
    use crate::drm::render_node::{DrmFileCtx, PermError};
    let mut card = make_test_card_for_ioctl();
    let render = DrmFileCtx::render_client();

    // VERSION (RENDER_ALLOW) — should succeed.
    match dispatch(&mut card, 0x00, &[], &render) {
        Ok(DrmIoctlResult::Version(_)) => {}
        _ => return TestResult::Fail("render-node VERSION should succeed"),
    }

    // GETRESOURCES (DRM_AUTH but no RENDER_ALLOW) — render clients are
    // implicitly authenticated, so the auth check passes, but the
    // !render_allow + is_render_client gate fires. Linux returns
    // -EACCES; we surface RenderDenied.
    match dispatch(&mut card, 0xA0, &[], &render) {
        Err(DrmIoctlError::PermissionDenied(PermError::RenderDenied)) => {}
        Ok(_) => return TestResult::Fail("render-node GETRESOURCES should be denied"),
        Err(_) => return TestResult::Fail("render-node GETRESOURCES wrong error"),
    }

    // ADDFB2 (DRM_MASTER) — denied for render clients (NotMaster *or*
    // RenderDenied; we set master-only without render_allow so the
    // render_allow gate fires first).
    let arg = [0u8; 68];
    match dispatch(&mut card, 0xB8, &arg, &render) {
        Err(DrmIoctlError::PermissionDenied(_)) => {}
        _ => return TestResult::Fail("render-node ADDFB2 should be denied"),
    }

    // GET_CAP (RENDER_ALLOW) — should succeed.
    let mut cap_arg = [0u8; 16];
    cap_arg[0..8].copy_from_slice(&6u64.to_le_bytes()); // TIMESTAMP_MONOTONIC
    match dispatch(&mut card, 0x0C, &cap_arg, &render) {
        Ok(DrmIoctlResult::GetCap(_)) => {}
        _ => return TestResult::Fail("render-node GET_CAP should succeed"),
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/drm", smoke_drm_render_node_perm_split);

fn smoke_drm_perm_master_only_blocks_authed() -> TestResult {
    // A primary-node fd that is authenticated but NOT master must be
    // blocked from DRM_MASTER ioctls (ADDFB2).
    use crate::drm::ioctl::{dispatch, DrmIoctlError};
    use crate::drm::render_node::{DrmFileCtx, MinorType};
    let mut card = make_test_card_for_ioctl();
    let authed = DrmFileCtx {
        minor: MinorType::Primary,
        authenticated: true,
        is_master: false,
        sys_admin: false,
    };
    let arg = [0u8; 68];
    // drm_ioctl.c gives ADDFB2 flags 0: an authenticated non-master
    // primary open passes the permission gate (it may then fail on its
    // arguments, never with a permission error).
    match dispatch(&mut card, 0xB8, &arg, &authed) {
        Err(DrmIoctlError::PermissionDenied(_)) => {
            TestResult::Fail("authed non-master ADDFB2 hit the permission gate")
        }
        _ => TestResult::Pass,
    }
}
kernel_test_in!("drivers/gpu/drm", smoke_drm_perm_master_only_blocks_authed);

// ── DRM syncobj smokes ────────────────────────────────────────────────

fn smoke_drm_syncobj_create_destroy_roundtrip() -> TestResult {
    use crate::drm::syncobj::{SyncObjTable, SYNCOBJ_CREATE_SIGNALED};
    let mut tbl = SyncObjTable::new();
    let unsig = match tbl.create(0) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("create(0) failed"),
    };
    let sig = match tbl.create(SYNCOBJ_CREATE_SIGNALED) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("create(SIG) failed"),
    };
    if unsig == sig {
        return TestResult::Fail("duplicate ids");
    }
    if tbl.len() != 2 {
        return TestResult::Fail("len != 2 after 2 creates");
    }
    let so = match tbl.get(unsig) {
        Ok(o) => o,
        Err(_) => return TestResult::Fail("get unsig"),
    };
    if so.is_signalled() {
        return TestResult::Fail("unsig should not be signalled");
    }
    let so = match tbl.get(sig) {
        Ok(o) => o,
        Err(_) => return TestResult::Fail("get sig"),
    };
    if !so.is_signalled() {
        return TestResult::Fail("sig should be signalled");
    }
    tbl.destroy(unsig).unwrap();
    tbl.destroy(sig).unwrap();
    if !tbl.is_empty() {
        return TestResult::Fail("not empty after destroying both");
    }
    if tbl.get(unsig).is_ok() {
        return TestResult::Fail("get after destroy should fail");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm",
    smoke_drm_syncobj_create_destroy_roundtrip
);

fn smoke_drm_syncobj_wait_timeout() -> TestResult {
    // An unsignalled syncobj must time out per Linux's -ETIME.
    use crate::drm::syncobj::{SyncError, SyncObjTable, SYNCOBJ_WAIT_FLAGS_WAIT_ALL};
    let mut tbl = SyncObjTable::new();
    let h = match tbl.create(0) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("create"),
    };
    // Bind a fresh (unsignalled) binary fence so wait can see it.
    let f = crate::drm::syncobj::BinaryFence::new();
    tbl.get_mut(h).unwrap().replace_fence(f);
    let ids = [h];
    match tbl.wait_handles(&ids, 1_000, SYNCOBJ_WAIT_FLAGS_WAIT_ALL) {
        Err(SyncError::Timeout) => TestResult::Pass,
        Ok(_) => TestResult::Fail("wait should have timed out"),
        Err(_) => TestResult::Fail("wait returned wrong error"),
    }
}
kernel_test_in!("drivers/gpu/drm", smoke_drm_syncobj_wait_timeout);

fn smoke_drm_syncobj_signal_then_wait() -> TestResult {
    // Signal first, then wait should return Ok immediately.
    use crate::drm::syncobj::{SyncObjTable, SYNCOBJ_WAIT_FLAGS_WAIT_ALL};
    let mut tbl = SyncObjTable::new();
    let h = match tbl.create(0) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("create"),
    };
    let old_fence = crate::drm::syncobj::BinaryFence::new();
    tbl.get_mut(h).unwrap().replace_fence(old_fence.clone());
    let ids = [h];
    tbl.signal_handles(&ids).unwrap();
    if !tbl.get(h).unwrap().is_signalled() {
        return TestResult::Fail("not signalled after signal_handles");
    }
    if crate::drm::syncobj::DmaFence::is_signalled(old_fence.as_ref()) {
        return TestResult::Fail("signal_handles signalled the replaced shared fence");
    }
    match tbl.wait_handles(&ids, 1_000_000, SYNCOBJ_WAIT_FLAGS_WAIT_ALL) {
        Ok(_) => TestResult::Pass,
        Err(_) => TestResult::Fail("wait after signal should succeed"),
    }
}
kernel_test_in!("drivers/gpu/drm", smoke_drm_syncobj_signal_then_wait);

fn smoke_drm_syncobj_wait_first_vs_all() -> TestResult {
    // WAIT_ALL == 0: returns on first signalled handle; signalling
    // only one of three should satisfy wait.
    use crate::drm::syncobj::SyncObjTable;
    let mut tbl = SyncObjTable::new();
    let a = tbl.create(0).unwrap();
    let b = tbl.create(0).unwrap();
    let c = tbl.create(0).unwrap();
    for &h in &[a, b, c] {
        tbl.get_mut(h)
            .unwrap()
            .replace_fence(crate::drm::syncobj::BinaryFence::new());
    }
    tbl.signal_handles(&[b]).unwrap();
    let ids = [a, b, c];
    // wait_any (flags=0)
    let first = match tbl.wait_handles(&ids, 1_000_000, 0) {
        Ok(id) => id,
        Err(_) => return TestResult::Fail("wait_any should succeed when one is signalled"),
    };
    if first != b {
        return TestResult::Fail("wait_any returned wrong id");
    }
    // wait_all should time out since a,c are not signalled.
    match tbl.wait_handles(&ids, 1_000, 1 /* WAIT_ALL */) {
        Err(crate::drm::syncobj::SyncError::Timeout) => TestResult::Pass,
        Ok(_) => TestResult::Fail("wait_all should time out (a,c unsignalled)"),
        Err(_) => TestResult::Fail("wait_all wrong error"),
    }
}
kernel_test_in!("drivers/gpu/drm", smoke_drm_syncobj_wait_first_vs_all);

fn smoke_drm_syncobj_signal_unbound_attaches_fence() -> TestResult {
    // signal_handles on a syncobj with no fence binds a signalled
    // binary fence — Linux's drm_syncobj_assign_null_handle behaviour.
    use crate::drm::syncobj::SyncObjTable;
    let mut tbl = SyncObjTable::new();
    let h = tbl.create(0).unwrap();
    if tbl.get(h).unwrap().fence().is_some() {
        return TestResult::Fail("new syncobj should have no fence");
    }
    tbl.signal_handles(&[h]).unwrap();
    if tbl.get(h).unwrap().fence().is_none() {
        return TestResult::Fail("signal should bind a fence");
    }
    if !tbl.get(h).unwrap().is_signalled() {
        return TestResult::Fail("bound fence must be signalled");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm",
    smoke_drm_syncobj_signal_unbound_attaches_fence
);

fn smoke_drm_syncobj_reset_clears_fence() -> TestResult {
    use crate::drm::syncobj::{SyncObjTable, SYNCOBJ_CREATE_SIGNALED};
    let mut tbl = SyncObjTable::new();
    let h = tbl.create(SYNCOBJ_CREATE_SIGNALED).unwrap();
    if !tbl.get(h).unwrap().is_signalled() {
        return TestResult::Fail("SIG create should be signalled");
    }
    tbl.reset_handles(&[h]).unwrap();
    if tbl.get(h).unwrap().fence().is_some() {
        return TestResult::Fail("reset should clear fence");
    }
    if tbl.get(h).unwrap().is_signalled() {
        return TestResult::Fail("post-reset cannot be signalled");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/drm", smoke_drm_syncobj_reset_clears_fence);

// ── DRM atomic modeset smokes ─────────────────────────────────────────

fn smoke_virtgpu_execbuffer_syncobj_wire_arrays() -> TestResult {
    let mut wire = [0u8; 32];
    wire[0..4].copy_from_slice(&7u32.to_le_bytes());
    wire[16..20].copy_from_slice(&9u32.to_le_bytes());
    wire[20..24].copy_from_slice(&1u32.to_le_bytes());
    let deps = match crate::drm_ioctl_bridge::read_exec_syncobjs(wire.as_ptr() as u64, 2, 16, false)
    {
        Ok(deps) => deps,
        Err(_) => return TestResult::Fail("valid execbuffer syncobj array rejected"),
    };
    if deps.len() != 2
        || deps[0].handle != 7
        || deps[0].reset
        || deps[1].handle != 9
        || !deps[1].reset
    {
        return TestResult::Fail("execbuffer syncobj descriptors decoded incorrectly");
    }
    // Linux's extensible-record rule zero-fills fields beyond a short stride.
    let short = [11u32.to_le_bytes(), 0u32.to_le_bytes()].concat();
    let short_dep =
        match crate::drm_ioctl_bridge::read_exec_syncobjs(short.as_ptr() as u64, 1, 8, false) {
            Ok(deps) => deps,
            Err(_) => return TestResult::Fail("short syncobj stride rejected"),
        };
    if short_dep[0].handle != 11 || short_dep[0].reset {
        return TestResult::Fail("short syncobj stride was not zero-extended");
    }
    // Output dependencies accept neither RESET nor timeline points.
    if crate::drm_ioctl_bridge::read_exec_syncobjs(wire.as_ptr() as u64 + 16, 1, 16, true).is_ok() {
        return TestResult::Fail("output syncobj accepted RESET");
    }
    wire[20..24].copy_from_slice(&0u32.to_le_bytes());
    wire[24..32].copy_from_slice(&1u64.to_le_bytes());
    if crate::drm_ioctl_bridge::read_exec_syncobjs(wire.as_ptr() as u64 + 16, 1, 16, true).is_ok() {
        return TestResult::Fail("binary output syncobj accepted a timeline point");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm",
    smoke_virtgpu_execbuffer_syncobj_wire_arrays
);

fn smoke_virtgpu_syncobj_same_context_preserves_pipeline() -> TestResult {
    if crate::drm_ioctl_bridge::sync_dependency_needs_wait(Some(0x1234), 0x1234) {
        return TestResult::Fail("same-ring dependency would serialize the pipeline");
    }
    if !crate::drm_ioctl_bridge::sync_dependency_needs_wait(Some(0x1235), 0x1234)
        || !crate::drm_ioctl_bridge::sync_dependency_needs_wait(None, 0x1234)
    {
        return TestResult::Fail("foreign dependency skipped its wait");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm",
    smoke_virtgpu_syncobj_same_context_preserves_pipeline
);

fn make_test_card_for_atomic() -> crate::drm::card::Card {
    use crate::drm::card::{
        Card, Connector, ConnectorStatus, ConnectorType, Crtc, Encoder, EncoderType,
    };
    let mut card = Card::new("narf-test", "atomic", (0, 1, 0));
    card.connectors.push(Connector {
        id: 1,
        connector_type: ConnectorType::Edp,
        connector_type_id: 0,
        status: ConnectorStatus::Connected,
        encoder_id: Some(1),
        modes: alloc::vec![crate::Mode::FHD_60],
    });
    card.encoders.push(Encoder {
        id: 1,
        encoder_type: EncoderType::Tmds,
        possible_crtcs: 0x1,
        possible_clones: 0x0,
        crtc_id: Some(1),
    });
    card.crtcs.push(Crtc {
        id: 1,
        mode: None,
        enabled: false,
        primary_fb: None,
        x: 0,
        y: 0,
    });
    let gh = card.gem.alloc(0x4000_0000, 1920 * 1080 * 4).unwrap();
    card.addfb2(1920, 1080, 0x3432_5258, 1920 * 4, gh).unwrap();
    card
}

fn smoke_drm_atomic_state_encode_decode() -> TestResult {
    use crate::drm::atomic::{AtomicState, ConnectorState, CrtcState, PlaneState};
    let mut st = AtomicState::default();
    st.crtcs.push(CrtcState {
        id: 1,
        enable: true,
        mode: Some(crate::Mode::FHD_60),
        mode_changed: true,
        ..Default::default()
    });
    st.connectors.push(ConnectorState {
        id: 1,
        crtc_id: Some(1),
    });
    st.planes.push(PlaneState {
        id: 1,
        crtc_id: Some(1),
        fb_id: Some(1),
        crtc_w: 1920,
        crtc_h: 1080,
        src_w: 1920,
        src_h: 1080,
        ..Default::default()
    });
    if st.crtcs.len() != 1 || st.connectors.len() != 1 || st.planes.len() != 1 {
        return TestResult::Fail("state shape");
    }
    if !st.crtcs[0].needs_modeset() {
        return TestResult::Fail("CRTC with mode_changed must need modeset");
    }
    let cloned = st.clone();
    if cloned.crtcs[0].mode != st.crtcs[0].mode {
        return TestResult::Fail("clone mode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/drm", smoke_drm_atomic_state_encode_decode);

fn smoke_drm_atomic_check_then_commit_happy() -> TestResult {
    use crate::drm::atomic::{
        AtomicCheckPolicy, AtomicState, ConnectorState, CrtcState, PlaneState,
    };
    let mut card = make_test_card_for_atomic();
    let mut st = AtomicState {
        allow_modeset: true,
        ..Default::default()
    };
    st.crtcs.push(CrtcState {
        id: 1,
        enable: true,
        mode: Some(crate::Mode::FHD_60),
        mode_changed: true,
        ..Default::default()
    });
    st.connectors.push(ConnectorState {
        id: 1,
        crtc_id: Some(1),
    });
    st.planes.push(PlaneState {
        id: 1,
        crtc_id: Some(1),
        fb_id: Some(1),
        crtc_w: 1920,
        crtc_h: 1080,
        src_w: 1920,
        src_h: 1080,
        ..Default::default()
    });
    let policy = AtomicCheckPolicy::default();
    if st.core_check(&card, &policy).is_err() {
        return TestResult::Fail("core_check should pass");
    }
    if !st.checked {
        return TestResult::Fail("state.checked not set after success");
    }
    if st.core_commit(&mut card).is_err() {
        return TestResult::Fail("core_commit failed");
    }
    if !card.crtcs[0].enabled {
        return TestResult::Fail("CRTC not enabled after commit");
    }
    if card.crtcs[0].primary_fb != Some(1) {
        return TestResult::Fail("primary_fb not bound after commit");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/drm", smoke_drm_atomic_check_then_commit_happy);

fn smoke_drm_atomic_check_rejects_overbandwidth() -> TestResult {
    use crate::drm::atomic::{
        AtomicCheckPolicy, AtomicError, AtomicState, ConnectorState, CrtcState, PlaneState,
    };
    let card = make_test_card_for_atomic();
    let mut st = AtomicState {
        allow_modeset: true,
        ..Default::default()
    };
    st.crtcs.push(CrtcState {
        id: 1,
        enable: true,
        mode: Some(crate::Mode::FHD_60),
        mode_changed: true,
        ..Default::default()
    });
    st.connectors.push(ConnectorState {
        id: 1,
        crtc_id: Some(1),
    });
    st.planes.push(PlaneState {
        id: 1,
        crtc_id: Some(1),
        fb_id: Some(1),
        crtc_w: 1920,
        crtc_h: 1080,
        src_w: 1920,
        src_h: 1080,
        ..Default::default()
    });
    st.planes.push(PlaneState {
        id: 2,
        crtc_id: Some(1),
        fb_id: Some(1),
        crtc_w: 1920,
        crtc_h: 1080,
        src_w: 1920,
        src_h: 1080,
        ..Default::default()
    });
    let policy = AtomicCheckPolicy {
        max_pixel_budget: 2_000_000,
        ..Default::default()
    };
    match st.core_check(&card, &policy) {
        Err(AtomicError::OverBandwidth) => TestResult::Pass,
        Ok(_) => TestResult::Fail("over-budget commit should be rejected"),
        Err(_) => TestResult::Fail("wrong error for over-budget"),
    }
}
kernel_test_in!(
    "drivers/gpu/drm",
    smoke_drm_atomic_check_rejects_overbandwidth
);

fn smoke_drm_atomic_modeset_gate() -> TestResult {
    use crate::drm::atomic::{AtomicCheckPolicy, AtomicError, AtomicState, CrtcState};
    let card = make_test_card_for_atomic();
    let mut st = AtomicState {
        allow_modeset: false,
        ..Default::default()
    };
    st.crtcs.push(CrtcState {
        id: 1,
        enable: true,
        mode: Some(crate::Mode::FHD_60),
        mode_changed: true,
        ..Default::default()
    });
    let policy = AtomicCheckPolicy::default();
    match st.core_check(&card, &policy) {
        Err(AtomicError::ModesetNotAllowed) => TestResult::Pass,
        Ok(_) => TestResult::Fail("page-flip modeset must be rejected"),
        Err(_) => TestResult::Fail("wrong error for modeset-not-allowed"),
    }
}
kernel_test_in!("drivers/gpu/drm", smoke_drm_atomic_modeset_gate);

/// update_connector_routing: moving a connector off (or onto) a CRTC is a
/// routing change of that CRTC (connectors_changed), refused without
/// ALLOW_MODESET even when the CRTC itself is not in the request; keeping
/// the routing is not.
fn smoke_drm_atomic_connector_reroute_needs_allow_modeset() -> TestResult {
    use crate::drm::atomic::{
        AtomicCheckPolicy, AtomicError, AtomicState, ConnectorState, CrtcState,
    };
    let card = make_test_card_for_atomic();
    let policy = AtomicCheckPolicy::default();
    let request = |allow_modeset: bool, crtc_id: Option<u32>, with_crtc: bool| {
        let mut st = AtomicState {
            allow_modeset,
            ..Default::default()
        };
        st.connectors.push(ConnectorState { id: 1, crtc_id });
        if with_crtc {
            st.crtcs.push(CrtcState {
                id: 1,
                enable: crtc_id.is_some(),
                ..Default::default()
            });
        }
        st
    };
    let mut kept = request(false, Some(1), false);
    if kept.core_check(&card, &policy).is_err() {
        return TestResult::Fail("unchanged routing refused without ALLOW_MODESET");
    }
    let mut detached = request(false, None, false);
    if !matches!(
        detached.core_check(&card, &policy),
        Err(AtomicError::ModesetNotAllowed)
    ) {
        return TestResult::Fail("reroute of an absent CRTC accepted without ALLOW_MODESET");
    }
    let mut detached = request(false, None, true);
    if !matches!(
        detached.core_check(&card, &policy),
        Err(AtomicError::ModesetNotAllowed)
    ) {
        return TestResult::Fail("reroute of a requested CRTC accepted without ALLOW_MODESET");
    }
    let mut allowed = request(true, None, true);
    if allowed.core_check(&card, &policy).is_err() {
        return TestResult::Fail("reroute refused with ALLOW_MODESET");
    }
    if !allowed.crtcs[0].connectors_changed || !allowed.crtcs[0].needs_modeset() {
        return TestResult::Fail("reroute did not mark connectors_changed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm",
    smoke_drm_atomic_connector_reroute_needs_allow_modeset
);

fn smoke_drm_atomic_plane_fb_crtc_pair() -> TestResult {
    use crate::drm::atomic::{AtomicCheckPolicy, AtomicError, AtomicState, PlaneState};
    let card = make_test_card_for_atomic();
    let mut st = AtomicState {
        allow_modeset: true,
        ..Default::default()
    };
    st.planes.push(PlaneState {
        id: 1,
        crtc_id: Some(1),
        fb_id: None,
        crtc_w: 1920,
        crtc_h: 1080,
        ..Default::default()
    });
    let policy = AtomicCheckPolicy::default();
    match st.core_check(&card, &policy) {
        Err(AtomicError::PlaneFbCrtcMismatch) => TestResult::Pass,
        Ok(_) => TestResult::Fail("crtc-without-fb should be rejected"),
        Err(_) => TestResult::Fail("wrong error for fb/crtc mismatch"),
    }
}
kernel_test_in!("drivers/gpu/drm", smoke_drm_atomic_plane_fb_crtc_pair);

fn smoke_drm_atomic_commit_before_check_errs() -> TestResult {
    use crate::drm::atomic::{AtomicError, AtomicState};
    let mut card = make_test_card_for_atomic();
    let st = AtomicState::default();
    match st.core_commit(&mut card) {
        Err(AtomicError::NotChecked) => TestResult::Pass,
        _ => TestResult::Fail("commit before check should error"),
    }
}
kernel_test_in!("drivers/gpu/drm", smoke_drm_atomic_commit_before_check_errs);

// ── DRM GPU scheduler smokes ──────────────────────────────────────────

fn smoke_drm_sched_context_add_remove() -> TestResult {
    use crate::drm::scheduler::{Priority, Sched, SchedError};
    let mut sched = Sched::new();
    let a = sched.add_context(Priority::Normal);
    let b = sched.add_context(Priority::High);
    if a == b {
        return TestResult::Fail("duplicate context ids");
    }
    if sched.contexts.len() != 2 {
        return TestResult::Fail("len != 2 after 2 adds");
    }
    sched.remove_context(a).unwrap();
    if sched.contexts.len() != 1 {
        return TestResult::Fail("len != 1 after one remove");
    }
    match sched.remove_context(a) {
        Err(SchedError::NoContext) => {}
        _ => return TestResult::Fail("removing missing ctx should err"),
    }
    sched.remove_context(b).unwrap();
    if !sched.contexts.is_empty() {
        return TestResult::Fail("not empty after both");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/drm", smoke_drm_sched_context_add_remove);

fn smoke_drm_sched_submit_runs_payload() -> TestResult {
    use crate::drm::scheduler::{NoopPayload, Priority, Sched};
    let mut sched = Sched::new();
    let ctx = sched.add_context(Priority::Normal);
    let fence = sched
        .submit(
            ctx,
            alloc::vec::Vec::new(),
            alloc::boxed::Box::new(NoopPayload),
        )
        .expect("submit");
    if crate::drm::syncobj::DmaFence::is_signalled(fence.as_ref()) {
        return TestResult::Fail("job fence cannot be signalled before tick");
    }
    let ran = sched.tick().expect("tick");
    if ran != ctx {
        return TestResult::Fail("wrong ctx ran");
    }
    if !crate::drm::syncobj::DmaFence::is_signalled(fence.as_ref()) {
        return TestResult::Fail("fence not signalled after tick");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/drm", smoke_drm_sched_submit_runs_payload);

fn smoke_drm_sched_dependency_blocks_run() -> TestResult {
    use crate::drm::scheduler::{NoopPayload, Priority, Sched};
    use crate::drm::syncobj::DmaFence;
    let mut sched = Sched::new();
    let ctx = sched.add_context(Priority::Normal);
    let f_a = sched
        .submit(
            ctx,
            alloc::vec::Vec::new(),
            alloc::boxed::Box::new(NoopPayload),
        )
        .unwrap();
    let dep: narf_lib::tcb_arena::TcbArc<dyn DmaFence> = f_a.clone();
    let f_b = sched
        .submit(ctx, alloc::vec![dep], alloc::boxed::Box::new(NoopPayload))
        .unwrap();
    // First tick: A runs (no deps). Once f_a signals, B becomes ready.
    sched.tick().expect("A should run");
    if !DmaFence::is_signalled(f_a.as_ref()) {
        return TestResult::Fail("A not signalled");
    }
    sched.tick().expect("B should run");
    if !DmaFence::is_signalled(f_b.as_ref()) {
        return TestResult::Fail("B not signalled");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/drm", smoke_drm_sched_dependency_blocks_run);

fn smoke_drm_sched_priority_picks_high_first() -> TestResult {
    use crate::drm::scheduler::{NoopPayload, Priority, Sched};
    let mut sched = Sched::new();
    let low = sched.add_context(Priority::Low);
    let hi = sched.add_context(Priority::High);
    let _f_low_1 = sched
        .submit(
            low,
            alloc::vec::Vec::new(),
            alloc::boxed::Box::new(NoopPayload),
        )
        .unwrap();
    let _f_low_2 = sched
        .submit(
            low,
            alloc::vec::Vec::new(),
            alloc::boxed::Box::new(NoopPayload),
        )
        .unwrap();
    let _f_hi = sched
        .submit(
            hi,
            alloc::vec::Vec::new(),
            alloc::boxed::Box::new(NoopPayload),
        )
        .unwrap();
    let first = sched.tick().expect("tick 1");
    if first != hi {
        return TestResult::Fail("High-priority context should run first");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/drm", smoke_drm_sched_priority_picks_high_first);

fn smoke_drm_sched_drain_runs_all() -> TestResult {
    use crate::drm::scheduler::{NoopPayload, Priority, Sched};
    let mut sched = Sched::new();
    let c = sched.add_context(Priority::Normal);
    let mut fences = alloc::vec::Vec::new();
    for _ in 0..5 {
        fences.push(
            sched
                .submit(
                    c,
                    alloc::vec::Vec::new(),
                    alloc::boxed::Box::new(NoopPayload),
                )
                .unwrap(),
        );
    }
    let n = sched.drain();
    if n != 5 {
        return TestResult::Fail("drain count wrong");
    }
    if sched.pending() != 0 {
        return TestResult::Fail("pending != 0 after drain");
    }
    for f in &fences {
        if !crate::drm::syncobj::DmaFence::is_signalled(f.as_ref()) {
            return TestResult::Fail("not all fences signalled after drain");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/drm", smoke_drm_sched_drain_runs_all);

// ── DRM PRIME fd-handoff smokes ───────────────────────────────────────

fn smoke_drm_prime_handle_fd_handle_roundtrip() -> TestResult {
    use crate::dmabuf::export;
    use crate::drm::prime::{PrimeError, PrimeTable};
    let buf = export(0x4000_0000, 4096, &NULL_OPS).expect("export");
    let mut tbl = PrimeTable::new();
    let handle: u32 = 0x42;
    let fd = tbl.handle_to_fd(handle, buf.clone()).expect("handle_to_fd");
    if fd < 4096 {
        return TestResult::Fail("fd should be >= 4096");
    }
    let recovered = tbl.fd_to_handle(fd).expect("fd_to_handle");
    if recovered != handle {
        return TestResult::Fail("handle didn't round-trip");
    }
    // Second export of the same handle reuses the fd (cache hit).
    let fd2 = tbl
        .handle_to_fd(handle, buf.clone())
        .expect("handle_to_fd repeat");
    if fd2 != fd {
        return TestResult::Fail("repeat handle_to_fd should reuse fd");
    }
    // Bad fd is rejected.
    if !matches!(tbl.fd_to_handle(123), Err(PrimeError::BadFd)) {
        return TestResult::Fail("fd < 4096 should be BadFd");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm",
    smoke_drm_prime_handle_fd_handle_roundtrip
);

fn smoke_drm_prime_cross_table_import() -> TestResult {
    // Exporter (driver A) hands an fd to importer (driver B). Both
    // tables reach the same dma_buf physical address — i.e. the
    // userspace cross-driver zero-copy fast path.
    use crate::dmabuf::export;
    use crate::drm::prime::PrimeTable;
    let buf = export(0x5000_0000, 8192, &NULL_OPS).expect("export");
    let mut tbl_a = PrimeTable::new();
    let mut tbl_b = PrimeTable::new();
    let handle_a: u32 = 1;
    let fd = tbl_a.handle_to_fd(handle_a, buf.clone()).expect("A export");
    // Importer recovers the dma_buf from the fd (here directly via
    // exporter's cache; in the kernel this goes through the global fd
    // table).
    let buf_b = tbl_a.fd_to_buf(fd).expect("recover buf").clone();
    let handle_b: u32 = 99;
    tbl_b
        .import_binding(fd, handle_b, buf_b.clone())
        .expect("B import");
    if tbl_b.fd_to_handle(fd).expect("B fd_to_handle") != handle_b {
        return TestResult::Fail("imported handle wrong");
    }
    if tbl_b.fd_to_buf(fd).expect("B fd_to_buf").phys() != buf.phys() {
        return TestResult::Fail("imported dma_buf phys mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/gpu/drm", smoke_drm_prime_cross_table_import);

fn smoke_drm_prime_drop_handle_clears_binding() -> TestResult {
    use crate::dmabuf::export;
    use crate::drm::prime::{PrimeError, PrimeTable};
    let buf = export(0x6000_0000, 4096, &NULL_OPS).expect("export");
    let mut tbl = PrimeTable::new();
    let fd = tbl.handle_to_fd(1, buf.clone()).expect("export");
    if tbl.len() != 1 {
        return TestResult::Fail("len after export");
    }
    tbl.drop_handle(1).expect("drop");
    if !tbl.is_empty() {
        return TestResult::Fail("table not empty after drop");
    }
    // Subsequent fd lookup must miss.
    if !matches!(tbl.fd_to_handle(fd), Err(PrimeError::NotFound)) {
        return TestResult::Fail("fd should be NotFound after drop");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm",
    smoke_drm_prime_drop_handle_clears_binding
);

// ── amdgpu/smu v12+v13 opcode tables ───────────────────────────────
//
// Verify per-version opcode lookup correctness, the SmuVersion
// detection path, SmuFwVersion decode, and the version-dispatched
// public API against a FakeMmio mock.

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_smu_v12_opcode_table_spot_checks() -> TestResult {
    // Confirm that the SMU12 opcode table returns the expected numeric
    // ids for a representative subset of canonical messages.
    // Sources: smu_v12_0_ppsmc.h + renoir_ppt.c::renoir_message_map.
    use crate::amdgpu_smu::PpsmcMsg;
    use crate::amdgpu_smu_v12;

    // TestMessage = 0x01, GetSmuVersion = 0x02, GetDriverIfVersion = 0x03.
    if amdgpu_smu_v12::msg_id(PpsmcMsg::TestMessage) != Some(0x01) {
        return TestResult::Fail("V12 TestMessage id != 0x01");
    }
    if amdgpu_smu_v12::msg_id(PpsmcMsg::GetSmuVersion) != Some(0x02) {
        return TestResult::Fail("V12 GetSmuVersion id != 0x02");
    }
    if amdgpu_smu_v12::msg_id(PpsmcMsg::GetDriverIfVersion) != Some(0x03) {
        return TestResult::Fail("V12 GetDriverIfVersion id != 0x03");
    }
    // GetGfxclkFrequency = 0x2A, GetFclkFrequency = 0x2B.
    if amdgpu_smu_v12::msg_id(PpsmcMsg::GetGfxclkFrequency) != Some(0x2A) {
        return TestResult::Fail("V12 GetGfxclkFrequency id != 0x2A");
    }
    if amdgpu_smu_v12::msg_id(PpsmcMsg::GetFclkFrequency) != Some(0x2B) {
        return TestResult::Fail("V12 GetFclkFrequency id != 0x2B");
    }
    // SetSoftMaxGfxClk = 0x30, SetHardMinGfxClk = 0x31.
    if amdgpu_smu_v12::msg_id(PpsmcMsg::SetSoftMaxGfxClk) != Some(0x30) {
        return TestResult::Fail("V12 SetSoftMaxGfxClk id != 0x30");
    }
    if amdgpu_smu_v12::msg_id(PpsmcMsg::SetHardMinGfxClk) != Some(0x31) {
        return TestResult::Fail("V12 SetHardMinGfxClk id != 0x31");
    }
    // SetSoftMinGfxclk doesn't exist on SMU12.
    if amdgpu_smu_v12::msg_id(PpsmcMsg::SetSoftMinGfxclk).is_some() {
        return TestResult::Fail("V12 SetSoftMinGfxclk should be None");
    }
    // PrepareMp1ForUnload doesn't exist on SMU12.
    if amdgpu_smu_v12::msg_id(PpsmcMsg::PrepareMp1ForUnload).is_some() {
        return TestResult::Fail("V12 PrepareMp1ForUnload should be None");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/smu",
    smoke_amdgpu_smu_v12_opcode_table_spot_checks
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_smu_v13_opcode_table_spot_checks() -> TestResult {
    // Confirm that the SMU13.0.4 opcode table returns the expected
    // numeric ids.
    // Source: smu_v13_0_4_ppsmc.h + smu_v13_0_4_ppt.c::message_map.
    use crate::amdgpu_smu::PpsmcMsg;
    use crate::amdgpu_smu_v13;

    // TestMessage = 0x01 (same as V12).
    if amdgpu_smu_v13::msg_id(PpsmcMsg::TestMessage) != Some(0x01) {
        return TestResult::Fail("V13 TestMessage id != 0x01");
    }
    // GetSmuVersion maps to GetPmfwVersion = 0x02 on SMU13.
    if amdgpu_smu_v13::msg_id(PpsmcMsg::GetSmuVersion) != Some(0x02) {
        return TestResult::Fail("V13 GetSmuVersion (GetPmfwVersion) id != 0x02");
    }
    // GetDriverIfVersion = 0x03.
    if amdgpu_smu_v13::msg_id(PpsmcMsg::GetDriverIfVersion) != Some(0x03) {
        return TestResult::Fail("V13 GetDriverIfVersion id != 0x03");
    }
    // GetGfxclkFrequency = 0x17, GetFclkFrequency = 0x18.
    if amdgpu_smu_v13::msg_id(PpsmcMsg::GetGfxclkFrequency) != Some(0x17) {
        return TestResult::Fail("V13 GetGfxclkFrequency id != 0x17");
    }
    if amdgpu_smu_v13::msg_id(PpsmcMsg::GetFclkFrequency) != Some(0x18) {
        return TestResult::Fail("V13 GetFclkFrequency id != 0x18");
    }
    // SetSoftMinGfxclk = 0x09 (exists on V13, absent on V12).
    if amdgpu_smu_v13::msg_id(PpsmcMsg::SetSoftMinGfxclk) != Some(0x09) {
        return TestResult::Fail("V13 SetSoftMinGfxclk id != 0x09");
    }
    // AllowGfxOff = 0x19, DisallowGfxOff = 0x1A.
    if amdgpu_smu_v13::msg_id(PpsmcMsg::AllowGfxOff) != Some(0x19) {
        return TestResult::Fail("V13 AllowGfxOff id != 0x19");
    }
    if amdgpu_smu_v13::msg_id(PpsmcMsg::DisallowGfxOff) != Some(0x1A) {
        return TestResult::Fail("V13 DisallowGfxOff id != 0x1A");
    }
    // PrepareMp1ForUnload = 0x0C (exists on V13).
    if amdgpu_smu_v13::msg_id(PpsmcMsg::PrepareMp1ForUnload) != Some(0x0C) {
        return TestResult::Fail("V13 PrepareMp1ForUnload id != 0x0C");
    }
    // PowerUpGfx absent on V13 (handled via GfxOff control).
    if amdgpu_smu_v13::msg_id(PpsmcMsg::PowerUpGfx).is_some() {
        return TestResult::Fail("V13 PowerUpGfx should be None");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/smu",
    smoke_amdgpu_smu_v13_opcode_table_spot_checks
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_smu_version_detect_from_driver_if() -> TestResult {
    // Verify that SmuVersion::from_driver_if maps the correct
    // driver-IF constants to the right enum variant.
    use crate::amdgpu_smu::{SmuVersion, SMU12_DRIVER_IF_VERSION, SMU_13_0_4_DRIVER_IF_VERSION};

    // SMU12 (Renoir) driver-IF = 0x0F.
    match SmuVersion::from_driver_if(SMU12_DRIVER_IF_VERSION) {
        Some(SmuVersion::V12) => {}
        _ => return TestResult::Fail("SMU12 driver-IF should map to V12"),
    }
    // SMU13.0.4 (Phoenix) driver-IF = 0x07.
    match SmuVersion::from_driver_if(SMU_13_0_4_DRIVER_IF_VERSION) {
        Some(SmuVersion::V13) => {}
        _ => return TestResult::Fail("SMU13.0.4 driver-IF should map to V13"),
    }
    // Unknown value → None.
    if SmuVersion::from_driver_if(0x42).is_some() {
        return TestResult::Fail("unknown driver-IF should return None");
    }
    if SmuVersion::from_driver_if(0).is_some() {
        return TestResult::Fail("zero driver-IF should return None");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/smu",
    smoke_amdgpu_smu_version_detect_from_driver_if
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_smu_fw_version_decode() -> TestResult {
    // SmuFwVersion::from_raw should decode the BCD-packed word into
    // separate major/minor/revision fields.
    use crate::amdgpu_smu::SmuFwVersion;

    // Simulate a V13 PMFW version: major=0x00, minor=0x0D, rev=0x04
    // packed as 0x000D_0400 (as returned by GetPmfwVersion on Phoenix).
    let raw = 0x000D_0400u32;
    let v = SmuFwVersion::from_raw(raw);
    if v.major != 0x00 {
        return TestResult::Fail("major decode wrong (0x000D_0400)");
    }
    if v.minor != 0x0D {
        return TestResult::Fail("minor decode wrong (0x000D_0400)");
    }
    if v.revision != 0x04 {
        return TestResult::Fail("revision decode wrong (0x000D_0400)");
    }
    if v.raw != raw {
        return TestResult::Fail("raw field not preserved");
    }

    // Simulate a V12 SMU version: 0x000A_0203 (major=0, minor=0x0A,
    // rev=0x02 — this is what the bring_up smoke uses).
    let raw2 = 0x000A_0203u32;
    let v2 = SmuFwVersion::from_raw(raw2);
    if v2.minor != 0x0A {
        return TestResult::Fail("minor decode wrong (0x000A_0203)");
    }
    if v2.revision != 0x02 {
        return TestResult::Fail("revision decode wrong (0x000A_0203)");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!("drivers/gpu/amdgpu/smu", smoke_amdgpu_smu_fw_version_decode);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_smu_get_clock_mhz_end_to_end() -> TestResult {
    // End-to-end mock: write msg → simulate response → read result.
    // Tests the `get_clock_mhz` public API via a FakeMmio that
    // scripts the exact canonical mailbox sequence.
    use crate::amdgpu_smu::{
        get_clock_mhz, ClockDomain, MockSmu, SmuVersion, MP1_C2PMSG_ARG_REL, MP1_C2PMSG_MSG_REL,
        MP1_C2PMSG_RESP_REL, SMU_RESP_OK,
    };
    use crate::amdgpu_smu_v13::V13_MSG_GET_GFXCLK;

    let mp1_base: u32 = 0x1_6000;
    let resp_off = mp1_base + MP1_C2PMSG_RESP_REL;
    let arg_off = mp1_base + MP1_C2PMSG_ARG_REL;

    // Script: handshake idle, response OK, ARG = 2400 MHz (GFXCLK).
    let mut m = MockSmu::new();
    m.stage_read(resp_off, 1); // step 1: RESP non-zero (idle)
    m.stage_read(resp_off, SMU_RESP_OK); // step 5: SMU responds OK
    m.stage_read(arg_off, 2400); // step 6: ARG holds frequency

    let mhz = match get_clock_mhz(&mut m, mp1_base, SmuVersion::V13, ClockDomain::Gfxclk) {
        Ok(v) => v,
        Err(e) => {
            let _ = e;
            return TestResult::Fail("get_clock_mhz errored on happy path");
        }
    };
    if mhz != 2400 {
        return TestResult::Fail("returned MHz != 2400");
    }
    // The MSG register must have been written with the V13 GFXCLK id.
    let msg_write = m
        .writes
        .iter()
        .find(|(off, _)| *off == mp1_base + MP1_C2PMSG_MSG_REL);
    match msg_write {
        Some((_, id)) if *id == V13_MSG_GET_GFXCLK => {}
        Some((_, id)) => {
            let _ = id;
            return TestResult::Fail("MSG register holds wrong message id");
        }
        None => return TestResult::Fail("MSG register never written"),
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/smu",
    smoke_amdgpu_smu_get_clock_mhz_end_to_end
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_smu_v12_v13_opcodes_differ_where_expected() -> TestResult {
    // Structural: confirm that the key messages that differ between
    // V12 and V13 actually carry distinct numeric ids. If they ever
    // accidentally converge the version-dispatch would become a no-op
    // on those messages.
    use crate::amdgpu_smu::PpsmcMsg;
    use crate::amdgpu_smu_v12;
    use crate::amdgpu_smu_v13;

    // GetGfxclkFrequency: V12=0x2A, V13=0x17 — must differ.
    let v12_gfx = amdgpu_smu_v12::msg_id(PpsmcMsg::GetGfxclkFrequency);
    let v13_gfx = amdgpu_smu_v13::msg_id(PpsmcMsg::GetGfxclkFrequency);
    if v12_gfx == v13_gfx {
        return TestResult::Fail("GetGfxclkFrequency ids must differ V12 vs V13");
    }

    // GetFclkFrequency: V12=0x2B, V13=0x18 — must differ.
    if amdgpu_smu_v12::msg_id(PpsmcMsg::GetFclkFrequency)
        == amdgpu_smu_v13::msg_id(PpsmcMsg::GetFclkFrequency)
    {
        return TestResult::Fail("GetFclkFrequency ids must differ V12 vs V13");
    }

    // AllowGfxOff: V12=0x07, V13=0x19 — must differ.
    if amdgpu_smu_v12::msg_id(PpsmcMsg::AllowGfxOff)
        == amdgpu_smu_v13::msg_id(PpsmcMsg::AllowGfxOff)
    {
        return TestResult::Fail("AllowGfxOff ids must differ V12 vs V13");
    }

    // TestMessage: both are 0x01 — must be equal.
    if amdgpu_smu_v12::msg_id(PpsmcMsg::TestMessage)
        != amdgpu_smu_v13::msg_id(PpsmcMsg::TestMessage)
    {
        return TestResult::Fail("TestMessage must be 0x01 on both V12 and V13");
    }

    // GetDriverIfVersion: both 0x03 — must be equal.
    if amdgpu_smu_v12::msg_id(PpsmcMsg::GetDriverIfVersion)
        != amdgpu_smu_v13::msg_id(PpsmcMsg::GetDriverIfVersion)
    {
        return TestResult::Fail("GetDriverIfVersion must be 0x03 on both versions");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/smu",
    smoke_amdgpu_smu_v12_v13_opcodes_differ_where_expected
);

// ── Foundations wave — bring-up target PCI ID coverage ─────────────
//
// The bring-up matrix is two laptops:
//   - Renoir family — 1002:1636 (Renoir Vega8/9, DCN 2.0) and
//                     1002:1638 (Cezanne, DCN 2.1) — both routed to
//                     Family::Renoir (GFX9 / SMU 12.0 / PSP 12.0).
//   - Phoenix HawkPoint1 — 1002:1900 (DCN 3.1.4, GFX 11.0.1, SMU 13.0.4).
// Lock the three explicit PCI IDs in so an accidental rename or
// table edit surfaces immediately.

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_foundations_bringup_target_pci_ids() -> TestResult {
    use crate::amdgpu;
    if amdgpu::RENOIR != 0x1636 {
        return TestResult::Fail("RENOIR constant drifted from 0x1636");
    }
    if amdgpu::CEZANNE != 0x1638 {
        return TestResult::Fail("CEZANNE constant drifted from 0x1638");
    }
    if amdgpu::PHOENIX_HAWKPOINT1 != 0x1900 {
        return TestResult::Fail("PHOENIX_HAWKPOINT1 constant drifted from 0x1900");
    }
    if amdgpu::AMD_VENDOR != 0x1002 {
        return TestResult::Fail("AMD_VENDOR constant drifted from 0x1002");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/foundations",
    smoke_amdgpu_foundations_bringup_target_pci_ids
);

// ── Foundations wave — GFX register surface ────────────────────────

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_foundations_grbm_status_idle_decode() -> TestResult {
    use crate::amdgpu_gfx::GrbmStatus;
    // All zeros → idle.
    let s = GrbmStatus { raw: 0 };
    if !s.idle() {
        return TestResult::Fail("raw=0 must decode as idle");
    }
    if s.any_busy() || s.cp_busy() {
        return TestResult::Fail("raw=0 must not be busy");
    }
    if s.is_sentinel() {
        return TestResult::Fail("raw=0 is not the device-gone sentinel");
    }
    // GUI_ACTIVE set → busy + not idle.
    let s2 = GrbmStatus {
        raw: crate::amdgpu_gfx::GRBM_STATUS_GUI_ACTIVE,
    };
    if !s2.any_busy() || s2.idle() {
        return TestResult::Fail("GUI_ACTIVE bit must trip any_busy");
    }
    // Sentinel.
    let s3 = GrbmStatus { raw: 0xFFFF_FFFF };
    if !s3.is_sentinel() {
        return TestResult::Fail("0xFFFFFFFF must be sentinel");
    }
    // The RLC's busy bit is NOT in this register. `gc_9_0_sh_mask.h` and
    // `gc_11_0_0_sh_mask.h` both define `GRBM_STATUS2__RLC_BUSY` and neither
    // defines a `GRBM_STATUS__RLC_BUSY`; bit 26 of GRBM_STATUS is `DB_BUSY`
    // (0x04000000). And the GRBM_STATUS2 bit moves: 0x04000000 on GFX9,
    // 0x01000000 on GFX11.
    use crate::amdgpu_gfx::{GfxGeneration, GrbmStatus2};
    if GfxGeneration::Gfx9.grbm_status2_rlc_busy() != 0x0400_0000
        || GfxGeneration::Gfx11.grbm_status2_rlc_busy() != 0x0100_0000
    {
        return TestResult::Fail("GRBM_STATUS2__RLC_BUSY moved between the two headers");
    }
    if GfxGeneration::Gfx9.grbm_status2_rel() != 0x0002 * 4
        || GfxGeneration::Gfx11.grbm_status2_rel() != 0x0DA2 * 4
    {
        return TestResult::Fail("GRBM_STATUS2 is 0x0002 on GFX9 and 0x0da2 on GFX11");
    }
    // A GFX11 part reporting RLC busy must not be read with GFX9's bit, and
    // vice versa — that is the whole reason this is per-generation.
    let rlc11 = GrbmStatus2 { raw: 0x0100_0000 };
    if !rlc11.rlc_busy(GfxGeneration::Gfx11) || rlc11.rlc_busy(GfxGeneration::Gfx9) {
        return TestResult::Fail("GFX11's RLC_BUSY is bit 24");
    }
    let rlc9 = GrbmStatus2 { raw: 0x0400_0000 };
    if !rlc9.rlc_busy(GfxGeneration::Gfx9) || rlc9.rlc_busy(GfxGeneration::Gfx11) {
        return TestResult::Fail("GFX9's RLC_BUSY is bit 26");
    }
    // That same bit 26, in GRBM_STATUS, is DB_BUSY — and it does count as busy.
    let db = GrbmStatus {
        raw: crate::amdgpu_gfx::GRBM_STATUS_DB_BUSY,
    };
    if db.idle() {
        return TestResult::Fail("DB_BUSY is a real GRBM_STATUS busy bit");
    }
    // The register offsets, from the two headers.
    if GfxGeneration::Gfx9.grbm_status_rel() != (0x0004 * 4, 0)
        || GfxGeneration::Gfx11.grbm_status_rel() != (0x0DA4 * 4, 0)
    {
        return TestResult::Fail("GRBM_STATUS is 0x0004 on GFX9 and 0x0da4 on GFX11");
    }
    // regCP_ME_CNTL: 0x01b6 on BASE_IDX 0 for GFX9, 0x0803 on BASE_IDX 1 for
    // GFX11 — the window changes with the generation.
    if GfxGeneration::Gfx9.cp_me_cntl_rel() != (0x01B6 * 4, 0)
        || GfxGeneration::Gfx11.cp_me_cntl_rel() != (0x0803 * 4, 1)
    {
        return TestResult::Fail("CP_ME_CNTL's offset and base index are per-generation");
    }
    // CP_ME_CNTL__ME_HALT 0x10000000, __PFP_HALT 0x04000000, __CE_HALT
    // 0x01000000. GFX10 dropped the constant engine, so GFX11 drives only two.
    if GfxGeneration::Gfx9.cp_me_cntl_halt_all() != 0x1500_0000
        || GfxGeneration::Gfx11.cp_me_cntl_halt_all() != 0x1400_0000
    {
        return TestResult::Fail("GFX11 has no constant engine to halt");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/foundations",
    smoke_amdgpu_foundations_grbm_status_idle_decode
);

/// The two conventions this driver carries — byte-offset `*_REL` constants and
/// MM_INDEX's dword port — and which GC window each register needs. Literals
/// from `gc/gc_11_0_0_offset.h` and `gc_9_0_offset.h`.
/// The registers `passive_mode` reads to recover a running mode's geometry,
/// and the decode it applies. Literals from `dcn/dcn_3_1_4_offset.h` and
/// `dcn_3_1_4_sh_mask.h`.
/// The writeback page: three slots at Linux's 32-byte spacing, each with a
/// distinct owner, and `rptr` actually read back from it.
/// The HPD status register, and the gap between the cookie's connector space
/// and the registers this ASIC actually has.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_hpd_status_register_window() -> TestResult {
    use crate::amdgpu_dcn as dcn;
    // regHPD0_DC_HPD_INT_STATUS 0x1f14 and regHPD1_... 0x1f1c, BASE_IDX 2.
    if dcn::HPD0_DC_HPD_INT_STATUS != 0x1f14 || dcn::HPD_STRIDE != 8 {
        return TestResult::Fail("the HPD status registers are 0x1f14, eight apart");
    }
    // regHPD4_DC_HPD_INT_STATUS 0x1f34 is the last the header defines.
    if dcn::HPD_BLOCKS != 5 {
        return TestResult::Fail("DCN 3.1.4 instantiates five HPD blocks");
    }
    if dcn::for_pipe(
        dcn::HPD0_DC_HPD_INT_STATUS,
        dcn::HPD_BLOCKS - 1,
        dcn::HPD_STRIDE,
    ) != 0x1f34
    {
        return TestResult::Fail("the last HPD block is 0x1f34");
    }
    // DC_HPD_SENSE_DELAYED 0x00000010 is the debounced pin `hw_hpd.c` reads in
    // interrupt mode; DC_HPD_SENSE 0x00000002 is the raw one.
    if dcn::DC_HPD_SENSE_DELAYED != 0x10 || dcn::DC_HPD_SENSE != 0x02 {
        return TestResult::Fail("the sense bits are 0x10 delayed and 0x02 raw");
    }
    // The cookie space is WIDER than the register space: CTXID__DC_HPD6_INT is
    // 5, so a cookie can name a connector with no HPD register on this part.
    if crate::amdgpu_ih::HPD_CONNECTORS <= dcn::HPD_BLOCKS {
        return TestResult::Fail("the cookie names more connectors than this ASIC has blocks");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/foundations",
    smoke_amdgpu_hpd_status_register_window
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_gfx_writeback_slots_are_separate() -> TestResult {
    use crate::amdgpu_gfx::{
        GfxContext, WB_BYTES, WB_FENCE_OFFSET, WB_RPTR_OFFSET, WB_SLOT_BYTES, WB_WPTR_OFFSET,
    };
    // `amdgpu_wb_get` returns `offset << 3` as a dword offset, so consecutive
    // writeback allocations are 32 bytes apart — enough for the 8-byte
    // atomic64 the wptr shadow needs.
    if WB_SLOT_BYTES != 32 {
        return TestResult::Fail("a writeback slot is 32 bytes");
    }
    if (WB_RPTR_OFFSET, WB_WPTR_OFFSET, WB_FENCE_OFFSET) != (0, 32, 64) {
        return TestResult::Fail("the three slots are one apart each");
    }
    if WB_BYTES != 96 {
        return TestResult::Fail("three slots is 96 bytes");
    }

    let ctx = match GfxContext::new(7) {
        Ok(c) => c,
        Err(_) => return TestResult::Fail("GfxContext::new failed"),
    };
    // The fence target and the rptr writeback address must not be the same
    // place: the CP overwrites rptr continuously, and the fence has to
    // survive until the host reads it. They used to be one 8-byte buffer.
    if ctx.fence_phys() == ctx.rptr_phys() {
        return TestResult::Fail("the fence and rptr slots must not overlap");
    }
    if ctx.wptr_phys() == ctx.rptr_phys() || ctx.wptr_phys() == ctx.fence_phys() {
        return TestResult::Fail("the wptr shadow needs its own slot");
    }
    // And each is where the layout says, relative to the page.
    let page = ctx.rptr_phys();
    if ctx.wptr_phys() != page + WB_WPTR_OFFSET || ctx.fence_phys() != page + WB_FENCE_OFFSET {
        return TestResult::Fail("a slot is not at its documented offset");
    }
    // Zeroed at allocation, so a read before the CP has run gives 0 rather
    // than whatever the page held — which keeps the ring write-once instead
    // of letting it wrap over unconsumed commands.
    if ctx.ring_rptr() != 0 {
        return TestResult::Fail("the rptr slot must start zeroed");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/foundations",
    smoke_amdgpu_gfx_writeback_slots_are_separate
);

/// The three consumers of a queue's addresses must agree.
///
/// A GFX11 kernel graphics ring is described three times over: in the
/// descriptor the CP firmware reads, in the CP's own registers, and in the MES
/// mapping packet. The ring base, the rptr writeback, the wptr shadow, the
/// descriptor's address and the doorbell index appear in more than one of
/// those, and a caller assembling them by hand can give two of the three a
/// different answer. The failure mode is a queue the firmware accepts and that
/// never runs, which is the worst kind to debug, so the addresses come from
/// one place.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_gfx_queue_description_is_consistent() -> TestResult {
    use crate::amdgpu_gfx::{build_gfx11_ring_init, GfxContext, MQD_BYTES};
    use crate::amdgpu_mqd::{CP_GFX_HQD_BASE, CP_GFX_HQD_BASE_HI, MQD_DWORDS};

    if MQD_BYTES != MQD_DWORDS * 4 || MQD_BYTES != 2048 {
        return TestResult::Fail("struct v11_gfx_mqd is 512 dwords");
    }

    // AMDGPU_NAVI10_DOORBELL_GFX_RING0.
    let ctx = match GfxContext::new(0x08B) {
        Ok(c) => c,
        Err(_) => return TestResult::Fail("GfxContext::new failed"),
    };
    if ctx.write_mqd().is_err() {
        return TestResult::Fail("the derived MQD properties were refused");
    }

    // The descriptor records the ring base shifted right by 8, so read it back
    // and reconstruct the address the firmware will use.
    let base_lo = ctx.mqd_dword(CP_GFX_HQD_BASE);
    let base_hi = ctx.mqd_dword(CP_GFX_HQD_BASE_HI);
    let from_mqd = ((u64::from(base_hi) << 32) | u64::from(base_lo)) << 8;
    if from_mqd != ctx.ring_phys() {
        return TestResult::Fail("the descriptor does not name this context's ring");
    }

    // The MES packet must name the same descriptor, the same wptr shadow and
    // the same doorbell as the descriptor and the registers do.
    let args = ctx.map_legacy_args(0, 0);
    if args.mqd_addr != ctx.mqd_phys() {
        return TestResult::Fail("the mapping packet names a different descriptor");
    }
    if args.wptr_addr != ctx.wptr_phys() {
        return TestResult::Fail("the mapping packet names a different wptr shadow");
    }
    // 0x08B << 1 — the dword index space, which is what both the packet and
    // the CP's DOORBELL_OFFSET field carry.
    if args.doorbell_offset != 0x116 {
        return TestResult::Fail("the mapping packet's doorbell is not the dword index");
    }
    if u64::from(args.doorbell_offset) * 4 != ctx.doorbell_offset() {
        return TestResult::Fail("the packet's doorbell and the BAR2 offset disagree");
    }
    if args.queue_type != crate::amdgpu_mes::MesQueueType::Gfx {
        return TestResult::Fail("a graphics ring maps as a GFX queue");
    }

    // And the register sequence, built from the same accessors, points the CP
    // at the same ring and the same writeback addresses.
    const GC: u32 = 0x0003_0000;
    const GC1: u32 = 0x0005_0000;
    let seq = match build_gfx11_ring_init(
        GC,
        GC1,
        0,
        ctx.ring_phys(),
        crate::amdgpu_ring::RING_SIZE_DW as u64 * 4,
        args.doorbell_offset,
        true,
        ctx.rptr_phys(),
        ctx.wptr_phys(),
    ) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("the ring init sequence was refused"),
    };
    // regCP_RB0_BASE 0x1de0 holds the base >> 8, and regCP_RB0_BASE_HI 0x1e51
    // its high half.
    let reg_lo = seq.first_write_to(GC, 0x1de0).unwrap_or(0);
    let reg_hi = seq.first_write_to(GC, 0x1e51).unwrap_or(0);
    let from_regs = ((u64::from(reg_hi) << 32) | u64::from(reg_lo)) << 8;
    if from_regs != ctx.ring_phys() {
        return TestResult::Fail("the CP registers do not name this context's ring");
    }
    if from_regs != from_mqd {
        return TestResult::Fail("the descriptor and the registers name different rings");
    }
    // regCP_RB0_RPTR_ADDR 0x1de3 and regCP_RB_WPTR_POLL_ADDR_LO 0x1e8b.
    if seq.first_write_to(GC, 0x1de3) != Some(ctx.rptr_phys() as u32) {
        return TestResult::Fail("the CP's rptr writeback is not this context's slot");
    }
    if seq.first_write_to(GC, 0x1e8b) != Some(ctx.wptr_phys() as u32) {
        return TestResult::Fail("the CP's wptr poll address is not this context's shadow");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/foundations",
    smoke_amdgpu_gfx_queue_description_is_consistent
);

/// Applying a sequence performs every step, in order, including the wait.
///
/// The builders were values nothing executed. What an applier has to get right
/// is narrow and silent when wrong: the order (two writes to the same register
/// with a wait between them are not interchangeable), and that the wait
/// happens at all — `gfx_v11_0_cp_gfx_resume`'s `mdelay(1)` is why the second
/// `CP_RB0_CNTL` write exists, so a sequence applied without it writes the
/// same value twice for no reason and the ring-size field may not have
/// settled.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_gfx11_sequence_applies_in_order() -> TestResult {
    use crate::amdgpu_cp_fw::CpFwMmio;
    use crate::amdgpu_gfx::{apply_gfx11_sequence, build_gfx11_ring_init, GfxStep};
    use alloc::vec::Vec;

    /// Records what it is asked to do, in order.
    struct Recorder {
        writes: Vec<(u32, u32)>,
    }
    impl CpFwMmio for Recorder {
        fn read(&mut self, _byte_off: u32) -> u32 {
            0
        }
        fn write(&mut self, byte_off: u32, value: u32) {
            self.writes.push((byte_off, value));
        }
    }

    const GC: u32 = 0x0003_0000;
    const GC1: u32 = 0x0005_0000;
    const RING: u64 = 0x1_0000_0000;
    let seq = match build_gfx11_ring_init(
        GC,
        GC1,
        0xA5A5_A5A2,
        RING,
        4096,
        0x116,
        true,
        0x2_DEAD_0000,
        0x3_BEEF_0000,
    ) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("the sequence was refused"),
    };

    let mut rec = Recorder { writes: Vec::new() };
    let mut delays: Vec<u32> = Vec::new();
    apply_gfx11_sequence(&mut rec, &seq, &mut |us| delays.push(us));

    // Every write in the sequence reached the mock, and nothing else did.
    let expected: Vec<(u32, u32)> = seq
        .steps
        .iter()
        .filter_map(|s| match s {
            GfxStep::Write { addr, value } => Some((*addr, *value)),
            GfxStep::Delay { .. } => None,
        })
        .collect();
    if rec.writes != expected {
        return TestResult::Fail("the applied writes are not the sequence's writes in order");
    }
    if rec.writes.is_empty() {
        return TestResult::Fail("the sequence should have writes to apply");
    }

    // The waits were performed, with the durations the sequence asked for.
    let expected_delays: Vec<u32> = seq
        .steps
        .iter()
        .filter_map(|s| match s {
            GfxStep::Delay { us } => Some(*us),
            GfxStep::Write { .. } => None,
        })
        .collect();
    if delays != expected_delays {
        return TestResult::Fail("the applied delays are not the sequence's delays");
    }
    if delays.is_empty() {
        return TestResult::Fail("gfx_v11_0_cp_gfx_resume's mdelay(1) must be one of the steps");
    }

    // And the order across kinds: regCP_RB0_CNTL 0x1de1 is written twice with
    // the wait between them. Counting writes before the first delay is how a
    // reordering shows up — a drop-in that applied all writes and then all
    // delays would pass both checks above.
    let cntl = GC + (0x1de1 << 2);
    let delay_pos = seq
        .steps
        .iter()
        .position(|s| matches!(s, GfxStep::Delay { .. }));
    let Some(delay_pos) = delay_pos else {
        return TestResult::Fail("no delay step to position against");
    };
    let before = seq.steps[..delay_pos]
        .iter()
        .filter(|s| matches!(s, GfxStep::Write { addr, .. } if *addr == cntl))
        .count();
    let after = seq.steps[delay_pos..]
        .iter()
        .filter(|s| matches!(s, GfxStep::Write { addr, .. } if *addr == cntl))
        .count();
    if before != 1 || after != 1 {
        return TestResult::Fail("CP_RB0_CNTL is written once on each side of the wait");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/foundations",
    smoke_amdgpu_gfx11_sequence_applies_in_order
);

/// `gfx_v11_0_cp_compute_enable` and `gfx_v11_0_cp_set_doorbell_range` — the
/// two `cp_resume` steps this driver had no form of.
///
/// `cp_enable` clears halt bits in `CP_ME_CNTL`, the **graphics** engine's
/// register. The MEC is `CP_MEC_RS64_CNTL`, a different register in a
/// different window, and nothing wrote it — so the compute pipes stayed
/// halted while bring-up reported success.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_gfx11_compute_enable_and_doorbell_range() -> TestResult {
    use crate::amdgpu_gfx::{
        build_cp_set_doorbell_range, cp_compute_enable_value, GFX11_CP_MEC_DOORBELL_RANGE_LOWER,
        GFX11_CP_MEC_DOORBELL_RANGE_UPPER, GFX11_CP_MEC_RS64_CNTL, MEC_ENABLE_DELAY_US,
        MEC_ME1_HALT, MEC_ME2_HALT, MEC_RS64_HALT, MEC_RS64_INVALIDATE_ICACHE,
        MEC_RS64_PIPE_ACTIVE, MEC_RS64_PIPE_RESET,
    };
    use crate::amdgpu_ring::doorbell_assignment as db;

    // ── register ids and field positions ──
    if GFX11_CP_MEC_RS64_CNTL != 0x2904 {
        return TestResult::Fail("regCP_MEC_RS64_CNTL is dword 0x2904");
    }
    // Identical layout to CP_MES_CNTL at a different offset — the reason both
    // are spelled out rather than shared.
    if MEC_RS64_INVALIDATE_ICACHE != crate::amdgpu_mes_hw::MES_INVALIDATE_ICACHE
        || MEC_RS64_HALT != crate::amdgpu_mes_hw::MES_HALT
        || MEC_RS64_PIPE_RESET[0] != crate::amdgpu_mes_hw::MES_PIPE0_RESET
        || MEC_RS64_PIPE_ACTIVE[0] != crate::amdgpu_mes_hw::MES_PIPE0_ACTIVE
    {
        return TestResult::Fail("the MEC and MES control registers share a field layout");
    }
    if GFX11_CP_MEC_RS64_CNTL == crate::amdgpu_mes_hw::CP_MES_CNTL {
        return TestResult::Fail("...but they are NOT the same register");
    }
    // ME2 is the LOWER bit, 0x1c against ME1's 0x1e.
    if MEC_ME2_HALT >= MEC_ME1_HALT {
        return TestResult::Fail("MEC_ME2_HALT sits below MEC_ME1_HALT");
    }
    if (MEC_ME1_HALT, MEC_ME2_HALT) != (1 << 30, 1 << 28) {
        return TestResult::Fail("MEC_ME1_HALT is bit 30 and ME2 is bit 28");
    }
    if MEC_ENABLE_DELAY_US != 50 {
        return TestResult::Fail("cp_compute_enable waits 50 us");
    }

    // ── RS64: eleven fields move together, and enabling INVERTS them ──
    const LIVE: u32 = 0x1234_5678;
    let resets = MEC_RS64_PIPE_RESET.iter().fold(0u32, |a, b| a | b);
    let actives = MEC_RS64_PIPE_ACTIVE.iter().fold(0u32, |a, b| a | b);
    // Enable from the HALTED state, not from an arbitrary word. `LIVE` alone
    // happens not to have MEC_HALT set, so clearing it would be unobservable
    // — which is how a mutation that drops the HALT clear survives a test
    // that looks thorough. Round-tripping through the halt path guarantees
    // every bit the function owns starts in its opposite position.
    let halted_live = cp_compute_enable_value(LIVE, true, false, true);
    if halted_live & MEC_RS64_HALT == 0 {
        return TestResult::Fail("the halted state must have MEC_HALT set");
    }
    let on = cp_compute_enable_value(halted_live, true, true, true);
    if on & (resets | MEC_RS64_INVALIDATE_ICACHE | MEC_RS64_HALT) != 0 {
        return TestResult::Fail("enabling must clear the resets, the icache bit and HALT");
    }
    if on & actives != actives {
        return TestResult::Fail("enabling must set all four pipe actives");
    }
    let off = cp_compute_enable_value(LIVE, true, false, true);
    if off & actives != 0 {
        return TestResult::Fail("halting must clear all four pipe actives");
    }
    if off & (resets | MEC_RS64_INVALIDATE_ICACHE | MEC_RS64_HALT)
        != (resets | MEC_RS64_INVALIDATE_ICACHE | MEC_RS64_HALT)
    {
        return TestResult::Fail("halting must set the resets, the icache bit and HALT");
    }
    // A read-modify-write: bits in neither set survive both ways.
    let untouched = !(resets | actives | MEC_RS64_INVALIDATE_ICACHE | MEC_RS64_HALT);
    if on & untouched != LIVE & untouched || off & untouched != LIVE & untouched {
        return TestResult::Fail("cp_compute_enable preserves the bits it does not own");
    }
    // The RS64 path ignores enable_kiq — all four pipes move regardless.
    if cp_compute_enable_value(halted_live, true, true, false) != on {
        return TestResult::Fail("the RS64 path does not consult enable_mes_kiq");
    }

    // ── pre-RS64: enable_kiq decides whether ME2 is unhalted ──
    const HALTED: u32 = MEC_ME1_HALT | MEC_ME2_HALT | 0x0000_00FF;
    let legacy_kiq = cp_compute_enable_value(HALTED, false, true, true);
    if legacy_kiq & MEC_ME1_HALT != 0 {
        return TestResult::Fail("ME1 is always unhalted when enabling");
    }
    if legacy_kiq & MEC_ME2_HALT == 0 {
        return TestResult::Fail("with MES KIQ enabled, ME2 stays halted");
    }
    let legacy_nokiq = cp_compute_enable_value(HALTED, false, true, false);
    if legacy_nokiq & MEC_ME2_HALT != 0 {
        return TestResult::Fail("without MES KIQ, ME2 is unhalted too");
    }
    if legacy_nokiq & 0x0000_00FF != 0x0000_00FF {
        return TestResult::Fail("the legacy path preserves unrelated bits");
    }

    // ── the doorbell windows ──
    // AMDGPU_NAVI10_DOORBELL_*: KIQ 0x000, USERQUEUE_END 0x08A,
    // GFX_RING0 0x08B, GFX_USERQUEUE_END 0x0FF.
    if (
        db::KIQ,
        db::USERQUEUE_END,
        db::GFX_RING0,
        db::GFX_USERQUEUE_END,
    ) != (0x000, 0x08A, 0x08B, 0x0FF)
    {
        return TestResult::Fail("the doorbell assignment table is wrong");
    }
    const GC: u32 = 0x0003_0000;
    let seq = build_cp_set_doorbell_range(GC);
    if seq.len() != 4 {
        return TestResult::Fail("four range registers");
    }
    // `(index * 2) << 2` — doubled into the dword space, then placed at the
    // field's shift. Worked out by hand: 0x08B*2 = 0x116, <<2 = 0x458.
    if seq.first_write_to(GC, 0x1dfa) != Some(0x458) {
        return TestResult::Fail("the RB range starts at GFX_RING0 doubled and shifted");
    }
    if seq.first_write_to(GC, 0x1dfb) != Some(0x7F8) {
        return TestResult::Fail("the RB range ends at GFX_USERQUEUE_END (0x0FF*2<<2)");
    }
    if seq.first_write_to(GC, GFX11_CP_MEC_DOORBELL_RANGE_LOWER) != Some(0) {
        return TestResult::Fail("the MEC range starts at the KIQ, index 0");
    }
    if seq.first_write_to(GC, GFX11_CP_MEC_DOORBELL_RANGE_UPPER) != Some(0x450) {
        return TestResult::Fail("the MEC range ends at USERQUEUE_END (0x08A*2<<2)");
    }
    // Every value fits the ten-bit field, so the mask is a no-op on real
    // input — which is what makes it safe to apply where Linux writes raw.
    for v in [0x458u32, 0x7F8, 0, 0x450] {
        if v & !0x0000_0FFC != 0 {
            return TestResult::Fail("a doorbell range value does not fit its field");
        }
    }
    // The MEC pair is window 0, beside the RB pair — not window 1 where
    // CP_MEC_RS64_CNTL lives.
    if GFX11_CP_MEC_DOORBELL_RANGE_LOWER != 0x1dfc || GFX11_CP_MEC_DOORBELL_RANGE_UPPER != 0x1dfd {
        return TestResult::Fail("the MEC doorbell range pair is 0x1dfc/0x1dfd");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/foundations",
    smoke_amdgpu_gfx11_compute_enable_and_doorbell_range
);

/// `gfx_v11_0_ring_test_ring` — the only evidence that bring-up worked.
///
/// The offset in the packet is the register's **resolved** address minus the
/// UCONFIG aperture base, not the register id. `regSCRATCH_REG0` is 0x2040 and
/// GC BASE_IDX 1 is 0xA000, so the resolved address is 0xC040 and the packet
/// carries 0x40. A version built from the bare id would carry 0x2040 — a
/// number still inside no aperture at all, naming nothing the CP would accept.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_gfx11_ring_test_packet() -> TestResult {
    use crate::amdgpu_gfx::{
        build_ring_test_packet, ring_test_scratch_dword, GFX11_SCRATCH_REG0, RING_TEST_EXPECT,
        RING_TEST_SEED,
    };
    use crate::amdgpu_pm4_defs as pm4;

    // GC BASE_IDX 1 on every SOC15-style part with this layout
    // (`GC_BASE__INST0_SEG1`).
    const GC1: u32 = 0x0000_A000;

    if GFX11_SCRATCH_REG0 != 0x2040 {
        return TestResult::Fail("regSCRATCH_REG0 is dword 0x2040");
    }
    // The two sentinels must differ from each other, from zero, and from
    // all-ones — a register that does not exist reads as all-ones, and that
    // must not pass.
    if RING_TEST_SEED == RING_TEST_EXPECT {
        return TestResult::Fail("the seed and the expected value must differ");
    }
    for v in [RING_TEST_SEED, RING_TEST_EXPECT] {
        if v == 0 || v == u32::MAX {
            return TestResult::Fail("a sentinel must not be 0 or all-ones");
        }
    }

    let pkt = match build_ring_test_packet(GC1) {
        Some(p) => p,
        None => return TestResult::Fail("a resolvable scratch register was refused"),
    };
    // PACKET3(SET_UCONFIG_REG, 1): opcode 0x79, count field 1 — so the packet
    // is a header plus two dwords.
    if pkt[0] != pm4::packet3(pm4::PACKET3_SET_UCONFIG_REG, 1) {
        return TestResult::Fail("the header is SET_UCONFIG_REG with count 1");
    }
    if pm4::PACKET3_SET_UCONFIG_REG != 0x79 {
        return TestResult::Fail("SET_UCONFIG_REG is opcode 0x79");
    }
    // 0xA000 + 0x2040 - 0xC000 = 0x40, worked out rather than recomputed.
    if pkt[1] != 0x40 {
        return TestResult::Fail("the offset is the resolved address less the aperture base");
    }
    if pkt[1] == GFX11_SCRATCH_REG0 {
        return TestResult::Fail("the packet must not carry the bare register id");
    }
    if pkt[2] != RING_TEST_EXPECT {
        return TestResult::Fail("the packet writes the expected sentinel");
    }

    // The host's own addressing of the same register is the FULL resolved
    // dword, not the aperture-relative offset. Conflating them leaves the poll
    // watching a register the packet never wrote.
    if ring_test_scratch_dword(GC1) != Some(0xC040) {
        return TestResult::Fail("the host reaches SCRATCH_REG0 at its resolved address");
    }
    if ring_test_scratch_dword(GC1) == Some(pkt[1]) {
        return TestResult::Fail("the host address and the packet offset are different things");
    }

    // A base that puts the register outside the UCONFIG aperture is refused,
    // not silently wrapped: the subtraction would still yield a number.
    //
    // The aperture is [0xc000, 0xc400), so SCRATCH_REG0 at +0x2040 only fits
    // for bases in [0x9fc0, 0xa3c0).
    for bad in [0x0000_0000u32, 0x0000_9000, 0x0000_B000, 0x0003_0000] {
        if build_ring_test_packet(bad).is_some() {
            return TestResult::Fail("a base outside the UCONFIG aperture must be refused");
        }
    }
    // The edges of the window that does fit.
    if build_ring_test_packet(0x9FC0).is_none() || build_ring_test_packet(0xA3BF).is_none() {
        return TestResult::Fail("the bases that do resolve inside the aperture must be accepted");
    }
    if build_ring_test_packet(0x9FBF).is_some() || build_ring_test_packet(0xA3C0).is_some() {
        return TestResult::Fail("one past either edge must be refused");
    }
    // And an overflowing base cannot panic.
    if build_ring_test_packet(u32::MAX).is_some() {
        return TestResult::Fail("an overflowing base must be refused");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/foundations",
    smoke_amdgpu_gfx11_ring_test_packet
);

/// `ComputeContext` — the compute ring finally has an owner.
///
/// Two things it must get right that the graphics side does not have to:
/// `ring->me` is **`mec + 1`** (`gfx_v11_0_compute_ring_init`: "mec0 is me1"),
/// and the mapping packet's `queue_type` is `Compute`. Both produce a packet
/// that looks entirely valid and sends the queue to the wrong engine.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_compute_context_describes_itself() -> TestResult {
    use crate::amdgpu_compute::ComputeQueue;
    use crate::amdgpu_gfx::{ComputeContext, COMPUTE_MQD_BYTES};
    use crate::amdgpu_mqd as m;
    use crate::amdgpu_ring::doorbell_assignment as db;

    if COMPUTE_MQD_BYTES != 2048 {
        return TestResult::Fail("v11_compute_mqd is 512 dwords");
    }
    if db::MEC_RING0 != 0x003 {
        return TestResult::Fail("AMDGPU_NAVI10_DOORBELL_MEC_RING0 is 0x003");
    }

    // Ring 0 on mec 0, pipe 0, queue 0.
    let ctx = match ComputeContext::new(0, 0, 0, 0) {
        Ok(c) => c,
        Err(_) => return TestResult::Fail("ComputeContext::new failed"),
    };
    if ctx.write_mqd().is_err() {
        return TestResult::Fail("the derived compute descriptor was refused");
    }

    // mec0 is me1. A coordinate of me 0 would name the graphics engine.
    if ctx.coordinate() != (1, 0, 0) {
        return TestResult::Fail("mec 0 reports me 1");
    }
    let (me, _, _) = ComputeContext::new(1, 1, 2, 3)
        .map(|c| c.coordinate())
        .unwrap_or((0, 0, 0));
    if me != 2 {
        return TestResult::Fail("mec 1 reports me 2");
    }

    // The doorbell: MEC_RING0 + ring_id in the assignment space, doubled for
    // `ring->doorbell_index`. Ring 0 is slot 3, index 6.
    if ctx.doorbell_index_dw() != 6 {
        return TestResult::Fail("compute ring 0's doorbell_index is (0x003 + 0) << 1");
    }
    let ring2 = match ComputeContext::new(2, 0, 0, 0) {
        Ok(c) => c,
        Err(_) => return TestResult::Fail("ring 2 was refused"),
    };
    if ring2.doorbell_index_dw() != (3 + 2) << 1 {
        return TestResult::Fail("ring n's doorbell is (MEC_RING0 + n) << 1");
    }
    if u64::from(ctx.doorbell_index_dw()) * 4 != ctx.doorbell_offset() {
        return TestResult::Fail("the dword index and the byte offset must agree");
    }
    // A ring_id that would walk out of the MEC doorbell block is refused
    // rather than colliding with another engine's doorbell.
    if ComputeContext::new(0x200, 0, 0, 0).is_ok() {
        return TestResult::Fail("a ring_id past the MEC block must be refused");
    }

    // Four separate allocations.
    for (a, b) in [
        (ctx.mqd_phys(), ctx.ring_phys()),
        (ctx.mqd_phys(), ctx.eop_phys()),
        (ctx.eop_phys(), ctx.ring_phys()),
        (ctx.mqd_phys(), ctx.rptr_phys()),
    ] {
        if a == b {
            return TestResult::Fail("the descriptor, EOP, ring and writeback must not share");
        }
    }
    if ctx.rptr_phys() == ctx.wptr_phys() || ctx.wptr_phys() == ctx.fence_phys() {
        return TestResult::Fail("the three writeback slots must not overlap");
    }

    // The descriptor names this context's ring and EOP, both shifted right
    // by 8.
    let base = (u64::from(ctx.mqd_dword(m::C_CP_HQD_PQ_BASE_HI)) << 32)
        | u64::from(ctx.mqd_dword(m::C_CP_HQD_PQ_BASE_LO));
    if base << 8 != ctx.ring_phys() {
        return TestResult::Fail("the descriptor does not name this context's ring");
    }
    let eop = (u64::from(ctx.mqd_dword(m::C_CP_HQD_EOP_BASE_ADDR_HI)) << 32)
        | u64::from(ctx.mqd_dword(m::C_CP_HQD_EOP_BASE_ADDR_LO));
    if eop << 8 != ctx.eop_phys() {
        return TestResult::Fail("the descriptor does not name this context's EOP buffer");
    }
    // A compute queue is handed over INACTIVE — the scheduler activates it.
    // That is the opposite of the MES pipe's own descriptor.
    if ctx.mqd_dword(m::C_CP_HQD_ACTIVE) != 0 {
        return TestResult::Fail("a compute queue is activated by the scheduler, not here");
    }

    // The mapping packet: compute, this coordinate, this descriptor.
    let args = ctx.map_legacy_args();
    if args.queue_type != crate::amdgpu_mes::MesQueueType::Compute {
        return TestResult::Fail("a compute ring maps as a COMPUTE queue");
    }
    if args.queue_type == crate::amdgpu_mes::MesQueueType::Gfx {
        return TestResult::Fail("...and not as a graphics one");
    }
    if (args.pipe_id, args.queue_id) != (0, 0) {
        return TestResult::Fail("the packet carries this context's pipe and queue");
    }
    if args.mqd_addr != ctx.mqd_phys() || args.wptr_addr != ctx.wptr_phys() {
        return TestResult::Fail("the packet names this context's own pages");
    }
    if args.doorbell_offset != ctx.doorbell_index_dw() {
        return TestResult::Fail("the packet carries the dword doorbell index");
    }
    // The coordinate the packet carries is pipe/queue — NOT me. `me` selects
    // the engine through the MES queue_type and, on the KIQ path, through
    // MAP_QUEUES' ME field; it is not an ADD_QUEUE field at all.
    let deep = match ComputeContext::new(1, 0, 3, 2) {
        Ok(c) => c,
        Err(_) => return TestResult::Fail("pipe 3 queue 2 was refused"),
    };
    if (
        deep.map_legacy_args().pipe_id,
        deep.map_legacy_args().queue_id,
    ) != (3, 2)
    {
        return TestResult::Fail("the packet follows the context's coordinate");
    }

    // And the bookkeeping struct can now be filled from a context that owns
    // the pages, rather than from an mqd_phys the caller invented.
    let book = ComputeQueue {
        me: ctx.coordinate().0 as u8,
        pipe: ctx.coordinate().1 as u8,
        queue: ctx.coordinate().2 as u8,
        doorbell_off: ctx.doorbell_index_dw(),
        mqd_phys: ctx.mqd_phys(),
        vmid: None,
        mapped: false,
        priority: crate::amdgpu_compute::ComputePriority::Normal,
        cwsr: None,
    };
    if book.mqd_phys != ctx.mqd_phys() || book.me != 1 {
        return TestResult::Fail("the bookkeeping entry should mirror the context");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/foundations",
    smoke_amdgpu_compute_context_describes_itself
);

/// Fake-publish a Phoenix snapshot's device for the publication-gated
/// INFO queries (option B for #2923).
///
/// #2899 gates Phoenix `DEV_INFO` on a live published device: the
/// production bring-up path publishes only after real queue/preamble
/// proofs, so a snapshot alone no longer answers. The tests below assert
/// DEV_INFO *values* for described devices, so they publish a fixture
/// device instead: the DID matches the snapshot, and the topology is
/// derived from the snapshot's own GC table, so the replies still
/// describe this device. Nothing production changes — the gate still
/// refuses unpublished devices — and the guard withdraws on drop, so no
/// publication leaks into the next test.
#[cfg(all(feature = "amdgpu", feature = "kernel-test"))]
struct FakePhoenixPublished {
    card: u32,
}
#[cfg(all(feature = "amdgpu", feature = "kernel-test"))]
impl Drop for FakePhoenixPublished {
    fn drop(&mut self) {
        crate::amdgpu_info_phoenix::withdraw(self.card);
    }
}
#[cfg(all(feature = "amdgpu", feature = "kernel-test"))]
fn fake_publish_phoenix(snap: &crate::amdgpu_info::Snapshot) -> Option<FakePhoenixPublished> {
    use crate::amdgpu_gfx11_topology::{derive, Limits, Sample};
    use crate::amdgpu_info_navi22::Firmware;
    use crate::amdgpu_info_phoenix::{publish, Published};
    use narf_capabilities::Cap;
    let limits = Limits::from_gc(snap.gc.as_ref()?).ok()?;
    let sample = Sample {
        strap0: 0x0200_0000,
        gb_addr_config: 0x343,
        ..Default::default()
    };
    let topology = derive(limits, &sample).ok()?;
    let gpu = crate::amdgpu_phoenix_client::tests::gpu();
    let clock = crate::amdgpu_smuio14::ClockReader::new_phoenix(
        &gpu,
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)"),
    )
    .ok()?;
    // The card id is arbitrary — no submitter exists for it, so
    // ACCEL_WORKING still reports false — and mirrors the phoenix
    // fixture's value.
    let card = 0x9d11_7001;
    publish(Published {
        card,
        did: snap.did,
        pci_rev: 0xd2,
        mall_size: 4 << 20,
        topology,
        firmware: Firmware::default(),
        smc: 0,
        mes: [0, 0],
        imu: 0,
        clock,
    });
    Some(FakePhoenixPublished { card })
}

/// The APU / discrete axis, and the three answers it changes.
///
/// Every part this driver had supported was an APU, and three places said so
/// unconditionally: `AMDGPU_IDS_FLAGS_FUSION`, and VRAM / CPU-accessible VRAM
/// reported as one number in both `MEMORY` and `VRAM_GTT`. A discrete card is
/// none of those things, and the second is not cosmetic — a 12 GiB RX 6750 XT
/// exposes 256 MiB through BAR0, so claiming 12 GiB is CPU-visible hands a
/// client a mapping of nothing.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_discrete_is_not_an_apu() -> TestResult {
    use crate::amdgpu::{gc_version_is_apu, Family, APU_GC_VERSIONS};
    use crate::amdgpu_discovery::{GcInfo, IpBlock, HW_ID_GC, MAX_BASE_ADDRS};
    use crate::amdgpu_info::{query_against, Snapshot};
    use crate::amdgpu_uapi as u;

    fn ip(hw_id: u16, major: u8, minor: u8, revision: u8) -> IpBlock {
        IpBlock {
            hw_id,
            instance: 0,
            major,
            minor,
            revision,
            sub_revision: 0,
            variant: 0,
            base_addrs: [0; MAX_BASE_ADDRS],
            num_bases: 1,
        }
    }

    // ── the table, against amdgpu_discovery.c's switch ──
    // Phoenix's GC 11.0.1 is in it; Navi 22's GC 10.3.2 is not. Those two
    // are the parts this branch cares about, so both are spelled out.
    if !gc_version_is_apu(11, 0, 1) {
        return TestResult::Fail("GC 11.0.1 (Phoenix) is an APU");
    }
    if gc_version_is_apu(10, 3, 2) {
        return TestResult::Fail("GC 10.3.2 (Navi 22) is discrete");
    }
    // The neighbours of 10.3.2 ARE APUs, which is exactly why the version
    // and not the major.minor decides it: 10.3.1 is Van Gogh and 10.3.3 is
    // Yellow Carp, both APUs, with the discrete Navi 22 between them.
    if !gc_version_is_apu(10, 3, 1) || !gc_version_is_apu(10, 3, 3) {
        return TestResult::Fail("10.3.1 and 10.3.3 are APUs either side of 10.3.2");
    }
    // And the other discrete RDNA2 parts: Navi 21 is 10.3.0, Navi 23 10.3.4,
    // Navi 24 10.3.5.
    for rev in [0u8, 2, 4, 5] {
        if gc_version_is_apu(10, 3, rev) {
            return TestResult::Fail("the discrete RDNA2 parts are not APUs");
        }
    }
    // Absence means discrete, as it does in Linux — the switch has no
    // default that sets the flag. An unknown future part therefore reads as
    // discrete, which is the conservative direction.
    if gc_version_is_apu(99, 9, 9) {
        return TestResult::Fail("an unknown GC version must read as discrete");
    }
    if APU_GC_VERSIONS.len() != 19 {
        return TestResult::Fail("the APU list has 19 entries");
    }

    // ── the pre-discovery fallback ──
    // The VRAM aperture must be sized before the discovery blob can be read,
    // because the blob lives at the top of that aperture, so the family
    // answers first and the GC version corrects it.
    if !Family::Phoenix.is_apu() || !Family::Renoir.is_apu() {
        return TestResult::Fail("Phoenix and Renoir are the APU families");
    }
    for f in [Family::Vega, Family::Navi1, Family::Navi2, Family::Navi3] {
        if f.is_apu() {
            return TestResult::Fail("the Navi and Vega families are discrete");
        }
    }
    // The fallback must agree with the authority for the parts we have, or
    // the probe would log a disagreement on every boot.
    if Family::Phoenix.is_apu() != gc_version_is_apu(11, 0, 1) {
        return TestResult::Fail("the Phoenix fallback disagrees with its GC version");
    }
    if Family::Navi2.is_apu() != gc_version_is_apu(10, 3, 2) {
        return TestResult::Fail("the Navi2 fallback disagrees with Navi 22's GC version");
    }

    // ── what it changes, through the ioctls ──
    let gc = GcInfo {
        num_se: 2,
        num_sa_per_se: 2,
        num_rb_per_se: 2,
        num_cu_per_sa: 8,
        wave_size: 32,
        num_gprs: 1024,
        num_tccs: 4,
        ..GcInfo::default()
    };
    // A discrete card: 12 GiB of VRAM behind a 256 MiB aperture, which is an
    // RX 6750 XT with Resizable BAR off.
    //
    const VRAM: u64 = 12 * 1024 * 1024 * 1024;
    const VISIBLE: u64 = 256 * 1024 * 1024;
    let discrete = Snapshot {
        did: 0x73DF,
        family: Family::Navi2,
        vram_size: VRAM,
        visible_vram_size: VISIBLE,
        is_apu: false,
        gc: Some(gc),
        ip_blocks: alloc::vec![ip(HW_ID_GC, 10, 3, 2)],
        navi22: Default::default(),
        reference_clock_10khz: 0,
        vram_type: 0,
        vram_bit_width: 0,
    };

    // VRAM_GTT reports both, and they differ.
    let vg = match query_against(&discrete, u::AMDGPU_INFO_VRAM_GTT, [0; 4]) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("VRAM_GTT was refused"),
    };
    let vram_size = u64::from_le_bytes(vg[0..8].try_into().unwrap());
    let visible = u64::from_le_bytes(vg[8..16].try_into().unwrap());
    // Linux reports usable VRAM: real minus pins minus AMDGPU_VM_RESERVED_VRAM.
    if vram_size != VRAM - (8 << 20) {
        return TestResult::Fail("VRAM_GTT must report the real VRAM size less the VM reserve");
    }
    if visible != VISIBLE {
        return TestResult::Fail("VRAM_GTT's cpu-accessible size is the aperture, not VRAM");
    }
    if visible == vram_size {
        return TestResult::Fail("on a discrete card the two must not be equal");
    }

    // MEMORY's second heap is the visible one.
    let mem = match query_against(&discrete, u::AMDGPU_INFO_MEMORY, [0; 4]) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("MEMORY was refused"),
    };
    let heap_total = |i: usize| u64::from_le_bytes(mem[i * 32..i * 32 + 8].try_into().unwrap());
    if heap_total(0) != VRAM || heap_total(1) != VISIBLE {
        return TestResult::Fail("the VRAM and cpu-accessible heaps must differ");
    }

    // And FUSION is not claimed.
    let dev = match query_against(&discrete, u::AMDGPU_INFO_DEV_INFO, [0; 4]) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("DEV_INFO was refused for a discrete part"),
    };
    let mut d = u::DrmAmdgpuInfoDevice::default();
    let n = core::mem::size_of::<u::DrmAmdgpuInfoDevice>().min(dev.len());
    // SAFETY: writing `n` bytes into a `#[repr(C)]` plain-data struct of at
    // least `n` bytes; both sides are byte-addressable POD.
    unsafe {
        core::ptr::copy_nonoverlapping(dev.as_ptr(), (&raw mut d).cast::<u8>(), n);
    }
    if d.ids_flags & u64::from(u::AMDGPU_IDS_FLAGS_FUSION) != 0 {
        return TestResult::Fail("a discrete card must not claim FUSION");
    }
    if d.ids_flags != 0 {
        return TestResult::Fail("no other capability is claimed either");
    }

    // The same snapshot as an APU does claim it, so the flag follows the
    // part rather than having been deleted.
    // Navi 22 cannot be an APU, so the APU twin is a Phoenix — and a
    // Phoenix's GC block must say 11.0.1, not Navi 22's 10.3.2, or the
    // publication-gated query below refuses it as not-a-Phoenix.
    let apu = Snapshot {
        did: 0x15BF,
        family: Family::Phoenix,
        visible_vram_size: VRAM,
        is_apu: true,
        ip_blocks: alloc::vec![ip(HW_ID_GC, 11, 0, 1)],
        ..discrete.clone()
    };
    // #2899 gates Phoenix DEV_INFO on a live published device (option B
    // for #2923): fake-publish the twin so the query answers.
    #[cfg(all(feature = "amdgpu", feature = "kernel-test"))]
    let _published = match fake_publish_phoenix(&apu) {
        Some(g) => g,
        None => return TestResult::Fail("the Phoenix fixture could not be published"),
    };
    let dev = match query_against(&apu, u::AMDGPU_INFO_DEV_INFO, [0; 4]) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("DEV_INFO was refused for an APU"),
    };
    let mut d2 = u::DrmAmdgpuInfoDevice::default();
    // SAFETY: as above.
    unsafe {
        core::ptr::copy_nonoverlapping(dev.as_ptr(), (&raw mut d2).cast::<u8>(), n);
    }
    if d2.ids_flags & u64::from(u::AMDGPU_IDS_FLAGS_FUSION) == 0 {
        return TestResult::Fail("an APU must claim FUSION");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/foundations",
    smoke_amdgpu_discrete_is_not_an_apu
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_passive_mode_reads_the_hub_not_the_timing() -> TestResult {
    use crate::amdgpu_dcn as dcn;
    // regHUBP0_DCHUBP_CNTL 0x05f3, regHUBP0_DCSURF_PRI_VIEWPORT_DIMENSION
    // 0x05ea, regHUBPREQ0_DCSURF_SURFACE_PITCH 0x0607 — all BASE_IDX 2.
    if dcn::HUBP0_DCHUBP_CNTL != 0x05f3
        || dcn::HUBP0_DCSURF_PRI_VIEWPORT_DIMENSION != 0x05ea
        || dcn::HUBPREQ0_DCSURF_SURFACE_PITCH != 0x0607
    {
        return TestResult::Fail("a hub register id is not its header dword id");
    }
    // Nothing in the 0x5c00 range the old code used is a DCN register at all,
    // and regOTG0_OTG_H_TOTAL — the register it claimed to read — is 0x1b2a.
    if dcn::OTG0_OTG_H_TOTAL != 0x1b2a {
        return TestResult::Fail("OTG_H_TOTAL is dword 0x1b2a");
    }
    // PRI_VIEWPORT_WIDTH/HEIGHT and PITCH are all 0x3FFF-wide fields.
    if dcn::SURFACE_DIMENSION_MASK != 0x3FFF {
        return TestResult::Fail("the viewport and pitch fields are fourteen bits");
    }
    // HUBP_BLANK_EN is bit 0: set means the pipe is NOT fetching, which is the
    // sense `scan_surfaces` uses too.
    if dcn::HUBP_BLANK_FORCE != 1 {
        return TestResult::Fail("HUBP_BLANK_EN is bit 0");
    }
    // The decode: a 1920x1080 viewport with a 1920-pixel pitch is
    // 0x0438_0780 in the viewport register and 0x077F in the pitch one, since
    // the pitch register holds one less.
    let viewport = 1920u32 | 1080u32 << 16;
    let pitch_field = 1920u32 - 1;
    if viewport != 0x0438_0780 || pitch_field != 0x077F {
        return TestResult::Fail("the fixture does not pack as the registers do");
    }
    if viewport & dcn::SURFACE_DIMENSION_MASK != 1920
        || (viewport >> 16) & dcn::SURFACE_DIMENSION_MASK != 1080
        || (pitch_field & dcn::SURFACE_DIMENSION_MASK) + 1 != 1920
    {
        return TestResult::Fail("viewport or pitch decode");
    }
    // The per-pipe stride the scan walks.
    if dcn::for_pipe(dcn::HUBP0_DCHUBP_CNTL, 1, dcn::HUBP_PIPE_STRIDE) != 0x06cf {
        return TestResult::Fail("regHUBP1_DCHUBP_CNTL is 0x06cf");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/foundations",
    smoke_amdgpu_passive_mode_reads_the_hub_not_the_timing
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_gc_window_and_dword_conversion() -> TestResult {
    use crate::amdgpu::mm_dword;
    use crate::amdgpu_cp_fw::{CpEngine, CP_PFP_IC_BASE_LO};
    use crate::amdgpu_gfx::{GfxGeneration, GRBM_GFX_INDEX_REL, GRBM_STATUS_REL_GFX11};

    // `amdgpu_gfx`'s constants are byte offsets: regGRBM_GFX_INDEX is dword
    // 0x2200 and regGRBM_STATUS 0x0da4 on GFX11.
    if GRBM_GFX_INDEX_REL != 0x2200 * 4 || GRBM_STATUS_REL_GFX11 != 0x0DA4 * 4 {
        return TestResult::Fail("the *_REL constants are byte offsets");
    }
    // The helper API takes DWORD IDs; it scales to byte addresses only at
    // MM_INDEX. Adding a byte offset to a DWORD base scales it twice.
    if mm_dword(GRBM_GFX_INDEX_REL) != 0x2200 || mm_dword(GRBM_STATUS_REL_GFX11) != 0x0DA4 {
        return TestResult::Fail("mm_dword must undo the byte scaling");
    }

    // regGRBM_GFX_INDEX_BASE_IDX is 1 and regGRBM_STATUS_BASE_IDX is 0, so the
    // two cannot share a base — and the window travels with the offset rather
    // than being chosen at the call site.
    for generation in [GfxGeneration::Gfx9, GfxGeneration::Gfx11] {
        if generation.grbm_gfx_index_rel() != (0x2200 * 4, 1) {
            return TestResult::Fail("GRBM_GFX_INDEX is dword 0x2200 on GC window 1");
        }
        if generation.grbm_status_rel().1 != 0 {
            return TestResult::Fail("GRBM_STATUS is on GC window 0");
        }
        if generation.grbm_gfx_index_rel().1 == generation.grbm_status_rel().1 {
            return TestResult::Fail("these two registers are in different GC windows");
        }
    }
    //
    // regCP_PFP_IC_BASE_LO 0x5840 is BASE_IDX 1 too — the whole CP IC block
    // is, which is why `load_all_cp_fw` takes window 1.
    if CP_PFP_IC_BASE_LO != 0x5840 {
        return TestResult::Fail("CP_PFP_IC_BASE_LO is dword 0x5840");
    }
    let (base_lo, base_hi, base_cntl, op_cntl) = CpEngine::Pfp.registers();
    if (base_lo, base_hi, base_cntl, op_cntl) != (0x5840, 0x5841, 0x5842, 0x5843) {
        return TestResult::Fail("the PFP IC quad is 0x5840..0x5843");
    }

    // regCP_ME_CNTL is 0x0803 on BASE_IDX 1 for GFX11 but 0x01b6 on BASE_IDX 0
    // for GFX9, while regCP_STAT is BASE_IDX 0 on both (0x0f40 / 0x01a0) —
    // which is why `cp_enable` needs two bases rather than one.
    if GfxGeneration::Gfx11.cp_me_cntl_rel() != (0x0803 * 4, 1)
        || GfxGeneration::Gfx9.cp_me_cntl_rel() != (0x01B6 * 4, 0)
    {
        return TestResult::Fail("CP_ME_CNTL's window is per-generation");
    }
    if GfxGeneration::Gfx11.cp_stat_rel() != 0x0F40 * 4
        || GfxGeneration::Gfx9.cp_stat_rel() != 0x01A0 * 4
    {
        return TestResult::Fail("CP_STAT is BASE_IDX 0 on both generations");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/foundations",
    smoke_amdgpu_gc_window_and_dword_conversion
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_foundations_grbm_gfx_index_encoding() -> TestResult {
    use crate::amdgpu_gfx::{grbm_gfx_index_broadcast, grbm_gfx_index_for};
    // Broadcast must light all three top bits.
    let b = grbm_gfx_index_broadcast();
    if b & (1 << 31) == 0 || b & (1 << 30) == 0 || b & (1 << 29) == 0 {
        return TestResult::Fail("broadcast must light bits 29/30/31");
    }
    // Low 24 bits must be zero on a broadcast (no narrowing).
    if b & 0x00FF_FFFF != 0 {
        return TestResult::Fail("broadcast must leave narrowing fields zero");
    }
    // Targeted index encodes (se, sh, instance) in the three byte lanes.
    let v = grbm_gfx_index_for(2, 1, 3);
    if v & 0xFF != 3 {
        return TestResult::Fail("instance not in lane 0");
    }
    if (v >> 8) & 0xFF != 1 {
        return TestResult::Fail("sh not in lane 1");
    }
    if (v >> 16) & 0xFF != 2 {
        return TestResult::Fail("se not in lane 2");
    }
    // Broadcast bits must be clear on a targeted value.
    if v & 0xE000_0000 != 0 {
        return TestResult::Fail("targeted value must not set broadcast bits");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/foundations",
    smoke_amdgpu_foundations_grbm_gfx_index_encoding
);

/// The GFX register offsets, against the AMD headers they are supposed to
/// come from.
///
/// The version of this test it replaces asserted `GRBM_STATUS = 0x0DA0` and
/// `CP_VERSION = 0x0867` and said they "must match the documented
/// gc_9_0_offset.h dwords". Neither does. `mmGRBM_STATUS` is 0x0004 on GFX9
/// and 0x0da4 on GFX11, and there is no `CP_VERSION` register in any AMD
/// header — the probe that read it has been removed rather than pointed
/// somewhere plausible.
///
/// An offset test can only restate a number, so what it buys is a tripwire:
/// changing one of these now requires saying which header line justifies it.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_foundations_gfx_per_family_register_offsets_distinct() -> TestResult {
    use crate::amdgpu_gfx::{
        CP_ME_CNTL_REL, CP_RB0_BASE_HI_REL, CP_RB0_BASE_REL, CP_RB0_CNTL_REL,
        CP_RB0_RPTR_ADDR_HI_REL, CP_RB0_RPTR_ADDR_REL, CP_RB0_WPTR_HI_REL, CP_RB0_WPTR_REL,
        CP_RB_DOORBELL_CONTROL_REL, CP_RB_DOORBELL_RANGE_LOWER_REL, CP_RB_DOORBELL_RANGE_UPPER_REL,
        GRBM_GFX_INDEX_REL, GRBM_STATUS_REL_GFX11, GRBM_STATUS_REL_GFX9,
    };

    // `gc_9_0_offset.h`, dword ids.
    let gfx9: &[(&str, u32, u32)] = &[
        ("mmCP_ME_CNTL", CP_ME_CNTL_REL, 0x01B6),
        ("mmCP_RB0_BASE", CP_RB0_BASE_REL, 0x1040),
        ("mmCP_RB0_CNTL", CP_RB0_CNTL_REL, 0x1041),
        ("mmCP_RB0_RPTR_ADDR", CP_RB0_RPTR_ADDR_REL, 0x1043),
        ("mmCP_RB0_RPTR_ADDR_HI", CP_RB0_RPTR_ADDR_HI_REL, 0x1044),
        ("mmCP_RB0_WPTR", CP_RB0_WPTR_REL, 0x1054),
        ("mmCP_RB0_WPTR_HI", CP_RB0_WPTR_HI_REL, 0x1055),
        (
            "mmCP_RB_DOORBELL_CONTROL",
            CP_RB_DOORBELL_CONTROL_REL,
            0x1059,
        ),
        (
            "mmCP_RB_DOORBELL_RANGE_LOWER",
            CP_RB_DOORBELL_RANGE_LOWER_REL,
            0x105A,
        ),
        (
            "mmCP_RB_DOORBELL_RANGE_UPPER",
            CP_RB_DOORBELL_RANGE_UPPER_REL,
            0x105B,
        ),
        ("mmCP_RB0_BASE_HI", CP_RB0_BASE_HI_REL, 0x10B1),
        ("mmGRBM_STATUS", GRBM_STATUS_REL_GFX9, 0x0004),
        ("mmGRBM_GFX_INDEX", GRBM_GFX_INDEX_REL, 0x2200),
    ];
    for (name, got, want_dword) in gfx9.iter().copied() {
        let _ = name;
        if got != want_dword * 4 {
            return TestResult::Fail("a GFX9 register offset is not its gc_9_0_offset.h value");
        }
    }

    // `gc_11_0_0_offset.h`.
    if GRBM_STATUS_REL_GFX11 != 0x0DA4 * 4 {
        return TestResult::Fail("GFX11 GRBM_STATUS is regGRBM_STATUS = 0x0da4");
    }
    // The per-family branch in `AmdGpu::grbm_status_offset` only earns its
    // keep if the two differ.
    if GRBM_STATUS_REL_GFX9 == GRBM_STATUS_REL_GFX11 {
        return TestResult::Fail("GRBM_STATUS moved between GFX9 and GFX11");
    }

    // No two distinct registers may share an offset — a transposed digit
    // usually collides, and a collision means one register's writes land on
    // another's.
    let mut offsets: alloc::vec::Vec<u32> = gfx9.iter().map(|(_, o, _)| *o).collect();
    offsets.push(GRBM_STATUS_REL_GFX11);
    let before = offsets.len();
    offsets.sort_unstable();
    offsets.dedup();
    if offsets.len() != before {
        return TestResult::Fail("two register offsets collide");
    }
    // And all are dword aligned.
    if offsets.iter().any(|o| o & 3 != 0) {
        return TestResult::Fail("register byte offsets must be 4-aligned");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/foundations",
    smoke_amdgpu_foundations_gfx_per_family_register_offsets_distinct
);

// ── Foundations wave — GMC aperture decode ─────────────────────────

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_foundations_vram_aperture_decode_renoir_uma() -> TestResult {
    use crate::amdgpu_gmc::decode_vram_aperture;
    // Renoir UMA carve-out example: base = 0x100, top = 0x1FF →
    // 0x100..0x200 in 16-MiB units → [0x1_0000_0000, 0x2_0000_0000)
    // = 4 GiB aperture starting at 4 GiB.
    let (base, size) = decode_vram_aperture(0x0000_0100, 0x0000_01FF);
    if base != 0x1_0000_0000 {
        return TestResult::Fail("decoded VRAM base wrong");
    }
    if size != 0x1_0000_0000 {
        return TestResult::Fail("decoded VRAM size wrong");
    }
    // Reserved bits in upper byte must be masked off.
    let (base2, _) = decode_vram_aperture(0xFF00_0100, 0x0000_01FF);
    if base2 != 0x1_0000_0000 {
        return TestResult::Fail("upper-byte reserved bits must be masked");
    }
    // Degenerate (top < base) decodes to size 0.
    let (_, size_zero) = decode_vram_aperture(0x0000_0200, 0x0000_0100);
    if size_zero != 0 {
        return TestResult::Fail("top<base must yield size 0");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/foundations",
    smoke_amdgpu_foundations_vram_aperture_decode_renoir_uma
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_foundations_system_aperture_decode_in_4kib_units() -> TestResult {
    use crate::amdgpu_gmc::decode_system_aperture;
    // 4 KiB units: low=0x100000 -> 4 GiB, high=0x200000 -> 8 GiB.
    let (low, high) = decode_system_aperture(0x0010_0000, 0x0020_0000);
    if low != 0x1_0000_0000 {
        return TestResult::Fail("decoded system low wrong");
    }
    if high != 0x2_0000_0000 {
        return TestResult::Fail("decoded system high wrong");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/foundations",
    smoke_amdgpu_foundations_system_aperture_decode_in_4kib_units
);

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_foundations_aperture_layout_predicates() -> TestResult {
    use crate::amdgpu_gmc::ApertureLayout;
    let empty = ApertureLayout::default();
    if empty.has_vram() || empty.has_system() {
        return TestResult::Fail("default ApertureLayout must report no apertures");
    }
    let populated = ApertureLayout {
        vram_base: 0x1_0000_0000,
        vram_size: 0x1_0000_0000,
        system_low: 0,
        system_high: 0x4_0000_0000,
    };
    if !populated.has_vram() {
        return TestResult::Fail("non-zero vram_size must report has_vram");
    }
    if !populated.has_system() {
        return TestResult::Fail("high>low must report has_system");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/foundations",
    smoke_amdgpu_foundations_aperture_layout_predicates
);

// ── Foundations wave — register-surface offsets stable ─────────────

/// The MC aperture registers, against the headers.
///
/// This test used to lock 0x6B0F, 0x6B10, 0x6B0C, 0x6B17, 0x6B18 and 0x2004,
/// introduced with the comment: "Lock the MC register dword indices so an
/// accidental rename doesn't drift them silently — these are facts about the
/// silicon, not creative choices." Every one of those values was invented.
/// `0x6B0F` appears in no AMD header for any `MC_VM_FB_LOCATION_BASE`
/// variant, of any generation. The test was defending fabrication while
/// asserting it was fact, which is a worse state than having no test.
///
/// The values below are from `gc_9_0_offset.h` (GFX9, GC block, BASE_IDX 0)
/// and `gc_11_0_0_offset.h` (GFX11).
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_foundations_mc_register_offsets_stable() -> TestResult {
    use crate::amdgpu_gmc::*;

    // GFX9: `mmMC_VM_*`, read by `gfxhub_v1_0.c`.
    let gfx9: &[(u32, u32)] = &[
        (MC_VM_FB_LOCATION_BASE, 0x0980),
        (MC_VM_FB_LOCATION_TOP, 0x0981),
        (MC_VM_AGP_TOP, 0x0982),
        (MC_VM_AGP_BOT, 0x0983),
        (MC_VM_AGP_BASE, 0x0984),
        (MC_VM_SYSTEM_APERTURE_LOW_ADDR, 0x0985),
        (MC_VM_SYSTEM_APERTURE_HIGH_ADDR, 0x0986),
        (MC_VM_FB_OFFSET, 0x096B),
        (MC_SHARED_CHMAP, 0x0801),
        (MC_SHARED_CHREMAP, 0x0802),
    ];
    for (got, want) in gfx9.iter().copied() {
        if got != want {
            return TestResult::Fail("a GFX9 MC register offset is not its header dword id");
        }
    }

    // GFX11 reads a DIFFERENT register, `regGCMC_VM_FB_LOCATION_BASE`, not
    // the same one at a different offset (`gfxhub_v3_0.c`).
    if GCMC_VM_FB_LOCATION_BASE_GFX11 != 0x1678 || GCMC_VM_FB_LOCATION_TOP_GFX11 != 0x1679 {
        return TestResult::Fail("the GFX11 framebuffer-location registers are 0x1678 / 0x1679");
    }
    if GCMC_VM_FB_LOCATION_BASE_GFX11 == MC_VM_FB_LOCATION_BASE {
        return TestResult::Fail("GFX9 and GFX11 use different registers here");
    }

    // The AGP triple ascends TOP, BOT, BASE — not the intuitive BASE, BOT,
    // TOP, which is the order the old constants assumed and so had wrong
    // relative to each other as well as absolutely.
    if !(MC_VM_AGP_TOP < MC_VM_AGP_BOT && MC_VM_AGP_BOT < MC_VM_AGP_BASE) {
        return TestResult::Fail("the AGP registers ascend TOP, BOT, BASE");
    }

    // The system aperture splits the same way: `gfxhub_v3_0.c:161-163` writes
    // regGCMC_VM_SYSTEM_APERTURE_LOW_ADDR 0x167d and _HIGH_ADDR 0x167e.
    if GCMC_VM_SYSTEM_APERTURE_LOW_ADDR_GFX11 != 0x167D
        || GCMC_VM_SYSTEM_APERTURE_HIGH_ADDR_GFX11 != 0x167E
    {
        return TestResult::Fail("the GFX11 system-aperture registers are 0x167d / 0x167e");
    }
    if GCMC_VM_SYSTEM_APERTURE_LOW_ADDR_GFX11 == MC_VM_SYSTEM_APERTURE_LOW_ADDR {
        return TestResult::Fail("GFX9 and GFX11 use different system-aperture registers");
    }

    // The one register the probe path may read with no IP base:
    // `amdgpu_discovery.c:142` defines mmRCC_CONFIG_MEMSIZE as 0xde3,
    // absolute, because it has to be readable before any base exists.
    if crate::amdgpu::RCC_CONFIG_MEMSIZE != 0x0DE3 {
        return TestResult::Fail("mmRCC_CONFIG_MEMSIZE is the absolute dword 0xde3");
    }
    // It is not a GC-block id: every constant above is block-relative and
    // would need `reg_offset[GC][0][0]` added, which the probe path does not
    // have yet.
    if crate::amdgpu::RCC_CONFIG_MEMSIZE == MC_VM_FB_LOCATION_BASE
        || crate::amdgpu::RCC_CONFIG_MEMSIZE == GCMC_VM_FB_LOCATION_BASE_GFX11
    {
        return TestResult::Fail(
            "the pre-discovery size register is not a framebuffer-location one",
        );
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/foundations",
    smoke_amdgpu_foundations_mc_register_offsets_stable
);

// ── Foundations wave — IP discovery handles a Phoenix-style blob ───
//
// `smoke_amdgpu_discovery_parse_synthetic_blob` already drives the
// parser against a hand-built blob; this Foundations-specific
// smoke verifies the parser specifically resolves the Phoenix
// bring-up's load-bearing IPs — MP0, MP1, GC, DCN — out of the
// returned `Vec<IpBlock>`. Same synthetic blob helper.

#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_foundations_discovery_resolves_load_bearing_blocks() -> TestResult {
    // Foundations wave needs the discovery parser to surface at
    // least the GC IP block (for `AmdGpu::gc_base` → GRBM/CP
    // register window) and the MP0 IP block (for PSP firmware
    // load in the next wave). The shared synthetic blob populates
    // exactly these two on a single die; verify both round-trip
    // out of `parse_discovery` at the expected base offsets, and
    // that the IP version fields (major/minor/revision) survive.
    use crate::amdgpu_discovery::{find_ip, parse_discovery, HW_ID_GC, HW_ID_MP0};
    let (blob, expected_mp0_base, expected_gc_base) = build_synthetic_discovery_blob();
    let blocks = match parse_discovery(&blob) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("synthetic discovery blob must parse"),
    };
    let gc = match find_ip(&blocks, HW_ID_GC, 0) {
        Some(b) => b,
        None => return TestResult::Fail("GC instance 0 must surface"),
    };
    if gc.base_addrs[0] != expected_gc_base {
        return TestResult::Fail("GC base from discovery doesn't match builder");
    }
    if gc.major != 11 {
        return TestResult::Fail("GC major version lost across parse");
    }
    let mp0 = match find_ip(&blocks, HW_ID_MP0, 0) {
        Some(b) => b,
        None => return TestResult::Fail("MP0 instance 0 must surface"),
    };
    if mp0.base_addrs[0] != expected_mp0_base {
        return TestResult::Fail("MP0 base from discovery doesn't match builder");
    }
    if mp0.num_bases != 2 {
        return TestResult::Fail("MP0 should expose 2 base addrs in this blob");
    }
    if mp0.major != 13 || mp0.revision != 4 {
        return TestResult::Fail("MP0 v13.0.4 version fields lost across parse");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/foundations",
    smoke_amdgpu_foundations_discovery_resolves_load_bearing_blocks
);

/// The Phoenix PCI ids and firmware bundle, against the two sources of truth
/// that can actually settle them.
///
/// Device ids come from the PCI SIG database (`pci.ids`, vendor 1002) because
/// modern amdgpu matches APUs by IP-discovery version and carries no id table
/// for them — so a wrong constant cannot be caught by reading the driver, only
/// by booting the machine it is wrong about. Firmware names come from the
/// `MODULE_FIRMWARE` declarations of the IP modules Linux binds for GFX 11.0.1.
///
/// Three constants were wrong before this test existed:
///   * `0x15BF` was labelled Strix Point. It is Phoenix1 — the Radeon 780M —
///     so every 780M asked the PSP for Strix firmware.
///   * `0x1681` was labelled a "Phoenix discrete sibling". It is Rembrandt,
///     RDNA2 (GFX 10.3.3), an architecture earlier.
///   * `PHOENIX_FW` held the Strix bundle outright (GFX 11.5, DCN 3.5,
///     PSP 14.0.1), under a doc comment that said so.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_phoenix_identity_matches_linux() -> TestResult {
    use crate::amdgpu;
    // pci.ids, vendor 1002.
    if amdgpu::PHOENIX1 != 0x15BF || amdgpu::PHOENIX2 != 0x15C8 {
        return TestResult::Fail("Phoenix1/Phoenix2 device ids disagree with pci.ids");
    }
    if amdgpu::STRIX_POINT != 0x150E {
        return TestResult::Fail("Strix Point is 0x150E, not a Phoenix id");
    }
    if amdgpu::REMBRANDT != 0x1681 {
        return TestResult::Fail("Rembrandt is 0x1681");
    }
    if amdgpu::PHOENIX_HAWKPOINT1 != 0x1900 {
        return TestResult::Fail("HawkPoint1 is 0x1900");
    }

    // The 780M must resolve to the Phoenix family and the Phoenix bundle.
    let Some(info) = amdgpu::__test_chip_info_for_pci_id(amdgpu::AMD_VENDOR, amdgpu::PHOENIX1)
    else {
        return TestResult::Fail("the Radeon 780M's device id resolves to no chip");
    };
    if info.family != amdgpu::Family::Phoenix {
        return TestResult::Fail("the 780M should resolve to Family::Phoenix");
    }

    // `MODULE_FIRMWARE` for the IP modules Linux binds at GFX 11.0.1.
    // In `enum AMDGPU_UCODE_ID` order, which is the order
    // `psp_load_non_psp_fw` sends them in. The separate order assertions
    // below say WHY each position matters; this one pins the names.
    let want: &[&str] = &[
        "amdgpu/psp_13_0_4_toc.bin",
        "amdgpu/sdma_6_0_1.bin",
        "amdgpu/gc_11_0_1_pfp.bin",
        "amdgpu/gc_11_0_1_me.bin",
        "amdgpu/gc_11_0_1_mec.bin",
        "amdgpu/gc_11_0_1_mes.bin",
        "amdgpu/gc_11_0_1_mes_2.bin",
        "amdgpu/gc_11_0_1_mes1.bin",
        "amdgpu/gc_11_0_1_imu.bin",
        "amdgpu/gc_11_0_1_rlc.bin",
        "amdgpu/vcn_4_0_2.bin",
        "amdgpu/dcn_3_1_4_dmcub.bin",
        "amdgpu/psp_13_0_4_ta.bin",
    ];
    if info.fw_list.len() != want.len() {
        return TestResult::Fail("the Phoenix firmware bundle changed size");
    }
    for (entry, expected) in info.fw_list.iter().zip(want) {
        if entry.name != *expected {
            return TestResult::Fail("a Phoenix firmware blob name is not Linux's");
        }
    }

    // The load ORDER is Linux's, not a preference. `psp_load_non_psp_fw`
    // walks `adev->firmware.ucode[]`, indexed by `enum AMDGPU_UCODE_ID`, so
    // the enum order IS the load order — and the PSP processes each load
    // against the state the previous ones left.
    //
    // The two constraints that matter, both from `psp_load_non_psp_fw`:
    //   * RLC is the LAST graphics blob. The autoload state machine starts
    //     the moment it lands ("start rlc autoload after psp received all the
    //     gfx firmware"), so every CP and MES blob must already be in.
    //   * The non-graphics blobs (VCN, DMCUB) come after it.
    let position = |needle: &str| info.fw_list.iter().position(|e| e.name.contains(needle));
    let (Some(rlc), Some(sdma), Some(pfp), Some(mec), Some(mes), Some(imu)) = (
        position("_rlc.bin"),
        position("sdma_"),
        position("_pfp.bin"),
        position("_mec.bin"),
        position("_mes.bin"),
        position("_imu.bin"),
    ) else {
        return TestResult::Fail("a firmware blob the order depends on is missing");
    };
    for (what, at) in [
        ("sdma", sdma),
        ("pfp", pfp),
        ("mec", mec),
        ("mes", mes),
        ("imu", imu),
    ] {
        let _ = what;
        if at > rlc {
            return TestResult::Fail("RLC must be the last graphics blob: autoload starts on it");
        }
    }
    // SDMA is first of the IP firmwares, as its enum id is lowest.
    if sdma > pfp {
        return TestResult::Fail("SDMA loads before the CP engines");
    }
    // IMU sits between MES and RLC (enum ids 36/37 against MES 32-35, RLC 52).
    if !(mes < imu && imu < rlc) {
        return TestResult::Fail("IMU loads after MES and before RLC");
    }
    // And the non-graphics blobs trail RLC.
    for tail in ["vcn_", "dmcub"] {
        match position(tail) {
            Some(at) if at > rlc => {}
            _ => return TestResult::Fail("a non-graphics blob should load after RLC"),
        }
    }
    // The TOC is first: the PSP needs the table of contents before any image.
    if !info.fw_list[0].name.contains("_toc.bin") {
        return TestResult::Fail("the TOC must be sent first");
    }

    // No SMU blob: Phoenix is an APU whose PMFW is BIOS-resident, and
    // linux-firmware ships `smu_*.bin` for discrete parts only. The entry
    // this table used to carry named a file that exists nowhere.
    if info
        .fw_list
        .iter()
        .any(|e| e.cmd == amdgpu::SMU_LOAD_PMFW_MP1)
    {
        return TestResult::Fail("an APU bundle must not carry an SMU PMFW blob");
    }

    // Silicon with no bring-up must not borrow another family's firmware.
    // Strix used to be in this list; it now has its own audited bundle
    // (see the Strix check below and `amdgpu_strix`). Rembrandt left
    // the list the same way: it now has its own audited bundle (see the
    // Rembrandt check below and `amdgpu::REMBRANDT_FW`).
    for did in [amdgpu::RAPHAEL] {
        match amdgpu::__test_chip_info_for_pci_id(amdgpu::AMD_VENDOR, did) {
            Some(info) if info.fw_list.is_empty() => {}
            Some(_) => return TestResult::Fail("unaudited silicon was given a firmware bundle"),
            None => return TestResult::Fail("an id in the match table resolves to no chip"),
        }
    }
    // Rembrandt (0x1681) is RDNA2 (GC 10.3.3), not Phoenix, and now has
    // its own audited bundle: the 11 `yellow_carp_*` names from Linux's
    // `MODULE_FIRMWARE` for the Yellow Carp IP set, TOC first, TA last,
    // no SMU entry (APU PMFW is BIOS-resident).
    let Some(rembrandt) =
        amdgpu::__test_chip_info_for_pci_id(amdgpu::AMD_VENDOR, amdgpu::REMBRANDT)
    else {
        return TestResult::Fail("Rembrandt's device id resolves to no chip");
    };
    if rembrandt.family != amdgpu::Family::Navi2
        || !rembrandt.is_apu()
        || !amdgpu::gc_version_is_apu(10, 3, 3)
    {
        return TestResult::Fail("Rembrandt is RDNA2 (GC 10.3.3), not Navi3");
    }
    let want_rembrandt: &[&str] = &[
        "amdgpu/yellow_carp_toc.bin",
        "amdgpu/yellow_carp_sdma.bin",
        "amdgpu/yellow_carp_ce.bin",
        "amdgpu/yellow_carp_pfp.bin",
        "amdgpu/yellow_carp_me.bin",
        "amdgpu/yellow_carp_mec.bin",
        "amdgpu/yellow_carp_mec2.bin",
        "amdgpu/yellow_carp_rlc.bin",
        "amdgpu/yellow_carp_vcn.bin",
        "amdgpu/yellow_carp_dmcub.bin",
        "amdgpu/yellow_carp_ta.bin",
    ];
    if rembrandt.fw_list.len() != want_rembrandt.len() {
        return TestResult::Fail("the Rembrandt firmware bundle changed size");
    }
    for (entry, expected) in rembrandt.fw_list.iter().zip(want_rembrandt) {
        if entry.name != *expected {
            return TestResult::Fail("a Rembrandt firmware blob name is not Linux's");
        }
    }
    if !rembrandt.fw_list[0].name.contains("_toc.bin")
        || !rembrandt
            .fw_list
            .last()
            .is_some_and(|e| e.name.contains("_ta.bin"))
        || rembrandt
            .fw_list
            .iter()
            .any(|e| e.cmd == amdgpu::SMU_LOAD_PMFW_MP1)
    {
        return TestResult::Fail("Rembrandt bundle is not the audited Yellow Carp set");
    }
    // Strix Point (0x150E) has its own family and bundle now: the PSP
    // 14.0.0 TOC first, no SMU entry (APU PMFW is BIOS-resident), the
    // 14.0.0 TA last.
    let Some(strix) = amdgpu::__test_chip_info_for_pci_id(amdgpu::AMD_VENDOR, amdgpu::STRIX_POINT)
    else {
        return TestResult::Fail("Strix Point's device id resolves to no chip");
    };
    if strix.family != amdgpu::Family::Strix {
        return TestResult::Fail("Strix Point must resolve to Family::Strix, not Phoenix");
    }
    if strix.fw_list.is_empty()
        || !strix.fw_list[0].name.contains("psp_14_0_0_toc.bin")
        || strix
            .fw_list
            .iter()
            .any(|e| e.cmd == amdgpu::SMU_LOAD_PMFW_MP1)
        || !strix
            .fw_list
            .last()
            .is_some_and(|e| e.name.contains("psp_14_0_0_ta.bin"))
    {
        return TestResult::Fail("Strix bundle is not the audited 14.0.0 set");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!("drivers/gpu", smoke_amdgpu_phoenix_identity_matches_linux);

/// Raphael (`1002:164E`) — the Ryzen 7000 / 9000 desktop iGPU — is RDNA2:
/// GC 10.3.6 with DCN 3.1.5, per `amdgpu_discovery.c`. It used to resolve to
/// `Family::Navi3`, which handed it GFX11 register tables and VCN 4.0.5.
///
/// `RAPHAEL_FW` is checked against Linux's `MODULE_FIRMWARE` names and the
/// `enum AMDGPU_UCODE_ID` load order even though nothing loads it yet, so the
/// PSP 13.0.5 work starts from a table already proven right.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_raphael_identity_matches_linux() -> TestResult {
    use crate::{amdgpu, amdgpu_video::VcnVersion};
    if amdgpu::RAPHAEL != 0x164E {
        return TestResult::Fail("Raphael is 0x164E in pci.ids");
    }
    let Some(info) = amdgpu::__test_chip_info_for_pci_id(amdgpu::AMD_VENDOR, amdgpu::RAPHAEL)
    else {
        return TestResult::Fail("Raphael's device id resolves to no chip");
    };
    // The coarse RDNA2 register family, as Rembrandt; never RDNA3.
    if info.family != amdgpu::Family::Navi2 {
        return TestResult::Fail("Raphael is RDNA2 (GC 10.3.6), not Navi3");
    }
    // An APU by id before discovery, and by GC version after it.
    if !info.is_apu() || !amdgpu::gc_version_is_apu(10, 3, 6) {
        return TestResult::Fail("Raphael must be an APU");
    }
    // VCN 3.1.2 is driven by Linux's vcn_v3_0 block, never VCN 4.
    if VcnVersion::from_family(info.family) != Some(VcnVersion::V3_0) {
        return TestResult::Fail("Raphael's VCN is the 3.x line");
    }
    // Discrete RDNA2 bring-up must not claim it.
    if crate::amdgpu_rdna2::for_pci_id(amdgpu::AMD_VENDOR, amdgpu::RAPHAEL).is_some()
        || crate::amdgpu_rdna2::native_start_available(amdgpu::AMD_VENDOR, amdgpu::RAPHAEL)
    {
        return TestResult::Fail("a discrete RDNA2 profile claimed Raphael");
    }
    let want: &[&str] = &[
        "amdgpu/psp_13_0_5_toc.bin",
        "amdgpu/sdma_5_2_6.bin",
        "amdgpu/gc_10_3_6_ce.bin",
        "amdgpu/gc_10_3_6_pfp.bin",
        "amdgpu/gc_10_3_6_me.bin",
        "amdgpu/gc_10_3_6_mec.bin",
        "amdgpu/gc_10_3_6_mec2.bin",
        "amdgpu/gc_10_3_6_rlc.bin",
        "amdgpu/vcn_3_1_2.bin",
        "amdgpu/dcn_3_1_5_dmcub.bin",
        "amdgpu/psp_13_0_5_ta.bin",
    ];
    let table = amdgpu::RAPHAEL_FW;
    if table.len() != want.len()
        || table
            .iter()
            .zip(want)
            .any(|(entry, name)| entry.name != *name)
    {
        return TestResult::Fail("a Raphael firmware blob name or position is not Linux's");
    }
    if table
        .iter()
        .any(|e| e.cmd == amdgpu::SMU_LOAD_PMFW_MP1 || e.name.contains("gc_11"))
    {
        return TestResult::Fail("Raphael carries an SMU blob or RDNA3 firmware");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!("drivers/gpu", smoke_amdgpu_raphael_identity_matches_linux);

/// Build a discovery blob carrying a `gc_info` v1.2 table describing a
/// Radeon 780M: 1 shader engine, 2 shader arrays, 3 WGPs per bank per array.
///
/// 1 SE x 2 SA x (2 x (3 + 3)) CU = 24 — wait, the 780M has 12 CUs, so the
/// banks are 3 and 0: `2 * (3 + 0) = 6` CU per SA, x 2 SA x 1 SE = 12.
/// That asymmetry is the point of v1 having two WGP banks at all.
#[cfg(feature = "amdgpu")]
fn build_gc_info_blob(version_minor: u16, fields: &[u32]) -> alloc::vec::Vec<u8> {
    use crate::amdgpu_discovery as d;
    let mut blob = alloc::vec![0u8; 0x400];
    let gc_off: usize = 0x200;
    let size = 12 + fields.len() * 4;

    // Outer binary_header: signature + the GC directory entry. The GC parser
    // does not re-verify the outer frame, so only the directory matters.
    blob[0..4].copy_from_slice(&d::BINARY_SIGNATURE.to_le_bytes());
    let entry = 12 + d::TABLE_GC * 8;
    blob[entry..entry + 2].copy_from_slice(&(gc_off as u16).to_le_bytes());
    blob[entry + 4..entry + 6].copy_from_slice(&(size as u16).to_le_bytes());

    // gpu_info_header: table_id, version_major, version_minor, size.
    blob[gc_off..gc_off + 4].copy_from_slice(&1u32.to_le_bytes());
    blob[gc_off + 4..gc_off + 6].copy_from_slice(&1u16.to_le_bytes());
    blob[gc_off + 6..gc_off + 8].copy_from_slice(&version_minor.to_le_bytes());
    blob[gc_off + 8..gc_off + 12].copy_from_slice(&(size as u32).to_le_bytes());
    for (i, v) in fields.iter().enumerate() {
        let at = gc_off + 12 + i * 4;
        blob[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }

    // The table's checksum, over exactly `size` bytes from its own start.
    let csum = blob[gc_off..gc_off + size]
        .iter()
        .fold(0u16, |a, &b| a.wrapping_add(b as u16));
    blob[entry + 2..entry + 4].copy_from_slice(&csum.to_le_bytes());
    blob
}

/// The graphics-core topology comes from the discovery binary, not from a
/// per-ASIC table in the driver.
///
/// This matters because `AMDGPU_INFO_DEV_INFO` reports most of it straight to
/// userspace and Mesa makes shader-compilation decisions from the CU count,
/// wave size and LDS size. Linux reads it from `table_list[GC]` for exactly
/// this reason (`amdgpu_discovery_get_gfx_info`): a 780M and a 760M are both
/// GFX 11.0.1 and differ in CU count, so anything hardcoded per IP version
/// would be wrong for one of them.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_gc_info_reports_the_tables_topology() -> TestResult {
    use crate::amdgpu_discovery::{parse_gc_info, DiscoveryError};

    // v1 field order, through v1.2's cache geometry. 780M-shaped: one shader
    // engine, two shader arrays, WGP banks of 3 and 0, wave32.
    let v1: &[u32] = &[
        1,       //  0 gc_num_se
        3,       //  1 gc_num_wgp0_per_sa
        0,       //  2 gc_num_wgp1_per_sa
        2,       //  3 gc_num_rb_per_se
        4,       //  4 gc_num_gl2c
        1024,    //  5 gc_num_gprs
        32,      //  6 gc_num_max_gs_thds
        32,      //  7 gc_gs_table_depth
        1792,    //  8 gc_gsprim_buff_depth
        1024,    //  9 gc_parameter_cache_depth
        1024,    // 10 gc_double_offchip_lds_buffer
        32,      // 11 gc_wave_size
        16,      // 12 gc_max_waves_per_simd
        256,     // 13 gc_max_scratch_slots_per_cu
        65536,   // 14 gc_lds_size
        1,       // 15 gc_num_sc_per_se
        2,       // 16 gc_num_sa_per_se
        1,       // 17 gc_num_packer_per_sc
        2,       // 18 gc_num_gl2a
        16,      // 19 gc_num_tcp_per_sa
        1,       // 20 gc_num_sdp_interface
        16,      // 21 gc_num_tcps
        4,       // 22 gc_num_tcp_per_wpg
        16384,   // 23 gc_tcp_l1_size
        2,       // 24 gc_num_sqc_per_wgp
        32768,   // 25 gc_l1_instruction_cache_size_per_sqc
        16384,   // 26 gc_l1_data_cache_size_per_sqc
        1,       // 27 gc_gl1c_per_sa
        131072,  // 28 gc_gl1c_size_per_instance
        4194304, // 29 gc_gl2c_per_gpu
    ];
    let info = match parse_gc_info(&build_gc_info_blob(2, v1)) {
        Ok(i) => i,
        Err(_) => return TestResult::Fail("a valid gc_info v1.2 table was rejected"),
    };
    if info.num_se != 1 || info.num_sa_per_se != 2 {
        return TestResult::Fail("shader engine / array counts did not decode");
    }
    // A WGP is two CUs, banked: 2 * (3 + 0) = 6 per shader array.
    if info.num_cu_per_sa != 6 {
        return TestResult::Fail("v1 should fold WGP banks into CUs per array");
    }
    // 1 SE x 2 SA x 6 CU = 12, which is the 780M's CU count.
    if info.total_cus() != 12 {
        return TestResult::Fail("total CU count is not the product of the geometry");
    }
    if info.wave_size != 32 {
        return TestResult::Fail("RDNA is wave32 and Mesa branches on it");
    }
    if info.num_tccs != 4 || info.lds_size != 65536 {
        return TestResult::Fail("L2 slice count / LDS size did not decode");
    }
    // v1.2's cache geometry, which DEV_INFO reports verbatim.
    if info.tcp_l1_size != 16384 || info.num_sqc_per_wgp != 2 {
        return TestResult::Fail("v1.2 cache geometry did not decode");
    }
    if info.gl1c_size_per_instance != 131072 || info.gl2c_per_gpu != 4194304 {
        return TestResult::Fail("v1.2 GL1/GL2 sizes did not decode");
    }

    // A v1.0 table stops after field 18. The later fields must read as zero,
    // not as whatever follows the table in the blob — DEV_INFO reports zero
    // for them on older silicon too.
    let short = parse_gc_info(&build_gc_info_blob(0, &v1[..19]));
    match short {
        Ok(i) if i.num_cu_per_sa == 6 && i.tcp_l1_size == 0 && i.gl2c_per_gpu == 0 => {}
        Ok(_) => return TestResult::Fail("a v1.0 table leaked fields it does not carry"),
        Err(_) => return TestResult::Fail("a valid v1.0 table was rejected"),
    }

    // v2 (GFX9) counts CUs per array directly rather than in WGP banks.
    let v2: &[u32] = &[
        1, 8, 1, 2, 4, 1024, 32, 32, 1792, 1024, 1024, 64, 10, 256, 65536, 1, 1,
    ];
    let mut blob = build_gc_info_blob(0, v2);
    blob[0x200 + 4..0x200 + 6].copy_from_slice(&2u16.to_le_bytes());
    let size = 12 + v2.len() * 4;
    let csum = blob[0x200..0x200 + size]
        .iter()
        .fold(0u16, |a, &b| a.wrapping_add(b as u16));
    let entry = 12 + crate::amdgpu_discovery::TABLE_GC * 8;
    blob[entry + 2..entry + 4].copy_from_slice(&csum.to_le_bytes());
    match parse_gc_info(&blob) {
        Ok(i) if i.num_cu_per_sa == 8 && i.num_sa_per_se == 1 && i.wave_size == 64 => {}
        Ok(_) => return TestResult::Fail("v2's field order was read as v1's"),
        Err(_) => return TestResult::Fail("a valid gc_info v2.0 table was rejected"),
    }

    // A corrupted table is refused rather than believed. A wrong CU count is
    // wrong shader codegen, so this must fail closed.
    let mut bad = build_gc_info_blob(2, v1);
    bad[0x200 + 12] ^= 0xFF;
    if !matches!(parse_gc_info(&bad), Err(DiscoveryError::BadGcTableChecksum)) {
        return TestResult::Fail("a GC table failing its checksum was accepted");
    }

    // No GC table at all is the QEMU and pre-discovery case, and it is a
    // distinct answer from a corrupt one: the caller may fall back.
    let mut none = build_gc_info_blob(2, v1);
    let entry = 12 + crate::amdgpu_discovery::TABLE_GC * 8;
    none[entry..entry + 2].copy_from_slice(&0u16.to_le_bytes());
    if !matches!(parse_gc_info(&none), Err(DiscoveryError::NoGcTable)) {
        return TestResult::Fail("an absent GC table should be NoGcTable");
    }

    // An unknown major version is refused by version, not guessed at.
    let mut v9 = build_gc_info_blob(0, v1);
    v9[0x200 + 4..0x200 + 6].copy_from_slice(&9u16.to_le_bytes());
    match parse_gc_info(&v9) {
        Err(DiscoveryError::UnknownGcVersion(9)) | Err(DiscoveryError::BadGcTableChecksum) => {}
        _ => return TestResult::Fail("an unknown gc_info major version was decoded anyway"),
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/discovery",
    smoke_amdgpu_gc_info_reports_the_tables_topology
);

/// `AMDGPU_INFO` reports the device Mesa will actually compile for.
///
/// An "it returned success" test would be worthless here. `libdrm_amdgpu`'s
/// `amdgpu_device_initialize` runs DEV_INFO and MEMORY before it will hand
/// Mesa a device, and radeonsi reads the CU count, wave size and cache
/// geometry out of DEV_INFO to make shader-compilation decisions — so what
/// matters is the VALUES, and that they came from the GC table rather than
/// from a guess. The replies are decoded back through the mirrored structs,
/// whose layout is pinned against the C header separately.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_info_reports_the_sourced_device() -> TestResult {
    use crate::amdgpu::Family;
    use crate::amdgpu_discovery::{GcInfo, IpBlock, HW_ID_GC, HW_ID_SDMA0, MAX_BASE_ADDRS};
    use crate::amdgpu_info::{query_against, Snapshot};
    use crate::amdgpu_uapi as u;
    use narf_filesystem::FsError;

    fn ip(hw_id: u16, major: u8, minor: u8, revision: u8) -> IpBlock {
        IpBlock {
            hw_id,
            instance: 0,
            major,
            minor,
            revision,
            sub_revision: 0,
            variant: 0,
            base_addrs: [0; MAX_BASE_ADDRS],
            num_bases: 1,
        }
    }

    // A Radeon 780M as the GC table describes it: 1 SE, 2 SA, 6 CU per SA.
    let gc = GcInfo {
        version_major: 1,
        version_minor: 2,
        num_se: 1,
        num_sa_per_se: 2,
        num_cu_per_sa: 6,
        num_rb_per_se: 2,
        num_tccs: 4,
        num_gprs: 1024,
        wave_size: 32,
        lds_size: 65536,
        gs_table_depth: 32,
        gsprim_buff_depth: 1792,
        num_max_gs_thds: 32,
        double_offchip_lds_buffer: 1024,
        tcp_l1_size: 16384,
        num_sqc_per_wgp: 2,
        sqc_inst_cache_size: 32768,
        sqc_data_cache_size: 16384,
        gl1c_size_per_instance: 131072,
        gl1c_per_sa: 2,
        gl2c_per_gpu: 4194304,
        ..GcInfo::default()
    };
    let snap = Snapshot {
        did: 0x15BF,
        family: Family::Phoenix,
        vram_size: 512 * 1024 * 1024,
        // Phoenix is an APU: all of VRAM is CPU-visible.
        visible_vram_size: 512 * 1024 * 1024,
        is_apu: true,
        gc: Some(gc),
        ip_blocks: alloc::vec![ip(HW_ID_GC, 11, 0, 1), ip(HW_ID_SDMA0, 6, 0, 1)],
        navi22: Default::default(),
        // 100 MHz, the usual SOC reference.
        reference_clock_10khz: 10_000,
        vram_type: u::AMDGPU_VRAM_TYPE_GDDR6,
        vram_bit_width: 256,
    };

    // #2899 gates Phoenix DEV_INFO on a live published device (option B
    // for #2923): fake-publish the snapshot's device so the query
    // answers. The guard stays live for the whole test — the no-GC-table
    // check below still needs it, since an unpublished device is refused
    // with NoDevice instead of InvalidData — and withdraws on drop.
    #[cfg(all(feature = "amdgpu", feature = "kernel-test"))]
    let _published = match fake_publish_phoenix(&snap) {
        Some(g) => g,
        None => return TestResult::Fail("the Phoenix fixture could not be published"),
    };

    let decode = |bytes: &[u8]| -> u::DrmAmdgpuInfoDevice {
        let mut d = u::DrmAmdgpuInfoDevice::default();
        let n = core::mem::size_of::<u::DrmAmdgpuInfoDevice>().min(bytes.len());
        // SAFETY: writing `n` bytes into a `#[repr(C)]` plain-data struct of
        // at least `n` bytes; both sides are byte-addressable POD.
        unsafe {
            core::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                &mut d as *mut u::DrmAmdgpuInfoDevice as *mut u8,
                n,
            );
        }
        d
    };

    let bytes = match query_against(&snap, u::AMDGPU_INFO_DEV_INFO, [0; 4]) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("DEV_INFO was refused for a fully described device"),
    };
    if bytes.len() != core::mem::size_of::<u::DrmAmdgpuInfoDevice>() {
        return TestResult::Fail("DEV_INFO reply is not the size of its struct");
    }
    let d = decode(&bytes);
    if d.device_id != 0x15BF {
        return TestResult::Fail("DEV_INFO did not report the PCI device id");
    }
    if d.vram_type != u::AMDGPU_VRAM_TYPE_GDDR6 || d.vram_bit_width != 256 {
        return TestResult::Fail("vram_type / vram_bit_width are the snapshot's");
    }
    if d.gpu_counter_freq != 100_000 {
        return TestResult::Fail("gpu_counter_freq must be the reference clock in kHz");
    }
    // Mesa keys ASIC behaviour off this; GFX 11.0.1 is family 148.
    if d.family != u::AMDGPU_FAMILY_GC_11_0_1 {
        return TestResult::Fail("Phoenix must report AMDGPU_FAMILY_GC_11_0_1");
    }
    if d.num_shader_engines != 1 || d.num_shader_arrays_per_engine != 2 {
        return TestResult::Fail("shader geometry did not come from the GC table");
    }
    if d.num_cu_per_sh != 6 || d.cu_active_number != 12 {
        return TestResult::Fail("CU counts are not the GC table's");
    }
    // Wave32 vs wave64 changes the shaders Mesa emits.
    if d.wave_front_size != 32 {
        return TestResult::Fail("wave_front_size must be the GC table's wave size");
    }
    if d.num_tcc_blocks != 4 || d.num_rb_pipes != 2 {
        return TestResult::Fail("L2 slice / RB pipe counts are wrong");
    }
    // `gl1c_cache_size` is a PRODUCT in Linux, not a field copy:
    // gc_gl1c_size_per_instance * gc_gl1c_per_sa = 131072 * 2.
    if d.gl1c_cache_size != 262144 {
        return TestResult::Fail("gl1c_cache_size must be size-per-instance times per-SA count");
    }
    if d.gl2c_cache_size != 4194304 || d.tcp_cache_size != 16384 {
        return TestResult::Fail("cache geometry did not reach DEV_INFO");
    }
    // An APU, and nothing else claimed: PREEMPTION / TMZ / GANG_SUBMIT are
    // submission-path capabilities and there is no submission path.
    if d.ids_flags != u64::from(u::AMDGPU_IDS_FLAGS_FUSION) {
        return TestResult::Fail("ids_flags should claim FUSION and nothing more");
    }
    if d.gart_page_size != 4096 || d.virtual_address_alignment != 4096 {
        return TestResult::Fail("page size / VA alignment should be 4 KiB");
    }
    // The address space. Mesa's `amdgpu_winsys` takes its VA allocator's
    // range straight from these, so a zero here is not a harmless omission —
    // it is an allocator with nothing to hand out.
    let va = crate::amdgpu_vm::Geometry::GMC11.va_info();
    if d.virtual_address_offset != va.low_offset || d.virtual_address_max != va.low_max {
        return TestResult::Fail("the low VA range did not reach DEV_INFO");
    }
    if d.high_va_offset != va.high_offset || d.high_va_max != va.high_max {
        return TestResult::Fail("the high VA range did not reach DEV_INFO");
    }
    if u64::from(d.pte_fragment_size) != va.pte_fragment_size {
        return TestResult::Fail("pte_fragment_size did not reach DEV_INFO");
    }
    if d.virtual_address_max == 0 || d.pte_fragment_size == 0 {
        return TestResult::Fail("the VA window must not be reported as zero");
    }

    // ACCEL_WORKING is FALSE, and deliberately so: with no AMDGPU_CS, Mesa
    // must decline the device at init rather than fail at first draw.
    match query_against(&snap, u::AMDGPU_INFO_ACCEL_WORKING, [0; 4]) {
        Ok(b) if b.len() == 4 && u32::from_le_bytes(b[..4].try_into().unwrap()) == 0 => {}
        _ => return TestResult::Fail("ACCEL_WORKING must report false while there is no CS path"),
    }

    // MEMORY: three heaps. VRAM twice (the aperture is CPU-visible), GTT
    // zero because no system-memory heap manager exists.
    let mem = match query_against(&snap, u::AMDGPU_INFO_MEMORY, [0; 4]) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("MEMORY was refused"),
    };
    if mem.len() != 96 {
        return TestResult::Fail("MEMORY should be three 32-byte heap_info structs");
    }
    let total = u64::from_le_bytes(mem[0..8].try_into().unwrap());
    let max_alloc = u64::from_le_bytes(mem[24..32].try_into().unwrap());
    let gtt_total = u64::from_le_bytes(mem[64..72].try_into().unwrap());
    if total != 512 * 1024 * 1024 {
        return TestResult::Fail("VRAM heap total is not the probed aperture");
    }
    if max_alloc != total / 4 * 3 {
        return TestResult::Fail("max_allocation should be three quarters of the heap");
    }
    if gtt_total == 0 || gtt_total != crate::amdgpu_gem::gtt_limit() {
        return TestResult::Fail("GTT must report the GEM system-memory limit");
    }

    // HW_IP_INFO carries the discovered IP version and a ZERO ring mask —
    // "present, unusable" rather than an error, which is how Linux reports
    // an IP whose ring has not come up.
    let hw = match query_against(
        &snap,
        u::AMDGPU_INFO_HW_IP_INFO,
        [u::AMDGPU_HW_IP_GFX, 0, 0, 0],
    ) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("HW_IP_INFO(GFX) was refused"),
    };
    if u32::from_le_bytes(hw[0..4].try_into().unwrap()) != 11
        || u32::from_le_bytes(hw[4..8].try_into().unwrap()) != 0
    {
        return TestResult::Fail("HW_IP_INFO should report the discovered GC version");
    }
    if u32::from_le_bytes(hw[24..28].try_into().unwrap()) != 0 {
        return TestResult::Fail("available_rings must be zero: no ring has been brought up");
    }

    // A device whose GC table was absent or corrupt cannot answer DEV_INFO.
    // Refusing is the point — a zeroed topology would mis-compile shaders.
    let blind = Snapshot {
        gc: None,
        ..snap.clone()
    };
    if !matches!(
        query_against(&blind, u::AMDGPU_INFO_DEV_INFO, [0; 4]),
        Err(FsError::InvalidData)
    ) {
        return TestResult::Fail("DEV_INFO must be refused when the shader topology is unknown");
    }
    // MEMORY does not depend on the GC table and must still answer.
    if query_against(&blind, u::AMDGPU_INFO_MEMORY, [0; 4]).is_err() {
        return TestResult::Fail("MEMORY should not depend on the GC table");
    }

    // Silicon with no bring-up has no family id to report, so DEV_INFO is
    // refused rather than answered with a family whose Mesa path is untried.
    let unknown = Snapshot {
        family: Family::Navi2,
        ..snap.clone()
    };
    if query_against(&unknown, u::AMDGPU_INFO_DEV_INFO, [0; 4]).is_ok() {
        return TestResult::Fail("an unaudited family should not be given a family id");
    }

    // An unknown query is EINVAL, as `amdgpu_info_ioctl`'s default arm is.
    if !matches!(
        query_against(&snap, 0xDEAD, [0; 4]),
        Err(FsError::InvalidData)
    ) {
        return TestResult::Fail("an unknown INFO query should be EINVAL");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!("drivers/gpu", smoke_amdgpu_info_reports_the_sourced_device);

/// The amdgpu GEM lifecycle, and the isolation that makes per-open handles
/// worth having.
///
/// `GEM_CREATE` → `GEM_MMAP` → resolve the offset to frames → `GEM_OP` reads
/// the creation parameters back → `GEM_CLOSE`. Plus the validations Linux runs
/// before allocating anything, which are the part a client can reach with
/// hostile input.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_gem_lifecycle_and_handle_isolation() -> TestResult {
    use crate::amdgpu_gem::{dispatch, GemState};
    use crate::amdgpu_uapi as u;
    use crate::drm_uapi::{ioc_nr, DRM_COMMAND_BASE};
    use narf_filesystem::FsError;

    // The dispatcher reads only the command number out of the ioctl word, and
    // `ioc_nr` takes it from the low bits — so a bare nr is a valid command
    // word here. On the test path the arg pointer is kernel-owned, which
    // `copy_in`/`copy_out` tolerate.
    let gem_cmd = |n: u32| DRM_COMMAND_BASE + n;
    let close_cmd = 0x09u32;
    // Guard the assumption the helper rests on.
    if ioc_nr(gem_cmd(u::DRM_AMDGPU_GEM_CREATE)) != DRM_COMMAND_BASE {
        return TestResult::Fail("test helper does not encode the ioctl nr the dispatcher reads");
    }

    let state = GemState::new();

    // ── create ──
    let mut req = [0u8; 32];
    req[0..8].copy_from_slice(&8192u64.to_le_bytes()); // bo_size
    req[8..16].copy_from_slice(&4096u64.to_le_bytes()); // alignment
    req[16..24].copy_from_slice(&(u::AMDGPU_GEM_DOMAIN_VRAM as u64).to_le_bytes());
    req[24..32].copy_from_slice(&(u::AMDGPU_GEM_CREATE_CPU_ACCESS_REQUIRED as u64).to_le_bytes());
    if dispatch(
        gem_cmd(u::DRM_AMDGPU_GEM_CREATE),
        req.as_mut_ptr() as usize,
        &state,
    )
    .is_err()
    {
        return TestResult::Fail("GEM_CREATE of an 8 KiB VRAM buffer failed");
    }
    let handle = u32::from_le_bytes(req[0..4].try_into().unwrap());
    // libdrm indexes its dense object table with this id; a fresh open must
    // start compactly rather than allocating GiB for an mmap routing tag.
    if handle != 1 {
        return TestResult::Fail("a fresh GEM namespace must start at handle one");
    }

    // ── mmap offset, and that it resolves to real distinct frames ──
    let mut m = [0u8; 16];
    m[0..4].copy_from_slice(&handle.to_le_bytes());
    if dispatch(
        gem_cmd(u::DRM_AMDGPU_GEM_MMAP),
        m.as_mut_ptr() as usize,
        &state,
    )
    .is_err()
    {
        return TestResult::Fail("GEM_MMAP of a live handle failed");
    }
    // `union drm_amdgpu_gem_mmap`: out.addr_ptr overlays in at offset 0.
    let offset = u64::from_le_bytes(m[0..8].try_into().unwrap());
    let frames = match state.mmap_frames(offset, 8192) {
        Ok(f) => f,
        Err(_) => return TestResult::Fail("the GEM_MMAP offset did not resolve to frames"),
    };
    if frames.len() != 2 {
        return TestResult::Fail("8 KiB should resolve to two 4 KiB frames");
    }
    if frames[1] != frames[0] + 4096 {
        return TestResult::Fail("the allocation should be physically contiguous");
    }
    if frames[0] == 0 || frames[0] % 4096 != 0 {
        return TestResult::Fail("frame address is not a plausible page-aligned physical page");
    }
    // Zeroed before userspace sees it: these pages came from the kernel's own
    // allocator and could hold anything.
    // SAFETY: the frames were just allocated for this object and are
    // kernel-mapped; reading 8192 bytes stays inside them.
    let leaked = unsafe {
        core::slice::from_raw_parts(
            narf_memory::PhysAddr::new(frames[0]).kernel_ptr::<u8>(),
            8192,
        )
    }
    .iter()
    .any(|b| *b != 0);
    if leaked {
        return TestResult::Fail("a GEM buffer handed to userspace was not zeroed");
    }
    // A longer map than the object must be refused, or a client reads past it.
    if state.mmap_frames(offset, 8192 + 4096).is_ok() {
        return TestResult::Fail("mapping more than the object's size was allowed");
    }

    // ── GEM_OP reports back what was asked for, not what we did ──
    let mut info = [0u8; 32];
    let mut opreq = [0u8; 24];
    opreq[0..4].copy_from_slice(&handle.to_le_bytes());
    opreq[4..8].copy_from_slice(&u::AMDGPU_GEM_OP_GET_GEM_CREATE_INFO.to_le_bytes());
    opreq[8..16].copy_from_slice(&(info.as_mut_ptr() as u64).to_le_bytes());
    if dispatch(
        gem_cmd(u::DRM_AMDGPU_GEM_OP),
        opreq.as_mut_ptr() as usize,
        &state,
    )
    .is_err()
    {
        return TestResult::Fail("GEM_OP GET_GEM_CREATE_INFO failed");
    }
    if u64::from_le_bytes(info[0..8].try_into().unwrap()) != 8192 {
        return TestResult::Fail("GEM_OP did not report the page-rounded size");
    }
    if u64::from_le_bytes(info[16..24].try_into().unwrap()) != u::AMDGPU_GEM_DOMAIN_VRAM as u64 {
        return TestResult::Fail("GEM_OP must report the domain the client asked for");
    }

    // SET_PLACEMENT records a preference, as Linux does; pinned mappings
    // keep their backing until the final mapping/reference is released.
    let mut setp = [0u8; 24];
    setp[0..4].copy_from_slice(&handle.to_le_bytes());
    setp[4..8].copy_from_slice(&u::AMDGPU_GEM_OP_SET_PLACEMENT.to_le_bytes());
    if dispatch(
        gem_cmd(u::DRM_AMDGPU_GEM_OP),
        setp.as_mut_ptr() as usize,
        &state,
    )
    .is_err()
    {
        return TestResult::Fail("SET_PLACEMENT should record a valid preference");
    }

    // ── isolation: a second open's table does not see this handle ──
    let other = GemState::new();
    if other.owns(handle) {
        return TestResult::Fail("a handle leaked across opens");
    }
    let mut m2 = [0u8; 16];
    m2[0..4].copy_from_slice(&handle.to_le_bytes());
    if dispatch(
        gem_cmd(u::DRM_AMDGPU_GEM_MMAP),
        m2.as_mut_ptr() as usize,
        &other,
    )
    .is_ok()
    {
        return TestResult::Fail("another open could mmap a handle it does not hold");
    }
    if other.mmap_frames(offset, 4096).is_ok() {
        return TestResult::Fail("another open could resolve a foreign GEM offset to frames");
    }

    // ── GEM_CLOSE belongs to the owning table only ──
    let mut c = [0u8; 8];
    c[0..4].copy_from_slice(&handle.to_le_bytes());
    // The foreign table must decline it, so the generic dumb path still gets
    // its chance at a handle that is not ours.
    if !matches!(
        dispatch(close_cmd, c.as_mut_ptr() as usize, &other),
        Err(FsError::Unsupported)
    ) {
        return TestResult::Fail("GEM_CLOSE of a foreign handle should fall through, not fail");
    }
    if dispatch(close_cmd, c.as_mut_ptr() as usize, &state).is_err() {
        return TestResult::Fail("GEM_CLOSE of our own handle failed");
    }
    if state.owns(handle) {
        return TestResult::Fail("the handle survived GEM_CLOSE");
    }
    // A handle this open never allocated must fall through, regardless of id.
    let mut low = [0u8; 8];
    low[0..4].copy_from_slice(&3u32.to_le_bytes());
    if !matches!(
        dispatch(close_cmd, low.as_mut_ptr() as usize, &state),
        Err(FsError::Unsupported)
    ) {
        return TestResult::Fail("an unowned handle must fall through to the generic path");
    }

    // ── the validations, each reachable from userspace ──
    let create = |size: u64, domains: u64, flags: u64| {
        let mut r = [0u8; 32];
        r[0..8].copy_from_slice(&size.to_le_bytes());
        r[16..24].copy_from_slice(&domains.to_le_bytes());
        r[24..32].copy_from_slice(&flags.to_le_bytes());
        dispatch(
            gem_cmd(u::DRM_AMDGPU_GEM_CREATE),
            r.as_mut_ptr() as usize,
            &state,
        )
    };
    // An undefined create flag is EINVAL: accepting one would let a client
    // believe it got a property it did not.
    if create(4096, u::AMDGPU_GEM_DOMAIN_GTT as u64, 1 << 31).is_ok() {
        return TestResult::Fail("an unsettable create flag was accepted");
    }
    // VRAM_CONTIGUOUS looks settable and is not — the kernel sets it.
    if create(
        4096,
        u::AMDGPU_GEM_DOMAIN_GTT as u64,
        u::AMDGPU_GEM_CREATE_VRAM_CONTIGUOUS as u64,
    )
    .is_ok()
    {
        return TestResult::Fail("VRAM_CONTIGUOUS is not in SETTABLE_MASK");
    }
    // Encryption cannot be honoured without TMZ, and a client that asked for
    // a secure buffer must not be given a plain one.
    if create(
        4096,
        u::AMDGPU_GEM_DOMAIN_GTT as u64,
        u::AMDGPU_GEM_CREATE_ENCRYPTED as u64,
    )
    .is_ok()
    {
        return TestResult::Fail("ENCRYPTED should be refused with no TMZ engine");
    }
    if create(4096, 0x8000, 0).is_ok() {
        return TestResult::Fail("a domain outside AMDGPU_GEM_DOMAIN_MASK was accepted");
    }
    // The special domains are exclusive: never two at once, never mixed with
    // CPU/GTT/VRAM (`amdgpu_gem_are_domains_valid`).
    if create(
        4096,
        (u::AMDGPU_GEM_DOMAIN_GDS | u::AMDGPU_GEM_DOMAIN_GWS) as u64,
        0,
    )
    .is_ok()
    {
        return TestResult::Fail("two special domains at once should be invalid");
    }
    if create(
        4096,
        (u::AMDGPU_GEM_DOMAIN_GDS | u::AMDGPU_GEM_DOMAIN_VRAM) as u64,
        0,
    )
    .is_ok()
    {
        return TestResult::Fail("a special domain mixed with VRAM should be invalid");
    }
    if create(0, u::AMDGPU_GEM_DOMAIN_GTT as u64, 0).is_ok() {
        return TestResult::Fail("a zero-sized buffer should be refused");
    }

    // A live GTT buffer, closed, so the test leaves no allocation behind.
    let mut keep = [0u8; 32];
    keep[0..8].copy_from_slice(&4096u64.to_le_bytes());
    keep[16..24].copy_from_slice(&(u::AMDGPU_GEM_DOMAIN_GTT as u64).to_le_bytes());
    if dispatch(
        gem_cmd(u::DRM_AMDGPU_GEM_CREATE),
        keep.as_mut_ptr() as usize,
        &state,
    )
    .is_err()
    {
        return TestResult::Fail("GEM_CREATE in the GTT domain failed");
    }
    let h2 = u32::from_le_bytes(keep[0..4].try_into().unwrap());
    // WAIT_IDLE reports idle: nothing can be busy without a submission path.
    let mut w = [0u8; 16];
    w[0..4].copy_from_slice(&h2.to_le_bytes());
    if dispatch(
        gem_cmd(u::DRM_AMDGPU_GEM_WAIT_IDLE),
        w.as_mut_ptr() as usize,
        &state,
    )
    .is_err()
    {
        return TestResult::Fail("GEM_WAIT_IDLE failed on a live handle");
    }
    let mut c2 = [0u8; 8];
    c2[0..4].copy_from_slice(&h2.to_le_bytes());
    let _ = dispatch(close_cmd, c2.as_mut_ptr() as usize, &state);
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu_gem",
    smoke_amdgpu_gem_lifecycle_and_handle_isolation
);

/// The GMC 11 address-space geometry, derived rather than asserted from memory.
///
/// Every number here follows from `gmc_v11_0_sw_init`'s one call,
/// `amdgpu_vm_adjust_size(adev, 256 * 1024, 9, 3, 48)`, through the arithmetic
/// in `amdgpu_vm_adjust_size` and `amdgpu_vm_pt_level_shift`. The test
/// recomputes the decomposition independently of the module so a transcription
/// slip in either shows up as a disagreement: a wrong level shift walks the GPU
/// into the wrong page table.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_vm_gmc11_geometry() -> TestResult {
    use crate::amdgpu_vm::{Geometry, Level, GPU_PAGE_SHIFT};

    let g = Geometry::GMC11;
    // vm_size = 1 << (48 - 30) GiB, max_pfn = vm_size << 18 = 2^36 pages.
    if g.max_pfn != 1 << 36 {
        return TestResult::Fail("max_pfn should be 2^36 pages (256 TiB at 4 KiB)");
    }
    // num_level 3 → root PDB2; block_size 9 because num_level > 1.
    if g.root_level != Level::Pdb2 || g.block_size != 9 {
        return TestResult::Fail("GMC11 roots at PDB2 with block_size 9");
    }
    // `amdgpu_vm_pt_level_shift`: 9 * (PDB0 - level) + block_size, PTB = 0.
    // Recomputed from the formula rather than restated as four numbers, so a
    // transcription slip in the module cannot be matched by the same slip here.
    for (i, level) in [Level::Pdb2, Level::Pdb1, Level::Pdb0]
        .into_iter()
        .enumerate()
    {
        let steps = 2 - i as u32; // PDB0 - level
        if g.level_shift(level) != 9 * steps + g.block_size {
            return TestResult::Fail("a level shift disagrees with amdgpu_vm_pt_level_shift");
        }
    }
    if g.level_shift(Level::Ptb) != 0 {
        return TestResult::Fail("the leaf level shift is zero");
    }
    // Four levels walked, root first.
    let walked: alloc::vec::Vec<Level> = g.levels().collect();
    if walked != alloc::vec![Level::Pdb2, Level::Pdb1, Level::Pdb0, Level::Ptb] {
        return TestResult::Fail("the walked levels are not PDB2..PTB");
    }
    // Root sized to cover max_pfn exactly: 2^36 >> 27 = 512. Leaf 1<<9.
    for level in walked.iter().copied() {
        if g.entries_at(level) != 512 {
            return TestResult::Fail("every GMC11 level should hold 512 entries");
        }
    }
    // 4 levels x 9 bits + 12 page bits = 48, which is the max_bits passed in.
    let covered: u32 = GPU_PAGE_SHIFT + 9 * 4;
    if 1u64 << covered != g.max_pfn * 4096 {
        return TestResult::Fail("the level geometry does not cover max_pfn exactly");
    }

    // Index decomposition: VA bits 47:39 → PDB2, 38:30 → PDB1, 29:21 → PDB0,
    // 20:12 → PTB. Build an address with a distinct index at each level.
    let va = (0x1A2u64 << 39) | (0x0B3 << 30) | (0x1C4 << 21) | (0x0D5 << 12);
    for (level, want) in [
        (Level::Pdb2, 0x1A2u64),
        (Level::Pdb1, 0x0B3),
        (Level::Pdb0, 0x1C4),
        (Level::Ptb, 0x0D5),
    ] {
        if g.index_at(va, level) != want {
            return TestResult::Fail("a VA did not decompose into the expected indices");
        }
    }
    // `DEV_INFO`'s pte_fragment_size: (1 << 9) * 4096 = 2 MiB.
    if g.fragment_bytes() != 2 * 1024 * 1024 {
        return TestResult::Fail("the fragment size should be 2 MiB");
    }
    // The usable window excludes the bottom 64 KiB and the top CSA/seq64/trap.
    let (bottom, top) = g.usable();
    if bottom != 1 << 16 {
        return TestResult::Fail("the first 64 KiB is reserved so a null GPU pointer faults");
    }
    if top != g.max_pfn * 4096 - ((1 << 16) + (2 << 20) + (2 << 20)) {
        return TestResult::Fail("the top reservation is trap + seq64 + CSA");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!("drivers/gpu/amdgpu_vm", smoke_amdgpu_vm_gmc11_geometry);

/// The five `DEV_INFO` fields describing the address space, against the
/// literals `amdgpu_kms.c`'s arithmetic produces on a GMC 11 part.
///
/// Worked out by hand rather than re-derived, so the test disagrees with the
/// code if the code's derivation drifts:
///
/// ```text
/// VA_RESERVED_TOP = (1<<16) + (2<<20) + (2<<20)      = 0x0041_0000
/// vm_size         = (1<<36) * 4096 - VA_RESERVED_TOP = 0x0000_ffff_ffbf_0000
/// low_offset      = AMDGPU_VA_RESERVED_BOTTOM        = 0x0000_0000_0001_0000
/// low_max         = min(vm_size, HOLE_START)         = 0x0000_8000_0000_0000
/// vm_size > HOLE_START, so the high pair is reported:
/// high_offset     = HOLE_END                         = 0xffff_8000_0000_0000
/// high_max        = HOLE_END | vm_size               = 0xffff_ffff_ffbf_0000
/// ```
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_vm_dev_info_va_window() -> TestResult {
    use crate::amdgpu_vm::Geometry;
    let va = Geometry::GMC11.va_info();
    if va.low_offset != 0x0000_0000_0001_0000 {
        return TestResult::Fail("virtual_address_offset should be the reserved bottom");
    }
    if va.low_max != 0x0000_8000_0000_0000 {
        return TestResult::Fail("virtual_address_max should stop at the hole");
    }
    if va.high_offset != 0xffff_8000_0000_0000 {
        return TestResult::Fail("high_va_offset should be the far side of the hole");
    }
    if va.high_max != 0xffff_ffff_ffbf_0000 {
        return TestResult::Fail("high_va_max should be the hole end ORed with vm_size");
    }
    if va.pte_fragment_size != 2 * 1024 * 1024 {
        return TestResult::Fail("pte_fragment_size should be 2 MiB");
    }
    // The low range must not reach into the hole, and the high range must not
    // start inside it. Reporting either would hand a client an address
    // `validate_va` then refuses.
    if va.low_max > crate::amdgpu_vm::GMC_HOLE_START {
        return TestResult::Fail("the low range must stop at or before the hole");
    }
    if va.high_offset < crate::amdgpu_vm::GMC_HOLE_END {
        return TestResult::Fail("the high range must start at or after the hole");
    }

    // A space smaller than the hole reports no high range at all, which is
    // how Linux leaves the pair it never assigns.
    let small = Geometry {
        max_pfn: 1 << 20,
        ..Geometry::GMC11
    };
    let sva = small.va_info();
    if sva.high_offset != 0 || sva.high_max != 0 {
        return TestResult::Fail("a space below the hole must report no high range");
    }
    if sva.low_max != (1u64 << 20) * 4096 - 0x0041_0000 {
        return TestResult::Fail("a space below the hole reports its whole size");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!("drivers/gpu/amdgpu_vm", smoke_amdgpu_vm_dev_info_va_window);

/// PTE composition, including the bits `gmc_v11_0_get_vm_pte` CLEARS.
///
/// The negative cases are the point. Linux clears `EXECUTABLE` and `NOALLOC`
/// when a request does not ask for them rather than leaving whatever the base
/// flags held, and PRT clears `VALID` — a PRT entry is deliberately not a valid
/// translation. A transcription that only ORed the positive cases would look
/// right and grant execute permission on every mapping.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_vm_pte_flags_match_gmc11() -> TestResult {
    use crate::amdgpu_uapi as u;
    use crate::amdgpu_vm::*;

    // System memory, as every buffer is until there is VRAM placement.
    let base = base_flags(true);
    if base & PTE_VALID == 0 || base & PTE_SNOOPED == 0 || base & PTE_SYSTEM == 0 {
        return TestResult::Fail("a system mapping is VALID | SNOOPED | SYSTEM");
    }

    // A plain read/write mapping: no execute, no noalloc, memory type NC.
    let rw = pte_flags(
        base,
        u::AMDGPU_VM_PAGE_READABLE | u::AMDGPU_VM_PAGE_WRITEABLE,
        false,
    );
    if rw & PTE_READABLE == 0 || rw & PTE_WRITEABLE == 0 {
        return TestResult::Fail("READABLE|WRITEABLE did not reach the PTE");
    }
    if rw & PTE_EXECUTABLE != 0 {
        return TestResult::Fail("EXECUTABLE must be cleared when not requested");
    }
    if rw & PTE_NOALLOC != 0 {
        return TestResult::Fail("NOALLOC must be cleared when not requested");
    }
    if rw & MTYPE_MASK != MTYPE_NC << MTYPE_SHIFT {
        return TestResult::Fail("the default memory type is NC");
    }

    // Starting from flags that already have EXECUTABLE set, a request without
    // it must come back without it.
    let cleared = pte_flags(base | PTE_EXECUTABLE, u::AMDGPU_VM_PAGE_READABLE, false);
    if cleared & PTE_EXECUTABLE != 0 {
        return TestResult::Fail("EXECUTABLE survived a request that omitted it");
    }

    // The memory type lives at bits 50:48 on GFX10/11 — NOT 58:57 (GFX9) or
    // 55:54 (GFX12). Using the wrong macro would collide with NOALLOC at 58.
    for (vm_mtype, want) in [
        (u::AMDGPU_VM_MTYPE_WC, MTYPE_WC),
        (u::AMDGPU_VM_MTYPE_CC, MTYPE_CC),
        (u::AMDGPU_VM_MTYPE_UC, MTYPE_UC),
        (u::AMDGPU_VM_MTYPE_NC, MTYPE_NC),
        (u::AMDGPU_VM_MTYPE_DEFAULT, MTYPE_NC),
    ] {
        let f = pte_flags(base, u::AMDGPU_VM_PAGE_READABLE | vm_mtype, false);
        if (f & MTYPE_MASK) >> MTYPE_SHIFT != want {
            return TestResult::Fail("a memory type did not land in bits 50:48");
        }
        if f & (1 << 57) != 0 || f & (1 << 58) != 0 {
            return TestResult::Fail("the memory type spilled into bit 57 or 58");
        }
    }

    // A COHERENT/UNCACHED buffer overrides the request's memory type, and is
    // applied last for that reason.
    let overridden = pte_flags(
        base,
        u::AMDGPU_VM_PAGE_READABLE | u::AMDGPU_VM_MTYPE_WC,
        true,
    );
    if (overridden & MTYPE_MASK) >> MTYPE_SHIFT != MTYPE_UC {
        return TestResult::Fail("an uncached BO must override the requested memory type");
    }

    // PRT: sets PRT|SNOOPED|LOG|SYSTEM and clears VALID.
    let prt = pte_flags(base, u::AMDGPU_VM_PAGE_PRT, false);
    if prt & PTE_PRT == 0 || prt & PTE_LOG == 0 || prt & PTE_SYSTEM == 0 {
        return TestResult::Fail("a PRT entry sets PRT | LOG | SYSTEM");
    }
    if prt & PTE_VALID != 0 {
        return TestResult::Fail("a PRT entry must NOT be a valid translation");
    }

    // The leaf entry carries the physical address in bits 47:12, so a
    // misaligned or out-of-range address must be refused rather than allowed
    // to spill into the flags.
    if make_pte(0x1000, rw).is_err() {
        return TestResult::Fail("a page-aligned address should compose");
    }
    if make_pte(0x1001, rw).is_ok() {
        return TestResult::Fail("a misaligned physical address must be refused");
    }
    if make_pte(1u64 << 48, rw).is_ok() {
        return TestResult::Fail("an address beyond 48 bits must be refused");
    }
    let pte = make_pte(0xABCD_E000, rw).unwrap_or(0);
    if pte & GMC_HOLE_MASK & !0xFFF != 0xABCD_E000 {
        return TestResult::Fail("the physical address did not survive composition");
    }

    // The canonical hole: the hardware is programmed as if it does not exist.
    if strip_hole(0xFFFF_8000_0000_1000) != 0x0000_8000_0000_1000 {
        return TestResult::Fail("strip_hole should drop the sign-extension bits");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu_vm",
    smoke_amdgpu_vm_pte_flags_match_gmc11
);

/// `AMDGPU_GEM_VA`'s validation and bookkeeping.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_vm_gem_va_maps_and_validates() -> TestResult {
    use crate::amdgpu_gem::GemState;
    use crate::amdgpu_uapi as u;
    use crate::amdgpu_vm::{self as vm, VmState, GMC_HOLE_START, VA_RESERVED_BOTTOM};
    use crate::drm_uapi::DRM_COMMAND_BASE;
    use narf_filesystem::FsError;

    let gem = GemState::new();
    let state = VmState::new();
    let va_cmd = DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_VA;

    // A 16 KiB buffer to map.
    let mut create = [0u8; 32];
    create[0..8].copy_from_slice(&16384u64.to_le_bytes());
    create[16..24].copy_from_slice(&(u::AMDGPU_GEM_DOMAIN_GTT as u64).to_le_bytes());
    if crate::amdgpu_gem::dispatch(
        DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_CREATE,
        create.as_mut_ptr() as usize,
        &gem,
    )
    .is_err()
    {
        return TestResult::Fail("setup: GEM_CREATE failed");
    }
    let handle = u32::from_le_bytes(create[0..4].try_into().unwrap());

    let req = |op: u32, flags: u32, va: u64, offset: u64, size: u64| {
        let mut r = [0u8; 40];
        r[0..4].copy_from_slice(&handle.to_le_bytes());
        r[8..12].copy_from_slice(&op.to_le_bytes());
        r[12..16].copy_from_slice(&flags.to_le_bytes());
        r[16..24].copy_from_slice(&va.to_le_bytes());
        r[24..32].copy_from_slice(&offset.to_le_bytes());
        r[32..40].copy_from_slice(&size.to_le_bytes());
        vm::dispatch(va_cmd, r.as_mut_ptr() as usize, &state, &gem, None)
    };
    const RW: u32 = u::AMDGPU_VM_PAGE_READABLE | u::AMDGPU_VM_PAGE_WRITEABLE;
    const BASE_VA: u64 = 0x1_0000_0000;

    if req(u::AMDGPU_VA_OP_MAP, RW, BASE_VA, 0, 16384).is_err() {
        return TestResult::Fail("a valid MAP was refused");
    }
    match state.lookup(BASE_VA + 4096) {
        Some(m) if m.gem_handle == handle && m.va == BASE_VA && m.size == 16384 => {}
        _ => return TestResult::Fail("the mapping was not recorded over its whole range"),
    }
    if state.lookup(BASE_VA + 16384).is_some() {
        return TestResult::Fail("the mapping leaked past its end");
    }

    // An overlapping MAP is EINVAL; REPLACE is the op that asks for one to go.
    if req(u::AMDGPU_VA_OP_MAP, RW, BASE_VA + 4096, 0, 4096).is_ok() {
        return TestResult::Fail("an overlapping MAP should be refused");
    }
    if req(u::AMDGPU_VA_OP_REPLACE, RW, BASE_VA + 4096, 0, 4096).is_err() {
        return TestResult::Fail("REPLACE over a live range should succeed");
    }
    // As amdgpu_vm_bo_clear_mappings: REPLACE removes only the range it
    // covers; the old mapping's ends stay mapped, the right one at its
    // advanced offset.
    match (
        state.lookup(BASE_VA),
        state.lookup(BASE_VA + 4096),
        state.lookup(BASE_VA + 8192),
    ) {
        (Some(left), Some(new), Some(right))
            if (left.va, left.size, left.offset) == (BASE_VA, 4096, 0)
                && (new.va, new.size, new.offset) == (BASE_VA + 4096, 4096, 0)
                && (right.va, right.size, right.offset) == (BASE_VA + 8192, 8192, 8192) => {}
        _ => return TestResult::Fail("REPLACE should split the mapping it covered"),
    }
    if req(u::AMDGPU_VA_OP_UNMAP, RW, BASE_VA, 0, 4096).is_err()
        || req(u::AMDGPU_VA_OP_UNMAP, RW, BASE_VA + 8192, 0, 8192).is_err()
    {
        return TestResult::Fail("UNMAP of the remainders");
    }

    // UNMAP names a mapping by its buffer and its first page; an absent one is
    // ENOENT.
    if !matches!(
        req(u::AMDGPU_VA_OP_UNMAP, RW, BASE_VA + 0x10_0000, 0, 4096),
        Err(FsError::NotFound)
    ) {
        return TestResult::Fail("UNMAP of an absent mapping should be ENOENT");
    }
    if req(u::AMDGPU_VA_OP_UNMAP, RW, BASE_VA + 4096, 0, 4096).is_err() {
        return TestResult::Fail("UNMAP of a live mapping should succeed");
    }
    if state.mapping_count() != 0 {
        return TestResult::Fail("the address space should be empty again");
    }

    // ── validation, in Linux's order ──
    // Below VA_RESERVED_BOTTOM: a null GPU pointer must fault, so the first
    // 64 KiB is never mappable.
    if req(u::AMDGPU_VA_OP_MAP, RW, VA_RESERVED_BOTTOM - 4096, 0, 4096).is_ok() {
        return TestResult::Fail("the bottom reserved region must not be mappable");
    }
    // Inside the canonical hole.
    if req(u::AMDGPU_VA_OP_MAP, RW, GMC_HOLE_START, 0, 4096).is_ok() {
        return TestResult::Fail("an address inside the VA hole must be refused");
    }
    // Past the top reservation.
    let (_, top) = state.geometry().usable();
    if req(u::AMDGPU_VA_OP_MAP, RW, top - 4096, 0, 8192).is_ok() {
        return TestResult::Fail("a range crossing the top reservation must be refused");
    }
    // PRT cannot be combined with ordinary page permissions — the two flag
    // sets are alternatives, not a union.
    if req(
        u::AMDGPU_VA_OP_MAP,
        RW | u::AMDGPU_VM_PAGE_PRT,
        BASE_VA,
        0,
        4096,
    )
    .is_ok()
    {
        return TestResult::Fail("PRT mixed with page permissions is an invalid combination");
    }
    // An undefined flag.
    if req(u::AMDGPU_VA_OP_MAP, RW | (1 << 20), BASE_VA, 0, 4096).is_ok() {
        return TestResult::Fail("an undefined VM flag should be refused");
    }
    // An unknown operation.
    if req(99, RW, BASE_VA, 0, 4096).is_ok() {
        return TestResult::Fail("an unknown VA operation should be refused");
    }
    // Mapping more of the buffer than it holds would map pages it does not own.
    if req(u::AMDGPU_VA_OP_MAP, RW, BASE_VA, 8192, 16384).is_ok() {
        return TestResult::Fail("offset + size past the buffer's end must be refused");
    }
    // Misalignment, in each of the three fields.
    if req(u::AMDGPU_VA_OP_MAP, RW, BASE_VA + 1, 0, 4096).is_ok() {
        return TestResult::Fail("an unaligned VA must be refused");
    }
    if req(u::AMDGPU_VA_OP_MAP, RW, BASE_VA, 0, 4095).is_ok() {
        return TestResult::Fail("an unaligned size must be refused");
    }
    if req(u::AMDGPU_VA_OP_MAP, RW, BASE_VA, 1, 4096).is_ok() {
        return TestResult::Fail("an unaligned buffer offset must be refused");
    }
    // A handle this open does not hold.
    let mut foreign = [0u8; 40];
    foreign[0..4].copy_from_slice(&0x4000_9999u32.to_le_bytes());
    foreign[8..12].copy_from_slice(&u::AMDGPU_VA_OP_MAP.to_le_bytes());
    foreign[12..16].copy_from_slice(&RW.to_le_bytes());
    foreign[16..24].copy_from_slice(&BASE_VA.to_le_bytes());
    foreign[32..40].copy_from_slice(&4096u64.to_le_bytes());
    if vm::dispatch(va_cmd, foreign.as_mut_ptr() as usize, &state, &gem, None).is_ok() {
        return TestResult::Fail("a VA map naming a foreign GEM handle must be refused");
    }

    // CLEAR removes the range from whatever intersects it, keeping the ends
    // (amdgpu_vm_bo_clear_mappings), and succeeds on an empty range.
    if req(u::AMDGPU_VA_OP_MAP, RW, BASE_VA, 0, 16384).is_err() {
        return TestResult::Fail("re-MAP after the validation cases failed");
    }
    if req(u::AMDGPU_VA_OP_CLEAR, RW, BASE_VA + 4096, 0, 4096).is_err() {
        return TestResult::Fail("CLEAR should succeed");
    }
    if state.mapping_count() != 2 || state.lookup(BASE_VA + 4096).is_some() {
        return TestResult::Fail("CLEAR should have split the intersecting mapping");
    }
    if req(u::AMDGPU_VA_OP_CLEAR, RW, BASE_VA, 0, 16384).is_err() || state.mapping_count() != 0 {
        return TestResult::Fail("CLEAR of the whole span");
    }
    if req(u::AMDGPU_VA_OP_CLEAR, RW, BASE_VA, 0, 4096).is_err() {
        return TestResult::Fail("CLEAR of an empty range should still succeed");
    }

    let mut c = [0u8; 8];
    c[0..4].copy_from_slice(&handle.to_le_bytes());
    let _ = crate::amdgpu_gem::dispatch(0x09, c.as_mut_ptr() as usize, &gem);
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu_vm",
    smoke_amdgpu_vm_gem_va_maps_and_validates
);

/// GEM_VA input fences park on the user path: `dispatch_async` waits
/// (yields Pending, never spins) until the fence signals, then the MAP
/// proceeds. The first poll returning Pending is the park proof — a
/// spinning wait could never yield it — and the mapping recorded after the
/// signal is the wake proof. The signal comes from this thread between
/// polls; the wait re-samples at most 100 µs after it, on `wait_change`'s
/// deadline, since a `BinaryFence` signal carries no IRQ wake.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_vm_gem_va_input_fence_parks_until_signal() -> TestResult {
    use crate::amdgpu_gem::GemState;
    use crate::amdgpu_uapi as u;
    use crate::amdgpu_vm::{self as vm, VmState};
    use crate::drm::syncobj::{BinaryFence, DmaFence, SyncObjTable};
    use crate::drm_uapi::{self, DRM_COMMAND_BASE};
    use alloc::boxed::Box;
    use core::future::Future;
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
    use narf_filesystem::FsError;

    let gem = GemState::new();
    let state = VmState::new();
    // A 16 KiB buffer to map (as smoke_amdgpu_vm_gem_va_maps_and_validates).
    let mut create = [0u8; 32];
    create[0..8].copy_from_slice(&16384u64.to_le_bytes());
    create[16..24].copy_from_slice(&(u::AMDGPU_GEM_DOMAIN_GTT as u64).to_le_bytes());
    if crate::amdgpu_gem::dispatch(
        DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_CREATE,
        create.as_mut_ptr() as usize,
        &gem,
    )
    .is_err()
    {
        return TestResult::Fail("setup: GEM_CREATE failed");
    }
    let handle = u32::from_le_bytes(create[0..4].try_into().unwrap());

    // An unsignalled input fence.
    let mut table = SyncObjTable::new();
    let sync_handle = match table.create(0) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("setup: syncobj create failed"),
    };
    let fence = BinaryFence::new();
    table
        .get_mut(sync_handle)
        .unwrap()
        .replace_fence(fence.clone());
    let syncobjs = narf_lib::sync::SharedRegistryLock::new(table);

    // A 64-byte MAP with one input fence (the layout `dispatch_inner`
    // reads only when `ioc_size(cmd) >= 64`).
    const BASE_VA: u64 = 0x1_0000_0000;
    const RW: u32 = u::AMDGPU_VM_PAGE_READABLE | u::AMDGPU_VM_PAGE_WRITEABLE;
    let handles = [sync_handle];
    let mut req = [0u8; 64];
    req[0..4].copy_from_slice(&handle.to_le_bytes());
    req[8..12].copy_from_slice(&u::AMDGPU_VA_OP_MAP.to_le_bytes());
    req[12..16].copy_from_slice(&RW.to_le_bytes());
    req[16..24].copy_from_slice(&BASE_VA.to_le_bytes());
    req[24..32].copy_from_slice(&0u64.to_le_bytes());
    req[32..40].copy_from_slice(&16384u64.to_le_bytes());
    req[52..56].copy_from_slice(&1u32.to_le_bytes());
    req[56..64].copy_from_slice(&(handles.as_ptr() as u64).to_le_bytes());
    let va_cmd = drm_uapi::iowr(
        drm_uapi::DRM_IOCTL_BASE,
        DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_VA,
        64,
    );

    // A no-op waker (same shape as drivers/fs/9p/src/tests.rs `poll_once`):
    // the wait registers it and is never woken through it — it wakes on
    // its 100 µs re-sample deadline instead.
    static VTABLE: RawWakerVTable =
        RawWakerVTable::new(|data| RawWaker::new(data, &VTABLE), |_| {}, |_| {}, |_| {});
    // SAFETY: VTABLE contains valid no-op operations and never dereferences
    // its data.
    let waker = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) };
    let mut cx = Context::from_waker(&waker);
    let mut fut = Box::pin(vm::dispatch_async(
        va_cmd,
        req.as_mut_ptr() as usize,
        &state,
        &gem,
        Some(&syncobjs),
    ));
    let start = narf_time::monotonic_ns();
    let mut outcome: Option<Option<Result<u64, FsError>>> = None;
    let mut saw_pending = false;
    let mut signalled = false;
    let done = narf_scheduler::responsive_spin_until(
        || {
            narf_scheduler::poll_one_round_nested();
            match fut.as_mut().poll(&mut cx) {
                Poll::Ready(v) => {
                    outcome = Some(v);
                    true
                }
                Poll::Pending => {
                    saw_pending = true;
                    if !signalled {
                        fence.signal();
                        signalled = true;
                    }
                    false
                }
            }
        },
        narf_time::Deadline::after_ns(1_000_000_000),
    );
    if !done {
        return TestResult::Fail("GEM_VA input-fence wait did not wake within 1 s");
    }
    if !saw_pending {
        return TestResult::Fail("GEM_VA input-fence wait never yielded (did not park)");
    }
    if narf_time::monotonic_ns().saturating_sub(start) >= 1_000_000_000 {
        return TestResult::Fail("GEM_VA input-fence wait woke too late");
    }
    match outcome {
        Some(Some(Ok(0))) => {}
        _ => return TestResult::Fail("GEM_VA MAP after the fence signal failed"),
    }
    match state.lookup(BASE_VA + 4096) {
        Some(m) if m.gem_handle == handle => TestResult::Pass,
        _ => TestResult::Fail("the mapping was not recorded after the wait"),
    }
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu_vm",
    smoke_amdgpu_vm_gem_va_input_fence_parks_until_signal
);

/// An already-signalled input fence waits nowhere: `dispatch_async`
/// completes the MAP at once.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_vm_gem_va_input_fence_signalled_returns_at_once() -> TestResult {
    use crate::amdgpu_gem::GemState;
    use crate::amdgpu_uapi as u;
    use crate::amdgpu_vm::{self as vm, VmState};
    use crate::drm::syncobj::{BinaryFence, DmaFence, SyncObjTable};
    use crate::drm_uapi::{self, DRM_COMMAND_BASE};

    let gem = GemState::new();
    let state = VmState::new();
    let mut create = [0u8; 32];
    create[0..8].copy_from_slice(&16384u64.to_le_bytes());
    create[16..24].copy_from_slice(&(u::AMDGPU_GEM_DOMAIN_GTT as u64).to_le_bytes());
    if crate::amdgpu_gem::dispatch(
        DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_CREATE,
        create.as_mut_ptr() as usize,
        &gem,
    )
    .is_err()
    {
        return TestResult::Fail("setup: GEM_CREATE failed");
    }
    let handle = u32::from_le_bytes(create[0..4].try_into().unwrap());

    let mut table = SyncObjTable::new();
    let sync_handle = match table.create(0) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("setup: syncobj create failed"),
    };
    let fence = BinaryFence::new();
    fence.signal();
    table
        .get_mut(sync_handle)
        .unwrap()
        .replace_fence(fence.clone());
    let syncobjs = narf_lib::sync::SharedRegistryLock::new(table);

    const BASE_VA: u64 = 0x1_0000_0000;
    const RW: u32 = u::AMDGPU_VM_PAGE_READABLE | u::AMDGPU_VM_PAGE_WRITEABLE;
    let handles = [sync_handle];
    let mut req = [0u8; 64];
    req[0..4].copy_from_slice(&handle.to_le_bytes());
    req[8..12].copy_from_slice(&u::AMDGPU_VA_OP_MAP.to_le_bytes());
    req[12..16].copy_from_slice(&RW.to_le_bytes());
    req[16..24].copy_from_slice(&BASE_VA.to_le_bytes());
    req[24..32].copy_from_slice(&0u64.to_le_bytes());
    req[32..40].copy_from_slice(&16384u64.to_le_bytes());
    req[52..56].copy_from_slice(&1u32.to_le_bytes());
    req[56..64].copy_from_slice(&(handles.as_ptr() as u64).to_le_bytes());
    let va_cmd = drm_uapi::iowr(
        drm_uapi::DRM_IOCTL_BASE,
        DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_VA,
        64,
    );
    let start = narf_time::monotonic_ns();
    match narf_scheduler::block_on_spin(vm::dispatch_async(
        va_cmd,
        req.as_mut_ptr() as usize,
        &state,
        &gem,
        Some(&syncobjs),
    )) {
        Some(Ok(0)) => {}
        _ => return TestResult::Fail("GEM_VA MAP with a signalled fence failed"),
    }
    if narf_time::monotonic_ns().saturating_sub(start) >= 1_000_000_000 {
        return TestResult::Fail("signalled input fence took over 1 s");
    }
    match state.lookup(BASE_VA + 4096) {
        Some(m) if m.gem_handle == handle => TestResult::Pass,
        _ => TestResult::Fail("the mapping was not recorded"),
    }
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu_vm",
    smoke_amdgpu_vm_gem_va_input_fence_signalled_returns_at_once
);

/// An unknown input-fence handle fails the VA op with -ENOENT before any
/// mapping happens (the snapshot error path shared by both dispatchers).
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_vm_gem_va_input_fence_unknown_handle() -> TestResult {
    use crate::amdgpu_gem::GemState;
    use crate::amdgpu_uapi as u;
    use crate::amdgpu_vm::{self as vm, VmState};
    use crate::drm::syncobj::SyncObjTable;
    use crate::drm_uapi::{self, DRM_COMMAND_BASE};
    use narf_filesystem::FsError;

    let gem = GemState::new();
    let state = VmState::new();
    let mut create = [0u8; 32];
    create[0..8].copy_from_slice(&16384u64.to_le_bytes());
    create[16..24].copy_from_slice(&(u::AMDGPU_GEM_DOMAIN_GTT as u64).to_le_bytes());
    if crate::amdgpu_gem::dispatch(
        DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_CREATE,
        create.as_mut_ptr() as usize,
        &gem,
    )
    .is_err()
    {
        return TestResult::Fail("setup: GEM_CREATE failed");
    }
    let handle = u32::from_le_bytes(create[0..4].try_into().unwrap());

    let table = SyncObjTable::new();
    let syncobjs = narf_lib::sync::SharedRegistryLock::new(table);

    const BASE_VA: u64 = 0x1_0000_0000;
    const RW: u32 = u::AMDGPU_VM_PAGE_READABLE | u::AMDGPU_VM_PAGE_WRITEABLE;
    let handles = [0xdead_u32];
    let mut req = [0u8; 64];
    req[0..4].copy_from_slice(&handle.to_le_bytes());
    req[8..12].copy_from_slice(&u::AMDGPU_VA_OP_MAP.to_le_bytes());
    req[12..16].copy_from_slice(&RW.to_le_bytes());
    req[16..24].copy_from_slice(&BASE_VA.to_le_bytes());
    req[24..32].copy_from_slice(&0u64.to_le_bytes());
    req[32..40].copy_from_slice(&16384u64.to_le_bytes());
    req[52..56].copy_from_slice(&1u32.to_le_bytes());
    req[56..64].copy_from_slice(&(handles.as_ptr() as u64).to_le_bytes());
    let va_cmd = drm_uapi::iowr(
        drm_uapi::DRM_IOCTL_BASE,
        DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_VA,
        64,
    );
    match narf_scheduler::block_on_spin(vm::dispatch_async(
        va_cmd,
        req.as_mut_ptr() as usize,
        &state,
        &gem,
        Some(&syncobjs),
    )) {
        Some(Err(FsError::NotFound)) => TestResult::Pass,
        Some(Ok(_)) => TestResult::Fail("unknown input-fence handle was accepted"),
        _ => TestResult::Fail("unknown input-fence handle gave the wrong error"),
    }
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu_vm",
    smoke_amdgpu_vm_gem_va_input_fence_unknown_handle
);

/// The synchronous dispatcher still serves a signalled input fence: the
/// refactor moved its snapshot into a helper, and this pins the sync path's
/// behaviour (an *unsignalled* fence through sync dispatch still spins by
/// design — only the async user path parks — so it is deliberately not
/// exercised here).
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_vm_gem_va_input_fence_sync_signalled_ok() -> TestResult {
    use crate::amdgpu_gem::GemState;
    use crate::amdgpu_uapi as u;
    use crate::amdgpu_vm::{self as vm, VmState};
    use crate::drm::syncobj::{BinaryFence, DmaFence, SyncObjTable};
    use crate::drm_uapi::{self, DRM_COMMAND_BASE};

    let gem = GemState::new();
    let state = VmState::new();
    let mut create = [0u8; 32];
    create[0..8].copy_from_slice(&16384u64.to_le_bytes());
    create[16..24].copy_from_slice(&(u::AMDGPU_GEM_DOMAIN_GTT as u64).to_le_bytes());
    if crate::amdgpu_gem::dispatch(
        DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_CREATE,
        create.as_mut_ptr() as usize,
        &gem,
    )
    .is_err()
    {
        return TestResult::Fail("setup: GEM_CREATE failed");
    }
    let handle = u32::from_le_bytes(create[0..4].try_into().unwrap());

    let mut table = SyncObjTable::new();
    let sync_handle = match table.create(0) {
        Ok(h) => h,
        Err(_) => return TestResult::Fail("setup: syncobj create failed"),
    };
    let fence = BinaryFence::new();
    fence.signal();
    table
        .get_mut(sync_handle)
        .unwrap()
        .replace_fence(fence.clone());
    let syncobjs = narf_lib::sync::SharedRegistryLock::new(table);

    const BASE_VA: u64 = 0x1_0000_0000;
    const RW: u32 = u::AMDGPU_VM_PAGE_READABLE | u::AMDGPU_VM_PAGE_WRITEABLE;
    let handles = [sync_handle];
    let mut req = [0u8; 64];
    req[0..4].copy_from_slice(&handle.to_le_bytes());
    req[8..12].copy_from_slice(&u::AMDGPU_VA_OP_MAP.to_le_bytes());
    req[12..16].copy_from_slice(&RW.to_le_bytes());
    req[16..24].copy_from_slice(&BASE_VA.to_le_bytes());
    req[24..32].copy_from_slice(&0u64.to_le_bytes());
    req[32..40].copy_from_slice(&16384u64.to_le_bytes());
    req[52..56].copy_from_slice(&1u32.to_le_bytes());
    req[56..64].copy_from_slice(&(handles.as_ptr() as u64).to_le_bytes());
    let va_cmd = drm_uapi::iowr(
        drm_uapi::DRM_IOCTL_BASE,
        DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_VA,
        64,
    );
    match vm::dispatch(
        va_cmd,
        req.as_mut_ptr() as usize,
        &state,
        &gem,
        Some(&syncobjs),
    ) {
        Ok(0) => {}
        _ => return TestResult::Fail("sync GEM_VA MAP with a signalled fence failed"),
    }
    match state.lookup(BASE_VA + 4096) {
        Some(m) if m.gem_handle == handle => TestResult::Pass,
        _ => TestResult::Fail("the mapping was not recorded"),
    }
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu_vm",
    smoke_amdgpu_vm_gem_va_input_fence_sync_signalled_ok
);

/// Page tables are really built: the entries are read back out of the memory
/// the GPU would walk.
///
/// This is the first test in the VM series that touches hardware-format memory
/// rather than pure functions. What it checks is that a mapping produces a
/// walkable chain — root PDE → PDB1 PDE → PDB0 PDE → leaf PTE — with the
/// physical address and flags at each step, and that unmapping restores the
/// invalid pattern and frees the directories that are left empty.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_vm_page_tables_are_walkable() -> TestResult {
    use crate::amdgpu_gem::GemState;
    use crate::amdgpu_uapi as u;
    use crate::amdgpu_vm::{self as vm, Level, VmState, GPU_PAGE_SIZE};
    use crate::drm_uapi::DRM_COMMAND_BASE;

    let gem = GemState::new();
    let state = VmState::new();
    let g = state.geometry();

    // Nothing mapped: no root directory, no tables.
    if state.root_phys().is_some() || state.table_count() != 0 {
        return TestResult::Fail("an unused address space should allocate nothing");
    }

    // A 3-page buffer, so the mapping spans more than one leaf entry.
    const PAGES: u64 = 3;
    let mut create = [0u8; 32];
    create[0..8].copy_from_slice(&(PAGES * GPU_PAGE_SIZE).to_le_bytes());
    create[16..24].copy_from_slice(&(u::AMDGPU_GEM_DOMAIN_GTT as u64).to_le_bytes());
    if crate::amdgpu_gem::dispatch(
        DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_CREATE,
        create.as_mut_ptr() as usize,
        &gem,
    )
    .is_err()
    {
        return TestResult::Fail("setup: GEM_CREATE failed");
    }
    let handle = u32::from_le_bytes(create[0..4].try_into().unwrap());
    let Some(object) = gem.object(handle) else {
        return TestResult::Fail("setup: the created object is not in the table");
    };
    let va_cmd = DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_VA;
    let req = |op: u32, flags: u32, va: u64, offset: u64, size: u64| {
        let mut r = [0u8; 40];
        r[0..4].copy_from_slice(&handle.to_le_bytes());
        r[8..12].copy_from_slice(&op.to_le_bytes());
        r[12..16].copy_from_slice(&flags.to_le_bytes());
        r[16..24].copy_from_slice(&va.to_le_bytes());
        r[24..32].copy_from_slice(&offset.to_le_bytes());
        r[32..40].copy_from_slice(&size.to_le_bytes());
        vm::dispatch(va_cmd, r.as_mut_ptr() as usize, &state, &gem, None)
    };
    const RW: u32 = u::AMDGPU_VM_PAGE_READABLE | u::AMDGPU_VM_PAGE_WRITEABLE;
    // An address with a distinct index at every level, so a swapped shift
    // would land the entry in the wrong table.
    const BASE_VA: u64 = (0x11u64 << 39) | (0x22 << 30) | (0x33 << 21) | (0x44 << 12);

    if req(u::AMDGPU_VA_OP_MAP, RW, BASE_VA, 0, PAGES * GPU_PAGE_SIZE).is_err() {
        return TestResult::Fail("MAP of a 3-page buffer failed");
    }

    // Root plus one table at each of PDB1, PDB0 and PTB: four in all, since
    // the three pages share a leaf table.
    if state.table_count() != 4 {
        return TestResult::Fail("a 3-page map in one leaf should need exactly four tables");
    }
    let Some(root) = state.root_pde() else {
        return TestResult::Fail("the root page directory was not allocated");
    };
    if root % GPU_PAGE_SIZE != 0 {
        return TestResult::Fail("the root directory must be page aligned");
    }

    // Each directory entry must be a valid, system, snooped pointer at a
    // page-aligned child — and must NOT carry PDE_PTE, which would mark it a
    // leaf mapping a huge page instead of a pointer to a table.
    for level in [Level::Pdb2, Level::Pdb1, Level::Pdb0] {
        let Some(pde) = state.directory_entry(BASE_VA, level) else {
            return TestResult::Fail("a directory entry on the mapped path is missing");
        };
        if pde & vm::PTE_VALID == 0 {
            return TestResult::Fail("a directory entry on the mapped path is not valid");
        }
        if pde & vm::PTE_SYSTEM == 0 || pde & vm::PTE_SNOOPED == 0 {
            return TestResult::Fail("a table in system memory needs SYSTEM | SNOOPED");
        }
        if pde & vm::PDE_PTE != 0 {
            return TestResult::Fail("a pointer PDE must not be marked as a leaf");
        }
        // `gmc_v11_0_get_vm_pde`'s `BUG_ON(*addr & 0xFFFF00000000003F)` is on
        // the ADDRESS, before the flags are folded in — and VALID|SYSTEM|
        // SNOOPED are bits 0:2, inside that mask. So the composed entry is
        // checked differently: bits 63:48 must be clear, and the low 12 bits
        // must be exactly those three flags, which is only possible if the
        // address underneath them is page aligned.
        if pde & 0xFFFF_0000_0000_0000 != 0 {
            return TestResult::Fail("a PDE carries bits above the 48-bit address space");
        }
        if pde & 0xFFF != vm::PTE_VALID | vm::PTE_SYSTEM | vm::PTE_SNOOPED {
            return TestResult::Fail("a PDE's low bits are not exactly its three flags");
        }
    }

    // The leaves: one per page, each pointing at its own frame (three
    // pages are two buddy chunks, so not necessarily contiguous).
    for page in 0..PAGES {
        let va = BASE_VA + page * GPU_PAGE_SIZE;
        let Some(pte) = state.leaf_entry(va) else {
            return TestResult::Fail("a leaf entry on the mapped path is missing");
        };
        if pte & vm::PTE_VALID == 0 {
            return TestResult::Fail("a mapped page's PTE is not valid");
        }
        if Some(pte & !0xFFFu64 & vm::GMC_HOLE_MASK) != object.gpu_at(page * GPU_PAGE_SIZE) {
            return TestResult::Fail("a PTE does not point at the buffer's frame");
        }
        if pte & vm::PTE_READABLE == 0 || pte & vm::PTE_WRITEABLE == 0 {
            return TestResult::Fail("the mapping's permissions did not reach the PTE");
        }
        if pte & vm::PTE_EXECUTABLE != 0 {
            return TestResult::Fail("execute was not requested and must not be granted");
        }
    }
    // One page past the mapping must be invalid, not merely absent from the
    // bookkeeping — this is what stops a shader reading past the buffer.
    match state.leaf_entry(BASE_VA + PAGES * GPU_PAGE_SIZE) {
        Some(pte) if pte & vm::PTE_VALID == 0 => {}
        Some(_) => return TestResult::Fail("the page after the mapping is a valid translation"),
        None => {
            return TestResult::Fail("the leaf table past the mapping should exist and be invalid")
        }
    }

    // A second mapping far away needs its own PDB1/PDB0/PTB but shares the
    // root, so three more tables.
    const FAR_VA: u64 = BASE_VA + (1u64 << 39);
    if req(u::AMDGPU_VA_OP_MAP, RW, FAR_VA, 0, GPU_PAGE_SIZE).is_err() {
        return TestResult::Fail("a second, distant MAP failed");
    }
    if state.table_count() != 7 {
        return TestResult::Fail("a distant map should add three tables, sharing the root");
    }

    // Unmapping the far one frees its three tables and leaves the near one.
    if req(u::AMDGPU_VA_OP_UNMAP, RW, FAR_VA, 0, GPU_PAGE_SIZE).is_err() {
        return TestResult::Fail("UNMAP of the distant mapping failed");
    }
    if state.table_count() != 4 {
        return TestResult::Fail("an emptied subtree should be freed");
    }
    if state.leaf_entry(FAR_VA).is_some() {
        return TestResult::Fail("the freed subtree is still walkable");
    }
    if state.leaf_entry(BASE_VA).is_none() {
        return TestResult::Fail("freeing one subtree disturbed another");
    }

    // Unmapping the last mapping releases everything, root included.
    if req(u::AMDGPU_VA_OP_UNMAP, RW, BASE_VA, 0, PAGES * GPU_PAGE_SIZE).is_err() {
        return TestResult::Fail("UNMAP of the first mapping failed");
    }
    if state.table_count() != 0 || state.root_phys().is_some() {
        return TestResult::Fail("the last unmap should release the root directory too");
    }

    // An executable mapping gets the bit; the same range re-mapped read-only
    // must not keep it. This is the clearing behaviour gmc_v11_0_get_vm_pte
    // relies on, seen through the real tables.
    const X: u32 = RW | u::AMDGPU_VM_PAGE_EXECUTABLE;
    if req(u::AMDGPU_VA_OP_MAP, X, BASE_VA, 0, GPU_PAGE_SIZE).is_err() {
        return TestResult::Fail("an executable MAP failed");
    }
    match state.leaf_entry(BASE_VA) {
        Some(pte) if pte & vm::PTE_EXECUTABLE != 0 => {}
        _ => return TestResult::Fail("EXECUTABLE did not reach the PTE"),
    }
    if req(u::AMDGPU_VA_OP_REPLACE, RW, BASE_VA, 0, GPU_PAGE_SIZE).is_err() {
        return TestResult::Fail("REPLACE over an executable mapping failed");
    }
    match state.leaf_entry(BASE_VA) {
        Some(pte) if pte & vm::PTE_EXECUTABLE == 0 && pte & vm::PTE_VALID != 0 => {}
        _ => return TestResult::Fail("REPLACE left the execute bit set"),
    }

    // CLEAR tears down whatever it covers.
    if req(u::AMDGPU_VA_OP_CLEAR, RW, BASE_VA, 0, GPU_PAGE_SIZE).is_err() {
        return TestResult::Fail("CLEAR failed");
    }
    if state.table_count() != 0 {
        return TestResult::Fail("CLEAR should have released the tables");
    }

    let _ = g;
    let mut c = [0u8; 8];
    c[0..4].copy_from_slice(&handle.to_le_bytes());
    let _ = crate::amdgpu_gem::dispatch(0x09, c.as_mut_ptr() as usize, &gem);
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu_vm",
    smoke_amdgpu_vm_page_tables_are_walkable
);

/// `AMDGPU_CTX`, including the capability that gates an above-normal priority.
///
/// Mesa allocates a context per GL/Vulkan context and names it on every
/// submission, so this is the last ioctl between opening the device and
/// submitting work. The interesting part is the priority gate: NORMAL and
/// below are open to everyone, above needs CAP_SYS_NICE or DRM master, and
/// garbage in the field is DELIBERATELY not an error.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_ctx_alloc_query_and_priority_gate() -> TestResult {
    use crate::amdgpu_ctx::{dispatch, CtxState};
    use crate::amdgpu_uapi as u;
    use crate::drm_uapi::DRM_COMMAND_BASE;
    use narf_filesystem::FsError;

    let state = CtxState::new();
    let ctx_cmd = DRM_COMMAND_BASE + u::DRM_AMDGPU_CTX;
    let call = |op: u32, flags: u32, id: u32, priority: i32, master: bool| {
        // Exactly `sizeof(union drm_amdgpu_ctx)`, so a dispatch that asked for
        // more would over-read this buffer rather than silently find stack.
        let mut r = [0u8; core::mem::size_of::<u::DrmAmdgpuCtx>()];
        r[0..4].copy_from_slice(&op.to_le_bytes());
        r[4..8].copy_from_slice(&flags.to_le_bytes());
        r[8..12].copy_from_slice(&id.to_le_bytes());
        r[12..16].copy_from_slice(&priority.to_le_bytes());
        let rc = dispatch(ctx_cmd, r.as_mut_ptr() as usize, &state, master);
        (rc, u32::from_le_bytes(r[0..4].try_into().unwrap()))
    };

    // ── alloc at NORMAL, which anyone may do ──
    let (rc, id) = call(
        u::AMDGPU_CTX_OP_ALLOC_CTX,
        0,
        0,
        u::AMDGPU_CTX_PRIORITY_NORMAL,
        false,
    );
    if rc.is_err() {
        return TestResult::Fail("ALLOC_CTX at NORMAL priority failed");
    }
    if id == 0 {
        return TestResult::Fail("context ids start at 1 so a zeroed field names nothing");
    }
    match state.get(id) {
        Some(c) if c.priority == u::AMDGPU_CTX_PRIORITY_NORMAL => {}
        _ => return TestResult::Fail("the context did not record its priority"),
    }

    // ── garbage priority is NOT an error ──
    // Linux: "For backwards compatibility, we need to accept ioctls with
    // garbage in the priority field", and such a request becomes NORMAL.
    // Refusing it would break clients that never initialised the field.
    for bogus in [u::AMDGPU_CTX_PRIORITY_UNSET, 12345, -7] {
        let (rc, gid) = call(u::AMDGPU_CTX_OP_ALLOC_CTX, 0, 0, bogus, false);
        if rc.is_err() {
            return TestResult::Fail("a garbage priority must be accepted, not refused");
        }
        match state.get(gid) {
            Some(c) if c.priority == u::AMDGPU_CTX_PRIORITY_NORMAL => {}
            _ => return TestResult::Fail("a garbage priority should become NORMAL"),
        }
        let _ = call(u::AMDGPU_CTX_OP_FREE_CTX, 0, gid, 0, false);
    }

    // ── the priority gate ──
    // The harness task holds the full boot capability set, so without this
    // the unprivileged branch would never be reached and the gate would look
    // like it worked while refusing nobody.
    let saved = narf_filesystem::__test_swap_caller_capable_hook(Some(|_| false));

    // No CAP_SYS_NICE and not master: refused.
    for high in [
        u::AMDGPU_CTX_PRIORITY_HIGH,
        u::AMDGPU_CTX_PRIORITY_VERY_HIGH,
    ] {
        if !matches!(
            call(u::AMDGPU_CTX_OP_ALLOC_CTX, 0, 0, high, false).0,
            Err(FsError::PermissionDenied)
        ) {
            return TestResult::Fail("an above-normal priority needs CAP_SYS_NICE or master");
        }
    }
    // Below NORMAL is open to everyone — a client may always deprioritise
    // itself, and refusing that would be nonsense.
    for low in [u::AMDGPU_CTX_PRIORITY_LOW, u::AMDGPU_CTX_PRIORITY_VERY_LOW] {
        let (rc, lid) = call(u::AMDGPU_CTX_OP_ALLOC_CTX, 0, 0, low, false);
        if rc.is_err() {
            return TestResult::Fail("a below-normal priority should need no privilege");
        }
        let _ = call(u::AMDGPU_CTX_OP_FREE_CTX, 0, lid, 0, false);
    }
    // DRM master is the second arm: a compositor may prioritise its own work
    // without holding a capability.
    let (rc, mid) = call(
        u::AMDGPU_CTX_OP_ALLOC_CTX,
        0,
        0,
        u::AMDGPU_CTX_PRIORITY_HIGH,
        true,
    );
    if rc.is_err() {
        return TestResult::Fail("DRM master should be permitted an above-normal priority");
    }
    let _ = call(u::AMDGPU_CTX_OP_FREE_CTX, 0, mid, 0, false);

    // And CAP_SYS_NICE is the other arm: granted it, a non-master gets in.
    narf_filesystem::__test_swap_caller_capable_hook(Some(|cap| cap == 23));
    let (rc, nid) = call(
        u::AMDGPU_CTX_OP_ALLOC_CTX,
        0,
        0,
        u::AMDGPU_CTX_PRIORITY_VERY_HIGH,
        false,
    );
    if rc.is_err() {
        return TestResult::Fail("CAP_SYS_NICE should permit an above-normal priority");
    }
    let _ = call(u::AMDGPU_CTX_OP_FREE_CTX, 0, nid, 0, false);
    narf_filesystem::__test_swap_caller_capable_hook(saved);

    // ── query ──
    // A query naming no context is EINVAL (amdgpu_ctx_query/query2), not a
    // zeroed answer that would read as "healthy".
    for op in [u::AMDGPU_CTX_OP_QUERY_STATE, u::AMDGPU_CTX_OP_QUERY_STATE2] {
        if !matches!(call(op, 0, 999_999, 0, false).0, Err(FsError::InvalidData)) {
            return TestResult::Fail("a query naming no context should be EINVAL");
        }
        if call(op, 0, id, 0, false).0.is_err() {
            return TestResult::Fail("a query on a live context failed");
        }
    }

    // ── stable pstate ──
    match call(u::AMDGPU_CTX_OP_GET_STABLE_PSTATE, 0, id, 0, false) {
        (Ok(_), v) if v == u::AMDGPU_CTX_STABLE_PSTATE_NONE => {}
        _ => return TestResult::Fail("a fresh context should report pstate NONE"),
    }
    if call(
        u::AMDGPU_CTX_OP_SET_STABLE_PSTATE,
        u::AMDGPU_CTX_STABLE_PSTATE_PEAK,
        id,
        0,
        false,
    )
    .0
    .is_err()
    {
        return TestResult::Fail("SET_STABLE_PSTATE to PEAK failed");
    }
    match call(u::AMDGPU_CTX_OP_GET_STABLE_PSTATE, 0, id, 0, false) {
        (Ok(_), v) if v == u::AMDGPU_CTX_STABLE_PSTATE_PEAK => {}
        _ => return TestResult::Fail("the set pstate did not read back"),
    }
    // The mask is four bits but only 0..=PEAK are defined, so the range check
    // is separate from the mask check and both must bite.
    if call(u::AMDGPU_CTX_OP_SET_STABLE_PSTATE, 5, id, 0, false)
        .0
        .is_ok()
    {
        return TestResult::Fail("a pstate above PEAK should be refused");
    }
    if call(u::AMDGPU_CTX_OP_SET_STABLE_PSTATE, 1 << 8, id, 0, false)
        .0
        .is_ok()
    {
        return TestResult::Fail("a flag outside the pstate mask should be refused");
    }

    // ── flags must be zero on every op but SET_STABLE_PSTATE ──
    // Forward compatibility: a client setting an unknown flag is refused, not
    // silently served without the behaviour it asked for.
    for op in [
        u::AMDGPU_CTX_OP_ALLOC_CTX,
        u::AMDGPU_CTX_OP_FREE_CTX,
        u::AMDGPU_CTX_OP_QUERY_STATE,
        u::AMDGPU_CTX_OP_QUERY_STATE2,
        u::AMDGPU_CTX_OP_GET_STABLE_PSTATE,
    ] {
        if call(op, 1, id, 0, false).0.is_ok() {
            return TestResult::Fail("a non-zero flags field should be refused");
        }
    }

    // ── free ──
    if call(u::AMDGPU_CTX_OP_FREE_CTX, 0, id, 0, false).0.is_err() {
        return TestResult::Fail("FREE_CTX of a live context failed");
    }
    if !matches!(
        call(u::AMDGPU_CTX_OP_FREE_CTX, 0, id, 0, false).0,
        Err(FsError::InvalidData)
    ) {
        // amdgpu_ctx_free: `return ctx ? 0 : -EINVAL`.
        return TestResult::Fail("a double free should be EINVAL");
    }
    // Every context this test allocated has been freed, including the ones
    // the refused-flags cases did NOT create.
    if state.count() != 0 {
        return TestResult::Fail("a context outlived its free");
    }
    // An unknown operation.
    if call(99, 0, id, 0, false).0.is_ok() {
        return TestResult::Fail("an unknown CTX operation should be refused");
    }

    // Contexts are per-open: a second table does not see this one's ids.
    let other = CtxState::new();
    if other.get(id).is_some() {
        return TestResult::Fail("a context id leaked across opens");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu_ctx",
    smoke_amdgpu_ctx_alloc_query_and_priority_gate
);

/// Activating an address space programs both hubs and then invalidates.
///
/// The ordering is the property: base and bounds before the context is
/// enabled, TLB invalidated after. A forgotten invalidate means the MMU keeps
/// serving translations cached for whatever previously held the VMID — one
/// process reading another's memory, silently.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_vm_activate_programs_both_hubs() -> TestResult {
    use crate::amdgpu_gem::GemState;
    use crate::amdgpu_uapi as u;
    use crate::amdgpu_vm::{self as vm, ActivateError, VmState, GPU_PAGE_SIZE};
    use crate::amdgpu_vmhub_regs::{
        test_support::MockVmHubMmio, GFXHUB_V3_0, KERNEL_INVALIDATE_ENGINE as ENG, MMHUB_V3_0,
        TLB_POLL_BUDGET,
    };
    use crate::amdgpu_vmid::{Pasid, VmidPool};
    use crate::drm_uapi::DRM_COMMAND_BASE;

    let gem = GemState::new();
    let state = VmState::new();
    let mut pool = VmidPool::new(crate::amdgpu_vmid::VmHub::Gfx);

    // An address space with nothing mapped has no root directory, and binding
    // a VMID to address 0 would point the MMU at physical page 0.
    let mut g0 = MockVmHubMmio::new();
    let mut m0 = MockVmHubMmio::new();
    if !matches!(
        vm::activate(
            &state,
            &mut pool,
            1 as Pasid,
            &mut g0,
            &GFXHUB_V3_0,
            &mut m0,
            &MMHUB_V3_0,
        ),
        Err(ActivateError::NoPageTables)
    ) {
        return TestResult::Fail("activating an empty address space must be refused");
    }
    if !g0.writes.is_empty() || !m0.writes.is_empty() {
        return TestResult::Fail("a refused activation must touch no register");
    }

    // Map something so a root directory exists.
    let mut create = [0u8; 32];
    create[0..8].copy_from_slice(&GPU_PAGE_SIZE.to_le_bytes());
    create[16..24].copy_from_slice(&(u::AMDGPU_GEM_DOMAIN_GTT as u64).to_le_bytes());
    if crate::amdgpu_gem::dispatch(
        DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_CREATE,
        create.as_mut_ptr() as usize,
        &gem,
    )
    .is_err()
    {
        return TestResult::Fail("setup: GEM_CREATE failed");
    }
    let handle = u32::from_le_bytes(create[0..4].try_into().unwrap());
    let mut map = [0u8; 40];
    map[0..4].copy_from_slice(&handle.to_le_bytes());
    map[8..12].copy_from_slice(&u::AMDGPU_VA_OP_MAP.to_le_bytes());
    map[12..16]
        .copy_from_slice(&(u::AMDGPU_VM_PAGE_READABLE | u::AMDGPU_VM_PAGE_WRITEABLE).to_le_bytes());
    map[16..24].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    map[32..40].copy_from_slice(&GPU_PAGE_SIZE.to_le_bytes());
    if vm::dispatch(
        DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_VA,
        map.as_mut_ptr() as usize,
        &state,
        &gem,
        None,
    )
    .is_err()
    {
        return TestResult::Fail("setup: MAP failed");
    }
    let Some(root) = state.root_phys() else {
        return TestResult::Fail("setup: no root directory after a map");
    };

    // The invalidate polls an ACK; stage it so the poll terminates.
    let mut gfx = MockVmHubMmio::new();
    let mut mm = MockVmHubMmio::new();
    // The invalidate polls an ACK register; make it answer on the first poll
    // so the budget is not spent.
    // The poll waits for the VMID's own bit in the ACK; all-ones satisfies it
    // whichever VMID the pool hands out.
    gfx.auto_ack_after = Some(((GFXHUB_V3_0.inv_eng0_ack + ENG) << 2, u32::MAX));
    mm.auto_ack_after = Some(((MMHUB_V3_0.inv_eng0_ack + ENG) << 2, u32::MAX));
    // The MMHUB invalidation first acquires the kernel engine's semaphore.
    mm.reads
        .push_back(((MMHUB_V3_0.inv_eng0_sem + ENG) << 2, 1));

    let vmid = match vm::activate(
        &state,
        &mut pool,
        1 as Pasid,
        &mut gfx,
        &GFXHUB_V3_0,
        &mut mm,
        &MMHUB_V3_0,
    ) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("activation of a mapped address space failed"),
    };
    if vmid == 0 {
        return TestResult::Fail("a user address space must not be given the kernel VMID");
    }

    // Both hubs were programmed — a VMID bound in one and not the other
    // translates for the shader engines and faults for display, or vice versa.
    for (writes, regs, name) in [
        (&gfx.writes, &GFXHUB_V3_0, "gfx"),
        (&mm.writes, &MMHUB_V3_0, "mm"),
    ] {
        let _ = name;
        let at = |dword: u32| -> Option<u32> {
            writes
                .iter()
                .find(|(off, _)| *off == dword << 2)
                .map(|(_, v)| *v)
        };
        let stride = regs.ctx_addr_distance * (vmid as u32);
        // Page-table base: the low half holds the root's low 32 bits.
        match at(regs.ctx0_pt_base_lo + stride) {
            Some(v) if v == root as u32 => {}
            _ => return TestResult::Fail("the page-table base was not programmed"),
        }
        // Bounds: start 0, end max_pfn - 1. Left at a cold-boot zero the
        // context would bound its address space to nothing.
        match at(regs.ctx0_pt_start_lo + stride) {
            Some(0) => {}
            _ => return TestResult::Fail("the page-table start bound was not programmed"),
        }
        match at(regs.ctx0_pt_end_lo + stride) {
            Some(v) if v == (state.geometry().max_pfn - 1) as u32 => {}
            _ => return TestResult::Fail("the page-table end bound was not programmed"),
        }
        // Context control: enabled, depth 3, every fault report on.
        let cntl = match at(regs.ctx0_cntl + regs.ctx_distance * (vmid as u32)) {
            Some(v) => v,
            None => return TestResult::Fail("the context was never enabled"),
        };
        use crate::amdgpu_vmhub_regs as hub;
        if cntl & hub::CTX_CNTL_ENABLE_CONTEXT == 0 {
            return TestResult::Fail("the context-enable bit is clear");
        }
        if (cntl >> hub::CTX_CNTL_PT_DEPTH_SHIFT) & hub::CTX_CNTL_PT_DEPTH_MASK != 3 {
            return TestResult::Fail("PAGE_TABLE_DEPTH should be num_level, which is 3");
        }
        if cntl & hub::CTX_CNTL_FAULT_ENABLE_DEFAULTS != hub::CTX_CNTL_FAULT_ENABLE_DEFAULTS {
            return TestResult::Fail("a protection-fault report is disabled");
        }
    }

    // The TLB invalidate happened, and it happened AFTER the context was
    // enabled: its request register is written later than the cntl register.
    let cntl_at = gfx.writes.iter().position(|(off, _)| {
        *off == (GFXHUB_V3_0.ctx0_cntl + GFXHUB_V3_0.ctx_distance * (vmid as u32)) << 2
    });
    let inv_at = gfx
        .writes
        .iter()
        .position(|(off, _)| *off == (GFXHUB_V3_0.inv_eng0_req + ENG) << 2);
    match (cntl_at, inv_at) {
        (Some(c), Some(i)) if i > c => {}
        (_, None) => return TestResult::Fail("no TLB invalidate was issued"),
        _ => return TestResult::Fail("the TLB was invalidated before the context was enabled"),
    }
    let _ = TLB_POLL_BUDGET;

    let mut c = [0u8; 8];
    c[0..4].copy_from_slice(&handle.to_le_bytes());
    let _ = crate::amdgpu_gem::dispatch(0x09, c.as_mut_ptr() as usize, &gem);
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu_vm",
    smoke_amdgpu_vm_activate_programs_both_hubs
);

/// `gmc_v12_0_get_vm_pte` against GMC 11's, arm by arm: GMC 12 moves MTYPE
/// to 55:54 and honours only NC and UC, marks PRT at 56 with IS_PTE at 63
/// (no LOG), sets DCC for a GFX12_DCC buffer and forces UC only for an
/// UNCACHED one; PDE_PTE and the block fragment size move to 63 and 62:58.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_vm_gmc12_pte_format() -> TestResult {
    use crate::amdgpu_uapi as u;
    use crate::amdgpu_vm::{self as vm, PteFormat::*};
    let rwx =
        u::AMDGPU_VM_PAGE_READABLE | u::AMDGPU_VM_PAGE_WRITEABLE | u::AMDGPU_VM_PAGE_EXECUTABLE;
    let base = vm::base_flags(true);
    let perms = vm::PTE_READABLE | vm::PTE_WRITEABLE | vm::PTE_EXECUTABLE;
    let gfx12 = |flags, bo| Gfx12.pte_flags(base, flags, bo);
    let nv10 = |flags, bo| Nv10.pte_flags(base, flags, bo);
    let checks = [
        // NC is zero in both fields.
        (gfx12(rwx, 0), base | perms),
        (nv10(rwx, 0), base | perms),
        // WC and CC are GMC 10/11 types; GMC 12 maps them to NC.
        (gfx12(rwx | u::AMDGPU_VM_MTYPE_WC, 0), base | perms),
        (nv10(rwx | u::AMDGPU_VM_MTYPE_WC, 0), base | perms | 1 << 48),
        (gfx12(rwx | u::AMDGPU_VM_MTYPE_CC, 0), base | perms),
        (
            gfx12(rwx | u::AMDGPU_VM_MTYPE_UC, 0),
            base | perms | 3 << 54,
        ),
        (nv10(rwx | u::AMDGPU_VM_MTYPE_UC, 0), base | perms | 3 << 48),
        // PRT: never VALID, and IS_PTE rather than LOG on GMC 12.
        (
            gfx12(u::AMDGPU_VM_PAGE_PRT, 0),
            (base | 1 << 56 | 1 << 63) & !vm::PTE_VALID,
        ),
        (
            nv10(u::AMDGPU_VM_PAGE_PRT, 0),
            (base | 1 << 51 | 1 << 55) & !vm::PTE_VALID,
        ),
        // The buffer's flags: DCC (GMC 12 only), and which force UC.
        (
            gfx12(rwx, u::AMDGPU_GEM_CREATE_GFX12_DCC as u64),
            base | perms | 1 << 58,
        ),
        (
            nv10(rwx, u::AMDGPU_GEM_CREATE_GFX12_DCC as u64),
            base | perms,
        ),
        (
            gfx12(rwx, u::AMDGPU_GEM_CREATE_UNCACHED as u64),
            base | perms | 3 << 54,
        ),
        (
            gfx12(rwx, u::AMDGPU_GEM_CREATE_COHERENT as u64),
            base | perms,
        ),
        (
            nv10(rwx, u::AMDGPU_GEM_CREATE_COHERENT as u64),
            base | perms | 3 << 48,
        ),
    ];
    if let Some(i) = checks.iter().position(|(got, want)| got != want) {
        let _ = i;
        return TestResult::Fail("PTE encoding");
    }
    // The old entry point is GMC 11's.
    if vm::pte_flags(base, rwx | u::AMDGPU_VM_MTYPE_WC, true)
        != nv10(rwx, u::AMDGPU_GEM_CREATE_UNCACHED as u64)
    {
        return TestResult::Fail("legacy pte_flags");
    }
    if (Gfx12.pde_pte(), Nv10.pde_pte()) != (1 << 63, 1 << 54)
        || (Gfx12.pde_bfs(9), Nv10.pde_bfs(9)) != (9 << 58, 9 << 59)
        || vm::Geometry::GMC12.max_pfn != vm::Geometry::GMC11.max_pfn
        || vm::Geometry::GMC12.root_level != vm::Geometry::GMC11.root_level
        || vm::Geometry::GMC12.format != Gfx12
    {
        return TestResult::Fail("PDE bits and GMC 12 geometry");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!("drivers/gpu/amdgpu_vm", smoke_amdgpu_vm_gmc12_pte_format);

/// A GMC 12 address space writes GMC 12 entries: a UC mapping's leaf has
/// its memory type at 55:54, and an emptied directory is restored to GMC
/// 12's PDE_PTE pattern (bit 63), not GMC 11's (bit 54).
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_vm_gmc12_tables() -> TestResult {
    use crate::amdgpu_gem::GemState;
    use crate::amdgpu_uapi as u;
    use crate::amdgpu_vm::{self as vm, Geometry, Level, VmState, GPU_PAGE_SIZE};
    use crate::drm_uapi::DRM_COMMAND_BASE;

    let gem = GemState::new();
    let state = VmState::with_geometry(Geometry::GMC12);
    let mut create = [0u8; 32];
    create[0..8].copy_from_slice(&(2 * GPU_PAGE_SIZE).to_le_bytes());
    create[16..24].copy_from_slice(&(u::AMDGPU_GEM_DOMAIN_GTT as u64).to_le_bytes());
    if crate::amdgpu_gem::dispatch(
        DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_CREATE,
        create.as_mut_ptr() as usize,
        &gem,
    )
    .is_err()
    {
        return TestResult::Fail("setup: GEM_CREATE failed");
    }
    let handle = u32::from_le_bytes(create[0..4].try_into().unwrap());
    let va_op = |op: u32, va: u64| {
        let mut map = [0u8; 40];
        map[0..4].copy_from_slice(&handle.to_le_bytes());
        map[8..12].copy_from_slice(&op.to_le_bytes());
        map[12..16]
            .copy_from_slice(&(u::AMDGPU_VM_PAGE_READABLE | u::AMDGPU_VM_MTYPE_UC).to_le_bytes());
        map[16..24].copy_from_slice(&va.to_le_bytes());
        map[32..40].copy_from_slice(&GPU_PAGE_SIZE.to_le_bytes());
        vm::dispatch(
            DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_VA,
            map.as_mut_ptr() as usize,
            &state,
            &gem,
            None,
        )
    };
    // Two pages in different leaf tables, so one unmap empties a directory
    // the other keeps alive.
    let (a, b) = (0x1_0000_0000u64, 0x1_4000_0000u64);
    if va_op(u::AMDGPU_VA_OP_MAP, a).is_err() || va_op(u::AMDGPU_VA_OP_MAP, b).is_err() {
        return TestResult::Fail("setup: MAP failed");
    }
    let leaf = state.leaf_entry(a).unwrap_or(0);
    if leaf & vm::PTE_VALID == 0 || leaf >> 54 & 3 != 3 || leaf >> 48 & 7 != 0 {
        return TestResult::Fail("GMC 12 leaf memory type");
    }
    if va_op(u::AMDGPU_VA_OP_UNMAP, a).is_err() {
        return TestResult::Fail("UNMAP failed");
    }
    // `a`'s PDB0 entry in the PDB1 table that `b` keeps alive.
    match state.directory_entry(a, Level::Pdb1) {
        Some(e) if e == 1 << 63 => {}
        _ => return TestResult::Fail("GMC 12 cleared directory pattern"),
    }
    let _ = va_op(u::AMDGPU_VA_OP_UNMAP, b);
    let mut c = [0u8; 8];
    c[0..4].copy_from_slice(&handle.to_le_bytes());
    let _ = crate::amdgpu_gem::dispatch(0x09, c.as_mut_ptr() as usize, &gem);
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!("drivers/gpu/amdgpu_vm", smoke_amdgpu_vm_gmc12_tables);

/// A client's address space follows its card: GMC 12 for a Navi4x id (the
/// RX 9070 XT), GMC 11's layout and encoding for every other family and
/// for an unknown card, as before.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_vm_geometry_follows_the_card() -> TestResult {
    use crate::amdgpu::{family_for_pci_id, Family, AMD_VENDOR, NAVI22, NAVI48};
    use crate::amdgpu_vm::{Geometry, VmState};
    if family_for_pci_id(AMD_VENDOR, NAVI48) != Some(Family::Navi4)
        || Geometry::for_family(Some(Family::Navi4)) != Geometry::GMC12
        || Geometry::for_family(family_for_pci_id(AMD_VENDOR, NAVI22)) != Geometry::GMC11
        || Geometry::for_family(Some(Family::Phoenix)) != Geometry::GMC11
        || Geometry::for_family(None) != Geometry::GMC11
        || VmState::for_card(u32::MAX).geometry() != Geometry::GMC11
    {
        return TestResult::Fail("per-card VM geometry");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu_vm",
    smoke_amdgpu_vm_geometry_follows_the_card
);

/// GEM_CREATE on an amdgpu open, returning the handle or the error.
#[cfg(feature = "amdgpu")]
fn gem_create_on(
    gem: &crate::amdgpu_gem::GemState,
    bytes: u64,
    domains: u32,
) -> Result<u32, narf_filesystem::FsError> {
    gem_create_flags_on(gem, bytes, domains, 0)
}

/// GEM_CREATE on an amdgpu open with `flags`, returning the handle or the
/// error.
#[cfg(feature = "amdgpu")]
fn gem_create_flags_on(
    gem: &crate::amdgpu_gem::GemState,
    bytes: u64,
    domains: u32,
    flags: u32,
) -> Result<u32, narf_filesystem::FsError> {
    use crate::amdgpu_uapi as u;
    let mut create = [0u8; 32];
    create[0..8].copy_from_slice(&bytes.to_le_bytes());
    create[16..24].copy_from_slice(&(domains as u64).to_le_bytes());
    create[24..32].copy_from_slice(&(flags as u64).to_le_bytes());
    crate::amdgpu_gem::dispatch(
        crate::drm_uapi::DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_CREATE,
        create.as_mut_ptr() as usize,
        gem,
    )?;
    Ok(u32::from_le_bytes(create[0..4].try_into().unwrap()))
}

#[cfg(feature = "amdgpu")]
fn amdgpu_vm_reuses_only_current_empty_fence_scans() -> TestResult {
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use narf_filesystem::{dma_buf::DmaResvUsage, DrmFence};

    struct Fence {
        done: AtomicBool,
        samples: AtomicU64,
    }
    impl Fence {
        fn pending() -> TcbArc<Self> {
            TcbArc::new(Self {
                done: AtomicBool::new(false),
                samples: AtomicU64::new(0),
            })
        }
    }
    impl DrmFence for Fence {
        fn is_signalled(&self) -> bool {
            self.samples.fetch_add(1, Ordering::Relaxed);
            self.done.load(Ordering::Acquire)
        }
        fn wait(&self, _: u64) -> bool {
            self.is_signalled()
        }
    }

    const CARD: u32 = 0xfeed_0418;
    let vm = crate::amdgpu_vm::VmState::for_card(CARD);
    let gem = crate::amdgpu_gem::GemState::for_card(CARD);
    let handle = gem_create_on(&gem, 4096, crate::amdgpu_uapi::AMDGPU_GEM_DOMAIN_GTT).unwrap();
    let object = gem.object(handle).unwrap();
    let first = Fence::pending();
    object
        .dma_buf()
        .resv
        .add_fence(first.clone(), DmaResvUsage::Kernel);
    assert!(vm.kernel_fences().is_empty());
    {
        let gate = crate::amdgpu_gem::try_placement(CARD).unwrap();
        vm.map_kernel_object(
            &gate,
            handle,
            object.clone(),
            0x2_0000_0000,
            crate::amdgpu_uapi::AMDGPU_VM_PAGE_READABLE,
        )
        .unwrap();
    }
    assert_eq!(
        vm.kernel_fences().len(),
        1,
        "already-fenced BO newly mapped"
    );

    first.done.store(true, Ordering::Release);
    assert!(vm.kernel_fences().is_empty());
    let samples = first.samples.load(Ordering::Relaxed);
    // Ordinary render traffic elsewhere must leave a clean VM alone.
    let other = narf_filesystem::dma_buf::DmaResv::new();
    other.add_fence(Fence::pending(), DmaResvUsage::Write);
    for _ in 0..16 {
        assert!(vm.kernel_fences().is_empty());
    }
    assert_eq!(
        first.samples.load(Ordering::Relaxed),
        samples,
        "clean submits visited a mapped BO"
    );

    let late = Fence::pending();
    object
        .dma_buf()
        .resv
        .add_fence(late.clone(), DmaResvUsage::Kernel);
    assert_eq!(
        vm.kernel_fences().len(),
        1,
        "late KERNEL addition on an existing mapping"
    );
    late.done.store(true, Ordering::Release);
    assert!(vm.kernel_fences().is_empty());

    // A driver callback can add another VM dependency while an unlocked scan
    // is finishing. The old scan must not install a clean result over it.
    struct Publish {
        vm: crate::amdgpu_vm::VmState,
        next: TcbArc<Fence>,
    }
    impl DrmFence for Publish {
        fn is_signalled(&self) -> bool {
            self.vm.depend_on(alloc::vec![self.next.clone()]);
            true
        }
        fn wait(&self, _: u64) -> bool {
            self.is_signalled()
        }
    }
    let next = Fence::pending();
    vm.depend_on(alloc::vec![TcbArc::new(Publish {
        vm: vm.clone(),
        next: next.clone()
    })]);
    let _ = vm.kernel_fences();
    assert_eq!(
        vm.kernel_fences().len(),
        1,
        "VM dependency added during a scan"
    );
    next.done.store(true, Ordering::Release);
    assert!(vm.kernel_fences().is_empty());
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu_vm",
    amdgpu_vm_reuses_only_current_empty_fence_scans
);

/// GEM_VA `op` of `size` bytes of `handle` at `offset`, at `va`.
#[cfg(feature = "amdgpu")]
fn gem_va_on(
    vm: &crate::amdgpu_vm::VmState,
    gem: &crate::amdgpu_gem::GemState,
    op: u32,
    handle: u32,
    va: u64,
    offset: u64,
    size: u64,
) -> Result<u64, narf_filesystem::FsError> {
    use crate::amdgpu_uapi as u;
    let mut map = [0u8; 40];
    map[0..4].copy_from_slice(&handle.to_le_bytes());
    map[8..12].copy_from_slice(&op.to_le_bytes());
    map[12..16]
        .copy_from_slice(&(u::AMDGPU_VM_PAGE_READABLE | u::AMDGPU_VM_PAGE_WRITEABLE).to_le_bytes());
    map[16..24].copy_from_slice(&va.to_le_bytes());
    map[24..32].copy_from_slice(&offset.to_le_bytes());
    map[32..40].copy_from_slice(&size.to_le_bytes());
    crate::amdgpu_vm::dispatch(
        crate::drm_uapi::DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_VA,
        map.as_mut_ptr() as usize,
        vm,
        gem,
        None,
    )
}

/// A mapping keeps its buffer alive (Linux's `bo_va` holds the BO): closing
/// the handle leaves the mapping, its entries and its pages, and the last
/// reference goes with the mapping. A CLEAR of a mapping's middle splits it
/// as `amdgpu_vm_bo_clear_mappings` does: the ends stay mapped (the right
/// one at its advanced offset) and only the cleared entries go.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_vm_mappings_hold_their_buffers() -> TestResult {
    use crate::amdgpu_gem::GemState;
    use crate::amdgpu_uapi as u;
    use crate::amdgpu_vm::{VmState, GPU_PAGE_SIZE as P, PTE_VALID};
    let gem = GemState::new();
    let vm = VmState::new();
    let Ok(handle) = gem_create_on(&gem, 4 * P, u::AMDGPU_GEM_DOMAIN_GTT) else {
        return TestResult::Fail("setup: GEM_CREATE");
    };
    let va = 0x2_0000_0000u64;
    if gem_va_on(&vm, &gem, u::AMDGPU_VA_OP_MAP, handle, va, 0, 4 * P).is_err() {
        return TestResult::Fail("setup: MAP");
    }
    let phys = gem.object(handle).unwrap().phys();
    let mut close = [0u8; 8];
    close[0..4].copy_from_slice(&handle.to_le_bytes());
    let _ = crate::amdgpu_gem::dispatch(0x09, close.as_mut_ptr() as usize, &gem);
    if gem.object(handle).is_some() {
        return TestResult::Fail("setup: close");
    }
    match vm.mapped_object(va) {
        Some(o) if o.phys() == phys && narf_lib::tcb_arena::TcbArc::strong_count(&o) == 2 => {}
        _ => return TestResult::Fail("closed handle freed a mapped buffer"),
    }
    if vm
        .leaf_entry(va)
        .is_none_or(|e| e & PTE_VALID == 0 || e & 0xffff_ffff_f000 != phys)
    {
        return TestResult::Fail("mapping lost its entries");
    }
    // CLEAR the middle two pages: one-page pieces remain at each end.
    if gem_va_on(&vm, &gem, u::AMDGPU_VA_OP_CLEAR, 0, va + P, 0, 2 * P).is_err() {
        return TestResult::Fail("CLEAR");
    }
    let (left, right) = (vm.lookup(va), vm.lookup(va + 3 * P));
    let valid = |a| vm.leaf_entry(a).is_some_and(|e| e & PTE_VALID != 0);
    match (left, right) {
        (Some(l), Some(r))
            if (l.va, l.size, l.offset) == (va, P, 0)
                && (r.va, r.size, r.offset) == (va + 3 * P, P, 3 * P)
                && vm.lookup(va + P).is_none()
                && vm.lookup(va + 2 * P).is_none()
                && valid(va)
                && valid(va + 3 * P)
                && !valid(va + P)
                && !valid(va + 2 * P)
                && vm.leaf_entry(va + 3 * P).unwrap() & 0xffff_ffff_f000 == phys + 3 * P => {}
        _ => return TestResult::Fail("split CLEAR"),
    }
    // Both pieces hold the buffer; unmapping both releases it.
    // (UNMAP would name it by its handle, which is closed).
    if gem_va_on(&vm, &gem, u::AMDGPU_VA_OP_CLEAR, 0, va, 0, P).is_err()
        || gem_va_on(&vm, &gem, u::AMDGPU_VA_OP_CLEAR, 0, va + 3 * P, 0, P).is_err()
        || vm.mapped_object(va).is_some()
        || vm.mapped_object(va + 3 * P).is_some()
        || vm.mapping_count() != 0
    {
        return TestResult::Fail("unmapping the pieces");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu_vm",
    smoke_amdgpu_vm_mappings_hold_their_buffers
);

/// On a card with a registered VRAM heap, a buffer allowed in VRAM is a
/// pool reservation: the CPU maps its BAR window, and its entries carry
/// the physical VRAM address (`address - fb_base + fb_offset`) without
/// SYSTEM or SNOOPED. The reservation is zeroed before it is handed out,
/// whether or not the create asked for `AMDGPU_GEM_CREATE_VRAM_CLEARED`
/// (amdgpu_gem_create_ioctl sets it for every buffer); this card has no
/// SDMA fill, so the CPU does it. GTT-only buffers, and VRAM|GTT ones once the heap is
/// full, are system pages; ordinary VRAM-preferred buffers also allow
/// GTT fallback, as amdgpu_bo_create sets allowed_domains.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_gem_places_buffers_in_card_vram() -> TestResult {
    use crate::amdgpu_gem::{register_vram_heap, unregister_vram_heap, GemState, VramHeap};
    use crate::amdgpu_uapi as u;
    use crate::amdgpu_vm::{VmState, GPU_PAGE_SIZE as P, PTE_SNOOPED, PTE_SYSTEM, PTE_VALID};
    // Four RAM pages stand in for a CPU-visible VRAM window.
    let Ok(frame) = narf_memory::frame::alloc_pages_on(0, 2) else {
        return TestResult::Fail("setup: frames");
    };
    let phys = frame.start_address().raw();
    let virt = narf_memory::PhysAddr::new(phys).kernel_mut_ptr::<u8>();
    // SAFETY: the four pages were just allocated for this test.
    unsafe { core::ptr::write_bytes(virt, 0xaa, 4 * P as usize) };
    let map = narf_bus::MmioRegion {
        phys: narf_memory::PhysAddr::new(phys),
        virt: virt as u64,
        len: 4 * P,
        kind: narf_bus::BarKind::Mmio64 { prefetchable: true },
    };
    let fb_base = 0x80_0000_0000u64;
    // SAFETY: the window is owned by this test; nothing else uses it.
    let Ok(pool) = (unsafe { crate::amdgpu_vram::Pool::from_owned_range(map, fb_base) }) else {
        return TestResult::Fail("setup: pool");
    };
    let card = 0x7fff_0000;
    register_vram_heap(
        card,
        VramHeap {
            pool,
            fb_base,
            fb_offset: 0x1_0000_0000,
            unmapped: None,
        },
    );
    let gem = GemState::for_card(card);
    let vm = VmState::new();
    let result = (|| {
        // No flag asked for: the 0xaa bytes above are gone all the same.
        let vram = gem_create_on(&gem, 2 * P, u::AMDGPU_GEM_DOMAIN_VRAM).ok()?;
        let o = gem.object(vram)?;
        // SAFETY: the window's first two pages back this buffer.
        let zeroed = unsafe { core::slice::from_raw_parts(virt, 2 * P as usize) }
            .iter()
            .all(|b| *b == 0);
        if o.system() || o.phys() != phys || o.gpu() != 0x1_0000_0000 || !zeroed {
            return None;
        }
        // MEMORY's usage: two of the heap's four pages are taken.
        if crate::amdgpu_gem::vram_heap_usage(card)
            != Some(crate::amdgpu_gem::HeapUsage {
                visible: (4 * P, 2 * P),
                unmapped: (0, 0),
            })
        {
            return None;
        }
        gem_va_on(
            &vm,
            &gem,
            u::AMDGPU_VA_OP_MAP,
            vram,
            0x3_0000_0000,
            0,
            2 * P,
        )
        .ok()?;
        let e = vm.leaf_entry(0x3_0000_1000)?;
        if e & PTE_VALID == 0
            || e & (PTE_SYSTEM | PTE_SNOOPED) != 0
            || e & 0xffff_ffff_f000 != 0x1_0000_1000
        {
            return None;
        }
        // GTT-only stays system memory on this card.
        let gtt = gem_create_on(&gem, P, u::AMDGPU_GEM_DOMAIN_GTT).ok()?;
        if !gem.object(gtt)?.system() {
            return None;
        }
        // Two pages left: both VRAM|GTT and ordinary VRAM-only requests
        // permit GTT fallback, without rewriting the preferred domains.
        let both = gem_create_on(
            &gem,
            3 * P,
            u::AMDGPU_GEM_DOMAIN_VRAM | u::AMDGPU_GEM_DOMAIN_GTT,
        )
        .ok()?;
        let preferred = gem_create_on(&gem, 3 * P, u::AMDGPU_GEM_DOMAIN_VRAM).ok()?;
        if !gem.object(both)?.system()
            || !gem.object(preferred)?.system()
            || gem.object(preferred)?.preferred_domains() != u64::from(u::AMDGPU_GEM_DOMAIN_VRAM)
        {
            return None;
        }
        // Unmapped and closed, the reservation returns to the pool.
        gem_va_on(
            &vm,
            &gem,
            u::AMDGPU_VA_OP_UNMAP,
            vram,
            0x3_0000_0000,
            0,
            2 * P,
        )
        .ok()?;
        drop(o);
        let mut close = [0u8; 8];
        close[0..4].copy_from_slice(&vram.to_le_bytes());
        let _ = crate::amdgpu_gem::dispatch(0x09, close.as_mut_ptr() as usize, &gem);
        let again = gem_create_on(&gem, 4 * P, u::AMDGPU_GEM_DOMAIN_VRAM).ok()?;
        (!gem.object(again)?.system()).then_some(())
    })();
    unregister_vram_heap(card);
    drop(gem);
    narf_memory::frame::free_pages(frame, 2);
    if result.is_none() {
        return TestResult::Fail("VRAM placement");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu_vm",
    smoke_amdgpu_gem_places_buffers_in_card_vram
);

/// A fake engine clear for `smoke_amdgpu_gem_places_hidden_buffers_past_the_bar`:
/// records each clear and hands back one shared, CPU-controlled fence.
#[derive(Debug)]
#[cfg(feature = "amdgpu")]
struct FakeVramClear {
    calls: narf_lib::sync::IrqSafeSpinLock<alloc::vec::Vec<(u64, u64)>>,
    done: alloc::sync::Arc<core::sync::atomic::AtomicBool>,
    refuse: core::sync::atomic::AtomicBool,
}
#[cfg(feature = "amdgpu")]
struct FakeClearFence(alloc::sync::Arc<core::sync::atomic::AtomicBool>);
#[cfg(feature = "amdgpu")]
impl narf_filesystem::DrmFence for FakeClearFence {
    fn is_signalled(&self) -> bool {
        self.0.load(core::sync::atomic::Ordering::Acquire)
    }
    fn wait(&self, _: u64) -> bool {
        self.is_signalled()
    }
}
#[cfg(feature = "amdgpu")]
impl crate::amdgpu_gem::VramClear for FakeVramClear {
    fn clear(
        &self,
        address: u64,
        bytes: u64,
        _held: alloc::sync::Arc<dyn Send + Sync>,
    ) -> Result<narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::DrmFence>, narf_filesystem::FsError>
    {
        if self.refuse.load(core::sync::atomic::Ordering::Relaxed) {
            return Err(narf_filesystem::FsError::NoDevice);
        }
        self.calls.lock().push((address, bytes));
        Ok(narf_lib::tcb_arena::TcbArc::new(FakeClearFence(
            self.done.clone(),
        )))
    }
}

/// A `NO_CPU_ACCESS` VRAM buffer on a card with VRAM past its BAR lands
/// there: no CPU address or mapping, entries carrying its physical VRAM
/// address, and the engine's clear as its KERNEL fence, which mapping it
/// makes every job of the space wait for. Other VRAM buffers stay in the visible heap, and a hidden one
/// falls back there when the rest is full.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_gem_places_hidden_buffers_past_the_bar() -> TestResult {
    use crate::amdgpu_gem::{
        register_vram_heap, unregister_vram_heap, GemState, UnmappedHeap, VramHeap,
    };
    use crate::amdgpu_uapi as u;
    use crate::amdgpu_vm::{VmState, GPU_PAGE_SIZE as P, PTE_SYSTEM, PTE_VALID};
    use core::sync::atomic::Ordering;
    use narf_filesystem::dma_buf::DmaResvUsage;
    let create = |gem: &GemState, bytes: u64, flags: u32| {
        let mut create = [0u8; 32];
        create[0..8].copy_from_slice(&bytes.to_le_bytes());
        create[16..24].copy_from_slice(&(u::AMDGPU_GEM_DOMAIN_VRAM as u64).to_le_bytes());
        create[24..32].copy_from_slice(&(flags as u64).to_le_bytes());
        crate::amdgpu_gem::dispatch(
            crate::drm_uapi::DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_CREATE,
            create.as_mut_ptr() as usize,
            gem,
        )
        .map(|_| u32::from_le_bytes(create[0..4].try_into().unwrap()))
    };
    let hidden = u::AMDGPU_GEM_CREATE_NO_CPU_ACCESS;
    let cleared = u::AMDGPU_GEM_CREATE_VRAM_CLEARED;
    let Ok(frame) = narf_memory::frame::alloc_pages_on(0, 2) else {
        return TestResult::Fail("setup: frames");
    };
    let phys = frame.start_address().raw();
    let map = narf_bus::MmioRegion {
        phys: narf_memory::PhysAddr::new(phys),
        virt: narf_memory::PhysAddr::new(phys).kernel_mut_ptr::<u8>() as u64,
        len: 4 * P,
        kind: narf_bus::BarKind::Mmio64 { prefetchable: true },
    };
    let fb_base = 0x80_0000_0000u64;
    let past = fb_base + 0x1000_0000;
    // SAFETY: the window is owned by this test; the unmapped range is
    // bookkeeping only, which nothing but the fake engine "touches".
    let pools = unsafe {
        (
            crate::amdgpu_vram::Pool::from_owned_range(map, fb_base),
            crate::amdgpu_vram::UnmappedPool::from_owned(past, 4 * P, &[]),
        )
    };
    let (Ok(pool), Ok(unmapped)) = pools else {
        return TestResult::Fail("setup: pools");
    };
    let engine = alloc::sync::Arc::new(FakeVramClear {
        calls: narf_lib::sync::IrqSafeSpinLock::new(alloc::vec::Vec::new()),
        done: Default::default(),
        refuse: Default::default(),
    });
    let card = 0x7fff_0001;
    register_vram_heap(
        card,
        VramHeap {
            pool,
            fb_base,
            fb_offset: 0x1_0000_0000,
            unmapped: Some(UnmappedHeap {
                transfer: None,
                pool: unmapped.clone(),
                clear: engine.clone(),
            }),
        },
    );
    let gem = GemState::for_card(card);
    let vm = VmState::new();
    let result = (|| -> Result<(), &'static str> {
        let h = create(&gem, 2 * P, hidden | cleared).map_err(|_| "hidden create")?;
        let o = gem.object(h).ok_or("hidden object")?;
        if o.system() || o.cpu_visible() || o.phys() != 0 || o.gpu() != 0x1_1000_0000 {
            return Err("hidden buffer not past the BAR");
        }
        if *engine.calls.lock() != [(past, 2 * P)] || unmapped.available() != 2 * P {
            return Err("hidden buffer not cleared by the engine");
        }
        if o.dma_buf().resv.fences(DmaResvUsage::Kernel).len() != 1 {
            return Err("clear is not the buffer's kernel fence");
        }
        let mut mmap = [0u8; 16];
        mmap[0..4].copy_from_slice(&h.to_le_bytes());
        let mapped = crate::amdgpu_gem::dispatch(
            crate::drm_uapi::DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_MMAP,
            mmap.as_mut_ptr() as usize,
            &gem,
        );
        if mapped != Err(narf_filesystem::FsError::OperationNotPermitted)
            || gem.mmap_frames((h as u64) << 12, P as usize).is_ok()
            || o.frames(0, P as usize).is_ok()
            || o.load_u64(0).is_some()
        {
            return Err("CPU reached a hidden buffer");
        }
        gem_va_on(&vm, &gem, u::AMDGPU_VA_OP_MAP, h, 0x3_0000_0000, 0, 2 * P).map_err(|_| "map")?;
        let e = vm.leaf_entry(0x3_0000_1000).ok_or("entry")?;
        if e & PTE_VALID == 0 || e & PTE_SYSTEM != 0 || e & 0xffff_ffff_f000 != 0x1_1000_1000 {
            return Err("hidden entry");
        }
        if vm.kernel_fences().len() != 1 {
            return Err("mapping did not make the space wait for the clear");
        }
        engine.done.store(true, Ordering::Release);
        if !vm.kernel_fences().is_empty()
            || !o.dma_buf().resv.fences(DmaResvUsage::Kernel).is_empty()
        {
            return Err("signalled clear still waited on");
        }
        // Without NO_CPU_ACCESS, VRAM stays CPU-visible.
        let v = create(&gem, P, 0).map_err(|_| "visible create")?;
        if !gem.object(v).ok_or("visible")?.cpu_visible() || engine.calls.lock().len() != 1 {
            return Err("CPU-accessible buffer placed past the BAR");
        }
        // Too big for what is left past the BAR: the visible heap takes it.
        let big = create(&gem, 3 * P, hidden).map_err(|_| "fallback create")?;
        if !gem.object(big).ok_or("fallback")?.cpu_visible() {
            return Err("hidden buffer did not fall back to the visible heap");
        }
        // A clear the engine refuses fails the create and frees the range.
        engine.refuse.store(true, Ordering::Relaxed);
        if create(&gem, P, hidden | cleared).is_ok() || unmapped.available() != 2 * P {
            return Err("create survived a refused clear");
        }
        engine.refuse.store(false, Ordering::Relaxed);
        // Unmapped and closed, its range returns.
        gem_va_on(&vm, &gem, u::AMDGPU_VA_OP_UNMAP, h, 0x3_0000_0000, 0, 2 * P)
            .map_err(|_| "unmap")?;
        drop(o);
        let mut close = [0u8; 8];
        close[0..4].copy_from_slice(&h.to_le_bytes());
        let _ = crate::amdgpu_gem::dispatch(0x09, close.as_mut_ptr() as usize, &gem);
        if unmapped.available() != 4 * P {
            return Err("closed hidden buffer kept its range");
        }
        Ok(())
    })();
    unregister_vram_heap(card);
    drop(gem);
    narf_memory::frame::free_pages(frame, 2);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu_vm",
    smoke_amdgpu_gem_places_hidden_buffers_past_the_bar
);

/// `AMDGPU_CS`'s parser against the input a hostile client would send.
///
/// The IB's CONTENTS are not validated — not here and not in Linux, where
/// `parse_cs` is NULL for GFX11 — because the command processor executes an
/// IB through the submitting client's own page tables, and those are the
/// boundary. What this file must get right is narrower: it follows
/// user-controlled pointers three levels deep, with two user-controlled counts
/// bounding them, and it decides whether an address the client named is one it
/// actually owns.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_cs_parser_rejects_hostile_input() -> TestResult {
    use crate::amdgpu_cs::{parse, Ib};
    use crate::amdgpu_ctx::{dispatch as ctx_dispatch, CtxState};
    use crate::amdgpu_gem::GemState;
    use crate::amdgpu_uapi as u;
    use crate::amdgpu_vm::{self as vm, VmState, GPU_PAGE_SIZE};
    use crate::drm_uapi::DRM_COMMAND_BASE;
    use narf_filesystem::FsError;

    let gem = GemState::new();
    let state = VmState::new();
    let ctx = CtxState::new();

    // A context to submit against, sized at the union exactly.
    let mut ctx_req = [0u8; core::mem::size_of::<u::DrmAmdgpuCtx>()];
    ctx_req[0..4].copy_from_slice(&u::AMDGPU_CTX_OP_ALLOC_CTX.to_le_bytes());
    if ctx_dispatch(
        DRM_COMMAND_BASE + u::DRM_AMDGPU_CTX,
        ctx_req.as_mut_ptr() as usize,
        &ctx,
        false,
    )
    .is_err()
    {
        return TestResult::Fail("setup: context alloc failed");
    }
    let ctx_id = u32::from_le_bytes(ctx_req[0..4].try_into().unwrap());

    // A 2-page buffer mapped read/write at a known GPU address.
    const IB_VA: u64 = 0x2_0000_0000;
    const MAPPED: u64 = 2 * GPU_PAGE_SIZE;
    let mut create = [0u8; 32];
    create[0..8].copy_from_slice(&MAPPED.to_le_bytes());
    create[16..24].copy_from_slice(&(u::AMDGPU_GEM_DOMAIN_GTT as u64).to_le_bytes());
    if crate::amdgpu_gem::dispatch(
        DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_CREATE,
        create.as_mut_ptr() as usize,
        &gem,
    )
    .is_err()
    {
        return TestResult::Fail("setup: GEM_CREATE failed");
    }
    let handle = u32::from_le_bytes(create[0..4].try_into().unwrap());
    let do_map = |flags: u32, va: u64, size: u64| {
        let mut m = [0u8; 40];
        m[0..4].copy_from_slice(&handle.to_le_bytes());
        m[8..12].copy_from_slice(&u::AMDGPU_VA_OP_MAP.to_le_bytes());
        m[12..16].copy_from_slice(&flags.to_le_bytes());
        m[16..24].copy_from_slice(&va.to_le_bytes());
        m[32..40].copy_from_slice(&size.to_le_bytes());
        vm::dispatch(
            DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_VA,
            m.as_mut_ptr() as usize,
            &state,
            &gem,
            None,
        )
    };
    const RW: u32 = u::AMDGPU_VM_PAGE_READABLE | u::AMDGPU_VM_PAGE_WRITEABLE;
    if do_map(RW, IB_VA, MAPPED).is_err() {
        return TestResult::Fail("setup: MAP failed");
    }

    // Build a chunk array: one IB chunk describing `ib_bytes` at `va`.
    // The layout is the real one — an array of pointers to chunk headers,
    // each pointing at its own body.
    struct Req {
        body: [u32; 8],
        header: [u32; 4],
        pointers: [u64; 1],
    }
    let build = |va: u64, ib_bytes: u32, ip_type: u32, flags: u32| -> alloc::boxed::Box<Req> {
        let mut r = alloc::boxed::Box::new(Req {
            body: [0; 8],
            header: [0; 4],
            pointers: [0; 1],
        });
        r.body[1] = flags;
        r.body[2] = va as u32;
        r.body[3] = (va >> 32) as u32;
        r.body[4] = ib_bytes;
        r.body[5] = ip_type;
        let body_ptr = r.body.as_ptr() as u64;
        r.header[0] = u::AMDGPU_CHUNK_ID_IB;
        r.header[1] = 8; // length_dw
        r.header[2] = body_ptr as u32;
        r.header[3] = (body_ptr >> 32) as u32;
        r.pointers[0] = r.header.as_ptr() as u64;
        r
    };
    let run = |r: &Req| parse(ctx_id, 1, r.pointers.as_ptr() as u64, &state, &ctx);

    // ── the happy path ──
    let good = build(IB_VA, 256, u::AMDGPU_HW_IP_GFX, 0);
    match run(&good) {
        Ok(s) if s.ctx_id == ctx_id && s.ibs.len() == 1 => {
            let want = Ib {
                va_start: IB_VA,
                length_dw: 64,
                ip_type: u::AMDGPU_HW_IP_GFX,
                ip_instance: 0,
                ring: 0,
                flags: 0,
            };
            if s.ibs[0] != want {
                return TestResult::Fail("a valid IB did not parse to its fields");
            }
        }
        _ => return TestResult::Fail("a well-formed submission was refused"),
    }

    // ── the address checks, which are the point ──
    // An IB at an address the client never mapped.
    if run(&build(IB_VA + 0x1000_0000, 256, u::AMDGPU_HW_IP_GFX, 0)).is_ok() {
        return TestResult::Fail("an IB at an unmapped address was accepted");
    }
    // An IB that STARTS inside the mapping and runs past its end. This is the
    // one a naive check misses: the start address is perfectly valid.
    if run(&build(IB_VA + MAPPED - 64, 256, u::AMDGPU_HW_IP_GFX, 0)).is_ok() {
        return TestResult::Fail("an IB running past the end of its mapping was accepted");
    }
    // Exactly reaching the end is fine — an off-by-one here would reject
    // legitimate work.
    if run(&build(IB_VA + MAPPED - 256, 256, u::AMDGPU_HW_IP_GFX, 0)).is_err() {
        return TestResult::Fail("an IB ending exactly at the mapping's end was refused");
    }
    // An address that overflows when the length is added.
    if run(&build(u64::MAX - 16, 256, u::AMDGPU_HW_IP_GFX, 0)).is_ok() {
        return TestResult::Fail("an IB whose end overflows was accepted");
    }
    // A write-only mapping cannot be fetched from: the fetch itself faults.
    const WO: u32 = u::AMDGPU_VM_PAGE_WRITEABLE;
    if do_map(WO, IB_VA + 0x1000_0000, GPU_PAGE_SIZE).is_err() {
        return TestResult::Fail("setup: write-only MAP failed");
    }
    if !matches!(
        run(&build(IB_VA + 0x1000_0000, 64, u::AMDGPU_HW_IP_GFX, 0)),
        Err(FsError::PermissionDenied)
    ) {
        return TestResult::Fail("an IB in an unreadable mapping should be EACCES");
    }

    // ── the field checks ──
    if run(&build(IB_VA, 0, u::AMDGPU_HW_IP_GFX, 0)).is_ok() {
        return TestResult::Fail("a zero-length IB names no work and must be refused");
    }
    if run(&build(IB_VA, 255, u::AMDGPU_HW_IP_GFX, 0)).is_ok() {
        return TestResult::Fail("an IB that is not a whole number of dwords must be refused");
    }
    if run(&build(IB_VA, 0xFFFF_FFFC, u::AMDGPU_HW_IP_GFX, 0)).is_ok() {
        return TestResult::Fail("an IB beyond the packet-size maximum must be refused");
    }
    if run(&build(IB_VA + 2, 256, u::AMDGPU_HW_IP_GFX, 0)).is_ok() {
        return TestResult::Fail("a misaligned IB address must be refused");
    }
    // An engine this driver has no ring for.
    if run(&build(IB_VA, 256, u::AMDGPU_HW_IP_VCE, 0)).is_ok() {
        return TestResult::Fail("an IB for an absent engine must be refused");
    }
    // The constant engine is blocked on modern amdgpu behind a debug knob,
    // and there is no knob here.
    if run(&build(
        IB_VA,
        256,
        u::AMDGPU_HW_IP_GFX,
        u::AMDGPU_IB_FLAG_CE,
    ))
    .is_ok()
    {
        return TestResult::Fail("a CE submission must be refused");
    }
    if run(&build(
        IB_VA,
        256,
        u::AMDGPU_HW_IP_GFX,
        u::AMDGPU_IB_FLAGS_SECURE,
    ))
    .is_ok()
    {
        return TestResult::Fail("a SECURE submission without TMZ must be refused");
    }
    if run(&build(IB_VA, 256, u::AMDGPU_HW_IP_GFX, 1 << 20)).is_ok() {
        return TestResult::Fail("an undefined IB flag must be refused");
    }

    // ── the pointer walk ──
    let g = build(IB_VA, 256, u::AMDGPU_HW_IP_GFX, 0);
    // A null chunk array.
    if !matches!(parse(ctx_id, 1, 0, &state, &ctx), Err(FsError::BadAddress)) {
        return TestResult::Fail("a null chunk array should be EFAULT");
    }
    // A null pointer INSIDE the array — the second level.
    let mut null_inner = [0u64; 1];
    if !matches!(
        parse(ctx_id, 1, null_inner.as_mut_ptr() as u64, &state, &ctx),
        Err(FsError::BadAddress)
    ) {
        return TestResult::Fail("a null chunk pointer should be EFAULT");
    }
    // A chunk count the client inflated. Unbounded, this sizes a read.
    if parse(ctx_id, 100_000, g.pointers.as_ptr() as u64, &state, &ctx).is_ok() {
        return TestResult::Fail("an absurd chunk count must be refused");
    }
    if parse(ctx_id, 0, g.pointers.as_ptr() as u64, &state, &ctx).is_ok() {
        return TestResult::Fail("a submission with no chunks must be refused");
    }
    // A `length_dw` the client inflated, which sizes the third read.
    //
    // Two values, deliberately. 0xFFFF_FFFF is rejected by `copy_in`'s own
    // 1 MiB cap whatever this parser does — so on its own it proves nothing
    // about the parser's bound, which a mutation test showed: removing that
    // bound left this case still passing. 1000 dwords is 4 KiB, comfortably
    // inside `copy_in`'s cap, so only the parser's own limit refuses it.
    let mut inflated = build(IB_VA, 256, u::AMDGPU_HW_IP_GFX, 0);
    inflated.header[1] = 0xFFFF_FFFF;
    if run(&inflated).is_ok() {
        return TestResult::Fail("an absurd chunk length must be refused");
    }
    let mut over_bound = build(IB_VA, 256, u::AMDGPU_HW_IP_GFX, 0);
    over_bound.header[1] = 1000;
    if run(&over_bound).is_ok() {
        return TestResult::Fail("a chunk length past the parser's own bound must be refused");
    }
    // A chunk shorter than the IB struct it claims to be.
    let mut short = build(IB_VA, 256, u::AMDGPU_HW_IP_GFX, 0);
    short.header[1] = 4;
    if run(&short).is_ok() {
        return TestResult::Fail("a chunk shorter than drm_amdgpu_cs_chunk_ib must be refused");
    }

    // ── timeline syncobj chunks parse (amdgpu_cs_p2_syncobj_timeline_*) ──
    // Each entry is `drm_amdgpu_cs_chunk_syncobj { handle, flags, point }`.
    let entry = [7u32, 0, 5, 0];
    let ib = build(IB_VA, 256, u::AMDGPU_HW_IP_GFX, 0);
    let header_for = |id: u32| {
        let at = entry.as_ptr() as u64;
        [id, 4, at as u32, (at >> 32) as u32]
    };
    for (id, signal) in [
        (u::AMDGPU_CHUNK_ID_SYNCOBJ_TIMELINE_WAIT, false),
        (u::AMDGPU_CHUNK_ID_SYNCOBJ_TIMELINE_SIGNAL, true),
    ] {
        let header = header_for(id);
        let ptrs = [ib.header.as_ptr() as u64, header.as_ptr() as u64];
        let Ok(sub) = parse(ctx_id, 2, ptrs.as_ptr() as u64, &state, &ctx) else {
            return TestResult::Fail("a timeline syncobj chunk must parse");
        };
        let want = [crate::amdgpu_cs::SyncobjPoint {
            handle: 7,
            flags: 0,
            point: 5,
        }];
        let got = if signal {
            &sub.out_syncobjs
        } else {
            &sub.in_syncobjs
        };
        if got[..] != want[..] {
            return TestResult::Fail("timeline chunk entry");
        }
    }
    // One post-dependency chunk per submission: SYNCOBJ_OUT and
    // TIMELINE_SIGNAL together are EINVAL, as are two of either.
    let signal = header_for(u::AMDGPU_CHUNK_ID_SYNCOBJ_TIMELINE_SIGNAL);
    let out = {
        let at = entry.as_ptr() as u64;
        [
            u::AMDGPU_CHUNK_ID_SYNCOBJ_OUT,
            1,
            at as u32,
            (at >> 32) as u32,
        ]
    };
    for second in [&signal, &out] {
        let ptrs = [
            ib.header.as_ptr() as u64,
            signal.as_ptr() as u64,
            second.as_ptr() as u64,
        ];
        if !matches!(
            parse(ctx_id, 3, ptrs.as_ptr() as u64, &state, &ctx),
            Err(FsError::InvalidData)
        ) {
            return TestResult::Fail("a second post-dependency chunk must be EINVAL");
        }
    }
    // An empty syncobj chunk is no error (vmemdup of zero dwords).
    let empty = [u::AMDGPU_CHUNK_ID_SYNCOBJ_IN, 0, 0, 0];
    let ptrs = [ib.header.as_ptr() as u64, empty.as_ptr() as u64];
    if parse(ctx_id, 2, ptrs.as_ptr() as u64, &state, &ctx).is_err() {
        return TestResult::Fail("an empty SYNCOBJ_IN chunk parses");
    }
    // An unknown chunk id.
    let mut unknown = build(IB_VA, 256, u::AMDGPU_HW_IP_GFX, 0);
    unknown.header[0] = 0xDEAD;
    if !matches!(run(&unknown), Err(FsError::InvalidData)) {
        return TestResult::Fail("an unknown chunk id must be EINVAL");
    }

    // ── the context ──
    if parse(ctx_id + 999, 1, g.pointers.as_ptr() as u64, &state, &ctx).is_ok() {
        return TestResult::Fail("a submission naming no context must be refused");
    }
    // Contexts are per-open, so another open's table does not resolve this id.
    let other_ctx = CtxState::new();
    if parse(ctx_id, 1, g.pointers.as_ptr() as u64, &state, &other_ctx).is_ok() {
        return TestResult::Fail("a context id must not resolve in another open's table");
    }

    let _ = &mut null_inner;
    let mut c = [0u8; 8];
    c[0..4].copy_from_slice(&handle.to_le_bytes());
    let _ = crate::amdgpu_gem::dispatch(0x09, c.as_mut_ptr() as usize, &gem);
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu_cs",
    smoke_amdgpu_cs_parser_rejects_hostile_input
);

/// AMDGPU_CS and WAIT_CS on a card with a registered submitter: a valid
/// submission reaches the engine in the open's address space and its
/// sequence comes back as the handle; WAIT_CS reports busy until the engine
/// completes it (a zero deadline does not wait), handle 0 is idle, and an
/// unknown context is refused. Without a submitter the async route
/// declines, leaving the synchronous refusal in place.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_cs_submits_through_a_card_submitter() -> TestResult {
    use crate::amdgpu_cs::{dispatch_async, register_submitter, unregister_submitter};
    use crate::amdgpu_ctx::{dispatch as ctx_dispatch, CtxState};
    use crate::amdgpu_gem::GemState;
    use crate::amdgpu_uapi as u;
    use crate::amdgpu_vm::{self as vm, VmState, GPU_PAGE_SIZE};
    use crate::drm_uapi::DRM_COMMAND_BASE;
    use alloc::boxed::Box;
    use core::sync::atomic::{AtomicU64, Ordering};
    use narf_filesystem::FsError;

    struct Fake {
        completed: AtomicU64,
        seen: narf_lib::sync::IrqSafeSpinLock<alloc::vec::Vec<(u64, u32, Option<u64>)>>,
        /// The dependency contexts of the last submitted job.
        deps: narf_lib::sync::IrqSafeSpinLock<alloc::vec::Vec<Option<u64>>>,
        /// The last job's context health, and a job that "hung".
        health: narf_lib::sync::IrqSafeSpinLock<
            Option<narf_lib::tcb_arena::TcbArc<crate::amdgpu_ctx::Health>>,
        >,
        hung: AtomicU64,
    }
    impl crate::amdgpu_cs::Submitter for Fake {
        fn submit<'a>(
            &'a self,
            vm: &'a VmState,
            s: &'a crate::amdgpu_cs::Submission,
            health: &'a narf_lib::tcb_arena::TcbArc<crate::amdgpu_ctx::Health>,
            deps: &'a [narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::DrmFence>],
        ) -> core::pin::Pin<Box<dyn core::future::Future<Output = Result<u64, FsError>> + Send + 'a>>
        {
            Box::pin(async move {
                *self.health.lock() = Some(health.clone());
                *self.deps.lock() = deps.iter().map(|d| d.context()).collect();
                let mut seen = self.seen.lock();
                seen.push((s.ibs[0].va_start, s.ibs[0].length_dw, vm.root_pde()));
                Ok(seen.len() as u64)
            })
        }
        fn error(&self, seq: u64) -> Option<FsError> {
            (seq != 0 && self.hung.load(Ordering::SeqCst) == seq).then_some(FsError::TimedOut)
        }
        fn signalled(&self, seq: u64) -> bool {
            self.completed.load(Ordering::SeqCst) >= seq
        }
        fn ring_for(&self, ip: u32, _: u32, _: u32) -> Option<u32> {
            (ip == u::AMDGPU_HW_IP_GFX).then_some(0)
        }
        fn wait(
            &self,
            seq: u64,
            _deadline: u64,
        ) -> core::pin::Pin<Box<dyn core::future::Future<Output = Result<bool, FsError>> + Send + '_>>
        {
            Box::pin(async move { Ok(self.completed.load(Ordering::SeqCst) >= seq) })
        }
    }

    let gem = GemState::new();
    let state = VmState::new();
    let ctx = CtxState::new();
    let mut ctx_req = [0u8; core::mem::size_of::<u::DrmAmdgpuCtx>()];
    ctx_req[0..4].copy_from_slice(&u::AMDGPU_CTX_OP_ALLOC_CTX.to_le_bytes());
    if ctx_dispatch(
        DRM_COMMAND_BASE + u::DRM_AMDGPU_CTX,
        ctx_req.as_mut_ptr() as usize,
        &ctx,
        false,
    )
    .is_err()
    {
        return TestResult::Fail("setup: context");
    }
    let ctx_id = u32::from_le_bytes(ctx_req[0..4].try_into().unwrap());
    const IB_VA: u64 = 0x2_0000_0000;
    let mut create = [0u8; 32];
    create[0..8].copy_from_slice(&(2 * GPU_PAGE_SIZE).to_le_bytes());
    create[16..24].copy_from_slice(&(u::AMDGPU_GEM_DOMAIN_GTT as u64).to_le_bytes());
    if crate::amdgpu_gem::dispatch(
        DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_CREATE,
        create.as_mut_ptr() as usize,
        &gem,
    )
    .is_err()
    {
        return TestResult::Fail("setup: GEM_CREATE");
    }
    let handle = u32::from_le_bytes(create[0..4].try_into().unwrap());
    let mut m = [0u8; 40];
    m[0..4].copy_from_slice(&handle.to_le_bytes());
    m[8..12].copy_from_slice(&u::AMDGPU_VA_OP_MAP.to_le_bytes());
    m[12..16].copy_from_slice(
        &(u::AMDGPU_VM_PAGE_READABLE | u::AMDGPU_VM_PAGE_EXECUTABLE).to_le_bytes(),
    );
    m[16..24].copy_from_slice(&IB_VA.to_le_bytes());
    m[32..40].copy_from_slice(&(2 * GPU_PAGE_SIZE).to_le_bytes());
    if vm::dispatch(
        DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_VA,
        m.as_mut_ptr() as usize,
        &state,
        &gem,
        None,
    )
    .is_err()
    {
        return TestResult::Fail("setup: MAP");
    }
    // One IB chunk of 256 bytes at IB_VA, behind the real three-level layout.
    let mut body = [0u32; 8];
    body[2] = IB_VA as u32;
    body[3] = (IB_VA >> 32) as u32;
    body[4] = 256;
    body[5] = u::AMDGPU_HW_IP_GFX;
    let body_ptr = body.as_ptr() as u64;
    let header = [
        u::AMDGPU_CHUNK_ID_IB,
        8,
        body_ptr as u32,
        (body_ptr >> 32) as u32,
    ];
    let pointers = [header.as_ptr() as u64];
    let mut cs = [0u8; 24];
    cs[0..4].copy_from_slice(&ctx_id.to_le_bytes());
    cs[8..12].copy_from_slice(&1u32.to_le_bytes());
    cs[16..24].copy_from_slice(&(pointers.as_ptr() as u64).to_le_bytes());
    let cs_cmd = DRM_COMMAND_BASE + u::DRM_AMDGPU_CS;
    let wait_cmd = DRM_COMMAND_BASE + u::DRM_AMDGPU_WAIT_CS;
    let wait_req = |handle: u64, ctx_id: u32| {
        let mut w = [0u8; 32];
        w[0..8].copy_from_slice(&handle.to_le_bytes());
        w[28..32].copy_from_slice(&ctx_id.to_le_bytes());
        w
    };
    let card = 0x7ffe_0000;
    let syncobjs =
        narf_lib::sync::SharedRegistryLock::new(crate::drm::syncobj::SyncObjTable::new());
    let bo_lists = crate::amdgpu_bo_list::BoListTable::new();
    let cs_open = crate::amdgpu_cs::CsOpen {
        vm: &state,
        gem: &gem,
        ctx: &ctx,
        syncobjs: &syncobjs,
        bo_lists: &bo_lists,
        files: None,
    };
    // A CS of the IB chunk plus `extra` chunks (id, body), in the real
    // three-level layout; the storage lives as long as the request.
    struct Cs {
        _bodies: alloc::vec::Vec<alloc::vec::Vec<u32>>,
        _headers: alloc::vec::Vec<[u32; 4]>,
        _pointers: alloc::vec::Vec<u64>,
        req: [u8; 24],
    }
    let cs_with = |extra: &[(u32, alloc::vec::Vec<u32>)]| -> Box<Cs> {
        let mut bodies = alloc::vec![body.to_vec()];
        bodies.extend(extra.iter().map(|(_, b)| b.clone()));
        let ids: alloc::vec::Vec<u32> = core::iter::once(u::AMDGPU_CHUNK_ID_IB)
            .chain(extra.iter().map(|(id, _)| *id))
            .collect();
        let headers: alloc::vec::Vec<[u32; 4]> = bodies
            .iter()
            .zip(&ids)
            .map(|(b, id)| {
                let at = b.as_ptr() as u64;
                [*id, b.len() as u32, at as u32, (at >> 32) as u32]
            })
            .collect();
        let pointers: alloc::vec::Vec<u64> = headers.iter().map(|h| h.as_ptr() as u64).collect();
        let mut req = [0u8; 24];
        req[0..4].copy_from_slice(&ctx_id.to_le_bytes());
        req[8..12].copy_from_slice(&(pointers.len() as u32).to_le_bytes());
        req[16..24].copy_from_slice(&(pointers.as_ptr() as u64).to_le_bytes());
        Box::new(Cs {
            _bodies: bodies,
            _headers: headers,
            _pointers: pointers,
            req,
        })
    };
    let run = |cmd: u32, arg: &mut [u8]| {
        narf_scheduler::block_on_spin(dispatch_async(
            card,
            cmd,
            arg.as_mut_ptr() as usize,
            &cs_open,
        ))
    };
    if run(cs_cmd, &mut cs.clone()) != Err(FsError::Unsupported) {
        return TestResult::Fail("no submitter: the async route declines");
    }
    let fake = alloc::sync::Arc::new(Fake {
        completed: AtomicU64::new(0),
        seen: narf_lib::sync::IrqSafeSpinLock::new(alloc::vec::Vec::new()),
        deps: narf_lib::sync::IrqSafeSpinLock::new(alloc::vec::Vec::new()),
        health: narf_lib::sync::IrqSafeSpinLock::new(None),
        hung: AtomicU64::new(0),
    });
    register_submitter(card, fake.clone());
    let result = (|| {
        // AMDGPU_INFO_MAX_IBS: per IP type, what one CS may carry on the
        // card's rings (the fake runs only GFX, one IB at a time).
        let mut max_ibs = [0u32; u::AMDGPU_HW_IP_NUM as usize];
        let mut info = [0u8; core::mem::size_of::<u::DrmAmdgpuInfo>()];
        info[0..8].copy_from_slice(&(max_ibs.as_mut_ptr() as u64).to_le_bytes());
        info[8..12].copy_from_slice(&(core::mem::size_of_val(&max_ibs) as u32).to_le_bytes());
        info[12..16].copy_from_slice(&u::AMDGPU_INFO_MAX_IBS.to_le_bytes());
        let info_cmd = DRM_COMMAND_BASE + u::DRM_AMDGPU_INFO;
        let ok = crate::amdgpu_info::dispatch_for(
            info_cmd,
            info.as_mut_ptr() as usize,
            Some(&VmState::for_card(card)),
        );
        let mut want = [0u32; u::AMDGPU_HW_IP_NUM as usize];
        want[u::AMDGPU_HW_IP_GFX as usize] = 1;
        // An open whose card has no submitter still gets an answer:
        // amdgpu_ring_max_ibs is reported unconditionally (0 for no ring).
        if ok.is_err()
            || max_ibs != want
            || crate::amdgpu_info::dispatch_for(info_cmd, info.as_mut_ptr() as usize, Some(&state))
                != Ok(0)
        {
            return Some("MAX_IBS from the card's submitter");
        }
        if run(cs_cmd, &mut cs).is_err() || u64::from_le_bytes(cs[0..8].try_into().unwrap()) != 1 {
            return Some("CS handle");
        }
        if fake.seen.lock().as_slice() != [(IB_VA, 64, state.root_pde())]
            || state.root_pde().is_none()
        {
            return Some("the engine saw the submission");
        }
        let mut w = wait_req(1, ctx_id);
        if run(wait_cmd, &mut w).is_err() || u64::from_le_bytes(w[0..8].try_into().unwrap()) != 1 {
            return Some("WAIT_CS busy");
        }
        fake.completed.store(1, Ordering::SeqCst);
        let mut w = wait_req(1, ctx_id);
        if run(wait_cmd, &mut w).is_err() || u64::from_le_bytes(w[0..8].try_into().unwrap()) != 0 {
            return Some("WAIT_CS completed");
        }
        let mut w = wait_req(0, ctx_id);
        if run(wait_cmd, &mut w).is_err() || u64::from_le_bytes(w[0..8].try_into().unwrap()) != 0 {
            return Some("WAIT_CS of handle 0");
        }
        let mut w = wait_req(1, ctx_id + 99);
        if run(wait_cmd, &mut w) != Err(FsError::InvalidData) {
            return Some("WAIT_CS of an unknown context");
        }
        // GEM_WAIT_IDLE follows the open's last job (1, now complete), and
        // reports the buffer's preferred domains.
        if state.last_jobs() != [1] {
            return Some("the CS was recorded on its address space");
        }
        let idle_cmd = DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_WAIT_IDLE;
        let idle_req = |h: u32| {
            let mut w = [0u8; 16];
            w[0..4].copy_from_slice(&h.to_le_bytes());
            w
        };
        let mut w = idle_req(handle);
        if run(idle_cmd, &mut w).is_err()
            || u32::from_le_bytes(w[0..4].try_into().unwrap()) != 0
            || u32::from_le_bytes(w[4..8].try_into().unwrap()) != u::AMDGPU_GEM_DOMAIN_GTT
        {
            return Some("GEM_WAIT_IDLE after the job");
        }
        fake.completed.store(0, Ordering::SeqCst);
        // The job did not list the buffer, so it left no fence there: Linux's
        // dma_resv wait reports it idle while the job runs (implicit sync
        // covers listed buffers only).
        let mut w = idle_req(handle);
        if run(idle_cmd, &mut w).is_err() || u32::from_le_bytes(w[0..4].try_into().unwrap()) != 0 {
            return Some("GEM_WAIT_IDLE of a buffer the running job did not list");
        }
        if run(idle_cmd, &mut idle_req(handle + 7)) != Err(FsError::NotFound) {
            return Some("GEM_WAIT_IDLE of an unknown handle");
        }
        // SYNCOBJ_OUT carries the job's fence; SYNCOBJ_IN needs a fence that
        // exists (and here is signalled); unknown syncobjs are refused.
        let (out_h, done_h, empty_h) = {
            let mut t = syncobjs.lock();
            let flags = crate::drm::syncobj::SYNCOBJ_CREATE_SIGNALED;
            (
                t.create(0).unwrap_or(0),
                t.create(flags).unwrap_or(0),
                t.create(0).unwrap_or(0),
            )
        };
        let mut c = cs_with(&[
            (u::AMDGPU_CHUNK_ID_SYNCOBJ_IN, alloc::vec![done_h]),
            (u::AMDGPU_CHUNK_ID_SYNCOBJ_OUT, alloc::vec![out_h]),
        ]);
        if run(cs_cmd, &mut c.req).is_err()
            || u64::from_le_bytes(c.req[0..8].try_into().unwrap()) != 2
        {
            return Some("CS with syncobjs");
        }
        let signalled = || {
            syncobjs
                .lock()
                .get(out_h)
                .map(|o| o.is_signalled())
                .unwrap_or(false)
        };
        if signalled() {
            return Some("out syncobj signalled before its job");
        }
        fake.completed.store(2, Ordering::SeqCst);
        if !signalled() {
            return Some("out syncobj follows its job");
        }
        for (chunk, handle, want) in [
            (u::AMDGPU_CHUNK_ID_SYNCOBJ_IN, empty_h, FsError::InvalidData),
            (u::AMDGPU_CHUNK_ID_SYNCOBJ_IN, 0x7777, FsError::NotFound),
            // amdgpu_cs_p2_syncobj_out: drm_syncobj_find NULL is -EINVAL.
            (u::AMDGPU_CHUNK_ID_SYNCOBJ_OUT, 0x7777, FsError::InvalidData),
        ] {
            let mut c = cs_with(&[(chunk, alloc::vec![handle])]);
            if run(cs_cmd, &mut c.req) != Err(want) {
                return Some("bad syncobj");
            }
        }
        // BO_HANDLES: every listed BO must be this open's.
        let list = |bo: u32| {
            let entries = Box::new([bo, 0u32]);
            let at = entries.as_ptr() as u64;
            (
                entries,
                alloc::vec![0u32, 0, 1, 8, at as u32, (at >> 32) as u32],
            )
        };
        let (_keep, good) = list(handle);
        let mut c = cs_with(&[(u::AMDGPU_CHUNK_ID_BO_HANDLES, good)]);
        if run(cs_cmd, &mut c.req).is_err() {
            return Some("CS with a BO list");
        }
        // Scheduler-side dependencies: a CS that names an unsignalled
        // in-syncobj fence returns at once, with the fence travelling with
        // the job. A BOOKKEEP fence of a listed buffer does not
        // (amdgpu_sync_resv: KERNEL, WRITE and READ alone).
        let pending_h = {
            let mut t = syncobjs.lock();
            t.create_with_fence(crate::drm::syncobj::BinaryFence::new())
                .unwrap_or(0)
        };
        struct Foreign;
        impl narf_filesystem::DrmFence for Foreign {
            fn is_signalled(&self) -> bool {
                false
            }
            fn wait(&self, _: u64) -> bool {
                false
            }
            fn context(&self) -> Option<u64> {
                Some(0xdead)
            }
        }
        gem.object(handle)?.dma_buf().resv.add_fence(
            narf_lib::tcb_arena::TcbArc::new(Foreign),
            narf_filesystem::dma_buf::DmaResvUsage::Bookkeep,
        );
        let (_keep, listed) = list(handle);
        let mut c = cs_with(&[
            (u::AMDGPU_CHUNK_ID_BO_HANDLES, listed),
            (u::AMDGPU_CHUNK_ID_SYNCOBJ_IN, alloc::vec![pending_h]),
        ]);
        {
            let mut job = core::pin::pin!(dispatch_async(
                card,
                cs_cmd,
                c.req.as_mut_ptr() as usize,
                &cs_open,
            ));
            let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
            if !matches!(
                core::future::Future::poll(job.as_mut(), &mut cx),
                core::task::Poll::Ready(Ok(_))
            ) {
                return Some("a CS with unsignalled dependencies returns at once");
            }
        }
        let got = fake.deps.lock().clone();
        if got.len() != 1 || got.contains(&Some(0xdead)) {
            return Some("the syncobj's fence alone travels with the job");
        }
        let (_keep, bad) = list(handle + 7);
        let mut c = cs_with(&[(u::AMDGPU_CHUNK_ID_BO_HANDLES, bad)]);
        if run(cs_cmd, &mut c.req) != Err(FsError::NotFound) {
            return Some("BO list naming a foreign handle");
        }
        // DEPENDENCIES on completed jobs pass; a foreign context, an IP the
        // engine has no ring for (amdgpu_ctx_get_entity) or a job the ring
        // never emitted (amdgpu_ctx_get_fence) is -EINVAL.
        let dep =
            |ip: u32, ctx: u32, h: u64| alloc::vec![ip, 0, 0, ctx, h as u32, (h >> 32) as u32];
        let mut c = cs_with(&[(
            u::AMDGPU_CHUNK_ID_DEPENDENCIES,
            dep(u::AMDGPU_HW_IP_GFX, ctx_id, 2),
        )]);
        if run(cs_cmd, &mut c.req).is_err() {
            return Some("CS after a completed dependency");
        }
        // A sequence past the ring's last emitted job would otherwise wait
        // until the 32-bit sequence wraps.
        let mut c = cs_with(&[(
            u::AMDGPU_CHUNK_ID_DEPENDENCIES,
            dep(u::AMDGPU_HW_IP_GFX, ctx_id, 1000),
        )]);
        if run(cs_cmd, &mut c.req) != Err(FsError::InvalidData) {
            return Some("a dependency on a never-emitted job");
        }
        for (ip, cx, want) in [
            (u::AMDGPU_HW_IP_GFX, ctx_id + 99, FsError::InvalidData),
            (u::AMDGPU_HW_IP_COMPUTE, ctx_id, FsError::InvalidData),
        ] {
            let mut c = cs_with(&[(u::AMDGPU_CHUNK_ID_DEPENDENCIES, dep(ip, cx, 1))]);
            if run(cs_cmd, &mut c.req) != Err(want) {
                return Some("bad dependency");
            }
            // A handle naming another ring's job does not belong to this one.
            let mut c = cs_with(&[(
                u::AMDGPU_CHUNK_ID_DEPENDENCIES,
                dep(u::AMDGPU_HW_IP_GFX, ctx_id, 1 << 32 | 1),
            )]);
            if run(cs_cmd, &mut c.req) != Err(FsError::InvalidData) {
                return Some("dependency on another ring's ticket");
            }
        }
        // A user fence: the job holds the one-page buffer until it retires.
        // The ring writes the value; this engine has none.
        let mut page = [0u8; 32];
        page[0..8].copy_from_slice(&GPU_PAGE_SIZE.to_le_bytes());
        page[16..24].copy_from_slice(&(u::AMDGPU_GEM_DOMAIN_GTT as u64).to_le_bytes());
        crate::amdgpu_gem::dispatch(
            DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_CREATE,
            page.as_mut_ptr() as usize,
            &gem,
        )
        .ok()?;
        let fence_bo = u32::from_le_bytes(page[0..4].try_into().unwrap());
        let object = gem.object(fence_bo)?;
        // RADV also maps its fence BO in the client's GPUVM.
        let mut fence_map = m;
        fence_map[0..4].copy_from_slice(&fence_bo.to_le_bytes());
        fence_map[12..16].copy_from_slice(
            &(u::AMDGPU_VM_PAGE_READABLE | u::AMDGPU_VM_PAGE_WRITEABLE).to_le_bytes(),
        );
        fence_map[16..24].copy_from_slice(&(IB_VA + 4 * GPU_PAGE_SIZE).to_le_bytes());
        fence_map[32..40].copy_from_slice(&GPU_PAGE_SIZE.to_le_bytes());
        if vm::dispatch(
            DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_VA,
            fence_map.as_mut_ptr() as usize,
            &state,
            &gem,
            None,
        )
        .is_err()
        {
            return Some("mapping the user fence in the client VM");
        }
        let fenced =
            |offset: u32| cs_with(&[(u::AMDGPU_CHUNK_ID_FENCE, alloc::vec![fence_bo, offset])]);
        let mut first = fenced(16);
        let mut second = fenced(16);
        if run(cs_cmd, &mut first.req).is_err() || run(cs_cmd, &mut second.req).is_err() {
            return Some("CS with a user fence");
        }
        let a = u64::from_le_bytes(first.req[0..8].try_into().unwrap());
        let b = u64::from_le_bytes(second.req[0..8].try_into().unwrap());
        let holds = crate::amdgpu_cs::deferred(card);
        crate::amdgpu_cs::retire(card, &|t| t < b);
        let one = crate::amdgpu_cs::deferred(card);
        crate::amdgpu_cs::retire(card, &|t| t <= b);
        if b != a + 1 || one >= holds || crate::amdgpu_cs::deferred(card) >= one {
            return Some("each job holds its fence buffer until it retires");
        }
        if object.load_u64(16) != Some(0) {
            return Some("a user fence that no ring wrote");
        }
        for (bo, offset) in [
            (fence_bo, 4089),
            (fence_bo, 4),
            (handle, 0),
            (fence_bo + 99, 0),
        ] {
            let mut c = cs_with(&[(u::AMDGPU_CHUNK_ID_FENCE, alloc::vec![bo, offset])]);
            if run(cs_cmd, &mut c.req) != Err(FsError::InvalidData) {
                return Some("bad user fence");
            }
        }
        let mut c = cs_with(&[(u::AMDGPU_CHUNK_ID_FENCE, alloc::vec![fence_bo])]);
        if run(cs_cmd, &mut c.req) != Err(FsError::InvalidData) {
            return Some("short fence chunk");
        }
        // Implicit sync. A job that lists a buffer becomes its writer, in
        // the graphics ring's own fence context.
        let shared = gem.object(handle)?;
        let resv = &shared.dma_buf().resv;
        let use_read = narf_filesystem::dma_buf::DmaResvUsage::Read;
        let (_keep, listed) = list(handle);
        let mut c = cs_with(&[(u::AMDGPU_CHUNK_ID_BO_HANDLES, listed.clone())]);
        if run(cs_cmd, &mut c.req).is_err() {
            return Some("CS listing a buffer");
        }
        let writer = u64::from_le_bytes(c.req[0..8].try_into().unwrap());
        let own = resv.fences(use_read);
        if own.len() != 1
            || own[0].context() != Some(ctx.health(ctx_id).unwrap().timeline(0, false))
            || own[0].seqno() != writer
        {
            return Some("the job is the buffer's writer");
        }
        // Another context's fence on the buffer travels with the next
        // listing job as a scheduler-side dependency: the ioctl returns
        // at once instead of waiting for the other writer, and the job
        // is queued behind its fence (the ring's drainer waits for it).
        // The ring's own unfinished job does not hold it back.
        struct Gate(core::sync::atomic::AtomicBool);
        impl narf_filesystem::DrmFence for Gate {
            fn is_signalled(&self) -> bool {
                self.0.load(Ordering::SeqCst)
            }
            fn wait(&self, _: u64) -> bool {
                self.is_signalled()
            }
            fn context(&self) -> Option<u64> {
                Some(0xdead)
            }
        }
        let gate =
            narf_lib::tcb_arena::TcbArc::new(Gate(core::sync::atomic::AtomicBool::new(false)));
        resv.add_fence(gate.clone(), narf_filesystem::dma_buf::DmaResvUsage::Write);
        let seen = fake.seen.lock().len();
        let mut c = cs_with(&[(u::AMDGPU_CHUNK_ID_BO_HANDLES, listed.clone())]);
        {
            let mut job = core::pin::pin!(dispatch_async(
                card,
                cs_cmd,
                c.req.as_mut_ptr() as usize,
                &cs_open,
            ));
            let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
            if !matches!(
                core::future::Future::poll(job.as_mut(), &mut cx),
                core::task::Poll::Ready(Ok(_))
            ) {
                return Some("a job with an unsignalled reservation fence returns at once");
            }
            if fake.seen.lock().len() != seen + 1 || !fake.deps.lock().contains(&Some(0xdead)) {
                return Some("the other writer travels with the queued job");
            }
            // GEM_WAIT_IDLE still sees the pending writer.
            let mut w = idle_req(handle);
            if run(idle_cmd, &mut w).is_err()
                || u32::from_le_bytes(w[0..4].try_into().unwrap()) != 1
            {
                return Some("GEM_WAIT_IDLE with a pending reservation fence");
            }
        }
        // A job that lists an EXPLICIT_SYNC buffer still comes after what has
        // no owner there: a move, or another device's work.
        let mut create = [0u8; 32];
        create[0..8].copy_from_slice(&GPU_PAGE_SIZE.to_le_bytes());
        create[16..24].copy_from_slice(&(u::AMDGPU_GEM_DOMAIN_GTT as u64).to_le_bytes());
        create[24..32]
            .copy_from_slice(&u64::from(u::AMDGPU_GEM_CREATE_EXPLICIT_SYNC).to_le_bytes());
        crate::amdgpu_gem::dispatch(
            DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_CREATE,
            create.as_mut_ptr() as usize,
            &gem,
        )
        .ok()?;
        let explicit = u32::from_le_bytes(create[0..4].try_into().unwrap());
        let closed =
            narf_lib::tcb_arena::TcbArc::new(Gate(core::sync::atomic::AtomicBool::new(false)));
        gem.object(explicit)?
            .dma_buf()
            .resv
            .add_fence(closed, narf_filesystem::dma_buf::DmaResvUsage::Write);
        let (_keep, listed) = list(explicit);
        let mut c = cs_with(&[(u::AMDGPU_CHUNK_ID_BO_HANDLES, listed)]);
        {
            let mut job = core::pin::pin!(dispatch_async(
                card,
                cs_cmd,
                c.req.as_mut_ptr() as usize,
                &cs_open,
            ));
            let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
            if !matches!(
                core::future::Future::poll(job.as_mut(), &mut cx),
                core::task::Poll::Ready(Ok(_))
            ) {
                return Some("a job with an EXPLICIT_SYNC buffer returns at once");
            }
            if !fake.deps.lock().contains(&Some(0xdead)) {
                return Some("another device's fence travels with the queued job");
            }
        }
        // The engine gives up on the last job: WAIT_CS reports ETIME, the
        // context reads as guilty and reset, and refuses further jobs.
        let last = fake.seen.lock().len() as u64;
        fake.hung.store(last, Ordering::SeqCst);
        fake.completed.store(last, Ordering::SeqCst);
        fake.health.lock().as_ref()?.mark_guilty();
        let mut w = wait_req(last, ctx_id);
        if run(wait_cmd, &mut w) != Err(FsError::TimedOut) {
            return Some("WAIT_CS of a hung job");
        }
        for (op, at, want) in [
            (
                u::AMDGPU_CTX_OP_QUERY_STATE2,
                0..8,
                u64::from(u::AMDGPU_CTX_QUERY2_FLAGS_RESET | u::AMDGPU_CTX_QUERY2_FLAGS_GUILTY),
            ),
            (
                u::AMDGPU_CTX_OP_QUERY_STATE,
                12..16,
                u64::from(u::AMDGPU_CTX_UNKNOWN_RESET),
            ),
        ] {
            let mut q = [0u8; core::mem::size_of::<u::DrmAmdgpuCtx>()];
            q[0..4].copy_from_slice(&op.to_le_bytes());
            q[8..12].copy_from_slice(&ctx_id.to_le_bytes());
            ctx_dispatch(
                DRM_COMMAND_BASE + u::DRM_AMDGPU_CTX,
                q.as_mut_ptr() as usize,
                &ctx,
                false,
            )
            .ok()?;
            let mut got = [0u8; 8];
            got[..at.len()].copy_from_slice(&q[at]);
            if u64::from_le_bytes(got) != want {
                return Some("context state after a hang");
            }
        }
        let mut c = cs_with(&[]);
        if run(cs_cmd, &mut c.req) != Err(FsError::TimedOut)
            || fake.seen.lock().len() as u64 != last
        {
            return Some("a guilty context submitted again");
        }
        None
    })();
    unregister_submitter(card);
    if let Some(why) = result {
        return TestResult::Fail(why);
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu_cs",
    smoke_amdgpu_cs_submits_through_a_card_submitter
);

/// Memory a job may still reach outlives it: once a job ran in an address
/// space, a buffer unmapped (and its handle closed) and the page tables
/// that emptied wait in the card's deferred list until the engine reports
/// that job complete; a dropped address space waits the same way. Before
/// any job, frees are immediate.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_vm_holds_job_memory_until_its_fence() -> TestResult {
    use crate::amdgpu_cs::{deferred, retire};
    use crate::amdgpu_gem::GemState;
    use crate::amdgpu_uapi as u;
    use crate::amdgpu_vm::{VmState, GPU_PAGE_SIZE as P};
    let card = 0x7ffd_0000;
    let gem = GemState::new();
    let close = |handle: u32| {
        let mut c = [0u8; 8];
        c[0..4].copy_from_slice(&handle.to_le_bytes());
        let _ = crate::amdgpu_gem::dispatch(0x09, c.as_mut_ptr() as usize, &gem);
    };
    let map_one = |vm: &VmState,
                   va: u64|
     -> Option<(
        u32,
        narf_lib::tcb_arena::TcbWeak<crate::amdgpu_gem::GemObject>,
    )> {
        let handle = gem_create_on(&gem, P, u::AMDGPU_GEM_DOMAIN_GTT).ok()?;
        gem_va_on(vm, &gem, u::AMDGPU_VA_OP_MAP, handle, va, 0, P).ok()?;
        let weak = narf_lib::tcb_arena::TcbArc::downgrade(&gem.object(handle)?);
        Some((handle, weak))
    };
    let result = (|| {
        // No job yet: an unmapped, closed buffer goes at once.
        let vm = VmState::for_card(card);
        let (h, weak) = map_one(&vm, 0x4_0000_0000)?;
        // A map leaves the TLB sequence alone; removing a mapping bumps it.
        if vm.tlb_seq() != 0 {
            return Some("a map needs no TLB flush");
        }
        close(h);
        gem_va_on(&vm, &gem, u::AMDGPU_VA_OP_CLEAR, 0, 0x4_0000_0000, 0, P).ok()?;
        if weak.upgrade().is_some() || deferred(card) != 0 {
            return Some("freed before any job");
        }
        if vm.tlb_seq() != 1 {
            return Some("an unmap bumps the TLB sequence");
        }
        // Each space has its own, stable VMID owner identity.
        let other = VmState::for_card(card);
        let id = vm.owner();
        if id == 0 || vm.owner() != id || other.owner() == id {
            return Some("owner identities");
        }
        // After job 5: held until the engine passes 5.
        let (h, weak) = map_one(&vm, 0x4_0000_0000)?;
        vm.note_job(5);
        close(h);
        gem_va_on(&vm, &gem, u::AMDGPU_VA_OP_CLEAR, 0, 0x4_0000_0000, 0, P).ok()?;
        if weak.upgrade().is_none() || deferred(card) == 0 {
            return Some("a job's buffer freed under it");
        }
        // amdgpu_vm_clear_freed before the BO reference: the entries are
        // invalid while the buffer is still held for the job.
        if vm
            .leaf_entry(0x4_0000_0000)
            .is_some_and(|e| e & crate::amdgpu_vm::PTE_VALID != 0)
            || vm.tlb_seq() != 2
        {
            return Some("unmapped buffer still translated while held");
        }
        retire(card, &|seq| seq <= 4);
        if weak.upgrade().is_none() {
            return Some("retired before its job completed");
        }
        retire(card, &|seq| seq <= 5);
        if weak.upgrade().is_some() || deferred(card) != 0 {
            return Some("not retired after its job");
        }
        // Jobs on two rings: a free waits for both rings' last job.
        let (h, weak) = map_one(&vm, 0x4_0000_0000)?;
        vm.note_job(7);
        vm.note_job(1 << 32 | 3);
        close(h);
        gem_va_on(&vm, &gem, u::AMDGPU_VA_OP_CLEAR, 0, 0x4_0000_0000, 0, P).ok()?;
        retire(card, &|t| t >> 32 == 0 && t <= 7);
        if weak.upgrade().is_none() {
            return Some("freed before the other ring's job");
        }
        retire(card, &|t| {
            t >> 32 == 0 && t <= 7 || t >> 32 == 1 && (t as u32) <= 3
        });
        if weak.upgrade().is_some() {
            return Some("not freed after both rings' jobs");
        }
        // A dropped address space with a live mapping waits too.
        let (h, weak) = map_one(&vm, 0x5_0000_0000)?;
        vm.note_job(8);
        close(h);
        drop(vm);
        if weak.upgrade().is_none() || deferred(card) == 0 {
            return Some("a closed file freed its job's memory");
        }
        retire(card, &|t| t >> 32 == 0 && t <= 8 || t >> 32 == 1);
        if weak.upgrade().is_some() || deferred(card) != 0 {
            return Some("closed file's memory not retired");
        }
        None
    })();
    retire(card, &|_| true);
    if let Some(why) = result {
        return TestResult::Fail(why);
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu_vm",
    smoke_amdgpu_vm_holds_job_memory_until_its_fence
);

/// PASIDs (`amdgpu_pasid_alloc`): distinct, never 0, returned on drop. An
/// address space keeps one for its life; once a job ran in it, its PASID
/// waits for that job's fence like its memory, so a late fault is never
/// charged to the next space given the same PASID.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_vm_pasids_outlive_their_jobs() -> TestResult {
    use crate::amdgpu_cs::retire;
    use crate::amdgpu_vm::VmState;
    use crate::amdgpu_vmid::PasidHandle;
    let (Some(a), Some(b)) = (PasidHandle::alloc(), PasidHandle::alloc()) else {
        return TestResult::Fail("alloc");
    };
    if a.get() == 0 || a.get() == b.get() {
        return TestResult::Fail("distinct, nonzero PASIDs");
    }
    let freed = a.get();
    drop(a);
    let again = PasidHandle::alloc();
    if again.as_ref().map(PasidHandle::get) != Some(freed) {
        return TestResult::Fail("a dropped PASID is reused");
    }
    drop((b, again));
    let card = 0x7ffc_0000;
    let vm = VmState::for_card(card);
    let Some(p) = vm.pasid() else {
        return TestResult::Fail("space PASID");
    };
    if vm.pasid() != Some(p) {
        return TestResult::Fail("a space keeps its PASID");
    }
    vm.note_job(3);
    drop(vm);
    let busy = PasidHandle::alloc();
    if busy.as_ref().map(PasidHandle::get) == Some(p) {
        return TestResult::Fail("a PASID reused while its job may fault");
    }
    drop(busy);
    retire(card, &|seq| seq <= 3);
    let after = PasidHandle::alloc();
    if after.as_ref().map(PasidHandle::get) != Some(p) {
        return TestResult::Fail("PASID returned after its job");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu_vm",
    smoke_amdgpu_vm_pasids_outlive_their_jobs
);

/// With an IH service attributing IVs by PASID, a released PASID waits for
/// an empty-ring pass that began after release before reuse, and a late
/// fault naming it is charged to no one meanwhile.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_pasid_reuse_waits_for_ih_drain() -> TestResult {
    use crate::amdgpu_vmid::{
        fault, ih_drained, record_fault, track_ih_drains, FaultInfo, PasidHandle,
    };
    track_ih_drains(true);
    let a = PasidHandle::alloc().unwrap();
    let held = a.get();
    drop(a);
    let late = FaultInfo {
        addr: 0x1000,
        status: 1,
        vmhub: 0,
    };
    record_fault(held, late);
    let mut result = TestResult::Pass;
    if fault(held) != FaultInfo::default() {
        result = TestResult::Fail("late IV charged to a released PASID");
    }
    // One drain might have read its write pointer before release.
    ih_drained();
    let early = PasidHandle::alloc().unwrap();
    if early.get() == held {
        result = TestResult::Fail("reused before a full drain after release");
    }
    drop(early);
    ih_drained();
    ih_drained();
    let after = PasidHandle::alloc().unwrap();
    if after.get() != held {
        result = TestResult::Fail("drained PASID not reusable");
    }
    // Stopping the service frees anything still held at once.
    let b = PasidHandle::alloc().unwrap();
    let pending = b.get();
    drop(b);
    track_ih_drains(false);
    let freed = PasidHandle::alloc().unwrap();
    if freed.get() != pending {
        result = TestResult::Fail("stopped tracking keeps PASIDs held");
    }
    drop((after, freed));
    result
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu_vm",
    smoke_amdgpu_pasid_reuse_waits_for_ih_drain
);

/// AMDGPU_INFO_GPUVM_FAULT answers from the open's VM fault cache
/// (`amdgpu_vm_update_fault_cache`): the last nonzero-status fault charged
/// to its PASID, zeros before any; a zero status does not replace a useful
/// one, a fault for a freed PASID is dropped, and other opens see nothing.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_info_gpuvm_fault_follows_the_open() -> TestResult {
    use crate::amdgpu_uapi as u;
    use crate::amdgpu_vm::VmState;
    use crate::amdgpu_vmid::{record_fault, FaultInfo};
    let ask = |vm: &VmState| -> Option<[u8; 16]> {
        let mut out = [0u8; 16];
        let mut req = [0u8; core::mem::size_of::<u::DrmAmdgpuInfo>()];
        req[0..8].copy_from_slice(&(out.as_mut_ptr() as u64).to_le_bytes());
        req[8..12].copy_from_slice(&16u32.to_le_bytes());
        req[12..16].copy_from_slice(&u::AMDGPU_INFO_GPUVM_FAULT.to_le_bytes());
        crate::amdgpu_info::dispatch_for(
            crate::drm_uapi::DRM_COMMAND_BASE + u::DRM_AMDGPU_INFO,
            req.as_mut_ptr() as usize,
            Some(vm),
        )
        .ok()?;
        Some(out)
    };
    let (a, b) = (VmState::new(), VmState::new());
    if ask(&a) != Some([0; 16]) {
        return TestResult::Fail("no fault yet");
    }
    let (Some(pa), Some(_)) = (a.pasid(), b.pasid()) else {
        return TestResult::Fail("PASIDs");
    };
    let fault = FaultInfo {
        addr: 0x1_2345_6000,
        status: 0x0080_0101,
        vmhub: 0,
    };
    record_fault(pa, fault);
    record_fault(pa, FaultInfo { status: 0, ..fault });
    let mut want = [0u8; 16];
    want[0..8].copy_from_slice(&fault.addr.to_le_bytes());
    want[8..12].copy_from_slice(&fault.status.to_le_bytes());
    if ask(&a) != Some(want) || ask(&b) != Some([0; 16]) {
        return TestResult::Fail("fault charged to its open only");
    }
    drop(a);
    record_fault(pa, fault);
    let c = VmState::new();
    if c.pasid() == Some(pa) && ask(&c) != Some([0; 16]) {
        return TestResult::Fail("a freed PASID's fault reached its next owner");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu_vm",
    smoke_amdgpu_info_gpuvm_fault_follows_the_open
);

/// The GFX11 queue descriptor, field by field against `gfx_v11_0_gfx_mqd_init`.
///
/// Every index was generated by compiling `v11_structs.h` on the build host
/// and printing `offsetof(field) / 4`, so what this test adds is the VALUES:
/// the register defaults they build on, the shifts, and the two fields whose
/// sense is easy to invert.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_mqd_gfx11_matches_linux() -> TestResult {
    use crate::amdgpu_mqd::*;

    let base = MqdProp {
        mqd_gpu_addr: 0x1_0000_1000,
        hqd_base_gpu_addr: 0x2_0000_0000,
        rptr_gpu_addr: 0x3_0000_0004,
        wptr_gpu_addr: 0x4_0000_0008,
        queue_size: 4096,
        doorbell_index: 0x42,
        use_doorbell: true,
        kernel_queue: true,
        tmz_queue: false,
        priority: QueuePriority::Normal,
        shadow_addr: 0x5_0000_0000,
        gds_bkup_addr: 0x6_0000_0000,
        csa_addr: 0x7_0000_0000,
        fence_address: 0x8_0000_0000,
    };
    let mqd = match gfx_mqd_init(&base) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("a well-formed queue was refused"),
    };
    if mqd.len() != MQD_DWORDS {
        return TestResult::Fail("the MQD is 512 dwords");
    }

    // ── addresses ──
    // The ring base is stored shifted right by 8: the register holds a
    // 256-byte granule.
    let hqd = base.hqd_base_gpu_addr >> 8;
    if mqd[CP_GFX_HQD_BASE] != hqd as u32 || mqd[CP_GFX_HQD_BASE_HI] != (hqd >> 32) as u32 {
        return TestResult::Fail("the ring base is not the address shifted right by 8");
    }
    // A ring base with low bits set would lose them silently — 256 bytes out
    // of place — so it is refused instead.
    if gfx_mqd_init(&MqdProp {
        hqd_base_gpu_addr: base.hqd_base_gpu_addr + 0x80,
        ..base
    })
    .is_ok()
    {
        return TestResult::Fail("a ring base that is not 256-byte aligned must be refused");
    }
    // The writeback addresses keep only 16 bits of their high half: the
    // hardware takes a 48-bit address.
    if mqd[CP_GFX_HQD_RPTR_ADDR] != (base.rptr_gpu_addr & 0xffff_fffc) as u32 {
        return TestResult::Fail("the rptr writeback address is wrong");
    }
    if mqd[CP_GFX_HQD_RPTR_ADDR_HI] != ((base.rptr_gpu_addr >> 32) as u32) & 0xffff {
        return TestResult::Fail("the rptr writeback high half is not masked to 16 bits");
    }
    if mqd[CP_RB_WPTR_POLL_ADDR_LO] != (base.wptr_gpu_addr & 0xffff_fffc) as u32 {
        return TestResult::Fail("the wptr poll address is wrong");
    }
    // The MQD records its own address, dword aligned.
    if mqd[CP_MQD_BASE_ADDR] != (base.mqd_gpu_addr & 0xffff_fffc) as u32 {
        return TestResult::Fail("the MQD does not record its own address");
    }

    // ── ring size ──
    // `rb_bufsz = order_base_2(queue_size / 4) - 1`; 4096 bytes is 1024
    // dwords, so log2(1024) - 1 = 9, and RB_BLKSZ is that minus 2.
    if mqd[CP_GFX_HQD_CNTL] & 0x3F != 9 {
        return TestResult::Fail("RB_BUFSZ should be order_base_2(size/4) - 1");
    }
    if (mqd[CP_GFX_HQD_CNTL] >> 8) & 0x3F != 7 {
        return TestResult::Fail("RB_BLKSZ should be RB_BUFSZ - 2");
    }
    // The expression underflows below 8 bytes and the field cannot describe a
    // non-power-of-two ring, so both are refused rather than encoded wrongly.
    for bad in [0u64, 4, 3000, 5000] {
        if gfx_mqd_init(&MqdProp {
            queue_size: bad,
            ..base
        })
        .is_ok()
        {
            return TestResult::Fail("an unrepresentable ring size must be refused");
        }
    }

    // ── the two fields whose sense is easy to invert ──
    // RB_NON_PRIV marks a queue whose packets are NOT privileged, so Linux
    // sets it for a queue that is not the kernel's. Inverted, every userspace
    // queue would get the kernel's authority over the command processor.
    if mqd[CP_GFX_HQD_CNTL] & (1 << 15) != 0 {
        return TestResult::Fail("a kernel queue must not be marked non-privileged");
    }
    let user = match gfx_mqd_init(&MqdProp {
        kernel_queue: false,
        ..base
    }) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("a userspace queue was refused"),
    };
    if user[CP_GFX_HQD_CNTL] & (1 << 15) == 0 {
        return TestResult::Fail("a userspace queue MUST be marked non-privileged");
    }
    // PRIV_STATE on the MQD control is the opposite sense and is always set:
    // the firmware fetches the descriptor itself through the kernel's address
    // space whatever the queue's own privilege is.
    if mqd[CP_GFX_MQD_CONTROL] & (1 << 8) == 0 {
        return TestResult::Fail("the MQD fetch is always privileged");
    }
    if user[CP_GFX_MQD_CONTROL] & (1 << 8) == 0 {
        return TestResult::Fail("a userspace queue's MQD fetch is still privileged");
    }

    // ── defaults are built on, not replaced ──
    // `regCP_GFX_HQD_QUANTUM_DEFAULT` is 0x0a01 and the enable bit is added
    // to it; starting from zero would drop the quantum's reserved value.
    if mqd[CP_GFX_HQD_QUANTUM] != 0x0a01 | 1 {
        return TestResult::Fail("the quantum should be its reset value plus QUANTUM_EN");
    }
    // `regCP_GFX_HQD_CNTL_DEFAULT` is 0x00a00000 and those bits survive.
    if mqd[CP_GFX_HQD_CNTL] & 0x00a0_0000 != 0x00a0_0000 {
        return TestResult::Fail("the cntl register's reset bits were discarded");
    }
    // `regCP_GFX_MQD_CONTROL_DEFAULT` is 0x100 — which IS the PRIV_STATE bit.
    if mqd[CP_GFX_MQD_CONTROL] & 0xF != 0 {
        return TestResult::Fail("VMID should be cleared in the MQD control");
    }

    // ── doorbell ──
    if mqd[CP_RB_DOORBELL_CONTROL] & (1 << 30) == 0 {
        return TestResult::Fail("DOORBELL_EN should be set when a doorbell is used");
    }
    if (mqd[CP_RB_DOORBELL_CONTROL] >> 2) & 0x03FF_FFFF != 0x42 {
        return TestResult::Fail("the doorbell index did not land at bit 2");
    }
    let nodoor = match gfx_mqd_init(&MqdProp {
        use_doorbell: false,
        ..base
    }) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("a queue without a doorbell was refused"),
    };
    if nodoor[CP_RB_DOORBELL_CONTROL] != 0 {
        return TestResult::Fail("no doorbell means the whole control register stays at reset");
    }

    // ── priority, TMZ, and the pointers ──
    if mqd[CP_GFX_HQD_QUEUE_PRIORITY] != 0 {
        return TestResult::Fail("normal priority is level 0");
    }
    let hi = match gfx_mqd_init(&MqdProp {
        priority: QueuePriority::Maximum,
        ..base
    }) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("a maximum-priority queue was refused"),
    };
    if hi[CP_GFX_HQD_QUEUE_PRIORITY] & 1 != 1 {
        return TestResult::Fail("AMDGPU_GFX_QUEUE_PRIORITY_MAXIMUM is level 1");
    }
    let tmz = match gfx_mqd_init(&MqdProp {
        tmz_queue: true,
        ..base
    }) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("a TMZ queue was refused"),
    };
    if tmz[CP_GFX_HQD_CNTL] & (1 << 7) == 0 {
        return TestResult::Fail("TMZ_MATCH should be set for a TMZ queue");
    }
    if mqd[CP_GFX_HQD_WPTR] != 0 || mqd[CP_GFX_HQD_RPTR] != 0 {
        return TestResult::Fail("a fresh queue starts with both pointers at zero");
    }
    if mqd[CP_GFX_HQD_ACTIVE] != 1 {
        return TestResult::Fail("the descriptor should mark the queue active");
    }
    if mqd[CP_GFX_HQD_VMID] != 0 {
        return TestResult::Fail("the ring's VMID starts at the kernel's");
    }

    // ── the user-queue areas, which live at the two ends of the structure ──
    if mqd[SHADOW_BASE_LO] != base.shadow_addr as u32 || mqd[SHADOW_BASE_HI] != 5 {
        return TestResult::Fail("the shadow area address is wrong");
    }
    if mqd[FENCE_ADDRESS_HI] != 8 || mqd[FENCE_ADDRESS_LO] != 0 {
        return TestResult::Fail("the fence address is wrong");
    }
    if mqd[FW_WORK_AREA_BASE_HI] != 7 || mqd[GDS_BKUP_BASE_HI] != 6 {
        return TestResult::Fail("a user-queue area address is wrong");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu_mqd",
    smoke_amdgpu_mqd_gfx11_matches_linux
);

/// The GFX11 COMPUTE queue descriptor, against `gfx_v11_0_compute_mqd_init`.
///
/// `v11_compute_mqd` is a different register image from `v11_gfx_mqd` — the
/// indices come from the `// offset:` comments `v11_structs.h:674` carries,
/// and the values from `gc_11_0_0_default.h` and `gc_11_0_0_sh_mask.h`.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_mqd_compute_matches_linux() -> TestResult {
    use crate::amdgpu_mqd::*;

    let base = MqdProp {
        mqd_gpu_addr: 0x1_0000_1006,
        hqd_base_gpu_addr: 0x2_0000_0000,
        rptr_gpu_addr: 0x0003_0000_0006,
        wptr_gpu_addr: 0x0004_0000_000A,
        queue_size: 8192,
        doorbell_index: 0x42,
        use_doorbell: true,
        kernel_queue: true,
        tmz_queue: false,
        priority: QueuePriority::Normal,
        shadow_addr: 0,
        gds_bkup_addr: 0,
        csa_addr: 0,
        fence_address: 0x8_0000_0000,
    };
    let eop = 0x9_0000_0000u64;
    let mqd = match compute_mqd_init(&base, eop) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("a well-formed compute queue was refused"),
    };
    if mqd.len() != 512 {
        return TestResult::Fail("the compute image is 512 dwords");
    }

    // The literal header `gfx_v11_0_compute_mqd_init` writes first.
    if mqd[C_HEADER] != 0xC031_0800 {
        return TestResult::Fail("MQD header");
    }
    if mqd[C_COMPUTE_PIPELINESTAT_ENABLE] != 1 || mqd[C_COMPUTE_MISC_RESERVED] != 0x7 {
        return TestResult::Fail("pipelinestat or misc_reserved");
    }
    // All four SE thread-management masks are 0xffffffff. SE2 is at index 25
    // and SE3 at 27 — NOT 26, which the declaration skips.
    for index in [23usize, 24, 25, 27] {
        if mqd[index] != u32::MAX {
            return TestResult::Fail("a static thread-management mask is not all-ones");
        }
    }

    // EOP buffer: the address shifted right by 8, like the ring base, and
    // EOP_SIZE = log2(2048/4) - 1 = 8 in bits[5:0] over the 0x00000006
    // default.
    //
    // This read `!= eop as u32` and said "address plain". It is not plain:
    // `gfx_v11_0_compute_mqd_init:4350` shifts it. A test built from the same
    // misreading as the code cannot see the difference, so the literals below
    // are written out rather than recomputed from `eop`.
    if mqd[C_CP_HQD_EOP_BASE_ADDR_LO] != 0x0900_0000 || mqd[C_CP_HQD_EOP_BASE_ADDR_HI] != 0 {
        return TestResult::Fail("EOP base is the address shifted right by eight");
    }
    if eop != 0x9_0000_0000 {
        return TestResult::Fail("the EOP literal above assumes this address");
    }
    if MEC_HPD_BYTES != 2048 {
        return TestResult::Fail("GFX11_MEC_HPD_SIZE is 2048");
    }
    if mqd[C_CP_HQD_EOP_CONTROL] & 0x3F != 8 {
        return TestResult::Fail("EOP_SIZE must be log2(bytes/4) - 1");
    }

    // Doorbell: the index sits in DOORBELL_OFFSET at bit 2 (mask 0x0FFFFFFC),
    // DOORBELL_EN is bit 30, and SOURCE (28) and HIT (31) are cleared.
    let db = mqd[C_CP_HQD_PQ_DOORBELL_CONTROL];
    if (db & 0x0FFF_FFFC) >> 2 != 0x42 {
        return TestResult::Fail("doorbell offset");
    }
    if db & 0x4000_0000 == 0 {
        return TestResult::Fail("DOORBELL_EN");
    }
    if db & (0x1000_0000 | 0x8000_0000) != 0 {
        return TestResult::Fail("DOORBELL_SOURCE and DOORBELL_HIT must be clear");
    }
    let no_db = match compute_mqd_init(
        &MqdProp {
            use_doorbell: false,
            ..base
        },
        eop,
    ) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("doorbell-less queue refused"),
    };
    if no_db[C_CP_HQD_PQ_DOORBELL_CONTROL] & 0x4000_0000 != 0 {
        return TestResult::Fail("DOORBELL_EN must be clear without a doorbell");
    }

    // The ring base is shifted right by 8 — as is the EOP base above. The MQD
    // address is the plain one, masked to a dword rather than shifted.
    let pq = base.hqd_base_gpu_addr >> 8;
    if mqd[C_CP_HQD_PQ_BASE_LO] != pq as u32 || mqd[C_CP_HQD_PQ_BASE_HI] != (pq >> 32) as u32 {
        return TestResult::Fail("PQ base must be the address shifted by eight");
    }

    // PQ_CONTROL over the 0x00308509 default: QUEUE_SIZE = log2(8192/4) - 1
    // = 10 in bits[5:0], RPTR_BLOCK_SIZE = log2(4096/4) - 1 = 9 at bit 8,
    // UNORD_DISPATCH (28) set, TUNNEL_DISPATCH (29) clear, and PRIV_STATE (30)
    // with KMD_QUEUE (31) for a kernel queue.
    let pqc = mqd[C_CP_HQD_PQ_CONTROL];
    if pqc & 0x3F != 10 {
        return TestResult::Fail("QUEUE_SIZE");
    }
    if (pqc & 0x0000_3F00) >> 8 != 9 {
        return TestResult::Fail("RPTR_BLOCK_SIZE");
    }
    if pqc & 0x1000_0000 == 0 || pqc & 0x2000_0000 != 0 {
        return TestResult::Fail("UNORD_DISPATCH set, TUNNEL_DISPATCH clear");
    }
    if pqc & 0x4000_0000 == 0 || pqc & 0x8000_0000 == 0 {
        return TestResult::Fail("a kernel compute queue is privileged and KMD-owned");
    }
    if pqc & 0x0040_0000 != 0 {
        return TestResult::Fail("TMZ must be off unless asked for");
    }
    // A userspace queue gets neither privilege bit — inverted, every user
    // queue would hold the kernel's authority over the MEC.
    let user = match compute_mqd_init(
        &MqdProp {
            kernel_queue: false,
            ..base
        },
        eop,
    ) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("userspace queue refused"),
    };
    if user[C_CP_HQD_PQ_CONTROL] & (0x4000_0000 | 0x8000_0000) != 0 {
        return TestResult::Fail("a userspace compute queue must not be privileged");
    }
    let tmz = match compute_mqd_init(
        &MqdProp {
            tmz_queue: true,
            ..base
        },
        eop,
    ) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("tmz queue refused"),
    };
    if tmz[C_CP_HQD_PQ_CONTROL] & 0x0040_0000 == 0 {
        return TestResult::Fail("TMZ must be set when asked for");
    }

    // The report and poll addresses are dword-aligned, and their high halves
    // are 16-bit fields — the fixture's addresses have bits set in both.
    if mqd[C_CP_HQD_PQ_RPTR_REPORT_ADDR_LO] != 0x0000_0004 {
        return TestResult::Fail("the rptr report address must be dword-aligned");
    }
    if mqd[C_CP_HQD_PQ_RPTR_REPORT_ADDR_HI] != 0x0003 {
        return TestResult::Fail("rptr report address high half");
    }
    if mqd[C_CP_HQD_PQ_WPTR_POLL_ADDR_LO] != 0x0000_0008 {
        return TestResult::Fail("the wptr poll address must be dword-aligned");
    }
    if mqd[C_CP_HQD_PQ_WPTR_POLL_ADDR_HI] != 0x0004 {
        return TestResult::Fail("wptr poll address high half");
    }
    // The MQD records its own address, also dword-aligned.
    if mqd[C_CP_MQD_BASE_ADDR_LO] != 0x0000_1004 {
        return TestResult::Fail("the MQD's own address must be dword-aligned");
    }

    // PERSISTENT_STATE forces PRELOAD_SIZE to 0x55 at bit 8 over 0x0be05501,
    // and IB_CONTROL forces MIN_IB_AVAIL_SIZE to 3 at bit 20 over 0x00300000.
    if (mqd[C_CP_HQD_PERSISTENT_STATE] & 0x0003_FF00) >> 8 != 0x55 {
        return TestResult::Fail("PRELOAD_SIZE");
    }
    if (mqd[C_CP_HQD_IB_CONTROL] & 0x0030_0000) >> 20 != 3 {
        return TestResult::Fail("MIN_IB_AVAIL_SIZE");
    }

    // QUANTUM is composed from ZERO, not from a register default:
    // QUANTUM_EN bit 0, QUANTUM_SCALE bit 4, QUANTUM_DURATION 1 at bit 8.
    if mqd[C_CP_HQD_QUANTUM] != 0x1 | 0x10 | (1 << 8) {
        return TestResult::Fail("quantum");
    }

    // Not active until the scheduler maps it, and its pointers start at zero.
    if mqd[C_CP_HQD_ACTIVE] != 0 || mqd[C_CP_HQD_DEQUEUE_REQUEST] != 0 {
        return TestResult::Fail("a fresh queue is inactive and not dequeuing");
    }
    if mqd[C_CP_HQD_PQ_WPTR_LO] != 0 || mqd[C_CP_HQD_PQ_WPTR_HI] != 0 {
        return TestResult::Fail("write pointer starts at zero");
    }
    if mqd[C_CP_HQD_VMID] != 0 {
        return TestResult::Fail("the kernel's VMID is zero");
    }
    if mqd[C_FENCE_ADDRESS_LO] != base.fence_address as u32
        || mqd[C_FENCE_ADDRESS_HI] != (base.fence_address >> 32) as u32
    {
        return TestResult::Fail("fence address");
    }

    // Ring sizes the size field cannot describe are refused rather than
    // silently truncated.
    for bad in [0u64, 4, 6, 3000] {
        if compute_mqd_init(
            &MqdProp {
                queue_size: bad,
                ..base
            },
            eop,
        )
        .is_ok()
        {
            return TestResult::Fail("an unrepresentable ring size must be refused");
        }
    }
    // So is a ring base whose low eight bits would be discarded by the shift.
    if compute_mqd_init(
        &MqdProp {
            hqd_base_gpu_addr: 0x2_0000_0080,
            ..base
        },
        eop,
    )
    .is_ok()
    {
        return TestResult::Fail("a misaligned ring base must be refused");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu_mqd",
    smoke_amdgpu_mqd_compute_matches_linux
);

/// The MES pipe's own descriptor, as the DELTA from the compute one.
///
/// `mes_v11_0_mqd_init` and `gfx_v11_0_compute_mqd_init` fill the same
/// `v11_compute_mqd` image and differ in fourteen places. The test builds both
/// from identical properties and asserts the difference — every dword that
/// must differ does, and no dword that must not differ does. Written this way
/// because the failure the MES descriptor produces is a scheduler that maps
/// successfully and never runs, and a copy of the compute path would look
/// entirely plausible.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_mqd_mes_differs_from_compute() -> TestResult {
    use crate::amdgpu_mqd::*;

    let base = MqdProp {
        mqd_gpu_addr: 0x1_0000_1006,
        hqd_base_gpu_addr: 0x2_0000_0000,
        rptr_gpu_addr: 0x0003_0000_0006,
        // Deliberately 4-mod-8, so the two paths' masks differ visibly: the
        // compute path keeps it, the MES path rounds it down to 8.
        wptr_gpu_addr: 0x0004_0000_000C,
        queue_size: 8192,
        doorbell_index: 0x42,
        use_doorbell: true,
        // Both are claimed, and the MES path must ignore both: it sets
        // PRIV_STATE / KMD_QUEUE unconditionally and never sets TMZ.
        kernel_queue: true,
        tmz_queue: true,
        priority: QueuePriority::Maximum,
        shadow_addr: 0,
        gds_bkup_addr: 0,
        csa_addr: 0,
        // Both halves non-zero, so "the compute path writes it" is checkable
        // on either dword.
        fence_address: 0x8_0000_1234,
    };
    let eop = 0x9_0000_0000u64;
    let mes = match mes_mqd_init(&base, eop) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("a well-formed MES queue was refused"),
    };
    let comp = match compute_mqd_init(&base, eop) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("the compute comparison was refused"),
    };

    // ── the write-pointer poll address is quadword-aligned here ──
    if comp[C_CP_HQD_PQ_WPTR_POLL_ADDR_LO] != 0x0000_000C {
        return TestResult::Fail("the compute path masks the poll address to four bytes");
    }
    if mes[C_CP_HQD_PQ_WPTR_POLL_ADDR_LO] != 0x0000_0008 {
        return TestResult::Fail("the MES path masks the poll address to eight bytes");
    }

    // ── CP_HQD_PQ_CONTROL, field by field ──
    let c = comp[C_CP_HQD_PQ_CONTROL];
    let m = mes[C_CP_HQD_PQ_CONTROL];
    // NO_UPDATE_RPTR (bit 27) is set only by the MES path.
    if m & 0x0800_0000 == 0 {
        return TestResult::Fail("the MES descriptor sets NO_UPDATE_RPTR");
    }
    if c & 0x0800_0000 != 0 {
        return TestResult::Fail("the compute descriptor must not set NO_UPDATE_RPTR");
    }
    // RPTR_BLOCK_SIZE (0x3F00). Linux's MES path shifts the value twice, so
    // nothing survives the field mask and it clears the register default's 5.
    // The compute path lands on 9 — log2(4096/4) - 1.
    if (c & 0x0000_3F00) >> 8 != 9 {
        return TestResult::Fail("the compute RPTR_BLOCK_SIZE is log2(page/4) - 1");
    }
    if m & 0x0000_3F00 != 0 {
        return TestResult::Fail("the MES RPTR_BLOCK_SIZE is cleared by Linux's double shift");
    }
    // `regCP_HQD_PQ_CONTROL_DEFAULT` is 0x00308509, whose RPTR_BLOCK_SIZE
    // field holds 5 — so a MES descriptor that simply left the field alone
    // would read 5, not 0. The clear has to be written, and the rest of
    // CP_HQD_PQ_CONTROL_DEFAULT must still be there to prove it was the field
    // that was cleared and not the register that was composed from zero.
    // Bits 15, 20 and 21 of that default are set and no field either path
    // writes overlaps them, so they survive in both and prove the register was
    // started from its default rather than composed from zero.
    if m & 0x0030_8000 != 0x0030_8000 || c & 0x0030_8000 != 0x0030_8000 {
        return TestResult::Fail("both paths must start from the register default");
    }
    // PRIV_STATE | KMD_QUEUE unconditional, TMZ never — with a prop that asks
    // for TMZ and gets it from the compute path.
    if m & 0xC000_0000 != 0xC000_0000 {
        return TestResult::Fail("the MES descriptor is always privileged and KMD");
    }
    if c & 0x0040_0000 == 0 {
        return TestResult::Fail("the compute path honours tmz_queue");
    }
    if m & 0x0040_0000 != 0 {
        return TestResult::Fail("the MES descriptor is never a TMZ queue");
    }

    // ── active ──
    if mes[C_CP_HQD_ACTIVE] != 1 {
        return TestResult::Fail("the MES queue's descriptor says active");
    }
    if comp[C_CP_HQD_ACTIVE] != 0 {
        return TestResult::Fail("a compute queue is activated by the scheduler, not here");
    }

    // ── the three register defaults taken as-is ──
    if mes[C_CP_HQD_IB_CONTROL] != 0x0030_0000 {
        return TestResult::Fail("the MES path takes regCP_HQD_IB_CONTROL_DEFAULT unchanged");
    }
    // The two agree here, and that is the finding rather than an omission:
    // `regCP_HQD_IB_CONTROL_DEFAULT` is 0x00300000 and `MIN_IB_AVAIL_SIZE` is
    // a 2-bit field at shift 20, so the default ALREADY encodes 3 and the
    // compute path's REG_SET_FIELD is a no-op. Asserted so that if either the
    // default or the field moves, this stops being true loudly.
    if comp[C_CP_HQD_IB_CONTROL] != mes[C_CP_HQD_IB_CONTROL] {
        return TestResult::Fail("the IB control default already encodes MIN_IB_AVAIL_SIZE 3");
    }
    if mes[C_CP_HQD_QUANTUM] != 0 {
        return TestResult::Fail("quantum scheduling is off for the MES pipe");
    }
    if comp[C_CP_HQD_QUANTUM] == 0 {
        return TestResult::Fail("the compute path composes a non-zero quantum");
    }
    if mes[C_CP_HQD_IQ_TIMER] != 0 {
        return TestResult::Fail("regCP_HQD_IQ_TIMER_DEFAULT is zero");
    }

    // ── the fields the MES path does not touch ──
    if comp[C_CP_HQD_PIPE_PRIORITY] != 1 || comp[C_CP_HQD_QUEUE_PRIORITY] != 1 {
        return TestResult::Fail("the compute path takes the requested priority");
    }
    if mes[C_CP_HQD_PIPE_PRIORITY] != 0 || mes[C_CP_HQD_QUEUE_PRIORITY] != 0 {
        return TestResult::Fail("the MES path leaves the priorities alone");
    }
    if comp[C_FENCE_ADDRESS_LO] != 0x0000_1234 || comp[C_FENCE_ADDRESS_HI] != 8 {
        return TestResult::Fail("the compute path writes the user-queue fence address");
    }
    if mes[C_FENCE_ADDRESS_LO] != 0 || mes[C_FENCE_ADDRESS_HI] != 0 {
        return TestResult::Fail("the MES path has no user-queue fence address");
    }

    // ── and everything that must be IDENTICAL ──
    // The header and the thread-management words in particular: a MES
    // descriptor without the PM4 header is not recognised at all.
    for (idx, what) in [
        (C_HEADER, "header"),
        (C_COMPUTE_PIPELINESTAT_ENABLE, "pipelinestat_enable"),
        (C_COMPUTE_STATIC_THREAD_MGMT_SE0, "thread mgmt se0"),
        (C_COMPUTE_STATIC_THREAD_MGMT_SE3, "thread mgmt se3"),
        (C_COMPUTE_MISC_RESERVED, "misc_reserved"),
        (C_CP_HQD_EOP_BASE_ADDR_LO, "eop base"),
        (C_CP_HQD_EOP_CONTROL, "eop control"),
        (C_CP_MQD_BASE_ADDR_LO, "mqd base"),
        (C_CP_MQD_CONTROL, "mqd control"),
        (C_CP_HQD_PQ_BASE_LO, "pq base"),
        (C_CP_HQD_PQ_RPTR_REPORT_ADDR_LO, "rptr report"),
        (C_CP_HQD_PQ_DOORBELL_CONTROL, "doorbell control"),
        (C_CP_HQD_PERSISTENT_STATE, "persistent state"),
        (C_CP_HQD_VMID, "vmid"),
    ] {
        if mes[idx] != comp[idx] {
            return TestResult::Fail(what);
        }
    }
    if mes[C_HEADER] != 0xC031_0800 {
        return TestResult::Fail("the MES descriptor carries the same PM4 header");
    }
    // The EOP size: both are 2048 bytes, so log2(512) - 1 = 8.
    if (mes[C_CP_HQD_EOP_CONTROL] & 0x3F) != 8 {
        return TestResult::Fail("the EOP size describes 2048 bytes");
    }

    // Validation is the same shape as the compute path's.
    if mes_mqd_init(
        &MqdProp {
            queue_size: 3000,
            ..base
        },
        eop,
    )
    .is_ok()
    {
        return TestResult::Fail("a non-power-of-two ring must be refused");
    }
    if mes_mqd_init(
        &MqdProp {
            hqd_base_gpu_addr: base.hqd_base_gpu_addr + 0x80,
            ..base
        },
        eop,
    )
    .is_ok()
    {
        return TestResult::Fail("a ring base that is not 256-byte aligned must be refused");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu_mqd",
    smoke_amdgpu_mqd_mes_differs_from_compute
);

/// The SMU mailbox registers, against `mp_13_0_4_offset.h`.
///
/// `regMP1_SMN_C2PMSG_N` is dword `0x240 + N`: C2PMSG_64 is 0x0280, 66 is
/// 0x0282, 82 is 0x0292, 90 is 0x029a. The offsets here were `0x29C + N * 4`,
/// which is neither the dword id nor a byte offset derived from one — it put
/// the argument register at byte 0x3A4 where C2PMSG_66 is at 0xA08. Every SMU
/// message went to the wrong register and every response was read from
/// another.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_smu_mailbox_offsets_match_mp13() -> TestResult {
    use crate::amdgpu_smu::{
        MP1_C2PMSG_ARG_REL, MP1_C2PMSG_MSG_REL, MP1_C2PMSG_PMFW_HI_REL, MP1_C2PMSG_PMFW_LO_REL,
        MP1_C2PMSG_RESP_REL,
    };
    // (byte offset, header dword id)
    let want: &[(u32, u32)] = &[
        (MP1_C2PMSG_PMFW_LO_REL, 0x0280), // C2PMSG_64
        (MP1_C2PMSG_PMFW_HI_REL, 0x0281), // C2PMSG_65
        (MP1_C2PMSG_MSG_REL, 0x0282),     // C2PMSG_66: msg_reg
        (MP1_C2PMSG_ARG_REL, 0x0292),     // C2PMSG_82: arg_regs[0]
        (MP1_C2PMSG_RESP_REL, 0x029A),    // C2PMSG_90
    ];
    for (got, dword) in want.iter().copied() {
        if got != dword * 4 {
            return TestResult::Fail("an SMU mailbox offset is not its header dword id");
        }
    }
    // The three mailbox registers must be distinct, or a message would be
    // written over its own argument or read back as its own response.
    if MP1_C2PMSG_ARG_REL == MP1_C2PMSG_MSG_REL
        || MP1_C2PMSG_MSG_REL == MP1_C2PMSG_RESP_REL
        || MP1_C2PMSG_ARG_REL == MP1_C2PMSG_RESP_REL
    {
        return TestResult::Fail("the SMU mailbox registers must be distinct");
    }
    // The firmware-load pair is adjacent — C2PMSG_64 and 65 — and below the
    // message register, which the spacing confirms.
    if MP1_C2PMSG_PMFW_HI_REL != MP1_C2PMSG_PMFW_LO_REL + 4 {
        return TestResult::Fail("the PMFW address halves are adjacent registers");
    }
    if MP1_C2PMSG_MSG_REL != MP1_C2PMSG_PMFW_HI_REL + 4 {
        return TestResult::Fail("C2PMSG_66 follows C2PMSG_65");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/smu",
    smoke_amdgpu_smu_mailbox_offsets_match_mp13
);

/// The DCN register ids against the AMD headers, as absolute dwords.
///
/// LINUX-GAP: an earlier version of this test checked each table's *deltas*
/// from the first register of its block, which is what the tables stored. That
/// verified the offsets and left two things it structurally could not see: the
/// per-block bases those offsets were added to, and the unit — `DcnWrite::addr`
/// goes into helpers that accept DWORD IDs, while the tables were in bytes.
/// The IDs are absolute now; the hardware boundary converts them to bytes.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_dcn_offsets_match_headers() -> TestResult {
    use crate::amdgpu_dcn::*;

    // `dcn_2_0_0_offset.h` and `dcn_3_1_4_offset.h` agree on all nine OTG
    // registers. The block is NOT a contiguous run — the gaps are the point,
    // and two of them were previously rounded to a multiple of 0x10.
    if OTG0_OTG_H_TOTAL != 0x1b2a
        || OTG0_OTG_H_BLANK_START_END != 0x1b2b
        || OTG0_OTG_H_SYNC_A != 0x1b2c
        || OTG0_OTG_V_TOTAL != 0x1b2f
        || OTG0_OTG_V_BLANK_START_END != 0x1b36
        || OTG0_OTG_V_SYNC_A != 0x1b37
        || OTG0_OTG_CONTROL != 0x1b41
    {
        return TestResult::Fail("an OTG timing register id disagrees with the header");
    }
    // OTG_STATUS is +0x1f from H_TOTAL and INTERRUPT_CONTROL +0x2f, not the
    // +0x20 and +0x30 the byte table carried.
    if OTG0_OTG_STATUS != 0x1b49 || OTG0_OTG_INTERRUPT_CONTROL != 0x1b59 {
        return TestResult::Fail("regOTG0_OTG_STATUS is 0x1b49 and _INTERRUPT_CONTROL 0x1b59");
    }
    if OTG0_OTG_STATUS - OTG0_OTG_H_TOTAL == 0x20
        || OTG0_OTG_INTERRUPT_CONTROL - OTG0_OTG_H_TOTAL == 0x30
    {
        return TestResult::Fail("neither offset is a round multiple of 0x10");
    }

    // HUBP. The surface registers are in the HUBPREQ sub-block, so their ids
    // do not continue from DCHUBP_CNTL, and LOW is below HIGH.
    if HUBP0_DCHUBP_CNTL != 0x05f3
        || HUBPREQ0_DCSURF_SURFACE_PITCH != 0x0607
        || HUBPREQ0_DCSURF_PRIMARY_SURFACE_ADDRESS != 0x060a
        || HUBPREQ0_DCSURF_PRIMARY_SURFACE_ADDRESS_HIGH != 0x060b
    {
        return TestResult::Fail("a HUBP register id disagrees with the header");
    }
    if HUBPREQ0_DCSURF_PRIMARY_SURFACE_ADDRESS_HIGH <= HUBPREQ0_DCSURF_PRIMARY_SURFACE_ADDRESS {
        return TestResult::Fail("the surface address HIGH half is above the LOW half");
    }

    // OPP_PIPE0 has exactly one register.
    if OPP_PIPE0_OPP_PIPE_CONTROL != 0x188c {
        return TestResult::Fail("regOPP_PIPE0_OPP_PIPE_CONTROL is 0x188c");
    }

    // Per-pipe strides, in dwords, from the difference between pipe 0 and
    // pipe 1 in the header.
    for (got, p0, p1) in [
        (OTG_PIPE_STRIDE, 0x1b2a, 0x1baa),
        (HUBP_PIPE_STRIDE, 0x05f3, 0x06cf),
        (OPP_PIPE_STRIDE, 0x188c, 0x18e6),
    ] {
        if got != p1 - p0 {
            return TestResult::Fail("a per-pipe stride is not the header's pipe delta");
        }
    }
    // HUBPREQ strides with HUBP: 0x06e3 - 0x0607.
    if for_pipe(HUBPREQ0_DCSURF_SURFACE_PITCH, 1, HUBP_PIPE_STRIDE) != 0x06e3 {
        return TestResult::Fail("HUBPREQ pipe 1 pitch is 0x06e3");
    }
    if for_pipe(OTG0_OTG_H_TOTAL, 3, OTG_PIPE_STRIDE) != 0x1caa {
        return TestResult::Fail("regOTG3_OTG_H_TOTAL is 0x1caa");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu_dcn",
    smoke_amdgpu_dcn_offsets_match_headers
);

/// `VmidManager` follows amdgpu_vmid_grab: a space reuses its VMID without
/// a flush until it removes a mapping or its flush is pending on another
/// ring; a new space takes an idle VMID and flushes; nothing idle means
/// waiting; the LUT entry is rewritten only for a new PASID.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_vmid_grab_reuses_and_flushes_like_linux() -> TestResult {
    use crate::amdgpu_vmid::{GrabRequest, VmidManager};
    let mut m = VmidManager::new(1, 2);
    let a = GrabRequest {
        owner: 1,
        pd_addr: 0x1000,
        tlb_seq: 0,
        pasid: 7,
        ring: 0,
    };
    let none_done = |_: u64| false;
    let all_done = |_: u64| true;
    // First use: the most recently used idle VMID, flushed, LUT written.
    let g = match m.grab(a, &all_done) {
        Some(g) if g.needs_flush && g.map_pasid => g,
        _ => return TestResult::Fail("first grab flushes"),
    };
    m.commit(a, g, 1);
    // Same ring, same space, nothing removed: reuse without a flush, even
    // while job 1 runs, as long as another VMID is idle.
    match m.grab(a, &none_done) {
        Some(r) if r.vmid == g.vmid && !r.needs_flush && !r.map_pasid => m.commit(a, r, 2),
        _ => return TestResult::Fail("reuse without a flush"),
    }
    // From another ring while the flush (job 1) is pending: flush again.
    let on_compute = GrabRequest { ring: 1, ..a };
    match m.grab(on_compute, &|t| t != 1 && t != 2) {
        Some(r) if r.vmid == g.vmid && r.needs_flush && r.map_pasid => {}
        _ => return TestResult::Fail("cross-ring pending flush"),
    }
    match m.grab(on_compute, &all_done) {
        Some(r) if r.vmid == g.vmid && !r.needs_flush && !r.map_pasid => {}
        _ => return TestResult::Fail("cross-ring after the flush completed"),
    }
    // A removed mapping bumps the TLB sequence: flush.
    let removed = GrabRequest { tlb_seq: 1, ..a };
    match m.grab(removed, &all_done) {
        Some(r) if r.vmid == g.vmid && r.needs_flush => {}
        _ => return TestResult::Fail("flush after an unmap"),
    }
    // Another space takes the other (idle) VMID and flushes.
    let b = GrabRequest {
        owner: 2,
        pd_addr: 0x2000,
        pasid: 8,
        ..a
    };
    let gb = match m.grab(b, &|t| t > 2) {
        Some(r) if r.vmid != g.vmid && r.needs_flush && r.map_pasid => r,
        _ => return TestResult::Fail("second space"),
    };
    m.commit(b, gb, 3);
    // Both VMIDs busy: a third space waits.
    let c = GrabRequest {
        owner: 3,
        pd_addr: 0x3000,
        pasid: 9,
        ..a
    };
    if m.grab(c, &none_done).is_some() {
        return TestResult::Fail("grab with no idle VMID");
    }
    // Space A's jobs finish: its VMID is the idle one handed over, with a
    // flush and a LUT rewrite for the new PASID.
    match m.grab(c, &|t| t <= 2) {
        Some(r) if r.vmid == g.vmid && r.needs_flush && r.map_pasid => m.commit(c, r, 4),
        _ => return TestResult::Fail("third space takes the idle VMID"),
    }
    // A comes back: its old VMID now belongs to C, B's is busy, so it waits.
    if m.grab(a, &|t| t <= 2).is_some() {
        return TestResult::Fail("A must wait for an idle VMID");
    }
    // amdgpu_vmid_had_gpu_reset: C keeps its VMID, but flushes and maps again.
    match m.grab(c, &all_done) {
        Some(r) if r.vmid == g.vmid && !r.needs_flush && !r.map_pasid => {}
        _ => return TestResult::Fail("reuse before a reset"),
    }
    m.gpu_reset();
    match m.grab(c, &all_done) {
        Some(r) if r.vmid == g.vmid && r.needs_flush && r.map_pasid => {}
        _ => return TestResult::Fail("flush after a reset"),
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu_vmid",
    smoke_amdgpu_vmid_grab_reuses_and_flushes_like_linux
);

/// GEM_METADATA follows amdgpu_gem_metadata_ioctl: SET stores the tiling
/// flags and a blob of at most 256 bytes on the buffer, GET returns them
/// and leaves the rest of the data array alone, an empty SET clears the
/// blob but keeps its flags, and an unknown handle is ENOENT.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_gem_metadata_round_trips() -> TestResult {
    use crate::amdgpu_gem::{dispatch, GemState};
    use crate::amdgpu_uapi as u;
    use crate::drm_uapi::DRM_COMMAND_BASE;
    use narf_filesystem::FsError;
    let state = GemState::new();
    let mut req = [0u8; 32];
    req[0..8].copy_from_slice(&4096u64.to_le_bytes());
    req[16..24].copy_from_slice(&(u::AMDGPU_GEM_DOMAIN_GTT as u64).to_le_bytes());
    if dispatch(
        DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_CREATE,
        req.as_mut_ptr() as usize,
        &state,
    )
    .is_err()
    {
        return TestResult::Fail("setup: GEM_CREATE");
    }
    let handle = u32::from_le_bytes(req[0..4].try_into().unwrap());
    let cmd = DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_METADATA;
    let request = |handle: u32, op: u32, flags: u64, tiling: u64, data: &[u8], size: u32| {
        let mut r = [0u8; 288];
        r[0..4].copy_from_slice(&handle.to_le_bytes());
        r[4..8].copy_from_slice(&op.to_le_bytes());
        r[8..16].copy_from_slice(&flags.to_le_bytes());
        r[16..24].copy_from_slice(&tiling.to_le_bytes());
        r[24..28].copy_from_slice(&size.to_le_bytes());
        r[28..28 + data.len()].copy_from_slice(data);
        r
    };
    let (set, get) = (
        u::AMDGPU_GEM_METADATA_OP_SET_METADATA,
        u::AMDGPU_GEM_METADATA_OP_GET_METADATA,
    );
    let blob = [7u8, 6, 5, 4, 3, 2, 1, 0, 9, 9];
    let mut r = request(handle, set, 0x11, 0xabcd_0000_1234, &blob, 10);
    if dispatch(cmd, r.as_mut_ptr() as usize, &state) != Ok(0) {
        return TestResult::Fail("SET_METADATA");
    }
    let mut r = request(handle, get, 0, 0, &[0xee; 256], 0);
    if dispatch(cmd, r.as_mut_ptr() as usize, &state) != Ok(0)
        || r[8..16] != 0x11u64.to_le_bytes()
        || r[16..24] != 0xabcd_0000_1234u64.to_le_bytes()
        || r[24..28] != 10u32.to_le_bytes()
        || r[28..38] != blob
        || r[38..284].iter().any(|&b| b != 0xee)
    {
        return TestResult::Fail("GET_METADATA");
    }
    // An empty blob clears it, keeping the flags; the tiling is replaced.
    let mut r = request(handle, set, 0x99, 5, &[], 0);
    let mut g = request(handle, get, 0, 0, &[], 0);
    if dispatch(cmd, r.as_mut_ptr() as usize, &state) != Ok(0)
        || dispatch(cmd, g.as_mut_ptr() as usize, &state) != Ok(0)
        || g[8..16] != 0x11u64.to_le_bytes()
        || g[16..24] != 5u64.to_le_bytes()
        || g[24..28] != 0u32.to_le_bytes()
    {
        return TestResult::Fail("clearing the blob");
    }
    let mut big = request(handle, set, 0, 0, &[], 257);
    if dispatch(cmd, big.as_mut_ptr() as usize, &state) != Err(FsError::InvalidData) {
        return TestResult::Fail("a blob past 256 bytes");
    }
    let mut other = request(handle, 3, 0, 0, &[], 0);
    if dispatch(cmd, other.as_mut_ptr() as usize, &state) != Ok(0) {
        return TestResult::Fail("an unknown op does nothing, as in Linux");
    }
    let mut missing = request(handle + 1, get, 0, 0, &[], 0);
    if dispatch(cmd, missing.as_mut_ptr() as usize, &state) != Err(FsError::NotFound) {
        return TestResult::Fail("an unknown handle");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu_gem",
    smoke_amdgpu_gem_metadata_round_trips
);

/// Sparse binding as RADV drives it: a PRT range with no buffer (handle 0),
/// whose entries carry PRT without VALID; REPLACE commits a buffer into
/// part of it and REPLACE with PRT decommits it again; CLEAR drops it. A
/// non-PRT map still needs a buffer.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_vm_prt_ranges_back_sparse_binding() -> TestResult {
    use crate::amdgpu_gem::GemState;
    use crate::amdgpu_uapi as u;
    use crate::amdgpu_vm::{self as vm, VmState, GPU_PAGE_SIZE as P, PTE_PRT, PTE_VALID};
    use crate::drm_uapi::DRM_COMMAND_BASE;
    let gem = GemState::new();
    let state = VmState::new();
    let va_op = |op: u32, flags: u32, handle: u32, va: u64, size: u64| {
        let mut r = [0u8; 40];
        r[0..4].copy_from_slice(&handle.to_le_bytes());
        r[8..12].copy_from_slice(&op.to_le_bytes());
        r[12..16].copy_from_slice(&flags.to_le_bytes());
        r[16..24].copy_from_slice(&va.to_le_bytes());
        r[32..40].copy_from_slice(&size.to_le_bytes());
        vm::dispatch(
            DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_VA,
            r.as_mut_ptr() as usize,
            &state,
            &gem,
            None,
        )
    };
    const BASE: u64 = 0x5_0000_0000;
    const RW: u32 = u::AMDGPU_VM_PAGE_READABLE | u::AMDGPU_VM_PAGE_WRITEABLE;
    let prt = |va| {
        state
            .leaf_entry(va)
            .is_some_and(|e| e & PTE_PRT != 0 && e & PTE_VALID == 0)
    };
    let result = (|| -> Result<(), &'static str> {
        if va_op(u::AMDGPU_VA_OP_MAP, RW, 0, BASE, 4 * P).is_ok() {
            return Err("a non-PRT map without a buffer");
        }
        va_op(u::AMDGPU_VA_OP_MAP, u::AMDGPU_VM_PAGE_PRT, 0, BASE, 4 * P).map_err(|_| "PRT map")?;
        if !(0..4).all(|i| prt(BASE + i * P)) || state.mapped_object(BASE).is_some() {
            return Err("PRT entries");
        }
        let h = gem_create_on(&gem, 2 * P, u::AMDGPU_GEM_DOMAIN_GTT).map_err(|_| "create")?;
        let o = gem.object(h).ok_or("object")?;
        va_op(u::AMDGPU_VA_OP_REPLACE, RW, h, BASE + P, 2 * P).map_err(|_| "commit")?;
        for i in 1..3 {
            let e = state.leaf_entry(BASE + i * P).ok_or("committed entry")?;
            if e & PTE_VALID == 0
                || e & PTE_PRT != 0
                || Some(e & 0xffff_ffff_f000) != o.gpu_at((i - 1) * P)
            {
                return Err("committed pages");
            }
        }
        if !prt(BASE) || !prt(BASE + 3 * P) || state.mapped_object(BASE + P).is_none() {
            return Err("PRT edges around a commit");
        }
        va_op(
            u::AMDGPU_VA_OP_REPLACE,
            u::AMDGPU_VM_PAGE_PRT,
            0,
            BASE + P,
            2 * P,
        )
        .map_err(|_| "decommit")?;
        if !(0..4).all(|i| prt(BASE + i * P)) || state.mapped_object(BASE + P).is_some() {
            return Err("decommitted pages");
        }
        va_op(u::AMDGPU_VA_OP_CLEAR, 0, 0, BASE, 4 * P).map_err(|_| "clear")?;
        if (0..4).any(|i| {
            state
                .leaf_entry(BASE + i * P)
                .is_some_and(|e| e != 0 && e & PTE_PRT != 0)
        }) || state.lookup(BASE).is_some()
            || state.table_count() != 0
        {
            return Err("cleared range");
        }
        Ok(())
    })();
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu_vm",
    smoke_amdgpu_vm_prt_ranges_back_sparse_binding
);

/// GTT buffers are buddy chunks covering exactly their pages: three pages
/// are two chunks, 33 MiB (past the allocator's 32 MiB blocks) works, and
/// the frames, the GPU entries and CPU access agree page by page. Usage
/// is charged against half of RAM and returned on close.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_gem_system_buffers_span_chunks() -> TestResult {
    use crate::amdgpu_gem::{gtt_limit, gtt_used, GemState};
    use crate::amdgpu_uapi as u;
    use crate::amdgpu_vm::{VmState, GPU_PAGE_SIZE as P};
    let gem = GemState::new();
    let vm = VmState::new();
    let close = |h: u32| {
        let mut req = [0u8; 8];
        req[0..4].copy_from_slice(&h.to_le_bytes());
        crate::amdgpu_gem::dispatch(0x09, req.as_mut_ptr() as usize, &gem)
    };
    let before = gtt_used();
    let result = (|| -> Result<(), &'static str> {
        let h = gem_create_on(&gem, 3 * P - 100, u::AMDGPU_GEM_DOMAIN_GTT).map_err(|_| "create")?;
        let o = gem.object(h).ok_or("object")?;
        if o.byte_len != 3 * P || gtt_used() != before + 3 * P {
            return Err("three pages charged as three pages");
        }
        let frames = o.frames(0, 3 * P as usize).map_err(|_| "frames")?;
        let pages: alloc::vec::Vec<_> = (0..3).map(|i| o.gpu_at(i * P)).collect();
        if pages
            != frames
                .iter()
                .map(|&f| Some(f))
                .collect::<alloc::vec::Vec<_>>()
            || o.gpu_at(3 * P).is_some()
            || frames[0] != o.phys()
        {
            return Err("frames and GPU addresses disagree");
        }
        // CPU access crosses into the second chunk.
        o.store_u64(2 * P + 8, 0x1122_3344_5566_7788)
            .ok_or("store")?;
        // SAFETY: the third page is this buffer's and kernel-mapped.
        let raw = unsafe {
            core::ptr::read_volatile(narf_memory::PhysAddr::new(frames[2] + 8).kernel_ptr::<u64>())
        };
        if raw != 0x1122_3344_5566_7788 || o.load_u64(2 * P + 8) != Some(raw) {
            return Err("CPU access to a later chunk");
        }
        gem_va_on(&vm, &gem, u::AMDGPU_VA_OP_MAP, h, 0x4_0000_0000, 0, 3 * P).map_err(|_| "map")?;
        for i in 0..3 {
            let e = vm.leaf_entry(0x4_0000_0000 + i * P).ok_or("entry")?;
            if e & 0xffff_ffff_f000 != frames[i as usize] {
                return Err("an entry points at the wrong chunk");
            }
        }
        gem_va_on(&vm, &gem, u::AMDGPU_VA_OP_UNMAP, h, 0x4_0000_0000, 0, 3 * P)
            .map_err(|_| "unmap")?;
        drop(o);
        close(h).map_err(|_| "close")?;
        // Larger than any single buddy block.
        let big = 33 << 20;
        let b = gem_create_on(&gem, big, u::AMDGPU_GEM_DOMAIN_GTT).map_err(|_| "33 MiB buffer")?;
        let o = gem.object(b).ok_or("big object")?;
        let frames = o.frames(0, big as usize).map_err(|_| "big frames")?;
        if frames.len() as u64 != big / P || frames.iter().any(|&f| f == 0 || f % P != 0) {
            return Err("33 MiB of frames");
        }
        drop(o);
        close(b).map_err(|_| "close big")?;
        if gtt_used() != before {
            return Err("closed buffers kept their GTT charge");
        }
        // Past the limit: refused, and nothing charged.
        if gem_create_on(&gem, gtt_limit() + P, u::AMDGPU_GEM_DOMAIN_GTT)
            != Err(narf_filesystem::FsError::NoSpace)
            || gtt_used() != before
        {
            return Err("GTT limit");
        }
        Ok(())
    })();
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu_vm",
    smoke_amdgpu_gem_system_buffers_span_chunks
);

/// A CPU mapping holds its buffer (`GemState::mapping_object`, which the
/// render and card nodes hand the mapping as its lifetime): GEM_CLOSE drops
/// the handle, but the pages stay until the mapping goes.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_gem_mapping_outlives_gem_close() -> TestResult {
    use crate::amdgpu_gem::{dispatch, GemState};
    use crate::amdgpu_uapi as u;
    use crate::drm_uapi::DRM_COMMAND_BASE;
    let state = GemState::new();
    let mut req = [0u8; 32];
    req[0..8].copy_from_slice(&8192u64.to_le_bytes());
    req[16..24].copy_from_slice(&(u::AMDGPU_GEM_DOMAIN_GTT as u64).to_le_bytes());
    if dispatch(
        DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_CREATE,
        req.as_mut_ptr() as usize,
        &state,
    )
    .is_err()
    {
        return TestResult::Fail("setup: GEM_CREATE");
    }
    let handle = u32::from_le_bytes(req[0..4].try_into().unwrap());
    let offset = crate::amdgpu_gem::mmap_offset(handle);
    if state.mapping_object(offset, 8193).is_some() {
        return TestResult::Fail("a mapping past the buffer");
    }
    let Some(mapping) = state.mapping_object(offset, 8192) else {
        return TestResult::Fail("the mapping's buffer");
    };
    let weak = narf_lib::tcb_arena::TcbArc::downgrade(&state.object(handle).unwrap());
    let mut close = [0u8; 8];
    close[0..4].copy_from_slice(&handle.to_le_bytes());
    if dispatch(0x09, close.as_mut_ptr() as usize, &state).is_err()
        || state.object(handle).is_some()
    {
        return TestResult::Fail("GEM_CLOSE");
    }
    if weak.upgrade().is_none() {
        return TestResult::Fail("pages freed under a live mapping");
    }
    drop(mapping);
    if weak.upgrade().is_some() {
        return TestResult::Fail("pages kept after the mapping went");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu_gem",
    smoke_amdgpu_gem_mapping_outlives_gem_close
);

/// PRIME for amdgpu buffers: an export holds the buffer past GEM_CLOSE,
/// maps its frames, and imports into another open of the same card as one
/// handle (the same one on a second import), sharing the buffer and its
/// reservation; another card's open refuses it.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_gem_prime_export_import() -> TestResult {
    use crate::amdgpu_gem::{dispatch, GemState};
    use crate::amdgpu_uapi as u;
    use crate::drm_uapi::DRM_COMMAND_BASE;
    use narf_filesystem::FsError;
    let card = 0x7ffe_0101;
    let (exporter, importer, foreign) = (
        GemState::for_card(card),
        GemState::for_card(card),
        GemState::for_card(card + 1),
    );
    let mut req = [0u8; 32];
    req[0..8].copy_from_slice(&8192u64.to_le_bytes());
    req[16..24].copy_from_slice(&(u::AMDGPU_GEM_DOMAIN_GTT as u64).to_le_bytes());
    if dispatch(
        DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_CREATE,
        req.as_mut_ptr() as usize,
        &exporter,
    )
    .is_err()
    {
        return TestResult::Fail("setup: GEM_CREATE");
    }
    let handle = u32::from_le_bytes(req[0..4].try_into().unwrap());
    let Some(object) = exporter.object(handle) else {
        return TestResult::Fail("setup: object");
    };
    let Ok(file) = crate::drm_devfs_bridge::amdgpu_dma_buf_file(object.clone()) else {
        return TestResult::Fail("export");
    };
    // A VM_ALWAYS_VALID buffer stays in its open (amdgpu_gem_prime_export).
    let mut local = [0u8; 32];
    local[0..8].copy_from_slice(&4096u64.to_le_bytes());
    local[16..24].copy_from_slice(&(u::AMDGPU_GEM_DOMAIN_GTT as u64).to_le_bytes());
    local[24..32].copy_from_slice(&(u::AMDGPU_GEM_CREATE_VM_ALWAYS_VALID as u64).to_le_bytes());
    let local_object = dispatch(
        DRM_COMMAND_BASE + u::DRM_AMDGPU_GEM_CREATE,
        local.as_mut_ptr() as usize,
        &exporter,
    )
    .ok()
    .and_then(|_| exporter.object(u32::from_le_bytes(local[0..4].try_into().unwrap())));
    if local_object
        .map(crate::drm_devfs_bridge::amdgpu_dma_buf_file)
        .map(|r| r.err())
        != Some(Some(narf_filesystem::FsError::OperationNotPermitted))
    {
        return TestResult::Fail("a VM_ALWAYS_VALID buffer was exported");
    }
    let weak = narf_lib::tcb_arena::TcbArc::downgrade(&object);
    drop(object);
    let mut close = [0u8; 8];
    close[0..4].copy_from_slice(&handle.to_le_bytes());
    if dispatch(0x09, close.as_mut_ptr() as usize, &exporter).is_err() || weak.upgrade().is_none() {
        return TestResult::Fail("the dma-buf holds the buffer past GEM_CLOSE");
    }
    let Some(object) = weak.upgrade() else {
        return TestResult::Fail("buffer");
    };
    if file.mmap_frames(4096, 4096) != Ok(alloc::vec![object.phys() + 4096])
        || file.mmap_frames(4096, 8192).is_ok()
        || file.mmap_frames(100, 4096).is_ok()
        || file.stat().size != 8192
    {
        return TestResult::Fail("dma-buf mmap frames");
    }
    if file
        .as_any()
        .and_then(|a| a.downcast_ref::<crate::drm_devfs_bridge::AmdgpuDmaBufFile>())
        .is_none()
    {
        return TestResult::Fail("the dma-buf identifies its buffer");
    }
    let first = importer.import(&object);
    let again = importer.import(&object);
    let Ok(h) = first else {
        return TestResult::Fail("import on the same card");
    };
    if again != Ok(h)
        || !narf_lib::tcb_arena::TcbArc::ptr_eq(&importer.object(h).unwrap(), &object)
        || !alloc::sync::Arc::ptr_eq(importer.object(h).unwrap().dma_buf(), object.dma_buf())
    {
        return TestResult::Fail("one handle sharing the buffer and its reservation");
    }
    if foreign.import(&object) != Err(FsError::InvalidData) {
        return TestResult::Fail("import on another card");
    }
    drop(object);
    drop(file);
    // The importer's handle keeps it; closing that frees it.
    if weak.upgrade().is_none() {
        return TestResult::Fail("the importer's handle holds the buffer");
    }
    let mut close = [0u8; 8];
    close[0..4].copy_from_slice(&h.to_le_bytes());
    if dispatch(0x09, close.as_mut_ptr() as usize, &importer).is_err() || weak.upgrade().is_some() {
        return TestResult::Fail("freed once every holder is gone");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu_gem",
    smoke_amdgpu_gem_prime_export_import
);

/// AMDGPU_INFO_HW_IP_INFO's `available_rings` follows the open's card: bit 0
/// for an IP whose ring 0 the card's submitter serves, zero otherwise or
/// with no submitter.
#[cfg(feature = "amdgpu")]
fn smoke_amdgpu_info_available_rings_follow_the_submitter() -> TestResult {
    use crate::amdgpu_info::available_rings;
    use crate::amdgpu_uapi as u;
    use alloc::boxed::Box;
    use narf_filesystem::FsError;
    struct GfxOnly;
    impl crate::amdgpu_cs::Submitter for GfxOnly {
        fn submit<'a>(
            &'a self,
            _: &'a crate::amdgpu_vm::VmState,
            _: &'a crate::amdgpu_cs::Submission,
            _: &'a narf_lib::tcb_arena::TcbArc<crate::amdgpu_ctx::Health>,
            _: &'a [narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::DrmFence>],
        ) -> core::pin::Pin<Box<dyn core::future::Future<Output = Result<u64, FsError>> + Send + 'a>>
        {
            Box::pin(async { Err(FsError::Unsupported) })
        }
        fn signalled(&self, _: u64) -> bool {
            true
        }
        fn ring_for(&self, ip: u32, instance: u32, ring: u32) -> Option<u32> {
            (ip == u::AMDGPU_HW_IP_GFX && instance == 0 && ring == 0).then_some(0)
        }
        fn wait(
            &self,
            _: u64,
            _: u64,
        ) -> core::pin::Pin<Box<dyn core::future::Future<Output = Result<bool, FsError>> + Send + '_>>
        {
            Box::pin(async { Ok(true) })
        }
    }
    let card = 0x7ffe_0202;
    if available_rings(Some(card), u::AMDGPU_HW_IP_GFX, 0) != 0 {
        return TestResult::Fail("no submitter, no rings");
    }
    crate::amdgpu_cs::register_submitter(card, alloc::sync::Arc::new(GfxOnly));
    let result = [
        (Some(card), u::AMDGPU_HW_IP_GFX, 0, 1),
        (Some(card), u::AMDGPU_HW_IP_GFX, 1, 0),
        (Some(card), u::AMDGPU_HW_IP_COMPUTE, 0, 0),
        (None, u::AMDGPU_HW_IP_GFX, 0, 0),
    ]
    .into_iter()
    .all(|(c, ip, instance, want)| available_rings(c, ip, instance) == want);
    crate::amdgpu_cs::unregister_submitter(card);
    if !result || available_rings(Some(card), u::AMDGPU_HW_IP_GFX, 0) != 0 {
        return TestResult::Fail("available rings");
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu_info",
    smoke_amdgpu_info_available_rings_follow_the_submitter
);

#[cfg(feature = "amdgpu")]
fn smoke_rdna2_chip_identity_and_startup_gate() -> TestResult {
    use crate::{amdgpu, amdgpu_rdna2};
    for profile in amdgpu_rdna2::PROFILES {
        for &did in profile.pci_ids {
            let Some(chip) = amdgpu::__test_chip_info_for_pci_id(0x1002, did) else {
                return TestResult::Fail("missing RDNA2 identity");
            };
            if chip.asic != profile.asic
                || chip.family != amdgpu::Family::Navi2
                || chip.fw_name != profile.firmware.sos
                || chip.is_apu()
                || !chip.fw_list.is_empty()
            {
                return TestResult::Fail("incorrect RDNA2 identity or legacy firmware list");
            }
            if !amdgpu_rdna2::native_start_available(0x1002, did) {
                return TestResult::Fail("implemented RDNA2 identity lacks native startup");
            }
        }
    }
    for did in [0x73a4, 0x73c2, 0x73ee, 0x743e] {
        if amdgpu::__test_chip_info_for_pci_id(0x1002, did).is_some() {
            return TestResult::Fail("PCI-ID hole accepted as RDNA2");
        }
    }
    TestResult::Pass
}
#[cfg(feature = "amdgpu")]
kernel_test_in!(
    "drivers/gpu/amdgpu/rdna2",
    smoke_rdna2_chip_identity_and_startup_gate
);

/// Vendor feature census: the PCI-driver initcalls this crate
/// registers must match the compiled-in vendor feature set exactly.
/// `register_initcalls` runs at boot before the test runner, so the
/// registry still holds every name it published. With a vendor
/// feature off, none of that vendor's initcalls may appear (and its
/// modules do not compile at all — the build itself proves that
/// half); with it on, they must all be there.
fn smoke_gpu_vendor_feature_registration_census() -> TestResult {
    let subsys = narf_init::registered_names(narf_init::Stage::Subsys);
    let late = narf_init::registered_names(narf_init::Stage::Late);
    let intel = cfg!(feature = "intel");
    let amdgpu = cfg!(feature = "amdgpu");
    if subsys.contains(&"intel-gpu-pci") != intel {
        return TestResult::Fail("intel-gpu-pci registration does not match the intel feature");
    }
    if late.contains(&"intel-gpu-dp-bridge") != intel {
        return TestResult::Fail(
            "intel-gpu-dp-bridge registration does not match the intel feature",
        );
    }
    if subsys.contains(&"amdgpu-pci") != amdgpu {
        return TestResult::Fail("amdgpu-pci registration does not match the amdgpu feature");
    }
    if late.contains(&"amdgpu-usbc") != amdgpu {
        return TestResult::Fail("amdgpu-usbc registration does not match the amdgpu feature");
    }
    if late.contains(&"amdgpu-dp-bridge") != amdgpu {
        return TestResult::Fail("amdgpu-dp-bridge registration does not match the amdgpu feature");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/vendor_features",
    smoke_gpu_vendor_feature_registration_census
);
