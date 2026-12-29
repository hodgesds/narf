// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smoke tests for the NVIDIA driver scaffold.
//!
//! Coverage targets:
//!
//! - PCI device-id table sanity (every entry maps to a family).
//! - PMC_BOOT_0 architecture-tag decode for known revisions
//!   (GM200, GP104, TU106, GA102, AD104).
//! - Falcon CPUCTL/BOOTVEC programming on a fake MMIO region.
//! - DCB-entry decode (encoder + connector).
//! - HEAD register encoders bit-positions.
//! - DP AUX command framing.
//! - Mode-set field encoders.

#![cfg(any(test, feature = "kernel-test"))]

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::bar::{bar0_window_target, PBUS_BAR0_WINDOW, PRAMIN_WINDOW_BASE};
use crate::ce::{ce_class_for, ce_instance_count, CE_LAUNCH_DMA};
use crate::chip::{
    chip_info_for_pci_id, ChipFamily, AD102_RTX_4090, AD104_RTX_4070, AD106M_RTX_4070_MOBILE,
    AD106_RTX_4060, AD107_RTX_4060, GA102_RTX_3090, GM200_GTX_TITAN_X, GP104_GTX_1080,
    GP107M_GTX_1050_MOBILE, GP107M_MX350, GP107_GTX_1050, KNOWN_DEVICES, NVIDIA_VENDOR,
    TU106_RTX_2060,
};
use crate::disp::nv50::{
    aux_header, enc_head_display, enc_head_sync_end, enc_head_sync_start, enc_head_total,
    head_base, sor_base, AuxCommand, PDISP_HEAD_BASE, PDISP_HEAD_STRIDE, PDISP_SOR_BASE,
    PDISP_SOR_STRIDE,
};
use crate::disp::{
    decode_dcb_entry, dispclass_for, DcbEntry, EncoderType, Mode, ModeFlags, AD102_DISP,
    GA102_DISP, GM200_DISP, GP102_DISP, GV100_DISP, TU102_DISP,
};
use crate::fb::{ram_type_for_family, FbConfig, RamType};
use crate::fifo::{channel_cap_for, pb_header, PbType, USERD_GP_GET, USERD_GP_PUT, USERD_SIZE};
use crate::gr::{compute_class_for, graphics_class_for, AMPERE_A, MAXWELL_A, PASCAL_A};
use crate::mc::{
    disable_engine, enable_all_engines, enable_engine, engines_enabled, Boot0, IntrSource,
    PMC_BOOT_0, PMC_BOOT_0_ARCH0_SHIFT, PMC_BOOT_0_ARCH1_MASK, PMC_BOOT_0_IMPL_SHIFT, PMC_ENABLE,
    PMC_ENABLE_ALL, PMC_ENABLE_CORE_MASK, PMC_ENABLE_PDISP, PMC_ENABLE_PFIFO, PMC_ENABLE_PGRAPH,
    PMC_ENABLE_PMU, PMC_INTR_0, PMC_INTR_EN_0,
};
use crate::mmu::{
    pde_encode_pt, pte_encode_4k, Aperture, PageSize, PTE_RO, PTE_VALID, PTE_VOLATILE,
};

// ────────────────────────────────────────────────────────────────
// PCI id-table coverage
// ────────────────────────────────────────────────────────────────

fn smoke_nvidia_pci_table_covers_all_families() -> TestResult {
    let mut have_max = false;
    let mut have_pas = false;
    let mut have_vol = false;
    let mut have_tur = false;
    let mut have_amp = false;
    let mut have_ada = false;
    for (_, did) in KNOWN_DEVICES.iter().copied() {
        let ci = match chip_info_for_pci_id(NVIDIA_VENDOR, did) {
            Some(c) => c,
            None => return TestResult::Fail("device id not in chip table"),
        };
        match ci.family {
            ChipFamily::Maxwell => have_max = true,
            ChipFamily::Pascal => have_pas = true,
            ChipFamily::Volta => have_vol = true,
            ChipFamily::Turing => have_tur = true,
            ChipFamily::Ampere => have_amp = true,
            ChipFamily::Ada => have_ada = true,
            _ => return TestResult::Fail("unexpected family in table"),
        }
    }
    if !(have_max && have_pas && have_vol && have_tur && have_amp && have_ada) {
        return TestResult::Fail("missing coverage of a family generation");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/chip",
    smoke_nvidia_pci_table_covers_all_families
);

fn smoke_nvidia_pci_rejects_non_nvidia_vendor() -> TestResult {
    if chip_info_for_pci_id(0x1002, GA102_RTX_3090).is_some() {
        return TestResult::Fail("AMD vendor id should not match NVIDIA table");
    }
    if chip_info_for_pci_id(0x8086, GA102_RTX_3090).is_some() {
        return TestResult::Fail("Intel vendor id should not match NVIDIA table");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/chip",
    smoke_nvidia_pci_rejects_non_nvidia_vendor
);

fn smoke_nvidia_chip_known_pci_ids_per_family() -> TestResult {
    // Spot-check one well-known board per family, plus the
    // step-3 Ada corrections (pci.ids 2026.10.27): 0x2808 is
    // AD106 [GeForce RTX 4060] and 0x2820 is AD106M
    // [GeForce RTX 4070 Max-Q / Mobile]; and the G1 GP107
    // additions (same snapshot): 0x1C81 is the plain desktop
    // GTX 1050 ("gp107"), the mobile parts are "gp107m".
    let cases = [
        (GM200_GTX_TITAN_X, ChipFamily::Maxwell, "gm200"),
        (GP104_GTX_1080, ChipFamily::Pascal, "gp104"),
        (GP107_GTX_1050, ChipFamily::Pascal, "gp107"),
        (GP107M_GTX_1050_MOBILE, ChipFamily::Pascal, "gp107m"),
        (GP107M_MX350, ChipFamily::Pascal, "gp107m"),
        (TU106_RTX_2060, ChipFamily::Turing, "tu106"),
        (GA102_RTX_3090, ChipFamily::Ampere, "ga102"),
        (AD102_RTX_4090, ChipFamily::Ada, "ad102"),
        (AD104_RTX_4070, ChipFamily::Ada, "ad104"),
        (AD106_RTX_4060, ChipFamily::Ada, "ad106"),
        (AD106M_RTX_4070_MOBILE, ChipFamily::Ada, "ad106m"),
        (AD107_RTX_4060, ChipFamily::Ada, "ad107"),
    ];
    for (did, fam, asic) in cases.iter().copied() {
        let ci = match chip_info_for_pci_id(NVIDIA_VENDOR, did) {
            Some(c) => c,
            None => return TestResult::Fail("device id missing from table"),
        };
        if ci.family != fam {
            return TestResult::Fail("family mismatch for known board");
        }
        if ci.asic != asic {
            return TestResult::Fail("asic-tag mismatch for known board");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/chip",
    smoke_nvidia_chip_known_pci_ids_per_family
);

// ────────────────────────────────────────────────────────────────
// PMC_BOOT_0 decode
// ────────────────────────────────────────────────────────────────

fn smoke_pmc_boot0_arch_tag_decode_per_family() -> TestResult {
    // Construct synthetic PMC_BOOT_0 values and verify
    // Boot0::decode classifies them correctly. The architecture
    // is a 6-bit field split across the register (low 5 bits at
    // bits[28:24], MSB at bit 8) — grounded against the upstream
    // Linux Nova driver (`drivers/gpu/nova-core/regs.rs`,
    // commit 1b155edcab0832a887387dd77e209e37beb7b49c):
    //   Maxwell=0x11 Pascal=0x13 Volta=0x14 Turing=0x16
    //   Ampere=0x17 Ada=0x19
    // (Nova pins GF100=0x0c, Turing=0x16, Ampere=0x17,
    // Ada=0x19; the rest follow arch = NV-code >> 4.)
    let cases = [
        (0x11u32, ChipFamily::Maxwell),
        (0x13u32, ChipFamily::Pascal),
        (0x14u32, ChipFamily::Volta),
        (0x16u32, ChipFamily::Turing),
        (0x17u32, ChipFamily::Ampere),
        (0x19u32, ChipFamily::Ada),
    ];
    for (arch, fam) in cases.iter().copied() {
        // Assemble a PMC_BOOT_0 with that arch field + some
        // implementation / revision noise: impl=0x5 (bits[23:20]),
        // major=0xA (bits[7:4]), minor=0x5 (bits[3:0]).
        // arch1 (bit 8) is the MSB of the 6-bit arch value.
        let raw = (((arch >> 5) & 0x1) << 8)
            | ((arch & 0x1F) << PMC_BOOT_0_ARCH0_SHIFT)
            | (0x5 << PMC_BOOT_0_IMPL_SHIFT)
            | (0xA << 4)
            | 0x5;
        let b = Boot0::decode(raw);
        if b.family != fam {
            return TestResult::Fail("arch value misclassified by Boot0::decode");
        }
        if b.minor_rev != 0x5 || b.major_rev != 0xA {
            return TestResult::Fail("major/minor rev decoded wrong");
        }
        if b.implementation != 0x5 {
            return TestResult::Fail("implementation field decode wrong");
        }
    }
    // And the presence sentinels reject 0 / all-ones.
    if Boot0::looks_present(0xFFFF_FFFF) {
        return TestResult::Fail("0xFFFFFFFF must look 'gone'");
    }
    if Boot0::looks_present(0) {
        return TestResult::Fail("0 must look 'gone'");
    }
    // Mid-value passes presence.
    if !Boot0::looks_present(0x0070_1234) {
        return TestResult::Fail("non-sentinel must look present");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/mc",
    smoke_pmc_boot0_arch_tag_decode_per_family
);

fn smoke_pmc_boot0_unknown_arch_preserves_raw() -> TestResult {
    // An architecture value the driver doesn't recognise must
    // survive decode intact in `ChipFamily::Unknown`, so a future
    // maintainer doesn't lose the silicon-reported value.
    // Arch 0x2A: arch0 = 0x0A (bits[28:24]), arch1 = 1 (bit 8).
    let raw = (0x0Au32 << PMC_BOOT_0_ARCH0_SHIFT) | PMC_BOOT_0_ARCH1_MASK | (0xA << 4) | 0x5;
    let b = Boot0::decode(raw);
    if b.family != ChipFamily::Unknown(0x2A) {
        return TestResult::Fail("unknown arch must decode to Unknown(0x2A)");
    }
    if b.family.arch_version() != 0x2A {
        return TestResult::Fail("Unknown arch_version must round-trip the raw value");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/mc",
    smoke_pmc_boot0_unknown_arch_preserves_raw
);

fn smoke_pmc_register_offsets_match_nouveau() -> TestResult {
    // Stable cross-generation offsets per Nouveau
    // (`nvkm/subdev/mc/base.c` + `nv04.c`: PMC_ENABLE @ 0x200;
    // `nvkm/subdev/mc/gp100.c` intr tables) and the envytools PMC
    // register list (`hw/bus/pmc.html`: 0x0 ID, 0x100 INTR_HOST,
    // 0x140 INTR_ENABLE_HOST, 0x200 ENABLE). The old test cited
    // `dev_pmc.ref.txt`, which does not exist in open-gpu-doc.
    if PMC_BOOT_0 != 0x0000_0000 {
        return TestResult::Fail("PMC_BOOT_0 must be 0x000000");
    }
    if PMC_INTR_0 != 0x0000_0100 {
        return TestResult::Fail("PMC_INTR_0 must be 0x000100");
    }
    if PMC_INTR_EN_0 != 0x0000_0140 {
        return TestResult::Fail("PMC_INTR_EN_0 must be 0x000140");
    }
    if PMC_ENABLE != 0x0000_0200 {
        return TestResult::Fail("PMC_ENABLE must be 0x000200");
    }
    if PMC_ENABLE_ALL != 0xFFFF_FFFF {
        return TestResult::Fail("PMC_ENABLE_ALL must be 0xffffffff");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/mc",
    smoke_pmc_register_offsets_match_nouveau
);

fn smoke_pmc_intr_source_bits_unique_and_set() -> TestResult {
    // Grounded (G4/G13) on the Nouveau MC intr tables
    // (`gp100_mc_intr[]` / `gk104` / `gf100`): PMU is bit 24, and
    // SEC2 + GSP have NO top-level `PMC_INTR_0` bit (bit 0) — they
    // route via the intr-vector tree / GIN instead. Every source
    // that HAS a top-level bit must have a nonzero, unique bit.
    if IntrSource::Pmu.intr0_bit() != 1 << 24 {
        return TestResult::Fail("PMU top-level bit must be 1<<24 (gp100_mc_intr[])");
    }
    if IntrSource::Sec.intr0_bit() != 0 {
        return TestResult::Fail("SEC2 must have no top-level PMC_INTR_0 bit");
    }
    if IntrSource::Gsp.intr0_bit() != 0 {
        return TestResult::Fail("GSP must have no top-level PMC_INTR_0 bit");
    }
    let sources = [
        IntrSource::Fifo,
        IntrSource::Graphics,
        IntrSource::CopyEngine0,
        IntrSource::CopyEngine1,
        IntrSource::CopyEngine2,
        IntrSource::Display,
        IntrSource::Pmu,
    ];
    let mut union = 0u32;
    for s in sources.iter().copied() {
        let bit = s.intr0_bit();
        if bit == 0 {
            return TestResult::Fail("zero bit in interrupt source");
        }
        if union & bit != 0 {
            return TestResult::Fail("overlap between interrupt source bits");
        }
        union |= bit;
    }
    if PMC_ENABLE_PFIFO == 0 || PMC_ENABLE_PDISP == 0 {
        return TestResult::Fail("engine-enable bits must be non-zero");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/mc",
    smoke_pmc_intr_source_bits_unique_and_set
);

fn smoke_pmc_intr_bits_match_nouveau_envytools() -> TestResult {
    // INTR_0 bits per source, grounded on `gp100_mc_intrs[]` /
    // `gk104_mc_intrs[]` (DISP 0x04000000, FIFO 0x100, PMU
    // 0x01000000) + `nv50_mc_intrs[]` (GR 0x1000). The pre-G3
    // table had Pmu=21 (the GPIO/I2C line) — corrected to 24
    // here. Only the grounded bits are pinned: the copy-engine
    // bits (13/14/15) are UNVERIFIED per G4 (the `gf100` table
    // puts them at 5/6/7, but the Fermi table may not apply to
    // Pascal routing), and SEC2 has no top-level bit (0, G4), so
    // neither is asserted by this test. (Rebase note: G3 as
    // authored pinned CE0/1/2=5/6/7 and Sec=15; G4 on main
    // overruled both, so those rows were dropped here.)
    let want = [
        (IntrSource::Fifo, 0x0000_0100u32),
        (IntrSource::Graphics, 0x0000_1000u32),
        (IntrSource::Display, 0x0400_0000u32),
        (IntrSource::Pmu, 0x0100_0000u32),
    ];
    for (src, bit) in want {
        if src.intr0_bit() != bit {
            return TestResult::Fail("INTR_0 bit mismatch for a source");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/mc",
    smoke_pmc_intr_bits_match_nouveau_envytools
);

// ── PMC_ENABLE writer (G3) ────────────────────────────────────────
//
// Fake BAR0: heap-backed RAM stood in for the register window,
// following the in-tree backlight-test idiom (boxed `[u8]`
// buffer, leaked; `MmioRegion` built literally over it).
// Only the PMC block (0x0..0x400) is exercised, so 4 KiB is
// ample.

fn fake_pmc_bar0() -> (narf_driver_runtime::MmioRegion, *mut u8) {
    use alloc::boxed::Box;
    use narf_memory::PhysAddr;
    let buf: Box<[u8]> = alloc::vec![0u8; 0x1000].into_boxed_slice();
    let raw = Box::leak(buf);
    let phys = PhysAddr::new(raw.as_ptr() as u64);
    let bar0 = narf_driver_runtime::MmioRegion {
        phys,
        virt: raw.as_ptr() as u64,
        len: raw.len() as u64,
        kind: narf_driver_runtime::BarKind::Mmio32 {
            prefetchable: false,
        },
    };
    (bar0, raw.as_mut_ptr())
}

fn smoke_pmc_enable_all_writes_all_ones() -> TestResult {
    let (bar0, raw) = fake_pmc_bar0();
    // The write itself: the word at BAR0+0x200 must become
    // all-ones — the `nv50_mc_init` "everything on" write.
    // SAFETY: fake BAR0, offset 0x200 in range.
    let readback = unsafe { enable_all_engines(&bar0) };
    // SAFETY: `raw` is the leaked 4 KiB fake BAR0; offset 0x200
    // is in range and 4-byte aligned.
    let written =
        unsafe { core::ptr::read_volatile((raw as *const u32).add((PMC_ENABLE / 4) as usize)) };
    if written != 0xFFFF_FFFF {
        return TestResult::Fail("PMC_ENABLE write must be 0xffffffff");
    }
    if readback != 0xFFFF_FFFF {
        return TestResult::Fail("PMC_ENABLE readback must be 0xffffffff");
    }
    if !engines_enabled(readback, PMC_ENABLE_CORE_MASK) {
        return TestResult::Fail("PFIFO|PMU must read back set after enable-all");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/mc", smoke_pmc_enable_all_writes_all_ones);

fn smoke_pmc_enable_disable_engine_mask_semantics() -> TestResult {
    let (bar0, raw) = fake_pmc_bar0();
    // SAFETY: `raw` is the leaked 4 KiB fake BAR0; offset 0x200
    // is in range and 4-byte aligned.
    let word = |raw: *mut u8| unsafe {
        core::ptr::read_volatile((raw as *const u32).add((PMC_ENABLE / 4) as usize))
    };
    // Seed: PFIFO on, everything else off.
    // SAFETY: same fake-BAR0 bounds as above.
    unsafe {
        core::ptr::write_volatile(
            (raw as *mut u32).add((PMC_ENABLE / 4) as usize),
            PMC_ENABLE_PFIFO,
        );
    }
    // Enable PGRAPH: only the masked bit is added.
    // SAFETY: fake BAR0, offset 0x200 in range.
    unsafe { enable_engine(&bar0, PMC_ENABLE_PGRAPH) };
    if word(raw) != PMC_ENABLE_PFIFO | PMC_ENABLE_PGRAPH {
        return TestResult::Fail("enable_engine must set only the masked bits");
    }
    // Disable PFIFO: only the masked bit is cleared.
    // SAFETY: fake BAR0, offset 0x200 in range.
    unsafe { disable_engine(&bar0, PMC_ENABLE_PFIFO) };
    if word(raw) != PMC_ENABLE_PGRAPH {
        return TestResult::Fail("disable_engine must clear only the masked bits");
    }
    // Disabling an already-clear bit leaves the rest alone.
    // SAFETY: fake BAR0, offset 0x200 in range.
    unsafe { disable_engine(&bar0, PMC_ENABLE_PMU) };
    if word(raw) != PMC_ENABLE_PGRAPH {
        return TestResult::Fail("disable of a clear bit must not touch other bits");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/mc",
    smoke_pmc_enable_disable_engine_mask_semantics
);

fn smoke_pmc_engines_enabled_readback_check() -> TestResult {
    // Full house: every core bit set.
    if !engines_enabled(0xFFFF_FFFF, PMC_ENABLE_CORE_MASK) {
        return TestResult::Fail("all-ones readback must satisfy the core mask");
    }
    // PMU missing: the core mask is not satisfied.
    if engines_enabled(PMC_ENABLE_PFIFO, PMC_ENABLE_CORE_MASK) {
        return TestResult::Fail("readback without PMU must not satisfy the core mask");
    }
    // Nothing set satisfies nothing.
    if engines_enabled(0, PMC_ENABLE_PFIFO) {
        return TestResult::Fail("zero readback must not satisfy any mask");
    }
    // A zero mask never counts (mirrors nvkm_mc_enabled's
    // `pmc_enable != 0` guard).
    if engines_enabled(0xFFFF_FFFF, 0) {
        return TestResult::Fail("zero mask must never count as enabled");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/mc",
    smoke_pmc_engines_enabled_readback_check
);

// ────────────────────────────────────────────────────────────────
// Falcon
// ────────────────────────────────────────────────────────────────

// NOTE: Building a live Falcon test against a `FakeMmio` would need
// a kernel-side fake region in the driver runtime crate. The
// kernel runtime's `MmioRegion` is real-only; we'd need a stub for
// userspace-runtime tests to run. Instead we test the bit
// constants + DMA-cmd encoders directly — these are the load-
// bearing values the driver writes into the BAR.

fn smoke_falcon_register_offsets_match_v4() -> TestResult {
    use crate::falcon::*;
    // Cite dev_falcon_v4.ref.txt; these offsets are stable
    // Maxwell→Ada.
    if FALCON_IRQSSET != 0x0000_0000 {
        return TestResult::Fail("FALCON_IRQSSET offset wrong");
    }
    if FALCON_IRQMASK != 0x0000_0018 {
        return TestResult::Fail("FALCON_IRQMASK offset wrong");
    }
    if FALCON_MAILBOX0 != 0x0000_0040 {
        return TestResult::Fail("FALCON_MAILBOX0 offset wrong");
    }
    if FALCON_CPUCTL != 0x0000_0100 {
        return TestResult::Fail("FALCON_CPUCTL offset wrong");
    }
    if FALCON_BOOTVEC != 0x0000_0104 {
        return TestResult::Fail("FALCON_BOOTVEC offset wrong");
    }
    if FALCON_IMEMC != 0x0000_0180 || FALCON_IMEMD != 0x0000_0184 {
        return TestResult::Fail("FALCON_IMEMC/D offsets wrong");
    }
    if FALCON_DMEMC != 0x0000_01C0 || FALCON_DMEMD != 0x0000_01C4 {
        return TestResult::Fail("FALCON_DMEMC/D offsets wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/falcon",
    smoke_falcon_register_offsets_match_v4
);

fn smoke_falcon_per_engine_base_addresses() -> TestResult {
    use crate::falcon::*;
    if FALCON_BASE_PMU != 0x0010_A000 {
        return TestResult::Fail("PMU Falcon base wrong");
    }
    if FALCON_BASE_GSP != 0x0011_0000 {
        return TestResult::Fail("GSP Falcon base wrong");
    }
    if FALCON_BASE_SEC2 != 0x0084_0000 {
        return TestResult::Fail("SEC2 Falcon base wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/falcon",
    smoke_falcon_per_engine_base_addresses
);

fn smoke_falcon_cpuctl_bits_have_canonical_positions() -> TestResult {
    use crate::falcon::*;
    if CPUCTL_STARTCPU != 0x2 {
        return TestResult::Fail("STARTCPU should be bit 1");
    }
    if CPUCTL_HALT != 0x10 {
        return TestResult::Fail("HALT should be bit 4");
    }
    if CPUCTL_STOPPED != 0x20 {
        return TestResult::Fail("STOPPED should be bit 5");
    }
    if IMEMC_AINCR_WRITE != 1 << 24 {
        return TestResult::Fail("IMEMC.AINCR_WRITE should be bit 24");
    }
    if IMEMC_AINCR_READ != 1 << 25 {
        return TestResult::Fail("IMEMC.AINCR_READ should be bit 25");
    }
    if IMEMC_SECURE != 1 << 28 {
        return TestResult::Fail("IMEMC.SECURE should be bit 28");
    }
    if DMEMC_AINCR_WRITE != 1 << 24 {
        return TestResult::Fail("DMEMC.AINCR_WRITE should be bit 24");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/falcon",
    smoke_falcon_cpuctl_bits_have_canonical_positions
);

// ────────────────────────────────────────────────────────────────
// PMU
// ────────────────────────────────────────────────────────────────

fn smoke_pmu_enable_bit_matches_nouveau() -> TestResult {
    // The PMU's PMC_ENABLE bit is 0x2000 (bit 13): `gk104_mc_reset[]`
    // in nvkm/subdev/mc/gk104.c (`{ 0x00002000, NVKM_SUBDEV_PMU, 0,
    // true }`), the reset map `gp100_mc` uses, tested by
    // `nv04_mc_device_enabled` against BAR0+0x200. It must not
    // collide with any other engine bit in the crate's table.
    //
    // The rest of the table is asserted here too, against the
    // envytools GF100+ ENABLE list cross-checked with Nouveau's
    // reset tables (`nv04_mc_reset[]`: GR 0x1000, FIFO 0x100):
    // PFIFO 8, PGRAPH 12, PSEC 14, PVDEC/PMSPDEC 15, PVENC/PMSENC
    // 18, PCOPY[0]/PCE0 6, PDISP 30. Two pre-G3 values were wrong:
    // PMSPDEC was 17 (the Fermi MSPDEC bit; on GM107+ 17 is the
    // decoder's interrupt line) and PCE0 was 15 (the GM107+
    // PVDEC enable bit).
    use crate::mc::{
        PMC_ENABLE_PCE0, PMC_ENABLE_PDISP, PMC_ENABLE_PFIFO, PMC_ENABLE_PGRAPH, PMC_ENABLE_PMSENC,
        PMC_ENABLE_PMSPDEC, PMC_ENABLE_PMU, PMC_ENABLE_PSEC,
    };
    if PMC_ENABLE_PMU != 0x2000 {
        return TestResult::Fail("PMC_ENABLE_PMU should be 0x2000 per gk104_mc_reset");
    }
    let table = [
        (PMC_ENABLE_PFIFO, 0x0100u32),
        (PMC_ENABLE_PGRAPH, 0x1000u32),
        (PMC_ENABLE_PSEC, 0x4000u32),
        (PMC_ENABLE_PCE0, 0x0040u32),
        (PMC_ENABLE_PMSPDEC, 0x8000u32),
        (PMC_ENABLE_PMSENC, 0x0004_0000u32),
        (PMC_ENABLE_PDISP, 0x4000_0000u32),
    ];
    for (got, want) in table {
        if got != want {
            return TestResult::Fail("PMC_ENABLE engine bit mismatch");
        }
    }
    let others = [
        PMC_ENABLE_PFIFO,
        PMC_ENABLE_PGRAPH,
        PMC_ENABLE_PSEC,
        PMC_ENABLE_PCE0,
        PMC_ENABLE_PMSPDEC,
        PMC_ENABLE_PMSENC,
        PMC_ENABLE_PDISP,
    ];
    for o in others {
        if o == PMC_ENABLE_PMU {
            return TestResult::Fail("PMC_ENABLE_PMU collides with another engine bit");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/pmu", smoke_pmu_enable_bit_matches_nouveau);

// ────────────────────────────────────────────────────────────────
// MMU
// ────────────────────────────────────────────────────────────────

fn smoke_mmu_pte_encode_valid_aperture_and_phys() -> TestResult {
    let p = pte_encode_4k(0x1000_0000, Aperture::Vram, PTE_RO);
    if p & PTE_VALID == 0 {
        return TestResult::Fail("PTE must carry VALID");
    }
    if p & PTE_RO == 0 {
        return TestResult::Fail("PTE must carry RO when requested");
    }
    // Vram aperture = 00 in bits[5:4].
    if (p >> 4) & 0x3 != 0 {
        return TestResult::Fail("Vram aperture must encode 0b00");
    }
    // Sysmem coherent aperture = 01 in bits[5:4].
    let s = pte_encode_4k(0x4000_0000, Aperture::SysCoherent, PTE_VOLATILE);
    if (s >> 4) & 0x3 != 0b01 {
        return TestResult::Fail("SysCoherent aperture must encode 0b01");
    }
    if s & PTE_VOLATILE == 0 {
        return TestResult::Fail("VOLATILE flag must propagate");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/mmu",
    smoke_mmu_pte_encode_valid_aperture_and_phys
);

fn smoke_mmu_pde_encode_points_at_vram_pt() -> TestResult {
    let pde = pde_encode_pt(0x2000_0000);
    if pde & PTE_VALID == 0 {
        return TestResult::Fail("PDE must carry VALID");
    }
    if (pde >> 4) & 0x3 != 0 {
        return TestResult::Fail("PDE-to-PT must use VRAM aperture");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/mmu", smoke_mmu_pde_encode_points_at_vram_pt);

fn smoke_mmu_page_size_constants() -> TestResult {
    if PageSize::Small.bytes() != 4096 {
        return TestResult::Fail("Small page must be 4 KiB");
    }
    if PageSize::Big.bytes() != 64 * 1024 {
        return TestResult::Fail("Big page must be 64 KiB");
    }
    if PageSize::Large.bytes() != 2 * 1024 * 1024 {
        return TestResult::Fail("Large page must be 2 MiB");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/mmu", smoke_mmu_page_size_constants);

// ────────────────────────────────────────────────────────────────
// FB / VRAM
// ────────────────────────────────────────────────────────────────

fn smoke_fb_vram_size_decode_pascal() -> TestResult {
    // PFB_CFG0 high half holds VRAM MiB on Pascal+. Build a synth
    // value: 8 GiB = 8192 MiB → 0x2000.
    let raw = 0x2000u32 << 16;
    let cfg = FbConfig::decode(raw, ChipFamily::Pascal);
    if cfg.vram_mib != 8192 {
        return TestResult::Fail("FB CFG0 high-half decode failed for 8 GiB");
    }
    if cfg.ram_type != RamType::Gddr5X {
        return TestResult::Fail("Pascal ram-type default should be GDDR5X");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/fb", smoke_fb_vram_size_decode_pascal);

fn smoke_fb_ram_type_per_family_classification() -> TestResult {
    if ram_type_for_family(ChipFamily::Turing) != RamType::Gddr6 {
        return TestResult::Fail("Turing default is GDDR6");
    }
    if ram_type_for_family(ChipFamily::Ada) != RamType::Gddr6X {
        return TestResult::Fail("Ada default is GDDR6X");
    }
    if ram_type_for_family(ChipFamily::Volta) != RamType::Hbm2 {
        return TestResult::Fail("Volta default is HBM2");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/fb",
    smoke_fb_ram_type_per_family_classification
);

// ────────────────────────────────────────────────────────────────
// BAR / PRAMIN window
// ────────────────────────────────────────────────────────────────

fn smoke_bar_pramin_window_target_shift() -> TestResult {
    // Caller hands a 4 KiB-aligned phys page; window register
    // stores phys >> 16. PRAMIN window itself is 1 MiB at BAR0
    // offset 0x700000.
    if PRAMIN_WINDOW_BASE != 0x0070_0000 {
        return TestResult::Fail("PRAMIN window base wrong");
    }
    if PBUS_BAR0_WINDOW != 0x0000_1700 {
        return TestResult::Fail("PBUS_BAR0_WINDOW offset wrong");
    }
    let t = bar0_window_target(0x1234_5000);
    if t != 0x1234 {
        return TestResult::Fail("bar0_window_target shift wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/bar", smoke_bar_pramin_window_target_shift);

// ────────────────────────────────────────────────────────────────
// DCB / display
// ────────────────────────────────────────────────────────────────

fn smoke_disp_dcb_entry_decode_dp_over_sor0() -> TestResult {
    // Construct an 8-byte DCB v4 entry: DP encoder (3), i2c=2,
    // heads bitmask=1, connector index=4, OR=1.
    // Packing per dcb_outp_parse:
    //   bits[3:0]   = type (3 = DP)
    //   bits[7:4]   = i2c index (2)
    //   bits[11:8]  = heads bitmask (1)
    //   bits[15:12] = connector index (4)
    //   bits[27:24] = OR (1)
    let head_word: u32 = 3 | (2 << 4) | (1 << 8) | (4 << 12) | (1 << 24);
    let mut raw = [0u8; 8];
    raw[0..4].copy_from_slice(&head_word.to_le_bytes());
    let dcb = decode_dcb_entry(&raw).expect("should decode");
    if dcb.encoder_type != EncoderType::DisplayPort {
        return TestResult::Fail("encoder type should be DisplayPort");
    }
    if dcb.connector_index != 4 {
        return TestResult::Fail("connector index should be 4");
    }
    if dcb.heads != 0x1 {
        return TestResult::Fail("heads bitmask wrong");
    }
    if dcb.or != 1 {
        return TestResult::Fail("OR field wrong");
    }
    if dcb.i2c_index != 2 {
        return TestResult::Fail("i2c index wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/disp",
    smoke_disp_dcb_entry_decode_dp_over_sor0
);

fn smoke_disp_dcb_no_output_sentinel_rejected() -> TestResult {
    let mut raw = [0u8; 8];
    raw[0..4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    if decode_dcb_entry(&raw).is_some() {
        return TestResult::Fail("0xFFFFFFFF sentinel must yield None");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/disp",
    smoke_disp_dcb_no_output_sentinel_rejected
);

fn smoke_disp_dispclass_per_family() -> TestResult {
    if dispclass_for(ChipFamily::Maxwell) != Some(GM200_DISP) {
        return TestResult::Fail("Maxwell dispclass wrong");
    }
    if dispclass_for(ChipFamily::Pascal) != Some(GP102_DISP) {
        return TestResult::Fail("Pascal dispclass wrong");
    }
    if dispclass_for(ChipFamily::Volta) != Some(GV100_DISP) {
        return TestResult::Fail("Volta dispclass wrong");
    }
    if dispclass_for(ChipFamily::Turing) != Some(TU102_DISP) {
        return TestResult::Fail("Turing dispclass wrong");
    }
    if dispclass_for(ChipFamily::Ampere) != Some(GA102_DISP) {
        return TestResult::Fail("Ampere dispclass wrong");
    }
    if dispclass_for(ChipFamily::Ada) != Some(AD102_DISP) {
        return TestResult::Fail("Ada dispclass wrong");
    }
    if dispclass_for(ChipFamily::Fermi).is_some() {
        return TestResult::Fail("Fermi should not have a NV50-family dispclass here");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/disp", smoke_disp_dispclass_per_family);

// ────────────────────────────────────────────────────────────────
// HEAD/SOR register-layout bit pins
// ────────────────────────────────────────────────────────────────

fn smoke_head_register_block_strides() -> TestResult {
    if head_base(0) != PDISP_HEAD_BASE {
        return TestResult::Fail("HEAD[0] base mismatch");
    }
    if head_base(1) != PDISP_HEAD_BASE + PDISP_HEAD_STRIDE {
        return TestResult::Fail("HEAD stride should be 0x400");
    }
    if sor_base(0) != PDISP_SOR_BASE {
        return TestResult::Fail("SOR[0] base mismatch");
    }
    if sor_base(2) != PDISP_SOR_BASE + 2 * PDISP_SOR_STRIDE {
        return TestResult::Fail("SOR stride should be 0x200");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/disp", smoke_head_register_block_strides);

fn smoke_head_mode_field_encoders_pack_correctly() -> TestResult {
    let m = Mode {
        clock_khz: 148500,
        h_display: 1920,
        h_sync_start: 2008,
        h_sync_end: 2052,
        h_total: 2200,
        v_display: 1080,
        v_sync_start: 1084,
        v_sync_end: 1089,
        v_total: 1125,
        flags: ModeFlags {
            hsync_positive: true,
            vsync_positive: true,
            interlaced: false,
            double_scan: false,
        },
    };
    let total = enc_head_total(&m);
    if total & 0xFFFF != 2200 {
        return TestResult::Fail("h_total field bits[15:0] wrong");
    }
    if (total >> 16) & 0xFFFF != 1125 {
        return TestResult::Fail("v_total field bits[31:16] wrong");
    }
    let display = enc_head_display(&m);
    if display & 0xFFFF != 1920 {
        return TestResult::Fail("h_display low half wrong");
    }
    if (display >> 16) & 0xFFFF != 1080 {
        return TestResult::Fail("v_display high half wrong");
    }
    let ss = enc_head_sync_start(&m);
    if ss & 0xFFFF != 2008 || (ss >> 16) & 0xFFFF != 1084 {
        return TestResult::Fail("sync_start packing wrong");
    }
    let se = enc_head_sync_end(&m);
    if se & 0xFFFF != 2052 || (se >> 16) & 0xFFFF != 1089 {
        return TestResult::Fail("sync_end packing wrong");
    }
    // Refresh rate: clock_khz=148500 → 148_500_000 / (2200*1125)
    // = 60 Hz.
    if m.refresh_hz() != 60 {
        return TestResult::Fail("refresh-rate compute wrong for 1080p60");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/disp",
    smoke_head_mode_field_encoders_pack_correctly
);

// ────────────────────────────────────────────────────────────────
// DP AUX framing
// ────────────────────────────────────────────────────────────────

fn smoke_dp_aux_command_codes_match_dp_spec() -> TestResult {
    if AuxCommand::I2cWrite.code() != 0 {
        return TestResult::Fail("I2C_WRITE = 0");
    }
    if AuxCommand::I2cRead.code() != 1 {
        return TestResult::Fail("I2C_READ = 1");
    }
    if AuxCommand::DpcdWrite.code() != 8 {
        return TestResult::Fail("DPCD_WRITE = 8");
    }
    if AuxCommand::DpcdRead.code() != 9 {
        return TestResult::Fail("DPCD_READ = 9");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/disp",
    smoke_dp_aux_command_codes_match_dp_spec
);

fn smoke_dp_aux_header_field_packing() -> TestResult {
    // Read DPCD register 0x000 (DPCD revision), 1 byte. Command =
    // DpcdRead (9), addr = 0, size = 1 → payload-size-minus-1 = 0.
    let h = aux_header(AuxCommand::DpcdRead, 0, 1);
    if h & 0xF != 9 {
        return TestResult::Fail("AUX command low nibble wrong");
    }
    if (h >> 8) & 0x000F_FFFF != 0 {
        return TestResult::Fail("AUX address field should be zero");
    }
    if (h >> 28) & 0xF != 0 {
        return TestResult::Fail("AUX size field should be 0 for 1-byte read");
    }
    // Write DPCD register 0x102 (training pattern), 1 byte.
    let h2 = aux_header(AuxCommand::DpcdWrite, 0x102, 1);
    if h2 & 0xF != 8 {
        return TestResult::Fail("DPCD_WRITE command code");
    }
    if (h2 >> 8) & 0x000F_FFFF != 0x102 {
        return TestResult::Fail("AUX address packing");
    }
    // Larger payload: 16 bytes → size-minus-1 = 15.
    let h3 = aux_header(AuxCommand::I2cRead, 0x50, 16);
    if (h3 >> 28) & 0xF != 15 {
        return TestResult::Fail("16-byte read should pack size-1 = 15");
    }
    if (h3 >> 8) & 0x000F_FFFF != 0x50 {
        return TestResult::Fail("16-byte read address should still be 0x50");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/disp", smoke_dp_aux_header_field_packing);

// ────────────────────────────────────────────────────────────────
// FIFO pushbuffer
// ────────────────────────────────────────────────────────────────

fn smoke_fifo_pushbuffer_header_encoding() -> TestResult {
    // Inc-write to method 0x40 (GP_PUT), 1 word follows.
    let h = pb_header(0x40, 1, PbType::Inc);
    if h & 0xFFFF != 0x40 {
        return TestResult::Fail("method low-16 wrong");
    }
    if (h >> 16) & 0x1FFF != 1 {
        return TestResult::Fail("size field bits[28:16] wrong");
    }
    if (h >> 29) & 0x7 != 1 {
        return TestResult::Fail("Inc type bits should be 0b001");
    }
    let h2 = pb_header(0x100, 4, PbType::NonInc);
    if (h2 >> 29) & 0x7 != 3 {
        return TestResult::Fail("NonInc type bits should be 0b011");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/fifo", smoke_fifo_pushbuffer_header_encoding);

fn smoke_fifo_userd_layout_offsets() -> TestResult {
    if USERD_GP_PUT != 0x40 {
        return TestResult::Fail("USERD.GP_PUT offset must be 0x40");
    }
    if USERD_GP_GET != 0x44 {
        return TestResult::Fail("USERD.GP_GET offset must be 0x44");
    }
    if USERD_SIZE != 4096 {
        return TestResult::Fail("USERD slot is 4 KiB");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/fifo", smoke_fifo_userd_layout_offsets);

fn smoke_fifo_channel_cap_reasonable_for_family() -> TestResult {
    let max_max = channel_cap_for(ChipFamily::Maxwell);
    let ada_max = channel_cap_for(ChipFamily::Ada);
    if max_max < 64 || ada_max < 64 {
        return TestResult::Fail("channel cap too small");
    }
    if max_max > 65536 || ada_max > 65536 {
        return TestResult::Fail("channel cap unreasonably large");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/fifo",
    smoke_fifo_channel_cap_reasonable_for_family
);

// ────────────────────────────────────────────────────────────────
// GR / CE class tables
// ────────────────────────────────────────────────────────────────

fn smoke_gr_class_per_family_is_unique() -> TestResult {
    let classes = [
        graphics_class_for(ChipFamily::Maxwell).unwrap_or(0),
        graphics_class_for(ChipFamily::Pascal).unwrap_or(0),
        graphics_class_for(ChipFamily::Volta).unwrap_or(0),
        graphics_class_for(ChipFamily::Turing).unwrap_or(0),
        graphics_class_for(ChipFamily::Ampere).unwrap_or(0),
        graphics_class_for(ChipFamily::Ada).unwrap_or(0),
    ];
    // No duplicates.
    for i in 0..classes.len() {
        for j in (i + 1)..classes.len() {
            if classes[i] == classes[j] && classes[i] != 0 {
                return TestResult::Fail("duplicate GR class across families");
            }
        }
    }
    if graphics_class_for(ChipFamily::Maxwell) != Some(MAXWELL_A) {
        return TestResult::Fail("Maxwell GR class is MAXWELL_A");
    }
    if graphics_class_for(ChipFamily::Pascal) != Some(PASCAL_A) {
        return TestResult::Fail("Pascal GR class is PASCAL_A");
    }
    if graphics_class_for(ChipFamily::Ampere) != Some(AMPERE_A) {
        return TestResult::Fail("Ampere GR class is AMPERE_A");
    }
    if compute_class_for(ChipFamily::Maxwell).is_none() {
        return TestResult::Fail("compute class must exist for Maxwell");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gr", smoke_gr_class_per_family_is_unique);

fn smoke_ce_class_and_instance_count_per_family() -> TestResult {
    if ce_class_for(ChipFamily::Maxwell).is_none() {
        return TestResult::Fail("Maxwell CE class missing");
    }
    if ce_class_for(ChipFamily::Ada).is_none() {
        return TestResult::Fail("Ada CE class missing");
    }
    if ce_instance_count(ChipFamily::Maxwell) < 1 {
        return TestResult::Fail("Maxwell needs at least 1 CE instance");
    }
    if ce_instance_count(ChipFamily::Ampere) < 4 {
        return TestResult::Fail("Ampere has many CE instances");
    }
    if CE_LAUNCH_DMA == 0 {
        return TestResult::Fail("CE LAUNCH_DMA method must be non-zero");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/ce",
    smoke_ce_class_and_instance_count_per_family
);

// ────────────────────────────────────────────────────────────────
// VBIOS
// ────────────────────────────────────────────────────────────────

use crate::vbios::{
    dcb_header, dcb_table_offset, find_nv_image, parse_image_at, DCB_V30_MAGIC, PCIR_TYPE_NV,
    ROM_SIG_NV, ROM_SIG_PCI,
};

fn smoke_vbios_parse_pci_option_rom_header() -> TestResult {
    // Build a 1 KiB ROM with a single PCIR-described image.
    // image @ 0:
    //   +0x00 .. 0xAA 0x55  (signature)
    //   +0x18 .. PCIR offset = 0x40 (le16)
    // PCIR @ 0x40:
    //   "PCIR"
    //   vendor (le16): 0x10DE
    //   device (le16): 0x1380
    //   ...
    //   +0x10  image-length blocks (le16) = 2  → 1024 bytes
    //   +0x14  type = 0x70 (NV)
    //   +0x15  flags = 0x80 (last)
    let mut rom = [0u8; 1024];
    rom[0..2].copy_from_slice(&ROM_SIG_PCI.to_le_bytes());
    rom[0x18..0x1A].copy_from_slice(&0x40u16.to_le_bytes());
    rom[0x40..0x44].copy_from_slice(b"PCIR");
    rom[0x44..0x46].copy_from_slice(&0x10DEu16.to_le_bytes());
    rom[0x46..0x48].copy_from_slice(&0x1380u16.to_le_bytes());
    rom[0x50..0x52].copy_from_slice(&2u16.to_le_bytes());
    rom[0x54] = PCIR_TYPE_NV;
    rom[0x55] = 0x80;

    let img = match parse_image_at(&rom, 0) {
        Ok(i) => i,
        Err(_) => return TestResult::Fail("parse_image_at failed"),
    };
    if img.image_type != PCIR_TYPE_NV {
        return TestResult::Fail("PCIR image type byte misread");
    }
    if img.size != 1024 {
        return TestResult::Fail("image size = 2 * 512 = 1024");
    }
    if !img.last {
        return TestResult::Fail("PCIR.flags bit 7 means last image");
    }
    match find_nv_image(&rom) {
        Some(_) => TestResult::Pass,
        None => TestResult::Fail("find_nv_image should return the only image"),
    }
}
kernel_test_in!(
    "drivers/nvidia/vbios",
    smoke_vbios_parse_pci_option_rom_header
);

fn smoke_vbios_rejects_unknown_signature() -> TestResult {
    let mut rom = [0u8; 1024];
    // 0xDEAD as signature is not 0xAA55 / 0xBB77 / 0x4E56.
    rom[0..2].copy_from_slice(&0xDEADu16.to_le_bytes());
    match parse_image_at(&rom, 0) {
        Err(crate::vbios::VbiosError::UnknownSignature(0xDEAD)) => TestResult::Pass,
        _ => TestResult::Fail("unknown ROM signature should be rejected"),
    }
}
kernel_test_in!(
    "drivers/nvidia/vbios",
    smoke_vbios_rejects_unknown_signature
);

fn smoke_vbios_dcb_table_offset_and_header() -> TestResult {
    let mut image = [0u8; 256];
    // DCB pointer at image offset 0x36 → DCB header at 0x80.
    image[0x36..0x38].copy_from_slice(&0x80u16.to_le_bytes());
    // DCB v4.1 header.
    image[0x80] = 0x41;
    image[0x81] = 0x20; // header_len
    image[0x82] = 0x04; // entry_count
    image[0x83] = 0x08; // entry_size
    match dcb_table_offset(&image) {
        Some(0x80) => {}
        _ => return TestResult::Fail("DCB offset should be 0x80"),
    }
    let h = match dcb_header(&image, 0x80) {
        Some(h) => h,
        None => return TestResult::Fail("dcb_header decode failed"),
    };
    if h.version != 0x41 || h.entry_count != 4 || h.entry_size != 8 {
        return TestResult::Fail("DCB header fields misread");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/vbios",
    smoke_vbios_dcb_table_offset_and_header
);

fn smoke_vbios_nv_modern_signature_accepted() -> TestResult {
    let mut rom = [0u8; 1024];
    rom[0..2].copy_from_slice(&ROM_SIG_NV.to_le_bytes());
    rom[0x18..0x1A].copy_from_slice(&0x40u16.to_le_bytes());
    rom[0x40..0x44].copy_from_slice(b"PCIR");
    rom[0x50..0x52].copy_from_slice(&1u16.to_le_bytes());
    rom[0x54] = PCIR_TYPE_NV;
    rom[0x55] = 0x80;
    match parse_image_at(&rom, 0) {
        Ok(_) => TestResult::Pass,
        Err(_) => TestResult::Fail("NV-signature image must parse"),
    }
}
kernel_test_in!(
    "drivers/nvidia/vbios",
    smoke_vbios_nv_modern_signature_accepted
);

// ────────────────────────────────────────────────────────────────
// DCB v3.0 — Kepler / early Pascal / some Fermi
// ────────────────────────────────────────────────────────────────
//
// Reference: /home/daniel/git/linux/drivers/gpu/drm/nouveau/
//   nvkm/subdev/bios/dcb.c::dcb_table (v3.0 branch) +
//   dcb_outp_parse (*ver >= 0x20 branch).

use crate::disp::decode_dcb_entry_v30;
use crate::kms::enumerate_dcb_versioned;

fn smoke_dcb_v30_header_signature_and_version() -> TestResult {
    // Build a synthetic DCB v3.0 header at offset 0x80.
    //   dcb+0x00  version  = 0x30
    //   dcb+0x01  hdr_len  = 0x0A
    //   dcb+0x02  cnt      = 0x03
    //   dcb+0x03  ent_size = 0x08
    //   dcb+0x06..0x09 = DCB_V30_MAGIC (0x4edcbdcb, LE)
    // Cite dcb_table: `nvbios_rd32(bios, dcb + 6) == 0x4edcbdcb`.
    let mut image = [0u8; 256];
    image[0x36..0x38].copy_from_slice(&0x80u16.to_le_bytes());
    image[0x80] = 0x30; // version
    image[0x81] = 0x0A; // header_len
    image[0x82] = 0x03; // entry_count
    image[0x83] = 0x08; // entry_size
    image[0x86..0x8A].copy_from_slice(&DCB_V30_MAGIC.to_le_bytes());
    match dcb_table_offset(&image) {
        Some(0x80) => {}
        _ => return TestResult::Fail("DCB v3.0 pointer at 0x36 should yield 0x80"),
    }
    let h = match dcb_header(&image, 0x80) {
        Some(h) => h,
        None => return TestResult::Fail("dcb_header should accept v3.0 with magic"),
    };
    if h.version != 0x30 {
        return TestResult::Fail("version should be 0x30");
    }
    if h.entry_count != 3 {
        return TestResult::Fail("entry_count should be 3");
    }
    if h.entry_size != 8 {
        return TestResult::Fail("entry_size should be 8");
    }
    // Wrong magic should fail.
    image[0x86..0x8A].copy_from_slice(&0xDEADBEEFu32.to_le_bytes());
    if dcb_header(&image, 0x80).is_some() {
        return TestResult::Fail("wrong magic should cause dcb_header to return None");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/vbios",
    smoke_dcb_v30_header_signature_and_version
);

fn smoke_dcb_v30_entry_bit_layout() -> TestResult {
    // DCB v3.0 entries use the same 32-bit identification word as
    // v4.x. Bit layout per dcb_outp_parse (*ver >= 0x20):
    //   bits  3:0  type (encoder)
    //   bits  7:4  i2c_index
    //   bits 11:8  heads bitmask
    //   bits 15:12 connector index
    //   bits 27:24 or (output resource)
    //
    // Encode: TMDS (type=2), i2c=3, heads=0x2, connector=5, OR=2.
    let head_word: u32 = 2 | (3 << 4) | (0x2 << 8) | (5 << 12) | (2 << 24);
    let mut raw = [0u8; 8];
    raw[0..4].copy_from_slice(&head_word.to_le_bytes());
    let entry = match decode_dcb_entry_v30(&raw) {
        Some(e) => e,
        None => return TestResult::Fail("v3.0 entry decode should succeed"),
    };
    if entry.encoder_type != EncoderType::Tmds {
        return TestResult::Fail("encoder type should be TMDS (2)");
    }
    if entry.i2c_index != 3 {
        return TestResult::Fail("i2c_index should be 3");
    }
    if entry.heads != 0x2 {
        return TestResult::Fail("heads bitmask should be 0x2");
    }
    if entry.connector_index != 5 {
        return TestResult::Fail("connector_index should be 5");
    }
    if entry.or != 2 {
        return TestResult::Fail("OR should be 2");
    }
    // Sentinel 0xFFFFFFFF must yield None.
    let mut raw_ff = [0u8; 8];
    raw_ff[0..4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    if decode_dcb_entry_v30(&raw_ff).is_some() {
        return TestResult::Fail("0xFFFFFFFF sentinel must yield None");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/disp", smoke_dcb_v30_entry_bit_layout);

#[allow(clippy::identity_op, clippy::eq_op)]
fn smoke_dcb_mixed_version_table_routing() -> TestResult {
    // Older firmware sometimes writes a v3.0-layout table even when
    // the DCB header says v3.0, while newer firmware uses v4.x.
    // enumerate_dcb_versioned must route correctly in both cases.
    //
    // We verify version routing via decode_dcb_entry_versioned:
    //   - version 0x30 → v3.0 decoder (8-byte entry, no conf word)
    //   - version 0x40 → v4.x decoder (same first-word, conf at +4)
    // Both decoders share the same identification-word bit layout so
    // the same entry bytes decode identically; what matters is that
    // unsupported versions return None.
    //
    // Build a 2-entry raw table:
    //   Entry 0: CRT (type=0), i2c=0, heads=1, conn=0, OR=0.
    //   Entry 1: DP  (type=3), i2c=2, heads=3, conn=4, OR=1.
    let e0: u32 = 0 | (0 << 4) | (1 << 8) | (0 << 12) | (0 << 24);
    let e1: u32 = 3 | (2 << 4) | (3 << 8) | (4 << 12) | (1 << 24);
    let mut raw = [0u8; 16];
    raw[0..4].copy_from_slice(&e0.to_le_bytes());
    raw[8..12].copy_from_slice(&e1.to_le_bytes());

    // Walk with version 0x30 (v3.0).
    let paths_v30 = enumerate_dcb_versioned(&raw, 0x30);
    if paths_v30.len() != 2 {
        return TestResult::Fail("v3.0 walk should yield 2 entries");
    }
    if paths_v30[0].entry.encoder_type != EncoderType::Crt {
        return TestResult::Fail("v3.0 entry 0 should be CRT");
    }
    if paths_v30[1].entry.encoder_type != EncoderType::DisplayPort {
        return TestResult::Fail("v3.0 entry 1 should be DisplayPort");
    }

    // Walk with version 0x40 (v4.x) — same bytes, same result.
    let paths_v40 = enumerate_dcb_versioned(&raw, 0x40);
    if paths_v40.len() != 2 {
        return TestResult::Fail("v4.0 walk should yield 2 entries");
    }

    // Unknown version → decode_dcb_entry_versioned must yield None
    // for every entry, so the walk produces 0 paths.
    let paths_unk = enumerate_dcb_versioned(&raw, 0x20);
    if !paths_unk.is_empty() {
        return TestResult::Fail("unsupported version should produce no entries");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/kms", smoke_dcb_mixed_version_table_routing);

// ────────────────────────────────────────────────────────────────
// DP link training
// ────────────────────────────────────────────────────────────────

use crate::dp::{
    link_rate_gbps_x10, LaneStatus, LinkStatus, LtMachine, LtPhase, DPCD_LANE_COUNT_SET,
    DPCD_LINK_BW_SET, DPCD_TRAINING_PATTERN_SET, LINK_BW_1_62, LINK_BW_2_7, LINK_BW_5_4,
    LINK_BW_8_1, STATUS_CHANNEL_EQ_DONE, STATUS_CR_DONE, STATUS_SYMBOL_LOCKED, TRAINING_PATTERN_1,
    TRAINING_PATTERN_2, TRAINING_PATTERN_4,
};

fn smoke_dp_link_status_decodes_per_lane() -> TestResult {
    // Lane 0: CR + EQ + SYMBOL_LOCKED.
    // Lane 1: CR only.
    // Lane 2/3: nothing.
    let b202 =
        (STATUS_CR_DONE | STATUS_CHANNEL_EQ_DONE | STATUS_SYMBOL_LOCKED) | (STATUS_CR_DONE << 4);
    let b203 = 0;
    let b204 = 0x01; // interlane_aligned
    let s = LinkStatus::decode(b202, b203, b204);
    if !s.lanes[0].cr_done || !s.lanes[0].channel_eq_done || !s.lanes[0].symbol_locked {
        return TestResult::Fail("lane 0 decode wrong");
    }
    if !s.lanes[1].cr_done || s.lanes[1].channel_eq_done {
        return TestResult::Fail("lane 1 decode wrong");
    }
    if s.lanes[2].cr_done || s.lanes[3].cr_done {
        return TestResult::Fail("lanes 2/3 should be zero");
    }
    if !s.interlane_aligned {
        return TestResult::Fail("interlane_aligned bit decode wrong");
    }
    if !s.cr_done_on(2) {
        return TestResult::Fail("cr_done_on(2) should be true");
    }
    if s.cr_done_on(4) {
        return TestResult::Fail("cr_done_on(4) should be false (lanes 2/3 not done)");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/dp", smoke_dp_link_status_decodes_per_lane);

fn smoke_dp_lt_state_machine_cr_then_eq_succeeds() -> TestResult {
    let mut m = LtMachine::new(LINK_BW_2_7, 4);
    if m.phase != LtPhase::CrStart {
        return TestResult::Fail("initial phase should be CrStart");
    }
    // CrStart → CrPoll (no status check yet).
    m.step(LinkStatus::decode(0, 0, 0));
    if m.phase != LtPhase::CrPoll {
        return TestResult::Fail("CrStart should advance to CrPoll");
    }
    // CrPoll with CR_DONE on all 4 lanes → EqStart.
    let cr_done_all = STATUS_CR_DONE | (STATUS_CR_DONE << 4);
    m.step(LinkStatus::decode(cr_done_all, cr_done_all, 0));
    if m.phase != LtPhase::EqStart {
        return TestResult::Fail("CR done on all lanes should advance to EqStart");
    }
    // EqStart → EqPoll.
    m.step(LinkStatus::decode(cr_done_all, cr_done_all, 0));
    if m.phase != LtPhase::EqPoll {
        return TestResult::Fail("EqStart should advance to EqPoll");
    }
    // EqPoll with EQ + symbol_locked + interlane_aligned → Done.
    let eq_done_nibble = STATUS_CR_DONE | STATUS_CHANNEL_EQ_DONE | STATUS_SYMBOL_LOCKED;
    let eq_all = eq_done_nibble | (eq_done_nibble << 4);
    m.step(LinkStatus::decode(eq_all, eq_all, 0x01));
    if m.phase != LtPhase::Done {
        return TestResult::Fail("EQ done on all lanes should advance to Done");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/dp",
    smoke_dp_lt_state_machine_cr_then_eq_succeeds
);

fn smoke_dp_lt_voltage_bumps_until_failed() -> TestResult {
    // Sink never asserts CR_DONE. After 5 attempts at each
    // voltage level and we run out (voltage > 3), state should
    // be Failed.
    let mut m = LtMachine::new(LINK_BW_5_4, 4);
    m.step(LinkStatus::decode(0, 0, 0)); // CrStart → CrPoll
                                         // 20 polls (5 per level, 4 levels) all show no CR.
    for _ in 0..30 {
        m.step(LinkStatus::decode(0, 0, 0));
        if m.phase == LtPhase::Failed {
            break;
        }
    }
    if m.phase != LtPhase::Failed {
        return TestResult::Fail("CR never converged → must end Failed");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/dp", smoke_dp_lt_voltage_bumps_until_failed);

fn smoke_dp_link_rate_table_matches_dpcd_encoding() -> TestResult {
    // DPCD spec: 0x06=1.62, 0x0A=2.7, 0x14=5.4, 0x1E=8.1
    if link_rate_gbps_x10(LINK_BW_1_62) != 16 {
        return TestResult::Fail("1.62 Gbps → 16");
    }
    if link_rate_gbps_x10(LINK_BW_2_7) != 27 {
        return TestResult::Fail("2.7 Gbps → 27");
    }
    if link_rate_gbps_x10(LINK_BW_5_4) != 54 {
        return TestResult::Fail("5.4 Gbps → 54");
    }
    if link_rate_gbps_x10(LINK_BW_8_1) != 81 {
        return TestResult::Fail("8.1 Gbps → 81");
    }
    if link_rate_gbps_x10(0xFF) != 0 {
        return TestResult::Fail("unknown rate → 0");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/dp",
    smoke_dp_link_rate_table_matches_dpcd_encoding
);

fn smoke_dp_dpcd_address_constants_match_spec() -> TestResult {
    if DPCD_TRAINING_PATTERN_SET != 0x0102 {
        return TestResult::Fail("DPCD TRAINING_PATTERN_SET = 0x102");
    }
    if DPCD_LINK_BW_SET != 0x0100 {
        return TestResult::Fail("DPCD LINK_BW_SET = 0x100");
    }
    if DPCD_LANE_COUNT_SET != 0x0101 {
        return TestResult::Fail("DPCD LANE_COUNT_SET = 0x101");
    }
    if TRAINING_PATTERN_1 != 1 || TRAINING_PATTERN_2 != 2 || TRAINING_PATTERN_4 != 4 {
        return TestResult::Fail("training-pattern codes mismatch DP spec");
    }
    let _ = LaneStatus::decode(0);
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/dp",
    smoke_dp_dpcd_address_constants_match_spec
);

// ────────────────────────────────────────────────────────────────
// HPD debouncer
// ────────────────────────────────────────────────────────────────

use crate::hpd::{HpdDebouncer, HpdEvent, HpdOutcome, HpdSource, HpdState};

fn smoke_hpd_idle_connect_starts_debouncing() -> TestResult {
    let mut d = HpdDebouncer::new(HpdSource(0), 100);
    if d.state != HpdState::Idle {
        return TestResult::Fail("initial state must be Idle");
    }
    let outcome = d.handle(HpdEvent::Connect, 1000);
    if outcome != HpdOutcome::Stable {
        return TestResult::Fail("Idle → Connect should not fire BecameConnected yet");
    }
    if d.state != HpdState::Debouncing {
        return TestResult::Fail("Connect must arm Debouncing");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/hpd",
    smoke_hpd_idle_connect_starts_debouncing
);

fn smoke_hpd_debounce_window_expires_to_connected() -> TestResult {
    let mut d = HpdDebouncer::new(HpdSource(1), 100);
    d.handle(HpdEvent::Connect, 0);
    // Half-way through the window: still Stable.
    if d.poll(50) != HpdOutcome::Stable {
        return TestResult::Fail("Halfway through window should be Stable");
    }
    if d.state != HpdState::Debouncing {
        return TestResult::Fail("Halfway through window state remains Debouncing");
    }
    // Window expired: BecameConnected.
    if d.poll(101) != HpdOutcome::BecameConnected {
        return TestResult::Fail("Window expired should fire BecameConnected");
    }
    if d.state != HpdState::Connected {
        return TestResult::Fail("After firing, state should be Connected");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/hpd",
    smoke_hpd_debounce_window_expires_to_connected
);

fn smoke_hpd_bouncy_connect_disconnect_drops_to_idle() -> TestResult {
    let mut d = HpdDebouncer::new(HpdSource(2), 100);
    d.handle(HpdEvent::Connect, 0);
    let o = d.handle(HpdEvent::Disconnect, 30);
    if o != HpdOutcome::Stable {
        return TestResult::Fail("Bouncy disconnect should be Stable");
    }
    if d.state != HpdState::Idle {
        return TestResult::Fail("Bounce must roll back to Idle");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/hpd",
    smoke_hpd_bouncy_connect_disconnect_drops_to_idle
);

fn smoke_hpd_disconnect_from_connected_fires_becamedisconnected() -> TestResult {
    let mut d = HpdDebouncer::new(HpdSource(3), 100);
    d.handle(HpdEvent::Connect, 0);
    let _ = d.poll(200);
    if d.state != HpdState::Connected {
        return TestResult::Fail("preconditioning to Connected");
    }
    let o = d.handle(HpdEvent::Disconnect, 1000);
    if o != HpdOutcome::BecameDisconnected {
        return TestResult::Fail("Connected → Disconnect must fire BecameDisconnected");
    }
    if d.state != HpdState::Idle {
        return TestResult::Fail("Disconnect resets to Idle");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/hpd",
    smoke_hpd_disconnect_from_connected_fires_becamedisconnected
);

fn smoke_hpd_short_pulse_when_connected_emits_shortpulse() -> TestResult {
    let mut d = HpdDebouncer::new(HpdSource(4), 50);
    d.handle(HpdEvent::Connect, 0);
    let _ = d.poll(100);
    let o = d.handle(HpdEvent::ShortPulse, 500);
    if o != HpdOutcome::ShortPulse {
        return TestResult::Fail("ShortPulse on Connected must emit ShortPulse");
    }
    if d.state != HpdState::Connected {
        return TestResult::Fail("ShortPulse does not transition state");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/hpd",
    smoke_hpd_short_pulse_when_connected_emits_shortpulse
);

// ────────────────────────────────────────────────────────────────
// GSP (Turing+)
// ────────────────────────────────────────────────────────────────

use crate::gsp::{Gsp, GspRpcRing, FBIF_OFFSET, WPR2_HI_SCRATCH};

fn smoke_gsp_present_only_on_turing_plus() -> TestResult {
    if !Gsp::family_has_gsp(ChipFamily::Turing) {
        return TestResult::Fail("Turing has GSP");
    }
    if !Gsp::family_has_gsp(ChipFamily::Ampere) {
        return TestResult::Fail("Ampere has GSP");
    }
    if !Gsp::family_has_gsp(ChipFamily::Ada) {
        return TestResult::Fail("Ada has GSP");
    }
    if Gsp::family_has_gsp(ChipFamily::Pascal) {
        return TestResult::Fail("Pascal does NOT have GSP");
    }
    if Gsp::family_has_gsp(ChipFamily::Maxwell) {
        return TestResult::Fail("Maxwell does NOT have GSP");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp", smoke_gsp_present_only_on_turing_plus);

fn smoke_gsp_register_constants_pinned() -> TestResult {
    if WPR2_HI_SCRATCH != 0x001F_A828 {
        return TestResult::Fail("WPR2_HI_SCRATCH offset must match tu102.c line 0x1fa828");
    }
    if FBIF_OFFSET != 0x0000_0600 {
        return TestResult::Fail("FBIF offset wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp", smoke_gsp_register_constants_pinned);

fn smoke_gsp_rpc_ring_empty_full_invariants() -> TestResult {
    // Page-index ring with 8 message slots.
    let mut r = GspRpcRing::new(0x1000_0000, 8);
    if !r.is_empty() || r.used() != 0 {
        return TestResult::Fail("fresh ring must be empty");
    }
    // One slot kept empty: 8 slots -> 7 usable.
    if r.free() != 7 || r.is_full(7) {
        return TestResult::Fail("fresh ring must have count-1 free slots");
    }
    // Advance the write pointer by 3 messages.
    r.wptr = 3;
    if r.is_empty() || r.used() != 3 || r.free() != 4 {
        return TestResult::Fail("used/free must track the page-index pointers");
    }
    if !r.is_full(5) {
        return TestResult::Fail("a 5-slot message must not fit in 4 free slots");
    }
    // Entry offsets are one page apart, starting one page in.
    if GspRpcRing::entry_offset(0) != 0x1000 || GspRpcRing::entry_offset(2) != 0x3000 {
        return TestResult::Fail("entry offsets must be entry_off + idx*page");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/gsp",
    smoke_gsp_rpc_ring_empty_full_invariants
);

// ────────────────────────────────────────────────────────────────
// KMS — connector enumeration + CRTC picking
// ────────────────────────────────────────────────────────────────

use crate::kms::{
    build_path, driveable, enumerate_dcb, lookup_connector_type, pick_crtc, EnumeratedPath,
    MAX_DCB_ENTRIES,
};

fn smoke_kms_enumerate_dcb_walks_multiple_entries() -> TestResult {
    // Two valid entries + one 0xFFFF sentinel.
    let mut raw = [0u8; 24];
    // Entry 0: HDMI encoder (6) + i2c=1 + heads=1 + conn=3 +
    // OR=1.
    let e0: u32 = 6 | (1 << 4) | (1 << 8) | (3 << 12) | (1 << 24);
    raw[0..4].copy_from_slice(&e0.to_le_bytes());
    // Entry 1: DP encoder (3) + i2c=2 + heads=3 + conn=4 + OR=2.
    let e1: u32 = 3 | (2 << 4) | (3 << 8) | (4 << 12) | (2 << 24);
    raw[8..12].copy_from_slice(&e1.to_le_bytes());
    // Entry 2: sentinel.
    raw[16..20].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    let paths = enumerate_dcb(&raw);
    if paths.len() != 2 {
        return TestResult::Fail("should enumerate exactly two non-sentinel entries");
    }
    if paths[0].entry.encoder_type != EncoderType::Hdmi {
        return TestResult::Fail("entry 0 should be HDMI");
    }
    if paths[1].entry.encoder_type != EncoderType::DisplayPort {
        return TestResult::Fail("entry 1 should be DP");
    }
    if paths[1].valid_crtcs != 0x3 {
        return TestResult::Fail("DP entry heads bitmask 0b11");
    }
    if MAX_DCB_ENTRIES < 2 {
        return TestResult::Fail("MAX_DCB_ENTRIES too small");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/kms",
    smoke_kms_enumerate_dcb_walks_multiple_entries
);

fn smoke_kms_pick_crtc_intersects_valid_and_available() -> TestResult {
    // Path supports CRTCs 0 + 1; 0 is unavailable, 1 is free.
    let p = EnumeratedPath {
        dcb_index: 0,
        entry: DcbEntry {
            encoder_type: EncoderType::Hdmi,
            connector_index: 3,
            or: 1,
            i2c_index: 0,
            heads: 0b11,
        },
        valid_crtcs: 0b11,
    };
    match pick_crtc(&p, 0b10) {
        Some(1) => {}
        _ => return TestResult::Fail("should pick CRTC 1"),
    }
    if pick_crtc(&p, 0).is_some() {
        return TestResult::Fail("no available CRTCs → None");
    }
    if pick_crtc(&p, 0b100).is_some() {
        return TestResult::Fail("no overlap → None");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/kms",
    smoke_kms_pick_crtc_intersects_valid_and_available
);

fn smoke_kms_driveable_filters_external_and_unknown() -> TestResult {
    let paths = [
        EnumeratedPath {
            dcb_index: 0,
            entry: DcbEntry {
                encoder_type: EncoderType::DisplayPort,
                connector_index: 4,
                or: 0,
                i2c_index: 0,
                heads: 0x1,
            },
            valid_crtcs: 0x1,
        },
        EnumeratedPath {
            dcb_index: 1,
            entry: DcbEntry {
                encoder_type: EncoderType::External,
                connector_index: 0,
                or: 0,
                i2c_index: 0,
                heads: 0,
            },
            valid_crtcs: 0,
        },
        EnumeratedPath {
            dcb_index: 2,
            entry: DcbEntry {
                encoder_type: EncoderType::Unknown(0xFF),
                connector_index: 0,
                or: 0,
                i2c_index: 0,
                heads: 0,
            },
            valid_crtcs: 0,
        },
    ];
    let out = driveable(&paths);
    if out.len() != 1 {
        return TestResult::Fail("only the DP entry survives the filter");
    }
    if out[0].entry.encoder_type != EncoderType::DisplayPort {
        return TestResult::Fail("DP entry must remain");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/kms",
    smoke_kms_driveable_filters_external_and_unknown
);

fn smoke_kms_build_path_carries_ids() -> TestResult {
    let p = EnumeratedPath {
        dcb_index: 3,
        entry: DcbEntry {
            encoder_type: EncoderType::Hdmi,
            connector_index: 3,
            or: 2,
            i2c_index: 1,
            heads: 0x1,
        },
        valid_crtcs: 0x1,
    };
    let path = build_path(&p, 0);
    if path.connector_id != 3 {
        return TestResult::Fail("connector_id should be DCB index");
    }
    if path.encoder_id != 2 {
        return TestResult::Fail("encoder_id should be the OR field");
    }
    if path.crtc_id != 0 {
        return TestResult::Fail("crtc_id should be the picked index");
    }
    if path.encoder_type != EncoderType::Hdmi {
        return TestResult::Fail("encoder_type propagates");
    }
    // Lookup table sanity: index 4/5 → DP, index 6 → eDP.
    if lookup_connector_type(4) != crate::disp::ConnectorType::DisplayPort {
        return TestResult::Fail("connector index 4 should be DisplayPort");
    }
    if lookup_connector_type(6) != crate::disp::ConnectorType::Edp {
        return TestResult::Fail("connector index 6 should be Edp");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/kms", smoke_kms_build_path_carries_ids);

// ────────────────────────────────────────────────────────────────
// SEC2
// ────────────────────────────────────────────────────────────────

use crate::sec2::Sec2Cmd;

fn smoke_sec2_cmd_ids_pinned() -> TestResult {
    if Sec2Cmd::LoadFw as u32 != 0x0001 {
        return TestResult::Fail("LoadFw cmd id");
    }
    if Sec2Cmd::BootWpr2 as u32 != 0x0002 {
        return TestResult::Fail("BootWpr2 cmd id");
    }
    if Sec2Cmd::HdcpKx as u32 != 0x0010 {
        return TestResult::Fail("HdcpKx cmd id");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/sec2", smoke_sec2_cmd_ids_pinned);

// ────────────────────────────────────────────────────────────────
// Fence — monotonic completion tracking
// ────────────────────────────────────────────────────────────────

use crate::fence::{
    Fence, SEMAPHOREA, SEMAPHOREB, SEMAPHOREC, SEMAPHORED, SEMAPHORED_ACQUIRE_GEQ,
    SEMAPHORED_RELEASE,
};

fn smoke_fence_seqno_allocates_monotonically() -> TestResult {
    let f = Fence::new(0x1000_0000);
    let a = f.alloc_seqno();
    let b = f.alloc_seqno();
    let c = f.alloc_seqno();
    if a >= b || b >= c {
        return TestResult::Fail("seqno must monotonically increase");
    }
    if a != 1 || b != 2 || c != 3 {
        return TestResult::Fail("first seqnos should be 1, 2, 3");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/fence",
    smoke_fence_seqno_allocates_monotonically
);

fn smoke_fence_observe_signalled_monotonic_max() -> TestResult {
    let f = Fence::new(0);
    let _ = f.alloc_seqno(); // 1
    let _ = f.alloc_seqno(); // 2
    f.observe_signalled(2);
    if !f.is_signalled(1) || !f.is_signalled(2) {
        return TestResult::Fail("1 and 2 should be signalled");
    }
    if f.is_signalled(3) {
        return TestResult::Fail("3 should not be signalled yet");
    }
    // Out-of-order delivery: observing a lower seqno must not
    // regress the watermark.
    f.observe_signalled(1);
    if !f.is_signalled(2) {
        return TestResult::Fail("watermark cannot regress");
    }
    if f.highwater() != 2 {
        return TestResult::Fail("highwater stays at 2");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/fence",
    smoke_fence_observe_signalled_monotonic_max
);

fn smoke_fence_semaphore_method_offsets_match_class_header() -> TestResult {
    if SEMAPHOREA != 0x0010 {
        return TestResult::Fail("SEMAPHOREA at method 0x10");
    }
    if SEMAPHOREB != 0x0014 {
        return TestResult::Fail("SEMAPHOREB at method 0x14");
    }
    if SEMAPHOREC != 0x0018 {
        return TestResult::Fail("SEMAPHOREC at method 0x18");
    }
    if SEMAPHORED != 0x001C {
        return TestResult::Fail("SEMAPHORED at method 0x1C");
    }
    if SEMAPHORED_RELEASE != 1 {
        return TestResult::Fail("RELEASE opcode = 1");
    }
    if SEMAPHORED_ACQUIRE_GEQ != 4 {
        return TestResult::Fail("ACQUIRE_GEQ opcode = 4");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/fence",
    smoke_fence_semaphore_method_offsets_match_class_header
);

// ────────────────────────────────────────────────────────────────
// Flip — page flipping + VBLANK
// ────────────────────────────────────────────────────────────────

use crate::flip::{FlipQueue, FlipRequest, HEAD_INTR_STATUS, HEAD_INTR_VBLANK};

fn smoke_flip_enqueue_dequeue_round_trip() -> TestResult {
    let q = FlipQueue::new();
    if q.has_pending() {
        return TestResult::Fail("fresh queue must not be pending");
    }
    let r = FlipRequest {
        fb_phys: 0x2000_0000,
        pitch: 1920 * 4,
        format: 0x4,
        seqno: 0x1234_5678_9ABC_DEF0,
    };
    if !q.enqueue(&r) {
        return TestResult::Fail("first enqueue must succeed");
    }
    if !q.has_pending() {
        return TestResult::Fail("queue has a pending flip");
    }
    let r2 = FlipRequest {
        fb_phys: 0x3000_0000,
        pitch: 1920 * 4,
        format: 0x4,
        seqno: 0xDEAD_BEEF_F00D_BEEF,
    };
    if q.enqueue(&r2) {
        return TestResult::Fail("second enqueue must reject while pending");
    }
    match q.on_vblank(42) {
        Some(0x1234_5678_9ABC_DEF0) => {}
        _ => return TestResult::Fail("on_vblank should return enqueued seqno"),
    }
    if q.vblank_counter() != 42 {
        return TestResult::Fail("vblank_counter should advance");
    }
    if q.has_pending() {
        return TestResult::Fail("queue should be drained");
    }
    if q.on_vblank(43).is_some() {
        return TestResult::Fail("idle VBLANK should return None");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/flip", smoke_flip_enqueue_dequeue_round_trip);

fn smoke_flip_head_vblank_interrupt_bit_layout() -> TestResult {
    if HEAD_INTR_VBLANK != 1 << 4 {
        return TestResult::Fail("VBLANK bit at position 4");
    }
    if HEAD_INTR_STATUS != 0x0000_0090 {
        return TestResult::Fail("HEAD IRQ status offset 0x90");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/flip",
    smoke_flip_head_vblank_interrupt_bit_layout
);

// ────────────────────────────────────────────────────────────────
// Pushbuffer assembly
// ────────────────────────────────────────────────────────────────

use crate::ce::{
    CE_LINE_COUNT, CE_LINE_LENGTH_IN, CE_OFFSET_IN_LOWER, CE_OFFSET_IN_UPPER, CE_OFFSET_OUT_LOWER,
    CE_OFFSET_OUT_UPPER,
};
use crate::pb::{append_fence_release, PbBuilder, PbError};

fn smoke_pb_builder_writes_method_then_data_words() -> TestResult {
    let mut buf = [0u8; 64];
    let mut pb = PbBuilder::new(&mut buf);
    if !pb.is_empty() {
        return TestResult::Fail("fresh PbBuilder is empty");
    }
    // Inc-write to CE_OFFSET_IN_UPPER, 2 words.
    pb.write_inc(CE_OFFSET_IN_UPPER, &[0xAAAA_AAAA, 0xBBBB_BBBB])
        .unwrap();
    if pb.len() != 12 {
        return TestResult::Fail("Should have written header + 2 data = 12 bytes");
    }
    // Decode the header back: method = CE_OFFSET_IN_UPPER (0x400),
    // size = 2, type = Inc (1).
    let hdr = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if hdr & 0xFFFF != CE_OFFSET_IN_UPPER as u32 {
        return TestResult::Fail("method low-16 in header word");
    }
    if (hdr >> 16) & 0x1FFF != 2 {
        return TestResult::Fail("size field");
    }
    if (hdr >> 29) & 0x7 != 1 {
        return TestResult::Fail("Inc type");
    }
    // Data word 0 = 0xAAAAAAAA, data word 1 = 0xBBBBBBBB.
    let w0 = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let w1 = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    if w0 != 0xAAAA_AAAA || w1 != 0xBBBB_BBBB {
        return TestResult::Fail("data words");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/pb",
    smoke_pb_builder_writes_method_then_data_words
);

fn smoke_pb_builder_rejects_overflow() -> TestResult {
    let mut buf = [0u8; 12];
    let mut pb = PbBuilder::new(&mut buf);
    // Header + 2 words = 12 bytes — fits.
    pb.write_inc(CE_OFFSET_IN_UPPER, &[0, 0]).unwrap();
    // Next write would overflow.
    match pb.write_inc(CE_OFFSET_OUT_UPPER, &[0]) {
        Err(PbError::BufferFull) => TestResult::Pass,
        _ => TestResult::Fail("overflow should yield BufferFull"),
    }
}
kernel_test_in!("drivers/nvidia/pb", smoke_pb_builder_rejects_overflow);

fn smoke_pb_ce_copy_descriptor_full_assembly() -> TestResult {
    // Build a complete CE copy pushbuffer: src/dst 64b, line
    // length + count, LAUNCH_DMA.
    let mut buf = [0u8; 128];
    let mut pb = PbBuilder::new(&mut buf);
    let src: u64 = 0x1234_5678_9ABC_DEF0;
    let dst: u64 = 0x4000_0000_FACE_B00C;
    pb.write_inc(
        CE_OFFSET_IN_UPPER,
        &[(src >> 32) as u32, (src & 0xFFFF_FFFF) as u32],
    )
    .unwrap();
    pb.write_inc(
        CE_OFFSET_OUT_UPPER,
        &[(dst >> 32) as u32, (dst & 0xFFFF_FFFF) as u32],
    )
    .unwrap();
    pb.write_inc(CE_LINE_LENGTH_IN, &[4096]).unwrap();
    pb.write_inc(CE_LINE_COUNT, &[1]).unwrap();
    pb.write_inc(CE_LAUNCH_DMA, &[crate::ce::CE_FLAGS_BLOCKING])
        .unwrap();
    // Bytes written: 5 headers (4 each) + 2+2+1+1+1 data (4 each) = 20+28 = 48.
    if pb.len() != 48 {
        return TestResult::Fail("expected total 48 bytes for full CE copy descriptor");
    }
    // Verify CE_OFFSET_IN_LOWER / CE_OFFSET_OUT_LOWER constants
    // are consistent with the upper/+4 placement.
    if CE_OFFSET_IN_LOWER != CE_OFFSET_IN_UPPER + 4 {
        return TestResult::Fail("CE_OFFSET_IN_LOWER must follow UPPER by 4");
    }
    if CE_OFFSET_OUT_LOWER != CE_OFFSET_OUT_UPPER + 4 {
        return TestResult::Fail("CE_OFFSET_OUT_LOWER must follow UPPER by 4");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/pb",
    smoke_pb_ce_copy_descriptor_full_assembly
);

fn smoke_pb_append_fence_release_emits_four_word_block() -> TestResult {
    let mut buf = [0u8; 32];
    let mut pb = PbBuilder::new(&mut buf);
    let sem: u64 = 0x9999_8888_7777_6666;
    let seq: u32 = 0xCAFE_F00D;
    append_fence_release(&mut pb, sem, seq).unwrap();
    // Header (4) + 4 data words = 20 bytes total.
    if pb.len() != 20 {
        return TestResult::Fail("fence release block should be 20 bytes");
    }
    let w_high = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let w_low = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    let w_payload = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
    let w_op = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
    if w_high != ((sem >> 32) as u32) {
        return TestResult::Fail("SEMAPHOREA word should be high-half of address");
    }
    if w_low != (sem as u32) {
        return TestResult::Fail("SEMAPHOREB word should be low-half of address");
    }
    if w_payload != seq {
        return TestResult::Fail("SEMAPHOREC word should be payload");
    }
    if w_op != 1 {
        return TestResult::Fail("SEMAPHORED word should be RELEASE (1)");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/pb",
    smoke_pb_append_fence_release_emits_four_word_block
);

// ────────────────────────────────────────────────────────────────
// EDID-over-AUX
// ────────────────────────────────────────────────────────────────

use crate::edid_aux::{
    aux_header_for_edid_read, aux_header_for_segment_select, validate_block, DDC_ADDR_EDID,
    DDC_ADDR_SEGMENT, EDID_BLOCK_SIZE,
};

fn smoke_edid_aux_addresses_and_block_size() -> TestResult {
    if DDC_ADDR_EDID != 0x50 {
        return TestResult::Fail("EDID at I²C addr 0x50");
    }
    if DDC_ADDR_SEGMENT != 0x30 {
        return TestResult::Fail("E-EDID segment register at 0x30");
    }
    if EDID_BLOCK_SIZE != 128 {
        return TestResult::Fail("EDID block size is 128 bytes");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/edid_aux",
    smoke_edid_aux_addresses_and_block_size
);

fn smoke_edid_aux_read_header_packs_correctly() -> TestResult {
    let h = aux_header_for_edid_read(0, 16);
    // Low nibble = I2cRead (1).
    if h & 0xF != 1 {
        return TestResult::Fail("AUX command should be I2cRead");
    }
    if (h >> 8) & 0x000F_FFFF != DDC_ADDR_EDID {
        return TestResult::Fail("address field should be 0x50");
    }
    // size 16 → size-minus-1 = 15, packed in bits[31:28].
    if (h >> 28) & 0xF != 15 {
        return TestResult::Fail("size field should be 15");
    }
    let s = aux_header_for_segment_select();
    if s & 0xF != 0 {
        return TestResult::Fail("segment-select uses I2cWrite (0)");
    }
    if (s >> 8) & 0x000F_FFFF != DDC_ADDR_SEGMENT {
        return TestResult::Fail("segment register at 0x30");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/edid_aux",
    smoke_edid_aux_read_header_packs_correctly
);

fn smoke_edid_block_signature_and_checksum_validation() -> TestResult {
    let mut block = [0u8; EDID_BLOCK_SIZE];
    // Valid header.
    block[0..8].copy_from_slice(&[0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00]);
    // Make the last byte the checksum so the sum is zero mod 256.
    let mut sum: u8 = 0;
    for b in block[..127].iter() {
        sum = sum.wrapping_add(*b);
    }
    block[127] = 0u8.wrapping_sub(sum);
    if validate_block(&block).is_err() {
        return TestResult::Fail("valid EDID block must pass validation");
    }
    // Break the checksum.
    block[127] = block[127].wrapping_add(1);
    if validate_block(&block).is_ok() {
        return TestResult::Fail("corrupt checksum must be detected");
    }
    // Break the signature.
    block[0] = 0xAA;
    if validate_block(&block).is_ok() {
        return TestResult::Fail("bad signature must be detected");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/edid_aux",
    smoke_edid_block_signature_and_checksum_validation
);

// ────────────────────────────────────────────────────────────────
// Live VBLANK + page-flip (item 14)
// ────────────────────────────────────────────────────────────────

use crate::flip::stage_flip;

fn smoke_flip_stage_flip_writes_offset_and_update() -> TestResult {
    let mut buf = [0u8; 32];
    let pb_len = {
        let mut pb = PbBuilder::new(&mut buf);
        stage_flip(&mut pb, 0, 0x1234_5600).unwrap();
        pb.len()
    };
    // 2 blocks, 1 word each → 8 + 8 = 16 bytes.
    if pb_len != 16 {
        return TestResult::Fail("flip should emit 16 bytes");
    }
    // First data word: HEAD_SET_OFFSET data = fb_offset_bytes >> 8.
    let off = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if off != (0x1234_5600u32 >> 8) {
        return TestResult::Fail("OFFSET data should be fb_phys >> 8");
    }
    // Second block: UPDATE method.
    let hdr_upd = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    use crate::disp::nv50::NV507D_UPDATE;
    if hdr_upd & 0xFFFF != NV507D_UPDATE as u32 {
        return TestResult::Fail("second block should be UPDATE");
    }
    if (hdr_upd >> 16) & 0x1FFF != 1 {
        return TestResult::Fail("UPDATE has 1 data word");
    }
    let upd_data = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
    if upd_data != 0 {
        return TestResult::Fail("interlock should be 0");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/flip",
    smoke_flip_stage_flip_writes_offset_and_update
);

fn smoke_flip_queue_present_then_vblank_round_trip() -> TestResult {
    let q = FlipQueue::new();
    let r = FlipRequest {
        fb_phys: 0x4000_0000,
        pitch: 1920 * 4,
        format: 0x4,
        seqno: 0xDEAD_BEEF_0042,
    };
    if !q.enqueue(&r) {
        return TestResult::Fail("first enqueue should succeed");
    }
    // Second enqueue rejected.
    if q.enqueue(&r) {
        return TestResult::Fail("second enqueue should be rejected");
    }
    // on_vblank pops the request.
    match q.on_vblank(100) {
        Some(s) if s == r.seqno => {}
        _ => return TestResult::Fail("on_vblank should return enqueued seqno"),
    }
    if q.has_pending() {
        return TestResult::Fail("queue empty after VBLANK fire");
    }
    if q.vblank_counter() != 100 {
        return TestResult::Fail("vblank counter advanced");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/flip",
    smoke_flip_queue_present_then_vblank_round_trip
);

// ────────────────────────────────────────────────────────────────
// BIOS connector-table parse (item 13)
// ────────────────────────────────────────────────────────────────

use crate::vbios::{
    connector_entry, connector_table_header, connector_table_offset, DCB_CONN_TABLE_PTR_OFFSET,
};

fn smoke_vbios_connector_table_pointer_decode() -> TestResult {
    if DCB_CONN_TABLE_PTR_OFFSET != 0x14 {
        return TestResult::Fail("connector-table ptr at DCB+0x14");
    }
    // Build a synthetic image with a DCB header at 0x80 + a conn
    // pointer at 0x80+0x14 = 0x94 pointing to 0x100.
    let mut image = [0u8; 256];
    image[0x80] = 0x41;
    image[0x81] = 0x20;
    image[0x82] = 0x04;
    image[0x83] = 0x08;
    image[0x94..0x96].copy_from_slice(&0x0100u16.to_le_bytes());
    let v = connector_table_offset(&image, 0x80);
    if v != Some(0x100) {
        return TestResult::Fail("connector-table pointer should be 0x100");
    }
    // Zero pointer → None.
    image[0x94] = 0;
    image[0x95] = 0;
    if connector_table_offset(&image, 0x80).is_some() {
        return TestResult::Fail("zero pointer should yield None");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/vbios",
    smoke_vbios_connector_table_pointer_decode
);

fn smoke_vbios_connector_table_header_parses_v40() -> TestResult {
    let mut image = [0u8; 256];
    // Conn table at 0x40.
    image[0x40] = 0x40; // version 4.0
    image[0x41] = 4; // header length
    image[0x42] = 3; // entry count
    image[0x43] = 4; // entry size
    let h = connector_table_header(&image, 0x40).expect("should parse");
    if h.version != 0x40 {
        return TestResult::Fail("version 4.0");
    }
    if h.entry_count != 3 {
        return TestResult::Fail("entry count 3");
    }
    if h.entry_size != 4 {
        return TestResult::Fail("entry size 4");
    }
    // Bad version → None.
    image[0x40] = 0x99;
    if connector_table_header(&image, 0x40).is_some() {
        return TestResult::Fail("0x99 version should not parse");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/vbios",
    smoke_vbios_connector_table_header_parses_v40
);

#[allow(non_snake_case)] // TODO(narf): mirrors an external/spec symbol name
fn smoke_vbios_connector_entry_decode_per_connEp() -> TestResult {
    let mut image = [0u8; 256];
    // Connector table at 0x80, 1 entry, 4 bytes.
    image[0x80] = 0x40;
    image[0x81] = 4;
    image[0x82] = 1;
    image[0x83] = 4;
    // Entry at 0x84:
    //   byte 0 = 0x46 (DisplayPort connector type)
    //   byte 1 = 0x07 (location=7, hpd_gpio bits[3:0]=0, dp_mux=0)
    //   byte 2 = 0x21 (hpd_gpio[3:2]=0b01, dp_mux[3:2]=0b00, di=0x2)
    //   byte 3 = 0x08 (sr=1 at bit 3, lcdid=0, hpd_gpio[6:4]=0)
    image[0x84] = 0x46;
    image[0x85] = 0x07;
    image[0x86] = 0x21;
    image[0x87] = 0x08;
    let e = connector_entry(&image, 0x80, 0).expect("should decode");
    if e.conn_type != 0x46 {
        return TestResult::Fail("conn_type byte");
    }
    if e.location != 7 {
        return TestResult::Fail("location nibble");
    }
    // hpd_gpio = ((0x07 & 0x30) >> 4) | ((0x21 & 0x03) << 2) |
    //            ((0x80 & 0x07) << 4) = 0 | 4 | 0 = 4.
    if e.hpd_gpio != 4 {
        return TestResult::Fail("hpd_gpio bit reassembly");
    }
    if e.di != 2 {
        return TestResult::Fail("di field");
    }
    if !e.sr {
        return TestResult::Fail("sr bit");
    }
    // out-of-range index returns None.
    if connector_entry(&image, 0x80, 5).is_some() {
        return TestResult::Fail("index 5 should be None");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/vbios",
    smoke_vbios_connector_entry_decode_per_connEp
);

fn smoke_kms_lookup_connector_type_from_bios() -> TestResult {
    // Build a complete image: DCB at 0x80 with conn table pointer
    // at 0x94 → 0x100; conn table at 0x100 with one DisplayPort
    // entry.
    let mut image = [0u8; 512];
    image[0x80] = 0x41;
    image[0x81] = 0x20;
    image[0x82] = 0x04;
    image[0x83] = 0x08;
    image[0x94..0x96].copy_from_slice(&0x0100u16.to_le_bytes());
    image[0x100] = 0x40;
    image[0x101] = 4;
    image[0x102] = 1;
    image[0x103] = 4;
    image[0x104] = 0x46; // DisplayPort connector
    let t = crate::kms::lookup_connector_type_from_bios(&image, 0x80, 0);
    if t != crate::disp::ConnectorType::DisplayPort {
        return TestResult::Fail("connector type should be DisplayPort");
    }
    // Out-of-range falls back to synthetic.
    let t2 = crate::kms::lookup_connector_type_from_bios(&image, 0x80, 9);
    // Index 9 with no entry falls back to synthetic: Unknown(9).
    if t2 != crate::disp::ConnectorType::Unknown(9) {
        return TestResult::Fail("out-of-range should fall back to synthetic Unknown");
    }
    // No conn pointer → synthetic fallback (still index-based).
    let mut image2 = [0u8; 256];
    image2[0x80] = 0x41;
    image2[0x81] = 0x20;
    image2[0x82] = 0x04;
    image2[0x83] = 0x08;
    let t3 = crate::kms::lookup_connector_type_from_bios(&image2, 0x80, 4);
    if t3 != crate::disp::ConnectorType::DisplayPort {
        return TestResult::Fail("no conn pointer → synthetic index 4 = DP");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/kms",
    smoke_kms_lookup_connector_type_from_bios
);

// ────────────────────────────────────────────────────────────────
// PMU attach (G2) — the staging model is deleted, see pmu.rs:
// Nouveau is `nofw` for the PMU on Maxwell/Pascal and
// linux-firmware ships no `nvidia/*/pmu/` blobs, so there is no
// firmware-path table or staging error type left to test. The
// live-PMU attach is the PMC_ENABLE-bit check in
// `smoke_pmu_enable_bit_matches_nouveau` (above); a live attach
// needs real MMIO and has no hermetic fixture (see the FakeMmio
// note at the top of this file).
// ────────────────────────────────────────────────────────────────

fn smoke_pmu_ampere_ada_short_circuit_in_bringup() -> TestResult {
    // On Ampere/Ada the PMU is GSP-owned; bring_up is supposed to
    // no-op rather than touch the Falcon. We can't easily exercise
    // the live MMIO path in a unit test, but the early-return
    // invariant is encoded in `Pmu::bring_up`. Test that the
    // family check does what we expect — Ampere/Ada → Ok(()).
    // The bring_up signature requires a Falcon block we can't
    // synthesize here, so just round-trip the family helper.
    if !matches!(ChipFamily::Ampere, ChipFamily::Ampere) {
        return TestResult::Fail("variant match");
    }
    // The has_gsp helper is the same predicate.
    if !ChipFamily::Ampere.has_gsp() {
        return TestResult::Fail("Ampere should has_gsp");
    }
    if !ChipFamily::Ada.has_gsp() {
        return TestResult::Fail("Ada should has_gsp");
    }
    if ChipFamily::Maxwell.has_gsp() {
        return TestResult::Fail("Maxwell does NOT has_gsp");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/pmu",
    smoke_pmu_ampere_ada_short_circuit_in_bringup
);

// ────────────────────────────────────────────────────────────────
// GSP RPC live commands (item 9)
// ────────────────────────────────────────────────────────────────

use crate::gsp::{
    nop_body, GspRpcCmd, GspRpcError, GspRpcHeader, GspSetRegistryKey, GspSetSystemInfo,
    GSP_RPC_SIGNATURE,
};

fn smoke_gsp_rpc_function_ids_match_rpcfn_h() -> TestResult {
    // Pin a representative subset of the RPC function ids against
    // open-gpu-kernel-modules' rpcfn.h.
    if GspRpcCmd::Nop as u32 != 0 {
        return TestResult::Fail("NOP = 0");
    }
    if GspRpcCmd::SetGuestSystemInfo as u32 != 1 {
        return TestResult::Fail("SetGuestSystemInfo = 1");
    }
    if GspRpcCmd::AllocRoot as u32 != 2 {
        return TestResult::Fail("AllocRoot = 2");
    }
    if GspRpcCmd::GetEdid as u32 != 16 {
        return TestResult::Fail("GetEdid = 16");
    }
    if GspRpcCmd::SetPageDirectory as u32 != 54 {
        return TestResult::Fail("SetPageDirectory = 54");
    }
    if GspRpcCmd::GspSetSystemInfo as u32 != 72 {
        return TestResult::Fail("GspSetSystemInfo = 72");
    }
    if GspRpcCmd::SetRegistry as u32 != 73 {
        return TestResult::Fail("SetRegistry = 73");
    }
    if GspRpcCmd::GspRmControl as u32 != 76 {
        return TestResult::Fail("GspRmControl = 76");
    }
    // Verified against rpc.c:623 ('C','P','R','V').
    if GSP_RPC_SIGNATURE != 0x4350_5256 {
        return TestResult::Fail("GSP RPC signature must be 'CPRV' 0x43505256");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/gsp",
    smoke_gsp_rpc_function_ids_match_rpcfn_h
);

fn smoke_gsp_rpc_header_pack_roundtrip() -> TestResult {
    // 32-byte nvfw_gsp_rpc header; length includes the header.
    let h = GspRpcHeader::new(GspRpcCmd::AllocRoot as u32, 64, 7);
    let bytes = h.to_bytes();
    if bytes.len() != 32 {
        return TestResult::Fail("inner RPC header must be 32 bytes");
    }
    let back = GspRpcHeader::from_bytes(&bytes);
    if back != h {
        return TestResult::Fail("header round-trip should be identity");
    }
    if !back.signature_ok() || back.header_version != 0x0300_0000 {
        return TestResult::Fail("fresh header must carry version + valid signature");
    }
    if back.function != 2 || back.sequence != 7 {
        return TestResult::Fail("function id + sequence propagate");
    }
    if back.length != 32 + 64 {
        return TestResult::Fail("length must include the 32-byte header");
    }
    if back.rpc_result != 0xFFFF_FFFF {
        return TestResult::Fail("send-side rpc_result must be the 0xffffffff sentinel");
    }
    // Corrupting the signature (bytes[4..8]) should be detected.
    let mut bad = bytes;
    bad[4] ^= 0xFF;
    let corrupt = GspRpcHeader::from_bytes(&bad);
    if corrupt.signature_ok() {
        return TestResult::Fail("signature mismatch must be detected");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp", smoke_gsp_rpc_header_pack_roundtrip);

fn smoke_gsp_rpc_message_build_parse_round_trip() -> TestResult {
    use crate::gsp::{
        build_rpc_message, parse_rpc_message, rpc_checksum, rpc_message_slots, GSP_PAGE_SIZE,
        NV_VGPU_MSG_FUNCTION_GSP_SET_SYSTEM_INFO,
    };
    // A small payload fits in a single page slot.
    let body = GspSetSystemInfo::new(6, 4, 0x0005_0000).to_bytes();
    if rpc_message_slots(body.len()) != 1 {
        return TestResult::Fail("a small message occupies one page slot");
    }
    let mut out = alloc::vec![0u8; GSP_PAGE_SIZE];
    let n = match build_rpc_message(NV_VGPU_MSG_FUNCTION_GSP_SET_SYSTEM_INFO, 9, &body, &mut out) {
        Ok(n) => n,
        Err(_) => return TestResult::Fail("message must build"),
    };
    if n != GSP_PAGE_SIZE {
        return TestResult::Fail("one-slot message must be page-aligned length");
    }
    // The element checksum must fold the whole message to zero.
    if rpc_checksum(&out[..n]) != 0 {
        return TestResult::Fail("checksum must fold the message to zero");
    }
    // Parse it back.
    let (hdr, payload) = match parse_rpc_message(&out[..n]) {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("message must parse"),
    };
    if hdr.function != NV_VGPU_MSG_FUNCTION_GSP_SET_SYSTEM_INFO || hdr.sequence != 9 {
        return TestResult::Fail("function + sequence must round-trip");
    }
    if payload != body {
        return TestResult::Fail("payload must round-trip");
    }
    // A corrupted payload byte breaks the checksum fold.
    let mut bad = out.clone();
    bad[80] ^= 0xFF;
    if parse_rpc_message(&bad[..n]).is_ok() {
        return TestResult::Fail("a corrupt message must fail the checksum");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/gsp",
    smoke_gsp_rpc_message_build_parse_round_trip
);

fn smoke_gsp_set_system_info_body_layout() -> TestResult {
    let info = GspSetSystemInfo::new(5, 19, 0x0005_1100);
    let bytes = info.to_bytes();
    if bytes.len() != 16 {
        return TestResult::Fail("body is 16 bytes");
    }
    if u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) != 5 {
        return TestResult::Fail("os_major");
    }
    if u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) != 19 {
        return TestResult::Fail("os_minor");
    }
    if u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) != 0x0005_1100 {
        return TestResult::Fail("driver_version");
    }
    if u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) != 0 {
        return TestResult::Fail("flags default 0");
    }
    let _ = nop_body();
    // SetRegistry key body.
    let key = GspSetRegistryKey {
        key_hash: 0xCAFEF00D,
        value: 0xDEADBEEF,
    };
    let kb = key.to_bytes();
    if u32::from_le_bytes([kb[0], kb[1], kb[2], kb[3]]) != 0xCAFEF00D {
        return TestResult::Fail("key hash");
    }
    if u32::from_le_bytes([kb[4], kb[5], kb[6], kb[7]]) != 0xDEADBEEF {
        return TestResult::Fail("key value");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp", smoke_gsp_set_system_info_body_layout);

fn smoke_gsp_rpc_error_variants_distinct() -> TestResult {
    let a = GspRpcError::Overflow;
    let b = GspRpcError::BadSignature;
    let c = GspRpcError::FirmwareError(42);
    if a == b || a == c || b == c {
        return TestResult::Fail("error variants must be distinct");
    }
    if GspRpcError::FirmwareError(1) == GspRpcError::FirmwareError(2) {
        return TestResult::Fail("FW error code must compare equal only when same");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp", smoke_gsp_rpc_error_variants_distinct);

// ────────────────────────────────────────────────────────────────
// HDCP 2.x key exchange (item 8)
// ────────────────────────────────────────────────────────────────

use crate::hdcp::{
    HdcpContext, HdcpEvent, HdcpSec2SubCmd, HdcpState, HDCP_KM_LEN, HDCP_MSG_AKE_INIT,
    HDCP_MSG_AKE_NO_STORED_KM, HDCP_MSG_AKE_SEND_CERT, HDCP_MSG_AKE_SEND_H_PRIME,
    HDCP_MSG_AKE_STORED_KM, HDCP_MSG_LC_INIT, HDCP_MSG_LC_SEND_L_PRIME, HDCP_MSG_SKE_SEND_EKS,
    HDCP_RN_LEN, HDCP_RRX_LEN, HDCP_RTX_LEN,
};

fn smoke_hdcp_message_ids_match_dcp_spec() -> TestResult {
    // HDCP 2.3 spec §2.2.
    if HDCP_MSG_AKE_INIT != 2 {
        return TestResult::Fail("AKE_Init = 2");
    }
    if HDCP_MSG_AKE_SEND_CERT != 3 {
        return TestResult::Fail("AKE_Send_Cert = 3");
    }
    if HDCP_MSG_AKE_NO_STORED_KM != 4 {
        return TestResult::Fail("AKE_No_Stored_km = 4");
    }
    if HDCP_MSG_AKE_STORED_KM != 5 {
        return TestResult::Fail("AKE_Stored_km = 5");
    }
    if HDCP_MSG_AKE_SEND_H_PRIME != 7 {
        return TestResult::Fail("AKE_Send_H_prime = 7");
    }
    if HDCP_MSG_LC_INIT != 9 {
        return TestResult::Fail("LC_Init = 9");
    }
    if HDCP_MSG_LC_SEND_L_PRIME != 10 {
        return TestResult::Fail("LC_Send_L_prime = 10");
    }
    if HDCP_MSG_SKE_SEND_EKS != 11 {
        return TestResult::Fail("SKE_Send_Eks = 11");
    }
    if HDCP_RTX_LEN != 8 {
        return TestResult::Fail("rtx is 8 bytes");
    }
    if HDCP_RRX_LEN != 8 {
        return TestResult::Fail("rrx is 8 bytes");
    }
    if HDCP_KM_LEN != 16 {
        return TestResult::Fail("km is 128 bits");
    }
    if HDCP_RN_LEN != 8 {
        return TestResult::Fail("rn is 8 bytes");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/hdcp", smoke_hdcp_message_ids_match_dcp_spec);

fn smoke_hdcp_state_machine_happy_path() -> TestResult {
    let mut ctx = HdcpContext::new();
    if ctx.state != HdcpState::Idle {
        return TestResult::Fail("fresh state is Idle");
    }
    // 1. Start → send AKE_Init.
    let m1 = ctx.step(HdcpEvent::Start);
    if m1 != Some(HDCP_MSG_AKE_INIT) {
        return TestResult::Fail("Start should request AKE_Init");
    }
    if ctx.state != HdcpState::AkeInitSent {
        return TestResult::Fail("after Start, AkeInitSent");
    }
    // 2. ReceivedCert → request AKE_No_Stored_km.
    let m2 = ctx.step(HdcpEvent::ReceivedCert(
        [0x02, 0, 0],
        [1, 2, 3, 4, 5, 6, 7, 8],
    ));
    if m2 != Some(HDCP_MSG_AKE_NO_STORED_KM) {
        return TestResult::Fail("ReceivedCert without stored km → AKE_No_Stored_km");
    }
    if ctx.state != HdcpState::AkeCertValidated {
        return TestResult::Fail("after ReceivedCert, AkeCertValidated");
    }
    if ctx.rx_caps[0] != 0x02 {
        return TestResult::Fail("rx_caps must propagate");
    }
    if ctx.rrx[0] != 1 {
        return TestResult::Fail("rrx must propagate");
    }
    // 3. SentKm → no message (we're waiting on the sink now).
    if ctx.step(HdcpEvent::SentKm).is_some() {
        return TestResult::Fail("SentKm does not request another message");
    }
    if ctx.state != HdcpState::AkeNoStoredKmSent {
        return TestResult::Fail("after SentKm, AkeNoStoredKmSent");
    }
    // 4. HPrimeVerified → request LC_Init.
    let m3 = ctx.step(HdcpEvent::HPrimeVerified);
    if m3 != Some(HDCP_MSG_LC_INIT) {
        return TestResult::Fail("HPrimeVerified → LC_Init");
    }
    // 5. SentLcInit → no msg.
    if ctx.step(HdcpEvent::SentLcInit).is_some() {
        return TestResult::Fail("SentLcInit no msg");
    }
    // 6. LPrimeVerified → SKE_Send_Eks.
    let m4 = ctx.step(HdcpEvent::LPrimeVerified);
    if m4 != Some(HDCP_MSG_SKE_SEND_EKS) {
        return TestResult::Fail("LPrimeVerified → SKE_Send_Eks");
    }
    // 7. SentEks → Authenticated.
    let m5 = ctx.step(HdcpEvent::SentEks);
    if m5.is_some() {
        return TestResult::Fail("after SentEks no further message");
    }
    if ctx.state != HdcpState::Authenticated {
        return TestResult::Fail("final state Authenticated");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/hdcp", smoke_hdcp_state_machine_happy_path);

fn smoke_hdcp_failure_event_transitions_to_failed() -> TestResult {
    let mut ctx = HdcpContext::new();
    ctx.step(HdcpEvent::Start);
    let _ = ctx.step(HdcpEvent::Failure);
    if ctx.state != HdcpState::Failed {
        return TestResult::Fail("Failure event must end in Failed state");
    }
    // Further events stay Failed.
    ctx.step(HdcpEvent::Start);
    if ctx.state != HdcpState::Failed {
        return TestResult::Fail("Failed is sticky");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/hdcp",
    smoke_hdcp_failure_event_transitions_to_failed
);

fn smoke_hdcp_stored_km_path_selects_ake_stored_km() -> TestResult {
    let mut ctx = HdcpContext::new();
    ctx.use_stored_km = true;
    ctx.step(HdcpEvent::Start);
    let m = ctx.step(HdcpEvent::ReceivedCert([0; 3], [0; 8]));
    if m != Some(HDCP_MSG_AKE_STORED_KM) {
        return TestResult::Fail("stored km path → AKE_Stored_km");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/hdcp",
    smoke_hdcp_stored_km_path_selects_ake_stored_km
);

fn smoke_hdcp_sec2_subcmd_codes_pinned() -> TestResult {
    if HdcpSec2SubCmd::GenAkeInit.code() != 0x01 {
        return TestResult::Fail("GenAkeInit=1");
    }
    if HdcpSec2SubCmd::VerifyCert.code() != 0x02 {
        return TestResult::Fail("VerifyCert=2");
    }
    if HdcpSec2SubCmd::EncryptKm.code() != 0x03 {
        return TestResult::Fail("EncryptKm=3");
    }
    if HdcpSec2SubCmd::VerifyHPrime.code() != 0x04 {
        return TestResult::Fail("VerifyHPrime=4");
    }
    if HdcpSec2SubCmd::VerifyLPrime.code() != 0x06 {
        return TestResult::Fail("VerifyLPrime=6");
    }
    if HdcpSec2SubCmd::EncryptKs.code() != 0x07 {
        return TestResult::Fail("EncryptKs=7");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/hdcp", smoke_hdcp_sec2_subcmd_codes_pinned);

// ────────────────────────────────────────────────────────────────
// DP MST topology + payload bandwidth (item 7)
// ────────────────────────────────────────────────────────────────

use crate::mst::{
    encode_sideband_header, slots_for_pbn, MstBranch, MstTopology, SidebandHeader, SidebandReq,
    VcpiTable, DPCD_MSTM_CAP, DPCD_MSTM_CTRL, DPCD_PAYLOAD_ALLOCATE_COUNT,
    DPCD_PAYLOAD_ALLOCATE_SET, DPCD_PAYLOAD_ALLOCATE_START, DPCD_PAYLOAD_TABLE_STATUS,
    DPCD_VC_PAYLOAD_ID_SLOT_1, MSTM_CAP_MST, MSTM_CTRL_MST_EN, MSTM_CTRL_UP_REQ_EN,
    VCPI_SLOT_COUNT,
};

fn smoke_mst_dpcd_address_constants_match_dp_spec() -> TestResult {
    if DPCD_MSTM_CAP != 0x0021 {
        return TestResult::Fail("MSTM_CAP at 0x21");
    }
    if DPCD_MSTM_CTRL != 0x0111 {
        return TestResult::Fail("MSTM_CTRL at 0x111");
    }
    if DPCD_PAYLOAD_ALLOCATE_SET != 0x01C0 {
        return TestResult::Fail("PAYLOAD_ALLOCATE_SET at 0x1C0");
    }
    if DPCD_PAYLOAD_ALLOCATE_START != 0x01C1 {
        return TestResult::Fail("PAYLOAD_ALLOCATE_START at 0x1C1");
    }
    if DPCD_PAYLOAD_ALLOCATE_COUNT != 0x01C2 {
        return TestResult::Fail("PAYLOAD_ALLOCATE_COUNT at 0x1C2");
    }
    if DPCD_PAYLOAD_TABLE_STATUS != 0x02C0 {
        return TestResult::Fail("PAYLOAD_TABLE_STATUS at 0x2C0");
    }
    if DPCD_VC_PAYLOAD_ID_SLOT_1 != 0x02C1 {
        return TestResult::Fail("VC_PAYLOAD_ID_SLOT_1 at 0x2C1");
    }
    if MSTM_CTRL_MST_EN != 1 {
        return TestResult::Fail("MST_EN bit 0");
    }
    if MSTM_CTRL_UP_REQ_EN != 2 {
        return TestResult::Fail("UP_REQ_EN bit 1");
    }
    if MSTM_CAP_MST != 1 {
        return TestResult::Fail("MST_CAP bit 0");
    }
    if VCPI_SLOT_COUNT != 64 {
        return TestResult::Fail("64 time slots");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/mst",
    smoke_mst_dpcd_address_constants_match_dp_spec
);

fn smoke_mst_sideband_header_encoding_roundtrip() -> TestResult {
    // Simple 1-hop LINK_ADDRESS request at port 3.
    let mut lcr = [0u8; 15];
    lcr[0] = 3;
    let h = SidebandHeader::new(SidebandReq::LinkAddress, 1, lcr);
    let bytes = encode_sideband_header(&h);
    // Header byte 0: lct=1 in high nibble → 0x10.
    if bytes[0] >> 4 != 1 {
        return TestResult::Fail("LCT field in byte 0 high nibble");
    }
    // Final byte = req code (LinkAddress = 0x01).
    let last = bytes[bytes.len() - 1];
    if last & 0x1F != SidebandReq::LinkAddress.code() {
        return TestResult::Fail("trailing byte should carry req code");
    }
    // ResourceStatus header has request code 0x13.
    if SidebandReq::ResourceStatusNotify.code() != 0x13 {
        return TestResult::Fail("ResourceStatusNotify = 0x13");
    }
    if SidebandReq::ClearPayloadIdTable.code() != 0x14 {
        return TestResult::Fail("ClearPayloadIdTable = 0x14");
    }
    // Sideband code 0x21 for REMOTE_DPCD_WRITE per DP spec.
    if SidebandReq::RemoteDpcdWrite.code() != 0x21 {
        return TestResult::Fail("RemoteDpcdWrite = 0x21");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/mst",
    smoke_mst_sideband_header_encoding_roundtrip
);

fn smoke_mst_vcpi_table_allocate_and_release() -> TestResult {
    let mut t = VcpiTable::empty();
    if t.free_count() != 63 {
        return TestResult::Fail("empty table should report 63 free slots");
    }
    // Allocate VCPI 1, 8 slots.
    let s1 = t.allocate(1, 8).expect("8-slot allocation should fit");
    if s1 != 1 {
        return TestResult::Fail("first allocation should start at slot 1");
    }
    if t.free_count() != 55 {
        return TestResult::Fail("free should drop to 55");
    }
    // Allocate VCPI 2, 4 slots.
    let s2 = t.allocate(2, 4).expect("4-slot allocation");
    if s2 != 9 {
        return TestResult::Fail("second allocation should follow first run");
    }
    // Lookup
    let v1 = t.lookup(1).expect("VCPI 1 should be allocated");
    if v1.start_slot != 1 || v1.slot_count != 8 {
        return TestResult::Fail("VCPI 1 lookup wrong");
    }
    // Release
    let freed = t.release(1);
    if freed != 8 {
        return TestResult::Fail("release VCPI 1 should free 8 slots");
    }
    if t.lookup(1).is_some() {
        return TestResult::Fail("after release VCPI 1 should be gone");
    }
    // Reject VCPI 0 and VCPI > 63.
    if t.allocate(0, 4).is_some() {
        return TestResult::Fail("VCPI 0 is reserved");
    }
    if t.allocate(64, 4).is_some() {
        return TestResult::Fail("VCPI 64 is out of range");
    }
    // Empty / zero-slot reject.
    if t.allocate(5, 0).is_some() {
        return TestResult::Fail("0-slot allocation rejected");
    }
    // Over-capacity reject.
    if VcpiTable::empty().allocate(5, 64).is_some() {
        return TestResult::Fail("64 slots > capacity 63");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/mst",
    smoke_mst_vcpi_table_allocate_and_release
);

fn smoke_mst_pbn_to_slot_conversion() -> TestResult {
    // 64 PBN → 1 slot (exact).
    if slots_for_pbn(64) != 1 {
        return TestResult::Fail("64 PBN = 1 slot");
    }
    if slots_for_pbn(65) != 2 {
        return TestResult::Fail("65 PBN ceils to 2 slots");
    }
    if slots_for_pbn(0) != 0 {
        return TestResult::Fail("0 PBN = 0 slots");
    }
    // Over-allocation clamps to 63 slots.
    if slots_for_pbn(99999) != 63 {
        return TestResult::Fail("huge PBN clamps to 63 slots");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/mst", smoke_mst_pbn_to_slot_conversion);

fn smoke_mst_topology_tracks_branches() -> TestResult {
    let mut topo = MstTopology::new();
    let mut root = MstBranch::new(alloc::vec::Vec::new(), 4, [0xAB; 16]);
    root.set_sink(0);
    root.set_sink(1);
    topo.add_branch(root);
    // One sub-branch hanging off port 2.
    let mut sub = MstBranch::new(alloc::vec![2], 3, [0xCD; 16]);
    sub.set_sink(0);
    sub.set_sink(1);
    sub.set_sink(2);
    topo.add_branch(sub);
    if topo.sink_count() != 5 {
        return TestResult::Fail("5 sinks across root + sub");
    }
    // find_branch_mut on the empty LCR returns root.
    let root_ref = topo.find_branch_mut(&[]).expect("root should be findable");
    if root_ref.port_count != 4 {
        return TestResult::Fail("root port count");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/mst", smoke_mst_topology_tracks_branches);

// ────────────────────────────────────────────────────────────────
// IH (interrupt-handler) cookie-decode walker (item 5)
// ────────────────────────────────────────────────────────────────

use crate::mc::{walk_intr0, IntrCookie};

fn smoke_mc_intr_all_sources_cover_every_top_level_bit() -> TestResult {
    let all = IntrSource::all();
    let mut union = 0u32;
    for s in all.iter().copied() {
        let bit = s.intr0_bit();
        // Sec + Gsp have no top-level bit (G4/G13); the walker
        // skips them. Every other source must have a unique bit.
        if matches!(s, IntrSource::Sec | IntrSource::Gsp) {
            if bit != 0 {
                return TestResult::Fail("Sec/Gsp must have no top-level bit");
            }
            continue;
        }
        if bit == 0 {
            return TestResult::Fail("each source must have a bit");
        }
        if union & bit != 0 {
            return TestResult::Fail("source bit overlap in IntrSource::all()");
        }
        union |= bit;
    }
    // Sanity: at least 6 distinct sources covered.
    if union.count_ones() < 6 {
        return TestResult::Fail("expected ≥6 top-level interrupt sources");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/mc",
    smoke_mc_intr_all_sources_cover_every_top_level_bit
);

fn smoke_mc_walk_intr0_produces_one_cookie_per_bit() -> TestResult {
    // Synthetic PMC_INTR_0 with DISP + FIFO + GR set.
    let intr0 = IntrSource::Display.intr0_bit()
        | IntrSource::Fifo.intr0_bit()
        | IntrSource::Graphics.intr0_bit();
    let cookies = walk_intr0(intr0, |src| match src {
        IntrSource::Display => 0xDEAD,
        IntrSource::Fifo => 0xBEEF,
        IntrSource::Graphics => 0x1234,
        _ => 0,
    });
    if cookies.len() != 3 {
        return TestResult::Fail("expected 3 cookies for 3 asserted bits");
    }
    // First in declaration order is DISP.
    if cookies[0].source != IntrSource::Display {
        return TestResult::Fail("DISP cookie should come first per IntrSource::all order");
    }
    if cookies[0].engine_status != 0xDEAD {
        return TestResult::Fail("DISP engine_status should propagate");
    }
    if cookies[0].intr0_bit != IntrSource::Display.intr0_bit() {
        return TestResult::Fail("DISP intr0_bit must be carried in cookie");
    }
    // Second is FIFO.
    if cookies[1].source != IntrSource::Fifo {
        return TestResult::Fail("FIFO second");
    }
    if cookies[1].engine_status != 0xBEEF {
        return TestResult::Fail("FIFO engine_status propagate");
    }
    if cookies[2].source != IntrSource::Graphics {
        return TestResult::Fail("GR third");
    }
    // Empty PMC_INTR_0 → empty cookie list.
    let empty = walk_intr0(0, |_| 0);
    if !empty.is_empty() {
        return TestResult::Fail("intr0=0 must produce no cookies");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/mc",
    smoke_mc_walk_intr0_produces_one_cookie_per_bit
);

// ────────────────────────────────────────────────────────────────
// IRQ top half / drain (G4) — hermetic: `MmioRegion` is real-only,
// so the pure consume step (`IrqState::observe` / `take_pending`)
// is tested over synthetic `PMC_INTR_0` words, following the
// `walk_intr0` precedent. The thin MMIO wrappers
// (`handle_top_half` / `drain_pending`) apply exactly the mask the
// pure step returns, via the already-tested `mask/unmask_intr_source`.
// ────────────────────────────────────────────────────────────────

use crate::irq::{IrqMode, IrqState};

fn smoke_irq_walk_includes_corrected_pmu_bit() -> TestResult {
    // Synthetic PMC_INTR_0 with the corrected PMU bit (1<<24) +
    // DISP set: the walker must produce a PMU cookie, and must NOT
    // produce a SEC cookie (SEC2 has no top-level bit).
    let intr0 = IntrSource::Pmu.intr0_bit() | IntrSource::Display.intr0_bit();
    let cookies = walk_intr0(intr0, |src| match src {
        IntrSource::Pmu => 0xA0A0,
        IntrSource::Display => 0xDEAD,
        _ => 0,
    });
    if cookies.len() != 2 {
        return TestResult::Fail("expected 2 cookies for DISP + PMU bits");
    }
    if cookies.iter().any(|c| c.source == IntrSource::Sec) {
        return TestResult::Fail("SEC2 must never appear in a top-level walk");
    }
    let Some(pmu) = cookies.iter().find(|c| c.source == IntrSource::Pmu) else {
        return TestResult::Fail("PMU cookie missing for bit 1<<24");
    };
    if pmu.intr0_bit != 1 << 24 || pmu.engine_status != 0xA0A0 {
        return TestResult::Fail("PMU cookie must carry bit 1<<24 + engine status");
    }
    // The old, wrong PMU bit (1<<21) is GPIO/I2C in the Nouveau
    // tables: asserting it alone must produce no PMU cookie.
    let gpio_only = walk_intr0(1 << 21, |_| 0);
    if gpio_only.iter().any(|c| c.source == IntrSource::Pmu) {
        return TestResult::Fail("bit 1<<21 must not decode as PMU");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/irq",
    smoke_irq_walk_includes_corrected_pmu_bit
);

fn smoke_irq_observe_consumes_live_intr() -> TestResult {
    let state = IrqState::new();
    if state.mode() != IrqMode::Polling {
        return TestResult::Fail("fresh IrqState must start in polling mode");
    }
    // Live INTR: DISP + FIFO + PMU asserted, distinct engine status.
    let top = IntrSource::Display.intr0_bit()
        | IntrSource::Fifo.intr0_bit()
        | IntrSource::Pmu.intr0_bit();
    let mask = state.observe(top, |src| match src {
        IntrSource::Display => 0xDEAD,
        IntrSource::Fifo => 0xBEEF,
        IntrSource::Pmu => 0xA0A0,
        _ => 0,
    });
    if mask != top {
        return TestResult::Fail("observe must return exactly the asserted known bits to mask");
    }
    if state.pending_bits() != top {
        return TestResult::Fail("pending mask must hold the consumed sources for the drain");
    }
    if state.handled() != 1 || state.fired() != 1 || state.spurious() != 0 {
        return TestResult::Fail("counters must record one handled delivery");
    }
    if state.last_intr0() != top {
        return TestResult::Fail("last_intr0 must record the live sample");
    }
    if state.count(IntrSource::Display) != 1
        || state.count(IntrSource::Fifo) != 1
        || state.count(IntrSource::Pmu) != 1
    {
        return TestResult::Fail("per-source counts must bump once each");
    }
    if state.last_engine_status(IntrSource::Display) != 0xDEAD
        || state.last_engine_status(IntrSource::Fifo) != 0xBEEF
        || state.last_engine_status(IntrSource::Pmu) != 0xA0A0
    {
        return TestResult::Fail("per-source engine status must be recorded");
    }
    // Second identical sample: counts accumulate, pending stays set.
    let mask2 = state.observe(top, |_| 0);
    if mask2 != top || state.count(IntrSource::Display) != 2 {
        return TestResult::Fail("repeat delivery must re-consume and accumulate");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/irq", smoke_irq_observe_consumes_live_intr);

fn smoke_irq_observe_spurious_and_unknown_bits() -> TestResult {
    let state = IrqState::new();
    // Zero status word: spurious, nothing consumed, nothing masked.
    if state.observe(0, |_| 0xFFFF) != 0 {
        return TestResult::Fail("zero status must mask nothing");
    }
    if state.spurious() != 1 || state.handled() != 0 || state.pending_bits() != 0 {
        return TestResult::Fail("zero status must count as spurious only");
    }
    // FAULT bit (1<<9, `gp100_mc_intr[]`) has no IntrSource variant
    // yet: counted as unrecognized, never masked, never pended.
    if state.observe(1 << 9, |_| 0xFFFF) != 0 {
        return TestResult::Fail("unknown bits must never be masked");
    }
    if state.unrecognized() != 1 || state.handled() != 0 || state.pending_bits() != 0 {
        return TestResult::Fail("unknown bits must count as unrecognized only");
    }
    // Mixed: one known bit + one unknown bit — only the known bit
    // is consumed.
    let mixed = IntrSource::Fifo.intr0_bit() | (1 << 9);
    if state.observe(mixed, |_| 0xBEEF) != IntrSource::Fifo.intr0_bit() {
        return TestResult::Fail("mixed sample must mask only the known bit");
    }
    if state.pending_bits() != IntrSource::Fifo.intr0_bit() {
        return TestResult::Fail("mixed sample must pend only the known source");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/irq",
    smoke_irq_observe_spurious_and_unknown_bits
);

fn smoke_irq_take_pending_clears_for_drain() -> TestResult {
    let state = IrqState::new();
    let top = IntrSource::Display.intr0_bit() | IntrSource::Graphics.intr0_bit();
    let _ = state.observe(top, |_| 0);
    // The drain takes exactly the consumed mask (the G11 seam: the
    // Display bit in the returned mask is what the flip consumer
    // will use), and the pending mask clears so a second take is
    // empty — the drain re-arms exactly once per consumption.
    if state.take_pending() != top {
        return TestResult::Fail("take_pending must return the consumed mask");
    }
    if state.pending_bits() != 0 || state.take_pending() != 0 {
        return TestResult::Fail("take_pending must clear the pending mask");
    }
    // Counts survive the take: the drain does not erase history.
    if state.count(IntrSource::Display) != 1 || state.count(IntrSource::Graphics) != 1 {
        return TestResult::Fail("take_pending must not clear per-source counts");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/irq",
    smoke_irq_take_pending_clears_for_drain
);

fn smoke_mc_engine_status_offsets_match_dev_refs() -> TestResult {
    // FIFO sub-tree status @ PFIFO_INTR_0 (0x2100).
    if IntrSource::Fifo.engine_status_offset() != Some(crate::fifo::PFIFO_INTR_0) {
        return TestResult::Fail("FIFO status offset");
    }
    // GR sub-tree status @ PGRAPH_INTR (0x400100).
    if IntrSource::Graphics.engine_status_offset() != Some(crate::gr::PGRAPH_INTR) {
        return TestResult::Fail("GR status offset");
    }
    // Each source must have a +4 enable register.
    for s in IntrSource::all().iter().copied() {
        let st = s.engine_status_offset();
        let en = s.engine_enable_offset();
        if st.is_none() || en.is_none() {
            return TestResult::Fail("status + enable must be defined");
        }
        if en.unwrap() - st.unwrap() != 4 {
            return TestResult::Fail("enable register is status + 4");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/mc",
    smoke_mc_engine_status_offsets_match_dev_refs
);

fn smoke_mc_intr_cookie_construct_carries_fields() -> TestResult {
    let c = IntrCookie::new(IntrSource::Pmu, 0xCAFE_F00D);
    if c.source != IntrSource::Pmu {
        return TestResult::Fail("source field");
    }
    if c.intr0_bit != IntrSource::Pmu.intr0_bit() {
        return TestResult::Fail("intr0_bit field");
    }
    if c.engine_status != 0xCAFE_F00D {
        return TestResult::Fail("engine_status field");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/mc",
    smoke_mc_intr_cookie_construct_carries_fields
);

// ────────────────────────────────────────────────────────────────
// NVDEC submission (item 3)
// ────────────────────────────────────────────────────────────────

use crate::nvdec::{
    nvdec_class_for, nvdec_falcon_base, nvdec_firmware_for, nvdec_instance_count,
    stage_nvdec_decode, stage_nvdec_semaphore_release, NvdecCodec, NVDEC_APPID_AV1,
    NVDEC_APPID_H264, NVDEC_APPID_HEVC, NVDEC_APPID_VP9, NVDEC_CLASS_ADA_A, NVDEC_CLASS_AMPERE_A,
    NVDEC_CLASS_MAXWELL_A, NVDEC_CLASS_PASCAL_A, NVDEC_CLASS_TURING_A, NVDEC_CLASS_VOLTA_A,
    NVDEC_EXECUTE, NVDEC_EXECUTE_NOTIFY_ON, NVDEC_SEMAPHORE_A, NVDEC_SET_APPLICATION_ID,
    NVDEC_SET_CONTROL_PARAMS,
};

fn smoke_nvdec_class_table_unique_per_family() -> TestResult {
    let classes = [
        nvdec_class_for(ChipFamily::Maxwell).unwrap_or(0),
        nvdec_class_for(ChipFamily::Pascal).unwrap_or(0),
        nvdec_class_for(ChipFamily::Volta).unwrap_or(0),
        nvdec_class_for(ChipFamily::Turing).unwrap_or(0),
        nvdec_class_for(ChipFamily::Ampere).unwrap_or(0),
        nvdec_class_for(ChipFamily::Ada).unwrap_or(0),
    ];
    for i in 0..classes.len() {
        if classes[i] == 0 {
            return TestResult::Fail("NVDEC class must exist for every supported family");
        }
        for j in (i + 1)..classes.len() {
            if classes[i] == classes[j] {
                return TestResult::Fail("duplicate NVDEC class across families");
            }
        }
    }
    if nvdec_class_for(ChipFamily::Maxwell) != Some(NVDEC_CLASS_MAXWELL_A) {
        return TestResult::Fail("Maxwell NVDEC class wrong");
    }
    if nvdec_class_for(ChipFamily::Pascal) != Some(NVDEC_CLASS_PASCAL_A) {
        return TestResult::Fail("Pascal NVDEC class wrong");
    }
    if nvdec_class_for(ChipFamily::Volta) != Some(NVDEC_CLASS_VOLTA_A) {
        return TestResult::Fail("Volta NVDEC class wrong");
    }
    if nvdec_class_for(ChipFamily::Turing) != Some(NVDEC_CLASS_TURING_A) {
        return TestResult::Fail("Turing NVDEC class wrong");
    }
    if nvdec_class_for(ChipFamily::Ampere) != Some(NVDEC_CLASS_AMPERE_A) {
        return TestResult::Fail("Ampere NVDEC class wrong");
    }
    if nvdec_class_for(ChipFamily::Ada) != Some(NVDEC_CLASS_ADA_A) {
        return TestResult::Fail("Ada NVDEC class wrong");
    }
    if nvdec_instance_count(ChipFamily::Ada) < 1 {
        return TestResult::Fail("Ada must have at least 1 NVDEC");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/nvdec",
    smoke_nvdec_class_table_unique_per_family
);

fn smoke_nvdec_method_ids_and_appids_pinned() -> TestResult {
    if NVDEC_SET_APPLICATION_ID != 0x0100 {
        return TestResult::Fail("SET_APPLICATION_ID at 0x100");
    }
    if NVDEC_SET_CONTROL_PARAMS != 0x0108 {
        return TestResult::Fail("SET_CONTROL_PARAMS at 0x108");
    }
    if NVDEC_EXECUTE != 0x0300 {
        return TestResult::Fail("EXECUTE at 0x300");
    }
    if NVDEC_SEMAPHORE_A != 0x0400 {
        return TestResult::Fail("SEMAPHORE_A at 0x400");
    }
    if NVDEC_EXECUTE_NOTIFY_ON != 1 {
        return TestResult::Fail("EXECUTE NOTIFY bit 0");
    }
    if NVDEC_APPID_H264 != 3 {
        return TestResult::Fail("H264 APP_ID=3");
    }
    if NVDEC_APPID_HEVC != 7 {
        return TestResult::Fail("HEVC APP_ID=7");
    }
    if NVDEC_APPID_VP9 != 8 {
        return TestResult::Fail("VP9 APP_ID=8");
    }
    if NVDEC_APPID_AV1 != 9 {
        return TestResult::Fail("AV1 APP_ID=9");
    }
    if NvdecCodec::H264.app_id() != NVDEC_APPID_H264 {
        return TestResult::Fail("codec→app_id round trip");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/nvdec",
    smoke_nvdec_method_ids_and_appids_pinned
);

fn smoke_nvdec_stage_decode_and_semaphore_bytes() -> TestResult {
    let mut buf = [0u8; 128];
    let pb_len = {
        let mut pb = PbBuilder::new(&mut buf);
        stage_nvdec_decode(
            &mut pb,
            NVDEC_CLASS_TURING_A,
            NvdecCodec::H264,
            0x4000_0000,
            0xCAFE_F00D,
            42,
        )
        .unwrap();
        stage_nvdec_semaphore_release(&mut pb, 0x9999_AAAA_BBBB_CCCC, 0x1234_5678).unwrap();
        pb.len()
    };
    // 4 decode blocks + 1 sem block:
    //   SET_OBJECT       (1 data) → 8 bytes
    //   SET_APPLICATION_ID (1)    → 8 bytes
    //   SET_CONTROL_PARAMS (4)    → 20 bytes
    //   EXECUTE          (1 data) → 8 bytes
    //   SEMAPHORE_A      (4 data) → 20 bytes
    // = 8+8+20+8+20 = 64 bytes.
    if pb_len != 64 {
        return TestResult::Fail("decode + sem release should be 64 bytes");
    }
    // SET_APPLICATION_ID data word should be H264 app id (3).
    let app_data = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
    if app_data != NVDEC_APPID_H264 {
        return TestResult::Fail("SET_APPLICATION_ID data should be H264");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/nvdec",
    smoke_nvdec_stage_decode_and_semaphore_bytes
);

fn smoke_nvdec_firmware_request_naming() -> TestResult {
    let r = nvdec_firmware_for(NvdecCodec::H264);
    if r.image_path != "nvidia/nvdec/h264.bin" {
        return TestResult::Fail("h264 fw path");
    }
    if r.video_codec != NvdecCodec::H264 {
        return TestResult::Fail("codec field roundtrip");
    }
    if nvdec_firmware_for(NvdecCodec::Hevc).image_path != "nvidia/nvdec/hevc.bin" {
        return TestResult::Fail("hevc fw path");
    }
    if nvdec_firmware_for(NvdecCodec::Av1).image_path != "nvidia/nvdec/av1.bin" {
        return TestResult::Fail("av1 fw path");
    }
    // Falcon base sanity: NVDEC0 at FALCON_BASE_NVDEC0, NVDEC1 at +0x4000.
    if nvdec_falcon_base(0) != crate::falcon::FALCON_BASE_NVDEC0 {
        return TestResult::Fail("NVDEC0 Falcon base wrong");
    }
    if nvdec_falcon_base(1) != crate::falcon::FALCON_BASE_NVDEC0 + 0x4000 {
        return TestResult::Fail("NVDEC1 Falcon base stride");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/nvdec", smoke_nvdec_firmware_request_naming);

// ────────────────────────────────────────────────────────────────
// NVENC submission (item 4)
// ────────────────────────────────────────────────────────────────

use crate::nvenc::{
    nvenc_class_for, nvenc_falcon_base, nvenc_firmware_for, nvenc_instance_count,
    stage_nvenc_encode, NvencCodec, NVENC_APPID_AV1, NVENC_APPID_H264, NVENC_APPID_HEVC,
    NVENC_CLASS_ADA_A, NVENC_CLASS_MAXWELL_A, NVENC_CLASS_PASCAL_A, NVENC_CLASS_TURING_A,
    NVENC_EXECUTE, NVENC_SET_APPLICATION_ID,
};

fn smoke_nvenc_class_table_unique_per_family() -> TestResult {
    let classes = [
        nvenc_class_for(ChipFamily::Maxwell).unwrap_or(0),
        nvenc_class_for(ChipFamily::Pascal).unwrap_or(0),
        nvenc_class_for(ChipFamily::Volta).unwrap_or(0),
        nvenc_class_for(ChipFamily::Turing).unwrap_or(0),
        nvenc_class_for(ChipFamily::Ampere).unwrap_or(0),
        nvenc_class_for(ChipFamily::Ada).unwrap_or(0),
    ];
    for i in 0..classes.len() {
        if classes[i] == 0 {
            return TestResult::Fail("NVENC class must exist for every supported family");
        }
        for j in (i + 1)..classes.len() {
            if classes[i] == classes[j] {
                return TestResult::Fail("duplicate NVENC class across families");
            }
        }
    }
    if nvenc_class_for(ChipFamily::Maxwell) != Some(NVENC_CLASS_MAXWELL_A) {
        return TestResult::Fail("Maxwell NVENC class wrong");
    }
    if nvenc_class_for(ChipFamily::Pascal) != Some(NVENC_CLASS_PASCAL_A) {
        return TestResult::Fail("Pascal NVENC class wrong");
    }
    if nvenc_class_for(ChipFamily::Ada) != Some(NVENC_CLASS_ADA_A) {
        return TestResult::Fail("Ada NVENC class wrong");
    }
    if nvenc_instance_count(ChipFamily::Ada) < 1 {
        return TestResult::Fail("Ada must have at least 1 NVENC");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/nvenc",
    smoke_nvenc_class_table_unique_per_family
);

fn smoke_nvenc_method_ids_and_appids_pinned() -> TestResult {
    if NVENC_SET_APPLICATION_ID != 0x0100 {
        return TestResult::Fail("SET_APPLICATION_ID");
    }
    if NVENC_EXECUTE != 0x0300 {
        return TestResult::Fail("EXECUTE");
    }
    if NVENC_APPID_H264 != 3 || NVENC_APPID_HEVC != 7 || NVENC_APPID_AV1 != 9 {
        return TestResult::Fail("APP_ID values");
    }
    if NvencCodec::H264.app_id() != NVENC_APPID_H264 {
        return TestResult::Fail("codec → app_id");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/nvenc",
    smoke_nvenc_method_ids_and_appids_pinned
);

fn smoke_nvenc_stage_encode_byte_count_and_class() -> TestResult {
    let mut buf = [0u8; 64];
    let pb_len = {
        let mut pb = PbBuilder::new(&mut buf);
        stage_nvenc_encode(
            &mut pb,
            NVENC_CLASS_TURING_A,
            NvencCodec::Hevc,
            0x4000_0000,
            0xABCD,
        )
        .unwrap();
        pb.len()
    };
    // Blocks: SET_OBJECT (1) → 8, SET_APPLICATION_ID (1) → 8,
    // SET_CONTROL_PARAMS (2) → 12, EXECUTE (1) → 8. = 36 bytes.
    if pb_len != 36 {
        return TestResult::Fail("encode submission should be 36 bytes");
    }
    let class = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if class != NVENC_CLASS_TURING_A {
        return TestResult::Fail("bound class should be TURING_NVENC_A");
    }
    let appid = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
    if appid != NVENC_APPID_HEVC {
        return TestResult::Fail("APP_ID data should be HEVC");
    }
    // Firmware path lookups + Falcon base.
    let fwh = nvenc_firmware_for(NvencCodec::H264);
    if fwh.image_path != "nvidia/nvenc/h264.bin" {
        return TestResult::Fail("h264 enc fw path");
    }
    if nvenc_falcon_base(0) != crate::falcon::FALCON_BASE_NVENC0 {
        return TestResult::Fail("NVENC0 Falcon base");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/nvenc",
    smoke_nvenc_stage_encode_byte_count_and_class
);

// ────────────────────────────────────────────────────────────────
// GR engine clear-screen submission (item 11)
// ────────────────────────────────────────────────────────────────

use crate::gr::{
    stage_clear_screen, stage_ring_noop, GR_CLEAR_BUFFERS, GR_CLEAR_BUFFERS_COLOR_RGBA,
    GR_FORMAT_A8R8G8B8, GR_NO_OPERATION, GR_SET_CLEAR_COLOR_R, GR_SET_COLOR_TARGET_A_LOWER,
    GR_SET_OBJECT, GR_SUBCHANNEL,
};

fn smoke_gr_method_ids_match_nvhw_cl9097() -> TestResult {
    // Pin GR method ids — these are stable Fermi → Ada per cl9097.h.
    if GR_SET_OBJECT != 0x0000 {
        return TestResult::Fail("SET_OBJECT at method 0");
    }
    if GR_NO_OPERATION != 0x0100 {
        return TestResult::Fail("NO_OPERATION at 0x100");
    }
    if GR_CLEAR_BUFFERS != 0x0674 {
        return TestResult::Fail("CLEAR_BUFFERS at 0x674");
    }
    if GR_SET_COLOR_TARGET_A_LOWER != 0x0800 {
        return TestResult::Fail("SET_COLOR_TARGET_A_LOWER at 0x800");
    }
    if GR_SET_CLEAR_COLOR_R != 0x0820 {
        return TestResult::Fail("SET_CLEAR_COLOR_R at 0x820");
    }
    if GR_FORMAT_A8R8G8B8 != 0xCF {
        return TestResult::Fail("A8R8G8B8 format code = 0xCF");
    }
    if GR_SUBCHANNEL != 0 {
        return TestResult::Fail("GR subchannel = 0");
    }
    if GR_CLEAR_BUFFERS_COLOR_RGBA != 0xF0 {
        return TestResult::Fail("Clear-RGBA flag = 0xF0");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gr", smoke_gr_method_ids_match_nvhw_cl9097);

fn smoke_gr_stage_clear_screen_emits_4_blocks() -> TestResult {
    let mut buf = [0u8; 128];
    let pb_len = {
        let mut pb = PbBuilder::new(&mut buf);
        stage_clear_screen(
            &mut pb,
            crate::gr::MAXWELL_A,
            0x4000_0000_DEAD_BEEF,
            1920,
            1080,
            // White, full alpha.
            [0x3F80_0000, 0x3F80_0000, 0x3F80_0000, 0x3F80_0000],
        )
        .unwrap();
        pb.len()
    };
    // 4 PUSH_MTHD blocks: SET_OBJECT (1 data), color-target (5),
    // clear-color (4), CLEAR_BUFFERS (1). Bytes = 4 headers * 4 +
    // (1+5+4+1) * 4 = 16 + 44 = 60.
    if pb_len != 60 {
        return TestResult::Fail("clear-screen should be 60 bytes");
    }
    // First block header is SET_OBJECT, 1 word.
    let hdr0 = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if hdr0 & 0xFFFF != GR_SET_OBJECT as u32 {
        return TestResult::Fail("first block SET_OBJECT");
    }
    if (hdr0 >> 16) & 0x1FFF != 1 {
        return TestResult::Fail("SET_OBJECT block size 1");
    }
    // Data word 0 is class id.
    let class = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if class != crate::gr::MAXWELL_A {
        return TestResult::Fail("bound class should be MAXWELL_A");
    }
    // Second block header is SET_COLOR_TARGET_A_LOWER, 5 words.
    let hdr1 = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    if hdr1 & 0xFFFF != GR_SET_COLOR_TARGET_A_LOWER as u32 {
        return TestResult::Fail("second block should be color-target");
    }
    if (hdr1 >> 16) & 0x1FFF != 5 {
        return TestResult::Fail("color-target block size 5");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/gr",
    smoke_gr_stage_clear_screen_emits_4_blocks
);

fn smoke_gr_stage_ring_noop_minimal_byte_count() -> TestResult {
    let mut buf = [0u8; 16];
    let pb_len = {
        let mut pb = PbBuilder::new(&mut buf);
        stage_ring_noop(&mut pb).unwrap();
        pb.len()
    };
    if pb_len != 8 {
        return TestResult::Fail("NO_OPERATION should emit 8 bytes (hdr + 0)");
    }
    let hdr = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if hdr & 0xFFFF != GR_NO_OPERATION as u32 {
        return TestResult::Fail("ring-noop method id wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/gr",
    smoke_gr_stage_ring_noop_minimal_byte_count
);

// ────────────────────────────────────────────────────────────────
// CE async DMA submission (item 12)
// ────────────────────────────────────────────────────────────────

use crate::ce::{
    stage_ce_copy, CopyDesc, CE_FLAGS_BLOCKING, CE_FLAGS_DEFAULT, CE_FLAGS_DST_PITCH,
    CE_FLAGS_FLUSH_ENABLE, CE_FLAGS_MULTI_LINE_ENABLE, CE_FLAGS_SRC_PITCH,
    CE_FLAGS_TRANSFER_NON_PIPELINED, CE_SUBCHANNEL,
};

fn smoke_ce_launch_dma_flag_bits_pinned() -> TestResult {
    if CE_FLAGS_BLOCKING != 1 << 8 {
        return TestResult::Fail("BLOCKING at bit 8");
    }
    if CE_FLAGS_MULTI_LINE_ENABLE != 1 << 2 {
        return TestResult::Fail("MULTI_LINE_ENABLE at bit 2");
    }
    if CE_FLAGS_FLUSH_ENABLE != 1 << 26 {
        return TestResult::Fail("FLUSH_ENABLE at bit 26");
    }
    if CE_FLAGS_SRC_PITCH != 0 {
        return TestResult::Fail("SRC_PITCH = 0");
    }
    if CE_FLAGS_DST_PITCH != 0 {
        return TestResult::Fail("DST_PITCH = 0");
    }
    if CE_FLAGS_TRANSFER_NON_PIPELINED != 1 << 7 {
        return TestResult::Fail("TRANSFER_NON_PIPELINED at bit 7");
    }
    if CE_SUBCHANNEL != 4 {
        return TestResult::Fail("CE subchannel by convention 4");
    }
    // Default bundle must contain BLOCKING + NONPIPE + FLUSH +
    // MULTILINE.
    if CE_FLAGS_DEFAULT & CE_FLAGS_BLOCKING == 0 {
        return TestResult::Fail("DEFAULT should include BLOCKING");
    }
    if CE_FLAGS_DEFAULT & CE_FLAGS_MULTI_LINE_ENABLE == 0 {
        return TestResult::Fail("DEFAULT should include MULTI_LINE");
    }
    if CE_FLAGS_DEFAULT & CE_FLAGS_FLUSH_ENABLE == 0 {
        return TestResult::Fail("DEFAULT should include FLUSH");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/ce", smoke_ce_launch_dma_flag_bits_pinned);

fn smoke_ce_stage_copy_emits_4_blocks_with_class_bind() -> TestResult {
    let mut buf = [0u8; 128];
    let pb_len = {
        let mut pb = PbBuilder::new(&mut buf);
        let desc = CopyDesc {
            src: 0x1234_5678_DEAD_BEEF,
            dst: 0x8000_0000_FEED_F00D,
            line_length: 0x1000,
            line_count: 32,
            flags: CE_FLAGS_DEFAULT,
        };
        stage_ce_copy(&mut pb, crate::ce::MAXWELL_DMA_COPY_A, &desc).unwrap();
        pb.len()
    };
    // 4 blocks: SET_OBJECT (1), OFFSET_IN_UPPER (4),
    // LINE_LENGTH_IN (2), LAUNCH_DMA (1). Bytes:
    // 4+4 + 4+16 + 4+8 + 4+4 = 48.
    if pb_len != 48 {
        return TestResult::Fail("CE copy should emit 48 bytes");
    }
    // Verify the SET_OBJECT block sets MAXWELL_DMA_COPY_A.
    let class = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if class != crate::ce::MAXWELL_DMA_COPY_A {
        return TestResult::Fail("bound class should be MAXWELL_DMA_COPY_A");
    }
    // The 4-word src/dst block follows the SET_OBJECT block. Header at
    // offset 8.
    let hdr1 = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    if (hdr1 >> 16) & 0x1FFF != 4 {
        return TestResult::Fail("src/dst block size 4 words");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/ce",
    smoke_ce_stage_copy_emits_4_blocks_with_class_bind
);

// ────────────────────────────────────────────────────────────────
// Live AUX transfer loop (item 2)
// ────────────────────────────────────────────────────────────────

use crate::disp::nv50::{aux_chan_regs, aux_ctrl_bits, AuxAction, AuxLoop, AuxReply};

fn smoke_aux_reply_nibble_decode_matches_dp_spec() -> TestResult {
    // VESA DP 1.4 §3.4.1: reply codes 0/1/2 (native) and 4/5/6
    // (I²C).
    if AuxReply::from_nibble(0x0) != AuxReply::Ack {
        return TestResult::Fail("0x0 → Ack");
    }
    if AuxReply::from_nibble(0x1) != AuxReply::Nack {
        return TestResult::Fail("0x1 → Nack");
    }
    if AuxReply::from_nibble(0x2) != AuxReply::Defer {
        return TestResult::Fail("0x2 → Defer");
    }
    if AuxReply::from_nibble(0x4) != AuxReply::I2cAck {
        return TestResult::Fail("0x4 → I2cAck");
    }
    if AuxReply::from_nibble(0x5) != AuxReply::I2cNack {
        return TestResult::Fail("0x5 → I2cNack");
    }
    if AuxReply::from_nibble(0x6) != AuxReply::I2cDefer {
        return TestResult::Fail("0x6 → I2cDefer");
    }
    if AuxReply::from_nibble(0xF) != AuxReply::Timeout {
        return TestResult::Fail("0xF → synthetic Timeout");
    }
    if AuxReply::from_nibble(0x3) != AuxReply::Unknown(0x3) {
        return TestResult::Fail("Reserved 0x3 → Unknown(3)");
    }
    if !AuxReply::Ack.is_ok() || !AuxReply::I2cAck.is_ok() {
        return TestResult::Fail("Ack / I2cAck must be is_ok");
    }
    if !AuxReply::Defer.should_retry() || !AuxReply::I2cDefer.should_retry() {
        return TestResult::Fail("DEFER nibbles must request retry");
    }
    if AuxReply::Nack.should_retry() {
        return TestResult::Fail("NACK must NOT request retry");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/disp",
    smoke_aux_reply_nibble_decode_matches_dp_spec
);

fn smoke_aux_loop_retries_then_exhausts() -> TestResult {
    // 32 DEFER replies in a row → 32 backoffs, 33rd → ExhaustedRetries.
    let mut lp = AuxLoop::new();
    for _ in 0..32 {
        let act = lp.step(AuxReply::Defer);
        match act {
            AuxAction::Backoff(400) => {}
            other => {
                let _ = other;
                return TestResult::Fail("32 first defers must yield Backoff(400)");
            }
        }
    }
    match lp.step(AuxReply::Defer) {
        AuxAction::ExhaustedRetries => {}
        _ => return TestResult::Fail("33rd defer must yield ExhaustedRetries"),
    }
    // Ack short-circuits.
    let mut lp = AuxLoop::new();
    if lp.step(AuxReply::Ack) != AuxAction::Done {
        return TestResult::Fail("Ack → Done");
    }
    // Nack is FatalNack.
    if AuxLoop::new().step(AuxReply::Nack) != AuxAction::FatalNack {
        return TestResult::Fail("Nack → FatalNack");
    }
    // Timeout propagates.
    if AuxLoop::new().step(AuxReply::Timeout) != AuxAction::Timeout {
        return TestResult::Fail("Timeout reply → AuxAction::Timeout");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/disp", smoke_aux_loop_retries_then_exhausts);

fn smoke_aux_chan_registers_match_g94_layout() -> TestResult {
    // Pinned register offsets from g94_i2c_aux_xfer.
    if aux_chan_regs::CTRL != 0x00E4E4 {
        return TestResult::Fail("AUX CTRL register at 0xE4E4");
    }
    if aux_chan_regs::STAT != 0x00E4E8 {
        return TestResult::Fail("AUX STAT register at 0xE4E8");
    }
    if aux_chan_regs::ADDR != 0x00E4E0 {
        return TestResult::Fail("AUX ADDR register at 0xE4E0");
    }
    if aux_chan_regs::DATA_WR != 0x00E4C0 {
        return TestResult::Fail("AUX DATA_WR at 0xE4C0");
    }
    if aux_chan_regs::DATA_RD != 0x00E4D0 {
        return TestResult::Fail("AUX DATA_RD at 0xE4D0");
    }
    if aux_chan_regs::CH_STRIDE != 0x50 {
        return TestResult::Fail("AUX channel stride 0x50");
    }
    if aux_ctrl_bits::RESET != 0x8000_0000 {
        return TestResult::Fail("RESET bit at 0x80000000");
    }
    if aux_ctrl_bits::TRANSACT != 0x0001_0000 {
        return TestResult::Fail("TRANSACT bit at 0x00010000");
    }
    if aux_ctrl_bits::IDLE_MASK != 0x0301_0000 {
        return TestResult::Fail("IDLE_MASK 0x03010000");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/disp",
    smoke_aux_chan_registers_match_g94_layout
);

// ────────────────────────────────────────────────────────────────
// Live mode-set commit (item 1)
// ────────────────────────────────────────────────────────────────

use crate::disp::nv50::{
    enc_pixel_clock, enc_raster_blank_end, enc_raster_blank_start, enc_raster_size,
    enc_raster_sync_end, head_method, put_value, stage_head_mode, stage_head_scanout, stage_update,
    DISP_CHAN_GET, DISP_CHAN_PUT, HEAD_CONTROL_INTERLACED, HEAD_CONTROL_PROGRESSIVE,
    NV507D_HEAD_SET_CONTEXT_DMA_ISO, NV507D_HEAD_SET_CONTROL, NV507D_HEAD_SET_OFFSET,
    NV507D_HEAD_SET_OVERSCAN_COLOR, NV507D_HEAD_SET_PIXEL_CLOCK, NV507D_HEAD_SET_RASTER_BLANK_END,
    NV507D_HEAD_SET_RASTER_BLANK_START, NV507D_HEAD_SET_RASTER_SIZE,
    NV507D_HEAD_SET_RASTER_SYNC_END, NV507D_HEAD_STRIDE, NV507D_UPDATE,
    PIXEL_CLOCK_MODE_CLK_CUSTOM,
};
fn smoke_disp_nv507d_method_addresses_match_cl507d_h() -> TestResult {
    // Method ids from
    // include/nvhw/class/cl507d.h. Pin them so a future change to
    // the const table is caught at test time.
    if NV507D_UPDATE != 0x0080 {
        return TestResult::Fail("NV507D::UPDATE method should be 0x80");
    }
    if NV507D_HEAD_SET_PIXEL_CLOCK != 0x0804 {
        return TestResult::Fail("NV507D::HEAD_SET_PIXEL_CLOCK(0) should be 0x804");
    }
    if NV507D_HEAD_SET_CONTROL != 0x0808 {
        return TestResult::Fail("NV507D::HEAD_SET_CONTROL(0) should be 0x808");
    }
    if NV507D_HEAD_SET_OVERSCAN_COLOR != 0x0810 {
        return TestResult::Fail("NV507D::HEAD_SET_OVERSCAN_COLOR(0) should be 0x810");
    }
    if NV507D_HEAD_SET_RASTER_SIZE != 0x0814 {
        return TestResult::Fail("HEAD_SET_RASTER_SIZE(0) should be 0x814");
    }
    if NV507D_HEAD_SET_RASTER_SYNC_END != 0x0818 {
        return TestResult::Fail("HEAD_SET_RASTER_SYNC_END(0) should be 0x818");
    }
    if NV507D_HEAD_SET_RASTER_BLANK_END != 0x081C {
        return TestResult::Fail("HEAD_SET_RASTER_BLANK_END(0) should be 0x81C");
    }
    if NV507D_HEAD_SET_RASTER_BLANK_START != 0x0820 {
        return TestResult::Fail("HEAD_SET_RASTER_BLANK_START(0) should be 0x820");
    }
    if NV507D_HEAD_SET_OFFSET != 0x0860 {
        return TestResult::Fail("HEAD_SET_OFFSET(0,0) should be 0x860");
    }
    if NV507D_HEAD_SET_CONTEXT_DMA_ISO != 0x0874 {
        return TestResult::Fail("HEAD_SET_CONTEXT_DMA_ISO(0) should be 0x874");
    }
    if NV507D_HEAD_STRIDE != 0x0400 {
        return TestResult::Fail("HEAD stride must be 0x400");
    }
    // Per-HEAD computation: HEAD(1) PIXEL_CLOCK = 0x804 + 0x400 = 0xC04.
    if head_method(NV507D_HEAD_SET_PIXEL_CLOCK, 1) != 0x0C04 {
        return TestResult::Fail("head_method(PIXEL_CLOCK, 1) mismatched");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/disp",
    smoke_disp_nv507d_method_addresses_match_cl507d_h
);

fn smoke_disp_pixel_clock_field_encoding() -> TestResult {
    // 148500 kHz (1080p60 pixel clock) with custom mode.
    let v = enc_pixel_clock(148_500, true, false);
    if v & 0x003F_FFFF != 148_500 {
        return TestResult::Fail("FREQUENCY field bits[21:0] wrong");
    }
    if v & PIXEL_CLOCK_MODE_CLK_CUSTOM == 0 {
        return TestResult::Fail("CLK_CUSTOM mode bits should be set");
    }
    if v & (1 << 24) != 0 {
        return TestResult::Fail("ADJ1000DIV1001 should be off");
    }
    // ntsc adjust.
    let v2 = enc_pixel_clock(27_000, false, true);
    if v2 & (1 << 24) == 0 {
        return TestResult::Fail("ADJ1000DIV1001 should be on");
    }
    if v2 & PIXEL_CLOCK_MODE_CLK_CUSTOM != 0 {
        return TestResult::Fail("CLK_CUSTOM should be off when custom=false");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/disp", smoke_disp_pixel_clock_field_encoding);

fn smoke_disp_raster_size_sync_blank_packing() -> TestResult {
    // 1080p timings: htotal=2200, vtotal=1125.
    let v = enc_raster_size(2200, 1125);
    if v & 0x7FFF != 2200 {
        return TestResult::Fail("WIDTH bits[14:0] wrong");
    }
    if (v >> 16) & 0x7FFF != 1125 {
        return TestResult::Fail("HEIGHT bits[30:16] wrong");
    }
    let s = enc_raster_sync_end(2052, 1089);
    if s & 0x7FFF != 2052 || (s >> 16) & 0x7FFF != 1089 {
        return TestResult::Fail("sync_end packing wrong");
    }
    let be = enc_raster_blank_end(280, 45);
    if be & 0x7FFF != 280 || (be >> 16) & 0x7FFF != 45 {
        return TestResult::Fail("blank_end packing wrong");
    }
    let bs = enc_raster_blank_start(2052, 1089);
    if bs & 0x7FFF != 2052 || (bs >> 16) & 0x7FFF != 1089 {
        return TestResult::Fail("blank_start packing wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/disp",
    smoke_disp_raster_size_sync_blank_packing
);

fn smoke_disp_stage_head_mode_writes_two_blocks() -> TestResult {
    let mut buf = [0u8; 128];
    let m = Mode {
        clock_khz: 148500,
        h_display: 1920,
        h_sync_start: 2008,
        h_sync_end: 2052,
        h_total: 2200,
        v_display: 1080,
        v_sync_start: 1084,
        v_sync_end: 1089,
        v_total: 1125,
        flags: ModeFlags::default(),
    };
    let pb_len = {
        let mut pb = PbBuilder::new(&mut buf);
        stage_head_mode(&mut pb, 0, &m).unwrap();
        pb.len()
    };
    // Two PUSH_MTHD blocks: first block has 2 data words (PIXEL_CLOCK + CONTROL),
    // second has 5 (OVERSCAN_COLOR + 4 raster words). Per header-shape that's
    // 4 + 2*4 + 4 + 5*4 = 36 bytes.
    if pb_len != 36 {
        return TestResult::Fail("stage_head_mode should write 36 bytes (2 + 5 data + 2 hdrs)");
    }
    // Verify first header word's method id.
    let hdr0 = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if hdr0 & 0xFFFF != NV507D_HEAD_SET_PIXEL_CLOCK as u32 {
        return TestResult::Fail("first header method should be PIXEL_CLOCK(0)");
    }
    if (hdr0 >> 16) & 0x1FFF != 2 {
        return TestResult::Fail("first header size should be 2 words");
    }
    // Second header word.
    let hdr1 = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
    if hdr1 & 0xFFFF != NV507D_HEAD_SET_OVERSCAN_COLOR as u32 {
        return TestResult::Fail("second header method should be OVERSCAN_COLOR(0)");
    }
    if (hdr1 >> 16) & 0x1FFF != 5 {
        return TestResult::Fail("second header size should be 5 words");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/disp",
    smoke_disp_stage_head_mode_writes_two_blocks
);

fn smoke_disp_stage_head_scanout_and_update() -> TestResult {
    let mut buf = [0u8; 64];
    let pb_len = {
        let mut pb = PbBuilder::new(&mut buf);
        stage_head_scanout(&mut pb, 0, 0x1234_5600, 0xCAFEC0DE).unwrap();
        let after_scanout = pb.len();
        if after_scanout != 16 {
            return TestResult::Fail("scanout stage should be 16 bytes");
        }
        stage_update(&mut pb, 0).unwrap();
        pb.len()
    };
    // 2 PUSH_MTHD blocks each with 1 data word for scanout (16 bytes),
    // then UPDATE adds 8 bytes (hdr + 1 data) = 24 total.
    if pb_len != 16 + 8 {
        return TestResult::Fail("UPDATE adds 8 bytes (hdr + 1 data)");
    }
    let data0 = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if data0 != (0x1234_5600u32 >> 8) {
        return TestResult::Fail("OFFSET should be fb_offset_bytes >> 8");
    }
    let hdr_upd = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
    if hdr_upd & 0xFFFF != NV507D_UPDATE as u32 {
        return TestResult::Fail("UPDATE method id wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/disp",
    smoke_disp_stage_head_scanout_and_update
);

fn smoke_disp_put_pointer_encoding_matches_cl507c() -> TestResult {
    // Per cl507c.h::NV507C_PUT_PTR (bits[11:2]) the byte offset is
    // shifted right by 2 to yield the word index.
    if put_value(0) != 0 {
        return TestResult::Fail("0 → 0");
    }
    if put_value(4) != 4 {
        return TestResult::Fail("byte=4 → PUT[2]=1 → 0x4");
    }
    if put_value(64) != 64 {
        return TestResult::Fail("byte=64 → PUT[7]=16 → 0x40");
    }
    // Mask out non-word bits.
    if put_value(0xFFFF_FFFF) & 0x3 != 0 {
        return TestResult::Fail("bottom 2 bits must always be zero");
    }
    if DISP_CHAN_PUT != 0 || DISP_CHAN_GET != 4 {
        return TestResult::Fail("PUT at offset 0, GET at offset 4");
    }
    // The encoder must clamp into the [11:2] field range.
    if put_value(0xFFFF_FFFF) > 0x0FFF {
        return TestResult::Fail("PUT must stay inside bits[11:2]");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/disp",
    smoke_disp_put_pointer_encoding_matches_cl507c
);

fn smoke_disp_head_control_interlace_bit_pin() -> TestResult {
    if HEAD_CONTROL_PROGRESSIVE != 0 {
        return TestResult::Fail("progressive should be 0");
    }
    if HEAD_CONTROL_INTERLACED != 1 {
        return TestResult::Fail("interlaced should be 1");
    }
    // stage_head_mode must propagate the flag.
    let mut buf = [0u8; 64];
    let m = Mode {
        clock_khz: 27_000,
        h_display: 720,
        h_sync_start: 736,
        h_sync_end: 798,
        h_total: 858,
        v_display: 480,
        v_sync_start: 484,
        v_sync_end: 488,
        v_total: 525,
        flags: ModeFlags {
            hsync_positive: true,
            vsync_positive: true,
            interlaced: true,
            double_scan: false,
        },
    };
    {
        let mut pb = PbBuilder::new(&mut buf);
        stage_head_mode(&mut pb, 0, &m).unwrap();
    }
    // The CONTROL data word is the second word in the first
    // PUSH_MTHD block (after PIXEL_CLOCK). That's bytes 8..12.
    let ctrl = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    if ctrl != HEAD_CONTROL_INTERLACED {
        return TestResult::Fail("interlaced flag should produce CONTROL=1");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/disp",
    smoke_disp_head_control_interlace_bit_pin
);

// ────────────────────────────────────────────────────────────────
// Multi-GPU controller list (item 6)
// ────────────────────────────────────────────────────────────────

fn smoke_pci_controller_list_starts_empty() -> TestResult {
    crate::pci::__reset_for_test();
    if crate::pci::is_probed() {
        return TestResult::Fail("freshly-reset controller list must be empty");
    }
    if crate::pci::card_count() != 0 {
        return TestResult::Fail("card_count() must be 0 after reset");
    }
    if !crate::pci::card_indices().is_empty() {
        return TestResult::Fail("card_indices() must be empty after reset");
    }
    if crate::pci::card_arc(0).is_some() {
        return TestResult::Fail("card_arc on empty list returns None");
    }
    if crate::pci::with_card(0, |_| ()).is_some() {
        return TestResult::Fail("with_card on empty list returns None");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/pci", smoke_pci_controller_list_starts_empty);

fn smoke_pci_controller_list_api_surface_exists() -> TestResult {
    // Verify the new multi-card API surface compiles + answers
    // consistently on an empty list. Real card-bringup happens in
    // QEMU/bare-metal integration tests; this is a compile-time
    // pin for the public API plus the boot-time helpers.
    crate::pci::__reset_for_test();
    let _ = crate::pci::is_probed();
    let _ = crate::pci::card_count();
    let v = crate::pci::card_indices();
    if !v.is_empty() {
        return TestResult::Fail("indices vec should be empty");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/pci",
    smoke_pci_controller_list_api_surface_exists
);

fn smoke_pcie_recovery_callback_vote_table() -> TestResult {
    use crate::pcie_recovery::CardRecovery;
    use narf_bus::pcie_recovery::{ErrorCallback, PciChannelState, PciErrSeverity, PciErsResult};
    let r = CardRecovery::new(
        0,
        narf_bus::BusAddr::Pcie(narf_bus::addr::PcieAddr::new(0, 0, 0, 0)),
    );
    // The channel state decides the vote, as in Linux's
    // `pci_error_handlers::error_detected`: a working channel can
    // recover in place, a frozen one needs the slot reset, and a
    // permanently failed one gets disconnected whatever the severity.
    if r.error_detected(PciErrSeverity::NonFatal, PciChannelState::Normal)
        != PciErsResult::CanRecover
    {
        return TestResult::Fail("a normal channel must yield CanRecover");
    }
    if r.error_detected(PciErrSeverity::Fatal, PciChannelState::Frozen) != PciErsResult::NeedReset {
        return TestResult::Fail("a frozen channel must yield NeedReset");
    }
    if r.error_detected(PciErrSeverity::Fatal, PciChannelState::PermFailure)
        != PciErsResult::Disconnect
    {
        return TestResult::Fail("a permanently failed channel must yield Disconnect");
    }
    // Three calls observed via the counter.
    if r.error_detected_count
        .load(core::sync::atomic::Ordering::SeqCst)
        != 3
    {
        return TestResult::Fail("error_detected counter must reach 3");
    }
    // slot_reset on a card-not-in-list returns Disconnect.
    crate::pci::__reset_for_test();
    if r.slot_reset() != PciErsResult::Disconnect {
        return TestResult::Fail("unregistered card → Disconnect");
    }
    r.resume();
    if r.resume_count.load(core::sync::atomic::Ordering::SeqCst) != 1 {
        return TestResult::Fail("resume counter must increment");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/pcie_recovery",
    smoke_pcie_recovery_callback_vote_table
);

// ── PCI probe-decline (#1177) ─────────────────────────────────────

fn smoke_nvidia_pci_probe_declines_wrong_vendor() -> TestResult {
    // #1177: the nvidia-class entry is a class match (PCI class
    // 0x03, display), so `probe` is offered every display
    // controller — AMD, Intel, virtio-gpu, … A wrong vendor is an
    // identity mismatch, not a broken device: the ProbeError
    // contract (bus spec §9.3) requires the `NotForThisDriver`
    // decline so `probe_all` falls through to the next candidate.
    // Pre-fix this returned `BadDevice`, a terminal error that
    // stops the walk, so this smoke fails on the unfixed tree.
    // The vendor check is the first statement in `pci::probe`,
    // preceding any device access, so a synthetic device suffices
    // on both arches.
    use crate::pci;
    use narf_bus::{BusAddr, BusDevice, BusDeviceCap, BusKind, DeviceId, PcieAddr, ProbeError};
    use narf_capabilities::Cap;
    use narf_memory::PhysAddr;
    let addr = PcieAddr::new(0, 0, 1, 0);
    let dev = BusDevice {
        addr: BusAddr::Pcie(addr),
        id: DeviceId {
            // Intel — a non-NVIDIA vendor behind the class backstop.
            vendor: 0x8086,
            // Uninspected on the decline path.
            device: 0x0000,
            // Display class, VGA subclass.
            class: 0x030000,
            subsystem_vendor: 0,
            subsystem_id: 0,
        },
        kind: BusKind::Pcie {
            addr,
            cfg_phys: PhysAddr::new(0),
        },
    };
    let cap =
        Cap::<BusDeviceCap, narf_capabilities::Write>::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)");
    match pci::probe(dev, cap) {
        Err(ProbeError::NotForThisDriver) => TestResult::Pass,
        Err(ProbeError::BadDevice) => {
            TestResult::Fail("nvidia: wrong vendor declined as BadDevice, not NotForThisDriver")
        }
        Err(_) => TestResult::Fail("nvidia: wrong vendor rejected with the wrong error"),
        Ok(_) => TestResult::Fail("nvidia: probe must not claim a wrong-vendor device"),
    }
}
kernel_test_in!(
    "drivers/nvidia/pci",
    smoke_nvidia_pci_probe_declines_wrong_vendor
);

#[cfg(target_arch = "x86_64")]
fn smoke_nvidia_pci_probe_accepts_nvidia_device() -> TestResult {
    // Positive half of #1177: a device whose vendor IS NVIDIA must
    // not be declined — the probe proceeds to bring-up and binds.
    // Runs against the machine's real NVIDIA function; Skips where
    // no display-class NVIDIA function is enumerated (QEMU CI).
    // x86_64-only: the enumeration re-runs init over QEMU q35's
    // ECAM window, mirroring the smbus accept smoke (#1176).
    use crate::chip::{NVIDIA_VENDOR, PCI_CLASS_DISPLAY};
    use crate::pci;
    use narf_bus::x86_64::ECAM_DEFAULT_BASE;
    use narf_bus::{devices, BusDeviceCap, ProbeError};
    use narf_capabilities::Cap;
    // SAFETY: the kernel-test harness runs post-boot, so the
    // allocator is online and the bootloader handoff is complete;
    // `ECAM_DEFAULT_BASE` is QEMU q35's known-good ECAM window and
    // the enumerator only reads config space (rejecting all-1s),
    // so re-running init here is sound. (Same pattern as the
    // smbus accept smoke, #1176.)
    let _ = unsafe { narf_bus::init(ECAM_DEFAULT_BASE) };
    let devs = devices();
    let Some(dev) = devs.iter().find(|d| {
        d.id.vendor == NVIDIA_VENDOR && ((d.id.class >> 16) & 0xFF) as u8 == PCI_CLASS_DISPLAY
    }) else {
        return TestResult::Skip("no NVIDIA display device enumerated on this machine");
    };
    let cap =
        Cap::<BusDeviceCap, narf_capabilities::Write>::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)");
    match pci::probe(*dev, cap) {
        Ok(()) => TestResult::Pass,
        Err(ProbeError::NotForThisDriver) => {
            TestResult::Fail("nvidia: probe declined a real NVIDIA device")
        }
        Err(_) => TestResult::Fail("nvidia: probe of a real NVIDIA device failed"),
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "drivers/nvidia/pci",
    smoke_nvidia_pci_probe_accepts_nvidia_device
);

// ── Single Nvidia PCI probe owner (crate-split step 1) ──────────

fn smoke_nvidia_single_pci_probe_owner() -> TestResult {
    // Step 1 of the Nvidia crate split: `drivers/gpu/nvidia` is
    // the single PCI probe owner for Nvidia hardware. The
    // `narf-drivers-gpu` copy's `nvidia-gpu-pci` registration is
    // deleted (step 3 deleted the gpu codec files outright), so
    // no match whose probe is not this crate's `pci::probe` may
    // carry an Nvidia name. This guards the probe race: both
    // crates registered the same 13 PCI IDs, and the gpu copy's
    // probe was the only claimant for its gpu-only 0x2820 —
    // step 3 folded that ID (AD106M RTX 4070 Max-Q / Mobile,
    // pci.ids 2026.10.27) into this crate's table, so the
    // foreign-claimant case it guarded is gone too.
    //
    // The fixture (re-)registers the crate's own matches first so
    // it does not depend on initcall ordering in the harness:
    // `register` is idempotent on (name, kind), so re-adding the
    // crate's entries is a no-op when boot already ran them.
    // A pre-fix tree still fails: the gpu copy's 13 overlapping
    // entries share (name, kind) with this crate's and collapse
    // onto them, but its gpu-only 0x2820 entry
    // ("nvidia-ad104-4080m") has no counterpart here, so it
    // survives the re-registration and trips the foreign-owner
    // check below.
    //
    // Probe identity is compared with `core::ptr::fn_addr_eq`
    // (not `==`): raw fn-pointer comparison is linted
    // (`unpredictable_function_pointer_comparisons`) because
    // fn addresses are not guaranteed unique across codegen units.
    crate::pci::register_pci_driver();
    let ours_probe: narf_bus::PciProbeFn = crate::pci::probe;
    let regs = narf_bus::registered_pci_drivers();
    let ours = regs
        .iter()
        .filter(|m| core::ptr::fn_addr_eq(m.probe, ours_probe))
        .count();
    if ours != crate::chip::KNOWN_DEVICES.len() + 1 {
        return TestResult::Fail(
            "crate's own Nvidia registrations are not KNOWN_DEVICES + class backstop",
        );
    }
    for m in regs.iter() {
        if (m.name.starts_with("nvidia-") || m.name == "nvidia-class")
            && !core::ptr::fn_addr_eq(m.probe, ours_probe)
        {
            return TestResult::Fail("a second Nvidia PCI probe owner is registered");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/pci", smoke_nvidia_single_pci_probe_owner);

// ────────────────────────────────────────────────────────────────
// GSP firmware acquisition + nvfw container parse (lane GSP-1)
// ────────────────────────────────────────────────────────────────

use crate::gsp_fw::{
    acquire, blob_name, fw_dir, parse_booter, required_blobs, AcquireError, BlobOutcome,
    BlobResult, GspBlobKind, GspFirmware, NvfwError, GSP_FW_VERSION,
};

/// Write a little-endian u32 at `off` into a test fixture buffer.
fn gsp_put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn smoke_gsp_fw_required_blobs_per_family() -> TestResult {
    // Turing: booter pair + bootloader + RM image.
    if required_blobs(ChipFamily::Turing).len() != 4 {
        return TestResult::Fail("Turing should need exactly four GSP blobs");
    }
    // Ampere/Ada add the VRAM scrubber HS ucode.
    for fam in [ChipFamily::Ampere, ChipFamily::Ada] {
        let set = required_blobs(fam);
        if set.len() != 5 {
            return TestResult::Fail("Ampere/Ada should need five GSP blobs");
        }
        if !set.contains(&GspBlobKind::Scrubber) {
            return TestResult::Fail("Ampere/Ada must include the scrubber blob");
        }
    }
    // Pre-GSP families need nothing from this path.
    for fam in [ChipFamily::Maxwell, ChipFamily::Pascal, ChipFamily::Volta] {
        if !required_blobs(fam).is_empty() {
            return TestResult::Fail("pre-Turing families need no GSP blobs");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/gsp_fw",
    smoke_gsp_fw_required_blobs_per_family
);

fn smoke_gsp_fw_dir_and_name() -> TestResult {
    // Discrete ASIC tags match linux-firmware directories 1:1.
    if fw_dir("tu102") != Some("tu102") || fw_dir("ga102") != Some("ga102") {
        return TestResult::Fail("discrete GSP ASICs must map to their own fw dir");
    }
    // Mobile AD106M shares the AD106 firmware directory.
    if fw_dir("ad106m") != Some("ad106") {
        return TestResult::Fail("ad106m must fold onto the ad106 firmware dir");
    }
    // A non-GSP ASIC has no firmware directory.
    if fw_dir("gp104").is_some() {
        return TestResult::Fail("pre-Turing ASIC must have no GSP fw dir");
    }
    // Canonical blob name format.
    let name = blob_name("tu102", GspBlobKind::BooterLoad, GSP_FW_VERSION);
    if name != "nvidia/tu102/gsp/booter_load-535.113.01.bin" {
        return TestResult::Fail("blob_name format drifted from nvidia/<dir>/gsp/<stem>-<ver>.bin");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_fw", smoke_gsp_fw_dir_and_name);

fn smoke_gsp_fw_blob_kind_classification() -> TestResult {
    // Booter pair + scrubber are HS containers GSP-1 parses.
    for k in [
        GspBlobKind::BooterLoad,
        GspBlobKind::BooterUnload,
        GspBlobKind::Scrubber,
    ] {
        if !k.is_hs_container() {
            return TestResult::Fail("booter/scrubber blobs must be HS containers");
        }
    }
    // The RM image and RISC-V bootloader are not HS-container-parsed here.
    for k in [GspBlobKind::Bootloader, GspBlobKind::GspRm] {
        if k.is_hs_container() {
            return TestResult::Fail("bootloader/gsp image must not parse as HS in GSP-1");
        }
    }
    if GspBlobKind::GspRm.stem() != "gsp" || GspBlobKind::BooterUnload.stem() != "booter_unload" {
        return TestResult::Fail("blob stem drifted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/gsp_fw",
    smoke_gsp_fw_blob_kind_classification
);

/// Build a minimal-but-well-formed booter (HS) container fixture.
fn gsp_booter_fixture() -> alloc::vec::Vec<u8> {
    let mut buf = alloc::vec![0u8; 0x100];
    // nvfw_bin_hdr @ 0.
    gsp_put_u32(&mut buf, 0, 0x10DE_1234); // bin_magic
    gsp_put_u32(&mut buf, 4, 2); // bin_ver
    gsp_put_u32(&mut buf, 8, 0x100); // bin_size
    gsp_put_u32(&mut buf, 12, 0x80); // header_offset -> hs header
    gsp_put_u32(&mut buf, 16, 0x40); // data_offset  -> image
    gsp_put_u32(&mut buf, 20, 0x40); // data_size
                                     // nvfw_hs_header_v2 @ 0x80.
    gsp_put_u32(&mut buf, 0x80, 0xC0); // sig_prod_offset
    gsp_put_u32(&mut buf, 0x84, 0x10); // sig_prod_size
    gsp_put_u32(&mut buf, 0x98, 1); // num_sig
    gsp_put_u32(&mut buf, 0x9C, 0xA4); // header_offset -> load header
    gsp_put_u32(&mut buf, 0xA0, 0x14); // header_size
                                       // nvfw_hs_load_header_v2 @ 0xA4.
    gsp_put_u32(&mut buf, 0xA4, 0); // os_code_offset
    gsp_put_u32(&mut buf, 0xA8, 0x20); // os_code_size
    gsp_put_u32(&mut buf, 0xAC, 0x20); // os_data_offset
    gsp_put_u32(&mut buf, 0xB0, 0x20); // os_data_size
    gsp_put_u32(&mut buf, 0xB4, 1); // num_apps
                                    // app[0] @ 0xB8 (secure HS section descriptor).
    gsp_put_u32(&mut buf, 0xB8, 0x30); // app[0].offset (secure IMEM dst)
    gsp_put_u32(&mut buf, 0xBC, 0x10); // app[0].size   (secure section size)
    buf
}

fn smoke_gsp_fw_parse_booter_valid() -> TestResult {
    let buf = gsp_booter_fixture();
    let img = match parse_booter(&buf) {
        Ok(i) => i,
        Err(_) => return TestResult::Fail("well-formed booter fixture failed to parse"),
    };
    if img.bin_magic != 0x10DE_1234 || img.bin_ver != 2 {
        return TestResult::Fail("bin header fields mis-decoded");
    }
    if img.image_offset != 0x40 || img.image_size != 0x40 {
        return TestResult::Fail("image offset/size mis-decoded");
    }
    if img.sig_offset != 0xC0 || img.sig_size != 0x10 {
        return TestResult::Fail("production signature mis-decoded");
    }
    if img.code_offset != 0 || img.code_size != 0x20 {
        return TestResult::Fail("os code segment mis-decoded");
    }
    if img.data_offset != 0x20 || img.data_size != 0x20 {
        return TestResult::Fail("os data segment mis-decoded");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_fw", smoke_gsp_fw_parse_booter_valid);

fn smoke_gsp_fw_parse_booter_rejects_malformed() -> TestResult {
    // Too small for even the bin header.
    if parse_booter(&[0u8; 8]) != Err(NvfwError::TooSmall) {
        return TestResult::Fail("short buffer must be TooSmall");
    }
    // Image that runs off the end of the blob.
    let mut buf = gsp_booter_fixture();
    gsp_put_u32(&mut buf, 20, 0xFFFF_FFFF); // data_size
    match parse_booter(&buf) {
        Err(NvfwError::OutOfBounds("bin.data")) => {}
        _ => return TestResult::Fail("oversized image must be rejected OutOfBounds(bin.data)"),
    }
    // HS header offset past the end of the blob.
    let mut buf = gsp_booter_fixture();
    gsp_put_u32(&mut buf, 12, 0xF000); // header_offset
    match parse_booter(&buf) {
        Err(NvfwError::OutOfBounds("hs_header_v2")) => {}
        _ => return TestResult::Fail("far hs header must be rejected OutOfBounds(hs_header_v2)"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/gsp_fw",
    smoke_gsp_fw_parse_booter_rejects_malformed
);

fn smoke_gsp_fw_acquire_family_gate() -> TestResult {
    let (_w, fw) = narf_firmware::bootstrap_authority();
    // Pre-Turing card: acquisition refuses outright.
    let pascal = crate::chip::chip_info_for_pci_id(NVIDIA_VENDOR, GP104_GTX_1080).unwrap();
    if acquire(pascal, &fw) != Err(AcquireError::NotGspFamily) {
        return TestResult::Fail("acquire must refuse a non-GSP family");
    }
    // Turing card: produces a report with one outcome per required
    // blob, names fully formed. (Presence depends on the registry;
    // we assert only the invariant shape so the test is hermetic.)
    let turing =
        crate::chip::chip_info_for_pci_id(NVIDIA_VENDOR, crate::chip::TU102_RTX_2080_TI).unwrap();
    let report = match acquire(turing, &fw) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("acquire must succeed for a GSP family"),
    };
    if report.blobs.len() != required_blobs(ChipFamily::Turing).len() {
        return TestResult::Fail("report must carry one outcome per required blob");
    }
    let first = &report.blobs[0];
    if first.kind != GspBlobKind::BooterLoad
        || first.name != "nvidia/tu102/gsp/booter_load-535.113.01.bin"
    {
        return TestResult::Fail("first Turing blob must be the formatted booter_load name");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_fw", smoke_gsp_fw_acquire_family_gate);

fn smoke_gsp_fw_report_completeness() -> TestResult {
    use alloc::string::String;
    use alloc::vec;
    let loaded = |kind: GspBlobKind| BlobOutcome {
        kind,
        name: String::from("x"),
        result: BlobResult::Loaded {
            size: 1,
            booter: None,
        },
    };
    let complete = GspFirmware {
        asic: "tu102",
        family: ChipFamily::Turing,
        blobs: vec![loaded(GspBlobKind::Bootloader), loaded(GspBlobKind::GspRm)],
    };
    if !complete.is_complete() || complete.missing_count() != 0 {
        return TestResult::Fail("all-Loaded report must be complete with zero missing");
    }
    let partial = GspFirmware {
        asic: "tu102",
        family: ChipFamily::Turing,
        blobs: vec![
            loaded(GspBlobKind::Bootloader),
            BlobOutcome {
                kind: GspBlobKind::GspRm,
                name: String::from("y"),
                result: BlobResult::Missing,
            },
        ],
    };
    if partial.is_complete() || partial.missing_count() != 1 {
        return TestResult::Fail("report with a Missing blob must not be complete");
    }
    // An empty report is not "complete".
    let empty = GspFirmware {
        asic: "tu102",
        family: ChipFamily::Turing,
        blobs: vec![],
    };
    if empty.is_complete() {
        return TestResult::Fail("empty report must not count as complete");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_fw", smoke_gsp_fw_report_completeness);

// ────────────────────────────────────────────────────────────────
// GSP boot step 2 — Falcon secure PIO + booter staging (lane GSP-2)
// ────────────────────────────────────────────────────────────────

use crate::falcon::{
    imem_pio_imemc, imem_pio_padded_words, imem_pio_tag_for_word, FalconMem, IMEMC_AINCR_WRITE,
    IMEMC_SECURE, IMEM_PIO_BLOCK_WORDS,
};
use crate::gsp_boot::{
    booter_sections, riscv_active, section_tag, wpr2_addr, wpr2_set, BooterLayoutError,
    RISCV_STATUS_ACTIVE,
};
use crate::gsp_fw::{parse_booter as gsp2_parse_booter, BooterImage};

fn smoke_gsp2_imem_pio_imemc_bits() -> TestResult {
    // Non-secure: destination in low 16 bits + auto-increment-write.
    let c = imem_pio_imemc(0x0100, false);
    if c & 0xFFFF != 0x0100 {
        return TestResult::Fail("IMEMC must carry the destination in low 16 bits");
    }
    if c & IMEMC_AINCR_WRITE == 0 {
        return TestResult::Fail("IMEMC must set auto-increment-write");
    }
    if c & IMEMC_SECURE != 0 {
        return TestResult::Fail("non-secure IMEMC must not set the SECURE bit");
    }
    // Secure HS: adds the SECURE page bit.
    if imem_pio_imemc(0x0100, true) & IMEMC_SECURE == 0 {
        return TestResult::Fail("secure IMEMC must set the SECURE bit");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_boot", smoke_gsp2_imem_pio_imemc_bits);

fn smoke_gsp2_imem_pio_tag_and_pad() -> TestResult {
    // Tag latched once per 256-byte (0x40-word) block, incrementing.
    let base = 0x12u16;
    if imem_pio_tag_for_word(base, 0) != Some(0x12) {
        return TestResult::Fail("first word must latch the base tag");
    }
    if imem_pio_tag_for_word(base, 1).is_some()
        || imem_pio_tag_for_word(base, IMEM_PIO_BLOCK_WORDS - 1).is_some()
    {
        return TestResult::Fail("mid-block words must not re-latch a tag");
    }
    if imem_pio_tag_for_word(base, IMEM_PIO_BLOCK_WORDS) != Some(0x13) {
        return TestResult::Fail("second block must latch base+1");
    }
    if imem_pio_tag_for_word(base, IMEM_PIO_BLOCK_WORDS * 2) != Some(0x14) {
        return TestResult::Fail("third block must latch base+2");
    }
    // Padding rounds up to the 0x40-word block.
    if imem_pio_padded_words(1) != IMEM_PIO_BLOCK_WORDS {
        return TestResult::Fail("1 byte must pad to one full block");
    }
    if imem_pio_padded_words(256) != IMEM_PIO_BLOCK_WORDS {
        return TestResult::Fail("256 bytes is exactly one block");
    }
    if imem_pio_padded_words(257) != IMEM_PIO_BLOCK_WORDS * 2 {
        return TestResult::Fail("257 bytes must pad to two blocks");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_boot", smoke_gsp2_imem_pio_tag_and_pad);

fn smoke_gsp2_booter_image_parses_secure_section() -> TestResult {
    // The GSP-1 fixture now declares an app[0]; parse must surface it.
    let buf = gsp_booter_fixture();
    let img = match gsp2_parse_booter(&buf) {
        Ok(i) => i,
        Err(_) => return TestResult::Fail("fixture must parse"),
    };
    if img.sec_offset != 0x30 || img.sec_size != 0x10 {
        return TestResult::Fail("app[0] secure section mis-decoded");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/gsp_boot",
    smoke_gsp2_booter_image_parses_secure_section
);

fn smoke_gsp2_booter_sections_slice() -> TestResult {
    let buf = gsp_booter_fixture();
    let img = gsp2_parse_booter(&buf).unwrap();
    let load = match booter_sections(&buf, &img) {
        Ok(l) => l,
        Err(_) => return TestResult::Fail("well-formed booter must slice"),
    };
    // Non-secure IMEM: image[0..code_size], dst = code_offset.
    if load.ns.mem != FalconMem::Imem
        || load.ns.secure
        || load.ns.data.len() != img.code_size as usize
        || load.ns.dst != img.code_offset
        || load.ns.tag != section_tag(img.code_offset)
    {
        return TestResult::Fail("non-secure section mis-sliced");
    }
    // Secure IMEM: image[code_size..+sec_size], dst = sec_offset, SECURE.
    if load.sec.mem != FalconMem::Imem
        || !load.sec.secure
        || load.sec.data.len() != img.sec_size as usize
        || load.sec.dst != img.sec_offset
        || load.sec.tag != section_tag(img.sec_offset)
    {
        return TestResult::Fail("secure section mis-sliced");
    }
    // DMEM: image[data_offset..+data_size], dst = 0.
    if load.dmem.mem != FalconMem::Dmem
        || load.dmem.data.len() != img.data_size as usize
        || load.dmem.dst != 0
    {
        return TestResult::Fail("dmem section mis-sliced");
    }
    // Boot vector is the OS code offset.
    if load.bootvec != img.code_offset {
        return TestResult::Fail("bootvec must be os_code_offset");
    }
    // section_tag is dst >> 8.
    if section_tag(0x1234) != 0x12 {
        return TestResult::Fail("section_tag must be dst >> 8");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_boot", smoke_gsp2_booter_sections_slice);

fn smoke_gsp2_booter_sections_requires_secure() -> TestResult {
    // A container with no secure section is rejected (Turing booter
    // must have one).
    let img = BooterImage {
        bin_magic: 0,
        bin_ver: 0,
        image_offset: 0,
        image_size: 0x40,
        sig_offset: 0,
        sig_size: 0,
        code_offset: 0,
        code_size: 0x20,
        data_offset: 0x20,
        data_size: 0x20,
        sec_offset: 0,
        sec_size: 0,
    };
    let buf = alloc::vec![0u8; 0x40];
    if booter_sections(&buf, &img) != Err(BooterLayoutError::NoSecureSection) {
        return TestResult::Fail("a booter with no secure section must be rejected");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/gsp_boot",
    smoke_gsp2_booter_sections_requires_secure
);

fn smoke_gsp2_wpr2_and_riscv_decode() -> TestResult {
    // WPR2 register: zero means not set; otherwise field[31:4] << 12.
    if wpr2_set(0) {
        return TestResult::Fail("zero WPR2 register must read as not-set");
    }
    if !wpr2_set(0x0000_0010) {
        return TestResult::Fail("non-zero WPR2 register must read as set");
    }
    // raw 0x0000_1230 -> (0x1230 >> 4) << 12 = 0x123 << 12 = 0x123000.
    if wpr2_addr(0x0000_1230) != 0x0012_3000 {
        return TestResult::Fail("WPR2 address decode drifted");
    }
    // RISC-V status: bit 0 = active.
    if riscv_active(0) || !riscv_active(RISCV_STATUS_ACTIVE) {
        return TestResult::Fail("riscv_active must test bit 0");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_boot", smoke_gsp2_wpr2_and_riscv_decode);

// ────────────────────────────────────────────────────────────────
// GSP boot step 3 — WPR meta + FB layout + radix3 (lane GSP-3)
// ────────────────────────────────────────────────────────────────

use crate::gsp_rm::{
    align_down as gsp3_align_down, align_up as gsp3_align_up, fb_layout, radix3_fits,
    radix3_lvl2_bytes, radix3_lvl2_entries, radix3_max_image_size, WprMeta, GSP_FW_WPR_META_MAGIC,
    GSP_FW_WPR_META_REVISION, GSP_PAGE_SIZE, WPR_META_SIZE,
};

fn smoke_gsp3_align_helpers() -> TestResult {
    if gsp3_align_down(0x1_2345, 0x1000) != 0x1_2000 {
        return TestResult::Fail("align_down drifted");
    }
    if gsp3_align_up(0x1_2001, 0x1000) != 0x1_3000 {
        return TestResult::Fail("align_up drifted");
    }
    if gsp3_align_up(0x1_2000, 0x1000) != 0x1_2000 {
        return TestResult::Fail("align_up of an aligned value must be identity");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_rm", smoke_gsp3_align_helpers);

fn smoke_gsp3_wpr_meta_packs_to_256() -> TestResult {
    // A representative layout, then the packed descriptor.
    let fb = fb_layout(
        8 << 30,                  // 8 GiB VRAM
        (8u64 << 30) - 0x10_0000, // bios/vga at top - 1 MiB
        0x1_0000,                 // bootloader size
        0x80_0000,                // elf size (8 MiB)
        0x800_0000,               // wpr heap size (128 MiB)
    );
    let meta = WprMeta::from_layout(
        &fb,
        0xAABB_C000,
        0x1234_0000,
        0x1_0000,
        0,
        0x800,
        0x1000,
        0x5000_0000,
        0x100,
    );
    let bytes = meta.to_bytes();
    if bytes.len() != WPR_META_SIZE || WPR_META_SIZE != 256 {
        return TestResult::Fail("GspFwWprMeta must be exactly 256 bytes");
    }
    let rd = |o: usize| u64::from_le_bytes(bytes[o..o + 8].try_into().unwrap());
    if rd(0x00) != GSP_FW_WPR_META_MAGIC {
        return TestResult::Fail("magic must be at offset 0x00");
    }
    if rd(0x08) != GSP_FW_WPR_META_REVISION {
        return TestResult::Fail("revision must be at offset 0x08");
    }
    if rd(0x10) != 0xAABB_C000 {
        return TestResult::Fail("sysmemAddrOfRadix3Elf must be at 0x10");
    }
    if rd(0x18) != fb.elf.size {
        return TestResult::Fail("sizeOfRadix3Elf must be the ELF size at 0x18");
    }
    if rd(0x70) != fb.wpr2.addr {
        return TestResult::Fail("gspFwWprStart must be the WPR2 base at 0x70");
    }
    // verified must be left zero (the booter writes the sentinel back).
    if rd(0xF8) != 0 {
        return TestResult::Fail("verified must be initialised to 0 at 0xF8");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_rm", smoke_gsp3_wpr_meta_packs_to_256);

fn smoke_gsp3_fb_layout_ordering() -> TestResult {
    let fb_size = 8u64 << 30;
    let bios = fb_size - 0x10_0000;
    let fb = fb_layout(fb_size, bios, 0x1_0000, 0x80_0000, 0x800_0000);
    // Top-down carve: heap < wpr2 < ... < frts < vga, all below fb_size.
    if !(fb.heap.addr < fb.wpr2.addr
        && fb.wpr2_heap.addr < fb.elf.addr
        && fb.elf.addr < fb.boot.addr
        && fb.boot.addr < fb.frts.addr
        && fb.frts.end() <= fb.vga_workspace.addr
        && fb.vga_workspace.end() == fb_size)
    {
        return TestResult::Fail("regions must stack top-down without overlap");
    }
    // Alignment invariants from tu102_gsp_oneinit.
    if fb.boot.addr % 0x1000 != 0
        || fb.elf.addr % 0x1_0000 != 0
        || fb.wpr2_heap.addr % 0x10_0000 != 0
        || fb.wpr2.addr % 0x10_0000 != 0
    {
        return TestResult::Fail("region alignments drifted from the reference");
    }
    // frts is a fixed 1 MiB; WPR2 spans its base up to frts.end().
    if fb.frts.size != 0x10_0000 || fb.wpr2.end() != fb.frts.end() {
        return TestResult::Fail("WPR2 must span up to the end of FRTS");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_rm", smoke_gsp3_fb_layout_ordering);

fn smoke_gsp3_radix3_sizing() -> TestResult {
    // Entry count = ceil(size / page).
    if radix3_lvl2_entries(GSP_PAGE_SIZE) != 1
        || radix3_lvl2_entries(GSP_PAGE_SIZE + 1) != 2
        || radix3_lvl2_entries(0) != 0
    {
        return TestResult::Fail("lvl2 entry count must be ceil(size/page)");
    }
    // One page of image -> one 8-byte PTE -> padded to a full page.
    if radix3_lvl2_bytes(GSP_PAGE_SIZE) != GSP_PAGE_SIZE {
        return TestResult::Fail("lvl2 bytes must pad up to a page");
    }
    // Max image = 512 * 512 * page = 1 GiB; one more page does not fit.
    if radix3_max_image_size() != 1 << 30 {
        return TestResult::Fail("radix3 must address exactly 1 GiB");
    }
    if !radix3_fits(1 << 30) || radix3_fits((1 << 30) + GSP_PAGE_SIZE) {
        return TestResult::Fail("radix3_fits must bound at 1 GiB");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_rm", smoke_gsp3_radix3_sizing);

// ────────────────────────────────────────────────────────────────
// GSP boot step 4 — RPC wire format corrections (lane GSP-4)
// ────────────────────────────────────────────────────────────────

fn smoke_gsp4_element_doorbell_and_sequence() -> TestResult {
    use crate::gsp::{
        GspMsgElement, GSP_DOORBELL_OFFSET, GSP_INIT_SEQUENCE, GSP_MSG_HDR_SIZE,
        NV_VGPU_MSG_EVENT_GSP_INIT_DONE, NV_VGPU_MSG_FUNCTION_GSP_SET_SYSTEM_INFO,
        NV_VGPU_MSG_FUNCTION_NOP, NV_VGPU_MSG_FUNCTION_SET_REGISTRY,
    };
    // Outer element header is 48 bytes with checksum/seq/count packed
    // after the two 16-byte tag buffers.
    let elem = GspMsgElement {
        auth_tag_buffer: [0; 16],
        aad_buffer: [0; 16],
        checksum: 0x1122_3344,
        sequence: 5,
        elem_count: 2,
        pad: 0,
    };
    let b = elem.to_bytes();
    if b.len() != 48 || GSP_MSG_HDR_SIZE != 48 {
        return TestResult::Fail("outer element must be 48 bytes");
    }
    if u32::from_le_bytes([b[32], b[33], b[34], b[35]]) != 0x1122_3344
        || u32::from_le_bytes([b[40], b[41], b[42], b[43]]) != 2
    {
        return TestResult::Fail("checksum/elem_count must pack at 0x20/0x28");
    }
    // Verified function/event ids.
    if NV_VGPU_MSG_FUNCTION_NOP != 0
        || NV_VGPU_MSG_FUNCTION_GSP_SET_SYSTEM_INFO != 72
        || NV_VGPU_MSG_FUNCTION_SET_REGISTRY != 73
        || NV_VGPU_MSG_EVENT_GSP_INIT_DONE != 0x1001
    {
        return TestResult::Fail("function/event ids drifted from rpcfn.h");
    }
    // Doorbell is the GSP Falcon base + 0xc00.
    if GSP_DOORBELL_OFFSET != 0x0011_0000 + 0xC00 {
        return TestResult::Fail("doorbell must be GSP falcon base + 0xc00");
    }
    // Init handshake order: SET_SYSTEM_INFO, SET_REGISTRY, then wait
    // for the GSP_INIT_DONE event.
    if GSP_INIT_SEQUENCE
        != [
            NV_VGPU_MSG_FUNCTION_GSP_SET_SYSTEM_INFO,
            NV_VGPU_MSG_FUNCTION_SET_REGISTRY,
            NV_VGPU_MSG_EVENT_GSP_INIT_DONE,
        ]
    {
        return TestResult::Fail("init handshake order drifted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/gsp",
    smoke_gsp4_element_doorbell_and_sequence
);

// ────────────────────────────────────────────────────────────────
// GSP payloads — GspSystemInfo + PACKED_REGISTRY_TABLE
// ────────────────────────────────────────────────────────────────

use crate::gsp_payload::{
    build_default_registry, build_registry, build_system_info, default_registry_entries,
    RegistryValue, GSP_SYSTEM_INFO_SIZE, PCI_CONFIG_MIRROR_BASE, PCI_CONFIG_MIRROR_SIZE,
};

fn smoke_gsp_system_info_layout() -> TestResult {
    let si = build_system_info(0x8000_0000, 0x9000_0000, 0xA000_0000, 0x01, 0x18, 0x1234);
    if si.len() != GSP_SYSTEM_INFO_SIZE || GSP_SYSTEM_INFO_SIZE != 664 {
        return TestResult::Fail("GspSystemInfo must be exactly 664 bytes");
    }
    let rd64 = |o: usize| u64::from_le_bytes(si[o..o + 8].try_into().unwrap());
    let rd32 = |o: usize| u32::from_le_bytes(si[o..o + 4].try_into().unwrap());
    if rd64(0x00) != 0x8000_0000 || rd64(0x08) != 0x9000_0000 || rd64(0x10) != 0xA000_0000 {
        return TestResult::Fail("BAR0/1/2 phys must pack at 0x00/0x08/0x10");
    }
    // nvDomainBusDeviceFunc = (bus<<8)|devfn.
    if rd64(0x18) != ((0x01u64 << 8) | 0x18) {
        return TestResult::Fail("nvDomainBusDeviceFunc must be (bus<<8)|devfn at 0x18");
    }
    if rd64(0x38) != 0x1234 {
        return TestResult::Fail("maxUserVa must pack at 0x38");
    }
    if rd32(0x40) != PCI_CONFIG_MIRROR_BASE || rd32(0x44) != PCI_CONFIG_MIRROR_SIZE {
        return TestResult::Fail("pciConfigMirror base/size must pack at 0x40/0x44");
    }
    // A field the driver leaves zero (e.g. gspVFInfo at 0x278) stays zero.
    if rd64(0x278) != 0 {
        return TestResult::Fail("unpopulated fields must stay zero");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_payload", smoke_gsp_system_info_layout);

fn smoke_gsp_registry_default_table() -> TestResult {
    // The baseline 3-DWORD table has a known exact byte layout.
    let t = build_default_registry();
    let rd32 = |o: usize| u32::from_le_bytes(t[o..o + 4].try_into().unwrap());
    // size=117, numEntries=3.
    if t.len() != 117 || rd32(0) != 117 || rd32(4) != 3 {
        return TestResult::Fail("default registry must be 117 bytes, 3 entries");
    }
    // Entry 0: nameOffset=56, type=1 (DWORD), data=1, length=4.
    if rd32(8) != 56 || t[12] != 1 || rd32(16) != 1 || rd32(20) != 4 {
        return TestResult::Fail("entry 0 fields drifted");
    }
    // The 3 padding bytes after `type` must be zero.
    if t[13] != 0 || t[14] != 0 || t[15] != 0 {
        return TestResult::Fail("entry type padding must be zero");
    }
    // Entry 1 nameOffset = 56 + len("RMSecBusResetEnable\0") = 56+20 = 76.
    if rd32(24) != 76 {
        return TestResult::Fail("entry 1 nameOffset must follow entry 0's name");
    }
    // The first key name is NUL-terminated at its offset.
    if &t[56..75] != b"RMSecBusResetEnable" || t[75] != 0 {
        return TestResult::Fail("first key name must be NUL-terminated at nameOffset");
    }
    if default_registry_entries().len() != 3 {
        return TestResult::Fail("there are 3 default entries");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/gsp_payload",
    smoke_gsp_registry_default_table
);

fn smoke_gsp_registry_string_and_dword_mix() -> TestResult {
    // A DWORD followed by a string exercises both the inline-data and
    // data-section-offset paths.
    let entries = [
        ("Flag", RegistryValue::Dword(0xABCD)),
        ("Name", RegistryValue::Str("hi")),
    ];
    let t = build_registry(&entries);
    let rd32 = |o: usize| u32::from_le_bytes(t[o..o + 4].try_into().unwrap());
    // header 8 + 2*16 entries = 40 data start.
    // data: "Flag\0"(5) + "Name\0"(5) + "hi\0"(3) = 13 => total 53.
    if t.len() != 53 || rd32(0) != 53 || rd32(4) != 2 {
        return TestResult::Fail("mixed table size/count wrong");
    }
    // Entry 0 (DWORD): type=1, data=0xABCD inline, length=4.
    if t[12] != 1 || rd32(16) != 0xABCD || rd32(20) != 4 {
        return TestResult::Fail("dword entry must store value inline");
    }
    // Entry 1 (STRING): type=3, data=offset to "hi\0", length=3.
    if t[28] != 3 || rd32(36) != 3 {
        return TestResult::Fail("string entry length must include the NUL");
    }
    let name_data_off = rd32(32) as usize; // data = offset of "hi\0"
    if &t[name_data_off..name_data_off + 2] != b"hi" || t[name_data_off + 2] != 0 {
        return TestResult::Fail("string value must be NUL-terminated at its data offset");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/gsp_payload",
    smoke_gsp_registry_string_and_dword_mix
);

// ────────────────────────────────────────────────────────────────
// GSP boot args — rmargs, libos regions, radix3 fill
// ────────────────────────────────────────────────────────────────

use crate::gsp_args::{
    build_libos_args, build_rmargs, create_pte_array, libos_id8, shared_region_pte_count,
    GSP_QUEUE_MSG_COUNT, GSP_QUEUE_SIZE, LIBOS_KIND_CONTIGUOUS, LIBOS_LOC_SYSMEM,
};
use crate::gsp_rm::{build_radix3, GSP_PAGE_SIZE as GSP3_PAGE_SIZE};

fn smoke_gsp_rmargs_layout() -> TestResult {
    // 63 message slots per 256 KiB queue; one empty header page.
    if GSP_QUEUE_MSG_COUNT != 63 || GSP_QUEUE_SIZE != 0x40000 {
        return TestResult::Fail("queue geometry drifted");
    }
    // 128 data pages + ceil(128*8/4096)=1 => 129? verify formula.
    // data = (0x40000+0x40000)/0x1000 = 128; +ceil(128*8/4096)=+1 => 129.
    if shared_region_pte_count() != 129 {
        return TestResult::Fail("shared region PTE count must be 129");
    }
    let page = build_rmargs(0x1_0000_0000, 129, 0x1000, 0x41000);
    if page.len() != 4096 {
        return TestResult::Fail("rmargs must be one page");
    }
    let rd64 = |o: usize| u64::from_le_bytes(page[o..o + 8].try_into().unwrap());
    let rd32 = |o: usize| u32::from_le_bytes(page[o..o + 4].try_into().unwrap());
    if rd64(0x00) != 0x1_0000_0000 || rd32(0x08) != 129 {
        return TestResult::Fail("sharedMemPhysAddr/pageTableEntryCount offsets wrong");
    }
    // cmdQueueOffset/statQueueOffset after the 4-byte pad at 0x0C.
    if rd64(0x10) != 0x1000 || rd64(0x18) != 0x41000 {
        return TestResult::Fail("cmd/stat queue offsets must pack at 0x10/0x18");
    }
    // Fresh boot: sr args / gpuInstance / profiler all zero.
    if rd64(0x30) != 0 || rd32(0x3C) != 0 {
        return TestResult::Fail("fresh-boot sr/gpuInstance fields must be zero");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_args", smoke_gsp_rmargs_layout);

fn smoke_gsp_libos_args_layout() -> TestResult {
    // id8 packs chars big-endian: "RMARGS" = 0x524d41524753.
    if libos_id8("RMARGS") != 0x0000_524D_4152_4753 {
        return TestResult::Fail("libos_id8 must pack chars big-endian");
    }
    let page = build_libos_args(0x1000_0000, 0x2000_0000, 0x3000_0000, 0x4000_0000);
    let rd64 = |o: usize| u64::from_le_bytes(page[o..o + 8].try_into().unwrap());
    // Entry 0 = LOGINIT @ 0: id8, pa, size=0x10000, kind, loc.
    if rd64(0) != libos_id8("LOGINIT") || rd64(8) != 0x1000_0000 || rd64(16) != 0x10000 {
        return TestResult::Fail("LOGINIT region mis-packed");
    }
    if page[24] != LIBOS_KIND_CONTIGUOUS || page[25] != LIBOS_LOC_SYSMEM {
        return TestResult::Fail("region kind/loc must be CONTIGUOUS/SYSMEM");
    }
    // Entry 3 = RMARGS @ 96: pa, size=0x1000 (one page).
    if rd64(96) != libos_id8("RMARGS") || rd64(96 + 8) != 0x4000_0000 || rd64(96 + 16) != 0x1000 {
        return TestResult::Fail("RMARGS region mis-packed");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_args", smoke_gsp_libos_args_layout);

fn smoke_gsp_create_pte_array() -> TestResult {
    let mut ptes = [0u64; 4];
    // 3 pages worth of size -> 3 entries, each a page apart.
    create_pte_array(&mut ptes, 0x5000_0000, 2 * GSP3_PAGE_SIZE + 1);
    if ptes[0] != 0x5000_0000 || ptes[1] != 0x5000_1000 || ptes[2] != 0x5000_2000 {
        return TestResult::Fail("PTE entries must be base + i*page");
    }
    if ptes[3] != 0 {
        return TestResult::Fail("entries past the page count must stay zero");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_args", smoke_gsp_create_pte_array);

fn smoke_gsp_radix3_build() -> TestResult {
    // Image of 3 pages mapped across a 1-page lvl2.
    let image = [0xA000u64, 0xB000, 0xC000];
    let lvl2_pages = [0x2_0000u64]; // one lvl2 page
    let mut lvl0 = [0u64; 1];
    let mut lvl1 = [0u64; 512];
    let mut lvl2 = [0u64; 512];
    if !build_radix3(
        &mut lvl0,
        &mut lvl1,
        &mut lvl2,
        0x1_0000,
        &lvl2_pages,
        &image,
    ) {
        return TestResult::Fail("radix3 build must succeed when tables fit");
    }
    if lvl0[0] != 0x1_0000 {
        return TestResult::Fail("lvl0[0] must point at the lvl1 page");
    }
    if lvl1[0] != 0x2_0000 {
        return TestResult::Fail("lvl1[0] must point at the lvl2 page");
    }
    if lvl2[0] != 0xA000 || lvl2[1] != 0xB000 || lvl2[2] != 0xC000 {
        return TestResult::Fail("lvl2 must point at each image page");
    }
    // Too-small tables are rejected.
    let mut tiny = [0u64; 1];
    if build_radix3(&mut lvl0, &mut tiny, &mut lvl2, 0x1_0000, &[1, 2], &image) {
        return TestResult::Fail("undersized lvl1 must be rejected");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_args", smoke_gsp_radix3_build);

// ────────────────────────────────────────────────────────────────
// FWSEC-FRTS — descriptor parse + FRTS/signature patch (core)
// ────────────────────────────────────────────────────────────────

use crate::fwsec::{
    frts_cmd_bytes, patch_frts, patch_signature, select_signature_index, FalconUcodeDescV3,
    FwsecError, DMEMMAPPER_CMD_FRTS, FRTS_CMD_SIZE, FRTS_REGION_TYPE_FB, RSA3K_SIG_SIZE,
};

/// Build a 44-byte v3 descriptor with the fixture's layout.
fn fwsec_desc_bytes() -> [u8; 0x2c] {
    let mut d = [0u8; 0x2c];
    let p32 = |d: &mut [u8], o: usize, v: u32| d[o..o + 4].copy_from_slice(&v.to_le_bytes());
    // Hdr: header_size 0x2c, version 3, valid.
    p32(&mut d, 0x00, (0x2c << 16) | (3 << 8) | 1);
    p32(&mut d, 0x08, 0x100); // pkc_data_offset
    p32(&mut d, 0x0c, 0x10); // interface_offset
    p32(&mut d, 0x14, 0x100); // imem_load_size
    d[0x27] = 1; // signature_count
    d[0x28] = 1; // signature_versions (bit 0)
    d
}

/// Build a 0x400-byte FWSEC ucode image with a DMEMMAPPER appif.
fn fwsec_ucode_fixture() -> alloc::vec::Vec<u8> {
    let mut u = alloc::vec![0u8; 0x400];
    let p32 = |u: &mut [u8], o: usize, v: u32| u[o..o + 4].copy_from_slice(&v.to_le_bytes());
    // appif header @ dmem(0x100)+interface_offset(0x10) = 0x110.
    u[0x110] = 1; // ver
    u[0x111] = 4; // header size
    u[0x112] = 8; // entry len
    u[0x113] = 1; // entry count
                  // appif entry 0 @ 0x114: id=DMEMMAPPER, dmem_base=0x40.
    p32(&mut u, 0x114, 0x4);
    p32(&mut u, 0x118, 0x40);
    // DMEMMAPPER @ dmem+0x40 = 0x140; cmd_in_buffer_offset @ +0x08.
    p32(&mut u, 0x140 + 0x08, 0x80); // cmd buffer at dmem+0x80 = 0x180
    u
}

fn smoke_fwsec_desc_parse() -> TestResult {
    let desc = match FalconUcodeDescV3::parse(&fwsec_desc_bytes()) {
        Ok(d) => d,
        Err(_) => return TestResult::Fail("v3 descriptor must parse"),
    };
    if desc.version() != 3 || !desc.valid() || desc.header_size() != 0x2c {
        return TestResult::Fail("Hdr fields mis-decoded");
    }
    if desc.imem_load_size != 0x100 || desc.dmem_base_img() != 0x100 {
        return TestResult::Fail("v3 DMEM must pack immediately after IMEM");
    }
    if desc.sig_base_img() != 0x100 + 0x100 {
        return TestResult::Fail("sig_base_img = dmem_base + pkc_data_offset");
    }
    // A non-v3 / invalid descriptor is rejected.
    let mut bad = fwsec_desc_bytes();
    bad[0] = 0; // clear valid bit
    if FalconUcodeDescV3::parse(&bad) != Err(FwsecError::BadDescriptor) {
        return TestResult::Fail("invalid descriptor must be rejected");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/fwsec", smoke_fwsec_desc_parse);

fn smoke_fwsec_frts_cmd_bytes() -> TestResult {
    let c = frts_cmd_bytes(0x1234_5000, 0x10_0000);
    if c.len() != FRTS_CMD_SIZE {
        return TestResult::Fail("FrtsCmd must be 44 bytes");
    }
    let rd32 = |o: usize| u32::from_le_bytes(c[o..o + 4].try_into().unwrap());
    // read_vbios: ver=1, hdr=24, flags=2.
    if rd32(0x00) != 1 || rd32(0x04) != 24 || rd32(0x14) != 2 {
        return TestResult::Fail("read_vbios header drifted");
    }
    // frts_region: ver=1, hdr=20, addr=frts>>12, size>>12, type=FB.
    if rd32(0x18) != 1 || rd32(0x1c) != 20 {
        return TestResult::Fail("frts_region header drifted");
    }
    if rd32(0x20) != (0x1234_5000 >> 12) || rd32(0x24) != (0x10_0000 >> 12) {
        return TestResult::Fail("frts addr/size must be page-granular");
    }
    if rd32(0x28) != FRTS_REGION_TYPE_FB {
        return TestResult::Fail("frts region type must be FB");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/fwsec", smoke_fwsec_frts_cmd_bytes);

fn smoke_fwsec_patch_frts() -> TestResult {
    let desc = FalconUcodeDescV3::parse(&fwsec_desc_bytes()).unwrap();
    let mut ucode = fwsec_ucode_fixture();
    let cmd_off = match patch_frts(&mut ucode, &desc, 0x8000_0000, 0x10_0000) {
        Ok(o) => o,
        Err(_) => return TestResult::Fail("patch must succeed on a well-formed ucode"),
    };
    // cmd buffer at dmem(0x100) + cmd_in_buffer_offset(0x80) = 0x180.
    if cmd_off != 0x180 {
        return TestResult::Fail("command buffer offset mis-computed");
    }
    // init_cmd (DMEMMAPPER@0x140 + 0x2c = 0x16C) must be FRTS.
    let init = u32::from_le_bytes(ucode[0x16C..0x170].try_into().unwrap());
    if init != DMEMMAPPER_CMD_FRTS {
        return TestResult::Fail("init_cmd must be patched to FRTS");
    }
    // The FrtsCmd must be written at cmd_off, carrying the region addr.
    let region_addr = u32::from_le_bytes(ucode[cmd_off + 0x20..cmd_off + 0x24].try_into().unwrap());
    if region_addr != (0x8000_0000u64 >> 12) as u32 {
        return TestResult::Fail("FrtsCmd region addr not written");
    }
    // A ucode with no DMEMMAPPER entry is rejected.
    let mut blank = alloc::vec![0u8; 0x400];
    blank[0x110] = 1; // valid appif header, zero entries
    if patch_frts(&mut blank, &desc, 0, 0x10_0000) != Err(FwsecError::NoDmemMapper) {
        return TestResult::Fail("missing DMEMMAPPER must be rejected");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/fwsec", smoke_fwsec_patch_frts);

fn smoke_fwsec_signature_select_and_patch() -> TestResult {
    // Turing: fuse version 0 -> index 0 when bit 0 is present.
    if select_signature_index(0b001, 0) != Ok(0) {
        return TestResult::Fail("fuse 0 with bit0 present must select index 0");
    }
    // popcount of bits below the fuse bit.
    if select_signature_index(0b110, 2) != Ok(1) {
        return TestResult::Fail("index must be popcount below the fuse bit");
    }
    // Missing fuse version is rejected.
    if select_signature_index(0b100, 1) != Err(FwsecError::NoMatchingSignature) {
        return TestResult::Fail("absent fuse version must be rejected");
    }
    // Patch writes the 384-byte signature at sig_base_img (0x200).
    let desc = FalconUcodeDescV3::parse(&fwsec_desc_bytes()).unwrap();
    let mut ucode = alloc::vec![0u8; 0x400];
    let sig = alloc::vec![0xABu8; RSA3K_SIG_SIZE];
    if patch_signature(&mut ucode, &desc, &sig).is_err() {
        return TestResult::Fail("signature patch must succeed");
    }
    if ucode[0x200] != 0xAB || ucode[0x200 + RSA3K_SIG_SIZE - 1] != 0xAB {
        return TestResult::Fail("signature must land at sig_base_img");
    }
    if ucode[0x200 - 1] != 0 {
        return TestResult::Fail("signature must not spill before sig_base_img");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/fwsec",
    smoke_fwsec_signature_select_and_patch
);

// ────────────────────────────────────────────────────────────────
// FWSEC F2 — locate the ucode in the VBIOS (BIT → PMU → desc)
// ────────────────────────────────────────────────────────────────

use crate::fwsec::{find_bit_offset, find_falcon_data_ptr, locate_fwsec, BIT_TOKEN_FALCON_DATA};

/// Build a synthetic VBIOS with a BIT table → falcon-data token →
/// PMU lookup table → FWSEC_PROD entry → FalconUCodeDesc.
fn fwsec_rom_fixture() -> alloc::vec::Vec<u8> {
    let mut r = alloc::vec![0u8; 0x500];
    let p16 = |r: &mut [u8], o: usize, v: u16| r[o..o + 2].copy_from_slice(&v.to_le_bytes());
    let p32 = |r: &mut [u8], o: usize, v: u32| r[o..o + 4].copy_from_slice(&v.to_le_bytes());
    // BIT table @ 0x60.
    r[0x60..0x65].copy_from_slice(&[0xff, 0xb8, b'B', b'I', b'T']);
    r[0x69] = 6; // entry stride
    r[0x6A] = 2; // entry count
                 // entry 0 @ 0x6C: some other token.
    r[0x6C] = 0x41;
    // entry 1 @ 0x72: falcon-data token 0x70, offset field @ +4.
    r[0x72] = BIT_TOKEN_FALCON_DATA;
    p16(&mut r, 0x76, 0x100); // falcon-data pointer location
                              // @ 0x100: u32 = PMU table offset.
    p32(&mut r, 0x100, 0x120);
    // PMU table header @ 0x120: ver, hdr=4, entry-len=6, count=2.
    r[0x120] = 1;
    r[0x121] = 4;
    r[0x122] = 6;
    r[0x123] = 2;
    // PMU entry 0 @ 0x124: app_id 0x01 (skip).
    r[0x124] = 0x01;
    // PMU entry 1 @ 0x12A: app_id 0x85 (FWSEC_PROD), data @ +2 = desc.
    r[0x12A] = 0x85;
    p32(&mut r, 0x12C, 0x200);
    // FalconUCodeDesc @ 0x200: header_size 0x1AC (0x2c + one 384B sig),
    // version 3, valid; imem/dmem load sizes 0x40 each; 1 signature.
    p32(&mut r, 0x200, (0x1AC << 16) | (3 << 8) | 1);
    p32(&mut r, 0x214, 0x40); // imem_load_size
    p32(&mut r, 0x220, 0x40); // dmem_load_size
    r[0x227] = 1; // signature_count
    r[0x228] = 1; // signature_versions
    r
}

fn smoke_fwsec_locate_in_vbios() -> TestResult {
    let rom = fwsec_rom_fixture();
    // BIT scan.
    if find_bit_offset(&rom) != Some(0x60) {
        return TestResult::Fail("BIT table must be found at its signature");
    }
    // Falcon-data token resolution.
    if find_falcon_data_ptr(&rom, 0x60) != Some(0x100) {
        return TestResult::Fail("falcon-data token must resolve to its pointer");
    }
    // Full chain.
    let loc = match locate_fwsec(&rom) {
        Ok(l) => l,
        Err(_) => return TestResult::Fail("FWSEC must be located in a well-formed VBIOS"),
    };
    if loc.desc_offset != 0x200 {
        return TestResult::Fail("descriptor offset must come from the 0x85 entry");
    }
    // ucode at desc + header_size (0x1AC); sig at desc + 0x2c.
    if loc.ucode_offset != 0x200 + 0x1AC || loc.ucode_len != 0x80 {
        return TestResult::Fail("ucode must be sized from the descriptor");
    }
    if loc.sig_offset != 0x200 + 0x2c {
        return TestResult::Fail("signatures must start right after the descriptor");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/fwsec", smoke_fwsec_locate_in_vbios);

fn smoke_fwsec_locate_rejects_missing() -> TestResult {
    // No BIT table at all.
    let blank = alloc::vec![0u8; 0x200];
    if locate_fwsec(&blank) != Err(crate::fwsec::FwsecError::VbiosNoBit) {
        return TestResult::Fail("a VBIOS with no BIT table must be rejected");
    }
    // BIT present but no FWSEC_PROD entry.
    let mut rom = fwsec_rom_fixture();
    rom[0x12A] = 0x01; // demote the 0x85 entry
    if locate_fwsec(&rom) != Err(crate::fwsec::FwsecError::VbiosNoFwsec) {
        return TestResult::Fail("a VBIOS with no FWSEC entry must be rejected");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/fwsec", smoke_fwsec_locate_rejects_missing);

// ────────────────────────────────────────────────────────────────
// FWSEC F3 — run helpers (slicing + scratch decode); run() is HW-only
// ────────────────────────────────────────────────────────────────

fn smoke_fwsec_run_helpers() -> TestResult {
    use crate::fwsec::{frts_scratch_error, fwsec_dmem_slice, fwsec_imem_slice};
    // v3 descriptor: 0x40 IMEM, 0x20 DMEM (DMEM follows IMEM).
    let desc = FalconUcodeDescV3 {
        hdr: (0x2c << 16) | (3 << 8) | 1,
        stored_size: 0,
        pkc_data_offset: 0,
        interface_offset: 0,
        imem_phys_base: 0,
        imem_load_size: 0x40,
        imem_virt_base: 0,
        dmem_phys_base: 0,
        dmem_load_size: 0x20,
        engine_id_mask: 0,
        ucode_id: 0,
        signature_count: 0,
        signature_versions: 0,
    };
    let ucode = alloc::vec![0u8; 0x100];
    let imem = fwsec_imem_slice(&ucode, &desc).unwrap();
    let dmem = fwsec_dmem_slice(&ucode, &desc).unwrap();
    if imem.len() != 0x40 {
        return TestResult::Fail("IMEM slice must be the whole code region");
    }
    if dmem.len() != 0x20 {
        return TestResult::Fail("DMEM slice must follow IMEM, sized by dmem_load_size");
    }
    // The FRTS error code is the upper 16 bits of the scratch register.
    if frts_scratch_error(0x1234_abcd) != 0x1234 {
        return TestResult::Fail("scratch error must be the upper 16 bits");
    }
    if frts_scratch_error(0x0000_ffff) != 0 {
        return TestResult::Fail("a clean scratch (low bits only) means no error");
    }
    // A ucode too small for the declared sizes yields no slice.
    let tiny = alloc::vec![0u8; 0x10];
    if fwsec_imem_slice(&tiny, &desc).is_some() {
        return TestResult::Fail("an undersized ucode must not slice");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/fwsec", smoke_fwsec_run_helpers);

// ────────────────────────────────────────────────────────────────
// GSP CPU sequencer — opcode decode (execute is HW-only)
// ────────────────────────────────────────────────────────────────

use crate::gsp_seq::{decode_all, decode_cmd, payload_dwords, SeqCmd, SeqError};

fn smoke_gsp_seq_decode_each_opcode() -> TestResult {
    let w = |v: &[u32]| -> alloc::vec::Vec<u8> {
        let mut b = alloc::vec::Vec::new();
        for x in v {
            b.extend_from_slice(&x.to_le_bytes());
        }
        b
    };
    // REG_WRITE (12 bytes).
    let (c, n) = decode_cmd(&w(&[0, 0x100, 0xABCD])).unwrap();
    if c != (SeqCmd::RegWrite {
        addr: 0x100,
        val: 0xABCD,
    }) || n != 12
    {
        return TestResult::Fail("REG_WRITE decode");
    }
    // REG_MODIFY (16 bytes).
    let (c, n) = decode_cmd(&w(&[1, 0x200, 0xF0, 0x30])).unwrap();
    if c != (SeqCmd::RegModify {
        addr: 0x200,
        mask: 0xF0,
        val: 0x30,
    }) || n != 16
    {
        return TestResult::Fail("REG_MODIFY decode");
    }
    // REG_POLL (24 bytes); the 6th word (error) is skipped.
    let (c, n) = decode_cmd(&w(&[2, 0x300, 0xFF, 0x5, 1000, 0xDEAD])).unwrap();
    if c != (SeqCmd::RegPoll {
        addr: 0x300,
        mask: 0xFF,
        val: 0x5,
        timeout_us: 1000,
    }) || n != 24
    {
        return TestResult::Fail("REG_POLL decode");
    }
    // DELAY_US (8), REG_STORE (12).
    let (c, n) = decode_cmd(&w(&[3, 42])).unwrap();
    if c != (SeqCmd::DelayUs { us: 42 }) || n != 8 {
        return TestResult::Fail("DELAY_US decode");
    }
    let (c, n) = decode_cmd(&w(&[4, 0x400, 3])).unwrap();
    if c != (SeqCmd::RegStore {
        addr: 0x400,
        index: 3,
    }) || n != 12
    {
        return TestResult::Fail("REG_STORE decode");
    }
    // CORE_* opcodes are a bare 4-byte word.
    for (op, exp) in [
        (5u32, SeqCmd::CoreReset),
        (6, SeqCmd::CoreStart),
        (7, SeqCmd::CoreWaitForHalt),
        (8, SeqCmd::CoreResume),
    ] {
        let (c, n) = decode_cmd(&w(&[op])).unwrap();
        if c != exp || n != 4 {
            return TestResult::Fail("CORE_* decode");
        }
    }
    // Unknown opcode / truncation are rejected.
    if decode_cmd(&w(&[9])) != Err(SeqError::BadOpcode(9)) {
        return TestResult::Fail("opcode 9 must be rejected");
    }
    if decode_cmd(&w(&[0, 0x100])) != Err(SeqError::Truncated) {
        return TestResult::Fail("a truncated command must be rejected");
    }
    if payload_dwords(2) != Some(5) || payload_dwords(5) != Some(0) || payload_dwords(9).is_some() {
        return TestResult::Fail("payload_dwords table drifted");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_seq", smoke_gsp_seq_decode_each_opcode);

fn smoke_gsp_seq_decode_buffer_walk() -> TestResult {
    // A buffer of: REG_WRITE (3 dw) + CORE_RESET (1 dw) + DELAY_US (2 dw)
    // = 6 dwords total.
    let mut b = alloc::vec::Vec::new();
    for x in [0u32, 0x10, 0x20, 5, 3, 7] {
        b.extend_from_slice(&x.to_le_bytes());
    }
    let cmds = match decode_all(&b, 6) {
        Ok(c) => c,
        Err(_) => return TestResult::Fail("well-formed buffer must decode"),
    };
    if cmds.len() != 3 {
        return TestResult::Fail("buffer must decode to three commands");
    }
    if cmds[0]
        != (SeqCmd::RegWrite {
            addr: 0x10,
            val: 0x20,
        })
        || cmds[1] != SeqCmd::CoreReset
        || cmds[2] != (SeqCmd::DelayUs { us: 7 })
    {
        return TestResult::Fail("commands decoded out of order");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_seq", smoke_gsp_seq_decode_buffer_walk);

// ────────────────────────────────────────────────────────────────
// GSP live orchestration — pure helpers (boot_gsp_live is HW-only)
// ────────────────────────────────────────────────────────────────

use crate::gsp_live::{
    frts_region, signature_range, BootError, BootReport, BootStage, FRTS_SIZE, VBIOS_ROM_OFFSET,
};

fn smoke_gsp_live_frts_region() -> TestResult {
    // frts.addr = align_down(bios_addr, 0x20000) - 0x100000; size 1 MiB.
    let fb_size = 8u64 << 30;
    let bios = fb_size - 0x10_0000;
    let frts = frts_region(bios);
    let expect_addr = (bios & !(0x2_0000 - 1)) - 0x10_0000;
    if frts.addr != expect_addr || frts.size != FRTS_SIZE {
        return TestResult::Fail("FRTS region must follow tu102_gsp_oneinit");
    }
    // FRTS sits just below the (0x20000-aligned) VBIOS area.
    if frts.end() > bios {
        return TestResult::Fail("FRTS must lie below the VBIOS base");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_live", smoke_gsp_live_frts_region);

fn smoke_gsp_live_signature_range() -> TestResult {
    // Each signature is 384 bytes; idx selects the slot.
    let r0 = signature_range(0x1000, 0);
    let r2 = signature_range(0x1000, 2);
    if r0.start != 0x1000 || r0.end != 0x1000 + 384 {
        return TestResult::Fail("signature 0 range wrong");
    }
    if r2.start != 0x1000 + 2 * 384 || r2.end - r2.start != 384 {
        return TestResult::Fail("signature 2 range wrong");
    }
    // ROM window offset is the documented BAR0 location.
    if VBIOS_ROM_OFFSET != 0x0030_0000 {
        return TestResult::Fail("VBIOS ROM window offset drifted");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_live", smoke_gsp_live_signature_range);

fn smoke_gsp_live_boot_report() -> TestResult {
    // A report carries the furthest stage + the reason it stopped.
    let r = BootReport {
        reached: BootStage::Wpr2Established,
        result: Err(BootError::NotImplemented("elf")),
    };
    if r.reached != BootStage::Wpr2Established {
        return TestResult::Fail("report must carry the reached stage");
    }
    if r.result != Err(BootError::NotImplemented("elf")) {
        return TestResult::Fail("report must carry the stop reason");
    }
    // A FWSEC error converts into a BootError.
    let be: BootError = crate::fwsec::FwsecError::VbiosNoBit.into();
    if be != BootError::Fwsec(crate::fwsec::FwsecError::VbiosNoBit) {
        return TestResult::Fail("FwsecError must convert into BootError::Fwsec");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_live", smoke_gsp_live_boot_report);

// ────────────────────────────────────────────────────────────────
// GSP-RM extraction — ELF sections + RISC-V bootloader descriptor
// ────────────────────────────────────────────────────────────────

use crate::gsp_elf::{
    elf64_section, gsp_rm_sections, parse_riscv_desc, signature_section, FWIMAGE_SECTION,
    NVFW_BIN_MAGIC,
};

/// A minimal ELF64 with a `.fwimage` section + `.shstrtab`.
fn gsp_elf_fixture() -> alloc::vec::Vec<u8> {
    let mut e = alloc::vec![0u8; 0x120];
    let p16 = |e: &mut [u8], o: usize, v: u16| e[o..o + 2].copy_from_slice(&v.to_le_bytes());
    let p64 = |e: &mut [u8], o: usize, v: u64| e[o..o + 8].copy_from_slice(&v.to_le_bytes());
    let p32 = |e: &mut [u8], o: usize, v: u32| e[o..o + 4].copy_from_slice(&v.to_le_bytes());
    // e_ident (ELF64, little-endian).
    e[0..8].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    p64(&mut e, 0x28, 0x60); // e_shoff
    p16(&mut e, 0x3c, 3); // e_shnum
    p16(&mut e, 0x3e, 2); // e_shstrndx
                          // .fwimage data @ 0x40 (8 bytes).
    e[0x40..0x48].copy_from_slice(b"FWIMG123");
    // .shstrtab @ 0x48: "\0.fwimage\0.shstrtab\0".
    e[0x49..0x51].copy_from_slice(b".fwimage"); // index 1..9, NUL at 9
    e[0x52..0x5B].copy_from_slice(b".shstrtab"); // index 10..19, NUL at 19
                                                 // shdr[1] (.fwimage) @ 0xA0.
    p32(&mut e, 0xA0, 1); // sh_name = 1
    p64(&mut e, 0xA0 + 0x18, 0x40); // sh_offset
    p64(&mut e, 0xA0 + 0x20, 8); // sh_size
                                 // shdr[2] (.shstrtab) @ 0xE0.
    p32(&mut e, 0xE0, 10); // sh_name = 10
    p64(&mut e, 0xE0 + 0x18, 0x48); // sh_offset
    p64(&mut e, 0xE0 + 0x20, 20); // sh_size
    e
}

fn smoke_gsp_elf_section_lookup() -> TestResult {
    let elf = gsp_elf_fixture();
    match elf64_section(&elf, FWIMAGE_SECTION) {
        Some(d) if d == b"FWIMG123" => {}
        _ => return TestResult::Fail(".fwimage section must be found with its data"),
    }
    // A missing section returns None.
    if elf64_section(&elf, ".fwsignature_tu10x").is_some() {
        return TestResult::Fail("an absent section must return None");
    }
    // Signature section naming per family.
    if signature_section(ChipFamily::Turing, "tu102") != Some(".fwsignature_tu10x")
        || signature_section(ChipFamily::Turing, "tu116") != Some(".fwsignature_tu11x")
        || signature_section(ChipFamily::Ada, "ad102") != Some(".fwsignature_ad10x")
    {
        return TestResult::Fail("signature section name drifted");
    }
    if signature_section(ChipFamily::Pascal, "gp104").is_some() {
        return TestResult::Fail("a non-GSP family has no signature section");
    }
    // gsp_rm_sections needs both sections; our fixture lacks the sig.
    if gsp_rm_sections(&elf, ChipFamily::Turing, "tu102").is_some() {
        return TestResult::Fail("extraction must fail when the sig section is absent");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_elf", smoke_gsp_elf_section_lookup);

fn smoke_gsp_elf_riscv_desc() -> TestResult {
    // nvfw_bin_hdr + RM_RISCV_UCODE_DESC fixture.
    let mut b = alloc::vec![0u8; 0x100];
    let p32 = |b: &mut [u8], o: usize, v: u32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());
    p32(&mut b, 0, NVFW_BIN_MAGIC); // bin_magic
    p32(&mut b, 12, 0x40); // header_offset -> RM_RISCV_UCODE_DESC
    p32(&mut b, 16, 0x80); // data_offset -> ucode payload
    p32(&mut b, 20, 0x40); // data_size
                           // Descriptor @ 0x40.
    p32(&mut b, 0x40 + 28, 0x1234); // app_version
    p32(&mut b, 0x40 + 32, 0x111); // manifest_offset
    p32(&mut b, 0x40 + 40, 0x222); // monitor_data_offset
    p32(&mut b, 0x40 + 48, 0x333); // monitor_code_offset
    let d = match parse_riscv_desc(&b) {
        Some(d) => d,
        None => return TestResult::Fail("well-formed bootloader blob must parse"),
    };
    if d.code_offset != 0x333 || d.data_offset != 0x222 || d.manifest_offset != 0x111 {
        return TestResult::Fail("monitor/manifest offsets mis-decoded");
    }
    if d.app_version != 0x1234 {
        return TestResult::Fail("app_version mis-decoded");
    }
    if d.ucode_start != 0x80 || d.ucode_len != 0x40 {
        return TestResult::Fail("ucode payload range mis-decoded");
    }
    // Wrong magic is rejected.
    let mut bad = b.clone();
    bad[0] ^= 0xFF;
    if parse_riscv_desc(&bad).is_some() {
        return TestResult::Fail("a bad nvfw magic must be rejected");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_elf", smoke_gsp_elf_riscv_desc);

// ────────────────────────────────────────────────────────────────
// GSP RPC rings — pure geometry + ring math (send/recv are HW-only)
// ────────────────────────────────────────────────────────────────

use crate::gsp_ring::{
    msgq_tx_header, ring_free, ring_used, CMDQ_OFFSET, ENTRY_OFF, MSGQ_OFFSET, MSG_COUNT,
    SHARED_SIZE,
};

fn smoke_gsp_ring_geometry() -> TestResult {
    // cmdq one page in; msgq after the first 256 KiB queue.
    if CMDQ_OFFSET != 0x1000 || MSGQ_OFFSET != 0x1000 + 0x40000 {
        return TestResult::Fail("queue offsets drifted");
    }
    if SHARED_SIZE != 0x1000 + 2 * 0x40000 || ENTRY_OFF != 0x1000 || MSG_COUNT != 63 {
        return TestResult::Fail("shared region geometry drifted");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_ring", smoke_gsp_ring_geometry);

fn smoke_gsp_ring_pointer_math() -> TestResult {
    // used = (wptr + count - rptr) % count; free = count-1-used.
    if ring_used(0, 0, 63) != 0 || ring_free(0, 0, 63) != 62 {
        return TestResult::Fail("empty ring must have count-1 free");
    }
    if ring_used(3, 0, 63) != 3 || ring_free(3, 0, 63) != 59 {
        return TestResult::Fail("used must track wptr-rptr");
    }
    // Wrap-around: wptr behind rptr.
    if ring_used(1, 60, 63) != 4 {
        return TestResult::Fail("wrap-around used must be modular");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_ring", smoke_gsp_ring_pointer_math);

fn smoke_gsp_ring_tx_header() -> TestResult {
    // msgqTxHeader: version 0, size, msgSize=page, msgCount, writePtr 0,
    // flags 1, rxHdrOff 32, entryOff page.
    let h = msgq_tx_header(0x40000, 63);
    let rd = |o: usize| u32::from_le_bytes(h[o..o + 4].try_into().unwrap());
    if rd(0) != 0 || rd(4) != 0x40000 || rd(8) != 4096 || rd(12) != 63 {
        return TestResult::Fail("tx header version/size/msgSize/msgCount wrong");
    }
    if rd(16) != 0 || rd(20) != 1 || rd(24) != 32 || rd(28) != 4096 {
        return TestResult::Fail("tx header writePtr/flags/rxHdrOff/entryOff wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_ring", smoke_gsp_ring_tx_header);

// ────────────────────────────────────────────────────────────────
// GSP-RM object model over RPC (post-INIT_DONE foundation)
// ────────────────────────────────────────────────────────────────

use crate::gsp_rm_api::{
    alloc_device_rpc, alloc_disp_common_rpc, alloc_disp_rpc, alloc_root_rpc, alloc_subdevice_rpc,
    build_rm_alloc, build_rm_control, class_handle, client_handle, nv0000_root_params,
    nv0080_device_params, HANDLE_DEVICE, HANDLE_DISP, HANDLE_SUBDEVICE, NV01_DEVICE_0, NV01_ROOT,
    NV04_DISPLAY_COMMON, NV20_SUBDEVICE_0, RM_ALLOC_HDR_SIZE, RM_CONTROL_HDR_SIZE,
    TU102_DISP as RM_TU102_DISP,
};

fn smoke_gsp_rm_handles() -> TestResult {
    if client_handle(5) != 0xc1d0_0005 || HANDLE_DEVICE != 0xde1d_0000 {
        return TestResult::Fail("canonical handles drifted");
    }
    // Display channel / root handles are (class << 16) | inst.
    if class_handle(RM_TU102_DISP, 0) != 0xc570_0000 || HANDLE_DISP != 0x0073_0000 {
        return TestResult::Fail("class_handle / disp handle wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_rm_api", smoke_gsp_rm_handles);

fn smoke_gsp_rm_alloc_control_headers() -> TestResult {
    // GSP_RM_ALLOC: 32-byte header + params; paramsSize carries len.
    let a = build_rm_alloc(0x1111, 0x2222, 0x3333, 0x80, &[0xAA, 0xBB]);
    let rd = |b: &[u8], o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    if a.len() != RM_ALLOC_HDR_SIZE + 2 {
        return TestResult::Fail("alloc payload length wrong");
    }
    if rd(&a, 0) != 0x1111 || rd(&a, 4) != 0x2222 || rd(&a, 8) != 0x3333 || rd(&a, 0xc) != 0x80 {
        return TestResult::Fail("alloc header handles/class mis-packed");
    }
    if rd(&a, 0x14) != 2 || a[0x20..0x22] != [0xAA, 0xBB] {
        return TestResult::Fail("alloc paramsSize / params mis-packed");
    }
    // GSP_RM_CONTROL: 24-byte header (hClient, hObject, cmd, …).
    let c = build_rm_control(0x1111, 0x3333, 0x730152, &[0xCC]);
    if c.len() != RM_CONTROL_HDR_SIZE + 1 {
        return TestResult::Fail("control payload length wrong");
    }
    if rd(&c, 0) != 0x1111 || rd(&c, 4) != 0x3333 || rd(&c, 8) != 0x730152 || rd(&c, 0x10) != 1 {
        return TestResult::Fail("control header mis-packed");
    }
    if c[0x18] != 0xCC {
        return TestResult::Fail("control params mis-packed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/nvidia/gsp_rm_api",
    smoke_gsp_rm_alloc_control_headers
);

fn smoke_gsp_rm_object_tree() -> TestResult {
    let hc = client_handle(0);
    let rd = |b: &[u8], o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    // root: self-parented NV01_ROOT; NV0000 params (108 bytes) with
    // hClient + processID=~0.
    let root = alloc_root_rpc(hc);
    if rd(&root, 0) != hc || rd(&root, 4) != hc || rd(&root, 8) != hc || rd(&root, 0xc) != NV01_ROOT
    {
        return TestResult::Fail("root alloc handles/class wrong");
    }
    let p = nv0000_root_params(hc);
    if p.len() != 108 || u32::from_le_bytes(p[4..8].try_into().unwrap()) != 0xFFFF_FFFF {
        return TestResult::Fail("NV0000 params wrong");
    }
    // device: hObject = DEVICE, class NV01_DEVICE_0, NV0080 params
    // carrying hClientShare.
    let dev = alloc_device_rpc(hc);
    if rd(&dev, 8) != HANDLE_DEVICE || rd(&dev, 0xc) != NV01_DEVICE_0 {
        return TestResult::Fail("device alloc wrong");
    }
    let dp = nv0080_device_params(hc);
    if dp.len() != 56 || u32::from_le_bytes(dp[4..8].try_into().unwrap()) != hc {
        return TestResult::Fail("NV0080 params wrong");
    }
    // subdevice, disp-common, disp root.
    let sub = alloc_subdevice_rpc(hc);
    if rd(&sub, 4) != HANDLE_DEVICE
        || rd(&sub, 8) != HANDLE_SUBDEVICE
        || rd(&sub, 0xc) != NV20_SUBDEVICE_0
    {
        return TestResult::Fail("subdevice alloc wrong");
    }
    let com = alloc_disp_common_rpc(hc);
    if rd(&com, 8) != HANDLE_DISP || rd(&com, 0xc) != NV04_DISPLAY_COMMON || rd(&com, 0x14) != 0 {
        return TestResult::Fail("disp-common alloc wrong");
    }
    let disp = alloc_disp_rpc(hc);
    if rd(&disp, 8) != class_handle(RM_TU102_DISP, 0) || rd(&disp, 0xc) != RM_TU102_DISP {
        return TestResult::Fail("disp root alloc wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_rm_api", smoke_gsp_rm_object_tree);

// ────────────────────────────────────────────────────────────────
// GSP-RM display control calls (NV0073_CTRL_CMD_*)
// ────────────────────────────────────────────────────────────────

use crate::gsp_disp::{
    disp_control_rpc, get_connect_state_params, get_edid_v2_params, get_supported_params,
    parse_connect_state, parse_edid, parse_supported, CMD_SYSTEM_GET_SUPPORTED, EDID_MAX_BYTES,
    EDID_V2_PARAMS_SIZE,
};
use crate::gsp_rm_api::{HANDLE_DISP as DISP_OBJ, RM_CONTROL_HDR_SIZE as CTRL_HDR};

fn smoke_gsp_disp_control_wrap() -> TestResult {
    // A display control targets the disp-common object via GSP_RM_CONTROL.
    let p = get_supported_params();
    let rpc = disp_control_rpc(0xc1d0_0000, CMD_SYSTEM_GET_SUPPORTED, &p);
    let rd = |b: &[u8], o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
    if rd(&rpc, 0) != 0xc1d0_0000
        || rd(&rpc, 4) != DISP_OBJ
        || rd(&rpc, 8) != CMD_SYSTEM_GET_SUPPORTED
    {
        return TestResult::Fail("display control must target HANDLE_DISP with the cmd");
    }
    if rd(&rpc, 0x10) != p.len() as u32 || rpc.len() != CTRL_HDR + p.len() {
        return TestResult::Fail("control paramsSize/length wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_disp", smoke_gsp_disp_control_wrap);

fn smoke_gsp_disp_supported_connect() -> TestResult {
    // GET_SUPPORTED reply: displayMask @4, displayMaskDDC @8.
    let mut reply = [0u8; 12];
    reply[4..8].copy_from_slice(&0x0000_0101u32.to_le_bytes());
    reply[8..12].copy_from_slice(&0x0000_0001u32.to_le_bytes());
    if parse_supported(&reply) != Some((0x101, 0x1)) {
        return TestResult::Fail("GET_SUPPORTED parse wrong");
    }
    // GET_CONNECT_STATE: request sets displayMask @8; reply reads it back.
    let req = get_connect_state_params(0x0000_0100);
    if u32::from_le_bytes(req[8..12].try_into().unwrap()) != 0x100 {
        return TestResult::Fail("connect-state request mask not set");
    }
    let mut creply = [0u8; 16];
    creply[8..12].copy_from_slice(&0x0000_0100u32.to_le_bytes());
    if parse_connect_state(&creply) != Some(0x100) {
        return TestResult::Fail("GET_CONNECT_STATE parse wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_disp", smoke_gsp_disp_supported_connect);

fn smoke_gsp_disp_edid() -> TestResult {
    // Request: displayId @4, bufferSize @8 = 2048; full 2 KiB reserved.
    let req = get_edid_v2_params(0x0000_0100);
    if req.len() != EDID_V2_PARAMS_SIZE || EDID_V2_PARAMS_SIZE != 16 + EDID_MAX_BYTES {
        return TestResult::Fail("EDID params size wrong");
    }
    if u32::from_le_bytes(req[4..8].try_into().unwrap()) != 0x100
        || u32::from_le_bytes(req[8..12].try_into().unwrap()) != EDID_MAX_BYTES as u32
    {
        return TestResult::Fail("EDID request displayId/bufferSize wrong");
    }
    // Reply: bufferSize @8 bounds the EDID; bytes start at offset 16.
    let mut reply = alloc::vec![0u8; EDID_V2_PARAMS_SIZE];
    reply[8..12].copy_from_slice(&128u32.to_le_bytes()); // one block
    reply[16] = 0x00;
    reply[17] = 0xFF; // EDID header start
    let edid = match parse_edid(&reply) {
        Some(e) => e,
        None => return TestResult::Fail("EDID parse failed"),
    };
    if edid.len() != 128 || edid[1] != 0xFF {
        return TestResult::Fail("EDID slice bounds/content wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_disp", smoke_gsp_disp_edid);

// ────────────────────────────────────────────────────────────────
// GSP-RM display channel allocation
// ────────────────────────────────────────────────────────────────

use crate::gsp_chan::{
    alloc_channel_rpc, channel_pushbuffer_params, channel_user_offset, channeldma_alloc_params,
    pushbuffer_rpc, ADDR_FBMEM, CMD_INTERNAL_DISPLAY_CHANNEL_PUSHBUFFER, DISP_CORE_CHANNEL_DMA,
    DISP_WINDOW_CHANNEL_DMA,
};
use crate::gsp_rm_api::{class_handle as ch2, TU102_DISP as RM_DISP};

fn smoke_gsp_chan_user_offsets() -> TestResult {
    // Core channel GET/PUT page = BAR0 0x680000 (0x10000); this is where
    // disp::nv50 kicks PUT.
    if channel_user_offset(DISP_CORE_CHANNEL_DMA, 0) != Some((0x68_0000, 0x1_0000)) {
        return TestResult::Fail("core channel user offset wrong");
    }
    // Window channels are per-head at 0x690000 + head*0x1000.
    if channel_user_offset(DISP_WINDOW_CHANNEL_DMA, 2) != Some((0x69_0000 + 2 * 0x1000, 0x1000)) {
        return TestResult::Fail("window channel user offset wrong");
    }
    if channel_user_offset(0x1234, 0).is_some() {
        return TestResult::Fail("unknown class must have no user offset");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_chan", smoke_gsp_chan_user_offsets);

fn smoke_gsp_chan_pushbuffer_params() -> TestResult {
    // addressSpace@0, physicalAddr@8, limit@16, hclass@28, chanInst@32, valid@36.
    let p = channel_pushbuffer_params(
        ADDR_FBMEM,
        0x1_2345_6000,
        0xFFFF,
        DISP_CORE_CHANNEL_DMA,
        0,
        true,
    );
    let rd32 = |o: usize| u32::from_le_bytes(p[o..o + 4].try_into().unwrap());
    let rd64 = |o: usize| u64::from_le_bytes(p[o..o + 8].try_into().unwrap());
    if rd32(0) != ADDR_FBMEM || rd64(8) != 0x1_2345_6000 || rd64(16) != 0xFFFF {
        return TestResult::Fail("pushbuffer addr/phys/limit mis-packed");
    }
    if rd32(28) != DISP_CORE_CHANNEL_DMA || rd32(32) != 0 || p[36] != 1 {
        return TestResult::Fail("pushbuffer hclass/inst/valid mis-packed");
    }
    // The control targets the internal subdevice with the pushbuffer cmd.
    let rpc = pushbuffer_rpc(
        0xc1d0_0000,
        0x5d1d_0000,
        ADDR_FBMEM,
        0x1000,
        0xFFF,
        0xc57d,
        0,
        true,
    );
    let r = |o: usize| u32::from_le_bytes(rpc[o..o + 4].try_into().unwrap());
    if r(4) != 0x5d1d_0000 || r(8) != CMD_INTERNAL_DISPLAY_CHANNEL_PUSHBUFFER {
        return TestResult::Fail("pushbuffer RPC target/cmd wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_chan", smoke_gsp_chan_pushbuffer_params);

fn smoke_gsp_chan_alloc() -> TestResult {
    // Channel object = (hclass<<16)|inst, parented to the disp root.
    let rpc = alloc_channel_rpc(0xc1d0_0000, DISP_CORE_CHANNEL_DMA, 0);
    let rd = |o: usize| u32::from_le_bytes(rpc[o..o + 4].try_into().unwrap());
    if rd(4) != ch2(RM_DISP, 0) {
        return TestResult::Fail("channel parent must be the disp root");
    }
    if rd(8) != ch2(DISP_CORE_CHANNEL_DMA, 0) || rd(0xc) != DISP_CORE_CHANNEL_DMA {
        return TestResult::Fail("channel object handle/class wrong");
    }
    // NV50VAIO params: channelInstance @0.
    let p = channeldma_alloc_params(3);
    if p.len() != 32 || u32::from_le_bytes(p[0..4].try_into().unwrap()) != 3 {
        return TestResult::Fail("channeldma params wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_chan", smoke_gsp_chan_alloc);

// ────────────────────────────────────────────────────────────────
// GET_GSP_STATIC_INFO parse
// ────────────────────────────────────────────────────────────────

use crate::gsp_static::{parse_static_info, FbRegion, GSP_STATIC_INFO_SIZE};

fn smoke_gsp_static_info_parse() -> TestResult {
    let mut p = alloc::vec![0u8; GSP_STATIC_INFO_SIZE];
    let p64 = |p: &mut [u8], o: usize, v: u64| p[o..o + 8].copy_from_slice(&v.to_le_bytes());
    let p32 = |p: &mut [u8], o: usize, v: u32| p[o..o + 4].copy_from_slice(&v.to_le_bytes());
    // numFBRegions @840 = 2; two regions at 848 + n*48.
    p32(&mut p, 840, 2);
    // region 0: usable (base/limit, reserved 0, compressed+iso).
    p64(&mut p, 848, 0x1_0000_0000);
    p64(&mut p, 848 + 8, 0x1_FFFF_FFFF);
    p[848 + 28] = 1; // supportCompressed
    p[848 + 29] = 1; // supportISO
                     // region 1: protected (not usable).
    p64(&mut p, 848 + 48, 0x2_0000_0000);
    p64(&mut p, 848 + 48 + 8, 0x2_0000_FFFF);
    p[848 + 48 + 30] = 1; // bProtected
                          // fb_length @1752, bar PDEs @2088/2096.
    p64(&mut p, 1752, 0x2_0000_0000);
    p64(&mut p, 2088, 0x1111_0000);
    p64(&mut p, 2096, 0x2222_0000);
    // internal handles @2152/2156/2160.
    p32(&mut p, 2152, 0xc1d0_0042);
    p32(&mut p, 2156, 0xde1d_0000);
    p32(&mut p, 2160, 0x5d1d_0000);

    let si = match parse_static_info(&p) {
        Some(s) => s,
        None => return TestResult::Fail("full-size payload must parse"),
    };
    if si.internal_client != 0xc1d0_0042
        || si.internal_device != 0xde1d_0000
        || si.internal_subdevice != 0x5d1d_0000
    {
        return TestResult::Fail("internal handles mis-read (offset drift)");
    }
    if si.bar1_pde_base != 0x1111_0000 || si.bar2_pde_base != 0x2222_0000 {
        return TestResult::Fail("BAR PDE bases mis-read");
    }
    if si.fb_length != 0x2_0000_0000 {
        return TestResult::Fail("fb_length mis-read");
    }
    if si.fb_regions.len() != 2 {
        return TestResult::Fail("must read both FB regions");
    }
    let r0: &FbRegion = &si.fb_regions[0];
    if r0.base != 0x1_0000_0000 || r0.size() != 0x1_0000_0000 || !r0.is_usable() {
        return TestResult::Fail("region 0 fields / usability wrong");
    }
    if si.fb_regions[1].is_usable() {
        return TestResult::Fail("protected region must not be usable");
    }
    // Short payload is rejected.
    if parse_static_info(&p[..GSP_STATIC_INFO_SIZE - 1]).is_some() {
        return TestResult::Fail("a short payload must be rejected");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/gsp_static", smoke_gsp_static_info_parse);

// ────────────────────────────────────────────────────────────────
// NvDisplay C57D method layer (Turing modeset) + WRITE_INST_MEM
// ────────────────────────────────────────────────────────────────

use crate::dispc57d::{
    head_method as c57d_head_method, output_resource, pixel_clock_hz, raster_blank_end,
    raster_blank_start, raster_size, raster_sync_end, window_method, C57D_HEAD_SET_RASTER_SIZE,
    C57D_WINDOW_SET_WINDOW_FORMAT_USAGE_BOUNDS, PIXEL_DEPTH_BPP_24_444,
};
use crate::gsp_chan::{write_inst_mem_params, write_inst_mem_rpc, NV_MEMORY_WRITECOMBINED};

fn mode_1080p60() -> crate::disp::Mode {
    crate::disp::Mode {
        clock_khz: 148_500,
        h_display: 1920,
        h_sync_start: 2008,
        h_sync_end: 2052,
        h_total: 2200,
        v_display: 1080,
        v_sync_start: 1084,
        v_sync_end: 1089,
        v_total: 1125,
        flags: crate::disp::ModeFlags::default(),
    }
}

fn smoke_c57d_method_addressing() -> TestResult {
    if c57d_head_method(C57D_HEAD_SET_RASTER_SIZE, 1) != 0x2464 {
        return TestResult::Fail("head method addressing wrong");
    }
    if window_method(C57D_WINDOW_SET_WINDOW_FORMAT_USAGE_BOUNDS, 2) != 0x1004 + 2 * 0x80 {
        return TestResult::Fail("window method addressing wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/dispc57d", smoke_c57d_method_addressing);

fn smoke_c57d_raster_encoders() -> TestResult {
    let m = mode_1080p60();
    if raster_size(&m) != (2200 | (1125u32 << 16)) {
        return TestResult::Fail("raster_size wrong");
    }
    if raster_sync_end(&m) != (43 | (4u32 << 16)) {
        return TestResult::Fail("raster_sync_end wrong");
    }
    if raster_blank_end(&m) != (191 | (40u32 << 16)) {
        return TestResult::Fail("raster_blank_end wrong");
    }
    if raster_blank_start(&m) != (2111 | (1120u32 << 16)) {
        return TestResult::Fail("raster_blank_start wrong");
    }
    if pixel_clock_hz(&m) != 148_500_000 {
        return TestResult::Fail("pixel clock Hz wrong");
    }
    if output_resource(PIXEL_DEPTH_BPP_24_444) != (4 << 4) {
        return TestResult::Fail("output resource pixel depth wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/dispc57d", smoke_c57d_raster_encoders);

fn smoke_c57d_write_inst_mem() -> TestResult {
    let p = write_inst_mem_params(0x1_0000_0000, 0x1_0000, ADDR_FBMEM, NV_MEMORY_WRITECOMBINED);
    let rd64 = |o: usize| u64::from_le_bytes(p[o..o + 8].try_into().unwrap());
    let rd32 = |o: usize| u32::from_le_bytes(p[o..o + 4].try_into().unwrap());
    if rd64(0) != 0x1_0000_0000 || rd64(8) != 0x1_0000 {
        return TestResult::Fail("inst-mem phys/size mis-packed");
    }
    if rd32(16) != ADDR_FBMEM || rd32(20) != NV_MEMORY_WRITECOMBINED {
        return TestResult::Fail("inst-mem addr-space/cache-attr wrong");
    }
    let rpc = write_inst_mem_rpc(0xc1d0_0000, 0x5d1d_0000, 0x1000, 0x1_0000);
    if u32::from_le_bytes(rpc[4..8].try_into().unwrap()) != 0x5d1d_0000 {
        return TestResult::Fail("WRITE_INST_MEM must target the internal subdevice");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/dispc57d", smoke_c57d_write_inst_mem);

// ────────────────────────────────────────────────────────────────
// NvDisplay C57E window-channel surface scanout (Turing)
// ────────────────────────────────────────────────────────────────

use crate::dispc57e::{
    offset_units, params, plane_method, size_wh, storage, C57E_SET_CONTEXT_DMA_ISO,
    C57E_SET_OFFSET, FORMAT_A8R8G8B8, MEMORY_LAYOUT_PITCH,
};

fn smoke_c57e_surface_encoders() -> TestResult {
    // SET_SIZE = width | height<<16.
    if size_wh(1920, 1080) != (1920 | (1080u32 << 16)) {
        return TestResult::Fail("size_wh wrong");
    }
    // STORAGE: pitch layout at bit 4, block height at 3:0.
    if storage(MEMORY_LAYOUT_PITCH, 0) != (1 << 4) {
        return TestResult::Fail("pitch storage wrong");
    }
    if storage(0, 4) != 4 {
        return TestResult::Fail("block-linear block height wrong");
    }
    // PARAMS: XRGB8888 format in bits[7:0].
    if params(FORMAT_A8R8G8B8) != 0xcf {
        return TestResult::Fail("format wrong");
    }
    // OFFSET is byte offset >> 8 (256-byte units).
    if offset_units(0x1_0000) != 0x100 || offset_units(0xFF) != 0 {
        return TestResult::Fail("offset units wrong");
    }
    // Per-plane method stride is 4 bytes.
    if plane_method(C57E_SET_CONTEXT_DMA_ISO, 0) != 0x240
        || plane_method(C57E_SET_OFFSET, 1) != 0x264
    {
        return TestResult::Fail("plane method addressing wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/dispc57e", smoke_c57e_surface_encoders);

fn smoke_c57e_stage_surface() -> TestResult {
    // The staging emits a sequence of methods into a pushbuffer; verify
    // it builds without overflow and encodes the first method.
    use crate::dispc57e::{stage_surface, stage_update};
    let mut buf = alloc::vec![0u8; 256];
    let mut pb = crate::pb::PbBuilder::new(&mut buf);
    if stage_surface(&mut pb, 0xcafe, 0x2_0000, 1920, 1080).is_err() {
        return TestResult::Fail("stage_surface must fit the pushbuffer");
    }
    if stage_update(&mut pb).is_err() {
        return TestResult::Fail("stage_update must fit");
    }
    // Something was written (header + data words).
    if pb.is_empty() {
        return TestResult::Fail("staging must emit pushbuffer words");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/dispc57e", smoke_c57e_stage_surface);

// ────────────────────────────────────────────────────────────────
// GSP-RM DisplayPort link training (NV0073_CTRL_CMD_DP_*)
// ────────────────────────────────────────────────────────────────

fn smoke_dp_ctrl_link_config() -> TestResult {
    use crate::gsp_dp::{
        parse_dp_ctrl, set_link_config_params, CMD_SET_ENHANCED_FRAMING, CMD_SET_LANE_COUNT,
        CMD_SET_LINK_BW, DATA_ENHANCED_FRAMING, LINK_BW_5_40GBPS,
    };
    // 4-lane HBR2 (5.40 Gbps) link, enhanced framing.
    let p = set_link_config_params(0x100, 4, LINK_BW_5_40GBPS);
    // displayId @4.
    if u32::from_le_bytes([p[4], p[5], p[6], p[7]]) != 0x100 {
        return TestResult::Fail("displayId wrong");
    }
    // cmd @8 = SET_LANE_COUNT | SET_LINK_BW | SET_ENHANCED_FRAMING.
    let cmd = u32::from_le_bytes([p[8], p[9], p[10], p[11]]);
    if cmd != (CMD_SET_LANE_COUNT | CMD_SET_LINK_BW | CMD_SET_ENHANCED_FRAMING) {
        return TestResult::Fail("cmd wrong");
    }
    // data @12 = lanes(4) | bw(0x14<<8) | enhanced(1<<18).
    let data = u32::from_le_bytes([p[12], p[13], p[14], p[15]]);
    if data != (4 | (0x14 << 8) | DATA_ENHANCED_FRAMING) {
        return TestResult::Fail("data wrong");
    }
    // Reply parse: err @16, data @12.
    let mut reply = p;
    reply[16..20].copy_from_slice(&0u32.to_le_bytes()); // err = 0 → ok
    match parse_dp_ctrl(&reply) {
        Some((0, d)) if d == data => TestResult::Pass,
        _ => TestResult::Fail("parse_dp_ctrl wrong"),
    }
}
kernel_test_in!("drivers/nvidia/dp", smoke_dp_ctrl_link_config);

fn smoke_dp_set_lane_data() -> TestResult {
    use crate::gsp_dp::{lane_data, set_lane_data_params};
    // 4 lanes, drive=1 preemph=2 each → code 0x6.
    let code = lane_data(1, 2);
    if code != ((2) | (1 << 2)) {
        return TestResult::Fail("lane_data encode wrong");
    }
    let p = set_lane_data_params(0x100, &[code; 4]);
    // numLanes @8.
    if u32::from_le_bytes([p[8], p[9], p[10], p[11]]) != 4 {
        return TestResult::Fail("numLanes wrong");
    }
    // data[0] @12, data[3] @24.
    if u32::from_le_bytes([p[12], p[13], p[14], p[15]]) != code
        || u32::from_le_bytes([p[24], p[25], p[26], p[27]]) != code
    {
        return TestResult::Fail("lane data placement wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/dp", smoke_dp_set_lane_data);

fn smoke_dp_auxch() -> TestResult {
    use crate::gsp_dp::{
        aux_cmd, aux_read_params, aux_write_params, parse_aux_reply, AUX_REQ_READ, AUX_TYPE_AUX,
    };
    // Native-AUX read cmd = REQ_READ(1) | TYPE_AUX(1<<3) = 0x9.
    if aux_cmd(AUX_REQ_READ, true) != (1 | AUX_TYPE_AUX) {
        return TestResult::Fail("aux_cmd wrong");
    }
    // Read 1 byte at DPCD 0x0 (DPCD_REV): size field = len-1 = 0.
    let r = aux_read_params(0x100, 0x0, 1);
    if u32::from_le_bytes([r[12], r[13], r[14], r[15]]) != (1 | AUX_TYPE_AUX) {
        return TestResult::Fail("read cmd wrong");
    }
    if u32::from_le_bytes([r[36], r[37], r[38], r[39]]) != 0 {
        return TestResult::Fail("read size (len-1) wrong");
    }
    // Write 2 bytes (LINK_BW_SET, LANE_COUNT_SET) at 0x100: size = 1.
    let w = aux_write_params(0x100, 0x100, &[0x14, 0x84]);
    if u32::from_le_bytes([w[16], w[17], w[18], w[19]]) != 0x100 {
        return TestResult::Fail("write addr wrong");
    }
    if w[20] != 0x14 || w[21] != 0x84 {
        return TestResult::Fail("write data wrong");
    }
    if u32::from_le_bytes([w[36], w[37], w[38], w[39]]) != 1 {
        return TestResult::Fail("write size (len-1) wrong");
    }
    // Reply parse: size=0 → 1 byte at offset 20.
    let mut reply = r;
    reply[20] = 0x12; // DPCD rev 1.2
    match parse_aux_reply(&reply) {
        Some(d) if d.len() == 1 && d[0] == 0x12 => TestResult::Pass,
        _ => TestResult::Fail("parse_aux_reply wrong"),
    }
}
kernel_test_in!("drivers/nvidia/dp", smoke_dp_auxch);

// ────────────────────────────────────────────────────────────────
// Turing GSP modeset plan (ordered RPC + pushbuffer sequence)
// ────────────────────────────────────────────────────────────────

fn smoke_modeset_plan() -> TestResult {
    use crate::disp::{Mode, ModeFlags};
    use crate::gsp_dp::LINK_BW_5_40GBPS;
    use crate::gsp_modeset::{build_modeset_plan, ModesetInputs, Step};
    use crate::gsp_rm_api::{FUNCTION_GSP_RM_ALLOC, FUNCTION_GSP_RM_CONTROL};

    // 1920x1080@60.
    let mode = Mode {
        clock_khz: 148500,
        h_display: 1920,
        h_sync_start: 2008,
        h_sync_end: 2052,
        h_total: 2200,
        v_display: 1080,
        v_sync_start: 1084,
        v_sync_end: 1089,
        v_total: 1125,
        flags: ModeFlags {
            hsync_positive: true,
            vsync_positive: true,
            interlaced: false,
            double_scan: false,
        },
    };
    let lane_data = [crate::gsp_dp::lane_data(0, 0); 4];
    let inputs = ModesetInputs {
        h_client: 0xc1d0_0001,
        h_internal_subdevice: 0x5d1d_0000,
        display_id: 0x100,
        inst_mem_phys: 0x1_0000,
        inst_mem_size: 0x1000,
        dp_lanes: 4,
        dp_bw_code: LINK_BW_5_40GBPS,
        dp_lane_data: &lane_data,
        core_pb_phys: 0x20_0000,
        core_pb_limit: 0xfff,
        window_pb_phys: 0x21_0000,
        window_pb_limit: 0xfff,
        mode: &mode,
        head: 0,
        fb_handle: 0xcafe,
        fb_offset: 0x4_0000,
        fb_width: 1920,
        fb_height: 1080,
    };

    let plan = match build_modeset_plan(&inputs) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("plan build failed"),
    };

    // Exactly the 9-step bring-up order.
    if plan.len() != 9 {
        return TestResult::Fail("expected 9 steps");
    }
    // First five RPCs: inst-mem(ctrl), dp-ctrl(ctrl), lane-data(ctrl),
    // core-pb(ctrl), core-alloc(alloc).
    let is_ctrl =
        |s: &Step| matches!(s, Step::Rpc { function, .. } if *function == FUNCTION_GSP_RM_CONTROL);
    let is_alloc =
        |s: &Step| matches!(s, Step::Rpc { function, .. } if *function == FUNCTION_GSP_RM_ALLOC);
    if !(is_ctrl(&plan[0])
        && is_ctrl(&plan[1])
        && is_ctrl(&plan[2])
        && is_ctrl(&plan[3])
        && is_alloc(&plan[4]))
    {
        return TestResult::Fail("core-channel RPC ordering wrong");
    }
    if !(is_ctrl(&plan[5]) && is_alloc(&plan[6])) {
        return TestResult::Fail("window-channel RPC ordering wrong");
    }
    // Last two steps are the core then window pushbuffers.
    match (&plan[7], &plan[8]) {
        (
            Step::Push {
                class: c0,
                head: 0,
                pb: p0,
            },
            Step::Push {
                class: c1,
                head: 0,
                pb: p1,
            },
        ) => {
            if *c0 != gsp_chan_core() || *c1 != gsp_chan_window() {
                return TestResult::Fail("push channel classes wrong");
            }
            // Core pushbuffer leads with the RASTER_SIZE method header,
            // window with SET_SIZE — both non-empty.
            if p0.is_empty() || p1.is_empty() {
                return TestResult::Fail("empty pushbuffers");
            }
            // Core first method id = HEAD_SET_RASTER_SIZE on head 0
            // (pb_header stores the raw method in the low 16 bits).
            let m0 = u16::from_le_bytes([p0[0], p0[1]]);
            if m0 != crate::dispc57d::C57D_HEAD_SET_RASTER_SIZE {
                return TestResult::Fail("core pb first method wrong");
            }
            TestResult::Pass
        }
        _ => TestResult::Fail("final steps must be core+window pushes"),
    }
}
fn gsp_chan_core() -> u32 {
    crate::gsp_chan::DISP_CORE_CHANNEL_DMA
}
fn gsp_chan_window() -> u32 {
    crate::gsp_chan::DISP_WINDOW_CHANNEL_DMA
}
kernel_test_in!("drivers/nvidia/modeset", smoke_modeset_plan);

// ────────────────────────────────────────────────────────────────
// RPC request/reply + modeset executor decision helpers
// ────────────────────────────────────────────────────────────────

fn smoke_rpc_reply_matching() -> TestResult {
    use crate::gsp::{NV_VGPU_MSG_EVENT_GSP_INIT_DONE, NV_VGPU_MSG_EVENT_GSP_RUN_CPU_SEQUENCER};
    use crate::gsp_ring::is_rpc_reply;
    use crate::gsp_rm_api::{FUNCTION_GSP_RM_ALLOC, FUNCTION_GSP_RM_CONTROL};
    // A control reply echoes the control function id.
    if !is_rpc_reply(FUNCTION_GSP_RM_CONTROL, FUNCTION_GSP_RM_CONTROL) {
        return TestResult::Fail("control reply must match");
    }
    if !is_rpc_reply(FUNCTION_GSP_RM_ALLOC, FUNCTION_GSP_RM_ALLOC) {
        return TestResult::Fail("alloc reply must match");
    }
    // A different function is not our reply.
    if is_rpc_reply(FUNCTION_GSP_RM_CONTROL, FUNCTION_GSP_RM_ALLOC) {
        return TestResult::Fail("mismatched function must not match");
    }
    // Events (0x1000+) are never replies, even if the id coincides.
    if is_rpc_reply(
        NV_VGPU_MSG_EVENT_GSP_INIT_DONE,
        NV_VGPU_MSG_EVENT_GSP_INIT_DONE,
    ) {
        return TestResult::Fail("INIT_DONE is an event, not a reply");
    }
    if is_rpc_reply(
        NV_VGPU_MSG_EVENT_GSP_RUN_CPU_SEQUENCER,
        NV_VGPU_MSG_EVENT_GSP_RUN_CPU_SEQUENCER,
    ) {
        return TestResult::Fail("sequencer is an event, not a reply");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/modeset", smoke_rpc_reply_matching);

fn smoke_rm_reply_status() -> TestResult {
    use crate::gsp_rm_api::{
        build_rm_alloc, build_rm_control, rm_alloc_status, rm_control_status, rm_reply_ok,
        FUNCTION_GSP_RM_ALLOC, FUNCTION_GSP_RM_CONTROL, NV_OK,
    };
    // A freshly built control payload has status 0 (NV_OK).
    let mut ctrl = build_rm_control(0xc1d0_0001, 0x0073_0000, 0x0073_0120, &[0u8; 8]);
    if rm_control_status(&ctrl) != Some(NV_OK) {
        return TestResult::Fail("fresh control status must be NV_OK");
    }
    if !rm_reply_ok(FUNCTION_GSP_RM_CONTROL, &ctrl) {
        return TestResult::Fail("rm_reply_ok(control, ok) must be true");
    }
    // Simulate RM writing an error status @0x0c.
    ctrl[0x0c..0x10].copy_from_slice(&0x55u32.to_le_bytes());
    if rm_reply_ok(FUNCTION_GSP_RM_CONTROL, &ctrl) {
        return TestResult::Fail("non-zero status must fail rm_reply_ok");
    }
    // Alloc status lives at a different offset (0x10).
    let alloc = build_rm_alloc(0xc1d0_0001, 0xde1d_0000, 0x5d1d_0000, 0x2080, &[0u8; 4]);
    if rm_alloc_status(&alloc) != Some(NV_OK) {
        return TestResult::Fail("fresh alloc status must be NV_OK");
    }
    if !rm_reply_ok(FUNCTION_GSP_RM_ALLOC, &alloc) {
        return TestResult::Fail("rm_reply_ok(alloc, ok) must be true");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/modeset", smoke_rm_reply_status);

fn smoke_push_target() -> TestResult {
    use crate::gsp_modeset::{push_target, PushTarget};
    if push_target(crate::gsp_chan::DISP_CORE_CHANNEL_DMA) != PushTarget::Core {
        return TestResult::Fail("core class must map to Core");
    }
    if push_target(crate::gsp_chan::DISP_WINDOW_CHANNEL_DMA) != PushTarget::Window {
        return TestResult::Fail("window class must map to Window");
    }
    if push_target(0xdead) != PushTarget::Unknown {
        return TestResult::Fail("unknown class must map to Unknown");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/nvidia/modeset", smoke_push_target);
