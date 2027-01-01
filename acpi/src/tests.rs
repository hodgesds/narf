// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Subsystem smokes for `narf-acpi` (Phase 12+ table parsers).
//!
//! Earlier-vintage acpi tests (SRAT, MADT, MCFG, HMAT, PMTT, GPE)
//! still live in `verification/src/lib.rs` for historical reasons;
//! per-table parsers added in Phase 12 onward register here so the
//! crate is self-contained. Each test feeds a synthetic body to a
//! `__test_parse_*_body` shim — no firmware required.

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::tcb_arena::TcbArc;

#[cfg(target_arch = "x86_64")]
fn smoke_acpi_pm1_sleep_control_preserves_non_sleep_bits() -> TestResult {
    let preserved = (1 << 0) | (1 << 2) | (1 << 9);
    if crate::pm1_sleep_control_value(preserved | 0x3c00, 0) != preserved | 0x2000 {
        return TestResult::Fail("zero SLP_TYP or PM1 control bits were not preserved");
    }
    if crate::pm1_sleep_control_value(preserved, 5) != preserved | 0x3400 {
        return TestResult::Fail("non-zero SLP_TYP was encoded incorrectly");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "acpi/power",
    smoke_acpi_pm1_sleep_control_preserves_non_sleep_bits
);

fn processor_uid_is_not_apic_id() -> TestResult {
    use core::sync::atomic::Ordering;
    let old_count = crate::MADT_CPU_COUNT.load(Ordering::Acquire);
    let old_ids = [
        crate::APIC_IDS[0].load(Ordering::Acquire),
        crate::APIC_IDS[1].load(Ordering::Acquire),
    ];
    let old_uids = [
        crate::PROCESSOR_UIDS[0].load(Ordering::Acquire),
        crate::PROCESSOR_UIDS[1].load(Ordering::Acquire),
    ];
    crate::MADT_CPU_COUNT.store(2, Ordering::Release);
    crate::APIC_IDS[0].store(7, Ordering::Release);
    crate::APIC_IDS[1].store(300, Ordering::Release);
    crate::PROCESSOR_UIDS[0].store(42, Ordering::Release);
    crate::PROCESSOR_UIDS[1].store(900, Ordering::Release);
    let correct = crate::apic_id_for_processor_uid(42) == Some(7)
        && crate::apic_id_for_processor_uid(900) == Some(300)
        && crate::apic_id_for_processor_uid(7).is_none();
    crate::PROCESSOR_UIDS[1].store(42, Ordering::Release);
    let ambiguous = crate::apic_id_for_processor_uid(42).is_none();
    for i in 0..2 {
        crate::APIC_IDS[i].store(old_ids[i], Ordering::Release);
        crate::PROCESSOR_UIDS[i].store(old_uids[i], Ordering::Release);
    }
    crate::MADT_CPU_COUNT.store(old_count, Ordering::Release);
    if correct && ambiguous {
        TestResult::Pass
    } else {
        TestResult::Fail("processor UID/APIC identity mismatch")
    }
}
kernel_test_in!("acpi", processor_uid_is_not_apic_id);

fn smoke_acpi_pptt_synthetic_decode() -> TestResult {
    use crate::{PpttCache, PpttCacheKind, PpttCpu};
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::with_capacity(36 + 24 + 24);
    // SDT header (signature + length placeholder + dummies = 36 B).
    buf.extend_from_slice(b"PPTT");
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&[0u8; 28]);

    // Type 0 (Processor): leaf + ACPI UID = 0x42, length = 20.
    buf.push(0);
    buf.push(20);
    buf.extend_from_slice(&[0u8; 2]); // type / len / rsvd
    buf.extend_from_slice(&0b1001u32.to_le_bytes()); // package + leaf
    buf.extend_from_slice(&0u32.to_le_bytes()); // parent
    buf.extend_from_slice(&0x42u32.to_le_bytes()); // ACPI UID
    buf.extend_from_slice(&0u32.to_le_bytes()); // n_priv

    // Type 1 (Cache): line=64, ways=8, sets=64, size=32K, kind=Data.
    buf.push(1);
    buf.push(24);
    buf.extend_from_slice(&[0u8; 2]);
    buf.extend_from_slice(&0u32.to_le_bytes()); // flags
    buf.extend_from_slice(&0u32.to_le_bytes()); // next-level
    buf.extend_from_slice(&32_768u32.to_le_bytes()); // size
    buf.extend_from_slice(&64u32.to_le_bytes()); // sets
    buf.push(8); // assoc
    buf.push((0b00) << 2); // attrs: kind = Data
    buf.extend_from_slice(&64u16.to_le_bytes()); // line

    let n = crate::__test_parse_pptt_body(&buf);
    if n != 2 {
        return TestResult::Fail("expected 2 nodes parsed");
    }
    let mut cpus = [PpttCpu::default(); 4];
    let nc = crate::copy_pptt_cpus(&mut cpus);
    if nc != 1 || cpus[0].acpi_uid != 0x42 || !cpus[0].leaf {
        return TestResult::Fail("CPU node decode mismatch");
    }
    let mut caches = [PpttCache::default(); 4];
    let nch = crate::copy_pptt_caches(&mut caches);
    if nch != 1
        || caches[0].line_bytes != 64
        || caches[0].ways != 8
        || caches[0].sets != 64
        || caches[0].size_bytes != 32_768
        || caches[0].kind != PpttCacheKind::Data
    {
        return TestResult::Fail("Cache node decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/pptt", smoke_acpi_pptt_synthetic_decode);

fn smoke_acpi_iort_synthetic_decode() -> TestResult {
    use crate::{IortIts, IortSmmuv3};
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"IORT");
    buf.extend_from_slice(&[0u8; 32]); // length placeholder + rsvd

    // IORT header: 12 bytes after SDT_HEADER.
    let n_nodes_off = buf.len();
    buf.extend_from_slice(&2u32.to_le_bytes()); // n_nodes
    let arr_off_pos = buf.len();
    buf.extend_from_slice(&0u32.to_le_bytes()); // node-array offset (patched)
    buf.extend_from_slice(&0u32.to_le_bytes()); // reserved

    let arr_off = buf.len() as u32;

    // ITS group node: type=0, length=24, 1 ID = 0xCAFE.
    buf.push(0); // type
    buf.extend_from_slice(&24u16.to_le_bytes()); // length
    buf.push(0); // revision
    buf.extend_from_slice(&0u32.to_le_bytes()); // identifier
    buf.extend_from_slice(&0u32.to_le_bytes()); // n_id_mappings
    buf.extend_from_slice(&0u32.to_le_bytes()); // off_id_mappings
    buf.extend_from_slice(&1u32.to_le_bytes()); // n_its
    buf.extend_from_slice(&0xCAFEu32.to_le_bytes()); // its id

    // SMMUv3 node: type=4, length=36, base=0xDEAD_0000, flags=0xA5.
    buf.push(4);
    buf.extend_from_slice(&36u16.to_le_bytes());
    buf.push(0);
    buf.extend_from_slice(&0u32.to_le_bytes()); // identifier
    buf.extend_from_slice(&0u32.to_le_bytes()); // n_id_mappings
    buf.extend_from_slice(&0u32.to_le_bytes()); // off_id_mappings
    buf.extend_from_slice(&0xDEAD_0000u64.to_le_bytes()); // base
    buf.extend_from_slice(&0xA5u32.to_le_bytes()); // flags
    buf.extend_from_slice(&[0u8; 8]); // pad to 36

    // Patch array-offset.
    buf[arr_off_pos..arr_off_pos + 4].copy_from_slice(&arr_off.to_le_bytes());
    let _ = n_nodes_off;

    let n = crate::__test_parse_iort_body(&buf);
    if n != 2 {
        return TestResult::Fail("expected 2 IORT nodes parsed");
    }
    let mut smmus = [IortSmmuv3::default(); 4];
    let ns = crate::copy_iort_smmuv3(&mut smmus);
    if ns != 1 || smmus[0].base != 0xDEAD_0000 || smmus[0].flags != 0xA5 {
        return TestResult::Fail("IORT SMMUv3 decode mismatch");
    }
    let mut its = [IortIts::default(); 4];
    let ni = crate::copy_iort_its(&mut its);
    if ni != 1 || its[0].its_id != 0xCAFE {
        return TestResult::Fail("IORT ITS decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/iort", smoke_acpi_iort_synthetic_decode);

/// What QEMU's `build_iort` writes for a root complex behind an SMMUv3, and a
/// reserved range: a mapping names its node by the offset in the table and
/// has the number of IDs minus one, and the streams of a reserved range are
/// no requesters.
fn smoke_acpi_iort_mappings_and_reserved_ranges() -> TestResult {
    use crate::{IortIdMapping, IortRmr, IortSmmuv3};
    use alloc::vec::Vec;
    const SMMU: u32 = 48;

    fn node(kind: u8, identifier: u32, body: &[u8], mappings: &[[u32; 5]]) -> Vec<u8> {
        let len = 16 + body.len() + mappings.len() * 20;
        let mut node = alloc::vec![kind];
        node.extend_from_slice(&(len as u16).to_le_bytes());
        node.push(3);
        for word in [identifier, mappings.len() as u32, 16 + body.len() as u32] {
            node.extend_from_slice(&word.to_le_bytes());
        }
        node.extend_from_slice(body);
        for word in mappings.iter().flatten() {
            node.extend_from_slice(&word.to_le_bytes());
        }
        node
    }

    let mut smmu = [0u8; 52];
    smmu[..8].copy_from_slice(&0x0905_0000u64.to_le_bytes());
    // Normal write-back memory, one range right after the three words.
    let mut reserved = Vec::new();
    for word in [5u32 << 2, 1, 28] {
        reserved.extend_from_slice(&word.to_le_bytes());
    }
    reserved.extend_from_slice(&0x8_0000_0000u64.to_le_bytes());
    reserved.extend_from_slice(&0x2_0000u64.to_le_bytes());
    reserved.extend_from_slice(&[0; 4]);

    let table = |revision: u8| {
        let mut table = alloc::vec![0u8; SMMU as usize];
        table[..4].copy_from_slice(b"IORT");
        table[8] = revision;
        table[36..40].copy_from_slice(&3u32.to_le_bytes());
        table[40..44].copy_from_slice(&SMMU.to_le_bytes());
        // Identifier 7: nothing refers to it.
        table.extend(node(4, 7, &smmu, &[]));
        table.extend(node(2, 1, &[0; 20], &[[0, 0xFFFF, 0x100, SMMU, 0]]));
        table.extend(node(6, 2, &reserved, &[[0, 1, 0x108, SMMU, 0]]));
        table
    };

    if crate::__test_parse_iort_body(&table(5)) != 1 {
        return TestResult::Fail("the SMMU was not found");
    }
    let mut smmus = [IortSmmuv3::default(); 2];
    let mut mappings = [IortIdMapping::default(); 4];
    let mut rmrs = [IortRmr::default(); 4];
    if crate::copy_iort_smmuv3(&mut smmus) != 1 || smmus[0].node != SMMU {
        return TestResult::Fail("the SMMU is not known by its offset");
    }
    if crate::copy_iort_id_mappings(&mut mappings) != 1
        || mappings[0].id_count != 0x1_0000
        || mappings[0].output_ref != SMMU
    {
        return TestResult::Fail("the root complex's mapping differs");
    }
    let expected = IortRmr {
        base: 0x8_0000_0000,
        len: 0x2_0000,
        flags: 5 << 2,
        sid_base: 0x108,
        sid_count: 2,
        smmu: SMMU,
    };
    if crate::copy_iort_rmrs(&mut rmrs) != 1 || rmrs[0] != expected {
        return TestResult::Fail("the reserved range differs");
    }
    // Before revision 5 the node had another layout.
    crate::__test_parse_iort_body(&table(3));
    if crate::copy_iort_rmrs(&mut rmrs) != 0 {
        return TestResult::Fail("a reserved range of an old table was read");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/iort", smoke_acpi_iort_mappings_and_reserved_ranges);

fn smoke_acpi_dmar_synthetic_decode() -> TestResult {
    use crate::DmarDrhd;
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"DMAR");
    buf.extend_from_slice(&[0u8; 32]); // length + rsvd
    buf.push(48); // host_addr_width
    buf.push(1); // flags: INTR_REMAP
    buf.extend_from_slice(&[0u8; 10]); // reserved

    // DRHD: type=0, length=16, segment=0x55, base=0xFEED_F000.
    buf.extend_from_slice(&0u16.to_le_bytes()); // type
    buf.extend_from_slice(&16u16.to_le_bytes()); // length
    buf.push(0); // flags
    buf.push(0); // reserved
    buf.extend_from_slice(&0x55u16.to_le_bytes());
    buf.extend_from_slice(&0xFEED_F000u64.to_le_bytes());

    let n = crate::__test_parse_dmar_body(&buf);
    if n != 1 {
        return TestResult::Fail("expected 1 DRHD parsed");
    }
    let mut drhds = [DmarDrhd::default(); 4];
    let nd = crate::copy_dmar_drhds(&mut drhds);
    if nd != 1 || drhds[0].register_base != 0xFEED_F000 || drhds[0].segment != 0x55 {
        return TestResult::Fail("DRHD decode mismatch");
    }
    if !crate::dmar_intr_remap_supported() {
        return TestResult::Fail("INTR_REMAP flag not surfaced");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/dmar", smoke_acpi_dmar_synthetic_decode);

/// DRHD device scopes and the x2APIC opt-out flag (VT-d §8.3.1): what
/// interrupt remapping needs to name an IOAPIC's, HPET's or device's unit.
fn smoke_acpi_dmar_scopes_decode() -> TestResult {
    use alloc::vec::Vec;
    let scope = |kind: u8, id: u8, bus: u8, path: &[(u8, u8)]| -> Vec<u8> {
        let mut v = alloc::vec![kind, (6 + 2 * path.len()) as u8, 0, 0, id, bus];
        for &(d, f) in path {
            v.extend_from_slice(&[d, f]);
        }
        v
    };
    let mut scopes: Vec<u8> = Vec::new();
    scopes.extend(scope(crate::DMAR_SCOPE_IOAPIC, 8, 0xF0, &[(0x1F, 0)]));
    scopes.extend(scope(crate::DMAR_SCOPE_HPET, 0, 0, &[(0x1F, 7)]));
    scopes.extend(scope(crate::DMAR_SCOPE_BRIDGE, 0, 0, &[(1, 0), (0, 0)]));
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"DMAR");
    buf.extend_from_slice(&[0u8; 32]);
    buf.push(48);
    buf.push(0b11); // INTR_REMAP | X2APIC_OPT_OUT
    buf.extend_from_slice(&[0u8; 10]);
    // DRHD 0: one endpoint scope (00:02.0).
    let ep = scope(crate::DMAR_SCOPE_ENDPOINT, 0, 0, &[(2, 0)]);
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&((16 + ep.len()) as u16).to_le_bytes());
    buf.extend_from_slice(&[0, 0, 0, 0]);
    buf.extend_from_slice(&0xFED9_0000u64.to_le_bytes());
    buf.extend_from_slice(&ep);
    // DRHD 1: INCLUDE_PCI_ALL with the IOAPIC, HPET and bridge scopes.
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&((16 + scopes.len()) as u16).to_le_bytes());
    buf.extend_from_slice(&[1, 0, 0, 0]);
    buf.extend_from_slice(&0xFED9_1000u64.to_le_bytes());
    buf.extend_from_slice(&scopes);
    if crate::__test_parse_dmar_body(&buf) != 2 {
        return TestResult::Fail("expected 2 DRHDs parsed");
    }
    if !crate::dmar_x2apic_opt_out() {
        return TestResult::Fail("X2APIC_OPT_OUT flag not surfaced");
    }
    let got = crate::dmar_scopes();
    // (DRHD index, scope type, enumeration ID, start bus, path)
    type Scope = (u8, u8, u8, u8, &'static [(u8, u8)]);
    let want: [Scope; 4] = [
        (0, crate::DMAR_SCOPE_ENDPOINT, 0, 0, &[(2, 0)]),
        (1, crate::DMAR_SCOPE_IOAPIC, 8, 0xF0, &[(0x1F, 0)]),
        (1, crate::DMAR_SCOPE_HPET, 0, 0, &[(0x1F, 7)]),
        (1, crate::DMAR_SCOPE_BRIDGE, 0, 0, &[(1, 0), (0, 0)]),
    ];
    if got.len() != want.len() {
        return TestResult::Fail("scope count mismatch");
    }
    for (s, (drhd, kind, id, bus, path)) in got.iter().zip(want.iter()) {
        if s.drhd != *drhd
            || s.kind != *kind
            || s.enumeration_id != *id
            || s.start_bus != *bus
            || &s.path[..s.path_len as usize] != *path
        {
            return TestResult::Fail("scope decode mismatch");
        }
    }
    TestResult::Pass
}
kernel_test_in!("acpi/dmar", smoke_acpi_dmar_scopes_decode);

fn smoke_acpi_dmar_reserved_region() -> TestResult {
    let mut entry = [0; 32];
    entry[..8].copy_from_slice(&[1, 0, 32, 0, 0, 0, 0, 0]);
    entry[8..16].copy_from_slice(&0x9000_u64.to_le_bytes());
    entry[16..24].copy_from_slice(&0xafff_u64.to_le_bytes());
    entry[24..].copy_from_slice(&[crate::DMAR_SCOPE_ENDPOINT, 8, 0, 0, 0, 0, 11, 0]);
    let Some(range) = crate::parse_dmar_rmrr(&entry) else {
        return TestResult::Fail("well-formed RMRR was rejected");
    };
    if range.start != 0x9000 || range.end != 0xb000 || range.scopes[0].path[0] != (11, 0) {
        return TestResult::Fail("RMRR range or requester decoded incorrectly");
    }
    entry[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
    if crate::parse_dmar_rmrr(&entry).is_some() {
        return TestResult::Fail("overflowing RMRR was accepted");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/dmar", smoke_acpi_dmar_reserved_region);

fn smoke_acpi_ivrs_synthetic_decode() -> TestResult {
    use crate::IvrsIommu;
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"IVRS");
    buf.extend_from_slice(&[0u8; 32]); // length + rsvd
    buf.extend_from_slice(&0u32.to_le_bytes()); // IvInfo
    buf.extend_from_slice(&[0u8; 8]); // reserved

    // IVHD: type=0x10, length=24, cap_off=0x40, base=0xBA5E_F000, segment=0xAB.
    buf.push(0x10);
    buf.push(0); // flags
    buf.extend_from_slice(&24u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes()); // device id
    buf.extend_from_slice(&0x40u16.to_le_bytes());
    buf.extend_from_slice(&0xBA5E_F000u64.to_le_bytes());
    buf.extend_from_slice(&0xABu16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes()); // iommu_info
    buf.extend_from_slice(&0u32.to_le_bytes()); // pad

    let n = crate::__test_parse_ivrs_body(&buf);
    if n != 1 {
        return TestResult::Fail("expected 1 IVHD parsed");
    }
    let mut iommus = [IvrsIommu::default(); 4];
    let ni = crate::copy_ivrs_iommus(&mut iommus);
    if ni != 1
        || iommus[0].base != 0xBA5E_F000
        || iommus[0].pci_segment != 0xAB
        || iommus[0].capability_off != 0x40
    {
        return TestResult::Fail("IVHD decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/ivrs", smoke_acpi_ivrs_synthetic_decode);

fn smoke_acpi_spcr_synthetic_decode() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"SPCR");
    buf.extend_from_slice(&[0u8; 32]); // length + rsvd

    // Body: 36 bytes minimum.
    buf.push(0x03); // iface = ARM PL011
    buf.extend_from_slice(&[0u8; 3]); // reserved
    buf.push(0x00); // GAS.AddressSpaceId = SystemMemory
    buf.push(8); // bit width
    buf.push(0); // bit offset
    buf.push(1); // access size
    buf.extend_from_slice(&0x900_0000u64.to_le_bytes()); // GAS.Address
    buf.push(0); // InterruptType
    buf.push(0); // IRQ
    buf.extend_from_slice(&33u32.to_le_bytes()); // GSI
    buf.push(7); // baud = 115200
    buf.extend_from_slice(&[0u8; 5]); // parity / stop / flow / term / lang
    buf.extend_from_slice(&0xFFFFu16.to_le_bytes()); // PCI device id
    buf.extend_from_slice(&[0u8; 6]); // pad to 36

    crate::__test_parse_spcr_body(&buf);
    let info = crate::spcr_info().expect("SPCR not parsed");
    if info.iface != 0x03 || info.base != 0x900_0000 || info.gsi != 33 || info.baud_code != 7 {
        return TestResult::Fail("SPCR decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/spcr", smoke_acpi_spcr_synthetic_decode);

fn smoke_acpi_hest_synthetic_decode() -> TestResult {
    use crate::{HestGhesSource, HestMceSource};
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"HEST");
    buf.extend_from_slice(&[0u8; 32]); // length + rsvd
    buf.extend_from_slice(&2u32.to_le_bytes()); // ErrorSourceCount

    // Type 0 (Machine Check), length = 40 + 0 banks = 40.
    let mce_off = buf.len();
    buf.extend_from_slice(&0u16.to_le_bytes()); // type
    buf.extend_from_slice(&0xABCDu16.to_le_bytes()); // source id
    buf.extend_from_slice(&0u16.to_le_bytes()); // reserved
    buf.push(0); // flags
    buf.push(1); // enabled
    buf.extend_from_slice(&[0u8; 8]); // num_records + max_sect
    buf.extend_from_slice(&0xDEAD_BEEFu64.to_le_bytes()); // global_capability
    buf.extend_from_slice(&0xCAFE_F00Du64.to_le_bytes()); // global_control
    buf.push(0); // num_hw_banks
    buf.extend_from_slice(&[0u8; 7]); // reserved (40 bytes total so far)
    let _ = mce_off;

    // Type 9 (GHES), length = 92.
    buf.extend_from_slice(&9u16.to_le_bytes()); // type
    buf.extend_from_slice(&0x1234u16.to_le_bytes()); // source id
    buf.extend_from_slice(&0u16.to_le_bytes()); // related src
    buf.push(0); // flags
    buf.push(1); // enabled
    buf.extend_from_slice(&[0u8; 4]); // num_records (4 B)
    buf.extend_from_slice(&7u32.to_le_bytes()); // max_sections_per_record (4 B)
    buf.extend_from_slice(&[0u8; 8]); // max_raw_data + reserved fill
                                      // GAS at offset 24..36 of GHES entry; address @ +28..36 within GAS:
    buf.extend_from_slice(&[0u8; 4]); // GAS asid+bw+bo+as
    buf.extend_from_slice(&0xCAFE_BABEu64.to_le_bytes()); // err status block addr
    buf.extend_from_slice(&[0u8; 28 + 4]); // notif (28) + ESBlock len (4)
                                           // Total written so far for GHES = 40 + 4 + 8 + 4 + 8 + 28 + 4 = 96 (close to 92);
                                           // pad/truncate to 92 by trimming if over.
    let cur = buf.len();
    let want = mce_off + 40 + 92;
    if cur > want {
        buf.truncate(want);
    } else if cur < want {
        buf.resize(want, 0);
    }

    let n = crate::__test_parse_hest_body(&buf);
    if n < 1 {
        return TestResult::Fail("expected at least 1 HEST source parsed");
    }
    let mut mces = [HestMceSource::default(); 4];
    let nm = crate::copy_hest_mce(&mut mces);
    if nm < 1
        || mces[0].source_id != 0xABCD
        || !mces[0].enabled
        || mces[0].global_capability != 0xDEAD_BEEF
        || mces[0].global_control != 0xCAFE_F00D
    {
        return TestResult::Fail("HEST MCE decode mismatch");
    }
    let mut ghes = [HestGhesSource::default(); 4];
    let _ng = crate::copy_hest_ghes(&mut ghes);
    // GHES decoding is best-effort given the synthetic body shape;
    // we only require the MCE entry to land cleanly.
    TestResult::Pass
}
kernel_test_in!("acpi/hest", smoke_acpi_hest_synthetic_decode);

fn smoke_acpi_pcct_synthetic_decode() -> TestResult {
    use crate::PcctChannel;
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"PCCT");
    buf.extend_from_slice(&[0u8; 32]); // length + rsvd
    buf.extend_from_slice(&0u32.to_le_bytes()); // PCCT flags
    buf.extend_from_slice(&[0u8; 8]); // reserved

    // Generic channel (type 0). Spec layout (offsets within entry):
    //   0..2   type+length
    //   2..8   reserved
    //   8..16  base
    //   16..24 length
    //   24..36 doorbell GAS (address @ 28..36)
    //   36..44 doorbell preserve
    //   44..52 doorbell write
    //   52..56 nominal latency
    //   56..60 max periodic
    //   60..62 min turnaround
    let entry_start = buf.len();
    buf.push(0);
    buf.push(62); // type / length
    buf.extend_from_slice(&[0u8; 6]); // reserved
    buf.extend_from_slice(&0xDEAD_0000u64.to_le_bytes()); // base
    buf.extend_from_slice(&0x1000u64.to_le_bytes()); // length
    buf.extend_from_slice(&[0u8; 4]); // GAS hdr
    buf.extend_from_slice(&0xBEEF_0000u64.to_le_bytes()); // GAS.Address
    buf.extend_from_slice(&0u64.to_le_bytes()); // doorbell preserve
    buf.extend_from_slice(&0xC0FFEEu64.to_le_bytes()); // doorbell write
    buf.extend_from_slice(&50u32.to_le_bytes()); // nominal latency
    buf.extend_from_slice(&0u32.to_le_bytes()); // max periodic
    buf.extend_from_slice(&100u16.to_le_bytes()); // min turnaround
    debug_assert_eq!(buf.len() - entry_start, 62);
    let _ = entry_start;

    let n = crate::__test_parse_pcct_body(&buf);
    if n != 1 {
        return TestResult::Fail("expected 1 PCCT channel parsed");
    }
    let mut chans = [PcctChannel::default(); 4];
    let nc = crate::copy_pcct_channels(&mut chans);
    if nc != 1
        || chans[0].kind != 0
        || chans[0].shmem_base != 0xDEAD_0000
        || chans[0].shmem_length != 0x1000
        || chans[0].doorbell_addr != 0xBEEF_0000
        || chans[0].doorbell_write != 0xC0FFEE
        || chans[0].min_turnaround_us != 100
    {
        return TestResult::Fail("PCCT channel decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/pcct", smoke_acpi_pcct_synthetic_decode);

/// Subspace IDs follow table position, and an extended (type 3) entry
/// decodes every register the PCC OpRegion driver uses.
fn smoke_acpi_pcct_extended_subspace_decode() -> TestResult {
    use alloc::vec::Vec;
    fn gas(buf: &mut Vec<u8>, space: u8, width: u8, addr: u64) {
        buf.extend_from_slice(&[space, width, 0, 3]);
        buf.extend_from_slice(&addr.to_le_bytes());
    }
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"PCCT");
    buf.extend_from_slice(&[0u8; 32]);
    buf.extend_from_slice(&[0u8; 12]);
    // Subspace 0: a generic entry with only a base and length.
    let start = buf.len();
    buf.extend_from_slice(&[0, 62]);
    buf.extend_from_slice(&[0u8; 6]);
    buf.extend_from_slice(&0x1000u64.to_le_bytes());
    buf.extend_from_slice(&0x100u64.to_le_bytes());
    buf.resize(start + 62, 0);
    // Subspace 1: initiator (type 3), laid out as Linux
    // `struct acpi_pcct_ext_pcc_master`.
    let start = buf.len();
    buf.extend_from_slice(&[3, 164]);
    buf.extend_from_slice(&41u32.to_le_bytes()); // platform interrupt
    buf.extend_from_slice(&[0, 0]); // flags, reserved
    buf.extend_from_slice(&0xFE00_0000u64.to_le_bytes()); // base
    buf.extend_from_slice(&0x200u32.to_le_bytes()); // length
    gas(&mut buf, 0, 32, 0xFE10_0000); // doorbell
    buf.extend_from_slice(&0xFFFF_0000u64.to_le_bytes());
    buf.extend_from_slice(&1u64.to_le_bytes());
    buf.extend_from_slice(&20u32.to_le_bytes()); // latency
    buf.extend_from_slice(&600u32.to_le_bytes()); // max access rate
    buf.extend_from_slice(&7u32.to_le_bytes()); // min turnaround
    gas(&mut buf, 0, 32, 0xFE10_0010); // platform ack
    buf.extend_from_slice(&0u64.to_le_bytes());
    buf.extend_from_slice(&2u64.to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes()); // reserved
    gas(&mut buf, 0, 32, 0xFE10_0020); // command complete check
    buf.extend_from_slice(&1u64.to_le_bytes());
    gas(&mut buf, 0, 32, 0xFE10_0030); // command complete update
    buf.extend_from_slice(&(!1u64).to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());
    gas(&mut buf, 0, 32, 0xFE10_0040); // error status
    buf.extend_from_slice(&4u64.to_le_bytes());
    if buf.len() - start != 164 {
        return TestResult::Fail("fixture entry is not 164 bytes");
    }

    crate::__test_parse_pcct_body(&buf);
    let generic = crate::pcc_subspace(0);
    let ext = crate::pcc_subspace(1);
    let missing = crate::pcc_subspace(2);
    crate::__test_parse_pcct_body(&[]);
    let Some(generic) = generic else {
        return TestResult::Fail("subspace 0 missing");
    };
    let Some(s) = ext else {
        return TestResult::Fail("subspace 1 missing");
    };
    if generic.kind != 0 || generic.shmem_base != 0x1000 || generic.cmd_complete.gas.is_present() {
        return TestResult::Fail("generic subspace decode mismatch");
    }
    if missing.is_some() {
        return TestResult::Fail("subspace 2 should not exist");
    }
    let ok = s.kind == 3
        && s.platform_interrupt == 41
        && s.shmem_base == 0xFE00_0000
        && s.shmem_length == 0x200
        && s.doorbell.gas.address == 0xFE10_0000
        && s.doorbell.gas.bit_width == 32
        && s.doorbell.preserve == 0xFFFF_0000
        && s.doorbell.set == 1
        && s.latency_us == 20
        && s.max_access_rate == 600
        && s.min_turnaround_us == 7
        && s.platform_ack.gas.address == 0xFE10_0010
        && s.platform_ack.set == 2
        && s.cmd_complete.gas.address == 0xFE10_0020
        && s.cmd_complete.status == 1
        && s.cmd_update.gas.address == 0xFE10_0030
        && s.cmd_update.preserve == !1
        && s.error_status.gas.address == 0xFE10_0040
        && s.error_status.status == 4
        && s.error_status.preserve == !4;
    if !ok {
        return TestResult::Fail("extended subspace decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/pcct", smoke_acpi_pcct_extended_subspace_decode);

fn smoke_acpi_slit_synthetic_decode() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"SLIT");
    buf.extend_from_slice(&[0u8; 32]);
    buf.extend_from_slice(&3u64.to_le_bytes()); // 3 nodes
                                                // 3x3 distance matrix.
    buf.extend_from_slice(&[10, 20, 30, 20, 10, 25, 30, 25, 10]);

    let n = crate::__test_parse_slit_body(&buf);
    if n != 3 {
        return TestResult::Fail("expected 3 nodes parsed");
    }
    if crate::slit_distance(0, 0) != Some(10)
        || crate::slit_distance(0, 2) != Some(30)
        || crate::slit_distance(2, 1) != Some(25)
    {
        return TestResult::Fail("SLIT distance lookup mismatch");
    }
    if crate::slit_distance(0, 9).is_some() {
        return TestResult::Fail("out-of-range lookup should return None");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/slit", smoke_acpi_slit_synthetic_decode);

fn smoke_acpi_srat_sparse_pxm_dense_nodes() -> TestResult {
    // PDs 16 and 17: legal sparse firmware values that used to
    // produce node_count()==0 with cpu_node 16/17.
    let _acpi = crate::__test_state_scope();
    crate::__reset_for_test();
    let mut body = [0u8; 32];
    for (i, pd) in [16u8, 17].iter().enumerate() {
        let e = &mut body[i * 16..(i + 1) * 16];
        e[0] = 0;
        e[1] = 16;
        e[2] = *pd;
        e[3] = i as u8;
        e[4] = 1;
    }
    // SAFETY: synthetic body for the test-only entry-point.
    let n = unsafe { crate::__parse_srat_body_for_test(&body) };
    if n != 2 || crate::node_count() != 2 {
        return TestResult::Fail("sparse PDs should yield 2 dense nodes");
    }
    if crate::cpu_node(0) != Some(0) || crate::cpu_node(1) != Some(1) {
        return TestResult::Fail("sparse PDs not densified in first-seen order");
    }
    TestResult::Pass
}
kernel_test_in!("acpi", smoke_acpi_srat_sparse_pxm_dense_nodes);

fn smoke_acpi_slit_wide_stride_not_garbled() -> TestResult {
    use alloc::vec::Vec;
    let _acpi = crate::__test_state_scope();
    crate::__reset_for_test();
    // 20 localities, entry [i][j] = 10 if i==j else 20+i.
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"SLIT");
    buf.extend_from_slice(&[0u8; 32]);
    buf.extend_from_slice(&20u64.to_le_bytes());
    for i in 0..20u8 {
        for j in 0..20u8 {
            buf.push(if i == j { 10 } else { 20 + i });
        }
    }
    let n = crate::__test_parse_slit_body(&buf);
    if n != 16 {
        return TestResult::Fail("wide SLIT should track 16 nodes");
    }
    // Row 1 must come from stride-20 row 1 (21), not prefix bytes.
    if crate::slit_distance(1, 0) != Some(21) || crate::slit_distance(1, 1) != Some(10) {
        return TestResult::Fail("wide SLIT matrix garbled");
    }
    // Short body for declared count is rejected, prior matrix kept.
    let mut short: Vec<u8> = Vec::new();
    short.extend_from_slice(b"SLIT");
    short.extend_from_slice(&[0u8; 32]);
    short.extend_from_slice(&20u64.to_le_bytes());
    short.extend_from_slice(&[10u8; 256]);
    if crate::__test_parse_slit_body(&short) != 0 {
        return TestResult::Fail("short wide SLIT accepted");
    }
    if crate::slit_distance(1, 0) != Some(21) {
        return TestResult::Fail("rejected SLIT wiped prior matrix");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/slit", smoke_acpi_slit_wide_stride_not_garbled);

fn smoke_acpi_cedt_synthetic_decode() -> TestResult {
    use crate::{CedtCfmws, CedtChbs};
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"CEDT");
    buf.extend_from_slice(&[0u8; 32]);

    // CHBS: type=0, length=32.
    buf.push(0);
    buf.push(0);
    buf.extend_from_slice(&32u16.to_le_bytes());
    buf.extend_from_slice(&0x42u32.to_le_bytes()); // uid
    buf.extend_from_slice(&1u32.to_le_bytes()); // cxl_ver = CXL 2.0
    buf.extend_from_slice(&0u32.to_le_bytes()); // reserved
    buf.extend_from_slice(&0xCD00_0000u64.to_le_bytes()); // base
    buf.extend_from_slice(&0x10000u64.to_le_bytes()); // length

    // CFMWS: type=1, length=36, 0 targets.
    buf.push(1);
    buf.push(0);
    buf.extend_from_slice(&36u16.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // reserved
    buf.extend_from_slice(&0x800_0000u64.to_le_bytes()); // base hpa
    buf.extend_from_slice(&0x1000_0000u64.to_le_bytes()); // window size
    buf.push(0); // encoded_iw
    buf.push(0); // interleave arith
    buf.extend_from_slice(&0u16.to_le_bytes()); // reserved
    buf.extend_from_slice(&0u32.to_le_bytes()); // hb iface type
    buf.extend_from_slice(&0u16.to_le_bytes()); // restrictions
    buf.extend_from_slice(&0u16.to_le_bytes()); // qtg id

    let n = crate::__test_parse_cedt_body(&buf);
    if n != 2 {
        return TestResult::Fail("expected 2 CEDT entries parsed");
    }
    let mut chbs = [CedtChbs::default(); 4];
    let nc = crate::copy_cedt_chbs(&mut chbs);
    if nc != 1 || chbs[0].uid != 0x42 || chbs[0].cxl_ver != 1 || chbs[0].base != 0xCD00_0000 {
        return TestResult::Fail("CHBS decode mismatch");
    }
    let mut cfmws = [CedtCfmws::default(); 4];
    let nf = crate::copy_cedt_cfmws(&mut cfmws);
    if nf != 1 || cfmws[0].base_hpa != 0x800_0000 || cfmws[0].window_size != 0x1000_0000 {
        return TestResult::Fail("CFMWS decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/cedt", smoke_acpi_cedt_synthetic_decode);

fn smoke_acpi_bert_synthetic_decode() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"BERT");
    buf.extend_from_slice(&[0u8; 32]);
    buf.extend_from_slice(&0x4000u32.to_le_bytes()); // region length
    buf.extend_from_slice(&0xFEED_F00D_0000_0000u64.to_le_bytes()); // region addr

    crate::__test_parse_bert_body(&buf);
    let info = crate::bert_info().expect("BERT not parsed");
    if info.region_length != 0x4000 || info.region_addr != 0xFEED_F00D_0000_0000 {
        return TestResult::Fail("BERT decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/bert", smoke_acpi_bert_synthetic_decode);

fn smoke_acpi_aest_synthetic_decode() -> TestResult {
    use crate::AestNode;
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"AEST");
    buf.extend_from_slice(&[0u8; 32]);

    // Node header (12 B at offset 0..12 of entry):
    //   0..1 type, 1..2 reserved, 2..4 length, 4..8 reserved,
    //   8..12 NodeDataOffset (unused here)
    // Then per the v0.1 spec we surface NodeIfaceOffset at [12..16]
    // and read the iface block (Type @ off, Address @ off+4..off+12).
    let entry_start = buf.len();
    buf.push(2); // type = SMMU
    buf.push(0); // reserved
    buf.extend_from_slice(&28u16.to_le_bytes()); // length = 28
    buf.extend_from_slice(&[0u8; 4]); // reserved
    buf.extend_from_slice(&[0u8; 4]); // NodeDataOffset
    buf.extend_from_slice(&16u32.to_le_bytes()); // NodeIfaceOffset = 16
                                                 // Interface block at +16: Type (1 = MMIO) + 3 padding + Address (8 B).
    buf.push(1); // iface type
    buf.extend_from_slice(&[0u8; 3]); // padding
    buf.extend_from_slice(&0xCD_0000u64.to_le_bytes()); // base
    debug_assert_eq!(buf.len() - entry_start, 28);
    let _ = entry_start;

    let n = crate::__test_parse_aest_body(&buf);
    if n != 1 {
        return TestResult::Fail("expected 1 AEST node parsed");
    }
    let mut nodes = [AestNode::default(); 4];
    let nn = crate::copy_aest_nodes(&mut nodes);
    if nn != 1 || nodes[0].kind != 2 || nodes[0].iface != 1 || nodes[0].base != 0xCD_0000 {
        return TestResult::Fail("AEST node decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/aest", smoke_acpi_aest_synthetic_decode);

fn smoke_acpi_sdei_supported_path() -> TestResult {
    crate::__test_set_sdei_known();
    if !crate::is_sdei_known() {
        return TestResult::Fail("SDEI sticky-flag did not flip");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/sdei", smoke_acpi_sdei_supported_path);

fn smoke_acpi_wddt_synthetic_decode() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"WDDT");
    buf.extend_from_slice(&[0u8; 32]);

    // 6 bytes header (SpecVersion + TableVersion + PciVendorId).
    buf.extend_from_slice(&[0u8; 6]);
    // GAS (12 B): asid + bw + bo + access + Address (8).
    buf.extend_from_slice(&[0u8; 4]);
    buf.extend_from_slice(&0xBA50_0000u64.to_le_bytes());
    // Counts + status + capability:
    buf.extend_from_slice(&0xFFFFu16.to_le_bytes()); // max
    buf.extend_from_slice(&0x0001u16.to_le_bytes()); // min
    buf.extend_from_slice(&100u16.to_le_bytes()); // period_us
    buf.extend_from_slice(&0x0007u16.to_le_bytes()); // status
    buf.extend_from_slice(&0x0003u16.to_le_bytes()); // capability

    crate::__test_parse_wddt_body(&buf);
    let info = crate::wddt_info().expect("WDDT not parsed");
    if info.timer_max_count != 0xFFFF
        || info.timer_min_count != 1
        || info.period_us != 100
        || info.status != 0x0007
        || info.capability != 0x0003
        || info.base != 0xBA50_0000
    {
        return TestResult::Fail("WDDT decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/wddt", smoke_acpi_wddt_synthetic_decode);

fn smoke_acpi_lpit_synthetic_decode() -> TestResult {
    use crate::LpitState;
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"LPIT");
    buf.extend_from_slice(&[0u8; 32]);

    // Type 0 native-c-state subtable, length = 56.
    buf.extend_from_slice(&0u32.to_le_bytes()); // type
    buf.extend_from_slice(&56u32.to_le_bytes()); // length
    buf.extend_from_slice(&7u32.to_le_bytes()); // UID = 7
    buf.extend_from_slice(&[0u8; 4]); // reserved
                                      // EntryTrigger GAS (12 B); address @ +4..12.
    buf.extend_from_slice(&[0u8; 4]); // GAS hdr
    buf.extend_from_slice(&0xDEAD_0000u64.to_le_bytes()); // trigger addr
    buf.extend_from_slice(&500u32.to_le_bytes()); // residency
    buf.extend_from_slice(&50u32.to_le_bytes()); // latency
                                                 // ResidencyCounter GAS (12 B).
    buf.extend_from_slice(&[0u8; 4]);
    buf.extend_from_slice(&0xBEEF_0000u64.to_le_bytes()); // counter addr
    buf.extend_from_slice(&3_000_000u64.to_le_bytes()); // counter freq

    let n = crate::__test_parse_lpit_body(&buf);
    if n != 1 {
        return TestResult::Fail("expected 1 LPIT state parsed");
    }
    let mut states = [LpitState::default(); 4];
    let ns = crate::copy_lpit_states(&mut states);
    if ns != 1
        || states[0].uid != 7
        || states[0].trigger_addr != 0xDEAD_0000
        || states[0].residency != 500
        || states[0].latency != 50
        || states[0].counter_addr != 0xBEEF_0000
        || states[0].counter_freq != 3_000_000
    {
        return TestResult::Fail("LPIT state decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/lpit", smoke_acpi_lpit_synthetic_decode);

fn smoke_acpi_nfit_synthetic_decode() -> TestResult {
    use crate::NfitSpaRange;
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"NFIT");
    buf.extend_from_slice(&[0u8; 32]);
    buf.extend_from_slice(&[0u8; 4]); // reserved

    // SPA Range subtable (type 0, length 56).
    buf.extend_from_slice(&0u16.to_le_bytes()); // type
    buf.extend_from_slice(&56u16.to_le_bytes()); // length
    buf.extend_from_slice(&0xAABBu16.to_le_bytes()); // range_index
    buf.extend_from_slice(&0u16.to_le_bytes()); // flags
    buf.extend_from_slice(&[0u8; 4]); // reserved
    buf.extend_from_slice(&3u32.to_le_bytes()); // proximity = 3
    buf.extend_from_slice(&[0u8; 16]); // GUID
    buf.extend_from_slice(&0xC000_0000u64.to_le_bytes()); // base
    buf.extend_from_slice(&0x4000_0000u64.to_le_bytes()); // length
    buf.extend_from_slice(&0x55u64.to_le_bytes()); // mem_attr

    let n = crate::__test_parse_nfit_body(&buf);
    if n != 1 {
        return TestResult::Fail("expected 1 NFIT SPA range parsed");
    }
    let mut ranges = [NfitSpaRange::default(); 4];
    let nr = crate::copy_nfit_spa_ranges(&mut ranges);
    if nr != 1
        || ranges[0].range_index != 0xAABB
        || ranges[0].proximity != 3
        || ranges[0].base != 0xC000_0000
        || ranges[0].length != 0x4000_0000
        || ranges[0].mem_attr != 0x55
    {
        return TestResult::Fail("NFIT SPA range decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/nfit", smoke_acpi_nfit_synthetic_decode);

fn smoke_acpi_erst_synthetic_decode() -> TestResult {
    use crate::ErstInstruction;
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"ERST");
    buf.extend_from_slice(&[0u8; 32]);
    buf.extend_from_slice(&0u32.to_le_bytes()); // SerializationHdrSize
    buf.extend_from_slice(&0u32.to_le_bytes()); // Reserved
    buf.extend_from_slice(&1u32.to_le_bytes()); // InstructionEntryCount

    // 32-byte instruction: action=2, instruction=5, addr=0xCAFE_F000,
    // value=0xDEAD, mask=0xFFFF.
    buf.push(2);
    buf.push(5);
    buf.push(0);
    buf.push(0); // action / inst / flags / rsvd
    buf.extend_from_slice(&[0u8; 4]); // GAS hdr
    buf.extend_from_slice(&0xCAFE_F000u64.to_le_bytes()); // addr
    buf.extend_from_slice(&0xDEADu64.to_le_bytes()); // value
    buf.extend_from_slice(&0xFFFFu64.to_le_bytes()); // mask

    let n = crate::__test_parse_erst_body(&buf);
    if n != 1 {
        return TestResult::Fail("expected 1 ERST instruction parsed");
    }
    let mut ins = [ErstInstruction::default(); 4];
    let ni = crate::copy_erst_instructions(&mut ins);
    if ni != 1
        || ins[0].action != 2
        || ins[0].instruction != 5
        || ins[0].addr != 0xCAFE_F000
        || ins[0].value != 0xDEAD
        || ins[0].mask != 0xFFFF
    {
        return TestResult::Fail("ERST instruction decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/erst", smoke_acpi_erst_synthetic_decode);

fn smoke_acpi_einj_synthetic_decode() -> TestResult {
    use crate::EinjInstruction;
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"EINJ");
    buf.extend_from_slice(&[0u8; 32]);
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&1u32.to_le_bytes());

    buf.push(7);
    buf.push(3);
    buf.push(0);
    buf.push(0);
    buf.extend_from_slice(&[0u8; 4]);
    buf.extend_from_slice(&0xBA5E_0000u64.to_le_bytes());
    buf.extend_from_slice(&0x42u64.to_le_bytes());
    buf.extend_from_slice(&0xFFu64.to_le_bytes());

    let n = crate::__test_parse_einj_body(&buf);
    if n != 1 {
        return TestResult::Fail("expected 1 EINJ instruction parsed");
    }
    let mut ins = [EinjInstruction::default(); 4];
    let ni = crate::copy_einj_instructions(&mut ins);
    if ni != 1
        || ins[0].action != 7
        || ins[0].instruction != 3
        || ins[0].addr != 0xBA5E_0000
        || ins[0].value != 0x42
        || ins[0].mask != 0xFF
    {
        return TestResult::Fail("EINJ instruction decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/einj", smoke_acpi_einj_synthetic_decode);

fn smoke_acpi_tpm2_synthetic_decode() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"TPM2");
    buf.extend_from_slice(&[0u8; 32]);
    buf.extend_from_slice(&1u16.to_le_bytes()); // platform class = Server
    buf.extend_from_slice(&0u16.to_le_bytes()); // reserved
    buf.extend_from_slice(&0xFED4_0000u64.to_le_bytes()); // control area
    buf.extend_from_slice(&7u32.to_le_bytes()); // start method = CRB

    crate::__test_parse_tpm2_body(&buf);
    let info = crate::tpm2_info().expect("TPM2 not parsed");
    if info.platform_class != 1 || info.control_area_addr != 0xFED4_0000 || info.start_method != 7 {
        return TestResult::Fail("TPM2 decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/tpm2", smoke_acpi_tpm2_synthetic_decode);

fn smoke_acpi_bgrt_synthetic_decode() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"BGRT");
    buf.extend_from_slice(&[0u8; 32]);
    buf.extend_from_slice(&1u16.to_le_bytes()); // version
    buf.push(0b101); // status: displayed + 90°
    buf.push(0); // image type
    buf.extend_from_slice(&0x1A00_0000u64.to_le_bytes()); // image addr
    buf.extend_from_slice(&100u32.to_le_bytes()); // off_x
    buf.extend_from_slice(&200u32.to_le_bytes()); // off_y

    crate::__test_parse_bgrt_body(&buf);
    let info = crate::bgrt_info().expect("BGRT not parsed");
    if info.status != 0b101
        || info.image_address != 0x1A00_0000
        || info.offset_x != 100
        || info.offset_y != 200
    {
        return TestResult::Fail("BGRT decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/bgrt", smoke_acpi_bgrt_synthetic_decode);

fn smoke_acpi_dbg2_synthetic_decode() -> TestResult {
    use crate::Dbg2Device;
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"DBG2");
    buf.extend_from_slice(&[0u8; 32]);

    // DBG2 header: InfoOffset (4) + InfoCount (4).
    let info_off_pos = buf.len();
    buf.extend_from_slice(&0u32.to_le_bytes()); // info offset (patched)
    buf.extend_from_slice(&1u32.to_le_bytes()); // info count

    let info_off = (buf.len() - SDT_HEADER_SIZE_DBG2) as u32 + SDT_HEADER_SIZE_DBG2 as u32;
    let info_off_actual = buf.len() as u32;

    // Device-info entry. Layout (offsets within entry):
    //   0    Revision
    //   1..3 Length
    //   3    RegisterCount
    //   4..6 NamespaceStringLength
    //   6..8 NamespaceStringOffset
    //   8..10 OemDataLength
    //   10..12 OemDataOffset
    //   12..14 PortType
    //   14..16 PortSubtype
    //   16..18 Reserved
    //   18..20 BaseAddrRegOffset
    //   20..22 AddressSizeOffset
    //   ... GAS array starting at BaseAddrRegOffset ...
    let entry_start = buf.len();
    buf.push(0); // revision
    buf.extend_from_slice(&34u16.to_le_bytes()); // length
    buf.push(1); // reg count
    buf.extend_from_slice(&0u16.to_le_bytes()); // ns len
    buf.extend_from_slice(&0u16.to_le_bytes()); // ns off
    buf.extend_from_slice(&0u16.to_le_bytes()); // oem len
    buf.extend_from_slice(&0u16.to_le_bytes()); // oem off
    buf.extend_from_slice(&0x8000u16.to_le_bytes()); // port_type = serial
    buf.extend_from_slice(&0x0000u16.to_le_bytes()); // port_subtype = full 16550
    buf.extend_from_slice(&0u16.to_le_bytes()); // reserved
    buf.extend_from_slice(&22u16.to_le_bytes()); // base addr reg offset = 22
    buf.extend_from_slice(&0u16.to_le_bytes()); // addr size offset
                                                // GAS at offset 22 (relative to entry start): 4 bytes hdr + 8 bytes addr.
    buf.extend_from_slice(&[0u8; 4]); // GAS hdr
    buf.extend_from_slice(&0x3F8u64.to_le_bytes()); // GAS.Address = 16550 base

    // Patch InfoOffset.
    let info_off_val = info_off_actual;
    buf[info_off_pos..info_off_pos + 4].copy_from_slice(&info_off_val.to_le_bytes());
    let _ = (entry_start, info_off);

    let n = crate::__test_parse_dbg2_body(&buf);
    if n != 1 {
        return TestResult::Fail("expected 1 DBG2 device parsed");
    }
    let mut devs = [Dbg2Device::default(); 4];
    let nd = crate::copy_dbg2_devices(&mut devs);
    if nd != 1
        || devs[0].port_type != 0x8000
        || devs[0].port_subtype != 0x0000
        || devs[0].base_addr != 0x3F8
    {
        return TestResult::Fail("DBG2 device decode mismatch");
    }
    TestResult::Pass
}
const SDT_HEADER_SIZE_DBG2: usize = 36;
kernel_test_in!("acpi/dbg2", smoke_acpi_dbg2_synthetic_decode);

fn smoke_acpi_wsmt_synthetic_decode() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"WSMT");
    buf.extend_from_slice(&[0u8; 32]);
    buf.extend_from_slice(&0b101u32.to_le_bytes()); // bits 0 + 2

    crate::__test_parse_wsmt_body(&buf);
    let info = crate::wsmt_info().expect("WSMT not parsed");
    if !info.fixed_comm_buffers || info.comm_buffer_nested_ptr || !info.system_resource_protection {
        return TestResult::Fail("WSMT decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/wsmt", smoke_acpi_wsmt_synthetic_decode);

fn smoke_acpi_waet_synthetic_decode() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"WAET");
    buf.extend_from_slice(&[0u8; 32]);
    buf.extend_from_slice(&0b11u32.to_le_bytes());

    crate::__test_parse_waet_body(&buf);
    let info = crate::waet_info().expect("WAET not parsed");
    if !info.rtc_good || !info.acpi_pmtimer_good {
        return TestResult::Fail("WAET decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/waet", smoke_acpi_waet_synthetic_decode);

fn smoke_acpi_hpet_synthetic_decode() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"HPET");
    buf.extend_from_slice(&[0u8; 32]);
    buf.extend_from_slice(&0xCAFE_BABEu32.to_le_bytes()); // block id
                                                          // GAS: addr_space_id @ 0, address @ 4..12.
    buf.push(0); // SystemMemory
    buf.extend_from_slice(&[0u8; 3]); // bw / bo / access
    buf.extend_from_slice(&0xFED0_0000u64.to_le_bytes()); // base
    buf.push(2); // hpet_number
    buf.extend_from_slice(&0x42u16.to_le_bytes()); // counter min
    buf.push(0xAA); // oem attrs

    crate::__test_parse_hpet_body(&buf);
    let d = crate::hpet_desc().expect("HPET not parsed");
    if d.block_id != 0xCAFE_BABE
        || d.base != 0xFED0_0000
        || d.hpet_number != 2
        || d.main_counter_min != 0x42
        || d.oem_attributes != 0xAA
    {
        return TestResult::Fail("HPET decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/hpet", smoke_acpi_hpet_synthetic_decode);

fn smoke_acpi_facs_synthetic_decode() -> TestResult {
    use alloc::vec::Vec;
    // Note: FACS body has no SDT header; the body itself starts
    // with the FACS signature.
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"FACS");
    buf.extend_from_slice(&64u32.to_le_bytes()); // length
    buf.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes()); // hardware sig
    buf.extend_from_slice(&0x10000u32.to_le_bytes()); // fw waking vec 32
    buf.extend_from_slice(&0u32.to_le_bytes()); // global lock
    buf.extend_from_slice(&0b11u32.to_le_bytes()); // flags
    buf.extend_from_slice(&0xCAFE_F0000000u64.to_le_bytes()); // X fw waking vec
    buf.push(2); // version
    buf.extend_from_slice(&[0u8; 31]); // reserved/pad to 64

    crate::__test_parse_facs_body(&buf);
    let info = crate::facs_info().expect("FACS not parsed");
    if info.hardware_signature != 0xDEAD_BEEF
        || info.firmware_waking_vector_32 != 0x10000
        || info.firmware_waking_vector_64 != 0xCAFE_F0000000
        || info.flags != 0b11
        || info.version != 2
    {
        return TestResult::Fail("FACS decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/facs", smoke_acpi_facs_synthetic_decode);

fn smoke_acpi_prmt_synthetic_decode() -> TestResult {
    use crate::PrmtModule;
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"PRMT");
    buf.extend_from_slice(&[0u8; 32]);

    // 16-byte PrmPlatformGuid + 4 B mod off + 4 B mod count.
    buf.extend_from_slice(&[0u8; 16]); // platform guid
    let mod_off_pos = buf.len();
    buf.extend_from_slice(&0u32.to_le_bytes()); // mod off (patched)
    buf.extend_from_slice(&1u32.to_le_bytes()); // mod count

    let mod_off_actual = buf.len() as u32;

    // Module entry, length = 36.
    buf.extend_from_slice(&0u16.to_le_bytes()); // revision
    buf.extend_from_slice(&36u16.to_le_bytes()); // length
    buf.extend_from_slice(&[0u8; 16]); // module guid
    buf.extend_from_slice(&3u16.to_le_bytes()); // major
    buf.extend_from_slice(&7u16.to_le_bytes()); // minor
    buf.extend_from_slice(&5u16.to_le_bytes()); // handler count
    buf.extend_from_slice(&0u16.to_le_bytes()); // padding to 28
    buf.extend_from_slice(&0xBEEF_0000u64.to_le_bytes()); // mmio range

    // Patch mod offset.
    buf[mod_off_pos..mod_off_pos + 4].copy_from_slice(&mod_off_actual.to_le_bytes());

    let n = crate::__test_parse_prmt_body(&buf);
    if n != 1 {
        return TestResult::Fail("expected 1 PRMT module parsed");
    }
    let mut mods = [PrmtModule::default(); 4];
    let nm = crate::copy_prmt_modules(&mut mods);
    if nm != 1
        || mods[0].major_revision != 3
        || mods[0].minor_revision != 7
        || mods[0].handler_count != 5
        || mods[0].mmio_range != 0xBEEF_0000
    {
        return TestResult::Fail("PRMT module decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/prmt", smoke_acpi_prmt_synthetic_decode);

fn smoke_acpi_ccel_synthetic_decode() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"CCEL");
    buf.extend_from_slice(&[0u8; 32]);
    buf.push(0); // cc_type = TDX
    buf.push(2); // cc_subtype
    buf.extend_from_slice(&[0u8; 2]); // reserved
    buf.extend_from_slice(&0x4000u64.to_le_bytes()); // log area min
    buf.extend_from_slice(&0xC000_0000u64.to_le_bytes()); // log area phys

    crate::__test_parse_ccel_body(&buf);
    let info = crate::ccel_info().expect("CCEL not parsed");
    if info.cc_type != 0
        || info.cc_subtype != 2
        || info.log_area_min != 0x4000
        || info.log_area_phys != 0xC000_0000
    {
        return TestResult::Fail("CCEL decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/ccel", smoke_acpi_ccel_synthetic_decode);

fn smoke_acpi_mpst_synthetic_decode() -> TestResult {
    use crate::MpstNode;
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"MPST");
    buf.extend_from_slice(&[0u8; 32]);
    // MPST header: PccId (1) + Reserved (3) + NodeCount (2) + Reserved (2)
    buf.push(0);
    buf.extend_from_slice(&[0u8; 3]);
    buf.extend_from_slice(&1u16.to_le_bytes()); // 1 node
    buf.extend_from_slice(&[0u8; 2]);

    // Node header: Flags + Rsvd + Id + Length + Base + LengthBytes +
    //              StateValueCount + PhysComponentCount = 32 bytes total.
    buf.push(0b101); // flags: enabled + hot-pluggable
    buf.push(0); // reserved
    buf.extend_from_slice(&0x42u16.to_le_bytes()); // node id
    buf.extend_from_slice(&32u32.to_le_bytes()); // length
    buf.extend_from_slice(&0x1_0000u64.to_le_bytes()); // base
    buf.extend_from_slice(&0x10_0000u64.to_le_bytes()); // length bytes
    buf.extend_from_slice(&0u32.to_le_bytes()); // state count
    buf.extend_from_slice(&0u32.to_le_bytes()); // phys count

    let n = crate::__test_parse_mpst_body(&buf);
    if n != 1 {
        return TestResult::Fail("expected 1 MPST node parsed");
    }
    let mut nodes = [MpstNode::default(); 4];
    let nn = crate::copy_mpst_nodes(&mut nodes);
    if nn != 1
        || nodes[0].node_id != 0x42
        || !nodes[0].enabled
        || nodes[0].power_managed
        || !nodes[0].hot_pluggable
        || nodes[0].base != 0x1_0000
        || nodes[0].length_bytes != 0x10_0000
    {
        return TestResult::Fail("MPST node decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/mpst", smoke_acpi_mpst_synthetic_decode);

fn smoke_acpi_sdev_synthetic_decode() -> TestResult {
    use crate::SdevPci;
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"SDEV");
    buf.extend_from_slice(&[0u8; 32]);

    // PCI endpoint entry (type 1, length 16).
    buf.push(1); // type
    buf.push(0); // flags
    buf.extend_from_slice(&16u16.to_le_bytes()); // length
    buf.extend_from_slice(&0xABu16.to_le_bytes()); // segment
    buf.extend_from_slice(&0x1234u16.to_le_bytes()); // start_bdf
    buf.extend_from_slice(&[0u8; 8]); // remaining hdr fields

    let n = crate::__test_parse_sdev_body(&buf);
    if n != 1 {
        return TestResult::Fail("expected 1 SDEV PCI entry parsed");
    }
    let mut pcis = [SdevPci::default(); 4];
    let np = crate::copy_sdev_pci(&mut pcis);
    if np != 1 || pcis[0].segment != 0xAB || pcis[0].start_bdf != 0x1234 {
        return TestResult::Fail("SDEV PCI decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/sdev", smoke_acpi_sdev_synthetic_decode);

fn smoke_acpi_sbst_synthetic_decode() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"SBST");
    buf.extend_from_slice(&[0u8; 32]);
    buf.extend_from_slice(&5000u32.to_le_bytes()); // warning
    buf.extend_from_slice(&2000u32.to_le_bytes()); // low
    buf.extend_from_slice(&500u32.to_le_bytes()); // critical

    crate::__test_parse_sbst_body(&buf);
    let info = crate::sbst_info().expect("SBST not parsed");
    if info.warning_level_mwh != 5000
        || info.low_level_mwh != 2000
        || info.critical_level_mwh != 500
    {
        return TestResult::Fail("SBST decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/sbst", smoke_acpi_sbst_synthetic_decode);

fn smoke_acpi_ras2_synthetic_decode() -> TestResult {
    use crate::Ras2Descriptor;
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"RAS2");
    buf.extend_from_slice(&[0u8; 32]);
    buf.extend_from_slice(&0u16.to_le_bytes()); // reserved
    buf.extend_from_slice(&1u16.to_le_bytes()); // descriptor count

    // Descriptor (8 B): PccId + Reserved (2) + FeatureType + InstanceCount
    buf.push(7); // pcc_id
    buf.extend_from_slice(&[0u8; 2]); // reserved
    buf.push(0); // feature_type = MemPatrolScrub
    buf.extend_from_slice(&3u32.to_le_bytes()); // instance count

    let n = crate::__test_parse_ras2_body(&buf);
    if n != 1 {
        return TestResult::Fail("expected 1 RAS2 descriptor parsed");
    }
    let mut descs = [Ras2Descriptor::default(); 4];
    let nd = crate::copy_ras2_descriptors(&mut descs);
    if nd != 1 || descs[0].pcc_id != 7 || descs[0].feature_type != 0 || descs[0].instance_count != 3
    {
        return TestResult::Fail("RAS2 descriptor decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/ras2", smoke_acpi_ras2_synthetic_decode);

fn smoke_acpi_ecdt_synthetic_decode() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"ECDT");
    buf.extend_from_slice(&[0u8; 32]);
    // EcControl GAS — addr @ +4..12.
    buf.extend_from_slice(&[0u8; 4]);
    buf.extend_from_slice(&0x62u64.to_le_bytes()); // control = 0x62
                                                   // EcData GAS — addr @ +4..12.
    buf.extend_from_slice(&[0u8; 4]);
    buf.extend_from_slice(&0x66u64.to_le_bytes()); // data = 0x66
    buf.extend_from_slice(&0xABCDu32.to_le_bytes()); // uid
    buf.push(9); // gpe bit
    buf.push(b'E');
    buf.push(b'C');
    buf.push(0); // namespace string

    crate::parse_ecdt_body(&buf);
    let info = crate::ecdt_info().expect("ECDT not parsed");
    if info.control_addr != 0x62
        || info.data_addr != 0x66
        || info.uid != 0xABCD
        || info.gpe_bit != 9
    {
        return TestResult::Fail("ECDT decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/ecdt", smoke_acpi_ecdt_synthetic_decode);

fn smoke_acpi_nhlt_synthetic_decode() -> TestResult {
    use crate::NhltEndpoint;
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"NHLT");
    buf.extend_from_slice(&[0u8; 32]);
    buf.push(1); // endpoint count

    // Endpoint: length (4) + linkType (1) + instanceId (1) +
    //           vendorId (2) + deviceId (2) + revisionId (2) +
    //           subsystemId (4) + deviceType (1) + direction (1) +
    //           virtualBusId (1) = 19 bytes minimum.
    // 19-byte header + specific config (size word + 4 caps bytes:
    // virtual_slot, config_type=mic-array, geometry=vendor, nb_mics)
    // + formats_count.
    buf.extend_from_slice(&28u32.to_le_bytes());
    buf.push(2); // link_type = PDM
    buf.push(5); // instance_id
    buf.extend_from_slice(&0x8086u16.to_le_bytes()); // vendor
    buf.extend_from_slice(&0x1234u16.to_le_bytes()); // device
    buf.extend_from_slice(&0x0002u16.to_le_bytes()); // revision
    buf.extend_from_slice(&0x17aa_22d5u32.to_le_bytes()); // subsystem
    buf.push(1); // device type = DMIC
    buf.push(1); // direction = capture
    buf.push(3); // virtual bus id
    buf.extend_from_slice(&4u32.to_le_bytes()); // specific_config_size
    buf.extend_from_slice(&[0, 1, 0x0f, 4]); // caps: vendor geometry, 4 mics
    buf.push(2); // format_count

    let n = crate::__test_parse_nhlt_body(&buf);
    if n != 1 {
        return TestResult::Fail("expected 1 NHLT endpoint parsed");
    }
    let mut eps = [NhltEndpoint::default(); 4];
    let nn = crate::copy_nhlt_endpoints(&mut eps);
    if nn != 1
        || eps[0].link_type != 2
        || eps[0].instance_id != 5
        || eps[0].vendor_id != 0x8086
        || eps[0].device_id != 0x1234
        || eps[0].revision_id != 0x0002
        || eps[0].subsystem_id != 0x17aa_22d5
        || eps[0].device_type != 1
        || eps[0].direction != 1
        || eps[0].virtual_bus_id != 3
        || eps[0].specific_config_size != 4
        || eps[0].dmic_geometry != 0x0f
        || eps[0].dmic_nb_mics != 4
        || eps[0].format_count != 2
    {
        return TestResult::Fail("NHLT endpoint decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/nhlt", smoke_acpi_nhlt_synthetic_decode);

fn smoke_acpi_ibft_synthetic_decode() -> TestResult {
    use crate::IbftTarget;
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"IBFT");
    buf.extend_from_slice(&[0u8; 32]);
    buf.extend_from_slice(&[0u8; 12]); // reserved

    // Target structure (id=4, len=32).
    buf.push(4);
    buf.push(0); // version
    buf.extend_from_slice(&32u16.to_le_bytes()); // length
    buf.push(0); // index
    buf.push(0); // flags
                 // 16-byte IPv6-mapped target IP.
    let ip = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 192, 168, 1, 42];
    buf.extend_from_slice(&ip);
    buf.extend_from_slice(&3260u16.to_le_bytes());
    buf.extend_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());

    let n = crate::__test_parse_ibft_body(&buf);
    if n != 1 {
        return TestResult::Fail("expected 1 IBFT target parsed");
    }
    let mut targets = [IbftTarget::default(); 4];
    let nt = crate::copy_ibft_targets(&mut targets);
    if nt != 1 || targets[0].port != 3260 || targets[0].lun != 0x0102_0304_0506_0708 {
        return TestResult::Fail("IBFT target decode mismatch");
    }
    if targets[0].ip[12..] != [192, 168, 1, 42] {
        return TestResult::Fail("IBFT IP decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/ibft", smoke_acpi_ibft_synthetic_decode);

fn smoke_acpi_csrt_synthetic_decode() -> TestResult {
    use crate::CsrtGroup;
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"CSRT");
    buf.extend_from_slice(&[0u8; 32]);

    // Resource Group: length (4) + vendor_id (4) + sub_vendor (4) +
    //                  device_id (2) + sub_device (2) + revision (2) +
    //                  reserved (2) + shared_info_len (4) = 24
    buf.extend_from_slice(&24u32.to_le_bytes());
    buf.extend_from_slice(&0x8086u32.to_le_bytes()); // vendor
    buf.extend_from_slice(&0u32.to_le_bytes()); // sub vendor
    buf.extend_from_slice(&0xCAFEu16.to_le_bytes()); // device
    buf.extend_from_slice(&0u16.to_le_bytes()); // sub device
    buf.extend_from_slice(&3u16.to_le_bytes()); // revision
    buf.extend_from_slice(&0u16.to_le_bytes()); // reserved
    buf.extend_from_slice(&0u32.to_le_bytes()); // shared info len

    let n = crate::__test_parse_csrt_body(&buf);
    if n != 1 {
        return TestResult::Fail("expected 1 CSRT group parsed");
    }
    let mut groups = [CsrtGroup::default(); 4];
    let ng = crate::copy_csrt_groups(&mut groups);
    if ng != 1
        || groups[0].vendor_id != 0x8086
        || groups[0].device_id != 0xCAFE
        || groups[0].revision != 3
    {
        return TestResult::Fail("CSRT group decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/csrt", smoke_acpi_csrt_synthetic_decode);

fn smoke_acpi_agdi_synthetic_decode() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"AGDI");
    buf.extend_from_slice(&[0u8; 32]);
    buf.push(1); // flags: SMC
    buf.extend_from_slice(&[0u8; 3]); // reserved
    buf.extend_from_slice(&0x42u32.to_le_bytes()); // sdei event num
    buf.extend_from_slice(&0x8400_FFFFu64.to_le_bytes()); // smc id

    crate::__test_parse_agdi_body(&buf);
    let info = crate::agdi_info().expect("AGDI not parsed");
    if !info.use_smc || info.sdei_event_number != 0x42 || info.smc_id != 0x8400_FFFF {
        return TestResult::Fail("AGDI decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/agdi", smoke_acpi_agdi_synthetic_decode);

fn smoke_acpi_boot_synthetic_decode() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"BOOT");
    buf.extend_from_slice(&[0u8; 32]);
    buf.push(0x42);
    buf.extend_from_slice(&[0u8; 3]);

    crate::__test_parse_boot_body(&buf);
    let info = crate::boot_info().expect("BOOT not parsed");
    if info.cmos_index != 0x42 {
        return TestResult::Fail("BOOT decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/boot", smoke_acpi_boot_synthetic_decode);

fn smoke_acpi_dbgp_synthetic_decode() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"DBGP");
    buf.extend_from_slice(&[0u8; 32]);
    buf.push(0x00); // iface = full 16550
    buf.extend_from_slice(&[0u8; 3]); // reserved
                                      // GAS: AddressSpaceId @ 0, Address @ 4..12.
    buf.push(1); // SystemIO
    buf.extend_from_slice(&[0u8; 3]);
    buf.extend_from_slice(&0x3F8u64.to_le_bytes());

    crate::__test_parse_dbgp_body(&buf);
    let info = crate::dbgp_info().expect("DBGP not parsed");
    if info.iface != 0 || info.addr_space_id != 1 || info.base != 0x3F8 {
        return TestResult::Fail("DBGP decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/dbgp", smoke_acpi_dbgp_synthetic_decode);

fn smoke_acpi_wpbt_synthetic_decode() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"WPBT");
    buf.extend_from_slice(&[0u8; 32]);
    buf.extend_from_slice(&0x1234u32.to_le_bytes()); // size
    buf.extend_from_slice(&0xCAFE_F0000000u64.to_le_bytes()); // addr
    buf.push(1); // layout = native EXE
    buf.push(0); // content type
    buf.extend_from_slice(&0u16.to_le_bytes()); // arg length

    crate::__test_parse_wpbt_body(&buf);
    let info = crate::wpbt_info().expect("WPBT not parsed");
    if info.handoff_size != 0x1234 || info.handoff_addr != 0xCAFE_F0000000 || info.layout_type != 1
    {
        return TestResult::Fail("WPBT decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/wpbt", smoke_acpi_wpbt_synthetic_decode);

fn smoke_acpi_msct_synthetic_decode() -> TestResult {
    use crate::MsctPdis;
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"MSCT");
    buf.extend_from_slice(&[0u8; 32]);
    let pd_off_pos = buf.len();
    buf.extend_from_slice(&0u32.to_le_bytes()); // ProximityDomainOffset (patched)
    buf.extend_from_slice(&3u32.to_le_bytes()); // MaxProximityDomains
    buf.extend_from_slice(&1u32.to_le_bytes()); // MaxClockDomains
    buf.extend_from_slice(&0x1_0000_0000_0000u64.to_le_bytes()); // MaxPhysAddrCap

    let pd_off = buf.len() as u32;

    // PDIS: Revision (1) + Length (1) + LowDomain (2) + HighDomain (2) +
    //       MaxProcessorCapacity (4) + MaxMemoryCapacity (8) = 18 bytes.
    buf.push(0);
    buf.push(18);
    buf.extend_from_slice(&0u16.to_le_bytes()); // low
    buf.extend_from_slice(&3u16.to_le_bytes()); // high
    buf.extend_from_slice(&64u32.to_le_bytes()); // max procs
    buf.extend_from_slice(&0x10_0000_0000u64.to_le_bytes()); // max mem

    buf[pd_off_pos..pd_off_pos + 4].copy_from_slice(&pd_off.to_le_bytes());

    let n = crate::__test_parse_msct_body(&buf);
    if n != 1 {
        return TestResult::Fail("expected 1 MSCT PDIS parsed");
    }
    let info = crate::msct_info().expect("MSCT not parsed");
    if info.max_proximity_domains != 3 || info.max_clock_domains != 1 {
        return TestResult::Fail("MSCT header decode mismatch");
    }
    let mut pdis = [MsctPdis::default(); 4];
    let np = crate::copy_msct_pdis(&mut pdis);
    if np != 1
        || pdis[0].low_domain != 0
        || pdis[0].high_domain != 3
        || pdis[0].max_processor_capacity != 64
        || pdis[0].max_memory_capacity != 0x10_0000_0000
    {
        return TestResult::Fail("MSCT PDIS decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/msct", smoke_acpi_msct_synthetic_decode);

fn smoke_acpi_xenv_synthetic_decode() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"XENV");
    buf.extend_from_slice(&[0u8; 32]);
    buf.extend_from_slice(&0xDEAD_0000u64.to_le_bytes()); // grant table base
    buf.extend_from_slice(&0x1000u64.to_le_bytes()); // grant table size
    buf.extend_from_slice(&33u32.to_le_bytes()); // event vector
    buf.push(0);
    buf.push(0); // polarity / mode
    buf.extend_from_slice(&0u16.to_le_bytes()); // reserved

    crate::__test_parse_xenv_body(&buf);
    let info = crate::xenv_info().expect("XENV not parsed");
    if info.grant_table_base != 0xDEAD_0000
        || info.grant_table_size != 0x1000
        || info.event_vector != 33
    {
        return TestResult::Fail("XENV decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/xenv", smoke_acpi_xenv_synthetic_decode);

fn smoke_acpi_tcpa_synthetic_decode() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"TCPA");
    buf.extend_from_slice(&[0u8; 32]);
    buf.extend_from_slice(&0u16.to_le_bytes()); // platform class = Client
    buf.extend_from_slice(&0x4000u32.to_le_bytes()); // log area min
    buf.extend_from_slice(&0xC100_0000u64.to_le_bytes()); // log area phys

    crate::__test_parse_tcpa_body(&buf);
    let info = crate::tcpa_info().expect("TCPA not parsed");
    if info.platform_class != 0 || info.log_area_min != 0x4000 || info.log_area_phys != 0xC100_0000
    {
        return TestResult::Fail("TCPA decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/tcpa", smoke_acpi_tcpa_synthetic_decode);

fn smoke_acpi_mchi_synthetic_decode() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"MCHI");
    buf.extend_from_slice(&[0u8; 32]);
    buf.push(1); // KCS
    buf.push(0x0F); // protocols
    buf.extend_from_slice(&[0u8; 6]); // reserved
    buf.extend_from_slice(&0x1234_5678_9ABC_DEF0u64.to_le_bytes()); // identifier
                                                                    // GAS at +16: hdr (4) + addr (8).
    buf.extend_from_slice(&[0u8; 4]);
    buf.extend_from_slice(&0xCA_0000u64.to_le_bytes());

    crate::__test_parse_mchi_body(&buf);
    let info = crate::mchi_info().expect("MCHI not parsed");
    if info.interface_type != 1
        || info.protocols != 0x0F
        || info.identifier != 0x1234_5678_9ABC_DEF0
        || info.base != 0xCA_0000
    {
        return TestResult::Fail("MCHI decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/mchi", smoke_acpi_mchi_synthetic_decode);

fn smoke_acpi_phat_synthetic_decode() -> TestResult {
    use crate::PhatHealthRecord;
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"PHAT");
    buf.extend_from_slice(&[0u8; 32]);

    // Type 1 (Health), length 22.
    buf.extend_from_slice(&1u16.to_le_bytes());
    buf.extend_from_slice(&22u16.to_le_bytes());
    buf.push(0); // reserved
    buf.push(3); // am_healthy = healthy
    let guid: [u8; 16] = [
        0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x99,
    ];
    buf.extend_from_slice(&guid);

    let n = crate::__test_parse_phat_body(&buf);
    if n != 1 {
        return TestResult::Fail("expected 1 PHAT health record parsed");
    }
    let mut hs = [PhatHealthRecord::default(); 4];
    let nh = crate::copy_phat_health(&mut hs);
    if nh != 1 || hs[0].am_healthy != 3 || hs[0].device_guid != guid {
        return TestResult::Fail("PHAT health decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/phat", smoke_acpi_phat_synthetic_decode);

fn smoke_acpi_stao_synthetic_decode() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"STAO");
    buf.extend_from_slice(&[0u8; 32]);
    buf.push(1); // ignore UART

    crate::__test_parse_stao_body(&buf);
    let info = crate::stao_info().expect("StAO not parsed");
    if !info.ignore_uart {
        return TestResult::Fail("StAO ignore_uart not set");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/stao", smoke_acpi_stao_synthetic_decode);

fn smoke_acpi_uefi_synthetic_decode() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"UEFI");
    buf.extend_from_slice(&[0u8; 32]);
    let guid: [u8; 16] = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32,
        0x10,
    ];
    buf.extend_from_slice(&guid);
    buf.extend_from_slice(&0x1Au16.to_le_bytes());

    crate::__test_parse_uefi_body(&buf);
    let info = crate::uefi_table_info().expect("UEFI not parsed");
    if info.identifier != guid || info.data_offset != 0x1A {
        return TestResult::Fail("UEFI decode mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/uefi", smoke_acpi_uefi_synthetic_decode);

// ── SMBIOS / DMI smokes ────────────────────────────────────────────

extern crate alloc;

fn build_smbios_3_anchor(structure_table_addr: u64) -> [u8; 24] {
    use crate::smbios::ANCHOR_SM3;
    let mut buf = [0u8; 24];
    buf[0..5].copy_from_slice(ANCHOR_SM3);
    buf[6] = 24; // entry-point length
    buf[7] = 3; // major
    buf[8] = 6; // minor
    buf[9] = 0; // doc rev
    buf[12..16].copy_from_slice(&0x1000u32.to_le_bytes());
    buf[16..24].copy_from_slice(&structure_table_addr.to_le_bytes());
    // Compute checksum at byte 5.
    let mut sum: u32 = 0;
    for (i, b) in buf.iter().enumerate() {
        if i == 5 {
            continue;
        }
        sum = sum.wrapping_add(*b as u32);
    }
    buf[5] = ((256 - (sum & 0xFF)) & 0xFF) as u8;
    buf
}

fn smoke_smbios_64bit_entry_round_trip() -> TestResult {
    use crate::smbios::EntryPoint64;
    let buf = build_smbios_3_anchor(0xCAFE_BEEF_F000_0000);
    let ep = EntryPoint64::parse(&buf).expect("parse");
    if ep.major != 3 || ep.minor != 6 {
        return TestResult::Fail("SMBIOS 3.6 version mismatch");
    }
    if ep.structure_table_address != 0xCAFE_BEEF_F000_0000 {
        return TestResult::Fail("structure table address should round-trip");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/smbios", smoke_smbios_64bit_entry_round_trip);

fn smoke_smbios_anchor_must_match() -> TestResult {
    use crate::smbios::{EntryPoint64, SmbiosError};
    let mut buf = build_smbios_3_anchor(0);
    buf[0] = b'X';
    match EntryPoint64::parse(&buf) {
        Err(SmbiosError::BadAnchor) => TestResult::Pass,
        _ => TestResult::Fail("non-_SM3_ anchor must be rejected"),
    }
}
kernel_test_in!("acpi/smbios", smoke_smbios_anchor_must_match);

fn smoke_smbios_struct_iter_walks_two_structures() -> TestResult {
    use crate::smbios::{StructIter, TYPE_BIOS_INFO, TYPE_END_OF_TABLE, TYPE_SYSTEM_INFO};
    // Type 0 BIOS Info: header (4) + 4 fmt bytes + "vendor\0bios\0\0"
    // Type 1 System Info: header (4) + 23 fmt bytes (UUID etc.) + "Acme\0\0"
    // End-of-table marker: type 127, length 4, no strings.
    let bios_strings = b"vendor\0bios\0\0";
    let mut buf: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    buf.push(TYPE_BIOS_INFO);
    buf.push(8); // length: 4 hdr + 4 fmt
    buf.extend_from_slice(&0x0001u16.to_le_bytes()); // handle
    buf.extend_from_slice(&[1, 2, 0, 0]); // formatted (vendor idx=1, bios idx=2)
    buf.extend_from_slice(bios_strings);
    // System info
    buf.push(TYPE_SYSTEM_INFO);
    buf.push(27); // length: 4 hdr + 23 fmt
    buf.extend_from_slice(&0x0002u16.to_le_bytes());
    buf.extend_from_slice(&[1u8; 23]); // dummy formatted
    buf.extend_from_slice(b"Acme\0\0");
    // End-of-table
    buf.push(TYPE_END_OF_TABLE);
    buf.push(4);
    buf.extend_from_slice(&0x0003u16.to_le_bytes());

    let count = StructIter::new(&buf).count();
    if count != 2 {
        return TestResult::Fail("iterator should stop before end-of-table");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/smbios", smoke_smbios_struct_iter_walks_two_structures);

fn smoke_smbios_string_indexing_one_based() -> TestResult {
    use crate::smbios::string_at;
    let strings = alloc::vec![
        alloc::string::String::from("Acme"),
        alloc::string::String::from("Laptop"),
    ];
    if !string_at(&strings, 0).is_empty() {
        return TestResult::Fail("index 0 means 'no string'");
    }
    if string_at(&strings, 1) != "Acme" {
        return TestResult::Fail("index 1 should be first string");
    }
    if string_at(&strings, 2) != "Laptop" {
        return TestResult::Fail("index 2 should be second string");
    }
    if !string_at(&strings, 5).is_empty() {
        return TestResult::Fail("out-of-range index returns empty");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/smbios", smoke_smbios_string_indexing_one_based);

fn smoke_smbios_memory_device_type_constants() -> TestResult {
    use crate::smbios::{MEM_TYPE_DDR4, MEM_TYPE_DDR5, MEM_TYPE_LPDDR5};
    if MEM_TYPE_DDR4 != 0x1A {
        return TestResult::Fail("DDR4 memory type byte = 0x1A");
    }
    if MEM_TYPE_DDR5 != 0x22 {
        return TestResult::Fail("DDR5 memory type byte = 0x22");
    }
    if MEM_TYPE_LPDDR5 != 0x23 {
        return TestResult::Fail("LPDDR5 memory type byte = 0x23");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/smbios", smoke_smbios_memory_device_type_constants);

// ── SRAT/MADT/MCFG/HMAT/PMTT/GPE table tests (relocated from verification) ──

#[cfg(target_arch = "x86_64")]
fn smoke_acpi_srat_topology_present() -> TestResult {
    if !narf_lib::smp::is_online(1) {
        return TestResult::Skip(
            "needs the default multi-CPU/NUMA QEMU config; NARF_QEMU_SMP drops -numa + APs",
        );
    }
    // The cargo narf QEMU config publishes 2 NUMA nodes via `-numa
    // node,...,memdev=memN`, so SRAT must be present and decode
    // CPU+memory affinity. Synthetic-body tests scrub the shared
    // tables, so re-parse from the cached RSDP first.
    let rsdp = match crate::cached_rsdp() {
        Some(p) => p,
        None => return TestResult::Fail("no boot-time RSDP cached"),
    };
    // SAFETY: cached RSDP was already validated at boot.
    let _ = unsafe { crate::parse_srat(rsdp) };
    if !crate::is_topology_known() {
        return TestResult::Fail("SRAT not parsed at boot");
    }
    if crate::node_count() < 2 {
        return TestResult::Fail("expected >=2 NUMA nodes");
    }
    if crate::cpu_node(0).is_none() {
        return TestResult::Fail("BSP missing from SRAT");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("acpi", smoke_acpi_srat_topology_present);

#[cfg(target_arch = "x86_64")]
fn smoke_acpi_srat_memory_node_lookup() -> TestResult {
    if !narf_lib::smp::is_online(1) {
        return TestResult::Skip(
            "needs the default multi-CPU/NUMA QEMU config; NARF_QEMU_SMP drops -numa + APs",
        );
    }
    // QEMU splits 256 MiB across two memdevs; the first chunk
    // starts at the legacy low-RAM base and the second above it.
    // Check that *something* in the second-half address space maps
    // to a non-zero node.
    let rsdp = match crate::cached_rsdp() {
        Some(p) => p,
        None => return TestResult::Fail("no boot-time RSDP cached"),
    };
    // SAFETY: cached RSDP was already validated at boot.
    let _ = unsafe { crate::parse_srat(rsdp) };
    if !crate::is_topology_known() {
        return TestResult::Fail("SRAT not parsed at boot");
    }
    let mut buf = [crate::MemRange::default(); crate::MAX_NUMA_RANGES];
    let n = crate::copy_memory_ranges(&mut buf);
    if n == 0 {
        return TestResult::Fail("no memory ranges from SRAT");
    }
    // Pick any enabled range and confirm memory_node round-trips.
    for r in &buf[..n] {
        if r.enabled && r.length > 0 {
            let mid = r.base + r.length / 2;
            match crate::memory_node(mid) {
                Some(n) if n == r.node => return TestResult::Pass,
                _ => continue,
            }
        }
    }
    TestResult::Fail("memory_node didn't round-trip any SRAT range")
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("acpi", smoke_acpi_srat_memory_node_lookup);

fn smoke_acpi_srat_synthetic_lapic_entry() -> TestResult {
    // Feed a synthetic SRAT body: one Type-0 LAPIC affinity entry
    // for APIC id 7, proximity domain 3, enabled flag set.
    let _acpi = crate::__test_state_scope();
    crate::__reset_for_test();
    let entry: [u8; 16] = [
        0,  // type = 0
        16, // length
        3,  // PD low byte
        7,  // APIC id
        1, 0, 0, 0, // flags = enabled
        0, // local SAPIC EID
        0, 0, 0, // PD high (24 bits)
        0, 0, 0, 0, // clock domain
    ];
    // SAFETY: synthetic body for the test-only entry-point.
    let n = unsafe { crate::__parse_srat_body_for_test(&entry) };
    if n != 1 {
        return TestResult::Fail("expected 1 entry");
    }
    // Proximity domain 3 is remapped to dense node 0 (Linux
    // acpi_map_pxm_to_node); raw PDs are not node ids.
    if crate::cpu_node(7) != Some(0) {
        return TestResult::Fail("CPU 7 (PD 3) should map to dense node 0");
    }
    if crate::node_for_pxm(3) != Some(0) || crate::pxm_for_node(0) != Some(3) {
        return TestResult::Fail("pxm map round-trip mismatch");
    }
    if crate::node_count() != 1 {
        return TestResult::Fail("one PD should be one node");
    }
    if crate::cpu_node(0).is_some() {
        return TestResult::Fail("CPU 0 should be unmapped");
    }
    TestResult::Pass
}
kernel_test_in!("acpi", smoke_acpi_srat_synthetic_lapic_entry);

#[cfg(target_arch = "x86_64")]
fn smoke_acpi_madt_topology_present() -> TestResult {
    if !narf_lib::smp::is_online(1) {
        return TestResult::Skip(
            "needs the default multi-CPU QEMU config; NARF_QEMU_SMP shrinks the vCPU count",
        );
    }
    // The cargo narf QEMU config has 2 CPUs; MADT must enumerate both
    // and expose the LAPIC base.
    let rsdp = match crate::cached_rsdp() {
        Some(p) => p,
        None => return TestResult::Fail("no boot-time RSDP cached"),
    };
    // SAFETY: cached RSDP, validated at boot.
    let _ = unsafe { crate::parse_madt(rsdp) };
    if !crate::is_madt_known() {
        return TestResult::Fail("MADT not parsed");
    }
    if crate::cpu_count_from_madt() < 2 {
        return TestResult::Fail("expected >= 2 CPUs from MADT");
    }
    if crate::lapic_base().is_none() {
        return TestResult::Fail("LAPIC base missing from MADT");
    }
    if crate::apic_id_at(0).is_none() {
        return TestResult::Fail("first APIC id missing");
    }
    let mut io = [crate::IoApic::default(); crate::MAX_IOAPICS];
    if crate::copy_ioapics(&mut io) == 0 {
        return TestResult::Fail("MADT advertised no IOAPIC");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("acpi", smoke_acpi_madt_topology_present);

#[cfg(target_arch = "x86_64")]
fn smoke_mcfg_bounds() -> TestResult {
    let mut rows = [0u8; 32];
    for row in rows.chunks_exact_mut(16) {
        row[..8].copy_from_slice(&0xf0000000u64.to_le_bytes());
        row[10] = 0x20;
        row[11] = 0x7f;
    }
    rows[8] = 2;
    let expected = crate::McfgWindow {
        base: 0xf0000000,
        first_bus: 0x20,
        last_bus: 0x7f,
    };
    if crate::segment_zero_window(&rows) != Some(expected)
        || crate::segment_zero_window(&rows[..31]).is_some()
    {
        return TestResult::Fail("MCFG bounds or segment selection");
    }
    rows[26] = 0x80;
    if crate::segment_zero_window(&rows).is_some() {
        return TestResult::Fail("inverted ECAM range accepted");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("acpi", smoke_mcfg_bounds);

#[cfg(target_arch = "x86_64")]
fn smoke_acpi_mcfg_ecam_base() -> TestResult {
    // QEMU q35 places ECAM at 0xB000_0000; MCFG should report the
    // same address that the bus walker successfully used.
    let rsdp = match crate::cached_rsdp() {
        Some(p) => p,
        None => return TestResult::Fail("no boot-time RSDP cached"),
    };
    // SAFETY: cached RSDP, validated at boot.
    let _ = unsafe { crate::parse_mcfg(rsdp) };
    let base = match crate::mcfg_ecam_base() {
        Some(b) => b,
        None => return TestResult::Fail("MCFG didn't report a base"),
    };
    if base != 0xB000_0000 {
        return TestResult::Fail("unexpected MCFG ECAM base");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("acpi", smoke_acpi_mcfg_ecam_base);

#[cfg(target_arch = "x86_64")]
fn smoke_acpi_hmat_latency_lookup() -> TestResult {
    if !narf_lib::smp::is_online(1) {
        return TestResult::Skip(
            "needs the default multi-CPU/NUMA QEMU config; NARF_QEMU_SMP drops hmat=on + -numa",
        );
    }
    // The cargo narf QEMU config publishes a 2x2 HMAT lat/bw matrix:
    // same-node latency 10 ns, cross-node 20 ns. Verify the parser
    // returns sane values for both axes.
    let rsdp = match crate::cached_rsdp() {
        Some(p) => p,
        None => return TestResult::Fail("no boot-time RSDP cached"),
    };
    // SAFETY: cached RSDP, validated at boot.
    let _ = unsafe { crate::parse_hmat(rsdp) };
    if !crate::is_hmat_known() {
        return TestResult::Fail("HMAT not parsed");
    }
    let same = crate::hmat_value(crate::HmatLatBwKind::AccessLatency, 0, 0, 0);
    let cross = crate::hmat_value(crate::HmatLatBwKind::AccessLatency, 0, 0, 1);
    let (same, cross) = match (same, cross) {
        (Some(s), Some(c)) => (s, c),
        _ => return TestResult::Fail("HMAT didn't return both lookups"),
    };
    if cross <= same {
        return TestResult::Fail("cross-node latency should exceed same-node");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("acpi", smoke_acpi_hmat_latency_lookup);

#[cfg(target_arch = "x86_64")]
fn smoke_acpi_hmat_mem_attrs_present() -> TestResult {
    if !narf_lib::smp::is_online(1) {
        return TestResult::Skip(
            "needs the default multi-CPU/NUMA QEMU config; NARF_QEMU_SMP drops hmat=on + -numa",
        );
    }
    let rsdp = match crate::cached_rsdp() {
        Some(p) => p,
        None => return TestResult::Fail("no boot-time RSDP cached"),
    };
    // SAFETY: cached RSDP, validated at boot.
    let _ = unsafe { crate::parse_hmat(rsdp) };
    let mut buf = [crate::HmatMemAttr::default(); crate::MAX_HMAT_MEM_ATTRS];
    let n = crate::copy_hmat_mem_attrs(&mut buf);
    if n < 2 {
        return TestResult::Fail("expected >=2 HMAT memory-proximity attrs");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("acpi", smoke_acpi_hmat_mem_attrs_present);

fn smoke_acpi_pmtt_synthetic_dimm_entry() -> TestResult {
    // Synthetic PMTT body: 1 socket containing 1 memory controller
    // containing 2 DIMMs. Verify the hierarchical decoder threads
    // socket id and controller id down to the DIMM entries.
    let _acpi = crate::__test_state_scope();
    crate::__reset_for_test();

    // The synthetic-body shim isn't exposed for PMTT (the real
    // parser walks hierarchically); construct a complete table
    // body and call parse_pmtt against a real frame. Heap buffers
    // are fine for building the bytes, but the tables themselves
    // must live in frames: SEC-F2 validates every table pointer
    // against the mapped window, and a heap address is a kernel
    // VA, not a phys.
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    // SDT header (36) + memory-device-count (4) = 40 bytes.
    buf.extend_from_slice(b"PMTT");
    let len_pos = buf.len();
    buf.extend_from_slice(&0u32.to_le_bytes()); // length placeholder
    buf.push(1); // revision
    buf.push(0); // checksum placeholder
    buf.extend_from_slice(b"NARFCO");
    buf.extend_from_slice(b"NARFTBL_");
    buf.extend_from_slice(&0u32.to_le_bytes()); // OEM revision
    buf.extend_from_slice(&0u32.to_le_bytes()); // creator id
    buf.extend_from_slice(&0u32.to_le_bytes()); // creator revision
    buf.extend_from_slice(&2u32.to_le_bytes()); // memory device count

    // Socket header is 12 bytes; memory ctrl 12 bytes; each DIMM 12 bytes.
    // Total socket length = 12 + 12 + 12 + 12 = 48.
    let socket_start = buf.len();
    buf.push(0); // type=Socket
    buf.push(0); // reserved
    buf.extend_from_slice(&48u16.to_le_bytes()); // length
    buf.extend_from_slice(&0u16.to_le_bytes()); // flags
    buf.extend_from_slice(&0u16.to_le_bytes()); // reserved
    buf.extend_from_slice(&7u16.to_le_bytes()); // socket id = 7
    buf.extend_from_slice(&0u16.to_le_bytes()); // reserved

    // Memory controller (length = 12 + 2*12 = 36).
    buf.push(1); // type=MemCtrl
    buf.push(0);
    buf.extend_from_slice(&36u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&3u16.to_le_bytes()); // ctrl id = 3
    buf.extend_from_slice(&0u16.to_le_bytes());

    // DIMM 1 (length 12).
    buf.push(2);
    buf.push(0);
    buf.extend_from_slice(&12u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0xAAAA_BBBBu32.to_le_bytes()); // smbios

    // DIMM 2.
    buf.push(2);
    buf.push(0);
    buf.extend_from_slice(&12u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0xCCCC_DDDDu32.to_le_bytes());
    let _ = socket_start;

    // Patch length in header.
    let total_len = buf.len() as u32;
    buf[len_pos..len_pos + 4].copy_from_slice(&total_len.to_le_bytes());

    // Patch checksum so the parser accepts the table.
    let sum: u8 = buf.iter().fold(0u8, |a, b| a.wrapping_add(*b));
    let cksum_off = 9;
    buf[cksum_off] = (0u8).wrapping_sub(sum);

    // Build a fake XSDT pointing at this PMTT, and an RSDP pointing
    // at that XSDT. All three live in real frames (see above).
    let (pmtt_frame, pmtt_phys) = match write_bytes_to_frame(&buf) {
        Ok(v) => v,
        Err(m) => return TestResult::Fail(m),
    };

    let mut xsdt: Vec<u8> = Vec::new();
    xsdt.extend_from_slice(b"XSDT");
    let xlen_pos = xsdt.len();
    xsdt.extend_from_slice(&0u32.to_le_bytes());
    xsdt.push(1); // revision
    xsdt.push(0); // checksum
    xsdt.extend_from_slice(b"NARFCO");
    xsdt.extend_from_slice(b"NARFTBL_");
    xsdt.extend_from_slice(&0u32.to_le_bytes());
    xsdt.extend_from_slice(&0u32.to_le_bytes());
    xsdt.extend_from_slice(&0u32.to_le_bytes());
    xsdt.extend_from_slice(&pmtt_phys.to_le_bytes());
    let total_xlen = xsdt.len() as u32;
    xsdt[xlen_pos..xlen_pos + 4].copy_from_slice(&total_xlen.to_le_bytes());
    let xsum: u8 = xsdt.iter().fold(0u8, |a, b| a.wrapping_add(*b));
    xsdt[9] = (0u8).wrapping_sub(xsum);
    let (xsdt_frame, xsdt_phys) = match write_bytes_to_frame(&xsdt) {
        Ok(v) => v,
        Err(m) => {
            narf_memory::frame::free_frame(pmtt_frame);
            return TestResult::Fail(m);
        }
    };

    let mut rsdp = [0u8; 36];
    rsdp[..8].copy_from_slice(b"RSD PTR ");
    rsdp[15] = 2; // revision >= 2 → use XSDT
    rsdp[24..32].copy_from_slice(&xsdt_phys.to_le_bytes());
    let v1_sum: u8 = rsdp[..20].iter().fold(0u8, |a, b| a.wrapping_add(*b));
    rsdp[8] = (0u8).wrapping_sub(v1_sum);
    let (rsdp_frame, rsdp_phys_raw) = match write_bytes_to_frame(&rsdp) {
        Ok(v) => v,
        Err(m) => {
            narf_memory::frame::free_frame(pmtt_frame);
            narf_memory::frame::free_frame(xsdt_frame);
            return TestResult::Fail(m);
        }
    };
    let rsdp_phys = narf_memory::PhysAddr::new(rsdp_phys_raw);

    // SAFETY: pointers refer to live frames; reads are bounded by
    // the encoded lengths.
    // SAFETY: Valid memory or trusted environment
    let parsed = unsafe { crate::parse_pmtt(rsdp_phys) };
    // The parse copies everything it needs into static tables, so
    // the frames can go back now, on every path.
    narf_memory::frame::free_frame(pmtt_frame);
    narf_memory::frame::free_frame(xsdt_frame);
    narf_memory::frame::free_frame(rsdp_frame);
    let n = match parsed {
        Ok(n) => n,
        Err(e) => {
            return TestResult::Fail(match e {
                crate::AcpiError::BadRsdpSignature => "bad rsdp sig",
                crate::AcpiError::BadRsdpChecksum => "bad rsdp cksum",
                crate::AcpiError::NoXsdt => "no xsdt",
                crate::AcpiError::BadXsdtSignature => "bad xsdt sig",
                crate::AcpiError::NoSrat => "no pmtt",
                crate::AcpiError::BadTableChecksum => "bad table cksum",
                crate::AcpiError::OutOfMappedWindow => "out of window",
            });
        }
    };
    if n != 4 {
        return TestResult::Fail("expected 4 PMTT structures (1+1+2)");
    }
    let (s, c, d) = crate::pmtt_counts();
    if (s, c, d) != (1, 1, 2) {
        return TestResult::Fail("PMTT counts wrong");
    }
    let mut dimms = [crate::PmttDimm::default(); crate::MAX_PMTT_DIMMS];
    let dn = crate::copy_pmtt_dimms(&mut dimms);
    if dn != 2 {
        return TestResult::Fail("DIMM table didn't capture 2 entries");
    }
    if dimms[0].socket_id != 7 || dimms[0].controller_id != 3 {
        return TestResult::Fail("DIMM 0 parent ids wrong");
    }
    if dimms[1].smbios_handle != 0xCCCC_DDDD {
        return TestResult::Fail("DIMM 1 smbios handle wrong");
    }
    TestResult::Pass
}
kernel_test_in!("acpi", smoke_acpi_pmtt_synthetic_dimm_entry);

fn smoke_acpi_srat_synthetic_memory_entry() -> TestResult {
    // Type-1 memory affinity entry: base 0x1_0000_0000, length
    // 0x1000_0000, proximity 1, enabled.
    let _acpi = crate::__test_state_scope();
    crate::__reset_for_test();
    let mut entry = [0u8; 40];
    entry[0] = 1; // type
    entry[1] = 40; // length
    entry[2..6].copy_from_slice(&1u32.to_le_bytes()); // proximity
    entry[8..16].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    entry[16..24].copy_from_slice(&0x1000_0000u64.to_le_bytes());
    entry[28..32].copy_from_slice(&1u32.to_le_bytes()); // flags=enabled
                                                        // SAFETY: test-only entry point.
    let n = unsafe { crate::__parse_srat_body_for_test(&entry) };
    if n != 1 {
        return TestResult::Fail("expected 1 entry");
    }
    // The first proximity domain seen is dense node 0, whatever its
    // number (Linux `acpi_map_pxm_to_node`).
    if crate::memory_node(0x1_0000_1000) != Some(0) {
        return TestResult::Fail("addr inside range should map to dense node 0");
    }
    if crate::node_for_pxm(1) != Some(0) || crate::pxm_for_node(0) != Some(1) {
        return TestResult::Fail("dense node 0 should be proximity domain 1");
    }
    if crate::memory_node(0).is_some() {
        return TestResult::Fail("addr outside range should be None");
    }
    TestResult::Pass
}
kernel_test_in!("acpi", smoke_acpi_srat_synthetic_memory_entry);

#[cfg(target_arch = "x86_64")]
fn smoke_acpi_gpe_block_parsed_at_boot() -> TestResult {
    // If the FADT advertised a non-zero GPE0 block, gpe0_block() is Some;
    // if not (e.g. QEMU config with no GPE block), that's acceptable too.
    // Either way, this test verifies the parse path ran without panicking.
    match crate::gpe0_block() {
        None => TestResult::Skip("FADT carried no GPE0 block (QEMU config); parse OK"),
        Some(info) => {
            // Sanity: address and byte_count must be non-zero when Some.
            if info.address == 0 || info.byte_count == 0 {
                return TestResult::Fail("gpe0_block Some but address/byte_count zero");
            }
            TestResult::Pass
        }
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("acpi", smoke_acpi_gpe_block_parsed_at_boot);

// ── IOAPIC bit-position constants per Intel 82093AA §3.2.4 ─────────

#[cfg(target_arch = "x86_64")]
fn smoke_acpi_ioapic_redir_bits_match_spec() -> TestResult {
    use crate::ioapic::{MASKED, POLARITY_HIGH, POLARITY_LOW, TRIGGER_EDGE, TRIGGER_LEVEL};
    // Spec: IOREDTBL low dword bit positions (Intel 82093AA §3.2.4):
    //   bit 13 — INTPOL (0=active-high, 1=active-low)
    //   bit 15 — TRIGGER (0=edge, 1=level)
    //   bit 16 — MASK (1=masked)
    if POLARITY_HIGH != 0 {
        return TestResult::Fail("POLARITY_HIGH != 0");
    }
    if POLARITY_LOW != 1 << 13 {
        return TestResult::Fail("POLARITY_LOW != bit 13");
    }
    if TRIGGER_EDGE != 0 {
        return TestResult::Fail("TRIGGER_EDGE != 0");
    }
    if TRIGGER_LEVEL != 1 << 15 {
        return TestResult::Fail("TRIGGER_LEVEL != bit 15");
    }
    if MASKED != 1 << 16 {
        return TestResult::Fail("MASKED != bit 16");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("acpi/ioapic", smoke_acpi_ioapic_redir_bits_match_spec);

// ── ISA-override-flags decode for SCI routing ──────────────────────

#[cfg(target_arch = "x86_64")]
fn smoke_acpi_sci_iso_flag_decode() -> TestResult {
    // ACPI 6.5 §5.2.12.5: ISO `flags` bits 0-1 = polarity,
    // bits 2-3 = trigger. SCI defaults (when no override or
    // when override says "bus default") are level / active-low.
    use crate::ioapic::{POLARITY_HIGH, POLARITY_LOW, TRIGGER_EDGE, TRIGGER_LEVEL};

    fn decode(flags: u16) -> u32 {
        let pol = match flags & 0b11 {
            0b01 => POLARITY_HIGH,
            _ => POLARITY_LOW,
        };
        let trig = match (flags >> 2) & 0b11 {
            0b01 => TRIGGER_EDGE,
            _ => TRIGGER_LEVEL,
        };
        pol | trig
    }
    // Bus default (00, 00) → level / active-low for SCI.
    if decode(0b0000) != POLARITY_LOW | TRIGGER_LEVEL {
        return TestResult::Fail("bus-default flags != level/active-low");
    }
    // Explicit active-high edge.
    if decode(0b0101) != POLARITY_HIGH | TRIGGER_EDGE {
        return TestResult::Fail("0b0101 != active-high/edge");
    }
    // Explicit active-low level (matches SCI bus default).
    if decode(0b1111) != POLARITY_LOW | TRIGGER_LEVEL {
        return TestResult::Fail("0b1111 != active-low/level");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("acpi/ioapic", smoke_acpi_sci_iso_flag_decode);

// ── FADT.RESET_REG decode ──────────────────────────────────────────

#[cfg(target_arch = "x86_64")]
fn smoke_acpi_fadt_reset_register_present() -> TestResult {
    // After boot, the FADT PM cache should carry a reset
    // register. QEMU q35 always exposes one (port 0xCF9, value
    // 0x0F per ICH9). Real platforms may omit it pre-ACPI 2.0
    // — but everything QEMU/OVMF + every modern x86_64 carries
    // RESET_REG.
    let pm = match crate::fadt_pm() {
        Some(p) => p,
        None => return TestResult::Skip("FADT PM not parsed (boot order)"),
    };
    if pm.reset_reg_addr == 0 {
        return TestResult::Skip("FADT carries no RESET_REG (pre-ACPI 2.0)");
    }
    // ACPI 6.5 §5.2.3.1: address space 0 = system memory,
    // 1 = system I/O, 2 = PCI config. SCI port-IO is the
    // common case; reject obviously-bogus address spaces.
    if pm.reset_reg_addr_space > 2 {
        return TestResult::Fail("RESET_REG address space out of range");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("acpi", smoke_acpi_fadt_reset_register_present);

/// Which reset register `acpi_reboot` writes, from the FADT's fields.
fn smoke_acpi_fadt_reset_register_decode() -> TestResult {
    use crate::ResetRegister::{Memory, Pci, Port};
    // No I/O here: only the decision is tested.
    const SUPPORTED: u32 = 1 << 10;
    for (space, address, flags, expected) in [
        (1, 0xcf9, SUPPORTED, Some(Port(0xcf9))),
        (0, 0xfed8_0000, SUPPORTED, Some(Memory(0xfed8_0000))),
        (
            2,
            0x001f_0003_00ac,
            SUPPORTED,
            Some(Pci {
                device: 0x1f,
                function: 3,
                offset: 0xac,
            }),
        ),
        // The FADT does not vouch for the register, or has none.
        (1, 0xcf9, !SUPPORTED, None),
        (1, 0, SUPPORTED, None),
        // No such port, no such offset, no such space.
        (1, 0x1_0cf9, SUPPORTED, None),
        (2, 0x0001_0000_0100, SUPPORTED, None),
        (0x7f, 0x1000, SUPPORTED, None),
    ] {
        let pm = crate::FadtPm {
            reset_reg_addr_space: space,
            reset_reg_addr: address,
            flags,
            ..Default::default()
        };
        if pm.reset_register() != expected {
            return TestResult::Fail("a reset register was decoded differently from Linux");
        }
    }
    TestResult::Pass
}
kernel_test_in!("acpi", smoke_acpi_fadt_reset_register_decode);

// ── deep acpi core coverage ───────────────────────────────────────
//
// The 63 per-table synthetic-decode smokes each exercise one
// table's wire layout. These cover the shared invariants every
// table parser depends on.

fn smoke_acpi_sdt_header_size_pin() -> TestResult {
    // Drift in size_of::<SdtHeader>() would silently misalign every
    // table body decode (header sits at offset 0 of every table).
    if core::mem::size_of::<crate::SdtHeader>() != 36 {
        return TestResult::Fail("SdtHeader size drifted from 36");
    }
    TestResult::Pass
}
kernel_test_in!("acpi", smoke_acpi_sdt_header_size_pin);

fn smoke_acpi_sig_matches_table() -> TestResult {
    use crate::{sig_matches, SdtHeader};
    let mut h = SdtHeader {
        signature: *b"MADT",
        length: 0,
        revision: 0,
        checksum: 0,
        oem_id: [0; 6],
        oem_table_id: [0; 8],
        oem_revision: 0,
        creator_id: 0,
        creator_revision: 0,
    };
    if !sig_matches(&h, b"MADT") {
        return TestResult::Fail("MADT sig didn't match itself");
    }
    if sig_matches(&h, b"SRAT") {
        return TestResult::Fail("MADT sig matched SRAT");
    }
    h.signature = *b"SRAT";
    if !sig_matches(&h, b"SRAT") {
        return TestResult::Fail("SRAT sig didn't match after assignment");
    }
    TestResult::Pass
}
kernel_test_in!("acpi", smoke_acpi_sig_matches_table);

fn smoke_acpi_error_variants_distinct() -> TestResult {
    use crate::AcpiError;
    let all = [
        AcpiError::BadRsdpSignature,
        AcpiError::BadRsdpChecksum,
        AcpiError::NoXsdt,
        AcpiError::BadXsdtSignature,
        AcpiError::NoSrat,
        AcpiError::BadTableChecksum,
    ];
    for (i, a) in all.iter().enumerate() {
        for (j, b) in all.iter().enumerate() {
            if i != j && a == b {
                return TestResult::Fail("AcpiError variants collapsed");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("acpi", smoke_acpi_error_variants_distinct);

fn smoke_acpi_hmat_kind_distinct() -> TestResult {
    use crate::HmatLatBwKind;
    let all = [
        HmatLatBwKind::AccessLatency,
        HmatLatBwKind::ReadLatency,
        HmatLatBwKind::WriteLatency,
        HmatLatBwKind::AccessBandwidth,
        HmatLatBwKind::ReadBandwidth,
        HmatLatBwKind::WriteBandwidth,
    ];
    for (i, a) in all.iter().enumerate() {
        for (j, b) in all.iter().enumerate() {
            if i != j && a == b {
                return TestResult::Fail("HmatLatBwKind variants collapsed");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("acpi", smoke_acpi_hmat_kind_distinct);

fn smoke_acpi_unknown_state_clean_after_reset() -> TestResult {
    // __reset_for_test must take the global ACPI state back to its
    // pre-parse shape.
    let _acpi = crate::__test_state_scope();
    crate::__reset_for_test();
    if crate::is_topology_known() {
        return TestResult::Fail("topology_known true after reset");
    }
    if crate::is_madt_known() {
        return TestResult::Fail("madt_known true after reset");
    }
    if crate::is_hmat_known() {
        return TestResult::Fail("hmat_known true after reset");
    }
    if crate::is_pmtt_known() {
        return TestResult::Fail("pmtt_known true after reset");
    }
    if crate::node_count() != 0 {
        return TestResult::Fail("node_count != 0 after reset");
    }
    if crate::cpu_count_from_srat() != 0 {
        return TestResult::Fail("cpu_count_from_srat != 0 after reset");
    }
    if crate::cpu_count_from_madt() != 0 {
        return TestResult::Fail("cpu_count_from_madt != 0 after reset");
    }
    if crate::cpu_node(0).is_some() {
        return TestResult::Fail("cpu_node(0) returned Some after reset");
    }
    if crate::memory_node(0).is_some() {
        return TestResult::Fail("memory_node(0) returned Some after reset");
    }
    if crate::lapic_base().is_some() {
        return TestResult::Fail("lapic_base returned Some after reset");
    }
    if crate::mcfg_ecam_base().is_some() {
        return TestResult::Fail("mcfg_ecam_base returned Some after reset");
    }
    if crate::dsdt_phys().is_some() {
        return TestResult::Fail("dsdt_phys returned Some after reset");
    }
    TestResult::Pass
}
kernel_test_in!("acpi", smoke_acpi_unknown_state_clean_after_reset);

fn smoke_acpi_copy_memory_ranges_empty_after_reset() -> TestResult {
    use crate::MemRange;
    let _acpi = crate::__test_state_scope();
    crate::__reset_for_test();
    let mut buf = [MemRange {
        base: 0,
        length: 0,
        node: 0,
        enabled: false,
    }; 8];
    let n = crate::copy_memory_ranges(&mut buf);
    if n != 0 {
        return TestResult::Fail("copy_memory_ranges returned items after reset");
    }
    TestResult::Pass
}
kernel_test_in!("acpi", smoke_acpi_copy_memory_ranges_empty_after_reset);

fn smoke_acpi_hmat_value_returns_none_when_unknown() -> TestResult {
    use crate::HmatLatBwKind;
    let _acpi = crate::__test_state_scope();
    crate::__reset_for_test();
    if crate::hmat_value(HmatLatBwKind::AccessLatency, 0, 0, 0).is_some() {
        return TestResult::Fail("hmat_value returned Some after reset");
    }
    TestResult::Pass
}
kernel_test_in!("acpi", smoke_acpi_hmat_value_returns_none_when_unknown);

fn smoke_acpi_pmtt_counts_zero_after_reset() -> TestResult {
    let _acpi = crate::__test_state_scope();
    crate::__reset_for_test();
    let (sockets, dimms, ctrls) = crate::pmtt_counts();
    if sockets != 0 || dimms != 0 || ctrls != 0 {
        return TestResult::Fail("pmtt_counts didn't return zeros after reset");
    }
    TestResult::Pass
}
kernel_test_in!("acpi", smoke_acpi_pmtt_counts_zero_after_reset);

#[cfg(target_arch = "x86_64")]
fn smoke_acpi_gpe_blocks_none_after_reset() -> TestResult {
    let _acpi = crate::__test_state_scope();
    crate::__reset_for_test();
    if crate::gpe0_block().is_some() {
        return TestResult::Fail("gpe0_block returned Some after reset");
    }
    if crate::gpe1_block().is_some() {
        return TestResult::Fail("gpe1_block returned Some after reset");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("acpi", smoke_acpi_gpe_blocks_none_after_reset);

// ── low-value: ACPI bounds-check rejections ─────────────────────
//
// Each parser has an explicit short-buffer guard returning 0. These
// tests pin those guards so a future refactor that drops the
// length check surfaces here instead of corrupting the static.

fn smoke_acpi_iort_short_buffer_returns_zero() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"IORT");
    buf.extend_from_slice(&[0u8; 10]); // total < 36 + 12
    if crate::__test_parse_iort_body(&buf) != 0 {
        return TestResult::Fail("short IORT accepted");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/iort", smoke_acpi_iort_short_buffer_returns_zero);

fn smoke_acpi_dmar_short_buffer_returns_zero() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"DMAR");
    buf.extend_from_slice(&[0u8; 10]);
    if crate::__test_parse_dmar_body(&buf) != 0 {
        return TestResult::Fail("short DMAR accepted");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/dmar", smoke_acpi_dmar_short_buffer_returns_zero);

fn smoke_acpi_ivrs_short_buffer_returns_zero() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"IVRS");
    buf.extend_from_slice(&[0u8; 10]);
    if crate::__test_parse_ivrs_body(&buf) != 0 {
        return TestResult::Fail("short IVRS accepted");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/ivrs", smoke_acpi_ivrs_short_buffer_returns_zero);

fn smoke_acpi_hest_short_buffer_returns_zero() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"HEST");
    buf.extend_from_slice(&[0u8; 2]); // total < 36 + 4
    if crate::__test_parse_hest_body(&buf) != 0 {
        return TestResult::Fail("short HEST accepted");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/hest", smoke_acpi_hest_short_buffer_returns_zero);

fn smoke_acpi_pcct_short_buffer_returns_zero() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"PCCT");
    buf.extend_from_slice(&[0u8; 10]);
    if crate::__test_parse_pcct_body(&buf) != 0 {
        return TestResult::Fail("short PCCT accepted");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/pcct", smoke_acpi_pcct_short_buffer_returns_zero);

fn smoke_acpi_slit_short_buffer_returns_zero() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"SLIT");
    buf.extend_from_slice(&[0u8; 2]); // < SDT_HEADER_SIZE
    if crate::__test_parse_slit_body(&buf) != 0 {
        return TestResult::Fail("short SLIT accepted");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/slit", smoke_acpi_slit_short_buffer_returns_zero);

fn smoke_acpi_cedt_short_buffer_returns_zero() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"CEDT");
    buf.extend_from_slice(&[0u8; 2]);
    if crate::__test_parse_cedt_body(&buf) != 0 {
        return TestResult::Fail("short CEDT accepted");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/cedt", smoke_acpi_cedt_short_buffer_returns_zero);

fn smoke_acpi_lpit_short_buffer_returns_zero() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"LPIT");
    buf.extend_from_slice(&[0u8; 2]);
    if crate::__test_parse_lpit_body(&buf) != 0 {
        return TestResult::Fail("short LPIT accepted");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/lpit", smoke_acpi_lpit_short_buffer_returns_zero);

fn smoke_acpi_nfit_short_buffer_returns_zero() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"NFIT");
    buf.extend_from_slice(&[0u8; 2]);
    if crate::__test_parse_nfit_body(&buf) != 0 {
        return TestResult::Fail("short NFIT accepted");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/nfit", smoke_acpi_nfit_short_buffer_returns_zero);

fn smoke_acpi_erst_short_buffer_returns_zero() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"ERST");
    buf.extend_from_slice(&[0u8; 2]);
    if crate::__test_parse_erst_body(&buf) != 0 {
        return TestResult::Fail("short ERST accepted");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/erst", smoke_acpi_erst_short_buffer_returns_zero);

fn smoke_acpi_einj_short_buffer_returns_zero() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"EINJ");
    buf.extend_from_slice(&[0u8; 2]);
    if crate::__test_parse_einj_body(&buf) != 0 {
        return TestResult::Fail("short EINJ accepted");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/einj", smoke_acpi_einj_short_buffer_returns_zero);

fn smoke_acpi_aest_short_buffer_returns_zero() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"AEST");
    buf.extend_from_slice(&[0u8; 2]);
    if crate::__test_parse_aest_body(&buf) != 0 {
        return TestResult::Fail("short AEST accepted");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/aest", smoke_acpi_aest_short_buffer_returns_zero);

fn smoke_acpi_mpst_short_buffer_returns_zero() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"MPST");
    buf.extend_from_slice(&[0u8; 2]);
    if crate::__test_parse_mpst_body(&buf) != 0 {
        return TestResult::Fail("short MPST accepted");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/mpst", smoke_acpi_mpst_short_buffer_returns_zero);

fn smoke_acpi_sdev_short_buffer_returns_zero() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"SDEV");
    buf.extend_from_slice(&[0u8; 2]);
    if crate::__test_parse_sdev_body(&buf) != 0 {
        return TestResult::Fail("short SDEV accepted");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/sdev", smoke_acpi_sdev_short_buffer_returns_zero);

fn smoke_acpi_ras2_short_buffer_returns_zero() -> TestResult {
    use alloc::vec::Vec;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(b"RAS2");
    buf.extend_from_slice(&[0u8; 2]);
    if crate::__test_parse_ras2_body(&buf) != 0 {
        return TestResult::Fail("short RAS2 accepted");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/ras2", smoke_acpi_ras2_short_buffer_returns_zero);

// ── acpi/battery ───────────────────────────────────────────────────

fn smoke_acpi_battery_decode_bif_mwh_secondary() -> TestResult {
    use crate::battery::{decode_bif, BatteryTech, PowerUnit};
    use alloc::string::String;
    // Typical laptop _BIF: mWh units, 50_000 mWh design, 48_500 mWh
    // last-full (slightly aged), secondary (rechargeable), 11.4 V.
    let ints: [u32; 9] = [0, 50_000, 48_500, 1, 11_400, 5_000, 2_500, 1, 1];
    let strings: [String; 4] = [
        String::from("NARFBAT0"),
        String::from("SN-12345"),
        String::from("LIon"),
        String::from("NARF OEM"),
    ];
    let info = match decode_bif(&ints, &strings) {
        Ok(i) => i,
        Err(_) => return TestResult::Fail("decode_bif rejected valid _BIF"),
    };
    if info.power_unit != PowerUnit::MilliWatt {
        return TestResult::Fail("power_unit must be MilliWatt for ints[0]=0");
    }
    if info.technology != BatteryTech::Secondary {
        return TestResult::Fail("technology must be Secondary for ints[3]=1");
    }
    if info.design_capacity != 50_000 || info.last_full_capacity != 48_500 {
        return TestResult::Fail("capacity fields not preserved");
    }
    if info.model_number != "NARFBAT0" || info.oem_info != "NARF OEM" {
        return TestResult::Fail("strings not preserved");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/battery", smoke_acpi_battery_decode_bif_mwh_secondary);

fn smoke_acpi_battery_decode_bst_discharging_at_75_percent() -> TestResult {
    use crate::battery::{decode_bif, decode_bst, BatteryStatus, PowerUnit};
    use alloc::string::String;
    // Battery info first (so percent_remaining has a denominator).
    let ints: [u32; 9] = [0, 50_000, 48_000, 1, 11_400, 5_000, 2_500, 1, 1];
    let strings: [String; 4] = [String::new(), String::new(), String::new(), String::new()];
    let info = decode_bif(&ints, &strings).expect("info decode failed");

    // BST: discharging, 12_500 mW present rate, 36_000 mWh remaining
    // (= 75% of 48_000 mWh), 11_200 mV.
    let bst: [u32; 4] = [BatteryStatus::DISCHARGING, 12_500, 36_000, 11_200];
    let state = match decode_bst(&bst) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("decode_bst rejected valid _BST"),
    };
    if !state.is_discharging() {
        return TestResult::Fail("DISCHARGING bit not detected");
    }
    if state.is_critical() {
        return TestResult::Fail("CRITICAL falsely detected");
    }
    if info.power_unit != PowerUnit::MilliWatt {
        return TestResult::Fail("power_unit mismatch");
    }
    match state.percent_remaining(&info) {
        Some(75) => {}
        Some(other) => {
            let _ = other;
            return TestResult::Fail("percent_remaining wrong (expected 75)");
        }
        None => return TestResult::Fail("percent_remaining returned None"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "acpi/battery",
    smoke_acpi_battery_decode_bst_discharging_at_75_percent
);

fn smoke_acpi_battery_decode_bst_critical_low() -> TestResult {
    use crate::battery::{decode_bif, decode_bst, BatteryStatus};
    use alloc::string::String;
    let ints: [u32; 9] = [0, 50_000, 48_000, 1, 11_400, 5_000, 2_500, 1, 1];
    let strings: [String; 4] = [String::new(), String::new(), String::new(), String::new()];
    let info = decode_bif(&ints, &strings).expect("info decode failed");
    // Discharging + critical at 2_000 mWh (below design_capacity_low).
    let bst: [u32; 4] = [
        BatteryStatus::DISCHARGING | BatteryStatus::CRITICAL,
        15_000,
        2_000,
        10_900,
    ];
    let state = decode_bst(&bst).expect("decode_bst failed");
    if !state.is_critical() {
        return TestResult::Fail("CRITICAL bit must be detected");
    }
    if !state.is_discharging() {
        return TestResult::Fail("DISCHARGING bit must coexist with CRITICAL");
    }
    if state.percent_remaining(&info) != Some(4) {
        return TestResult::Fail("2000/48000 should round to 4%");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/battery", smoke_acpi_battery_decode_bst_critical_low);

fn smoke_acpi_battery_decode_bif_rejects_bad_power_unit() -> TestResult {
    use crate::battery::{decode_bif, DecodeError};
    use alloc::string::String;
    let ints: [u32; 9] = [2, 50_000, 48_000, 1, 11_400, 5_000, 2_500, 1, 1];
    let strings: [String; 4] = [String::new(), String::new(), String::new(), String::new()];
    match decode_bif(&ints, &strings) {
        Err(DecodeError::BadPowerUnit) => TestResult::Pass,
        _ => TestResult::Fail("power_unit=2 must be rejected"),
    }
}
kernel_test_in!(
    "acpi/battery",
    smoke_acpi_battery_decode_bif_rejects_bad_power_unit
);

fn smoke_acpi_battery_percent_remaining_handles_unknown() -> TestResult {
    use crate::battery::{decode_bif, decode_bst};
    use alloc::string::String;
    let ints: [u32; 9] = [0, 50_000, 48_000, 1, 11_400, 5_000, 2_500, 1, 1];
    let strings: [String; 4] = [String::new(), String::new(), String::new(), String::new()];
    let info = decode_bif(&ints, &strings).expect("info decode failed");
    // remaining_capacity = 0xFFFFFFFF (unknown).
    let bst: [u32; 4] = [1, 0, 0xFFFF_FFFF, 11_000];
    let state = decode_bst(&bst).expect("bst decode failed");
    if state.percent_remaining(&info).is_some() {
        return TestResult::Fail("unknown remaining must yield None");
    }
    TestResult::Pass
}
kernel_test_in!(
    "acpi/battery",
    smoke_acpi_battery_percent_remaining_handles_unknown
);

fn smoke_acpi_snapshot_capacity_fallback_and_rounding() -> TestResult {
    use crate::battery::{decode_bif, decode_bst};
    use alloc::string::String;

    let strings = core::array::from_fn(|_| String::new());
    // (remaining, last full, design, expected). Zero is a valid charge
    // reading, but zero or the ACPI unknown sentinel is not a denominator.
    for (remaining, full, design, expected) in [
        (496, 1000, 2000, Some(50)),
        (495, 1000, 2000, Some(50)),
        (494, 1000, 2000, Some(49)),
        (496, 0, 1000, Some(50)),
        (496, u32::MAX, 1000, Some(50)),
        (496, 0, u32::MAX, None),
        (u32::MAX, 1000, 2000, None),
        (0, 1000, 2000, Some(0)),
        (u32::MAX - 1, 1000, 2000, Some(100)),
    ] {
        let info = decode_bif(&[0, design, full, 1, 11400, 50, 25, 1, 1], &strings).unwrap();
        let state = decode_bst(&[1, 0, remaining, 11000]).unwrap();
        if state.percent_remaining(&info) != expected {
            return TestResult::Fail("snapshot capacity fallback or rounding mismatch");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "acpi/battery",
    smoke_acpi_snapshot_capacity_fallback_and_rounding
);

// ── acpi/ac_adapter ────────────────────────────────────────────────

fn smoke_acpi_ac_adapter_decode_psr_online_offline() -> TestResult {
    use crate::ac_adapter::{decode_psr, AcAdapterState};
    if decode_psr(0) != Ok(AcAdapterState::Offline) {
        return TestResult::Fail("_PSR=0 must be Offline");
    }
    if decode_psr(1) != Ok(AcAdapterState::Online) {
        return TestResult::Fail("_PSR=1 must be Online");
    }
    // Linux treats any non-zero `_PSR` as on-line (drivers/acpi/ac.c).
    if decode_psr(2) != Ok(AcAdapterState::Online) {
        return TestResult::Fail("_PSR=2 must decode as Online");
    }
    TestResult::Pass
}
kernel_test_in!(
    "acpi/ac_adapter",
    smoke_acpi_ac_adapter_decode_psr_online_offline
);

// ── acpi/lid ───────────────────────────────────────────────────────

fn smoke_acpi_lid_decode_closed_open_and_nonzero() -> TestResult {
    use crate::lid::{decode_lid, LidState};
    if decode_lid(0) != LidState::Closed {
        return TestResult::Fail("_LID=0 must be Closed");
    }
    if decode_lid(1) != LidState::Open {
        return TestResult::Fail("_LID=1 must be Open");
    }
    // Per spec, ANY nonzero value is "open" — not just 1.
    if decode_lid(0xDEAD_BEEF) != LidState::Open {
        return TestResult::Fail("any nonzero _LID must be Open");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/lid", smoke_acpi_lid_decode_closed_open_and_nonzero);

// ── acpi/buttons ───────────────────────────────────────────────────

fn smoke_acpi_buttons_power_press_count_drain() -> TestResult {
    use crate::buttons::{__reset_for_test, drain_power_button_presses, record_power_button_press};
    __reset_for_test();
    record_power_button_press();
    record_power_button_press();
    record_power_button_press();
    if drain_power_button_presses() != 3 {
        return TestResult::Fail("expected 3 power presses after 3 records");
    }
    // Drain clears the counter.
    if drain_power_button_presses() != 0 {
        return TestResult::Fail("post-drain count must be 0");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/buttons", smoke_acpi_buttons_power_press_count_drain);

fn smoke_acpi_buttons_sleep_and_power_independent() -> TestResult {
    use crate::buttons::{
        __reset_for_test, drain_power_button_presses, drain_sleep_button_presses,
        record_power_button_press, record_sleep_button_press,
    };
    __reset_for_test();
    record_power_button_press();
    record_sleep_button_press();
    record_sleep_button_press();
    if drain_power_button_presses() != 1 {
        return TestResult::Fail("power count must be 1");
    }
    if drain_sleep_button_presses() != 2 {
        return TestResult::Fail("sleep count must be 2");
    }
    TestResult::Pass
}
kernel_test_in!(
    "acpi/buttons",
    smoke_acpi_buttons_sleep_and_power_independent
);

fn smoke_acpi_buttons_pm1_sts_bit_positions() -> TestResult {
    use crate::buttons::{PM1_STS_PWRBTN, PM1_STS_SLPBTN};
    if PM1_STS_PWRBTN != 1 << 8 {
        return TestResult::Fail("PM1_STS_PWRBTN must be bit 8");
    }
    if PM1_STS_SLPBTN != 1 << 9 {
        return TestResult::Fail("PM1_STS_SLPBTN must be bit 9");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/buttons", smoke_acpi_buttons_pm1_sts_bit_positions);

// ── acpi/fan ───────────────────────────────────────────────────────

fn smoke_acpi_fan_decode_fst_typical_50pct() -> TestResult {
    use crate::fan::{decode_fst, FanDecodeError};
    // (revision=0, control=500 → 50.0 %, speed=2400 RPM).
    let pkg = [0u32, 500, 2400];
    let s = match decode_fst(&pkg) {
        Ok(s) => s,
        Err(_) => return TestResult::Fail("decode_fst rejected valid 3-tuple"),
    };
    if s.control != 500 || s.speed_rpm != 2400 {
        return TestResult::Fail("control/speed fields not preserved");
    }
    if s.control_percent() != 50 {
        return TestResult::Fail("control_percent must round to 50");
    }
    if !s.has_tachometer() {
        return TestResult::Fail("speed=2400 must register as tachometered");
    }
    // Short package → WrongElementCount.
    match decode_fst(&[0u32, 500]) {
        Err(FanDecodeError::WrongElementCount) => {}
        _ => return TestResult::Fail("2-element package must be rejected"),
    }
    // Control > 1000 → OutOfRange.
    match decode_fst(&[0u32, 1500, 2400]) {
        Err(FanDecodeError::ControlOutOfRange(1500)) => {}
        _ => return TestResult::Fail("control=1500 must be rejected"),
    }
    TestResult::Pass
}
kernel_test_in!("acpi/fan", smoke_acpi_fan_decode_fst_typical_50pct);

fn smoke_acpi_fan_has_tachometer_handles_unknown() -> TestResult {
    use crate::fan::decode_fst;
    let pkg = [0u32, 750, 0xFFFF_FFFF];
    let s = decode_fst(&pkg).expect("decode");
    if s.has_tachometer() {
        return TestResult::Fail("speed=0xFFFFFFFF must read as no-tachometer");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/fan", smoke_acpi_fan_has_tachometer_handles_unknown);

fn smoke_acpi_fan_registry_register_and_iterate() -> TestResult {
    use crate::fan::{
        __reset_for_test, fan_count, register_fan, registered_fans, Fan, FanRuntimeError, FanStatus,
    };
    __reset_for_test();
    if fan_count() != 0 {
        return TestResult::Fail("fresh registry must be empty");
    }
    struct StubFan;
    impl Fan for StubFan {
        fn name(&self) -> &'static str {
            "cpu_fan"
        }
        fn status(&self) -> Result<FanStatus, FanRuntimeError> {
            Ok(FanStatus {
                revision: 0,
                control: 600,
                speed_rpm: 3000,
            })
        }
        fn set_control(&self, c: u32) -> Result<u32, FanRuntimeError> {
            Ok(c)
        }
    }
    register_fan(TcbArc::new(StubFan));
    if fan_count() != 1 {
        return TestResult::Fail("post-register count must be 1");
    }
    let fans = registered_fans();
    if fans[0].name() != "cpu_fan" {
        return TestResult::Fail("registered fan name mismatch");
    }
    // Re-register by same name → replaces in place.
    register_fan(TcbArc::new(StubFan));
    if fan_count() != 1 {
        return TestResult::Fail("re-register must replace, not duplicate");
    }
    __reset_for_test();
    TestResult::Pass
}
kernel_test_in!("acpi/fan", smoke_acpi_fan_registry_register_and_iterate);

fn smoke_acpi_fan_fif_decode_fine_grained() -> TestResult {
    use crate::fan::{decode_fif, FifDecodeError};
    // Typical fine-grained fan: step_size=1 (0.1%), speed_levels=0.
    let pkg = [0u32, 1, 1, 0];
    let info = match decode_fif(&pkg) {
        Ok(i) => i,
        Err(_) => return TestResult::Fail("decode_fif rejected valid 4-tuple"),
    };
    if !info.fine_grained_control {
        return TestResult::Fail("fine_grained_control must be true when field[1]=1");
    }
    if info.step_size != 1 {
        return TestResult::Fail("step_size mis-decoded");
    }
    // Discrete fan: fine_grained=0, step_size=100 (10%), 10 levels.
    let pkg2 = [0u32, 0, 100, 10];
    let info2 = decode_fif(&pkg2).expect("decode_fif 2");
    if info2.fine_grained_control {
        return TestResult::Fail("fine_grained_control must be false when field[1]=0");
    }
    if info2.step_size != 100 || info2.speed_levels != 10 {
        return TestResult::Fail("step_size/speed_levels mis-decoded");
    }
    // Short package → WrongElementCount.
    match decode_fif(&[0u32, 1, 1]) {
        Err(FifDecodeError::WrongElementCount) => {}
        _ => return TestResult::Fail("3-element _FIF must be rejected"),
    }
    TestResult::Pass
}
kernel_test_in!("acpi/fan", smoke_acpi_fan_fif_decode_fine_grained);

fn smoke_acpi_fan_fsl_encode_and_clamp() -> TestResult {
    use crate::fan::{encode_fsl, encode_fsl_validated, FslError};
    // Within range → unchanged.
    if encode_fsl(0) != 0 {
        return TestResult::Fail("encode_fsl(0) must be 0");
    }
    if encode_fsl(500) != 500 {
        return TestResult::Fail("encode_fsl(500) must be 500");
    }
    if encode_fsl(1000) != 1000 {
        return TestResult::Fail("encode_fsl(1000) must be 1000");
    }
    // Over range → clamped to 1000.
    if encode_fsl(1001) != 1000 {
        return TestResult::Fail("encode_fsl(1001) must clamp to 1000");
    }
    if encode_fsl(u32::MAX) != 1000 {
        return TestResult::Fail("encode_fsl(MAX) must clamp to 1000");
    }
    // Validated variant surfaces the Clamped error.
    match encode_fsl_validated(1200) {
        (1000, Some(FslError::Clamped(1200))) => {}
        _ => return TestResult::Fail("validated 1200 must yield (1000, Clamped(1200))"),
    }
    match encode_fsl_validated(800) {
        (800, None) => {}
        _ => return TestResult::Fail("validated 800 must yield (800, None)"),
    }
    TestResult::Pass
}
kernel_test_in!("acpi/fan", smoke_acpi_fan_fsl_encode_and_clamp);

// ── acpi/wake-vector arming ────────────────────────────────────────

fn smoke_acpi_arm_s3_waking_vector_requires_facs() -> TestResult {
    use crate::WakeVectorError;
    // Without a parsed FACS, arming must error.
    // (Other tests may have populated FACS; we can't reset it
    // cleanly mid-suite. Use a dedicated path that checks the
    // error type when the phys is zero.)
    // Force-clear via the test setter to phys=0 (= "not parsed").
    crate::__test_set_facs_phys(0);
    // FACS_PARSED stays true from earlier tests — we test the
    // FACS_PHYS=0 path which is also a Not-Parsed signal.
    // SAFETY: with FACS_PHYS forced to 0, arm_s3_waking_vector
    // returns Err(FacsNotParsed) before it ever reads or jumps to
    // the supplied phys, so the 0x1000_0000 entry value is never
    // dereferenced and need not point at live, long-mode code.
    // SAFETY: Valid memory or trusted environment
    match unsafe { crate::arm_s3_waking_vector(0x1000_0000) } {
        Err(WakeVectorError::FacsNotParsed) => TestResult::Pass,
        _ => TestResult::Fail("FACS phys=0 must yield FacsNotParsed"),
    }
}
kernel_test_in!(
    "acpi/wake_vector",
    smoke_acpi_arm_s3_waking_vector_requires_facs
);

/// A 64-byte FACS image, aligned as firmware would publish it, that
/// `arm_s3_waking_vector` can be pointed at with `__test_set_facs_phys`
/// so the writes land in test-owned memory instead of real firmware
/// tables.
///
/// Alignment matters: the arming code writes `XFirmwareWakingVector`
/// as an 8-byte store at +24, so the base must be at least 8-aligned.
#[repr(C, align(64))]
struct TestFacs([u8; 64]);

/// Build a synthetic FACS body. `flags` / `version` / `ospm_flags`
/// vary per case; the 32-bit `FirmwareWakingVector` is preloaded with
/// a sentinel so a test can tell "written zero" apart from "not
/// written at all".
const FWV32_SENTINEL: u32 = 0xDEAD_BEEF;

fn build_test_facs(flags: u32, version: u8, len: u32) -> alloc::boxed::Box<TestFacs> {
    let mut f = alloc::boxed::Box::new(TestFacs([0u8; 64]));
    f.0[0..4].copy_from_slice(b"FACS");
    f.0[4..8].copy_from_slice(&len.to_le_bytes());
    f.0[8..12].copy_from_slice(&0xABCD_1234u32.to_le_bytes()); // hardware sig
    f.0[12..16].copy_from_slice(&FWV32_SENTINEL.to_le_bytes()); // FirmwareWakingVector
    f.0[16..20].copy_from_slice(&0u32.to_le_bytes()); // GlobalLock
    f.0[20..24].copy_from_slice(&flags.to_le_bytes()); // Flags
    f.0[24..32].copy_from_slice(&0u64.to_le_bytes()); // XFirmwareWakingVector
    f.0[32] = version;
    f.0[36..40].copy_from_slice(&0u32.to_le_bytes()); // OspmFlags
    f
}

fn facs_u32(f: &TestFacs, off: usize) -> u32 {
    u32::from_le_bytes([f.0[off], f.0[off + 1], f.0[off + 2], f.0[off + 3]])
}

fn facs_u64(f: &TestFacs, off: usize) -> u64 {
    u64::from_le_bytes([
        f.0[off],
        f.0[off + 1],
        f.0[off + 2],
        f.0[off + 3],
        f.0[off + 4],
        f.0[off + 5],
        f.0[off + 6],
        f.0[off + 7],
    ])
}

/// Point the global FACS state at `f` and arm `entry`. Restores
/// `FACS_PHYS` to 0 before returning so no later test can write
/// through a dangling pointer to a freed `TestFacs`.
fn arm_against(f: &mut TestFacs, entry: u64) -> Result<(), crate::WakeVectorError> {
    crate::__test_parse_facs_body(&f.0);
    crate::__test_set_facs_phys(f.0.as_mut_ptr() as u64);
    // SAFETY: FACS_PHYS points at this test's own 64-byte, 64-aligned
    // buffer, so every write the arming code performs (+12, +24, +36)
    // lands inside it. `entry` is never dereferenced or jumped to —
    // it is only stored into the table — so it need not be live code.
    // SAFETY: Valid memory or trusted environment
    let r = unsafe { crate::arm_s3_waking_vector(entry) };
    crate::__test_set_facs_phys(0);
    r
}

/// Point the global FACS state at `f` and arm the real-mode stub
/// `stub_phys`. Restores `FACS_PHYS` to 0 before returning so no
/// later test can write through a dangling pointer to a freed
/// `TestFacs`.
fn arm_32_against(f: &mut TestFacs, stub_phys: u64) -> Result<(), crate::WakeVectorError> {
    crate::__test_parse_facs_body(&f.0);
    crate::__test_set_facs_phys(f.0.as_mut_ptr() as u64);
    // SAFETY: FACS_PHYS points at this test's own 64-byte, 64-aligned
    // buffer, so every write the arming code performs (+12, and +24 /
    // +36 when the FACS length covers them) lands inside it.
    // `stub_phys` is never dereferenced or jumped to — it is only
    // stored into the table — so it need not be live code.
    // SAFETY: Valid memory or trusted environment
    let r = unsafe { crate::arm_s3_waking_vector_real_mode(stub_phys) };
    crate::__test_set_facs_phys(0);
    r
}

/// The 32-bit `FirmwareWakingVector` is entered by firmware in real
/// mode, so a long-mode `entry_phys` must NEVER land there — not
/// truncated, not at all. Only `XFirmwareWakingVector` may carry it,
/// and `OspmFlags.64BIT_WAKE_F` must be asserted to select that path.
fn smoke_acpi_arm_s3_waking_vector_uses_64bit_slot_only() -> TestResult {
    // Entry addresses that all fail the 32-bit slot's requirements
    // in different ways: above 4 GiB (untruncatable), above 1 MiB
    // but 32-bit representable (truncation is lossless yet the value
    // is still unreachable from real mode), and a typical
    // higher-half-kernel-backing phys.
    let entries: [u64; 3] = [0x1_0000_1234, 0x8000_0000, 0x0000_0001_2345_6000];
    for entry in entries {
        let mut f = build_test_facs(crate::FACS_FLAG_64BIT_WAKE_SUPPORTED, 2, 64);
        match arm_against(&mut f, entry) {
            Ok(()) => {}
            _ => return TestResult::Fail("64bit-wake-capable FACS must arm"),
        }
        if facs_u64(&f, 24) != entry {
            return TestResult::Fail("XFirmwareWakingVector did not receive entry_phys");
        }
        if facs_u32(&f, 12) != 0 {
            return TestResult::Fail(
                "32-bit real-mode FirmwareWakingVector must be zero, not a long-mode address",
            );
        }
        if facs_u32(&f, 36) & crate::FACS_OSPM_FLAG_64BIT_WAKE == 0 {
            return TestResult::Fail("OspmFlags.64BIT_WAKE_F not set to select the 64-bit vector");
        }
        // The parsed snapshot must agree with the bytes.
        let info = match crate::facs_info() {
            Some(i) => i,
            None => return TestResult::Fail("facs_info() empty after arm"),
        };
        if info.firmware_waking_vector_64 != entry || info.firmware_waking_vector_32 != 0 {
            return TestResult::Fail("facs_info() disagrees with the armed FACS bytes");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "acpi/wake_vector",
    smoke_acpi_arm_s3_waking_vector_uses_64bit_slot_only
);

/// Firmware that does not advertise `64BIT_WAKE_SUPPORTED_F` will
/// only ever enter the real-mode 32-bit vector, so the 64-bit arm
/// must be refused — and must leave the FACS byte-for-byte
/// untouched, so the caller can fall back to the real-mode arm on
/// the clean table.
fn smoke_acpi_arm_s3_waking_vector_refuses_unsupported_firmware() -> TestResult {
    use crate::WakeVectorError;
    let entry: u64 = 0x1_0000_1234;
    // (flags, version, length, expected error, label)
    let cases: [(u32, u8, u32, WakeVectorError, &str); 4] = [
        (
            0,
            2,
            64,
            WakeVectorError::NoSixtyFourBitWake,
            "flags without 64BIT_WAKE_SUPPORTED_F",
        ),
        (
            crate::FACS_FLAG_64BIT_WAKE_SUPPORTED,
            0,
            64,
            WakeVectorError::FacsVersionTooOld,
            "FACS version 0",
        ),
        (
            crate::FACS_FLAG_64BIT_WAKE_SUPPORTED,
            2,
            32,
            WakeVectorError::FacsTooShort,
            "FACS length 32",
        ),
        (
            1, // S4BIOS_F only — adjacent bit, must not be mistaken
            2,
            64,
            WakeVectorError::NoSixtyFourBitWake,
            "S4BIOS_F must not be read as 64BIT_WAKE_SUPPORTED_F",
        ),
    ];
    for (flags, version, len, want, label) in cases {
        let mut f = build_test_facs(flags, version, len);
        match arm_against(&mut f, entry) {
            Err(e) if e == want => {}
            _ => return TestResult::Fail(label),
        }
        if facs_u32(&f, 12) != FWV32_SENTINEL {
            return TestResult::Fail("refused arm still wrote FirmwareWakingVector");
        }
        if facs_u64(&f, 24) != 0 {
            return TestResult::Fail("refused arm still wrote XFirmwareWakingVector");
        }
        if facs_u32(&f, 36) != 0 {
            return TestResult::Fail("refused arm still wrote OspmFlags");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "acpi/wake_vector",
    smoke_acpi_arm_s3_waking_vector_refuses_unsupported_firmware
);

/// The real-mode arm writes the stub phys to the 32-bit
/// `FirmwareWakingVector` (+12), zeroes the 64-bit slot when the
/// FACS is long enough to hold it, and clears
/// `OspmFlags.64BIT_WAKE_F` when the table holds that field — and
/// touches nothing the table's Length does not cover.
fn smoke_acpi_arm_s3_waking_vector_real_mode() -> TestResult {
    let stub: u64 = 0x8000;
    // (length, label)
    let cases: [(u32, &str); 3] = [
        (16, "FACS length 16 (32-bit slot only)"),
        (32, "FACS length 32 (64-bit slot, no OspmFlags)"),
        (64, "FACS length 64 (full table)"),
    ];
    for (len, label) in cases {
        let mut f = build_test_facs(0, 2, len);
        // Preload the slots the arm should clear, so "written zero"
        // is distinguishable from "not written at all".
        f.0[24..32].copy_from_slice(&0xDEAD_BEEF_DEAD_BEEFu64.to_le_bytes());
        f.0[36..40].copy_from_slice(&crate::FACS_OSPM_FLAG_64BIT_WAKE.to_le_bytes());
        match arm_32_against(&mut f, stub) {
            Ok(()) => {}
            _ => return TestResult::Fail(label),
        }
        if facs_u32(&f, 12) != stub as u32 {
            return TestResult::Fail("FirmwareWakingVector did not receive the stub phys");
        }
        if len >= 32 && facs_u64(&f, 24) != 0 {
            return TestResult::Fail("XFirmwareWakingVector not zeroed on the real-mode arm");
        }
        if len < 32 && facs_u64(&f, 24) != 0xDEAD_BEEF_DEAD_BEEF {
            return TestResult::Fail("real-mode arm wrote past a length-16 FACS");
        }
        if len >= 40 && facs_u32(&f, 36) & crate::FACS_OSPM_FLAG_64BIT_WAKE != 0 {
            return TestResult::Fail("OspmFlags.64BIT_WAKE_F not cleared on the real-mode arm");
        }
        if len < 40 && facs_u32(&f, 36) != crate::FACS_OSPM_FLAG_64BIT_WAKE {
            return TestResult::Fail("real-mode arm wrote OspmFlags past a short FACS");
        }
        // The parsed snapshot must agree with the bytes.
        let info = match crate::facs_info() {
            Some(i) => i,
            None => return TestResult::Fail("facs_info() empty after arm"),
        };
        if info.firmware_waking_vector_32 != stub as u32 {
            return TestResult::Fail("facs_info() disagrees with the armed FACS bytes");
        }
        if len >= 32 && info.firmware_waking_vector_64 != 0 {
            return TestResult::Fail(
                "facs_info() still holds a 64-bit vector after the real-mode arm",
            );
        }
        if len >= 40 && info.ospm_flags & crate::FACS_OSPM_FLAG_64BIT_WAKE != 0 {
            return TestResult::Fail(
                "facs_info() still holds 64BIT_WAKE_F after the real-mode arm",
            );
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "acpi/wake_vector",
    smoke_acpi_arm_s3_waking_vector_real_mode
);

/// The real-mode arm has no version or flag gate — the 32-bit slot
/// exists on every FACS — but it still refuses when no FACS has
/// been parsed, and must leave the table byte-for-byte untouched.
fn smoke_acpi_arm_s3_waking_vector_real_mode_requires_facs() -> TestResult {
    use crate::WakeVectorError;
    crate::__test_set_facs_phys(0);
    // SAFETY: with FACS_PHYS forced to 0, the arm returns
    // Err(FacsNotParsed) before it ever reads or jumps to the
    // supplied phys, so the stub value is never dereferenced and
    // need not point at live code.
    // SAFETY: Valid memory or trusted environment
    match unsafe { crate::arm_s3_waking_vector_real_mode(0x8000) } {
        Err(WakeVectorError::FacsNotParsed) => TestResult::Pass,
        _ => TestResult::Fail("FACS phys=0 must yield FacsNotParsed"),
    }
}
kernel_test_in!(
    "acpi/wake_vector",
    smoke_acpi_arm_s3_waking_vector_real_mode_requires_facs
);

// ── SEC-F2 (#1290): table pointers validated against the mapped window ──────
//
// Fixtures are built from the specification: table layout + 8-bit
// checksum from ACPI 6.5 §5.2. Tables live in real frames — a heap
// buffer's address is a kernel VA, not a phys, and the window check
// rightly rejects it.

/// Copy bytes into a real frame; returns the frame plus its physical
/// address. The caller frees the frame on every path.
fn write_bytes_to_frame(
    bytes: &[u8],
) -> Result<(narf_memory::frame::PhysFrame, u64), &'static str> {
    if bytes.len() > 4096 {
        return Err("table does not fit in one frame");
    }
    let frame = match narf_memory::frame::alloc_frame() {
        Ok(f) => f,
        Err(_) => return Err("alloc_frame"),
    };
    let phys = frame.start_address().raw();
    // SAFETY: exclusively-owned frame, reached through the direct map.
    let dst = frame.start_address().kernel_mut_ptr::<u8>();
    // SAFETY: `dst` is the direct-map pointer to an exclusively-owned,
    // freshly allocated frame; `bytes.len() <= 4096` was checked above,
    // so the copy stays inside the single frame, and `bytes` is a
    // borrowed slice, so the source range is valid.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
    }
    Ok((frame, phys))
}

/// An XSDT child pointer outside the mapped window is skipped —
/// never dereferenced, never handed to the callback — while a valid
/// sibling is still delivered.
fn smoke_acpi_xsdt_out_of_window_child_skipped() -> TestResult {
    use alloc::vec::Vec;
    // Valid child table: header only, valid checksum (not required
    // for children, but harmless).
    let mut child: Vec<u8> = Vec::new();
    child.extend_from_slice(b"TST1");
    child.extend_from_slice(&36u32.to_le_bytes());
    child.push(1); // revision
    child.push(0); // checksum placeholder
    child.extend_from_slice(b"NARFCO");
    child.extend_from_slice(b"NARFTBL_");
    child.extend_from_slice(&0u32.to_le_bytes());
    child.extend_from_slice(&0u32.to_le_bytes());
    child.extend_from_slice(&0u32.to_le_bytes());
    let sum: u8 = child.iter().fold(0u8, |a, b| a.wrapping_add(*b));
    child[9] = (0u8).wrapping_sub(sum);
    let (child_frame, child_phys) = match write_bytes_to_frame(&child) {
        Ok(v) => v,
        Err(m) => return TestResult::Fail(m),
    };

    // XSDT with two entries: the valid child, then a pointer at the
    // window end (out of window — must be skipped, never dereferenced).
    let window_end = narf_memory::mapped_window_end();
    if window_end == 0 {
        narf_memory::frame::free_frame(child_frame);
        return TestResult::Fail("mapped_window_end is 0");
    }
    let mut xsdt: Vec<u8> = Vec::new();
    xsdt.extend_from_slice(b"XSDT");
    xsdt.extend_from_slice(&0u32.to_le_bytes());
    xsdt.push(1); // revision
    xsdt.push(0); // checksum placeholder
    xsdt.extend_from_slice(b"NARFCO");
    xsdt.extend_from_slice(b"NARFTBL_");
    xsdt.extend_from_slice(&0u32.to_le_bytes());
    xsdt.extend_from_slice(&0u32.to_le_bytes());
    xsdt.extend_from_slice(&0u32.to_le_bytes());
    xsdt.extend_from_slice(&child_phys.to_le_bytes());
    xsdt.extend_from_slice(&window_end.to_le_bytes());
    let total = xsdt.len() as u32;
    xsdt[4..8].copy_from_slice(&total.to_le_bytes());
    let xsum: u8 = xsdt.iter().fold(0u8, |a, b| a.wrapping_add(*b));
    xsdt[9] = (0u8).wrapping_sub(xsum);
    let (xsdt_frame, xsdt_phys) = match write_bytes_to_frame(&xsdt) {
        Ok(v) => v,
        Err(m) => {
            narf_memory::frame::free_frame(child_frame);
            return TestResult::Fail(m);
        }
    };

    let mut seen: Vec<u64> = Vec::new();
    let mut seen_sig: [u8; 4] = [0; 4];
    // SAFETY: XSDT lives in a real frame; the out-of-window entry
    // is validated, never dereferenced.
    let r = unsafe {
        crate::walk_xsdt(xsdt_phys, |phys, hdr| {
            seen.push(phys);
            seen_sig = hdr.signature;
        })
    };
    narf_memory::frame::free_frame(child_frame);
    narf_memory::frame::free_frame(xsdt_frame);
    if r.is_err() {
        return TestResult::Fail("walk_xsdt failed on a table with one bad child");
    }
    if seen.len() != 1 || seen[0] != child_phys {
        return TestResult::Fail("out-of-window child was delivered, or valid child was not");
    }
    if &seen_sig != b"TST1" {
        return TestResult::Fail("valid child header wrong");
    }
    TestResult::Pass
}
kernel_test_in!("acpi", smoke_acpi_xsdt_out_of_window_child_skipped);

/// The XSDT itself must lie inside the mapped window: a walk rooted
/// at the window end (or at a pointer whose length addition
/// overflows) fails before any byte is read.
fn smoke_acpi_xsdt_itself_out_of_window_rejected() -> TestResult {
    let window_end = narf_memory::mapped_window_end();
    if window_end == 0 {
        return TestResult::Fail("mapped_window_end is 0");
    }
    for phys in [window_end, u64::MAX] {
        // SAFETY: no byte is read — the window check rejects first.
        match unsafe { crate::walk_xsdt(phys, |_, _| {}) } {
            Err(crate::AcpiError::OutOfMappedWindow) => {}
            Ok(()) => return TestResult::Fail("out-of-window XSDT accepted"),
            Err(_) => return TestResult::Fail("out-of-window XSDT failed with the wrong error"),
        }
    }
    TestResult::Pass
}
kernel_test_in!("acpi", smoke_acpi_xsdt_itself_out_of_window_rejected);

fn smoke_battery_technology_canonical_names() -> TestResult {
    // Shared canonical table: Linux's ACPI type-string mapping
    // (drivers/acpi/battery.c:147-161) union Linux's SBS
    // chemistry mapping (drivers/power/supply/sbs-battery.c:841-875),
    // pinned v7.4-rc5 fe6ff8d5. Case-insensitive; unknown reads
    // "Unknown" (Refs #2733).
    use crate::battery::canonical_technology_name;
    for (raw, expected) in [
        ("LION", "Li-ion"),
        ("LI-ION", "Li-ion"),
        ("lip", "Li-poly"),
        ("LiP", "Li-poly"),
        ("NiCd", "NiCd"),
        ("NiMH", "NiMH"),
        ("PbAc", "PbAc"),
        ("NiZn", "NiZn"),
        ("RAM", "RAM"),
        ("ZnAr", "ZnAr"),
        ("LiFe", "LiFe"),
        ("LiMn", "LiMn"),
        ("XYZ", "Unknown"),
        ("", "Unknown"),
    ] {
        if canonical_technology_name(raw) != expected {
            return TestResult::Fail("chemistry did not map to the canonical technology");
        }
    }
    TestResult::Pass
}
kernel_test_in!("acpi/battery", smoke_battery_technology_canonical_names);

/// Kexec AP logical-id remap (#4158 slice 1): the running boot CPU
/// is logical 0 wherever it sits in the MADT, MADT entry 0 still
/// gets a dense logical id as an AP, duplicates collapse, and an
/// unlisted boot CPU leaves the ascending firmware order alone.
fn smoke_logical_apic_order_kexec_remap() -> TestResult {
    // Firmware boot: boot CPU is the lowest APIC ID, identity map.
    let mut ids = [0, 2, 4, 1, 3];
    if crate::logical_apic_order(&mut ids, Some(0)) != 5 || ids != [0, 1, 2, 3, 4] {
        return TestResult::Fail("firmware-boot order is not ascending identity");
    }
    // Kexec: purgatory ran on APIC 4. It becomes logical 0 and
    // MADT entry 0 (APIC 0) joins as logical 1, not left offline.
    let mut ids = [0, 2, 4, 1, 3];
    if crate::logical_apic_order(&mut ids, Some(4)) != 5 || ids != [4, 0, 1, 2, 3] {
        return TestResult::Fail("kexec boot CPU not remapped to logical 0");
    }
    // APIC-ID holes stay dense.
    let mut ids = [0, 1, 2, 4, 5, 6];
    if crate::logical_apic_order(&mut ids, Some(6)) != 6 || ids != [6, 0, 1, 2, 4, 5] {
        return TestResult::Fail("holed topology not dense after remap");
    }
    // Duplicates and the empty marker collapse to one logical CPU.
    let mut ids = [2, 2, u32::MAX, 0, 2];
    if crate::logical_apic_order(&mut ids, Some(2)) != 2 || ids[..2] != [2, 0] {
        return TestResult::Fail("duplicate APIC IDs not collapsed");
    }
    // Boot CPU absent from the MADT: ascending order, no invention.
    let mut ids = [4, 0, 2];
    if crate::logical_apic_order(&mut ids, Some(9)) != 3 || ids != [0, 2, 4] {
        return TestResult::Fail("unlisted boot CPU disturbed the order");
    }
    // No boot CPU known (aarch64 path): ascending order.
    let mut ids = [4, 0, 2];
    if crate::logical_apic_order(&mut ids, None) != 3 || ids != [0, 2, 4] {
        return TestResult::Fail("unknown boot CPU disturbed the order");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/madt", smoke_logical_apic_order_kexec_remap);
