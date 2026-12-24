// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-domain IOMMU translation smokes (`io/iommu/perdomain`).
//!
//! Driven through [`crate::iommu_model::ModelIommu`], a software backend
//! that walks NARF's real page tables but has no silicon behind it. These
//! prove the IOVA allocator, PTE encodings and the strict
//! unmap → invalidate → wait → free ordering; they do not prove any
//! AMD-Vi / VT-d / SMMU hardware behaviour.

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::id::DomainId;

use crate::iommu::{self, Bdf, IommuDomain, IommuPerms, PageTableFormat};
use crate::iommu_model::{ModelEvent, ModelIommu};
use crate::iova::IovaAllocator;
use crate::{
    alloc_coherent, alloc_coherent_for, alloc_coherent_masked, alloc_coherent_masked_unzeroed,
    DmaDevice, IoError,
};

static MODEL: ModelIommu = ModelIommu::new(PageTableFormat::AmdV1);
static MODEL_VTD: ModelIommu = ModelIommu::new(PageTableFormat::VtdSecondStage);

/// Run `f` in PerDomain mode with `model`, always restoring Disabled mode.
fn with_model(
    model: &'static ModelIommu,
    f: impl FnOnce() -> Result<(), &'static str>,
) -> TestResult {
    if model.install().is_err() {
        iommu::__reset_for_test();
        return TestResult::Fail("enable_per_domain refused");
    }
    let r = f();
    iommu::__reset_for_test();
    model.clear();
    match r {
        Ok(()) => TestResult::Pass,
        Err("frame allocator unavailable") => TestResult::Skip("frame allocator unavailable"),
        Err(e) => TestResult::Fail(e),
    }
}

fn iova_alloc_size_aligned_top_down() -> TestResult {
    let mut a = IovaAllocator::new(0, 1 << 20);
    let Some(first) = a.alloc(3, u64::MAX, true) else {
        return TestResult::Fail("alloc failed");
    };
    // 3 pages round to a 4-page alignment, placed at the top.
    if first % 4 != 0 || first + 3 > (1 << 20) - 1 || first + 4 != 1 << 20 {
        return TestResult::Fail("3-page alloc not 4-aligned at the top");
    }
    let Some(second) = a.alloc(16, 0xFFFF, true) else {
        return TestResult::Fail("limited alloc failed");
    };
    if second % 16 != 0 || second + 15 > 0xFFFF {
        return TestResult::Fail("limited alloc misaligned or above limit");
    }
    if a.alloc(1, 0, false).is_some() {
        return TestResult::Fail("pfn 0 handed out");
    }
    TestResult::Pass
}
kernel_test_in!("io/iommu/perdomain", iova_alloc_size_aligned_top_down);

fn iova_alloc_exhaustion_and_reserve() -> TestResult {
    // pfns 1..=8 allocatable.
    let mut a = IovaAllocator::new(1, 9);
    if a.alloc(4, u64::MAX, true) != Some(4) {
        return TestResult::Fail("first aligned 4-page block not at pfn 4");
    }
    if a.alloc(4, u64::MAX, true).is_some() {
        return TestResult::Fail("aligned block below start_pfn handed out");
    }
    if a.alloc(2, u64::MAX, true) != Some(2) {
        return TestResult::Fail("2-page block not at pfn 2");
    }
    a.reserve(8, 8);
    if a.alloc(1, u64::MAX, false) != Some(1) {
        return TestResult::Fail("last free pfn not handed out");
    }
    if a.alloc(1, u64::MAX, false).is_some() {
        return TestResult::Fail("exhausted allocator handed out a pfn");
    }
    if a.free(4) != Some(4) || a.alloc(4, u64::MAX, true) != Some(4) {
        return TestResult::Fail("freed block not reusable");
    }
    if a.alloc_fixed(3, 1) {
        return TestResult::Fail("fixed alloc over a live range");
    }
    TestResult::Pass
}
kernel_test_in!("io/iommu/perdomain", iova_alloc_exhaustion_and_reserve);

fn pte_encodings_match_linux_generic_pt() -> TestResult {
    let amd = PageTableFormat::AmdV1;
    let vtd = PageTableFormat::VtdSecondStage;
    // amdv1pt_install_table: PR | NextLevel(level-1) | OA | IR | IW.
    if amd.table_entry(4, 0x1234_5000) != (1 | (3 << 9) | 0x1234_5000 | (1 << 61) | (1 << 62)) {
        return TestResult::Fail("AMD v1 table entry");
    }
    // amdv1pt_install_leaf_entry: PR | NL=0 | OA | FC | IR (read-only).
    if amd.leaf_entry(0xABC_D000, IommuPerms::READ) != (1 | 0xABC_D000 | (1 << 60) | (1 << 61)) {
        return TestResult::Fail("AMD v1 leaf entry");
    }
    if vtd.table_entry(2, 0x5000) != (0b11 | 0x5000)
        || vtd.leaf_entry(0x6000, IommuPerms::WRITE) != (0b10 | 0x6000)
    {
        return TestResult::Fail("VT-d second-stage entries");
    }
    if amd.present(0) || vtd.present(0x6000) || !vtd.present(0x6001) {
        return TestResult::Fail("present bit decode");
    }
    TestResult::Pass
}
kernel_test_in!("io/iommu/perdomain", pte_encodings_match_linux_generic_pt);

fn perdomain_map_translates_and_unmap_orders_invalidation() -> TestResult {
    for model in [&MODEL, &MODEL_VTD] {
        let r = with_model(model, || {
            let frame =
                narf_memory::alloc_pages_on(0, 1).map_err(|_| "frame allocator unavailable")?;
            let phys = frame.start_address().raw();
            let domain =
                iommu::default_domain(Bdf::new(0x7e, 0, 0)).map_err(|_| "default domain")?;
            let iova = domain
                .map(0, phys + 0x10, 8192, IommuPerms::READ_WRITE)
                .map_err(|_| "map")?;
            if iova & 0xFFF != 0x10 || iova == phys + 0x10 {
                return Err("IOVA lost the page offset or equals phys");
            }
            if domain.translate(iova) != Some((phys + 0x10, IommuPerms::READ_WRITE)) {
                return Err("first page does not translate to phys");
            }
            // 8 KiB at offset 0x10 spans three pages.
            if domain.translate((iova & !0xFFF) + 0x2000)
                != Some((phys + 0x2000, IommuPerms::READ_WRITE))
            {
                return Err("last page does not translate");
            }
            domain.unmap(iova, 8192).map_err(|_| "unmap")?;
            let flush = model.events().into_iter().rev().find_map(|e| match e {
                ModelEvent::Flush {
                    iova,
                    len,
                    cleared,
                    ok,
                    ..
                } => Some((iova, len, cleared, ok)),
                _ => None,
            });
            if flush != Some((iova & !0xFFF, 3 * 4096, Some(true), true)) {
                return Err("invalidation missing, wrong range or issued before PTE clear");
            }
            if domain.translate(iova).is_some() || domain.mapping_count() != 0 {
                return Err("mapping survived unmap");
            }
            iommu::release_default_domain(Bdf::new(0x7e, 0, 0)).map_err(|_| "release")?;
            narf_memory::free_pages(frame, 1);
            Ok(())
        });
        if !matches!(r, TestResult::Pass) {
            return r;
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "io/iommu/perdomain",
    perdomain_map_translates_and_unmap_orders_invalidation
);

fn perdomain_no_iova_reuse_before_invalidation_completes() -> TestResult {
    with_model(&MODEL, || {
        let domain = IommuDomain::new(0x7001);
        domain.attach(Bdf::new(0x7d, 0, 0)).map_err(|_| "attach")?;
        let phys = 0x4000_0000;
        let iova = domain
            .map(0, phys, 4096, IommuPerms::READ)
            .map_err(|_| "map")?;
        MODEL.set_fail_flush(true);
        if domain.unmap(iova, 4096) != Err(IoError::NotMapped) {
            return Err("unmap succeeded although invalidation failed");
        }
        MODEL.set_fail_flush(false);
        if domain.quarantined_pages() != 1 {
            return Err("failed-flush IOVA not quarantined");
        }
        if domain.translate(iova).is_some() {
            return Err("PTE not cleared before the failed invalidation");
        }
        if domain.map(iova, phys, 4096, IommuPerms::READ) != Err(IoError::OutOfIova) {
            return Err("quarantined IOVA handed out again");
        }
        // A completed invalidation does release the IOVA: top-down
        // allocation hands the same slot back.
        let a = domain
            .map(0, phys, 4096, IommuPerms::READ)
            .map_err(|_| "map 2")?;
        domain.unmap(a, 4096).map_err(|_| "unmap 2")?;
        let b = domain
            .map(0, phys, 4096, IommuPerms::READ)
            .map_err(|_| "map 3")?;
        if a != b {
            return Err("IOVA not reusable after a completed invalidation");
        }
        domain.unmap(b, 4096).map_err(|_| "unmap 3")?;
        domain.detach(Bdf::new(0x7d, 0, 0)).map_err(|_| "detach")?;
        Ok(())
    })
}
kernel_test_in!(
    "io/iommu/perdomain",
    perdomain_no_iova_reuse_before_invalidation_completes
);

fn perdomain_attach_is_exclusive_and_detach_flushes() -> TestResult {
    with_model(&MODEL, || {
        let a = IommuDomain::new(0x7002);
        let b = IommuDomain::new(0x7003);
        let bdf = Bdf::new(0x7c, 1, 2);
        a.attach(bdf).map_err(|_| "attach")?;
        let root = a.page_table_root().ok_or("no page table after attach")?.1;
        if !MODEL.events().contains(&ModelEvent::Attach {
            bdf,
            domain_id: 0x7002,
            root,
        }) {
            return Err("backend not pointed at the domain root");
        }
        if b.attach(bdf) != Err(IoError::DomainMismatch) {
            return Err("device attached to two domains");
        }
        a.detach(bdf).map_err(|_| "detach")?;
        if a.device_count() != 0 || a.detach(bdf).is_ok() {
            return Err("detach bookkeeping");
        }
        b.attach(bdf).map_err(|_| "re-attach after detach")?;
        b.detach(bdf).map_err(|_| "detach b")?;
        if IommuDomain::new(0).attach(bdf) != Err(IoError::DomainMismatch) {
            return Err("reserved domain ID 0 accepted");
        }
        Ok(())
    })
}
kernel_test_in!(
    "io/iommu/perdomain",
    perdomain_attach_is_exclusive_and_detach_flushes
);

fn perdomain_dma_buffer_carries_iova_not_phys() -> TestResult {
    with_model(&MODEL, || {
        let bdf = Bdf::new(0x7b, 0, 0);
        let domain = iommu::default_domain(bdf).map_err(|_| "default domain")?;
        let dev = DmaDevice::coherent().with_iommu_domain(domain.clone());
        let buf = match alloc_coherent_for(&dev, 8192, DomainId::DRIVER_0, u64::from(u32::MAX)) {
            Ok(b) => b,
            Err(IoError::NoMemory) => return Err("frame allocator unavailable"),
            Err(_) => return Err("alloc_coherent_for under PerDomain"),
        };
        let iova = buf.dma_addr().raw();
        let phys = buf.phys_addr().raw();
        if iova == phys || buf.iommu_domain_id() != Some(domain.domain_id()) {
            return Err("dma_addr is the physical address");
        }
        if iova + buf.len() as u64 - 1 > u64::from(u32::MAX) {
            return Err("IOVA above the coherent DMA mask");
        }
        if domain.translate(iova).map(|(p, _)| p) != Some(phys)
            || domain
                .translate(buf.dma_addr_at(4096).raw())
                .map(|(p, _)| p)
                != Some(phys + 4096)
        {
            return Err("IOVA does not translate to the buffer frames");
        }
        drop(buf);
        if domain.translate(iova).is_some() || domain.mapping_count() != 0 {
            return Err("buffer drop left the IOVA mapped");
        }
        // A device without a domain must not get physical addresses.
        if alloc_coherent_for(&DmaDevice::coherent(), 4096, DomainId::DRIVER_0, u64::MAX).err()
            != Some(IoError::NotMapped)
        {
            return Err("domain-less device got a buffer under PerDomain");
        }
        // Nor may the unscoped allocators, which take no device at all:
        // their physical DMA address would fault on an attached device
        // and silently pass through on an unattached one.
        if alloc_coherent(4096, DomainId::DRIVER_0).err() != Some(IoError::NotMapped)
            || alloc_coherent_masked(4096, DomainId::DRIVER_0, u64::MAX).err()
                != Some(IoError::NotMapped)
            || alloc_coherent_masked_unzeroed(4096, DomainId::DRIVER_0, u64::MAX).err()
                != Some(IoError::NotMapped)
        {
            return Err("unscoped allocator handed out a physical address under PerDomain");
        }
        Ok(())
    })
}
kernel_test_in!(
    "io/iommu/perdomain",
    perdomain_dma_buffer_carries_iova_not_phys
);

fn perdomain_block_device_dma_blocks_then_restores() -> TestResult {
    with_model(&MODEL, || {
        let bdf = Bdf::new(0x7a, 0, 0);
        // Never attached: blocked by construction in PerDomain.
        if iommu::block_device_dma(bdf) != Ok(iommu::DmaBlock::Blocked)
            || !iommu::device_dma_blocked(bdf)
        {
            return Err("a never-attached device not reported blocked");
        }
        if !MODEL.events().contains(&ModelEvent::BlockUnattached) {
            return Err("enable_per_domain did not block unattached devices");
        }
        let domain = iommu::default_domain(bdf).map_err(|_| "default domain")?;
        let dev = DmaDevice::coherent().with_iommu_domain(domain.clone());
        let buf = match alloc_coherent_for(&dev, 4096, DomainId::DRIVER_0, u64::from(u32::MAX)) {
            Ok(b) => b,
            Err(IoError::NoMemory) => return Err("frame allocator unavailable"),
            Err(_) => return Err("alloc_coherent_for under PerDomain"),
        };
        let iova = buf.dma_addr().raw();
        // A detach that does not complete leaves the device attached.
        MODEL.set_fail_detach(true);
        if iommu::block_device_dma(bdf) != Err(IoError::Timeout) || iommu::device_dma_blocked(bdf) {
            return Err("failed detach reported the device blocked");
        }
        MODEL.set_fail_detach(false);
        MODEL.clear_events();
        if iommu::block_device_dma(bdf) != Ok(iommu::DmaBlock::Blocked)
            || !iommu::device_dma_blocked(bdf)
            || iommu::block_device_dma(bdf) != Ok(iommu::DmaBlock::Blocked)
        {
            return Err("block not reported / not idempotent");
        }
        // Blocked first, then the buffer's own unmap + invalidation.
        drop(buf);
        let events = MODEL.events();
        let detach = events
            .iter()
            .position(|e| matches!(e, ModelEvent::Detach { bdf: b, .. } if *b == bdf));
        let flush = events.iter().position(|e| {
            matches!(e, ModelEvent::Flush { iova: i, cleared: Some(true), ok: true, .. } if *i == iova)
        });
        match (detach, flush) {
            (Some(d), Some(f)) if d < f => {}
            _ => return Err("buffer freed before the device was blocked"),
        }
        if domain.translate(iova).is_some() || domain.mapping_count() != 0 {
            return Err("blocked device's buffer stayed mapped");
        }
        iommu::restore_device_dma(bdf).map_err(|_| "restore")?;
        if iommu::device_dma_blocked(bdf) || domain.device_count() != 1 {
            return Err("restore did not re-attach the default domain");
        }
        iommu::restore_device_dma(bdf).map_err(|_| "restore is not idempotent")?;
        Ok(())
    })
}
kernel_test_in!(
    "io/iommu/perdomain",
    perdomain_block_device_dma_blocks_then_restores
);

fn identity_block_device_dma_is_untranslated() -> TestResult {
    iommu::__reset_for_test();
    let bdf = Bdf::new(0x79, 0, 0);
    let ok = iommu::block_device_dma(bdf) == Ok(iommu::DmaBlock::Untranslated)
        && iommu::restore_device_dma(bdf).is_ok()
        && !iommu::device_dma_blocked(bdf);
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("identity/disabled mode claimed an IOMMU block")
    }
}
kernel_test_in!(
    "io/iommu/perdomain",
    identity_block_device_dma_is_untranslated
);

fn perdomain_entry_refused_when_blocking_fails() -> TestResult {
    iommu::__reset_for_test();
    MODEL.clear();
    MODEL.set_fail_block(true);
    let refused = iommu::enable_per_domain(&MODEL);
    MODEL.set_fail_block(false);
    let mode = iommu::mode();
    iommu::__reset_for_test();
    MODEL.clear();
    if refused != Err(IoError::Timeout) || mode != iommu::IommuMode::Disabled {
        return TestResult::Fail("per-domain entered although blocking failed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "io/iommu/perdomain",
    perdomain_entry_refused_when_blocking_fails
);

/// #4016: two functions in one ACS group share one default domain
/// (same Arc, same domain id, both attached); a function in another
/// group gets its own. Releasing one member leaves the shared domain
/// alive for the other.
fn perdomain_group_members_share_default_domain() -> TestResult {
    with_model(&MODEL, || {
        let a = Bdf::new(0x7a, 0, 0);
        let b = Bdf::new(0x7a, 0, 1);
        let c = Bdf::new(0x7a, 1, 0);
        iommu::register_group_member(a, 7);
        iommu::register_group_member(b, 7);
        iommu::register_group_member(c, 8);
        let da = iommu::default_domain(a).map_err(|_| "domain a")?;
        let db = iommu::default_domain(b).map_err(|_| "domain b")?;
        let dc = iommu::default_domain(c).map_err(|_| "domain c")?;
        if !alloc::sync::Arc::ptr_eq(&da, &db) || da.domain_id() != db.domain_id() {
            return Err("group members got separate default domains");
        }
        if alloc::sync::Arc::ptr_eq(&da, &dc) {
            return Err("different groups shared a default domain");
        }
        if da.device_count() != 2 {
            return Err("shared domain does not count both members");
        }
        // A mapping made through one member translates for the group.
        let frame = narf_memory::alloc_pages_on(0, 0).map_err(|_| "frame allocator unavailable")?;
        let phys = frame.start_address().raw();
        let iova = da
            .map(0, phys, 4096, IommuPerms::READ_WRITE)
            .map_err(|_| "map")?;
        if db.translate(iova) != Some((phys, IommuPerms::READ_WRITE)) {
            return Err("mapping not visible through the other group member");
        }
        da.unmap(iova, 4096).map_err(|_| "unmap")?;
        iommu::release_default_domain(a).map_err(|_| "release a")?;
        // b's domain is still the shared one and still usable.
        let db2 = iommu::default_domain(b).map_err(|_| "domain b again")?;
        if !alloc::sync::Arc::ptr_eq(&db, &db2) {
            return Err("releasing one member replaced the shared domain");
        }
        iommu::release_default_domain(b).map_err(|_| "release b")?;
        iommu::release_default_domain(c).map_err(|_| "release c")?;
        narf_memory::free_pages(frame, 0);
        Ok(())
    })
}
kernel_test_in!(
    "io/iommu/perdomain",
    perdomain_group_members_share_default_domain
);

/// Arm stage-2 descriptor + STE encodings (#4016), pinned against the
/// Linux io-pgtable-arm / arm-smmu-v3 field layouts.
fn arms2_pte_and_ste_encodings() -> TestResult {
    let fmt = PageTableFormat::ArmS2;
    // Table: type 0b11 | OA. Leaf RW: type | MemAttr OIWB (0xF<<2) |
    // S2AP RW (0b11<<6) | SH inner (0b11<<8) | AF | XN (0b11<<53) | OA.
    if fmt.table_entry(4, 0x1234_5000) != (0b11 | 0x1234_5000) {
        return TestResult::Fail("ArmS2 table entry");
    }
    let leaf = fmt.leaf_entry(0xABC_D000, IommuPerms::READ_WRITE);
    let want =
        0b11 | (0xF << 2) | (0b11 << 6) | (0b11 << 8) | (1 << 10) | (0b11u64 << 53) | 0xABC_D000;
    if leaf != want || fmt.leaf_perms(leaf) != IommuPerms::READ_WRITE {
        return TestResult::Fail("ArmS2 leaf entry");
    }
    if fmt.leaf_perms(fmt.leaf_entry(0x1000, IommuPerms::READ)) != IommuPerms::READ
        || fmt.leaf_perms(fmt.leaf_entry(0x1000, IommuPerms::WRITE)) != IommuPerms::WRITE
        || fmt.present(0)
        || !fmt.present(leaf)
    {
        return TestResult::Fail("ArmS2 perms/present decode");
    }
    let ste = crate::smmuv3::ste_words(0x1234, 0x4000_0000);
    // Dword0: V | CFG=S2_TRANS (6<<1). Dword2: VMID | VTCR<<32 |
    // S2AA64 | S2PTW | S2R. Dword3: S2TTB.
    if ste[0] != (1 | (6 << 1)) || ste[3] != 0x4000_0000 {
        return TestResult::Fail("STE config/TTB encoding");
    }
    if ste[2] & 0xFFFF != 0x1234
        || ste[2] & (1 << 51) == 0
        || ste[2] & (1 << 54) == 0
        || ste[2] & (1 << 58) == 0
    {
        return TestResult::Fail("STE VMID/flags encoding");
    }
    // VTCR T0SZ field (STE dword2 bits 37:32) = 16 for a 48-bit IPA.
    if (ste[2] >> 32) & 0x3F != 16 {
        return TestResult::Fail("STE VTCR T0SZ encoding");
    }
    TestResult::Pass
}
kernel_test_in!("io/iommu/perdomain", arms2_pte_and_ste_encodings);
