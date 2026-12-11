// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! KSM smoke: two identical anonymous pages merge into one write-protected
//! KSM page, a write breaks the sharing, and `MADV_UNMERGEABLE` unshares
//! the rest (Linux `tools/testing/selftests/mm/ksm_tests.c` in miniature).

use alloc::sync::Arc;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::address_space::{AddressSpace, Region, RegionPerms};
use crate::ksm::{self, KSM_RUN_STOP, KSM_RUN_UNMERGE};
use crate::{ClearRefs, PageView, PhysAddr, VirtAddr};

const BASE: u64 = 0x0000_0080_0047_0000;

#[cfg(target_arch = "x86_64")]
fn mapped(aspace: &AddressSpace, va: u64) -> Option<PhysAddr> {
    // SAFETY: the test owns this live root; translate only reads it.
    unsafe { crate::x86_64::paging::translate(aspace.root, VirtAddr::new(va)) }
}

#[cfg(target_arch = "aarch64")]
fn mapped(aspace: &AddressSpace, va: u64) -> Option<PhysAddr> {
    // SAFETY: as above.
    unsafe { crate::aarch64::paging::translate(aspace.root, VirtAddr::new(va)) }
}

fn fill(p: PhysAddr, byte: u8) {
    // SAFETY: a frame the test allocated, through the direct map.
    unsafe { core::ptr::write_bytes(p.kernel_mut_ptr::<u8>(), byte, 4096) };
}

fn first_byte(p: PhysAddr) -> u8 {
    // SAFETY: as `fill`.
    unsafe { *p.kernel_ptr::<u8>() }
}

/// Full scans until `done` holds (at most `passes`).
fn scan_until(passes: usize, done: impl Fn() -> bool) -> bool {
    for _ in 0..passes {
        if done() {
            return true;
        }
        ksm::ksmd_scan(&|| 0);
    }
    done()
}

fn ksm_checks(aspace: &Arc<AddressSpace>) -> Result<(), &'static str> {
    let (a, b, c) = (BASE, BASE + 4096, BASE + 8192);
    let are = |flag| {
        let mut pages = [PageView::default(); 2];
        aspace.page_views(VirtAddr::new(a), &mut pages);
        pages.map(|page| page.is(flag))
    };
    aspace.clear_refs(ClearRefs::SoftDirty);
    if ksm::madvise(aspace, BASE, 3 * 4096, true).is_err() {
        return Err("MADV_MERGEABLE failed");
    }
    // One scan records the checksums, the next merges the pair.
    let merged = || mapped(aspace, a).is_some() && mapped(aspace, a) == mapped(aspace, b);
    if !scan_until(4, merged) {
        return Err("identical pages were not merged");
    }
    let kpage = mapped(aspace, a).ok_or("merged page unmapped")?;
    if mapped(aspace, c) == Some(kpage) {
        return Err("a different page was merged");
    }
    let st = ksm::stats();
    if st.pages_shared != 1 || st.pages_sharing != 1 {
        return Err("pages_shared/pages_sharing are not 1/1 after the merge");
    }
    let mm = ksm::mm_stat(aspace.identity());
    if mm.merging_pages != 2 || !mm.mergeable || mm.rmap_items < 2 {
        return Err("ksm_stat does not show two merging pages");
    }
    // `try_to_merge_one_page` marks the merged page dirty, and no store made it
    // so. (arm64 has no soft-dirty tracking.)
    if are(PageView::DIRTY) != [true; 2]
        || cfg!(target_arch = "x86_64") && are(PageView::SOFT_DIRTY) != [false; 2]
    {
        return Err("the merged page is dirty, and not soft-dirty");
    }
    // Two mappings plus the stable tree's reference: never written in place.
    if crate::frame::cow::count(kpage) != 3 {
        return Err("KSM page does not hold three references");
    }
    // A write fault on b: the COW split gives b a private copy.
    // SAFETY: live root and direct map; the #PF handler's answer.
    if !unsafe { aspace.resolve_write_fault(VirtAddr::new(b)) } {
        return Err("COW split of the KSM page failed");
    }
    if !are(PageView::DIRTY)[1]
        || cfg!(target_arch = "x86_64") && are(PageView::SOFT_DIRTY) != [false, true]
    {
        return Err("only the written page is soft-dirty");
    }
    let copy = mapped(aspace, b).ok_or("written page unmapped")?;
    if copy == kpage || first_byte(copy) != 0x5a {
        return Err("write did not break the sharing with a copy");
    }
    fill(copy, 0x77);
    if first_byte(kpage) != 0x5a || mapped(aspace, a) != Some(kpage) {
        return Err("write through the copy reached the KSM page");
    }
    // The next scan notices b left the KSM page.
    if !scan_until(2, || ksm::stats().pages_sharing == 0) {
        return Err("pages_sharing did not drop after the COW break");
    }
    // MADV_UNMERGEABLE unshares a; the scan after drops the KSM page.
    if ksm::madvise(aspace, BASE, 3 * 4096, false).is_err() {
        return Err("MADV_UNMERGEABLE failed");
    }
    let own = mapped(aspace, a).ok_or("unshared page unmapped")?;
    if own == kpage || first_byte(own) != 0x5a {
        return Err("MADV_UNMERGEABLE did not give a private copy");
    }
    if cfg!(target_arch = "x86_64") && are(PageView::SOFT_DIRTY) != [false, true] {
        return Err("a copy that no store made is not soft-dirty");
    }
    if !scan_until(2, || ksm::stats().pages_shared == 0) {
        return Err("KSM page outlived its last mapping");
    }
    if aspace.ksm_any_mergeable() {
        return Err("VM_MERGEABLE still set after MADV_UNMERGEABLE");
    }
    Ok(())
}

fn smoke_ksm_merge_cow_unmerge() -> TestResult {
    // SAFETY: paging and the frame allocator are up in kernel tests.
    let aspace = match unsafe { AddressSpace::new_for_user() } {
        Ok(a) => Arc::new(a),
        Err(_) => return TestResult::Skip("AddressSpace::new_for_user not available"),
    };
    let mut frames = [PhysAddr::new(0); 3];
    for (i, f) in frames.iter_mut().enumerate() {
        let Ok(frame) = crate::frame::alloc_user_frame() else {
            return TestResult::Fail("alloc_user_frame");
        };
        *f = frame.start_address();
        fill(*f, if i < 2 { 0x5a } else { 0x33 });
    }
    if aspace
        .map_region(Region {
            base: VirtAddr::new(BASE),
            len: 3 * 4096,
            perms: RegionPerms::READ | RegionPerms::WRITE | RegionPerms::ANON_MERGEABLE,
            phys: alloc::vec![frames[0], frames[1], frames[2]].into(),
        })
        .is_err()
    {
        return TestResult::Fail("map_region");
    }
    // SAFETY: the test owns this address space.
    if unsafe { aspace.materialize() }.is_err() {
        return TestResult::Fail("materialize");
    }
    let result = ksm_checks(&aspace);
    // Leave no KSM state behind: unmerge everything, then stop.
    let _ = ksm::set_run(KSM_RUN_UNMERGE);
    let _ = ksm::set_run(KSM_RUN_STOP);
    drop(aspace);
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("memory/ksm", smoke_ksm_merge_cow_unmerge);

/// `use_zero_pages`: KSM maps the zero page in place of a page of zeros and
/// counts it (`ksm_zero_pages`), takes it out of RSS (`replace_page`), and
/// unmerging gives back pages of their own; a zero page that a load mapped
/// is no KSM page and stays.
fn ksm_zero_page_checks(aspace: &Arc<AddressSpace>) -> Result<(), &'static str> {
    let (a, b, c) = (BASE, BASE + 4096, BASE + 8192);
    let zero = crate::frame::zero_page().ok_or("no zero page")?;
    // SAFETY: a live root; `c` lies in its lazy region.
    unsafe { aspace.demand_alloc_page_for_fault(VirtAddr::new(c), crate::PageAccess::Read, 0) }
        .map_err(|_| "load fault failed")?;
    if mapped(aspace, c) != Some(zero) {
        return Err("a load did not map the zero page");
    }
    if ksm::madvise(aspace, BASE, 3 * 4096, true).is_err() {
        return Err("MADV_MERGEABLE failed");
    }
    let merged = || mapped(aspace, a) == Some(zero) && mapped(aspace, b) == Some(zero);
    if !scan_until(4, merged) {
        return Err("pages of zeros were not merged into the zero page");
    }
    if !scan_until(2, || ksm::stats().ksm_zero_pages == 2) {
        return Err("ksm_zero_pages does not count the two merged pages alone");
    }
    if ksm::mm_stat(aspace.identity()).zero_pages != 2 {
        return Err("ksm_stat does not count the two merged pages alone");
    }
    if aspace.memory_stats().resident_pages != 0 {
        return Err("the merged zero pages still count in RSS");
    }
    if ksm::madvise(aspace, BASE, 3 * 4096, false).is_err() {
        return Err("MADV_UNMERGEABLE failed");
    }
    let own = |va| mapped(aspace, va).is_some_and(|phys| phys != zero);
    if !own(a) || !own(b) || mapped(aspace, c) != Some(zero) {
        return Err("unmerging did not break exactly the KSM zero pages");
    }
    if aspace.memory_stats().resident_pages != 2 {
        return Err("the unmerged pages are not counted again");
    }
    if !scan_until(2, || ksm::stats().ksm_zero_pages == 0) {
        return Err("ksm_zero_pages outlived the unmerge");
    }
    Ok(())
}

fn smoke_ksm_use_zero_pages() -> TestResult {
    // SAFETY: paging and the frame allocator are up in kernel tests.
    let aspace = match unsafe { AddressSpace::new_for_user() } {
        Ok(a) => Arc::new(a),
        Err(_) => return TestResult::Skip("AddressSpace::new_for_user not available"),
    };
    let mut frames = [PhysAddr::new(0); 2];
    for f in frames.iter_mut() {
        let Ok(frame) = crate::frame::alloc_user_frame() else {
            return TestResult::Fail("alloc_user_frame");
        };
        *f = frame.start_address();
        fill(*f, 0);
    }
    let perms = RegionPerms::READ | RegionPerms::WRITE | RegionPerms::ANON_MERGEABLE;
    if aspace
        .map_region(Region {
            base: VirtAddr::new(BASE),
            len: 2 * 4096,
            perms,
            phys: alloc::vec![frames[0], frames[1]].into(),
        })
        .is_err()
    {
        return TestResult::Fail("map_region");
    }
    // SAFETY: the test owns this address space.
    if unsafe { aspace.materialize() }.is_err() {
        return TestResult::Fail("materialize");
    }
    if aspace
        .map_region(Region {
            base: VirtAddr::new(BASE + 2 * 4096),
            len: 4096,
            perms,
            phys: alloc::vec![PhysAddr::new(0)].into(),
        })
        .is_err()
    {
        return TestResult::Fail("map_region lazy");
    }
    let before = ksm::USE_ZERO_PAGES.swap(true, core::sync::atomic::Ordering::Relaxed);
    let result = ksm_zero_page_checks(&aspace);
    let _ = ksm::set_run(KSM_RUN_UNMERGE);
    let _ = ksm::set_run(KSM_RUN_STOP);
    ksm::USE_ZERO_PAGES.store(before, core::sync::atomic::Ordering::Relaxed);
    drop(aspace);
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("memory/ksm", smoke_ksm_use_zero_pages);
