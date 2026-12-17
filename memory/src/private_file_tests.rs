// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Private file mappings: the file's own page, mapped read-only, until the
//! first store gives the mapping a copy. Linux v7.1-rc5 `mm/memory.c`
//! (`do_read_fault`, `do_cow_fault`, `wp_page_copy`, `copy_present_ptes`,
//! `zap_present_folio_ptes`), `mm/rmap.c` (`folio_dup_file_rmap_ptes`,
//! `folio_remove_rmap_pte`), `mm/gup.c` (`gup_must_unshare`,
//! `populate_vma_page_range`), `mm/ksm.c` and `mm/migrate.c`.
//!
//! The pages are the tests' file's ([`super::arm_test_file`]): its fault
//! hooks hand one out with a hold of the owner's, its frame hooks count the
//! holds that mappings take and give back, and the test frees the pages at
//! the end, as the file would. A mapping that frees one, writes one, or keeps
//! a hold fails the test.

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::{
    arm_test_file, disarm_test_file, test_file_holds, AddressSpace, AddressSpaceError, PageAccess,
    PageView, PhysAddr, Region, RegionPerms, VirtAddr, ZapOutcome,
};
use narf_kernel_test::{kernel_test_in, TestResult};

const PAGE: u64 = 0x1000;
const BASE: u64 = 0x0000_0072_0000_0000;
const PAGES: usize = 4;
const PRIVATE_FILE: RegionPerms =
    RegionPerms(RegionPerms::READ.0 | RegionPerms::WRITE.0 | RegionPerms::FILE_DEMAND.0);

fn va(page: usize) -> VirtAddr {
    VirtAddr::new(BASE + page as u64 * PAGE)
}

/// What the file has in page `page`, every byte of it.
fn marker(page: usize) -> u8 {
    0xA5 ^ page as u8
}

fn page_is(phys: PhysAddr, byte: u8) -> bool {
    // SAFETY: a live frame of RAM, read through the direct map.
    let bytes = unsafe { core::slice::from_raw_parts(phys.kernel_ptr::<u8>(), PAGE as usize) };
    bytes.iter().all(|&b| b == byte)
}

/// Map the test file's [`PAGES`] pages privately with `perms` at [`BASE`],
/// none of them resident, and run `body` with the file's frames. After the
/// mapping is gone, every hold must be back and every page as the file had it.
fn with_file(
    perms: RegionPerms,
    body: impl FnOnce(&AddressSpace, &[PhysAddr; PAGES]) -> Result<(), &'static str>,
) -> TestResult {
    let mut frames = [PhysAddr::new(0); PAGES];
    for index in 0..PAGES {
        match crate::alloc_frame() {
            Ok(frame) => frames[index] = frame.start_address(),
            Err(_) => {
                for frame in &frames[..index] {
                    crate::free_frame(crate::PhysFrame::new(*frame));
                }
                return TestResult::Skip("no frames");
            }
        }
        // SAFETY: a fresh frame of the test's, through the direct map.
        unsafe {
            core::ptr::write_bytes(
                frames[index].kernel_mut_ptr::<u8>(),
                marker(index),
                PAGE as usize,
            )
        };
    }
    let release = |frames: &[PhysAddr; PAGES]| {
        for frame in frames {
            crate::free_frame(crate::PhysFrame::new(*frame));
        }
    };
    // SAFETY: a fresh user address space; its root is live until dropped.
    let Ok(space) = (unsafe { AddressSpace::new_for_user() }) else {
        release(&frames);
        return TestResult::Skip("new_for_user failed");
    };
    let space = Box::new(space);
    let pages: Vec<(u64, PhysAddr)> = (0..PAGES)
        .map(|index| (va(index).as_u64(), frames[index]))
        .collect();
    arm_test_file(&pages);
    let mapped = space.map_region(Region {
        base: va(0),
        len: PAGES as u64 * PAGE,
        perms,
        phys: Vec::new().into(),
    });
    let result = match mapped {
        Ok(()) => body(&space, &frames),
        Err(_) => Err("map failed"),
    };
    drop(space);
    let balanced = disarm_test_file();
    let intact = (0..PAGES).all(|index| page_is(frames[index], marker(index)));
    let unreferenced = frames
        .iter()
        .all(|&frame| crate::frame::cow::count(frame) <= 1);
    release(&frames);
    match result {
        Err(why) => TestResult::Fail(why),
        Ok(()) if !balanced => TestResult::Fail("a mapping kept a hold on a page of the file"),
        Ok(()) if !unreferenced => TestResult::Fail("a mapping kept a reference to a file page"),
        Ok(()) if !intact => TestResult::Fail("a file page was written through a private mapping"),
        Ok(()) => TestResult::Pass,
    }
}

fn fault(space: &AddressSpace, page: usize, access: PageAccess) -> Result<(), &'static str> {
    // SAFETY: the page lies in a region of a live user root.
    unsafe { space.demand_page_in(va(page), access, false, 0, super::ZeroPage::ForLoads) }
        .map_err(|_| "fault failed")
}

fn store(space: &AddressSpace, page: usize) -> Result<(), &'static str> {
    // SAFETY: a live root; the store is the trap path's.
    if unsafe { space.resolve_write_fault(va(page)) } {
        Ok(())
    } else {
        Err("a store did not resolve")
    }
}

fn backing(space: &AddressSpace, page: usize) -> PhysAddr {
    space
        .page_backing(va(page))
        .map_or(PhysAddr::new(0), |(_, phys)| phys)
}

fn leaf_writable(space: &AddressSpace, page: usize) -> Option<bool> {
    // SAFETY: the live root of `space`; the walk only reads.
    unsafe { crate::paging::leaf_flags_at(space.root, va(page)) }.map(|(flags, _)| flags.writable())
}

/// `(MM_FILEPAGES + MM_SHMEMPAGES, RSS)`, and whether they are what a fresh
/// count of the backing says.
fn rss(space: &AddressSpace) -> Result<(u64, u64), &'static str> {
    let stats = space.memory_stats();
    let regions = space.regions.lock();
    let recount = regions.debug_recount_acct();
    if recount.resident_pages != regions.acct.resident_pages
        || recount.shared_resident_pages != regions.acct.shared_resident_pages
    {
        return Err("RSS lost count of the file pages");
    }
    Ok((stats.shared_resident_pages, stats.resident_pages))
}

/// A load maps the file's own page, read-only and counted as a file page; the
/// first store gives the mapping a copy, an anonymous page, and the file's page
/// goes back to the file unchanged.
fn smoke_memory_private_file_load_maps_the_file_page() -> TestResult {
    with_file(PRIVATE_FILE, |space, file| {
        fault(space, 0, PageAccess::Read)?;
        if backing(space, 0) != file[0] {
            return Err("a load did not map the file's page");
        }
        if !crate::page_flags::is_file(file[0]) || test_file_holds(file[0]) != 1 {
            return Err("the mapping took no hold on the file's page");
        }
        if crate::frame::cow::count(file[0]) < 2 {
            return Err("the file's page is exclusive to the mapping");
        }
        if leaf_writable(space, 0) != Some(false) {
            return Err("the file's page is mapped writable");
        }
        if rss(space)? != (1, 1) {
            return Err("the file's page is not a file page of the RSS");
        }
        let mut view = [PageView::default()];
        space.page_views(va(0), &mut view);
        if !view[0].is(PageView::FILE) || view[0].sharers != 1 {
            return Err("pagemap does not show one mapping of a file page");
        }
        store(space, 0)?;
        let own = backing(space, 0);
        if own == file[0] || !page_is(own, marker(0)) {
            return Err("the store did not copy the file's page");
        }
        if crate::page_flags::is_file(own) || test_file_holds(file[0]) != 0 {
            return Err("the copy is not the mapping's own");
        }
        if leaf_writable(space, 0) != Some(true) || rss(space)? != (0, 1) {
            return Err("the copy is not a writable anonymous page");
        }
        // SAFETY: a live root; the bytes go to the mapping's copy.
        if !unsafe { space.write_user_bytes(va(0).as_u64(), &[0x11; 16], false) } {
            return Err("a write to the copy failed");
        }
        space.page_views(va(0), &mut view);
        if view[0].is(PageView::FILE) {
            return Err("pagemap shows the copy as the file's");
        }
        Ok(())
    })
}
kernel_test_in!("memory", smoke_memory_private_file_load_maps_the_file_page);

/// A store fault on a page that is not there copies the file's page at once
/// (`do_cow_fault`); a populating store does the same, and populating a mapping
/// that cannot be written maps the file's pages.
fn smoke_memory_private_file_store_copies_at_once() -> TestResult {
    let writable = with_file(PRIVATE_FILE, |space, file| {
        fault(space, 0, PageAccess::Write)?;
        let own = backing(space, 0);
        if own == file[0] || !page_is(own, marker(0)) || test_file_holds(file[0]) != 0 {
            return Err("a store fault did not copy the file's page");
        }
        // SAFETY: a live root; the range is the mapping's.
        let done = unsafe { space.demand_alloc_range(va(1), 3, PageAccess::Populate) };
        if done != 3 {
            return Err("population did not fill the mapping");
        }
        for (page, &frame) in file.iter().enumerate().skip(1) {
            let own = backing(space, page);
            if own == frame || !page_is(own, marker(page)) {
                return Err("a populating store did not copy the file's page");
            }
            if test_file_holds(frame) != 0 {
                return Err("a populated copy kept the file's page held");
            }
        }
        if rss(space)? != (0, PAGES as u64) {
            return Err("populated copies are not anonymous pages");
        }
        Ok(())
    });
    if writable != TestResult::Pass {
        return writable;
    }
    let read_only = RegionPerms(RegionPerms::READ.0 | RegionPerms::FILE_DEMAND.0);
    with_file(read_only, |space, file| {
        // SAFETY: as above.
        let done = unsafe { space.demand_alloc_range(va(0), PAGES as u64, PageAccess::Populate) };
        if done != PAGES {
            return Err("population did not fill the mapping");
        }
        if (0..PAGES)
            .any(|page| backing(space, page) != file[page] || test_file_holds(file[page]) != 1)
        {
            return Err("populating a read-only mapping did not map the file's pages");
        }
        if rss(space)? != (PAGES as u64, PAGES as u64) {
            return Err("the file's pages are not file pages of the RSS");
        }
        Ok(())
    })
}
kernel_test_in!("memory", smoke_memory_private_file_store_copies_at_once);

/// Every way a mapping lets go of a file's page gives its hold and its COW
/// reference back and leaves the page to the file: munmap, MADV_DONTNEED, a
/// truncate's zap, an mremap that shrinks, and the end of the address space.
/// RSS follows each.
fn smoke_memory_private_file_pages_survive_every_unmap() -> TestResult {
    with_file(PRIVATE_FILE, |space, file| {
        for page in 0..PAGES {
            fault(space, page, PageAccess::Read)?;
        }
        if rss(space)? != (PAGES as u64, PAGES as u64) {
            return Err("loads did not count file pages");
        }
        // mremap down to three pages: the last one goes.
        // SAFETY: a live root; the range is the mapping's.
        unsafe { space.relocate_region(va(0), 4 * PAGE, va(0), 3 * PAGE) }
            .map_err(|_| "mremap failed")?;
        if test_file_holds(file[3]) != 0 || rss(space)? != (3, 3) {
            return Err("mremap kept the hold of a page it dropped");
        }
        space
            .madvise_dontneed(va(2), PAGE)
            .map_err(|_| "MADV_DONTNEED failed")?;
        if test_file_holds(file[2]) != 0 || rss(space)? != (2, 2) {
            return Err("MADV_DONTNEED kept the hold");
        }
        space
            .with_vma_transaction(|| {
                // SAFETY: the enclosing transaction is the zap's documented
                // lock; the region is not shared, so no shared-owner
                // transaction is owed.
                unsafe {
                    space.zap_mapping_range_locked_for_syscall_with_shared(va(1), PAGE, false)
                }
            })
            .map_err(|_| "truncate zap failed")?;
        if test_file_holds(file[1]) != 0 || rss(space)? != (1, 1) {
            return Err("a truncate's zap kept the hold");
        }
        // A zapped page faults the file's page back in.
        fault(space, 1, PageAccess::Read)?;
        if backing(space, 1) != file[1] || test_file_holds(file[1]) != 1 {
            return Err("a zapped page did not fault the file's page back");
        }
        space
            .punch_fixed(va(0), PAGE)
            .map_err(|_| "munmap failed")?;
        if test_file_holds(file[0]) != 0 || rss(space)? != (1, 1) {
            return Err("munmap kept the hold");
        }
        // Page 1 goes with the address space.
        Ok(())
    })
}
kernel_test_in!(
    "memory",
    smoke_memory_private_file_pages_survive_every_unmap
);

/// fork shares a file's page with the child, which takes a hold of its own
/// (`folio_dup_file_rmap_ptes`) and no copy, pinned or not; a store in either
/// copies the page for that one only.
fn smoke_memory_private_file_fork_shares_the_file_page() -> TestResult {
    with_file(PRIVATE_FILE, |space, file| {
        fault(space, 0, PageAccess::Read)?;
        fault(space, 1, PageAccess::Read)?;
        // A short-term pin to read a file's page leaves it (`gup_must_unshare`
        // is for anonymous pages), and fork does not copy it for the pin.
        let pin = space
            .pin_user_page(va(1), PageAccess::Read)
            .ok_or("could not pin the file's page")?;
        if backing(space, 1) != file[1] {
            return Err("a read pin copied the file's page");
        }
        // SAFETY: fork's contract; nobody runs in `space`.
        let child = Box::new(unsafe { space.clone_for_fork() }.map_err(|_| "fork failed")?);
        let shared = backing(&child, 0) == file[0] && backing(&child, 1) == file[1];
        let holds = (test_file_holds(file[0]), test_file_holds(file[1]));
        drop(pin);
        if !shared {
            drop(child);
            return Err("the child does not map the file's pages");
        }
        if holds != (2, 2) {
            drop(child);
            return Err("the child took no hold of its own");
        }
        let stored = store(space, 0);
        let parent_copy = backing(space, 0);
        let child_still = backing(&child, 0) == file[0] && test_file_holds(file[0]) == 1;
        drop(child);
        stored?;
        if parent_copy == file[0] || !child_still {
            return Err("a store in the parent did not copy for the parent only");
        }
        if test_file_holds(file[0]) != 0 || test_file_holds(file[1]) != 1 {
            return Err("the child's end did not give its holds back");
        }
        Ok(())
    })
}
kernel_test_in!(
    "memory",
    smoke_memory_private_file_fork_shares_the_file_page
);

/// A kernel write into a private mapping (`write_user_bytes`, and with
/// `FOLL_FORCE` into one that cannot be written) copies a file's page first,
/// and never reaches the file's page.
fn smoke_memory_private_file_kernel_write_copies() -> TestResult {
    let writable = with_file(PRIVATE_FILE, |space, file| {
        fault(space, 0, PageAccess::Read)?;
        // SAFETY: a live root; the page is the mapping's.
        if !unsafe { space.write_user_bytes(va(0).as_u64() + 8, &[0x5A; 8], false) } {
            return Err("a kernel write failed");
        }
        let own = backing(space, 0);
        if own == file[0] || test_file_holds(file[0]) != 0 {
            return Err("a kernel write did not copy the file's page");
        }
        Ok(())
    });
    if writable != TestResult::Pass {
        return writable;
    }
    let read_only = RegionPerms(RegionPerms::READ.0 | RegionPerms::FILE_DEMAND.0);
    with_file(read_only, |space, file| {
        fault(space, 0, PageAccess::Read)?;
        // SAFETY: as above.
        if unsafe { space.write_user_bytes(va(0).as_u64(), &[0x5A; 8], false) } {
            return Err("a write without FOLL_FORCE went into a read-only mapping");
        }
        // SAFETY: as above.
        if !unsafe { space.write_user_bytes(va(0).as_u64(), &[0x5A; 8], true) } {
            return Err("a forced write failed");
        }
        if backing(space, 0) == file[0] || test_file_holds(file[0]) != 0 {
            return Err("a forced write did not copy the file's page");
        }
        if leaf_writable(space, 0) == Some(true) {
            return Err("the forced copy is writable in a read-only mapping");
        }
        Ok(())
    })
}
kernel_test_in!("memory", smoke_memory_private_file_kernel_write_copies);

/// What only anonymous pages are for: KSM merges the copies a private file
/// mapping made and leaves the file's pages; migration leaves the file's page
/// to its owner; `smaps` asks the file's page whether it is dirty.
fn smoke_memory_private_file_pages_are_not_anonymous() -> TestResult {
    let mergeable = RegionPerms(PRIVATE_FILE.0 | RegionPerms::MERGEABLE.0);
    with_file(mergeable, |space, file| {
        fault(space, 0, PageAccess::Read)?;
        fault(space, 1, PageAccess::Write)?;
        if space.ksm_page_at(va(0).as_u64()).is_some() {
            return Err("KSM would merge the file's page");
        }
        if space.ksm_page_at(va(1).as_u64()) != Some(backing(space, 1)) {
            return Err("KSM would not merge the mapping's copy");
        }
        // SAFETY: a live root.
        match unsafe { space.migrate_page_to_node(va(0), 0, false) } {
            Err(AddressSpaceError::SharedMapping) => {}
            _ => return Err("migration moved the file's page for one mapping"),
        }
        if backing(space, 0) != file[0] {
            return Err("migration repointed the file's page");
        }
        // The file has page 0 dirty (its free clears that); the mapping's
        // copy is dirty as written.
        crate::page_flags::mark_dirty(file[0]);
        let region = space
            .regions_metadata_snapshot()
            .into_iter()
            .find(|region| region.base.as_u64() == BASE)
            .ok_or("no region")?;
        let stats = space.mem_size_stats(&region);
        if stats.private_dirty + stats.shared_dirty != 2 * PAGE {
            return Err("smaps did not count the file's dirty page and the written copy");
        }
        Ok(())
    })
}
kernel_test_in!("memory", smoke_memory_private_file_pages_are_not_anonymous);

/// The copies a private mapping of a file made are anonymous pages and go to
/// swap like any (`folio_test_anon`); the file's pages it maps stay with the
/// file. A copy comes back from swap as it was, not as the file has it, and a
/// truncate takes a swapped copy with the mapped ones (`zap_pte_range` with
/// `even_cows`), leaving the mapping to fault the file's page in again.
fn smoke_memory_private_file_copies_go_to_swap() -> TestResult {
    if crate::swap_stats().resident != 0 {
        return TestResult::Skip("another swap lifecycle is active");
    }
    crate::install_swap_backend(crate::ZramBackend::new());
    let result = with_file(PRIVATE_FILE, |space, file| {
        fault(space, 0, PageAccess::Read)?;
        for (page, byte) in [(1, 0x77u8), (2, 0x66)] {
            // SAFETY: a live root; the bytes go to the mapping's copy.
            if !unsafe { space.write_user_bytes(va(page).as_u64(), &[byte; PAGE as usize], false) }
            {
                return Err("a store into the mapping failed");
            }
        }
        // SAFETY: a live root; the range is the mapping's.
        if unsafe { space.swap_out_private_batch(va(0), 3) } != Ok(2) {
            return Err("swap did not take the two copies");
        }
        if backing(space, 0) != file[0] || test_file_holds(file[0]) != 1 {
            return Err("swap took the file's page");
        }
        if backing(space, 1).raw() != 0 || backing(space, 2).raw() != 0 {
            return Err("the copies are still in memory");
        }
        if rss(space)? != (1, 1) {
            return Err("RSS still counts the swapped copies");
        }
        // A load takes the copy back from swap, not the file's page.
        fault(space, 1, PageAccess::Read)?;
        let own = backing(space, 1);
        if own == file[1] || !page_is(own, 0x77) || test_file_holds(file[1]) != 0 {
            return Err("a copy came back from swap as the file has it");
        }
        // A truncate over the swapped copy keeps the mapping.
        let zapped = space.with_vma_transaction(|| {
            // SAFETY: the enclosing transaction is the zap's documented lock;
            // the region is not shared.
            unsafe { space.zap_mapping_range_locked_for_syscall_with_shared(va(2), PAGE, false) }
        });
        if zapped != Ok(ZapOutcome::Retained) {
            return Err("a truncate over a swapped copy removed the mapping");
        }
        fault(space, 2, PageAccess::Read)?;
        if backing(space, 2) != file[2] || test_file_holds(file[2]) != 1 {
            return Err("a truncated swapped copy did not give way to the file's page");
        }
        if rss(space)? != (2, 3) {
            return Err("RSS lost count across swap");
        }
        Ok(())
    });
    let stats = crate::swap_stats();
    crate::install_swap_backend(crate::ZramBackend::new());
    if result == TestResult::Pass && (stats.resident != 0 || stats.cached != 0) {
        return TestResult::Fail("a swapped copy kept its slot");
    }
    result
}
kernel_test_in!("memory", smoke_memory_private_file_copies_go_to_swap);
