// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What `page_monitor` says about pages, and the counters of
//! `/proc/<pid>/status`.

use alloc::boxed::Box;

use crate::{pagemap, ClearRefs, PageView};
use crate::{AddressSpace, PhysAddr, Region, RegionPerms, VirtAddr};
use narf_kernel_test::{kernel_test_in, TestResult};

const PAGE: u64 = 0x1000;
const RW: RegionPerms = RegionPerms(RegionPerms::READ.0 | RegionPerms::WRITE.0);

fn lazy(base: u64, pages: u64, perms: RegionPerms) -> Region {
    Region {
        base: VirtAddr::new(base),
        len: pages * PAGE,
        perms,
        phys: alloc::vec![PhysAddr::new(0); pages as usize].into(),
    }
}

fn va(base: u64, page: u64) -> VirtAddr {
    VirtAddr::new(base + page * PAGE)
}

fn fault_in(space: &AddressSpace, base: u64, pages: u64) -> Result<(), &'static str> {
    for page in 0..pages {
        // SAFETY: the page lies in a region of a live user root.
        unsafe { space.demand_alloc_page(va(base, page)) }.map_err(|_| "demand fault failed")?;
    }
    Ok(())
}

fn with_space(body: impl FnOnce(&AddressSpace) -> Result<(), &'static str>) -> TestResult {
    // SAFETY: a fresh user address space; its root is live until dropped.
    let Ok(space) = (unsafe { AddressSpace::new_for_user() }) else {
        return TestResult::Skip("new_for_user failed");
    };
    let space = Box::new(space);
    match body(&space) {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

fn views<const N: usize>(space: &AddressSpace, base: u64) -> [PageView; N] {
    let mut pages = [PageView::default(); N];
    space.page_views(VirtAddr::new(base), &mut pages);
    pages
}

/// What smaps and clear_refs cost depends on the pages that are there. V8 and
/// PartitionAlloc reserve terabytes and use a little of it.
fn smoke_memory_page_walks_pass_over_empty_ranges() -> TestResult {
    const BASE: u64 = 0x0000_0080_0000_0000;
    const PAGES: u64 = (1 << 40) / PAGE;
    const FIRST: u64 = 5;
    const LAST: u64 = PAGES - 3;
    with_space(|space| {
        let reserved = Region {
            base: VirtAddr::new(BASE),
            len: PAGES * PAGE,
            // As mmap makes them: only such a mapping may have fewer slots.
            perms: RW | RegionPerms::ANON_MERGEABLE,
            phys: crate::region_backing::RegionBacking::new(),
        };
        space.map_region(reserved).map_err(|_| "map 1 TiB")?;
        let end = BASE + PAGES * PAGE;
        if space.next_populated(BASE, end) != end {
            return Err("an empty mapping has no page to look at");
        }
        let (first, last) = (va(BASE, FIRST).as_u64(), va(BASE, LAST).as_u64());
        fault_in(space, first, 1)?;
        fault_in(space, last, 1)?;
        if space.next_populated(BASE, end) != first
            || space.next_populated(first, end) != first
            || space.next_populated(first + PAGE, end) != last
            || space.next_populated(last + PAGE, end) != end
        {
            return Err("a walk has to go from one resident page to the next");
        }
        let resident = space
            .regions_metadata_snapshot()
            .iter()
            .map(|region| space.mem_size_stats(region).resident)
            .sum::<u64>();
        if resident != 2 * PAGE {
            return Err("smaps has to count both pages");
        }
        space.clear_refs(ClearRefs::All);
        Ok(())
    })
}
kernel_test_in!("memory", smoke_memory_page_walks_pass_over_empty_ranges);

/// The trap path's answer to a store to a present page that is not writable.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn store_fault(space: &AddressSpace, at: VirtAddr) -> bool {
    // SAFETY: a live user root with the frame tables up; nobody runs in it.
    unsafe { space.resolve_write_fault(at) }
}

/// Linux Documentation/admin-guide/mm/soft-dirty.rst: after "4" was written to
/// clear_refs, bit 55 tells the pages that were written since.
#[cfg(target_arch = "x86_64")]
fn smoke_memory_soft_dirty_finds_the_written_page() -> TestResult {
    use crate::x86_64::paging::{leaf_flags_at, PtFlags};
    const BASE: u64 = 0x0000_0080_0100_0000;
    const RO: u64 = BASE + 0x10_0000;
    const LATER: u64 = BASE + 0x20_0000;
    with_space(|space| {
        let dirty = |base| {
            views::<3>(space, base)
                .map(|page| page.is(PageView::PRESENT) && page.is(PageView::SOFT_DIRTY))
        };
        let writable = |at| {
            // SAFETY: `space` keeps its root alive.
            unsafe { leaf_flags_at(space.root, at) }
                .is_some_and(|(flags, _)| flags.contains(PtFlags::WRITABLE))
        };
        space.map_region(lazy(BASE, 3, RW)).map_err(|_| "map")?;
        space
            .map_region(lazy(RO, 3, RegionPerms::READ))
            .map_err(|_| "map read-only")?;
        fault_in(space, BASE, 3)?;
        fault_in(space, RO, 3)?;
        if dirty(BASE) != [true; 3] || dirty(RO) != [true; 3] {
            return Err("a page that was never cleared has to read as written");
        }
        space.clear_refs(ClearRefs::SoftDirty);
        if dirty(BASE) != [false; 3] || dirty(RO) != [false; 3] {
            return Err("clear_refs left a page soft-dirty");
        }
        if views::<3>(space, BASE)
            .iter()
            .any(|page| !page.is(PageView::PRESENT))
        {
            return Err("clear_refs took a page away");
        }
        if writable(va(BASE, 1)) {
            return Err("a store after clear_refs would not be seen");
        }
        if !store_fault(space, va(BASE, 1)) {
            return Err("the store to a cleared page has to go through");
        }
        if dirty(BASE) != [false, true, false] {
            return Err("only the written page is soft-dirty");
        }
        if !writable(va(BASE, 1)) || writable(va(BASE, 2)) {
            return Err("the written page, and no other, is writable again");
        }
        // SAFETY: as in `store_fault`.
        if unsafe { space.cow_split_on_write(va(RO, 0)) }.is_ok() {
            return Err("a store to a read-only mapping stays a SIGSEGV");
        }
        // "the kernel always marks new memory regions as soft dirty".
        space
            .map_region(lazy(LATER, 3, RW))
            .map_err(|_| "map later")?;
        if !views::<3>(space, LATER)
            .iter()
            .all(|page| page.is(PageView::SOFT_DIRTY))
        {
            return Err("a new mapping is soft-dirty, its missing pages too");
        }
        space.clear_refs(ClearRefs::SoftDirty);
        if dirty(BASE) != [false; 3] {
            return Err("the second clear_refs forgot the page written before");
        }
        Ok(())
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("memory", smoke_memory_soft_dirty_finds_the_written_page);

/// clear_refs 1 to 3 clear the accessed bits of all, the anonymous or the
/// file pages (`clear_refs_test_walk`).
fn smoke_memory_clear_refs_by_kind() -> TestResult {
    const BASE: u64 = 0x0000_0080_0140_0000;
    with_space(|space| {
        let referenced = || {
            let region = space
                .regions_metadata_snapshot()
                .into_iter()
                .find(|region| region.base.as_u64() == BASE)
                .ok_or("mapping is gone")?;
            Ok::<_, &'static str>(space.mem_size_stats(&region).referenced)
        };
        space.map_region(lazy(BASE, 2, RW)).map_err(|_| "map")?;
        fault_in(space, BASE, 2)?;
        if referenced()? != 2 * PAGE {
            return Err("a page is referenced from its fault on");
        }
        space.clear_refs(ClearRefs::Mapped);
        if referenced()? != 2 * PAGE {
            return Err("clearing file pages touched anonymous ones");
        }
        space.clear_refs(ClearRefs::Anonymous);
        if referenced()? != 0 {
            return Err("an anonymous page stayed referenced");
        }
        Ok(())
    })
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!("memory", smoke_memory_clear_refs_by_kind);

/// `clear_refs_test_walk` skips a `VM_PFNMAP` VMA: no `clear_refs` ages its
/// pages or write-protects them for soft-dirty tracking, though "4" clears its
/// `VM_SOFTDIRTY` as every VMA's (`clear_refs_write`).
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_memory_clear_refs_skips_pfn_mappings() -> TestResult {
    use crate::paging::leaf_flags_at;
    const BASE: u64 = 0x0000_0080_0150_0000;
    let Ok(frame) = crate::alloc_frame() else {
        return TestResult::Skip("frame allocator drained");
    };
    let frame = frame.start_address();
    let result = with_space(|space| {
        // A driver's pages: `SHARED | LOCK_EXEMPT` without `PINNABLE_RAM`.
        space
            .map_region(Region {
                base: VirtAddr::new(BASE),
                len: PAGE,
                perms: RW | RegionPerms::SHARED | RegionPerms::LOCK_EXEMPT,
                phys: alloc::vec![frame].into(),
            })
            .map_err(|_| "map")?;
        // SAFETY: the test owns the root, and the frame outlives the space.
        unsafe { space.materialize() }.map_err(|_| "materialize")?;
        if !store_fault(space, VirtAddr::new(BASE)) {
            return Err("a store to the driver's page was refused");
        }
        // SAFETY: `space` keeps its root alive.
        let leaf =
            || unsafe { leaf_flags_at(space.root, VirtAddr::new(BASE)) }.map(|(flags, _)| flags);
        if !leaf().is_some_and(|flags| flags.young() && flags.writable()) {
            return Err("the stored-to page is not young and writable");
        }
        space.clear_refs(ClearRefs::All);
        if !leaf().is_some_and(|flags| flags.young()) {
            return Err("clear_refs aged a page of a VM_PFNMAP mapping");
        }
        #[cfg(target_arch = "x86_64")]
        {
            space.clear_refs(ClearRefs::SoftDirty);
            if !leaf().is_some_and(|flags| flags.writable()) {
                return Err("clear_refs write-protected a page of a VM_PFNMAP mapping");
            }
            let soft_clean = space.regions_metadata_snapshot().iter().any(|region| {
                region.base.as_u64() == BASE && region.perms.contains(RegionPerms::SOFT_CLEAN)
            });
            if !soft_clean {
                return Err("clear_refs 4 left a VM_PFNMAP mapping's VM_SOFTDIRTY");
            }
        }
        Ok(())
    });
    // SHARED regions borrow their frames; the test owns this one.
    crate::free_frame(crate::PhysFrame::new(frame));
    result
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!("memory", smoke_memory_clear_refs_skips_pfn_mappings);

/// `smaps_page_accumulate`: a page that two processes map counts half for each,
/// and is shared until one of them writes.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_memory_size_stats_split_shared_pages() -> TestResult {
    use crate::MemSizeStats;
    const BASE: u64 = 0x0000_0080_0180_0000;
    with_space(|parent| {
        let stats = |space: &AddressSpace| {
            let mut sum = MemSizeStats::default();
            for region in space.regions_metadata_snapshot() {
                sum.add(&space.mem_size_stats(&region));
            }
            sum
        };
        parent.map_region(lazy(BASE, 4, RW)).map_err(|_| "map")?;
        fault_in(parent, BASE, 2)?;
        let alone = stats(parent);
        if alone.resident != 2 * PAGE
            || alone.anonymous != 2 * PAGE
            || alone.pss >> MemSizeStats::PSS_SHIFT != 2 * PAGE
            || alone.shared_clean + alone.shared_dirty != 0
        {
            return Err("two private pages are not two private pages");
        }
        // SAFETY: fork's contract; paging is up, and nobody runs in `parent`.
        let child = unsafe { parent.clone_for_fork() }.map_err(|_| "fork")?;
        // SAFETY: `child` owns its fresh root.
        unsafe { child.materialize() }.map_err(|_| "materialize child")?;
        let result = (|| {
            for space in [parent, &child] {
                let half = stats(space);
                if half.resident != 2 * PAGE || half.pss >> MemSizeStats::PSS_SHIFT != PAGE {
                    return Err("a page shared by two counts half for each");
                }
                if half.private_clean + half.private_dirty != 0 {
                    return Err("a shared page is listed as private");
                }
            }
            if !store_fault(&child, va(BASE, 0)) {
                return Err("the child's store failed");
            }
            let split = stats(&child);
            if split.pss >> MemSizeStats::PSS_SHIFT != PAGE + PAGE / 2
                || split.private_clean + split.private_dirty != PAGE
            {
                return Err("the child's own copy has to count in full");
            }
            let page = views::<1>(&child, BASE)[0];
            let shared = views::<2>(&child, BASE)[1];
            if pagemap::entry(&page, false) & pagemap::MMAP_EXCLUSIVE == 0
                || pagemap::entry(&shared, false) & pagemap::MMAP_EXCLUSIVE != 0
            {
                return Err("pagemap bit 56 tells who maps a page alone");
            }
            Ok(())
        })();
        drop(child);
        result
    })
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!("memory", smoke_memory_size_stats_split_shared_pages);

/// `pte_to_pagemap_entry`: an empty page is 0, and the frame's number is for
/// CAP_SYS_ADMIN.
fn smoke_memory_pagemap_entries() -> TestResult {
    const BASE: u64 = 0x0000_0080_01C0_0000;
    with_space(|space| {
        space.map_region(lazy(BASE, 3, RW)).map_err(|_| "map")?;
        fault_in(space, BASE, 1)?;
        let [present, missing, guard] = {
            space
                .madvise_guard_install(va(BASE, 2), PAGE)
                .map_err(|_| "guard")?;
            views::<3>(space, BASE)
        };
        let (_, frame) = space.page_backing(va(BASE, 0)).ok_or("no backing")?;
        let open = pagemap::entry(&present, true);
        if open & pagemap::PRESENT == 0
            || open & pagemap::PFRAME_MASK != frame.raw() / PAGE
            || open & (pagemap::FILE | pagemap::SWAP) != 0
        {
            return Err("a present anonymous page");
        }
        if pagemap::entry(&present, false) & pagemap::PFRAME_MASK != 0 {
            return Err("the frame's number leaked");
        }
        if pagemap::entry(&missing, true) & !pagemap::SOFT_DIRTY != 0 {
            return Err("a missing page");
        }
        let guard = pagemap::entry(&guard, true);
        if guard & pagemap::GUARD_REGION == 0 || guard & pagemap::PRESENT != 0 {
            return Err("a guard page");
        }
        // Past the last mapping there is nothing.
        if views::<1>(space, BASE + 0x100_0000)[0] != PageView::default() {
            return Err("an address without a mapping");
        }
        Ok(())
    })
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!("memory", smoke_memory_pagemap_entries);

/// VmPeak and VmHWM stay when the memory goes, and clear_refs 5 resets the
/// second; the counters by kind follow mprotect.
fn smoke_memory_status_counters_follow_the_mappings() -> TestResult {
    const BASE: u64 = 0x0000_0080_0200_0000;
    const SHMEM: u64 = BASE + 0x10_0000;
    with_space(|space| {
        space.map_region(lazy(BASE, 8, RW)).map_err(|_| "map")?;
        space
            .map_region(lazy(
                SHMEM,
                2,
                RW | RegionPerms::SHARED | RegionPerms::SHMEM,
            ))
            .map_err(|_| "map shmem")?;
        fault_in(space, BASE, 4)?;
        fault_in(space, SHMEM, 2)?;
        let full = space.memory_stats();
        if full.mapped_bytes != 10 * PAGE
            || full.peak_mapped_bytes != 10 * PAGE
            || full.resident_pages != 6
            || full.peak_resident_pages != 6
            || full.shmem_resident_pages != 2
            || full.exec_bytes != 0
        {
            return Err("the counters of fresh mappings");
        }
        space
            .punch_fixed(va(BASE, 2), 6 * PAGE)
            .map_err(|_| "unmap")?;
        let less = space.memory_stats();
        if less.mapped_bytes != 4 * PAGE || less.resident_pages != 4 {
            return Err("unmapped memory still counts");
        }
        if less.peak_mapped_bytes != 10 * PAGE || less.peak_resident_pages != 6 {
            return Err("a peak went down with the memory");
        }
        space
            .mprotect_range(va(BASE, 0), PAGE, RegionPerms::READ | RegionPerms::EXEC)
            .map_err(|_| "mprotect")?;
        let code = space.memory_stats();
        if code.exec_bytes != PAGE || code.data_stack_bytes != less.data_stack_bytes - PAGE {
            return Err("mprotect moves a page from data to code");
        }
        space.clear_refs(ClearRefs::PeakRss);
        let reset = space.memory_stats();
        if reset.peak_resident_pages != 4 || reset.peak_mapped_bytes != 10 * PAGE {
            return Err("clear_refs 5 resets the peak RSS and nothing else");
        }
        Ok(())
    })
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!("memory", smoke_memory_status_counters_follow_the_mappings);

/// A shmem page is dirty as a page and not only in a leaf (`PG_dirty`): a store
/// fault marks it (`fault_dirty_shared_page`), a written leaf that goes marks it
/// (`zap_present_folio_ptes`, at munmap and at exit), smaps counts a page that
/// is dirty although this mapping's leaf is clean (`smaps_account`), and the
/// mark goes with the frame when it is freed.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_memory_shmem_pages_are_dirty_as_pages() -> TestResult {
    use crate::page_flags::is_dirty;
    use crate::paging::{update_4kb_range_existing, LeafUpdate, PtFlags};
    const BASE: u64 = 0x0000_0080_0280_0000;
    const SHMEM: RegionPerms = RegionPerms(RW.0 | RegionPerms::SHARED.0 | RegionPerms::SHMEM.0);
    let mut frames = [PhysAddr::new(0); 4];
    for index in 0..frames.len() {
        match crate::alloc_frame() {
            Ok(frame) => frames[index] = frame.start_address(),
            Err(_) => {
                for frame in &frames[..index] {
                    crate::free_frame(crate::PhysFrame::new(*frame));
                }
                return TestResult::Skip("no frames");
            }
        }
    }
    let result = with_space(|space| {
        space
            .with_vma_transaction(|| {
                crate::with_shared_mapping_transaction(|| {
                    // SAFETY: both transactions are held; the root and the
                    // frames stay live for the mapping.
                    unsafe {
                        space.map_shared_region_locked(Region {
                            base: VirtAddr::new(BASE),
                            len: 4 * PAGE,
                            perms: SHMEM,
                            phys: frames.to_vec().into(),
                        })
                    }
                })
            })
            .map_err(|_| "map")?;
        if !store_fault(space, va(BASE, 0)) {
            return Err("the store fault failed");
        }
        if !is_dirty(frames[0]) {
            return Err("a store fault left its shmem page clean");
        }
        for page in 1..4 {
            // SAFETY: the page lies in a region of a live user root.
            unsafe { space.demand_alloc_page(va(BASE, page)) }.map_err(|_| "load fault")?;
        }
        if frames[1..].iter().any(|frame| is_dirty(*frame)) {
            return Err("a load fault dirtied a shmem page");
        }
        // As another mapping's written leaf would leave it when it went.
        crate::page_flags::mark_dirty(frames[1]);
        let region = space
            .regions_metadata_snapshot()
            .into_iter()
            .find(|region| region.base.as_u64() == BASE)
            .ok_or("no region")?;
        let stats = space.mem_size_stats(&region);
        if stats.shared_dirty + stats.private_dirty != 2 * PAGE {
            return Err("smaps did not count the page dirty that is");
        }
        // The leaves of pages 2 and 3 as a store through them leaves them.
        let write = |page| {
            // SAFETY: the live root; the dirty bit gives no right.
            let changed = unsafe {
                update_4kb_range_existing(
                    space.root,
                    va(BASE, page),
                    1,
                    true,
                    |_, _, old| LeafUpdate::Flags(old | PtFlags::DIRTY),
                    |_, _, _| {},
                )
            };
            changed == Ok(1)
        };
        if !write(2) || !write(3) {
            return Err("could not write the leaves");
        }
        space.punch_fixed(va(BASE, 2), PAGE).map_err(|_| "unmap")?;
        if !is_dirty(frames[2]) {
            return Err("munmap lost what a written leaf said of its page");
        }
        if is_dirty(frames[3]) {
            return Err("a page went dirty while its written leaf stays");
        }
        Ok(())
    });
    // The space is gone, and with it the written leaf of page 3.
    let exit = is_dirty(frames[3]);
    for frame in frames {
        crate::free_frame(crate::PhysFrame::new(frame));
    }
    let freed = frames.iter().all(|frame| !is_dirty(*frame));
    match result {
        TestResult::Pass if !exit => TestResult::Fail("exit lost what a written leaf said"),
        TestResult::Pass if !freed => TestResult::Fail("a freed frame kept its page's dirty bit"),
        other => other,
    }
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!("memory", smoke_memory_shmem_pages_are_dirty_as_pages);

/// `madvise(MADV_DONTNEED)` of a shared mapping takes its leaves
/// (`zap_page_range_single`) and leaves the pages with their object: a written
/// shmem leaf leaves its page dirty, nothing is freed, and the next access maps
/// the same page. A mapping that faults its pages in from its file gives them
/// up from its RSS too.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_memory_dontneed_zaps_shared_mappings() -> TestResult {
    use crate::paging::{translate, update_4kb_range_existing, LeafUpdate, PtFlags};
    const SHMEM_BASE: u64 = 0x0000_0080_0380_0000;
    const FILE_BASE: u64 = 0x0000_0080_0390_0000;
    const SHMEM: RegionPerms = RegionPerms(RW.0 | RegionPerms::SHARED.0 | RegionPerms::SHMEM.0);
    const FILE: RegionPerms =
        RegionPerms(RW.0 | RegionPerms::SHARED.0 | RegionPerms::FILE_DEMAND.0);
    let mut frames = [PhysAddr::new(0); 4];
    for index in 0..frames.len() {
        match crate::alloc_frame() {
            Ok(frame) => frames[index] = frame.start_address(),
            Err(_) => {
                for frame in &frames[..index] {
                    crate::free_frame(crate::PhysFrame::new(*frame));
                }
                return TestResult::Skip("no frames");
            }
        }
    }
    let result = with_space(|space| {
        for (base, perms, pages) in [
            (SHMEM_BASE, SHMEM, &frames[..2]),
            (FILE_BASE, FILE, &frames[2..]),
        ] {
            space
                .with_vma_transaction(|| {
                    crate::with_shared_mapping_transaction(|| {
                        // SAFETY: both transactions are held; the frames stay
                        // live for the mapping, which owns none of them.
                        unsafe {
                            space.map_shared_region_locked(Region {
                                base: VirtAddr::new(base),
                                len: 2 * PAGE,
                                perms,
                                phys: pages.to_vec().into(),
                            })
                        }
                    })
                })
                .map_err(|_| "map")?;
            fault_in(space, base, 2)?;
        }
        // SAFETY: the live root; the dirty bit gives no right.
        let written = unsafe {
            update_4kb_range_existing(
                space.root,
                va(SHMEM_BASE, 1),
                1,
                true,
                |_, _, old| LeafUpdate::Flags(old | PtFlags::DIRTY),
                |_, _, _| {},
            )
        };
        if written != Ok(1) {
            return Err("could not write the leaf");
        }
        let before = space.memory_stats().resident_pages;
        space
            .madvise_dontneed(va(SHMEM_BASE, 0), 2 * PAGE)
            .map_err(|_| "MADV_DONTNEED of a shmem mapping failed")?;
        space
            .madvise_dontneed(va(FILE_BASE, 0), 2 * PAGE)
            .map_err(|_| "MADV_DONTNEED of a file mapping failed")?;
        for base in [SHMEM_BASE, FILE_BASE] {
            for page in 0..2 {
                // SAFETY: the live root of the fixture.
                if unsafe { translate(space.root, va(base, page)) }.is_some() {
                    return Err("a shared leaf stayed");
                }
            }
        }
        if !crate::page_flags::is_dirty(frames[1]) {
            return Err("the written shmem leaf did not leave its page dirty");
        }
        let backing = |base: u64| {
            space
                .regions_snapshot()
                .into_iter()
                .find(|region| region.base.as_u64() == base)
                .map(|region| region.phys.iter().copied().collect::<alloc::vec::Vec<_>>())
        };
        if backing(SHMEM_BASE).as_deref() != Some(&frames[..2]) {
            return Err("the shmem mapping lost the pages it was given");
        }
        if backing(FILE_BASE).is_some_and(|phys| phys.iter().any(|p| p.raw() != 0)) {
            return Err("the file mapping kept its pages");
        }
        if space.memory_stats().resident_pages != before - 2 {
            return Err("the file mapping's pages stayed in its RSS");
        }
        // The shmem mapping maps the same page again.
        fault_in(space, SHMEM_BASE, 1)?;
        // SAFETY: as above.
        if unsafe { translate(space.root, va(SHMEM_BASE, 0)) } != Some(frames[0]) {
            return Err("the next access did not map the same page");
        }
        Ok(())
    });
    for frame in frames {
        crate::free_frame(crate::PhysFrame::new(frame));
    }
    result
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!("memory", smoke_memory_dontneed_zaps_shared_mappings);

/// mbind(MPOL_MF_MOVE) moves the pages of shared memory in its range too, as
/// Linux moves shmem folios: each misplaced page goes to the owner's mover,
/// with no lock of the address space held. One left because others map it is
/// no failure (`migrate_folio_add`); one that could not move is.
fn smoke_memory_conform_range_moves_shared_pages() -> TestResult {
    const BASE: u64 = 0x0000_0080_03A0_0000;
    const SHMEM: RegionPerms = RegionPerms(RW.0 | RegionPerms::SHARED.0 | RegionPerms::SHMEM.0);
    let mut frames = [PhysAddr::new(0); 2];
    for index in 0..frames.len() {
        match crate::alloc_frame() {
            Ok(frame) => frames[index] = frame.start_address(),
            Err(_) => {
                for frame in &frames[..index] {
                    crate::free_frame(crate::PhysFrame::new(*frame));
                }
                return TestResult::Skip("no frames");
            }
        }
    }
    // SAFETY: narf-frame supplies the topology hook.
    let node = unsafe { crate::frame::narf_phys_node(frames[0].raw()) };
    // SAFETY: as above.
    let other = unsafe { crate::frame::narf_phys_node(frames[1].raw()) };
    let elsewhere = (0..crate::frame::MAX_NUMA_NODES).find(|n| *n != node && *n != other);
    let result = with_space(|space| {
        let Some(elsewhere) = elsewhere else {
            return Ok(());
        };
        space
            .with_vma_transaction(|| {
                crate::with_shared_mapping_transaction(|| {
                    // SAFETY: both transactions are held; the frames stay live
                    // for the mapping, which owns none of them.
                    unsafe {
                        space.map_shared_region_locked(Region {
                            base: VirtAddr::new(BASE),
                            len: 2 * PAGE,
                            perms: SHMEM,
                            phys: frames.to_vec().into(),
                        })
                    }
                })
            })
            .map_err(|_| "map")?;
        let asked = core::cell::RefCell::new(alloc::vec::Vec::new());
        let mut mover = |at: VirtAddr, to: usize| {
            // The mover takes the region lock of the address space, as the
            // registry's does.
            let _ = space.page_backing(at);
            let mut asked = asked.borrow_mut();
            asked.push((at.as_u64(), to));
            if asked.len() == 1 {
                Ok(())
            } else {
                Err(crate::AddressSpaceError::CowShared)
            }
        };
        let target = 1u64 << elsewhere;
        // SAFETY: the live fixture; nothing else changes it.
        let audit = unsafe {
            space.conform_range_to_nodes(va(BASE, 0), 2 * PAGE, target, false, false, &mut mover)
        };
        if audit != Ok(2) {
            return Err("the audit did not count both misplaced shared pages");
        }
        if !asked.borrow().is_empty() {
            return Err("an audit moved a page");
        }
        // SAFETY: as above.
        let moved = unsafe {
            space.conform_range_to_nodes(va(BASE, 0), 2 * PAGE, target, true, false, &mut mover)
        };
        if moved != Ok(0) {
            return Err("a shared page left to its other mappings counted as a failure");
        }
        if *asked.borrow() != [(BASE, elsewhere), (BASE + PAGE, elsewhere)] {
            return Err("the shared pages did not go to the mover");
        }
        let mut refuse = |_: VirtAddr, _: usize| Err(crate::AddressSpaceError::Pinned);
        // SAFETY: as above.
        let failed = unsafe {
            space.conform_range_to_nodes(va(BASE, 0), 2 * PAGE, target, true, false, &mut refuse)
        };
        if failed != Ok(2) {
            return Err("shared pages that could not move were not counted");
        }
        Ok(())
    });
    for frame in frames {
        crate::free_frame(crate::PhysFrame::new(frame));
    }
    result
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!("memory", smoke_memory_conform_range_moves_shared_pages);

/// `queue_pages_test_walk`: `mbind` walks a `VM_PFNMAP` VMA only for
/// `MPOL_MF_STRICT`, and finds no folio there (`vm_normal_folio`), so a
/// driver's pages on another node are neither counted (no `EIO`) nor moved,
/// while the VMA still covers its part of the range.
fn smoke_memory_conform_range_passes_over_pfn_mappings() -> TestResult {
    const BASE: u64 = 0x0000_0080_03B0_0000;
    let Ok(frame) = crate::alloc_frame() else {
        return TestResult::Skip("no frames");
    };
    let frame = frame.start_address();
    // SAFETY: narf-frame supplies the topology hook.
    let node = unsafe { crate::frame::narf_phys_node(frame.raw()) };
    let elsewhere = (0..crate::frame::MAX_NUMA_NODES).find(|n| *n != node);
    let result = with_space(|space| {
        let Some(elsewhere) = elsewhere else {
            return Ok(());
        };
        // A driver's pages: `SHARED | LOCK_EXEMPT` without `PINNABLE_RAM`.
        space
            .map_region(Region {
                base: VirtAddr::new(BASE),
                len: PAGE,
                perms: RW | RegionPerms::SHARED | RegionPerms::LOCK_EXEMPT,
                phys: alloc::vec![frame].into(),
            })
            .map_err(|_| "map")?;
        let asked = core::cell::Cell::new(0);
        let mut mover = |_: VirtAddr, _: usize| {
            asked.set(asked.get() + 1);
            Ok(())
        };
        let target = 1u64 << elsewhere;
        for do_move in [false, true] {
            // SAFETY: the live fixture; nothing else changes it.
            let misplaced = unsafe {
                space.conform_range_to_nodes(va(BASE, 0), PAGE, target, do_move, true, &mut mover)
            };
            if misplaced != Ok(0) {
                return Err("a page of a VM_PFNMAP mapping counted as misplaced");
            }
        }
        if asked.get() != 0 {
            return Err("a page of a VM_PFNMAP mapping was moved");
        }
        Ok(())
    });
    // SHARED regions borrow their frames; the test owns this one.
    crate::free_frame(crate::PhysFrame::new(frame));
    result
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!(
    "memory",
    smoke_memory_conform_range_passes_over_pfn_mappings
);
