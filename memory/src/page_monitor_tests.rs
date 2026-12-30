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
            // It is more than there is memory, so it must not count.
            perms: RW | RegionPerms::ANON_MERGEABLE | RegionPerms::NORESERVE,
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
fn store_fault(space: &AddressSpace, at: VirtAddr) -> bool {
    // SAFETY: a live user root with the frame tables up; nobody runs in it.
    unsafe { space.cow_split_on_write(at).is_ok() && space.remap_page(at).is_ok() }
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
        let before = referenced()?;
        space.clear_refs(ClearRefs::Mapped);
        if referenced()? != before {
            return Err("clearing file pages touched anonymous ones");
        }
        space.clear_refs(ClearRefs::Anonymous);
        if referenced()? != 0 {
            return Err("an anonymous page stayed referenced");
        }
        Ok(())
    })
}
kernel_test_in!("memory", smoke_memory_clear_refs_by_kind);

/// `smaps_page_accumulate`: a page that two processes map counts half for each,
/// and is shared until one of them writes.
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
        // Without a leaf they are there for the child too (`copy_present_ptes`).
        let untouched = stats(&child);
        let resident = child.residency_range(va(BASE, 0), 4 * PAGE);
        // SAFETY: `child` owns its fresh root.
        unsafe { child.materialize() }.map_err(|_| "materialize child")?;
        let result = (|| {
            if untouched.resident != 2 * PAGE
                || untouched.pss >> MemSizeStats::PSS_SHIFT != PAGE
                || resident != Ok(alloc::vec![1, 1, 0, 0])
            {
                return Err("a child that touched nothing does not have the pages");
            }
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
kernel_test_in!("memory", smoke_memory_size_stats_split_shared_pages);

/// Each page that is there and locked is told once, in as many steps as the room
/// needs, and those outside the lock are not.
fn smoke_memory_locked_pages_are_told() -> TestResult {
    const BASE: u64 = 0x0000_0080_0190_0000;
    with_space(|space| {
        let told = |room: usize| {
            let mut pages = alloc::vec::Vec::with_capacity(room);
            let mut all = alloc::vec::Vec::new();
            let mut at = Some(0);
            while let Some(from) = at {
                at = space.locked_pages(from, &mut pages);
                all.append(&mut pages);
                if all.len() > 16 {
                    break;
                }
            }
            all
        };
        space.map_region(lazy(BASE, 8, RW)).map_err(|_| "map")?;
        fault_in(space, BASE, 6)?;
        if !told(1).is_empty() {
            return Err("a page is locked that nobody locked");
        }
        // Pages 2 to 7, of which 2 to 5 are there.
        space
            .mlock_range_onfault(va(BASE, 2), 6 * PAGE)
            .map_err(|_| "mlock")?;
        let views = views::<8>(space, BASE);
        for room in [1, 3, 64] {
            let pages = told(room);
            let frames = pages.iter().map(|page| page.frame.raw() / PAGE);
            if !frames.eq(views[2..6].iter().map(|view| view.frame)) {
                return Err("not each locked page that is there is told, once");
            }
            if pages.iter().any(|page| page.shared) {
                return Err("a page of one program is shared");
            }
        }
        space.munlock_all().map_err(|_| "munlock")?;
        if !told(1).is_empty() {
            return Err("a page stays locked");
        }
        Ok(())
    })
}
kernel_test_in!("memory", smoke_memory_locked_pages_are_told);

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
    // A shared object's pages are its own: the mapping comes with them.
    let mut object = alloc::vec::Vec::new();
    while object.len() < 2 {
        let Ok(frame) = crate::alloc_frame() else {
            crate::frame::free_phys_batch(&object);
            return TestResult::Skip("frame drained");
        };
        object.push(frame.start_address());
    }
    let result = with_space(|space| {
        space.map_region(lazy(BASE, 8, RW)).map_err(|_| "map")?;
        space
            .map_region(Region {
                base: VirtAddr::new(SHMEM),
                len: 2 * PAGE,
                perms: RW | RegionPerms::SHARED | RegionPerms::SHMEM,
                phys: object.clone().into(),
            })
            .map_err(|_| "map shmem")?;
        fault_in(space, BASE, 4)?;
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
    });
    crate::frame::free_phys_batch(&object);
    result
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!("memory", smoke_memory_status_counters_follow_the_mappings);
