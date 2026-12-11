// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The zero page: what a load from private anonymous memory maps, and what
//! every other path does with it. Linux v7.1-rc5 `mm/memory.c`
//! (`do_anonymous_page`, `wp_page_copy`, `vm_normal_page`), `mm/gup.c`
//! (`populate_vma_page_range`), `mm/madvise.c` and `mm/migrate.c`
//! (`__add_folio_for_migration`).

use alloc::boxed::Box;

use crate::{
    AddressSpace, AddressSpaceError, PageAccess, PageView, PhysAddr, Region, RegionPerms,
    RemoteAccess, RemoteBuf, VirtAddr,
};
use narf_kernel_test::{kernel_test_in, TestResult};

const PAGE: u64 = 0x1000;
const BASE: u64 = 0x0000_0071_0000_0000;
const RW: RegionPerms = RegionPerms(RegionPerms::READ.0 | RegionPerms::WRITE.0);

fn lazy(pages: u64, perms: RegionPerms) -> Region {
    Region {
        base: VirtAddr::new(BASE),
        len: pages * PAGE,
        perms,
        phys: alloc::vec![PhysAddr::new(0); pages as usize].into(),
    }
}

fn va(page: u64) -> VirtAddr {
    VirtAddr::new(BASE + page * PAGE)
}

fn with_space(body: impl FnOnce(&AddressSpace) -> Result<(), &'static str>) -> TestResult {
    // SAFETY: a fresh user address space; its root is live until dropped.
    let Ok(space) = (unsafe { AddressSpace::new_for_user() }) else {
        return TestResult::Skip("new_for_user failed");
    };
    let space = Box::new(space);
    if crate::frame::zero_page().is_none() {
        return TestResult::Skip("no frame for the zero page");
    }
    match body(&space) {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

fn load(space: &AddressSpace, page: u64) -> Result<(), &'static str> {
    // SAFETY: the page lies in a region of a live user root.
    unsafe { space.demand_alloc_page_for_fault(va(page), PageAccess::Read, 0) }
        .map_err(|_| "load fault failed")
}

fn backing(space: &AddressSpace, page: u64) -> PhysAddr {
    space
        .page_backing(va(page))
        .map_or(PhysAddr::new(0), |(_, phys)| phys)
}

fn rss(space: &AddressSpace) -> u64 {
    space.memory_stats().resident_pages
}

fn leaf_writable(space: &AddressSpace, page: u64) -> Option<bool> {
    // SAFETY: the live root of `space`; the walk only reads.
    unsafe { crate::paging::leaf_flags_at(space.root, va(page)) }.map(|(flags, _)| flags.writable())
}

fn zero_page_is_zero() -> bool {
    let Some(zero) = crate::frame::zero_page() else {
        return false;
    };
    // SAFETY: the zero page is RAM that is never freed.
    let bytes = unsafe { core::slice::from_raw_parts(zero.kernel_ptr::<u8>(), PAGE as usize) };
    bytes.iter().all(|&byte| byte == 0)
}

/// A load maps the zero page read-only, counted nowhere; the first store
/// gives the page a frame of its own (`wp_page_copy`), and the zero page
/// stays zero.
fn smoke_memory_zero_page_load_then_store() -> TestResult {
    with_space(|space| {
        space.map_region(lazy(2, RW)).map_err(|_| "map failed")?;
        load(space, 0)?;
        load(space, 1)?;
        let zero = backing(space, 0);
        if !crate::frame::is_zero_page(zero) || backing(space, 1) != zero {
            return Err("a load did not map the zero page");
        }
        if rss(space) != 0 {
            return Err("the zero page counts in RSS");
        }
        if crate::rmap::owner_count(zero) != 0 {
            return Err("the zero page has reverse-map owners");
        }
        if leaf_writable(space, 0) != Some(false) {
            return Err("the zero page is mapped writable");
        }
        // SAFETY: a live root; the store is the trap path's.
        if !unsafe { space.resolve_write_fault(va(0)) } {
            return Err("a store to the zero page did not resolve");
        }
        let own = backing(space, 0);
        if own.raw() == 0 || crate::frame::is_zero_page(own) {
            return Err("a store left the zero page in place");
        }
        if backing(space, 1) != zero {
            return Err("a store to one page moved another");
        }
        if rss(space) != 1 || leaf_writable(space, 0) != Some(true) {
            return Err("the copy is not a writable page of the mapping's");
        }
        if !zero_page_is_zero() {
            return Err("the zero page is not zero");
        }
        Ok(())
    })
}
kernel_test_in!("memory", smoke_memory_zero_page_load_then_store);

/// A store fault, a shared mapping and a read-only one that is forced to be
/// written never get the zero page; populating a writable private mapping
/// breaks it (`populate_vma_page_range` with `FOLL_WRITE`).
fn smoke_memory_zero_page_only_for_loads() -> TestResult {
    with_space(|space| {
        space.map_region(lazy(3, RW)).map_err(|_| "map failed")?;
        // SAFETY: the page lies in a region of a live user root.
        unsafe { space.demand_alloc_page_for_fault(va(0), PageAccess::Write, 0) }
            .map_err(|_| "store fault failed")?;
        if crate::frame::is_zero_page(backing(space, 0)) {
            return Err("a store fault mapped the zero page");
        }
        // The kernel's own backing is a page of its own.
        // SAFETY: as above.
        unsafe { space.demand_alloc_page(va(1)) }.map_err(|_| "backing failed")?;
        if crate::frame::is_zero_page(backing(space, 1)) {
            return Err("demand_alloc_page mapped the zero page");
        }
        load(space, 2)?;
        space.mlock_range(va(2), PAGE).map_err(|_| "mlock failed")?;
        let locked = backing(space, 2);
        if locked.raw() == 0 || crate::frame::is_zero_page(locked) {
            return Err("mlock left the zero page in a writable private mapping");
        }
        if rss(space) != 3 {
            return Err("RSS is not the three pages of their own");
        }
        Ok(())
    })
}
kernel_test_in!("memory", smoke_memory_zero_page_only_for_loads);

/// A forced remote write (`/proc/<pid>/mem`, ptrace) into a page that maps
/// the zero page writes a copy, never the zero page.
fn smoke_memory_zero_page_remote_write_copies() -> TestResult {
    with_space(|space| {
        space
            .map_region(lazy(1, RegionPerms::READ))
            .map_err(|_| "map failed")?;
        load(space, 0)?;
        if !crate::frame::is_zero_page(backing(space, 0)) {
            return Err("a load did not map the zero page");
        }
        let access = RemoteAccess {
            write: true,
            force: true,
            expand_stack: None,
        };
        // SAFETY: a live root that no CPU runs; the write is ptrace's.
        let done = unsafe { space.access_remote(BASE + 8, RemoteBuf::Write(b"narf"), access) };
        if done != 4 {
            return Err("the forced write did not complete");
        }
        let own = backing(space, 0);
        if crate::frame::is_zero_page(own) || own.raw() == 0 {
            return Err("the forced write did not copy the zero page");
        }
        // SAFETY: the page's own frame, live while it is mapped.
        let seen = unsafe { core::slice::from_raw_parts(own.kernel_ptr::<u8>().add(8), 4) };
        if seen != b"narf" || !zero_page_is_zero() {
            return Err("the write did not land in the copy alone");
        }
        Ok(())
    })
}
kernel_test_in!("memory", smoke_memory_zero_page_remote_write_copies);

/// mprotect never makes the zero page writable, unmapping and
/// MADV_DONTNEED free nothing and count nothing, and migration refuses it
/// (`-EFAULT` from move_pages).
fn smoke_memory_zero_page_survives_every_unmap() -> TestResult {
    with_space(|space| {
        space.map_region(lazy(4, RW)).map_err(|_| "map failed")?;
        for page in 0..4 {
            load(space, page)?;
        }
        space
            .mprotect_range(va(0), 4 * PAGE, RegionPerms::READ)
            .map_err(|_| "mprotect read failed")?;
        space
            .mprotect_range(va(0), 4 * PAGE, RW)
            .map_err(|_| "mprotect write failed")?;
        if (0..4).any(|page| leaf_writable(space, page) == Some(true)) {
            return Err("mprotect made the zero page writable");
        }
        // SAFETY: a live root.
        match unsafe { space.migrate_page_to_node(va(0), 0, true) } {
            Err(AddressSpaceError::ZeroPage) => {}
            _ => return Err("migration did not refuse the zero page"),
        }
        let mut views = [PageView::default(); 1];
        space.page_views(va(1), &mut views);
        if !views[0].is(PageView::PRESENT) || !views[0].is(PageView::SPECIAL) {
            return Err("pagemap does not see a present special page");
        }
        space
            .madvise_dontneed(va(0), PAGE)
            .map_err(|_| "DONTNEED failed")?;
        if backing(space, 0).raw() != 0 || rss(space) != 0 {
            return Err("DONTNEED kept the zero page or counted it");
        }
        space.unmap_region(va(0)).map_err(|_| "munmap failed")?;
        let zero = crate::frame::zero_page().ok_or("zero page gone")?;
        if !crate::frame::is_zero_page(zero) || crate::frame::cow::count(zero) == 0 {
            return Err("unmapping released the zero page");
        }
        if !zero_page_is_zero() {
            return Err("the zero page is not zero");
        }
        Ok(())
    })
}
kernel_test_in!("memory", smoke_memory_zero_page_survives_every_unmap);

/// A kernel store into user memory resolves its page as a write fault would
/// (`with_user_page_for_write`, `get_user_pages` with `FOLL_WRITE`): one that
/// maps the zero page gets a page of its own first, also across a page
/// boundary, and the zero page stays zero.
fn smoke_memory_kernel_store_never_reaches_the_zero_page() -> TestResult {
    with_space(|space| {
        space.map_region(lazy(2, RW)).map_err(|_| "map failed")?;
        load(space, 0)?;
        load(space, 1)?;
        // SAFETY: a live root that no CPU runs.
        let stored = unsafe {
            space.with_user_page_for_write(BASE + 16, false, |bytes| {
                bytes[..4].copy_from_slice(&u32::MAX.to_le_bytes());
                bytes.len()
            })
        };
        if stored != Some(PAGE as usize - 16) {
            return Err("the store did not get the rest of its page");
        }
        let own = backing(space, 0);
        if own.raw() == 0 || crate::frame::is_zero_page(own) {
            return Err("the store left the zero page in place");
        }
        // SAFETY: as above.
        if !unsafe { space.write_user_bytes(BASE + PAGE - 2, &[0xAB; 4], false) } {
            return Err("a store across the page boundary failed");
        }
        if crate::frame::is_zero_page(backing(space, 1)) {
            return Err("the second page of the store kept the zero page");
        }
        if !zero_page_is_zero() {
            return Err("a kernel store reached the zero page");
        }
        if rss(space) != 2 {
            return Err("the copies are not counted");
        }
        Ok(())
    })
}
kernel_test_in!(
    "memory",
    smoke_memory_kernel_store_never_reaches_the_zero_page
);
