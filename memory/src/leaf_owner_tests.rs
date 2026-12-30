// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! A leaf and its reverse-map owner stay together, whatever moves, reprotects
//! or drops the page.
//!
//! `clone_for_fork` gives the child its pages without leaves and without
//! owners. Each test here has such a child, or a mapping of another object's
//! frames, go through an operation, and then looks at every page: a leaf maps
//! the frame that its region names and has exactly one owner, and nothing owns
//! a page of an address space that is gone. Owners are counted by page-table
//! root, so what other tests left behind does not matter.

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::{
    AddressSpace, AddressSpaceError, MremapLimits, PhysAddr, PhysFrame, Region, RegionPerms,
    VirtAddr,
};

const PAGE: u64 = 0x1000;
/// More than a chunk of region backing, and more than one page table.
const PAGES: u64 = 70;
/// The offset in a 2 MiB range at which [`PAGES`] pages need two page tables.
const NEAR_TABLE_END: u64 = 0x1E_0000;

type Check = Result<(), &'static str>;

fn va(base: u64, page: u64) -> VirtAddr {
    VirtAddr::new(base + page * PAGE)
}

fn rw() -> RegionPerms {
    RegionPerms::READ | RegionPerms::WRITE
}

fn leaf(space: &AddressSpace, at: VirtAddr) -> Option<PhysAddr> {
    // SAFETY: a test's own live root; the walk only reads.
    unsafe { crate::paging::translate(space.root, at) }
}

fn backing(space: &AddressSpace, at: VirtAddr) -> PhysAddr {
    space
        .page_backing(at)
        .map_or(PhysAddr::new(0), |(_, phys)| phys)
}

/// How many owners `phys` has under the page-table root `root`.
fn owners_under(root: PhysAddr, phys: PhysAddr) -> usize {
    let mut owners = 0;
    crate::rmap::for_each_owner(phys, |owner| owners += usize::from(owner.root == root));
    owners
}

/// Every leaf in the range maps its region's frame and has its owner, and no
/// page has an owner without a leaf. Returns how many leaves there are.
fn leaves(space: &AddressSpace, base: u64, pages: u64) -> Result<u64, &'static str> {
    let mut found = 0;
    for page in 0..pages {
        let at = va(base, page);
        let phys = backing(space, at);
        match leaf(space, at) {
            Some(mapped) if mapped != phys => return Err("a leaf maps another frame"),
            Some(_) if !crate::rmap::contains_owner(phys, space.root, at) => {
                return Err("a leaf has no reverse-map owner")
            }
            Some(_) => found += 1,
            None if crate::rmap::contains_owner(phys, space.root, at) => {
                return Err("a page without a leaf has a reverse-map owner")
            }
            None => {}
        }
    }
    Ok(found)
}

fn holds(space: &AddressSpace, at: VirtAddr, byte: u8) -> bool {
    let phys = backing(space, at);
    // SAFETY: a non-zero frame backs a page of `space`, in the direct map.
    phys.raw() != 0 && unsafe { *phys.kernel_ptr::<u8>() } == byte
}

fn new_space() -> Result<AddressSpace, TestResult> {
    // SAFETY: paging and the frame allocator are up in kernel tests.
    unsafe { AddressSpace::new_for_user() }.map_err(|_| TestResult::Skip("no address space"))
}

/// `pages` frames, the first bytes of each its number.
fn frames(pages: u64) -> Result<Vec<PhysAddr>, TestResult> {
    let mut frames = Vec::new();
    for page in 0..pages {
        let Ok(frame) = crate::alloc_frame() else {
            free(&frames);
            return Err(TestResult::Skip("frame allocator drained"));
        };
        let phys = frame.start_address();
        // SAFETY: a fresh frame of this test, in the direct map.
        unsafe { core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), page as u8 + 1, 4096) };
        frames.push(phys);
    }
    Ok(frames)
}

fn free(frames: &[PhysAddr]) {
    for &phys in frames {
        crate::free_frame(PhysFrame::new(phys));
    }
}

fn map(space: &AddressSpace, base: u64, perms: RegionPerms, phys: &[PhysAddr]) -> Check {
    space
        .map_region(Region {
            base: VirtAddr::new(base),
            len: phys.len() as u64 * PAGE,
            perms,
            phys: phys.to_vec().into(),
        })
        .map_err(|_| "map_region failed")?;
    // SAFETY: the test's own live root.
    unsafe { space.materialize() }.map_err(|_| "materialize failed")
}

/// A parent with `pages` private pages at `base`, and its fork child, which has
/// touched none of them.
fn family(
    base: u64,
    pages: u64,
    perms: RegionPerms,
) -> Result<(AddressSpace, AddressSpace), TestResult> {
    let parent = new_space()?;
    let phys = frames(pages)?;
    map(&parent, base, perms, &phys).map_err(TestResult::Fail)?;
    // SAFETY: an inactive address space of this test.
    let child = unsafe { parent.clone_for_fork() }.map_err(|_| TestResult::Fail("fork failed"))?;
    if leaves(&child, base, pages) != Ok(0) {
        return Err(TestResult::Fail("a fork child has leaves already"));
    }
    Ok((parent, child))
}

fn touch(space: &AddressSpace, at: VirtAddr) -> Check {
    // SAFETY: the ordinary fault path on the test's own live root.
    unsafe { space.demand_alloc_page(at) }.map_err(|_| "a fault failed")
}

/// A moving `mremap` of a private mapping from `pages` pages to `new_pages`.
fn relocate(space: &AddressSpace, from: u64, pages: u64, to: u64, new_pages: u64) -> Check {
    // SAFETY: both ranges are the test's own; the root is live.
    unsafe {
        space.relocate_region(
            VirtAddr::new(from),
            pages * PAGE,
            VirtAddr::new(to),
            new_pages * PAGE,
        )
    }
    .map_err(|_| "mremap failed")
}

/// Drop `space` and check that none of `phys` is owned by it any more.
fn drop_leaves_nothing(space: AddressSpace, phys: &[PhysAddr]) -> Check {
    let root = space.root;
    drop(space);
    if phys.iter().any(|&phys| owners_under(root, phys) != 0) {
        return Err("a dead address space still owns a page");
    }
    Ok(())
}

fn run(body: impl FnOnce() -> Result<(), TestResult>) -> TestResult {
    match body() {
        Ok(()) => TestResult::Pass,
        Err(result) => result,
    }
}

/// `MREMAP_DONTUNMAP` in a fork child moves pages that the child has touched
/// and pages that it has not.
fn smoke_leaf_owner_dontunmap_after_fork() -> TestResult {
    const BASE: u64 = 0x0000_4081_0000_0000 + NEAR_TABLE_END;
    const DEST: u64 = 0x0000_4081_1000_0000;
    run(|| {
        let (parent, child) = family(BASE, PAGES, rw())?;
        let shared: Vec<_> = (0..PAGES)
            .map(|page| backing(&parent, va(BASE, page)))
            .collect();
        let result = (|| {
            touch(&child, va(BASE, 3))?;
            child
                .with_vma_transaction(|| {
                    // SAFETY: the VMA transaction is held over a live root.
                    unsafe {
                        child.dontunmap_region_locked_limited(
                            VirtAddr::new(BASE),
                            PAGES * PAGE,
                            VirtAddr::new(DEST),
                            MremapLimits::UNLIMITED,
                        )
                    }
                })
                .map_err(|_| "MREMAP_DONTUNMAP refused inherited pages")?;
            if leaves(&child, DEST, PAGES)? != PAGES || leaves(&child, BASE, PAGES)? != 0 {
                return Err("MREMAP_DONTUNMAP did not move every leaf");
            }
            if shared
                .iter()
                .any(|&phys| owners_under(child.root, phys) != 1)
            {
                return Err("a moved page has not exactly one owner in the child");
            }
            if (0..PAGES).any(|page| !holds(&child, va(DEST, page), page as u8 + 1)) {
                return Err("a moved page lost its contents");
            }
            if leaves(&parent, BASE, PAGES)? != PAGES {
                return Err("the child's move reached the parent");
            }
            Ok(())
        })();
        result
            .and_then(|()| drop_leaves_nothing(child, &shared))
            .map_err(TestResult::Fail)
    })
}
kernel_test_in!("memory/leaf_owner", smoke_leaf_owner_dontunmap_after_fork);

/// `mprotect` in a fork child gives each leaf that it installs its owner, also
/// on the way back from `PROT_NONE`, and a moving `mremap` takes both along.
fn smoke_leaf_owner_mprotect_then_move_after_fork() -> TestResult {
    const BASE: u64 = 0x0000_4081_2000_0000 + NEAR_TABLE_END;
    const DEST: u64 = 0x0000_4081_3000_0000;
    run(|| {
        let (parent, child) = family(BASE, PAGES, rw())?;
        let shared: Vec<_> = (0..PAGES)
            .map(|page| backing(&parent, va(BASE, page)))
            .collect();
        let result = (|| {
            touch(&child, va(BASE, 65))?;
            let protect = |perms: RegionPerms| {
                child
                    .mprotect_range(VirtAddr::new(BASE), PAGES * PAGE, perms)
                    .map_err(|_| "mprotect failed")
            };
            protect(RegionPerms::READ)?;
            if leaves(&child, BASE, PAGES)? != PAGES {
                return Err("mprotect did not map the resident pages");
            }
            protect(RegionPerms(0))?;
            if (0..PAGES).any(|page| leaf(&child, va(BASE, page)).is_some()) {
                return Err("PROT_NONE left a leaf");
            }
            protect(rw())?;
            if leaves(&child, BASE, PAGES)? != PAGES {
                return Err("the way back from PROT_NONE did not map the pages");
            }
            relocate(&child, BASE, PAGES, DEST, PAGES - 1)?;
            if leaves(&child, DEST, PAGES - 1)? != PAGES - 1 {
                return Err("mremap did not move every leaf");
            }
            if (0..PAGES as usize).any(|page| {
                owners_under(child.root, shared[page]) != usize::from(page as u64 != PAGES - 1)
            }) {
                return Err("mremap left an owner behind, or a page without one");
            }
            Ok(())
        })();
        result
            .and_then(|()| drop_leaves_nothing(child, &shared))
            .map_err(TestResult::Fail)
    })
}
kernel_test_in!(
    "memory/leaf_owner",
    smoke_leaf_owner_mprotect_then_move_after_fork
);

/// A moving `mremap` straight after fork: the destination has leaves and
/// owners. A `PROT_NONE` mapping moves without either.
fn smoke_leaf_owner_move_of_untouched_pages() -> TestResult {
    const BASE: u64 = 0x0000_4081_4000_0000;
    const DEST: u64 = 0x0000_4081_5000_0000;
    const LAST: u64 = 0x0000_4081_6000_0000;
    run(|| {
        let (parent, child) = family(BASE, 4, rw())?;
        let shared: Vec<_> = (0..4)
            .map(|page| backing(&parent, va(BASE, page)))
            .collect();
        let result = (|| {
            relocate(&child, BASE, 4, DEST, 4)?;
            if leaves(&child, DEST, 4)? != 4 {
                return Err("untouched pages did not move with leaves");
            }
            drop_leaves_nothing(child, &shared)?;
            // SAFETY: an inactive address space of this test.
            let child = unsafe { parent.clone_for_fork() }.map_err(|_| "second fork failed")?;
            child
                .mprotect_range(VirtAddr::new(BASE), 4 * PAGE, RegionPerms(0))
                .map_err(|_| "mprotect failed")?;
            relocate(&child, BASE, 4, LAST, 4)?;
            if leaves(&child, LAST, 4)? != 0 {
                return Err("a PROT_NONE mapping gained leaves on the move");
            }
            drop_leaves_nothing(child, &shared)
        })();
        result.map_err(TestResult::Fail)
    })
}
kernel_test_in!(
    "memory/leaf_owner",
    smoke_leaf_owner_move_of_untouched_pages
);

/// The frames of a shared object, two mappings of which are tested by `body`:
/// the parent's and that of its fork child, which has no leaves yet.
fn with_shared(
    base: u64,
    perms: RegionPerms,
    body: impl FnOnce(&AddressSpace, &AddressSpace, &[PhysAddr]) -> Check,
) -> TestResult {
    run(|| {
        let parent = new_space()?;
        let object = frames(4)?;
        let root = parent.root;
        let result = map(&parent, base, perms, &object).and_then(|()| {
            // SAFETY: an inactive address space of this test.
            let child = unsafe { parent.clone_for_fork() }.map_err(|_| "fork failed")?;
            body(&parent, &child, &object)?;
            drop_leaves_nothing(child, &object)
        });
        drop(parent);
        let result = result.and_then(|()| {
            if object.iter().any(|&phys| owners_under(root, phys) != 0) {
                return Err("the parent's address space still owns a page");
            }
            Ok(())
        });
        free(&object);
        result.map_err(TestResult::Fail)
    })
}

/// A shared mapping that is moved while it is `PROT_NONE` leaves no owner at
/// its old address, and is mapped at the new one once it is accessible again.
fn smoke_leaf_owner_shared_move_of_prot_none() -> TestResult {
    const BASE: u64 = 0x0000_4081_7000_0000;
    const DEST: u64 = 0x0000_4081_8000_0000;
    let perms = rw() | RegionPerms::SHARED;
    with_shared(BASE, perms, |parent, child, object| {
        for space in [parent, child] {
            space
                .mprotect_range(VirtAddr::new(BASE), 4 * PAGE, RegionPerms(0))
                .map_err(|_| "mprotect to PROT_NONE failed")?;
            // SAFETY: both ranges are the test's own; the root is live. The last
            // page is cut off.
            unsafe {
                space.relocate_shared_region_limited(
                    VirtAddr::new(BASE),
                    4 * PAGE,
                    VirtAddr::new(DEST),
                    3 * PAGE,
                    MremapLimits::UNLIMITED,
                )
            }
            .map_err(|_| "mremap of a shared PROT_NONE mapping failed")?;
            if (0..4).any(|page| {
                crate::rmap::contains_owner(object[page as usize], space.root, va(BASE, page))
            }) {
                return Err("an owner stayed at the address that was moved away from");
            }
            space
                .mprotect_range(VirtAddr::new(DEST), 3 * PAGE, rw())
                .map_err(|_| "mprotect back failed")?;
            if leaves(space, DEST, 3)? != 3 {
                return Err("the moved mapping was not mapped again");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "memory/leaf_owner",
    smoke_leaf_owner_shared_move_of_prot_none
);

/// `mprotect` of an inherited shared mapping, then `mremap`: the leaves that the
/// first installed move with their owners.
fn smoke_leaf_owner_shared_mprotect_then_move_after_fork() -> TestResult {
    const BASE: u64 = 0x0000_4081_9000_0000;
    const DEST: u64 = 0x0000_4081_A000_0000;
    let perms = rw() | RegionPerms::SHARED;
    with_shared(BASE, perms, |parent, child, _object| {
        child
            .mprotect_range(VirtAddr::new(BASE), 4 * PAGE, RegionPerms::READ)
            .map_err(|_| "mprotect failed")?;
        if leaves(child, BASE, 4)? != 4 {
            return Err("mprotect did not map the resident pages");
        }
        // SAFETY: both ranges are the test's own; the root is live.
        unsafe {
            child.relocate_shared_region_limited(
                VirtAddr::new(BASE),
                4 * PAGE,
                VirtAddr::new(DEST),
                4 * PAGE,
                MremapLimits::UNLIMITED,
            )
        }
        .map_err(|_| "mremap failed")?;
        if leaves(child, DEST, 4)? != 4 || leaves(parent, BASE, 4)? != 4 {
            return Err("mremap did not move exactly the child's leaves");
        }
        Ok(())
    })
}
kernel_test_in!(
    "memory/leaf_owner",
    smoke_leaf_owner_shared_mprotect_then_move_after_fork
);

/// `MADV_GUARD_INSTALL` over shared pages takes the owners with the leaves;
/// after `MADV_GUARD_REMOVE` a fault brings back both.
fn smoke_leaf_owner_guard_over_shared_pages() -> TestResult {
    const BASE: u64 = 0x0000_4081_B000_0000;
    let perms = rw() | RegionPerms::SHARED;
    with_shared(BASE, perms, |parent, _child, object| {
        parent
            .madvise_guard_install(va(BASE, 1), 2 * PAGE)
            .map_err(|_| "guard install failed")?;
        if leaves(parent, BASE, 4)? != 2 || backing(parent, va(BASE, 1)) != object[1] {
            return Err("the guard did not take exactly two leaves");
        }
        parent
            .madvise_guard_remove(va(BASE, 1), PAGE)
            .map_err(|_| "guard remove failed")?;
        touch(parent, va(BASE, 1))?;
        if leaves(parent, BASE, 4)? != 3 {
            return Err("the page did not come back with its owner");
        }
        // One page is still guarded when the address space goes.
        Ok(())
    })
}
kernel_test_in!(
    "memory/leaf_owner",
    smoke_leaf_owner_guard_over_shared_pages
);

/// A page of a shared file that its owner wants read-only is write-protected
/// where it is mapped; a mapping that has not touched it stays without a leaf,
/// and so does a `PROT_NONE` one.
fn smoke_leaf_owner_refresh_visits_mapped_pages() -> TestResult {
    const BASE: u64 = 0x0000_4081_C000_0000;
    let perms = rw() | RegionPerms::SHARED | RegionPerms::EXTERNAL_REFS;
    with_shared(BASE, perms, |parent, child, object| {
        // SAFETY: the test's own live roots.
        let refreshed = unsafe {
            [
                parent.refresh_shared_page(va(BASE, 0), object[0]),
                child.refresh_shared_page(va(BASE, 0), object[0]),
            ]
        };
        if refreshed != [Ok(true), Ok(false)] {
            return Err("refresh did not visit exactly the mapped page");
        }
        if leaves(parent, BASE, 4)? != 4 || leaves(child, BASE, 4)? != 0 {
            return Err("refresh changed which pages are mapped");
        }
        parent
            .mprotect_range(VirtAddr::new(BASE), 4 * PAGE, RegionPerms(0))
            .map_err(|_| "mprotect failed")?;
        // SAFETY: as above.
        let refreshed = unsafe { parent.refresh_shared_page(va(BASE, 0), object[0]) };
        if refreshed != Ok(false) || leaf(parent, va(BASE, 0)).is_some() {
            return Err("refresh mapped a PROT_NONE page");
        }
        Ok(())
    })
}
kernel_test_in!(
    "memory/leaf_owner",
    smoke_leaf_owner_refresh_visits_mapped_pages
);

/// `remap_page` gives a page that had no leaf its owner with it, and maps
/// nothing in a `PROT_NONE` region.
fn smoke_leaf_owner_remap_page() -> TestResult {
    const BASE: u64 = 0x0000_4081_D000_0000;
    run(|| {
        let (parent, child) = family(BASE, 2, rw())?;
        let shared = [backing(&parent, va(BASE, 0)), backing(&parent, va(BASE, 1))];
        let result = (|| {
            // SAFETY: the test's own live root.
            unsafe { child.remap_page(va(BASE, 0)) }.map_err(|_| "remap_page failed")?;
            if leaves(&child, BASE, 2)? != 1 {
                return Err("remap_page did not map one page");
            }
            child
                .mprotect_range(VirtAddr::new(BASE), 2 * PAGE, RegionPerms(0))
                .map_err(|_| "mprotect failed")?;
            // SAFETY: as above.
            let remapped = unsafe { child.remap_page(va(BASE, 0)) };
            if remapped != Err(AddressSpaceError::Unmapped) || leaf(&child, va(BASE, 0)).is_some() {
                return Err("remap_page mapped a PROT_NONE page");
            }
            Ok(())
        })();
        result
            .and_then(|()| drop_leaves_nothing(child, &shared))
            .map_err(TestResult::Fail)
    })
}
kernel_test_in!("memory/leaf_owner", smoke_leaf_owner_remap_page);

/// KSM protects a page that has no leaf without mapping it; the fault that
/// follows maps it read-only, with its owner.
fn smoke_leaf_owner_ksm_protects_untouched_page() -> TestResult {
    const BASE: u64 = 0x0000_4081_E000_0000;
    run(|| {
        let perms = rw() | RegionPerms::ANON_MERGEABLE | RegionPerms::MERGEABLE;
        let (parent, child) = family(BASE, 1, perms)?;
        let at = VirtAddr::new(BASE);
        let phys = backing(&parent, at);
        let result = (|| {
            // SAFETY: the test's own live root; the reference taken is dropped
            // below.
            if !unsafe { child.ksm_write_protect(BASE, phys) } {
                return Err("KSM refused an inherited page");
            }
            let protected = leaves(&child, BASE, 1);
            let faulted = touch(&child, at).and_then(|()| leaves(&child, BASE, 1));
            crate::free_frame(PhysFrame::new(phys));
            if protected? != 0 || faulted? != 1 {
                return Err("KSM mapped an untouched page, or the fault did not");
            }
            Ok(())
        })();
        result
            .and_then(|()| drop_leaves_nothing(child, &[phys]))
            .map_err(TestResult::Fail)
    })
}
kernel_test_in!(
    "memory/leaf_owner",
    smoke_leaf_owner_ksm_protects_untouched_page
);

/// Moving a page to another frame maps it only if it was mapped: not a page
/// that a fork child has not touched, and not one behind `PROT_NONE`, whose
/// owner goes to the new frame.
fn smoke_leaf_owner_relocated_frame() -> TestResult {
    const BASE: u64 = 0x0000_4081_F000_0000;
    run(|| {
        let (parent, child) = family(BASE, 1, rw())?;
        // The child is the only owner of the frame from here on.
        drop(parent);
        let at = VirtAddr::new(BASE);
        let result = (|| {
            // SAFETY: the test's own live root and private page.
            let moved = unsafe { child.relocate_frame_at(at, backing(&child, at)) }
                .map_err(|_| "an untouched page did not move")?;
            if leaves(&child, BASE, 1)? != 0 || backing(&child, at) != moved {
                return Err("moving an untouched page mapped it");
            }
            touch(&child, at)?;
            if leaves(&child, BASE, 1)? != 1 || !holds(&child, at, 1) {
                return Err("the moved page did not fault in");
            }
            child
                .mprotect_range(at, PAGE, RegionPerms(0))
                .map_err(|_| "mprotect failed")?;
            // SAFETY: as above.
            let again = unsafe { child.relocate_frame_at(at, backing(&child, at)) }
                .map_err(|_| "a PROT_NONE page did not move")?;
            if leaf(&child, at).is_some() {
                return Err("moving a PROT_NONE page mapped it");
            }
            if owners_under(child.root, moved) != 0 || owners_under(child.root, again) != 1 {
                return Err("the owner did not go to the new frame");
            }
            drop_leaves_nothing(child, &[moved, again])
        })();
        result.map_err(TestResult::Fail)
    })
}
kernel_test_in!("memory/leaf_owner", smoke_leaf_owner_relocated_frame);

/// No CPU translates an address any more once the region lock is free, where the
/// page that it named stays in use: a moved page at its new address, a shared one
/// in its object, a cleared address for the next fault (Linux `move_ptes` and
/// `zap_pte_range` flush before they drop the page-table lock).
///
/// The shootdown calls an observer when every CPU has answered. The one here
/// looks whether the locks are still held then, so the tests need neither a
/// second CPU nor luck.
#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
mod invalidation {
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicUsize, Ordering};

    use narf_lib::sync::IrqSafeSpinLock;

    use super::*;
    use crate::address_space::{
        __test_fail_fork_child_region_reserve_after, __test_fail_next_shared_alias_after_install,
        __test_fail_next_shared_relocation_after_install,
    };
    use crate::tlb_shootdown::{replace_completion_hook_for_test, ShootdownRequest};
    use crate::{ClearRefs, SharedMremapMode};

    /// The address space, by its address, and the page of it that are watched.
    static WATCHED: IrqSafeSpinLock<Option<(usize, u64)>> = IrqSafeSpinLock::new(None);
    /// Invalidations of the watched page that ended with the region lock held,
    /// without it, and without the VMA transaction.
    static UNDER_LOCK: AtomicUsize = AtomicUsize::new(0);
    static AFTER_LOCK: AtomicUsize = AtomicUsize::new(0);
    static OUTSIDE_TRANSACTION: AtomicUsize = AtomicUsize::new(0);

    fn observe(req: ShootdownRequest) {
        let (Some(from), Some(len)) = (req.addr, req.size) else {
            return;
        };
        let watched = WATCHED.lock();
        let Some((space, page)) = *watched else {
            return;
        };
        if !(from..from.saturating_add(len)).contains(&page) {
            return;
        }
        // SAFETY: `gone_by_unlock` borrows the address space for as long as its
        // address is here, and takes it back under this lock.
        let space = unsafe { &*(space as *const AddressSpace) };
        if req.tag != Some(space.translation_tag()) {
            return;
        }
        let (regions, transaction) = space.__test_locks_held();
        // Not from here: the drain of an address space on the same tag 0, which
        // spans all addresses.
        if !regions && from == 0 {
            return;
        }
        let count = if regions { &UNDER_LOCK } else { &AFTER_LOCK };
        count.fetch_add(1, Ordering::SeqCst);
        if !transaction {
            OUTSIDE_TRANSACTION.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Run `body`, which takes the leaf at `at` away or replaces it, and check that
    /// every CPU had forgotten the old one while the region lock was still held.
    fn gone_by_unlock(space: &AddressSpace, at: VirtAddr, body: impl FnOnce() -> Check) -> Check {
        for count in [&UNDER_LOCK, &AFTER_LOCK, &OUTSIDE_TRANSACTION] {
            count.store(0, Ordering::SeqCst);
        }
        *WATCHED.lock() = Some((space as *const AddressSpace as usize, at.as_u64()));
        let previous = replace_completion_hook_for_test(Some(observe));
        let result = body();
        replace_completion_hook_for_test(previous);
        *WATCHED.lock() = None;
        result?;
        if UNDER_LOCK.load(Ordering::SeqCst) == 0 || AFTER_LOCK.load(Ordering::SeqCst) != 0 {
            return Err("the region lock was free before every CPU had forgotten the page");
        }
        Ok(())
    }

    /// Private pages: a moving `mremap`, `MREMAP_DONTUNMAP`, `MADV_FREE` pages
    /// that reclaim takes, and a truncated file.
    fn smoke_leaf_owner_private_pages_invalidated_under_lock() -> TestResult {
        const BASE: u64 = 0x0000_4083_0000_0000;
        const DEST: u64 = 0x0000_4083_1000_0000;
        const LAST: u64 = 0x0000_4083_2000_0000;
        run(|| {
            let space = new_space()?;
            let phys = frames(4)?;
            let result = map(&space, BASE, rw(), &phys).and_then(|()| {
                gone_by_unlock(&space, va(BASE, 0), || relocate(&space, BASE, 4, DEST, 3))?;
                gone_by_unlock(&space, va(DEST, 2), || {
                    space
                        .with_vma_transaction(|| {
                            // SAFETY: the VMA transaction is held over a live root.
                            unsafe {
                                space.dontunmap_region_locked_limited(
                                    VirtAddr::new(DEST),
                                    3 * PAGE,
                                    VirtAddr::new(LAST),
                                    MremapLimits::UNLIMITED,
                                )
                            }
                        })
                        .map_err(|_| "MREMAP_DONTUNMAP failed")
                })?;
                if leaves(&space, LAST, 3)? != 3 {
                    return Err("the pages did not arrive");
                }
                space
                    .madvise_free(va(LAST, 0), PAGE)
                    .map_err(|_| "MADV_FREE failed")?;
                gone_by_unlock(&space, va(LAST, 0), || {
                    if space.discard_lazyfree_pages(1) != 1 {
                        return Err("reclaim did not take the MADV_FREE page");
                    }
                    Ok(())
                })?;
                gone_by_unlock(&space, va(LAST, 1), || {
                    space
                        .with_vma_transaction(|| {
                            // SAFETY: the VMA transaction is held; the mapping is
                            // private.
                            unsafe {
                                space.zap_mapping_range_locked_for_syscall_with_shared(
                                    va(LAST, 1),
                                    PAGE,
                                    false,
                                )
                            }
                        })
                        .map(|_| ())
                        .map_err(|_| "the zap failed")
                })?;
                if leaves(&space, LAST, 3)? != 1 {
                    return Err("exactly one page should be left");
                }
                Ok(())
            });
            result.map_err(TestResult::Fail)
        })
    }
    kernel_test_in!(
        "memory/leaf_owner",
        smoke_leaf_owner_private_pages_invalidated_under_lock
    );

    /// Shared pages: both moves of `mremap`, also where they fail and take back
    /// what they mapped, and every way to unmap.
    fn smoke_leaf_owner_shared_pages_invalidated_under_lock() -> TestResult {
        const BASE: u64 = 0x0000_4083_3000_0000;
        const DEST: u64 = 0x0000_4083_4000_0000;
        const LAST: u64 = 0x0000_4083_5000_0000;
        let perms = rw() | RegionPerms::SHARED;
        with_shared(BASE, perms, |space, _child, _object| {
            let relocate = || {
                // SAFETY: both ranges are the test's own; the root is live.
                unsafe {
                    space.relocate_shared_region_limited(
                        VirtAddr::new(BASE),
                        4 * PAGE,
                        VirtAddr::new(DEST),
                        4 * PAGE,
                        MremapLimits::UNLIMITED,
                    )
                }
            };
            let alias = || {
                // SAFETY: as above.
                unsafe {
                    space.alias_shared_region_limited(
                        VirtAddr::new(DEST),
                        4 * PAGE,
                        VirtAddr::new(LAST),
                        SharedMremapMode::DontUnmap,
                        MremapLimits::UNLIMITED,
                    )
                }
            };
            let refused = |result: Result<(), AddressSpaceError>| match result {
                Err(AddressSpaceError::AllocationFailed) => Ok(()),
                _ => Err("the move did not fail as it was told to"),
            };
            __test_fail_next_shared_relocation_after_install();
            gone_by_unlock(space, va(DEST, 0), || refused(relocate()))?;
            gone_by_unlock(space, va(BASE, 0), || {
                relocate().map_err(|_| "mremap failed")
            })?;
            __test_fail_next_shared_alias_after_install();
            gone_by_unlock(space, va(LAST, 0), || refused(alias()))?;
            gone_by_unlock(space, va(DEST, 3), || {
                alias().map_err(|_| "MREMAP_DONTUNMAP failed")
            })?;
            if leaves(space, LAST, 4)? != 4 {
                return Err("the pages did not arrive");
            }
            // The middle of a mapping, a whole one by its range, and one by its
            // base.
            gone_by_unlock(space, va(LAST, 1), || {
                space
                    .punch_fixed(va(LAST, 1), PAGE)
                    .map_err(|_| "a partial munmap failed")
            })?;
            gone_by_unlock(space, va(LAST, 0), || {
                space
                    .punch_fixed(va(LAST, 0), PAGE)
                    .map_err(|_| "munmap failed")
            })?;
            gone_by_unlock(space, va(LAST, 3), || {
                space
                    .unmap_region(va(LAST, 2))
                    .map(|_| ())
                    .map_err(|_| "unmap_region failed")
            })?;
            if (0..4).any(|page| leaf(space, va(LAST, page)).is_some()) {
                return Err("a leaf was left behind");
            }
            Ok(())
        })
    }
    kernel_test_in!(
        "memory/leaf_owner",
        smoke_leaf_owner_shared_pages_invalidated_under_lock
    );

    /// `MADV_GUARD_INSTALL` is one VMA transaction up to its last page: no
    /// `mremap` can carry a page away from under its marker.
    fn smoke_leaf_owner_guard_install_is_one_transaction() -> TestResult {
        const BASE: u64 = 0x0000_4083_6000_0000;
        with_shared(
            BASE,
            rw() | RegionPerms::SHARED,
            |space, _child, _object| {
                gone_by_unlock(space, va(BASE, 3), || {
                    space
                        .madvise_guard_install(va(BASE, 0), 4 * PAGE)
                        .map_err(|_| "guard install failed")
                })?;
                if OUTSIDE_TRANSACTION.load(Ordering::SeqCst) != 0 {
                    return Err("a guarded page went outside the VMA transaction");
                }
                Ok(())
            },
        )
    }
    kernel_test_in!(
        "memory/leaf_owner",
        smoke_leaf_owner_guard_install_is_one_transaction
    );

    /// A page that fork shares and that goes to another frame: no CPU reads the old
    /// one through it once the region lock is free.
    fn smoke_leaf_owner_moved_page_invalidated_under_lock() -> TestResult {
        const BASE: u64 = 0x0000_4083_7000_0000;
        run(|| {
            let (parent, child) = family(BASE, 1, rw())?;
            // The child has the page without a leaf.
            let (parent, child) = (Arc::new(parent), Arc::new(child));
            AddressSpace::join_fork_family(&parent, &child);
            let at = VirtAddr::new(BASE);
            let old = backing(&parent, at);
            let node = crate::frame::node_for_phys(old.raw());
            let result = gone_by_unlock(&parent, at, || {
                crate::migrate::migrate_shared_private_page(&parent, at, old, node)
                    .map(|_| ())
                    .map_err(|_| "the page did not move")
            });
            result
                .and_then(|()| {
                    let new = backing(&parent, at);
                    if new == old || backing(&child, at) != new {
                        return Err("the page did not go to a new frame for both");
                    }
                    if leaves(&parent, BASE, 1)? != 1 || leaf(&parent, at) != Some(new) {
                        return Err("the parent has no leaf for the new frame");
                    }
                    Ok(())
                })
                .map_err(TestResult::Fail)
        })
    }
    kernel_test_in!(
        "memory/leaf_owner",
        smoke_leaf_owner_moved_page_invalidated_under_lock
    );

    /// No CPU writes through a leaf that is read-only once the region lock is free:
    /// after a fork that fails half-way, and after `clear_refs`. The next fork
    /// shares such a page and does not flush for it.
    fn smoke_leaf_owner_write_protected_page_invalidated_under_lock() -> TestResult {
        const BASE: u64 = 0x0000_4083_8000_0000;
        run(|| {
            let space = new_space()?;
            let phys = frames(PAGES)?;
            let at = va(BASE, 65);
            let result = map(&space, BASE, rw(), &phys).and_then(|()| {
                gone_by_unlock(&space, at, || {
                    __test_fail_fork_child_region_reserve_after(1);
                    // SAFETY: an inactive address space of this test.
                    match unsafe { space.clone_for_fork() } {
                        Ok(_) => Err("the fork did not fail as it was told to"),
                        Err(_) => Ok(()),
                    }
                })?;
                // A store: the page is the parent's alone again.
                // SAFETY: the test's own live root maps the page.
                unsafe {
                    space
                        .cow_split_on_write(at)
                        .and_then(|()| space.remap_page(at))
                }
                .map_err(|_| "the page did not become writable again")?;
                gone_by_unlock(&space, at, || {
                    space.clear_refs(ClearRefs::SoftDirty);
                    Ok(())
                })?;
                if leaves(&space, BASE, PAGES)? != PAGES {
                    return Err("a page lost its leaf");
                }
                Ok(())
            });
            result.map_err(TestResult::Fail)
        })
    }
    kernel_test_in!(
        "memory/leaf_owner",
        smoke_leaf_owner_write_protected_page_invalidated_under_lock
    );
}
