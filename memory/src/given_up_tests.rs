// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Tests of [`super`]: what `MADV_FREE` gave up stays given up, wherever the page goes, and what
//! was written to since is wanted. How such pages go is in `vmscan_tests.rs`.

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::address_space::{AddressSpace, MremapLimits, PageView, Region, RegionPerms};
use crate::leaf::{lazyfree_cancel_4kb, walk_to_leaf};
use crate::{PhysAddr, VirtAddr, PAGE_SIZE};

const PAGES: u64 = 4;
/// `PROT_NONE`.
const NONE: RegionPerms = RegionPerms(0);
type Check = Result<(), TestResult>;

fn check(ok: bool, why: &'static str) -> Check {
    ok.then_some(()).ok_or(TestResult::Fail(why))
}

fn run(body: impl FnOnce() -> Check) -> TestResult {
    body().err().unwrap_or(TestResult::Pass)
}

fn page(base: u64, index: u64) -> VirtAddr {
    VirtAddr::new(base + index * PAGE_SIZE)
}

/// An address space with [`PAGES`] private pages at `base`, page `n` full of `n + 1`.
fn space_with(base: u64) -> Result<Arc<AddressSpace>, TestResult> {
    // SAFETY: paging and the frame allocator are live in the kernel suite.
    let space = unsafe { AddressSpace::new_for_user() }
        .map_err(|_| TestResult::Skip("new_for_user unavailable"))?;
    let mut frames = Vec::new();
    for byte in 1..=PAGES as u8 {
        let phys = crate::frame::alloc_user_frame()
            .map_err(|_| TestResult::Skip("frame allocator drained"))?
            .start_address();
        // SAFETY: a fresh frame of this test, through its kernel alias.
        unsafe { core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), byte, 4096) };
        frames.push(phys);
    }
    space
        .map_region(Region {
            base: VirtAddr::new(base),
            len: PAGES * PAGE_SIZE,
            perms: RegionPerms::READ | RegionPerms::WRITE,
            phys: frames.into(),
        })
        .map_err(|_| TestResult::Fail("fixture mapping"))?;
    // SAFETY: the inactive root is live and owns the region just mapped.
    unsafe { space.materialize() }.map_err(|_| TestResult::Fail("materialize"))?;
    Ok(Arc::new(space))
}

/// A fork that touches nothing.
fn fork(parent: &Arc<AddressSpace>) -> Result<Arc<AddressSpace>, TestResult> {
    // SAFETY: a live, inactive address space.
    let child = unsafe { parent.clone_for_fork() }.map_err(|_| TestResult::Fail("fork"))?;
    let child = Arc::new(child);
    AddressSpace::join_fork_family(parent, &child);
    Ok(child)
}

fn frame(space: &AddressSpace, at: VirtAddr) -> PhysAddr {
    space
        .page_backing(at)
        .map_or(PhysAddr::new(0), |(_, phys)| phys)
}

fn first_byte(phys: PhysAddr) -> u8 {
    // SAFETY: a frame that the test keeps, through the direct map.
    unsafe { *phys.kernel_ptr::<u8>() }
}

/// The pages at `base` that `smaps` counts as `LazyFree`.
fn lazy(space: &AddressSpace, base: u64) -> [bool; PAGES as usize] {
    let mut views = [PageView::default(); PAGES as usize];
    space.page_views(VirtAddr::new(base), &mut views);
    views.map(|view| view.is(PageView::LAZY_FREE))
}

/// Give up the first three pages at `base`, and write to the third as the kernel does.
fn give_up_two(space: &AddressSpace, base: u64) -> Check {
    check(
        space.madvise_free(page(base, 0), 3 * PAGE_SIZE).is_ok(),
        "MADV_FREE",
    )?;
    // SAFETY: the fixture's live root.
    let written = unsafe { lazyfree_cancel_4kb(space.root, page(base, 2)) };
    check(written && lazy(space, base) == TWO, "setup")
}

/// What [`give_up_two`] leaves.
const TWO: [bool; PAGES as usize] = [true, true, false, false];

/// Whether the pages at `base` have what [`space_with`] wrote there.
fn as_made(space: &AddressSpace, base: u64) -> bool {
    (0..PAGES).all(|index| {
        let phys = frame(space, page(base, index));
        phys.raw() != 0 && first_byte(phys) == index as u8 + 1
    })
}

/// `mprotect`, also to `PROT_NONE` and back, leaves a page given up that was, and wanted that
/// was not (`change_pte_range`).
fn smoke_given_up_stays_through_mprotect() -> TestResult {
    const BASE: u64 = 0x0000_0080_3b40_0000;
    run(|| {
        let space = space_with(BASE)?;
        give_up_two(&space, BASE)?;
        let write = RegionPerms::READ | RegionPerms::WRITE;
        for (perms, why) in [
            (RegionPerms::READ, "a read-only page changed"),
            (NONE, "a hidden page changed"),
            (RegionPerms::READ, "a page changed that was hidden"),
            (NONE, "a page hidden again changed"),
            (write, "a page changed that can be written to again"),
        ] {
            check(
                space
                    .mprotect_range(page(BASE, 0), PAGES * PAGE_SIZE, perms)
                    .is_ok(),
                "mprotect",
            )?;
            check(lazy(&space, BASE) == TWO, why)?;
        }
        // Given up while nobody may use it, and wanted while nobody may.
        let protect = |perms: RegionPerms| {
            let done = space.mprotect_range(page(BASE, 0), PAGES * PAGE_SIZE, perms);
            check(done.is_ok(), "mprotect of the second round")
        };
        protect(NONE)?;
        check(
            space.madvise_free(page(BASE, 3), PAGE_SIZE).is_ok(),
            "MADV_FREE of a hidden page",
        )?;
        space.want_page(&space.regions.lock(), page(BASE, 0).as_u64());
        protect(write)?;
        check(
            lazy(&space, BASE) == [false, true, false, true],
            "what was said of a hidden page is forgotten",
        )?;
        check(as_made(&space, BASE), "the contents")
    })
}
kernel_test_in!("memory/given_up", smoke_given_up_stays_through_mprotect);

/// `mremap` takes along what was given up, with or without leaves, and `MREMAP_DONTUNMAP` leaves
/// nothing of it behind (`move_ptes`).
fn smoke_given_up_goes_along_with_mremap() -> TestResult {
    const BASE: u64 = 0x0000_0080_3b50_0000;
    const NEXT: u64 = 0x0000_0080_3b60_0000;
    const LAST: u64 = 0x0000_0080_3b70_0000;
    run(|| {
        let space = space_with(BASE)?;
        give_up_two(&space, BASE)?;
        let len = PAGES * PAGE_SIZE;
        let relocate = |from, to| {
            // SAFETY: both ranges are the test's own; the root is live.
            let moved = unsafe { space.relocate_region(page(from, 0), len, page(to, 0), len) };
            check(moved.is_ok(), "mremap")?;
            check(lazy(&space, to) == TWO, "a page changed that moved")
        };
        relocate(BASE, NEXT)?;
        check(
            (space.mprotect_range(page(NEXT, 0), len, NONE)).is_ok(),
            "mprotect",
        )?;
        relocate(NEXT, BASE)?;
        check(
            space
                .mprotect_range(page(BASE, 0), len, RegionPerms::READ | RegionPerms::WRITE)
                .is_ok(),
            "mprotect back",
        )?;
        check(
            lazy(&space, BASE) == TWO,
            "a page changed that moved while hidden",
        )?;
        space
            .with_vma_transaction(|| {
                // SAFETY: the VMA transaction is held over a live root.
                unsafe {
                    space.dontunmap_region_locked_limited(
                        page(BASE, 0),
                        len,
                        page(LAST, 0),
                        MremapLimits::UNLIMITED,
                    )
                }
            })
            .map_err(|_| TestResult::Fail("MREMAP_DONTUNMAP"))?;
        check(
            lazy(&space, LAST) == TWO && as_made(&space, LAST),
            "a page changed with MREMAP_DONTUNMAP",
        )?;
        // SAFETY: the ordinary fault path on the fixture's live root.
        unsafe { space.demand_alloc_page(page(BASE, 0)) }
            .map_err(|_| TestResult::Fail("a fault failed"))?;
        check(
            lazy(&space, BASE) == [false; PAGES as usize]
                && first_byte(frame(&space, page(BASE, 0))) == 0,
            "what came where the page was is given up already",
        )
    })
}
kernel_test_in!("memory/given_up", smoke_given_up_goes_along_with_mremap);

/// A page that moves to another frame stays given up for each who has it, with a leaf or
/// without (`folio_migrate_flags`, `remove_migration_pte`).
fn smoke_given_up_stays_in_another_frame() -> TestResult {
    const BASE: u64 = 0x0000_0080_3b80_0000;
    run(|| {
        let space = space_with(BASE)?;
        give_up_two(&space, BASE)?;
        let hidden = page(BASE, 1);
        check(
            (space.mprotect_range(hidden, PAGE_SIZE, NONE)).is_ok(),
            "mprotect",
        )?;
        let old = [0, 1, 2, 3].map(|index| frame(&space, page(BASE, index)));
        for index in 0..PAGES {
            // SAFETY: the fixture's live root, which no CPU has loaded.
            unsafe { space.relocate_page(page(BASE, index)) }
                .map_err(|_| TestResult::Fail("a page of one did not move"))?;
        }
        check(
            (0..PAGES).all(|index| frame(&space, page(BASE, index)) != old[index as usize]),
            "a page is where it was",
        )?;
        check(
            lazy(&space, BASE) == TWO && as_made(&space, BASE),
            "a page of one changed when it moved",
        )?;
        let child = fork(&space)?;
        for index in 0..2 {
            let at = page(BASE, index);
            let phys = frame(&space, at);
            // SAFETY: the page is live.
            let node = unsafe { crate::frame::narf_phys_node(phys.raw()) };
            let new = crate::migrate::migrate_shared_private_page(&space, at, phys, node)
                .map_err(|_| TestResult::Fail("a page of two did not move"))?;
            check(
                new != phys && frame(&child, at) == new,
                "it did not move for the child",
            )?;
            check(
                child.gave_up_leafless(at),
                "the child wants a page now that moved",
            )?;
        }
        check(
            lazy(&space, BASE) == TWO,
            "a page of two changed when it moved",
        )
    })
}
kernel_test_in!("memory/given_up", smoke_given_up_stays_in_another_frame);

/// A child has given up what its parent had before the fork, and can give up more, without a page
/// table for it. The first leaf of the page says it then, and a copy that the child wrote to is
/// wanted.
fn smoke_given_up_by_a_child_without_page_tables() -> TestResult {
    const BASE: u64 = 0x0000_0080_3b90_0000;
    run(|| {
        let parent = space_with(BASE)?;
        give_up_two(&parent, BASE)?;
        let child = fork(&parent)?;
        let hidden = |space: &AddressSpace| {
            [0, 1, 2, 3].map(|index| space.gave_up_leafless(page(BASE, index)))
        };
        check(
            hidden(&child) == TWO && hidden(&parent) == [false; PAGES as usize],
            "the child does not have what the parent said",
        )?;
        check(
            child.madvise_free(page(BASE, 3), PAGE_SIZE).is_ok()
                && hidden(&child) == [true, true, false, true],
            "the child cannot give up a page that it has not touched",
        )?;
        check(
            walk_to_leaf(child.root, page(BASE, 0)).is_none(),
            "the child got page tables for that",
        )?;
        // SAFETY: the ordinary fault path on the fixture's live root.
        unsafe { child.demand_alloc_page(page(BASE, 0)) }
            .map_err(|_| TestResult::Fail("a fault failed"))?;
        check(
            !child.gave_up_leafless(page(BASE, 0)) && lazy(&child, BASE)[0],
            "the first leaf does not say it",
        )?;
        // SAFETY: as above; what a store does.
        unsafe {
            child
                .cow_split_on_write(page(BASE, 1))
                .and_then(|()| child.remap_page(page(BASE, 1)))
        }
        .map_err(|_| TestResult::Fail("the copy of the child"))?;
        check(
            !child.gave_up_leafless(page(BASE, 1)) && !lazy(&child, BASE)[1],
            "a page that the child wrote to is given up",
        )?;
        check(lazy(&parent, BASE) == TWO, "the parent wants a page now")?;
        // All leaves at once.
        let other = fork(&parent)?;
        // SAFETY: the fixture's live root, which no CPU has loaded.
        unsafe { other.rematerialize() }.map_err(|_| TestResult::Fail("rematerialize"))?;
        check(
            hidden(&other) == [false; PAGES as usize] && lazy(&other, BASE) == TWO,
            "the leaves of the second child do not say it alone",
        )
    })
}
kernel_test_in!(
    "memory/given_up",
    smoke_given_up_by_a_child_without_page_tables
);
