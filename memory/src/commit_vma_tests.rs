// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! When the operations on mappings ask `vm.overcommit_memory` ([`crate::commit`]),
//! and what a refusal leaves: `__mmap_setup`, `do_mprotect_pkey`, `mprotect_fixup` and
//! `mremap_to`.

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::commit::memory_committed;
use crate::commit::tests::{room_for_test, Settings};
use crate::{
    AddressSpace, AddressSpaceError, FixedRelocationError, MremapLimits, Region, RegionPerms,
    VirtAddr, PAGE_SIZE,
};

// x86 user roots inherit high MMIO starting at 513 GiB.
const BASE: u64 = 0x0000_0080_2000_0000;
const READ: RegionPerms = RegionPerms(RegionPerms::READ.0 | RegionPerms::ANON_MERGEABLE.0);
const READ_WRITE: RegionPerms = RegionPerms(READ.0 | RegionPerms::WRITE.0);
const REFUSED: Result<(), AddressSpaceError> = Err(AddressSpaceError::AllocationFailed);

fn verdict(result: Result<(), &'static str>) -> TestResult {
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

fn region(base: u64, pages: u64, perms: RegionPerms) -> Region {
    Region {
        base: VirtAddr::new(base),
        len: pages * PAGE_SIZE,
        perms,
        phys: alloc::vec::Vec::new().into(),
    }
}

fn map(
    space: &AddressSpace,
    base: u64,
    pages: u64,
    perms: RegionPerms,
) -> Result<(), &'static str> {
    space
        .map_region(region(base, pages, perms))
        .map_err(|_| "a mapping of the fixture was refused")
}

/// Whether the page at `base` is mapped, and writable.
fn writable(space: &AddressSpace, base: u64) -> Option<bool> {
    space
        .mapping_at(VirtAddr::new(base))
        .map(|mapping| mapping.perms.contains(RegionPerms::WRITE))
}

/// `__mmap_setup`: a mapping that takes the place of others holds what it counts for
/// before they go. What is refused leaves them, and one that needs no more than they
/// had is allowed with nothing to spare.
fn smoke_commit_fixed_mapping_asks_before_it_replaces() -> TestResult {
    verdict((|| {
        let room = room_for_test();
        let space = AddressSpace::empty();
        map(&space, BASE, room, READ_WRITE)?;
        let before = memory_committed();
        let replace = |pages: u64| {
            space.replace_region_limited(region(BASE, pages, READ_WRITE), false, u64::MAX, true)
        };
        // Nothing is left for a task without rights.
        let _settings = Settings::never(before - room / 2);
        if replace(2 * room) != REFUSED {
            return Err("a larger mapping went over the limit");
        }
        if writable(&space, BASE) != Some(true)
            || space.total_vm() != room
            || space.committed_pages() != room
            || memory_committed() != before
        {
            return Err("a refused mapping took what was there");
        }
        // It holds the part of what it replaces, and asks for no more.
        if replace(room).is_err() {
            return Err("a mapping of the same size was refused");
        }
        if space.committed_pages() != room || memory_committed() != before {
            return Err("a mapping in place of another counts twice");
        }
        Ok(())
    })())
}
kernel_test_in!(
    "memory/commit",
    smoke_commit_fixed_mapping_asks_before_it_replaces
);

/// A mapping that does not come about after it asked gives its part back.
fn smoke_commit_failed_replacement_gives_its_part_back() -> TestResult {
    verdict((|| {
        let space = AddressSpace::empty();
        map(&space, BASE, 4, READ_WRITE)?;
        let before = memory_committed();
        // The end lies beyond what a program can map: found once the target is gone.
        let base = AddressSpace::USER_HALF_END - 2 * PAGE_SIZE;
        let beyond = region(base, 4, READ_WRITE);
        if (space.replace_region_limited(beyond, false, u64::MAX, true)).is_ok() {
            return Err("a mapping crossed the end of the address space");
        }
        if space.committed_pages() != 4 || memory_committed() != before {
            return Err("a mapping that is not there counts");
        }
        // And the next one is asked about again.
        map(&space, BASE + 8 * PAGE_SIZE, 2, READ_WRITE)?;
        if space.committed_pages() != 6 || memory_committed() != before + 2 {
            return Err("a mapping made later does not count");
        }
        Ok(())
    })())
}
kernel_test_in!(
    "memory/commit",
    smoke_commit_failed_replacement_gives_its_part_back
);

/// `do_mprotect_pkey`: mappings change one after the other, and the first that cannot
/// ends the call.
fn smoke_mprotect_stops_at_the_first_refusal() -> TestResult {
    verdict((|| {
        let page = |page: u64| BASE + page * PAGE_SIZE;
        let room = room_for_test();
        let space = AddressSpace::empty();
        // Neighbours that differ in a flag stay apart.
        let apart = |perms: RegionPerms| perms | RegionPerms::DONT_DUMP;
        map(&space, page(0), 2, READ)?;
        map(&space, page(2), 2 * room, apart(READ))?;
        map(&space, page(2 + 2 * room), 2, READ)?;
        let all = (4 + 2 * room) * PAGE_SIZE;
        let before = memory_committed();
        {
            let _settings = Settings::never(before + room);
            if space.mprotect_range(VirtAddr::new(BASE), all, READ_WRITE) != REFUSED {
                return Err("a mapping above the limit became writable");
            }
        }
        if [0, 2, 2 + 2 * room].map(|at| writable(&space, page(at)))
            != [Some(true), Some(false), Some(false)]
        {
            return Err("not just the mapping before the refused one changed");
        }
        if space.committed_pages() != 2 || memory_committed() != before + 2 {
            return Err("not just what became writable counts");
        }

        // The access that a mapping may never have, and a hole, in their turn.
        let space = AddressSpace::empty();
        map(&space, page(0), 2, READ)?;
        map(&space, page(2), 2, READ | RegionPerms::NO_MAY_WRITE)?;
        map(&space, page(6), 2, READ)?;
        let denied = space.mprotect_range(VirtAddr::new(page(1)), 7 * PAGE_SIZE, READ_WRITE);
        if denied != Err(AddressSpaceError::AccessDenied)
            || [0, 1, 2, 6].map(|at| writable(&space, page(at)))
                != [Some(false), Some(true), Some(false), Some(false)]
        {
            return Err("a mapping that may not be written did not end the call");
        }
        let hole = space.mprotect_range(VirtAddr::new(page(3)), 5 * PAGE_SIZE, RegionPerms::EXEC);
        let executable = |at: u64| {
            space
                .mapping_at(VirtAddr::new(page(at)))
                .is_some_and(|mapping| mapping.perms.contains(RegionPerms::EXEC))
        };
        if hole != Err(AddressSpaceError::Unmapped)
            || [2, 3, 6].map(executable) != [false, true, false]
        {
            return Err("a hole did not end the call where it is");
        }
        Ok(())
    })())
}
kernel_test_in!("memory/commit", smoke_mprotect_stops_at_the_first_refusal);

/// `mprotect_fixup`: a mapping that has had a page of its own goes on counting when it
/// becomes read-only, whether the page is there or not, and so does each piece of it.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_mprotect_counts_on_after_the_pages_are_gone() -> TestResult {
    // SAFETY: paging and the frame allocator are live in the kernel suite.
    let Ok(space) = (unsafe { AddressSpace::new_for_user() }) else {
        return TestResult::Skip("new_for_user failed");
    };
    verdict((|| {
        let at = |page: u64| VirtAddr::new(BASE + page * PAGE_SIZE);
        // Three mappings of eight pages, the last of which gets none.
        for first in [0, 100, 200] {
            map(&space, at(first).as_u64(), 8, READ_WRITE)?;
        }
        for touched in [1, 101] {
            // SAFETY: the root is live, and nothing runs in the space.
            if unsafe { space.demand_alloc_page(at(touched)) }.is_err() {
                return Err("no page for the fixture");
            }
        }
        if space.mprotect_range(at(200), 8 * PAGE_SIZE, READ).is_err()
            || space.committed_pages() != 16
        {
            return Err("a mapping without a page counts although it is read-only");
        }
        // The part without the page belongs to a mapping that has one.
        if space.mprotect_range(at(4), 4 * PAGE_SIZE, READ).is_err()
            || space.committed_pages() != 16
        {
            return Err("a part of a mapping with pages stopped counting");
        }
        if space.madvise_dontneed(at(100), 8 * PAGE_SIZE).is_err()
            || space.mprotect_range(at(100), 8 * PAGE_SIZE, READ).is_err()
            || space.committed_pages() != 16
        {
            return Err("a mapping that gave its pages back stopped counting");
        }
        Ok(())
    })())
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!(
    "memory/commit",
    smoke_mprotect_counts_on_after_the_pages_are_gone
);

/// `mremap_to`: with `MREMAP_FIXED` what is at the destination goes first, and then
/// `move_vma` asks for what the mapping grows by.
fn smoke_mremap_fixed_unmaps_before_it_asks() -> TestResult {
    verdict((|| {
        let room = room_for_test();
        let space = AddressSpace::empty();
        let target = BASE + (1 << 30);
        map(&space, BASE, 4, READ_WRITE)?;
        map(&space, target, 4, READ)?;
        let before = memory_committed();
        let refused = {
            let _settings = Settings::never(before + room);
            // SAFETY: the space has no page tables, so only its table changes.
            unsafe {
                space.relocate_region_fixed_limited(
                    VirtAddr::new(BASE),
                    4 * PAGE_SIZE,
                    VirtAddr::new(target),
                    2 * room * PAGE_SIZE,
                    MremapLimits::UNLIMITED,
                )
            }
        };
        if refused
            != Err(FixedRelocationError {
                error: AddressSpaceError::AllocationFailed,
                target_punched: true,
                source_shrunk: false,
            })
        {
            return Err("the growth was not refused after the destination went");
        }
        if writable(&space, target).is_some() || writable(&space, BASE) != Some(true) {
            return Err("not just the destination was unmapped");
        }
        if space.committed_pages() != 4 || memory_committed() != before {
            return Err("a refused move changed what counts");
        }
        Ok(())
    })())
}
kernel_test_in!("memory/commit", smoke_mremap_fixed_unmaps_before_it_asks);
