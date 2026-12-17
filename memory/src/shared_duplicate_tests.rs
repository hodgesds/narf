// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `mremap` with an old length of 0 duplicates a shared mapping: Linux v7.1-rc5
//! `mm/mremap.c` (`vrm_overlaps`, `check_prep_vma`, `mremap_to`, `move_vma`
//! with nothing to move, `copy_vma` of the new length).
//!
//! The object is the tests' file ([`super::arm_test_file`]), whose fault hook
//! serves a page for each address it was armed with and refuses the rest, as
//! a file refuses a fault past its end.

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::{
    arm_test_file, disarm_test_file, test_file_holds,
    with_address_space_shared_mapping_transaction, AddressSpace, AddressSpaceError,
    FixedRelocationError, MremapLimits, PageAccess, PhysAddr, Region, RegionPerms,
    SharedMremapMode, VirtAddr,
};
use narf_kernel_test::{kernel_test_in, TestResult};

const PAGE: u64 = 0x1000;
const SOURCE: u64 = 0x0000_0073_0000_0000;
const ELSEWHERE: u64 = 0x0000_0073_0010_0000;
/// A file's shared mapping, which holds each page it maps of the file's cache
/// (`EXTERNAL_REFS`).
const SHARED_FILE: RegionPerms = RegionPerms(
    RegionPerms::READ.0
        | RegionPerms::WRITE.0
        | RegionPerms::SHARED.0
        | RegionPerms::FILE_DEMAND.0
        | RegionPerms::EXTERNAL_REFS.0,
);

/// A shared mapping of `pages` pages of the file at [`SOURCE`], none
/// resident, with the file's pages at the addresses `served` names; `body`
/// runs with the file's frames. Every hold must be back once it is gone.
fn with_shared_file(
    pages: u64,
    served: &[(u64, usize)],
    body: impl FnOnce(&AddressSpace, &[PhysAddr; 3]) -> Result<(), &'static str>,
) -> TestResult {
    let mut frames = [PhysAddr::new(0); 3];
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
    let release = |frames: &[PhysAddr; 3]| {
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
    let pages_served: Vec<(u64, PhysAddr)> = served
        .iter()
        .map(|&(va, page)| (va, frames[page]))
        .collect();
    arm_test_file(&pages_served);
    let mapped = space.map_region(Region {
        base: VirtAddr::new(SOURCE),
        len: pages * PAGE,
        perms: SHARED_FILE,
        phys: Vec::new().into(),
    });
    let result = match mapped {
        Ok(()) => body(&space, &frames),
        Err(_) => Err("map failed"),
    };
    drop(space);
    let balanced = disarm_test_file();
    release(&frames);
    match result {
        Err(why) => TestResult::Fail(why),
        Ok(()) if !balanced => TestResult::Fail("a mapping kept a hold on a page of the file"),
        Ok(()) => TestResult::Pass,
    }
}

fn fault(space: &AddressSpace, va: u64) -> Result<(), AddressSpaceError> {
    // SAFETY: a live root; the fault is the trap path's.
    unsafe {
        space.demand_page_in(
            VirtAddr::new(va),
            PageAccess::Read,
            false,
            0,
            super::ZeroPage::Never,
        )
    }
}

fn backing(space: &AddressSpace, va: u64) -> PhysAddr {
    space
        .page_backing(VirtAddr::new(va))
        .map_or(PhysAddr::new(0), |(_, phys)| phys)
}

fn extent(space: &AddressSpace, va: u64) -> Option<(u64, u64)> {
    space
        .regions_metadata_snapshot()
        .into_iter()
        .find(|region| {
            region.base.as_u64() <= va && va < region.base.as_u64().saturating_add(region.len)
        })
        .map(|region| (region.base.as_u64(), region.len))
}

fn duplicate(
    space: &AddressSpace,
    len: u64,
    destination: u64,
    fixed: bool,
) -> Result<(), FixedRelocationError> {
    space.with_vma_transaction(|| {
        with_address_space_shared_mapping_transaction(space.identity(), || {
            if fixed {
                // SAFETY: both transactions are held, in order; a live root.
                unsafe {
                    space.alias_shared_region_fixed_locked_limited(
                        VirtAddr::new(SOURCE),
                        len,
                        VirtAddr::new(destination),
                        SharedMremapMode::Duplicate,
                        MremapLimits::UNLIMITED,
                        true,
                    )
                }
            } else {
                // SAFETY: as above.
                unsafe {
                    space.alias_shared_region_locked_limited(
                        VirtAddr::new(SOURCE),
                        len,
                        VirtAddr::new(destination),
                        SharedMremapMode::Duplicate,
                        MremapLimits::UNLIMITED,
                    )
                }
                .map_err(|error| FixedRelocationError {
                    error,
                    target_punched: false,
                    source_shrunk: false,
                })
            }
            .map(|_| ())
        })
    })
}

/// A duplicate is as long as it asks, past the end of the VMA it duplicates:
/// its first page is the page the VMA has, the next ones fault in from the
/// object, and a fault past the object's end fails, which is SIGBUS.
fn smoke_memory_shared_duplicate_reads_past_its_vma() -> TestResult {
    let served = [(SOURCE, 0), (ELSEWHERE + PAGE, 1)];
    with_shared_file(1, &served, |space, file| {
        fault(space, SOURCE).map_err(|_| "the source page did not fault in")?;
        duplicate(space, 3 * PAGE, ELSEWHERE, false)
            .map_err(|_| "a duplicate past its VMA was refused")?;
        if extent(space, ELSEWHERE) != Some((ELSEWHERE, 3 * PAGE)) {
            return Err("the duplicate is not as long as it asked");
        }
        if backing(space, ELSEWHERE) != file[0] || test_file_holds(file[0]) != 2 {
            return Err("the duplicate does not share the source's page");
        }
        if backing(space, ELSEWHERE + PAGE).raw() != 0 {
            return Err("the duplicate's tail is not lazy");
        }
        fault(space, ELSEWHERE + PAGE).map_err(|_| "the tail did not fault in")?;
        if backing(space, ELSEWHERE + PAGE) != file[1] || test_file_holds(file[1]) != 1 {
            return Err("the tail did not map the object's page");
        }
        if fault(space, ELSEWHERE + 2 * PAGE).is_ok() {
            return Err("a fault past the object succeeded");
        }
        Ok(())
    })
}
kernel_test_in!("memory", smoke_memory_shared_duplicate_reads_past_its_vma);

/// A fixed duplicate unmaps its target before it looks the source VMA up
/// again (`mremap_to`). A target that starts in the VMA leaves the part
/// below it, which is duplicated; a target that starts at the source takes
/// the VMA, and the duplicate fails with -EFAULT with the target unmapped.
/// One that starts below the source and reaches it overlaps (`vrm_overlaps`).
fn smoke_memory_shared_duplicate_unmaps_its_target_first() -> TestResult {
    let inside = with_shared_file(3, &[(SOURCE, 0)], |space, file| {
        fault(space, SOURCE).map_err(|_| "the source page did not fault in")?;
        duplicate(space, 2 * PAGE, SOURCE + PAGE, true)
            .map_err(|_| "a duplicate into its own VMA was refused")?;
        if extent(space, SOURCE) != Some((SOURCE, PAGE)) {
            return Err("the target did not take the VMA's upper pages");
        }
        if extent(space, SOURCE + PAGE) != Some((SOURCE + PAGE, 2 * PAGE)) {
            return Err("the duplicate is not where it was asked");
        }
        if backing(space, SOURCE + PAGE) != file[0] || test_file_holds(file[0]) != 2 {
            return Err("the duplicate does not map the source's first page");
        }
        Ok(())
    });
    if inside != TestResult::Pass {
        return inside;
    }
    let at_source = with_shared_file(2, &[], |space, _| {
        match duplicate(space, PAGE, SOURCE, true) {
            Err(FixedRelocationError {
                error: AddressSpaceError::Unmapped,
                target_punched: true,
                ..
            }) => {}
            _ => return Err("a duplicate onto its own source did not fail after the unmap"),
        }
        if extent(space, SOURCE).is_some()
            || extent(space, SOURCE + PAGE) != Some((SOURCE + PAGE, PAGE))
        {
            return Err("the failed duplicate did not leave its target unmapped");
        }
        Ok(())
    });
    if at_source != TestResult::Pass {
        return at_source;
    }
    with_shared_file(1, &[], |space, _| {
        match duplicate(space, 2 * PAGE, SOURCE - PAGE, true) {
            Err(FixedRelocationError {
                error: AddressSpaceError::Overlap,
                target_punched: false,
                ..
            }) => {}
            _ => return Err("a target reaching the source from below was not an overlap"),
        }
        if extent(space, SOURCE) != Some((SOURCE, PAGE)) {
            return Err("a refused duplicate changed the source");
        }
        Ok(())
    })
}
kernel_test_in!(
    "memory",
    smoke_memory_shared_duplicate_unmaps_its_target_first
);
