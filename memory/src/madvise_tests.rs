// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `madvise` that gives pages back goes through the mappings of its range in
//! order (`mm/madvise.c`, `madvise_walk_vmas`): what lies before a mapping that
//! the advice is not for is done, and so is what lies around a hole.

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::{AddressSpace, AddressSpaceError, PhysAddr, Region, RegionPerms, VirtAddr};

const PAGE: u64 = 0x1000;

fn va(base: u64, page: u64) -> VirtAddr {
    VirtAddr::new(base + page * PAGE)
}

/// An address space with a mapping of one page for each of `mappings`, one page
/// after the other from `base` on, and a hole for `None`. Page `i` has a frame
/// whose first byte is `i + 1`.
fn space_with(base: u64, mappings: &[Option<RegionPerms>]) -> Result<AddressSpace, TestResult> {
    // SAFETY: paging and the frame allocator are up in kernel tests.
    let space = unsafe { AddressSpace::new_for_user() }
        .map_err(|_| TestResult::Skip("no address space"))?;
    for (page, perms) in (0u64..).zip(mappings) {
        let Some(perms) = *perms else {
            continue;
        };
        let phys = crate::alloc_frame()
            .map_err(|_| TestResult::Skip("frame allocator drained"))?
            .start_address();
        // SAFETY: a fresh frame of this test, in the direct map.
        unsafe { core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), page as u8 + 1, 4096) };
        space
            .map_region(Region {
                base: va(base, page),
                len: PAGE,
                perms: RegionPerms::READ | RegionPerms::WRITE | perms,
                phys: alloc::vec![phys].into(),
            })
            .map_err(|_| TestResult::Fail("fixture mapping"))?;
    }
    // SAFETY: the test's own live root.
    unsafe { space.materialize() }.map_err(|_| TestResult::Fail("materialize"))?;
    Ok(space)
}

/// The first byte of the page at `at`, if the mapping has one.
fn byte(space: &AddressSpace, at: VirtAddr) -> Option<u8> {
    let (_, phys) = space.page_backing(at)?;
    // SAFETY: a frame that a mapping of the test's own space has, in the direct map.
    (phys != PhysAddr::new(0)).then(|| unsafe { *phys.kernel_ptr::<u8>() })
}

fn run(body: impl FnOnce() -> Result<(), TestResult>) -> TestResult {
    match body() {
        Ok(()) => TestResult::Pass,
        Err(result) => result,
    }
}

/// `MADV_DONTNEED` does the mappings before a locked one and ends there with EINVAL, and
/// passes over a hole, which is ENOMEM at the end. `MADV_DONTNEED_LOCKED` does locked ones
/// too, and they stay locked. `MADV_COLD` has the same walk.
fn smoke_madvise_goes_mapping_by_mapping() -> TestResult {
    const BASE: u64 = 0x0000_4090_0000_0000;
    const PLAIN: Option<RegionPerms> = Some(RegionPerms(0));
    run(|| {
        let space = space_with(BASE, &[PLAIN, None, PLAIN, PLAIN, PLAIN])?;
        let at = |page| va(BASE, page);
        let check = |ok: bool, why| ok.then_some(()).ok_or(TestResult::Fail(why));
        let there = |pages: &[u64]| {
            [0, 2, 3, 4]
                .into_iter()
                .all(|page| byte(&space, at(page)).is_some() == pages.contains(&page))
        };
        let touch = |page| {
            // SAFETY: the ordinary fault path on the test's own live root.
            let fault = unsafe { space.demand_alloc_page(at(page)) };
            fault.map_err(|_| TestResult::Skip("no page for a fault"))
        };
        space
            .mlock_range(at(3), PAGE)
            .map_err(|_| TestResult::Fail("mlock"))?;
        let (hole, refused) = (AddressSpaceError::Unmapped, AddressSpaceError::OutOfRange);

        check(
            space.madvise_dontneed(at(0), 3 * PAGE) == Err(hole) && there(&[3, 4]),
            "a hole kept the rest from being done, or is not ENOMEM",
        )?;
        touch(0)?;
        touch(2)?;
        check(
            space.madvise_dontneed(at(0), 5 * PAGE) == Err(refused) && there(&[3, 4]),
            "a locked mapping is not where MADV_DONTNEED ends with EINVAL",
        )?;
        check(
            space.madvise_free(at(3), 2 * PAGE) == Err(refused)
                && space.madvise_cold(at(2), 2 * PAGE) == Err(refused)
                && space.madvise_cold(at(0), 2 * PAGE) == Err(hole)
                && space.madvise_cold(at(4), PAGE) == Ok(())
                && byte(&space, at(3)) == Some(4)
                && byte(&space, at(4)) == Some(5),
            "MADV_FREE or MADV_COLD does not end at a locked mapping",
        )?;
        check(
            space.madvise_dontneed_locked(at(2), 3 * PAGE) == Ok(()) && there(&[]),
            "MADV_DONTNEED_LOCKED left a page",
        )?;
        touch(3)?;
        let locked = space
            .page_backing(at(3))
            .is_some_and(|(perms, _)| perms.contains(RegionPerms::LOCKED));
        check(
            locked && byte(&space, at(3)) == Some(0),
            "a locked mapping that gave its page back is not locked and empty",
        )?;
        // What is no user memory is a hole as well.
        let beyond = VirtAddr::new(AddressSpace::USER_HALF_END);
        check(
            space.madvise_dontneed(beyond, PAGE) == Err(hole)
                && space.madvise_free(beyond, PAGE) == Err(hole),
            "a range above user memory is not ENOMEM",
        )
    })
}
kernel_test_in!("memory/madvise", smoke_madvise_goes_mapping_by_mapping);

/// `madvise_free_single_vma`: `MADV_FREE` is for anonymous memory alone. `MADV_DONTNEED`
/// takes the pages of a private file mapping too, but leaves the kernel's own pages (the
/// vDSO), which no fault would bring back.
fn smoke_madvise_free_is_for_anonymous_memory() -> TestResult {
    const BASE: u64 = 0x0000_4091_0000_0000;
    run(|| {
        let file = Some(RegionPerms::FILE_DEMAND);
        let kernel = Some(RegionPerms::LOCK_EXEMPT);
        let space = space_with(BASE, &[Some(RegionPerms(0)), file, kernel])?;
        let at = |page| va(BASE, page);
        for page in [1, 2] {
            if space.madvise_free(at(page), PAGE) != Err(AddressSpaceError::OutOfRange) {
                return Err(TestResult::Fail(
                    "MADV_FREE of what is not anonymous is not EINVAL",
                ));
            }
        }
        if space.madvise_free(at(0), 3 * PAGE) != Err(AddressSpaceError::OutOfRange) {
            return Err(TestResult::Fail("MADV_FREE went past a file mapping"));
        }
        // On aarch64 the pages go at once.
        #[cfg(target_arch = "x86_64")]
        {
            space.discard_lazyfree_pages(8);
        }
        let bytes = || [0, 1, 2].map(|page| byte(&space, at(page)));
        if bytes() != [None, Some(2), Some(3)] {
            return Err(TestResult::Fail("MADV_FREE gave up the wrong pages"));
        }
        if space.madvise_dontneed(at(0), 3 * PAGE) != Ok(()) || bytes() != [None, None, Some(3)] {
            return Err(TestResult::Fail(
                "MADV_DONTNEED kept the page of a file or took one of the kernel",
            ));
        }
        Ok(())
    })
}
kernel_test_in!("memory/madvise", smoke_madvise_free_is_for_anonymous_memory);
