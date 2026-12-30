// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Pages that have no leaf go to swap, and their swap entries stay with them until somebody
//! needs the page: behind `PROT_NONE`, and in a fork child that has touched nothing.

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::tests::{
    check, frame, leaf, mapped, mapped_as, page, pass, reads, run, run_family, Check, Process,
};
use super::AddressSpace;
use crate::address_space::swap_leafless::BATCH;
use crate::address_space::{MremapLimits, RegionPerms};
use crate::leaf::walk_to_leaf;
use crate::{PageView, VirtAddr, ZapOutcome};

const PAGE: u64 = 0x1000;
const NOTHING: RegionPerms = RegionPerms(0);
const RW: RegionPerms = RegionPerms(RegionPerms::READ.0 | RegionPerms::WRITE.0);

fn protect(space: &AddressSpace, at: VirtAddr, pages: u64, perms: RegionPerms) -> Check {
    (space.mprotect_range(at, pages * PAGE, perms)).map_err(|_| TestResult::Fail("mprotect"))
}

/// What swapoff does with the address space.
fn bring_back(space: &AddressSpace) -> Check {
    let mut cursor = 0;
    loop {
        match space.unuse_swap_area(0, &mut cursor) {
            Ok(true) => {}
            Ok(false) => return Ok(()),
            Err(_) => return Err(TestResult::Fail("swapoff cannot read a page")),
        }
    }
}

/// Pages behind `PROT_NONE` go to swap like others, and count as swapped out. A core dump
/// reads them there, and the program finds them once it may use them again.
fn smoke_swap_pages_behind_prot_none() -> TestResult {
    const BASE: u64 = 0x0000_0080_3530_0000;
    run(|| {
        let space = Process::new(mapped(BASE, &[0x81, 0x82, 0x83])?);
        let [at, other, last] = [0, 1, 2].map(|index| page(BASE, index));
        protect(&space, at, 3, NOTHING)?;
        check(leaf(&space, at).is_none(), "a leaf behind PROT_NONE")?;
        check(pass(&space) == 3, "a page behind PROT_NONE stayed")?;
        let mut views = [PageView::default(); 3];
        space.page_views(at, &mut views);
        check(
            views.iter().all(|view| view.is(PageView::SWAPPED)),
            "a page is not where the page map says",
        )?;
        let stats = space.memory_stats();
        check(
            stats.swapped_pages == 3 && stats.resident_pages == 0,
            "a page does not count as swapped out",
        )?;
        check(
            space.swapped_extent(at, 3 * PAGE) == 3 * PAGE,
            "a dump would end too early",
        )?;
        let mut got = [0u8; 16];
        check(
            space.read_dump_page(last.as_u64(), &mut got) && got == [0x83; 16],
            "a dump does not have the page",
        )?;
        check(
            leaf(&space, last).is_none() && frame(&space, last).raw() != 0,
            "the dump mapped the page, or left it in swap",
        )?;
        protect(&space, at, 1, RW)?;
        check(
            space.is_page_swapping(at) && space.is_page_swapping(other),
            "mprotect lost a page",
        )?;
        check(reads(&space, at, 0x81), "the contents")?;
        // The middle one is dropped with the mapping.
        protect(&space, last, 1, RW)?;
        check(reads(&space, last, 0x83), "the contents after the dump")
    })
}
kernel_test_in!("memory/swap", smoke_swap_pages_behind_prot_none);

/// The private pages of a mapping of a file go to swap like those of anonymous memory, those
/// of a program's text too, and come back from there and not from the file. Where the file is
/// cut off they go, and the mapping stays.
fn smoke_swap_private_pages_of_a_file() -> TestResult {
    const BASE: u64 = 0x0000_0080_3540_0000;
    for access in [RegionPerms::WRITE, RegionPerms::EXEC] {
        let perms = RegionPerms::READ | access | RegionPerms::FILE_DEMAND;
        let outcome = run(|| {
            let space = Process::new(mapped_as(BASE, &[0x84, 0x85], perms)?);
            let (at, other) = (page(BASE, 0), page(BASE, 1));
            check(pass(&space) == 2, "a private page of a file stayed")?;
            check(
                space.is_page_swapping(at) && space.memory_stats().swapped_pages == 2,
                "the pages are not in swap",
            )?;
            check(reads(&space, at, 0x84), "the contents")?;
            check(reads(&space, other, 0x85), "the other contents")?;
            check(pass(&space) == 2, "a page that came back stayed")?;
            let cut_off = space.with_vma_transaction(|| {
                // SAFETY: the VMA transaction is held, and the mapping is private.
                unsafe {
                    space.zap_mapping_range_locked_for_syscall_with_shared(other, PAGE, false)
                }
            });
            check(
                cut_off == Ok(ZapOutcome::Retained) && space.mapping_at(other).is_some(),
                "a file that is cut off takes a mapping with a page in swap along",
            )?;
            check(
                space.is_page_swapping(at) && !space.is_page_swapping(other),
                "not just the page behind the end went",
            )
        });
        if !matches!(outcome, TestResult::Pass) {
            return outcome;
        }
    }
    TestResult::Pass
}
kernel_test_in!("memory/swap", smoke_swap_private_pages_of_a_file);

/// The swap entries of a child that has touched nothing go with its pages through another
/// fork, mremap, mprotect, munmap and `MADV_DONTNEED`, and each process finds what it had.
fn smoke_swap_entry_goes_with_its_page() -> TestResult {
    const BASE: u64 = 0x0000_0080_3550_0000;
    const TO: u64 = 0x0000_0080_3560_0000;
    const AWAY: u64 = 0x0000_0080_3570_0000;
    run_family(|| {
        let parent = Process::new(mapped(BASE, &[0x91, 0x92, 0x93, 0x94, 0x95])?);
        let child = parent.fork()?;
        check(pass(&parent) == 5, "a page stayed")?;
        let grandchild = child.fork()?;
        child
            .punch_fixed(page(BASE, 0), PAGE)
            .map_err(|_| TestResult::Fail("munmap"))?;
        child
            .madvise_dontneed(page(BASE, 1), PAGE)
            .map_err(|_| TestResult::Fail("MADV_DONTNEED"))?;
        // SAFETY: the fixture's live, inactive root.
        unsafe { child.relocate_region(page(BASE, 2), 2 * PAGE, page(TO, 0), 2 * PAGE) }
            .map_err(|_| TestResult::Fail("mremap"))?;
        protect(&child, page(BASE, 4), 1, RegionPerms::READ)?;
        check(
            child.memory_stats().swapped_pages == 3 && grandchild.memory_stats().swapped_pages == 5,
            "not the pages that are left",
        )?;
        child
            .with_vma_transaction(|| {
                // SAFETY: the VMA transaction is held over a live root.
                unsafe {
                    child.dontunmap_region_locked_limited(
                        page(TO, 0),
                        2 * PAGE,
                        page(AWAY, 0),
                        MremapLimits::UNLIMITED,
                    )
                }
            })
            .map_err(|_| TestResult::Fail("MREMAP_DONTUNMAP"))?;
        check(
            [page(AWAY, 0), page(AWAY, 1), page(BASE, 4)]
                .iter()
                .all(|at| child.is_page_swapping(*at)),
            "a page is not where it was moved",
        )?;
        check(
            walk_to_leaf(grandchild.root, page(BASE, 0)).is_none(),
            "a fork built page tables for swap entries",
        )?;
        for (at, byte) in [
            (page(AWAY, 0), 0x93),
            (page(AWAY, 1), 0x94),
            (page(BASE, 4), 0x95),
            // What is gone reads as zeroes.
            (page(BASE, 1), 0),
            (page(TO, 0), 0),
        ] {
            check(reads(&child, at, byte), "the child's contents")?;
        }
        for (index, byte) in (0x91..=0x95).enumerate() {
            for space in [&grandchild, &parent] {
                check(
                    reads(space, page(BASE, index as u64), byte),
                    "the contents of the others",
                )?;
            }
        }
        Ok(parent.fork_family())
    })
}
kernel_test_in!("memory/swap", smoke_swap_entry_goes_with_its_page);

/// More pages than are handled at once, which a child that has touched nothing has in swap: a
/// fork copies all of them, a core dump goes as far as the last one, and munmap drops them all.
fn smoke_swap_entries_of_many_pages() -> TestResult {
    const BASE: u64 = 0x0000_0080_3590_0000;
    const PAGES: usize = 2 * BATCH + 3;
    const LEN: u64 = PAGES as u64 * PAGE;
    run_family(|| {
        let bytes: Vec<u8> = (1..=PAGES as u8).collect();
        let parent = Process::new(mapped(BASE, &bytes)?);
        let child = parent.fork()?;
        check(pass(&parent) == PAGES, "a page stayed")?;
        let grandchild = child.fork()?;
        let first = page(BASE, 0);
        for space in [&child, &grandchild] {
            check(
                space.memory_stats().swapped_pages == PAGES as u64,
                "a page is not in swap, or a fork lost one",
            )?;
            check(
                space.swapped_extent(first, LEN) == LEN,
                "a dump would end too early",
            )?;
        }
        child
            .punch_fixed(page(BASE, 1), LEN - PAGE)
            .map_err(|_| TestResult::Fail("munmap"))?;
        check(
            child.memory_stats().swapped_pages == 1 && child.swapped_extent(first, LEN) == PAGE,
            "not just the page that is left is in swap",
        )?;
        check(reads(&child, first, 1), "the page that is left")?;
        for (index, byte) in (0u64..).zip(bytes) {
            check(
                reads(&grandchild, page(BASE, index), byte),
                "the contents of the grandchild",
            )?;
        }
        Ok(parent.fork_family())
    })
}
kernel_test_in!("memory/swap", smoke_swap_entries_of_many_pages);

/// swapoff finds the pages of those who have no leaf for them, and what nobody may use is
/// still not mapped then.
fn smoke_swapoff_finds_pages_without_a_leaf() -> TestResult {
    const BASE: u64 = 0x0000_0080_3580_0000;
    run_family(|| {
        let parent = Process::new(mapped(BASE, &[0x96, 0x97, 0x98])?);
        let child = parent.fork()?;
        let hidden = page(BASE, 1);
        protect(&child, hidden, 1, NOTHING)?;
        check(pass(&parent) == 3, "a page stayed")?;
        for space in [&child, &parent] {
            bring_back(space)?;
            check(
                space.memory_stats().swapped_pages == 0 && space.memory_stats().resident_pages == 3,
                "swapoff left a page behind",
            )?;
        }
        check(
            leaf(&child, hidden).is_none(),
            "what nobody may use is mapped",
        )?;
        protect(&child, hidden, 1, RW)?;
        for (index, byte) in (0x96..=0x98).enumerate() {
            for space in [&child, &parent] {
                check(reads(space, page(BASE, index as u64), byte), "the contents")?;
            }
        }
        Ok(parent.fork_family())
    })
}
kernel_test_in!("memory/swap", smoke_swapoff_finds_pages_without_a_leaf);
