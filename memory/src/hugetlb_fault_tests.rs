// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux sources (v7.1-rc5, ecd997b0189a):
// - mm/hugetlb.c (`hugetlb_fault`, `hugetlb_no_page`, `alloc_hugetlb_folio`,
//   `hugetlb_reserve_pages`, `hugetlb_vm_op_close`)
//   https://github.com/torvalds/linux/blob/v7.1-rc5/mm/hugetlb.c
// Linux kernel credits: see LICENSES.md.

//! hugetlb demand faults: a private hugetlb mapping takes its pages at its
//! faults, out of the reservation `mmap` made while it owes the page, else
//! from the free pool (SIGBUS when empty), and gives back at unmap what it
//! still owes.
//!
//! Each test grows the 2 MiB pool by the pages it needs and shrinks it back,
//! so it is independent of the boot reservation. One whose growth fails (no
//! free 2 MiB buddy block) skips.

#![cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::hugepage::{HugeSize, HUGEPAGE_2M_BYTES};
use crate::hugetlb::{
    hstate_stats, memory_nodes, reserve_pages, set_max_huge_pages, unreserve_pages, HstateStats,
};
use crate::{AddressSpace, AddressSpaceError, HugeRegion, RegionPerms, VirtAddr};

const M2: HugeSize = HugeSize::M2;
const HUGE: u64 = HUGEPAGE_2M_BYTES;
const BASE: u64 = 0x0000_0070_4000_0000;

fn idle(h: &HstateStats) -> bool {
    h.free == 0 && h.resv == 0 && h.surplus == 0 && h.overcommit == 0
}

/// Grow the idle 2 MiB pool by `pages` for `body`, and shrink it back.
fn with_pool(pages: u64, body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    let before = hstate_stats(M2);
    if !idle(&before) {
        return TestResult::Skip("2 MiB pool has free, reserved or surplus pages");
    }
    let persistent = (before.nr - before.surplus) as u64;
    let _ = set_max_huge_pages(M2, persistent + pages, None, memory_nodes());
    if hstate_stats(M2).free != pages as usize {
        let _ = set_max_huge_pages(M2, persistent, None, memory_nodes());
        return TestResult::Skip("no free 2 MiB buddy blocks to grow the pool");
    }
    let verdict = body();
    let _ = set_max_huge_pages(M2, persistent, None, memory_nodes());
    let after = hstate_stats(M2);
    match verdict {
        Err(why) => TestResult::Fail(why),
        Ok(()) if after.nr != before.nr || after.resv != before.resv => {
            TestResult::Fail("the pool did not return to its size")
        }
        Ok(()) => TestResult::Pass,
    }
}

fn resident(a: &AddressSpace, va: u64) -> bool {
    a.page_backing(VirtAddr::new(va))
        .is_some_and(|(_, phys)| phys.raw() != 0)
}

fn counts() -> (usize, usize) {
    let stats = hstate_stats(M2);
    (stats.resv, stats.free)
}

/// A fault takes its page out of the reservation; the page it brings is
/// zeroed; a fork child gets the pages the parent has and owns no
/// reservation; unmap gives back the reservation still owed.
fn smoke_hugetlb_fault_takes_the_reservation() -> TestResult {
    with_pool(3, || {
        reserve_pages(M2, 2).map_err(|_| "reserving two pages failed")?;
        // SAFETY: a fresh user address space; its root is live until dropped.
        let a = unsafe { AddressSpace::new_for_user() }.map_err(|_| "new_for_user failed")?;
        let perms = RegionPerms::READ | RegionPerms::WRITE;
        let region = HugeRegion::unpopulated(VirtAddr::new(BASE), 2 * HUGE, perms, M2, true);
        // SAFETY: a fresh root, a huge-aligned range, and the reservation the
        // region now holds.
        unsafe { a.map_huge_region(region) }.map_err(|_| "the mapping failed")?;
        if counts() != (2, 3) || resident(&a, BASE) || resident(&a, BASE + HUGE) {
            return Err("mmap took pages");
        }
        // SAFETY: the page lies in a region of the live root.
        unsafe { a.demand_alloc_page(VirtAddr::new(BASE + HUGE + 0x3000)) }
            .map_err(|_| "the fault failed")?;
        if !resident(&a, BASE + HUGE) || resident(&a, BASE) {
            return Err("the fault brought in another page than its own");
        }
        if counts() != (1, 2) {
            return Err("the fault did not take its page out of the reservation");
        }
        let (_, phys) = a
            .page_backing(VirtAddr::new(BASE + HUGE))
            .ok_or("no backing after the fault")?;
        // SAFETY: the page is the mapping's, reached through the direct map.
        let page =
            unsafe { core::slice::from_raw_parts(phys.kernel_ptr::<u64>(), (HUGE / 8) as usize) };
        if page.iter().any(|&word| word != 0) {
            return Err("the page a fault brought in was not zeroed");
        }
        {
            // SAFETY: the parent's root is live; the child is fresh.
            let child = unsafe { a.clone_for_fork() }.map_err(|_| "fork failed")?;
            if !resident(&child, BASE + HUGE) || resident(&child, BASE) {
                return Err("the child did not get exactly the parent's pages");
            }
            if counts() != (1, 1) {
                return Err("fork moved the reservation");
            }
        }
        if counts() != (1, 2) {
            return Err("the child's exit kept its page");
        }
        a.unmap_huge_region(VirtAddr::new(BASE))
            .map_err(|_| "unmap failed")?;
        if counts() != (0, 3) {
            return Err("unmap kept a page or the reservation still owed");
        }
        Ok(())
    })
}
kernel_test_in!("memory/hugetlb", smoke_hugetlb_fault_takes_the_reservation);

/// Without a reservation (`MAP_NORESERVE`) a fault takes a free page that no
/// reservation holds, and an empty pool is `VM_FAULT_SIGBUS`. Population
/// faults the pages in at once.
fn smoke_hugetlb_fault_without_reservation() -> TestResult {
    with_pool(1, || {
        // SAFETY: a fresh user address space; its root is live until dropped.
        let a = unsafe { AddressSpace::new_for_user() }.map_err(|_| "new_for_user failed")?;
        let perms = RegionPerms::READ | RegionPerms::WRITE;
        let region = HugeRegion::unpopulated(VirtAddr::new(BASE), HUGE, perms, M2, false);
        // SAFETY: a fresh root and a huge-aligned range.
        unsafe { a.map_huge_region(region) }.map_err(|_| "the mapping failed")?;
        // Someone else's reservation holds the only free page.
        reserve_pages(M2, 1).map_err(|_| "reserving the page failed")?;
        // SAFETY: the page lies in a region of the live root.
        let refused = unsafe { a.demand_alloc_page(VirtAddr::new(BASE)) };
        unreserve_pages(M2, 1);
        if refused != Err(AddressSpaceError::Bus) || resident(&a, BASE) {
            return Err("a fault with no page to take was not SIGBUS");
        }
        a.populate_hugetlb_range(BASE, BASE + HUGE);
        if !resident(&a, BASE) || counts() != (0, 0) {
            return Err("population did not fault the page in");
        }
        drop(a);
        if counts() != (0, 1) {
            return Err("the address space's exit kept its page");
        }
        Ok(())
    })
}
kernel_test_in!("memory/hugetlb", smoke_hugetlb_fault_without_reservation);

/// `MADV_DONTNEED` of a private hugetlb mapping: the start must be on a huge
/// page boundary, the end rounds down to one, the pages dropped go back to
/// the pool and a fault brings in zeroed ones. `munmap` cuts a hugetlb VMA on
/// a huge page boundary only.
fn smoke_hugetlb_dontneed_and_partial_munmap() -> TestResult {
    with_pool(2, || {
        reserve_pages(M2, 2).map_err(|_| "reserving two pages failed")?;
        // SAFETY: a fresh user address space; its root is live until dropped.
        let a = unsafe { AddressSpace::new_for_user() }.map_err(|_| "new_for_user failed")?;
        let perms = RegionPerms::READ | RegionPerms::WRITE;
        let region = HugeRegion::unpopulated(VirtAddr::new(BASE), 2 * HUGE, perms, M2, true);
        // SAFETY: a fresh root, a huge-aligned range, and the reservation the
        // region now holds.
        unsafe { a.map_huge_region(region) }.map_err(|_| "the mapping failed")?;
        a.populate_hugetlb_range(BASE, BASE + 2 * HUGE);
        let (_, phys) = a
            .page_backing(VirtAddr::new(BASE))
            .filter(|(_, phys)| phys.raw() != 0)
            .ok_or("population left the first page out")?;
        // SAFETY: the page is the mapping's, reached through the direct map.
        unsafe { phys.kernel_mut_ptr::<u64>().write(0x5a5a) };
        if a.madvise_dontneed(VirtAddr::new(BASE + 0x1000), HUGE)
            != Err(AddressSpaceError::OutOfRange)
            || !resident(&a, BASE)
        {
            return Err("MADV_DONTNEED off a huge page boundary was not EINVAL");
        }
        if a.madvise_dontneed(VirtAddr::new(BASE), HUGE + 0x1000) != Ok(())
            || resident(&a, BASE)
            || !resident(&a, BASE + HUGE)
        {
            return Err("MADV_DONTNEED did not drop exactly the huge pages it named in full");
        }
        if counts() != (0, 1) {
            return Err("MADV_DONTNEED kept the page");
        }
        // SAFETY: the page lies in a region of the live root.
        unsafe { a.demand_alloc_page(VirtAddr::new(BASE)) }.map_err(|_| "the refault failed")?;
        let (_, phys) = a
            .page_backing(VirtAddr::new(BASE))
            .ok_or("no backing after the refault")?;
        // SAFETY: as above.
        if unsafe { phys.kernel_ptr::<u64>().read() } != 0 {
            return Err("a page dropped by MADV_DONTNEED came back with its data");
        }
        if a.punch_fixed(VirtAddr::new(BASE + 0x1000), 0x1000)
            != Err(AddressSpaceError::AlignmentMismatch)
        {
            return Err("munmap off a huge page boundary was not EINVAL");
        }
        a.punch_fixed(VirtAddr::new(BASE + HUGE), HUGE)
            .map_err(|_| "munmap of one huge page failed")?;
        if !resident(&a, BASE) || a.hugetlb_page_size_at(VirtAddr::new(BASE + HUGE)).is_some() {
            return Err("munmap did not take exactly its huge page");
        }
        if counts() != (0, 1) {
            return Err("munmap kept the page");
        }
        Ok(())
    })
}
kernel_test_in!("memory/hugetlb", smoke_hugetlb_dontneed_and_partial_munmap);

/// `mremap` of part of a hugetlb VMA to a fixed address: the VMA splits on a
/// huge page boundary, and the pages, their data and the reservation they
/// still owe go along (`move_hugetlb_page_tables`,
/// `fixup_hugetlb_reservations`).
fn smoke_hugetlb_mremap_moves_pages_and_reservation() -> TestResult {
    const NEW: u64 = BASE + 8 * HUGE;
    with_pool(2, || {
        reserve_pages(M2, 2).map_err(|_| "reserving two pages failed")?;
        // SAFETY: a fresh user address space; its root is live until dropped.
        let a = unsafe { AddressSpace::new_for_user() }.map_err(|_| "new_for_user failed")?;
        let perms = RegionPerms::READ | RegionPerms::WRITE;
        let region = HugeRegion::unpopulated(VirtAddr::new(BASE), 2 * HUGE, perms, M2, true);
        // SAFETY: a fresh root, a huge-aligned range, and the reservation the
        // region now holds.
        unsafe { a.map_huge_region(region) }.map_err(|_| "the mapping failed")?;
        // SAFETY: the page lies in a region of the live root.
        unsafe { a.demand_alloc_page(VirtAddr::new(BASE)) }.map_err(|_| "the fault failed")?;
        let (_, phys) = a
            .page_backing(VirtAddr::new(BASE))
            .ok_or("no backing after the fault")?;
        // SAFETY: the page is the mapping's, reached through the direct map.
        unsafe { phys.kernel_mut_ptr::<u64>().write(0x5a5a) };
        let move_to = |old: u64, new: u64| {
            a.with_vma_transaction(|| {
                // SAFETY: the VMA transaction is held.
                unsafe { a.move_hugetlb_locked(VirtAddr::new(old), HUGE, VirtAddr::new(new)) }
            })
        };
        if move_to(BASE + 0x1000, NEW) != Err(AddressSpaceError::AlignmentMismatch) {
            return Err("a move off a huge page boundary was not refused");
        }
        // The page not faulted in moves with the reservation it is owed.
        move_to(BASE + HUGE, NEW).map_err(|_| "moving the second page failed")?;
        if a.hugetlb_vma_at(VirtAddr::new(BASE)) != Some((BASE, BASE + HUGE))
            || a.hugetlb_vma_at(VirtAddr::new(NEW)) != Some((NEW, NEW + HUGE))
            || counts() != (1, 1)
        {
            return Err("the move did not split the VMA, or touched the reservation");
        }
        if move_to(BASE, NEW) != Err(AddressSpaceError::Overlap) {
            return Err("a move onto a mapping was not refused");
        }
        // SAFETY: the page lies in a region of the live root.
        unsafe { a.demand_alloc_page(VirtAddr::new(NEW)) }.map_err(|_| "the moved fault failed")?;
        if counts() != (0, 0) {
            return Err("the moved page was not owed its reservation");
        }
        move_to(BASE, NEW + HUGE).map_err(|_| "moving the first page failed")?;
        let moved = a
            .page_backing(VirtAddr::new(NEW + HUGE))
            .map(|(_, phys)| phys);
        if moved != Some(phys) || a.hugetlb_vma_at(VirtAddr::new(BASE)).is_some() {
            return Err("the move did not take the page itself along");
        }
        // SAFETY: as above.
        if unsafe { phys.kernel_ptr::<u64>().read() } != 0x5a5a {
            return Err("the moved page lost its data");
        }
        Ok(())
    })
}
kernel_test_in!(
    "memory/hugetlb",
    smoke_hugetlb_mremap_moves_pages_and_reservation
);
