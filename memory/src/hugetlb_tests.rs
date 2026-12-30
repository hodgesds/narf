// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! hugetlb pool control: resize, reservations, surplus/overcommit and
//! demotion, checked against Linux `mm/hugetlb.c` accounting.
//!
//! Each test measures the pool before it starts and restores it, so it is
//! independent of the boot reservation and of the other hugepage smokes.
//! Growth takes order-9 blocks from the buddy; a test whose growth fails
//! (no free 2 MiB block) skips rather than fails.

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::hugepage::{
    alloc_hugepage_2m, alloc_hugepage_2m_on, alloc_reserved_hugepages_with, free_hugepage,
    reserve_from_regions, HugeSize, HUGEPAGE_1G_BYTES, HUGEPAGE_2M_BYTES,
};
use crate::hugetlb::{
    demote, demote_size, hstate_stats, memory_nodes, reserve_pages, set_max_huge_pages,
    set_nr_overcommit, unreserve_pages, HstateStats,
};
use crate::Mempolicy;

const M2: HugeSize = HugeSize::M2;

fn default_policy() -> Mempolicy {
    Mempolicy {
        mode: crate::MPOL_DEFAULT,
        nodemask: 0,
        allowed: memory_nodes(),
        home_node: u32::MAX,
        interleave_index: 0,
    }
}

fn persistent(h: &HstateStats) -> u64 {
    (h.nr - h.surplus) as u64
}

/// The exact counter deltas below assume nothing else is free, reserved or
/// surplus in the 2 MiB pool (the default boot, which reserves no pages).
fn idle(h: &HstateStats) -> bool {
    h.free == 0 && h.resv == 0 && h.surplus == 0 && h.overcommit == 0
}

/// Grow by two, hold one page, shrink back: the held page becomes a surplus
/// page and leaves the pool when it is freed (`set_max_huge_pages`,
/// `adjust_pool_surplus`, `free_huge_folio`).
fn smoke_hugetlb_resize_surplus_on_shrink() -> TestResult {
    let before = hstate_stats(M2);
    if !idle(&before) {
        return TestResult::Skip("2 MiB pool has free, reserved or surplus pages");
    }
    let base = persistent(&before);
    if set_max_huge_pages(M2, base + 2, None, memory_nodes()).is_err() {
        return TestResult::Fail("growing the 2 MiB pool was refused");
    }
    let grown = hstate_stats(M2);
    if grown.nr < before.nr + 2 {
        let _ = set_max_huge_pages(M2, base, None, memory_nodes());
        return TestResult::Skip("no free 2 MiB buddy blocks to grow the pool");
    }
    if grown.free != before.free + 2 || grown.max_huge_pages as u64 != base + 2 {
        return TestResult::Fail("growth did not add two free persistent pages");
    }
    let held = match alloc_hugepage_2m() {
        Ok(f) => f,
        Err(_) => return TestResult::Fail("a grown pool had no page to hand out"),
    };
    if held.phys() & (HUGEPAGE_2M_BYTES - 1) != 0 {
        return TestResult::Fail("pool page is not 2 MiB aligned");
    }
    if set_max_huge_pages(M2, base, None, memory_nodes()).is_err() {
        return TestResult::Fail("shrinking the pool was refused");
    }
    let shrunk = hstate_stats(M2);
    if shrunk.nr != before.nr + 1 || shrunk.surplus != before.surplus + 1 {
        free_hugepage(held);
        return TestResult::Fail("the in-use page did not turn surplus on shrink");
    }
    if shrunk.free != before.free || shrunk.max_huge_pages as u64 != base {
        free_hugepage(held);
        return TestResult::Fail("shrink left free pages above the target");
    }
    free_hugepage(held);
    let after = hstate_stats(M2);
    if after.nr != before.nr || after.surplus != before.surplus || after.free != before.free {
        return TestResult::Fail("freeing a surplus page did not release it");
    }
    TestResult::Pass
}
kernel_test_in!("memory/hugetlb", smoke_hugetlb_resize_surplus_on_shrink);

/// A reservation holds pages back from unreserved allocation, and a
/// reserved allocation consumes it (`hugetlb_acct_memory`,
/// `dequeue_hugetlb_folio_vma`).
fn smoke_hugetlb_reservation_holds_pages() -> TestResult {
    let before = hstate_stats(M2);
    if !idle(&before) {
        return TestResult::Skip("2 MiB pool has free, reserved or surplus pages");
    }
    let base = persistent(&before);
    let _ = set_max_huge_pages(M2, base + 1, None, memory_nodes());
    let grown = hstate_stats(M2);
    if grown.nr != before.nr + 1 {
        let _ = set_max_huge_pages(M2, base, None, memory_nodes());
        return TestResult::Skip("no free 2 MiB buddy block to grow the pool");
    }
    let avail = grown.free - grown.resv;
    if reserve_pages(M2, avail).is_err() {
        let _ = set_max_huge_pages(M2, base, None, memory_nodes());
        return TestResult::Fail("reserving every free page failed");
    }
    let mut verdict = TestResult::Pass;
    if hstate_stats(M2).resv != grown.resv + avail {
        verdict = TestResult::Fail("resv_hugepages did not count the reservation");
    } else if let Ok(f) = alloc_hugepage_2m() {
        free_hugepage(f);
        verdict = TestResult::Fail("an unreserved allocation took a reserved page");
    } else {
        match alloc_reserved_hugepages_with(M2, &[default_policy()], 0) {
            Ok(mut frames) => {
                if hstate_stats(M2).resv != grown.resv + avail - 1 {
                    verdict = TestResult::Fail("a reserved allocation did not consume it");
                }
                for f in frames.drain(..) {
                    free_hugepage(f);
                }
            }
            Err(_) => verdict = TestResult::Fail("a reserved allocation failed"),
        }
    }
    unreserve_pages(M2, avail - 1);
    if hstate_stats(M2).resv != before.resv {
        verdict = TestResult::Fail("unreserving left resv_hugepages raised");
    }
    let _ = set_max_huge_pages(M2, base, None, memory_nodes());
    let after = hstate_stats(M2);
    if after.nr != before.nr || after.free != before.free {
        return TestResult::Fail("the pool did not return to its size");
    }
    verdict
}
kernel_test_in!("memory/hugetlb", smoke_hugetlb_reservation_holds_pages);

/// With `nr_overcommit_hugepages` set, a reservation beyond the free pool
/// gathers surplus pages, and unreserving releases them
/// (`gather_surplus_pages`, `return_unused_surplus_pages`). Without
/// overcommit the same reservation fails.
fn smoke_hugetlb_overcommit_gathers_surplus() -> TestResult {
    let before = hstate_stats(M2);
    if !idle(&before) {
        return TestResult::Skip("2 MiB pool has free, reserved or surplus pages");
    }
    let want = before.free - before.resv + 1;
    if reserve_pages(M2, want).is_ok() {
        unreserve_pages(M2, want);
        return TestResult::Fail("a reservation beyond the pool succeeded with no overcommit");
    }
    if set_nr_overcommit(M2, before.overcommit as u64 + 1).is_err() {
        return TestResult::Fail("setting nr_overcommit_hugepages was refused");
    }
    let reserved = reserve_pages(M2, want);
    let mid = hstate_stats(M2);
    let verdict = match reserved {
        Err(_) => TestResult::Skip("no free 2 MiB buddy block for a surplus page"),
        Ok(()) if mid.surplus != before.surplus + 1 || mid.nr != before.nr + 1 => {
            TestResult::Fail("the overcommitted reservation did not add one surplus page")
        }
        Ok(()) if mid.resv != before.resv + want => {
            TestResult::Fail("resv_hugepages does not cover the reservation")
        }
        Ok(()) => TestResult::Pass,
    };
    if reserved.is_ok() {
        unreserve_pages(M2, want);
    }
    let _ = set_nr_overcommit(M2, before.overcommit as u64);
    let after = hstate_stats(M2);
    if after.nr != before.nr || after.surplus != before.surplus || after.resv != before.resv {
        return TestResult::Fail("unreserving did not release the surplus page");
    }
    verdict
}
kernel_test_in!("memory/hugetlb", smoke_hugetlb_overcommit_gathers_surplus);

/// `demote` splits a free 1 GiB page into 512 free 2 MiB pages
/// (`demote_pool_huge_page`). The 1 GiB page is a synthetic range injected
/// after boot, so neither it nor its pieces can ever be released to the
/// buddy; the test drains the pieces and drops them from the accounting.
fn smoke_hugetlb_demote_gigantic() -> TestResult {
    if demote_size(HugeSize::G1) != Some(M2) {
        return TestResult::Skip("no 1 GiB hstate on this CPU");
    }
    // Far above any QEMU guest's RAM; never dereferenced.
    const SYNTH: u64 = 0x40_0000_0000;
    let region = crate::frame::UsableRegion {
        start: crate::PhysAddr::new(SYNTH),
        len: HUGEPAGE_1G_BYTES,
    };
    let g_before = hstate_stats(HugeSize::G1);
    let m_before = hstate_stats(M2);
    // SAFETY: synthetic bookkeeping-only range: after boot the pool marks it
    // unreleasable, and every piece is drained and forgotten below.
    let excludes = unsafe { reserve_from_regions(&[region], &[], 0, 1) };
    if excludes.len() != 1 {
        return TestResult::Fail("synthetic 1 GiB reservation failed");
    }
    // SAFETY: lookup only.
    let node = unsafe { crate::frame::narf_phys_node(SYNTH) }.min(crate::frame::MAX_NUMA_NODES - 1);
    let done = demote(HugeSize::G1, 1, Some(node));
    let g_mid = hstate_stats(HugeSize::G1);
    let m_mid = hstate_stats(M2);
    let mut verdict = TestResult::Pass;
    if done != Ok(1) {
        verdict = TestResult::Fail("demote did not split the free 1 GiB page");
    } else if g_mid.nr != g_before.nr || g_mid.free != g_before.free {
        verdict = TestResult::Fail("demote left the 1 GiB page in its pool");
    } else if m_mid.nr != m_before.nr + 512 || m_mid.free != m_before.free + 512 {
        verdict = TestResult::Fail("demote did not add 512 free 2 MiB pages");
    }
    // Drain every piece (they were pushed last, so they pop first) and drop
    // them from the accounting.
    let pieces = (m_mid.free - m_before.free).min(512);
    for _ in 0..pieces {
        match alloc_hugepage_2m_on(node) {
            Ok(f) if (SYNTH..SYNTH + HUGEPAGE_1G_BYTES).contains(&f.phys()) => {
                if !crate::hugepage::__forget_foreign_for_test(f) {
                    verdict = TestResult::Fail("a demoted piece was not a foreign page");
                }
            }
            Ok(f) => {
                free_hugepage(f);
                verdict = TestResult::Fail("drain popped a page outside the demoted range");
                break;
            }
            Err(_) => {
                verdict = TestResult::Fail("drain ran out before every piece");
                break;
            }
        }
    }
    let m_after = hstate_stats(M2);
    if m_after.nr != m_before.nr || m_after.free != m_before.free {
        return TestResult::Fail("the 2 MiB pool did not return to its size");
    }
    verdict
}
kernel_test_in!("memory/hugetlb", smoke_hugetlb_demote_gigantic);

/// Where the fork test maps its huge page.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    feature = "kernel-test"
))]
const FORK_VA: u64 = 0x0000_5000_b000_0000;

/// Free 2 MiB pages counted by [`unmap_parent_huge_page`]; `usize::MAX` while
/// it has not run.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    feature = "kernel-test"
))]
static FREE_DURING_FORK: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(usize::MAX);

/// The sibling thread: drop the parent's huge mapping while its fork is
/// building the child, and note how many pages the pool could now hand out.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    feature = "kernel-test"
))]
fn unmap_parent_huge_page(parent: &crate::AddressSpace) {
    let _ = parent.unmap_huge_region(crate::VirtAddr::new(FORK_VA));
    FREE_DURING_FORK.store(hstate_stats(M2).free, core::sync::atomic::Ordering::Release);
}

/// Fork a parent with one huge page mapped, in a pool of `pages`, while a
/// sibling unmaps it. Reports the first thing that went wrong.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    feature = "kernel-test"
))]
fn fork_against_unmap(shared: bool, pages: usize) -> Result<(), &'static str> {
    use core::sync::atomic::Ordering;

    use crate::address_space::__test_on_next_fork_after_vma_transaction;
    use crate::{AddressSpace, HugeRegion, PhysAddr, RegionPerms, VirtAddr};

    const STAMP: u64 = 0x6e61_7266_666f_726b;
    let stamp_at = HUGEPAGE_2M_BYTES - 8;
    let base = VirtAddr::new(FORK_VA);
    let sharing = if shared {
        RegionPerms::SHARED
    } else {
        RegionPerms(0)
    };

    // SAFETY: paging is live and this test alone uses the fresh root.
    let parent = unsafe { AddressSpace::new_for_user() }.map_err(|_| "no parent root")?;
    let source = alloc_hugepage_2m().map_err(|_| "the grown pool had no page")?;
    // SAFETY: the page is 2 MiB of allocated RAM this test owns.
    unsafe {
        PhysAddr::new(source.phys() + stamp_at)
            .kernel_mut_ptr::<u64>()
            .write_volatile(STAMP);
    }
    // SAFETY: fresh root, aligned address and an owned page, which the call
    // takes over whether or not it succeeds.
    unsafe {
        parent.map_huge_region(HugeRegion {
            base,
            index: 0,
            len: HUGEPAGE_2M_BYTES,
            perms: RegionPerms::READ | RegionPerms::WRITE | sharing,
            size: M2,
            frames: alloc::vec![source],
        })
    }
    .map_err(|_| "mapping the huge page failed")?;

    FREE_DURING_FORK.store(usize::MAX, Ordering::Release);
    __test_on_next_fork_after_vma_transaction(unmap_parent_huge_page);
    // SAFETY: paging is live and the parent is a well-formed address space.
    let child = unsafe { parent.clone_for_fork() }.map_err(|_| "the fork failed")?;
    let free_during = FREE_DURING_FORK.load(Ordering::Acquire);
    if free_during == usize::MAX {
        return Err("the sibling's unmap did not run inside the fork");
    }
    if free_during != pages - 1 {
        return Err("a huge page the fork still needs went back to the pool");
    }
    if hstate_stats(M2).free != pages - 1 {
        return Err("the fork did not leave exactly the child's page in use");
    }
    let pin = child
        .pin_user_page(VirtAddr::new(FORK_VA + stamp_at))
        .ok_or("the child has no huge page")?;
    let huge_base = pin.phys().raw() & !(HUGEPAGE_2M_BYTES - 1);
    if (huge_base == source.phys()) != shared {
        return Err("the child shares a private page or copied a shared one");
    }
    // SAFETY: the pin keeps the child's page allocated.
    let seen = unsafe {
        PhysAddr::new(huge_base + stamp_at)
            .kernel_ptr::<u64>()
            .read_volatile()
    };
    if seen != STAMP {
        return Err("the child does not see the parent's data");
    }
    drop(pin);
    drop(child);
    if hstate_stats(M2).free != pages {
        return Err("the child's exit did not return its page to the pool");
    }
    Ok(())
}

/// A huge page mapped when `fork` starts reaches the child even when another
/// thread unmaps it before the fork is done: it stays allocated until the
/// child has aliased (shared) or copied (private) it, and every reference is
/// gone after the last exit.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    feature = "kernel-test"
))]
fn smoke_hugetlb_fork_holds_pages_across_unmap() -> TestResult {
    let before = hstate_stats(M2);
    if !idle(&before) {
        return TestResult::Skip("2 MiB pool has free, reserved or surplus pages");
    }
    let base = persistent(&before);
    // One node, because the private copy stays on its source's node.
    let node = memory_nodes() & memory_nodes().wrapping_neg();
    let mut verdict = TestResult::Pass;
    for (shared, pages) in [(true, 1), (false, 2)] {
        let _ = set_max_huge_pages(M2, base + pages as u64, None, node);
        if hstate_stats(M2).free != pages {
            verdict = TestResult::Skip("no free 2 MiB buddy blocks to grow the pool");
            break;
        }
        if let Err(why) = fork_against_unmap(shared, pages) {
            verdict = TestResult::Fail(why);
            break;
        }
    }
    let _ = set_max_huge_pages(M2, base, None, memory_nodes());
    let after = hstate_stats(M2);
    if matches!(verdict, TestResult::Pass) && (after.nr != before.nr || after.free != before.free) {
        return TestResult::Fail("the pool did not return to its size");
    }
    verdict
}
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    feature = "kernel-test"
))]
kernel_test_in!(
    "memory/hugetlb",
    smoke_hugetlb_fork_holds_pages_across_unmap
);

/// Run `body` with `pages` free 2 MiB pages, and take them back afterwards.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    feature = "kernel-test"
))]
fn with_free_pages(pages: usize, body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    let before = hstate_stats(M2);
    if !idle(&before) {
        return TestResult::Skip("2 MiB pool has free, reserved or surplus pages");
    }
    let base = persistent(&before);
    let _ = set_max_huge_pages(M2, base + pages as u64, None, memory_nodes());
    let verdict = if hstate_stats(M2).free == pages {
        match body() {
            Ok(()) if hstate_stats(M2).free != pages => {
                TestResult::Fail("not every huge page came back to the pool")
            }
            Ok(()) => TestResult::Pass,
            Err(why) => TestResult::Fail(why),
        }
    } else {
        TestResult::Skip("no free 2 MiB buddy blocks to grow the pool")
    };
    let _ = set_max_huge_pages(M2, base, None, memory_nodes());
    verdict
}

/// A part of a hugetlb mapping is unmapped or moves between two of its pages, and only
/// there. What is left maps the pages it did, the part that moved shows its own at the new
/// address, and only what was unmapped goes back to the pool.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    feature = "kernel-test"
))]
fn smoke_hugetlb_mapping_is_cut_and_moves() -> TestResult {
    use crate::{AddressSpace, AddressSpaceError, HugeRegion, RegionPerms, VirtAddr};

    const PAGES: usize = 4;
    const PAGE: u64 = HUGEPAGE_2M_BYTES;
    const HERE: u64 = 0x0000_5000_d000_0000;
    const THERE: u64 = HERE + 16 * PAGE;

    with_free_pages(PAGES, || {
        // SAFETY: paging is live and this test alone uses the fresh root.
        let space = unsafe { AddressSpace::new_for_user() }.map_err(|_| "no root")?;
        let mut frames = alloc::vec::Vec::new();
        for _ in 0..PAGES {
            frames.push(alloc_hugepage_2m().map_err(|_| "the grown pool had no page")?);
        }
        let pages: alloc::vec::Vec<u64> = frames.iter().map(|frame| frame.phys()).collect();
        // SAFETY: fresh root, aligned address and owned pages, which the call takes over
        // whether or not it succeeds.
        unsafe {
            space.map_huge_region(HugeRegion {
                base: VirtAddr::new(HERE),
                index: 0,
                len: PAGES as u64 * PAGE,
                perms: RegionPerms::READ | RegionPerms::WRITE,
                size: M2,
                frames,
            })
        }
        .map_err(|_| "mapping the huge pages failed")?;
        // Which page the mapping has at `base`, and that the hardware sees the same.
        let shown = |base: u64| {
            let pinned = space
                .pin_user_page(VirtAddr::new(base))
                .map(|pin| pin.phys().raw());
            #[cfg(target_arch = "x86_64")]
            let walked =
                // SAFETY: the root is live and belongs to this test.
                unsafe { crate::x86_64::paging::translate(space.root, VirtAddr::new(base)) };
            #[cfg(target_arch = "aarch64")]
            let walked =
                // SAFETY: the root is live and belongs to this test.
                unsafe { crate::aarch64::paging::translate(space.root, VirtAddr::new(base)) };
            (pinned == walked.map(|phys| phys.raw())).then_some(pinned)
        };
        let shift = |from: u64, len: u64, to: u64| {
            space.with_vma_transaction(|| {
                // SAFETY: the transaction is held, and the root is live.
                unsafe {
                    space.move_huge_mapping_locked(VirtAddr::new(from), len, VirtAddr::new(to))
                }
            })
        };

        // Inside a page nothing is cut, and nothing changes.
        if space.punch_fixed(VirtAddr::new(HERE + 0x1000), PAGE)
            != Err(AddressSpaceError::AlignmentMismatch)
            || shift(HERE + PAGE, 0x1000, THERE) != Err(AddressSpaceError::AlignmentMismatch)
            || shift(HERE + PAGE, PAGE, THERE + 0x1000) != Err(AddressSpaceError::AlignmentMismatch)
        {
            return Err("a huge page was cut");
        }
        // Nor is anything replaced, or taken from where nothing is.
        if shift(HERE, PAGE, HERE + 2 * PAGE) != Err(AddressSpaceError::Overlap)
            || shift(HERE + 3 * PAGE, 2 * PAGE, THERE) != Err(AddressSpaceError::Unmapped)
        {
            return Err("a move went where something is mapped, or past the mapping's end");
        }
        if (0..PAGES).any(|at| shown(HERE + at as u64 * PAGE) != Some(Some(pages[at])))
            || space.region_count() != 1
        {
            return Err("a refused change left its mark");
        }

        // A page in the middle moves.
        if shift(HERE + PAGE, PAGE, THERE) != Ok(()) {
            return Err("a page in the middle did not move");
        }
        if shown(THERE) != Some(Some(pages[1])) || shown(HERE + PAGE) != Some(None) {
            return Err("the page that moved is not at its new address alone");
        }
        // The last one goes.
        if space.punch_fixed(VirtAddr::new(HERE + 3 * PAGE), PAGE) != Ok(())
            || shown(HERE + 3 * PAGE) != Some(None)
        {
            return Err("the last page of a mapping could not be unmapped");
        }
        if hstate_stats(M2).free != 1 {
            return Err("other pages than the unmapped one went back to the pool");
        }
        if shown(HERE) != Some(Some(pages[0])) || shown(HERE + 2 * PAGE) != Some(Some(pages[2])) {
            return Err("what is left does not map the pages it did");
        }
        Ok(())
    })
}
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    feature = "kernel-test"
))]
kernel_test_in!("memory/hugetlb", smoke_hugetlb_mapping_is_cut_and_moves);

/// `madvise_dontneed_free_valid_vma` for huge pages: `MADV_DONTNEED` that begins inside
/// one is EINVAL, and of one at the end that is not all in the range nothing is lost. What
/// a private mapping has in the range reads as zero, a shared one's file still has its
/// pages. `MADV_FREE` and `MADV_COLD` are not for huge pages.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    feature = "kernel-test"
))]
fn smoke_hugetlb_dontneed_clears_whole_pages() -> TestResult {
    use crate::{AddressSpace, AddressSpaceError, HugeRegion, PhysAddr, RegionPerms, VirtAddr};

    const PAGES: usize = 4;
    const PAGE: u64 = HUGEPAGE_2M_BYTES;
    const HERE: u64 = 0x0000_5000_e000_0000;
    const STAMP: u64 = 0x6e61_7266_6d61_6476;

    with_free_pages(PAGES, || {
        // SAFETY: paging is live and this test alone uses the fresh root.
        let space = unsafe { AddressSpace::new_for_user() }.map_err(|_| "no root")?;
        let mut words = alloc::vec::Vec::new();
        // Three private pages, and a shared one.
        for (first, pages, sharing) in [(0, 3, RegionPerms(0)), (3, 1, RegionPerms::SHARED)] {
            let mut frames = alloc::vec::Vec::new();
            for _ in 0..pages {
                let frame = alloc_hugepage_2m().map_err(|_| "the grown pool had no page")?;
                let last = PhysAddr::new(frame.phys() + PAGE - 8).kernel_mut_ptr::<u64>();
                // SAFETY: the last word of a page that this test owns.
                unsafe { last.write(STAMP) };
                words.push(last);
                frames.push(frame);
            }
            // SAFETY: fresh root, aligned address and owned pages, which the call takes
            // over whether or not it succeeds.
            unsafe {
                space.map_huge_region(HugeRegion {
                    base: VirtAddr::new(HERE + first * PAGE),
                    index: 0,
                    len: pages * PAGE,
                    perms: RegionPerms::READ | RegionPerms::WRITE | sharing,
                    size: M2,
                    frames,
                })
            }
            .map_err(|_| "mapping the huge pages failed")?;
        }
        // Which pages have their contents.
        let kept = || {
            [0, 1, 2, 3].map(|page: usize| {
                // SAFETY: the mapping keeps the page, and nothing writes to it now.
                unsafe { words[page].read() == STAMP }
            })
        };
        let dontneed = |from: u64, len| space.madvise_dontneed(VirtAddr::new(from), len);

        let refused = Err(AddressSpaceError::OutOfRange);
        if dontneed(HERE + 0x1000, PAGE) != refused
            || space.madvise_free(VirtAddr::new(HERE), PAGE) != refused
            || space.madvise_cold(VirtAddr::new(HERE), PAGE, None) != refused
            || kept() != [true; 4]
        {
            return Err("advice that is not for the huge pages is not EINVAL, or changed one");
        }
        if dontneed(HERE + PAGE, PAGE + 0x1000) != Ok(()) || kept() != [true, false, true, true] {
            return Err("MADV_DONTNEED did not clear the one page that is all in the range");
        }
        // What lies before the mappings is a hole.
        if dontneed(HERE - 0x1000, 4 * PAGE + 0x1000) != Err(AddressSpaceError::Unmapped)
            || kept() != [false, false, false, true]
        {
            return Err("MADV_DONTNEED kept a private page, or cleared one of a shared mapping");
        }
        Ok(())
    })
}
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    feature = "kernel-test"
))]
kernel_test_in!("memory/hugetlb", smoke_hugetlb_dontneed_clears_whole_pages);

/// `MADV_DONTNEED` over a huge page that somebody else holds: a pin goes on showing what was
/// there, and the mapping has another page, which is empty. If the pool has none, the mapping
/// keeps the page as it is, and the pages after it are done.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    feature = "kernel-test"
))]
fn smoke_hugetlb_dontneed_leaves_a_held_page_alone() -> TestResult {
    use crate::{AddressSpace, AddressSpaceError, HugeRegion, PhysAddr, RegionPerms, VirtAddr};

    const PAGE: u64 = HUGEPAGE_2M_BYTES;
    const HERE: u64 = 0x0000_5000_f000_0000;
    const STAMP: u64 = 0x6e61_7266_6865_6c64;

    // The last word of the huge page at `phys`.
    let word = |phys: u64| PhysAddr::new(phys + PAGE - 8).kernel_mut_ptr::<u64>();
    with_free_pages(3, || {
        // SAFETY: paging is live and this test alone uses the fresh root.
        let space = unsafe { AddressSpace::new_for_user() }.map_err(|_| "no root")?;
        let mut frames = alloc::vec::Vec::new();
        for _ in 0..3 {
            let frame = alloc_hugepage_2m().map_err(|_| "the grown pool had no page")?;
            // SAFETY: a page that this test owns.
            unsafe { word(frame.phys()).write(STAMP) };
            frames.push(frame);
        }
        // One stays in the pool, and is not empty.
        frames.drain(2..).for_each(free_hugepage);
        // SAFETY: fresh root, aligned address and owned pages, which the call takes over
        // whether or not it succeeds.
        unsafe {
            space.map_huge_region(HugeRegion {
                base: VirtAddr::new(HERE),
                index: 0,
                len: 2 * PAGE,
                perms: RegionPerms::READ | RegionPerms::WRITE,
                size: M2,
                frames,
            })
        }
        .map_err(|_| "mapping the huge pages failed")?;
        let at = |page: u64| VirtAddr::new(HERE + page * PAGE);
        // The page that the mapping has, which is the one that the hardware sees.
        let shown = |page: u64| {
            let (_, phys) = space.page_backing(at(page))?;
            // SAFETY: the root is live and belongs to this test.
            let walked = unsafe { crate::paging::translate(space.root, at(page)) };
            (walked == Some(phys)).then_some(phys.raw())
        };
        // SAFETY: a mapping or a pin keeps each page that is asked for, and nothing writes
        // to it now.
        let kept = |phys: u64| unsafe { word(phys).read() } == STAMP;

        let second = shown(1).ok_or("the second page is not mapped")?;
        let pin = space.pin_user_page(at(0)).ok_or("no pin")?;
        let held = pin.phys().raw();
        if space.madvise_dontneed(at(0), 2 * PAGE) != Ok(()) {
            return Err("MADV_DONTNEED over a pinned page failed");
        }
        let fresh = shown(0).ok_or("nothing is mapped in the place of the pinned page")?;
        if fresh == held || !kept(held) || kept(fresh) {
            return Err("the pin lost its page, or the mapping kept what was there");
        }
        if shown(1) != Some(second) || kept(second) {
            return Err("a page that nobody else holds was not cleared where it is");
        }

        // The pool has no page now.
        // SAFETY: as for `kept`.
        unsafe {
            word(fresh).write(STAMP);
            word(second).write(STAMP);
        }
        let again = space.pin_user_page(at(0)).ok_or("no second pin")?;
        if space.madvise_dontneed(at(0), 2 * PAGE) != Err(AddressSpaceError::AllocationFailed) {
            return Err("MADV_DONTNEED did not say that there is no page");
        }
        if shown(0) != Some(fresh) || !kept(fresh) || shown(1) != Some(second) || kept(second) {
            return Err("the pinned page changed, or the one after it was not cleared");
        }
        drop(again);
        if space.madvise_dontneed(at(0), PAGE) != Ok(()) || shown(0) != Some(fresh) || kept(fresh) {
            return Err("the page was not cleared once the pin was gone");
        }

        // An access that met such a page while its leaf was replaced is made again.
        // SAFETY: the root is live, and nothing else uses the address space.
        let served = |at| unsafe { space.demand_alloc_page_for_fault(at, true, 0) };
        if served(at(1)) != Ok(()) || served(at(2)) != Err(AddressSpaceError::Unmapped) {
            return Err("a fault on a huge page is not told from one beside it");
        }
        drop(pin);
        Ok(())
    })
}
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    feature = "kernel-test"
))]
kernel_test_in!(
    "memory/hugetlb",
    smoke_hugetlb_dontneed_leaves_a_held_page_alone
);
