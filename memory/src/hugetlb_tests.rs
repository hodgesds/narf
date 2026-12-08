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
