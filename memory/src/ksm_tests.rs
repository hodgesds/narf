// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! KSM smokes: identical anonymous pages merge into one write-protected KSM
//! page, which goes with its last mapping, a write breaks the sharing, and
//! `MADV_UNMERGEABLE` unshares the rest (Linux
//! `tools/testing/selftests/mm/ksm_tests.c` in miniature). Those with swap are in
//! `ksm_swap_tests.rs`.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::address_space::{AddressSpace, Region, RegionPerms};
use crate::ksm::{self, KSM_RUN_STOP, KSM_RUN_UNMERGE};
use crate::vmstat::{events, VmEvent};
use crate::{PhysAddr, VirtAddr};

const BASE: u64 = 0x0000_0080_0047_0000;
const PAGE: u64 = 4096;

/// What a test found: a failure with its reason, or that it cannot run here.
pub(crate) type Check = Result<(), TestResult>;

pub(crate) fn check(ok: bool, why: &'static str) -> Check {
    ok.then_some(()).ok_or(TestResult::Fail(why))
}

#[cfg(target_arch = "x86_64")]
fn mapped(aspace: &AddressSpace, va: u64) -> Option<PhysAddr> {
    // SAFETY: the test owns this live root; translate only reads it.
    unsafe { crate::x86_64::paging::translate(aspace.root, VirtAddr::new(va)) }
}

#[cfg(target_arch = "aarch64")]
fn mapped(aspace: &AddressSpace, va: u64) -> Option<PhysAddr> {
    // SAFETY: as above.
    unsafe { crate::aarch64::paging::translate(aspace.root, VirtAddr::new(va)) }
}

fn fill(p: PhysAddr, byte: u8) {
    // SAFETY: a frame the test allocated, through the direct map.
    unsafe { core::ptr::write_bytes(p.kernel_mut_ptr::<u8>(), byte, 4096) };
}

fn first_byte(p: PhysAddr) -> u8 {
    // SAFETY: as `fill`.
    unsafe { *p.kernel_ptr::<u8>() }
}

/// One full scan.
pub(crate) fn scan() {
    let before = ksm::stats().full_scans;
    // More steps than the few spaces of a test have pages, whatever `pages_to_scan` is.
    for _ in 0..64 {
        ksm::ksmd_scan(&|| 0);
        if ksm::stats().full_scans != before {
            return;
        }
    }
}

/// Full scans until `done` holds (at most `passes`).
pub(crate) fn scan_until(passes: usize, done: impl Fn() -> bool) -> bool {
    for _ in 0..passes {
        if done() {
            return true;
        }
        scan();
    }
    done()
}

/// Run `body`, and leave no KSM state behind: unmerge everything, then stop.
pub(crate) fn with_ksm(body: impl FnOnce() -> Check) -> TestResult {
    let result = body();
    let _ = ksm::set_run(KSM_RUN_UNMERGE);
    let _ = ksm::set_run(KSM_RUN_STOP);
    result.err().unwrap_or(TestResult::Pass)
}

/// An address space that has at `base` a page full of each of `bytes`, which KSM may merge.
pub(crate) fn space_with(base: u64, bytes: &[u8]) -> Result<Arc<AddressSpace>, TestResult> {
    // SAFETY: paging and the frame allocator are up in kernel tests.
    let aspace = unsafe { AddressSpace::new_for_user() }
        .map_err(|_| TestResult::Skip("AddressSpace::new_for_user not available"))?;
    let aspace = Arc::new(aspace);
    let mut frames = Vec::new();
    for &byte in bytes {
        let frame = crate::frame::alloc_user_frame()
            .map_err(|_| TestResult::Skip("frame allocator drained"))?
            .start_address();
        fill(frame, byte);
        frames.push(frame);
    }
    aspace
        .map_region(Region {
            base: VirtAddr::new(base),
            len: frames.len() as u64 * PAGE,
            perms: RegionPerms::READ | RegionPerms::WRITE | RegionPerms::ANON_MERGEABLE,
            phys: frames.into(),
        })
        .map_err(|_| TestResult::Fail("map_region"))?;
    // SAFETY: the test owns this address space.
    unsafe { aspace.materialize() }.map_err(|_| TestResult::Fail("materialize"))?;
    ksm::madvise(&aspace, base, bytes.len() as u64 * PAGE, true)
        .map_err(|_| TestResult::Fail("MADV_MERGEABLE failed"))?;
    Ok(aspace)
}

/// A fork of `parent` that touches nothing, known to its family and to ksmd as that of a
/// program is.
pub(crate) fn fork_untouched(parent: &Arc<AddressSpace>) -> Result<Arc<AddressSpace>, TestResult> {
    // SAFETY: the parent is a live, inactive address space.
    let child = unsafe { parent.clone_for_fork() }.map_err(|_| TestResult::Fail("fork"))?;
    let child = Arc::new(child);
    AddressSpace::join_fork_family(parent, &child);
    ksm::fork(parent, &child);
    Ok(child)
}

/// Scan until the pages of `places` are one, and return its frame.
pub(crate) fn merge(places: &[(&AddressSpace, u64)]) -> Result<PhysAddr, TestResult> {
    let frame = |&(space, va): &(&AddressSpace, u64)| mapped(space, va);
    let merged = || {
        let first = places.first().and_then(frame);
        first.is_some_and(crate::ksm::is_merged) && places.iter().all(|at| frame(at) == first)
    };
    check(
        scan_until(6, merged),
        "pages with the same contents were not merged",
    )?;
    (places.first().and_then(frame)).ok_or(TestResult::Fail("no page"))
}

/// The two steps of a write fault at `va`, and the frame it leaves there.
fn write_fault(aspace: &AddressSpace, va: u64) -> Result<PhysAddr, TestResult> {
    // SAFETY: live root and direct map; the #PF handler's two steps.
    let done = unsafe {
        aspace.cow_split_on_write(VirtAddr::new(va)).is_ok()
            && aspace.remap_page(VirtAddr::new(va)).is_ok()
    };
    check(done, "COW split of the KSM page failed")?;
    mapped(aspace, va).ok_or(TestResult::Fail("written page unmapped"))
}

/// Merge, write, unmerge.
fn smoke_ksm_merge_cow_unmerge() -> TestResult {
    with_ksm(|| {
        let aspace = space_with(BASE, &[0x5a, 0x5a, 0x33])?;
        let (a, b, c) = (BASE, BASE + PAGE, BASE + 2 * PAGE);
        let kpage = merge(&[(&*aspace, a), (&*aspace, b)])?;
        check(
            mapped(&aspace, c) != Some(kpage),
            "a different page was merged",
        )?;
        let st = ksm::stats();
        check(
            st.pages_shared == 1 && st.pages_sharing == 1,
            "pages_shared/pages_sharing are not 1/1 after the merge",
        )?;
        let mm = ksm::mm_stat(aspace.identity());
        check(
            mm.merging_pages == 2 && mm.mergeable && mm.rmap_items >= 2,
            "ksm_stat does not show two merging pages",
        )?;
        check(
            crate::frame::cow::count(kpage) == 2,
            "somebody beside the two mappings has a reference",
        )?;
        // A write fault on b: the COW split gives b a private copy.
        let copies = events(VmEvent::CowKsm);
        let copy = write_fault(&aspace, b)?;
        check(
            copy != kpage && first_byte(copy) == 0x5a,
            "write did not break the sharing with a copy",
        )?;
        check(
            events(VmEvent::CowKsm) == copies + 1,
            "a copy of a KSM page does not count in cow_ksm",
        )?;
        fill(copy, 0x77);
        check(
            first_byte(kpage) == 0x5a && mapped(&aspace, a) == Some(kpage),
            "write through the copy reached the KSM page",
        )?;
        // The next scan notices b left the KSM page.
        check(
            scan_until(2, || ksm::stats().pages_sharing == 0),
            "pages_sharing did not drop after the COW break",
        )?;
        // MADV_UNMERGEABLE unshares a; the scan after drops the node.
        check(
            ksm::madvise(&aspace, BASE, 3 * PAGE, false).is_ok(),
            "MADV_UNMERGEABLE failed",
        )?;
        let own = mapped(&aspace, a).ok_or(TestResult::Fail("unshared page unmapped"))?;
        check(
            own != kpage && first_byte(own) == 0x5a,
            "MADV_UNMERGEABLE did not give a private copy",
        )?;
        check(
            scan_until(2, || ksm::stats().pages_shared == 0),
            "the node outlived the page",
        )?;
        check(
            !aspace.ksm_any_mergeable(),
            "VM_MERGEABLE still set after MADV_UNMERGEABLE",
        )?;
        check(
            ksm::mm_stat(aspace.identity()).rmap_items == 0,
            "pages of an address space without mergeable ones are tracked",
        )
    })
}
kernel_test_in!("memory/ksm", smoke_ksm_merge_cow_unmerge);

/// The last mapping of a KSM page writes to a copy, and the page is gone at once, before
/// ksmd comes by.
fn smoke_ksm_page_goes_with_its_last_mapping() -> TestResult {
    with_ksm(|| {
        let one = space_with(BASE, &[0x5b])?;
        let other = space_with(BASE + 16 * PAGE, &[0x5b])?;
        let kpage = merge(&[(&*one, BASE), (&*other, BASE + 16 * PAGE)])?;
        drop(other);
        check(
            crate::frame::cow::count(kpage) == 1 && ksm::is_merged(kpage),
            "the page has more than the mapping that is left",
        )?;
        let regions = one.regions_metadata_snapshot();
        let in_smaps: u64 = (regions.iter())
            .map(|region| one.mem_size_stats(region).ksm)
            .sum();
        check(in_smaps == PAGE, "KSM: in smaps is not one page")?;
        let copies = events(VmEvent::CowKsm);
        let copy = write_fault(&one, BASE)?;
        check(
            copy != kpage && first_byte(copy) == 0x5b,
            "a KSM page was written in place",
        )?;
        check(events(VmEvent::CowKsm) == copies + 1, "cow_ksm")?;
        check(
            crate::rmap::owner_count(kpage) == 0 && !ksm::is_merged(kpage),
            "the page stayed without a mapping",
        )?;
        scan();
        let st = ksm::stats();
        check(
            st.pages_shared == 0 && st.pages_sharing == 0,
            "a page that is gone counts as shared",
        )
    })
}
kernel_test_in!("memory/ksm", smoke_ksm_page_goes_with_its_last_mapping);

/// A page is merged once its contents have held still for a whole scan, also with a KSM
/// page that is there already.
fn smoke_ksm_merges_what_holds_still() -> TestResult {
    with_ksm(|| {
        let pair = space_with(BASE, &[0x5c, 0x5c])?;
        let kpage = merge(&[(&*pair, BASE), (&*pair, BASE + PAGE)])?;
        let third = space_with(BASE + 16 * PAGE, &[0x5c])?;
        scan();
        check(
            mapped(&third, BASE + 16 * PAGE) != Some(kpage),
            "a page was merged at first sight",
        )?;
        scan();
        check(
            mapped(&third, BASE + 16 * PAGE) == Some(kpage),
            "a page that held still was not merged",
        )?;
        check(ksm::stats().pages_sharing == 2, "pages_sharing")
    })
}
kernel_test_in!("memory/ksm", smoke_ksm_merges_what_holds_still);

/// With `max_page_sharing` 2 four pages need two KSM pages, which are one chain.
fn smoke_ksm_full_page_starts_a_chain() -> TestResult {
    let max = ksm::max_page_sharing();
    let result = with_ksm(|| {
        check(ksm::set_max_page_sharing(2).is_ok(), "max_page_sharing")?;
        let space = space_with(BASE, &[0x5d; 4])?;
        let four = || ksm::stats().pages_shared == 2 && ksm::stats().pages_sharing == 2;
        check(scan_until(8, four), "four pages are not two KSM pages")?;
        let st = ksm::stats();
        check(
            st.stable_node_chains == 1 && st.stable_node_dups == 2,
            "stable_node_chains and stable_node_dups are not 1 and 2",
        )?;
        check(
            ksm::set_max_page_sharing(3) == Err(ksm::KsmError::Busy)
                && ksm::set_merge_across_nodes(0) == Err(ksm::KsmError::Busy),
            "the trees changed while pages are shared",
        )?;
        // Three of the four pages change: one KSM page is gone, and so is the chain.
        for index in 0..4 {
            if mapped(&space, BASE + index * PAGE) != mapped(&space, BASE) || index == 1 {
                fill(
                    write_fault(&space, BASE + index * PAGE)?,
                    0x60 + index as u8,
                );
            }
        }
        check(
            scan_until(3, || ksm::stats().stable_node_chains == 0),
            "a chain of one page",
        )
    });
    let restored = ksm::set_max_page_sharing(max).is_ok();
    match result {
        TestResult::Pass if !restored => TestResult::Fail("max_page_sharing stays refused"),
        result => result,
    }
}
kernel_test_in!("memory/ksm", smoke_ksm_full_page_starts_a_chain);

/// `use_zero_pages`: empty pages share one that is no KSM page and is not tracked, and
/// `ksm_zero_pages` counts its mappings as they are.
fn smoke_ksm_empty_pages_share_the_zero_page() -> TestResult {
    let before = ksm::USE_ZERO_PAGES.swap(true, Ordering::Relaxed);
    let result = with_ksm(|| {
        let zero = ksm::stats().ksm_zero_pages;
        let space = space_with(BASE, &[0, 0])?;
        let both = || ksm::stats().ksm_zero_pages == zero + 2;
        check(scan_until(4, both), "ksm_zero_pages is not 2")?;
        let page = mapped(&space, BASE).ok_or(TestResult::Fail("no page"))?;
        check(
            mapped(&space, BASE + PAGE) == Some(page) && !ksm::is_merged(page),
            "two empty pages do not share the zero page",
        )?;
        scan();
        let st = ksm::mm_stat(space.identity());
        check(
            st.zero_pages == 2 && st.rmap_items == 0 && st.merging_pages == 0,
            "ksm_stat of a mapping of zero pages",
        )?;
        check(st.process_profit == 2 * PAGE as i64, "ksm_process_profit")?;
        let own = write_fault(&space, BASE)?;
        check(own != page, "a write reached the zero page")?;
        check(
            ksm::stats().ksm_zero_pages == zero + 1
                && ksm::mm_stat(space.identity()).zero_pages == 1,
            "a written page counts in ksm_zero_pages until ksmd comes by",
        )
    });
    ksm::USE_ZERO_PAGES.store(before, Ordering::Relaxed);
    result
}
kernel_test_in!("memory/ksm", smoke_ksm_empty_pages_share_the_zero_page);

/// Pages that a fork child has not touched are merged too, but nothing maps them for it. They
/// count all the same, and the first access finds the merged page.
fn smoke_ksm_untouched_pages_of_a_fork_child() -> TestResult {
    const MERGED: u64 = BASE + PAGE;
    const OTHER: u64 = BASE + 16 * PAGE;
    let before = ksm::USE_ZERO_PAGES.swap(true, Ordering::Relaxed);
    let result = with_ksm(|| {
        let zero = ksm::stats().ksm_zero_pages;
        let parent = space_with(BASE, &[0, 0x64])?;
        let other = space_with(OTHER, &[0x64])?;
        let child = fork_untouched(&parent)?;
        let has = |va| child.page_backing(VirtAddr::new(va)).map(|(_, phys)| phys);
        let merged = || {
            let page = mapped(&other, OTHER);
            page.is_some_and(ksm::is_merged)
                && mapped(&parent, MERGED) == page
                && has(MERGED) == page
                && ksm::stats().ksm_zero_pages == zero + 2
        };
        check(scan_until(6, merged), "the pages of the child stayed apart")?;
        check(
            has(MERGED).map(crate::frame::cow::count) == Some(3),
            "three mappings have not three references",
        )?;
        check(
            ksm::mm_stat(child.identity()).zero_pages == 1,
            "ksm_stat leaves out a page that has no leaf",
        )?;
        for va in [BASE, MERGED] {
            let at = VirtAddr::new(va);
            let page = has(va).ok_or(TestResult::Fail("no page"))?;
            check(
                mapped(&child, va).is_none() && !crate::rmap::contains_owner(page, child.root, at),
                "ksmd mapped a page that nobody asked for",
            )?;
            // SAFETY: the test's live root; the ordinary fault path.
            unsafe { child.demand_alloc_page(at) }.map_err(|_| TestResult::Fail("a fault"))?;
            check(
                mapped(&child, va) == Some(page)
                    && crate::rmap::contains_owner(page, child.root, at),
                "the first access did not map the merged page",
            )?;
        }
        check(
            ksm::stats().ksm_zero_pages == zero + 2,
            "a page counts twice once it is mapped",
        )
    });
    ksm::USE_ZERO_PAGES.store(before, Ordering::Relaxed);
    result
}
kernel_test_in!("memory/ksm", smoke_ksm_untouched_pages_of_a_fork_child);

/// An address space that comes while a scan is on its way has its turn in the next one.
fn smoke_ksm_new_space_waits_for_the_next_scan() -> TestResult {
    let pages = ksm::pages_to_scan();
    let result = with_ksm(|| {
        let _first = space_with(BASE, &[0x5e, 0x5f, 0x60])?;
        check(ksm::set_pages_to_scan(1).is_ok(), "pages_to_scan")?;
        let scans = ksm::stats().full_scans;
        ksm::ksmd_scan(&|| 0);
        let second = space_with(BASE, &[0x61])?;
        let tracked = || ksm::mm_stat(second.identity()).rmap_items;
        while ksm::stats().full_scans == scans {
            check(tracked() == 0, "the scan under way took a new space")?;
            ksm::ksmd_scan(&|| 0);
        }
        check(tracked() == 0, "the scan under way took a new space")?;
        scan();
        check(tracked() == 1, "the next scan did not take it")
    });
    let _ = ksm::set_pages_to_scan(pages);
    result
}
kernel_test_in!("memory/ksm", smoke_ksm_new_space_waits_for_the_next_scan);

/// A KSM page with one mapping can move. ksmd finds it at its new place and merges others
/// into it, but not while somebody is at work on it.
fn smoke_ksm_page_that_moves_keeps_its_node() -> TestResult {
    with_ksm(|| {
        let one = space_with(BASE, &[0x62])?;
        let other = space_with(BASE + 16 * PAGE, &[0x62])?;
        let kpage = merge(&[(&*one, BASE), (&*other, BASE + 16 * PAGE)])?;
        drop(other);
        // SAFETY: the test's live address space; the direct map is up.
        let moved = unsafe { one.relocate_page(VirtAddr::new(BASE)) }
            .map_err(|_| TestResult::Fail("a KSM page with one mapping does not move"))?;
        check(moved != kpage, "it did not move")?;
        check(
            ksm::is_merged(moved) && mapped(&one, BASE) == Some(moved),
            "it is no KSM page at its new place",
        )?;
        let third = space_with(BASE + 32 * PAGE, &[0x62])?;
        scan();
        let lock = crate::ksm_pages::try_lock(moved);
        check(lock.is_some(), "somebody has the page locked")?;
        check(
            crate::ksm_pages::try_lock(moved).is_none(),
            "two have the page locked",
        )?;
        scan();
        check(
            mapped(&third, BASE + 32 * PAGE) != Some(moved),
            "ksmd took a locked page",
        )?;
        drop(lock);
        scan();
        check(
            mapped(&third, BASE + 32 * PAGE) == Some(moved),
            "ksmd does not find a page that moved",
        )?;
        check(first_byte(moved) == 0x62, "the contents changed")
    })
}
kernel_test_in!("memory/ksm", smoke_ksm_page_that_moves_keeps_its_node);
