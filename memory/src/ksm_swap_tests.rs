// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Pages that KSM merged go to swap for all who have them, and come back as pages of those
//! who had them before the merge.

use alloc::sync::Arc;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::{AddressSpace, LateUser, SharedSwapOut};
use crate::frame::cow;
use crate::ksm;
use crate::ksm_tests::{
    check, fork_untouched, merge, scan, scan_until, space_with, with_ksm, Check,
};
use crate::paging::flags_at;
use crate::reclaim::AnonScan;
use crate::swap::{swap_entry_at, SwapPte};
use crate::vmstat::{events, VmEvent};
use crate::{MemSizeStats, PhysAddr, VirtAddr, ZramBackend};

const PAGE: u64 = 0x1000;
/// Places that have nothing to do with each other.
const ONE: u64 = 0x0000_0080_3500_0000;
const OTHER: u64 = 0x0000_0080_3510_0000;
const THIRD: u64 = 0x0000_0080_3520_0000;

/// Run `body` with an empty swap area, which has to be empty again after it.
fn run(body: impl FnOnce() -> Check) -> TestResult {
    if crate::swap_stats().resident != 0 {
        return TestResult::Skip("another swap lifecycle is active");
    }
    crate::install_swap_backend(ZramBackend::new());
    match with_ksm(body) {
        TestResult::Pass if crate::swap_stats().resident != 0 => {
            TestResult::Fail("the test leaked swap slots")
        }
        result => result,
    }
}

fn frame(space: &AddressSpace, at: u64) -> PhysAddr {
    space
        .page_backing(VirtAddr::new(at))
        .map_or(PhysAddr::new(0), |(_, phys)| phys)
}

fn entry(space: &AddressSpace, at: u64) -> Option<SwapPte> {
    swap_entry_at(space.root, VirtAddr::new(at))
}

/// Whether the page at `at` is full of `byte`, which faults it in.
fn reads(space: &AddressSpace, at: u64, byte: u8) -> bool {
    let at = VirtAddr::new(at);
    let mut got = [0u8; 16];
    if space.copy_user_bytes_nofault(at, &mut got) != got.len() {
        // SAFETY: the fixture's live root; the ordinary fault path.
        if unsafe { space.demand_alloc_page(at) }.is_err() {
            return false;
        }
        if space.copy_user_bytes_nofault(at, &mut got) != got.len() {
            return false;
        }
    }
    got == [byte; 16]
}

/// Swap out the page in `phys`, which only `spaces` have, as a pass of reclaim does.
fn swap_out(spaces: &[&Arc<AddressSpace>], phys: PhysAddr) -> bool {
    for space in spaces {
        space.scheduler_attach_user_task();
    }
    let mut pass = SharedSwapOut {
        spaces: (spaces.iter())
            .map(|space| (space.root.as_u64(), LateUser::of(space)))
            .collect(),
        ..SharedSwapOut::new()
    };
    let scan = AnonScan {
        used: true,
        ..AnonScan::ALL
    };
    let gone = pass.swap_out_page(phys, None, &scan, &mut scan.tally());
    drop(pass);
    for space in spaces {
        space.scheduler_detach_user_task();
    }
    gone
}

/// A fork of `parent` that has touched its pages.
fn fork(parent: &AddressSpace) -> Result<Arc<AddressSpace>, TestResult> {
    // SAFETY: the parent is a live, inactive address space.
    let child = unsafe { parent.clone_for_fork() }.map_err(|_| TestResult::Fail("fork"))?;
    // SAFETY: nobody else has the child yet.
    unsafe { child.materialize() }.map_err(|_| TestResult::Fail("materialize"))?;
    Ok(Arc::new(child))
}

/// One slot serves both, the frame is free at once, and each reads back what it had. They
/// have nothing to do with each other, so each has a page of its own then, and ksmd merges
/// them again.
fn smoke_ksm_page_is_swapped_out_for_all() -> TestResult {
    run(|| {
        let one = space_with(ONE, &[0x71])?;
        let other = space_with(OTHER, &[0x71])?;
        let phys = merge(&[(&*one, ONE), (&*other, OTHER)])?;
        check(swap_out(&[&one, &other], phys), "a merged page stayed")?;
        check(
            entry(&one, ONE).is_some() && entry(&one, ONE) == entry(&other, OTHER),
            "the owners have not one swap entry",
        )?;
        check(crate::swap_stats().resident == 1, "not one slot for both")?;
        let share: u64 = (one.regions_metadata_snapshot().iter())
            .map(|region| one.mem_size_stats(region).swap_pss)
            .sum();
        check(
            share == (PAGE << MemSizeStats::PSS_SHIFT) / 2,
            "SwapPss is not half the page",
        )?;
        check(
            crate::rmap::owner_count(phys) == 0 && !ksm::is_merged(phys),
            "the frame is still a merged page",
        )?;
        scan();
        let stats = ksm::stats();
        check(
            stats.pages_shared == 0 && stats.pages_sharing == 0,
            "a page in swap counts as shared",
        )?;
        let copies = events(VmEvent::KsmSwpinCopy);
        check(reads(&one, ONE, 0x71), "what the first had")?;
        check(
            events(VmEvent::KsmSwpinCopy) == copies,
            "the first who reads it back copied it",
        )?;
        check(reads(&other, OTHER, 0x71), "what the second had")?;
        check(
            events(VmEvent::KsmSwpinCopy) == copies + 1,
            "ksm_swpin_copy does not count the copy",
        )?;
        check(
            frame(&one, ONE) != frame(&other, OTHER),
            "two areas share a page that is not merged",
        )?;
        merge(&[(&*one, ONE), (&*other, OTHER)]).map(|_| ())
    })
}
kernel_test_in!("memory/ksm", smoke_ksm_page_is_swapped_out_for_all);

/// Of a merged page in swap a parent and its child share one page again, and somebody else
/// has another.
fn smoke_ksm_page_comes_back_to_its_family() -> TestResult {
    run(|| {
        let parent = space_with(ONE, &[0x72])?;
        let other = space_with(OTHER, &[0x72])?;
        let phys = merge(&[(&*parent, ONE), (&*other, OTHER)])?;
        let child = fork(&parent)?;
        ksm::fork(&parent, &child);
        check(cow::count(phys) == 3, "the child does not share the page")?;
        check(
            swap_out(&[&parent, &other, &child], phys),
            "a merged page of three stayed",
        )?;
        let copies = events(VmEvent::KsmSwpinCopy);
        check(reads(&child, ONE, 0x72), "what the child had")?;
        check(reads(&other, OTHER, 0x72), "what the other had")?;
        check(reads(&parent, ONE, 0x72), "what the parent had")?;
        check(
            frame(&parent, ONE) == frame(&child, ONE),
            "parent and child read a page each",
        )?;
        check(
            frame(&other, OTHER) != frame(&child, ONE),
            "the other shares the page of the family",
        )?;
        check(
            events(VmEvent::KsmSwpinCopy) == copies + 1,
            "ksm_swpin_copy is not 1",
        )
    })
}
kernel_test_in!("memory/ksm", smoke_ksm_page_comes_back_to_its_family);

/// Children that have not touched a merged page have it in swap too, each at the address of
/// its own family. One that somebody has whom nobody knows stays for all.
fn smoke_ksm_page_that_children_never_touched() -> TestResult {
    run(|| {
        let one = space_with(ONE, &[0x7a])?;
        let other = space_with(OTHER, &[0x7a])?;
        let phys = merge(&[(&*one, ONE), (&*other, OTHER)])?;
        let (child, cousin) = (fork_untouched(&one)?, fork_untouched(&other)?);
        let all = [
            (&one, ONE),
            (&child, ONE),
            (&other, OTHER),
            (&cousin, OTHER),
        ];
        check(
            cow::count(phys) == 4 && crate::rmap::owner_count(phys) == 2,
            "two mappings and two children have not four references and two owners",
        )?;
        // SAFETY: a live, inactive address space.
        let stray = unsafe { one.clone_for_fork() }.map_err(|_| TestResult::Fail("fork"))?;
        let spaces = all.map(|(space, _)| space);
        check(!swap_out(&spaces, phys), "swapped out behind a holder")?;
        for (space, at) in all {
            check(frame(space, at) == phys, "one of them lost the page")?;
        }
        drop(stray);
        check(swap_out(&spaces, phys), "the page stayed for the children")?;
        let slot = entry(&one, ONE);
        for (space, at) in all {
            check(
                slot.is_some() && entry(space, at) == slot,
                "one of them has not the swap entry",
            )?;
        }
        check(crate::swap_stats().resident == 1, "not one slot for all")?;
        for (space, at) in all {
            check(reads(space, at, 0x7a), "the contents")?;
        }
        check(
            frame(&one, ONE) == frame(&child, ONE) && frame(&one, ONE) != frame(&other, OTHER),
            "not a page for the family that came first, and others for the other",
        )
    })
}
kernel_test_in!("memory/ksm", smoke_ksm_page_that_children_never_touched);

/// A merged page that two families have, and that nobody maps, goes too: ksmd knows where it
/// was, also in a parent that has ended.
fn smoke_ksm_page_that_nobody_maps() -> TestResult {
    run(|| {
        let one = space_with(ONE, &[0x7b])?;
        let other = space_with(OTHER, &[0x7b])?;
        let phys = merge(&[(&*one, ONE), (&*other, OTHER)])?;
        let (child, cousin) = (fork_untouched(&one)?, fork_untouched(&other)?);
        drop((one, other));
        // What ksmd knows of them does not go when another one comes to it.
        let _third = space_with(THIRD, &[0x7c])?;
        check(
            cow::count(phys) == 2 && crate::rmap::owner_count(phys) == 0,
            "somebody maps the page, or a child has it not",
        )?;
        let (places, seen) = ksm::places_of(phys, usize::MAX);
        check(
            places.len() == 2 && seen == 2,
            "ksmd does not know the two places",
        )?;
        let (places, seen) = ksm::places_of(phys, 1);
        check(places.len() == 1 && seen == 1, "went on too far")?;
        for space in [&child, &cousin] {
            space.scheduler_attach_user_task();
        }
        let scan = AnonScan {
            used: true,
            ..AnonScan::ALL
        };
        let gone = SharedSwapOut::new().swap_out_unlisted(&child, 1, scan);
        for space in [&child, &cousin] {
            space.scheduler_detach_user_task();
        }
        check(gone == 1, "one child did not lead to the other")?;
        check(
            entry(&child, ONE).is_some() && entry(&child, ONE) == entry(&cousin, OTHER),
            "the children have not one swap entry",
        )?;
        check(reads(&child, ONE, 0x7b), "what the one child had")?;
        check(reads(&cousin, OTHER, 0x7b), "what the other child had")
    })
}
kernel_test_in!("memory/ksm", smoke_ksm_page_that_nobody_maps);

/// A KSM page with one mapping left goes too, by the same way.
fn smoke_ksm_page_of_one_is_swapped_out() -> TestResult {
    run(|| {
        let one = space_with(ONE, &[0x73])?;
        let other = space_with(OTHER, &[0x73])?;
        let phys = merge(&[(&*one, ONE), (&*other, OTHER)])?;
        drop(other);
        check(cow::count(phys) == 1, "more than one mapping is left")?;
        one.scheduler_attach_user_task();
        let mut pass = SharedSwapOut {
            spaces: [(one.root.as_u64(), LateUser::of(&one))].into(),
            ..SharedSwapOut::new()
        };
        let scan = AnonScan {
            used: true,
            ..AnonScan::ALL
        };
        let gone = pass.swap_out_of(&one, 1, scan);
        drop(pass);
        one.scheduler_detach_user_task();
        check(gone == 1, "a pass does not find the page")?;
        check(entry(&one, ONE).is_some(), "no swap entry")?;
        let copies = events(VmEvent::KsmSwpinCopy);
        check(reads(&one, ONE, 0x73), "what it had")?;
        check(
            events(VmEvent::KsmSwpinCopy) == copies && !ksm::is_merged(frame(&one, ONE)),
            "it did not come back as an ordinary page",
        )
    })
}
kernel_test_in!("memory/ksm", smoke_ksm_page_of_one_is_swapped_out);

fn scan_on_the_way_out() {
    scan();
    let third = LATECOMER.lock().clone();
    if let Some(third) = third {
        *SEEN.lock() = frame(&third, THIRD);
    }
}

static LATECOMER: IrqSafeSpinLock<Option<Arc<AddressSpace>>> = IrqSafeSpinLock::new(None);
/// The frame that the latecomer had after a scan while the page was on its way out.
static SEEN: IrqSafeSpinLock<PhysAddr> = IrqSafeSpinLock::new(PhysAddr::new(0));

/// ksmd merges nothing into a page on its way out, which goes, and looks for another one
/// afterwards.
fn smoke_ksmd_leaves_a_page_on_its_way_out() -> TestResult {
    run(|| {
        let one = space_with(ONE, &[0x74])?;
        let other = space_with(OTHER, &[0x74])?;
        let phys = merge(&[(&*one, ONE), (&*other, OTHER)])?;
        let third = space_with(THIRD, &[0x74])?;
        // From here on the next scan would merge it.
        scan();
        let own = frame(&third, THIRD);
        *LATECOMER.lock() = Some(third.clone());
        crate::swap::__test_after_swap_commit(Some(scan_on_the_way_out));
        let gone = swap_out(&[&one, &other], phys);
        crate::swap::__test_after_swap_commit(None);
        let latecomer = LATECOMER.lock().take();
        drop(latecomer);
        check(gone, "the scan kept the page in memory")?;
        check(
            *SEEN.lock() == own && frame(&third, THIRD) == own,
            "ksmd merged a page into one on its way out",
        )?;
        check(crate::rmap::owner_count(phys) == 0, "the page has an owner")?;
        check(reads(&one, ONE, 0x74), "what the first had")?;
        check(reads(&other, OTHER, 0x74), "what the second had")?;
        check(reads(&third, THIRD, 0x74), "what the latecomer had")?;
        merge(&[(&*one, ONE), (&*other, OTHER), (&*third, THIRD)]).map(|_| ())
    })
}
kernel_test_in!("memory/ksm", smoke_ksmd_leaves_a_page_on_its_way_out);

/// What [`merged_in_the_cache`] makes.
struct Family {
    parent: Arc<AddressSpace>,
    child: Arc<AddressSpace>,
    other: Arc<AddressSpace>,
    phys: PhysAddr,
}

/// A page full of `byte` that the parent has read back from swap, and that was merged with one
/// of somebody else then. The child has the entry for its slot still.
fn merged_in_the_cache(byte: u8) -> Result<Family, TestResult> {
    // ksmd comes to this one first, so the page of the parent is the one that stays.
    let other = space_with(OTHER, &[byte])?;
    let parent = space_with(ONE, &[byte])?;
    let child = fork(&parent)?;
    check(
        swap_out(&[&parent, &child], frame(&parent, ONE)),
        "a page that a fork shares stayed",
    )?;
    check(reads(&parent, ONE, byte), "what the parent had")?;
    let read_back = frame(&parent, ONE);
    let phys = merge(&[(&*parent, ONE), (&*other, OTHER)])?;
    check(
        phys == read_back,
        "the page that was read back is not the one",
    )?;
    check(
        crate::swap_cache::is_cached(phys) && entry(&child, ONE).is_some(),
        "a page that is merged left the swap cache",
    )?;
    Ok(Family {
        parent,
        child,
        other,
        phys,
    })
}

/// The child finds the page at `phys` by its entry, and has it without a copy.
fn child_finds(child: &AddressSpace, phys: PhysAddr, byte: u8) -> Check {
    let copies = events(VmEvent::KsmSwpinCopy);
    check(reads(child, ONE, byte), "what the child had")?;
    check(
        frame(child, ONE) == phys,
        "the child did not find the merged page",
    )?;
    check(
        events(VmEvent::KsmSwpinCopy) == copies,
        "a page that is merged still was copied",
    )
}

/// A page that is merged while the swap cache has it stays there. Who still has the entry
/// for its slot finds the merged page and maps it.
fn smoke_ksm_page_stays_in_the_swap_cache() -> TestResult {
    run(|| {
        let family = merged_in_the_cache(0x75)?;
        child_finds(&family.child, family.phys, 0x75)
    })
}
kernel_test_in!("memory/ksm", smoke_ksm_page_stays_in_the_swap_cache);

/// A merged page that moves takes its slot along, and is the merged page at its new place.
fn smoke_ksm_page_moves_with_its_slot() -> TestResult {
    run(|| {
        let Family {
            parent,
            child,
            other,
            phys,
        } = merged_in_the_cache(0x78)?;
        drop(other);
        // SAFETY: the fixture's live root.
        let to = unsafe { parent.relocate_page(VirtAddr::new(ONE)) }
            .map_err(|_| TestResult::Fail("a merged page of one mapping does not move"))?;
        check(to != phys, "it did not move")?;
        check(
            ksm::is_merged(to) && crate::swap_cache::is_cached(to),
            "it is not a merged page of the swap cache at its new place",
        )?;
        check(
            !ksm::is_merged(phys) && cow::count(phys) == 0,
            "the old frame is still in use",
        )?;
        child_finds(&child, to, 0x78)
    })
}
kernel_test_in!("memory/ksm", smoke_ksm_page_moves_with_its_slot);

/// A merged page that nobody but the swap cache has moves too. The only one who has an entry
/// for its slot cannot write to it all the same, since ksmd may map it elsewhere: a store is
/// made to a copy.
fn smoke_ksm_page_of_the_swap_cache_stays_read_only() -> TestResult {
    run(|| {
        let Family {
            parent,
            child,
            other,
            phys,
        } = merged_in_the_cache(0x79)?;
        drop(other);
        drop(parent);
        check(cow::count(phys) == 1, "somebody has the page still")?;
        let to = crate::migrate::migrate_frame(phys)
            .map_err(|_| TestResult::Fail("a page of the swap cache does not move"))?;
        check(
            ksm::is_merged(to) && crate::swap_cache::is_cached(to),
            "it is not a merged page of the swap cache at its new place",
        )?;
        child_finds(&child, to, 0x79)?;
        let at = VirtAddr::new(ONE);
        let writable = || {
            // SAFETY: the fixture's live root.
            unsafe { flags_at(child.root, at) }.is_some_and(|flags| flags.may_write())
        };
        check(!writable(), "a merged page can be written to")?;
        // SAFETY: the fixture's live root; the two steps of a write fault.
        unsafe {
            child
                .cow_split_on_write(at)
                .and_then(|()| child.remap_page(at))
        }
        .map_err(|_| TestResult::Fail("a store is refused"))?;
        check(
            writable() && frame(&child, ONE) != to,
            "a store is made to the merged page",
        )?;
        check(reads(&child, ONE, 0x79), "what the child had after a store")
    })
}
kernel_test_in!(
    "memory/ksm",
    smoke_ksm_page_of_the_swap_cache_stays_read_only
);

/// swapoff reads back two pages of one address space that are in one slot.
fn smoke_ksm_swapoff_of_one_slot_twice() -> TestResult {
    run(|| {
        let one = space_with(ONE, &[0x76, 0x76, 0x77])?;
        let phys = merge(&[(&*one, ONE), (&*one, ONE + PAGE)])?;
        check(
            swap_out(&[&one], phys),
            "a page that is merged twice stayed",
        )?;
        check(
            entry(&one, ONE).is_some() && entry(&one, ONE) == entry(&one, ONE + PAGE),
            "two pages of one address space have not one slot",
        )?;
        let copies = events(VmEvent::KsmSwpinCopy);
        let mut cursor = 0;
        loop {
            match one.unuse_swap_area(0, &mut cursor) {
                Ok(true) => {}
                Ok(false) => break,
                Err(_) => return Err(TestResult::Fail("swapoff cannot read the slot")),
            }
        }
        check(
            entry(&one, ONE).is_none() && entry(&one, ONE + PAGE).is_none(),
            "a page stayed in the area",
        )?;
        check(
            frame(&one, ONE) != frame(&one, ONE + PAGE)
                && events(VmEvent::KsmSwpinCopy) == copies + 1,
            "two places share a page that is not merged",
        )?;
        for (index, byte) in [(0, 0x76), (1, 0x76), (2, 0x77)] {
            check(reads(&one, ONE + index * PAGE, byte), "the contents")?;
        }
        check(
            scan_until(6, || ksm::stats().pages_sharing == 1),
            "ksmd does not merge them again",
        )
    })
}
kernel_test_in!("memory/ksm", smoke_ksm_swapoff_of_one_slot_twice);
