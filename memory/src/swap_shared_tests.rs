// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Tests of [`super`]: a page that a fork shares leaves memory for all its
//! owners or for none, and each finds what it had.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::{swap_out_of_all, AddressSpace, Budget, SharedSwapOut, Spaces};
use crate::address_space::fork_family::__count_members;
use crate::address_space::late_put::__put_last_users_after;
use crate::address_space::{AddressSpaceError, MremapLimits, Region, RegionPerms, UserPagePin};
use crate::frame::cow;
use crate::leaf::{__set_accessed_for_test, missing_tables};
use crate::migrate::{migrate_shared_private_page, MigrateError};
use crate::paging::{flags_at, translate};
use crate::reclaim::{AnonScan, ReclaimCtx};
use crate::vmstat::{kind_of, PageKind};
use crate::{PhysAddr, VirtAddr, ZramBackend};

const PAGE: u64 = 0x1000;
type Check = Result<(), TestResult>;

fn check(ok: bool, why: &'static str) -> Check {
    ok.then_some(()).ok_or(TestResult::Fail(why))
}

/// Run `body` with an empty swap area, which has to be empty again after it.
fn run(body: impl FnOnce() -> Check) -> TestResult {
    if crate::swap_stats().resident != 0 {
        return TestResult::Skip("another swap lifecycle is active");
    }
    crate::install_swap_backend(ZramBackend::new());
    if let Err(result) = body() {
        return result;
    }
    if crate::swap_stats().resident != 0 {
        return TestResult::Fail("the test leaked swap slots");
    }
    TestResult::Pass
}

fn page(base: u64, index: u64) -> VirtAddr {
    VirtAddr::new(base + index * PAGE)
}

/// An address space with a private page for each of `patterns` at `base`.
fn mapped(base: u64, patterns: &[u8]) -> Result<AddressSpace, TestResult> {
    // SAFETY: paging and the frame allocator are live in the kernel suite.
    let parent = unsafe { AddressSpace::new_for_user() }
        .map_err(|_| TestResult::Skip("new_for_user unavailable"))?;
    let mut frames = Vec::new();
    for &pattern in patterns {
        let phys = crate::frame::alloc_user_frame()
            .map_err(|_| TestResult::Skip("frame allocator drained"))?
            .start_address();
        // SAFETY: a fresh frame of this test, through its kernel alias.
        unsafe { core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), pattern, PAGE as usize) };
        frames.push(phys);
    }
    parent
        .map_region(Region {
            base: VirtAddr::new(base),
            len: frames.len() as u64 * PAGE,
            perms: RegionPerms::READ | RegionPerms::WRITE,
            phys: frames.into(),
        })
        .map_err(|_| TestResult::Fail("fixture mapping"))?;
    // SAFETY: the inactive root is live and owns the region just mapped.
    unsafe { parent.materialize() }.map_err(|_| TestResult::Fail("materialize"))?;
    Ok(parent)
}

/// One that [`mapped`] makes, and a fork of it that has touched everything.
fn family(
    base: u64,
    patterns: &[u8],
) -> Result<(Arc<AddressSpace>, Arc<AddressSpace>), TestResult> {
    let parent = mapped(base, patterns)?;
    // SAFETY: the parent is a live, inactive address space.
    let child = unsafe { parent.clone_for_fork() }.map_err(|_| TestResult::Fail("fork"))?;
    // SAFETY: as above.
    unsafe { child.materialize() }.map_err(|_| TestResult::Fail("materialize the child"))?;
    Ok((Arc::new(parent), Arc::new(child)))
}

fn frame(space: &AddressSpace, at: VirtAddr) -> PhysAddr {
    space
        .page_backing(at)
        .map_or(PhysAddr::new(0), |(_, phys)| phys)
}

/// Whether the first byte of the page is `byte`, which faults it in.
fn reads(space: &AddressSpace, at: VirtAddr, byte: u8) -> bool {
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

/// Whether both have the page in `phys`, with a leaf.
fn both_have(both: [&AddressSpace; 2], at: VirtAddr, phys: PhysAddr) -> bool {
    both.iter()
        .all(|space| leaf(space, at) == Some(phys) && has(space, at, phys))
}

fn leaf(space: &AddressSpace, at: VirtAddr) -> Option<PhysAddr> {
    // SAFETY: the fixture's live root.
    unsafe { translate(space.root, at) }
}

/// Whether the page is there, in `phys`, and not on its way out.
fn has(space: &AddressSpace, at: VirtAddr, phys: PhysAddr) -> bool {
    frame(space, at) == phys && !space.is_page_swapping(at)
}

/// Swap out the page at `at` for parent and child, used or not if `used`.
fn swap_out(
    both: [&AddressSpace; 2],
    at: VirtAddr,
    used: bool,
) -> Result<bool, crate::swap::SwapError> {
    let scan = AnonScan {
        used,
        ..AnonScan::ALL
    };
    let phys = frame(both[0], at);
    swap_out_of_all(
        &both.map(|space| (space, at)),
        phys,
        &scan,
        &mut scan.tally(),
        &mut 0,
    )
}

/// How many of the pages in `frames` one pass frees for all who have them, `wanted` at the
/// most.
pub(super) fn take(frames: &[u64], wanted: usize, scan: AnonScan) -> usize {
    let budget = &mut Budget::of_pass(&ReclaimCtx::global(wanted));
    let spaces = &mut Spaces::default();
    SharedSwapOut { spaces, budget }.swap_out_frames(frames, wanted, scan)
}

/// One slot serves both, neither maps the frame any more, and both read back
/// what they had, and share it again.
fn smoke_swap_shared_page_leaves_every_owner() -> TestResult {
    const BASE: u64 = 0x0000_0080_3400_0000;
    run(|| {
        let (parent, child) = family(BASE, &[0x61, 0x62])?;
        let both = [&*parent, &*child];
        let at = page(BASE, 0);
        let phys = frame(&parent, at);
        check(both_have(both, at, phys), "the fork shares no page")?;
        check(swap_out(both, at, true) == Ok(true), "swap-out")?;
        check(crate::swap_stats().resident == 1, "not one slot for both")?;
        for space in both {
            check(space.is_page_swapping(at), "an owner kept the page")?;
            check(frame(space, at).raw() == 0, "an owner kept the frame")?;
        }
        check(crate::rmap::owner_count(phys) == 0, "an owner on record")?;
        check(reads(&child, at, 0x61), "the child's contents")?;
        check(crate::swap_stats().resident == 1, "the parent's slot went")?;
        check(reads(&parent, at, 0x61), "the parent's contents")?;
        check(
            both_have(both, at, frame(&parent, at)),
            "swap-in shares no page",
        )?;
        for space in both {
            // SAFETY: the fixture's live root.
            let flags = unsafe { flags_at(space.root, at) };
            check(
                flags.is_some_and(|flags| !flags.may_write()),
                "swap-in shared a writable frame",
            )?;
        }
        let other = page(BASE, 1);
        check(
            both_have(both, other, frame(&parent, other)),
            "the page beside it changed",
        )
    })
}
kernel_test_in!("memory/swap", smoke_swap_shared_page_leaves_every_owner);

/// A page that one owner has just used, or has locked, stays with all of them.
fn smoke_swap_shared_page_stays_for_all() -> TestResult {
    const BASE: u64 = 0x0000_0080_3410_0000;
    run(|| {
        let (parent, child) = family(BASE, &[0x63])?;
        let both = [&*parent, &*child];
        let at = page(BASE, 0);
        let phys = frame(&parent, at);
        // Whatever the mapping left.
        for space in both {
            space.shared_page_used(at);
        }
        // SAFETY: the fixture's live root.
        unsafe { __set_accessed_for_test(child.root, at) };
        check(swap_out(both, at, false) == Ok(false), "took a page in use")?;
        check(both_have(both, at, phys), "a page in use left an owner")?;

        child
            .mlock_range_onfault(at, PAGE)
            .map_err(|_| TestResult::Fail("mlock2"))?;
        check(swap_out(both, at, true) == Ok(false), "took a locked page")?;
        check(both_have(both, at, phys), "a locked page left an owner")?;
        check(reads(&parent, at, 0x63), "the parent's contents")?;
        check(reads(&child, at, 0x63), "the child's contents")
    })
}
kernel_test_in!("memory/swap", smoke_swap_shared_page_stays_for_all);

static RACE: IrqSafeSpinLock<Option<(Arc<AddressSpace>, u64)>> = IrqSafeSpinLock::new(None);
static HELD: IrqSafeSpinLock<Option<UserPagePin>> = IrqSafeSpinLock::new(None);
/// The write fault did not see that the page was on its way out.
static COPIED: AtomicBool = AtomicBool::new(false);

/// While the page is on its way out: a write fault that wants a copy of it, and
/// somebody who takes hold of it.
fn write_and_hold() {
    let target = RACE.lock().clone();
    if let Some((space, at)) = target {
        // SAFETY: the test's live root.
        let split = unsafe { space.cow_split_mode(VirtAddr::new(at), false) };
        COPIED.store(split != Err(AddressSpaceError::InSwap), Ordering::Relaxed);
        let held = space.get_user_page(VirtAddr::new(at));
        *HELD.lock() = held;
    }
}

/// Somebody who gets hold of the page after it was unmapped keeps it in memory
/// for all owners, and a write in between copies nothing.
fn smoke_swap_shared_page_held_on_the_way_out() -> TestResult {
    const BASE: u64 = 0x0000_0080_3420_0000;
    run(|| {
        let (parent, child) = family(BASE, &[0x64])?;
        let both = [&*parent, &*child];
        let at = page(BASE, 0);
        let phys = frame(&parent, at);
        *RACE.lock() = Some((child.clone(), at.as_u64()));
        crate::swap::__test_after_swap_commit(Some(write_and_hold));
        let done = swap_out(both, at, true);
        crate::swap::__test_after_swap_commit(None);
        *RACE.lock() = None;
        let held = HELD.lock().take();
        check(
            !COPIED.load(Ordering::Relaxed),
            "a write copied a page on its way out",
        )?;
        check(held.is_some(), "nobody got hold of the page")?;
        check(done == Ok(false), "a page somebody holds was swapped out")?;
        check(both_have(both, at, phys), "an owner lost the held page")?;
        check(crate::swap_stats().resident == 0, "the slot stayed")?;
        drop(held);
        check(swap_out(both, at, true) == Ok(true), "released, it stayed")?;
        check(reads(&parent, at, 0x64), "the parent's contents")?;
        check(reads(&child, at, 0x64), "the child's contents")
    })
}
kernel_test_in!("memory/swap", smoke_swap_shared_page_held_on_the_way_out);

/// What reclaim names by its frames goes for every owner, no more of it than it asked for,
/// and what one of them has used stays when only unused pages are to go.
fn smoke_swap_shared_pass_takes_unused_pages() -> TestResult {
    const BASE: u64 = 0x0000_0080_3430_0000;
    run(|| {
        let (parent, child) = family(BASE, &[0x65, 0x66, 0x67])?;
        let both = [&*parent, &*child];
        for index in 0..3 {
            for space in both {
                space.shared_page_used(page(BASE, index));
            }
        }
        // SAFETY: the fixture's live root.
        unsafe { __set_accessed_for_test(child.root, page(BASE, 0)) };
        for space in [&parent, &child] {
            crate::migrate::__resolve_for_test(space);
            space.scheduler_attach_user_task();
        }
        let found = [0, 1, 2].map(|index| frame(&parent, page(BASE, index)).raw());
        let pass = |wanted| take(&found, wanted, AnonScan::ALL);
        let taken = pass(1);
        let left = both.map(|space| frame(space, page(BASE, 0)).raw() == found[0]);
        let rest = pass(3);
        // Before the checks, which may return.
        parent.scheduler_detach_user_task();
        child.scheduler_detach_user_task();
        check(taken == 1, "not the one page that was asked for")?;
        check(left == [true; 2], "a page went that one of them has used")?;
        check(rest == 2, "an unused page stayed")?;
        for (index, byte) in [(0, 0x65), (1, 0x66), (2, 0x67)] {
            check(reads(&parent, page(BASE, index), byte), "the parent's")?;
            check(reads(&child, page(BASE, index), byte), "the child's")?;
        }
        Ok(())
    })
}
kernel_test_in!("memory/swap", smoke_swap_shared_pass_takes_unused_pages);

/// An address space with a user, which ends like that of a process.
struct Process(Arc<AddressSpace>);

impl Process {
    fn new(space: AddressSpace) -> Self {
        space.scheduler_attach_user_task();
        let space = Arc::new(space);
        crate::migrate::__resolve_for_test(&space);
        Self(space)
    }

    /// A fork that touches nothing.
    fn fork(&self) -> Result<Self, TestResult> {
        // SAFETY: a live, inactive address space.
        let child = unsafe { self.0.clone_for_fork() }.map_err(|_| TestResult::Fail("fork"))?;
        let child = Self::new(child);
        AddressSpace::join_fork_family(&self.0, &child.0);
        Ok(child)
    }
}

impl core::ops::Deref for Process {
    type Target = AddressSpace;

    fn deref(&self) -> &AddressSpace {
        &self.0
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if self.scheduler_user_tasks() != 0 && self.scheduler_detach_user_task() {
            self.exit_mmap();
        }
    }
}

const ANY: AnonScan = AnonScan {
    used: true,
    ..AnonScan::ALL
};

/// How many pages of `space` go that one pass takes off the lists, in use or not.
fn pass(space: &AddressSpace) -> usize {
    let pages = space.__test_resident_pages();
    let frames: Vec<PhysAddr> = pages.into_iter().map(|(_, phys)| phys).collect();
    crate::vmscan::__test_reclaim(&frames)
}

/// `run`, and nobody is left in the family that `body` returns.
fn run_family(body: impl FnOnce() -> Result<u64, TestResult>) -> TestResult {
    run(|| {
        let family = body()?;
        check(family != 0, "a fork made no family")?;
        check(
            __count_members(family) == 0,
            "an address space that ended is in its family",
        )
    })
}

/// Pages that a fork child has not touched leave memory for both, without a leaf in
/// the child before, and each finds what it had.
fn smoke_swap_page_that_a_child_never_touched() -> TestResult {
    const BASE: u64 = 0x0000_0080_3440_0000;
    run_family(|| {
        let parent = Process::new(mapped(BASE, &[0x71, 0x72])?);
        let child = parent.fork()?;
        let (at, other) = (page(BASE, 0), page(BASE, 1));
        let phys = frame(&parent, at);
        check(has(&child, at, phys), "the fork shares no page")?;
        check(leaf(&child, at).is_none(), "the fork made a leaf")?;
        check(crate::rmap::owner_count(phys) == 1, "the child is an owner")?;
        check(pass(&parent) == 2, "a page stayed for the child")?;
        check(crate::swap_stats().resident == 2, "not one slot for both")?;
        for space in [&parent, &child] {
            check(space.is_page_swapping(at), "one of them kept the page")?;
            check(frame(space, at).raw() == 0, "one of them kept the frame")?;
        }
        check(reads(&child, at, 0x71), "the child's contents")?;
        check(reads(&parent, at, 0x71), "the parent's contents")?;
        check(
            both_have([&parent, &child], at, frame(&parent, at)),
            "swap-in shares no page",
        )?;
        let family = parent.fork_family();
        drop(parent);
        check(reads(&child, other, 0x72), "contents went with the parent")?;
        Ok(family)
    })
}
kernel_test_in!("memory/swap", smoke_swap_page_that_a_child_never_touched);

/// A page that nobody maps any more, since the process that did has ended, leaves
/// memory for its child and grandchild.
fn smoke_swap_page_that_nobody_maps() -> TestResult {
    const BASE: u64 = 0x0000_0080_3450_0000;
    run_family(|| {
        let parent = Process::new(mapped(BASE, &[0x73, 0x74])?);
        let child = parent.fork()?;
        let grandchild = child.fork()?;
        let family = parent.fork_family();
        let (at, other) = (page(BASE, 0), page(BASE, 1));
        let phys = frame(&parent, at);
        drop(parent);
        check(crate::rmap::owner_count(phys) == 0, "an owner on record")?;
        check(cow::count(phys) == 2, "not one reference for each")?;
        check(reads(&grandchild, other, 0x74), "the grandchild's contents")?;
        // The other page has an owner, who leads to the child.
        check(
            crate::rmap::owner_count(frame(&child, other)) == 1,
            "not one owner on record",
        )?;
        check(pass(&child) == 2, "a page stayed for want of its holders")?;
        check(reads(&child, at, 0x73), "the child's contents")?;
        check(reads(&grandchild, at, 0x73), "the grandchild's contents")?;
        drop(grandchild);
        // Alone with it, and still without a leaf.
        check(reads(&child, other, 0x74), "the child's other contents")?;
        let last = child.fork()?;
        drop(child);
        let phys = frame(&last, at);
        check(
            cow::count_beside_cache(phys) <= 1,
            "somebody else has the page",
        )?;
        check(pass(&last) == 2, "a page of its last holder stayed")?;
        check(reads(&last, at, 0x73), "the last contents")?;
        check(reads(&last, other, 0x74), "the last other contents")?;
        Ok(family)
    })
}
kernel_test_in!("memory/swap", smoke_swap_page_that_nobody_maps);

/// `mremap` of the page at `from`.
fn relocate(space: &AddressSpace, from: VirtAddr, to: VirtAddr) -> Check {
    // SAFETY: the fixture's live, inactive root.
    unsafe { space.relocate_region(from, PAGE, to, PAGE) }.map_err(|_| TestResult::Fail("mremap"))
}

/// Move the page of `space` at `at`, for everybody who has it, to another frame on its node.
fn migrate(space: &Process, at: VirtAddr) -> Result<PhysAddr, TestResult> {
    let phys = frame(space, at);
    // SAFETY: a live frame.
    let node = unsafe { crate::frame::narf_phys_node(phys.raw()) };
    let moved = migrate_shared_private_page(&space.0, at, phys, node)
        .map_err(|_| TestResult::Fail("the page did not move"))?;
    check(moved != phys, "the page is where it was")?;
    Ok(moved)
}

/// A parent that moves a page before each fork leaves it to every child at another address. None
/// of these touches it, and one leaves it to a child of its own after two more moves. It is
/// found with all of them, also once the parent has ended and nobody maps it: it moves to
/// another frame for all, and goes to swap for all.
fn smoke_swap_page_at_many_addresses() -> TestResult {
    const BASE: u64 = 0x0000_0080_34d0_0000;
    const FORKS: u64 = 6;
    run_family(|| {
        let place = |index: u64| page(BASE + index * 0x20_0000, index);
        let parent = Process::new(mapped(BASE, &[0x7d])?);
        let mut all = Vec::new();
        for index in 0..FORKS {
            all.push((parent.fork()?, place(index)));
            relocate(&parent, place(index), place(index + 1))?;
        }
        // This one has it mapped after a move, and its child has not.
        relocate(&all[2].0, all[2].1, place(20))?;
        relocate(&all[2].0, place(20), place(21))?;
        all[2].1 = place(21);
        all.push((all[2].0.fork()?, place(21)));
        let phys = frame(&parent, place(FORKS));
        let holders = FORKS as usize + 2;
        check(
            cow::count(phys) as usize == holders
                && all.iter().all(|(space, at)| has(space, *at, phys)),
            "they do not share the page",
        )?;
        check(
            crate::rmap::owner_count(phys) == 2,
            "a child that touched nothing is an owner",
        )?;
        let moved = migrate(&parent, place(FORKS))?;
        check(
            has(&parent, place(FORKS), moved)
                && all.iter().all(|(space, at)| has(space, *at, moved)),
            "it moved for some of them",
        )?;
        let family = parent.fork_family();
        drop(parent);
        // The one that has it mapped goes too.
        drop(all.remove(2));
        check(
            crate::rmap::owner_count(moved) == 0 && cow::count(moved) as usize == holders - 2,
            "somebody maps the page, or has it beside the children",
        )?;
        let moved = migrate(&all[0].0, all[0].1)?;
        check(
            all.iter().all(|(space, at)| has(space, *at, moved)),
            "it moved for some of the children",
        )?;
        check(pass(&all[0].0) == 1, "the page stayed")?;
        for (space, at) in &all {
            check(space.is_page_swapping(*at), "one of them kept the page")?;
        }
        check(crate::swap_stats().resident == 1, "not one slot for all")?;
        for (space, at) in &all {
            check(reads(space, *at, 0x7d), "the contents")?;
        }
        // It is back in another frame, and forks of the children tell where it belongs.
        let last = all[4].0.fork()?;
        let (cousin, at) = (all[0].0.fork()?, all[0].1);
        let there = all[4].1;
        drop(all);
        let phys = frame(&last, there);
        check(
            has(&cousin, at, phys) && crate::rmap::owner_count(phys) == 0,
            "the two do not share a page that nobody maps",
        )?;
        check(pass(&last) == 1, "the page that nobody maps stayed")?;
        check(reads(&last, there, 0x7d), "the last contents")?;
        check(reads(&cousin, at, 0x7d), "the contents of the cousin")?;
        Ok(family)
    })
}
kernel_test_in!("memory/swap", smoke_swap_page_at_many_addresses);

/// Several pages of one program can have been at one address, one after the other. Each is found
/// with a child that has touched none of them.
fn smoke_swap_pages_that_were_at_one_address() -> TestResult {
    const BASE: u64 = 0x0000_0080_3540_0000;
    const TIMES: u64 = 5;
    run_family(|| {
        let from = page(BASE, 0);
        let place = |index: u64| page(BASE + 0x20_0000, 2 * index);
        let parent = Process::new(mapped(BASE, &[0x40])?);
        for index in 0..TIMES {
            // The mapping stays where it is, and the page goes (`MREMAP_DONTUNMAP`).
            parent
                .with_vma_transaction(|| {
                    // SAFETY: the transaction is held, and the root is the fixture's live one.
                    unsafe {
                        parent.dontunmap_region_locked_limited(
                            from,
                            PAGE,
                            place(index),
                            MremapLimits::UNLIMITED,
                        )
                    }
                })
                .map_err(|_| TestResult::Fail("mremap"))?;
            check(reads(&parent, from, 0), "the new page is not empty")?;
            let phys = frame(&parent, from);
            // SAFETY: the page that the parent alone has, in the direct map.
            unsafe {
                core::ptr::write_bytes(
                    phys.kernel_mut_ptr::<u8>(),
                    0x41 + index as u8,
                    PAGE as usize,
                );
            }
        }
        let child = parent.fork()?;
        let pages = TIMES as usize + 1;
        check(
            child.region_count() == pages && parent.__test_resident_pages().len() == pages,
            "not a page for each time",
        )?;
        for index in [0, TIMES - 1] {
            let moved = migrate(&parent, place(index))?;
            check(
                has(&parent, place(index), moved) && has(&child, place(index), moved),
                "a page moved for one of the two",
            )?;
        }
        check(pass(&parent) == pages, "a page stayed")?;
        for space in [&parent, &child] {
            check(
                reads(space, from, 0x40 + TIMES as u8),
                "contents of the last page",
            )?;
            for index in 0..TIMES {
                check(
                    reads(space, place(index), 0x40 + index as u8),
                    "contents of a page that moved",
                )?;
            }
        }
        Ok(parent.fork_family())
    })
}
kernel_test_in!("memory/swap", smoke_swap_pages_that_were_at_one_address);

/// Of many that forked from one another all but the first and the last have unmapped the page.
/// These two are found, however many there are in between.
fn smoke_swap_page_that_the_last_of_many_has() -> TestResult {
    const BASE: u64 = 0x0000_0080_3500_0000;
    const MANY: usize = 150;
    run_family(|| {
        let parent = Process::new(mapped(BASE, &[0x7e])?);
        let at = page(BASE, 0);
        let mut others = Vec::new();
        for _ in 0..MANY {
            others.push(parent.fork()?);
        }
        let last = parent.fork()?;
        for other in &others {
            // The reference may wait in a batch still. A pass sees to that.
            other
                .unmap_region(at)
                .map_err(|_| TestResult::Fail("munmap"))?;
        }
        check(
            __count_members(parent.fork_family()) == MANY + 2,
            "not everybody is in the family",
        )?;
        check(pass(&parent) == 1, "the page stayed")?;
        check(last.is_page_swapping(at), "the last kept the page")?;
        check(reads(&last, at, 0x7e), "the contents of the last")?;
        check(reads(&parent, at, 0x7e), "the parent's contents")?;
        Ok(parent.fork_family())
    })
}
kernel_test_in!("memory/swap", smoke_swap_page_that_the_last_of_many_has);

/// A child moves a page that it has not touched to where nobody may use it, so that it has
/// neither a leaf nor an owner there. It moves to another frame for both, and goes to swap for
/// both once the child may use it.
fn smoke_migrate_page_that_moved_behind_prot_none() -> TestResult {
    const BASE: u64 = 0x0000_0080_3510_0000;
    const TO: u64 = 0x0000_0080_3520_0000;
    run_family(|| {
        let parent = Process::new(mapped(BASE, &[0x6e])?);
        let child = parent.fork()?;
        let (from, to) = (page(BASE, 0), page(TO, 0));
        let phys = frame(&parent, from);
        child
            .mprotect_range(from, PAGE, RegionPerms(0))
            .map_err(|_| TestResult::Fail("mprotect"))?;
        // SAFETY: the fixture's live, inactive root.
        unsafe { child.relocate_region(from, PAGE, to, PAGE) }
            .map_err(|_| TestResult::Fail("mremap"))?;
        check(
            has(&child, to, phys) && leaf(&child, to).is_none(),
            "the child has the page mapped, or not at all",
        )?;
        check(crate::rmap::owner_count(phys) == 1, "the child is an owner")?;
        // SAFETY: a live frame.
        let node = unsafe { crate::frame::narf_phys_node(phys.raw()) };
        let moved = migrate_shared_private_page(&parent.0, from, phys, node)
            .map_err(|_| TestResult::Fail("the page did not move"))?;
        check(
            has(&parent, from, moved) && has(&child, to, moved),
            "it moved for one of them",
        )?;
        check(pass(&parent) == 0, "went from where nobody may use it")?;
        child
            .mprotect_range(to, PAGE, RegionPerms::READ | RegionPerms::WRITE)
            .map_err(|_| TestResult::Fail("mprotect back"))?;
        check(pass(&parent) == 1, "the page stayed")?;
        check(reads(&child, to, 0x6e), "the child's contents")?;
        check(reads(&parent, from, 0x6e), "the parent's contents")?;
        Ok(parent.fork_family())
    })
}
kernel_test_in!(
    "memory/migrate",
    smoke_migrate_page_that_moved_behind_prot_none
);

/// Two share a page that moves, and one of them cannot be asked. It keeps the frame, which has
/// a page of its own then: it is on a list and goes to swap from there.
fn smoke_migrate_page_that_one_keeps_is_on_a_list() -> TestResult {
    const BASE: u64 = 0x0000_0080_3530_0000;
    run(|| {
        let parent = Process::new(mapped(BASE, &[0x6f])?);
        // SAFETY: a live, inactive address space.
        let stray = unsafe { parent.clone_for_fork() }.map_err(|_| TestResult::Fail("fork"))?;
        // SAFETY: as above.
        unsafe { stray.materialize() }.map_err(|_| TestResult::Fail("materialize the child"))?;
        let at = page(BASE, 0);
        let phys = frame(&parent, at);
        check(crate::rmap::owner_count(phys) == 2, "not two owners")?;
        // SAFETY: a live frame.
        let node = unsafe { crate::frame::narf_phys_node(phys.raw()) };
        let moved = migrate_shared_private_page(&parent.0, at, phys, node)
            .map_err(|_| TestResult::Fail("the page did not move"))?;
        check(
            has(&parent, at, moved) && has(&stray, at, phys),
            "it moved for both, or for the other one",
        )?;
        check(
            cow::count(moved) <= 1 && cow::count(phys) <= 1,
            "one of them has not a frame alone",
        )?;
        for phys in [moved, phys] {
            check(
                kind_of(phys) == Some(PageKind::Anon),
                "a frame does not count as anonymous memory",
            )?;
        }
        let child = Process::new(stray);
        check(pass(&child) == 1, "the page that stayed is on no list")?;
        check(pass(&parent) == 1, "the page that moved is on no list")?;
        check(reads(&child, at, 0x6f), "the child's contents")?;
        check(reads(&parent, at, 0x6f), "the parent's contents")
    })
}
kernel_test_in!(
    "memory/migrate",
    smoke_migrate_page_that_one_keeps_is_on_a_list
);

/// The page is found when one of them has moved it.
fn smoke_swap_page_of_a_moved_mapping() -> TestResult {
    const BASE: u64 = 0x0000_0080_3460_0000;
    const TO: u64 = 0x0000_0080_3470_0000;
    for child_moves in [true, false] {
        let moved = run_family(|| {
            let parent = Process::new(mapped(BASE, &[0x75])?);
            let child = parent.fork()?;
            let (mover, other) = if child_moves {
                (&child, &parent)
            } else {
                (&parent, &child)
            };
            let (from, to) = (page(BASE, 0), page(TO, 0));
            // SAFETY: the fixture's live, inactive root.
            unsafe { mover.relocate_region(from, PAGE, to, PAGE) }
                .map_err(|_| TestResult::Fail("mremap"))?;
            check(frame(mover, to) == frame(other, from), "not shared")?;
            check(pass(other) == 1, "the page stayed")?;
            check(mover.is_page_swapping(to), "the mover kept the page")?;
            check(reads(mover, to, 0x75), "contents of the mover")?;
            check(reads(other, from, 0x75), "contents of the other")?;
            Ok(parent.fork_family())
        });
        if !matches!(moved, TestResult::Pass) {
            return moved;
        }
    }
    TestResult::Pass
}
kernel_test_in!("memory/swap", smoke_swap_page_of_a_moved_mapping);

/// A child with a copy of its own, and one that unmapped the page, do not have it.
fn smoke_swap_page_that_children_gave_up() -> TestResult {
    const BASE: u64 = 0x0000_0080_3480_0000;
    run_family(|| {
        let parent = Process::new(mapped(BASE, &[0x76])?);
        let (writer, leaver, child) = (parent.fork()?, parent.fork()?, parent.fork()?);
        let at = page(BASE, 0);
        // SAFETY: the fixture's live root; what a store does.
        unsafe { writer.cow_split_on_write(at) }.map_err(|_| TestResult::Fail("split"))?;
        // SAFETY: as above.
        unsafe { writer.remap_page(at) }.map_err(|_| TestResult::Fail("remap"))?;
        let copy = frame(&writer, at);
        // SAFETY: the writer's own frame, in the direct map.
        unsafe { core::ptr::write_bytes(copy.kernel_mut_ptr::<u8>(), 0x77, PAGE as usize) };
        // The reference may wait in a batch still. A pass sees to that.
        leaver
            .unmap_region(at)
            .map_err(|_| TestResult::Fail("munmap"))?;
        check(pass(&parent) == 1, "the page stayed")?;
        check(has(&writer, at, copy), "the copy went too")?;
        check(leaver.region_count() == 0, "the page is back")?;
        check(reads(&child, at, 0x76), "the child's contents")?;
        check(reads(&parent, at, 0x76), "the parent's contents")?;
        check(reads(&writer, at, 0x77), "the writer's contents")?;
        Ok(parent.fork_family())
    })
}
kernel_test_in!("memory/swap", smoke_swap_page_that_children_gave_up);

/// Somebody gets hold of the page through the child while it is on its way out: it
/// stays, and the child has it without a leaf as before.
fn smoke_swap_page_held_through_a_child() -> TestResult {
    const BASE: u64 = 0x0000_0080_3490_0000;
    run_family(|| {
        let parent = Process::new(mapped(BASE, &[0x78])?);
        let child = parent.fork()?;
        let at = page(BASE, 0);
        let phys = frame(&parent, at);
        *RACE.lock() = Some((child.0.clone(), at.as_u64()));
        crate::swap::__test_after_swap_commit(Some(write_and_hold));
        let taken = pass(&parent);
        crate::swap::__test_after_swap_commit(None);
        *RACE.lock() = None;
        let held = HELD.lock().take();
        check(
            !COPIED.load(Ordering::Relaxed),
            "a write copied a page on its way out",
        )?;
        check(held.is_some(), "nobody got hold of the page")?;
        check(taken == 0, "a page somebody holds was swapped out")?;
        check(leaf(&parent, at) == Some(phys), "the parent's leaf")?;
        check(leaf(&child, at).is_none(), "the child got a leaf")?;
        for space in [&parent, &child] {
            check(has(space, at, phys), "one of them lost the held page")?;
        }
        check(crate::swap_stats().resident == 0, "the slot stayed")?;
        drop(held);
        check(pass(&parent) == 1, "released, it stayed")?;
        check(reads(&parent, at, 0x78), "the parent's contents")?;
        check(reads(&child, at, 0x78), "the child's contents")?;
        Ok(parent.fork_family())
    })
}
kernel_test_in!("memory/swap", smoke_swap_page_held_through_a_child);

/// The only task of the process ends.
fn end_task() {
    let target = RACE.lock().take();
    if let Some((space, _)) = target {
        // Not the last user: the pass is one too.
        space.scheduler_detach_user_task();
    }
}

/// A child that ends while its page is on its way out goes once that is done, and its
/// share of the slot with it.
fn smoke_swap_page_of_a_child_that_ends() -> TestResult {
    const BASE: u64 = 0x0000_0080_34a0_0000;
    run_family(|| {
        let parent = Process::new(mapped(BASE, &[0x79])?);
        let child = parent.fork()?;
        let at = page(BASE, 0);
        *RACE.lock() = Some((child.0.clone(), at.as_u64()));
        crate::swap::__test_after_swap_commit(Some(end_task));
        // The pass is the last user, and the work that it leaves is done here.
        let taken = __put_last_users_after(|| pass(&parent));
        crate::swap::__test_after_swap_commit(None);
        let ended = RACE.lock().take().is_none();
        check(ended, "the child did not end meanwhile")?;
        check(taken == 1, "the page stayed")?;
        check(
            child.region_count() == 0 && child.scheduler_user_tasks() == 0,
            "the pass kept the child",
        )?;
        check(reads(&parent, at, 0x79), "the parent's contents")?;
        Ok(parent.fork_family())
    })
}
kernel_test_in!("memory/swap", smoke_swap_page_of_a_child_that_ends);

/// A page that somebody has who is in no family stays where it is.
fn smoke_shared_page_with_an_unknown_holder_stays() -> TestResult {
    const BASE: u64 = 0x0000_0080_34b0_0000;
    run_family(|| {
        let parent = Process::new(mapped(BASE, &[0x7a])?);
        let child = parent.fork()?;
        // SAFETY: a live, inactive address space.
        let stray = unsafe { parent.clone_for_fork() }.map_err(|_| TestResult::Fail("fork"))?;
        let at = page(BASE, 0);
        let phys = frame(&parent, at);
        check(pass(&parent) == 0, "swapped out behind a holder")?;
        // SAFETY: a live frame.
        let node = unsafe { crate::frame::narf_phys_node(phys.raw()) };
        let moved = migrate_shared_private_page(&parent.0, at, phys, node);
        check(
            moved == Err(MigrateError::Raced),
            "moved to another frame behind a holder",
        )?;
        for space in [&*parent, &*child, &stray] {
            check(has(space, at, phys), "one of them lost the page")?;
        }
        drop(stray);
        check(pass(&parent) == 1, "the page stayed for nobody")?;
        check(reads(&child, at, 0x7a), "the child's contents")?;
        check(reads(&parent, at, 0x7a), "the parent's contents")?;
        Ok(parent.fork_family())
    })
}
kernel_test_in!(
    "memory/swap",
    smoke_shared_page_with_an_unknown_holder_stays
);

/// A child that has touched nothing needs page tables for the swap entry. The page goes
/// only if as many may be built.
fn smoke_swap_page_needs_room_for_tables() -> TestResult {
    const BASE: u64 = 0x0000_0080_34c0_0000;
    run_family(|| {
        let parent = Process::new(mapped(BASE, &[0x7b, 0x7c])?);
        let child = parent.fork()?;
        let (at, other) = (page(BASE, 0), page(BASE, 1));
        let phys = frame(&parent, at);
        // Without a leaf below the root there are none.
        let missing = |at| {
            let _regions = child.regions.lock();
            // SAFETY: the fixture's live root, under its region lock.
            unsafe { missing_tables(child.root, at) }
        };
        let needed = missing(at);
        check(needed != 0, "the fork built page tables")?;
        let swap_out = |at, room: usize| {
            let mut left = room;
            let pages: [(&AddressSpace, VirtAddr); 2] = [(&parent, at), (&child, at)];
            let gone = swap_out_of_all(
                &pages,
                frame(&parent, at),
                &ANY,
                &mut ANY.tally(),
                &mut left,
            );
            (gone, left)
        };
        check(
            swap_out(at, needed - 1) == (Ok(false), needed - 1),
            "went without room for the tables",
        )?;
        check(
            has(&parent, at, phys) && has(&child, at, phys) && missing(at) == needed,
            "something changed",
        )?;
        check(
            swap_out(at, needed) == (Ok(true), 0),
            "stayed with room for the tables",
        )?;
        // The page beside it has them now.
        check(missing(other) == 0, "no table for the entry")?;
        check(swap_out(other, 0) == (Ok(true), 0), "wants more tables")?;
        for space in [&parent, &child] {
            check(reads(space, at, 0x7b), "contents")?;
            check(reads(space, other, 0x7c), "contents of the page beside it")?;
        }
        Ok(parent.fork_family())
    })
}
kernel_test_in!("memory/swap", smoke_swap_page_needs_room_for_tables);
