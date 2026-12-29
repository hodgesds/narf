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

use super::{swap_out_of_all, AddressSpace, LateUser, SharedSwapOut};
use crate::address_space::{AddressSpaceError, Region, RegionPerms, UserPagePin};
use crate::reclaim::AnonScan;
use crate::x86_64::paging::{__set_accessed_for_test, translate, PtFlags};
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

/// An address space with a private page for each of `patterns` at `base`, and a
/// fork of it.
fn family(
    base: u64,
    patterns: &[u8],
) -> Result<(Arc<AddressSpace>, Arc<AddressSpace>), TestResult> {
    // SAFETY: paging and the frame allocator are live in the kernel suite.
    let parent = unsafe { AddressSpace::new_for_user() }
        .map_err(|_| TestResult::Skip("new_for_user unavailable"))?;
    let mut frames = Vec::new();
    for &pattern in patterns {
        let phys = crate::alloc_frame()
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
    // SAFETY: the parent is a live, inactive address space.
    let child = unsafe { parent.clone_for_fork() }.map_err(|_| TestResult::Fail("fork"))?;
    // SAFETY: as above. The child has its pages without leaves until it touches them.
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
    both.iter().all(|space| {
        // SAFETY: the fixture's live root.
        let leaf = unsafe { translate(space.root, at) };
        leaf == Some(phys) && frame(space, at) == phys && !space.is_page_swapping(at)
    })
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
    )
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
            let flags = unsafe { crate::x86_64::paging::flags_at(space.root, at) };
            check(
                flags.is_some_and(|flags| !flags.contains(PtFlags::WRITABLE)),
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

/// A pass goes through the shared pages of an address space, spares those in use
/// once, for every owner, and takes no more than it was asked for.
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
        parent.scheduler_attach_user_task();
        child.scheduler_attach_user_task();
        let pass = || SharedSwapOut {
            spaces: [&parent, &child]
                .map(|space| (space.root.as_u64(), LateUser::of(space)))
                .into(),
            ..SharedSwapOut::new()
        };
        let mut first = pass();
        let taken = first.swap_out_of(&parent, 1, AnonScan::ALL);
        // The child's turn in the same pass: what is left was looked at.
        let again = first.swap_out_of(&child, 3, AnonScan::ALL);
        drop(first);
        // One that has asked all that it may takes nothing.
        let mut over = SharedSwapOut {
            asked: super::ASK,
            ..pass()
        };
        let beyond = over.swap_out_of(&child, 3, AnonScan::ALL);
        drop(over);
        let mut second = pass();
        let rest = second.swap_out_of(&child, 3, AnonScan::ALL);
        drop(second);
        // Before the checks, which may return.
        parent.scheduler_detach_user_task();
        child.scheduler_detach_user_task();
        check(taken == 1, "not the one page that was asked for")?;
        check(again == 0, "looked twice at a page in one pass")?;
        check(beyond == 0, "a pass has no end")?;
        check(rest == 2, "an unused page stayed")?;
        for (index, byte) in [(0, 0x65), (1, 0x66), (2, 0x67)] {
            check(reads(&parent, page(BASE, index), byte), "the parent's")?;
            check(reads(&child, page(BASE, index), byte), "the child's")?;
        }
        Ok(())
    })
}
kernel_test_in!("memory/swap", smoke_swap_shared_pass_takes_unused_pages);
