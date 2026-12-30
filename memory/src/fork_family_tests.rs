// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Tests of [`super`]: who is in a family, and a page that moves for all of one.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::ControlFlow;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::{for_each_member, AddressSpace, __count_members as members, BATCH};
use crate::address_space::{Conform, Region, RegionPerms};
use crate::frame::cow;
use crate::migrate::{migrate_shared_private_page, shared_private_page, MigrateError};
use crate::{PhysAddr, VirtAddr};

type Check = Result<(), TestResult>;

fn check(ok: bool, why: &'static str) -> Check {
    ok.then_some(()).ok_or(TestResult::Fail(why))
}

fn run(body: impl FnOnce() -> Check) -> TestResult {
    body().err().unwrap_or(TestResult::Pass)
}

fn space() -> Result<Arc<AddressSpace>, TestResult> {
    // SAFETY: paging and the frame allocator are live in the kernel suite.
    unsafe { AddressSpace::new_for_user() }
        .map(Arc::new)
        .map_err(|_| TestResult::Skip("new_for_user unavailable"))
}

/// A fork that touches nothing.
fn fork(parent: &Arc<AddressSpace>) -> Result<Arc<AddressSpace>, TestResult> {
    // SAFETY: a live, inactive address space.
    let child = unsafe { parent.clone_for_fork() }.map_err(|_| TestResult::Fail("fork"))?;
    let child = Arc::new(child);
    AddressSpace::join_fork_family(parent, &child);
    Ok(child)
}

/// How many are in `family` whose number is not below `oldest`. It breaks off after `most`.
fn count(family: u64, oldest: u64, most: usize) -> usize {
    let mut met = 0;
    let everybody = |_| true;
    for_each_member(family, oldest, everybody, |root, space| {
        met += usize::from(space.upgrade().is_some_and(|space| space.root == root));
        if met < most {
            ControlFlow::Continue(())
        } else {
            ControlFlow::Break(())
        }
    });
    met
}

/// A family has everybody who came from a fork in it, however many, and nobody who
/// ended. A child comes after its parent.
fn smoke_fork_family_has_who_is_there() -> TestResult {
    run(|| {
        const CHILDREN: usize = BATCH + 6;
        let parent = space()?;
        check(parent.fork_family() == 0, "a family without a fork")?;
        let mut children = Vec::new();
        for _ in 0..CHILDREN {
            children.push(fork(&parent)?);
        }
        let grandchild = fork(&children[0])?;
        let family = parent.fork_family();
        check(family != 0, "a fork made no family")?;
        check(
            grandchild.fork_family() == family,
            "the grandchild is in another family",
        )?;
        check(members(family) == CHILDREN + 2, "not everybody is there")?;
        check(
            count(family, 0, BATCH + 1) == BATCH + 1,
            "it does not break off",
        )?;
        check(
            count(family, children[0].identity(), usize::MAX) == CHILDREN + 1,
            "the parent does not come before its children",
        )?;
        check(
            count(family, grandchild.identity(), usize::MAX) == 1,
            "somebody comes after the last",
        )?;
        children.truncate(1);
        check(members(family) == 3, "who ended is still there")?;
        drop(parent);
        check(members(family) == 2, "the family went with the first")?;
        drop((children, grandchild));
        check(members(family) == 0, "somebody is left")
    })
}
kernel_test_in!("memory/migrate", smoke_fork_family_has_who_is_there);

const AT: VirtAddr = VirtAddr::new(0x0000_0080_34c0_0000);

/// An address space with one page at [`AT`], full of `byte`.
fn with_page(byte: u8) -> Result<(Arc<AddressSpace>, PhysAddr), TestResult> {
    with_page_of(RegionPerms::READ | RegionPerms::WRITE, byte)
}

/// The same in a mapping with `perms`.
fn with_page_of(perms: RegionPerms, byte: u8) -> Result<(Arc<AddressSpace>, PhysAddr), TestResult> {
    let parent = space()?;
    let phys = crate::alloc_frame()
        .map_err(|_| TestResult::Skip("frame allocator drained"))?
        .start_address();
    // SAFETY: a fresh frame of this test, through its kernel alias.
    unsafe { core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), byte, 4096) };
    parent
        .map_region(Region {
            base: AT,
            len: 4096,
            perms,
            phys: alloc::vec![phys].into(),
        })
        .map_err(|_| TestResult::Fail("fixture mapping"))?;
    touch(&parent)?;
    Ok((parent, phys))
}

/// Give every page of `space` its leaf.
fn touch(space: &AddressSpace) -> Check {
    // SAFETY: the inactive root is live and owns its regions.
    unsafe { space.materialize() }.map_err(|_| TestResult::Fail("materialize"))
}

fn frame(space: &AddressSpace) -> PhysAddr {
    space
        .page_backing(AT)
        .map_or(PhysAddr::new(0), |(_, phys)| phys)
}

fn leaf(space: &AddressSpace) -> Option<PhysAddr> {
    let _regions = space.regions.lock();
    // SAFETY: the fixture's live root, under its region lock.
    unsafe { space.mapped_frame(AT.as_u64()) }
}

fn node_of(phys: PhysAddr) -> usize {
    // SAFETY: a live frame; the kernel provides the topology hook.
    unsafe { crate::frame::narf_phys_node(phys.raw()) }
}

/// A page that a child has not touched moves to another frame for all who have it, and
/// that child has it there without a leaf.
fn smoke_migrate_page_that_a_child_never_touched() -> TestResult {
    run(|| {
        let (parent, phys) = with_page(0x7b)?;
        let (child, sibling) = (fork(&parent)?, fork(&parent)?);
        touch(&sibling)?;
        check(
            leaf(&child).is_none() && leaf(&sibling) == Some(phys),
            "the fork made a leaf, or the access none",
        )?;
        for space in [&parent, &child, &sibling] {
            check(
                shared_private_page(space, AT) == Some(phys),
                "the page does not count as shared",
            )?;
        }
        // The one without a leaf asks.
        let new = migrate_shared_private_page(&child, AT, phys, node_of(phys))
            .map_err(|_| TestResult::Fail("the page did not move"))?;
        check(new != phys, "the page is where it was")?;
        for space in [&parent, &child, &sibling] {
            check(frame(space) == new, "one of them did not move")?;
        }
        check(
            leaf(&parent) == Some(new) && leaf(&sibling) == Some(new),
            "a leaf shows another frame",
        )?;
        check(leaf(&child).is_none(), "the child got a leaf")?;
        check(cow::count(new) == 3, "not one reference for each")?;
        check(crate::rmap::owner_count(new) == 2, "the owners on record")?;
        check(cow::count(phys) == 0, "the old frame is still in use")?;
        // SAFETY: the frame behind the page, in the direct map.
        let byte = unsafe { *new.kernel_ptr::<u8>() };
        check(byte == 0x7b, "the contents stayed behind")?;
        Ok(())
    })
}
kernel_test_in!(
    "memory/migrate",
    smoke_migrate_page_that_a_child_never_touched
);

/// A page moves too when all others who had it have unmapped it just now, and a write goes to it
/// at its new place.
fn smoke_migrate_page_that_others_unmapped() -> TestResult {
    run(|| {
        let (parent, phys) = with_page(0x7b)?;
        let (child, sibling) = (fork(&parent)?, fork(&parent)?);
        for space in [&child, &sibling] {
            // The reference may wait in a batch still.
            space
                .unmap_region(AT)
                .map_err(|_| TestResult::Fail("munmap"))?;
        }
        let new = migrate_shared_private_page(&parent, AT, phys, node_of(phys))
            .map_err(|_| TestResult::Fail("the page did not move"))?;
        check(
            new != phys && frame(&parent) == new && leaf(&parent) == Some(new),
            "the page is where it was",
        )?;
        check(
            cow::count(phys) == 0 && cow::count(new) <= 1,
            "somebody has it who is gone, or the old frame",
        )?;
        // SAFETY: the fixture's live root; what a store does.
        unsafe { parent.cow_split_on_write(AT) }.map_err(|_| TestResult::Fail("write fault"))?;
        check(
            frame(&parent) == new && child.region_count() == 0,
            "a page of one process is copied, or the child has it again",
        )
    })
}
kernel_test_in!("memory/migrate", smoke_migrate_page_that_others_unmapped);

/// Code that moves while nobody maps it is known to the instruction caches once somebody can
/// run it.
#[cfg(target_arch = "aarch64")]
fn smoke_migrate_code_is_synced_when_it_is_mapped() -> TestResult {
    use crate::icache::__is_synced_for_test;
    run(|| {
        let (parent, phys) = with_page_of(RegionPerms::READ | RegionPerms::EXEC, 0x7a)?;
        let (child, sibling) = (fork(&parent)?, fork(&parent)?);
        drop(parent);
        let new = migrate_shared_private_page(&child, AT, phys, node_of(phys))
            .map_err(|_| TestResult::Fail("the page did not move"))?;
        check(frame(&sibling) == new, "it moved for one")?;
        check(
            leaf(&child).is_none() && !__is_synced_for_test(new),
            "a copy that nobody can run counts as known",
        )?;
        touch(&child)?;
        check(
            leaf(&child) == Some(new) && __is_synced_for_test(new),
            "a program can run what the instruction caches do not know",
        )
    })
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!(
    "memory/migrate",
    smoke_migrate_code_is_synced_when_it_is_mapped
);

/// Without the right to move pages of others, `migrate_pages` leaves one that a fork
/// shares where it is for everybody, which is no failure.
fn smoke_migrate_pages_leaves_a_shared_page() -> TestResult {
    run(|| {
        let (parent, phys) = with_page(0x7c)?;
        let child = fork(&parent)?;
        let node = node_of(phys);
        let other = (node + 1) % crate::frame::MAX_NUMA_NODES;
        // SAFETY: a live, inactive address space.
        let left = unsafe { parent.migrate_pages_between(1 << node, 1 << other, false) };
        check(left == Ok(0), "a page that stays is a failure")?;
        check(
            frame(&parent) == phys && frame(&child) == phys,
            "the page moved for one",
        )?;
        check(cow::count(phys) == 2, "not one reference for each")
    })
}
kernel_test_in!("memory/migrate", smoke_migrate_pages_leaves_a_shared_page);

/// The kernel keeps its own page in a private mapping, as that of the vDSO, and neither
/// `migrate_pages` nor `mbind` counts it.
fn smoke_migrate_leaves_a_page_of_the_kernel() -> TestResult {
    run(|| {
        let special = RegionPerms::READ | RegionPerms::COW | RegionPerms::LOCK_EXEMPT;
        let (space, phys) = with_page_of(special, 0x7d)?;
        // The kernel's reference, beside that of the mapping.
        cow::inc_ref(phys);
        let node = node_of(phys);
        let other = (node + 1) % crate::frame::MAX_NUMA_NODES;
        check(
            migrate_shared_private_page(&space, AT, phys, node) == Err(MigrateError::Pinned),
            "a page of the kernel moved",
        )?;
        // SAFETY: a live, inactive address space.
        let left = unsafe { space.migrate_pages_between(1 << node, 1 << other, true) };
        check(left == Ok(0), "a page that stays is a failure")?;
        // SAFETY: as above.
        let misplaced =
            unsafe { space.conform_range_to_nodes(AT, 4096, 1 << other, Conform::Audit) };
        check(misplaced == 0, "MPOL_MF_STRICT finds it on the wrong node")?;
        check(
            frame(&space) == phys && cow::count(phys) == 2,
            "the program got a copy",
        )?;
        drop(space);
        crate::frame::free_frame(crate::frame::PhysFrame::new(phys));
        Ok(())
    })
}
kernel_test_in!("memory/migrate", smoke_migrate_leaves_a_page_of_the_kernel);

/// A page is shared if several mappings have it, and not because a pipe holds it.
fn smoke_migrate_shared_page_is_one_of_several_mappings() -> TestResult {
    run(|| {
        let (parent, phys) = with_page(0x7e)?;
        check(
            shared_private_page(&parent, AT).is_none(),
            "shared with nobody",
        )?;
        check(cow::get_ref(phys), "the page can't be held")?;
        let alone = shared_private_page(&parent, AT).is_none();
        let child = fork(&parent);
        let forked = shared_private_page(&parent, AT) == Some(phys);
        cow::put_ref(phys);
        check(alone, "shared with a pipe")?;
        drop(child?);
        check(forked, "a fork does not share a page that a pipe holds")?;
        check(
            shared_private_page(&parent, AT).is_none(),
            "shared with a child that ended",
        )
    })
}
kernel_test_in!(
    "memory/migrate",
    smoke_migrate_shared_page_is_one_of_several_mappings
);

/// NUMA balancing samples no page that a fork shares.
fn smoke_numa_sampling_passes_over_a_shared_page() -> TestResult {
    run(|| {
        let (parent, _) = with_page(0x7f)?;
        let child = fork(&parent)?;
        // SAFETY: a live, inactive address space.
        let sample = || unsafe { parent.protect_numa_hint_page(AT) };
        check(sample() == Ok(false), "a shared page was sampled")?;
        check(leaf(&parent).is_some(), "the page lost its leaf")?;
        drop(child);
        check(sample() == Ok(true), "a page of one process was not")?;
        check(parent.take_numa_hint(AT), "the sample left no hint")
    })
}
kernel_test_in!(
    "memory/migrate",
    smoke_numa_sampling_passes_over_a_shared_page
);
