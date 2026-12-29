// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Tests of [`super`]: who is in a family, and a page that moves for all of one.

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::{for_each_member, AddressSpace, BATCH};
use crate::address_space::{Region, RegionPerms};
use crate::frame::cow;
use crate::migrate::{migrate_shared_private_page, shared_private_page};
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

/// How many are in `family`, of which `most` are gone through.
fn count(family: u64, most: usize) -> usize {
    let mut met = 0;
    for_each_member(family, most, |_| met += 1);
    met
}

/// A family has everybody who came from a fork in it, however many, and nobody who
/// ended.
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
        check(
            count(family, usize::MAX) == CHILDREN + 2,
            "not everybody is there",
        )?;
        check(count(family, BATCH + 1) == BATCH + 1, "went on too far")?;
        children.truncate(1);
        check(count(family, usize::MAX) == 3, "who ended is still there")?;
        drop(parent);
        check(
            count(family, usize::MAX) == 2,
            "the family went with the first",
        )?;
        drop((children, grandchild));
        check(count(family, usize::MAX) == 0, "somebody is left")
    })
}
kernel_test_in!("memory/migrate", smoke_fork_family_has_who_is_there);

const AT: VirtAddr = VirtAddr::new(0x0000_0080_34c0_0000);

/// An address space with one page at [`AT`], full of `byte`.
fn with_page(byte: u8) -> Result<(Arc<AddressSpace>, PhysAddr), TestResult> {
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
            perms: RegionPerms::READ | RegionPerms::WRITE,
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
        check(byte == 0x7b, "the contents stayed behind")
    })
}
kernel_test_in!(
    "memory/migrate",
    smoke_migrate_page_that_a_child_never_touched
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
