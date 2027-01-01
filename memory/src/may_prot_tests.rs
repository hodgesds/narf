// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `RegionPerms::NO_MAY_WRITE` and `NO_MAY_EXEC`, the opposites of Linux
//! `VM_MAYWRITE` and `VM_MAYEXEC`: the protection change itself asks them of
//! the mappings it changes, and every piece and copy of a mapping has them.

use crate::{AddressSpace, AddressSpaceError, PhysAddr, Region, RegionPerms, VirtAddr};
use narf_kernel_test::{kernel_test_in, TestResult};

const PAGE: u64 = 0x1000;
const READ_WRITE: RegionPerms = RegionPerms(RegionPerms::READ.0 | RegionPerms::WRITE.0);
const READ_EXEC: RegionPerms = RegionPerms(RegionPerms::READ.0 | RegionPerms::EXEC.0);
const LIMITED: RegionPerms =
    RegionPerms(RegionPerms::READ.0 | RegionPerms::NO_MAY_WRITE.0 | RegionPerms::NO_MAY_EXEC.0);

fn map(a: &AddressSpace, base: u64, pages: u64, perms: RegionPerms) -> Result<(), &'static str> {
    a.map_region(Region {
        base: VirtAddr::new(base),
        len: pages * PAGE,
        perms,
        phys: alloc::vec![PhysAddr::new(0); pages as usize].into(),
    })
    .map_err(|_| "map_region failed")
}

fn protect(
    a: &AddressSpace,
    base: u64,
    pages: u64,
    prot: RegionPerms,
) -> Result<(), AddressSpaceError> {
    a.mprotect_range(VirtAddr::new(base), pages * PAGE, prot)
}

/// Whether `[base, base + pages)` takes neither write nor exec, whole or page
/// by page.
fn stays_limited(a: &AddressSpace, base: u64, pages: u64) -> bool {
    let denied = Err(AddressSpaceError::AccessDenied);
    protect(a, base, pages, READ_WRITE) == denied
        && protect(a, base, pages, READ_EXEC) == denied
        && (0..pages).all(|page| {
            protect(a, base + page * PAGE, 1, READ_WRITE) == denied
                && protect(a, base + page * PAGE, 1, READ_EXEC) == denied
        })
}

fn with_space(body: impl FnOnce(&AddressSpace) -> Result<(), &'static str>) -> TestResult {
    // SAFETY: a fresh user address space; its root is live until dropped.
    let a = match unsafe { AddressSpace::new_for_user() } {
        Ok(a) => a,
        Err(_) => return TestResult::Skip("new_for_user failed"),
    };
    match body(&a) {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

/// The limits stay with every piece of a split, with a moved mapping and with
/// a fork child's copy.
fn smoke_memory_may_prot_follows_the_mapping() -> TestResult {
    const BASE: u64 = 0x0000_0080_3000_0000;
    const MOVED: u64 = 0x0000_0080_3010_0000;
    with_space(|a| {
        map(a, BASE, 4, LIMITED)?;
        if !stays_limited(a, BASE, 4) {
            return Err("a mapping took an access it may not have");
        }
        protect(a, BASE + PAGE, 1, RegionPerms(0)).map_err(|_| "PROT_NONE of one page failed")?;
        if !stays_limited(a, BASE, 4) {
            return Err("a split lost the limits");
        }
        protect(a, BASE, 4, RegionPerms::READ).map_err(|_| "PROT_READ of the pieces failed")?;
        // SAFETY: `a` has a live root; the destination is unmapped.
        unsafe {
            a.relocate_region(
                VirtAddr::new(BASE + 2 * PAGE),
                2 * PAGE,
                VirtAddr::new(MOVED),
                2 * PAGE,
            )
        }
        .map_err(|_| "relocate_region failed")?;
        if !stays_limited(a, MOVED, 2) || !stays_limited(a, BASE, 2) {
            return Err("a move lost the limits");
        }
        // SAFETY: the parent root is live; the child is a fresh address space.
        let child = unsafe { a.clone_for_fork() }.map_err(|_| "clone_for_fork failed")?;
        if !stays_limited(&child, MOVED, 2) || !stays_limited(&child, BASE, 2) {
            return Err("a fork child's copy lost the limits");
        }
        Ok(())
    })
}
kernel_test_in!("memory", smoke_memory_may_prot_follows_the_mapping);

/// `do_mprotect_pkey` meets the mappings of a range in address order: one that
/// may not have the access is `AccessDenied` when it comes before a hole, and
/// the hole is `Unmapped` when it comes first. Only earlier mappings change.
/// What replaces a limited mapping has its own limits.
fn smoke_memory_may_prot_refusal_order() -> TestResult {
    const BASE: u64 = 0x0000_0080_3020_0000;
    with_space(|a| {
        map(a, BASE, 1, RegionPerms::READ)?;
        map(a, BASE + PAGE, 1, LIMITED)?;
        map(a, BASE + 3 * PAGE, 1, LIMITED)?;
        // mapped, limited, hole, limited
        if protect(a, BASE, 4, READ_WRITE) != Err(AddressSpaceError::AccessDenied) {
            return Err("a refusal before a hole did not win");
        }
        let access = |page: u64| {
            a.perms_covering(VirtAddr::new(BASE + page * PAGE), PAGE)
                .map(|perms| perms.prot_only())
        };
        if [0, 1, 3].map(access)
            != [
                Some(READ_WRITE),
                Some(RegionPerms::READ),
                Some(RegionPerms::READ),
            ]
        {
            return Err("the change did not stop at the first limited mapping");
        }
        protect(a, BASE, 1, RegionPerms::READ).map_err(|_| "restoring read access failed")?;
        a.unmap_region(VirtAddr::new(BASE + PAGE))
            .map_err(|_| "unmap_region failed")?;
        // mapped, hole, hole, limited
        if protect(a, BASE, 4, READ_WRITE) != Err(AddressSpaceError::Unmapped) {
            return Err("a hole before a refusal did not win");
        }
        if [0, 1, 3].map(access) != [Some(READ_WRITE), None, Some(RegionPerms::READ)] {
            return Err("the change did not stop at the first hole");
        }
        map(a, BASE + PAGE, 1, RegionPerms::READ)?;
        if protect(a, BASE, 2, READ_WRITE).is_err() {
            return Err("a mapping in a limited one's place has its limits");
        }
        Ok(())
    })
}
kernel_test_in!("memory", smoke_memory_may_prot_refusal_order);

#[test]
fn mprotect_refusal_keeps_the_valid_prefix() {
    // A hosted address space has no managed RAM to charge. These mappings
    // exercise only the permission walk and do not materialize a frame.
    let space = AddressSpace::empty();
    let base = 0x4000_0000;
    map(&space, base, 1, RegionPerms::READ | RegionPerms::NORESERVE).unwrap();
    map(&space, base + PAGE, 1, LIMITED).unwrap();
    assert_eq!(
        protect(&space, base, 3, READ_WRITE),
        Err(AddressSpaceError::AccessDenied)
    );
    let access = |at| {
        space
            .perms_covering(VirtAddr::new(at), PAGE)
            .unwrap()
            .prot_only()
    };
    assert_eq!(access(base), READ_WRITE);
    assert_eq!(access(base + PAGE), RegionPerms::READ);
}
