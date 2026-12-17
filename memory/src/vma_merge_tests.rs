// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux sources (v7.1-rc5, ecd997b0189a):
// - mm/vma.c (`is_mergeable_vma`, `vma_merge_existing_range`, `vma_modify`)
//   https://github.com/torvalds/linux/blob/v7.1-rc5/mm/vma.c
// - mm/mprotect.c (`mprotect_fixup`), mm/mlock.c (`mlock_fixup`)
// Linux kernel credits: see LICENSES.md.

//! VMA merging after a change of flags: two adjacent ordinary anonymous VMAs
//! whose flags end up equal but for the sticky ones become one, sparse ones
//! included, with every page and its marks at its own address; any other
//! difference, or a refusal from the layers above, keeps them apart.

use alloc::vec::Vec;

use super::{
    resident_frame_placement, table_shape, AddressSpace, PhysAddr, Region, RegionPerms,
    RegionTable, VirtAddr,
};
use crate::region_backing::{PageMarks, RegionBacking};
use narf_kernel_test::{kernel_test_in, TestResult};

const PAGE: u64 = 0x1000;
const RW: RegionPerms = RegionPerms(RegionPerms::READ.0 | RegionPerms::WRITE.0);
const ANON_RW: RegionPerms = RegionPerms(RW.0 | RegionPerms::ANON_MERGEABLE.0);

/// A region of `pages` pages at `base` whose backing has `slots` published
/// (page offset, frame, marks) and a logical length of `len` pages.
fn region(
    base: u64,
    pages: u64,
    perms: RegionPerms,
    len: usize,
    slots: &[(usize, u64, PageMarks)],
) -> Result<Region, &'static str> {
    let mut phys = RegionBacking::new();
    for &(index, frame, marks) in slots {
        phys.reserve_slot(index).map_err(|_| "reserve failed")?;
        if frame != 0 && !phys.publish(index, PhysAddr::new(frame), marks) {
            return Err("a reserved slot took no page");
        }
    }
    phys.resize(len, PhysAddr::new(0));
    Ok(Region {
        base: VirtAddr::new(base),
        len: pages * PAGE,
        perms,
        phys,
    })
}

fn table_of(regions: Vec<Region>) -> Result<RegionTable, &'static str> {
    let mut table = RegionTable::new();
    for region in regions {
        if !matches!(table.insert(region), Ok(None)) {
            return Err("test regions overlap or could not be inserted");
        }
    }
    Ok(table)
}

fn verdict(result: Result<(), &'static str>) -> TestResult {
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}

/// Sparse VMAs merge (`vma_merge_existing_range`): the left one keeps its
/// base, the right one's frames, reserved zero slots and per-page marks move
/// to their offsets after it, the sticky flags combine (`COW` OR-ed,
/// `SOFT_CLEAN` only if both have it), and the accounting is that of the two.
fn sparse_keeps_marks() -> Result<(), &'static str> {
    let base = 0x0000_0082_0000_0000u64;
    let young_dirty = PageMarks::YOUNG.with(PageMarks::DIRTY);
    let left = region(
        base,
        3,
        RegionPerms(ANON_RW.0 | RegionPerms::SOFT_CLEAN.0),
        2,
        &[(1, 0x61_000, young_dirty)],
    )?;
    let right = region(
        base + 3 * PAGE,
        70,
        RegionPerms(ANON_RW.0 | RegionPerms::COW.0),
        68,
        &[
            (0, 0x62_000, PageMarks::SOFT_DIRTY),
            (66, 0x63_000, PageMarks::LAZY_FREE),
            // A slot reserved for a page in flight (fault, swap).
            (67, 0, PageMarks::NONE),
        ],
    )?;
    let mut table = table_of(alloc::vec![left, right])?;
    let placement = resident_frame_placement(&table);
    let acct = table.acct;
    table.merge_range(base, base + 73 * PAGE, &|_| true);
    let merged = table.get(base).ok_or("the left VMA is gone")?;
    if table.iter().count() != 1 || merged.len != 73 * PAGE {
        return Err("two compatible sparse VMAs did not merge");
    }
    if resident_frame_placement(&table) != placement {
        return Err("a merge moved a frame to another page");
    }
    if merged.phys.len() != 3 + 68
        || merged.phys.marks(1) != young_dirty
        || merged.phys.marks(3) != PageMarks::SOFT_DIRTY
        || merged.phys.marks(69) != PageMarks::LAZY_FREE
        || !merged.phys.indexed().any(|(index, _)| index == 70)
    {
        return Err("a merge lost a mark, a reserved slot or the logical length");
    }
    if !merged.perms.contains(RegionPerms::COW) || merged.perms.contains(RegionPerms::SOFT_CLEAN) {
        return Err("the sticky flags of the merged VMA are wrong");
    }
    if table.acct != acct || table.debug_recount_acct() != table.acct {
        return Err("a merge changed the accounting");
    }
    Ok(())
}
fn smoke_memory_vma_merge_sparse_keeps_marks() -> TestResult {
    verdict(sparse_keeps_marks())
}
kernel_test_in!(
    "memory/vma_merge",
    smoke_memory_vma_merge_sparse_keeps_marks
);

/// Any difference but in the sticky flags keeps two VMAs apart
/// (`is_mergeable_vma`): protection, lock state, pkey, KSM and madvise flags,
/// a special kind on either side, a VMA that is not ordinary anonymous
/// memory, a gap between them, and a refusal from the layers above (a range
/// policy that differs, `mpol_equal`). Each refusal leaves both VMAs as they
/// were.
fn refuses_incompatible() -> Result<(), &'static str> {
    let base = 0x0000_0082_1000_0000u64;
    let differing = [
        RegionPerms(RegionPerms::READ.0 | RegionPerms::ANON_MERGEABLE.0),
        RegionPerms(ANON_RW.0 | RegionPerms::LOCKED.0),
        ANON_RW.with_pkey(1),
        RegionPerms(ANON_RW.0 | RegionPerms::MERGEABLE.0),
        RegionPerms(ANON_RW.0 | RegionPerms::DONTCOPY.0),
        RegionPerms(ANON_RW.0 | RegionPerms::STACK_GUARD.0),
        RegionPerms(ANON_RW.0 | RegionPerms::SHARED.0),
        RegionPerms(ANON_RW.0 | RegionPerms::FILE_DEMAND.0),
        RW,
    ];
    for right_perms in differing {
        let left = region(base, 2, ANON_RW, 1, &[(0, 0x71_000, PageMarks::NONE)])?;
        let right = region(
            base + 2 * PAGE,
            2,
            right_perms,
            1,
            &[(0, 0x72_000, PageMarks::NONE)],
        )?;
        let mut table = table_of(alloc::vec![left, right])?;
        let shape = table_shape(&table);
        table.merge_range(base, base + 4 * PAGE, &|_| true);
        if table_shape(&table) != shape {
            return Err("VMAs whose flags differ merged");
        }
    }
    // The same flags, but the layers above refuse.
    let left = region(base, 2, ANON_RW, 0, &[])?;
    let right = region(base + 2 * PAGE, 2, ANON_RW, 0, &[])?;
    let mut table = table_of(alloc::vec![left, right])?;
    let shape = table_shape(&table);
    table.merge_range(base, base + 4 * PAGE, &|boundary| {
        boundary != base + 2 * PAGE
    });
    if table_shape(&table) != shape {
        return Err("a merge the hook refused went ahead");
    }
    // The same flags, a page apart.
    let left = region(base, 2, ANON_RW, 0, &[])?;
    let right = region(base + 3 * PAGE, 2, ANON_RW, 0, &[])?;
    let mut table = table_of(alloc::vec![left, right])?;
    let shape = table_shape(&table);
    table.merge_range(base, base + 5 * PAGE, &|_| true);
    if table_shape(&table) != shape {
        return Err("VMAs with a gap between them merged");
    }
    Ok(())
}
fn smoke_memory_vma_merge_refuses_incompatible() -> TestResult {
    verdict(refuses_incompatible())
}
kernel_test_in!(
    "memory/vma_merge",
    smoke_memory_vma_merge_refuses_incompatible
);

/// A merge whose backing cannot grow changes nothing: both VMAs, their
/// backing and the accounting stay as they were.
#[cfg(feature = "kernel-test")]
fn allocation_failure() -> Result<(), &'static str> {
    let base = 0x0000_0082_2000_0000u64;
    let mut left = region(base, 2, ANON_RW, 1, &[(0, 0x81_000, PageMarks::DIRTY)])?;
    let right = region(
        base + 2 * PAGE,
        2,
        ANON_RW,
        1,
        &[(0, 0x82_000, PageMarks::YOUNG)],
    )?;
    left.phys.fail_next_reserve_for_test();
    let mut table = table_of(alloc::vec![left, right])?;
    let shape = table_shape(&table);
    let acct = table.acct;
    table.merge_range(base, base + 4 * PAGE, &|_| true);
    let right = table.get(base + 2 * PAGE).ok_or("the right VMA is gone")?;
    if table_shape(&table) != shape || right.phys.marks(0) != PageMarks::YOUNG || table.acct != acct
    {
        return Err("a merge that could not allocate changed the VMAs");
    }
    Ok(())
}
#[cfg(feature = "kernel-test")]
fn smoke_memory_vma_merge_allocation_failure() -> TestResult {
    verdict(allocation_failure())
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "memory/vma_merge",
    smoke_memory_vma_merge_allocation_failure
);

/// mprotect and mlock split a lazy VMA and their inverses merge it back
/// (`mprotect_fixup`, `mlock_fixup` → `vma_modify_flags`); an mprotect that
/// changes nothing splits nothing.
fn smoke_memory_vma_merge_after_mprotect_and_mlock() -> TestResult {
    let base = VirtAddr::new(0x0000_0082_3000_0000);
    let a = AddressSpace::empty();
    let lazy = Region {
        base,
        len: 8 * PAGE,
        perms: RW,
        phys: RegionBacking::new(),
    };
    if a.map_private_anonymous_region_limited(lazy, false, u64::MAX, true)
        .is_err()
    {
        return TestResult::Fail("mapping the anonymous VMA failed");
    }
    let middle = VirtAddr::new(base.as_u64() + 2 * PAGE);
    let count = || a.region_count();
    if a.mprotect_range(base, 8 * PAGE, RW).is_err() || count() != 1 {
        return TestResult::Fail("an mprotect that changes nothing split the VMA");
    }
    if a.mprotect_range(middle, 2 * PAGE, RegionPerms::READ)
        .is_err()
        || count() != 3
    {
        return TestResult::Fail("mprotect of the middle did not split the VMA");
    }
    if a.mprotect_range(middle, 2 * PAGE, RW).is_err() || count() != 1 {
        return TestResult::Fail("mprotect back did not merge the VMA again");
    }
    // On fault: this address space has no page tables to populate.
    if a.mlock_range_onfault(middle, 2 * PAGE).is_err() || count() != 3 {
        return TestResult::Fail("mlock of the middle did not split the VMA");
    }
    if a.munlock_range(middle, 2 * PAGE).is_err() || count() != 1 {
        return TestResult::Fail("munlock did not merge the VMA again");
    }
    if a.lookup(base)
        .is_none_or(|vma| vma.base != base || vma.len != 8 * PAGE)
    {
        return TestResult::Fail("the merged VMA is not the one that was mapped");
    }
    TestResult::Pass
}
kernel_test_in!(
    "memory/vma_merge",
    smoke_memory_vma_merge_after_mprotect_and_mlock
);

/// glibc's arena (`new_heap`, `grow_heap`): a `PROT_NONE` reservation made
/// read-write in small steps, each touched, ends as one read-write VMA over
/// what was grown and the `PROT_NONE` rest, every page where it was.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_memory_vma_merge_glibc_arena() -> TestResult {
    const BASE: u64 = 0x0000_0071_0000_0000;
    const HEAP: u64 = 64 << 20;
    const STEP: u64 = 33 * PAGE;
    const STEPS: u64 = 24;
    // SAFETY: a fresh user address space; its root is live until dropped.
    let Ok(a) = (unsafe { AddressSpace::new_for_user() }) else {
        return TestResult::Skip("new_for_user failed");
    };
    let before = a.region_count();
    let reservation = Region {
        base: VirtAddr::new(BASE),
        len: HEAP,
        perms: RegionPerms(0),
        phys: RegionBacking::new(),
    };
    if a.map_private_anonymous_region_limited(reservation, false, u64::MAX, true)
        .is_err()
    {
        return TestResult::Fail("mapping the PROT_NONE heap failed");
    }
    let mut touched = Vec::new();
    for step in 0..STEPS {
        let at = BASE + step * STEP;
        if a.mprotect_range(VirtAddr::new(at), STEP, RW).is_err() {
            return TestResult::Fail("growing the heap with mprotect failed");
        }
        for page in [at, at + STEP - PAGE] {
            // SAFETY: the page lies in a read-write VMA of the live root.
            if unsafe { a.demand_alloc_page(VirtAddr::new(page)) }.is_err() {
                return TestResult::Skip("demand fault failed (memory pressure)");
            }
            let Some((_, phys)) = a.page_backing(VirtAddr::new(page)) else {
                return TestResult::Fail("a touched heap page has no backing");
            };
            touched.push((page, phys));
        }
    }
    let grown = STEPS * STEP;
    let heap = a.lookup(VirtAddr::new(BASE));
    let rest = a.lookup(VirtAddr::new(BASE + grown));
    if a.region_count() != before + 2
        || heap.is_none_or(|vma| {
            vma.base.as_u64() != BASE || vma.len != grown || vma.perms.prot_only() != RW
        })
        || rest.is_none_or(|vma| {
            vma.base.as_u64() != BASE + grown
                || vma.len != HEAP - grown
                || vma.perms.prot_only() != RegionPerms(0)
        })
    {
        return TestResult::Fail("the grown heap is not one rw-p VMA and the PROT_NONE rest");
    }
    if touched.iter().any(|&(page, phys)| {
        a.page_backing(VirtAddr::new(page))
            .is_none_or(|(_, now)| now != phys)
    }) {
        return TestResult::Fail("a merge moved a heap page");
    }
    TestResult::Pass
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!("memory/vma_merge", smoke_memory_vma_merge_glibc_arena);
