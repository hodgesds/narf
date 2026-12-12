// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `MADV_DONTFORK` / `MADV_DOFORK`, `MADV_WIPEONFORK` / `MADV_KEEPONFORK` and
//! `MADV_DONTDUMP` / `MADV_DODUMP` against Linux v7.1-rc5 `mm/madvise.c`
//! (`madvise_vma_behavior`, `madvise_walk_vmas`) and what fork makes of the
//! first two (`mm/mmap.c::dup_mmap`).

use super::{
    AddressSpace, AddressSpaceError, HugeRegion, PhysAddr, Region, RegionPerms, VirtAddr,
    VmaFlagAdvice,
};
use narf_kernel_test::{kernel_test_in, TestResult};

const PAGE: u64 = 0x1000;

fn anon(base: u64, pages: u64, perms: RegionPerms) -> Region {
    Region {
        base: VirtAddr::new(base),
        len: pages * PAGE,
        perms,
        phys: alloc::vec![PhysAddr::new(0); pages as usize].into(),
    }
}

fn va(base: u64, page: u64) -> VirtAddr {
    VirtAddr::new(base + page * PAGE)
}

fn perms_at(a: &AddressSpace, v: VirtAddr) -> RegionPerms {
    a.lookup(v).map_or(RegionPerms(0), |region| region.perms)
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn backing(a: &AddressSpace, v: VirtAddr) -> PhysAddr {
    a.page_backing(v).map_or(PhysAddr::new(0), |(_, phys)| phys)
}

/// A user address space with `pages` private anonymous pages at `base`, every
/// one faulted in.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn faulted_space(base: u64, pages: u64) -> Result<AddressSpace, TestResult> {
    // SAFETY: a fresh user address space; its root is live until dropped.
    let a = unsafe { AddressSpace::new_for_user() }
        .map_err(|_| TestResult::Skip("new_for_user failed"))?;
    if a.map_region(anon(base, pages, RegionPerms::READ | RegionPerms::WRITE))
        .is_err()
    {
        return Err(TestResult::Fail("map anonymous region"));
    }
    for page in 0..pages {
        // SAFETY: the page lies in the region just mapped into a live root.
        if unsafe { a.demand_alloc_page(va(base, page)) }.is_err() {
            return Err(TestResult::Skip("demand fault failed (memory pressure)"));
        }
    }
    Ok(a)
}

/// `madvise_vma_behavior` and `madvise_walk_vmas`: each advice's refusals end
/// the walk with EINVAL after the VMAs before were changed, a hole is ENOMEM
/// once the rest is done, a VMA is split only where its flag changes, and a
/// split the driver refuses (`may_split`) is EINVAL.
fn smoke_memory_vma_flags_walk_follows_linux() -> TestResult {
    use VmaFlagAdvice::*;
    const BASE: u64 = 0x0000_0080_00A0_0000;
    const RW: RegionPerms = RegionPerms(RegionPerms::READ.0 | RegionPerms::WRITE.0);
    let a = AddressSpace::empty();
    // [0,2) anonymous | [2,3) VM_SPECIAL | [3,4) hole | [4,5) anonymous |
    // [5,6) shared | [6,7) private file
    let special = RegionPerms(RW.0 | RegionPerms::LOCK_EXEMPT.0);
    let shared = RegionPerms(RW.0 | RegionPerms::SHARED.0);
    let file = RegionPerms(RW.0 | RegionPerms::FILE_DEMAND.0);
    if a.map_region(anon(BASE, 2, RW)).is_err()
        || a.map_region(anon(BASE + 2 * PAGE, 1, special)).is_err()
        || a.map_region(anon(BASE + 4 * PAGE, 1, RW)).is_err()
        || a.map_region(anon(BASE + 5 * PAGE, 1, shared)).is_err()
        || a.map_region(anon(BASE + 6 * PAGE, 1, file)).is_err()
    {
        return TestResult::Fail("map the walk layout");
    }
    let advise = |page: u64, pages: u64, advice| {
        a.madvise_vma_flags(va(BASE, page), pages * PAGE, advice, &[])
    };
    let has = |page: u64, flag: RegionPerms| perms_at(&a, va(BASE, page)).contains(flag);

    if advise(0, 2, DontFork).is_err() || !has(0, RegionPerms::DONTCOPY) {
        return TestResult::Fail("MADV_DONTFORK did not set VM_DONTCOPY");
    }
    if advise(0, 3, DoFork) != Err(AddressSpaceError::OutOfRange)
        || has(0, RegionPerms::DONTCOPY)
        || has(1, RegionPerms::DONTCOPY)
    {
        return TestResult::Fail("MADV_DOFORK must clear before a VM_SPECIAL VMA, then EINVAL");
    }
    if advise(2, 3, DontFork) != Err(AddressSpaceError::Unmapped)
        || !has(2, RegionPerms::DONTCOPY)
        || !has(4, RegionPerms::DONTCOPY)
    {
        return TestResult::Fail(
            "MADV_DONTFORK across a hole must do the mapped VMAs, then ENOMEM",
        );
    }
    if advise(2, 1, DontDump).is_err()
        || !has(2, RegionPerms::DONTDUMP)
        || advise(2, 1, DoDump) != Err(AddressSpaceError::OutOfRange)
        || !has(2, RegionPerms::DONTDUMP)
    {
        return TestResult::Fail("MADV_DODUMP must refuse a VM_SPECIAL VMA");
    }
    if advise(4, 2, WipeOnFork) != Err(AddressSpaceError::OutOfRange)
        || !has(4, RegionPerms::WIPEONFORK)
        || has(5, RegionPerms::WIPEONFORK)
    {
        return TestResult::Fail("MADV_WIPEONFORK must stop at a shared VMA with EINVAL");
    }
    if advise(6, 1, WipeOnFork) != Err(AddressSpaceError::OutOfRange) {
        return TestResult::Fail("MADV_WIPEONFORK must refuse a file's VMA");
    }
    if advise(4, 1, KeepOnFork).is_err() || has(4, RegionPerms::WIPEONFORK) {
        return TestResult::Fail("MADV_KEEPONFORK did not clear VM_WIPEONFORK");
    }
    // A flag that changes over part of a VMA splits it there; one that does
    // not change splits nothing.
    if advise(1, 1, DontDump).is_err()
        || has(0, RegionPerms::DONTDUMP)
        || !has(1, RegionPerms::DONTDUMP)
        || a.lookup(va(BASE, 0)).map(|region| region.len) != Some(PAGE)
    {
        return TestResult::Fail("MADV_DONTDUMP over part of a VMA did not split it");
    }
    if advise(0, 1, KeepOnFork).is_err()
        || a.lookup(va(BASE, 0)).map(|region| region.len) != Some(PAGE)
    {
        return TestResult::Fail("an advice that changes nothing must not fail");
    }
    // The driver of [4,5) refuses every split; a change over all of it needs
    // none.
    let unsplittable = [(BASE + 4 * PAGE, BASE + 5 * PAGE)];
    if a.madvise_vma_flags(va(BASE, 4), PAGE, DontDump, &unsplittable)
        .is_err()
        || !has(4, RegionPerms::DONTDUMP)
    {
        return TestResult::Fail("a change over a whole unsplittable VMA was refused");
    }
    if a.map_region(anon(BASE + 8 * PAGE, 2, RW)).is_err() {
        return TestResult::Fail("map a two-page VMA");
    }
    let unsplittable = [(BASE + 8 * PAGE, BASE + 10 * PAGE)];
    if a.madvise_vma_flags(va(BASE, 9), PAGE, DontFork, &unsplittable)
        != Err(AddressSpaceError::OutOfRange)
        || has(9, RegionPerms::DONTCOPY)
    {
        return TestResult::Fail("a split the driver refuses must be EINVAL");
    }
    if a.madvise_vma_flags(VirtAddr::new(BASE + 1), PAGE, DontFork, &[])
        != Err(AddressSpaceError::AlignmentMismatch)
    {
        return TestResult::Fail("a misaligned start was not EINVAL");
    }
    TestResult::Pass
}
kernel_test_in!("memory", smoke_memory_vma_flags_walk_follows_linux);

/// `dup_mmap` leaves a `VM_DONTCOPY` VMA out of the child, which shares
/// nothing of it, and copies it again after `MADV_DOFORK`.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_memory_dontfork_leaves_vma_out_of_child() -> TestResult {
    const BASE: u64 = 0x0000_0080_00B0_0000;
    let parent = match faulted_space(BASE, 4) {
        Ok(a) => a,
        Err(result) => return result,
    };
    let result = (|| {
        parent
            .madvise_vma_flags(va(BASE, 1), 2 * PAGE, VmaFlagAdvice::DontFork, &[])
            .map_err(|_| "MADV_DONTFORK failed")?;
        // SAFETY: the parent root is live; the child is a fresh address space.
        let child = unsafe { parent.clone_for_fork() }.map_err(|_| "clone_for_fork failed")?;
        if child.lookup(va(BASE, 0)).is_none() || child.lookup(va(BASE, 3)).is_none() {
            return Err("the child lost the VMAs around the VM_DONTCOPY one");
        }
        if child.lookup(va(BASE, 1)).is_some() || child.lookup(va(BASE, 2)).is_some() {
            return Err("the child got a VM_DONTCOPY VMA");
        }
        if backing(&child, va(BASE, 0)) != backing(&parent, va(BASE, 0)) {
            return Err("the child does not share the copied VMA's pages");
        }
        let kept = backing(&parent, va(BASE, 1));
        if kept.raw() == 0 || crate::frame::cow::count(kept) > 1 {
            return Err("fork shared a page of a VM_DONTCOPY VMA");
        }
        drop(child);
        parent
            .madvise_vma_flags(va(BASE, 1), 2 * PAGE, VmaFlagAdvice::DoFork, &[])
            .map_err(|_| "MADV_DOFORK failed")?;
        // SAFETY: as above.
        let child = unsafe { parent.clone_for_fork() }.map_err(|_| "clone_for_fork failed")?;
        if backing(&child, va(BASE, 1)) != kept {
            return Err("after MADV_DOFORK the child did not get the VMA");
        }
        drop(child);
        Ok(())
    })();
    drop(parent);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!("memory", smoke_memory_dontfork_leaves_vma_out_of_child);

/// `VM_WIPEONFORK` gives the child the VMA, keeping the flag, and none of
/// its pages or guard markers: it reads zeroes, and the parent's pages stay
/// its own. After `MADV_KEEPONFORK` the child shares them again.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_memory_wipeonfork_child_reads_zeroes() -> TestResult {
    const BASE: u64 = 0x0000_0080_00C0_0000;
    let parent = match faulted_space(BASE, 3) {
        Ok(a) => a,
        Err(result) => return result,
    };
    let result = (|| {
        let stamped = backing(&parent, va(BASE, 0));
        // SAFETY: the frame backs page 0 of `parent` and is in the direct map.
        unsafe { core::ptr::write_bytes(stamped.kernel_mut_ptr::<u8>(), 0xAB, 4096) };
        parent
            .madvise_guard_install(va(BASE, 2), PAGE)
            .map_err(|_| "guard install failed")?;
        parent
            .madvise_vma_flags(va(BASE, 0), 3 * PAGE, VmaFlagAdvice::WipeOnFork, &[])
            .map_err(|_| "MADV_WIPEONFORK failed")?;
        // SAFETY: the parent root is live; the child is a fresh address space.
        let child = unsafe { parent.clone_for_fork() }.map_err(|_| "clone_for_fork failed")?;
        if !perms_at(&child, va(BASE, 0)).contains(RegionPerms::WIPEONFORK) {
            return Err("the child's VMA lost VM_WIPEONFORK");
        }
        if backing(&child, va(BASE, 0)).raw() != 0 || backing(&child, va(BASE, 1)).raw() != 0 {
            return Err("the child got a page of a VM_WIPEONFORK VMA");
        }
        if child.is_guard_page(va(BASE, 2)) {
            return Err("the child got a guard marker of a VM_WIPEONFORK VMA");
        }
        // SAFETY: page 0 lies in a live region of the child.
        unsafe { child.demand_alloc_page(va(BASE, 0)) }.map_err(|_| "child fault failed")?;
        let fresh = backing(&child, va(BASE, 0));
        // SAFETY: the child's own frame, in the direct map.
        if fresh == stamped || unsafe { fresh.kernel_ptr::<u8>().read() } != 0 {
            return Err("the child does not read zeroes");
        }
        // SAFETY: the parent's frame, in the direct map.
        if unsafe { stamped.kernel_ptr::<u8>().read() } != 0xAB
            || crate::frame::cow::count(stamped) > 1
        {
            return Err("the parent's page did not stay its own");
        }
        drop(child);
        parent
            .madvise_vma_flags(va(BASE, 0), 3 * PAGE, VmaFlagAdvice::KeepOnFork, &[])
            .map_err(|_| "MADV_KEEPONFORK failed")?;
        // SAFETY: as above.
        let child = unsafe { parent.clone_for_fork() }.map_err(|_| "clone_for_fork failed")?;
        if backing(&child, va(BASE, 0)) != stamped || !child.is_guard_page(va(BASE, 2)) {
            return Err("after MADV_KEEPONFORK the child did not get the pages");
        }
        drop(child);
        Ok(())
    })();
    drop(parent);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!("memory", smoke_memory_wipeonfork_child_reads_zeroes);

/// A hugetlb VMA splits on a huge page boundary (`hugetlb_vm_op_split`) and
/// nowhere else; `MADV_DOFORK` refuses it (`VM_DONTEXPAND`), `MADV_DODUMP`
/// takes it, and fork leaves the `VM_DONTCOPY` part out.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_memory_vma_flags_split_hugetlb() -> TestResult {
    use crate::hugepage::{alloc_hugepage_2m, free_hugepage, HugeSize, HUGEPAGE_2M_BYTES};
    const BASE: u64 = 0x0000_0080_4000_0000;
    let Ok(first) = alloc_hugepage_2m() else {
        return TestResult::Skip("no 2 MiB page");
    };
    let Ok(second) = alloc_hugepage_2m() else {
        free_hugepage(first);
        return TestResult::Skip("no second 2 MiB page");
    };
    // SAFETY: kernel tests run with paging live.
    let Ok(a) = (unsafe { AddressSpace::new_for_user() }) else {
        free_hugepage(first);
        free_hugepage(second);
        return TestResult::Skip("new_for_user failed");
    };
    // SAFETY: the root is the fresh space's own; VA and frames are 2 MiB
    // aligned, and the region owns the frames from here on.
    if unsafe {
        a.map_huge_region(HugeRegion {
            base: VirtAddr::new(BASE),
            len: 2 * HUGEPAGE_2M_BYTES,
            perms: RegionPerms::READ | RegionPerms::WRITE,
            size: HugeSize::M2,
            frames: alloc::vec![first, second],
        })
    }
    .is_err()
    {
        free_hugepage(first);
        free_hugepage(second);
        return TestResult::Fail("hugetlb mapping failed");
    }
    let second_half = VirtAddr::new(BASE + HUGEPAGE_2M_BYTES);
    let result = (|| {
        if a.madvise_vma_flags(
            VirtAddr::new(BASE + PAGE),
            PAGE,
            VmaFlagAdvice::DontFork,
            &[],
        ) != Err(AddressSpaceError::OutOfRange)
        {
            return Err("a split off a huge page boundary was not EINVAL");
        }
        a.madvise_vma_flags(second_half, HUGEPAGE_2M_BYTES, VmaFlagAdvice::DontFork, &[])
            .map_err(|_| "MADV_DONTFORK on a huge page boundary failed")?;
        let flags = |base: VirtAddr| {
            a.huge_regions
                .lock()
                .iter()
                .find(|region| region.base == base)
                .map_or(RegionPerms(0), |region| region.perms)
        };
        if flags(VirtAddr::new(BASE)).contains(RegionPerms::DONTCOPY)
            || !flags(second_half).contains(RegionPerms::DONTCOPY)
        {
            return Err("the hugetlb VMA was not split at the boundary");
        }
        if a.madvise_vma_flags(second_half, HUGEPAGE_2M_BYTES, VmaFlagAdvice::DoFork, &[])
            != Err(AddressSpaceError::OutOfRange)
        {
            return Err("MADV_DOFORK must refuse a hugetlb VMA");
        }
        let both = 2 * HUGEPAGE_2M_BYTES;
        if a.madvise_vma_flags(VirtAddr::new(BASE), both, VmaFlagAdvice::DontDump, &[])
            .is_err()
            || a.madvise_vma_flags(VirtAddr::new(BASE), both, VmaFlagAdvice::DoDump, &[])
                .is_err()
        {
            return Err("MADV_DODUMP must take a hugetlb VMA");
        }
        // SAFETY: the root is live; the child is a fresh address space.
        let child = unsafe { a.clone_for_fork() }.map_err(|_| "clone_for_fork failed")?;
        let copied = child.huge_intersects(VirtAddr::new(BASE), HUGEPAGE_2M_BYTES);
        let left_out = !child.huge_intersects(second_half, HUGEPAGE_2M_BYTES);
        drop(child);
        if !copied || !left_out {
            return Err("fork did not leave out exactly the VM_DONTCOPY hugetlb VMA");
        }
        Ok(())
    })();
    drop(a);
    match result {
        Ok(()) => TestResult::Pass,
        Err("clone_for_fork failed") => TestResult::Skip("no 2 MiB page for the child"),
        Err(why) => TestResult::Fail(why),
    }
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!("memory", smoke_memory_vma_flags_split_hugetlb);

/// The first gapless run of VMAs in a range, clipped to it.
fn smoke_memory_next_mapped_span() -> TestResult {
    const BASE: u64 = 0x0000_0080_00D0_0000;
    const RW: RegionPerms = RegionPerms(RegionPerms::READ.0 | RegionPerms::WRITE.0);
    let a = AddressSpace::empty();
    // [0,2) and [2,3) adjacent | [3,5) hole | [5,6)
    if a.map_region(anon(BASE, 2, RW)).is_err()
        || a.map_region(anon(BASE + 2 * PAGE, 1, RegionPerms::READ))
            .is_err()
        || a.map_region(anon(BASE + 5 * PAGE, 1, RW)).is_err()
    {
        return TestResult::Fail("map the layout");
    }
    let at = |page: u64| BASE + page * PAGE;
    if a.next_mapped_span(at(1), at(8)) != Some((at(1), at(3)))
        || a.next_mapped_span(at(3), at(8)) != Some((at(5), at(6)))
        || a.next_mapped_span(at(0), at(2)) != Some((at(0), at(2)))
        || a.next_mapped_span(at(3), at(5)).is_some()
    {
        return TestResult::Fail("next_mapped_span");
    }
    TestResult::Pass
}
kernel_test_in!("memory", smoke_memory_next_mapped_span);
