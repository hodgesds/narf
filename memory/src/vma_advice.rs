// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The `madvise(2)` advice a mapping keeps: Linux `VM_DONTCOPY`,
//! `VM_WIPEONFORK` and `VM_DONTDUMP` (`mm/madvise.c`, `madvise_vma_behavior`).
//!
//! They are flags of the mapping, so they go where it goes: a split leaves
//! them on every piece, `mremap` and `fork` copy them, an unmap ends them, and
//! a mapping made later at the same address starts without them.

use alloc::vec::Vec;

use super::{AddressSpace, AddressSpaceError, HugeRegion, RegionPerms, RegionTable};
use crate::VirtAddr;

/// Advice that sets or clears a flag of every mapping in a range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmaAdvice {
    /// `MADV_DONTFORK`: a fork child does not get the mapping.
    DontFork,
    /// `MADV_DOFORK`.
    DoFork,
    /// `MADV_WIPEONFORK`: a fork child gets the mapping without its contents.
    WipeOnFork,
    /// `MADV_KEEPONFORK`.
    KeepOnFork,
    /// `MADV_DONTDUMP`: a core dump leaves the contents out.
    DontDump,
    /// `MADV_DODUMP`.
    DoDump,
}

impl VmaAdvice {
    /// The flag, and whether the advice sets it.
    pub const fn flag(self) -> (RegionPerms, bool) {
        match self {
            Self::DontFork => (RegionPerms::DONT_FORK, true),
            Self::DoFork => (RegionPerms::DONT_FORK, false),
            Self::WipeOnFork => (RegionPerms::WIPE_ON_FORK, true),
            Self::KeepOnFork => (RegionPerms::WIPE_ON_FORK, false),
            Self::DontDump => (RegionPerms::DONT_DUMP, true),
            Self::DoDump => (RegionPerms::DONT_DUMP, false),
        }
    }

    /// Whether `madvise_vma_behavior` returns `EINVAL` for a base-page mapping
    /// with `perms`: `MADV_WIPEONFORK` for one of a file or a shared one,
    /// `MADV_DODUMP` for a `VM_SPECIAL` one.
    fn refused_by(self, perms: RegionPerms) -> bool {
        match self {
            Self::WipeOnFork => {
                perms.contains(RegionPerms::SHARED) || perms.contains(RegionPerms::FILE_DEMAND)
            }
            Self::DoDump => {
                perms.contains(RegionPerms::LOCK_EXEMPT)
                    && !perms.contains(RegionPerms::SYSV_SHM)
                    && !perms.contains(RegionPerms::STACK_GUARD)
            }
            _ => false,
        }
    }
}

/// Whether a fork child gets a mapping with `perms` empty. The kernel's own
/// special mappings (the vDSO) are filled again on Linux, so they keep their
/// pages.
pub(super) fn wiped_on_fork(perms: RegionPerms) -> bool {
    perms.contains(RegionPerms::WIPE_ON_FORK)
        && !perms.contains(RegionPerms::SHARED)
        && !perms.contains(RegionPerms::FILE_DEMAND)
        && !perms.contains(RegionPerms::LOCK_EXEMPT)
}

/// The last `count` items of `items`, taken out of it.
fn take_tail<T>(items: &mut Vec<T>, count: usize) -> Result<Vec<T>, AddressSpaceError> {
    let mut tail = Vec::new();
    tail.try_reserve_exact(count)
        .map_err(|_| AddressSpaceError::AllocationFailed)?;
    let first = items.len().saturating_sub(count);
    tail.extend(items.drain(first..));
    Ok(tail)
}

impl AddressSpace {
    /// `madvise_vma_behavior` for `[lo, hi)`: set or clear the advice's flag on
    /// the mapped parts, in address order, cutting the first and last mapping
    /// where the range ends inside them. Holes are the caller's to report.
    ///
    /// - `AlignmentMismatch` (`EINVAL`) at the first mapping the advice is not
    ///   for, and where the range ends inside a huge page of a hugetlb mapping
    ///   it changes. The mappings before it have the flag then.
    /// - `MappingLimit` and `AllocationFailed` (`EAGAIN`) when a cut would go
    ///   over `vm.max_map_count` or has no memory.
    ///
    /// # Safety
    /// The caller must hold [`Self::with_vma_transaction`].
    pub unsafe fn advise_vmas_locked(
        &self,
        lo: u64,
        hi: u64,
        advice: VmaAdvice,
    ) -> Result<(), AddressSpaceError> {
        let (flag, set) = advice.flag();
        let mut huge = self.huge_regions.lock();
        let mut regions = self.regions.lock();
        let mut refused = regions
            .overlapping(lo, hi)
            .find(|region| advice.refused_by(region.perms))
            .map(|region| region.base.as_u64().max(lo));
        for region in huge.iter() {
            let base = region.base.as_u64();
            let end = base.saturating_add(region.len);
            if end <= lo || base >= hi || region.perms.contains(flag) == set {
                continue;
            }
            let inside = |at: u64| base < at && at < end && at & (region.size.bytes() - 1) != 0;
            if advice == VmaAdvice::WipeOnFork || inside(lo) || inside(hi) {
                let at = base.max(lo);
                refused = Some(refused.map_or(at, |first| first.min(at)));
            }
        }
        let end = refused.unwrap_or(hi);
        if lo < end {
            Self::set_region_flag_range(&mut regions, huge.len(), lo, end, flag, set)?;
            Self::set_huge_flag_range(&mut huge, &mut regions, lo, end, flag, set)?;
        }
        match refused {
            Some(_) => Err(AddressSpaceError::AlignmentMismatch),
            None => Ok(()),
        }
    }

    /// [`Self::set_region_flag_range`] for hugetlb mappings. An end of the range
    /// inside one that it changes is at a huge page's boundary.
    fn set_huge_flag_range(
        huge: &mut Vec<HugeRegion>,
        regions: &mut RegionTable,
        lo: u64,
        hi: u64,
        flag: RegionPerms,
        set: bool,
    ) -> Result<(), AddressSpaceError> {
        let mut index = 0;
        while index < huge.len() {
            let base = huge[index].base.as_u64();
            let end = base.saturating_add(huge[index].len);
            if end <= lo || base >= hi || huge[index].perms.contains(flag) == set {
                index += 1;
                continue;
            }
            // Cut off what is after the range first, then what is before it;
            // each pass makes one cut and looks at the entry again.
            let cut = if end > hi {
                hi
            } else if base < lo {
                lo
            } else {
                let region = &mut huge[index];
                region.perms = if set {
                    region.perms | flag
                } else {
                    RegionPerms(region.perms.0 & !flag.0)
                };
                index += 1;
                continue;
            };
            if !regions.room_for(huge.len(), 1) {
                return Err(AddressSpaceError::MappingLimit);
            }
            huge.try_reserve(1)
                .map_err(|_| AddressSpaceError::AllocationFailed)?;
            let region = &mut huge[index];
            let pages = ((end - cut) / region.size.bytes()) as usize;
            let frames = take_tail(&mut region.frames, pages)?;
            region.len = cut - base;
            let tail = HugeRegion {
                base: VirtAddr::new(cut),
                index: region
                    .index
                    .wrapping_add((cut - base) / region.size.bytes()),
                len: end - cut,
                perms: region.perms,
                size: region.size,
                frames,
            };
            huge.push(tail);
        }
        Ok(())
    }

    /// `[base, end)` of the first mapping that ends after `from` and has every
    /// flag of `flags`, not before `from`.
    pub fn next_mapping_with(&self, from: u64, flags: RegionPerms) -> Option<(u64, u64)> {
        let huge = self.huge_regions.lock();
        let regions = self.regions.lock();
        let regular = regions
            .overlapping(from, u64::MAX)
            .find(|region| region.perms.contains(flags))
            .map(|region| (region.base.as_u64(), region.len));
        huge.iter()
            .filter(|region| {
                region.perms.contains(flags)
                    && region.base.as_u64().saturating_add(region.len) > from
            })
            .map(|region| (region.base.as_u64(), region.len))
            .chain(regular)
            .min()
            .map(|(base, len)| (base.max(from), base.saturating_add(len)))
    }
}

mod tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;
    use crate::{PhysAddr, Region};

    const PAGE: u64 = 0x1000;
    const BASE: u64 = 0x0000_0080_0410_0000;

    fn at(page: u64) -> u64 {
        BASE + page * PAGE
    }

    /// An address space with `pages` lazy private pages at [`BASE`].
    fn space(pages: u64) -> Result<AddressSpace, TestResult> {
        // SAFETY: a fresh user address space; its root is live until dropped.
        let space = unsafe { AddressSpace::new_for_user() }
            .map_err(|_| TestResult::Skip("new_for_user failed"))?;
        let region = Region {
            base: VirtAddr::new(BASE),
            len: pages * PAGE,
            perms: RegionPerms::READ | RegionPerms::WRITE | RegionPerms::ANON_MERGEABLE,
            phys: alloc::vec![PhysAddr::new(0); pages as usize].into(),
        };
        if space.map_region(region).is_err() {
            return Err(TestResult::Fail("map anonymous region"));
        }
        Ok(space)
    }

    fn advise(space: &AddressSpace, page: u64, pages: u64, advice: VmaAdvice) -> bool {
        space.with_vma_transaction(|| {
            // SAFETY: the VMA transaction is held.
            unsafe { space.advise_vmas_locked(at(page), at(page + pages), advice) }.is_ok()
        })
    }

    fn has(space: &AddressSpace, page: u64, flag: RegionPerms) -> bool {
        space
            .mapping_at(VirtAddr::new(at(page)))
            .is_some_and(|mapping| mapping.perms.contains(flag))
    }

    /// The flags belong to the mapping: they cut it, end with it, and a new
    /// mapping at the same address does not have them.
    fn smoke_memory_vma_advice_goes_with_the_mapping() -> TestResult {
        let space = match space(8) {
            Ok(space) => space,
            Err(result) => return result,
        };
        if !advise(&space, 2, 4, VmaAdvice::DontFork) || !advise(&space, 2, 1, VmaAdvice::DontDump)
        {
            return TestResult::Fail("the advice was refused");
        }
        let flags = [1, 2, 3, 5, 6].map(|page| has(&space, page, RegionPerms::DONT_FORK));
        if flags != [false, true, true, true, false]
            || !has(&space, 2, RegionPerms::DONT_DUMP)
            || has(&space, 3, RegionPerms::DONT_DUMP)
        {
            return TestResult::Fail("the advice is not on the pages of the range");
        }
        if space.next_mapping_with(0, RegionPerms::DONT_FORK) != Some((at(2), at(3)))
            || space.next_mapping_with(at(3), RegionPerms::DONT_FORK) != Some((at(3), at(6)))
            || space
                .next_mapping_with(at(6), RegionPerms::DONT_FORK)
                .is_some()
        {
            return TestResult::Fail("the mappings with the flag were not found");
        }
        if space.punch_fixed(VirtAddr::new(at(2)), 4 * PAGE).is_err() {
            return TestResult::Fail("unmap");
        }
        let again = Region {
            base: VirtAddr::new(at(2)),
            len: 4 * PAGE,
            perms: RegionPerms::READ | RegionPerms::WRITE | RegionPerms::ANON_MERGEABLE,
            phys: alloc::vec![PhysAddr::new(0); 4].into(),
        };
        if space.map_region(again).is_err() {
            return TestResult::Fail("map again");
        }
        if space.next_mapping_with(0, RegionPerms::DONT_FORK).is_some() {
            return TestResult::Fail("a new mapping has the advice of the one before it");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory", smoke_memory_vma_advice_goes_with_the_mapping);

    /// `dup_mmap`: a `VM_DONTCOPY` mapping is not in the child, a
    /// `VM_WIPEONFORK` one is there without its pages, and the parent keeps
    /// both.
    fn smoke_memory_vma_advice_at_fork() -> TestResult {
        let parent = match space(3) {
            Ok(space) => space,
            Err(result) => return result,
        };
        for page in 0..3 {
            // SAFETY: the page lies in the region just mapped into a live root.
            if unsafe { parent.demand_alloc_page(VirtAddr::new(at(page))) }.is_err() {
                return TestResult::Skip("demand fault failed (memory pressure)");
            }
        }
        if !advise(&parent, 1, 1, VmaAdvice::DontFork)
            || !advise(&parent, 2, 1, VmaAdvice::WipeOnFork)
        {
            return TestResult::Fail("the advice was refused");
        }
        // SAFETY: paging is live and `parent` is a well-formed address space.
        let child = match unsafe { parent.clone_for_fork() } {
            Ok(child) => child,
            Err(_) => return TestResult::Skip("clone_for_fork failed"),
        };
        let backed = |space: &AddressSpace, page: u64| {
            space
                .page_backing(VirtAddr::new(at(page)))
                .is_some_and(|(_, phys)| phys.raw() != 0)
        };
        if !backed(&child, 0) {
            return TestResult::Fail("the child lacks an ordinary page");
        }
        if child.mapping_at(VirtAddr::new(at(1))).is_some() {
            return TestResult::Fail("the child has the MADV_DONTFORK mapping");
        }
        if !has(&child, 2, RegionPerms::WIPE_ON_FORK) || backed(&child, 2) {
            return TestResult::Fail("the MADV_WIPEONFORK mapping is not there empty");
        }
        if !(0..3).all(|page| backed(&parent, page)) {
            return TestResult::Fail("the parent lost a page");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory", smoke_memory_vma_advice_at_fork);
}
