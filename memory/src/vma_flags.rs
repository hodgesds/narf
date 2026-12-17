// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The `madvise` advices that set or clear a flag of every VMA in their range,
//! Linux v7.1-rc5 `mm/madvise.c` (`madvise_vma_behavior`, `madvise_update_vma`,
//! `madvise_walk_vmas`): `MADV_DONTFORK` / `MADV_DOFORK` (`VM_DONTCOPY`),
//! `MADV_WIPEONFORK` / `MADV_KEEPONFORK` (`VM_WIPEONFORK`) and `MADV_DONTDUMP`
//! / `MADV_DODUMP` (`VM_DONTDUMP`). Fork reads the first two
//! ([`AddressSpace::clone_for_fork`]), a core dump the last.
//!
//! Also the split of a hugetlb VMA (`hugetlb_vm_op_split`), which a flag
//! change over part of one needs.

use alloc::vec::Vec;

use super::{
    vma_is_special, vma_merge_allowed, AddressSpace, AddressSpaceError, HugeRegion, RegionPerms,
};
use crate::VirtAddr;

/// A `madvise` advice that sets or clears a flag of every VMA in its range.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VmaFlagAdvice {
    /// `MADV_DONTFORK`: set `VM_DONTCOPY`.
    DontFork,
    /// `MADV_DOFORK`: clear `VM_DONTCOPY`. A `VM_SPECIAL` VMA refuses.
    DoFork,
    /// `MADV_WIPEONFORK`: set `VM_WIPEONFORK`. Only private anonymous memory
    /// takes it: a VMA with a file or `VM_SHARED` refuses.
    WipeOnFork,
    /// `MADV_KEEPONFORK`: clear `VM_WIPEONFORK`.
    KeepOnFork,
    /// `MADV_DONTDUMP`: set `VM_DONTDUMP`.
    DontDump,
    /// `MADV_DODUMP`: clear `VM_DONTDUMP`. A `VM_SPECIAL` VMA that is not
    /// hugetlb refuses.
    DoDump,
}

impl VmaFlagAdvice {
    /// The flag, and whether the advice sets it.
    fn flag(self) -> (RegionPerms, bool) {
        match self {
            Self::DontFork => (RegionPerms::DONTCOPY, true),
            Self::DoFork => (RegionPerms::DONTCOPY, false),
            Self::WipeOnFork => (RegionPerms::WIPEONFORK, true),
            Self::KeepOnFork => (RegionPerms::WIPEONFORK, false),
            Self::DontDump => (RegionPerms::DONTDUMP, true),
            Self::DoDump => (RegionPerms::DONTDUMP, false),
        }
    }

    /// Whether `madvise_vma_behavior` refuses a VMA with `perms` (`EINVAL`)
    /// before it changes anything. A hugetlb VMA has a file and is
    /// `VM_DONTEXPAND`, so `VM_SPECIAL` for `MADV_DOFORK`; `MADV_DODUMP`
    /// excepts it by name. No VMA is `VM_DROPPABLE`, which `MADV_KEEPONFORK`
    /// and `MADV_DODUMP` refuse too: NARF refuses `MAP_DROPPABLE`.
    fn refuses(self, perms: RegionPerms, hugetlb: bool) -> bool {
        match self {
            Self::DoFork => hugetlb || vma_is_special(perms),
            Self::WipeOnFork => {
                hugetlb
                    || perms.contains(RegionPerms::SHARED)
                    || perms.contains(RegionPerms::FILE_DEMAND)
            }
            Self::DoDump => !hugetlb && vma_is_special(perms),
            Self::DontFork | Self::KeepOnFork | Self::DontDump => false,
        }
    }
}

/// `__split_vma` of the hugetlb VMA with `addr` strictly inside, if there is
/// one: two VMAs, each with its own huge pages, and no leaf changes.
/// `hugetlb_vm_op_split` refuses an `addr` off a huge page boundary
/// (`OutOfRange`, which is `EINVAL`). The table is not kept in address order.
pub(super) fn split_huge_region_at(
    huge: &mut Vec<HugeRegion>,
    addr: u64,
) -> Result<(), AddressSpaceError> {
    let Some(index) = huge
        .iter()
        .position(|r| r.base.as_u64() < addr && addr < r.base.as_u64().saturating_add(r.len))
    else {
        return Ok(());
    };
    let base = huge[index].base.as_u64();
    let page = huge[index].size.bytes();
    if (addr - base) % page != 0 {
        return Err(AddressSpaceError::OutOfRange);
    }
    huge.try_reserve(1)
        .map_err(|_| AddressSpaceError::AllocationFailed)?;
    let tail = huge[index].try_split_off(((addr - base) / page) as usize)?;
    huge.push(tail);
    Ok(())
}

impl AddressSpace {
    /// `madvise_walk_vmas` with an advice that changes VMA flags: in address
    /// order, each VMA of `[base, base + len)` gets `advice`, split at the
    /// range's ends where its flag changes. The first VMA the advice refuses
    /// ends the walk with `OutOfRange` (`EINVAL`), the VMAs before it changed,
    /// as does the first that needs a split it refuses: a hugetlb VMA cut off
    /// a huge page boundary, or one of `unsplittable`, the `[base, end)` of
    /// the mappings whose driver refuses every split (`vm_ops->may_split`). A
    /// hole is `Unmapped` (`ENOMEM`) once the rest is done. A split that cannot
    /// get memory ends the walk with `AllocationFailed`, which `madvise`
    /// reports as `EAGAIN`.
    ///
    /// A misaligned `base` is `AlignmentMismatch`; `len` rounds up.
    pub fn madvise_vma_flags(
        &self,
        base: VirtAddr,
        len: u64,
        advice: VmaFlagAdvice,
        unsplittable: &[(u64, u64)],
    ) -> Result<(), AddressSpaceError> {
        let (lo, hi) = Self::advice_range(base, len)?;
        if lo == hi {
            return Ok(());
        }
        let (flag, set) = advice.flag();
        let refuses_split = |at: u64| {
            unsplittable
                .iter()
                .any(|&(start, end)| start < at && at < end)
        };
        let _vma_guard = self.vma_transaction.lock();
        let mut huge = self.huge_regions.lock();
        let mut regions = self.regions.lock();
        // The VMAs of the range in address order: their part of it, and
        // whether they are hugetlb ones.
        let mut vmas: Vec<(u64, u64, bool)> = Vec::new();
        let overlaps = |r: &HugeRegion| r.base.as_u64() < hi && lo < r.base.as_u64() + r.len;
        let count =
            regions.overlapping(lo, hi).count() + huge.iter().filter(|r| overlaps(r)).count();
        vmas.try_reserve_exact(count)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        for region in regions.overlapping(lo, hi) {
            let start = region.base.as_u64().max(lo);
            let end = region.base.as_u64().saturating_add(region.len).min(hi);
            vmas.push((start, end, false));
        }
        for region in huge.iter().filter(|r| overlaps(r)) {
            let start = region.base.as_u64().max(lo);
            let end = (region.base.as_u64() + region.len).min(hi);
            vmas.push((start, end, true));
        }
        vmas.sort_unstable_by_key(|&(start, _, _)| start);

        let mut cursor = lo;
        let mut hole = false;
        for (start, end, hugetlb) in vmas {
            hole |= start > cursor;
            cursor = end;
            let perms = if hugetlb {
                huge.iter()
                    .find(|r| r.base.as_u64() <= start && start < r.base.as_u64() + r.len)
                    .map(|r| r.perms)
            } else {
                regions.containing(start).map(|r| r.perms)
            }
            .ok_or(AddressSpaceError::Unmapped)?;
            if advice.refuses(perms, hugetlb) {
                return Err(AddressSpaceError::OutOfRange);
            }
            if perms.contains(flag) == set {
                continue;
            }
            // `vma_modify` splits at the start first, then at the end.
            if refuses_split(start) || refuses_split(end) {
                return Err(AddressSpaceError::OutOfRange);
            }
            if !hugetlb {
                Self::set_region_flag_range(&mut regions, start, end, flag, set, &|boundary| {
                    vma_merge_allowed(self.identity(), boundary)
                })?;
                continue;
            }
            split_huge_region_at(&mut huge, start)?;
            split_huge_region_at(&mut huge, end)?;
            let region = huge
                .iter_mut()
                .find(|r| r.base.as_u64() == start)
                .ok_or(AddressSpaceError::Unmapped)?;
            if set {
                region.perms.0 |= flag.0;
            } else {
                region.perms.0 &= !flag.0;
            }
        }
        if hole || cursor < hi {
            Err(AddressSpaceError::Unmapped)
        } else {
            Ok(())
        }
    }

    /// Split the VMA that `at` lies strictly inside at `at`, changing nothing
    /// else: Linux `split_vma`, as `mbind_range` makes one where a range
    /// policy starts or ends (`vma_modify_policy`). A hugetlb VMA refuses a
    /// split off its huge page boundary (`hugetlb_vm_op_split`):
    /// [`AddressSpaceError::OutOfRange`]. Nothing changes on an error, and
    /// nothing needs to where `at` starts a VMA or lies in none.
    ///
    /// # Safety
    /// The caller holds [`Self::with_vma_transaction`].
    pub unsafe fn split_vma_locked(&self, at: u64) -> Result<(), AddressSpaceError> {
        if at & 0xFFF != 0 {
            return Err(AddressSpaceError::OutOfRange);
        }
        let mut huge = self.huge_regions.lock();
        let mut regions = self.regions.lock();
        if huge
            .iter()
            .any(|r| r.base.as_u64() < at && at < r.base.as_u64() + r.len)
        {
            return split_huge_region_at(&mut huge, at);
        }
        let split = match regions.containing(at) {
            Some(region) if region.base.as_u64() < at => {
                let end = region.base.as_u64().saturating_add(region.len);
                super::prepare_region_split(region, at, end, region.perms)?
            }
            _ => return Ok(()),
        };
        regions.try_reserve_nodes(1)?;
        // Allocation-free from here: removing the source supplies its index
        // node, and the head's was reserved.
        assert!(regions.remove(split.source_base).is_some());
        if let Some(head) = split.head {
            assert!(regions.insert_reserved(head).is_none());
        }
        assert!(regions.insert_reserved(split.middle).is_none());
        Ok(())
    }

    /// Merge the base-page VMAs at every boundary in `[lo, hi]`, both ends
    /// included, wherever their flags and the merge hook
    /// ([`super::install_vma_merge_hook`]) allow it: Linux `vma_modify`
    /// merging what a change over `[lo, hi)` that the layers above keep (a
    /// range policy, `vma_modify_policy`) left equal. Costs the backing slots
    /// of each VMA merged into the one before it; a VMA whose backing cannot
    /// grow stays apart.
    ///
    /// # Safety
    /// The caller holds [`Self::with_vma_transaction`], and no lock that the
    /// merge hook takes.
    pub unsafe fn merge_vmas_locked(&self, lo: u64, hi: u64) {
        let id = self.identity();
        self.regions
            .lock()
            .merge_range(lo, hi, &|boundary| vma_merge_allowed(id, boundary));
    }

    /// The start of the VMA, base-page or hugetlb, that `at` lies in.
    pub fn vma_start(&self, at: u64) -> Option<u64> {
        let huge = self.huge_regions.lock();
        if let Some(region) = huge
            .iter()
            .find(|r| r.base.as_u64() <= at && at < r.base.as_u64() + r.len)
        {
            return Some(region.base.as_u64());
        }
        drop(huge);
        self.regions
            .lock()
            .containing(at)
            .map(|region| region.base.as_u64())
    }

    /// The first part of `[lo, hi)` that VMAs map without a gap, clipped to
    /// the range: `[start, end)`, which may span several VMAs, or `None` where
    /// nothing in the range is mapped.
    pub fn next_mapped_span(&self, lo: u64, hi: u64) -> Option<(u64, u64)> {
        if lo >= hi {
            return None;
        }
        let huge = self.huge_regions.lock();
        let regions = self.regions.lock();
        // The first VMA that ends after `at` and starts before `hi`.
        let first_from = |at: u64| {
            let regular = regions
                .overlapping(at, hi)
                .next()
                .map(|r| (r.base.as_u64(), r.base.as_u64().saturating_add(r.len)));
            let hugetlb = huge
                .iter()
                .filter(|r| r.base.as_u64() < hi && at < r.base.as_u64() + r.len)
                .map(|r| (r.base.as_u64(), r.base.as_u64() + r.len))
                .min();
            match (regular, hugetlb) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            }
        };
        let (start, mut end) = first_from(lo)?;
        while end < hi {
            match first_from(end) {
                Some((next, next_end)) if next == end => end = next_end,
                _ => break,
            }
        }
        Some((start.max(lo), end.min(hi)))
    }

    /// `[base, end)` of every VMA that `VM_DONTCOPY` keeps out of a fork child,
    /// in address order. The caller holds the VMA transaction and both region
    /// locks, which `regions` and `huge` are.
    pub(super) fn dont_copy_spans(
        regions: &super::RegionTable,
        huge: &[HugeRegion],
    ) -> Result<Vec<(u64, u64)>, AddressSpaceError> {
        let span = |base: VirtAddr, len: u64| (base.as_u64(), base.as_u64().saturating_add(len));
        let dont_copy = |perms: RegionPerms| perms.contains(RegionPerms::DONTCOPY);
        let count = regions.iter().filter(|r| dont_copy(r.perms)).count()
            + huge.iter().filter(|r| dont_copy(r.perms)).count();
        let mut spans = Vec::new();
        spans
            .try_reserve_exact(count)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        spans.extend(
            regions
                .iter()
                .filter(|r| dont_copy(r.perms))
                .map(|r| span(r.base, r.len)),
        );
        spans.extend(
            huge.iter()
                .filter(|r| dont_copy(r.perms))
                .map(|r| span(r.base, r.len)),
        );
        spans.sort_unstable();
        Ok(spans)
    }
}
