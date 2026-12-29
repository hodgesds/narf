// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What cuts a hugetlb mapping in parts, and what moves one.
//!
//! A hugetlb mapping is cut between two of its pages only
//! (`mm/hugetlb.c::hugetlb_vm_op_split`). Each part keeps its pages and their
//! places in what is mapped, so nothing is mapped or unmapped by the cut itself.
//! `munmap` and a mapping over a part of one cut it, and so does `mremap`, which
//! moves a part (`mm/hugetlb.c::move_hugetlb_page_tables`).

use alloc::vec::Vec;

use super::{AddressSpace, AddressSpaceError, HugeRegion, RegionMetadata};
use crate::mmu_notifier::MmuNotifierEvent;
use crate::VirtAddr;

/// The range that `region` maps.
fn bounds(region: &HugeRegion) -> (u64, u64) {
    let base = region.base.as_u64();
    (base, base.saturating_add(region.len))
}

/// The mapping that `at` lies inside of, not at its beginning.
fn cut_by(huge: &[HugeRegion], at: u64) -> Option<usize> {
    huge.iter().position(|region| {
        let (base, end) = bounds(region);
        base < at && at < end
    })
}

/// How many mappings the ends of `[lo, hi)` cut: how many more there are when they
/// have been cut. [`AddressSpaceError::AlignmentMismatch`] if an end lies inside a huge
/// page.
pub(super) fn cuts(huge: &[HugeRegion], lo: u64, hi: u64) -> Result<usize, AddressSpaceError> {
    let mut cuts = 0;
    for at in [lo, hi] {
        if let Some(index) = cut_by(huge, at) {
            if (at - bounds(&huge[index]).0) & (huge[index].size.bytes() - 1) != 0 {
                return Err(AddressSpaceError::AlignmentMismatch);
            }
            cuts += 1;
        }
    }
    Ok(cuts)
}

/// Cut the mappings that the ends of `[lo, hi)` lie inside of, which [`cuts`] allows.
///
/// After [`AddressSpaceError::AllocationFailed`] one of them may be cut and the other
/// not. Both still map what they did.
pub(super) fn cut(huge: &mut Vec<HugeRegion>, lo: u64, hi: u64) -> Result<(), AddressSpaceError> {
    for at in [lo, hi] {
        let Some(index) = cut_by(huge, at) else {
            continue;
        };
        let head_len = at - bounds(&huge[index]).0;
        let head_pages = (head_len / huge[index].size.bytes()) as usize;
        let mut frames = Vec::new();
        frames
            .try_reserve_exact(huge[index].frames.len() - head_pages)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        huge.try_reserve(1)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        let head = &mut huge[index];
        frames.extend(head.frames.drain(head_pages..));
        let tail = HugeRegion {
            base: VirtAddr::new(at),
            index: head.index.wrapping_add(head_pages as u64),
            len: head.len - head_len,
            perms: head.perms,
            size: head.size,
            frames,
        };
        head.len = head_len;
        huge.insert(index + 1, tail);
    }
    Ok(())
}

impl AddressSpace {
    /// The page size of the hugetlb mapping at `at`, if there is one.
    pub fn huge_page_size_at(&self, at: VirtAddr) -> Option<u64> {
        let at = at.as_u64();
        self.huge_regions
            .lock()
            .iter()
            .find(|region| {
                let (base, end) = bounds(region);
                base <= at && at < end
            })
            .map(|region| region.size.bytes())
    }

    /// The first mapping, of base pages or of huge ones, that `[base, base + len)`
    /// touches.
    pub fn first_mapping_in(&self, base: VirtAddr, len: u64) -> Option<RegionMetadata> {
        let lo = base.as_u64();
        let hi = lo.checked_add(len)?;
        let huge = self.huge_regions.lock();
        let regions = self.regions.lock();
        let first_huge = huge
            .iter()
            .filter(|region| {
                let (base, end) = bounds(region);
                base < hi && lo < end
            })
            .map(|region| RegionMetadata {
                base: region.base,
                len: region.len,
                perms: region.perms,
                kernel_page_kb: region.size.bytes() >> 10,
            })
            .min_by_key(|region| region.base.as_u64());
        let first = regions
            .overlapping(lo, hi)
            .next()
            .map(|region| RegionMetadata {
                base: region.base,
                len: region.len,
                perms: region.perms,
                kernel_page_kb: 4,
            });
        first
            .into_iter()
            .chain(first_huge)
            .min_by_key(|region| region.base.as_u64())
    }

    /// Whether one hugetlb mapping holds all of `[base, base + len)`.
    ///
    /// # Safety
    /// The caller must hold [`Self::with_vma_transaction`] while it goes by the answer.
    pub unsafe fn huge_mapping_covers_locked(&self, base: VirtAddr, len: u64) -> bool {
        let lo = base.as_u64();
        lo.checked_add(len).is_some_and(|hi| {
            self.huge_regions.lock().iter().any(|region| {
                let (base, end) = bounds(region);
                base <= lo && hi <= end
            })
        })
    }

    /// Move `[old, old + len)`, which lies in one hugetlb mapping, to `new`, where nothing
    /// is mapped. The program finds the same pages there: none is copied, taken from the
    /// pool or given back to it.
    ///
    /// After an error everything is mapped where it was.
    /// [`AddressSpaceError::AlignmentMismatch`] if `old`, its end or `new` lies inside a
    /// huge page, [`AddressSpaceError::Unmapped`] if no hugetlb mapping holds the range.
    ///
    /// # Safety
    /// The caller must hold [`Self::with_vma_transaction`], and [`Self::root`] must be a
    /// live user root which this address space owns.
    pub unsafe fn move_huge_mapping_locked(
        &self,
        old: VirtAddr,
        len: u64,
        new: VirtAddr,
    ) -> Result<(), AddressSpaceError> {
        let (lo, to) = (old.as_u64(), new.as_u64());
        let in_user_half = |base: u64| {
            base.checked_add(len)
                .filter(|end| *end <= Self::USER_HALF_END)
                .ok_or(AddressSpaceError::OutOfRange)
        };
        let (hi, to_end) = (in_user_half(lo)?, in_user_half(to)?);
        // No stale translation of what was mapped at `new` may come back.
        self.flush_deferred_if_overlapping(to, len.div_ceil(0x1000));
        let mut huge = self.huge_regions.lock();
        let page_size = huge
            .iter()
            .find(|region| {
                let (base, end) = bounds(region);
                base <= lo && lo < end && hi <= end
            })
            .map(|region| region.size.bytes())
            .ok_or(AddressSpaceError::Unmapped)?;
        if len == 0 || to & (page_size - 1) != 0 {
            return Err(AddressSpaceError::AlignmentMismatch);
        }
        let cut_count = cuts(&huge, lo, hi)?;
        {
            let regions = self.regions.lock();
            let taken = regions.overlapping(to, to_end).next().is_some()
                || huge.iter().any(|region| {
                    let (base, end) = bounds(region);
                    base < to_end && to < end
                });
            if taken {
                return Err(AddressSpaceError::Overlap);
            }
            if cut_count != 0 && !regions.has_room(huge.len(), cut_count) {
                return Err(AddressSpaceError::MappingLimit);
            }
        }
        cut(&mut huge, lo, hi)?;
        let region = huge
            .iter_mut()
            .find(|region| region.base == old)
            .ok_or(AddressSpaceError::Unmapped)?;
        let (size, pages) = (region.size, region.frames.len() as u64);

        // The new leaves come first: only they need memory, for page tables. Until the
        // old ones are gone both show the same pages.
        region.base = new;
        if let Err((installed, error)) = self.map_new_huge_leaves(region, page_size) {
            for page in 0..installed as u64 {
                let _ = self.unmap_huge_leaf(VirtAddr::new(to + page * page_size), size);
            }
            region.base = old;
            return Err(error);
        }
        // Pins are taken under the lock that is held here: those who watch the old range
        // learn of the move before it is over.
        self.notify_invalidate(lo, hi, MmuNotifierEvent::Unmap);
        for page in 0..pages {
            let _ = self.unmap_huge_leaf(VirtAddr::new(lo + page * page_size), size);
        }
        drop(huge);
        self.bump_mmap_cursor_past(to, len);
        Ok(())
    }
}
