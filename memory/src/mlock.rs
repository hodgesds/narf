// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): mm/mlock.c (`mlock_folio`, `munlock_folio`), mm/internal.h
// (`mlock_vma_folio`, `munlock_vma_folio`), mm/rmap.c, mm/mprotect.c (`mprotect_fixup`),
// mm/gup.c (`populate_vma_page_range`).

//! The pages of locked mappings, for `unevictable_pgs_*` in `/proc/vmstat`.
//!
//! That a mapping is locked stands in its region, and reclaim goes by that. The reverse
//! map knows it for each page too ([`crate::rmap::set_locked`]), and so when the first
//! mapping of a page is locked and when the last one is not any more. A page that comes
//! into a locked mapping is marked there under the same hold of the region lock; mlock
//! and munlock go through the pages that are there already. The mark goes with the entry
//! of the reverse map, whatever ends the mapping.

use alloc::vec::Vec;

use super::{user_page_writable, AddressSpace, RegionAcct, RegionPerms};
use crate::{PhysAddr, VirtAddr};

const PAGE: u64 = 4096;
/// Slots looked at under one hold of the region lock.
const SCAN: usize = 512;

impl AddressSpace {
    /// The page at `phys` was mapped at `va`, in a region with `perms`.
    #[inline]
    pub(super) fn mark_if_locked(&self, perms: RegionPerms, phys: PhysAddr, va: u64) {
        if RegionAcct::locked_accountable(perms) {
            crate::rmap::set_locked(phys, self.root, VirtAddr::new(va), true);
        }
    }

    /// Pages were mapped in `[lo, hi)`, which may be locked. The caller does not hold the
    /// region lock.
    pub(super) fn mark_locked_pages(&self, lo: u64, hi: u64) {
        if self.regions.lock().locked_bytes() != 0 {
            self.settle_locked_pages(lo, hi);
        }
    }

    /// The regions in `[lo, hi)` were locked or unlocked: mark the pages that are there.
    /// The caller does not hold the region lock. It is let go in between, and each page
    /// is marked as its region is then, so it does not matter who comes last.
    pub(super) fn settle_locked_pages(&self, lo: u64, hi: u64) {
        let mut at = lo;
        while at < hi {
            let regions = self.regions.lock();
            let mut next = hi;
            let mut left = SCAN;
            'scan: for region in regions.overlapping(at, hi) {
                let base = region.base.as_u64();
                let locked = RegionAcct::locked_accountable(region.perms);
                let first = (at.saturating_sub(base) / PAGE) as usize;
                let last = (hi - base).div_ceil(PAGE) as usize;
                if left == 0 {
                    next = base.max(at);
                    break;
                }
                left -= 1;
                for (index, phys) in region.phys.indexed_range(first, last) {
                    let va = base + index as u64 * PAGE;
                    if left == 0 {
                        next = va;
                        break 'scan;
                    }
                    left -= 1;
                    if phys.raw() != 0 {
                        crate::rmap::set_locked(*phys, self.root, VirtAddr::new(va), locked);
                    }
                }
            }
            drop(regions);
            at = next;
        }
    }

    /// The parts of `[lo, hi)` that are locked and private and may not be written: what
    /// [`Self::populate_to_write`] is for once they may.
    pub fn locked_read_only_parts(&self, lo: u64, hi: u64) -> Vec<(u64, u64)> {
        let mut parts = Vec::new();
        let regions = self.regions.lock();
        if regions.locked_bytes() == 0 {
            return parts;
        }
        for region in regions.overlapping(lo, hi) {
            let perms = region.perms;
            if RegionAcct::locked_accountable(perms)
                && !perms.contains(RegionPerms::WRITE)
                && !perms.contains(RegionPerms::SHARED)
            {
                let base = region.base.as_u64();
                parts.push((base.max(lo), base.saturating_add(region.len).min(hi)));
            }
        }
        parts
    }

    /// `populate_vma_page_range` for `[lo, hi)`, which became writable: bring the pages of
    /// locked private mappings in, and give each that others have too a copy of its own,
    /// so that no write faults for it later. It ends at the first page that cannot be had,
    /// and when `should_abort` says so, which is asked with no lock held.
    pub fn populate_to_write(&self, lo: u64, hi: u64, mut should_abort: impl FnMut() -> bool) {
        if self.root.raw() == 0 || !self.populate_locked_range_until(lo, hi, &mut should_abort) {
            return;
        }
        let mut at = lo;
        while at < hi && !should_abort() {
            let (va, shared) = self.look_for_shared_copy(at, hi);
            at = va;
            if !shared {
                continue;
            }
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            // SAFETY: the live address space of the caller, which holds no lock, as for the
            // pages that were brought in above.
            let own = unsafe { self.user_page_writable_or_resolve(VirtAddr::new(va)) };
            #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
            let own = false;
            if !own {
                return;
            }
            at += PAGE;
        }
    }

    /// The first page of `[lo, hi)` in a locked private mapping that may be written, but
    /// for that others have the page too (`FOLL_WRITE` finds it so). With `false`, where to
    /// look on: only so many are looked at under one hold of the lock.
    fn look_for_shared_copy(&self, lo: u64, hi: u64) -> (u64, bool) {
        let regions = self.regions.lock();
        let mut left = SCAN;
        for region in regions.overlapping(lo, hi) {
            let (base, perms) = (region.base.as_u64(), region.perms);
            let from = base.max(lo);
            if left == 0 {
                return (from, false);
            }
            left -= 1;
            if !RegionAcct::locked_accountable(perms)
                || perms.contains(RegionPerms::LOCK_ONFAULT)
                || !perms.contains(RegionPerms::WRITE)
                || perms.contains(RegionPerms::SHARED)
            {
                continue;
            }
            let first = ((from - base) / PAGE) as usize;
            let last = (hi - base).div_ceil(PAGE) as usize;
            for (index, phys) in region.phys.indexed_range(first, last) {
                let va = base + index as u64 * PAGE;
                if left == 0 {
                    return (va, false);
                }
                left -= 1;
                if phys.raw() != 0 && !user_page_writable(perms, *phys) {
                    return (va, true);
                }
            }
        }
        (hi, false)
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::super::Region;
    use super::*;
    use crate::frame::alloc_user_frame;
    use crate::vmstat::{events, VmEvent};
    use narf_kernel_test::{kernel_test_in, TestResult};

    // Keep materialized pages in x86 PML4[1]'s private first GiB.
    const BASE: u64 = 0x0000_0080_1a00_0000;

    /// How often each of these happened: locked, no more to be reclaimed, unlocked, to be
    /// reclaimed again.
    fn counted() -> [u64; 4] {
        [
            VmEvent::UnevictablePgmlocked,
            VmEvent::UnevictablePgculled,
            VmEvent::UnevictablePgmunlocked,
            VmEvent::UnevictablePgrescued,
        ]
        .map(events)
    }

    fn since(before: [u64; 4]) -> [u64; 4] {
        let now = counted();
        core::array::from_fn(|at| now[at] - before[at])
    }

    /// Whether so many pages were locked and unlocked since `before`. Others may have
    /// made pages meanwhile that reclaim leaves alone for another reason.
    fn is_since(before: [u64; 4], locked: u64, unlocked: u64) -> bool {
        let now = since(before);
        (now[0], now[2]) == (locked, unlocked) && now[1] >= locked && now[3] >= unlocked
    }

    /// A page counts when its first mapping is locked, whether it was there before or came
    /// by a fault, and when none is any more: after munlock, a copy, or the end of the
    /// address space.
    fn smoke_mlocked_pages_count_once_each() -> TestResult {
        const RW: RegionPerms = RegionPerms(RegionPerms::READ.0 | RegionPerms::WRITE.0);
        // SAFETY: paging and the frame allocator are up in kernel tests.
        let Ok(space) = (unsafe { AddressSpace::new_for_user() }) else {
            return TestResult::Skip("new_for_user failed");
        };
        let Ok(frame) = alloc_user_frame() else {
            return TestResult::Skip("no memory");
        };
        // The second page is not there yet.
        let phys = alloc::vec![frame.start_address(), PhysAddr::new(0)];
        let region = Region {
            base: VirtAddr::new(BASE),
            len: 2 * PAGE,
            perms: RW,
            phys: phys.into(),
        };
        if space.map_region(region).is_err() {
            return TestResult::Fail("map_region");
        }
        // SAFETY: the test owns this live address space.
        if unsafe { space.materialize() }.is_err() {
            return TestResult::Fail("materialize");
        }
        let whole = |space: &AddressSpace, lock: bool| {
            let base = VirtAddr::new(BASE);
            if lock {
                space.mlock_range(base, 2 * PAGE).is_ok()
            } else {
                space.munlock_range(base, 2 * PAGE).is_ok()
            }
        };
        let before = counted();
        if !whole(&space, true) || !is_since(before, 2, 0) {
            return TestResult::Fail("mlock does not count the pages that it locks");
        }
        if !whole(&space, true) || !is_since(before, 2, 0) {
            return TestResult::Fail("locked pages count again");
        }
        if !whole(&space, false) || !is_since(before, 2, 2) {
            return TestResult::Fail("munlock does not count the pages");
        }
        if !whole(&space, true) {
            return TestResult::Fail("mlock");
        }
        drop(space);
        if !is_since(before, 4, 4) {
            return TestResult::Fail("locked pages of an address space that ended still count");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/mlock", smoke_mlocked_pages_count_once_each);

    /// A fork child has its pages without owners in the reverse map. In a mapping that it
    /// locked for later (`MLOCK_ONFAULT`) they count once something else than a fault maps
    /// them: `mprotect`, or a moving `mremap`.
    fn smoke_mlocked_pages_of_a_fork_child_count() -> TestResult {
        // SAFETY: paging and the frame allocator are up in kernel tests.
        let Ok(parent) = (unsafe { AddressSpace::new_for_user() }) else {
            return TestResult::Skip("new_for_user failed");
        };
        let (Ok(first), Ok(second)) = (alloc_user_frame(), alloc_user_frame()) else {
            return TestResult::Skip("no memory");
        };
        let (base, len) = (VirtAddr::new(BASE), 2 * PAGE);
        let region = Region {
            base,
            len,
            perms: RegionPerms(RegionPerms::READ.0 | RegionPerms::WRITE.0),
            phys: alloc::vec![first.start_address(), second.start_address()].into(),
        };
        if parent.map_region(region).is_err() {
            return TestResult::Fail("map_region");
        }
        // SAFETY: the test owns this live address space.
        if unsafe { parent.materialize() }.is_err() {
            return TestResult::Fail("materialize");
        }
        for moves in [false, true] {
            // SAFETY: an inactive address space of this test.
            let Ok(child) = (unsafe { parent.clone_for_fork() }) else {
                return TestResult::Fail("fork failed");
            };
            let before = counted();
            if child.mlock_range_onfault(base, len).is_err() || !is_since(before, 0, 0) {
                return TestResult::Fail("pages that the child has not mapped count as locked");
            }
            let mapped = if moves {
                // SAFETY: both ranges are the test's own; the root is live.
                unsafe { child.relocate_region(base, len, VirtAddr::new(BASE + 16 * PAGE), len) }
            } else {
                child.mprotect_range(base, len, RegionPerms::READ)
            };
            if mapped.is_err() || !is_since(before, 2, 0) {
                return TestResult::Fail("pages mapped into a locked mapping do not count");
            }
            drop(child);
            if !is_since(before, 2, 2) {
                return TestResult::Fail("locked pages of a fork child that ended still count");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/mlock", smoke_mlocked_pages_of_a_fork_child_count);

    /// Of a page that two have mapped, the last one who unlocks it counts.
    fn smoke_page_locked_twice_is_unlocked_once() -> TestResult {
        use crate::frame::{alloc_shmem_frame, free_frame};
        use crate::rmap;

        let (one, other) = (PhysAddr::new(0x1000), PhysAddr::new(0x2000));
        let (va, to) = (VirtAddr::new(BASE), VirtAddr::new(BASE + PAGE));
        let culled = events(VmEvent::UnevictablePgculled);
        let (Ok(own), Ok(shmem)) = (alloc_user_frame(), alloc_shmem_frame(None, 0)) else {
            return TestResult::Skip("no memory");
        };
        let made = events(VmEvent::UnevictablePgculled) - culled;
        let mut result = TestResult::Pass;
        // Shared memory without swap is never reclaimed, locked or not.
        for (frame, moves) in [(own, 1), (shmem, 0)] {
            let phys = frame.start_address();
            let before = counted();
            rmap::add(phys, one, va);
            rmap::add(phys, other, va);
            rmap::set_locked(phys, one, va, true);
            rmap::set_locked(phys, other, va, true);
            let twice = since(before);
            rmap::remove(phys, one, va);
            let moved = rmap::move_owner(phys, other, va, to);
            let once = since(before);
            let known =
                rmap::sole_owner(phys).is_some_and(|owner| owner.va.as_u64() == to.as_u64());
            rmap::remove(phys, other, to);
            let none = since(before);
            if twice != [1, moves, 0, 0] || once != twice || !moved || !known {
                result = TestResult::Fail("a page that two have locked does not count once");
            }
            if none != [1, moves, 1, moves] {
                result = TestResult::Fail("a page that nobody has locked any more counts");
            }
        }
        free_frame(own);
        free_frame(shmem);
        if made == 0 {
            return TestResult::Fail("a page of shared memory does not count as unevictable");
        }
        result
    }
    kernel_test_in!("memory/mlock", smoke_page_locked_twice_is_unlocked_once);

    /// A page that several have locked, and that moves to another frame with all of them,
    /// counts as taken from reclaim once there, and not at all if it is shared memory. What
    /// the frame holds is known only after its mappings are.
    fn smoke_locked_shared_page_that_moves_counts_once() -> TestResult {
        use crate::frame::{alloc_shmem_frame, alloc_user_frame_on_strict, free_frame};
        use crate::frame::{node_for_phys, transfer_frame_memcg};
        use crate::rmap;

        let owners = [PhysAddr::new(0x1000), PhysAddr::new(0x2000)];
        let va = VirtAddr::new(BASE);
        let (Ok(own), Ok(shmem)) = (alloc_user_frame(), alloc_shmem_frame(None, 0)) else {
            return TestResult::Skip("no memory");
        };
        let mut result = TestResult::Pass;
        for (frame, moves) in [(own, 1), (shmem, 0)] {
            let from = frame.start_address();
            let Ok(new) = alloc_user_frame_on_strict(node_for_phys(from.raw())) else {
                free_frame(frame);
                result = TestResult::Skip("no memory");
                continue;
            };
            let to = new.start_address();
            let before = counted();
            for owner in owners {
                rmap::add(from, owner, va);
                rmap::set_locked(from, owner, va, true);
            }
            // As `move_shared` does it.
            let gone = rmap::try_prepare_owner_slots(to, 1).is_ok() && rmap::move_all(from, to);
            transfer_frame_memcg(from, to);
            let moved = since(before);
            for owner in owners {
                rmap::remove(to, owner, va);
            }
            let none = since(before);
            free_frame(frame);
            free_frame(new);
            if !gone {
                result = TestResult::Fail("the owners did not go along");
            }
            if moved != [2, 2 * moves, 1, moves] {
                result = TestResult::Fail("a locked page that moved does not count once");
            }
            if none != [2, 2 * moves, 2, 2 * moves] {
                result = TestResult::Fail("a page that moved counts when nobody has it");
            }
        }
        result
    }
    kernel_test_in!(
        "memory/mlock",
        smoke_locked_shared_page_that_moves_counts_once
    );

    /// A write to a page that was shared, and has one owner left, needs no copy and counts.
    fn smoke_page_left_alone_is_reused() -> TestResult {
        // SAFETY: paging and the frame allocator are up in kernel tests.
        let Ok(space) = (unsafe { AddressSpace::new_for_user() }) else {
            return TestResult::Skip("new_for_user failed");
        };
        let Ok(frame) = alloc_user_frame() else {
            return TestResult::Skip("no memory");
        };
        let va = VirtAddr::new(BASE);
        let region = Region {
            base: va,
            len: PAGE,
            perms: RegionPerms(RegionPerms::READ.0 | RegionPerms::WRITE.0 | RegionPerms::COW.0),
            phys: alloc::vec![frame.start_address()].into(),
        };
        if space.map_region(region).is_err() {
            return TestResult::Fail("map_region");
        }
        let before = events(VmEvent::Pgreuse);
        // SAFETY: the test owns this live address space, and the page is there.
        let split = unsafe { space.cow_split_on_write(va) };
        let page = space.lookup(va).map(|region| region.phys[0]);
        if split.is_err() || page != Some(frame.start_address()) {
            return TestResult::Fail("a page with one owner was copied");
        }
        if events(VmEvent::Pgreuse) != before + 1 {
            return TestResult::Fail("pgreuse does not count");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/mlock", smoke_page_left_alone_is_reused);
}
