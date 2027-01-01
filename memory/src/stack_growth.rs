// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references: mm/vma.c (`expand_downwards`, `acct_stack_growth`),
// mm/mmap.c (`expand_stack_locked`, `cmdline_parse_stack_guard_gap`).

//! How a stack grows.
//!
//! A mapping with [`RegionPerms::STACK_SEGMENT`] (`VM_GROWSDOWN`) is as large as the
//! program has used it. An access below it, with no other mapping in between, moves its
//! start down to the page accessed: within the limits of the task, as long as
//! `vm.overcommit_memory` allows the pages, and never closer than `stack_guard_gap` to
//! an accessible mapping below, so that a stack that runs away hits nothing. The pages
//! that the access skipped stay without a frame until something touches them.

use core::sync::atomic::{AtomicU64, Ordering};

use super::{
    AddressSpace, AddressSpaceError, HugeRegion, RegionPerms, RegionTable, StackGrowthLimits,
};
use crate::{VirtAddr, PAGE_SIZE};

/// `stack_guard_gap`, in bytes: 256 pages by default.
static STACK_GUARD_GAP: AtomicU64 = AtomicU64::new(256 * PAGE_SIZE);

/// How far a stack stays away from an accessible mapping below it, and the kernel's
/// own choice of an address from the stack above it.
#[inline]
pub fn stack_guard_gap() -> u64 {
    STACK_GUARD_GAP.load(Ordering::Relaxed)
}

/// Set the gap in pages (the boot parameter `stack_guard_gap=`).
pub fn set_stack_guard_gap(pages: u64) {
    STACK_GUARD_GAP.store(pages.saturating_mul(PAGE_SIZE), Ordering::Relaxed);
}

/// What the growth of a stack was found to be, all of it checked.
#[derive(Clone, Copy, Debug)]
struct StackGrowthPlan {
    /// Where the stack begins afterwards: the page accessed.
    base: u64,
    /// Where it begins now.
    old_base: u64,
    perms: RegionPerms,
}

impl StackGrowthPlan {
    fn bytes(&self) -> u64 {
        self.old_base - self.base
    }
}

/// The end of `region`.
fn end_of(region: &HugeRegion) -> u64 {
    region.base.as_u64().saturating_add(region.len)
}

impl RegionTable {
    /// Where the stack begins that an access to the page `page`, which is in no
    /// mapping, makes grow: the next mapping above it, if that is one.
    fn stack_above(&self, huge: &[HugeRegion], page: u64) -> Option<u64> {
        if self.containing(page).is_some() {
            return None;
        }
        let stack = self
            .successor(page)
            .filter(|region| region.perms.contains(RegionPerms::STACK_SEGMENT))?;
        let base = stack.base.as_u64();
        let between = |region: &HugeRegion| region.base.as_u64() < base && end_of(region) > page;
        (!huge.iter().any(between)).then_some(base)
    }

    /// `expand_downwards` up to where it changes something. `placements` are the
    /// addresses that the kernel has chosen for mappings it is about to make.
    fn stack_growth_plan(
        &self,
        huge: &[HugeRegion],
        placements: &[(u64, u64)],
        page: u64,
        limits: &StackGrowthLimits,
    ) -> Result<StackGrowthPlan, AddressSpaceError> {
        let old_base = self
            .stack_above(huge, page)
            .ok_or(AddressSpaceError::Unmapped)?;
        if page < AddressSpace::COMPAT32_MMAP_MIN_ADDR {
            return Err(AddressSpaceError::OutOfRange);
        }
        if (placements.iter()).any(|&(start, end)| start < old_base && end > page) {
            return Err(AddressSpaceError::Overlap);
        }
        // "Enforce stack_guard_gap": against the mapping right below, unless it is
        // another stack or cannot be accessed.
        let keeps_away = |perms: RegionPerms| {
            perms.prot_only().0 != 0 && !perms.contains(RegionPerms::STACK_SEGMENT)
        };
        let below = (self.predecessor(page).into_iter())
            .map(|region| {
                let end = region.base.as_u64().saturating_add(region.len);
                (end, keeps_away(region.perms))
            })
            .chain((huge.iter()).map(|region| (end_of(region), keeps_away(region.perms))))
            .chain(placements.iter().map(|&(_, end)| (end, true)))
            .filter(|&(end, _)| end <= page)
            .max_by_key(|&(end, _)| end);
        if below.is_some_and(|(end, away)| away && page - end < stack_guard_gap()) {
            return Err(AddressSpaceError::Overlap);
        }

        // `acct_stack_growth`.
        let stack = self.get(old_base).ok_or(AddressSpaceError::Unmapped)?;
        let growth = old_base - page;
        let huge_bytes = (huge.iter()).fold(0u64, |sum, region| sum.saturating_add(region.len));
        let mapped = self.mapped_bytes().saturating_add(huge_bytes);
        if stack.len.saturating_add(growth) > limits.stack_bytes
            || mapped.saturating_add(growth) > limits.address_space_bytes
        {
            return Err(AddressSpaceError::StackLimit);
        }
        // `expand_downwards`: no page belongs below address 0, though the mapping may have
        // been moved up from there.
        if old_base.wrapping_add(stack.phys.home_offset()) < growth {
            return Err(AddressSpaceError::StackLimit);
        }
        if stack.perms.contains(RegionPerms::LOCKED)
            && !limits.bypass_memlock
            && self.locked_bytes().saturating_add(growth) > limits.memlock_bytes
        {
            return Err(AddressSpaceError::LockLimit);
        }
        Ok(StackGrowthPlan {
            base: page,
            old_base,
            perms: stack.perms,
        })
    }

    /// Move the start of the stack at `plan.old_base` down to `plan.base`. The caller
    /// has reserved a node of the index, and holds the pages of `vm_committed_as`.
    fn grow_stack(&mut self, plan: &StackGrowthPlan) {
        let mut stack = self
            .remove(plan.old_base)
            .expect("the stack was there under this lock");
        stack.phys.prepend((plan.bytes() >> 12) as usize);
        stack.base = VirtAddr::new(plan.base);
        stack.len += plan.bytes();
        let replaced = self.insert_reserved(stack);
        debug_assert!(replaced.is_none(), "the stack grew over a mapping");
    }
}

impl AddressSpace {
    /// Whether no page of `[lo, hi)` has a translation. The table of mappings says so,
    /// and a stack is not to take over a page that it does not know of.
    ///
    /// # Safety
    /// `self.root` is a live page table, and the lock of the region table is held.
    unsafe fn is_untranslated(&self, lo: u64, hi: u64) -> bool {
        #[cfg(target_arch = "x86_64")]
        {
            // SAFETY: forwarded caller contract; the walk only reads.
            unsafe { crate::x86_64::paging::range_is_unmapped(self.root, lo, hi) }
        }
        #[cfg(target_arch = "aarch64")]
        {
            // SAFETY: as above, for the live TTBR0 root.
            unsafe { crate::aarch64::paging::range_is_unmapped(self.root, lo, hi) }
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            let _ = (lo, hi);
            false
        }
    }

    /// [`Self::try_grow_stack_with_limits`] without a limit.
    ///
    /// # Safety
    /// As there.
    pub unsafe fn try_grow_stack(&self, vaddr: VirtAddr) -> Result<(), AddressSpaceError> {
        // SAFETY: forwarded caller contract.
        unsafe { self.try_grow_stack_limited(vaddr, StackGrowthLimits::UNLIMITED) }
    }

    /// [`Self::try_grow_stack_with_limits`] with limits that are known already.
    ///
    /// # Safety
    /// As there.
    pub unsafe fn try_grow_stack_limited(
        &self,
        vaddr: VirtAddr,
        limits: StackGrowthLimits,
    ) -> Result<(), AddressSpaceError> {
        // SAFETY: forwarded caller contract.
        unsafe { self.try_grow_stack_with_limits(vaddr, || limits) }
    }

    /// `expand_stack` for an access to `vaddr`, which is in no mapping, and the page
    /// itself. The pages that it skipped are lazy, except in a locked stack, which gets
    /// what it can of them.
    ///
    /// `Unmapped`: there is no stack to grow. That is found out before `limits` is
    /// asked, once and with no lock held, for those of the task that makes the access.
    /// `ReclaimPressure`: the stack has grown, and the access can be made again.
    ///
    /// # Safety
    /// `self.root` is a live page table, and the frame allocator and the kernel's direct
    /// map are up.
    pub unsafe fn try_grow_stack_with_limits(
        &self,
        vaddr: VirtAddr,
        limits: impl FnOnce() -> StackGrowthLimits,
    ) -> Result<(), AddressSpaceError> {
        let page = vaddr.as_u64() & !0xFFF;
        let stack_above = || {
            let huge = self.huge_regions.lock();
            let above = self.regions.lock().stack_above(&huge, page);
            above.ok_or(AddressSpaceError::Unmapped)
        };
        stack_above()?;
        let limits = limits();

        let vma_guard = self.vma_transaction.lock();
        // A mapping that sat below the stack may have an unmap parked there still
        // (see `map_region_inner`), and the stack invalidates nothing. A new one
        // cannot come while the transaction is held.
        let old_base = stack_above()?;
        self.flush_deferred_if_overlapping(page, (old_base - page) >> 12);
        let huge = self.huge_regions.lock();
        let mut regions = self.regions.lock();
        let plan = {
            let placements = self.mmap_placements.lock();
            regions.stack_growth_plan(&huge, &placements, page, &limits)?
        };
        // SAFETY: the root is live by this function's contract, and the lock held.
        if !unsafe { self.is_untranslated(plan.base, plan.old_base) } {
            return Err(AddressSpaceError::NotImplemented);
        }
        regions.try_reserve_nodes(1)?;
        let charge = regions.enough_memory(plan.perms, plan.bytes())?;
        regions.grow_stack(&plan);
        self.settle_commit(&mut regions, charge);
        drop(regions);
        drop(huge);
        // The policy of the mapping is that of its new pages.
        crate::mempolicy::stack_grew(self.identity(), plan.old_base, plan.base);
        drop(vma_guard);

        if plan.perms.contains(RegionPerms::LOCKED)
            && !plan.perms.contains(RegionPerms::LOCK_ONFAULT)
        {
            self.populate_locked_range_best_effort(plan.base, plan.old_base);
        }
        // Where a fault on the page would put it.
        crate::mempolicy::with_mapping_policy(self.identity(), plan.base, || {
            // SAFETY: the stack owns this address now; the rest is this function's
            // contract.
            unsafe { self.demand_alloc_page(VirtAddr::new(plan.base)) }
        })
    }
}

#[cfg(all(
    feature = "kernel-test",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod tests {
    use super::*;
    use crate::address_space::Region;
    use crate::PhysAddr;
    use alloc::vec::Vec;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The ±4 GiB scan crosses two private PML4 slots (2 and 3), clear of
    /// the kernel's high MMIO mappings in slot 1 on x86.
    const STACK: u64 = 0x0000_0180_0200_0000;

    const fn at(pages: i64) -> u64 {
        (STACK as i64 + pages * PAGE_SIZE as i64) as u64
    }

    fn map(
        space: &AddressSpace,
        base: u64,
        pages: u64,
        perms: RegionPerms,
    ) -> Result<(), &'static str> {
        space
            .map_region(Region {
                base: VirtAddr::new(base),
                len: pages * PAGE_SIZE,
                perms,
                phys: alloc::vec![PhysAddr::new(0); pages as usize].into(),
            })
            .map_err(|_| "the mapping was refused")
    }

    fn stack() -> RegionPerms {
        RegionPerms::READ | RegionPerms::WRITE | RegionPerms::STACK_SEGMENT | RegionPerms::ACCOUNT
    }

    /// An access to `address` of `space`, whose root is live as every test's is.
    fn grow(space: &AddressSpace, address: u64) -> Result<(), AddressSpaceError> {
        // SAFETY: the root is live, and the allocator and the direct map are up in the
        // kernel suite.
        unsafe { space.try_grow_stack(VirtAddr::new(address)) }
    }

    fn page_at(space: &AddressSpace, address: u64) -> Option<PhysAddr> {
        #[cfg(target_arch = "aarch64")]
        use crate::aarch64::paging::translate;
        #[cfg(target_arch = "x86_64")]
        use crate::x86_64::paging::translate;
        // SAFETY: the test owns the live root, and nothing changes the tables.
        unsafe { translate(space.root, VirtAddr::new(address)) }
    }

    /// `(start, pages)` of each mapping.
    fn mappings(space: &AddressSpace) -> Vec<(u64, u64)> {
        (space.regions_snapshot().iter())
            .map(|region| (region.base.as_u64(), region.len / PAGE_SIZE))
            .collect()
    }

    /// Run `test` in an address space of its own.
    fn with_space(test: impl FnOnce(&AddressSpace) -> Result<(), &'static str>) -> TestResult {
        // SAFETY: paging and the frame allocator are live in the kernel suite.
        let Ok(space) = (unsafe { AddressSpace::new_for_user() }) else {
            return TestResult::Skip("new_for_user failed");
        };
        match test(&space) {
            Ok(()) => TestResult::Pass,
            Err(why) => TestResult::Fail(why),
        }
    }

    /// The mapping itself grows, as far as the page accessed, which alone gets a frame;
    /// the pages it has keep theirs, and all of it counts as committed.
    fn smoke_stack_grows_to_the_page_accessed() -> TestResult {
        with_space(|space| {
            map(space, at(0), 1, stack() | RegionPerms::EXEC)?;
            // SAFETY: as in `grow`.
            if unsafe { space.demand_alloc_page(VirtAddr::new(at(0))) }.is_err() {
                return Err("the stack got no first page");
            }
            let first = page_at(space, at(0));
            grow(space, at(-70) + 8).map_err(|_| "the stack did not grow")?;
            let lazy = (-69..0).all(|page| page_at(space, at(page)).is_none());
            if page_at(space, at(-70)).is_none() || !lazy {
                return Err("not just the page accessed has a frame");
            }
            // One page at a time, across the blocks of the backing.
            for page in -140..-70 {
                grow(space, at(-211 - page)).map_err(|_| "the stack did not grow by a page")?;
            }
            if mappings(space) != [(at(-140), 141)] || space.committed_pages() != 141 {
                return Err("the stack is not one mapping of the size that counts");
            }
            let region = (space.lookup(VirtAddr::new(at(-1)))).ok_or("the stack is gone")?;
            if region.perms != stack() | RegionPerms::EXEC {
                return Err("the grown stack has other permissions");
            }
            let known = (region.phys.indexed()).filter(|(_, phys)| phys.raw() != 0);
            let mapped = (0..141).filter_map(|page| {
                page_at(space, at(page as i64 - 140)).map(|phys| (page as usize, phys))
            });
            if first.is_none()
                || page_at(space, at(0)) != first
                || !known.map(|(page, phys)| (page, *phys)).eq(mapped)
            {
                return Err("a page of the stack is not where it was");
            }
            Ok(())
        })
    }
    kernel_test_in!("memory/stack", smoke_stack_grows_to_the_page_accessed);

    /// Only an access below a stack, with nothing in between, makes one grow.
    fn smoke_stack_grows_from_the_hole_below_it() -> TestResult {
        with_space(|space| {
            let refused = |address| grow(space, address) == Err(AddressSpaceError::Unmapped);
            if !refused(at(-1)) {
                return Err("a stack grew where there is none");
            }
            map(space, at(0), 2, RegionPerms::READ | RegionPerms::WRITE)?;
            map(space, at(600), 2, RegionPerms(0))?;
            map(space, at(900), 2, stack())?;
            if !refused(at(-1)) || !refused(at(599)) {
                return Err("a mapping grew that is no stack");
            }
            if !refused(at(600)) || !refused(at(900)) || !refused(at(902)) {
                return Err("an access elsewhere made the stack grow");
            }
            grow(space, at(800)).map_err(|_| "the stack did not grow")
        })
    }
    kernel_test_in!("memory/stack", smoke_stack_grows_from_the_hole_below_it);

    /// `stack_guard_gap` keeps a stack from an accessible mapping below it, and the
    /// kernel's choice of an address from the stack.
    fn smoke_stack_keeps_the_guard_gap() -> TestResult {
        let gap = (stack_guard_gap() / PAGE_SIZE) as i64;
        if gap != 256 {
            return TestResult::Fail("the gap is not 256 pages");
        }
        let below = with_space(|space| {
            map(space, at(0), 1, stack())?;
            map(space, at(-400), 1, RegionPerms::READ)?;
            let too_near = at(-399 + gap - 1);
            if grow(space, too_near) != Err(AddressSpaceError::Overlap) {
                return Err("the stack came closer than the gap");
            }
            grow(space, at(-399 + gap)).map_err(|_| "the gap is larger than it should be")?;
            // Without access, a mapping needs no distance.
            let bare = at(-399 + gap - 4);
            map(space, bare, 1, RegionPerms(0))?;
            grow(space, at(-399 + gap - 3)).map_err(|_| "the stack did not reach the mapping")?;
            if grow(space, bare) != Err(AddressSpaceError::Unmapped) {
                return Err("the stack grew into a mapping");
            }
            Ok(())
        });
        let chosen = with_space(|space| {
            let choose = |pages: u64| {
                space.with_vma_transaction(|| {
                    // SAFETY: the transaction is held, and the address given up at once.
                    unsafe { space.mmap_unmapped_candidate_locked(pages * PAGE_SIZE, PAGE_SIZE) }
                        .map(|address| address.as_u64())
                        .map_err(|_| "no address was free")
                })
            };
            let start = choose(1)?;
            let stack_base = start + (gap as u64 + 44) * PAGE_SIZE;
            map(space, stack_base, 1, stack())?;
            if choose(44)? != start || choose(45)? != stack_base + PAGE_SIZE {
                return Err("the kernel chose an address in the gap of a stack");
            }
            Ok(())
        });
        if below != TestResult::Pass {
            return below;
        }
        chosen
    }
    kernel_test_in!("memory/stack", smoke_stack_keeps_the_guard_gap);

    /// `acct_stack_growth`: the limits of the task hold, and a refusal changes nothing.
    fn smoke_stack_growth_has_the_limits_of_the_task() -> TestResult {
        with_space(|space| {
            map(space, at(0), 4, stack() | RegionPerms::LOCKED)?;
            let grow = |limits| {
                // SAFETY: as in `grow`.
                unsafe { space.try_grow_stack_limited(VirtAddr::new(at(-4)), limits) }
            };
            let none = StackGrowthLimits::UNLIMITED;
            let stack_limit = |pages: u64| StackGrowthLimits {
                stack_bytes: pages * PAGE_SIZE,
                ..none
            };
            let total_limit = |pages: u64| StackGrowthLimits {
                address_space_bytes: pages * PAGE_SIZE,
                ..none
            };
            let lock_limit = |pages: u64, bypass_memlock| StackGrowthLimits {
                memlock_bytes: pages * PAGE_SIZE,
                bypass_memlock,
                ..none
            };
            if grow(stack_limit(7)) != Err(AddressSpaceError::StackLimit)
                || grow(total_limit(7)) != Err(AddressSpaceError::StackLimit)
                || grow(lock_limit(7, false)) != Err(AddressSpaceError::LockLimit)
            {
                return Err("the stack grew past a limit of the task");
            }
            if mappings(space) != [(at(0), 4)] || page_at(space, at(-4)).is_some() {
                return Err("a refused access changed the stack");
            }
            // A whole locked stack is populated.
            grow(stack_limit(8)).map_err(|_| "RLIMIT_STACK is less than it says")?;
            if mappings(space) != [(at(-4), 8)]
                || (-4..0).any(|page| page_at(space, at(page)).is_none())
            {
                return Err("the grown part of a locked stack has no pages");
            }
            Ok(())
        })
    }
    kernel_test_in!(
        "memory/stack",
        smoke_stack_growth_has_the_limits_of_the_task
    );

    /// A stack that `mremap` moved up from the first pages of an address space grows as far down
    /// as it could have there (`expand_downwards`).
    fn smoke_stack_that_moved_grows_as_far_as_before() -> TestResult {
        with_space(|space| {
            const PAGES_BELOW: i64 = 32;
            let from = PAGES_BELOW as u64 * PAGE_SIZE;
            map(space, from, 1, stack() | RegionPerms::HAD_PAGES)?;
            let (from, to) = (VirtAddr::new(from), VirtAddr::new(at(0)));
            // SAFETY: the test's own live root, and both ranges are aligned and apart.
            unsafe { space.relocate_region(from, PAGE_SIZE, to, PAGE_SIZE) }
                .map_err(|_| "the stack did not move")?;
            if grow(space, at(-PAGES_BELOW - 1)) != Err(AddressSpaceError::StackLimit)
                || mappings(space) != [(at(0), 1)]
            {
                return Err("the stack grew to where no page can belong");
            }
            grow(space, at(-PAGES_BELOW)).map_err(|_| "the stack did not grow")?;
            if mappings(space) != [(at(-PAGES_BELOW), PAGES_BELOW as u64 + 1)] {
                return Err("the stack is not as large as it should be");
            }
            Ok(())
        })
    }
    kernel_test_in!(
        "memory/stack",
        smoke_stack_that_moved_grows_as_far_as_before
    );

    /// The limits are asked for once, only where there is a stack, and without a lock:
    /// what changes meanwhile counts.
    fn smoke_stack_limits_are_asked_for_without_a_lock() -> TestResult {
        with_space(|space| {
            let asked = core::cell::Cell::new(0);
            let grow = |meanwhile: &dyn Fn()| {
                // SAFETY: as in `grow`.
                unsafe {
                    space.try_grow_stack_with_limits(VirtAddr::new(at(-1)), || {
                        asked.set(asked.get() + 1);
                        meanwhile();
                        StackGrowthLimits::UNLIMITED
                    })
                }
            };
            if grow(&|| {}) != Err(AddressSpaceError::Unmapped) || asked.get() != 0 {
                return Err("limits were asked for though there is no stack");
            }
            map(space, at(0), 1, stack())?;
            let raced = grow(&|| {
                let _ = map(space, at(-2), 1, RegionPerms::READ);
            });
            if raced != Err(AddressSpaceError::Overlap) || asked.get() != 1 {
                return Err("a mapping that came meanwhile was not seen");
            }
            Ok(())
        })
    }
    kernel_test_in!(
        "memory/stack",
        smoke_stack_limits_are_asked_for_without_a_lock
    );

    /// A page that is mapped though no mapping has it is not taken over.
    #[cfg(target_arch = "x86_64")]
    fn smoke_stack_does_not_take_over_a_page() -> TestResult {
        use crate::x86_64::paging::{map_4kb, range_is_unmapped, unmap_4kb, PtFlags};

        with_space(|space| {
            map(space, at(0), 1, stack())?;
            let frame = crate::frame::alloc_user_frame().map_err(|_| "no frame")?;
            let phys = frame.start_address();
            let flags = PtFlags::USER | PtFlags::WRITABLE | PtFlags::NO_EXEC;
            // SAFETY: the test owns the frame and the empty entry.
            if unsafe { map_4kb(space.root, VirtAddr::new(at(-700)), phys, flags) }.is_err() {
                crate::frame::free_frame(frame);
                return Err("setup: the page was not mapped");
            }
            let grown = grow(space, at(-1500));
            let kept = page_at(space, at(-700)) == Some(phys);
            // SAFETY: the root is live, and nothing changes the tables.
            let ranges = unsafe {
                [
                    range_is_unmapped(space.root, at(-(1 << 20)), at(-700)),
                    !range_is_unmapped(space.root, at(-(1 << 20)), at(-699)),
                    range_is_unmapped(space.root, at(-699), at(1 << 20)),
                ]
            };
            // SAFETY: the entry made above goes before its frame does.
            let _ = unsafe { unmap_4kb(space.root, VirtAddr::new(at(-700))) };
            crate::frame::free_frame(frame);
            if grown != Err(AddressSpaceError::NotImplemented) || !kept {
                return Err("the stack took over a page that is not its own");
            }
            if ranges != [true; 3] || mappings(space) != [(at(0), 1)] {
                return Err("an empty range is not known as such");
            }
            Ok(())
        })
    }
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!("memory/stack", smoke_stack_does_not_take_over_a_page);
}
