// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The address-space half of swap (`crate::swap`): Linux `try_to_unmap_one`
//! (`mm/rmap.c`), the anonymous part of `shrink_folio_list` (`mm/vmscan.c`)
//! and `do_swap_page` (`mm/memory.c`), v7.1-rc5, written against the region
//! table.
//!
//! A page goes in three steps. Under the region lock of each address space
//! that maps it, found through the reverse map, its leaf becomes a swap entry
//! and the swap cache gets the page; each step ends with the flush that takes
//! the old translation from every CPU and only then drops that mapping's
//! reference. Last, with no lock held, the swap cache writes the page and frees
//! the frame if nobody else has it. A fault in between finds the page in the
//! cache and maps it again; nothing that unmaps, protects or locks a range has
//! to wait for any of it.

use alloc::vec::Vec;

use super::{
    is_device_mapping, leaf_for_access, leaf_marks, take_leaf, AddressSpace, AddressSpaceError,
    PageAccess, PageMarks, RegionPerms, RegionTable,
};
use crate::swap::{SwapBatchReport, SwapError, SwapFolio, SwapLookup, SwapPte};
use crate::{PhysAddr, VirtAddr};

/// Whether reclaim may take the pages of a region with these permissions to
/// swap: private memory that is not locked (`VM_LOCKED` makes
/// `try_to_unmap_one` fail) and is not a device's or the vDSO's. A private
/// mapping of a file is one: its copies are anonymous pages
/// (`folio_test_anon`, `folio_test_swapbacked`), and the file's pages it maps
/// stay ([`AddressSpace::may_swap_frame`]).
pub(super) fn swappable(perms: RegionPerms) -> bool {
    !perms.contains(RegionPerms::LOCKED)
        && !perms.contains(RegionPerms::SHARED)
        && !perms.contains(RegionPerms::SYSV_SHM)
        && !perms.contains(RegionPerms::LOCK_EXEMPT)
        && !is_device_mapping(perms)
        && perms.memory_type() == crate::memtype::MemoryType::WriteBack
}

/// A page of a batch, and what became of it.
struct Victim {
    va: u64,
    frame: PhysAddr,
    /// The slot taken up for it, unless its frame was in the swap cache.
    fresh: Option<SwapPte>,
    /// Its leaf is a swap entry now.
    gone: bool,
}

impl AddressSpace {
    /// Take the leaf of the page at `va`, whose frame is `frame`, and put a
    /// swap entry for it in its place (`try_to_unmap_one`). The entry is that
    /// of the frame in the swap cache, or `fresh`, with which the frame goes
    /// into the cache. Returns the entry and whether `fresh` was used, or
    /// `None` with nothing changed.
    ///
    /// The mapping's reference to `frame` is the caller's to drop once no CPU
    /// has a translation of the old leaf.
    ///
    /// # Safety
    /// `self.root` is live and `table` is this address space's, whose lock is
    /// held. The page is in a [`swappable`] region and maps `frame`.
    unsafe fn unmap_into_swap(
        &self,
        table: &mut RegionTable,
        va: u64,
        frame: PhysAddr,
        fresh: Option<SwapPte>,
    ) -> Option<(SwapPte, bool)> {
        let region = table.containing(va)?;
        let index = ((va - region.base.as_u64()) >> 12) as usize;
        if region.backing_at(index) != frame {
            return None;
        }
        let page = VirtAddr::new(va);
        // Before the leaf goes and the frame is anybody else's.
        self.notify_invalidate(va, va + 4096, crate::mmu_notifier::MmuNotifierEvent::Clear);
        // SAFETY: forwarded; this retires the translation of this CPU.
        let taken = unsafe { take_leaf(self.root, page, frame) };
        let marks = region
            .marks_at(index)
            .with(taken.map_or(PageMarks::NONE, leaf_marks));
        let Some((entry, used)) =
            crate::swap::add_to_swap_cache(frame, fresh, marks.contains(PageMarks::DIRTY))
        else {
            if let Some(taken) = taken {
                // SAFETY: the leaf just taken, which nothing else changed.
                let _ =
                    unsafe { super::put_leaf(self.root, page, region.perms, frame, marks, taken) };
            }
            return None;
        };
        // SAFETY: forwarded; the slot has an owner for this leaf, and the leaf
        // is empty: taken above, or there was none.
        if unsafe { crate::swap::store_swap_entries(self.root, &[page], &[entry]) }.is_err() {
            // No table for a page that had no leaf, and no memory for one:
            // the page stays as it was, and a fresh slot is the caller's again.
            crate::swap::undo_add_to_swap_cache(entry, used);
            return None;
        }
        let region = table
            .containing_backing_mut(va)
            .expect("the region of a locked table");
        region.store_backing(index, PhysAddr::new(0));
        // `pte_swp_mksoft_dirty`: of the page's state the swap entry keeps only
        // this. A lazily freed page is written out only when it was not free
        // to go, and is an ordinary one then (`folio_set_swapbacked`).
        region
            .phys
            .remove_marks(index, PageMarks::ALL.without(PageMarks::SOFT_DIRTY));
        table.acct.note_peak();
        table.acct.resident_pages = table.acct.resident_pages.saturating_sub(1);
        crate::rmap::remove(frame, self.root, page);
        table.swap_pages.insert(va);
        Some((entry, used))
    }

    /// Swap out the private anonymous pages of `[base, base + pages * 4096)`
    /// that are in memory, in one batch: Linux `shrink_folio_list` for a list
    /// of folios that are all mapped here. A page that another address space
    /// maps too goes from there as well, as far as the reverse map knows that
    /// mapping; so does a KSM page, from every mapping of it, and then from
    /// the stable tree. A page that is pinned (`folio_maybe_dma_pinned`) and
    /// one that a write fault is about to copy stay.
    ///
    /// Returns how many frames were freed. A page whose leaves are all swap
    /// entries but which could not be written, or which a mapping that is not
    /// in the reverse map still has, stays in the swap cache and is retried by
    /// [`crate::swap::shrink_swap_cache`].
    ///
    /// # Safety
    /// `self.root` is a live identity-reachable root.
    pub unsafe fn swap_out_private_batch(
        &self,
        base: VirtAddr,
        pages: usize,
    ) -> Result<usize, SwapError> {
        if pages == 0 || pages > crate::swap::swap_batch_pages() || base.as_u64() & 0xfff != 0 {
            return Err(SwapError::InvalidBatch);
        }
        let mut victims: Vec<Victim> = Vec::new();
        victims
            .try_reserve_exact(pages)
            .map_err(|_| SwapError::InvalidBatch)?;
        {
            let table = self.regions.lock();
            for page in 0..pages as u64 {
                let va = base
                    .as_u64()
                    .checked_add(page << 12)
                    .ok_or(SwapError::InvalidBatch)?;
                if table.swap_pages.contains(&va) {
                    continue;
                }
                let region = table.containing(va).ok_or(SwapError::MapFailed)?;
                if !swappable(region.perms) {
                    return Err(SwapError::InvalidBatch);
                }
                let index = ((va - region.base.as_u64()) >> 12) as usize;
                let frame = region.backing_at(index);
                if frame.raw() == 0 || !Self::may_swap_frame(&table, va, frame) {
                    continue;
                }
                victims.push(Victim {
                    va,
                    frame,
                    fresh: None,
                    gone: false,
                });
            }
        }
        if victims.is_empty() {
            return Ok(0);
        }

        // Slots for the pages that are not in the swap cache, charged to the
        // memory cgroups of their pages (`folio_alloc_swap`).
        let mut wanted = Vec::new();
        let mut memcgs = Vec::new();
        for (index, victim) in victims.iter().enumerate() {
            if crate::page_flags::swap_entry(victim.frame).is_none() {
                if wanted.try_reserve(1).is_err() || memcgs.try_reserve(1).is_err() {
                    return Err(SwapError::InvalidBatch);
                }
                wanted.push(index);
                memcgs.push(crate::frame::page_memcg(victim.frame));
            }
        }
        let mut refused = None;
        if !wanted.is_empty() {
            match crate::swap::alloc_slots(&memcgs) {
                Ok(slots) => {
                    for (index, slot) in wanted.into_iter().zip(slots) {
                        victims[index].fresh = slot;
                    }
                }
                Err(error) => refused = Some(error),
            }
        }

        let mut entries: Vec<SwapPte> = Vec::new();
        if entries.try_reserve_exact(victims.len()).is_err() {
            let mut unused: Vec<SwapPte> = victims.iter().filter_map(|v| v.fresh).collect();
            crate::swap::free_slots(&mut unused);
            return Err(SwapError::InvalidBatch);
        }
        let (mut lo, mut hi) = (u64::MAX, 0);
        {
            let mut table = self.regions.lock();
            for victim in &mut victims {
                let va = victim.va;
                let eligible = !table.swap_pages.contains(&va)
                    && table
                        .containing(va)
                        .is_some_and(|region| swappable(region.perms))
                    && Self::may_swap_frame(&table, va, victim.frame);
                if !eligible {
                    continue;
                }
                // SAFETY: the live root under its region lock; the region was
                // checked above and `unmap_into_swap` checks the frame.
                let Some((entry, used)) =
                    (unsafe { self.unmap_into_swap(&mut table, va, victim.frame, victim.fresh) })
                else {
                    continue;
                };
                if used {
                    victim.fresh = None;
                }
                victim.gone = true;
                entries.push(entry);
                lo = lo.min(va);
                hi = hi.max(va + 4096);
            }
        }
        // No CPU has a translation of the old leaves after this, so their
        // mappings' references can go (`try_to_unmap_flush`).
        if lo < hi {
            self.flush_region_broadcast(VirtAddr::new(lo), (hi - lo) >> 12);
        }
        let mut unused: Vec<SwapPte> = Vec::new();
        let _ = unused.try_reserve_exact(victims.len());
        for victim in &victims {
            if let Some(slot) = victim.fresh {
                unused.push(slot);
            }
            if victim.gone {
                crate::frame::free_frame(crate::frame::PhysFrame::new(victim.frame));
            }
        }
        crate::swap::free_slots(&mut unused);
        // Mappings of the pages in other address spaces go too. A KSM page
        // that no mapping has any more leaves the stable tree, whose reference
        // would keep it in memory.
        for victim in victims.iter().filter(|victim| victim.gone) {
            Self::unmap_other_owners(victim.frame);
            if crate::ksm::is_merged(victim.frame) {
                crate::ksm::swapped_out(victim.frame);
            }
        }

        #[cfg(feature = "kernel-test")]
        crate::swap::__run_after_swap_commit();

        // Two pages of the batch that were one KSM page went to one slot.
        entries.sort_unstable_by_key(|entry| (entry.swap_type, entry.offset));
        entries.dedup();
        match (crate::swap::reclaim_pages(&mut entries), refused) {
            // No slot, and no page that had one already.
            (Ok(0), Some(error)) if entries.is_empty() => Err(error),
            (result, _) => result,
        }
    }

    /// Whether the page at `va`, which maps `frame`, may go to swap now: it is
    /// not pinned (`folio_maybe_dma_pinned`), no write fault is copying it, and
    /// every reference to it is a mapping that the reverse map knows, the swap
    /// cache's, or the stable tree's for a KSM page. A fork child that has not
    /// touched the page yet maps it with no reverse map entry; `try_to_unmap`
    /// could not take that mapping, and the page would stay mapped
    /// (`folio_mapped` after it in `shrink_folio_list`), so it is left as it
    /// is.
    ///
    /// A KSM page goes like any other: `try_to_unmap` reaches its mappings
    /// through the stable tree (`rmap_walk_ksm`), which here are in the
    /// reverse map. The page KSM merges zero pages into is the zero page in
    /// Linux, no page of memory, and stays. So does a file's page that a
    /// private mapping maps: it is no anonymous page (`folio_test_anon`), and
    /// its file, not swap, has its contents.
    pub(super) fn may_swap_frame(table: &RegionTable, va: u64, frame: PhysAddr) -> bool {
        let mapped = crate::rmap::owner_count(frame).max(1) as u64;
        let cached = u64::from(crate::swap::in_swap_cache(frame));
        let stable = u64::from(crate::ksm::is_merged(frame));
        !crate::frame::cow::is_pinned(frame)
            && !crate::frame::is_zero_page(frame)
            && !crate::page_flags::is_file(frame)
            && !table.cow_pages.contains_key(&va)
            && u64::from(crate::frame::cow::count(frame)) <= mapped + cached + stable
    }

    /// The rest of `try_to_unmap` for a page that went from one address space:
    /// every other mapping of `frame` that the reverse map knows becomes a swap
    /// entry of the same slot, if its region allows it.
    fn unmap_other_owners(frame: PhysAddr) {
        // The swap cache's reference and this one's: nobody else has it.
        if crate::frame::cow::count(frame) <= 1 {
            return;
        }
        let mut owners: Vec<crate::rmap::Owner> = Vec::new();
        crate::rmap::for_each_owner(frame, |owner| {
            if owners.try_reserve(1).is_ok() {
                owners.push(owner);
            }
        });
        for owner in owners {
            let Some(space) = crate::migrate::resolve_address_space(owner.root) else {
                continue;
            };
            // SAFETY: the resolved address space keeps its root while the
            // `Arc` lives.
            unsafe { space.unmap_alias_into_swap(owner.va.as_u64(), frame) };
        }
    }

    /// One mapping of [`Self::unmap_other_owners`].
    ///
    /// # Safety
    /// `self.root` is live.
    unsafe fn unmap_alias_into_swap(&self, va: u64, frame: PhysAddr) {
        if self.root.raw() == 0 {
            return;
        }
        let gone = {
            let mut table = self.regions.lock();
            let eligible = !table.swap_pages.contains(&va)
                && table
                    .containing(va)
                    .is_some_and(|region| swappable(region.perms))
                && Self::may_swap_frame(&table, va, frame);
            // SAFETY: the live root under its region lock. Without a fresh
            // slot this only shares the one the frame has in the cache.
            eligible && unsafe { self.unmap_into_swap(&mut table, va, frame, None) }.is_some()
        };
        if gone {
            self.flush_region_broadcast(VirtAddr::new(va), 1);
            crate::frame::free_frame(crate::frame::PhysFrame::new(frame));
        }
    }

    /// A fault on the page at `v`, if its leaf is a swap entry: `do_swap_page`.
    /// `None` if it is not, and the fault goes on as a demand fault.
    ///
    /// The page comes from the swap cache, or is read into it first; the
    /// faulting task waits for another task's read of it. It is mapped
    /// writable only if nothing else has the frame (the last swap entry of the
    /// page took it from the cache, nobody pins it and no other mapping has
    /// it); else it is mapped read-only in a copy-on-write region, and a store
    /// copies it. A page read from swap is charged to the memory cgroup that
    /// its slot was charged to (`mem_cgroup_swapin_charge_folio`). `force` is
    /// a remote access to a `PROT_NONE` page, which gets the frame and no leaf.
    ///
    /// # Safety
    /// As [`Self::demand_page_in`].
    pub(super) unsafe fn swap_fault(
        &self,
        v: u64,
        access: PageAccess,
        force: bool,
        fault_task: u64,
    ) -> Option<Result<(), AddressSpaceError>> {
        let (entry, ahead) = {
            let table = self.regions.lock();
            // A guard marker wins over any swap state (see claim_demand_page).
            if table.guard_pages.contains(&v) {
                return Some(Err(AddressSpaceError::GuardPage));
            }
            if !table.swap_pages.contains(&v) {
                return None;
            }
            let Some(region) = table.containing(v) else {
                return Some(Err(AddressSpaceError::Unmapped));
            };
            if region.perms.prot_only().0 == 0 && !force {
                return Some(Err(AddressSpaceError::NotImplemented));
            }
            // Read-ahead: the swapped pages that follow in the region, whose
            // slots are next to each other when they went in one batch.
            let end = region.base.as_u64().saturating_add(region.len);
            let mut ahead: Vec<VirtAddr> = Vec::new();
            let mut cursor = v + 4096;
            while cursor < end
                && ahead.len() + 1 < crate::swap::swap_batch_pages()
                && table.swap_pages.contains(&cursor)
                && ahead.try_reserve(1).is_ok()
            {
                ahead.push(VirtAddr::new(cursor));
                cursor += 4096;
            }
            let Ok(entries) = crate::swap::read_swap_entries(self.root, &[VirtAddr::new(v)]) else {
                return Some(Err(AddressSpaceError::NotImplemented));
            };
            let ahead = crate::swap::read_swap_entries(self.root, &ahead).unwrap_or_default();
            (entries[0], ahead)
        };
        let mut reads: Vec<(SwapPte, PhysAddr)> = Vec::new();
        let expected = match crate::swap::lookup(entry) {
            // The leaf changed: the fault finds out what is there now.
            SwapLookup::Gone => return Some(Ok(())),
            SwapLookup::Reading => return Some(super::demand_wait::wait_for_swap_read(entry)),
            SwapLookup::Cached(frame) => frame,
            SwapLookup::Absent(memcg) => {
                let frame = match Self::alloc_swapin_frame(memcg) {
                    Ok(frame) => frame,
                    Err(error) => return Some(Err(error)),
                };
                if !crate::swap::begin_read(entry, frame) {
                    // Another fault began to read it meanwhile.
                    crate::frame::free_frame(crate::frame::PhysFrame::new(frame));
                    return Some(Ok(()));
                }
                if reads.try_reserve_exact(ahead.len() + 1).is_err() {
                    crate::swap::end_read(&[(entry, frame)], false);
                    return Some(Err(AddressSpaceError::AllocationFailed));
                }
                reads.push((entry, frame));
                for &next in &ahead {
                    let SwapLookup::Absent(memcg) = crate::swap::lookup(next) else {
                        continue;
                    };
                    let Ok(frame) = Self::alloc_swapin_frame(memcg) else {
                        break;
                    };
                    if crate::swap::begin_read(next, frame) {
                        reads.push((next, frame));
                    } else {
                        crate::frame::free_frame(crate::frame::PhysFrame::new(frame));
                    }
                }
                if crate::swap::read_pages(&reads).is_err() {
                    crate::swap::end_read(&reads, false);
                    return Some(Err(AddressSpaceError::OutOfRange));
                }
                frame
            }
        };
        if crate::rmap::try_prepare_owner_slots(expected, 1).is_err() {
            crate::swap::end_read(&reads, true);
            return Some(Err(AddressSpaceError::AllocationFailed));
        }
        // SAFETY: forwarded.
        let taken = unsafe { self.map_from_swap_cache(v, entry, !reads.is_empty(), access) };
        if !reads.is_empty() {
            crate::swap::end_read(&reads, true);
        }
        if let Some(taken) = taken {
            if taken.free_slot {
                crate::swap::free_slots(&mut [entry]);
            }
            Self::note_fault(fault_task, !reads.is_empty());
        }
        Some(Ok(()))
    }

    /// A frame for a page read from swap, charged to `memcg`, the cgroup its
    /// slot was charged to, or to the current task's if that is gone.
    fn alloc_swapin_frame(memcg: crate::swap::MemcgId) -> Result<PhysAddr, AddressSpaceError> {
        let frame = crate::mempolicy::alloc_frame_policied_uncharged(crate::frame::local_node())
            .map_err(super::anonymous_demand_alloc_error)?;
        if let Err(error) = crate::frame::charge_frame_to_memcg(frame, memcg) {
            crate::frame::free_frame(frame);
            return Err(super::anonymous_demand_alloc_error(error));
        }
        Ok(frame.start_address())
    }

    /// Under the region lock, put the page of `entry` from the swap cache where
    /// the swap entry at `v` was, if it still is. `reading` says that this
    /// fault read the page. `None` if the leaf changed or another fault still
    /// reads the page; the fault is retried.
    ///
    /// # Safety
    /// As [`Self::demand_page_in`].
    unsafe fn map_from_swap_cache(
        &self,
        v: u64,
        entry: SwapPte,
        reading: bool,
        access: PageAccess,
    ) -> Option<crate::swap::TakenPage> {
        let page = VirtAddr::new(v);
        let mut table = self.regions.lock();
        let region = table.containing(v)?;
        let index = ((v - region.base.as_u64()) >> 12) as usize;
        if !table.swap_pages.contains(&v)
            || region.backing_at(index).raw() != 0
            || crate::swap::swap_entry_at(self.root, page) != Some(entry)
        {
            return None;
        }
        let taken = crate::swap::take_page(entry, reading)?;
        let frame = taken.frame;
        // `do_swap_page`: exclusive if the frame is nobody else's. Else the
        // leaf must not let a store through, which `user_page_writable` sees
        // only in a copy-on-write region.
        let exclusive =
            crate::frame::cow::count(frame) <= 1 && !crate::frame::cow::is_pinned(frame);
        let region = table
            .containing_backing_mut(v)
            .expect("the region of a locked table");
        if !exclusive && !region.perms.contains(RegionPerms::COW) {
            region.perms = region.perms | RegionPerms::COW;
        }
        // The page is dirty for this mapping when it has the only copy of it.
        let marks = region.marks_at(index).with(if taken.last {
            PageMarks::DIRTY
        } else {
            PageMarks::NONE
        });
        // SAFETY: the live root under its region lock; the slot has lost the
        // owner that this leaf was.
        unsafe { crate::swap::clear_swap_entries(self.root, &[page]) };
        let marks = if region.perms.prot_only().0 == 0 {
            marks
        } else {
            let (flags, marks) = leaf_for_access(region.perms, frame, marks, access);
            // SAFETY: the leaf is empty, under the region lock of the live
            // root, and its tables are there. Should it fail all the same,
            // the page is backed without a leaf, which the next fault
            // repairs.
            let _ = unsafe { crate::paging::map_4kb(self.root, page, frame, flags) };
            marks
        };
        region.publish_backing(index, frame, marks);
        table.acct.resident_pages = table.acct.resident_pages.saturating_add(1);
        crate::rmap::add(frame, self.root, page);
        table.swap_pages.remove(&v);
        Some(taken)
    }

    /// Swap out the `pages` pages from `base` that are in memory, in batches of
    /// up to the batch knob's pages ([`Self::swap_out_private_batch`]), and add
    /// what happened to `report`. False once a batch fails; its error is in
    /// `report`, and the batches before it stay done.
    ///
    /// # Safety
    /// As [`Self::swap_out_private_batch`].
    pub(super) unsafe fn swap_out_run(
        &self,
        base: VirtAddr,
        pages: usize,
        report: &mut SwapBatchReport,
    ) -> bool {
        let batch_pages = crate::swap::swap_batch_pages();
        let mut offset = 0usize;
        while offset < pages {
            let chunk = (pages - offset).min(batch_pages);
            let at = (offset as u64)
                .checked_mul(4096)
                .and_then(|bytes| base.as_u64().checked_add(bytes));
            let Some(at) = at else {
                report.error = Some(SwapError::InvalidBatch);
                return false;
            };
            report.attempted_pages = report.attempted_pages.saturating_add(chunk);
            report.submissions = report.submissions.saturating_add(1);
            // SAFETY: forwarded.
            match unsafe { self.swap_out_private_batch(VirtAddr::new(at), chunk) } {
                Ok(done) => report.swapped_pages = report.swapped_pages.saturating_add(done),
                Err(error) => {
                    report.error = Some(error);
                    return false;
                }
            }
            offset += chunk;
        }
        true
    }

    /// [`crate::swap::swap_out_folio`] for this address space, whose root
    /// `folio` names.
    ///
    /// # Safety
    /// As [`Self::swap_out_private_batch`].
    pub(crate) unsafe fn swap_out_folio(&self, folio: SwapFolio) -> SwapBatchReport {
        let mut report = SwapBatchReport {
            planned_pages: folio.pages(),
            ..SwapBatchReport::default()
        };
        if folio.pml4_phys != self.root {
            report.error = Some(SwapError::InvalidBatch);
            return report;
        }
        // SAFETY: forwarded.
        unsafe { self.swap_out_run(folio.base, folio.pages(), &mut report) };
        report
    }

    /// [`crate::swap::swap_in_folio`] for this address space: each page of
    /// `folio` that is in swap is faulted in as [`Self::swap_fault`] does for
    /// `access`, again while its swap entry changed under the fault or another
    /// fault was reading it (`__get_user_pages` after `VM_FAULT_RETRY`). The
    /// fault for the first page of a run reads the rest of it ahead.
    ///
    /// # Safety
    /// `self.root` is live. The fault path is the one that a remote access
    /// takes, which the owner may run beside.
    pub(crate) unsafe fn swap_in_folio(
        &self,
        folio: SwapFolio,
        access: PageAccess,
    ) -> Result<usize, SwapError> {
        if folio.pml4_phys != self.root {
            return Err(SwapError::InvalidBatch);
        }
        let mut back = 0;
        for index in 0..folio.pages() {
            let v = folio.virt_at(index).as_u64();
            let mut was_in_swap = false;
            loop {
                let in_swap = self.regions.lock().swap_pages.contains(&v);
                if !in_swap {
                    break;
                }
                was_in_swap = true;
                // SAFETY: forwarded.
                if let Some(Err(error)) = unsafe { self.swap_fault(v, access, false, 0) } {
                    return Err(match error {
                        AddressSpaceError::ReclaimPressure(ticket) => {
                            SwapError::ReclaimPressure(ticket)
                        }
                        _ => SwapError::MapFailed,
                    });
                }
            }
            back += usize::from(was_in_swap);
        }
        Ok(back)
    }

    /// [`crate::swap::move_swap_batch`] for `pages` of this address space.
    ///
    /// The slots that their leaves name are held as if read into the swap
    /// cache, so that a fault on one waits till the move is over, read and
    /// written to a run of slots in `target`. Then, under the region lock, the
    /// leaves that still name a slot that no other leaf names are made to name
    /// its new slot, and the old slots are given up.
    ///
    /// # Safety
    /// `self.root` is live.
    pub(crate) unsafe fn move_swap_pages(
        &self,
        pages: &[VirtAddr],
        target: u8,
    ) -> Result<usize, SwapError> {
        if pages.len() > crate::swap::swap_batch_pages() {
            return Err(SwapError::InvalidBatch);
        }
        for (index, page) in pages.iter().enumerate() {
            if page.as_u64() & 0xfff != 0 || pages[..index].contains(page) {
                return Err(SwapError::InvalidBatch);
            }
        }
        // The slots that the leaves name now, each once, in order.
        let mut sources: Vec<SwapPte> = Vec::new();
        sources
            .try_reserve_exact(pages.len())
            .map_err(|_| SwapError::InvalidBatch)?;
        {
            let table = self.regions.lock();
            let _guard = crate::paging::pt_lock_for(self.root).lock();
            for &page in pages {
                if !table.swap_pages.contains(&page.as_u64()) {
                    continue;
                }
                if let Some(entry) = crate::swap::swap_entry_at(self.root, page)
                    .filter(|entry| entry.swap_type != target)
                {
                    sources.push(entry);
                }
            }
        }
        sources.sort_unstable_by_key(|entry| (entry.swap_type, entry.offset));
        sources.dedup();
        if sources.is_empty() {
            return Ok(0);
        }
        // The frames that their pages are read into, which nothing maps.
        let mut frames: Vec<PhysAddr> = Vec::new();
        frames
            .try_reserve_exact(sources.len())
            .map_err(|_| SwapError::InvalidBatch)?;
        for _ in 0..sources.len() {
            match crate::mempolicy::alloc_frame_policied_uncharged(crate::frame::local_node()) {
                Ok(frame) => frames.push(frame.start_address()),
                Err(error) => {
                    for &frame in &frames {
                        crate::frame::free_frame(crate::frame::PhysFrame::new(frame));
                    }
                    return Err(match error {
                        crate::FrameAllocError::ReservePressure(ticket) => {
                            SwapError::ReclaimPressure(ticket)
                        }
                        _ => SwapError::MapFailed,
                    });
                }
            }
        }
        let mut mv = crate::swap::begin_tier_move(&sources, &frames, target)?;
        let copied = crate::swap::copy_tier_move(&mv);
        if copied.is_ok() {
            let table = self.regions.lock();
            // SAFETY: the live root under its region lock, which `in_swap`
            // reads.
            unsafe {
                crate::swap::commit_tier_move(
                    self.root,
                    pages,
                    |page| table.swap_pages.contains(&page.as_u64()),
                    &mut mv,
                )
            };
        }
        let moved = crate::swap::end_tier_move(mv);
        copied.map(|()| moved)
    }

    /// [`crate::swap::move_swap_folio`] for this address space, whose root
    /// `folio` names.
    ///
    /// # Safety
    /// `self.root` is live.
    pub(crate) unsafe fn move_swap_folio(&self, folio: SwapFolio, target: u8) -> SwapBatchReport {
        let mut report = SwapBatchReport {
            planned_pages: folio.pages(),
            ..SwapBatchReport::default()
        };
        if folio.pml4_phys != self.root {
            report.error = Some(SwapError::InvalidBatch);
            return report;
        }
        let batch_pages = crate::swap::swap_batch_pages();
        let mut pages: Vec<VirtAddr> = Vec::new();
        if pages
            .try_reserve_exact(folio.pages().min(batch_pages))
            .is_err()
        {
            report.error = Some(SwapError::InvalidBatch);
            return report;
        }
        let mut index = 0;
        while index < folio.pages() {
            let chunk = (folio.pages() - index).min(batch_pages);
            pages.clear();
            pages.extend((index..index + chunk).map(|page| folio.virt_at(page)));
            report.attempted_pages += chunk;
            report.submissions += 1;
            // SAFETY: forwarded.
            match unsafe { self.move_swap_pages(&pages, target) } {
                Ok(moved) => report.swapped_pages += moved,
                Err(error) => {
                    report.error = Some(error);
                    return report;
                }
            }
            index += chunk;
        }
        report
    }
}
