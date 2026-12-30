// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): mm/rmap.c (`folio_referenced_one`, `try_to_unmap_one`).

//! Taking a page of shared memory away from the address spaces that have it mapped.
//!
//! The mapping stays, and the page comes back from its file with the next access. So nothing
//! has to be put into the page table, and every address space gives the page up on its own:
//! if a later one keeps it, the earlier ones find it again.

use super::{release_shared_phys, AddressSpace, RegionPerms};
use crate::leaf::test_and_clear_accessed_for_reclaim;
use crate::mmu_notifier::MmuNotifierEvent;
use crate::{PhysAddr, VirtAddr};

impl AddressSpace {
    /// Whether the page at `va` was used since this was last asked.
    pub(crate) fn shmem_page_used(&self, va: VirtAddr) -> bool {
        let _table = self.regions.lock();
        // SAFETY: the region lock keeps this live root's tables.
        let used = unsafe { test_and_clear_accessed_for_reclaim(self.root, va) };
        used == Some(true)
    }

    /// Unmap the page at `va`, which lies in `phys`. Once this returns true no CPU reaches
    /// the page through `va`, and the reference of the mapping is gone. `false` if it stays:
    /// it is locked in memory (`VM_LOCKED`), its file does not hand it out page by page, or
    /// another operation has the address space.
    pub(crate) fn unmap_shmem_page(&self, va: VirtAddr, phys: PhysAddr) -> bool {
        // Keeps out what replaces or copies whole mappings.
        let Some(_transition) = self.vma_transaction.begin_swap_transition() else {
            return false;
        };
        let at = va.as_u64();
        {
            let mut table = self.regions.lock();
            let Some(region) = table.containing(at) else {
                return true;
            };
            let perms = region.perms;
            let index = ((at - region.base.as_u64()) >> 12) as usize;
            if region.phys.get(index) != Some(&phys) {
                return true;
            }
            let comes_back = [
                RegionPerms::SHARED,
                RegionPerms::EXTERNAL_REFS,
                RegionPerms::FILE_DEMAND,
            ]
            .into_iter()
            .all(|flag| perms.contains(flag));
            if !comes_back || perms.contains(RegionPerms::LOCKED) {
                return false;
            }
            self.notify_invalidate(at, at.saturating_add(4096), MmuNotifierEvent::Clear);
            let region = table
                .containing_backing_mut(at)
                .expect("the mapping was there under the same lock");
            if self.root.as_u64() != 0 {
                // SAFETY: the region lock keeps the backing and this live root's tables.
                unsafe { self.unmap_region_window_local(region, index, index + 1) };
            }
            region.store_backing(index, PhysAddr::new(0));
            crate::rmap::remove(phys, self.root, va);
            table.acct.sub_resident(perms, 1);
            // Before the region lock goes: whoever holds it next takes a page without a
            // leaf for one that no CPU can reach.
            self.flush_region_broadcast(va, 1);
        }
        release_shared_phys(phys);
        true
    }
}
