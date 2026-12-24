// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The pages of a region of a program that `execve` is loading.

use narf_memory::region_backing::RegionBacking;
use narf_memory::{
    AddressSpace, AddressSpaceError, FrameAllocError, PhysAddr, Region, RegionPerms, VirtAddr,
};

/// Zeroed user pages for one region, by their place in it. They are charged to
/// the calling task's memory cgroup and leave the kernel's reserve alone, as
/// pages that a program faults in do. [`NewFrames::map`] hands them to the
/// region; until then they belong to this value, which gives them back when it
/// is dropped.
#[derive(Debug, Default)]
pub(crate) struct NewFrames {
    backing: RegionBacking,
}

impl NewFrames {
    /// Back page `index` of the region, which has no page yet, with a zeroed
    /// one, and return it. Sleeps when memory is short.
    pub(crate) fn add(&mut self, index: usize) -> Result<PhysAddr, FrameAllocError> {
        self.backing
            .reserve_slot(index)
            .map_err(|_| FrameAllocError::Exhausted)?;
        let phys = narf_memory::reclaim::alloc_user_frame_waiting()?.start_address();
        // SAFETY: a frame just allocated is exclusively ours, and the kernel's
        // direct map covers all of it.
        unsafe { core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), 0, 4096) };
        *self
            .backing
            .get_mut(index)
            .expect("the slot was reserved above") = phys;
        Ok(phys)
    }

    /// Map a region of `pages` pages at `base` over these pages, which it owns
    /// from then on. A page that was not added stays without backing.
    pub(crate) fn map(
        mut self,
        space: &AddressSpace,
        base: u64,
        pages: usize,
        perms: RegionPerms,
    ) -> Result<(), AddressSpaceError> {
        debug_assert!(self.backing.len() <= pages);
        self.backing.resize(pages, PhysAddr::new(0));
        let phys = self
            .backing
            .try_clone()
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        space.map_region(Region {
            base: VirtAddr::new(base),
            len: (pages as u64) << 12,
            perms,
            phys,
        })?;
        self.backing.clear();
        Ok(())
    }
}

impl Drop for NewFrames {
    fn drop(&mut self) {
        for (_, pages) in self.backing.chunks(0, self.backing.len()) {
            narf_memory::frame::free_phys_batch(pages);
        }
    }
}
