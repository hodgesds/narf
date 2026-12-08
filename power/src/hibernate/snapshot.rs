// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The hibernation snapshot (S4 lane 5): Linux's
//! `hibernate_preallocate_memory` and `swsusp_save`
//! (`kernel/power/snapshot.c`).
//!
//! [`preallocate`] runs while the system is live. It counts the saveable
//! frames ([`narf_memory::frame::for_each_saveable_frame`] over
//! [`narf_memory::frame::saveable_ram_ranges`]), takes one free frame per
//! saveable frame plus a margin to hold the copies, and reserves the list
//! of saved frame numbers. [`Prealloc::take`] runs once the devices are
//! frozen, with interrupts off on the only CPU running. It copies every
//! saveable frame, except the copy frames, and allocates nothing while it
//! does. The [`Snapshot`] is then the system's memory at that instant,
//! which lane 6 streams to the image.
//!
//! The copy needs as much free memory as is in use. As Linux's
//! `hibernate_preallocate_memory` does, [`preallocate`] first shrinks the
//! reclaimable caches (every registered shrinker, page cache included,
//! [`narf_memory::reclaim::shrink_all`]) until the image fits in half of
//! the memory less twice [`reserved_size`] (`max_size`), and further down
//! to [`image_size`] (`/sys/power/image_size`) or to what cannot be
//! reclaimed (`minimum_image_size`), whichever is larger. If the copies
//! still do not fit the hibernation fails with [`SnapshotError::NoMemory`].

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use narf_memory::frame::{self, PhysFrame, PAGE_SHIFT, PAGE_SIZE};
use narf_memory::PhysAddr;

/// Why a snapshot could not be taken. Either way, no copy frame is kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotError {
    /// Fewer free frames than the copy needs: `needed` copies, `got` taken.
    NoMemory { needed: u64, got: u64 },
    /// More frames were in use at the copy than the preallocation's margin
    /// allowed for.
    Grew { copies: u64 },
}

/// Copies beyond the frames counted: the preallocation's own bookkeeping,
/// and the copies of what the device freeze callbacks allocate
/// ([`reserved_size`], Linux's reason for it).
fn margin(count: u64) -> u64 {
    count / 32 + BOOKKEEPING_PAGES + reserved_size().div_ceil(PAGE_SIZE)
}

/// The fixed part of [`margin`]: with the default [`reserved_size`] the
/// margin is the 1024 pages it always was.
const BOOKKEEPING_PAGES: u64 = 768;

/// `PAGES_FOR_IO` (`kernel/power/power.h`): frames left for the image
/// write's own I/O.
const PAGES_FOR_IO: u64 = (4096 * 1024) / PAGE_SIZE;

/// `SPARE_PAGES * PAGE_SIZE` (`kernel/power/power.h`): the default
/// `reserved_size`, 1 MiB.
const SPARE_BYTES: u64 = 1024 * 1024;

static IMAGE_SIZE: AtomicU64 = AtomicU64::new(0);
/// Whether [`IMAGE_SIZE`] holds a value (the boot default, latched at the
/// first read, or a write).
static IMAGE_SIZE_SET: AtomicBool = AtomicBool::new(false);
static RESERVED_SIZE: AtomicU64 = AtomicU64::new(SPARE_BYTES);

/// `image_size` (`/sys/power/image_size`): the preferred image size in
/// bytes. The default is `hibernate_image_size_init`'s two fifths of RAM
/// (`totalram_pages() * 2 / 5` pages, RAM as `/proc/meminfo`'s `MemTotal`
/// counts it), fixed when first read.
pub fn image_size() -> u64 {
    if !IMAGE_SIZE_SET.load(Ordering::Acquire) {
        let total = frame::stats().total as u64;
        let default = total * 2 / 5 * PAGE_SIZE;
        if IMAGE_SIZE
            .compare_exchange(0, default, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            IMAGE_SIZE_SET.store(true, Ordering::Release);
        }
    }
    IMAGE_SIZE.load(Ordering::Acquire)
}

/// `image_size_store`.
pub fn set_image_size(bytes: u64) {
    IMAGE_SIZE.store(bytes, Ordering::Release);
    IMAGE_SIZE_SET.store(true, Ordering::Release);
}

/// `reserved_size` (`/sys/power/reserved_size`): bytes kept for the
/// allocations of the devices' freeze callbacks, by default
/// `SPARE_PAGES * PAGE_SIZE`.
pub fn reserved_size() -> u64 {
    RESERVED_SIZE.load(Ordering::Acquire)
}

/// `reserved_size_store`.
pub fn set_reserved_size(bytes: u64) {
    RESERVED_SIZE.store(bytes, Ordering::Release);
}

/// `hibernate_preallocate_memory`'s sizing: how many saveable frames the
/// image may keep, given `saveable` in use, `free` free and the shrinkers'
/// `reclaimable` frames. `max_size` is the largest image whose copies fit
/// (`(count - PAGES_FOR_IO) / 2 - 2 * reserved`); below it the image
/// shrinks to `image_size`, but never under `minimum_image_size`
/// (`saveable - reclaimable`) unless that would not fit either.
pub fn image_target(saveable: u64, free: u64, reclaimable: u64) -> u64 {
    let reserved = reserved_size().div_ceil(PAGE_SIZE);
    let max_size =
        ((saveable + free).saturating_sub(PAGES_FOR_IO) / 2).saturating_sub(2 * reserved);
    let mut size = image_size().div_ceil(PAGE_SIZE).min(max_size);
    if size >= saveable {
        return saveable;
    }
    let minimum = saveable.saturating_sub(reclaimable);
    if size < minimum {
        size = minimum.min(max_size);
    }
    size
}

/// The saveable frames in `ranges` right now.
fn count_saveable(ranges: &[(u64, u64)]) -> u64 {
    let mut count = 0;
    for &(start, end) in ranges {
        frame::for_each_saveable_frame(start, end, |_| count += 1);
    }
    count
}

fn pfn_of(frame: PhysFrame) -> u64 {
    frame.start_address().raw() >> PAGE_SHIFT
}

/// The copy frames and the saved frame numbers, filled by
/// [`Prealloc::take`]. Dropping it frees every copy frame.
#[derive(Debug)]
pub struct Snapshot {
    /// Frame `i` of the image is the copy of `pfns[i]`, in walk order.
    pfns: Vec<u64>,
    copies: Vec<PhysFrame>,
    len: usize,
}

impl Snapshot {
    /// Saved frames.
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The saved frame numbers, ascending.
    pub fn pfns(&self) -> &[u64] {
        &self.pfns[..self.len]
    }

    /// Saved frame `i`: its frame number and the copy of its contents.
    pub fn page(&self, i: usize) -> (u64, &[u8; PAGE_SIZE as usize]) {
        assert!(i < self.len, "snapshot page {i} of {}", self.len);
        // SAFETY: `copies[i]` is a frame this snapshot owns, reached through
        // the direct map; nothing writes it after the copy.
        let page = unsafe { &*self.copies[i].start_address().kernel_ptr::<[u8; 4096]>() };
        (self.pfns[i], page)
    }

    /// Free the copy frames the snapshot did not use, once interrupts are
    /// back on, so the image write has the memory.
    pub fn release_spare(&mut self) {
        if self.copies.len() > self.len {
            frame::free_frame_batch(&self.copies[self.len..]);
            self.copies.truncate(self.len);
        }
    }
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        frame::free_frame_batch(&self.copies);
    }
}

/// `hibernate_preallocate_memory`'s result: the copy frames and the marks
/// that keep them out of the copy. The snapshot fills it in place, so the
/// kernel restored from the image still owns its copy frames and frees
/// them by dropping it (`swsusp_free`). The restore resumes above the copy,
/// where nothing else would.
#[derive(Debug)]
pub struct Prealloc {
    ranges: Vec<(u64, u64)>,
    /// One bit per frame below the top of the ranges: set for a copy frame.
    taken: Vec<u64>,
    snapshot: Snapshot,
}

impl Prealloc {
    /// Copy frames reserved.
    pub fn capacity(&self) -> usize {
        self.snapshot.copies.len()
    }

    /// `swsusp_save`: copy every saveable frame except the copy frames into
    /// [`Self::snapshot`].
    ///
    /// # Safety
    /// Interrupts are off and no other CPU runs, so no frame changes
    /// between the walk and the copy and the allocator's state is still.
    /// Devices are frozen, so no DMA writes memory meanwhile.
    pub unsafe fn take(&mut self) -> Result<(), SnapshotError> {
        let Self {
            ranges,
            taken,
            snapshot,
        } = self;
        let is_taken = |pfn: u64| {
            taken
                .get((pfn / 64) as usize)
                .is_some_and(|word| word & (1 << (pfn % 64)) != 0)
        };
        let mut n = 0;
        let mut grew = false;
        for &(start, end) in ranges.iter() {
            frame::for_each_saveable_frame(start, end, |pfn| {
                if grew || is_taken(pfn) {
                    return;
                }
                if n == snapshot.copies.len() {
                    grew = true;
                    return;
                }
                let src = PhysAddr::new(pfn << PAGE_SHIFT).kernel_ptr::<u8>();
                let dst = snapshot.copies[n].start_address().kernel_mut_ptr::<u8>();
                // SAFETY: `src` is a RAM frame, which the direct map covers;
                // `dst` is a copy frame this snapshot owns. They differ: a
                // copy frame is never saved.
                unsafe { core::ptr::copy_nonoverlapping(src, dst, PAGE_SIZE as usize) };
                snapshot.pfns[n] = pfn;
                n += 1;
            });
        }
        if grew {
            return Err(SnapshotError::Grew {
                copies: snapshot.copies.len() as u64,
            });
        }
        snapshot.len = n;
        Ok(())
    }

    /// The snapshot [`Self::take`] filled.
    pub fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }

    /// [`Snapshot::release_spare`].
    pub fn release_spare(&mut self) {
        self.snapshot.release_spare();
    }
}

/// `hibernate_preallocate_memory`: reserve the copy frames for a snapshot
/// of the memory in use now.
pub fn preallocate() -> Result<Prealloc, SnapshotError> {
    let ranges = frame::saveable_ram_ranges();
    let mut count = count_saveable(&ranges);
    // `shrink_all_memory(saveable - size)`: make room for the copies, and
    // bring the image down towards `image_size`.
    let target = image_target(
        count,
        frame::stats().free as u64,
        narf_memory::reclaim::shrinkable_pages() as u64,
    );
    if target < count {
        let freed = narf_memory::reclaim::shrink_all((count - target) as usize);
        if freed != 0 {
            count = count_saveable(&ranges);
        }
    }
    let needed = count + margin(count);
    let top = ranges.last().map_or(0, |&(_, end)| end);
    let mut snapshot = Snapshot {
        pfns: Vec::new(),
        copies: Vec::new(),
        len: 0,
    };
    let mut taken = Vec::new();
    let reserved = snapshot.copies.try_reserve_exact(needed as usize).is_ok()
        && snapshot.pfns.try_reserve_exact(needed as usize).is_ok()
        && taken.try_reserve_exact(top.div_ceil(64) as usize).is_ok();
    if !reserved {
        return Err(SnapshotError::NoMemory { needed, got: 0 });
    }
    snapshot.pfns.resize(needed as usize, 0);
    taken.resize(top.div_ceil(64) as usize, 0u64);
    while (snapshot.copies.len() as u64) < needed {
        let Ok(copy) = frame::alloc_frame() else {
            // Dropping the snapshot frees what was taken.
            return Err(SnapshotError::NoMemory {
                needed,
                got: snapshot.copies.len() as u64,
            });
        };
        let pfn = pfn_of(copy);
        if let Some(word) = taken.get_mut((pfn / 64) as usize) {
            *word |= 1 << (pfn % 64);
        }
        snapshot.copies.push(copy);
    }
    Ok(Prealloc {
        ranges,
        taken,
        snapshot,
    })
}

#[cfg(feature = "kernel-test")]
#[path = "snapshot_tests.rs"]
mod tests;
