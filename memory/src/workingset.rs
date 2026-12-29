// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): mm/workingset.c (`workingset_eviction`,
// `workingset_test_recent`, `workingset_refault`, `workingset_activation`),
// mm/filemap.c (`filemap_add_folio`), mm/vmscan.c (`__remove_mapping`).

//! Pages that come back soon after reclaim took them (`workingset_*` in `/proc/vmstat`).
//!
//! Each node has a clock that goes on by one for every page that reclaim takes there or
//! that becomes active. A page that is taken leaves its time behind. If it comes back
//! before as many others went by as there are pages in use, it would have stayed with a
//! little more room: so it is active from the start, and the pages that nobody uses twice
//! make way for it. One that was active once before counts as restored.
//!
//! The time of an anonymous page stands with its swap slot. Those of pages of files stand
//! in a table of a fixed size, one place for each page of memory, since reclaim cannot
//! allocate. A place is found by a hash of the file and the page, and its oldest neighbour
//! makes way for a new one. (Linux keeps the times in the tree of the file and drops them
//! by a shrinker; `workingset_nodes` and `workingset_nodereclaim` count those tree nodes.)
//! What leaves a file by truncation or invalidation leaves no time, and takes those of its
//! range along.
//!
//! The clocks are by node, not by memory cgroup.

use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use crate::frame::{cow, node_for_phys, MAX_NUMA_NODES};
use crate::vmstat::{count_node_event, node_pages, NodeItem, VmEvent, ACTIVE, WORKINGSET};
use crate::PhysAddr;

/// `lruvec->nonresident_age` of each node.
static AGE: [AtomicU64; MAX_NUMA_NODES] = [const { AtomicU64::new(0) }; MAX_NUMA_NODES];

/// `workingset_age_nonresident`: `pages` more were taken from `node`, or became active.
pub(crate) fn age(node: usize, pages: usize) {
    AGE[node.min(MAX_NUMA_NODES - 1)].fetch_add(pages as u64, Ordering::Relaxed);
}

/// When a page was taken, and from where (`pack_shadow`): the time in the bits from
/// `NODE_BITS + 2` on, the node, whether it was active once, and a 1.
const NODE_BITS: u32 = 4;
const _: () = assert!(MAX_NUMA_NODES <= 1 << NODE_BITS);
const TIME_SHIFT: u32 = NODE_BITS + 2;
/// Bits of the time beside a swap slot. That is enough for 256 GiB of pages to go by.
const TIME_BITS: u32 = 32 - TIME_SHIFT;
const TIME_MASK: u32 = (1 << TIME_BITS) - 1;
const WAS_ACTIVE: u32 = 1 << 1;

/// `workingset_eviction`: reclaim takes the `pages` pages at `phys`, one folio. What to
/// remember of it; never 0.
pub(crate) fn evicted(phys: PhysAddr, pages: usize) -> u32 {
    let node = node_for_phys(phys.raw()).min(MAX_NUMA_NODES - 1);
    let now = AGE[node].fetch_add(pages as u64, Ordering::Relaxed) as u32 & TIME_MASK;
    let active_once = cow::frame_memcg_word(phys) & WORKINGSET != 0;
    let was_active = if active_once { WAS_ACTIVE } else { 0 };
    (now << TIME_SHIFT) | ((node as u32) << 2) | was_active | 1
}

/// `workingset_test_recent`: whether the page of `shadow` was taken so lately that it would
/// still be there if the pages in use had been its.
pub(crate) fn is_recent(shadow: u32, file: bool) -> bool {
    let node = (shadow >> 2) as usize & (MAX_NUMA_NODES - 1);
    let now = AGE[node].load(Ordering::Relaxed) as u32;
    let distance = now.wrapping_sub(shadow >> TIME_SHIFT) & TIME_MASK;
    let pages = |item| node_pages(Some(node), item);
    // The list that a page competes with, then the others that could make way for it.
    let mut in_use = if file {
        pages(NodeItem::ActiveFile)
    } else {
        pages(NodeItem::File)
    };
    if crate::swap::has_free_slots() {
        in_use += if file {
            // Shared memory that goes to swap is on the same list.
            pages(NodeItem::AnonPages)
                + pages(NodeItem::Shmem).saturating_sub(pages(NodeItem::ShmemStays))
        } else {
            pages(NodeItem::ActiveAnon)
        };
    }
    u64::from(distance) <= in_use
}

/// `workingset_refault`: a page that left `shadow` behind is back, in the `pages` pages at
/// `phys`, a folio that nobody else has yet.
pub(crate) fn refault(phys: PhysAddr, pages: usize, shadow: u32, file: bool) {
    if shadow == 0 {
        return;
    }
    let node = node_for_phys(phys.raw());
    let [back, active, restored] = if file {
        [
            VmEvent::WorkingsetRefaultFile,
            VmEvent::WorkingsetActivateFile,
            VmEvent::WorkingsetRestoreFile,
        ]
    } else {
        [
            VmEvent::WorkingsetRefaultAnon,
            VmEvent::WorkingsetActivateAnon,
            VmEvent::WorkingsetRestoreAnon,
        ]
    };
    let count = |event| {
        count_node_event(node, event, pages as u64);
        crate::memcg::count_event_at(phys, event, pages as u64);
    };
    count(back);
    if !is_recent(shadow, file) {
        return;
    }
    let activate = |word: u32| (word != 0 && word & ACTIVE == 0).then_some(word | ACTIVE);
    if let Some((_, word)) = cow::change_frame_word(phys, activate) {
        crate::active::count_word(phys, word, pages as i64);
    }
    age(node, pages);
    count(active);
    if shadow & WAS_ACTIVE != 0 {
        cow::change_frame_word(phys, |word| (word != 0).then_some(word | WORKINGSET));
        count(restored);
    }
}

/// How many places a page of a file can be at.
const WAYS: usize = 8;

/// The table: what [`evicted`] says in the lower half, and in the upper one a part of the
/// hash of the page. 0 is a free place.
static TABLE: AtomicPtr<AtomicU64> = AtomicPtr::new(core::ptr::null_mut());
/// How many places the table has, and any that is made. It is set once.
static PLACES: AtomicUsize = AtomicUsize::new(0);

/// Make the table, once there are pages of files to be cached. Without memory for it no
/// page that comes back is known.
pub fn init() {
    if !TABLE.load(Ordering::Acquire).is_null() {
        return;
    }
    let pages = crate::frame::stats().total.max(WAYS);
    // Two that make one at once may find different amounts of memory. The first says for
    // both how many places there are, so that this fits whichever table stays.
    let places = 1usize << pages.ilog2();
    let places = match PLACES.compare_exchange(0, places, Ordering::Relaxed, Ordering::Relaxed) {
        Ok(_) => places,
        Err(there) => there,
    };
    let bytes = places * core::mem::size_of::<AtomicU64>();
    let Some(table) = crate::vmalloc::valloc(bytes) else {
        return;
    };
    // SAFETY: `valloc` gave `bytes` bytes of mapped memory that nobody else has, at the
    // start of a page. All zeroes are valid `AtomicU64`s.
    unsafe { core::ptr::write_bytes(table.as_ptr(), 0, bytes) };
    let made = table.as_ptr().cast::<AtomicU64>();
    let null = core::ptr::null_mut();
    if (TABLE.compare_exchange(null, made, Ordering::Release, Ordering::Relaxed)).is_err() {
        // SAFETY: from `valloc` above with this size, and never published.
        unsafe { crate::vmalloc::vfree(table, bytes) };
    }
}

/// The places where the page with this hash can be, and what to look for there.
fn places_of(hash: u64) -> Option<(&'static [AtomicU64], u32)> {
    let table = TABLE.load(Ordering::Acquire);
    if table.is_null() {
        return None;
    }
    let sets = PLACES.load(Ordering::Relaxed) / WAYS;
    let first = (hash as usize & (sets - 1)) * WAYS;
    // SAFETY: the table is never freed once it is published, and has `PLACES` places, a
    // power of two that is at least `WAYS` and was there before it.
    let places = unsafe { core::slice::from_raw_parts(table.add(first), WAYS) };
    Some((places, (hash >> 32) as u32))
}

fn mix(value: u64) -> u64 {
    // The finalizer of SplitMix64.
    let value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

/// Files share these by hash. When a long range of a file goes, its number changes, and
/// what was remembered under the old one is not found any more. The lowest bit says that
/// something was remembered since.
static GENERATIONS: [AtomicU32; 4096] = [const { AtomicU32::new(0) }; 4096];

/// A file in the table: which cache it is in, and its filesystem and inode there.
#[derive(Clone, Copy, Debug)]
pub struct File(u64);

impl File {
    pub fn new(cache: u64, fs_id: u32, inode: u64) -> Self {
        let volume = mix((cache << 32) | u64::from(fs_id));
        Self(mix(volume.wrapping_add(inode)))
    }

    fn generation(self) -> &'static AtomicU32 {
        &GENERATIONS[self.0 as usize % GENERATIONS.len()]
    }

    fn hash(self, page: u64) -> u64 {
        let generation = u64::from(self.generation().load(Ordering::Relaxed) >> 1);
        mix(mix(self.0.wrapping_add(generation)).wrapping_add(page))
    }

    /// Reclaim takes the `pages` pages at `phys`, one folio, which are those of the file
    /// from `first` on. For any context; allocates nothing.
    pub fn evicted(self, first: u64, phys: PhysAddr, pages: usize) {
        let shadow = evicted(phys, pages);
        self.generation().fetch_or(1, Ordering::Relaxed);
        for page in first..first.saturating_add(pages as u64) {
            let Some((places, tag)) = places_of(self.hash(page)) else {
                return;
            };
            let mut at = 0;
            let mut longest = 0;
            for (index, place) in places.iter().enumerate() {
                let there = place.load(Ordering::Relaxed);
                if there == 0 || (there >> 32) as u32 == tag {
                    at = index;
                    break;
                }
                let since = (shadow >> TIME_SHIFT).wrapping_sub((there as u32) >> TIME_SHIFT);
                let ago = since & TIME_MASK;
                if ago >= longest {
                    (at, longest) = (index, ago);
                }
            }
            let entry = (u64::from(tag) << 32) | u64::from(shadow);
            places[at].store(entry, Ordering::Relaxed);
        }
    }

    /// What `page` left behind, which is forgotten with that; 0 if nothing.
    fn take(self, page: u64) -> u32 {
        let Some((places, tag)) = places_of(self.hash(page)) else {
            return 0;
        };
        for place in places {
            let there = place.load(Ordering::Relaxed);
            if there != 0 && (there >> 32) as u32 == tag {
                let taken = place.compare_exchange(there, 0, Ordering::Relaxed, Ordering::Relaxed);
                return taken.map_or(0, |there| there as u32);
            }
        }
        0
    }

    /// The pages of the file from `first` on were read into the `pages` pages at `phys`,
    /// one folio, which nobody else has yet. For any context.
    pub fn refault(self, first: u64, phys: PhysAddr, pages: usize) {
        let mut shadow = 0;
        for page in first..first.saturating_add(pages as u64) {
            match self.take(page) {
                0 => {}
                there => shadow = there,
            }
        }
        refault(phys, pages, shadow, true);
    }

    /// The pages `[first, end)` of the file cease to be, or were read anew.
    pub fn forget(self, first: u64, end: u64) {
        /// More than these are forgotten with all others of the file.
        const EACH: u64 = 64;
        let generation = self.generation();
        let there = generation.load(Ordering::Relaxed);
        if there & 1 == 0 {
            return;
        }
        if end.saturating_sub(first) <= EACH {
            for page in first..end {
                self.take(page);
            }
        } else {
            // Of two at once either will do.
            let next = there.wrapping_add(1);
            let _ = generation.compare_exchange(there, next, Ordering::Relaxed, Ordering::Relaxed);
        }
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use crate::frame::free_frame;
    use crate::vmstat::events;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn counted() -> [u64; 3] {
        [
            VmEvent::WorkingsetRefaultFile,
            VmEvent::WorkingsetActivateFile,
            VmEvent::WorkingsetRestoreFile,
        ]
        .map(events)
    }

    /// A page of a file that comes back soon is active at once, and restored if it was
    /// before; one that comes back late is only counted, and one whose file was cut is not.
    fn smoke_workingset_page_back_soon_is_active() -> TestResult {
        const PAGE: u64 = 7;
        init();
        if TABLE.load(Ordering::Acquire).is_null() {
            return TestResult::Skip("no memory for the table");
        }
        let (Ok(frame), Ok(used)) = (crate::alloc_cache_frame(), crate::alloc_cache_frame()) else {
            return TestResult::Skip("no memory");
        };
        // Another page is in use all the time.
        crate::active::mark_accessed(used.start_address(), 1);
        crate::active::mark_accessed(used.start_address(), 1);
        let phys = frame.start_address();
        let node = node_for_phys(phys.raw());
        let file = File::new(u64::from(u32::MAX), 1, 2);
        let rest = |word: u32| Some(word & !(ACTIVE | WORKINGSET));
        let set = |change: fn(u32) -> Option<u32>| {
            if let Some((before, after)) = cow::change_frame_word(phys, change) {
                crate::active::count_word(phys, before, -1);
                crate::active::count_word(phys, after, 1);
            }
        };
        let mut before = counted();
        let mut since = || {
            let now = counted();
            let grew: [u64; 3] = core::array::from_fn(|at| now[at] - before[at]);
            before = now;
            grew
        };
        let result = (|| {
            file.refault(PAGE, phys, 1);
            if since() != [0; 3] {
                return Err("a page that was never taken comes back");
            }
            file.evicted(PAGE, phys, 1);
            file.refault(PAGE, phys, 1);
            if since() != [1, 1, 0] || !crate::active::is_active(phys) {
                return Err("a page that comes back soon is not active");
            }
            // As reclaim leaves an active page that it makes inactive.
            set(|word| Some((word & !ACTIVE) | WORKINGSET));
            file.evicted(PAGE, phys, 1);
            file.refault(PAGE, phys, 1);
            if since() != [1, 1, 1] {
                return Err("a page that was active before is not restored");
            }
            set(rest);
            file.evicted(PAGE, phys, 1);
            let long = u64::from(TIME_MASK / 2);
            AGE[node].fetch_add(long, Ordering::Relaxed);
            file.refault(PAGE, phys, 1);
            AGE[node].fetch_sub(long, Ordering::Relaxed);
            if since() != [1, 0, 0] || crate::active::is_active(phys) {
                return Err("a page that comes back late is active");
            }
            for end in [PAGE + 1, u64::MAX] {
                file.evicted(PAGE, phys, 1);
                file.forget(PAGE, end);
                file.refault(PAGE, phys, 1);
                if since() != [0; 3] {
                    return Err("a page that was cut off comes back");
                }
            }
            Ok(())
        })();
        free_frame(frame);
        free_frame(used);
        result.map_or_else(TestResult::Fail, |()| TestResult::Pass)
    }
    kernel_test_in!(
        "memory/workingset",
        smoke_workingset_page_back_soon_is_active
    );
}
