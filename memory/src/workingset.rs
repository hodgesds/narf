// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): mm/workingset.c (`workingset_eviction`,
// `workingset_test_recent`, `workingset_refault`, `workingset_activation`),
// mm/filemap.c (`filemap_add_folio`), mm/vmscan.c (`__remove_mapping`).

//! Pages that come back soon after reclaim took them (`workingset_*` in `/proc/vmstat`).
//!
//! The lists of each cgroup on each node have a clock ([`crate::lru`]) that goes on by one for
//! every page that reclaim takes for it or that becomes active, there or below. A page that is
//! taken leaves the time of the cgroup behind that reclaim ran for: the root, if the machine
//! was short of memory, and else the one that was at its limit. The order in which its pages
//! went is that of all lists below it. If it comes back before as many others went by as there are
//! pages in use, it would have stayed with a little more room: so it is active from the start,
//! and the pages that nobody uses twice make way for it. One that was active once before counts
//! as restored.
//!
//! The time of an anonymous page stands with its swap slot. Those of pages of files stand
//! in a table of a fixed size, one place for each page of memory, since reclaim cannot
//! allocate. A place is found by a hash of the file and the page, and its oldest neighbour
//! makes way for a new one. (Linux keeps the times in the tree of the file and drops them
//! by a shrinker; `workingset_nodes` and `workingset_nodereclaim` count those tree nodes.)
//! What leaves a file by truncation or invalidation leaves no time, and takes those of its
//! range along.
//!
//! The node and the cgroup are kept with a time. For a page in swap it has [`TIME_BITS`] bits.
//! In the table there is a part of the hash beside it, which leaves [`FILE_TIME_BITS`]. So with
//! more than 512 MiB of memory it goes in steps of some pages, as on Linux where the bits do
//! not suffice (`bucket_order`).

use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use crate::frame::{cow, node_for_phys, MAX_NUMA_NODES};
use crate::lru::{self, Lru};
use crate::vmstat::{split_frame_word, VmEvent, ACTIVE, WORKINGSET};
use crate::PhysAddr;

/// When a page was taken, and from where (`pack_shadow`): the time in the bits from
/// [`TIME_SHIFT`] on, the cgroup, the node, whether it was active once, and a 1.
const WAS_ACTIVE: u64 = 1 << 1;
const NODE_SHIFT: u32 = 2;
const NODE_BITS: u32 = 4;
const _: () = assert!(MAX_NUMA_NODES <= 1 << NODE_BITS);
const MEMCG_SHIFT: u32 = NODE_SHIFT + NODE_BITS;
const MEMCG_BITS: u32 = 16;
const TIME_SHIFT: u32 = MEMCG_SHIFT + MEMCG_BITS;
const TIME_BITS: u32 = u64::BITS - TIME_SHIFT;
/// A place of the table has so many bits for all that, and the others for the hash.
const PLACE_BITS: u32 = 40;
const FILE_TIME_BITS: u32 = PLACE_BITS - TIME_SHIFT;

/// `EVICTION_MASK`, `EVICTION_MASK_ANON`: the bits of a time.
const fn time_mask(file: bool) -> u64 {
    let bits = if file { FILE_TIME_BITS } else { TIME_BITS };
    (1 << bits) - 1
}

/// `bucket_order`: a step of the time is 2 to this of pages, so that all of memory can go by
/// before it starts anew.
fn step_order(file: bool) -> u32 {
    if !file {
        return 0;
    }
    /// One more than that, or 0 before it is known.
    static ORDER: AtomicU32 = AtomicU32::new(0);
    match ORDER.load(Ordering::Relaxed) {
        0 => {
            let pages = crate::frame::stats().total.max(1);
            let order = (pages.ilog2() + 1).saturating_sub(FILE_TIME_BITS);
            ORDER.store(order + 1, Ordering::Relaxed);
            order
        }
        known => known - 1,
    }
}

/// The time now for cgroup `id` on `node`.
fn time_of(id: u32, node: usize, file: bool) -> u64 {
    (lru::now(id, node) >> step_order(file)) & time_mask(file)
}

/// `workingset_eviction`: reclaim takes the `pages` pages at `phys`, one folio, which is of a
/// file or not. What to remember of it; never 0.
pub(crate) fn evicted(phys: PhysAddr, pages: usize, file: bool) -> u64 {
    let node = node_for_phys(phys.raw()).min(MAX_NUMA_NODES - 1);
    let word = cow::frame_memcg_word(phys);
    // `target_memcg`
    let id = lru::nearest_online(lru::taken_for(phys));
    let now = time_of(id, node, file);
    lru::age(id, node, pages);
    let was_active = if word & WORKINGSET != 0 {
        WAS_ACTIVE
    } else {
        0
    };
    (now << TIME_SHIFT)
        | (u64::from(id) << MEMCG_SHIFT)
        | ((node as u64) << NODE_SHIFT)
        | was_active
        | 1
}

/// `workingset_test_recent`: whether the page of `shadow` was taken so lately that it would
/// still be there if the pages in use had been its.
pub(crate) fn is_recent(shadow: u64, file: bool) -> bool {
    let node = (shadow >> NODE_SHIFT) as usize & (MAX_NUMA_NODES - 1);
    let id = (shadow >> MEMCG_SHIFT) as u32 & ((1 << MEMCG_BITS) - 1);
    if !lru::is_online(id) {
        return false;
    }
    let steps = time_of(id, node, file).wrapping_sub(shadow >> TIME_SHIFT) & time_mask(file);
    let distance = steps << step_order(file);
    let pages = |lru| lru::pages_within(id, node, lru);
    // The list that a page competes with, then the others that could make way for it.
    let mut in_use = pages(Lru::ActiveFile);
    if !file {
        in_use += pages(Lru::InactiveFile);
    }
    if crate::swap::has_free_slots() && crate::memcg::has_swap_room(id) {
        in_use += pages(Lru::ActiveAnon);
        if file {
            in_use += pages(Lru::InactiveAnon);
        }
    }
    distance <= in_use
}

/// `workingset_refault`: a page that left `shadow` behind is back, in the `pages` pages at
/// `phys`, a folio that nobody else has yet.
pub(crate) fn refault(phys: PhysAddr, pages: usize, shadow: u64, file: bool) {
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
    let id = split_frame_word(cow::frame_memcg_word(phys)).map_or(0, |(id, _)| id);
    let count = |event| lru::count_state(id, node, event, pages as u64);
    count(back);
    if !is_recent(shadow, file) {
        return;
    }
    let restore = if shadow & WAS_ACTIVE != 0 {
        WORKINGSET
    } else {
        0
    };
    lru::change_word(phys, |word| (word != 0).then_some(word | ACTIVE | restore));
    lru::age(id, node, pages);
    count(active);
    if restore != 0 {
        count(restored);
    }
}

/// How many places a page of a file can be at.
const WAYS: usize = 8;

/// The table: what [`evicted`] says in the lower [`PLACE_BITS`] bits, and above them a part of
/// the hash of the page. 0 is a free place.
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
fn places_of(hash: u64) -> Option<(&'static [AtomicU64], u64)> {
    let table = TABLE.load(Ordering::Acquire);
    if table.is_null() {
        return None;
    }
    let sets = PLACES.load(Ordering::Relaxed) / WAYS;
    let first = (hash as usize & (sets - 1)) * WAYS;
    // SAFETY: the table is never freed once it is published, and has `PLACES` places, a
    // power of two that is at least `WAYS` and was there before it.
    let places = unsafe { core::slice::from_raw_parts(table.add(first), WAYS) };
    Some((places, hash >> PLACE_BITS))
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

    /// One that is in no such cache, and that `name` is unique for.
    pub fn named(name: [u64; 3]) -> Self {
        let hash = |hash: u64, part: u64| mix(hash.wrapping_add(part));
        Self(name.into_iter().fold(0x9e37_79b9_7f4a_7c15, hash))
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
        let shadow = evicted(phys, pages, true);
        self.generation().fetch_or(1, Ordering::Relaxed);
        for page in first..first.saturating_add(pages as u64) {
            let Some((places, tag)) = places_of(self.hash(page)) else {
                return;
            };
            let mut at = 0;
            let mut longest = 0;
            for (index, place) in places.iter().enumerate() {
                let there = place.load(Ordering::Relaxed);
                if there == 0 || there >> PLACE_BITS == tag {
                    at = index;
                    break;
                }
                let since = (shadow >> TIME_SHIFT).wrapping_sub(there >> TIME_SHIFT);
                let ago = since & time_mask(true);
                if ago >= longest {
                    (at, longest) = (index, ago);
                }
            }
            places[at].store((tag << PLACE_BITS) | shadow, Ordering::Relaxed);
        }
    }

    /// What `page` left behind, which is forgotten with that; 0 if nothing.
    fn take(self, page: u64) -> u64 {
        let Some((places, tag)) = places_of(self.hash(page)) else {
            return 0;
        };
        for place in places {
            let there = place.load(Ordering::Relaxed);
            if there != 0 && there >> PLACE_BITS == tag {
                let taken = place.compare_exchange(there, 0, Ordering::Relaxed, Ordering::Relaxed);
                return taken.map_or(0, |there| there & ((1 << PLACE_BITS) - 1));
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
    use crate::buddy::Zone;
    use crate::frame::free_frame;
    use crate::lru::tests::{charge_to, check, Check, Groups};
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
        use crate::frame::{
            alloc_frame_on_strict_for_ctx, count_uncharged, free_pages, AllocContext,
        };
        use crate::vmstat::PageKind;

        const PAGE: u64 = 7;
        init();
        if TABLE.load(Ordering::Acquire).is_null() {
            return TestResult::Skip("no memory for the table");
        }
        // A single eviction can advance the file clock by a whole bucket.
        // Keep that many pages active on the same node as the refault.
        let order = step_order(true) as u8;
        let pages = 1usize << order;
        let ctx = AllocContext::KernelAboveMin;
        let Ok(used) = crate::alloc_cache_pages(order, ctx) else {
            return TestResult::Skip("no memory for an active folio");
        };
        let node = node_for_phys(used.start_address().raw());
        let Ok(frame) = alloc_frame_on_strict_for_ctx(node, node, ctx) else {
            free_pages(used, order);
            return TestResult::Skip("no memory on the folio's node");
        };
        count_uncharged(frame, 0, PageKind::File);
        crate::active::mark_accessed(used.start_address(), pages);
        crate::active::mark_accessed(used.start_address(), pages);
        let phys = frame.start_address();
        let file = File::new(u64::from(u32::MAX), 1, 2);
        let rest = |word: u32| Some(word & !(ACTIVE | WORKINGSET));
        let set = |change: fn(u32) -> Option<u32>| {
            lru::change_word(phys, change);
        };
        lru::drain_all();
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
            // Cross a bucket boundary on this eviction, whatever the previous tests did.
            let offset = lru::now(0, node) as usize & (pages - 1);
            lru::age(0, node, pages - 1 - offset);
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
            // As if half of what the time can tell of had gone by.
            let long = (time_mask(true) as usize / 2) << step_order(true);
            lru::age(0, node, long);
            file.refault(PAGE, phys, 1);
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
        free_pages(used, order);
        result.map_or_else(TestResult::Fail, |()| TestResult::Pass)
    }
    kernel_test_in!(
        "memory/workingset",
        smoke_workingset_page_back_soon_is_active
    );

    /// The time of a page is that of the cgroup which was short of memory: when the one above
    /// its own was at its limit, only that one's goes on.
    fn smoke_workingset_time_is_of_the_cgroup_that_was_short() -> TestResult {
        let run = |phys: PhysAddr| -> Check {
            let groups = Groups::new(&[None, Some(0)])?;
            let (above, own) = (groups.id(0), groups.id(1));
            let node = node_for_phys(phys.raw());
            charge_to(phys, own)?;
            for (target, goes_on) in [(above, [1, 0]), (own, [1, 1])] {
                let times = || [above, own].map(|id| lru::now(id, node));
                let before = times();
                let scan = lru::Scan {
                    zone: Zone::Normal,
                    target,
                    wanted: lru::CLUSTER,
                };
                let mut taken = lru::Cluster::new();
                lru::isolate((own, node), Lru::InactiveFile, scan, &mut taken);
                let shadow = evicted(phys, 1, true);
                let after = times();
                lru::put_back(taken.pages(), 0, 0, |_| false);
                check(taken.count() == 1, "the page was on no list")?;
                check(
                    (shadow >> MEMCG_SHIFT) as u32 & ((1 << MEMCG_BITS) - 1) == target,
                    "the time is not that of the cgroup which reclaim ran for",
                )?;
                check(
                    (0..2).all(|at| after[at] - before[at] == goes_on[at]),
                    "the time went on in the wrong cgroups",
                )?;
                check(
                    evicted(phys, 1, false) != shadow && lru::taken_for(phys) == 0,
                    "a page on its list is still one of a pass",
                )?;
            }
            Ok(())
        };
        let Ok(frame) = crate::alloc_cache_frame() else {
            return TestResult::Skip("no memory");
        };
        let outcome = run(frame.start_address());
        free_frame(frame);
        outcome.err().unwrap_or(TestResult::Pass)
    }
    kernel_test_in!(
        "memory/workingset",
        smoke_workingset_time_is_of_the_cgroup_that_was_short
    );
}
