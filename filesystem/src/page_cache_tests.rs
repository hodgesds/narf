// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smoke tests for the reclaiming [`crate::page_cache::PageCache`].
//!
//! The cache must stay bounded (a distro boot streams hundreds of MiB
//! of shared libraries through it) via a CLOCK approximate-LRU and a
//! free-memory watermark, while never dropping a page that still owes
//! a writeback.

extern crate alloc;

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::tcb_arena::TcbArc;

use crate::page_cache::{
    default_capacity_pages, set_default_capacity_pages, set_free_pages_hook,
    set_low_watermark_pages, CacheFolio, FileMapping, PageCache, PageKey,
};

fn key(page_off: u64) -> PageKey {
    PageKey {
        fs_id: 0,
        inode: 0,
        page_off,
    }
}

fn clean_folio(fill: u8) -> CacheFolio {
    let mut folio = CacheFolio::alloc_zeroed().expect("cache folio frame for test");
    folio[..].fill(fill);
    folio
}

fn clean_order_folio(order: u8, fill: u8) -> CacheFolio {
    let mut folio =
        CacheFolio::alloc_order_zeroed(order).expect("ordered cache folio frame for test");
    folio[..].fill(fill);
    folio
}

/// Restore the process-global watermark + free-page hook so a test
/// never leaks memory-pressure state into its neighbours or the boot.
fn reset_globals() {
    set_low_watermark_pages(0);
    set_free_pages_hook(None);
}

/// Reclaim for a node takes the pages of that node and no others, and the counters
/// say on which node a page lies.
#[cfg(feature = "kernel-test")]
fn smoke_page_cache_reclaim_keeps_to_its_node() -> TestResult {
    use crate::writeback::{node_page_state_on, NodeStat};
    use narf_memory::reclaim::ReclaimCtx;

    // No test machine has as many nodes.
    const FAR: usize = narf_memory::FRAME_MAX_NUMA_NODES - 1;
    reset_globals();
    let count = || node_page_state_on(Some(FAR), NodeStat::FilePages);
    let before = count();
    let cache = PageCache::with_capacity(0);
    let shrink_far = |nr| cache.shrink_for(&ReclaimCtx::for_node(FAR, nr), nr);
    for i in 0..8 {
        let node = if i % 2 == 0 { 0 } else { FAR as u8 };
        cache.__insert_folio_for_test(key(i), clean_folio(i as u8).__on_node(node));
    }
    let here = |odd: u64| {
        (0..8)
            .filter(|page| page % 2 == odd && cache.lookup_folio(key(*page)).is_some())
            .count()
    };
    if count() != before + 4 {
        return TestResult::Fail("the pages of a node were not counted there");
    }
    if shrink_far(3) != 3 || here(0) != 4 || here(1) != 1 {
        return TestResult::Fail("reclaim for a node did not take three of its pages");
    }
    if shrink_far(8) != 1 || here(0) != 4 || count() != before {
        return TestResult::Fail("reclaim for a node went on to another one");
    }
    if shrink_far(8) != 0 {
        return TestResult::Fail("reclaim found pages on an empty node");
    }
    // A page that comes back elsewhere is found on its new node alone.
    cache.__insert_folio_for_test(key(0), clean_folio(9).__on_node(FAR as u8));
    if shrink_far(8) != 1 || cache.shrink(8) != 3 || !cache.is_empty() {
        return TestResult::Fail("a page that changed its node was lost");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "filesystem/page_cache",
    smoke_page_cache_reclaim_keeps_to_its_node
);

/// `/proc/vmstat` counts the pages of files that reclaim looked at and took, by who
/// reclaims. What a cache drops for another reason is no reclaim.
#[cfg(feature = "kernel-test")]
fn smoke_page_cache_reclaim_is_counted() -> TestResult {
    use narf_memory::reclaim::{ReclaimCtx, ReclaimFlags};
    use narf_memory::vmstat::{events, VmEvent};

    const COUNTED: [VmEvent; 6] = [
        VmEvent::PgstealDirect,
        VmEvent::PgstealKswapd,
        VmEvent::PgstealFile,
        VmEvent::PgscanDirect,
        VmEvent::PgscanKswapd,
        VmEvent::PgscanFile,
    ];
    reset_globals();
    let cache = PageCache::with_capacity(0);
    for i in 0..6 {
        cache.__insert_folio_for_test(key(i), clean_folio(i as u8));
    }
    let pass = |flags: ReclaimFlags| {
        let before = COUNTED.map(events);
        let ctx = ReclaimCtx {
            flags,
            ..ReclaimCtx::global(2)
        };
        let freed = cache.shrink_for(&ctx, 2);
        let after = COUNTED.map(events);
        let counted: [u64; 6] = core::array::from_fn(|event| after[event] - before[event]);
        (freed, counted)
    };
    let (freed, [direct, kswapd, file, looked_direct, looked_kswapd, looked]) =
        pass(ReclaimFlags::DIRECT);
    if freed != 2 || direct != 2 || file != 2 || kswapd != 0 {
        return TestResult::Fail("the pages a task took itself are not counted as such");
    }
    if looked_direct < 2 || looked != looked_direct || looked_kswapd != 0 {
        return TestResult::Fail("the pages a task looked at itself are not counted as such");
    }
    let (freed, [direct, kswapd, file, looked_direct, looked_kswapd, looked]) =
        pass(ReclaimFlags::KSWAPD);
    if freed != 2 || kswapd != 2 || file != 2 || direct != 0 {
        return TestResult::Fail("the pages kswapd took are not counted as such");
    }
    if looked_kswapd < 2 || looked != looked_kswapd || looked_direct != 0 {
        return TestResult::Fail("the pages kswapd looked at are not counted as such");
    }
    let dropped = pass(ReclaimFlags::GLOBAL.union(ReclaimFlags::DROP_CACHES));
    if dropped != (2, [0; 6]) {
        return TestResult::Fail("dropped caches count as reclaim");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
kernel_test_in!("filesystem/page_cache", smoke_page_cache_reclaim_is_counted);

/// With the value 4 of `vm.zone_reclaim_mode` the task makes room for each page of a file
/// before it allocates it, and for a block as a whole; without it, for none.
#[cfg(feature = "kernel-test")]
fn smoke_page_cache_makes_room_for_each_page() -> TestResult {
    use core::sync::atomic::{AtomicUsize, Ordering};
    use narf_memory::reclaim::{
        set_make_room_hook, set_zone_reclaim_mode, zone_reclaim_mode, RoomFor,
    };

    static PAGES: AtomicUsize = AtomicUsize::new(0);
    fn note(what: RoomFor) {
        if let RoomFor::Cache { order } = what {
            PAGES.fetch_add(1 << order, Ordering::Relaxed);
        }
    }

    let mode = zone_reclaim_mode();
    let Some(before) = set_make_room_hook(note) else {
        return TestResult::Fail("nothing makes room for a task");
    };
    let made = |mode| {
        set_zone_reclaim_mode(mode);
        PAGES.store(0, Ordering::Relaxed);
        drop(clean_folio(1));
        let one = PAGES.load(Ordering::Relaxed);
        drop(clean_order_folio(2, 1));
        (one, PAGES.load(Ordering::Relaxed))
    };
    let (without, with) = (made(1), made(1 | 4));
    set_zone_reclaim_mode(mode);
    set_make_room_hook(before);
    if without != (0, 0) {
        return TestResult::Fail("the value 1 has pages unmapped");
    }
    // Others read files meanwhile.
    if with.0 == 0 || with.1 < with.0 + 4 {
        return TestResult::Fail("no room was made first for a page of a file");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "filesystem/page_cache",
    smoke_page_cache_makes_room_for_each_page
);

/// Inserting past the hard ceiling evicts a cold clean page, keeping
/// the resident set bounded.
fn smoke_page_cache_hard_cap_evicts_clean() -> TestResult {
    reset_globals();
    let cache = PageCache::with_capacity(4);
    for i in 0..4 {
        cache.__insert_folio_for_test(key(i), clean_folio(i as u8));
    }
    if cache.len() != 4 {
        return TestResult::Fail("fill to capacity should hold 4 pages");
    }
    cache.__insert_folio_for_test(key(4), clean_folio(4));
    if cache.len() != 4 {
        return TestResult::Fail("cache exceeded its capacity ceiling");
    }
    if cache.lookup_folio(key(4)).is_none() {
        return TestResult::Fail("newest page must be resident");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/page_cache",
    smoke_page_cache_hard_cap_evicts_clean
);

/// CLOCK second chance: a page referenced (looked up) since the last
/// sweep survives an eviction that instead claims a colder page.
fn smoke_page_cache_clock_second_chance() -> TestResult {
    reset_globals();
    let cache = PageCache::with_capacity(3);
    cache.__insert_folio_for_test(key(0), clean_folio(0));
    cache.__insert_folio_for_test(key(1), clean_folio(1));
    cache.__insert_folio_for_test(key(2), clean_folio(2));
    // Reference the oldest page — it must NOT be the one evicted next.
    if cache.lookup_folio(key(0)).is_none() {
        return TestResult::Fail("key 0 should be resident before the sweep");
    }
    cache.__insert_folio_for_test(key(3), clean_folio(3)); // overflow → one eviction
    if cache.len() != 3 {
        return TestResult::Fail("capacity ceiling not held");
    }
    if cache.lookup_folio(key(0)).is_none() {
        return TestResult::Fail("referenced page must survive (CLOCK second chance)");
    }
    if cache.lookup_folio(key(1)).is_some() {
        return TestResult::Fail("the cold page (key 1) should have been evicted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/page_cache",
    smoke_page_cache_clock_second_chance
);

/// A page of a file that is used again after others is active, and counts as that until
/// it is dropped. Hits in a row are one use.
fn smoke_page_cache_page_used_twice_is_active() -> TestResult {
    use narf_memory::vmstat::{node_pages, NodeItem};

    reset_globals();
    let active = || node_pages(None, NodeItem::ActiveFile);
    let before = active();
    let cache = PageCache::with_capacity(8);
    for page in 0..3 {
        cache.__insert_folio_for_test(key(page), clean_folio(page as u8));
    }
    let hit = |page: u64| cache.lookup_folio(key(page)).is_some();
    if !(hit(0) && hit(0) && hit(0) && hit(1)) || active() != before {
        return TestResult::Fail("a page that was read once is active");
    }
    if !(hit(0) && hit(2) && hit(1)) || active() != before + 2 {
        return TestResult::Fail("a page that was used twice is not active");
    }
    drop(cache);
    if active() != before {
        return TestResult::Fail("a page that is gone counts as active");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/page_cache",
    smoke_page_cache_page_used_twice_is_active
);

/// Dirty pages still owe a writeback and must never be evicted, even
/// under sustained clean-page pressure.
fn smoke_page_cache_never_evicts_dirty() -> TestResult {
    reset_globals();
    let cache = PageCache::with_capacity(2);
    cache.__insert_folio_for_test(key(0), clean_folio(0));
    cache.__insert_folio_for_test(key(1), clean_folio(1));
    if !cache.mark_dirty(key(0)) {
        return TestResult::Fail("mark_dirty on a resident page must succeed");
    }
    for i in 2..20 {
        cache.__insert_folio_for_test(key(i), clean_folio(i as u8));
    }
    if cache.lookup_folio(key(0)).is_none() {
        return TestResult::Fail("a dirty page must never be evicted");
    }
    let drained = cache.take_dirty(0, 0, 0, u64::MAX);
    if drained.len() != 1 || drained[0].0 != key(0) {
        return TestResult::Fail("dirty page's writeback obligation was lost");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/page_cache", smoke_page_cache_never_evicts_dirty);

/// A dirty page that reclaim meets counts, on its node, and not where nobody reclaims.
fn smoke_page_cache_counts_dirty_pages_met() -> TestResult {
    use narf_memory::reclaim::{ReclaimCtx, ReclaimFlags};
    use narf_memory::vmstat::{events, VmEvent};

    reset_globals();
    let cache = PageCache::with_capacity(0);
    cache.__insert_folio_for_test(key(0), clean_folio(0));
    if !cache.mark_dirty(key(0)) {
        return TestResult::Fail("mark_dirty on a resident page must succeed");
    }
    let met = || events(VmEvent::VmscanImmediate);
    let before = met();
    cache.shrink(1);
    if met() != before {
        return TestResult::Fail("a pass that is no reclaim counts");
    }
    let ctx = ReclaimCtx {
        flags: ReclaimFlags::KSWAPD,
        ..ReclaimCtx::global(1)
    };
    if cache.shrink_for(&ctx, 1) != 0 || met() == before {
        return TestResult::Fail("a dirty page that reclaim met does not count");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/page_cache",
    smoke_page_cache_counts_dirty_pages_met
);

/// The walks over a range of a file with more folios than a list made under the
/// cache's lock can hold: each finds all of them, and only them.
fn smoke_page_cache_walks_a_long_file() -> TestResult {
    const PAGES: u64 = 3000;
    reset_globals();
    let cache = PageCache::with_capacity(0);
    for page in 0..PAGES {
        cache.__insert_folio_for_test(key(page), clean_folio(page as u8));
        if page % 2 == 0 && !cache.mark_dirty(key(page)) {
            return TestResult::Fail("a resident page was not dirtied");
        }
    }
    // Clean are the odd pages, 1490 of them from 10 to before 2990.
    if cache.invalidate_range(0, 0, 10, PAGES - 10) != 1490
        || cache.lookup_folio(key(9)).is_none()
        || cache.lookup_folio(key(11)).is_some()
        || cache.lookup_folio(key(PAGES - 11)).is_some()
        || cache.lookup_folio(key(PAGES - 9)).is_none()
    {
        return TestResult::Fail("the clean pages of the range were not dropped");
    }
    let dirty = cache.take_dirty(0, 0, 0, u64::MAX);
    if dirty.len() != 1500 || dirty.iter().zip(0..).any(|((at, _), n)| *at != key(2 * n)) {
        return TestResult::Fail("the dirty pages were not all taken, in order");
    }
    drop(dirty);
    // They are clean now.
    if cache.drop_clean_range(0, 0, 0, 1000) != 505 {
        return TestResult::Fail("dropbehind left pages of the range");
    }
    if cache.remove_range(0, 0, 0, u64::MAX) != 1005 || !cache.is_empty() {
        return TestResult::Fail("the truncation left pages");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/page_cache", smoke_page_cache_walks_a_long_file);

/// Reclaim finds a clean page behind many dirty ones, and the last try before
/// the OOM killer runs looks at the whole cache.
fn smoke_page_cache_reclaim_looks_past_dirty_pages() -> TestResult {
    reset_globals();
    // More dirty pages than one window has, and than one call looks at.
    for (dirty, last_try) in [(300, false), (2100, true)] {
        let cache = PageCache::with_capacity(0);
        for i in 0..=dirty {
            cache.__insert_folio_for_test(key(i), clean_folio(1));
            if i < dirty && !cache.mark_dirty(key(i)) {
                return TestResult::Fail("mark_dirty on a resident page must succeed");
            }
        }
        let freed = if last_try {
            cache.shrink_memcg(0, 1, 0).freed
        } else {
            cache.shrink(1)
        };
        if freed != 1 || cache.lookup_folio(key(dirty)).is_some() {
            return TestResult::Fail("the clean page behind dirty ones was not freed");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/page_cache",
    smoke_page_cache_reclaim_looks_past_dirty_pages
);

/// A page installed in a borrowed user PTE carries an external folio hold.
/// Reclaim may evict it only after the last PTE releases that hold.
fn smoke_page_cache_mapped_folio_is_pinned_until_unmap() -> TestResult {
    reset_globals();
    let cache = TcbTcbArc::new(PageCache::with_capacity(0));
    let mapping = FileMapping::new(cache.clone(), 7, 42);
    cache.__insert_folio_for_test(
        PageKey {
            fs_id: 7,
            inode: 42,
            page_off: 0,
        },
        clean_folio(0x5a),
    );
    let folio = mapping.lookup(0).expect("inserted file folio");
    let phys = folio.mmap_frame();
    drop(folio);
    if cache.shrink(1) != 0 || cache.is_empty() {
        return TestResult::Fail("reclaim evicted a user-mapped cache folio");
    }
    if !crate::page_cache::release_mapped_folio(phys) {
        return TestResult::Fail("unmap did not release the mapped folio");
    }
    if cache.shrink(1) != 1 || !cache.is_empty() {
        return TestResult::Fail("unmapped clean folio did not become reclaimable");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/page_cache",
    smoke_page_cache_mapped_folio_is_pinned_until_unmap
);

/// What `write(2)` or a truncate puts into a cached page may be instructions: the
/// next mapping that can run it makes them known to the instruction caches. The
/// other pages of the folio are left alone.
#[cfg(target_arch = "aarch64")]
fn smoke_page_cache_store_forgets_icache_sync() -> TestResult {
    use narf_memory::icache::{__is_synced_for_test, __sync_for_test};

    reset_globals();
    let cache = alloc::sync::TcbArc::new(PageCache::with_capacity(0));
    let mapping = FileMapping::new(cache.clone(), 7, 43);
    cache.__insert_folio_for_test(
        PageKey {
            fs_id: 7,
            inode: 43,
            page_off: 0,
        },
        clean_order_folio(1, 0x1f),
    );
    let (Some(first), Some(second)) = (mapping.lookup(0), mapping.lookup(1)) else {
        return TestResult::Fail("the pages of the folio are missing");
    };
    let pages = [first.mmap_frame(), second.mmap_frame()];
    let known = || pages.map(|phys| __is_synced_for_test(narf_memory::PhysAddr::new(phys)));
    let sync = || {
        for phys in pages {
            __sync_for_test(narf_memory::PhysAddr::new(phys));
        }
        known()
    };
    let new = known();
    let mapped = sync();
    second.write(8, &[0xd5; 4]);
    let written = known();
    let again = sync();
    first.zero(0, 16);
    let zeroed = known();
    drop((first, second));
    if !pages
        .iter()
        .all(|&phys| crate::page_cache::release_mapped_folio(phys))
    {
        return TestResult::Fail("unmap did not release the mapped folio");
    }
    cache.shrink(1);
    if new != [false; 2] || mapped != [true; 2] || again != [true; 2] {
        return TestResult::Fail("a page is known before it can be run, or not then");
    }
    if written != [true, false] || zeroed != [false, true] {
        return TestResult::Fail("a store did not take the mark from its page alone");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!(
    "filesystem/page_cache",
    smoke_page_cache_store_forgets_icache_sync
);

/// `drop_clean_range` is RWF_DONTCACHE's dropbehind: within the range it
/// drops exactly the folios reclaim could — clean, and held by nothing but
/// the cache. A dirty page, a user-mapped page and a page someone holds all
/// stay; the mapped one becomes droppable once unmapped.
fn smoke_page_cache_drop_clean_range_spares_dirty_mapped_and_held() -> TestResult {
    reset_globals();
    let cache = TcbTcbArc::new(PageCache::with_capacity(0));
    let mapping = FileMapping::new(cache.clone(), 7, 42);
    for page in 0..5 {
        cache.__insert_folio_for_test(
            PageKey {
                fs_id: 7,
                inode: 42,
                page_off: page,
            },
            clean_folio(page as u8),
        );
    }
    if !mapping.mark_dirty(1) {
        return TestResult::Fail("mark_dirty on a resident page must succeed");
    }
    let mapped = mapping.lookup(2).expect("inserted file folio");
    let phys = mapped.mmap_frame();
    drop(mapped);
    let held = mapping.lookup(3).expect("inserted file folio");
    // Page 4 lies outside the range.
    if mapping.drop_clean_range(0, 4) != 1 {
        return TestResult::Fail("dropbehind did not drop exactly the one clean, unheld page");
    }
    if mapping.lookup(0).is_some() {
        return TestResult::Fail("the clean, unheld page survived dropbehind");
    }
    if mapping.lookup(1).is_none() || mapping.lookup(2).is_none() || mapping.lookup(4).is_none() {
        return TestResult::Fail("dropbehind dropped a dirty, mapped or out-of-range page");
    }
    drop(held);
    if !crate::page_cache::release_mapped_folio(phys) {
        return TestResult::Fail("unmap did not release the mapped folio");
    }
    if mapping.drop_clean_range(0, 4) != 2 || mapping.lookup(1).is_none() {
        return TestResult::Fail("released pages did not become droppable, or the dirty one went");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/page_cache",
    smoke_page_cache_drop_clean_range_spares_dirty_mapped_and_held
);

/// Free-memory watermark: with no hard cap, a cache under the free
/// watermark sheds clean pages toward the reclaim floor; the same
/// workload with plenty of free memory keeps every page.
fn smoke_page_cache_watermark_reclaim() -> TestResult {
    // No hard ceiling — isolate watermark behaviour.
    // Plenty of free memory (hook well above the watermark): no reclaim.
    reset_globals();
    set_low_watermark_pages(1000);
    fn plenty() -> usize {
        1_000_000
    }
    set_free_pages_hook(Some(plenty));
    let relaxed = PageCache::with_capacity(0);
    for i in 0..600 {
        relaxed.__insert_folio_for_test(key(i), clean_folio(0));
    }
    if relaxed.len() != 600 {
        reset_globals();
        return TestResult::Fail("no reclaim expected when free memory is plentiful");
    }

    // Now simulate pressure: free below the watermark on every insert.
    fn starved() -> usize {
        1
    }
    set_free_pages_hook(Some(starved));
    let pressed = PageCache::with_capacity(0);
    for i in 0..600 {
        pressed.__insert_folio_for_test(key(i), clean_folio(0));
    }
    let n = pressed.len();
    reset_globals();
    if n >= 600 {
        return TestResult::Fail("watermark reclaim did not shed clean pages under pressure");
    }
    if n == 0 {
        return TestResult::Fail("watermark reclaim emptied the cache below its floor");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/page_cache", smoke_page_cache_watermark_reclaim);

/// `PageCache::new()` follows the process-global default ceiling so
/// the cache scales with the RAM-sized value boot installs, rather
/// than a compile-time constant.
fn smoke_page_cache_new_follows_global_default() -> TestResult {
    reset_globals();
    let saved = default_capacity_pages();
    set_default_capacity_pages(4);
    let cache = PageCache::new();
    for i in 0..10 {
        cache.__insert_folio_for_test(key(i), clean_folio(0));
    }
    let n = cache.len();
    set_default_capacity_pages(saved); // restore boot's RAM-sized value
    if n != 4 {
        return TestResult::Fail("new() did not honour the global default ceiling");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/page_cache",
    smoke_page_cache_new_follows_global_default
);

/// The shrinker path (`reclaimable` / `shrink`) sheds clean pages under
/// memory pressure but never a dirty page (which still owes a writeback).
fn smoke_page_cache_shrink_evicts_clean_keeps_dirty() -> TestResult {
    reset_globals();
    let cache = PageCache::with_capacity(0); // unbounded: isolate shrink()
    for i in 0..10 {
        cache.__insert_folio_for_test(key(i), clean_folio(0));
    }
    cache.mark_dirty(key(3));
    cache.mark_dirty(key(7));
    if cache.reclaimable() != 8 {
        return TestResult::Fail("reclaimable must count only the 8 clean pages");
    }
    if cache.shrink(5) != 5 || cache.len() != 5 {
        return TestResult::Fail("shrink(5) should evict exactly 5 clean pages");
    }
    if cache.lookup_folio(key(3)).is_none() || cache.lookup_folio(key(7)).is_none() {
        return TestResult::Fail("dirty pages must survive shrink");
    }
    // Over-ask: evicts the 3 remaining clean pages, keeps both dirty.
    if cache.shrink(100) != 3 {
        return TestResult::Fail("shrink should evict the remaining clean pages");
    }
    if cache.len() != 2 || cache.reclaimable() != 0 {
        return TestResult::Fail("only the 2 dirty pages should remain");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/page_cache",
    smoke_page_cache_shrink_evicts_clean_keeps_dirty
);

/// Eviction drops each folio outside the cache lock (one eviction per
/// lock hold on every path), so a bulk shrink and a bulk ceiling
/// enforcement must still account exactly across the relocks.
fn smoke_page_cache_bulk_eviction_accounts_exactly() -> TestResult {
    reset_globals();
    let cache = PageCache::with_capacity(0);
    for i in 0..300 {
        cache.__insert_folio_for_test(key(i), clean_folio(0));
    }
    if cache.shrink(150) != 150 || cache.len() != 150 {
        return TestResult::Fail("shrink(150) did not evict exactly half the cache");
    }
    if cache.shrink_memcg(0, 200, 0).freed != 150 || !cache.is_empty() {
        return TestResult::Fail("shrink_memcg did not evict exactly the rest");
    }
    let capped = PageCache::with_capacity(16);
    for i in 0..300 {
        capped.__insert_folio_for_test(key(i), clean_folio(0));
    }
    if capped.len() != 16 {
        return TestResult::Fail("ceiling enforcement did not hold across bulk inserts");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/page_cache",
    smoke_page_cache_bulk_eviction_accounts_exactly
);

/// A hard capacity of 0 with no watermark set is unbounded — the
/// escape hatch for callers that manage lifetime themselves.
fn smoke_page_cache_zero_capacity_unbounded() -> TestResult {
    reset_globals();
    let cache = PageCache::with_capacity(0);
    for i in 0..1000 {
        cache.__insert_folio_for_test(key(i), clean_folio(0));
    }
    if cache.len() != 1000 {
        return TestResult::Fail("capacity 0 + no watermark should disable eviction");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/page_cache",
    smoke_page_cache_zero_capacity_unbounded
);

/// Folios are cache-native rather than a page wrapper: a tail-page lookup
/// resolves to its aligned head, dirtying the tail dirties the whole folio,
/// accounting uses constituent pages, and reclaim never splits it.
fn smoke_page_cache_ordered_folio_lookup_accounting_and_reclaim() -> TestResult {
    reset_globals();
    let cache = PageCache::with_capacity(0);
    let mut allocation =
        CacheFolio::alloc_order_zeroed(1).expect("order-1 cache folio frame for test");
    allocation[..4096].fill(0x11);
    allocation[4096..].fill(0x22);
    if !cache.__insert_folio_for_test(key(8), allocation) {
        return TestResult::Fail("aligned order-1 folio insertion failed");
    }
    if cache.len() != 2 || cache.folio_count() != 1 {
        return TestResult::Fail("folio accounting did not count two constituent pages");
    }
    let tail = match cache.lookup_folio(key(9)) {
        Some(found) => found,
        None => return TestResult::Fail("tail-page lookup missed its containing folio"),
    };
    if tail.base_key() != key(8)
        || tail.page_index() != 1
        || tail.order() != 1
        || tail.page_bytes()[0] != 0x22
    {
        return TestResult::Fail("tail-page lookup returned the wrong folio view");
    }
    if !cache.mark_dirty(key(9)) || cache.reclaimable() != 0 || cache.shrink(2) != 0 {
        return TestResult::Fail("tail dirtying did not protect the complete folio");
    }
    let dirty = cache.take_dirty(0, 0, 0, u64::MAX);
    if dirty.len() != 1 || dirty[0].0 != key(8) || dirty[0].1.order() != 1 {
        return TestResult::Fail("writeback did not receive the complete folio at its head");
    }
    // A folio someone still references (the lookup and the writeback batch)
    // is in use as the cache's copy and is not reclaimable.
    if cache.reclaimable() != 0 || cache.shrink(2) != 0 {
        return TestResult::Fail("reclaim evicted a folio that was still referenced");
    }
    drop(tail);
    drop(dirty);
    if cache.shrink(1) != 0 || cache.len() != 2 {
        return TestResult::Fail("reclaim split a folio to satisfy a one-page request");
    }
    if cache.shrink(2) != 2 || !cache.is_empty() {
        return TestResult::Fail("reclaim did not free the complete order-1 folio");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/page_cache",
    smoke_page_cache_ordered_folio_lookup_accounting_and_reclaim
);

/// The folio-head index has one owner for every covered base page.
fn smoke_page_cache_rejects_misaligned_and_overlapping_folios() -> TestResult {
    reset_globals();
    let cache = PageCache::with_capacity(0);
    if cache.__insert_folio_for_test(key(3), clean_order_folio(1, 0x33)) {
        return TestResult::Fail("misaligned order-1 folio was published");
    }
    if !cache.__insert_folio_for_test(key(8), clean_order_folio(1, 0x44)) {
        return TestResult::Fail("aligned order-1 folio insertion failed");
    }
    if cache.__insert_folio_for_test(key(9), clean_folio(0x55)) {
        return TestResult::Fail("tail-page insertion overlapped a resident folio");
    }
    if cache.len() != 2 || cache.folio_count() != 1 {
        return TestResult::Fail("rejected overlap mutated folio accounting");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/page_cache",
    smoke_page_cache_rejects_misaligned_and_overlapping_folios
);

/// The CLOCK ring does not grow with pages that come and go, and a page that is
/// there keeps its place in it.
fn smoke_page_cache_ring_forgets_removed_pages() -> TestResult {
    let cache = PageCache::with_capacity(0);
    for page_off in 0..100 {
        cache.__insert_folio_for_test(key(page_off), clean_folio(1));
    }
    for round in 0..2000 {
        cache.__insert_folio_for_test(key(200), clean_folio(2));
        let dropped = match round % 3 {
            0 => cache.remove_range(0, 0, 200, 201),
            1 => cache.invalidate_range(0, 0, 200, 201),
            _ => cache.drop_clean_range(0, 0, 200, 201),
        };
        if dropped != 1 {
            return TestResult::Fail("the page was not removed");
        }
    }
    let entries = cache.__clock_len_for_test();
    if entries > 500 {
        return TestResult::Fail("the CLOCK ring grew with removed pages");
    }
    // One call looks at a part of the ring.
    let shed: usize = (0..10).map(|_| cache.shrink(100)).sum();
    if shed != 100 || !cache.is_empty() {
        return TestResult::Fail("a page is no longer in the CLOCK ring");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/page_cache",
    smoke_page_cache_ring_forgets_removed_pages
);

/// `invalidate_range` drops exactly the folios of one `(fs_id, inode)` that
/// overlap the page range — a multi-page folio straddling an end goes whole —
/// and leaves neighbours and other inodes cached.
fn smoke_page_cache_invalidate_range_is_exact() -> TestResult {
    let cache = PageCache::with_capacity(0);
    let other = |page_off| PageKey {
        fs_id: 0,
        inode: 7,
        page_off,
    };
    for p in [0u64, 1, 2, 3, 6] {
        cache.__insert_folio_for_test(key(p), clean_folio(p as u8));
        cache.__insert_folio_for_test(other(p), clean_folio(0xee));
    }
    // An order-1 folio over pages 4-5 straddles the range's start (5).
    if !cache.__insert_folio_for_test(key(4), clean_order_folio(1, 4)) {
        return TestResult::Fail("order-1 folio at page 4 was not inserted");
    }
    // Drop [1, 3) and [5, 6).
    let dropped = cache.invalidate_range(0, 0, 1, 3) + cache.invalidate_range(0, 0, 5, 6);
    if dropped != 4 {
        return TestResult::Fail("expected pages 1, 2 and the 4-5 folio (4 pages) dropped");
    }
    for (p, kept) in [
        (0, true),
        (1, false),
        (2, false),
        (3, true),
        (4, false),
        (5, false),
        (6, true),
    ] {
        if cache.lookup_folio(key(p)).is_some() != kept {
            return TestResult::Fail("invalidate_range kept or dropped the wrong page");
        }
    }
    for p in [0u64, 1, 2, 3, 6] {
        if cache.lookup_folio(other(p)).is_none() {
            return TestResult::Fail("invalidate_range touched another inode's pages");
        }
    }
    if cache.invalidate_range(0, 0, 3, 3) != 0 || cache.lookup_folio(key(3)).is_none() {
        return TestResult::Fail("an empty range must drop nothing");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/page_cache",
    smoke_page_cache_invalidate_range_is_exact
);

// ── The fill protocol (`get_or_fill`) ──────────────────────────────

mod fill_protocol {
    use super::*;
    use alloc::boxed::Box;
    use core::future::Future;
    use core::pin::Pin;
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

    use crate::page_cache::Filled;
    use crate::FsError;

    fn noop_waker() -> Waker {
        fn raw() -> RawWaker {
            unsafe fn clone(_: *const ()) -> RawWaker {
                raw()
            }
            unsafe fn noop(_: *const ()) {}
            const VTAB: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
            RawWaker::new(core::ptr::null(), &VTAB)
        }
        // SAFETY: every vtable entry is a no-op or rebuilds the same waker;
        // the null data pointer is never dereferenced.
        unsafe { Waker::from_raw(raw()) }
    }

    type FillFuture<'a> = Pin<Box<dyn Future<Output = Result<Filled, FsError>> + 'a>>;

    /// A fill that parks until `gate` opens, counts its runs in `runs`, and
    /// writes `byte` over the whole folio (or fails when `fail` is set).
    fn gated_fill<'a>(
        cache: &'a PageCache,
        page: u64,
        gate: &'a AtomicBool,
        runs: &'a AtomicUsize,
        byte: u8,
        fail: bool,
    ) -> FillFuture<'a> {
        Box::pin(
            cache.get_or_fill(key(page), 0, move |mut folio| async move {
                runs.fetch_add(1, Ordering::Relaxed);
                core::future::poll_fn(|_| {
                    if gate.load(Ordering::Acquire) {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
                if fail {
                    return Err(FsError::Io(narf_block::BlockError::IOError));
                }
                folio[..].fill(byte);
                Ok(folio)
            }),
        )
    }

    fn poll(fut: &mut FillFuture<'_>) -> Poll<Result<Filled, FsError>> {
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        fut.as_mut().poll(&mut cx)
    }

    /// Concurrent misses on one page issue ONE fill; the second caller parks
    /// on the ticket and then takes the published folio (Linux: the second
    /// reader sleeps on the locked folio instead of reading it again).
    fn smoke_page_cache_get_or_fill_coalesces_concurrent_misses() -> TestResult {
        let cache = PageCache::with_capacity(0);
        let gate = AtomicBool::new(false);
        let runs = AtomicUsize::new(0);
        let mut first = gated_fill(&cache, 3, &gate, &runs, 0xa1, false);
        let mut second = gated_fill(&cache, 3, &gate, &runs, 0xb2, false);
        if poll(&mut first).is_ready() || poll(&mut second).is_ready() {
            return TestResult::Fail("a gated fill completed before its device");
        }
        if runs.load(Ordering::Relaxed) != 1 {
            return TestResult::Fail("two concurrent misses on one page both filled");
        }
        gate.store(true, Ordering::Release);
        let a = match poll(&mut first) {
            Poll::Ready(Ok(a)) => a,
            _ => return TestResult::Fail("the filler did not finish once released"),
        };
        let b = match poll(&mut second) {
            Poll::Ready(Ok(b)) => b,
            _ => return TestResult::Fail("the parked caller did not take the published folio"),
        };
        if !a.published() || !b.published() {
            return TestResult::Fail("an uncontested fill was not published");
        }
        if a.folio().page_bytes()[0] != 0xa1 || b.folio().page_bytes()[0] != 0xa1 {
            return TestResult::Fail("the waiter saw different bytes than the fill");
        }
        if runs.load(Ordering::Relaxed) != 1 || cache.len() != 1 {
            return TestResult::Fail("the waiter refilled or the folio was not cached once");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/page_cache",
        smoke_page_cache_get_or_fill_coalesces_concurrent_misses
    );

    /// A page that reclaim took and that is read again counts; one that was invalidated
    /// or truncated since, or that `vm.drop_caches` took, does not.
    fn smoke_page_cache_page_read_again_counts() -> TestResult {
        use narf_memory::reclaim::{ReclaimCtx, ReclaimFlags};
        use narf_memory::vmstat::{events, VmEvent};

        reset_globals();
        narf_memory::workingset::init();
        let gate = AtomicBool::new(true);
        let runs = AtomicUsize::new(0);
        let read = |cache: &PageCache| {
            let filled = poll(&mut gated_fill(cache, 4, &gate, &runs, 1, false));
            matches!(filled, Poll::Ready(Ok(_)))
        };
        let take = |cache: &PageCache, flags| {
            let ctx = ReclaimCtx {
                flags,
                ..ReclaimCtx::global(1)
            };
            // The first pass may find the page used.
            cache.shrink_for(&ctx, 1) + cache.shrink_for(&ctx, 1) == 1
        };
        let again = || events(VmEvent::WorkingsetRefaultFile);
        let cuts: [fn(&PageCache); 4] = [
            |_| {},
            |cache| {
                cache.invalidate_range(0, 0, 4, 5);
            },
            |cache| {
                cache.remove_range(0, 0, 0, u64::MAX);
            },
            |_| {},
        ];
        for (index, cut) in cuts.into_iter().enumerate() {
            // A cache of its own for each, since a page that came back may be active, and
            // reclaim passes over it then.
            let cache = PageCache::with_capacity(0);
            let flags = if index == 3 {
                ReclaimFlags::DROP_CACHES
            } else {
                ReclaimFlags::KSWAPD
            };
            let before = again();
            let taken = read(&cache) && take(&cache, flags);
            cut(&cache);
            if !taken || !read(&cache) {
                return TestResult::Fail("a page is not read, taken and read again");
            }
            let counted = again() - before;
            if index == 0 && counted != 1 {
                return TestResult::Fail("a page that is read again does not count");
            }
            if index != 0 && counted != 0 {
                return TestResult::Fail("a page that did not go for want of room counts");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/page_cache",
        smoke_page_cache_page_read_again_counts
    );

    /// A page that a write makes, whole or read first, does not count as one that came back,
    /// though reclaim took it before: what it held is overwritten.
    fn smoke_page_cache_page_made_for_a_write_is_no_refault() -> TestResult {
        use narf_memory::reclaim::{ReclaimCtx, ReclaimFlags};
        use narf_memory::vmstat::{events, VmEvent};

        fn at_once<T>(future: impl Future<Output = T>) -> Option<T> {
            let waker = noop_waker();
            let mut cx = Context::from_waker(&waker);
            match core::pin::pin!(future).poll(&mut cx) {
                Poll::Ready(value) => Some(value),
                Poll::Pending => None,
            }
        }

        reset_globals();
        narf_memory::workingset::init();
        let ctx = ReclaimCtx {
            flags: ReclaimFlags::KSWAPD,
            ..ReclaimCtx::global(1)
        };
        let again = || events(VmEvent::WorkingsetRefaultFile);
        let fill = |folio: CacheFolio| core::future::ready(Ok(folio));
        for (way, counts) in [(0, 1), (1, 0), (2, 0)] {
            // Of its own for each: reclaim passes over a page that came back.
            let cache = TcbTcbArc::new(PageCache::with_capacity(0));
            let pages = FileMapping::new(cache.clone(), 7, 43);
            let read = at_once(pages.get_or_fill(4, fill));
            if !matches!(read, Some(Ok(_))) {
                return TestResult::Fail("a page is not read");
            }
            drop(read);
            // The first pass may find the page used.
            if cache.shrink_for(&ctx, 1) + cache.shrink_for(&ctx, 1) != 1 {
                return TestResult::Fail("a page that was read is not taken");
            }
            let before = again();
            let made = match way {
                0 => matches!(at_once(pages.get_or_fill(4, fill)), Some(Ok(_))),
                1 => matches!(at_once(pages.get_or_fill_to_write(4, fill)), Some(Ok(_))),
                _ => {
                    if let Some(fills) = pages.start_fills(4, 5, 1) {
                        fills.for_write().publish(&[7; 4096]);
                    }
                    pages.lookup(4).is_some()
                }
            };
            if !made {
                return TestResult::Fail("a page is not made again");
            }
            if again() - before != counts {
                return TestResult::Fail("not just the page that is read again counts");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/page_cache",
        smoke_page_cache_page_made_for_a_write_is_no_refault
    );

    /// Invalidation is per key. A write that invalidates the page being
    /// filled voids THAT fill (its bytes are returned to its caller but never
    /// cached, and a parked waiter refills); a write to another page voids
    /// nothing.
    fn smoke_page_cache_invalidation_voids_only_overlapping_fills() -> TestResult {
        let cache = PageCache::with_capacity(0);
        let gate = AtomicBool::new(false);
        let runs = AtomicUsize::new(0);
        let mut hit_fill = gated_fill(&cache, 5, &gate, &runs, 0x11, false);
        let mut spared_fill = gated_fill(&cache, 9, &gate, &runs, 0x22, false);
        let mut waiter = gated_fill(&cache, 5, &gate, &runs, 0x33, false);
        if poll(&mut hit_fill).is_ready()
            || poll(&mut spared_fill).is_ready()
            || poll(&mut waiter).is_ready()
        {
            return TestResult::Fail("a gated fill completed before its device");
        }
        if runs.load(Ordering::Relaxed) != 2 {
            return TestResult::Fail("expected one fill per page");
        }
        // The "write" lands on page 5 only.
        cache.invalidate_range(0, 0, 5, 6);
        // The waiter re-probes, finds no ticket, and starts its own fill.
        if poll(&mut waiter).is_ready() || runs.load(Ordering::Relaxed) != 3 {
            return TestResult::Fail("the waiter on an invalidated fill did not refill");
        }
        gate.store(true, Ordering::Release);
        let voided = match poll(&mut hit_fill) {
            Poll::Ready(Ok(v)) => v,
            _ => return TestResult::Fail("the invalidated fill did not complete"),
        };
        if voided.published() || voided.folio().page_bytes()[0] != 0x11 {
            return TestResult::Fail("an invalidated fill published its pre-write bytes");
        }
        let spared = match poll(&mut spared_fill) {
            Poll::Ready(Ok(v)) => v,
            _ => return TestResult::Fail("the unrelated fill did not complete"),
        };
        if !spared.published() {
            return TestResult::Fail("a write to page 5 voided the fill of page 9");
        }
        let refilled = match poll(&mut waiter) {
            Poll::Ready(Ok(v)) => v,
            _ => return TestResult::Fail("the refill did not complete"),
        };
        if !refilled.published() || refilled.folio().page_bytes()[0] != 0x33 {
            return TestResult::Fail("the post-write refill was not the cached copy");
        }
        match cache.lookup_folio(key(5)) {
            Some(found) if found.page_bytes()[0] == 0x33 => TestResult::Pass,
            _ => TestResult::Fail("page 5 does not hold the post-write fill"),
        }
    }
    kernel_test_in!(
        "filesystem/page_cache",
        smoke_page_cache_invalidation_voids_only_overlapping_fills
    );

    /// A failed fill and a dropped (cancelled) fill both release their
    /// ticket: nothing is cached and a parked waiter proceeds to fill itself
    /// instead of sleeping forever.
    fn smoke_page_cache_failed_or_dropped_fill_releases_its_waiters() -> TestResult {
        let cache = PageCache::with_capacity(0);
        let gate = AtomicBool::new(false);
        let runs = AtomicUsize::new(0);

        let mut failing = gated_fill(&cache, 1, &gate, &runs, 0, true);
        let mut waiter = gated_fill(&cache, 1, &gate, &runs, 0x44, false);
        if poll(&mut failing).is_ready() || poll(&mut waiter).is_ready() {
            return TestResult::Fail("a gated fill completed before its device");
        }
        gate.store(true, Ordering::Release);
        if !matches!(poll(&mut failing), Poll::Ready(Err(FsError::Io(_)))) {
            return TestResult::Fail("the failing fill did not report its error");
        }
        match poll(&mut waiter) {
            Poll::Ready(Ok(v)) if v.published() && v.folio().page_bytes()[0] == 0x44 => {}
            _ => return TestResult::Fail("the waiter of a failed fill did not fill itself"),
        }

        gate.store(false, Ordering::Release);
        let mut dropped = gated_fill(&cache, 2, &gate, &runs, 0x55, false);
        let mut waiter = gated_fill(&cache, 2, &gate, &runs, 0x66, false);
        if poll(&mut dropped).is_ready() || poll(&mut waiter).is_ready() {
            return TestResult::Fail("a gated fill completed before its device");
        }
        drop(dropped);
        gate.store(true, Ordering::Release);
        match poll(&mut waiter) {
            Poll::Ready(Ok(v)) if v.published() && v.folio().page_bytes()[0] == 0x66 => {}
            _ => return TestResult::Fail("the waiter of a dropped fill was stranded"),
        }
        if cache.len() != 2 {
            return TestResult::Fail("cache should hold exactly the two successful fills");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/page_cache",
        smoke_page_cache_failed_or_dropped_fill_releases_its_waiters
    );

    /// Reclaim never touches a fill ticket (it owns no frame yet) and the
    /// later publication accounts the folio exactly once.
    fn smoke_page_cache_reclaim_skips_fill_tickets() -> TestResult {
        let cache = TcbTcbArc::new(PageCache::with_capacity(0));
        let gate = AtomicBool::new(false);
        let runs = AtomicUsize::new(0);
        let mut fill = gated_fill(&cache, 7, &gate, &runs, 0x77, false);
        if poll(&mut fill).is_ready() {
            return TestResult::Fail("a gated fill completed before its device");
        }
        if cache.reclaimable() != 0 || cache.shrink(16) != 0 || !cache.is_empty() {
            return TestResult::Fail("reclaim counted or evicted an in-flight fill");
        }
        gate.store(true, Ordering::Release);
        if !matches!(poll(&mut fill), Poll::Ready(Ok(ref v)) if v.published()) {
            return TestResult::Fail("the fill did not publish");
        }
        if cache.len() != 1 || cache.reclaimable() != 1 {
            return TestResult::Fail("the published folio was not accounted once");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/page_cache",
        smoke_page_cache_reclaim_skips_fill_tickets
    );
}
