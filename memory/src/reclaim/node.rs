// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): mm/vmscan.c (`node_reclaim`, `__node_reclaim`,
// `node_pagecache_reclaimable`, `node_unmapped_file_pages`, `shrink_folio_list`),
// mm/page_alloc.c (`get_page_from_freelist`, `zone_allows_reclaim`,
// `setup_min_unmapped_ratio`, `setup_min_slab_ratio`).

//! Reclaim of a node before another is used (`vm.zone_reclaim_mode`).
//!
//! An allocation goes through the nodes that it may use, the nearest first, and takes
//! the first that is above its low mark. With `vm.zone_reclaim_mode` set, the task makes
//! room itself on each one that is not, before it goes on: if that is the node of its CPU
//! or has no CPU, is not further away than [`set_node_reclaim_distance`] says, and has
//! more cache than `vm.min_unmapped_ratio` or `vm.min_slab_ratio` leaves there.
//!
//! With the value 1 that takes clean pages of files that nobody has mapped, those that only
//! the swap cache has, and what the caches of the kernel can give. The value 4 has mapped ones unmapped too, and 4 with 2
//! has anonymous memory swapped out. Dirty pages of files are never written by the one
//! who reclaims: the flusher is woken for them.
//!
//! An allocation of user memory is made with the locks of an address space held, and one
//! of the kernel can be inside the driver of a swap device. So the allocation itself swaps
//! nothing out ([`Reach::Inside`]), and has pages unmapped only where it holds no
//! spinlock. Before that, where no spinlock is held yet and no device is waited for,
//! [`make_room_first`] does all of it: for a page fault, also when a system call finds a
//! page of its buffer missing, for each page of a file that is read in, for `mlock` and
//! whatever else brings pages of a program in, for `MAP_POPULATE`, `execve`, pipes and
//! the buffers of devices. Whoever waits there may hold any lock that sleeps, except those
//! that the device under a swap area needs for a request, for the page it asks for could
//! have to come back from there as well.
//!
//! The kernel heap makes room when it has grown on a node without room, and leaves
//! swapping to the kswapd of that node ([`make_room_for_heap`]).

use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

use super::{
    reclaim_anon_pages_ctx, shrink_all_ctx, swappiness, wake_flushers, watermark_low_node_zone,
    ReclaimCtx, ReclaimFlags,
};
use crate::buddy::Zone;
use crate::direct_reclaim::{run_in_place, InPlaceFor};
use crate::frame::{self, MAX_NUMA_NODES};
use crate::vmstat::{count_event, node_pages, slab_reclaimable_pages, NodeItem, VmEvent};

/// `RECLAIM_ZONE`: reclaim there at all.
const RECLAIM_ZONE: u32 = 1 << 0;
/// `RECLAIM_WRITE`: write dirty pages out.
const RECLAIM_WRITE: u32 = 1 << 1;
/// `RECLAIM_UNMAP`: unmap pages and swap them out.
const RECLAIM_UNMAP: u32 = 1 << 2;

/// The least that is reclaimed at once (`SWAP_CLUSTER_MAX`).
const BATCH: usize = 32;

/// `NODE_RECLAIM_PRIORITY`: there is one pass more than this.
const NODE_RECLAIM_PRIORITY: usize = 4;

static ZONE_RECLAIM_MODE: AtomicU32 = AtomicU32::new(0);

/// `vm.zone_reclaim_mode`; 0 is off, as at boot.
#[inline]
pub fn zone_reclaim_mode() -> u32 {
    ZONE_RECLAIM_MODE.load(Ordering::Relaxed)
}

/// Set `vm.zone_reclaim_mode`. Linux takes any number and looks at the three bits
/// it knows.
pub fn set_zone_reclaim_mode(mode: u32) {
    ZONE_RECLAIM_MODE.store(mode, Ordering::Relaxed);
}

/// `node_reclaim_enabled`.
#[inline]
pub(crate) fn node_reclaim_enabled() -> bool {
    zone_reclaim_mode() & (RECLAIM_ZONE | RECLAIM_WRITE | RECLAIM_UNMAP) != 0
}

/// Whether [`make_room_first`] has anything to do.
#[inline]
pub fn node_reclaim_unmaps() -> bool {
    zone_reclaim_mode() & RECLAIM_UNMAP != 0
}

/// `vm.min_unmapped_ratio`: how many hundredths of a node its unmapped cache must
/// exceed before `zone_reclaim_mode` reclaims there.
static MIN_UNMAPPED_RATIO: AtomicU64 = AtomicU64::new(1);

/// The live `vm.min_unmapped_ratio`.
pub fn min_unmapped_ratio() -> u64 {
    MIN_UNMAPPED_RATIO.load(Ordering::Relaxed)
}

/// Set `vm.min_unmapped_ratio`, at most 100.
pub fn set_min_unmapped_ratio(percent: u64) {
    MIN_UNMAPPED_RATIO.store(percent.min(100), Ordering::Relaxed);
}

/// `vm.min_slab_ratio`: the same for what the heap could give back there.
static MIN_SLAB_RATIO: AtomicU64 = AtomicU64::new(5);

/// The live `vm.min_slab_ratio`.
pub fn min_slab_ratio() -> u64 {
    MIN_SLAB_RATIO.load(Ordering::Relaxed)
}

/// Set `vm.min_slab_ratio`, at most 100.
pub fn set_min_slab_ratio(percent: u64) {
    MIN_SLAB_RATIO.store(percent.min(100), Ordering::Relaxed);
}

/// `node_reclaim_distance`: `RECLAIM_DISTANCE`, unless the CPUs say otherwise.
static NODE_RECLAIM_DISTANCE: AtomicU32 = AtomicU32::new(30);

/// Reclaim on no node that is further than `distance` from the first one that an
/// allocation may use (`zone_allows_reclaim`).
pub fn set_node_reclaim_distance(distance: u32) {
    NODE_RECLAIM_DISTANCE.store(distance, Ordering::Relaxed);
}

/// Pages of a node in the filesystems' own caches.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NodeFiles {
    /// Programs have them mapped.
    pub mapped: u64,
    /// Their file does not have their bytes yet.
    pub dirty: u64,
}

type NodeFilesHook = fn(usize) -> NodeFiles;
static NODE_FILES_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install what counts the pages of a node in the filesystems' own caches.
pub fn set_node_files_hook(hook: NodeFilesHook) {
    NODE_FILES_HOOK.store(hook as usize, Ordering::Release);
}

fn files_of(node: usize) -> NodeFiles {
    let hook = NODE_FILES_HOOK.load(Ordering::Acquire);
    if hook == 0 {
        return NodeFiles::default();
    }
    // SAFETY: only `set_node_files_hook` stores there, a `NodeFilesHook`.
    let hook: NodeFilesHook = unsafe { core::mem::transmute(hook) };
    hook(node)
}

type UnmapFilesHook = fn(&ReclaimCtx) -> usize;
static UNMAP_FILES_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install what unmaps clean pages of files for a pass of reclaim, and returns how many
/// of them it freed. The others that nobody has mapped any more are for the shrinker of
/// their cache. It is called with no lock held and may sleep.
pub fn set_unmap_files_hook(hook: UnmapFilesHook) {
    UNMAP_FILES_HOOK.store(hook as usize, Ordering::Release);
}

fn unmap_files(ctx: &ReclaimCtx) -> usize {
    let hook = UNMAP_FILES_HOOK.load(Ordering::Acquire);
    if hook == 0 {
        return 0;
    }
    // SAFETY: only `set_unmap_files_hook` stores there, an `UnmapFilesHook`.
    let hook: UnmapFilesHook = unsafe { core::mem::transmute(hook) };
    hook(ctx)
}

/// `node_pagecache_reclaimable`: the pages of files on `node` that reclaim with `mode`
/// could take. That is no dirty one, and without [`RECLAIM_UNMAP`] no mapped one and no
/// shared memory, which is on no list of files.
fn node_pagecache_reclaimable(node: usize, mode: u32) -> u64 {
    let pages = |item| node_pages(Some(node), item);
    let own = files_of(node);
    let cache = pages(NodeItem::File);
    let clean_or_not = if mode & RECLAIM_UNMAP != 0 {
        cache + pages(NodeItem::Shmem)
    } else {
        let mapped = own.mapped + pages(NodeItem::FileMapped) + pages(NodeItem::ShmemMapped);
        cache.saturating_sub(mapped)
    };
    clean_or_not.saturating_sub(own.dirty + pages(NodeItem::FileDirty))
}

/// Whether `node` has more cache of some kind than `mode` leaves there.
fn node_has_cache_to_spare(node: usize, mode: u32) -> bool {
    let share = |ratio: u64| -> u64 {
        [Zone::Dma32, Zone::Normal]
            .map(|zone| frame::node_zone_total(node, zone) as u64 * ratio / 100)
            .iter()
            .sum()
    };
    node_pagecache_reclaimable(node, mode) > share(min_unmapped_ratio())
        || slab_reclaimable_pages(Some(node)) > share(min_slab_ratio())
}

/// The nodes that [`reclaim_alone`] works on (`PGDAT_RECLAIM_LOCKED`), as a mask.
static NODES_IN_RECLAIM: AtomicU64 = AtomicU64::new(0);

/// `__node_reclaim`: have `reclaim` make a pass over `node`. Returns the pages freed;
/// `None` when another task makes such a pass there now.
pub(crate) fn reclaim_alone(node: usize, reclaim: impl FnOnce() -> usize) -> Option<usize> {
    let bit = 1u64 << node;
    if NODES_IN_RECLAIM.fetch_or(bit, Ordering::AcqRel) & bit != 0 {
        return None;
    }
    let freed = {
        // `memalloc_noreclaim_save`: what this allocates does not reclaim.
        let _scope = crate::context::MemallocScope::reclaim();
        reclaim()
    };
    NODES_IN_RECLAIM.fetch_and(!bit, Ordering::AcqRel);
    Some(freed)
}

/// What the one who reclaims can do itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reach {
    /// It is in the middle of an allocation, and can be the driver of any device: swap
    /// nothing out, and unmap only with stack enough left.
    Inside,
    /// It has asked for all it needs, and may write to a swap device: unmap and swap out.
    Outside,
    /// As that, but others may wait for it, as for a thread of the kernel that a device
    /// needs (`PF_MEMALLOC_NOIO`): unmap, and swap nothing out.
    OutsideNoSwap,
}

/// `node_reclaim`: make room for `pages` pages on `node`, which is below its low mark, if
/// it is a node for that. Does nothing where the caller may not wait. Returns the pages
/// freed.
#[cold]
#[inline(never)]
fn node_reclaim(node: usize, pages: usize, reach: Reach) -> usize {
    let mode = zone_reclaim_mode();
    if !node_has_cache_to_spare(node, mode)
        || narf_lib::context::in_irq()
        || crate::context::may_hold_spinlock()
        || !crate::context::alloc_flags().may_reclaim()
        // The CPUs of another node make room there themselves.
        || (node != frame::local_node() && frame::node_has_cpus(node))
    {
        return 0;
    }
    let mut freed = None;
    let limits = if crate::context::alloc_flags().may_enter_fs() {
        ReclaimFlags::empty()
    } else {
        ReclaimFlags::NO_FS
    };
    let mut pass = || {
        freed = crate::slowpath::as_reclaim(limits == ReclaimFlags::empty(), || {
            reclaim_alone(node, || make_room(node, pages, mode, reach, limits))
        });
    };
    match reach {
        Reach::Inside => run_in_place(InPlaceFor::Pages, &mut pass),
        // The one who called [`make_room_outside`] has seen to all that.
        Reach::Outside | Reach::OutsideNoSwap => pass(),
    }
    let Some(freed) = freed else {
        return 0;
    };
    let event = if freed >= pages {
        VmEvent::ZoneReclaimSuccess
    } else {
        VmEvent::ZoneReclaimFailed
    };
    count_event(event, 1);
    freed
}

/// The passes of [`node_reclaim`], until `pages` pages are free or one frees nothing.
/// `limits`: what the scope of the one who needs them forbids.
fn make_room(node: usize, pages: usize, mode: u32, reach: Reach, limits: ReclaimFlags) -> usize {
    let unmap = mode & RECLAIM_UNMAP != 0;
    let target = pages.max(BATCH);
    let cache = ReclaimFlags::DIRECT
        .union(ReclaimFlags::NO_SWAP)
        .union(limits);
    let cache = if unmap {
        cache
    } else {
        cache.union(ReclaimFlags::NO_UNMAP)
    };
    let pass = |freed: usize, flags| ReclaimCtx {
        flags,
        ..ReclaimCtx::for_node(node, target.saturating_sub(freed))
    };
    let mut freed = 0;
    for _ in 0..=NODE_RECLAIM_PRIORITY {
        let before = freed;
        freed += shrink_all_ctx(&pass(freed, cache));
        // These are in swap already, and nobody has them mapped.
        if swappiness() != 0 {
            freed += crate::swap_cache::reclaim(&pass(freed, cache));
        }
        if unmap && freed < target {
            let mut more = || {
                freed += unmap_files(&pass(freed, cache));
                freed += shrink_all_ctx(&pass(freed, cache));
                // An anonymous page is written when it is swapped out, so without the
                // value 2 only what programs gave up goes.
                let swaps =
                    reach == Reach::Outside && mode & RECLAIM_WRITE != 0 && swappiness() != 0;
                let anon = if swaps && crate::swap::has_free_slots() {
                    ReclaimFlags::DIRECT
                } else {
                    cache
                };
                freed += reclaim_anon_pages_ctx(&pass(freed, anon));
            };
            match reach {
                Reach::Inside => run_in_place(InPlaceFor::Unmapping, &mut more),
                Reach::Outside | Reach::OutsideNoSwap => more(),
            }
        }
        if freed >= pages || freed == before {
            break;
        }
    }
    if freed < pages && files_of(node).dirty + node_pages(Some(node), NodeItem::FileDirty) != 0 {
        wake_flushers();
    }
    freed
}

/// Whether `zone` of `node` is still at its low mark or above without `pages` pages more
/// (`zone_watermark_ok` with `low_wmark_pages`).
pub(crate) fn is_above_low(node: usize, zone: Zone, pages: usize) -> bool {
    let free = frame::node_zone_free(node, zone) as u64;
    free >= watermark_low_node_zone(node, zone) + pages as u64
}

/// What `get_page_from_freelist` asks of each node before it takes `pages` pages of
/// `zone` from it: whether that is above its low mark, or is so once the task has made
/// room there with `reach`. `first` is the first node that the allocation may use.
#[inline]
pub(crate) fn has_room(
    first: usize,
    node: usize,
    zone: Zone,
    pages: usize,
    reach: Option<Reach>,
) -> bool {
    is_above_low(node, zone, pages)
        || (node_reclaim_enabled()
            && reach.is_some_and(|reach| makes_room(first, node, zone, pages, reach)))
}

#[cold]
#[inline(never)]
fn makes_room(first: usize, node: usize, zone: Zone, pages: usize, reach: Reach) -> bool {
    frame::node_distance(first, node) <= NODE_RECLAIM_DISTANCE.load(Ordering::Relaxed)
        && node_reclaim(node, pages, reach) != 0
        && is_above_low(node, zone, pages)
}

/// Before `pages` pages are allocated near `preferred`, on one of `nodes`: make room on
/// each node that comes before the first with room. `zone` is the zone wanted, or else
/// the one that a policy uses there.
#[cold]
#[inline(never)]
pub(crate) fn make_room_near(
    preferred: usize,
    nodes: u64,
    zone: Option<Zone>,
    pages: usize,
    reach: Reach,
) {
    let mut order = [0usize; MAX_NUMA_NODES];
    let count = frame::fallback_order(preferred, &mut order);
    let nodes = nodes & (frame::online_node_mask() | 1);
    let mut first = None;
    for node in core::iter::once(preferred).chain(order[..count].iter().copied()) {
        if (nodes >> node) & 1 == 0 {
            continue;
        }
        let first = *first.get_or_insert(node);
        let zone = zone.unwrap_or_else(|| frame::strict_zone(node));
        if has_room(first, node, zone, pages, Some(reach)) {
            return;
        }
    }
}

/// What a task is about to allocate for, as far as that says from which nodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoomFor {
    /// The page at `va` of address space `space`.
    Page { space: u64, va: u64 },
    /// A page that is not mapped, or not yet: the task's own policy decides.
    Task,
    /// `1 << order` pages of a file for the cache, by the task's own policy.
    Cache { order: u8 },
}

type MakeRoomHook = fn(RoomFor);
static MAKE_ROOM_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install what has the current task make room ([`make_room_outside`]), if it may sleep
/// and has stack enough. Returns the one that was there, if any.
pub fn set_make_room_hook(hook: MakeRoomHook) -> Option<MakeRoomHook> {
    let before = MAKE_ROOM_HOOK.swap(hook as usize, Ordering::AcqRel);
    // SAFETY: only this stores there, a `MakeRoomHook`.
    (before != 0).then(|| unsafe { core::mem::transmute::<usize, MakeRoomHook>(before) })
}

/// Before a task allocates memory of a program, pages of a file or a buffer: make room on
/// the nodes that the allocation may use, as far as that itself could not. Nothing without
/// the value 4 of `vm.zone_reclaim_mode`, and nothing in a context that may not wait. The
/// module's documentation says what the caller may hold.
#[inline]
pub fn make_room_first(what: RoomFor) {
    if node_reclaim_unmaps() {
        have_room_made(what);
    }
}

#[cold]
#[inline(never)]
fn have_room_made(what: RoomFor) {
    let hook = MAKE_ROOM_HOOK.load(Ordering::Acquire);
    if hook != 0 {
        // SAFETY: only `set_make_room_hook` stores there, a `MakeRoomHook`.
        let hook: MakeRoomHook = unsafe { core::mem::transmute(hook) };
        hook(what);
    }
}

/// [`make_room_first`], now. Call it with interrupts on, with the rights of the kernel, and
/// with stack enough for a swap device. `may_swap`: no swap device waits for the caller.
#[cold]
#[inline(never)]
pub fn make_room_outside(what: RoomFor, may_swap: bool) {
    use crate::mempolicy::PolicyOf;

    const OWN_POLICY: PolicyOf = PolicyOf::File {
        file: None,
        position: 0,
    };
    let (of, pages) = match what {
        RoomFor::Page { space, va } => (PolicyOf::Mapping { space, va }, 1),
        // `PolicyOf::Task` would take a step of the task's interleaving.
        RoomFor::Task => (OWN_POLICY, 1),
        RoomFor::Cache { order } => (OWN_POLICY, 1usize << order.min(crate::buddy::MAX_ORDER)),
    };
    let reach = if may_swap {
        Reach::Outside
    } else {
        Reach::OutsideNoSwap
    };
    let (preferred, nodes) = crate::mempolicy::zonelist_of(of);
    make_room_near(preferred, nodes, None, pages, reach);
}

/// The CPUs whose heap grew on a node that was not above its low mark, as the number of
/// pages wanted there. [`make_room_for_heap`] sees to it.
static HEAP_WANTS: [AtomicUsize; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicUsize::new(0) }; narf_lib::percpu::MAX_CPUS];

fn heap_wants() -> &'static AtomicUsize {
    &HEAP_WANTS[narf_lib::percpu::current_cpu() % narf_lib::percpu::MAX_CPUS]
}

/// The heap takes `pages` pages of `zone` near `node`. It grows with its own locks held, so
/// this only notes that `node` has no room for them.
#[cold]
#[inline(never)]
pub(crate) fn heap_grows(node: usize, zone: Zone, pages: usize) {
    if !is_above_low(node, zone, pages) {
        heap_wants().fetch_max(pages, Ordering::Relaxed);
    }
}

/// After an allocation of the heap, with none of its locks held: make room on the node of
/// this CPU if the heap grew there without. The caller can be anywhere, also inside the
/// driver of a swap device: the kswapd of the node swaps out for it, if that is wanted.
#[cold]
#[inline(never)]
pub(crate) fn make_room_for_heap() {
    if heap_wants().load(Ordering::Relaxed) == 0 || crate::context::in_memalloc_scope() {
        return;
    }
    let pages = heap_wants().swap(0, Ordering::Relaxed);
    let node = frame::local_node();
    let zone = frame::strict_zone(node);
    let mut room = false;
    run_in_place(InPlaceFor::Heap, &mut || {
        room = has_room(node, node, zone, pages, Some(Reach::Inside));
    });
    if room {
        return;
    }
    if zone_reclaim_mode() & (RECLAIM_WRITE | RECLAIM_UNMAP) == RECLAIM_WRITE | RECLAIM_UNMAP {
        super::request_reclaim(node, pages.max(BATCH));
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::super::{
        Holds, Shrinker, __register_shrinker_first_for_test, __test_drive_node_under_low_watermark,
        __test_restore_watermark_lows, __unregister_shrinker_for_test,
    };
    use super::*;
    use crate::frame::AllocContext;
    use crate::vmstat::{events, mod_node};
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The settings as they are, back when it is dropped.
    struct Settings {
        mode: u32,
        unmapped: u64,
        slab: u64,
        distance: u32,
    }

    impl Settings {
        fn save() -> Self {
            Self {
                mode: zone_reclaim_mode(),
                unmapped: min_unmapped_ratio(),
                slab: min_slab_ratio(),
                distance: NODE_RECLAIM_DISTANCE.load(Ordering::Relaxed),
            }
        }
    }

    impl Drop for Settings {
        fn drop(&mut self) {
            set_zone_reclaim_mode(self.mode);
            set_min_unmapped_ratio(self.unmapped);
            set_min_slab_ratio(self.slab);
            set_node_reclaim_distance(self.distance);
        }
    }

    /// `vm.min_unmapped_ratio` is about the clean pages of files on a node that nobody
    /// has mapped, and with the value 4 about the mapped ones and shared memory too.
    fn smoke_node_reclaim_counts_the_cache_it_may_take() -> TestResult {
        /// More than anything else changes meanwhile.
        const MANY: i64 = 1 << 24;
        const SLACK: u64 = 1 << 20;

        let node = frame::local_node();
        let _settings = Settings::save();
        let could_take = |mode| node_pagecache_reclaimable(node, mode);
        let modes = [RECLAIM_ZONE, RECLAIM_ZONE | RECLAIM_UNMAP];
        let before = modes.map(could_take);
        // Each item, and how much more there is afterwards for either mode.
        let steps = [
            (NodeItem::Shmem, [0, 1]),
            (NodeItem::File, [1, 2]),
            (NodeItem::File, [2, 3]),
            (NodeItem::FileMapped, [1, 3]),
            (NodeItem::FileDirty, [0, 2]),
        ];
        let mut wrong = false;
        for (item, more) in steps {
            mod_node(node, item, MANY);
            for ((mode, before), more) in modes.into_iter().zip(before).zip(more) {
                let least = before + more * MANY as u64;
                wrong |= could_take(mode).abs_diff(least) > SLACK;
            }
        }
        // All of it is over any ratio, and none is over none.
        set_min_unmapped_ratio(100);
        set_min_slab_ratio(100);
        let over = node_has_cache_to_spare(node, RECLAIM_UNMAP);
        for (item, _) in steps {
            mod_node(node, item, -MANY);
        }
        let none = node_has_cache_to_spare(node, RECLAIM_UNMAP);
        if wrong {
            return TestResult::Fail("cache that could not be taken counts, or the reverse");
        }
        if !over || none {
            return TestResult::Fail("vm.min_unmapped_ratio does not decide");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "memory/reclaim",
        smoke_node_reclaim_counts_the_cache_it_may_take
    );

    const CACHE: &str = "node-reclaim-test";
    /// The passes over the cache of the test, and the flags of the last one.
    static PASSES: AtomicUsize = AtomicUsize::new(0);
    static FLAGS: AtomicU32 = AtomicU32::new(0);

    fn count(_ctx: &ReclaimCtx) -> usize {
        1 << 40
    }

    /// Says that it has freed something, but frees nothing.
    fn scan(ctx: &ReclaimCtx, pages: usize) -> usize {
        if !ctx.flags.contains(ReclaimFlags::KSWAPD) {
            PASSES.fetch_add(1, Ordering::Relaxed);
            FLAGS.store(ctx.flags.bits(), Ordering::Relaxed);
        }
        pages
    }

    /// Whoever allocates makes room on its node first, whichever way it allocates, but
    /// not where it may not wait, nor on a node that is too far away.
    fn smoke_node_reclaim_is_for_every_allocation() -> TestResult {
        type Allocation = (fn(usize) -> Option<crate::PhysFrame>, u8);

        const USER: AllocContext = AllocContext::UserUncharged;
        let ways: [Allocation; 4] = [
            (|node| frame::alloc_frame_on_ctx(node, USER).ok(), 0),
            (
                |node| {
                    let only = crate::Mempolicy {
                        mode: crate::mempolicy::MPOL_BIND,
                        nodemask: 1 << node,
                        ..crate::Mempolicy::DEFAULT
                    };
                    crate::mempolicy::alloc_frame_with(only, node).ok()
                },
                0,
            ),
            (
                |_| crate::mempolicy::alloc_cache_pages(0, AllocContext::KernelAboveMin).ok(),
                0,
            ),
            (
                |node| frame::alloc_pages_on_ctx(node, 2, AllocContext::KernelAboveMin).ok(),
                2,
            ),
        ];
        let node = frame::local_node();
        let _settings = Settings::save();
        if !__register_shrinker_first_for_test(Shrinker {
            name: CACHE,
            holds: Holds::Heap,
            count,
            scan,
        }) {
            return TestResult::Fail("test shrinker registry was full");
        }
        set_min_slab_ratio(0);
        let below = |allocate: fn(usize) -> Option<crate::PhysFrame>, order: u8| {
            let saved = __test_drive_node_under_low_watermark(node);
            PASSES.store(0, Ordering::Relaxed);
            let block = allocate(node);
            let passes = PASSES.load(Ordering::Relaxed);
            __test_restore_watermark_lows(saved);
            match block {
                Some(block) if order != 0 => frame::free_pages(block, order),
                Some(block) => frame::free_frame(block),
                None => {}
            }
            passes
        };
        let mut result = Ok(());
        for (allocate, order) in ways {
            set_zone_reclaim_mode(0);
            if below(allocate, order) != 0 {
                result = Err("a task reclaimed with vm.zone_reclaim_mode 0");
            }
            set_zone_reclaim_mode(RECLAIM_ZONE);
            if below(allocate, order) == 0 {
                result = Err("an allocation did not make room on its node first");
            }
            let flags = ReclaimFlags(FLAGS.load(Ordering::Relaxed));
            if !flags.contains(ReclaimFlags::NO_SWAP.union(ReclaimFlags::NO_UNMAP)) {
                result = Err("the value 1 let a task unmap or swap out");
            }
            let held = crate::context::MemallocScope::atomic();
            if below(allocate, order) != 0 {
                result = Err("an allocation reclaimed that may not wait");
            }
            drop(held);
            set_node_reclaim_distance(0);
            if below(allocate, order) != 0 {
                result = Err("a task reclaimed on a node that is too far away");
            }
            set_node_reclaim_distance(30);
        }
        set_zone_reclaim_mode(RECLAIM_UNMAP);
        let (failed, saved) = (
            events(VmEvent::ZoneReclaimFailed) + events(VmEvent::ZoneReclaimSuccess),
            __test_drive_node_under_low_watermark(node),
        );
        make_room_near(node, u64::MAX, None, 1, Reach::Inside);
        __test_restore_watermark_lows(saved);
        let flags = ReclaimFlags(FLAGS.load(Ordering::Relaxed));
        if flags.contains(ReclaimFlags::NO_UNMAP) {
            result = Err("the value 4 has nothing unmapped");
        }
        if events(VmEvent::ZoneReclaimFailed) + events(VmEvent::ZoneReclaimSuccess) == failed {
            result = Err("reclaim of a node is not counted");
        }
        // The heap grows with its own locks held, and makes room once it has let go of
        // them; not in a scope that reclaims already.
        let own = |scope: bool| {
            let saved = __test_drive_node_under_low_watermark(node);
            heap_wants().store(0, Ordering::Relaxed);
            heap_grows(node, frame::strict_zone(node), 1);
            let wanted = heap_wants().load(Ordering::Relaxed);
            let held = scope.then(crate::context::MemallocScope::reclaim);
            make_room_for_heap();
            drop(held);
            let left = heap_wants().swap(0, Ordering::Relaxed);
            __test_restore_watermark_lows(saved);
            (wanted, left)
        };
        if own(true) != (1, 1) || own(false) != (1, 0) {
            result = Err("the heap does not make room once it has grown");
        }
        heap_grows(node, frame::strict_zone(node), 1);
        if is_above_low(node, frame::strict_zone(node), 1)
            && heap_wants().swap(0, Ordering::Relaxed) != 0
        {
            result = Err("the heap wants room where there is enough");
        }
        __unregister_shrinker_for_test(CACHE);
        result.map_or_else(TestResult::Fail, |()| TestResult::Pass)
    }
    kernel_test_in!("memory/reclaim", smoke_node_reclaim_is_for_every_allocation);

    /// With the value 4 whoever prepares pages for a program outside a page fault has
    /// room made for them first, by the policy of each page: `mlock`, and a system call
    /// that fills pages before they are mapped.
    #[cfg(target_arch = "x86_64")]
    fn smoke_node_reclaim_makes_room_outside_a_fault() -> TestResult {
        use crate::{AddressSpace, PhysAddr, Region, RegionPerms, VirtAddr};

        const BASE: u64 = 0x5e00_0000;
        const PAGE: u64 = 0x1000;
        static PAGES: AtomicUsize = AtomicUsize::new(0);
        static TASKS: AtomicUsize = AtomicUsize::new(0);
        static OTHERS: AtomicUsize = AtomicUsize::new(0);
        static SPACE: AtomicU64 = AtomicU64::new(0);
        fn note(what: RoomFor) {
            let seen = match what {
                RoomFor::Task | RoomFor::Cache { .. } => &TASKS,
                RoomFor::Page { space, va }
                    if space == SPACE.load(Ordering::Relaxed) && va & !PAGE == BASE =>
                {
                    &PAGES
                }
                RoomFor::Page { .. } => &OTHERS,
            };
            seen.fetch_add(1, Ordering::Relaxed);
        }

        // SAFETY: the kernel page tables and the direct map are up, and no CPU loads
        // this address space.
        let Ok(space) = (unsafe { AddressSpace::new_for_user() }) else {
            return TestResult::Skip("no memory for an address space");
        };
        SPACE.store(space.identity(), Ordering::Relaxed);
        let region = Region {
            base: VirtAddr::new(BASE),
            len: 2 * PAGE,
            perms: RegionPerms::READ | RegionPerms::WRITE,
            phys: alloc::vec![PhysAddr::new(0); 2].into(),
        };
        if space.map_region(region).is_err() {
            return TestResult::Fail("could not map the test range");
        }
        let _settings = Settings::save();
        let Some(before) = set_make_room_hook(note) else {
            return TestResult::Fail("nothing makes room for a task");
        };
        let seen = || [&PAGES, &TASKS, &OTHERS].map(|count| count.swap(0, Ordering::Relaxed));
        let _ = seen();
        let fill = || match crate::reclaim::alloc_user_frame_waiting() {
            Ok(frame) => {
                frame::free_frame(frame);
                true
            }
            Err(_) => false,
        };
        set_zone_reclaim_mode(RECLAIM_ZONE);
        let filled = fill();
        let without = seen();
        set_zone_reclaim_mode(RECLAIM_ZONE | RECLAIM_UNMAP);
        let filled = filled && fill();
        let task = seen();
        let locked = space.mlock_range(VirtAddr::new(BASE), 2 * PAGE);
        let pages = seen();
        set_make_room_hook(before);
        if !filled || locked.is_err() {
            return TestResult::Fail("the pages could not be had");
        }
        if without != [0; 3] {
            return TestResult::Fail("the value 1 has pages unmapped");
        }
        if task[1] == 0 || task[0] != 0 || pages[0] == 0 || pages[1..] != [0, 0] {
            return TestResult::Fail("no room was made first for each page of a program");
        }
        TestResult::Pass
    }
    #[cfg(target_arch = "x86_64")]
    kernel_test_in!(
        "memory/reclaim",
        smoke_node_reclaim_makes_room_outside_a_fault
    );
}
