// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references: include/linux/mmzone.h (`enum zone_stat_item`, `enum node_stat_item`),
// include/linux/vm_event_item.h, mm/vmstat.c (`mod_node_page_state`,
// `count_vm_events`), mm/vmscan.c (`reclaimer_offset`).

//! What the memory of each node is used for (`pgdat->vm_stat`), and what reclaim did
//! since boot (`vm_event_states`).
//!
//! A page counts on the node and in the zone it lies in, from when it is taken for the use until it goes
//! back to the frame allocator. A frame of a program remembers what it holds, beside
//! the memory cgroup that it is charged to, so it does not matter who frees it.

use core::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use crate::buddy::{Zone, NUM_ZONES};
use crate::frame::MAX_NUMA_NODES;
#[cfg(feature = "cgroup")]
use crate::kmem::KernelItem;
use crate::reclaim::{ReclaimCtx, ReclaimFlags};
use crate::PhysAddr;

/// The counters of `enum node_stat_item` that are kept here, all in pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum NodeItem {
    /// `NR_ANON_MAPPED`: anonymous memory of programs.
    AnonPages,
    /// `NR_FILE_PAGES` without those of [`Self::Shmem`]: the page cache.
    File,
    /// `NR_SHMEM`: pages of tmpfs and shared anonymous memory, and of graphics
    /// buffers that are such files.
    Shmem,
    /// `NR_SLAB_RECLAIMABLE_B` and `NR_SLAB_UNRECLAIMABLE_B`: pages of the kernel heap.
    /// Those that came from the vmalloc area are not in it.
    Slab,
    /// `NR_KERNEL_STACK_KB`.
    KernelStack,
    /// `NR_PAGETABLE`.
    PageTables,
    /// `NR_SECONDARY_PAGETABLE`: page tables of guests and of the IOMMU.
    SecPageTables,
    /// `NR_IOMMU_PAGES`: page tables and other tables of the IOMMU.
    IommuPages,
    /// `NR_FILE_MAPPED` for the pages of [`Self::Shmem`] that programs have mapped.
    /// Those of the page cache count there. A driver maps the pages of a graphics
    /// buffer without that (`vmf_insert_pfn`).
    ShmemMapped,
    /// `NR_INACTIVE_ANON`: pages of anonymous and of shared memory on the list of the
    /// inactive ones ([`crate::lru`]).
    InactiveAnon,
    /// `NR_ACTIVE_ANON`.
    ActiveAnon,
    /// `NR_INACTIVE_FILE`: the same for pages of files, and for anonymous ones that a
    /// program gave up.
    InactiveFile,
    /// `NR_ACTIVE_FILE`.
    ActiveFile,
    /// `NR_UNEVICTABLE`: pages that reclaim leaves alone.
    Unevictable,
    /// `NR_ISOLATED_ANON`: pages that somebody took off these lists, to reclaim or to move
    /// them.
    IsolatedAnon,
    /// `NR_ISOLATED_FILE`.
    IsolatedFile,
    /// `NR_FILE_MAPPED` for the pages of [`Self::File`] that a mapping brought in and no
    /// cache of a filesystem has. Those caches count their own.
    FileMapped,
    /// `NR_FILE_DIRTY` for the same pages.
    FileDirty,
    /// `NR_WRITEBACK` for the same pages.
    FileWriteback,
    /// `NR_ZONE_WRITE_PENDING`: pages of files that are dirty or being written.
    WritePending,
    /// `NR_BALLOON_PAGES`: pages that a balloon driver gave back to the host.
    Balloon,
    /// `NR_VMALLOC`: pages of the vmalloc area.
    Vmalloc,
    /// `NR_ZSPAGES`: pages that hold compressed pages, of swap or of a zram disk.
    ZsPages,
    /// `NR_SWAPCACHE`: pages of the swap cache. They count in [`Self::AnonPages`] too.
    SwapCached,
    /// The part of these that nobody has mapped. Linux does not count such pages as
    /// `NR_ANON_MAPPED`.
    SwapCacheOnly,
    /// The part of [`Self::Shmem`] that never goes to swap (`mapping_unevictable`): files
    /// on a mount with `noswap`, segments of `SHM_LOCK`, graphics buffers.
    ShmemStays,
}

const ITEMS: usize = NodeItem::ShmemStays as usize + 1;

/// The counters are kept this many times. CPUs with a different remainder share none.
const SHARDS: usize = 64;

/// The counters of one zone of one node.
struct Items([AtomicI64; ITEMS]);

/// What some CPUs count, by node and zone.
#[repr(align(64))]
struct Shard([[Items; NUM_ZONES]; MAX_NUMA_NODES]);

impl Shard {
    const fn new() -> Self {
        Self(
            [const { [const { Items([const { AtomicI64::new(0) }; ITEMS]) }; NUM_ZONES] };
                MAX_NUMA_NODES],
        )
    }
}

static COUNTS: [Shard; SHARDS] = [const { Shard::new() }; SHARDS];

/// `mod_zone_page_state`: `pages` more in `zone` of `node`, or fewer if negative. A
/// single atomic operation, so for any context.
#[inline]
fn mod_zone(node: usize, zone: Zone, item: NodeItem, pages: i64) {
    let shard = &COUNTS[narf_lib::percpu::current_cpu() % SHARDS];
    let items = &shard.0[node.min(MAX_NUMA_NODES - 1)][zone.index()];
    items.0[item as usize].fetch_add(pages, Ordering::Relaxed);
}

/// `mod_node_page_state`, for an item that nobody asks by zone.
#[inline]
pub(crate) fn mod_node(node: usize, item: NodeItem, pages: i64) {
    mod_zone(node, Zone::Dma32, item, pages);
}

/// The same for the node and the zone of `phys`.
#[inline]
pub(crate) fn mod_node_of(phys: PhysAddr, item: NodeItem, pages: i64) {
    let node = crate::frame::node_for_phys(phys.raw());
    mod_zone(node, Zone::of_phys(phys.raw()), item, pages);
}

/// `pages` pages at `phys` hold bytes that their file does not have yet, or with a
/// negative number they do no more (`NR_ZONE_WRITE_PENDING`).
pub fn count_write_pending(phys: PhysAddr, pages: i64) {
    mod_node_of(phys, NodeItem::WritePending, pages);
}

/// What a page of a file is that a mapping brought in ([`NodeItem::FileMapped`] and those
/// after it).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FilePageUse {
    pub mapped: bool,
    pub dirty: bool,
    pub writeback: bool,
}

/// The page at `phys`, which was counted as `from`, is `to` now. It counts for the memory
/// cgroup that it is charged to as well.
pub fn count_file_page_use(phys: PhysAddr, from: FilePageUse, to: FilePageUse) {
    use crate::memcg::{count_file_use, FileUse};
    use NodeItem::{FileDirty, FileMapped, FileWriteback};

    let count = |item, file_use, from: bool, to: bool| {
        let change = i64::from(to) - i64::from(from);
        if change != 0 {
            mod_node_of(phys, item, change);
            count_file_use(phys, file_use, change);
            if file_use != FileUse::Mapped {
                mod_node_of(phys, NodeItem::WritePending, change);
            }
        }
    };
    count(FileMapped, FileUse::Mapped, from.mapped, to.mapped);
    count(FileDirty, FileUse::Dirty, from.dirty, to.dirty);
    count(
        FileWriteback,
        FileUse::Writeback,
        from.writeback,
        to.writeback,
    );
}

/// A balloon driver gave `pages` pages at `phys` to the host, or with a negative number
/// has them back.
pub fn count_balloon(phys: PhysAddr, pages: i64) {
    mod_node_of(phys, NodeItem::Balloon, pages);
    let event = if pages > 0 {
        VmEvent::BalloonInflate
    } else {
        VmEvent::BalloonDeflate
    };
    count_event(event, pages.unsigned_abs());
}

/// `pages` pages at `phys` are to hold page tables that a guest runs with, or with
/// `iommu` tables of the IOMMU. The same with a negative number before they are freed.
pub fn count_secondary_tables(phys: PhysAddr, pages: i64, iommu: bool) {
    let node = crate::frame::node_for_phys(phys.raw());
    mod_node(node, NodeItem::SecPageTables, pages);
    if iommu {
        mod_node(node, NodeItem::IommuPages, pages);
    }
}

/// `node_page_state_pages` of `node`, or of all together.
pub fn node_pages(node: Option<usize>, item: NodeItem) -> u64 {
    zone_pages(node, None, item)
}

/// `zone_page_state` of a zone of `node` or of all nodes, or of all zones together. Of the
/// items that are counted by page only: what programs and files have.
pub fn zone_pages(node: Option<usize>, zone: Option<Zone>, item: NodeItem) -> u64 {
    let nodes = match node {
        Some(node) if node < MAX_NUMA_NODES => node..node + 1,
        Some(_) => return 0,
        None => 0..MAX_NUMA_NODES,
    };
    let zones = zone.map_or(0..NUM_ZONES, |zone| zone.index()..zone.index() + 1);
    let sum: i64 = (COUNTS.iter())
        .flat_map(|shard| &shard.0[nodes.clone()])
        .flat_map(|by_zone| &by_zone[zones.clone()])
        .map(|items| items.0[item as usize].load(Ordering::Relaxed))
        .sum();
    sum.max(0) as u64
}

/// `nr_slab_reclaimable` of `node`, or of all: what the caches in the kernel heap could
/// give back, as they count it themselves. The heap keeps objects of all kinds in the
/// same pages, so the rest of [`NodeItem::Slab`] is `nr_slab_unreclaimable`.
pub fn slab_reclaimable_pages(node: Option<usize>) -> u64 {
    let ctx = match node {
        Some(node) => ReclaimCtx::for_node(node, 0),
        None => ReclaimCtx::global(0),
    };
    let pages = crate::reclaim::shrinkable_pages_of(&ctx, crate::reclaim::Holds::Heap);
    (pages as u64).min(node_pages(node, NodeItem::Slab))
}

/// What a frame of a program holds (Linux `NR_ANON_MAPPED`, `NR_FILE_PAGES`,
/// `NR_SHMEM`), also for `memory.stat` and `memory.numa_stat`. Shmem pages are file
/// pages too, as in Linux: they count under both `file` and `shmem` there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum PageKind {
    /// Anonymous memory a task faults in.
    Anon = 1,
    /// A page-cache page of a regular file.
    File = 2,
    /// A tmpfs or shared-anonymous page.
    Shmem = 3,
}

impl PageKind {
    /// The counter for it.
    fn item(self) -> NodeItem {
        match self {
            Self::Anon => NodeItem::AnonPages,
            Self::File => NodeItem::File,
            Self::Shmem => NodeItem::Shmem,
        }
    }
}

/// The word of a frame keeps the kind above the number of the memory cgroup (those stop
/// at 65535, Linux `MEM_CGROUP_ID_MAX`).
const KIND_SHIFT: u32 = 30;
/// The page belongs to a graphics buffer.
const GRAPHICS: u32 = 1 << (KIND_SHIFT - 1);
/// `PG_active`: the page was used more than once ([`crate::active`]).
pub(crate) const ACTIVE: u32 = 1 << 28;
/// `PG_referenced`: it was used once.
pub(crate) const REFERENCED: u32 = 1 << 27;
/// `PG_readahead`: it came back from swap beside another one, and nobody has been seen
/// to use it.
pub(crate) const READAHEAD: u32 = 1 << 26;
/// `folio_test_ksm`: KSM merged it. It stays as it is until it is freed.
pub(crate) const KSM: u32 = 1 << 25;
/// `PG_workingset`: it was active once ([`crate::workingset`]).
pub(crate) const WORKINGSET: u32 = 1 << 24;
/// `folio_test_swapcache`: it is in the swap cache ([`crate::swap_cache`]).
pub(crate) const SWAPCACHE: u32 = 1 << 23;
/// Nobody but the swap cache has it, so it is not one of a program's.
pub(crate) const SWAPCACHE_ONLY: u32 = 1 << 22;
/// It is in the swap cache, and its one mapping may write to it, so that it need not be as it
/// is in its slot.
pub(crate) const SWAPCACHE_WRITABLE: u32 = 1 << 21;
/// It counts as [`NodeItem::ShmemStays`].
pub(crate) const SHMEM_STAYS: u32 = 1 << 20;
/// A file of shared memory has it, and each mapping of it has a reference of its own
/// ([`crate::shmem`]).
pub(crate) const SHMEM_COUNTED: u32 = 1 << 19;
/// The opposite of `PG_swapbacked` for an anonymous page: its program gave it up with
/// `MADV_FREE`, so it is among the pages of files.
pub(crate) const LAZYFREE: u32 = 1 << 20;
/// `PG_reclaim` of a page of a file: it goes to the old end of its list once it is written.
pub(crate) const RECLAIM: u32 = 1 << 26;
/// `PG_unevictable`: a mapping of it is locked in memory.
pub(crate) const UNEVICTABLE: u32 = 1 << 18;
/// It waits in the batch of a CPU for its list ([`crate::lru`]).
pub(crate) const PENDING: u32 = 1 << 17;
/// `PG_lru`: it is on the list that this word names.
pub(crate) const LRU: u32 = 1 << 16;
pub(crate) const MEMCG_MASK: u32 = LRU - 1;
/// 0 for a frame that holds no page of a program or of a file.
pub(crate) const KIND_BITS: u32 = 3 << KIND_SHIFT;

/// The word of a frame that holds `kind` and is charged to `memcg`, or 0 for none.
pub(crate) const fn frame_word(memcg: u32, kind: PageKind) -> u32 {
    (memcg & MEMCG_MASK) | ((kind as u32) << KIND_SHIFT)
}

/// `word` for a frame of a graphics buffer. Nothing takes its pages to swap: its driver
/// purges them.
pub(crate) const fn of_graphics(word: u32) -> u32 {
    word | GRAPHICS | SHMEM_STAYS
}

/// What the frame of a program at `phys` holds. `None` for one of the kernel.
pub fn kind_of(phys: PhysAddr) -> Option<PageKind> {
    split_frame_word(crate::frame::cow::frame_memcg_word(phys)).map(|(_, kind)| kind)
}

/// Whether the page at `phys` is of shared memory that never goes to swap
/// ([`NodeItem::ShmemStays`]).
pub fn shmem_stays(phys: PhysAddr) -> bool {
    let word = crate::frame::cow::frame_memcg_word(phys);
    word >> KIND_SHIFT == PageKind::Shmem as u32 && word & SHMEM_STAYS != 0
}

/// Whether the page at `phys` counts as [`NodeItem::ShmemMapped`] while it is mapped.
#[inline]
pub(crate) fn counts_when_mapped(phys: PhysAddr) -> bool {
    let word = crate::frame::cow::frame_memcg_word(phys);
    word & GRAPHICS == 0 && word >> KIND_SHIFT == PageKind::Shmem as u32
}

/// Where the word of a frame of the kernel has one more than the [`KernelItem`], above the
/// number of the memory cgroup, if one is charged for it. It has no kind.
#[cfg(feature = "cgroup")]
const ITEM_SHIFT: u32 = 16;

/// The word of a frame of the kernel that holds `item` and is charged to `memcg`.
#[cfg(feature = "cgroup")]
pub(crate) const fn kernel_word(memcg: u32, item: KernelItem) -> u32 {
    (memcg & ((1 << ITEM_SHIFT) - 1)) | ((item as u32 + 1) << ITEM_SHIFT)
}

/// Take a [`kernel_word`] apart.
#[cfg(feature = "cgroup")]
pub(crate) const fn split_kernel_word(word: u32) -> Option<(u32, KernelItem)> {
    // What is above is not for it.
    let item = match (word >> ITEM_SHIFT) & 0xff {
        1 => KernelItem::Stack,
        2 => KernelItem::PageTables,
        3 => KernelItem::SecPageTables,
        4 => KernelItem::Percpu,
        5 => KernelItem::Vmalloc,
        6 => KernelItem::SlabReclaimable,
        7 => KernelItem::SlabUnreclaimable,
        8 => KernelItem::Other,
        _ => return None,
    };
    Some((word & ((1 << ITEM_SHIFT) - 1), item))
}

/// Take the word of a frame of a program apart. `None` for a frame of the kernel, whose
/// word is 0, or has the cgroup that is charged for it.
pub(crate) const fn split_frame_word(word: u32) -> Option<(u32, PageKind)> {
    let kind = match word >> KIND_SHIFT {
        1 => PageKind::Anon,
        2 => PageKind::File,
        3 => PageKind::Shmem,
        _ => return None,
    };
    Some((word & MEMCG_MASK, kind))
}

/// `pages` pages at `phys`, which is on `node`, are to hold `kind` now, or with a negative
/// number held it.
#[inline]
pub(crate) fn count_kind(node: usize, phys: PhysAddr, kind: PageKind, pages: i64) {
    mod_zone(node, Zone::of_phys(phys.raw()), kind.item(), pages);
}

/// What the allocator and reclaim count, from boot on (`enum vm_event_item`, and those of
/// `enum node_stat_item` that only grow).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum VmEvent {
    // Counted for each node, up to [`Self::LAST_OF_NODES`].
    /// `PGSCAN_KSWAPD`: pages that kswapd looked at.
    PgscanKswapd,
    /// `PGSCAN_DIRECT`: those that a task looked at which needed memory itself.
    PgscanDirect,
    /// `PGSCAN_PROACTIVE`: those that were looked at because a program asked for reclaim.
    PgscanProactive,
    /// `PGSCAN_ANON`: anonymous pages of all these, and those for a memory cgroup.
    PgscanAnon,
    /// `PGSCAN_FILE`: the same for pages of files.
    PgscanFile,
    /// `PGSTEAL_KSWAPD`: pages that kswapd took back.
    PgstealKswapd,
    /// `PGSTEAL_DIRECT`.
    PgstealDirect,
    /// `PGSTEAL_PROACTIVE`.
    PgstealProactive,
    /// `PGSTEAL_ANON`.
    PgstealAnon,
    /// `PGSTEAL_FILE`.
    PgstealFile,
    /// `PGREFILL`: active pages that reclaim looked at to make them inactive.
    Pgrefill,
    /// `PGROTATE_ANON`: anonymous pages that reclaim looked at and left in memory.
    PgrotateAnon,
    /// `PGROTATE_FILE`: the same for pages of files.
    PgrotateFile,
    /// `NR_VMSCAN_WRITE`: pages that reclaim wrote to swap.
    VmscanWrite,
    /// `NR_VMSCAN_IMMEDIATE`: dirty pages of files that reclaim met, and left to the
    /// flusher.
    VmscanImmediate,
    /// `NR_THROTTLED_WRITTEN`: pages of files that were written while reclaim waited for that
    /// (`reclaim_throttle`).
    ThrottledWritten,
    /// `WORKINGSET_REFAULT_ANON`: pages that came back from swap ([`crate::workingset`]).
    WorkingsetRefaultAnon,
    /// `WORKINGSET_REFAULT_FILE`: pages of files that were read again after reclaim took
    /// them.
    WorkingsetRefaultFile,
    /// `WORKINGSET_ACTIVATE_ANON`: those that came back so soon that they are active.
    WorkingsetActivateAnon,
    /// `WORKINGSET_ACTIVATE_FILE`.
    WorkingsetActivateFile,
    /// `WORKINGSET_RESTORE_ANON`: those of them that were active before.
    WorkingsetRestoreAnon,
    /// `WORKINGSET_RESTORE_FILE`.
    WorkingsetRestoreFile,
    /// `NR_FOLL_PIN_ACQUIRED`: pages of programs that were pinned for a device, or for
    /// the kernel to read or write (`FOLL_PIN`).
    FollPinAcquired,
    /// `NR_FOLL_PIN_RELEASED`: such pins that ended.
    FollPinReleased,
    // Counted for the whole machine.
    /// `PGALLOC_DMA32`: pages that the allocator gave out of that zone.
    PgallocDma32,
    /// `PGALLOC_NORMAL`.
    PgallocNormal,
    /// `PGFREE`: pages that came back to it.
    Pgfree,
    /// `ALLOCSTALL_DMA32`: memory below 4 GiB ran short, and who asked for it reclaimed
    /// itself.
    AllocstallDma32,
    /// `ALLOCSTALL_NORMAL`: memory for the kernel ran short, and who asked for it had
    /// the heap give frames back.
    AllocstallNormal,
    /// `ALLOCSTALL_MOVABLE`: the same for a page of a program or of a file, for which
    /// the task reclaimed itself ([`crate::direct_reclaim`]).
    AllocstallMovable,
    /// `PGSCAN_SKIP_NORMAL`: pages that a pass for memory below 4 GiB passed over, since they
    /// are not there.
    PgskipNormal,
    /// `PGSCAN_DIRECT_THROTTLE`: a task waited for kswapd instead of reclaiming too.
    PgscanDirectThrottle,
    /// `PGSCAN_ZONE_RECLAIM_SUCCESS`: `reclaim::node` made room.
    ZoneReclaimSuccess,
    /// `PGSCAN_ZONE_RECLAIM_FAILED`: it did not make enough.
    ZoneReclaimFailed,
    /// `SLABS_SCANNED`: what caches of the kernel were told to look at.
    SlabsScanned,
    /// `PAGEOUTRUN`: runs of kswapd to bring a node back to its mark.
    Pageoutrun,
    /// `KSWAPD_LOW_WMARK_HIT_QUICKLY`: kswapd went to sleep with its node at the high mark,
    /// and was woken again within a tenth of a second.
    KswapdLowWmarkHitQuickly,
    /// `KSWAPD_HIGH_WMARK_HIT_QUICKLY`: its node was below the high mark again before it
    /// went to sleep.
    KswapdHighWmarkHitQuickly,
    /// `DROP_PAGECACHE`: writes of 1 or 3 to `vm.drop_caches`.
    DropPagecache,
    /// `DROP_SLAB`: writes of 2 or 3 to `vm.drop_caches`.
    DropSlab,
    /// `OOM_KILL`: processes killed for lack of memory.
    OomKill,
    /// `PGACTIVATE`: pages that became active.
    Pgactivate,
    /// `PGDEACTIVATE`: active pages that reclaim made inactive.
    Pgdeactivate,
    /// `PGROTATED`: pages that went to the old end of their list.
    Pgrotated,
    /// `PGMIGRATE_SUCCESS`: pages that moved to another frame.
    PgmigrateSuccess,
    /// `PGMIGRATE_FAIL`: those that were to and could not.
    PgmigrateFail,
    /// `COMPACTSTALL`: an allocation compacted memory itself.
    Compactstall,
    /// `COMPACTFAIL`: it did not get its block by that.
    Compactfail,
    /// `COMPACTSUCCESS`: it did.
    Compactsuccess,
    /// `BALLOON_INFLATE`: pages that a balloon driver gave to the host.
    BalloonInflate,
    /// `BALLOON_DEFLATE`: those it got back.
    BalloonDeflate,
    /// `SWAP_RA`: pages that were read from swap beside the one that was needed.
    SwapRa,
    /// `NRSWPIN`: transfers from swap devices.
    Nrswpin,
    /// `NRSWPOUT`: transfers to them.
    Nrswpout,
    /// `PSWPIN`: pages that were read from swap. This one and the next count for memory
    /// cgroups only; the swap areas count for all together.
    Pswpin,
    /// `PSWPOUT`: pages that were written to it.
    Pswpout,
    /// `PGFAULT`: page faults that were resolved. This one and the next count for memory
    /// cgroups only; `narf_lib::kstat` counts for all together.
    Pgfault,
    /// `PGMAJFAULT`: those for which a page had to be read.
    Pgmajfault,
    /// `SWAP_RA_HIT`: pages of [`Self::SwapRa`] that a fault then found in memory.
    SwapRaHit,
    /// `KSM_SWPIN_COPY`: pages that KSM had merged and that were copied when they came back
    /// from swap.
    KsmSwpinCopy,
    /// `COW_KSM`: writes to a page that KSM merged, for which it was copied.
    CowKsm,
    /// `PGREUSE`: writes to a page that was shared once and has one owner left, who
    /// goes on with it.
    Pgreuse,
    /// `PGLAZYFREE`: pages that a program gave up with `MADV_FREE`.
    Pglazyfree,
    /// `PGLAZYFREED`: those of them that reclaim took.
    Pglazyfreed,
    /// `COMPACTMIGRATE_SCANNED`: pages that compaction looked at to move them away.
    CompactMigrateScanned,
    /// `COMPACTFREE_SCANNED`: pages it looked at to move others there.
    CompactFreeScanned,
    /// `COMPACTISOLATED`: pages it took aside for one or the other.
    CompactIsolated,
    /// `DIRECT_MAP_LEVEL2_SPLIT`: pages of 2 MiB of the direct map that were split.
    DirectMapLevel2Split,
    /// `DIRECT_MAP_LEVEL3_SPLIT`: the same of 1 GiB.
    DirectMapLevel3Split,
    /// `UNEVICTABLE_PGMLOCKED`: pages that are locked in memory from then on.
    UnevictablePgmlocked,
    /// `UNEVICTABLE_PGMUNLOCKED`: those that are not any more.
    UnevictablePgmunlocked,
    /// `UNEVICTABLE_PGCULLED`: pages that reclaim leaves alone from then on, because they
    /// are locked or of shared memory that has no swap.
    UnevictablePgculled,
    /// `UNEVICTABLE_PGRESCUED`: those that it may take again.
    UnevictablePgrescued,
    /// `UNEVICTABLE_PGSCANNED`: pages looked at for that when a segment was unlocked.
    UnevictablePgscanned,
}

impl VmEvent {
    /// The last one that is counted for each node.
    const LAST_OF_NODES: Self = Self::FollPinReleased;

    /// The place among [`NODE_EVENT_COUNTS`]; `None` for one of the whole machine.
    fn of_nodes(self) -> Option<usize> {
        let index = self as usize;
        (index < NODE_EVENTS).then_some(index)
    }
}

const NODE_EVENTS: usize = VmEvent::LAST_OF_NODES as usize + 1;
const EVENTS: usize = VmEvent::UnevictablePgscanned as usize + 1;

/// A pass of reclaim adds up what it counts, so all CPUs share these.
static NODE_EVENT_COUNTS: [[AtomicU64; NODE_EVENTS]; MAX_NUMA_NODES] =
    [const { [const { AtomicU64::new(0) }; NODE_EVENTS] }; MAX_NUMA_NODES];

#[repr(align(64))]
struct EventLine([AtomicU64; EVENTS]);

static EVENT_COUNTS: [EventLine; SHARDS] =
    [const { EventLine([const { AtomicU64::new(0) }; EVENTS]) }; SHARDS];

/// `count_vm_events`: `event`, which is not counted by node, happened `n` times. For any
/// context.
#[inline(never)]
pub fn count_event(event: VmEvent, n: u64) {
    debug_assert!(
        event.of_nodes().is_none(),
        "the node of an event is not told"
    );
    if n != 0 {
        let shard = &EVENT_COUNTS[narf_lib::percpu::current_cpu() % SHARDS];
        shard.0[event as usize].fetch_add(n, Ordering::Relaxed);
    }
}

/// `mod_node_page_state` for an `event` that is counted by node: it happened `n` times on
/// `node`. For any context.
#[inline(never)]
pub fn count_node_event(node: usize, event: VmEvent, n: u64) {
    if let (Some(index), true) = (event.of_nodes(), n != 0) {
        NODE_EVENT_COUNTS[node.min(MAX_NUMA_NODES - 1)][index].fetch_add(n, Ordering::Relaxed);
    }
}

/// How often `event` happened on `node` since boot; 0 for one that is not counted by node.
pub fn node_events(node: usize, event: VmEvent) -> u64 {
    match (NODE_EVENT_COUNTS.get(node), event.of_nodes()) {
        (Some(counts), Some(index)) => counts[index].load(Ordering::Relaxed),
        _ => 0,
    }
}

/// How often `event` happened since boot (`all_vm_events`), on any node.
pub fn events(event: VmEvent) -> u64 {
    if event.of_nodes().is_some() {
        return (0..MAX_NUMA_NODES)
            .map(|node| node_events(node, event))
            .fold(0, u64::wrapping_add);
    }
    (EVENT_COUNTS.iter())
        .map(|shard| shard.0[event as usize].load(Ordering::Relaxed))
        .fold(0, u64::wrapping_add)
}

/// Whose pass of reclaim it is (`reclaimer_offset`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reclaimer {
    /// kswapd, and who works for it.
    Kswapd,
    /// A task that needs the memory itself, or that lowered the limit of a cgroup.
    Direct,
    /// A program asked for it (`memory.reclaim`).
    Proactive,
}

impl Reclaimer {
    /// Who makes the pass of `ctx`. `None`: one that is no reclaim for want of memory,
    /// as `vm.drop_caches`.
    pub(crate) fn of(ctx: &ReclaimCtx) -> Option<Self> {
        let flags = ctx.flags;
        if flags.contains(ReclaimFlags::DROP_CACHES) {
            None
        } else if flags.contains(ReclaimFlags::PROACTIVE) {
            Some(Self::Proactive)
        } else if flags.contains(ReclaimFlags::DIRECT) {
            Some(Self::Direct)
        } else if flags.contains(ReclaimFlags::KSWAPD) {
            Some(Self::Kswapd)
        } else {
            None
        }
    }

    /// The counters of what it looked at and of what it took.
    pub(crate) fn events(self) -> (VmEvent, VmEvent) {
        match self {
            Self::Kswapd => (VmEvent::PgscanKswapd, VmEvent::PgstealKswapd),
            Self::Direct => (VmEvent::PgscanDirect, VmEvent::PgstealDirect),
            Self::Proactive => (VmEvent::PgscanProactive, VmEvent::PgstealProactive),
        }
    }
}

/// Counts the pages that one pass of reclaim looks at and those it takes, in
/// `/proc/vmstat` and in the `memory.stat` of the memory cgroups that they are charged
/// to (the end of `shrink_inactive_list`). Reclaim for the limit of a cgroup counts in
/// `/proc/vmstat` only by what the pages hold. What is counted shows once this is
/// dropped. Allocation-free; for any context.
#[derive(Debug)]
pub struct ReclaimTally {
    by: Option<Reclaimer>,
    of_memcg: bool,
    /// The pass takes everything because somebody asked for that.
    drops: bool,
    file: bool,
    /// The node and the cgroup of the last page. Neighbours mostly have the same.
    node: usize,
    memcg: u32,
    scanned: u64,
    stolen: u64,
}

impl ReclaimTally {
    /// For the pass of `ctx` over pages of files, or else over anonymous ones.
    pub fn new(ctx: &ReclaimCtx, file: bool) -> Self {
        Self {
            by: Reclaimer::of(ctx),
            of_memcg: ctx.memcg != 0,
            drops: ctx.flags.contains(ReclaimFlags::DROP_CACHES),
            file,
            node: 0,
            memcg: 0,
            scanned: 0,
            stolen: 0,
        }
    }

    /// Whether the pages that the pass takes go for want of room, so that it says
    /// something if they come back ([`crate::workingset`]).
    pub fn makes_room(&self) -> bool {
        !self.drops
    }

    /// The pass looks at `pages` pages at `phys`.
    pub fn scanned(&mut self, phys: PhysAddr, pages: usize) {
        if self.goes_on_at(phys) {
            self.scanned += pages as u64;
        }
    }

    /// The pass meets `pages` dirty pages of a file at `phys` and leaves them to the
    /// flusher.
    pub fn dirty(&mut self, phys: PhysAddr, pages: usize) {
        if self.by.is_some() {
            let node = crate::frame::node_for_phys(phys.raw());
            count_node_event(node, VmEvent::VmscanImmediate, pages as u64);
        }
    }

    /// The pass takes `pages` pages at `phys`. Call it before they are freed.
    pub fn stolen(&mut self, phys: PhysAddr, pages: usize) {
        if self.goes_on_at(phys) {
            self.stolen += pages as u64;
        }
    }

    /// `phys` is next. Whether anything is counted at all.
    fn goes_on_at(&mut self, phys: PhysAddr) -> bool {
        if self.by.is_none() {
            return false;
        }
        let node = crate::frame::node_for_phys(phys.raw());
        let memcg = crate::memcg::of_frame(phys);
        if (node, memcg) != (self.node, self.memcg) {
            self.settle();
            (self.node, self.memcg) = (node, memcg);
        }
        true
    }

    fn settle(&mut self) {
        let scanned = core::mem::take(&mut self.scanned);
        let stolen = core::mem::take(&mut self.stolen);
        let Some(by) = self.by.filter(|_| scanned != 0 || stolen != 0) else {
            return;
        };
        let (scan, steal) = by.events();
        if !self.of_memcg {
            count_node_event(self.node, scan, scanned);
            count_node_event(self.node, steal, stolen);
        }
        crate::memcg::count_event(self.memcg, self.node, scan, scanned);
        crate::memcg::count_event(self.memcg, self.node, steal, stolen);
        let (scan, steal) = if self.file {
            (VmEvent::PgscanFile, VmEvent::PgstealFile)
        } else {
            (VmEvent::PgscanAnon, VmEvent::PgstealAnon)
        };
        count_node_event(self.node, scan, scanned);
        count_node_event(self.node, steal, stolen);
    }
}

impl Drop for ReclaimTally {
    fn drop(&mut self) {
        self.settle();
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The word of a frame of the kernel has the cgroup and what the frame holds, whatever
    /// marks are added to it, and is not taken for that of a frame of a program.
    #[cfg(feature = "cgroup")]
    fn smoke_vmstat_kernel_word() -> TestResult {
        let items = [
            KernelItem::Stack,
            KernelItem::PageTables,
            KernelItem::SecPageTables,
            KernelItem::Percpu,
            KernelItem::Vmalloc,
            KernelItem::SlabReclaimable,
            KernelItem::SlabUnreclaimable,
            KernelItem::Other,
        ];
        for item in items {
            for memcg in [1, 0xffff] {
                let word = kernel_word(memcg, item);
                if split_frame_word(word).is_some() {
                    return TestResult::Fail("a frame of the kernel is taken for a program's");
                }
                let marked = [word, word | REFERENCED];
                if marked.map(split_kernel_word) != [Some((memcg, item)); 2] {
                    return TestResult::Fail("the word does not tell who is charged for what");
                }
            }
        }
        if split_kernel_word(0).is_some() {
            return TestResult::Fail("a frame that nobody is charged for has a cgroup");
        }
        TestResult::Pass
    }
    #[cfg(feature = "cgroup")]
    kernel_test_in!("memory/vmstat", smoke_vmstat_kernel_word);

    /// Each frame of a program counts by what it holds, on its node, until it is freed.
    fn smoke_node_counters_follow_the_frames() -> TestResult {
        use crate::frame::{alloc_shmem_frame, alloc_user_frame, free_frame, node_for_phys};

        for item in [NodeItem::AnonPages, NodeItem::File, NodeItem::Shmem] {
            let count = |node| node_pages(node, item);
            let before = count(None);
            let frame = match item {
                NodeItem::AnonPages => alloc_user_frame(),
                NodeItem::File => crate::alloc_cache_frame(),
                _ => alloc_shmem_frame(None, 0),
            };
            let Ok(frame) = frame else {
                return TestResult::Skip("no memory");
            };
            let node = node_for_phys(frame.start_address().raw());
            let (on_node, all) = (count(Some(node)), count(None));
            free_frame(frame);
            if all != before + 1 || on_node == 0 {
                return TestResult::Fail("a frame of a program does not count");
            }
            if count(None) != before || count(Some(node)) != on_node - 1 {
                return TestResult::Fail("a freed frame counts");
            }
        }
        if (0..=MAX_NUMA_NODES)
            .map(|node| node_pages(Some(node), NodeItem::Slab))
            .sum::<u64>()
            != node_pages(None, NodeItem::Slab)
        {
            return TestResult::Fail("the nodes are not all together");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/vmstat", smoke_node_counters_follow_the_frames);

    /// A page of shared memory counts as mapped once, on its node, while anybody has it
    /// mapped, also when it has moved to another frame. Other pages do not count here.
    fn smoke_shared_pages_count_as_mapped() -> TestResult {
        use crate::frame::{
            alloc_shmem_frame, alloc_user_frame, count_as_shmem, free_frame, node_for_phys,
            transfer_frame_memcg,
        };
        use crate::{rmap, VirtAddr};

        let mapped = |node| node_pages(node, NodeItem::ShmemMapped);
        let (one, other) = (PhysAddr::new(0x1000), PhysAddr::new(0x2000));
        let va = VirtAddr::new(0x7100_0000);
        let before = mapped(None);
        let (Ok(shared), Ok(target), Ok(own), Ok(buffer)) = (
            alloc_shmem_frame(None, 0),
            crate::alloc_frame(),
            alloc_user_frame(),
            crate::alloc_frame(),
        ) else {
            return TestResult::Skip("no memory");
        };
        count_as_shmem(buffer, 0);
        let result = (|| {
            for frame in [own, buffer] {
                rmap::add(frame.start_address(), one, va);
                let counts = mapped(None) != before;
                rmap::remove(frame.start_address(), one, va);
                if counts {
                    return Err("a page that is no shared memory counts as mapped");
                }
            }
            let (from, to) = (shared.start_address(), target.start_address());
            rmap::add(from, one, va);
            rmap::add_multi(&[(from, other, va)]);
            let node = node_for_phys(from.raw());
            if mapped(None) != before + 1 || mapped(Some(node)) == 0 {
                return Err("a page of shared memory that two have mapped counts once");
            }
            rmap::remove(from, one, va);
            if mapped(None) != before + 1 {
                return Err("a page that one still has mapped counts");
            }
            // As migrate_shared_frame_locked and its caller do.
            rmap::remove(from, other, va);
            rmap::add(to, other, va);
            transfer_frame_memcg(from, to);
            let moved = mapped(None);
            rmap::remove_batch(&[(to, other, va)]);
            if moved != before + 1 {
                return Err("a page that moved while it was mapped does not count");
            }
            if mapped(None) != before {
                return Err("a page that nobody has mapped counts");
            }
            Ok(())
        })();
        for frame in [shared, target, own, buffer] {
            free_frame(frame);
        }
        match result {
            Ok(()) => TestResult::Pass,
            Err(why) => TestResult::Fail(why),
        }
    }
    kernel_test_in!("memory/vmstat", smoke_shared_pages_count_as_mapped);

    /// Page tables and the kernel heap count while they are there.
    fn smoke_node_counters_have_tables_and_heap() -> TestResult {
        use alloc::vec::Vec;

        let tables = node_pages(None, NodeItem::PageTables);
        // SAFETY: paging and the frame allocator are live in the kernel suite.
        let Ok(space) = (unsafe { crate::AddressSpace::new_for_user() }) else {
            return TestResult::Skip("new_for_user failed");
        };
        if node_pages(None, NodeItem::PageTables) <= tables {
            return TestResult::Fail("a page table does not count");
        }
        drop(space);
        const PAGES: usize = 16;
        let heap = node_pages(None, NodeItem::Slab);
        let mut block: Vec<u8> = Vec::new();
        if block
            .try_reserve_exact(PAGES * crate::PAGE_SIZE as usize)
            .is_err()
        {
            return TestResult::Skip("no memory");
        }
        let vmalloced = crate::vmalloc::is_valloc_ptr(block.as_ptr());
        let with_block = node_pages(None, NodeItem::Slab);
        drop(block);
        if !vmalloced && with_block < heap + PAGES as u64 {
            return TestResult::Fail("pages of the kernel heap do not count");
        }
        if !vmalloced && node_pages(None, NodeItem::Slab) > with_block - PAGES as u64 {
            return TestResult::Fail("pages that the heap gave back count");
        }
        if slab_reclaimable_pages(None) > node_pages(None, NodeItem::Slab) {
            return TestResult::Fail("more of the heap is reclaimable than there is");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/vmstat", smoke_node_counters_have_tables_and_heap);

    /// Frames the heap keeps empty go back to the node that a pass is for, and those
    /// of other nodes stay. A pass counts what the node has of them.
    fn smoke_heap_shrinks_by_node() -> TestResult {
        use alloc::vec::Vec;

        /// No node has this number, so nothing lies there.
        const NOWHERE: usize = MAX_NUMA_NODES;
        let mut blocks: Vec<Vec<u8>> = Vec::new();
        for _ in 0..64 {
            let mut block = Vec::new();
            if block.try_reserve_exact(2048).is_err() {
                return TestResult::Skip("no memory");
            }
            blocks.push(block);
        }
        let node = crate::slab::node_of(blocks[0].as_ptr());
        let of_node = (blocks[0].as_ptr(), ReclaimCtx::for_node(node, 0));
        let of_none = ReclaimCtx::for_node(NOWHERE, 0);
        if !crate::slab::is_on_node(&of_node.1, of_node.0)
            || crate::slab::is_on_node(&of_none, of_node.0)
            || !crate::slab::is_on_node(&ReclaimCtx::global(0), of_node.0)
        {
            return TestResult::Fail("a block of the heap is on the wrong node");
        }
        drop(blocks);
        if crate::slab::share_of_node(&of_none, 100) != 0
            || crate::slab::share_of_node(&ReclaimCtx::global(0), 100) != 100
        {
            return TestResult::Fail("a node without heap has a share of it");
        }
        if crate::slab::shrink_node(NOWHERE, usize::MAX) != 0 {
            return TestResult::Fail("a pass over one node took frames of another");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/vmstat", smoke_heap_shrinks_by_node);
}
