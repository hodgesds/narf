// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references: include/linux/mmzone.h (`enum zone_stat_item`, `enum
// node_stat_item`), mm/vmstat.c (`vmstat_text`), drivers/base/node.c
// (`node_read_meminfo`, `node_read_vmstat`), mm/mlock.c (`NR_MLOCK`).

//! What the pages of a node are used for, as files show it: `/proc/vmstat`,
//! `/proc/zoneinfo` and `/sys/devices/system/node/nodeN/{meminfo,vmstat}` all have
//! their numbers from here, so they agree.
//!
//! What is dirty, being written and mapped of files is known to [`crate::writeback`],
//! what mlock(2) keeps in memory is counted when a file asks for it, and the rest is
//! known to [`narf_memory::vmstat`]. Shared memory is in the page cache too, as on Linux.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::vmstat::{
    kind_of, node_pages, shmem_stays, slab_reclaimable_pages, zone_pages, NodeItem, PageKind,
    VmEvent,
};
use narf_memory::{hugetlb, AddressSpace, PhysAddr, Zone, FRAME_MAX_NUMA_NODES};

use crate::writeback::{node_page_state_on, NodeStat};

const PAGE_KB: u64 = narf_memory::PAGE_SIZE / 1024;

/// `pageblock_order`: the size of a huge page.
const PAGE_BLOCK_ORDER: usize = 9;

/// How long [`locked_pages`] is good for: Linux brings the counters of its CPUs together
/// that often (`vm.stat_interval`).
const STAT_INTERVAL_NS: u64 = 1_000_000_000;

/// The zones of a node, in the order of their addresses.
pub(crate) const ZONES: [Zone; 2] = [Zone::Dma32, Zone::Normal];

/// In how many places a page can count: the zones of all nodes.
const PLACES: usize = FRAME_MAX_NUMA_NODES * ZONES.len();

/// The number of a zone of a node among all.
fn place(node: usize, zone: Zone) -> usize {
    node * ZONES.len() + zone.index()
}

/// The pages that mlock(2) keeps in memory somewhere, by what they hold.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Locked {
    anon: u64,
    file: u64,
    /// Shared memory that would go to swap otherwise.
    shmem: u64,
    /// Shared memory that never does.
    staying: u64,
}

impl Locked {
    /// `NR_MLOCK`.
    fn pages(&self) -> u64 {
        self.anon + self.file + self.shmem + self.staying
    }

    fn add(&mut self, other: &Self) {
        self.anon += other.anon;
        self.file += other.file;
        self.shmem += other.shmem;
        self.staying += other.staying;
    }
}

/// What [`count_locked`] found last, and when.
static LOCKED: IrqSafeSpinLock<(Option<u64>, [Locked; PLACES])> = IrqSafeSpinLock::new((
    None,
    [Locked {
        anon: 0,
        file: 0,
        shmem: 0,
        staying: 0,
    }; PLACES],
));

/// The pages that mlock(2) keeps in memory on `node`, or on all together, in one zone or
/// in all, as of the last second.
fn locked_pages(node: Option<usize>, zone: Option<Zone>) -> Locked {
    let now = narf_time::monotonic_ns();
    let known = LOCKED.lock().0;
    if known.is_none_or(|at| now.saturating_sub(at) >= STAT_INTERVAL_NS) {
        let places = count_locked(&narf_scheduler::all_address_spaces());
        let mut locked = LOCKED.lock();
        locked.0 = Some(now);
        locked.1.copy_from_slice(&places);
    }
    last_locked_pages(node, zone)
}

/// [`locked_pages`] as they were counted last. Allocates nothing.
fn last_locked_pages(node: Option<usize>, zone: Option<Zone>) -> Locked {
    let locked = LOCKED.lock();
    let mut sum = Locked::default();
    for on in (0..FRAME_MAX_NUMA_NODES).filter(|on| node.is_none_or(|node| node == *on)) {
        for of in ZONES
            .into_iter()
            .filter(|of| zone.is_none_or(|zone| zone == *of))
        {
            sum.add(&locked.1[place(on, of)]);
        }
    }
    sum
}

/// Count the pages that `spaces` have locked, by node and zone ([`place`]): each once,
/// however many of them have it. As many entries as there are places.
fn count_locked(spaces: &[Arc<AddressSpace>]) -> Vec<Locked> {
    let mut places = alloc::vec![Locked::default(); PLACES];
    each_locked(spaces, |frame, node| {
        let at = place(node, Zone::of_phys(frame.raw()));
        let (Some(kind), Some(there)) = (kind_of(frame), places.get_mut(at)) else {
            return;
        };
        *match kind {
            PageKind::Anon => &mut there.anon,
            PageKind::File => &mut there.file,
            PageKind::Shmem if shmem_stays(frame) => &mut there.staying,
            PageKind::Shmem => &mut there.shmem,
        } += 1;
    });
    places
}

/// Tell `visit` the pages that `spaces` have locked, with their nodes: each once, however
/// many of them have it.
fn each_locked(spaces: &[Arc<AddressSpace>], mut visit: impl FnMut(PhysAddr, usize)) {
    let mut found = |frame: PhysAddr| {
        visit(frame, narf_memory::frame::node_for_phys(frame.raw()));
    };
    let mut pages = Vec::with_capacity(256);
    // Of these others may tell too.
    let mut shared: Vec<u64> = Vec::new();
    for space in spaces {
        let mut at = Some(0);
        while let Some(from) = at {
            at = space.locked_pages(from, &mut pages);
            for page in pages.drain(..) {
                if page.shared && shared.try_reserve(1).is_ok() {
                    shared.push(page.frame.raw());
                } else {
                    found(page.frame);
                }
            }
        }
    }
    shared.sort_unstable();
    shared.dedup();
    for frame in shared {
        found(PhysAddr::new(frame));
    }
}

/// The bytes of anonymous and shared memory and of files that mlock(2) keeps in memory on
/// each node, of what is charged to memory cgroup `id` and those below it. Shared memory that
/// no reclaim takes, locked or not, is left out.
#[cfg(feature = "cgroup-memory")]
pub(crate) fn locked_in_memcg(id: u32) -> [[u64; 2]; FRAME_MAX_NUMA_NODES] {
    // Mostly nobody has any.
    if locked_pages(None, None).pages() == 0 {
        return [[0; 2]; FRAME_MAX_NUMA_NODES];
    }
    count_locked_in_memcg(&narf_scheduler::all_address_spaces(), id)
}

/// [`locked_in_memcg`], as far as `spaces` have it.
#[cfg(feature = "cgroup-memory")]
pub(crate) fn count_locked_in_memcg(
    spaces: &[Arc<AddressSpace>],
    id: u32,
) -> [[u64; 2]; FRAME_MAX_NUMA_NODES] {
    let mut bytes = [[0; 2]; FRAME_MAX_NUMA_NODES];
    each_locked(spaces, |frame, node| {
        let list = match kind_of(frame) {
            Some(PageKind::Anon) => 0,
            Some(PageKind::Shmem) if !shmem_stays(frame) => 0,
            Some(PageKind::File) => 1,
            Some(PageKind::Shmem) | None => return,
        };
        if narf_memory::memcg::frame_within(frame, id) {
            bytes[node.min(FRAME_MAX_NUMA_NODES - 1)][list] += narf_memory::PAGE_SIZE;
        }
    });
    bytes
}

/// The pages that reclaim may take and those it may not (the lists of a `lruvec`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Lists {
    /// `NR_INACTIVE_ANON`: what swap would take first, shared memory too.
    pub(crate) inactive_anon: u64,
    /// `NR_ACTIVE_ANON`: what was used again since it was seen used
    /// (`narf_memory::active`).
    pub(crate) active_anon: u64,
    /// `NR_INACTIVE_FILE`: the pages of files that reclaim may drop.
    pub(crate) inactive_file: u64,
    /// `NR_ACTIVE_FILE`: those that were used more than once.
    pub(crate) active_file: u64,
    /// `NR_UNEVICTABLE`: what reclaim leaves alone. That is what is locked, and the
    /// files that have no swap (`mapping_set_unevictable`), the segments of `SHM_LOCK`
    /// and the pages of ramfs and of graphics buffers among them.
    pub(crate) unevictable: u64,
    /// `NR_MLOCK`: the part of them that mlock(2) keeps.
    pub(crate) mlocked: u64,
}

impl Lists {
    /// Of a zone of `node`, with what mlock(2) kept when that was counted last. Allocates
    /// nothing.
    pub(crate) fn as_known(node: usize, zone: Zone) -> Self {
        let place = (Some(node), Some(zone));
        Self::of(place.0, place.1, last_locked_pages(place.0, place.1))
    }

    /// Of a zone of `node` or of all of them together, or of all zones.
    fn of(node: Option<usize>, zone: Option<Zone>, locked: Locked) -> Self {
        let pages = |item| zone_pages(node, zone, item);
        let (anon, cache) = (pages(NodeItem::AnonPages), pages(NodeItem::File));
        let shmem = pages(NodeItem::Shmem);
        let staying = pages(NodeItem::ShmemStays).min(shmem);
        // They may have been freed since they were counted.
        let locked = Locked {
            anon: locked.anon.min(anon),
            file: locked.file.min(cache),
            shmem: locked.shmem.min(shmem - staying),
            staying: locked.staying.min(staying),
        };
        // Whether a locked page was active before does not count.
        let unlocked = anon - locked.anon + (shmem - staying - locked.shmem);
        let active_anon = pages(NodeItem::ActiveAnon).min(unlocked);
        let active_file = pages(NodeItem::ActiveFile).min(cache - locked.file);
        Self {
            inactive_anon: unlocked - active_anon,
            active_anon,
            inactive_file: cache - locked.file - active_file,
            active_file,
            unevictable: staying + locked.anon + locked.shmem + locked.file,
            mlocked: locked.pages(),
        }
    }
}

/// The counters of `enum zone_stat_item` of one zone of `node`, or of all zones
/// together, or of all nodes, by name and in its order. The 0s are of things that there
/// are none of.
pub(crate) fn zone_items(node: Option<usize>, zone: Option<Zone>) -> Vec<(&'static str, u64)> {
    let lists = Lists::of(node, zone, locked_pages(node, zone));
    let free = match (node, zone) {
        (Some(node), Some(zone)) => narf_memory::frame::node_zone_free(node, zone),
        (Some(node), None) => narf_memory::node_free(node),
        (None, _) => narf_memory::frame_stats().free,
    };
    // Those in free blocks of at least the size of a page block.
    let in_blocks: u64 = (0..FRAME_MAX_NUMA_NODES)
        .filter(|on| node.is_none_or(|node| node == *on) && narf_memory::node_total(*on) != 0)
        .flat_map(|on| ZONES.map(|of| (on, of)))
        .filter(|(_, of)| zone.is_none_or(|zone| zone == *of))
        .map(|(on, of)| {
            let blocks = narf_memory::node_free_blocks_zoned(on, of);
            let pages = |(order, count): (usize, &usize)| (*count as u64) << order;
            (blocks.iter().enumerate())
                .skip(PAGE_BLOCK_ORDER)
                .map(pages)
                .sum::<u64>()
        })
        .sum();
    alloc::vec![
        ("nr_free_pages", free as u64),
        ("nr_free_pages_blocks", in_blocks),
        ("nr_zone_inactive_anon", lists.inactive_anon),
        ("nr_zone_active_anon", lists.active_anon),
        ("nr_zone_inactive_file", lists.inactive_file),
        ("nr_zone_active_file", lists.active_file),
        ("nr_zone_unevictable", lists.unevictable),
        (
            "nr_zone_write_pending",
            zone_pages(node, zone, NodeItem::WritePending),
        ),
        ("nr_mlock", lists.mlocked),
        ("nr_zspages", zone_pages(node, zone, NodeItem::ZsPages)),
        ("nr_free_cma", 0),
    ]
}

/// The counters of `enum numa_stat_item`, by name and in its order.
pub(crate) fn numa_items(stats: &narf_memory::NumaNodeStats) -> [(&'static str, u64); 6] {
    [
        ("numa_hit", stats.numa_hit),
        ("numa_miss", stats.numa_miss),
        ("numa_foreign", stats.numa_foreign),
        ("numa_interleave", stats.interleave_hit),
        ("numa_local", stats.local_node),
        ("numa_other", stats.other_node),
    ]
}

/// The uses of the pages of one node, or of all, in pages.
#[derive(Clone, Copy, Debug)]
pub(crate) struct NodeUse {
    node: Option<usize>,
    /// Pages of files that lie on a device or a server.
    cache: u64,
    pub(crate) shmem: u64,
    /// `NR_ANON_MAPPED`.
    pub(crate) anon: u64,
    /// Pages that are as anonymous, but that only the swap cache has.
    pub(crate) swap_cache_only: u64,
    /// `NR_SWAPCACHE`.
    pub(crate) swap_cached: u64,
    pub(crate) slab_reclaimable: u64,
    pub(crate) slab: u64,
    pub(crate) kernel_stack: u64,
    pub(crate) page_tables: u64,
    pub(crate) sec_page_tables: u64,
    pub(crate) mapped: u64,
    pub(crate) dirty: u64,
    pub(crate) writeback: u64,
    /// `NR_VMALLOC`.
    pub(crate) vmalloc: u64,
    /// `NR_BALLOON_PAGES`.
    pub(crate) balloon: u64,
    pub(crate) lists: Lists,
}

impl NodeUse {
    /// Of `node`, or of all of them together.
    pub(crate) fn of(node: Option<usize>) -> Self {
        Self::with_locked(node, locked_pages(node, None))
    }

    /// [`Self::of`], with what mlock(2) kept when that was counted last. Allocates nothing.
    pub(crate) fn as_known(node: Option<usize>) -> Self {
        Self::with_locked(node, last_locked_pages(node, None))
    }

    fn with_locked(node: Option<usize>, locked: Locked) -> Self {
        let slab = node_pages(node, NodeItem::Slab);
        let all_anon = node_pages(node, NodeItem::AnonPages);
        let swap_cache_only = node_pages(node, NodeItem::SwapCacheOnly).min(all_anon);
        Self {
            node,
            cache: node_pages(node, NodeItem::File),
            shmem: node_pages(node, NodeItem::Shmem),
            anon: all_anon - swap_cache_only,
            swap_cache_only,
            swap_cached: node_pages(node, NodeItem::SwapCached),
            slab_reclaimable: slab_reclaimable_pages(node).min(slab),
            slab,
            kernel_stack: node_pages(node, NodeItem::KernelStack),
            page_tables: node_pages(node, NodeItem::PageTables),
            sec_page_tables: node_pages(node, NodeItem::SecPageTables),
            mapped: node_page_state_on(node, NodeStat::FileMapped)
                + node_pages(node, NodeItem::FileMapped)
                + node_pages(node, NodeItem::ShmemMapped),
            dirty: node_page_state_on(node, NodeStat::FileDirty)
                + node_pages(node, NodeItem::FileDirty),
            writeback: node_page_state_on(node, NodeStat::Writeback)
                + node_pages(node, NodeItem::FileWriteback),
            vmalloc: node_pages(node, NodeItem::Vmalloc),
            balloon: node_pages(node, NodeItem::Balloon),
            lists: Lists::of(node, None, locked),
        }
    }

    /// The pages of files.
    pub(crate) fn cached(&self) -> u64 {
        self.cache + self.shmem
    }

    /// `NR_FILE_PAGES`, which counts those of the swap cache too.
    pub(crate) fn file(&self) -> u64 {
        self.cached() + self.swap_cached
    }

    /// `NR_HUGETLB`.
    fn hugetlb(&self) -> u64 {
        let bytes: u64 = match self.node {
            Some(node) => (hugetlb::hstates().into_iter())
                .map(|size| hugetlb::hstate_node_stats(size, node).nr as u64 * size.bytes())
                .sum(),
            None => hugetlb::hugetlb_total_bytes(),
        };
        bytes / narf_memory::PAGE_SIZE
    }

    /// The counters of `enum node_stat_item`, by name and in its order. The 0s are of
    /// things that there are none of.
    pub(crate) fn items(&self) -> Vec<(&'static str, u64)> {
        let event = |event| match self.node {
            Some(node) => narf_memory::vmstat::node_events(node, event),
            None => narf_memory::vmstat::events(event),
        };
        let files = |item| node_page_state_on(self.node, item);
        alloc::vec![
            ("nr_inactive_anon", self.lists.inactive_anon),
            ("nr_active_anon", self.lists.active_anon),
            ("nr_inactive_file", self.lists.inactive_file),
            ("nr_active_file", self.lists.active_file),
            ("nr_unevictable", self.lists.unevictable),
            ("nr_slab_reclaimable", self.slab_reclaimable),
            ("nr_slab_unreclaimable", self.slab - self.slab_reclaimable),
            ("nr_isolated_anon", 0),
            ("nr_isolated_file", 0),
            // There is a table in place of the nodes of a tree.
            ("workingset_nodes", 0),
            (
                "workingset_refault_anon",
                event(VmEvent::WorkingsetRefaultAnon)
            ),
            (
                "workingset_refault_file",
                event(VmEvent::WorkingsetRefaultFile)
            ),
            (
                "workingset_activate_anon",
                event(VmEvent::WorkingsetActivateAnon)
            ),
            (
                "workingset_activate_file",
                event(VmEvent::WorkingsetActivateFile)
            ),
            (
                "workingset_restore_anon",
                event(VmEvent::WorkingsetRestoreAnon)
            ),
            (
                "workingset_restore_file",
                event(VmEvent::WorkingsetRestoreFile)
            ),
            ("workingset_nodereclaim", 0),
            ("nr_anon_pages", self.anon),
            ("nr_mapped", self.mapped),
            ("nr_file_pages", self.file()),
            ("nr_dirty", self.dirty),
            ("nr_writeback", self.writeback),
            ("nr_shmem", self.shmem),
            ("nr_shmem_hugepages", 0),
            ("nr_shmem_pmdmapped", 0),
            ("nr_file_hugepages", 0),
            ("nr_file_pmdmapped", 0),
            ("nr_anon_transparent_hugepages", 0),
            ("nr_vmscan_write", event(VmEvent::VmscanWrite)),
            (
                "nr_vmscan_immediate_reclaim",
                event(VmEvent::VmscanImmediate),
            ),
            ("nr_dirtied", files(NodeStat::Dirtied)),
            ("nr_written", files(NodeStat::Written)),
            ("nr_throttled_written", 0),
            ("nr_kernel_misc_reclaimable", 0),
            ("nr_foll_pin_acquired", event(VmEvent::FollPinAcquired)),
            ("nr_foll_pin_released", event(VmEvent::FollPinReleased)),
            ("nr_vmalloc", self.vmalloc),
            // `NR_KERNEL_STACK_KB`: the one that is not in pages.
            ("nr_kernel_stack", self.kernel_stack * PAGE_KB),
            ("nr_page_table_pages", self.page_tables),
            ("nr_sec_page_table_pages", self.sec_page_tables),
            (
                "nr_iommu_pages",
                node_pages(self.node, NodeItem::IommuPages),
            ),
            ("nr_swapcached", self.swap_cached),
            ("pgpromote_success", 0),
            ("pgpromote_candidate", 0),
            ("pgpromote_candidate_nrl", 0),
            ("pgdemote_kswapd", 0),
            ("pgdemote_direct", 0),
            ("pgdemote_khugepaged", 0),
            ("pgdemote_proactive", 0),
            // By whom, then by what the pages held. khugepaged reclaims nothing itself.
            ("pgsteal_kswapd", event(VmEvent::PgstealKswapd)),
            ("pgsteal_direct", event(VmEvent::PgstealDirect)),
            ("pgsteal_khugepaged", 0),
            ("pgsteal_proactive", event(VmEvent::PgstealProactive)),
            ("pgsteal_anon", event(VmEvent::PgstealAnon)),
            ("pgsteal_file", event(VmEvent::PgstealFile)),
            ("pgscan_kswapd", event(VmEvent::PgscanKswapd)),
            ("pgscan_direct", event(VmEvent::PgscanDirect)),
            ("pgscan_khugepaged", 0),
            ("pgscan_proactive", event(VmEvent::PgscanProactive)),
            ("pgscan_anon", event(VmEvent::PgscanAnon)),
            ("pgscan_file", event(VmEvent::PgscanFile)),
            ("pgrotate_anon", 0),
            ("pgrotate_file", 0),
            ("pgrefill", event(VmEvent::Pgrefill)),
            ("nr_hugetlb", self.hugetlb()),
            ("nr_balloon_pages", self.balloon),
            ("nr_kernel_file_pages", 0),
            ("nr_gpu_active", 0),
            ("nr_gpu_reclaim", 0),
        ]
    }
}

/// `node_read_meminfo`.
pub(crate) fn node_meminfo(node: usize) -> String {
    let total = narf_memory::node_total(node) as u64;
    let free = (narf_memory::node_free(node) as u64).min(total);
    let used = NodeUse::of(Some(node));
    let lists = used.lists;
    let mut s = String::new();
    for (name, pages) in [
        ("MemTotal:", total),
        ("MemFree:", free),
        ("MemUsed:", total - free),
        ("SwapCached:", used.swap_cached),
        ("Active:", lists.active_anon + lists.active_file),
        ("Inactive:", lists.inactive_anon + lists.inactive_file),
        ("Active(anon):", lists.active_anon),
        ("Inactive(anon):", lists.inactive_anon),
        ("Active(file):", lists.active_file),
        ("Inactive(file):", lists.inactive_file),
        ("Unevictable:", lists.unevictable),
        ("Mlocked:", lists.mlocked),
        ("Dirty:", used.dirty),
        ("Writeback:", used.writeback),
        ("FilePages:", used.file()),
        ("Mapped:", used.mapped),
        ("AnonPages:", used.anon),
        ("Shmem:", used.shmem),
        ("KernelStack:", used.kernel_stack),
        ("PageTables:", used.page_tables),
        ("SecPageTables:", used.sec_page_tables),
        ("NFS_Unstable:", 0),
        ("Bounce:", 0),
        ("WritebackTmp:", 0),
        ("KReclaimable:", used.slab_reclaimable),
        ("Slab:", used.slab),
        ("SReclaimable:", used.slab_reclaimable),
        ("SUnreclaim:", used.slab - used.slab_reclaimable),
        ("AnonHugePages:", 0),
        ("ShmemHugePages:", 0),
        ("ShmemPmdMapped:", 0),
        ("FileHugePages:", 0),
        ("FilePmdMapped:", 0),
        ("Balloon:", used.balloon),
        ("GPUActive:", 0),
        ("GPUReclaim:", 0),
    ] {
        let _ = writeln!(s, "Node {node} {name:<15} {:>8} kB", pages * PAGE_KB);
    }
    // `hugetlb_report_node_meminfo`.
    let huge = hugetlb::hstate_node_stats(hugetlb::DEFAULT_HSTATE, node);
    for (name, pages) in [
        ("HugePages_Total:", huge.nr),
        ("HugePages_Free: ", huge.free),
        ("HugePages_Surp: ", huge.surplus),
    ] {
        let _ = writeln!(s, "Node {node} {name} {pages:>5}");
    }
    s
}

/// `node_read_vmstat`.
pub(crate) fn node_vmstat(node: usize) -> String {
    let zones = zone_items(Some(node), None);
    let placed = numa_items(&narf_memory::numa_node_stats(node));
    let items = NodeUse::of(Some(node)).items();
    let mut s = String::new();
    for (name, value) in zones.iter().chain(&placed).chain(&items) {
        let _ = writeln!(s, "{name} {value}");
    }
    s
}

/// `si_mem_available`: how much memory a program can have without swapping. The
/// free pages above what the kernel keeps, and the page cache and the caches in the
/// kernel heap but for the low watermark, or half of them if that is less.
pub(crate) fn available_pages() -> u64 {
    use narf_memory::reclaim::{lowmem_reserve_pages, watermark_high, watermark_low};

    let free = narf_memory::frame_stats().free as u64;
    let used = NodeUse::of(None);
    let low = watermark_low();
    let spare = |pages: u64| pages - (pages / 2).min(low);
    let files = used.lists.inactive_file + used.lists.active_file;
    (free + spare(files) + spare(used.slab_reclaimable))
        .saturating_sub(watermark_high() + lowmem_reserve_pages())
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The value of the line of `text` that starts with `name`.
    fn value(text: &str, name: &str) -> Option<u64> {
        text.lines().find_map(|line| {
            let rest = line.trim_start().strip_prefix(name)?;
            let number = rest.trim_end_matches(" kB").trim();
            number.parse().ok()
        })
    }

    /// A page of shared memory and one of a program show in the files of the node
    /// that they lie on, and in no other's.
    fn smoke_node_files_show_the_pages_of_the_node() -> TestResult {
        /// More than others take or give back meanwhile.
        const PAGES: usize = 512;
        type Take = fn() -> Result<narf_memory::PhysFrame, narf_memory::FrameAllocError>;
        let takes: [(&str, &str, Take); 2] = [
            (
                "nr_anon_pages ",
                "AnonPages:",
                narf_memory::frame::alloc_user_frame,
            ),
            ("nr_shmem ", "Shmem:", || {
                narf_memory::frame::alloc_shmem_frame(None, 0)
            }),
        ];
        for (item, line, take) in takes {
            let files = |node: usize| {
                let prefix = alloc::format!("Node {node} {line}");
                let kb = value(&node_meminfo(node), &prefix)?;
                Some((value(&node_vmstat(node), item)?, kb / PAGE_KB))
            };
            let nodes = narf_memory::FRAME_MAX_NUMA_NODES;
            let before: alloc::vec::Vec<_> = (0..nodes).map(files).collect();
            let mut on_node = alloc::vec![0u64; nodes];
            let mut frames = alloc::vec::Vec::new();
            for _ in 0..PAGES {
                let Ok(frame) = take() else {
                    break;
                };
                on_node[narf_memory::frame::node_for_phys(frame.start_address().raw())] += 1;
                frames.push(frame);
            }
            let after: alloc::vec::Vec<_> = (0..nodes).map(files).collect();
            let taken = frames.len();
            for frame in frames {
                narf_memory::free_frame(frame);
            }
            if taken < PAGES {
                return TestResult::Skip("no memory");
            }
            for ((before, after), taken) in before.iter().zip(&after).zip(&on_node) {
                let (Some(before), Some(after)) = (before, after) else {
                    return TestResult::Fail("a node file lacks a line");
                };
                for (before, after) in [(before.0, after.0), (before.1, after.1)] {
                    let grown = after as i64 - before as i64;
                    if grown.abs_diff(*taken as i64) > PAGES as u64 / 4 {
                        return TestResult::Fail("a node file does not show the pages there");
                    }
                }
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/node_stat",
        smoke_node_files_show_the_pages_of_the_node
    );

    /// The parts of the slab add up in every file, and the files of all nodes make
    /// up `/proc/meminfo`'s.
    fn smoke_node_files_split_the_slab() -> TestResult {
        for node in 0..narf_memory::FRAME_MAX_NUMA_NODES {
            let text = node_meminfo(node);
            let kb = |name: &str| value(&text, &alloc::format!("Node {node} {name}"));
            let (Some(slab), Some(back), Some(kept)) =
                (kb("Slab:"), kb("SReclaimable:"), kb("SUnreclaim:"))
            else {
                return TestResult::Fail("a node's meminfo lacks a slab line");
            };
            if back + kept != slab || kb("KReclaimable:") != Some(back) {
                return TestResult::Fail("the parts of the slab do not add up");
            }
        }
        if NodeUse::of(None).slab == 0 || value(&node_vmstat(0), "nr_kernel_stack ") == Some(0) {
            return TestResult::Fail("node 0 has no slab or no kernel stack");
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/node_stat", smoke_node_files_split_the_slab);

    /// The pages that programs have locked count once, on their node, and not among those
    /// that reclaim may take. The files have lines for them.
    fn smoke_locked_pages_are_unevictable() -> TestResult {
        use narf_memory::{Region, RegionPerms, VirtAddr, PAGE_SIZE};

        const BASE: u64 = 0x0000_0080_01a0_0000;
        const PAGES: u64 = 4;

        fn all(spaces: &[Arc<AddressSpace>]) -> Locked {
            let mut sum = Locked::default();
            for there in count_locked(spaces) {
                sum.add(&there);
            }
            sum
        }

        /// A program with [`PAGES`] pages, and its child that shares them.
        fn family() -> Result<[Arc<AddressSpace>; 2], &'static str> {
            // SAFETY: paging and the frame allocator are live in the kernel suite.
            let parent = unsafe { AddressSpace::new_for_user() }.map_err(|_| "new_for_user")?;
            let region = Region {
                base: VirtAddr::new(BASE),
                len: PAGES * PAGE_SIZE,
                perms: RegionPerms::READ | RegionPerms::WRITE,
                phys: alloc::vec![PhysAddr::new(0); PAGES as usize].into(),
            };
            parent.map_region(region).map_err(|_| "map")?;
            for page in 0..PAGES {
                let at = VirtAddr::new(BASE + page * PAGE_SIZE);
                // SAFETY: the page lies in a region of a live user root.
                unsafe { parent.demand_alloc_page(at) }.map_err(|_| "fault")?;
            }
            // SAFETY: nobody runs in `parent`.
            let child = unsafe { parent.clone_for_fork() }.map_err(|_| "fork")?;
            // SAFETY: `child` owns its fresh root.
            unsafe { child.materialize() }.map_err(|_| "materialize")?;
            Ok([Arc::new(parent), Arc::new(child)])
        }

        let spaces = match family() {
            Ok(spaces) => spaces,
            Err(why) => return TestResult::Fail(why),
        };
        if all(&spaces) != Locked::default() {
            return TestResult::Fail("pages count that nobody locked");
        }
        let expected = Locked {
            anon: PAGES,
            ..Locked::default()
        };
        // First one of them, then both.
        for space in &spaces {
            if space
                .mlock_range_onfault(VirtAddr::new(BASE), PAGES * PAGE_SIZE)
                .is_err()
            {
                return TestResult::Fail("mlock");
            }
            if all(&spaces) != expected {
                return TestResult::Fail("each locked page counts, and once");
            }
        }
        let free = NodeUse::with_locked(None, Locked::default());
        let used = NodeUse::with_locked(None, expected);
        let staying = node_pages(None, NodeItem::ShmemStays);
        if used.lists.mlocked != PAGES
            || used.lists.unevictable != staying + PAGES
            || used.lists.inactive_anon + used.lists.active_anon + PAGES
                != used.anon + used.swap_cache_only + used.shmem - staying
            || used.lists.inactive_file + used.lists.active_file != used.cache
            || free.lists.unevictable != staying
        {
            return TestResult::Fail("locked pages are not told from the others");
        }
        let node = node_meminfo(0);
        let meminfo = crate::procfs::gen_meminfo();
        for line in ["Unevictable:", "Mlocked:", "Mapped:", "Inactive(anon):"] {
            if value(&node, &alloc::format!("Node 0 {line}")).is_none()
                || value(&meminfo, line).is_none()
            {
                return TestResult::Fail("a meminfo file lacks a line");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/node_stat", smoke_locked_pages_are_unevictable);
}
