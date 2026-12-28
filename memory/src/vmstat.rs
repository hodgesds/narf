// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references: include/linux/mmzone.h (`enum node_stat_item`),
// mm/vmstat.c (`mod_node_page_state`).

//! What the memory of each node is used for (`pgdat->vm_stat`).
//!
//! A page counts on the node it lies on, from when it is taken for the use until it goes
//! back to the frame allocator. A frame of a program remembers what it holds, beside
//! the memory cgroup that it is charged to, so it does not matter who frees it.

use core::sync::atomic::{AtomicI64, Ordering};

use crate::frame::MAX_NUMA_NODES;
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
}

const ITEMS: usize = 8;

/// CPUs that share a line of counters.
const SHARDS: usize = 64;

#[repr(align(64))]
struct Line([AtomicI64; ITEMS]);

static COUNTS: [[Line; MAX_NUMA_NODES]; SHARDS] =
    [const { [const { Line([const { AtomicI64::new(0) }; ITEMS]) }; MAX_NUMA_NODES] }; SHARDS];

/// `mod_node_page_state`: `pages` more on `node`, or fewer if negative. A single atomic
/// operation, so for any context.
#[inline]
pub(crate) fn mod_node(node: usize, item: NodeItem, pages: i64) {
    let shard = &COUNTS[narf_lib::percpu::current_cpu() % SHARDS];
    shard[node.min(MAX_NUMA_NODES - 1)].0[item as usize].fetch_add(pages, Ordering::Relaxed);
}

/// [`mod_node`] for the node of `phys`.
#[inline]
pub(crate) fn mod_node_of(phys: PhysAddr, item: NodeItem, pages: i64) {
    mod_node(crate::frame::node_for_phys(phys.raw()), item, pages);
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
    let nodes = match node {
        Some(node) if node < MAX_NUMA_NODES => node..node + 1,
        Some(_) => return 0,
        None => 0..MAX_NUMA_NODES,
    };
    let sum: i64 = (COUNTS.iter())
        .flat_map(|shard| &shard[nodes.clone()])
        .map(|line| line.0[item as usize].load(Ordering::Relaxed))
        .sum();
    sum.max(0) as u64
}

/// `nr_slab_reclaimable` of `node`, or of all: what the caches in the kernel heap could
/// give back, as they count it themselves. The heap keeps objects of all kinds in the
/// same pages, so the rest of [`NodeItem::Slab`] is `nr_slab_unreclaimable`.
pub fn slab_reclaimable_pages(node: Option<usize>) -> u64 {
    let ctx = match node {
        Some(node) => crate::reclaim::ReclaimCtx::for_node(node, 0),
        None => crate::reclaim::ReclaimCtx::global(0),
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
const MEMCG_MASK: u32 = (1 << KIND_SHIFT) - 1;

/// The word of a frame that holds `kind` and is charged to `memcg`, or 0 for none.
pub(crate) const fn frame_word(memcg: u32, kind: PageKind) -> u32 {
    (memcg & MEMCG_MASK) | ((kind as u32) << KIND_SHIFT)
}

/// Take the word of a frame apart. `None` for a frame of the kernel, whose word is 0.
pub(crate) const fn split_frame_word(word: u32) -> Option<(u32, PageKind)> {
    let kind = match word >> KIND_SHIFT {
        1 => PageKind::Anon,
        2 => PageKind::File,
        3 => PageKind::Shmem,
        _ => return None,
    };
    Some((word & MEMCG_MASK, kind))
}

/// `pages` pages of `node` are to hold `kind` now, or with a negative number held it.
#[inline]
pub(crate) fn count_kind(node: usize, kind: PageKind, pages: i64) {
    mod_node(node, kind.item(), pages);
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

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
        use crate::reclaim::ReclaimCtx;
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
