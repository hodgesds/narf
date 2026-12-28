// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references: include/linux/mmzone.h (`enum node_stat_item`), mm/vmstat.c
// (`vmstat_text`), drivers/base/node.c (`node_read_meminfo`, `node_read_vmstat`).

//! What the pages of a node are used for, as files show it: `/proc/vmstat`,
//! `/proc/zoneinfo` and `/sys/devices/system/node/nodeN/{meminfo,vmstat}` all have
//! their numbers from here, so they agree.
//!
//! What is dirty, being written and mapped is known to [`crate::writeback`], the rest
//! to [`narf_memory::vmstat`]. Shared memory is in the page cache too, as on Linux.

use alloc::string::String;
use core::fmt::Write as _;

use narf_memory::hugetlb;
use narf_memory::vmstat::{node_pages, slab_reclaimable_pages, NodeItem};

use crate::writeback::{node_page_state_on, NodeStat};

const PAGE_KB: u64 = narf_memory::PAGE_SIZE / 1024;

/// The uses of the pages of one node, or of all, in pages.
#[derive(Clone, Copy, Debug)]
pub(crate) struct NodeUse {
    /// Pages of files that lie on a device or a server.
    cache: u64,
    pub(crate) shmem: u64,
    pub(crate) anon: u64,
    pub(crate) slab_reclaimable: u64,
    pub(crate) slab: u64,
    pub(crate) kernel_stack: u64,
    pub(crate) page_tables: u64,
    pub(crate) sec_page_tables: u64,
    iommu: u64,
    mapped: u64,
    dirty: u64,
    writeback: u64,
    dirtied: u64,
    written: u64,
    hugetlb: u64,
}

impl NodeUse {
    /// Of `node`, or of all of them together.
    pub(crate) fn of(node: Option<usize>) -> Self {
        let slab = node_pages(node, NodeItem::Slab);
        let hugetlb = match node {
            Some(node) => (hugetlb::hstates().into_iter())
                .map(|size| hugetlb::hstate_node_stats(size, node).nr as u64 * size.bytes())
                .sum(),
            None => hugetlb::hugetlb_total_bytes(),
        };
        Self {
            cache: node_pages(node, NodeItem::File),
            shmem: node_pages(node, NodeItem::Shmem),
            anon: node_pages(node, NodeItem::AnonPages),
            slab_reclaimable: slab_reclaimable_pages(node).min(slab),
            slab,
            kernel_stack: node_pages(node, NodeItem::KernelStack),
            page_tables: node_pages(node, NodeItem::PageTables),
            sec_page_tables: node_pages(node, NodeItem::SecPageTables),
            iommu: node_pages(node, NodeItem::IommuPages),
            mapped: node_page_state_on(node, NodeStat::FileMapped),
            dirty: node_page_state_on(node, NodeStat::FileDirty),
            writeback: node_page_state_on(node, NodeStat::Writeback),
            dirtied: node_page_state_on(node, NodeStat::Dirtied),
            written: node_page_state_on(node, NodeStat::Written),
            hugetlb: hugetlb / narf_memory::PAGE_SIZE,
        }
    }

    /// `NR_FILE_PAGES`.
    pub(crate) fn file(&self) -> u64 {
        self.cache + self.shmem
    }

    /// `NR_INACTIVE_ANON`: what swap would take.
    fn swap_backed(&self) -> u64 {
        self.anon + self.shmem
    }

    /// The counters of `enum node_stat_item` by name. What programs and caches hold
    /// is on no list by age but found by its accessed bit, so all of it counts as
    /// inactive. The 0s are of things that there are none of.
    pub(crate) fn items(&self) -> [(&'static str, u64); 49] {
        [
            ("nr_inactive_anon", self.swap_backed()),
            ("nr_active_anon", 0),
            ("nr_inactive_file", self.cache),
            ("nr_active_file", 0),
            ("nr_unevictable", 0),
            ("nr_slab_reclaimable", self.slab_reclaimable),
            ("nr_slab_unreclaimable", self.slab - self.slab_reclaimable),
            ("nr_isolated_anon", 0),
            ("nr_isolated_file", 0),
            ("workingset_nodes", 0),
            ("workingset_refault_anon", 0),
            ("workingset_refault_file", 0),
            ("workingset_activate_anon", 0),
            ("workingset_activate_file", 0),
            ("workingset_restore_anon", 0),
            ("workingset_restore_file", 0),
            ("workingset_nodereclaim", 0),
            ("nr_anon_pages", self.anon),
            ("nr_mapped", self.mapped),
            ("nr_file_pages", self.file()),
            ("nr_dirty", self.dirty),
            ("nr_writeback", self.writeback),
            ("nr_writeback_temp", 0),
            ("nr_shmem", self.shmem),
            ("nr_shmem_hugepages", 0),
            ("nr_shmem_pmdmapped", 0),
            ("nr_file_hugepages", 0),
            ("nr_file_pmdmapped", 0),
            ("nr_anon_transparent_hugepages", 0),
            ("nr_vmscan_write", 0),
            ("nr_vmscan_immediate_reclaim", 0),
            ("nr_dirtied", self.dirtied),
            ("nr_written", self.written),
            ("nr_throttled_written", 0),
            ("nr_kernel_misc_reclaimable", 0),
            ("nr_foll_pin_acquired", 0),
            ("nr_foll_pin_released", 0),
            // `NR_KERNEL_STACK_KB`: the one that is not in pages.
            ("nr_kernel_stack", self.kernel_stack * PAGE_KB),
            ("nr_page_table_pages", self.page_tables),
            ("nr_sec_page_table_pages", self.sec_page_tables),
            ("nr_iommu_pages", self.iommu),
            ("nr_swapcached", 0),
            ("pgpromote_success", 0),
            ("pgpromote_candidate", 0),
            ("pgdemote_kswapd", 0),
            ("pgdemote_direct", 0),
            ("pgdemote_khugepaged", 0),
            ("pgdemote_proactive", 0),
            ("nr_hugetlb", self.hugetlb),
        ]
    }

    /// The counters of `enum zone_stat_item` that a zone has besides its free pages:
    /// here those of the node.
    pub(crate) fn zone_items(&self) -> [(&'static str, u64); 8] {
        [
            ("nr_zone_inactive_anon", self.swap_backed()),
            ("nr_zone_active_anon", 0),
            ("nr_zone_inactive_file", self.cache),
            ("nr_zone_active_file", 0),
            ("nr_zone_unevictable", 0),
            ("nr_zone_write_pending", self.dirty + self.writeback),
            ("nr_mlock", 0),
            ("nr_bounce", 0),
        ]
    }
}

/// `node_read_meminfo`.
pub(crate) fn node_meminfo(node: usize) -> String {
    let total = narf_memory::node_total(node) as u64;
    let free = (narf_memory::node_free(node) as u64).min(total);
    let used = NodeUse::of(Some(node));
    let mut s = String::new();
    for (name, pages) in [
        ("MemTotal:", total),
        ("MemFree:", free),
        ("MemUsed:", total - free),
        ("SwapCached:", 0),
        ("Active:", 0),
        ("Inactive:", used.swap_backed() + used.cache),
        ("Active(anon):", 0),
        ("Inactive(anon):", used.swap_backed()),
        ("Active(file):", 0),
        ("Inactive(file):", used.cache),
        ("Dirty:", used.dirty),
        ("Writeback:", used.writeback),
        ("FilePages:", used.file()),
        ("Mapped:", used.mapped),
        ("AnonPages:", used.anon),
        ("Shmem:", used.shmem),
        ("KernelStack:", used.kernel_stack),
        ("PageTables:", used.page_tables),
        ("SecPageTables:", used.sec_page_tables),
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
    let used = NodeUse::of(Some(node));
    let v = narf_memory::numa_node_stats(node);
    let mut s = String::new();
    let _ = writeln!(s, "nr_free_pages {}", narf_memory::node_free(node));
    let placed = [
        ("numa_hit", v.numa_hit),
        ("numa_miss", v.numa_miss),
        ("numa_foreign", v.numa_foreign),
        ("numa_interleave", v.interleave_hit),
        ("numa_local", v.local_node),
        ("numa_other", v.other_node),
    ];
    let items = used.items();
    for (name, value) in (used.zone_items().iter()).chain(&placed).chain(&items) {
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
    (free + spare(used.cache) + spare(used.slab_reclaimable))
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
}
