// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): mm/show_mem.c (`__show_mem`, `show_free_areas`,
// `show_migration_types`), mm/hugetlb.c (`hugetlb_show_meminfo_node`), mm/swap_state.c
// (`show_swap_cache_info`), mm/oom_kill.c (`should_dump_unreclaim_slab`), mm/slab_common.c
// (`dump_unreclaimable_slab`), arch/x86/kernel/dumpstack.c (`show_trace_log_lvl`).

//! The state of memory for the kernel log, when there is none to be had.
//!
//! The lines are those of Linux, with 0 for what there is none of here. Nothing is
//! allocated for them. What mlock(2) keeps is as it was counted last, since a count goes
//! through all address spaces.

use core::fmt::{self, Write};
use core::sync::atomic::{AtomicU64, Ordering};

use narf_memory::frame::{node_zone_free, node_zone_total, page_set, zone_span};
use narf_memory::hugepage::HugeSize;
use narf_memory::hugetlb::{hstate_node_stats, hstate_present};
use narf_memory::vmstat::{node_pages, zone_pages, NodeItem};
use narf_memory::{reclaim, slab, MigrateType, Zone, FRAME_MAX_NUMA_NODES};

use crate::node_stat::{Lists, NodeUse, ZONES};

/// `K()`: the kilobytes of a page.
const KB: u64 = narf_memory::PAGE_SIZE / 1024;

/// `present_pages` of the zones, as [`note_present`] found them.
static PRESENT: [[AtomicU64; ZONES.len()]; FRAME_MAX_NUMA_NODES] =
    [const { [const { AtomicU64::new(0) }; ZONES.len()] }; FRAME_MAX_NUMA_NODES];

/// Remember how much memory the zones have, with what the kernel and the firmware took
/// before the allocator. To find that out takes memory, so it is done at boot.
pub fn note_present() {
    for (node, zones) in PRESENT.iter().enumerate() {
        for zone in ZONES {
            zones[zone.index()].store(zone_span(node, zone).present, Ordering::Relaxed);
        }
    }
}

fn present(node: usize, zone: Zone) -> u64 {
    let managed = node_zone_total(node, zone) as u64;
    PRESENT[node][zone.index()]
        .load(Ordering::Relaxed)
        .max(managed)
}

fn name(zone: Zone) -> &'static str {
    match zone {
        Zone::Dma32 => "DMA32",
        Zone::Normal => "Normal",
    }
}

/// The pages in the caches of all CPUs for a zone.
fn in_caches(node: usize, zone: Zone) -> u64 {
    (narf_lib::smp::online_bitmap().with(0).iter())
        .map(|cpu| page_set(cpu, node, zone).count as u64)
        .sum()
}

/// `__show_mem`: write down how the memory is used of the nodes in `nodes`, and of their
/// zones that `lowmem` alone leaves: with it only those below 4 GiB. The caller holds no
/// spinlock.
pub fn show_mem(out: &mut dyn Write, nodes: u64, lowmem: bool) -> fmt::Result {
    let shown = move |node: &usize| (nodes >> node) & 1 != 0 && narf_memory::node_total(*node) != 0;
    let populated = |node: usize| {
        (ZONES.into_iter())
            .filter(move |zone| node_zone_total(node, *zone) != 0)
            .map(move |zone| (node, zone))
    };
    let zones = || {
        (0..FRAME_MAX_NUMA_NODES)
            .filter(shown)
            .flat_map(populated)
            .filter(move |(_, zone)| !lowmem || *zone == Zone::Dma32)
    };

    writeln!(out, "Mem-Info:")?;
    let cached: u64 = zones().map(|(node, zone)| in_caches(node, zone)).sum();
    let all = NodeUse::as_known(None);
    let lists = all.lists;
    writeln!(
        out,
        "active_anon:{} inactive_anon:{} isolated_anon:{}\n \
         active_file:{} inactive_file:{} isolated_file:{}\n \
         unevictable:{} dirty:{} writeback:{}\n \
         slab_reclaimable:{} slab_unreclaimable:{}\n \
         mapped:{} shmem:{} pagetables:{}\n \
         sec_pagetables:{} bounce:0\n \
         kernel_misc_reclaimable:0\n \
         free:{} free_pcp:{cached} free_cma:0",
        lists.active_anon,
        lists.inactive_anon,
        node_pages(None, NodeItem::IsolatedAnon),
        lists.active_file,
        lists.inactive_file,
        node_pages(None, NodeItem::IsolatedFile),
        lists.unevictable,
        all.dirty,
        all.writeback,
        all.slab_reclaimable,
        all.slab - all.slab_reclaimable,
        all.mapped,
        all.shmem,
        all.page_tables,
        all.sec_page_tables,
        narf_memory::frame_stats().free,
    )?;
    for node in (0..FRAME_MAX_NUMA_NODES).filter(shown) {
        show_node(out, node)?;
    }
    for (node, zone) in zones() {
        show_zone(out, node, zone)?;
    }
    for (node, zone) in zones() {
        show_free_blocks(out, node, zone)?;
    }
    for node in (0..FRAME_MAX_NUMA_NODES).filter(shown) {
        for size in [HugeSize::M2, HugeSize::G1] {
            if hstate_present(size) {
                let pool = hstate_node_stats(size, node);
                writeln!(
                    out,
                    "Node {node} hugepages_total={} hugepages_free={} hugepages_surp={} \
                     hugepages_size={}kB",
                    pool.nr,
                    pool.free,
                    pool.surplus,
                    size.bytes() / 1024
                )?;
            }
        }
    }
    writeln!(out, "{} total pagecache pages", all.file())?;
    // An area without a size does not count.
    let swap = narf_memory::swap_stats();
    let total = swap.capacity_pages.unwrap_or(0);
    writeln!(out, "{} pages in swap cache", all.swap_cached)?;
    writeln!(
        out,
        "Free swap  = {}kB",
        total.saturating_sub(swap.resident) * KB
    )?;
    writeln!(out, "Total swap = {}kB", total * KB)?;

    let everywhere = || (0..FRAME_MAX_NUMA_NODES).flat_map(populated);
    let total: u64 = everywhere().map(|(node, zone)| present(node, zone)).sum();
    let managed: u64 = everywhere()
        .map(|(node, zone)| node_zone_total(node, zone) as u64)
        .sum();
    writeln!(out, "{total} pages RAM")?;
    writeln!(out, "0 pages HighMem/MovableOnly")?;
    // Memory can be added between the two.
    writeln!(out, "{} pages reserved", total.saturating_sub(managed))
}

/// The line of a node.
fn show_node(out: &mut dyn Write, node: usize) -> fmt::Result {
    let used = NodeUse::as_known(Some(node));
    let lists = used.lists;
    write!(out, "Node {node}")?;
    for (name, pages) in [
        ("active_anon", lists.active_anon),
        ("inactive_anon", lists.inactive_anon),
        ("active_file", lists.active_file),
        ("inactive_file", lists.inactive_file),
        ("unevictable", lists.unevictable),
        (
            "isolated(anon)",
            node_pages(Some(node), NodeItem::IsolatedAnon),
        ),
        (
            "isolated(file)",
            node_pages(Some(node), NodeItem::IsolatedFile),
        ),
        ("mapped", used.mapped),
        ("dirty", used.dirty),
        ("writeback", used.writeback),
        ("shmem", used.shmem),
        ("shmem_thp", 0),
        ("shmem_pmdmapped", 0),
        ("anon_thp", 0),
        ("kernel_stack", used.kernel_stack),
        ("pagetables", used.page_tables),
        ("sec_pagetables", used.sec_page_tables),
    ] {
        write!(out, " {name}:{}kB", pages * KB)?;
    }
    writeln!(
        out,
        " all_unreclaimable? {} Balloon:{}kB gpu_active:0kB gpu_reclaim:0kB",
        if reclaim::kswapd_is_hopeless(node) {
            "yes"
        } else {
            "no"
        },
        used.balloon * KB
    )
}

/// The lines of a zone with its marks.
fn show_zone(out: &mut dyn Write, node: usize, zone: Zone) -> fmt::Result {
    let lists = Lists::as_known(node, zone);
    let pages = |item| zone_pages(Some(node), Some(zone), item);
    let here = page_set(narf_lib::percpu::current_cpu(), node, zone).count as u64;
    write!(out, "Node {node} {}", name(zone))?;
    for (name, pages) in [
        ("free", node_zone_free(node, zone) as u64),
        ("boost", 0),
        ("min", reclaim::watermark_min_node_zone(node, zone)),
        ("low", reclaim::watermark_low_node_zone(node, zone)),
        ("high", reclaim::watermark_high_node_zone(node, zone)),
        ("reserved_highatomic", 0),
        ("free_highatomic", 0),
        ("active_anon", lists.active_anon),
        ("inactive_anon", lists.inactive_anon),
        ("active_file", lists.active_file),
        ("inactive_file", lists.inactive_file),
        ("unevictable", lists.unevictable),
        ("writepending", pages(NodeItem::WritePending)),
        ("zspages", pages(NodeItem::ZsPages)),
        ("present", present(node, zone)),
        ("managed", node_zone_total(node, zone) as u64),
        ("mlocked", lists.mlocked),
        ("bounce", 0),
        ("free_pcp", in_caches(node, zone)),
        ("local_pcp", here),
        ("free_cma", 0),
    ] {
        write!(out, " {name}:{}kB", pages * KB)?;
    }
    // What a request for each zone leaves of this one, as in `/proc/zoneinfo`.
    let kept = match zone {
        Zone::Dma32 => reclaim::lowmem_reserve_pages(),
        Zone::Normal => 0,
    };
    writeln!(out, "\nlowmem_reserve[]: 0 {kept} {kept}")
}

/// The line of a zone with its free blocks, by size, and whose they are.
fn show_free_blocks(out: &mut dyn Write, node: usize, zone: Zone) -> fmt::Result {
    let of = |kind| narf_memory::node_free_blocks_zoned_mt(node, zone, kind);
    let (unmovable, movable) = (of(MigrateType::Unmovable), of(MigrateType::Movable));
    write!(out, "Node {node} {}: ", name(zone))?;
    let mut total = 0;
    for (order, (unmovable, movable)) in unmovable.into_iter().zip(movable).enumerate() {
        let kb = KB << order;
        let blocks = (unmovable + movable) as u64;
        total += blocks * kb;
        write!(out, "{blocks}*{kb}kB ")?;
        match (unmovable, movable) {
            (0, 0) => {}
            (_, 0) => out.write_str("(U) ")?,
            (0, _) => out.write_str("(M) ")?,
            _ => out.write_str("(UM) ")?,
        }
    }
    writeln!(out, "= {total}kB")
}

/// `dump_unreclaimable_slab`: what the kernel heap holds, by the size of its objects, if
/// more of it cannot be given back than programs and files have (`should_dump_unreclaim_slab`).
/// Objects of all kinds are in the same pages here, so no size is left out for what a
/// cache could free.
pub fn show_slab_if_large(out: &mut dyn Write) -> fmt::Result {
    let all = NodeUse::as_known(None);
    let lists = all.lists;
    let others = lists.active_anon
        + lists.inactive_anon
        + lists.active_file
        + lists.inactive_file
        + lists.unevictable;
    if all.slab - all.slab_reclaimable > others {
        show_slab(out)?;
    }
    Ok(())
}

fn show_slab(out: &mut dyn Write) -> fmt::Result {
    writeln!(out, "Unreclaimable slab info:")?;
    writeln!(out, "Name                      Used          Total")?;
    let classes = (0..slab::num_classes()).map(slab::class_detail);
    for class in classes.filter(|class| class.frames != 0) {
        let kb = |objects: usize| objects * class.block_size / 1024;
        writeln!(
            out,
            "kmalloc-{:<9} {:>10}KB {:>10}KB",
            class.block_size,
            kb(class.live_objects),
            kb(class.frames * class.objs_per_frame)
        )?;
    }
    // Larger ones have pages of their own.
    let large = slab::large_detail();
    for (order, blocks) in large.live_by_order.into_iter().enumerate() {
        if blocks != 0 {
            let size = (KB as usize) << order;
            let digits = size.ilog10() as usize + 1;
            let used = blocks * size;
            writeln!(
                out,
                "kmalloc-{size}{:<1$} {used:>10}KB {used:>10}KB",
                'k',
                9 - digits
            )?;
        }
    }
    if large.vmalloc_frames != 0 {
        let used = large.vmalloc_frames as u64 * KB;
        writeln!(out, "kmalloc-vmalloc   {used:>10}KB {used:>10}KB")?;
    }
    Ok(())
}

/// The part of `dump_stack` that says how the caller was called, innermost first. An
/// address without a name is one of a module or of a compiled BPF program.
pub fn show_stack(out: &mut dyn Write) -> fmt::Result {
    use narf_observability::kallsyms;

    /// As many as Linux keeps of a stack at most (`STACK_TRACE_ENTRIES`).
    const ENTRIES: usize = 64;

    writeln!(out, "Call Trace:")?;
    let mut symbol = kallsyms::NameBuf::new();
    let mut result = Ok(());
    let mut left = ENTRIES;
    narf_scheduler::unwind::walk_callers(|address| {
        // The call may have been the last instruction of its function (`%pB`).
        let found = kallsyms::lookup(address - 1, &mut symbol);
        result = match (found, symbol.as_str()) {
            (Some((_, offset, Some(size))), Some(name)) => {
                writeln!(out, " {name}+{:#x}/{size:#x}", offset + 1)
            }
            (Some((_, offset, None)), Some(name)) => writeln!(out, " {name}+{:#x}", offset + 1),
            _ => writeln!(out, " {address:#x}"),
        };
        left -= 1;
        left != 0 && result.is_ok()
    });
    result
}

#[cfg(feature = "kernel-test")]
mod tests {
    use alloc::string::String;

    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;

    /// The lines come in the order of Linux, for the nodes and zones that were asked for,
    /// with the marks of the allocator, and without the heap.
    fn smoke_show_mem_has_the_lines_of_linux() -> TestResult {
        note_present();
        let mut text = String::with_capacity(64 * 1024);
        let room = text.capacity();
        if show_mem(&mut text, u64::MAX, false).is_err() || text.capacity() != room {
            return TestResult::Fail("the state of memory was not written");
        }
        let mut rest = text.lines();
        for start in [
            "Mem-Info:",
            "active_anon:",
            " active_file:",
            " unevictable:",
            " slab_reclaimable:",
            " mapped:",
            " sec_pagetables:",
            " kernel_misc_reclaimable:",
            " free:",
            "Node 0 active_anon:",
            "Node 0 DMA32 free:",
            "lowmem_reserve[]: 0 ",
            "Node 0 DMA32: ",
            "Node 0 hugepages_total=",
        ] {
            if !rest.any(|line| line.starts_with(start)) {
                return TestResult::Fail("a line of show_mem is missing or out of place");
            }
        }
        for end in [
            " total pagecache pages",
            " pages in swap cache",
            "Free swap  = ",
            "Total swap = ",
            " pages RAM",
            " pages HighMem/MovableOnly",
            " pages reserved",
        ] {
            if !rest.any(|line| line.contains(end)) {
                return TestResult::Fail("show_mem does not end as in Linux");
            }
        }
        let mark = alloc::format!(
            " min:{}kB ",
            reclaim::watermark_min_node_zone(0, Zone::Dma32) * KB
        );
        if !(text.lines())
            .any(|line| line.starts_with("Node 0 DMA32 free:") && line.contains(&mark))
        {
            return TestResult::Fail("the marks are not those of the allocator");
        }
        text.clear();
        if show_mem(&mut text, 0, false).is_err() || text.contains("Node ") {
            return TestResult::Fail("a node is shown that was not asked for");
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/show_mem", smoke_show_mem_has_the_lines_of_linux);

    /// The heap is listed by the size of its objects, each line in the columns of its head,
    /// and with no more in use than there is.
    fn smoke_show_mem_lists_the_heap() -> TestResult {
        let mut text = String::with_capacity(16 * 1024);
        let room = text.capacity();
        if show_slab(&mut text).is_err() || text.capacity() != room {
            return TestResult::Fail("the heap was not listed");
        }
        let mut lines = text.lines();
        if lines.next() != Some("Unreclaimable slab info:") {
            return TestResult::Fail("the list has no head");
        }
        let head = lines.next().unwrap_or_default();
        if !head.starts_with("Name ") || !head.ends_with(" Total") {
            return TestResult::Fail("the columns have no names");
        }
        let mut count = 0;
        for line in lines {
            let mut columns = line.split_whitespace();
            let mut next = || columns.next().unwrap_or_default();
            let (name, used, total) = (next(), next(), next());
            let kb = |text: &str| {
                text.strip_suffix("KB")
                    .and_then(|kb| kb.parse::<u64>().ok())
            };
            let (Some(_), Some(used), Some(total)) =
                (name.strip_prefix("kmalloc-"), kb(used), kb(total))
            else {
                return TestResult::Fail("a line of the heap is not as in Linux");
            };
            if used > total || line.len() < 42 {
                return TestResult::Fail("a line of the heap does not add up");
            }
            count += 1;
        }
        if count == 0 {
            return TestResult::Fail("the heap is empty");
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/show_mem", smoke_show_mem_lists_the_heap);
}
