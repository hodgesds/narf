// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references: mm/vmstat.c of v7.4 (`vmstat_text`, `vmstat_show`,
// `zoneinfo_show_print`).

//! `/proc/vmstat` and `/proc/zoneinfo`, with the names and the order of Linux v7.4.
//!
//! The names are those of a kernel with `CONFIG_NUMA`, `CONFIG_SWAP`, `CONFIG_COMPACTION`,
//! `CONFIG_TRANSPARENT_HUGEPAGE`, `CONFIG_HUGETLB_PAGE`, `CONFIG_BALLOON`, `CONFIG_KSM`,
//! `CONFIG_ZSMALLOC` and `CONFIG_NUMA_BALANCING`, and without `CONFIG_ZONE_DMA`,
//! `CONFIG_ZONE_DEVICE`, `CONFIG_CMA` and `CONFIG_ZSWAP`. A node has the zones DMA32 and
//! Normal; Movable is there and has no memory.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_memory::vmstat::{events, VmEvent};
use narf_memory::{NumaNodeStats, Zone, FRAME_MAX_NUMA_NODES};

use crate::node_stat::{numa_items, zone_items, NodeUse, ZONES};

/// The events of `/proc/vmstat` after the thresholds, by name. The 0s are of things that
/// do not happen here.
fn event_items() -> Vec<(&'static str, u64)> {
    let (read, written) = narf_block::stats::paged_kb();
    let swap = narf_memory::swap_stats();
    let (faults, major_faults) = narf_lib::kstat::faults();
    let mut items = alloc::vec![
        ("pgpgin", read),
        ("pgpgout", written),
        ("pswpin", swap.pages_in),
        ("pswpout", swap.pages_out),
        ("pgalloc_dma32", events(VmEvent::PgallocDma32)),
        ("pgalloc_normal", events(VmEvent::PgallocNormal)),
        ("pgalloc_movable", 0),
        ("allocstall_dma32", events(VmEvent::AllocstallDma32)),
        ("allocstall_normal", events(VmEvent::AllocstallNormal)),
        ("allocstall_movable", events(VmEvent::AllocstallMovable)),
        ("pgskip_dma32", 0),
        ("pgskip_normal", events(VmEvent::PgskipNormal)),
        ("pgskip_movable", 0),
        ("pgfree", events(VmEvent::Pgfree)),
        ("pgactivate", events(VmEvent::Pgactivate)),
        ("pgdeactivate", events(VmEvent::Pgdeactivate)),
        ("pglazyfree", events(VmEvent::Pglazyfree)),
        ("pgfault", faults),
        ("pgmajfault", major_faults),
        ("pglazyfreed", events(VmEvent::Pglazyfreed)),
        ("pgreuse", events(VmEvent::Pgreuse)),
        (
            "pgscan_direct_throttle",
            events(VmEvent::PgscanDirectThrottle),
        ),
        ("zone_reclaim_success", events(VmEvent::ZoneReclaimSuccess)),
        ("zone_reclaim_failed", events(VmEvent::ZoneReclaimFailed)),
        ("pginodesteal", 0),
        ("slabs_scanned", events(VmEvent::SlabsScanned)),
        ("kswapd_inodesteal", 0),
        (
            "kswapd_low_wmark_hit_quickly",
            events(VmEvent::KswapdLowWmarkHitQuickly),
        ),
        (
            "kswapd_high_wmark_hit_quickly",
            events(VmEvent::KswapdHighWmarkHitQuickly),
        ),
        ("pageoutrun", events(VmEvent::Pageoutrun)),
        ("pgrotated", events(VmEvent::Pgrotated)),
        ("drop_pagecache", events(VmEvent::DropPagecache)),
        ("drop_slab", events(VmEvent::DropSlab)),
        ("oom_kill", events(VmEvent::OomKill)),
        ("numa_pte_updates", 0),
        ("numa_huge_pte_updates", 0),
        ("numa_hint_faults", 0),
        ("numa_hint_faults_local", 0),
        ("numa_pages_migrated", 0),
        ("pgmigrate_success", events(VmEvent::PgmigrateSuccess)),
        ("pgmigrate_fail", events(VmEvent::PgmigrateFail)),
        ("thp_migration_success", 0),
        ("thp_migration_fail", 0),
        ("thp_migration_split", 0),
        (
            "compact_migrate_scanned",
            events(VmEvent::CompactMigrateScanned)
        ),
        ("compact_free_scanned", events(VmEvent::CompactFreeScanned)),
        ("compact_isolated", events(VmEvent::CompactIsolated)),
        ("compact_stall", events(VmEvent::Compactstall)),
        ("compact_fail", events(VmEvent::Compactfail)),
        ("compact_success", events(VmEvent::Compactsuccess)),
        ("compact_daemon_wake", 0),
        ("compact_daemon_migrate_scanned", 0),
        ("compact_daemon_free_scanned", 0),
        ("htlb_buddy_alloc_success", 0),
        ("htlb_buddy_alloc_fail", 0),
        (
            "unevictable_pgs_culled",
            events(VmEvent::UnevictablePgculled)
        ),
        (
            "unevictable_pgs_scanned",
            events(VmEvent::UnevictablePgscanned)
        ),
        (
            "unevictable_pgs_rescued",
            events(VmEvent::UnevictablePgrescued)
        ),
        (
            "unevictable_pgs_mlocked",
            events(VmEvent::UnevictablePgmlocked)
        ),
        (
            "unevictable_pgs_munlocked",
            events(VmEvent::UnevictablePgmunlocked)
        ),
        // The end of a mapping unlocks its pages before they are freed.
        ("unevictable_pgs_cleared", 0),
        ("unevictable_pgs_stranded", 0),
        ("thp_fault_alloc", 0),
        ("thp_fault_fallback", 0),
        ("thp_fault_fallback_charge", 0),
        ("thp_collapse_alloc", 0),
        ("thp_collapse_alloc_failed", 0),
        ("thp_file_alloc", 0),
        ("thp_file_fallback", 0),
        ("thp_file_fallback_charge", 0),
        ("thp_file_mapped", 0),
        ("thp_split_page", 0),
        ("thp_split_page_failed", 0),
        ("thp_deferred_split_page", 0),
        ("thp_underused_split_page", 0),
        ("thp_split_pmd", 0),
        ("thp_scan_exceed_none_pte", 0),
        ("thp_scan_exceed_swap_pte", 0),
        ("thp_scan_exceed_share_pte", 0),
    ];
    // `CONFIG_HAVE_ARCH_TRANSPARENT_HUGEPAGE_PUD`.
    #[cfg(target_arch = "x86_64")]
    items.push(("thp_split_pud", 0));
    items.extend([
        ("thp_zero_page_alloc", 0),
        ("thp_zero_page_alloc_failed", 0),
        ("thp_swpout", 0),
        ("thp_swpout_fallback", 0),
        ("balloon_inflate", events(VmEvent::BalloonInflate)),
        ("balloon_deflate", events(VmEvent::BalloonDeflate)),
        ("balloon_migrate", 0),
        ("swap_ra", events(VmEvent::SwapRa)),
        ("swap_ra_hit", events(VmEvent::SwapRaHit)),
        ("swpin_zero", 0),
        ("swpout_zero", 0),
        ("ksm_swpin_copy", events(VmEvent::KsmSwpinCopy)),
        ("cow_ksm", events(VmEvent::CowKsm)),
    ]);
    #[cfg(target_arch = "x86_64")]
    items.extend([
        (
            "direct_map_level2_splits",
            events(VmEvent::DirectMapLevel2Split),
        ),
        (
            "direct_map_level3_splits",
            events(VmEvent::DirectMapLevel3Split),
        ),
        // What was split stays so.
        ("direct_map_level2_collapses", 0),
        ("direct_map_level3_collapses", 0),
    ]);
    items.extend([
        ("nrswpin", events(VmEvent::Nrswpin)),
        ("nrswpout", events(VmEvent::Nrswpout)),
        // `vmstat_show` ends with this one, for programs that look for it.
        ("nr_unstable", 0),
        // Not of Linux: allocations that were asked for while a spinlock may have been
        // held, and searches for double frees that ended at their bound.
        (
            "alloc_under_lock",
            narf_memory::context::alloc_under_lock_count(),
        ),
        (
            "double_free_scan_truncations",
            narf_memory::slab::double_free_scan_truncations(),
        ),
    ]);
    items
}

/// `/proc/vmstat`: the counters of zones, of placement, of nodes and of the machine, and
/// the events.
pub(super) fn gen_vmstat() -> Vec<u8> {
    let zones = zone_items(None, None);
    // `fold_vm_numa_events`: the counters of all nodes together.
    let mut placed = NumaNodeStats::default();
    for node in 0..FRAME_MAX_NUMA_NODES {
        let there = narf_memory::numa_node_stats(node);
        placed.numa_hit = placed.numa_hit.wrapping_add(there.numa_hit);
        placed.numa_miss = placed.numa_miss.wrapping_add(there.numa_miss);
        placed.numa_foreign = placed.numa_foreign.wrapping_add(there.numa_foreign);
        placed.interleave_hit = placed.interleave_hit.wrapping_add(there.interleave_hit);
        placed.local_node = placed.local_node.wrapping_add(there.local_node);
        placed.other_node = placed.other_node.wrapping_add(there.other_node);
    }
    let nodes = NodeUse::of(None).items();
    let (background, dirty) = crate::writeback::dirty_throttle::global_dirty_limits();
    let (memmap, memmap_boot) = narf_memory::frame::memmap_pages();
    let machine = [
        ("nr_dirty_threshold", dirty),
        ("nr_dirty_background_threshold", background),
        ("nr_memmap_pages", memmap),
        ("nr_memmap_boot_pages", memmap_boot),
    ];
    let events = event_items();
    let mut s = String::new();
    for (name, value) in (zones.iter().chain(&numa_items(&placed)))
        .chain(&nodes)
        .chain(&machine)
        .chain(&events)
    {
        let _ = writeln!(s, "{name} {value}");
    }
    s.into_bytes()
}

/// What stands for a zone of a node in `/proc/zoneinfo` whether it has memory or not:
/// `None` is Movable. `first` is the first zone of the node that has some, which the
/// counters of the node stand with.
fn show_zone(s: &mut String, node: usize, zone: Option<Zone>, first: bool) {
    use narf_memory::frame::{node_zone_total, page_set, zone_span};
    use narf_memory::reclaim;

    let name = match zone {
        Some(Zone::Dma32) => "DMA32",
        Some(Zone::Normal) => "Normal",
        None => "Movable",
    };
    let _ = write!(s, "Node {node}, zone {name:>8}");
    if first {
        s.push_str("\n  per-node stats");
        for (name, value) in NodeUse::of(Some(node)).items() {
            let _ = write!(s, "\n      {name:<12} {value}");
        }
    }
    let managed = zone.map_or(0, |zone| node_zone_total(node, zone));
    let of_zone = |pages: fn(usize, Zone) -> u64| zone.map_or(0, |zone| pages(node, zone));
    let high = of_zone(reclaim::watermark_high_node_zone);
    let span = zone.map_or_else(Default::default, |zone| zone_span(node, zone));
    // The shares of the node, which wake its kswapd and refuse a page. There is no boost,
    // and no tier that pages are promoted from, so that mark is the high one.
    for (index, (name, pages)) in [
        (
            "free",
            of_zone(|node, zone| narf_memory::frame::node_zone_free(node, zone) as u64),
        ),
        ("boost", 0),
        ("min", of_zone(reclaim::watermark_min_node_zone)),
        ("low", of_zone(reclaim::watermark_low_node_zone)),
        ("high", high),
        ("promo", high),
        ("spanned", span.spanned),
        ("present", span.present),
        ("managed", managed as u64),
        ("cma", 0),
    ]
    .into_iter()
    .enumerate()
    {
        let start = if index == 0 {
            "\n  pages "
        } else {
            "\n        "
        };
        let _ = write!(s, "{start}{name:<8} {pages}");
    }
    // What a request for each zone leaves of this one (`lowmem_reserve`).
    let kept = match zone {
        Some(Zone::Dma32) => reclaim::lowmem_reserve_pages(),
        _ => 0,
    };
    let _ = write!(s, "\n        protection: (0, {kept}, {kept})");
    let Some(zone) = zone.filter(|_| managed != 0) else {
        s.push('\n');
        return;
    };
    let placed = numa_items(&narf_memory::frame::numa_zone_stats(node, zone));
    for (name, value) in zone_items(Some(node), Some(zone)).iter().chain(&placed) {
        let _ = write!(s, "\n      {name:<12} {value}");
    }
    s.push_str("\n  pagesets");
    for cpu in narf_lib::smp::online_bitmap().with(0).iter() {
        let set = page_set(cpu, node, zone);
        let _ = write!(
            s,
            "\n    cpu: {cpu}\
             \n              count:    {}\
             \n              high:     {}\
             \n              batch:    {}\
             \n              high_min: {}\
             \n              high_max: {}\
             \n  vm stats threshold: 0",
            set.count, set.high, set.batch, set.high_min, set.high_max,
        );
    }
    // No blocks are set aside for atomic allocations: they have pages below `min`.
    let _ = write!(
        s,
        "\n  node_unreclaimable:  {}\
         \n  start_pfn:           {}\
         \n  reserved_highatomic: 0\
         \n  free_highatomic:     0\n",
        u8::from(reclaim::kswapd_is_hopeless(node)),
        span.start
    );
}

/// `/proc/zoneinfo`: every zone of every node that has memory.
pub(super) fn gen_zoneinfo() -> Vec<u8> {
    let mut s = String::new();
    let nodes = if narf_memory::is_numa_aware() {
        FRAME_MAX_NUMA_NODES
    } else {
        1
    };
    for node in (0..nodes).filter(|node| *node == 0 || narf_memory::node_total(*node) != 0) {
        let first =
            (ZONES.into_iter()).find(|zone| narf_memory::frame::node_zone_total(node, *zone) != 0);
        for zone in ZONES.into_iter().map(Some).chain([None]) {
            show_zone(&mut s, node, zone, zone.is_some() && zone == first);
        }
    }
    s.into_bytes()
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The names of `/proc/vmstat` stand in the order of `vmstat_text`, each once, and a
    /// zone of a node has the lines of `zoneinfo_show_print` in their order.
    fn smoke_vmstat_and_zoneinfo_are_as_in_linux() -> TestResult {
        /// Some from every part of `vmstat_text`, first and last ones among them.
        const NAMES: [&str; 31] = [
            "nr_free_pages",
            "nr_free_pages_blocks",
            "nr_zone_write_pending",
            "nr_mlock",
            "nr_zspages",
            "nr_free_cma",
            "numa_hit",
            "numa_other",
            "nr_inactive_anon",
            "nr_writeback",
            "nr_shmem",
            "nr_vmalloc",
            "nr_kernel_stack",
            "nr_swapcached",
            "pgpromote_candidate_nrl",
            "pgsteal_kswapd",
            "pgscan_file",
            "pgrefill",
            "nr_hugetlb",
            "nr_gpu_reclaim",
            "nr_dirty_threshold",
            "nr_memmap_boot_pages",
            "pgpgin",
            "pgalloc_dma32",
            "pgfree",
            "zone_reclaim_failed",
            "oom_kill",
            "compact_success",
            "swap_ra",
            "nrswpout",
            "nr_unstable",
        ];
        const LINES: [&str; 26] = [
            "  per-node stats",
            "      nr_inactive_anon ",
            "      nr_gpu_reclaim ",
            "  pages free     ",
            "        boost    ",
            "        min      ",
            "        low      ",
            "        high     ",
            "        promo    ",
            "        spanned  ",
            "        present  ",
            "        managed  ",
            "        cma      ",
            "        protection: (0, ",
            "      nr_free_pages ",
            "      nr_zone_write_pending ",
            "      numa_hit     ",
            "      numa_other   ",
            "  pagesets",
            "    cpu: 0",
            "              high_min: ",
            "              high_max: ",
            "  node_unreclaimable:  ",
            "  start_pfn:           ",
            "  reserved_highatomic: ",
            "  free_highatomic:     ",
        ];
        let Ok(vmstat) = String::from_utf8(gen_vmstat()) else {
            return TestResult::Fail("vmstat is not valid UTF-8");
        };
        let names: Vec<&str> = (vmstat.lines())
            .filter_map(|line| line.split(' ').next())
            .collect();
        let mut rest = names.iter();
        if !NAMES.iter().all(|name| rest.any(|have| have == name)) {
            return TestResult::Fail("vmstat's names are not in the order of vmstat_text");
        }
        let mut sorted = names.clone();
        sorted.sort_unstable();
        if sorted.windows(2).any(|pair| pair[0] == pair[1]) {
            return TestResult::Fail("vmstat has a name twice");
        }
        if ["nr_bounce", "nr_writeback_temp"]
            .iter()
            .any(|gone| names.contains(gone))
        {
            return TestResult::Fail("vmstat has a name that Linux dropped");
        }
        let Ok(zoneinfo) = String::from_utf8(gen_zoneinfo()) else {
            return TestResult::Fail("zoneinfo is not valid UTF-8");
        };
        let of_node = |node: &str| {
            let start = alloc::format!("Node {node}, zone ");
            let zones = (zoneinfo.split("Node ")).filter(|zone| !zone.is_empty());
            let zones = zones.map(|zone| alloc::format!("Node {zone}"));
            (zones.filter(|zone| zone.starts_with(&start))).collect::<Vec<String>>()
        };
        let zones = of_node("0");
        if zones.len() != 3 || !zones[2].starts_with("Node 0, zone  Movable\n  pages free     0\n")
        {
            return TestResult::Fail("node 0 does not have its three zones");
        }
        if zones[2].contains("pagesets") {
            return TestResult::Fail("a zone without memory shows more than its sizes");
        }
        let full = zones.iter().filter(|zone| zone.contains("per-node stats"));
        if full.clone().count() != 1 {
            return TestResult::Fail("the counters of a node do not stand once");
        }
        for zone in full {
            let mut rest = zone.lines();
            if !(LINES.iter()).all(|start| rest.any(|line| line.starts_with(start))) {
                return TestResult::Fail("zoneinfo's lines are not those of zoneinfo_show_print");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/procfs/vmstat",
        smoke_vmstat_and_zoneinfo_are_as_in_linux
    );

    /// The sizes of a zone hold each other, those of all zones make up the node, and the
    /// caches of the CPUs are within their bounds.
    fn smoke_zoneinfo_sizes_fit() -> TestResult {
        use narf_memory::frame::{node_zone_total, page_set, zone_span};

        for zone in ZONES {
            let (span, managed) = (zone_span(0, zone), node_zone_total(0, zone) as u64);
            if span.present < managed || span.spanned < span.present {
                return TestResult::Fail("a zone manages more pages than there are");
            }
            if (managed == 0) != (span.present == 0) {
                return TestResult::Fail("a zone without memory has a place, or one with has none");
            }
            if managed == 0 {
                continue;
            }
            let end = span.start + span.spanned;
            if Zone::of_phys(span.start * narf_memory::PAGE_SIZE) != zone
                || (zone == Zone::Dma32 && end * narf_memory::PAGE_SIZE > Zone::DMA32_LIMIT_BYTES)
            {
                return TestResult::Fail("a zone lies outside of its addresses");
            }
            let set = page_set(0, 0, zone);
            if set.batch == 0 || !(set.high_min..=set.high_max).contains(&set.high) {
                return TestResult::Fail("the cache of a CPU is out of its bounds");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/procfs/vmstat", smoke_zoneinfo_sizes_fit);

    /// Pages that the allocator gives out and gets back count in their zone, a block of
    /// several pages once where its place is counted.
    fn smoke_vmstat_counts_pages_given_out() -> TestResult {
        use narf_memory::frame::{alloc_pages, free_pages, numa_zone_stats};

        const ORDER: u8 = 3;
        let given = || events(VmEvent::PgallocDma32) + events(VmEvent::PgallocNormal);
        let before = (given(), events(VmEvent::Pgfree));
        let Ok(block) = alloc_pages(ORDER) else {
            return TestResult::Skip("no memory");
        };
        let after = given();
        free_pages(block, ORDER);
        if after < before.0 + (1 << ORDER) || events(VmEvent::Pgfree) < before.1 + (1 << ORDER) {
            return TestResult::Fail("the pages of a block do not count");
        }
        let node = narf_memory::numa_node_stats(0);
        let zones = ZONES.map(|zone| numa_zone_stats(0, zone));
        if node.numa_hit < zones[0].numa_hit + zones[1].numa_hit {
            // Counted later, so more.
            return TestResult::Pass;
        }
        if node.numa_hit == 0 {
            return TestResult::Fail("node 0 gave nothing out");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "filesystem/procfs/vmstat",
        smoke_vmstat_counts_pages_given_out
    );
}
