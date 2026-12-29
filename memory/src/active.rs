// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): mm/folio.c (`folio_mark_accessed`, `folio_activate`),
// mm/vmscan.c (`folio_check_references`, `shrink_active_list`, `inactive_is_low`).

//! Which pages of programs and of files are active.
//!
//! Linux keeps such pages on two lists for each node. Here nothing lists them: reclaim
//! finds them through its caches and through the reverse map, and two bits in the word
//! of a frame say what the lists would. A page is referenced once it was used, and active
//! once it was used again after that: a use is a hit in the page cache, or for an
//! anonymous page the accessed bit that a pass of reclaim finds. Reclaim passes over an
//! active page. While the inactive ones are few beside the active ones, it makes the
//! active ones that it meets inactive, so that a later pass can take them.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::frame::{cow, MAX_NUMA_NODES};
use crate::vmstat::{
    count_event, count_node_event, mod_node_of, node_pages, split_frame_word, NodeItem, PageKind,
    VmEvent, ACTIVE, READAHEAD, REFERENCED, SHMEM_STAYS, WORKINGSET,
};
use crate::PhysAddr;

/// The counter of the active pages of a kind. Shared memory is among anonymous memory, for
/// it goes to swap like that, and on neither list if it does not.
fn active_item(word: u32) -> Option<NodeItem> {
    match split_frame_word(word)?.1 {
        PageKind::Anon => Some(NodeItem::ActiveAnon),
        PageKind::File => Some(NodeItem::ActiveFile),
        PageKind::Shmem => (word & SHMEM_STAYS == 0).then_some(NodeItem::ActiveAnon),
    }
}

/// `pages` pages at `phys` with the word `word` begin or cease to be there. Counts them if
/// they are active, for the memory cgroup that they are charged to as well. When they
/// cease to be, that comes before the charge ends.
#[inline]
pub(crate) fn count_word(phys: PhysAddr, word: u32, pages: i64) {
    if word & ACTIVE != 0 {
        if let Some(item) = active_item(word) {
            mod_node_of(phys, item, pages);
            count_for_memcg(phys, word, pages);
        }
    }
}

fn count_for_memcg(phys: PhysAddr, word: u32, pages: i64) {
    if let Some((id, kind)) = split_frame_word(word) {
        let node = crate::frame::node_for_phys(phys.raw());
        crate::memcg::count_active(id, node, kind, pages);
    }
}

/// `folio_mark_accessed`: the `pages` pages at `phys`, one folio, are used.
pub fn mark_accessed(phys: PhysAddr, pages: usize) {
    fn used(word: u32) -> Option<u32> {
        let item = active_item(word);
        if word & REFERENCED == 0 {
            (word != 0).then_some(word | REFERENCED)
        } else if word & ACTIVE == 0 && item.is_some() {
            Some((word | ACTIVE) & !REFERENCED)
        } else {
            None
        }
    }
    // Mostly there is nothing to change.
    if used(cow::frame_memcg_word(phys)).is_none() {
        return;
    }
    if let Some((before, after)) = cow::change_frame_word(phys, used) {
        if (before ^ after) & ACTIVE != 0 {
            count_word(phys, after, pages as i64);
            count_event(VmEvent::Pgactivate, pages as u64);
            crate::memcg::count_event_at(phys, VmEvent::Pgactivate, pages as u64);
            crate::workingset::age(crate::frame::node_for_phys(phys.raw()), pages);
        }
    }
}

/// Whether the page at `phys` is active.
pub fn is_active(phys: PhysAddr) -> bool {
    cow::frame_memcg_word(phys) & ACTIVE != 0
}

/// The nodes whose inactive anonymous pages, and pages of files, are few.
static FEW_INACTIVE: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

/// `inactive_is_low` for so many pages.
fn inactive_is_low(inactive: u64, active: u64) -> bool {
    let gb = (inactive + active) >> (30 - 12);
    let ratio = if gb != 0 { (10 * gb).isqrt() } else { 1 };
    inactive * ratio < active
}

/// Before a pass over `node`, or over all: see whose inactive pages are few.
pub(crate) fn look_at_lists(node: Option<usize>) {
    let online = crate::frame::online_node_mask() | 1;
    for on in (0..MAX_NUMA_NODES).filter(|on| (online >> on) & 1 != 0) {
        if node.is_some_and(|node| node != on) {
            continue;
        }
        let pages = |item| node_pages(Some(on), item);
        for (few, all, active) in [
            (0, NodeItem::AnonPages, NodeItem::ActiveAnon),
            (1, NodeItem::File, NodeItem::ActiveFile),
        ] {
            let active = pages(active);
            let few: &AtomicU64 = &FEW_INACTIVE[few];
            let shmem = match all {
                NodeItem::AnonPages => {
                    pages(NodeItem::Shmem).saturating_sub(pages(NodeItem::ShmemStays))
                }
                _ => 0,
            };
            if inactive_is_low((pages(all) + shmem).saturating_sub(active), active) {
                few.fetch_or(1 << on, Ordering::Relaxed);
            } else {
                few.fetch_and(!(1 << on), Ordering::Relaxed);
            }
        }
    }
}

/// A pass of reclaim meets the folio of `pages` pages at `phys`. Whether it is active, and
/// so stays this time. Makes it inactive where those are few (`shrink_active_list`), and
/// in a pass for a memory cgroup, `memcg`: how many it has of each is not known, and its
/// pages that came back soon are all active.
pub fn passes_over(memcg: u32, phys: PhysAddr, pages: usize) -> bool {
    let word = cow::frame_memcg_word(phys);
    if word & ACTIVE == 0 {
        return false;
    }
    let node = crate::frame::node_for_phys(phys.raw());
    let list = usize::from(active_item(word) == Some(NodeItem::ActiveFile));
    if memcg == 0 && (FEW_INACTIVE[list].load(Ordering::Relaxed) >> node) & 1 == 0 {
        return true;
    }
    count_node_event(node, VmEvent::Pgrefill, pages as u64);
    crate::memcg::count_event_at(phys, VmEvent::Pgrefill, pages as u64);
    let rest =
        |word: u32| (word & ACTIVE != 0).then_some((word & !(ACTIVE | REFERENCED)) | WORKINGSET);
    if let Some((before, _)) = cow::change_frame_word(phys, rest) {
        count_word(phys, before, -(pages as i64));
        count_event(VmEvent::Pgdeactivate, pages as u64);
        crate::memcg::count_event_at(phys, VmEvent::Pgdeactivate, pages as u64);
    }
    true
}

/// `folio_check_references` for the anonymous page at `phys`, whose accessed bit was as
/// given: whether reclaim may take it. `memcg` is as in [`passes_over`].
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub(crate) fn may_go(memcg: u32, phys: PhysAddr, accessed: bool) -> bool {
    if passes_over(memcg, phys, 1) {
        return false;
    }
    if accessed {
        mark_accessed(phys, 1);
    } else if cow::frame_memcg_word(phys) & REFERENCED != 0 {
        cow::change_frame_word(phys, |word| Some(word & !REFERENCED));
    }
    !accessed
}

/// The page at `phys` came back from swap because one beside it was needed
/// (`folio_set_readahead`).
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub(crate) fn mark_read_ahead(phys: PhysAddr) {
    cow::change_frame_word(phys, |word| (word != 0).then_some(word | READAHEAD));
}

/// The page at `phys` is needed. Whether it was read ahead and this is the first time
/// (`folio_test_clear_readahead`).
#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub(crate) fn take_read_ahead(phys: PhysAddr) -> bool {
    let hit = |word: u32| (word & READAHEAD != 0).then_some(word & !READAHEAD);
    cow::change_frame_word(phys, hit).is_some()
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use crate::frame::{alloc_user_frame, free_frame, transfer_frame_memcg};
    use crate::vmstat::events;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// For a pass over everybody's pages.
    fn may_go(phys: PhysAddr, accessed: bool) -> bool {
        super::may_go(0, phys, accessed)
    }

    /// A page that is used twice is active, wherever it moves, until reclaim meets it
    /// while inactive ones are few, or it is freed; reclaim passes over it before that.
    fn smoke_page_used_twice_is_active() -> TestResult {
        let (Ok(frame), Ok(target)) = (alloc_user_frame(), crate::alloc_frame()) else {
            return TestResult::Skip("no memory");
        };
        let phys = frame.start_address();
        let node = crate::frame::node_for_phys(phys.raw());
        let few = FEW_INACTIVE[0].fetch_and(!(1 << node), Ordering::Relaxed);
        let active = || node_pages(None, NodeItem::ActiveAnon);
        let before = active();
        let activated = events(VmEvent::Pgactivate);
        let result = (|| {
            if may_go(phys, true) || is_active(phys) || !may_go(phys, false) {
                return Err("a page that was used once is active, or never goes");
            }
            if may_go(phys, true) || is_active(phys) {
                return Err("a page is active that was not used in between");
            }
            if may_go(phys, true) || !is_active(phys) || active() != before + 1 {
                return Err("a page that was used twice is not active");
            }
            if events(VmEvent::Pgactivate) == activated {
                return Err("pgactivate does not count");
            }
            if may_go(phys, false) || !is_active(phys) {
                return Err("reclaim did not pass over an active page");
            }
            let to = target.start_address();
            transfer_frame_memcg(phys, to);
            let moved = is_active(to) && !is_active(phys) && active() == before + 1;
            let deactivated = events(VmEvent::Pgdeactivate);
            FEW_INACTIVE[0].fetch_or(
                1 << crate::frame::node_for_phys(to.raw()),
                Ordering::Relaxed,
            );
            let stays = !may_go(to, false);
            if !moved || !stays || is_active(to) || active() != before {
                return Err("a page does not stay active as long as it should");
            }
            if events(VmEvent::Pgdeactivate) == deactivated || !may_go(to, false) {
                return Err("a page that is inactive again does not go");
            }
            may_go(to, true);
            may_go(to, true);
            // A pass for a cgroup does not know that its inactive ones are few.
            FEW_INACTIVE[0].store(0, Ordering::Relaxed);
            if super::may_go(1, to, false) || is_active(to) {
                return Err("a pass for a cgroup leaves its pages active");
            }
            may_go(to, true);
            may_go(to, true);
            Ok(())
        })();
        free_frame(frame);
        free_frame(target);
        FEW_INACTIVE[0].store(few, Ordering::Relaxed);
        if active() != before {
            return TestResult::Fail("a page that was freed counts as active");
        }
        if inactive_is_low(100, 100)
            || !inactive_is_low(99, 100)
            || inactive_is_low(1 << 18, 1 << 19)
        {
            return TestResult::Fail("the inactive pages are few where they are not");
        }
        result.map_or_else(TestResult::Fail, |()| TestResult::Pass)
    }
    kernel_test_in!("memory/active", smoke_page_used_twice_is_active);

    /// A page that was read ahead is a hit when it is first needed, and once. A look of
    /// reclaim at it is none.
    fn smoke_swap_read_ahead_hit_counts_once() -> TestResult {
        let Ok(frame) = alloc_user_frame() else {
            return TestResult::Skip("no memory");
        };
        let phys = frame.start_address();
        let kind = crate::vmstat::kind_of(phys);
        let own = take_read_ahead(phys);
        mark_read_ahead(phys);
        may_go(phys, true);
        let first = take_read_ahead(phys);
        let again = take_read_ahead(phys);
        let same = crate::vmstat::kind_of(phys) == kind;
        free_frame(frame);
        if own {
            return TestResult::Fail("a page that nobody read ahead is a hit");
        }
        if !first || again || !same {
            return TestResult::Fail("a page that was read ahead is not one hit");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/active", smoke_swap_read_ahead_hit_counts_once);
}
