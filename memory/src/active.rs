// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): mm/folio.c (`folio_mark_accessed`, `folio_activate`,
// `__lru_cache_activate_folio`).

//! What a use of a page does to its place on the lists of [`crate::lru`].
//!
//! A page is referenced once it was used, and becomes active when it is used again after
//! that. A use is a hit in the page cache; that a page was used through a mapping, the
//! accessed bit there says, which reclaim asks for ([`crate::vmscan`]).

use crate::frame::{cow, node_for_phys};
use crate::lru::{self, Lru, Move};
use crate::vmstat::{split_frame_word, ACTIVE, KIND_BITS, LRU, PENDING, READAHEAD, REFERENCED};
use crate::PhysAddr;

/// `folio_mark_accessed`: the `pages` pages at `phys`, one folio, are used. For any context.
pub fn mark_accessed(phys: PhysAddr, pages: usize) {
    let word = cow::frame_memcg_word(phys);
    let Some((id, _)) = split_frame_word(word) else {
        return;
    };
    if word & REFERENCED == 0 {
        cow::change_frame_word(phys, |word| {
            (word & KIND_BITS != 0).then_some(word | REFERENCED)
        });
        return;
    }
    if word & ACTIVE != 0 || Lru::of_word(word) == Some(Lru::Unevictable) {
        return;
    }
    if word & LRU != 0 {
        lru::queue(Move::Activate, phys);
    } else {
        // It waits for its list, and comes on that of the active ones.
        lru::change_word(phys, |word| {
            (word & (PENDING | LRU) == PENDING).then_some(word | ACTIVE)
        });
    }
    cow::change_frame_word(phys, |word| {
        (word & REFERENCED != 0).then_some(word & !REFERENCED)
    });
    // `workingset_activation`
    lru::age(id, node_for_phys(phys.raw()), pages);
}

/// Whether the page at `phys` is active.
pub fn is_active(phys: PhysAddr) -> bool {
    cow::frame_memcg_word(phys) & ACTIVE != 0
}

/// The page at `phys` came back from swap because one beside it was needed
/// (`folio_set_readahead`).
pub(crate) fn mark_read_ahead(phys: PhysAddr) {
    cow::change_frame_word(phys, |word| (word != 0).then_some(word | READAHEAD));
}

/// The page at `phys` is needed. Whether it was read ahead and this is the first time
/// (`folio_test_clear_readahead`).
pub(crate) fn take_read_ahead(phys: PhysAddr) -> bool {
    let hit = |word: u32| (word & READAHEAD != 0).then_some(word & !READAHEAD);
    cow::change_frame_word(phys, hit).is_some()
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use crate::frame::{alloc_user_frame, free_frame, transfer_frame_memcg};
    use crate::vmstat::{events, node_pages, NodeItem, VmEvent};
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// A page that is used twice is active, wherever it moves, until it is freed.
    fn smoke_page_used_twice_is_active() -> TestResult {
        let (Ok(frame), Ok(target)) = (alloc_user_frame(), crate::alloc_frame()) else {
            return TestResult::Skip("no memory");
        };
        let phys = frame.start_address();
        let to = target.start_address();
        let active = || node_pages(None, NodeItem::ActiveAnon);
        let result = (|| {
            lru::drain_all();
            let before = active();
            let activated = events(VmEvent::Pgactivate);
            mark_accessed(phys, 1);
            lru::drain_all();
            if is_active(phys) {
                return Err("a page that was used once is active");
            }
            mark_accessed(phys, 1);
            lru::drain_all();
            if !is_active(phys) || active() <= before {
                return Err("a page that was used twice is not active");
            }
            if events(VmEvent::Pgactivate) == activated {
                return Err("pgactivate does not count");
            }
            transfer_frame_memcg(phys, to);
            lru::drain_all();
            if !is_active(to) || is_active(phys) || active() <= before {
                return Err("a page does not stay active when it moves");
            }
            Ok(())
        })();
        free_frame(frame);
        free_frame(target);
        if is_active(to) {
            return TestResult::Fail("a page that was freed counts as active");
        }
        result.map_or_else(TestResult::Fail, |()| TestResult::Pass)
    }
    kernel_test_in!("memory/active", smoke_page_used_twice_is_active);

    /// A page that was read ahead is a hit when it is first needed, and once. That it
    /// is used otherwise is none.
    fn smoke_swap_read_ahead_hit_counts_once() -> TestResult {
        let Ok(frame) = alloc_user_frame() else {
            return TestResult::Skip("no memory");
        };
        let phys = frame.start_address();
        let kind = crate::vmstat::kind_of(phys);
        let own = take_read_ahead(phys);
        mark_read_ahead(phys);
        mark_accessed(phys, 1);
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
