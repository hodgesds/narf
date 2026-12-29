// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): mm/page_alloc.c (`set_pageblock_migratetype`,
// `try_to_claim_block`), mm/vmstat.c (`pagetypeinfo_showblockcount_print`).

//! What each page block, 2 MiB of memory, is used for (`/proc/pagetypeinfo`).
//!
//! All memory starts as movable. When the kernel finds no free block of its own, the
//! allocator takes one of the movable ones and files what is left of it with the kernel's
//! ([`crate::buddy`]). If that was at least half a page block, the page block is the
//! kernel's from then on, until it is taken the other way. The allocator itself goes by
//! its lists; this is only to be shown.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::buddy::MigrateType;

/// `pageblock_order`: a page block has so many pages, as a power of two.
pub const PAGE_BLOCK_ORDER: u8 = 9;

/// A bit for each page block of the first 4 TiB: it is not movable. Memory above that
/// counts as movable. This is there before any other memory is.
const WORDS: usize = 1 << (42 - 21 - 6);
static UNMOVABLE: [AtomicU64; WORDS] = [const { AtomicU64::new(0) }; WORDS];

fn word_of(block: u64) -> Option<(&'static AtomicU64, u64)> {
    let word = UNMOVABLE.get(usize::try_from(block / 64).ok()?)?;
    Some((word, 1 << (block % 64)))
}

/// The free block of `1 << order` pages at page `frame` was taken from another type for
/// `to`.
pub(crate) fn claimed(frame: u64, order: u8, to: MigrateType) {
    if order + 1 < PAGE_BLOCK_ORDER {
        return;
    }
    let first = frame >> PAGE_BLOCK_ORDER;
    for block in first..first + (1 << order.saturating_sub(PAGE_BLOCK_ORDER)) {
        let Some((word, bit)) = word_of(block) else {
            return;
        };
        if to == MigrateType::Unmovable {
            word.fetch_or(bit, Ordering::Relaxed);
        } else {
            word.fetch_and(!bit, Ordering::Relaxed);
        }
    }
}

/// What the page block with page `frame` is used for (`get_pageblock_migratetype`).
pub(crate) fn type_of(frame: u64) -> MigrateType {
    match word_of(frame >> PAGE_BLOCK_ORDER) {
        Some((word, bit)) if word.load(Ordering::Relaxed) & bit != 0 => MigrateType::Unmovable,
        _ => MigrateType::Movable,
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// A page block changes its type when at least half of it is taken, with all others
    /// of a larger block, and back.
    fn smoke_page_block_goes_with_half_of_it() -> TestResult {
        // The last one there is a bit for, and the one before.
        let last = (WORDS as u64 * 64 - 1) << PAGE_BLOCK_ORDER;
        let before = last - (1 << PAGE_BLOCK_ORDER);
        let types = || [type_of(before), type_of(last)];
        let (kernel, others) = (MigrateType::Unmovable, MigrateType::Movable);
        if types() != [others; 2] {
            return TestResult::Skip("there is memory up to 4 TiB");
        }
        claimed(last, 7, kernel);
        let quarter = types();
        claimed(last + 256, 8, kernel);
        let half = types();
        claimed(before, 10, others);
        let back = types();
        claimed(before, 10, kernel);
        let both = types();
        claimed(before, 10, others);
        if quarter != [others; 2] || half != [others, kernel] {
            return TestResult::Fail("a page block does not go with half of it");
        }
        if back != [others; 2] || both != [kernel; 2] || types() != [others; 2] {
            return TestResult::Fail("two page blocks do not go with a block that has both");
        }
        if type_of(u64::MAX >> 12) != others {
            return TestResult::Fail("a page above the table has a type of its own");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/page_blocks", smoke_page_block_goes_with_half_of_it);
}
