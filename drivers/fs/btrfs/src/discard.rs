// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md. Pacing and piece size follow
// fs/btrfs/discard.c and discard.h (v7.1-rc5, ecd997b0189a).

//! Freed space on its way to a TRIM.
//!
//! A durable commit hands the ranges it freed to this queue instead of to the
//! allocator. A range is withheld from allocation from that moment until its
//! TRIM has completed, or until the queue gives it up untrimmed: a TRIM that
//! reached the device after the range was written again would erase the new
//! data. The queue is what withholds it ([`DiscardQueue::withheld`]); there is
//! no second record that could disagree.
//!
//! Linux keeps untrimmed free space allocatable and only takes a range out of
//! the free-space cache while its TRIM runs, so it can wait two minutes before
//! trimming and reuse what is needed meanwhile. Here the wait costs free
//! space, so a pass starts every second, and an allocation that runs out of
//! space takes the waiting ranges back ([`DiscardQueue::release_waiting`]).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// Largest range one TRIM covers (`BTRFS_ASYNC_DISCARD_DEFAULT_MAX_SIZE`).
pub(crate) const MAX_PIECE_BYTES: u64 = 64 << 20;

/// Time the worker waits between two TRIMs: Linux `btrfs_discard_calc_delay`,
/// `MSEC_PER_SEC / BTRFS_DISCARD_MAX_IOPS` (1000) and at least
/// `BTRFS_DISCARD_MIN_DELAY_MSEC`. A device serves reads and writes slowly
/// beside a stream of back-to-back TRIMs.
pub(crate) const PIECE_DELAY_NS: u64 = 1_000_000;

/// The ranges of one filesystem waiting for a TRIM or having one at the
/// device. Ranges are logical addresses and never overlap.
#[derive(Debug, Default)]
pub(crate) struct DiscardQueue {
    /// `start` → (`len`, the last reader epoch that can still reference the
    /// range). Neighbours are merged, so freeing a large file extent by
    /// extent does not cost a TRIM per extent.
    waiting: BTreeMap<u64, (u64, u64)>,
    /// `(start, len)` of the TRIMs issued and not complete.
    in_flight: Vec<(u64, u64)>,
}

impl DiscardQueue {
    /// Queue `[start, start + len)`, freed by a commit and readable until
    /// every reader of `epoch` or earlier is done. A merged range waits for
    /// the latest of its parts' readers.
    pub(crate) fn insert(&mut self, start: u64, len: u64, epoch: u64) {
        if len == 0 {
            return;
        }
        let (mut from, mut to, mut last) = (start, start.saturating_add(len), epoch);
        if let Some((&before, &(blen, bepoch))) = self.waiting.range(..from).next_back() {
            if before.saturating_add(blen) >= from {
                self.waiting.remove(&before);
                from = before;
                to = to.max(before.saturating_add(blen));
                last = last.max(bepoch);
            }
        }
        while let Some((&after, &(alen, aepoch))) = self.waiting.range(from..=to).next() {
            self.waiting.remove(&after);
            to = to.max(after.saturating_add(alen));
            last = last.max(aepoch);
        }
        self.waiting.insert(from, (to - from, last));
    }

    /// Take the first range at or after `from` whose readers are done
    /// (`clear(epoch)`), at most up to the next [`MAX_PIECE_BYTES`] boundary,
    /// and account it as at the device until [`Self::complete`].
    ///
    /// A pass that starts each call where the last piece ended visits every
    /// waiting range once, and ends however fast commits add more.
    pub(crate) fn take(&mut self, from: u64, clear: impl Fn(u64) -> bool) -> Option<(u64, u64)> {
        let (start, len, epoch) = self
            .waiting
            .range(from..)
            .map(|(&start, &(len, epoch))| (start, len, epoch))
            .find(|&(_, _, epoch)| clear(epoch))?;
        self.waiting.remove(&start);
        let end = start.saturating_add(len);
        // Cut at a boundary of the address space, not at a length: every
        // piece but the ends is then aligned far beyond any discard
        // granularity, and no granule is lost at a cut.
        let boundary = (start / MAX_PIECE_BYTES + 1).saturating_mul(MAX_PIECE_BYTES);
        let cut = end.min(boundary);
        if cut < end {
            self.waiting.insert(cut, (end - cut, epoch));
        }
        self.in_flight.push((start, cut - start));
        Some((start, cut - start))
    }

    /// The TRIM of the piece [`Self::take`] returned is over, done or failed:
    /// the range may be allocated.
    pub(crate) fn complete(&mut self, start: u64) {
        self.in_flight.retain(|&(s, _)| s != start);
    }

    /// Give up the TRIMs not issued yet and let their ranges be allocated. A
    /// TRIM is advice: without it the device keeps old blocks, nothing more.
    /// The ones at the device stay withheld until they complete.
    pub(crate) fn release_waiting(&mut self) {
        self.waiting.clear();
    }

    /// Every range the allocator must not hand out, waiting or in flight.
    pub(crate) fn withheld(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.waiting
            .iter()
            .map(|(&start, &(len, _))| (start, len))
            .chain(self.in_flight.iter().copied())
    }
}
