// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): mm/vmscan.c (`reclaim_throttle`, `__acct_reclaim_writeback`,
// `skip_throttle_noprogress`, `clear_pgdat_congested`).

//! Waits of reclaim that got ahead of what it waits for: of the pages that others have off
//! the lists, or of the disks that dirty pages are written to.
//!
//! A pass that would only meet the same pages again sleeps for a moment on the node in
//! question, until those who can change that have, or its time is over. Whoever ends a wait
//! may hold any lock, so it only counts, and the one that waits looks once in a millisecond.
//! A pass of a caller that may hold a lock does not wait, and neither does a thread of the
//! kernel other than kswapd, as others may wait for it.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::frame::MAX_NUMA_NODES;
use crate::lru::CLUSTER;
use crate::vmstat::{count_node_event, node_pages, NodeItem, VmEvent};

/// `enum vmscan_throttle_state`: what a pass waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub(crate) enum Reason {
    /// Others have too many pages off the lists.
    Isolated,
    /// The pages that are to go next are still being written.
    Writeback,
    /// All dirty pages that it met are being written.
    Congested,
    /// It freed nothing, however hard it looked.
    NoProgress,
}

const REASONS: usize = Reason::NoProgress as usize + 1;

impl Reason {
    /// How long a wait takes at most, in milliseconds: `HZ/50`, `HZ/10`, and a tick.
    const fn longest_ms(self) -> u64 {
        match self {
            Self::Isolated => 20,
            Self::Writeback => 100,
            Self::Congested | Self::NoProgress => 1,
        }
    }
}

/// What the passes over a node know of each other (`reclaim_wait` of `struct pglist_data`).
struct OfNode {
    /// How many wait for each reason, and how often such waits were ended.
    waiting: [AtomicU32; REASONS],
    ended: [AtomicU32; REASONS],
    /// `nr_reclaim_start`: what `written` was when the first one began to wait for writes.
    written_before: AtomicU64,
    /// `NR_THROTTLED_WRITTEN`: pages written while somebody waited for that.
    written: AtomicU64,
    /// `PGDAT_WRITEBACK`: kswapd met only pages that are being written.
    only_writeback: AtomicBool,
    /// `LRUVEC_NODE_CONGESTED`: kswapd met no dirty page that is not being written already.
    congested: AtomicBool,
}

static NODES: [OfNode; MAX_NUMA_NODES] = [const {
    OfNode {
        waiting: [const { AtomicU32::new(0) }; REASONS],
        ended: [const { AtomicU32::new(0) }; REASONS],
        written_before: AtomicU64::new(0),
        written: AtomicU64::new(0),
        only_writeback: AtomicBool::new(false),
        congested: AtomicBool::new(false),
    }
}; MAX_NUMA_NODES];

/// Somebody waits on `node`, until this is dropped.
struct Wait {
    node: &'static OfNode,
    reason: Reason,
    ended_before: u32,
}

impl Wait {
    fn begin(node: usize, reason: Reason) -> Self {
        let node = &NODES[node];
        let first = node.waiting[reason as usize].fetch_add(1, Ordering::SeqCst) == 0;
        if first && reason == Reason::Writeback {
            let written = node.written.load(Ordering::Relaxed);
            node.written_before.store(written, Ordering::Relaxed);
        }
        Self {
            node,
            reason,
            ended_before: node.ended[reason as usize].load(Ordering::SeqCst),
        }
    }

    fn is_over(&self) -> bool {
        self.node.ended[self.reason as usize].load(Ordering::SeqCst) != self.ended_before
    }
}

impl Drop for Wait {
    fn drop(&mut self) {
        self.node.waiting[self.reason as usize].fetch_sub(1, Ordering::SeqCst);
    }
}

/// `reclaim_throttle`: sleep for `reason` on `node`. Returns at once if the caller has no stack
/// of its own to sleep on. Call it with no lock held.
#[inline(never)]
pub(crate) fn wait(node: usize, reason: Reason) {
    if matches!(reason, Reason::Congested | Reason::NoProgress) && !is_worth_it(node) {
        return;
    }
    let wait = Wait::begin(node, reason);
    let now = crate::slowpath::now;
    let until = now().saturating_add(reason.longest_ms() * 1_000_000);
    for _ in 0..reason.longest_ms() {
        // It takes a millisecond, or a little more.
        if wait.is_over() || !crate::address_space::swap_pause(u32::MAX) || now() >= until {
            break;
        }
    }
}

/// `!skip_throttle_noprogress`: most of what a pass could take of `node` waits for a disk.
/// Otherwise it goes on with the rest. Where kswapd gave up nobody waits: it is likely that
/// memory is about to run out.
fn is_worth_it(node: usize) -> bool {
    if crate::reclaim::kswapd_is_hopeless(node) {
        return false;
    }
    let ctx = crate::reclaim::ReclaimCtx::for_node(node, 0);
    let reclaimable = crate::vmscan::reclaimable_pages(&ctx) as u64;
    2 * node_pages(Some(node), NodeItem::WritePending) > reclaimable
}

/// The waits for `reason` on `node` are over (`wake_up` of `reclaim_wait`). For any context.
pub(crate) fn end(node: usize, reason: Reason) {
    let node = &NODES[node];
    if node.waiting[reason as usize].load(Ordering::Relaxed) != 0 {
        node.ended[reason as usize].fetch_add(1, Ordering::SeqCst);
    }
}

/// `acct_reclaim_writeback`: `pages` pages of a file on `node` are written. Those who wait for
/// that go on once there is a cluster for each of them. For any context.
pub(crate) fn written(node: usize, pages: u64) {
    let of_node = &NODES[node];
    let waiting = of_node.waiting[Reason::Writeback as usize].load(Ordering::Relaxed);
    if waiting == 0 {
        return;
    }
    count_node_event(node, VmEvent::ThrottledWritten, pages);
    let written = of_node.written.fetch_add(pages, Ordering::Relaxed) + pages;
    let since = written.wrapping_sub(of_node.written_before.load(Ordering::Relaxed));
    if since > CLUSTER as u64 * u64::from(waiting) {
        end(node, Reason::Writeback);
    }
}

/// kswapd found only pages on `node` that are being written.
pub(crate) fn set_only_writeback(node: usize) {
    NODES[node].only_writeback.store(true, Ordering::Relaxed);
}

pub(crate) fn is_only_writeback(node: usize) -> bool {
    NODES[node].only_writeback.load(Ordering::Relaxed)
}

/// kswapd found no dirty page on `node` that is not being written already.
pub(crate) fn set_congested(node: usize) {
    NODES[node].congested.store(true, Ordering::Relaxed);
}

/// Whether that still holds. It does not once enough is free there.
pub(crate) fn is_congested(node: usize) -> bool {
    NODES[node].congested.load(Ordering::Relaxed) && !settle(node)
}

/// `clear_pgdat_congested`, if as much is free on `node` as there should be. Returns whether
/// it is.
pub(crate) fn settle(node: usize) -> bool {
    let settled = crate::reclaim::node_above_high(node);
    if settled {
        NODES[node].only_writeback.store(false, Ordering::Relaxed);
        NODES[node].congested.store(false, Ordering::Relaxed);
    }
    settled
}

#[cfg(feature = "kernel-test")]
mod tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;
    use crate::vmstat::events;

    /// A node that no page is on, in a test.
    const NODE: usize = MAX_NUMA_NODES - 1;

    /// A pass that waits for pages to be written goes on when a cluster of them is, for each
    /// one that waits, and one that waits for something else does not. What is written while
    /// nobody waits does not count.
    fn smoke_reclaim_throttle_ends_by_what_it_waits_for() -> TestResult {
        let counted = events(VmEvent::ThrottledWritten);
        written(NODE, 1000);
        let first = Wait::begin(NODE, Reason::Writeback);
        let second = Wait::begin(NODE, Reason::Writeback);
        let other = Wait::begin(NODE, Reason::Isolated);
        written(NODE, 2 * CLUSTER as u64);
        if first.is_over() || second.is_over() {
            return TestResult::Fail("a wait is over before enough is written");
        }
        written(NODE, 1);
        if !first.is_over() || !second.is_over() || other.is_over() {
            return TestResult::Fail("not just those go on that wait for pages to be written");
        }
        if events(VmEvent::ThrottledWritten) != counted + 2 * CLUSTER as u64 + 1 {
            return TestResult::Fail("nr_throttled_written counts something else");
        }
        end(NODE, Reason::Isolated);
        if !other.is_over() {
            return TestResult::Fail("a wait does not end");
        }
        drop((first, second, other));
        let later = Wait::begin(NODE, Reason::Writeback);
        written(NODE, CLUSTER as u64);
        if later.is_over() {
            return TestResult::Fail("what was written before a wait counts for it");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "memory/vmscan",
        smoke_reclaim_throttle_ends_by_what_it_waits_for
    );
}
