// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.4): mm/ksm.c (`ksm_get_folio`, `folio_set_stable_node`,
// `folio_migrate_ksm`).

//! The pages that KSM merged, and the node of the stable tree that each has.
//!
//! The tree has no reference to its pages, so that reclaim frees one, and a write or an exit
//! gives one back, without waiting for ksmd to come by. A node names the frame of its page,
//! and the word of the frame says that it holds a merged page ([`KSM`]). That mark goes when
//! the frame is freed, and nothing but [`add`] and [`migrate`] sets it, which also see to it
//! that no other node names the frame. So a node whose frame has the mark has its page, and
//! any other is stale ([`get`]).
//!
//! Reclaim and migration lock the page that they are at work on ([`try_lock`], Linux
//! `folio_trylock`). ksmd takes a reference to a page only while nobody has it locked, and
//! they look at the references once they have it locked, so one of the two gives way.
//!
//! The lock here is taken inside those of KSM's trees and of an address space, and waits for
//! none but those of the frame counts.

use core::sync::atomic::{AtomicBool, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::TcbChunks;

use crate::frame::{cow, free_frame, PhysFrame, PAGE_SIZE};
use crate::vmstat::KSM;
use crate::PhysAddr;

/// The number of a node.
pub(crate) type NodeId = u32;

/// The end of a chain.
const END: NodeId = NodeId::MAX;

#[derive(Copy, Clone, Debug)]
struct NodePage {
    /// `stable_node->kpfn`, as an address. 0: the page is known to be gone, or there is no
    /// such node.
    frame: u64,
    /// The next node in the row of the table, or the next unused number.
    next: NodeId,
    locked: bool,
    /// It was removed while somebody had it locked, who gives the number back.
    removed: bool,
}

/// The nodes by number, and by frame through a hash table of chains.
#[derive(Debug)]
struct Pages {
    nodes: TcbChunks<NodePage>,
    unused: NodeId,
    /// As many as nodes. Each new node brings one, and only the nodes of one other row are
    /// looked at again for that (linear hashing).
    rows: TcbChunks<NodeId>,
}

static PAGES: IrqSafeSpinLock<Pages> = IrqSafeSpinLock::new(Pages {
    nodes: TcbChunks::new(),
    unused: END,
    rows: TcbChunks::new(),
});

/// KSM has merged a page since boot. Lets who asks pass by without a look at the frame
/// where it never did.
static USED: AtomicBool = AtomicBool::new(false);

/// Whether KSM has merged a page since boot.
pub(crate) fn is_used() -> bool {
    USED.load(Ordering::Relaxed)
}

/// `folio_test_ksm`: whether KSM merged the page at `phys`. Such a page is never written to.
#[inline]
pub fn is_merged(phys: PhysAddr) -> bool {
    is_used() && cow::frame_memcg_word(phys) & KSM != 0
}

impl Pages {
    fn row(&self, frame: u64) -> usize {
        let hash = (frame / PAGE_SIZE).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let rows = self.rows.len().next_power_of_two();
        let row = (hash >> 32) as usize & (rows - 1);
        if row < self.rows.len() {
            row
        } else {
            row - rows / 2
        }
    }

    fn find(&self, frame: u64) -> Option<NodeId> {
        if self.rows.is_empty() || frame == 0 {
            return None;
        }
        let mut at = self.rows[self.row(frame)];
        while at != END {
            let node = self.nodes[at as usize];
            if node.frame == frame {
                return Some(at);
            }
            at = node.next;
        }
        None
    }

    fn link(&mut self, id: NodeId, frame: u64) {
        let row = self.row(frame);
        let next = core::mem::replace(&mut self.rows[row], id);
        let node = &mut self.nodes[id as usize];
        node.frame = frame;
        node.next = next;
    }

    /// Take the node out of its row. It has no frame then.
    fn unlink(&mut self, id: NodeId) {
        let NodePage { frame, next, .. } = self.nodes[id as usize];
        if frame == 0 {
            return;
        }
        let row = self.row(frame);
        if self.rows[row] == id {
            self.rows[row] = next;
        } else {
            let mut at = self.rows[row];
            while self.nodes[at as usize].next != id {
                at = self.nodes[at as usize].next;
            }
            self.nodes[at as usize].next = next;
        }
        self.nodes[id as usize].frame = 0;
    }

    /// Have memory for one node more. `false` if there is none.
    fn make_room(&mut self) -> bool {
        self.unused != END
            || self.nodes.try_reserve_one().is_ok() && self.rows.try_reserve_one().is_ok()
    }

    /// One row more, for which [`Self::make_room`] has made room. Some of the nodes of the
    /// row that had its share belong there from now on.
    fn add_row(&mut self) {
        let new = self.rows.len();
        self.rows.push(END);
        if new == 0 {
            return;
        }
        let old = new - (new + 1).next_power_of_two() / 2;
        let mut at = core::mem::replace(&mut self.rows[old], END);
        while at != END {
            let NodePage { frame, next, .. } = self.nodes[at as usize];
            self.link(at, frame);
            at = next;
        }
    }

    /// The number of a new node, which has no frame yet.
    fn new_id(&mut self) -> NodeId {
        if self.unused != END {
            let id = self.unused;
            self.unused = self.nodes[id as usize].next;
            return id;
        }
        let id = self.nodes.len() as NodeId;
        self.nodes.push(NodePage {
            frame: 0,
            next: END,
            locked: false,
            removed: false,
        });
        self.add_row();
        id
    }

    /// The number of a node without a frame is there to be used again.
    fn give_back(&mut self, id: NodeId) {
        let unused = core::mem::replace(&mut self.unused, id);
        self.nodes[id as usize].next = unused;
    }

    /// Whether the node still has its page. That one always has a count, as every page that was
    /// shared once.
    fn has_page(&self, id: NodeId) -> bool {
        self.nodes.get(id as usize).is_some_and(|node| {
            node.frame != 0 && {
                let phys = PhysAddr::new(node.frame);
                cow::frame_memcg_word(phys) & KSM != 0 && cow::count(phys) != 0
            }
        })
    }
}

/// Have memory for one node more, which the next [`add`] takes: `false` if there is none, and
/// then nothing is to be merged. Only ksmd adds nodes.
pub(crate) fn make_room() -> bool {
    PAGES.lock().make_room()
}

/// Mark the page at `phys` as one that KSM merged, and return its new node. The caller has a
/// reference to the page, and has made it read-only for all who have it mapped. `Err`: this
/// node had an earlier page in the frame, and has to be removed first.
pub(crate) fn add(phys: PhysAddr) -> Result<NodeId, NodeId> {
    let mut pages = PAGES.lock();
    if let Some(stale) = pages.find(phys.raw()) {
        return Err(stale);
    }
    let id = pages.new_id();
    pages.link(id, phys.raw());
    USED.store(true, Ordering::Relaxed);
    cow::change_frame_word(phys, |word| (word != 0).then_some(word | KSM));
    Ok(id)
}

/// The node `id` is no more. If its page is still there it stays a merged one, which nobody
/// writes to, but it has no node (`folio_set_stable_node` with `NULL`).
pub(crate) fn remove(id: NodeId) {
    let mut pages = PAGES.lock();
    pages.unlink(id);
    if pages.nodes[id as usize].locked {
        pages.nodes[id as usize].removed = true;
    } else {
        pages.give_back(id);
    }
}

/// What [`get`] found.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Got {
    /// The page, with a reference for the caller.
    Page(PhysAddr),
    /// Somebody has it locked.
    Busy,
    /// It was freed.
    Gone,
}

/// The page of the node `id` (`ksm_get_folio` with `KSM_GET_FOLIO_TRYLOCK`).
pub(crate) fn get(id: NodeId) -> Got {
    let phys = {
        let pages = PAGES.lock();
        let Some(&node) = pages.nodes.get(id as usize) else {
            return Got::Gone;
        };
        if node.locked {
            return Got::Busy;
        }
        if !pages.has_page(id) {
            return Got::Gone;
        }
        let phys = PhysAddr::new(node.frame);
        if !cow::inc_ref_if_counted(phys) {
            return Got::Gone;
        }
        phys
    };
    if is_merged(phys) {
        return Got::Page(phys);
    }
    // It went before the reference was there. The frame is somebody else's.
    free_frame(PhysFrame::new(phys));
    Got::Gone
}

/// Whether the page of the node `id` was freed.
pub(crate) fn is_gone(id: NodeId) -> bool {
    let pages = PAGES.lock();
    !(pages.has_page(id) || pages.nodes.get(id as usize).is_some_and(|node| node.locked))
}

/// The node of the merged page at `phys` (`folio_stable_node`).
pub(crate) fn node_of(phys: PhysAddr) -> Option<NodeId> {
    if !is_merged(phys) {
        return None;
    }
    PAGES.lock().find(phys.raw())
}

/// A page that ksmd leaves alone until this is dropped.
#[derive(Debug)]
#[must_use = "the page is unlocked when this is dropped"]
pub(crate) struct PageLock(Option<NodeId>);

/// Lock the page at `phys`, if KSM merged it. `None`: somebody else has it locked. The
/// caller then looks how many references there are.
pub(crate) fn try_lock(phys: PhysAddr) -> Option<PageLock> {
    if !is_merged(phys) {
        return Some(PageLock(None));
    }
    let mut pages = PAGES.lock();
    let Some(id) = pages.find(phys.raw()) else {
        return Some(PageLock(None));
    };
    let node = &mut pages.nodes[id as usize];
    if core::mem::replace(&mut node.locked, true) {
        return None;
    }
    Some(PageLock(Some(id)))
}

impl Drop for PageLock {
    fn drop(&mut self) {
        if let Some(id) = self.0 {
            let mut pages = PAGES.lock();
            let node = &mut pages.nodes[id as usize];
            node.locked = false;
            if core::mem::take(&mut node.removed) {
                pages.give_back(id);
            }
        }
    }
}

/// The merged page at `old` is at `new` from now on (`folio_migrate_ksm`): its node follows
/// it, and so does the word of its frame, which this returns. The caller has it locked.
pub(crate) fn migrate(old: PhysAddr, new: PhysAddr) -> u32 {
    let mut pages = PAGES.lock();
    // What an earlier page of the new frame has left behind.
    if let Some(stale) = pages.find(new.raw()) {
        pages.unlink(stale);
    }
    if let Some(id) = pages.find(old.raw()) {
        pages.unlink(id);
        pages.link(id, new.raw());
    }
    // A new frame with one owner has no count, as a free one. Here that would say that the
    // page is gone ([`Pages::has_page`]), so its owner is counted from now on.
    cow::inc_ref(new);
    cow::dec_ref(new);
    cow::transfer_frame_memcg(old, new)
}

#[cfg(feature = "kernel-test")]
mod tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;

    /// Each node is found by its frame while the table gets one row after the other, and no
    /// longer once it was taken out. Its number is used again.
    fn smoke_ksm_pages_find_each_node() -> TestResult {
        const NODES: NodeId = 100;
        let mut pages = Pages {
            nodes: TcbChunks::new(),
            unused: END,
            rows: TcbChunks::new(),
        };
        // Some lie close together, and the last ones far up.
        let frame = |id: NodeId| (u64::from(id).pow(3) + 1) * PAGE_SIZE;
        for id in 0..NODES {
            if !pages.make_room() {
                return TestResult::Skip("no memory for the table");
            }
            if pages.find(frame(id)).is_some() || pages.new_id() != id {
                return TestResult::Fail("a node is there before it came");
            }
            pages.link(id, frame(id));
            if (0..=id).any(|id| pages.find(frame(id)) != Some(id)) {
                return TestResult::Fail("a node is not under its frame");
            }
        }
        if pages.rows.len() != NODES as usize {
            return TestResult::Fail("there are not as many rows as nodes");
        }
        for id in (0..NODES).step_by(3) {
            pages.unlink(id);
            pages.give_back(id);
        }
        let left = |id: NodeId| (id % 3 != 0).then_some(id);
        if (0..NODES).any(|id| pages.find(frame(id)) != left(id)) {
            return TestResult::Fail("not just the nodes that were taken out are gone");
        }
        if pages.new_id() % 3 != 0 || pages.nodes.len() != NODES as usize {
            return TestResult::Fail("the number of a node that is gone is not used again");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/ksm", smoke_ksm_pages_find_each_node);
}
