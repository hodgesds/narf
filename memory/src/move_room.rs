// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source (v7.4): mm/compaction.c (`struct compact_control`).

//! The memory in which compaction keeps its lists.
//!
//! Compaction runs because an allocation just failed, and a page that it moves may have any
//! number of holders. Linux strings pages together through their own descriptors and walks the
//! holders where they are. Here they are written down first, each address space being locked for
//! itself. So every node has some memory for that from the beginning ([`ROOM`]), and gets more
//! with the number of programs that forked from one another ([`reserve`]), since so many can
//! have one page. One mover uses it at a time. Others, and a page that has more holders, as KSM
//! can make it, ask the heap, and the page stays if that has nothing either.

use alloc::alloc::Global;
use core::alloc::{AllocError, Allocator, Layout};
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::address_space::{move_shared, LateUser};
use crate::frame::MAX_NUMA_NODES;

/// Bytes of the first block of each node: enough for a page that a thousand mappings have.
const ROOM: usize = 64 << 10;

/// The blocks that a node can have, each twice as large as the one before. The last is enough
/// for two million.
const BLOCKS: usize = 12;

/// Holders that there is memory for beside those that were asked for: for one that comes
/// meanwhile, and for the places of the page.
const MORE: usize = 64;

/// How many bytes block `index` of a node has.
const fn bytes_of(index: usize) -> usize {
    ROOM << index
}

#[derive(Debug)]
struct Block {
    /// Where its bytes are, 0 for nowhere. Once it has some they stay.
    base: AtomicUsize,
    /// How many of them are given out, from `base` on.
    used: AtomicUsize,
}

#[derive(Debug)]
struct Space {
    blocks: [Block; BLOCKS],
    /// A [`Room`] has it.
    taken: AtomicBool,
    /// How many lists have memory here.
    lists: AtomicUsize,
}

static SPACES: [Space; MAX_NUMA_NODES] = [const {
    Space {
        blocks: [const {
            Block {
                base: AtomicUsize::new(0),
                used: AtomicUsize::new(0),
            }
        }; BLOCKS],
        taken: AtomicBool::new(false),
        lists: AtomicUsize::new(0),
    }
}; MAX_NUMA_NODES];

/// The number of the largest block that every node has, and one more.
static READY: AtomicUsize = AtomicUsize::new(0);

/// A node got memory, and with it the next [`reserve`] has something to do.
pub(crate) fn node_added() {
    READY.store(0, Ordering::Relaxed);
}

/// Have the memory, for every node that has some itself, to move a page that `holders` address
/// spaces have, and what keeps those from exiting meanwhile. What there is stays, however few
/// there are later.
///
/// The caller may sleep. If there is no memory now, the next one tries again.
pub(crate) fn reserve(holders: usize) {
    LateUser::reserve(holders);
    let bytes = (holders.saturating_add(MORE)).saturating_mul(move_shared::BYTES_PER_HOLDER);
    let index = (0..BLOCKS)
        .find(|&index| bytes_of(index) >= bytes)
        .unwrap_or(BLOCKS - 1);
    if READY.load(Ordering::Relaxed) > index {
        return;
    }
    for (node, space) in SPACES.iter().enumerate() {
        let base = &space.blocks[index].base;
        if base.load(Ordering::Acquire) != 0 || crate::frame::node_frame_bounds(node).is_none() {
            continue;
        }
        let Some(memory) = crate::vmalloc::valloc(bytes_of(index)) else {
            return;
        };
        let at = memory.as_ptr().expose_provenance();
        if base
            .compare_exchange(0, at, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            // SAFETY: from `valloc` above, with this size, and nobody has seen it.
            unsafe { crate::vmalloc::vfree(memory, bytes_of(index)) };
        }
    }
    READY.fetch_max(index + 1, Ordering::Relaxed);
}

/// The memory of a node, while one mover has it.
#[derive(Debug)]
pub(crate) struct Room(&'static Space);

impl Block {
    /// Memory for `layout` behind what is given out already, if that much of the `bytes` that
    /// this has is left.
    fn take(&self, bytes: usize, layout: Layout) -> Option<NonNull<[u8]>> {
        let base = self.base.load(Ordering::Acquire);
        if base == 0 {
            return None;
        }
        let start = |used: usize| {
            let at = base.checked_add(used)?;
            at.checked_next_multiple_of(layout.align())
        };
        let give = |used: usize| {
            let end = start(used)?.checked_add(layout.size())? - base;
            (end <= bytes).then_some(end)
        };
        let used = (self.used)
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, give)
            .ok()?;
        let memory = NonNull::new(core::ptr::with_exposed_provenance_mut::<u8>(start(used)?))?;
        Some(NonNull::slice_from_raw_parts(memory, layout.size()))
    }
}

impl Room {
    /// That of `node`. `None` if it has none, or another mover has it.
    pub(crate) fn of(node: usize) -> Option<Self> {
        let space = SPACES.get(node)?;
        let has = |block: &Block| block.base.load(Ordering::Acquire) != 0;
        if !space.blocks.iter().any(has) || space.taken.swap(true, Ordering::Acquire) {
            return None;
        }
        Some(Self(space))
    }

    /// Memory for `layout`, from the smallest block that has so much left.
    fn take(&self, layout: Layout) -> Option<NonNull<[u8]>> {
        let mut blocks = self.0.blocks.iter().enumerate();
        let memory = blocks.find_map(|(index, block)| block.take(bytes_of(index), layout))?;
        self.0.lists.fetch_add(1, Ordering::Relaxed);
        Some(memory)
    }

    /// The block that `memory` came from in [`Self::take`].
    fn block_of(&self, memory: NonNull<u8>) -> Option<&Block> {
        let at = memory.addr().get();
        let mut blocks = self.0.blocks.iter().enumerate();
        let (_, block) = blocks.find(|(index, block)| {
            let base = block.base.load(Ordering::Acquire);
            base != 0 && at.wrapping_sub(base) < bytes_of(*index)
        })?;
        Some(block)
    }

    /// `memory`, which [`Self::take`] gave for `layout` out of `block`, is not used any more. It
    /// can be given out again at once if it was the last to be, and otherwise when no list has
    /// any.
    fn put(&self, block: &Block, memory: NonNull<u8>, layout: Layout) {
        let start = memory.addr().get() - block.base.load(Ordering::Relaxed);
        let _ = block.used.compare_exchange(
            start + layout.size(),
            start,
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
        if self.0.lists.fetch_sub(1, Ordering::Relaxed) == 1 {
            for block in &self.0.blocks {
                block.used.store(0, Ordering::Relaxed);
            }
        }
    }
}

impl Drop for Room {
    fn drop(&mut self) {
        debug_assert_eq!(self.0.lists.load(Ordering::Relaxed), 0);
        self.0.taken.store(false, Ordering::Release);
    }
}

/// Where a mover gets the memory for its lists: from a [`Room`] while that has some, or else
/// from the heap.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Lists<'a>(pub(crate) Option<&'a Room>);

// SAFETY: memory of the room is aligned, belongs to nobody else, since what is given out of a
// block only grows until its last piece or all of them come back, and lasts for ever. The mover
// that has the room, which `'a` keeps from ending, is the only one to ask it. Every copy of this
// finds the block of a piece by its address. Any other memory is the heap's.
unsafe impl Allocator for Lists<'_> {
    fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
        match self.0.and_then(|room| room.take(layout)) {
            Some(memory) => Ok(memory),
            None => Global.allocate(layout),
        }
    }

    unsafe fn deallocate(&self, memory: NonNull<u8>, layout: Layout) {
        let ours = (self.0).and_then(|room| Some((room, room.block_of(memory)?)));
        match ours {
            Some((room, block)) => room.put(block, memory, layout),
            // SAFETY: the caller's contract; the heap gave it.
            None => unsafe { Global.deallocate(memory, layout) },
        }
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use alloc::vec::Vec;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The lists of a mover lie in the room of its node, apart from each other, and in the heap
    /// if there is no space left.
    fn smoke_move_room_gives_lists_their_memory() -> TestResult {
        reserve(0);
        let node = crate::frame::local_node();
        let Some(room) = Room::of(node) else {
            return TestResult::Skip("the node has no room, or it is in use");
        };
        if Room::of(node).is_some() {
            return TestResult::Fail("two movers have the room of one node");
        }
        let lists = Lists(Some(&room));
        let inside = |memory: *const u64| {
            NonNull::new(memory.cast_mut()).is_some_and(|at| room.block_of(at.cast()).is_some())
        };
        let mut words: Vec<u64, _> = Vec::new_in(lists);
        let mut bytes: Vec<u8, _> = Vec::new_in(lists);
        let mut more: Vec<u64, _> = Vec::new_in(lists);
        let mut large: Vec<u64, _> = Vec::new_in(lists);
        if words.try_reserve_exact(100).is_err()
            || bytes.try_reserve_exact(3).is_err()
            || more.try_reserve_exact(100).is_err()
        {
            return TestResult::Fail("no memory for a list");
        }
        words.resize(100, u64::MAX);
        bytes.resize(3, 7);
        more.resize(100, 5);
        if words.iter().any(|word| *word != u64::MAX) || bytes != [7; 3] {
            return TestResult::Fail("two lists have the same memory");
        }
        // More than any block has left.
        let blocks = room.0.blocks.iter().enumerate();
        let largest = blocks
            .filter(|(_, block)| block.base.load(Ordering::Relaxed) != 0)
            .map(|(index, _)| bytes_of(index))
            .max();
        if large
            .try_reserve_exact(largest.unwrap_or(ROOM) / 8 + 1)
            .is_err()
        {
            return TestResult::Fail("no memory for a large list");
        }
        large.push(9);
        if !inside(words.as_ptr()) || !inside(more.as_ptr()) || inside(large.as_ptr()) {
            return TestResult::Fail("a list lies in the wrong memory");
        }
        // The last one makes room for the next.
        let (first, last) = (words.as_ptr(), more.as_ptr());
        drop(more);
        let mut next: Vec<u64, _> = Vec::new_in(lists);
        if next.try_reserve_exact(1).is_err() || next.as_ptr() != last {
            return TestResult::Fail("the memory of the last list is not used again");
        }
        // Also those that do not go in that order, once all are gone.
        drop(words);
        drop((bytes, large, next));
        let mut again: Vec<u64, _> = Vec::new_in(lists);
        if again.try_reserve_exact(1).is_err() || again.as_ptr() != first {
            return TestResult::Fail("the room is not empty once nobody has a list there");
        }
        drop(again);
        drop(room);
        if Room::of(node).is_none() {
            return TestResult::Fail("the room was not given back");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/migrate", smoke_move_room_gives_lists_their_memory);
}
