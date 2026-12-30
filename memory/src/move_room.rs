// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source (v7.4): mm/compaction.c (`struct compact_control`).

//! The memory in which compaction keeps its lists.
//!
//! Compaction runs because an allocation just failed, and a page that it moves may have any
//! number of holders. Linux strings pages together through their own descriptors and walks the
//! holders where they are. Here they are written down first, each address space being locked for
//! itself. So every node has some memory for that from the beginning ([`ROOM`]), which one
//! mover uses at a time. Others, and a page that needs more, ask the heap, and the page stays
//! if that has nothing either.

use alloc::alloc::Global;
use core::alloc::{AllocError, Allocator, Layout};
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::address_space::LateUser;
use crate::frame::MAX_NUMA_NODES;

/// Bytes for each node: enough for a page that a thousand mappings have.
const ROOM: usize = 64 << 10;

#[derive(Debug)]
struct Space {
    /// Where its [`ROOM`] bytes are, 0 for nowhere.
    base: AtomicUsize,
    /// A [`Room`] has it.
    taken: AtomicBool,
    /// How many bytes from `base` on are given out.
    used: AtomicUsize,
}

static SPACES: [Space; MAX_NUMA_NODES] = [const {
    Space {
        base: AtomicUsize::new(0),
        taken: AtomicBool::new(false),
        used: AtomicUsize::new(0),
    }
}; MAX_NUMA_NODES];

/// Have the memory for every node that has some itself and has none for this yet, and what
/// keeps the address spaces from exiting meanwhile.
pub(crate) fn reserve() {
    LateUser::reserve();
    for (node, space) in SPACES.iter().enumerate() {
        if space.base.load(Ordering::Acquire) != 0
            || crate::frame::node_frame_bounds(node).is_none()
        {
            continue;
        }
        let Some(memory) = crate::vmalloc::valloc(ROOM) else {
            return;
        };
        let base = memory.as_ptr().expose_provenance();
        if (space.base)
            .compare_exchange(0, base, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            // SAFETY: from `valloc` above, with this size, and nobody has seen it.
            unsafe { crate::vmalloc::vfree(memory, ROOM) };
        }
    }
}

/// The memory of a node, while one mover has it.
#[derive(Debug)]
pub(crate) struct Room(&'static Space);

impl Room {
    /// That of `node`. `None` if it has none, or another mover has it.
    pub(crate) fn of(node: usize) -> Option<Self> {
        let space = SPACES.get(node)?;
        if space.base.load(Ordering::Acquire) == 0 || space.taken.swap(true, Ordering::Acquire) {
            return None;
        }
        space.used.store(0, Ordering::Relaxed);
        Some(Self(space))
    }

    fn base(&self) -> usize {
        self.0.base.load(Ordering::Relaxed)
    }

    /// Memory for `layout` behind what is given out already, if that much is left.
    fn take(&self, layout: Layout) -> Option<NonNull<[u8]>> {
        let start = |used: usize| {
            let at = self.base().checked_add(used)?;
            at.checked_next_multiple_of(layout.align())
        };
        let give = |used: usize| {
            let end = start(used)?.checked_add(layout.size())? - self.base();
            (end <= ROOM).then_some(end)
        };
        let used = (self.0.used)
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, give)
            .ok()?;
        let memory = NonNull::new(core::ptr::with_exposed_provenance_mut::<u8>(start(used)?))?;
        Some(NonNull::slice_from_raw_parts(memory, layout.size()))
    }

    /// Whether `memory` came from [`Self::take`].
    fn has(&self, memory: NonNull<u8>) -> bool {
        (memory.addr().get().wrapping_sub(self.base())) < ROOM
    }

    /// `memory`, which [`Self::take`] gave for `layout`, is not used any more. It can be given
    /// out again if it was the last to be, and otherwise with the whole.
    fn put(&self, memory: NonNull<u8>, layout: Layout) {
        let start = memory.addr().get() - self.base();
        let _ = self.0.used.compare_exchange(
            start + layout.size(),
            start,
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
    }
}

impl Drop for Room {
    fn drop(&mut self) {
        self.0.taken.store(false, Ordering::Release);
    }
}

/// Where a mover gets the memory for its lists: from a [`Room`] while that has some, or else
/// from the heap.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Lists<'a>(pub(crate) Option<&'a Room>);

// SAFETY: a block of the room is aligned, belongs to nobody else, since what is given out only
// grows until its last block comes back, and lasts as long as the room, which `'a` keeps from
// ending. Every copy of this finds a block there by its address. Any other is the heap's.
unsafe impl Allocator for Lists<'_> {
    fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
        match self.0.and_then(|room| room.take(layout)) {
            Some(memory) => Ok(memory),
            None => Global.allocate(layout),
        }
    }

    unsafe fn deallocate(&self, memory: NonNull<u8>, layout: Layout) {
        match self.0.filter(|room| room.has(memory)) {
            Some(room) => room.put(memory, layout),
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
        reserve();
        let node = crate::frame::local_node();
        let Some(room) = Room::of(node) else {
            return TestResult::Skip("the node has no room, or it is in use");
        };
        if Room::of(node).is_some() {
            return TestResult::Fail("two movers have the room of one node");
        }
        let lists = Lists(Some(&room));
        let inside = |memory: *const u64| (memory.addr()).wrapping_sub(room.base()) < ROOM;
        let mut words: Vec<u64, _> = Vec::new_in(lists);
        let mut bytes: Vec<u8, _> = Vec::new_in(lists);
        let mut more: Vec<u64, _> = Vec::new_in(lists);
        let mut large: Vec<u64, _> = Vec::new_in(lists);
        if words.try_reserve_exact(100).is_err()
            || bytes.try_reserve_exact(3).is_err()
            || more.try_reserve_exact(100).is_err()
            || large.try_reserve_exact(ROOM / 8).is_err()
        {
            return TestResult::Fail("no memory for a list");
        }
        words.resize(100, u64::MAX);
        bytes.resize(3, 7);
        more.resize(100, 5);
        large.push(9);
        if words.iter().any(|word| *word != u64::MAX) || bytes != [7; 3] {
            return TestResult::Fail("two lists have the same memory");
        }
        if !inside(words.as_ptr()) || !inside(more.as_ptr()) || inside(large.as_ptr()) {
            return TestResult::Fail("a list lies in the wrong memory");
        }
        // The last one makes room for the next.
        let last = more.as_ptr();
        drop(more);
        let mut next: Vec<u64, _> = Vec::new_in(lists);
        if next.try_reserve_exact(1).is_err() || next.as_ptr() != last {
            return TestResult::Fail("the memory of the last list is not used again");
        }
        drop((words, bytes, large, next));
        drop(room);
        if Room::of(node).is_none() {
            return TestResult::Fail("the room was not given back");
        }
        TestResult::Pass
    }
    kernel_test_in!("memory/migrate", smoke_move_room_gives_lists_their_memory);
}
