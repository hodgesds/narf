// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-frame central free lists. All accesses require the owning class lock.
//!
//! The permanent PFN descriptor supplies the record: no allocator recursion,
//! address tree, or per-object header is needed. A frame with every object on
//! its central chain is on `empty`; other nonempty chains are on `partial`.

use core::num::NonZeroU64;
use core::ptr::NonNull;

use super::{
    block_entry, canary_check_free, class_size, read_next, reconstruct_entry, write_next,
    FreeBlock, PAGE_SIZE_USIZE,
};

/// Fits in the existing 48 bytes of permanent frame-descriptor padding.
/// Zero is an untracked frame, including slabs grown before publication of
/// that descriptor array. Such frames retain the legacy bounded FIFO path.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FrameState {
    /// Head of this frame's central chain as an integer entry, never
    /// a pointer; validated against this frame + class before the
    /// one guarded reconstruction.
    head: Option<NonZeroU64>,
    prev: usize,
    next: usize,
    count: usize,
    class: usize,
    list: usize,
}

const _: () = assert!(core::mem::size_of::<FrameState>() == 48);

impl FrameState {
    const fn empty() -> Self {
        Self {
            head: None,
            prev: 0,
            next: 0,
            count: 0,
            class: 0,
            list: 0,
        }
    }
}

const PARTIAL: usize = 1;
const EMPTY: usize = 2;
/// Corrupt chain: frame removed from both lists, never detached to
/// the buddy, later pushes leak.  Fail-closed quarantine.
const QUARANTINED: usize = 3;

fn frame_of(node: NonNull<FreeBlock>) -> usize {
    node.as_ptr() as usize & !(PAGE_SIZE_USIZE - 1)
}

/// The physical address of `frame`, a page of a slab as its list names it. `None` for
/// an address that names no slab page.
pub(super) fn physical_of(frame: usize) -> Option<crate::PhysAddr> {
    // A domain slab page is named by its keyed window VA, not the
    // direct map: recover its frame through the window mapping. Any
    // other non-direct-map pointer (module-heap quarantine block,
    // vmalloc) has no slab record — answering `None` here is what
    // keeps free routing from deriving a frame it does not own.
    if super::domain::in_slab_window(frame) {
        return super::domain::window_phys(frame);
    }
    #[cfg(target_arch = "x86_64")]
    {
        let base = crate::addr::direct_map_base();
        if base != 0 && (frame as u64) < base {
            return None;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if (frame as u64) & crate::KERNEL_PHYS_OFFSET != crate::KERNEL_PHYS_OFFSET {
            return None;
        }
    }
    Some(crate::PhysAddr::from_kernel_ptr(frame as *const u8))
}

fn state(frame: usize) -> Option<*mut FrameState> {
    crate::frame::cow::slab_frame_state(physical_of(frame)?).map(|cell| cell.get())
}

/// Whether `frame` lies on `node`; any node will do for `None`. Its class lock is held, so
/// this waits for no other: a frame whose node cannot be told now is on no node.
pub(super) fn is_on(frame: usize, node: Option<usize>) -> bool {
    node.is_none_or(|node| {
        physical_of(frame).and_then(|at| crate::frame::try_node_for_phys(at.raw())) == Some(node)
    })
}

fn required_state(frame: usize) -> *mut FrameState {
    state(frame).expect("tracked slab frame has permanent metadata")
}

fn valid_node(frame: usize, node: NonNull<FreeBlock>, class: usize) -> bool {
    valid_addr(frame, node.as_ptr() as u64, class)
}

/// Is integer entry `addr` a block of `class` inside `frame`?
/// Checked before any reconstruction/dereference of a stored link.
fn valid_addr(frame: usize, addr: u64, class: usize) -> bool {
    let address = addr as usize;
    addr != 0
        && address >= frame
        && address - frame < PAGE_SIZE_USIZE
        && ((address - frame) & (class_size(class) - 1)) == 0
}

/// Reconstruct a stored chain entry only if it names a block of
/// `class` inside `frame`.
fn reconstruct_in_frame(
    frame: usize,
    entry: NonZeroU64,
    class: usize,
) -> Option<NonNull<FreeBlock>> {
    if valid_addr(frame, entry.get(), class) {
        reconstruct_entry(entry, class)
    } else {
        None
    }
}

/// Decode the `(domain, class)` owner of the slab frame containing `ptr`,
/// or `None` when the frame is untracked / not a slab frame. The encoded
/// field is immutable while any object in the frame is live (a frame is
/// only detached and re-registered once every object is central-free), so a
/// volatile read is sound for routing a live object's free without taking
/// the owning class lock first. Callers must still validate the class
/// against the free's layout before trusting it.
pub(super) fn frame_owner(ptr: usize) -> Option<(usize, usize)> {
    let frame = ptr & !(PAGE_SIZE_USIZE - 1);
    let record = state(frame)?;
    // SAFETY: `record` is the permanent PFN descriptor cell for this frame;
    // the encoded owner word is read volatilely per the note above.
    let encoded = unsafe { core::ptr::addr_of!((*record).class).read_volatile() };
    if encoded == 0 {
        return None;
    }
    let v = encoded - 1;
    Some((v / 16, v % 16))
}

/// Whether the frame at `physical` has a permanent PFN record a
/// domain slab page can be registered in. See `register_domain`.
/// Asked by physical address because the grow path checks before the
/// window mapping that would let `state` translate exists.
pub(super) fn frame_tracked(physical: crate::PhysAddr) -> bool {
    crate::frame::cow::slab_frame_state(physical).is_some()
}

#[derive(Debug)]
struct FrameList {
    head: usize,
    tail: usize,
    /// Member frames. Maintained under the class lock for diagnostics
    /// (`/proc/slabinfo`, retention tests); never consulted for decisions
    /// that need an exact count outside that lock.
    len: usize,
}

impl FrameList {
    const fn new() -> Self {
        Self {
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    /// # Safety
    /// The class lock owns the unlinked frame and all list records.
    unsafe fn push(&mut self, frame: usize, kind: usize) {
        let record = required_state(frame);
        // SAFETY: exclusive class lock; a newly linked record is not a member
        // of either list, and no whole-record mutable borrow spans a neighbor.
        unsafe {
            assert_eq!((*record).list, 0, "slab frame already linked");
            assert_ne!(self.tail, frame, "slab frame appended twice");
            (*record).prev = self.tail;
            (*record).next = 0;
            (*record).list = kind;
            if self.tail == 0 {
                self.head = frame;
            } else {
                (*required_state(self.tail)).next = frame;
            }
            self.tail = frame;
        }
        self.len += 1;
    }

    /// # Safety
    /// The class lock owns a frame that belongs to this exact list.
    unsafe fn remove(&mut self, frame: usize, kind: usize) {
        let record = required_state(frame);
        // SAFETY: list and record are protected by the same exclusive lock.
        unsafe {
            assert_eq!((*record).list, kind, "wrong slab frame list");
            let prev = (*record).prev;
            let next = (*record).next;
            if prev == 0 {
                assert_eq!(self.head, frame);
                self.head = next;
            } else {
                (*required_state(prev)).next = next;
            }
            if next == 0 {
                assert_eq!(self.tail, frame);
                self.tail = prev;
            } else {
                (*required_state(next)).prev = prev;
            }
            (*record).prev = 0;
            (*record).next = 0;
            (*record).list = 0;
        }
        self.len -= 1;
    }

    /// # Safety
    /// Both disjoint lists belong to this class and are exclusively owned.
    unsafe fn append(&mut self, other: &mut Self) {
        if other.head == 0 {
            return;
        }
        // SAFETY: only the two existing boundary records change linkage.
        unsafe {
            if self.tail == 0 {
                self.head = other.head;
            } else {
                (*required_state(self.tail)).next = other.head;
                (*required_state(other.head)).prev = self.tail;
            }
        }
        self.tail = other.tail;
        self.len += other.len;
        *other = Self::new();
    }
}

#[derive(Debug)]
pub(super) struct FrameLists {
    partial: FrameList,
    empty: FrameList,
}

impl FrameLists {
    pub const fn new() -> Self {
        Self {
            partial: FrameList::new(),
            empty: FrameList::new(),
        }
    }

    /// `(partial, empty)` frame counts. Caller holds the class lock.
    pub fn counts(&self) -> (usize, usize) {
        (self.partial.len, self.empty.len)
    }

    /// # Safety
    /// Fresh buddy frame, before publishing any objects, under the class lock.
    pub unsafe fn register(&mut self, frame: usize, class: usize) {
        // SAFETY: forwarded caller contract; domain 0 is the shared slab.
        unsafe { self.register_domain(frame, 0, class) };
    }

    /// Register a fresh frame as belonging to `domain`'s slab (slice 2 of
    /// #4165). The record's `class` field stores `domain * 16 + class + 1`
    /// (the `+1` keeps zero meaning "untracked"), so the shared slab's
    /// domain-0 encoding is byte-identical to the pre-domain format and no
    /// `FrameState` layout change is needed. Returns false when the frame
    /// has no permanent PFN record: a domain frame MUST be tracked, because
    /// cross-domain free routing recovers the owner from this record.
    ///
    /// # Safety
    /// Fresh buddy frame, before publishing any objects, under the owning
    /// (domain, class) lock. `domain < 16`, `class < 16`.
    pub unsafe fn register_domain(&mut self, frame: usize, domain: usize, class: usize) -> bool {
        let Some(record) = state(frame) else {
            return false;
        };
        // SAFETY: the allocator exclusively owns this newly allocated frame.
        unsafe {
            assert_eq!((*record).class, 0, "buddy returned a tracked slab frame");
            *record = FrameState {
                class: domain * 16 + class + 1,
                ..FrameState::empty()
            };
        }
        true
    }

    /// Remove `frame` from whichever list holds it and mark it
    /// quarantined: its chain is corrupt, so the frame and every
    /// block on it leak — never handed out, never detached to the
    /// buddy, later pushes into it leak too.
    ///
    /// # Safety
    /// Class lock held; `frame` is a tracked member or already
    /// quarantined.
    unsafe fn quarantine(&mut self, frame: usize) {
        let record = required_state(frame);
        // SAFETY: exclusive class lock owns record and both lists.
        unsafe {
            match (*record).list {
                PARTIAL => self.partial.remove(frame, PARTIAL),
                EMPTY => self.empty.remove(frame, EMPTY),
                _ => {}
            }
            (*record).head = None;
            (*record).list = QUARANTINED;
        }
    }

    /// Head block of the first tracked frame, validating the stored
    /// integer entry against its frame and class.  A frame whose
    /// head entry is corrupt is quarantined and the next frame is
    /// tried; the loop is bounded by the frame-list lengths.
    ///
    /// # Safety
    /// The class lock protects every listed frame and its object chain.
    pub unsafe fn front(&mut self) -> Option<NonNull<FreeBlock>> {
        let mut budget = self.partial.len + self.empty.len;
        loop {
            let frame = if self.partial.head != 0 {
                self.partial.head
            } else {
                self.empty.head
            };
            if frame == 0 {
                return None;
            }
            // SAFETY: the frame is a current member of this class's list.
            let (head, class, count) = unsafe {
                let record = required_state(frame);
                ((*record).head, ((*record).class - 1) % 16, (*record).count)
            };
            if let Some(blk) = head
                .filter(|_| count > 0)
                .and_then(|e| reconstruct_in_frame(frame, e, class))
            {
                return Some(blk);
            }
            // Corrupt head/count: quarantine and try the next frame.
            if budget == 0 {
                return None;
            }
            budget -= 1;
            // SAFETY: class lock held; frame is a listed member.
            unsafe { self.quarantine(frame) };
        }
    }

    /// Return false only for a frame without an initialized tracking record
    /// (caller falls back to the legacy queue).  A node that is invalid
    /// for its frame, overflows the frame count, or targets a
    /// quarantined frame is consumed and leaked (`true`): publishing
    /// it anywhere would corrupt a free pool.
    /// # Safety
    /// Caller exclusively owns a valid free object and holds its class lock.
    pub unsafe fn push(&mut self, node: NonNull<FreeBlock>) -> bool {
        let frame = frame_of(node);
        let Some(record) = state(frame) else {
            return false;
        };
        // SAFETY: the owning class lock excludes all other record accesses.
        unsafe {
            if (*record).class == 0 {
                return false;
            }
            if (*record).list == QUARANTINED {
                return true; // leak into quarantine
            }
            let class = ((*record).class - 1) % 16;
            if !valid_node(frame, node, class) {
                return true; // invalid offset: leak, never link
            }
            let count = (*record).count;
            let capacity = PAGE_SIZE_USIZE / class_size(class);
            if count >= capacity {
                return true; // count overflow / double free: leak
            }
            // Existing head must itself be valid before linking in
            // front of it; a corrupt chain quarantines the frame.
            if let Some(head) = (*record).head {
                if reconstruct_in_frame(frame, head, class).is_none() {
                    self.quarantine(frame);
                    return true;
                }
            } else if count != 0 {
                self.quarantine(frame);
                return true;
            }
            let Some(entry) = block_entry(node, class) else {
                return true;
            };
            write_next(node, (*record).head);
            (*record).head = Some(entry);
            (*record).count = count + 1;
            if count + 1 == capacity {
                if count != 0 {
                    self.partial.remove(frame, PARTIAL);
                }
                self.empty.push(frame, EMPTY);
            } else if count == 0 {
                self.partial.push(frame, PARTIAL);
            }
        }
        true
    }

    /// Pop the head block of the first tracked frame.  Stored links
    /// are validated as integers against frame+class before
    /// reconstruction; a corrupt head/next/count quarantines the
    /// frame (chain leaks) and the next frame is tried, bounded by
    /// the frame-list lengths.
    ///
    /// # Safety
    /// Class lock held; all published nodes have intact free-state canaries.
    pub unsafe fn pop(&mut self) -> Option<NonNull<FreeBlock>> {
        let mut budget = self.partial.len + self.empty.len;
        loop {
            let frame = if self.partial.head != 0 {
                self.partial.head
            } else {
                self.empty.head
            };
            if frame == 0 {
                return None;
            }
            let record = required_state(frame);
            // SAFETY: this class exclusively owns the record, chain and lists.
            unsafe {
                let class = ((*record).class - 1) % 16;
                let count = (*record).count;
                let capacity = PAGE_SIZE_USIZE / class_size(class);
                let node = (*record)
                    .head
                    .and_then(|e| reconstruct_in_frame(frame, e, class));
                let Some(node) = node.filter(|_| count > 0 && count <= capacity) else {
                    if budget == 0 {
                        return None;
                    }
                    budget -= 1;
                    self.quarantine(frame);
                    continue;
                };
                canary_check_free(node, class);
                let next = read_next(node);
                let next_valid = match next {
                    None => count == 1,
                    Some(e) => count > 1 && reconstruct_in_frame(frame, e, class).is_some(),
                };
                let was_empty = (*record).list == EMPTY;
                (*record).head = next;
                (*record).count = count - 1;
                write_next(node, None);
                if !next_valid {
                    // Remainder of the chain is corrupt: quarantine
                    // the frame so it can never detach to the buddy.
                    self.quarantine(frame);
                    return Some(node);
                }
                if was_empty {
                    self.empty.remove(frame, EMPTY);
                    if (*record).count != 0 {
                        self.partial.push(frame, PARTIAL);
                    }
                } else if (*record).count == 0 {
                    self.partial.remove(frame, PARTIAL);
                }
                return Some(node);
            }
        }
    }

    /// Confirm an incoming canary match using only this frame's bounded chain.
    /// Entries are validated as integers before reconstruction; an
    /// invalid link stops the walk (`false`) instead of being followed.
    /// # Safety
    /// Class lock held; node denotes a block belonging to this size class.
    pub unsafe fn contains(&self, node: NonNull<FreeBlock>) -> bool {
        let frame = frame_of(node);
        let Some(record) = state(frame) else {
            return false;
        };
        // SAFETY: all chain reads are protected by the owning class lock.
        unsafe {
            if (*record).class == 0 || (*record).list == QUARANTINED {
                return false;
            }
            let class = ((*record).class - 1) % 16;
            let capacity = PAGE_SIZE_USIZE / class_size(class);
            let mut current = (*record).head;
            for _ in 0..(*record).count.min(capacity) {
                let Some(entry) = current else { break };
                if entry.get() == node.as_ptr() as u64 {
                    return true;
                }
                let Some(candidate) = reconstruct_in_frame(frame, entry, class) else {
                    break;
                };
                current = read_next(candidate);
            }
        }
        false
    }

    /// Select empty frames in O(1), then validate only their own object chains.
    /// No more than `node_budget` links are examined under one class lock.
    /// With `node`, only frames that lie there; others go to the back of the list,
    /// so a later call looks further.
    /// A frame whose chain fails validation (bad link, duplicate,
    /// short/long) is quarantined — never detached to the buddy —
    /// and selection continues with the next empty frame.
    /// # Safety
    /// Class lock held; output frames must be returned to buddy exactly once,
    /// after unlocking. `class` is the owning size class.
    pub unsafe fn detach(
        &mut self,
        node: Option<usize>,
        domain: usize,
        class: usize,
        frames: &mut [usize],
        node_budget: usize,
    ) -> (usize, usize) {
        let capacity = PAGE_SIZE_USIZE / class_size(class);
        let mut detached = 0;
        let mut examined = 0;
        // Each frame at most once.
        let mut unseen = self.empty.len;
        while unseen != 0
            && self.empty.head != 0
            && detached < frames.len()
            && capacity <= node_budget - examined
        {
            unseen -= 1;
            let frame = self.empty.head;
            if !is_on(frame, node) {
                // SAFETY: class lock held; the head of the list is linked in it.
                unsafe {
                    self.empty.remove(frame, EMPTY);
                    self.empty.push(frame, EMPTY);
                }
                examined += 1;
                continue;
            }
            let record = required_state(frame);
            // SAFETY: this complete frame and all its nodes belong to the class.
            let valid = unsafe {
                let mut ok =
                    (*record).class == domain * 16 + class + 1 && (*record).count == capacity;
                let mut seen = [0u64; 4];
                let mut current = (*record).head;
                for _ in 0..capacity {
                    let Some(entry) = current else {
                        ok = false;
                        break;
                    };
                    let Some(node) = reconstruct_in_frame(frame, entry, class) else {
                        ok = false;
                        break;
                    };
                    let slot = (node.as_ptr() as usize - frame) / class_size(class);
                    let bit = 1u64 << (slot % 64);
                    if seen[slot / 64] & bit != 0 {
                        ok = false;
                        break;
                    }
                    seen[slot / 64] |= bit;
                    canary_check_free(node, class);
                    current = read_next(node);
                }
                if ok && current.is_some() {
                    ok = false; // long full-frame chain / cycle
                }
                if ok {
                    self.empty.remove(frame, EMPTY);
                    *record = FrameState::empty();
                }
                ok
            };
            examined += capacity;
            if valid {
                frames[detached] = frame;
                detached += 1;
            } else {
                // SAFETY: class lock held; frame is the empty-list head.
                unsafe { self.quarantine(frame) };
            }
        }
        (detached, examined)
    }

    /// # Safety
    /// Quiescent same-class lists with disjoint frame memberships.
    pub unsafe fn append(&mut self, other: &mut Self) {
        // SAFETY: caller owns both complete list states exclusively.
        unsafe {
            self.partial.append(&mut other.partial);
            self.empty.append(&mut other.empty);
        }
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use crate::frame::{alloc_frame, free_frame, PhysFrame};
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Raw test frames never escape to magazines or production central lists.
    /// Drop clears their private records before returning pages outside locks.
    struct Pages<const N: usize> {
        frames: [Option<PhysFrame>; N],
        class: usize,
    }

    impl<const N: usize> Pages<N> {
        fn new(class: usize) -> Option<Self> {
            let mut pages = Self {
                frames: [None; N],
                class,
            };
            for slot in &mut pages.frames {
                *slot = Some(alloc_frame().ok()?);
            }
            if pages
                .frames
                .iter()
                .flatten()
                .any(|f| state(f.start_address().kernel_mut_ptr::<u8>() as usize).is_none())
            {
                return None;
            }
            Some(pages)
        }

        fn base(&self, index: usize) -> usize {
            self.frames[index]
                .expect("allocated test frame")
                .start_address()
                .kernel_mut_ptr::<u8>() as usize
        }
    }

    impl<const N: usize> Drop for Pages<N> {
        fn drop(&mut self) {
            {
                let _guard = super::super::CLASSES[self.class].head.lock();
                for frame in self.frames.iter().flatten() {
                    if let Some(record) =
                        state(frame.start_address().kernel_mut_ptr::<u8>() as usize)
                    {
                        // SAFETY: test exclusively owns these raw frames and
                        // their lists have not escaped this lexical scenario.
                        unsafe { *record = FrameState::empty() };
                    }
                }
            }
            for frame in self.frames.iter_mut().filter_map(Option::take) {
                free_frame(frame);
            }
        }
    }

    /// # Safety
    /// Exclusively owned raw page; slot is within its chosen class layout.
    unsafe fn fresh_node(base: usize, slot: usize, class: usize) -> NonNull<FreeBlock> {
        let node = NonNull::new((base + slot * class_size(class)) as *mut FreeBlock).unwrap();
        // SAFETY: this raw frame is not published to the real allocator.
        unsafe { super::super::canary_set_fresh(node) };
        node
    }

    fn smoke_slab_empty_frame_selection_skips_partial_pool() -> TestResult {
        const PARTIAL_FRAMES: usize = 40;
        let class = 2; // 64-byte objects; 40 * 63 unrelated central objects.
        let Some(pages) = Pages::<41>::new(class) else {
            return TestResult::Fail("test frame allocation/metadata");
        };
        let _guard = super::super::CLASSES[class].head.lock();
        let capacity = PAGE_SIZE_USIZE / class_size(class);
        let complete = pages.base(PARTIAL_FRAMES);
        let mut output = [0usize; 1];
        {
            // Negative control: the prior FIFO search cannot complete its first
            // partial candidate within the same 2,048-node budget.
            let mut legacy = super::super::CentralList::new_for_class(class);
            for i in 0..=PARTIAL_FRAMES {
                let count = if i == PARTIAL_FRAMES {
                    capacity
                } else {
                    capacity - 1
                };
                for slot in 0..count {
                    // SAFETY: owned test pages under their class lock.
                    unsafe { legacy.push_back(fresh_node(pages.base(i), slot, class)) };
                }
            }
            // SAFETY: all private chains are valid, class lock is held.
            if unsafe { legacy.detach_pages(None, class, &mut output, 2048) } != 0 {
                return TestResult::Fail("legacy negative control unexpectedly finished");
            }
        }
        let mut tracked = super::super::CentralList::new_for_class(class);
        for i in 0..=PARTIAL_FRAMES {
            // SAFETY: raw pages are exclusively owned; old private FIFO has
            // been discarded, so it retains no references to these objects.
            unsafe { tracked.frames.register(pages.base(i), class) };
            let count = if i == PARTIAL_FRAMES {
                capacity
            } else {
                capacity - 1
            };
            for slot in 0..count {
                // SAFETY: fresh class nodes, never published elsewhere.
                unsafe { tracked.push_back(fresh_node(pages.base(i), slot, class)) };
            }
        }
        // SAFETY: class lock owns this private tracked set.
        if unsafe { tracked.detach_pages(None, class, &mut output, 2048) } != 1
            || output[0] != complete
        {
            return TestResult::Fail("empty-frame selection searched unrelated partial frames");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "memory/slab_frames",
        smoke_slab_empty_frame_selection_skips_partial_pool
    );

    fn smoke_slab_frame_budget_and_cached_object_exclusion() -> TestResult {
        let class = 2;
        let Some(pages) = Pages::<1>::new(class) else {
            return TestResult::Fail("test frame allocation/metadata");
        };
        let _guard = super::super::CLASSES[class].head.lock();
        let mut lists = FrameLists::new();
        let capacity = PAGE_SIZE_USIZE / class_size(class);
        let mut output = [0usize; 1];
        // SAFETY: private raw frame under its class lock.
        unsafe {
            lists.register(pages.base(0), class);
            for slot in 0..capacity - 1 {
                lists.push(fresh_node(pages.base(0), slot, class));
            }
            if lists.detach(None, 0, class, &mut output, 2048) != (0, 0) {
                return TestResult::Fail("reclaimed a frame with a cached/live object");
            }
            lists.push(fresh_node(pages.base(0), capacity - 1, class));
            if lists.detach(None, 0, class, &mut output, capacity - 1) != (0, 0) {
                return TestResult::Fail("frame validation exceeded node budget");
            }
            if lists.detach(None, 0, class, &mut output, capacity) != (1, capacity) {
                return TestResult::Fail("complete frame did not consume exact bounded work");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "memory/slab_frames",
        smoke_slab_frame_budget_and_cached_object_exclusion
    );

    fn smoke_slab_partial_frame_allocations_preserve_empty_frames() -> TestResult {
        let class = 6;
        let Some(pages) = Pages::<2>::new(class) else {
            return TestResult::Fail("test frame allocation/metadata");
        };
        let _guard = super::super::CLASSES[class].head.lock();
        let mut lists = FrameLists::new();
        let capacity = PAGE_SIZE_USIZE / class_size(class);
        // SAFETY: the class lock owns both private test frames.
        unsafe {
            for i in 0..2 {
                lists.register(pages.base(i), class);
                for slot in 0..if i == 0 { capacity - 1 } else { capacity } {
                    lists.push(fresh_node(pages.base(i), slot, class));
                }
            }
            let node = lists.pop().expect("partial frame nonempty");
            if frame_of(node) != pages.base(0) || lists.contains(node) {
                return TestResult::Fail("allocation consumed an empty frame or retained its node");
            }
            lists.push(node);
            if !lists.contains(node) {
                return TestResult::Fail("returned object is absent");
            }
            let mut output = [0usize; 1];
            if lists.detach(None, 0, class, &mut output, 2048).0 != 1 || output[0] != pages.base(1)
            {
                return TestResult::Fail("partial allocations destroyed empty-frame eligibility");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "memory/slab_frames",
        smoke_slab_partial_frame_allocations_preserve_empty_frames
    );

    fn smoke_slab_detached_metadata_rebinds_to_another_class() -> TestResult {
        let Some(mut pages) = Pages::<1>::new(6) else {
            return TestResult::Fail("test frame allocation/metadata");
        };
        let before = crate::frame::cow::count(pages.frames[0].unwrap().start_address());
        for class in [6, 7, 8] {
            pages.class = class;
            let _guard = super::super::CLASSES[class].head.lock();
            let mut lists = FrameLists::new();
            // SAFETY: the preceding stage retired all private central objects;
            // this raw page remains exclusively owned throughout reuse.
            unsafe {
                lists.register(pages.base(0), class);
                for slot in 0..PAGE_SIZE_USIZE / class_size(class) {
                    lists.push(fresh_node(pages.base(0), slot, class));
                }
                let mut output = [0usize; 1];
                if lists.detach(None, 0, class, &mut output, 2048).0 != 1 {
                    return TestResult::Fail("class reuse did not detach the complete page");
                }
                if (*required_state(pages.base(0))).class != 0 {
                    return TestResult::Fail("detached frame retained its old slab identity");
                }
            }
        }
        if crate::frame::cow::count(pages.frames[0].unwrap().start_address()) != before {
            return TestResult::Fail("slab bookkeeping changed COW ownership");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "memory/slab_frames",
        smoke_slab_detached_metadata_rebinds_to_another_class
    );
}
