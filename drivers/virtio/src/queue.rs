// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! narf-drivers-virtio — Virtqueue (Split Virtqueue) implementation.
//!
//! Spec: VirtIO 1.2 §3.2.1 "Split Virtqueues".
//!   <https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html>

use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_io::{DmaAddr, DmaBuffer};
use narf_lib::sync::{with_shared_alloc, IrqSafeSpinLock};
use narf_memory::PAGE_SIZE;

/// A single descriptor in the descriptor table.
/// VirtIO 1.2 §3.2.1.1.
#[repr(C, align(16))]
#[derive(Copy, Clone, Debug, Default)]
pub struct VirtqDesc {
    pub addr: u64,
    pub len: u32,
    pub flags: u16,
    pub next: u16,
}

// Descriptor flags (VirtIO 1.2 §2.7.5): shared with `virtio_blk.ko`.
pub use narf_drivers_virtio_blk::defs::{
    VIRTQ_DESC_F_INDIRECT, VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE,
};

/// Used ring element.
/// VirtIO 1.2 §3.2.1.3.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct VirtqUsedElem {
    pub id: u32,
    pub len: u32,
}

// Virtqueue memory barriers, split by ordering requirement (the Linux
// `virtio_wmb`/`virtio_rmb`/`virtio_mb` model). The device is a peer agent
// (QEMU I/O thread under KVM/MTTCG, or real hardware), so the driver's
// ring accesses must be ordered *as the device observes them*: on aarch64
// each of these is an instruction, on x86 (TSO) only the full barrier is.
//
// Linux relaxes them to the SMP barriers when the device is known to be
// another CPU's software. The DMA barriers serve both kinds of device.

/// Write barrier: order prior ring-entry stores before a following index
/// publication the device reads (store→store).
#[inline]
pub fn virtio_wmb() {
    narf_arch::barrier::dma_wmb();
}

/// Read barrier: order a prior index load before following ring-entry
/// and payload loads (load→load).
#[inline]
pub fn virtio_rmb() {
    narf_arch::barrier::dma_rmb();
}

/// Full barrier: order a prior store to a ring index before a following
/// load of the device's own ring state (store→load). MUST be a real
/// hardware fence on x86 too — the CPU is permitted to reorder store→load,
/// so a compiler barrier here lets the driver read a stale device flag (e.g.
/// `needs_kick`) and skip a notification the device needed, wedging the
/// queue.
#[inline]
pub fn virtio_mb() {
    narf_arch::barrier::dma_mb();
}

/// Byte offsets of the parts of a split ring inside its buffer
/// (VirtIO 1.2 §3.2.1). The descriptor table is at offset 0. Offsets are
/// not addresses: [`VirtqueueLayout`] pairs them with a buffer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RingOffsets {
    pub avail_ring: u64,
    pub used_ring: u64,
    /// Bytes the whole ring covers.
    pub total: u64,
}

impl RingOffsets {
    /// Offsets for a queue of `capacity` entries. Returns `None` if
    /// `capacity` is no power of two or the ring exceeds `PAGE_SIZE`.
    pub fn new(capacity: u16) -> Option<Self> {
        if !capacity.is_power_of_two() {
            return None;
        }
        let avail_ring = 16 * u64::from(capacity);
        let avail_ring_size = 6 + 2 * u64::from(capacity);

        // Used ring must be 4-byte aligned (VirtIO 1.2 §3.2.1).
        let used_ring = (avail_ring + avail_ring_size + 3) & !3;
        let used_ring_size = 6 + 8 * u64::from(capacity);

        let total = used_ring + used_ring_size;
        if total > PAGE_SIZE {
            return None;
        }
        Some(Self {
            avail_ring,
            used_ring,
            total,
        })
    }
}

/// Where a split virtqueue lives: a ring of `capacity` entries at the start
/// of one [`DmaBuffer`], seen from both sides.
///
/// The CPU and the device reach the same ring through different addresses.
/// The device's is an IOVA when an IOMMU translates, and a reserved-pool
/// buffer has a CPU mapping of its own, so neither can be computed from the
/// other. The only constructor takes the buffer, which knows both; the
/// device side comes out as [`DmaAddr`], which cannot be dereferenced, and
/// the CPU side only as a pointer.
#[derive(Copy, Clone, Debug)]
pub struct VirtqueueLayout {
    capacity: u16,
    offsets: RingOffsets,
    device_base: DmaAddr,
    /// CPU virtual address of the buffer, from [`DmaBuffer::cpu_mut_ptr`].
    /// Held as an integer so a layout is `Send`.
    cpu_base: usize,
}

impl VirtqueueLayout {
    /// Lay out a queue of `capacity` entries at the start of `ring`.
    /// Returns `None` if `capacity` is no power of two or the ring does not
    /// fit the buffer or one page.
    pub fn new(capacity: u16, ring: &DmaBuffer) -> Option<Self> {
        let offsets = RingOffsets::new(capacity)?;
        if offsets.total > ring.len() as u64 {
            return None;
        }
        Some(Self {
            capacity,
            offsets,
            device_base: ring.dma_addr(),
            cpu_base: ring.cpu_mut_ptr::<u8>() as usize,
        })
    }

    /// Entries in the queue.
    pub fn capacity(&self) -> u16 {
        self.capacity
    }

    /// Descriptor table, as the device addresses it.
    pub fn desc_table(&self) -> DmaAddr {
        self.device_base
    }

    /// Driver area (available ring), as the device addresses it.
    pub fn avail_ring(&self) -> DmaAddr {
        self.device_base.offset(self.offsets.avail_ring)
    }

    /// Device area (used ring), as the device addresses it.
    pub fn used_ring(&self) -> DmaAddr {
        self.device_base.offset(self.offsets.used_ring)
    }

    /// Descriptor table, for the CPU.
    pub(crate) fn desc_ptr(&self) -> *mut VirtqDesc {
        self.cpu_base as *mut VirtqDesc
    }

    /// Available ring (`flags`, `idx`, entries, `used_event`), for the CPU.
    pub(crate) fn avail_ptr(&self) -> *mut u16 {
        (self.cpu_base + self.offsets.avail_ring as usize) as *mut u16
    }

    /// Used ring (`flags`, `idx`, elements, `avail_event`), for the CPU.
    pub(crate) fn used_ptr(&self) -> *mut u16 {
        (self.cpu_base + self.offsets.used_ring as usize) as *mut u16
    }
}

/// Driver-side ownership state of one descriptor slot.
///
/// The descriptor table itself is device-writable DMA memory, so it
/// cannot be the record of which descriptors are allocated: a hostile
/// or buggy device can rewrite `flags`/`next` at will. This state
/// lives in ordinary kernel memory the device cannot reach and is
/// the authority `free_chain` validates against — the same role
/// Linux's `desc_state[]` array plays in `detach_buf_split`
/// (drivers/virtio/virtio_ring.c), extended with a head/member
/// distinction so a device-supplied id naming the middle of a live
/// chain is rejected instead of splicing the chain's tail onto the
/// free list.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum DescState {
    /// On the free list (or leaked after a rejected free; never
    /// reachable from `free_head` in that case).
    Free,
    /// Head descriptor of a chain built by `add_buffer`.
    Head,
    /// Non-head descriptor of a chain built by `add_buffer`.
    Member,
}

/// A request whose submitter stopped waiting for it.
#[derive(Debug)]
struct Abandoned {
    head: u16,
    /// Memory that the chain names and nothing else keeps.
    buffer: Option<Arc<DmaBuffer>>,
    /// The device gave the chain back; only `buffer` is left to free.
    returned: bool,
}

/// A Virtqueue instance managing a single split virtqueue.
#[derive(Debug)]
pub struct Virtqueue {
    layout: VirtqueueLayout,
    /// Next available index in the avail ring (driver-side).
    avail_idx: u16,
    /// Last seen index in the used ring (device-side).
    last_used_idx: u16,

    /// Free descriptors stack.
    free_head: Option<u16>,
    num_free: u16,

    /// Per-descriptor ownership state (see [`DescState`]), indexed by
    /// descriptor id, `layout.capacity` entries. Kernel memory only;
    /// never written to the DMA descriptor table.
    desc_state: Vec<DescState>,

    /// VIRTIO_RING_F_EVENT_IDX negotiated. When set, `needs_kick` consults the
    /// device-published `avail_event` (via `vring_need_event`) instead of the
    /// coarse VIRTQ_USED_F_NO_NOTIFY flag, suppressing far more TX-notify
    /// VM-exits under load (each notify is a VM-exit to QEMU; on the SLIRP
    /// backend that host crossing dominates the feed cost).
    event_idx: bool,
    /// Buffers published to the avail ring since the last `needs_kick`
    /// check — Linux `vq->num_added`. `needs_kick` derives `old_idx` for
    /// `vring_need_event` as `avail_idx - num_added` and resets it on every
    /// check (kick or not), so the window it tests is exactly the adds the
    /// device has not been asked about yet. Saturates: at `u16::MAX` adds the
    /// u16 window can no longer represent the span, so the next check kicks
    /// unconditionally (Linux kicks from `virtqueue_add_split` at that count).
    num_added: u32,
    /// NAPI: while set, `poll_used` does NOT re-arm `used_event` per consume, so
    /// used-ring interrupts stay suppressed (the driver is sustained-polling and
    /// does not need them). Pushed far ahead by `disable_used_cb`; cleared +
    /// re-armed by `enable_used_cb_and_pending` before the poller parks.
    cb_suppressed: bool,
    /// See [`Virtqueue::abandon`].
    abandoned: Vec<Abandoned>,
}

/// Linux `vring_need_event`: with EVENT_IDX, notify the device iff its
/// published `event_idx` (the avail index it wants a kick at) lies in the
/// window of avail indices we just published `(old_idx, new_idx]`. Wrapping
/// u16 arithmetic per the virtio spec §2.7.10.
#[inline]
fn vring_need_event(event_idx: u16, new_idx: u16, old_idx: u16) -> bool {
    new_idx.wrapping_sub(event_idx).wrapping_sub(1) < new_idx.wrapping_sub(old_idx)
}

// SAFETY: Virtqueue owns its raw pointers (derived from layout) and
// ensures they point to device-accessible (DMA) memory. Moving the queue
// between threads only moves the layout addresses and bookkeeping indices,
// not aliased references, so transferring ownership across threads is sound.
unsafe impl Send for Virtqueue {}
// SAFETY: All ring access goes through &mut self (add_buffer/poll_used) or
// volatile reads (used_idx_snapshot); concurrent shared access is serialised
// by the wrapping SpinLock in each device driver and the release/acquire
// ordering established by the ring barriers, so &Virtqueue is safe to share.
unsafe impl Sync for Virtqueue {}

impl Virtqueue {
    /// Create a new Virtqueue from a validated layout.
    ///
    /// # Safety
    /// The [`DmaBuffer`] that `layout` was built from must outlive the queue
    /// and carry no other queue. Contents are reset by this constructor —
    /// recycled frames are safe.
    pub unsafe fn new(layout: VirtqueueLayout) -> Self {
        // Wipe desc_table + avail_ring + used_ring. `alloc_frame`
        // returns recycled (un-zeroed) frames, so a stale used_idx
        // or avail entry left by a previous tenant would otherwise
        // poison this fresh queue: the device would skip the first
        // submission, or `poll_used` would walk junk ring slots.
        let desc = layout.desc_ptr();
        // SAFETY: VirtqueueLayout::new checked that `offsets.total` bytes
        // fit the buffer behind this CPU mapping, and the caller keeps that
        // buffer alive and exclusive to this queue.
        unsafe {
            core::ptr::write_bytes(desc.cast::<u8>(), 0, layout.offsets.total as usize);
        }
        // Initialise free descriptors stack.
        for i in 0..(layout.capacity - 1) {
            // SAFETY: `desc` points at the descriptor table that
            // VirtqueueLayout::new sized for `capacity` entries within one
            // page; `i` ranges over 0..capacity-1 so `desc.add(i)` is a valid,
            // aligned, exclusively-owned VirtqDesc just zeroed above.
            // SAFETY: Valid MMIO bounds or trusted driver environment
            unsafe {
                (*desc.add(i as usize)).next = i + 1;
            }
        }

        Self {
            layout,
            avail_idx: 0,
            last_used_idx: 0,
            free_head: Some(0),
            num_free: layout.capacity,
            desc_state: alloc::vec![DescState::Free; layout.capacity as usize],
            event_idx: false,
            num_added: 0,
            cb_suppressed: false,
            abandoned: Vec::with_capacity(layout.capacity as usize),
        }
    }

    /// Make the queue as new: no request in it, the indices at zero. For a
    /// device that was reset, before it gets the queue again.
    pub fn reset(&mut self) {
        let event_idx = self.event_idx;
        // SAFETY: the memory of the layout is the same as at the first `new`, and
        // a reset device does not access it.
        *self = unsafe { Self::new(self.layout) };
        self.event_idx = event_idx;
    }

    /// Post `count` buffers of `len` bytes that the device writes, one after the
    /// other in memory from `first`. In a new queue, buffer n has descriptor n.
    pub(crate) fn post_receive(&mut self, first: u64, count: u16, len: u32) {
        for n in 0..u64::from(count) {
            let buffer = VirtqDesc {
                addr: first + n * u64::from(len),
                len,
                flags: VIRTQ_DESC_F_WRITE,
                next: 0,
            };
            if self.add_buffer(&[buffer]).is_none() {
                break;
            }
        }
    }

    /// Where the rings are.
    pub fn layout(&self) -> &VirtqueueLayout {
        &self.layout
    }

    pub fn capacity(&self) -> u16 {
        self.layout.capacity
    }

    /// Enable the EVENT_IDX notification protocol on this queue (call once at
    /// bring-up if the transport negotiated VIRTIO_RING_F_EVENT_IDX).
    pub fn set_event_idx(&mut self, on: bool) {
        self.event_idx = on;
    }

    fn desc_table(&self) -> *mut VirtqDesc {
        self.layout.desc_ptr()
    }
    fn avail_base(&self) -> *mut u16 {
        self.layout.avail_ptr()
    }
    fn used_base(&self) -> *mut u16 {
        self.layout.used_ptr()
    }

    fn alloc_desc(&mut self) -> Option<u16> {
        let id = self.free_head?;
        // `free_head` is driver bookkeeping, but the `next` link it
        // leads to lives in the device-writable descriptor table: a
        // hostile device can rewrite a free descriptor's `next` to
        // point out of the table or at a live descriptor, and the
        // next allocation would follow it. Validate the link
        // against kernel-side state before trusting it; on
        // violation truncate the free list (leaking the remaining
        // descriptors) rather than following a device-chosen index.
        if self.desc_state[id as usize] != DescState::Free {
            self.free_head = None;
            self.num_free = 0;
            return None;
        }
        // SAFETY: `id` is a free-list head recorded by the driver
        // (< capacity, state Free), so it indexes a valid slot in
        // this queue's descriptor table. `read_volatile`: the table
        // is DMA memory the device can write.
        let next = unsafe { core::ptr::read_volatile(self.desc_table().add(id as usize)).next };
        self.free_head = if self.num_free > 1
            && next < self.layout.capacity
            && next != id
            && self.desc_state[next as usize] == DescState::Free
        {
            Some(next)
        } else {
            if self.num_free > 1 {
                // Bogus link: the rest of the free list is
                // unreachable from here. Account only for `id`.
                self.num_free = 1;
            }
            None
        };
        self.num_free -= 1;
        Some(id)
    }

    /// Return a completed chain to the free list.
    ///
    /// `head` is typically the device-supplied `used.id`, i.e.
    /// untrusted: it is taken as `u32` (the used-ring width) so an
    /// out-of-range id cannot alias a live descriptor through
    /// truncation. The whole chain is validated against
    /// kernel-side [`DescState`] before anything is freed — head
    /// in range and actually a chain head, every `next` link in
    /// range and naming a member of a live chain, no descriptor
    /// visited twice, walk bounded by `capacity` steps — so a
    /// hostile device cannot walk the free list out of the table,
    /// loop the drain path on a cyclic chain, double-free, or
    /// splice the tail of a live chain by naming its middle.
    /// This mirrors Linux `detach_buf_split`, which rejects
    /// `head >= vring.num` and frees through its `desc_state[]`
    /// array rather than trusting the table.
    ///
    /// Returns `false` (freeing nothing) on any violation; the
    /// descriptors stay allocated, so a lying device can at worst
    /// leak its own queue's descriptors, never corrupt the list.
    pub fn free_chain(&mut self, head: u32) -> bool {
        let capacity = self.layout.capacity;
        if head >= capacity as u32 || self.desc_state[head as usize] != DescState::Head {
            return false;
        }
        // Collect and validate the chain first; commit only once
        // the full walk checks out. Capacity is at most 128
        // (VirtqueueLayout::new fits the rings in one page), so a
        // stack array covers every chain the layout admits; the
        // step bound below rejects anything longer regardless.
        let mut ids = [0u16; 128];
        let mut count = 0usize;
        let mut id = head as u16;
        loop {
            if count >= capacity as usize || count >= ids.len() {
                return false;
            }
            if ids[..count].contains(&id) {
                return false;
            }
            ids[count] = id;
            count += 1;
            // SAFETY: `id` was range- and state-checked before
            // being queued for this read (head above, `next` links
            // below), so it indexes a valid slot in this queue's
            // descriptor table. `read_volatile`: DMA memory the
            // device can write; the values are validated, never
            // trusted.
            let desc = unsafe { core::ptr::read_volatile(self.desc_table().add(id as usize)) };
            if desc.flags & VIRTQ_DESC_F_NEXT == 0 {
                break;
            }
            let next = desc.next;
            if next >= capacity || self.desc_state[next as usize] != DescState::Member {
                return false;
            }
            id = next;
        }
        let tail = ids[count - 1];
        for &free_id in &ids[..count] {
            self.desc_state[free_id as usize] = DescState::Free;
        }
        // SAFETY: `tail` is the validated chain tail (< capacity);
        // splicing it onto the free list writes only this queue's
        // descriptor table. `write_volatile`: DMA memory.
        unsafe {
            let tail_desc = self.desc_table().add(tail as usize);
            let mut desc = core::ptr::read_volatile(tail_desc);
            desc.next = self.free_head.unwrap_or(0);
            core::ptr::write_volatile(tail_desc, desc);
        }
        self.free_head = Some(head as u16);
        self.num_free += count as u16;
        true
    }

    pub fn add_buffer(&mut self, descs: &[VirtqDesc]) -> Option<u16> {
        if descs.is_empty() || descs.len() > self.num_free as usize {
            return None;
        }

        let head = self.alloc_desc()?;
        self.desc_state[head as usize] = DescState::Head;
        let mut curr = head;
        let table = self.desc_table();

        for (i, d) in descs.iter().enumerate() {
            let mut desc_val = *d;
            if i < descs.len() - 1 {
                let next = self.alloc_desc()?;
                self.desc_state[next as usize] = DescState::Member;
                desc_val.flags |= VIRTQ_DESC_F_NEXT;
                desc_val.next = next;
                // SAFETY: `curr` is a descriptor index just returned by
                // alloc_desc (< capacity), so `table.add(curr)` is a valid,
                // aligned slot in this queue's owned descriptor table.
                // `write_volatile`: this is DMA memory the device reads, so
                // the store must not be elided/cached by the compiler (it
                // can't prove the device is a reader). Mirrors the
                // `read_volatile` on the used-ring side. Matters under KVM,
                // where the device runs on another host CPU asynchronously.
                // SAFETY: Valid MMIO bounds or trusted driver environment
                unsafe {
                    core::ptr::write_volatile(table.add(curr as usize), desc_val);
                }
                curr = next;
            } else {
                desc_val.flags &= !VIRTQ_DESC_F_NEXT;
                // SAFETY: `curr` is a descriptor index from alloc_desc
                // (< capacity); writing the final descriptor only touches this
                // queue's owned table slot. `write_volatile`: DMA memory the
                // device reads (see the next-descriptor write above).
                // SAFETY: Valid MMIO bounds or trusted driver environment
                unsafe {
                    core::ptr::write_volatile(table.add(curr as usize), desc_val);
                }
            }
        }

        // Add to avail ring.
        // Avail ring layout: flags(u16), idx(u16), ring[N](u16), used_event(u16)
        // SAFETY: avail_base points at this queue's avail ring (sized for
        // `capacity` entries within one page by VirtqueueLayout::new). `slot`
        // is taken modulo capacity so `ring.add(slot)` (ring = base+2, skipping
        // flags+idx) and base+1 (idx field) are in-bounds, aligned u16 writes
        // to DMA memory owned by this queue. virtio_wmb orders the ring-entry
        // store before the idx publication the device observes.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        unsafe {
            let ring = self.avail_base().add(2);
            let slot = (self.avail_idx as usize) % (self.layout.capacity as usize);
            // `write_volatile` for both DMA-ring stores the device reads.
            // A plain store lets the compiler elide/coalesce it (it can't
            // prove the device is a reader), so under KVM — where the device
            // polls these from another host CPU — a posted buffer could be
            // invisible and the queue would stall. `virtio_wmb` keeps the
            // ring-entry store ordered before the idx publication.
            core::ptr::write_volatile(ring.add(slot), head);

            virtio_wmb();
            self.avail_idx = self.avail_idx.wrapping_add(1);
            core::ptr::write_volatile(self.avail_base().add(1), self.avail_idx);
        }
        self.num_added = self.num_added.saturating_add(1);

        Some(head)
    }

    /// Read the current used_idx without consuming any used-ring
    /// entry. Diagnostic; drivers normally use `poll_used`.
    pub fn used_idx_snapshot(&self) -> u16 {
        // SAFETY: used ring is this queue's coherent DMA memory; offset +2 = idx.
        unsafe { core::ptr::read_volatile(self.used_base().add(1)) }
    }

    /// Whether the device has published a used entry this queue has not
    /// consumed yet (`poll_used` would return `Some`).
    pub fn has_used(&self) -> bool {
        self.used_idx_snapshot() != self.last_used_idx
    }

    /// Non-mutating queue state for fatal-path diagnostics.
    ///
    /// The tuple is `(avail_idx, last_used_idx, device_used_idx, num_free)`.
    /// Reading it does not consume a completion.
    pub fn diagnostic_snapshot(&self) -> (u16, u16, u16, u16) {
        (
            self.avail_idx,
            self.last_used_idx,
            self.used_idx_snapshot(),
            self.num_free,
        )
    }

    /// Returns true if the device requested a notification (kick) for this queue.
    /// In VIRTIO 1.0 (without EVENT_IDX), this is checked via the `used` ring's
    /// flags. If `VIRTQ_USED_F_NO_NOTIFY` (bit 0) is set, the device is actively
    /// processing the queue and does not need a kick.
    ///
    /// Linux `virtqueue_kick_prepare_split`: every call closes the window of
    /// adds it tests, whether or not it asks for a kick, so the caller must
    /// notify when this returns true.
    pub fn needs_kick(&mut self) -> bool {
        // Full barrier: our prior `avail_idx` store (in `submit`) must be
        // visible to the device before we load its notification state, or the
        // store→load reorder x86 permits lets us read stale state and skip a
        // kick the device needed. Requires a real hardware fence.
        virtio_mb();
        let added = core::mem::take(&mut self.num_added);
        // `u16::MAX` adds since the last check: `new - old` no longer fits the
        // u16 window `vring_need_event` compares in, so it could miss the
        // device's `avail_event`. Kick unconditionally, as Linux does from
        // `virtqueue_add_split` when `num_added` reaches `(1 << 16) - 1`.
        if added >= u32::from(u16::MAX) {
            return true;
        }
        if self.event_idx {
            // EVENT_IDX: the device publishes `avail_event` (the avail index it
            // wants a kick at) in the last u16 of the used ring. Notify only
            // when our newly-published range crosses it. Used ring layout:
            // flags(u16) idx(u16) ring[N](8B) avail_event(u16) → avail_event is
            // at u16 offset 2 + N*4.
            let cap = self.layout.capacity as usize;
            // SAFETY: used ring is DMA memory sized for `capacity` entries plus
            // the trailing avail_event u16 by VirtqueueLayout::new.
            let avail_event =
                unsafe { core::ptr::read_volatile(self.used_base().add(2 + cap * 4)) };
            // `old_idx` is the avail index at the previous check, not at the
            // previous kick: a stale `old_idx` that falls 65536+ adds behind
            // wraps the u16 window down to the last few adds, so an
            // `avail_event` the device published earlier in the batch is
            // never seen and the queue stalls once it fills.
            let new_idx = self.avail_idx;
            let old_idx = new_idx.wrapping_sub(added as u16);
            return vring_need_event(avail_event, new_idx, old_idx);
        }
        // VIRTIO 1.0 fallback: the coarse VIRTQ_USED_F_NO_NOTIFY flag.
        // SAFETY: used ring is this queue's coherent DMA memory; offset +0 = flags.
        let flags = unsafe { core::ptr::read_volatile(self.used_base()) };
        (flags & 1) == 0
    }

    /// The submitter of the chain at `head` stops waiting for it.
    ///
    /// A timeout takes nothing back from the device: until it returns the
    /// chain it may still read the descriptors, and read or write the memory
    /// they name. So the descriptors stay allocated and the queue holds on
    /// to `buffer`; [`poll_used`](Self::poll_used) takes the chain back when
    /// the device is done with it, and reports it to nobody.
    pub fn abandon(&mut self, head: u16, buffer: Option<Arc<DmaBuffer>>) {
        self.abandoned.push(Abandoned {
            head,
            buffer,
            returned: false,
        });
    }

    /// Whether the device still has a request that nobody waits for, going by
    /// the completions consumed so far.
    pub fn has_abandoned(&self) -> bool {
        self.abandoned.iter().any(|a| !a.returned)
    }

    /// Whether the device is done with every abandoned request, after taking
    /// back those it has returned. Requests that share one staging buffer
    /// must ask before they write to it.
    ///
    /// For a queue with one request at a time: a completion that somebody
    /// still waits for would be dropped here.
    pub fn abandoned_returned(&mut self) -> bool {
        while self.has_abandoned() {
            if self.poll_used().is_none() {
                return false;
            }
        }
        true
    }

    /// The next completed chain, as `(head, bytes written)`.
    pub fn poll_used(&mut self) -> Option<(u32, u32)> {
        loop {
            let (id, len) = self.next_used()?;
            let Some(at) = self
                .abandoned
                .iter()
                .position(|a| !a.returned && u32::from(a.head) == id)
            else {
                return Some((id, len));
            };
            self.free_chain(id);
            if self.abandoned[at].buffer.is_some() {
                // Freed by `settle_abandoned`, outside the queue's lock.
                self.abandoned[at].returned = true;
            } else {
                self.abandoned.swap_remove(at);
            }
        }
    }

    fn next_used(&mut self) -> Option<(u32, u32)> {
        // Used ring layout: flags(u16), idx(u16), ring[N](VirtqUsedElem), avail_event(u16)
        // SAFETY: used_base+1 is the u16 `idx` field of this queue's used ring
        // (DMA memory sized within one page by VirtqueueLayout::new), valid and
        // aligned to read the device-published index.
        // `read_volatile`: the device bumps this index from another host CPU
        // under KVM. A plain read lets the compiler hoist/cache it (this is
        // called in a tight drain loop), so a stale value would make
        // `poll_used` report "no completion" forever — RX/TX wedges. Plain
        // reads happen to work under TCG only because the device updates the
        // ring synchronously inside the notify MMIO write.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        let used_idx = unsafe { core::ptr::read_volatile(self.used_base().add(1)) };
        if self.last_used_idx == used_idx {
            return None;
        }

        virtio_rmb();
        // SAFETY: used_base+2 skips the flags+idx u16 header to the
        // VirtqUsedElem ring array; the cast is to the ring's actual element
        // type. The ring base is 4-byte aligned per VirtqueueLayout::new,
        // matching VirtqUsedElem's alignment.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        let ring = unsafe { self.used_base().add(2) as *mut VirtqUsedElem };
        let slot = (self.last_used_idx as usize) % (self.layout.capacity as usize);
        // SAFETY: `slot` is taken modulo capacity, so ring.add(slot) is an
        // in-bounds, aligned VirtqUsedElem in this queue's used ring; the
        // device wrote it before bumping used_idx (ordered by virtio_rmb).
        // `read_volatile`: DMA memory written by the device (see used_idx).
        // SAFETY: Valid MMIO bounds or trusted driver environment
        let elem = unsafe { core::ptr::read_volatile(ring.add(slot)) };

        self.last_used_idx = self.last_used_idx.wrapping_add(1);
        // EVENT_IDX: publish `used_event` = the index we've now consumed, so the
        // device raises the next interrupt only when a NEW completion arrives
        // (used_idx passes this). Without EVENT_IDX the device honours the avail
        // ring's NO_INTERRUPT flag instead; with it negotiated, the flag is
        // ignored and used_event is the sole interrupt control — so an RX queue
        // whose forwarder parks on the IRQ would never wake without this write.
        // Avail ring layout: flags(u16) idx(u16) ring[N](u16) used_event(u16) →
        // used_event is at u16 offset 2 + N.
        if self.event_idx && !self.cb_suppressed {
            let cap = self.layout.capacity as usize;
            // SAFETY: avail ring is DMA memory sized for `capacity` entries plus
            // the trailing used_event u16 by VirtqueueLayout::new.
            unsafe {
                core::ptr::write_volatile(self.avail_base().add(2 + cap), self.last_used_idx);
            }
            // The device must see it before the next call here looks at the
            // used index (Linux `virtio_store_mb` in `virtqueue_get_buf`).
            // Without that a completion between the two is neither found nor
            // announced, and whoever waits for the interrupt sleeps on.
            virtio_mb();
        }
        Some((elem.id, elem.len))
    }

    /// NAPI `virtqueue_disable_cb`: suppress used-ring interrupts while the
    /// driver is sustained-polling this queue (it drains the ring itself, so an
    /// MSI per frame is pure overhead — a VM-exit for the guest and, on the
    /// SLIRP backend, an irqfd crossing for the single-threaded host iothread
    /// that is also relaying the traffic). With EVENT_IDX, park `used_event`
    /// far ahead of `used.idx` so the device won't cross it; `cb_suppressed`
    /// then stops `poll_used` from re-arming it per consume. Re-enabled by
    /// `enable_used_cb_and_pending` before the poller commits to a park.
    pub fn disable_used_cb(&mut self) {
        self.cb_suppressed = true;
        if self.event_idx {
            let cap = self.layout.capacity as usize;
            // Half the u16 ring space ahead — the device won't reach it before
            // the poller re-arms at park time.
            let far = self.last_used_idx.wrapping_add(0x8000);
            // SAFETY: avail ring DMA, used_event at u16 offset 2 + cap.
            unsafe {
                core::ptr::write_volatile(self.avail_base().add(2 + cap), far);
            }
        } else {
            // No EVENT_IDX: set VRING_AVAIL_F_NO_INTERRUPT (avail flags @ off 0).
            // SAFETY: avail_base is the avail ring's `flags` u16 (DMA memory).
            unsafe {
                core::ptr::write_volatile(self.avail_base(), 1u16);
            }
        }
    }

    /// Enable used-ring interrupts and re-check for an already-pending
    /// completion — the Linux `virtqueue_enable_cb()` sequence, run by a poller
    /// right before it commits to parking on the IRQ.
    ///
    /// Returns `true` if the device has ALREADY published a completion we have
    /// not consumed. The caller MUST then drain instead of parking: the device
    /// may have suppressed the interrupt for that completion (EVENT_IDX arm
    /// race, or QEMU/SLIRP used-ring interrupt coalescing), so `wait_for_irq`
    /// would sleep out its deadline on a frame that is already sitting in the
    /// ring — the missed-interrupt that gives sequential off-box request/reply
    /// its p99 tail. Arming BEFORE the re-read (with the barrier between) is
    /// load-bearing: it guarantees the device raises an interrupt for any
    /// completion it publishes AFTER our re-read, so a frame in the tiny window
    /// between the read and the park still wakes us.
    pub fn enable_used_cb_and_pending(&mut self) -> bool {
        // Re-enable per-consume re-arming (NAPI complete).
        self.cb_suppressed = false;
        if self.event_idx {
            // EVENT_IDX: arm `used_event` at the index we've consumed so the
            // device interrupts on the next completion. Same store `poll_used`
            // makes on consume, but done explicitly here for the empty-drain
            // case where nothing was consumed this round.
            let cap = self.layout.capacity as usize;
            // SAFETY: avail ring is DMA memory sized for `capacity` entries plus
            // the trailing used_event u16 (VirtqueueLayout::new); offset 2 + cap.
            unsafe {
                core::ptr::write_volatile(self.avail_base().add(2 + cap), self.last_used_idx);
            }
        } else {
            // No EVENT_IDX: clear VRING_AVAIL_F_NO_INTERRUPT (avail flags @ off 0)
            // so the device raises used-ring interrupts.
            // SAFETY: avail_base is the avail ring's `flags` u16 (DMA memory).
            unsafe {
                core::ptr::write_volatile(self.avail_base(), 0u16);
            }
        }
        // Store-load barrier: the arm above must be visible to the device
        // before we load `used.idx`, mirroring virtqueue_enable_cb's mb().
        virtio_mb();
        // SAFETY: used_base+1 is the device-published `used.idx` (see poll_used).
        let used_idx = unsafe { core::ptr::read_volatile(self.used_base().add(1)) };
        used_idx != self.last_used_idx
    }
}

/// Share a request's buffer with the queue that may have to keep it, see
/// [`Virtqueue::abandon`]. Whoever uses the queue next frees it, so the count
/// is in memory that every protection domain reaches.
pub(crate) fn keepable(buffer: DmaBuffer) -> Arc<DmaBuffer> {
    with_shared_alloc(|| Arc::new(buffer))
}

/// [`Virtqueue::abandoned_returned`] for the queue behind `lock`, freeing the
/// buffers that came back once the lock is dropped: a buffer behind an IOMMU
/// is unmapped, which waits for the hardware.
pub(crate) fn settle_abandoned(lock: &IrqSafeSpinLock<Option<Virtqueue>>) -> bool {
    loop {
        let (buffer, settled) = {
            let mut queue = lock.lock();
            let Some(queue) = queue.as_mut() else {
                return true;
            };
            let settled = queue.abandoned_returned();
            let at = queue.abandoned.iter().position(|a| a.returned);
            let buffer = at.and_then(|at| queue.abandoned.swap_remove(at).buffer);
            (buffer, settled)
        };
        if buffer.is_none() {
            return settled;
        }
    }
}

/// Whether a descriptor chain should go through an indirect
/// table (`VIRTIO_RING_F_INDIRECT_DESC`): only when the feature
/// was negotiated, the chain does not fit the free descriptors
/// directly, and it fits one indirect table. Linux
/// `virtqueue_add` makes the same three checks before falling
/// back to direct descriptors (or -ENOSPC when neither fits).
pub fn indirect_worthwhile(
    indirect_negotiated: bool,
    chain_len: usize,
    free_descs: usize,
    indirect_table_capacity: usize,
) -> bool {
    indirect_negotiated
        && chain_len > free_descs
        && free_descs >= 1
        && chain_len <= indirect_table_capacity
}

/// Free descriptors a chain consumes: itself directly, or the
/// single indirect-table descriptor when indirect is used.
pub fn chain_desc_cost(chain_len: usize, use_indirect: bool) -> usize {
    if use_indirect {
        1
    } else {
        chain_len
    }
}

#[cfg(test)]
mod lanef_virtio_indirect_tests {
    use super::*;

    #[test]
    fn indirect_only_when_needed_and_possible() {
        assert!(indirect_worthwhile(true, 8, 4, 16));
        assert!(!indirect_worthwhile(false, 8, 4, 16));
        assert!(!indirect_worthwhile(true, 4, 4, 16));
        assert!(!indirect_worthwhile(true, 32, 4, 16));
        assert!(!indirect_worthwhile(true, 8, 0, 16));
        assert_eq!(chain_desc_cost(8, true), 1);
        assert_eq!(chain_desc_cost(8, false), 8);
    }
}

/// `VIRTIO_RING_F_EVENT_IDX` notification decision (#4102),
/// pure for the queue notify path: with EVENT_IDX negotiated
/// the device asks to be notified only when the avail index
/// reaches `avail_event`; the driver must notify when the
/// new avail index crosses that event index in wrapping
/// u16 arithmetic (the `vring_need_event` test from Linux
/// `include/linux/virtio_ring.h`). Without EVENT_IDX, the
/// `NO_NOTIFY` flag alone decides.
pub fn event_idx_need_notify(
    event_idx_negotiated: bool,
    no_notify_flag: bool,
    avail_event: u16,
    old_avail_idx: u16,
    new_avail_idx: u16,
) -> bool {
    if !event_idx_negotiated {
        return !no_notify_flag;
    }
    new_avail_idx.wrapping_sub(avail_event).wrapping_sub(1)
        < new_avail_idx.wrapping_sub(old_avail_idx)
}

#[cfg(test)]
mod w2l5_event_idx_tests {
    use super::event_idx_need_notify;

    #[test]
    fn event_idx_crossing() {
        // No EVENT_IDX: flag decides.
        assert!(event_idx_need_notify(false, false, 0, 0, 1));
        assert!(!event_idx_need_notify(false, true, 0, 0, 1));
        // Event at 5: crossing it notifies, stopping short does not.
        assert!(event_idx_need_notify(true, false, 5, 4, 6));
        assert!(!event_idx_need_notify(true, false, 5, 0, 4));
        // Wrapping indices still cross correctly.
        assert!(event_idx_need_notify(true, false, 0, 0xffff, 1));
        assert!(!event_idx_need_notify(true, false, 10, 0xffff, 2));
    }
}
