// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Hostile-device tests for split-virtqueue descriptor freeing
//! (#1287).
//!
//! The descriptor table is device-writable DMA memory, so these
//! tests play the device: after `add_buffer` builds real chains,
//! they rewrite `flags`/`next` in the table the way a malicious or
//! buggy device could, then check `free_chain` rejects every
//! forgery without corrupting the free list. Validation must come
//! from kernel-side descriptor state, never from the table —
//! Linux `detach_buf_split` (drivers/virtio/virtio_ring.c) rejects
//! `head >= vring.num` and frees through its `desc_state[]` array
//! for the same reason.

use narf_io::{alloc_coherent, DmaBuffer};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::id::DomainId;

use crate::queue::{VirtqDesc, Virtqueue, VirtqueueLayout, VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE};

const CAPACITY: u16 = 8;

fn desc() -> VirtqDesc {
    VirtqDesc {
        addr: 0x1000,
        len: 16,
        flags: VIRTQ_DESC_F_WRITE,
        next: 0,
    }
}

/// A queue over a real DMA page, plus the buffer that must stay
/// alive for the queue's lifetime.
fn make_queue() -> Option<(DmaBuffer, Virtqueue)> {
    let buf = alloc_coherent(4096, DomainId::DRIVER_0).ok()?;
    let layout = VirtqueueLayout::new(CAPACITY, buf.dma_addr().raw())?;
    // SAFETY: layout was just produced by VirtqueueLayout::new over
    // `buf`, a freshly allocated DMA-coherent page the caller keeps
    // alive alongside the queue.
    let queue = unsafe { Virtqueue::new(layout) };
    Some((buf, queue))
}

/// Read descriptor `id` straight from the DMA table, as the device
/// sees it.
fn read_desc(buf: &DmaBuffer, id: u16) -> VirtqDesc {
    let table = narf_memory::PhysAddr::new(buf.dma_addr().raw()).kernel_mut_ptr::<VirtqDesc>();
    // SAFETY: id < CAPACITY in every caller; the table is the first
    // CAPACITY entries of the DMA page `buf` owns.
    unsafe { core::ptr::read_volatile(table.add(id as usize)) }
}

/// Rewrite descriptor `id` in the DMA table — the hostile device
/// forging chain links.
fn write_desc(buf: &DmaBuffer, id: u16, desc: VirtqDesc) {
    let table = narf_memory::PhysAddr::new(buf.dma_addr().raw()).kernel_mut_ptr::<VirtqDesc>();
    // SAFETY: id < CAPACITY in every caller; see read_desc.
    unsafe { core::ptr::write_volatile(table.add(id as usize), desc) }
}

fn smoke_virtqueue_free_chain_rejects_forged_ids() -> TestResult {
    let Some((buf, mut q)) = make_queue() else {
        return TestResult::Skip("alloc_coherent failed");
    };
    let Some(head) = q.add_buffer(&[desc(), desc(), desc()]) else {
        return TestResult::Fail("add_buffer 3-chain failed");
    };
    let member = read_desc(&buf, head).next;
    let tail = read_desc(&buf, member).next;

    // Out-of-range head, and an id that would alias the live head
    // if truncated to u16.
    if q.free_chain(CAPACITY as u32) {
        return TestResult::Fail("free_chain accepted head == capacity");
    }
    if q.free_chain(0x1_0000 | head as u32) {
        return TestResult::Fail("free_chain accepted aliasing id past u16 range");
    }
    // Splice attempt: naming the middle (or tail) of a live chain
    // must not free its suffix.
    if q.free_chain(member as u32) {
        return TestResult::Fail("free_chain accepted live chain member as head");
    }
    if q.free_chain(tail as u32) {
        return TestResult::Fail("free_chain accepted live chain tail as head");
    }
    // The real chain is untouched by the forgeries and frees once.
    if !q.free_chain(head as u32) {
        return TestResult::Fail("free_chain rejected the real chain");
    }
    if q.free_chain(head as u32) {
        return TestResult::Fail("free_chain accepted a double free");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/queue",
    smoke_virtqueue_free_chain_rejects_forged_ids
);

fn smoke_virtqueue_free_chain_rejects_forged_links() -> TestResult {
    let Some((buf, mut q)) = make_queue() else {
        return TestResult::Skip("alloc_coherent failed");
    };
    let Some(head) = q.add_buffer(&[desc(), desc(), desc()]) else {
        return TestResult::Fail("add_buffer 3-chain failed");
    };
    let member = read_desc(&buf, head).next;
    let tail = read_desc(&buf, member).next;
    let saved_tail = read_desc(&buf, tail);
    let saved_member = read_desc(&buf, member);

    // Cyclic chain: tail links back to the head.
    let mut forged = saved_tail;
    forged.flags |= VIRTQ_DESC_F_NEXT;
    forged.next = head;
    write_desc(&buf, tail, forged);
    if q.free_chain(head as u32) {
        return TestResult::Fail("free_chain accepted cyclic chain to head");
    }
    // Cyclic chain among members: tail links back to the member.
    forged.next = member;
    write_desc(&buf, tail, forged);
    if q.free_chain(head as u32) {
        return TestResult::Fail("free_chain accepted cyclic chain among members");
    }
    write_desc(&buf, tail, saved_tail);

    // Out-of-range next link.
    let mut forged = saved_member;
    forged.next = CAPACITY;
    write_desc(&buf, member, forged);
    if q.free_chain(head as u32) {
        return TestResult::Fail("free_chain accepted out-of-range next link");
    }
    // Next link splicing into a second live chain.
    let Some(other) = q.add_buffer(&[desc(), desc()]) else {
        return TestResult::Fail("add_buffer second chain failed");
    };
    forged.next = other;
    write_desc(&buf, member, forged);
    if q.free_chain(head as u32) {
        return TestResult::Fail("free_chain accepted splice into live chain");
    }
    write_desc(&buf, member, saved_member);

    // Both chains survived every forgery and free cleanly; the
    // queue then hands descriptors out again.
    if !q.free_chain(head as u32) || !q.free_chain(other as u32) {
        return TestResult::Fail("free_chain rejected a real chain after forgeries");
    }
    if q.add_buffer(&[desc(), desc(), desc(), desc()]).is_none() {
        return TestResult::Fail("queue did not recycle freed descriptors");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/queue",
    smoke_virtqueue_free_chain_rejects_forged_links
);

fn smoke_virtqueue_alloc_rejects_forged_freelist_link() -> TestResult {
    let Some((buf, mut q)) = make_queue() else {
        return TestResult::Skip("alloc_coherent failed");
    };
    let Some(head) = q.add_buffer(&[desc()]) else {
        return TestResult::Fail("add_buffer failed");
    };
    if !q.free_chain(head as u32) {
        return TestResult::Fail("free_chain rejected the real chain");
    }
    // The freed descriptor is the free-list head; forge its link
    // out of the table. The next allocation may use the head
    // itself but must not follow the forged link — the rest of
    // the list is leaked, not walked.
    let mut forged = read_desc(&buf, head);
    forged.next = 0xFFFF;
    write_desc(&buf, head, forged);
    if q.add_buffer(&[desc()]).is_none() {
        return TestResult::Fail("allocation after forged freelist link failed outright");
    }
    if q.add_buffer(&[desc()]).is_some() {
        return TestResult::Fail("allocation followed forged freelist link");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/queue",
    smoke_virtqueue_alloc_rejects_forged_freelist_link
);
