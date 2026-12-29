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

use alloc::sync::Arc;

use narf_io::{alloc_coherent, CoherentPool, DmaBuffer, DmaCoherence, DmaDevice};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;

use crate::iommu_pci::events::{EventQueue, Fault};
use crate::iommu_pci::requests::{probe_area, RequestQueue, POOL_LEN, STATUS_IOERR, STATUS_OK};
use crate::pci::{
    VirtioRegion, CC_DEVICE_FEATURE, CC_DEVICE_STATUS, CC_MSIX_CONFIG, CC_QUEUE_DESC,
    CC_QUEUE_ENABLE, CC_QUEUE_MSIX_VECTOR, CC_QUEUE_SIZE,
};
use crate::queue::{
    settle_abandoned, VirtqDesc, Virtqueue, VirtqueueLayout, VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE,
};
use crate::rng_pci::EntropyQueue;
use crate::sleep::{park, unpark, QueueSlot, Users};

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
    let buf = alloc_coherent(4096, DomainId::HOST).ok()?;
    let layout = VirtqueueLayout::new(CAPACITY, &buf)?;
    // SAFETY: layout was just produced by VirtqueueLayout::new over
    // `buf`, a freshly allocated DMA-coherent page the caller keeps
    // alive alongside the queue.
    let queue = unsafe { Virtqueue::new(layout) };
    Some((buf, queue))
}

/// Read descriptor `id` straight from the DMA table, as the device
/// sees it.
fn read_desc(buf: &DmaBuffer, id: u16) -> VirtqDesc {
    let table = buf.cpu_mut_ptr::<VirtqDesc>();
    // SAFETY: id < CAPACITY in every caller; the table is the first
    // CAPACITY entries of the DMA page `buf` owns.
    unsafe { core::ptr::read_volatile(table.add(id as usize)) }
}

/// Rewrite descriptor `id` in the DMA table — the hostile device
/// forging chain links.
fn write_desc(buf: &DmaBuffer, id: u16, desc: VirtqDesc) {
    let table = buf.cpu_mut_ptr::<VirtqDesc>();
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

/// Publish `avail_event` the way the device does: the trailing u16 of
/// the used ring, after `flags`, `idx` and `CAPACITY` used elements.
fn set_avail_event(buf: &DmaBuffer, value: u16) -> bool {
    let Some(layout) = VirtqueueLayout::new(CAPACITY, buf) else {
        return false;
    };
    let used = layout.used_ptr();
    // SAFETY: the used ring lies inside the DMA page `buf` owns and is
    // sized for CAPACITY elements plus the trailing avail_event u16.
    unsafe { core::ptr::write_volatile(used.add(2 + CAPACITY as usize * 4), value) }
    true
}

/// One single-descriptor buffer through the ring: post it, optionally
/// run the kick check, then complete it (the device's side, done
/// here by freeing the chain) so the queue never fills.
fn cycle(q: &mut Virtqueue, check: bool) -> Option<bool> {
    let head = q.add_buffer(&[desc()])?;
    let kick = check && q.needs_kick();
    q.free_chain(head as u32).then_some(kick)
}

/// EVENT_IDX kick window across a u16 wrap (Linux
/// `virtqueue_kick_prepare_split`): `old_idx` must be the avail index
/// at the previous check, not at the previous kick. With the old
/// "last kick" bookkeeping, 65534 un-kicked adds wrap the window down
/// to one entry and the `avail_event` the device then publishes is
/// missed, so the queue stalls once it fills.
fn smoke_virtqueue_event_idx_window_survives_wrap() -> TestResult {
    let Some((buf, mut q)) = make_queue() else {
        return TestResult::Skip("alloc_coherent failed");
    };
    q.set_event_idx(true);
    // Device idle, wants a kick at avail index 0: the first add kicks.
    if !set_avail_event(&buf, 0) {
        return TestResult::Fail("layout");
    }
    if cycle(&mut q, true) != Some(true) {
        return TestResult::Fail("first add did not kick at avail_event 0");
    }
    // Device busy-polling, never asking again: 65534 adds, each
    // checked, none of which crosses avail_event 0. avail_idx ends at
    // 65535.
    for _ in 0..65534u32 {
        match cycle(&mut q, true) {
            Some(false) => {}
            Some(true) => return TestResult::Fail("kick while avail_event not crossed"),
            None => return TestResult::Fail("busy-poll cycle failed"),
        }
    }
    // Device goes idle and asks for a kick at the next entry (65535).
    // A burst of three adds crosses it; the check must kick.
    set_avail_event(&buf, 65535);
    let mut heads = [0u16; 3];
    for h in heads.iter_mut() {
        let Some(head) = q.add_buffer(&[desc()]) else {
            return TestResult::Fail("burst add failed");
        };
        *h = head;
    }
    if !q.needs_kick() {
        return TestResult::Fail("missed avail_event after u16 wrap (stale old_idx)");
    }
    for h in heads {
        if !q.free_chain(h as u32) {
            return TestResult::Fail("burst free failed");
        }
    }
    // A window of 65535 unchecked adds cannot be expressed in u16:
    // the next check must kick even though avail_event sits on the one
    // u16 index those adds did not publish (avail_idx runs 2..=0 mod
    // 65536, so 1 is outside) — Linux kicks at
    // `num_added == (1 << 16) - 1`.
    set_avail_event(&buf, 1);
    for _ in 0..65535u32 {
        if cycle(&mut q, false).is_none() {
            return TestResult::Fail("unchecked cycle failed");
        }
    }
    if !q.needs_kick() {
        return TestResult::Fail("no forced kick after 65535 unchecked adds");
    }
    // The forced check closed the window: with the device busy again
    // (avail_event behind), one more add must not kick.
    set_avail_event(&buf, 0);
    if cycle(&mut q, true) != Some(false) {
        return TestResult::Fail("kick after forced kick without crossing avail_event");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/queue",
    smoke_virtqueue_event_idx_window_survives_wrap
);

/// Complete descriptor `id` with `len` written bytes, as the device does:
/// used element `slot`, then the used index past it.
fn complete(buf: &DmaBuffer, slot: u16, id: u32, len: u32) -> bool {
    let Some(layout) = VirtqueueLayout::new(CAPACITY, buf) else {
        return false;
    };
    let ring = layout.used_ptr().cast::<u8>();
    let at = 4 + usize::from(slot % CAPACITY) * 8;
    // SAFETY: the used ring lies inside the DMA page `buf` owns, with
    // CAPACITY 8-byte elements after its 4-byte header.
    unsafe {
        core::ptr::write_volatile(ring.add(at).cast::<[u32; 2]>(), [id, len]);
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        core::ptr::write_volatile(ring.add(2).cast::<u16>(), slot.wrapping_add(1));
    }
    true
}

/// The ring is written through the buffer's CPU mapping, and the device is
/// given its DMA address. Two pages stand for the two views, as they are two
/// addresses behind an IOMMU: what the queue writes must land in the CPU's,
/// never at the device address taken for a physical one.
fn smoke_virtqueue_uses_each_address_on_its_own_side() -> TestResult {
    let (Ok(mut device_view), Ok(cpu_view)) = (
        alloc_coherent(4096, DomainId::HOST),
        alloc_coherent(4096, DomainId::HOST),
    ) else {
        return TestResult::Skip("alloc_coherent failed");
    };
    device_view.as_mut_slice().fill(0x5a);
    let device_page = device_view.phys_addr().raw();
    // SAFETY: both pages are owned here, outlive the pool and its buffer, and
    // no device is told of either, so nothing depends on their being one.
    let pool = unsafe {
        CoherentPool::from_mapping(device_page, cpu_view.cpu_mut_ptr::<u8>() as usize, 4096)
    };
    let Ok(pool) = pool else {
        return TestResult::Fail("pool over an owned page");
    };
    let dma = DmaDevice::new(DmaCoherence::NonCoherent, Some(pool), None);
    let Ok(ring) = narf_io::dma_alloc_coherent(&dma, 4096, DomainId::HOST) else {
        return TestResult::Skip("pool allocation refused");
    };
    let Some(layout) = VirtqueueLayout::new(CAPACITY, &ring) else {
        return TestResult::Fail("layout");
    };
    if layout.desc_table().raw() != device_page {
        return TestResult::Fail("the device was not given the DMA address");
    }
    // SAFETY: `ring` outlives the queue and carries no other one.
    let mut q = unsafe { Virtqueue::new(layout) };
    let Some(head) = q.add_buffer(&[desc()]) else {
        return TestResult::Fail("add_buffer failed");
    };
    if read_desc(&cpu_view, head).addr != desc().addr {
        return TestResult::Fail("the descriptor is not in the CPU's view");
    }
    if device_view.as_slice().iter().any(|b| *b != 0x5a) {
        return TestResult::Fail("the CPU wrote through the device address");
    }
    // A ring that does not fit its buffer has no layout.
    if VirtqueueLayout::new(256, &ring).is_some() {
        return TestResult::Fail("a ring larger than its page was laid out");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/queue",
    smoke_virtqueue_uses_each_address_on_its_own_side
);

/// The entropy buffer stays with the queue: the device always has a request for
/// it or its bytes wait there, and a late answer serves whoever reads next.
fn smoke_virtio_rng_request_outlives_its_reader() -> TestResult {
    let Some((ring, queue)) = make_queue() else {
        return TestResult::Skip("alloc_coherent failed");
    };
    let Ok(buf) = alloc_coherent(4096, DomainId::HOST) else {
        return TestResult::Skip("alloc_coherent failed");
    };
    let entropy = buf.dma_addr().raw();
    let entropy_cpu = buf.cpu_mut_ptr::<[u8; 64]>();
    let mut rng = EntropyQueue::new(queue, buf);
    let kicks = core::cell::Cell::new(0);
    let kick = || kicks.set(kicks.get() + 1);
    let mut out = [0u8; 48];
    // The first look makes the request, the others wait for it.
    for _ in 0..4 {
        if !matches!(rng.ready(kick), Ok(false)) || !matches!(rng.read(&mut out, kick), Ok(0)) {
            return TestResult::Fail("bytes the device never wrote");
        }
    }
    let request = read_desc(&ring, 0);
    if kicks.get() != 1 || request.addr != entropy || request.len != 64 {
        return TestResult::Fail("a waiting read posted another request");
    }

    // The device answers after the reader gave up, and claims too much.
    // SAFETY: the entropy buffer is a page that `rng` owns.
    unsafe {
        entropy_cpu.write_volatile([0xa5; 64]);
    }
    if !complete(&ring, 0, 0, 9999) {
        return TestResult::Fail("layout");
    }
    if !matches!(rng.ready(kick), Ok(true))
        || !matches!(rng.read(&mut out, kick), Ok(48))
        || out != [0xa5; 48]
        || kicks.get() != 1
    {
        return TestResult::Fail("the late answer did not serve the next read");
    }
    // The rest waits for the next reader. Reading the last of it asks for more.
    out = [0; 48];
    if !matches!(rng.read(&mut out, kick), Ok(16))
        || out[..16] != [0xa5; 16]
        || out[16..] != [0; 32]
        || kicks.get() != 2
        || !matches!(rng.ready(kick), Ok(false))
    {
        return TestResult::Fail("the rest of the answer");
    }

    // An empty answer is no data, and the device is asked again.
    if !complete(&ring, 1, 0, 0) || !matches!(rng.ready(kick), Ok(false)) || kicks.get() != 3 {
        return TestResult::Fail("an empty answer ended the wait");
    }
    if read_desc(&ring, 0).addr != entropy
        || !complete(&ring, 2, 0, 3)
        || !matches!(rng.read(&mut out, kick), Ok(3))
        || out[..3] != [0; 3]
        || kicks.get() != 4
    {
        return TestResult::Fail("a short answer");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/rng-pci",
    smoke_virtio_rng_request_outlives_its_reader
);

/// Registers in memory that take what is written. Each half of the features
/// reads as 1, which is `VIRTIO_F_VERSION_1` in the high one.
fn make_registers() -> Option<(DmaBuffer, VirtioRegion)> {
    let page = alloc_coherent(4096, DomainId::HOST).ok()?;
    let virt = page.cpu_ptr::<u8>() as u64;
    let region = VirtioRegion {
        region: narf_bus::MmioRegion {
            phys: page.phys_addr(),
            virt,
            len: 4096,
            kind: narf_bus::BarKind::Mmio32 {
                prefetchable: false,
            },
        },
        virt,
        offset: 0,
        length: 4096,
    };
    // SAFETY: registers inside the page, which nobody else uses.
    unsafe {
        region.write32(CC_DEVICE_FEATURE, 1);
        region.write16(CC_QUEUE_SIZE, CAPACITY);
        region.write16(CC_QUEUE_MSIX_VECTOR, 3);
        region.write16(CC_MSIX_CONFIG, 2);
        region.write8(CC_DEVICE_STATUS, 0xf);
    }
    Some((page, region))
}

/// `virtio_device_freeze` and `virtio_device_restore`: the device is reset and
/// the driver has no queue, then the device gets the same queue, empty, with the
/// same vectors.
fn smoke_virtio_sleep_parks_the_queues() -> TestResult {
    let (Some((ring, mut queue)), Some((_page, common))) = (make_queue(), make_registers()) else {
        return TestResult::Skip("alloc_coherent failed");
    };
    if queue.add_buffer(&[desc(), desc()]).is_none() {
        return TestResult::Fail("add_buffer failed");
    }
    let slot = QueueSlot::new(Some(queue));
    let missing = QueueSlot::new(None);
    let slots = [(0, &slot), (1, &missing)];
    // SAFETY: registers in memory of this test.
    let Ok(parked) = (unsafe { park(&common, &slots) }) else {
        return TestResult::Fail("park failed");
    };
    // SAFETY: as above.
    if unsafe { common.read8(CC_DEVICE_STATUS) } != 0 || slot.lock().is_some() {
        return TestResult::Fail("the device still has its queue");
    }
    // SAFETY: as above; the reset of a device clears these.
    unsafe {
        common.write16(CC_QUEUE_MSIX_VECTOR, 0xffff);
        common.write16(CC_MSIX_CONFIG, 0xffff);
        common.write16(CC_QUEUE_ENABLE, 0);
    }
    // SAFETY: as above; `ring` holds the queue.
    if unsafe { unpark(&common, 1 << crate::VIRTIO_F_VERSION_1, parked, &slots) }.is_err() {
        return TestResult::Fail("unpark failed");
    }
    // SAFETY: as above.
    let programmed = unsafe {
        common.read8(CC_DEVICE_STATUS) == 0xf
            && common.read16(CC_MSIX_CONFIG) == 2
            && common.read16(CC_QUEUE_MSIX_VECTOR) == 3
            && common.read16(CC_QUEUE_ENABLE) == 1
            && common.read32(CC_QUEUE_DESC) == ring.dma_addr().raw() as u32
    };
    if !programmed {
        return TestResult::Fail("the device is not as it was");
    }
    if missing.lock().is_some() {
        return TestResult::Fail("a queue from nowhere");
    }
    // Room for as many descriptors as in a new queue.
    let mut slot = slot.lock();
    let Some(queue) = slot.as_mut() else {
        return TestResult::Fail("the driver has no queue");
    };
    if queue.add_buffer(&[desc(); CAPACITY as usize]).is_none() {
        return TestResult::Fail("the queue still holds the old request");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/virtio/sleep", smoke_virtio_sleep_parks_the_queues);

/// A device that comes back without a feature that it had is not used again.
fn smoke_virtio_sleep_refuses_lost_features() -> TestResult {
    let (Some((_ring, queue)), Some((_page, common))) = (make_queue(), make_registers()) else {
        return TestResult::Skip("alloc_coherent failed");
    };
    let slot = QueueSlot::new(Some(queue));
    let slots = [(0, &slot)];
    let features = (1 << crate::VIRTIO_F_VERSION_1) | (1 << 5);
    // SAFETY: registers in memory of this test.
    let refused = unsafe {
        park(&common, &slots).is_ok_and(|parked| unpark(&common, features, parked, &slots).is_err())
    };
    if !refused || slot.lock().is_some() {
        return TestResult::Fail("a device without its features is in use");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/sleep",
    smoke_virtio_sleep_refuses_lost_features
);

/// A sleep waits for the requests in progress, and lets none begin.
fn smoke_virtio_sleep_waits_for_users() -> TestResult {
    let users = Users::new();
    let Some(user) = users.enter() else {
        return TestResult::Fail("a request was refused");
    };
    if users.close(2) {
        return TestResult::Fail("closed with a request in progress");
    }
    if users.enter().is_none() {
        return TestResult::Fail("still closed after a failed sleep");
    }
    drop(user);
    if !users.close(2) || users.enter().is_some() {
        return TestResult::Fail("a request began in the sleep");
    }
    if users.enter_by(narf_time::Deadline::after_ms(2)).is_some() {
        return TestResult::Fail("a request did not wait for the sleep to end");
    }
    users.open();
    if users.enter_by(narf_time::Deadline::after_ms(2)).is_none() {
        return TestResult::Fail("still closed after the sleep");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/virtio/sleep", smoke_virtio_sleep_waits_for_users);

/// QEMU's devices answer again after a sleep.
fn smoke_virtio_sleep_live_devices() -> TestResult {
    let mut seen = false;
    if crate::rng_pci::is_probed() {
        seen = true;
        let slept =
            crate::rng_pci::with_controller(|rng| rng.freeze().is_ok() && rng.restore().is_ok());
        let mut bytes = [0u8; 16];
        let answered = narf_scheduler::responsive_spin_until(
            || {
                crate::rng_pci::with_controller(|rng| rng.data_ready())
                    .is_some_and(|ready| matches!(ready, Ok(true)))
            },
            narf_time::Deadline::after_ms(1_000),
        );
        if slept != Some(true) || !answered {
            return TestResult::Fail("virtio-rng after a sleep");
        }
        let read = crate::rng_pci::with_controller(|rng| rng.read_bytes(&mut bytes));
        if !matches!(read, Some(Ok(n)) if n > 0) {
            return TestResult::Fail("virtio-rng gave no bytes after a sleep");
        }
    }
    if crate::blk_pci::is_probed() {
        seen = true;
        let ok = crate::blk_pci::with_controller(|blk| {
            let mut before = [0u8; 512];
            let mut after = [0u8; 512];
            blk.read_sector(0, &mut before).is_ok()
                && blk.freeze().is_ok()
                && blk.restore().is_ok()
                && blk.read_sector(0, &mut after).is_ok()
                && before == after
        });
        if ok != Some(true) {
            return TestResult::Fail("virtio-blk after a sleep");
        }
    }
    if seen {
        TestResult::Pass
    } else {
        TestResult::Skip("no virtio device")
    }
}
kernel_test_in!("drivers/virtio/sleep", smoke_virtio_sleep_live_devices);

/// A request that timed out is still the device's: its descriptors and its
/// buffer may not be reused before the device returns the chain, and the late
/// completion must not pass for another request's.
fn smoke_virtqueue_keeps_an_abandoned_request_for_the_device() -> TestResult {
    let (Some((buf, mut q)), Ok(data)) = (make_queue(), alloc_coherent(4096, DomainId::HOST))
    else {
        return TestResult::Skip("alloc_coherent failed");
    };
    let data = Arc::new(data);
    let Some(late) = q.add_buffer(&[desc()]) else {
        return TestResult::Fail("add_buffer failed");
    };
    q.abandon(late, Some(data.clone()));
    if !q.has_abandoned() || q.abandoned_returned() {
        return TestResult::Fail("the device had not returned the chain");
    }
    let Some(next) = q.add_buffer(&[desc()]) else {
        return TestResult::Fail("second add_buffer failed");
    };
    if next == late {
        return TestResult::Fail("a descriptor of a live request was reused");
    }
    if !complete(&buf, 0, u32::from(late), 7) || !complete(&buf, 1, u32::from(next), 9) {
        return TestResult::Fail("could not play the device");
    }
    if q.poll_used() != Some((u32::from(next), 9)) || q.poll_used().is_some() {
        return TestResult::Fail("the late completion was reported");
    }
    if q.has_abandoned() || !q.free_chain(u32::from(next)) || q.free_chain(u32::from(late)) {
        return TestResult::Fail("the late chain was not taken back once");
    }
    if Arc::strong_count(&data) != 2 {
        return TestResult::Fail("the buffer was freed under the queue's lock");
    }
    let queue = IrqSafeSpinLock::new(Some(q));
    if !settle_abandoned(&queue) || Arc::strong_count(&data) != 1 {
        return TestResult::Fail("the returned buffer was not freed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/queue",
    smoke_virtqueue_keeps_an_abandoned_request_for_the_device
);

/// Several IOMMU requests are with the device at once, each in memory of its
/// own: the answers go to their submitters in whatever order they come, and
/// one that nobody waits for any more keeps its memory until the device
/// returns it.
fn smoke_virtio_iommu_requests_do_not_share_memory() -> TestResult {
    let (Some((ring, queue)), Ok(pool)) = (make_queue(), alloc_coherent(4096, DomainId::HOST))
    else {
        return TestResult::Skip("alloc_coherent failed");
    };
    let (pool_dma, pool_cpu) = (pool.dma_addr().raw(), pool.cpu_mut_ptr::<u8>());
    let mut requests = RequestQueue::new(queue, pool, 0);
    // The device's side: the status goes where the second descriptor points.
    let answer = |slot: u16, head: u16, status: u8| {
        let tail = read_desc(&ring, read_desc(&ring, head).next).addr - pool_dma;
        // SAFETY: the queue put the tail in the pool page, which `requests`
        // owns.
        unsafe { pool_cpu.add(tail as usize).write_volatile(status) };
        complete(&ring, slot, u32::from(head), 4)
    };
    // The free list hands descriptors out in order, two to a request.
    let (Some(first), Some(second)) = (requests.send(&[1; 20]), requests.send(&[2; 36])) else {
        return TestResult::Fail("two requests did not fit");
    };
    if first == second || read_desc(&ring, 0).addr == read_desc(&ring, 2).addr {
        return TestResult::Fail("two requests share memory");
    }
    if !answer(0, 2, STATUS_OK) || requests.take(first).is_some() {
        return TestResult::Fail("an answer went to another request");
    }
    if requests.take(second) != Some(STATUS_OK) || requests.take(second).is_some() {
        return TestResult::Fail("the answer was not given once");
    }
    // The first one's submitter gives up, and the device answers late.
    requests.abandon(first);
    let Some(third) = requests.send(&[3; 20]) else {
        return TestResult::Fail("a third request did not fit");
    };
    if third == first {
        return TestResult::Fail("memory of a live request was reused");
    }
    if !answer(1, 0, STATUS_IOERR) || requests.take(third).is_some() {
        return TestResult::Fail("the late answer was taken for another's");
    }
    if requests.send(&[4; 20]) != Some(first) {
        return TestResult::Fail("the returned slot was not given back");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/iommu_pci",
    smoke_virtio_iommu_requests_do_not_share_memory
);

/// The answer to a PROBE is the properties of its own endpoint and the status
/// behind them. One that nobody waits for any more is not taken for the next.
fn smoke_virtio_iommu_probe_returns_its_properties() -> TestResult {
    const PROBE_SIZE: usize = 512;
    let (Some((ring, queue)), Ok(pool)) = (
        make_queue(),
        alloc_coherent(POOL_LEN + probe_area(PROBE_SIZE as u32), DomainId::HOST),
    ) else {
        return TestResult::Skip("alloc_coherent failed");
    };
    let (pool_dma, pool_cpu) = (pool.dma_addr().raw(), pool.cpu_mut_ptr::<u8>());
    let mut requests = RequestQueue::new(queue, pool, PROBE_SIZE as u32);
    let Some(slot) = requests.send_probe(0x0403_0201) else {
        return TestResult::Fail("a probe did not fit");
    };
    // The device's side.
    let request = read_desc(&ring, 0);
    let answer = read_desc(&ring, request.next);
    if request.len != 72
        || request.flags != VIRTQ_DESC_F_NEXT
        || answer.len as usize != PROBE_SIZE + 4
        || answer.flags != VIRTQ_DESC_F_WRITE
        || request.addr + u64::from(request.len) > answer.addr
    {
        return TestResult::Fail("the chain is not a PROBE");
    }
    let write = |at: usize, byte: u8| {
        let offset = (answer.addr - pool_dma) as usize + at;
        // SAFETY: the queue put the answer in the pool, which `requests` owns,
        // and `at` is inside it.
        unsafe { pool_cpu.add(offset).write_volatile(byte) };
    };
    write(0, 0x11);
    write(PROBE_SIZE - 1, 0x22);
    write(PROBE_SIZE, STATUS_OK);
    // Another request goes on meanwhile, but no second probe.
    if requests.send_probe(1).is_some() || requests.send(&[1; 20]).is_none() {
        return TestResult::Fail("the slot of a probe is not its own");
    }
    let mut properties = [0xff_u8; PROBE_SIZE];
    if requests.take_probe(slot, &mut properties).is_some() {
        return TestResult::Fail("an answer that the device did not give");
    }
    if !complete(&ring, 0, 0, PROBE_SIZE as u32 + 4)
        || requests.take_probe(slot, &mut properties) != Some(STATUS_OK)
    {
        return TestResult::Fail("the answer was not given");
    }
    if properties[0] != 0x11 || properties[1] != 0 || properties[PROBE_SIZE - 1] != 0x22 {
        return TestResult::Fail("the properties are not the device's");
    }
    // The next endpoint has none, and its submitter gives up.
    if requests.send_probe(2) != Some(slot) {
        return TestResult::Fail("the slot was not given back");
    }
    // SAFETY: as in `write`.
    let left = unsafe {
        pool_cpu
            .add((answer.addr - pool_dma) as usize)
            .read_volatile()
    };
    if left != 0 {
        return TestResult::Fail("the last endpoint's properties are still there");
    }
    requests.abandon(slot);
    if requests.send_probe(3).is_some() {
        return TestResult::Fail("memory of a live request was reused");
    }
    // The descriptors that came back last were taken first: 0 and 1 again.
    if !complete(&ring, 1, 0, 4) || requests.send_probe(3) != Some(slot) {
        return TestResult::Fail("the returned slot was not given back");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/iommu_pci",
    smoke_virtio_iommu_probe_returns_its_properties
);

/// The IOMMU has buffers to report refused DMA in from the start, gets each of
/// them back once it is read, and what it writes is told apart from an event
/// that is no fault.
fn smoke_virtio_iommu_reports_faults() -> TestResult {
    let (Some((ring, queue)), Ok(pool)) = (make_queue(), alloc_coherent(4096, DomainId::HOST))
    else {
        return TestResult::Skip("alloc_coherent failed");
    };
    let (pool_dma, pool_cpu) = (pool.dma_addr().raw(), pool.cpu_mut_ptr::<u8>());
    let mut events = EventQueue::new(queue, pool);
    for id in 0..CAPACITY {
        let posted = read_desc(&ring, id);
        if posted.len as usize != Fault::WIRE_SIZE || posted.flags != VIRTQ_DESC_F_WRITE {
            return TestResult::Fail("the device has no buffer for an event");
        }
    }
    if events.take().is_some() {
        return TestResult::Fail("a fault nobody reported");
    }
    // The device's side: write the event where descriptor `id` points.
    let report = |slot: u16, id: u16, event: &[u8; Fault::WIRE_SIZE], len: u32| {
        let at = (read_desc(&ring, id).addr - pool_dma) as usize;
        // SAFETY: the queue put the buffer in the pool page, which `events`
        // owns.
        unsafe {
            pool_cpu
                .add(at)
                .cast::<[u8; Fault::WIRE_SIZE]>()
                .write_volatile(*event)
        };
        complete(&ring, slot, u32::from(id), len)
    };
    let mut event = [0u8; Fault::WIRE_SIZE];
    event[0] = 2;
    event[4..8].copy_from_slice(&0x102u32.to_le_bytes());
    event[8..12].copy_from_slice(&0x18u32.to_le_bytes());
    event[16..24].copy_from_slice(&0x1_2345_6000u64.to_le_bytes());
    let mut other = event;
    other[1] = 1;
    // One that is no fault, one that is too long, and the fault.
    if !report(0, 3, &other, 24) || !report(1, 1, &event, 25) || !report(2, 5, &event, 24) {
        return TestResult::Fail("layout");
    }
    let Some(fault) = events.take() else {
        return TestResult::Fail("the fault was lost");
    };
    if alloc::format!("{fault}") != "page fault from EP 24 at 0x123456000 [W]" {
        return TestResult::Fail("the fault reads differently");
    }
    if events.take().is_some() {
        return TestResult::Fail("one report gave two faults");
    }
    // Every buffer is with the device again, for more events than it has.
    for round in 3..3 + 2 * CAPACITY {
        if !report(round, 5, &event, 24) || events.take() != Some(fault) {
            return TestResult::Fail("a buffer did not go back to the device");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/virtio/iommu_pci",
    smoke_virtio_iommu_reports_faults
);
