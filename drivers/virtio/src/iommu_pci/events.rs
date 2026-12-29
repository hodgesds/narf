// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md. The wire form follows Linux v7.4
// `include/uapi/linux/virtio_iommu.h`; the queue has the role of
// `viommu_fill_evtq` and `viommu_event_handler` in
// `drivers/iommu/virtio-iommu.c`.

//! Events of virtio-iommu: DMA of another device that the IOMMU refused.

use narf_io::DmaBuffer;

use crate::queue::{VirtqDesc, Virtqueue, VIRTQ_DESC_F_WRITE};

/// `VIRTIO_IOMMU_FAULT_R_*`: why the access was refused.
const REASON_DOMAIN: u8 = 1;
const REASON_MAPPING: u8 = 2;
/// `VIRTIO_IOMMU_FAULT_F_*`.
const FAULT_READ: u32 = 1 << 0;
const FAULT_WRITE: u32 = 1 << 1;
const FAULT_EXEC: u32 = 1 << 2;
const FAULT_ADDRESS: u32 = 1 << 8;

/// `struct virtio_iommu_fault`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Fault {
    pub reason: u8,
    pub flags: u32,
    pub endpoint: u32,
    pub address: u64,
}

impl Fault {
    pub const WIRE_SIZE: usize = 24;

    /// `None` for an event that is no fault: the three bytes after the reason
    /// are zero in one.
    pub fn decode(raw: &[u8; Self::WIRE_SIZE]) -> Option<Self> {
        let word = |at: usize| u32::from_le_bytes([raw[at], raw[at + 1], raw[at + 2], raw[at + 3]]);
        if word(0) >> 8 != 0 {
            return None;
        }
        Some(Self {
            reason: raw[0],
            flags: word(4),
            endpoint: word(8),
            address: u64::from(word(16)) | (u64::from(word(20)) << 32),
        })
    }
}

impl core::fmt::Display for Fault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let reason = match self.reason {
            REASON_DOMAIN => "domain",
            REASON_MAPPING => "page",
            _ => "unknown",
        };
        write!(f, "{reason} fault from EP {}", self.endpoint)?;
        if self.flags & FAULT_ADDRESS == 0 {
            return Ok(());
        }
        write!(f, " at {:#x} [", self.address)?;
        for (flag, letter) in [(FAULT_READ, "R"), (FAULT_WRITE, "W"), (FAULT_EXEC, "X")] {
            if self.flags & flag != 0 {
                f.write_str(letter)?;
            }
        }
        f.write_str("]")
    }
}

/// Bytes of the pool that [`EventQueue::new`] wants.
pub(crate) const POOL_LEN: usize = 4096;
/// Buffers on the queue at most.
const EVENTS: usize = 64;
const _: () = assert!(EVENTS * Fault::WIRE_SIZE <= POOL_LEN);

/// The event queue and its buffers, which are with the device but for the
/// moment in which one is read.
#[derive(Debug)]
pub(crate) struct EventQueue {
    queue: Virtqueue,
    pool: DmaBuffer,
    /// Which buffer the chain with a head has.
    buffers: [u8; EVENTS],
}

impl EventQueue {
    /// `pool` has [`POOL_LEN`] bytes, and was allocated for the device of
    /// `queue`, which has at most [`EVENTS`] descriptors. The buffers are on
    /// the queue afterwards, for the caller to tell the device.
    pub(crate) fn new(queue: Virtqueue, pool: DmaBuffer) -> Self {
        let mut events = Self {
            queue,
            pool,
            buffers: [0; EVENTS],
        };
        for buffer in 0..EVENTS as u8 {
            if !events.post(buffer) {
                break;
            }
        }
        events
    }

    /// Put a buffer on the queue. False if the queue is full.
    fn post(&mut self, buffer: u8) -> bool {
        let at = u64::from(buffer) * Fault::WIRE_SIZE as u64;
        let Some(head) = self.queue.add_buffer(&[VirtqDesc {
            addr: self.pool.dma_addr_at(at).raw(),
            len: Fault::WIRE_SIZE as u32,
            flags: VIRTQ_DESC_F_WRITE,
            next: 0,
        }]) else {
            return false;
        };
        self.buffers[usize::from(head) % EVENTS] = buffer;
        true
    }

    /// Whether the device wants to hear of the buffers posted since the last
    /// time this was asked.
    pub(crate) fn needs_kick(&mut self) -> bool {
        self.queue.needs_kick()
    }

    /// The next fault the device reported. Its buffer is on the queue again.
    pub(crate) fn take(&mut self) -> Option<Fault> {
        loop {
            let (id, len) = self.queue.poll_used()?;
            if !self.queue.free_chain(id) {
                continue;
            }
            let buffer = self.buffers[id as usize % EVENTS];
            let at = u64::from(buffer) * Fault::WIRE_SIZE as u64;
            // SAFETY: the buffer lies in the pool, and the device returned it.
            let raw = unsafe {
                core::ptr::read_volatile(self.pool.cpu_ptr_at::<[u8; Fault::WIRE_SIZE]>(at))
            };
            // There is room: the chain that had the buffer was just freed.
            let _ = self.post(buffer);
            if len as usize > Fault::WIRE_SIZE {
                continue;
            }
            if let Some(fault) = Fault::decode(&raw) {
                return Some(fault);
            }
        }
    }
}
