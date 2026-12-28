// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md. The wire form follows Linux v7.4
// `include/uapi/linux/virtio_iommu.h`; the request queue has the role of
// `viommu_send_req_sync` in `drivers/iommu/virtio-iommu.c`.

//! Requests of virtio-iommu: their wire form (VirtIO 1.2 §5.13.6) and the
//! queue that carries them.

use narf_io::DmaBuffer;

use crate::queue::{VirtqDesc, Virtqueue, VIRTQ_DESC_F_WRITE};

/// Request types (`VIRTIO_IOMMU_T_*`).
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IommuOp {
    Attach = 1,
    Detach = 2,
    Map = 3,
    Unmap = 4,
    Probe = 5,
}

impl IommuOp {
    pub fn from_raw(b: u8) -> Option<Self> {
        Some(match b {
            1 => Self::Attach,
            2 => Self::Detach,
            3 => Self::Map,
            4 => Self::Unmap,
            5 => Self::Probe,
            _ => return None,
        })
    }
}

/// Lay `fields` out one after the other behind the four-byte head that every
/// request starts with (`struct virtio_iommu_req_head`: the type, then three
/// reserved bytes). What no field covers is reserved, and zero.
fn encode<const N: usize>(op: IommuOp, fields: &[&[u8]]) -> [u8; N] {
    let mut out = [0u8; N];
    out[0] = op as u8;
    let mut at = 4;
    for field in fields {
        out[at..at + field.len()].copy_from_slice(field);
        at += field.len();
    }
    out
}

/// The device-readable part of `struct virtio_iommu_req_attach`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ReqAttach {
    pub domain: u32,
    pub endpoint: u32,
    /// `VIRTIO_IOMMU_ATTACH_F_*`.
    pub flags: u32,
}

impl ReqAttach {
    pub const WIRE_SIZE: usize = 20;

    pub fn encode(&self) -> [u8; Self::WIRE_SIZE] {
        encode(
            IommuOp::Attach,
            &[
                &self.domain.to_le_bytes(),
                &self.endpoint.to_le_bytes(),
                &self.flags.to_le_bytes(),
            ],
        )
    }
}

/// The device-readable part of `struct virtio_iommu_req_detach`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ReqDetach {
    pub domain: u32,
    pub endpoint: u32,
}

impl ReqDetach {
    pub const WIRE_SIZE: usize = 20;

    pub fn encode(&self) -> [u8; Self::WIRE_SIZE] {
        encode(
            IommuOp::Detach,
            &[&self.domain.to_le_bytes(), &self.endpoint.to_le_bytes()],
        )
    }
}

/// The device-readable part of `struct virtio_iommu_req_map`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ReqMap {
    pub domain: u32,
    pub virt_start: u64,
    /// The last address, not the one after it.
    pub virt_end: u64,
    pub phys_start: u64,
    /// `VIRTIO_IOMMU_MAP_F_*`.
    pub flags: u32,
}

impl ReqMap {
    pub const WIRE_SIZE: usize = 36;

    pub fn encode(&self) -> [u8; Self::WIRE_SIZE] {
        encode(
            IommuOp::Map,
            &[
                &self.domain.to_le_bytes(),
                &self.virt_start.to_le_bytes(),
                &self.virt_end.to_le_bytes(),
                &self.phys_start.to_le_bytes(),
                &self.flags.to_le_bytes(),
            ],
        )
    }
}

/// The device-readable part of `struct virtio_iommu_req_unmap`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ReqUnmap {
    pub domain: u32,
    pub virt_start: u64,
    /// The last address, not the one after it.
    pub virt_end: u64,
}

impl ReqUnmap {
    pub const WIRE_SIZE: usize = 28;

    pub fn encode(&self) -> [u8; Self::WIRE_SIZE] {
        encode(
            IommuOp::Unmap,
            &[
                &self.domain.to_le_bytes(),
                &self.virt_start.to_le_bytes(),
                &self.virt_end.to_le_bytes(),
            ],
        )
    }
}

/// `struct virtio_iommu_req_tail`: the status, then three reserved bytes. The
/// device writes it into a descriptor of its own behind the request.
const TAIL_LEN: u32 = 4;
/// `VIRTIO_IOMMU_S_OK`.
pub const STATUS_OK: u8 = 0;
/// `VIRTIO_IOMMU_S_IOERR`: also what a request reads as that the device
/// returned without a status, as in Linux.
pub const STATUS_IOERR: u8 = 1;

/// Bytes of the pool that one request takes, its tail in the last
/// [`TAIL_LEN`].
const SLOT_LEN: usize = 128;
const TAIL_AT: usize = SLOT_LEN - TAIL_LEN as usize;
/// Bytes of the pool that [`RequestQueue::new`] wants.
pub(crate) const POOL_LEN: usize = 4096;
const SLOTS: usize = POOL_LEN / SLOT_LEN;

/// Who a slot of the pool belongs to.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Slot {
    Free,
    /// The device, which has it as the chain with this head.
    Sent(u16),
    /// Its submitter, who has not read the status yet.
    Answered,
    /// As [`Sent`](Self::Sent), but nobody waits for the answer.
    Abandoned(u16),
}

/// The request queue and the memory of the requests on it.
///
/// Every request has a slot of its own, so several can be with the device at
/// once, the queue's lock covers no wait, and a request that took too long
/// keeps its memory until the device returns it.
#[derive(Debug)]
pub(crate) struct RequestQueue {
    queue: Virtqueue,
    pool: DmaBuffer,
    slots: [Slot; SLOTS],
}

impl RequestQueue {
    /// `pool` has [`POOL_LEN`] bytes, and was allocated for the device of
    /// `queue`.
    pub(crate) fn new(queue: Virtqueue, pool: DmaBuffer) -> Self {
        Self {
            queue,
            pool,
            slots: [Slot::Free; SLOTS],
        }
    }

    /// Put `request` on the queue, for the caller to tell the device. Returns
    /// its slot, or `None` if there is no room until the device returns one.
    pub(crate) fn send(&mut self, request: &[u8]) -> Option<usize> {
        if request.len() > TAIL_AT {
            return None;
        }
        self.collect();
        let slot = self.slots.iter().position(|s| *s == Slot::Free)?;
        let at = (slot * SLOT_LEN) as u64;
        let tail = at + TAIL_AT as u64;
        for (byte, offset) in request.iter().zip(at..) {
            // SAFETY: the request is shorter than the slot, which lies in the
            // pool and is not the device's.
            unsafe { core::ptr::write_volatile(self.pool.cpu_mut_ptr_at::<u8>(offset), *byte) };
        }
        // SAFETY: the tail lies in the same slot.
        unsafe { core::ptr::write_volatile(self.pool.cpu_mut_ptr_at::<u8>(tail), STATUS_IOERR) };
        let head = self.queue.add_buffer(&[
            VirtqDesc {
                addr: self.pool.dma_addr_at(at).raw(),
                len: request.len() as u32,
                flags: 0,
                next: 0,
            },
            VirtqDesc {
                addr: self.pool.dma_addr_at(tail).raw(),
                len: TAIL_LEN,
                flags: VIRTQ_DESC_F_WRITE,
                next: 0,
            },
        ])?;
        self.slots[slot] = Slot::Sent(head);
        Some(slot)
    }

    /// The status of the request in `slot`, once the device has answered it.
    /// The slot is free again then.
    pub(crate) fn take(&mut self, slot: usize) -> Option<u8> {
        self.collect();
        if self.slots[slot] != Slot::Answered {
            return None;
        }
        self.slots[slot] = Slot::Free;
        let tail = (slot * SLOT_LEN + TAIL_AT) as u64;
        // SAFETY: the tail lies in the pool, and the device returned it.
        Some(unsafe { core::ptr::read_volatile(self.pool.cpu_ptr_at::<u8>(tail)) })
    }

    /// The submitter of the request in `slot`, which [`take`](Self::take) has
    /// not answered, stops waiting. The slot stays the device's until it
    /// returns the request.
    pub(crate) fn abandon(&mut self, slot: usize) {
        self.slots[slot] = match self.slots[slot] {
            Slot::Sent(head) => Slot::Abandoned(head),
            _ => Slot::Free,
        };
    }

    /// Take back what the device has returned, whoever sent it.
    fn collect(&mut self) {
        while let Some((id, _)) = self.queue.poll_used() {
            if !self.queue.free_chain(id) {
                continue;
            }
            for slot in &mut self.slots {
                match *slot {
                    Slot::Sent(head) if u32::from(head) == id => *slot = Slot::Answered,
                    Slot::Abandoned(head) if u32::from(head) == id => *slot = Slot::Free,
                    _ => {}
                }
            }
        }
    }
}
