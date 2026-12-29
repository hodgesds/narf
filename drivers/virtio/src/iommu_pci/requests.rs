// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md. The wire form follows Linux v7.4
// `include/uapi/linux/virtio_iommu.h`; the request queue has the role of
// `viommu_send_req_sync` in `drivers/iommu/virtio-iommu.c`.

//! Requests of virtio-iommu: their wire form (VirtIO 1.2 §5.13.6) and the
//! queue that carries them.

use alloc::vec::Vec;

use narf_io::iommu::ReservedRange;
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

/// The device-readable part of `struct virtio_iommu_req_probe`. The device
/// writes the endpoint's properties behind it, as many bytes as its
/// configuration says, and the tail behind those.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ReqProbe {
    pub endpoint: u32,
}

impl ReqProbe {
    pub const WIRE_SIZE: usize = 72;

    pub fn encode(&self) -> [u8; Self::WIRE_SIZE] {
        encode(IommuOp::Probe, &[&self.endpoint.to_le_bytes()])
    }
}

/// `VIRTIO_IOMMU_PROBE_T_*`, in the low twelve bits of a property's type.
const PROPERTY_NONE: u16 = 0;
const PROPERTY_RESV_MEM: u16 = 1;
const PROPERTY_MASK: u16 = 0xfff;
/// `VIRTIO_IOMMU_RESV_MEM_T_MSI`. Every other subtype is plainly reserved.
const RESV_MEM_MSI: u8 = 1;

/// The addresses that the answer to a PROBE says the endpoint may not use
/// (Linux `viommu_probe_endpoint` and `viommu_add_resv_mem`). `None` if a
/// property is cut off or names no range: then nobody knows what the endpoint
/// cannot use, and it must not get DMA addresses.
///
/// A property is a type and a length of two bytes each, and `length` bytes. A
/// range is `struct virtio_iommu_probe_resv_mem`: the subtype, three reserved
/// bytes, the first address and the last one. A property of another type is
/// passed over.
pub fn reserved_ranges(properties: &[u8]) -> Option<Vec<ReservedRange>> {
    let mut ranges = Vec::new();
    let mut rest = properties;
    while let [t0, t1, l0, l1, values @ ..] = rest {
        let kind = u16::from_le_bytes([*t0, *t1]) & PROPERTY_MASK;
        if kind == PROPERTY_NONE {
            break;
        }
        let len = usize::from(u16::from_le_bytes([*l0, *l1]));
        let value = values.get(..len)?;
        if kind == PROPERTY_RESV_MEM {
            let address = |at: usize| -> Option<u64> {
                let bytes = value.get(at..at + 8)?;
                Some(u64::from_le_bytes(bytes.try_into().ok()?))
            };
            let range = ReservedRange {
                start: address(4)?,
                last: address(12)?,
                msi: value[0] == RESV_MEM_MSI,
            };
            if range.last < range.start {
                return None;
            }
            ranges.push(range);
        }
        rest = &values[len..];
    }
    Some(ranges)
}

/// `struct virtio_iommu_req_tail`: the status, then three reserved bytes. The
/// device writes it into a descriptor of its own behind the request.
const TAIL_LEN: u32 = 4;
/// `VIRTIO_IOMMU_S_OK`.
pub const STATUS_OK: u8 = 0;
/// `VIRTIO_IOMMU_S_IOERR`: also what a request reads as that the device
/// returned without a status, as in Linux.
pub const STATUS_IOERR: u8 = 1;
/// `VIRTIO_IOMMU_S_INVAL`: for a MAP, among others, that there is a mapping
/// already.
pub const STATUS_INVAL: u8 = 4;
/// `VIRTIO_IOMMU_S_NOENT`: the device has no such domain or endpoint.
pub const STATUS_NOENT: u8 = 6;

/// Bytes of the pool that one request takes, its tail in the last
/// [`TAIL_LEN`].
const SLOT_LEN: usize = 128;
const TAIL_AT: usize = SLOT_LEN - TAIL_LEN as usize;
/// Bytes of the pool that [`RequestQueue::new`] wants.
pub(crate) const POOL_LEN: usize = 4096;
const SLOTS: usize = POOL_LEN / SLOT_LEN;
/// The slot of the PROBE request, whose answer fits in none of the others. It
/// lies behind them.
const PROBE_SLOT: usize = SLOTS;
/// Most bytes of properties that are taken ([`probe_area`]). QEMU has 512.
pub(crate) const MAX_PROBE_SIZE: u32 = 0x8000;

/// Bytes that the slot of a PROBE needs behind the [`POOL_LEN`] others, for a
/// device whose properties take `probe_size` bytes.
pub(crate) const fn probe_area(probe_size: u32) -> usize {
    ReqProbe::WIRE_SIZE + probe_size as usize + TAIL_LEN as usize
}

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
    slots: [Slot; SLOTS + 1],
    /// Bytes of properties in the answer to a PROBE.
    probe_size: u32,
}

/// Where a request lies in the pool.
struct Place {
    request: u64,
    /// What the device writes: the properties, if it is a PROBE, and the tail.
    answer: u64,
    answer_len: u32,
}

impl Place {
    fn tail(&self) -> u64 {
        self.answer + u64::from(self.answer_len - TAIL_LEN)
    }
}

impl RequestQueue {
    /// `pool` has [`POOL_LEN`] and [`probe_area`] bytes, and was allocated for
    /// the device of `queue`, whose configuration says `probe_size`.
    pub(crate) fn new(queue: Virtqueue, pool: DmaBuffer, probe_size: u32) -> Self {
        Self {
            queue,
            pool,
            slots: [Slot::Free; SLOTS + 1],
            probe_size,
        }
    }

    fn place(&self, slot: usize) -> Place {
        let request = (slot * SLOT_LEN) as u64;
        if slot == PROBE_SLOT {
            Place {
                request,
                answer: request + ReqProbe::WIRE_SIZE as u64,
                answer_len: self.probe_size + TAIL_LEN,
            }
        } else {
            Place {
                request,
                answer: request + TAIL_AT as u64,
                answer_len: TAIL_LEN,
            }
        }
    }

    /// Put `request` on the queue, for the caller to tell the device. Returns
    /// its slot, or `None` if there is no room until the device returns one.
    pub(crate) fn send(&mut self, request: &[u8]) -> Option<usize> {
        if request.len() > TAIL_AT {
            return None;
        }
        self.collect();
        let slot = self.slots[..SLOTS].iter().position(|s| *s == Slot::Free)?;
        self.post(slot, request)
    }

    /// As [`send`](Self::send), for a PROBE of `endpoint`. There is room for
    /// one at a time.
    pub(crate) fn send_probe(&mut self, endpoint: u32) -> Option<usize> {
        self.collect();
        if self.slots[PROBE_SLOT] != Slot::Free {
            return None;
        }
        // A device that writes fewer properties leaves none of the last
        // endpoint's behind them.
        let place = self.place(PROBE_SLOT);
        for offset in place.answer..place.tail() {
            // SAFETY: the answer lies in the pool, and is not the device's.
            unsafe { core::ptr::write_volatile(self.pool.cpu_mut_ptr_at::<u8>(offset), 0) };
        }
        self.post(PROBE_SLOT, &ReqProbe { endpoint }.encode())
    }

    /// Put `request` in `slot`, which is free and has room for it, and the
    /// slot on the queue.
    fn post(&mut self, slot: usize, request: &[u8]) -> Option<usize> {
        let place = self.place(slot);
        for (byte, offset) in request.iter().zip(place.request..) {
            // SAFETY: the request is shorter than the slot, which lies in the
            // pool and is not the device's.
            unsafe { core::ptr::write_volatile(self.pool.cpu_mut_ptr_at::<u8>(offset), *byte) };
        }
        let tail = place.tail();
        // SAFETY: the tail lies in the same slot.
        unsafe { core::ptr::write_volatile(self.pool.cpu_mut_ptr_at::<u8>(tail), STATUS_IOERR) };
        let head = self.queue.add_buffer(&[
            VirtqDesc {
                addr: self.pool.dma_addr_at(place.request).raw(),
                len: request.len() as u32,
                flags: 0,
                next: 0,
            },
            VirtqDesc {
                addr: self.pool.dma_addr_at(place.answer).raw(),
                len: place.answer_len,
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
        let tail = self.place(slot).tail();
        // SAFETY: the tail lies in the pool, and the device returned it.
        Some(unsafe { core::ptr::read_volatile(self.pool.cpu_ptr_at::<u8>(tail)) })
    }

    /// As [`take`](Self::take), for a request of
    /// [`send_probe`](Self::send_probe): the properties go to `properties`.
    pub(crate) fn take_probe(&mut self, slot: usize, properties: &mut [u8]) -> Option<u8> {
        let status = self.take(slot)?;
        let place = self.place(slot);
        for (byte, offset) in properties.iter_mut().zip(place.answer..place.tail()) {
            // SAFETY: the answer lies in the pool, and the device returned it.
            *byte = unsafe { core::ptr::read_volatile(self.pool.cpu_ptr_at::<u8>(offset)) };
        }
        Some(status)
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
