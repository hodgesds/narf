// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The SAP shared area: the control block and the four cyclic queues of
//! Linux `iwlwifi/mei/main.c` (`iwl_mei_init_shared_mem`,
//! `iwl_mei_write_cyclic_buf`, `iwl_mei_add_data_to_ring`,
//! `iwl_mei_read_from_q`, `iwl_mei_handle_sap_rx`,
//! `iwl_mei_host_to_me_data_pending`).
//!
//! The area is DMA memory CSME reads and writes concurrently. It is reached
//! only through [`SharedArea`], whose word accessors are `READ_ONCE` /
//! `WRITE_ONCE`. Every pointer CSME controls is bounds-checked before use;
//! a pointer past its queue refuses the operation, as Linux does.

extern crate alloc;

use alloc::vec::Vec;

use crate::sap::{self, Dir, Queue, SAP_CONTROL_BLOCK_ID};

/// CPU access to the shared area.
pub trait SharedArea: Send + Sync {
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// The bus address CSME reaches the area at.
    fn dma_addr(&self) -> u64;
    /// `READ_ONCE` of the little-endian word at `offset`.
    fn read_u32(&self, offset: usize) -> Option<u32>;
    /// `WRITE_ONCE` of the little-endian word at `offset`.
    fn write_u32(&self, offset: usize, value: u32) -> bool;
    fn read(&self, offset: usize, out: &mut [u8]) -> bool;
    fn write(&self, offset: usize, data: &[u8]) -> bool;
}

#[cfg(target_arch = "x86_64")]
impl SharedArea for narf_drivers_platform::mei::MeiDmaBuffer {
    fn len(&self) -> usize {
        narf_drivers_platform::mei::MeiDmaBuffer::len(self)
    }
    fn dma_addr(&self) -> u64 {
        narf_drivers_platform::mei::MeiDmaBuffer::dma_addr(self)
    }
    fn read_u32(&self, offset: usize) -> Option<u32> {
        narf_drivers_platform::mei::MeiDmaBuffer::read_u32(self, offset)
    }
    fn write_u32(&self, offset: usize, value: u32) -> bool {
        narf_drivers_platform::mei::MeiDmaBuffer::write_u32(self, offset, value)
    }
    fn read(&self, offset: usize, out: &mut [u8]) -> bool {
        narf_drivers_platform::mei::MeiDmaBuffer::read(self, offset, out)
    }
    fn write(&self, offset: usize, data: &[u8]) -> bool {
        narf_drivers_platform::mei::MeiDmaBuffer::write(self, offset, data)
    }
}

/// Why a queue operation was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum QueueError {
    /// "Pointers are past the end of the buffer" (`-EINVAL`).
    BadPointers,
    /// "Not enough room in the buffer" (`-ENOSPC`).
    NoRoom,
    /// The area itself could not be accessed (shorter than the layout).
    Access,
}

/// One queue of the area: its control words and its data window.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct QueueRef {
    /// Offset of `struct iwl_sap_q_ctrl_blk`.
    pub ctrl: usize,
    /// Offset of the queue's first byte (`q_head`).
    pub head: usize,
    /// `q_size`.
    pub size: u32,
}

impl QueueRef {
    pub const fn new(version: u8, dir: Dir, queue: Queue) -> Self {
        Self {
            ctrl: sap::q_ctrl_offset(dir, queue),
            head: sap::q_head_offset(version, dir, queue),
            size: sap::q_size(version, dir, queue),
        }
    }

    fn pointers(&self, area: &dyn SharedArea) -> Result<(u32, u32), QueueError> {
        let wr = area.read_u32(self.ctrl).ok_or(QueueError::Access)?;
        let rd = area.read_u32(self.ctrl + 4).ok_or(QueueError::Access)?;
        if rd > self.size || wr > self.size {
            return Err(QueueError::BadPointers);
        }
        Ok((rd, wr))
    }

    /// `room_in_buf` of `iwl_mei_write_cyclic_buf`.
    pub fn room(&self, area: &dyn SharedArea) -> Result<u32, QueueError> {
        let (rd, wr) = self.pointers(area)?;
        Ok(if wr >= rd {
            self.size - wr + rd
        } else {
            rd - wr
        })
    }

    /// `iwl_mei_write_cyclic_buf` / `iwl_mei_add_data_to_ring`: append the
    /// concatenation of `parts` and advance `wr_ptr`. Linux refuses only
    /// when the room is *smaller* than the message, so a message exactly
    /// filling the room is written (and then reads as empty to CSME);
    /// this keeps that behaviour.
    pub fn push(&self, area: &dyn SharedArea, parts: &[&[u8]]) -> Result<(), QueueError> {
        let (rd, wr) = self.pointers(area)?;
        let room = if wr >= rd {
            self.size - wr + rd
        } else {
            rd - wr
        };
        let tx: usize = parts.iter().map(|p| p.len()).sum();
        if (room as usize) < tx {
            return Err(QueueError::NoRoom);
        }
        let mut at = wr as usize;
        let size = self.size as usize;
        for part in parts {
            let mut rest = *part;
            while !rest.is_empty() {
                let n = rest.len().min(size - at);
                if !area.write(self.head + at, &rest[..n]) {
                    return Err(QueueError::Access);
                }
                rest = &rest[n..];
                at = (at + n) % size;
            }
        }
        if !area.write_u32(self.ctrl, ((wr as usize + tx) % size) as u32) {
            return Err(QueueError::Access);
        }
        Ok(())
    }

    /// `wr_ptr != rd_ptr`.
    pub fn pending(&self, area: &dyn SharedArea) -> bool {
        matches!(
            (area.read_u32(self.ctrl), area.read_u32(self.ctrl + 4)),
            (Some(wr), Some(rd)) if wr != rd
        )
    }

    /// `iwl_mei_handle_sap_rx`: take everything between `rd_ptr` and
    /// `wr_ptr` and move `rd_ptr` to `wr_ptr`. `None` when the queue is
    /// empty; `Err` for pointers past the queue (nothing is consumed).
    pub fn drain(&self, area: &dyn SharedArea) -> Result<Option<Vec<u8>>, QueueError> {
        let (rd, wr) = self.pointers(area)?;
        if rd == wr {
            return Ok(None);
        }
        let valid = if wr > rd {
            wr - rd
        } else {
            self.size - rd + wr
        } as usize;
        let mut out = alloc::vec![0u8; valid];
        let first = valid.min((self.size - rd) as usize);
        if !area.read(self.head + rd as usize, &mut out[..first])
            || !area.read(self.head, &mut out[first..])
        {
            return Err(QueueError::Access);
        }
        if !area.write_u32(self.ctrl + 4, wr) {
            return Err(QueueError::Access);
        }
        Ok(Some(out))
    }
}

/// The layout of an area initialised for one SAP version.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    pub version: u8,
    pub h2m_notif: QueueRef,
    pub h2m_data: QueueRef,
    pub m2h_notif: QueueRef,
    pub m2h_data: QueueRef,
}

impl Layout {
    pub const fn new(version: u8) -> Self {
        Self {
            version,
            h2m_notif: QueueRef::new(version, Dir::HostToMe, Queue::Notif),
            h2m_data: QueueRef::new(version, Dir::HostToMe, Queue::Data),
            m2h_notif: QueueRef::new(version, Dir::MeToHost, Queue::Notif),
            m2h_data: QueueRef::new(version, Dir::MeToHost, Queue::Data),
        }
    }

    /// `iwl_mei_init_shared_mem` on a zeroed area: the "SAP!" id, the
    /// control block's size, the four queue sizes and the trailer.
    pub fn init(&self, area: &dyn SharedArea) -> bool {
        let mut ok =
            area.write_u32(0, SAP_CONTROL_BLOCK_ID) && area.write_u32(4, sap::CTRL_BLK_LEN as u32);
        for q in [self.h2m_notif, self.h2m_data, self.m2h_notif, self.m2h_data] {
            ok &= area.write_u32(q.ctrl + 8, q.size);
        }
        ok && area.write_u32(sap::trailer_offset(self.version), SAP_CONTROL_BLOCK_ID)
    }

    /// `iwl_mei_host_to_me_data_pending`.
    pub fn host_to_me_pending(&self, area: &dyn SharedArea) -> bool {
        self.h2m_data.pending(area) || self.h2m_notif.pending(area)
    }
}

/// `iwl_mei_handle_sap_rx_cmd`: split a drained notification queue into
/// whole SAP messages (header included). A message longer than a page
/// stops the walk ("SAP message is too big"), as does a truncated one.
pub fn split_messages(bytes: &[u8]) -> Vec<&[u8]> {
    const PAGE_SIZE: usize = 4096;
    let mut out = Vec::new();
    let mut at = 0;
    while bytes.len() - at >= sap::SAP_HDR_LEN {
        let Some(hdr) = sap::SapHdr::parse(&bytes[at..]) else {
            break;
        };
        let total = sap::SAP_HDR_LEN + usize::from(hdr.len);
        if total > PAGE_SIZE || bytes.len() - at < total {
            break;
        }
        out.push(&bytes[at..at + total]);
        at += total;
    }
    out
}

/// `iwl_mei_handle_sap_data`: the Ethernet frames of a drained data
/// queue. Entries shorter than an Ethernet header or of another type are
/// skipped; a length past the valid data stops the walk ("Data queue is
/// corrupted").
pub fn split_data(bytes: &[u8]) -> Vec<&[u8]> {
    const ETH_HLEN: usize = 14;
    let mut out = Vec::new();
    let mut at = 0;
    while bytes.len() - at >= sap::SAP_HDR_LEN {
        let Some(hdr) = sap::SapHdr::parse(&bytes[at..]) else {
            break;
        };
        at += sap::SAP_HDR_LEN;
        let len = usize::from(hdr.len);
        if bytes.len() - at < len {
            break;
        }
        let body = &bytes[at..at + len];
        at += len;
        if len < ETH_HLEN || hdr.ty != sap::msg::DATA_PACKET {
            continue;
        }
        out.push(body);
    }
    out
}
