// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright 2015-2020 Amazon.com, Inc. or its affiliates. All rights reserved.
// Linux sources for this file:
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/ethernet/amazon/ena/ena_eth_com.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/ethernet/amazon/ena/ena_eth_com.h
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/net/ethernet/amazon/ena/ena_netdev.c
// Modified 2026-12-24: rewritten in Rust for NARF; a frame is one contiguous
// buffer, and receive buffers are lent to the stack and come back.
// Linux kernel credits: see LICENSES.md.

//! The transmit and receive rings: a submission queue and a completion queue
//! each.
//!
//! A ring touches the device only while it is *live*, which its lock guards:
//! [`TxRing::stop`] and [`RxRing::stop`] return with every descriptor posted
//! and no more to come. The memory stays the device's until it has destroyed
//! the queues or was reset; only then may the ring be dropped.

use alloc::vec::Vec;
use core::sync::atomic::{fence, Ordering};

use narf_io::pool::DmaPool;
use narf_io::{dma_alloc_coherent, DmaBuffer, DmaDevice};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;
use narf_net::txq::{TxQueue, TxQueueGeometry};
use narf_net::{Frame, TxMeta};

use crate::com::{Bars, ComError, IoCq, IoSq, Shared};
use crate::hw::{
    get16, rx_desc, LlqLayout, Offloads, ResetReason, RxCompletion, RxStatus, TxDesc, TxHeaders,
    RX_CDESC, RX_DESC, TX_CDESC, TX_CDESC_FLAGS, TX_DESC,
};
use crate::packet::{rx_checksum, RxChecksum, TxPlan, MAX_FRAME};
use narf_lib::tcb_arena::TcbArc;

/// Entries one frame can need, with slack for the space check of a
/// device-memory queue (`ena_com_sq_have_enough_space`).
const MAX_FRAME_ENTRIES: u32 = 4;
/// `ENA_COMP_HEAD_THRESH`.
const HEAD_REPORT: u16 = 4;
/// `ENA_RX_REFILL_THRESH_DIVIDER` and `_PACKET`.
const REFILL_DIVIDER: usize = 8;
const REFILL_MOST: usize = 256;
/// Bytes in a receive buffer (`ENA_PAGE_SIZE`).
pub const RX_BUFFER: usize = 4096;

fn free_ids(depth: u16) -> Vec<u16> {
    (0..depth).rev().collect()
}

// ── transmit ──────────────────────────────────────────────────────────

/// A device-memory queue's entry being filled (`struct ena_com_llq_pkt_ctrl`).
#[derive(Debug)]
struct Line {
    layout: LlqLayout,
    bytes: [u8; 256],
    /// Descriptors in the entry, and how many more it takes.
    used: usize,
    left: usize,
    /// The headers the device remembers.
    cached: TxHeaders,
    /// Entries that may go before the next doorbell.
    burst_left: u16,
}

impl Line {
    fn new(layout: LlqLayout) -> Self {
        Self {
            layout,
            bytes: [0; 256],
            used: 0,
            left: layout.descs_before_header,
            cached: TxHeaders::default(),
            burst_left: layout.burst,
        }
    }
}

/// `struct ena_com_io_sq` of a transmit queue.
#[derive(Debug)]
struct TxSq {
    depth: u16,
    tail: u16,
    completed: u16,
    phase: bool,
    /// The headers last described, for a queue in memory.
    cached: TxHeaders,
    line: Option<Line>,
}

impl TxSq {
    fn new(depth: u16, layout: Option<LlqLayout>) -> Self {
        Self {
            depth,
            tail: 0,
            completed: 0,
            phase: true,
            cached: TxHeaders::default(),
            line: layout.map(Line::new),
        }
    }

    /// `ena_com_free_q_entries`.
    fn free(&self) -> u16 {
        self.depth - 1 - self.tail.wrapping_sub(self.completed)
    }

    /// `ena_com_sq_have_enough_space` for a frame and its meta descriptor.
    fn has_room(&self) -> bool {
        match &self.line {
            None => self.free() >= 2,
            Some(l) => usize::from(self.free()) > 2 / l.layout.descs_per_entry + 2,
        }
    }

    /// `ena_com_meta_desc_changed`: whether a meta descriptor must go first.
    fn needs_meta(&self, headers: Option<&TxHeaders>) -> bool {
        let cached = match &self.line {
            Some(l) if l.layout.no_meta_cache => return true,
            Some(l) => &l.cached,
            None => &self.cached,
        };
        headers.is_some_and(|h| h != cached)
    }

    /// `ena_com_is_doorbell_needed`: the entries this frame takes would
    /// exceed what the device takes in one go.
    fn needs_doorbell(&self, headers: Option<&TxHeaders>, buffers: usize) -> bool {
        let Some(l) = self.line.as_ref().filter(|l| l.layout.burst != 0) else {
            return false;
        };
        let descs = buffers + usize::from(self.needs_meta(headers));
        let more = descs.saturating_sub(l.layout.descs_before_header);
        1 + more.div_ceil(l.layout.descs_per_entry) > usize::from(l.burst_left)
    }

    fn advance(&mut self) {
        self.tail = self.tail.wrapping_add(1);
        if self.tail % self.depth == 0 {
            self.phase = !self.phase;
        }
    }

    /// `ena_com_write_bounce_buffer_to_dev`, then a clean entry that takes
    /// `left` descriptors.
    fn flush(&mut self, bars: &dyn Bars, base: u64, left: usize) {
        let at = u64::from(self.tail % self.depth);
        let Some(l) = self.line.as_mut() else {
            return;
        };
        let size = l.layout.entry_size;
        l.burst_left = l.burst_left.saturating_sub(1);
        // The header and descriptors are ordinary memory until here.
        fence(Ordering::SeqCst);
        bars.push(base + at * size as u64, &l.bytes[..size]);
        l.bytes.fill(0);
        (l.used, l.left) = (0, left);
        self.advance();
    }

    /// `get_sq_desc` and `ena_com_sq_update_tail`.
    fn put(&mut self, io: &TxIo<'_>, desc: [u8; TX_DESC]) {
        match self.line.as_mut() {
            None => {
                let at = usize::from(self.tail % self.depth);
                if let Some(mem) = io.memory {
                    mem.put(at * TX_DESC, &desc);
                }
                self.advance();
            }
            Some(l) => {
                let at = l.used * TX_DESC;
                l.bytes[at..at + TX_DESC].copy_from_slice(&desc);
                l.used += 1;
                l.left -= 1;
                if l.left == 0 {
                    let left = l.layout.descs_per_entry;
                    self.flush(io.bars, io.base, left);
                }
            }
        }
    }

    /// `ena_com_prepare_tx`: post a frame of `header`, pushed with the
    /// descriptors to a device-memory queue, and the buffer in `desc`.
    /// Returns how many entries it took. The caller made sure of the room.
    fn post(
        &mut self,
        io: &TxIo<'_>,
        headers: Option<&TxHeaders>,
        header: &[u8],
        mut desc: TxDesc,
    ) -> u16 {
        let start = self.tail;
        if let Some(l) = self.line.as_mut() {
            let at = l.layout.descs_before_header * TX_DESC;
            l.bytes[at..at + header.len()].copy_from_slice(header);
        }
        desc.first = !self.needs_meta(headers);
        if !desc.first {
            let h = headers.copied().unwrap_or_default();
            match self.line.as_mut() {
                Some(l) => l.cached = h,
                None => self.cached = h,
            }
            let meta = h.encode(self.phase);
            self.put(io, meta);
        }
        let data = desc.encode(self.phase);
        self.put(io, data);
        // `ena_com_close_bounce_buffer`.
        if let Some(l) = self.line.as_mut() {
            let before = l.layout.descs_before_header;
            if l.used != 0 {
                self.flush(io.bars, io.base, before);
            } else {
                l.left = before;
            }
        }
        self.tail.wrapping_sub(start)
    }
}

/// Where a transmit queue's entries go.
#[derive(Copy, Clone, Debug)]
struct TxIo<'a> {
    bars: &'a dyn Bars,
    memory: Option<&'a Shared>,
    base: u64,
}

/// `struct ena_tx_buffer`.
#[derive(Debug)]
struct TxSlot {
    frame: Frame,
    entries: u16,
    since: u64,
}

/// `struct ena_stats_tx`, what NARF's transmit path can count of it. They
/// go on over the rings of one queue.
#[derive(Copy, Clone, Debug, Default)]
pub struct TxStats {
    pub packets: u64,
    pub bytes: u64,
    pub stopped: u64,
    pub polls_done: u64,
    pub polls: u64,
    pub doorbells: u64,
    pub woken: u64,
    pub invalid: u64,
    pub bad_req_id: u64,
    pub pushed: u64,
    pub missed: u64,
    pub unmasked: u64,
}

/// The queues the device made for a ring.
#[derive(Copy, Clone, Debug)]
pub struct Live {
    pub sq: IoSq,
    pub cq: IoCq,
}

#[derive(Debug)]
struct TxState {
    live: Option<Live>,
    sq: TxSq,
    head: u16,
    reported: u16,
    cq_phase: bool,
    ids: Vec<u16>,
    slots: Vec<Option<TxSlot>>,
    /// Posted entries the device was not told of yet.
    rung: u16,
    stats: TxStats,
}

/// Why a frame was not taken.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TxError {
    /// No room: the queue is stopped, and wakes when there is.
    Busy,
    /// The frame can't be sent.
    Invalid,
    NoMemory,
    /// The ring is not live.
    Down,
}

/// The buffers frames are copied into, but for the longest: a frame of an
/// ordinary MTU and one of the largest.
const COPY_BUFFERS: [usize; 2] = [4096, 16384];

/// What the stack sees of a transmit queue: its state, and the buffers it
/// builds frames in. Outlives the ring, as long as the depth stays.
#[derive(Clone, Debug)]
pub struct TxFace {
    pub depth: u16,
    pub pool: TcbArc<DmaPool>,
    /// Of each of `COPY_BUFFERS`; longer frames go to `pool`.
    copies: TcbArc<[DmaPool; 2]>,
    pub txq: TcbArc<TxQueue>,
}

impl TxFace {
    pub fn new(dma: &DmaDevice, depth: u16) -> Result<Self, ComError> {
        assert!(depth.is_power_of_two() && depth >= 16, "ena: ring size");
        let most = usize::from(depth) - 1;
        let pool = TcbArc::new(DmaPool::new_for(
            dma.clone(),
            MAX_FRAME,
            DomainId::DRIVER_0,
            most,
        ));
        let copies = TcbArc::new(
            COPY_BUFFERS.map(|len| DmaPool::new_for(dma.clone(), len, DomainId::DRIVER_0, most)),
        );
        // Grown by the copy path up to what the ring can hold.
        if pool.prefill((usize::from(depth) / 32).max(4)) == 0
            || !copies.iter().all(DmaPool::prepare)
        {
            return Err(ComError::NoMemory);
        }
        Ok(Self {
            depth,
            pool,
            copies,
            txq: TxQueue::with_bql(TxQueueGeometry {
                ring_len: u32::from(depth),
                max_frame_descs: MAX_FRAME_ENTRIES,
            }),
        })
    }
}

/// A transmit queue pair (`struct ena_ring`).
#[derive(Debug)]
pub struct TxRing {
    depth: u16,
    /// The submission queue, unless the device has it.
    entries: Option<Shared>,
    completions: Shared,
    /// Header bytes a packet's descriptor may announce, or that are pushed
    /// with it.
    max_header: usize,
    dma: DmaDevice,
    pool: TcbArc<DmaPool>,
    copies: TcbArc<[DmaPool; 2]>,
    txq: TcbArc<TxQueue>,
    state: IrqSafeSpinLock<TxState>,
}

impl TxRing {
    pub fn new(
        dma: &DmaDevice,
        face: &TxFace,
        layout: Option<LlqLayout>,
        max_header: u32,
        stats: TxStats,
    ) -> Result<Self, ComError> {
        let depth = face.depth;
        let n = usize::from(depth);
        Ok(Self {
            depth,
            entries: match layout {
                Some(_) => None,
                None => Some(Shared::new(dma, n * TX_DESC)?),
            },
            completions: Shared::new(dma, n * TX_CDESC)?,
            max_header: match &layout {
                Some(l) => l.max_header(),
                // The descriptor has eight bits for it.
                None => max_header.min(0xFF) as usize,
            },
            dma: dma.clone(),
            pool: face.pool.clone(),
            copies: face.copies.clone(),
            txq: face.txq.clone(),
            state: IrqSafeSpinLock::new(TxState {
                live: None,
                sq: TxSq::new(depth, layout),
                head: 0,
                reported: 0,
                cq_phase: true,
                ids: free_ids(depth),
                slots: (0..n).map(|_| None).collect(),
                rung: 0,
                stats,
            }),
        })
    }

    pub fn depth(&self) -> u16 {
        self.depth
    }
    /// Bus addresses of the submission queue (zero when the device has it)
    /// and of the completion queue.
    pub fn bases(&self) -> (u64, u64) {
        (
            self.entries.as_ref().map_or(0, Shared::dma),
            self.completions.dma(),
        )
    }
    /// Bytes of device memory the submission queue takes.
    pub fn device_bytes(&self) -> u64 {
        let s = self.state.lock();
        s.sq.line.as_ref().map_or(0, |l| {
            (l.layout.entry_size * usize::from(self.depth)) as u64
        })
    }
    pub fn txq(&self) -> &TcbArc<TxQueue> {
        &self.txq
    }
    /// The buffers the stack builds this queue's frames in.
    pub fn pool(&self) -> &TcbArc<DmaPool> {
        &self.pool
    }
    pub fn stats(&self) -> TxStats {
        self.state.lock().stats
    }
    pub fn live(&self) -> Option<Live> {
        self.state.lock().live
    }

    /// The device made the queues: frames may come.
    pub fn start(&self, live: Live) {
        self.state.lock().live = Some(live);
        self.txq.reset();
    }

    /// No more frames, completions or registers.
    pub fn stop(&self) -> Option<Live> {
        self.state.lock().live.take()
    }

    /// A pool buffer goes back; one of another size came from elsewhere.
    fn recycle(&self, frame: Frame) {
        let (buf, _) = frame.into_parts();
        if buf.len() >= self.pool.buf_len() {
            self.pool.release(buf);
        } else if let Some(pool) = self.copies.iter().find(|p| p.buf_len() == buf.len()) {
            pool.release(buf);
        }
    }

    /// Copy a frame into a buffer of this ring. `Busy` when it owns as many
    /// as it can have in flight and none is free.
    pub fn copy(&self, bytes: &[u8]) -> Result<Frame, TxError> {
        if !(14..=MAX_FRAME).contains(&bytes.len()) {
            return Err(TxError::Invalid);
        }
        let short = self.copies.iter().find(|p| p.buf_len() >= bytes.len());
        let pool = short.unwrap_or(&self.pool);
        let mut buf = match pool.try_acquire() {
            Some(buf) => buf,
            None => {
                let s = self.state.lock();
                let posted = usize::from(self.depth) - s.ids.len();
                if pool.available() + posted >= usize::from(self.depth) - 1 {
                    self.txq.refused();
                    return Err(TxError::Busy);
                }
                drop(s);
                dma_alloc_coherent(&self.dma, pool.buf_len(), DomainId::DRIVER_0)
                    .map_err(|_| TxError::NoMemory)?
            }
        };
        buf.as_mut_slice()[..bytes.len()].copy_from_slice(bytes);
        Ok(Frame::new(buf, bytes.len() as u32))
    }

    fn ring_doorbell(s: &mut TxState, bars: &dyn Bars) {
        let Some(live) = s.live else {
            return;
        };
        fence(Ordering::SeqCst);
        bars.write(live.sq.doorbell, u32::from(s.sq.tail));
        s.rung = s.sq.tail;
        s.stats.doorbells += 1;
        if let Some(l) = s.sq.line.as_mut() {
            l.burst_left = l.layout.burst;
        }
    }

    /// Tell the device of everything posted.
    pub fn flush(&self, bars: &dyn Bars) {
        let mut s = self.state.lock();
        if s.rung != s.sq.tail {
            Self::ring_doorbell(&mut s, bars);
        }
    }

    /// `ena_start_xmit`. With `wait`, a frame that finds the queue stopped
    /// or full is refused as busy and comes back unchanged; otherwise the
    /// last of the room is used and a frame that finds none is dropped.
    // The frame goes back by value, as Linux leaves the sk_buff with the
    // qdisc.
    #[allow(clippy::result_large_err)]
    pub fn transmit(
        &self,
        bars: &dyn Bars,
        mut frame: Frame,
        meta: &TxMeta,
        can: Offloads,
        mtu: u32,
        wait: bool,
    ) -> Result<(), (TxError, Option<Frame>)> {
        let Some(plan) = TxPlan::new(frame.payload(), meta, can, mtu) else {
            self.recycle(frame);
            self.state.lock().stats.invalid += 1;
            return Err((TxError::Invalid, None));
        };
        let len = frame.len() as usize;
        let mut guard = self.state.lock();
        let s = &mut *guard;
        let Some(live) = s.live else {
            drop(guard);
            self.recycle(frame);
            return Err((TxError::Down, None));
        };
        if (wait && self.txq.is_stopped()) || !s.sq.has_room() {
            // Frames waiting for more of the same burst are not getting it.
            if s.rung != s.sq.tail {
                Self::ring_doorbell(s, bars);
            }
            if wait {
                // Under the lock, or the completion that makes room could
                // come before the queue counts as stopped and wake nobody.
                self.txq.refused();
                return Err((TxError::Busy, Some(frame)));
            }
            drop(guard);
            self.recycle(frame);
            return Err((TxError::Busy, None));
        }
        if plan.touches_frame() {
            plan.write_headers(frame.payload_mut());
        }
        let push = if s.sq.line.is_some() {
            len.min(self.max_header)
        } else {
            0
        };
        let headers = plan.headers.as_ref();
        if s.sq.needs_doorbell(headers, usize::from(len > push)) {
            Self::ring_doorbell(s, bars);
        }
        // There are as many ids as entries, and there is an entry.
        let Some(id) = s.ids.pop() else {
            drop(guard);
            self.recycle(frame);
            return Err((TxError::Busy, None));
        };
        let data = frame
            .buf()
            .dma_addr_at(u64::from(frame.offset()) + push as u64)
            .raw();
        let desc = TxDesc {
            addr: if len > push { data } else { 0 },
            len: (len - push) as u16,
            header_len: len.min(self.max_header) as u8,
            req_id: id,
            offload: plan.offload,
            first: true,
        };
        frame.skb_tx_timestamp();
        let io = TxIo {
            bars,
            memory: self.entries.as_ref(),
            base: live.sq.memory.unwrap_or(0),
        };
        let entries = s.sq.post(&io, headers, &frame.payload()[..push], desc);
        s.slots[usize::from(id)] = Some(TxSlot {
            frame,
            entries,
            since: narf_time::monotonic_ns(),
        });
        s.stats.packets += 1;
        s.stats.bytes += len as u64;
        s.stats.pushed += u64::from(push != 0);
        let free = u32::from(s.sq.free());
        self.txq.sent(len as u32, || free);
        let stopped = self.txq.xmit_stopped();
        s.stats.stopped += u64::from(self.txq.is_stopped());
        if !meta.more || stopped {
            Self::ring_doorbell(s, bars);
        }
        Ok(())
    }

    /// `ena_clean_tx_irq`: at most `budget` finished frames. The caller runs
    /// the queue's wakeups afterwards.
    pub fn clean(&self, bars: &dyn Bars, budget: usize) -> Result<usize, ResetReason> {
        let mut guard = self.state.lock();
        let s = &mut *guard;
        let Some(live) = s.live else {
            return Ok(0);
        };
        s.stats.polls += 1;
        let (mut done, mut bytes, mut entries) = (0, 0, 0u16);
        let mut bad = false;
        while done < budget {
            let at = usize::from(s.head % self.depth) * TX_CDESC;
            if (self.completions.byte(at + TX_CDESC_FLAGS) & 1 != 0) != s.cq_phase {
                break;
            }
            fence(Ordering::Acquire);
            let c: [u8; TX_CDESC] = self.completions.get(at);
            let id = get16(&c, 0);
            // `validate_tx_req_id`.
            let Some(slot) = s.slots.get_mut(usize::from(id)).and_then(Option::take) else {
                bad = true;
                break;
            };
            s.head = s.head.wrapping_add(1);
            if s.head % self.depth == 0 {
                s.cq_phase = !s.cq_phase;
            }
            entries = entries.wrapping_add(slot.entries);
            bytes += u64::from(slot.frame.len());
            done += 1;
            s.ids.push(id);
            self.recycle(slot.frame);
        }
        s.sq.completed = s.sq.completed.wrapping_add(entries);
        // `ena_com_update_dev_comp_head`.
        if let Some(reg) = live.cq.head_doorbell {
            if s.head.wrapping_sub(s.reported) > self.depth / HEAD_REPORT {
                bars.write(reg, u32::from(s.head));
                s.reported = s.head;
            }
        }
        if done != 0 {
            let stopped = self.txq.xmit_stopped();
            self.txq
                .completed(done as u32, bytes, u32::from(s.sq.free()));
            s.stats.woken += u64::from(stopped && !self.txq.xmit_stopped());
        }
        if bad {
            s.stats.bad_req_id += 1;
            return Err(ResetReason::InvalidTxReqId);
        }
        Ok(done)
    }

    /// Whether a finished frame waits.
    pub fn pending(&self) -> bool {
        let s = self.state.lock();
        let at = usize::from(s.head % self.depth) * TX_CDESC;
        s.live.is_some() && (self.completions.byte(at + TX_CDESC_FLAGS) & 1 != 0) == s.cq_phase
    }

    /// `check_missing_comp_in_tx_queue`: how many frames are later than
    /// `timeout_ns`. `interrupted` says the ring ever saw its interrupt.
    pub fn check_missing(
        &self,
        now: u64,
        timeout_ns: u64,
        threshold: usize,
        interrupted: bool,
    ) -> Result<usize, ResetReason> {
        let mut s = self.state.lock();
        if s.live.is_none() {
            return Ok(0);
        }
        let mut missed = 0;
        for slot in s.slots.iter().flatten() {
            let age = now.saturating_sub(slot.since);
            if !interrupted && age > 2 * timeout_ns {
                return Err(ResetReason::MissInterrupt);
            }
            if age > timeout_ns {
                missed += 1;
            }
        }
        s.stats.missed += missed as u64;
        if missed > threshold {
            Err(ResetReason::MissTxCompletion)
        } else {
            Ok(missed)
        }
    }

    /// Whether the oldest frame has waited longer than `timeout_ns`.
    pub fn stalled(&self, now: u64, timeout_ns: u64) -> bool {
        let s = self.state.lock();
        s.slots
            .iter()
            .flatten()
            .any(|slot| now.saturating_sub(slot.since) > timeout_ns)
    }

    /// `ena_com_unmask_intr`: let the interrupt this queue shares with its
    /// receive queue come again, after the delays in `control`. `polled`
    /// says a poll ends with it.
    pub fn unmask(&self, bars: &dyn Bars, control: u32, polled: bool) {
        let mut s = self.state.lock();
        let Some(live) = s.live else {
            return;
        };
        // The buffers and doorbells of this poll go first.
        fence(Ordering::SeqCst);
        bars.write(live.cq.unmask, control);
        s.stats.unmasked += 1;
        s.stats.polls_done += u64::from(polled);
    }

    /// `ena_free_tx_bufs`: every frame back to the pool. The device must have
    /// let go of the ring, which is not used again.
    pub fn reclaim(&self) {
        let mut s = self.state.lock();
        assert!(s.live.is_none(), "ena: reclaiming a live ring");
        for slot in 0..s.slots.len() {
            if let Some(slot) = s.slots[slot].take() {
                self.recycle(slot.frame);
            }
        }
        drop(s);
        self.txq.reset();
    }
}

// ── receive ───────────────────────────────────────────────────────────

/// A received buffer, on loan until [`RxRing::give_back`].
#[derive(Debug)]
pub struct Segment {
    pub buf: DmaBuffer,
    pub offset: usize,
    pub len: usize,
}

/// A received packet: `count` segments from `first` on.
#[derive(Copy, Clone, Debug)]
pub struct Packet {
    pub first: usize,
    pub count: usize,
    pub len: usize,
    /// Its last completion, which carries what the device knows.
    pub info: RxCompletion,
}

/// What one poll received. Kept by the poller, so that polling does not
/// allocate.
#[derive(Debug, Default)]
pub struct Received {
    pub packets: Vec<Packet>,
    pub segments: Vec<Segment>,
}

/// `struct ena_stats_rx`.
#[derive(Copy, Clone, Debug, Default)]
pub struct RxStats {
    pub packets: u64,
    pub bytes: u64,
    pub csum_good: u64,
    pub csum_bad: u64,
    pub csum_unchecked: u64,
    pub refill_partial: u64,
    pub alloc_fail: u64,
    pub bad_desc_num: u64,
    pub bad_req_id: u64,
    pub empty: u64,
}

#[derive(Debug)]
struct RxState {
    live: Option<Live>,
    tail: u16,
    phase: bool,
    completed: u16,
    head: u16,
    reported: u16,
    cq_phase: bool,
    ids: Vec<u16>,
    slots: Vec<Option<DmaBuffer>>,
    /// Buffers in no slot.
    spare: Vec<DmaBuffer>,
    /// Checks in a row that found the ring empty.
    empty_checks: u32,
    stats: RxStats,
}

/// A receive queue pair.
#[derive(Debug)]
pub struct RxRing {
    depth: u16,
    /// Descriptors a packet may take.
    max_descs: usize,
    entries: Shared,
    completions: Shared,
    state: IrqSafeSpinLock<RxState>,
}

impl RxRing {
    pub fn new(
        dma: &DmaDevice,
        depth: u16,
        max_descs: usize,
        stats: RxStats,
    ) -> Result<Self, ComError> {
        assert!(depth.is_power_of_two() && depth >= 16, "ena: ring size");
        let n = usize::from(depth);
        let spare = (0..n - 1)
            .map(|_| dma_alloc_coherent(dma, RX_BUFFER, DomainId::DRIVER_0).ok())
            .collect::<Option<Vec<_>>>()
            .ok_or(ComError::NoMemory)?;
        Ok(Self {
            depth,
            max_descs,
            entries: Shared::new(dma, n * RX_DESC)?,
            completions: Shared::new(dma, n * RX_CDESC)?,
            state: IrqSafeSpinLock::new(RxState {
                live: None,
                tail: 0,
                phase: true,
                completed: 0,
                head: 0,
                reported: 0,
                cq_phase: true,
                ids: free_ids(depth),
                slots: (0..n).map(|_| None).collect(),
                spare,
                empty_checks: 0,
                stats,
            }),
        })
    }

    pub fn depth(&self) -> u16 {
        self.depth
    }
    pub fn bases(&self) -> (u64, u64) {
        (self.entries.dma(), self.completions.dma())
    }
    pub fn stats(&self) -> RxStats {
        self.state.lock().stats
    }
    pub fn live(&self) -> Option<Live> {
        self.state.lock().live
    }

    /// The device made the queues. It has no buffers yet.
    pub fn attach(&self, live: Live) {
        self.state.lock().live = Some(live);
    }

    /// Give the device every buffer (`ena_refill_all_rx_bufs`).
    pub fn fill(&self, bars: &dyn Bars) {
        self.refill(&mut self.state.lock(), bars, 0);
    }

    pub fn stop(&self) -> Option<Live> {
        self.state.lock().live.take()
    }

    fn free(&self, s: &RxState) -> usize {
        usize::from(self.depth - 1 - s.tail.wrapping_sub(s.completed))
    }

    /// `ena_refill_rx_bufs`, once more than `threshold` entries are free.
    fn refill(&self, s: &mut RxState, bars: &dyn Bars, threshold: usize) {
        let Some(live) = s.live else {
            return;
        };
        let want = self.free(s);
        if want <= threshold {
            return;
        }
        let mut posted = 0;
        while posted < want {
            let Some(buf) = s.spare.pop() else {
                s.stats.refill_partial += 1;
                break;
            };
            let Some(id) = s.ids.pop() else {
                s.spare.push(buf);
                break;
            };
            let desc = rx_desc(buf.dma_addr().raw(), RX_BUFFER as u16, id, s.phase);
            self.entries
                .put(usize::from(s.tail % self.depth) * RX_DESC, &desc);
            s.slots[usize::from(id)] = Some(buf);
            s.tail = s.tail.wrapping_add(1);
            if s.tail % self.depth == 0 {
                s.phase = !s.phase;
            }
            posted += 1;
        }
        if posted != 0 {
            fence(Ordering::SeqCst);
            bars.write(live.sq.doorbell, u32::from(s.tail));
        }
    }

    /// `ena_com_cdesc_rx_pkt_get`: how many completions make up the next
    /// packet, zero when it is not all there.
    fn next_packet(&self, s: &RxState) -> Result<usize, ResetReason> {
        let (mut head, mut phase) = (s.head, s.cq_phase);
        for count in 0..usize::from(self.depth) {
            let at = usize::from(head % self.depth) * RX_CDESC;
            let status = RxStatus(self.completions.word(at));
            if status.phase() != phase {
                return Ok(0);
            }
            fence(Ordering::Acquire);
            if count != 0 && status.first() {
                return Err(ResetReason::RxDescriptorMalformed);
            }
            if status.last() {
                return Ok(count + 1);
            }
            head = head.wrapping_add(1);
            if head % self.depth == 0 {
                phase = !phase;
            }
        }
        Err(ResetReason::TooManyRxDescs)
    }

    /// The receive half of `ena_clean_rx_irq`: up to `budget` packets into
    /// `out`, whose segments the caller must give back.
    pub fn receive(
        &self,
        bars: &dyn Bars,
        budget: usize,
        checksum: bool,
        out: &mut Received,
    ) -> Result<usize, ResetReason> {
        out.packets.clear();
        let mut guard = self.state.lock();
        let s = &mut *guard;
        let Some(live) = s.live else {
            return Ok(0);
        };
        let mut n = 0;
        while n < budget {
            let count = self.next_packet(s)?;
            if count == 0 {
                break;
            }
            // `ena_com_rx_pkt`: a packet of more pieces than agreed on.
            if count > self.max_descs {
                s.stats.bad_desc_num += 1;
                return Err(ResetReason::TooManyRxDescs);
            }
            let first = out.segments.len();
            let mut packet = Packet {
                first,
                count,
                len: 0,
                info: RxCompletion::default(),
            };
            for i in 0..count {
                let at = usize::from(s.head % self.depth) * RX_CDESC;
                let c = RxCompletion::decode(&self.completions.get::<RX_CDESC>(at));
                s.head = s.head.wrapping_add(1);
                if s.head % self.depth == 0 {
                    s.cq_phase = !s.cq_phase;
                }
                let slot = s.slots.get_mut(usize::from(c.req_id));
                let Some(buf) = slot.and_then(Option::take) else {
                    s.stats.bad_req_id += 1;
                    return Err(ResetReason::InvalidRxReqId);
                };
                s.ids.push(c.req_id);
                s.completed = s.completed.wrapping_add(1);
                let offset = if i == 0 { usize::from(c.offset) } else { 0 };
                let len = usize::from(c.len);
                let fits = offset + len <= buf.len();
                out.segments.push(Segment { buf, offset, len });
                if !fits {
                    return Err(ResetReason::RxDescriptorMalformed);
                }
                packet.len += len;
                packet.info = c;
            }
            s.stats.packets += 1;
            s.stats.bytes += packet.len as u64;
            if checksum {
                match rx_checksum(&packet.info) {
                    RxChecksum::Good => s.stats.csum_good += 1,
                    RxChecksum::Bad => s.stats.csum_bad += 1,
                    RxChecksum::Unchecked => s.stats.csum_unchecked += 1,
                    RxChecksum::None => {}
                }
            }
            out.packets.push(packet);
            n += 1;
        }
        if let Some(reg) = live.cq.head_doorbell {
            if s.head.wrapping_sub(s.reported) > self.depth / HEAD_REPORT {
                bars.write(reg, u32::from(s.head));
                s.reported = s.head;
            }
        }
        Ok(n)
    }

    /// The buffers of a poll come back, and the ring is refilled when it is
    /// worth a doorbell.
    pub fn give_back(&self, bars: &dyn Bars, out: &mut Received) {
        let mut s = self.state.lock();
        s.spare.extend(out.segments.drain(..).map(|seg| seg.buf));
        out.packets.clear();
        let threshold = (usize::from(self.depth) / REFILL_DIVIDER).min(REFILL_MOST);
        self.refill(&mut s, bars, threshold);
    }

    /// Whether [`Self::receive`] would find something: a whole packet, or
    /// completions that make none.
    pub fn pending(&self) -> bool {
        let s = self.state.lock();
        s.live.is_some() && self.next_packet(&s) != Ok(0)
    }

    /// `check_for_empty_rx_ring`: true when the device has had no buffer for
    /// `EMPTY_RX_REFILL` checks in a row, and the poller has to run.
    pub fn check_empty(&self, bars: &dyn Bars) -> bool {
        const EMPTY_RX_REFILL: u32 = 2;
        let mut s = self.state.lock();
        if s.live.is_none() || self.free(&s) != usize::from(self.depth) - 1 {
            s.empty_checks = 0;
            return false;
        }
        s.empty_checks += 1;
        if s.empty_checks < EMPTY_RX_REFILL {
            return false;
        }
        s.stats.empty += 1;
        s.empty_checks = 0;
        self.refill(&mut s, bars, 0);
        true
    }
}
