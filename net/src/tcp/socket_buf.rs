// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Send + receive buffers with out-of-order reassembly.
//!
//! ## Send buffer
//!
//! `SendBuf` is a contiguous-ish byte queue (`VecDeque<u8>`) that
//! the user writes into via `tcp_send` and the stack drains into
//! the wire. We track `unacked_head_seq` — the sequence number of
//! the first unacked byte — so segments can be rebuilt for
//! retransmit without re-asking the user.
//!
//! When ACKs come in we `release` ack'd prefix bytes so the
//! buffer footprint shrinks.
//!
//! ## Receive buffer
//!
//! `RecvBuf` is split into two halves:
//!
//! - `in_order`: byte queue contiguous with the user-visible
//!   `rcv_nxt`. The user drains this via `tcp_recv`.
//! - `ofo`: runs of data past a gap, ordered by their place in the stream
//!   (Linux `tp->out_of_order_queue`, an rb-tree).
//!
//! When a segment arrives:
//!
//! 1. If `seq == rcv_nxt`, push into `in_order`, advance
//!    `rcv_nxt`, then drain the out-of-order runs it reached into
//!    `in_order`.
//! 2. Else queue what no run holds yet into `ofo`, appending to the
//!    run it continues.
//!
//! Every run is charged the memory it takes and `OFO_RUN_OVERHEAD`, and
//! [`super::mem`] holds the whole queue to `sk_rcvbuf` and to what the
//! connection gets of `tcp_mem`: past the first the runs that touch are joined
//! (`tcp_collapse_ofo_queue`), but only when an eighth of `sk_rcvbuf` has been
//! queued since the last time; if that is not enough, or past the second,
//! the runs furthest from the gap are dropped (`tcp_prune_ofo_queue`) and the
//! peer sends them again. So a segment costs a tree lookup whatever is queued,
//! and memory does not depend on how the peer cuts its data.
//!
//! ## Window math
//!
//! `advertised_window()` returns the remaining capacity in
//! bytes; capped by the socket buffer limit (256 KiB default).
//!
//! Linux ref: `net/ipv4/tcp_input.c::tcp_data_queue`,
//! `net/ipv4/tcp_input.c::tcp_data_queue_ofo`,
//! `net/ipv4/tcp_input.c::tcp_collapse_ofo_queue`,
//! `net/ipv4/tcp_input.c::tcp_prune_ofo_queue`,
//! `net/ipv4/tcp_input.c::tcp_ofo_queue`,
//! `include/net/tcp.h::tcp_rcv_wnd_update`.

#![allow(dead_code)]

extern crate alloc;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

/// Default receive buffer size — 256 KiB matches the spec
/// requirement and slots into the wscale=7 ceiling cleanly.
pub const DEFAULT_RCV_BUF: usize = 256 * 1024;
/// Default send buffer size — same convention.
pub const DEFAULT_SND_BUF: usize = 256 * 1024;

/// Storage that a byte queue keeps when little or nothing is in it.
const RING_KEPT: usize = 4096;

/// The storage that `ring` should have for `n` more bytes: when they do not fit
/// twice what it has, but not more than `limit` if they fit in that.
pub fn ring_capacity_for(ring: &VecDeque<u8>, n: usize, limit: usize) -> usize {
    let (need, now) = (ring.len() + n, ring.capacity());
    if need <= now {
        now
    } else {
        need.max(now.saturating_mul(2).min(limit))
    }
}

/// Give `ring` storage for `capacity` bytes, if it has less.
fn ring_reserve(ring: &mut VecDeque<u8>, capacity: usize) {
    if capacity > ring.capacity() {
        ring.reserve_exact(capacity - ring.len());
    }
}

/// Bytes have left `ring`: free storage of which no more than a quarter is used.
/// What a queue holds is charged to its socket, and a connection that once had
/// a large one would hold it for good.
pub fn ring_trim(ring: &mut VecDeque<u8>) {
    let (len, capacity) = (ring.len(), ring.capacity());
    if capacity <= RING_KEPT || len > capacity / 4 {
        return;
    }
    if len == 0 {
        *ring = VecDeque::new();
    } else {
        ring.shrink_to((capacity / 2).max(RING_KEPT));
    }
}

/// Send-side byte buffer. `unacked_head_seq` is the sequence
/// number of `bytes[0]`; bytes ahead of `next_send_offset` are
/// queued-but-unsent.
#[derive(Debug)]
pub struct SendBuf {
    bytes: VecDeque<u8>,
    /// Sequence number of the first byte in `bytes` (the oldest
    /// unacked byte).
    pub unacked_head_seq: u32,
    /// Bytes already sent at least once — sum of segment lengths
    /// pushed via `mark_sent`.
    pub sent_offset: usize,
    /// Maximum bytes the user may queue at once.
    pub limit: usize,
}

impl Default for SendBuf {
    fn default() -> Self {
        Self::new(DEFAULT_SND_BUF, 0)
    }
}

impl SendBuf {
    pub fn new(limit: usize, isn: u32) -> Self {
        Self {
            // Grown on demand: an idle or TIME-WAIT connection holds no buffer.
            bytes: VecDeque::new(),
            unacked_head_seq: isn,
            sent_offset: 0,
            limit,
        }
    }

    /// User-facing write. Accepts up to `limit - len()` bytes;
    /// returns the byte count that fit.
    pub fn write(&mut self, data: &[u8]) -> usize {
        let cap = self.limit.saturating_sub(self.bytes.len());
        let n = data.len().min(cap);
        self.reserve(self.capacity_for(n));
        self.push(&data[..n]);
        n
    }

    /// Queue all of `data`, whatever the limit.
    pub fn push(&mut self, data: &[u8]) {
        // One block copy (`skb_copy_to_page_nocache`), not a push per byte:
        // this runs under the connection lock on every `send(2)`.
        self.bytes.extend(data);
    }

    /// See [`ring_capacity_for`].
    pub fn capacity_for(&self, n: usize) -> usize {
        ring_capacity_for(&self.bytes, n, self.limit)
    }

    pub fn reserve(&mut self, capacity: usize) {
        ring_reserve(&mut self.bytes, capacity);
    }

    /// Bytes of storage currently allocated.
    pub fn capacity(&self) -> usize {
        self.bytes.capacity()
    }

    /// Number of bytes queued (sent + unsent).
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// `true` iff no bytes are queued at all.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Number of bytes available to send (queued but not yet
    /// pushed to wire).
    pub fn unsent_len(&self) -> usize {
        self.bytes.len().saturating_sub(self.sent_offset)
    }

    /// Number of bytes that have been sent but not yet ack'd.
    pub fn inflight_bytes(&self) -> usize {
        self.sent_offset
    }

    /// Borrow the up-to-`n`-byte slice of unsent data starting at
    /// `sent_offset`. Returns two slices since the underlying
    /// VecDeque can wrap.
    pub fn unsent_slices(&self, n: usize) -> (&[u8], &[u8]) {
        let (a, b) = self.bytes.as_slices();
        let off = self.sent_offset;
        let take = self.unsent_len().min(n);
        if off >= a.len() {
            let bo = off - a.len();
            let avail = b.len().saturating_sub(bo);
            let t = take.min(avail);
            (&b[bo..bo + t], &[])
        } else {
            let avail_a = a.len() - off;
            if take <= avail_a {
                (&a[off..off + take], &[])
            } else {
                let from_b = take - avail_a;
                (&a[off..], &b[..from_b])
            }
        }
    }

    /// Borrow the entire buffer (sent + unsent, unacked) as two
    /// contiguous slices from the underlying VecDeque ring. Used
    /// when retransmitting data at an arbitrary offset into the
    /// buffer (e.g. selective retransmit). The slices together
    /// cover bytes `[unacked_head_seq, unacked_head_seq + len)`.
    pub fn full_slices(&self) -> (&[u8], &[u8]) {
        self.bytes.as_slices()
    }

    /// Mark `n` bytes from `sent_offset` as in-flight. Caller
    /// has just built a segment carrying those bytes.
    pub fn mark_sent(&mut self, n: usize) {
        self.sent_offset = (self.sent_offset + n).min(self.bytes.len());
    }

    /// Take back `n` bytes just marked sent that the device refused: they
    /// are unsent again and the next segment starts with them.
    pub fn unmark_sent(&mut self, n: usize) {
        self.sent_offset = self.sent_offset.saturating_sub(n);
    }

    /// Process a cumulative ACK that ack'd through `ack_seq`.
    /// Releases ack'd bytes from the buffer and slides
    /// `unacked_head_seq` forward.
    pub fn ack(&mut self, ack_seq: u32) -> usize {
        // Bytes ack'd = ack_seq - unacked_head_seq (wrap-aware).
        let n = ack_seq.wrapping_sub(self.unacked_head_seq) as usize;
        let n = n.min(self.bytes.len());
        // Dropping an acknowledged prefix only moves the ring head.
        self.bytes.drain(..n);
        ring_trim(&mut self.bytes);
        self.unacked_head_seq = self.unacked_head_seq.wrapping_add(n as u32);
        self.sent_offset = self.sent_offset.saturating_sub(n);
        n
    }

    /// Sequence number at the current `sent_offset` (i.e. seq of
    /// the next byte we'd send if asked for more data right now).
    pub fn seq_at_sent_offset(&self) -> u32 {
        self.unacked_head_seq.wrapping_add(self.sent_offset as u32)
    }
}

/// The `sk_buff` and `skb_shared_info` part of `skb->truesize`, charged for
/// each out-of-order run on top of its allocation.
pub(super) const OFO_RUN_OVERHEAD: usize = crate::raw_sock::SKB_TRUESIZE_OVERHEAD;
/// The longest run a segment is appended to. An skb coalesces up to its page
/// fragments (`skb_try_coalesce`); the bound also keeps a run from being
/// moved to an ever larger allocation.
const OFO_RUN_MAX: usize = 64 * 1024;
/// `SKB_WITH_OVERHEAD(PAGE_SIZE)`: a run shorter than this is a tiny one for
/// [`RecvBuf::collapse_out_of_order`].
const OFO_RUN_TINY: usize = 4096 - 320;

/// `skb->truesize` of an out-of-order run.
fn run_truesize(run: &Vec<u8>) -> usize {
    run.capacity() + OFO_RUN_OVERHEAD
}

/// Receive buffer + reassembly book.
#[derive(Debug, Default)]
pub struct RecvBuf {
    /// Contiguous in-order data the user can read.
    in_order: VecDeque<u8>,
    /// Data past a gap: disjoint, non-empty runs keyed by their offset in
    /// the stream (see `received`), which unlike a sequence number does not
    /// wrap.
    ofo: BTreeMap<u64, Vec<u8>>,
    /// Bytes in `ofo`.
    ofo_bytes: usize,
    /// What `ofo` is charged, the sum of its [`run_truesize`]s.
    ofo_truesize: usize,
    /// `tp->rcv_collapse_credit`: the memory queued since the runs that touch were
    /// last joined. It stops growing at `sk_rcvbuf`.
    collapse_credit: usize,
    /// In-order bytes accepted so far: the stream offset of `rcv_nxt`.
    received: u64,
    /// Where in the stream the peer's FIN is, if it came before some of the data.
    fin: Option<u64>,
    /// Receive-buffer capacity in bytes.
    pub limit: usize,
}

/// What [`RecvBuf::queue`] did with a segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Queued {
    /// RCV.NXT after stitching.
    pub rcv_nxt: u32,
    /// The range to report in a SACK option: the part of an out-of-order
    /// segment that is held.
    pub sack: Option<(u32, u32)>,
    /// The range that arrived twice, for a D-SACK block (`tcp_dsack_set`,
    /// `tcp_dsack_extend`).
    pub dup: Option<(u32, u32)>,
    /// How many pieces, earlier ones or the segment itself, were dropped
    /// because others hold all of their bytes.
    pub ofo_merged: u32,
}

impl Queued {
    /// `tcp_dsack_extend`: `left..right` arrived twice. A range that touches
    /// the one noted before extends it, any other is left out.
    fn note_dup(&mut self, left: u32, right: u32) {
        let after = |a: u32, b: u32| (a.wrapping_sub(b) as i32) > 0;
        self.dup = Some(match self.dup {
            None => (left, right),
            Some((l, r)) if after(left, r) || after(l, right) => (l, r),
            Some((l, r)) => (
                if after(l, left) { left } else { l },
                if after(right, r) { right } else { r },
            ),
        });
    }
}

impl RecvBuf {
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            ..Self::default()
        }
    }

    /// `true` iff no in-order data is queued and no out-of-order
    /// segments are pending.
    pub fn is_idle(&self) -> bool {
        self.in_order.is_empty() && self.ofo.is_empty()
    }

    /// Remaining bytes that fit. Used for the advertised window.
    pub fn free_window(&self) -> u32 {
        self.limit.saturating_sub(self.queued()) as u32
    }

    /// Receive window to advertise: buffer space past `rcv_nxt`. Out-of-order
    /// data already sits *inside* this window, so it must not shrink it —
    /// moving the right edge left (RFC 9293 §3.8.6.2.1: SHOULD NOT shrink)
    /// also changed the window on every duplicate ACK, which disqualifies
    /// them as duplicates (RFC 5681 §2) and so disabled fast retransmit.
    pub fn window(&self) -> u32 {
        self.limit.saturating_sub(self.in_order.len()) as u32
    }

    /// User-facing read. Pops up to `dst.len()` bytes from
    /// `in_order`. Returns the byte count.
    pub fn read(&mut self, dst: &mut [u8]) -> usize {
        // Two block copies and a head move (`skb_copy_datagram_msg`). A
        // pop per byte held the connection lock, with interrupts off, for the
        // whole of a 64 KiB read while the RX path waited to queue segments.
        let n = self.peek(dst);
        self.in_order.drain(..n);
        ring_trim(&mut self.in_order);
        n
    }

    /// See [`ring_capacity_for`]: of the in-order queue.
    pub fn capacity_for(&self, n: usize) -> usize {
        ring_capacity_for(&self.in_order, n, self.limit)
    }

    pub fn reserve(&mut self, capacity: usize) {
        ring_reserve(&mut self.in_order, capacity);
    }

    /// Storage of the in-order queue alone.
    pub fn in_order_capacity(&self) -> usize {
        self.in_order.capacity()
    }

    /// Bytes that wait: for the reader, or for those missing before them.
    pub fn queued(&self) -> usize {
        self.in_order.len() + self.ofo_bytes
    }

    /// `MSG_PEEK`: copy up to `dst.len()` in-order bytes without consuming
    /// them. Returns the byte count.
    pub fn peek(&self, dst: &mut [u8]) -> usize {
        let n = dst.len().min(self.in_order.len());
        let (a, b) = self.in_order.as_slices();
        let from_a = n.min(a.len());
        dst[..from_a].copy_from_slice(&a[..from_a]);
        dst[from_a..n].copy_from_slice(&b[..n - from_a]);
        n
    }

    /// The memory that the connection is charged: the storage of the in-order
    /// queue and the [`run_truesize`] of each run past the gap, which may hold
    /// a single byte.
    pub fn capacity(&self) -> usize {
        self.in_order.capacity() + self.ofo_truesize
    }

    /// Where the out-of-order data ends.
    fn ofo_end(&self) -> Option<u64> {
        let (at, run) = self.ofo.last_key_value()?;
        Some(at + run.len() as u64)
    }

    /// How far past `rcv_nxt` the out-of-order queue reaches (Linux
    /// `ooo_last_skb->end_seq - rcv_nxt`), 0 with no hole outstanding.
    pub fn ooo_span(&self) -> u32 {
        let end = self.ofo_end().max(self.fin.map(|at| at + 1)).unwrap_or(0);
        end.saturating_sub(self.received) as u32
    }

    /// Whether the data right before `seq` is there, past a gap.
    pub fn holds_up_to(&self, seq: u32, rcv_nxt: u32) -> bool {
        let at = self.received + u64::from(seq.wrapping_sub(rcv_nxt));
        self.ofo_end() == Some(at)
    }

    /// The stream ends at `seq`, past a gap, and [`Self::fin_is_next`] says when it has got
    /// that far. Whether that is new.
    pub fn hold_fin(&mut self, seq: u32, rcv_nxt: u32) -> bool {
        let at = self.received + u64::from(seq.wrapping_sub(rcv_nxt));
        let known = self.fin.filter(|&fin| fin <= at);
        self.fin = Some(known.unwrap_or(at));
        known.is_none()
    }

    /// Whether the peer's FIN is all that was missing at `rcv_nxt`.
    pub fn fin_is_next(&self) -> bool {
        self.fin == Some(self.received)
    }

    /// In-order bytes the user can read now.
    pub fn in_order_len(&self) -> usize {
        self.in_order.len()
    }

    /// `true` iff `read()` would return at least one byte.
    pub fn has_data(&self) -> bool {
        !self.in_order.is_empty()
    }

    /// [`Self::queue`], returning the new `rcv_nxt` alone.
    pub fn accept(&mut self, seq: u32, data: &[u8], rcv_nxt: u32) -> u32 {
        self.queue(seq, data, rcv_nxt).rcv_nxt
    }

    /// Accept a segment of length `data.len()` starting at `seq`.
    /// If it's contiguous with `rcv_nxt` it lands directly in
    /// `in_order`; otherwise it goes into the out-of-order pool. The caller
    /// has seen that it is within the receive window (`tcp::window`), and has
    /// made room for it ([`Self::can_ingest`]).
    pub fn queue(&mut self, mut seq: u32, mut data: &[u8], rcv_nxt: u32) -> Queued {
        let mut out = Queued {
            rcv_nxt,
            sack: None,
            dup: None,
            ofo_merged: 0,
        };
        if data.is_empty() {
            return out;
        }
        // Trim bytes that are already in-order (pure overlap with
        // existing in_order delivery).
        let skip = rcv_nxt.wrapping_sub(seq);
        if (skip as i32) > 0 && (skip as usize) < data.len() {
            out.note_dup(seq, rcv_nxt);
            data = &data[skip as usize..];
            seq = seq.wrapping_add(skip);
        } else if (skip as i32) >= data.len() as i32 {
            // Whole segment was already consumed: a duplicate (RFC 2883).
            out.note_dup(seq, seq.wrapping_add(data.len() as u32));
            return out;
        }
        let offset = seq.wrapping_sub(rcv_nxt);
        if offset == 0 {
            let before = self.received;
            self.in_order.extend(data);
            self.received += data.len() as u64;
            self.credit_collapse(self.charged() - data.len());
            self.drain_ofo(rcv_nxt.wrapping_add(data.len() as u32), &mut out);
            out.rcv_nxt = rcv_nxt.wrapping_add((self.received - before) as u32);
        } else {
            self.insert_ofo(self.received + u64::from(offset), data, &mut out);
            out.sack = Some((seq, seq.wrapping_add(data.len() as u32)));
        }
        out
    }

    /// `sk_rmem_alloc`: the in-order bytes and the memory of the runs.
    fn charged(&self) -> usize {
        self.in_order.len() + self.ofo_truesize
    }

    /// `sk_rcvbuf`: `limit` is the window it allows, half of it
    /// (`tcp_win_from_space`).
    fn rcvbuf(&self) -> usize {
        self.limit.saturating_mul(2)
    }

    /// `tcp_can_ingest`: whether a segment of `len` bytes, the next `in_order`
    /// or one past the gap, stays within `sk_rcvbuf`.
    pub fn can_ingest(&self, len: usize, in_order: bool) -> bool {
        let overhead = if in_order { 0 } else { OFO_RUN_OVERHEAD };
        self.charged() + len + overhead <= self.rcvbuf()
    }

    /// `sk_rmem_alloc > sk_rcvbuf`: more is held than the limit, since a
    /// segment is taken whole.
    pub fn is_past_limit(&self) -> bool {
        self.charged() > self.rcvbuf()
    }

    /// `tcp_rmem_pressure`: more than seven eighths of `sk_rcvbuf` are taken. In-order data
    /// counts twice, as the window that it takes away.
    pub fn is_nearly_full(&self) -> bool {
        let limit = self.rcvbuf();
        self.charged() + self.in_order.len() > limit - limit / 8
    }

    /// Give a run's memory back that has left `ofo`.
    fn uncharge(&mut self, run: &Vec<u8>) {
        self.ofo_bytes -= run.len();
        self.ofo_truesize -= run_truesize(run);
    }

    /// `tcp_collapse_credit_add`: something was queued, before which `before` bytes
    /// were charged. A segment whose bytes were there already adds nothing.
    fn credit_collapse(&mut self, before: usize) {
        if self.collapse_credit < self.rcvbuf() {
            self.collapse_credit += self.charged().saturating_sub(before);
        }
    }

    /// `tcp_collapse_ofo_queue`: join the runs that touch, which gives back what
    /// each takes on top of its bytes. How many are gone by that. A tiny run
    /// with a gap on both sides gains nothing: the walk ends once such runs make
    /// up an eighth of `sk_rcvbuf`, so that no segment pays for a long queue of
    /// them.
    ///
    /// Nothing is joined before an eighth of `sk_rcvbuf` has been queued since the
    /// last time (`tcp_prune_queue`), so that the walk costs each segment a bounded
    /// share however many of them find no room. The in-order queue has nothing to
    /// join: it is one piece.
    pub fn collapse_out_of_order(&mut self) -> u32 {
        let before = self.ofo.len();
        let enough = self.rcvbuf() / 8;
        if self.collapse_credit < enough {
            return 0;
        }
        self.collapse_credit = 0;
        let mut tiny = 0;
        let mut next = self.ofo.first_key_value().map(|(&at, _)| at);
        while let Some(start) = next.take() {
            // The runs from `start` on that touch, as long as one may get.
            let mut len = 0usize;
            let mut truesize = 0usize;
            let mut runs = 0u32;
            for (&at, run) in self.ofo.range(start..) {
                let joins = at == start + len as u64 && len + run.len() <= OFO_RUN_MAX;
                if runs != 0 && !joins {
                    next = Some(at);
                    break;
                }
                len += run.len();
                truesize += run_truesize(run);
                runs += 1;
            }
            if runs > 1 {
                let mut joined = Vec::with_capacity(len);
                while let Some(run) = self.ofo.remove(&(start + joined.len() as u64)) {
                    self.uncharge(&run);
                    joined.extend_from_slice(&run);
                    if joined.len() >= len {
                        break;
                    }
                }
                self.ofo_bytes += joined.len();
                self.ofo_truesize += run_truesize(&joined);
                self.ofo.insert(start, joined);
            } else if len < OFO_RUN_TINY {
                tiny += truesize;
                if tiny > enough {
                    break;
                }
            }
        }
        (before - self.ofo.len()) as u32
    }

    /// `tcp_prune_ofo_queue`: forget the runs furthest from the gap, an eighth
    /// of `sk_rcvbuf` at a time: small ones come in any number, and the caller
    /// asks for room after each time. Runs before `seq` stay, since they fill the
    /// gap sooner than what is coming. Whether there was one to forget. The peer
    /// sends them again.
    pub fn prune_out_of_order(&mut self, seq: u32, rcv_nxt: u32) -> bool {
        let ahead = (seq.wrapping_sub(rcv_nxt) as i32).max(0);
        let start = self.received + ahead as u64;
        let goal = self.rcvbuf() / 8;
        let mut pruned = 0;
        while pruned <= goal {
            let Some(last) = self.ofo.last_entry().filter(|run| *run.key() >= start) else {
                break;
            };
            let run = last.remove();
            self.uncharge(&run);
            pruned += run_truesize(&run);
        }
        if pruned != 0 {
            // It came with the last of them, or after.
            self.fin = None;
        }
        pruned != 0
    }

    /// `skb_rbtree_purge(&tp->out_of_order_queue)`: nothing past the gap is
    /// wanted any more.
    pub fn purge_out_of_order(&mut self) {
        self.ofo.clear();
        self.fin = None;
        self.ofo_bytes = 0;
        self.ofo_truesize = 0;
    }

    /// `tcp_data_queue_ofo`: hold `data` at stream offset `start`, past the
    /// gap. Bytes a run already holds are kept as they are, so the runs stay
    /// disjoint and each byte is copied once on its way in. `out`, whose
    /// `rcv_nxt` stands for `received`, learns which bytes came twice and how
    /// many pieces that made redundant.
    fn insert_ofo(&mut self, mut start: u64, mut data: &[u8], out: &mut Queued) {
        let charged = self.charged();
        let (rcv_nxt, received) = (out.rcv_nxt, self.received);
        let seq = |at: u64| rcv_nxt.wrapping_add((at - received) as u32);
        // The run that starts at or before the segment.
        let mut append_to = None;
        if let Some((&at, run)) = self.ofo.range(..=start).next_back() {
            let run_end = at + run.len() as u64;
            if run_end >= start {
                let held = ((run_end - start) as usize).min(data.len());
                if held > 0 {
                    out.note_dup(seq(start), seq(start + held as u64));
                }
                data = &data[held..];
                start += held as u64;
                if run.len() + data.len() <= OFO_RUN_MAX {
                    append_to = Some(at);
                }
            }
        }
        // The runs that start inside it: drop those it covers, stop at one
        // that reaches past it.
        while !data.is_empty() {
            let end = start + data.len() as u64;
            let next = self.ofo.range(start..end).next();
            let Some((at, len)) = next.map(|(&at, run)| (at, run.len())) else {
                break;
            };
            let run_end = at + len as u64;
            out.note_dup(seq(at), seq(run_end.min(end)));
            if run_end > end {
                data = &data[..(at - start) as usize];
                break;
            }
            if let Some(covered) = self.ofo.remove(&at) {
                self.uncharge(&covered);
            }
            out.ofo_merged += 1;
        }
        if data.is_empty() {
            out.ofo_merged += 1;
            return;
        }
        self.ofo_bytes += data.len();
        let room = self.rcvbuf().saturating_sub(self.charged());
        match append_to.and_then(|at| self.ofo.get_mut(&at)) {
            Some(run) => {
                let before = run.capacity();
                if before - run.len() < data.len() {
                    // Grown by half: a run takes no more than one and a half
                    // times its bytes, and `sk_rcvbuf` is twice the window.
                    run.reserve_exact(data.len().max((run.len() / 2).min(room)));
                }
                run.extend_from_slice(data);
                self.ofo_truesize += run.capacity() - before;
            }
            None => {
                let run = data.to_vec();
                self.ofo_truesize += run_truesize(&run);
                self.ofo.insert(start, run);
            }
        }
        self.credit_collapse(charged);
    }

    /// `tcp_ofo_queue`: move the runs `received` has reached into `in_order`.
    /// The segment in hand ended at `high_seq`; what a run holds before that
    /// came twice (`dsack_high`).
    fn drain_ofo(&mut self, high_seq: u32, out: &mut Queued) {
        let high = self.received;
        while let Some(entry) = self.ofo.first_entry() {
            let at = *entry.key();
            if at > self.received {
                break;
            }
            let run = entry.remove();
            self.uncharge(&run);
            let held = (self.received - at) as usize;
            if at < high {
                let left = high_seq.wrapping_sub((high - at) as u32);
                let twice = (high - at).min(run.len() as u64) as u32;
                out.note_dup(left, left.wrapping_add(twice));
            }
            if let Some(fresh) = run.get(held..) {
                self.in_order.extend(fresh);
                self.received += fresh.len() as u64;
            }
        }
    }

    /// SACK blocks describing currently-held out-of-order ranges, furthest
    /// first.
    pub fn sack_blocks(&self, rcv_nxt: u32) -> Vec<super::sack::SackBlock> {
        let seq = |at: u64| rcv_nxt.wrapping_add((at - self.received) as u32);
        let mut blocks: Vec<super::sack::SackBlock> = Vec::new();
        for (&at, run) in &self.ofo {
            let (left, right) = (seq(at), seq(at + run.len() as u64));
            match blocks.last_mut() {
                Some(block) if block.right == left => block.right = right,
                _ => blocks.push(super::sack::SackBlock { left, right }),
            }
        }
        blocks.reverse();
        blocks
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    extern crate alloc;

    fn send_buf_write_and_ack() -> narf_kernel_test::TestResult {
        let mut s = SendBuf::new(1024, 100);
        let n = s.write(b"hello world");
        narf_kernel_test::kt_assert_eq!(n, 11);
        narf_kernel_test::kt_assert_eq!(s.unsent_len(), 11);
        s.mark_sent(5); // "hello"
        narf_kernel_test::kt_assert_eq!(s.inflight_bytes(), 5);
        narf_kernel_test::kt_assert_eq!(s.unsent_len(), 6);
        // Ack the first 3 bytes ("hel").
        let acked = s.ack(103);
        narf_kernel_test::kt_assert_eq!(acked, 3);
        narf_kernel_test::kt_assert_eq!(s.unacked_head_seq, 103);
        narf_kernel_test::kt_assert_eq!(s.inflight_bytes(), 2);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/socket_buf", send_buf_write_and_ack);

    fn recv_buf_in_order_reads_back() -> narf_kernel_test::TestResult {
        let mut r = RecvBuf::new(1024);
        let mut rcv_nxt = 100;
        rcv_nxt = r.accept(100, b"AAAA", rcv_nxt);
        narf_kernel_test::kt_assert_eq!(rcv_nxt, 104);
        let mut buf = [0u8; 8];
        let n = r.read(&mut buf);
        narf_kernel_test::kt_assert_eq!(n, 4);
        narf_kernel_test::kt_assert_eq!(&buf[..4], b"AAAA");
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/socket_buf", recv_buf_in_order_reads_back);

    fn recv_buf_out_of_order_stitches() -> narf_kernel_test::TestResult {
        let mut r = RecvBuf::new(1024);
        let mut rcv_nxt = 100;
        // Arrive out-of-order: 110..115 first, then 100..110.
        rcv_nxt = r.accept(110, b"DDDDD", rcv_nxt);
        narf_kernel_test::kt_assert_eq!(rcv_nxt, 100, "out-of-order shouldn't advance rcv_nxt");
        rcv_nxt = r.accept(100, b"AAAAAAAAAA", rcv_nxt);
        narf_kernel_test::kt_assert_eq!(rcv_nxt, 115, "in-order arrival should stitch the OO seg");
        let mut buf = [0u8; 32];
        let n = r.read(&mut buf);
        narf_kernel_test::kt_assert_eq!(n, 15);
        narf_kernel_test::kt_assert_eq!(&buf[..10], b"AAAAAAAAAA");
        narf_kernel_test::kt_assert_eq!(&buf[10..15], b"DDDDD");
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/socket_buf", recv_buf_out_of_order_stitches);

    fn recv_buf_sack_blocks_after_ooo() -> narf_kernel_test::TestResult {
        let mut r = RecvBuf::new(1024);
        let mut rcv_nxt = 100;
        rcv_nxt = r.accept(200, b"E", rcv_nxt);
        rcv_nxt = r.accept(300, b"F", rcv_nxt);
        let blocks = r.sack_blocks(rcv_nxt);
        narf_kernel_test::kt_assert_eq!(blocks.len(), 2);
        // MRU first.
        narf_kernel_test::kt_assert_eq!(blocks[0].left, 300);
        narf_kernel_test::kt_assert_eq!(blocks[1].left, 200);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/socket_buf", recv_buf_sack_blocks_after_ooo);

    /// Whatever order overlapping pieces of a stream arrive in, and across a
    /// sequence number wrap, what is read is the stream, and nothing of the
    /// out-of-order accounting is left over.
    fn recv_buf_overlapping_pieces_reassemble() -> narf_kernel_test::TestResult {
        const LEN: usize = 200 * 1024;
        let stream: Vec<u8> = (0..LEN).map(|i| (i % 251) as u8).collect();
        let base = u32::MAX - 70_000;
        // Pieces of 3000 bytes every 2000, in steps that visit all of them in
        // a scattered order; every third one again, longer.
        let pieces = LEN / 2000;
        for step in [1usize, 37, 65, pieces - 1] {
            let mut r = RecvBuf::new(256 * 1024);
            let mut rcv_nxt = base;
            for i in 0..pieces {
                let n = (i * step + step) % pieces;
                let at = n * 2000;
                for len in [3000, if n % 3 == 0 { 7000 } else { 0 }] {
                    let piece = &stream[at..(at + len).min(LEN)];
                    let q = r.queue(base.wrapping_add(at as u32), piece, rcv_nxt);
                    rcv_nxt = q.rcv_nxt;
                    let held: usize = r.ofo.values().map(Vec::len).sum();
                    narf_kernel_test::kt_assert_eq!(held, r.ofo_bytes);
                    let charged: usize = r.ofo.values().map(run_truesize).sum();
                    narf_kernel_test::kt_assert_eq!(charged, r.ofo_truesize);
                }
            }
            narf_kernel_test::kt_assert_eq!(rcv_nxt, base.wrapping_add(LEN as u32));
            narf_kernel_test::kt_assert_eq!((r.ofo_bytes, r.ofo_truesize), (0, 0));
            narf_kernel_test::kt_assert_eq!(r.ofo.len(), 0);
            let mut got = alloc::vec![0u8; LEN + 1];
            narf_kernel_test::kt_assert_eq!(r.read(&mut got), LEN);
            narf_kernel_test::kt_assert!(got[..LEN] == stream[..]);
        }
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/socket_buf", recv_buf_overlapping_pieces_reassemble);

    /// `tcp_try_rmem_schedule` as `tcp::mem` does it, but for the limits of
    /// `tcp_mem`: `None` when the segment has no room.
    fn arrive(r: &mut RecvBuf, seq: u32, data: &[u8], rcv_nxt: u32) -> Option<Queued> {
        let in_order = crate::tcp::congestion::seq_leq(seq, rcv_nxt);
        if !r.can_ingest(data.len(), in_order) {
            r.collapse_out_of_order();
        }
        while !r.can_ingest(data.len(), in_order) {
            if !r.prune_out_of_order(seq, rcv_nxt) {
                return None;
            }
        }
        Some(r.queue(seq, data, rcv_nxt))
    }

    /// One-byte pieces with gaps between them stay within the buffer they
    /// are charged to (`tcp_prune_ofo_queue`): the ones furthest from the
    /// gap go first, nearer ones are still taken, a dropped piece is not
    /// reported as held, and the stream completes once it is sent again.
    fn recv_buf_ofo_overhead_is_bounded() -> narf_kernel_test::TestResult {
        const LIMIT: usize = 64 * 1024;
        let mut r = RecvBuf::new(LIMIT);
        let mut refused = 0;
        // Furthest first, every second byte of the window.
        for at in (1..LIMIT as u32).rev().step_by(2) {
            let held = arrive(&mut r, at, &[at as u8], 0).and_then(|q| q.sack);
            refused += usize::from(held.is_none());
            narf_kernel_test::kt_assert!(r.charged() <= 2 * LIMIT);
        }
        // Each piece was nearer the gap than all held ones: always taken.
        narf_kernel_test::kt_assert_eq!(refused, 0);
        narf_kernel_test::kt_assert!(r.ofo.len() <= 2 * LIMIT / OFO_RUN_OVERHEAD);
        // One beyond everything held is refused when there is no room.
        while r.charged() + OFO_RUN_OVERHEAD < 2 * LIMIT {
            let end = r.ooo_span();
            narf_kernel_test::kt_assert!(arrive(&mut r, end + 1, b"x", 0).is_some());
        }
        let (end, runs) = (r.ooo_span(), r.ofo.len());
        narf_kernel_test::kt_assert_eq!(arrive(&mut r, end + 1, b"x", 0), None);
        narf_kernel_test::kt_assert_eq!((r.ooo_span(), r.ofo.len()), (end, runs));
        // The peer sends the window again, in order.
        let stream: Vec<u8> = (0..LIMIT).map(|i| i as u8).collect();
        let mut rcv_nxt = 0;
        for (i, piece) in stream.chunks(1400).enumerate() {
            let Some(q) = arrive(&mut r, (i * 1400) as u32, piece, rcv_nxt) else {
                return narf_kernel_test::TestResult::Fail("no room for data in order");
            };
            rcv_nxt = q.rcv_nxt;
            narf_kernel_test::kt_assert!(r.charged() <= 2 * LIMIT);
        }
        narf_kernel_test::kt_assert_eq!(rcv_nxt, LIMIT as u32);
        narf_kernel_test::kt_assert!(r.ofo.is_empty() && r.ofo_truesize == 0);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/socket_buf", recv_buf_ofo_overhead_is_bounded);

    /// Pieces that touch are joined before anything is dropped
    /// (`tcp_collapse_ofo_queue`): a whole window in small pieces, the last one
    /// first, is held and read as it was sent.
    fn recv_buf_joins_pieces_that_touch() -> narf_kernel_test::TestResult {
        const LIMIT: usize = 256 * 1024;
        const PIECE: usize = 100;
        const LEN: usize = LIMIT / PIECE * PIECE;
        let stream: Vec<u8> = (0..LEN).map(|i| (i % 251) as u8).collect();
        let base = u32::MAX - 100_000;
        let mut r = RecvBuf::new(LIMIT);
        for at in (PIECE..LEN).step_by(PIECE).rev() {
            let seq = base.wrapping_add(at as u32);
            let took = arrive(&mut r, seq, &stream[at..at + PIECE], base);
            narf_kernel_test::kt_assert_eq!(took.map(|q| q.ofo_merged), Some(0));
            narf_kernel_test::kt_assert_eq!(r.ofo_bytes, LEN - at);
            narf_kernel_test::kt_assert!(r.charged() <= 2 * LIMIT);
        }
        let charged: usize = r.ofo.values().map(run_truesize).sum();
        narf_kernel_test::kt_assert_eq!(charged, r.ofo_truesize);
        narf_kernel_test::kt_assert!(r.ofo.values().all(|run| run.len() <= OFO_RUN_MAX));
        let rcv_nxt = r.accept(base, &stream[..PIECE], base);
        narf_kernel_test::kt_assert_eq!(rcv_nxt, base.wrapping_add(LEN as u32));
        let mut got = alloc::vec![0u8; LEN + 1];
        narf_kernel_test::kt_assert_eq!(r.read(&mut got), LEN);
        narf_kernel_test::kt_assert!(got[..LEN] == stream[..]);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/socket_buf", recv_buf_joins_pieces_that_touch);

    /// The pieces that touch are joined again only when an eighth of `sk_rcvbuf` was
    /// queued since the last time (`rcv_collapse_credit`), past the gap or before it.
    /// What arrives twice does not count.
    fn recv_buf_joins_pieces_only_after_new_memory() -> narf_kernel_test::TestResult {
        const LIMIT: usize = 64 * 1024;
        /// One-byte pieces that make up less than an eighth of `sk_rcvbuf`, and with
        /// one more do not.
        const FEW: u32 = (2 * LIMIT / 8 / (1 + OFO_RUN_OVERHEAD)) as u32;
        let mut r = RecvBuf::new(LIMIT);
        // Each piece is in front of the one before and touches it.
        let mut at = 40_000;
        let mut queue = |r: &mut RecvBuf, pieces: u32| {
            for _ in 0..pieces {
                at -= 1;
                r.queue(at, b"x", 0);
                r.queue(at, b"x", 0);
            }
        };
        // At first, and after the pieces were joined into one.
        for joined in [0, 1] {
            queue(&mut r, FEW);
            narf_kernel_test::kt_assert_eq!(r.collapse_out_of_order(), 0);
            narf_kernel_test::kt_assert_eq!(r.ofo.len() as u32, FEW + joined);
            queue(&mut r, 1);
            narf_kernel_test::kt_assert_eq!(r.collapse_out_of_order(), FEW + joined);
            narf_kernel_test::kt_assert_eq!(r.ofo.len(), 1);
        }
        // Data in order is new memory too.
        queue(&mut r, 1);
        narf_kernel_test::kt_assert_eq!(r.collapse_out_of_order(), 0);
        let in_order = alloc::vec![0u8; 2 * LIMIT / 8];
        narf_kernel_test::kt_assert_eq!(r.accept(0, &in_order, 0), in_order.len() as u32);
        narf_kernel_test::kt_assert_eq!(r.collapse_out_of_order(), 1);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!(
        "net/tcp/socket_buf",
        recv_buf_joins_pieces_only_after_new_memory
    );

    /// What arrives twice is reported as such, before the gap and past it, one
    /// range at a time.
    fn recv_buf_reports_what_came_twice() -> narf_kernel_test::TestResult {
        let base = u32::MAX - 20;
        let seq = |off: u32| base.wrapping_add(off);
        let range = |a: u32, b: u32| Some((seq(a), seq(b)));
        let data = [0u8; 100];
        let mut r = RecvBuf::new(4096);
        let mut rcv_nxt = r.accept(base, &data[..30], base);
        // (offset, length) and the range that came twice.
        for (off, len, want) in [
            (0u32, 30usize, range(0, 30)),
            (10, 5, range(10, 15)),
            (20, 20, range(20, 30)),
            (60, 10, None),
            (62, 5, range(62, 67)),
            (55, 10, range(60, 65)),
            (68, 12, range(68, 70)),
            (90, 5, None),
            // Reaches two runs that do not touch: the first counts.
            (50, 50, range(55, 80)),
            // Fills the gap and reaches into the run past it.
            (40, 15, range(50, 55)),
        ] {
            let q = r.queue(seq(off), &data[..len], rcv_nxt);
            narf_kernel_test::kt_assert_eq!((off, q.dup), (off, want));
            rcv_nxt = q.rcv_nxt;
        }
        narf_kernel_test::kt_assert_eq!(rcv_nxt, seq(100));
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/socket_buf", recv_buf_reports_what_came_twice);

    fn recv_buf_free_window_decreases() -> narf_kernel_test::TestResult {
        let mut r = RecvBuf::new(100);
        let initial = r.free_window();
        let _ = r.accept(0, &[0u8; 50], 0);
        let after = r.free_window();
        narf_kernel_test::kt_assert!(after < initial);
        narf_kernel_test::kt_assert_eq!(after, 50);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/socket_buf", recv_buf_free_window_decreases);

    /// Block copies must preserve byte order across the ring's wrap point
    /// for both buffers, including a partial read and a partial ACK.
    fn socket_bufs_copy_blocks_across_ring_wrap() -> narf_kernel_test::TestResult {
        let pattern = |start: usize, len: usize| -> alloc::vec::Vec<u8> {
            (start..start + len).map(|i| (i % 251) as u8).collect()
        };
        let mut r = RecvBuf::new(4096);
        let mut rcv_nxt = 0u32;
        let mut produced = 0usize;
        let mut consumed = 0usize;
        // Uneven write/read sizes walk the head through several wraps.
        for round in 0..40 {
            let chunk = pattern(produced, 700 + round * 13);
            let next = r.accept(rcv_nxt, &chunk, rcv_nxt);
            produced += next.wrapping_sub(rcv_nxt) as usize;
            rcv_nxt = next;
            let mut out = alloc::vec![0u8; 500 + round * 17];
            let n = r.read(&mut out);
            narf_kernel_test::kt_assert_eq!(&out[..n], &pattern(consumed, n)[..]);
            consumed += n;
        }
        let mut rest = alloc::vec![0u8; 8192];
        let n = r.read(&mut rest);
        narf_kernel_test::kt_assert_eq!(&rest[..n], &pattern(consumed, n)[..]);
        narf_kernel_test::kt_assert_eq!(consumed + n, produced);
        narf_kernel_test::kt_assert!(!r.has_data());

        let mut s = SendBuf::new(4096, 1000);
        let mut written = 0usize;
        let mut acked = 0usize;
        for round in 0..40 {
            written += s.write(&pattern(written, 900 + round * 7));
            let take = s.unsent_len().min(600 + round * 11);
            let (a, b) = s.unsent_slices(take);
            let mut seen = a.to_vec();
            seen.extend_from_slice(b);
            let sent_at = acked + s.inflight_bytes();
            narf_kernel_test::kt_assert_eq!(&seen[..], &pattern(sent_at, take)[..]);
            s.mark_sent(take);
            let release = s.inflight_bytes() / 2 + 1;
            let n = s.ack(s.unacked_head_seq.wrapping_add(release as u32));
            acked += n;
            narf_kernel_test::kt_assert_eq!(s.unacked_head_seq, 1000 + acked as u32);
        }
        let (a, b) = s.full_slices();
        let mut held = a.to_vec();
        held.extend_from_slice(b);
        narf_kernel_test::kt_assert_eq!(&held[..], &pattern(acked, written - acked)[..]);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!(
        "net/tcp/socket_buf",
        socket_bufs_copy_blocks_across_ring_wrap
    );
}
