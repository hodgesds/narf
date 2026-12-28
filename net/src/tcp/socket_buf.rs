// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Send + receive buffers with out-of-order reassembly.
//!
//! ## Send buffer
//!
//! `SendBuf` is a byte queue in pages ([`ByteQueue`]) that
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
//! - `out_of_order`: pieces that do not overlap, in the order of
//!   the stream, for the gap-fill flow.
//!
//! When a segment arrives:
//!
//! 1. If `seq == rcv_nxt`, push into `in_order`, advance
//!    `rcv_nxt`, then try to drain consecutive out-of-order
//!    segments into `in_order`.
//! 2. Else queue into `out_of_order` what of it is not there yet.
//!    Data that came is never moved to a longer piece, but for
//!    tiny ones that are joined.
//!
//! ## Window math
//!
//! `advertised_window()` returns the remaining capacity in
//! bytes; capped by the socket buffer limit (256 KiB default).
//!
//! Linux ref: `net/ipv4/tcp_input.c::tcp_data_queue`,
//! `net/ipv4/tcp_input.c::tcp_ofo_queue`,
//! `include/net/tcp.h::tcp_rcv_wnd_update`.

#![allow(dead_code)]

extern crate alloc;

use alloc::vec::Vec;
use core::ops::Bound;

use narf_lib::byte_queue::ByteQueue;
use narf_lib::tcb_map::TcbMap;

use super::sack::SackBlock;

/// Default receive buffer size — 256 KiB matches the spec
/// requirement and slots into the wscale=7 ceiling cleanly.
pub const DEFAULT_RCV_BUF: usize = 256 * 1024;
/// Default send buffer size — same convention.
pub const DEFAULT_SND_BUF: usize = 256 * 1024;

/// Send-side byte buffer. `unacked_head_seq` is the sequence
/// number of `bytes[0]`; bytes ahead of `next_send_offset` are
/// queued-but-unsent.
#[derive(Debug)]
pub struct SendBuf {
    bytes: ByteQueue,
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
            bytes: ByteQueue::new(),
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
        self.push(&data[..n])
    }

    /// Queue `data`, whatever the limit. Returns how much of it there was memory
    /// for.
    pub fn push(&mut self, data: &[u8]) -> usize {
        // Block copies (`skb_copy_to_page_nocache`), not a push per byte:
        // this runs under the connection lock on every `send(2)`.
        self.bytes.push(data)
    }

    /// The storage it should have for `n` more bytes ([`ByteQueue::capacity_for`]).
    pub fn capacity_for(&self, n: usize) -> usize {
        self.bytes.capacity_for(n, self.limit)
    }

    /// The storage that `n` more bytes need at least.
    pub fn least_capacity(&self, n: usize) -> usize {
        self.bytes.least_capacity(n)
    }

    /// How many bytes fit in the storage it has.
    pub fn room(&self) -> usize {
        self.bytes.room()
    }

    /// Get storage for `capacity` bytes, or what of that there is memory for.
    pub fn reserve(&mut self, capacity: usize) {
        self.bytes.try_reserve(capacity);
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

    /// The unsent bytes, at most `n` of them, piece by piece.
    pub fn unsent(&self, n: usize) -> impl Iterator<Item = &[u8]> + '_ {
        self.bytes.slices(self.sent_offset, n)
    }

    /// The `n` bytes from `offset` on (sent or unsent), piece by piece: byte 0 is
    /// that at `unacked_head_seq`. Used when retransmitting data at an arbitrary
    /// offset into the buffer (e.g. selective retransmit).
    pub fn bytes_at(&self, offset: usize, n: usize) -> impl Iterator<Item = &[u8]> + '_ {
        self.bytes.slices(offset, n)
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
        // Dropping an acknowledged prefix only moves the head.
        self.bytes.consume(n);
        self.bytes.trim();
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

/// What an out-of-order segment takes beside its data.
const SEGMENT: usize = size_of::<(i64, Vec<u8>)>();
/// The most that one piece of out-of-order data holds: a merged segment may have
/// 64 KiB, and it is copied under the connection lock.
const PIECE: usize = 16 * 1024;
/// Small segments are joined up to this length (`tcp_try_coalesce`): there may be
/// one for every byte.
const JOINED: usize = 2048;

/// Receive buffer + reassembly book.
#[derive(Debug, Default)]
pub struct RecvBuf {
    /// Contiguous in-order data the user can read.
    in_order: ByteQueue,
    /// `tp->out_of_order_queue`: data that waits to be stitched in, by where in
    /// the stream it starts ([`Self::place`]). No two pieces overlap.
    out_of_order: TcbMap<i64, Vec<u8>>,
    /// Bytes in `out_of_order`, and what they take.
    ooo_len: usize,
    ooo_held: usize,
    /// RCV.NXT as a place in the stream, whose low 32 bits are the sequence number.
    next: i64,
    /// Receive-buffer capacity in bytes.
    pub limit: usize,
}

impl RecvBuf {
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            ..Self::default()
        }
    }

    /// The place in the stream that has the sequence number `seq`: the one next to
    /// RCV.NXT, as sequence numbers come round again.
    fn place(&self, seq: u32) -> i64 {
        self.next + i64::from(seq.wrapping_sub(self.next as u32) as i32)
    }

    /// Put a piece in at a place where there is none.
    fn put_piece(&mut self, at: i64, data: Vec<u8>) {
        self.ooo_len += data.len();
        self.ooo_held += data.capacity() + SEGMENT;
        self.out_of_order.insert(at, data);
    }

    fn take_piece(&mut self, at: i64) {
        if let Some(data) = self.out_of_order.remove(&at) {
            self.ooo_len -= data.len();
            self.ooo_held -= data.capacity() + SEGMENT;
        }
    }

    /// `true` iff no in-order data is queued and no out-of-order
    /// segments are pending.
    pub fn is_idle(&self) -> bool {
        self.in_order.is_empty() && self.out_of_order.is_empty()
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
        self.in_order.consume(n);
        self.in_order.trim();
        n
    }

    /// The storage that the in-order queue should have for `n` more bytes
    /// ([`ByteQueue::capacity_for`]).
    pub fn capacity_for(&self, n: usize) -> usize {
        self.in_order.capacity_for(n, self.limit)
    }

    /// The storage that `n` more bytes in order need at least.
    pub fn least_capacity(&self, n: usize) -> usize {
        self.in_order.least_capacity(n)
    }

    /// Get storage for `capacity` bytes in order, or what of that there is memory
    /// for.
    pub fn reserve(&mut self, capacity: usize) {
        self.in_order.try_reserve(capacity);
    }

    /// Storage of the in-order queue alone.
    pub fn in_order_capacity(&self) -> usize {
        self.in_order.capacity()
    }

    /// Bytes that wait: for the reader, or for those missing before them.
    pub fn queued(&self) -> usize {
        self.in_order.len() + self.ooo_len
    }

    /// `tcp_prune_ofo_queue`: forget the last out-of-order segments that lie past
    /// `seq`, an eighth of the buffer at a time: small ones come in any number,
    /// and the caller asks for memory after each time. Whether there was one. The
    /// peer sends them again.
    pub fn prune_out_of_order(&mut self, seq: u32) -> bool {
        let goal = self.limit / 8;
        let seq = self.place(seq);
        let mut pruned = 0;
        while pruned <= goal {
            let last = match self.out_of_order.last_key_value() {
                Some((at, data)) if *at > seq => {
                    pruned += data.len();
                    *at
                }
                _ => break,
            };
            self.take_piece(last);
        }
        pruned != 0
    }

    /// `MSG_PEEK`: copy up to `dst.len()` in-order bytes without consuming
    /// them. Returns the byte count.
    pub fn peek(&self, dst: &mut [u8]) -> usize {
        self.in_order.copy_to(0, dst)
    }

    /// Bytes of storage currently allocated (in-order + out-of-order), with
    /// what each out-of-order segment takes beside its data: that may be a byte.
    pub fn capacity(&self) -> usize {
        self.in_order.capacity() + self.ooo_held
    }

    /// How far past `rcv_nxt` the out-of-order queue reaches (Linux
    /// `ooo_last_skb->end_seq - rcv_nxt`), 0 with no hole outstanding.
    pub fn ooo_span(&self, rcv_nxt: u32) -> u32 {
        self.out_of_order
            .last_key_value()
            .map(|(at, data)| ((at + data.len() as i64) as u32).wrapping_sub(rcv_nxt))
            .filter(|&span| (span as i32) > 0)
            .unwrap_or(0)
    }

    /// In-order bytes the user can read now.
    pub fn in_order_len(&self) -> usize {
        self.in_order.len()
    }

    /// `true` iff `read()` would return at least one byte.
    pub fn has_data(&self) -> bool {
        !self.in_order.is_empty()
    }

    /// Accept a segment of length `data.len()` starting at `seq`.
    /// If it's contiguous with `rcv_nxt` it lands directly in
    /// `in_order`; otherwise it goes into the out-of-order pool.
    /// What there is no memory for is left out, for the peer to send again.
    ///
    /// Returns the new `rcv_nxt` after stitching.
    pub fn accept(&mut self, seq: u32, data: &[u8], rcv_nxt: u32) -> u32 {
        self.next = self.place(rcv_nxt);
        // Trim bytes that are already in-order (pure overlap with
        // existing in_order delivery).
        let start = self.place(seq);
        let skip = (self.next - start).max(0) as usize;
        let Some(data) = data.get(skip..) else {
            return rcv_nxt;
        };
        let start = start + skip as i64;
        // Clamp to the window's right edge, `rcv_nxt + window()`, so
        // in-order + out-of-order bytes never exceed the buffer.
        let room = (self.window() as usize).saturating_sub((start - self.next) as usize);
        let data = &data[..data.len().min(room)];
        if data.is_empty() {
            return rcv_nxt;
        }
        if start != self.next {
            self.hold(start, data);
            return rcv_nxt;
        }
        let taken = self.in_order.push(data);
        self.next += taken as i64;
        if taken == data.len() {
            self.stitch();
        }
        self.next as u32
    }

    /// `tcp_data_queue_ofo`: keep what of `data`, from `start` on, is not here yet.
    fn hold(&mut self, mut start: i64, mut data: &[u8]) {
        let end = start + data.len() as i64;
        if let Some((at, held)) = self.out_of_order.range(..=start).next_back() {
            let held_to = at + held.len() as i64;
            if held_to >= end {
                return;
            }
            if held_to > start {
                data = &data[(held_to - start) as usize..];
                start = held_to;
            }
        }
        // What it covers goes, but for a piece that reaches further.
        while let Some((at, held)) = self.out_of_order.range(start..end).next() {
            let at = *at;
            if at + held.len() as i64 > end {
                data = &data[..(at - start) as usize];
                break;
            }
            self.take_piece(at);
        }
        if let Some((at, held)) = self.out_of_order.range_mut(..start).next_back() {
            let was = held.capacity();
            if at + held.len() as i64 == start
                && held.len() + data.len() <= JOINED
                && held.try_reserve(data.len()).is_ok()
            {
                held.extend_from_slice(data);
                self.ooo_len += data.len();
                self.ooo_held += held.capacity() - was;
                return;
            }
        }
        for piece in data.chunks(PIECE) {
            let mut copy = Vec::new();
            if copy.try_reserve_exact(piece.len()).is_err() {
                return;
            }
            copy.extend_from_slice(piece);
            self.put_piece(start, copy);
            start += piece.len() as i64;
        }
    }

    /// `tcp_ofo_queue`: move what has become contiguous to the in-order data.
    fn stitch(&mut self) {
        while let Some((at, held)) = self.out_of_order.first_key_value() {
            let at = *at;
            if at > self.next {
                return;
            }
            let rest = held.get((self.next - at) as usize..).unwrap_or(&[]);
            let taken = self.in_order.push(rest);
            self.next += taken as i64;
            if taken != rest.len() {
                return;
            }
            self.take_piece(at);
        }
    }

    /// The contiguous ranges that are held out of order, in the order of the
    /// stream.
    pub fn held_ranges(&self) -> impl Iterator<Item = SackBlock> + '_ {
        let mut pieces = self.out_of_order.iter().peekable();
        core::iter::from_fn(move || {
            let (left, held) = pieces.next()?;
            let mut right = left + held.len() as i64;
            while let Some((_, held)) = pieces.next_if(|(at, _)| **at == right) {
                right += held.len() as i64;
            }
            Some(SackBlock {
                left: *left as u32,
                right: right as u32,
            })
        })
    }

    /// The first part of `[seq, end)` that is held out of order.
    pub fn held_in(&self, seq: u32, end: u32) -> Option<SackBlock> {
        let (from, to) = (self.place(seq), self.place(end));
        if from >= to {
            return None;
        }
        let first = self.out_of_order.range(..=from).next_back();
        let behind = (Bound::Excluded(from), Bound::Excluded(to));
        let mut found: Option<(i64, i64)> = None;
        for (at, held) in first.into_iter().chain(self.out_of_order.range(behind)) {
            let left = from.max(*at);
            let right = to.min(at + held.len() as i64);
            if left >= right {
                continue;
            }
            match &mut found {
                None => found = Some((left, right)),
                Some((_, until)) if *until == left => *until = right,
                Some(_) => break,
            }
        }
        found.map(|(left, right)| SackBlock {
            left: left as u32,
            right: right as u32,
        })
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
        let blocks: Vec<_> = r.held_ranges().collect();
        narf_kernel_test::kt_assert_eq!(blocks.len(), 2);
        narf_kernel_test::kt_assert_eq!(blocks[0].left, 200);
        narf_kernel_test::kt_assert_eq!(blocks[1].left, 300);
        let _ = rcv_nxt;
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/socket_buf", recv_buf_sack_blocks_after_ooo);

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

    /// Segments that come in any order, twice, in part and past a hole make the
    /// stream that was sent, also where the sequence numbers come round.
    fn recv_buf_stitches_whatever_order() -> narf_kernel_test::TestResult {
        const LEN: usize = 300_000;
        let byte = |at: usize| (at % 251) as u8;
        let mut r = RecvBuf::new(LEN);
        let isn = 0u32.wrapping_sub(LEN as u32 / 2);
        let (mut next, mut seed) = (isn, 0x1234_5678_9abc_def1u64);
        let mut model = alloc::vec![false; LEN];
        let mut got = 0;
        while got < LEN {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            // Now and then the first byte that is missing.
            let hole = model.iter().position(|here| !here).unwrap_or(0);
            let at = match seed % 5 {
                0 => hole,
                _ => (hole + (seed >> 20) as usize % 100_000).min(LEN - 1),
            };
            let len = (1 + (seed >> 40) as usize % 40_000).min(LEN - at);
            let data: Vec<u8> = (at..at + len).map(byte).collect();
            next = r.accept(isn.wrapping_add(at as u32), &data, next);
            model[at..at + len].fill(true);
            let whole = model.iter().position(|here| !here).unwrap_or(LEN);
            narf_kernel_test::kt_assert_eq!(next, isn.wrapping_add(whole as u32));
            let held = model[whole..].iter().filter(|here| **here).count();
            narf_kernel_test::kt_assert_eq!(r.queued(), whole + held);
            narf_kernel_test::kt_assert!(r.capacity() >= r.queued());
            let ranges: usize = r.held_ranges().map(|range| range.len() as usize).sum();
            narf_kernel_test::kt_assert_eq!(ranges, held);
            got = whole;
        }
        let mut out = alloc::vec![0u8; LEN + 1];
        narf_kernel_test::kt_assert_eq!(r.read(&mut out), LEN);
        narf_kernel_test::kt_assert!(out[..LEN].iter().copied().eq((0..LEN).map(byte)));
        narf_kernel_test::kt_assert!(r.is_idle());
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/socket_buf", recv_buf_stitches_whatever_order);

    /// A hole at the front of a long window full of tiny segments: each arrives
    /// under the connection lock, which has no long piece of memory to give.
    fn recv_buf_holds_many_tiny_segments() -> narf_kernel_test::TestResult {
        const N: u32 = 20_000;
        let r = narf_lib::sync::IrqSafeSpinLock::new(RecvBuf::new(1 << 20));
        for n in 0..N {
            // Every other byte, so that no two of them join.
            r.lock().accept(2 * n + 2, b"x", 1);
        }
        let mut r = r.into_inner();
        narf_kernel_test::kt_assert_eq!(r.queued(), N as usize);
        narf_kernel_test::kt_assert_eq!(r.held_ranges().count(), N as usize);
        narf_kernel_test::kt_assert_eq!(r.held_in(7, 12), Some(SackBlock { left: 8, right: 9 }));
        // Those between them make one range of it.
        for n in 0..N - 1 {
            r.accept(2 * n + 3, b"y", 1);
        }
        narf_kernel_test::kt_assert_eq!(r.held_ranges().count(), 1);
        narf_kernel_test::kt_assert_eq!(r.accept(1, b"z", 1), 2 * N + 1);
        narf_kernel_test::kt_assert_eq!(r.queued(), 2 * N as usize);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/socket_buf", recv_buf_holds_many_tiny_segments);

    /// Block copies must preserve byte order across the end of a page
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
            let seen: Vec<u8> = s.unsent(take).flatten().copied().collect();
            let sent_at = acked + s.inflight_bytes();
            narf_kernel_test::kt_assert_eq!(&seen[..], &pattern(sent_at, take)[..]);
            s.mark_sent(take);
            let release = s.inflight_bytes() / 2 + 1;
            let n = s.ack(s.unacked_head_seq.wrapping_add(release as u32));
            acked += n;
            narf_kernel_test::kt_assert_eq!(s.unacked_head_seq, 1000 + acked as u32);
        }
        let held: Vec<u8> = s.bytes_at(0, s.len()).flatten().copied().collect();
        narf_kernel_test::kt_assert_eq!(&held[..], &pattern(acked, written - acked)[..]);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!(
        "net/tcp/socket_buf",
        socket_bufs_copy_blocks_across_ring_wrap
    );
}
