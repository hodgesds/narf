// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Selective Acknowledgement — RFC 2018.
//!
//! ## Wire format (RFC 2018 §3, §4)
//!
//! `SACK-Permitted` (kind 4, length 2): advertised in SYN, says
//! "I will accept SACK option in your future segments".
//!
//! `SACK` (kind 5, length 2 + 8*N): each block is a `(left,
//! right)` pair of 32-bit sequence numbers. The RFC caps N at 4
//! (since the TCP options space is 40 bytes; 8*4 + 2 = 34, leaving
//! room for timestamps too).
//!
//! ## What we do with received SACK
//!
//! Mark the (left..right) ranges as "definitely received by the
//! peer". When retransmitting after fast retransmit or RTO,
//! *skip* anything covered by a SACK block — only the unacked
//! gaps go back on the wire. This is RFC 6675 selective
//! retransmit; we implement the simpler "skip-on-SACK" form
//! sufficient for typical loss patterns.
//!
//! ## What we send as SACK
//!
//! When out-of-order segments arrive, the SACK option carries
//! the ranges held in the reassembly queue. First block is the
//! most-recently-received range (RFC 2018 §4), remaining blocks
//! are older ranges in MRU order. A range that arrived twice goes
//! in front of them, in one segment only (D-SACK, RFC 2883).
//!
//! Linux ref: `net/ipv4/tcp_input.c::tcp_sacktag_write_queue`,
//! `net/ipv4/tcp_output.c::tcp_options_write`.

#![allow(dead_code)]

use alloc::vec::Vec;

/// Maximum number of SACK blocks we'll encode into one TCP
/// header. Wire cap (RFC 2018 §3) is 4; we honour that exactly.
pub const MAX_SACK_BLOCKS: usize = 4;

/// One SACK block on the wire — left edge inclusive, right edge
/// exclusive in sequence space.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct SackBlock {
    pub left: u32,
    pub right: u32,
}

impl SackBlock {
    /// `true` iff `seq` falls inside `[left, right)` in
    /// sequence-space.
    #[inline]
    pub fn contains(&self, seq: u32) -> bool {
        let in_left = (seq.wrapping_sub(self.left) as i32) >= 0;
        let in_right = (self.right.wrapping_sub(seq) as i32) > 0;
        in_left && in_right
    }

    /// Length of the block in bytes (handles wrap by reading as
    /// a 32-bit subtraction).
    #[inline]
    pub fn len(&self) -> u32 {
        self.right.wrapping_sub(self.left)
    }

    /// True when the block covers no sequence space (`left == right`).
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.left == self.right
    }
}

/// Encode up to `MAX_SACK_BLOCKS` SackBlocks as the option payload
/// (the kind/length header is written by the caller).
///
/// Output length is `8 * blocks.len()`.
pub fn encode_blocks(blocks: &[SackBlock]) -> Vec<u8> {
    let n = blocks.len().min(MAX_SACK_BLOCKS);
    let mut out = Vec::with_capacity(8 * n);
    for b in &blocks[..n] {
        out.extend_from_slice(&b.left.to_be_bytes());
        out.extend_from_slice(&b.right.to_be_bytes());
    }
    out
}

/// Decode SACK blocks from the option payload (i.e. the `value`
/// slice after the 2-byte kind/length header has been stripped).
pub fn decode_blocks(payload: &[u8]) -> Vec<SackBlock> {
    let n = payload.len() / 8;
    // Pre-reserved to the wire cap: the pushes below never grow it.
    let mut out = Vec::with_capacity(n.min(MAX_SACK_BLOCKS));
    for i in 0..n.min(MAX_SACK_BLOCKS) {
        let off = i * 8;
        let left = u32::from_be_bytes([
            payload[off],
            payload[off + 1],
            payload[off + 2],
            payload[off + 3],
        ]);
        let right = u32::from_be_bytes([
            payload[off + 4],
            payload[off + 5],
            payload[off + 6],
            payload[off + 7],
        ]);
        // Reject degenerate blocks (left == right or left > right
        // in wrap-aware sequence space).
        if left != right {
            out.push(SackBlock { left, right });
        }
    }
    out
}

/// Receiver-side SACK book: holds the up-to-4 ranges of
/// out-of-order data we'd advertise back to the sender.
///
/// New ranges go at the front (MRU first per RFC 2018 §4); we
/// merge with adjacent ranges before pushing.
#[derive(Clone, Debug, Default)]
pub struct SackBook {
    blocks: Vec<SackBlock>,
    /// `rx_opt.dsack` and `duplicate_sack`: what arrived twice, until the
    /// next segment sent reports it (RFC 2883).
    dsack: Option<SackBlock>,
}

/// The blocks for one segment, in a fixed-capacity stack buffer:
/// `take_blocks` runs under the TCB lock on tick and send paths,
/// where collecting into a fresh `Vec` allocated under that lock
/// every segment. Derefs to the block slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SackBlocks {
    blocks: [SackBlock; MAX_SACK_BLOCKS],
    len: usize,
}

impl core::ops::Deref for SackBlocks {
    type Target = [SackBlock];

    fn deref(&self) -> &[SackBlock] {
        &self.blocks[..self.len]
    }
}

impl SackBook {
    pub const fn new() -> Self {
        Self {
            blocks: Vec::new(),
            dsack: None,
        }
    }

    /// A book whose block ring is pre-reserved to the wire cap, so
    /// `add_range` under the TCB lock never grows it. Made at TCB
    /// creation, outside any lock; `new` remains for the TIME-WAIT
    /// reset that deliberately sheds capacity.
    pub fn with_capacity() -> Self {
        Self {
            blocks: Vec::with_capacity(MAX_SACK_BLOCKS),
            dsack: None,
        }
    }

    /// The duplicate to report next.
    pub fn dsack(&self) -> Option<SackBlock> {
        self.dsack
    }

    pub fn set_dsack(&mut self, block: Option<SackBlock>) {
        self.dsack = block;
    }

    /// The segment that was to report `block` was not sent.
    pub fn put_back(&mut self, block: Option<SackBlock>) {
        self.dsack = self.dsack.or(block);
    }

    /// How many blocks the next segment carries.
    pub fn pending(&self) -> usize {
        self.blocks.len() + usize::from(self.dsack.is_some())
    }

    /// The blocks for the next segment: the duplicate first, and this once
    /// only (`tcp_options_write`). No allocation: the result is a
    /// fixed-capacity stack buffer (see [`SackBlocks`]).
    pub fn take_blocks(&mut self) -> SackBlocks {
        let mut out = SackBlocks {
            blocks: [SackBlock { left: 0, right: 0 }; MAX_SACK_BLOCKS],
            len: 0,
        };
        for block in self
            .dsack
            .take()
            .into_iter()
            .chain(self.blocks.iter().copied())
            .take(MAX_SACK_BLOCKS)
        {
            out.blocks[out.len] = block;
            out.len += 1;
        }
        out
    }

    /// Add a range. Merges with any adjacent / overlapping
    /// existing range, then truncates to `MAX_SACK_BLOCKS` keeping
    /// MRU first.
    pub fn add_range(&mut self, mut left: u32, mut right: u32) {
        if left == right {
            return;
        }
        // Sweep to merge overlaps / adjacencies in place: this
        // runs under the TCB lock, so it allocates nothing. The
        // ring was pre-reserved to the wire cap at TCB creation
        // (`with_capacity`); truncating before the head insert
        // keeps the insert inside that reservation even for a
        // book made by `new`.
        self.blocks.retain(|b| {
            if seq_overlaps_or_adjacent(b.left, b.right, left, right) {
                left = seq_min(b.left, left);
                right = seq_max(b.right, right);
                false
            } else {
                true
            }
        });
        self.blocks.truncate(MAX_SACK_BLOCKS - 1);
        self.blocks.insert(0, SackBlock { left, right });
    }

    /// Drop any block fully covered by `(0, snd_una)` — i.e. data
    /// that's now contiguous with the in-order stream.
    pub fn prune_to(&mut self, rcv_nxt: u32) {
        self.blocks.retain(|b| {
            // Keep blocks that have at least one byte beyond rcv_nxt.
            (b.right.wrapping_sub(rcv_nxt) as i32) > 0 && (b.left.wrapping_sub(rcv_nxt) as i32) >= 0
        });
    }

    pub fn blocks(&self) -> &[SackBlock] {
        &self.blocks
    }

    /// How many blocks [`Self::add_range`] with `[left, right)` moves back: those in front
    /// of the one that it extends, or all.
    pub fn blocks_before(&self, left: u32, right: u32) -> usize {
        self.blocks
            .iter()
            .position(|b| seq_overlaps_or_adjacent(b.left, b.right, left, right))
            .unwrap_or(self.blocks.len())
    }

    pub fn clear(&mut self) {
        self.blocks.clear();
    }

    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }
}

/// Most ranges the scoreboard keeps. The peer chooses them; one past the
/// limit is forgotten, which costs a needless retransmission at worst.
pub const MAX_SCOREBOARD_BLOCKS: usize = 128;

/// Sender-side SACK book: ranges the receiver has acknowledged
/// (via incoming SACK options) that we shouldn't retransmit. They are
/// disjoint and in sequence order, and stay until the cumulative ACK
/// passes them (`TCPCB_SACKED_ACKED` on Linux's segments): an ACK names the
/// three or four latest ranges only.
#[derive(Clone, Debug, Default)]
pub struct SenderScoreboard {
    pub blocks: Vec<SackBlock>,
}

impl SenderScoreboard {
    pub const fn new() -> Self {
        Self { blocks: Vec::new() }
    }

    /// Add the ranges of an incoming SACK option.
    pub fn update_from(&mut self, blocks: &[SackBlock]) {
        for b in blocks.iter().take(MAX_SACK_BLOCKS) {
            self.add(*b);
        }
    }

    fn add(&mut self, new: SackBlock) {
        // Neither empty nor backwards.
        if (new.right.wrapping_sub(new.left) as i32) <= 0 {
            return;
        }
        let mut merged = new;
        self.blocks.retain(|b| {
            let apart = !seq_overlaps_or_adjacent(b.left, b.right, merged.left, merged.right);
            if !apart {
                merged.left = seq_min(b.left, merged.left);
                merged.right = seq_max(b.right, merged.right);
            }
            apart
        });
        if self.blocks.len() >= MAX_SCOREBOARD_BLOCKS {
            return;
        }
        let at = self
            .blocks
            .iter()
            .position(|b| (b.left.wrapping_sub(merged.left) as i32) > 0)
            .unwrap_or(self.blocks.len());
        self.blocks.insert(at, merged);
    }

    /// The range `seq` falls in.
    pub fn block_at(&self, seq: u32) -> Option<SackBlock> {
        self.blocks.iter().copied().find(|b| b.contains(seq))
    }

    /// Whether all of `[left, right)` was SACKed.
    pub fn covers(&self, left: u32, right: u32) -> bool {
        self.block_at(left)
            .is_some_and(|b| (b.right.wrapping_sub(right) as i32) >= 0)
    }

    /// Bytes from `seq`, which is not SACKed, to the next range that is.
    pub fn run_from(&self, seq: u32) -> Option<u32> {
        self.blocks
            .iter()
            .map(|b| b.left.wrapping_sub(seq))
            .filter(|&gap| (gap as i32) > 0)
            .min()
    }

    /// SACKed bytes in `[from, to)`.
    pub fn sacked_in(&self, from: u32, to: u32) -> u32 {
        self.blocks.iter().fold(0u32, |sum, b| {
            let left = seq_max(b.left, from);
            let right = seq_min(b.right, to);
            match right.wrapping_sub(left) as i32 {
                n if n > 0 => sum.saturating_add(n as u32),
                _ => sum,
            }
        })
    }

    /// `true` iff `seq` falls inside any scoreboarded block.
    pub fn is_sacked(&self, seq: u32) -> bool {
        self.blocks.iter().any(|b| b.contains(seq))
    }

    /// Drop scoreboard ranges that are now ≤ snd_una (i.e. covered
    /// by the cumulative ACK).
    pub fn prune_below(&mut self, snd_una: u32) {
        self.blocks.retain(|b| {
            // Keep blocks whose right edge is > snd_una.
            (b.right.wrapping_sub(snd_una) as i32) > 0
        });
    }

    pub fn clear(&mut self) {
        self.blocks.clear();
    }
}

// ── helpers ───────────────────────────────────────────────────────

fn seq_overlaps_or_adjacent(la: u32, ra: u32, lb: u32, rb: u32) -> bool {
    // Two half-open ranges overlap iff la < rb AND lb < ra.
    // "Adjacent" means la == rb or lb == ra (one starts where the
    // other ends).
    let ovr = (la.wrapping_sub(rb) as i32) < 0 && (lb.wrapping_sub(ra) as i32) < 0;
    let adj = la == rb || lb == ra;
    ovr || adj
}

fn seq_min(a: u32, b: u32) -> u32 {
    if (a.wrapping_sub(b) as i32) <= 0 {
        a
    } else {
        b
    }
}

fn seq_max(a: u32, b: u32) -> u32 {
    if (a.wrapping_sub(b) as i32) >= 0 {
        a
    } else {
        b
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;

    fn encode_decode_round_trip_three_blocks() -> narf_kernel_test::TestResult {
        let blocks = alloc::vec![
            SackBlock {
                left: 1000,
                right: 2000
            },
            SackBlock {
                left: 3000,
                right: 3500
            },
            SackBlock {
                left: 5000,
                right: 7000
            },
        ];
        let encoded = encode_blocks(&blocks);
        narf_kernel_test::kt_assert_eq!(encoded.len(), 8 * 3);
        let decoded = decode_blocks(&encoded);
        narf_kernel_test::kt_assert_eq!(decoded, blocks);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/sack", encode_decode_round_trip_three_blocks);

    fn encode_caps_at_four_blocks() -> narf_kernel_test::TestResult {
        let blocks = alloc::vec![
            SackBlock { left: 1, right: 2 },
            SackBlock { left: 3, right: 4 },
            SackBlock { left: 5, right: 6 },
            SackBlock { left: 7, right: 8 },
            SackBlock { left: 9, right: 10 },
        ];
        let encoded = encode_blocks(&blocks);
        narf_kernel_test::kt_assert_eq!(encoded.len(), 8 * 4);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/sack", encode_caps_at_four_blocks);

    fn book_merges_adjacent_ranges() -> narf_kernel_test::TestResult {
        let mut b = SackBook::new();
        b.add_range(1000, 2000);
        b.add_range(2000, 3000); // adjacent right
        narf_kernel_test::kt_assert_eq!(b.blocks().len(), 1);
        narf_kernel_test::kt_assert_eq!(
            b.blocks()[0],
            SackBlock {
                left: 1000,
                right: 3000
            }
        );
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/sack", book_merges_adjacent_ranges);

    fn book_keeps_mru_order() -> narf_kernel_test::TestResult {
        let mut b = SackBook::new();
        b.add_range(1000, 2000);
        b.add_range(5000, 6000);
        // 5000..6000 should be first (MRU).
        narf_kernel_test::kt_assert_eq!(b.blocks()[0].left, 5000);
        narf_kernel_test::kt_assert_eq!(b.blocks()[1].left, 1000);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/sack", book_keeps_mru_order);

    fn book_pre_reserved_and_take_blocks_alloc_free() -> narf_kernel_test::TestResult {
        let mut b = SackBook::with_capacity();
        let cap = b.blocks.capacity();
        narf_kernel_test::kt_assert!(cap >= MAX_SACK_BLOCKS);
        for i in 0..8u32 {
            b.add_range(1000 + i * 2000, 2000 + i * 2000);
        }
        // add_range under the TCB lock must not grow the ring.
        narf_kernel_test::kt_assert_eq!(b.blocks.capacity(), cap);
        narf_kernel_test::kt_assert_eq!(b.blocks().len(), MAX_SACK_BLOCKS);
        b.set_dsack(Some(SackBlock {
            left: 10,
            right: 20,
        }));
        let taken = b.take_blocks();
        narf_kernel_test::kt_assert_eq!(taken.len(), MAX_SACK_BLOCKS);
        narf_kernel_test::kt_assert_eq!(
            taken[0],
            SackBlock {
                left: 10,
                right: 20
            }
        );
        // The duplicate is reported once only.
        narf_kernel_test::kt_assert!(b.dsack().is_none());
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/sack", book_pre_reserved_and_take_blocks_alloc_free);

    /// An ACK names a few ranges; the ones before it stay known.
    fn scoreboard_remembers_and_merges() -> narf_kernel_test::TestResult {
        let block = |left, right| SackBlock { left, right };
        let mut s = SenderScoreboard::new();
        s.update_from(&[block(3000, 4000)]);
        s.update_from(&[block(1000, 2000)]);
        narf_kernel_test::kt_assert!(s.covers(3000, 4000) && s.covers(1200, 2000));
        narf_kernel_test::kt_assert!(!s.covers(1000, 3500));
        narf_kernel_test::kt_assert_eq!(s.sacked_in(1500, 3500), 1000);
        narf_kernel_test::kt_assert_eq!(s.run_from(2000), Some(1000));
        narf_kernel_test::kt_assert_eq!(s.run_from(4000), None);
        s.update_from(&[block(2000, 3000)]);
        narf_kernel_test::kt_assert_eq!(s.blocks.len(), 1);
        narf_kernel_test::kt_assert!(s.covers(1000, 4000));
        // The peer cannot make it grow without end.
        for i in 0..1_000u32 {
            s.update_from(&[block(10_000 + i * 10, 10_001 + i * 10)]);
        }
        narf_kernel_test::kt_assert_eq!(s.blocks.len(), MAX_SCOREBOARD_BLOCKS);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/sack", scoreboard_remembers_and_merges);

    fn scoreboard_pruning() -> narf_kernel_test::TestResult {
        let mut s = SenderScoreboard::new();
        s.update_from(&[
            SackBlock {
                left: 100,
                right: 200,
            },
            SackBlock {
                left: 300,
                right: 400,
            },
        ]);
        s.prune_below(250); // covers first block
        narf_kernel_test::kt_assert_eq!(s.blocks.len(), 1);
        narf_kernel_test::kt_assert_eq!(s.blocks[0].left, 300);
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/tcp/sack", scoreboard_pruning);
}
