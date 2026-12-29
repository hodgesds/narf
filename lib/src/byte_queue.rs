// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! A queue of bytes in pages: what a stream socket holds of its stream.
//!
//! A ring in one piece has to move to a longer one as it fills, under the
//! socket's spinlock, where a megabyte of contiguous memory is not to be had. As
//! the fragments of an skb do, these bytes lie in pages, and a page that there is
//! no memory for is one that the queue says it has not got.

use alloc::boxed::Box;
use core::fmt;

use crate::tcb_map::TcbQueue;

/// Bytes of a block.
pub const BLOCK: usize = 4096;

pub struct ByteQueue {
    /// Those with bytes, and behind them the empty ones.
    blocks: TcbQueue<Box<[u8; BLOCK]>>,
    /// Where in the first block the first byte is.
    head: usize,
    len: usize,
}

impl ByteQueue {
    pub const fn new() -> Self {
        Self {
            blocks: TcbQueue::new(),
            head: 0,
            len: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Bytes of memory that it has.
    pub fn capacity(&self) -> usize {
        self.blocks.len() * BLOCK
    }

    /// How many bytes fit in without more memory.
    pub fn room(&self) -> usize {
        self.capacity() - self.head - self.len
    }

    /// The least capacity, from what it has on, with which `n` more bytes fit.
    pub fn least_capacity(&self, n: usize) -> usize {
        (self.head + self.len + n)
            .next_multiple_of(BLOCK)
            .max(self.capacity())
    }

    /// The capacity it should have for `n` more bytes: when they do not fit twice
    /// what it has, but not more than `limit` if they fit in that.
    pub fn capacity_for(&self, n: usize, limit: usize) -> usize {
        if n <= self.room() {
            return self.capacity();
        }
        let twice = self.capacity().saturating_mul(2).min(limit);
        self.least_capacity(n).max(twice / BLOCK * BLOCK)
    }

    /// Get memory until the capacity is `capacity`. `false` where there is not so
    /// much: it has what there was.
    pub fn try_reserve(&mut self, capacity: usize) -> bool {
        while self.capacity() < capacity {
            if self.blocks.try_reserve_one().is_err() {
                return false;
            }
            let Ok(block) = Box::<[u8; BLOCK]>::try_new_zeroed() else {
                return false;
            };
            // SAFETY: bytes of zero are bytes.
            self.blocks.push_back(unsafe { block.assume_init() });
        }
        true
    }

    /// Put in as much of `data` as there is memory for. Returns how much that was.
    pub fn push(&mut self, data: &[u8]) -> usize {
        let mut done = 0;
        while done < data.len() {
            let at = self.head + self.len;
            if at == self.capacity() && !self.try_reserve(at + BLOCK) {
                break;
            }
            let into = &mut self.blocks[at / BLOCK][at % BLOCK..];
            let n = into.len().min(data.len() - done);
            into[..n].copy_from_slice(&data[done..done + n]);
            done += n;
            self.len += n;
        }
        done
    }

    /// The bytes from `from` on, at most `n` of them, block by block.
    pub fn slices(&self, from: usize, n: usize) -> impl Iterator<Item = &[u8]> + '_ {
        let mut at = self.head + from.min(self.len);
        let end = at + n.min(self.len - from.min(self.len));
        core::iter::from_fn(move || {
            if at == end {
                return None;
            }
            let start = at % BLOCK;
            let n = (BLOCK - start).min(end - at);
            let slice = &self.blocks[at / BLOCK][start..start + n];
            at += n;
            Some(slice)
        })
    }

    /// Copy the bytes from `from` on to `dst`. Returns how many that were.
    pub fn copy_to(&self, from: usize, dst: &mut [u8]) -> usize {
        let mut done = 0;
        for slice in self.slices(from, dst.len()) {
            dst[done..done + slice.len()].copy_from_slice(slice);
            done += slice.len();
        }
        done
    }

    /// Drop the first `n` bytes. The memory stays, for those to come.
    pub fn consume(&mut self, n: usize) {
        let n = n.min(self.len);
        self.len -= n;
        self.head += n;
        while self.head >= BLOCK {
            let Some(block) = self.blocks.pop_front() else {
                break;
            };
            self.blocks.push_back(block);
            self.head -= BLOCK;
        }
        if self.len == 0 {
            self.head = 0;
        }
    }

    /// Bytes have left: free memory of which no more than a quarter is used. A
    /// block may stay.
    pub fn trim(&mut self) {
        let capacity = self.capacity();
        if capacity <= BLOCK || self.len > capacity / 4 {
            return;
        }
        let kept = match self.len {
            0 => 0,
            _ => (capacity / 2 / BLOCK).max(1),
        };
        let used = (self.head + self.len).div_ceil(BLOCK);
        while self.blocks.len() > kept.max(used) {
            drop(self.blocks.pop_back());
        }
    }

    /// Drop all bytes, and the memory.
    pub fn clear(&mut self) {
        *self = Self::new();
    }
}

impl Default for ByteQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for ByteQueue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ByteQueue")
            .field("len", &self.len)
            .field("capacity", &self.capacity())
            .finish()
    }
}

mod tests {
    use super::*;
    use crate::sync::IrqSafeSpinLock;
    use alloc::collections::VecDeque;
    use alloc::vec;
    use alloc::vec::Vec;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// What goes in comes out, over many blocks and with blocks used again.
    fn smoke_byte_queue_keeps_the_stream() -> TestResult {
        let mut queue = ByteQueue::new();
        let mut model = VecDeque::new();
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        for round in 0..4000usize {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let n = (seed % 9000) as usize;
            if model.len() < 200_000 && (round < 2000 || (seed >> 40) % 4 == 0) {
                let data: Vec<u8> = (0..n).map(|i| (i ^ round) as u8).collect();
                if queue.push(&data) != n {
                    return TestResult::Fail("bytes were refused");
                }
                model.extend(&data);
            } else {
                let mut data = vec![0; n];
                let got = queue.copy_to(0, &mut data);
                if got != n.min(model.len()) || !data[..got].iter().eq(model.range(..got)) {
                    return TestResult::Fail("other bytes came out");
                }
                queue.consume(got);
                model.drain(..got);
                queue.trim();
            }
            if queue.len() != model.len() || queue.room() + queue.len() > queue.capacity() {
                return TestResult::Fail("the queue miscounts");
            }
            let from = model.len() / 3;
            let some: Vec<u8> = queue.slices(from, 6000).flatten().copied().collect();
            if !some.iter().eq(model.range(from..).take(6000)) {
                return TestResult::Fail("the slices are of another part");
            }
        }
        queue.consume(usize::MAX);
        queue.trim();
        if !queue.is_empty() || queue.capacity() > BLOCK {
            return TestResult::Fail("an empty queue kept its memory");
        }
        TestResult::Pass
    }
    kernel_test_in!("lib/byte_queue", smoke_byte_queue_keeps_the_stream);

    /// A stream longer than any one piece of memory, queued under a spinlock.
    fn smoke_byte_queue_grows_under_a_lock() -> TestResult {
        const LEN: usize = 6 << 20;
        let queue = IrqSafeSpinLock::new(ByteQueue::new());
        let data = vec![7u8; 64 * 1024];
        for _ in 0..LEN / data.len() {
            if queue.lock().push(&data) != data.len() {
                return TestResult::Fail("bytes were refused");
            }
        }
        let queue = queue.into_inner();
        if queue.len() != LEN || queue.slices(0, LEN).flatten().any(|byte| *byte != 7) {
            return TestResult::Fail("bytes were lost");
        }
        TestResult::Pass
    }
    kernel_test_in!("lib/byte_queue", smoke_byte_queue_grows_under_a_lock);
}
