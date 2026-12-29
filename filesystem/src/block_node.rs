// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Follows Linux block/bdev.c (set_init_blocksize, set_blocksize, bdev_statx).
// Linux kernel credits: see LICENSES.md.

//! What every node of one block device shares: its block size
//! (`BLKBSZGET`), and which of its blocks are being written.

use crate::tcb_map::{ArenaString, TcbMap};
use alloc::sync::{Arc, Weak};
use core::ops::Range;
use core::sync::atomic::{AtomicU32, Ordering};
use core::task::{Poll, Waker};

use narf_block::knobs::DeviceLimits;
use narf_block::registry::BlockDeviceSync;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbVec;

/// What a program has to know of a block device to do direct I/O on it, in
/// bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockLimits {
    /// The logical block: where a direct transfer may start and end.
    pub logical: u32,
    /// `io_min`, the block size that `stat(2)` reports.
    pub io_min: u32,
    /// What the memory of a direct transfer has to be aligned to.
    pub dma_align: u32,
}

impl BlockLimits {
    pub(crate) fn of(dev: &dyn BlockDeviceSync) -> Self {
        let limits = DeviceLimits::read(dev);
        Self {
            logical: limits.lbs,
            io_min: limits.topo.min_io(limits.lbs),
            dma_align: limits.dma_alignment(),
        }
    }
}

/// The limits of the registered block device with number `rdev`, whatever
/// node names it (`bdev_statx`).
pub fn limits_of(rdev: u64) -> Option<BlockLimits> {
    let entry = narf_block::block_devices().into_iter().find(|entry| {
        let (major, minor) = crate::devfs_block::device_number(entry.name, entry.minor);
        crate::devfs::linux_makedev(major, minor) == rdev
    })?;
    Some(BlockLimits::of(&*entry.dev))
}

struct Writing {
    /// The blocks being written; no two overlap.
    ranges: TcbVec<Range<u64>>,
    waiters: TcbVec<Waker>,
}

/// Which blocks of a device are being written, for whoever writes parts of
/// blocks past the page cache.
pub struct BlockClaims(IrqSafeSpinLock<Writing>);

impl core::fmt::Debug for BlockClaims {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BlockClaims").finish_non_exhaustive()
    }
}

impl Default for BlockClaims {
    fn default() -> Self {
        Self::new()
    }
}

impl BlockClaims {
    pub const fn new() -> Self {
        Self(IrqSafeSpinLock::new(Writing {
            ranges: TcbVec::new(),
            waiters: TcbVec::new(),
        }))
    }

    /// Have `blocks` to oneself for a write, as its folio lock gives a block
    /// in Linux's page cache: a write of a part of a block reads the block
    /// first, and must not put back what another write replaced meanwhile.
    /// The holder must not claim blocks of the same device again.
    pub async fn claim(&self, blocks: Range<u64>) -> Claimed<'_> {
        core::future::poll_fn(|cx| {
            let mut writing = self.0.lock();
            let taken = writing
                .ranges
                .iter()
                .any(|range| range.start < blocks.end && blocks.start < range.end);
            if !taken {
                writing.ranges.push(blocks.clone());
                return Poll::Ready(());
            }
            if !writing.waiters.iter().any(|w| w.will_wake(cx.waker())) {
                writing.waiters.push(cx.waker().clone());
            }
            Poll::Pending
        })
        .await;
        Claimed {
            claims: self,
            blocks,
        }
    }
}

/// Blocks that [`BlockClaims::claim`] gave, until this is dropped.
#[derive(Debug)]
pub struct Claimed<'a> {
    claims: &'a BlockClaims,
    blocks: Range<u64>,
}

impl Drop for Claimed<'_> {
    fn drop(&mut self) {
        let waiters = {
            let mut writing = self.claims.0.lock();
            if let Some(at) = writing.ranges.iter().position(|r| *r == self.blocks) {
                writing.ranges.swap_remove(at);
            }
            core::mem::take(&mut writing.waiters)
        };
        for waiter in waiters {
            waiter.wake();
        }
    }
}

/// The state that the open files of one block device share, for as long as
/// one of them is open.
pub(crate) struct BlockNode {
    /// What `BLKBSZSET` asked for; 0 for the initial size.
    block_size: AtomicU32,
    pub(crate) claims: BlockClaims,
}

static NODES: IrqSafeSpinLock<TcbMap<ArenaString, Weak<BlockNode>>> =
    IrqSafeSpinLock::new(TcbMap::new());

impl BlockNode {
    /// For a device that has no name, and so no other node.
    pub(crate) fn unnamed() -> Arc<Self> {
        Arc::new(Self {
            block_size: AtomicU32::new(0),
            claims: BlockClaims::new(),
        })
    }

    /// The state of the registered device `name`.
    pub(crate) fn of(name: &str) -> Arc<Self> {
        let mut nodes = NODES.lock();
        if let Some(node) = nodes.get(name).and_then(Weak::upgrade) {
            return node;
        }
        nodes.retain(|_, node| node.strong_count() != 0);
        let node = Self::unnamed();
        nodes.insert(ArenaString::copy_from_str(name), Arc::downgrade(&node));
        node
    }

    /// The block size of a device of `bytes` bytes in blocks of `logical`:
    /// the one it was given, or up to a page as the size of the device allows
    /// (`set_init_blocksize`).
    pub(crate) fn block_size(&self, logical: u32, bytes: u64) -> u32 {
        let given = self.block_size.load(Ordering::Relaxed);
        if given != 0 {
            return given.max(logical);
        }
        let mut size = logical;
        while size < 4096 && bytes & u64::from(size) == 0 {
            size <<= 1;
        }
        size
    }

    /// `set_blocksize`: `false` for a size that no block has, or that is less
    /// than the logical block.
    pub(crate) fn set_block_size(&self, size: u32, logical: u32) -> bool {
        let valid = narf_block::is_valid_block_size(size) && size >= logical;
        if valid {
            self.block_size.store(size, Ordering::Relaxed);
        }
        valid
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use core::future::Future;
    use core::pin::pin;
    use core::task::Context;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// Writes that meet in a block take turns; others do not wait.
    fn smoke_block_claims_take_turns() -> TestResult {
        let claims = BlockClaims::new();
        let mut cx = Context::from_waker(Waker::noop());
        let mut first = pin!(claims.claim(2..4));
        let mut second = pin!(claims.claim(3..5));
        let mut apart = pin!(claims.claim(4..6));
        let Poll::Ready(held) = first.as_mut().poll(&mut cx) else {
            return TestResult::Fail("a free block was not given");
        };
        if second.as_mut().poll(&mut cx).is_ready() {
            return TestResult::Fail("a block was given twice");
        }
        if apart.as_mut().poll(&mut cx).is_pending() {
            return TestResult::Fail("a write waited for other blocks");
        }
        drop(held);
        // `apart` had its guard dropped at once.
        if second.as_mut().poll(&mut cx).is_pending() {
            return TestResult::Fail("a block was not given back");
        }
        let left = claims.0.lock().ranges.len();
        if left != 0 {
            return TestResult::Fail("a claim outlived its guard");
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/block_node", smoke_block_claims_take_turns);

    /// `set_init_blocksize`, `set_blocksize`, and who shares the result.
    fn smoke_block_node_block_size() -> TestResult {
        const NAME: &str = "smoke-no-such-disk";
        let node = BlockNode::of(NAME);
        for (logical, bytes, want) in [
            (512, 1 << 20, 4096),
            (512, 1536, 512),
            (1024, 5 << 11, 2048),
            (512, 0, 4096),
            (4096, 1 << 20, 4096),
            (65536, 1 << 20, 65536),
        ] {
            if node.block_size(logical, bytes) != want {
                return TestResult::Fail("wrong initial block size");
            }
        }
        for (size, logical, valid) in [
            (0, 512, false),
            (3000, 512, false),
            (512, 4096, false),
            (1 << 17, 512, false),
            (65536, 512, true),
            (1024, 512, true),
        ] {
            if node.set_block_size(size, logical) != valid {
                return TestResult::Fail("wrong sizes taken or refused");
            }
        }
        if BlockNode::of(NAME).block_size(512, 1 << 20) != 1024 {
            return TestResult::Fail("two nodes of a device differ in block size");
        }
        drop(node);
        if BlockNode::of(NAME).block_size(512, 1 << 20) != 4096 {
            return TestResult::Fail("a block size outlived the last node");
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/block_node", smoke_block_node_block_size);
}
