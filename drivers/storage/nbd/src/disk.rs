// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// SPDX-FileCopyrightText: 1997-2000, 2008 Pavel Machek <pavel@ucw.cz>
// SPDX-FileCopyrightText: 2000-2002 Steven Whitehouse, James Bottomley, Jens Axboe and others
//
// Linux sources for this file:
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/block/nbd.c
// Modified 2026-12-24: rewritten in Rust for NARF; the disk is an object of
// its own that keeps to the set-up it was made for.
// Linux kernel credits: see LICENSES.md.

//! The disk that the block layer sees.
//!
//! There is one for each set-up, so whoever still has the disk of a former
//! one, a mount for example, gets errors and never another server's data.

use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_block::queue::{
    ready_completion, ready_result, BoxedCancel, BoxedCompletion, BoxedResult, QueueLimits,
};
use narf_block::registry::{BlockCaps, BlockDeviceSync, BlockIoError};
use narf_block::sg::SgRequest;
use narf_block::topology::BlockTopology;
use narf_block::{
    BlockCompletion, BlockError, BlockOp, BlockQueue, BlockRequest, CancelResult, LbaRange,
};
use narf_filesystem::wait_sync;

use crate::device::Device;
use crate::proto::{Op, FLAG_READ_ONLY, FLAG_SEND_FLUSH, FLAG_SEND_FUA, FLAG_SEND_TRIM};
use crate::queue::{Bytes, Cmd, Config, Failed, Payload, QUEUE_DEPTH};

/// `blk_queue_max_hw_sectors(65536)`: servers refuse more at once.
const MAX_BYTES: u32 = 65536 * 512;
/// A synchronous transfer goes in requests of this size (`max_sectors`), and
/// so many of them at a time.
const PIECE: usize = 256 * 512;
const PIECES: usize = 8;

#[derive(Clone, Debug)]
pub struct Disk {
    device: Weak<Device>,
    config: Arc<Config>,
    bytes: Arc<AtomicU64>,
    block_size: u32,
    /// The server's flags when it was started (`nbd_parse_flags`).
    flags: u32,
    connections: u32,
}

fn io_error(_: Failed) -> BlockIoError {
    BlockIoError::DriverError
}

fn block_error(_: Failed) -> BlockError {
    BlockError::IOError
}

impl Disk {
    pub fn new(
        device: &Arc<Device>,
        config: &Arc<Config>,
        bytes: u64,
        block_size: u32,
    ) -> TcbArc<Self> {
        let (flags, connections) = config.read(|st| (st.flags, st.connections() as u32));
        TcbArc::new(Self {
            device: Arc::downgrade(device),
            config: config.clone(),
            bytes: Arc::new(AtomicU64::new(bytes)),
            block_size,
            flags,
            connections,
        })
    }

    pub fn block_size(&self) -> u32 {
        self.block_size
    }

    /// Set the size, in bytes; gives what it was.
    pub fn resize(&self, bytes: u64) -> u64 {
        self.bytes.swap(bytes, Ordering::AcqRel)
    }

    fn has(&self, flag: u32) -> bool {
        self.flags & flag != 0
    }

    fn fits(&self, lba: u64, blocks: u64) -> bool {
        lba.checked_add(blocks)
            .is_some_and(|end| end <= self.capacity())
    }

    /// Without a cache that is flushed, every write is durable as it is.
    fn write_op(&self, fua: bool) -> Op {
        Op::Write {
            fua: fua && self.has(FLAG_SEND_FLUSH) && self.has(FLAG_SEND_FUA),
        }
    }

    /// Transfer `len` bytes from the block `lba` on in pieces, some of them at
    /// a time. `payload` makes the data of the piece at an offset, and `done`
    /// has it back when it is there.
    async fn in_pieces(
        &self,
        op: Op,
        lba: u64,
        len: usize,
        payload: impl Fn(usize, usize) -> Payload,
        mut done: impl FnMut(usize, &Payload),
    ) -> Result<(), Failed> {
        let from = lba * u64::from(self.block_size);
        let offsets: Vec<usize> = (0..len).step_by(PIECE).collect();
        for some in offsets.chunks(PIECES) {
            let mut cmds = Vec::with_capacity(some.len());
            for &at in some {
                let n = PIECE.min(len - at);
                let cmd = Cmd::new(op, from + at as u64, n as u32, payload(at, n));
                self.config.issue(&cmd).await;
                cmds.push((at, cmd));
            }
            let mut result = Ok(());
            for (at, cmd) in cmds {
                match cmd.wait().await {
                    Ok(()) => done(at, &cmd.payload),
                    Err(e) => result = Err(e),
                }
            }
            result?;
        }
        Ok(())
    }

    fn write_sync(
        &self,
        lba: u64,
        blocks: u16,
        data: &[u8],
        fua: bool,
    ) -> Result<(), BlockIoError> {
        let len = usize::from(blocks) * self.block_size as usize;
        let data = data.get(..len).ok_or(BlockIoError::BufferTooSmall)?;
        if !self.fits(lba, u64::from(blocks)) {
            return Err(BlockIoError::OutOfRange);
        }
        if self.is_read_only() {
            return Err(BlockIoError::ReadOnly);
        }
        let copy = |at: usize, n: usize| Payload::Bytes(Bytes::new(data[at..at + n].to_vec()));
        wait_sync(self.in_pieces(self.write_op(fua), lba, len, copy, |_, _| {})).map_err(io_error)
    }

    /// The requests that discard `range`, whose lengths have 32 bits.
    fn discards(&self, range: LbaRange) -> impl Iterator<Item = Arc<Cmd>> + Send + 'static {
        let bs = u64::from(self.block_size);
        let most = u64::from(u32::MAX) / bs;
        let (mut lba, mut left) = (range.start, range.blocks);
        core::iter::from_fn(move || {
            let n = left.min(most);
            let cmd =
                (n != 0).then(|| Cmd::new(Op::Trim, lba * bs, (n * bs) as u32, Payload::None));
            lba += n;
            left -= n;
            cmd
        })
    }

    /// Issue `cmds` one after the other.
    fn run(&self, cmds: impl Iterator<Item = Arc<Cmd>> + Send + 'static) -> BoxedResult {
        let config = self.config.clone();
        Box::pin(async move {
            for cmd in cmds {
                config.issue(&cmd).await;
                cmd.wait().await.map_err(block_error)?;
            }
            Ok(())
        })
    }

    /// Queue a transfer. `payload` has at least the bytes of `blocks` blocks.
    fn transfer(
        &self,
        op: BlockOp,
        lba: u64,
        blocks: u32,
        payload: Payload,
        user_tag: u64,
    ) -> BoxedCompletion {
        let refuse = |e| ready_completion(user_tag, Err(e));
        let len = u64::from(blocks) * u64::from(self.block_size);
        if len > u64::from(MAX_BYTES) || !self.fits(lba, u64::from(blocks)) {
            return refuse(BlockError::InvalidRange);
        }
        let (op, payload) = match op {
            BlockOp::Read => (Op::Read, payload),
            BlockOp::Write { fua } => (self.write_op(fua), payload),
            // There is no such request, so the zeros go over the wire.
            BlockOp::WriteZeroes => (self.write_op(false), Payload::Zeros),
            BlockOp::Trim => (Op::Trim, Payload::None),
        };
        if op.modifies() && self.is_read_only() {
            return refuse(BlockError::PermissionDenied);
        }
        if len == 0 {
            return ready_completion(user_tag, Ok(()));
        }
        let cmd = Cmd::new(op, lba * u64::from(self.block_size), len as u32, payload);
        let done = self.run(core::iter::once(cmd));
        Box::pin(async move {
            BlockCompletion {
                tag: lba,
                user_tag,
                result: done.await,
            }
        })
    }

    fn trim_request(&self, lba: u64, blocks: u64, user_tag: u64) -> BoxedCompletion {
        let done = BlockQueue::discard(self, LbaRange { start: lba, blocks });
        Box::pin(async move {
            BlockCompletion {
                tag: lba,
                user_tag,
                result: done.await,
            }
        })
    }
}

impl BlockDeviceSync for Disk {
    fn lba_size(&self) -> u32 {
        self.block_size
    }

    fn capacity(&self) -> u64 {
        self.bytes.load(Ordering::Acquire) / u64::from(self.block_size)
    }

    fn read(&self, lba: u64, n_blocks: u16, out: &mut [u8]) -> Result<(), BlockIoError> {
        let len = usize::from(n_blocks) * self.block_size as usize;
        let out = out.get_mut(..len).ok_or(BlockIoError::BufferTooSmall)?;
        if !self.fits(lba, u64::from(n_blocks)) {
            return Err(BlockIoError::OutOfRange);
        }
        let room = |_, n| Payload::Bytes(Bytes::new(alloc::vec![0; n]));
        let copy = |at: usize, got: &Payload| {
            if let Payload::Bytes(bytes) = got {
                let end = (at + PIECE).min(len);
                bytes.copy_to(&mut out[at..end]);
            }
        };
        wait_sync(self.in_pieces(Op::Read, lba, len, room, copy)).map_err(io_error)
    }

    fn write(&self, lba: u64, n_blocks: u16, data: &[u8]) -> Result<(), BlockIoError> {
        self.write_sync(lba, n_blocks, data, false)
    }

    fn is_read_only(&self) -> bool {
        self.has(FLAG_READ_ONLY)
    }

    fn open(&self) -> Option<narf_block::Opener> {
        let opener = self.device.upgrade()?.open_with(&self.config)?;
        Some(Arc::new(opener))
    }

    fn flush(&self) -> Result<(), BlockIoError> {
        wait_sync(BlockQueue::flush(self)).map_err(|_| BlockIoError::DriverError)
    }

    fn has_real_flush(&self) -> bool {
        true
    }

    fn capabilities(&self) -> BlockCaps {
        let volatile_cache = self.has(FLAG_SEND_FLUSH);
        BlockCaps {
            volatile_cache,
            fua: volatile_cache && self.has(FLAG_SEND_FUA),
        }
    }

    fn write_fua(&self, lba: u64, n_blocks: u16, data: &[u8]) -> Result<(), BlockIoError> {
        self.write_sync(lba, n_blocks, data, true)?;
        if self.has(FLAG_SEND_FUA) {
            return Ok(());
        }
        BlockDeviceSync::flush(self)
    }

    fn queue(&self) -> Option<Arc<dyn BlockQueue>> {
        Some(Arc::new(self.clone()))
    }

    fn supports_trim(&self) -> bool {
        self.has(FLAG_SEND_TRIM)
    }

    fn trim(&self, lba: u64, n_blocks: u64) -> Result<(), BlockIoError> {
        if !self.fits(lba, n_blocks) {
            return Err(BlockIoError::OutOfRange);
        }
        if self.is_read_only() {
            return Err(BlockIoError::ReadOnly);
        }
        let range = LbaRange {
            start: lba,
            blocks: n_blocks,
        };
        wait_sync(BlockQueue::discard(self, range)).map_err(|_| BlockIoError::DriverError)
    }

    fn topology(&self) -> BlockTopology {
        BlockTopology {
            physical_block_size: self.block_size,
            max_discard_sectors: match self.has(FLAG_SEND_TRIM) {
                true => u32::MAX,
                false => 0,
            },
            discard_granularity: self.block_size,
            ..BlockTopology::default()
        }
    }
}

impl BlockQueue for Disk {
    fn limits(&self) -> QueueLimits {
        QueueLimits {
            logical_block_size: self.block_size,
            max_transfer_bytes: MAX_BYTES,
            max_segments: u32::from(u16::MAX),
            max_segment_bytes: u32::MAX,
            dma_alignment: 1,
            queue_depth: self.connections * QUEUE_DEPTH as u32,
            nr_queues: self.connections,
        }
    }

    fn submit(&self, req: BlockRequest) -> BoxedCompletion {
        if req.op == BlockOp::Trim {
            return self.trim_request(req.lba, u64::from(req.blocks), req.user_tag);
        }
        let len = u64::from(req.blocks) * u64::from(self.block_size);
        let payload = match narf_io::resolve_cap(&req.buffer) {
            Some(buf) if len <= buf.len() as u64 => Payload::Buffer(buf),
            Some(_) => return ready_completion(req.user_tag, Err(BlockError::InvalidRange)),
            None => return ready_completion(req.user_tag, Err(BlockError::PermissionDenied)),
        };
        self.transfer(req.op, req.lba, req.blocks, payload, req.user_tag)
    }

    fn flush(&self) -> BoxedResult {
        if !self.has(FLAG_SEND_FLUSH) {
            return ready_result(Ok(()));
        }
        self.run(core::iter::once(Cmd::new(Op::Flush, 0, 0, Payload::None)))
    }

    fn cancel(&self, _tag: u64) -> BoxedCancel {
        // The server has it or will have it; there is no way to call it back.
        Box::pin(core::future::ready(CancelResult::NotFound))
    }

    fn in_flight(&self) -> usize {
        self.config.in_flight()
    }

    fn submit_sg(&self, req: SgRequest) -> BoxedCompletion {
        if req.op == BlockOp::Trim {
            return self.trim_request(req.lba, u64::from(req.blocks), req.user_tag);
        }
        let Some(list) = req.resolve() else {
            return ready_completion(req.user_tag, Err(BlockError::PermissionDenied));
        };
        if req.segments(&list, self.block_size).is_none() && req.blocks != 0 {
            return ready_completion(req.user_tag, Err(BlockError::InvalidRange));
        }
        let payload = Payload::Pages(list, req.offset);
        self.transfer(req.op, req.lba, req.blocks, payload, req.user_tag)
    }

    fn supports_sg(&self) -> bool {
        true
    }

    fn discard(&self, range: LbaRange) -> BoxedResult {
        if !self.has(FLAG_SEND_TRIM) || !self.fits(range.start, range.blocks) {
            return ready_result(Err(BlockError::InvalidRange));
        }
        if self.is_read_only() {
            return ready_result(Err(BlockError::PermissionDenied));
        }
        self.run(self.discards(range))
    }

    fn supports_discard(&self) -> bool {
        self.has(FLAG_SEND_TRIM)
    }
}
