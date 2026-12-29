// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! narf-block — block device abstraction.
//!
//! Spec: `block/specification/spec.md`. Stage-3 subset: core `BlockDevice`
//! trait and request/completion types.
//!
//! # Purpose
//!
//! This crate defines the generic interface every block device (real or
//! virtual) implements, the software stage between its consumers and its
//! driver's queues ([`dispatch`]: splitting, merging, tags) with the I/O
//! scheduler ([`mq_deadline`]), and the types used for dispatch and
//! completion.
//!
//! Non-goals for Stage 3:
//! - Multi-queue dispatch (Stage 4).
//! - Discard/TRIM (Stage 4).
//! - NVMe backing (Stage 4).
//! - Page cache (lives in `filesystem/`).

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

pub mod blk_crypto;
#[cfg(feature = "cgroup")]
pub mod cgroup;
mod creator;
pub mod disk_policy;
pub mod dispatch;
pub mod dm;
pub mod dm_crypt;
mod dm_crypt_iv;
pub mod encrypted;
pub mod factor_policy;
pub mod fs_detect;
pub mod knobs;
pub mod luks1;
pub mod luks2;
pub mod mq_deadline;
pub mod opal;
pub mod partition;
pub mod queue;
pub mod ram;
pub mod registry;
pub mod scsi;
pub mod scsi_device;
pub mod sealed_blob;
pub mod sg;
pub mod stats;
pub(crate) mod tcb_map;
pub mod topology;
pub mod volume_key_slot;

mod domain_tests;
mod e2e_tests;
mod knobs_tests;
mod scsi_device_tests;
mod tests;

pub use knobs::QueueKnobs;
pub use queue::{BlockQueue, BoxedCancel, BoxedCompletion, BoxedResult, OffsetQueue, QueueLimits};
pub use sg::{split_to_limits, SgRequest, SplitCompletion};
pub use topology::{is_valid_block_size, BlockTopology, MAX_BLOCK_SIZE};

#[cfg(feature = "cgroup")]
pub use cgroup::{install_cgroup_io_hook, IoCgroupHook, IoDir};
pub use registry::{
    block_device_count, block_devices, block_devices_in_pieces, disk_of, find_block_device,
    find_block_device_indexed, find_by_fs_uuid, find_by_partuuid, find_disk_by_bus_path,
    identity_of, is_disk_claimed, read_bytes, register_block_device,
    register_block_device_with_identity, register_partition_device, unregister_block_device,
    BlockCaps, BlockDeviceSync, BlockIoError, DiskIdentity, Opener, RegisteredBlockDevice,
    SyncBlock,
};

use core::future::Future;
use narf_capabilities::{Cap, Read};
use narf_io::DmaBuffer;

// ── BlockDevice trait ───────────────────────────────────────────────

/// Generic interface for block devices.
pub trait BlockDevice: Send + Sync {
    /// Logical block size in bytes: a power of two from 512 to
    /// [`MAX_BLOCK_SIZE`].
    fn logical_block_size(&self) -> u32;
    /// Physical block size in bytes.
    fn physical_block_size(&self) -> u32;
    /// Total capacity in blocks.
    fn capacity_blocks(&self) -> u64;
    /// Check for optional feature support.
    fn supports(&self, feat: BlockFeature) -> bool;
    /// True when writes to this device are currently refused (see
    /// [`BlockDeviceSync::is_read_only`]). Filesystems must then mount
    /// without writing anything.
    fn is_read_only(&self) -> bool {
        false
    }

    /// Submit a block I/O request. Returns a future that resolves to
    /// the completion. If it returns `Poll::Pending`, completion or device
    /// removal must wake the last supplied waker after publishing the result.
    fn submit(&self, req: BlockRequest) -> impl Future<Output = BlockCompletion> + Send;
    /// Ensure all previously-submitted writes are persistent on the media.
    /// Unsupported/no-op implementations resolve immediately; they must not
    /// return a permanently-pending future.
    fn flush(&self) -> impl Future<Output = ()> + Send;
    /// [`Self::flush`] that reports failure, for callers that must not
    /// proceed when the cache did not drain (btrfs `write_dev_flush` fails
    /// the commit). The default runs `flush` and reports success.
    fn flush_result(&self) -> impl Future<Output = Result<(), BlockError>> + Send {
        let f = self.flush();
        async move {
            f.await;
            Ok(())
        }
    }
    /// Advise the device that a range of blocks is no longer needed.
    fn discard(&self, range: LbaRange) -> impl Future<Output = ()> + Send;

    /// Cancel an in-flight request by kernel-assigned tag.
    fn cancel(&self, tag: u64) -> impl Future<Output = CancelResult> + Send;

    /// Submit a scatter-gather request (the payload is a list of the
    /// caller's pages, see [`SgRequest`]). The block layer fits it to the
    /// device's limits ([`split_to_limits`]). The default refuses: a
    /// device without scatter-gather DMA implements it by iterating the
    /// pages (`RamBlockDevice`, `SyncBlock`).
    fn submit_sg(&self, req: SgRequest) -> impl Future<Output = BlockCompletion> + Send {
        let user_tag = req.user_tag;
        core::future::ready(BlockCompletion {
            tag: 0,
            user_tag,
            result: Err(BlockError::InvalidRange),
        })
    }

    /// The device's inline encryption capabilities and keyslots (Linux
    /// `q->crypto_profile`); `None` (the default) for a device without
    /// inline encryption, whose encrypted I/O [`blk_crypto::submit`] runs
    /// through the software fallback.
    fn crypto_profile(&self) -> Option<alloc::sync::Arc<blk_crypto::CryptoProfile>> {
        None
    }

    /// The registered device underneath, with the same block numbers, for a
    /// user that goes on without the filesystem (swap files). `None` (the
    /// default) for a device that is not backed by one.
    fn sync_device(&self) -> Option<narf_lib::tcb_arena::TcbArc<dyn BlockDeviceSync>> {
        None
    }

    /// Submit `req` for the device to en/decrypt inline: a write's payload
    /// is plaintext the device encrypts on its way to the medium, a read's
    /// is filled with plaintext. [`blk_crypto::submit`] calls it only for
    /// a key configuration [`Self::crypto_profile`] supports natively,
    /// with the keyslot it programmed. The default refuses.
    fn submit_inline(
        &self,
        req: BlockRequest,
        crypt: blk_crypto::InlineCrypt,
    ) -> impl Future<Output = BlockCompletion> + Send {
        let _ = crypt;
        core::future::ready(BlockCompletion {
            tag: 0,
            user_tag: req.user_tag,
            result: Err(BlockError::IOError),
        })
    }
}

/// Optional block device features.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BlockFeature {
    Flush,
    Discard,
    WriteZeroes,
    Fua,
    Zoned,
    AtomicWrites,
}

/// Result of a cancellation request.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CancelResult {
    /// Operation was aborted before hardware completed.
    Cancelled,
    /// Operation finished naturally; completion should be drained.
    Completed,
    /// Tag refers to no in-flight operation.
    NotFound,
}

// ── Request / Completion ───────────────────────────────────────────

/// A single block I/O request.
#[derive(Debug)]
pub struct BlockRequest {
    /// Operation type (Read, Write, etc.).
    pub op: BlockOp,
    /// Logical block address to start at.
    pub lba: u64,
    /// Number of blocks to transfer.
    pub blocks: u32,
    /// DMA buffer for the payload. Cap-gated; no copy in `block/`.
    /// Currently using `Read` as a placeholder; real rights are
    /// checked at the `BlockDevice::submit` invocation.
    pub buffer: Cap<DmaBuffer, Read>,
    /// Quality-of-service hint for the scheduler.
    pub qos: QosHint,
    /// Opaque cookie echoed back in the completion.
    pub user_tag: u64,
}

/// Block operation types.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BlockOp {
    Read,
    Write { fua: bool },
    WriteZeroes,
    Trim,
}

/// Quality of service hints for I/O scheduling.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum QosHint {
    Latency,
    Throughput,
    Background,
}

/// Outcome of a block I/O request.
#[derive(Debug)]
pub struct BlockCompletion {
    /// Kernel-assigned unique tag for this request.
    pub tag: u64,
    /// Opaque cookie from the submission.
    pub user_tag: u64,
    /// Success or error code.
    pub result: Result<(), BlockError>,
}

// Block payloads cross IPC rings; the `DmaBuffer` reference is via
// a cap index + phys handle, not a raw pointer in-struct, so MTE
// retag is the trait's identity default.
impl narf_ipc::Retag for BlockRequest {}
impl narf_ipc::Retag for BlockCompletion {}

/// Possible block I/O errors.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BlockError {
    IOError,
    PermissionDenied,
    InvalidRange,
    DeviceRemoved,
    Cancelled,
}

/// A range of logical block addresses.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LbaRange {
    pub start: u64,
    pub blocks: u64,
}
