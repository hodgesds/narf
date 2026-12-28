// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! Block-device nodes for `/dev/`.
//!
//! # Design
//!
//! `BlockFile` wraps a `Arc<dyn BlockDeviceSync>` and implements
//! `FileOps`, translating byte-range reads/writes into LBA-aligned
//! I/O calls on the underlying driver.  Alignment is the caller's
//! responsibility: the `BlockDeviceSync` trait takes LBA addresses
//! and exact-multiple-of-lba_size byte slices, so `BlockFile` performs
//! a read-modify-write (RMW) for any partial first or last block. The
//! writes of one device that meet in a block take turns
//! ([`crate::block_node`]).
//!
//! This is the same strategy used by `blkdev_direct_IO` (Linux
//! `fs/block_dev.c`) and `blk_rq_map_user` for unaligned transfers.
//! Linux reference: `fs/block_dev.c:blkdev_read_iter` /
//! `blkdev_write_iter` (v6.9) and the generic block helpers in
//! `block/bio.c`.
//!
//! # Permission model
//!
//! Block-device nodes default to mode `0o060660` (block-device type
//! bits | owner-rw | group-rw, world-none).  Owners are (0, 6) —
//! root:disk, matching the Linux convention (`udev` sets this at
//! hotplug time; we do it statically).
//!
//! `posix_access_ok` is the gate (see `filesystem/src/lib.rs`):
//! - UID 0 (root) always gets RW.
//! - GID 6 (disk) members get RW.
//! - Everyone else gets no access.
//!
//! The caller (`sys_open` in `userspace/src/handlers.rs`) is
//! responsible for running `posix_access_ok` before handing the
//! `Arc<dyn FileOps>` to user space.  `BlockFile` itself does NOT
//! re-check — it trusts the kernel open path.

use crate::tcb_map::{ArenaString, TcbMap};
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbVec;

use narf_block::{partition, registry::BlockDeviceSync, BlockError};
use narf_lib::sync::IrqSafeSpinLock;

use crate::block_node::{BlockLimits, BlockNode};
use crate::{FileOps, FileType, FsError, FsFuture, IoctlContext, Mode, Stat};

// ── persistent owner/mode overlay ─────────────────────────────────────
//
// A `BlockFile` is synthesised FRESH on every `/dev/<name>` lookup
// (`lookup_block_file`), so per-node attribute state can't live in the
// `BlockFile` struct — it would evaporate at the next lookup. udev's coldplug
// chowns/chmods each disk node (`root:disk 0660`, and distro-specific gids such
// as CachyOS's `gid=993`), and the new owner/mode MUST survive to the next
// `stat`, or the node keeps its default ownership and the chown/chmod "does
// nothing". Linux devtmpfs persists these on the real inode; NARF has no
// persistent inode here, so mirror the memfs per-node owner/mode model in a
// name-keyed overlay that outlives the transient node. Keyed by the block
// registry name, which is unique and stable across lookups.

/// Default block-node ownership: root:disk (uid 0, gid 6), matching the Linux
/// `50-udev-default.rules` convention before udev applies distro overrides.
pub(crate) const BLOCK_EXT_MAJOR: u32 = 259;

const DEFAULT_UID: u32 = 0;
const DEFAULT_GID: u32 = 6;

#[derive(Copy, Clone)]
struct BlockNodeAttr {
    uid: u32,
    gid: u32,
    perms: u16,
}

static BLOCK_NODE_ATTRS: IrqSafeSpinLock<TcbMap<ArenaString, BlockNodeAttr>> =
    IrqSafeSpinLock::new(TcbMap::new());

/// Persisted owners for `name`, if a chown/chmod has ever touched it.
fn block_attr_owners(name: &str) -> Option<(u32, u32)> {
    BLOCK_NODE_ATTRS.lock().get(name).map(|a| (a.uid, a.gid))
}

/// Persisted permission bits for `name`, if a chown/chmod has ever touched it.
fn block_attr_perms(name: &str) -> Option<u16> {
    BLOCK_NODE_ATTRS.lock().get(name).map(|a| a.perms)
}

/// Persist new owners for `name`, preserving any previously-set mode bits.
/// `default_perms` seeds the entry the first time it is created.
fn block_attr_set_owners(name: &str, uid: u32, gid: u32, default_perms: u16) {
    let mut map = BLOCK_NODE_ATTRS.lock();
    let entry = map.get_or_insert(
        ArenaString::copy_from_str(name),
        BlockNodeAttr {
            uid: DEFAULT_UID,
            gid: DEFAULT_GID,
            perms: default_perms & 0o7777,
        },
    );
    entry.uid = uid;
    entry.gid = gid;
}

/// Persist new permission bits for `name`, preserving any previously-set owner.
fn block_attr_set_perms(name: &str, perms: u16) {
    let mut map = BLOCK_NODE_ATTRS.lock();
    let entry = map.get_or_insert(
        ArenaString::copy_from_str(name),
        BlockNodeAttr {
            uid: DEFAULT_UID,
            gid: DEFAULT_GID,
            perms: 0,
        },
    );
    entry.perms = perms & 0o7777;
}

/// The node `name` is gone: one that comes later starts anew.
pub(crate) fn forget_block_attrs(name: &str) {
    BLOCK_NODE_ATTRS.lock().remove(name);
}

/// Drop all persisted block-node attributes (test isolation).
#[doc(hidden)]
pub fn __reset_block_attrs_for_test() {
    BLOCK_NODE_ATTRS.lock().clear();
}

// ── BlockFile ─────────────────────────────────────────────────────────

/// A file node backed by a `BlockDeviceSync` device.
///
/// `start_lba` and `lba_count` bound the accessible range so the same
/// type works for whole disks AND partitions (the partition scanner
/// registers `nvme0p1` as a `BlockDeviceSync` whose own capacity
/// already reflects its partition bounds; callers may also set
/// `start_lba=0, lba_count=dev.capacity()` for whole-disk access).
pub struct BlockFile {
    pub dev: Arc<dyn BlockDeviceSync>,
    /// First accessible LBA (0 for whole-disk).
    pub start_lba: u64,
    /// Number of accessible LBAs.
    pub lba_count: u64,
    /// LBA size in bytes (512 typical, 4096 for NVMe 4Kn).
    pub block_size: u32,
    /// Low-9-bit POSIX permission word.  Default: 0o660 (root:disk).
    pub perms: u16,
    /// Linux device number (`st_rdev`). Registry-backed disks use block
    /// extended major 259 and the minor they were registered with.
    pub rdev: u64,
    /// Block-registry name (e.g. `"sata0"`, `"vblk0p2"`), the key under which
    /// chown/chmod persist in `BLOCK_NODE_ATTRS`. `None` for directly-
    /// constructed nodes (unit tests) that have no persistent `/dev` identity.
    pub name: Option<String>,
    /// What this node has in common with the others of its device.
    node: Arc<BlockNode>,
    /// An open description of the node has the device open.
    _opener: Option<narf_block::Opener>,
}

impl core::fmt::Debug for BlockFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BlockFile")
            .field("start_lba", &self.start_lba)
            .field("lba_count", &self.lba_count)
            .field("block_size", &self.block_size)
            .field("perms", &self.perms)
            .field("rdev", &self.rdev)
            .finish_non_exhaustive()
    }
}

/// The ioctl caller's memory, for the blk-crypto ioctls.
struct CryptoUser<'a>(&'a dyn IoctlContext);

impl narf_block::blk_crypto::ioctl::UserMemory for CryptoUser<'_> {
    fn read(
        &self,
        address: u64,
        destination: &mut [u8],
    ) -> Result<(), narf_block::blk_crypto::BlkCryptoError> {
        self.0
            .read(address, destination)
            .map_err(|_| narf_block::blk_crypto::BlkCryptoError::Fault)
    }
    fn write(
        &self,
        address: u64,
        source: &[u8],
    ) -> Result<(), narf_block::blk_crypto::BlkCryptoError> {
        self.0
            .write(address, source)
            .map_err(|_| narf_block::blk_crypto::BlkCryptoError::Fault)
    }
}

/// A blk-crypto error as the ioctl returns it: an [`FsError`] where one
/// maps to the errno, else the raw negative errno in the `Ok` value.
fn blk_crypto_errno(error: narf_block::blk_crypto::BlkCryptoError) -> Result<u64, FsError> {
    use narf_block::blk_crypto::BlkCryptoError as E;
    Err(match error {
        E::InvalidArgument => FsError::InvalidData,
        E::NotSupported => FsError::OperationNotSupported,
        E::Busy => FsError::Busy,
        E::Overflow => FsError::Overflow,
        E::Fault => FsError::BadAddress,
        E::BadMessage => FsError::BadChecksum,
        E::Io => FsError::Io(BlockError::IOError),
        E::NoPackage => return Ok((-i64::from(error.errno())) as u64),
    })
}

/// `BLKRRPART`, `_IO(0x12, 95)`.
pub(crate) const BLKRRPART: u32 = 0x125f;
/// `BLKPG`, `_IO(0x12, 105)`.
const BLKPG: u32 = 0x1269;

fn map_partition(error: partition::PartitionError) -> FsError {
    match error {
        partition::PartitionError::NoDevice => FsError::NoDeviceAddress,
        partition::PartitionError::Invalid => FsError::InvalidData,
        partition::PartitionError::Busy => FsError::Busy,
        partition::PartitionError::Protected => FsError::OperationNotPermitted,
    }
}

impl BlockFile {
    /// Construct from a registered block device.
    pub fn from_dev(dev: Arc<dyn BlockDeviceSync>) -> Self {
        let block_size = dev.lba_size();
        let lba_count = dev.capacity();
        BlockFile {
            dev,
            start_lba: 0,
            lba_count,
            block_size,
            perms: 0o660,
            rdev: 0,
            name: None,
            node: BlockNode::unnamed(),
            _opener: None,
        }
    }

    /// The node of `dev`, which is registered as `name` and has the device
    /// number `rdev`.
    pub(crate) fn named(dev: Arc<dyn BlockDeviceSync>, name: &str, rdev: u64) -> Self {
        Self {
            rdev,
            node: BlockNode::of(name),
            // Chown and chmod persist across lookups under this name.
            name: Some(String::from(name)),
            ..Self::from_dev(dev)
        }
    }

    /// Logical block size. A registered device is asked each time: a mapped
    /// device takes on its table's block size and length while it is open.
    #[inline]
    fn logical_block_size(&self) -> u32 {
        if self.name.is_some() {
            self.dev.lba_size()
        } else {
            self.block_size
        }
    }

    /// Total byte capacity.
    #[inline]
    fn byte_capacity(&self) -> u64 {
        let blocks = if self.name.is_some() {
            self.dev.capacity()
        } else {
            self.lba_count
        };
        blocks.saturating_mul(u64::from(self.logical_block_size()))
    }

    /// Handle the standard block-device size/geometry ioctls that
    /// util-linux (`blockdev`), smartctl, and friends expect. These are
    /// the `_IO(0x12, …)` "BLK*" commands; several are historically
    /// encoded with no `_IOC` size, so the generic ioctl relay can't copy
    /// their result — we write it through the fault-contained context.
    ///
    /// Linux ref: `block/ioctl.c::blkdev_common_ioctl`.
    fn blk_ioctl(&self, cmd: u32, arg: u64, ctx: &dyn IoctlContext) -> Result<u64, FsError> {
        // Command numbers from `include/uapi/linux/fs.h`.
        const BLKROGET: u32 = 0x125e; // _IO(0x12,94) -> int, effective readonly
        const BLKGETSIZE: u32 = 0x1260; // _IO(0x12,96)  -> long, 512-byte sectors
        const BLKFLSBUF: u32 = 0x1261; // _IO(0x12,97)  -> flush, no arg
        const BLKSSZGET: u32 = 0x1268; // _IO(0x12,104) -> int, logical sector size
        const BLKBSZGET: u32 = 0x8008_1270; // encoded size_t, but returns int soft block size
        const BLKGETSIZE64: u32 = 0x8008_1272; // _IOR(0x12,114,size_t) -> u64 byte capacity
        const BLKBSZSET: u32 = 0x4008_1271; // encoded size_t, but reads an int
        const BLKIOMIN: u32 = 0x1278; // _IO(0x12,120) -> unsigned int
        const BLKIOOPT: u32 = 0x1279; // _IO(0x12,121) -> unsigned int
        const BLKALIGNOFF: u32 = 0x127A; // _IO(0x12,122) -> int
        const BLKPBSZGET: u32 = 0x127B; // _IO(0x12,123) -> unsigned int, physical block size
        const BLKDISCARD: u32 = 0x1277; // _IO(0x12,119), arg -> u64 range[2]
        const BLKSECDISCARD: u32 = 0x127D; // _IO(0x12,125), arg -> u64 range[2]
        const BLKZEROOUT: u32 = 0x127F; // _IO(0x12,127), arg -> u64 range[2]
        const HDIO_GETGEO: u32 = 0x0301; // include/uapi/linux/hdreg.h, struct hd_geometry

        let capacity = self.byte_capacity();
        match cmd {
            BLKROGET => {
                ctx.write(arg, &u32::from(self.dev.is_read_only()).to_le_bytes())?;
                Ok(0)
            }
            BLKGETSIZE64 => {
                ctx.write(arg, &capacity.to_le_bytes())?;
                Ok(0)
            }
            BLKGETSIZE => {
                // Size in 512-byte sectors, written as a C `long` (8 bytes
                // on this 64-bit target).
                let sectors: u64 = capacity / 512;
                ctx.write(arg, &sectors.to_le_bytes())?;
                Ok(0)
            }
            BLKSSZGET => {
                // Logical sector size, written as a C `int` (4 bytes).
                ctx.write(arg, &self.logical_block_size().to_le_bytes())?;
                Ok(0)
            }
            BLKPBSZGET | BLKIOMIN | BLKIOOPT | BLKALIGNOFF => {
                let l = narf_block::knobs::DeviceLimits::read(&*self.dev);
                let value = match cmd {
                    BLKPBSZGET => l.physical(),
                    BLKIOMIN => l.topo.min_io(l.lbs),
                    BLKIOOPT => l.topo.opt_io(l.lbs),
                    _ => l.topo.alignment_offset_at(l.lbs, l.topo.start_sector),
                };
                ctx.write(arg, &value.to_le_bytes())?;
                Ok(0)
            }
            BLKBSZGET => {
                // Linux's historical command encodes sizeof(size_t), but
                // blkdev_ioctl uses put_int. Writing eight bytes corrupts
                // callers such as libblkid that pass a four-byte int.
                let size = self.node.block_size(self.logical_block_size(), capacity);
                ctx.write(arg, &size.to_le_bytes())?;
                Ok(0)
            }
            BLKBSZSET => {
                // `blkdev_bszset`.
                const CAP_SYS_ADMIN: u32 = 21;
                if !crate::caller_capable(CAP_SYS_ADMIN) {
                    return Err(FsError::PermissionDenied);
                }
                if arg == 0 {
                    return Err(FsError::InvalidData);
                }
                let mut size = [0u8; 4];
                ctx.read(arg, &mut size)?;
                if self.name.as_deref().is_some_and(is_claimed) {
                    return Err(FsError::Busy);
                }
                let size = u32::from_le_bytes(size);
                if !self.node.set_block_size(size, self.logical_block_size()) {
                    return Err(FsError::InvalidData);
                }
                Ok(0)
            }
            BLKDISCARD | BLKSECDISCARD | BLKZEROOUT => {
                // The argument points at a `u64 range[2]`: byte
                // offset and byte length (Linux `blkdev_ioctl`'s
                // discard/zeroout arms). `blk_ioctl_discard` reads it before
                // it looks at the device and the descriptor, the other two
                // look at the descriptor first.
                let mut raw = [0u8; 16];
                if cmd == BLKDISCARD {
                    ctx.read(arg, &mut raw)?;
                    if !self.dev.supports_trim() {
                        return Err(FsError::OperationNotSupported);
                    }
                }
                if !ctx.writable() {
                    return Err(FsError::BadFd);
                }
                if cmd == BLKSECDISCARD {
                    // No device here guarantees secure erase;
                    // refusing beats claiming it happened.
                    return Err(FsError::OperationNotSupported);
                }
                if cmd == BLKZEROOUT {
                    ctx.read(arg, &mut raw)?;
                }
                let start = u64::from_le_bytes(raw[0..8].try_into().unwrap());
                let len = u64::from_le_bytes(raw[8..16].try_into().unwrap());
                let bs = u64::from(self.logical_block_size().max(1));
                if start % bs != 0
                    || len % bs != 0
                    || start.checked_add(len).is_none_or(|end| end > capacity)
                {
                    return Err(FsError::InvalidData);
                }
                // An active swap area holds its device exclusively. Linux only
                // fails to claim it here and goes on (`truncate_bdev_range`),
                // which would destroy what is swapped out.
                if crate::swapfile::is_active(self) {
                    return Err(FsError::Busy);
                }
                let blocks = start / bs..(start + len) / bs;
                let _claimed = (len != 0).then(|| crate::wait_sync(self.node.claims.claim(blocks)));
                if cmd == BLKZEROOUT {
                    // Write zeroes over the range in bounded chunks.
                    let zeroes = alloc::vec![0u8; 64 * 1024];
                    let mut done = 0u64;
                    while done < len {
                        let take = (len - done).min(zeroes.len() as u64) as usize;
                        self.write_sync(start + done, &zeroes[..take])?;
                        done += take as u64;
                    }
                    return Ok(0);
                }
                self.dev
                    .trim(self.start_lba + start / bs, len / bs)
                    .map_err(Self::map_io)?;
                Ok(0)
            }
            BLKRRPART | BLKPG => self.partition_ioctl(cmd, arg, ctx),
            HDIO_GETGEO => {
                // `dm_blk_getgeo`; no other device here reports a geometry.
                let geometry = self
                    .name
                    .as_deref()
                    .and_then(crate::device_mapper::geometry)
                    .ok_or(FsError::NotATty)?;
                let mut raw = [0u8; 16];
                raw[0] = geometry.heads;
                raw[1] = geometry.sectors;
                raw[2..4].copy_from_slice(&geometry.cylinders.to_le_bytes());
                raw[8..].copy_from_slice(&geometry.start.to_le_bytes());
                ctx.write(arg, &raw)?;
                Ok(0)
            }
            BLKFLSBUF => {
                // No buffer cache below us to flush; the write path is
                // synchronous straight to the driver. Succeed as a no-op.
                Ok(0)
            }
            _ => {
                // `BLKCRYPTO{IMPORT,GENERATE,PREPARE}KEY` (blk_crypto_ioctl);
                // a partition reaches its disk's profile.
                let profile = self.dev.crypto_profile();
                let user = CryptoUser(ctx);
                match narf_block::blk_crypto::ioctl::ioctl(profile.as_deref(), cmd, arg, &user) {
                    Some(result) => result.map(|()| 0).or_else(blk_crypto_errno),
                    None => Err(FsError::Unsupported),
                }
            }
        }
    }

    /// `BLKRRPART` and `BLKPG` (`blkpg_do_ioctl`, `disk_scan_partitions`):
    /// read the disk's partition table again, or add, remove or resize one
    /// partition without looking at the table.
    fn partition_ioctl(&self, cmd: u32, arg: u64, ctx: &dyn IoctlContext) -> Result<u64, FsError> {
        const CAP_SYS_ADMIN: u32 = 21;
        // `struct blkpg_ioctl_arg`: op, flags, datalen, data.
        const ARG_DATA: usize = 16;
        const ADD: u32 = 1;
        const DELETE: u32 = 2;
        const RESIZE: u32 = 3;

        let disk = self.name.as_deref().ok_or(FsError::NotATty)?;
        let mut request = [0u8; ARG_DATA + 8];
        if cmd == BLKPG {
            ctx.read(arg, &mut request)?;
        }
        if !crate::caller_capable(CAP_SYS_ADMIN) {
            return Err(FsError::PermissionDenied);
        }
        // `struct blkpg_partition`: start, length, number and two unused
        // names, padded to 152 bytes.
        let mut partition = [0u8; 152];
        if cmd == BLKPG {
            let data = u64::from_le_bytes(request[ARG_DATA..].try_into().unwrap());
            ctx.read(data, &mut partition)?;
        }
        let registered = narf_block::block_devices()
            .into_iter()
            .find(|entry| entry.name == disk)
            // Another disk may have the name by now.
            .filter(|entry| Arc::ptr_eq(&entry.dev, &self.dev))
            .ok_or(FsError::NoDeviceAddress)?;
        if registered.partno.is_some() {
            return Err(FsError::InvalidData);
        }
        // `GENHD_FL_NO_PART`: a mapped device has no partitions of its own, and
        // neither has a zram disk.
        let takes_partitions = crate::device_mapper::device_number(disk).is_none()
            && crate::devfs_zram::device_number(disk).is_none();
        let nodes = crate::sysfs::partition_nodes(disk);
        if cmd == BLKRRPART {
            if !takes_partitions {
                return Err(FsError::InvalidData);
            }
            let (change, error) = partition::rescan(&registered).map_err(map_partition)?;
            crate::sysfs::partitions_changed(disk, &nodes, &change);
            return error.map_or(Ok(0), |_| Err(FsError::Io(BlockError::IOError)));
        }

        let field = |at: usize| i64::from_le_bytes(partition[at..at + 8].try_into().unwrap());
        let number = i32::from_le_bytes(partition[16..20].try_into().unwrap());
        let number = u32::try_from(number)
            .ok()
            .filter(|n| *n != 0)
            .ok_or(FsError::InvalidData)?;
        let op = u32::from_le_bytes(request[..4].try_into().unwrap());
        if op == DELETE {
            let change = partition::delete_partition(&registered, number).map_err(map_partition)?;
            crate::sysfs::partitions_changed(disk, &nodes, &change);
            return Ok(0);
        }
        let (start, length) = (field(0), field(8));
        if start < 0 || length <= 0 || start.checked_add(length).is_none() {
            return Err(FsError::InvalidData);
        }
        let (start, length) = (start as u64, length as u64);
        let block = u64::from(self.logical_block_size().max(1));
        if start % block != 0 || length % block != 0 {
            return Err(FsError::InvalidData);
        }
        let (start, blocks) = (start / block, length / block);
        match op {
            ADD if takes_partitions => {
                let change = partition::add_partition(&registered, number, start, blocks)
                    .map_err(map_partition)?;
                crate::sysfs::partitions_changed(disk, &nodes, &change);
            }
            RESIZE => partition::resize_partition(&registered, number, start, blocks)
                .map_err(map_partition)?,
            _ => return Err(FsError::InvalidData),
        }
        Ok(0)
    }

    /// Map `BlockIoError` → `FsError`.
    #[inline]
    fn map_io(e: narf_block::registry::BlockIoError) -> FsError {
        use narf_block::registry::BlockIoError;
        match e {
            BlockIoError::OutOfRange => FsError::Io(BlockError::InvalidRange),
            BlockIoError::BufferTooSmall => FsError::Io(BlockError::InvalidRange),
            BlockIoError::DriverError => FsError::Io(BlockError::IOError),
            BlockIoError::DeviceRemoved => FsError::Io(BlockError::DeviceRemoved),
            BlockIoError::ReadOnly => FsError::ReadOnly,
        }
    }

    /// Largest number of LBAs one device call moves for a block of size
    /// `block_size`: the registry's `u16` block count, and a 1 MiB staging
    /// buffer (a `dd bs=1G` must not allocate a gigabyte of kernel heap).
    pub fn max_chunk_lbas(block_size: u32) -> u64 {
        const STAGE_BYTES: u64 = 1 << 20;
        (STAGE_BYTES / u64::from(block_size.max(1))).clamp(1, u64::from(u16::MAX))
    }

    /// Read `len` bytes starting at byte `offset` into `dst`.
    ///
    /// The request is split into device calls of at most
    /// [`Self::max_chunk_lbas`] LBAs each — the registry trait takes a `u16`
    /// count, and a single call would otherwise move `n mod 65536` blocks.
    /// Each chunk is staged in whole blocks, so an unaligned start or end
    /// only costs the partial block at that end. A failure after some chunks
    /// returns the short count read so far (Linux `blkdev_read_iter`); a
    /// failure on the first chunk is the error.
    fn read_sync(&self, offset: u64, dst: &mut [u8]) -> Result<usize, FsError> {
        let bs = self.logical_block_size() as u64;
        let capacity = self.byte_capacity();

        if offset >= capacity {
            return Ok(0); // EOF
        }

        // Clamp to available bytes.
        let avail = capacity - offset;
        let len = (dst.len() as u64).min(avail) as usize;
        if len == 0 {
            return Ok(0);
        }
        let max_lbas = Self::max_chunk_lbas(self.logical_block_size());
        let mut done = 0usize;
        while done < len {
            let pos = offset + done as u64;
            let first_lba_rel = pos / bs;
            let intra = (pos % bs) as usize;
            let want = len - done;
            let last_lba_rel = (pos + want as u64 - 1) / bs;
            let n_lbas = (last_lba_rel - first_lba_rel + 1).min(max_lbas);
            let mut stage: Vec<u8> = alloc::vec![0u8; (n_lbas * bs) as usize];
            if let Err(e) = self
                .dev
                .read(self.start_lba + first_lba_rel, n_lbas as u16, &mut stage)
            {
                return if done > 0 {
                    Ok(done)
                } else {
                    Err(Self::map_io(e))
                };
            }
            let take = (stage.len() - intra).min(want);
            dst[done..done + take].copy_from_slice(&stage[intra..intra + take]);
            done += take;
        }
        Ok(len)
    }

    /// Write `src` at byte `offset`.
    ///
    /// - Split into device calls of at most [`Self::max_chunk_lbas`] LBAs.
    /// - A chunk that covers its blocks fully goes straight through.
    /// - A chunk with a partial first or last block reads the chunk's blocks
    ///   first, splices `src`, and writes them back (RMW).
    /// - A failure after some chunks returns the short count written so far;
    ///   a failure on the first chunk is the error.
    ///
    /// Linux analogy: `blkdev_write_iter` → `submit_bio` with
    /// partial-page handling in `__block_write_begin` (fs/buffer.c).
    fn write_sync(&self, offset: u64, src: &[u8]) -> Result<usize, FsError> {
        if src.is_empty() {
            return Ok(0);
        }
        // For whoever comes past the VFS's own check (`blkdev_write_iter`).
        if crate::swapfile::is_active(self) {
            return Err(FsError::Busy);
        }
        let bs = self.logical_block_size() as u64;
        let capacity = self.byte_capacity();

        if offset >= capacity {
            return Err(FsError::Io(BlockError::InvalidRange));
        }
        // Clamp write length to device capacity.
        let avail = (capacity - offset) as usize;
        let len = src.len().min(avail);
        let max_lbas = Self::max_chunk_lbas(self.logical_block_size());
        let mut done = 0usize;
        while done < len {
            let pos = offset + done as u64;
            let first_lba_rel = pos / bs;
            let intra = (pos % bs) as usize;
            let want = len - done;
            let last_lba_rel = (pos + want as u64 - 1) / bs;
            let n_lbas = (last_lba_rel - first_lba_rel + 1).min(max_lbas);
            let abs_lba = self.start_lba + first_lba_rel;
            let stage_len = (n_lbas * bs) as usize;
            let take = (stage_len - intra).min(want);
            let mut stage: Vec<u8> = alloc::vec![0u8; stage_len];
            // Unaligned start, or the data ends inside the chunk's last
            // block: pre-read to preserve the surrounding bytes.
            if intra != 0 || take < stage_len {
                if let Err(e) = self.dev.read(abs_lba, n_lbas as u16, &mut stage) {
                    return if done > 0 {
                        Ok(done)
                    } else {
                        Err(Self::map_io(e))
                    };
                }
            }
            stage[intra..intra + take].copy_from_slice(&src[done..done + take]);
            if let Err(e) = self.dev.write(abs_lba, n_lbas as u16, &stage) {
                return if done > 0 {
                    Ok(done)
                } else {
                    Err(Self::map_io(e))
                };
            }
            narf_block::stats::account_write(take as u64);
            done += take;
        }
        Ok(len)
    }
}

impl FileOps for BlockFile {
    fn open_instance(&self) -> Option<Arc<dyn FileOps>> {
        let opener = self.dev.open()?;
        Some(Arc::new(BlockFile {
            dev: Arc::clone(&self.dev),
            start_lba: self.start_lba,
            lba_count: self.lba_count,
            block_size: self.block_size,
            perms: self.perms,
            rdev: self.rdev,
            name: self.name.clone(),
            node: Arc::clone(&self.node),
            _opener: Some(opener),
        }))
    }

    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let __inner = {
            let result = self.read_sync(offset, buf);
            Box::pin(async move { result })
        };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_1, __inner)
    }

    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let __inner = {
            Box::pin(async move {
                let block = u64::from(self.logical_block_size().max(1));
                let end = offset.saturating_add(buf.len() as u64);
                let _claimed = if buf.is_empty() {
                    None
                } else {
                    let blocks = offset / block..end.div_ceil(block);
                    Some(self.node.claims.claim(blocks).await)
                };
                self.write_sync(offset, buf)
            })
        };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_1, __inner)
    }

    fn stat(&self) -> Stat {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let size = self.byte_capacity();
        let bs = self.logical_block_size() as u64;
        let blocks = size.div_ceil(bs);
        // A persisted chmod (udev coldplug) overrides the default 0o660.
        let perms = self
            .name
            .as_deref()
            .and_then(block_attr_perms)
            .unwrap_or(self.perms);
        Stat {
            size,
            blocks,
            // 0o060000 = block-device file type bits (S_IFBLK).
            // Combined with perms (0o660 default) → 0o060660.
            mode: Mode {
                file_type: FileType::Block,
                perms,
            },
            mtime_cycles: 0,
        }
    }

    fn owners(&self) -> (u32, u32) {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        // Default root:disk (UID 0, GID 6) — matches Linux block-device udev
        // default (see /usr/lib/udev/rules.d/50-udev-default.rules) — unless a
        // chown has persisted a different owner for this node.
        self.name
            .as_deref()
            .and_then(block_attr_owners)
            .unwrap_or((DEFAULT_UID, DEFAULT_GID))
    }

    fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let __inner = {
            // Persist under the registry name so the new owner survives the next
            // `/dev/<name>` lookup (which builds a brand-new `BlockFile`). A node
            // with no persistent identity (direct construction) can't store this.
            let result = match self.name.as_deref() {
                Some(name) => {
                    block_attr_set_owners(name, uid, gid, self.perms);
                    Ok(())
                }
                None => Err(FsError::Unsupported),
            };
            Box::pin(async move { result })
        };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_1, __inner)
    }

    fn set_perms<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let __inner = {
            let result = match self.name.as_deref() {
                Some(name) => {
                    block_attr_set_perms(name, perms);
                    Ok(())
                }
                None => Err(FsError::Unsupported),
            };
            Box::pin(async move { result })
        };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_1, __inner)
    }

    fn rdev(&self) -> u64 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        self.rdev
    }

    fn swap_device(&self) -> Option<Arc<dyn BlockDeviceSync>> {
        // A node may show a window of its device only.
        (self.start_lba == 0 && self.lba_count == self.dev.capacity()).then(|| self.dev.clone())
    }

    fn block_limits(&self) -> Option<BlockLimits> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        Some(BlockLimits::of(&*self.dev))
    }

    fn ino(&self) -> u64 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        0xd002_0000_0000_0000 | self.rdev.wrapping_add(1)
    }

    fn poll_readiness(&self) -> u32 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        // Block devices are always immediately ready for I/O from
        // the VFS perspective; the underlying driver may block
        // internally but that happens inside read_sync/write_sync.
        crate::POLL_IN | crate::POLL_OUT
    }

    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_1
    }

    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        // NVMe namespace ioctls ('N' magic, Linux `nvme_ns_ioctl`)
        // on the whole-namespace block fd; partitions have no
        // handler registered and fall through to Unsupported.
        if (cmd >> 8) & 0xff == 0x4e {
            if let Some(name) = self.name.as_deref() {
                if let Some(fut) = crate::devfs::nvme_ns_ioctl(name, cmd, arg, context) {
                    return fut;
                }
            }
        }
        if let Some(name) = self.name.as_deref() {
            if let Some(answer) = crate::scsi_ioctl::block_ioctl(name, cmd, arg, context) {
                let result = Ok(crate::scsi_generic::errno_answer(answer));
                return Box::pin(async move { result });
            }
        }
        let result = self.blk_ioctl(cmd, arg, context);
        Box::pin(async move { result })
    }
}

// ── lookup helper ─────────────────────────────────────────────────────

/// `(major, minor)` of the registered block device `name`, whose registry minor
/// is `minor`. Every place that shows a device number asks here.
pub(crate) fn device_number(name: &str, minor: u32) -> (u32, u32) {
    crate::device_mapper::device_number(name)
        .or_else(|| crate::devfs_loop::device_number(name))
        .or_else(|| crate::devfs_zram::device_number(name))
        .or_else(|| {
            let majors = MAJORS.lock().clone();
            majors.iter().find_map(|major| (major.number)(name))
        })
        .unwrap_or((BLOCK_EXT_MAJOR, minor))
}

/// Whether a filesystem or a swap area has the registered device `name`, its
/// disk or a partition of it for itself (`bd_prepare_to_claim`).
fn is_claimed(name: &str) -> bool {
    let claimed = crate::swapfile::claimed_with(name);
    claimed
        .iter()
        .any(|name| crate::swapfile::device_holds_area(name))
        || crate::mount_sources().iter().any(|source| {
            crate::fs_registry::block_source_name(source)
                .is_some_and(|mounted| claimed.contains(&mounted))
        })
}

/// A block major that a driver of another crate has.
#[derive(Clone, Copy, Debug)]
pub struct BlockMajor {
    pub major: u32,
    /// Its name in `/proc/devices`.
    pub name: &'static str,
    /// `(major, minor)` of a disk or partition of the driver, by name.
    pub number: fn(&str) -> Option<(u32, u32)>,
}

static MAJORS: IrqSafeSpinLock<TcbVec<BlockMajor>> = IrqSafeSpinLock::new(TcbVec::new());

/// `register_blkdev`. A major that is taken keeps its driver.
pub fn register_blkdev(major: BlockMajor) {
    let mut all = MAJORS.lock();
    if !all.iter().any(|m| m.major == major.major) {
        all.push(major);
    }
}

/// The majors of [`register_blkdev`].
pub(crate) fn block_majors() -> Vec<BlockMajor> {
    MAJORS.lock().iter().copied().collect()
}

/// `add_disk` for a disk that a driver makes on demand: publish `dev` as
/// `name`. This does not read the disk; call
/// [`narf_block::registry::check_block_device`] when it can be read.
pub fn add_disk(name: &'static str, dev: Arc<dyn BlockDeviceSync>) {
    narf_block::registry::register_block_device_unread(name, dev);
    crate::sysfs::refresh_block_devices();
}

/// `del_gendisk`: withdraw the disk `name`, its partitions first.
pub fn del_disk(name: &str) {
    let nodes = crate::sysfs::partition_nodes(name);
    let change = partition::drop_partitions(name);
    crate::sysfs::partitions_changed(name, &nodes, &change);
    drop(change);
    narf_block::unregister_block_device(name);
    crate::sysfs::refresh_block_devices();
}

/// The size of the disk `name` or something else about it changed: bring
/// sysfs up to date and announce it, with `RESIZE=1` when one size took the
/// place of another (`set_capacity_and_notify`).
pub fn disk_changed(name: &str, resized: bool) {
    crate::sysfs::refresh_block_devices();
    let env: &[(&str, &str)] = if resized { &[("RESIZE", "1")] } else { &[] };
    crate::sysfs::block_uevent(name, crate::uevent::UeventAction::Change, env);
}

/// (Re)read the partition table of the disk `name`, replacing the partitions
/// it has, unless one is in use. A disk without a valid table gets none, as
/// on Linux. This reads the disk, so the caller must be able to wait.
pub fn read_partitions(name: &str) {
    use core::fmt::Write as _;
    let nodes = crate::sysfs::partition_nodes(name);
    let Some(disk) = narf_block::block_devices()
        .into_iter()
        .find(|entry| entry.name == name)
    else {
        return;
    };
    match partition::rescan(&disk) {
        Ok((change, _)) => crate::sysfs::partitions_changed(name, &nodes, &change),
        Err(error) => {
            let _ = writeln!(
                narf_console::Writer,
                "{name}: partition scan failed: {error:?}"
            );
        }
    }
}

/// Attempt to resolve `name` as a registered block device, returning
/// a `BlockFile` if found.
///
/// Called from `DevDir::lookup` after the static table misses.
pub fn lookup_block_file(name: &str) -> Option<Arc<dyn FileOps>> {
    narf_block::find_block_device_indexed(name).map(|(minor, dev)| {
        let (major, minor) = device_number(name, minor);
        let rdev = crate::devfs::linux_makedev(major, minor);
        Arc::new(BlockFile::named(dev, name, rdev)) as Arc<dyn FileOps>
    })
}

/// All registered block devices as `(name, FileType::Block)` pairs.
///
/// Called from `DevDir::enumerate` after the static entries.
pub fn enumerate_block_devices() -> Vec<(alloc::string::String, FileType)> {
    narf_block::block_devices()
        .into_iter()
        .map(|r| (alloc::string::String::from(r.name), FileType::Block))
        .collect()
}

// ── /dev/disk/by-{label,partuuid} directories ────────────────────────

use crate::devfs::{runtime_renames, RuntimeName};
use crate::{DirEntry, DirOps};

// ── writable symlink overlays for /dev/disk/by-* ──────────────────────
//
// The `by-uuid` / `by-partuuid` / `by-label` directories synthesise their
// entries from block-registry partition metadata, so they are re-created fresh
// on every `lookup_dir` and hold no writable state of their own. But udev's
// coldplug computes the FILESYSTEM uuid/label (by probing partition contents,
// which the partition scanner never does) and creates the canonical
// `/dev/disk/by-uuid/<fs-uuid> -> ../../<dev>` symlink itself. Without a
// writable backing, that `symlinkat` fails and `udevadm settle` never
// completes. Give each directory a global symlink overlay (reusing the
// devtmpfs dynamic-node machinery) that outlives the transient dir object, so
// udev-created aliases persist, resolve on lookup, and appear in readdir
// alongside the synthesised entries.
static BY_UUID_LINKS: IrqSafeSpinLock<crate::devfs::DynamicMap> =
    IrqSafeSpinLock::new(crate::tcb_map::TcbMap::new());
static BY_PARTUUID_LINKS: IrqSafeSpinLock<crate::devfs::DynamicMap> =
    IrqSafeSpinLock::new(crate::tcb_map::TcbMap::new());
static BY_LABEL_LINKS: IrqSafeSpinLock<crate::devfs::DynamicMap> =
    IrqSafeSpinLock::new(crate::tcb_map::TcbMap::new());
static BY_ID_LINKS: IrqSafeSpinLock<crate::devfs::DynamicMap> =
    IrqSafeSpinLock::new(crate::tcb_map::TcbMap::new());
static BY_PATH_LINKS: IrqSafeSpinLock<crate::devfs::DynamicMap> =
    IrqSafeSpinLock::new(crate::tcb_map::TcbMap::new());

/// Drop all udev-created by-* symlinks (test isolation).
#[doc(hidden)]
pub fn __reset_disk_links_for_test() {
    BY_UUID_LINKS.lock().clear();
    BY_PARTUUID_LINKS.lock().clear();
    BY_LABEL_LINKS.lock().clear();
    BY_ID_LINKS.lock().clear();
    BY_PATH_LINKS.lock().clear();
}

/// Create a udev symlink in a by-* overlay. A generated entry already exists
/// for symlink(2), just like an overlay entry; either reports EEXIST. Atomic
/// replacement uses a temporary overlay name followed by rename(2).
fn disk_symlink<'a>(
    overlay: &'static IrqSafeSpinLock<crate::devfs::DynamicMap>,
    generated_exists: bool,
    name: &'a str,
    target: &'a str,
) -> FsFuture<'a, Arc<dyn FileOps>> {
    let result = if generated_exists {
        Err(FsError::Busy)
    } else {
        crate::devfs::dynamic_symlink(overlay, name, target)
    };
    Box::pin(async move { result })
}

/// `enumerate` for a by-* dir: the synthesised entries followed by any
/// udev-created overlay symlinks, then paginated by `cursor`/`max`.
fn disk_enumerate(
    mut generated: Vec<(String, FileType)>,
    overlay: &IrqSafeSpinLock<crate::devfs::DynamicMap>,
    cursor: usize,
    max: usize,
) -> Vec<(String, FileType)> {
    for entry in crate::devfs::dynamic_enumerate(overlay) {
        generated.retain(|(name, _)| name != &entry.0);
        generated.push(entry);
    }
    generated.into_iter().skip(cursor).take(max).collect()
}

/// `/dev/disk/` — a virtual directory with five subdirectories:
/// `by-label`, `by-uuid` (filesystem UUID), `by-partuuid`, and the
/// hardware-identity views `by-id` (model/serial, WWID) and `by-path`
/// (controller PCI address).
pub struct DevDiskDir;

impl core::fmt::Debug for DevDiskDir {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DevDiskDir")
    }
}

impl DirOps for DevDiskDir {
    fn ino(&self) -> u64 {
        10
    }
    fn lookup(&self, name: &str) -> Option<Arc<dyn FileOps>> {
        let _ = name;
        None // all children are directories
    }

    fn lookup_dir(&self, name: &str) -> Option<Arc<dyn DirOps>> {
        match name {
            "by-label" => Some(Arc::new(DevDiskByLabel) as Arc<dyn DirOps>),
            "by-uuid" => Some(Arc::new(DevDiskByUuid) as Arc<dyn DirOps>),
            "by-partuuid" => Some(Arc::new(DevDiskByPartUuid) as Arc<dyn DirOps>),
            "by-id" => Some(Arc::new(DevDiskByIdentity::BY_ID) as Arc<dyn DirOps>),
            "by-path" => Some(Arc::new(DevDiskByIdentity::BY_PATH) as Arc<dyn DirOps>),
            _ => None,
        }
    }

    fn lookup_dir_async<'a>(&'a self, name: &'a str) -> crate::FsFuture<'a, Arc<dyn DirOps>> {
        let r = self.lookup_dir(name).ok_or(FsError::NotFound);
        Box::pin(async move { r })
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        const ENTRIES: &[DirEntry] = &[
            DirEntry {
                name: alloc::borrow::Cow::Borrowed("by-label"),
                file_type: FileType::Dir,
            },
            DirEntry {
                name: alloc::borrow::Cow::Borrowed("by-uuid"),
                file_type: FileType::Dir,
            },
            DirEntry {
                name: alloc::borrow::Cow::Borrowed("by-partuuid"),
                file_type: FileType::Dir,
            },
            DirEntry {
                name: alloc::borrow::Cow::Borrowed("by-id"),
                file_type: FileType::Dir,
            },
            DirEntry {
                name: alloc::borrow::Cow::Borrowed("by-path"),
                file_type: FileType::Dir,
            },
        ];
        Box::new(ENTRIES.iter().cloned())
    }
}

// ── by-label ─────────────────────────────────────────────────────────

/// `/dev/disk/by-label/` — lookup by GPT `partition_name` field.
pub struct DevDiskByLabel;

impl core::fmt::Debug for DevDiskByLabel {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DevDiskByLabel")
    }
}

impl DirOps for DevDiskByLabel {
    fn ino(&self) -> u64 {
        11
    }

    fn lookup(&self, name: &str) -> Option<Arc<dyn FileOps>> {
        if let Some(file) = crate::devfs::dynamic_lookup_file(&BY_LABEL_LINKS, name) {
            return Some(file);
        }
        crate::root_mount::built_in_first()
            .into_iter()
            .find(|r| {
                r.partition
                    .as_ref()
                    .map(|p| p.partlabel == name)
                    .unwrap_or(false)
            })
            .map(|r| crate::devfs::symlink_file(name, alloc::format!("../../{}", r.name)))
    }

    fn symlink<'a>(&'a self, name: &'a str, target: &'a str) -> FsFuture<'a, Arc<dyn FileOps>> {
        let generated_exists = self.lookup_generated(name);
        disk_symlink(&BY_LABEL_LINKS, generated_exists, name, target)
    }

    fn unlink<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        let result = crate::devfs::dynamic_unlink(&BY_LABEL_LINKS, name);
        Box::pin(async move { result })
    }

    fn rename<'a>(&'a self, old_name: &'a str, new_name: &'a str) -> FsFuture<'a, ()> {
        let result = crate::devfs::dynamic_rename(&BY_LABEL_LINKS, old_name, new_name);
        Box::pin(async move { result })
    }

    fn devtmpfs_name(&self, name: &str) -> Option<RuntimeName<'_>> {
        Some(RuntimeName::alias(
            &BY_LABEL_LINKS,
            self.lookup_generated(name),
        ))
    }

    runtime_renames!();

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        // Dynamic names can't satisfy `&'static str`; return empty
        // and rely on `enumerate()` for readdir.
        Box::new(core::iter::empty())
    }

    fn enumerate(&self, cursor: usize, max: usize) -> Vec<(alloc::string::String, FileType)> {
        let generated = narf_block::block_devices()
            .into_iter()
            .filter_map(|r| {
                r.partition.and_then(|p| {
                    if p.partlabel.is_empty() {
                        None
                    } else {
                        Some((p.partlabel, FileType::Symlink))
                    }
                })
            })
            .collect();
        disk_enumerate(generated, &BY_LABEL_LINKS, cursor, max)
    }

    fn enumerate_async<'a>(
        &'a self,
        cursor: usize,
        max: usize,
    ) -> crate::FsFuture<'a, Vec<(alloc::string::String, FileType)>> {
        let v = self.enumerate(cursor, max);
        Box::pin(async move { Ok(v) })
    }
}

impl DevDiskByLabel {
    /// Whether a synthesised (partition-derived) label entry named `name`
    /// exists — the shadow guard for `symlink`.
    fn lookup_generated(&self, name: &str) -> bool {
        narf_block::block_devices().into_iter().any(|r| {
            r.partition
                .as_ref()
                .map(|p| p.partlabel == name)
                .unwrap_or(false)
        })
    }
}

// ── by-uuid ───────────────────────────────────────────────────────────

/// `/dev/disk/by-uuid/` — filesystem UUID.
///
/// Synthesised from each partition's filesystem UUID, plus any
/// udev-created aliases in the writable overlay.
pub struct DevDiskByUuid;

impl core::fmt::Debug for DevDiskByUuid {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DevDiskByUuid")
    }
}

impl DirOps for DevDiskByUuid {
    fn ino(&self) -> u64 {
        12
    }
    fn lookup(&self, name: &str) -> Option<Arc<dyn FileOps>> {
        if let Some(file) = crate::devfs::dynamic_lookup_file(&BY_UUID_LINKS, name) {
            return Some(file);
        }
        crate::root_mount::built_in_first()
            .into_iter()
            .find(|r| {
                r.partition
                    .as_ref()
                    .map(|p| !p.fs_uuid.is_empty() && p.fs_uuid.eq_ignore_ascii_case(name))
                    .unwrap_or(false)
            })
            .map(|r| crate::devfs::symlink_file(name, alloc::format!("../../{}", r.name)))
    }

    fn symlink<'a>(&'a self, name: &'a str, target: &'a str) -> FsFuture<'a, Arc<dyn FileOps>> {
        let generated_exists = self.lookup_generated(name);
        disk_symlink(&BY_UUID_LINKS, generated_exists, name, target)
    }

    fn unlink<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        let result = crate::devfs::dynamic_unlink(&BY_UUID_LINKS, name);
        Box::pin(async move { result })
    }

    fn rename<'a>(&'a self, old_name: &'a str, new_name: &'a str) -> FsFuture<'a, ()> {
        let result = crate::devfs::dynamic_rename(&BY_UUID_LINKS, old_name, new_name);
        Box::pin(async move { result })
    }

    fn devtmpfs_name(&self, name: &str) -> Option<RuntimeName<'_>> {
        Some(RuntimeName::alias(
            &BY_UUID_LINKS,
            self.lookup_generated(name),
        ))
    }

    runtime_renames!();

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        Box::new(core::iter::empty())
    }

    fn enumerate(&self, cursor: usize, max: usize) -> Vec<(alloc::string::String, FileType)> {
        let generated = narf_block::block_devices()
            .into_iter()
            .filter_map(|r| {
                r.partition.and_then(|p| {
                    if p.fs_uuid.is_empty() {
                        None
                    } else {
                        Some((p.fs_uuid, FileType::Symlink))
                    }
                })
            })
            .collect();
        disk_enumerate(generated, &BY_UUID_LINKS, cursor, max)
    }

    fn enumerate_async<'a>(
        &'a self,
        cursor: usize,
        max: usize,
    ) -> crate::FsFuture<'a, Vec<(alloc::string::String, FileType)>> {
        let v = self.enumerate(cursor, max);
        Box::pin(async move { Ok(v) })
    }
}

impl DevDiskByUuid {
    /// Whether a synthesised (partition-derived) uuid entry named `name`
    /// exists — the shadow guard for `symlink`.
    fn lookup_generated(&self, name: &str) -> bool {
        narf_block::block_devices().into_iter().any(|r| {
            r.partition
                .as_ref()
                .map(|p| !p.fs_uuid.is_empty() && p.fs_uuid.eq_ignore_ascii_case(name))
                .unwrap_or(false)
        })
    }
}

// ── by-partuuid ───────────────────────────────────────────────────────

/// `/dev/disk/by-partuuid/` — lookup by GPT partition GUID.
pub struct DevDiskByPartUuid;

impl core::fmt::Debug for DevDiskByPartUuid {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DevDiskByPartUuid")
    }
}

impl DirOps for DevDiskByPartUuid {
    fn ino(&self) -> u64 {
        13
    }

    fn lookup(&self, name: &str) -> Option<Arc<dyn FileOps>> {
        if let Some(file) = crate::devfs::dynamic_lookup_file(&BY_PARTUUID_LINKS, name) {
            return Some(file);
        }
        crate::root_mount::built_in_first()
            .into_iter()
            .find(|r| {
                r.partition
                    .as_ref()
                    .map(|p| p.partuuid == name)
                    .unwrap_or(false)
            })
            .map(|r| crate::devfs::symlink_file(name, alloc::format!("../../{}", r.name)))
    }

    fn symlink<'a>(&'a self, name: &'a str, target: &'a str) -> FsFuture<'a, Arc<dyn FileOps>> {
        let generated_exists = self.lookup_generated(name);
        disk_symlink(&BY_PARTUUID_LINKS, generated_exists, name, target)
    }

    fn unlink<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        let result = crate::devfs::dynamic_unlink(&BY_PARTUUID_LINKS, name);
        Box::pin(async move { result })
    }

    fn rename<'a>(&'a self, old_name: &'a str, new_name: &'a str) -> FsFuture<'a, ()> {
        let result = crate::devfs::dynamic_rename(&BY_PARTUUID_LINKS, old_name, new_name);
        Box::pin(async move { result })
    }

    fn devtmpfs_name(&self, name: &str) -> Option<RuntimeName<'_>> {
        Some(RuntimeName::alias(
            &BY_PARTUUID_LINKS,
            self.lookup_generated(name),
        ))
    }

    runtime_renames!();

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        Box::new(core::iter::empty())
    }

    fn enumerate(&self, cursor: usize, max: usize) -> Vec<(alloc::string::String, FileType)> {
        let generated = narf_block::block_devices()
            .into_iter()
            .filter_map(|r| {
                r.partition.and_then(|p| {
                    if p.partuuid.is_empty() {
                        None
                    } else {
                        Some((p.partuuid, FileType::Symlink))
                    }
                })
            })
            .collect();
        disk_enumerate(generated, &BY_PARTUUID_LINKS, cursor, max)
    }

    fn enumerate_async<'a>(
        &'a self,
        cursor: usize,
        max: usize,
    ) -> crate::FsFuture<'a, Vec<(alloc::string::String, FileType)>> {
        let v = self.enumerate(cursor, max);
        Box::pin(async move { Ok(v) })
    }
}

impl DevDiskByPartUuid {
    /// Whether a synthesised (partition-derived) partuuid entry named `name`
    /// exists — the shadow guard for `symlink`.
    fn lookup_generated(&self, name: &str) -> bool {
        narf_block::block_devices().into_iter().any(|r| {
            r.partition
                .as_ref()
                .map(|p| p.partuuid == name)
                .unwrap_or(false)
        })
    }
}

// ── by-id / by-path ───────────────────────────────────────────────────

/// `/dev/disk/by-id/` and `/dev/disk/by-path/` — links named from a disk's
/// hardware identity ([`narf_block::DiskIdentity`]), so a disk can be found
/// independently of its enumeration-order name. Names follow udev's
/// `60-persistent-storage.rules`: `nvme-<model>_<serial>`,
/// `nvme-<model>_<serial>_<nsid>`, `nvme-<wwid>`, and
/// `pci-<bdf>-nvme-<nsid>`; a partition appends `-part<N>`.
#[derive(Clone, Copy)]
pub struct DevDiskByIdentity {
    ino: u64,
    names: fn(&narf_block::DiskIdentity) -> Vec<String>,
    overlay: &'static IrqSafeSpinLock<crate::devfs::DynamicMap>,
}

impl core::fmt::Debug for DevDiskByIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DevDiskByIdentity")
            .field("ino", &self.ino)
            .finish_non_exhaustive()
    }
}

fn by_path_names(i: &narf_block::DiskIdentity) -> Vec<String> {
    i.by_path_name().into_iter().collect()
}

impl DevDiskByIdentity {
    /// `/dev/disk/by-id/`.
    pub const BY_ID: Self = Self {
        ino: 14,
        names: narf_block::DiskIdentity::by_id_names,
        overlay: &BY_ID_LINKS,
    };
    /// `/dev/disk/by-path/`.
    pub const BY_PATH: Self = Self {
        ino: 15,
        names: by_path_names,
        overlay: &BY_PATH_LINKS,
    };

    /// Every synthesised `(link name, registry name)` pair.
    fn generated(&self) -> Vec<(String, &'static str)> {
        let mut out = Vec::new();
        for r in narf_block::block_devices() {
            let Some(id) = r.identity.as_ref() else {
                continue;
            };
            let suffix = match (r.parent, r.partno) {
                (None, _) => String::new(),
                (Some(_), Some(n)) => alloc::format!("-part{n}"),
                // A partition whose number is unknown gets no link rather
                // than one that collides with its disk's.
                (Some(_), None) => continue,
            };
            for base in (self.names)(id) {
                out.push((alloc::format!("{base}{suffix}"), r.name));
            }
        }
        out
    }
}

impl DirOps for DevDiskByIdentity {
    fn ino(&self) -> u64 {
        self.ino
    }

    fn lookup(&self, name: &str) -> Option<Arc<dyn FileOps>> {
        if let Some(file) = crate::devfs::dynamic_lookup_file(self.overlay, name) {
            return Some(file);
        }
        self.generated()
            .into_iter()
            .find(|(link, _)| link == name)
            .map(|(_, dev)| crate::devfs::symlink_file(name, alloc::format!("../../{dev}")))
    }

    fn symlink<'a>(&'a self, name: &'a str, target: &'a str) -> FsFuture<'a, Arc<dyn FileOps>> {
        let generated_exists = self.generated().iter().any(|(link, _)| link == name);
        disk_symlink(self.overlay, generated_exists, name, target)
    }

    fn unlink<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        let result = crate::devfs::dynamic_unlink(self.overlay, name);
        Box::pin(async move { result })
    }

    fn rename<'a>(&'a self, old_name: &'a str, new_name: &'a str) -> FsFuture<'a, ()> {
        let result = crate::devfs::dynamic_rename(self.overlay, old_name, new_name);
        Box::pin(async move { result })
    }

    fn devtmpfs_name(&self, name: &str) -> Option<RuntimeName<'_>> {
        let kernel = self.generated().iter().any(|(link, _)| link == name);
        Some(RuntimeName::alias(self.overlay, kernel))
    }

    runtime_renames!();

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        Box::new(core::iter::empty())
    }

    fn enumerate(&self, cursor: usize, max: usize) -> Vec<(alloc::string::String, FileType)> {
        let generated = self
            .generated()
            .into_iter()
            .map(|(link, _)| (link, FileType::Symlink))
            .collect();
        disk_enumerate(generated, self.overlay, cursor, max)
    }

    fn enumerate_async<'a>(
        &'a self,
        cursor: usize,
        max: usize,
    ) -> crate::FsFuture<'a, Vec<(alloc::string::String, FileType)>> {
        let v = self.enumerate(cursor, max);
        Box::pin(async move { Ok(v) })
    }
}

/// Registry name the `/dev/disk/by-id/<name>` link points at, if any.
pub fn by_id_target(name: &str) -> Option<&'static str> {
    DevDiskByIdentity::BY_ID
        .generated()
        .into_iter()
        .find(|(link, _)| link == name)
        .map(|(_, dev)| dev)
}

/// Registry name the `/dev/disk/by-path/<name>` link points at, if any.
pub fn by_path_target(name: &str) -> Option<&'static str> {
    DevDiskByIdentity::BY_PATH
        .generated()
        .into_iter()
        .find(|(link, _)| link == name)
        .map(|(_, dev)| dev)
}

// ── Block-device ioctl smokes ─────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

/// Poll a ready future once with a no-op waker (block ioctls resolve
/// synchronously).
fn poll_ready<F: core::future::Future>(fut: F) -> Option<F::Output> {
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
    static VTABLE: RawWakerVTable =
        RawWakerVTable::new(|d| RawWaker::new(d, &VTABLE), |_| {}, |_| {}, |_| {});
    let raw = RawWaker::new(core::ptr::null(), &VTABLE);
    // SAFETY: VTABLE is a valid no-op vtable; the waker never escapes this frame.
    let waker = unsafe { Waker::from_raw(raw) };
    let mut cx = Context::from_waker(&waker);
    let mut pinned = core::pin::pin!(fut);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

/// 1 MiB mock disk: 2048 LBAs × 512 bytes. I/O is a no-op — the ioctls
/// only read geometry (`lba_size` / `capacity`).
struct MockBlk;
impl BlockDeviceSync for MockBlk {
    fn lba_size(&self) -> u32 {
        512
    }
    fn capacity(&self) -> u64 {
        2048
    }
    fn read(
        &self,
        _lba: u64,
        _n: u16,
        _out: &mut [u8],
    ) -> Result<(), narf_block::registry::BlockIoError> {
        Ok(())
    }
    fn write(
        &self,
        _lba: u64,
        _n: u16,
        _data: &[u8],
    ) -> Result<(), narf_block::registry::BlockIoError> {
        Ok(())
    }
}

/// Captures the bytes a device ioctl writes back to "user" memory.
struct CaptureCtx {
    buf: IrqSafeSpinLock<Vec<u8>>,
}
impl IoctlContext for CaptureCtx {
    fn read(&self, _address: u64, destination: &mut [u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        destination.fill(0);
        Ok(())
    }
    fn write(&self, _address: u64, source: &[u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        *self.buf.lock() = source.to_vec();
        Ok(())
    }
    fn nonblocking(&self) -> bool {
        false
    }
}

fn smoke_block_ioctl_sizes() -> TestResult {
    const BLKGETSIZE: u32 = 0x1260;
    const BLKSSZGET: u32 = 0x1268;
    const BLKGETSIZE64: u32 = 0x8008_1272;
    const BLKBSZGET: u32 = 0x8008_1270;

    let file = BlockFile::from_dev(Arc::new(MockBlk));

    // BLKGETSIZE64 → byte capacity (u64) = 2048 * 512 = 1 MiB.
    let ctx = CaptureCtx {
        buf: IrqSafeSpinLock::new(Vec::new()),
    };
    match poll_ready(file.ioctl_user(BLKGETSIZE64, 0x1000, &ctx)) {
        Some(Ok(0)) => {}
        _ => return TestResult::Fail("BLKGETSIZE64 did not succeed"),
    }
    let g = ctx.buf.lock();
    if g.len() != 8 || u64::from_le_bytes(g[..8].try_into().unwrap()) != 1_048_576 {
        return TestResult::Fail("BLKGETSIZE64 returned wrong byte capacity");
    }
    drop(g);

    // Linux BLKBSZGET encodes an eight-byte size_t but writes a four-byte
    // int. libblkid places that int immediately before its stack canary.
    let ctx = CaptureCtx {
        buf: IrqSafeSpinLock::new(Vec::new()),
    };
    match poll_ready(file.ioctl_user(BLKBSZGET, 0x1000, &ctx)) {
        Some(Ok(0)) => {}
        _ => return TestResult::Fail("BLKBSZGET did not succeed"),
    }
    let g = ctx.buf.lock();
    if g.len() != 4 {
        return TestResult::Fail("BLKBSZGET must write exactly one C int");
    }
    // The size of the device allows for blocks of a page.
    if u32::from_le_bytes(g[..4].try_into().unwrap()) != 4096 {
        return TestResult::Fail("BLKBSZGET returned wrong block size");
    }
    drop(g);

    // BLKSSZGET → logical sector size (int) = 512.
    let ctx = CaptureCtx {
        buf: IrqSafeSpinLock::new(Vec::new()),
    };
    match poll_ready(file.ioctl_user(BLKSSZGET, 0x1000, &ctx)) {
        Some(Ok(0)) => {}
        _ => return TestResult::Fail("BLKSSZGET did not succeed"),
    }
    let g = ctx.buf.lock();
    if g.len() != 4 || u32::from_le_bytes(g[..4].try_into().unwrap()) != 512 {
        return TestResult::Fail("BLKSSZGET returned wrong sector size");
    }
    drop(g);

    // BLKGETSIZE → 512-byte sector count (long) = 2048.
    let ctx = CaptureCtx {
        buf: IrqSafeSpinLock::new(Vec::new()),
    };
    match poll_ready(file.ioctl_user(BLKGETSIZE, 0x1000, &ctx)) {
        Some(Ok(0)) => {}
        _ => return TestResult::Fail("BLKGETSIZE did not succeed"),
    }
    let g = ctx.buf.lock();
    if g.len() != 8 || u64::from_le_bytes(g[..8].try_into().unwrap()) != 2048 {
        return TestResult::Fail("BLKGETSIZE returned wrong sector count");
    }

    TestResult::Pass
}
kernel_test_in!("filesystem/devfs", smoke_block_ioctl_sizes);

/// A disk in front of the blk-crypto model engine (block/src/blk_crypto/model.rs).
#[derive(Debug)]
struct WrappedKeyBlk(Arc<narf_block::blk_crypto::CryptoProfile>);

impl BlockDeviceSync for WrappedKeyBlk {
    fn lba_size(&self) -> u32 {
        512
    }
    fn capacity(&self) -> u64 {
        64
    }
    fn read(
        &self,
        _lba: u64,
        _n: u16,
        _out: &mut [u8],
    ) -> Result<(), narf_block::registry::BlockIoError> {
        Ok(())
    }
    fn write(
        &self,
        _lba: u64,
        _n: u16,
        _data: &[u8],
    ) -> Result<(), narf_block::registry::BlockIoError> {
        Ok(())
    }
    fn crypto_profile(&self) -> Option<Arc<narf_block::blk_crypto::CryptoProfile>> {
        Some(self.0.clone())
    }
}

/// "User" memory: a byte window at [`USER_BASE`].
struct UserMem(IrqSafeSpinLock<Vec<u8>>);
const USER_BASE: u64 = 0x4000;

impl IoctlContext for UserMem {
    fn read(&self, address: u64, destination: &mut [u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        let off = address.checked_sub(USER_BASE).ok_or(FsError::BadAddress)? as usize;
        let m = self.0.lock();
        let src = m
            .get(off..off + destination.len())
            .ok_or(FsError::BadAddress)?;
        destination.copy_from_slice(src);
        Ok(())
    }
    fn write(&self, address: u64, source: &[u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        let off = address.checked_sub(USER_BASE).ok_or(FsError::BadAddress)? as usize;
        let mut m = self.0.lock();
        let dst = m
            .get_mut(off..off + source.len())
            .ok_or(FsError::BadAddress)?;
        dst.copy_from_slice(source);
        Ok(())
    }
    fn nonblocking(&self) -> bool {
        false
    }
}

/// `BLKCRYPTOIMPORTKEY` / `BLKCRYPTOPREPAREKEY` on a block device file
/// (block/ioctl.c → blk_crypto_ioctl): a disk with a wrapped-key profile
/// wraps and prepares keys, a disk without one is `EOPNOTSUPP`, and a bad
/// user pointer is `EFAULT`.
fn smoke_block_ioctl_blk_crypto_keys() -> TestResult {
    use narf_block::blk_crypto::ioctl::{BLKCRYPTOIMPORTKEY, BLKCRYPTOPREPAREKEY};
    use narf_block::blk_crypto::model::{ModelCaps, ModelEngine};
    let caps = ModelCaps::default();
    let Ok(engine) = ModelEngine::new(caps.num_slots) else {
        return TestResult::Fail("model engine");
    };
    let profile = narf_block::blk_crypto::CryptoProfile::new(engine, caps.num_slots, caps.caps);
    let file = BlockFile::from_dev(Arc::new(WrappedKeyBlk(profile)));
    let mem = UserMem(IrqSafeSpinLock::new(alloc::vec![0; 1024]));
    let set = |words: &[u64]| {
        let mut m = mem.0.lock();
        m[..64].fill(0);
        for (i, w) in words.iter().enumerate() {
            m[i * 8..i * 8 + 8].copy_from_slice(&w.to_ne_bytes());
        }
    };
    let word = |i: usize| {
        let m = mem.0.lock();
        u64::from_ne_bytes(m[i * 8..i * 8 + 8].try_into().unwrap_or([0; 8]))
    };
    mem.0.lock()[256..288].copy_from_slice(&[0x42; 32]);
    set(&[USER_BASE + 256, 32, USER_BASE + 512, 128]);
    if poll_ready(file.ioctl_user(BLKCRYPTOIMPORTKEY, USER_BASE, &mem)) != Some(Ok(0)) {
        return TestResult::Fail("BLKCRYPTOIMPORTKEY failed");
    }
    let lt_len = word(3);
    set(&[USER_BASE + 512, lt_len, USER_BASE + 768, 128]);
    if poll_ready(file.ioctl_user(BLKCRYPTOPREPAREKEY, USER_BASE, &mem)) != Some(Ok(0))
        || word(3) == 0
    {
        return TestResult::Fail("BLKCRYPTOPREPAREKEY failed");
    }
    set(&[USER_BASE + 512, lt_len, 0x10, 128]);
    if poll_ready(file.ioctl_user(BLKCRYPTOPREPAREKEY, USER_BASE, &mem))
        != Some(Err(FsError::BadAddress))
    {
        return TestResult::Fail("a bad output pointer was not EFAULT");
    }
    let plain = BlockFile::from_dev(Arc::new(MockBlk));
    set(&[USER_BASE + 256, 32, USER_BASE + 512, 128]);
    if poll_ready(plain.ioctl_user(BLKCRYPTOIMPORTKEY, USER_BASE, &mem))
        != Some(Err(FsError::OperationNotSupported))
    {
        return TestResult::Fail("a disk without a profile was not EOPNOTSUPP");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/devfs", smoke_block_ioctl_blk_crypto_keys);

/// A disk of 64 sectors that keeps its data and discards to zeroes.
struct DiscardBlk(IrqSafeSpinLock<Vec<u8>>);

impl BlockDeviceSync for DiscardBlk {
    fn lba_size(&self) -> u32 {
        512
    }
    fn capacity(&self) -> u64 {
        64
    }
    fn read(
        &self,
        lba: u64,
        _n: u16,
        out: &mut [u8],
    ) -> Result<(), narf_block::registry::BlockIoError> {
        let at = lba as usize * 512;
        let len = out.len();
        out.copy_from_slice(&self.0.lock()[at..at + len]);
        Ok(())
    }
    fn write(
        &self,
        lba: u64,
        _n: u16,
        data: &[u8],
    ) -> Result<(), narf_block::registry::BlockIoError> {
        let at = lba as usize * 512;
        self.0.lock()[at..at + data.len()].copy_from_slice(data);
        Ok(())
    }
    fn supports_trim(&self) -> bool {
        true
    }
    fn trim(&self, lba: u64, count: u64) -> Result<(), narf_block::registry::BlockIoError> {
        let at = lba as usize * 512;
        self.0.lock()[at..at + count as usize * 512].fill(0);
        Ok(())
    }
}

/// [`UserMem`] behind a descriptor open for writing.
struct WriterMem(UserMem);

impl IoctlContext for WriterMem {
    fn read(&self, address: u64, destination: &mut [u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        self.0.read(address, destination)
    }
    fn write(&self, address: u64, source: &[u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        self.0.write(address, source)
    }
    fn nonblocking(&self) -> bool {
        false
    }
    fn writable(&self) -> bool {
        true
    }
}

/// `BLKDISCARD`, `BLKSECDISCARD` and `BLKZEROOUT` need a descriptor open for
/// writing (`blk_ioctl_discard`, `blk_ioctl_secure_erase`,
/// `blk_ioctl_zeroout`) and leave the disk alone without one.
fn smoke_block_ioctl_erase_needs_a_writer() -> TestResult {
    const BLKDISCARD: u32 = 0x1277;
    const BLKSECDISCARD: u32 = 0x127D;
    const BLKZEROOUT: u32 = 0x127F;
    let disk = Arc::new(DiscardBlk(IrqSafeSpinLock::new(
        alloc::vec![0x5a; 64 * 512],
    )));
    let file = BlockFile::from_dev(disk.clone());
    let range = || {
        let mut m = alloc::vec![0u8; 16];
        m[..8].copy_from_slice(&1024u64.to_le_bytes());
        m[8..].copy_from_slice(&512u64.to_le_bytes());
        UserMem(IrqSafeSpinLock::new(m))
    };
    let reader = range();
    for cmd in [BLKDISCARD, BLKSECDISCARD, BLKZEROOUT] {
        if poll_ready(file.ioctl_user(cmd, USER_BASE, &reader)) != Some(Err(FsError::BadFd)) {
            return TestResult::Fail("a descriptor that is not open for writing was not EBADF");
        }
    }
    if disk.0.lock().iter().any(|&byte| byte != 0x5a) {
        return TestResult::Fail("a refused request changed the disk");
    }
    let writer = WriterMem(range());
    for cmd in [BLKDISCARD, BLKZEROOUT] {
        disk.0.lock().fill(0x5a);
        if poll_ready(file.ioctl_user(cmd, USER_BASE, &writer)) != Some(Ok(0)) {
            return TestResult::Fail("a writer could not erase its range");
        }
        let data = disk.0.lock();
        if data[1024..1536].iter().any(|&byte| byte != 0)
            || data[..1024].iter().any(|&byte| byte != 0x5a)
            || data[1536..].iter().any(|&byte| byte != 0x5a)
        {
            return TestResult::Fail("the erased range is not the one asked for");
        }
    }
    if poll_ready(file.ioctl_user(BLKSECDISCARD, USER_BASE, &writer))
        != Some(Err(FsError::OperationNotSupported))
    {
        return TestResult::Fail("secure erase was not EOPNOTSUPP");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/devfs", smoke_block_ioctl_erase_needs_a_writer);
