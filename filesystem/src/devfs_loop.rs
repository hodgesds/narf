// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loop devices: `/dev/loop-control` and `/dev/loop<N>`.
//!
//! Linux reference: `drivers/block/loop.c` and
//! `include/uapi/linux/loop.h`. A loop device presents a regular file
//! (or another block device) as a block device: `LOOP_SET_FD` /
//! `LOOP_CONFIGURE` bind a backing file descriptor, reads and writes
//! on the loop node land at `lo_offset` in that file, and the bound
//! device is published in the block registry under its `loop<N>` name
//! so the ordinary mount path (`mount /dev/loop0 ...`, a filesystem
//! constructor resolving the source through `find_block_device`) and
//! the partition scanner work on it exactly as on a disk.
//! `LO_FLAGS_PARTSCAN` runs the GPT/MBR scan at bind time and
//! registers `loop<N>p<M>` children, as Linux's partition scan does.
//!
//! Devices `loop0`..`loop7` are preallocated, matching Linux's
//! default `BLK_DEV_LOOP_MIN_COUNT` of 8; `/dev/loop-control`
//! (`LOOP_CTL_GET_FREE` / `LOOP_CTL_ADD` / `LOOP_CTL_REMOVE`, misc
//! 10:237) allocates and removes further devices on demand. Loop
//! nodes are block devices 7:<N> with the usual root:disk 0660
//! ownership (udev's default for `loop*`).
//!
//! The backing file is held as an `Arc<dyn FileOps>` resolved from
//! the caller's descriptor through [`IoctlContext::file`], so the
//! binding keeps the open file description alive after the caller
//! closes its descriptor, as Linux's `lo_backing_file` reference
//! does. Synchronous block I/O waits on the backing file's async
//! operations through [`crate::wait_sync`], the same bridge other
//! synchronous filesystem entry points use. Discard punches holes in
//! the backing file (`FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE`),
//! and flush forwards to the backing file's `fsync`.
//!
//! Deliberate divergences, all failing closed rather than faking a
//! result:
//!
//! - Encryption (`lo_encrypt_type` / key material) is refused with
//!   `EINVAL`: there is no loop crypto transform, and silently
//!   storing plaintext under a caller who asked for encryption would
//!   be a data-protection lie. Device-mapper crypt is the encrypted
//!   path.
//! - The legacy 32-bit `LOOP_SET_STATUS` / `LOOP_GET_STATUS`
//!   (`struct loop_info`) ioctls are not implemented; every current
//!   consumer (util-linux `losetup`, `mount -o loop`) uses the
//!   `*64` forms and `LOOP_CONFIGURE`.
//! - `lo_device` in `loop_info64` reports 0: `FileOps` does not
//!   expose the backing file's `st_dev`. `lo_inode`, `lo_rdevice`
//!   and `lo_file_name` are reported truthfully.
//! - At most [`MAX_LOOP_NESTING`] loop devices may be stacked on one
//!   another. Linux has no limit: each of its devices serves requests
//!   in a worker of its own, while here one request goes down through
//!   all of them on one kernel stack.
//! - Under a restrictive `narf.disks=` policy the registry's policy
//!   guard refuses loop writes like any other untrusted disk's;
//!   the default `all` policy passes them.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use narf_block::registry::{BlockDeviceSync, BlockIoError};
use narf_lib::sync::IrqSafeSpinLock;

use crate::{FileOps, FileType, FsError, FsFuture, IoctlContext, Mode, Stat};

// ── Linux UAPI constants (include/uapi/linux/loop.h) ────────────────

/// `LOOP_SET_FD`.
const LOOP_SET_FD: u32 = 0x4c00;
/// `LOOP_CLR_FD`.
const LOOP_CLR_FD: u32 = 0x4c01;
/// `LOOP_SET_STATUS64`.
const LOOP_SET_STATUS64: u32 = 0x4c04;
/// `LOOP_GET_STATUS64`.
const LOOP_GET_STATUS64: u32 = 0x4c05;
/// `LOOP_CHANGE_FD`.
const LOOP_CHANGE_FD: u32 = 0x4c06;
/// `LOOP_SET_CAPACITY`.
const LOOP_SET_CAPACITY: u32 = 0x4c07;
/// `LOOP_SET_DIRECT_IO`.
const LOOP_SET_DIRECT_IO: u32 = 0x4c08;
/// `LOOP_SET_BLOCK_SIZE`.
const LOOP_SET_BLOCK_SIZE: u32 = 0x4c09;
/// `LOOP_CONFIGURE`.
const LOOP_CONFIGURE: u32 = 0x4c0a;
/// `LOOP_CTL_ADD`.
const LOOP_CTL_ADD: u32 = 0x4c80;
/// `LOOP_CTL_REMOVE`.
const LOOP_CTL_REMOVE: u32 = 0x4c81;
/// `LOOP_CTL_GET_FREE`.
const LOOP_CTL_GET_FREE: u32 = 0x4c82;

/// `CAP_SYS_ADMIN`.
const CAP_SYS_ADMIN: u32 = 21;

/// `LO_FLAGS_READ_ONLY`.
const LO_FLAGS_READ_ONLY: u32 = 1;
/// `LO_FLAGS_AUTOCLEAR`.
const LO_FLAGS_AUTOCLEAR: u32 = 4;
/// `LO_FLAGS_PARTSCAN`.
const LO_FLAGS_PARTSCAN: u32 = 8;
/// `LO_FLAGS_DIRECT_IO`.
const LO_FLAGS_DIRECT_IO: u32 = 16;
const LO_FLAGS_KNOWN: u32 =
    LO_FLAGS_READ_ONLY | LO_FLAGS_AUTOCLEAR | LO_FLAGS_PARTSCAN | LO_FLAGS_DIRECT_IO;
/// `LOOP_SET_STATUS_SETTABLE_FLAGS`.
const SET_STATUS_SETTABLE: u32 = LO_FLAGS_AUTOCLEAR | LO_FLAGS_PARTSCAN;
/// `LOOP_SET_STATUS_CLEARABLE_FLAGS`.
const SET_STATUS_CLEARABLE: u32 = LO_FLAGS_AUTOCLEAR;

/// `sizeof(struct loop_info64)`.
const LOOP_INFO64_SIZE: usize = 232;
/// `sizeof(struct loop_config)`: `__u32 fd; __u32 block_size;
/// struct loop_info64 info; __u64 __reserved[8]`.
const LOOP_CONFIG_SIZE: usize = 304;
/// Offset of `info` inside `struct loop_config`.
const LOOP_CONFIG_INFO: usize = 8;
/// Offset of `__reserved` inside `struct loop_config`.
const LOOP_CONFIG_RESERVED: usize = LOOP_CONFIG_INFO + LOOP_INFO64_SIZE;

/// `FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE`
/// (`include/uapi/linux/falloc.h`).
const FALLOC_PUNCH_HOLE_KEEP_SIZE: u32 = 0x01 | 0x02;

/// Loop block major.
const LOOP_MAJOR: u32 = 7;
/// Devices preallocated before any `loop-control` request, Linux's
/// default `BLK_DEV_LOOP_MIN_COUNT`.
const PREALLOCATED: u32 = 8;
/// Upper bound on loop devices. Names are leaked `'static` strings
/// for the block registry, so allocation is bounded, as device
/// mapper bounds its mappings.
const MAX_LOOP_DEVICES: u32 = 256;
/// Default logical block size of a loop device.
const DEFAULT_BLOCK_SIZE: u32 = 512;
/// Loop devices that may be stacked on one another, the lowest included.
const MAX_LOOP_NESTING: usize = 8;

// ── device table ────────────────────────────────────────────────────

/// A bound backing file and the identity reported for it.
struct Backing {
    file: Arc<dyn FileOps>,
    /// `lo_file_name`, as supplied at bind/status time.
    file_name: [u8; 64],
    /// `lo_inode`: the backing file's inode number.
    inode: u64,
    /// `lo_rdevice`: the backing file's `st_rdev` (0 for a regular
    /// file, the device number for a block-device backing).
    rdevice: u64,
    /// The loop device that `file` is, or is a partition of.
    lower: Option<u32>,
}

impl Backing {
    /// Asks `file` what it is. Called with no loop lock held.
    fn new(file: Arc<dyn FileOps>, file_name: [u8; 64]) -> Self {
        Self {
            inode: file.ino(),
            rdevice: file.rdev(),
            lower: lower_loop(&*file),
            file,
            file_name,
        }
    }
}

impl core::fmt::Debug for Backing {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LoopBacking")
            .field("inode", &self.inode)
            .field("rdevice", &self.rdevice)
            .finish_non_exhaustive()
    }
}

struct LoopState {
    backing: Option<Backing>,
    /// `lo_offset`: byte offset of the device start in the file.
    offset: u64,
    /// `lo_sizelimit`: byte length cap, 0 for "to end of file".
    size_limit: u64,
    flags: u32,
    block_size: u32,
    /// Usable byte capacity, recomputed whenever the binding, the
    /// offset/limit, the block size or the backing size changes.
    capacity_bytes: u64,
}

impl LoopState {
    fn new() -> Self {
        Self {
            backing: None,
            offset: 0,
            size_limit: 0,
            flags: 0,
            block_size: DEFAULT_BLOCK_SIZE,
            capacity_bytes: 0,
        }
    }

    fn read_only(&self) -> bool {
        self.backing.is_none() || self.flags & LO_FLAGS_READ_ONLY != 0
    }

    /// Recompute `capacity_bytes` from the backing file's current
    /// size (Linux `loop_set_size`): the span from `offset` to the
    /// size limit or end of file, rounded down to a whole block.
    fn refresh_capacity(&mut self) {
        let Some(backing) = &self.backing else {
            self.capacity_bytes = 0;
            return;
        };
        let file_size = backing.file.stat().size;
        let available = file_size.saturating_sub(self.offset);
        let span = if self.size_limit == 0 {
            available
        } else {
            available.min(self.size_limit)
        };
        let block = u64::from(self.block_size.max(1));
        self.capacity_bytes = span / block * block;
    }
}

/// One loop device. The same object is the block-registry device
/// while bound and backs every `/dev/loop<N>` node lookup.
pub struct LoopDevice {
    number: u32,
    /// Registry/`/dev` name (`loop<N>`), leaked once at creation.
    name: &'static str,
    state: IrqSafeSpinLock<LoopState>,
    /// Open `/dev/loop<N>` descriptions (Linux `lo_refcnt`'s open
    /// half): gates `LOOP_CLR_FD` and drives `LO_FLAGS_AUTOCLEAR`.
    opens: AtomicU32,
}

impl core::fmt::Debug for LoopDevice {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LoopDevice")
            .field("number", &self.number)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

static DEVICES: IrqSafeSpinLock<Vec<Arc<LoopDevice>>> = IrqSafeSpinLock::new(Vec::new());
/// Linux's `loop_validate_mutex`: held from the walk over a stack of loop
/// devices until the device that the walk was for has joined it. Taken before
/// `DEVICES` and any device's state.
static STACKING: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());
static PREALLOCATED_DONE: AtomicBool = AtomicBool::new(false);

/// Create `loop0`..`loop7` on first use. Lazy rather than at boot:
/// nothing may allocate loop devices before `/dev` is first read,
/// and the table is the only state involved.
fn ensure_preallocated() {
    if PREALLOCATED_DONE.swap(true, Ordering::AcqRel) {
        return;
    }
    let mut devices = DEVICES.lock();
    for number in 0..PREALLOCATED {
        if devices.iter().any(|d| d.number == number) {
            continue;
        }
        devices.push(Arc::new(LoopDevice::new(number)));
    }
    devices.sort_by_key(|d| d.number);
}

impl LoopDevice {
    fn new(number: u32) -> Self {
        let name: &'static str = Box::leak(format!("loop{number}").into_boxed_str());
        Self {
            number,
            name,
            state: IrqSafeSpinLock::new(LoopState::new()),
            opens: AtomicU32::new(0),
        }
    }

    fn is_bound(&self) -> bool {
        self.state.lock().backing.is_some()
    }
}

fn find_device(number: u32) -> Option<Arc<LoopDevice>> {
    ensure_preallocated();
    DEVICES.lock().iter().find(|d| d.number == number).cloned()
}

/// Create device `number` if absent. `Ok(device)` when this call
/// created it, `Err(AlreadyExists)` when it was already there.
fn add_device(number: u32) -> Result<Arc<LoopDevice>, FsError> {
    if number >= MAX_LOOP_DEVICES {
        return Err(FsError::InvalidData);
    }
    ensure_preallocated();
    let mut devices = DEVICES.lock();
    if devices.iter().any(|d| d.number == number) {
        return Err(FsError::AlreadyExists);
    }
    let device = Arc::new(LoopDevice::new(number));
    devices.push(device.clone());
    devices.sort_by_key(|d| d.number);
    Ok(device)
}

/// `loop<N>` name parsing: exactly `loop` followed by a decimal
/// number with no leading zero (other than `loop0` itself), so
/// `loop01` is not an alias of `loop1`.
fn parse_loop_name(name: &str) -> Option<u32> {
    let digits = name.strip_prefix("loop")?;
    if digits.is_empty() || (digits.len() > 1 && digits.starts_with('0')) {
        return None;
    }
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// Whether `name` is that of a loop device, not of a partition on one.
pub(crate) fn is_loop_name(name: &str) -> bool {
    parse_loop_name(name).is_some()
}

/// `(major, minor)` for a registered loop name, for the block-node
/// and sysfs device-number paths. Only devices that exist answer,
/// so a name merely shaped like a loop device keeps the generic
/// block numbering.
pub fn device_number(name: &str) -> Option<(u32, u32)> {
    let number = parse_loop_name(name)?;
    find_device(number).map(|_| (LOOP_MAJOR, number))
}

/// Resolve `name` as an existing loop device node for `DevDir`.
pub fn lookup_loop_file(name: &str) -> Option<Arc<dyn FileOps>> {
    let number = parse_loop_name(name)?;
    let device = find_device(number)?;
    Some(Arc::new(LoopFile {
        device,
        counted_open: false,
    }))
}

/// Every existing loop device as `(name, FileType::Block)` for
/// `/dev` enumeration. Bound devices also appear through the block
/// registry; the enumeration dedupes by name.
pub fn enumerate_loop_devices() -> Vec<(String, FileType)> {
    ensure_preallocated();
    DEVICES
        .lock()
        .iter()
        .map(|d| (d.name.to_string(), FileType::Block))
        .collect()
}

// ── binding lifecycle ───────────────────────────────────────────────

/// The status fields a bind or `LOOP_SET_STATUS64` carries.
// NOTE: no derived `Default` — `[u8; 64]` has no `Default` impl on
// the pinned toolchain (array `Default` is capped at 32 elements),
// so do not re-add `Default` to this derive.
#[derive(Clone, Copy, Debug)]
struct LoopInfo {
    offset: u64,
    size_limit: u64,
    flags: u32,
    file_name: [u8; 64],
}

impl Default for LoopInfo {
    fn default() -> Self {
        Self {
            offset: 0,
            size_limit: 0,
            flags: 0,
            file_name: [0; 64],
        }
    }
}

fn validate_block_size(block_size: u32) -> Result<(), FsError> {
    // Linux `loop_set_block_size`: a power of two between 512 and
    // the page size.
    if !(512..=4096).contains(&block_size) || !block_size.is_power_of_two() {
        return Err(FsError::InvalidData);
    }
    Ok(())
}

/// Check the type of a candidate backing file: a regular file or a
/// block device.
fn validate_backing(file: &dyn FileOps) -> Result<(), FsError> {
    match file.stat().mode.file_type {
        FileType::File | FileType::Block => Ok(()),
        FileType::Dir => Err(FsError::IsADirectory),
        _ => Err(FsError::InvalidData),
    }
}

/// The loop device whose node, or partition's node, `file` is.
fn lower_loop(file: &dyn FileOps) -> Option<u32> {
    if file.stat().mode.file_type != FileType::Block {
        return None;
    }
    let rdev = file.rdev();
    (0..MAX_LOOP_DEVICES)
        .find(|&number| crate::devfs::linux_makedev(LOOP_MAJOR, number) == rdev)
        .or_else(|| {
            narf_block::block_devices()
                .into_iter()
                .filter(|entry| entry.parent.is_some_and(is_loop_name))
                .find(|entry| {
                    let (major, minor) = crate::devfs_block::device_number(entry.name, entry.minor);
                    crate::devfs::linux_makedev(major, minor) == rdev
                })
                .and_then(|entry| entry.parent)
                .and_then(parse_loop_name)
        })
}

/// The loop device right below `number`, which is bound to something.
fn below(number: u32) -> Result<Option<u32>, FsError> {
    let device = find_device(number).ok_or(FsError::InvalidData)?;
    let state = device.state.lock();
    match &state.backing {
        Some(backing) => Ok(backing.lower),
        None => Err(FsError::InvalidData),
    }
}

/// How many loop devices are stacked on `number`.
fn stacked_on(number: u32) -> usize {
    let uppers: Vec<u32> = DEVICES.lock().iter().map(|d| d.number).collect();
    let height = |upper: u32| {
        let mut at = upper;
        for steps in 0..MAX_LOOP_NESTING {
            if at == number {
                return steps;
            }
            match below(at) {
                Ok(Some(next)) => at = next,
                _ => break,
            }
        }
        0
    };
    uppers.into_iter().map(height).max().unwrap_or(0)
}

/// The walk of `loop_validate_file`: `device` may stand on the loop device
/// `lower` only if that is bound and does not itself stand on `device`, or
/// their I/O would go round without end. The caller holds [`STACKING`].
fn validate_stack(device: &LoopDevice, lower: Option<u32>) -> Result<(), FsError> {
    if lower.is_none() {
        return Ok(());
    }
    let mut depth = 1 + stacked_on(device.number);
    let mut next = lower;
    while let Some(number) = next {
        if number == device.number {
            return Err(FsError::BadFd);
        }
        depth += 1;
        next = below(number)?;
    }
    if depth > MAX_LOOP_NESTING {
        return Err(FsError::InvalidData);
    }
    Ok(())
}

/// Publish a freshly bound device in the block registry (so mount
/// and the partition scanner resolve it by name) and run the
/// partscan when requested. Called with no loop lock held: the
/// scan reads the device, which takes the state lock per request.
fn publish(device: &Arc<LoopDevice>) {
    narf_block::register_block_device(device.name, device.clone() as Arc<dyn BlockDeviceSync>);
    let partscan = device.state.lock().flags & LO_FLAGS_PARTSCAN != 0;
    if partscan {
        scan_partitions(device);
    }
    crate::sysfs::refresh_block_devices();
}

/// (Re)run the GPT/MBR partition scan, replacing the partitions the device
/// has, unless one is in use (`loop_reread_partitions`). A scan failure (no
/// valid partition table) registers nothing, as on Linux.
fn scan_partitions(device: &Arc<LoopDevice>) {
    let nodes = crate::sysfs::partition_nodes(device.name);
    let Some(disk) = narf_block::block_devices()
        .into_iter()
        .find(|entry| entry.name == device.name)
    else {
        return;
    };
    match narf_block::partition::rescan(&disk) {
        Ok((change, _)) => crate::sysfs::partitions_changed(device.name, &nodes, &change),
        Err(error) => {
            let _ = writeln!(
                narf_console::Writer,
                "{}: partition scan failed: {error:?}",
                device.name
            );
        }
    }
}

/// Withdraw a device from the block registry, partitions first.
fn unpublish(device: &LoopDevice) {
    let nodes = crate::sysfs::partition_nodes(device.name);
    let change = narf_block::partition::drop_partitions(device.name);
    crate::sysfs::partitions_changed(device.name, &nodes, &change);
    drop(change);
    narf_block::unregister_block_device(device.name);
    crate::sysfs::refresh_block_devices();
}

/// Bind `file` to `device` (`LOOP_SET_FD` / `LOOP_CONFIGURE`). Without
/// `writable` the device is read-only whatever `info` asks for.
fn bind(
    device: &Arc<LoopDevice>,
    file: Arc<dyn FileOps>,
    writable: bool,
    info: LoopInfo,
    block_size: Option<u32>,
) -> Result<(), FsError> {
    if device.is_bound() {
        return Err(FsError::Busy);
    }
    validate_backing(&*file)?;
    if let Some(block_size) = block_size {
        validate_block_size(block_size)?;
    }
    let backing = Backing::new(file, info.file_name);
    {
        let _stacking = STACKING.lock();
        validate_stack(device, backing.lower)?;
        let mut state = device.state.lock();
        if state.backing.is_some() {
            return Err(FsError::Busy);
        }
        state.backing = Some(backing);
        state.offset = info.offset;
        state.size_limit = info.size_limit;
        state.flags = info.flags;
        if !writable {
            state.flags |= LO_FLAGS_READ_ONLY;
        }
        if let Some(block_size) = block_size {
            state.block_size = block_size;
        }
        state.refresh_capacity();
    }
    publish(device);
    Ok(())
}

/// Unbind `device` (`LOOP_CLR_FD`, autoclear, device removal).
/// The caller has already checked the open count where Linux
/// requires it.
fn clear(device: &Arc<LoopDevice>) -> Result<(), FsError> {
    let backing = {
        let mut state = device.state.lock();
        let backing = state.backing.take().ok_or(FsError::NoDeviceAddress)?;
        state.offset = 0;
        state.size_limit = 0;
        state.flags = 0;
        state.capacity_bytes = 0;
        backing
    };
    unpublish(device);
    // Flush the backing file before dropping it, as Linux's
    // `loop_clr_fd` syncs the backing file on the way out. A flush
    // failure does not resurrect the binding.
    let _ = crate::wait_sync(backing.file.fsync(false));
    Ok(())
}

/// `LOOP_CHANGE_FD`: swap the backing file of a bound device for
/// another of at least the same usable size (Linux requires the
/// new file to cover the old capacity). Only a read-only device
/// takes another file.
fn change_backing(device: &Arc<LoopDevice>, file: Arc<dyn FileOps>) -> Result<(), FsError> {
    {
        let state = device.state.lock();
        if state.backing.is_none() {
            return Err(FsError::NoDeviceAddress);
        }
        if !state.read_only() {
            return Err(FsError::InvalidData);
        }
    }
    validate_backing(&*file)?;
    let backing = Backing::new(file, [0; 64]);
    let old = {
        let _stacking = STACKING.lock();
        validate_stack(device, backing.lower)?;
        let mut state = device.state.lock();
        if state.backing.is_none() {
            return Err(FsError::NoDeviceAddress);
        }
        // It may have been unbound and bound again since.
        if !state.read_only() {
            return Err(FsError::InvalidData);
        }
        let needed = state.offset.saturating_add(state.capacity_bytes);
        if backing.file.stat().size < needed {
            return Err(FsError::InvalidData);
        }
        let old = state.backing.replace(backing);
        state.refresh_capacity();
        old
    };
    if let Some(old) = old {
        let _ = crate::wait_sync(old.file.fsync(false));
    }
    Ok(())
}

// ── block device face ───────────────────────────────────────────────

impl LoopDevice {
    /// Snapshot the backing file and geometry for one transfer, so
    /// no state lock is held across the backing I/O wait.
    fn transfer_target(
        &self,
        lba: u64,
        count: u16,
        write: bool,
    ) -> Result<(Arc<dyn FileOps>, u64, usize), BlockIoError> {
        let state = self.state.lock();
        let backing = state.backing.as_ref().ok_or(BlockIoError::DeviceRemoved)?;
        if write && state.read_only() {
            return Err(BlockIoError::ReadOnly);
        }
        let block = u64::from(state.block_size);
        let start = lba.checked_mul(block).ok_or(BlockIoError::OutOfRange)?;
        let len = u64::from(count) * block;
        if start
            .checked_add(len)
            .is_none_or(|end| end > state.capacity_bytes)
        {
            return Err(BlockIoError::OutOfRange);
        }
        Ok((backing.file.clone(), state.offset + start, len as usize))
    }
}

impl BlockDeviceSync for LoopDevice {
    fn lba_size(&self) -> u32 {
        self.state.lock().block_size
    }

    fn capacity(&self) -> u64 {
        let state = self.state.lock();
        state.capacity_bytes / u64::from(state.block_size.max(1))
    }

    fn is_read_only(&self) -> bool {
        self.state.lock().read_only()
    }

    fn read(&self, lba: u64, count: u16, out: &mut [u8]) -> Result<(), BlockIoError> {
        let (file, offset, len) = self.transfer_target(lba, count, false)?;
        let out = out.get_mut(..len).ok_or(BlockIoError::BufferTooSmall)?;
        let mut done = 0;
        while done < len {
            match crate::wait_sync(file.read(offset + done as u64, &mut out[done..])) {
                Ok(0) => {
                    // The backing file shrank after binding: the
                    // span past its end reads as zeroes, as a
                    // sparse region of the file would.
                    out[done..].fill(0);
                    break;
                }
                Ok(n) => done += n.min(len - done),
                Err(_) => return Err(BlockIoError::DriverError),
            }
        }
        Ok(())
    }

    fn write(&self, lba: u64, count: u16, data: &[u8]) -> Result<(), BlockIoError> {
        let (file, offset, len) = self.transfer_target(lba, count, true)?;
        let data = data.get(..len).ok_or(BlockIoError::BufferTooSmall)?;
        let mut done = 0;
        while done < len {
            match crate::wait_sync(file.write(offset + done as u64, &data[done..])) {
                Ok(0) => return Err(BlockIoError::DriverError),
                Ok(n) => done += n.min(len - done),
                Err(_) => return Err(BlockIoError::DriverError),
            }
        }
        Ok(())
    }

    fn flush(&self) -> Result<(), BlockIoError> {
        let file = {
            let state = self.state.lock();
            state.backing.as_ref().map(|b| b.file.clone())
        };
        match file {
            Some(file) => {
                crate::wait_sync(file.fsync(false)).map_err(|_| BlockIoError::DriverError)
            }
            None => Ok(()),
        }
    }

    fn has_real_flush(&self) -> bool {
        self.is_bound()
    }

    fn capabilities(&self) -> narf_block::registry::BlockCaps {
        // Writes land in the backing file's cache; `flush` above
        // drains it with a real fsync, so the volatile-cache
        // advertisement is honest. FUA is the trait default
        // (write + flush).
        narf_block::registry::BlockCaps {
            volatile_cache: self.is_bound(),
            fua: false,
        }
    }

    fn supports_trim(&self) -> bool {
        let state = self.state.lock();
        state.backing.is_some() && !state.read_only()
    }

    fn trim(&self, lba: u64, count: u64) -> Result<(), BlockIoError> {
        let (file, offset, len) = {
            let state = self.state.lock();
            let backing = state.backing.as_ref().ok_or(BlockIoError::DeviceRemoved)?;
            if state.read_only() {
                return Err(BlockIoError::ReadOnly);
            }
            let block = u64::from(state.block_size);
            let start = lba.checked_mul(block).ok_or(BlockIoError::OutOfRange)?;
            let len = count.checked_mul(block).ok_or(BlockIoError::OutOfRange)?;
            if start
                .checked_add(len)
                .is_none_or(|end| end > state.capacity_bytes)
            {
                return Err(BlockIoError::OutOfRange);
            }
            (backing.file.clone(), state.offset + start, len)
        };
        crate::wait_sync(file.fallocate(FALLOC_PUNCH_HOLE_KEEP_SIZE, offset, len))
            .map_err(|_| BlockIoError::DriverError)
    }
}

// ── loop_info64 codec ───────────────────────────────────────────────
//
// `struct loop_info64` (include/uapi/linux/loop.h), native layout
// (little-endian on every architecture NARF targets):
//   0   __u64 lo_device         40  __u32 lo_number
//   8   __u64 lo_inode          44  __u32 lo_encrypt_type
//   16  __u64 lo_rdevice        48  __u32 lo_encrypt_key_size
//   24  __u64 lo_offset         52  __u32 lo_flags
//   32  __u64 lo_sizelimit      56  __u8  lo_file_name[64]
//                               120 __u8  lo_crypt_name[64]
//                               184 __u8  lo_encrypt_key[32]
//                               216 __u64 lo_init[2]   (size 232)

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}

fn u64_at(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}

fn put32(b: &mut [u8], i: usize, v: u32) {
    b[i..i + 4].copy_from_slice(&v.to_le_bytes());
}

fn put64(b: &mut [u8], i: usize, v: u64) {
    b[i..i + 8].copy_from_slice(&v.to_le_bytes());
}

/// Decode the caller-writable fields of a `loop_info64`. Encryption
/// requests and unknown flag bits are refused, never ignored.
fn decode_info(b: &[u8]) -> Result<LoopInfo, FsError> {
    debug_assert_eq!(b.len(), LOOP_INFO64_SIZE);
    let encrypt_type = u32_at(b, 44);
    let encrypt_key_size = u32_at(b, 48);
    let flags = u32_at(b, 52);
    if encrypt_type != 0 || encrypt_key_size != 0 || b[120..232].iter().any(|&byte| byte != 0) {
        // lo_crypt_name / lo_encrypt_key / lo_init must be zero:
        // there is no loop crypto transform to apply them with.
        return Err(FsError::InvalidData);
    }
    if flags & !LO_FLAGS_KNOWN != 0 {
        return Err(FsError::InvalidData);
    }
    let mut file_name = [0u8; 64];
    file_name.copy_from_slice(&b[56..120]);
    Ok(LoopInfo {
        offset: u64_at(b, 24),
        size_limit: u64_at(b, 32),
        flags,
        file_name,
    })
}

/// Encode the full status of a bound device (`LOOP_GET_STATUS64`).
fn encode_info(device: &LoopDevice) -> Result<[u8; LOOP_INFO64_SIZE], FsError> {
    let state = device.state.lock();
    let backing = state.backing.as_ref().ok_or(FsError::NoDeviceAddress)?;
    let mut b = [0u8; LOOP_INFO64_SIZE];
    // lo_device (0): the backing file's st_dev, which FileOps does
    // not expose; 0 rather than a fabricated device number.
    put64(&mut b, 8, backing.inode);
    put64(&mut b, 16, backing.rdevice);
    put64(&mut b, 24, state.offset);
    put64(&mut b, 32, state.size_limit);
    put32(&mut b, 40, device.number);
    put32(&mut b, 52, state.flags);
    b[56..120].copy_from_slice(&backing.file_name);
    Ok(b)
}

/// `LOOP_SET_STATUS64` on a bound device: offset, size limit and the
/// reported file name may change, autoclear may be set or cleared and
/// partscan set. Any other flag stays as it is. The capacity is
/// recomputed and a newly requested partscan runs.
fn set_status(device: &Arc<LoopDevice>, info: LoopInfo) -> Result<(), FsError> {
    let rescan = {
        let mut state = device.state.lock();
        let Some(backing) = state.backing.as_mut() else {
            return Err(FsError::NoDeviceAddress);
        };
        backing.file_name = info.file_name;
        let was_partscan = state.flags & LO_FLAGS_PARTSCAN != 0;
        state.offset = info.offset;
        state.size_limit = info.size_limit;
        state.flags = (info.flags & SET_STATUS_SETTABLE)
            | (state.flags & !(SET_STATUS_SETTABLE & SET_STATUS_CLEARABLE));
        state.refresh_capacity();
        info.flags & LO_FLAGS_PARTSCAN != 0 && !was_partscan
    };
    if rescan {
        scan_partitions(device);
        crate::sysfs::refresh_block_devices();
    }
    Ok(())
}

/// The backing file at `fd`, and whether the device may write to it: both
/// the file and the device's own node have to be open for writing.
fn backing_from_fd(
    context: &dyn IoctlContext,
    fd: u64,
) -> Result<(Arc<dyn FileOps>, bool), FsError> {
    let fd = i32::try_from(fd).map_err(|_| FsError::BadFd)?;
    let (file, writable) = context.file_opened(fd)?;
    Ok((file, writable && context.writable()))
}

/// The `LOOP_*` ioctl table of one loop device. `arg` is the raw
/// user argument: a descriptor number for the `*_FD` commands, a
/// value for `LOOP_SET_DIRECT_IO` / `LOOP_SET_BLOCK_SIZE`, and a
/// user pointer for the status/configure commands.
fn loop_ioctl(
    device: &Arc<LoopDevice>,
    cmd: u32,
    arg: u64,
    context: &dyn IoctlContext,
) -> Result<u64, FsError> {
    // `lo_ioctl`.
    if matches!(
        cmd,
        LOOP_SET_STATUS64 | LOOP_SET_CAPACITY | LOOP_SET_DIRECT_IO | LOOP_SET_BLOCK_SIZE
    ) && !context.writable()
        && !context.capable(CAP_SYS_ADMIN)
    {
        return Err(FsError::OperationNotPermitted);
    }
    match cmd {
        LOOP_SET_FD => {
            let (file, writable) = backing_from_fd(context, arg)?;
            bind(device, file, writable, LoopInfo::default(), None)?;
            Ok(0)
        }
        LOOP_CONFIGURE => {
            let mut raw = [0u8; LOOP_CONFIG_SIZE];
            context.read(arg, &mut raw)?;
            if raw[LOOP_CONFIG_RESERVED..].iter().any(|&byte| byte != 0) {
                return Err(FsError::InvalidData);
            }
            let fd = u32_at(&raw, 0);
            let block_size = u32_at(&raw, 4);
            let info = decode_info(&raw[LOOP_CONFIG_INFO..LOOP_CONFIG_RESERVED])?;
            let (file, writable) = backing_from_fd(context, u64::from(fd))?;
            let block_size = (block_size != 0).then_some(block_size);
            bind(device, file, writable, info, block_size)?;
            Ok(0)
        }
        LOOP_CLR_FD => {
            // Linux refuses while another open description holds
            // the device; the caller's own open is the one allowed
            // reference.
            if device.opens.load(Ordering::Acquire) > 1 {
                return Err(FsError::Busy);
            }
            clear(device)?;
            Ok(0)
        }
        LOOP_CHANGE_FD => {
            let (file, _) = backing_from_fd(context, arg)?;
            change_backing(device, file)?;
            Ok(0)
        }
        LOOP_GET_STATUS64 => {
            let info = encode_info(device)?;
            context.write(arg, &info)?;
            Ok(0)
        }
        LOOP_SET_STATUS64 => {
            let mut raw = [0u8; LOOP_INFO64_SIZE];
            context.read(arg, &mut raw)?;
            set_status(device, decode_info(&raw)?)?;
            Ok(0)
        }
        LOOP_SET_CAPACITY => {
            let mut state = device.state.lock();
            if state.backing.is_none() {
                return Err(FsError::NoDeviceAddress);
            }
            state.refresh_capacity();
            Ok(0)
        }
        LOOP_SET_DIRECT_IO => {
            // I/O always goes straight to the backing file; there
            // is no loop page cache to bypass. The flag is stored
            // and reported, as Linux reports it.
            let mut state = device.state.lock();
            if state.backing.is_none() {
                return Err(FsError::NoDeviceAddress);
            }
            if arg != 0 {
                state.flags |= LO_FLAGS_DIRECT_IO;
            } else {
                state.flags &= !LO_FLAGS_DIRECT_IO;
            }
            Ok(0)
        }
        LOOP_SET_BLOCK_SIZE => {
            let block_size = u32::try_from(arg).map_err(|_| FsError::InvalidData)?;
            validate_block_size(block_size)?;
            let mut state = device.state.lock();
            if state.backing.is_none() {
                return Err(FsError::NoDeviceAddress);
            }
            state.block_size = block_size;
            state.refresh_capacity();
            Ok(0)
        }
        _ => Err(FsError::Unsupported),
    }
}

/// The `LOOP_CTL_*` table of `/dev/loop-control`. The argument is
/// a device number by value (`-1` on `LOOP_CTL_ADD` allocates the
/// first free number, as Linux allows); the return value is the
/// device number.
fn control_ioctl(cmd: u32, arg: u64) -> Result<u64, FsError> {
    match cmd {
        LOOP_CTL_GET_FREE => {
            ensure_preallocated();
            // Lowest unbound existing device first.
            let existing: Vec<Arc<LoopDevice>> = DEVICES.lock().clone();
            if let Some(device) = existing.iter().find(|d| !d.is_bound()) {
                return Ok(u64::from(device.number));
            }
            // Otherwise create the lowest missing number.
            for number in 0..MAX_LOOP_DEVICES {
                match add_device(number) {
                    Ok(device) => return Ok(u64::from(device.number)),
                    Err(FsError::AlreadyExists) => continue,
                    Err(e) => return Err(e),
                }
            }
            Err(FsError::NoSpace)
        }
        LOOP_CTL_ADD => {
            if arg == u64::MAX {
                // -1: allocate any free number.
                return control_ioctl(LOOP_CTL_GET_FREE, 0);
            }
            let number = u32::try_from(arg).map_err(|_| FsError::InvalidData)?;
            add_device(number)?;
            Ok(u64::from(number))
        }
        LOOP_CTL_REMOVE => {
            let number = u32::try_from(arg).map_err(|_| FsError::InvalidData)?;
            ensure_preallocated();
            let device = {
                let mut devices = DEVICES.lock();
                let Some(pos) = devices.iter().position(|d| d.number == number) else {
                    return Err(FsError::NotFound);
                };
                if devices[pos].is_bound() || devices[pos].opens.load(Ordering::Acquire) > 0 {
                    return Err(FsError::Busy);
                }
                devices.remove(pos)
            };
            drop(device);
            Ok(0)
        }
        _ => Err(FsError::Unsupported),
    }
}

// ── /dev nodes ──────────────────────────────────────────────────────

/// A `/dev/loop<N>` node. Read/write/stat/ownership delegate to a
/// `BlockFile` over the registry-guarded device while bound (the
/// same node shape every other block device gets, including the
/// persisted chown/chmod overlay), and to a zero-capacity
/// `BlockFile` over the device itself while unbound.
pub struct LoopFile {
    device: Arc<LoopDevice>,
    /// This instance came from `open_instance_checked` and counts
    /// toward the device's open count until dropped.
    counted_open: bool,
}

impl core::fmt::Debug for LoopFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LoopFile")
            .field("device", &self.device)
            .finish_non_exhaustive()
    }
}

impl Drop for LoopFile {
    fn drop(&mut self) {
        if !self.counted_open {
            return;
        }
        let remaining = self.device.opens.fetch_sub(1, Ordering::AcqRel) - 1;
        // LO_FLAGS_AUTOCLEAR: the last close unbinds the device
        // (Linux `lo_release`).
        let autoclear = {
            let state = self.device.state.lock();
            state.backing.is_some() && state.flags & LO_FLAGS_AUTOCLEAR != 0
        };
        if remaining == 0 && autoclear {
            let _ = clear(&self.device);
        }
    }
}

impl LoopFile {
    fn block_file(&self) -> crate::devfs_block::BlockFile {
        // Prefer the registry entry so the disk-policy guard and
        // queue knobs apply exactly as for a mount of this device.
        let dev: Arc<dyn BlockDeviceSync> = narf_block::find_block_device(self.device.name)
            .unwrap_or_else(|| self.device.clone() as Arc<dyn BlockDeviceSync>);
        let mut file = crate::devfs_block::BlockFile::from_dev(dev);
        file.rdev = crate::devfs::linux_makedev(LOOP_MAJOR, self.device.number);
        file.name = Some(self.device.name.to_string());
        file
    }
}

impl FileOps for LoopFile {
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            let file = self.block_file();
            file.read(offset, buf).await
        })
    }

    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            let file = self.block_file();
            file.write(offset, buf).await
        })
    }

    fn stat(&self) -> Stat {
        self.block_file().stat()
    }

    fn owners(&self) -> (u32, u32) {
        self.block_file().owners()
    }

    fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let file = self.block_file();
            file.set_owners(uid, gid).await
        })
    }

    fn set_perms<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let file = self.block_file();
            file.set_perms(perms).await
        })
    }

    fn rdev(&self) -> u64 {
        crate::devfs::linux_makedev(LOOP_MAJOR, self.device.number)
    }

    fn ino(&self) -> u64 {
        0xd002_0000_0000_0000 | self.rdev().wrapping_add(1)
    }

    fn poll_readiness(&self) -> u32 {
        crate::POLL_IN | crate::POLL_OUT
    }

    fn can_poll(&self) -> bool {
        true
    }

    fn open_instance_checked(&self, _write: bool) -> Result<Option<Arc<dyn FileOps>>, FsError> {
        self.device.opens.fetch_add(1, Ordering::AcqRel);
        Ok(Some(Arc::new(LoopFile {
            device: self.device.clone(),
            counted_open: true,
        })))
    }

    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        if (0x4c00..=0x4c0a).contains(&cmd) {
            let result = loop_ioctl(&self.device, cmd, arg, context);
            return Box::pin(async move { result });
        }
        // `GD_SUPPRESS_PART_SCAN` until `LO_FLAGS_PARTSCAN` is given, for
        // who may ask at all. `BLKPG` works either way.
        if cmd == crate::devfs_block::BLKRRPART
            && self.device.state.lock().flags & LO_FLAGS_PARTSCAN == 0
            && crate::caller_capable(CAP_SYS_ADMIN)
        {
            return Box::pin(async { Err(FsError::InvalidData) });
        }
        // The generic BLK* ioctls, via the block node.
        Box::pin(async move {
            let file = self.block_file();
            file.ioctl_user(cmd, arg, context).await
        })
    }
}

/// `/dev/loop-control` (misc 10:237): allocation and removal of
/// loop devices.
#[derive(Debug)]
pub struct DevLoopControl;

impl FileOps for DevLoopControl {
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::InvalidData) })
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::InvalidData) })
    }

    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Special,
                // udev's default for loop-control: root:disk 0660.
                perms: 0o660,
            },
            mtime_cycles: 0,
        }
    }

    fn owners(&self) -> (u32, u32) {
        (0, 6)
    }

    fn rdev(&self) -> u64 {
        crate::devfs::linux_makedev(10, 237)
    }

    fn ino(&self) -> u64 {
        0xd001_0000_0000_0000 | self.rdev().wrapping_add(1)
    }

    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        _context: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        let result = control_ioctl(cmd, arg);
        Box::pin(async move { result })
    }
}

#[cfg(feature = "kernel-test")]
#[path = "devfs_loop_tests.rs"]
mod tests;
