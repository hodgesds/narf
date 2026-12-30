// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Unified block-device registry.
//!
//! Adapter trait that lets the kernel address NVMe / virtio-blk-pci /
//! AHCI uniformly. The existing `BlockDevice` trait (in `lib.rs`)
//! returns `impl Future` per method, which makes it impossible to
//! type-erase behind a `dyn`-pointer for cross-driver dispatch.
//! `BlockDeviceSync` is the synchronous alternative — drivers
//! provide blocking read/write ops that the registry consumes.
//!
//! Per-driver adapters live in each driver crate; they wrap the
//! controller's existing read/write helpers.
//!
//! Identification:
//!   - `name` is a `'static str` set at registration time, Linux-style
//!     (`"nvme0n1"`, `"vblk0"`, `"sata0"`; partitions append `p<N>`).
//!   - **A name is not an identity.** Names follow enumeration order
//!     (NVMe controllers are numbered in probe order, which is PCI order),
//!     so a disk that moves slot, or a controller that fails to probe,
//!     shifts every later name. Code that must find a specific disk matches
//!     on what the disk carries: a filesystem UUID or GPT PARTUUID
//!     ([`PartitionMetadata`], [`find_by_fs_uuid`], [`find_by_partuuid`])
//!     or the hardware identity ([`DiskIdentity`]: controller PCI address,
//!     model/serial, namespace EUI64/NGUID/UUID).

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;
use narf_lib::tcb_arena::TcbVec;
use narf_lib::tcb_map::TcbChunks;

use narf_lib::shared_alloc::{shared_clone, SharedAllocScope};
use narf_lib::sync::{shared_arc, IrqSafeSpinLock};

use crate::disk_policy::DevId;
use crate::partition::PartitionError;

/// GPT type GUID assigned by the UEFI specification to an EFI System
/// Partition (ESP).  Kept in canonical on-disk GUID display order, matching
/// [`crate::partition::format_guid`].
pub const GPT_EFI_SYSTEM_PARTITION_TYPE_GUID: &str = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B";

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BlockIoError {
    /// Caller asked for a range outside the device's capacity.
    OutOfRange,
    /// Buffer too small for the requested transfer.
    BufferTooSmall,
    /// Underlying driver error (transport-specific status code).
    DriverError,
    /// Device was removed / not bound.
    DeviceRemoved,
    /// Write refused: the device is read-only under the active
    /// [`crate::disk_policy`] (`narf.disks=boot-only|root-ro|root-rw`).
    ReadOnly,
}

/// Write-cache capabilities of a block device.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockCaps {
    /// Completed writes may sit in a volatile cache until
    /// [`BlockDeviceSync::flush`]; `false` = write-through (flush is a no-op).
    pub volatile_cache: bool,
    /// [`BlockDeviceSync::write_fua`] is native (one command); `false` =
    /// emulated as write + flush.
    pub fua: bool,
}

/// The wait [`BlockDeviceSync::held_back`] returns.
pub type HeldBack = core::pin::Pin<alloc::boxed::Box<dyn Future<Output = ()> + Send + 'static>>;

/// Synchronous block-device interface usable behind `dyn`.
pub trait BlockDeviceSync: Send + Sync {
    /// Data address of the Arc backing this partition window, held live by
    /// the window. Used only to aggregate statistics across registrations.
    /// Other devices (including guards and separately addressable LUNs)
    /// have no raw partition backing to account.
    fn partition_backing_id(&self) -> Option<usize> {
        None
    }
    /// Whether submissions through this live handle already charge process
    /// I/O. Adapters forward the answer from their backing handle. This is
    /// an immutable property of the I/O path, queried during registration.
    fn accounts_process_io(&self) -> bool {
        false
    }
    /// LBA size in bytes: a power of two from 512 to
    /// [`crate::MAX_BLOCK_SIZE`].
    fn lba_size(&self) -> u32;
    /// Total capacity in LBAs.
    fn capacity(&self) -> u64;
    /// Read `n_blocks` LBAs starting at `lba` into `out`.
    fn read(&self, lba: u64, n_blocks: u16, out: &mut [u8]) -> Result<(), BlockIoError>;
    /// Write `n_blocks` LBAs starting at `lba` from `data`.
    fn write(&self, lba: u64, n_blocks: u16, data: &[u8]) -> Result<(), BlockIoError>;
    /// True when every [`Self::write`] would currently be refused (e.g. the
    /// device is read-only under [`crate::disk_policy`]). Filesystems consult
    /// it at mount time so a read-only device is mounted without any of the
    /// metadata repairs a writable mount performs. Wrappers must forward it.
    fn is_read_only(&self) -> bool {
        false
    }
    /// Have the device open until what this returns is dropped
    /// (`bdev_open_by_dev`, `bdev_release`). `None` for one that does not count
    /// who has it open. Whoever uses the device for longer than a call holds
    /// this, as [`SyncBlock`] does for a filesystem. Wrappers must forward it.
    fn open(&self) -> Option<Opener> {
        None
    }
    /// Make every write that has completed so far durable: drain the
    /// device's volatile write cache (Linux `REQ_PREFLUSH` /
    /// `blkdev_issue_flush`; NVMe Flush, ATA FLUSH CACHE). Returns only once
    /// the device has reported the flush complete. The default is for
    /// write-through devices, where a completed write is already durable.
    /// Wrappers must forward it.
    ///
    /// #841 invariant: [`Self::flush`] must never silently report
    /// success while a volatile cache is undrained. A device that
    /// reports [`Self::capabilities`] with `volatile_cache == true`
    /// MUST override this with a real drain (and override
    /// [`Self::has_real_flush`] to `true`); a device whose flush is
    /// this default no-op must report `volatile_cache == false`.
    fn flush(&self) -> Result<(), BlockIoError> {
        Ok(())
    }
    /// Whether [`Self::flush`] issues a real cache drain, as opposed
    /// to the trait-default no-op. The default is `false`: a device
    /// overrides this to `true` exactly when its `flush` override
    /// drains the device's volatile write cache (or errors when it
    /// cannot). [`SyncBlock::supports`] computes the `Flush` /
    /// `Fua` advertisement from this together with
    /// [`Self::capabilities`], so a future driver that adds a
    /// volatile cache but forgets the override fails closed — the
    /// feature is not advertised — instead of silently claiming a
    /// durability it never provides (#841). Wrappers must forward
    /// it, as they do `flush` and `capabilities`.
    fn has_real_flush(&self) -> bool {
        false
    }
    /// Write-cache capabilities (Linux `blk_queue_write_cache(q, wc, fua)`).
    /// The default describes a write-through device without native FUA.
    /// Wrappers must forward it.
    fn capabilities(&self) -> BlockCaps {
        BlockCaps::default()
    }
    /// Write with Force Unit Access (Linux `REQ_FUA`): the data is durable
    /// when this returns, whatever the device's write cache does. It does
    /// NOT order earlier writes — issue [`Self::flush`] first for that
    /// (btrfs `write_all_supers`: flush, then the superblock FUA). The
    /// default emulates FUA with a write followed by a flush, as the block
    /// layer does for devices without native FUA.
    fn write_fua(&self, lba: u64, n_blocks: u16, data: &[u8]) -> Result<(), BlockIoError> {
        self.write(lba, n_blocks, data)?;
        self.flush()
    }
    /// The device's asynchronous submission queue set, when its driver has
    /// one (Linux: the device's `request_queue`). [`SyncBlock::submit`]
    /// dispatches through it and returns a pending future, so requests from
    /// many tasks are in flight at the device at once; without it every
    /// request is performed synchronously inside `submit`, one at a time.
    /// Wrappers must forward it, windowed ([`crate::OffsetQueue`]) or
    /// gated as they window or gate the sync calls, so the async path keeps
    /// every layer's contract. The default is no queue.
    fn queue(&self) -> Option<Arc<dyn crate::BlockQueue>> {
        None
    }
    /// While the device holds new requests back (a suspended device-mapper
    /// device, one mapped onto it, or a disk with a command of `SG_IO`): the wait until it may take them
    /// again. `None` when a request would start now.
    ///
    /// The synchronous calls above sit such a time out themselves, with the
    /// caller's task parked where it can be. [`SyncBlock`] waits here first,
    /// so that an async submitter sleeps in its own future and its CPU runs
    /// other tasks, the one that will let requests in again among them.
    /// Wrappers must forward it.
    fn held_back(&self) -> Option<HeldBack> {
        None
    }
    /// Whether what holds requests back is an administrator's doing, a
    /// suspended device-mapper device, which may last: `sync(2)` leaves such
    /// a device out. Wrappers must forward it.
    fn is_suspended(&self) -> bool {
        false
    }
    /// Whether [`Self::trim`] really deallocates on the device
    /// (NVMe Dataset Management / ATA DATA SET MANAGEMENT with the
    /// TRIM bit / SCSI UNMAP). The default is `false`: a device must
    /// opt in only when its `trim` override issues the hardware
    /// command. The [`SyncBlock`] adapter advertises
    /// `BlockFeature::Discard` exactly when this returns `true` —
    /// claiming Discard for a device whose trim is a no-op lies to
    /// filesystems about deallocation (#841). Wrappers must forward
    /// it together with [`Self::trim`].
    fn supports_trim(&self) -> bool {
        false
    }
    /// Deallocate `n_blocks` blocks starting at `lba` on the device
    /// (Linux `REQ_OP_DISCARD`). Reads of a trimmed range afterwards
    /// are device-defined (zeroes only when the device advertises
    /// deterministic read-zero-after-trim). The default errors with
    /// `DriverError`: an unimplemented trim must surface as a
    /// failure, never as silent success (#841). Only called by the
    /// adapter when [`Self::supports_trim`] is `true`; direct
    /// callers must check it too.
    fn trim(&self, lba: u64, n_blocks: u64) -> Result<(), BlockIoError> {
        let _ = (lba, n_blocks);
        Err(BlockIoError::DriverError)
    }
    /// The swap code no longer needs what it wrote to these blocks (Linux
    /// `swap_slot_free_notify`). A device that pays for what it holds, as
    /// zram does, drops it now. Called with interrupts off and under memory
    /// pressure: do not sleep, allocate or start I/O. Guards must forward it.
    fn swap_blocks_freed(&self, lba: u64, n_blocks: u64) {
        let _ = (lba, n_blocks);
    }
    /// The device keeps its data in RAM only, so a write to it cannot change
    /// what is on a disk: the write policy ([`crate::disk_policy`]) lets it
    /// pass. Not to be claimed by a device that is backed by another one.
    /// Guards must forward it.
    fn is_ram_backed(&self) -> bool {
        false
    }
    /// The medium's topology (Linux `queue_limits` fields that userspace
    /// reads from `/sys/block/<disk>/queue/`): physical block size,
    /// minimum / optimal I/O, alignment, rotation, discard and write-zeroes
    /// reach. The default reports nothing beyond the logical block size —
    /// what Linux's `blk_validate_limits` derives for a driver that sets no
    /// limits. Drivers fill in what their identify data says. Wrappers must
    /// forward it: a window adds its start
    /// ([`crate::topology::BlockTopology::windowed`]), a stacked device
    /// takes the stacked view ([`crate::topology::BlockTopology::stacked`]).
    fn topology(&self) -> crate::topology::BlockTopology {
        crate::topology::BlockTopology::default()
    }
    /// The device's inline encryption profile (Linux `q->crypto_profile`),
    /// shown in `queue/crypto/` and used by the `BLKCRYPTO*` ioctls and
    /// [`SyncBlock`]'s inline submissions. The default is none. Wrappers
    /// must forward it with [`Self::inline_crypt_io`].
    fn crypto_profile(&self) -> Option<Arc<crate::blk_crypto::CryptoProfile>> {
        None
    }
    /// Read (`write == false`) or write `n_blocks` blocks at `lba`, the
    /// device en/decrypting them inline under `crypt` (a keyslot of
    /// [`Self::crypto_profile`]); `data` is plaintext either way. Only
    /// called for a configuration the profile supports natively. The
    /// default refuses.
    fn inline_crypt_io(
        &self,
        write: bool,
        lba: u64,
        n_blocks: u16,
        data: &mut [u8],
        crypt: &crate::blk_crypto::InlineCrypt,
    ) -> Result<(), BlockIoError> {
        let _ = (write, lba, n_blocks, data, crypt);
        Err(BlockIoError::DriverError)
    }
}

/// Fill `out` from byte `offset` of `dev`, whatever the size of its blocks.
pub fn read_bytes(
    dev: &dyn BlockDeviceSync,
    offset: u64,
    out: &mut [u8],
) -> Result<(), BlockIoError> {
    if !crate::is_valid_block_size(dev.lba_size()) {
        return Err(BlockIoError::DriverError);
    }
    let size = dev.lba_size() as usize;
    let mut block = Vec::new();
    let mut done = 0;
    while done < out.len() {
        let at = offset
            .checked_add(done as u64)
            .ok_or(BlockIoError::OutOfRange)?;
        let (lba, within) = (at / size as u64, (at % size as u64) as usize);
        let rest = &mut out[done..];
        if within == 0 && rest.len() >= size {
            let blocks = (rest.len() / size).min(usize::from(u16::MAX));
            dev.read(lba, blocks as u16, &mut rest[..blocks * size])?;
            done += blocks * size;
        } else {
            block.resize(size, 0);
            dev.read(lba, 1, &mut block)?;
            let n = rest.len().min(size - within);
            rest[..n].copy_from_slice(&block[within..within + n]);
            done += n;
        }
    }
    Ok(())
}

/// Optional per-partition metadata attached to a registered block
/// device. `None` for whole-disk entries (e.g. `nvme0`); `Some` for
/// per-partition entries the partition scanner registered
/// (`nvme0p1`, `usb-msc0p2`, ...).
#[derive(Clone, Debug, Default)]
pub struct PartitionMetadata {
    /// GPT partition-type GUID in canonical 8-4-4-4-12 hex. Empty for MBR
    /// partitions, those `BLKPG` added and whole-disk entries.  Consumers use this semantic type
    /// rather than a device name or partition label to identify an ESP.
    pub gpt_type_guid: alloc::string::String,
    /// UTF-8 partition name decoded from the GPT entry's UTF-16LE
    /// `partition_name` field. Empty for MBR partitions (which have
    /// no name slot) and for whole-disk entries.
    pub partlabel: alloc::string::String,
    /// Per-partition GUID in canonical 8-4-4-4-12 hex, or for an MBR
    /// partition the disk signature and partition number (`1234abcd-05`).
    /// Empty for one `BLKPG` added.
    pub partuuid: alloc::string::String,
    /// Filesystem volume UUID discovered from the partition's on-disk
    /// superblock or boot record. Empty when the format is unknown or does
    /// not carry a UUID. This backs Linux's `/dev/disk/by-uuid` aliases.
    pub fs_uuid: alloc::string::String,
}

impl PartitionMetadata {
    /// True exactly for a GPT EFI System Partition, independent of its name,
    /// registration order, or filesystem volume UUID.
    pub fn is_efi_system_partition(&self) -> bool {
        self.gpt_type_guid
            .eq_ignore_ascii_case(GPT_EFI_SYSTEM_PARTITION_TYPE_GUID)
    }
}

/// Hardware identity of a disk, independent of its registry name.
///
/// Mirrors what Linux keeps per NVMe namespace head (`nvme_ns_head.ids`)
/// plus the controller identity udev's `60-persistent-storage.rules` reads
/// (`model`, `serial`, the PCI path). Partitions carry their disk's identity.
/// Fields a transport does not provide stay empty / `None`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiskIdentity {
    /// Transport family (`"nvme"`, ...), the by-id prefix.
    pub transport: &'static str,
    /// Controller location, e.g. the PCI address `"0000:07:00.0"`.
    pub bus_path: String,
    /// Controller name (`"nvme1"`); like the block name, not an identity.
    pub controller: String,
    /// Model number, trimmed.
    pub model: String,
    /// Serial number, trimmed.
    pub serial: String,
    /// Firmware revision, trimmed.
    pub firmware: String,
    /// PCI vendor id of the controller (0 when unknown).
    pub vendor_id: u16,
    /// NVMe namespace id (0 for non-NVMe transports).
    pub nsid: u32,
    /// IEEE EUI-64 (NVMe Identify Namespace / NIDT 1).
    pub eui64: Option<[u8; 8]>,
    /// Namespace globally unique identifier (NIDT 2).
    pub nguid: Option<[u8; 16]>,
    /// Namespace UUID (NIDT 3).
    pub uuid: Option<[u8; 16]>,
}

fn push_hex(out: &mut String, bytes: &[u8]) {
    use core::fmt::Write as _;
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
}

/// Canonical 8-4-4-4-12 lowercase form of a 16-byte UUID, as Linux `%pU`.
pub fn format_uuid_bytes(u: &[u8; 16]) -> String {
    let mut out = String::new();
    for (i, range) in [0..4, 4..6, 6..8, 8..10, 10..16].into_iter().enumerate() {
        if i > 0 {
            out.push('-');
        }
        push_hex(&mut out, &u[range]);
    }
    out
}

/// udev's `util_replace_whitespace` + `util_replace_chars`: trim, collapse
/// each whitespace run to one `_`, and replace anything outside udev's
/// allowed set with `_`.
fn udev_safe(s: &str) -> String {
    let mut out = String::new();
    let mut gap = false;
    for c in s.trim().chars() {
        if c.is_whitespace() {
            gap = true;
            continue;
        }
        if gap {
            out.push('_');
            gap = false;
        }
        let ok = c.is_ascii_alphanumeric() || "#+-.:=@_".contains(c);
        out.push(if ok { c } else { '_' });
    }
    out
}

impl DiskIdentity {
    /// Linux `/sys/block/nvme*n*/wwid` (`wwid_show` in
    /// `drivers/nvme/host/core.c`): `uuid.<uuid>`, else `eui.<nguid>`, else
    /// `eui.<eui64>`, else the vendor/serial/model/nsid fallback.
    pub fn wwid(&self) -> String {
        use core::fmt::Write as _;
        let mut out = String::new();
        if let Some(u) = self.uuid {
            out.push_str("uuid.");
            out.push_str(&format_uuid_bytes(&u));
        } else if let Some(g) = self.nguid {
            out.push_str("eui.");
            push_hex(&mut out, &g);
        } else if let Some(e) = self.eui64 {
            out.push_str("eui.");
            push_hex(&mut out, &e);
        } else {
            let _ = write!(
                out,
                "nvme.{:04x}-{}-{}-{:08x}",
                self.vendor_id,
                udev_safe(&self.serial),
                udev_safe(&self.model),
                self.nsid
            );
        }
        out
    }

    /// `/dev/disk/by-id` names for the whole disk, as udev's
    /// `60-persistent-storage.rules` builds them for NVMe:
    /// `nvme-<model>_<serial>`, `nvme-<model>_<serial>_<nsid>` and
    /// `nvme-<wwid>`. Partitions append `-part<N>`. Empty when the
    /// transport has no model/serial.
    pub fn by_id_names(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.model.is_empty() && self.serial.is_empty() {
            return out;
        }
        let t = if self.transport.is_empty() {
            "disk"
        } else {
            self.transport
        };
        let base = alloc::format!("{t}-{}_{}", udev_safe(&self.model), udev_safe(&self.serial));
        if self.nsid != 0 {
            out.push(alloc::format!("{base}_{}", self.nsid));
        }
        out.push(base);
        if self.nsid != 0 {
            out.push(alloc::format!("{t}-{}", self.wwid()));
        }
        out
    }

    /// `/dev/disk/by-path` name: `pci-<bdf>-nvme-<nsid>` (udev
    /// `path_id`). `None` without a bus path.
    pub fn by_path_name(&self) -> Option<String> {
        if self.bus_path.is_empty() {
            return None;
        }
        Some(if self.nsid != 0 {
            alloc::format!("pci-{}-{}-{}", self.bus_path, self.transport, self.nsid)
        } else {
            alloc::format!("pci-{}", self.bus_path)
        })
    }
}

/// One registered block device.
#[derive(Clone)]
pub struct RegisteredBlockDevice {
    pub name: &'static str,
    /// Registry name of the whole disk, for a partition; `None` for a disk.
    pub parent: Option<&'static str>,
    /// Partition number (the `N` of `p<N>`), for a partition.
    pub partno: Option<u32>,
    /// Hardware identity of the disk (shared by its partitions), when the
    /// driver supplied one. See [`DiskIdentity`]; the name is not identity.
    pub identity: Option<Arc<DiskIdentity>>,
    /// The registered device behind its [`crate::disk_policy::PolicyGuard`].
    /// Every consumer of the registry writes through the guard.
    pub dev: TcbArc<dyn BlockDeviceSync>,
    /// Block-layer counters for this registration.
    pub stats: Arc<crate::stats::DiskStats>,
    /// The driver's device under the guard. Only the partition code opens a
    /// window on it, which it registers behind a guard of its own.
    raw: TcbArc<dyn BlockDeviceSync>,
    /// Minor number under the extended block major, kept while the device is
    /// registered (`blk_alloc_ext_minor`).
    pub minor: u32,
    /// The window of a partition the partition code made.
    pub(crate) window: Option<TcbArc<crate::partition::PartitionBlockDevice>>,
    /// Physical-disk identity shared by a disk and its partitions; the unit
    /// [`crate::disk_policy::trust_boot_medium`] trusts.
    pub disk: crate::disk_policy::DiskId,
    /// Identity of this registration (its guard), never reused: the unit
    /// [`crate::disk_policy::designate_root`] designates. A device
    /// re-registered under the same name gets a new one.
    pub dev_id: DevId,
    /// Authenticated encrypted view: retain only the backing registration's
    /// write authority. Ordinary devices have no delegated authority.
    pub(crate) write_parent: Option<DevId>,
    /// Identity of the partition, if this entry is one. `None` for
    /// whole-disk parents.
    pub partition: Option<PartitionMetadata>,
    /// The request-queue knobs (`/sys/block/<disk>/queue/`) the guard
    /// applies. A partition window on its disk shares the disk's; every
    /// other registration has its own. See [`crate::knobs`].
    pub knobs: Arc<crate::knobs::QueueKnobs>,
}

impl core::fmt::Debug for RegisteredBlockDevice {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RegisteredBlockDevice")
            .field("name", &self.name)
            .field("minor", &self.minor)
            .field("disk", &self.disk)
            .field("dev_id", &self.dev_id)
            .field("parent", &self.parent)
            .field("identity", &self.identity)
            .field("partition", &self.partition)
            .finish_non_exhaustive()
    }
}

static REGISTRY: IrqSafeSpinLock<TcbVec<RegisteredBlockDevice>> =
    IrqSafeSpinLock::new(TcbVec::new());

/// Register a block device. Idempotent on `name` — re-registering
/// replaces the prior entry so a driver can re-bring-up itself
/// without doubling its registry footprint.
pub fn register_block_device(name: &'static str, dev: TcbArc<dyn BlockDeviceSync>) {
    register_block_device_with_meta(name, dev, None);
}

/// Register a disk that cannot be read just now, as one whose requests are
/// served by a program that the caller keeps waiting. Its content matters to
/// the write policy, so call [`check_block_device`] as soon as it can be read.
pub fn register_block_device_unread(name: &'static str, dev: TcbArc<dyn BlockDeviceSync>) {
    if let Ok((entry, replaced)) = enter(name, None, dev, None, None, None) {
        crate::disk_policy::note_replaced(&entry, replaced);
    }
}

/// Look at what is on the disk `name`, registered with
/// [`register_block_device_unread`], on behalf of the write policy. This reads
/// the disk, so the caller must be able to wait.
pub fn check_block_device(name: &str) {
    let entry = REGISTRY.lock().iter().find(|e| e.name == name).cloned();
    if let Some(entry) = entry {
        crate::disk_policy::note_content(&entry);
    }
}

/// Register a block device with GPT partition metadata attached.
/// Used by the partition scanner when it walks a GPT and finds
/// per-partition labels / GUIDs. Boot-time `root=PARTLABEL=` /
/// `root=PARTUUID=` selectors match against this metadata.
pub fn register_block_device_with_meta(
    name: &'static str,
    dev: TcbArc<dyn BlockDeviceSync>,
    partition: Option<PartitionMetadata>,
) {
    let _ = register_entry(name, None, dev, partition, None, None);
}

/// Register a whole disk together with its hardware identity. Partitions
/// later registered under it ([`register_partition_device`]) inherit the
/// identity. The device is wrapped in the disk-policy guard like any other.
pub fn register_block_device_with_identity(
    name: &'static str,
    dev: TcbArc<dyn BlockDeviceSync>,
    identity: DiskIdentity,
) {
    // The driver made the strings where it probed.
    let identity = shared_arc(shared_clone(&identity));
    let _ = register_entry(name, None, dev, None, Some(identity), None);
}

/// Register partition `name` of the already-registered disk `parent_name`.
/// The partition shares the parent's [`crate::disk_policy::DiskId`], so the
/// write policy treats a disk and its partitions as one medium. An
/// unregistered parent gets a fresh identity (conservative: untrusted).
pub fn register_partition_device(
    name: &'static str,
    parent_name: &str,
    dev: TcbArc<dyn BlockDeviceSync>,
    partition: Option<PartitionMetadata>,
) {
    let _ = register_entry(name, Some(parent_name), dev, partition, None, None);
}

/// Register `view`, the decrypted boot-root view of `parent_name`, without
/// broadening the backing guard's authority: the entry keeps exactly the
/// backing registration's write authority (`write_parent`).
///
/// `crypt` is the authenticated LUKS adapter `view` routes every request
/// through for as long as `view` is registered: the adapter itself, or a
/// device-mapper projection whose table is that adapter and can never be
/// replaced while registered (`narf_filesystem::device_mapper`). `crypt`
/// must wrap this exact live registration of `parent_name`. Existing names
/// are never replaced by this operation.
pub fn register_encrypted_root(
    name: &'static str,
    parent_name: &str,
    crypt: &crate::encrypted::EncryptedBlockDevice,
    view: TcbArc<dyn BlockDeviceSync>,
) -> Result<(), BlockIoError> {
    let parent = block_devices()
        .into_iter()
        .find(|e| e.name == parent_name)
        .ok_or(BlockIoError::DeviceRemoved)?;
    if !crypt.wraps(&parent.dev) || find_block_device(name).is_some() {
        return Err(BlockIoError::DriverError);
    }
    register_entry(
        name,
        Some(parent_name),
        view,
        None,
        None,
        Some(parent.dev_id),
    )
}

/// `N` of a `<parent>p<N>` (or `<parent><N>`, as `sda1`) partition name.
fn partno_from_name(name: &str, parent: &str) -> Option<u32> {
    let rest = name.strip_prefix(parent)?;
    let rest = rest.strip_prefix('p').unwrap_or(rest);
    rest.parse().ok()
}

/// `blk_alloc_ext_minor`: the lowest minor no registered device has.
fn free_minor(registered: &[RegisteredBlockDevice]) -> u32 {
    let mut used: Vec<u32> = registered.iter().map(|e| e.minor).collect();
    used.sort_unstable();
    used.dedup();
    used.iter()
        .zip(0..)
        .find(|(used, want)| **used != *want)
        .map_or(used.len() as u32, |(_, free)| free)
}

/// The entry for `dev` under `name`, guarded and tied to its parent among
/// the devices `registered`.
///
/// Every domain finds and uses the entry, and the last user may be in any, so
/// all of it is shared memory: the caller has a [`SharedAllocScope`] open, and
/// `dev`, which the driver made, must be shared already.
fn build_entry(
    registered: &[RegisteredBlockDevice],
    name: &'static str,
    parent_name: Option<&str>,
    dev: TcbArc<dyn BlockDeviceSync>,
    partition: Option<PartitionMetadata>,
    identity: Option<Arc<DiskIdentity>>,
    write_parent: Option<DevId>,
) -> Result<RegisteredBlockDevice, BlockIoError> {
    narf_memory::debug_assert_shared(&*dev);
    narf_memory::debug_assert_shared(name);
    let g = registered;
    // The caller's strings, in memory of our own.
    let partition = partition.as_ref().map(shared_clone);
    let backing_id = dev.partition_backing_id();
    let raw = dev.clone();
    let minor = g
        .iter()
        .find(|e| e.name == name)
        .map_or_else(|| free_minor(g), |e| e.minor);
    let parent_entry = parent_name.and_then(|parent| g.iter().find(|e| e.name == parent));
    if let Some(id) = write_parent {
        if g.iter().any(|e| e.name == name) || parent_entry.is_none_or(|p| p.dev_id != id) {
            return Err(BlockIoError::DeviceRemoved);
        }
    }
    let disk = parent_entry
        .map(|e| e.disk)
        .unwrap_or_else(crate::disk_policy::new_disk_id);
    let parent = parent_entry.map(|e| e.name);
    let identity = identity.or_else(|| parent_entry.and_then(|e| e.identity.clone()));
    let partno = parent_name.and_then(|p| partno_from_name(name, p));
    // Every entry — disk or partition, any transport — is wrapped in the
    // `narf.disks` guard; nothing in the registry is reachable unguarded.
    let mut guard = crate::disk_policy::PolicyGuard::new(name, disk, dev);
    // A window on a raw driver bypasses the parent guard. A window
    // on a guarded disk already accounts there when it submits.
    guard.accounting.raw_parent = parent_entry
        .filter(|p| Some(p.raw_id()) == backing_id)
        .map(|p| p.stats.clone());
    // A partition window (on the raw disk or on its guard) submits
    // through the disk's request queue, so it shares the disk's
    // knobs; a window on the raw driver applies them itself, one on
    // the guard leaves that to the guard. An encrypted view, or a
    // child registered as a device of its own, has its own queue.
    let window_of = parent_entry.filter(|p| {
        write_parent.is_none()
            && backing_id.is_some_and(|b| {
                b == p.raw_id() || b == TcbArc::as_ptr(&p.dev).cast::<()>() as usize
            })
    });
    let knobs = window_of.map_or_else(
        || Arc::new(crate::knobs::QueueKnobs::new(disk)),
        |p| p.knobs.clone(),
    );
    guard.staged = window_of.is_none_or(|p| Some(p.raw_id()) == backing_id);
    // The cgroup `io` controller charges whole disks: a window on the
    // raw driver to its disk, a window on the guarded disk not at all
    // (the disk's guard charges it), anything else to itself.
    #[cfg(feature = "cgroup")]
    {
        guard.cgroup_unit = guard.staged.then(|| window_of.map_or(name, |p| p.name));
    }
    guard.knobs = Some(knobs.clone());
    guard.accounting.knobs = Some(knobs.clone());
    // Only register_encrypted_root can request delegation; tie it to the
    // same parent snapshot under the registry lock, never a reused name.
    let write_parent = write_parent.filter(|id| parent_entry.is_some_and(|p| p.dev_id == *id));
    guard.write_parent = write_parent;
    let dev_id = guard.dev_id();
    Ok(RegisteredBlockDevice {
        name,
        parent,
        partno,
        identity,
        stats: guard.accounting.local.clone(),
        raw,
        minor,
        window: None,
        dev: TcbArc::new(guard) as TcbArc<dyn BlockDeviceSync>,
        disk,
        dev_id,
        write_parent,
        partition,
        knobs,
    })
}

/// List `entry`, in place of one of the same name. Returns that one's
/// identity.
fn list_entry(
    registered: &mut TcbVec<RegisteredBlockDevice>,
    entry: RegisteredBlockDevice,
) -> Option<DevId> {
    if let Some(present) = registered.iter_mut().find(|e| e.name == entry.name) {
        return Some(core::mem::replace(present, entry).dev_id);
    }
    registered.push(entry);
    None
}

fn register_entry(
    name: &'static str,
    parent_name: Option<&str>,
    dev: TcbArc<dyn BlockDeviceSync>,
    partition: Option<PartitionMetadata>,
    identity: Option<Arc<DiskIdentity>>,
    write_parent: Option<DevId>,
) -> Result<(), BlockIoError> {
    let (entry, replaced) = enter(name, parent_name, dev, partition, identity, write_parent)?;
    // Outside the registry lock: the hook may read the device.
    crate::disk_policy::note_registered(&entry, replaced);
    Ok(())
}

/// Build an entry and list it. Gives the identity of the one it replaced, too;
/// the caller tells the write policy of both.
fn enter(
    name: &'static str,
    parent_name: Option<&str>,
    dev: TcbArc<dyn BlockDeviceSync>,
    partition: Option<PartitionMetadata>,
    identity: Option<Arc<DiskIdentity>>,
    write_parent: Option<DevId>,
) -> Result<(RegisteredBlockDevice, Option<DevId>), BlockIoError> {
    // `blk_validate_limits`, with its message.
    let block_size = dev.lba_size();
    if !crate::is_valid_block_size(block_size) {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "Invalid logical block size ({block_size})"
        );
        return Err(BlockIoError::DriverError);
    }
    let _shared = SharedAllocScope::enter();
    let mut g = REGISTRY.lock();
    let entry = build_entry(
        &g,
        name,
        parent_name,
        dev,
        partition,
        identity,
        write_parent,
    )?;
    let replaced = list_entry(&mut g, entry.clone());
    Ok((entry, replaced))
}

// ── partitions of a registered disk ─────────────────────────────────

/// A partition to register.
pub(crate) struct NewPartition {
    pub(crate) name: &'static str,
    pub(crate) partno: u32,
    pub(crate) window: TcbArc<crate::partition::PartitionBlockDevice>,
    pub(crate) metadata: PartitionMetadata,
}

/// What a change of a disk's partitions did.
#[derive(Clone, Debug, Default)]
pub struct PartitionChange {
    /// Entries that are no longer registered.
    pub removed: Vec<RegisteredBlockDevice>,
    /// Partitions registered.
    pub added: Vec<AddedPartition>,
    /// The disk was read again and has a table.
    pub table: bool,
}

/// A partition registered by a [`PartitionChange`]. Not its device: whoever
/// has that keeps the partition in use.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AddedPartition {
    pub name: &'static str,
    /// First block on the disk, and length.
    pub start: u64,
    pub blocks: u64,
}

impl RegisteredBlockDevice {
    /// What a window's [`BlockDeviceSync::partition_backing_id`] calls the
    /// driver's device.
    fn raw_id(&self) -> usize {
        TcbArc::as_ptr(&self.raw).cast::<()>() as usize
    }

    /// The driver's device, for a window on it. A partition has none.
    pub(crate) fn raw_disk(&self) -> Result<&TcbArc<dyn BlockDeviceSync>, PartitionError> {
        match self.partno {
            None => Ok(&self.raw),
            Some(_) => Err(PartitionError::NoDevice),
        }
    }

    fn is_partition_of(&self, disk: &str) -> bool {
        self.partno.is_some() && self.parent == Some(disk)
    }

    /// Someone other than the registry holds the device: an open file, a
    /// mount, a device stacked on it (`bd_openers`). Asked of an entry still
    /// in the registry, under its lock. A look at the registry
    /// ([`block_devices`]) holds every device while it lasts.
    fn is_held(&self) -> bool {
        TcbArc::strong_count(&self.dev) > 1
    }
}

/// Try `change` on the registry until it does not find a partition held, but
/// only for a moment: someone who looks at the registry holds every device
/// too, and lets go soon.
fn unless_held<T>(
    mut change: impl FnMut(&mut TcbVec<RegisteredBlockDevice>) -> Result<T, PartitionError>,
) -> Result<T, PartitionError> {
    for _ in 0..256 {
        let result = change(&mut REGISTRY.lock());
        if !matches!(result, Err(PartitionError::Busy)) {
            return result;
        }
        for _ in 0..256 {
            core::hint::spin_loop();
        }
    }
    Err(PartitionError::Busy)
}

/// A partition of `disk` is held (`disk->open_partitions`).
fn any_held(registered: &[RegisteredBlockDevice], disk: &str) -> bool {
    registered
        .iter()
        .any(|e| e.is_partition_of(disk) && e.is_held())
}

/// Refuse a change of `disk`'s partitions while one is held.
pub(crate) fn check_unheld(disk: &str) -> Result<(), PartitionError> {
    unless_held(|g| {
        if any_held(g, disk) {
            Err(PartitionError::Busy)
        } else {
            Ok(())
        }
    })
}

/// Whether a filesystem, a stacked device or an open file has `disk` or one
/// of its partitions for itself (`bd_prepare_to_claim`), so that its block
/// size must stay.
pub fn is_disk_claimed(disk: &str) -> bool {
    let claimed = unless_held(|g| {
        if any_held(g, disk) || g.iter().any(|e| e.name == disk && e.is_held()) {
            Err(PartitionError::Busy)
        } else {
            Ok(())
        }
    });
    claimed.is_err()
}

/// Whether `len` blocks at `start` meet a partition of `disk`.
pub(crate) fn partitions_overlap(disk: &str, start: u64, len: u64) -> bool {
    overlaps(&REGISTRY.lock(), disk, None, start, len)
}

/// `disk` is still the registration `id`.
fn is_disk(registered: &[RegisteredBlockDevice], disk: &str, id: DevId) -> bool {
    registered.iter().any(|e| e.name == disk && e.dev_id == id)
}

fn list_partitions(
    registered: &mut TcbVec<RegisteredBlockDevice>,
    disk: &str,
    new: Vec<NewPartition>,
) -> Vec<(RegisteredBlockDevice, Option<DevId>)> {
    let _shared = SharedAllocScope::enter();
    let mut listed = Vec::with_capacity(new.len());
    for partition in new {
        let dev = partition.window.clone() as TcbArc<dyn BlockDeviceSync>;
        // Only a write parent, which there is none of, can fail this.
        let Ok(mut entry) = build_entry(
            registered,
            partition.name,
            Some(disk),
            dev,
            Some(partition.metadata),
            None,
            None,
        ) else {
            continue;
        };
        entry.window = Some(partition.window);
        let replaced = list_entry(registered, entry.clone());
        listed.push((entry, replaced));
    }
    listed
}

fn finish_change(
    removed: Vec<RegisteredBlockDevice>,
    listed: Vec<(RegisteredBlockDevice, Option<DevId>)>,
) -> PartitionChange {
    for entry in &removed {
        crate::disk_policy::note_unregistered(entry.dev_id);
    }
    for (entry, replaced) in &listed {
        crate::disk_policy::note_registered(entry, *replaced);
    }
    PartitionChange {
        removed,
        added: listed
            .iter()
            .filter_map(|(entry, _)| {
                let window = entry.window.as_ref()?;
                Some(AddedPartition {
                    name: entry.name,
                    start: window.start(),
                    blocks: window.blocks(),
                })
            })
            .collect(),
        table: false,
    }
}

/// Register `new` as the partitions of `disk` in place of those it has, in
/// one step. With `id`, the registration of the disk `new` was read from,
/// refused while one of these is held or if the disk is another by now.
/// Without, never refused: a driver that brings a disk up again takes its old
/// partitions back whoever holds them.
pub(crate) fn replace_partitions(
    disk: &str,
    new: Vec<NewPartition>,
    id: Option<DevId>,
) -> Result<PartitionChange, PartitionError> {
    let mut new = Some(new);
    let (removed, listed) = unless_held(|g| {
        if let Some(id) = id {
            if !is_disk(g, disk, id) {
                return Err(PartitionError::NoDevice);
            }
            if any_held(g, disk) {
                return Err(PartitionError::Busy);
            }
        }
        let removed: Vec<_> = g
            .iter()
            .filter(|e| e.is_partition_of(disk))
            .cloned()
            .collect();
        g.retain(|e| !e.is_partition_of(disk));
        let new = new.take().unwrap_or_default();
        Ok((removed, list_partitions(g, disk, new)))
    })?;
    Ok(finish_change(removed, listed))
}

/// Whether a partition of `disk` other than `except` shares blocks with
/// `len` ones at `start` (`partition_overlaps`).
fn overlaps(
    registered: &[RegisteredBlockDevice],
    disk: &str,
    except: Option<u32>,
    start: u64,
    len: u64,
) -> bool {
    registered
        .iter()
        .filter(|e| e.is_partition_of(disk) && e.partno != except)
        .filter_map(|e| e.window.as_ref())
        .any(|w| start < w.start().saturating_add(w.blocks()) && start + len > w.start())
}

/// `bdev_add_partition`: register `new`, a window on the registration `id` of
/// `disk`, beside the disk's other partitions.
pub(crate) fn add_partition(
    disk: &str,
    new: NewPartition,
    id: DevId,
) -> Result<PartitionChange, PartitionError> {
    let listed = {
        let mut g = REGISTRY.lock();
        if !is_disk(&g, disk, id) {
            return Err(PartitionError::NoDevice);
        }
        let (start, len) = (new.window.start(), new.window.blocks());
        let taken = |e: &RegisteredBlockDevice| {
            e.name == new.name || (e.is_partition_of(disk) && e.partno == Some(new.partno))
        };
        if overlaps(&g, disk, None, start, len) || g.iter().any(taken) {
            return Err(PartitionError::Busy);
        }
        list_partitions(&mut g, disk, alloc::vec![new])
    };
    Ok(finish_change(Vec::new(), listed))
}

/// `bdev_del_partition`.
pub(crate) fn delete_partition(
    disk: &RegisteredBlockDevice,
    partno: u32,
) -> Result<PartitionChange, PartitionError> {
    let removed = unless_held(|g| {
        if !is_disk(g, disk.name, disk.dev_id) {
            return Err(PartitionError::NoDevice);
        }
        let at = g
            .iter()
            .position(|e| e.is_partition_of(disk.name) && e.partno == Some(partno))
            .ok_or(PartitionError::NoDevice)?;
        if g[at].is_held() {
            return Err(PartitionError::Busy);
        }
        Ok(g.remove(at))
    })?;
    Ok(finish_change(alloc::vec![removed], Vec::new()))
}

/// `bdev_resize_partition`: give partition `partno`, which starts at `start`,
/// `len` blocks. Its holders see the new size at once.
pub(crate) fn resize_partition(
    disk: &RegisteredBlockDevice,
    partno: u32,
    start: u64,
    len: u64,
) -> Result<(), PartitionError> {
    let capacity = disk.raw_disk()?.capacity();
    let g = REGISTRY.lock();
    if !is_disk(&g, disk.name, disk.dev_id) {
        return Err(PartitionError::NoDevice);
    }
    let disk = disk.name;
    let (entry, window) = g
        .iter()
        .find(|e| e.is_partition_of(disk) && e.partno == Some(partno))
        .and_then(|e| Some((e, e.window.as_ref()?)))
        .ok_or(PartitionError::NoDevice)?;
    let fits = start.checked_add(len).is_some_and(|end| end <= capacity);
    if window.start() != start || len == 0 || !fits {
        return Err(PartitionError::Invalid);
    }
    if overlaps(&g, disk, Some(partno), start, len) {
        return Err(PartitionError::Busy);
    }
    if len > window.blocks() {
        // The boot-log stick is chosen late, and then not a window like this.
        window.mark_unread();
        if crate::disk_policy::singled_out(entry.dev_id) {
            return Err(PartitionError::Protected);
        }
    }
    window.resize(len);
    Ok(())
}

/// Snapshot of currently-registered block devices.
pub fn block_devices() -> Vec<RegisteredBlockDevice> {
    block_devices_in_pieces().into_iter().collect()
}

/// [`block_devices`] for a caller that holds a spinlock, where one allocation
/// cannot be long.
pub fn block_devices_in_pieces() -> TcbChunks<RegisteredBlockDevice> {
    REGISTRY.lock().iter().cloned().collect()
}

/// Disk identity of the registered device `name`.
pub fn disk_of(name: &str) -> Option<crate::disk_policy::DiskId> {
    REGISTRY
        .lock()
        .iter()
        .find(|entry| entry.name == name)
        .map(|entry| entry.disk)
}

/// Hardware identity of the registered device `name` (a partition reports
/// its disk's identity).
pub fn identity_of(name: &str) -> Option<Arc<DiskIdentity>> {
    REGISTRY
        .lock()
        .iter()
        .find(|entry| entry.name == name)
        .and_then(|entry| entry.identity.clone())
}

/// The registered device whose filesystem UUID is `uuid` (case-insensitive),
/// whatever its name. `None` when no entry, or more than one, carries it:
/// a duplicated UUID (a cloned disk) is ambiguous and must not be guessed.
/// (Members of one multi-device btrfs share an fsid; enumerate
/// [`block_devices`] to collect them.)
pub fn find_by_fs_uuid(uuid: &str) -> Option<RegisteredBlockDevice> {
    unique_match(|e| {
        e.partition
            .as_ref()
            .is_some_and(|p| !p.fs_uuid.is_empty() && p.fs_uuid.eq_ignore_ascii_case(uuid))
    })
}

/// The registered partition whose PARTUUID is `partuuid`
/// (case-insensitive). `None` when absent or ambiguous.
pub fn find_by_partuuid(partuuid: &str) -> Option<RegisteredBlockDevice> {
    unique_match(|e| {
        e.partition
            .as_ref()
            .is_some_and(|p| !p.partuuid.is_empty() && p.partuuid.eq_ignore_ascii_case(partuuid))
    })
}

/// The registered whole disk with this hardware identity triple
/// (controller bus path + namespace id), e.g. `("0000:07:00.0", 1)`.
pub fn find_disk_by_bus_path(bus_path: &str, nsid: u32) -> Option<RegisteredBlockDevice> {
    unique_match(|e| {
        e.parent.is_none()
            && e.identity
                .as_ref()
                .is_some_and(|i| i.bus_path == bus_path && i.nsid == nsid)
    })
}

fn unique_match(pred: impl Fn(&RegisteredBlockDevice) -> bool) -> Option<RegisteredBlockDevice> {
    let g = REGISTRY.lock();
    let mut it = g.iter().filter(|e| pred(e));
    let first = it.next()?.clone();
    if it.next().is_some() {
        return None;
    }
    Some(first)
}

/// Number of registered block devices.
pub fn block_device_count() -> usize {
    REGISTRY.lock().len()
}

/// Look up a device by name.
pub fn find_block_device(name: &str) -> Option<TcbArc<dyn BlockDeviceSync>> {
    find_block_device_indexed(name).map(|(_, dev)| dev)
}

/// Run `f` if nothing but the registry holds the device `name`: no mount, no
/// swap area, no mapping, no snapshot. `f` runs under the registry lock, so
/// nobody finds the device before it is done; it must not sleep or call into
/// the registry. `None` when the device is held or not registered.
pub fn with_idle_block_device<R>(name: &str, f: impl FnOnce() -> R) -> Option<R> {
    let registry = REGISTRY.lock();
    let idle = registry
        .iter()
        .any(|entry| entry.name == name && TcbArc::strong_count(&entry.dev) == 1);
    idle.then(f)
}

/// Look up a device by name together with its minor number under the
/// extended block major.
pub fn find_block_device_indexed(name: &str) -> Option<(u32, TcbArc<dyn BlockDeviceSync>)> {
    REGISTRY
        .lock()
        .iter()
        .find(|entry| entry.name == name)
        .map(|entry| (entry.minor, entry.dev.clone()))
}

/// The queue knobs of registered device `name` and the guard to take their
/// defaults from, captured under one registry lock.
pub(crate) fn knobs_by_name(
    name: &str,
) -> Option<(Arc<crate::knobs::QueueKnobs>, TcbArc<dyn BlockDeviceSync>)> {
    REGISTRY
        .lock()
        .iter()
        .find(|entry| entry.name == name)
        .map(|entry| (entry.knobs.clone(), entry.dev.clone()))
}

/// Unregister a block device by name, and with a disk its partitions, which
/// userspace may have added behind the driver's back (`BLKPG`). No-op if the
/// name is not present. Used by hot-unplug paths and by test teardown.
pub fn unregister_block_device(name: &str) {
    let removed: TcbChunks<_> = {
        let mut g = REGISTRY.lock();
        let gone = |e: &RegisteredBlockDevice| e.name == name || e.is_partition_of(name);
        let removed = g.iter().filter(|e| gone(e)).cloned().collect();
        g.retain(|e| !gone(e));
        removed
    };
    for entry in &removed {
        crate::disk_policy::note_unregistered(entry.dev_id);
    }
}

/// Test-only reset.
#[doc(hidden)]
pub fn __reset_for_test() {
    REGISTRY.lock().clear();
}

/// Test-only: snapshot the current registry so a test that wipes
/// it (e.g., `smoke_block_registry_register_find_round_trip`) can
/// restore the boot-time entries afterwards. Without this, later
/// tests that depend on `nvme0`/`vblk0`/`sata0` being present
/// (registered once at boot during driver probe) see an empty
/// registry and fail.
#[doc(hidden)]
pub fn __snapshot_for_test() -> Vec<RegisteredBlockDevice> {
    REGISTRY.lock().iter().cloned().collect()
}

/// Test-only: restore a snapshot taken by `__snapshot_for_test`.
#[doc(hidden)]
pub fn __restore_for_test(snap: Vec<RegisteredBlockDevice>) {
    *REGISTRY.lock() = snap.into_iter().collect();
}

// ── Sync → Async block-device bridge ───────────────────────────────
//
// Filesystems consume `BlockDevice` (async); the registry stores
// `BlockDeviceSync`. `SyncBlock` adapts one to the other by running
// the sync read/write inside the future body — fine because every
// in-tree `BlockDeviceSync` (NVMe singleton, AHCI, RamBlockDevice's
// inherent path) does its own polling completion synchronously.
//
// The adapter resolves `BlockRequest::buffer` through
// `narf_io::resolve_cap`, copies bytes between the cap-bound DMA
// buffer and the sync trait's slice surface, and maps
// `BlockIoError` → `BlockError`. Single-PRP / single-allocation:
// the request is bounded by the DMA buffer the caller pre-mapped,
// so very large requests should split at the FS layer (or land via
// the native async driver path that doesn't need the bridge).

use core::future::Future;

use crate::{
    BlockCompletion, BlockDevice, BlockError, BlockFeature, BlockOp, BlockRequest, CancelResult,
    LbaRange,
};

/// Keeps a device open ([`BlockDeviceSync::open`]).
pub type Opener = Arc<dyn core::any::Any + Send + Sync>;

/// Adapter: wrap any `TcbArc<dyn BlockDeviceSync>` and present the
/// async `BlockDevice` trait. Use this to feed registry-resident
/// devices (`block_devices()` results) to filesystem-mount helpers
/// that demand a `BlockDevice`.
///
/// The device's [`BlockQueue`](crate::BlockQueue), when it has one, is
/// resolved once here and used by every `submit` / `flush` / `cancel`. The
/// device stays open for as long as this exists.
#[derive(Clone)]
pub struct SyncBlock(
    pub TcbArc<dyn BlockDeviceSync>,
    Option<Arc<dyn crate::BlockQueue>>,
    /// Closes the device last.
    #[allow(dead_code)]
    Option<Opener>,
);

impl core::fmt::Debug for SyncBlock {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SyncBlock")
            .field("lba_size", &self.0.lba_size())
            .field("capacity", &self.0.capacity())
            .field("queued", &self.1.is_some())
            .finish_non_exhaustive()
    }
}

impl SyncBlock {
    pub fn new(dev: TcbArc<dyn BlockDeviceSync>) -> Arc<Self> {
        let opener = dev.open();
        let queue = dev.queue();
        Arc::new(Self(dev, queue, opener))
    }

    /// The asynchronous queue requests go through, if the device has one.
    pub fn queue(&self) -> Option<&Arc<dyn crate::BlockQueue>> {
        self.1.as_ref()
    }
}

impl BlockDevice for SyncBlock {
    fn logical_block_size(&self) -> u32 {
        self.0.lba_size()
    }
    fn physical_block_size(&self) -> u32 {
        self.0.lba_size()
    }
    fn capacity_blocks(&self) -> u64 {
        self.0.capacity()
    }
    fn is_read_only(&self) -> bool {
        self.0.is_read_only()
    }
    fn supports(&self, f: BlockFeature) -> bool {
        match f {
            // Flush is honest exactly when the device has no volatile
            // cache to drain, or its flush really drains one
            // (`has_real_flush`). The old blanket `true` advertised
            // Flush for a volatile-cache device riding the default
            // no-op flush — a durability the device never provided
            // (#841). A device that forgets the `has_real_flush`
            // override fails closed here: not advertised.
            BlockFeature::Flush => {
                let caps = self.0.capabilities();
                !caps.volatile_cache || self.0.has_real_flush()
            }
            // Fua is native where the device says so (`caps.fua`),
            // emulated as write + flush otherwise — which is sound
            // exactly when Flush is sound for this device (same
            // gate as above).
            BlockFeature::Fua => {
                let caps = self.0.capabilities();
                caps.fua || !caps.volatile_cache || self.0.has_real_flush()
            }
            // WriteZeroes is emulated below by writing zeroes, so
            // its durability is exactly the device's write
            // durability — no separate cache claim is made.
            BlockFeature::WriteZeroes => true,
            // Discard is claimed only when the device really issues
            // its deallocation command — a no-op "Discard" would tell
            // filesystems blocks were freed when they were not (#841).
            BlockFeature::Discard => self.0.supports_trim(),
            _ => false,
        }
    }

    /// Through the device's [`crate::BlockQueue`] when it has one — a
    /// pending future, the request queued at the device beside every other
    /// task's — else performed synchronously here, one request per device
    /// at a time.
    ///
    /// What the layers and the driver below allocate for a request starts no I/O to be
    /// had (`GFP_NOIO`), here and in every poll of the future: that could be for the
    /// device whose lock they hold. The same goes for the other calls.
    fn submit(&self, req: BlockRequest) -> impl Future<Output = BlockCompletion> + Send {
        let _scope = narf_memory::context::MemallocScope::noio();
        if let Some(q) = &self.1 {
            return crate::queue::SyncSubmit::queued(q.submit(req));
        }
        let perform = move |this: &Self| BlockCompletion {
            tag: 0,
            user_tag: req.user_tag,
            result: this.do_io(&req, narf_io::resolve_cap(&req.buffer)),
        };
        match self.0.held_back() {
            None => crate::queue::SyncSubmit::Ready(Some(perform(self))),
            Some(wait) => crate::queue::SyncSubmit::queued(self.after(wait, perform)),
        }
    }
    /// Forwards to [`BlockDeviceSync::flush`]; an error is dropped here
    /// (the trait returns `()`) — use [`BlockDevice::flush_result`].
    fn flush(&self) -> impl Future<Output = ()> + Send {
        let f = self.flush_result();
        async move {
            let _ = f.await;
        }
    }
    fn flush_result(&self) -> impl Future<Output = Result<(), BlockError>> + Send {
        let _scope = narf_memory::context::MemallocScope::noio();
        if let Some(q) = &self.1 {
            return crate::queue::SyncFlush::queued(q.flush());
        }
        let perform = |this: &Self| this.0.flush().map_err(map_io_err);
        match self.0.held_back() {
            None => crate::queue::SyncFlush::Ready(Some(perform(self))),
            Some(wait) => crate::queue::SyncFlush::queued(self.after(wait, perform)),
        }
    }
    /// Through the device's queue when it carries discards — the caller
    /// waits in I/O wait (Linux `blkdev_issue_discard` →
    /// `submit_bio_wait`) and its CPU is free meanwhile — else
    /// [`BlockDeviceSync::trim`], performed synchronously here.
    ///
    /// An error is dropped (the trait returns `()`) — errors surface on
    /// the `submit` path (`BlockOp::Trim`). A device without trim support
    /// silently drops the range, matching the trait's fire-and-forget
    /// contract, but such a device never advertises
    /// `BlockFeature::Discard`, so no caller can be misled into believing
    /// the range was deallocated (#841).
    async fn discard(&self, r: LbaRange) {
        if let Some(q) = self.1.as_ref().filter(|q| q.supports_discard()) {
            let discard = narf_lib::kstat::IoWaitFuture::new(q.discard(r));
            let _ = narf_memory::context::noio(discard).await;
        } else if self.0.supports_trim() {
            while let Some(wait) = self.0.held_back() {
                wait.await;
            }
            let _scope = narf_memory::context::MemallocScope::noio();
            let _ = self.0.trim(r.start, r.blocks);
        }
    }
    async fn cancel(&self, t: u64) -> CancelResult {
        match &self.1 {
            Some(q) => q.cancel(t).await,
            None => CancelResult::NotFound,
        }
    }
    fn crypto_profile(&self) -> Option<Arc<crate::blk_crypto::CryptoProfile>> {
        self.0.crypto_profile()
    }
    fn sync_device(&self) -> Option<TcbArc<dyn BlockDeviceSync>> {
        Some(self.0.clone())
    }
    /// Performed synchronously through
    /// [`BlockDeviceSync::inline_crypt_io`].
    fn submit_inline(
        &self,
        req: BlockRequest,
        crypt: crate::blk_crypto::InlineCrypt,
    ) -> impl Future<Output = BlockCompletion> + Send {
        let _scope = narf_memory::context::MemallocScope::noio();
        let result = (|| {
            let buffer = narf_io::resolve_cap(&req.buffer).ok_or(BlockError::PermissionDenied)?;
            let blocks = u16::try_from(req.blocks).map_err(|_| BlockError::InvalidRange)?;
            let total = (blocks as usize)
                .checked_mul(self.0.lba_size() as usize)
                .ok_or(BlockError::InvalidRange)?;
            if buffer.len() < total {
                return Err(BlockError::InvalidRange);
            }
            let write = match req.op {
                BlockOp::Read => false,
                BlockOp::Write { .. } => true,
                _ => return Err(BlockError::IOError),
            };
            // SAFETY: identity-mapped DMA bytes, exclusive to this
            // synchronous request (as in `do_io`).
            let slice = unsafe { core::slice::from_raw_parts_mut(buffer.as_mut_ptr(), total) };
            self.0
                .inline_crypt_io(write, req.lba, blocks, slice, &crypt)
                .map_err(map_io_err)
        })();
        core::future::ready(BlockCompletion {
            tag: 0,
            user_tag: req.user_tag,
            result,
        })
    }
    /// Through the queue's scatter-gather path (split to its limits) when
    /// the device has one; else iterated page by page through the sync
    /// calls, one bounce per child range.
    fn submit_sg(&self, req: crate::SgRequest) -> impl Future<Output = BlockCompletion> + Send {
        let _scope = narf_memory::context::MemallocScope::noio();
        if let Some(q) = &self.1 {
            return crate::queue::SyncSubmit::queued(crate::queue::submit_sg(&**q, req));
        }
        let perform = move |this: &Self| BlockCompletion {
            tag: 0,
            user_tag: req.user_tag,
            result: this.do_sg_iter(&req),
        };
        match self.0.held_back() {
            None => crate::queue::SyncSubmit::Ready(Some(perform(self))),
            Some(wait) => crate::queue::SyncSubmit::queued(self.after(wait, perform)),
        }
    }
}

fn map_io_err(e: BlockIoError) -> BlockError {
    match e {
        BlockIoError::OutOfRange => BlockError::InvalidRange,
        BlockIoError::BufferTooSmall => BlockError::InvalidRange,
        BlockIoError::DeviceRemoved => BlockError::DeviceRemoved,
        BlockIoError::DriverError => BlockError::IOError,
        BlockIoError::ReadOnly => BlockError::PermissionDenied,
    }
}

impl SyncBlock {
    /// `perform`, once the device no longer holds requests back.
    fn after<T: Send + 'static>(
        &self,
        wait: HeldBack,
        perform: impl FnOnce(&Self) -> T + Send + 'static,
    ) -> core::pin::Pin<alloc::boxed::Box<dyn Future<Output = T> + Send + 'static>> {
        let this = self.clone();
        alloc::boxed::Box::pin(async move {
            wait.await;
            while let Some(wait) = this.0.held_back() {
                wait.await;
            }
            perform(&this)
        })
    }

    /// Scatter-gather by iteration for a device without a queue: each run
    /// of up to 64 KiB is bounced through a kernel buffer.
    fn do_sg_iter(&self, req: &crate::SgRequest) -> Result<(), BlockError> {
        let list = req.resolve().ok_or(BlockError::PermissionDenied)?;
        let lba_bytes = self.0.lba_size() as usize;
        let total = (req.blocks as usize)
            .checked_mul(lba_bytes)
            .ok_or(BlockError::InvalidRange)?;
        if req
            .offset
            .checked_add(total)
            .is_none_or(|end| end > list.len())
        {
            return Err(BlockError::InvalidRange);
        }
        const RUN: usize = 64 * 1024;
        let mut done = 0usize;
        while done < total {
            let n = (total - done)
                .min(RUN / lba_bytes * lba_bytes)
                .max(lba_bytes);
            let n = n.min(total - done);
            let blocks = u16::try_from(n / lba_bytes).map_err(|_| BlockError::InvalidRange)?;
            let lba = req.lba + (done / lba_bytes) as u64;
            let mut bounce = alloc::vec![0u8; n];
            match req.op {
                BlockOp::Read => {
                    self.0.read(lba, blocks, &mut bounce).map_err(map_io_err)?;
                    if !crate::sg::copy_pages(&list, req.offset + done, &mut bounce, true) {
                        return Err(BlockError::InvalidRange);
                    }
                }
                BlockOp::Write { fua } => {
                    if !crate::sg::copy_pages(&list, req.offset + done, &mut bounce, false) {
                        return Err(BlockError::InvalidRange);
                    }
                    if fua {
                        self.0.write_fua(lba, blocks, &bounce).map_err(map_io_err)?;
                    } else {
                        self.0.write(lba, blocks, &bounce).map_err(map_io_err)?;
                    }
                }
                BlockOp::WriteZeroes => self.0.write(lba, blocks, &bounce).map_err(map_io_err)?,
                BlockOp::Trim => self.0.trim(lba, blocks as u64).map_err(map_io_err)?,
            }
            done += n;
        }
        Ok(())
    }

    fn do_io(
        &self,
        req: &BlockRequest,
        buffer: Option<Arc<narf_io::DmaBuffer>>,
    ) -> Result<(), BlockError> {
        let buffer = buffer.ok_or(BlockError::PermissionDenied)?;
        let blocks = u16::try_from(req.blocks).map_err(|_| BlockError::InvalidRange)?;
        if blocks == 0 {
            return Ok(());
        }
        let lba_bytes = self.0.lba_size() as usize;
        let total = (blocks as usize)
            .checked_mul(lba_bytes)
            .ok_or(BlockError::InvalidRange)?;
        if buffer.len() < total {
            return Err(BlockError::InvalidRange);
        }
        // SAFETY: identity-mapped DMA bytes (see DmaBuffer doc),
        // exclusive for the duration of this synchronous IO.
        // SAFETY: Valid memory or trusted environment
        let slice = unsafe { core::slice::from_raw_parts_mut(buffer.as_mut_ptr(), total) };
        let map_err = map_io_err;
        match req.op {
            BlockOp::Read => self.0.read(req.lba, blocks, slice).map_err(map_err),
            BlockOp::Write { fua: false } => self.0.write(req.lba, blocks, slice).map_err(map_err),
            BlockOp::Write { fua: true } => {
                self.0.write_fua(req.lba, blocks, slice).map_err(map_err)
            }
            BlockOp::WriteZeroes => {
                for b in slice.iter_mut() {
                    *b = 0;
                }
                self.0.write(req.lba, blocks, slice).map_err(map_err)
            }
            // Reaches the device's real deallocation command when
            // the device supports trim; the trait default errors
            // otherwise, so a Trim submitted to a trim-less device
            // fails loudly instead of reporting a deallocation that
            // never happened (#841).
            BlockOp::Trim => self.0.trim(req.lba, blocks as u64).map_err(map_err),
        }
    }
}
