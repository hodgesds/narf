// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Partition-table parsers — MBR and GPT.
//!
//! Modern disks (UEFI / >2 TiB) carry a GUID Partition Table
//! per UEFI spec 2.10 §5.3:
//!
//! - **LBA 0** — protective MBR. A legacy-MBR signature + a
//!   single partition entry covering the whole disk with type
//!   0xEE. Stops BIOS-era tools from clobbering the GPT.
//! - **LBA 1** — primary GPT header (`EFI PART` magic + CRC32).
//! - **LBA 2..=33** — 128 partition entries × 128 bytes.
//! - **LBA last-33..=last-1** — backup partition entries + secondary
//!   GPT header (mirror of primary, swapped current/backup LBAs).
//!
//! Legacy BIOS disks carry just the classic MBR at LBA 0 with up
//! to four primary partitions, and logical ones chained inside an
//! extended partition ([`msdos`]).
//!
//! A storage driver has [`scan_and_register_partitions`] read the table
//! of a disk it brought up; [`rescan`], [`add_partition`],
//! [`delete_partition`] and [`resize_partition`] change the partitions of a
//! registered disk on behalf of userspace (`BLKRRPART`, `BLKPG`).

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_lib::shared_alloc::shared_static_str;
use narf_lib::sync::{shared_arc, IrqSafeSpinLock};

use crate::registry::{
    self, BlockDeviceSync, NewPartition, PartitionChange, PartitionMetadata, RegisteredBlockDevice,
};
use crate::BlockIoError;

mod msdos;
mod tests;

/// Best-effort volume UUID discovery used for `/dev/disk/by-uuid`.
///
/// This intentionally reads only immutable identification bytes while the
/// partition scanner is already registering the child device. It is not a
/// filesystem or encryption probe: the owning layer still validates and opens
/// the complete format later. FAT serials use Linux's eight-hex-digit form;
/// ext, btrfs (`fsid`), LUKS1, and LUKS2 UUIDs use their canonical forms.
pub fn discover_volume_uuid(dev: &dyn BlockDeviceSync) -> Option<String> {
    let lba_bytes = dev.lba_size() as usize;
    if !crate::is_valid_block_size(dev.lba_size()) {
        return None;
    }

    let mut boot = alloc::vec![0u8; lba_bytes];
    if dev.read(0, 1, &mut boot).is_ok() {
        if let Some(uuid) = crate::luks1::probe_uuid(&boot) {
            return Some(uuid);
        }
        if let Some(uuid) = crate::luks2::probe_uuid(&boot) {
            return Some(uuid);
        }
        let fat_serial_offset = if boot.get(82..90) == Some(b"FAT32   ".as_slice()) {
            Some(67)
        } else if boot.get(54..62) == Some(b"FAT12   ".as_slice())
            || boot.get(54..62) == Some(b"FAT16   ".as_slice())
        {
            Some(39)
        } else {
            None
        };
        if let Some(offset) = fat_serial_offset {
            let serial = u32::from_le_bytes(boot[offset..offset + 4].try_into().ok()?);
            return Some(format!("{:04X}-{:04X}", serial >> 16, serial & 0xffff));
        }
    }

    // An ext superblock starts at byte 1024 and its UUID at +0x68. Read only
    // the first few logical blocks needed to cover both the magic and UUID.
    let required: usize = 1024 + 0x68 + 16;
    let blocks = required.div_ceil(lba_bytes);
    if blocks == 0 || blocks > u16::MAX as usize {
        return None;
    }
    let mut bytes = alloc::vec![0u8; blocks * lba_bytes];
    if dev.read(0, blocks as u16, &mut bytes).is_ok()
        && bytes.get(1024 + 0x38..1024 + 0x3a) == Some(&[0x53, 0xef][..])
    {
        let uuid: [u8; 16] = bytes[1024 + 0x68..1024 + 0x68 + 16].try_into().ok()?;
        return Some(crate::registry::format_uuid_bytes(&uuid));
    }

    // btrfs: the primary superblock is at 64 KiB, `magic` "_BHRfS_M" at
    // +0x40 and the filesystem `fsid` (what blkid reports as UUID) at +0x20.
    const BTRFS_SB: usize = 0x1_0000;
    if BTRFS_SB % lba_bytes != 0 {
        return None;
    }
    let mut sb = alloc::vec![0u8; lba_bytes];
    dev.read((BTRFS_SB / lba_bytes) as u64, 1, &mut sb).ok()?;
    if sb.get(0x40..0x48) != Some(b"_BHRfS_M".as_slice()) {
        return None;
    }
    let fsid: [u8; 16] = sb.get(0x20..0x30)?.try_into().ok()?;
    Some(crate::registry::format_uuid_bytes(&fsid))
}

/// Canonical lowercase 8-4-4-4-12 rendering of a 16-byte UUID.
pub use crate::registry::format_uuid_bytes;

/// Parse a canonical (hyphenated or not) 32-hex-digit UUID. FAT serials
/// (`6D89-28C5`) and anything else not exactly 16 bytes return `None`.
pub fn parse_uuid(text: &str) -> Option<[u8; 16]> {
    let mut out = [0u8; 16];
    let mut nibbles = 0usize;
    for c in text.chars() {
        if c == '-' {
            continue;
        }
        let v = c.to_digit(16)? as u8;
        if nibbles >= 32 {
            return None;
        }
        out[nibbles / 2] |= if nibbles % 2 == 0 { v << 4 } else { v };
        nibbles += 1;
    }
    (nibbles == 32).then_some(out)
}

// ── Common signatures ──────────────────────────────────────────────

/// Last two bytes of LBA 0 on a partitioned disk — both MBR and
/// GPT-protective layouts carry this.
pub const MBR_BOOT_SIGNATURE: u16 = 0xAA55;
/// Type byte (in the MBR partition entry) used by the GPT
/// protective entry to flag "the whole disk is GPT".
pub const MBR_TYPE_GPT_PROTECTIVE: u8 = 0xEE;

/// "EFI PART" — bytes 0..8 of the GPT header.
pub const GPT_SIGNATURE: &[u8; 8] = b"EFI PART";
/// GPT spec rev 1.0 — encoded as 0x00010000 (1.0 little-endian).
pub const GPT_REVISION_1_0: u32 = 0x0001_0000;
/// The fixed-size LBA the primary header lives on.
pub const GPT_PRIMARY_HEADER_LBA: u64 = 1;
/// Smallest legal GPT partition entry (UEFI 2.10 §5.3.3).
pub const GPT_MIN_ENTRY_SIZE: u32 = 128;
/// Largest partition-entry array the scanner reads. The UEFI minimum
/// array is 16 KiB (128 × 128 B); Linux `is_gpt_valid` refuses arrays
/// above `KMALLOC_MAX_SIZE`. 1 MiB bounds the allocation a corrupt or
/// hostile header can force while admitting every real layout.
pub const GPT_MAX_ENTRY_ARRAY_BYTES: usize = 1 << 20;
/// Bytes per partition-entry-array read. One 4 KiB page per request is
/// within every NARF block driver's transfer limit; a device that rejects
/// even that is retried one LBA at a time, and one whose block is larger is
/// read by the block.
pub const GPT_ENTRY_READ_CHUNK_BYTES: usize = 4096;

// ── MBR ────────────────────────────────────────────────────────────

/// One classic-MBR partition entry. 16 bytes on disk; we expose
/// only the fields callers actually use.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MbrPartition {
    /// 0x80 = active (BIOS-bootable), 0x00 = inactive.
    pub boot_flag: u8,
    /// Partition type byte. 0x00 = empty entry; 0x83 = Linux;
    /// 0x07 = NTFS / exFAT; 0xEE = GPT protective.
    pub kind: u8,
    /// First-LBA of the partition.
    pub start_lba: u32,
    /// Sector count.
    pub sector_count: u32,
}

/// Errors decoding an MBR.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MbrError {
    /// Buffer shorter than 512 bytes.
    Short,
    /// Bytes 510..=511 didn't match `MBR_BOOT_SIGNATURE`.
    BadSignature,
}

/// Parse the four primary partition entries from an MBR-sized
/// (512-byte) sector. Empty entries (kind == 0x00) are still
/// returned so callers can detect "GPT protective + 3 zeros".
pub fn parse_mbr(sector0: &[u8]) -> Result<[MbrPartition; 4], MbrError> {
    if sector0.len() < 512 {
        return Err(MbrError::Short);
    }
    if u16::from_le_bytes([sector0[510], sector0[511]]) != MBR_BOOT_SIGNATURE {
        return Err(MbrError::BadSignature);
    }
    let mut out = [MbrPartition {
        boot_flag: 0,
        kind: 0,
        start_lba: 0,
        sector_count: 0,
    }; 4];
    for (i, slot) in out.iter_mut().enumerate() {
        let off = 446 + i * 16;
        let e = &sector0[off..off + 16];
        *slot = MbrPartition {
            boot_flag: e[0],
            kind: e[4],
            start_lba: u32::from_le_bytes([e[8], e[9], e[10], e[11]]),
            sector_count: u32::from_le_bytes([e[12], e[13], e[14], e[15]]),
        };
    }
    Ok(out)
}

/// Whether the disk should be read as GPT rather than as legacy MBR: an
/// entry of type 0xEE starts at the GPT header's block (`is_pmbr_valid`).
/// Other entries beside it make a hybrid MBR, of which Linux takes the GPT
/// as well.
pub fn is_gpt_protective(mbr: &[MbrPartition; 4]) -> bool {
    mbr.iter().any(|p| {
        p.kind == MBR_TYPE_GPT_PROTECTIVE && u64::from(p.start_lba) == GPT_PRIMARY_HEADER_LBA
    })
}

// ── GPT ────────────────────────────────────────────────────────────

/// Decoded GPT header (LBA 1). We carry the on-disk CRC32 fields
/// so the caller can verify them; computing the CRCs is delegated
/// to the storage driver that already has a CRC32 implementation.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct GptHeader {
    /// Revision (e.g. 0x00010000 for spec 1.0).
    pub revision: u32,
    /// Header length in bytes (typically 92).
    pub header_size: u32,
    /// CRC32 of the header with this field zeroed. Caller verifies.
    pub header_crc32: u32,
    /// LBA holding this header. Primary = 1.
    pub current_lba: u64,
    /// LBA holding the backup header (typically last LBA of disk).
    pub backup_lba: u64,
    /// First LBA usable by partitions (after the partition entries).
    pub first_usable_lba: u64,
    /// Last LBA usable by partitions (before the backup entries).
    pub last_usable_lba: u64,
    /// Whole-disk GUID (unique per drive).
    pub disk_guid: [u8; 16],
    /// LBA where the partition entry array starts (typically 2).
    pub partition_entries_lba: u64,
    /// Number of entries in the array (typically 128).
    pub num_partition_entries: u32,
    /// Size of each entry in bytes (typically 128).
    pub partition_entry_size: u32,
    /// CRC32 of the partition entries array.
    pub partition_array_crc32: u32,
}

/// Errors decoding a GPT header.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GptError {
    /// Sector buffer shorter than the header size.
    Short,
    /// Bytes 0..8 didn't spell `EFI PART`.
    BadSignature,
    /// Revision field below the minimum we recognise (1.0).
    UnsupportedRevision,
    /// `header_size` claimed less than 92 bytes.
    BadHeaderSize,
    /// `partition_entry_size` was not 128 × 2^n (UEFI 2.10 §5.3.2).
    BadEntrySize,
}

/// Parse a GPT primary or backup header out of a sector buffer
/// (typically the 512 bytes at LBA 1).
pub fn parse_gpt_header(sector: &[u8]) -> Result<GptHeader, GptError> {
    if sector.len() < 92 {
        return Err(GptError::Short);
    }
    if &sector[0..8] != GPT_SIGNATURE {
        return Err(GptError::BadSignature);
    }
    let revision = u32::from_le_bytes(sector[8..12].try_into().unwrap());
    if revision < GPT_REVISION_1_0 {
        return Err(GptError::UnsupportedRevision);
    }
    let header_size = u32::from_le_bytes(sector[12..16].try_into().unwrap());
    if header_size < 92 {
        return Err(GptError::BadHeaderSize);
    }
    let partition_entry_size = u32::from_le_bytes(sector[84..88].try_into().unwrap());
    // UEFI 2.10 §5.3.2: SizeOfPartitionEntry is 128 × 2^n. The entry
    // parser reads the first 128 bytes of each slot, so anything smaller
    // would index past the slot.
    if partition_entry_size < GPT_MIN_ENTRY_SIZE || !partition_entry_size.is_power_of_two() {
        return Err(GptError::BadEntrySize);
    }
    Ok(GptHeader {
        revision,
        header_size,
        header_crc32: u32::from_le_bytes(sector[16..20].try_into().unwrap()),
        // sector[20..24] is reserved (4 zero bytes per UEFI 2.10).
        current_lba: u64::from_le_bytes(sector[24..32].try_into().unwrap()),
        backup_lba: u64::from_le_bytes(sector[32..40].try_into().unwrap()),
        first_usable_lba: u64::from_le_bytes(sector[40..48].try_into().unwrap()),
        last_usable_lba: u64::from_le_bytes(sector[48..56].try_into().unwrap()),
        disk_guid: sector[56..72].try_into().unwrap(),
        partition_entries_lba: u64::from_le_bytes(sector[72..80].try_into().unwrap()),
        num_partition_entries: u32::from_le_bytes(sector[80..84].try_into().unwrap()),
        partition_entry_size,
        partition_array_crc32: u32::from_le_bytes(sector[88..92].try_into().unwrap()),
    })
}

/// One GPT partition entry (128 bytes on disk; we decode the
/// fields callers actually use).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GptPartition {
    /// Partition type GUID. Empty entries have type-GUID = all zeros.
    pub type_guid: [u8; 16],
    /// Unique partition GUID.
    pub partition_guid: [u8; 16],
    /// First LBA of the partition (inclusive).
    pub start_lba: u64,
    /// Last LBA of the partition (inclusive).
    pub end_lba: u64,
    /// Attribute flags. Bit 0 = "required by platform"; bit 2 =
    /// "legacy BIOS bootable"; bits 56..=63 = type-GUID specific.
    pub attributes: u64,
    /// UTF-16LE partition name (up to 36 code units; decoded to
    /// a String for the UI / log surface).
    pub name: alloc::string::String,
}

impl GptPartition {
    /// True if the entry is unused (all-zero type-GUID per spec).
    pub fn is_empty(&self) -> bool {
        self.type_guid.iter().all(|&b| b == 0)
    }
    /// Sector count = end - start + 1 (inclusive endpoints).
    pub fn sector_count(&self) -> u64 {
        self.end_lba
            .saturating_sub(self.start_lba)
            .saturating_add(1)
    }
}

/// Parse the GPT partition entries array. `array` is the raw
/// bytes from the LBAs starting at `header.partition_entries_lba`;
/// `entry_size` should equal `header.partition_entry_size`;
/// `count` should equal `header.num_partition_entries`. Empty
/// (zero type-GUID) entries are included so the caller's indexing
/// matches the on-disk slot order.
pub fn parse_gpt_partitions(array: &[u8], entry_size: usize, count: usize) -> Vec<GptPartition> {
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let off = i * entry_size;
        if off + 128 > array.len() {
            break;
        }
        let e = &array[off..off + entry_size];
        // UTF-16LE name decode — stop at the first null code unit.
        let name = decode_utf16le_name(&e[56..128]);
        out.push(GptPartition {
            type_guid: e[0..16].try_into().unwrap(),
            partition_guid: e[16..32].try_into().unwrap(),
            start_lba: u64::from_le_bytes(e[32..40].try_into().unwrap()),
            end_lba: u64::from_le_bytes(e[40..48].try_into().unwrap()),
            attributes: u64::from_le_bytes(e[48..56].try_into().unwrap()),
            name,
        });
    }
    out
}

/// Format a 16-byte GPT GUID as canonical 8-4-4-4-12 hex. Per UEFI
/// spec §A: the first 8 bytes are the little-endian
/// Data1/Data2/Data3 fields; the last 8 are stored big-endian.
fn format_guid(guid: &[u8; 16]) -> alloc::string::String {
    use core::fmt::Write as _;
    let d1 = u32::from_le_bytes([guid[0], guid[1], guid[2], guid[3]]);
    let d2 = u16::from_le_bytes([guid[4], guid[5]]);
    let d3 = u16::from_le_bytes([guid[6], guid[7]]);
    let mut s = alloc::string::String::with_capacity(36);
    let _ = write!(s, "{:08X}-{:04X}-{:04X}-", d1, d2, d3);
    let _ = write!(s, "{:02X}{:02X}-", guid[8], guid[9]);
    for b in &guid[10..16] {
        let _ = write!(s, "{:02X}", b);
    }
    s
}

fn decode_utf16le_name(bytes: &[u8]) -> alloc::string::String {
    let mut chars: Vec<u16> = Vec::new();
    let mut i = 0;
    while i + 1 < bytes.len() {
        let cu = u16::from_le_bytes([bytes[i], bytes[i + 1]]);
        if cu == 0 {
            break;
        }
        chars.push(cu);
        i += 2;
    }
    // No-std String::from_utf16 isn't directly available; do a
    // BMP-only decode (good enough for partition names which are
    // ASCII in practice).
    chars
        .iter()
        .map(|&c| char::from_u32(c as u32).unwrap_or('\u{FFFD}'))
        .collect()
}

// ── PartitionBlockDevice + registration helper ─────────────────────
//
// A partition is just a contiguous LBA window onto a parent
// block device. `PartitionBlockDevice` adds the LBA-offset
// translation + bounds check; `scan_and_register_partitions`
// reads LBA 0 / LBA 1 of a parent and registers a child
// `BlockDeviceSync` for each non-empty entry.

/// A sub-block-device that wraps a parent `BlockDeviceSync` plus
/// a (start_lba, sector_count) window. read/write translate the
/// caller-supplied LBA into parent coordinates and bounds-check
/// against the window end.
pub struct PartitionBlockDevice {
    parent: TcbArc<dyn BlockDeviceSync>,
    /// Start LBA on the parent device.
    start_lba: u64,
    /// Length of the partition in LBAs, which `BLKPG` may change while the
    /// partition is in use. Shared with its queues.
    sector_count: Arc<AtomicU64>,
    /// The window is one that `BLKPG` asked for, not one that a table on the
    /// disk gives.
    unread: AtomicBool,
}

impl PartitionBlockDevice {
    /// Wrap `parent[start_lba .. start_lba + sector_count]` as a
    /// new block device.
    pub fn new(parent: TcbArc<dyn BlockDeviceSync>, start_lba: u64, sector_count: u64) -> Self {
        Self {
            parent,
            start_lba,
            sector_count: shared_arc(AtomicU64::new(sector_count)),
            unread: AtomicBool::new(false),
        }
    }

    pub(crate) fn mark_unread(&self) {
        self.unread.store(true, Ordering::SeqCst);
    }

    pub(crate) fn is_unread(&self) -> bool {
        self.unread.load(Ordering::SeqCst)
    }

    /// First block on the parent device.
    pub fn start(&self) -> u64 {
        self.start_lba
    }

    /// Length in blocks.
    pub fn blocks(&self) -> u64 {
        self.sector_count.load(Ordering::Acquire)
    }

    /// Set the length (`bdev_set_nr_sectors`).
    pub(crate) fn resize(&self, blocks: u64) {
        self.sector_count.store(blocks, Ordering::Release);
    }

    /// The parent's block for `n_blocks` ones at `lba` of the window.
    fn translate(&self, lba: u64, n_blocks: u64) -> Result<u64, BlockIoError> {
        let end = lba.checked_add(n_blocks).ok_or(BlockIoError::OutOfRange)?;
        if end > self.blocks() {
            return Err(BlockIoError::OutOfRange);
        }
        self.start_lba
            .checked_add(lba)
            .ok_or(BlockIoError::OutOfRange)
    }
}

impl core::fmt::Debug for PartitionBlockDevice {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PartitionBlockDevice")
            .field("start_lba", &self.start_lba)
            .field("sector_count", &self.blocks())
            .finish_non_exhaustive()
    }
}

impl BlockDeviceSync for PartitionBlockDevice {
    fn accounts_process_io(&self) -> bool {
        self.parent.accounts_process_io()
    }

    fn partition_backing_id(&self) -> Option<usize> {
        Some(TcbArc::as_ptr(&self.parent).cast::<()>() as usize)
    }

    fn lba_size(&self) -> u32 {
        self.parent.lba_size()
    }
    fn capacity(&self) -> u64 {
        self.blocks()
    }
    fn read(&self, lba: u64, n_blocks: u16, out: &mut [u8]) -> Result<(), BlockIoError> {
        let at = self.translate(lba, n_blocks.into())?;
        self.parent.read(at, n_blocks, out)
    }
    fn flush(&self) -> Result<(), BlockIoError> {
        self.parent.flush()
    }
    fn has_real_flush(&self) -> bool {
        self.parent.has_real_flush()
    }
    /// The device's below.
    fn held_back(&self) -> Option<crate::registry::HeldBack> {
        self.parent.held_back()
    }
    fn is_suspended(&self) -> bool {
        self.parent.is_suspended()
    }
    fn supports_trim(&self) -> bool {
        self.parent.supports_trim()
    }
    fn trim(&self, lba: u64, n_blocks: u64) -> Result<(), BlockIoError> {
        self.parent.trim(self.translate(lba, n_blocks)?, n_blocks)
    }
    fn capabilities(&self) -> crate::registry::BlockCaps {
        self.parent.capabilities()
    }
    /// The disk's topology with this window's start (Linux `bd_start_sect`).
    fn topology(&self) -> crate::topology::BlockTopology {
        self.parent
            .topology()
            .windowed(self.start_lba, self.parent.lba_size())
    }
    fn write_fua(&self, lba: u64, n_blocks: u16, data: &[u8]) -> Result<(), BlockIoError> {
        let at = self.translate(lba, n_blocks.into())?;
        self.parent.write_fua(at, n_blocks, data)
    }
    fn write(&self, lba: u64, n_blocks: u16, data: &[u8]) -> Result<(), BlockIoError> {
        let at = self.translate(lba, n_blocks.into())?;
        self.parent.write(at, n_blocks, data)
    }
    fn is_read_only(&self) -> bool {
        self.parent.is_read_only()
    }
    /// The disk's: whoever has a partition open has the disk open
    /// (`blkdev_get_part`).
    fn open(&self) -> Option<crate::Opener> {
        self.parent.open()
    }
    /// The disk's: a partition shares its disk's queue (Linux).
    fn crypto_profile(&self) -> Option<Arc<crate::blk_crypto::CryptoProfile>> {
        self.parent.crypto_profile()
    }
    fn inline_crypt_io(
        &self,
        write: bool,
        lba: u64,
        n_blocks: u16,
        data: &mut [u8],
        crypt: &crate::blk_crypto::InlineCrypt,
    ) -> Result<(), BlockIoError> {
        let at = self.translate(lba, n_blocks.into())?;
        self.parent
            .inline_crypt_io(write, at, n_blocks, data, crypt)
    }
    /// The parent's queue, windowed to this partition.
    fn queue(&self) -> Option<Arc<dyn crate::BlockQueue>> {
        let inner = self.parent.queue()?;
        Some(crate::OffsetQueue::resizable(
            inner,
            self.start_lba,
            self.sector_count.clone(),
        ))
    }
}

/// Errors during partition scanning.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ScanError {
    /// LBA 0 read failed.
    Mbr(BlockIoError),
    /// LBA 1 read failed.
    Gpt(BlockIoError),
    /// Partition entry array read failed.
    EntriesRead(BlockIoError),
    /// LBA 0 didn't have the MBR signature.
    MbrSignature(MbrError),
    /// GPT header didn't parse.
    GptHeader(GptError),
    /// The header's entry array is larger than
    /// [`GPT_MAX_ENTRY_ARRAY_BYTES`] or does not fit on the device.
    EntriesTooLarge,
}

/// Outcome of [`scan_and_register_partitions`] — diagnostic
/// surface for the boot log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanReport {
    /// Names registered against the block registry (e.g.
    /// `["nvme0n1p1", "nvme0n1p2"]`).
    pub registered: Vec<String>,
    /// True iff the disk was GPT (vs legacy MBR).
    pub is_gpt: bool,
}

/// One console line per registered partition, so a boot log shows which
/// partitions of which disk NARF can see (and, under `narf.disks=boot-only`,
/// that each one is read-only until identified).
fn log_partition(parent: &str, name: &str, start: u64, sectors: u64) {
    use core::fmt::Write as _;
    let _ = writeln!(
        narf_console::Writer,
        "block: {parent}: partition {name} at lba {start}, {sectors} blocks"
    );
}

/// Read the GPT partition-entry array described by `header`.
///
/// Returns the buffer (rounded up to whole LBAs) and the array length in
/// bytes. The array is read in [`GPT_ENTRY_READ_CHUNK_BYTES`] requests,
/// so a standard 128-entry table (16 KiB) never needs a single transfer
/// larger than one page; a chunk the device refuses is retried one LBA at
/// a time before the scan gives up. The array is bounded by
/// [`GPT_MAX_ENTRY_ARRAY_BYTES`] and, when the device reports a capacity,
/// must lie inside it.
pub fn read_gpt_entry_array(
    dev: &dyn BlockDeviceSync,
    header: &GptHeader,
) -> Result<(Vec<u8>, usize), ScanError> {
    let lba_bytes = dev.lba_size() as usize;
    if lba_bytes == 0 {
        return Err(ScanError::EntriesRead(BlockIoError::DriverError));
    }
    let array_bytes = (header.num_partition_entries as usize)
        .checked_mul(header.partition_entry_size as usize)
        .filter(|&b| b <= GPT_MAX_ENTRY_ARRAY_BYTES)
        .ok_or(ScanError::EntriesTooLarge)?;
    let array_lbas = array_bytes.div_ceil(lba_bytes);
    let capacity = dev.capacity();
    let end = header
        .partition_entries_lba
        .checked_add(array_lbas as u64)
        .ok_or(ScanError::EntriesTooLarge)?;
    if capacity != 0 && end > capacity {
        return Err(ScanError::EntriesTooLarge);
    }
    let mut array = alloc::vec![0u8; array_lbas * lba_bytes];
    let chunk_lbas = core::cmp::max(1, GPT_ENTRY_READ_CHUNK_BYTES / lba_bytes);
    let mut done = 0usize;
    while done < array_lbas {
        let n = core::cmp::min(chunk_lbas, array_lbas - done);
        let lba = header.partition_entries_lba + done as u64;
        let dst = &mut array[done * lba_bytes..(done + n) * lba_bytes];
        match dev.read(lba, n as u16, dst) {
            Ok(()) => {}
            Err(e) if n > 1 && e != BlockIoError::OutOfRange => {
                for k in 0..n {
                    dev.read(
                        lba + k as u64,
                        1,
                        &mut dst[k * lba_bytes..(k + 1) * lba_bytes],
                    )
                    .map_err(ScanError::EntriesRead)?;
                }
            }
            Err(e) => return Err(ScanError::EntriesRead(e)),
        }
        done += n;
    }
    Ok((array, array_bytes))
}

// ── finding and registering partitions ─────────────────────────────

/// `DISK_MAX_PARTS`: partition numbers stay below it.
const MAX_PARTITIONS: u32 = 256;

/// A partition a table describes.
struct Found {
    partno: u32,
    start: u64,
    blocks: u64,
    /// All but the filesystem UUID, which is read from the partition.
    metadata: PartitionMetadata,
}

/// The partitions a disk's table describes (`check_partition`).
struct PartitionTable {
    partitions: Vec<Found>,
    is_gpt: bool,
    /// Something Linux has a parser for, if maybe without a partition.
    known: bool,
}

fn read_table(disk: &dyn BlockDeviceSync) -> Result<PartitionTable, ScanError> {
    // A buffer of one block follows.
    if !crate::is_valid_block_size(disk.lba_size()) {
        return Err(ScanError::Mbr(BlockIoError::DriverError));
    }
    let lba_bytes = disk.lba_size() as usize;
    let mut sector0 = alloc::vec![0u8; lba_bytes];
    disk.read(0, 1, &mut sector0).map_err(ScanError::Mbr)?;
    let mbr = parse_mbr(&sector0).map_err(ScanError::MbrSignature)?;
    if !is_gpt_protective(&mbr) {
        let found = msdos::partitions(disk, &sector0, &mbr);
        return Ok(PartitionTable {
            known: found.is_some(),
            partitions: found.unwrap_or_default(),
            is_gpt: false,
        });
    }

    let mut sector1 = alloc::vec![0u8; lba_bytes];
    disk.read(GPT_PRIMARY_HEADER_LBA, 1, &mut sector1)
        .map_err(ScanError::Gpt)?;
    let header = parse_gpt_header(&sector1).map_err(ScanError::GptHeader)?;
    let (array, array_bytes) = read_gpt_entry_array(disk, &header)?;
    let entries = parse_gpt_partitions(
        &array[..array_bytes],
        header.partition_entry_size as usize,
        header.num_partition_entries as usize,
    );
    let capacity = disk.capacity();
    // Linux `is_pte_valid`: an entry reaching past the last LBA (or ending
    // before it starts) is not a partition. Skipped only when the device
    // reports a capacity.
    let partitions = (1..MAX_PARTITIONS)
        .zip(&entries)
        .filter(|(_, p)| !p.is_empty())
        .filter(|(_, p)| p.end_lba >= p.start_lba && (capacity == 0 || p.end_lba < capacity))
        .map(|(partno, p)| Found {
            partno,
            start: p.start_lba,
            blocks: p.sector_count(),
            // For root=PARTLABEL=… and root=PARTUUID=….
            metadata: PartitionMetadata {
                gpt_type_guid: format_guid(&p.type_guid),
                partlabel: p.name.clone(),
                partuuid: format_guid(&p.partition_guid),
                fs_uuid: String::new(),
            },
        })
        .collect();
    Ok(PartitionTable {
        partitions,
        is_gpt: true,
        known: true,
    })
}

/// The registry's `&'static` copy of a partition name. A disk's table is
/// read any number of times, so each name is kept once and for good: at most
/// [`MAX_PARTITIONS`] of them for each disk name.
fn interned(name: String) -> &'static str {
    static NAMES: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<&'static str>> =
        IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());
    let mut names = NAMES.lock();
    if let Some(known) = names.iter().copied().find(|known| *known == name) {
        return known;
    }
    let name = shared_static_str(&name);
    names.push(name);
    name
}

/// `found` as a partition of `disk`, called `{disk_name}p{partno}`.
fn window(parent: &TcbArc<dyn BlockDeviceSync>, disk_name: &str, found: Found) -> NewPartition {
    let Found {
        partno,
        start,
        blocks,
        mut metadata,
    } = found;
    let window = PartitionBlockDevice::new(parent.clone(), start, blocks);
    metadata.fs_uuid = discover_volume_uuid(&window).unwrap_or_default();
    NewPartition {
        name: interned(format!("{disk_name}p{partno}")),
        partno,
        window: TcbArc::new(window),
        metadata,
    }
}

/// [`window`]s for the partitions of a table (`blk_add_partition`): one that
/// starts past the end of the disk is left out, and one that ends there is
/// cut.
fn windows(
    parent: &TcbArc<dyn BlockDeviceSync>,
    disk_name: &str,
    table: Vec<Found>,
) -> Vec<NewPartition> {
    let capacity = parent.capacity();
    let mut out = Vec::with_capacity(table.len());
    for mut found in table {
        if capacity != 0 {
            if found.start >= capacity {
                continue;
            }
            found.blocks = found.blocks.min(capacity - found.start);
        }
        out.push(window(parent, disk_name, found));
    }
    out
}

/// Scan a parent block device for partitions and register each
/// as a child device under the registry, naming them
/// `{parent_name}p{n}` (1-indexed, matching Linux convention), in place of
/// those it had. Nothing changes when the table cannot be read.
pub fn scan_and_register_partitions(
    parent: TcbArc<dyn BlockDeviceSync>,
    parent_name: &str,
) -> Result<ScanReport, ScanError> {
    let PartitionTable {
        partitions, is_gpt, ..
    } = read_table(&*parent)?;
    let new = windows(&parent, parent_name, partitions);
    // By force: never refused.
    let change = registry::replace_partitions(parent_name, new, None).unwrap_or_default();
    log_partitions(parent_name, &change);
    Ok(ScanReport {
        registered: change.added.iter().map(|e| String::from(e.name)).collect(),
        is_gpt,
    })
}

fn log_partitions(disk: &str, change: &PartitionChange) {
    for added in &change.added {
        log_partition(disk, added.name, added.start, added.blocks);
    }
}

// ── changes on behalf of userspace ─────────────────────────────────

/// Why the partitions of a disk were not changed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PartitionError {
    /// No such disk or partition (ENXIO).
    NoDevice,
    /// A bad range or number (EINVAL).
    Invalid,
    /// A partition is in use, the ranges overlap, or the number is taken
    /// (EBUSY).
    Busy,
    /// `narf.disks` lets the partition be written for what it is, not what it
    /// would grow over (EPERM).
    Protected,
}

/// Read the partition table of the disk `entry` again and register
/// what it describes now (`BLKRRPART`, `bdev_disk_changed`). Refused while a
/// partition is in use. A disk without a table loses its partitions; so does
/// one whose first block cannot be read, and the error is in the result.
pub fn rescan(
    entry: &RegisteredBlockDevice,
) -> Result<(PartitionChange, Option<BlockIoError>), PartitionError> {
    let (disk, raw) = (entry.name, entry.raw_disk()?);
    registry::check_unheld(disk)?;
    // `bdev_disk_changed` reads nothing from a disk of no size.
    let read = (raw.capacity() != 0)
        .then(|| read_table(raw.as_ref()))
        .transpose();
    let (table, error) = match read {
        Ok(table) => (table, None),
        Err(ScanError::Mbr(error)) => (None, Some(error)),
        // `efi_partition` takes a GPT it cannot read for none.
        Err(_) => (None, None),
    };
    let known = table.as_ref().is_some_and(|table| table.known);
    let found = table.map_or_else(Vec::new, |table| table.partitions);
    let new = windows(raw, disk, found);
    let mut change = registry::replace_partitions(disk, new, Some(entry.dev_id))?;
    change.table = known;
    log_partitions(disk, &change);
    Ok((change, error))
}

/// Unregister the partitions of `disk`, whoever holds them: the disk is going
/// away.
pub fn drop_partitions(disk: &str) -> PartitionChange {
    registry::replace_partitions(disk, Vec::new(), None).unwrap_or_default()
}

/// `end` of `blocks` ones at `start`, which must lie on the disk.
fn on_disk(raw: &dyn BlockDeviceSync, start: u64, blocks: u64) -> Result<(), PartitionError> {
    match start.checked_add(blocks) {
        Some(end) if blocks != 0 && end <= raw.capacity() => Ok(()),
        _ => Err(PartitionError::Invalid),
    }
}

/// `BLKPG_ADD_PARTITION`: register partition `partno` of the disk `entry`, `blocks`
/// logical blocks from `start`. The table on the disk is not looked at.
pub fn add_partition(
    entry: &RegisteredBlockDevice,
    partno: u32,
    start: u64,
    blocks: u64,
) -> Result<PartitionChange, PartitionError> {
    let (disk, raw) = (entry.name, entry.raw_disk()?);
    on_disk(raw.as_ref(), start, blocks)?;
    if registry::partitions_overlap(disk, start, blocks) {
        return Err(PartitionError::Busy);
    }
    if !(1..MAX_PARTITIONS).contains(&partno) {
        return Err(PartitionError::Invalid);
    }
    let found = Found {
        partno,
        start,
        blocks,
        metadata: PartitionMetadata::default(),
    };
    let new = window(raw, disk, found);
    new.window.mark_unread();
    let change = registry::add_partition(disk, new, entry.dev_id)?;
    log_partitions(disk, &change);
    Ok(change)
}

/// `BLKPG_DEL_PARTITION`: unregister partition `partno` of the disk `entry`. Refused
/// while it is in use.
pub fn delete_partition(
    entry: &RegisteredBlockDevice,
    partno: u32,
) -> Result<PartitionChange, PartitionError> {
    registry::delete_partition(entry, partno)
}

/// `BLKPG_RESIZE_PARTITION`: give partition `partno` of the disk `entry`, which must
/// start at `start`, `blocks` logical blocks. It may be in use, as for
/// growing a mounted filesystem. One that is writable only because
/// [`crate::disk_policy`] singled it out does not grow.
pub fn resize_partition(
    entry: &RegisteredBlockDevice,
    partno: u32,
    start: u64,
    blocks: u64,
) -> Result<(), PartitionError> {
    registry::resize_partition(entry, partno, start, blocks)
}
