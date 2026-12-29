// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! exFAT directory node + file/dir ops.
//!
//! Clean-room. Directory walk reassembles the §7.4 file directory
//! entry + §7.6 stream extension + §7.7 file-name slots into one
//! logical "file"; `lookup_async` / `lookup_dir_async` /
//! `enumerate_async` all share the scanner. `read` honours the
//! §7.6.5 `NoFatChain` flag for contiguous extents and the
//! §7.6.9 `ValidDataLength` bound (bytes past it read as zero).
//!
//! Write support (`write` / `truncate` / `fallocate` / `create` /
//! `mkdir` / `unlink` / `rmdir` / `rename` / `rename_to` /
//! `set_times` / `set_perms`) runs under the volume write lock and
//! follows the publish ordering recorded in
//! `volume::write_barrier`: new clusters are zeroed and flushed
//! before the bitmap/FAT publish them, data is flushed before the
//! entry group that makes it reachable, and a group is tombstoned
//! and flushed before its clusters are freed. A power cut leaks
//! clusters; it never leaves a name pointing at freed or stale
//! space. Extending a `NoFatChain` stream converts it to a FAT
//! chain (the FAT entries for the existing extent are written and
//! flushed before the flag clears in the entry group). Directory
//! growth appends zeroed clusters and restamps the directory's
//! own stream length. Every content mutation bumps the entry's
//! page-cache generation before the bytes move (#681).
//!
//! The nodes of a file share its `FileId`, which knows where the
//! file's entry group is, through renames too. A node re-reads that
//! group under the write lock before operating, so two opens of one
//! file stay coherent. A file that is unlinked or replaced while it
//! is open has no entry group any more: the id has what the group
//! would say, and the clusters are freed when its last node goes.
//!
//! References:
//! - exFAT file system specification (Microsoft, 2019),
//!   §6.1 EntryType byte, §7.4 File Directory Entry, §7.6 Stream
//!   Extension Entry (§7.6.5 GeneralSecondaryFlags), §7.7 File
//!   Name Entry, §7.4 + §7.6 lookup semantics (compare on the
//!   up-cased name; the §7.6.8 NameHash is a fast-reject filter).
//!   <https://learn.microsoft.com/en-us/windows/win32/fileio/exfat-specification>

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use narf_block::BlockDevice;
use narf_filesystem::{DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, Mode, Stat};
use narf_lib::sync::IrqSafeSpinLock;

use super::dir::{
    entry_type, file_attr, finalize_set_checksum, name_hash, stream_flags, unix_ns_to_exfat,
    verify_set_checksum, ExfatTimes, FileDirectoryEntry, FileNameEntry, StreamExtensionEntry,
    DIR_ENTRY_SIZE, EXFAT_TZ_VALID, MAX_SEC, MIN_SEC,
};
use super::fat;
use super::mount_opts::ExfatOpts;
use super::volume::{ExfatVolume, FileId, Home, Place, Stream};
use narf_lib::tcb_arena::TcbArc;

/// One reassembled directory entry: the primary file entry plus
/// the stream extension and the decoded UTF-16 name.
#[derive(Debug, Clone)]
pub struct ExfatDirent {
    pub file: FileDirectoryEntry,
    pub stream: StreamExtensionEntry,
    pub name_utf16: Vec<u16>,
    /// Volume-wide index of the primary (§7.4) entry's 32-byte slot:
    /// `lba * entries_per_sector + slot`. See [`ExfatNode::ino`].
    pub slot_pos: u64,
    /// Slot index of the primary entry within its parent directory
    /// stream — where a mutation re-reads the group.
    pub entry_index: u32,
    /// First cluster of the parent directory.
    pub parent_first_cluster: u32,
}

impl ExfatDirent {
    pub fn is_directory(&self) -> bool {
        let attrs = self.file.file_attributes;
        (attrs & file_attr::DIRECTORY) != 0
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ExfatNodeState {
    pub first_cluster: u32,
    /// §7.6.12 DataLength: file size (allocated length for a
    /// fallocated file), directory stream length for a directory.
    pub data_length: u64,
    /// §7.6.9 ValidDataLength: bytes that hold real data.
    pub valid_data_length: u64,
    pub no_fat_chain: bool,
    /// Without the modification time, which is with the file's other times.
    pub stat: Stat,
    /// §7.4.4 FileAttributes as last read/written.
    pub attrs: u16,
}

impl ExfatNodeState {
    /// The root's, which no entry describes.
    pub(crate) fn root(first_cluster: u32, opts: &ExfatOpts) -> Self {
        Self {
            first_cluster,
            data_length: 0,
            valid_data_length: 0,
            no_fat_chain: false,
            stat: Stat {
                size: 0,
                blocks: 0,
                // `exfat_read_root`: `exfat_make_mode(sbi,
                // EXFAT_ATTR_SUBDIR, 0777)` — the root obeys `dmask`,
                // where a fixed 0555 left a `uid=`/`umask=` mount with
                // a root its owner could not write.
                mode: Mode {
                    file_type: FileType::Dir,
                    perms: opts.make_mode(false, true),
                },
                mtime_cycles: 0,
            },
            attrs: file_attr::DIRECTORY,
        }
    }
}

/// One node in the exFAT VFS surface — either the root directory
/// or a file/directory reached via lookup.
#[derive(Debug)]
pub struct ExfatNode<B: BlockDevice> {
    pub volume: TcbArc<ExfatVolume<B>>,
    /// What [`FileId::node`] has.
    pub state: Arc<IrqSafeSpinLock<ExfatNodeState>>,
    /// What every node of the file shares: where its entry is, its size and
    /// its times.
    file_id: Arc<FileId>,
    /// First clusters of this directory and its ancestors (root
    /// first) as its lookup found them, for refusing to rename a
    /// directory into its own subtree — exFAT directories carry no
    /// `..` entry to walk. `ExfatVolume::is_within` knows which of
    /// them moved since.
    ancestors: Vec<u32>,
}

pub(crate) const EXFAT_ROOT_INO: u64 = 1;
const MAX_DIR_SLOTS: u32 = 1 << 20;
const RENAME_NOREPLACE: u32 = 1;
const RENAME_EXCHANGE: u32 = 2;

fn io_err() -> FsError {
    FsError::Io(narf_block::BlockError::IOError)
}

/// A wall-clock time held to what exFAT can store, as `timestamp_truncate`
/// holds it to `s_time_min` and `s_time_max`.
fn clamp_ns(ns: narf_filesystem::WallNs) -> u64 {
    let (secs, nanos) = narf_filesystem::wall_ns_split(ns);
    match u64::try_from(secs) {
        Ok(s) if s >= MAX_SEC => MAX_SEC * 1_000_000_000,
        Ok(s) if s >= MIN_SEC => s * 1_000_000_000 + u64::from(nanos),
        _ => MIN_SEC * 1_000_000_000,
    }
}

/// `timestamp_truncate`: to `s_time_gran` too.
fn truncated(ns: narf_filesystem::WallNs) -> u64 {
    let ns = clamp_ns(ns);
    ns - ns % 10_000_000
}

/// `current_time`.
fn now_ns() -> u64 {
    truncated(narf_time::now_wall().as_nanos())
}

/// Put `times` into the entry at `home`, if there still is one. The caller
/// holds the volume's write lock.
pub(crate) async fn write_times_locked<B: BlockDevice + 'static>(
    volume: TcbArc<ExfatVolume<B>>,
    home: Home,
    times: ExfatTimes,
) -> Result<(), FsError> {
    volume.ensure_writable().await?;
    // Any node reads and writes the slots of any directory.
    let root = volume.boot.first_cluster_of_root_directory;
    let node = ExfatNode::new_root(volume, root);
    let (clusters, mut bytes) = match node.read_group(home).await {
        Err(FsError::NotFound) => return Ok(()),
        group => group?,
    };
    times.store(&mut bytes);
    finalize_set_checksum(&mut bytes);
    node.write_dir_bytes(&clusters, home.index, &bytes).await
}

impl<B: BlockDevice + 'static> ExfatNode<B> {
    /// Construct the root node from the volume's
    /// `first_cluster_of_root_directory`. The root has no
    /// containing dirent, so its size/attributes are synthetic.
    pub fn new_root(volume: TcbArc<ExfatVolume<B>>, first_cluster: u32) -> Self {
        let file_id = Arc::clone(&volume.root_id);
        Self {
            volume,
            state: file_id.node(),
            file_id,
            ancestors: vec![first_cluster],
        }
    }

    /// Construct a child node from a reassembled dirent. `parent`
    /// supplies the parent stream identity and ancestor chain. The caller
    /// holds the write lock.
    fn from_dirent(parent: &Self, dirent: &ExfatDirent) -> Self {
        let volume = parent.volume.clone();
        let mut ancestors = parent.ancestors.clone();
        if dirent.is_directory() && dirent.stream.first_cluster >= 2 {
            ancestors.push(dirent.stream.first_cluster);
        }
        let (parent_no_fat_chain, parent_data_length) = {
            let g = parent.state.lock();
            (g.no_fat_chain, g.data_length)
        };
        let home = Home {
            first_cluster: dirent.parent_first_cluster,
            no_fat_chain: parent_no_fat_chain,
            data_length: parent_data_length,
            index: dirent.entry_index,
        };
        let times = ExfatTimes::from_entry(&dirent.file, volume.tz_offset_min);
        let state = Stream::from_entry(&dirent.file, &dirent.stream)
            .node_state(volume.bytes_per_sector, &volume.opts);
        let file_id = volume.file_id(dirent.slot_pos, home, state, times);
        Self {
            volume,
            state: file_id.node(),
            file_id,
            ancestors,
        }
    }

    fn key(&self) -> narf_filesystem::InodeKey {
        use narf_filesystem::InodeKey;
        InodeKey {
            dev: 0,
            space: InodeKey::stand_in([Arc::as_ptr(&self.file_id) as usize as u64, 0, 0]),
            ino: 1,
        }
    }

    /// Make what the file's entry says the state of the file. The caller holds
    /// the write lock.
    fn apply_stream(&self, stream: Stream) {
        *self.state.lock() = stream.node_state(self.volume.bytes_per_sector, &self.volume.opts);
    }

    /// Device plus exact times (`exfat_getattr`).
    fn attrs(&self) -> narf_filesystem::InodeAttrs {
        let t = self.file_id.times();
        narf_filesystem::InodeAttrs {
            dev: self.volume.dev,
            atime_ns: t.shown_atime().into(),
            ctime_ns: t.ctime_ns.into(),
            mtime_ns: t.mtime_ns.into(),
            has_times: true,
            // `clear_nlink`. The links that it had are not tracked.
            tracked: self.file_id.is_removed(),
            nlink: 0,
            ..Default::default()
        }
    }

    /// `st_ino`. Linux (fs/exfat) numbers the root `EXFAT_ROOT_INO` = 1
    /// and finds every other inode by `i_pos` — where its file entry sits
    /// (`exfat_make_i_pos`: parent dir cluster << 32 | entry index) —
    /// giving it an `iunique` number while it stays cached. NARF has no
    /// inode cache, so it reports the entry's position itself (the
    /// volume-wide slot index of its primary entry): unique per file,
    /// the same on every lookup, and never 0 or 1 (the boot region
    /// precedes the cluster heap). It moves with a rename, and a file that is
    /// removed while it is open gets another one, as its slot can be another
    /// file's.
    fn inode_number(&self) -> u64 {
        match self.file_id.place() {
            Place::Root => EXFAT_ROOT_INO,
            Place::At { slot, .. } => slot,
            Place::Removed { ino, .. } => ino,
        }
    }

    fn is_dir(&self) -> bool {
        self.state.lock().stat.mode.file_type == FileType::Dir
    }
}

// ── Byte-layout helpers — mirror the FAT driver's pattern ───────────

fn read_file_entry(slot: &[u8; DIR_ENTRY_SIZE]) -> FileDirectoryEntry {
    // SAFETY: §7.4 — 32-byte packed primary entry in a heap buffer
    // we own; the type byte was confirmed by the caller.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    unsafe { core::ptr::read_unaligned(slot.as_ptr() as *const FileDirectoryEntry) }
}

fn read_stream_entry(slot: &[u8; DIR_ENTRY_SIZE]) -> StreamExtensionEntry {
    // SAFETY: §7.6 — 32-byte packed stream extension entry; same
    // packed-layout argument as `read_file_entry`.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    unsafe { core::ptr::read_unaligned(slot.as_ptr() as *const StreamExtensionEntry) }
}

fn read_filename_entry(slot: &[u8; DIR_ENTRY_SIZE]) -> FileNameEntry {
    // SAFETY: §7.7 — 32-byte packed file-name entry; same packed-
    // layout argument as `read_file_entry`.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    unsafe { core::ptr::read_unaligned(slot.as_ptr() as *const FileNameEntry) }
}

impl Stream {
    fn from_entry(file: &FileDirectoryEntry, stream: &StreamExtensionEntry) -> Self {
        Self {
            attrs: file.file_attributes,
            first_cluster: stream.first_cluster,
            data_length: stream.data_length,
            valid_data_length: stream.valid_data_length,
            no_fat_chain: stream.general_secondary_flags & stream_flags::NO_FAT_CHAIN != 0,
        }
    }

    pub(crate) fn node_state(self, bytes_per_sector: u32, opts: &ExfatOpts) -> ExfatNodeState {
        let is_dir = self.attrs & file_attr::DIRECTORY != 0;
        ExfatNodeState {
            first_cluster: self.first_cluster,
            data_length: self.data_length,
            valid_data_length: self.valid_data_length,
            no_fat_chain: self.no_fat_chain,
            stat: Stat {
                size: if is_dir && opts.zero_size_dir {
                    0
                } else {
                    self.data_length
                },
                blocks: self.data_length.div_ceil(u64::from(bytes_per_sector)),
                mode: Mode {
                    file_type: if is_dir {
                        FileType::Dir
                    } else {
                        FileType::File
                    },
                    // `exfat_fill_inode`: `exfat_make_mode(sbi, info->attr,
                    // 0777)`. The flat 0666/0444 this replaces ignored every
                    // mask and umask the mount was given.
                    perms: opts.make_mode(self.attrs & file_attr::READ_ONLY != 0, is_dir),
                },
                mtime_cycles: 0,
            },
            attrs: self.attrs,
        }
    }
}

/// One validated entry group inside a directory slot stream.
struct ParsedGroup {
    index: u32,
    slots: u32,
    file: FileDirectoryEntry,
    stream: StreamExtensionEntry,
    name_utf16: Vec<u16>,
}

impl ParsedGroup {
    fn is_directory(&self) -> bool {
        self.file.file_attributes & file_attr::DIRECTORY != 0
    }
}

/// Validate and reassemble every file group in a directory's slot
/// stream. Torn or structurally impossible groups (bad secondary
/// count, missing stream/name slots, lengths or first cluster out
/// of range, SetChecksum mismatch — #3687) are skipped, never
/// surfaced as files pointing at the wrong chain.
fn parse_groups(slots: &[[u8; DIR_ENTRY_SIZE]], cluster_count: u32) -> Vec<ParsedGroup> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < slots.len() {
        let etype = slots[i][0];
        if etype == entry_type::END_OF_DIRECTORY {
            break;
        }
        if etype != entry_type::FILE {
            i += 1;
            continue;
        }
        let file = read_file_entry(&slots[i]);
        let secondary = u32::from(file.secondary_count);
        let total = 1 + secondary as usize;
        if secondary < 2 || i + total > slots.len() {
            i += 1;
            continue;
        }
        if slots[i + 1][0] != entry_type::STREAM_EXTENSION {
            i += 1;
            continue;
        }
        let stream = read_stream_entry(&slots[i + 1]);
        let name_length = usize::from(stream.name_length);
        let expected_secondaries = 1 + (name_length as u32).div_ceil(15);
        let cluster_ok = stream.data_length == 0
            || (stream.first_cluster >= 2 && stream.first_cluster <= cluster_count + 1);
        let mut group: Vec<u8> = Vec::with_capacity(total * DIR_ENTRY_SIZE);
        for slot in &slots[i..i + total] {
            group.extend_from_slice(slot);
        }
        let mut name_utf16: Vec<u16> = Vec::with_capacity(name_length);
        let mut names_ok = true;
        for s in 0..(secondary as usize - 1) {
            let slot = &slots[i + 2 + s];
            if slot[0] != entry_type::FILE_NAME {
                names_ok = false;
                break;
            }
            let entry = read_filename_entry(slot);
            let take = name_length.saturating_sub(name_utf16.len()).min(15);
            let file_name = entry.file_name;
            name_utf16.extend_from_slice(&file_name[..take]);
        }
        if secondary != expected_secondaries
            || !names_ok
            || name_utf16.len() != name_length
            || stream.valid_data_length > stream.data_length
            || !cluster_ok
            || !verify_set_checksum(&group)
        {
            i += 1;
            continue;
        }
        out.push(ParsedGroup {
            index: i as u32,
            slots: total as u32,
            file,
            stream,
            name_utf16,
        });
        i += total;
    }
    out
}

/// Build a complete entry group (§7.4 + §7.6 + §7.7) with its
/// SetChecksum finalised, ready to splice into a directory.
#[allow(clippy::too_many_arguments)]
fn build_group(
    upcase: &super::upcase::UpcaseTable,
    name_utf16: &[u16],
    attrs: u16,
    first_cluster: u32,
    data_length: u64,
    valid_data_length: u64,
    no_fat_chain: bool,
    create_ns: u64,
    modified_ns: u64,
    accessed_ns: u64,
) -> Vec<u8> {
    let name_slots = name_utf16.len().div_ceil(15);
    let mut group = vec![0u8; (2 + name_slots) * DIR_ENTRY_SIZE];
    group[0] = entry_type::FILE;
    group[1] = (1 + name_slots) as u8;
    group[4..6].copy_from_slice(&attrs.to_le_bytes());
    let (create_ts, create_cs) = unix_ns_to_exfat(create_ns);
    let (mod_ts, mod_cs) = unix_ns_to_exfat(modified_ns);
    let (acc_ts, _) = unix_ns_to_exfat(accessed_ns);
    group[8..12].copy_from_slice(&create_ts.to_le_bytes());
    group[12..16].copy_from_slice(&mod_ts.to_le_bytes());
    group[16..20].copy_from_slice(&acc_ts.to_le_bytes());
    group[20] = create_cs;
    group[21] = mod_cs;
    group[22] = EXFAT_TZ_VALID;
    group[23] = EXFAT_TZ_VALID;
    group[24] = EXFAT_TZ_VALID;

    let stream_off = DIR_ENTRY_SIZE;
    group[stream_off] = entry_type::STREAM_EXTENSION;
    group[stream_off + 1] = stream_flags::ALLOCATION_POSSIBLE
        | if no_fat_chain {
            stream_flags::NO_FAT_CHAIN
        } else {
            0
        };
    group[stream_off + 3] = name_utf16.len() as u8;
    let hash = name_hash(&upcase.upcase(name_utf16));
    group[stream_off + 4..stream_off + 6].copy_from_slice(&hash.to_le_bytes());
    group[stream_off + 8..stream_off + 16].copy_from_slice(&valid_data_length.to_le_bytes());
    group[stream_off + 20..stream_off + 24].copy_from_slice(&first_cluster.to_le_bytes());
    group[stream_off + 24..stream_off + 32].copy_from_slice(&data_length.to_le_bytes());

    for (slot, chunk) in name_utf16.chunks(15).enumerate() {
        let off = (2 + slot) * DIR_ENTRY_SIZE;
        group[off] = entry_type::FILE_NAME;
        for (j, &cu) in chunk.iter().enumerate() {
            group[off + 2 + j * 2..off + 4 + j * 2].copy_from_slice(&cu.to_le_bytes());
        }
    }
    finalize_set_checksum(&mut group);
    group
}

/// Validate a name for creation/rename the way Linux exFAT does:
/// 1..=255 UTF-16 units, none of the reserved characters, no
/// control characters, not `.`/`..`, and no trailing dot or space
/// unless the mount set `keep_last_dots`.
fn validate_name(name: &str, keep_last_dots: bool) -> Result<Vec<u16>, FsError> {
    let utf16: Vec<u16> = name.encode_utf16().collect();
    if utf16.is_empty() {
        return Err(FsError::InvalidData);
    }
    if utf16.len() > 255 {
        return Err(FsError::NameTooLong);
    }
    if name == "." || name == ".." {
        return Err(FsError::InvalidData);
    }
    for &cu in &utf16 {
        if cu < 0x20
            || matches!(
                cu,
                0x22 | 0x2A | 0x2F | 0x3A | 0x3C | 0x3E | 0x3F | 0x5C | 0x7C
            )
        {
            return Err(FsError::InvalidData);
        }
    }
    if !keep_last_dots && (name.ends_with('.') || name.ends_with(' ')) {
        return Err(FsError::InvalidData);
    }
    Ok(utf16)
}

// ── Directory slot stream I/O ───────────────────────────────────────

impl<B: BlockDevice + 'static> ExfatNode<B> {
    fn slots_per_cluster(&self) -> u32 {
        self.volume.bytes_per_cluster / DIR_ENTRY_SIZE as u32
    }

    /// Volume-wide slot position (`st_ino` space) of slot `index`
    /// in a directory occupying `clusters`.
    fn slot_pos(&self, clusters: &[u32], index: u32) -> u64 {
        let spc = self.slots_per_cluster();
        let cluster = clusters[(index / spc) as usize];
        let within = index % spc;
        let entries_per_sector = u64::from(self.volume.bytes_per_sector) / DIR_ENTRY_SIZE as u64;
        let lba =
            self.volume.first_sector_of_cluster(cluster) + u64::from(within) / entries_per_sector;
        lba * entries_per_sector + u64::from(within) % entries_per_sector
    }

    /// Where the entry at `index` in this directory is.
    fn home_of(&self, index: u32) -> Home {
        let g = self.state.lock();
        Home {
            first_cluster: g.first_cluster,
            no_fat_chain: g.no_fat_chain,
            data_length: g.data_length,
            index,
        }
    }

    /// Read a directory's whole slot stream. Bounded by
    /// `MAX_DIR_SLOTS` against corrupt chains.
    async fn read_dir_slots(
        &self,
        first_cluster: u32,
        no_fat_chain: bool,
        data_length: u64,
    ) -> Result<(Vec<u32>, Vec<[u8; DIR_ENTRY_SIZE]>), FsError> {
        let clusters = self
            .volume
            .chain_clusters(first_cluster, no_fat_chain, data_length)
            .await?;
        let total_slots = (clusters.len() as u32)
            .checked_mul(self.slots_per_cluster())
            .filter(|&n| n <= MAX_DIR_SLOTS)
            .ok_or_else(io_err)?;
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(total_slots as usize)
            .map_err(|_| FsError::OutOfMemory)?;
        slots.resize(total_slots as usize, [0u8; DIR_ENTRY_SIZE]);
        let lbs = self.volume.bytes_per_sector as usize;
        let mut sector = vec![0u8; lbs];
        for (ci, &cluster) in clusters.iter().enumerate() {
            let base_lba = self.volume.first_sector_of_cluster(cluster);
            for s in 0..self.volume.sectors_per_cluster {
                self.volume
                    .read_sector(base_lba + u64::from(s), &mut sector)
                    .await?;
                let first_slot =
                    ci * self.slots_per_cluster() as usize + s as usize * (lbs / DIR_ENTRY_SIZE);
                for (j, chunk) in sector.chunks_exact(DIR_ENTRY_SIZE).enumerate() {
                    slots[first_slot + j].copy_from_slice(chunk);
                }
            }
        }
        Ok((clusters, slots))
    }

    /// Write raw bytes over consecutive slots starting at `index`,
    /// read-modify-writing each sector touched so neighbouring
    /// groups in the sector survive.
    async fn write_dir_bytes(
        &self,
        clusters: &[u32],
        index: u32,
        bytes: &[u8],
    ) -> Result<(), FsError> {
        let lbs = self.volume.bytes_per_sector as usize;
        let entries_per_sector = (lbs / DIR_ENTRY_SIZE) as u32;
        let spc = self.slots_per_cluster();
        let mut done = 0usize;
        let mut slot = index;
        while done < bytes.len() {
            let cluster = clusters[(slot / spc) as usize];
            let within = slot % spc;
            let lba = self.volume.first_sector_of_cluster(cluster)
                + u64::from(within / entries_per_sector);
            let off = (within % entries_per_sector) as usize * DIR_ENTRY_SIZE;
            let n = (bytes.len() - done).min(lbs - off);
            let mut sector = vec![0u8; lbs];
            self.volume.read_sector(lba, &mut sector).await?;
            sector[off..off + n].copy_from_slice(&bytes[done..done + n]);
            self.volume.write_sector(lba, &sector).await?;
            done += n;
            slot += (n / DIR_ENTRY_SIZE) as u32;
        }
        Ok(())
    }

    /// This node's own directory slot stream (for a directory node).
    async fn own_dir_slots(&self) -> Result<(Vec<u32>, Vec<[u8; DIR_ENTRY_SIZE]>), FsError> {
        let (first, no_fat, len) = {
            let g = self.state.lock();
            (g.first_cluster, g.no_fat_chain, g.data_length)
        };
        self.read_dir_slots(first, no_fat, len).await
    }

    fn groups_in(&self, slots: &[[u8; DIR_ENTRY_SIZE]]) -> Vec<ParsedGroup> {
        parse_groups(slots, self.volume.boot.cluster_count)
    }

    fn find_group<'a>(
        &self,
        groups: &'a [ParsedGroup],
        name_utf16: &[u16],
    ) -> Option<&'a ParsedGroup> {
        let needle = self.volume.upcase.upcase(name_utf16);
        let hash = name_hash(&needle);
        groups.iter().find(|g| {
            g.stream.name_hash == hash
                && self
                    .volume
                    .upcase
                    .equal_ignoring_case(&self.volume.upcase.upcase(&g.name_utf16), &needle)
        })
    }

    fn dirent_of(
        &self,
        clusters: &[u32],
        parent_first_cluster: u32,
        group: &ParsedGroup,
    ) -> ExfatDirent {
        ExfatDirent {
            file: group.file,
            stream: group.stream,
            name_utf16: group.name_utf16.clone(),
            slot_pos: self.slot_pos(clusters, group.index),
            entry_index: group.index,
            parent_first_cluster,
        }
    }

    /// Re-read this node's entry group from its parent directory
    /// and fold it into state. A removed file has none, and the id
    /// says what it would. The root just restamps its stream
    /// length from its chain. A directory that was removed fails
    /// `NotFound` (`IS_DEADDIR`). Caller holds the write lock.
    async fn refresh_locked(&self) -> Result<(), FsError> {
        if self.file_id.is_removed() && self.is_dir() {
            return Err(FsError::NotFound);
        }
        self.refresh_attrs_locked().await
    }

    /// [`Self::refresh_locked`] for what a removed directory still has.
    async fn refresh_attrs_locked(&self) -> Result<(), FsError> {
        match self.file_id.place() {
            Place::Root => {
                let first = self.state.lock().first_cluster;
                let clusters = self.volume.chain_clusters(first, false, 0).await?;
                let mut g = self.state.lock();
                g.data_length = clusters.len() as u64 * u64::from(self.volume.bytes_per_cluster);
                g.valid_data_length = g.data_length;
            }
            Place::At { home, .. } => {
                let (_, bytes) = self.read_group(home).await?;
                let slot = |n: usize| {
                    let at = n * DIR_ENTRY_SIZE;
                    bytes[at..at + DIR_ENTRY_SIZE].try_into().unwrap()
                };
                self.apply_stream(Stream::from_entry(
                    &read_file_entry(slot(0)),
                    &read_stream_entry(slot(1)),
                ));
            }
            Place::Removed { stream, .. } => self.apply_stream(stream),
        }
        Ok(())
    }

    /// The slots of the entry group at `home`, with the clusters of its
    /// directory up to there. `NotFound` if there is none.
    async fn read_group(&self, home: Home) -> Result<(Vec<u32>, Vec<u8>), FsError> {
        // One file entry, one stream extension and 17 file names.
        const MAX_GROUP_SLOTS: u32 = 19;
        let end = u64::from(home.index + MAX_GROUP_SLOTS) * DIR_ENTRY_SIZE as u64;
        let length = match home.data_length {
            0 => end,
            length => length.min(end),
        };
        let clusters = self
            .volume
            .chain_clusters(home.first_cluster, home.no_fat_chain, length)
            .await?;
        let spc = self.slots_per_cluster();
        let total = clusters.len() as u32 * spc;
        let count = total.saturating_sub(home.index).min(MAX_GROUP_SLOTS);
        let mut slots = Vec::new();
        let mut sector = vec![0u8; self.volume.bytes_per_sector as usize];
        let entries_per_sector = (sector.len() / DIR_ENTRY_SIZE) as u32;
        for slot in home.index..home.index + count {
            let within = slot % spc;
            if slots.is_empty() || within % entries_per_sector == 0 {
                let cluster = clusters[(slot / spc) as usize];
                let lba = self.volume.first_sector_of_cluster(cluster)
                    + u64::from(within / entries_per_sector);
                self.volume.read_sector(lba, &mut sector).await?;
            }
            let at = (within % entries_per_sector) as usize * DIR_ENTRY_SIZE;
            let mut entry = [0u8; DIR_ENTRY_SIZE];
            entry.copy_from_slice(&sector[at..at + DIR_ENTRY_SIZE]);
            slots.push(entry);
        }
        let groups = self.groups_in(&slots);
        let group = groups
            .first()
            .filter(|group| group.index == 0)
            .ok_or(FsError::NotFound)?;
        let bytes = slots[..group.slots as usize].concat();
        Ok((clusters, bytes))
    }

    /// Rewrite this node's entry group in its parent directory
    /// from current state, times included, and
    /// flush the directory. This is the publish step: callers
    /// flush data and allocation metadata first.
    async fn publish_entry_locked(&self) -> Result<(), FsError> {
        let stream = {
            let g = self.state.lock();
            Stream {
                attrs: g.attrs,
                first_cluster: g.first_cluster,
                data_length: g.data_length,
                valid_data_length: g.valid_data_length,
                no_fat_chain: g.no_fat_chain,
            }
        };
        let home = match self.file_id.place() {
            Place::Root => return Ok(()), // no entry to publish
            Place::At { home, .. } => home,
            Place::Removed { .. } => {
                self.file_id.set_removed_stream(stream);
                return Ok(());
            }
        };
        let (clusters, mut bytes) = self.read_group(home).await?;
        let Stream {
            attrs,
            first_cluster: first,
            data_length: data_len,
            valid_data_length: valid_len,
            no_fat_chain: no_fat,
        } = stream;
        bytes[4..6].copy_from_slice(&attrs.to_le_bytes());
        self.file_id.take_times().store(&mut bytes);
        let stream_off = DIR_ENTRY_SIZE;
        bytes[stream_off + 1] = stream_flags::ALLOCATION_POSSIBLE
            | if no_fat {
                stream_flags::NO_FAT_CHAIN
            } else {
                0
            };
        bytes[stream_off + 8..stream_off + 16].copy_from_slice(&valid_len.to_le_bytes());
        bytes[stream_off + 20..stream_off + 24].copy_from_slice(&first.to_le_bytes());
        bytes[stream_off + 24..stream_off + 32].copy_from_slice(&data_len.to_le_bytes());
        finalize_set_checksum(&mut bytes);
        let written = async {
            self.write_dir_bytes(&clusters, home.index, &bytes).await?;
            self.volume.sync_flush().await
        }
        .await;
        if written.is_err() {
            self.file_id.times_not_written();
        }
        written
    }

    /// The data changed now (`file_update_time`), or for a directory its
    /// names. The caller writes the entry.
    fn modified(&self) {
        let now = now_ns();
        self.file_id.change_times(|times| times.modify(now));
    }

    /// Restamp this directory's own mtime after a child is created or
    /// renamed (Linux updates the parent on each).
    async fn touch_dir_locked(&self) {
        self.modified();
        let _ = self.publish_entry_locked().await;
    }

    /// The same after one is removed, which moves the access time too
    /// (`exfat_unlink`, `exfat_rmdir`).
    async fn touch_dir_removed_locked(&self, now: u64) {
        self.file_id.change_times(|times| times.init(now));
        let _ = self.publish_entry_locked().await;
    }

    /// Convert a `NoFatChain` extent to a FAT chain in place:
    /// write the FAT links for the existing clusters and flush.
    /// The caller clears the flag by publishing the entry after.
    async fn convert_no_fat_chain_locked(&self, clusters: &[u32]) -> Result<(), FsError> {
        for (i, &cluster) in clusters.iter().enumerate() {
            let value = if i + 1 == clusters.len() {
                fat::FAT_END_OF_CHAIN
            } else {
                clusters[i + 1]
            };
            self.volume.write_fat_entry(cluster, value).await?;
        }
        self.volume.sync_flush().await
    }

    /// Ensure this node's stream has at least `needed` clusters,
    /// allocating (zeroed, flushed, bitmap/FAT published) and
    /// linking any shortfall. Returns the full cluster list.
    /// State's `first_cluster`/`no_fat_chain` are updated; the
    /// entry group is *not* published — the caller writes data,
    /// flushes, then publishes.
    async fn extend_chain_locked(&self, needed: u32) -> Result<Vec<u32>, FsError> {
        let (first, no_fat, data_len) = {
            let g = self.state.lock();
            (g.first_cluster, g.no_fat_chain, g.data_length)
        };
        let mut clusters = if first >= 2 {
            self.volume.chain_clusters(first, no_fat, data_len).await?
        } else {
            Vec::new()
        };
        if (clusters.len() as u32) >= needed {
            return Ok(clusters);
        }
        let shortfall = needed - clusters.len() as u32;
        if shortfall > self.volume.boot.cluster_count {
            return Err(FsError::NoSpace);
        }
        // Before anything is allocated on the disk.
        clusters
            .try_reserve(shortfall as usize)
            .map_err(|_| FsError::OutOfMemory)?;
        let new_clusters = self.volume.alloc_cluster_list(shortfall).await?;
        if clusters.is_empty() {
            self.state.lock().first_cluster = new_clusters[0];
        } else {
            if no_fat {
                self.convert_no_fat_chain_locked(&clusters).await?;
            }
            let last = *clusters.last().unwrap();
            self.volume.write_fat_entry(last, new_clusters[0]).await?;
            self.volume.sync_flush().await?;
        }
        {
            let mut g = self.state.lock();
            g.no_fat_chain = false;
        }
        clusters.extend_from_slice(&new_clusters);
        Ok(clusters)
    }

    /// Free every cluster of this node's stream past `keep`
    /// clusters. The caller has already published the shrunken
    /// entry (or tombstoned it) and flushed, so a cut here leaks
    /// rather than dangles.
    async fn free_tail_locked(
        &self,
        keep: u32,
        first: u32,
        no_fat: bool,
        data_len: u64,
    ) -> Result<(), FsError> {
        if first < 2 {
            return Ok(());
        }
        let clusters = self.volume.chain_clusters(first, no_fat, data_len).await?;
        if (clusters.len() as u32) <= keep {
            return Ok(());
        }
        let tail = &clusters[keep as usize..];
        if keep > 0 && !no_fat {
            // Cut the retained chain before freeing the tail.
            self.volume
                .write_fat_entry(clusters[keep as usize - 1], fat::FAT_END_OF_CHAIN)
                .await?;
            self.volume.sync_flush().await?;
        }
        self.volume.free_cluster_list(tail).await
    }

    /// Write `buf` at `offset` into the stream occupying
    /// `clusters`, sector read-modify-write. Returns bytes landed.
    async fn write_stream_locked(
        &self,
        clusters: &[u32],
        offset: u64,
        buf: &[u8],
    ) -> Result<usize, FsError> {
        let lbs = u64::from(self.volume.bytes_per_sector);
        let bpc = u64::from(self.volume.bytes_per_cluster);
        let mut written = 0usize;
        while written < buf.len() {
            let pos = offset + written as u64;
            let cluster = clusters[(pos / bpc) as usize];
            let within = pos % bpc;
            let lba = self.volume.first_sector_of_cluster(cluster) + within / lbs;
            let off = (within % lbs) as usize;
            let n = (buf.len() - written).min(lbs as usize - off);
            let mut sector = vec![0u8; lbs as usize];
            if n < lbs as usize {
                self.volume.read_sector(lba, &mut sector).await?;
            }
            sector[off..off + n].copy_from_slice(&buf[written..written + n]);
            self.volume.write_sector(lba, &sector).await?;
            written += n;
        }
        Ok(written)
    }

    /// Zero `[start, end)` of the stream occupying `clusters`.
    async fn zero_stream_locked(
        &self,
        clusters: &[u32],
        start: u64,
        end: u64,
    ) -> Result<(), FsError> {
        if end <= start {
            return Ok(());
        }
        let zeros = vec![0u8; self.volume.bytes_per_sector as usize];
        let mut pos = start;
        while pos < end {
            let n = ((end - pos) as usize).min(zeros.len());
            self.write_stream_locked(clusters, pos, &zeros[..n]).await?;
            pos += n as u64;
        }
        Ok(())
    }

    /// Grow this directory by `extra` zeroed clusters, linking
    /// them into its chain and restamping its own stream length.
    async fn grow_dir_locked(&self, extra: u32) -> Result<(), FsError> {
        let (first, no_fat, data_len) = {
            let g = self.state.lock();
            (g.first_cluster, g.no_fat_chain, g.data_length)
        };
        let existing = self.volume.chain_clusters(first, no_fat, data_len).await?;
        let needed = existing.len() as u32 + extra;
        let clusters = self.extend_chain_locked(needed).await?;
        {
            let mut g = self.state.lock();
            g.data_length = clusters.len() as u64 * u64::from(self.volume.bytes_per_cluster);
            g.valid_data_length = g.data_length;
            if !matches!(self.file_id.place(), Place::Root) && !self.volume.opts.zero_size_dir {
                g.stat.size = g.data_length;
            }
        }
        self.publish_entry_locked().await
    }

    /// Find a run of `needed` free slots in this directory,
    /// growing it until one fits. A run that reaches the end of
    /// the stream must also leave room for the end-of-directory
    /// terminator slot after the group.
    async fn dir_capacity_locked(
        &self,
        needed: u32,
    ) -> Result<(Vec<u32>, Vec<[u8; DIR_ENTRY_SIZE]>, u32), FsError> {
        loop {
            let (clusters, slots) = self.own_dir_slots().await?;
            let mut run_start: Option<u32> = None;
            let mut run_len: u32 = 0;
            let mut found: Option<u32> = None;
            for (i, slot) in slots.iter().enumerate() {
                let etype = slot[0];
                let free =
                    etype == entry_type::END_OF_DIRECTORY || (etype & entry_type::IN_USE_MASK) == 0;
                if free {
                    if run_start.is_none() {
                        run_start = Some(i as u32);
                        run_len = 0;
                    }
                    run_len += 1;
                    let reaches_end = i + 1 == slots.len();
                    if run_len >= needed && (!reaches_end || run_len > needed) {
                        found = run_start;
                        break;
                    }
                } else {
                    run_start = None;
                    run_len = 0;
                }
            }
            if let Some(index) = found {
                return Ok((clusters, slots, index));
            }
            // Grow by enough clusters to hold the group plus its
            // terminator, then rescan.
            let spc = self.slots_per_cluster();
            let extra = (needed + 1).div_ceil(spc).max(1);
            self.grow_dir_locked(extra).await?;
        }
    }

    /// Splice a built group into this directory at `index`,
    /// writing the end-of-directory terminator after it when the
    /// following slot is free, then flush.
    async fn splice_group_locked(
        &self,
        clusters: &[u32],
        slots: &[[u8; DIR_ENTRY_SIZE]],
        index: u32,
        group: &[u8],
    ) -> Result<(), FsError> {
        let _ = slots;
        self.write_dir_bytes(clusters, index, group).await?;
        // No terminator write: capacity reserved a slot past the
        // group when the free run reached the stream end, and that
        // slot is already the 0x00 terminator; writing one over a
        // tombstone slot mid-stream would hide later entries.
        self.volume.sync_flush().await
    }

    /// Tombstone the group at `index` (clear every InUse bit) and
    /// flush, so the name is durably gone before its clusters are
    /// freed.
    async fn tombstone_group_locked(
        &self,
        clusters: &[u32],
        slots: &[[u8; DIR_ENTRY_SIZE]],
        index: u32,
        count: u32,
    ) -> Result<(), FsError> {
        let mut bytes: Vec<u8> = Vec::with_capacity(count as usize * DIR_ENTRY_SIZE);
        for slot in &slots[index as usize..(index + count) as usize] {
            let mut copy = *slot;
            copy[0] &= !entry_type::IN_USE_MASK;
            if copy[0] == 0 {
                copy[0] = 0x05; // deleted file entry type, not the terminator
            }
            bytes.extend_from_slice(&copy);
        }
        self.write_dir_bytes(clusters, index, &bytes).await?;
        self.volume.sync_flush().await
    }
}

// ── File mutation ───────────────────────────────────────────────────

impl<B: BlockDevice + 'static> ExfatNode<B> {
    async fn write_locked(&self, offset: u64, buf: &[u8]) -> Result<usize, FsError> {
        self.refresh_locked().await?;
        if self.is_dir() {
            return Err(FsError::IsADirectory);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        self.volume.ensure_writable().await?;
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or(FsError::FileTooLarge)?;
        let bpc = u64::from(self.volume.bytes_per_cluster);
        let needed = u32::try_from(end.div_ceil(bpc)).map_err(|_| FsError::FileTooLarge)?;
        self.modified();
        // Bump before the bytes move (#681).
        self.volume.bump_file_generation(&self.file_id);
        let (old_data, old_valid) = {
            let g = self.state.lock();
            (g.data_length, g.valid_data_length)
        };
        let clusters = self.extend_chain_locked(needed).await?;
        // Zero any gap between the old valid end and this write so
        // stale cluster bytes never become file content.
        if offset > old_valid {
            self.zero_stream_locked(&clusters, old_valid, offset)
                .await?;
        }
        let written = match self.write_stream_locked(&clusters, offset, buf).await {
            Ok(n) => n,
            Err(e) => {
                // Publish the (possibly new) head and the zeroed
                // gap before reporting the error, so allocated
                // clusters are never orphaned from the entry.
                {
                    let mut g = self.state.lock();
                    if offset > old_valid {
                        g.data_length = g.data_length.max(offset);
                        g.valid_data_length = g.valid_data_length.max(offset);
                        g.stat.size = g.data_length;
                    }
                }
                let _ = self.publish_entry_locked().await;
                return Err(e);
            }
        };
        self.volume.sync_flush().await?;
        {
            let mut g = self.state.lock();
            g.data_length = old_data.max(end);
            g.valid_data_length = old_valid.max(end);
            g.attrs |= file_attr::ARCHIVE;
            g.stat.size = g.data_length;
            g.stat.blocks = g
                .data_length
                .div_ceil(u64::from(self.volume.bytes_per_sector));
        }
        self.publish_entry_locked().await?;
        Ok(written)
    }

    async fn truncate_locked(&self, len: u64) -> Result<(), FsError> {
        self.refresh_locked().await?;
        if self.is_dir() {
            return Err(FsError::IsADirectory);
        }
        self.volume.ensure_writable().await?;
        self.modified();
        self.volume.bump_file_generation(&self.file_id);
        let (old_data, old_valid, old_head, old_no_fat) = {
            let g = self.state.lock();
            (
                g.data_length,
                g.valid_data_length,
                g.first_cluster,
                g.no_fat_chain,
            )
        };
        let bpc = u64::from(self.volume.bytes_per_cluster);
        if len < old_data {
            // Publish the shrunken entry and flush before freeing
            // any cluster it used to reference.
            {
                let mut g = self.state.lock();
                g.data_length = len;
                g.valid_data_length = len;
                if len == 0 {
                    g.first_cluster = 0;
                    g.no_fat_chain = false;
                }
                g.stat.size = len;
                g.stat.blocks = len.div_ceil(u64::from(self.volume.bytes_per_sector));
            }
            self.publish_entry_locked().await?;
            // More than `u32::MAX` clusters is more than the chain has.
            let keep = u32::try_from(len.div_ceil(bpc)).unwrap_or(u32::MAX);
            self.free_tail_locked(keep, old_head, old_no_fat, old_data)
                .await?;
            return Ok(());
        }
        if len > old_data {
            let needed = u32::try_from(len.div_ceil(bpc)).map_err(|_| FsError::FileTooLarge)?;
            let clusters = self.extend_chain_locked(needed).await?;
            self.zero_stream_locked(&clusters, old_valid, len).await?;
            self.volume.sync_flush().await?;
            {
                let mut g = self.state.lock();
                g.data_length = len;
                g.valid_data_length = len;
                g.attrs |= file_attr::ARCHIVE;
                g.stat.size = len;
                g.stat.blocks = len.div_ceil(u64::from(self.volume.bytes_per_sector));
            }
            self.publish_entry_locked().await?;
            return Ok(());
        }
        // Same size: Linux still restamps mtime/ctime.
        self.publish_entry_locked().await
    }

    async fn fallocate_locked(&self, mode: u32, offset: u64, len: u64) -> Result<(), FsError> {
        // FALLOC_FL_KEEP_SIZE is the only mode exFAT models; punch
        // hole / collapse / insert range have no on-disk form.
        const KEEP_SIZE: u32 = 0x01;
        if mode & !KEEP_SIZE != 0 {
            return Err(FsError::Unsupported);
        }
        if len == 0 {
            return Err(FsError::InvalidData);
        }
        self.refresh_locked().await?;
        if self.is_dir() {
            return Err(FsError::IsADirectory);
        }
        self.volume.ensure_writable().await?;
        self.modified();
        self.volume.bump_file_generation(&self.file_id);
        let end = offset.checked_add(len).ok_or(FsError::FileTooLarge)?;
        let bpc = u64::from(self.volume.bytes_per_cluster);
        let needed = u32::try_from(end.div_ceil(bpc)).map_err(|_| FsError::FileTooLarge)?;
        let clusters = self.extend_chain_locked(needed).await?;
        let (old_data, old_valid) = {
            let g = self.state.lock();
            (g.data_length, g.valid_data_length)
        };
        if mode & KEEP_SIZE == 0 && end > old_data {
            self.zero_stream_locked(&clusters, old_valid, end).await?;
        }
        self.volume.sync_flush().await?;
        {
            let mut g = self.state.lock();
            // DataLength is the allocated length; ValidDataLength
            // only grows when the size itself grows.
            g.data_length = old_data.max(end);
            if mode & KEEP_SIZE == 0 {
                g.valid_data_length = old_valid.max(end);
            }
            g.stat.size = g.data_length;
            g.stat.blocks = g
                .data_length
                .div_ceil(u64::from(self.volume.bytes_per_sector));
        }
        self.publish_entry_locked().await
    }

    /// `exfat_setattr` with times.
    async fn set_times_locked(
        &self,
        atime_ns: Option<narf_filesystem::WallNs>,
        mtime_ns: Option<narf_filesystem::WallNs>,
    ) -> Result<(), FsError> {
        // The root has no entry, and nor has what was removed while it is open:
        // the times change for those who hold it.
        let has_entry = matches!(self.file_id.place(), Place::At { .. });
        if has_entry {
            self.refresh_locked().await?;
            self.volume.ensure_writable().await?;
        }
        self.file_id.change_times(|times| {
            if let Some(atime) = atime_ns {
                times.atime_ns = truncated(atime);
            }
            if let Some(mtime) = mtime_ns {
                times.mtime_ns = truncated(mtime);
            }
            times.atime_ns = times.shown_atime();
            times.ctime_ns = now_ns();
        });
        if has_entry {
            self.publish_entry_locked().await?;
        }
        Ok(())
    }

    async fn set_perms_locked(&self, perms: u16) -> Result<(), FsError> {
        self.refresh_attrs_locked().await?;
        if matches!(self.file_id.place(), Place::Root) {
            return Ok(());
        }
        self.volume.ensure_writable().await?;
        {
            let mut g = self.state.lock();
            // exFAT stores one bit of mode: READ_ONLY. Linux
            // `exfat_setattr` sets it when no write bit survives.
            if perms & 0o222 == 0 {
                g.attrs |= file_attr::READ_ONLY;
            } else {
                g.attrs &= !file_attr::READ_ONLY;
            }
            self.file_id.change_times(|times| times.ctime_ns = now_ns());
            let is_dir = g.stat.mode.file_type == FileType::Dir;
            g.stat.mode.perms = self
                .volume
                .opts
                .make_mode(g.attrs & file_attr::READ_ONLY != 0, is_dir);
        }
        self.publish_entry_locked().await
    }
}

// ── Directory mutation ──────────────────────────────────────────────

/// A file that is about to be removed.
struct Victim {
    index: u32,
    slots: u32,
    slot_pos: u64,
    stream: Stream,
    times: ExfatTimes,
}

impl<B: BlockDevice + 'static> ExfatNode<B> {
    async fn create_locked(&self, name: &str, is_dir: bool) -> Result<ExfatDirent, FsError> {
        let name_utf16 = validate_name(name, self.volume.opts.keep_last_dots)?;
        self.refresh_locked().await?;
        if !self.is_dir() {
            return Err(FsError::InvalidData);
        }
        self.volume.ensure_writable().await?;
        let (_clusters, slots) = self.own_dir_slots().await?;
        let groups = self.groups_in(&slots);
        if self.find_group(&groups, &name_utf16).is_some() {
            return Err(FsError::AlreadyExists);
        }
        // A directory's first cluster is allocated, zeroed, and
        // published in bitmap/FAT before its dirent exists.
        let (first_cluster, data_length, attrs) = if is_dir {
            let allocated = self.volume.alloc_cluster_list(1).await?;
            (
                allocated[0],
                u64::from(self.volume.bytes_per_cluster),
                file_attr::DIRECTORY,
            )
        } else {
            (0, 0, file_attr::ARCHIVE)
        };
        let now = now_ns();
        let group = build_group(
            &self.volume.upcase,
            &name_utf16,
            attrs,
            first_cluster,
            data_length,
            data_length,
            false,
            now,
            now,
            now,
        );
        let needed = (group.len() / DIR_ENTRY_SIZE) as u32;
        let (clusters, slots, index) = match self.dir_capacity_locked(needed).await {
            Ok(v) => v,
            Err(e) => {
                if first_cluster >= 2 {
                    let _ = self.volume.free_cluster_list(&[first_cluster]).await;
                }
                return Err(e);
            }
        };
        if let Err(e) = self
            .splice_group_locked(&clusters, &slots, index, &group)
            .await
        {
            if first_cluster >= 2 {
                let _ = self.volume.free_cluster_list(&[first_cluster]).await;
            }
            return Err(e);
        }
        let slot_pos = self.slot_pos(&clusters, index);
        self.volume.bump_cache_generation(slot_pos);
        self.touch_dir_locked().await;
        let file = read_file_entry(group[..DIR_ENTRY_SIZE].try_into().unwrap());
        let stream = read_stream_entry(
            group[DIR_ENTRY_SIZE..2 * DIR_ENTRY_SIZE]
                .try_into()
                .unwrap(),
        );
        Ok(ExfatDirent {
            file,
            stream,
            name_utf16,
            slot_pos,
            entry_index: index,
            parent_first_cluster: self.state.lock().first_cluster,
        })
    }

    async fn unlink_locked(&self, name: &str, want_dir: bool) -> Result<(), FsError> {
        let name_utf16: Vec<u16> = name.encode_utf16().collect();
        self.refresh_locked().await?;
        self.volume.ensure_writable().await?;
        let (clusters, slots) = self.own_dir_slots().await?;
        let groups = self.groups_in(&slots);
        let group = self
            .find_group(&groups, &name_utf16)
            .ok_or(FsError::NotFound)?;
        if want_dir && !group.is_directory() {
            return Err(FsError::InvalidData); // ENOTDIR
        }
        if !want_dir && group.is_directory() {
            return Err(FsError::IsADirectory);
        }
        let victim = self.victim(&clusters, group);
        if want_dir {
            // Refuse a non-empty directory before touching it.
            let Stream {
                first_cluster: first,
                no_fat_chain: no_fat,
                data_length: data_len,
                ..
            } = victim.stream;
            let (_c, child_slots) = self.read_dir_slots(first, no_fat, data_len).await?;
            if !self.groups_in(&child_slots).is_empty() {
                return Err(FsError::Busy); // ENOTEMPTY
            }
        }
        self.volume.bump_cache_generation(victim.slot_pos);
        // Tombstone and flush first; only then free the chain.
        self.tombstone_group_locked(&clusters, &slots, victim.index, victim.slots)
            .await?;
        let now = now_ns();
        self.let_go_locked(victim, Some(now)).await;
        self.touch_dir_removed_locked(now).await;
        Ok(())
    }

    /// What there is to know of the file of `group`, in this directory, before
    /// it is removed.
    fn victim(&self, clusters: &[u32], group: &ParsedGroup) -> Victim {
        Victim {
            index: group.index,
            slots: group.slots,
            slot_pos: self.slot_pos(clusters, group.index),
            stream: Stream::from_entry(&group.file, &group.stream),
            times: ExfatTimes::from_entry(&group.file, self.volume.tz_offset_min),
        }
    }

    /// The entry group of a file is gone. Its clusters are free now if nothing
    /// has the file: an open one, or a dentry until its grace period ends.
    async fn let_go_locked(&self, victim: Victim, removed: Option<u64>) {
        let Victim {
            slot_pos,
            stream,
            times,
            ..
        } = victim;
        let file_id = (self.volume).forget_file_id(slot_pos, stream, times, removed);
        if stream.attrs & file_attr::DIRECTORY != 0 {
            self.volume.forget_moved_dir(stream.first_cluster);
            // `shrink_dcache_parent`: what was looked up in the directory holds
            // a node of it.
            let dir = Self::new_root(self.volume.clone(), stream.first_cluster);
            drop(dir.names_change(&[]));
        }
        drop(file_id);
        self.volume.free_removed_locked().await;
    }

    async fn rename_locked(
        &self,
        old_name: &str,
        dest_dir: &Self,
        new_name: &str,
        flags: u32,
    ) -> Result<(), FsError> {
        if flags & !(RENAME_NOREPLACE | RENAME_EXCHANGE) != 0
            || flags == RENAME_NOREPLACE | RENAME_EXCHANGE
        {
            return Err(FsError::InvalidData);
        }
        let old_utf16: Vec<u16> = old_name.encode_utf16().collect();
        let new_utf16 = validate_name(new_name, self.volume.opts.keep_last_dots)?;
        self.refresh_locked().await?;
        if !core::ptr::eq(self, dest_dir) {
            dest_dir.refresh_locked().await?;
        }
        self.volume.ensure_writable().await?;

        let (src_clusters, src_slots) = self.own_dir_slots().await?;
        let src_groups = self.groups_in(&src_slots);
        let src = self
            .find_group(&src_groups, &old_utf16)
            .ok_or(FsError::NotFound)?;
        // Read each first cluster in its own statement: a spinlock
        // guard temporary lives to the end of the full expression,
        // so locking both sides of one comparison self-deadlocks
        // when `dest_dir` is this same node (same-directory rename).
        let src_first_cluster_of_dir = self.state.lock().first_cluster;
        let dst_first_cluster_of_dir = dest_dir.state.lock().first_cluster;
        let same_dir = src_first_cluster_of_dir == dst_first_cluster_of_dir;
        let (dst_clusters, dst_slots) = if same_dir {
            (src_clusters.clone(), src_slots.clone())
        } else {
            dest_dir.own_dir_slots().await?
        };
        let dst_groups = self.groups_in(&dst_slots);
        let dst = self.find_group(&dst_groups, &new_utf16);

        // Renaming onto itself (possibly a case-only change).
        if same_dir {
            if let Some(dst) = dst {
                if dst.index == src.index {
                    if src.name_utf16 == new_utf16 || flags == RENAME_EXCHANGE {
                        return Ok(());
                    }
                    // Case-only: rewrite the group in place.
                    let group = build_group(
                        &self.volume.upcase,
                        &new_utf16,
                        src.file.file_attributes,
                        src.stream.first_cluster,
                        src.stream.data_length,
                        src.stream.valid_data_length,
                        src.stream.general_secondary_flags & stream_flags::NO_FAT_CHAIN != 0,
                        ExfatTimes::from_entry(&src.file, self.volume.tz_offset_min).mtime_ns,
                        ExfatTimes::from_entry(&src.file, self.volume.tz_offset_min).mtime_ns,
                        ExfatTimes::from_entry(&src.file, self.volume.tz_offset_min).atime_ns,
                    );
                    // Preserve the original create timestamp bytes.
                    let mut group = group;
                    group[8..12].copy_from_slice(&src.file.create_timestamp.to_le_bytes());
                    group[20] = src.file.create_10ms_increment;
                    group[22] = src.file.create_utc_offset;
                    finalize_set_checksum(&mut group);
                    self.write_dir_bytes(&src_clusters, src.index, &group)
                        .await?;
                    self.volume.sync_flush().await?;
                    let slot_pos = self.slot_pos(&src_clusters, src.index);
                    let home = self.home_of(src.index);
                    self.volume
                        .move_file_ids(&[(slot_pos, slot_pos, home)], now_ns());
                    self.touch_dir_locked().await;
                    return Ok(());
                }
            }
        }

        if flags & RENAME_NOREPLACE != 0 && dst.is_some() {
            return Err(FsError::AlreadyExists);
        }
        // `lock_rename`: a directory does not go below itself, nor anything in
        // the place of a directory that it is in.
        let src_first_cluster = src.stream.first_cluster;
        if src.is_directory()
            && self
                .volume
                .is_within(&dest_dir.ancestors, src_first_cluster)
        {
            return Err(FsError::InvalidData);
        }
        if let Some(dst) = dst.filter(|dst| dst.is_directory()) {
            let holds_source = self
                .volume
                .is_within(&self.ancestors, dst.stream.first_cluster);
            if holds_source {
                return Err(if flags == RENAME_EXCHANGE {
                    FsError::InvalidData
                } else {
                    FsError::Busy // ENOTEMPTY
                });
            }
        }

        if flags == RENAME_EXCHANGE {
            let dst = dst.ok_or(FsError::NotFound)?;
            return self
                .rename_exchange_locked(
                    dest_dir,
                    &src_clusters,
                    &src_slots,
                    src,
                    &dst_clusters,
                    &dst_slots,
                    dst,
                    same_dir,
                )
                .await;
        }

        if let Some(dst) = dst {
            // Type rules: file onto file, dir onto empty dir.
            if src.is_directory() && !dst.is_directory() {
                return Err(FsError::InvalidData); // ENOTDIR
            }
            if !src.is_directory() && dst.is_directory() {
                return Err(FsError::IsADirectory);
            }
            if dst.is_directory() {
                let (_c, child_slots) = self
                    .read_dir_slots(
                        dst.stream.first_cluster,
                        dst.stream.general_secondary_flags & stream_flags::NO_FAT_CHAIN != 0,
                        dst.stream.data_length,
                    )
                    .await?;
                if !self.groups_in(&child_slots).is_empty() {
                    return Err(FsError::Busy); // ENOTEMPTY
                }
            }
        }

        // Publish the new group first, then tombstone the source
        // (and the replaced destination): a cut duplicates a name
        // rather than losing the file.
        let src_snapshot = (
            src.index,
            src.slots,
            src.file,
            src.stream,
            self.slot_pos(&src_clusters, src.index),
        );
        let dst_victim = dst.map(|group| self.victim(&dst_clusters, group));
        let times = ExfatTimes::from_entry(&src_snapshot.2, self.volume.tz_offset_min);
        let mut group = build_group(
            &self.volume.upcase,
            &new_utf16,
            src_snapshot.2.file_attributes,
            src_snapshot.3.first_cluster,
            src_snapshot.3.data_length,
            src_snapshot.3.valid_data_length,
            src_snapshot.3.general_secondary_flags & stream_flags::NO_FAT_CHAIN != 0,
            times.mtime_ns,
            times.mtime_ns,
            times.atime_ns,
        );
        group[8..12].copy_from_slice(&src_snapshot.2.create_timestamp.to_le_bytes());
        group[20] = src_snapshot.2.create_10ms_increment;
        group[22] = src_snapshot.2.create_utc_offset;
        finalize_set_checksum(&mut group);
        let needed = (group.len() / DIR_ENTRY_SIZE) as u32;
        let (dst_clusters, dst_slots, index) = dest_dir.dir_capacity_locked(needed).await?;
        dest_dir
            .splice_group_locked(&dst_clusters, &dst_slots, index, &group)
            .await?;
        let new_slot_pos = dest_dir.slot_pos(&dst_clusters, index);
        self.volume.bump_cache_generation(src_snapshot.4);
        self.volume.bump_cache_generation(new_slot_pos);
        let home = dest_dir.home_of(index);
        self.volume
            .move_file_ids(&[(src_snapshot.4, new_slot_pos, home)], now_ns());
        if src.is_directory() && !same_dir {
            self.volume
                .note_moved_dir(src_first_cluster, &dest_dir.ancestors);
        }

        // Tombstone the replaced destination, then the source.
        // Re-read the destination slots: capacity growth may have
        // moved nothing, but the splice changed the stream.
        if let Some(victim) = dst_victim {
            let (clusters, slots) = dest_dir.own_dir_slots().await?;
            dest_dir
                .tombstone_group_locked(&clusters, &slots, victim.index, victim.slots)
                .await?;
            self.volume.bump_cache_generation(victim.slot_pos);
            self.let_go_locked(victim, None).await;
        }
        let (src_clusters, src_slots) = self.own_dir_slots().await?;
        self.tombstone_group_locked(&src_clusters, &src_slots, src_snapshot.0, src_snapshot.1)
            .await?;
        self.touch_dir_locked().await;
        if !same_dir {
            dest_dir.touch_dir_locked().await;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn rename_exchange_locked(
        &self,
        dest_dir: &Self,
        src_clusters: &[u32],
        src_slots: &[[u8; DIR_ENTRY_SIZE]],
        src: &ParsedGroup,
        dst_clusters: &[u32],
        dst_slots: &[[u8; DIR_ENTRY_SIZE]],
        dst: &ParsedGroup,
        same_dir: bool,
    ) -> Result<(), FsError> {
        // Build each side's group under the other's name, publish
        // both, then tombstone both originals.
        let make = |group: &ParsedGroup, name: &[u16]| {
            let times = ExfatTimes::from_entry(&group.file, self.volume.tz_offset_min);
            let mut bytes = build_group(
                &self.volume.upcase,
                name,
                group.file.file_attributes,
                group.stream.first_cluster,
                group.stream.data_length,
                group.stream.valid_data_length,
                group.stream.general_secondary_flags & stream_flags::NO_FAT_CHAIN != 0,
                times.mtime_ns,
                times.mtime_ns,
                times.atime_ns,
            );
            bytes[8..12].copy_from_slice(&group.file.create_timestamp.to_le_bytes());
            bytes[20] = group.file.create_10ms_increment;
            bytes[22] = group.file.create_utc_offset;
            finalize_set_checksum(&mut bytes);
            bytes
        };
        let src_as_dst = make(src, &dst.name_utf16.clone());
        let dst_as_src = make(dst, &src.name_utf16.clone());
        let (src_index, src_count) = (src.index, src.slots);
        let (dst_index, dst_count) = (dst.index, dst.slots);
        let src_pos = self.slot_pos(src_clusters, src_index);
        let dst_pos = dest_dir.slot_pos(dst_clusters, dst_index);
        let _ = (src_slots, dst_slots);

        let needed = (src_as_dst.len() / DIR_ENTRY_SIZE) as u32;
        let (clusters, slots, index) = dest_dir.dir_capacity_locked(needed).await?;
        dest_dir
            .splice_group_locked(&clusters, &slots, index, &src_as_dst)
            .await?;
        let src_moved = (
            src_pos,
            dest_dir.slot_pos(&clusters, index),
            dest_dir.home_of(index),
        );
        let needed = (dst_as_src.len() / DIR_ENTRY_SIZE) as u32;
        let (clusters, slots, index) = self.dir_capacity_locked(needed).await?;
        self.splice_group_locked(&clusters, &slots, index, &dst_as_src)
            .await?;
        let dst_moved = (
            dst_pos,
            self.slot_pos(&clusters, index),
            self.home_of(index),
        );
        self.volume.move_file_ids(&[src_moved, dst_moved], now_ns());
        if !same_dir {
            if src.is_directory() {
                self.volume
                    .note_moved_dir(src.stream.first_cluster, &dest_dir.ancestors);
            }
            if dst.is_directory() {
                self.volume
                    .note_moved_dir(dst.stream.first_cluster, &self.ancestors);
            }
        }
        self.volume.bump_cache_generation(src_pos);
        self.volume.bump_cache_generation(dst_pos);

        let (clusters, slots) = dest_dir.own_dir_slots().await?;
        dest_dir
            .tombstone_group_locked(&clusters, &slots, dst_index, dst_count)
            .await?;
        let (clusters, slots) = self.own_dir_slots().await?;
        self.tombstone_group_locked(&clusters, &slots, src_index, src_count)
            .await?;
        self.touch_dir_locked().await;
        if !same_dir {
            dest_dir.touch_dir_locked().await;
        }
        Ok(())
    }
}

// ── FileOps / DirOps surface ────────────────────────────────────────

impl<B: BlockDevice + 'static> ExfatNode<B> {
    /// Before `names` of this directory change: nothing that was looked up by
    /// one of them holds any more. The cache folds the case of ASCII letters
    /// alone, so what the volume's table takes for the same name as another one
    /// goes with all names of the directory (`exfat_d_hash`).
    fn names_change(&self, names: &[&str]) -> narf_filesystem::PathMutationGuard {
        let names = if names.iter().all(|name| name.is_ascii()) {
            names
        } else {
            &[]
        };
        narf_filesystem::begin_path_mutation(self, names)
    }

    async fn write_once(&self, offset: u64, buf: &[u8]) -> Result<usize, FsError> {
        let _guard = self.volume.write_lock.lock().await;
        let result = self.write_locked(offset, buf).await;
        // An error may have come before the entry got the new times.
        self.volume.queue_times(&self.file_id);
        self.volume.mutation_result(result)
    }

    async fn truncate_once(&self, len: u64) -> Result<(), FsError> {
        let _guard = self.volume.write_lock.lock().await;
        let result = self.truncate_locked(len).await;
        self.volume.queue_times(&self.file_id);
        self.volume.mutation_result(result)
    }

    async fn fallocate_once(&self, mode: u32, offset: u64, len: u64) -> Result<(), FsError> {
        let _guard = self.volume.write_lock.lock().await;
        let result = self.fallocate_locked(mode, offset, len).await;
        self.volume.queue_times(&self.file_id);
        self.volume.mutation_result(result)
    }

    async fn create_node(&self, name: &str, is_dir: bool) -> Result<TcbArc<Self>, FsError> {
        let _path_mutation = self.names_change(&[name]);
        let result = self.create_once(name, is_dir).await;
        if self.volume.try_again(&result).await {
            return self.create_once(name, is_dir).await;
        }
        result
    }

    async fn create_once(&self, name: &str, is_dir: bool) -> Result<TcbArc<Self>, FsError> {
        let _guard = self.volume.write_lock.lock().await;
        let result = self.create_locked(name, is_dir).await;
        let dirent = self.volume.mutation_result(result)?;
        Ok(TcbArc::new(Self::from_dirent(self, &dirent)))
    }

    /// The caller has announced that the names change.
    async fn rename_unlocked(
        &self,
        old_name: &str,
        dest: &Self,
        new_name: &str,
        flags: u32,
    ) -> Result<(), FsError> {
        let result = self.rename_once(old_name, dest, new_name, flags).await;
        // One that exchanges two names, which Linux does not have for exFAT,
        // may have written the first of them.
        if flags & RENAME_EXCHANGE == 0 && self.volume.try_again(&result).await {
            return self.rename_once(old_name, dest, new_name, flags).await;
        }
        result
    }

    async fn rename_once(
        &self,
        old_name: &str,
        dest: &Self,
        new_name: &str,
        flags: u32,
    ) -> Result<(), FsError> {
        let _guard = self.volume.write_lock.lock().await;
        let result = self.rename_locked(old_name, dest, new_name, flags).await;
        self.volume.mutation_result(result)
    }
}

impl<B: BlockDevice + 'static> FileOps for ExfatNode<B> {
    fn fsync<'a>(&'a self, _data_only: bool) -> FsFuture<'a, ()> {
        Box::pin(narf_memory::context::nofs(async move {
            let _guard = self.volume.write_lock.lock().await;
            self.volume.sync().await
        }))
    }

    fn syncfs<'a>(&'a self) -> FsFuture<'a, ()> {
        Box::pin(narf_memory::context::nofs(async move {
            self.volume.sync_fs().await
        }))
    }

    /// `exfat_fill_inode`: `inode->i_uid = sbi->options.fs_uid; i_gid =
    /// sbi->options.fs_gid`. exFAT stores no owner, so the mount's ids are
    /// the answer — reporting root for every file (the trait default) made a
    /// `uid=1000` mount unusable by the user who mounted it.
    fn owners(&self) -> (u32, u32) {
        (self.volume.opts.owners.uid, self.volume.opts.owners.gid)
    }

    fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        Box::pin(async move {
            // exFAT stores no owners; Linux `exfat_setattr` refuses
            // a chown that would change them (EPERM).
            if (uid, gid) == (self.volume.opts.owners.uid, self.volume.opts.owners.gid) {
                Ok(())
            } else {
                Err(FsError::OperationNotPermitted)
            }
        })
    }

    fn set_perms<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        Box::pin(narf_memory::context::nofs(async move {
            let _guard = self.volume.write_lock.lock().await;
            let result = self.set_perms_locked(perms).await;
            self.volume.mutation_result(result)
        }))
    }

    fn set_times_async<'a>(
        &'a self,
        atime_ns: Option<narf_filesystem::WallNs>,
        mtime_ns: Option<narf_filesystem::WallNs>,
    ) -> FsFuture<'a, ()> {
        Box::pin(narf_memory::context::nofs(async move {
            let _guard = self.volume.write_lock.lock().await;
            let result = self.set_times_locked(atime_ns, mtime_ns).await;
            self.volume.mutation_result(result)
        }))
    }

    fn fallocate_modes(&self) -> u32 {
        // KEEP_SIZE
        0x01
    }

    fn fallocate<'a>(&'a self, mode: u32, offset: u64, len: u64) -> FsFuture<'a, ()> {
        Box::pin(narf_memory::context::nofs(async move {
            let result = self.fallocate_once(mode, offset, len).await;
            if self.volume.try_again(&result).await {
                return self.fallocate_once(mode, offset, len).await;
            }
            result
        }))
    }

    fn ino(&self) -> u64 {
        self.inode_number()
    }

    fn inode_key(&self) -> narf_filesystem::InodeKey {
        self.key()
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        self.attrs()
    }

    /// Stored file data: no `.poll`, so `epoll_ctl` refuses it. Decided per
    /// inode — a FIFO or device node living in this filesystem dispatches
    /// elsewhere on open and stays pollable. See `fs_inode_can_poll`.
    fn can_poll(&self) -> bool {
        narf_filesystem::fs_inode_can_poll(self.stat().mode.file_type)
    }

    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(narf_memory::context::nofs(async move {
            let _guard = self.volume.write_lock.lock().await;
            self.refresh_locked().await?;
            let (start_cluster, no_fat_chain, data_length, valid_length) = {
                let g = self.state.lock();
                (
                    g.first_cluster,
                    g.no_fat_chain,
                    g.data_length,
                    g.valid_data_length,
                )
            };
            if start_cluster < 2 || data_length == 0 || offset >= data_length {
                return Ok(0);
            }
            let want = (buf.len() as u64).min(data_length - offset) as usize;
            // Bytes past ValidDataLength are allocated but not
            // valid (fallocate KEEP_SIZE): they read as zero.
            let valid_want = if offset < valid_length {
                want.min((valid_length - offset) as usize)
            } else {
                0
            };
            let mut got = 0usize;
            if valid_want > 0 {
                got = self
                    .volume
                    .read_chain(
                        start_cluster,
                        no_fat_chain,
                        valid_length,
                        offset,
                        &mut buf[..valid_want],
                    )
                    .await?;
            }
            if got < want {
                buf[got..want].fill(0);
            }
            Ok(want)
        }))
    }

    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(narf_memory::context::nofs(async move {
            let result = self.write_once(offset, buf).await;
            if self.volume.try_again(&result).await {
                return self.write_once(offset, buf).await;
            }
            result
        }))
    }

    fn stat(&self) -> Stat {
        let stat = self.state.lock().stat;
        Stat {
            mtime_cycles: narf_time::ns_to_cycles(self.file_id.times().mtime_ns),
            ..stat
        }
    }

    // `generic_update_time`. A directory keeps its access time
    // (`SB_NODIRATIME`).
    fn atime_needs_update(&self, relatime: bool) -> bool {
        let times = self.file_id.times();
        narf_filesystem::atime::needs_update(
            relatime,
            times.atime_ns.into(),
            times.mtime_ns.into(),
            times.ctime_ns.into(),
            now_ns().into(),
        )
    }

    fn update_atime(&self) {
        self.file_id.change_times(|times| times.atime_ns = now_ns());
        self.volume.queue_times(&self.file_id);
    }

    fn allow_utime(&self) -> u16 {
        self.volume.opts.allow_utime()
    }

    fn truncate<'a>(&'a self, len: u64) -> FsFuture<'a, ()> {
        Box::pin(narf_memory::context::nofs(async move {
            let result = self.truncate_once(len).await;
            if self.volume.try_again(&result).await {
                return self.truncate_once(len).await;
            }
            result
        }))
    }

    /// Generic-fallback mmap opt-in (#681): the generation is the
    /// volume's tick for the slot position of this file's entry,
    /// bumped ahead of every content mutation (write, truncate,
    /// fallocate, unlink, rename, slot reuse) and folded with the
    /// writable epoch bumped on the mount's first mutation. A node for
    /// the same file minted by a later lookup reports the same value
    /// until a mutation moves it for every open at once. A removed
    /// file has a tick of its own.
    fn mmap_cache_generation(&self) -> Option<u64> {
        Some(self.volume.file_generation(&self.file_id))
    }

    /// The shared-page cache key for this file: its id, stable across
    /// opens, renames and its removal, so retained pages are keyed by
    /// the file and not by whichever node object an open happened to
    /// mint, nor by a slot that another file can get.
    fn mmap_backing_identity(&self) -> usize {
        Arc::as_ptr(&self.file_id) as usize
    }
}

impl<B: BlockDevice + 'static> DirOps for ExfatNode<B> {
    fn fsync<'a>(&'a self, _data_only: bool) -> FsFuture<'a, ()> {
        Box::pin(narf_memory::context::nofs(async move {
            let _guard = self.volume.write_lock.lock().await;
            self.volume.sync().await
        }))
    }

    fn syncfs<'a>(&'a self) -> FsFuture<'a, ()> {
        Box::pin(narf_memory::context::nofs(async move {
            self.volume.sync_fs().await
        }))
    }

    /// The directory's own `exfat_make_mode(..., 0777)` — `dmask`, not the
    /// VFS's fixed 0755.
    fn dir_mode(&self) -> u16 {
        self.state.lock().stat.mode.perms
    }

    fn set_dir_times_async<'a>(
        &'a self,
        atime_ns: Option<narf_filesystem::WallNs>,
        mtime_ns: Option<narf_filesystem::WallNs>,
    ) -> FsFuture<'a, ()> {
        FileOps::set_times_async(self, atime_ns, mtime_ns)
    }

    fn dir_allow_utime(&self) -> u16 {
        self.volume.opts.allow_utime()
    }

    fn set_dir_mode_async<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        Box::pin(narf_memory::context::nofs(async move {
            let _guard = self.volume.write_lock.lock().await;
            let result = self.set_perms_locked(perms).await;
            self.volume.mutation_result(result)
        }))
    }

    /// As [`FileOps::owners`]: the mount's ids.
    fn dir_owners(&self) -> (u32, u32) {
        (self.volume.opts.owners.uid, self.volume.opts.owners.gid)
    }

    fn set_dir_owners_async<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        Box::pin(async move {
            if (uid, gid) == (self.volume.opts.owners.uid, self.volume.opts.owners.gid) {
                Ok(())
            } else {
                Err(FsError::OperationNotPermitted)
            }
        })
    }

    fn ino(&self) -> u64 {
        self.inode_number()
    }

    fn inode_key(&self) -> narf_filesystem::InodeKey {
        self.key()
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        self.attrs()
    }

    /// The file entry's LastModified time, exactly (10 ms resolution,
    /// UTC-offset applied); the root reports its mount time, as on Linux.
    fn dir_mtime_ns(&self) -> narf_filesystem::WallNs {
        self.file_id.times().mtime_ns.into()
    }

    /// By the first cluster, which a directory has from its start and keeps
    /// when it is renamed; its inode number moves with its entry.
    fn dcache_identity(&self) -> (usize, u64, u64) {
        (
            TcbArc::as_ptr(&self.volume) as *const () as usize,
            0,
            self.ancestors
                .last()
                .map_or(0, |cluster| u64::from(*cluster)),
        )
    }

    fn rcu_walkable(&self) -> bool {
        true
    }

    fn dcache_case_insensitive(&self) -> bool {
        true
    }

    fn lookup(&self, _name: &str) -> Option<TcbArc<dyn FileOps>> {
        // Disk-backed; sync API is unsupported. The VFS prefers
        // `lookup_async` automatically.
        None
    }

    // No synchronous answer: `lookup`'s `None` is not proof of absence, so
    // the fallible forms say so and the VFS caches nothing from them.
    fn try_lookup(&self, _name: &str) -> Result<TcbArc<dyn FileOps>, FsError> {
        Err(FsError::Unsupported)
    }

    fn try_lookup_dir(&self, _name: &str) -> Result<TcbArc<dyn DirOps>, FsError> {
        Err(FsError::Unsupported)
    }

    fn lookup_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(narf_memory::context::nofs(async move {
            let _guard = self.volume.write_lock.lock().await;
            self.refresh_locked().await?;
            let needle_utf16: Vec<u16> = name.encode_utf16().collect();
            let (clusters, slots) = self.own_dir_slots().await?;
            let groups = self.groups_in(&slots);
            let group = self
                .find_group(&groups, &needle_utf16)
                .ok_or(FsError::NotFound)?;
            let parent_first = self.state.lock().first_cluster;
            let dirent = self.dirent_of(&clusters, parent_first, group);
            let node = ExfatNode::from_dirent(self, &dirent);
            Ok(TcbArc::new(node) as TcbArc<dyn FileOps>)
        }))
    }

    fn lookup_dir(&self, _name: &str) -> Option<TcbArc<dyn DirOps>> {
        None
    }

    fn lookup_dir_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(narf_memory::context::nofs(async move {
            let _guard = self.volume.write_lock.lock().await;
            self.refresh_locked().await?;
            let needle_utf16: Vec<u16> = name.encode_utf16().collect();
            let (clusters, slots) = self.own_dir_slots().await?;
            let groups = self.groups_in(&slots);
            let group = self
                .find_group(&groups, &needle_utf16)
                .filter(|g| g.is_directory())
                .ok_or(FsError::NotFound)?;
            let parent_first = self.state.lock().first_cluster;
            let dirent = self.dirent_of(&clusters, parent_first, group);
            let node = ExfatNode::from_dirent(self, &dirent);
            Ok(TcbArc::new(node) as TcbArc<dyn DirOps>)
        }))
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        Box::new(core::iter::empty())
    }

    fn enumerate(&self, _cursor: usize, _max: usize) -> Vec<(String, FileType)> {
        Vec::new()
    }

    fn enumerate_async<'a>(
        &'a self,
        cursor: usize,
        max: usize,
    ) -> FsFuture<'a, Vec<(String, FileType)>> {
        Box::pin(narf_memory::context::nofs(async move {
            let _guard = self.volume.write_lock.lock().await;
            self.refresh_locked().await?;
            let (_clusters, slots) = self.own_dir_slots().await?;
            let groups = self.groups_in(&slots);
            let out = groups
                .iter()
                .skip(cursor)
                .take(max)
                .map(|g| {
                    (
                        String::from_utf16_lossy(&g.name_utf16),
                        if g.is_directory() {
                            FileType::Dir
                        } else {
                            FileType::File
                        },
                    )
                })
                .collect();
            Ok(out)
        }))
    }

    /// `exfat_create`: a new file has the owner and mode that the mount gives
    /// every file.
    fn create_with_attrs<'a>(
        &'a self,
        name: &'a str,
        _perms: u16,
        _uid: u32,
        _gid: u32,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        self.create(name)
    }

    /// `exfat_mkdir`: as a file, with the owner and mode of the mount.
    fn mkdir_with_attrs<'a>(
        &'a self,
        name: &'a str,
        _attrs: narf_filesystem::NewDirAttrs,
    ) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        self.mkdir(name)
    }

    fn create<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(narf_memory::context::nofs(async move {
            Ok(self.create_node(name, false).await? as TcbArc<dyn FileOps>)
        }))
    }

    fn mkdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(narf_memory::context::nofs(async move {
            Ok(self.create_node(name, true).await? as TcbArc<dyn DirOps>)
        }))
    }

    fn unlink<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(narf_memory::context::nofs(async move {
            let _path_mutation = self.names_change(&[name]);
            let _guard = self.volume.write_lock.lock().await;
            let result = self.unlink_locked(name, false).await;
            self.volume.mutation_result(result)
        }))
    }

    fn rmdir<'a>(&'a self, name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(narf_memory::context::nofs(async move {
            let _path_mutation = self.names_change(&[name]);
            let _guard = self.volume.write_lock.lock().await;
            let result = self.unlink_locked(name, true).await;
            self.volume.mutation_result(result)
        }))
    }

    fn rename<'a>(&'a self, old_name: &'a str, new_name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(narf_memory::context::nofs(async move {
            let _path_mutation = self.names_change(&[old_name, new_name]);
            self.rename_unlocked(old_name, self, new_name, 0).await
        }))
    }

    fn supports_exchange(&self) -> bool {
        true
    }

    fn rename_to<'a>(
        &'a self,
        old_name: &'a str,
        new_dir: &'a dyn DirOps,
        new_name: &'a str,
        flags: u32,
    ) -> FsFuture<'a, ()> {
        Box::pin(narf_memory::context::nofs(async move {
            let dest = new_dir
                .as_any()
                .and_then(|any| any.downcast_ref::<ExfatNode<B>>())
                .ok_or(FsError::CrossDevice)?;
            if !TcbArc::ptr_eq(&self.volume, &dest.volume) {
                return Err(FsError::CrossDevice);
            }
            let _old_mutation = self.names_change(&[old_name]);
            let _new_mutation = dest.names_change(&[new_name]);
            self.rename_unlocked(old_name, dest, new_name, flags).await
        }))
    }

    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }

    // No symlink/hard-link/mknod/tmpfile: exFAT has no on-disk form
    // for any of them (Linux exFAT likewise refuses), so the trait
    // defaults (`Unsupported`) stand.
}
