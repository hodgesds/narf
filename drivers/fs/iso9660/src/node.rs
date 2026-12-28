// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ISO 9660 Node — `FileOps` + `DirOps` implementations.
//!
//! Clean-room implementation. Directory walking, identifier decode,
//! and file-extent reads all derive strictly from the public
//! references below — no GPL/LGPL ISO 9660 source consulted.
//!
//! References:
//! - ECMA-119 §6.8 (Directory Hierarchy — root, ".", ".." semantics).
//! - ECMA-119 §7.6 (File Identifier syntax for files: name `.`
//!   extension `;` version-1-to-32767).
//! - ECMA-119 §9.1 (Directory Record — header, file identifier,
//!   trailing padding to even-byte boundary).
//! - ECMA-119 §9.1.11.1 (special identifiers: 0x00 = ".",
//!   0x01 = "..").
//! - ECMA-119 §6.5.1 / §7.6.3 (file extents are contiguous on the
//!   medium; LBA + offset = byte position, no FAT-style chains).
//! - OSDev Wiki, "ISO 9660 — Reading the Directory Tree".
//!   <https://wiki.osdev.org/ISO_9660>

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_block::{BlockDevice, BlockError};
use narf_filesystem::{
    dir_ordinal, entries_from_ordinal, DirEntry, DirOps, FileOps, FileType, FsError, FsFuture,
    Mode, ReaddirEntry, Stat,
};
use narf_lib::sync::IrqSafeSpinLock;

use super::dir::{read_directory_record, DirectoryRecord};
use super::volume::Iso9660Volume;
use super::SECTOR_SIZE;
use narf_lib::tcb_arena::TcbArc;

/// Per-node state. ISO 9660 files/directories are immutable — a
/// node only needs its starting extent + size + cached `Stat`.
#[derive(Debug)]
pub struct Iso9660NodeState {
    pub extent_lba: u32,
    pub data_length: u32,
    pub stat: Stat,
}

/// A file or directory in an ISO 9660 volume.
#[derive(Debug)]
pub struct Iso9660Node<B: BlockDevice> {
    pub volume: TcbArc<Iso9660Volume<B>>,
    pub state: IrqSafeSpinLock<Iso9660NodeState>,
    /// `st_ino`: see [`isofs_get_ino`].
    ino: u64,
    /// `st_mtim` (and `st_atim`/`st_ctim`, which Linux sets to the same
    /// value) in wall-clock nanoseconds, from the §9.1.5 recording date of
    /// the record Linux reads this inode from.
    mtime_ns: narf_filesystem::WallNs,
    /// The volume's shared `MAP_SHARED` identity anchor for this
    /// file's inode number, minted on first use (see
    /// `Iso9660Volume::mmap_anchor`). Every node of the same file
    /// holds the same anchor, so `mmap_backing_identity` is stable
    /// across opens.
    mmap_anchor: narf_lib::sync::OnceLock<Arc<super::volume::MmapAnchor>>,
}

/// `log2(SECTOR_SIZE)`: Linux's `ISOFS_BUFFER_BITS` for 2 KiB blocks.
const ISOFS_BUFFER_BITS: u32 = SECTOR_SIZE.trailing_zeros();

/// Linux `fs/isofs/isofs.h::isofs_get_ino`: the inode number is where the
/// node's directory record sits, `(block << (bufbits - 5)) | (offset >> 5)`.
/// A directory is first normalised to its own "." record
/// (`isofs_normalize_block_and_offset`: block = extent + extended
/// attribute length, offset 0), so every redundant record naming it —
/// its entry in the parent, its ".", its children's ".." — gives the
/// same number, the root included.
fn isofs_get_ino(block: u64, offset: u64) -> u64 {
    (block << (ISOFS_BUFFER_BITS - 5)) | (offset >> 5)
}

impl<B: BlockDevice + 'static> Iso9660Node<B> {
    /// Build a node from a [`DirectoryRecord`] found at `(block, offset)`
    /// (the record's logical block and byte offset in it; ignored for a
    /// directory — see [`isofs_get_ino`]).
    pub fn from_record(
        volume: TcbArc<Iso9660Volume<B>>,
        record: &DirectoryRecord,
        (block, offset): (u64, u64),
    ) -> Self {
        let ino = if record.is_directory() {
            isofs_get_ino(
                u64::from(record.extent_lba_le())
                    + u64::from(record.extended_attribute_record_length),
                0,
            )
        } else {
            isofs_get_ino(block, offset)
        };
        let extent_lba = record.extent_lba_le();
        let data_length = record.data_length_le();
        // `isofs_read_inode`: `dmode`/`mode=` when given, else r-x for all
        // — files included, because "the disc could be shared with DOS
        // machines so virtually anything could be a valid executable".
        // NARF reported 0444 for files, so a binary or script burnt to a
        // disc was not executable.
        let mode = Mode {
            file_type: if record.is_directory() {
                FileType::Dir
            } else {
                FileType::File
            },
            perms: volume.opts.mode(record.is_directory()),
        };
        let stat = Stat {
            size: data_length as u64,
            blocks: (data_length as u64).div_ceil(SECTOR_SIZE as u64),
            mode,
            mtime_cycles: 0,
        };
        Self {
            volume,
            ino,
            state: IrqSafeSpinLock::new(Iso9660NodeState {
                extent_lba,
                data_length,
                stat,
            }),
            mtime_ns: 0,
            mmap_anchor: narf_lib::sync::OnceLock::new(),
        }
        .with_date(&record.recording_date_time)
    }

    /// Take the timestamps from `date` (a §9.1.5 recording date). A file's
    /// come from its own record; a directory's from its "." record — see
    /// [`dir_dot_date`].
    pub fn with_date(mut self, date: &[u8; 7]) -> Self {
        self.mtime_ns = crate::dir::recording_time_ns(date);
        // The exact value travels in `InodeAttrs::mtime_ns`; `Stat` keeps
        // the (lossy) cycles form for callers that only read `Stat`.
        self.state.lock().stat.mtime_cycles = narf_filesystem::wall_ns_to_cycles(self.mtime_ns);
        self
    }

    /// Exact timestamps for the stat path. `isofs_read_inode` sets ctime,
    /// atime and mtime all to the record's `iso_date`.
    fn attrs(&self) -> narf_filesystem::InodeAttrs {
        narf_filesystem::InodeAttrs {
            dev: self.volume.dev,
            atime_ns: self.mtime_ns,
            ctime_ns: self.mtime_ns,
            mtime_ns: self.mtime_ns,
            has_times: true,
            ..Default::default()
        }
    }

    /// Node for a record found while scanning a directory. A directory's
    /// times come from its own "." record, as Linux reads it.
    async fn from_scanned(
        volume: &TcbArc<Iso9660Volume<B>>,
        record: &DirectoryRecord,
        pos: (u64, u64),
    ) -> Result<Self, FsError> {
        let node = Iso9660Node::from_record(volume.clone(), record, pos);
        if !record.is_directory() {
            return Ok(node);
        }
        let mut sector = alloc::vec![0u8; SECTOR_SIZE];
        let dot =
            u64::from(record.extent_lba_le()) + u64::from(record.extended_attribute_record_length);
        volume.read_sector(dot, &mut sector).await?;
        Ok(node.with_date(&dot_record_date(&sector)?))
    }

    /// The first record of this directory that `wanted` accepts, and where it
    /// sits (`isofs_find_entry`: a name that no intact record before the
    /// damage has is not there).
    async fn find_record(
        &self,
        wanted: impl Fn(&str, &DirectoryRecord) -> bool + Send + Sync,
    ) -> Result<(DirectoryRecord, (u64, u64)), FsError> {
        let mut found = None;
        let _ = scan_directory(&self.volume, &self.state, &mut |name, record, pos| {
            if wanted(&name, &record) {
                found = Some((record, pos));
            }
            found.is_none()
        })
        .await;
        found.ok_or(FsError::NotFound)
    }

    /// Up to `max` entries from the `cursor`-th on, and the error that the
    /// scan stopped at, if it did before that.
    ///
    /// "." and ".." are left out per the convention used elsewhere in NARF
    /// (memfs / FAT both omit them from `enumerate_async`); they're surfaced
    /// via `..`/`.` at the path-resolution layer instead.
    async fn list(
        &self,
        cursor: usize,
        max: usize,
    ) -> (Vec<(String, FileType)>, Result<(), FsError>) {
        let mut entries = Vec::new();
        let mut skip = cursor;
        let mut out_of_memory = false;
        let scanned = scan_directory(&self.volume, &self.state, &mut |name, record, _| {
            if name == "." || name == ".." {
                return true;
            }
            if skip != 0 {
                skip -= 1;
                return true;
            }
            if entries.len() >= max {
                return false;
            }
            out_of_memory = entries.try_reserve(1).is_err();
            if out_of_memory {
                return false;
            }
            entries.push((
                name,
                if record.is_directory() {
                    FileType::Dir
                } else {
                    FileType::File
                },
            ));
            entries.len() < max
        })
        .await;
        if out_of_memory {
            return (Vec::new(), Err(FsError::OutOfMemory));
        }
        (entries, scanned)
    }
}

/// The §9.1.5 recording date of the record at the start of a directory's
/// first logical block — its "." record. Linux reads a directory inode from
/// there (`isofs_normalize_block_and_offset`: block = extent + extended
/// attribute length, offset 0) and fails it with EIO when the record is
/// shorter than a directory record header (`isofs_read_inode`).
pub(crate) fn dot_record_date(sector: &[u8]) -> Result<[u8; 7], FsError> {
    if sector.len() < core::mem::size_of::<DirectoryRecord>()
        || usize::from(sector[0]) < core::mem::size_of::<DirectoryRecord>()
    {
        return Err(FsError::Io(BlockError::IOError));
    }
    Ok(read_directory_record(sector, 0).recording_date_time)
}

// ── FileOps ─────────────────────────────────────────────────────────

impl<B: BlockDevice + 'static> FileOps for Iso9660Node<B> {
    /// `isofs_read_inode`: `inode->i_uid = sbi->s_uid; i_gid = sbi->s_gid`
    /// — the mount's `uid=`/`gid=` (root by default, as isofs defaults them,
    /// not the mounting task's).
    fn owners(&self) -> (u32, u32) {
        (self.volume.opts.owners.uid, self.volume.opts.owners.gid)
    }

    fn ino(&self) -> u64 {
        self.ino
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

    /// Read up to `buf.len()` bytes starting at `offset`. ISO 9660
    /// extents are contiguous on the medium (ECMA-119 §6.5.1), so
    /// the byte-to-LBA mapping is trivially:
    ///
    ///   sector_lba    = extent_lba + (offset / SECTOR_SIZE)
    ///   sector_offset = offset % SECTOR_SIZE
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            let (extent_lba, data_length) = {
                let g = self.state.lock();
                (g.extent_lba, g.data_length)
            };
            if offset >= data_length as u64 {
                return Ok(0);
            }
            let mut remaining = core::cmp::min(buf.len() as u64, data_length as u64 - offset);
            let mut current_lba = extent_lba as u64 + offset / SECTOR_SIZE as u64;
            let mut sector_offset = (offset % SECTOR_SIZE as u64) as usize;
            let mut total_read = 0usize;

            let mut sector = alloc::vec![0u8; SECTOR_SIZE];
            while remaining > 0 {
                self.volume.read_sector(current_lba, &mut sector).await?;
                let n = core::cmp::min(remaining as usize, SECTOR_SIZE - sector_offset);
                buf[total_read..total_read + n]
                    .copy_from_slice(&sector[sector_offset..sector_offset + n]);
                total_read += n;
                remaining -= n as u64;
                current_lba += 1;
                sector_offset = 0;
            }
            Ok(total_read)
        })
    }

    /// ECMA-119 §6.1: ISO 9660 volumes are non-rewritable — the
    /// medium is authored offline by mkisofs/xorriso. `write`
    /// always fails with `ReadOnly`.
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Err(FsError::ReadOnly) })
    }

    fn stat(&self) -> Stat {
        self.state.lock().stat
    }

    /// ECMA-119 §6.1 — see `write`. ISO 9660 file extents are
    /// fixed at authoring time.
    fn truncate<'a>(&'a self, _len: u64) -> FsFuture<'a, ()> {
        Box::pin(async move { Err(FsError::ReadOnly) })
    }

    /// Generic-fallback mmap opt-in (#681): this file's bytes cannot
    /// change within the mount — `write`/`truncate` above return
    /// `ReadOnly`, the driver has no create/unlink/rename, and the
    /// medium is authored offline — so the volume assigns this
    /// inode's generation once and it never moves. A node for the
    /// same file minted by a later lookup therefore reports the same
    /// generation, and pages retained through one open are reusable
    /// through any other.
    fn mmap_cache_generation(&self) -> Option<u64> {
        Some(self.volume.cache_generation(self.ino))
    }

    /// The shared-page cache key for this file: the volume anchor
    /// for its inode number, stable across opens, so retained pages
    /// are keyed by the file and not by whichever node object an
    /// open happened to mint.
    fn mmap_backing_identity(&self) -> usize {
        let anchor = self
            .mmap_anchor
            .get_or_init(|| self.volume.mmap_anchor(self.ino));
        Arc::as_ptr(anchor) as usize
    }
}

// ── DirOps ──────────────────────────────────────────────────────────

impl<B: BlockDevice + 'static> DirOps for Iso9660Node<B> {
    /// `dmode=`, else r-x for all — not the VFS's fixed 0755.
    fn dir_mode(&self) -> u16 {
        self.volume.opts.mode(true)
    }

    /// As [`FileOps::owners`]: the mount's ids.
    fn dir_owners(&self) -> (u32, u32) {
        (self.volume.opts.owners.uid, self.volume.opts.owners.gid)
    }

    fn ino(&self) -> u64 {
        self.ino
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        self.attrs()
    }

    /// The directory's "." record date. Without it every ISO 9660 directory
    /// stat'd as the epoch.
    fn dir_mtime_ns(&self) -> narf_filesystem::WallNs {
        self.mtime_ns
    }

    fn dcache_identity(&self) -> (usize, u64, u64) {
        (
            TcbArc::as_ptr(&self.volume) as *const () as usize,
            0,
            self.ino,
        )
    }

    fn rcu_walkable(&self) -> bool {
        true
    }

    fn lookup(&self, _name: &str) -> Option<TcbArc<dyn FileOps>> {
        // Disk-backed FS — synchronous lookup is unsupported. The
        // VFS prefers `lookup_async` automatically.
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
        Box::pin(async move {
            let (record, pos) = self
                .find_record(|found, _| names_match(found, name))
                .await?;
            let node = Iso9660Node::from_scanned(&self.volume, &record, pos).await?;
            Ok(TcbArc::new(node) as TcbArc<dyn FileOps>)
        })
    }

    fn lookup_dir(&self, _name: &str) -> Option<TcbArc<dyn DirOps>> {
        None
    }

    fn lookup_dir_async<'a>(&'a self, name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async move {
            let (record, pos) = self
                .find_record(|found, record| names_match(found, name) && record.is_directory())
                .await?;
            let node = Iso9660Node::from_scanned(&self.volume, &record, pos).await?;
            Ok(TcbArc::new(node) as TcbArc<dyn DirOps>)
        })
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        // Disk-backed FS — sync iteration is not supported. Use
        // `enumerate_async` instead.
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
        Box::pin(async move {
            let (entries, scanned) = self.list(cursor, max).await;
            scanned.map(|()| entries)
        })
    }

    /// `isofs_readdir`: the entries before a damaged record, whose error the
    /// call at its position returns.
    fn readdir_async<'a>(&'a self, pos: u64, max: usize) -> FsFuture<'a, Vec<ReaddirEntry>> {
        Box::pin(async move {
            let Some(ordinal) = dir_ordinal(pos) else {
                return Ok(Vec::new());
            };
            let (entries, scanned) = self.list(ordinal, max).await;
            if entries.is_empty() {
                scanned?;
            }
            Ok(entries_from_ordinal(ordinal, entries))
        })
    }

    // ECMA-119 §6.1: ISO 9660 volumes are non-rewritable. We
    // override every mutating directory operation to surface
    // `ReadOnly` rather than the trait-default `Unsupported`, so
    // callers can distinguish "this medium does not accept writes"
    // from "this driver has not implemented writes yet."
    fn unlink<'a>(&'a self, _name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move { Err(FsError::ReadOnly) })
    }

    fn create<'a>(&'a self, _name: &'a str) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move { Err(FsError::ReadOnly) })
    }

    fn mkdir<'a>(&'a self, _name: &'a str) -> FsFuture<'a, TcbArc<dyn DirOps>> {
        Box::pin(async move { Err(FsError::ReadOnly) })
    }

    fn rmdir<'a>(&'a self, _name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move { Err(FsError::ReadOnly) })
    }

    fn symlink<'a>(
        &'a self,
        _name: &'a str,
        _target: &'a str,
    ) -> FsFuture<'a, TcbArc<dyn FileOps>> {
        Box::pin(async move { Err(FsError::ReadOnly) })
    }

    fn rename<'a>(&'a self, _old_name: &'a str, _new_name: &'a str) -> FsFuture<'a, ()> {
        Box::pin(async move { Err(FsError::ReadOnly) })
    }
}

// ── Directory scan ─────────────────────────────────────────────────

/// Walk a directory's records and hand each to `visit` as
/// `(name, record_header, (block, offset))`, the last being where the
/// record sits (logical block, byte offset in it), until that returns
/// `false`. A `length == 0` byte means "skip to the next sector"
/// (ECMA-119 §9.1.1). The standard keeps a record within its sector;
/// one that crosses into the next is taken too, as on Linux.
///
/// Sectors are read as the walk comes to them, so whatever comes before
/// damage is visited. As in Linux `do_isofs_readdir`, a sector that
/// cannot be read ends the directory and a malformed record is `EIO`.
///
/// The PVD field (§8.4.18) gives us the root extent; nested
/// directory records carry the same `(extent_lba, data_length)`
/// pair for their own bodies.
async fn scan_directory<B: BlockDevice + 'static>(
    volume: &TcbArc<Iso9660Volume<B>>,
    state: &IrqSafeSpinLock<Iso9660NodeState>,
    visit: &mut (dyn FnMut(String, DirectoryRecord, (u64, u64)) -> bool + Send),
) -> Result<(), FsError> {
    const HEADER: usize = core::mem::size_of::<DirectoryRecord>();
    let (extent_lba, data_length) = {
        let g = state.lock();
        (u64::from(g.extent_lba), u64::from(g.data_length))
    };
    let mut sector = alloc::vec![0u8; SECTOR_SIZE];
    let mut loaded = None;
    let mut record = [0u8; u8::MAX as usize];
    let mut offset = 0u64;
    while offset < data_length {
        let block = extent_lba + offset / SECTOR_SIZE as u64;
        let within = (offset % SECTOR_SIZE as u64) as usize;
        if !load_sector(volume, block, &mut sector, &mut loaded).await {
            return Ok(());
        }
        let length = usize::from(sector[within]);
        if length == 0 {
            offset += (SECTOR_SIZE - within) as u64;
            continue;
        }
        let head = length.min(SECTOR_SIZE - within);
        record[..head].copy_from_slice(&sector[within..within + head]);
        if head < length {
            if !load_sector(volume, block + 1, &mut sector, &mut loaded).await {
                return Ok(());
            }
            record[head..length].copy_from_slice(&sector[..length - head]);
        }
        if length < HEADER {
            return Err(FsError::Io(BlockError::IOError));
        }
        let header = read_directory_record(&record, 0);
        let id_end = HEADER + usize::from(header.file_identifier_length);
        if length < id_end {
            return Err(FsError::Io(BlockError::IOError));
        }
        let name = decode_file_identifier(&record[HEADER..id_end]);
        if !visit(name, header, (block, within as u64)) {
            return Ok(());
        }
        offset += length as u64;
    }
    Ok(())
}

/// `isofs_bread`: make `sector` hold sector `lba`, unless `loaded` says that it
/// does. `false` when it cannot be read, as past the end of the device.
async fn load_sector<B: BlockDevice + 'static>(
    volume: &Iso9660Volume<B>,
    lba: u64,
    sector: &mut [u8],
    loaded: &mut Option<u64>,
) -> bool {
    if *loaded == Some(lba) {
        return true;
    }
    *loaded = None;
    if lba >= volume.device.capacity_blocks() || volume.read_sector(lba, sector).await.is_err() {
        return false;
    }
    *loaded = Some(lba);
    true
}

/// Decode an ISO 9660 file identifier (ECMA-119 §7.6 / §9.1.11) to
/// a printable string.
///
/// - The two special single-byte identifiers `0x00` and `0x01` are
///   reserved for the current directory (".") and parent directory
///   ("..") records (§9.1.11.1).
/// - Otherwise the identifier is `name "." extension ";" version`
///   (`d-` or `d1-` characters). The `;version` suffix is dropped
///   for display purposes — every disc tags every file with `;1`
///   and the visible name conventionally omits it.
/// - Directories carry no extension separator and no version suffix
///   in practice, but our decoder is lenient: anything past `;` is
///   stripped regardless.
pub(crate) fn decode_file_identifier(bytes: &[u8]) -> String {
    if bytes.len() == 1 {
        match bytes[0] {
            0x00 => return String::from("."),
            0x01 => return String::from(".."),
            _ => {}
        }
    }
    let mut s = String::with_capacity(bytes.len());
    for &b in bytes {
        if b == b';' {
            break;
        }
        s.push(b as char);
    }
    // ECMA-119 §7.6 leaves a trailing '.' on extensionless files
    // (the separator is mandatory in d1-form). Strip it for the
    // user-visible name.
    if s.ends_with('.') {
        s.pop();
    }
    s
}

/// Compare a stored ISO 9660 name (always uppercase per ECMA-119
/// §7.4.1) against a user-supplied lookup key. ECMA-119 file
/// identifiers are case-insensitive on the medium; we honour that.
pub(crate) fn names_match(stored: &str, query: &str) -> bool {
    stored.eq_ignore_ascii_case(query)
}
