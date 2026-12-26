// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! exFAT 32-byte directory entries.
//!
//! Clean-room. exFAT directories are streams of 32-byte entries, but
//! unlike FAT each logical "file" is a *group* of entries: a primary
//! File Directory Entry (type 0x85) followed by its Stream Extension
//! Entry (type 0xC0) and one or more File Name Entries (type 0xC1).
//! Other primary types (Allocation Bitmap 0x81, Up-case Table 0x82,
//! Volume Label 0x83) sit alone in the root directory.
//!
//! References:
//! - exFAT file system specification (Microsoft, 2019),
//!   §6.1 EntryType byte (high bit = InUse, next = Critical, etc.).
//!   §7.1 Allocation Bitmap Directory Entry (type 0x81).
//!   §7.2 Up-case Table Directory Entry (type 0x82).
//!   §7.3 Volume Label Directory Entry (type 0x83).
//!   §7.4 File Directory Entry (type 0x85).
//!   §7.6 Stream Extension Directory Entry (type 0xC0).
//!   §7.6.5 GeneralSecondaryFlags — bit 0 AllocationPossible,
//!   bit 1 NoFatChain (data is contiguous).
//!   §7.7 File Name Directory Entry (type 0xC1) — 15 UTF-16 chars
//!   per slot.
//!   <https://learn.microsoft.com/en-us/windows/win32/fileio/exfat-specification>

/// Size of every exFAT directory entry, in bytes (§6 — fixed).
pub const DIR_ENTRY_SIZE: usize = 32;

/// EntryType byte values (§6.1 + §7.x). The high bit (`0x80`)
/// indicates "InUse"; clearing it tombstones the slot.
pub mod entry_type {
    /// §7.1 Allocation Bitmap.
    pub const ALLOCATION_BITMAP: u8 = 0x81;
    /// §7.2 Up-case Table.
    pub const UPCASE_TABLE: u8 = 0x82;
    /// §7.3 Volume Label (may be absent if no label is set).
    pub const VOLUME_LABEL: u8 = 0x83;
    /// §7.4 File / directory primary entry.
    pub const FILE: u8 = 0x85;
    /// §7.6 Stream Extension secondary entry.
    pub const STREAM_EXTENSION: u8 = 0xC0;
    /// §7.7 File Name secondary entry.
    pub const FILE_NAME: u8 = 0xC1;

    /// §6.1 — TypeImportance bit. We don't dispatch on it but the
    /// helpers below check the high "InUse" bit (`0x80`) which the
    /// spec defines as the "EntryType is non-zero" rule.
    pub const IN_USE_MASK: u8 = 0x80;

    /// §6 — value `0x00` terminates the directory chain. Anything
    /// else with the high bit clear is a tombstoned (deleted) slot
    /// that scanners must skip.
    pub const END_OF_DIRECTORY: u8 = 0x00;
}

/// FileAttributes bits (§7.4.4).
pub mod file_attr {
    pub const READ_ONLY: u16 = 0x0001;
    pub const HIDDEN: u16 = 0x0002;
    pub const SYSTEM: u16 = 0x0004;
    pub const DIRECTORY: u16 = 0x0010;
    pub const ARCHIVE: u16 = 0x0020;
}

/// GeneralSecondaryFlags bits inside the Stream Extension entry
/// (§7.6.5). `NO_FAT_CHAIN` means the FAT is bypassed entirely and
/// the data is one contiguous run of `data_length` bytes.
pub mod stream_flags {
    pub const ALLOCATION_POSSIBLE: u8 = 0x01;
    pub const NO_FAT_CHAIN: u8 = 0x02;
}

/// §7.4 File Directory Entry (type 0x85). Primary entry; describes
/// attributes + timestamps. The "SecondaryCount" field counts the
/// 0xC0/0xC1 follow-on entries that complete the file's record.
#[repr(C, packed)]
#[derive(Debug, Copy, Clone)]
pub struct FileDirectoryEntry {
    pub entry_type: u8,
    /// §7.4.2 — count of secondary entries (1 stream + N filename).
    pub secondary_count: u8,
    /// §7.4.3 — set checksum over all 32-byte entries in the group;
    /// verified on scan and recomputed on every group edit.
    pub set_checksum: u16,
    pub file_attributes: u16,
    pub reserved1: u16,
    pub create_timestamp: u32,
    pub last_modified_timestamp: u32,
    pub last_accessed_timestamp: u32,
    pub create_10ms_increment: u8,
    pub last_modified_10ms_increment: u8,
    pub create_utc_offset: u8,
    pub last_modified_utc_offset: u8,
    pub last_accessed_utc_offset: u8,
    pub reserved2: [u8; 7],
}

/// Linux `mktime64` (kernel/time/time.c), Gauss's algorithm, including
/// its handling of out-of-range fields: month 0 is the previous December,
/// day 0 the last day of the previous month.
fn mktime64(year0: i64, mon0: i64, day: i64, hour: i64, min: i64, sec: i64) -> i64 {
    let (mut year, mut mon) = (year0, mon0 - 2);
    // 1..12 -> 11,12,1..10: puts Feb last since it has the leap day.
    if mon <= 0 {
        mon += 12;
        year -= 1;
    }
    (((year / 4 - year / 100 + year / 400 + 367 * mon / 12 + day) + year * 365 - 719_499) * 24
        + hour)
        * 60
        * 60
        + min * 60
        + sec
}

/// §7.4.10 UtcOffset bit 7 (`EXFAT_TZ_VALID`): the low 7 bits hold a
/// signed offset from UTC in 15-minute units.
pub const EXFAT_TZ_VALID: u8 = 0x80;

/// An exFAT timestamp (§7.4.8: time in the low 16 bits, date in the high
/// 16), its 10 ms increment and its UTC-offset byte, to wall-clock
/// nanoseconds since the epoch. Exactly Linux's `exfat_get_entry_time`:
/// the date/time fields go through `mktime64` unvalidated, a 10 ms byte
/// of 0..199 adds whole seconds plus centiseconds, and a VALID offset
/// converts the local fields to UTC (`exfat_adjust_tz`: 0x00..0x3F is
/// east of UTC and subtracted, 0x40..0x7F is west and added). Without
/// the valid bit, `tz_offset_min` (`exfat_tz_offset`: the `time_offset=`
/// option, or `-sys_tz.tz_minuteswest` with `sys_tz`) is subtracted.
pub fn exfat_time_to_unix_ns(tz: u8, timestamp: u32, time_cs: u8, tz_offset_min: i64) -> u64 {
    let t = i64::from(timestamp & 0xFFFF);
    let d = i64::from(timestamp >> 16);
    let mut sec = mktime64(
        1980 + (d >> 9),
        (d >> 5) & 0x000F,
        d & 0x001F,
        t >> 11,
        (t >> 5) & 0x003F,
        (t & 0x001F) << 1,
    );
    let mut nsec = 0u64;
    if time_cs != 0 {
        sec += i64::from(time_cs / 100);
        nsec = u64::from(time_cs % 100) * 10_000_000;
    }
    if tz & EXFAT_TZ_VALID != 0 {
        let off = i64::from(tz & !EXFAT_TZ_VALID);
        if off <= 0x3F {
            sec -= off * 15 * 60;
        } else {
            sec += (0x80 - off) * 15 * 60;
        }
    } else {
        sec -= tz_offset_min * 60;
    }
    if sec < 0 {
        return 0;
    }
    sec as u64 * 1_000_000_000 + nsec
}

/// An exFAT inode's times as Linux's `exfat_find` + `exfat_fill_inode`
/// build them: mtime from LastModified (with its 10 ms increment and
/// offset), ctime = mtime, atime from LastAccessed (no 10 ms field exists
/// for it). Nanoseconds since the epoch.
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct ExfatTimes {
    /// To 10 ms. What is shown and stored of it is even seconds
    /// ([`Self::shown_atime`]).
    pub atime_ns: u64,
    pub mtime_ns: u64,
    /// Only in memory: an entry has none, and what is read from one starts
    /// with its mtime.
    pub ctime_ns: u64,
}

impl ExfatTimes {
    pub fn from_entry(e: &FileDirectoryEntry, tz_offset_min: i64) -> Self {
        let mtime_ns = exfat_time_to_unix_ns(
            e.last_modified_utc_offset,
            e.last_modified_timestamp,
            e.last_modified_10ms_increment,
            tz_offset_min,
        );
        Self {
            mtime_ns,
            ctime_ns: mtime_ns,
            atime_ns: exfat_time_to_unix_ns(
                e.last_accessed_utc_offset,
                e.last_accessed_timestamp,
                0,
                tz_offset_min,
            ),
        }
    }

    /// The root directory has no file entry; Linux's `exfat_read_root`
    /// stamps the mount time (`simple_inode_init_ts`, truncated to the
    /// 10 ms `s_time_gran`) and rounds atime down to 2 seconds
    /// (`exfat_truncate_inode_atime`).
    pub fn root_at(now_ns: u64) -> Self {
        let mut times = Self::default();
        times.init(now_ns - now_ns % 10_000_000);
        times
    }

    /// `simple_inode_init_ts` and `exfat_truncate_inode_atime`.
    pub fn init(&mut self, now_ns: u64) {
        self.modify(now_ns);
        self.atime_ns = now_ns;
        self.atime_ns = self.shown_atime();
    }

    /// mtime and ctime are `now_ns`.
    pub fn modify(&mut self, now_ns: u64) {
        self.mtime_ns = now_ns;
        self.ctime_ns = now_ns;
    }

    /// `exfat_truncate_atime`.
    pub fn shown_atime(&self) -> u64 {
        self.atime_ns - self.atime_ns % 2_000_000_000
    }

    /// Put them into the bytes of a file entry (`__exfat_write_inode`).
    pub fn store(&self, entry: &mut [u8]) {
        let (ts, cs) = unix_ns_to_exfat(self.mtime_ns);
        entry[12..16].copy_from_slice(&ts.to_le_bytes());
        entry[21] = cs;
        entry[23] = EXFAT_TZ_VALID;
        let (ts, _) = unix_ns_to_exfat(self.shown_atime());
        entry[16..20].copy_from_slice(&ts.to_le_bytes());
        entry[24] = EXFAT_TZ_VALID;
    }
}

/// §7.6 Stream Extension Directory Entry (type 0xC0). Always
/// follows the 0x85 primary; carries the name length, name hash,
/// allocation flags, first cluster, and data length.
#[repr(C, packed)]
#[derive(Debug, Copy, Clone)]
pub struct StreamExtensionEntry {
    pub entry_type: u8,
    /// §7.6.5 — see `stream_flags`.
    pub general_secondary_flags: u8,
    pub reserved1: u8,
    /// §7.6.7 — character count of the file name (UTF-16 units).
    pub name_length: u8,
    /// §7.6.8 — hash of the up-cased UTF-16 name; used to skip
    /// full name comparison on lookup.
    pub name_hash: u16,
    pub reserved2: u16,
    /// §7.6.9 — valid data length (≤ DataLength).
    pub valid_data_length: u64,
    pub reserved3: u32,
    /// §7.6.11 — first cluster of the file's data.
    pub first_cluster: u32,
    /// §7.6.12 — total allocated length, in bytes.
    pub data_length: u64,
}

/// §7.7 File Name Directory Entry (type 0xC1). Carries up to 15
/// UTF-16 code units of the file name; multiple slots concatenate.
#[repr(C, packed)]
#[derive(Debug, Copy, Clone)]
pub struct FileNameEntry {
    pub entry_type: u8,
    pub general_secondary_flags: u8,
    /// §7.7.3 — 15 UTF-16 code units of name fragment.
    pub file_name: [u16; 15],
}

/// §7.1 Allocation Bitmap Directory Entry (type 0x81). The bitmap
/// stream itself lives in the cluster heap starting at
/// `first_cluster`; one bit per cluster.
#[repr(C, packed)]
#[derive(Debug, Copy, Clone)]
pub struct AllocationBitmapEntry {
    pub entry_type: u8,
    /// §7.1.2 — bit 0 selects FAT 0 vs FAT 1 (TexFAT). For non-
    /// TexFAT volumes (NumberOfFats == 1) this byte is 0.
    pub bitmap_flags: u8,
    pub reserved: [u8; 18],
    pub first_cluster: u32,
    pub data_length: u64,
}

/// §7.2 Up-case Table Directory Entry (type 0x82). The table
/// itself lives in the cluster heap starting at `first_cluster`;
/// it's an array of u16 (input-char → upper-cased-char), at most
/// 0x10000 entries.
#[repr(C, packed)]
#[derive(Debug, Copy, Clone)]
pub struct UpcaseTableEntry {
    pub entry_type: u8,
    pub reserved1: [u8; 3],
    /// §7.2.3 — table_checksum, computed over the bytes of the
    /// up-case table per §7.2.3; verified at mount, and a mismatch
    /// keeps the volume read-only (name hashes would be unreliable).
    pub table_checksum: u32,
    pub reserved2: [u8; 12],
    pub first_cluster: u32,
    pub data_length: u64,
}

// ── Spec §6 helpers — entry-type classification ─────────────────────

/// True iff the slot is the end-of-directory sentinel (§6: byte 0
/// equal to `0x00` terminates the directory stream entirely).
pub fn is_end_of_directory(entry_type: u8) -> bool {
    entry_type == entry_type::END_OF_DIRECTORY
}

/// True iff the slot is in use (high bit of EntryType set, §6.1).
/// A cleared high bit on a non-zero type means a tombstoned entry
/// — skip without terminating the scan.
pub fn is_in_use(entry_type: u8) -> bool {
    (entry_type & entry_type::IN_USE_MASK) != 0
}

// ── Spec §7.6.8 — name hash ─────────────────────────────────────────

/// Compute the §7.6.8 NameHash over an up-cased UTF-16 name. The
/// hash hashes the *little-endian byte image* of the up-cased
/// UTF-16 name, two bytes at a time. Used as a fast-reject filter
/// before full comparison during lookup.
pub fn name_hash(upcased_utf16: &[u16]) -> u16 {
    let mut hash: u16 = 0;
    for &cu in upcased_utf16 {
        let bytes = cu.to_le_bytes();
        for &b in &bytes {
            // §7.6.8 pseudocode: rotate-right-1 + add.
            hash = ((hash & 1) << 15) | (hash >> 1);
            hash = hash.wrapping_add(b as u16);
        }
    }
    hash
}

// ── Spec §7.7.3 — file-name fragment extraction ─────────────────────

/// Append at most `take` UTF-16 code units from this `0xC1` slot's
/// `file_name` field into `out`. Spec §7.7.3 says the name slots
/// are concatenated in order; trailing positions inside the LAST
/// slot beyond the StreamExtension's `name_length` are ignored.
/// Returns the number of code units appended.
pub fn extract_file_name_fragment(entry: &FileNameEntry, out: &mut [u16], take: usize) -> usize {
    let n = take.min(15).min(out.len());
    let name = entry.file_name;
    out[..n].copy_from_slice(&name[..n]);
    n
}

// ── Spec §6.3.3 — SetChecksum over a directory-entry group ─────────

/// Compute the §6.3.3 SetChecksum over the byte image of a primary
/// FileDirectoryEntry plus every secondary entry. The two bytes at
/// offsets 2 and 3 of the primary entry (the checksum field
/// itself) are skipped — they're written back after the checksum
/// is computed.
///
/// Algorithm (§6.3.3):
///   for byte_index in 0..len:
///     if byte_index in {2, 3}: continue
///     checksum = ((checksum & 1) << 15) | (checksum >> 1) + byte
pub fn set_checksum(group: &[u8]) -> u16 {
    let mut sum: u16 = 0;
    for (i, &b) in group.iter().enumerate() {
        if i == 2 || i == 3 {
            continue;
        }
        sum = ((sum & 1) << 15)
            .wrapping_add(sum >> 1)
            .wrapping_add(b as u16);
    }
    sum
}

/// Re-compute the SetChecksum on `group` and write it back into the
/// primary entry's bytes 2..4 (little-endian). Used by both
/// verification (paired with `verify_set_checksum`) and write
/// (computing a fresh checksum after editing a group).
pub fn finalize_set_checksum(group: &mut [u8]) {
    let cs = set_checksum(group);
    group[2..4].copy_from_slice(&cs.to_le_bytes());
}

/// Verify that the SetChecksum in `group[2..4]` matches the
/// recomputation. Returns `true` iff valid.
pub fn verify_set_checksum(group: &[u8]) -> bool {
    if group.len() < 4 {
        return false;
    }
    let stored = u16::from_le_bytes([group[2], group[3]]);
    set_checksum(group) == stored
}

/// Re-compute and write back the SetChecksum for a directory-entry
/// group that has been modified. Equivalent to [`finalize_set_checksum`];
/// exposed under this name so dir-mutation callers have a clearly
/// named entry point for "I've changed a secondary entry, now fix up
/// the primary's checksum field."
///
/// Per MS exFAT spec §6.3.2 / §7.4.3 the checksum is stored at
/// bytes 2..4 (little-endian) of the first (primary) entry.
///
/// # Panics
/// Panics if `set.len() < 4` — the minimum size for a group with a
/// primary entry is 32 bytes (one entry), but the caller must supply
/// at least 4 bytes for the checksum field to exist.
pub fn recompute_set_checksum(set: &mut [u8]) {
    finalize_set_checksum(set);
}

/// exFAT directory entry-set checksum (Microsoft exFAT spec §6.3.3,
/// Linux `exfat_calc_chksum16` in fs/exfat/dir.c): every entry set
/// (file entry + stream extension + name entries) carries a 16-bit
/// checksum in the primary entry, computed over the whole set with the
/// checksum field itself (bytes 2..4 of the first entry) skipped. A
/// torn directory write after power loss (#3687) is detected by this
/// checksum before any name in the set is trusted.
pub fn exfat_entry_set_checksum(entries: &[[u8; 32]]) -> u16 {
    let mut sum: u16 = 0;
    for (index, entry) in entries.iter().enumerate() {
        for (byte_index, &byte) in entry.iter().enumerate() {
            if index == 0 && (byte_index == 2 || byte_index == 3) {
                continue;
            }
            sum = sum.rotate_right(1).wrapping_add(u16::from(byte));
        }
    }
    sum
}

/// Entry types in a file entry set (spec §6.3/§7): primary file entry,
/// stream-extension secondary, file-name secondaries. The
/// `secondary_count` in the primary bounds the set; a set that runs past
/// the directory cluster is corruption, not a short name.
pub const EXFAT_ENTRY_FILE: u8 = 0x85;
pub const EXFAT_ENTRY_STREAM: u8 = 0xC0;
pub const EXFAT_ENTRY_NAME: u8 = 0xC1;
pub const EXFAT_ENTRY_BITMAP: u8 = 0x81;
pub const EXFAT_ENTRY_UPCASE: u8 = 0x82;
pub const EXFAT_ENTRY_LABEL: u8 = 0x83;
pub const EXFAT_ENTRY_GUID: u8 = 0xA0;
pub const EXFAT_ENTRY_TEXFAT_PADDING: u8 = 0xA1;
pub const EXFAT_ENTRY_VENDOR_EXT: u8 = 0xA2;
pub const EXFAT_ENTRY_VENDOR_ALLOC: u8 = 0xA3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExfatEntrySetVerdict {
    /// Shape and checksum both check out; name entries = count - 1.
    Valid { name_entries: u8 },
    /// First entry is not a primary file entry.
    NotPrimary,
    /// Secondary count is zero (a file set needs at least the stream
    /// extension) or the set overruns the entries supplied.
    BadSecondaryCount,
    /// Second entry is not the stream extension.
    MissingStreamExtension,
    /// A name slot holds a non-name entry type.
    BadNameEntry(u8),
    /// Stored checksum disagrees with the computed one (torn write).
    ChecksumMismatch { stored: u16, computed: u16 },
}

/// Validate one entry set exactly as Linux `exfat_get_dentry_set` /
/// `exfat_validate_entry_set` order it: primary type, secondary count
/// bounds, stream extension second, name entries after, checksum last
/// (so a structurally impossible set is refused even if its checksum
/// was crafted to match).
pub fn exfat_validate_entry_set(entries: &[[u8; 32]]) -> ExfatEntrySetVerdict {
    let Some(primary) = entries.first() else {
        return ExfatEntrySetVerdict::NotPrimary;
    };
    if primary[0] != EXFAT_ENTRY_FILE {
        return ExfatEntrySetVerdict::NotPrimary;
    }
    let secondary = primary[1];
    if secondary == 0 || usize::from(secondary) + 1 > entries.len() {
        return ExfatEntrySetVerdict::BadSecondaryCount;
    }
    let set = &entries[..=usize::from(secondary)];
    if set[1][0] != EXFAT_ENTRY_STREAM {
        return ExfatEntrySetVerdict::MissingStreamExtension;
    }
    for entry in &set[2..] {
        if entry[0] != EXFAT_ENTRY_NAME {
            return ExfatEntrySetVerdict::BadNameEntry(entry[0]);
        }
    }
    let stored = u16::from_le_bytes([primary[2], primary[3]]);
    let computed = exfat_entry_set_checksum(set);
    if stored != computed {
        return ExfatEntrySetVerdict::ChecksumMismatch { stored, computed };
    }
    ExfatEntrySetVerdict::Valid {
        name_entries: secondary - 1,
    }
}

/// Name capacity of a set: each name entry holds 15 UTF-16 code units,
/// and the stream extension's `name_length` (1..=255) must fit.
pub fn exfat_name_fits(name_entries: u8, name_length: u8) -> bool {
    name_length >= 1 && usize::from(name_length) <= usize::from(name_entries) * 15
}

/// Secondary count a name of `name_length` code units needs:
/// 1 stream extension + ceil(length / 15) name entries.
pub const fn exfat_secondary_count(name_length: u8) -> Option<u8> {
    if name_length == 0 {
        return None;
    }
    let names = (name_length as u16).div_ceil(15) as u8;
    Some(1 + names)
}

#[cfg(test)]
mod wave3_exfat_entryset_tests {
    use super::*;

    fn make_set(name_length: u8) -> [[u8; 32]; 4] {
        let mut set = [[0u8; 32]; 4];
        set[0][0] = EXFAT_ENTRY_FILE;
        set[0][1] = exfat_secondary_count(name_length).unwrap();
        set[1][0] = EXFAT_ENTRY_STREAM;
        set[1][3] = name_length;
        set[2][0] = EXFAT_ENTRY_NAME;
        set[3][0] = EXFAT_ENTRY_NAME;
        let n = usize::from(set[0][1]) + 1;
        let sum = exfat_entry_set_checksum(&set[..n]);
        set[0][2..4].copy_from_slice(&sum.to_le_bytes());
        set
    }

    #[test]
    fn valid_set_round_trips() {
        let set = make_set(20);
        assert_eq!(
            exfat_validate_entry_set(&set),
            ExfatEntrySetVerdict::Valid { name_entries: 2 }
        );
        let short = make_set(5);
        assert_eq!(
            exfat_validate_entry_set(&short[..3]),
            ExfatEntrySetVerdict::Valid { name_entries: 1 }
        );
    }

    #[test]
    fn torn_write_breaks_checksum() {
        let mut set = make_set(20);
        set[2][5] ^= 0xFF;
        assert!(matches!(
            exfat_validate_entry_set(&set),
            ExfatEntrySetVerdict::ChecksumMismatch { .. }
        ));
    }

    #[test]
    fn structural_refusals_precede_checksum() {
        let mut set = make_set(20);
        set[1][0] = EXFAT_ENTRY_NAME;
        assert_eq!(
            exfat_validate_entry_set(&set),
            ExfatEntrySetVerdict::MissingStreamExtension
        );
        let mut set = make_set(20);
        set[3][0] = EXFAT_ENTRY_LABEL;
        assert_eq!(
            exfat_validate_entry_set(&set),
            ExfatEntrySetVerdict::BadNameEntry(EXFAT_ENTRY_LABEL)
        );
        let mut set = make_set(20);
        set[0][1] = 0;
        assert_eq!(
            exfat_validate_entry_set(&set),
            ExfatEntrySetVerdict::BadSecondaryCount
        );
        assert_eq!(
            exfat_validate_entry_set(&[]),
            ExfatEntrySetVerdict::NotPrimary
        );
    }

    #[test]
    fn name_capacity_math() {
        assert_eq!(exfat_secondary_count(1), Some(2));
        assert_eq!(exfat_secondary_count(15), Some(2));
        assert_eq!(exfat_secondary_count(16), Some(3));
        assert_eq!(exfat_secondary_count(255), Some(18));
        assert_eq!(exfat_secondary_count(0), None);
        assert!(exfat_name_fits(2, 30));
        assert!(!exfat_name_fits(2, 31));
        assert!(!exfat_name_fits(2, 0));
    }

    #[test]
    fn checksum_skips_its_own_field() {
        let mut set = make_set(5);
        let before = exfat_entry_set_checksum(&set[..3]);
        set[0][2] = 0xAA;
        set[0][3] = 0xBB;
        assert_eq!(exfat_entry_set_checksum(&set[..3]), before);
    }
}

// 1980-01-01T00:00:00Z and 2107-12-31T23:59:59Z in Unix seconds:
// `EXFAT_MIN_TIMESTAMP_SECS` and `EXFAT_MAX_TIMESTAMP_SECS`.
pub(crate) const MIN_SEC: u64 = 315_532_800;
pub(crate) const MAX_SEC: u64 = 4_354_819_199;

/// Encode wall-clock nanoseconds since the epoch as an exFAT
/// timestamp (§7.4.8) plus its 10 ms increment, in UTC (the caller
/// stamps the UTC-offset byte `EXFAT_TZ_VALID | 0`). Values before
/// 1980-01-01 clamp to the epoch of the format; values past
/// 2107-12-31 clamp to its last representable instant, as Linux's
/// `exfat_set_entry_time` clamps to the timestamp range.
pub fn unix_ns_to_exfat(ns: u64) -> (u32, u8) {
    const NS: u64 = 1_000_000_000;
    let sec = (ns / NS).clamp(MIN_SEC, MAX_SEC);
    let centis = if sec == MAX_SEC && ns / NS > MAX_SEC {
        0
    } else {
        (ns % NS) / 10_000_000
    };
    // Civil-from-days (Howard Hinnant's algorithm), days since epoch.
    let days = (sec / 86_400) as i64;
    let secs_of_day = sec % 86_400;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    let date = (((year - 1980) as u32) << 9) | ((month as u32) << 5) | day as u32;
    let hour = secs_of_day / 3600;
    let min = (secs_of_day % 3600) / 60;
    let sec2 = secs_of_day % 60;
    // The 10 ms field counts from the even second the timestamp
    // stores: an odd second contributes 100 centiseconds.
    let time_cs = (sec2 % 2) * 100 + centis;
    let time = ((hour as u32) << 11) | ((min as u32) << 5) | ((sec2 / 2) as u32);
    ((date << 16) | time, time_cs as u8)
}

#[cfg(test)]
mod timestamp_encode_tests {
    use super::*;

    #[test]
    fn encode_round_trips_through_decode() {
        for ns in [
            315_532_800_000_000_000u64,
            1_700_000_000_570_000_000,
            951_827_696_990_000_000,
            4_354_819_199_000_000_000,
        ] {
            let (ts, cs) = unix_ns_to_exfat(ns);
            assert_eq!(exfat_time_to_unix_ns(EXFAT_TZ_VALID, ts, cs, 0), ns);
        }
        // Before the format epoch: clamps to 1980-01-01.
        let (ts, cs) = unix_ns_to_exfat(0);
        assert_eq!(
            exfat_time_to_unix_ns(EXFAT_TZ_VALID, ts, cs, 0),
            315_532_800_000_000_000
        );
    }
}
