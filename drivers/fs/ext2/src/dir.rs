// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! ext2 directory entry layout + walker helpers.
//!
//! Sources:
//! - Card, Ts'o, Tweedie, §"Directories".
//!   <https://web.mit.edu/tytso/www/linux/ext2intro.html>
//! - Rusling, _The Second Extended File System: Internal Layout_,
//!   §"Directories".
//! - OSDev Wiki, "Ext2 — Directory Entry":
//!   <https://wiki.osdev.org/Ext2#Directory_Entry>
//! - Linux `fs/ext2/dir.c` — `ext2_add_link` / `ext2_delete_entry` /
//!   `ext2_make_empty` consulted post-relicense (NARF is GPL-2.0+
//!   as of 2026-05-20) for the splice + coalesce algorithms.
//! - Linux `fs/ext4/dir.c` — `__ext4_check_dir_entry`, the read-side
//!   validation every directory walker here shares (`check_dir_entry`).

/// Variable-length on-disk directory entry. Each record begins on a
/// 4-byte boundary; `rec_len` is what advances the cursor.
#[derive(Debug, Clone)]
pub struct DirEntry<'a> {
    pub inode: u32,
    pub rec_len: u32,
    pub name_len: u8,
    pub file_type: u8,
    pub name: &'a [u8],
}

/// File-type byte values per OSDev Wiki "Ext2 — Directory Entry,
/// File Type Indicator". The 0 value means "unknown" and is what
/// rev-0 volumes report (since `file_type` overlaps the high byte of
/// the rev-0 `name_len`).
pub mod ftype {
    pub const UNKNOWN: u8 = 0;
    pub const REGULAR: u8 = 1;
    pub const DIR: u8 = 2;
    pub const CHRDEV: u8 = 3;
    pub const BLKDEV: u8 = 4;
    pub const FIFO: u8 = 5;
    pub const SOCK: u8 = 6;
    pub const SYMLINK: u8 = 7;
}

/// Minimum record length that fits a name of `name_len` bytes:
/// 8-byte header + name padded up to a 4-byte boundary.
///
/// Mirrors Linux `EXT2_DIR_REC_LEN(name_len)` in `ext2.h`:
/// `((name_len) + 8 + 3) & ~3`.
pub const fn rec_len_for(name_len: u8) -> u16 {
    let raw = (name_len as u16) + 8;
    (raw + 3) & !3
}

/// A `rec_len` field in bytes (`ext4_rec_len_from_disk`): one record that
/// fills a block of 64 KiB is written as 65535, or 0 by old programs.
pub fn rec_len_from_disk(raw: [u8; 2]) -> u32 {
    match u32::from(u16::from_le_bytes(raw)) {
        0 | 0xFFFF => 1 << 16,
        len => len,
    }
}

/// The `rec_len` field for a record of `len` bytes (`ext4_rec_len_to_disk`).
pub fn rec_len_to_disk(len: usize) -> [u8; 2] {
    u16::try_from(len).unwrap_or(0xFFFF).to_le_bytes()
}

/// In-place mutators for a directory data block.
pub mod splice {
    use super::{ftype, rec_len_for, rec_len_to_disk};

    /// Result of a directory insert attempt against a single block.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum InsertResult {
        /// Splice succeeded; the dirent now lives at `offset`.
        Ok { offset: usize },
        /// No room in this block — caller must extend the directory
        /// (allocate a new logical block) and try again.
        NoRoom,
        /// Name already present in this block — callers surface EEXIST
        /// (`FsError::Busy`), as `ext4_find_dest_de` does.
        Exists,
        /// The block bytes are malformed (e.g. rec_len = 0). Caller
        /// surfaces I/O error.
        Corrupt,
    }

    /// Insert a new directory entry `(inode, name, file_type)` into
    /// `block`. Walks the block looking for either an entry whose
    /// inode is 0 (a zombie slot) with rec_len >= reclen OR a live
    /// entry with enough slack at its tail to be split.
    ///
    /// Mirrors Linux `fs/ext2/dir.c::ext2_add_link`, post-relicense.
    pub fn insert_entry(block: &mut [u8], inode: u32, name: &[u8], file_type: u8) -> InsertResult {
        if name.is_empty() || name.len() > 255 {
            return InsertResult::Corrupt;
        }
        let reclen = rec_len_for(name.len() as u8);
        let blocksize = block.len();
        if blocksize < reclen as usize {
            return InsertResult::NoRoom;
        }

        let mut off = 0usize;
        while off < blocksize {
            // Validate the record before trusting any of its fields:
            // a corrupt `name_len` must not size the duplicate-check
            // slice, and a `rec_len` below the name's minimal record
            // must not underflow the slack arithmetic below. This is
            // the write-side half of Linux's `__ext4_check_dir_entry`
            // (the inode bound needs the superblock, which the splice
            // layer does not have, so it is checked by the callers
            // that walk for reading).
            let cur = match super::check_dir_entry(block, off, u32::MAX) {
                Some(entry) => entry,
                None => return InsertResult::Corrupt,
            };
            let cur_inode = cur.inode;
            let cur_rec_len = cur.rec_len;
            let cur_name_len = cur.name_len;
            let cur_file_type = cur.file_type;

            // ext4 metadata_csum reserves the final 12-byte fake dirent as a
            // checksum carrier. It looks like a reusable inode-zero slot to
            // an ext2 splicer, so recognize its sentinel file type and leave
            // it intact.
            let checksum_tail = cur_inode == 0
                && cur_rec_len == 12
                && cur_name_len == 0
                && cur_file_type == 0xde
                && off + 12 == blocksize;
            if checksum_tail {
                off += 12;
                continue;
            }

            // Duplicate-name check — only against live (inode != 0) entries.
            // `check_dir_entry` has already bounded the name inside the
            // record, so the slice cannot run past the block.
            if cur_inode != 0 && cur.name == name {
                return InsertResult::Exists;
            }

            // Compute slack: how many bytes can this record give up?
            // - Zombie (inode == 0): the whole rec_len is reclaimable.
            // - Live: rec_len - rec_len_for(name_len) is the tail slack,
            //   which validation guarantees is non-negative.
            let minimal = if cur_inode == 0 {
                0
            } else {
                rec_len_for(cur_name_len) as usize
            };
            let avail = cur_rec_len as usize - minimal;
            if avail >= reclen as usize {
                // Splice here. Shrink the existing record to its
                // minimal size; the new record gets the leftover.
                let new_off = off + minimal;
                let new_rec_len = cur_rec_len as usize - minimal;
                if minimal != 0 {
                    // Shrink existing rec_len in place.
                    block[off + 4..off + 6].copy_from_slice(&rec_len_to_disk(minimal));
                }
                // Write the new entry.
                block[new_off..new_off + 4].copy_from_slice(&inode.to_le_bytes());
                block[new_off + 4..new_off + 6].copy_from_slice(&rec_len_to_disk(new_rec_len));
                block[new_off + 6] = name.len() as u8;
                block[new_off + 7] = file_type;
                block[new_off + 8..new_off + 8 + name.len()].copy_from_slice(name);
                // Zero-pad to the record boundary so stale bytes don't leak.
                let tail = new_off + 8 + name.len();
                let pad_end = new_off + new_rec_len;
                if pad_end > tail {
                    for b in &mut block[tail..pad_end] {
                        *b = 0;
                    }
                }
                return InsertResult::Ok { offset: new_off };
            }
            off += cur_rec_len as usize;
        }
        InsertResult::NoRoom
    }

    /// Delete the entry at offset `target_off`, coalescing it with
    /// the preceding entry's rec_len so iteration skips the now-empty
    /// slot. Mirrors Linux `fs/ext2/dir.c::ext2_delete_entry`.
    pub fn delete_entry(block: &mut [u8], target_off: usize) -> Result<(), ()> {
        // The target and every record before it must pass the same
        // checks a reader applies; a corrupt `rec_len` on the way
        // there is damage, not a stride to follow.
        let target = super::check_dir_entry(block, target_off, u32::MAX).ok_or(())?;
        let target_rec_len = target.rec_len as usize;
        // Walk to find the preceding entry whose tail abuts `target_off`.
        let mut prev: Option<(usize, usize)> = None;
        let mut off = 0usize;
        while off < target_off {
            let entry = super::check_dir_entry(block, off, u32::MAX).ok_or(())?;
            let rl = entry.rec_len as usize;
            if off + rl == target_off {
                prev = Some((off, rl));
                break;
            }
            if off + rl > target_off {
                return Err(());
            }
            off += rl;
        }
        match prev {
            Some((p, prev_rec)) => {
                // Coalesce by extending the previous entry's rec_len.
                let merged = rec_len_to_disk(prev_rec + target_rec_len);
                block[p + 4..p + 6].copy_from_slice(&merged);
                // Zero the deleted record's inode/name area for hygiene.
                for b in &mut block[target_off..target_off + 8] {
                    *b = 0;
                }
            }
            None => {
                // First entry deleted — set inode to 0; rec_len stays
                // so iteration jumps past the empty slot.
                block[target_off..target_off + 4].copy_from_slice(&0u32.to_le_bytes());
                block[target_off + 6] = 0; // name_len = 0
                block[target_off + 7] = 0; // file_type = 0
            }
        }
        Ok(())
    }

    /// Write a fresh "." + ".." pair into the first block of an empty
    /// directory, filling the whole block. Mirrors
    /// `fs/ext2/dir.c::ext2_make_empty`.
    pub fn make_empty_dir(block: &mut [u8], self_ino: u32, parent_ino: u32) {
        for b in block.iter_mut() {
            *b = 0;
        }
        let dot_rec_len = rec_len_for(1);
        let dotdot_rec_len = block.len() - usize::from(dot_rec_len);
        // "." entry.
        block[0..4].copy_from_slice(&self_ino.to_le_bytes());
        block[4..6].copy_from_slice(&dot_rec_len.to_le_bytes());
        block[6] = 1;
        block[7] = ftype::DIR;
        block[8] = b'.';
        // ".." entry.
        let off = dot_rec_len as usize;
        block[off..off + 4].copy_from_slice(&parent_ino.to_le_bytes());
        block[off + 4..off + 6].copy_from_slice(&rec_len_to_disk(dotdot_rec_len));
        block[off + 6] = 2;
        block[off + 7] = ftype::DIR;
        block[off + 8] = b'.';
        block[off + 9] = b'.';
    }

    /// `Ok(true)` iff the directory body contains only "." and ".." —
    /// the precondition for rmdir. Mirrors Linux
    /// `fs/ext4/namei.c::ext4_empty_dir`, which walks validated
    /// entries: a record that fails `check_dir_entry` (a trailing
    /// header at the exact end of the region, a `rec_len` overrunning
    /// the block, a live entry with no name or an inode past
    /// `inodes_count`) is `Err(())` — damage the caller reports as
    /// corruption — never "empty" and never an out-of-bounds read of
    /// the name bytes.
    pub fn is_dir_empty(buf: &[u8], inodes_count: u32) -> Result<bool, ()> {
        let mut off = 0usize;
        while off < buf.len() {
            let entry = super::check_dir_entry(buf, off, inodes_count).ok_or(())?;
            if entry.inode != 0 && entry.name != b"." && entry.name != b".." {
                return Ok(false);
            }
            off += entry.rec_len as usize;
        }
        Ok(true)
    }
}

/// Validate and decode the directory entry at `buf[off..]`, the way
/// Linux `fs/ext4/dir.c::__ext4_check_dir_entry` does before any
/// reader trusts a record:
///
/// - the 8-byte header lies inside `buf`;
/// - `rec_len` is at least `EXT4_DIR_REC_LEN(1)` (12), a multiple of
///   4, at least the minimal record for `name_len`, and the whole
///   record lies inside `buf`;
/// - a live entry (`inode != 0`) has a non-empty name and an inode
///   number no greater than `inodes_count` (`s_inodes_count`).
///
/// `None` is a bad entry: the caller stops or reports corruption; it
/// never advances by an unchecked `rec_len` into the middle of a
/// record. Deleted slots (`inode == 0`) and the metadata_csum
/// checksum tail (inode 0, `rec_len` 12, `name_len` 0, type `0xde`)
/// pass, as they do in Linux. The `file_type` byte is deliberately
/// not validated — Linux does not validate it on read either.
pub fn check_dir_entry(buf: &[u8], off: usize, inodes_count: u32) -> Option<DirEntry<'_>> {
    let rest = buf.get(off..)?;
    if rest.len() < 8 {
        return None;
    }
    let inode = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]);
    let rec_len = rec_len_from_disk([rest[4], rest[5]]);
    let name_len = rest[6];
    let file_type = rest[7];

    let minimal = rec_len_for(name_len.max(1));
    if rec_len % 4 != 0 || rec_len < u32::from(minimal) {
        return None;
    }
    if rec_len as usize > rest.len() {
        return None;
    }
    if inode != 0 && (name_len == 0 || inode > inodes_count) {
        return None;
    }
    Some(DirEntry {
        inode,
        rec_len,
        name_len,
        file_type,
        name: &rest[8..8 + name_len as usize],
    })
}

/// Parse the directory entry starting at `buf[off..]` with the
/// structural half of [`check_dir_entry`] (everything but the
/// `s_inodes_count` bound, which needs the superblock). Readers that
/// have the volume must use `check_dir_entry` with the real count.
pub fn parse_entry(buf: &[u8], off: usize) -> Option<DirEntry<'_>> {
    check_dir_entry(buf, off, u32::MAX)
}

/// Walk every entry in a directory block, calling `f` for each live
/// entry. Stops early when `f` returns `false`. A record that fails
/// [`check_dir_entry`] — including a trailing partial header where
/// the records do not tile the block — is `Err(())`, so a corrupt
/// block is reported rather than silently truncated or mis-walked.
pub fn for_each_entry_checked<F: FnMut(&DirEntry<'_>) -> bool>(
    buf: &[u8],
    inodes_count: u32,
    mut f: F,
) -> Result<(), ()> {
    let mut off = 0usize;
    while off < buf.len() {
        let entry = check_dir_entry(buf, off, inodes_count).ok_or(())?;
        let advance = entry.rec_len as usize;
        if entry.inode != 0 && !f(&entry) {
            return Ok(());
        }
        off += advance;
    }
    Ok(())
}

/// [`for_each_entry_checked`] without the inode bound, for callers
/// with no superblock; a bad entry simply ends the walk.
pub fn for_each_entry<F: FnMut(&DirEntry<'_>) -> bool>(buf: &[u8], mut f: F) {
    let _ = for_each_entry_checked(buf, u32::MAX, &mut f);
}
