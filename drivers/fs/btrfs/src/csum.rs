// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Data checksums (the CSUM tree).
//!
//! btrfs stores one checksum for every `sectorsize` block of file data in a
//! separate tree, keyed `(EXTENT_CSUM_OBJECTID, EXTENT_CSUM_KEY, logical)`.
//! Each item body is a packed array of the filesystem's selected checksum type,
//! covering a contiguous logical range starting at `key.offset`. A real Linux
//! kernel verifies these on every data read, so the read and write paths must
//! agree on both the algorithm and its on-disk width.

use alloc::vec::Vec;

use narf_block::BlockDevice;
use narf_filesystem::FsError;

use crate::format::{self, BtrfsKey};
use crate::volume::BtrfsVolume;

/// Look up the stored data checksum for the sector at logical address `logical`
/// (which must be `sectorsize`-aligned). Returns `None` if no csum item covers
/// it (e.g. a `nodatasum` extent).
pub async fn find_csum<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    csum_root: u64,
    logical: u64,
    sectorsize: u64,
) -> Result<Option<Vec<u8>>, FsError> {
    let csum_bytes = crate::checksum::size(vol.csum_type())?;
    // The covering item is the greatest csum key <= `logical`: one O(log N)
    // descent. (Scanning from offset 0 made every data-sector read walk the
    // whole csum tree, which on an installed root is hundreds of thousands
    // of items.)
    let ceiling = BtrfsKey::new(
        format::EXTENT_CSUM_OBJECTID,
        format::EXTENT_CSUM_KEY,
        logical.saturating_add(1),
    );
    let Some((key, body)) = crate::btree::last_before(vol, csum_root, &ceiling).await? else {
        return Ok(None);
    };
    if key.objectid != format::EXTENT_CSUM_OBJECTID || key.item_type != format::EXTENT_CSUM_KEY {
        return Ok(None);
    }
    if body.len() % csum_bytes != 0 {
        return Err(FsError::InvalidData);
    }
    let sectors = (body.len() / csum_bytes) as u64;
    let covered_end = key.offset + sectors * sectorsize;
    if logical >= covered_end {
        return Ok(None);
    }
    let idx = ((logical - key.offset) / sectorsize) as usize;
    let start = idx.checked_mul(csum_bytes).ok_or(FsError::InvalidData)?;
    let stored = body
        .get(start..start + csum_bytes)
        .ok_or(FsError::InvalidData)?;
    Ok(Some(stored.to_vec()))
}

/// Read an arbitrary byte range of data through sector checksums. Every sector
/// with a CSUM-tree entry is accepted from the first SINGLE/DUP copy matching
/// that digest; sectors without entries retain btrfs `nodatasum` semantics and
/// are read without verification.
pub async fn read_checked<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    csum_root: u64,
    logical: u64,
    len: usize,
) -> Result<Vec<u8>, FsError> {
    read_checked_for_cache(vol, csum_root, logical, len, None)
        .await
        .map(|(bytes, _)| bytes)
}

/// The ordinary checked read, also reporting whether every sector actually
/// had a checksum. Missing checksums are valid for nodatasum or newly staged
/// data, but those bytes must not populate a cache of verified windows.
/// `owner` is the `(inode, file offset)` of `logical`, which a repair of a
/// bad mirror reports ([`crate::repair`]).
pub(crate) async fn read_checked_for_cache<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    csum_root: u64,
    logical: u64,
    len: usize,
    owner: Option<(u64, u64)>,
) -> Result<(Vec<u8>, bool), FsError> {
    if len == 0 {
        return Ok((Vec::new(), true));
    }
    let sectorsize = u64::from(vol.sectorsize());
    let start = logical / sectorsize * sectorsize;
    let end = logical
        .checked_add(len as u64)
        .ok_or(FsError::InvalidData)?
        .div_ceil(sectorsize)
        .checked_mul(sectorsize)
        .ok_or(FsError::InvalidData)?;
    let total = usize::try_from(end - start).map_err(|_| FsError::InvalidData)?;
    let mut checked = Vec::with_capacity(total);
    let mut fully_verified = true;
    let mut sector = start;
    while sector < end {
        let bytes = match find_csum(vol, csum_root, sector, sectorsize).await? {
            Some(stored) => {
                let owner = owner.map(|(ino, file_off)| {
                    (ino, file_off.saturating_add(sector).saturating_sub(logical))
                });
                vol.read_logical_checked(sector, sectorsize as usize, &stored, owner)
                    .await?
            }
            None => {
                fully_verified = false;
                vol.read_logical(sector, sectorsize as usize).await?
            }
        };
        checked.extend_from_slice(&bytes);
        sector += sectorsize;
    }
    let offset = usize::try_from(logical - start).map_err(|_| FsError::InvalidData)?;
    Ok((checked[offset..offset + len].to_vec(), fully_verified))
}

/// Verify that every physical `sectorsize` block of a file's regular extents
/// matches its stored data checksum. For compressed extents btrfs checksums the
/// sector-padded compressed payload, not the inflated bytes. `Ok(true)` if all
/// present csums match; `Ok(false)` on any mismatch or missing csum.
pub async fn verify_file_data_csums<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    tree_root: u64,
    csum_root: u64,
    ino: u64,
) -> Result<bool, FsError> {
    let sectorsize = u64::from(vol.sectorsize());
    let extents = crate::btree::collect_for(vol, tree_root, ino, format::EXTENT_DATA_KEY).await?;
    for (key, body) in &extents {
        if body.len() < 53 || body[20] != format::FILE_EXTENT_REG {
            continue;
        }
        let disk_bytenr = format::le64(body, 21)?;
        let disk_num_bytes = format::le64(body, 29)?;
        if disk_bytenr == 0 {
            continue; // hole
        }
        // The file offset `disk_bytenr` itself would sit at.
        let file_base = key.offset.saturating_sub(format::le64(body, 37)?);
        let mut off = 0u64;
        while off < disk_num_bytes {
            let logical = disk_bytenr + off;
            match find_csum(vol, csum_root, logical, sectorsize).await? {
                Some(stored)
                    if vol
                        .read_logical_checked(
                            logical,
                            sectorsize as usize,
                            &stored,
                            Some((ino, file_base.saturating_add(off))),
                        )
                        .await
                        .is_ok() => {}
                _ => return Ok(false),
            }
            off += sectorsize;
        }
    }
    Ok(true)
}

/// Compute the packed csum-item body (one selected digest per sector) for a
/// freshly written `data` extent. Used by the write path to emit csums.
pub fn compute_csums(csum_type: u16, data: &[u8], sectorsize: usize) -> Result<Vec<u8>, FsError> {
    if sectorsize == 0 {
        return Err(FsError::InvalidData);
    }
    let csum_bytes = crate::checksum::size(csum_type)?;
    let sectors = data.len().div_ceil(sectorsize);
    let mut out = Vec::with_capacity(sectors * csum_bytes);
    let mut off = 0usize;
    while off < data.len() {
        let end = (off + sectorsize).min(data.len());
        let sum = crate::checksum::digest(csum_type, &data[off..end])?;
        out.extend_from_slice(&sum[..csum_bytes]);
        off += sectorsize;
    }
    Ok(out)
}
