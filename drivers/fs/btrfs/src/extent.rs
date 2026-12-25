// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! File data: `EXTENT_DATA` items (`struct btrfs_file_extent_item`) and the
//! read path.
//!
//! A regular file's data is described by `EXTENT_DATA` items keyed by file
//! offset. An item is either *inline* (the bytes live in the item body, only for
//! small tails at offset 0) or *regular* (the body points at a data extent by
//! logical address). A hole is a regular item with `disk_bytenr == 0`, or —
//! under the `no-holes` feature — simply the absence of an item over that range;
//! either way the gap reads as zeros. Preallocated extents also read as zeros.
//!
//! zlib-, zstd- and LZO-compressed extents (inline and regular) are
//! decompressed on read.

use alloc::vec::Vec;

use narf_block::BlockDevice;
use narf_filesystem::FsError;

use crate::btree;
use crate::format::{self, le64, BtrfsKey};
use crate::volume::BtrfsVolume;

/// Decompress a whole compressed extent according to its algorithm. zlib and
/// zstd are single streams; LZO is btrfs's sector-segmented framing, which needs
/// `sectorsize`.
///
/// The decoder state comes from a [`crate::workspace`] pool, as Linux takes a
/// workspace: built here per call, it gave this function a 19 KiB frame on
/// every compressed read.
///
/// No extent decodes to more than [`MAX_UNCOMPRESSED`]; a stream that tries
/// is corrupt, and is refused before its output takes the memory.
pub(crate) fn decompress(
    compression: u8,
    input: &[u8],
    sectorsize: usize,
) -> Result<Vec<u8>, FsError> {
    match compression {
        format::COMPRESS_ZLIB => inflate_zlib(input),
        format::COMPRESS_ZSTD => decode_zstd(input),
        format::COMPRESS_LZO => crate::lzo::decompress_extent(input, sectorsize, MAX_UNCOMPRESSED),
        _ => Err(FsError::InvalidData),
    }
}

/// `BTRFS_MAX_UNCOMPRESSED`: the most data one compressed extent holds.
const MAX_UNCOMPRESSED: usize = 128 * 1024;

/// A zlib stream, inflated by a pooled inflater (miniz's
/// `decompress_to_vec_zlib` loop, which would build its own each call).
fn inflate_zlib(mut input: &[u8]) -> Result<Vec<u8>, FsError> {
    use miniz_oxide::inflate::core::{decompress, inflate_flags};
    use miniz_oxide::inflate::TINFLStatus;
    let flags = inflate_flags::TINFL_FLAG_PARSE_ZLIB_HEADER
        | inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
    let mut ws = crate::workspace::ZLIB.get();
    ws.init();
    let mut out: Vec<u8> =
        alloc::vec![0; input.len().saturating_mul(2).clamp(64, MAX_UNCOMPRESSED)];
    let mut at = 0;
    loop {
        let (status, consumed, produced) = decompress(&mut ws, input, &mut out, at, flags);
        at += produced;
        match status {
            TINFLStatus::Done => {
                out.truncate(at);
                return Ok(out);
            }
            TINFLStatus::HasMoreOutput if consumed <= input.len() => {
                input = &input[consumed..];
                if out.len() >= MAX_UNCOMPRESSED {
                    return Err(FsError::InvalidData);
                }
                let grown = out.len().saturating_mul(2).min(MAX_UNCOMPRESSED);
                out.resize(grown, 0);
            }
            _ => return Err(FsError::InvalidData),
        }
    }
}

/// The history a zstd frame's decoder must keep, from its header (RFC 8878
/// section 3.1.1.1): the window descriptor, or the content size of a
/// single-segment frame. `None` when the header is cut short.
fn zstd_window(frame: &[u8]) -> Option<u64> {
    let descriptor = *frame.get(4)?;
    if descriptor & 0x20 == 0 {
        let window = *frame.get(5)?;
        let base = 1u64 << (10 + (window >> 3));
        return Some(base + base / 8 * u64::from(window & 7));
    }
    let at = 5 + [0usize, 1, 2, 4][usize::from(descriptor & 3)];
    let len = [1usize, 2, 4, 8][usize::from(descriptor >> 6)];
    let size = frame
        .get(at..at + len)?
        .iter()
        .rev()
        .fold(0u64, |size, &byte| (size << 8) | u64::from(byte));
    // The two-byte form stores the size less 256.
    Some(if len == 2 { size + 256 } else { size })
}

/// A zstd frame, decoded by a pooled frame decoder, straight into the output
/// (ruzstd's `read_to_end` stages through a 16 KiB stack buffer of its own).
///
/// The decoder holds back up to a window of output before it returns any, so
/// the window has the same limit as the data: Linux gives its decoder
/// `ZSTD_BTRFS_MAX_WINDOWLOG` (17), and that refuses a frame that needs more.
fn decode_zstd(input: &[u8]) -> Result<Vec<u8>, FsError> {
    use ruzstd::io::Read;
    const STEP: usize = 64 * 1024;
    let window = zstd_window(input)
        .filter(|&window| window <= MAX_UNCOMPRESSED as u64)
        .ok_or(FsError::InvalidData)?;
    if !narf_lib::zstd::literals_fit(input, window) {
        return Err(FsError::InvalidData);
    }
    let mut ws = crate::workspace::ZSTD.get();
    let mut decoder = ruzstd::decoding::StreamingDecoder::new_with_decoder(input, &mut *ws)
        .map_err(|_| FsError::InvalidData)?;
    let mut out = Vec::new();
    loop {
        let at = out.len();
        out.resize(at + STEP, 0);
        let n = decoder
            .read(&mut out[at..])
            .map_err(|_| FsError::InvalidData)?;
        out.truncate(at + n);
        if n == 0 {
            return Ok(out);
        }
        if out.len() > MAX_UNCOMPRESSED {
            return Err(FsError::InvalidData);
        }
    }
}

// Field offsets within `struct btrfs_file_extent_item`.
const OFF_RAM_BYTES: usize = 8;
const OFF_COMPRESSION: usize = 16;
const OFF_TYPE: usize = 20;
const OFF_DISK_BYTENR: usize = 21;
const OFF_DISK_NUM_BYTES: usize = 29;
const OFF_EXTENT_OFFSET: usize = 37;
const OFF_NUM_BYTES: usize = 45;
/// Body offset where inline data begins (right after `type`).
const INLINE_DATA_OFF: usize = 21;
/// Minimum size of the fixed header of a regular extent item.
const REG_HEADER_MIN: usize = OFF_NUM_BYTES + 8;

/// A decoded file-extent item.
#[derive(Clone, Debug)]
enum Extent {
    /// Bytes stored inline in the item body (`data` is the slice within it).
    Inline { compression: u8, data: Vec<u8> },
    /// A regular or preallocated extent. `disk_bytenr == 0` (or `prealloc`)
    /// reads as a hole.
    Regular {
        compression: u8,
        disk_bytenr: u64,
        /// On-disk (possibly compressed) length of the whole extent.
        disk_num_bytes: u64,
        /// Offset into the uncompressed extent where this file range begins.
        extent_offset: u64,
        num_bytes: u64,
        /// Uncompressed size of the whole extent.
        ram_bytes: u64,
        prealloc: bool,
    },
}

impl Extent {
    /// Length this extent occupies in the file's logical byte range.
    fn file_len(&self, ram_bytes: u64) -> u64 {
        match self {
            Extent::Inline { .. } => ram_bytes,
            Extent::Regular { num_bytes, .. } => *num_bytes,
        }
    }
}

/// Decode one `EXTENT_DATA` body into `(extent, ram_bytes)`.
fn decode_extent(body: &[u8]) -> Result<(Extent, u64), FsError> {
    if body.len() <= OFF_TYPE {
        return Err(FsError::InvalidData);
    }
    let ram_bytes = le64(body, OFF_RAM_BYTES)?;
    let compression = body[OFF_COMPRESSION];
    let etype = body[OFF_TYPE];
    match etype {
        format::FILE_EXTENT_INLINE => {
            let data = body.get(INLINE_DATA_OFF..).unwrap_or(&[]).to_vec();
            Ok((Extent::Inline { compression, data }, ram_bytes))
        }
        format::FILE_EXTENT_REG | format::FILE_EXTENT_PREALLOC => {
            if body.len() < REG_HEADER_MIN {
                return Err(FsError::InvalidData);
            }
            Ok((
                Extent::Regular {
                    compression,
                    disk_bytenr: le64(body, OFF_DISK_BYTENR)?,
                    disk_num_bytes: le64(body, OFF_DISK_NUM_BYTES)?,
                    extent_offset: le64(body, OFF_EXTENT_OFFSET)?,
                    num_bytes: le64(body, OFF_NUM_BYTES)?,
                    ram_bytes,
                    prealloc: etype == format::FILE_EXTENT_PREALLOC,
                },
                ram_bytes,
            ))
        }
        _ => Err(FsError::InvalidData),
    }
}

/// Read up to `dst.len()` bytes of the file `ino` (byte size `size`) starting at
/// `offset`. Short reads signal EOF. Holes and preallocated ranges read as zero.
pub async fn read_file<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    tree_root: u64,
    ino: u64,
    size: u64,
    offset: u64,
    dst: &mut [u8],
) -> Result<usize, FsError> {
    if offset >= size || dst.is_empty() {
        return Ok(0);
    }
    let want = dst.len().min((size - offset) as usize);
    let sectorsize = vol.sectorsize() as usize;
    let csum_root = if vol.verify_checksums() {
        let (root_tree, _) = vol.root_tree_root();
        Some(
            crate::roots::find_root(vol, root_tree, format::CSUM_TREE_OBJECTID)
                .await?
                .0,
        )
    } else {
        None
    };
    // A loader/page fault reads a small window of a potentially large file.
    // Start at the extent at/before that window, which may cover its first
    // byte. Collecting the whole inode's extent list for each such read walks
    // unrelated leaves and allocates all their bodies repeatedly.
    let start = if offset == 0 {
        0
    } else {
        // offset < size above, so the inclusive ceiling cannot overflow.
        let ceiling = BtrfsKey::new(ino, format::EXTENT_DATA_KEY, offset + 1);
        match btree::last_before(vol, tree_root, &ceiling).await? {
            Some((key, _)) if key.objectid == ino && key.item_type == format::EXTENT_DATA_KEY => {
                key.offset
            }
            _ => offset,
        }
    };
    let mut cursor = btree::Cursor::seek(
        vol,
        tree_root,
        &BtrfsKey::new(ino, format::EXTENT_DATA_KEY, start),
    )
    .await?;

    // Zero the window first; extents overwrite what they cover, so any hole
    // (explicit or `no-holes`-implicit) is left as zeros.
    dst[..want].fill(0);

    let win_start = offset;
    let win_end = offset + want as u64;
    while let Some((key, body)) = cursor.current()? {
        if key.objectid != ino || key.item_type != format::EXTENT_DATA_KEY || key.offset >= win_end
        {
            break;
        }
        let (extent, ram_bytes) = decode_extent(body)?;
        let file_start = key.offset;
        let file_end = file_start.saturating_add(extent.file_len(ram_bytes));
        let ov_start = win_start.max(file_start);
        let ov_end = win_end.min(file_end);
        if ov_start >= ov_end {
            cursor.advance().await?;
            continue;
        }
        match extent {
            Extent::Inline { compression, data } => {
                // Inline data is stored at file offset 0; decompress if needed.
                let plain = if compression == format::COMPRESS_NONE {
                    data
                } else {
                    decompress(compression, &data, sectorsize)?
                };
                let src = plain
                    .get((ov_start - file_start) as usize..(ov_end - file_start) as usize)
                    .ok_or(FsError::InvalidData)?;
                dst[(ov_start - offset) as usize..(ov_end - offset) as usize].copy_from_slice(src);
            }
            // Holes and preallocated ranges stay zero-filled; still advance
            // the cursor (or finish this window) below.
            Extent::Regular { disk_bytenr: 0, .. } | Extent::Regular { prealloc: true, .. } => {}
            Extent::Regular {
                compression,
                disk_bytenr,
                disk_num_bytes,
                extent_offset,
                ram_bytes,
                ..
            } => {
                let d0 = (ov_start - offset) as usize;
                let read_len = (ov_end - ov_start) as usize;
                if compression == format::COMPRESS_NONE {
                    // Read only the bytes the window needs, a cacheable piece
                    // at a time: an extent Linux wrote can be 128 MiB, and a
                    // read of it must not need a buffer that size.
                    let logical = disk_bytenr + extent_offset + (ov_start - file_start);
                    let piece = crate::decompress_cache::MAX_DISK_BYTES as usize;
                    let mut done = 0usize;
                    while done < read_len {
                        let take = (read_len - done).min(piece);
                        let data = read_uncompressed_cached(
                            vol,
                            csum_root,
                            logical + done as u64,
                            take,
                            le64(body, 0)?,
                            Some((ino, ov_start + done as u64)),
                        )
                        .await?;
                        dst[d0 + done..d0 + done + take].copy_from_slice(&data);
                        done += take;
                    }
                } else {
                    // Compressed extents are decoded whole, then sliced. The
                    // compressed payload of length `disk_num_bytes` lives at
                    // `disk_bytenr`. The inflated stream holds only the real
                    // data (btrfs does not pad it out to the sector-aligned
                    // `ram_bytes`), so any index past its end is implicit zero
                    // padding — dst is already zeroed.
                    let _ = ram_bytes;
                    let plain = read_compressed_cached(
                        vol,
                        csum_root,
                        crate::decompress_cache::ExtentId {
                            disk_bytenr,
                            disk_num_bytes,
                            compression,
                            generation: le64(body, 0)?,
                        },
                        sectorsize,
                        // `btrfs_submit_compressed_read`: the file offset
                        // the extent's first byte maps to.
                        Some((ino, file_start.saturating_sub(extent_offset))),
                    )
                    .await?;
                    let src_start = (extent_offset + (ov_start - file_start)) as usize;
                    let avail = plain.len().saturating_sub(src_start).min(read_len);
                    if avail > 0 {
                        dst[d0..d0 + avail].copy_from_slice(&plain[src_start..src_start + avail]);
                    }
                }
            }
        }
        if file_end >= win_end {
            break;
        }
        cursor.advance().await?;
    }
    Ok(want)
}

/// Cache only the requested uncompressed range, bounded by the invalidation
/// scan's maximum disk span. Identity includes the file extent generation;
/// every logical write invalidates overlapping entries across all views of
/// this shared core. A fill crossing a write epoch is not retained.
async fn read_uncompressed_cached<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    csum_root: Option<u64>,
    logical: u64,
    len: usize,
    generation: u64,
    file_pos: Option<(u64, u64)>,
) -> Result<alloc::sync::Arc<Vec<u8>>, FsError> {
    use crate::decompress_cache as cache;
    let core: alloc::sync::Weak<crate::volume::VolCore<B>> =
        alloc::sync::Arc::downgrade(vol.core());
    let owner: alloc::sync::Weak<dyn core::any::Any + Send + Sync> = core;
    let handle = cache::VolumeRef::new(owner);
    let id = cache::ExtentId {
        disk_bytenr: logical,
        disk_num_bytes: len as u64,
        compression: format::COMPRESS_NONE,
        generation,
    };
    // A view that skips verification must neither consume nor populate the
    // shared verified-range cache. Larger reads retain the uncached path.
    let cacheable = csum_root.is_some() && len != 0 && len as u64 <= cache::MAX_DISK_BYTES;
    if cacheable {
        if let Some(data) = cache::get(&handle, id) {
            return Ok(data);
        }
    }
    let epoch = if cacheable { cache::epoch(&handle) } else { 0 };
    let (data, fully_verified) = match csum_root {
        Some(root) => {
            crate::csum::read_checked_for_cache(vol, root, logical, len, file_pos).await?
        }
        None => (vol.read_logical(logical, len).await?, false),
    };
    let data = alloc::sync::Arc::new(data);
    // A checksum-policy-enabled read may still have missing checksum items
    // (nodatasum, or data staged before its first commit). Recheck those on
    // every read instead of letting an unchecked fill outlive that commit.
    if cacheable && fully_verified {
        cache::insert(&handle, id, epoch, alloc::sync::Arc::clone(&data));
    }
    Ok(data)
}

/// Read, checksum-verify and decompress a whole compressed extent, through the
/// decompressed-extent cache ([`crate::decompress_cache`]).
async fn read_compressed_cached<B: BlockDevice + 'static>(
    vol: &BtrfsVolume<B>,
    csum_root: Option<u64>,
    id: crate::decompress_cache::ExtentId,
    sectorsize: usize,
    file_pos: Option<(u64, u64)>,
) -> Result<alloc::sync::Arc<Vec<u8>>, FsError> {
    use crate::decompress_cache as cache;
    // `BTRFS_MAX_COMPRESSED`: a compressed extent is never larger on disk
    // than the most data it can hold, whatever its item says.
    if id.disk_num_bytes > cache::MAX_DISK_BYTES {
        return Err(FsError::InvalidData);
    }
    // Keyed by the shared core, not this mount's view: every subvolume mount
    // of one filesystem shares the cache, and a write through any of them
    // invalidates it.
    let core: alloc::sync::Weak<crate::volume::VolCore<B>> =
        alloc::sync::Arc::downgrade(vol.core());
    let owner: alloc::sync::Weak<dyn core::any::Any + Send + Sync> = core;
    let handle = cache::VolumeRef::new(owner);
    if let Some(plain) = cache::get(&handle, id) {
        return Ok(plain);
    }
    let epoch = cache::epoch(&handle);
    let raw = match csum_root {
        Some(root) => {
            crate::csum::read_checked_for_cache(
                vol,
                root,
                id.disk_bytenr,
                id.disk_num_bytes as usize,
                file_pos,
            )
            .await?
            .0
        }
        None => {
            vol.read_logical(id.disk_bytenr, id.disk_num_bytes as usize)
                .await?
        }
    };
    // Only checksum-verified bytes that decompressed cleanly reach the cache;
    // `?` leaves a failure uncached.
    let plain = alloc::sync::Arc::new(decompress(id.compression, &raw, sectorsize)?);
    cache::insert(&handle, id, epoch, alloc::sync::Arc::clone(&plain));
    Ok(plain)
}
