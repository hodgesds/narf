// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Regular-file data I/O between an inode's page-cache mapping and the
//! device — the ext2 `address_space_operations` (`->read_folio`,
//! `->write_begin`, `->writepage`). The page cache and its writeback, not
//! this file, decide when these run.
//!
//! File data never goes through the block-device mapping: a file page is
//! read straight from its blocks into the inode's folio and written straight
//! from that folio to its blocks (Linux `mpage_read_folio` /
//! `block_write_full_folio`), so one byte of a file is cached exactly once.

use alloc::vec;

use narf_block::BlockDevice;
use narf_filesystem::{FileFolio, FsError, PAGE_SIZE};

use narf_filesystem::fscrypt::InodeKey;

use super::super::inode::Inode;
use super::Ext2Volume;

impl<B: BlockDevice + 'static> Ext2Volume<B> {
    /// `->read_folio`: fill `dst` (one zeroed page) with file page `page` of
    /// `inode`. Holes and every byte at or past `i_size` read as zero
    /// (Linux zeroes the post-EOF tail of the last folio so a mapping of it
    /// never exposes stale block contents). Physically contiguous blocks of
    /// the page are read with one device request.
    ///
    /// With `key` (an encrypted inode, `fscrypt_decrypt_pagecache_blocks`)
    /// every block of the page holding file bytes is read whole and
    /// decrypted under its logical block number; holes stay zero, as
    /// fscrypt never encrypts them.
    pub(crate) async fn read_file_page(
        &self,
        inode: &Inode,
        page: u64,
        dst: &mut [u8],
        key: Option<&InodeKey>,
    ) -> Result<(), FsError> {
        debug_assert_eq!(dst.len(), PAGE_SIZE);
        let bs = self.block_size() as u64;
        let size = inode.size;
        let start = page * PAGE_SIZE as u64;
        if start >= size {
            dst.fill(0);
            return Ok(());
        }
        let valid = (size - start).min(PAGE_SIZE as u64) as usize;
        if let Some(key) = key {
            let bsz = bs as usize;
            for at in (0..valid).step_by(bsz) {
                let logical = (start + at as u64) / bs;
                let phys = self.map_block(inode, logical).await?;
                if phys == 0 {
                    dst[at..at + bsz].fill(0);
                    continue;
                }
                let mut ct = vec![0u8; bsz];
                self.read_byte_range(phys * bs, &mut ct).await?;
                let pt = key.crypt_block(false, logical, ct).await?;
                dst[at..at + bsz].copy_from_slice(&pt);
            }
            dst[valid..].fill(0);
            return Ok(());
        }
        // Pending device run: (device byte offset, page offset, length).
        let mut run: Option<(u64, usize, usize)> = None;
        let mut cursor = 0usize;
        while cursor < valid {
            let abs = start + cursor as u64;
            let logical = abs / bs;
            let in_block = abs % bs;
            let chunk = ((bs - in_block) as usize).min(valid - cursor);
            let phys = self.map_block(inode, logical).await?;
            if phys == 0 {
                if let Some((dev, at, len)) = run.take() {
                    self.read_byte_range(dev, &mut dst[at..at + len]).await?;
                }
                dst[cursor..cursor + chunk].fill(0);
            } else {
                let dev = phys * bs + in_block;
                run = match run {
                    Some((run_dev, at, len)) if run_dev + len as u64 == dev => {
                        Some((run_dev, at, len + chunk))
                    }
                    Some((run_dev, at, len)) => {
                        self.read_byte_range(run_dev, &mut dst[at..at + len])
                            .await?;
                        Some((dev, cursor, chunk))
                    }
                    None => Some((dev, cursor, chunk)),
                };
            }
            cursor += chunk;
        }
        if let Some((dev, at, len)) = run {
            self.read_byte_range(dev, &mut dst[at..at + len]).await?;
        }
        dst[valid..].fill(0);
        Ok(())
    }

    /// `->write_begin` (`block_write_begin` with `ext2_get_block` creating):
    /// allocate every filesystem block under bytes `[lo, hi)` of file page
    /// `page` that is still a hole, and convert an unwritten one. `inode`
    /// gains the blocks; the caller persists it. A block that is already
    /// mapped costs a lookup and no write.
    pub(crate) async fn alloc_file_page_blocks(
        &self,
        inode_no: u32,
        inode: &mut Inode,
        page: u64,
        lo: usize,
        hi: usize,
    ) -> Result<(), FsError> {
        debug_assert!(lo <= hi && hi <= PAGE_SIZE);
        let bs = self.block_size() as u64;
        let page_start = page * PAGE_SIZE as u64;
        let first = (page_start + lo as u64) / bs;
        let end = (page_start + hi as u64).div_ceil(bs);
        for logical in first..end {
            self.map_block_alloc(inode_no, inode, logical).await?;
        }
        Ok(())
    }

    /// `->writepage` for the byte range `[lo, hi)` of file page `page`:
    /// write every filesystem block that range touches, block-granular, from
    /// the cached `folio` (which holds the block's other bytes too, so no
    /// read-modify-write is needed). With `allocate`, holes are allocated
    /// (`inode` gains the blocks; the caller persists it); without, a hole
    /// is skipped — there is nothing on disk to update.
    ///
    /// With `key` each block is encrypted under its logical block number
    /// on the way out (`fscrypt_encrypt_pagecache_blocks` into a bounce
    /// buffer); the cached folio keeps the plaintext.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn write_file_page(
        &self,
        inode_no: u32,
        inode: &mut Inode,
        page: u64,
        folio: &FileFolio,
        lo: usize,
        hi: usize,
        allocate: bool,
        key: Option<&InodeKey>,
    ) -> Result<(), FsError> {
        debug_assert!(lo <= hi && hi <= PAGE_SIZE);
        let bs = self.block_size() as u64;
        let page_start = page * PAGE_SIZE as u64;
        let page_end = page_start + PAGE_SIZE as u64;
        let mut pos = page_start + lo as u64;
        let end = page_start + hi as u64;
        while pos < end {
            let logical = pos / bs;
            let block_start = logical * bs;
            let seg_lo = block_start.max(page_start);
            let seg_hi = (block_start + bs).min(page_end);
            let phys = if allocate {
                self.map_block_alloc(inode_no, inode, logical).await?
            } else {
                self.map_block(inode, logical).await?
            };
            if phys != 0 {
                let mut bytes = vec![0u8; (seg_hi - seg_lo) as usize];
                folio.read((seg_lo - page_start) as usize, &mut bytes);
                if let Some(key) = key {
                    // Blocks are no larger than a page with fscrypt, so the
                    // segment is the whole block.
                    bytes = key.crypt_block(true, logical, bytes).await?;
                }
                self.write_data_range(phys * bs + (seg_lo - block_start), &bytes)
                    .await?;
            }
            pos = seg_hi;
        }
        Ok(())
    }
}
