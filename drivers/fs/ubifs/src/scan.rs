// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2006-2008 Nokia Corporation.
// Linux sources for portions of this file:
// - fs/ubifs/scan.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/ubifs/scan.c
//   Original authors: Adrian Hunter, Artem Bityutskiy
// - fs/ubifs/recovery.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/ubifs/recovery.c
//   Original authors: Adrian Hunter, Artem Bityutskiy
// - fs/ubifs/io.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/ubifs/io.c
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! LEB I/O and scanning: `ubifs_leb_read`, `ubifs_read_node`,
//! `ubifs_scan` and, after an unclean unmount, `ubifs_recover_leb`.
//!
//! A read-only mount never writes, so where Linux would fix an unclean
//! LEB on flash (`fix_unclean_leb`) this only drops the torn tail from
//! what it returns, as Linux does for a read-only mount.

use alloc::vec;
use alloc::vec::Vec;

use narf_drivers_storage_mtd::ubi::{UbiError, UbiVolumeDesc};
use narf_filesystem::FsError;

use crate::format::*;

/// The volume a mount reads, and the geometry every scan checks
/// against.
pub struct Media {
    pub vol: UbiVolumeDesc,
    pub leb_size: u32,
    pub leb_cnt: u32,
    /// `c->min_io_size`, raised to 8 as `init_constants_early` does.
    pub min_io_size: u32,
    pub max_write_size: u32,
    pub ranges: [Range; UBIFS_NODE_TYPES_CNT as usize],
}

impl core::fmt::Debug for Media {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Media")
            .field("leb_size", &self.leb_size)
            .field("leb_cnt", &self.leb_cnt)
            .finish()
    }
}

pub(crate) fn ubi_err(e: UbiError) -> FsError {
    match e {
        UbiError::ReadOnly => FsError::ReadOnly,
        UbiError::NoDevice => FsError::NoDevice,
        UbiError::Invalid => FsError::InvalidData,
        UbiError::Busy => FsError::Busy,
        _ => FsError::Io(narf_block::BlockError::IOError),
    }
}

impl Media {
    /// `ubifs_leb_read`. An uncorrectable ECC error (`-EBADMSG`) still
    /// returns the data, as every caller here goes on to check CRCs.
    pub fn leb_read(&self, lnum: u32, offs: u32, buf: &mut [u8]) -> Result<(), FsError> {
        match self.vol.read(lnum as i32, offs as i32, buf, false) {
            Ok(()) | Err(UbiError::BadMsg) => Ok(()),
            Err(e) => Err(ubi_err(e)),
        }
    }

    /// `ubifs_read_node`: a node of `node_type` and exactly `len` bytes
    /// at `lnum:offs`, checked.
    pub fn read_node(
        &self,
        node_type: u8,
        len: u32,
        lnum: u32,
        offs: u32,
    ) -> Result<Vec<u8>, FsError> {
        if lnum >= self.leb_cnt
            || offs & 7 != 0
            || offs >= self.leb_size
            || (len as usize) < UBIFS_CH_SZ
            || u64::from(offs) + u64::from(len) > u64::from(self.leb_size)
        {
            return Err(FsError::InvalidData);
        }
        let mut buf = vec![0u8; len as usize];
        self.leb_read(lnum, offs, &mut buf)?;
        let ch = Ch::parse(&buf);
        if ch.node_type != node_type {
            return Err(FsError::InvalidData);
        }
        check_node(&self.ranges, self.leb_size, &buf, offs).map_err(|_| FsError::InvalidData)?;
        if ch.len != len {
            return Err(FsError::InvalidData);
        }
        Ok(buf)
    }

    /// `ubi_is_mapped`.
    pub fn is_mapped(&self, lnum: u32) -> Result<bool, FsError> {
        self.vol.is_mapped(lnum as i32).map_err(ubi_err)
    }
}

/// What `ubifs_scan_a_node` found (`SCANNED_*`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Scanned {
    /// Padding bytes or a padding node: skip this many bytes.
    Skip(u32),
    EmptySpace,
    Garbage,
    Node,
    CorruptNode,
    BadPadNode,
}

/// `scan_padding_bytes`.
fn scan_padding_bytes(buf: &[u8]) -> Scanned {
    let max = UBIFS_PAD_NODE_SZ.min(buf.len());
    let n = buf[..max]
        .iter()
        .take_while(|&&b| b == UBIFS_PADDING_BYTE)
        .count();
    if n == 0 || n & 7 != 0 {
        return Scanned::Garbage;
    }
    Scanned::Skip(n as u32)
}

/// One node a scan found (`struct ubifs_scan_node`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ScanNode {
    pub sqnum: u64,
    pub node_type: u8,
    pub group_type: u8,
    pub offs: u32,
    pub len: u32,
    /// The key of an inode, entry or data node.
    pub key: Option<Key>,
}

/// A scanned LEB (`struct ubifs_scan_leb`): the nodes in order, where
/// empty space starts, and the LEB's bytes from the scan's start.
#[derive(Debug)]
pub struct ScanLeb {
    pub lnum: u32,
    pub nodes: Vec<ScanNode>,
    pub endpt: u32,
    /// The whole LEB; bytes before the scan's start offset are zero.
    pub buf: Vec<u8>,
}

impl ScanLeb {
    /// The bytes of a node this scan found.
    pub fn node(&self, n: &ScanNode) -> &[u8] {
        &self.buf[n.offs as usize..(n.offs + n.len) as usize]
    }
}

/// How a scan failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScanError {
    /// Corruption (`-EUCLEAN`): recovery may still read the LEB.
    Unclean,
    /// Anything else.
    Fs(FsError),
}

impl From<FsError> for ScanError {
    fn from(e: FsError) -> Self {
        ScanError::Fs(e)
    }
}

impl From<ScanError> for FsError {
    fn from(e: ScanError) -> Self {
        match e {
            ScanError::Unclean => FsError::InvalidData,
            ScanError::Fs(e) => e,
        }
    }
}

fn is_empty(b: &[u8]) -> bool {
    b.iter().all(|&x| x == 0xFF)
}

impl Media {
    /// `ubifs_scan_a_node`: what is at `offs`, where `buf` runs from
    /// `offs` to the end of the LEB.
    pub fn scan_a_node(&self, buf: &[u8], offs: u32) -> Scanned {
        if buf.len() < 4 {
            return Scanned::Garbage;
        }
        let magic = le32(buf, 0);
        if magic == 0xFFFF_FFFF {
            return Scanned::EmptySpace;
        }
        if magic != UBIFS_NODE_MAGIC {
            return scan_padding_bytes(buf);
        }
        if buf.len() < UBIFS_CH_SZ {
            return Scanned::Garbage;
        }
        if check_node(&self.ranges, self.leb_size, buf, offs).is_err() {
            return Scanned::CorruptNode;
        }
        let ch = Ch::parse(buf);
        if ch.node_type == UBIFS_PAD_NODE {
            let pad_len = le32(buf, 24);
            let node_len = ch.len;
            if (pad_len as i32) < 0
                || u64::from(offs) + u64::from(node_len) + u64::from(pad_len)
                    > u64::from(self.leb_size)
            {
                return Scanned::BadPadNode;
            }
            if (node_len + pad_len) & 7 != 0 {
                return Scanned::BadPadNode;
            }
            return Scanned::Skip(node_len + pad_len);
        }
        Scanned::Node
    }

    /// `ubifs_start_scan`: read the LEB from `offs` on.
    fn start_scan(&self, lnum: u32, offs: u32) -> Result<ScanLeb, ScanError> {
        let mut buf = vec![0u8; self.leb_size as usize];
        self.leb_read(lnum, offs, &mut buf[offs as usize..])?;
        Ok(ScanLeb {
            lnum,
            nodes: Vec::new(),
            endpt: 0,
            buf,
        })
    }

    /// `ubifs_add_snod`.
    fn add_snod(sleb: &mut ScanLeb, offs: u32) {
        let b = &sleb.buf[offs as usize..];
        let ch = Ch::parse(b);
        let key = match ch.node_type {
            UBIFS_INO_NODE | UBIFS_DENT_NODE | UBIFS_XENT_NODE | UBIFS_DATA_NODE => {
                Some(Key::read(&b[24..32]))
            }
            _ => None,
        };
        sleb.nodes.push(ScanNode {
            sqnum: ch.sqnum,
            node_type: ch.node_type,
            group_type: ch.group_type,
            offs,
            len: ch.len,
            key,
        });
    }

    /// `ubifs_scan`: every node from `offs` to empty space, which must
    /// start at a min. I/O boundary and run to the end of the LEB.
    pub fn scan(&self, lnum: u32, offs: u32) -> Result<ScanLeb, ScanError> {
        let mut sleb = self.start_scan(lnum, offs)?;
        let mut offs = offs;
        let leb = self.leb_size;
        while leb - offs >= 8 {
            let ret = self.scan_a_node(&sleb.buf[offs as usize..], offs);
            match ret {
                Scanned::Skip(n) => {
                    offs += n;
                    continue;
                }
                Scanned::EmptySpace => break,
                Scanned::Node => {}
                Scanned::Garbage | Scanned::CorruptNode | Scanned::BadPadNode => {
                    return Err(ScanError::Unclean);
                }
            }
            Self::add_snod(&mut sleb, offs);
            let len = le32(&sleb.buf, offs as usize + 16);
            offs += align(len, 8);
        }
        if offs % self.min_io_size != 0 {
            return Err(ScanError::Unclean);
        }
        sleb.endpt = align(offs, self.min_io_size);
        if !is_empty(&sleb.buf[offs as usize..]) {
            return Err(ScanError::Unclean);
        }
        Ok(sleb)
    }

    /// `is_last_write`: everything past the max. write unit holding
    /// `offs` is empty, so the damage is from the last write.
    fn is_last_write(&self, buf: &[u8], offs: u32) -> bool {
        let empty_offs = align(offs + 1, self.max_write_size).min(self.leb_size);
        is_empty(&buf[empty_offs as usize..])
    }

    /// `no_more_nodes`: a corrupt node at `offs` is the last thing in
    /// the LEB.
    fn no_more_nodes(&self, buf: &[u8], offs: u32) -> bool {
        let leb = self.leb_size;
        let skip = align(offs + UBIFS_CH_SZ as u32, self.max_write_size).min(leb);
        if is_empty(&buf[skip as usize..]) {
            return true;
        }
        let at = &buf[offs as usize..];
        // A node whose header is intact but whose body is not: skip it.
        match check_node(&self.ranges, leb, at, offs) {
            Err(CheckError::Unclean) if le32(at, 0) == UBIFS_NODE_MAGIC => {}
            _ => return false,
        }
        let dlen = le32(at, 16);
        let skip = align(offs.saturating_add(dlen), self.max_write_size).min(leb);
        is_empty(&buf[skip as usize..])
    }

    /// `ubifs_recover_leb`: scan a LEB a power cut may have torn,
    /// accepting damage only in its last write. `jhead` is the journal
    /// head the LEB belongs to, if any; nodes of an unfinished group are
    /// dropped, and the GC head loses its last min. I/O unit.
    pub fn recover_leb(
        &self,
        lnum: u32,
        offs: u32,
        jhead: Option<u32>,
    ) -> Result<ScanLeb, ScanError> {
        let grouped = matches!(jhead, Some(h) if h != GCHD);
        let mut sleb = self.start_scan(lnum, offs)?;
        let leb = self.leb_size;
        let mut offs = offs;
        let mut ret = Scanned::EmptySpace;
        while leb - offs >= 8 {
            ret = self.scan_a_node(&sleb.buf[offs as usize..], offs);
            match ret {
                Scanned::Node => {
                    Self::add_snod(&mut sleb, offs);
                    let len = le32(&sleb.buf, offs as usize + 16);
                    offs += align(len, 8);
                }
                Scanned::Skip(n) => offs += n,
                _ => break,
            }
        }
        match ret {
            Scanned::Garbage | Scanned::BadPadNode => {
                if !self.is_last_write(&sleb.buf, offs) {
                    return Err(ScanError::Unclean);
                }
            }
            Scanned::CorruptNode => {
                if !self.no_more_nodes(&sleb.buf, offs) {
                    return Err(ScanError::Unclean);
                }
            }
            _ => {
                if !is_empty(&sleb.buf[offs as usize..]) && !self.is_last_write(&sleb.buf, offs) {
                    return Err(ScanError::Unclean);
                }
            }
        }
        let min_io_unit = offs - offs % self.min_io_size;
        if grouped {
            // `drop_last_group`.
            while let Some(last) = sleb.nodes.last() {
                if last.group_type != UBIFS_IN_NODE_GROUP {
                    break;
                }
                offs = last.offs;
                sleb.nodes.pop();
            }
        }
        if jhead == Some(GCHD) {
            // `drop_last_node` until the last used min. I/O unit is the
            // one before the torn one.
            while offs > min_io_unit {
                let Some(last) = sleb.nodes.pop() else {
                    break;
                };
                offs = last.offs;
            }
        }
        // `clean_buf`: what follows the kept nodes reads as padding and
        // empty space.
        let empty_offs = align(offs, self.min_io_size);
        sleb.buf[empty_offs as usize..].fill(0xFF);
        sleb.endpt = empty_offs;
        Ok(sleb)
    }
}
