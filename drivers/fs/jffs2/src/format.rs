// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2001-2007 Red Hat, Inc.
// Linux sources for portions of this file:
// - include/uapi/linux/jffs2.h (GPL-2.0 WITH Linux-syscall-note)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/include/uapi/linux/jffs2.h
// - fs/jffs2/nodelist.h (GPL-2.0-or-later, see fs/jffs2/LICENCE)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/jffs2/nodelist.h
//   Original author: David Woodhouse
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! JFFS2 on-flash format (`include/uapi/linux/jffs2.h`).
//!
//! The medium is a log of nodes. Every node starts with the 12-byte
//! common header (magic, node type, total length, header CRC) and
//! starts on a 4-byte boundary. Fields are in the CPU's byte order;
//! NARF's targets are little-endian, so an image written by a
//! big-endian machine shows the byte-swapped magic and is not mounted
//! (Linux refuses it the same way).
//!
//! CRCs are Linux's bare `crc32(0, ...)`: CRC-32 (IEEE, reflected),
//! seeded with 0, with no final inversion.

use alloc::vec::Vec;

/// `JFFS2_SUPER_MAGIC` (`include/uapi/linux/magic.h`), `statfs` `f_type`.
pub const JFFS2_SUPER_MAGIC: u64 = 0x72b6;

/// `JFFS2_MAGIC_BITMASK`.
pub const JFFS2_MAGIC_BITMASK: u16 = 0x1985;
/// `KSAMTIB_CIGAM_2SFFJ`: the magic of an image of the other byte order.
pub const KSAMTIB_CIGAM_2SFFJ: u16 = 0x8519;
/// `JFFS2_OLD_MAGIC_BITMASK`: the pre-release format.
pub const JFFS2_OLD_MAGIC_BITMASK: u16 = 0x1984;
/// `JFFS2_EMPTY_BITMASK`: erased flash.
pub const JFFS2_EMPTY_BITMASK: u16 = 0xffff;

/// `JFFS2_MAX_NAME_LEN`.
pub const JFFS2_MAX_NAME_LEN: usize = 254;

/// `JFFS2_COMPR_NONE`.
pub const JFFS2_COMPR_NONE: u8 = 0x00;
/// `JFFS2_COMPR_ZERO`: a hole; no data on flash, reads as zeros.
pub const JFFS2_COMPR_ZERO: u8 = 0x01;
/// `JFFS2_COMPR_RTIME`.
pub const JFFS2_COMPR_RTIME: u8 = 0x02;
/// `JFFS2_COMPR_RUBINMIPS`.
pub const JFFS2_COMPR_RUBINMIPS: u8 = 0x03;
/// `JFFS2_COMPR_COPY`.
pub const JFFS2_COMPR_COPY: u8 = 0x04;
/// `JFFS2_COMPR_DYNRUBIN`.
pub const JFFS2_COMPR_DYNRUBIN: u8 = 0x05;
/// `JFFS2_COMPR_ZLIB`.
pub const JFFS2_COMPR_ZLIB: u8 = 0x06;
/// `JFFS2_COMPR_LZO`.
pub const JFFS2_COMPR_LZO: u8 = 0x07;

/// `JFFS2_FEATURE_INCOMPAT`: refuse to mount an unknown node of this kind.
pub const JFFS2_FEATURE_INCOMPAT: u16 = 0xc000;
/// `JFFS2_FEATURE_ROCOMPAT`: mount an unknown node of this kind read-only.
pub const JFFS2_FEATURE_ROCOMPAT: u16 = 0x8000;
/// `JFFS2_FEATURE_RWCOMPAT_COPY`: keep an unknown node, copying it on GC.
pub const JFFS2_FEATURE_RWCOMPAT_COPY: u16 = 0x4000;
/// `JFFS2_FEATURE_RWCOMPAT_DELETE`: an unknown node of this kind is dirt.
pub const JFFS2_FEATURE_RWCOMPAT_DELETE: u16 = 0x0000;
/// `JFFS2_COMPAT_MASK`.
pub const JFFS2_COMPAT_MASK: u16 = 0xc000;
/// `JFFS2_NODE_ACCURATE`: cleared on flash to mark a node obsolete.
pub const JFFS2_NODE_ACCURATE: u16 = 0x2000;

/// `JFFS2_NODETYPE_DIRENT`.
pub const JFFS2_NODETYPE_DIRENT: u16 = JFFS2_FEATURE_INCOMPAT | JFFS2_NODE_ACCURATE | 1;
/// `JFFS2_NODETYPE_INODE`.
pub const JFFS2_NODETYPE_INODE: u16 = JFFS2_FEATURE_INCOMPAT | JFFS2_NODE_ACCURATE | 2;
/// `JFFS2_NODETYPE_CLEANMARKER`.
pub const JFFS2_NODETYPE_CLEANMARKER: u16 = JFFS2_FEATURE_RWCOMPAT_DELETE | JFFS2_NODE_ACCURATE | 3;
/// `JFFS2_NODETYPE_PADDING`.
pub const JFFS2_NODETYPE_PADDING: u16 = JFFS2_FEATURE_RWCOMPAT_DELETE | JFFS2_NODE_ACCURATE | 4;
/// `JFFS2_NODETYPE_SUMMARY`.
pub const JFFS2_NODETYPE_SUMMARY: u16 = JFFS2_FEATURE_RWCOMPAT_DELETE | JFFS2_NODE_ACCURATE | 6;
/// `JFFS2_NODETYPE_XATTR`.
pub const JFFS2_NODETYPE_XATTR: u16 = JFFS2_FEATURE_INCOMPAT | JFFS2_NODE_ACCURATE | 8;
/// `JFFS2_NODETYPE_XREF`.
pub const JFFS2_NODETYPE_XREF: u16 = JFFS2_FEATURE_INCOMPAT | JFFS2_NODE_ACCURATE | 9;

/// `JFFS2_INO_FLAG_PREREAD`.
pub const JFFS2_INO_FLAG_PREREAD: u16 = 1;
/// `JFFS2_INO_FLAG_USERCOMPR`.
pub const JFFS2_INO_FLAG_USERCOMPR: u16 = 2;

/// `sizeof(struct jffs2_unknown_node)`: the common node header, and the
/// size of a NOR cleanmarker.
pub const UNKNOWN_NODE_SIZE: usize = 12;
/// `sizeof(struct jffs2_raw_dirent)` without the name.
pub const RAW_DIRENT_SIZE: usize = 40;
/// `sizeof(struct jffs2_raw_inode)` without the data.
pub const RAW_INODE_SIZE: usize = 68;

/// Linux `PAGE_SIZE`, the largest stretch of file data one inode node
/// carries (`jffs2_write_inode_range` writes at most one page per node).
pub const PAGE_SIZE: u32 = 4096;

/// `S_IFMT` and friends.
pub const S_IFMT: u32 = 0o170000;
pub const S_IFSOCK: u32 = 0o140000;
pub const S_IFLNK: u32 = 0o120000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFBLK: u32 = 0o060000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFCHR: u32 = 0o020000;
pub const S_IFIFO: u32 = 0o010000;

/// `DT_UNKNOWN`, the type of a deletion dirent.
pub const DT_UNKNOWN: u8 = 0;
/// `DT_DIR`.
pub const DT_DIR: u8 = 4;

/// `fs_umode_to_dtype`: the dirent type of an inode mode.
pub const fn mode_to_dtype(mode: u32) -> u8 {
    ((mode & S_IFMT) >> 12) as u8
}

/// `PAD(x)`: round a node length up to the 4-byte node alignment.
pub const fn pad(x: u32) -> u32 {
    (x + 3) & !3
}

const fn make_crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

static CRC_TABLE: [u32; 256] = make_crc_table();

/// Linux `crc32(seed, p, len)` (`crc32_le`): reflected CRC-32 with no
/// pre- or post-inversion. JFFS2 always seeds it with 0.
pub fn crc32(seed: u32, data: &[u8]) -> u32 {
    let mut crc = seed;
    for &b in data {
        crc = CRC_TABLE[((crc ^ u32::from(b)) & 0xff) as usize] ^ (crc >> 8);
    }
    crc
}

fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// `struct jffs2_unknown_node`: the header every node starts with.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NodeHeader {
    pub magic: u16,
    pub nodetype: u16,
    pub totlen: u32,
    pub hdr_crc: u32,
}

impl NodeHeader {
    /// Decode the first 12 bytes of `b`.
    pub fn decode(b: &[u8]) -> Self {
        Self {
            magic: le16(b, 0),
            nodetype: le16(b, 2),
            totlen: le32(b, 4),
            hdr_crc: le32(b, 8),
        }
    }

    /// Whether the header CRC (over magic, nodetype and totlen) matches.
    /// Like `jffs2_scan_eraseblock`, the CRC is taken with
    /// `JFFS2_NODE_ACCURATE` set, so a node marked obsolete in place
    /// (which clears only that bit) still has a valid header.
    pub fn crc_ok(b: &[u8]) -> bool {
        let mut h = [0u8; 8];
        h.copy_from_slice(&b[..8]);
        h[3] |= (JFFS2_NODE_ACCURATE >> 8) as u8;
        crc32(0, &h) == le32(b, 8)
    }

    /// Encode a header with its CRC into `out[..12]`.
    pub fn encode(nodetype: u16, totlen: u32, out: &mut [u8]) {
        out[0..2].copy_from_slice(&JFFS2_MAGIC_BITMASK.to_le_bytes());
        out[2..4].copy_from_slice(&nodetype.to_le_bytes());
        out[4..8].copy_from_slice(&totlen.to_le_bytes());
        let crc = crc32(0, &out[..8]);
        out[8..12].copy_from_slice(&crc.to_le_bytes());
    }
}

/// The NOR cleanmarker written at the start of every freshly erased block.
pub fn cleanmarker() -> [u8; UNKNOWN_NODE_SIZE] {
    let mut b = [0u8; UNKNOWN_NODE_SIZE];
    NodeHeader::encode(JFFS2_NODETYPE_CLEANMARKER, UNKNOWN_NODE_SIZE as u32, &mut b);
    b
}

/// `struct jffs2_raw_inode`, without its data.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct RawInode {
    pub ino: u32,
    pub version: u32,
    pub mode: u32,
    pub uid: u16,
    pub gid: u16,
    pub isize: u32,
    pub atime: u32,
    pub mtime: u32,
    pub ctime: u32,
    pub offset: u32,
    pub csize: u32,
    pub dsize: u32,
    pub compr: u8,
    pub usercompr: u8,
    pub flags: u16,
    pub data_crc: u32,
}

impl RawInode {
    /// Decode a raw inode node whose header was already checked. Returns
    /// `None` when the node CRC fails or the lengths do not add up
    /// (`jffs2_scan_inode_node`, `read_dnode`).
    pub fn decode(b: &[u8], totlen: u32) -> Option<Self> {
        if (totlen as usize) < RAW_INODE_SIZE || b.len() < RAW_INODE_SIZE {
            return None;
        }
        if crc32(0, &b[..RAW_INODE_SIZE - 8]) != le32(b, 64) {
            return None;
        }
        let ri = Self {
            ino: le32(b, 12),
            version: le32(b, 16),
            mode: le32(b, 20),
            uid: le16(b, 24),
            gid: le16(b, 26),
            isize: le32(b, 28),
            atime: le32(b, 32),
            mtime: le32(b, 36),
            ctime: le32(b, 40),
            offset: le32(b, 44),
            csize: le32(b, 48),
            dsize: le32(b, 52),
            compr: b[56],
            usercompr: b[57],
            flags: le16(b, 58),
            data_crc: le32(b, 60),
        };
        if ri.ino == 0 || pad(RAW_INODE_SIZE as u32 + ri.csize) != pad(totlen) {
            return None;
        }
        Some(ri)
    }

    /// Total node length for this header with `csize` bytes of data.
    pub fn totlen(&self) -> u32 {
        RAW_INODE_SIZE as u32 + self.csize
    }

    /// Encode the node (header, body, both CRCs) followed by `data`, padded
    /// with 0xff to the 4-byte node alignment.
    pub fn encode(&self, data: &[u8]) -> Vec<u8> {
        let totlen = RAW_INODE_SIZE as u32 + data.len() as u32;
        let mut b = alloc::vec![0xffu8; pad(totlen) as usize];
        NodeHeader::encode(JFFS2_NODETYPE_INODE, totlen, &mut b);
        b[12..16].copy_from_slice(&self.ino.to_le_bytes());
        b[16..20].copy_from_slice(&self.version.to_le_bytes());
        b[20..24].copy_from_slice(&self.mode.to_le_bytes());
        b[24..26].copy_from_slice(&self.uid.to_le_bytes());
        b[26..28].copy_from_slice(&self.gid.to_le_bytes());
        b[28..32].copy_from_slice(&self.isize.to_le_bytes());
        b[32..36].copy_from_slice(&self.atime.to_le_bytes());
        b[36..40].copy_from_slice(&self.mtime.to_le_bytes());
        b[40..44].copy_from_slice(&self.ctime.to_le_bytes());
        b[44..48].copy_from_slice(&self.offset.to_le_bytes());
        b[48..52].copy_from_slice(&(data.len() as u32).to_le_bytes());
        b[52..56].copy_from_slice(&self.dsize.to_le_bytes());
        b[56] = self.compr;
        b[57] = self.usercompr;
        b[58..60].copy_from_slice(&self.flags.to_le_bytes());
        b[60..64].copy_from_slice(&crc32(0, data).to_le_bytes());
        let node_crc = crc32(0, &b[..RAW_INODE_SIZE - 8]);
        b[64..68].copy_from_slice(&node_crc.to_le_bytes());
        b[RAW_INODE_SIZE..RAW_INODE_SIZE + data.len()].copy_from_slice(data);
        b
    }
}

/// `struct jffs2_raw_dirent`, with its name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RawDirent {
    pub pino: u32,
    pub version: u32,
    /// The target inode, or 0 for a deletion dirent.
    pub ino: u32,
    pub mctime: u32,
    pub dtype: u8,
    pub name: Vec<u8>,
}

impl RawDirent {
    /// Decode a dirent node whose header was already checked. Returns
    /// `None` when a CRC fails or the name does not fit the node
    /// (`jffs2_scan_dirent_node`).
    pub fn decode(b: &[u8], totlen: u32) -> Option<Self> {
        if (totlen as usize) < RAW_DIRENT_SIZE || b.len() < RAW_DIRENT_SIZE {
            return None;
        }
        if crc32(0, &b[..RAW_DIRENT_SIZE - 8]) != le32(b, 32) {
            return None;
        }
        let nsize = b[28] as usize;
        if RAW_DIRENT_SIZE + nsize > totlen as usize || RAW_DIRENT_SIZE + nsize > b.len() {
            return None;
        }
        let name = &b[RAW_DIRENT_SIZE..RAW_DIRENT_SIZE + nsize];
        if crc32(0, name) != le32(b, 36) {
            return None;
        }
        let pino = le32(b, 12);
        if pino == 0 || nsize == 0 {
            return None;
        }
        // "Dirent at %08x has zeroes in name. Truncating to %d chars".
        let len = name.iter().position(|&c| c == 0).unwrap_or(nsize);
        Some(Self {
            pino,
            version: le32(b, 16),
            ino: le32(b, 20),
            mctime: le32(b, 24),
            dtype: b[29],
            name: name[..len].to_vec(),
        })
    }

    /// Total node length.
    pub fn totlen(&self) -> u32 {
        (RAW_DIRENT_SIZE + self.name.len()) as u32
    }

    /// Encode the node with both CRCs, padded with 0xff.
    pub fn encode(&self) -> Vec<u8> {
        let totlen = self.totlen();
        let mut b = alloc::vec![0xffu8; pad(totlen) as usize];
        NodeHeader::encode(JFFS2_NODETYPE_DIRENT, totlen, &mut b);
        b[12..16].copy_from_slice(&self.pino.to_le_bytes());
        b[16..20].copy_from_slice(&self.version.to_le_bytes());
        b[20..24].copy_from_slice(&self.ino.to_le_bytes());
        b[24..28].copy_from_slice(&self.mctime.to_le_bytes());
        b[28] = self.name.len() as u8;
        b[29] = self.dtype;
        b[30] = 0;
        b[31] = 0;
        let node_crc = crc32(0, &b[..RAW_DIRENT_SIZE - 8]);
        b[32..36].copy_from_slice(&node_crc.to_le_bytes());
        b[36..40].copy_from_slice(&crc32(0, &self.name).to_le_bytes());
        b[RAW_DIRENT_SIZE..RAW_DIRENT_SIZE + self.name.len()].copy_from_slice(&self.name);
        b
    }
}

/// `new_encode_dev`, the `dev_t` layout a device inode stores as its data.
pub const fn new_encode_dev(major: u32, minor: u32) -> u32 {
    (minor & 0xff) | ((major & 0xfff) << 8) | ((minor & !0xff) << 12)
}

/// `jffs2_device_node` decode: the old 16-bit or the new 32-bit layout,
/// returned as `(major, minor)`.
pub fn decode_dev(data: &[u8]) -> (u32, u32) {
    match data.len() {
        2 => {
            let v = u32::from(le16(data, 0));
            ((v >> 8) & 0xff, v & 0xff)
        }
        n if n >= 4 => {
            let v = le32(data, 0);
            ((v & 0xfff00) >> 8, (v & 0xff) | ((v >> 12) & 0xfff00))
        }
        _ => (0, 0),
    }
}
