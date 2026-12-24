// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2006-2008 Nokia Corporation.
// Linux sources for portions of this file:
// - fs/ubifs/super.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/ubifs/super.c
// - fs/ubifs/dir.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/ubifs/dir.c
// - fs/ubifs/file.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/ubifs/file.c
// - fs/ubifs/xattr.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/ubifs/xattr.c
// - fs/ubifs/budget.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/ubifs/budget.c
//   Original authors: Artem Bityutskiy, Adrian Hunter
// - fs/ubifs/tnc.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/ubifs/tnc.c
//   Original authors: Adrian Hunter, Artem Bityutskiy
// - fs/ubifs/crypto.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/fs/ubifs/crypto.c
//   Original authors: not named in the file (no copyright or author notice)
// Modified for NARF (Rust rewrite). 2026-12-15. Encrypted data nodes
// (`ubifs_decrypt`), lookup by hash and cookie (`ubifs_tnc_lookup_dh`) and
// the hidden context attribute added; attribution updated 2026-12-16. The
// licence is GPL-2.0-only, as the Linux files it derives from are.
// Linux kernel credits: see LICENSES.md.

//! A mounted UBIFS filesystem and the reads the VFS makes of it:
//! inodes (`ubifs_iget`), names (`ubifs_lookup`, `ubifs_readdir`), file
//! data (`do_readpage`), symlinks, extended attributes and `statfs`.
//!
//! An encrypted file's data nodes hold the compressed block zero-padded
//! to 16 bytes and encrypted as data unit `block` (`ubifs_decrypt`), with
//! `compr_size` the compressed length; [`Ubifs::read_with_key`] decrypts
//! them before decompressing. Encrypted names are stored and hashed as
//! ciphertext; [`Ubifs::lookup_dh`] finds an entry by its hash and cookie,
//! for a no-key name too long to carry the ciphertext.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use narf_filesystem::fscrypt::InodeKey;
use narf_filesystem::FsError;

use crate::format::*;
use crate::scan::Media;
use crate::tnc::{Leaf, Tnc};

/// `struct ubifs_lp_stats`, as the master node records them.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct LpStats {
    pub empty_lebs: u32,
    pub idx_lebs: u32,
    pub total_free: u64,
    pub total_dirty: u64,
    pub total_used: u64,
    pub total_dead: u64,
    pub total_dark: u64,
}

/// A mounted filesystem (`struct ubifs_info`).
#[derive(Debug)]
pub struct Ubifs {
    pub media: Media,
    pub ubi_num: u32,
    pub vol_id: u32,
    /// LEBs the UBI volume has (`c->vi.size`).
    pub vol_size: u32,
    pub key_hash: KeyHash,
    pub fmt_version: u32,
    pub ro_compat_version: u32,
    pub uuid: [u8; 16],
    pub time_gran: u32,
    pub default_compr: u16,
    pub double_hash: bool,
    /// `UBIFS_FLG_ENCRYPTION`: the filesystem may hold encrypted inodes.
    pub encrypted: bool,
    pub big_lpt: bool,
    pub space_fixup: bool,
    pub max_leb_cnt: u32,
    pub max_bud_bytes: u64,
    pub log_lebs: u32,
    pub lpt_lebs: u32,
    pub orph_lebs: u32,
    pub main_lebs: u32,
    pub main_first: u32,
    pub jhead_cnt: u32,
    pub fanout: u32,
    pub lsave_cnt: u32,
    pub rp_size: u64,
    pub rp_uid: u32,
    pub rp_gid: u32,
    pub max_idx_node_sz: u32,
    pub leb_overhead: u32,
    pub dark_wm: u32,
    pub max_inode_sz: u64,
    /// The volume is static or the UBI device read-only.
    pub ro_media: bool,
    /// The master node says the filesystem was not unmounted cleanly.
    pub need_recovery: bool,
    /// The master node says the orphan area is empty.
    pub no_orphs: bool,
    pub cmt_no: u64,
    pub max_sqnum: u64,
    pub highest_inum: u64,
    pub old_idx_sz: u64,
    pub root_lnum: u32,
    pub root_offs: u32,
    pub root_len: u32,
    /// The log head (`c->lhead_lnum`) the master node gives.
    pub log_lnum: u32,
    pub gc_lnum: u32,
    pub lst: LpStats,
    pub tnc: Tnc,
    /// Inode sizes a recovery found too small for their data
    /// (`ubifs_recover_size` on a read-only mount).
    pub size_fix: BTreeMap<u32, u64>,
}

/// An inode as `ubifs_iget` reads it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Inode {
    pub inum: u32,
    pub creat_sqnum: u64,
    pub size: u64,
    pub atime: (i64, u32),
    pub ctime: (i64, u32),
    pub mtime: (i64, u32),
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub flags: u32,
    pub compr_type: u16,
    pub xattr_cnt: u32,
    pub xattr_size: u32,
    pub xattr_names: u32,
    /// Inline data: a symlink's target, a device number or an extended
    /// attribute's value.
    pub data: Vec<u8>,
}

pub const S_IFMT: u32 = 0o170000;
pub const S_IFSOCK: u32 = 0o140000;
pub const S_IFLNK: u32 = 0o120000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFBLK: u32 = 0o060000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFCHR: u32 = 0o020000;
pub const S_IFIFO: u32 = 0o010000;

impl Inode {
    /// The device a block or character special file names.
    pub fn rdev(&self) -> (u32, u32) {
        match self.mode & S_IFMT {
            S_IFBLK | S_IFCHR => match self.data.len() {
                4 => new_decode_dev(le32(&self.data, 0)),
                8 => huge_decode_dev(le64(&self.data, 0)),
                _ => (0, 0),
            },
            _ => (0, 0),
        }
    }
}

/// One directory entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dirent {
    pub name: Vec<u8>,
    pub inum: u64,
    pub itype: u8,
    /// The entry's place in the listing: its name hash, with the
    /// entry's rank among names of the same hash below it.
    pub pos: u64,
    /// The name hash in the entry's key (`key_hash_flash`).
    pub hash: u32,
    /// The entry's cookie, its second hash (`dent->cookie`).
    pub cookie: u32,
}

/// What `statfs` reports, in bytes and 4 KiB blocks.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    pub blocks: u64,
    pub free: u64,
    pub avail: u64,
}

fn s64(x: u64) -> i64 {
    x as i64
}

impl Ubifs {
    /// `ubifs_tnc_read_node`: a leaf, whose key must be the one the
    /// index has it under.
    pub fn read_leaf(&self, key: &Key, leaf: Leaf) -> Result<Vec<u8>, FsError> {
        let t = crate::tnc::leaf_type(key);
        let node = self.media.read_node(t, leaf.len, leaf.lnum, leaf.offs)?;
        if Key::read(&node[24..32]) != *key {
            return Err(FsError::InvalidData);
        }
        Ok(node)
    }

    /// A directory or extended-attribute entry's name, checked as
    /// `ubifs_validate_entry` checks it.
    pub fn entry_name(node: &[u8]) -> Result<&[u8], FsError> {
        let nlen = usize::from(le16(node, dent::NLEN));
        if nlen > UBIFS_MAX_NLEN
            || node.len() != UBIFS_DENT_NODE_SZ + nlen + 1
            || node[dent::NAME + nlen] != 0
            || node[dent::TYPE] >= UBIFS_ITYPES_CNT
        {
            return Err(FsError::InvalidData);
        }
        Ok(&node[dent::NAME..dent::NAME + nlen])
    }

    /// `ubifs_iget`: read and check an inode.
    pub fn iget(&self, inum: u32) -> Result<Inode, FsError> {
        let key = Key::ino(inum);
        let leaf = self.tnc.lookup(&key).ok_or(FsError::NotFound)?;
        let n = self.read_leaf(&key, leaf)?;
        let data_len = le32(&n, ino::DATA_LEN);
        if n.len() != UBIFS_INO_NODE_SZ + data_len as usize {
            return Err(FsError::InvalidData);
        }
        let mut i = Inode {
            inum,
            creat_sqnum: le64(&n, ino::CREAT_SQNUM),
            size: le64(&n, ino::SIZE),
            atime: (le64(&n, ino::ATIME_SEC) as i64, le32(&n, ino::ATIME_NSEC)),
            ctime: (le64(&n, ino::CTIME_SEC) as i64, le32(&n, ino::CTIME_NSEC)),
            mtime: (le64(&n, ino::MTIME_SEC) as i64, le32(&n, ino::MTIME_NSEC)),
            nlink: le32(&n, ino::NLINK),
            uid: le32(&n, ino::UID),
            gid: le32(&n, ino::GID),
            mode: le32(&n, ino::MODE),
            flags: le32(&n, ino::FLAGS),
            compr_type: le16(&n, ino::COMPR_TYPE),
            xattr_cnt: le32(&n, ino::XATTR_CNT),
            xattr_size: le32(&n, ino::XATTR_SIZE),
            xattr_names: le32(&n, ino::XATTR_NAMES),
            data: n[ino::DATA..].to_vec(),
        };
        if let Some(&sz) = self.size_fix.get(&inum) {
            if sz > i.size {
                i.size = sz;
            }
        }
        // `validate_inode`.
        let xattr = i.flags & UBIFS_XATTR_FL != 0;
        if i.size > self.max_inode_sz
            || i.compr_type >= UBIFS_COMPR_TYPES_CNT
            || i.xattr_names.saturating_add(i.xattr_cnt) > XATTR_LIST_MAX
            || data_len as usize > UBIFS_MAX_INO_DATA
            || (xattr && i.mode & S_IFMT != S_IFREG)
        {
            return Err(FsError::InvalidData);
        }
        let ok = match i.mode & S_IFMT {
            S_IFREG => xattr || data_len == 0,
            S_IFDIR | S_IFSOCK | S_IFIFO => data_len == 0,
            S_IFLNK => data_len > 0,
            S_IFBLK | S_IFCHR => data_len == 4 || data_len == 8,
            _ => false,
        };
        if !ok {
            return Err(FsError::InvalidData);
        }
        Ok(i)
    }

    /// `ubifs_lookup` (and `ubifs_tnc_lookup_nm`): the inode `name`
    /// names in `dir`, with its entry type.
    pub fn lookup(&self, dir: u32, name: &[u8]) -> Result<(u32, u8), FsError> {
        if name.len() > UBIFS_MAX_NLEN {
            return Err(FsError::NameTooLong);
        }
        let key = Key::dent(dir, self.key_hash.hash(name));
        for &leaf in self.tnc.leaves(&key) {
            let node = self.read_leaf(&key, leaf)?;
            if Self::entry_name(&node)? == name {
                let inum = le64(&node, dent::INUM);
                if inum > u64::from(u32::MAX) {
                    return Err(FsError::InvalidData);
                }
                return Ok((inum as u32, node[dent::TYPE]));
            }
        }
        Err(FsError::NotFound)
    }

    /// `ubifs_tnc_lookup_dh`: the entry under `dir` with name hash `hash`
    /// and cookie `cookie`, for a no-key name that carries only those.
    /// Only a double-hash filesystem records cookies (`EOPNOTSUPP`).
    pub fn lookup_dh(&self, dir: u32, hash: u32, cookie: u32) -> Result<(u32, u8), FsError> {
        if !self.double_hash {
            return Err(FsError::OperationNotSupported);
        }
        let key = Key::dent(dir, hash);
        for &leaf in self.tnc.leaves(&key) {
            let node = self.read_leaf(&key, leaf)?;
            Self::entry_name(&node)?;
            if le32(&node, dent::COOKIE) == cookie {
                let inum = le64(&node, dent::INUM);
                if inum > u64::from(u32::MAX) {
                    return Err(FsError::InvalidData);
                }
                return Ok((inum as u32, node[dent::TYPE]));
            }
        }
        Err(FsError::NotFound)
    }

    /// Every entry of `kind` (directory or extended-attribute) under
    /// `inum`, in key order (`ubifs_tnc_next_ent` from the lowest key).
    pub fn entries(&self, inum: u32, xattrs: bool) -> Result<Vec<Dirent>, FsError> {
        let (lo, hi) = if xattrs {
            (Key::xent(inum, 0), Key::xent(inum, UBIFS_S_KEY_HASH_MASK))
        } else {
            (Key::dent(inum, 0), Key::dent(inum, UBIFS_S_KEY_HASH_MASK))
        };
        let mut out = Vec::new();
        for (key, leaves) in self.tnc.map.range(lo..=hi) {
            for (rank, &leaf) in leaves.iter().enumerate() {
                let node = self.read_leaf(key, leaf)?;
                let name = Self::entry_name(&node)?.to_vec();
                out.push(Dirent {
                    name,
                    inum: le64(&node, dent::INUM),
                    itype: node[dent::TYPE],
                    pos: (u64::from(key.low()) << 8) | rank.min(255) as u64,
                    hash: key.low(),
                    cookie: le32(&node, dent::COOKIE),
                });
            }
        }
        Ok(out)
    }

    /// `do_readpage` / `read_block`: file data at `offset`. An encrypted
    /// file needs its key ([`Self::read_with_key`]; `ENOKEY` here).
    pub fn read(&self, inode: &Inode, offset: u64, buf: &mut [u8]) -> Result<usize, FsError> {
        self.read_with_key(inode, offset, buf, None)
    }

    /// [`Self::read`], decrypting an encrypted file's data with `key`.
    pub fn read_with_key(
        &self,
        inode: &Inode,
        offset: u64,
        buf: &mut [u8],
        key: Option<&InodeKey>,
    ) -> Result<usize, FsError> {
        match inode.mode & S_IFMT {
            S_IFDIR => return Err(FsError::IsADirectory),
            S_IFLNK => {
                let d = &inode.data;
                if offset >= d.len() as u64 {
                    return Ok(0);
                }
                let n = buf.len().min(d.len() - offset as usize);
                buf[..n].copy_from_slice(&d[offset as usize..offset as usize + n]);
                return Ok(n);
            }
            S_IFREG => {}
            _ => return Err(FsError::InvalidPath),
        }
        let key = if inode.flags & UBIFS_CRYPT_FL != 0 {
            Some(key.ok_or(FsError::NoKey)?)
        } else {
            None
        };
        if offset >= inode.size {
            return Ok(0);
        }
        let len = buf.len().min((inode.size - offset) as usize);
        let bs = u64::from(UBIFS_BLOCK_SIZE);
        let mut done = 0usize;
        let mut block = vec![0u8; UBIFS_BLOCK_SIZE as usize];
        while done < len {
            let pos = offset + done as u64;
            let blk = pos / bs;
            let within = (pos % bs) as usize;
            if blk > u64::from(UBIFS_S_KEY_BLOCK_MASK) {
                return Err(FsError::InvalidData);
            }
            self.read_block_with_key(inode.inum, blk as u32, &mut block, key)?;
            let n = (len - done).min(UBIFS_BLOCK_SIZE as usize - within);
            buf[done..done + n].copy_from_slice(&block[within..within + n]);
            done += n;
        }
        Ok(done)
    }

    /// `read_block`: one 4 KiB block, zero where there is no data node
    /// (a hole) and past the data the node holds.
    pub fn read_block(&self, inum: u32, block: u32, out: &mut [u8]) -> Result<(), FsError> {
        self.read_block_with_key(inum, block, out, None)
    }

    /// [`Self::read_block`] of an encrypted file (`key` given): the node's
    /// data is decrypted (`ubifs_decrypt`) and cut to `compr_size` before
    /// it is decompressed.
    pub fn read_block_with_key(
        &self,
        inum: u32,
        block: u32,
        out: &mut [u8],
        crypt: Option<&InodeKey>,
    ) -> Result<(), FsError> {
        out.fill(0);
        let key = Key::data(inum, block);
        let Some(leaf) = self.tnc.lookup(&key) else {
            return Ok(());
        };
        let node = self.read_leaf(&key, leaf)?;
        let len = le32(&node, data::SIZE);
        if len == 0 || len > UBIFS_BLOCK_SIZE {
            return Err(FsError::InvalidData);
        }
        let compr = le16(&node, data::COMPR_TYPE);
        let stored = &node[UBIFS_DATA_NODE_SZ..];
        let decrypted;
        let stored = match crypt {
            None => stored,
            Some(crypt) => {
                let clen = usize::from(le16(&node, data::COMPR_SIZE));
                if clen == 0 || clen > UBIFS_BLOCK_SIZE as usize || clen > stored.len() {
                    return Err(FsError::InvalidData);
                }
                decrypted = crypt.crypt_data_unit_sync(false, u64::from(block), stored)?;
                &decrypted[..clen]
            }
        };
        let plain = crate::compr::decompress(compr, stored, UBIFS_BLOCK_SIZE as usize)?;
        if plain.len() != len as usize {
            return Err(FsError::InvalidData);
        }
        out[..plain.len()].copy_from_slice(&plain);
        Ok(())
    }

    /// `ubifs_xattr_get`: the value of extended attribute `name`.
    pub fn xattr_get(&self, inum: u32, name: &[u8]) -> Result<Vec<u8>, FsError> {
        if name.len() > UBIFS_MAX_NLEN {
            return Err(FsError::OutOfRange);
        }
        let key = Key::xent(inum, self.key_hash.hash(name));
        for &leaf in self.tnc.leaves(&key) {
            let node = self.read_leaf(&key, leaf)?;
            if Self::entry_name(&node)? != name {
                continue;
            }
            let xinum = le64(&node, dent::INUM);
            if xinum > u64::from(u32::MAX) {
                return Err(FsError::InvalidData);
            }
            let x = self.iget(xinum as u32)?;
            if x.flags & UBIFS_XATTR_FL == 0 {
                return Err(FsError::InvalidData);
            }
            return Ok(x.data);
        }
        Err(FsError::NoData)
    }

    /// `ubifs_listxattr`: every name, each ending in a NUL, but the
    /// fscrypt context (`xattr_visible`).
    pub fn xattr_list(&self, inum: u32) -> Result<Vec<u8>, FsError> {
        let mut out = Vec::new();
        for e in self.entries(inum, true)? {
            if e.name == UBIFS_XATTR_NAME_ENCRYPTION_CONTEXT {
                continue;
            }
            out.extend_from_slice(&e.name);
            out.push(0);
        }
        Ok(out)
    }

    /// `ubifs_crypt_get_context`: an inode's fscrypt context (`NoData`
    /// when it has none).
    pub fn crypt_context(&self, inum: u32) -> Result<Vec<u8>, FsError> {
        self.xattr_get(inum, UBIFS_XATTR_NAME_ENCRYPTION_CONTEXT)
    }

    /// `ubifs_tnc_remove_ino`: an inode and everything under it,
    /// extended-attribute inodes included.
    pub fn tnc_remove_ino(&mut self, inum: u32) -> Result<(), FsError> {
        let lo = Key::xent(inum, 0);
        let hi = Key::xent(inum, UBIFS_S_KEY_HASH_MASK);
        let xents: Vec<(Key, Leaf)> = self
            .tnc
            .map
            .range(lo..=hi)
            .flat_map(|(k, v)| v.iter().map(move |l| (*k, *l)))
            .collect();
        for (k, leaf) in xents {
            // A dangling entry (its LEB reused since the commit) names
            // nothing to remove.
            if let Ok(node) = self.read_leaf(&k, leaf) {
                let x = le64(&node, dent::INUM);
                if x <= u64::from(u32::MAX) {
                    self.tnc
                        .remove_range(Key::lowest(x as u32), Key::highest(x as u32));
                }
            }
        }
        self.tnc.remove_range(Key::lowest(inum), Key::highest(inum));
        Ok(())
    }

    /// The name of an entry leaf, or `None` when the leaf no longer
    /// holds a node with its key (`fallible_matches_name`'s
    /// `NOT_ON_MEDIA`).
    fn leaf_name(&self, key: &Key, leaf: Leaf) -> Result<Option<Vec<u8>>, FsError> {
        match self.read_leaf(key, leaf) {
            Ok(node) => Ok(Some(Self::entry_name(&node)?.to_vec())),
            Err(FsError::InvalidData) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// `ubifs_tnc_add_nm`: add or replace the entry `name` under `key`.
    /// During replay the index may hold a branch to a node whose LEB was
    /// reused since the commit; the new entry takes its place.
    pub fn tnc_add_nm(&mut self, key: Key, leaf: Leaf, name: &[u8]) -> Result<(), FsError> {
        let leaves = self.tnc.leaves(&key).to_vec();
        let mut dangling = None;
        for (i, &l) in leaves.iter().enumerate() {
            match self.leaf_name(&key, l)? {
                Some(n) if n == name => {
                    self.tnc.map.get_mut(&key).expect("key present")[i] = leaf;
                    return Ok(());
                }
                None if dangling.is_none() => dangling = Some(i),
                _ => {}
            }
        }
        let v = self.tnc.map.entry(key).or_default();
        match dangling {
            Some(i) => v[i] = leaf,
            None => v.push(leaf),
        }
        Ok(())
    }

    /// `ubifs_tnc_remove_nm`: remove the entry `name` under `key`.
    pub fn tnc_remove_nm(&mut self, key: Key, name: &[u8]) -> Result<(), FsError> {
        let leaves = self.tnc.leaves(&key).to_vec();
        let mut dangling = None;
        let mut hit = None;
        for (i, &l) in leaves.iter().enumerate() {
            match self.leaf_name(&key, l)? {
                Some(n) if n == name => {
                    hit = Some(i);
                    break;
                }
                None if dangling.is_none() => dangling = Some(i),
                _ => {}
            }
        }
        if let Some(i) = hit.or(dangling) {
            let v = self.tnc.map.get_mut(&key).expect("key present");
            v.remove(i);
            if v.is_empty() {
                self.tnc.map.remove(&key);
            }
        }
        Ok(())
    }

    /// `ubifs_calc_min_idx_lebs`, with nothing budgeted since the
    /// commit.
    fn min_idx_lebs(&self) -> u64 {
        let idx_leb_size = u64::from(self.media.leb_size - self.max_idx_node_sz);
        let idx_size = self.old_idx_sz * 3;
        let lebs = idx_size.div_ceil(idx_leb_size) + 1;
        lebs.max(u64::from(MIN_INDEX_LEBS))
    }

    /// `ubifs_reported_space`: free flash as the data it can hold.
    pub fn reported_space(&self, free: u64) -> u64 {
        let f = if self.fanout > 3 {
            u64::from(self.fanout >> 1)
        } else {
            2
        };
        let divisor = UBIFS_MAX_DATA_NODE_SZ as u64 + u64::from(self.max_idx_node_sz) * 3 / (f - 1);
        free * u64::from(UBIFS_BLOCK_SIZE) / divisor
    }

    /// `ubifs_statfs`: `ubifs_get_free_space` over the LEB properties
    /// the master node recorded, with the GC LEB taken
    /// (`take_gc_lnum`).
    ///
    /// LINUX-GAP: the LEB-properties tree is not read, so the journal's
    /// changes since the commit (`set_buds_lprops`, the index growth it
    /// leaves uncommitted) and freeable LEBs are not counted.
    pub fn usage(&self) -> Usage {
        let leb = u64::from(self.media.leb_size);
        let main_bytes = u64::from(self.main_lebs) * leb;
        let min_idx = self.min_idx_lebs();
        // `ubifs_calc_available`.
        let mut avail = s64(main_bytes) - s64(self.lst.total_used);
        let subtract = min_idx + 1 + u64::from(self.jhead_cnt) + 1;
        avail -= s64(subtract * leb);
        avail -= s64(self.lst.total_dead);
        avail -= s64(self.lst.total_dark);
        if u64::from(self.lst.idx_lebs) > min_idx {
            avail -= s64((u64::from(self.lst.idx_lebs) - min_idx) * u64::from(self.dark_wm));
        }
        let mut avail = avail.max(0);
        // `ubifs_get_free_space_nolock`.
        let rsvd_idx = min_idx.saturating_sub(u64::from(self.lst.idx_lebs)) as i64;
        // The GC LEB is taken, unless recovery skipped `take_gc_lnum`.
        let taken_empty = if self.need_recovery { 0 } else { 1 };
        let lebs = i64::from(self.lst.empty_lebs) - taken_empty - rsvd_idx;
        avail += lebs * i64::from(self.dark_wm - self.leb_overhead);
        let free = if avail > 0 {
            self.reported_space(avail as u64)
        } else {
            0
        };
        // `init_constants_master`.
        let tmp =
            (i64::from(self.main_lebs) - 2 - i64::from(MIN_INDEX_LEBS) - i64::from(self.jhead_cnt))
                .max(0) as u64
                * (leb - u64::from(self.leb_overhead));
        let blocks = self.reported_space(tmp) >> UBIFS_BLOCK_SHIFT;
        let report_rp = self.reported_space(self.rp_size);
        let free_blocks = free >> UBIFS_BLOCK_SHIFT;
        let avail_blocks = if free > report_rp {
            (free - report_rp) >> UBIFS_BLOCK_SHIFT
        } else {
            0
        };
        Usage {
            blocks,
            free: free_blocks,
            avail: avail_blocks,
        }
    }

    /// `ubifs_statfs`'s `f_fsid`.
    pub fn fsid(&self) -> u64 {
        let u = |i: usize| le32(&self.uuid, i * 4);
        let v0 = u(0) ^ u(2);
        let v1 = u(1) ^ u(3);
        u64::from(v0) | (u64::from(v1) << 32)
    }
}
