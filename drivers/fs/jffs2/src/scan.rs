// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2001-2007 Red Hat, Inc.
// Linux sources for portions of this file:
// - fs/jffs2/scan.c (GPL-2.0-or-later, see fs/jffs2/LICENCE)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/jffs2/scan.c
// - fs/jffs2/build.c (GPL-2.0-or-later, see fs/jffs2/LICENCE)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/jffs2/build.c
// - fs/jffs2/readinode.c (GPL-2.0-or-later, see fs/jffs2/LICENCE)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/jffs2/readinode.c
//   Original author: David Woodhouse
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! Mount: scan every eraseblock for nodes (`jffs2_scan_medium`), then
//! build the inode map from them (`jffs2_build_filesystem` together with
//! what `jffs2_do_read_inode` does for each inode).
//!
//! Linux checks data CRCs lazily and reads each inode when it is first
//! looked up; NARF checks every node and builds every inode at mount, so
//! a mounted filesystem never finds a bad node later.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_drivers_storage_mtd::MtdInfo;
use narf_filesystem::FsError;

use crate::format::*;
use crate::fs::*;

/// `DEFAULT_EMPTY_SCAN_SIZE`: a block whose first 256 bytes are erased
/// and that has no cleanmarker is taken as never formatted.
const EMPTY_SCAN_SIZE: usize = 256;

/// What one eraseblock looked like (`BLK_STATE_*`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Scanned {
    AllFf,
    Bad,
    /// Only a cleanmarker and erased space.
    Cleanmarker,
    /// Nodes; `write_ptr` is where erased space starts.
    Written {
        write_ptr: u32,
    },
}

/// Nodes the scan found, before the build sorts them out.
#[derive(Default)]
struct Found {
    inodes: Vec<(u32, RawInode)>,
    dirents: Vec<(u32, RawDirent)>,
    /// A `ROCOMPAT` node: the filesystem may only be mounted read-only.
    ro_only: bool,
}

/// `jffs2_do_mount_fs`.
pub(crate) fn mount(mtd: Arc<MtdInfo>, opts: Options) -> Result<Jffs2, FsError> {
    let mut fs = Jffs2::blank(mtd, opts)?;
    let mut found = Found::default();
    let mut states = Vec::with_capacity(fs.nr_blocks as usize);
    let mut buf = alloc::vec![0u8; fs.sector_size as usize];
    for b in 0..fs.nr_blocks as usize {
        let start = fs.block_start(b);
        if fs.mtd.block_isbad(u64::from(start)).unwrap_or(false) {
            states.push(Scanned::Bad);
            continue;
        }
        if fs.read_flash(start, &mut buf).is_err() {
            // `jffs2_scan_eraseblock` returns the error and the mount
            // fails; a NOR read error is not a bad block.
            return Err(eio());
        }
        let st = scan_block(&mut fs, b, &buf, &mut found)?;
        states.push(st);
    }
    if found.ro_only && !fs.read_only {
        // "Read-only compatible feature node ... found": EROFS unless
        // mounted read-only.
        return Err(FsError::ReadOnly);
    }
    classify(&mut fs, &states)?;
    build(&mut fs, found);
    Ok(fs)
}

/// `jffs2_scan_eraseblock`.
fn scan_block(fs: &mut Jffs2, b: usize, buf: &[u8], found: &mut Found) -> Result<Scanned, FsError> {
    let start = fs.block_start(b);
    let size = buf.len();
    let word = |o: usize| u32::from_le_bytes([buf[o], buf[o + 1], buf[o + 2], buf[o + 3]]);
    let empty_scan = EMPTY_SCAN_SIZE.min(size);
    if buf[..empty_scan].iter().all(|&x| x == 0xff) {
        // "Block at 0x%08x is empty (erased)". Linux keeps scanning the
        // rest only on NAND with OOB cleanmarkers.
        return Ok(Scanned::AllFf);
    }
    let mut ofs = 0usize;
    let mut cleanmarker = false;
    let mut nodes = 0u32;
    let mut write_ptr = size as u32;
    let mut links: Vec<(u32, u32, RawKind, u32)> = Vec::new();
    // Space that holds no live node is dirty: a block's dirt is its
    // written length less its live nodes, so it needs no counter here.
    while ofs < size {
        if ofs + UNKNOWN_NODE_SIZE > size {
            // "Fewer than %zd bytes left to end of block. Not reading".
            if buf[ofs..].iter().all(|&x| x == 0xff) {
                write_ptr = ofs as u32;
            }
            break;
        }
        if word(ofs) == 0xffff_ffff {
            // Erased space: either the end of what was written, or a gap
            // that a later node follows (left by an interrupted write).
            let empty_start = ofs;
            while ofs < size && word(ofs) == 0xffff_ffff {
                ofs += 4;
            }
            if ofs >= size {
                write_ptr = empty_start as u32;
                break;
            }
            // "Empty flash at 0x%08x ends at 0x%08x".
            continue;
        }
        let hdr = NodeHeader::decode(&buf[ofs..]);
        if hdr.magic != JFFS2_MAGIC_BITMASK || !NodeHeader::crc_ok(&buf[ofs..]) {
            // Old, backwards, empty or wrong bitmask, or a bad header CRC:
            // step one word and look again.
            ofs += 4;
            continue;
        }
        if hdr.totlen < UNKNOWN_NODE_SIZE as u32 || ofs as u64 + u64::from(hdr.totlen) > size as u64
        {
            // "Node at 0x%08x with length 0x%08x would run over the end
            // of the erase block".
            ofs += 4;
            continue;
        }
        let plen = pad(hdr.totlen);
        let next = (ofs + plen as usize).min(size);
        let abs = start + ofs as u32;
        if hdr.nodetype & JFFS2_NODE_ACCURATE == 0 {
            // "Obsolete node type 0x%04x len %d found at 0x%08x".
            ofs = next;
            continue;
        }
        let body = &buf[ofs..next];
        match hdr.nodetype {
            JFFS2_NODETYPE_INODE => match RawInode::decode(body, hdr.totlen) {
                Some(ri) if data_ok(&ri, body) => {
                    links.push((abs, plen, RawKind::Data, ri.ino));
                    found.inodes.push((abs, ri));
                    nodes += 1;
                }
                _ => {}
            },
            JFFS2_NODETYPE_DIRENT => {
                if let Some(rd) = RawDirent::decode(body, hdr.totlen) {
                    links.push((abs, plen, RawKind::Dirent, rd.pino));
                    found.dirents.push((abs, rd));
                    nodes += 1;
                }
            }
            JFFS2_NODETYPE_CLEANMARKER => {
                if hdr.totlen != UNKNOWN_NODE_SIZE as u32 {
                    // "CLEANMARKER node found at 0x%08x has totlen 0x%x !=
                    // normal 0x%x".
                    ofs += UNKNOWN_NODE_SIZE;
                    continue;
                }
                // A cleanmarker anywhere but first in its block is dirt
                // ("CLEANMARKER node found at 0x%08x, not first node").
                if ofs == 0 {
                    links.push((abs, plen, RawKind::Cleanmarker, 0));
                    cleanmarker = true;
                }
            }
            JFFS2_NODETYPE_PADDING | JFFS2_NODETYPE_SUMMARY => {}
            JFFS2_NODETYPE_XATTR | JFFS2_NODETYPE_XREF => {
                // Extended attributes are not interpreted (LINUX-GAP:
                // CONFIG_JFFS2_FS_XATTR); garbage collection keeps them.
                links.push((abs, plen, RawKind::Other, 0));
                nodes += 1;
            }
            t => match t & JFFS2_COMPAT_MASK {
                JFFS2_FEATURE_ROCOMPAT => {
                    found.ro_only = true;
                }
                JFFS2_FEATURE_INCOMPAT => {
                    // "Incompatible feature node (0x%04x) found at offset
                    // 0x%08x".
                    return Err(FsError::InvalidData);
                }
                JFFS2_FEATURE_RWCOMPAT_COPY => {
                    links.push((abs, plen, RawKind::Other, 0));
                    nodes += 1;
                }
                _ => {}
            },
        }
        ofs = next;
    }
    fs.blocks[b].state = BlockState::InUse;
    for (abs, len, kind, owner) in links {
        fs.link_raw(abs, len, kind, owner);
    }
    let blk = &mut fs.blocks[b];
    blk.write_ptr = write_ptr;
    if cleanmarker && nodes == 0 && blk.used == write_ptr {
        return Ok(Scanned::Cleanmarker);
    }
    Ok(Scanned::Written { write_ptr })
}

/// Data CRC of an inode node (Linux checks it in `jffs2_check_node_data`
/// before first use).
fn data_ok(ri: &RawInode, body: &[u8]) -> bool {
    if ri.compr == JFFS2_COMPR_ZERO {
        return true;
    }
    let end = RAW_INODE_SIZE + ri.csize as usize;
    end <= body.len() && crc32(0, &body[RAW_INODE_SIZE..end]) == ri.data_crc
}

/// The list filing at the end of `jffs2_scan_medium`.
fn classify(fs: &mut Jffs2, states: &[Scanned]) -> Result<(), FsError> {
    let mut bad = 0u32;
    let mut any_nodes = false;
    let mut best: Option<(usize, u32)> = None;
    for (b, st) in states.iter().enumerate() {
        match *st {
            Scanned::AllFf => {
                fs.blocks[b] = fresh(BlockState::ErasePending);
            }
            Scanned::Bad => {
                bad += 1;
                fs.blocks[b] = fresh(BlockState::Bad);
            }
            Scanned::Cleanmarker => {
                any_nodes = true;
                fs.blocks[b].state = BlockState::Free;
            }
            Scanned::Written { write_ptr } => {
                let blk = &fs.blocks[b];
                let live = blk
                    .nodes
                    .values()
                    .any(|r| r.live && r.kind != RawKind::Cleanmarker);
                if blk.used > 0 {
                    any_nodes = true;
                }
                if !live {
                    // ALLDIRTY: "Erase block at 0x%08x is not formatted. It
                    // will be erased".
                    fs.blocks[b] = fresh(BlockState::ErasePending);
                    continue;
                }
                let free = fs.sector_size - write_ptr;
                if free > 0 {
                    match best {
                        Some((_, f)) if f >= free => {}
                        _ => best = Some((b, free)),
                    }
                }
            }
        }
    }
    // "Cowardly refusing to erase blocks on filesystem with no valid
    // JFFS2 nodes".
    let free_or_empty = states
        .iter()
        .filter(|s| matches!(s, Scanned::AllFf | Scanned::Cleanmarker))
        .count() as u32;
    if bad == fs.nr_blocks || (!any_nodes && free_or_empty + bad != fs.nr_blocks) {
        return Err(FsError::InvalidData);
    }
    // Every partly written block but the best becomes the dirty space
    // it is (`file_dirty`); the best is where writes continue.
    let nextblock = best.map(|(b, _)| b);
    for (b, st) in states.iter().enumerate() {
        if let Scanned::Written { .. } = st {
            if fs.blocks[b].state == BlockState::InUse && Some(b) != nextblock {
                fs.blocks[b].write_ptr = fs.sector_size;
            }
        }
    }
    fs.nextblock = nextblock;
    Ok(())
}

fn fresh(state: BlockState) -> Block {
    Block {
        state,
        write_ptr: 0,
        used: 0,
        nodes: BTreeMap::new(),
    }
}

/// `jffs2_build_filesystem`, with every inode read in full.
fn build(fs: &mut Jffs2, found: Found) {
    // Nodes of blocks the classification sent to erase are gone.
    let alive = |fs: &Jffs2, ofs: u32| fs.blocks[fs.block_of(ofs)].nodes.contains_key(&ofs);
    let mut data: BTreeMap<u32, Vec<(u32, RawInode)>> = BTreeMap::new();
    for (ofs, ri) in found.inodes {
        if alive(fs, ofs) {
            data.entry(ri.ino).or_default().push((ofs, ri));
        }
    }
    let mut dirents: BTreeMap<u32, Vec<(u32, RawDirent)>> = BTreeMap::new();
    for (ofs, rd) in found.dirents {
        if alive(fs, ofs) {
            dirents.entry(rd.pino).or_default().push((ofs, rd));
        }
    }
    fs.inodes.insert(1, Inode::new(1));

    // Inode nodes, in version order (`jffs2_get_inode_nodes` sorts them
    // into a tree by version).
    for (ino, mut nodes) in data {
        nodes.sort_by_key(|(ofs, ri)| (ri.version, *ofs));
        fs.inodes.entry(ino).or_insert_with(|| Inode::new(ino));
        fs.highest_ino = fs.highest_ino.max(ino);
        let (lofs, latest) = *nodes.last().expect("non-empty");
        {
            let inode = fs.inodes.get_mut(&ino).expect("inserted");
            inode.highest_version = latest.version;
        }
        let attrs = attrs_of(lofs, &latest);
        let mode = latest.mode & S_IFMT;
        let reg = mode == S_IFREG;
        for (ofs, ri) in nodes {
            fs.inodes.get_mut(&ino).expect("inserted").dnodes.insert(
                ofs,
                DataNode {
                    version: ri.version,
                    offset: ri.offset,
                    dsize: ri.dsize,
                    csize: ri.csize,
                    compr: ri.compr,
                    data_crc: ri.data_crc,
                    refs: 0,
                },
            );
            if ofs == lofs {
                fs.set_attrs(ino, attrs);
            }
            if reg {
                if ri.dsize > 0 {
                    fs.insert_frag(ino, ri.offset, ri.dsize, ofs);
                }
                // Applying each node's size in order also clears what a
                // truncate cut before a later write past the cut.
                fs.truncate_frags(ino, ri.isize);
            }
            if ofs != lofs {
                fs.release_nodes(ino, &[ofs]);
            }
        }
    }

    // Directory entries: the newest of each name wins
    // (`jffs2_add_fd_to_list`).
    for (pino, mut list) in dirents {
        list.sort_by_key(|(ofs, rd)| (rd.version, *ofs));
        fs.inodes.entry(pino).or_insert_with(|| Inode::new(pino));
        fs.highest_ino = fs.highest_ino.max(pino);
        for (ofs, rd) in list {
            let replaced = {
                let dir = fs.inodes.get_mut(&pino).expect("inserted");
                dir.highest_version = dir.highest_version.max(rd.version);
                if rd.version >= dir.mctime.0 {
                    dir.mctime = (rd.version, rd.mctime);
                }
                dir.dents
                    .insert(
                        rd.name.clone(),
                        Dent {
                            ino: rd.ino,
                            dtype: rd.dtype,
                            version: rd.version,
                            node: ofs,
                            mctime: rd.mctime,
                        },
                    )
                    .map(|d| d.node)
            };
            if let Some(old) = replaced {
                fs.obsolete_raw(old);
            }
            fs.highest_ino = fs.highest_ino.max(rd.ino);
        }
    }

    // Directories that only exist as parents of entries but have neither
    // a node nor live children, and entries pointing at inodes with no
    // node, are dropped ("Child \"%s\" (ino #%u) of dir ino #%u doesn't
    // exist!").
    let mut changed = true;
    while changed {
        changed = false;
        let dead: Vec<u32> = fs
            .inodes
            .values()
            .filter(|i| i.ino != 1 && i.attrs.is_none() && !i.dents.values().any(|d| d.ino != 0))
            .map(|i| i.ino)
            .collect();
        for ino in dead {
            kill_inode(fs, ino);
            changed = true;
        }
        let mut dangling = Vec::new();
        for (pino, dir) in &fs.inodes {
            for (name, d) in &dir.dents {
                if d.ino != 0 && !fs.inodes.contains_key(&d.ino) {
                    dangling.push((*pino, name.clone()));
                }
            }
        }
        for (pino, name) in dangling {
            let node = fs
                .inodes
                .get_mut(&pino)
                .and_then(|d| d.dents.remove(&name))
                .map(|d| d.node);
            if let Some(n) = node {
                fs.obsolete_raw(n);
            }
            changed = true;
        }
    }

    // Link counts and directory parents (`jffs2_build_inode_pass1`).
    let mut links: Vec<(u32, u32, u8)> = Vec::new();
    for (pino, dir) in &fs.inodes {
        for d in dir.dents.values() {
            if d.ino != 0 {
                links.push((*pino, d.ino, d.dtype));
            }
        }
    }
    for (pino, ino, _) in links {
        if let Some(child) = fs.inodes.get_mut(&ino) {
            if child.is_dir() {
                // A directory has one parent; a second link to it is
                // ignored ("hard-linked directory").
                if child.nlink == 0 {
                    child.parent = pino;
                    child.nlink = 1;
                }
            } else {
                child.nlink += 1;
            }
        }
    }

    // Inodes nothing links to are deleted, cascading through the
    // entries of deleted directories (`jffs2_build_remove_unlinked_inode`).
    let mut dead: Vec<u32> = fs
        .inodes
        .values()
        .filter(|i| i.ino != 1 && i.nlink == 0)
        .map(|i| i.ino)
        .collect();
    while let Some(ino) = dead.pop() {
        let children: Vec<u32> = fs
            .inodes
            .get(&ino)
            .map(|i| {
                i.dents
                    .values()
                    .filter(|d| d.ino != 0)
                    .map(|d| d.ino)
                    .collect()
            })
            .unwrap_or_default();
        kill_inode(fs, ino);
        for c in children {
            if let Some(child) = fs.inodes.get_mut(&c) {
                if child.is_dir() {
                    if child.parent == ino {
                        child.nlink = 0;
                    }
                } else {
                    child.nlink = child.nlink.saturating_sub(1);
                }
                if child.nlink == 0 && c != 1 && !dead.contains(&c) {
                    dead.push(c);
                }
            }
        }
    }
}

fn attrs_of(ofs: u32, ri: &RawInode) -> Attrs {
    Attrs {
        version: ri.version,
        node: ofs,
        mode: ri.mode,
        uid: ri.uid,
        gid: ri.gid,
        isize: ri.isize,
        atime: ri.atime,
        mtime: ri.mtime,
        ctime: ri.ctime,
    }
}

/// Drop an inode and obsolete every node it owns.
pub(crate) fn kill_inode(fs: &mut Jffs2, ino: u32) {
    let Some(inode) = fs.inodes.remove(&ino) else {
        return;
    };
    for ofs in inode.dnodes.keys() {
        // `release_nodes` needs the inode; obsolete directly.
        fs.obsolete_raw(*ofs);
    }
    for d in inode.dents.values() {
        fs.obsolete_raw(d.node);
    }
}
