// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2006-2008 Nokia Corporation.
// Linux sources for portions of this file:
// - fs/ubifs/super.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/ubifs/super.c
// - fs/ubifs/sb.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/ubifs/sb.c
// - fs/ubifs/master.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/ubifs/master.c
// - fs/ubifs/replay.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/ubifs/replay.c
// - fs/ubifs/recovery.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/ubifs/recovery.c
// - fs/ubifs/orphan.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/ubifs/orphan.c
// - fs/ubifs/lpt.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/ubifs/lpt.c
//   Original authors: Artem Bityutskiy, Adrian Hunter
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! `mount_ubifs` for a read-only mount: the volume's geometry
//! (`init_constants_early`), the superblock, the master node (recovered
//! from its two copies after a power cut), the index, the journal
//! replay, orphans, and the size fix-ups a recovery needs.
//!
//! Nothing here writes. Where Linux would repair the media on a
//! read-write mount, a read-only one fixes only what it holds in
//! memory, as Linux does.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use narf_drivers_storage_mtd::ubi::{UbiVolumeDesc, UBI_STATIC_VOLUME};
use narf_filesystem::FsError;

use crate::format::*;
use crate::fs::{LpStats, Ubifs};
use crate::scan::{Media, ScanError, ScanLeb, Scanned};
use crate::tnc::{Leaf, Tnc};

/// `MAX_INUM`: inode numbers are 32 bits here, as on 32-bit Linux.
const MAX_INUM: u64 = 0xFFFF_FFFF;

/// The geometry the superblock gives, and what `do_calc_lpt_geom`
/// derives from it.
#[derive(Copy, Clone, Debug, Default)]
struct LptGeom {
    nnode_sz: u32,
    ltab_sz: u32,
    lsave_sz: u32,
}

fn inval<T>() -> Result<T, FsError> {
    Err(FsError::InvalidData)
}

/// `idx_node_sz` for `child_cnt` branches (no hashes: authentication
/// is refused).
const fn idx_node_sz(child_cnt: u32) -> u32 {
    UBIFS_IDX_NODE_SZ as u32 + (UBIFS_BRANCH_SZ + UBIFS_SK_LEN) as u32 * child_cnt
}

const fn div_round_up(n: u64, d: u64) -> u64 {
    n.div_ceil(d)
}

/// `do_calc_lpt_geom` and `ubifs_calc_lpt_geom`'s checks.
fn calc_lpt_geom(c: &Ubifs) -> Result<LptGeom, FsError> {
    let fanout = u64::from(UBIFS_LPT_FANOUT);
    let n = u64::from(c.main_lebs) + u64::from(c.max_leb_cnt) - u64::from(c.media.leb_cnt);
    let max_pnode_cnt = div_round_up(n, fanout);
    let mut lpt_hght = 1u32;
    let mut n = fanout;
    while n < max_pnode_cnt {
        lpt_hght += 1;
        n <<= UBIFS_LPT_FANOUT_SHIFT;
    }
    let pnode_cnt = div_round_up(u64::from(c.main_lebs), fanout);
    let mut n = div_round_up(pnode_cnt, fanout);
    let mut nnode_cnt = n;
    for _ in 1..lpt_hght {
        n = div_round_up(n, fanout);
        nnode_cnt += n;
    }
    let leb = c.media.leb_size;
    let space_bits = fls(leb) - 3;
    let lpt_lnum_bits = fls(c.lpt_lebs);
    let lpt_offs_bits = fls(leb - 1);
    let lpt_spc_bits = fls(leb);
    let pcnt_bits = fls(div_round_up(u64::from(c.max_leb_cnt), fanout) as u32 - 1);
    let lnum_bits = fls(c.max_leb_cnt - 1);
    let big = if c.big_lpt { pcnt_bits } else { 0 };
    let hdr = UBIFS_LPT_CRC_BITS + UBIFS_LPT_TYPE_BITS;
    let pnode_sz = u64::from((hdr + big + (space_bits * 2 + 1) * UBIFS_LPT_FANOUT).div_ceil(8));
    let nnode_sz =
        u64::from((hdr + big + (lpt_lnum_bits + lpt_offs_bits) * UBIFS_LPT_FANOUT).div_ceil(8));
    let ltab_sz =
        (u64::from(hdr) + u64::from(c.lpt_lebs) * u64::from(lpt_spc_bits) * 2).div_ceil(8);
    let lsave_sz = (u64::from(hdr) + u64::from(lnum_bits) * u64::from(c.lsave_cnt)).div_ceil(8);
    let mut lpt_sz = pnode_cnt * pnode_sz + nnode_cnt * nnode_sz + ltab_sz;
    if c.big_lpt {
        lpt_sz += lsave_sz;
    }
    let per_leb = pnode_sz.max(nnode_sz);
    let leb = u64::from(leb);
    let mut sz = lpt_sz + per_leb;
    let mut tot_wastage = per_leb;
    while sz > leb {
        sz += per_leb;
        sz -= leb;
        tot_wastage += per_leb;
    }
    tot_wastage += sz.next_multiple_of(u64::from(c.media.min_io_size)) - sz;
    lpt_sz += tot_wastage;
    // "too few LPT LEBs" / "LPT ltab too big".
    if (lpt_sz * 2).div_ceil(leb) > u64::from(c.lpt_lebs) || ltab_sz > leb {
        return inval();
    }
    Ok(LptGeom {
        nnode_sz: nnode_sz as u32,
        ltab_sz: ltab_sz as u32,
        lsave_sz: lsave_sz as u32,
    })
}

/// A bud: a main-area LEB the journal was writing (`struct ubifs_bud`).
#[derive(Copy, Clone, Debug)]
struct Bud {
    lnum: u32,
    start: u32,
    jhead: u32,
}

/// `struct replay_entry`.
#[derive(Clone, Debug)]
struct Entry {
    sqnum: u64,
    key: Key,
    leaf: Leaf,
    deletion: bool,
    name: Vec<u8>,
    old_size: u64,
    new_size: u64,
}

/// `struct size_entry`: what recovery learns of an inode's size.
#[derive(Copy, Clone, Debug, Default)]
struct SizeEntry {
    i_size: u64,
    d_size: u64,
    exists: bool,
}

struct Replay {
    cs_sqnum: u64,
    buds: Vec<Bud>,
    entries: Vec<Entry>,
    sizes: BTreeMap<u32, SizeEntry>,
}

/// Mount the UBIFS on `vol`, read-only.
pub fn mount(vol: UbiVolumeDesc) -> Result<Ubifs, FsError> {
    let mut c = init_constants_early(vol)?;
    if check_volume_empty(&c)? {
        // "can't format empty UBI volume: read-only".
        return Err(FsError::ReadOnly);
    }
    read_superblock(&mut c)?;
    let geom = init_constants_sb(&mut c)?;
    read_master(&mut c, &geom)?;
    let root = Leaf {
        lnum: c.root_lnum,
        offs: c.root_offs,
        len: c.root_len,
    };
    c.tnc = Tnc::load(&c.media, root, c.fanout, c.main_first)?;
    let mut r = Replay {
        cs_sqnum: 0,
        buds: Vec::new(),
        entries: Vec::new(),
        sizes: BTreeMap::new(),
    };
    replay_journal(&mut c, &mut r)?;
    if c.need_recovery {
        kill_orphans(&mut c)?;
        recover_size(&mut c, &r.sizes)?;
    }
    Ok(c)
}

/// `init_constants_early`.
fn init_constants_early(vol: UbiVolumeDesc) -> Result<Ubifs, FsError> {
    let vi = vol.info();
    let di = vol.device().info();
    let ro_media = vi.corrupted || di.ro_mode || vi.vol_type == UBI_STATIC_VOLUME;
    let leb_cnt = u32::try_from(vi.size).map_err(|_| FsError::InvalidData)?;
    let leb_size = u32::try_from(vi.usable_leb_size).map_err(|_| FsError::InvalidData)?;
    let mut min_io = di.min_io_size;
    let mut max_write = di.max_write_size;
    if leb_size < UBIFS_MIN_LEB_SZ || leb_cnt < UBIFS_MIN_LEB_CNT || !min_io.is_power_of_two() {
        return inval();
    }
    // Nodes begin at multiples of 8, so the scans go through a LEB in such
    // steps. A UBI volume's alignment can leave a LEB that is none; `mkfs.ubifs`
    // makes no filesystem on it, and Linux finds its LEBs corrupted.
    if leb_size % 8 != 0 {
        return inval();
    }
    if max_write < min_io || max_write % min_io != 0 || !max_write.is_power_of_two() {
        return inval();
    }
    if min_io < 8 {
        min_io = 8;
        if max_write < min_io {
            max_write = min_io;
        }
    }
    let ranges = node_ranges(
        leb_size,
        idx_node_sz(1).min(UBIFS_IDX_NODE_SZ as u32 + UBIFS_BRANCH_SZ as u32),
        u32::MAX,
    );
    let media = Media {
        vol,
        leb_size,
        leb_cnt,
        min_io_size: min_io,
        max_write_size: max_write,
        ranges,
    };
    Ok(Ubifs {
        ubi_num: vi.ubi_num,
        vol_id: vi.vol_id,
        vol_size: leb_cnt,
        media,
        key_hash: KeyHash::R5,
        fmt_version: 0,
        ro_compat_version: 0,
        uuid: [0; 16],
        time_gran: 1,
        default_compr: UBIFS_COMPR_NONE,
        double_hash: false,
        encrypted: false,
        big_lpt: false,
        space_fixup: false,
        max_leb_cnt: 0,
        max_bud_bytes: 0,
        log_lebs: 0,
        lpt_lebs: 0,
        orph_lebs: 0,
        main_lebs: 0,
        main_first: 0,
        jhead_cnt: 0,
        fanout: 0,
        lsave_cnt: 0,
        rp_size: 0,
        rp_uid: 0,
        rp_gid: 0,
        max_idx_node_sz: 0,
        leb_overhead: leb_size % UBIFS_MAX_DATA_NODE_SZ as u32,
        dark_wm: align(UBIFS_MAX_NODE_SZ as u32, min_io),
        max_inode_sz: (1u64 << UBIFS_S_KEY_BLOCK_BITS) * u64::from(UBIFS_BLOCK_SIZE),
        ro_media,
        need_recovery: false,
        no_orphs: false,
        cmt_no: 0,
        max_sqnum: 0,
        highest_inum: 0,
        old_idx_sz: 0,
        root_lnum: 0,
        root_offs: 0,
        root_len: 0,
        log_lnum: 0,
        gc_lnum: 0,
        lst: LpStats::default(),
        tnc: Tnc::default(),
        size_fix: BTreeMap::new(),
    })
}

/// `check_volume_empty`: no LEB of the volume is mapped.
fn check_volume_empty(c: &Ubifs) -> Result<bool, FsError> {
    for lnum in 0..c.media.leb_cnt {
        if c.media.is_mapped(lnum)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// `ubifs_read_superblock` and `validate_sb`.
fn read_superblock(c: &mut Ubifs) -> Result<(), FsError> {
    let sup = c
        .media
        .read_node(UBIFS_SB_NODE, UBIFS_SB_NODE_SZ as u32, UBIFS_SB_LNUM, 0)?;
    c.fmt_version = le32(&sup, sb::FMT_VERSION);
    c.ro_compat_version = le32(&sup, sb::RO_COMPAT_VERSION);
    // A newer format mounts read-only if it says it can be read.
    if c.fmt_version > UBIFS_FORMAT_VERSION && c.ro_compat_version > UBIFS_RO_COMPAT_VERSION {
        return inval();
    }
    if c.fmt_version < 3 {
        return inval();
    }
    let key_hash = match sup[sb::KEY_HASH] {
        UBIFS_KEY_HASH_R5 => Some(KeyHash::R5),
        UBIFS_KEY_HASH_TEST => Some(KeyHash::Test),
        _ => None,
    };
    if sup[sb::KEY_FMT] != UBIFS_SIMPLE_KEY_FMT {
        return inval();
    }
    let sb_leb_cnt = le32(&sup, sb::LEB_CNT);
    c.max_leb_cnt = le32(&sup, sb::MAX_LEB_CNT);
    c.max_bud_bytes = le64(&sup, sb::MAX_BUD_BYTES);
    c.log_lebs = le32(&sup, sb::LOG_LEBS);
    c.lpt_lebs = le32(&sup, sb::LPT_LEBS);
    c.orph_lebs = le32(&sup, sb::ORPH_LEBS);
    c.jhead_cnt = le32(&sup, sb::JHEAD_CNT).wrapping_add(NONDATA_JHEADS_CNT);
    c.fanout = le32(&sup, sb::FANOUT);
    c.lsave_cnt = le32(&sup, sb::LSAVE_CNT);
    c.rp_size = le64(&sup, sb::RP_SIZE);
    c.rp_uid = le32(&sup, sb::RP_UID);
    c.rp_gid = le32(&sup, sb::RP_GID);
    let flags = le32(&sup, sb::FLAGS);
    c.default_compr = le16(&sup, sb::DEFAULT_COMPR);
    c.time_gran = le32(&sup, sb::TIME_GRAN);
    c.uuid.copy_from_slice(&sup[sb::UUID..sb::UUID + 16]);
    c.big_lpt = flags & UBIFS_FLG_BIGLPT != 0;
    c.space_fixup = flags & UBIFS_FLG_SPACE_FIXUP != 0;
    c.double_hash = flags & UBIFS_FLG_DOUBLE_HASH != 0;
    c.encrypted = flags & UBIFS_FLG_ENCRYPTION != 0;
    // LINUX-GAP: no authentication (`auth.c`).
    if flags & UBIFS_FLG_AUTHENTICATION != 0 || flags & !UBIFS_FLG_MASK != 0 {
        return inval();
    }
    let vol_size = c.vol_size;
    let mut leb_cnt = sb_leb_cnt;
    // Grow to the volume, up to `max_leb_cnt` (written back on a
    // read-write mount; here only used).
    if leb_cnt < vol_size && leb_cnt < c.max_leb_cnt {
        leb_cnt = c.max_leb_cnt.min(vol_size);
    }
    // The areas, checked for overflow before `validate_sb` looks.
    let fixed = UBIFS_SB_LEBS + UBIFS_MST_LEBS;
    let areas =
        u64::from(fixed) + u64::from(c.log_lebs) + u64::from(c.lpt_lebs) + u64::from(c.orph_lebs);
    if areas > u64::from(leb_cnt) {
        return inval();
    }
    c.main_lebs = leb_cnt - areas as u32;
    c.main_first = leb_cnt - c.main_lebs;
    c.media.leb_cnt = leb_cnt;

    // `validate_sb`.
    let Some(kh) = key_hash else {
        return inval();
    };
    c.key_hash = kh;
    if le32(&sup, sb::MIN_IO_SIZE) != c.media.min_io_size
        || le32(&sup, sb::LEB_SIZE) != c.media.leb_size
    {
        return inval();
    }
    if c.log_lebs < UBIFS_MIN_LOG_LEBS
        || c.lpt_lebs < UBIFS_MIN_LPT_LEBS
        || c.orph_lebs < UBIFS_MIN_ORPH_LEBS
        || c.main_lebs < UBIFS_MIN_MAIN_LEBS
    {
        return inval();
    }
    let min_leb_cnt = areas + u64::from(c.jhead_cnt) + 6;
    if u64::from(leb_cnt) < min_leb_cnt || leb_cnt > vol_size || c.max_leb_cnt < leb_cnt {
        return inval();
    }
    let leb = u64::from(c.media.leb_size);
    if c.max_bud_bytes < leb * u64::from(UBIFS_MIN_BUD_LEBS) {
        return inval();
    }
    let max_bytes = leb * u64::from(c.main_lebs);
    if c.max_bud_bytes > max_bytes {
        return inval();
    }
    if c.jhead_cnt < NONDATA_JHEADS_CNT + 1 || c.jhead_cnt > NONDATA_JHEADS_CNT + UBIFS_MAX_JHEADS {
        return inval();
    }
    // An index node that fills the whole LEB would leave `min_idx_lebs` none
    // of it to count with (Linux refuses only a bigger one).
    if c.fanout < UBIFS_MIN_FANOUT
        || (u64::from(c.fanout) * (UBIFS_BRANCH_SZ + UBIFS_SK_LEN) as u64
            + UBIFS_IDX_NODE_SZ as u64)
            .next_multiple_of(8)
            >= leb
    {
        return inval();
    }
    if (c.lsave_cnt as i32) < 0
        || (c.lsave_cnt > DEFAULT_LSAVE_CNT
            && u64::from(c.lsave_cnt) + areas > u64::from(c.max_leb_cnt))
    {
        return inval();
    }
    if c.default_compr >= UBIFS_COMPR_TYPES_CNT {
        return inval();
    }
    if (c.rp_size as i64) < 0 || max_bytes < c.rp_size {
        return inval();
    }
    if c.time_gran == 0 || c.time_gran > 1_000_000_000 {
        return inval();
    }
    if !c.double_hash && c.fmt_version >= 5 {
        return inval();
    }
    if c.encrypted && c.fmt_version < 5 {
        return inval();
    }
    Ok(())
}

/// `init_constants_sb`.
fn init_constants_sb(c: &mut Ubifs) -> Result<LptGeom, FsError> {
    let leb = c.media.leb_size;
    let idx_min = idx_node_sz(1);
    let idx_max = idx_node_sz(c.fanout);
    c.media.ranges[UBIFS_IDX_NODE as usize].min_len = idx_min;
    c.media.ranges[UBIFS_IDX_NODE as usize].max_len = idx_max;
    c.max_idx_node_sz = align(idx_max, 8);
    let min_io = c.media.min_io_size;
    // The LEB must hold a whole commit's log entries.
    let commit = align(
        UBIFS_CS_NODE_SZ as u32 + UBIFS_REF_NODE_SZ as u32 * c.jhead_cnt,
        min_io,
    );
    if commit > leb {
        return inval();
    }
    // The log must hold a reference to every bud, and one spare LEB.
    let leb64 = u64::from(leb);
    let max_bud_cnt = c.max_bud_bytes.div_ceil(leb64);
    let ref_alsz = u64::from(align(UBIFS_REF_NODE_SZ as u32, min_io));
    let need = (ref_alsz * max_bud_cnt).div_ceil(leb64) + 1;
    if u64::from(c.log_lebs) < need {
        return inval();
    }
    calc_lpt_geom(c)
}

/// `ubifs_compare_master_node`: equal but for the header and HMAC.
fn same_master(a: &[u8], b: &[u8]) -> bool {
    let end = UBIFS_MST_NODE_SZ;
    let hmac_end = mst::HMAC + UBIFS_MAX_HMAC_LEN;
    a[UBIFS_CH_SZ..mst::HMAC] == b[UBIFS_CH_SZ..mst::HMAC] && a[hmac_end..end] == b[hmac_end..end]
}

/// `scan_for_master`: the last master node of LEB 1, if LEB 2 ends
/// with the same one at the same offset.
fn scan_for_master(c: &Ubifs) -> Result<Vec<u8>, ScanError> {
    let s1 = c.media.scan(UBIFS_MST_LNUM, 0)?;
    let mut node = vec![0u8; UBIFS_MST_NODE_SZ];
    let mut offs = 0;
    if let Some(last) = s1.nodes.last() {
        if last.node_type != UBIFS_MST_NODE {
            return Err(ScanError::Fs(FsError::InvalidData));
        }
        node.copy_from_slice(s1.node(last));
        offs = last.offs;
    }
    let s2 = c.media.scan(UBIFS_MST_LNUM + 1, 0)?;
    if s2.nodes.len() != s1.nodes.len() || s2.nodes.is_empty() {
        return Err(ScanError::Unclean);
    }
    let last = s2.nodes.last().expect("nodes not empty");
    if last.node_type != UBIFS_MST_NODE {
        return Err(ScanError::Fs(FsError::InvalidData));
    }
    if last.offs != offs || !same_master(&node, s2.node(last)) {
        return Err(ScanError::Unclean);
    }
    Ok(node)
}

/// What `get_master_node` found in one master LEB: the last good master
/// node's offset, and whether the slot after it is corrupt.
struct MstLeb {
    buf: Vec<u8>,
    mst: Option<u32>,
    cor: bool,
}

fn is_empty(b: &[u8]) -> bool {
    b.iter().all(|&x| x == 0xFF)
}

/// `get_master_node`.
fn get_master_node(c: &Ubifs, lnum: u32) -> Result<MstLeb, FsError> {
    let leb = c.media.leb_size as usize;
    let sz = align(UBIFS_MST_NODE_SZ as u32, c.media.min_io_size) as usize;
    let mut buf = vec![0u8; leb];
    c.media.leb_read(lnum, 0, &mut buf)?;
    // The first slot that is definitely not a node.
    let mut offs = 0usize;
    while offs + UBIFS_MST_NODE_SZ <= leb && le32(&buf, offs) == UBIFS_NODE_MAGIC {
        offs += sz;
    }
    let mut mst = None;
    if offs != 0 {
        offs -= sz;
        let mut ret = c.media.scan_a_node(&buf[offs..], offs as u32);
        if ret != Scanned::Node && offs != 0 {
            // One slot of corruption is allowed: a torn master write.
            offs -= sz;
            ret = c.media.scan_a_node(&buf[offs..], offs as u32);
            if ret != Scanned::Node {
                return inval();
            }
        }
        if ret == Scanned::Node {
            if buf[offs + 20] != UBIFS_MST_NODE {
                return inval();
            }
            mst = Some(offs as u32);
            offs += sz;
        }
    }
    let mut cor = false;
    if offs < leb {
        let end = leb.min(offs + sz);
        if !is_empty(&buf[offs..end]) {
            cor = true;
        }
        offs += sz;
    }
    if offs < leb && !is_empty(&buf[offs..]) {
        return inval();
    }
    Ok(MstLeb { buf, mst, cor })
}

/// `ubifs_recover_master_node`, read-only: pick the master node that
/// survived, and treat the filesystem as needing recovery.
fn recover_master_node(c: &Ubifs) -> Result<Vec<u8>, FsError> {
    let sz = align(UBIFS_MST_NODE_SZ as u32, c.media.min_io_size);
    let leb = c.media.leb_size;
    let l1 = get_master_node(c, UBIFS_MST_LNUM)?;
    let l2 = get_master_node(c, UBIFS_MST_LNUM + 1)?;
    let at = |l: &MstLeb, o: u32| l.buf[o as usize..o as usize + UBIFS_MST_NODE_SZ].to_vec();
    let chosen = match (l1.mst, l2.mst) {
        (Some(o1), m2) => {
            let flags = le32(&l1.buf, o1 as usize + mst::FLAGS);
            if flags & UBIFS_MST_RCVRY != 0 && o1 == 0 && !l1.cor {
                at(&l1, o1)
            } else if let Some(o2) = m2 {
                if o1 == o2 {
                    if !same_master(&at(&l1, o1), &at(&l2, o2)) {
                        return inval();
                    }
                    at(&l1, o1)
                } else if o2 + sz == o1 || (o1 == 0 && leb - o2 - sz < sz) {
                    if l1.cor {
                        return inval();
                    }
                    at(&l1, o1)
                } else {
                    return inval();
                }
            } else {
                if o1 != 0 || l1.cor {
                    return inval();
                }
                at(&l1, o1)
            }
        }
        (None, Some(o2)) => {
            if o2 + sz + sz <= leb {
                return inval();
            }
            at(&l2, o2)
        }
        (None, None) => return inval(),
    };
    let mut node = chosen;
    // Force recovery: the master node may say clean though the unmount
    // was not.
    let flags = le32(&node, mst::FLAGS) | UBIFS_MST_DIRTY;
    node[mst::FLAGS..mst::FLAGS + 4].copy_from_slice(&flags.to_le_bytes());
    Ok(node)
}

/// `ubifs_read_master` and `validate_master`.
fn read_master(c: &mut Ubifs, g: &LptGeom) -> Result<(), FsError> {
    let m = match scan_for_master(c) {
        Ok(m) => m,
        Err(ScanError::Unclean) => recover_master_node(c)?,
        Err(ScanError::Fs(e)) => return Err(e),
    };
    let flags = le32(&m, mst::FLAGS) & !UBIFS_MST_RCVRY;
    c.max_sqnum = le64(&m, 8);
    c.highest_inum = le64(&m, mst::HIGHEST_INUM);
    c.cmt_no = le64(&m, mst::CMT_NO);
    c.root_lnum = le32(&m, mst::ROOT_LNUM);
    c.root_offs = le32(&m, mst::ROOT_OFFS);
    c.root_len = le32(&m, mst::ROOT_LEN);
    c.log_lnum = le32(&m, mst::LOG_LNUM);
    c.gc_lnum = le32(&m, mst::GC_LNUM);
    let ihead_lnum = le32(&m, mst::IHEAD_LNUM);
    let ihead_offs = le32(&m, mst::IHEAD_OFFS);
    c.old_idx_sz = le64(&m, mst::INDEX_SIZE);
    let lpt_lnum = le32(&m, mst::LPT_LNUM);
    let lpt_offs = le32(&m, mst::LPT_OFFS);
    let nhead_lnum = le32(&m, mst::NHEAD_LNUM);
    let nhead_offs = le32(&m, mst::NHEAD_OFFS);
    let ltab_lnum = le32(&m, mst::LTAB_LNUM);
    let ltab_offs = le32(&m, mst::LTAB_OFFS);
    let lsave_lnum = le32(&m, mst::LSAVE_LNUM);
    let lsave_offs = le32(&m, mst::LSAVE_OFFS);
    let lscan_lnum = le32(&m, mst::LSCAN_LNUM);
    c.lst = LpStats {
        empty_lebs: le32(&m, mst::EMPTY_LEBS),
        idx_lebs: le32(&m, mst::IDX_LEBS),
        total_free: le64(&m, mst::TOTAL_FREE),
        total_dirty: le64(&m, mst::TOTAL_DIRTY),
        total_used: le64(&m, mst::TOTAL_USED),
        total_dead: le64(&m, mst::TOTAL_DEAD),
        total_dark: le64(&m, mst::TOTAL_DARK),
    };
    c.no_orphs = flags & UBIFS_MST_NO_ORPHS != 0;
    c.need_recovery = flags & UBIFS_MST_DIRTY != 0;
    let leb_cnt = c.media.leb_cnt;
    let old_leb_cnt = le32(&m, mst::LEB_CNT);
    if old_leb_cnt != leb_cnt {
        // The filesystem was resized.
        if leb_cnt < old_leb_cnt || leb_cnt < UBIFS_MIN_LEB_CNT {
            return inval();
        }
        let growth = leb_cnt - old_leb_cnt;
        c.lst.empty_lebs = c.lst.empty_lebs.wrapping_add(growth);
        c.lst.total_free = c
            .lst
            .total_free
            .wrapping_add(u64::from(growth) * u64::from(c.media.leb_size));
        c.lst.total_dark = c
            .lst
            .total_dark
            .wrapping_add(u64::from(growth) * u64::from(c.dark_wm));
    }

    // `validate_master`.
    let leb = c.media.leb_size;
    let min_io = c.media.min_io_size;
    let main_first = c.main_first;
    let lpt_first = UBIFS_LOG_LNUM + c.log_lebs;
    let lpt_last = lpt_first + c.lpt_lebs - 1;
    let main_sz = u64::from(c.main_lebs) * u64::from(leb);
    let in_main = |l: u32| l >= main_first && l < leb_cnt;
    let in_lpt = |l: u32| l >= lpt_first && l <= lpt_last;
    let lst = c.lst;
    let idx_range = c.media.ranges[UBIFS_IDX_NODE as usize];
    let bad = c.max_sqnum >= SQNUM_WATERMARK
        || c.cmt_no >= c.max_sqnum
        || c.highest_inum >= INUM_WATERMARK
        || c.log_lnum < UBIFS_LOG_LNUM
        || c.log_lnum >= UBIFS_LOG_LNUM + c.log_lebs
        || !in_main(c.root_lnum)
        || c.root_offs >= leb
        || c.root_offs & 7 != 0
        || c.root_len < idx_range.min_len
        || c.root_len > idx_range.max_len
        || !in_main(c.gc_lnum)
        || !in_main(ihead_lnum)
        || ihead_offs % min_io != 0
        || ihead_offs > leb
        || ihead_offs & 7 != 0
        || c.old_idx_sz & 7 != 0
        || c.old_idx_sz >= main_sz
        || !in_lpt(lpt_lnum)
        || u64::from(lpt_offs) + u64::from(g.nnode_sz) > u64::from(leb)
        || !in_lpt(nhead_lnum)
        || nhead_offs % min_io != 0
        || nhead_offs > leb
        || !in_lpt(ltab_lnum)
        || u64::from(ltab_offs) + u64::from(g.ltab_sz) > u64::from(leb)
        || (c.big_lpt
            && (!in_lpt(lsave_lnum)
                || u64::from(lsave_offs) + u64::from(g.lsave_sz) > u64::from(leb)))
        || !in_main(lscan_lnum)
        || lst.empty_lebs > c.main_lebs.saturating_sub(2)
        || lst.idx_lebs > c.main_lebs.saturating_sub(1)
        || lst.total_free > main_sz
        || lst.total_free & 7 != 0
        || lst.total_dirty & 7 != 0
        || lst.total_used & 7 != 0
        || (lst.total_free as i64) < 0
        || (lst.total_dirty as i64) < 0
        || (lst.total_used as i64) < 0
        || u128::from(lst.total_free) + u128::from(lst.total_dirty) + u128::from(lst.total_used)
            > u128::from(main_sz)
        || u128::from(lst.total_dead)
            + u128::from(lst.total_dark)
            + u128::from(lst.total_used)
            + u128::from(c.old_idx_sz)
            > u128::from(main_sz)
        || u128::from(lst.total_dead) > u128::from(lst.total_free) + u128::from(lst.total_dirty)
        || lst.total_dead & 7 != 0
        || u128::from(lst.total_dark) > u128::from(lst.total_free) + u128::from(lst.total_dirty)
        || lst.total_dark & 7 != 0;
    if bad {
        return inval();
    }
    Ok(())
}

/// `ubifs_next_log_lnum`.
fn next_log_lnum(c: &Ubifs, lnum: u32) -> u32 {
    let n = lnum + 1;
    if n > UBIFS_LOG_LNUM + c.log_lebs - 1 {
        UBIFS_LOG_LNUM
    } else {
        n
    }
}

/// `ubifs_replay_journal`.
///
/// LINUX-GAP: the index head is not checked against the LEB properties
/// (`take_ihead`), which are not read.
fn replay_journal(c: &mut Ubifs, r: &mut Replay) -> Result<(), FsError> {
    let ltail = c.log_lnum;
    let mut lnum = ltail;
    let mut first = true;
    loop {
        let end = replay_log_leb(c, r, ltail, lnum)?;
        if end {
            if first {
                // "no UBIFS nodes found at the log head".
                return inval();
            }
            break;
        }
        first = false;
        lnum = next_log_lnum(c, lnum);
        if lnum == ltail {
            break;
        }
    }
    for i in 0..r.buds.len() {
        replay_bud(c, r, i)?;
    }
    apply_replay_list(c, r)
}

/// `get_cs_sqnum`: the sequence number of the commit-start node at
/// `lnum:offs`, which must be this commit's.
fn get_cs_sqnum(c: &Ubifs, lnum: u32, offs: u32) -> Result<u64, FsError> {
    if c.media.leb_size - offs < UBIFS_CS_NODE_SZ as u32 {
        return inval();
    }
    let mut buf = vec![0u8; UBIFS_CS_NODE_SZ];
    c.media.leb_read(lnum, offs, &mut buf)?;
    if c.media.scan_a_node(&buf, offs) != Scanned::Node
        || buf[20] != UBIFS_CS_NODE
        || le64(&buf, 24) != c.cmt_no
    {
        return inval();
    }
    Ok(le64(&buf, 8))
}

/// `ubifs_recover_log_leb`: only the last log LEB may be torn, so the
/// next one must be empty or older than this commit.
fn recover_log_leb(c: &Ubifs, r: &Replay, ltail: u32, lnum: u32) -> Result<ScanLeb, ScanError> {
    let next = next_log_lnum(c, lnum);
    if next != ltail {
        let s = c.media.scan(next, 0)?;
        if let Some(n) = s.nodes.first() {
            let cs = if r.cs_sqnum == 0 {
                get_cs_sqnum(c, lnum, 0)?
            } else {
                r.cs_sqnum
            };
            if n.sqnum > cs {
                return Err(ScanError::Unclean);
            }
        }
    }
    c.media.recover_leb(lnum, 0, None)
}

fn scan_err(e: ScanError) -> FsError {
    match e {
        ScanError::Unclean => FsError::Corrupted,
        ScanError::Fs(e) => e,
    }
}

/// `replay_log_leb`: the bud references in one log LEB. Returns
/// whether the log ended here.
fn replay_log_leb(c: &mut Ubifs, r: &mut Replay, ltail: u32, lnum: u32) -> Result<bool, FsError> {
    let sleb = match c.media.scan(lnum, 0) {
        Ok(s) => s,
        Err(ScanError::Unclean) if c.need_recovery => {
            recover_log_leb(c, r, ltail, lnum).map_err(scan_err)?
        }
        Err(e) => return Err(scan_err(e)),
    };
    let Some(&head) = sleb.nodes.first() else {
        return Ok(true);
    };
    if r.cs_sqnum == 0 {
        // The log's first node starts this commit.
        if head.node_type != UBIFS_CS_NODE || le64(sleb.node(&head), 24) != c.cmt_no {
            return inval();
        }
        r.cs_sqnum = head.sqnum;
    }
    if head.sqnum < r.cs_sqnum {
        // Older log data: the end of the log.
        return Ok(true);
    }
    if head.offs != 0 {
        return inval();
    }
    for n in &sleb.nodes {
        if n.sqnum >= SQNUM_WATERMARK || n.sqnum < r.cs_sqnum {
            return inval();
        }
        c.max_sqnum = c.max_sqnum.max(n.sqnum);
        match n.node_type {
            UBIFS_REF_NODE => {
                let b = sleb.node(n);
                let bud = Bud {
                    lnum: le32(b, refn::LNUM),
                    start: le32(b, refn::OFFS),
                    jhead: le32(b, refn::JHEAD),
                };
                // `validate_ref`.
                if bud.jhead >= c.jhead_cnt
                    || bud.lnum >= c.media.leb_cnt
                    || bud.lnum < c.main_first
                    || bud.start > c.media.leb_size
                    || bud.start % c.media.min_io_size != 0
                {
                    return inval();
                }
                if let Some(old) = r.buds.iter().find(|o| o.lnum == bud.lnum) {
                    if old.jhead == bud.jhead && old.start <= bud.start {
                        continue;
                    }
                    return inval();
                }
                r.buds.push(bud);
            }
            UBIFS_CS_NODE if n.offs == 0 => {}
            _ => return inval(),
        }
    }
    Ok(sleb.endpt == 0)
}

/// `is_last_bud`: the last bud of its journal head, which a power cut
/// may have torn.
fn is_last_bud(c: &Ubifs, r: &Replay, i: usize) -> bool {
    let jhead = r.buds[i].jhead;
    let mut later = r.buds[i + 1..].iter().filter(|b| b.jhead == jhead);
    let Some(next) = later.next() else {
        return true;
    };
    if later.next().is_some() {
        return false;
    }
    // Older UBIFS could leave an empty last bud after a torn one.
    let mut word = [0u8; 4];
    if next.start as usize + 4 > c.media.leb_size as usize
        || c.media.leb_read(next.lnum, next.start, &mut word).is_err()
    {
        return false;
    }
    u32::from_le_bytes(word) == 0xFFFF_FFFF
}

/// `replay_bud`: the nodes of one bud, onto the replay list.
fn replay_bud(c: &mut Ubifs, r: &mut Replay, i: usize) -> Result<(), FsError> {
    let b = r.buds[i];
    let sleb = if c.need_recovery && is_last_bud(c, r, i) {
        c.media.recover_leb(b.lnum, b.start, Some(b.jhead))
    } else {
        c.media.scan(b.lnum, b.start)
    }
    .map_err(scan_err)?;
    for n in &sleb.nodes {
        if n.sqnum >= SQNUM_WATERMARK {
            return inval();
        }
        c.max_sqnum = c.max_sqnum.max(n.sqnum);
        let node = sleb.node(n);
        let leaf = Leaf {
            lnum: b.lnum,
            offs: n.offs,
            len: n.len,
        };
        let mut e = Entry {
            sqnum: n.sqnum,
            key: Key::read(&node[24..32]),
            leaf,
            deletion: false,
            name: Vec::new(),
            old_size: 0,
            new_size: 0,
        };
        match n.node_type {
            UBIFS_INO_NODE => {
                e.deletion = le32(node, ino::NLINK) == 0;
                e.new_size = le64(node, ino::SIZE);
            }
            UBIFS_DATA_NODE => {
                e.new_size = u64::from(le32(node, data::SIZE))
                    + u64::from(e.key.low()) * u64::from(UBIFS_BLOCK_SIZE);
            }
            UBIFS_DENT_NODE | UBIFS_XENT_NODE => {
                // `ubifs_validate_entry`.
                let name = Ubifs::entry_name(node)?;
                let kt = e.key.key_type();
                let inum = le64(node, dent::INUM);
                if (kt == UBIFS_XENT_KEY && name.contains(&0))
                    || inum > MAX_INUM
                    || (kt != UBIFS_DENT_KEY && kt != UBIFS_XENT_KEY)
                {
                    return inval();
                }
                e.name = name.to_vec();
                e.deletion = inum == 0;
            }
            UBIFS_TRUN_NODE => {
                let old = le64(node, trun::OLD_SIZE);
                let new = le64(node, trun::NEW_SIZE);
                if old > c.max_inode_sz || new > c.max_inode_sz || old <= new {
                    return inval();
                }
                e.key = Key::trun(le32(node, trun::INUM));
                e.deletion = true;
                e.old_size = old;
                e.new_size = new;
            }
            _ => return inval(),
        }
        // `insert_node`: keep `highest_inum` up to date.
        c.highest_inum = c.highest_inum.max(u64::from(e.key.inum));
        r.entries.push(e);
    }
    Ok(())
}

/// `apply_replay_list`: the entries, oldest first, onto the index.
fn apply_replay_list(c: &mut Ubifs, r: &mut Replay) -> Result<(), FsError> {
    r.entries.sort_by_key(|e| e.sqnum);
    // `inode_still_linked`: the newest inode entry of each inode.
    let mut linked: BTreeMap<u32, bool> = BTreeMap::new();
    for e in &r.entries {
        if e.key.key_type() == UBIFS_INO_KEY {
            linked.insert(e.key.inum, !e.deletion);
        }
    }
    let entries = core::mem::take(&mut r.entries);
    for e in &entries {
        if e.key.is_hash() {
            if e.deletion {
                c.tnc_remove_nm(e.key, &e.name)?;
            } else {
                c.tnc_add_nm(e.key, e.leaf, &e.name)?;
            }
            continue;
        }
        if e.deletion {
            match e.key.key_type() {
                UBIFS_INO_KEY => {
                    if !linked.get(&e.key.inum).copied().unwrap_or(false) {
                        c.tnc_remove_ino(e.key.inum)?;
                    }
                }
                UBIFS_TRUN_KEY => {
                    // `trun_remove_range`.
                    let bs = u64::from(UBIFS_BLOCK_SIZE);
                    let min_blk = e.new_size.div_ceil(bs);
                    let max_blk = if e.old_size % bs == 0 {
                        (e.old_size / bs).wrapping_sub(1)
                    } else {
                        e.old_size / bs
                    };
                    let mask = u64::from(UBIFS_S_KEY_BLOCK_MASK);
                    c.tnc.remove_range(
                        Key::data(e.key.inum, (min_blk & mask) as u32),
                        Key::data(e.key.inum, (max_blk & mask) as u32),
                    );
                }
                _ => c.tnc.remove(&e.key),
            }
        } else {
            c.tnc.add(e.key, e.leaf);
        }
        if c.need_recovery {
            recover_size_accum(&mut r.sizes, e);
        }
    }
    Ok(())
}

/// `ubifs_recover_size_accum`.
fn recover_size_accum(sizes: &mut BTreeMap<u32, SizeEntry>, e: &Entry) {
    let inum = e.key.inum;
    match e.key.key_type() {
        UBIFS_INO_KEY => {
            if e.deletion {
                sizes.remove(&inum);
            } else {
                let s = sizes.entry(inum).or_default();
                s.i_size = e.new_size;
                s.exists = true;
            }
        }
        UBIFS_DATA_KEY => {
            let s = sizes.entry(inum).or_default();
            s.d_size = s.d_size.max(e.new_size);
        }
        UBIFS_TRUN_KEY => {
            if let Some(s) = sizes.get_mut(&inum) {
                s.d_size = e.new_size;
            }
        }
        _ => {}
    }
}

/// `ubifs_recover_size` on a read-only mount: data with no inode is
/// dropped, and an inode with data past its size is shown at the size
/// of its data.
fn recover_size(c: &mut Ubifs, sizes: &BTreeMap<u32, SizeEntry>) -> Result<(), FsError> {
    for (&inum, s) in sizes {
        let mut s = *s;
        if !s.exists {
            let key = Key::ino(inum);
            match c.tnc.lookup(&key) {
                None => {
                    c.tnc_remove_ino(inum)?;
                    continue;
                }
                Some(leaf) => {
                    let node = c.read_leaf(&key, leaf)?;
                    s.exists = true;
                    s.i_size = le64(&node, ino::SIZE);
                }
            }
        }
        if s.i_size < s.d_size {
            c.size_fix.insert(inum, s.d_size);
        }
    }
    Ok(())
}

/// `kill_orphans`: after an unclean unmount, delete the inodes the
/// orphan area lists that have no links left.
fn kill_orphans(c: &mut Ubifs) -> Result<(), FsError> {
    if c.no_orphs {
        return Ok(());
    }
    let orph_first = UBIFS_LOG_LNUM + c.log_lebs + c.lpt_lebs;
    let orph_last = orph_first + c.orph_lebs - 1;
    let mut last_cmt_no = 0u64;
    let mut last_flagged = false;
    for lnum in orph_first..=orph_last {
        let sleb = match c.media.scan(lnum, 0) {
            Ok(s) => s,
            Err(ScanError::Unclean) => c.media.recover_leb(lnum, 0, None).map_err(scan_err)?,
            Err(e) => return Err(scan_err(e)),
        };
        // `do_kill_orphans`.
        let mut first = true;
        for n in &sleb.nodes {
            if n.node_type != UBIFS_ORPH_NODE {
                return inval();
            }
            let node = sleb.node(n);
            let raw = le64(node, 24);
            let cmt_no = raw & (i64::MAX as u64);
            if cmt_no > c.cmt_no {
                c.cmt_no = cmt_no;
            }
            if cmt_no < last_cmt_no && last_flagged {
                if !first {
                    return inval();
                }
                // Out of date: the orphans end here.
                return Ok(());
            }
            first = false;
            let cnt = (n.len as usize - UBIFS_ORPH_NODE_SZ) / 8;
            for i in 0..cnt {
                let inum = le64(node, UBIFS_ORPH_NODE_SZ + i * 8);
                if inum > MAX_INUM {
                    continue;
                }
                let key = Key::ino(inum as u32);
                if let Some(leaf) = c.tnc.lookup(&key) {
                    let ino_node = c.read_leaf(&key, leaf)?;
                    if le32(&ino_node, ino::NLINK) == 0 {
                        c.tnc_remove_ino(inum as u32)?;
                    }
                }
            }
            last_cmt_no = cmt_no;
            last_flagged = raw & (1 << 63) != 0;
        }
    }
    Ok(())
}
