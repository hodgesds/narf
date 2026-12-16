// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loadable ext4 (read-only) consumer of the phase-2a fs C-ABI.
//!
//! Slice 2 of the ext4-ro module conversion (#2952, scoping in
//! #3980, slice 1 #3996): registers `ext4` through
//! `narf_fs_register2` as `REQUIRES_DEV | READ_ONLY` and serves
//! real paths — `lookup`/`readdir`/`read` over the extent tree
//! (and legacy indirect blocks for pre-extent inodes), fast and
//! slow symlinks, HTREE directories by linear scan (the dx
//! interior blocks present as one deleted record and are
//! skipped, as a linear walk in Linux does). Writes refuse by
//! construction: the type is read-only, the kernel adapter
//! answers `-EROFS`, remount refuses `-EROFS`, and this module
//! never opens its block device writable. Loading against a
//! kernel whose built-in ext family already owns the `ext4`
//! name fails `-EBUSY` honestly (module types never replace
//! built-ins), so this `.ko` only binds in a `module-only`
//! build; root ext4 stays built-in.
//!
//! Stated limits of this slice, each refused rather than
//! misread: block sizes above 4 KiB, BIGALLOC volumes, and
//! volumes without FILETYPE directory records refuse the mount
//! `-EINVAL` ([`crate::codec::Ext4Superblock::check_ro_geometry`]);
//! device/fifo/socket nodes have no phase-2a kind and are
//! skipped in listings / refused on lookup; stat is
//! lookup-time cached by the kernel adapter (no getattr yet);
//! no mmap/xattr/ioctl forwarding. Unclean volumes mount
//! read-only without journal replay, logged.
//!
//! Nothing allocates at load or per operation: instances are
//! fixed slots with generation-stamped handles (a stale
//! instance handle is refused, never aliased to a successor
//! mount), node handles are inode numbers (stable on a
//! read-only mount; `release` validates and is otherwise a
//! no-op), and every read walks on-disk structures through
//! fixed stack buffers over `narf_fs_blk_read`.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::codec::{
    check_dir_entry, extent_lookup, CodecError, DirEntry, Ext4Superblock, ExtentHeader,
    ExtentLookup, GroupDesc, Inode, NodeKind, I_FLAG_INLINE_DATA, MAX_EXTENT_DEPTH, ROOT_INO,
};

const NAME: &[u8] = b"ext4";
const FLAG_REQUIRES_DEV: u32 = 1 << 0;
const FLAG_READ_ONLY: u32 = 1 << 1;

const ENOENT: i32 = -2;
const EIO: i32 = -5;
const ENODEV: i32 = -19;
const ENOTDIR: i32 = -20;
const EISDIR: i32 = -21;
const EINVAL: i32 = -22;
const ENOSPC: i32 = -28;
const EROFS: i32 = -30;

const MAX_INSTANCES: usize = 4;
/// Largest filesystem block the fixed buffers hold; larger
/// volumes refuse the mount (see module docs).
const MAX_BLOCK_SIZE: u64 = 4096;
/// Bound on one directory scan, so a corrupt `i_size` cannot
/// walk the device forever (256 MiB of directory at 4 KiB).
const MAX_DIR_BLOCKS: u64 = 65_536;

unsafe extern "C" {
    fn narf_printk(ptr: *const u8, len: usize) -> i32;
    #[allow(clippy::too_many_arguments)]
    fn narf_fs_register2(
        name: *const u8,
        name_len: usize,
        flags: u32,
        mount: usize,
        unmount: usize,
        statfs: usize,
        syncfs: usize,
        remount: usize,
        lookup: usize,
        readdir: usize,
        read: usize,
        release: usize,
    ) -> i32;
    fn narf_fs_unregister(name: *const u8, name_len: usize) -> i32;
    fn narf_fs_blk_open(name: *const u8, name_len: usize, flags: u32, out_dev: *mut u64) -> i32;
    fn narf_fs_blk_read(dev: u64, lba: u64, count: u32, dst: *mut u8, len: usize) -> i32;
    fn narf_fs_blk_close(dev: u64) -> i32;
}

struct Instance {
    generation: AtomicU64,
    live: AtomicBool,
    blk: AtomicU64,
    /// Device LBA size found at mount (512 or 4096); there is no
    /// geometry export on main yet (#3977 carries one), so mount
    /// probes it and every later read reuses the verdict.
    lba_size: AtomicU64,
    block_size: AtomicU64,
    blocks: AtomicU64,
    free_blocks: AtomicU64,
    inodes: AtomicU64,
    free_inodes: AtomicU64,
    inodes_per_group: AtomicU64,
    blocks_per_group: AtomicU64,
    inode_size: AtomicU64,
    desc_size: AtomicU64,
    first_data_block: AtomicU64,
}

impl Instance {
    const fn new() -> Self {
        Self {
            generation: AtomicU64::new(0),
            live: AtomicBool::new(false),
            blk: AtomicU64::new(0),
            lba_size: AtomicU64::new(0),
            block_size: AtomicU64::new(0),
            blocks: AtomicU64::new(0),
            free_blocks: AtomicU64::new(0),
            inodes: AtomicU64::new(0),
            free_inodes: AtomicU64::new(0),
            inodes_per_group: AtomicU64::new(0),
            blocks_per_group: AtomicU64::new(0),
            inode_size: AtomicU64::new(0),
            desc_size: AtomicU64::new(0),
            first_data_block: AtomicU64::new(0),
        }
    }
}

static INSTANCES: [Instance; MAX_INSTANCES] = [const { Instance::new() }; MAX_INSTANCES];
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);
static REGISTERED: AtomicU32 = AtomicU32::new(0);

fn log(msg: &[u8]) {
    // SAFETY: `msg` is a live, readable byte slice for the call.
    unsafe {
        narf_printk(msg.as_ptr(), msg.len());
    }
}

/// Handle = generation << 8 | (slot + 1). Zero is never valid.
fn resolve(handle: u64) -> Option<&'static Instance> {
    let slot = (handle & 0xff) as usize;
    if slot == 0 || slot > MAX_INSTANCES {
        return None;
    }
    let inst = &INSTANCES[slot - 1];
    if !inst.live.load(Ordering::Acquire) || inst.generation.load(Ordering::Acquire) != handle >> 8
    {
        return None;
    }
    Some(inst)
}

/// Volume geometry snapshot for one callback. Copied out of the
/// instance atomics once, so a walk sees one consistent mount
/// even if unmount retires the slot mid-callback (the kernel
/// pin keeps the module mapped; the block handle close then
/// makes further reads fail `-EINVAL`, never alias).
#[derive(Copy, Clone)]
struct Vol {
    blk: u64,
    lba_size: u64,
    block_size: u64,
    blocks_count: u64,
    inodes_count: u32,
    inodes_per_group: u32,
    blocks_per_group: u32,
    inode_size: usize,
    desc_size: usize,
    first_data_block: u64,
}

impl Vol {
    fn snapshot(inst: &Instance) -> Self {
        Self {
            blk: inst.blk.load(Ordering::Acquire),
            lba_size: inst.lba_size.load(Ordering::Relaxed),
            block_size: inst.block_size.load(Ordering::Relaxed),
            blocks_count: inst.blocks.load(Ordering::Relaxed),
            inodes_count: inst.inodes.load(Ordering::Relaxed) as u32,
            inodes_per_group: inst.inodes_per_group.load(Ordering::Relaxed) as u32,
            blocks_per_group: inst.blocks_per_group.load(Ordering::Relaxed) as u32,
            inode_size: inst.inode_size.load(Ordering::Relaxed) as usize,
            desc_size: inst.desc_size.load(Ordering::Relaxed) as usize,
            first_data_block: inst.first_data_block.load(Ordering::Relaxed),
        }
    }

    fn bs(&self) -> usize {
        self.block_size as usize
    }
}

/// Read one filesystem block into `buf[..block_size]`.
fn read_block(vol: &Vol, phys: u64, buf: &mut [u8; 4096]) -> Result<(), i32> {
    if phys >= vol.blocks_count || vol.lba_size == 0 {
        return Err(EIO);
    }
    let bs = vol.block_size;
    if bs >= vol.lba_size {
        let count = (bs / vol.lba_size) as u32;
        let lba = phys * bs / vol.lba_size;
        // SAFETY: `buf` writable for `bs <= 4096` bytes.
        let rc = unsafe { narf_fs_blk_read(vol.blk, lba, count, buf.as_mut_ptr(), bs as usize) };
        if rc == 0 {
            Ok(())
        } else {
            Err(rc)
        }
    } else {
        // 1/2 KiB filesystem blocks on a 4 KiB-LBA device: read
        // the covering LBA and slice the block out of it.
        let mut sector = [0u8; 4096];
        let byte = phys * bs;
        // SAFETY: `sector` writable for 4096 bytes.
        let rc = unsafe {
            narf_fs_blk_read(
                vol.blk,
                byte / vol.lba_size,
                1,
                sector.as_mut_ptr(),
                vol.lba_size as usize,
            )
        };
        if rc != 0 {
            return Err(rc);
        }
        let off = (byte % vol.lba_size) as usize;
        buf[..bs as usize].copy_from_slice(&sector[off..off + bs as usize]);
        Ok(())
    }
}

/// Read and decode inode `ino` through the group descriptor
/// table. Any structural problem is `-EIO`: the caller asked
/// for an inode the volume claims to have.
fn read_inode(vol: &Vol, ino: u32) -> Result<Inode, i32> {
    if ino == 0 || ino > vol.inodes_count || vol.inodes_per_group == 0 {
        return Err(EIO);
    }
    let group = u64::from((ino - 1) / vol.inodes_per_group);
    let groups = vol
        .blocks_count
        .saturating_sub(vol.first_data_block)
        .div_ceil(u64::from(vol.blocks_per_group.max(1)));
    if group >= groups {
        return Err(EIO);
    }
    let index = u64::from((ino - 1) % vol.inodes_per_group);
    let bs = vol.block_size;
    // Group descriptor: GDT starts at first_data_block + 1.
    let desc_byte = (vol.first_data_block + 1) * bs + group * vol.desc_size as u64;
    let mut buf = [0u8; 4096];
    read_block(vol, desc_byte / bs, &mut buf)?;
    let within = (desc_byte % bs) as usize;
    let desc = GroupDesc::parse(&buf[within..vol.bs()], vol.desc_size).ok_or(EIO)?;
    // Inode slot inside the group's inode table.
    let inode_byte = desc
        .inode_table
        .checked_mul(bs)
        .and_then(|b| b.checked_add(index * vol.inode_size as u64))
        .ok_or(EIO)?;
    read_block(vol, inode_byte / bs, &mut buf)?;
    let within = (inode_byte % bs) as usize;
    if within + 128 > vol.bs() {
        return Err(EIO);
    }
    Inode::parse(&buf[within..within + 128]).ok_or(EIO)
}

/// What a logical block maps to.
enum Mapped {
    Physical(u64),
    /// Hole or uninitialized extent: file reads return zeros;
    /// a directory block in this state is corruption.
    Zero,
}

/// Resolve one logical block of `inode` (extent tree or legacy
/// indirect pointers). Corrupt structures are `-EIO`, never a
/// guessed mapping.
fn map_block(vol: &Vol, inode: &Inode, logical: u64) -> Result<Mapped, i32> {
    if inode.flags & I_FLAG_INLINE_DATA != 0 {
        return Err(EIO);
    }
    if logical > u64::from(u32::MAX) {
        // ext4 logical block numbers are 32-bit; beyond them
        // there is only sparse space.
        return Ok(Mapped::Zero);
    }
    let logical = logical as u32;
    if inode.uses_extents() {
        let mut buf = [0u8; 4096];
        let mut node: &[u8] = &inode.i_block;
        let mut expected_depth: Option<u16> = None;
        for _ in 0..=MAX_EXTENT_DEPTH {
            let hdr = ExtentHeader::parse(node).ok_or(EIO)?;
            if expected_depth.is_some_and(|d| hdr.depth != d) {
                return Err(EIO);
            }
            match extent_lookup(node, logical, vol.blocks_count) {
                ExtentLookup::Mapped {
                    physical,
                    uninitialized,
                } => {
                    return Ok(if uninitialized {
                        Mapped::Zero
                    } else {
                        Mapped::Physical(physical)
                    });
                }
                ExtentLookup::Hole => return Ok(Mapped::Zero),
                ExtentLookup::Corrupt => return Err(EIO),
                ExtentLookup::Deeper { child_block } => {
                    if hdr.depth == 0 {
                        return Err(EIO);
                    }
                    expected_depth = Some(hdr.depth - 1);
                    read_block(vol, child_block, &mut buf)?;
                    node = &buf[..vol.bs()];
                }
            }
        }
        Err(EIO)
    } else {
        map_indirect(vol, inode, logical)
    }
}

/// Legacy indirect mapping: 12 direct, then single/double/
/// triple pointer blocks. A zero pointer is a hole.
fn map_indirect(vol: &Vol, inode: &Inode, logical: u32) -> Result<Mapped, i32> {
    let ppb = (vol.block_size / 4) as u32; // pointers per block
    let mut logical = logical;
    if logical < 12 {
        return Ok(ptr_mapped(inode.block_ptr(logical as usize)));
    }
    logical -= 12;
    // (root pointer index, span, pointer-block levels) per tier.
    for (root_idx, span, levels) in [
        (12usize, ppb, 1u32),
        (13, ppb * ppb, 2),
        (14, ppb * ppb * ppb, 3),
    ] {
        if logical >= span {
            logical -= span;
            continue;
        }
        let mut phys = u64::from(inode.block_ptr(root_idx));
        if phys == 0 {
            return Ok(Mapped::Zero);
        }
        // Descend one pointer block per level; the last level's
        // entry is the data block itself.
        let mut divisor = span / ppb;
        for level in 0..levels {
            let idx = if divisor == 0 {
                logical
            } else {
                logical / divisor
            };
            let mut buf = [0u8; 4096];
            read_block(vol, phys, &mut buf)?;
            let off = idx as usize * 4;
            if off + 4 > vol.bs() {
                return Err(EIO);
            }
            let entry = u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
            if level + 1 == levels {
                return Ok(ptr_mapped(entry));
            }
            if entry == 0 {
                return Ok(Mapped::Zero);
            }
            phys = u64::from(entry);
            logical %= divisor;
            divisor /= ppb;
        }
        unreachable!()
    }
    Ok(Mapped::Zero)
}

fn ptr_mapped(ptr: u32) -> Mapped {
    if ptr == 0 {
        Mapped::Zero
    } else {
        Mapped::Physical(u64::from(ptr))
    }
}

/// Walk a directory's live entries in on-disk order, calling
/// `f` until it returns `false`. Corrupt records, hole blocks
/// and oversized directories are `-EIO`, not a truncated
/// listing presented as complete.
fn scan_dir<F: FnMut(&DirEntry<'_>) -> bool>(
    vol: &Vol,
    inode: &Inode,
    mut f: F,
) -> Result<(), i32> {
    let bs = vol.block_size;
    let blocks = inode.size.div_ceil(bs);
    if blocks > MAX_DIR_BLOCKS {
        return Err(EIO);
    }
    let mut buf = [0u8; 4096];
    for logical in 0..blocks {
        let phys = match map_block(vol, inode, logical)? {
            Mapped::Physical(p) => p,
            Mapped::Zero => return Err(EIO),
        };
        read_block(vol, phys, &mut buf)?;
        let valid = core::cmp::min(bs, inode.size - logical * bs) as usize;
        let mut off = 0usize;
        while off < valid {
            let entry = check_dir_entry(&buf[..valid], off, vol.inodes_count).ok_or(EIO)?;
            let advance = usize::from(entry.rec_len);
            if entry.inode != 0 && !f(&entry) {
                return Ok(());
            }
            off += advance;
        }
    }
    Ok(())
}

/// Read file/symlink bytes at `offset` into `out`, clamped to
/// `i_size`. Holes and uninitialized extents read as zeros.
fn read_data(vol: &Vol, inode: &Inode, offset: u64, out: &mut [u8]) -> Result<usize, i32> {
    if offset >= inode.size {
        return Ok(0);
    }
    let want = core::cmp::min(out.len() as u64, inode.size - offset) as usize;
    let bs = vol.block_size;
    let mut buf = [0u8; 4096];
    let mut done = 0usize;
    while done < want {
        let pos = offset + done as u64;
        let within = (pos % bs) as usize;
        let n = core::cmp::min(vol.bs() - within, want - done);
        match map_block(vol, inode, pos / bs)? {
            Mapped::Zero => out[done..done + n].fill(0),
            Mapped::Physical(phys) => {
                read_block(vol, phys, &mut buf)?;
                out[done..done + n].copy_from_slice(&buf[within..within + n]);
            }
        }
        done += n;
    }
    Ok(done)
}

/// Read the superblock (byte offset 1024, 1024 bytes) and learn
/// the device LBA size in the same probe: `narf_fs_blk_read`
/// requires `len == count * lba_size`, so try the two real LBA
/// sizes. Only `-EINVAL` (geometry mismatch) falls through; a
/// device error is reported as-is. The geometry export #3977
/// carries is the cleaner path once it merges.
fn read_superblock(blk: u64, out: &mut [u8; 1024]) -> Result<u64, i32> {
    // 512-byte LBAs: superblock at LBA 2, two sectors.
    // SAFETY: `out` writable for 1024 bytes.
    let rc = unsafe { narf_fs_blk_read(blk, 2, 2, out.as_mut_ptr(), 1024) };
    if rc == 0 {
        return Ok(512);
    }
    if rc != EINVAL {
        return Err(rc);
    }
    // 4096-byte LBAs: superblock inside LBA 0 at offset 1024.
    let mut sector = [0u8; 4096];
    // SAFETY: `sector` writable for 4096 bytes.
    let rc = unsafe { narf_fs_blk_read(blk, 0, 1, sector.as_mut_ptr(), 4096) };
    if rc != 0 {
        return Err(rc);
    }
    out.copy_from_slice(&sector[1024..2048]);
    Ok(4096)
}

#[allow(clippy::too_many_arguments)]
extern "C" fn mount_c(
    source: *const u8,
    source_len: usize,
    _options: *const u8,
    _options_len: usize,
    _uid: u32,
    _gid: u32,
    _umask: u16,
    _read_only: u8,
    out_instance: *mut u64,
) -> i32 {
    if source.is_null() || source_len == 0 || out_instance.is_null() {
        return EINVAL;
    }
    let Some((slot, inst)) = INSTANCES.iter().enumerate().find(|(_, i)| {
        i.live
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }) else {
        return ENOSPC;
    };
    let mut blk = 0u64;
    // SAFETY: `source` names `source_len` readable bytes for the
    // call; `blk` writable. Flags 0 = read-only open, always:
    // this type has no write path to open for.
    let rc = unsafe { narf_fs_blk_open(source, source_len, 0, &mut blk) };
    if rc != 0 {
        inst.live.store(false, Ordering::Release);
        return rc;
    }
    let mut sb_bytes = [0u8; 1024];
    let parsed = read_superblock(blk, &mut sb_bytes).and_then(|lba_size| {
        Ext4Superblock::parse(&sb_bytes)
            .map_err(|e| match e {
                CodecError::BadMagic | CodecError::NotExt4 => ENODEV,
                CodecError::UnsupportedIncompat(_) | CodecError::BadGeometry => EINVAL,
            })
            .and_then(|sb| {
                sb.check_ro_geometry(MAX_BLOCK_SIZE)
                    .map(|()| (sb, lba_size))
                    .map_err(|()| EINVAL)
            })
    });
    let (sb, lba_size) = match parsed {
        Ok(pair) => pair,
        Err(rc) => {
            // SAFETY: our own handle, opened above.
            unsafe { narf_fs_blk_close(blk) };
            inst.live.store(false, Ordering::Release);
            return rc;
        }
    };
    if sb.state != 1 {
        log(b"ext4: read-only mount of unclean volume, no journal replay\n");
    }
    // Fields first, generation last: the handle is not published
    // until this returns, and a resolver must never see a
    // generation whose geometry is not yet stored.
    inst.blk.store(blk, Ordering::Release);
    inst.lba_size.store(lba_size, Ordering::Relaxed);
    inst.block_size.store(sb.block_size(), Ordering::Relaxed);
    inst.blocks.store(sb.blocks_count, Ordering::Relaxed);
    inst.free_blocks
        .store(u64::from(sb.free_blocks_count_lo), Ordering::Relaxed);
    inst.inodes
        .store(u64::from(sb.inodes_count), Ordering::Relaxed);
    inst.free_inodes
        .store(u64::from(sb.free_inodes_count), Ordering::Relaxed);
    inst.inodes_per_group
        .store(u64::from(sb.inodes_per_group), Ordering::Relaxed);
    inst.blocks_per_group
        .store(u64::from(sb.blocks_per_group), Ordering::Relaxed);
    inst.inode_size
        .store(u64::from(sb.inode_size), Ordering::Relaxed);
    inst.desc_size
        .store(sb.effective_desc_size() as u64, Ordering::Relaxed);
    inst.first_data_block
        .store(u64::from(sb.first_data_block), Ordering::Relaxed);
    let generation = NEXT_GENERATION.fetch_add(1, Ordering::Relaxed);
    inst.generation.store(generation, Ordering::Release);
    // SAFETY: `out_instance` writable per the mount contract.
    unsafe { out_instance.write((generation << 8) | (slot as u64 + 1)) };
    0
}

extern "C" fn unmount_c(instance: u64) -> i32 {
    let Some(inst) = resolve(instance) else {
        return EINVAL;
    };
    // Retire identity first: the handle is stale from here on,
    // even if close fails. Node handles are inode numbers under
    // this instance handle, so they die with it — a release
    // arriving after unmount resolves nothing and is ignored
    // by the kernel adapter, per the phase-2a contract.
    inst.live.store(false, Ordering::Release);
    inst.generation.store(
        NEXT_GENERATION.fetch_add(1, Ordering::Relaxed),
        Ordering::Release,
    );
    let blk = inst.blk.swap(0, Ordering::AcqRel);
    if blk != 0 {
        // SAFETY: our own handle from mount.
        unsafe { narf_fs_blk_close(blk) };
    }
    0
}

extern "C" fn statfs_c(instance: u64, out: *mut u64) -> i32 {
    if out.is_null() {
        return EINVAL;
    }
    let Some(inst) = resolve(instance) else {
        return EINVAL;
    };
    // Slot order is the phase-1 ABI's STAT_* order.
    let slots = [
        inst.block_size.load(Ordering::Relaxed),
        inst.blocks.load(Ordering::Relaxed),
        inst.free_blocks.load(Ordering::Relaxed),
        inst.free_blocks.load(Ordering::Relaxed),
        inst.inodes.load(Ordering::Relaxed),
        inst.free_inodes.load(Ordering::Relaxed),
        255, // NAME_LEN
        inst.block_size.load(Ordering::Relaxed),
    ];
    // SAFETY: `out` names eight writable u64 slots per contract.
    unsafe { core::ptr::copy_nonoverlapping(slots.as_ptr(), out, slots.len()) };
    0
}

extern "C" fn syncfs_c(instance: u64) -> i32 {
    // Read-only type: nothing to flush, ever. Still validate the
    // handle so a stale sync is not silently accepted.
    if resolve(instance).is_none() {
        return EINVAL;
    }
    0
}

extern "C" fn remount_c(instance: u64, _options: *const u8, _options_len: usize) -> i32 {
    if resolve(instance).is_none() {
        return EINVAL;
    }
    // This type is read-only by construction; a remount that
    // could ask for rw is refused rather than parsed-and-hoped.
    EROFS
}

#[allow(clippy::too_many_arguments)]
extern "C" fn lookup_c(
    instance: u64,
    parent: u64,
    name: *const u8,
    name_len: usize,
    out_node: *mut u64,
    out_kind: *mut u32,
    out_ino: *mut u64,
    out_size: *mut u64,
    out_perms: *mut u32,
    out_uid: *mut u32,
    out_gid: *mut u32,
) -> i32 {
    if out_node.is_null()
        || out_kind.is_null()
        || out_ino.is_null()
        || out_size.is_null()
        || out_perms.is_null()
        || out_uid.is_null()
        || out_gid.is_null()
        || (name_len > 0 && name.is_null())
    {
        return EINVAL;
    }
    let Some(inst) = resolve(instance) else {
        return EINVAL;
    };
    let vol = Vol::snapshot(inst);
    let ino = if parent == 0 && name_len == 0 {
        // Root resolution at mount time (phase-2a contract).
        ROOT_INO
    } else {
        if name_len == 0 || name_len > 255 {
            return EINVAL;
        }
        // SAFETY: `name` names `name_len` readable bytes for
        // the call, per the lookup contract.
        let name = unsafe { core::slice::from_raw_parts(name, name_len) };
        let parent_inode = match u32::try_from(parent)
            .map_err(|_| EINVAL)
            .and_then(|ino| read_inode(&vol, ino))
        {
            Ok(inode) => inode,
            Err(rc) => return rc,
        };
        if parent_inode.kind() != Some(NodeKind::Dir) {
            return ENOTDIR;
        }
        let mut found: Option<u32> = None;
        let scan = scan_dir(&vol, &parent_inode, |entry| {
            if entry.name == name {
                found = Some(entry.inode);
                false
            } else {
                true
            }
        });
        if let Err(rc) = scan {
            return rc;
        }
        match found {
            Some(ino) => ino,
            None => return ENOENT,
        }
    };
    let inode = match read_inode(&vol, ino) {
        Ok(inode) => inode,
        Err(rc) => return rc,
    };
    // A referenced inode with no links or no representable kind
    // (device/fifo/socket in this slice) is refused, never
    // reported as a regular file.
    let Some(kind) = inode
        .kind()
        .filter(|_| inode.links_count > 0)
        .filter(|k| *k != NodeKind::Dir || inode.size > 0)
    else {
        return EIO;
    };
    // SAFETY: every out pointer checked non-null above and
    // writable per the lookup contract. The node handle is the
    // inode number: stable for the life of this read-only
    // mount, re-derivable after release.
    unsafe {
        out_node.write(u64::from(ino));
        out_kind.write(kind.d_type());
        out_ino.write(u64::from(ino));
        out_size.write(inode.size);
        out_perms.write(inode.perms());
        out_uid.write(inode.uid);
        out_gid.write(inode.gid);
    }
    0
}

#[allow(clippy::too_many_arguments)]
extern "C" fn readdir_c(
    instance: u64,
    dir: u64,
    cursor: u64,
    name_buf: *mut u8,
    name_cap: usize,
    out_name_len: *mut usize,
    out_kind: *mut u32,
    out_ino: *mut u64,
    out_next: *mut u64,
) -> i32 {
    if name_buf.is_null()
        || out_name_len.is_null()
        || out_kind.is_null()
        || out_ino.is_null()
        || out_next.is_null()
    {
        return EINVAL;
    }
    let Some(inst) = resolve(instance) else {
        return EINVAL;
    };
    let vol = Vol::snapshot(inst);
    let inode = match u32::try_from(dir)
        .map_err(|_| EINVAL)
        .and_then(|ino| read_inode(&vol, ino))
    {
        Ok(inode) => inode,
        Err(rc) => return rc,
    };
    if inode.kind() != Some(NodeKind::Dir) {
        return ENOTDIR;
    }
    // Cookie = ordinal of the next live entry to emit (`.`/`..`
    // excluded; the VFS emits the dots). Exact for a read-only
    // listing, which cannot change under the walk. Entries the
    // phase-2a kind set cannot represent are skipped and do
    // not consume an ordinal, so cookies stay consistent.
    let mut ordinal = 0u64;
    let mut result: Option<(u32, NodeKind, [u8; 255], usize)> = None;
    let scan = scan_dir(&vol, &inode, |entry| {
        if entry.name == b"." || entry.name == b".." {
            return true;
        }
        if entry.name.contains(&b'/') || entry.name.contains(&0) {
            return true;
        }
        let kind = match NodeKind::from_dir_file_type(entry.file_type) {
            Some(kind) => Some(kind),
            None => read_inode(&vol, entry.inode).ok().and_then(|i| i.kind()),
        };
        let Some(kind) = kind else {
            return true;
        };
        if ordinal == cursor {
            let mut name = [0u8; 255];
            name[..entry.name.len()].copy_from_slice(entry.name);
            result = Some((entry.inode, kind, name, entry.name.len()));
            return false;
        }
        ordinal += 1;
        true
    });
    if let Err(rc) = scan {
        return rc;
    }
    let Some((ino, kind, name, name_len)) = result else {
        return ENOENT;
    };
    if name_len > name_cap {
        return EINVAL;
    }
    // SAFETY: `name_buf` names `name_cap >= name_len` writable
    // bytes and the out pointers are writable, per contract.
    // The cookie advances by construction (cursor + 1).
    unsafe {
        core::ptr::copy_nonoverlapping(name.as_ptr(), name_buf, name_len);
        out_name_len.write(name_len);
        out_kind.write(kind.d_type());
        out_ino.write(u64::from(ino));
        out_next.write(cursor + 1);
    }
    0
}

extern "C" fn read_c(
    instance: u64,
    node: u64,
    offset: u64,
    buf: *mut u8,
    len: usize,
    out_read: *mut usize,
) -> i32 {
    if out_read.is_null() || (len > 0 && buf.is_null()) {
        return EINVAL;
    }
    let Some(inst) = resolve(instance) else {
        return EINVAL;
    };
    let vol = Vol::snapshot(inst);
    let inode = match u32::try_from(node)
        .map_err(|_| EINVAL)
        .and_then(|ino| read_inode(&vol, ino))
    {
        Ok(inode) => inode,
        Err(rc) => return rc,
    };
    match inode.kind() {
        Some(NodeKind::Dir) => return EISDIR,
        Some(NodeKind::File | NodeKind::Symlink) => {}
        None => return EIO,
    }
    if len == 0 || offset >= inode.size {
        // SAFETY: `out_read` checked non-null, writable.
        unsafe { out_read.write(0) };
        return 0;
    }
    // SAFETY: `buf` names `len` writable bytes for the call,
    // per the read contract; this callback is their only access.
    let out = unsafe { core::slice::from_raw_parts_mut(buf, len) };
    let result = if inode.is_fast_symlink(vol.block_size) {
        // Target text in i_block; size past it is corruption.
        if inode.size > 60 {
            Err(EIO)
        } else {
            let want = core::cmp::min(len as u64, inode.size - offset) as usize;
            out[..want].copy_from_slice(&inode.i_block[offset as usize..offset as usize + want]);
            Ok(want)
        }
    } else {
        read_data(&vol, &inode, offset, out)
    };
    match result {
        Ok(done) => {
            // SAFETY: as above.
            unsafe { out_read.write(done) };
            0
        }
        Err(rc) => rc,
    }
}

extern "C" fn release_c(instance: u64, node: u64) -> i32 {
    // Node handles are inode numbers, minted statelessly by
    // lookup: there is no per-node state to drop. Validate the
    // instance generation (a release after unmount/unload
    // resolves nothing) and the node range, then succeed.
    let Some(inst) = resolve(instance) else {
        return EINVAL;
    };
    if node == 0 || node > inst.inodes.load(Ordering::Relaxed) {
        return EINVAL;
    }
    0
}

pub fn register() -> i32 {
    // SAFETY: NAME is 'static; callbacks stay mapped until exit
    // unregisters the type.
    let rc = unsafe {
        narf_fs_register2(
            NAME.as_ptr(),
            NAME.len(),
            FLAG_REQUIRES_DEV | FLAG_READ_ONLY,
            mount_c as usize,
            unmount_c as usize,
            statfs_c as usize,
            syncfs_c as usize,
            remount_c as usize,
            lookup_c as usize,
            readdir_c as usize,
            read_c as usize,
            release_c as usize,
        )
    };
    if rc == 0 {
        REGISTERED.store(1, Ordering::Release);
    }
    rc
}

pub fn exit() {
    if REGISTERED.swap(0, Ordering::AcqRel) == 1 {
        // SAFETY: NAME is 'static; live mounts keep their kernel
        // record, new mounts fail ENODEV after this. Unload
        // while mounted already refused `-EBUSY` kernel-side
        // (the instance pin), so no live instance should exist
        // here; retiring every slot anyway means no outstanding
        // handle can resolve into a successor load.
        unsafe { narf_fs_unregister(NAME.as_ptr(), NAME.len()) };
    }
    for inst in &INSTANCES {
        inst.live.store(false, Ordering::Release);
        inst.generation.store(
            NEXT_GENERATION.fetch_add(1, Ordering::Relaxed),
            Ordering::Release,
        );
    }
}
