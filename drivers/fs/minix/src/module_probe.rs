// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loadable MINIX frontend (module build only, issue #2952).
//!
//! Registers the `minix` type on load through `narf_fs_register2`
//! (Linux `register_filesystem`, `fs/filesystems.c:99`) and removes
//! it on unload (`unregister_filesystem`, `fs/filesystems.c:129`).
//! Mount validates the superblock over the block consumer handles,
//! `statfs` counts the bitmaps, sync flushes, unmount closes the
//! device, and the phase-2a node table serves real paths:
//! `lookup`/`readdir`/`read` over the direct/indirect zone tree
//! (holes read as zero, symlink bodies are file data as in the
//! built-in driver). The type registers read-only
//! (`FLAG_READ_ONLY`): writes refuse kernel-side `-EROFS` until the
//! phase-2b table. Device/fifo/socket nodes have no phase-2a kind
//! and are skipped in listings / refused on lookup. Root mounts
//! are never candidates: this type has no root factory and there
//! is no `fs-minix` autoload; the `.ko` must be loaded before
//! `mount(2)`.
//!
//! Nothing allocates at load: instances live in a fixed slot table
//! claimed at mount time, each stamped with a generation so a stale
//! instance handle from a previous mount of the same slot is
//! refused, never aliased onto the new mount. The superblock decode
//! is the built-in driver's own (`superblock.rs`), so the two
//! builds cannot drift on the on-disk layout.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::inode::{mode, Inode, DBL_SLOT, DIRECT_ZONES, IND_SLOT, TRI_SLOT};
use crate::superblock::Superblock;
use crate::MinixVersion;

unsafe extern "C" {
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
    fn narf_fs_blk_geometry(dev: u64, out_lba_size: *mut u32, out_capacity: *mut u64) -> i32;
    fn narf_fs_blk_read(dev: u64, lba: u64, count: u32, dst: *mut u8, len: usize) -> i32;
    fn narf_fs_blk_flush(dev: u64) -> i32;
    fn narf_fs_blk_close(dev: u64) -> i32;
}

const ENOENT: i32 = -2;
const EIO: i32 = -5;
const ENOTDIR: i32 = -20;
const EISDIR: i32 = -21;
const EINVAL: i32 = -22;
const ENOSPC: i32 = -28;
/// `module_fs::FLAG_REQUIRES_DEV | FLAG_READ_ONLY`.
const FLAGS: u32 = (1 << 0) | (1 << 1);
/// Concurrent phase-1 mounts. A bound, not a Linux limit; past it
/// mount fails `-ENOSPC` rather than allocating.
const MAX_INSTANCES: usize = 8;

const FREE: u32 = 0;
const LIVE: u32 = 1;
const BUSY: u32 = 2;

struct Slot {
    state: AtomicU32,
    generation: AtomicU32,
    dev: AtomicU64,
    lba_size: AtomicU32,
    ninodes: AtomicU32,
    nzones: AtomicU32,
    imap_blocks: AtomicU32,
    zmap_blocks: AtomicU32,
    first_data_zone: AtomicU32,
    log_zone_size: AtomicU32,
    block_size: AtomicU32,
    name_len: AtomicU32,
    /// On-disk version (0 = V1, 1 = V2, 2 = V3): drives inode
    /// size and zone-pointer width in the node callbacks.
    version: AtomicU32,
}

impl Slot {
    const fn new() -> Self {
        Self {
            state: AtomicU32::new(FREE),
            generation: AtomicU32::new(0),
            dev: AtomicU64::new(0),
            lba_size: AtomicU32::new(0),
            ninodes: AtomicU32::new(0),
            nzones: AtomicU32::new(0),
            imap_blocks: AtomicU32::new(0),
            zmap_blocks: AtomicU32::new(0),
            first_data_zone: AtomicU32::new(0),
            log_zone_size: AtomicU32::new(0),
            block_size: AtomicU32::new(0),
            name_len: AtomicU32::new(0),
            version: AtomicU32::new(2),
        }
    }

    fn superblock(&self) -> Superblock {
        // Version/name-len are only consulted through `name_len`
        // bytes and the zone math, both stored; the version field
        // itself is not read by `statfs_slots`.
        Superblock {
            version: match self.version.load(Ordering::Acquire) {
                0 => MinixVersion::V1,
                1 => MinixVersion::V2,
                _ => MinixVersion::V3,
            },
            name_len: match self.name_len.load(Ordering::Acquire) {
                14 => crate::NameLen::N14,
                30 => crate::NameLen::N30,
                _ => crate::NameLen::N60,
            },
            ninodes: self.ninodes.load(Ordering::Acquire),
            nzones: self.nzones.load(Ordering::Acquire),
            imap_blocks: self.imap_blocks.load(Ordering::Acquire),
            zmap_blocks: self.zmap_blocks.load(Ordering::Acquire),
            first_data_zone: self.first_data_zone.load(Ordering::Acquire),
            log_zone_size: self.log_zone_size.load(Ordering::Acquire) as u8,
            max_size: 0,
            block_size: self.block_size.load(Ordering::Acquire),
        }
    }
}

static SLOTS: [Slot; MAX_INSTANCES] = [const { Slot::new() }; MAX_INSTANCES];

fn encode(slot: usize, generation: u32) -> u64 {
    (u64::from(generation) << 8) | (slot as u64 + 1)
}

fn lookup_slot(instance: u64) -> Option<&'static Slot> {
    let slot = usize::try_from(instance & 0xFF).ok()?.checked_sub(1)?;
    let slot = SLOTS.get(slot)?;
    if slot.state.load(Ordering::Acquire) != LIVE
        || slot.generation.load(Ordering::Acquire) != (instance >> 8) as u32
    {
        return None;
    }
    Some(slot)
}

/// Claim the `minix` name. `-EBUSY` from the kernel (built-in type
/// still registered) propagates as the load verdict.
pub fn register() -> i32 {
    // SAFETY: the name is a live byte string and every callback is
    // an `extern "C" fn` in this module's text, unregistered in
    // `exit` before the text is unmapped; live mounts pin the module
    // kernel-side, so exit cannot run under a mount.
    unsafe {
        narf_fs_register2(
            b"minix".as_ptr(),
            5,
            FLAGS,
            mount as usize,
            unmount as usize,
            statfs as usize,
            syncfs as usize,
            remount as usize,
            lookup as usize,
            readdir as usize,
            read as usize,
            release as usize,
        )
    }
}

/// Clean unregister on unload. The kernel `retire_owner` backstop
/// covers a module that forgets; this is the orderly path.
pub fn exit() {
    // SAFETY: as `register`.
    unsafe { narf_fs_unregister(b"minix".as_ptr(), 5) };
}

/// VFS-consumed option names (the built-in constructor's rule:
/// minix has no parameters of its own, anything else is `-EINVAL`).
fn options_ok(options: &[u8]) -> bool {
    options.split(|b| *b == b',').all(|opt| {
        if opt.is_empty() {
            return true;
        }
        let key = match opt.iter().position(|b| *b == b'=') {
            Some(pos) => &opt[..pos],
            None => opt,
        };
        matches!(
            key,
            b"ro"
                | b"rw"
                | b"sync"
                | b"async"
                | b"dirsync"
                | b"nodirsync"
                | b"lazytime"
                | b"nolazytime"
                | b"mand"
                | b"nomand"
                | b"silent"
                | b"loud"
                | b"source"
        )
    })
}

/// Read the LBA covering byte `offset` into `buf` (sized for the
/// largest LBA) and return the offset within it.
fn read_covering(dev: u64, lba_size: u32, offset: u64, buf: &mut [u8; 4096]) -> Result<usize, i32> {
    let lba = offset / u64::from(lba_size);
    // SAFETY: `buf` names `lba_size` writable bytes (checked by the
    // caller: `lba_size <= 4096`), and the export writes exactly
    // `count * lba_size` bytes for `count == 1`.
    let rc = unsafe { narf_fs_blk_read(dev, lba, 1, buf.as_mut_ptr(), lba_size as usize) };
    if rc != 0 {
        return Err(rc);
    }
    Ok((offset % u64::from(lba_size)) as usize)
}

/// Count clear bits among the first `numbits` bits of the bitmap at
/// byte `start`, spanning `blocks` filesystem blocks — the built-in
/// volume's `count_free_bits`, one LBA at a time so no allocation
/// and a bounded stack buffer serve any block/LBA pairing.
fn count_free_bits(
    dev: u64,
    lba_size: u32,
    block_size: u32,
    start_block: u32,
    blocks: u32,
    numbits: u32,
) -> Result<u64, i32> {
    let start = u64::from(start_block) * u64::from(block_size);
    let bytes = u64::from(numbits.div_ceil(8)).min(u64::from(blocks) * u64::from(block_size));
    let mut buf = [0u8; 4096];
    let mut free = 0u64;
    let mut done = 0u64;
    while done < bytes {
        let within = read_covering(dev, lba_size, start + done, &mut buf)?;
        let take = ((lba_size as usize - within) as u64).min(bytes - done) as usize;
        for (i, byte) in buf[within..within + take].iter().enumerate() {
            let bit = (done as usize + i) * 8;
            let valid = (numbits as usize).saturating_sub(bit).min(8);
            let mask = if valid == 8 {
                0xFF
            } else {
                (1u16 << valid) - 1
            } as u8;
            free += u64::from((!byte & mask).count_ones());
        }
        done += take as u64;
    }
    Ok(free)
}

extern "C" fn mount(
    source: *const u8,
    source_len: usize,
    options: *const u8,
    options_len: usize,
    _uid: u32,
    _gid: u32,
    _umask: u16,
    _read_only: u8,
    out_instance: *mut u64,
) -> i32 {
    if source.is_null() || out_instance.is_null() || (options.is_null() && options_len != 0) {
        return EINVAL;
    }
    // SAFETY: the kernel promises `source_len`/`options_len`
    // readable bytes at the pointers for the call.
    let source = unsafe { core::slice::from_raw_parts(source, source_len) };
    let options = if options_len == 0 {
        &[][..]
    } else {
        // SAFETY: as above.
        unsafe { core::slice::from_raw_parts(options, options_len) }
    };
    if !options_ok(options) {
        return EINVAL;
    }
    // The catalog hands device types a `/dev/<name>` source; the
    // consumer handle opens by registry name (the built-in
    // constructor's stripping rule).
    let name = source.strip_prefix(b"/dev/").unwrap_or(source);
    if name.is_empty() || name.contains(&b'/') {
        return EINVAL;
    }
    let mut dev = 0u64;
    // SAFETY: `name` names live bytes; `dev` is writable storage.
    let rc = unsafe { narf_fs_blk_open(name.as_ptr(), name.len(), 0, &mut dev) };
    if rc != 0 {
        return rc;
    }
    let fail = |rc: i32| {
        // SAFETY: `dev` is this mount's own handle.
        unsafe { narf_fs_blk_close(dev) };
        rc
    };
    let (mut lba_size, mut capacity) = (0u32, 0u64);
    // SAFETY: both out-pointers name writable local storage.
    let rc = unsafe { narf_fs_blk_geometry(dev, &mut lba_size, &mut capacity) };
    if rc != 0 {
        return fail(rc);
    }
    if !lba_size.is_power_of_two() || !(512..=4096).contains(&lba_size) {
        return fail(EIO);
    }
    // The superblock sits at byte 1024 in every MINIX version.
    if capacity.saturating_mul(u64::from(lba_size)) < 1024 + 28 {
        return fail(EINVAL);
    }
    let mut buf = [0u8; 4096];
    let within = match read_covering(dev, lba_size, 1024, &mut buf) {
        Ok(within) => within,
        Err(rc) => return fail(rc),
    };
    // `decode` reads 28 bytes from the superblock start; on a
    // 512-byte LBA those lie inside this LBA (1024 is LBA-aligned),
    // and likewise for larger LBAs.
    let Some(sb) = Superblock::decode(&buf, within) else {
        return fail(EINVAL);
    };
    if sb.ninodes == 0
        || sb.nzones <= sb.first_data_zone
        || !sb.block_size.is_power_of_two()
        || !(1024..=4096).contains(&sb.block_size)
        || sb.log_zone_size > 4
    {
        return fail(EINVAL);
    }
    for (idx, slot) in SLOTS.iter().enumerate() {
        if slot
            .state
            .compare_exchange(FREE, BUSY, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            continue;
        }
        let generation = slot
            .generation
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        slot.dev.store(dev, Ordering::Release);
        slot.lba_size.store(lba_size, Ordering::Release);
        slot.ninodes.store(sb.ninodes, Ordering::Release);
        slot.nzones.store(sb.nzones, Ordering::Release);
        slot.imap_blocks.store(sb.imap_blocks, Ordering::Release);
        slot.zmap_blocks.store(sb.zmap_blocks, Ordering::Release);
        slot.first_data_zone
            .store(sb.first_data_zone, Ordering::Release);
        slot.log_zone_size
            .store(u32::from(sb.log_zone_size), Ordering::Release);
        slot.block_size.store(sb.block_size, Ordering::Release);
        slot.name_len
            .store(sb.name_len.bytes() as u32, Ordering::Release);
        slot.version.store(
            match sb.version {
                MinixVersion::V1 => 0,
                MinixVersion::V2 => 1,
                MinixVersion::V3 => 2,
            },
            Ordering::Release,
        );
        slot.state.store(LIVE, Ordering::Release);
        // SAFETY: the kernel promises a writable `u64` out-slot.
        unsafe { out_instance.write(encode(idx, generation)) };
        return 0;
    }
    fail(ENOSPC)
}

extern "C" fn unmount(instance: u64) -> i32 {
    let Some(slot) = lookup_slot(instance) else {
        return EINVAL;
    };
    if slot
        .state
        .compare_exchange(LIVE, BUSY, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return EINVAL;
    }
    let dev = slot.dev.swap(0, Ordering::AcqRel);
    slot.state.store(FREE, Ordering::Release);
    if dev != 0 {
        // SAFETY: `dev` is this instance's own handle, closed once:
        // the state CAS above admits exactly one unmount.
        unsafe { narf_fs_blk_close(dev) };
    }
    0
}

extern "C" fn statfs(instance: u64, out: *mut u64) -> i32 {
    if out.is_null() {
        return EINVAL;
    }
    let Some(slot) = lookup_slot(instance) else {
        return EINVAL;
    };
    let sb = slot.superblock();
    let dev = slot.dev.load(Ordering::Acquire);
    let lba_size = slot.lba_size.load(Ordering::Acquire);
    let zone_bits = sb.nzones.saturating_sub(sb.first_data_zone) + 1;
    let free_zones = match count_free_bits(
        dev,
        lba_size,
        sb.block_size,
        sb.zmap_first_block(),
        sb.zmap_blocks,
        zone_bits,
    ) {
        Ok(free) => free,
        Err(rc) => return rc,
    };
    let free_inodes = match count_free_bits(
        dev,
        lba_size,
        sb.block_size,
        sb.imap_first_block(),
        sb.imap_blocks,
        sb.ninodes + 1,
    ) {
        Ok(free) => free,
        Err(rc) => return rc,
    };
    let slots = sb.statfs_slots(free_zones, free_inodes);
    // SAFETY: the kernel promises eight writable `u64` slots.
    unsafe { core::ptr::copy_nonoverlapping(slots.as_ptr(), out, slots.len()) };
    0
}

extern "C" fn syncfs(instance: u64) -> i32 {
    let Some(slot) = lookup_slot(instance) else {
        return EINVAL;
    };
    // Read-only mount: nothing to write back, but flush the device
    // so sync means what it says on a write-caching disk.
    // SAFETY: the handle belongs to this live instance.
    unsafe { narf_fs_blk_flush(slot.dev.load(Ordering::Acquire)) }
}

extern "C" fn remount(instance: u64, options: *const u8, options_len: usize) -> i32 {
    if lookup_slot(instance).is_none() || (options.is_null() && options_len != 0) {
        return EINVAL;
    }
    let options = if options_len == 0 {
        &[][..]
    } else {
        // SAFETY: the kernel promises `options_len` readable bytes.
        unsafe { core::slice::from_raw_parts(options, options_len) }
    };
    if options_ok(options) {
        0
    } else {
        EINVAL
    }
}

/// Read `dst.len()` bytes at byte `offset` of the volume, one
/// covering LBA at a time (no allocation, bounded stack).
fn read_bytes(slot: &Slot, offset: u64, dst: &mut [u8]) -> Result<(), i32> {
    let dev = slot.dev.load(Ordering::Acquire);
    let lba_size = slot.lba_size.load(Ordering::Acquire);
    let mut buf = [0u8; 4096];
    let mut done = 0usize;
    while done < dst.len() {
        let within = read_covering(dev, lba_size, offset + done as u64, &mut buf)?;
        let take = (lba_size as usize - within).min(dst.len() - done);
        dst[done..done + take].copy_from_slice(&buf[within..within + take]);
        done += take;
    }
    Ok(())
}

/// Decode inode `ino` (1-based) from the inode table, through the
/// shared codec so the two builds cannot drift on the layout.
fn read_inode(slot: &Slot, sb: &Superblock, ino: u32) -> Result<Inode, i32> {
    let (block, off) = sb.inode_location(ino).ok_or(EINVAL)?;
    let mut buf = [0u8; 64];
    let size = sb.inode_size() as usize;
    read_bytes(
        slot,
        u64::from(block) * u64::from(sb.block_size) + u64::from(off),
        &mut buf[..size],
    )?;
    Inode::decode(sb.version, &buf, 0).ok_or(EIO)
}

/// The `idx`-th zone pointer of the indirect zone `zone`; `None`
/// for a hole. Indirect zones are zone-sized, as in the built-in
/// volume's `map_block`.
fn read_zone_ptr(slot: &Slot, sb: &Superblock, zone: u32, idx: u32) -> Result<Option<u32>, i32> {
    if zone == 0 {
        return Ok(None);
    }
    let ptr_size = sb.zone_ptr_size();
    let offset = u64::from(zone) * u64::from(sb.zone_size()) + u64::from(idx) * ptr_size as u64;
    let mut buf = [0u8; 4];
    read_bytes(slot, offset, &mut buf[..ptr_size])?;
    let z = match sb.version {
        MinixVersion::V1 => u32::from(u16::from_le_bytes([buf[0], buf[1]])),
        MinixVersion::V2 | MinixVersion::V3 => {
            u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]])
        }
    };
    Ok(if z == 0 { None } else { Some(z) })
}

/// Resolve zone-sized index `block_in_file` to an absolute zone,
/// walking direct / single / double / triple indirect exactly as
/// the built-in volume does. `None` is a hole.
fn map_zone(
    slot: &Slot,
    sb: &Superblock,
    inode: &Inode,
    block_in_file: u32,
) -> Result<Option<u32>, i32> {
    let zpb = sb.zone_ptrs_per_block();
    let direct = DIRECT_ZONES as u32;
    if block_in_file < direct {
        let z = inode.zones[block_in_file as usize];
        return Ok(if z == 0 { None } else { Some(z) });
    }
    let mut idx = block_in_file - direct;
    if idx < zpb {
        return read_zone_ptr(slot, sb, inode.zones[IND_SLOT], idx);
    }
    idx -= zpb;
    if idx < zpb * zpb {
        let Some(mid) = read_zone_ptr(slot, sb, inode.zones[DBL_SLOT], idx / zpb)? else {
            return Ok(None);
        };
        return read_zone_ptr(slot, sb, mid, idx % zpb);
    }
    idx -= zpb * zpb;
    if sb.version == MinixVersion::V1 {
        return Ok(None);
    }
    let Some(mid) = read_zone_ptr(slot, sb, inode.zones[TRI_SLOT], idx / (zpb * zpb))? else {
        return Ok(None);
    };
    let Some(inner) = read_zone_ptr(slot, sb, mid, (idx / zpb) % zpb)? else {
        return Ok(None);
    };
    read_zone_ptr(slot, sb, inner, idx % zpb)
}

/// Read file/dir bytes at `offset` into `out`, holes as zero.
/// Returns bytes read (short only at EOF).
fn read_data(
    slot: &Slot,
    sb: &Superblock,
    inode: &Inode,
    offset: u64,
    out: &mut [u8],
) -> Result<usize, i32> {
    let size = u64::from(inode.size);
    if offset >= size {
        return Ok(0);
    }
    let zone_size = u64::from(sb.zone_size());
    let want = (out.len() as u64).min(size - offset) as usize;
    let mut done = 0usize;
    while done < want {
        let at = offset + done as u64;
        let block_in_file = u32::try_from(at / zone_size).map_err(|_| EIO)?;
        let within = (at % zone_size) as usize;
        let take = (zone_size as usize - within).min(want - done);
        match map_zone(slot, sb, inode, block_in_file)? {
            Some(zone) => {
                if zone >= sb.nzones {
                    return Err(EIO);
                }
                read_bytes(
                    slot,
                    u64::from(zone) * zone_size + within as u64,
                    &mut out[done..done + take],
                )?;
            }
            None => out[done..done + take].fill(0),
        }
        done += take;
    }
    Ok(done)
}

/// Linux `d_type` for an inode, or `None` for kinds phase 2a
/// cannot represent (device/fifo/socket).
fn kind_of(inode: &Inode) -> Option<u32> {
    match inode.mode & mode::IFMT {
        mode::IFREG => Some(8),
        mode::IFDIR => Some(4),
        mode::IFLNK => Some(10),
        _ => None,
    }
}

/// Bound on one directory scan, so a corrupt `i_size` cannot walk
/// the device forever.
const MAX_DIR_BYTES: u32 = 64 * 1024 * 1024;

/// Scan `dir`'s entries in on-disk order, calling `visit(ino,
/// name)` for each live entry until it returns `false`. Names are
/// the fixed-width field trimmed at the first NUL.
fn scan_dir(
    slot: &Slot,
    sb: &Superblock,
    dir: &Inode,
    mut visit: impl FnMut(u32, &[u8]) -> bool,
) -> Result<(), i32> {
    if dir.size > MAX_DIR_BYTES {
        return Err(EIO);
    }
    let entry_size = sb.name_len.entry_size();
    let name_bytes = sb.name_len.bytes();
    let mut entry = [0u8; 62];
    let mut offset = 0u64;
    while offset + entry_size as u64 <= u64::from(dir.size) {
        let got = read_data(slot, sb, dir, offset, &mut entry[..entry_size])?;
        if got < entry_size {
            break;
        }
        offset += entry_size as u64;
        let ino = u32::from(u16::from_le_bytes([entry[0], entry[1]]));
        if ino == 0 {
            continue;
        }
        let raw = &entry[2..2 + name_bytes];
        let end = raw.iter().position(|&b| b == 0).unwrap_or(name_bytes);
        if !visit(ino, &raw[..end]) {
            break;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
extern "C" fn lookup(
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
    let Some(slot) = lookup_slot(instance) else {
        return EINVAL;
    };
    let sb = slot.superblock();
    let ino = if parent == 0 && name_len == 0 {
        // Root resolution at mount time (phase-2a contract).
        crate::MINIX_ROOT_INO
    } else {
        if name_len == 0 || name_len > sb.name_len.bytes() {
            return EINVAL;
        }
        // SAFETY: `name` names `name_len` readable bytes for the
        // call, per the lookup contract.
        let name = unsafe { core::slice::from_raw_parts(name, name_len) };
        let parent_ino = match u32::try_from(parent) {
            Ok(ino) => ino,
            Err(_) => return EINVAL,
        };
        let parent_inode = match read_inode(slot, &sb, parent_ino) {
            Ok(inode) => inode,
            Err(rc) => return rc,
        };
        if !parent_inode.is_dir() {
            return ENOTDIR;
        }
        let mut found: Option<u32> = None;
        let scan = scan_dir(slot, &sb, &parent_inode, |ino, entry_name| {
            if entry_name == name {
                found = Some(ino);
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
    let inode = match read_inode(slot, &sb, ino) {
        Ok(inode) => inode,
        Err(rc) => return rc,
    };
    // A referenced inode with no links or no representable kind is
    // refused, never reported as a regular file.
    let Some(kind) = kind_of(&inode).filter(|_| inode.nlinks > 0) else {
        return EIO;
    };
    // SAFETY: every out pointer checked non-null above and
    // writable per the lookup contract. The node handle is the
    // inode number: stable for this read-only mount.
    unsafe {
        out_node.write(u64::from(ino));
        out_kind.write(kind);
        out_ino.write(u64::from(ino));
        out_size.write(u64::from(inode.size));
        out_perms.write(u32::from(inode.mode & 0o7777));
        out_uid.write(u32::from(inode.uid));
        out_gid.write(u32::from(inode.gid));
    }
    0
}

#[allow(clippy::too_many_arguments)]
extern "C" fn readdir(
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
    let Some(slot) = lookup_slot(instance) else {
        return EINVAL;
    };
    let sb = slot.superblock();
    let dir_ino = match u32::try_from(dir) {
        Ok(ino) => ino,
        Err(_) => return EINVAL,
    };
    let inode = match read_inode(slot, &sb, dir_ino) {
        Ok(inode) => inode,
        Err(rc) => return rc,
    };
    if !inode.is_dir() {
        return ENOTDIR;
    }
    // Cookie = ordinal of the next live entry to emit (`.`/`..`
    // excluded; the VFS emits the dots). Entries with no phase-2a
    // kind are skipped and do not consume an ordinal.
    let mut ordinal = 0u64;
    let mut result: Option<(u32, u32, [u8; 60], usize)> = None;
    let scan = scan_dir(slot, &sb, &inode, |ino, name| {
        if name == b"." || name == b".." || name.contains(&b'/') {
            return true;
        }
        let Some(kind) = read_inode(slot, &sb, ino).ok().and_then(|i| kind_of(&i)) else {
            return true;
        };
        if ordinal == cursor {
            let mut buf = [0u8; 60];
            buf[..name.len()].copy_from_slice(name);
            result = Some((ino, kind, buf, name.len()));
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
    unsafe {
        core::ptr::copy_nonoverlapping(name.as_ptr(), name_buf, name_len);
        out_name_len.write(name_len);
        out_kind.write(kind);
        out_ino.write(u64::from(ino));
        out_next.write(cursor + 1);
    }
    0
}

extern "C" fn read(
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
    let Some(slot) = lookup_slot(instance) else {
        return EINVAL;
    };
    let sb = slot.superblock();
    let ino = match u32::try_from(node) {
        Ok(ino) => ino,
        Err(_) => return EINVAL,
    };
    let inode = match read_inode(slot, &sb, ino) {
        Ok(inode) => inode,
        Err(rc) => return rc,
    };
    if inode.is_dir() {
        return EISDIR;
    }
    if kind_of(&inode).is_none() {
        return EIO;
    }
    if len == 0 || offset >= u64::from(inode.size) {
        // SAFETY: `out_read` checked non-null, writable.
        unsafe { out_read.write(0) };
        return 0;
    }
    // SAFETY: `buf` names `len` writable bytes for the call, per
    // the read contract; this callback is their only access.
    let out = unsafe { core::slice::from_raw_parts_mut(buf, len) };
    match read_data(slot, &sb, &inode, offset, out) {
        Ok(done) => {
            // SAFETY: as above.
            unsafe { out_read.write(done) };
            0
        }
        Err(rc) => rc,
    }
}

extern "C" fn release(instance: u64, node: u64) -> i32 {
    // Node handles are inode numbers, minted statelessly by
    // lookup: validate the instance generation and node range.
    let Some(slot) = lookup_slot(instance) else {
        return EINVAL;
    };
    if node == 0 || node > u64::from(slot.ninodes.load(Ordering::Acquire)) {
        return EINVAL;
    }
    0
}
