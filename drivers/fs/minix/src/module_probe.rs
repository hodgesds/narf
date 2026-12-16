// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loadable MINIX frontend (module build only, issue #2952).
//!
//! Registers the `minix` type on load through `narf_fs_register`
//! (Linux `register_filesystem`, `fs/filesystems.c:99`) and removes
//! it on unload (`unregister_filesystem`, `fs/filesystems.c:129`).
//! This is the G13 phase-1 consumer: mount validates the superblock
//! over the block consumer handles, `statfs` counts the bitmaps,
//! sync flushes, unmount closes the device. The kernel adapter's
//! root is empty — serving paths needs the phase-2 file-ops table,
//! so the type registers read-only (`FLAG_READ_ONLY`) and no working
//! filesystem `.ko` is claimed until phase 2 lands. Root mounts are
//! never candidates: this type has no root factory and there is no
//! `fs-minix` autoload; the `.ko` must be loaded before `mount(2)`.
//!
//! Nothing allocates at load: instances live in a fixed slot table
//! claimed at mount time, each stamped with a generation so a stale
//! instance handle from a previous mount of the same slot is
//! refused, never aliased onto the new mount. The superblock decode
//! is the built-in driver's own (`superblock.rs`), so the two
//! builds cannot drift on the on-disk layout.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::superblock::Superblock;

unsafe extern "C" {
    #[allow(clippy::too_many_arguments)]
    fn narf_fs_register(
        name: *const u8,
        name_len: usize,
        flags: u32,
        mount: usize,
        unmount: usize,
        statfs: usize,
        syncfs: usize,
        remount: usize,
    ) -> i32;
    fn narf_fs_unregister(name: *const u8, name_len: usize) -> i32;
    fn narf_fs_blk_open(name: *const u8, name_len: usize, flags: u32, out_dev: *mut u64) -> i32;
    fn narf_fs_blk_geometry(dev: u64, out_lba_size: *mut u32, out_capacity: *mut u64) -> i32;
    fn narf_fs_blk_read(dev: u64, lba: u64, count: u32, dst: *mut u8, len: usize) -> i32;
    fn narf_fs_blk_flush(dev: u64) -> i32;
    fn narf_fs_blk_close(dev: u64) -> i32;
}

const EIO: i32 = -5;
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
        }
    }

    fn superblock(&self) -> Superblock {
        // Version/name-len are only consulted through `name_len`
        // bytes and the zone math, both stored; the version field
        // itself is not read by `statfs_slots`.
        Superblock {
            version: crate::MinixVersion::V3,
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

fn lookup(instance: u64) -> Option<&'static Slot> {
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
        narf_fs_register(
            b"minix".as_ptr(),
            5,
            FLAGS,
            mount as usize,
            unmount as usize,
            statfs as usize,
            syncfs as usize,
            remount as usize,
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
        slot.state.store(LIVE, Ordering::Release);
        // SAFETY: the kernel promises a writable `u64` out-slot.
        unsafe { out_instance.write(encode(idx, generation)) };
        return 0;
    }
    fail(ENOSPC)
}

extern "C" fn unmount(instance: u64) -> i32 {
    let Some(slot) = lookup(instance) else {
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
    let Some(slot) = lookup(instance) else {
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
    let Some(slot) = lookup(instance) else {
        return EINVAL;
    };
    // Read-only mount: nothing to write back, but flush the device
    // so sync means what it says on a write-caching disk.
    // SAFETY: the handle belongs to this live instance.
    unsafe { narf_fs_blk_flush(slot.dev.load(Ordering::Acquire)) }
}

extern "C" fn remount(instance: u64, options: *const u8, options_len: usize) -> i32 {
    if lookup(instance).is_none() || (options.is_null() && options_len != 0) {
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
