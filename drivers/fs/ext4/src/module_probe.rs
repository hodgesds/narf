// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loadable ext4 (read-only) consumer of the phase-1 fs C-ABI.
//!
//! Slice 1 of the ext4-ro module conversion (#2952, scoping in
//! #3980): the crate dual-builds, mount validates the superblock
//! with the shared [`crate::codec`] over `narf_fs_blk_*`, and
//! statfs answers from it. The phase-1 ABI serves superblock ops
//! only (empty root) — **no working filesystem `.ko` is claimed**
//! until the phase-2 node ops (`narf_fs_register2`, #3980) land
//! and this consumer registers lookup/readdir/read over the
//! extent-tree read path. Registration is `REQUIRES_DEV |
//! READ_ONLY`; loading against a kernel whose built-in ext family
//! already owns the `ext4` name fails `-EBUSY` honestly (module
//! types never replace built-ins), so this `.ko` only binds in a
//! `module-only` build.
//!
//! Nothing allocates at load: instances are fixed slots,
//! generation-stamped handles (a stale handle is refused, never
//! aliased to a successor mount), and the block handle opened at
//! mount is closed at unmount.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::codec::{CodecError, Ext4Superblock};

const NAME: &[u8] = b"ext4";
const FLAG_REQUIRES_DEV: u32 = 1 << 0;
const FLAG_READ_ONLY: u32 = 1 << 1;

const EIO: i32 = -5;
const ENODEV: i32 = -19;
const EINVAL: i32 = -22;
const ENOSPC: i32 = -28;
const EROFS: i32 = -30;

const MAX_INSTANCES: usize = 4;

unsafe extern "C" {
    fn narf_printk(ptr: *const u8, len: usize) -> i32;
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
    fn narf_fs_blk_read(dev: u64, lba: u64, count: u32, dst: *mut u8, len: usize) -> i32;
    fn narf_fs_blk_close(dev: u64) -> i32;
}

struct Instance {
    generation: AtomicU64,
    live: AtomicBool,
    blk: AtomicU64,
    block_size: AtomicU64,
    blocks: AtomicU64,
    free_blocks: AtomicU64,
    inodes: AtomicU64,
    free_inodes: AtomicU64,
}

impl Instance {
    const fn new() -> Self {
        Self {
            generation: AtomicU64::new(0),
            live: AtomicBool::new(false),
            blk: AtomicU64::new(0),
            block_size: AtomicU64::new(0),
            blocks: AtomicU64::new(0),
            free_blocks: AtomicU64::new(0),
            inodes: AtomicU64::new(0),
            free_inodes: AtomicU64::new(0),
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

/// Read the superblock (byte offset 1024, 1024 bytes) without a
/// geometry export: `narf_fs_blk_read` requires
/// `len == count * lba_size`, so try the two real LBA sizes.
/// Only `-EINVAL` (geometry mismatch) falls through; a device
/// error is reported as-is.
fn read_superblock(blk: u64, out: &mut [u8; 1024]) -> i32 {
    // 512-byte LBAs: superblock at LBA 2, two sectors.
    // SAFETY: `out` writable for 1024 bytes.
    let rc = unsafe { narf_fs_blk_read(blk, 2, 2, out.as_mut_ptr(), 1024) };
    if rc != EINVAL {
        return rc;
    }
    // 4096-byte LBAs: superblock inside LBA 0 at offset 1024.
    let mut sector = [0u8; 4096];
    // SAFETY: `sector` writable for 4096 bytes.
    let rc = unsafe { narf_fs_blk_read(blk, 0, 1, sector.as_mut_ptr(), 4096) };
    if rc == 0 {
        out.copy_from_slice(&sector[1024..2048]);
    }
    rc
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
    // call; `blk` writable. Flags 0 = read-only open.
    let rc = unsafe { narf_fs_blk_open(source, source_len, 0, &mut blk) };
    if rc != 0 {
        inst.live.store(false, Ordering::Release);
        return rc;
    }
    let mut sb_bytes = [0u8; 1024];
    let rc = read_superblock(blk, &mut sb_bytes);
    let parsed = if rc == 0 {
        Ext4Superblock::parse(&sb_bytes).map_err(|e| match e {
            CodecError::BadMagic | CodecError::NotExt4 => ENODEV,
            CodecError::UnsupportedIncompat(_) | CodecError::BadGeometry => EINVAL,
        })
    } else {
        Err(if rc == EINVAL { EIO } else { rc })
    };
    let sb = match parsed {
        Ok(sb) => sb,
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
    let generation = NEXT_GENERATION.fetch_add(1, Ordering::Relaxed);
    inst.generation.store(generation, Ordering::Release);
    inst.blk.store(blk, Ordering::Release);
    inst.block_size.store(sb.block_size(), Ordering::Relaxed);
    inst.blocks.store(sb.blocks_count, Ordering::Relaxed);
    inst.free_blocks
        .store(u64::from(sb.free_blocks_count_lo), Ordering::Relaxed);
    inst.inodes
        .store(u64::from(sb.inodes_count), Ordering::Relaxed);
    inst.free_inodes
        .store(u64::from(sb.free_inodes_count), Ordering::Relaxed);
    // SAFETY: `out_instance` writable per the mount contract.
    unsafe { out_instance.write((generation << 8) | (slot as u64 + 1)) };
    0
}

extern "C" fn unmount_c(instance: u64) -> i32 {
    let Some(inst) = resolve(instance) else {
        return EINVAL;
    };
    // Retire identity first: the handle is stale from here on,
    // even if close fails.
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

pub fn register() -> i32 {
    // SAFETY: NAME is 'static; callbacks stay mapped until exit
    // unregisters the type.
    let rc = unsafe {
        narf_fs_register(
            NAME.as_ptr(),
            NAME.len(),
            FLAG_REQUIRES_DEV | FLAG_READ_ONLY,
            mount_c as usize,
            unmount_c as usize,
            statfs_c as usize,
            syncfs_c as usize,
            remount_c as usize,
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
        // record, new mounts fail ENODEV after this.
        unsafe { narf_fs_unregister(NAME.as_ptr(), NAME.len()) };
    }
    // Bump every generation so no outstanding handle resolves
    // into a successor load of this module.
    for inst in &INSTANCES {
        inst.generation.store(
            NEXT_GENERATION.fetch_add(1, Ordering::Relaxed),
            Ordering::Release,
        );
    }
}
