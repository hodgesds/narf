// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loadable exFAT frontend (module build only, issue #3978).
//!
//! Registers the `exfat` type on load through `narf_fs_register2`
//! and removes it on unload. Labelled read-only intermediate (the
//! ext4-ro precedent, #3980): phase-2a `lookup`/`readdir`/`read`
//! serve real paths over FAT chains and `NoFatChain` contiguous
//! extents, entry-set checksums verified with the built-in
//! decoder; the type registers `FLAG_READ_ONLY`, writes refuse
//! `-EROFS` until phase 2b. Never root, no `fs-exfat` autoload.
//!
//! Nothing allocates at load: fixed generation-stamped instance
//! slots claimed at mount, plus a fixed node-slot table (exFAT
//! sizes are 64-bit and do not pack into a handle) minted by
//! lookup and freed by `release`. Decoders are the built-in
//! driver's own (`boot.rs`/`dir.rs`/`fat.rs`).

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::boot::ExfatBootSector;
use crate::dir::{
    entry_type, extract_file_name_fragment, file_attr, is_end_of_directory, is_in_use,
    stream_flags, verify_set_checksum, AllocationBitmapEntry, FileDirectoryEntry, FileNameEntry,
    StreamExtensionEntry,
};
use crate::fat::{parse_entry, FatEntry};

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
const FLAGS: u32 = (1 << 0) | (1 << 1);
const MAX_INSTANCES: usize = 8;
const MAX_NODES: usize = 128;
const FREE: u32 = 0;
const LIVE: u32 = 1;
const BUSY: u32 = 2;

struct Slot {
    state: AtomicU32,
    generation: AtomicU32,
    dev: AtomicU64,
    lba_size: AtomicU32,
    bytes_per_sector: AtomicU32,
    cluster_bytes: AtomicU32,
    fat_offset: AtomicU32,
    heap_offset: AtomicU32,
    cluster_count: AtomicU32,
    /// `ExfatBootSector::clusters_on_device`.
    device_clusters: AtomicU32,
    root_cluster: AtomicU32,
    bitmap_cluster: AtomicU32,
    bitmap_len: AtomicU64,
    uid: AtomicU32,
    gid: AtomicU32,
    fmask: AtomicU32,
    dmask: AtomicU32,
}

impl Slot {
    const fn new() -> Self {
        Self {
            state: AtomicU32::new(FREE),
            generation: AtomicU32::new(0),
            dev: AtomicU64::new(0),
            lba_size: AtomicU32::new(0),
            bytes_per_sector: AtomicU32::new(512),
            cluster_bytes: AtomicU32::new(512),
            fat_offset: AtomicU32::new(0),
            heap_offset: AtomicU32::new(0),
            cluster_count: AtomicU32::new(0),
            device_clusters: AtomicU32::new(0),
            root_cluster: AtomicU32::new(0),
            bitmap_cluster: AtomicU32::new(0),
            bitmap_len: AtomicU64::new(0),
            uid: AtomicU32::new(0),
            gid: AtomicU32::new(0),
            fmask: AtomicU32::new(0o022),
            dmask: AtomicU32::new(0o022),
        }
    }
    fn cluster_offset(&self, cluster: u32) -> u64 {
        (u64::from(self.heap_offset.load(Ordering::Acquire))
            * u64::from(self.bytes_per_sector.load(Ordering::Acquire)))
            + u64::from(cluster - 2) * u64::from(self.cluster_bytes.load(Ordering::Acquire))
    }
}

static SLOTS: [Slot; MAX_INSTANCES] = [const { Slot::new() }; MAX_INSTANCES];

struct NodeSlot {
    state: AtomicU32,
    generation: AtomicU32,
    instance: AtomicU64,
    cluster: AtomicU32,
    size: AtomicU64,
    /// bit 0: is_dir, bit 1: NoFatChain, bit 2: attr read-only.
    flags: AtomicU32,
}

impl NodeSlot {
    const fn new() -> Self {
        Self {
            state: AtomicU32::new(FREE),
            generation: AtomicU32::new(0),
            instance: AtomicU64::new(0),
            cluster: AtomicU32::new(0),
            size: AtomicU64::new(0),
            flags: AtomicU32::new(0),
        }
    }
}

static NODES: [NodeSlot; MAX_NODES] = [const { NodeSlot::new() }; MAX_NODES];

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

fn mint_node(instance: u64, cluster: u32, size: u64, flags: u32) -> Option<u64> {
    for (idx, node) in NODES.iter().enumerate() {
        if node
            .state
            .compare_exchange(FREE, BUSY, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            continue;
        }
        let generation = node
            .generation
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        node.instance.store(instance, Ordering::Release);
        node.cluster.store(cluster, Ordering::Release);
        node.size.store(size, Ordering::Release);
        node.flags.store(flags, Ordering::Release);
        node.state.store(LIVE, Ordering::Release);
        return Some((u64::from(generation) << 16) | (idx as u64 + 1));
    }
    None
}

fn lookup_node(instance: u64, handle: u64) -> Option<&'static NodeSlot> {
    let idx = usize::try_from(handle & 0xFFFF).ok()?.checked_sub(1)?;
    let node = NODES.get(idx)?;
    if node.state.load(Ordering::Acquire) != LIVE
        || node.generation.load(Ordering::Acquire) != (handle >> 16) as u32
        || node.instance.load(Ordering::Acquire) != instance
    {
        return None;
    }
    Some(node)
}

pub fn register() -> i32 {
    // SAFETY: live name; callbacks in this module, unregistered in
    // `exit` before unmap; live mounts pin the module.
    unsafe {
        narf_fs_register2(
            b"exfat".as_ptr(),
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

pub fn exit() {
    // SAFETY: as `register`.
    unsafe { narf_fs_unregister(b"exfat".as_ptr(), 5) };
}

struct Opts {
    uid: u32,
    gid: u32,
    fmask: u32,
    dmask: u32,
}

/// `exfat_parse_param` subset honoured here, mirroring
/// `mount_opts::parse`.
fn parse_opts(options: &[u8], uid: u32, gid: u32, umask: u16) -> Option<Opts> {
    let mut opts = Opts {
        uid,
        gid,
        fmask: u32::from(umask),
        dmask: u32::from(umask),
    };
    for opt in options.split(|b| *b == b',') {
        if opt.is_empty() {
            continue;
        }
        let (key, value) = match opt.iter().position(|b| *b == b'=') {
            Some(pos) => (&opt[..pos], Some(&opt[pos + 1..])),
            None => (opt, None),
        };
        match key {
            b"ro" | b"rw" | b"sync" | b"async" | b"dirsync" | b"nodirsync" | b"lazytime"
            | b"nolazytime" | b"mand" | b"nomand" | b"silent" | b"loud" | b"sys_tz"
            | b"discard" | b"nodiscard" | b"keep_last_dots" | b"zero_size_dir"
            | b"nozero_size_dir" | b"utf8" | b"debug" => {
                if value.is_some() {
                    return None;
                }
            }
            b"source" => {
                value?;
            }
            b"uid" => opts.uid = parse_uint(value?)?,
            b"gid" => opts.gid = parse_uint(value?)?,
            b"umask" => {
                let mask = parse_uint(value?)? & 0o7777;
                opts.fmask = mask;
                opts.dmask = mask;
            }
            b"fmask" => opts.fmask = parse_uint(value?)? & 0o7777,
            b"dmask" => opts.dmask = parse_uint(value?)? & 0o7777,
            b"time_offset" | b"allow_utime" | b"namecase" | b"codepage" => {
                parse_uint(value?.strip_prefix(b"-").unwrap_or(value?))?;
            }
            b"iocharset" => {
                value.filter(|v| !v.is_empty())?;
            }
            b"errors" => match value? {
                b"continue" | b"panic" | b"remount-ro" => {}
                _ => return None,
            },
            _ => return None,
        }
    }
    Some(opts)
}

fn parse_uint(text: &[u8]) -> Option<u32> {
    if text.is_empty() {
        return None;
    }
    let (digits, radix) = if text.len() > 2 && &text[..2] == b"0x" {
        (&text[2..], 16)
    } else if text.len() > 1 && text[0] == b'0' {
        (&text[1..], 8)
    } else {
        (text, 10)
    };
    if digits.is_empty() {
        return Some(0);
    }
    let mut value: u32 = 0;
    for &b in digits {
        value = value
            .checked_mul(radix)?
            .checked_add((b as char).to_digit(radix)?)?;
    }
    Some(value)
}

fn read_covering(dev: u64, lba_size: u32, offset: u64, buf: &mut [u8; 4096]) -> Result<usize, i32> {
    // SAFETY: `buf` names `lba_size` writable bytes (checked).
    let rc = unsafe {
        narf_fs_blk_read(
            dev,
            offset / u64::from(lba_size),
            1,
            buf.as_mut_ptr(),
            lba_size as usize,
        )
    };
    if rc != 0 {
        return Err(rc);
    }
    Ok((offset % u64::from(lba_size)) as usize)
}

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

fn next_cluster(slot: &Slot, cluster: u32) -> Result<Option<u32>, i32> {
    let base = u64::from(slot.fat_offset.load(Ordering::Acquire))
        * u64::from(slot.bytes_per_sector.load(Ordering::Acquire));
    let mut buf = [0u8; 4];
    read_bytes(slot, base + u64::from(cluster) * 4, &mut buf)?;
    match parse_entry(&buf, 0) {
        FatEntry::Next(next) => Ok(Some(next)),
        FatEntry::EndOfChain => Ok(None),
        _ => Err(EIO),
    }
}

extern "C" fn mount(
    source: *const u8,
    source_len: usize,
    options: *const u8,
    options_len: usize,
    uid: u32,
    gid: u32,
    umask: u16,
    _read_only: u8,
    out_instance: *mut u64,
) -> i32 {
    if source.is_null() || out_instance.is_null() || (options.is_null() && options_len != 0) {
        return EINVAL;
    }
    // SAFETY: kernel promises the ranges.
    let source = unsafe { core::slice::from_raw_parts(source, source_len) };
    let options = if options_len == 0 {
        &[][..]
    } else {
        // SAFETY: as above.
        unsafe { core::slice::from_raw_parts(options, options_len) }
    };
    let Some(opts) = parse_opts(options, uid, gid, umask) else {
        return EINVAL;
    };
    let name = source.strip_prefix(b"/dev/").unwrap_or(source);
    if name.is_empty() || name.contains(&b'/') {
        return EINVAL;
    }
    let mut dev = 0u64;
    // SAFETY: live name; writable out.
    let rc = unsafe { narf_fs_blk_open(name.as_ptr(), name.len(), 0, &mut dev) };
    if rc != 0 {
        return rc;
    }
    let fail = |rc: i32| {
        // SAFETY: this mount's handle.
        unsafe { narf_fs_blk_close(dev) };
        rc
    };
    let (mut lba_size, mut capacity) = (0u32, 0u64);
    // SAFETY: writable locals.
    let rc = unsafe { narf_fs_blk_geometry(dev, &mut lba_size, &mut capacity) };
    if rc != 0 {
        return fail(rc);
    }
    // `sb_min_blocksize`: a disk's blocks may not be above a page.
    if !lba_size.is_power_of_two() || !(512..=4096).contains(&lba_size) {
        return fail(EINVAL);
    }
    let mut sector = [0u8; 512];
    let mut done = 0usize;
    while done < 512 {
        let mut buf = [0u8; 4096];
        let within = match read_covering(dev, lba_size, done as u64, &mut buf) {
            Ok(w) => w,
            Err(rc) => return fail(rc),
        };
        let take = (lba_size as usize - within).min(512 - done);
        sector[done..done + take].copy_from_slice(&buf[within..within + take]);
        done += take;
    }
    if u16::from_le_bytes([sector[510], sector[511]]) != 0xAA55 {
        return fail(EINVAL);
    }
    // SAFETY: packed boot-sector layout (§3.1); bytes owned.
    let boot: ExfatBootSector =
        unsafe { core::ptr::read_unaligned(sector.as_ptr() as *const ExfatBootSector) };
    if !boot.has_exfat_signature()
        || !boot.shifts_in_range()
        || !boot.is_zeroed_bpb()
        || boot.number_of_fats == 0
        || boot.number_of_fats > 2
        || !boot.regions_in_range()
    {
        return fail(EINVAL);
    }
    let device_clusters = boot.clusters_on_device(
        capacity.saturating_mul(u64::from(lba_size)) / u64::from(boot.bytes_per_sector()),
    );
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
        slot.bytes_per_sector
            .store(boot.bytes_per_sector(), Ordering::Release);
        slot.cluster_bytes
            .store(boot.bytes_per_cluster(), Ordering::Release);
        // Active FAT (VolumeFlags bit 0) when TexFAT carries two.
        let active = u32::from(boot.volume_flags & 1);
        slot.fat_offset.store(
            boot.fat_offset + active.min(u32::from(boot.number_of_fats) - 1) * boot.fat_length,
            Ordering::Release,
        );
        slot.heap_offset
            .store(boot.cluster_heap_offset, Ordering::Release);
        slot.cluster_count
            .store(boot.cluster_count, Ordering::Release);
        slot.device_clusters
            .store(device_clusters, Ordering::Release);
        slot.root_cluster
            .store(boot.first_cluster_of_root_directory, Ordering::Release);
        slot.bitmap_cluster.store(0, Ordering::Release);
        slot.bitmap_len.store(0, Ordering::Release);
        slot.uid.store(opts.uid, Ordering::Release);
        slot.gid.store(opts.gid, Ordering::Release);
        slot.fmask.store(opts.fmask, Ordering::Release);
        slot.dmask.store(opts.dmask, Ordering::Release);
        slot.state.store(LIVE, Ordering::Release);
        let instance = (u64::from(generation) << 8) | (idx as u64 + 1);
        // Locate the allocation bitmap for statfs (best-effort:
        // absent bitmap reports free = 0 rather than failing).
        let _ = scan_root_bitmap(slot);
        // SAFETY: writable out-slot.
        unsafe { out_instance.write(instance) };
        return 0;
    }
    fail(ENOSPC)
}

/// Walk the root chain's raw entries for the allocation bitmap.
fn scan_root_bitmap(slot: &Slot) -> Result<(), i32> {
    let mut cluster = slot.root_cluster.load(Ordering::Acquire);
    let mut hops = 0u32;
    loop {
        if cluster < 2 || cluster >= slot.device_clusters.load(Ordering::Acquire) + 2 {
            return Err(EIO);
        }
        let start = slot.cluster_offset(cluster);
        let bytes = u64::from(slot.cluster_bytes.load(Ordering::Acquire));
        let mut offset = 0u64;
        while offset + 32 <= bytes {
            let mut raw = [0u8; 32];
            read_bytes(slot, start + offset, &mut raw)?;
            offset += 32;
            if is_end_of_directory(raw[0]) {
                return Ok(());
            }
            if raw[0] == entry_type::ALLOCATION_BITMAP {
                // SAFETY: packed bitmap entry layout (§7.1).
                let entry: AllocationBitmapEntry = unsafe {
                    core::ptr::read_unaligned(raw.as_ptr() as *const AllocationBitmapEntry)
                };
                slot.bitmap_cluster
                    .store(entry.first_cluster, Ordering::Release);
                slot.bitmap_len.store(entry.data_length, Ordering::Release);
                return Ok(());
            }
        }
        hops += 1;
        if hops > slot.device_clusters.load(Ordering::Acquire) + 2 {
            return Err(EIO);
        }
        match next_cluster(slot, cluster)? {
            Some(next) => cluster = next,
            None => return Ok(()),
        }
    }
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
    // Drop any node slots still minted for this instance.
    for node in NODES.iter() {
        if node.instance.load(Ordering::Acquire) == instance {
            node.state.store(FREE, Ordering::Release);
        }
    }
    let dev = slot.dev.swap(0, Ordering::AcqRel);
    slot.state.store(FREE, Ordering::Release);
    if dev != 0 {
        // SAFETY: closed once under the CAS.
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
    let blocks = u64::from(slot.cluster_count.load(Ordering::Acquire));
    let mut free = 0u64;
    let bitmap_cluster = slot.bitmap_cluster.load(Ordering::Acquire);
    if bitmap_cluster >= 2 {
        // Count clear bits over the bitmap chain (contiguous read
        // per cluster; bitmaps are FAT-chained).
        let mut remaining = slot.bitmap_len.load(Ordering::Acquire);
        let mut cluster = bitmap_cluster;
        let mut hops = 0u32;
        while remaining > 0 {
            if cluster < 2 || cluster >= slot.device_clusters.load(Ordering::Acquire) + 2 {
                return EIO;
            }
            let take = remaining.min(u64::from(slot.cluster_bytes.load(Ordering::Acquire)));
            let mut done = 0u64;
            while done < take {
                let mut buf = [0u8; 512];
                let chunk = (take - done).min(512) as usize;
                if let Err(rc) =
                    read_bytes(slot, slot.cluster_offset(cluster) + done, &mut buf[..chunk])
                {
                    return rc;
                }
                for byte in &buf[..chunk] {
                    free += u64::from((!byte).count_ones());
                }
                done += chunk as u64;
            }
            remaining -= take;
            if remaining == 0 {
                break;
            }
            hops += 1;
            if hops > slot.device_clusters.load(Ordering::Acquire) + 2 {
                return EIO;
            }
            match next_cluster(slot, cluster) {
                Ok(Some(next)) => cluster = next,
                Ok(None) => break,
                Err(rc) => return rc,
            }
        }
        free = free.min(blocks);
    }
    let cluster_bytes = u64::from(slot.cluster_bytes.load(Ordering::Acquire));
    let slots: [u64; 8] = [
        cluster_bytes,
        blocks,
        free,
        free,
        0,
        0,
        255 * 6,
        cluster_bytes,
    ];
    // SAFETY: eight writable slots.
    unsafe { core::ptr::copy_nonoverlapping(slots.as_ptr(), out, slots.len()) };
    0
}

extern "C" fn syncfs(instance: u64) -> i32 {
    let Some(slot) = lookup_slot(instance) else {
        return EINVAL;
    };
    // SAFETY: live handle.
    unsafe { narf_fs_blk_flush(slot.dev.load(Ordering::Acquire)) }
}

extern "C" fn remount(instance: u64, options: *const u8, options_len: usize) -> i32 {
    let Some(slot) = lookup_slot(instance) else {
        return EINVAL;
    };
    if options.is_null() && options_len != 0 {
        return EINVAL;
    }
    let options = if options_len == 0 {
        &[][..]
    } else {
        // SAFETY: kernel promises the range.
        unsafe { core::slice::from_raw_parts(options, options_len) }
    };
    let uid = slot.uid.load(Ordering::Acquire);
    let gid = slot.gid.load(Ordering::Acquire);
    if parse_opts(options, uid, gid, 0o022).is_some() {
        0
    } else {
        EINVAL
    }
}

struct Entry {
    name: [u8; 255],
    name_len: usize,
    cluster: u32,
    size: u64,
    is_dir: bool,
    no_fat_chain: bool,
    attr_ro: bool,
}

/// Read the `index`-th 32-byte entry of a directory stream
/// (chain or contiguous), `None` past the stream end.
fn dir_entry_at(
    slot: &Slot,
    first_cluster: u32,
    size: u64,
    no_fat_chain: bool,
    index: u64,
) -> Result<Option<[u8; 32]>, i32> {
    let cluster_bytes = u64::from(slot.cluster_bytes.load(Ordering::Acquire));
    let byte = index * 32;
    if size != 0 && byte + 32 > size {
        return Ok(None);
    }
    let mut cluster = first_cluster;
    let mut skip = byte / cluster_bytes;
    if no_fat_chain {
        cluster = u32::try_from(skip)
            .ok()
            .and_then(|skip| first_cluster.checked_add(skip))
            .ok_or(EIO)?;
    } else {
        let mut hops = 0u32;
        while skip > 0 {
            match next_cluster(slot, cluster)? {
                Some(next) => cluster = next,
                None => return Ok(None),
            }
            skip -= 1;
            hops += 1;
            if hops > slot.device_clusters.load(Ordering::Acquire) + 2 {
                return Err(EIO);
            }
        }
    }
    if cluster < 2 || cluster >= slot.device_clusters.load(Ordering::Acquire) + 2 {
        return Err(EIO);
    }
    let mut raw = [0u8; 32];
    read_bytes(
        slot,
        slot.cluster_offset(cluster) + (byte % cluster_bytes),
        &mut raw,
    )?;
    Ok(Some(raw))
}

/// Scan a directory's entry sets in on-disk order. Sets whose
/// checksum fails are skipped (never served), as are tombstones
/// and the root's bitmap/upcase/label primaries.
fn scan_dir(
    slot: &Slot,
    first_cluster: u32,
    size: u64,
    no_fat_chain: bool,
    mut visit: impl FnMut(&Entry) -> bool,
) -> Result<(), i32> {
    let mut index = 0u64;
    // Bound: entries in a directory cannot exceed the volume.
    let max_entries = u64::from(slot.device_clusters.load(Ordering::Acquire))
        * u64::from(slot.cluster_bytes.load(Ordering::Acquire))
        / 32
        + 1;
    while index < max_entries {
        let Some(raw) = dir_entry_at(slot, first_cluster, size, no_fat_chain, index)? else {
            return Ok(());
        };
        index += 1;
        if is_end_of_directory(raw[0]) {
            return Ok(());
        }
        if !is_in_use(raw[0]) || raw[0] != entry_type::FILE {
            continue;
        }
        // SAFETY: packed file entry layout (§7.4).
        let primary: FileDirectoryEntry =
            unsafe { core::ptr::read_unaligned(raw.as_ptr() as *const FileDirectoryEntry) };
        let secondary = usize::from(primary.secondary_count);
        if secondary == 0 || secondary > 18 {
            continue;
        }
        let mut set = [[0u8; 32]; 19];
        set[0] = raw;
        let mut complete = true;
        for i in 0..secondary {
            match dir_entry_at(slot, first_cluster, size, no_fat_chain, index + i as u64)? {
                Some(entry) => set[i + 1] = entry,
                None => {
                    complete = false;
                    break;
                }
            }
        }
        index += secondary as u64;
        let mut flat = [0u8; 19 * 32];
        for (i, entry) in set[..secondary + 1].iter().enumerate() {
            flat[i * 32..(i + 1) * 32].copy_from_slice(entry);
        }
        if !complete || !verify_set_checksum(&flat[..(secondary + 1) * 32]) {
            continue;
        }
        if set[1][0] != entry_type::STREAM_EXTENSION {
            continue;
        }
        // SAFETY: packed stream entry layout (§7.6).
        let stream: StreamExtensionEntry =
            unsafe { core::ptr::read_unaligned(set[1].as_ptr() as *const StreamExtensionEntry) };
        let mut name_utf16 = [0u16; 255];
        let mut name_units = 0usize;
        let want_units = usize::from(stream.name_length).min(255);
        for entry in &set[2..secondary + 1] {
            if entry[0] != entry_type::FILE_NAME || name_units >= want_units {
                continue;
            }
            // SAFETY: packed name entry layout (§7.7).
            let name_entry: FileNameEntry =
                unsafe { core::ptr::read_unaligned(entry.as_ptr() as *const FileNameEntry) };
            let take = (want_units - name_units).min(15);
            name_units += extract_file_name_fragment(
                &name_entry,
                &mut name_utf16[name_units..name_units + take],
                take,
            );
        }
        let mut out = Entry {
            name: [0; 255],
            name_len: 0,
            cluster: stream.first_cluster,
            size: stream.data_length,
            is_dir: primary.file_attributes & file_attr::DIRECTORY != 0,
            no_fat_chain: stream.general_secondary_flags & stream_flags::NO_FAT_CHAIN != 0,
            attr_ro: primary.file_attributes & file_attr::READ_ONLY != 0,
        };
        let mut n = 0usize;
        let mut i = 0usize;
        while i < name_units && n < 255 {
            let unit = name_utf16[i];
            let ch = if (0xD800..0xDC00).contains(&unit)
                && i + 1 < name_units
                && (0xDC00..0xE000).contains(&name_utf16[i + 1])
            {
                i += 1;
                0x10000 + ((u32::from(unit) - 0xD800) << 10) + (u32::from(name_utf16[i]) - 0xDC00)
            } else if (0xD800..0xE000).contains(&unit) {
                0xFFFD
            } else {
                u32::from(unit)
            };
            let mut buf = [0u8; 4];
            let encoded = char::from_u32(ch)
                .unwrap_or('\u{FFFD}')
                .encode_utf8(&mut buf);
            let take = encoded.len().min(255 - n);
            out.name[n..n + take].copy_from_slice(&encoded.as_bytes()[..take]);
            n += take;
            i += 1;
        }
        out.name_len = n;
        if n == 0 {
            continue;
        }
        if !visit(&out) {
            return Ok(());
        }
    }
    Err(EIO)
}

fn mode_of(slot: &Slot, is_dir: bool, attr_ro: bool) -> u32 {
    let mut mode = 0o777u32;
    if attr_ro && !is_dir {
        mode &= !0o222;
    }
    mode & !if is_dir {
        slot.dmask.load(Ordering::Acquire)
    } else {
        slot.fmask.load(Ordering::Acquire)
    }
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
    let (cluster, size, is_dir, no_fat_chain, attr_ro) = if parent == 0 && name_len == 0 {
        (
            slot.root_cluster.load(Ordering::Acquire),
            0,
            true,
            false,
            false,
        )
    } else {
        if name_len == 0 || name_len > 255 {
            return EINVAL;
        }
        // SAFETY: kernel promises the range.
        let name = unsafe { core::slice::from_raw_parts(name, name_len) };
        let Some(parent_node) = lookup_node(instance, parent) else {
            return EINVAL;
        };
        if parent_node.flags.load(Ordering::Acquire) & 1 == 0 {
            return ENOTDIR;
        }
        let dir_cluster = parent_node.cluster.load(Ordering::Acquire);
        let dir_size = parent_node.size.load(Ordering::Acquire);
        let dir_contig = parent_node.flags.load(Ordering::Acquire) & 2 != 0;
        let mut found: Option<(u32, u64, bool, bool, bool)> = None;
        let scan = scan_dir(slot, dir_cluster, dir_size, dir_contig, |entry| {
            if entry.name[..entry.name_len].eq_ignore_ascii_case(name) {
                found = Some((
                    entry.cluster,
                    entry.size,
                    entry.is_dir,
                    entry.no_fat_chain,
                    entry.attr_ro,
                ));
                return false;
            }
            true
        });
        if let Err(rc) = scan {
            return rc;
        }
        match found {
            Some(found) => found,
            None => return ENOENT,
        }
    };
    let flags = u32::from(is_dir) | (u32::from(no_fat_chain) << 1) | (u32::from(attr_ro) << 2);
    let Some(node) = mint_node(instance, cluster, size, flags) else {
        return ENOSPC;
    };
    // SAFETY: out pointers checked, writable per contract.
    unsafe {
        out_node.write(node);
        out_kind.write(if is_dir { 4 } else { 8 });
        out_ino.write(u64::from(cluster) + 2);
        out_size.write(size);
        out_perms.write(mode_of(slot, is_dir, attr_ro));
        out_uid.write(slot.uid.load(Ordering::Acquire));
        out_gid.write(slot.gid.load(Ordering::Acquire));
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
    let Some(dir_node) = lookup_node(instance, dir) else {
        return EINVAL;
    };
    if dir_node.flags.load(Ordering::Acquire) & 1 == 0 {
        return ENOTDIR;
    }
    let dir_cluster = dir_node.cluster.load(Ordering::Acquire);
    let dir_size = dir_node.size.load(Ordering::Acquire);
    let dir_contig = dir_node.flags.load(Ordering::Acquire) & 2 != 0;
    let mut ordinal = 0u64;
    let mut result: Option<([u8; 255], usize, u32, u64)> = None;
    let scan = scan_dir(slot, dir_cluster, dir_size, dir_contig, |entry| {
        if entry.name[..entry.name_len].contains(&b'/') {
            return true;
        }
        if ordinal == cursor {
            result = Some((
                entry.name,
                entry.name_len,
                if entry.is_dir { 4 } else { 8 },
                u64::from(entry.cluster) + 2,
            ));
            return false;
        }
        ordinal += 1;
        true
    });
    if let Err(rc) = scan {
        return rc;
    }
    let Some((name, name_len, kind, ino)) = result else {
        return ENOENT;
    };
    if name_len > name_cap {
        return EINVAL;
    }
    // SAFETY: buffers checked per contract.
    unsafe {
        core::ptr::copy_nonoverlapping(name.as_ptr(), name_buf, name_len);
        out_name_len.write(name_len);
        out_kind.write(kind);
        out_ino.write(ino);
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
    let Some(node_slot) = lookup_node(instance, node) else {
        return EINVAL;
    };
    let flags = node_slot.flags.load(Ordering::Acquire);
    if flags & 1 != 0 {
        return EISDIR;
    }
    let size = node_slot.size.load(Ordering::Acquire);
    if len == 0 || offset >= size {
        // SAFETY: checked non-null.
        unsafe { out_read.write(0) };
        return 0;
    }
    let want = (len as u64).min(size - offset) as usize;
    // SAFETY: `buf` names `len >= want` writable bytes.
    let out = unsafe { core::slice::from_raw_parts_mut(buf, want) };
    let cluster_bytes = u64::from(slot.cluster_bytes.load(Ordering::Acquire));
    let first = node_slot.cluster.load(Ordering::Acquire);
    if first < 2 {
        // Zero-length allocation with a nonzero size is corrupt;
        // an empty file already returned above.
        return EIO;
    }
    let mut cluster = first;
    let mut skip = offset / cluster_bytes;
    if flags & 2 != 0 {
        cluster = match u32::try_from(skip)
            .ok()
            .and_then(|skip| first.checked_add(skip))
        {
            Some(cluster) => cluster,
            None => return EIO,
        };
    } else {
        let mut hops = 0u32;
        while skip > 0 {
            match next_cluster(slot, cluster) {
                Ok(Some(next)) => cluster = next,
                Ok(None) => {
                    // SAFETY: checked.
                    unsafe { out_read.write(0) };
                    return 0;
                }
                Err(rc) => return rc,
            }
            skip -= 1;
            hops += 1;
            if hops > slot.device_clusters.load(Ordering::Acquire) + 2 {
                return EIO;
            }
        }
    }
    let mut done = 0usize;
    let mut within = (offset % cluster_bytes) as usize;
    let mut hops = 0u32;
    while done < want {
        if cluster < 2 || cluster >= slot.device_clusters.load(Ordering::Acquire) + 2 {
            return EIO;
        }
        let take = (cluster_bytes as usize - within).min(want - done);
        if let Err(rc) = read_bytes(
            slot,
            slot.cluster_offset(cluster) + within as u64,
            &mut out[done..done + take],
        ) {
            return rc;
        }
        done += take;
        within = 0;
        if done < want {
            if flags & 2 != 0 {
                cluster += 1;
            } else {
                match next_cluster(slot, cluster) {
                    Ok(Some(next)) => cluster = next,
                    Ok(None) => break,
                    Err(rc) => return rc,
                }
            }
            hops += 1;
            if hops > slot.device_clusters.load(Ordering::Acquire) + 2 {
                return EIO;
            }
        }
    }
    // SAFETY: checked.
    unsafe { out_read.write(done) };
    0
}

extern "C" fn release(instance: u64, node: u64) -> i32 {
    let Some(node_slot) = lookup_node(instance, node) else {
        return EINVAL;
    };
    if node_slot
        .state
        .compare_exchange(LIVE, FREE, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return EINVAL;
    }
    0
}
