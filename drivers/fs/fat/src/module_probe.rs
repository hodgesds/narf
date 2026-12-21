// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loadable FAT frontend (module build only, issue #3978).
//!
//! Registers the `vfat` type on load through `narf_fs_register2`
//! and removes it on unload. This is the labelled read-only
//! intermediate (the ext4-ro precedent, #3980): the phase-2a node
//! table serves real paths — `lookup`/`readdir`/`read` over the
//! FAT12/16/32 cluster chains, LFN entries reassembled with the
//! built-in driver's checksum rule — and the type registers
//! `FLAG_READ_ONLY`, so writes refuse kernel-side `-EROFS` until
//! the phase-2b mutation table. It is never presented as the
//! read-write conversion done. Root/ESP mounts stay built-in: no
//! root factory, no `fs-vfat` autoload, load before `mount(2)`.
//!
//! Nothing allocates at load: fixed generation-stamped instance
//! slots claimed at mount. Node handles pack `(first_cluster,
//! size, is_dir)`; cluster 0 is the FAT12/16 fixed root region or
//! an empty file. BPB/dir/FAT decoders are the built-in driver's
//! own (`bpb.rs`/`dir.rs`/`fat.rs`).

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::bpb::{Bpb, Fat32ExtBpb};
use crate::dir::{attr, calculate_checksum, DirEntry, LfnEntry, LFN_ENTRY_LAST_MASK};
use crate::fat::{parse_entry, FatEntry};
use crate::FatVersion;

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
const FREE: u32 = 0;
const LIVE: u32 = 1;
const BUSY: u32 = 2;

struct Slot {
    state: AtomicU32,
    generation: AtomicU32,
    dev: AtomicU64,
    lba_size: AtomicU32,
    /// 0 = FAT12, 1 = FAT16, 2 = FAT32.
    version: AtomicU32,
    bytes_per_sec: AtomicU32,
    sec_per_clus: AtomicU32,
    fat_start: AtomicU32,
    first_data: AtomicU32,
    root_cluster: AtomicU32,
    root_entries: AtomicU32,
    total_clusters: AtomicU32,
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
            version: AtomicU32::new(0),
            bytes_per_sec: AtomicU32::new(512),
            sec_per_clus: AtomicU32::new(1),
            fat_start: AtomicU32::new(0),
            first_data: AtomicU32::new(0),
            root_cluster: AtomicU32::new(0),
            root_entries: AtomicU32::new(0),
            total_clusters: AtomicU32::new(0),
            uid: AtomicU32::new(0),
            gid: AtomicU32::new(0),
            fmask: AtomicU32::new(0o022),
            dmask: AtomicU32::new(0o022),
        }
    }
    fn version(&self) -> FatVersion {
        match self.version.load(Ordering::Acquire) {
            0 => FatVersion::Fat12,
            1 => FatVersion::Fat16,
            _ => FatVersion::Fat32,
        }
    }
    fn cluster_bytes(&self) -> u64 {
        u64::from(self.bytes_per_sec.load(Ordering::Acquire))
            * u64::from(self.sec_per_clus.load(Ordering::Acquire))
    }
    fn cluster_offset(&self, cluster: u32) -> u64 {
        (u64::from(self.first_data.load(Ordering::Acquire))
            + u64::from(cluster - 2) * u64::from(self.sec_per_clus.load(Ordering::Acquire)))
            * u64::from(self.bytes_per_sec.load(Ordering::Acquire))
    }
}

static SLOTS: [Slot; MAX_INSTANCES] = [const { Slot::new() }; MAX_INSTANCES];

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

/// Handle: cluster (28 bits) | is_dir | size (32 bits).
fn encode_node(cluster: u32, size: u32, is_dir: bool) -> u64 {
    (u64::from(cluster & 0x0FFF_FFFF) << 36) | if is_dir { 1 << 35 } else { 0 } | u64::from(size)
}
fn decode_node(node: u64) -> (u32, u32, bool) {
    ((node >> 36) as u32, node as u32, node & (1 << 35) != 0)
}

pub fn register() -> i32 {
    // SAFETY: live name; callbacks in this module, unregistered in
    // `exit` before unmap; live mounts pin the module.
    unsafe {
        narf_fs_register2(
            b"vfat".as_ptr(),
            4,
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
    unsafe { narf_fs_unregister(b"vfat".as_ptr(), 4) };
}

struct Opts {
    uid: u32,
    gid: u32,
    fmask: u32,
    dmask: u32,
}

/// `fat_parse_param`/`vfat_parse_param` subset honoured here,
/// mirroring `mount_opts::parse`: ownership/masks acted on, the
/// accepted-but-unmodelled names accepted, else `-EINVAL`.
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
            | b"nolazytime" | b"mand" | b"nomand" | b"silent" | b"loud" | b"showexec"
            | b"rodir" | b"flush" | b"discard" | b"nodiscard" | b"usefree" | b"nocase"
            | b"quiet" | b"debug" | b"sys_immutable" | b"dos1xfloppy" | b"uni_xlate"
            | b"nonumtail" | b"dots" | b"nodots" | b"posix" => {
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
            b"allow_utime" | b"codepage" | b"blocksize" | b"fat" | b"time_offset" => {
                parse_uint(value?.strip_prefix(b"-").unwrap_or(value?))?;
            }
            b"iocharset" | b"cvf_format" | b"cvf_options" | b"conv" => {
                value.filter(|v| !v.is_empty())?;
            }
            b"tz" => match value? {
                b"utc" | b"UTC" => {}
                _ => return None,
            },
            b"check" => match value? {
                b"relaxed" | b"normal" | b"strict" | b"r" | b"n" | b"s" => {}
                _ => return None,
            },
            b"errors" => match value? {
                b"continue" | b"panic" | b"remount-ro" => {}
                _ => return None,
            },
            b"shortname" => match value? {
                b"lower" | b"win95" | b"winnt" | b"mixed" => {}
                _ => return None,
            },
            b"utf8" | b"dotsOK" => match value {
                None | Some(b"0" | b"1" | b"y" | b"n" | b"yes" | b"no" | b"true" | b"false") => {}
                _ => return None,
            },
            b"nfs" => match value {
                None | Some(b"stale_rw" | b"nostale_ro") => {}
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
    // SAFETY: kernel promises the byte ranges.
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
    // SAFETY: live name bytes; writable out storage.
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
    if !lba_size.is_power_of_two() || !(512..=4096).contains(&lba_size) {
        return fail(EIO);
    }
    let mut sector = [0u8; 4096];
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
    // SAFETY: packed BPB layout matches FATGEN §3; bytes owned.
    let bpb: Bpb = unsafe { core::ptr::read_unaligned(sector.as_ptr() as *const Bpb) };
    let bytes_per_sec = u32::from(bpb.bytes_per_sec);
    if !matches!(bytes_per_sec, 512 | 1024 | 2048 | 4096)
        || bpb.sec_per_clus == 0
        || !bpb.sec_per_clus.is_power_of_two()
        || bpb.num_fats == 0
        || bpb.rsvd_sec_cnt == 0
        || bpb.total_sectors() == 0
    {
        return fail(EINVAL);
    }
    let fat32_ext = if bpb.fat_sz_16 == 0 {
        // SAFETY: FAT32 ext BPB at offset 36 (FATGEN §3).
        Some(unsafe { core::ptr::read_unaligned(sector.as_ptr().add(36) as *const Fat32ExtBpb) })
    } else {
        None
    };
    if let Some(ext) = fat32_ext.as_ref() {
        if ext.mirroring_disabled() && ext.active_fat(bpb.num_fats).is_none() {
            return fail(EINVAL);
        }
    }
    let fat_sz = bpb.fat_size(fat32_ext.as_ref());
    if fat_sz == 0 {
        return fail(EINVAL);
    }
    let version = bpb.detect_version(fat32_ext.as_ref());
    let root_dir_sectors = (u32::from(bpb.root_ent_cnt) * 32).div_ceil(bytes_per_sec);
    let first_data =
        u32::from(bpb.rsvd_sec_cnt) + u32::from(bpb.num_fats) * fat_sz + root_dir_sectors;
    if first_data >= bpb.total_sectors() {
        return fail(EINVAL);
    }
    let total_clusters = (bpb.total_sectors() - first_data) / u32::from(bpb.sec_per_clus);
    let active = fat32_ext
        .as_ref()
        .and_then(|ext| ext.active_fat(bpb.num_fats))
        .unwrap_or(0);
    let root_cluster = fat32_ext
        .as_ref()
        .map_or(0, |ext| ext.root_clus & 0x0FFF_FFFF);
    if version == FatVersion::Fat32 && root_cluster < 2 {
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
        slot.version.store(
            match version {
                FatVersion::Fat12 => 0,
                FatVersion::Fat16 => 1,
                FatVersion::Fat32 => 2,
            },
            Ordering::Release,
        );
        slot.bytes_per_sec.store(bytes_per_sec, Ordering::Release);
        slot.sec_per_clus
            .store(u32::from(bpb.sec_per_clus), Ordering::Release);
        slot.fat_start.store(
            u32::from(bpb.rsvd_sec_cnt) + active * fat_sz,
            Ordering::Release,
        );
        slot.first_data.store(first_data, Ordering::Release);
        slot.root_cluster.store(root_cluster, Ordering::Release);
        slot.root_entries
            .store(u32::from(bpb.root_ent_cnt), Ordering::Release);
        slot.total_clusters.store(total_clusters, Ordering::Release);
        slot.uid.store(opts.uid, Ordering::Release);
        slot.gid.store(opts.gid, Ordering::Release);
        slot.fmask.store(opts.fmask, Ordering::Release);
        slot.dmask.store(opts.dmask, Ordering::Release);
        slot.state.store(LIVE, Ordering::Release);
        // SAFETY: writable out-slot.
        unsafe { out_instance.write((u64::from(generation) << 8) | (idx as u64 + 1)) };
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
        // SAFETY: closed once under the CAS.
        unsafe { narf_fs_blk_close(dev) };
    }
    0
}

/// Next cluster in the chain, or `None` at end/bad/free. A chain
/// longer than the volume is `-EIO` at the callers' hop bound.
fn next_cluster(slot: &Slot, cluster: u32) -> Result<Option<u32>, i32> {
    let version = slot.version();
    let fat_offset = match version {
        FatVersion::Fat12 => u64::from(cluster + cluster / 2),
        FatVersion::Fat16 => u64::from(cluster) * 2,
        FatVersion::Fat32 => u64::from(cluster) * 4,
    };
    let base = u64::from(slot.fat_start.load(Ordering::Acquire))
        * u64::from(slot.bytes_per_sec.load(Ordering::Acquire));
    let mut buf = [0u8; 4];
    read_bytes(slot, base + fat_offset, &mut buf)?;
    match parse_entry(version, cluster, 0, &buf) {
        FatEntry::Next(next) => Ok(Some(next & 0x0FFF_FFFF)),
        FatEntry::EndOfChain => Ok(None),
        FatEntry::Free | FatEntry::Bad | FatEntry::Reserved => Err(EIO),
    }
}

extern "C" fn statfs(instance: u64, out: *mut u64) -> i32 {
    if out.is_null() {
        return EINVAL;
    }
    let Some(slot) = lookup_slot(instance) else {
        return EINVAL;
    };
    // `fat_statfs`: cluster blocks; free counted from the FAT.
    let total = slot.total_clusters.load(Ordering::Acquire);
    let mut free = 0u64;
    for cluster in 2..total + 2 {
        let version = slot.version();
        let fat_offset = match version {
            FatVersion::Fat12 => u64::from(cluster + cluster / 2),
            FatVersion::Fat16 => u64::from(cluster) * 2,
            FatVersion::Fat32 => u64::from(cluster) * 4,
        };
        let base = u64::from(slot.fat_start.load(Ordering::Acquire))
            * u64::from(slot.bytes_per_sec.load(Ordering::Acquire));
        let mut buf = [0u8; 4];
        if let Err(rc) = read_bytes(slot, base + fat_offset, &mut buf) {
            return rc;
        }
        if parse_entry(version, cluster, 0, &buf) == FatEntry::Free {
            free += 1;
        }
    }
    let cluster_size = slot.cluster_bytes();
    let slots: [u64; 8] = [
        cluster_size,
        u64::from(total),
        free,
        free,
        0,
        0,
        255 * 6,
        cluster_size,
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
    size: u32,
    is_dir: bool,
    attr_ro: bool,
}

/// Scan a directory (cluster chain, or cluster 0 = the FAT12/16
/// fixed root region) in on-disk order. LFN runs reassemble with
/// the built-in checksum rule; volume-id entries are skipped.
fn scan_dir(
    slot: &Slot,
    dir_cluster: u32,
    mut visit: impl FnMut(&Entry) -> bool,
) -> Result<(), i32> {
    let bps = u64::from(slot.bytes_per_sec.load(Ordering::Acquire));
    let mut lfn = [0u16; 256];
    let mut lfn_len = 0usize;
    let mut lfn_checksum = 0u8;
    let mut hops = 0u32;
    let mut cluster = dir_cluster;
    // Byte ranges to walk: root region once, else chain clusters.
    loop {
        let (start, bytes) = if cluster == 0 {
            let root_start = u64::from(slot.first_data.load(Ordering::Acquire)) * bps
                - u64::from(slot.root_entries.load(Ordering::Acquire)) * 32;
            (
                root_start,
                u64::from(slot.root_entries.load(Ordering::Acquire)) * 32,
            )
        } else {
            if cluster < 2 || cluster >= slot.total_clusters.load(Ordering::Acquire) + 2 {
                return Err(EIO);
            }
            (slot.cluster_offset(cluster), slot.cluster_bytes())
        };
        let mut offset = 0u64;
        while offset + 32 <= bytes {
            let mut raw = [0u8; 32];
            read_bytes(slot, start + offset, &mut raw)?;
            offset += 32;
            // SAFETY: packed 32-byte dir entry layout (FATGEN §6).
            let entry: DirEntry =
                unsafe { core::ptr::read_unaligned(raw.as_ptr() as *const DirEntry) };
            if entry.is_end() {
                return Ok(());
            }
            if entry.is_free() {
                lfn_len = 0;
                continue;
            }
            if entry.is_lfn() {
                // SAFETY: packed LFN layout (FATGEN §7).
                let lfn_entry: LfnEntry =
                    unsafe { core::ptr::read_unaligned(raw.as_ptr() as *const LfnEntry) };
                let ord = lfn_entry.ord;
                if ord & LFN_ENTRY_LAST_MASK != 0 {
                    lfn_len = 0;
                    lfn_checksum = lfn_entry.chksum;
                } else if lfn_entry.chksum != lfn_checksum {
                    lfn_len = 0;
                }
                let index = (ord & !LFN_ENTRY_LAST_MASK) as usize;
                if (1..=20).contains(&index) {
                    let pos = (index - 1) * 13;
                    let len = lfn_entry.extract_name(&mut lfn[pos..pos + 13]);
                    if ord & LFN_ENTRY_LAST_MASK != 0 {
                        lfn_len = pos + len;
                    }
                }
                continue;
            }
            if entry.attr & attr::VOLUME_ID != 0 {
                lfn_len = 0;
                continue;
            }
            let mut out = Entry {
                name: [0; 255],
                name_len: 0,
                cluster: entry.first_cluster() & 0x0FFF_FFFF,
                size: entry.file_size,
                is_dir: entry.is_directory(),
                attr_ro: entry.attr & attr::READ_ONLY != 0,
            };
            if lfn_len > 0 && calculate_checksum(&entry.name) == lfn_checksum {
                // UTF-16 → UTF-8, lossy on lone surrogates (the
                // built-in `from_utf16_lossy` shape).
                let mut n = 0usize;
                let mut i = 0usize;
                while i < lfn_len && n < 255 {
                    let unit = lfn[i];
                    let ch = if (0xD800..0xDC00).contains(&unit)
                        && i + 1 < lfn_len
                        && (0xDC00..0xE000).contains(&lfn[i + 1])
                    {
                        i += 1;
                        0x10000 + ((u32::from(unit) - 0xD800) << 10) + (u32::from(lfn[i]) - 0xDC00)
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
            } else {
                // 8.3 short name, space-trimmed (built-in rule).
                let mut n = 0usize;
                let mut name_len = 8;
                while name_len > 0 && entry.name[name_len - 1] == b' ' {
                    name_len -= 1;
                }
                // 0x05 first byte is the Kanji 0xE5 escape.
                for (i, &b) in entry.name[..name_len].iter().enumerate() {
                    out.name[n] = if i == 0 && b == 0x05 { 0xE5 } else { b };
                    n += 1;
                }
                let mut ext_len = 3;
                while ext_len > 0 && entry.name[8 + ext_len - 1] == b' ' {
                    ext_len -= 1;
                }
                if ext_len > 0 {
                    out.name[n] = b'.';
                    n += 1;
                    out.name[n..n + ext_len].copy_from_slice(&entry.name[8..8 + ext_len]);
                    n += ext_len;
                }
                out.name_len = n;
            }
            lfn_len = 0;
            if !visit(&out) {
                return Ok(());
            }
        }
        if cluster == 0 {
            return Ok(());
        }
        hops += 1;
        if hops > slot.total_clusters.load(Ordering::Acquire) + 2 {
            return Err(EIO);
        }
        match next_cluster(slot, cluster)? {
            Some(next) => cluster = next,
            None => return Ok(()),
        }
    }
}

fn mode_of(slot: &Slot, is_dir: bool, attr_ro: bool) -> u32 {
    // `fat_make_mode` without showexec: 0777, ATTR_RO clears write
    // (dirs keep it unless rodir), then the matching mask.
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
    let (node, is_dir, size, attr_ro) = if parent == 0 && name_len == 0 {
        let root = slot.root_cluster.load(Ordering::Acquire);
        (encode_node(root, 0, true), true, 0, false)
    } else {
        if name_len == 0 || name_len > 255 {
            return EINVAL;
        }
        // SAFETY: kernel promises the range.
        let name = unsafe { core::slice::from_raw_parts(name, name_len) };
        let (dir_cluster, _, parent_is_dir) = decode_node(parent);
        if !parent_is_dir {
            return ENOTDIR;
        }
        let mut found: Option<(u64, bool, u32, bool)> = None;
        let scan = scan_dir(slot, dir_cluster, |entry| {
            if entry.name[..entry.name_len].eq_ignore_ascii_case(name) {
                found = Some((
                    encode_node(entry.cluster, entry.size, entry.is_dir),
                    entry.is_dir,
                    entry.size,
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
    // SAFETY: out pointers checked, writable per contract.
    unsafe {
        out_node.write(node);
        out_kind.write(if is_dir { 4 } else { 8 });
        out_ino.write((node >> 36) + 2);
        out_size.write(u64::from(size));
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
    let (dir_cluster, _, is_dir) = decode_node(dir);
    if !is_dir {
        return ENOTDIR;
    }
    let mut ordinal = 0u64;
    let mut result: Option<([u8; 255], usize, u32, u64)> = None;
    let scan = scan_dir(slot, dir_cluster, |entry| {
        let name = &entry.name[..entry.name_len];
        if name == b"." || name == b".." || name.contains(&b'/') {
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
    let (mut cluster, size, is_dir) = decode_node(node);
    if is_dir {
        return EISDIR;
    }
    if len == 0 || offset >= u64::from(size) {
        // SAFETY: checked non-null.
        unsafe { out_read.write(0) };
        return 0;
    }
    let want = (len as u64).min(u64::from(size) - offset) as usize;
    // SAFETY: `buf` names `len >= want` writable bytes.
    let out = unsafe { core::slice::from_raw_parts_mut(buf, want) };
    let cluster_bytes = slot.cluster_bytes();
    // Walk to the cluster holding `offset`.
    let mut skip = offset / cluster_bytes;
    let mut hops = 0u32;
    while skip > 0 {
        if cluster < 2 {
            return EIO;
        }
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
        if hops > slot.total_clusters.load(Ordering::Acquire) + 2 {
            return EIO;
        }
    }
    let mut done = 0usize;
    let mut within = (offset % cluster_bytes) as usize;
    while done < want {
        if cluster < 2 {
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
            match next_cluster(slot, cluster) {
                Ok(Some(next)) => cluster = next,
                Ok(None) => break,
                Err(rc) => return rc,
            }
            hops += 1;
            if hops > slot.total_clusters.load(Ordering::Acquire) + 2 {
                return EIO;
            }
        }
    }
    // SAFETY: checked.
    unsafe { out_read.write(done) };
    0
}

extern "C" fn release(instance: u64, node: u64) -> i32 {
    let Some(slot) = lookup_slot(instance) else {
        return EINVAL;
    };
    let (cluster, _, _) = decode_node(node);
    if cluster != 0 && cluster >= slot.total_clusters.load(Ordering::Acquire) + 2 {
        return EINVAL;
    }
    0
}
