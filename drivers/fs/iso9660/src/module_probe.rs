// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Loadable ISO 9660 frontend (module build only, issue #3978).
//!
//! Registers the `iso9660` type on load through `narf_fs_register2`
//! (Linux `register_filesystem`, `fs/filesystems.c:99`) and removes
//! it on unload. ISO 9660 is read-only by design (ECMA-119), so the
//! phase-2a node table is the whole datapath: mount walks the
//! volume-descriptor sequence to the PVD exactly as the built-in
//! volume does, and `lookup`/`readdir`/`read` serve the ECMA-119
//! directory records (no Rock Ridge/Joliet, matching the built-in
//! driver's stated gap). The type registers `FLAG_READ_ONLY`;
//! writes refuse kernel-side `-EROFS`. Root mounts are never
//! candidates and there is no `fs-iso9660` autoload: the `.ko` must
//! be loaded before `mount(2)`.
//!
//! Nothing allocates at load: instances live in a fixed slot table
//! claimed at mount time, generation-stamped so a stale handle is
//! refused, never aliased. Node handles pack `(extent, length,
//! is_dir)` — extents are contiguous (ECMA-119 §6.5.1), so the
//! handle is stable for the mount and `release` only validates.
//! The descriptor/record decoders are the built-in driver's own
//! (`descriptor.rs`/`dir.rs`), so the builds cannot drift.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::descriptor::{vd_type, PrimaryVolumeDescriptor, STANDARD_IDENTIFIER};
use crate::dir::{flags, read_directory_record, DirectoryRecord};
use crate::SECTOR_SIZE;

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
const MAX_INSTANCES: usize = 8;
/// Bound on one directory scan (a corrupt `data_length` cannot
/// walk the disc forever).
const MAX_DIR_BYTES: u32 = 64 * 1024 * 1024;

const FREE: u32 = 0;
const LIVE: u32 = 1;
const BUSY: u32 = 2;

struct Slot {
    state: AtomicU32,
    generation: AtomicU32,
    dev: AtomicU64,
    lba_size: AtomicU32,
    root_extent: AtomicU32,
    root_len: AtomicU32,
    vol_blocks: AtomicU32,
    uid: AtomicU32,
    gid: AtomicU32,
    fmode: AtomicU32,
    dmode: AtomicU32,
}

impl Slot {
    const fn new() -> Self {
        Self {
            state: AtomicU32::new(FREE),
            generation: AtomicU32::new(0),
            dev: AtomicU64::new(0),
            lba_size: AtomicU32::new(0),
            root_extent: AtomicU32::new(0),
            root_len: AtomicU32::new(0),
            vol_blocks: AtomicU32::new(0),
            uid: AtomicU32::new(0),
            gid: AtomicU32::new(0),
            fmode: AtomicU32::new(0o555),
            dmode: AtomicU32::new(0o555),
        }
    }
}

static SLOTS: [Slot; MAX_INSTANCES] = [const { Slot::new() }; MAX_INSTANCES];

fn encode_instance(slot: usize, generation: u32) -> u64 {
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

/// Node handle: extent in the high half, `data_length` (31 bits)
/// plus the directory bit in the low half. A length at or past
/// 2^31 is refused at lookup rather than truncated.
fn encode_node(extent: u32, len: u32, is_dir: bool) -> Option<u64> {
    if len >= (1 << 31) {
        return None;
    }
    Some((u64::from(extent) << 32) | u64::from(len) | if is_dir { 1 << 31 } else { 0 })
}

fn decode_node(node: u64) -> (u32, u32, bool) {
    (
        (node >> 32) as u32,
        (node & 0x7FFF_FFFF) as u32,
        node & (1 << 31) != 0,
    )
}

pub fn register() -> i32 {
    // SAFETY: name is a live byte string; callbacks are `extern "C"`
    // fns in this module, unregistered in `exit` before unmap; live
    // mounts pin the module kernel-side.
    unsafe {
        narf_fs_register2(
            b"iso9660".as_ptr(),
            7,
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
    unsafe { narf_fs_unregister(b"iso9660".as_ptr(), 7) };
}

struct Opts {
    uid: u32,
    gid: u32,
    fmode: u32,
    dmode: u32,
}

/// `isofs_parse_param` subset the module honours, mirroring
/// `mount_opts::parse`: uid/gid/mode/dmode acted on, the
/// accepted-but-unmodelled names accepted, anything else `-EINVAL`.
fn parse_opts(options: &[u8]) -> Option<Opts> {
    let mut opts = Opts {
        uid: 0,
        gid: 0,
        fmode: 0o555,
        dmode: 0o555,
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
            | b"nolazytime" | b"mand" | b"nomand" | b"silent" | b"loud" | b"source" | b"norock"
            | b"nojoliet" | b"unhide" | b"hide" | b"showassoc" | b"cruft" | b"utf8"
            | b"overriderockperm" | b"nocompress" => {
                if value.is_some() && !matches!(key, b"source") {
                    return None;
                }
            }
            b"uid" => opts.uid = parse_uint(value?)?,
            b"gid" => opts.gid = parse_uint(value?)?,
            b"mode" => opts.fmode = parse_uint(value?)? & 0o7777,
            b"dmode" => opts.dmode = parse_uint(value?)? & 0o7777,
            b"session" | b"sbsector" | b"block" => {
                parse_uint(value?)?;
            }
            b"iocharset" | b"conv" => {
                value.filter(|v| !v.is_empty())?;
            }
            b"map" => match value? {
                b"normal" | b"off" | b"acorn" | b"n" | b"o" | b"a" => {}
                _ => return None,
            },
            b"check" => match value? {
                b"relaxed" | b"strict" | b"r" | b"s" => {}
                _ => return None,
            },
            _ => return None,
        }
    }
    Some(opts)
}

/// Base-0 unsigned (`fsparam_u32`): `0x` hex, leading `0` octal.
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
        let digit = (b as char).to_digit(radix)?;
        value = value.checked_mul(radix)?.checked_add(digit)?;
    }
    Some(value)
}

fn read_covering(dev: u64, lba_size: u32, offset: u64, buf: &mut [u8; 4096]) -> Result<usize, i32> {
    let lba = offset / u64::from(lba_size);
    // SAFETY: `buf` names `lba_size` writable bytes (caller checked
    // `lba_size <= 4096`); the export writes `count * lba_size`.
    let rc = unsafe { narf_fs_blk_read(dev, lba, 1, buf.as_mut_ptr(), lba_size as usize) };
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
    _uid: u32,
    _gid: u32,
    _umask: u16,
    _read_only: u8,
    out_instance: *mut u64,
) -> i32 {
    if source.is_null() || out_instance.is_null() || (options.is_null() && options_len != 0) {
        return EINVAL;
    }
    // SAFETY: kernel promises the byte ranges for the call.
    let source = unsafe { core::slice::from_raw_parts(source, source_len) };
    let options = if options_len == 0 {
        &[][..]
    } else {
        // SAFETY: as above.
        unsafe { core::slice::from_raw_parts(options, options_len) }
    };
    let Some(opts) = parse_opts(options) else {
        return EINVAL;
    };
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
        // SAFETY: this mount's own handle.
        unsafe { narf_fs_blk_close(dev) };
        rc
    };
    let (mut lba_size, mut capacity) = (0u32, 0u64);
    // SAFETY: writable local storage.
    let rc = unsafe { narf_fs_blk_geometry(dev, &mut lba_size, &mut capacity) };
    if rc != 0 {
        return fail(rc);
    }
    // "Logical zone size < hardware blocksize": a disk's blocks may not be
    // above the volume's.
    if !lba_size.is_power_of_two() || !(512..=2048).contains(&lba_size) {
        return fail(EINVAL);
    }
    // Walk the VD sequence from sector 16 (ECMA-119 §8), as the
    // built-in mount does; a malformed image cannot loop forever.
    let mut pvd: Option<PrimaryVolumeDescriptor> = None;
    let mut sector_buf = [0u8; SECTOR_SIZE];
    let mut sector: u64 = 16;
    loop {
        if sector >= 16 + 1024 {
            break;
        }
        let mut done = 0usize;
        while done < SECTOR_SIZE {
            let mut buf = [0u8; 4096];
            let within = match read_covering(
                dev,
                lba_size,
                sector * SECTOR_SIZE as u64 + done as u64,
                &mut buf,
            ) {
                Ok(w) => w,
                Err(rc) => return fail(rc),
            };
            let take = (lba_size as usize - within).min(SECTOR_SIZE - done);
            sector_buf[done..done + take].copy_from_slice(&buf[within..within + take]);
            done += take;
        }
        if sector_buf[1..6] != STANDARD_IDENTIFIER {
            return fail(EINVAL);
        }
        match sector_buf[0] {
            vd_type::PRIMARY => {
                // SAFETY: PVD is `repr(C, packed)`, exactly one
                // sector, layout matches §8.4.
                pvd = Some(unsafe {
                    core::ptr::read_unaligned(sector_buf.as_ptr() as *const PrimaryVolumeDescriptor)
                });
            }
            vd_type::TERMINATOR => break,
            _ => {}
        }
        sector += 1;
    }
    let Some(pvd) = pvd else {
        return fail(EINVAL);
    };
    if pvd.logical_block_size_le() as usize != SECTOR_SIZE {
        return fail(EINVAL);
    }
    let root = read_directory_record(&pvd.root_directory_record, 0);
    if !root.is_directory() || root.data_length_le() == 0 {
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
        slot.root_extent.store(
            root.extent_lba_le() + u32::from(root.extended_attribute_record_length),
            Ordering::Release,
        );
        slot.root_len
            .store(root.data_length_le(), Ordering::Release);
        slot.vol_blocks
            .store(pvd.volume_space_size_le(), Ordering::Release);
        slot.uid.store(opts.uid, Ordering::Release);
        slot.gid.store(opts.gid, Ordering::Release);
        slot.fmode.store(opts.fmode, Ordering::Release);
        slot.dmode.store(opts.dmode, Ordering::Release);
        slot.state.store(LIVE, Ordering::Release);
        // SAFETY: writable `u64` out-slot per contract.
        unsafe { out_instance.write(encode_instance(idx, generation)) };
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
        // SAFETY: this instance's handle, closed once (CAS admits
        // exactly one unmount).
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
    // `isofs_statfs`: logical block, volume space, no free/files.
    let slots: [u64; 8] = [
        SECTOR_SIZE as u64,
        u64::from(slot.vol_blocks.load(Ordering::Acquire)),
        0,
        0,
        0,
        0,
        255,
        SECTOR_SIZE as u64,
    ];
    // SAFETY: eight writable `u64` slots per contract.
    unsafe { core::ptr::copy_nonoverlapping(slots.as_ptr(), out, slots.len()) };
    0
}

extern "C" fn syncfs(instance: u64) -> i32 {
    let Some(slot) = lookup_slot(instance) else {
        return EINVAL;
    };
    // SAFETY: live instance's handle.
    unsafe { narf_fs_blk_flush(slot.dev.load(Ordering::Acquire)) }
}

extern "C" fn remount(instance: u64, options: *const u8, options_len: usize) -> i32 {
    if lookup_slot(instance).is_none() || (options.is_null() && options_len != 0) {
        return EINVAL;
    }
    let options = if options_len == 0 {
        &[][..]
    } else {
        // SAFETY: kernel promises the byte range.
        unsafe { core::slice::from_raw_parts(options, options_len) }
    };
    if parse_opts(options).is_some() {
        0
    } else {
        EINVAL
    }
}

/// One live directory entry as scanned.
struct Entry {
    record: DirectoryRecord,
    name: [u8; 255],
    name_len: usize,
}

/// Scan a directory extent in on-disk order, calling `visit` for
/// each live entry (`.`/`..` included; callers filter) until it
/// returns `false`. Records never cross a sector (§9.1.1): a zero
/// length byte skips to the next sector.
fn scan_dir(
    slot: &Slot,
    extent: u32,
    len: u32,
    mut visit: impl FnMut(&Entry) -> bool,
) -> Result<(), i32> {
    if len > MAX_DIR_BYTES {
        return Err(EIO);
    }
    let mut sector_buf = [0u8; SECTOR_SIZE];
    let sectors = len.div_ceil(SECTOR_SIZE as u32);
    for s in 0..sectors {
        read_bytes(
            slot,
            (u64::from(extent) + u64::from(s)) * SECTOR_SIZE as u64,
            &mut sector_buf,
        )?;
        let limit = (len - s * SECTOR_SIZE as u32).min(SECTOR_SIZE as u32) as usize;
        let mut offset = 0usize;
        while offset < limit {
            let rec_len = sector_buf[offset] as usize;
            if rec_len == 0 {
                break;
            }
            if rec_len < 33 || offset + rec_len > limit {
                return Err(EIO);
            }
            let record = read_directory_record(&sector_buf, offset);
            let id_len = record.file_identifier_length as usize;
            if 33 + id_len > rec_len {
                return Err(EIO);
            }
            let id = &sector_buf[offset + 33..offset + 33 + id_len];
            let mut entry = Entry {
                record,
                name: [0; 255],
                name_len: 0,
            };
            decode_name(id, &mut entry.name, &mut entry.name_len);
            offset += rec_len;
            if !visit(&entry) {
                return Ok(());
            }
        }
    }
    Ok(())
}

/// ECMA-119 §7.6 identifier → visible name: drop `;version` and a
/// trailing `.`; `0x00`/`0x01` are `.`/`..` (§9.1.11.1).
fn decode_name(id: &[u8], out: &mut [u8; 255], out_len: &mut usize) {
    if id.len() == 1 && id[0] <= 1 {
        out[0] = b'.';
        *out_len = 1 + usize::from(id[0]);
        if id[0] == 1 {
            out[1] = b'.';
        }
        return;
    }
    let mut n = 0usize;
    for &b in id {
        if b == b';' || n == out.len() {
            break;
        }
        out[n] = b;
        n += 1;
    }
    if n > 0 && out[n - 1] == b'.' {
        n -= 1;
    }
    *out_len = n;
}

fn entry_node(entry: &Entry) -> Option<u64> {
    let record = &entry.record;
    if record.file_flags & flags::MULTI_EXTENT != 0 {
        // Multi-extent files are not served by either build's
        // single-extent node; refuse rather than truncate.
        return None;
    }
    encode_node(
        record.extent_lba_le() + u32::from(record.extended_attribute_record_length),
        record.data_length_le(),
        record.is_directory(),
    )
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
    let (node, is_dir, size) = if parent == 0 && name_len == 0 {
        let extent = slot.root_extent.load(Ordering::Acquire);
        let len = slot.root_len.load(Ordering::Acquire);
        match encode_node(extent, len, true) {
            Some(node) => (node, true, len),
            None => return EIO,
        }
    } else {
        if name_len == 0 || name_len > 255 {
            return EINVAL;
        }
        // SAFETY: kernel promises `name_len` readable bytes.
        let name = unsafe { core::slice::from_raw_parts(name, name_len) };
        let (extent, len, parent_is_dir) = decode_node(parent);
        if !parent_is_dir {
            return ENOTDIR;
        }
        let mut found: Option<(u64, bool, u32)> = None;
        let scan = scan_dir(slot, extent, len, |entry| {
            let entry_name = &entry.name[..entry.name_len];
            if entry_name.eq_ignore_ascii_case(name) {
                if let Some(node) = entry_node(entry) {
                    found = Some((
                        node,
                        entry.record.is_directory(),
                        entry.record.data_length_le(),
                    ));
                }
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
    // SAFETY: out pointers checked non-null, writable per contract.
    unsafe {
        out_node.write(node);
        out_kind.write(if is_dir { 4 } else { 8 });
        out_ino.write(node >> 32);
        out_size.write(u64::from(size));
        out_perms.write(if is_dir {
            slot.dmode.load(Ordering::Acquire)
        } else {
            slot.fmode.load(Ordering::Acquire)
        });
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
    let (extent, len, is_dir) = decode_node(dir);
    if !is_dir {
        return ENOTDIR;
    }
    let mut ordinal = 0u64;
    let mut result: Option<([u8; 255], usize, u32, u64)> = None;
    let scan = scan_dir(slot, extent, len, |entry| {
        let name = &entry.name[..entry.name_len];
        if name == b"." || name == b".." || name.contains(&b'/') || entry_node(entry).is_none() {
            return true;
        }
        if ordinal == cursor {
            result = Some((
                entry.name,
                entry.name_len,
                if entry.record.is_directory() { 4 } else { 8 },
                u64::from(entry.record.extent_lba_le()),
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
    // SAFETY: `name_buf` names `name_cap >= name_len` writable
    // bytes; out pointers writable per contract.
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
    let (extent, size, is_dir) = decode_node(node);
    if is_dir {
        return EISDIR;
    }
    if len == 0 || offset >= u64::from(size) {
        // SAFETY: `out_read` checked non-null.
        unsafe { out_read.write(0) };
        return 0;
    }
    let want = (len as u64).min(u64::from(size) - offset) as usize;
    // SAFETY: `buf` names `len >= want` writable bytes.
    let out = unsafe { core::slice::from_raw_parts_mut(buf, want) };
    match read_bytes(slot, u64::from(extent) * SECTOR_SIZE as u64 + offset, out) {
        Ok(()) => {
            // SAFETY: as above.
            unsafe { out_read.write(want) };
            0
        }
        Err(rc) => rc,
    }
}

extern "C" fn release(instance: u64, node: u64) -> i32 {
    // Handles are packed extents minted statelessly; validate the
    // instance generation and that the extent is on the volume.
    let Some(slot) = lookup_slot(instance) else {
        return EINVAL;
    };
    if (node >> 32) as u32 >= slot.vol_blocks.load(Ordering::Acquire) && node >> 32 != 0 {
        return EINVAL;
    }
    0
}
