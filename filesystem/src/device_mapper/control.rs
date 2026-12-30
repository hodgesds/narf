// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: drivers/md/dm-ioctl.c,
// include/uapi/linux/dm-ioctl.h, v6.8.
// Linux kernel credits: see LICENSES.md.

//! `/dev/mapper/control`: the device-mapper ioctls.
//!
//! Every command takes a `struct dm_ioctl` ([`HEADER`] bytes) followed by a
//! data area the caller sized. The header selects a device by name, uuid or
//! number; the data area carries target specs, strings or messages in, and
//! listings and status out. Output that does not fit sets
//! [`BUFFER_FULL`] and the caller retries with a larger area.

use super::*;
use crate::{IoctlContext, Mode, Stat};
use core::sync::atomic::AtomicBool;
use narf_block::dm::{self, StatusType, TableBuilder};
use narf_block::dm_crypt::errno;
use narf_lib::tcb_arena::TcbArc;
use zeroize::{Zeroize, Zeroizing};

/// `sizeof(struct dm_ioctl)`: where the data area starts.
pub(super) const HEADER: usize = 312;
/// `offsetof(struct dm_ioctl, data)`: the least a request holds, and what a
/// reply without data returns.
pub(super) const FIXED: usize = 305;
/// The largest request. Linux allows a gigabyte; this holds a table of some
/// ten thousand targets.
pub(super) const MAX_REQUEST: usize = 1024 * 1024;
/// `sizeof(struct dm_target_spec)`.
const SPEC: usize = 40;

/// The interface version, Linux v6.8's.
const VERSION: [u32; 3] = [4, 48, 0];

// `param->flags`.
pub(super) const READONLY: u32 = 1;
pub(super) const SUSPENDED: u32 = 1 << 1;
// libdevmapper sets this historical private bit before every request and
// interprets the echoed bit as dm_info.exists. Linux leaves it untouched.
#[cfg(feature = "kernel-test")]
pub(super) const EXISTS: u32 = 1 << 2;
pub(super) const PERSISTENT: u32 = 1 << 3;
pub(super) const STATUS_TABLE: u32 = 1 << 4;
pub(super) const ACTIVE: u32 = 1 << 5;
pub(super) const INACTIVE: u32 = 1 << 6;
pub(super) const BUFFER_FULL: u32 = 1 << 8;
pub(super) const SKIP_LOCKFS: u32 = 1 << 10;
pub(super) const NOFLUSH: u32 = 1 << 11;
pub(super) const QUERY_INACTIVE: u32 = 1 << 12;
pub(super) const UEVENT_GENERATED: u32 = 1 << 13;
pub(super) const UUID_FLAG: u32 = 1 << 14;
pub(super) const SECURE: u32 = 1 << 15;
pub(super) const DATA_OUT: u32 = 1 << 16;
pub(super) const DEFERRED: u32 = 1 << 17;
const INTERNAL_SUSPEND: u32 = 1 << 18;
const IMA_MEASUREMENT: u32 = 1 << 19;

// Commands (`_IOC_NR`).
pub(super) const VERSION_CMD: u8 = 0;
pub(super) const REMOVE_ALL: u8 = 1;
pub(super) const LIST_DEVICES: u8 = 2;
pub(super) const DEV_CREATE: u8 = 3;
pub(super) const DEV_REMOVE: u8 = 4;
pub(super) const DEV_RENAME: u8 = 5;
pub(super) const DEV_SUSPEND: u8 = 6;
pub(super) const DEV_STATUS: u8 = 7;
pub(super) const DEV_WAIT: u8 = 8;
pub(super) const TABLE_LOAD: u8 = 9;
pub(super) const TABLE_CLEAR: u8 = 10;
pub(super) const TABLE_DEPS: u8 = 11;
pub(super) const TABLE_STATUS: u8 = 12;
pub(super) const LIST_VERSIONS: u8 = 13;
pub(super) const TARGET_MSG: u8 = 14;
pub(super) const SET_GEOMETRY: u8 = 15;
pub(super) const ARM_POLL: u8 = 16;
pub(super) const TARGET_VERSION: u8 = 17;

/// The commands that ignore the data area (`IOCTL_FLAGS_NO_PARAMS`).
fn takes_no_data(cmd: u8) -> bool {
    matches!(
        cmd,
        REMOVE_ALL | DEV_CREATE | DEV_REMOVE | DEV_SUSPEND | DEV_STATUS | TABLE_CLEAR | ARM_POLL
    )
}

pub(super) fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}
pub(super) fn u64_at(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}
pub(super) fn put32(b: &mut [u8], i: usize, v: u32) {
    b[i..i + 4].copy_from_slice(&v.to_le_bytes());
}
pub(super) fn put64(b: &mut [u8], i: usize, v: u64) {
    b[i..i + 8].copy_from_slice(&v.to_le_bytes());
}
/// The bytes of a C string field, up to its NUL or its end.
fn field(b: &[u8]) -> &[u8] {
    b.split(|c| *c == 0).next().unwrap_or_default()
}
pub(super) fn cstr(b: &[u8]) -> Result<&str, FsError> {
    let n = b.iter().position(|b| *b == 0).ok_or(FsError::InvalidData)?;
    core::str::from_utf8(&b[..n]).map_err(|_| FsError::InvalidData)
}
pub(super) fn text_field(b: &mut [u8], i: usize, len: usize, s: &str) {
    b[i..i + len].fill(0);
    b[i..i + s.len()].copy_from_slice(s.as_bytes());
}
const fn align8(n: usize) -> usize {
    n.next_multiple_of(8)
}

const NAME: core::ops::Range<usize> = 48..48 + MAX_NAME;
const UUID: core::ops::Range<usize> = 176..176 + MAX_UUID;

/// The error an errno of the block layer's targets is returned as.
fn errno_error(errno: i32) -> FsError {
    match errno {
        errno::ENOENT => FsError::NotFound,
        errno::E2BIG => FsError::ArgumentListTooLong,
        errno::ENOMEM => FsError::OutOfMemory,
        errno::ENODEV => FsError::NoDevice,
        errno::EROFS => FsError::ReadOnly,
        errno::EACCES => FsError::PermissionDenied,
        _ => FsError::InvalidData,
    }
}

/// `find_device`: the mapping a request names. One selector only.
fn find(b: &[u8]) -> Result<TcbArc<Mapping>, FsError> {
    let name = cstr(&b[NAME])?;
    let uuid = cstr(&b[UUID])?;
    let dev = u64_at(b, 40);
    if [!name.is_empty(), !uuid.is_empty(), dev != 0]
        .iter()
        .filter(|given| **given)
        .count()
        != 1
    {
        return Err(FsError::NoDeviceAddress);
    }
    DEVICES
        .lock()
        .iter()
        .find(|m| {
            let md = m.metadata.lock();
            if !uuid.is_empty() {
                md.uuid == uuid
            } else if !name.is_empty() {
                md.name == name
            } else {
                m.dev() == dev
            }
        })
        .cloned()
        .ok_or(FsError::NoDeviceAddress)
}

/// `__dev_status`, and the mapping's name and uuid.
fn snapshot(map: &Mapping, b: &mut [u8]) {
    let query_inactive = u32_at(b, 28) & QUERY_INACTIVE != 0;
    let mut flags = u32_at(b, 28) & !(SUSPENDED | READONLY | ACTIVE | INTERNAL_SUSPEND | INACTIVE);
    if map.live.is_suspended() {
        flags |= SUSPENDED;
    }
    let mut targets = 0;
    if let Some(table) = map.live.table() {
        flags |= ACTIVE;
        if !query_inactive {
            targets = table.target_count();
            if live::read_only(&table) {
                flags |= READONLY;
            }
        }
    }
    let md = map.metadata.lock();
    if md.deferred_remove {
        flags |= DEFERRED;
    }
    if let Some(table) = &md.inactive {
        flags |= INACTIVE;
        if query_inactive {
            targets = table.target_count();
            if table.is_read_only() {
                flags |= READONLY;
            }
        }
    }
    put32(b, 20, targets as u32);
    put32(b, 24, map.open_count());
    put32(b, 28, flags);
    put32(b, 32, map.live.event_nr());
    put64(b, 40, map.dev());
    name_reply(&md, b);
}

/// The name and uuid `__find_device_hash_cell` fills in.
fn name_reply(md: &Metadata, b: &mut [u8]) {
    text_field(b, 48, MAX_NAME, &md.name);
    text_field(b, 176, MAX_UUID, &md.uuid);
}

fn set_flag(b: &mut [u8], flag: u32) {
    let flags = u32_at(b, 28);
    put32(b, 28, flags | flag);
}

/// `get_result_buffer`: point `data_start` at the output area and return
/// its start and length.
fn result_area(b: &mut [u8], size: usize) -> (usize, usize) {
    let start = HEADER.min(size);
    put32(b, 16, start as u32);
    b[start..].zeroize();
    (start, size - start)
}

/// Reply with `body`, or with [`BUFFER_FULL`] when the caller left no room.
fn reply(b: &mut [u8], size: usize, body: &[u8]) {
    let (start, room) = result_area(b, size);
    if room < body.len() {
        set_flag(b, BUFFER_FULL);
        return;
    }
    b[start..start + body.len()].copy_from_slice(body);
    put32(b, 12, (start + body.len()) as u32);
}

/// The table a query is about (`dm_get_live_or_inactive_table`).
fn selected_table(map: &Mapping, b: &[u8]) -> Option<Arc<Table>> {
    if u32_at(b, 28) & QUERY_INACTIVE != 0 {
        map.metadata.lock().inactive.clone()
    } else {
        map.live.table()
    }
}

/// The input string at `data_start`, which must lie in the data area and
/// end there (`invalid_str`).
fn input_string(b: &[u8], size: usize) -> Result<&str, FsError> {
    let start = u32_at(b, 16) as usize;
    if start < FIXED {
        return Err(FsError::InvalidData);
    }
    cstr(b.get(start..size).ok_or(FsError::InvalidData)?)
}

/// Mapped devices that may lie on one another above and below a table.
/// Requests, and what is asked of a device, go through them by recursion.
pub(super) const MAX_STACK: usize = 16;

/// The registry names of the devices in both of `map`'s tables.
fn devices_below(map: &Mapping) -> Vec<&'static str> {
    let inactive = map.metadata.lock().inactive.clone();
    [map.live.table(), inactive]
        .iter()
        .flatten()
        .flat_map(|table| table.devices().iter().map(|d| d.name))
        .collect()
}

/// Levels of mapped devices stacked on the device `name`.
fn levels_above(name: &'static str) -> usize {
    let maps = super::mappings();
    let mut level = vec![name];
    for levels in 0..MAX_STACK {
        let above: Vec<_> = maps
            .iter()
            .filter(|map| devices_below(map).iter().any(|name| level.contains(name)))
            .map(|map| map.registry_name)
            .collect();
        if above.is_empty() {
            return levels;
        }
        level = above;
    }
    MAX_STACK
}

/// Whether `name` is the device `forbidden`, or is stacked on it through
/// mapped devices, or on more than `max` levels of them. A mapping over
/// itself would recurse without end.
fn maps_onto(name: &'static str, forbidden: &str, max: usize) -> bool {
    let mut level = vec![name];
    for _ in 0..=max {
        if level.contains(&forbidden) {
            return true;
        }
        let mut below = Vec::new();
        for map in level.iter().filter_map(|name| mapping(name)) {
            below.extend(devices_below(&map));
        }
        if below.is_empty() {
            return false;
        }
        below.sort_unstable();
        below.dedup();
        level = below;
    }
    true
}

/// `dm_get_device`: the device `path` names, opened for `map`'s new table.
/// The mapping's other table shares its handle, so a device counts one
/// opener per mapping (`dm_get_table_device`).
fn table_device(map: &Mapping, path: &str, read_only: bool) -> Result<TcbArc<TableDevice>, i32> {
    let (entry, devt) = backing(path).map_err(|_| errno::ENODEV)?;
    let levels = MAX_STACK - levels_above(map.registry_name);
    if maps_onto(entry.name, map.registry_name, levels) {
        return Err(errno::EINVAL);
    }
    if !read_only
        && (entry.dev.is_read_only() || !narf_block::disk_policy::write_allowed(map.registry_name))
    {
        return Err(errno::EROFS);
    }
    let inactive = map.metadata.lock().inactive.clone();
    let known = [map.live.table(), inactive]
        .iter()
        .flatten()
        .find_map(|table| {
            table
                .devices()
                .iter()
                .find(|d| d.id == entry.dev_id && d.devt == devt)
                .cloned()
        });
    Ok(known.unwrap_or_else(|| TableDevice::new(entry.dev, entry.name, devt, entry.dev_id)))
}

fn log_table_error(map: &Mapping, error: &dm::TableError) {
    use core::fmt::Write as _;
    let _ = writeln!(
        narf_console::Writer,
        "device-mapper: table: {MAJOR}:{}: {error}",
        map.minor
    );
}

/// `populate_table`: build the table a request describes. Each spec's
/// `next` counts from the spec itself, and no spec may start inside the
/// previous one's parameters.
pub(super) fn build_table(map: &Mapping, b: &[u8], size: usize) -> Result<Table, FsError> {
    let read_only = u32_at(b, 28) & READONLY != 0;
    let lookup = |path: &str| table_device(map, path, read_only);
    let refused = |error: dm::TableError| {
        log_table_error(map, &error);
        errno_error(error.errno)
    };
    let mut builder = TableBuilder::new(read_only, &lookup);
    let mut at = 0usize;
    let mut next = u32_at(b, 16) as usize;
    let mut min_size = HEADER;
    let b = &b[..size];
    for _ in 0..u32_at(b, 20) {
        if next < min_size || next % 8 != 0 {
            return Err(FsError::InvalidData);
        }
        at = at.checked_add(next).ok_or(FsError::InvalidData)?;
        let spec = b
            .get(at..)
            .filter(|spec| spec.len() > SPEC)
            .ok_or(FsError::InvalidData)?;
        let params = cstr(&spec[SPEC..])?;
        min_size = SPEC + params.len() + 1;
        next = u32_at(spec, 20) as usize;
        let kind = core::str::from_utf8(field(&spec[24..40])).map_err(|_| FsError::InvalidData)?;
        builder
            .add_target(kind, u64_at(spec, 0), u64_at(spec, 8), params)
            .map_err(refused)?;
    }
    builder.complete().map_err(refused)
}

fn table_load(b: &mut [u8], size: usize) -> Result<(), FsError> {
    let map = find(b)?;
    // The boot root's table is the kernel's own, never the installed
    // system's to replace.
    if map.is_boot_root() {
        return Err(FsError::Busy);
    }
    let table = Arc::new(build_table(&map, b, size)?);
    b[FIXED..].zeroize();
    // Status never shows a volume key, so a crypt table read back and loaded
    // again carries a zero key: refuse to replace a live one's.
    if table.has_crypt() && map.live.table().is_some_and(|t| t.has_crypt()) {
        return Err(FsError::Busy);
    }
    let live = map.live.table();
    if let Some(ty) = live.as_ref().and_then(|t| t.immutable_type()) {
        // "can't replace immutable target type"
        if !table.may_replace(ty) {
            return Err(FsError::InvalidData);
        }
    }
    // `dm_setup_md_queue`: the first table is also checked against its
    // devices here; a later one when it is bound.
    if !map.metadata.lock().announced {
        table.calculate_limits().map_err(|error| {
            log_table_error(&map, &error);
            errno_error(error.errno)
        })?;
    }
    let (old, first) = {
        let mut md = map.metadata.lock();
        (
            md.inactive.replace(table),
            !core::mem::replace(&mut md.announced, true),
        )
    };
    drop(old);
    if first {
        // `add_disk`: the first load makes the disk known.
        crate::sysfs::dm_uevent(
            map.registry_name,
            crate::uevent::UeventAction::Add,
            0,
            false,
        );
    }
    snapshot(&map, b);
    Ok(())
}

/// `do_resume` once the device is suspended, if it had to be: switch to the
/// loaded table, if there is one, and let I/O through again. The caller
/// holds [`CONTROL`].
fn resume(map: &Mapping, b: &mut [u8]) -> Result<(), FsError> {
    let cookie = u32_at(b, 32);
    let mut resized = false;
    let table = map.metadata.lock().inactive.take();
    if let Some(table) = table {
        let old = map.live.sectors();
        let open = map.open_count() != 0;
        map.live.bind(table, open).map_err(|error| {
            log_table_error(map, &error);
            errno_error(error.errno)
        })?;
        live::issue_global_event();
        let new = map.live.sectors();
        resized = old != 0 && new != 0 && old != new;
        if old != new {
            map.metadata.lock().geometry = Geometry::default();
        }
        let knobs = narf_block::block_devices()
            .into_iter()
            .find(|d| d.name == map.registry_name)
            .map(|d| d.knobs);
        if let Some(knobs) = knobs {
            knobs.restack(&*map.live);
        }
        crate::sysfs::refresh_block_devices();
    }
    if map.live.is_suspended() {
        map.live.resume()?;
        if crate::sysfs::dm_uevent(
            map.registry_name,
            crate::uevent::UeventAction::Change,
            cookie,
            resized,
        ) {
            set_flag(b, UEVENT_GENERATED);
        }
    }
    snapshot(map, b);
    Ok(())
}

/// DM_DEV_SUSPEND (`dev_suspend`), which suspends or resumes. Its waits, for
/// the filesystem on top to be written back and for the requests in the
/// device to finish, hold only the mapping's own lock.
pub(super) async fn dev_suspend(b: &mut [u8]) -> Result<(), FsError> {
    validate(DEV_SUSPEND, b)?;
    put32(b, 12, FIXED as u32);
    let map = find(b)?;
    let flags = u32_at(b, 28);
    let suspend = flags & SUSPENDED != 0;
    // The kernel's own mapping of a mounted root: the tools that would
    // resume it may live on it.
    if suspend && map.is_boot_root() {
        return Err(FsError::Busy);
    }
    let _suspending = map.suspending.lock().await;
    let _control = loop {
        let control = CONTROL.lock().await;
        if map.live.is_removed() {
            return Err(FsError::NoDeviceAddress);
        }
        // A table may be loaded until the lock is held, and no table is
        // switched to with requests still in the old one.
        let stops = suspend || map.metadata.lock().inactive.is_some();
        if !stops || map.live.is_suspended() {
            break control;
        }
        drop(control);
        if flags & (NOFLUSH | SKIP_LOCKFS) == 0 {
            write_back(&map).await?;
        }
        map.live.suspend().await?;
    };
    if !suspend {
        return resume(&map, b);
    }
    snapshot(&map, b);
    Ok(())
}

fn dev_create(b: &mut [u8]) -> Result<(), FsError> {
    let name = cstr(&b[NAME])?.to_string();
    let uuid = cstr(&b[UUID])?.to_string();
    if !valid_name(&name) {
        return Err(FsError::InvalidData);
    }
    let persistent = (u32_at(b, 28) & PERSISTENT != 0).then(|| u64_at(b, 40));
    let live = LiveDevice::new();
    let map = publish(name, uuid, persistent, live, |name, live| {
        narf_block::register_block_device(name, live);
        Ok(())
    })?;
    crate::sysfs::refresh_block_devices();
    snapshot(&map, b);
    Ok(())
}

fn dev_remove(b: &mut [u8]) -> Result<(), FsError> {
    let map = find(b)?;
    name_reply(&map.metadata.lock(), b);
    if map.open_count() != 0 {
        if u32_at(b, 28) & DEFERRED == 0 {
            return Err(FsError::Busy);
        }
        map.metadata.lock().deferred_remove = true;
        return Ok(());
    }
    let cookie = u32_at(b, 32);
    let flags = u32_at(b, 28) & !DEFERRED;
    put32(b, 28, flags);
    if remove(&map, cookie) {
        set_flag(b, UEVENT_GENERATED);
    }
    Ok(())
}

/// Announce the removal of `map` and tear it down. Returns whether a uevent
/// went out.
fn remove(map: &TcbArc<Mapping>, cookie: u32) -> bool {
    let announced = map.metadata.lock().announced
        && crate::sysfs::dm_uevent(
            map.registry_name,
            crate::uevent::UeventAction::Remove,
            cookie,
            false,
        );
    teardown(map);
    announced
}

/// `dm_hash_remove_all`: remove every mapping nothing holds, over and over
/// while that frees others. With `mark`, flag the rest for deferred removal;
/// with `only_deferred`, touch only those so flagged.
fn remove_all(mark: bool, only_deferred: bool) {
    loop {
        let maps = super::mappings();
        let mut progress = false;
        for map in &maps {
            if only_deferred && !map.metadata.lock().deferred_remove {
                continue;
            }
            if map.open_count() == 0 {
                remove(map, 0);
                progress = true;
            } else if mark {
                map.metadata.lock().deferred_remove = true;
            }
        }
        if !progress {
            return;
        }
    }
}

/// Finish the deferred removals whose last holder is gone
/// (`dm_deferred_remove`). Returns whether any still waits.
pub(super) fn reap_deferred() -> bool {
    remove_all(false, true);
    DEVICES
        .lock()
        .iter()
        .any(|m| m.metadata.lock().deferred_remove)
}

/// How often a mapping waiting for its last close is looked at: nothing
/// reports the end of a mount or an open file to device-mapper.
const REAP_MS: u64 = 50;

/// Start the task that finishes deferred removals, unless one is running.
/// The caller holds [`CONTROL`]; the task gives up its claim under it.
fn start_reaper() {
    static RUNNING: AtomicBool = AtomicBool::new(false);
    if RUNNING.swap(true, Ordering::AcqRel) {
        return;
    }
    narf_scheduler::spawn(async {
        loop {
            narf_time::sleep_ms(REAP_MS).await;
            let _guard = CONTROL.lock().await;
            if !reap_deferred() {
                RUNNING.store(false, Ordering::Release);
                return;
            }
        }
    });
}

/// `dm_hash_rename`: a new name, or a uuid for a device without one.
fn dev_rename(b: &mut [u8], size: usize) -> Result<(), FsError> {
    let new = input_string(b, size)?.to_string();
    let uuid = u32_at(b, 28) & UUID_FLAG != 0;
    let max = if uuid { MAX_UUID } else { MAX_NAME };
    if new.is_empty() || new.len() >= max || (!uuid && !valid_name(&new)) {
        return Err(FsError::InvalidData);
    }
    let taken = DEVICES.lock().iter().any(|m| {
        let md = m.metadata.lock();
        if uuid {
            md.uuid == new
        } else {
            md.name == new
        }
    });
    if taken {
        return Err(FsError::Busy);
    }
    let map = find(b)?;
    let asked = field(&b[NAME]).to_vec();
    let (announced, names) = {
        let mut md = map.metadata.lock();
        let names = if !uuid {
            let new_name = new.clone();
            Some((core::mem::replace(&mut md.name, new), new_name))
        } else if md.uuid.is_empty() {
            md.uuid = new;
            None
        } else {
            // "Unable to change uuid"
            return Err(FsError::InvalidData);
        };
        (md.announced, names)
    };
    if let Some((old, new)) = &names {
        forget_mapper_links(map.registry_name, &[old, new]);
    }
    map.live.wake_table_event();
    crate::sysfs::refresh_block_devices();
    let cookie = u32_at(b, 32);
    if announced
        && crate::sysfs::dm_uevent(
            map.registry_name,
            crate::uevent::UeventAction::Change,
            cookie,
            false,
        )
    {
        set_flag(b, UEVENT_GENERATED);
    }
    snapshot(&map, b);
    // The reply keeps the name the caller gave.
    if !asked.is_empty() {
        b[NAME].fill(0);
        b[NAME][..asked.len()].copy_from_slice(&asked);
    }
    Ok(())
}

/// `DM_NAME_LIST_FLAG_HAS_UUID`.
const HAS_UUID: u32 = 1;
/// `DM_NAME_LIST_FLAG_DOESNT_HAVE_UUID`.
const DOESNT_HAVE_UUID: u32 = 2;

/// `list_devices`: `struct dm_name_list`s in name order, of the devices
/// whose name and uuid start with those given.
fn list_devices(b: &mut [u8], size: usize) {
    let uuids = u32_at(b, 28) & UUID_FLAG != 0;
    let mut maps = super::mappings();
    maps.retain(|m| {
        let md = m.metadata.lock();
        md.name.as_bytes().starts_with(field(&b[NAME]))
            && md.uuid.as_bytes().starts_with(field(&b[UUID]))
    });
    maps.sort_by_cached_key(|m| m.metadata.lock().name.clone());
    let mut body = Vec::new();
    let mut last = None;
    for map in &maps {
        let event_nr = map.live.event_nr();
        // As much as an entry can have, with the lock free.
        body.reserve(align8(12 + NAME.len() + 1) + 8 + align8(8 + UUID.len() + 1));
        let md = map.metadata.lock();
        let start = body.len();
        let event_at = start + align8(12 + md.name.len() + 1);
        let uuid_at = event_at + 8;
        let uuid = Some(&md.uuid).filter(|u| uuids && !u.is_empty());
        let end = uuid.map_or(uuid_at, |u| align8(uuid_at + u.len() + 1));
        body.resize(end, 0);
        put64(&mut body, start, map.dev());
        body[start + 12..start + 12 + md.name.len()].copy_from_slice(md.name.as_bytes());
        put32(&mut body, event_at, event_nr);
        if uuids {
            let has = if uuid.is_some() {
                HAS_UUID
            } else {
                DOESNT_HAVE_UUID
            };
            put32(&mut body, event_at + 4, has);
        }
        if let Some(uuid) = uuid {
            body[uuid_at..uuid_at + uuid.len()].copy_from_slice(uuid.as_bytes());
        }
        if let Some(last) = last.replace(start) {
            put32(&mut body, last + 8, (start - last) as u32);
        }
    }
    reply(b, size, &body);
}

/// `__list_versions`: `struct dm_target_versions` for each target type, or
/// for the one called `only`.
fn list_versions(b: &mut [u8], size: usize, only: Option<&str>) -> Result<(), FsError> {
    let types: Vec<_> = dm::TARGET_TYPES
        .iter()
        .filter(|t| only.is_none_or(|name| t.name == name))
        .collect();
    if types.is_empty() {
        return Err(FsError::InvalidData);
    }
    let mut body = Vec::new();
    for (i, ty) in types.iter().enumerate() {
        let start = body.len();
        let len = align8(16 + ty.name.len() + 1);
        body.resize(start + len, 0);
        if i + 1 < types.len() {
            put32(&mut body, start, len as u32);
        }
        for (n, v) in ty.version.iter().enumerate() {
            put32(&mut body, start + 4 + n * 4, *v);
        }
        body[start + 16..start + 16 + ty.name.len()].copy_from_slice(ty.name.as_bytes());
    }
    reply(b, size, &body);
    Ok(())
}

/// `retrieve_deps`: the devices a table uses.
fn retrieve_deps(b: &mut [u8], size: usize, table: &Table) {
    let devices = table.devices();
    let mut body = vec![0u8; 8 + devices.len() * 8];
    put32(&mut body, 0, devices.len() as u32);
    for (i, device) in devices.iter().enumerate() {
        put64(&mut body, 8 + i * 8, device.devt);
    }
    reply(b, size, &body);
}

/// `retrieve_status`: a `struct dm_target_spec` and status string for each
/// target, as many as fit. Here a spec's `next` counts from the start of the
/// output.
fn retrieve_status(b: &mut [u8], size: usize, table: &Table) {
    let kind = if u32_at(b, 28) & STATUS_TABLE != 0 {
        StatusType::Table
    } else {
        StatusType::Info
    };
    let targets = table.status(kind);
    let (start, room) = result_area(b, size);
    let mut full = false;
    let mut used = 0;
    let mut at = 0;
    for target in &targets {
        // The spec, the text and its NUL, with a byte to spare: Linux takes
        // a string that ends flush with the area for a truncated one.
        let text = at + SPEC;
        let end = text + target.text.len() + 1;
        if end >= room {
            full = true;
            break;
        }
        let out = &mut b[start..start + room];
        put64(out, at, target.begin);
        put64(out, at + 8, target.len);
        out[at + 24..at + 24 + target.name.len()].copy_from_slice(target.name.as_bytes());
        out[text..end - 1].copy_from_slice(target.text.as_bytes());
        used = end;
        let next = align8(end);
        if next > room {
            full = true;
            break;
        }
        put32(out, at + 20, next as u32);
        at = next;
    }
    if full {
        set_flag(b, BUFFER_FULL);
    }
    if used != 0 {
        put32(b, 12, (start + used) as u32);
    }
    put32(b, 20, targets.len() as u32);
}

/// `target_message`.
fn target_message(b: &mut [u8], size: usize) -> Result<(), FsError> {
    let map = find(b)?;
    let start = u32_at(b, 16) as usize;
    let message = b
        .get(start..size)
        .filter(|m| start >= FIXED && m.len() > 8)
        .ok_or(FsError::InvalidData)?;
    let sector = u64_at(message, 0);
    let argv = dm::split_args(cstr(&message[8..])?);
    let first = argv.first().ok_or(FsError::InvalidData)?;
    let answer = if first.starts_with('@') {
        // `message_for_md`.
        if !first.eq_ignore_ascii_case("@cancel_deferred_remove") || argv.len() != 1 {
            return Err(FsError::InvalidData);
        }
        map.metadata.lock().deferred_remove = false;
        None
    } else {
        let table = map.live.table().ok_or(FsError::InvalidData)?;
        table.message(sector, &argv).map_err(errno_error)?
    };
    snapshot(&map, b);
    let (start, room) = result_area(b, size);
    if let Some(text) = answer {
        set_flag(b, DATA_OUT);
        if text.len() + 1 >= room {
            set_flag(b, BUFFER_FULL);
        } else {
            b[start..start + text.len()].copy_from_slice(text.as_bytes());
            put32(b, 12, (start + text.len() + 1) as u32);
        }
    }
    Ok(())
}

/// `dev_set_geometry`: "cylinders heads sectors start".
fn set_geometry(b: &mut [u8], size: usize) -> Result<(), FsError> {
    let map = find(b)?;
    let text = input_string(b, size)?;
    let mut fields = text
        .split_ascii_whitespace()
        .map(|f| f.parse::<u64>().map_err(|_| FsError::InvalidData));
    let mut next = || -> Result<u64, FsError> { fields.next().ok_or(FsError::InvalidData)? };
    let (cylinders, heads, sectors, start) = (next()?, next()?, next()?, next()?);
    if fields.next().is_some() || text.ends_with(|c: char| c.is_ascii_whitespace()) {
        return Err(FsError::InvalidData);
    }
    let invalid = |_| FsError::InvalidData;
    let geometry = Geometry {
        cylinders: cylinders.try_into().map_err(invalid)?,
        heads: heads.try_into().map_err(invalid)?,
        sectors: sectors.try_into().map_err(invalid)?,
        start,
    };
    if start > cylinders * heads * sectors {
        return Err(FsError::InvalidData);
    }
    map.metadata.lock().geometry = geometry;
    // Nothing is returned, not even the header.
    put32(b, 12, 0);
    Ok(())
}

/// `validate_params`.
fn validate(cmd: u8, b: &mut [u8]) -> Result<(), FsError> {
    let flags = u32_at(b, 28) & !(BUFFER_FULL | UEVENT_GENERATED | SECURE | DATA_OUT);
    put32(b, 28, flags);
    if matches!(cmd, REMOVE_ALL | LIST_DEVICES | LIST_VERSIONS) {
        return Ok(());
    }
    // There is no IMA to measure for (`STATUSTYPE_IMA`); an ordinary status
    // must not pass for a measurement.
    if matches!(cmd, TABLE_STATUS | DEV_WAIT)
        && flags & (IMA_MEASUREMENT | STATUS_TABLE) == IMA_MEASUREMENT
    {
        return Err(FsError::InvalidData);
    }
    if cmd == DEV_CREATE {
        if b[NAME.start] == 0 {
            return Err(FsError::InvalidData);
        }
    } else if b[NAME.start] != 0 && b[UUID.start] != 0 {
        return Err(FsError::InvalidData);
    }
    b[NAME.end - 1] = 0;
    b[UUID.end - 1] = 0;
    Ok(())
}

/// Run command `cmd` on the request `b`, whose caller provided `size`
/// bytes (`b` holds at least [`HEADER`]). On success the first `data_size`
/// bytes of `b` are the reply; they never include what the caller sent as
/// table parameters. The caller holds [`CONTROL`]. DEV_SUSPEND waits, so it is
/// [`dev_suspend`]'s.
pub(super) fn dispatch(cmd: u8, b: &mut [u8], size: usize) -> Result<(), FsError> {
    if cmd == VERSION_CMD {
        return Ok(());
    }
    validate(cmd, b)?;
    put32(b, 12, FIXED as u32);
    match cmd {
        REMOVE_ALL => {
            remove_all(u32_at(b, 28) & DEFERRED != 0, false);
            put32(b, 12, 0);
        }
        LIST_DEVICES => list_devices(b, size),
        DEV_CREATE => dev_create(b)?,
        DEV_REMOVE => dev_remove(b)?,
        DEV_RENAME => dev_rename(b, size)?,
        DEV_STATUS => {
            let map = find(b)?;
            snapshot(&map, b);
        }
        TABLE_LOAD => table_load(b, size)?,
        TABLE_CLEAR => {
            let map = find(b)?;
            let old = map.metadata.lock().inactive.take();
            drop(old);
            snapshot(&map, b);
        }
        TABLE_DEPS => {
            let map = find(b)?;
            snapshot(&map, b);
            if let Some(table) = selected_table(&map, b) {
                retrieve_deps(b, size, &table);
            }
        }
        // The wait is over (see `ControlFile`): report as TABLE_STATUS does.
        TABLE_STATUS | DEV_WAIT => {
            let map = find(b)?;
            table_status(&map, b, size);
        }
        LIST_VERSIONS => list_versions(b, size, None)?,
        TARGET_VERSION => {
            let name = cstr(&b[NAME])?.to_string();
            list_versions(b, size, Some(&name))?;
        }
        TARGET_MSG => target_message(b, size)?,
        SET_GEOMETRY => set_geometry(b, size)?,
        ARM_POLL => {}
        _ => return Err(FsError::NotATty),
    }
    if matches!(cmd, REMOVE_ALL | DEV_CREATE | DEV_REMOVE | DEV_RENAME) {
        live::issue_global_event();
    }
    Ok(())
}

fn table_status(map: &Mapping, b: &mut [u8], size: usize) {
    snapshot(map, b);
    if let Some(table) = selected_table(map, b) {
        retrieve_status(b, size, &table);
    }
}

/// `lock_fs`: before a suspension that is to leave a consistent image, write
/// back what is mounted from the device. Nothing stops the filesystem from
/// dirtying more before the suspension holds its writes back, so the image is
/// one a journal recovers, not a frozen one.
async fn write_back(map: &Mapping) -> Result<(), FsError> {
    if map.live.table().is_none() {
        return Ok(());
    }
    for fs in crate::filesystems_on_block_device(map.registry_name) {
        crate::sync_all::sync_one(&fs).await?;
    }
    Ok(())
}

/// `ctl_ioctl`. `seen` is the open file's place in the global event count.
async fn ctl_ioctl(
    cmd: u32,
    arg: u64,
    ctx: &dyn IoctlContext,
    seen: Option<&AtomicU32>,
) -> Result<u64, FsError> {
    // "only root can play with this"
    const CAP_SYS_ADMIN: u32 = 21;
    if !crate::caller_capable(CAP_SYS_ADMIN) {
        return Err(FsError::PermissionDenied);
    }
    if (cmd >> 8) & 0xff != 0xfd {
        return Err(FsError::NotATty);
    }
    let cmd = cmd as u8;
    // `check_version`.
    let mut version = [0u8; 12];
    ctx.read(arg, &mut version)?;
    let asked = [u32_at(&version, 0), u32_at(&version, 4)];
    for (i, v) in VERSION.iter().enumerate() {
        put32(&mut version, i * 4, *v);
    }
    ctx.write(arg, &version)?;
    if asked[0] != VERSION[0] || asked[1] > VERSION[1] {
        return Err(FsError::InvalidData);
    }
    if cmd == VERSION_CMD {
        return Ok(0);
    }
    if cmd > TARGET_VERSION {
        return Err(FsError::NotATty);
    }

    // `copy_params`.
    let mut header = [0u8; FIXED];
    header[..12].copy_from_slice(&version);
    ctx.read(arg + 12, &mut header[12..])?;
    let size = u32_at(&header, 12) as usize;
    if !(FIXED..=MAX_REQUEST).contains(&size) {
        return Err(FsError::InvalidData);
    }
    let size = if takes_no_data(cmd) { FIXED } else { size };
    // It may hold a volume key: in this domain's memory, where the rest of what
    // a request makes is shared.
    let mut b = {
        let _own = narf_memory::OwnAllocScope::enter();
        Zeroizing::new(vec![0u8; size.max(HEADER)])
    };
    b[..FIXED].copy_from_slice(&header);
    let copied = if size > FIXED {
        ctx.read(arg + FIXED as u64, &mut b[FIXED..size])
    } else {
        Ok(())
    };
    if u32_at(&b, 28) & SECURE != 0 {
        static ZERO: [u8; 4096] = [0; 4096];
        for offset in (0..size).step_by(ZERO.len()) {
            ctx.write(arg + offset as u64, &ZERO[..ZERO.len().min(size - offset)])?;
        }
    }
    copied?;
    validate(cmd, &mut b)?;

    if cmd == DEV_WAIT {
        put32(&mut b, 12, FIXED as u32);
        // Not under `CONTROL`: what is waited for may need it.
        let map = find(&b)?;
        map.live.wait_event(u32_at(&b, 32)).await?;
        table_status(&map, &mut b, size);
    } else if cmd == DEV_SUSPEND {
        dev_suspend(&mut b).await?;
    } else {
        let _guard = CONTROL.lock().await;
        dispatch(cmd, &mut b, size)?;
        if DEVICES
            .lock()
            .iter()
            .any(|m| m.metadata.lock().deferred_remove)
        {
            start_reaper();
        }
    }
    if let (ARM_POLL, Some(seen)) = (cmd, seen) {
        seen.store(
            live::GLOBAL_EVENT_NR.load(Ordering::Acquire),
            Ordering::Release,
        );
    }
    let reply = u32_at(&b, 12) as usize;
    ctx.write(arg, &b[..reply])?;
    Ok(0)
}

/// Linux misc device 10:236; every command requires initial-namespace admin.
/// Each open gets a file of its own, which a poll of the events needs.
#[derive(Debug)]
pub struct Control;

/// An open `/dev/mapper/control`. A poll of it reports events that happened
/// after the open or the last `DM_DEV_ARM_POLL`.
#[derive(Debug)]
struct ControlFile {
    seen: AtomicU32,
}

impl ControlFile {
    /// `dm_poll`.
    fn ready(&self) -> u32 {
        let events = live::GLOBAL_EVENT_NR
            .load(Ordering::Acquire)
            .wrapping_sub(self.seen.load(Ordering::Acquire));
        if events as i32 > 0 {
            crate::POLL_IN
        } else {
            0
        }
    }
}

impl FileOps for Control {
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let __inner = { Box::pin(async { Err(FsError::InvalidData) }) };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_1, __inner)
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let __inner = { Box::pin(async { Err(FsError::InvalidData) }) };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_1, __inner)
    }
    fn stat(&self) -> Stat {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Special,
                perms: 0o600,
            },
            mtime_cycles: 0,
        }
    }
    fn rdev(&self) -> u64 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        crate::devfs::linux_makedev(10, 236)
    }
    fn ino(&self) -> u64 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        crate::devfs::char_device_inode(self.rdev())
    }
    fn open_instance(&self) -> Option<TcbArc<dyn FileOps>> {
        Some(TcbArc::new(ControlFile {
            seen: AtomicU32::new(live::GLOBAL_EVENT_NR.load(Ordering::Acquire)),
        }))
    }
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_1
    }

    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        ctx: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        Box::pin(ctl_ioctl(cmd, arg, ctx, None))
    }
}

impl FileOps for ControlFile {
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let __inner = { Control.read(offset, buf) };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_1, __inner)
    }
    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        let __inner = { Control.write(offset, buf) };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_1, __inner)
    }
    fn stat(&self) -> Stat {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        Control.stat()
    }
    fn rdev(&self) -> u64 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        Control.rdev()
    }
    fn ino(&self) -> u64 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        Control.ino()
    }
    fn poll_readiness(&self) -> u32 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        self.ready()
    }
    fn arm_readiness(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        Some(live::GLOBAL_EVENTS.arm(id, interest, waker, || self.ready()))
    }
    fn arm_readiness_persistent(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        Some(live::GLOBAL_EVENTS.arm_persistent(id, interest, waker, || self.ready()))
    }
    fn disarm_readiness(&self, id: u64) -> bool {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_1);
        live::GLOBAL_EVENTS.disarm(id);
        true
    }
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_1
    }

    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        ctx: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        Box::pin(ctl_ioctl(cmd, arg, ctx, Some(&self.seen)))
    }
}
