// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: drivers/block/zram/zram_drv.c (zram_disk_attrs,
// zram_control_class_attrs).

//! The attributes of a zram disk, `/sys/block/zram<N>/`, and the class
//! `/sys/class/zram-control/` that adds and removes disks, over
//! [`crate::devfs_zram`]. Formats and errors are those of a kernel without
//! `CONFIG_ZRAM_WRITEBACK`, `CONFIG_ZRAM_MULTI_COMP` and
//! `CONFIG_ZRAM_MEMORY_TRACKING`.

use alloc::format;
use alloc::string::String;
use narf_lib::tcb_arena::TcbArc;

use super::attr_mode::kobject_set_attr_mode;
use super::{
    class_register, kobject_add_attr, kobject_add_read_effect_attr, kobject_add_writable_attr,
    sysfs_streq, Kobject,
};
use crate::devfs_zram::{self, ZramDevice, ALGORITHM};
use crate::fsopts::kstrtou64;
use crate::FsError;

/// `kstrtou64`, or a narrower one with a smaller `max`: too large a number is
/// `ERANGE`.
fn number(buf: &[u8], max: u64) -> Result<u64, FsError> {
    let text = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
    let text = text.strip_suffix('\n').unwrap_or(text);
    let digits = text.strip_prefix('+').unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(FsError::InvalidData);
    }
    kstrtou64(digits, 10)
        .filter(|number| *number <= max)
        .ok_or(FsError::OutOfRange)
}

/// `memparse(buf)`, with whether it found a number at all.
fn size(buf: &[u8]) -> (u64, bool) {
    let (value, rest) = narf_memory::hugetlb::memparse(buf);
    (value, rest.len() != buf.len())
}

/// `DEVICE_ATTR_RO`.
fn show(
    kobj: &Kobject,
    device: &TcbArc<ZramDevice>,
    name: &'static str,
    show: fn(&ZramDevice) -> String,
) {
    let device = device.clone();
    kobject_add_attr(kobj, name, move || show(&device));
}

/// `DEVICE_ATTR_WO`.
fn store(
    kobj: &Kobject,
    device: &TcbArc<ZramDevice>,
    name: &'static str,
    store: fn(&ZramDevice, &[u8]) -> Result<(), FsError>,
) {
    let device = device.clone();
    kobject_add_writable_attr(kobj, name, String::new, move |buf| store(&device, buf));
    kobject_set_attr_mode(kobj, name, 0o200);
}

/// `DEVICE_ATTR_RW`.
fn show_store(
    kobj: &Kobject,
    device: &TcbArc<ZramDevice>,
    name: &'static str,
    show: fn(&ZramDevice) -> String,
    store: fn(&ZramDevice, &[u8]) -> Result<(), FsError>,
) {
    let (shown, stored) = (device.clone(), device.clone());
    kobject_add_writable_attr(
        kobj,
        name,
        move || show(&shown),
        move |buf| store(&stored, buf),
    );
}

/// `if (!init_done(zram)) return -EINVAL`.
fn initialized(device: &ZramDevice) -> Result<(), FsError> {
    if device.is_initialized() {
        Ok(())
    } else {
        Err(FsError::InvalidData)
    }
}

fn mm_stat(device: &ZramDevice) -> String {
    let s = device.stats();
    format!(
        "{:8} {:8} {:8} {:8} {:8} {:8} {:8} {:8} {:8}\n",
        s.pages_stored * 4096,
        s.compr_data_size,
        s.used_pages * 4096,
        device.limit_pages() * 4096,
        s.max_used_pages * 4096,
        s.same_pages,
        s.pages_compacted,
        s.huge_pages,
        s.huge_pages_since,
    )
}

fn io_stat(device: &ZramDevice) -> String {
    let (reads, writes) = device.failures();
    format!("{reads:8} {writes:8} 0 {:8}\n", device.stats().notify_free)
}

/// `idle_store`: pages are marked idle for writeback and recompression, which
/// are not there, so only the request is checked. An age in seconds needs
/// `CONFIG_ZRAM_TRACK_ENTRY_ACTIME`.
fn mark_idle(device: &ZramDevice, buf: &[u8]) -> Result<(), FsError> {
    if !sysfs_streq(buf, "all") {
        return Err(FsError::InvalidData);
    }
    initialized(device)
}

/// `zram_disk_groups` of the disk at `kobj`.
pub(super) fn add_disk_attrs(kobj: &Kobject, device: &TcbArc<ZramDevice>) {
    show_store(
        kobj,
        device,
        "disksize",
        |device| format!("{}\n", device.disksize()),
        |device, buf| device.set_disksize(size(buf).0),
    );
    show(kobj, device, "initstate", |device| {
        format!("{}\n", u32::from(device.is_initialized()))
    });
    store(kobj, device, "reset", |device, buf| {
        // `kstrtou16`.
        if number(buf, 0xffff)? == 0 {
            return Err(FsError::InvalidData);
        }
        device.reset()
    });
    store(kobj, device, "compact", |device, _| {
        initialized(device)?;
        device.compact();
        Ok(())
    });
    store(kobj, device, "mem_limit", |device, buf| {
        let (limit, found) = size(buf);
        if !found {
            return Err(FsError::InvalidData);
        }
        device.set_limit(limit);
        Ok(())
    });
    store(kobj, device, "mem_used_max", |device, buf| {
        if number(buf, u64::MAX) != Ok(0) {
            return Err(FsError::InvalidData);
        }
        device.reset_max_used();
        Ok(())
    });
    store(kobj, device, "idle", mark_idle);
    // A stream per CPU, whatever is written.
    show_store(
        kobj,
        device,
        "max_comp_streams",
        |_| format!("{}\n", narf_lib::smp::online_count()),
        |_, _| Ok(()),
    );
    show_store(
        kobj,
        device,
        "comp_algorithm",
        |_| format!("[{ALGORITHM}] \n"),
        ZramDevice::set_algorithm,
    );
    show(kobj, device, "io_stat", io_stat);
    show(kobj, device, "mm_stat", mm_stat);
    // Writes that had to compress twice, and slots that were locked when swap
    // freed them: neither happens here.
    show(kobj, device, "debug_stat", |_| {
        format!("version: 1\n{:8} {:8}\n", 0, 0)
    });
}

/// `zram_control_class`.
pub(super) fn populate_control_class() {
    let class = class_register("zram-control");
    kobject_add_read_effect_attr(&class, "hot_add", 0o400, || {
        devfs_zram::add().map(|number| format!("{number}\n"))
    });
    kobject_add_writable_attr(&class, "hot_remove", String::new, |buf| {
        // `kstrtoint`, and a negative number is `EINVAL`.
        let number = number(buf, i32::MAX as u64)?;
        devfs_zram::remove(number as u32)
    });
    kobject_set_attr_mode(&class, "hot_remove", 0o200);
}
