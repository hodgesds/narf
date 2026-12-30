// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright © 1999-2010 David Woodhouse <dwmw2@infradead.org>
// Linux sources for portions of this file:
// - drivers/mtd/mtdcore.c (GPL-2.0-or-later): mtd_class, the
//   mtd_attrs group (type, flags, size, erasesize, writesize,
//   subpagesize, oobsize, oobavail, numeraseregions, name,
//   ecc_strength, bitflip_threshold, ecc_step_size, corrected_bits,
//   ecc_failures, bad_blocks, bbt_blocks), mtd_partition_attrs
//   (offset), mtd_devtype, and the `mtdNro` device_create() of
//   add_mtd_device().
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/mtdcore.c
//   Original authors: David Woodhouse
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! `/sys/class/mtd`: every registered device gets the class device
//! `add_mtd_device()` creates, and its read-only twin.
//!
//! ```text
//! <parent>/mtd/mtdN/        (class glue under mtd->dev.parent; a
//!                            parentless device sits in
//!                            /sys/devices/virtual/mtd/, a partition
//!                            of a registered device right below it)
//!     type flags size erasesize writesize subpagesize oobsize
//!     oobavail numeraseregions name ecc_strength ecc_step_size
//!     corrected_bits ecc_failures bad_blocks bbt_blocks   ro
//!     bitflip_threshold                                   rw
//!     offset             ro, partitions only
//!     dev = 90:2N, uevent MAJOR MINOR DEVNAME DEVTYPE=mtd
//!     subsystem -> /sys/class/mtd, device -> the parent
//! <same place>/mtdNro/  dev = 90:2N+1, uevent without DEVTYPE
//! /sys/class/mtd/mtdN, mtdNro -> the devices
//! /sys/dev/char/90:2N, 90:2N+1 -> the devices
//! ```
//!
//! The attributes read the device through a weak reference and
//! fail with `ENODEV` once it is gone. `subpagesize` is the write
//! size: no driver here reports sub-page writes yet.
//!
//! LINUX-GAP: class devices have no `power/` group in NARF.

use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_filesystem::sysfs::{
    get_or_create_child, get_root, kobject_add_attr, kobject_add_fallible_attr,
    kobject_add_uevent_attr, kobject_add_writable_attr, kobject_emit_uevent, Kobject,
};
use narf_filesystem::uevent::UeventAction;
use narf_filesystem::FsError;
use narf_lib::sync::SharedRegistryLock;

use crate::chardev::MTD_CHAR_MAJOR;
use crate::MtdInfo;
use narf_lib::tcb_arena::TcbArc;

const CLASS: &str = "mtd";

/// False while the kernel tests have swapped the registry for a
/// fixture, so fake devices never reach the real `/sys` or the block
/// registry.
static PUBLISHING: AtomicBool = AtomicBool::new(true);

/// Turn `/sys` publishing of registry changes on or off. Test
/// fixtures only.
pub fn set_publishing(on: bool) {
    PUBLISHING.store(on, Ordering::Release);
}

/// Whether registry changes reach `/sys` (false under a test
/// fixture).
pub(crate) fn publishing() -> bool {
    PUBLISHING.load(Ordering::Acquire)
}

/// The `mtdN/` class device directory of a published `mtd`.
pub(crate) fn device_dir(mtd: &Arc<MtdInfo>) -> Option<TcbArc<Kobject>> {
    PUBLISHED
        .lock()
        .iter()
        .find(|p| Arc::ptr_eq(&p.mtd, mtd))
        .map(|p| p.dir.clone())
}

struct Published {
    mtd: Arc<MtdInfo>,
    index: u32,
    /// `mtdN/`.
    dir: TcbArc<Kobject>,
    /// The directory holding `mtdN/` and `mtdNro/`.
    holder: TcbArc<Kobject>,
    /// Where the `mtd` glue directory hangs, when there is one.
    glue_base: Option<TcbArc<Kobject>>,
}

static PUBLISHED: SharedRegistryLock<Vec<Published>> = SharedRegistryLock::new(Vec::new());

pub(crate) fn sys_child(path: &[&str]) -> TcbArc<Kobject> {
    let mut k = get_root();
    for c in path {
        k = get_or_create_child(&k, c);
    }
    k
}

/// The target of a symlink in `from` to `to` (absolute `/sys`
/// paths), as `kernfs_get_target_path()` writes it.
pub fn relative_link(from: &str, to: &str) -> String {
    let from: Vec<&str> = from.split('/').filter(|c| !c.is_empty()).collect();
    let to: Vec<&str> = to.split('/').filter(|c| !c.is_empty()).collect();
    let above = &to[..to.len().saturating_sub(1)];
    let common = from.iter().zip(above).take_while(|(a, b)| a == b).count();
    let mut out = "../".repeat(from.len() - common);
    out.push_str(&to[common..].join("/"));
    out
}

/// The `/sys/devices/` directory at `parent`, when it exists.
pub(crate) fn parent_device(parent: Option<&str>) -> Option<TcbArc<Kobject>> {
    let mut k = sys_child(&["devices"]);
    for c in parent?.split('/').filter(|c| !c.is_empty()) {
        k = k.get_child(c)?;
    }
    Some(k)
}

/// `kstrtouint(buf, 0, &val)`: decimal, `0x` hex or `0` octal, one
/// trailing newline allowed.
pub fn parse_uint(buf: &[u8]) -> Result<u32, FsError> {
    let s = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
    let s = s.strip_suffix('\n').unwrap_or(s);
    let s = s.strip_prefix('+').unwrap_or(s);
    let (digits, radix) = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        (h, 16)
    } else if s.len() > 1 && s.starts_with('0') {
        (&s[1..], 8)
    } else {
        (s, 10)
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return Err(FsError::InvalidData);
    }
    // kstrtouint() reports overflow as ERANGE; NARF has no variant
    // for it and the write fails either way.
    u32::from_str_radix(digits, radix).map_err(|_| FsError::InvalidData)
}

fn live(w: &Weak<MtdInfo>) -> Result<Arc<MtdInfo>, FsError> {
    w.upgrade().ok_or(FsError::NoDevice)
}

/// Add the `mtd_attrs` group (and `offset` for a partition) to
/// `dir`, reading `mtd` through a weak reference.
pub fn populate(dir: &TcbArc<Kobject>, mtd: &Arc<MtdInfo>) {
    let w = Arc::downgrade(mtd);
    macro_rules! ro {
        ($name:literal, |$m:ident| $body:expr) => {{
            let w = w.clone();
            kobject_add_fallible_attr(dir, $name, move || {
                let $m = live(&w)?;
                Ok($body)
            });
        }};
    }
    ro!("type", |m| format!("{}\n", m.mtd_type().sysfs_name()));
    ro!("flags", |m| format!("0x{:x}\n", m.flags()));
    ro!("size", |m| format!("{}\n", m.size()));
    ro!("erasesize", |m| format!("{}\n", m.erasesize()));
    ro!("writesize", |m| format!("{}\n", m.writesize()));
    ro!("subpagesize", |m| format!("{}\n", m.writesize()));
    ro!("oobsize", |m| format!("{}\n", m.oobsize()));
    ro!("oobavail", |m| format!("{}\n", m.oobavail()));
    ro!("numeraseregions", |m| format!(
        "{}\n",
        m.erase_regions().len()
    ));
    ro!("name", |m| format!("{}\n", m.name()));
    ro!("ecc_strength", |m| format!("{}\n", m.ecc_strength()));
    ro!("ecc_step_size", |m| format!("{}\n", m.ecc_step_size()));
    ro!("corrected_bits", |m| format!(
        "{}\n",
        m.ecc_stats().corrected
    ));
    ro!("ecc_failures", |m| format!("{}\n", m.ecc_stats().failed));
    ro!("bad_blocks", |m| format!("{}\n", m.ecc_stats().badblocks));
    ro!("bbt_blocks", |m| format!("{}\n", m.ecc_stats().bbtblocks));
    if mtd.is_partition() {
        ro!("offset", |m| format!("{}\n", m.offset_in_parent()));
    }
    let (show, store) = (w.clone(), w);
    kobject_add_writable_attr(
        dir,
        "bitflip_threshold",
        move || {
            show.upgrade()
                .map(|m| format!("{}\n", m.bitflip_threshold()))
                .unwrap_or_default()
        },
        move |buf| {
            let v = parse_uint(buf)?;
            live(&store)?.set_bitflip_threshold(v);
            Ok(())
        },
    );
}

/// The device node half of a class device: `dev`, `uevent` and the
/// links.
fn add_node(
    dir: &TcbArc<Kobject>,
    name: &str,
    minor: u32,
    devtype: bool,
    device: Option<&Kobject>,
) {
    let path = dir.path();
    let devt = format!("{MTD_CHAR_MAJOR}:{minor}\n");
    kobject_add_attr(dir, "dev", move || devt.clone());
    let mut uevent = format!("MAJOR={MTD_CHAR_MAJOR}\nMINOR={minor}\nDEVNAME={name}\n");
    if devtype {
        uevent.push_str("DEVTYPE=mtd\n");
    }
    kobject_add_uevent_attr(dir, uevent);
    dir.add_symlink(
        "subsystem",
        relative_link(&path, &format!("/sys/class/{CLASS}")),
    );
    if let Some(device) = device {
        dir.add_symlink("device", relative_link(&path, &device.path()));
    }
    sys_child(&["class", CLASS]).add_symlink(
        String::from(name),
        relative_link(&format!("/sys/class/{CLASS}"), &path),
    );
    sys_child(&["dev", "char"]).add_symlink(
        format!("{MTD_CHAR_MAJOR}:{minor}"),
        relative_link("/sys/dev/char", &path),
    );
}

/// `add_mtd_device()`'s `device_register()` and the `mtdNro`
/// `device_create()`.
fn publish(mtd: &Arc<MtdInfo>) {
    let Ok(index) = u32::try_from(mtd.index()) else {
        return;
    };
    let _ = sys_child(&["class", CLASS]);
    let (dir, holder, glue_base, device) = {
        let mut published = PUBLISHED.lock();
        if published.iter().any(|p| Arc::ptr_eq(&p.mtd, mtd)) {
            return;
        }
        // A partition of a registered device sits right below it
        // (a class device parent needs no glue).
        let parent_dir = mtd.parent().and_then(|parent| {
            published
                .iter()
                .find(|p| Arc::ptr_eq(&p.mtd, parent))
                .map(|p| p.dir.clone())
        });
        let (holder, glue_base, device) = match parent_dir {
            Some(pd) => (pd.clone(), None, Some(pd)),
            None => {
                let device = parent_device(mtd.dev_parent().as_deref());
                let base = device
                    .clone()
                    .unwrap_or_else(|| sys_child(&["devices", "virtual"]));
                (get_or_create_child(&base, CLASS), Some(base), device)
            }
        };
        let dir = get_or_create_child(&holder, &format!("mtd{index}"));
        published.push(Published {
            mtd: mtd.clone(),
            index,
            dir: dir.clone(),
            holder: holder.clone(),
            glue_base: glue_base.clone(),
        });
        (dir, holder, glue_base, device)
    };
    let _ = glue_base;
    populate(&dir, mtd);
    let name = format!("mtd{index}");
    add_node(&dir, &name, index * 2, true, device.as_deref());
    kobject_emit_uevent(&dir, UeventAction::Add);

    let ro_name = format!("mtd{index}ro");
    let ro = get_or_create_child(&holder, &ro_name);
    add_node(&ro, &ro_name, index * 2 + 1, false, device.as_deref());
    kobject_emit_uevent(&ro, UeventAction::Add);
}

/// `del_mtd_device()`'s `device_destroy()` and `device_unregister()`.
fn unpublish(mtd: &Arc<MtdInfo>) {
    let entry = {
        let mut published = PUBLISHED.lock();
        let Some(i) = published.iter().position(|p| Arc::ptr_eq(&p.mtd, mtd)) else {
            return;
        };
        published.remove(i)
    };
    let class = sys_child(&["class", CLASS]);
    let chr = sys_child(&["dev", "char"]);
    for (name, minor) in [
        (format!("mtd{}ro", entry.index), entry.index * 2 + 1),
        (format!("mtd{}", entry.index), entry.index * 2),
    ] {
        class.remove_symlink(&name);
        chr.remove_symlink(&format!("{MTD_CHAR_MAJOR}:{minor}"));
        if let Some(dir) = entry.holder.get_child(&name) {
            kobject_emit_uevent(&dir, UeventAction::Remove);
        }
        entry.holder.remove_child(&name);
    }
    let _ = entry.dir;
    // cleanup_glue_dir(): the glue goes with its last device.
    if let Some(base) = entry.glue_base {
        if entry.holder.child_names().is_empty() {
            base.remove_child(CLASS);
        }
    }
}

/// The registry added `mtd`: make the device nodes and its
/// `mtdblock` disk reachable.
pub fn device_added(mtd: &Arc<MtdInfo>) {
    crate::chardev::ensure_registered();
    if PUBLISHING.load(Ordering::Acquire) {
        publish(mtd);
        crate::mtdblock::device_added(mtd);
    }
}

/// The registry removed `mtd`.
pub fn device_removed(mtd: &Arc<MtdInfo>) {
    crate::mtdblock::device_removed(mtd);
    unpublish(mtd);
}
