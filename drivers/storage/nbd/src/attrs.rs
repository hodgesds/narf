// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// SPDX-FileCopyrightText: 1997-2000, 2008 Pavel Machek <pavel@ucw.cz>
// SPDX-FileCopyrightText: 2000-2002 Steven Whitehouse, James Bottomley, Jens Axboe and others
//
// Linux sources for this file:
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/block/nbd.c
// Modified 2026-12-24: rewritten in Rust for NARF on its sysfs and debugfs.
// Linux kernel credits: see LICENSES.md.

//! What a connected device shows of itself: `pid` and `backend` in
//! `/sys/block/nbd<N>/`, and a directory in `/sys/kernel/debug/nbd/`.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::fmt::Write as _;

use narf_filesystem::debugfs::{DebugDir, DebugFile};
use narf_filesystem::sysfs::{kobject_add_attr, register_disk_attrs, Kobject};

use crate::device;
use crate::proto;
use crate::queue::{Config, State};

/// Something of the set-up of the device `name`.
fn of<R: Default>(name: &str, f: impl FnOnce(&State) -> R) -> R {
    device::by_name(name)
        .and_then(|d| d.config())
        .map(|config| config.read(f))
        .unwrap_or_default()
}

/// The disk `name` may be one of ours, and connected.
fn add_disk_attrs(name: &'static str, disk: &Kobject) {
    let (pid, backend) = of(name, |st| (st.pid, st.backend.is_some()));
    if pid != 0 {
        kobject_add_attr(disk, "pid", || format!("{}\n", of(name, |st| st.pid)));
    }
    if backend {
        kobject_add_attr(disk, "backend", || {
            format!(
                "{}\n",
                of(name, |st| st.backend.clone()).unwrap_or_default()
            )
        });
    }
}

fn directory() -> Option<DebugDir> {
    DebugDir::root().dir("nbd")
}

pub fn register() {
    register_disk_attrs(add_disk_attrs);
    let _ = directory();
}

/// `nbd_dev_dbg_init`.
pub fn show(name: &'static str, config: &Arc<Config>) {
    let Some(dir) = directory().and_then(|dir| dir.create_dir(name).ok()) else {
        return;
    };
    let add = |file: &str, print: fn(&State, &mut String)| {
        let config = config.clone();
        let show = move |out: &mut String| {
            config.read(|st| print(st, out));
            Ok(())
        };
        let _ = dir.create_file(file, DebugFile::show(0o444, show));
    };
    add("tasks", |st, out| {
        let _ = writeln!(out, "recv: {}", st.pid);
    });
    add("size_bytes", |st, out| {
        let _ = writeln!(out, "{}", st.bytes);
    });
    add("timeout", |st, out| {
        let jiffies = st.timeout / (1_000_000_000 / narf_time::timer::HZ);
        let _ = writeln!(out, "{jiffies}");
    });
    add("blocksize_bits", |st, out| {
        let _ = writeln!(out, "{}", st.block_size.trailing_zeros());
    });
    add("flags", |st, out| {
        let _ = write!(out, "Hex: {:#010x}\n\nKnown flags:\n", st.flags);
        for (flag, name) in [
            (proto::FLAG_HAS_FLAGS, "NBD_FLAG_HAS_FLAGS"),
            (proto::FLAG_READ_ONLY, "NBD_FLAG_READ_ONLY"),
            (proto::FLAG_SEND_FLUSH, "NBD_FLAG_SEND_FLUSH"),
            (proto::FLAG_SEND_FUA, "NBD_FLAG_SEND_FUA"),
            (proto::FLAG_SEND_TRIM, "NBD_FLAG_SEND_TRIM"),
        ] {
            if st.flags & flag != 0 {
                let _ = writeln!(out, "{name}");
            }
        }
    });
}

/// `nbd_dev_dbg_close`.
pub fn hide(name: &str) {
    if let Some(dir) = directory() {
        dir.remove(name);
    }
}
