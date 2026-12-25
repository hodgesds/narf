// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): drivers/char/hw_random/core.c
// (rng_dev_groups, rng_current_show/store, rng_available_show,
// rng_selected_show, rng_quality_show/store, rng_miscdev).
// Linux kernel credits: see LICENSES.md.

//! `/sys/devices/virtual/misc/hw_random/` (linked from
//! `/sys/class/misc/hw_random` and `/sys/dev/char/10:183`): the hwrng
//! core's misc device and its attributes, over `narf_crypto::hwrng`.
//!
//! - `rng_current` (0644): the current source's name, or `none`.
//!   Writing a registered name selects it, `none` drops the current
//!   source, and an empty write (a lone newline) returns to automatic
//!   selection; an unknown name changes nothing. A name or `none`
//!   sets `rng_selected`.
//! - `rng_available` (0444): every registered name followed by a
//!   space, then `none` and a newline.
//! - `rng_selected` (0444): `1` when the user chose the current
//!   source (or `none`), else `0`.
//! - `rng_quality` (0644): the current source's quality, `ENODEV` with
//!   none. Writing a number (`kstrtou16` base 0, at most 1024, the write
//!   at least two bytes) sets it and re-runs the automatic choice,
//!   clearing `rng_selected`.

use alloc::format;
use alloc::string::{String, ToString};

use narf_crypto::hwrng::{self, HwRngError};

use super::{
    add_writable_uevent, get_or_create_child, get_root, kobject_add_attr,
    kobject_add_fallible_writable_attr, kobject_add_writable_attr,
};
use crate::FsError;

/// The misc device's name (Linux `RNG_MODULE_NAME`).
pub const NAME: &str = "hw_random";

fn fs_error(e: HwRngError) -> FsError {
    match e {
        HwRngError::NoDevice => FsError::NoDevice,
        HwRngError::WouldBlock => FsError::WouldBlock,
        HwRngError::Interrupted => FsError::Interrupted,
        HwRngError::Invalid | HwRngError::Exists => FsError::InvalidData,
        HwRngError::Io => FsError::Io(narf_block::BlockError::IOError),
    }
}

/// `rng_current_show`: `"%s\n"`.
fn current() -> String {
    format!("{}\n", hwrng::current_name())
}

/// `rng_current_store`: `sysfs_streq` drops one trailing newline.
fn store_current(buf: &[u8]) -> Result<(), FsError> {
    let buf = buf.strip_suffix(b"\n").unwrap_or(buf);
    // A name that is not UTF-8 names no source: nothing changes.
    let Ok(name) = core::str::from_utf8(buf) else {
        return Ok(());
    };
    hwrng::store_current(name).map_err(fs_error)
}

/// `rng_available_show`.
fn available() -> String {
    let mut out = String::new();
    for name in hwrng::available() {
        out.push_str(&name);
        out.push(' ');
    }
    out.push_str("none\n");
    out
}

/// `rng_selected_show`: `"%d\n"`.
fn selected() -> String {
    if hwrng::selected_by_user() {
        "1\n".to_string()
    } else {
        "0\n".to_string()
    }
}

/// `rng_quality_show`: `"%hu\n"`, `ENODEV` without a current source.
fn quality() -> Result<String, FsError> {
    hwrng::current_quality()
        .map(|q| format!("{q}\n"))
        .map_err(fs_error)
}

/// `rng_quality_store`: a write shorter than two bytes is `EINVAL`
/// before anything is parsed, then a bad number or one above 1024, and
/// only then `ENODEV` without a current source.
fn store_quality(buf: &[u8]) -> Result<(), FsError> {
    if buf.len() < 2 {
        return Err(FsError::InvalidData);
    }
    let q = hwrng::parse_quality(buf).map_err(fs_error)?;
    hwrng::store_quality(q).map_err(fs_error)
}

/// Create the misc device directory, its attributes and links.
pub(super) fn populate() {
    let root = get_root();
    let devices = get_or_create_child(&root, "devices");
    let virtual_devices = get_or_create_child(&devices, "virtual");
    let misc = get_or_create_child(&virtual_devices, "misc");
    let node = get_or_create_child(&misc, NAME);
    let dev = format!(
        "{}:{}\n",
        crate::devfs_hwrng::MISC_MAJOR,
        hwrng::HWRNG_MINOR
    );
    kobject_add_attr(&node, "dev", move || dev.clone());
    add_writable_uevent(
        &node,
        format!(
            "MAJOR={}\nMINOR={}\nDEVNAME=hwrng\n",
            crate::devfs_hwrng::MISC_MAJOR,
            hwrng::HWRNG_MINOR
        ),
    );
    kobject_add_writable_attr(&node, "rng_current", current, store_current);
    kobject_add_attr(&node, "rng_available", available);
    kobject_add_attr(&node, "rng_selected", selected);
    kobject_add_fallible_writable_attr(&node, "rng_quality", quality, store_quality);
    node.add_symlink("subsystem", "../../../../class/misc");
    let class = get_or_create_child(&root, "class");
    get_or_create_child(&class, "misc").add_symlink(NAME, "../../devices/virtual/misc/hw_random");
    let dev_dir = get_or_create_child(&root, "dev");
    get_or_create_child(&dev_dir, "char").add_symlink(
        format!("{}:{}", crate::devfs_hwrng::MISC_MAJOR, hwrng::HWRNG_MINOR),
        "../../devices/virtual/misc/hw_random",
    );
}

// ── Tests ────────────────────────────────────────────────────────────

fn smoke_sysfs_hw_random() -> narf_kernel_test::TestResult {
    use alloc::sync::Arc;
    use narf_kernel_test::TestResult;

    struct Zeros;
    impl hwrng::HwRng for Zeros {
        fn read(&self, buf: &mut [u8], _wait: bool) -> Result<usize, HwRngError> {
            buf.fill(0);
            Ok(buf.len())
        }
    }

    populate();
    let Some(dev) = get_root()
        .get_child("devices")
        .and_then(|d| d.get_child("virtual"))
        .and_then(|v| v.get_child("misc"))
        .and_then(|m| m.get_child(NAME))
    else {
        return TestResult::Fail("/sys/devices/virtual/misc/hw_random missing");
    };
    if dev.attr_show("dev").as_deref() != Some("10:183\n") {
        return TestResult::Fail("hw_random dev is not 10:183");
    }
    // Two test sources, restored to the boot's state at the end; the
    // feeder is held off so it never reads them.
    let autostart = hwrng::__test_set_feeder_autostart(false);
    let saved = hwrng::__test_snapshot();
    let _ = hwrng::store_current("none");
    let (lo, hi) = ("kt-sysfs-lo", "kt-sysfs-hi");
    let _ = hwrng::register(lo, 100, Arc::new(Zeros));
    let _ = hwrng::register(hi, 900, Arc::new(Zeros));
    let r = (|| {
        // The user chose "none": registrations do not override it.
        if dev.attr_show("rng_current").as_deref() != Some("none\n")
            || dev.attr_show("rng_selected").as_deref() != Some("1\n")
            || dev.attr_show_result("rng_quality") != Err(FsError::NoDevice)
        {
            return Err("\"none\" selection not reported");
        }
        let avail = dev.attr_show("rng_available").unwrap_or_default();
        if !avail.contains("kt-sysfs-lo kt-sysfs-hi ") || !avail.ends_with(" none\n") {
            return Err("rng_available is not \"name ... none\\n\"");
        }
        if dev.attr_store("rng_quality", b"5\n") != Some(Err(FsError::NoDevice)) {
            return Err("rng_quality store without a source is not ENODEV");
        }
        // An empty write returns to automatic selection: the best wins.
        if dev.attr_store("rng_current", b"\n") != Some(Ok(()))
            || hwrng::quality_of(&hwrng::current_name()).unwrap_or(0) < 900
            || dev.attr_show("rng_selected").as_deref() != Some("0\n")
        {
            return Err("empty rng_current write did not pick the best source");
        }
        // A name selects that source and marks the choice as the user's.
        if dev.attr_store("rng_current", b"kt-sysfs-lo\n") != Some(Ok(()))
            || dev.attr_show("rng_current").as_deref() != Some("kt-sysfs-lo\n")
            || dev.attr_show("rng_selected").as_deref() != Some("1\n")
            || dev.attr_show("rng_quality").as_deref() != Some("100\n")
        {
            return Err("named rng_current write did not select the source");
        }
        // An unknown name changes nothing and is not an error.
        if dev.attr_store("rng_current", b"no-such-rng") != Some(Ok(()))
            || dev.attr_show("rng_current").as_deref() != Some("kt-sysfs-lo\n")
        {
            return Err("unknown rng_current name changed the selection");
        }
        // Quality: kstrtou16 base 0, at most 1024, at least two bytes.
        if dev.attr_store("rng_quality", b"1025\n") != Some(Err(FsError::InvalidData))
            || dev.attr_store("rng_quality", b"7") != Some(Err(FsError::InvalidData))
            || dev.attr_store("rng_quality", b"abc\n") != Some(Err(FsError::InvalidData))
        {
            return Err("bad rng_quality writes were not EINVAL");
        }
        // A valid write sets the quality and re-runs the automatic
        // choice: lo at 0x3e8 (1000) now beats hi at 900.
        if dev.attr_store("rng_quality", b"0x3e8\n") != Some(Ok(()))
            || hwrng::quality_of(lo) != Some(1000)
            || dev.attr_show("rng_selected").as_deref() != Some("0\n")
        {
            return Err("rng_quality write did not apply and reselect");
        }
        Ok(())
    })();
    hwrng::unregister(lo);
    hwrng::unregister(hi);
    hwrng::__test_restore(&saved);
    hwrng::__test_set_feeder_autostart(autostart);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
narf_kernel_test::kernel_test_in!("filesystem/sysfs/hw_random", smoke_sysfs_hw_random);
