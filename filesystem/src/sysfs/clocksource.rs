// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/devices/system/clocksource/clocksource0/` (`kernel/time/
//! clocksource.c` `clocksource_groups`): `current_clocksource` (0644),
//! `available_clocksource` (0444) and `unbind_clocksource` (0200), over
//! `narf_time::clocksource`'s list and override.

use alloc::format;
use alloc::string::String;
use narf_time::clocksource::{self as cs, UnbindError};

use super::{get_or_create_child, get_root, kobject_add_attr, kobject_add_writable_attr};
use crate::FsError;

/// `current_clocksource_show`: `"%s\n"`.
fn current() -> String {
    format!("{}\n", cs::current())
}

/// `available_clocksource_show`: each name followed by a space, then `"\n"`.
fn available() -> String {
    let mut out = String::new();
    for name in cs::available() {
        out.push_str(name);
        out.push(' ');
    }
    out.push('\n');
    out
}

/// `current_clocksource_store`.
fn store_current(buf: &[u8]) -> Result<(), FsError> {
    let name = cs::sysfs_get_uname(buf).ok_or(FsError::InvalidData)?;
    cs::set_override(&name);
    Ok(())
}

/// `unbind_clocksource_store`.
fn store_unbind(buf: &[u8]) -> Result<(), FsError> {
    let name = cs::sysfs_get_uname(buf).ok_or(FsError::InvalidData)?;
    cs::unbind(&name).map_err(|e| match e {
        UnbindError::NoDevice => FsError::NoDevice,
        UnbindError::Busy => FsError::Busy,
    })
}

/// The `clocksource` system subsystem and its one device.
pub(super) fn populate() {
    cs::apply_boot_param(narf_boot::cmdline());
    let devices = get_or_create_child(&get_root(), "devices");
    let system = get_or_create_child(&devices, "system");
    let dev = get_or_create_child(&get_or_create_child(&system, "clocksource"), "clocksource0");
    kobject_add_writable_attr(&dev, "current_clocksource", current, store_current);
    kobject_add_attr(&dev, "available_clocksource", available);
    kobject_add_writable_attr(&dev, "unbind_clocksource", String::new, store_unbind);
    dev.modes.lock().insert("unbind_clocksource", 0o200);
}

fn smoke_sysfs_clocksource0() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    populate();
    let Some(dev) = get_root()
        .get_child("devices")
        .and_then(|d| d.get_child("system"))
        .and_then(|s| s.get_child("clocksource"))
        .and_then(|c| c.get_child("clocksource0"))
    else {
        return TestResult::Fail("/sys/devices/system/clocksource/clocksource0 missing");
    };
    let name = cs::current();
    let saved = cs::override_name();
    let r = (|| {
        if dev.attr_show("current_clocksource") != Some(format!("{name}\n"))
            || dev.attr_show("available_clocksource") != Some(format!("{name} \n"))
        {
            return Err("current/available_clocksource text differs");
        }
        if dev.attr_mode("unbind_clocksource") != Some(0o200) {
            return Err("unbind_clocksource is not write-only");
        }
        if dev.attr_store("current_clocksource", b"hpet\n") != Some(Ok(()))
            || dev.attr_show("current_clocksource") != Some(format!("{name}\n"))
            || dev.attr_store("current_clocksource", b"\n\n") != Some(Ok(()))
            || dev.attr_store("current_clocksource", &[b'x'; 32]) != Some(Err(FsError::InvalidData))
        {
            return Err("current_clocksource store differs from Linux");
        }
        if dev.attr_store("unbind_clocksource", b"hpet") != Some(Err(FsError::NoDevice))
            || dev.attr_store("unbind_clocksource", format!("{name}\n").as_bytes())
                != Some(Err(FsError::Busy))
        {
            return Err("unbind_clocksource did not answer ENODEV / EBUSY");
        }
        Ok(())
    })();
    cs::set_override(&saved);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
narf_kernel_test::kernel_test_in!("filesystem/sysfs/clocksource", smoke_sysfs_clocksource0);
