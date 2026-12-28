// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux device placement: drivers/base/core.c (device_add,
// get_device_parent, device_add_class_symlinks) and fs/sysfs/symlink.c
// (sysfs_create_link) / fs/kernfs/symlink.c (kernfs_get_target_path).
// Linux kernel credits: see LICENSES.md.

//! Class devices placed as `device_add` places them, and plain
//! device-to-device links.
//!
//! `device_add` puts a class device whose parent is not itself a class
//! device in a directory named after the class under the parent
//! (`get_device_parent`): `<parent>/power_supply/BAT0`. A class device
//! without a parent goes in the class's directory under
//! `/sys/devices/virtual`: `/sys/devices/virtual/thermal/thermal_zone0`.
//! The class directory then holds a link to it, and the device links back
//! to its parent (`device`, when it has one) and its class (`subsystem`)
//! (`device_add_class_symlinks`).

use alloc::format;
use alloc::string::String;

use super::block_host::rel_link;
use super::{class_register, get_or_create_child, get_root, Kobject};
use narf_lib::tcb_arena::TcbArc;

/// `sysfs_create_link(kobj, target, name)`: a link in `kobj` to `target`,
/// stored relative as kernfs stores it.
pub fn sysfs_create_link(kobj: &Kobject, target: &Kobject, name: &str) {
    kobj.add_symlink(String::from(name), rel_link(&kobj.path(), &target.path()));
}

/// `device_add` of class device `name` of `class` with parent `parent`:
/// `<parent>/<class>/<name>/`, its `device` and `subsystem` links, and
/// `/sys/class/<class>/<name>` pointing at it. Returns the device's
/// directory (the existing one when called again), `None` when the class
/// already has another device of that name (`device_add` fails with
/// `-EEXIST` creating the class link).
pub fn class_device_with_parent(
    parent: &TcbArc<Kobject>,
    class: &'static str,
    name: &str,
) -> Option<TcbArc<Kobject>> {
    class_device_add(parent, Some(parent), class, name)
}

/// `device_add` of class device `name` of `class` without a parent:
/// `/sys/devices/virtual/<class>/<name>/`, its `subsystem` link, and
/// `/sys/class/<class>/<name>` pointing at it. Returns the device's
/// directory (the existing one when called again), `None` when the class
/// already has another device of that name.
pub fn class_device_virtual(class: &'static str, name: &str) -> Option<TcbArc<Kobject>> {
    let virtual_dir = get_or_create_child(&get_or_create_child(&get_root(), "devices"), "virtual");
    class_device_add(&virtual_dir, None, class, name)
}

fn class_device_add(
    glue_parent: &TcbArc<Kobject>,
    parent: Option<&TcbArc<Kobject>>,
    class: &'static str,
    name: &str,
) -> Option<TcbArc<Kobject>> {
    let class_dir = class_register(class);
    let glue = get_or_create_child(glue_parent, class);
    // The class directory names each of its devices once: a directory of
    // a parentless legacy registration, or a link to another device.
    let own = rel_link(&class_dir.path(), &format!("{}/{name}", glue.path()));
    if class_dir.get_child(name).is_some()
        || class_dir.get_symlink(name).is_some_and(|link| link != own)
    {
        return None;
    }
    let node = get_or_create_child(&glue, name);
    if let Some(parent) = parent {
        sysfs_create_link(&node, parent, "device");
    }
    sysfs_create_link(&node, &class_dir, "subsystem");
    sysfs_create_link(&class_dir, &node, name);
    Some(node)
}

#[cfg(feature = "kernel-test")]
#[path = "class_glue_tests.rs"]
mod tests;
