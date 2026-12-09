// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux device placement: drivers/base/core.c (device_add,
// get_device_parent, device_add_class_symlinks) and fs/sysfs/symlink.c
// (sysfs_create_link) / fs/kernfs/symlink.c (kernfs_get_target_path).
// Linux kernel credits: see LICENSES.md.

//! A class device that has a parent device, and plain device-to-device
//! links.
//!
//! `device_add` puts a class device whose parent is not itself a class
//! device in a directory named after the class under the parent
//! (`get_device_parent`): `<parent>/power_supply/BAT0`. The class
//! directory then holds a link to it, and the device links back to its
//! parent (`device`) and its class (`subsystem`)
//! (`device_add_class_symlinks`).

use alloc::string::String;
use alloc::sync::Arc;

use super::block_host::rel_link;
use super::{class_register, get_or_create_child, Kobject};

/// `sysfs_create_link(kobj, target, name)`: a link in `kobj` to `target`,
/// stored relative as kernfs stores it.
pub fn sysfs_create_link(kobj: &Kobject, target: &Kobject, name: &str) {
    kobj.add_symlink(String::from(name), rel_link(&kobj.path(), &target.path()));
}

/// `device_add` of class device `name` of `class` with parent `parent`:
/// `<parent>/<class>/<name>/`, its `device` and `subsystem` links, and
/// `/sys/class/<class>/<name>` pointing at it. Returns the device's
/// directory (the existing one when called again).
pub fn class_device_with_parent(
    parent: &Arc<Kobject>,
    class: &'static str,
    name: &str,
) -> Arc<Kobject> {
    let glue = get_or_create_child(parent, class);
    let node = get_or_create_child(&glue, name);
    let class_dir = class_register(class);
    sysfs_create_link(&node, parent, "device");
    sysfs_create_link(&node, &class_dir, "subsystem");
    sysfs_create_link(&class_dir, &node, name);
    node
}

#[cfg(feature = "kernel-test")]
#[path = "class_glue_tests.rs"]
mod tests;
