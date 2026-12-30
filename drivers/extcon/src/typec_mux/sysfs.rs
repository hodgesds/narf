// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/class/typec_mux` and its device nodes.
//!
//! Layout, as `device_add` builds it for a class device:
//!
//! ```text
//! <parent>/typec_mux/<name>/   (or /sys/devices/virtual/typec_mux/<name>/)
//!   uevent            DEVTYPE=orientation_switch | DEVTYPE=mode_switch
//!   subsystem -> /sys/class/typec_mux
//!   device    -> <parent>      (with a parent)
//!   software_node -> /sys/kernel/software_nodes/...  (software-node fwnode)
//! /sys/class/typec_mux/<name> -> the node
//! ```
//!
//! The class has no attributes of its own (`typec_mux_class` has no
//! `dev_groups`; the device types carry only a name).
//!
//! Linux ref: `drivers/usb/typec/mux.c` (`typec_switch_dev_type`,
//! `typec_mux_dev_type`, `typec_mux_class`), `drivers/usb/typec/class.c`
//! (`typec_init` registers the class), `drivers/base/core.c::dev_uevent`.

extern crate alloc;

use alloc::format;
use alloc::string::String;

use narf_filesystem::sysfs::{
    class_register, get_or_create_child, get_root, kobject_add_uevent_attr, kobject_emit_uevent,
    Kobject,
};
use narf_filesystem::uevent::UeventAction;

use super::ClassDevice;
use crate::fwnode::{relative_link, software_node_notify, software_node_notify_remove};
use narf_lib::tcb_arena::TcbArc;

/// `/sys/class/typec_mux` (`class_register(&typec_mux_class)`).
pub fn class_dir() -> TcbArc<Kobject> {
    class_register("typec_mux")
}

/// `typec_init`'s class registration: the directory exists whether or not
/// a switch or mux registers.
pub fn typec_mux_class_init() {
    let _ = class_dir();
}

fn virtual_container(class: &str) -> TcbArc<Kobject> {
    let devices = get_or_create_child(&get_root(), "devices");
    let virt = get_or_create_child(&devices, "virtual");
    get_or_create_child(&virt, class)
}

/// The `uevent` body (`dev_uevent`: the device type's name).
pub fn uevent_body(devtype: &str) -> String {
    format!("DEVTYPE={devtype}\n")
}

/// Create the device's node, link it into the class and announce it with
/// `KOBJ_ADD`. Idempotent.
pub(crate) fn publish(dev: &ClassDevice, parent: Option<&TcbArc<Kobject>>) {
    if dev.kobj.lock().is_some() {
        return;
    }
    let container = match parent {
        Some(p) => get_or_create_child(p, dev.class_name()),
        None => virtual_container(dev.class_name()),
    };
    let node = get_or_create_child(&container, dev.name());
    kobject_add_uevent_attr(&node, uevent_body(dev.devtype()));
    let class = class_register(dev.class_name());
    node.add_symlink("subsystem", relative_link(&node, &class));
    if let Some(p) = parent {
        node.add_symlink("device", relative_link(&node, p));
    }
    class.add_symlink(String::from(dev.name()), relative_link(&class, &node));
    if let Some(fwnode) = dev.fwnode() {
        software_node_notify(&node, fwnode);
    }
    *dev.parent.lock() = parent.cloned();
    {
        let mut slot = dev.kobj.lock();
        if slot.is_some() {
            return;
        }
        *slot = Some(node.clone());
    }
    kobject_emit_uevent(&node, UeventAction::Add);
}

/// Undo [`publish`]: `KOBJ_REMOVE`, the class link, the node, and the glue
/// directory once empty (`cleanup_glue_dir`).
pub(crate) fn unpublish(dev: &ClassDevice) {
    let Some(node) = dev.kobj.lock().take() else {
        return;
    };
    kobject_emit_uevent(&node, UeventAction::Remove);
    if let Some(fwnode) = dev.fwnode() {
        software_node_notify_remove(&node, fwnode);
    }
    class_register(dev.class_name()).remove_symlink(dev.name());
    let parent = dev.parent.lock().take();
    let container = match parent {
        Some(parent) => parent
            .get_child(dev.class_name())
            .map(|c| (Some(parent), c)),
        None => Some((None, virtual_container(dev.class_name()))),
    };
    if let Some((parent, container)) = container {
        container.remove_child(dev.name());
        if let Some(parent) = parent {
            if container.child_names().is_empty() {
                parent.remove_child(dev.class_name());
            }
        }
    }
}
