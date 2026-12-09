// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The switch's device node and `/sys/class/usb_role`.
//!
//! Layout, as `device_add` builds it for a class device:
//!
//! ```text
//! <parent>/usb_role/<name>/         (or /sys/devices/virtual/usb_role/<name>/)
//!   role              rw, only with allow_userspace_control (usb_role_switch_is_visible)
//!   uevent            DEVTYPE=usb_role_switch, USB_ROLE_SWITCH=<name>
//!   subsystem -> /sys/class/usb_role
//!   device    -> <parent>           (with a parent)
//!   software_node -> /sys/kernel/software_nodes/...  (software-node fwnode)
//! /sys/class/usb_role/<name> -> the node
//! ```
//!
//! LINUX-GAP: the `connector` link to the Type-C port the switch serves
//! (`connector_bind`, through the component framework and the Type-C port
//! mapper's `_PLD` matching) is not created.
//!
//! Linux ref: `drivers/usb/roles/class.c` (`role_show`, `role_store`,
//! `usb_role_switch_is_visible`, `usb_role_switch_uevent`,
//! `usb_role_dev_type`), `drivers/base/core.c::dev_uevent`
//! (`DEVTYPE=` precedes the type's own variables).

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;

use narf_filesystem::sysfs::{
    class_register, get_or_create_child, get_root, kobject_add_uevent_attr,
    kobject_add_writable_attr, kobject_emit_uevent, Kobject,
};
use narf_filesystem::uevent::UeventAction;
use narf_filesystem::FsError;

use super::{parse_role, usb_role_string, UsbRoleSwitch};
use crate::fwnode::{relative_link, software_node_notify, software_node_notify_remove};

/// `/sys/class/usb_role` (`class_register(&role_class)`).
pub fn class_dir() -> Arc<Kobject> {
    class_register("usb_role")
}

/// `usb_roles_init`: the class directory exists whether or not a switch
/// registers.
pub fn usb_roles_init() {
    let _ = class_dir();
}

fn virtual_container() -> Arc<Kobject> {
    let devices = get_or_create_child(&get_root(), "devices");
    let virt = get_or_create_child(&devices, "virtual");
    get_or_create_child(&virt, "usb_role")
}

/// The `uevent` body (`dev_uevent` + `usb_role_switch_uevent`).
pub fn uevent_body(name: &str) -> String {
    format!("DEVTYPE=usb_role_switch\nUSB_ROLE_SWITCH={name}\n")
}

/// The positive errno a store returned, as the `FsError` `write(2)` reports.
pub fn store_error(errno: i64) -> FsError {
    use narf_lib::errno::*;
    match errno {
        EINVAL => FsError::InvalidData,
        // LINUX-GAP: write(2) answers FsError::Unsupported with EINVAL
        // (copy_fs_errno); Linux returns EOPNOTSUPP here.
        EOPNOTSUPP => FsError::Unsupported,
        ETIMEDOUT => FsError::TransferTimedOut,
        EBUSY => FsError::Busy,
        // LINUX-GAP: write(2) parks and re-runs a store that answers
        // FsError::WouldBlock, so EAGAIN ("port not ready, try again")
        // surfaces as EBUSY.
        EAGAIN => FsError::Busy,
        ENODEV => FsError::NoDevice,
        ENOTCONN => FsError::NotConnected,
        EPERM => FsError::OperationNotPermitted,
        EREMOTEIO => FsError::RemoteIo,
        EPROTO => FsError::Protocol,
        // EIO, and any errno without a closer FsError: a failed device
        // operation.
        _ => FsError::Io(narf_block::BlockError::IOError),
    }
}

/// Create the switch's node under `parent` (or the virtual devices tree),
/// link it into the class and announce it with `KOBJ_ADD`. Idempotent.
pub(super) fn publish(sw: &Arc<UsbRoleSwitch>, parent: Option<&Arc<Kobject>>) {
    if sw.kobj.lock().is_some() {
        return;
    }
    // get_device_parent: a class device below a real parent sits in the
    // parent's `<class>` glue directory.
    let container = match parent {
        Some(p) => get_or_create_child(p, "usb_role"),
        None => virtual_container(),
    };
    let node = get_or_create_child(&container, sw.name());
    if sw.allow_userspace_control() {
        let show_sw = Arc::downgrade(sw);
        let store_sw = Arc::downgrade(sw);
        kobject_add_writable_attr(
            &node,
            "role",
            // Both wait on `sw->lock` and the provider, which may sleep:
            // through wait_sync, which parks the writing task (sysfs calls
            // these with no lock of its own held).
            move || {
                // role_show: sprintf(buf, "%s\n", usb_roles[role]).
                let role = match show_sw.upgrade() {
                    Some(sw) => narf_filesystem::wait_sync(sw.get_role()),
                    None => super::UsbRole::None,
                };
                format!("{}\n", usb_role_string(role))
            },
            move |buf| {
                // role_store.
                let role = parse_role(buf).map_err(store_error)?;
                let sw = store_sw
                    .upgrade()
                    .ok_or(store_error(narf_lib::errno::EOPNOTSUPP))?;
                narf_filesystem::wait_sync(sw.set_role(role)).map_err(store_error)
            },
        );
    }
    kobject_add_uevent_attr(&node, uevent_body(sw.name()));
    let class = class_dir();
    node.add_symlink("subsystem", relative_link(&node, &class));
    if let Some(p) = parent {
        node.add_symlink("device", relative_link(&node, p));
    }
    class.add_symlink(String::from(sw.name()), relative_link(&class, &node));
    if let Some(fwnode) = sw.fwnode() {
        software_node_notify(&node, fwnode);
    }
    // The parent first: unpublish reads it once it finds the node.
    *sw.parent.lock() = parent.cloned();
    {
        let mut slot = sw.kobj.lock();
        if slot.is_some() {
            return;
        }
        *slot = Some(node.clone());
    }
    kobject_emit_uevent(&node, UeventAction::Add);
}

/// Undo [`publish`]: `KOBJ_REMOVE`, the class link, the node, and the glue
/// directory once empty (`cleanup_glue_dir`).
pub(super) fn unpublish(sw: &UsbRoleSwitch) {
    let Some(node) = sw.kobj.lock().take() else {
        return;
    };
    kobject_emit_uevent(&node, UeventAction::Remove);
    if let Some(fwnode) = sw.fwnode() {
        software_node_notify_remove(&node, fwnode);
    }
    class_dir().remove_symlink(sw.name());
    let container = match sw.parent.lock().take() {
        Some(parent) => parent.get_child("usb_role").map(|c| (Some(parent), c)),
        None => Some((None, virtual_container())),
    };
    if let Some((parent, container)) = container {
        container.remove_child(sw.name());
        if let Some(parent) = parent {
            if container.child_names().is_empty() {
                parent.remove_child("usb_role");
            }
        }
    }
}
