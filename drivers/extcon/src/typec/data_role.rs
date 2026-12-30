// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The Type-C port `data_role` attribute.
//!
//! Linux ref: `drivers/usb/typec/class.c::data_role_show` /
//! `data_role_store` and `typec_set_data_role` (which this crate's
//! [`TypecConnector::set_data_role`] / `update_firmware` follow: a change
//! notifies pollers of `data_role` and sends `KOBJ_CHANGE`).

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::sync::Arc;

use narf_filesystem::sysfs::{kobject_add_attr, kobject_add_writable_attr, Kobject};
use narf_filesystem::FsError;

use super::{PortDataCaps, TypecConnector, TypecDataRole};
use crate::usb_role::sysfs::store_error;
use crate::usb_role::sysfs_streq;
use narf_lib::tcb_arena::TcbArc;

/// `typec_data_roles[]`, indexed by `enum typec_data_role`.
pub const TYPEC_DATA_ROLES: [&str; 2] = ["device", "host"];

/// `data_role_show`: a DRD port lists both roles with the current one
/// bracketed; a single-role port shows only its role, bracketed.
pub fn data_role_show(caps: PortDataCaps, role: TypecDataRole) -> String {
    if caps == PortDataCaps::Drd {
        return match role {
            TypecDataRole::Host => "[host] device\n",
            TypecDataRole::Device => "host [device]\n",
        }
        .to_string();
    }
    let name = match role {
        TypecDataRole::Device => TYPEC_DATA_ROLES[0],
        TypecDataRole::Host => TYPEC_DATA_ROLES[1],
    };
    alloc::format!("[{name}]\n")
}

/// `data_role_store`: `-EOPNOTSUPP` without a port-driver `dr_set`,
/// `-EINVAL` for anything but `device`/`host`, `-EOPNOTSUPP` on a port that
/// is not DRD, else the port driver's answer. The swap may sleep: the
/// store waits for it through [`narf_filesystem::wait_sync`], which parks
/// the writing task (sysfs calls stores with no lock of its own held).
pub fn data_role_store(conn: &TypecConnector, buf: &[u8]) -> Result<(), i64> {
    if !conn.has_dr_set() {
        return Err(narf_lib::errno::EOPNOTSUPP);
    }
    let buf = buf.split(|b| *b == 0).next().unwrap_or(&[]);
    let role = match TYPEC_DATA_ROLES.iter().position(|r| sysfs_streq(buf, r)) {
        Some(0) => TypecDataRole::Device,
        Some(_) => TypecDataRole::Host,
        None => return Err(narf_lib::errno::EINVAL),
    };
    narf_filesystem::wait_sync(conn.request_data_role(role))
}

/// Add `data_role` to the port's node and record the node so data role
/// changes are announced on it. It is writable (0644) only on a DRD port
/// whose driver can swap (`typec_attr_is_visible`); otherwise 0444, and a
/// write fails at open as it does on Linux.
pub fn add_data_role_attr(port: &TcbArc<Kobject>, conn: &Arc<TypecConnector>, writable: bool) {
    conn.set_kobject(port);
    let show = Arc::downgrade(conn);
    let show = move || match show.upgrade() {
        Some(c) => data_role_show(c.data_caps(), c.typec_data_role()),
        None => String::new(),
    };
    if !writable {
        kobject_add_attr(port, "data_role", show);
        return;
    }
    let store = Arc::downgrade(conn);
    kobject_add_writable_attr(port, "data_role", show, move |buf| {
        let c = store.upgrade().ok_or(FsError::NoDevice)?;
        data_role_store(&c, buf).map_err(store_error)
    });
}
