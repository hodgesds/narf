// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The declared mode of an attribute that is not the default (0444, or
//! 0644 with a store): `DEVICE_ATTR_WO`'s 0200, say, which only root may
//! open. Linux ref: `struct attribute::mode` (include/linux/sysfs.h).

use super::Kobject;

/// Declare attribute `name` of `kobj` with `mode`, for drivers outside
/// this crate that publish write-only (`__ATTR_WO`, 0200) or root-only
/// attributes through [`super::kobject_add_writable_attr`].
pub fn kobject_set_attr_mode(kobj: &Kobject, name: &'static str, mode: u16) {
    kobj.modes.lock().insert(name, mode);
}
