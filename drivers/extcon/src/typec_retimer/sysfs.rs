// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/class/typec_retimer` and its device nodes.
//!
//! Layout, as `device_add` builds it for a class device (the mux
//! class's shape, in this class's directory):
//!
//! ```text
//! <parent>/typec_retimer/<name>/   (or /sys/devices/virtual/typec_retimer/<name>/)
//!   uevent            DEVTYPE=typec_retimer
//!   subsystem -> /sys/class/typec_retimer
//!   device    -> <parent>      (with a parent)
//! /sys/class/typec_retimer/<name> -> the node
//! ```
//!
//! The class has no attributes of its own (`retimer_class` has no
//! `dev_groups`; "there are no new sysfs files being created" —
//! Malani's retimer-class commit). Node creation and removal are
//! the shared class-device code in `typec_mux::sysfs`.
//!
//! Linux ref: `drivers/usb/typec/retimer.c` (`retimer_class`,
//! `typec_retimer_dev_type`), `drivers/usb/typec/class.c`
//! (`typec_init` registers the class), `drivers/base/core.c::dev_uevent`.

extern crate alloc;

use narf_filesystem::sysfs::{class_register, Kobject};
use narf_lib::tcb_arena::TcbArc;

/// `/sys/class/typec_retimer` (`class_register(&retimer_class)`).
pub fn class_dir() -> TcbArc<Kobject> {
    class_register("typec_retimer")
}

/// `typec_init`'s class registration: the directory exists whether
/// or not a retimer registers.
pub fn typec_retimer_class_init() {
    let _ = class_dir();
}
