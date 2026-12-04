// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! The built-in backend: the kernel crates themselves.
//!
//! Re-exporting an extern crate under its own name resolves to the same
//! crate, so a driver file's `use crate::os::narf_net;` is a no-op here.

pub(crate) use ::narf_bus;
pub(crate) use ::narf_console;
pub(crate) use ::narf_driver_runtime;
pub(crate) use ::narf_drivers;
pub(crate) use ::narf_drivers_hwmon;
pub(crate) use ::narf_firmware_fdt;
pub(crate) use ::narf_interrupts;
pub(crate) use ::narf_io;
pub(crate) use ::narf_ipc;
pub(crate) use ::narf_lib;
pub(crate) use ::narf_net;
pub(crate) use ::narf_power;
pub(crate) use ::narf_scheduler;
pub(crate) use ::narf_time;
