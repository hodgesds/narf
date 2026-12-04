// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#![no_std]

extern crate alloc;

pub mod mipi_hci;
pub mod nxp;

pub fn register_initcalls() {
    nxp::register();
}
