// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! USB role switch providers (Linux `drivers/usb/roles/`). The class
//! itself is `narf_drivers_extcon::usb_role`.

pub mod intel_xhci;

#[cfg(feature = "kernel-test")]
mod tests;
