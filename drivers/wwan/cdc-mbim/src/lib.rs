// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! USB CDC-MBIM modem binding — dual-build (built-in or loadable `.ko`).
//!
//! The built-in binding lives in [`usb_mbim`] (class-registry claim,
//! descriptor and class-request bring-up, control port, RX/notification
//! pumps, raw-IP bearer handoff) on top of the WWAN core
//! (`narf-drivers-wwan-core`); `narf-drivers-wwan` re-exports it.
//!
//! The `module` build is a working driver, not registration-only: it
//! registers the same CDC-MBIM interface match (class 0x02
//! Communications, subclass 0x0E MBIM, any protocol) through
//! `narf_register_usb_driver`, then runs the bring-up conversation
//! (MBIM_OPEN, CID_CONNECT session 0, CID_IP_CONFIGURATION_INFO) over
//! the `narf_usb_*` transfer exports and publishes the bearer through
//! `narf_usb_netif_register_with_context`. See `module_probe`.
//! [`codec`] is the pure wire subset both builds share.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

use narf_driver_macros::narf_driver;

#[cfg(feature = "builtin")]
extern crate alloc;

// `usb_mbim` reaches the core through `crate::…` paths.
#[cfg(feature = "builtin")]
#[allow(unused_imports)]
use narf_drivers_wwan_core::{
    bearer, mbim, register_port, session, WwanError, WwanPort, WwanPortKind,
};

pub mod codec;

#[cfg(feature = "builtin")]
pub mod usb_mbim;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "cdc_mbim",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "USB CDC-MBIM cellular modem",
        target_domain: "net",
        required_caps: "BusDevice:Write,NetIface:Write",
    },
    register: do_register,
    exit: do_exit,
}

#[cfg(feature = "builtin")]
fn do_register() {
    usb_mbim::register();
}

#[cfg(feature = "module")]
fn do_register() {
    module_probe::register();
}

/// Module unload: deactivate/close and free probe buffers before the
/// kernel's bus-teardown sweep retires the device contexts.
#[cfg(feature = "module")]
fn do_exit() {
    module_probe::exit();
}
