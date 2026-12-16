// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Realtek RTL8152/8153/8155/8156/8157 USB ethernet driver
//! — dual-build.
//!
//! * [`codec`] — the pure wire subset (OCP packing, chip
//!   version decode, descriptor walk, TX descriptor encode,
//!   RX aggregation walks v1/v2, checksum verdicts, link
//!   decode). Compiled in both builds; the built-in binding
//!   in `narf-drivers-usb` (`r8152`) re-exports its core
//!   constants/types.
//! * `module_probe` — the `.ko` (`feature = "module"`): a
//!   working driver over the USB datapath KSYMTAB exports,
//!   publishing a netif. Slice-1 scope stated honestly: the
//!   datapath bring-up (soft reset, version, station
//!   address, MAR/RCR/RMS, RX VLAN enable, CR enable) runs
//!   on reset defaults — the built-in's version-switched
//!   USB/LPM + PHY-init tables and firmware-blob step stay
//!   built-in-only, as do WoL, aggregation timers, MTU
//!   reprogramming and offload advertisement (no module
//!   netif control hook exists). The built-in docs note the
//!   datapath runs on reset defaults without the PHY layer.
//!
//! The facade's `r8152-module-only` feature stops the
//! built-in class registration so parts fall through here.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

use narf_driver_macros::narf_driver;

pub mod codec;

#[cfg(feature = "module")]
mod module_probe;

narf_driver! {
    name: "r8152",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "Realtek RTL8152/8153 USB ethernet",
        target_domain: "net",
        required_caps: "BusDevice:Write,NetIface:Write",
    },
    register: do_register,
    exit: do_exit,
}

/// Built-in: the class registry in `narf-drivers-usb` binds it.
#[cfg(feature = "builtin")]
fn do_register() {}

/// Module: register the VID/PID table against the datapath.
#[cfg(feature = "module")]
fn do_register() {
    module_probe::register();
}

/// Module unload: retire each bound function first.
#[cfg(feature = "module")]
fn do_exit() {
    module_probe::exit();
}
