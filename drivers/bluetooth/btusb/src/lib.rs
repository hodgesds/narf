// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! USB Bluetooth HCI controller driver (btusb) — dual-build (built-in or `.ko`).
//!
//! The driver body compiles only for the built-in build: [`btusb`] (endpoint
//! discovery, HCI transport over bulk/interrupt/isochronous endpoints,
//! suspend/resume, detach) and the per-vendor setup in `btusb_intel`,
//! `btusb_rtl`, `btusb_bcm`, `btusb_mtk` and `btusb_qca`. It reaches the USB
//! host stack through `narf-drivers-usb`'s public modules, and the host stack
//! reaches it only through the `bluetooth_hooks` slots installed by
//! [`register_initcalls`].
//!
//! The `module` build (`btusb.ko`, see `module_probe`) registers the
//! Bluetooth interface match through `narf_register_usb_driver` and runs the
//! HCI transport over the `narf_usb_*` transfer exports, publishing each
//! controller to the built-in host stack with `narf_hci_register`. It drives
//! controllers that speak plain HCI; ones that need a vendor firmware
//! download are left to the built-in driver. A kernel built with this
//! crate's `module-only` feature installs no binder, so the attach cascade
//! offers Bluetooth interfaces to the class registry, where the `.ko`'s
//! match sees them.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

use narf_driver_macros::narf_driver;

extern crate alloc;

// The driver reaches the USB host stack through `crate::…` paths.
#[cfg(feature = "builtin")]
#[allow(unused_imports)]
use narf_drivers_usb::{attach, class_registry, control, device, xhci};

#[cfg(feature = "builtin")]
pub mod btusb;
#[cfg(feature = "builtin")]
mod btusb_bcm;
#[cfg(feature = "builtin")]
mod btusb_intel;
#[cfg(feature = "builtin")]
mod btusb_mtk;
#[cfg(feature = "builtin")]
mod btusb_qca;
#[cfg(feature = "builtin")]
mod btusb_rtl;

/// Endpoint discovery and HCI packet framing for USB, shared by both builds.
pub mod hci_usb;

#[cfg(feature = "module")]
mod module_probe;

#[cfg(feature = "kernel-test")]
mod btusb_tests;

narf_driver! {
    name: "btusb",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "USB Bluetooth HCI controller",
        target_domain: "input",
        required_caps: "BusDevice:Write,Bluetooth:Write",
    },
    register: do_register => i32,
    exit: module_probe::exit,
}

/// Built-in: the class-registry entry that gives detach a path to
/// `detach_btusb_slot` (#890), and the idle-suspend hook.
#[cfg(feature = "builtin")]
fn do_register() -> i32 {
    btusb::register_initcalls();
    btusb::register();
    0
}

#[cfg(feature = "module")]
fn do_register() -> i32 {
    module_probe::register()
}

#[cfg(all(feature = "builtin", not(feature = "module-only")))]
fn bind_hook<'a>(
    xhci: &'a xhci::Xhci,
    slot_id: u8,
    vendor_id: u16,
    product_id: u16,
    cfg: &'a [u8],
    hub_port: Option<(u8, u8)>,
) -> narf_drivers_usb::bluetooth_hooks::HookFuture<'a, bool> {
    alloc::boxed::Box::pin(async move {
        btusb::try_bind_btusb_already_addressed(xhci, slot_id, vendor_id, product_id, cfg, hub_port)
            .await
            .is_ok()
    })
}

#[cfg(all(feature = "builtin", not(feature = "module-only")))]
fn wake_watch_hook(xhci: &xhci::Xhci) -> narf_drivers_usb::bluetooth_hooks::HookFuture<'_, ()> {
    alloc::boxed::Box::pin(btusb::wake_suspended_ports(xhci))
}

/// Install the USB stack's Bluetooth hooks and register btusb's Stage::Subsys
/// initcalls. Called by `frame` beside `narf_drivers_usb::register_initcalls`.
/// The hooks are installed immediately, not from an initcall: they only
/// publish kernel-resident functions, and must be in place before the USB
/// supervisor's first attach pass.
///
/// With `module-only` nothing is installed: no binder, no wake watch and no
/// class-registry entry, so the attach cascade offers Bluetooth interfaces
/// to the module class registry, where a loaded `btusb.ko` binds them.
#[cfg(feature = "builtin")]
pub fn register_initcalls() {
    #[cfg(not(feature = "module-only"))]
    {
        narf_drivers_usb::bluetooth_hooks::set_binder(bind_hook);
        narf_drivers_usb::bluetooth_hooks::set_wake_watch(wake_watch_hook);
        narf_init::register(narf_init::Stage::Subsys, "usb-btusb", || {
            register();
            narf_init::InitResult::Ok
        });
    }
}
