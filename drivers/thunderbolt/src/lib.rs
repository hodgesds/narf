// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! USB4 native host interface and connection manager — dual-build.
//!
//! PCI discovery includes AMD Pink Sardine and Intel USB4 class controllers.
//! Firmware `_OSC` must grant USB3/DisplayPort ownership before ring zero is
//! started; PCIe tunnelling is additionally programmed only when the `_OSC`
//! grant includes the PCIe bit, and the XDomain engine (host-to-host
//! connections, service discovery, ThunderboltIP networking) runs only when
//! the grant includes the XDomain bit. One actor owns each NHI's DMA rings,
//! config transactions, topology, tunnels, XDomain peers, and retimer
//! enumeration on trained links.
//! Legacy ICM (firmware-CM) hosts are detected from NHI firmware status
//! before ring 0 starts and the native CM stands down for those controllers
//! (see `icm`); the ICM protocol itself is deliberately not implemented.
//!
//! Reference: `/usr/src/linux/drivers/thunderbolt/{pci,nhi,ctl,usb4,path,tunnel}.c`.
//!
//! Single-driver crate: the whole crate is dual-build (built-in rlib or a
//! loadable `.ko`). The full CM compiles only for the built-in build; the
//! `module` build is a working ring-0 datapath slice (ICM stand-down,
//! `_OSC` native-control grant, DMA ring 0, host-router config read,
//! event ACKs) over the PCI KSYMTAB exports. See `module_probe`.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

use narf_driver_macros::narf_driver;

#[cfg(feature = "builtin")]
extern crate alloc;

#[cfg(feature = "builtin")]
pub mod adapter;
#[cfg(feature = "builtin")]
pub mod cm;
#[cfg(feature = "builtin")]
pub mod control;
#[cfg(all(
    feature = "builtin",
    any(feature = "kernel-test", target_arch = "x86_64")
))]
mod creator;
#[cfg(feature = "builtin")]
mod dataring;
#[cfg(feature = "builtin")]
pub mod dp_bw;
#[cfg(feature = "builtin")]
pub mod drom;
#[cfg(feature = "builtin")]
mod firmware;
#[cfg(feature = "builtin")]
pub mod icm;
#[cfg(feature = "builtin")]
pub mod nhi;
#[cfg(feature = "builtin")]
mod pm;
#[cfg(feature = "builtin")]
pub mod retimer;
#[cfg(feature = "builtin")]
mod ring;
#[cfg(feature = "builtin")]
mod runtime;
#[cfg(feature = "builtin")]
pub mod security;
#[cfg(feature = "builtin")]
mod sleep;
#[cfg(feature = "builtin")]
pub mod switch;
#[cfg(feature = "builtin")]
pub mod sysfs;
#[cfg(feature = "builtin")]
mod tbnet;
#[cfg(feature = "builtin")]
pub mod topology;
#[cfg(feature = "builtin")]
pub mod tunnel;
#[cfg(feature = "builtin")]
pub mod xdomain;

#[cfg(all(feature = "builtin", target_arch = "x86_64"))]
mod tests;

#[cfg(all(feature = "builtin", feature = "kernel-test"))]
mod dock_tests;

pub mod codec;

#[cfg(feature = "module")]
mod module_probe;

#[cfg(all(test, feature = "module"))]
extern crate std;
#[cfg(all(test, feature = "module"))]
mod module_tests;

narf_driver! {
    name: "usb4-nhi",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "USB4/Thunderbolt NHI host controller",
        target_domain: "host",
        required_caps: "BusDevice:Write,DmaBuffer:Write",
    },
    register: do_register,
    exit: do_exit,
}

#[cfg(feature = "builtin")]
fn do_register() {
    nhi::register_pci_driver_thunderbolt();
}

#[cfg(feature = "module")]
fn do_register() {
    module_probe::register();
}

/// Module unload: stop ring 0 and release DMA on proven stop.
#[cfg(feature = "module")]
fn do_exit() {
    module_probe::exit();
}

/// Discover controllers during Device init and start native CMs during Late init.
/// With `module-only` nothing is registered: the `.ko` (or no
/// driver) owns the NHI match, never both (#4080).
#[cfg(feature = "builtin")]
pub fn register_initcalls() {
    #[cfg(not(feature = "module-only"))]
    {
        use narf_init::{InitResult, Stage};
        narf_init::register(Stage::Device, "usb4-nhi", || {
            register();
            InitResult::Ok
        });
        narf_init::register(Stage::Late, "usb4-native-cm", runtime::start);
    }
}
