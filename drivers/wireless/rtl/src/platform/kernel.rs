// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Built-in platform: the kernel's own crates, re-exported unchanged.
//!
//! Driver files name kernel services as `crate::platform::<crate>::...`
//! (`time`, `lib`, `scheduler`, ...); built in each is the kernel crate
//! itself, so those paths are the kernel's items and the built-in driver is
//! exactly what it was.

pub use narf_bus::MmioRegion;
pub use narf_lib::sync::IrqSafeSpinLock;
pub use narf_scheduler::responsive_spin_until;
pub use narf_time::Deadline;

pub use narf_capabilities as capabilities;
pub use narf_console as console;
pub use narf_firmware as firmware;
pub use narf_io as io;
pub use narf_ipc as ipc;
pub use narf_lib as lib;
pub use narf_net as net;
pub use narf_scheduler as scheduler;
pub use narf_time as time;
pub use narf_wireless::reg::db as regdb;
pub use narf_wireless::reg::policy as regpolicy;

pub use narf_drivers_wireless_rtl_usb as rtl_usb;

/// `narf_drivers_usb` names rtl8xxxu uses.
pub mod usb {
    pub use narf_drivers_usb::device::{USBDevice, UsbError};
}

pub use narf_drivers_wireless_core::{firmware_asset, future_heap, watchdog_work};

/// Start a station worker that polls for received frames without an
/// interrupt: it stays on the CPU it starts on.
pub fn spawn_polled<F: core::future::Future<Output = ()> + Send + 'static>(future: F) {
    narf_scheduler::spawn_with_spec(future, narf_net::napi::polled_pump_spec());
}

/// `narf_bus` names the shared driver code uses.
pub mod bus {
    pub use narf_bus::{BusAddr, MmioRegion, PcieAddr};
}

/// `narf_wireless` kernel-side names (registry events, rfkill).
pub mod wireless {
    pub use narf_wireless::{nl80211, rfkill, WirelessNetIface};
}
