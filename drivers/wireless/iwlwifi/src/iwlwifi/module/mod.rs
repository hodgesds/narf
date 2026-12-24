// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! iwlwifi as a loadable module (`iwlwifi.ko`).
//!
//! The driver's identity, firmware, PCIe transport and station layers are the
//! same source in both builds. What a `.ko` cannot link — the kernel crates —
//! [`kernel`] provides under the same names over `narf-module-rt` and the
//! KABI. What differs in shape, not just in name, lives here:
//!
//! - [`pci`] — the PCI binding: identity, the per-family profile and its
//!   firmware, the driver's [`super::runtime::Hardware`];
//! - [`netdev`] — the Gen3 (Ty/So/Ma/Bz/Sc) station: `Device`'s station
//!   subset over the same `Hardware` and `connection::Connection`;
//! - [`mvm_netdev`] — the Gen2 (AX200/AX201) station: `mvm_device`'s station
//!   subset over the same `mvm_boot::Owner`;
//!   both publish one `wlan%d` netdev and wiphy through the netif bridge and
//!   the `WIFI` family host (version 2): scan, association with the
//!   in-driver supplicant, the data path, link loss;
//! - [`firmware_asset`] — firmware with its verified signer and digest;
//! - [`regulatory`] — the kernel's regulatory domain (`narf_wireless_regdomain`);
//! - [`station_ext`] — the host's station extensions both radios carry:
//!   CQM, channel-switch and Michael MIC failure events, station
//!   statistics and survey, the user TX power;
//! - [`system_pm`] — system sleep (`narf_register_device_pm`), with
//!   [`wowlan`]'s D3 configuration for an associated station;
//! - [`monitor`] — monitor mode for both radios (`SET_IFTYPE` /
//!   `SET_MONITOR_CHANNEL`, the listener, AF_PACKET capture and radiotap
//!   injection through the KABI monitor-TX hook);
//! - [`scheduled`] — the scheduled scan (`ext::SCHED_SCAN`) of an idle
//!   station (Gen2 in `mvm_scheduled.rs`, under [`mvm_netdev`]);
//! - [`absent`] — the roles the module does not carry, as uninhabited types.
//! BIOS acquisition (`bios_platform.rs`) uses the bound device's fixed
//! firmware KABI and the shared BIOS parsers and publication owner.
//!
//! Scope is every id of the built-in table. Built in only: AP/P2P, the
//! associated (MLD) scheduled scan, MLO further links, Gen2 roaming.

pub(crate) mod absent;
pub mod kernel;
pub(crate) mod monitor;
pub(crate) mod mvm_netdev;
pub(crate) mod netdev;
pub(crate) mod pci;
pub(crate) mod regulatory;
pub(crate) mod scheduled;
pub(crate) mod station_ext;
pub(crate) mod system_pm;
pub(crate) mod wowlan;

use core::sync::atomic::{AtomicU64, Ordering};
use narf_module_rt::exec::Executor;

/// The module's executor: every driver future runs here, driven by the 1 ms
/// device poller and by each MSI-X vector callback.
pub static EXEC: Executor = Executor::new();

/// The probed device's token; 0 until probe.
static DEVICE: AtomicU64 = AtomicU64::new(0);

/// Record the probed device (the token every device export takes).
pub(crate) fn set_device(dev: u64) {
    DEVICE.store(dev, Ordering::Release);
}

/// The probed device's token.
pub(crate) fn device() -> u64 {
    DEVICE.load(Ordering::Acquire)
}

/// `narf_module_init`: install the kernel DRBG as the protocol code's entropy
/// source, then register the PCI ids. The rest happens in probe.
pub fn register() {
    pci::install_entropy();
    pci::register_pci_driver();
}

/// The firmware loader, under the name the driver uses (`crate::firmware_asset`).
pub mod firmware_asset;
