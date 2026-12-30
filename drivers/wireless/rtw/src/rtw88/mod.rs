// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtw88/. See LICENSES.md.

//! Realtek RTW88 family PCIe bring-up and retained RTL8822CE station.
//!
//! Targets the three chips most common on AMD Zen2 laptops:
//!
//! - **RTL8821CE** — Wi-Fi 5 1x1 (`10ec:c821`).
//! - **RTL8822CE** — Wi-Fi 5 2x2 (`10ec:c822`).
//! - **RTL8822BE** — Wi-Fi 5 2x2, older B-cut (`10ec:b822`).
//!
//! RTL8822CE retains one owner through factory/OTP capture, authenticated
//! section firmware, MAC/PHY tables, signed measured board qualification,
//! bounded calibration and an awake channel1 legacy20 station. Its native
//! DMA/CCX receipts drive host Open/WPA2-PSK and software CCMP through the
//! same registered Device used by kernel DHCP. The initial data profile
//! requires basic1Mbps and a fresh lifecycle after terminal closure.
//!
//! RTL8821CE retains the same firmware/DMA owner through exact-chip calibration,
//! separately qualified operating power and native station. Both C21/C22 may
//! separately qualify legacy rates/WMM, HT20 and RX/TX Block Ack. RTL8822BE
//! retains diagnostic identification. Physical validation and genuine measured
//! deployment board/power assets remain separate gates.
//!
//! ## Loadable module
//!
//! With `--features module` this same tree builds into `rtw88.ko` for the
//! RTL8821CU / RTL8822BU USB functions: `platform` supplies the kernel
//! crates' names over `narf-module-rt` and the KABI, `usb_kabi.rs` binds
//! the USB function (the KABI side of `usb_driver.rs`) and
//! `iface_module.rs` publishes the station shell's netdev. The PCI
//! platform (BAR2/DMA over the KABI, `pci_kabi.rs`, shared `pci_park.rs`)
//! builds in the module too, but its probe still refuses (`-ENOSYS`)
//! until the PCI owner compiles there; the PCI owner, system PM and USB
//! recovery are `builtin`-only. See
//! `drivers/wireless/specification/spec.md` §4.8.
//!
//! ## References (all GPL-2.0; NARF is GPL-2.0-or-later)
//!
//! - Linux `drivers/net/wireless/realtek/rtw88/pci.c`
//!   — `rtw_pci_probe`, `rtw_pci_id_table` (v6.6 ~L1620..L1750)
//! - Linux `drivers/net/wireless/realtek/rtw88/main.c`
//!   — `rtw_power_on` (v6.6 ~L1900..L2100)
//! - Linux `drivers/net/wireless/realtek/rtw88/mac.c`
//!   — `rtw_pwr_seq_parser`, `rtw_mac_init` (v6.6 ~L140..L280)
//! - Linux `drivers/net/wireless/realtek/rtw88/efuse.c`
//!   — `rtw_efuse_read` (v6.6 ~L50..L200)
//! - Linux `drivers/net/wireless/realtek/rtw88/reg.h`
//!   — REG_* offsets
//! - Linux `drivers/net/wireless/realtek/rtw88/rtw8822c.c` /
//!   `rtw8821c.c` — per-chip PWR-seq tables (only the cross-chip
//!   prologue is used here)
//! - Realtek public RTL8822C datasheet — vendor signage on register
//!   names

#![allow(dead_code)]

/// 5GHz channel facts + the `Width` bandwidth type, shared with the loadable
/// `.ko` (lives in `narf-drivers-wireless-rtl-chip`); re-exported so the
/// in-crate `super::band5::…` users resolve unchanged.
pub(crate) use narf_drivers_wireless_rtl_chip::band5;
mod bf;
mod calibration8821c;
mod calibration8822b;
mod channel_policy;
mod coding;
#[cfg(feature = "kernel-test")]
mod coding_tests;
mod coex;
#[cfg(feature = "kernel-test")]
mod coex_tests;
mod command;
mod dack;
mod dm;
#[cfg(feature = "kernel-test")]
mod dm_station_tests;
#[cfg(feature = "kernel-test")]
mod dm_tests;
mod dma_stop;
mod dpk;
#[cfg(feature = "kernel-test")]
mod dpk_tests;
pub mod efuse;
pub mod efuse8822b;
mod endpoints;
mod fallback;
#[cfg(feature = "kernel-test")]
mod fallback_tests;
mod firmware_lifecycle;
#[cfg(feature = "builtin")]
mod firmware_native;
mod firmware_transport;
#[cfg(feature = "builtin")]
mod functions;
#[cfg(feature = "builtin")]
pub mod fw;
mod hardware;
mod ht;
mod ht40;
#[cfg(feature = "builtin")]
pub mod operating_reset;
mod vht;
#[cfg(feature = "builtin")]
pub use operating_reset::{reset_function, Error as OperatingResetError};
#[cfg(feature = "builtin")]
mod rejoin;
#[cfg(feature = "builtin")]
mod runtime_idle;
mod runtime_ps_scope;
mod runtime_ps_wire;
#[cfg(feature = "builtin")]
pub use firmware_transport::runtime_lps::{
    lps_function, lps_request_function, lps_request_usb, lps_usb, Error as RuntimeSleepError,
};
#[cfg(feature = "builtin")]
pub use runtime_idle::{idle_function, RuntimeIdle};
#[cfg(feature = "builtin")]
mod system_pm;
#[cfg(feature = "builtin")]
mod system_pm_native;
#[cfg(feature = "builtin")]
mod system_pm_wire;
mod system_pm_worker;
#[cfg(feature = "builtin")]
pub use rejoin::{rejoin_function, Error as RejoinError};
mod rx_ba;
mod rx_ba_power;
mod tracking8821c;
mod tracking8822b;
pub use tracking8821c::Request as PowerTrackingRequest;
mod tx_ba;
mod tx_ba_power;
#[cfg(feature = "kernel-test")]
mod tx_ba_tests;
#[cfg(feature = "kernel-test")]
mod tx_ba_tid_tests;
pub use tx_ba_power::Request as TxBaRequest;
#[cfg(feature = "kernel-test")]
mod rx_ba_tests;
pub use rx_ba_power::Request as RxBaRequest;
mod chip_bridge;
#[cfg(feature = "kernel-test")]
mod ht_tests;
pub(super) mod interface;
mod mac;
mod operating8821c;
mod operating8822b;
pub(super) mod packet_core;
pub(super) mod packet_format;
mod packet_phy;
#[cfg(feature = "builtin")]
mod pci_firmware;
mod phy;
#[path = "phy/rtl8821c.rs"]
mod phy8821c;
mod phy8822b;
mod power_policy;
#[cfg(feature = "builtin")]
mod probe_guard;
mod protection;
#[cfg(feature = "kernel-test")]
mod protection_tests;
mod qos;
#[cfg(feature = "kernel-test")]
mod qos_tests;
pub use protection::Request as RtsRequest;
mod publication;
mod qualification;
pub use qualification::Request as ContinuationRequest;
#[cfg(feature = "builtin")]
mod native8822b;
mod radio;
mod radio8821c;
mod radio8822b;
mod reserved_page;
mod scan;
#[cfg(feature = "kernel-test")]
mod scan_tests;
mod security_cam;
#[cfg(feature = "builtin")]
mod sibling;
mod station;
pub(super) mod station_control;
mod station_power8821c;
mod station_profile;
/// RTL8821CU USB host-interface transport (Linux rtw88/usb.c).
mod usb;
/// RTL8821CU USB driver registration (Linux rtw88/rtw8821cu.c).
mod usb_driver;
/// RTL8821CU firmware/register backend (Linux rtw88/usb.c `rtw_usb_ops`).
mod usb_firmware;
#[cfg(feature = "kernel-test")]
mod usb_firmware_tests;
/// RTL8821CU USB packet owner (Linux rtw88/usb.c TX queues, RX split).
mod usb_packet;
#[cfg(feature = "kernel-test")]
mod usb_packet_tests;
#[cfg(feature = "builtin")]
/// RTL8821CU USB reset, rejoin, IPS and system sleep (Linux rtw88 core
/// restart over usb.c).
pub mod usb_recovery;
#[cfg(feature = "kernel-test")]
mod usb_recovery_tests;
#[cfg(feature = "kernel-test")]
mod usb_tests;
mod wmm;
mod wow;
pub use calibration8821c::{Error as C21CalibrationError, Request as C21CalibrationRequest};
pub use firmware_lifecycle::{Stage as FirmwareStage, Status as FirmwareStatus};
pub use firmware_transport::{Error as FirmwareError, Info as FirmwareInfo};
pub use ht::Request as Ht20Request;
pub use mac::Info as MacInfo;
pub use operating8821c::{Info as C21OperatingPowerInfo, Request as C21OperatingPowerRequest};
pub use phy::Info as PhyTablesInfo;
pub use power_policy::{Error as PowerError, Permission as PowerPermission};
pub use radio::Info as RadioInfo;
pub use radio8821c::Info as C21CalibrationInfo;
pub use radio8821c::StationInfo as C21StationRadioInfo;
pub use station_power8821c::Request as C21StationRequest;
pub use station_profile::Request as C22LegacyWmmRequest;
pub use station_profile::Request as C21LegacyWmmRequest;
#[cfg(feature = "builtin")]
pub mod pci;
/// Parked-DMA command policy, shared by both builds: built in over
/// `narf-bus`, in the module over `platform::narf_bus`.
pub mod pci_park;

#[cfg(any(test, feature = "kernel-test"))]
mod pci_park_tests;
pub mod power;
mod power_tables;
pub mod regs;

#[cfg(feature = "builtin")]
pub use pci::{name_for, probe, provision, provision_function, register_pci_driver, Rtw88Device};
pub use regs::{REALTEK_VENDOR, RTL_DEV_8821CE, RTL_DEV_8822BE, RTL_DEV_8822CE};

/// The module build's netdev and `WIFI` host glue (`interface::publish`'s
/// kernel registration built in).
#[cfg(feature = "module")]
mod iface_module;
/// The module build's PCI binding: id registration and the platform
/// bring-up (`pci.rs`'s bus half). Its probe refuses until the PCI owner
/// compiles in the module; see `pci_kabi.rs`.
#[cfg(feature = "module")]
mod pci_kabi;
/// What the driver needs from the kernel, under the kernel crates' own names
/// in the module build (see the module docs).
#[cfg(feature = "module")]
pub(crate) mod platform;
/// The module build's USB binding: id registration, probe, the USB KABI
/// transport and the provisioning loop (`usb_driver.rs` built in).
#[cfg(feature = "module")]
mod usb_kabi;

/// `narf_module_init`: install the kernel DRBG as the protocol code's
/// entropy source, then register the USB and PCI matches. The rest
/// happens in probe.
#[cfg(feature = "module")]
pub fn register_module() {
    platform::install_entropy();
    usb_kabi::register();
    pci_kabi::register();
}

/// Entry point invoked from the wireless crate's `register_initcalls`
/// (one level up in `drivers/wireless/src/lib.rs`).
#[cfg(feature = "builtin")]
pub fn register() {
    register_without_usb();
    usb_driver::register();
}

/// [`register`] without the RTL8821CU/RTL8822BU USB class driver: the
/// configuration in which `rtw88.ko` owns the USB functions
/// (`narf-drivers-wireless/rtw88-module-only`). The PCIe driver and the
/// family's system-PM fan-out stay built in.
#[cfg(feature = "builtin")]
pub fn register_without_usb() {
    register_pci_driver();
    narf_power::system_pm::register_async_system_pm(
        "rtw88",
        narf_lib::tcb_arena::TcbArc::new(system_pm::SystemPm),
    );
}

#[cfg(any(test, feature = "kernel-test"))]
pub mod tests;

#[cfg(any(test, feature = "kernel-test"))]
mod efuse_tests;

#[cfg(any(test, feature = "kernel-test"))]
mod pci_tests;

#[cfg(any(test, feature = "kernel-test"))]
mod power_tests;

#[cfg(any(test, feature = "kernel-test"))]
mod authority_tests;
