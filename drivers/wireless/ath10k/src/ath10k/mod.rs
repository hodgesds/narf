// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath10k/. See LICENSES.md.

//! Qualcomm Atheros 802.11ac (ath10k) PCIe driver.
//!
//! Targets the QCA988X / QCA6174 / QCA6164 / QCA99X0 / QCA9377 /
//! QCA9888 / QCA9984 family — the original 802.11ac Wave-1 + Wave-2
//! Qualcomm-Atheros silicon that still ships on a huge installed
//! base of laptops, mini-PCs, and APs.
//!
//! ## Architecture (1 paragraph)
//!
//! ath10k devices expose a *single* BAR0 register window. The host
//! talks to the device's on-board firmware over **Copy Engines (CE)**
//! — programmable DMA pipes. CE0/CE1 carry HTC control messages
//! (the framing layer); CE2/CE3 carry WMI commands (the actual
//! Wi-Fi MAC commands — scan, associate, set-channel, ...); CE4/CE5
//! carry HTT data (TX/RX frames). The driver:
//!   1. Soft-resets the SoC.
//!   2. Loads the chip-specific BDF/OTP/Cal blobs (firmware).
//!   3. Sets up the 8 CE rings.
//!   4. Performs the HTC handshake.
//!   5. Tells the firmware about WMI services.
//!   6. Receives a "ready" WMI event, then starts behaving as a
//!      normal Wi-Fi NIC over HTT.
//!
//! ## Production status
//!
//! Calibrated BMI image preparation now reaches retained runtime CE DMA,
//! HTC credit/endpoint negotiation and native WMI service-ready/INIT/READY.
//! Native HTT setup and retained RX/TX DMA follow WMI READY, then a retained
//! vdev/passive-scan owner uses per-dialect WMI commands and management RX.
//! Host/factory regulatory policy now reaches correlated station-vdev START
//! and owned sparse peer MAPs. Initial Open authentication/association frame
//! transport now uses native WMI or HTT and correlated management RX. Firmware
//! association commands now follow checked shared JoinPlan negotiation. Key/RSNA
//! security, admission and recovery remain open.
//! Older standalone codecs below are not the production activation path.
//!
//! ## Stage 0 (prior commit)
//!
//! - PCI match table (vendor 0x168c + Ubiquiti rebadge).
//! - BAR0 mapping.
//! - `SOC_GLOBAL_RESET_ADDRESS` soft-reset.
//! - `SOC_CHIP_ID` readback + decoded `(hw_rev, chip_id, rev)`
//!   logging.
//!
//! ## Stage 1 (prior commit)
//!
//! - Copy-Engine (CE) descriptor + ring-config structs.
//! - `program_src_ring` / `program_dst_ring` / `halt_pipe`
//!   register-programming helpers, abstracted over a mockable
//!   `Ath10kMmio` trait so the CE setup code is unit-testable.
//! - Default per-pipe configuration table mirroring Linux's
//!   `host_ce_config_wlan`.
//!
//! ## Stage 2 (prior commit)
//!
//! - HTC frame builder/parser (8-byte header + ConnectService /
//!   SetupComplete bodies).
//! - WMI command-id codec (24-bit cmd_id + 8-bit plt_priv).
//! - WMI Encoder for command-frame assembly; EventFrame decoder for
//!   firmware → host responses.
//! - `run_handshake` / `wmi_send` return `Err(NotImplemented)`.
//!
//! ## Stage 3 (this commit)
//!
//! - HTT RX ring setup command (`htt.rs`): ring layout, encode,
//!   and RX-indication decode. Reference: `htt.h` / `htt_rx.c`.
//! - WMI VDEV_CREATE + VDEV_SET_PARAM command builders (`wmi.rs`).
//!   Reference: `wmi.c::ath10k_wmi_vdev_create_send` (line 7146).
//!
//! ## References (Linux v6.10)
//!
//! - `drivers/net/wireless/ath/ath10k/pci.c` — `ath10k_pci_probe`,
//!   `ath10k_pci_id_table` (lines ~57..97 v6.10).
//! - `drivers/net/wireless/ath/ath10k/hw.h` — base-address +
//!   register-offset constants (lines ~860..1020).

#![allow(dead_code)]

pub mod bmi;
mod boot;
pub mod ce;
mod clock;
pub mod control;
pub mod dma;
mod eeprom;
pub mod firmware;
#[cfg(feature = "builtin")]
mod firmware_source;
#[cfg(feature = "module")]
#[path = "firmware_source_module.rs"]
mod firmware_source;
pub mod htc;
pub mod htt;
pub mod htt_runtime;
pub mod hw;
#[cfg(feature = "module")]
mod iface_module;
#[cfg(feature = "builtin")]
mod interface;
mod irq;
/// The module build's polled device-PM protocol; always compiled so
/// the kernel tests can pin it.
pub mod module_pm;
pub mod pci;
#[cfg(feature = "module")]
mod pci_kabi;
pub mod platform;
pub mod pm;
pub mod profile;
pub mod regulatory;
pub mod restart;
mod swap;
pub mod wmi;
pub mod wmi_boot;
pub mod wmi_runtime;

pub use hw::{HwRev, ALL_PCI_MATCHES, ATHEROS_VENDOR, UBNT_VENDOR};
pub use pci::{name_for, Ath10kDevice, ProbeError};
#[cfg(feature = "builtin")]
pub use pci::{probe, register_pci_driver};

/// Entry point invoked from the wireless crate's `register_initcalls`.
#[cfg(feature = "builtin")]
pub fn register() {
    register_pci_driver();
    // Linux `ath10k_pci_pm_ops` + mac80211 stop/start; the retire step is
    // async, so it runs before the interrupt-gated device fan-out.
    narf_power::system_pm::register_async_system_pm(
        "ath10k",
        narf_lib::tcb_arena::TcbArc::new(SystemPm),
    );
    narf_power::system_pm::register_async_system_pm("ath10k", narf_lib::sync::shared_arc(SystemPm));
}

#[cfg(feature = "builtin")]
struct SystemPm;
#[cfg(feature = "builtin")]
impl narf_power::system_pm::AsyncSystemPm for SystemPm {
    fn prepare_suspend<'a>(&'a self) -> narf_power::system_pm::SystemPmFuture<'a> {
        self.prepare_suspend_target(narf_power::system_pm::SystemSleepState::S3)
    }
    fn prepare_suspend_target<'a>(
        &'a self,
        target: narf_power::system_pm::SystemSleepState,
    ) -> narf_power::system_pm::SystemPmFuture<'a> {
        alloc::boxed::Box::pin(async move {
            pci::suspend_target(target)
                .await
                .map_err(|error| match error {
                    pm::SuspendError::Busy => narf_power::device_pm::DevicePmError::Busy,
                    _ => narf_power::device_pm::DevicePmError::DriverError,
                })
        })
    }
    fn resume_from_suspend<'a>(&'a self) -> narf_power::system_pm::SystemPmFuture<'a> {
        alloc::boxed::Box::pin(async {
            pci::resume_async().await;
            Ok(())
        })
    }
}

/// Entry point of the loadable module (`narf_module_init`): the entropy
/// source for the kernel-free crypto, then the PCI ids. Probe does the rest
/// (`pci_kabi.rs`).
#[cfg(feature = "module")]
pub fn register_module() {
    platform::install_entropy();
    pci_kabi::register_pci_driver();
}

#[cfg(any(test, feature = "kernel-test"))]
pub mod tests;
