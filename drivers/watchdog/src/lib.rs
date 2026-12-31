// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Watchdog device class and hardware watchdog drivers.
//!
//! This crate is the single registry point for watchdog devices on
//! NARF. It owns:
//!
//! - The [`WatchdogDevice`] trait + global registry ([`register_watchdog`],
//!   [`watchdog_devices`]) — the watchdog class surface — and what
//!   userspace sees of it ([`dev`]): `/dev/watchdog`,
//!   `/dev/watchdog<N>` and `/sys/class/watchdog`. Linux
//!   reference: `drivers/watchdog/watchdog_dev.c`.
//! - The Intel 6300ESB driver ([`i6300esb`]), which is also QEMU's
//!   PCI watchdog.
//! - The Intel TCO driver ([`itco`]): WDDT-driven probe, timer
//!   programming, pet, halt, and status over the TCO register block.
//! - The Google GS201 cluster watchdogs ([`gs201`], Pixel 7):
//!   DT discovery, read-only armed-state probe, pet/IRQ, and
//!   disable/timeout/PMU paths gated behind explicit opt-ins.
//!
//! ## References
//!
//! - Intel Core Ultra 200S/200HX SoC I/O Registers (EDC ID 834819,
//!   2025-01-29), SMBus TCO block: TCO_RLD (TRLD, offset 0), TCO1_STS
//!   (TSTS1, offset 4), TCO2_CNT (TCTL2, offset 0x0a), TCO_TMR (TTMR,
//!   offset 0x12). TCOBASE PCI register (offset 0x50) in the same
//!   document.
//! - Linux `drivers/watchdog/iTCO_wdt.c` + `iTCO_vendor_support.c`
//!   (reference implementation): TCOBASE = ACPIBASE + 0x60,
//!   TCO1_STS = TCOBASE + 0x04, TCO1_CNT bit 11 = TCO_TMR_HLT,
//!   NO_REBOOT generation split (GCS MMIO bit 5 on v2, TCO1_CNT
//!   member on v6).
//! - ACPI WDDT 1.0 (in-tree `narf_acpi::WddtInfo`): the probe's
//!   register-block base + count bounds.
//!
//! ## What is deliberately NOT here
//!
//! - The Intel TCO timer of chipsets with TCO version 1 or 3 to 5,
//!   whose NO_REBOOT bit the driver cannot reach. See the spec §8.
//! - PCI TCOBASE probe route (SMBus device config offset 0x50):
//!   the probe is WDDT-driven only in this lane. See the spec §8.
//! - SBSA GWDT + SP805 register models live in [`sbsa`] and
//!   [`sp805`] (issue #1057); their GTDT/DT probe wiring is the
//!   follow-on slice (#3755).
//! - SMI_EN / TCO_EN manipulation: BIOS/vendor territory, out of
//!   scope (Linux keeps it behind vendor support, same here).

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

pub mod bcm2835;
pub mod class;
#[cfg(target_arch = "x86_64")]
mod creator;
pub mod dev;
pub mod gs201;
pub mod i6300esb;
pub mod itco;
#[cfg(target_arch = "x86_64")]
mod itco_pci;
pub mod sbsa;
pub mod sp805;

#[cfg(any(test, feature = "kernel-test"))]
mod dev_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod tests;

pub use class::{
    register_watchdog, unregister_watchdog, watchdog_device, watchdog_devices, WatchdogDevice,
    WatchdogError, WatchdogInfo, WatchdogStatus,
};

/// Register all Stage::Device initcalls for the watchdog subsystem.
///
/// On x86_64 this registers the iTCO probe, which consumes the
/// WDDT parsed at boot (see `frame`'s boot-time `parse_wddt` call)
/// and registers the device when a usable table is present. On
/// other architectures there is no iTCO block, so nothing registers.
pub fn register_initcalls() {
    // The BCM2835 PM watchdog registers its DT match on every
    // arch; the Stage::Device `probe_all_dt` walk binds it only
    // where the tree carries the node (Pi). Registration itself
    // touches no hardware.
    {
        use narf_init::{InitResult, Stage};
        narf_init::register(Stage::Subsys, "watchdog-bcm2835", || {
            bcm2835::register_dt_driver();
            InitResult::Ok
        });
        narf_init::register(Stage::Subsys, "watchdog-i6300esb", || {
            i6300esb::register_pci_driver();
            InitResult::Ok
        });
        // GS201 cluster watchdogs (Pixel 7): read-only probe,
        // production policy refuses disable and timeout
        // programming without a clock rate (#5681/#5677).
        narf_init::register(Stage::Subsys, "watchdog-gs201", || {
            gs201::register_dt_driver();
            InitResult::Ok
        });
    }
    #[cfg(target_arch = "x86_64")]
    {
        use narf_init::{InitResult, Stage};
        narf_init::register(
            Stage::Device,
            "watchdog/itco",
            || match itco::probe_from_wddt() {
                Some(dev) => {
                    register_watchdog(dev);
                    InitResult::Ok
                }
                None => InitResult::NotPresent,
            },
        );
    }
}
