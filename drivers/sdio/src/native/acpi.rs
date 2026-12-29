// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file, v7.4:
// - drivers/mmc/host/sdhci-acpi.c (GPL-2.0-only), Copyright (c) 2012, Intel
//   Corporation: sdhci_acpi_probe, sdhci_acpi_pm_ops.
// Linux kernel credits: see LICENSES.md.

//! The SDIO hosts in the ACPI tables of an Intel chip, as a Bay Trail or a Cherry
//! Trail has one for its Wi-Fi (`sdhci-acpi.c`).
//!
//! `narf_power::sdhci_acpi` finds them and has their power. The driver of the card
//! stops the card and the controller itself ([`Card::suspend_host`]) before the
//! power of the host goes, and starts them after it came back. A host whose card has
//! no driver sleeps.

use super::{matching_driver, Aperture, PlatformMmio, PLATFORM_BOUND};
use crate::card::{Card, Config};
use crate::sdhci::port::{self, Ported};
use narf_bus::MmioRegion;
use narf_power::acpi_lpss::PlatformDriver;
use narf_power::device_pm::DevicePmError;
use narf_power::sdhci_acpi::{self, Host, Slot};

/// A host whose card has a driver. It runs at run time, as a host in Linux does
/// while the interrupt of its card is in use.
struct CardHost;

impl PlatformDriver for CardHost {
    fn suspend(&self) -> Result<(), DevicePmError> {
        Ok(())
    }
    fn resume(&self) -> Result<(), DevicePmError> {
        Ok(())
    }
}

/// The card behind `host`, which has power.
fn card_of(host: &Host) -> Option<super::NativeCard> {
    let device = &host.device;
    let profile = port::acpi(device.hid, host.uid.as_deref())?;
    if device.len < 0x100 {
        return None;
    }
    // SAFETY: the window that the firmware gives to this host, whose only driver
    // this is.
    let mapping = unsafe {
        narf_memory::ioremap::ioremap(
            device.base,
            device.len,
            narf_memory::ioremap::MmioAttrs::Device,
        )
    }
    .ok()?;
    let mmio = PlatformMmio {
        region: MmioRegion {
            phys: narf_memory::PhysAddr::new(device.base),
            virt: mapping.va(),
            len: device.len,
            kind: narf_bus::BarKind::Mmio32 {
                prefetchable: false,
            },
        },
        base_clock_hz: None,
        gone: false,
    };
    let config = Config {
        non_removable: profile.non_removable,
        ..Config::default()
    };
    Card::initialize(Ported::new(Aperture::Platform(mmio), profile, None), config).ok()
}

/// `sdhci_acpi_probe` for the hosts of SDIO cards. The function drivers are
/// registered, and what the `_PS0` of a host needs is there.
pub fn probe_acpi() {
    use core::fmt::Write as _;
    for host in sdhci_acpi::hosts() {
        if host.slot != Slot::Sdio || super::platform_bound(host.device.base) {
            continue;
        }
        let Some(domain) = host.power_on() else {
            continue;
        };
        let card = card_of(&host);
        let card = card.and_then(|card| matching_driver(&card).map(|driver| (driver, card)));
        let _ = writeln!(
            narf_console::Writer,
            "  sdhci-acpi: {} at {:#x}: SDIO, {}",
            host.device.path,
            host.device.base,
            card.as_ref().map_or("off", |(driver, _)| driver.name)
        );
        let Some((driver, card)) = card else {
            host.leave_off(domain);
            continue;
        };
        PLATFORM_BOUND.lock().push(host.device.base);
        narf_drivers::record_bound(narf_drivers::BoundDriver {
            name: "sdhci-acpi".into(),
            kind: narf_drivers::BoundKind::Other,
            pci_vid: None,
            pci_did: None,
            domain: narf_drivers::BoundKind::Other.default_domain(),
        });
        let _runs = host.attach(domain, CardHost);
        (driver.probe)(card);
    }
}
