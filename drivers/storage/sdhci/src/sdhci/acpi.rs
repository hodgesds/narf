// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file, v7.4:
// - drivers/mmc/host/sdhci-acpi.c (GPL-2.0-only), Copyright (c) 2012, Intel
//   Corporation: sdhci_acpi_probe, sdhci_acpi_pm_ops.
// Linux kernel credits: see LICENSES.md.

//! The hosts of an eMMC and of an SD slot in the ACPI tables of an Intel chip, as a
//! Bay Trail or a Cherry Trail has them (`sdhci-acpi.c`).
//!
//! `narf_power::sdhci_acpi` finds them and has their power. This driver has one
//! controller: it takes the host of the eMMC first, and leaves every other host off.
//! The transfers are polled PIO. A slot stays at 3.3 V, since the switch to 1.8 V
//! needs a `_DSM` of the board (`intel_dsm`).

use alloc::sync::Arc;

use narf_power::acpi_lpss::PlatformDriver;
use narf_power::device_pm::DevicePmError;
use narf_power::sdhci_acpi::{self, Host, Slot};

use super::{
    pm, publish_installed, DmaConstraint, MmioTransport, Sdhci, SdhciTransport, CAPS_CAN_VDD_180,
    CONTROLLER, REG_CAPABILITIES,
};

/// The registers of a host that cannot leave 3.3 V.
#[derive(Debug)]
struct Fixed33<T>(T);

impl<T: SdhciTransport> SdhciTransport for Fixed33<T> {
    fn clock_changed(&self, hz: u32) {
        self.0.clock_changed(hz);
    }
    fn read8(&self, offset: u64) -> u8 {
        self.0.read8(offset)
    }
    fn read16(&self, offset: u64) -> u16 {
        self.0.read16(offset)
    }
    fn read32(&self, offset: u64) -> u32 {
        let value = self.0.read32(offset);
        if offset == REG_CAPABILITIES {
            value & !CAPS_CAN_VDD_180
        } else {
            value
        }
    }
    fn write8(&self, offset: u64, value: u8) {
        self.0.write8(offset, value);
    }
    fn write16(&self, offset: u64, value: u16) {
        self.0.write16(offset, value);
    }
    fn write32(&self, offset: u64, value: u32) {
        self.0.write32(offset, value);
    }
}

/// `sdhci_acpi_suspend` and `sdhci_acpi_resume`. At run time the idle monitor
/// stops the controller before it gives the power back.
pub(super) struct StorageHost;

impl PlatformDriver for StorageHost {
    fn suspend(&self) -> Result<(), DevicePmError> {
        pm::suspend_all()
    }
    fn resume(&self) -> Result<(), DevicePmError> {
        pm::resume_all()
    }
}

/// Bring the controller of `host` up, which has power, and publish its card.
fn drive(host: &Host) -> Option<()> {
    let device = &host.device;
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
    let region = narf_bus::MmioRegion {
        phys: narf_memory::PhysAddr::new(device.base),
        virt: mapping.va(),
        len: device.len,
        kind: narf_bus::BarKind::Mmio32 {
            prefetchable: false,
        },
    };
    let io = Arc::new(Fixed33(MmioTransport { region }));
    // MMC_CAP_NONREMOVABLE: an eMMC has no card detection.
    let soldered = host.slot == Slot::Emmc;
    let controller = Sdhci::bring_up_transport(io, soldered, DmaConstraint::PioOnly).ok()?;
    *CONTROLLER.lock() = Some(controller);
    let is_emmc = publish_installed();
    narf_drivers::record_bound(narf_drivers::BoundDriver {
        name: alloc::string::String::from(if is_emmc { "emmc0" } else { "sd0" }),
        kind: narf_drivers::BoundKind::Block,
        pci_vid: None,
        pci_did: None,
        domain: narf_drivers::BoundKind::Block.default_domain(),
    });
    Some(())
}

/// `sdhci_acpi_probe` for every host that is not one of an SDIO card.
pub fn probe() {
    use core::fmt::Write as _;
    let mut hosts = sdhci_acpi::hosts();
    hosts.retain(|host| host.slot != Slot::Sdio);
    hosts.sort_by_key(|host| host.slot != Slot::Emmc);
    for host in hosts {
        let Some(domain) = host.power_on() else {
            continue;
        };
        let free = CONTROLLER.lock().is_none();
        let driven = free && drive(&host).is_some();
        if driven {
            pm::set_host_power(host.attach(domain, StorageHost));
        } else {
            host.leave_off(domain);
        }
        let _ = writeln!(
            narf_console::Writer,
            "  sdhci-acpi: {} at {:#x}: {:?} {}",
            host.device.path,
            host.device.base,
            host.slot,
            if driven { "driven" } else { "off" }
        );
    }
}
