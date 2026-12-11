// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! HPE Smart Array PQI driver — NOT YET IMPLEMENTED.
//!
//! Interim state (issue #935): no smartpqi HBA support exists in this
//! crate. `probe` declines every device with
//! `ProbeError::NotForThisDriver` without touching the hardware, so
//! the bus dispatcher (bus spec §9.3) offers the device to the next
//! claimant instead of counting it bound. Previously this crate
//! registered no PCI match at all while
//! its header claimed PQI support and its boot log claimed the
//! driver was registered — a masking stub.
//!
//! The full #935 endpoint (real implementations, or clearly-labelled
//! absence, for MPT3SAS, MegaRAID and SmartPQI) is a separate lane;
//! this crate stays a labelled absence until then. This mirrors the
//! MPT3SAS interim state already on main.
//!
//! References: `linux/drivers/scsi/smartpqi/`

use narf_bus::{BusDevice, BusDeviceCap};
use narf_capabilities::{Cap, Write};

/// HPE PCI vendor ID.
pub const SMARTPQI_PCI_VENDOR: u16 = 0x9005;
/// Smart Array PQI device ID (the primary id the module build registers).
pub const SMARTPQI_PCI_DEVICE: u16 = 0x028F;

/// The refusal `probe` returns for every device. Split out so the
/// fixture can pin it without minting a device cap: declining with
/// `NotForThisDriver` returns the device to the candidate list
/// (bus spec §9.3); any other error would end the attempts for it.
const fn refusal() -> narf_bus::ProbeError {
    narf_bus::ProbeError::NotForThisDriver
}

/// Decline the device without touching it.
///
/// NOT IMPLEMENTED (issue #935): no queue setup, no logical-volume
/// enumeration, no block device. Deliberately no BAR mapping and no
/// MMIO here: a probe that touches hardware it will not drive is
/// worse than absent.
pub fn probe(
    _device: BusDevice,
    _cap: Cap<BusDeviceCap, Write>,
) -> Result<(), narf_bus::ProbeError> {
    Err(refusal())
}

pub fn register_pci_driver() {
    narf_bus::register_pci_driver(narf_bus::PciMatch {
        name: "smartpqi",
        kind: narf_bus::MatchKind::VendorDevice {
            vendor: SMARTPQI_PCI_VENDOR,
            device: SMARTPQI_PCI_DEVICE,
        },
        probe,
    });
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;

    fn smoke_smartpqi_probe_declines_without_binding() -> TestResult {
        if SMARTPQI_PCI_VENDOR != 0x9005 || SMARTPQI_PCI_DEVICE != 0x028F {
            return TestResult::Fail("smartpqi PCI id drift");
        }
        if !matches!(refusal(), narf_bus::ProbeError::NotForThisDriver) {
            return TestResult::Fail("smartpqi probe must decline with NotForThisDriver");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/storage/smartpqi",
        smoke_smartpqi_probe_declines_without_binding
    );
}
