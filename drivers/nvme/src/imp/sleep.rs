// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux source for this file: drivers/nvme/host/pci.c (GPL-2.0):
// nvme_suspend, check_vendor_combination_bug.
// Linux kernel credits: see LICENSES.md.

//! How a controller spends a system sleep.
//!
//! Either it is shut down, and the PCI layer puts its function into D3
//! (`NVME_QUIRK_SIMPLE_SUSPEND`). Or it keeps its queues, takes its own lowest
//! power state and stays in D0, which makes the resume quick. The second way
//! needs a sleep in which no firmware takes the power away, a link with ASPM,
//! and a platform that does not ask for D3. AMD machines from Renoir on do.

use narf_firmware_smbios::DmiField;

/// `NVME_QUIRK_SIMPLE_SUSPEND` and `NVME_QUIRK_FORCE_NO_SIMPLE_SUSPEND` of
/// `check_vendor_combination_bug`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum BoardQuirk {
    None,
    Shutdown,
    /// Whatever the platform says about D3.
    KeepPower,
}

/// The quirk of the controller `vendor`:`device` on the board `dmi` describes.
pub(super) fn board_quirk<'a>(
    vendor: u16,
    device: u16,
    dmi: impl Fn(DmiField) -> Option<&'a [u8]>,
) -> BoardQuirk {
    let is = |field, wanted: &str| dmi(field) == Some(wanted.as_bytes());
    let board = |names: &[&str]| names.iter().any(|name| is(DmiField::BoardName, name));
    match (vendor, device) {
        (0x144d, 0xa801 | 0xa808 | 0xa809) | (0x1e0f, 0x0001)
            if is(DmiField::BoardVendor, "LENOVO") && board(&["LNVNB161216"]) =>
        {
            return BoardQuirk::Shutdown;
        }
        // Kingston NV1 and A2000.
        (0x2646, 0x2263 | 0x500f)
            if board(&["NS5X_NS7XAU", "NS5x_7xAU", "NS5x_7xPU", "PH4PRX1_PH6PRX1"]) =>
        {
            return BoardQuirk::KeepPower;
        }
        // Samsung 990 Evo: more than 2 W in the sleep.
        (0x144d, 0xa80d)
            if board(&[
                "DN50Z-140HC-YD",
                "GMxPXxx",
                "GXxMRXx",
                "NS5X_NS7XAU",
                "PH4PG31",
                "PH4PRX1_PH6PRX1",
                "PH6PG01_PH6PG71",
            ]) =>
        {
            return BoardQuirk::KeepPower;
        }
        _ => {}
    }
    // The firmware asks for D3, which prevents the deepest sleep here.
    if is(DmiField::SysVendor, "Dell Inc.") && is(DmiField::ProductName, "XPS 13 7390") {
        return BoardQuirk::KeepPower;
    }
    BoardQuirk::None
}

/// What decides between the two ways, apart from the controller's own part.
#[derive(Copy, Clone, Debug)]
pub(super) struct Platform {
    /// `pci_suspend_retains_context`.
    pub(super) retains_context: bool,
    /// `pcie_aspm_enabled`.
    pub(super) aspm: bool,
    pub(super) quirk: BoardQuirk,
    /// `acpi_storage_d3`.
    pub(super) wants_d3: bool,
}

impl Platform {
    /// Whether the controller may keep its queues.
    pub(super) fn may_keep_power(self) -> bool {
        let shut_down = match self.quirk {
            BoardQuirk::Shutdown => true,
            BoardQuirk::KeepPower => false,
            BoardQuirk::None => self.wants_d3,
        };
        self.retains_context && self.aspm && !shut_down
    }
}

mod tests {
    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

    use super::*;

    fn smoke_nvme_sleep_way() -> TestResult {
        let intel = Platform {
            retains_context: true,
            aspm: true,
            quirk: BoardQuirk::None,
            wants_d3: false,
        };
        kt_assert!(intel.may_keep_power());
        // AMD, or StorageD3Enable.
        let amd = Platform {
            wants_d3: true,
            ..intel
        };
        kt_assert!(!amd.may_keep_power());
        kt_assert!(Platform {
            quirk: BoardQuirk::KeepPower,
            ..amd
        }
        .may_keep_power());
        kt_assert!(!Platform {
            quirk: BoardQuirk::Shutdown,
            ..intel
        }
        .may_keep_power());
        // S3, and a link that would stay up.
        kt_assert!(!Platform {
            retains_context: false,
            ..intel
        }
        .may_keep_power());
        kt_assert!(!Platform {
            aspm: false,
            ..intel
        }
        .may_keep_power());
        TestResult::Pass
    }
    kernel_test_in!("drivers/nvme/sleep", smoke_nvme_sleep_way);

    fn smoke_nvme_sleep_board_quirks() -> TestResult {
        fn quirk(vendor: u16, device: u16, strings: &[(DmiField, &'static str)]) -> BoardQuirk {
            board_quirk(vendor, device, |field| {
                strings
                    .iter()
                    .find(|(f, _)| *f == field)
                    .map(|(_, s)| s.as_bytes())
            })
        }
        let c640 = [
            (DmiField::BoardVendor, "LENOVO"),
            (DmiField::BoardName, "LNVNB161216"),
        ];
        kt_assert_eq!(quirk(0x144d, 0xa808, &c640), BoardQuirk::Shutdown);
        kt_assert_eq!(quirk(0x144d, 0xa80a, &c640), BoardQuirk::None);
        let tuxedo = [(DmiField::BoardName, "GXxMRXx")];
        kt_assert_eq!(quirk(0x144d, 0xa80d, &tuxedo), BoardQuirk::KeepPower);
        kt_assert_eq!(quirk(0x2646, 0x500f, &tuxedo), BoardQuirk::None);
        let dell = [
            (DmiField::SysVendor, "Dell Inc."),
            (DmiField::ProductName, "XPS 13 7390"),
        ];
        kt_assert_eq!(quirk(0x1c5c, 0x1504, &dell), BoardQuirk::KeepPower);
        kt_assert_eq!(quirk(0x1c5c, 0x1504, &[]), BoardQuirk::None);
        TestResult::Pass
    }
    kernel_test_in!("drivers/nvme/sleep", smoke_nvme_sleep_board_quirks);
}
