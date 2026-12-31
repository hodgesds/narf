// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux source for this file: drivers/nvme/host/pci.c (GPL-2.0):
// nvme_suspend.
// Linux kernel credits: see LICENSES.md.

//! How a controller spends a system sleep.
//!
//! Either it is shut down, and the PCI layer puts its function into D3
//! (`NVME_QUIRK_SIMPLE_SUSPEND`). Or it keeps its queues, takes its own lowest
//! power state and stays in D0, which makes the resume quick. The second way
//! needs a sleep in which no firmware takes the power away, a link with ASPM,
//! and a platform that does not ask for D3. AMD machines from Renoir on do.

use super::quirks::Quirks;

/// What decides between the two ways, apart from the controller's own part.
#[derive(Copy, Clone, Debug)]
pub(super) struct Platform {
    /// `pci_suspend_retains_context`.
    pub(super) retains_context: bool,
    /// `pcie_aspm_enabled`.
    pub(super) aspm: bool,
    /// With `acpi_storage_d3` in it.
    pub(super) quirks: Quirks,
}

impl Platform {
    /// Whether the controller may keep its queues.
    pub(super) fn may_keep_power(self) -> bool {
        self.retains_context && self.aspm && !self.quirks.has(Quirks::SIMPLE_SUSPEND)
    }
}

mod tests {
    use narf_kernel_test::{kernel_test_in, kt_assert, TestResult};

    use super::*;

    fn smoke_nvme_sleep_way() -> TestResult {
        let on = Platform {
            retains_context: true,
            aspm: true,
            quirks: Quirks::NONE,
        };
        kt_assert!(on.may_keep_power());
        // AMD, StorageD3Enable, or the board.
        kt_assert!(!Platform {
            quirks: Quirks::SIMPLE_SUSPEND,
            ..on
        }
        .may_keep_power());
        kt_assert!(Platform {
            quirks: Quirks::FORCE_NO_SIMPLE_SUSPEND,
            ..on
        }
        .may_keep_power());
        // S3, and a link that would stay up.
        kt_assert!(!Platform {
            retains_context: false,
            ..on
        }
        .may_keep_power());
        kt_assert!(!Platform { aspm: false, ..on }.may_keep_power());
        TestResult::Pass
    }
    kernel_test_in!("drivers/nvme/sleep", smoke_nvme_sleep_way);
}
