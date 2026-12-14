// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixture tests: the VL805 identity, the notify `dev_addr`
//! encoding, and the firmware-load decision, against the
//! Linux values (`pci_ids.h`, `rpi_firmware_init_vl805`).

use super::{dev_addr, is_vl805, plan, Plan, PCI_DEVICE_ID_VIA_VL805, PCI_VENDOR_ID_VIA};
use narf_kernel_test::{kernel_test_in, TestResult};

fn smoke_vl805_identity_and_dev_addr() -> TestResult {
    if PCI_VENDOR_ID_VIA != 0x1106 || PCI_DEVICE_ID_VIA_VL805 != 0x3483 {
        return TestResult::Fail("VL805 IDs must match Linux pci_ids");
    }
    if !is_vl805(0x1106, 0x3483) {
        return TestResult::Fail("1106:3483 must be a VL805");
    }
    // Same vendor, other VIA functions, and the same device id
    // under another vendor are not the quirk's target.
    if is_vl805(0x1106, 0x3432) || is_vl805(0x1022, 0x3483) {
        return TestResult::Fail("non-VL805 function claimed");
    }
    // Pi 4 topology: bus 1, slot 0, function 0.
    if dev_addr(1, 0) != 1 << 20 {
        return TestResult::Fail("01:00.0 dev_addr mismatch");
    }
    // Slot/function packing: bus 2, devfn 0x1d (slot 3, func 5).
    if dev_addr(2, 0x1d) != (2 << 20) | (3 << 15) | (5 << 12) {
        return TestResult::Fail("dev_addr slot/function packing mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("bus/vl805", smoke_vl805_identity_and_dev_addr);

fn smoke_vl805_firmware_plan() -> TestResult {
    // Firmware running (EEPROM board): never notify, with or
    // without a firmware interface.
    if plan(1, true) != Plan::AlreadyLoaded || plan(1, false) != Plan::AlreadyLoaded {
        return TestResult::Fail("loaded firmware must not notify");
    }
    // A faulty config read (~0) is taken at face value, as
    // Linux takes it: no notify, xHCI registration decides.
    if plan(u32::MAX, true) != Plan::AlreadyLoaded {
        return TestResult::Fail("~0 version must not notify");
    }
    // No firmware after PERST#: notify only when the VideoCore
    // interface is registered; otherwise proceed silently
    // (non-Pi VL805, ACPI boot, unstated firmware link).
    if plan(0, true) != Plan::Notify {
        return TestResult::Fail("zero version with notifier must notify");
    }
    if plan(0, false) != Plan::NoFirmwareInterface {
        return TestResult::Fail("zero version without notifier must proceed");
    }
    TestResult::Pass
}
kernel_test_in!("bus/vl805", smoke_vl805_firmware_plan);
