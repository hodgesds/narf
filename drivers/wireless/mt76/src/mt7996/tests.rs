// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/mediatek/mt76/. See LICENSES.md.

//! MT7996-family admission smokes: PCI classification and the
//! park-and-refuse probe decision. Pure data, QEMU-safe.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

fn smoke_mt7996_admission() -> TestResult {
    // Primary/HIF2 split per Linux mt7996_pci_device_table /
    // mt7996_hif_device_table.
    let cases = [
        (0x7990, Function::Primary(Chip::Mt7996)),
        (0x7991, Function::Hif2(Chip::Mt7996)),
        (0x7992, Function::Primary(Chip::Mt7992)),
        (0x799a, Function::Hif2(Chip::Mt7992)),
        (0x7993, Function::Primary(Chip::Mt7990)),
        (0x799b, Function::Hif2(Chip::Mt7990)),
    ];
    for (device, want) in cases {
        if classify(MTK_VENDOR, device) != Some(want) {
            return TestResult::Fail("mt7996 PCI classification wrong");
        }
        let decision = probe_decision(MTK_VENDOR, device);
        let want_decision = match want {
            Function::Primary(_) => ProbeDecision::RefuseNotImplemented,
            Function::Hif2(_) => ProbeDecision::RefuseHif2Parked,
        };
        if decision != Some(want_decision) {
            return TestResult::Fail("mt7996 probe decision wrong");
        }
    }
    // Sibling families and foreign vendors are not admitted here.
    if classify(MTK_VENDOR, 0x7922).is_some()
        || classify(MTK_VENDOR, 0x7925).is_some()
        || classify(0x8086, 0x7990).is_some()
        || probe_decision(MTK_VENDOR, 0x0000).is_some()
        || MT7996_MAX_RADIOS != 3
    {
        return TestResult::Fail("mt7996 admission over-claims");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/wireless/mt7921", smoke_mt7996_admission);
