// SPDX-License-Identifier: GPL-2.0-or-later AND BSD-3-Clause-Clear
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Linux sources for portions of this file:
// - drivers/net/wireless/ath/ath12k/pci.c (BSD-3-Clause-Clear)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/wireless/ath/ath12k/pci.c
//   Original authors: Qualcomm Technologies, Inc. and/or its subsidiaries.
// - drivers/net/wireless/ath/ath12k/hw.c (BSD-3-Clause-Clear)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/net/wireless/ath/ath12k/hw.c
//   Original authors: Qualcomm Technologies, Inc. and/or its subsidiaries.
// Modified for NARF. Attribution updated 2026-12-14.
// License texts are in the repository LICENSES directory. See LICENSES.md.

//! ath12k admission tests — co-located per project convention.
//!
//! Pure-data only: the PCI match table, ChipInfo decode and the
//! probe admission gate. Probe itself needs a live function to
//! park, so it is not exercised here; QEMU emulates no ath12k part.

use narf_kernel_test::{kernel_test_in, TestResult};

use super::hw::*;
use super::pci::{validate_runtime_profile, ProbeError};

// ── PCI match table ────────────────────────────────────────────────

fn smoke_ath12k_pci_match_table_registers() -> TestResult {
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::{registered_pci_drivers, MatchKind};
    __reset_for_test();
    super::pci::register_pci_driver();
    let registered = registered_pci_drivers();
    for &did in ALL_DEV_IDS {
        let found = registered.iter().any(|m| {
            matches!(
                m.kind,
                MatchKind::VendorDevice { vendor, device }
                    if vendor == QCOM_VENDOR && device == did
            )
        });
        if !found {
            return TestResult::Fail("ath12k PCI match table missing a device id");
        }
    }
    if registered.len() != ALL_DEV_IDS.len() {
        return TestResult::Fail("ath12k registered ids beyond Linux's ath12k_pci_id_table");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath12k",
    smoke_ath12k_pci_match_table_registers
);

fn smoke_ath12k_name_for_known_ids() -> TestResult {
    if name_for(ATH12K_DEV_WCN7850) != "ath12k-wcn7850" {
        return TestResult::Fail("wcn7850 name mismatch");
    }
    if name_for(ATH12K_DEV_QCN9274) != "ath12k-qcn9274" {
        return TestResult::Fail("qcn9274 name mismatch");
    }
    if name_for(0xFFFF) != "ath12k" {
        return TestResult::Fail("default name mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/wireless/ath12k", smoke_ath12k_name_for_known_ids);

// ── ChipInfo decode ────────────────────────────────────────────────

fn smoke_ath12k_chip_for_pci_id_known_pairs() -> TestResult {
    // Positive: every Linux `ath12k_pci_id_table` entry resolves.
    for &(did, rev, fw_dir) in &[
        (ATH12K_DEV_WCN7850, HwRev::Wcn7850Hw20, "WCN7850/hw2.0"),
        (ATH12K_DEV_QCN9274, HwRev::Qcn9274Hw20, "QCN9274/hw2.0"),
    ] {
        match chip_for_pci_id(QCOM_VENDOR, did) {
            Some(c)
                if c.vid == QCOM_VENDOR
                    && c.did == did
                    && c.default_hw_rev == rev
                    && rev.fw_dir() == Some(fw_dir) => {}
            _ => return TestResult::Fail("ath12k PCI id did not resolve to its ChipInfo"),
        }
    }
    // Negative: the ath11k parts (QCA6390 1101, WCN6855 1103,
    // QCN9074 1104) are not ath12k; nor is a non-Qualcomm vid.
    for &did in &[0x1101u16, 0x1103, 0x1104] {
        if chip_for_pci_id(QCOM_VENDOR, did).is_some() {
            return TestResult::Fail("ath12k claimed an ath11k Qualcomm PCI id");
        }
    }
    if chip_for_pci_id(0x8086, ATH12K_DEV_WCN7850).is_some() {
        return TestResult::Fail("ath12k claimed a non-Qualcomm vendor id");
    }
    if ALL_DEV_IDS.len() != 2 {
        return TestResult::Fail("ath12k match table is not exactly Linux's two ids");
    }
    if HwRev::Unknown.fw_dir().is_some() {
        return TestResult::Fail("unknown hw_rev must have no firmware directory");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath12k",
    smoke_ath12k_chip_for_pci_id_known_pairs
);

// ── Probe admission gate ───────────────────────────────────────────

fn smoke_ath12k_runtime_profile_refused() -> TestResult {
    // Admission slice: no family has a runtime profile yet, so the
    // gate probe consults after parking must refuse every part.
    for &did in ALL_DEV_IDS {
        let Some(chip) = chip_for_pci_id(QCOM_VENDOR, did) else {
            return TestResult::Fail("ath12k PCI id did not resolve to its ChipInfo");
        };
        match validate_runtime_profile(chip.default_hw_rev) {
            Err(ProbeError::UnsupportedRuntime { hw_rev }) if hw_rev == chip.default_hw_rev => {}
            _ => return TestResult::Fail("ath12k admitted a family with no runtime profile"),
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/ath12k",
    smoke_ath12k_runtime_profile_refused
);
