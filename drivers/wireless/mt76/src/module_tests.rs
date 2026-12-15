// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/mediatek/mt76/. See LICENSES.md.

//! Retirement smokes for the mt76 copy-mode family host (removed).
//!
//! The loadable frontend runs MCU/WFDMA in-module over the generic `WIFI`
//! family host (v2, `wireless/src/module_host.rs`); the private `mt76` v1
//! host (`module_host.rs` / `module_protocol.rs`) is gone. These smokes
//! pin the registry side of that removal: opening the retired family must
//! fail before any device-authority check, while the generic host answers.
use narf_bus::module_wireless;
use narf_kernel_test::{kernel_test_in, TestResult};

/// The retired private family: no host answers it, so `open` fails `-95`
/// (unknown family) before any device-authority check.
fn smoke_mt76_copy_mode_family_unregistered() -> TestResult {
    if module_wireless::open(0, 0, 0x6d74_3736, 1) != Err(-95) {
        return TestResult::Fail("retired mt76 copy-mode family still answers open");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/module",
    smoke_mt76_copy_mode_family_unregistered
);

/// The generic `WIFI` v2 host IS registered: `open` passes the family
/// lookup and fails only at device authority (`-19`) for the bogus
/// owner/token, proving the family — not the device — is what was found.
fn smoke_mt76_wifi_v2_family_registered() -> TestResult {
    if module_wireless::open(
        0,
        0,
        narf_wireless::module_host::FAMILY_WIFI,
        narf_wireless::module_host::VERSION,
    ) != Err(-19)
    {
        return TestResult::Fail("generic WIFI v2 family host is not registered");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/module",
    smoke_mt76_wifi_v2_family_registered
);

/// Census pin (#3828): both MT7925 PCI ids — canonical `14c3:7925`
/// and the alternate SKU `14c3:0717` — are claimed, classify as
/// CONNAC3, and are nameable from the crate root like every other
/// supported id (the root re-export previously omitted them).
fn smoke_mt76_mt7925_ids_claimed() -> TestResult {
    if crate::MTK_VENDOR != 0x14c3
        || crate::MTK_DEV_MT7925 != 0x7925
        || crate::MTK_DEV_MT7925_ALT != 0x0717
        || !crate::ALL_DEV_IDS.contains(&crate::MTK_DEV_MT7925)
        || !crate::ALL_DEV_IDS.contains(&crate::MTK_DEV_MT7925_ALT)
        || !crate::is_mt7925_did(crate::MTK_DEV_MT7925)
        || !crate::is_mt7925_did(crate::MTK_DEV_MT7925_ALT)
        || crate::is_mt7925_did(crate::MTK_DEV_MT7922)
    {
        return TestResult::Fail("MT7925 PCI ids not claimed/classified");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/module",
    smoke_mt76_mt7925_ids_claimed
);
