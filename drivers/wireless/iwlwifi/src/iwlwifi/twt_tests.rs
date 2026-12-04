// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! TWT data policy: RSNXE Protected TWT, firmware capability and HE gating
//! (mvm/mac-ctxt.c, mld/iface.c, mac80211 mlme.c).
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

fn smoke_iwl_twt_protected_data_policy() -> TestResult {
    // SSID, then RSNXE with SAE H2E (bit 5) and Protected TWT (bit 4).
    let ies = [0, 1, b'x', 244, 1, 0x30];
    let ok = data_policy(&ies, true, true) == PROTECTED_TWT_SUPPORTED
        && data_policy(&ies, false, true) == 0
        && data_policy(&ies, true, false) == 0
        && data_policy(&[244, 1, 0x20], true, true) == 0
        && data_policy(&[244, 0], true, true) == 0
        && data_policy(&[244, 4, 0x10], true, true) == 0;
    let mut mac = [0u8; 52];
    mac[44] = 0x20; // COEX_HIGH_PRIORITY_ENABLE kept
    apply(&mut mac, PROTECTED_TWT_SUPPORTED);
    if ok && mac[44] == 0x28 && mac[45] == 0 {
        TestResult::Pass
    } else {
        TestResult::Fail("TWT data policy")
    }
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/twt",
    smoke_iwl_twt_protected_data_policy
);
