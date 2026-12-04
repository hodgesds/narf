// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! The nl80211 user TX power limit: mac80211 `ieee80211_set_tx_power`'s
//! mapping (AUTOMATIC clears, LIMITED/FIXED cap at whole dBm, other levels
//! refused) and its bound on the planned link power in 1/8 dBm, which
//! `link_command` still sends as `IWL_DEV_MAX_TX_POWER` only at the NVM
//! ceiling.
use narf_kernel_test::{kernel_test_in, TestResult};

fn check() -> Result<(), &'static str> {
    use narf_wireless::user_power_level;
    if user_power_level(0, 1234) != Ok(None)
        || user_power_level(1, 1500) != Ok(Some(15))
        || user_power_level(2, 0) != Ok(Some(0))
        || user_power_level(1, 1550) != Err(narf_wireless::EOPNOTSUPP)
        || user_power_level(2, -100) != Err(narf_wireless::EOPNOTSUPP)
        || user_power_level(3, 1000) != Err(22)
    {
        return Err("user power level differs from ieee80211_set_tx_power");
    }
    // 22 dBm planned (176/8), user 15 dBm -> 120/8; no user -> unchanged;
    // a user level above the plan never raises it.
    if super::user_bounded(176, Some(15)) != 120
        || super::user_bounded(176, None) != 176
        || super::user_bounded(96, Some(20)) != 96
    {
        return Err("user level is not a further minimum on the link power");
    }
    Ok(())
}
fn smoke_iwl_user_tx_power_bounds_link() -> TestResult {
    match check() {
        Ok(()) => TestResult::Pass,
        Err(reason) => TestResult::Fail(reason),
    }
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/power",
    smoke_iwl_user_tx_power_bounds_link
);

/// The AP/GO link: the role's first SET_LINK and the re-send after a user
/// change bound the planned power the same way (`bss_conf.txpower`).
fn smoke_iwl_user_tx_power_bounds_ap_link() -> TestResult {
    use super::super::Prepared;
    if Prepared::ap_user_power(176, Some(15)) != 120
        || Prepared::ap_user_power(176, None) != 176
        || Prepared::ap_user_power(80, Some(20)) != 80
        || Prepared::ap_user_power(176, Some(0)) != 0
    {
        return TestResult::Fail("AP link power not bounded by the user level");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/power",
    smoke_iwl_user_tx_power_bounds_ap_link
);
