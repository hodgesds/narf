// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

use super::super::super::mld_policy;
use super::*;
use alloc::vec;
use narf_kernel_test::{kernel_test_in, TestResult};

/// The API77 IBSS program (tag12): its fence qualifies only an IBSS (never
/// an AP/GO role or monitor injection, nor an AP fence an IBSS), its link
/// power is the host ceiling capped at mvm's 22 dBm NVM default, and a
/// channel without initiation (`cfg80211_reg_can_beacon`) refuses it.
fn smoke_iwl_mvm_ibss_power_role() -> TestResult {
    use narf_wireless::reg::{db::Database, RegFlags, RegRule, RegulatoryDomain};
    let rule = |start, end, power, flags| RegRule {
        freq_start_mhz: start,
        freq_end_mhz: end,
        max_bandwidth_mhz: 40,
        max_power_dbm: power,
        flags,
        dfs_cac_ms: 0,
    };
    let domain = |rules| RegulatoryDomain {
        country_code: *b"US",
        rules,
    };
    let own = [0x02, 0, 0, 0, 0, 1];
    let open = domain(vec![rule(2400, 2483, 30, RegFlags::empty())]);
    let Ok(plan) = ap_power::Plan::new_ibss(TxPowerSource::Linux, own, 6, &open) else {
        return TestResult::Fail("Linux IBSS power plan refused an open channel");
    };
    if plan.fence.check_ibss().is_err()
        || plan.fence.check_role(false).is_ok()
        || plan.fence.check_role(true).is_ok()
        || plan.fence.check_monitor().is_ok()
    {
        return TestResult::Fail("IBSS fence role differs from Emission::Ibss");
    }
    if plan.fence.radiated_dbm() != Ok(22) {
        return TestResult::Fail("Linux IBSS power is not capped at the 22 dBm NVM default");
    }
    let low = domain(vec![rule(2400, 2483, 15, RegFlags::empty())]);
    match ap_power::Plan::new_ibss(TxPowerSource::Linux, own, 6, &low) {
        Ok(plan) if plan.fence.radiated_dbm() == Ok(15) => {}
        _ => return TestResult::Fail("IBSS power ignores the host channel ceiling"),
    }
    let passive = domain(vec![rule(2400, 2483, 30, RegFlags::NO_IR)]);
    if ap_power::Plan::new_ibss(TxPowerSource::Linux, own, 6, &passive).is_ok() {
        return TestResult::Fail("IBSS power accepted a NO_IR channel");
    }
    let Ok(ap) = ap_power::Plan::new(TxPowerSource::Linux, own, 6, &open) else {
        return TestResult::Fail("Linux AP power plan refused an open channel");
    };
    if ap.fence.check_ibss().is_ok() {
        return TestResult::Fail("an AP fence qualified an IBSS");
    }
    let db = alloc::sync::Arc::new(Database::new());
    db.install(open.clone());
    let source = mld_policy::Source::database(db.clone());
    let Ok(snapshot) = source.snapshot() else {
        return TestResult::Fail("policy fixture snapshot absent");
    };
    let Ok(transaction) = source.transaction(&snapshot) else {
        return TestResult::Fail("policy fixture transaction refused");
    };
    if transaction.with_mvm_ibss(ap.fence.clone()).is_ok() {
        return TestResult::Fail("IBSS transaction accepted an AP fence");
    }
    let Ok(transaction) = source.transaction(&snapshot) else {
        return TestResult::Fail("policy fixture transaction refused");
    };
    if transaction.with_mvm_ibss(plan.fence.clone()).is_err() {
        return TestResult::Fail("IBSS transaction refused its own fence");
    }
    let Ok(transaction) = source.transaction(&snapshot) else {
        return TestResult::Fail("policy fixture transaction refused");
    };
    if transaction.with_mvm_monitor(plan.fence.clone()).is_ok() {
        return TestResult::Fail("monitor transaction accepted an IBSS fence");
    }
    let emission = super::super::power::Emission::Ibss;
    if emission.tag() != 12 || emission.features() != 0 {
        return TestResult::Fail("Emission::Ibss NIPW tag or feature bits differ");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/ibss",
    smoke_iwl_mvm_ibss_power_role
);
