// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! A start deferred while CSME owns the device retries on the events
//! Linux finishes it on: `sap_connected` and CSME handing the device over
//! (its "not owner" RF-kill cleared), not on a CSME takeover.
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

fn smoke_iwl_mei_deferred_start_retries_on_sap_events() -> TestResult {
    let ops = model_ops();
    let _ = model_take_retry();
    // CSME taking the device keeps the start deferred.
    ops.rfkill(true, true);
    if model_take_retry() {
        return TestResult::Fail("CSME takeover signalled a start retry");
    }
    ops.sap_connected();
    if !model_take_retry() || model_take_retry() {
        return TestResult::Fail("sap_connected did not signal one retry");
    }
    ops.rfkill(false, false);
    if !model_take_retry() {
        return TestResult::Fail("ownership hand-over did not signal a retry");
    }
    // Restore the RF-kill view other tests read.
    let _ = take_rfkill_change();
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/mei",
    smoke_iwl_mei_deferred_start_retries_on_sap_events
);
