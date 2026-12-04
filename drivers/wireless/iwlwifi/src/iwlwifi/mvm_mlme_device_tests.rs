// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Gen2 userspace MLME worker admission: which owner phase each MLME
//! operation runs in, and the leave a DEAUTHENTICATE/DISASSOCIATE hands
//! the close.
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

fn auth(prepare: bool) -> Operation {
    Operation::MlmeAuth(Box::new(Auth {
        bssid: [2; 6],
        ssid: b"net".to_vec(),
        channel: 1,
        frame: AuthFrame::from_request(0, &[], &[]).unwrap(),
        prepare,
    }))
}

fn check() -> Result<(), &'static str> {
    let assoc = Operation::MlmeAssoc(Box::new(Assoc {
        bssid: [2; 6],
        ssid: b"net".to_vec(),
        channel: 1,
        ie: Vec::new(),
        prev_bssid: None,
        security: None,
    }));
    // A new authentication state prepares a configured owner; a further
    // AUTHENTICATE, ASSOCIATE and the release need the held active link.
    for (operation, configured, active) in [
        (auth(true), true, false),
        (auth(false), false, true),
        (assoc, false, true),
        (Operation::MlmeRelease(Some(3)), false, true),
    ] {
        if admits(&operation, Phase::Configured) != Some(configured)
            || admits(&operation, Phase::LinkActive) != Some(active)
            || admits(&operation, Phase::DataPrepared) != Some(false)
            || admits(&operation, Phase::Failed) != Some(false)
        {
            return Err("MLME operation phase admission");
        }
    }
    if admits(&Operation::Close, Phase::LinkActive).is_some() {
        return Err("non-MLME operation judged by the MLME admission");
    }
    let host = Host::new();
    if host.take_leave().is_some() {
        return Err("CONNECT close took a userspace leave");
    }
    host.leave
        .store(1 << 31 | 0xa0 << 16 | 8, Ordering::Release);
    if host.take_leave() != Some(Some((0xa0, 8))) || host.take_leave().is_some() {
        return Err("DISASSOCIATE leave not handed over once");
    }
    host.leave.store(1 << 31 | 1 << 30, Ordering::Release);
    if host.take_leave() != Some(None) {
        return Err("local state change sent a frame");
    }
    Ok(())
}
fn smoke_gen2_mlme_worker_admission() -> TestResult {
    match check() {
        Ok(()) => TestResult::Pass,
        Err(reason) => TestResult::Fail(reason),
    }
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/gen2",
    smoke_gen2_mlme_worker_admission
);
