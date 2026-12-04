// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! Userspace MLME frames of the Gen3 station owner: the Authentication
//! frame `ieee80211_mgd_auth` builds from NL80211_CMD_AUTHENTICATE, the
//! response classification of `ieee80211_rx_mgmt_auth` (open, FT and the
//! SAE commit/confirm/anti-clogging flow), the ASSOCIATE security choice
//! and the locally generated deauthentication frame.
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

const AP: [u8; 6] = [4; 6];
const STA: [u8; 6] = [2; 6];

fn response(algorithm: u16, transaction: u16, status: u16) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&algorithm.to_le_bytes());
    body.extend_from_slice(&transaction.to_le_bytes());
    body.extend_from_slice(&status.to_le_bytes());
    body
}

fn check_auth_frame() -> Result<(), &'static str> {
    // Open system: alg 0, transaction 1, status 0, then the elements.
    let open = AuthFrame::from_request(0, &[], &[221, 1, 9]).ok_or("open refused")?;
    if open.body() != [0, 0, 1, 0, 0, 0, 221, 1, 9] {
        return Err("open Authentication body");
    }
    // FT: alg 2 with the supplicant's MDE/FTE/RSNE as elements.
    let ft = AuthFrame::from_request(2, &[], &[54, 3, 1, 2, 0]).ok_or("FT refused")?;
    if ft.body() != [2, 0, 1, 0, 0, 0, 54, 3, 1, 2, 0] {
        return Err("FT Authentication body");
    }
    // SAE: transaction/status from AUTH_DATA, then its body, then IEs.
    let sae = AuthFrame::from_request(4, &[2, 0, 0, 0, 0xaa, 0xbb], &[]).ok_or("SAE refused")?;
    if sae.body() != [3, 0, 2, 0, 0, 0, 0xaa, 0xbb] {
        return Err("SAE confirm body");
    }
    // Shared key / Network-EAP / malformed SAE data are refused.
    if AuthFrame::from_request(1, &[], &[]).is_some()
        || AuthFrame::from_request(3, &[], &[]).is_some()
        || AuthFrame::from_request(4, &[1, 0], &[]).is_some()
        || AuthFrame::from_request(4, &[3, 0, 0, 0], &[]).is_some()
        || AuthFrame::from_request(0, &[1, 0, 0, 0], &[]).is_some()
    {
        return Err("unsupported authentication admitted");
    }
    Ok(())
}
fn smoke_iwl_mlme_auth_frame_matches_mac80211() -> TestResult {
    match check_auth_frame() {
        Ok(()) => TestResult::Pass,
        Err(reason) => TestResult::Fail(reason),
    }
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/mlme",
    smoke_iwl_mlme_auth_frame_matches_mac80211
);

fn check_classify() -> Result<(), &'static str> {
    let open = AuthFrame::from_request(0, &[], &[]).unwrap();
    if classify(&open, &response(0, 2, 0)) != Some(AuthOutcome::Authenticated)
        || classify(&open, &response(0, 2, 17)) != Some(AuthOutcome::Denied)
        // Wrong algorithm or transaction: "unexpected authentication state".
        || classify(&open, &response(3, 2, 0)).is_some()
        || classify(&open, &response(0, 1, 0)).is_some()
        || classify(&open, &[0, 0, 2]).is_some()
    {
        return Err("open response classification");
    }
    let commit = AuthFrame::from_request(4, &[1, 0, 0, 0], &[]).unwrap();
    // The peer's commit: the confirm is still to come from userspace.
    if classify(&commit, &response(3, 1, 0)) != Some(AuthOutcome::Continue)
        // Peer confirmed early while our confirm is not sent yet.
        || classify(&commit, &response(3, 2, 0)) != Some(AuthOutcome::Continue)
        // Anti-clogging token, H2E and PK status wait for userspace.
        || classify(&commit, &response(3, 1, 76)) != Some(AuthOutcome::Continue)
        || classify(&commit, &response(3, 1, 126)) != Some(AuthOutcome::Continue)
        || classify(&commit, &response(3, 1, 127)) != Some(AuthOutcome::Continue)
        || classify(&commit, &response(3, 1, 1)) != Some(AuthOutcome::Denied)
    {
        return Err("SAE commit response classification");
    }
    let confirm = AuthFrame::from_request(4, &[2, 0, 0, 0], &[]).unwrap();
    if classify(&confirm, &response(3, 2, 0)) != Some(AuthOutcome::Authenticated)
        // A commit while the confirm is expected is stale.
        || classify(&confirm, &response(3, 1, 0)).is_some()
        // H2E/PK status apply only to the commit.
        || classify(&confirm, &response(3, 2, 126)) != Some(AuthOutcome::Denied)
        || classify(&confirm, &response(3, 3, 0)).is_some()
    {
        return Err("SAE confirm response classification");
    }
    Ok(())
}
fn smoke_iwl_mlme_auth_response_states() -> TestResult {
    match check_classify() {
        Ok(()) => TestResult::Pass,
        Err(reason) => TestResult::Fail(reason),
    }
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/mlme",
    smoke_iwl_mlme_auth_response_states
);

fn check_assoc_auth() -> Result<(), &'static str> {
    // A supplicant RSNE (CCMP-128 / PSK) makes an external association.
    let rsne = [
        48, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2, 0, 0,
    ];
    let mut ie = rsne.to_vec();
    ie.extend_from_slice(&[127, 1, 4]);
    let security = narf_wireless::ExternalSecurity {
        use_mfp: false,
        privacy: true,
        control_port: narf_wireless::ControlPort::default(),
    };
    match assoc_auth(security, &ie)? {
        (AuthMethod::External(join), extra) if extra.is_empty() => {
            if join.rsne.as_deref() != Some(&rsne[2..]) || join.elements != [127, 1, 4] {
                return Err("external join elements");
            }
        }
        _ => return Err("RSNE association not external"),
    }
    // No RSNE on an open BSS: the remaining elements go with the request,
    // the driver-built ones (HT capabilities) are dropped.
    let open = narf_wireless::ExternalSecurity::default();
    match assoc_auth(open, &[45, 2, 0, 0, 127, 1, 4])? {
        (AuthMethod::Open, extra) if extra == [127, 1, 4] => {}
        _ => return Err("open association elements"),
    }
    // Privacy without an RSNE is WEP: an external association whose
    // elements go out as given and which needs the legacy PHY.
    match assoc_auth(security, &[127, 1, 4])? {
        (AuthMethod::External(join), extra)
            if extra.is_empty() && join.rsne.is_none() && join.legacy() => {}
        _ => return Err("WEP association"),
    }
    Ok(())
}
fn smoke_iwl_mlme_assoc_security_choice() -> TestResult {
    match check_assoc_auth() {
        Ok(()) => TestResult::Pass,
        Err(reason) => TestResult::Fail(reason),
    }
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/mlme",
    smoke_iwl_mlme_assoc_security_choice
);

fn check_frames() -> Result<(), &'static str> {
    let deauth = leave_frame(0xc0, AP, STA, 3);
    if deauth.len() != 26
        || deauth[..4] != [0xc0, 0, 0, 0]
        || deauth[4..10] != AP
        || deauth[10..16] != STA
        || deauth[16..22] != AP
        || deauth[24..] != [3, 0]
    {
        return Err("deauthentication frame layout");
    }
    let rx = received_frame(0xb0, STA, AP, &[0, 0, 2, 0, 0, 0]);
    if rx.len() != 30
        || rx[0] != 0xb0
        || rx[4..10] != STA
        || rx[10..16] != AP
        || rx[24..26] != [0, 0]
    {
        return Err("received authentication frame layout");
    }
    Ok(())
}
fn smoke_iwl_mlme_frame_layouts() -> TestResult {
    match check_frames() {
        Ok(()) => TestResult::Pass,
        Err(reason) => TestResult::Fail(reason),
    }
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/mlme",
    smoke_iwl_mlme_frame_layouts
);
