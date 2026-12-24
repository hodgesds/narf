// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use alloc::vec;
use narf_kernel_test::{kernel_test_in, TestResult};

fn neighbor_ie(bssid: [u8; 6], channel: u8, preference: Option<u8>) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&bssid);
    body.extend_from_slice(&0x0000_0007u32.to_le_bytes());
    body.extend_from_slice(&[81, channel, 7]);
    if let Some(preference) = preference {
        body.extend_from_slice(&[3, 1, preference]);
    }
    let mut ie = vec![EID_NEIGHBOR_REPORT, body.len() as u8];
    ie.extend_from_slice(&body);
    ie
}

/// 802.11k: request framing refuses the reserved dialog token, and a
/// response round-trips its candidates with preferences.
fn smoke_neighbor_report_round_trip() -> TestResult {
    if neighbor_report_request(0, None).is_some() {
        return TestResult::Fail("dialog token 0 emitted");
    }
    let request = match neighbor_report_request(7, Some(b"ess")) {
        Some(request) => request,
        None => return TestResult::Fail("request refused"),
    };
    if request != vec![5, 4, 7, 0, 3, b'e', b's', b's'] {
        return TestResult::Fail("request framing");
    }
    let mut response = vec![5, 5, 7];
    response.extend_from_slice(&neighbor_ie([2; 6], 36, Some(200)));
    response.extend_from_slice(&neighbor_ie([3; 6], 6, None));
    let Some((token, candidates)) = parse_neighbor_report_response(&response) else {
        return TestResult::Fail("response refused");
    };
    if token != 7 || candidates.len() != 2 {
        return TestResult::Fail("response shape");
    }
    if candidates[0].preference != Some(200) || candidates[0].channel != 36 {
        return TestResult::Fail("candidate fields");
    }
    if parse_neighbor_report_response(&[10, 5, 7]).is_some() {
        return TestResult::Fail("wrong category admitted");
    }
    TestResult::Pass
}

/// 802.11v: BTM request parsing honours the mode bits (termination
/// duration only when included), candidate policy prefers the
/// highest preference and never the current BSS, and the response
/// carries token, status and target.
fn smoke_btm_request_and_policy() -> TestResult {
    let mut frame = vec![10, 7, 9, 0x0d, 10, 0, 100];
    frame.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    frame.extend_from_slice(&300u16.to_le_bytes());
    frame.extend_from_slice(&neighbor_ie([1; 6], 36, Some(255)));
    frame.extend_from_slice(&neighbor_ie([2; 6], 44, Some(10)));
    frame.extend_from_slice(&neighbor_ie([3; 6], 149, Some(200)));
    let Some(request) = parse_btm_request(&frame) else {
        return TestResult::Fail("btm request refused");
    };
    if !request.disassoc_imminent() || request.ess_disassoc_imminent() {
        return TestResult::Fail("mode bits");
    }
    if request.disassoc_timer != 10 || request.validity_interval != 100 {
        return TestResult::Fail("fixed fields");
    }
    if request.termination != Some(([1, 2, 3, 4, 5, 6, 7, 8], 300)) {
        return TestResult::Fail("termination duration");
    }
    // [1; 6] is the current BSS: excluded despite preference 255.
    let Some(best) = best_candidate(&request.candidates, [1; 6]) else {
        return TestResult::Fail("no candidate");
    };
    if best.bssid != [3; 6] {
        return TestResult::Fail("preference policy");
    }
    if btm_response(9, BTM_STATUS_ACCEPT, Some(best.bssid))
        != vec![10, 8, 9, 0, 0, 3, 3, 3, 3, 3, 3]
    {
        return TestResult::Fail("response framing");
    }
    // Truncated termination duration is malformed, not guessed.
    if parse_btm_request(&[10, 7, 9, 0x08, 0, 0, 1, 2, 3]).is_some() {
        return TestResult::Fail("truncated termination admitted");
    }
    TestResult::Pass
}

/// 802.11r: MDIE admission requires a well-formed element and, when
/// already in a domain, a matching MDID; a short FTIE is refused.
fn smoke_ft_mobility_domain_admission() -> TestResult {
    let ies = [54, 3, 0x34, 0x12, 0x01];
    if mobility_domain(&ies) != Some((0x1234, 0x01)) {
        return TestResult::Fail("mdie parse");
    }
    if !ft_admitted(&ies, None) || !ft_admitted(&ies, Some(0x1234)) {
        return TestResult::Fail("ft admission");
    }
    if ft_admitted(&ies, Some(0x9999)) || ft_admitted(&[], None) {
        return TestResult::Fail("foreign/absent domain admitted");
    }
    if mobility_domain(&[54, 2, 1, 2]).is_some() {
        return TestResult::Fail("short mdie admitted");
    }
    let mut ftie = vec![55, 82, 0x05, 0x00];
    ftie.resize(2 + 82, 0);
    if ft_element_mic_control(&ftie) != Some(0x0005) {
        return TestResult::Fail("ftie head");
    }
    if ft_element_mic_control(&[55, 4, 1, 0, 0, 0]).is_some() {
        return TestResult::Fail("short ftie admitted");
    }
    TestResult::Pass
}

kernel_test_in!("wireless/roam", smoke_neighbor_report_round_trip);
kernel_test_in!("wireless/roam", smoke_btm_request_and_policy);
/// 802.11v decision: accept toward the best candidate, reject
/// no-suitable-candidate (never a fabricated target) when the list
/// is empty/unusable — including disassoc-imminent — and the answer
/// frame echoes the dialog token with target only on accept.
fn smoke_btm_decision() -> TestResult {
    let current = [1; 6];
    let mut frame = vec![10, 7, 9, 0x01, 0, 0, 100];
    frame.extend_from_slice(&neighbor_ie([2; 6], 36, Some(10)));
    frame.extend_from_slice(&neighbor_ie([3; 6], 6, Some(200)));
    let Some(request) = parse_btm_request(&frame) else {
        return TestResult::Fail("btm parse");
    };
    let (decision, answer) = btm_answer(&request, current);
    match decision {
        BtmDecision::Accept(candidate) if candidate.bssid == [3; 6] => {}
        _ => return TestResult::Fail("btm accept target"),
    }
    if answer[2] != 9 || answer[3] != BTM_STATUS_ACCEPT || answer[5..11] != [3; 6] {
        return TestResult::Fail("btm accept frame");
    }
    // Empty list + disassoc imminent: reject, no target invented.
    let Some(request) = parse_btm_request(&[10, 7, 4, 0x04, 5, 0, 100]) else {
        return TestResult::Fail("btm imminent parse");
    };
    if !request.disassoc_imminent() {
        return TestResult::Fail("imminent bit");
    }
    let (decision, answer) = btm_answer(&request, current);
    if decision != BtmDecision::Reject(BTM_STATUS_REJECT_NO_SUITABLE_CANDIDATE) {
        return TestResult::Fail("btm reject decision");
    }
    if answer[2] != 4
        || answer[3] != BTM_STATUS_REJECT_NO_SUITABLE_CANDIDATE
        || answer[5..11] != [0; 6]
    {
        return TestResult::Fail("btm reject frame");
    }
    // Only the current BSS listed: not a candidate.
    let mut frame = vec![10, 7, 5, 0x01, 0, 0, 100];
    frame.extend_from_slice(&neighbor_ie(current, 36, Some(255)));
    let Some(request) = parse_btm_request(&frame) else {
        return TestResult::Fail("btm current-only parse");
    };
    if btm_decision(&request, current)
        != BtmDecision::Reject(BTM_STATUS_REJECT_NO_SUITABLE_CANDIDATE)
    {
        return TestResult::Fail("current BSS accepted as candidate");
    }
    TestResult::Pass
}

kernel_test_in!("wireless/roam", smoke_ft_mobility_domain_admission);
kernel_test_in!("wireless/roam", smoke_btm_decision);
