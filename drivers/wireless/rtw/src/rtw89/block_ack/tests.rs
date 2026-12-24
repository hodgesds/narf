// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtw89/. See LICENSES.md.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

const OWN: [u8; 6] = [2, 4, 6, 8, 10, 12];
const PEER: [u8; 6] = [2, 0, 0, 0, 0, 1];

fn action(body: &[u8]) -> Vec<u8> {
    let mut frame = alloc::vec![0xd0, 0, 0, 0];
    frame.extend_from_slice(&OWN);
    frame.extend_from_slice(&PEER);
    frame.extend_from_slice(&PEER);
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(body);
    frame
}

fn smoke_rtw89_block_ack_addba_delba_bar_codecs() -> TestResult {
    // ADDBA Request: token9, A-MSDU|immediate|TID5|buf32, timeout 500TU, SSN 4000.
    let capab: u16 = 1 | 1 << 1 | 5 << 2 | 32 << 6;
    let mut body = alloc::vec![3, 0, 9];
    body.extend_from_slice(&capab.to_le_bytes());
    body.extend_from_slice(&500u16.to_le_bytes());
    body.extend_from_slice(&(4000u16 << 4).to_le_bytes());
    let request = Request {
        token: 9,
        amsdu: true,
        policy: 1,
        tid: 5,
        buf_size: 32,
        timeout: 500,
        ssn: 4000,
        ext: 0,
    };
    if parse_action(&action(&body), OWN, PEER) != Some(Action::AddbaRequest(request)) {
        return TestResult::Fail("ADDBA request decode differs");
    }
    // Elements after the fixed fields: only ADDBA Extension (159) counts.
    for (elements, ext) in [
        (&[221, 2, 1, 2, 159, 1, 0x20][..], 0x20),
        (&[159, 1, 1][..], 1),
        (&[159, 0][..], 0),
        (&[159, 1][..], 0),
        (&[221, 200, 159, 1, 1][..], 0),
    ] {
        let mut body = body.clone();
        body.extend_from_slice(elements);
        let request = Request { ext, ..request };
        if parse_action(&action(&body), OWN, PEER) != Some(Action::AddbaRequest(request)) {
            return TestResult::Fail("ADDBA extension decode differs");
        }
    }
    // Wrong RA, wrong TA, protected bit or a non-BA category are not ours.
    let mut wrong = action(&body);
    wrong[4] ^= 1;
    let mut spoof = action(&body);
    spoof[10] ^= 1;
    let mut protected = action(&body);
    protected[1] |= 0x40;
    let mut other = action(&body);
    other[24] = 4;
    if [wrong, spoof, protected, other]
        .iter()
        .any(|frame| parse_action(frame, OWN, PEER).is_some())
    {
        return TestResult::Fail("foreign or protected action accepted");
    }
    if parse_action(&action(&[3, 0, 9, 1]), OWN, PEER).is_some() {
        return TestResult::Fail("truncated ADDBA accepted");
    }
    // DELBA: TID3, initiator, reason 39.
    let delba_body = [3u8, 2, 0x00, 0x38, 39, 0];
    if parse_action(&action(&delba_body), OWN, PEER)
        != Some(Action::Delba {
            tid: 3,
            initiator: true,
            reason: 39,
        })
    {
        return TestResult::Fail("DELBA decode differs");
    }
    // Admission: delayed policy -> 38, neither HT nor HE -> 37, buf 0 -> 64.
    // An HT peer may ask for 64 at most, an HE peer for 256; what is valid but
    // above max_rx_aggregation_subframes is clamped to 64 and accepted.
    let with = |policy, buf_size| Request {
        policy,
        buf_size,
        ..request
    };
    let (accepted, invalid) = (STATUS_SUCCESS, STATUS_INVALID_QOS_PARAM);
    if [
        (with(1, 32), true, false, (accepted, 32)),
        (with(0, 32), true, false, (invalid, 0)),
        (with(1, 0), true, false, (accepted, 64)),
        (with(1, 65), true, false, (invalid, 0)),
        (with(1, 256), true, true, (accepted, 64)),
        (with(1, 257), true, true, (invalid, 0)),
        // 6 GHz: the peer has HE and no HT capabilities.
        (with(1, 32), false, true, (accepted, 32)),
        (with(1, 0), false, true, (accepted, 64)),
        (with(0, 32), false, true, (invalid, 0)),
        (with(1, 32), false, false, (STATUS_REQUEST_DECLINED, 0)),
    ]
    .iter()
    .any(|(request, ht, he, answer)| decide(request, *ht, *he) != *answer)
    {
        return TestResult::Fail("ADDBA admission differs from mac80211");
    }
    let response = addba_response(OWN, PEER, &request, STATUS_SUCCESS, 32, false);
    if response[..4] != [0xd0, 0, 0, 0]
        || response[4..10] != PEER
        || response[10..16] != OWN
        || response[24..] != [3, 1, 9, 0, 0, 0x17, 0x08, 0xf4, 0x01]
    {
        return TestResult::Fail("ADDBA response encoding differs");
    }
    // ieee80211_add_addbaext for an HE peer: no fragments, unless its own
    // element does not set that bit.
    for (ext, data) in [(0, 1), (1, 1), (0x20, 0)] {
        let request = Request { ext, ..request };
        let extended = addba_response(OWN, PEER, &request, STATUS_SUCCESS, 32, true);
        if extended[..33] != response[..] || extended[33..] != [159, 1, data] {
            return TestResult::Fail("ADDBA response extension differs");
        }
    }
    let teardown = delba(OWN, PEER, 6, REASON_TIMEOUT);
    if teardown[24..] != [3, 2, 0x00, 0x60, 39, 0] {
        return TestResult::Fail("DELBA encoding differs");
    }
    let mut bar_frame = alloc::vec![0x84, 0, 0, 0];
    bar_frame.extend_from_slice(&OWN);
    bar_frame.extend_from_slice(&PEER);
    bar_frame.extend_from_slice(&(0b100u16 | 2 << 12).to_le_bytes());
    bar_frame.extend_from_slice(&(77u16 << 4).to_le_bytes());
    let mut multi = bar_frame.clone();
    multi[16] |= 0b010;
    if bar(&bar_frame, OWN, PEER) != Some((2, 77)) || bar(&multi, OWN, PEER).is_some() {
        return TestResult::Fail("BAR decode differs");
    }
    let mut qos = alloc::vec![0x88, 2, 0, 0];
    qos.extend_from_slice(&OWN);
    qos.extend_from_slice(&PEER);
    qos.extend_from_slice(&PEER);
    qos.extend_from_slice(&(321u16 << 4).to_le_bytes());
    qos.extend_from_slice(&[6, 0]);
    let mut fragment = qos.clone();
    fragment[22] |= 1;
    if qos_sequence(&qos) != Some((6, 321)) || qos_sequence(&fragment).is_some() {
        return TestResult::Fail("QoS sequence extraction differs");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89/block_ack",
    smoke_rtw89_block_ack_addba_delba_bar_codecs
);
/// Only the recipient's DELBA of the same TID gives way to a new session.
fn smoke_rtw89_block_ack_unsent_delba_of_an_old_session() -> TestResult {
    let request = Request {
        token: 1,
        amsdu: true,
        policy: 1,
        tid: 5,
        buf_size: 64,
        timeout: 0,
        ssn: 0,
        ext: 0,
    };
    let kept = [
        delba(OWN, PEER, 4, REASON_REQUIRE_SETUP),
        delba_initiator(OWN, PEER, 5, REASON_NOT_USE),
        addba_response(OWN, PEER, &request, STATUS_SUCCESS, 64, false),
        addba_request(OWN, PEER, 1, 5, 0, false),
    ];
    if !ends_session(&delba(OWN, PEER, 5, REASON_TIMEOUT), 5)
        || kept.iter().any(|frame| ends_session(frame, 5))
    {
        return TestResult::Fail("wrong DELBA taken back for a new session");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/rtw89/block_ack",
    smoke_rtw89_block_ack_unsent_delba_of_an_old_session
);
