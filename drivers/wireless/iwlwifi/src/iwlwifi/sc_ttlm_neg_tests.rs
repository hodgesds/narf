// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! Negotiated TTLM vectors authored from Linux mac80211 mlme.c
//! (`ieee80211_parse_neg_ttlm`, `ieee80211_neg_ttlm_add_suggested_map`,
//! `ieee80211_process_neg_ttlm_req/_res`, `ieee80211_apply_neg_ttlm`,
//! `ieee80211_ttlm_set_links`, `ieee80211_process_ttlm_teardown`) and
//! mld/mac80211.c `iwl_mld_can_neg_ttlm`. Malformed elements are
//! hand-built so a builder/parser agreement bug cannot mask a parser
//! hole. Engine only: no firmware or over-air behaviour is claimed.
use super::*;
use alloc::vec::Vec;
use narf_kernel_test::{kernel_test_in, TestResult};

/// One TTLM element: `[255, len, 109, control, presence, maps...]` with
/// two-octet maps for the present TIDs.
fn element(control: u8, presence: u8, maps: &[u16]) -> Vec<u8> {
    let mut out = alloc::vec![255, 0, TTLM_EXT_ID, control, presence];
    for map in maps {
        out.extend_from_slice(&map.to_le_bytes());
    }
    out[1] = (out.len() - 2) as u8;
    out
}

fn request(token: u8, elements: &[Vec<u8>]) -> Vec<u8> {
    let mut body = alloc::vec![PROT_EHT_CATEGORY, PROT_EHT_TTLM_REQUEST, token];
    for e in elements {
        body.extend_from_slice(e);
    }
    body
}

fn same(map: u16) -> NegTtlm {
    NegTtlm {
        downlink: [map; 8],
        uplink: [map; 8],
    }
}

fn smoke_iwl_mld_neg_ttlm_parse_and_suggested_map() -> TestResult {
    let valid = 0b0110;
    // A default-map element maps every TID to the valid links.
    let mut neg = NegTtlm::default();
    if parse_neg_ttlm(&[TTLM_DIRECTION_BOTH | TTLM_DEF_LINK_MAP], valid, &mut neg)
        != Ok(TTLM_DIRECTION_BOTH)
        || neg != same(valid)
    {
        return TestResult::Fail("default negotiated mapping");
    }
    // Switch time or expected duration, direction 3, and a present TID
    // with no link are refused.
    let refused: [&[u8]; 4] = [
        &[TTLM_DIRECTION_BOTH | TTLM_SWITCH_TIME_PRESENT, 0xff, 1, 0],
        &[
            TTLM_DIRECTION_BOTH | TTLM_EXPECTED_DUR_PRESENT,
            0xff,
            1,
            0,
            0,
        ],
        &[3, 1, 2, 0],
        &[TTLM_DIRECTION_BOTH, 0b11, 2, 0, 0, 0],
    ];
    for data in refused {
        if parse_neg_ttlm(data, valid, &mut NegTtlm::default()).is_ok() {
            return TestResult::Fail("invalid negotiated TTLM element accepted");
        }
    }
    // A DOWN element with one-octet maps for TIDs 0 and 7 only: the
    // absent TIDs map no link and the uplink is untouched.
    let mut neg = NegTtlm::default();
    if parse_neg_ttlm(
        &[TTLM_DIRECTION_DOWN | TTLM_LINK_MAP_SIZE, 0x81, 0b10, 0b100],
        valid,
        &mut neg,
    ) != Ok(TTLM_DIRECTION_DOWN)
        || neg.downlink != [0b10, 0, 0, 0, 0, 0, 0, 0b100]
        || neg.uplink != [0; 8]
    {
        return TestResult::Fail("one-direction one-octet negotiated map");
    }
    // ieee80211_neg_ttlm_add_suggested_map: one BOTH element when the
    // directions agree, else DOWN then UP, two-octet maps of mapped TIDs.
    let mut both = Vec::new();
    add_suggested_map(&mut both, &same(0b10));
    if both != element(TTLM_DIRECTION_BOTH, 0xff, &[0b10; 8]) {
        return TestResult::Fail("BOTH suggested map bytes");
    }
    let mut split = Vec::new();
    let mut uneven = same(0b10);
    uneven.uplink[3] = 0;
    add_suggested_map(&mut split, &uneven);
    let mut expected = element(TTLM_DIRECTION_DOWN, 0xff, &[0b10; 8]);
    expected.extend_from_slice(&element(TTLM_DIRECTION_UP, 0xf7, &[0b10; 7]));
    if split != expected {
        return TestResult::Fail("DOWN/UP suggested map bytes");
    }
    // Request and response bodies (ieee80211_send_neg_ttlm_req/_res):
    // a response carries a map only when suggesting one.
    if build_request(9, &same(0b10)) != request(9, &[both.clone()])
        || build_response(NegRes::Accept, 9, &same(0b10)) != [37, 1, 9, 0, 0]
        || build_response(NegRes::Reject, 9, &same(0b10)) != [37, 1, 9, 133, 0]
        || build_response(NegRes::SuggestPreferred, 9, &same(0b10))[..5] != [37, 1, 9, 134, 0]
    {
        return TestResult::Fail("TTLM request/response bodies");
    }
    // iwl_mld_can_neg_ttlm: one link set for every TID and direction.
    if can_neg_ttlm(&same(0b10)) != NegRes::Accept || can_neg_ttlm(&uneven) != NegRes::Reject {
        return TestResult::Fail("iwl_mld_can_neg_ttlm");
    }
    // rx.c minimum Protected EHT TTLM action sizes.
    if !ttlm_action_admitted(&[37, 0, 1])
        || ttlm_action_admitted(&[37, 0])
        || ttlm_action_admitted(&[37, 1, 1, 0])
        || !ttlm_action_admitted(&[37, 2])
        || ttlm_action_admitted(&[37, 12, 1, 1, 0, 0, 0])
    {
        return TestResult::Fail("Protected EHT TTLM action admission");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/mlo",
    smoke_iwl_mld_neg_ttlm_parse_and_suggested_map
);

fn smoke_iwl_mld_neg_ttlm_ap_request_apply_and_teardown() -> TestResult {
    let valid = 0b011;
    let mut engine = NegotiatedTtlm::default();
    engine.associated(MLD_CAP_OP_TTLM_NEG_SAME);
    let mut adv = TtlmState::default();
    // Every TID on link 1 while link 0 serves: link 0 is suspended
    // (dormant) and link 1 is requested active.
    let effects = engine.process_request(
        &request(5, &[element(TTLM_DIRECTION_BOTH, 0xff, &[0b10; 8])]),
        &mut adv,
        valid,
        0b01,
    );
    if effects
        != (Effects {
            transmit: Some(alloc::vec![37, 1, 5, 0, 0]),
            active: Some(0b10),
            disconnect: false,
        })
        || adv.dormant != 0b01
        || engine.suspended() != 0b01
        || engine.current() != Some(same(0b10))
    {
        return TestResult::Fail("accepted AP TTLM request");
    }
    // Rejections answer 133 and change nothing: per-TID maps, a link
    // outside the valid set, two BOTH elements, two DOWN elements, no
    // element, and a switch time.
    let mut uneven = [0b10; 8];
    uneven[4] = 0b11;
    let both = element(TTLM_DIRECTION_BOTH, 0xff, &[0b10; 8]);
    let down = element(TTLM_DIRECTION_DOWN, 0xff, &[0b10; 8]);
    let rejected = [
        request(6, &[element(TTLM_DIRECTION_BOTH, 0xff, &uneven)]),
        request(6, &[element(TTLM_DIRECTION_BOTH, 0xff, &[0b100; 8])]),
        request(6, &[both.clone(), both.clone()]),
        request(6, &[down.clone(), down.clone()]),
        request(6, &[]),
        request(
            6,
            &[alloc::vec![
                255,
                5,
                TTLM_EXT_ID,
                TTLM_DIRECTION_BOTH | TTLM_DEF_LINK_MAP | TTLM_SWITCH_TIME_PRESENT,
                1,
                0
            ]],
        ),
    ];
    for body in rejected {
        let before = (engine.clone(), adv);
        let effects = engine.process_request(&body, &mut adv, valid, 0b10);
        if effects.transmit.as_deref() != Some(&[37, 1, 6, 133, 0][..])
            || effects.active.is_some()
            || effects.disconnect
            || (engine.clone(), adv) != before
        {
            return TestResult::Fail("rejected AP TTLM request changed state or status");
        }
    }
    // A DOWN and an UP element agreeing on link 0 is accepted; the links
    // the previous mapping suspended are released first.
    let effects = engine.process_request(
        &request(
            7,
            &[
                element(TTLM_DIRECTION_DOWN, 0xff, &[0b01; 8]),
                element(TTLM_DIRECTION_UP, 0xff, &[0b01; 8]),
            ],
        ),
        &mut adv,
        valid,
        0b10,
    );
    if effects.active != Some(0b01) || adv.dormant != 0b10 || engine.suspended() != 0b10 {
        return TestResult::Fail("replacing negotiated mapping");
    }
    // A teardown from the AP releases the suspended link.
    engine.process_teardown(&mut adv);
    if adv.dormant != 0 || engine.suspended() != 0 || engine.current().is_some() {
        return TestResult::Fail("TTLM teardown kept suspended links");
    }
    // Another teardown with no mapping in effect is a no-op, and an
    // advertised mapping's dormant links are kept by a teardown.
    adv.dormant = 0b10;
    engine.process_teardown(&mut adv);
    if adv.dormant != 0b10 {
        return TestResult::Fail("TTLM teardown touched advertised dormant links");
    }
    // An accepted request with no TID mapped leaves no usable link:
    // the response is still sent, then the station disconnects.
    let mut engine = NegotiatedTtlm::default();
    let mut adv = TtlmState::default();
    let effects = engine.process_request(
        &request(8, &[element(TTLM_DIRECTION_BOTH, 0, &[])]),
        &mut adv,
        valid,
        0b01,
    );
    if effects.transmit.as_deref() != Some(&[37, 1, 8, 0, 0][..]) || !effects.disconnect {
        return TestResult::Fail("empty negotiated mapping did not disconnect after answering");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/mlo",
    smoke_iwl_mld_neg_ttlm_ap_request_apply_and_teardown
);

fn smoke_iwl_mld_neg_ttlm_station_request_response_and_timeout() -> TestResult {
    let valid = 0b0110;
    // ieee80211_req_neg_ttlm: the AP MLD must negotiate TTLM, maps stay
    // inside the valid links, and iwl mld needs one set for every TID.
    let mut uneven = [0b10; 8];
    uneven[0] = 0b100;
    if NegotiatedTtlm::check_request(false, &[0b10; 8], &[0b10; 8], valid).is_ok()
        || NegotiatedTtlm::check_request(true, &[0b1000; 8], &[0b1000; 8], valid).is_ok()
        || NegotiatedTtlm::check_request(true, &uneven, &uneven, valid).is_ok()
        || NegotiatedTtlm::check_request(true, &[0b10; 8], &[0b100; 8], valid).is_ok()
    {
        return TestResult::Fail("invalid station TTLM request accepted");
    }
    let Ok(neg) = NegotiatedTtlm::check_request(true, &[0b100; 8], &[0b100; 8], valid) else {
        return TestResult::Fail("valid station TTLM request refused");
    };
    let mut engine = NegotiatedTtlm::default();
    engine.associated(MLD_CAP_OP_TTLM_NEG_SAME);
    if !engine.ap_negotiates() {
        return TestResult::Fail("AP MLD TTLM negotiation capability lost");
    }
    let mut adv = TtlmState::default();
    // Applied before sending: link 1 suspended, link 2 requested.
    let effects = engine.request(&mut adv, neg, valid, 0b010, 1000);
    if effects.transmit != Some(build_request(1, &neg))
        || effects.active != Some(0b100)
        || effects.disconnect
        || adv.dormant != 0b010
        || engine.response_deadline() != Some(1000 + NEG_TTLM_REQ_TIMEOUT_MS)
    {
        return TestResult::Fail("station TTLM request effects");
    }
    // Another dialog token is ignored and keeps the timeout armed.
    if engine.process_response(&[37, 1, 2, 0, 0]).is_err()
        || engine.response_deadline().is_none()
        || engine.timed_out(1199)
        || !engine.timed_out(1200)
    {
        return TestResult::Fail("stray TTLM response handling");
    }
    // SUCCESS cancels the timeout and keeps the mapping.
    if engine.process_response(&[37, 1, 1, 0, 0]).is_err()
        || engine.response_deadline().is_some()
        || engine.current() != Some(neg)
    {
        return TestResult::Fail("successful TTLM response");
    }
    // Any other status disconnects.
    let _ = engine.request(&mut adv, neg, valid, 0b100, 2000);
    if engine.process_response(&[37, 1, 2, 133, 0]).is_ok() {
        return TestResult::Fail("refused TTLM request did not disconnect");
    }
    // An advertised switch (ieee80211_ttlm_set_links) discards the
    // negotiated mapping and its suspended links.
    if engine.ttlm_set_links(&mut adv, 0b010, 0b100, 0, valid, 0b100) != Ok(Some(0b010))
        || engine.current().is_some()
        || engine.suspended() != 0
        || adv.dormant != 0b100
    {
        return TestResult::Fail("advertised switch kept the negotiated mapping");
    }
    if engine
        .ttlm_set_links(&mut adv, 0, 0, 0, valid, 0b010)
        .is_ok()
    {
        return TestResult::Fail("TTLM switch with no usable link did not disconnect");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/mlo",
    smoke_iwl_mld_neg_ttlm_station_request_response_and_timeout
);
