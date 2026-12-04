// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PEER_MEASUREMENT_START parsing (cfg80211 pmsr.c order), the GET_WIPHY
//! capability nest, the RESULT nest and the socket-release abort.
use super::*;
use crate::pmsr::{FtmCapabilities, FtmResult, PREAMBLE_VHT, STATUS_SUCCESS};
use narf_kernel_test::{kernel_test_in, TestResult};

const LOCAL: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
const PEER: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];

/// iwl_mvm_pmsr_capa.
fn mvm_capa() -> Capabilities {
    Capabilities {
        max_peers: 5,
        report_ap_tsf: true,
        randomize_mac_addr: true,
        ftm: FtmCapabilities {
            asap: true,
            non_asap: true,
            request_lci: true,
            request_civicloc: true,
            preambles: 0b10111,
            bandwidths: 0b101111,
            max_bursts_exponent: -1,
            max_ftms_per_burst: 0,
            trigger_based: true,
            non_trigger_based: true,
        },
    }
}

fn nest(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_attr(&mut out, kind | NLA_F_NESTED, body);
    out
}

/// One peer: ADDR, CHAN {freq, width, center1}, REQ {DATA {FTM {ftm}}}.
fn peer(freq: u32, width: Option<(u32, u32)>, ftm: &[u8], ap_tsf: bool) -> Vec<u8> {
    let mut chan = Vec::new();
    push_attr(&mut chan, 38, &freq.to_ne_bytes());
    if let Some((width, center)) = width {
        push_attr(&mut chan, 159, &width.to_ne_bytes());
        push_attr(&mut chan, 160, &center.to_ne_bytes());
    }
    let mut req = nest(REQ_ATTR_DATA, &nest(TYPE_FTM, ftm));
    if ap_tsf {
        push_attr(&mut req, REQ_ATTR_GET_AP_TSF, &[]);
    }
    let mut body = Vec::new();
    push_attr(&mut body, PEER_ATTR_ADDR, &PEER);
    push_attr(&mut body, PEER_ATTR_CHAN | NLA_F_NESTED, &chan);
    push_attr(&mut body, PEER_ATTR_REQ | NLA_F_NESTED, &req);
    body
}

fn request(peers: &[Vec<u8>]) -> Vec<u8> {
    let mut list = Vec::new();
    for (index, body) in peers.iter().enumerate() {
        push_attr(&mut list, (index as u16 + 1) | NLA_F_NESTED, body);
    }
    nest(PMSR_ATTR_PEERS, &list)
}

fn ftm(preamble: Option<u32>, extra: &[(u16, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some(preamble) = preamble {
        push_attr(&mut out, FTM_REQ_PREAMBLE, &preamble.to_ne_bytes());
    }
    for (kind, value) in extra {
        push_attr(&mut out, *kind, value);
    }
    out
}

fn run(pmsr: &[u8], extra: &[(u16, &[u8])]) -> Result<Request, i32> {
    let mut attrs: Vec<(u16, &[u8])> = alloc::vec![(ATTR_PEER_MEASUREMENTS, pmsr)];
    attrs.extend_from_slice(extra);
    parse(&attrs, &mvm_capa(), LOCAL)
}

fn smoke_nl80211_pmsr_start_parse_contract() -> TestResult {
    // A legacy 20 MHz ASAP peer with LCI: cfg80211's defaults.
    let body = ftm(
        Some(PREAMBLE_LEGACY_FOR_TEST),
        &[(FTM_REQ_ASAP, &[]), (FTM_REQ_REQUEST_LCI, &[])],
    );
    let Ok(parsed) = run(&request(&[peer(2437, None, &body, true)]), &[]) else {
        return TestResult::Fail("minimal FTM request refused");
    };
    let p = parsed.peers[0];
    if parsed.mac_addr != LOCAL
        || parsed.mac_addr_mask != [0xff; 6]
        || p.addr != PEER
        || p.chandef.width != WIDTH_20_NOHT
        || p.chandef.channel() != 6
        || !p.report_ap_tsf
        || !p.ftm.asap
        || !p.ftm.request_lci
        || p.ftm.ftmr_retries != 3
        || p.ftm.burst_duration != 15
    {
        return TestResult::Fail("pmsr_parse_ftm defaults");
    }
    // 5 GHz VHT80 (5180 control, 5210 centre) with randomisation.
    let mask = [0xff, 0xff, 0xff, 0, 0, 0];
    let addr = [0x02, 0x01, 0x02, 0x03, 0x04, 0x05];
    let body = ftm(Some(PREAMBLE_VHT), &[]);
    let Ok(parsed) = run(
        &request(&[peer(5180, Some((WIDTH_80, 5210)), &body, false)]),
        &[
            (6, &addr),
            (ATTR_MAC_MASK, &mask),
            (ATTR_TIMEOUT, &500u32.to_ne_bytes()),
        ],
    ) else {
        return TestResult::Fail("VHT80 request refused");
    };
    if parsed.mac_addr != [0x02, 0x01, 0x02, 0, 0, 0]
        || parsed.mac_addr_mask != mask
        || parsed.timeout_ms != 500
        || parsed.peers[0].chandef.center_freq1 != 5210
        || parsed.peers[0].ftm.asap
    {
        return TestResult::Fail("random MAC / timeout / chandef");
    }
    let refused: [(&str, Vec<u8>, i32); 7] = [
        // A 2.4/5/6 GHz peer must carry a preamble.
        (
            "no preamble",
            request(&[peer(2437, None, &ftm(None, &[]), false)]),
            EINVAL,
        ),
        // 80 MHz centred off the control channel's span.
        (
            "bad chandef",
            request(&[peer(5180, Some((WIDTH_80, 5250)), &body, false)]),
            EINVAL,
        ),
        // 320 MHz is not in iwl_mvm_pmsr_capa.bandwidths.
        (
            "320 MHz",
            request(&[peer(5975, Some((WIDTH_320, 6105)), &body, false)]),
            EINVAL,
        ),
        // DMG is not an advertised preamble.
        (
            "DMG preamble",
            request(&[peer(2437, None, &ftm(Some(PREAMBLE_DMG), &[]), false)]),
            EINVAL,
        ),
        // Non-EDCA ranging needs the HE preamble.
        (
            "NTB without HE",
            request(&[peer(
                2437,
                None,
                &ftm(Some(PREAMBLE_VHT), &[(FTM_REQ_NON_TRIGGER_BASED, &[])]),
                false,
            )]),
            EINVAL,
        ),
        // LMR feedback is not EDCA.
        (
            "EDCA LMR feedback",
            request(&[peer(
                2437,
                None,
                &ftm(Some(PREAMBLE_VHT), &[(FTM_REQ_LMR_FEEDBACK, &[])]),
                false,
            )]),
            EINVAL,
        ),
        // No responder-role capability.
        (
            "RSTA",
            request(&[peer(
                2437,
                None,
                &ftm(Some(PREAMBLE_HE), &[(FTM_REQ_RSTA, &[])]),
                false,
            )]),
            EOPNOTSUPP,
        ),
    ];
    for (_name, pmsr, errno) in refused.iter() {
        if run(pmsr, &[]) != Err(*errno) {
            return TestResult::Fail("refusal errno");
        }
    }
    let six: Vec<Vec<u8>> = (0..6).map(|_| peer(2437, None, &body, false)).collect();
    if run(&request(&six), &[]) != Err(EINVAL) {
        return TestResult::Fail("more peers than max_peers");
    }
    if run(&request(&[peer(2437, None, &body, false)]), &[(6, &addr)]) != Err(EINVAL) {
        return TestResult::Fail("MAC without MAC_MASK");
    }
    if run(
        &request(&[peer(2437, None, &body, false)]),
        &[(ATTR_TIMEOUT, &0u32.to_ne_bytes())],
    ) != Err(EINVAL)
    {
        return TestResult::Fail("zero timeout");
    }
    // A PD request type needs capa->ftm.type.pd_support.
    let mut pd = peer(2437, None, &body, false);
    push_attr(&mut pd, PEER_ATTR_REQ_TYPE, &REQ_TYPE_PD.to_ne_bytes());
    if run(&request(&[pd]), &[]) != Err(EINVAL) {
        return TestResult::Fail("PD request type");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/pmsr", smoke_nl80211_pmsr_start_parse_contract);

const PREAMBLE_LEGACY_FOR_TEST: u32 = crate::pmsr::PREAMBLE_LEGACY;

fn find<'a>(attrs: &[(u16, &'a [u8])], kind: u16) -> Option<&'a [u8]> {
    attrs.iter().find(|(k, _)| *k == kind).map(|(_, v)| *v)
}

fn smoke_nl80211_pmsr_capability_and_result_layout() -> TestResult {
    // nl80211_send_pmsr_capa.
    let capa = capability_attrs(&mvm_capa());
    let Ok(outer) = attributes(&capa) else {
        return TestResult::Fail("capability nest");
    };
    if find(&outer, PMSR_ATTR_MAX_PEERS) != Some(&5u32.to_ne_bytes()[..])
        || find(&outer, PMSR_ATTR_REPORT_AP_TSF) != Some(&[][..])
        || find(&outer, PMSR_ATTR_RANDOMIZE_MAC_ADDR) != Some(&[][..])
    {
        return TestResult::Fail("PMSR capability header");
    }
    let Some(types) = find(&outer, PMSR_ATTR_TYPE_CAPA).and_then(|raw| attributes(raw).ok()) else {
        return TestResult::Fail("TYPE_CAPA nest");
    };
    let Some(ftm) = find(&types, TYPE_FTM).and_then(|raw| attributes(raw).ok()) else {
        return TestResult::Fail("FTM capability nest");
    };
    if find(&ftm, CAPA_PREAMBLES) != Some(&0b10111u32.to_ne_bytes()[..])
        || find(&ftm, CAPA_BANDWIDTHS) != Some(&0b101111u32.to_ne_bytes()[..])
        || find(&ftm, CAPA_MAX_BURSTS_EXPONENT).is_some()
        || find(&ftm, CAPA_MAX_FTMS_PER_BURST).is_some()
        || find(&ftm, CAPA_TRIGGER_BASED).is_none()
        || find(&ftm, CAPA_MAX_RX_STS) != Some(&0u32.to_ne_bytes()[..])
    {
        return TestResult::Fail("FTM capability attributes");
    }
    // nl80211_pmsr_send_result of a success with LCI and an AP TSF.
    let result = PmsrResult {
        addr: PEER,
        status: STATUS_SUCCESS,
        host_time: 77,
        ap_tsf: Some(0x1234),
        final_: true,
        ftm: FtmResult {
            burst_index: 2,
            rssi_avg: Some(-50),
            rssi_spread: Some(3),
            rtt_avg: Some(6666),
            rtt_variance: Some(9),
            rtt_spread: Some(10),
            lci: alloc::vec![1, 2, 3],
            ..FtmResult::default()
        },
    };
    let encoded = result_attrs(&result);
    let walk = || -> Option<Vec<(u16, &[u8])>> {
        let outer = attributes(&encoded).ok()?;
        let peers = attributes(find(&outer, PMSR_ATTR_PEERS)?).ok()?;
        let peer = attributes(find(&peers, 1)?).ok()?;
        if find(&peer, PEER_ATTR_ADDR)? != PEER {
            return None;
        }
        let resp = attributes(find(&peer, PEER_ATTR_RESP)?).ok()?;
        if find(&resp, RESP_ATTR_STATUS)? != STATUS_SUCCESS.to_ne_bytes()
            || find(&resp, RESP_ATTR_HOST_TIME)? != 77u64.to_ne_bytes()
            || find(&resp, RESP_ATTR_AP_TSF)? != 0x1234u64.to_ne_bytes()
            || !find(&resp, RESP_ATTR_FINAL)?.is_empty()
        {
            return None;
        }
        let data = attributes(find(&resp, RESP_ATTR_DATA)?).ok()?;
        attributes(find(&data, TYPE_FTM)?).ok()
    };
    let Some(ftm) = walk() else {
        return TestResult::Fail("result nest structure");
    };
    if find(&ftm, FTM_RESP_BURST_INDEX) != Some(&2u32.to_ne_bytes()[..])
        || find(&ftm, FTM_RESP_RSSI_AVG) != Some(&(-50i32).to_ne_bytes()[..])
        || find(&ftm, FTM_RESP_RTT_AVG) != Some(&6666u64.to_ne_bytes()[..])
        || find(&ftm, FTM_RESP_LCI) != Some(&[1, 2, 3][..])
        || find(&ftm, FTM_RESP_CIVICLOC).is_some()
        || find(&ftm, FTM_RESP_DIST_AVG).is_some()
        || find(&ftm, FTM_RESP_NUM_BURSTS_EXP) != Some(&[0][..])
        || find(&ftm, FTM_RESP_FAIL_REASON).is_some()
    {
        return TestResult::Fail("FTM result attributes");
    }
    // A failure carries only the reason (and a busy peer's retry time).
    let mut busy = PmsrResult::failed(PEER, 0, 1);
    busy.ftm.failure_reason = crate::pmsr::FAILURE_PEER_BUSY;
    busy.ftm.busy_retry_time = 4;
    let encoded = ftm_result_attrs(&busy);
    let Ok(ftm) = attributes(&encoded) else {
        return TestResult::Fail("failure nest");
    };
    if ftm.len() != 2
        || find(&ftm, FTM_RESP_FAIL_REASON) != Some(&6u32.to_ne_bytes()[..])
        || find(&ftm, FTM_RESP_BUSY_RETRY_TIME) != Some(&4u32.to_ne_bytes()[..])
    {
        return TestResult::Fail("failure attributes");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/pmsr",
    smoke_nl80211_pmsr_capability_and_result_layout
);

fn smoke_nl80211_pmsr_release_aborts_only_its_socket() -> TestResult {
    const NAME: &str = "wlan-pmsr-release";
    insert_for_test(NAME, 7, 0x51, 100);
    insert_for_test(NAME, 7, 0x52, 200);
    insert_for_test(NAME, 8, 0x53, 100);
    // cfg80211_release_pmsr: the released socket's request in its
    // namespace goes; the other socket's and namespace's stay.
    release(7, 100);
    let mut left = outstanding(NAME);
    left.sort();
    if left != alloc::vec![(0x52, 200), (0x53, 100)] {
        return TestResult::Fail("release aborted the wrong requests");
    }
    // cfg80211_pmsr_complete frees; a later report is ignored.
    complete(NAME, 0x52);
    report(NAME, 0x52, &PmsrResult::failed(PEER, 0, 0));
    if outstanding(NAME) != alloc::vec![(0x53, 100)] {
        return TestResult::Fail("complete did not free the request");
    }
    // cfg80211_pmsr_wdev_down aborts the rest.
    wdev_down(NAME);
    if !outstanding(NAME).is_empty() {
        return TestResult::Fail("wdev down left requests");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/pmsr",
    smoke_nl80211_pmsr_release_aborts_only_its_socket
);
