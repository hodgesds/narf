// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/mediatek/mt76/. See LICENSES.md.

//! Host scheduled scan through the retained native owner (Linux
//! mt7921_start_sched_scan / mt7921_stop_sched_scan and the
//! MCU_EVENT_SCHED_SCAN_DONE cycle report).
use super::*;
use narf_wireless::{NetDetectConfig, NetDetectMatch, NetDetectScanPlan};

fn config(probe: bool) -> NetDetectConfig {
    NetDetectConfig {
        probe_ssids: if probe {
            vec![b"narf".to_vec()]
        } else {
            Vec::new()
        },
        frequencies_mhz: vec![2412, 2437],
        probe_ies: Vec::new(),
        matches: vec![NetDetectMatch {
            ssid: b"narf".to_vec(),
            rssi_threshold_dbm: None,
        }],
        plans: vec![NetDetectScanPlan {
            interval_secs: 30,
            iterations: None,
        }],
        delay_secs: 0,
        random_mac: None,
    }
}

fn policy(power: i8) -> narf_wireless::reg::RegulatoryDomain {
    use narf_wireless::reg::{RegFlags, RegRule, RegulatoryDomain};
    RegulatoryDomain {
        country_code: *b"US",
        rules: vec![RegRule {
            freq_start_mhz: 2402,
            freq_end_mhz: 2472,
            max_bandwidth_mhz: 40,
            max_power_dbm: power,
            flags: RegFlags::empty(),
            dfs_cac_ms: 0,
        }],
    }
}

fn ce(frame: &[u8], id: u8) -> Option<&[u8]> {
    (frame.len() > 64 && frame[43] != 7 && frame[36] == id).then(|| &frame[64..])
}

fn done() -> Vec<u8> {
    runtime_event(0x23, 0, 0, &[0; 4])
}

/// Every channel of a CE 0x0f domain is NO_IR (passive).
fn passive(domain: &[u8]) -> bool {
    domain[12..]
        .chunks_exact(8)
        .all(|entry| u32::from_le_bytes(entry[4..8].try_into().unwrap()) & 2 != 0)
}

fn lifecycle() -> Result<(), &'static str> {
    let mut session = Session::new(Model::new(), firmware(32));
    run(session.run()).map_err(|_| "firmware fixture")?;
    run(session.initialize_radio()).map_err(|_| "radio fixture")?;
    let start = session.backend.frames.len();
    run(session.start_sched_scan(&config(false))).map_err(|_| "passive sched scan start")?;
    let frames = &session.backend.frames[start..];
    let request = frames
        .iter()
        .position(|(_, frame)| ce(frame, 0x62).is_some())
        .ok_or("no NLO request")?;
    let enable = frames
        .iter()
        .position(|(_, frame)| ce(frame, 0x61) == Some(&[0, 0, 0, 0][..]))
        .ok_or("no NLO enable")?;
    let body = ce(&frames[request].1, 0x62).ok_or("NLO body")?;
    if request > enable
        || body[3] != 0
        || body[4] != 1
        || body[368..372] != (-300i32).to_le_bytes()
        || body[372..376] != *b"narf"
        || body[404] != 4
        || body[1008..1016] != [4, 2, 1, 0, 1, 1, 1, 6]
        || body[1140..1142] != [30, 0]
        || frames.iter().any(|(_, frame)| ce(frame, 3).is_some())
        || !matches!(session.state, State::ScanReady(_))
        || !session.sched_scan_running()
    {
        return Err("scheduled scan request fields, order or state");
    }
    if !frames
        .iter()
        .filter_map(|(_, frame)| ce(frame, 0x0f))
        .all(passive)
    {
        return Err("a passive scheduled scan obtained probe permission");
    }
    if run(session.start_sched_scan(&config(false))) != Err(Error::Busy)
        || !matches!(run(session.scan_passive(&[1, 6])), Err(Error::Busy))
    {
        return Err("a second request or a one-shot scan ran beside it");
    }
    if !matches!(session.step_sched_scan(), Ok(None)) {
        return Err("an idle step reported a cycle");
    }
    session.backend.packets.push_back(scan_beacon(6, b"narf"));
    session.backend.packets.push_back(scan_beacon(1, &[]));
    session
        .backend
        .packets
        .push_back(scan_beacon(11, b"elsewhere"));
    if !matches!(session.step_sched_scan(), Ok(None)) {
        return Err("results before the cycle finished");
    }
    session.backend.replies.push_back(done());
    let report = session
        .step_sched_scan()
        .map_err(|_| "cycle step")?
        .ok_or("SCHED_SCAN_DONE did not finish the cycle")?;
    let mut channels: Vec<_> = report.bss.iter().map(|bss| bss.channel).collect();
    channels.sort_unstable();
    if channels != [1, 6]
        || !report
            .bss
            .iter()
            .any(|bss| bss.channel == 6 && bss.ssid == b"narf")
        || !report.beaconed.iter().any(|&(_, channel)| channel == 6)
    {
        return Err("cycle results: request channels, SSIDs and beacons");
    }
    session.backend.replies.push_back(done());
    match session.step_sched_scan() {
        Ok(Some(next)) if next.bss.is_empty() => {}
        _ => return Err("the next cycle inherited the previous one's results"),
    }
    let stop = session.backend.frames.len();
    run(session.stop_sched_scan()).map_err(|_| "sched scan stop")?;
    let frames = &session.backend.frames[stop..];
    let disable = frames
        .iter()
        .position(|(_, frame)| ce(frame, 0x61) == Some(&[1, 0, 0, 0][..]))
        .ok_or("no NLO disable")?;
    let domain = frames
        .iter()
        .position(|(_, frame)| ce(frame, 0x0f).is_some_and(passive))
        .ok_or("idle domain not restored")?;
    if disable > domain
        || session.sched_scan_running()
        || !matches!(session.step_sched_scan(), Err(Error::Cancelled))
        || run(session.stop_sched_scan()) != Err(Error::Cancelled)
    {
        return Err("stop order or retained request");
    }
    run(session.scan_passive(&[1, 6])).map_err(|_| "one-shot scan after stop")?;
    Ok(())
}
fn mt76_sched_scan_programs_nlo_reports_cycles_and_stops() -> TestResult {
    lifecycle().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/scan",
    mt76_sched_scan_programs_nlo_reports_cycles_and_stops
);

/// Directed probes need a regulatory grant on every requested channel; the
/// grant is rechecked each step, and stopping returns the idle VIF to NO_IR.
fn probes() -> Result<(), &'static str> {
    let mut session = Session::new(Model::new(), firmware(32));
    run(session.run()).map_err(|_| "firmware fixture")?;
    run(session.initialize_radio()).map_err(|_| "radio fixture")?;
    let current = Arc::new(CurrentPolicy {
        database: narf_wireless::reg::db::Database::new(),
        hold_bss_ack: AtomicBool::new(false),
    });
    current.database.install(policy(17));
    session.backend.tx_policy = Some(current.clone());
    let mut outside = config(true);
    outside.frequencies_mhz = vec![5180];
    let before = session.backend.frames.len();
    if run(session.start_sched_scan(&outside)).is_ok()
        || session.backend.frames.len() != before
        || session.sched_scan_running()
    {
        return Err("probing outside the regulatory domain was programmed");
    }
    run(session.start_sched_scan(&config(true))).map_err(|_| "active sched scan start")?;
    let body = session
        .backend
        .frames
        .iter()
        .rev()
        .find_map(|(_, frame)| ce(frame, 0x62))
        .ok_or("NLO body")?;
    let domain = session
        .backend
        .frames
        .iter()
        .rev()
        .find_map(|(_, frame)| ce(frame, 0x0f))
        .ok_or("probe domain")?;
    if body[3] != 1
        || body[8..12] != 4u32.to_le_bytes()
        || body[12..16] != *b"narf"
        || passive(domain)
    {
        return Err("directed probe SSID or its channel grant");
    }
    current.database.install(policy(9));
    if session.step_sched_scan().is_ok() {
        return Err("a replaced regulatory grant kept the probing scan");
    }
    run(session.stop_sched_scan()).map_err(|_| "stop after policy change")?;
    let domain = session
        .backend
        .frames
        .iter()
        .rev()
        .find_map(|(_, frame)| ce(frame, 0x0f))
        .ok_or("idle domain")?;
    if !passive(domain) {
        return Err("probe permission outlived the scheduled scan");
    }
    Ok(())
}
fn mt76_sched_scan_probes_only_under_current_regulatory_grant() -> TestResult {
    probes().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/scan",
    mt76_sched_scan_probes_only_under_current_regulatory_grant
);

/// mt7921 `wiphy->max_match_sets` = MT76_CONNAC_MAX_SCAN_MATCH (16): the
/// whole wire array, while WoWLAN net-detect keeps its 10.
fn match_sets() -> Result<(), &'static str> {
    let mut session = Session::new(Model::new(), firmware(32));
    run(session.run()).map_err(|_| "firmware fixture")?;
    run(session.initialize_radio()).map_err(|_| "radio fixture")?;
    let mut full = config(false);
    full.matches = (0..16u8)
        .map(|index| NetDetectMatch {
            ssid: vec![b'a' + index],
            rssi_threshold_dbm: Some(-70),
        })
        .collect();
    let mut over = full.clone();
    over.matches.push(full.matches[0].clone());
    let before = session.backend.frames.len();
    if run(session.start_sched_scan(&over)) != Err(Error::Bounds)
        || session.backend.frames.len() != before
        || crate::mt7921::wowlan_nlo::validate(&full) != Err(Error::Bounds)
    {
        return Err("17 match sets, or 16 for WoWLAN, were accepted");
    }
    run(session.start_sched_scan(&full)).map_err(|_| "16 match sets")?;
    let body = session
        .backend
        .frames
        .iter()
        .rev()
        .find_map(|(_, frame)| ce(frame, 0x62))
        .ok_or("NLO body")?;
    let last = 368 + 40 * 15;
    if body[4] != 16
        || body[last..last + 4] != (-70i32).to_le_bytes()
        || body[last + 4] != b'p'
        || body[last + 36] != 1
    {
        return Err("the sixteenth match record");
    }
    Ok(())
}
fn mt76_sched_scan_takes_sixteen_match_sets() -> TestResult {
    match_sets().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/scan",
    mt76_sched_scan_takes_sixteen_match_sets
);

fn uni(frame: &[u8], id: u16) -> Option<&[u8]> {
    (frame.len() >= 48 && frame[43] == 7 && frame[34..36] == id.to_le_bytes()).then(|| &frame[48..])
}

/// A UNI SCAN_DONE event carrying one TLV `tag` (mt7925_scan_work).
fn uni_scan_done(tag: u8, seq: u8) -> Vec<u8> {
    let mut payload = vec![seq, 0, 0, 0, tag, 0, 12, 0];
    payload.resize(16, 0);
    let mut event = runtime_event(0x0e, 0, 0, &payload);
    event[30] = 4;
    event
}

/// mt7925_start_sched_scan / mt7925_stop_sched_scan: the request is
/// mt7925_mcu_sched_scan_req (UNI SCAN_REQ: SCHED_REQ, SSID,
/// SSID_MATCH_SETS, CHANNEL, then a scan IE TLV per band) and
/// mt7925_mcu_sched_scan_enable, never the CONNAC2 CE 0x62/0x61. Only
/// mt7925_scan_work's UNI_EVENT_SCAN_DONE_NLO TLV reports a cycle.
fn mt7925_lifecycle() -> Result<(), &'static str> {
    let mut session = Session::new(Model::new(), firmware(32));
    run(session.run()).map_err(|_| "firmware fixture")?;
    run(session.initialize_radio()).map_err(|_| "radio fixture")?;
    session.firmware.connac3 = true;
    let mut request = config(false);
    request.probe_ies = vec![127, 1, 4];
    request.random_mac = Some(narf_wireless::ScanRandomMac {
        addr: [2, 0, 0, 0, 0, 0],
        mask: [0xff, 0, 0, 0, 0, 0],
    });
    let start = session.backend.frames.len();
    run(session.start_sched_scan(&request)).map_err(|_| "MT7925 sched scan start")?;
    let frames = &session.backend.frames[start..];
    if frames
        .iter()
        .any(|(_, frame)| ce(frame, 0x62).is_some() || ce(frame, 0x61).is_some())
    {
        return Err("MT7925 sent the CONNAC2 NLO commands");
    }
    let scan: Vec<_> = frames
        .iter()
        .filter_map(|(_, frame)| uni(frame, 0x16))
        .collect();
    let [body, enable] = scan[..] else {
        return Err("MT7925 scheduled scan is one request and one enable");
    };
    let mut expected_enable = [0u8; 12];
    expected_enable[4..8].copy_from_slice(&[4, 0, 8, 0]);
    if *enable != expected_enable[..] {
        return Err("scan_sched_enable: tag 4, active = !enable");
    }
    // __ieee80211_request_sched_scan_start: one scan IE TLV per wiphy
    // sband, each with mac80211's Probe Request elements and the userspace
    // Extended Capabilities spliced in after HT (ieee80211_put_preq_ies_band).
    let mut band_ies = Vec::new();
    let mut rest = body.get(1184..).ok_or("no scan IE TLV")?;
    while let Some(header) = rest.get(..8) {
        let len = usize::from(u16::from_le_bytes([header[2], header[3]]));
        let ies_len = usize::from(u16::from_le_bytes([header[4], header[5]]));
        if header[..2] != [13, 0] || len != 8 + ies_len || len > rest.len() {
            return Err("scan_ie_tlv header");
        }
        band_ies.push((header[6], &rest[8..len]));
        rest = &rest[len..];
    }
    let Some(&(1, two)) = band_ies.first() else {
        return Err("no 2.4 GHz scan IE TLV");
    };
    if !rest.is_empty()
        || two.get(..16) != Some(&[1, 8, 2, 4, 11, 22, 12, 18, 24, 36, 50, 4, 48, 72, 96, 108][..])
        || two.get(16) != Some(&45)
        || !two.ends_with(&[127, 1, 4])
        || band_ies
            .iter()
            .any(|&(band, ies)| band != 1 && ies.get(..2) != Some(&[1, 8][..]))
    {
        return Err("mac80211 per-band Probe Request elements");
    }
    if body[0] & 0x7f == 0
        || body[4..8] != [3, 0, 28, 0]
        || body[8] != 1
        || body[10] != 1
        || body[11] != 1
        || body[12..14] != [30, 0]
        || body[32..36] != [10, 0, 0x70, 1]
        || body[36] != 4
        || body[37] != 0
        || body[400..404] != [15, 0, 0x88, 2]
        || body[404] != 1
        || body[408..412] != (-300i32).to_le_bytes()
        || body[412..416] != *b"narf"
        || body[444] != 4
        || body[1048..1052] != [12, 0, 136, 0]
        || body[1052..1054] != [4, 2]
        || body[1056..1060] != [1, 1, 1, 6]
    {
        return Err("mt7925_mcu_sched_scan_req TLV layout");
    }
    if !matches!(session.state, State::ScanReady(_)) || !session.sched_scan_running() {
        return Err("MT7925 scheduled scan state");
    }
    // Neither the CONNAC2 event nor a foreground BASIC TLV is a cycle.
    session.backend.replies.push_back(done());
    session.backend.replies.push_back(uni_scan_done(0, body[0]));
    if !matches!(session.step_sched_scan(), Ok(None)) {
        return Err("a non-NLO event finished an MT7925 cycle");
    }
    session.backend.replies.push_back(uni_scan_done(3, 0));
    if !matches!(session.step_sched_scan(), Ok(Some(_))) {
        return Err("UNI_EVENT_SCAN_DONE_NLO did not report the cycle");
    }
    let stop = session.backend.frames.len();
    run(session.stop_sched_scan()).map_err(|_| "MT7925 sched scan stop")?;
    let frames = &session.backend.frames[stop..];
    expected_enable[8] = 1;
    let disable = frames
        .iter()
        .position(|(_, frame)| uni(frame, 0x16) == Some(&expected_enable[..]))
        .ok_or("no mt7925_mcu_sched_scan_enable(false)")?;
    let domain = frames
        .iter()
        .position(|(_, frame)| uni(frame, 0x15).is_some_and(|d| passive(&d[4..])))
        .ok_or("idle UNI domain not restored")?;
    if disable > domain
        || frames.iter().any(|(_, frame)| ce(frame, 0x61).is_some())
        || session.sched_scan_running()
    {
        return Err("MT7925 stop order or retained request");
    }
    Ok(())
}
fn mt7925_sched_scan_uses_uni_scan_req_and_nlo_done() -> TestResult {
    mt7925_lifecycle().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7925/scan",
    mt7925_sched_scan_uses_uni_scan_req_and_nlo_done
);
