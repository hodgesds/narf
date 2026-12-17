// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/mediatek/mt76/. See LICENSES.md.

//! Native production MLME/EDCA/QoS tests. Literal wire cases are independent
//! of the encoder; the reactive AP adapter appends actual received WMM IEs.
use super::*;
use crate::mt7921::association::{wmm::Parameters, JoinPlan, Security};
use narf_wifi_fixtures::{FakeAp, NetworkPlan};

const OWN: [u8; 6] = [2, 0x11, 0x22, 0x33, 0x44, 0x55];
const AP: [u8; 6] = [2, 1, 2, 3, 4, 5];
pub(super) const NETWORK: NetworkPlan = NetworkPlan {
    station: OWN,
    bssid: AP,
    server_ip: [10, 78, 0, 1],
    lease_ip: [10, 78, 0, 42],
    netmask: [255, 255, 255, 0],
    lease_seconds: 3600,
};

// WMM v1 Parameter IE: U-APSD advertised by AP but never requested by STA;
// rows deliberately arrive VO, BE, VI, BK to catch ACI/LMAC permutations.
pub(super) const PARAMETERS: [u8; 26] = [
    221, 24, 0, 0x50, 0xf2, 2, 1, 1, 0x81, 0, 0x62, 0x32, 47, 0, 0x03, 0xa4, 0, 0, 0x42, 0x43, 94,
    0, 0x27, 0xa4, 0, 0,
];

#[inline(never)]
pub(super) fn prepared(wmm: bool, wpa2: bool) -> (NativeSession, ScanBss) {
    prepared_with_chip(wmm, wpa2, 0)
}
pub(super) fn prepared_with_chip(wmm: bool, wpa2: bool, chip_id: u16) -> (NativeSession, ScanBss) {
    prepared_with_phy(wmm, wpa2, chip_id, None)
}
#[inline(never)]
pub(super) fn prepared_with_phy(
    wmm: bool,
    wpa2: bool,
    chip_id: u16,
    phy: Option<[u8; 12]>,
) -> (NativeSession, ScanBss) {
    let mut model = Model::new();
    model.chip_id = chip_id;
    model.phy_capability = phy;
    let ap = if wpa2 {
        FakeAp::wpa2(NETWORK, b"narf", 6, 42, [0x55; 32], [0xaa; 32])
    } else {
        FakeAp::open(NETWORK, b"narf", 6, 42)
    }
    .unwrap();
    let beacon = ap.beacon();
    let mut bss = ScanBss {
        bssid: AP,
        ssid: b"narf".to_vec(),
        channel: 6,
        band: None,
        signal_dbm: Some(-45),
        capability: u16::from_le_bytes([beacon[34], beacon[35]]),
        beacon_interval: 100,
        information_elements: beacon[36..].to_vec(),
    };
    if wmm {
        bss.information_elements.extend_from_slice(&PARAMETERS);
        model.wmm_reply = Some(PARAMETERS.to_vec());
    }
    model.access_point = Some(ap);
    let mut session = alloc::boxed::Box::new(Session::new(model, firmware(32)));
    run(session.run()).unwrap();
    run(session.initialize_radio()).unwrap();
    (session, bss)
}

fn security(wpa2: bool) -> Security {
    if wpa2 {
        Security::Wpa2Psk { psk: [0x55; 32] }
    } else {
        Security::Open
    }
}

fn command(frame: &[u8], id: u8) -> bool {
    frame.len() >= 64 && frame[36] == id && frame[37] == 0xa0
}

fn qos_edca(frame: &[u8]) -> bool {
    command(frame, 0x1d) && frame.get(105) == Some(&1)
}

fn mt76_initial_edca_precedes_authentication_without_opening_data_port() -> TestResult {
    for wmm in [false, true] {
        for wpa2 in [false, true] {
            let (mut session, bss) = prepared(wmm, wpa2);
            session.backend.management_stall_after = Some(0);
            {
                let mut future = alloc::boxed::Box::pin(session.associate_station(
                    &bss,
                    b"narf",
                    security(wpa2),
                    test_permission(),
                    &[],
                ));
                let mut cx = Context::from_waker(Waker::noop());
                if future.as_mut().poll(&mut cx).is_ready() {
                    return TestResult::Fail(
                        "initial EDCA fixture did not suspend at authentication",
                    );
                }
            }
            let frames = &session.backend.frames;
            let edca = frames.iter().position(|(_, frame)| command(frame, 0x1d));
            let auth = frames.iter().position(|(_, frame)| {
                frame.first() == Some(&0xb0) && frame.get(10..16) == Some(OWN.as_slice())
            });
            let Some((edca, auth)) = edca.zip(auth) else {
                return TestResult::Fail("missing initial EDCA or authentication publication");
            };
            let body = &frames[edca].1[64..];
            if body.len() != 44
                || body[..40]
                    .chunks_exact(10)
                    .any(|row| row != [15, 0, 255, 3, 0, 0, 2, 0, 0, 0])
                || body[40..] != [0, 0, 0, 0]
                || !command(&frames[edca + 1].1, 0xc0)
                || edca + 1 >= auth
                || !frames[..edca].iter().any(|(_, frame)| {
                    frame.len() >= 84 && frame[34..36] == [2, 0] && frame[43] == 7
                })
                || session.station.wmm.is_some()
                || session.station.security.is_some()
                || session.backend.receive_open
                || !session.backend.data_qos.is_empty()
                || !matches!(session.state, State::Running(Stage::Authenticate))
            {
                return TestResult::Fail("initial EDCA wire/order or closed host port");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/wmm",
    mt76_initial_edca_precedes_authentication_without_opening_data_port
);

fn mt76_wmm_parameter_validation_and_native_edca_wire_values() -> TestResult {
    let parameters = Parameters::parse(&PARAMETERS).unwrap().unwrap();
    // mt7921_mcu_set_tx's ten-byte EDCA rows in BE/BK/VI/VO ACI order;
    // CW values are (1 << ECW)-1, TXOP remains in units of 32 us. Every AC
    // carries the AP's own parameters (no host clamp, as Linux).
    let expected = [
        15, 0, 255, 3, 0, 0, 3, 0, 0, 0, 15, 0, 255, 3, 0, 0, 7, 0, 0, 0, 7, 0, 15, 0, 94, 0, 2, 0,
        0, 0, 3, 0, 7, 0, 47, 0, 2, 0, 0, 0, 0, 1, 0, 0,
    ];
    if parameters.edca() != expected
        || Parameters::parse(&crate::mt7921::association::wmm::INFORMATION) != Ok(None)
    {
        return TestResult::Fail("WMM AC order/CW conversion/EDCA fields");
    }
    for end in 1..PARAMETERS.len() {
        if Parameters::parse(&PARAMETERS[..end]).is_ok() {
            return TestResult::Fail("truncated WMM Parameter IE admitted");
        }
    }
    for (offset, value) in [
        (7, 2),
        (8, 0x10),
        (9, 1), // version / reserved QoS Info / reserved byte
        (10, 0xe2),
        (10, 0x61), // reserved ACI bit / AIFSN below 2
        (11, 0x30),
        (11, 0x23), // CWmin zero / CWmin > CWmax
        (14, 0x13),
        (22, 0x03), // BE admission control / duplicate BE, missing BK
    ] {
        let mut bad = PARAMETERS;
        bad[offset] = value;
        if Parameters::parse(&bad).is_ok() {
            return TestResult::Fail("invalid/duplicate/admission-controlled WMM accepted");
        }
    }
    let mut duplicate = PARAMETERS.to_vec();
    duplicate.extend_from_slice(&PARAMETERS);
    if Parameters::parse(&duplicate).is_ok() {
        return TestResult::Fail("duplicate AP WMM Parameter element");
    }
    // Extreme legal exponent must not wrap a u16 shift; native CW 32767.
    let mut wide = PARAMETERS;
    wide[11] = 0xff;
    if Parameters::parse(&wide).unwrap().unwrap().edca()[30..34] != [255, 127, 255, 127] {
        return TestResult::Fail("WMM maximum ECW conversion overflow");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/wmm",
    mt76_wmm_parameter_validation_and_native_edca_wire_values
);

/// MT7925 `MCU_UNI_CMD(EDCA_UPDATE)` (`mt7925_mcu_set_tx`): `mt7925_conf_tx`
/// files mac80211's queue under `queue_params[mq_to_aci[queue]]` and
/// `set_tx` sends `e->queue = ac` with `queue_params[ac]`, so firmware
/// queue N is ACI N: queue 0 carries BE, 3 carries VO. CW fields are
/// `fls(cw)` exponents. The CONNAC2 CE row order stays BE/BK/VI/VO.
#[inline(never)]
fn mt76_wmm_mt7925_edca_queue_index_is_the_access_category() -> TestResult {
    let parameters = Parameters::parse(&PARAMETERS).unwrap().unwrap();
    let row = |queue: u8, cw_min: u8, cw_max: u8, txop: u16, aifs: u8| {
        let mut row = [0u8; 12];
        row[2] = 12;
        row[4] = queue;
        row[5] = 0x0f;
        row[6] = cw_min;
        row[7] = cw_max;
        row[8..10].copy_from_slice(&txop.to_le_bytes());
        row[10] = aifs;
        row
    };
    let mut expected = [0u8; 52];
    expected[0] = 3;
    for (index, record) in [
        row(0, 4, 10, 0, 3), // BE: CW 15/1023, AIFSN 3
        row(1, 4, 10, 0, 7), // BK: CW 15/1023, AIFSN 7
        row(2, 3, 4, 94, 2), // VI: CW 7/15, TXOP 94
        row(3, 2, 3, 47, 2), // VO: CW 3/7, TXOP 47
    ]
    .into_iter()
    .enumerate()
    {
        expected[4 + index * 12..16 + index * 12].copy_from_slice(&record);
    }
    if parameters.encode_uni(3) != expected {
        return TestResult::Fail("MT7925 EDCA queue index is not the WMM ACI");
    }
    // The CONNAC2 command keeps its own order (BE row first).
    if parameters.edca()[..10] != [15, 0, 255, 3, 0, 0, 3, 0, 0, 0] {
        return TestResult::Fail("CONNAC2 EDCA row order changed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/wmm",
    mt76_wmm_mt7925_edca_queue_index_is_the_access_category
);

fn mt76_wmm_negotiated_open_and_wpa2_program_edca_before_qos_peer() -> TestResult {
    for wpa2 in [false, true] {
        let (mut session, bss) = prepared(true, wpa2);
        let before = session.backend.frames.len();
        if run(session.associate_station(&bss, b"narf", security(wpa2), test_permission(), &[]))
            != Ok(42)
            || session.station.wmm.is_none()
            || session.station.ht20_rx.is_some()
        {
            return TestResult::Fail("WMM legacy station negotiation/authorization");
        }
        let frames = &session.backend.frames[before..];
        let assoc = frames.iter().position(|(_, frame)| {
            frame.first() == Some(&0) && frame.get(10..16) == Some(OWN.as_slice())
        });
        let edca = frames.iter().position(|(_, frame)| qos_edca(frame));
        let Some((assoc, edca)) = assoc.zip(edca) else {
            return TestResult::Fail("WMM association request/EDCA command missing");
        };
        if assoc >= edca
            || !frames[assoc]
                .1
                .ends_with(&[221, 7, 0, 0x50, 0xf2, 2, 0, 1, 0])
            || frames[edca].1[64..] != Parameters::parse(&PARAMETERS).unwrap().unwrap().edca()
            || !command(&frames[edca + 1].1, 0xc0)
        {
            return TestResult::Fail("WMM negotiation/native EDCA/PSE order");
        }
        let bss_updates: Vec<_> = frames
            .iter()
            .enumerate()
            .filter(|(_, (_, frame))| {
                frame.len() == 92 && frame[34..36] == [2, 0] && frame[43] == 7
            })
            .collect();
        if bss_updates.len() != 2
            || bss_updates[0].0 >= assoc
            || bss_updates[1].0 <= edca + 1
            || bss_updates[0].1 .1[84..] != [15, 0, 8, 0, 0, 0, 0, 0]
            || bss_updates[1].1 .1[84..] != [15, 0, 8, 0, 1, 0, 0, 0]
        {
            return TestResult::Fail("WMM BSS QBSS TLV missing or enabled before EDCA receipt");
        }
        // Unified payload starts at 48. BASIC.qos is +17; nested
        // WTBL_GENERIC.qos is +93. Initial auth WCID must stay non-QoS.
        let peers: Vec<_> = frames
            .iter()
            .filter(|(_, frame)| {
                frame.len() >= 168 && frame[34..36] == [3, 0] && frame[43] == 7 && frame[49] == 1
            })
            .collect();
        if peers.len() < 3
            || peers[0].1[65] != 0
            || peers[0].1[141] != 0
            || peers[1..]
                .iter()
                .any(|(_, frame)| frame[65] != 1 || frame[141] != 1)
        {
            return TestResult::Fail("WMM STA_REC/WTBL QoS or preassociation isolation");
        }
        let mut eth = vec![0xff; 18];
        eth[6..12].copy_from_slice(&OWN);
        eth[12..14].copy_from_slice(&[8, 0]);
        if run(session.send_ethernet(&eth)).is_err()
            || session.backend.data_qos != [true]
            || session.backend.data_protection != [wpa2]
        {
            return TestResult::Fail("authorized BE/TID0 QoS data/security selection");
        }
        if run(session.disassociate_station()).is_err() {
            return TestResult::Fail("bound model deauth/native WMM cleanup did not complete");
        }
        if session.station.wmm.is_some()
            || session.station.permission.is_some()
            || session.station.security.is_some()
            || session.backend.access_point.is_some()
            || !matches!(session.state, State::ScanReady(_))
        {
            return TestResult::Fail("WMM teardown retained QoS/grant");
        }
        let closed_bss = session
            .backend
            .frames
            .iter()
            .rev()
            .find(|(_, frame)| frame.len() == 92 && frame[34..36] == [2, 0] && frame[43] == 7);
        if closed_bss.is_none_or(|(_, frame)| frame[84..] != [15, 0, 8, 0, 0, 0, 0, 0]) {
            return TestResult::Fail("WMM teardown did not retire BSS QBSS QoS");
        }
        let reset = session
            .backend
            .frames
            .iter()
            .rev()
            .find(|(_, frame)| command(frame, 0x1d));
        if reset.is_none_or(|(_, frame)| frame[105] != 0) {
            return TestResult::Fail("WMM teardown did not retire EDCA QoS");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/wmm",
    mt76_wmm_negotiated_open_and_wpa2_program_edca_before_qos_peer
);

fn mt76_wmm_downgrade_malformed_and_unsolicited_responses() -> TestResult {
    for case in 0..5 {
        let (mut session, mut bss) = prepared(true, false);
        match case {
            0 => session.backend.wmm_reply = None,
            1 => session.backend.wmm_reply.as_mut().unwrap()[7] = 2,
            2 => session.backend.wmm_reply.as_mut().unwrap()[22] = 3,
            3 => session.backend.wmm_reply.as_mut().unwrap()[14] |= 0x10,
            _ => bss.information_elements.extend_from_slice(&PARAMETERS),
        }
        let before = session.backend.frames.len();
        if run(session.associate_station(&bss, b"narf", Security::Open, test_permission(), &[]))
            .is_ok()
            || session.station.wmm.is_some()
            || matches!(session.state, State::Associated { .. })
            || session.backend.frames[before..]
                .iter()
                .any(|(_, frame)| qos_edca(frame))
            || case == 4 && session.backend.frames.len() != before
        {
            return TestResult::Fail("invalid/downgraded WMM published QoS or device writes");
        }
    }
    // A non-WMM scan profile never silently upgrades from unsolicited IEs.
    let (mut session, bss) = prepared(false, false);
    session.backend.wmm_reply = Some(PARAMETERS.to_vec());
    if run(session.associate_station(&bss, b"narf", Security::Open, test_permission(), &[]))
        != Ok(42)
        || session.station.wmm.is_some()
        || session
            .backend
            .frames
            .iter()
            .any(|(_, frame)| qos_edca(frame))
    {
        return TestResult::Fail("non-WMM legacy path was upgraded or blocked");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/wmm",
    mt76_wmm_downgrade_malformed_and_unsolicited_responses
);

fn mt76_wmm_edca_cancellation_retains_owner_and_never_opens_port() -> TestResult {
    for fault in 1..=3 {
        let (mut failed, bss) = prepared(true, false);
        failed.backend.edca_progress_fault = fault;
        if run(failed.associate_station(&bss, b"narf", Security::Open, test_permission(), &[]))
            .is_ok()
            || !matches!(failed.state, State::Failed { .. })
            || failed.station.wmm.is_some()
            || !failed.backend.owner.published
            || !failed.backend.management_rates.is_empty()
            || failed.backend.receive_open
            || failed.backend.frames.iter().any(|(_, frame)| {
                frame.len() >= 168
                    && frame[34..36] == [3, 0]
                    && frame[43] == 7
                    && frame[49] == 1
                    && frame[65] == 1
            })
        {
            return TestResult::Fail("malformed EDCA PSE progress published QoS peer or freed DMA");
        }
    }
    let (mut session, bss) = prepared(true, false);
    session.backend.stall_edca = true;
    {
        let mut future =
            pin!(session.associate_station(&bss, b"narf", Security::Open, test_permission(), &[]));
        let mut cx = Context::from_waker(Waker::noop());
        // Normal model replies complete synchronously; EDCA's outstanding
        // DMA is the first self-waking wait. Dropping this borrow retains it.
        if future.as_mut().poll(&mut cx).is_ready() {
            return TestResult::Fail("EDCA fixture did not suspend at device publication");
        }
    }
    if !matches!(session.state, State::Running(Stage::ChannelSwitch))
        || !session.backend.owner.published
        || session.station.wmm.is_some()
        || session.station.security.is_some()
        || !session.backend.data_qos.is_empty()
        || !session.backend.management_rates.is_empty()
        || session.backend.receive_open
        || !session
            .backend
            .frames
            .iter()
            .any(|(_, frame)| command(frame, 0x1d))
        || run(session.associate_station(&bss, b"narf", Security::Open, test_permission(), &[]))
            != Err(Error::Busy)
    {
        return TestResult::Fail("cancelled EDCA reused session or published authorized port");
    }
    let resources = session.backend.resources.clone();
    drop(session);
    if resources.load(Ordering::SeqCst) != 1 {
        return TestResult::Fail("cancelled EDCA released device-owned DMA");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/wmm",
    mt76_wmm_edca_cancellation_retains_owner_and_never_opens_port
);

fn mt76_wmm_current_policy_gates_edca_and_each_data_publication() -> TestResult {
    let (mut baseline, bss) = prepared(true, false);
    let before = baseline.backend.frames.len();
    if run(baseline.associate_station(&bss, b"narf", Security::Open, test_permission(), &[]))
        != Ok(42)
    {
        return TestResult::Fail("policy baseline WMM join");
    }
    let Some(edca) = baseline
        .backend
        .frames
        .iter()
        .position(|(_, frame)| command(frame, 0x1d))
    else {
        return TestResult::Fail("policy baseline EDCA");
    };
    for limit in [before, edca, edca + 2] {
        let (mut session, bss) = prepared(true, false);
        session.backend.deny_tx_after = Some(limit);
        if run(session.associate_station(&bss, b"narf", Security::Open, test_permission(), &[]))
            != Err(Error::Authority)
            || session.station.wmm.is_some()
            || matches!(session.state, State::Associated { .. })
            || limit == before && session.backend.frames.len() != before
            || limit == edca
                && session
                    .backend
                    .frames
                    .iter()
                    .any(|(_, frame)| command(frame, 0x1d))
            || limit == edca + 2 && session.backend.frames.len() != limit
        {
            return TestResult::Fail("changed policy authorized preflight/EDCA/QoS peer");
        }
    }
    let mut eth = vec![0xff; 18];
    eth[6..12].copy_from_slice(&OWN);
    eth[12..14].copy_from_slice(&[8, 0]);
    baseline.backend.deny_tx_after = Some(baseline.backend.frames.len());
    let count = baseline.backend.frames.len();
    if baseline.start_ethernet(&eth) != Err(Error::Authority)
        || baseline.backend.frames.len() != count
        || !baseline.data_pending.is_empty()
    {
        return TestResult::Fail("changed policy published QoS data");
    }
    // Exercise the same ceiling/country/overlap predicate as the native
    // backend without mutating the shared signed regulatory registry.
    use narf_wireless::reg::{RegFlags, RegRule, RegulatoryDomain};
    let mut domain = RegulatoryDomain {
        country_code: *b"US",
        rules: vec![RegRule {
            freq_start_mhz: 2402,
            freq_end_mhz: 2472,
            max_bandwidth_mhz: 20,
            max_power_dbm: 17,
            flags: RegFlags::empty(),
            dfs_cac_ms: 0,
        }],
    };
    let permission = test_permission();
    if !permission.current(&domain) {
        return TestResult::Fail("unchanged station power permission");
    }
    domain.rules[0].max_power_dbm = 16;
    if permission.current(&domain) {
        return TestResult::Fail("reduced power ceiling reused");
    }
    domain.rules[0].max_power_dbm = 18;
    domain.country_code = *b"GB";
    if permission.current(&domain) {
        return TestResult::Fail("changed station country reused");
    }
    domain.country_code = *b"US";
    domain.rules.push(RegRule {
        freq_start_mhz: 2435,
        freq_end_mhz: 2436,
        max_bandwidth_mhz: 20,
        max_power_dbm: 18,
        flags: RegFlags::NO_IR,
        dfs_cac_ms: 0,
    });
    if permission.current(&domain) {
        return TestResult::Fail("restrictive overlapping NO_IR ignored");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/wmm",
    mt76_wmm_current_policy_gates_edca_and_each_data_publication
);

fn mt76_wmm_bound_beacon_change_closes_port_and_preserves_qos_replay() -> TestResult {
    let (mut session, bss) = prepared(true, true);
    if run(session.associate_station(&bss, b"narf", security(true), test_permission(), &[]))
        != Ok(42)
    {
        return TestResult::Fail("WMM replay setup");
    }
    // Equal PN belongs to separate TIDs; replay of either cannot consume or
    // release the other's packet. Existing CCMP RX normalization is retained.
    for tid in [0u8, 3, 0, 3] {
        let mut packet = ccmp_packet(1, 0, false);
        packet[64] = tid;
        session.backend.packets.push_back(packet);
    }
    if session.receive_ethernet().ok().flatten().is_none()
        || session.receive_ethernet().ok().flatten().is_none()
        || session.receive_ethernet() != Ok(None)
    {
        return TestResult::Fail("negotiated WMM per-TID CCMP replay");
    }
    let mut beacon = session.backend.access_point.as_ref().unwrap().beacon();
    beacon.extend_from_slice(&PARAMETERS);
    let changed = beacon.len() - PARAMETERS.len() + 23;
    beacon[changed] = 0xb4; // BK CWmax changes from 1023 to 2047.
    let packet = |frame: &[u8]| {
        let mut packet = vec![0; 24];
        packet[..4].copy_from_slice(&((2u32 << 27) | (24 + frame.len()) as u32).to_le_bytes());
        packet[12..16].copy_from_slice(&(6u32 << 8).to_le_bytes());
        packet.extend_from_slice(frame);
        packet
    };
    let mut foreign = beacon.clone();
    foreign[10] = 4;
    session.backend.packets.push_back(packet(&foreign));
    if session.receive_ethernet() != Ok(None) || session.station.peer_lost {
        return TestResult::Fail("foreign AP changed negotiated EDCA");
    }
    // mac80211 `ieee80211_sta_wmm_params`: rows changed under the same
    // parameter set count are no update; the negotiated EDCA and the link
    // stay, and no new EDCA is programmed.
    let negotiated = session.station.wmm;
    session.backend.packets.push_back(packet(&beacon));
    let count = session.backend.frames.len();
    if session.receive_ethernet() != Ok(None)
        || session.station.peer_lost
        || session.station.wmm != negotiated
        || session.station.wmm_pending.is_some()
        || session.backend.frames.len() != count
        || run(session.disassociate_station()).is_err()
        || session.station.wmm.is_some()
    {
        return TestResult::Fail("an unchanged WMM parameter set count changed the link or EDCA");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/wmm",
    mt76_wmm_bound_beacon_change_closes_port_and_preserves_qos_replay
);

fn mt76_wmm_response_receipt_binds_peer_and_uses_updated_parameters() -> TestResult {
    let (_, bss) = prepared(true, false);
    let mut plan = JoinPlan::prepare(&bss, OWN, b"narf", Security::Open).unwrap();
    let reply = |subtype: u8, body: &[u8]| {
        let mut frame = vec![0; 24];
        frame[0] = subtype;
        frame[4..10].copy_from_slice(&OWN);
        frame[10..16].copy_from_slice(&AP);
        frame[16..22].copy_from_slice(&AP);
        frame.extend_from_slice(body);
        frame
    };
    plan.start_authentication().unwrap();
    let auth = reply(0xb0, &[0, 0, 2, 0, 0, 0]);
    if !plan
        .authentication_response(&auth)
        .unwrap()
        .unwrap()
        .ends_with(&[221, 7, 0, 0x50, 0xf2, 2, 0, 1, 0])
    {
        return TestResult::Fail("driver-owned WMM information IE missing");
    }
    let mut response = reply(0x10, &[1, 0, 0, 0, 42, 0xc0, 1, 3, 0x8c, 0x98, 0xb0]);
    let mut updated = PARAMETERS;
    updated[23] = 0xb4;
    response.extend_from_slice(&updated);
    let mut foreign = response.clone();
    foreign[10] = 4;
    // A foreign reply with deliberately malformed WMM cannot cancel or
    // downgrade the still-pending bound association.
    *foreign.last_mut().unwrap() = 1;
    foreign[response.len() - PARAMETERS.len() + 7] = 2;
    if plan.association_response(&foreign) != Ok(None)
        || plan.association_response(&response) != Ok(Some(42))
        || plan.wmm() != Parameters::parse(&updated).unwrap()
    {
        return TestResult::Fail("WMM response peer binding or updated AP parameters");
    }
    let record = plan.peer_record(42, true).unwrap();
    if record[17] != 1 || record[93] != 1 || record[34] != 3 || record[40..44] != [1, 0, 16, 0] {
        return TestResult::Fail("WMM activated HT/changed legacy peer geometry");
    }
    plan.cancel();
    if plan.wmm().is_some() || plan.peer_record(42, true).is_ok() {
        return TestResult::Fail("cancelled WMM plan retained peer authority");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/wmm",
    mt76_wmm_response_receipt_binds_peer_and_uses_updated_parameters
);

fn current_policy() -> Arc<CurrentPolicy> {
    use narf_wireless::reg::{RegFlags, RegRule, RegulatoryDomain};
    let current = Arc::new(CurrentPolicy {
        database: narf_wireless::reg::db::Database::new(),
        hold_bss_ack: AtomicBool::new(false),
    });
    current.database.install(RegulatoryDomain {
        country_code: *b"US",
        rules: vec![RegRule {
            freq_start_mhz: 2402,
            freq_end_mhz: 2472,
            max_bandwidth_mhz: 20,
            max_power_dbm: 17,
            flags: RegFlags::empty(),
            dfs_cac_ms: 0,
        }],
    });
    current
}

fn mt76_wmm_cleared_live_policy_never_bootstraps_or_revives_old_grant() -> TestResult {
    let current = current_policy();
    // This owned pre-admission snapshot stands in for the still-staged
    // policy. Only the explicit installer below can put it back into the DB.
    let staged = current.database.snapshot().unwrap().as_ref().clone();
    let (mut session, bss) = prepared(true, true);
    session.backend.tx_policy = Some(current.clone());
    if run(session.associate_station(&bss, b"narf", security(true), test_permission(), &[]))
        != Ok(42)
    {
        return TestResult::Fail("live policy clear fixture did not negotiate WMM");
    }
    let before = session.backend.frames.len();
    let mut eth = vec![0xff; 18];
    eth[6..12].copy_from_slice(&OWN);
    eth[12..14].copy_from_slice(&[8, 0]);
    current.database.clear();
    if session.start_ethernet(&eth) != Err(Error::Authority)
        || current.database.snapshot().is_some()
        || !matches!(
            session.state,
            State::Failed {
                error: Error::Authority,
                ..
            }
        )
        || session.station.wmm.is_some()
        || session.station.permission.is_some()
        || session.station.security.is_some()
        || session.backend.frames.len() != before
        || !session.data_pending.is_empty()
        || !session.backend.owner.published
    {
        return TestResult::Fail(
            "cleared live policy was reloaded or preserved station TX authority",
        );
    }
    current.database.install(staged);
    if session.start_ethernet(&eth) != Err(Error::Busy)
        || session.backend.frames.len() != before
        || session.station.wmm.is_some()
        || run(session.associate_station(&bss, b"narf", security(true), test_permission(), &[]))
            != Err(Error::Busy)
    {
        return TestResult::Fail("explicit policy reinstall revived terminal station/WMM grant");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/wmm",
    mt76_wmm_cleared_live_policy_never_bootstraps_or_revives_old_grant
);

fn mt76_wmm_policy_loss_after_every_port_and_key_receipt_stops_next_publication() -> TestResult {
    for wpa2 in [false, true] {
        let (mut baseline, bss) = prepared(true, wpa2);
        if run(baseline.associate_station(&bss, b"narf", security(wpa2), test_permission(), &[]))
            != Ok(42)
        {
            return TestResult::Fail("post-receipt policy baseline");
        }
        let edca = baseline
            .backend
            .frames
            .iter()
            .position(|(_, frame)| qos_edca(frame))
            .unwrap();
        // Covers EDCA/PSE, connected QBSS, unauthorized/secure QoS peer,
        // group peer, M2/M4 and final PTK/GTK receipts. The fixture loses
        // policy as the prior command is published, before its receipt.
        for limit in edca + 2..=baseline.backend.frames.len() {
            let (mut session, bss) = prepared(true, wpa2);
            session.backend.deny_tx_after = Some(limit);
            if run(session.associate_station(&bss, b"narf", security(wpa2), test_permission(), &[]))
                != Err(Error::Authority)
                || session.backend.frames.len() != limit
                || session.station.wmm.is_some()
                || session.station.permission.is_some()
                || session.station.security.is_some()
                || !matches!(session.state, State::Failed { .. })
                || !session.backend.owner.published
            {
                return TestResult::Fail(
                    "post-await policy loss published another port/key command or readiness",
                );
            }
        }
    }
    // Also hold the connected QBSS ACK across actual future polls and
    // clear the isolated DB while waiting. Its receipt cannot authorize
    // publishing the next Open PORT_SECURE/QoS peer.
    let current = current_policy();
    current.hold_bss_ack.store(true, Ordering::SeqCst);
    let (mut session, bss) = prepared(true, false);
    session.backend.tx_policy = Some(current.clone());
    {
        let mut operation =
            pin!(session.associate_station(&bss, b"narf", Security::Open, test_permission(), &[]));
        let mut cx = Context::from_waker(Waker::noop());
        if operation.as_mut().poll(&mut cx).is_ready() {
            return TestResult::Fail("connected QBSS ACK did not suspend fixture");
        }
        current.database.clear();
        current.hold_bss_ack.store(false, Ordering::SeqCst);
        if operation.as_mut().poll(&mut cx) != Poll::Ready(Err(Error::Authority)) {
            return TestResult::Fail("cleared policy after held QBSS ACK was not terminal");
        }
    }
    if session.backend.frames.iter().any(|(_, frame)| {
        frame.len() >= 168
            && frame[34..36] == [3, 0]
            && frame[43] == 7
            && frame[49] == 1
            && frame[65] == 1
    }) || session.station.wmm.is_some()
        || session.station.permission.is_some()
    {
        return TestResult::Fail(
            "held QBSS receipt published an Open QoS secure peer after policy clear",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/wmm",
    mt76_wmm_policy_loss_after_every_port_and_key_receipt_stops_next_publication
);

fn mt76_wmm_rekey_reply_cannot_restore_authority_after_policy_loss() -> TestResult {
    let (mut session, bss) = prepared(true, true);
    if run(session.associate_station(&bss, b"narf", security(true), test_permission(), &[]))
        != Ok(42)
    {
        return TestResult::Fail("WMM rekey policy setup");
    }
    // The shared reactive AP covers the initial RSNA. Feed one peer-bound
    // rekey M1 through native RX, without inventing a rekey-capable AP model.
    session.backend.access_point = None;
    let mut m1 = narf_wireless::eapol::KeyFrame::empty(16);
    m1.key_information = 2 | (1 << 3) | (1 << 7);
    m1.key_length = 16;
    m1.replay_counter = 7;
    m1.key_nonce = [0x56; 32];
    session
        .backend
        .packets
        .push_back(descriptor(&ap_eapol_frame(OWN, AP, &m1.into_eapol())));
    if session.receive_ethernet() != Ok(None) || !session.keys_pending() {
        return TestResult::Fail("WMM native rekey M1 was not retained");
    }
    let before = session.backend.frames.len();
    session.backend.deny_tx_after = Some(before + 1);
    if run(session.service_keys()) != Err(Error::Authority)
        || session.backend.frames.len() != before + 1
        || session.station.security.is_some()
        || session.station.wmm.is_some()
        || session.station.permission.is_some()
        || !matches!(session.state, State::Failed { .. })
        || !session.backend.owner.published
    {
        return TestResult::Fail(
            "rekey M2 receipt restored old station authority after policy loss",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/wmm",
    mt76_wmm_rekey_reply_cannot_restore_authority_after_policy_loss
);

/// mac80211 `ieee80211_tx_h_select_key` takes the PTK for every frame to
/// the AP once it is installed, EAPOL included: the initial 4-way
/// handshake's 2/4 and 4/4 go out in the clear (no PTK yet), a rekey's 2/4
/// with the Protected bit (MT_TXD3_PROTECT_FRAME, hardware CCMP under the
/// old PTK). The TXD of a protected unicast data frame sets PROTECT_FRAME;
/// a group one is refused.
fn mt76_eapol_after_the_ptk_is_installed_is_protected() -> TestResult {
    let (mut session, bss) = prepared(true, true);
    if run(session.associate_station(&bss, b"narf", security(true), test_permission(), &[]))
        != Ok(42)
    {
        return TestResult::Fail("EAPOL protection fixture join");
    }
    if session.backend.eapol_protection.len() < 2
        || session.backend.eapol_protection.iter().any(|&p| p)
    {
        return TestResult::Fail("initial 4-way handshake EAPOL was protected");
    }
    session.backend.access_point = None;
    let mut m1 = narf_wireless::eapol::KeyFrame::empty(16);
    m1.key_information = 2 | (1 << 3) | (1 << 7);
    m1.key_length = 16;
    m1.replay_counter = 7;
    m1.key_nonce = [0x56; 32];
    session
        .backend
        .packets
        .push_back(descriptor(&ap_eapol_frame(OWN, AP, &m1.into_eapol())));
    if session.receive_ethernet() != Ok(None) || !session.keys_pending() {
        return TestResult::Fail("rekey M1 was not retained");
    }
    let sent = session.backend.eapol_protection.len();
    let before = session.backend.frames.len();
    if run(session.service_keys()).is_err()
        || session.backend.eapol_protection.len() != sent + 1
        || session.backend.eapol_protection.last() != Some(&true)
        || !session.backend.frames[before..]
            .iter()
            .any(|(_, frame)| extract_eapol(frame).is_some())
    {
        return TestResult::Fail("rekey 2/4 was not sent under the installed PTK");
    }
    let mut frame = wrap_eapol_frame(OWN, AP, &[2, 3, 0, 0]);
    frame[1] |= 0x40;
    let protected = crate::mt7921::packet_tx::management(
        &frame,
        0x1000,
        1,
        1,
        crate::mt7921::association::LegacyRate::ONE_MBPS,
    );
    frame[4] |= 1;
    if !protected.is_ok_and(|txd| txd[12] & 2 != 0)
        || crate::mt7921::packet_tx::management(
            &frame,
            0x1000,
            1,
            1,
            crate::mt7921::association::LegacyRate::ONE_MBPS,
        )
        .is_ok()
    {
        return TestResult::Fail("protected EAPOL TXD lacks PROTECT_FRAME or group was admitted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/wmm",
    mt76_eapol_after_the_ptk_is_installed_is_protected
);

fn mt76_wmm_teardown_retires_host_grant_before_cancelled_or_uncertain_cleanup() -> TestResult {
    for cancel in [false, true] {
        let (mut session, bss) = prepared(true, true);
        if run(session.associate_station(&bss, b"narf", security(true), test_permission(), &[]))
            != Ok(42)
        {
            return TestResult::Fail("WMM teardown ownership fixture join");
        }
        if cancel {
            session.backend.tx_stall = true;
            {
                let mut operation = pin!(session.disassociate_station());
                if operation
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_ready()
                {
                    return TestResult::Fail("WMM deauth did not hold device-owned completion");
                }
            }
            if !matches!(session.state, State::Running(Stage::StaRecord))
                || run(session.disassociate_station()) != Err(Error::Busy)
            {
                return TestResult::Fail("cancelled WMM teardown reopened/replayed station");
            }
        } else {
            session.backend.rx_stall = true;
            if run(session.disassociate_station()) != Err(Error::Timeout)
                || !matches!(session.state, State::Failed { .. })
            {
                return TestResult::Fail("WMM cleanup without native ACK became ready");
            }
        }
        if session.station.wmm.is_some()
            || session.station.permission.is_some()
            || session.station.security.is_some()
            || session.backend.access_point.is_some()
            || !session.backend.owner.published
            || session.start_ethernet(&[0; 14]) != Err(Error::Busy)
        {
            return TestResult::Fail("incomplete WMM teardown retained host grant or released DMA");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/wmm",
    mt76_wmm_teardown_retires_host_grant_before_cancelled_or_uncertain_cleanup
);

fn ipv4(tos: u8) -> Vec<u8> {
    let mut eth = vec![0; 60];
    eth[..6].copy_from_slice(&AP);
    eth[6..12].copy_from_slice(&OWN);
    eth[12..14].copy_from_slice(&[8, 0]);
    eth[14] = 0x45;
    eth[15] = tos;
    eth
}

fn mt76_wmm_classifies_all_user_priorities_onto_lmac_queues_and_downgrades_acm() -> TestResult {
    use narf_wireless::wmm::{admission_mask, classify8021d, station_tx_priority};
    // cfg80211_classify8021d RFC 8325 table (DSCP -> UP).
    for (dscp, up) in [
        (0, 0),
        (8, 1),
        (10, 0),
        (16, 0),
        (18, 3),
        (24, 4),
        (26, 4),
        (32, 4),
        (34, 4),
        (40, 5),
        (44, 6),
        (46, 6),
        (48, 7),
        (56, 7),
    ] {
        if classify8021d(&ipv4(dscp << 2)) != up {
            return TestResult::Fail("IPv4 DSCP did not follow cfg80211_classify8021d");
        }
    }
    let mut v6 = vec![0; 60];
    v6[12..14].copy_from_slice(&[0x86, 0xdd]);
    v6[14] = 0x6b; // version 6, traffic class high nibble 0xb
    v6[15] = 0x80; // traffic class 0xb8 = EF
    let mut mpls = vec![0; 60];
    mpls[12..14].copy_from_slice(&[0x88, 0x47]);
    mpls[16] = 5 << 1; // TC 5
    let mut x8021 = vec![0; 20];
    x8021[12..14].copy_from_slice(&[0x89, 0x17]);
    if classify8021d(&v6) != 6
        || classify8021d(&mpls) != 5
        || classify8021d(&x8021) != 7
        || classify8021d(&ipv4(0xb8)[..15]) != 0
    {
        return TestResult::Fail("IPv6/MPLS/802.21/truncated classification");
    }
    // wmm_acm bits per ACI and ieee80211_downgrade_queue steps.
    let vo = admission_mask([false, false, false, true]);
    let vi_vo = admission_mask([false, false, true, true]);
    if vo != 0xc0
        || admission_mask([true, true, false, false]) != 0x0f
        || station_tx_priority(&ipv4(46 << 2), vo) != 5
        || station_tx_priority(&ipv4(48 << 2), vi_vo) != 3
        || station_tx_priority(&ipv4(0), 0x0f) != 2
        || station_tx_priority(&ipv4(8 << 2), 0xff) != 1
    {
        return TestResult::Fail("ACM downgrade/ieee802_1d_to_ac mapping");
    }
    // TXD: TID in TXD1[22:20], native WMM queue in TXD0[31:25].
    for (tid, queue) in (0..8u8).zip([1, 0, 0, 1, 2, 2, 3, 3]) {
        let txd =
            crate::mt7921::packet_tx::ethernet_tid(&ipv4(0), 0x1000, 1, 1, false, tid).unwrap();
        let w0 = u32::from_le_bytes(txd[..4].try_into().unwrap());
        let w1 = u32::from_le_bytes(txd[4..8].try_into().unwrap());
        if w0 >> 25 != queue || (w1 >> 20) & 7 != u32::from(tid) {
            return TestResult::Fail("native TXD queue/TID for user priority");
        }
    }
    // Native station: QoS frames reach the backend on their own TIDs; the
    // AP's VO admission control downgrades EF voice to VI (TID 5).
    for vo_acm in [false, true] {
        let (mut session, mut bss) = prepared(true, false);
        if vo_acm {
            let ies = &mut bss.information_elements;
            if let Some(at) = ies.windows(8).position(|w| w == &PARAMETERS[..8]) {
                // First row (VO, ACI 3): set its ACM bit.
                ies[at + 10] |= 0x10;
            }
            // The response parameter set replaces the scan copy.
            if let Some(reply) = session.backend.wmm_reply.as_mut() {
                reply[10] |= 0x10;
            }
        }
        if run(session.associate_station(&bss, b"narf", Security::Open, test_permission(), &[]))
            .is_err()
        {
            return TestResult::Fail("WMM all-AC fixture association");
        }
        for tos in [0xb8, 0x88, 0x20, 0x00] {
            if run(session.send_ethernet(&ipv4(tos))).is_err() {
                return TestResult::Fail("classified QoS data submission");
            }
        }
        let expected: &[u8] = if vo_acm { &[5, 4, 1] } else { &[6, 4, 1] };
        if session.backend.data_tids != expected || session.backend.data_qos.len() != 4 {
            return TestResult::Fail("station did not transmit on classified/downgraded TIDs");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/mt7921/wmm",
    mt76_wmm_classifies_all_user_priorities_onto_lmac_queues_and_downgrades_acm
);
