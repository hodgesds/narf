// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `WIFI` v2 extension records: each encoder's output decodes back to the
//! same value, and the decoders refuse every malformed variant.
use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

fn rate(he: bool) -> RateInfo {
    RateInfo {
        bitrate_100kbps: 2402,
        ht_mcs: (!he).then_some(7),
        vht_mcs: None,
        he_mcs: he.then_some((11, 2, 1)),
        he_dcm: he,
        he_ru_alloc: he.then_some(3),
        width_mhz: 80,
        short_gi: !he,
    }
}

fn station() -> StationRecord {
    let mut chain_signal_dbm = [None; 8];
    chain_signal_dbm[0] = Some(-41);
    chain_signal_dbm[1] = Some(-44);
    StationRecord {
        bssid: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        info: StationInfo {
            signal_dbm: Some(-42),
            signal_avg_dbm: Some(-43),
            chain_signal_dbm,
            ack_signal_dbm: None,
            tx_bitrate: Some(rate(true)),
            rx_bitrate: Some(rate(false)),
            rx_packets: Some(1000),
            tx_packets: Some(900),
            tx_retries: Some(12),
            tx_failed: Some(1),
            tx_duration_us: Some(77),
            rx_duration_us: None,
            rx_bytes: Some(1_500_000),
            tx_bytes: Some(1_200_000),
            connected_time_s: Some(12),
            inactive_time_ms: Some(30),
            beacon_loss_count: Some(0),
            expected_throughput_kbps: Some(480_000),
            beacon_rx: Some(120),
            beacon_signal_avg_dbm: Some(-45),
        },
        connected_ms: Some(12_345),
    }
}

/// The station record round-trips; `at` advances the connected and
/// inactive times by the time since the report (`sta_set_sinfo`).
fn smoke_module_wire_station_record_round_trip() -> TestResult {
    let record = station();
    let wire = encode_station_record(&record);
    if wire.len() != STATION_RECORD_LEN {
        return TestResult::Fail("station record has the wrong length");
    }
    let Ok(back) = decode_station_record(&wire) else {
        return TestResult::Fail("valid station record refused");
    };
    if back != record {
        return TestResult::Fail("station record did not round-trip");
    }
    let later = back.at(1_700);
    if later.connected_time_s != Some(14) || later.inactive_time_ms != Some(1_730) {
        return TestResult::Fail("station record times not advanced");
    }
    let empty = StationRecord {
        bssid: record.bssid,
        ..StationRecord::default()
    };
    if decode_station_record(&encode_station_record(&empty)) != Ok(empty) {
        return TestResult::Fail("empty station record did not round-trip");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-wire",
    smoke_module_wire_station_record_round_trip
);

fn smoke_module_wire_station_record_rejects_malformed() -> TestResult {
    let wire = encode_station_record(&station());
    let mut short = wire.clone();
    short.pop();
    let mut reserved = wire.clone();
    reserved[6] = 1;
    let mut unknown = wire.clone();
    unknown[11] = 0x80;
    let mut stale = encode_station_record(&StationRecord::default());
    stale[28] = 1; // rx_packets bytes without its bit
    let mut chain = encode_station_record(&StationRecord::default());
    chain[23] = 0xd0; // chain 3 value without its bit
    let mut dcm = wire.clone();
    dcm[100 + 4] = 0x08; // HE DCM without HE
    for (bytes, what) in [
        (&short, "short record"),
        (&reserved, "reserved bytes"),
        (&unknown, "unknown present bit"),
        (&stale, "absent field with a value"),
        (&chain, "absent chain with a value"),
        (&dcm, "DCM without HE"),
    ] {
        if decode_station_record(bytes).is_ok() {
            return TestResult::Fail(what);
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-wire",
    smoke_module_wire_station_record_rejects_malformed
);

fn smoke_module_wire_survey_round_trip() -> TestResult {
    let survey = [
        SurveyInfo {
            frequency_mhz: 5180,
            noise_dbm: Some(-95),
            in_use: true,
            time_ms: Some(1000),
            time_busy_ms: Some(400),
            time_rx_ms: None,
            time_tx_ms: Some(20),
            time_scan_ms: None,
        },
        SurveyInfo {
            frequency_mhz: 2412,
            ..SurveyInfo::default()
        },
    ];
    let wire = encode_survey(&survey);
    if wire.len() != 4 + 2 * 48 || decode_survey(&wire).as_deref() != Ok(&survey[..]) {
        return TestResult::Fail("survey did not round-trip");
    }
    let mut busy = wire.clone();
    busy[4 + 48 + 16] = 1; // the second entry's busy time without its bit
    let mut count = wire.clone();
    count[0] = 3;
    let mut freq = encode_survey(&[SurveyInfo::default()]);
    freq[0] = 1;
    if decode_survey(&busy).is_ok() || decode_survey(&count).is_ok() || decode_survey(&freq).is_ok()
    {
        return TestResult::Fail("malformed survey accepted");
    }
    if decode_survey(&encode_survey(&[])) != Ok(Vec::new()) {
        return TestResult::Fail("empty survey refused");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/module-wire", smoke_module_wire_survey_round_trip);

/// CQM, channel-switch, MIC-failure, CQM-config and TX-power records.
fn smoke_module_wire_event_records() -> TestResult {
    for cqm in [
        Cqm::Rssi {
            high: true,
            level_dbm: -61,
        },
        Cqm::Rssi {
            high: false,
            level_dbm: -80,
        },
        Cqm::BeaconLoss,
    ] {
        if decode_cqm(&encode_cqm(cqm)) != Ok(cqm) {
            return TestResult::Fail("CQM record did not round-trip");
        }
    }
    if decode_cqm(&[CQM_BEACON_LOSS, 1, 0, 0, 0, 0, 0, 0]).is_ok()
        || decode_cqm(&[2, 0, 0, 0, 0, 0, 0, 0]).is_ok()
    {
        return TestResult::Fail("malformed CQM record accepted");
    }
    let switch = ChannelSwitch {
        frequency_mhz: 5500,
        width: 3,
        center1_mhz: 5530,
        center2_mhz: 0,
        count: 5,
        block_tx: true,
        started: true,
    };
    let wire = encode_channel_switch(&switch);
    if decode_channel_switch(&wire) != Ok(switch) {
        return TestResult::Fail("channel switch did not round-trip");
    }
    let mut width = wire;
    width[4] = 14;
    if decode_channel_switch(&width).is_ok() {
        return TestResult::Fail("unknown nl80211 width accepted");
    }
    let failure = MichaelFailure {
        source: [2, 0, 0, 0, 0, 1],
        group: true,
        key_idx: Some(1),
    };
    if decode_michael_failure(&encode_michael_failure(&failure)) != Ok(failure)
        || decode_michael_failure(&[2, 0, 0, 0, 0, 1, 0, 0xff])
            .map(|f| f.key_idx)
            .ok()
            != Some(None)
        || decode_michael_failure(&[2, 0, 0, 0, 0, 1, 0, 4]).is_ok()
    {
        return TestResult::Fail("MIC failure record wrong");
    }
    if decode_set_cqm_rssi(&encode_set_cqm_rssi(Some((-70, 4)))) != Ok(Some((-70, 4)))
        || decode_set_cqm_rssi(&encode_set_cqm_rssi(None)) != Ok(None)
    {
        return TestResult::Fail("CQM config did not round-trip");
    }
    let mut disabled = encode_set_cqm_rssi(Some((-70, 4)));
    disabled[0] = 0;
    if decode_set_cqm_rssi(&disabled).is_ok() {
        return TestResult::Fail("disabled CQM config with a threshold accepted");
    }
    if decode_power(&encode_power(Some(10)), true) != Ok(Some(10))
        || decode_power(&encode_power(None), true) != Ok(None)
        || decode_power(&encode_power(Some(-3)), true).is_ok()
        || decode_power(&encode_power(Some(-3)), false) != Ok(Some(-3))
        || decode_power(&encode_power(Some(200)), false).is_ok()
    {
        return TestResult::Fail("TX power record wrong");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/module-wire", smoke_module_wire_event_records);

/// WoWLAN support, configuration, rekey material and rekey report records.
fn smoke_module_wire_wowlan_records() -> TestResult {
    let capability = WowlanCapability {
        support: WowlanSupport {
            disconnect: true,
            magic_packet: true,
            gtk_rekey: true,
            gtk_rekey_failure: true,
            max_patterns: 20,
            min_pattern_len: 16,
            max_pattern_len: 128,
            max_packet_offset: 0,
            net_detect_max_match_sets: 0,
            net_detect_random_mac: false,
        },
        ext_kek_kck: true,
    };
    if decode_wowlan_support(&encode_wowlan_support(&capability)) != Ok(capability) {
        return TestResult::Fail("WoWLAN support did not round-trip");
    }
    let mut bad = encode_wowlan_support(&capability);
    bad[2] = 200; // min above max
    let mut ext = encode_wowlan_support(&WowlanCapability::default());
    ext[0] = 0x10; // extended KEK/KCK without rekey
    if decode_wowlan_support(&bad).is_ok() || decode_wowlan_support(&ext).is_ok() {
        return TestResult::Fail("invalid WoWLAN support accepted");
    }
    let config = WowlanConfig {
        disconnect: true,
        magic_packet: false,
        gtk_rekey_failure: true,
        patterns: alloc::vec![WowlanPattern {
            mask: alloc::vec![0xff, 0x01],
            pattern: (0u8..9).collect(),
            offset: 14,
        }],
        net_detect: None,
    };
    let Some(wire) = encode_set_wowlan(Some(&config)) else {
        return TestResult::Fail("WoWLAN configuration not encoded");
    };
    if wire.len() != 4 + 8 + 2 + 9 || decode_set_wowlan(&wire) != Ok(Some(config.clone())) {
        return TestResult::Fail("WoWLAN configuration did not round-trip");
    }
    if encode_set_wowlan(None).as_deref() != Some(&[0u8; 4][..])
        || decode_set_wowlan(&[0; 4]) != Ok(None)
    {
        return TestResult::Fail("cleared WoWLAN configuration wrong");
    }
    let mut short_mask = config.clone();
    short_mask.patterns[0].mask.pop();
    let mut truncated = wire.clone();
    truncated.pop();
    if encode_set_wowlan(Some(&short_mask)).is_some()
        || decode_set_wowlan(&truncated).is_ok()
        || decode_set_wowlan(&[0, 1, 0, 0]).is_ok()
    {
        return TestResult::Fail("malformed WoWLAN configuration accepted");
    }
    let Some(material) = GtkRekeyMaterial::new(
        &[1; 32],
        &[2; 24],
        [0, 0, 0, 0, 0, 0, 0, 7],
        Some(0x000f_ac12),
    ) else {
        return TestResult::Fail("rekey material refused");
    };
    let wire = encode_rekey_data(&material);
    if wire.len() != 16 + 32 + 24 || decode_rekey_data(&wire).as_ref() != Ok(&material) {
        return TestResult::Fail("rekey material did not round-trip");
    }
    let mut odd = wire.clone();
    odd[0] = 20;
    if decode_rekey_data(&odd).is_ok() {
        return TestResult::Fail("odd KEK length accepted");
    }
    let rekey = encode_gtk_rekey([2, 0, 0, 0, 0, 1], [0, 0, 0, 0, 0, 0, 0, 9]);
    if decode_gtk_rekey(&rekey) != Ok(([2, 0, 0, 0, 0, 1], [0, 0, 0, 0, 0, 0, 0, 9])) {
        return TestResult::Fail("GTK rekey report did not round-trip");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/module-wire", smoke_module_wire_wowlan_records);

/// WoWLAN net-detect: the match sets and random-address flag of
/// `WOWLAN_SUPPORT`, and `SET_WOWLAN`'s trailing `nd_config` record.
fn smoke_module_wire_wowlan_net_detect_records() -> TestResult {
    let capability = WowlanCapability {
        support: WowlanSupport {
            disconnect: true,
            magic_packet: true,
            net_detect_max_match_sets: 11,
            net_detect_random_mac: true,
            ..WowlanSupport::default()
        },
        ext_kek_kck: false,
    };
    let record = encode_wowlan_support(&capability);
    if record[3] != 11 || record[0] & 0x20 == 0 || decode_wowlan_support(&record) != Ok(capability)
    {
        return TestResult::Fail("net-detect WoWLAN support did not round-trip");
    }
    // A module without net-detect: the old record, zero match sets.
    let plain = encode_wowlan_support(&WowlanCapability {
        support: WowlanSupport {
            magic_packet: true,
            ..WowlanSupport::default()
        },
        ext_kek_kck: false,
    });
    if plain[3] != 0
        || decode_wowlan_support(&plain).map(|c| c.support.net_detect_max_match_sets) != Ok(0)
    {
        return TestResult::Fail("plain WoWLAN support carries net-detect");
    }
    let mut random_only = plain;
    random_only[0] |= 0x20;
    let mut unknown = plain;
    unknown[0] |= 0x40;
    if decode_wowlan_support(&random_only).is_ok() || decode_wowlan_support(&unknown).is_ok() {
        return TestResult::Fail("malformed net-detect support accepted");
    }
    let request = sched_request();
    let config = WowlanConfig {
        disconnect: false,
        magic_packet: true,
        gtk_rekey_failure: false,
        patterns: alloc::vec![WowlanPattern {
            mask: alloc::vec![0xff],
            pattern: (0u8..8).collect(),
            offset: 0,
        }],
        net_detect: Some(request.clone()),
    };
    let (Some(wire), Some(nd)) = (
        encode_set_wowlan(Some(&config)),
        encode_sched_scan_request(&request),
    ) else {
        return TestResult::Fail("net-detect configuration not encoded");
    };
    if wire[1] != 0x0a
        || wire.len() != 4 + 8 + 1 + 8 + nd.len()
        || wire[4 + 8 + 1 + 8..] != nd[..]
        || decode_set_wowlan(&wire) != Ok(Some(config.clone()))
    {
        return TestResult::Fail("net-detect configuration did not round-trip");
    }
    let mut no_record = wire.clone();
    no_record.truncate(4 + 8 + 1 + 8);
    let mut no_trigger = wire.clone();
    no_trigger[1] &= !0x08;
    let mut long = wire.clone();
    long.push(0);
    if decode_set_wowlan(&no_record).is_ok()
        || decode_set_wowlan(&no_trigger).is_ok()
        || decode_set_wowlan(&long).is_ok()
    {
        return TestResult::Fail("malformed net-detect configuration accepted");
    }
    let mut zero = config;
    if let Some(nd) = zero.net_detect.as_mut() {
        nd.plans[0].iterations = Some(0);
    }
    if encode_set_wowlan(Some(&zero)).is_some() {
        return TestResult::Fail("unencodable net-detect request encoded");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-wire",
    smoke_module_wire_wowlan_net_detect_records
);

fn smoke_module_wire_rfkill_record() -> TestResult {
    if decode_rfkill(&encode_rfkill(true)) != Ok(true)
        || decode_rfkill(&encode_rfkill(false)) != Ok(false)
        || decode_rfkill(&[2, 0, 0, 0]).is_ok()
        || decode_rfkill(&[1, 0, 0]).is_ok()
        || decode_rfkill(&[1, 0, 1, 0]).is_ok()
    {
        return TestResult::Fail("RFKILL record wrong");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/module-wire", smoke_module_wire_rfkill_record);

/// `OP_WOWLAN_WAKEUP`: the NULL report, a pattern wake with its packet
/// and a net-detect match round-trip; malformed records are refused.
fn smoke_module_wire_wowlan_wakeup_record() -> TestResult {
    if encode_wowlan_wakeup(None).as_deref() != Some(&[0u8; 4][..])
        || decode_wowlan_wakeup(&[0, 0, 0, 0]) != Ok(None)
    {
        return TestResult::Fail("NULL WoWLAN wakeup record wrong");
    }
    let wakeup = crate::WowlanWakeup {
        disconnect: true,
        rfkill_release: true,
        pattern_idx: Some(2),
        packet: alloc::vec![0xc0, 0, 1],
        packet_80211: true,
        net_detect: Some(alloc::vec![crate::WowlanNetDetectMatch {
            ssid: b"home".to_vec(),
            frequencies_mhz: alloc::vec![2412],
        }]),
        ..Default::default()
    };
    let Some(record) = encode_wowlan_wakeup(Some(&wakeup)) else {
        return TestResult::Fail("WoWLAN wakeup not encoded");
    };
    if decode_wowlan_wakeup(&record) != Ok(Some(wakeup)) {
        return TestResult::Fail("WoWLAN wakeup did not round-trip");
    }
    let mut bad = record.clone();
    bad[1] |= 0x40;
    if decode_wowlan_wakeup(&bad).is_ok()
        || decode_wowlan_wakeup(&record[..record.len() - 1]).is_ok()
        || decode_wowlan_wakeup(&[1, 0, 0, 0]).is_ok()
    {
        return TestResult::Fail("malformed WoWLAN wakeup accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-wire",
    smoke_module_wire_wowlan_wakeup_record
);

fn sched_request() -> crate::SchedScanRequest {
    crate::NetDetectConfig {
        probe_ssids: alloc::vec![b"narf".to_vec(), Vec::new()],
        frequencies_mhz: alloc::vec![2412, 5180],
        probe_ies: alloc::vec![0xdd, 2, 0x50, 0x6f],
        matches: alloc::vec![
            crate::NetDetectMatch {
                ssid: b"narf".to_vec(),
                rssi_threshold_dbm: Some(-70),
            },
            crate::NetDetectMatch {
                ssid: Vec::new(),
                rssi_threshold_dbm: None,
            },
        ],
        plans: alloc::vec![
            crate::NetDetectScanPlan {
                interval_secs: 10,
                iterations: Some(3),
            },
            crate::NetDetectScanPlan {
                interval_secs: 60,
                iterations: None,
            },
        ],
        delay_secs: 2,
        random_mac: Some(crate::scan::ScanRandomMac {
            addr: [2, 0, 0, 0, 0, 0],
            mask: [0xff, 0xff, 0xff, 0, 0, 0],
        }),
    }
}

/// `SCHED_SCAN_SUPPORT` and the scheduled request (`SCHED_SCAN_START`)
/// round-trip; truncated, extended or inconsistent records are refused.
fn smoke_module_wire_sched_scan_records() -> TestResult {
    let support = crate::SchedScanSupport {
        max_match_sets: 8,
        max_ssids: 20,
        max_ie_len: 256,
        max_scan_plans: 2,
        max_plan_interval_secs: 65535,
        max_plan_iterations: 254,
        max_frequencies: 60,
        random_mac: true,
    };
    let record = encode_sched_scan_support(&support, true);
    if decode_sched_scan_support(&record) != Ok((support, true)) {
        return TestResult::Fail("SCHED_SCAN_SUPPORT did not round-trip");
    }
    let mut bad = record;
    bad[18] = 4;
    let mut no_sets = record;
    no_sets[0] = 0;
    if decode_sched_scan_support(&bad).is_ok()
        || decode_sched_scan_support(&no_sets).is_ok()
        || decode_sched_scan_support(&record[..19]).is_ok()
    {
        return TestResult::Fail("malformed SCHED_SCAN_SUPPORT accepted");
    }
    let request = sched_request();
    let Some(bytes) = encode_sched_scan_request(&request) else {
        return TestResult::Fail("scheduled request not encodable");
    };
    if decode_sched_scan_request(&bytes) != Ok(request.clone()) {
        return TestResult::Fail("scheduled request did not round-trip");
    }
    let mut long = bytes.clone();
    long.push(0);
    if decode_sched_scan_request(&long).is_ok()
        || decode_sched_scan_request(&bytes[..bytes.len() - 1]).is_ok()
    {
        return TestResult::Fail("scheduled request length not exact");
    }
    let mut zero = request.clone();
    zero.plans[0].iterations = Some(0);
    let mut ssid = request;
    ssid.probe_ssids.push(alloc::vec![0x41; 33]);
    if encode_sched_scan_request(&zero).is_some() || encode_sched_scan_request(&ssid).is_some() {
        return TestResult::Fail("an uncarriable request encoded");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/module-wire", smoke_module_wire_sched_scan_records);

fn ap_config() -> crate::ApConfig {
    crate::ApConfig {
        ssid: b"narf-ap".to_vec(),
        beacon_head: alloc::vec![0x80, 0x00, 0x00, 0x00],
        beacon_tail: alloc::vec![0x01, 0x08, 0x82, 0x84, 0x8b, 0x96],
        probe_resp: Some(alloc::vec![0x50, 0x00, 0x00, 0x00]),
        beacon_interval: 100,
        dtim_period: 2,
        frequency_mhz: 2437,
        channel_width: 0,
        center_freq1_mhz: None,
        center_freq2_mhz: None,
        hidden_ssid: 0,
        privacy: true,
        mbssid: None,
        mbssid_elems: alloc::vec![],
        ema_rnr_elems: alloc::vec![],
        fils_discovery: None,
        unsol_bcast_probe_resp: None,
        ftm_responder: None,
        twt_responder: false,
        he_obss_pd: None,
        he_bss_color: None,
    }
}

fn ap_settings() -> crate::ApStartSettings {
    crate::ApStartSettings {
        auth_type: Some(0),
        wpa_versions: Some(2),
        pairwise_ciphers: Some(alloc::vec![0x000f_ac04]),
        group_cipher: Some(0x000f_ac04),
        akms: Some(alloc::vec![0x000f_ac02]),
        control_port: crate::ControlPort {
            enabled: true,
            ethertype: 0x888e,
            no_encrypt: false,
            over_nl80211: true,
            no_preauth: false,
        },
        p2p_go: None,
    }
}

/// `EVENT_AP_START` round-trips, including the multi-frame case with every
/// optional sub-configuration present; oversize and malformed records are
/// refused.
fn smoke_module_wire_ap_start_round_trip() -> TestResult {
    let config = ap_config();
    let settings = ap_settings();
    let Some(bytes) = encode_ap_start(7, &config, &settings) else {
        return TestResult::Fail("AP START not encodable");
    };
    if decode_ap_start(&bytes) != Some((7, config.clone(), settings.clone())) {
        return TestResult::Fail("AP START did not round-trip");
    }
    // Multi-frame case: every optional sub-configuration present.
    let mut full = config.clone();
    full.mbssid = Some(crate::MbssidConfig {
        index: 1,
        tx_ifindex: Some(3),
        ema: true,
    });
    full.mbssid_elems = alloc::vec![alloc::vec![0x01, 0x02]];
    full.ema_rnr_elems = alloc::vec![alloc::vec![0x03]];
    full.fils_discovery = Some(crate::FilsDiscoveryConfig {
        min_interval_tu: 20,
        max_interval_tu: 40,
        template: alloc::vec![0x04, 0x05],
    });
    full.unsol_bcast_probe_resp = Some(crate::UnsolBcastProbeRespConfig {
        interval_tu: 10,
        template: alloc::vec![0x06],
    });
    full.ftm_responder = Some(crate::FtmResponderConfig {
        lci: alloc::vec![0x07],
        civicloc: alloc::vec![0x08, 0x09],
    });
    full.twt_responder = true;
    full.he_obss_pd = Some(crate::HeObssPdConfig {
        min_offset: 1,
        max_offset: 2,
        non_srg_max_offset: 3,
        sr_ctrl: 4,
        bss_color_bitmap: [5, 6],
        partial_bssid_bitmap: [7, 8],
    });
    full.he_bss_color = Some(crate::HeBssColorConfig {
        color: 9,
        disabled: false,
        partial: true,
    });
    let mut full_settings = settings.clone();
    full_settings.p2p_go = Some(crate::P2pGoPowerSave {
        ctwindow_tu: Some(10),
        opportunistic: Some(true),
    });
    let Some(full_bytes) = encode_ap_start(8, &full, &full_settings) else {
        return TestResult::Fail("full AP START not encodable");
    };
    if decode_ap_start(&full_bytes) != Some((8, full, full_settings)) {
        return TestResult::Fail("full AP START did not round-trip");
    }
    let mut long_ssid = config.clone();
    long_ssid.ssid = alloc::vec![0x41; 33];
    let mut long_head = config.clone();
    long_head.beacon_head = alloc::vec![0x00; 481];
    let mut long_probe = config.clone();
    long_probe.probe_resp = Some(alloc::vec![0x00; 4033]);
    let mut truncated = bytes.clone();
    truncated.truncate(bytes.len() - 1);
    let mut extended = bytes.clone();
    extended.push(0);
    let mut bad_bool = bytes.clone();
    bad_bool[8] = 2;
    if encode_ap_start(7, &long_ssid, &settings).is_some()
        || encode_ap_start(7, &long_head, &settings).is_some()
        || encode_ap_start(7, &long_probe, &settings).is_some()
        || decode_ap_start(&truncated).is_some()
        || decode_ap_start(&extended).is_some()
        || decode_ap_start(&bad_bool).is_some()
    {
        return TestResult::Fail("malformed AP START accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-wire",
    smoke_module_wire_ap_start_round_trip
);

fn station_config() -> crate::StationConfig {
    crate::StationConfig {
        mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        aid: 1,
        listen_interval: 10,
        supported_rates: alloc::vec![0x82, 0x84, 0x8b, 0x96],
        wme: Some(true),
        uapsd_queues: None,
        uapsd_max_sp: None,
        mfp: Some(false),
        capability: Some(0x0431),
        ext_capability: None,
        ht_capability: None,
        vht_capability: None,
        he_capability: None,
        he_6ghz_capability: None,
        authorized: Some(true),
        station_tx_power: Some(crate::StationTxPower::Limited(20)),
    }
}

/// `EVENT_AP_SET_BEACON`, `EVENT_AP_ADD_STA` / `EVENT_AP_SET_STA` and
/// `EVENT_AP_ADD_KEY` round-trip; oversize and malformed records refused.
fn smoke_module_wire_ap_beacon_station_key_round_trip() -> TestResult {
    let Some(beacon) = encode_ap_beacon(11, Some(&[0x80, 0x00]), None, Some(&[0x50])) else {
        return TestResult::Fail("AP beacon not encodable");
    };
    if decode_ap_beacon(&beacon)
        != Some((
            11,
            Some(alloc::vec![0x80, 0x00]),
            None,
            Some(alloc::vec![0x50]),
        ))
    {
        return TestResult::Fail("AP beacon did not round-trip");
    }
    let mut long_head = beacon.clone();
    long_head.push(0);
    if encode_ap_beacon(11, Some(&[0x00; 481]), None, None).is_some()
        || encode_ap_beacon(11, None, None, Some(&[0x00; 4033])).is_some()
        || decode_ap_beacon(&long_head).is_some()
        || decode_ap_beacon(&beacon[..beacon.len() - 1]).is_some()
    {
        return TestResult::Fail("malformed AP beacon accepted");
    }
    let station = station_config();
    let Some(station_bytes) = encode_ap_station(12, &station) else {
        return TestResult::Fail("AP station not encodable");
    };
    if decode_ap_station(&station_bytes) != Some((12, station.clone())) {
        return TestResult::Fail("AP station did not round-trip");
    }
    let mut long_ht = station.clone();
    long_ht.ht_capability = Some(alloc::vec![0x00; 27]);
    if encode_ap_station(12, &long_ht).is_some()
        || decode_ap_station(&station_bytes[..station_bytes.len() - 1]).is_some()
    {
        return TestResult::Fail("malformed AP station accepted");
    }
    let key = crate::KeyParams {
        idx: 0,
        pairwise: true,
        peer: Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]),
        cipher: 0x000f_ac04,
        key: alloc::vec![0x42; 16],
        seq: alloc::vec![0u8; 6],
        default_mgmt: false,
    };
    let Some(key_bytes) = encode_ap_key(13, &key) else {
        return TestResult::Fail("AP key not encodable");
    };
    if decode_ap_key(&key_bytes) != Some((13, key.clone())) {
        return TestResult::Fail("AP key did not round-trip");
    }
    let mut long_key = key.clone();
    long_key.key = alloc::vec![0x00; 33];
    if encode_ap_key(13, &long_key).is_some()
        || decode_ap_key(&key_bytes[..key_bytes.len() - 1]).is_some()
    {
        return TestResult::Fail("malformed AP key accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-wire",
    smoke_module_wire_ap_beacon_station_key_round_trip
);

/// `EVENT_AP_MGMT_TX`, `EVENT_AP_CONTROL_TX`, the small AP records,
/// `OP_AP_RESULT` and `OP_AP_EVENT` round-trip; malformed records refused.
fn smoke_module_wire_ap_tx_and_reports_round_trip() -> TestResult {
    let mgmt = crate::MgmtTxRequest {
        frequency_mhz: 2437,
        frame: alloc::vec![
            0x40, 0x00, 0, 0, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0
        ],
        offchannel_ok: false,
        duration: 0,
        no_cck: false,
    };
    let Some(mgmt_bytes) = encode_ap_mgmt_tx(21, 99, &mgmt) else {
        return TestResult::Fail("AP mgmt TX not encodable");
    };
    let Some((seq, cookie, decoded)) = decode_ap_mgmt_tx(&mgmt_bytes) else {
        return TestResult::Fail("AP mgmt TX did not decode");
    };
    if seq != 21
        || cookie != 99
        || decoded.frequency_mhz != mgmt.frequency_mhz
        || decoded.frame != mgmt.frame
        || decoded.offchannel_ok
        || decoded.duration != 0
        || decoded.no_cck
        || decode_ap_mgmt_tx(&mgmt_bytes[..mgmt_bytes.len() - 1]).is_some()
    {
        return TestResult::Fail("AP mgmt TX did not round-trip");
    }
    let control = crate::ControlPortTxRequest::new(
        [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        0x888e,
        alloc::vec![0x01, 0x02, 0x03],
        false,
        true,
    );
    let Some(control_bytes) = encode_ap_control_tx(22, &control) else {
        return TestResult::Fail("AP control TX not encodable");
    };
    let Some((seq, decoded)) = decode_ap_control_tx(&control_bytes) else {
        return TestResult::Fail("AP control TX did not decode");
    };
    if seq != 22
        || decoded.dest != control.dest
        || decoded.ethertype != control.ethertype
        || decoded.no_encrypt != control.no_encrypt
        || decoded.wait_for_ack != control.wait_for_ack
        || decoded.pdu() != control.pdu()
        || decode_ap_control_tx(&control_bytes[..control_bytes.len() - 1]).is_some()
    {
        return TestResult::Fail("AP control TX did not round-trip");
    }
    let del_sta = encode_ap_del_station(23, Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]), 3);
    if decode_ap_del_station(&del_sta) != Some((23, Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]), 3))
        || decode_ap_del_station(&del_sta[..del_sta.len() - 1]).is_some()
    {
        return TestResult::Fail("AP DEL_STATION did not round-trip");
    }
    let del_key = encode_ap_del_key(24, 1, true, None);
    if decode_ap_del_key(&del_key) != Some((24, 1, true, None))
        || decode_ap_del_key(&del_key[..del_key.len() - 1]).is_some()
    {
        return TestResult::Fail("AP DEL_KEY did not round-trip");
    }
    let default_key = encode_ap_default_key(25, 0, false, true, false, false);
    if decode_ap_default_key(&default_key) != Some((25, 0, false, true, false, false))
        || decode_ap_default_key(&default_key[..default_key.len() - 1]).is_some()
    {
        return TestResult::Fail("AP DEFAULT_KEY did not round-trip");
    }
    let Some(register) = encode_ap_register_frame(26, 0x00d0, &[0xaa, 0x00]) else {
        return TestResult::Fail("AP REGISTER_FRAME not encodable");
    };
    if decode_ap_register_frame(&register) != Some((26, 0x00d0, alloc::vec![0xaa, 0x00]))
        || encode_ap_register_frame(26, 0x00d0, &[0x00; 257]).is_some()
        || decode_ap_register_frame(&register[..register.len() - 1]).is_some()
    {
        return TestResult::Fail("AP REGISTER_FRAME did not round-trip");
    }
    let Some(result) = encode_ap_result(27, EVENT_AP_MGMT_TX, 0, true) else {
        return TestResult::Fail("AP RESULT not encodable");
    };
    if decode_ap_result(&result) != Some((27, EVENT_AP_MGMT_TX, 0, true))
        || encode_ap_result(27, 0x12, 0, false).is_some()
        || decode_ap_result(&result[..result.len() - 1]).is_some()
    {
        return TestResult::Fail("AP RESULT did not round-trip");
    }
    let mgmt_event = ApEvent::Management {
        frequency_mhz: 2437,
        signal_dbm: Some(-50),
        frame: alloc::vec![
            0x40, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
        ],
    };
    let Some(mgmt_event_bytes) = encode_ap_event(&mgmt_event) else {
        return TestResult::Fail("AP mgmt event not encodable");
    };
    if decode_ap_event(&mgmt_event_bytes) != Some(mgmt_event) {
        return TestResult::Fail("AP mgmt event did not round-trip");
    }
    let control_event = ApEvent::Control {
        peer: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        ethertype: 0x888e,
        unencrypted: false,
        pdu: alloc::vec![0x01, 0x02],
    };
    let Some(control_event_bytes) = encode_ap_event(&control_event) else {
        return TestResult::Fail("AP control event not encodable");
    };
    if decode_ap_event(&control_event_bytes) != Some(control_event) {
        return TestResult::Fail("AP control event did not round-trip");
    }
    let loss_event = ApEvent::PacketLoss {
        peer: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        packets: 50,
    };
    let Some(loss_event_bytes) = encode_ap_event(&loss_event) else {
        return TestResult::Fail("AP packet-loss event not encodable");
    };
    if decode_ap_event(&loss_event_bytes) != Some(loss_event)
        || decode_ap_event(&loss_event_bytes[..loss_event_bytes.len() - 1]).is_some()
    {
        return TestResult::Fail("AP packet-loss event did not round-trip");
    }
    let mut bad_kind = mgmt_event_bytes.clone();
    bad_kind[0] = 3;
    if decode_ap_event(&bad_kind).is_some()
        || decode_ap_event(&mgmt_event_bytes[..mgmt_event_bytes.len() - 1]).is_some()
    {
        return TestResult::Fail("malformed AP event accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "wireless/module-wire",
    smoke_module_wire_ap_tx_and_reports_round_trip
);
