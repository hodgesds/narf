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
