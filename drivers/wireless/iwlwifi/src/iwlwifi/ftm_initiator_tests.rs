// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_wireless::pmsr::{Chandef, FtmRequest};

const OWN: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
const BSSID: [u8; 6] = [0x02, 0, 0, 0, 0, 1];
const OTHER: [u8; 6] = [0x02, 0, 0, 0, 0, 2];

fn word(body: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(body[at..at + 4].try_into().unwrap())
}
fn half(body: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(body[at..at + 2].try_into().unwrap())
}

fn firmware(version: Option<u8>, response: Option<u8>) -> Firmware {
    Firmware {
        calibrated: true,
        new_range_req: true,
        rtt_accuracy: true,
        request_version: version,
        response_version: response,
    }
}

/// The associated BSS on 5180 VHT80 (centre 5210, control lowest) and an
/// unassociated 2437 legacy peer asking for LCI and civic location.
fn request() -> Request {
    let vht = Peer {
        addr: BSSID,
        chandef: Chandef {
            center_freq: 5180,
            width: pmsr::WIDTH_80,
            center_freq1: 5210,
            center_freq2: 0,
        },
        report_ap_tsf: true,
        ftm: FtmRequest {
            preamble: pmsr::PREAMBLE_VHT,
            asap: true,
            burst_period: 2,
            num_bursts_exp: 1,
            ftms_per_burst: 8,
            ftmr_retries: 3,
            burst_duration: 15,
            ..FtmRequest::default()
        },
    };
    let legacy = Peer {
        addr: OTHER,
        chandef: Chandef {
            center_freq: 2437,
            width: pmsr::WIDTH_20_NOHT,
            center_freq1: 2437,
            center_freq2: 0,
        },
        report_ap_tsf: false,
        ftm: FtmRequest {
            preamble: pmsr::PREAMBLE_LEGACY,
            request_lci: true,
            request_civicloc: true,
            ftmr_retries: 3,
            burst_duration: 15,
            ..FtmRequest::default()
        },
    };
    Request {
        cookie: 0x1_0042,
        timeout_ms: 0,
        mac_addr: OWN,
        mac_addr_mask: [0xff; 6],
        peers: alloc::vec![vht, legacy],
    }
}

const ASSOC: Association = Association {
    bssid: BSSID,
    mac_id: 0,
    ap_sta_id: 0,
    mfp: true,
};

fn smoke_iwl_ftm_range_request_layouts() -> TestResult {
    let request = request();
    // (version, command length, entry length) per iwl_tof_range_req_cmd_vN.
    for (version, length, entry) in [
        (Some(7), 156usize, 24usize),
        (Some(8), 456, 84),
        (Some(10), 512, 96),
        (Some(11), 572, 108),
        (Some(12), 592, 112),
        (Some(13), 612, 116),
        (Some(15), 592, 112),
    ] {
        let Ok(cmd) = range_request(&firmware(version, Some(9)), &request, Some(&ASSOC)) else {
            return TestResult::Fail("supported version refused");
        };
        if cmd.len() != length {
            return TestResult::Fail("command length");
        }
        // iwl_mvm_ftm_cmd_common.
        if word(&cmd, 0) != (1 << 7 | 1 << 20)
            || cmd[4] != 0x42
            || cmd[5] != 2
            || cmd[6..12] != BSSID
            || cmd[12..18] != [0; 6]
            || cmd[18..24] != OWN
            || word(&cmd, 24) != 0xfffff
            || word(&cmd, 28) != 0
        {
            return TestResult::Fail("range request header");
        }
        let header = length - 5 * entry;
        let first = &cmd[header..header + entry];
        let second = &cmd[header + entry..header + 2 * entry];
        // Flags: ASAP | DYN_ACK, then LCI | CIVIC | DYN_ACK.
        if word(first, 0) != (1 << 1 | 1 << 4) || word(second, 0) != (1 << 2 | 1 << 3 | 1 << 4) {
            return TestResult::Fail("initiator AP flags");
        }
        let v14 = version == Some(15);
        let at = if v14 { 5 } else { 4 };
        // Channel 36, VHT80 (format 2 | BW 2 << 4, or TOF_BW_80), control
        // 30 MHz below the centre: ctrl position 1.
        let vht_bw = if version == Some(7) { 3 } else { 0x22 };
        if first[at] != 36 || first[at + 1] != vht_bw || first[at + 2] != 1 {
            return TestResult::Fail("VHT80 target chandef");
        }
        if second[at] != 6 || second[at + 1] != 0 || second[at + 2] != 0 {
            return TestResult::Fail("legacy target chandef");
        }
        if first[8..14] != BSSID || first[16] != 8 || first[17] != 1 || half(first, 14) != 2 {
            return TestResult::Fail("target burst parameters");
        }
        if !v14 && first[7] != 3 {
            return TestResult::Fail("ftmr_max_retries");
        }
        if matches!(version, Some(7 | 8)) {
            continue;
        }
        // iwl_mvm_ftm_set_sta: the BSS is the AP station; the other peer
        // gets IWL_INVALID_STA. Beacon interval 100 TU.
        if first[18] != 0 || second[18] != 0xff || half(first, 94) != 100 {
            return TestResult::Fail("station and beacon interval");
        }
        if v14 {
            // band PHY_BAND_5 / _24, NDP params, no NTB min time.
            if first[4] != 0 || second[4] != 1 || first[108] != 207 || first[109] != 207 {
                return TestResult::Fail("v14 band / NDP params");
            }
        } else if matches!(version, Some(12 | 13)) {
            if first[108] != 15 || first[109] != 15 || first[110] != 3 || first[111] != 3 {
                return TestResult::Fail("v12 NDP params");
            }
            if version == Some(13) && (first[113] != 0 || second[113] != 1) {
                return TestResult::Fail("v13 band");
            }
        }
    }
    // Unassociated: broadcast BSSID, no TSF MAC, no station.
    let Ok(cmd) = range_request(&firmware(Some(13), Some(9)), &request, None) else {
        return TestResult::Fail("unassociated request");
    };
    if cmd[6..12] != [0xff; 6] || word(&cmd, 28) != 0xff || cmd[32 + 18] != 0xff {
        return TestResult::Fail("unassociated header");
    }
    // 160 MHz needs TOF_RANGE_REQ_CMD >= 13; TOF_BW has no 160 in v7.
    let mut wide = request.clone();
    wide.peers[0].chandef = Chandef {
        center_freq: 5180,
        width: pmsr::WIDTH_160,
        center_freq1: 5250,
        center_freq2: 0,
    };
    if range_request(&firmware(Some(12), Some(9)), &wide, None) != Err(EINVAL)
        || range_request(&firmware(Some(7), Some(9)), &wide, None) != Err(EINVAL)
    {
        return TestResult::Fail("160 MHz before v13");
    }
    let Ok(cmd) = range_request(&firmware(Some(14), Some(9)), &wide, None) else {
        return TestResult::Fail("160 MHz on v14");
    };
    // HE | 160 << 4; control lowest of eight: (70 - 10) / 20 = 3.
    if cmd[32 + 6] != 0x33 || cmd[32 + 7] != 3 {
        return TestResult::Fail("160 MHz format / ctrl position");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/ftm",
    smoke_iwl_ftm_range_request_layouts
);

fn smoke_iwl_ftm_firmware_gating() -> TestResult {
    if firmware(Some(13), Some(9)).capabilities().is_none() {
        return TestResult::Fail("calibrated API89 firmware not advertised");
    }
    let capa = firmware(None, None).capabilities();
    if capa.map(|c| (c.max_peers, c.ftm.bandwidths, c.ftm.preambles))
        != Some((5, 0b101111, 0b10111))
    {
        return TestResult::Fail("iwl_mvm_pmsr_capa");
    }
    let uncalibrated = Firmware {
        calibrated: false,
        ..firmware(Some(13), Some(9))
    };
    let old_api = Firmware {
        new_range_req: false,
        ..firmware(Some(13), Some(9))
    };
    if uncalibrated.capabilities().is_some()
        || old_api.capabilities().is_some()
        || firmware(Some(16), Some(9)).capabilities().is_some()
        || firmware(Some(6), Some(9)).capabilities().is_some()
        || firmware(Some(13), Some(10)).capabilities().is_some()
    {
        return TestResult::Fail("unsupported firmware advertised");
    }
    // iwl_mvm_ftm_get_range_resp_ver.
    let no_accuracy = Firmware {
        rtt_accuracy: false,
        ..firmware(Some(13), None)
    };
    if firmware(Some(13), Some(8)).response() != Some(8)
        || firmware(Some(13), Some(5)).response() != Some(7)
        || no_accuracy.response() != Some(6)
    {
        return TestResult::Fail("range response version");
    }
    if command_status(&[0; 4]) != Ok(())
        || command_status(&[1, 0, 0, 0]) != Err(EBUSY)
        || command_status(&[2, 0, 0, 0]) != Err(EIO)
        || command_status(&[]) != Err(EIO)
    {
        return TestResult::Fail("command status");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/ftm",
    smoke_iwl_ftm_firmware_gating
);

fn packet(cmd: u8, payload: Vec<u8>) -> Packet {
    Packet {
        header: super::super::rx::RxPacketHeader {
            len_n_flags: (payload.len() + 4) as u32,
            cmd,
            group_id: LOCATION_GROUP,
            sequence: 0,
        },
        payload,
        receive_epoch: None,
        receive_queue: 0,
    }
}

/// TOF_RANGE_RESPONSE_NOTIF with `entry`-byte AP entries.
fn response(entry: usize, last: bool, aps: &[([u8; 6], u8, i32, i8)]) -> Vec<u8> {
    let mut out = alloc::vec![0u8; 4 + 5 * entry];
    out[0] = 0x42;
    out[1] = aps.len() as u8;
    out[2] = last as u8;
    for (index, (addr, status, rtt, rssi)) in aps.iter().enumerate() {
        let ap = &mut out[4 + index * entry..4 + (index + 1) * entry];
        ap[..6].copy_from_slice(addr);
        ap[6] = *status;
        ap[8..12].copy_from_slice(&rtt.to_le_bytes());
        ap[12..16].copy_from_slice(&5u32.to_le_bytes());
        ap[20] = *rssi as u8;
        ap[21] = 2;
        ap[22] = last as u8;
        ap[23] = 9; // refusal period
        ap[24..28].copy_from_slice(&1_000u32.to_le_bytes()); // GP2 µs
        ap[28..32].copy_from_slice(&0x7777u32.to_le_bytes());
    }
    out
}

fn smoke_iwl_ftm_range_response_reports() -> TestResult {
    let initiator = Initiator::new();
    let fw = firmware(Some(13), Some(9));
    initiator.begin(&request());
    if !initiator.busy() {
        return TestResult::Fail("request not active");
    }
    // TOF_LC_NOTIF: an FTM action frame from OTHER with LCI and civic
    // Measurement Report elements.
    let mut frame = alloc::vec![0u8; 44];
    frame[16..22].copy_from_slice(&OTHER);
    frame.extend_from_slice(&[39, 5, 1, 0, 8, 0xaa, 0xbb]);
    frame.extend_from_slice(&[39, 4, 2, 0, 11, 0xcc]);
    if !initiator.receive(&packet(0xfc, frame), &fw, None) {
        return TestResult::Fail("LC notification not consumed");
    }
    // A wrong-size notification (v7 layout for a v9 firmware) is dropped.
    let clock = Some((3_000, 10_000_000));
    initiator.receive(
        &packet(0xff, response(60, true, &[(BSSID, 0, 100, -40)])),
        &fw,
        clock,
    );
    if !initiator.take_events().is_empty() || !initiator.busy() {
        return TestResult::Fail("mis-sized response accepted");
    }
    // A first, non-final batch: success for the BSS, busy for OTHER.
    initiator.receive(
        &packet(
            0xff,
            response(72, false, &[(BSSID, 0, -100, -40), (OTHER, 3, 0, -70)]),
        ),
        &fw,
        clock,
    );
    let events = initiator.take_events();
    let [Event::Result(cookie, ok), Event::Result(_, busy)] = &events[..] else {
        return TestResult::Fail("first batch events");
    };
    if *cookie != 0x1_0042
        || ok.status != STATUS_SUCCESS
        || ok.ftm.rtt_avg != Some(-100)
        || ok.ftm.rssi_avg != Some(-40)
        || ok.ftm.rtt_variance != Some(5)
        || ok.ftm.burst_index != 0
        || ok.ap_tsf != Some(0x7777)
        || ok.final_
        // 3000 - 1000 µs before the 10 ms sample.
        || ok.host_time != 8_000_000
        || !ok.ftm.lci.is_empty()
    {
        return TestResult::Fail("success result");
    }
    if busy.status != STATUS_FAILURE
        || busy.ftm.failure_reason != FAILURE_PEER_BUSY
        || busy.ftm.busy_retry_time != 9
        || busy.ftm.lci != [1, 0, 8, 0xaa, 0xbb]
        || busy.ftm.civicloc != [2, 0, 11, 0xcc]
    {
        return TestResult::Fail("busy result / location");
    }
    // A foreign request id is ignored; the last report completes.
    let mut foreign = response(72, true, &[(BSSID, 5, 0, 0)]);
    foreign[0] = 0x43;
    initiator.receive(&packet(0xff, foreign), &fw, clock);
    initiator.receive(
        &packet(0xff, response(72, true, &[(BSSID, 5, 0, 0)])),
        &fw,
        clock,
    );
    let events = initiator.take_events();
    let [Event::Result(_, timeout), Event::Complete(0x1_0042)] = &events[..] else {
        return TestResult::Fail("final batch events");
    };
    if timeout.status != STATUS_TIMEOUT || timeout.ftm.burst_index != 1 || !timeout.final_ {
        return TestResult::Fail("timeout result");
    }
    if initiator.busy() {
        return TestResult::Fail("completed request still active");
    }
    // iwl_mvm_ftm_restart: a failed final result per peer, then complete.
    initiator.begin(&request());
    initiator.restart();
    let events = initiator.take_events();
    if events.len() != 3
        || !matches!(&events[2], Event::Complete(0x1_0042))
        || !matches!(&events[0], Event::Result(_, r) if r.status == STATUS_FAILURE && r.final_)
    {
        return TestResult::Fail("restart reports");
    }
    // iwl_mvm_ftm_abort: only the active cookie, no completion.
    initiator.begin(&request());
    if initiator.abort(7).is_some() || initiator.abort(0x1_0042) != Some([0x42, 0, 0, 0]) {
        return TestResult::Fail("abort command");
    }
    if initiator.busy() || !initiator.take_events().is_empty() {
        return TestResult::Fail("abort left state");
    }
    // Notifications of other groups stay with their consumers.
    let mut other = packet(0xff, Vec::new());
    other.header.group_id = 5;
    if initiator.receive(&other, &fw, None) {
        return TestResult::Fail("foreign group consumed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/ftm",
    smoke_iwl_ftm_range_response_reports
);

fn smoke_iwl_ftm_host_time_wraps() -> TestResult {
    // GP2 wrapped between the timestamp and the sample.
    if host_time(u32::MAX - 9, (10, 1_000_000)) != 1_000_000 - 20_000 {
        return TestResult::Fail("GP2 wrap");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/iwlwifi/ftm",
    smoke_iwl_ftm_host_time_wraps
);
