// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/mediatek/mt76/. See LICENSES.md.

//! Recipient BA over the actual native command/control/data/CCMP owner.
use super::*;
use crate::mt7921::association::Security;
const OWN: [u8; 6] = super::amsdu_rx_tests::OWN;
const AP: [u8; 6] = super::amsdu_rx_tests::AP;

fn wrap(frame: &[u8], channel: u8) -> Vec<u8> {
    let mut packet = descriptor(frame);
    packet[4] = 1;
    packet[12..16].copy_from_slice(&(u32::from(channel) << 8).to_le_bytes());
    packet
}
pub(super) fn request_packet(tid: u8, ssn: u16, window: u16, timeout: u16, channel: u8) -> Vec<u8> {
    wrap(&request_frame(tid, ssn, window, timeout), channel)
}
fn request_frame(tid: u8, ssn: u16, window: u16, timeout: u16) -> Vec<u8> {
    let mut frame = vec![0; 33];
    frame[0] = 0xd0;
    frame[4..10].copy_from_slice(&OWN);
    frame[10..16].copy_from_slice(&AP);
    frame[16..22].copy_from_slice(&AP);
    frame[24..27].copy_from_slice(&[3, 0, 9]);
    frame[27..29].copy_from_slice(&(2 | u16::from(tid) << 2 | window << 6).to_le_bytes());
    frame[29..31].copy_from_slice(&timeout.to_le_bytes());
    frame[31..33].copy_from_slice(&(ssn << 4).to_le_bytes());
    frame
}
fn bar(tid: u8, ssn: u16) -> Vec<u8> {
    let mut frame = vec![0; 20];
    frame[0] = 0x84;
    frame[4..10].copy_from_slice(&OWN);
    frame[10..16].copy_from_slice(&AP);
    frame[16..18].copy_from_slice(&(4 | u16::from(tid) << 12).to_le_bytes());
    frame[18..20].copy_from_slice(&(ssn << 4).to_le_bytes());
    wrap(&frame, 6)
}
fn delba(tid: u8) -> Vec<u8> {
    delba_on(tid, 6)
}
fn delba_on(tid: u8, channel: u8) -> Vec<u8> {
    let mut frame = vec![0; 30];
    frame[0] = 0xd0;
    frame[4..10].copy_from_slice(&OWN);
    frame[10..16].copy_from_slice(&AP);
    frame[16..22].copy_from_slice(&AP);
    frame[24..26].copy_from_slice(&[3, 2]);
    frame[26..28].copy_from_slice(&(0x0800 | u16::from(tid) << 12).to_le_bytes());
    frame[28..30].copy_from_slice(&39u16.to_le_bytes());
    wrap(&frame, channel)
}
/// An ADDBA request with its own dialog token (`request_frame` uses 9).
fn request_dialog(tid: u8, ssn: u16, window: u16, dialog: u8) -> Vec<u8> {
    let mut frame = request_frame(tid, ssn, window, 0);
    frame[26] = dialog;
    wrap(&frame, 6)
}
fn data(tid: u8, sequence: u16, pn: Option<u64>, value: u8) -> Vec<u8> {
    data_on(6, tid, sequence, pn, value)
}
pub(super) fn data_on(channel: u8, tid: u8, sequence: u16, pn: Option<u64>, value: u8) -> Vec<u8> {
    let ethernet = super::amsdu_rx_tests::ethernet(value, 3);
    let mut frame = vec![0; 26];
    frame[..2].copy_from_slice(&[0x88, if pn.is_some() { 0x42 } else { 2 }]);
    frame[4..10].copy_from_slice(&OWN);
    frame[10..16].copy_from_slice(&AP);
    frame[16..22].copy_from_slice(&AP);
    frame[22..24].copy_from_slice(&(sequence << 4).to_le_bytes());
    frame[24] = tid;
    frame.extend_from_slice(&[0xaa, 0xaa, 3, 0, 0, 0]);
    frame.extend_from_slice(&ethernet[12..]);
    let prefix = if pn.is_some() { 40 } else { 24 };
    let mut packet = vec![0; prefix];
    packet[..4].copy_from_slice(&((2u32 << 27) | (prefix + frame.len()) as u32).to_le_bytes());
    let r1: u32 = 1 | if pn.is_some() {
        (4 << 16) | (1 << 11)
    } else {
        0
    };
    packet[4..8].copy_from_slice(&r1.to_le_bytes());
    packet[8..12].copy_from_slice(&(u32::from(tid) << 16).to_le_bytes()); // AMPDU; native TID.
    packet[12..16].copy_from_slice(&(u32::from(channel) << 8).to_le_bytes());
    if let Some(pn) = pn {
        packet[24..30].copy_from_slice(&pn.to_le_bytes()[..6]);
    }
    packet.extend_from_slice(&frame);
    packet
}
#[inline(never)]
fn joined(channel: u8, wide: bool, secured: bool) -> Result<NativeSession, &'static str> {
    let (mut session, bss) = super::ht20_tests::prepared(channel, secured);
    let permission = if wide {
        super::ht40_tests::permission40(channel, channel + 4)
    } else {
        test_permission_for(channel)
    };
    let security = if secured {
        Security::Wpa2Psk { psk: [0x55; 32] }
    } else {
        Security::Open
    };
    run(session.associate_station(&bss, b"narf", security, permission, &[]))
        .map_err(|_| "recipient BA genuine HT station")?;
    Ok(session)
}
fn establish(
    session: &mut Session<Model>,
    tid: u8,
    ssn: u16,
    timeout: u16,
) -> Result<(), &'static str> {
    establish_window(session, tid, ssn, timeout, 32)
}
pub(super) fn establish_window(
    session: &mut Session<Model>,
    tid: u8,
    ssn: u16,
    timeout: u16,
    window: u16,
) -> Result<(), &'static str> {
    let State::Associated { channel, .. } = session.state else {
        return Err("BA needs current association");
    };
    session
        .backend
        .packets
        .push_back(request_packet(tid, ssn, window, timeout, channel));
    if session.receive_ethernet() != Ok(None)
        || !session.keys_pending()
        || session.station.rx_ba.active(tid)
    {
        return Err("ADDBA request published premature RX agreement");
    }
    run(session.service_keys()).map_err(|_| "native BA setup receipts/response")?;
    if !session.station.rx_ba.active(tid) {
        return Err("terminal BA response did not activate recipient");
    }
    Ok(())
}
/// An oversize ADDBA is refused with INVALID_QOS_PARAM (38) and an
/// immediate-policy response, with no WTBL/STA_REC_BA programming.
pub(super) fn decline_oversize(
    session: &mut Session<Model>,
    tid: u8,
    window: u16,
) -> Result<(), &'static str> {
    let State::Associated { channel, .. } = session.state else {
        return Err("oversize ADDBA needs current association");
    };
    session
        .backend
        .packets
        .push_back(request_packet(tid, 10, window, 0, channel));
    consume(session, "declined oversize ADDBA delivered data")?;
    let before = session.backend.frames.len();
    run(session.service_keys()).map_err(|_| "oversize ADDBA decline")?;
    let frames = &session.backend.frames[before..];
    if session.station.rx_ba.active(tid)
        || frames.len() != 1
        || frames[0].1.get(24..29) != Some(&[3, 1, 9, 38, 0][..])
        || frames[0].1[29] != (2 | tid << 2)
    {
        return Err("oversize ADDBA was not refused with INVALID_QOS_PARAM and no programming");
    }
    Ok(())
}
fn expected(value: u8) -> Option<Vec<u8>> {
    Some(super::amsdu_rx_tests::ethernet(value, 3))
}
fn consume(session: &mut Session<Model>, message: &'static str) -> Result<(), &'static str> {
    if session.receive_ethernet() == Ok(None) {
        Ok(())
    } else {
        Err(message)
    }
}

fn wire() -> Result<(), &'static str> {
    for channel in [6, 36] {
        for wide in [false, true] {
            for secured in [false, true] {
                let mut session = joined(channel, wide, secured)?;
                let start = session.backend.frames.len();
                establish(&mut session, 3, 4094, 0)?;
                let frames = &session.backend.frames[start..];
                // Literal native ABI, not an expected value made by the new encoder.
                let wtbl = [
                    0, 1, 1, 0, 1, 0, 0, 0, 13, 0, 40, 0, 1, 2, 1, 0, 0, 0, 0, 0, 8, 0, 28, 0, 3,
                    2, 0, 0, 0, 0, 0, 0, 32, 0, 2, 1, 2, 3, 4, 5, 3, 0, 1, 0, 0, 0, 0, 0,
                ];
                let station = [
                    0, 1, 1, 0, 1, 0, 0, 0, 6, 0, 12, 0, 3, 2, 0, 8, 254, 15, 32, 0,
                ];
                if frames.len() != 3
                    || frames[0].1.get(48..) != Some(wtbl.as_slice())
                    || frames[1].1.get(48..) != Some(station.as_slice())
                    || frames[2].1.get(24..) != Some(&[3, 1, 9, 0, 0, 14, 8, 0, 0][..])
                {
                    return Err("WTBL recipient/reset/window -> STA BA -> no-nested-AMSDU response native wire/order");
                }
            }
        }
    }
    Ok(())
}
fn mt76_rx_ba_native_recipient_receipts_response_and_ht20_ht40_profiles() -> TestResult {
    wire().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/rx_ba",
    mt76_rx_ba_native_recipient_receipts_response_and_ht20_ht40_profiles
);

fn reorder() -> Result<(), &'static str> {
    for secured in [false, true] {
        let mut session = joined(6, false, secured)?;
        establish(&mut session, 3, 4094, 0)?;
        let pn = |n| secured.then_some(n);
        for (seq, counter, value) in [(4095, 11, 11), (0, 12, 12)] {
            session
                .backend
                .packets
                .push_back(data(3, seq, pn(counter), value));
        }
        if session.receive_ethernet() != Ok(None) {
            return Err("out-of-order BA committed/delivered before head");
        }
        session.backend.packets.push_back(data(3, 4094, pn(10), 10));
        for value in [10, 11, 12] {
            if session.receive_ethernet() != Ok(expected(value)) {
                return Err("12-bit wrap reorder or post-reorder PN order failed");
            }
        }
        let mut wrong_wcid = data(3, 1, pn(13), 90);
        wrong_wcid[4] = 2;
        let mut wrong_tid = data(3, 1, pn(13), 91);
        wrong_tid[10] = 4;
        let mut bad_integrity = data(3, 1, pn(13), 92);
        bad_integrity[7] |= 2;
        for packet in [
            data(3, 4095, pn(11), 94),
            data(3, 4093, pn(99), 95),
            wrong_wcid,
            wrong_tid,
            bad_integrity,
        ] {
            session.backend.packets.push_back(packet);
        }
        for marker in [3, 1] {
            let mut nested = super::amsdu_rx_tests::packet(
                &super::amsdu_rx_tests::ethernet(93, 3),
                secured,
                13,
                marker,
                1,
            );
            nested[4] |= 1;
            nested[8..12].copy_from_slice(&(3u32 << 16).to_le_bytes());
            nested[if secured { 64 } else { 48 }] |= 3;
            session.backend.packets.push_back(nested);
        }
        if session.receive_ethernet() != Ok(None) {
            return Err("replay/old SN/native identity/nested aggregate crossed BA owner");
        }
        session.backend.packets.push_back(data(3, 1, pn(13), 13));
        if session.receive_ethernet() != Ok(expected(13)) {
            return Err("rejected BA packet consumed sequence or pairwise PN");
        }
        // A non-A-MPDU A-MSDU on the same TID remains supported, but its
        // single PN must wait behind the earlier MPDU's sequence number.
        for marker in [3, 1] {
            let mut aggregate = super::amsdu_rx_tests::packet(
                &super::amsdu_rx_tests::ethernet(15, 3),
                secured,
                15,
                marker,
                3,
            );
            aggregate[4] |= 1;
            aggregate[8..12].copy_from_slice(&((1u32 << 30) | (3 << 16)).to_le_bytes());
            aggregate[if secured { 64 } else { 48 }] |= 3;
            session.backend.packets.push_back(aggregate);
        }
        consume(
            &mut session,
            "A-MSDU bypassed its BA TID's sequence/PN owner",
        )?;
        session.backend.packets.push_back(data(3, 2, pn(14), 14));
        for value in [14, 15, 15] {
            if session.receive_ethernet() != Ok(expected(value)) {
                return Err("ordered BA plus ordinary A-MSDU changed atomic PN delivery");
            }
        }
    }
    Ok(())
}
fn mt76_rx_ba_wrap_reorder_peer_tid_integrity_and_replay_are_composed() -> TestResult {
    reorder().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/rx_ba",
    mt76_rx_ba_wrap_reorder_peer_tid_integrity_and_replay_are_composed
);

fn bars_and_timeout() -> Result<(), &'static str> {
    let mut session = joined(6, true, true)?;
    establish(&mut session, 5, 100, 0)?;
    for (seq, pn) in [(102, 12), (104, 14)] {
        session
            .backend
            .packets
            .push_back(data(5, seq, Some(pn), pn as u8));
    }
    if session.receive_ethernet() != Ok(None) {
        return Err("BA gap did not hold MPDUs");
    }
    let mut foreign = bar(5, 102);
    foreign[34] ^= 4;
    session.backend.packets.push_back(foreign);
    if session.receive_ethernet() != Ok(None) {
        return Err("foreign BAR released a current peer window");
    }
    session.backend.packets.push_back(bar(5, 102));
    if session.receive_ethernet() != Ok(expected(12)) {
        return Err("compressed BAR did not release in sequence");
    }
    session
        .backend
        .ticks
        .set(session.backend.ticks.get() + 41_000_000);
    if session.receive_ethernet() != Ok(expected(14)) {
        return Err("source VI reorder-hole timer stranded a frame");
    }
    session
        .backend
        .packets
        .push_back(data(5, 103, Some(13), 13));
    if session.receive_ethernet() != Ok(None) {
        return Err("timeout released PN/SN was replayable");
    }
    session
        .backend
        .packets
        .push_back(data(5, 200, Some(30), 30));
    if session.receive_ethernet() != Ok(None) {
        return Err("far-window jump delivered across a new gap");
    }
    session.backend.packets.push_back(bar(5, 201));
    if session.receive_ethernet() != Ok(expected(30)) {
        return Err("bounded far-window advance/BAR lost packet");
    }
    let mut wrapped = joined(6, false, true)?;
    establish(&mut wrapped, 5, 4000, 0)?;
    wrapped.backend.packets.push_back(data(5, 31, Some(1), 1));
    if wrapped.receive_ethernet() != Ok(None) {
        return Err("wrapped far-window jump bypassed its gap");
    }
    wrapped.backend.packets.push_back(bar(5, 32));
    if wrapped.receive_ethernet() != Ok(expected(1)) {
        return Err("12-bit far-window subtraction did not wrap safely");
    }
    Ok(())
}
fn mt76_rx_ba_compressed_bar_hole_timeout_and_far_window_advance() -> TestResult {
    bars_and_timeout().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/rx_ba",
    mt76_rx_ba_compressed_bar_hole_timeout_and_far_window_advance
);

/// `ieee80211_rx_h_check_dup`: what the AP sends again because it missed our ACK
/// counts once, data and actions alike.
fn repeats() -> Result<(), &'static str> {
    let mut session = joined(6, false, false)?;
    // The Retry bit of the frame behind a receive descriptor of 24 bytes.
    let again = |packet: &[u8]| {
        let mut packet = packet.to_vec();
        packet[25] |= 8;
        packet
    };
    let first = data(0, 7, None, 8);
    for (packet, delivered) in [(first.clone(), true), (again(&first), false)] {
        session.backend.packets.push_back(packet);
        let frame = session
            .receive_ethernet()
            .map_err(|_| "receive of repeated data")?;
        if frame.is_some() != delivered {
            return Err("a repeated data frame was delivered twice or lost");
        }
    }
    establish(&mut session, 0, 8, 0)?;
    // The request of `establish`. Looked at once more, it would be declined.
    let request = request_packet(0, 8, 32, 0, 6);
    session.backend.packets.push_back(again(&request));
    if session.receive_ethernet() != Ok(None) || !session.station.control_pending.is_empty() {
        return Err("a repeated ADDBA request was answered twice");
    }
    session.backend.packets.push_back(data(0, 8, None, 9));
    if !matches!(session.receive_ethernet(), Ok(Some(_))) {
        return Err("the frame after a repeat was lost");
    }
    Ok(())
}
/// mac80211 never looks at the TX status of an ADDBA response or a DELBA: the AP
/// asks again for what it still needs.
fn unacknowledged() -> Result<(), &'static str> {
    let mut session = joined(6, false, false)?;
    session.backend.completion_status = 1;
    establish(&mut session, 0, 8, 0)?;
    let before = session.backend.frames.len();
    session.backend.packets.push_back(bar(3, 5));
    if session.receive_ethernet() != Ok(None) {
        return Err("a BAR was delivered as data");
    }
    run(session.service_keys()).map_err(|_| "DELBA without an ACK")?;
    let frames = &session.backend.frames[before..];
    if frames.len() != 1
        || frames[0].1.get(24..30) != Some(&[3, 2, 0, 0x30, 38, 0][..])
        || !session.station.rx_ba.active(0)
        || !matches!(session.state, State::Associated { .. })
    {
        return Err("a control frame without an ACK ended its session or the link");
    }
    Ok(())
}
fn mt76_rx_ba_unacknowledged_control_frames_keep_the_link() -> TestResult {
    unacknowledged().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/rx_ba",
    mt76_rx_ba_unacknowledged_control_frames_keep_the_link
);
fn mt76_rx_repeated_frames_count_once() -> TestResult {
    repeats().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/rx_ba",
    mt76_rx_repeated_frames_count_once
);
/// mac80211 agg-rx.c:355-375: the same dialog token on a TID with a valid
/// session is an "updated AddBA Req". With SUPPORTS_REORDERING_BUFFER (mt76)
/// there is no `tid_rx`, so it is answered REQUEST_DECLINED (37) and the
/// session, its firmware records and its reorder window stay as they are.
fn duplicates_and_declines() -> Result<(), &'static str> {
    let mut session = joined(6, false, false)?;
    establish(&mut session, 0, 7, 0)?;
    session.backend.packets.push_back(data(0, 8, None, 8));
    if session.receive_ethernet() != Ok(None) {
        return Err("duplicate agreement gap fixture");
    }
    let before = session.backend.frames.len();
    session
        .backend
        .packets
        .push_back(request_packet(0, 7, 32, 0, 6));
    if session.receive_ethernet() != Ok(None)
        || session.station.control_pending.len() != 1
        || session.station.control_pending[0].get(24..29) != Some(&[3, 1, 9, 37, 0][..])
        || session.station.rx_ba.pending(0)
    {
        return Err("same-dialog ADDBA on a live TID was not declined without firmware work");
    }
    run(session.service_keys()).map_err(|_| "repeat ADDBA decline")?;
    if session.backend.frames.len() != before + 1 || !session.station.rx_ba.active(0) {
        return Err("same-dialog ADDBA reset native sequence/PN records");
    }
    for _ in 0..8 {
        session
            .backend
            .packets
            .push_back(request_packet(0, 7, 32, 0, 6));
    }
    consume(&mut session, "repeat BA flood unexpectedly delivered data")?;
    if session.station.control_pending.len() != 4 {
        return Err("repeated BA decline queue escaped its bound");
    }
    let before = session.backend.frames.len();
    run(session.service_keys()).map_err(|_| "bounded repeated BA decline flood")?;
    if session.backend.frames.len() != before + 4 {
        return Err("repeated BA decline queue escaped its bound");
    }
    session.backend.packets.push_back(data(0, 7, None, 7));
    for n in [7, 8] {
        if session.receive_ethernet() != Ok(expected(n)) {
            return Err("repeat ADDBA destroyed the original reorder window");
        }
    }
    for case in 0..4 {
        let mut packet = request_packet(if case == 0 { 8 } else { 0 }, 10, 64, 0, 6);
        if case == 1 {
            packet[24 + 27] &= !2;
        } // delayed BA
        if case == 2 {
            packet[24 + 31] |= 1;
        } // fragmented SSN
          // case3 is a same-dialog renegotiation of the live TID.
        session.backend.packets.push_back(packet);
    }
    if session.receive_ethernet() != Ok(None) || session.station.control_pending.len() != 4 {
        return Err("unsupported ADDBA was unbounded or admitted");
    }
    run(session.service_keys()).map_err(|_| "bounded unsupported BA responses")?;
    if !session.station.rx_ba.active(0) || session.station.rx_ba.active(8) {
        return Err("declines replaced a live TID or fabricated unsupported TID");
    }
    Ok(())
}
fn mt76_rx_ba_duplicate_admission_preserves_window_and_unsupported_requests_decline() -> TestResult
{
    duplicates_and_declines().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/rx_ba",
    mt76_rx_ba_duplicate_admission_preserves_window_and_unsupported_requests_decline
);

/// One firmware RX_STOP (WTBL window 0, STA_REC_BA ba_en 0) followed by
/// RX_START for `ssn`/`window` and the success response for `dialog`, with
/// no DELBA anywhere (`__ieee80211_stop_rx_ba_session(.., tx = false)`).
fn restarted(
    frames: &[(bool, Vec<u8>)],
    ssn: u16,
    window: u16,
    dialog: u8,
) -> Result<(), &'static str> {
    let mut started = [0, 2, 0, 1, 0, 0, 0, 0];
    started[4..6].copy_from_slice(&ssn.to_le_bytes());
    started[6..8].copy_from_slice(&window.to_le_bytes());
    if frames.len() != 5
        || frames[0].1.get(80..82) != Some(&[0, 0][..])
        || frames[1].1.get(63) != Some(&0)
        || frames[2].1.get(80..82) != Some(&window.to_le_bytes()[..])
        || frames[3].1.get(60..68) != Some(&started[..])
        || frames[4].1.get(24..29) != Some(&[3, 1, dialog, 0, 0][..])
        || frames
            .iter()
            .any(|(_, f)| f.first() == Some(&0xd0) && f.get(24..26) == Some(&[3, 2][..]))
    {
        return Err("local RX_STOP -> RX_START -> success response native order");
    }
    Ok(())
}
/// mac80211 agg-rx.c:377-384: an ADDBA with a new dialog token on a TID
/// with a valid session tears that session down locally (no DELBA) and
/// accepts the new request with its own SSN and window. mt76 drops the old
/// reorder buffer (`mt76_rx_aggr_stop` -> `mt76_rx_aggr_shutdown`) before
/// `mt76_rx_aggr_start` sets the new head. Before the new session's first
/// in-window subframe a subframe behind the head is delivered unreordered
/// (mt76/agg-rx.c `!tid->started`); after it, one is dropped. A request
/// that follows a DELBA before its firmware stop starts a new session too.
fn reoffer() -> Result<(), &'static str> {
    let mut session = joined(6, false, false)?;
    establish(&mut session, 0, 7, 0)?;
    session.backend.packets.push_back(data(0, 8, None, 8));
    if session.receive_ethernet() != Ok(None) {
        return Err("re-offer gap fixture");
    }
    let before = session.backend.frames.len();
    session
        .backend
        .packets
        .push_back(request_dialog(0, 100, 16, 10));
    if session.receive_ethernet() != Ok(None)
        || session.station.rx_ba.active(0)
        || !session.station.control_pending.is_empty()
        || !session.keys_pending()
    {
        return Err("new-dialog ADDBA was declined or kept the old session live");
    }
    run(session.service_keys()).map_err(|_| "re-offer stop/start receipts")?;
    restarted(&session.backend.frames[before..], 100, 16, 10)?;
    if !session.station.rx_ba.active(0) {
        return Err("re-offer did not activate the new session");
    }
    for (sequence, delivered) in [(99, true), (100, true), (98, false)] {
        session
            .backend
            .packets
            .push_back(data(0, sequence, None, sequence as u8));
        let want = if delivered {
            expected(sequence as u8)
        } else {
            None
        };
        if session.receive_ethernet() != Ok(want) {
            return Err("new head: pre-start behind-head delivery or post-start drop");
        }
    }
    session.backend.packets.push_back(data(0, 101, None, 101));
    if session.receive_ethernet() != Ok(expected(101)) {
        return Err("old reorder buffer leaked into the new session");
    }
    let before = session.backend.frames.len();
    session.backend.packets.push_back(delba(0));
    session
        .backend
        .packets
        .push_back(request_dialog(0, 200, 8, 11));
    consume(&mut session, "DELBA then ADDBA delivered data")?;
    consume(&mut session, "DELBA then ADDBA delivered data")?;
    if !session.station.control_pending.is_empty() || session.station.rx_ba.active(0) {
        return Err("ADDBA after a DELBA was declined");
    }
    run(session.service_keys()).map_err(|_| "DELBA then ADDBA receipts")?;
    restarted(&session.backend.frames[before..], 200, 8, 11)?;
    session.backend.packets.push_back(data(0, 200, None, 200));
    if !session.station.rx_ba.active(0) || session.receive_ethernet() != Ok(expected(200)) {
        return Err("ADDBA after a DELBA did not start a session at its SSN");
    }
    Ok(())
}
fn mt76_rx_ba_new_dialog_readdba_restarts_session_locally_without_delba() -> TestResult {
    reoffer().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/rx_ba",
    mt76_rx_ba_new_dialog_readdba_restarts_session_locally_without_delba
);

/// MT7925 (CONNAC3) programs every BA agreement as mt7925_mcu_sta_ba does
/// (mt7925/mcu.c:625-679): one STA_REC_UPDATE (UNI id 3) carrying only the
/// 16-byte `sta_rec_ba_uni` {tid, ba_type, amsdu, ba_en = enable << tid,
/// ssn, winsize, ba_rdd_rro, rsv[3]}, never a WTBL TLV (13). mac80211
/// passes RX_START `amsdu = false`, `ssn` and the clamped `buf_size`;
/// TX_OPERATIONAL `ssn = 0`, `tid_tx->buf_size` and `tid_tx->amsdu`; every
/// stop zero `ssn`, `buf_size` and `amsdu`.
fn connac3() -> Result<(), &'static str> {
    let (mut session, bss, permission) = super::eht_tests::prepared80_with(false, 0x7925, false);
    if super::vht_tests::join(&mut session, &bss, permission, false) != Ok(42) {
        return Err("MT7925 HE station fixture");
    }
    let no_wtbl = |frames: &[(bool, Vec<u8>)]| {
        frames
            .iter()
            .all(|(_, f)| super::vht_tests::record(f, 13).is_none())
    };
    // Recipient: literal UNI records, header bss 0 / WCID 1 / one TLV.
    let start = session.backend.frames.len();
    establish_window(&mut session, 3, 4094, 0, 32)?;
    let f = &session.backend.frames[start..];
    let rx_start = [
        0, 1, 1, 0, 1, 0, 0, 0, 6, 0, 16, 0, 3, 2, 0, 8, 254, 15, 32, 0, 0, 0, 0, 0,
    ];
    if f.len() != 2
        || f[0].1.get(34..36) != Some(&[3, 0][..])
        || f[0].1.get(48..) != Some(&rx_start[..])
        || f[1].1.get(24..29) != Some(&[3, 1, 9, 0, 0][..])
        || !no_wtbl(f)
    {
        return Err("MT7925 RX_START is not one UNI STA_REC_BA before the response");
    }
    let start = session.backend.frames.len();
    session.backend.packets.push_back(delba_on(3, 36));
    consume(&mut session, "MT7925 recipient DELBA delivered data")?;
    run(session.service_keys()).map_err(|_| "MT7925 RX_STOP receipt")?;
    let f = &session.backend.frames[start..];
    let rx_stop = [
        0, 1, 1, 0, 1, 0, 0, 0, 6, 0, 16, 0, 3, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    if f.len() != 1 || f[0].1.get(48..) != Some(&rx_stop[..]) || session.station.rx_ba.owns(3) {
        return Err("MT7925 RX_STOP is not one zeroed UNI STA_REC_BA");
    }
    // Originator: the ADDBA, then one UNI record. The AP's response carries
    // no A-MSDU bit, so amsdu stays 0.
    session.backend.tx_ba_offer = Some((64, 0));
    let start = session.backend.frames.len();
    if run(session.negotiate_transmit_ba()) != Ok(true)
        || !session.station.tx_ba.active()
        || !session.backend.tx_ba_native
    {
        return Err("MT7925 originator did not activate on its UNI record");
    }
    let f = &session.backend.frames[start..];
    let tx_start = [
        0, 1, 1, 0, 1, 0, 0, 0, 6, 0, 16, 0, 0, 1, 0, 1, 0, 0, 64, 0, 0, 0, 0, 0,
    ];
    if f.len() != 2
        || f[0].1.get(24..26) != Some(&[3, 0][..])
        || f[1].1.get(48..) != Some(&tx_start[..])
        || !no_wtbl(f)
    {
        return Err("MT7925 TX_OPERATIONAL is not one UNI STA_REC_BA after the ADDBA");
    }
    // The recipient's DELBA (initiator 0) stops TX, with no DELBA back.
    let mut close = vec![0; 30];
    close[0] = 0xd0;
    close[4..10].copy_from_slice(&OWN);
    close[10..16].copy_from_slice(&AP);
    close[16..22].copy_from_slice(&AP);
    close[24..26].copy_from_slice(&[3, 2]);
    close[28..30].copy_from_slice(&39u16.to_le_bytes());
    session.backend.packets.push_back(wrap(&close, 36));
    consume(&mut session, "MT7925 originator DELBA delivered data")?;
    let start = session.backend.frames.len();
    run(session.service_keys()).map_err(|_| "MT7925 TX stop receipt")?;
    let f = &session.backend.frames[start..];
    let tx_stop = [
        0, 1, 1, 0, 1, 0, 0, 0, 6, 0, 16, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    if f.len() != 1
        || f[0].1.get(48..) != Some(&tx_stop[..])
        || session.station.tx_ba.published()
        || session.backend.tx_ba_native
    {
        return Err("MT7925 TX stop is not one zeroed UNI STA_REC_BA");
    }
    Ok(())
}
fn mt76_rx_ba_mt7925_programs_one_uni_sta_rec_ba_and_no_wtbl() -> TestResult {
    connac3().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/rx_ba",
    mt76_rx_ba_mt7925_programs_one_uni_sta_rec_ba_and_no_wtbl
);

fn arbitrary_windows() -> Result<(), &'static str> {
    for secured in [false, true] {
        for requested in [0, 1, 3, 5, 31, 33, 48, 63, 64, 65, 127] {
            if requested > 64 {
                // agg-rx.c:351: a non-HE peer's buf_size above
                // IEEE80211_MAX_AMPDU_BUF_HT is declined, never clamped.
                let mut session = joined(6, false, secured)?;
                decline_oversize(&mut session, 3, requested)?;
                run(session.disassociate_station())
                    .map_err(|_| "oversize ADDBA native teardown")?;
                continue;
            }
            let window = if requested == 0 { 64 } else { requested };
            let mut session = joined(6, false, secured)?;
            let before = session.backend.frames.len();
            establish_window(&mut session, 3, 4090, 0, requested)?;
            let frames = &session.backend.frames[before..];
            if frames.len() != 3
                || frames[0].1.get(80..82) != Some(window.to_le_bytes().as_slice())
                || frames[1].1.get(66..68) != Some(window.to_le_bytes().as_slice())
            {
                return Err("native recipient window was rounded or not written to both records");
            }
            if window == 64 && frames[2].1.get(24..) != Some(&[3, 1, 9, 0, 0, 14, 16, 0, 0][..])
                || window == 3 && frames[2].1.get(24..) != Some(&[3, 1, 9, 0, 0, 206, 0, 0, 0][..])
            {
                return Err("literal64/non-power-of-two ADDBA response");
            }
            // Fill every non-head position in reverse order across the
            // native12-bit wrap. Distinct SNs must never alias a slot even
            // when the window does not divide4096.
            // This is a sub-millisecond burst, not63 separate millisecond
            // scheduling intervals that legitimately expire the100ms hole.
            session.backend.tick_step_ns = 1_000;
            for offset in (1..window).rev() {
                session.backend.packets.push_back(data(
                    3,
                    (4090 + offset) & 4095,
                    secured.then_some(100 + u64::from(offset)),
                    offset as u8,
                ));
                consume(&mut session, "arbitrary window bypassed its actual SSN gap")?;
            }
            session
                .backend
                .packets
                .push_back(data(3, 4090, secured.then_some(100), 0));
            for value in 0..window {
                if session.receive_ethernet() != Ok(expected(value as u8)) {
                    return Err(
                        "arbitrary window SN-wrap reorder/PN lost or misordered a native packet",
                    );
                }
            }
            session
                .backend
                .packets
                .push_back(data(3, 4090, secured.then_some(100), 0));
            consume(
                &mut session,
                "arbitrary window admitted replay after full release",
            )?;
            session.backend.tick_step_ns = 1_000_000;
            run(session.disassociate_station())
                .map_err(|_| "arbitrary RX window native teardown")?;
        }
    }
    Ok(())
}
fn mt76_rx_ba_exact_windows_one_through64_reorder_across_sequence_wrap() -> TestResult {
    arbitrary_windows().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/rx_ba",
    mt76_rx_ba_exact_windows_one_through64_reorder_across_sequence_wrap
);

fn establish_nested(session: &mut Session<Model>, ssn: u16) -> Result<(), &'static str> {
    let before = session.backend.frames.len();
    let mut request = request_packet(3, ssn, 64, 0, 6);
    request[51] |= 1; // Genuine ADDBA A-MSDU support, not an inferred HT bit.
    session.backend.packets.push_back(request);
    consume(session, "nested agreement initial capture")?;
    run(session.service_keys()).map_err(|_| "nested WTBL/STA/response native receipts")?;
    let frames = &session.backend.frames[before..];
    let station = [
        0,
        1,
        1,
        0,
        1,
        0,
        0,
        0,
        6,
        0,
        12,
        0,
        3,
        2,
        1,
        8,
        (ssn & 255) as u8,
        (ssn >> 8) as u8,
        64,
        0,
    ];
    if frames.len() != 3
        || frames[1].1.get(48..) != Some(station.as_slice())
        || frames[2].1.get(24..) != Some(&[3, 1, 9, 0, 0, 15, 16, 0, 0][..])
        || !session.station.rx_ba.amsdu(3)
    {
        return Err("nested permission absent from actual STA_REC_BA/ADDBA receipt");
    }
    Ok(())
}
fn nested_piece(secured: bool, pn: u64, seq: u16, marker: u8, value: u8) -> Vec<u8> {
    let mut packet = super::amsdu_rx_tests::packet(
        &super::amsdu_rx_tests::ethernet(value, 3),
        secured,
        pn,
        marker,
        seq,
    );
    packet[4] |= 1;
    packet[8..12].copy_from_slice(&(3u32 << 16).to_le_bytes()); // AMPDU, native TID3.
    packet[if secured { 64 } else { 48 }] = 0xe3; // Original A-MSDU/BlockAck/TID3.
    packet
}
fn nested() -> Result<(), &'static str> {
    for secured in [false, true] {
        let mut session = joined(6, false, secured)?;
        establish_nested(&mut session, 4094)?;
        for (marker, value) in [(3, 12), (1, 13)] {
            session
                .backend
                .packets
                .push_back(nested_piece(secured, 12, 0, marker, value));
        }
        consume(
            &mut session,
            "nested complete future MPDU bypassed the negotiated SSN",
        )?;
        session
            .backend
            .packets
            .push_back(data(3, 4095, secured.then_some(11), 11));
        consume(&mut session, "ordinary future MPDU bypassed nested BA gap")?;
        session
            .backend
            .packets
            .push_back(nested_piece(secured, 10, 4094, 3, 9));
        consume(
            &mut session,
            "nested prefix was published before complete native MPDU",
        )?;
        session
            .backend
            .packets
            .push_back(nested_piece(secured, 10, 4094, 1, 10));
        for value in [9, 10, 11, 12, 13] {
            if session.receive_ethernet() != Ok(expected(value)) {
                return Err("nested/ordinary MPDUs lost SN order across wrap or split one PN");
            }
        }
        if secured && session.station.security.as_ref().unwrap().pairwise[3] != 12 {
            return Err("nested aggregate committed more than one PN per original MPDU");
        }
        for (marker, value) in [(3, 12), (1, 13)] {
            session
                .backend
                .packets
                .push_back(nested_piece(secured, 12, 0, marker, value));
        }
        consume(&mut session, "nested original replay was admitted")?;
        run(session.disassociate_station()).map_err(|_| "nested native retirement")?;
    }
    Ok(())
}
fn mt76_rx_ba_negotiated_nested_amsdu_uses_native_flag_whole_mpdu_and_one_post_reorder_pn(
) -> TestResult {
    nested().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/rx_ba",
    mt76_rx_ba_negotiated_nested_amsdu_uses_native_flag_whole_mpdu_and_one_post_reorder_pn
);

fn nested_failures() -> Result<(), &'static str> {
    for case in 0..7 {
        let mut session = joined(6, false, true)?;
        establish_nested(&mut session, 0)?;
        let first = nested_piece(true, 9, 0, 3, 1);
        session.backend.packets.push_back(first);
        consume(&mut session, "nested bad suffix prefix publication")?;
        let mut last = nested_piece(true, 9, 0, 1, 2);
        match case {
            0 => last[4] = 2,  // Wrong native WCID.
            1 => last[10] = 4, // Native/header TID mismatch.
            2 => last[8..12].copy_from_slice(&((1u32 << 30) | (3 << 16)).to_le_bytes()),
            3 => last[7] |= 2, // Integrity error before native assembly.
            4 => last[88..90].copy_from_slice(&[0x88, 0x8e]), // EAPOL subframe.
            5 => {
                let mut ethernet = super::amsdu_rx_tests::ethernet(2, 5);
                ethernet[12..14].copy_from_slice(&[0x81, 0]);
                ethernet[14..18].copy_from_slice(&[0, 1, 0x88, 0x8e]);
                last = super::amsdu_rx_tests::packet(&ethernet, true, 9, 1, 0);
                last[4] |= 1;
                last[8..12].copy_from_slice(&(3u32 << 16).to_le_bytes());
                last[64] = 0xe3;
            }
            _ => {
                last.pop();
            }
        }
        session.backend.packets.push_back(last);
        consume(
            &mut session,
            "bad nested native suffix exposed an authenticated prefix",
        )?;
        if session.station.security.as_ref().unwrap().pairwise[3] != 0 {
            return Err("bad nested native suffix committed a replay PN");
        }
        for (marker, value) in [(3, 3), (1, 4)] {
            session
                .backend
                .packets
                .push_back(nested_piece(true, 9, 0, marker, value));
        }
        for value in [3, 4] {
            if session.receive_ethernet() != Ok(expected(value)) {
                return Err("bad nested suffix consumed valid same-PN/SN retry");
            }
        }
    }
    Ok(())
}
fn mt76_rx_ba_nested_native_metadata_bad_tail_and_control_subframe_are_atomic() -> TestResult {
    nested_failures().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/rx_ba",
    mt76_rx_ba_nested_native_metadata_bad_tail_and_control_subframe_are_atomic
);

/// A peer DELBA retires both native records with no DELBA back. An idle
/// agreement with a nonzero ADDBA timeout never retires itself: mt76 sets
/// SUPPORTS_REORDERING_BUFFER, so mac80211 never arms the recipient
/// `session_timer` (agg-rx.c:386-394) and mt76/agg-rx.c has only the
/// reorder-release timeout.
fn retirement() -> Result<(), &'static str> {
    for timeout in [false, true] {
        let mut session = joined(6, false, true)?;
        establish(&mut session, 0, 1, if timeout { 20 } else { 0 })?;
        session.backend.packets.push_back(data(0, 2, Some(2), 2));
        if session.receive_ethernet() != Ok(None) {
            return Err("retirement pending data fixture");
        }
        if timeout {
            let before = session.backend.frames.len();
            session
                .backend
                .ticks
                .set(session.backend.ticks.get() + 10_000_000_000);
            // Only the reorder release (100 ms for TID 0) acts on the hole.
            if session.receive_ethernet() != Ok(expected(2))
                || !session.station.rx_ba.active(0)
                || session.station.rx_ba.pending(0)
                || session.station.rx_ba.next_deadline().is_some()
            {
                return Err("idle recipient agreement retired on its ADDBA timeout");
            }
            run(session.service_keys()).map_err(|_| "idle recipient service")?;
            if session.backend.frames.len() != before || !session.station.rx_ba.active(0) {
                return Err("idle recipient agreement sent native records or a DELBA");
            }
            session.backend.packets.push_back(data(0, 3, Some(3), 3));
            if session.receive_ethernet() != Ok(expected(3)) {
                return Err("idle recipient agreement stopped reordering");
            }
        }
        session.backend.packets.push_back(delba(0));
        if session.receive_ethernet() != Ok(None)
            || session.station.rx_ba.active(0)
            || !session.keys_pending()
        {
            return Err("DELBA did not close host RX before native waits");
        }
        let before = session.backend.frames.len();
        run(session.service_keys()).map_err(|_| "native BA stop receipts")?;
        let f = &session.backend.frames[before..];
        if f.len() != 2
            || f[0].1.get(80..82) != Some(&[0, 0][..])
            || f[1].1.get(63) != Some(&0)
            || !session.station.rx_ba.records().is_empty()
        {
            return Err("BA native disable/reset/recipient DELBA order");
        }
        // mt76_rx_aggr_reorder: with the agreement gone the subframe is
        // delivered unreordered, after the PN check. The idle pass above
        // already delivered PNs 2 and 3, so the subframe carries a fresh PN.
        session.backend.packets.push_back(data(0, 1, Some(4), 1));
        if session.receive_ethernet() != Ok(expected(1)) {
            return Err("retired BA dropped a later A-MPDU subframe");
        }
    }
    Ok(())
}
fn mt76_rx_ba_delba_retires_both_native_records_and_idle_never_retires() -> TestResult {
    retirement().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/rx_ba",
    mt76_rx_ba_delba_retires_both_native_records_and_idle_never_retires
);

/// Linux mt76 `mt76_rx_aggr_reorder` (`agg-rx.c`) queues every frame for
/// delivery first; an A-MPDU subframe on a TID with no recipient agreement
/// (`wcid->aggr[tidno] == NULL`) or with one being torn down
/// (`tid->stopped`) stays queued, unreordered, and goes on to the PN check.
/// mac80211 `ieee80211_rx_reorder_ampdu` does the same (`dont_reorder`) and,
/// for a Block Ack policy subframe on a TID with no session, sends one DELBA
/// (WLAN_BACK_RECIPIENT, WLAN_REASON_QSTA_REQUIRE_SETUP = 38) until a
/// session starts again (`ampdu_mlme.unexpected_agg`). An AP whose
/// agreement the station dropped keeps aggregating, so discarding those
/// subframes loses every unicast frame on the link while broadcasts flow.
fn no_session() -> Result<(), &'static str> {
    for secured in [false, true] {
        let mut session = joined(6, false, secured)?;
        let pn = |n: u64| secured.then_some(n);
        session.backend.packets.push_back(data(0, 7, pn(1), 1));
        if session.receive_ethernet() != Ok(expected(1)) {
            return Err("A-MPDU subframe on a TID without a BA agreement was dropped");
        }
        // Block Ack policy subframes (QoS ack policy 0x60) without a session.
        let qos = if secured { 64 } else { 48 };
        for (sequence, counter, value) in [(8u16, 2u64, 2u8), (9, 3, 3)] {
            let mut explicit = data(0, sequence, pn(counter), value);
            explicit[qos] |= 0x60;
            session.backend.packets.push_back(explicit);
            if session.receive_ethernet() != Ok(expected(value)) {
                return Err("block-ack policy subframe without a BA agreement was dropped");
            }
        }
        let before = session.backend.frames.len();
        run(session.service_keys()).map_err(|_| "unexpected-aggregation DELBA service")?;
        let delbas: Vec<&Vec<u8>> = session.backend.frames[before..]
            .iter()
            .map(|(_, f)| f)
            .filter(|f| f.first() == Some(&0xd0) && f.get(24..26) == Some(&[3, 2][..]))
            .collect();
        if delbas.len() != 1
            || delbas[0].get(4..10) != Some(&AP[..])
            || delbas[0].get(10..16) != Some(&OWN[..])
            || delbas[0].get(26..30) != Some(&[0, 0, 38, 0][..])
        {
            return Err("unexpected aggregation did not send exactly one recipient DELBA (38)");
        }
        // A BlockAckReq without a session is refused once per TID as well.
        let before = session.backend.frames.len();
        for _ in 0..2 {
            session.backend.packets.push_back(bar(3, 9));
        }
        consume(&mut session, "BlockAckReq without a session")?;
        run(session.service_keys()).map_err(|_| "BlockAckReq DELBA service")?;
        let sent = &session.backend.frames[before..];
        if sent.len() != 1 || sent[0].1.get(24..30) != Some(&[3, 2, 0, 0x30, 38, 0][..]) {
            return Err("a BlockAckReq without a session was not refused once");
        }
        // After the peer's DELBA retires the agreement, its subframes are
        // still delivered. The request may end with elements.
        let mut extended = request_frame(0, 20, 32, 0);
        extended.extend_from_slice(&[159, 1, 1]);
        session.backend.packets.push_back(wrap(&extended, 6));
        consume(&mut session, "extended ADDBA request")?;
        run(session.service_keys()).map_err(|_| "extended ADDBA request service")?;
        if !session.station.rx_ba.active(0) {
            return Err("an ADDBA request with an extension element was ignored");
        }
        session.backend.packets.push_back(delba(0));
        consume(&mut session, "peer DELBA fixture")?;
        run(session.service_keys()).map_err(|_| "peer DELBA retirement")?;
        session.backend.packets.push_back(data(0, 30, pn(4), 4));
        if session.receive_ethernet() != Ok(expected(4)) {
            return Err("A-MPDU subframe after the agreement was retired was dropped");
        }
    }
    Ok(())
}
fn mt76_rx_ba_subframes_without_an_agreement_are_delivered_unreordered() -> TestResult {
    no_session().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/rx-ba-nosession",
    mt76_rx_ba_subframes_without_an_agreement_are_delivered_unreordered
);

fn rekey() -> Result<(), &'static str> {
    let mut session = joined(6, true, true)?;
    establish(&mut session, 0, 1, 0)?;
    session.backend.packets.push_back(data(0, 2, Some(99), 99));
    if session.receive_ethernet() != Ok(None) {
        return Err("old-key buffered BA packet fixture");
    }
    // The native adapter owns the authentic EAPOL rekey conversation; the
    // shared legacy FakeAp does not generate rekeys in its Authorized phase.
    session.backend.access_point = None;
    session.backend.psk = [0x55; 32];
    session.backend.own_mac = OWN;
    session.backend.ap_mac = AP;
    session.backend.anonce = [0x55; 32];
    let mut m1 = narf_wireless::eapol::KeyFrame::empty(16);
    m1.key_information = 2 | (1 << 3) | (1 << 7);
    m1.key_length = 16;
    m1.replay_counter = 7;
    m1.key_nonce = [0x55; 32];
    session
        .backend
        .packets
        .push_back(descriptor(&ap_eapol_frame(OWN, AP, &m1.into_eapol())));
    if session.receive_ethernet() != Ok(None) || !session.keys_pending() {
        return Err("BA rekey EAPOL capture");
    }
    let before = session.backend.frames.len();
    run(session.service_keys()).map_err(|_| "BA retirement before rekey M2")?;
    if session.station.rx_ba.owns(0) {
        return Err("old key's BA owner crossed rekey M2");
    }
    if session.receive_ethernet() != Ok(None) || !session.keys_pending() {
        return Err("native authenticated rekey M3 capture");
    }
    run(session.service_keys()).map_err(|_| "native rekey key receipts")?;
    let frames = &session.backend.frames[before..];
    let wtbl_disabled = frames
        .iter()
        .position(|(_, f)| {
            f.len() == 96
                && f[34..36] == [3, 0]
                && f[49] == 1
                && f[56..60] == [13, 0, 40, 0]
                && f[68..72] == [8, 0, 28, 0]
                && f[80..82] == [0, 0]
        })
        .ok_or("WTBL BA disable before rekey missing")?;
    let disabled = frames
        .iter()
        .position(|(_, f)| f.len() == 68 && f[56..60] == [6, 0, 12, 0] && f[63] == 0)
        .ok_or("BA disable before rekey missing")?;
    let key = frames
        .iter()
        .position(|(_, f)| {
            f.len() == 100
                && f[34..36] == [3, 0]
                && f[48..68]
                    == [
                        0, 1, 1, 0, 1, 0, 0, 0, 17, 0, 44, 0, 0, 1, 0, 0, 5, 36, 0, 16,
                    ]
        })
        .ok_or("native PTK publication missing")?;
    if wtbl_disabled >= disabled || disabled >= key {
        return Err("new PTK preceded terminal receive BA retirement");
    }
    // M3 repeats the installed GTK (id1, 0x77); a PTK rekey must not
    // reinstall that group key and reset its packet-number replay window.
    if frames.iter().any(|(_, f)| {
        f.len() == 100
            && f[34..36] == [3, 0]
            && f[49] == 19
            && f[56..64] == [17, 0, 44, 0, 0, 1, 0, 0]
    }) {
        return Err("unchanged GTK was reinstalled during PTK rekey");
    }
    establish(&mut session, 0, 50, 0)?;
    session.backend.packets.push_back(data(0, 51, Some(2), 2));
    session.backend.packets.push_back(data(0, 50, Some(1), 1));
    for n in [1, 2] {
        if session.receive_ethernet() != Ok(expected(n)) {
            return Err("new key epoch inherited old buffered PN/window");
        }
    }
    session
        .backend
        .ticks
        .set(session.backend.ticks.get() + 101_000_000);
    if session.receive_ethernet() != Ok(None) {
        return Err("old key packet survived into replacement BA window");
    }
    run(session.recover(OWN)).map_err(|_| "verified BA reset")?;
    if !session.station.rx_ba.records().is_empty() || !matches!(session.state, State::RadioReady(_))
    {
        return Err("verified reset retained old BA records");
    }
    Ok(())
}
/// mac80211 tears block-ack sessions down only for a PTK rekey
/// (`ieee80211_pairwise_rekey` → `ieee80211_sta_tear_down_BA_sessions(sta,
/// AGG_STOP_LOCAL_REQUEST)`), and then tells the originator: each recipient
/// session ends with a DELBA (`__ieee80211_stop_rx_ba_session(.., tx=true)`,
/// WLAN_REASON_QSTA_LEAVE_QBSS = 36). A Group Key Handshake installs a GTK
/// and leaves every agreement running. NARF retired its recipient
/// agreements on every EAPOL exchange, GTK rekeys included, without a DELBA,
/// so the AP kept aggregating into agreements the station no longer had.
fn gtk_rekey() -> Result<(), &'static str> {
    use narf_wireless::eapol as e;
    let mut session = joined(6, true, true)?;
    session.backend.access_point = None;
    session.backend.psk = [0x55; 32];
    session.backend.own_mac = OWN;
    session.backend.ap_mac = AP;
    session.backend.anonce = [0x55; 32];
    let pairwise_m1 = |replay: u64| {
        let mut m1 = e::KeyFrame::empty(16);
        m1.key_information = 2 | (1 << 3) | (1 << 7);
        m1.key_length = 16;
        m1.replay_counter = replay;
        m1.key_nonce = [0x55; 32];
        descriptor(&ap_eapol_frame(OWN, AP, &m1.into_eapol()))
    };
    // A PTK rekey through the model's authenticator, so its KCK/KEK are known.
    session.backend.packets.push_back(pairwise_m1(7));
    consume(&mut session, "PTK rekey M1 capture")?;
    run(session.service_keys()).map_err(|_| "PTK rekey M2")?;
    consume(&mut session, "PTK rekey M3 capture")?;
    run(session.service_keys()).map_err(|_| "PTK rekey M3/M4")?;
    let (kck, kek) = (session.backend.kck.clone(), session.backend.kek.clone());
    let Ok(kek) = <[u8; 16]>::try_from(kek.as_slice()) else {
        return Err("model kept no KEK from the PTK rekey");
    };
    establish(&mut session, 0, 50, 0)?;

    // Group Key Handshake message 1/2: GTK id 2 under the PTK's KEK/KCK.
    let mut g1 = e::KeyFrame::empty(16);
    g1.descriptor_type = e::KEY_DESCRIPTOR_RSN;
    g1.key_information = e::KI_KEY_ACK
        | e::KI_KEY_MIC
        | e::KI_SECURE
        | e::KI_ENCRYPTED_KEY_DATA
        | e::KI_VERSION_HMAC_SHA1_AES;
    g1.key_length = 0;
    g1.replay_counter = 9;
    let mut clear = vec![0xdd, 22, 0, 0x0f, 0xac, 1, 2, 0];
    clear.extend_from_slice(&[0x88; 16]);
    clear.push(0xdd);
    while clear.len() % 8 != 0 {
        clear.push(0);
    }
    g1.key_data = narf_crypto::aes_kw::aes_wrap(&kek, &clear).ok_or("GTK key wrap")?;
    let mut g1 = g1.into_eapol();
    let mic = narf_crypto::pbkdf2_sha1::hmac_sha1(&kck, &g1);
    g1[81..97].copy_from_slice(&mic[..16]);
    session
        .backend
        .packets
        .push_back(descriptor(&ap_eapol_frame(OWN, AP, &g1)));
    if session.receive_ethernet() != Ok(None) || !session.keys_pending() {
        return Err("group rekey EAPOL capture");
    }
    let before = session.backend.frames.len();
    run(session.service_keys()).map_err(|_| "group rekey M2")?;
    let frames = &session.backend.frames[before..];
    let delba = |f: &Vec<u8>| f.first() == Some(&0xd0) && f.get(24..26) == Some(&[3, 2][..]);
    let ba_disable = |f: &Vec<u8>| {
        f.len() == 68 && f.get(56..60) == Some(&[6, 0, 12, 0][..]) && f.get(63) == Some(&0)
    };
    if !session.station.rx_ba.active(0) || frames.iter().any(|(_, f)| ba_disable(f) || delba(f)) {
        return Err("a GTK rekey tore down the recipient BA agreement");
    }
    // Reordering continues across the GTK rekey.
    session.backend.packets.push_back(data(0, 51, Some(2), 2));
    session.backend.packets.push_back(data(0, 50, Some(1), 1));
    for n in [1, 2] {
        if session.receive_ethernet() != Ok(expected(n)) {
            return Err("BA reordering stopped after a GTK rekey");
        }
    }

    // A PTK rekey retires the agreement and sends the recipient DELBA.
    let before = session.backend.frames.len();
    session.backend.packets.push_back(pairwise_m1(10));
    consume(&mut session, "second PTK rekey M1 capture")?;
    run(session.service_keys()).map_err(|_| "second PTK rekey M2")?;
    let sent: Vec<&Vec<u8>> = session.backend.frames[before..]
        .iter()
        .map(|(_, f)| f)
        .filter(|&f| delba(f))
        .collect();
    if session.station.rx_ba.owns(0)
        || sent.len() != 1
        || sent[0].get(4..10) != Some(&AP[..])
        || sent[0].get(26..30) != Some(&[0, 0, 36, 0][..])
    {
        return Err("a PTK rekey did not retire the agreement with one DELBA (36)");
    }
    Ok(())
}
fn mt76_rx_ba_gtk_rekey_keeps_agreements_and_ptk_rekey_sends_delba() -> TestResult {
    gtk_rekey().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/rx-ba-gtk-rekey",
    mt76_rx_ba_gtk_rekey_keeps_agreements_and_ptk_rekey_sends_delba
);

fn mt76_rx_ba_rekey_receipts_fence_old_windows_before_ptk_and_reset() -> TestResult {
    rekey().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/rx_ba",
    mt76_rx_ba_rekey_receipts_fence_old_windows_before_ptk_and_reset
);

fn failure() -> Result<(), &'static str> {
    for tag in [13, 6] {
        let mut session = joined(6, false, false)?;
        session.backend.ba_error_tag = Some(tag);
        session
            .backend
            .packets
            .push_back(request_packet(0, 1, 64, 0, 6));
        consume(&mut session, "BA error fixture")?;
        let before = session.backend.frames.len();
        if run(session.service_keys()).is_ok()
            || session.station.rx_ba.active(0)
            || !matches!(session.state, State::Failed { .. })
            || !session.backend.owner.published
            || session.backend.frames[before..]
                .iter()
                .any(|(_, f)| f.first() == Some(&0xd0))
        {
            return Err("rejected native BA receipt activated/replied or released DMA");
        }
    }
    for publication in 0..=3 {
        let mut session = joined(6, false, false)?;
        session
            .backend
            .packets
            .push_back(request_packet(0, 1, 64, 0, 6));
        consume(&mut session, "BA policy fixture")?;
        session.backend.deny_tx_after = Some(session.backend.frames.len() + publication);
        if run(session.service_keys()) != Err(Error::Authority)
            || session.station.rx_ba.active(0)
            || !matches!(session.state, State::Failed { .. })
            || !session.backend.owner.published
        {
            return Err("native BA publication/response reused current-policy denial");
        }
    }
    Ok(())
}
fn mt76_rx_ba_rejected_receipts_and_each_current_policy_boundary_fail_closed() -> TestResult {
    failure().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/rx_ba",
    mt76_rx_ba_rejected_receipts_and_each_current_policy_boundary_fail_closed
);

fn cancelled() -> Result<(), &'static str> {
    for boundary in 1..=3 {
        let mut session = joined(6, false, false)?;
        session
            .backend
            .packets
            .push_back(request_packet(0, 1, 64, 0, 6));
        consume(&mut session, "BA cancel fixture")?;
        let before = session.backend.frames.len();
        if boundary < 3 {
            session.backend.tx_stall_after = Some(before + boundary);
        } else {
            session.backend.management_stall_after = Some(before + 3);
        }
        {
            let mut future = pin!(session.service_keys());
            if future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_ready()
            {
                return Err("BA native receipt/response did not suspend for cancellation");
            }
        }
        if session.station.rx_ba.active(0)
            || !session.station.rx_ba.owns(0)
            || !matches!(session.state, State::Running(_))
            || session.receive_ethernet() != Err(Error::Busy)
            || !session.backend.owner.published
        {
            return Err(
                "cancelled setup restored a producer or lost uncertain native BA/DMA ownership",
            );
        }
    }
    let mut session = joined(6, false, true)?;
    establish(&mut session, 0, 1, 0)?;
    session.backend.packets.push_back(data(0, 2, Some(2), 2));
    consume(&mut session, "BA teardown cancel packet")?;
    session.backend.tx_stall_after = Some(session.backend.frames.len() + 1);
    {
        let mut future = pin!(session.disassociate_station());
        if future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready()
        {
            return Err("BA teardown did not suspend at disable receipt");
        }
    }
    if session.station.rx_ba.active(0)
        || !session.station.rx_ba.owns(0)
        || session.station.permission.is_some()
        || session.station.security.is_some()
        || session.receive_ethernet() != Err(Error::Busy)
        || !session.backend.owner.published
    {
        return Err("cancelled BA teardown retained host authorization or freed live mappings");
    }
    let mut rekey = joined(6, true, true)?;
    establish(&mut rekey, 0, 1, 0)?;
    rekey.backend.packets.push_back(data(0, 2, Some(99), 99));
    consume(&mut rekey, "BA key cancellation packet fixture")?;
    let mut m1 = narf_wireless::eapol::KeyFrame::empty(16);
    m1.key_information = 2 | (1 << 3) | (1 << 7);
    m1.key_length = 16;
    m1.replay_counter = 7;
    m1.key_nonce = [0x55; 32];
    rekey
        .backend
        .packets
        .push_back(descriptor(&ap_eapol_frame(OWN, AP, &m1.into_eapol())));
    consume(&mut rekey, "BA key cancellation EAPOL fixture")?;
    rekey.backend.tx_stall_after = Some(rekey.backend.frames.len() + 1);
    {
        let mut future = pin!(rekey.service_keys());
        if future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready()
        {
            return Err("BA key retirement did not suspend at native receipt");
        }
    }
    if rekey.station.rx_ba.active(0)
        || !rekey.station.rx_ba.owns(0)
        || rekey.station.security.is_some()
        || rekey.receive_ethernet() != Err(Error::Busy)
        || !rekey.backend.owner.published
    {
        return Err("cancelled key transition revived queued BA/PN ownership or freed DMA");
    }
    Ok(())
}
fn mt76_rx_ba_setup_response_and_teardown_cancel_retain_native_ownership() -> TestResult {
    cancelled().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/rx_ba",
    mt76_rx_ba_setup_response_and_teardown_cancel_retain_native_ownership
);

/// Set IEEE80211_HT_CAP_DELAY_BA in every HT Capabilities element.
fn with_delayed_ba(elements: &mut [u8]) {
    let mut offset = 0;
    while offset + 2 <= elements.len() {
        let length = usize::from(elements[offset + 1]);
        if elements[offset] == 45 && length >= 2 {
            elements[offset + 3] |= 0x04;
        }
        offset += 2 + length;
    }
}

fn delayed() -> Result<(), &'static str> {
    // agg-rx.c requires HT DELAY_BA *and* the S1G HT_DELAYED_BA capability
    // for a delayed policy; a non-S1G peer is refused with INVALID_QOS_PARAM
    // and an immediate-policy response even when it advertises DELAY_BA.
    for advertise in [false, true] {
        let (mut session, mut bss) = super::ht20_tests::prepared(6, false);
        if advertise {
            with_delayed_ba(&mut bss.information_elements);
            if let Some(reply) = session.backend.ht_reply.as_mut() {
                with_delayed_ba(reply);
            }
        }
        run(session.associate_station(&bss, b"narf", Security::Open, test_permission_for(6), &[]))
            .map_err(|_| "delayed-BA HT station")?;
        let mut packet = request_packet(2, 10, 32, 0, 6);
        packet[24 + 27] &= !2;
        session.backend.packets.push_back(packet);
        consume(&mut session, "declined delayed ADDBA delivered data")?;
        let before = session.backend.frames.len();
        run(session.service_keys()).map_err(|_| "delayed ADDBA decline")?;
        let frames = &session.backend.frames[before..];
        if session.station.rx_ba.active(2)
            || frames.len() != 1
            || frames[0].1.get(24..29) != Some(&[3, 1, 9, 38, 0][..])
            || frames[0].1[29] != (2 | 2 << 2)
        {
            return Err("delayed ADDBA was not refused with INVALID_QOS_PARAM/immediate policy");
        }
    }
    Ok(())
}
fn mt76_rx_ba_delayed_policy_is_refused_invalid_qos_for_non_s1g_peer() -> TestResult {
    delayed().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/rx_ba",
    mt76_rx_ba_delayed_policy_is_refused_invalid_qos_for_non_s1g_peer
);

/// Per-link recipient BA records: Linux mt76_connac_mcu_sta_ba ->
/// mt76_connac_mcu_alloc_sta_req stamps `bss_idx = mvif->idx`, `wlan_idx`
/// and `muar_idx = omac_idx`; alloc_wtbl_req independently stamps the same
/// peer WCID in its nested request header. Remaining TLV bytes stay exact.
fn link_headers() -> Result<(), &'static str> {
    use crate::mt7921::vif_slots::{on_bss, Link, Vif};
    let request = super::super::ba::Request::parse(&request_frame(3, 10, 32, 0), 64)
        .ok_or("ADDBA request")?;
    let group = Link::new(Vif::new(1).map_err(|_| "vif")?, 2).map_err(|_| "link")?;
    let originator = super::super::tx_ba::Agreement::default();
    for enable in [false, true] {
        for (home, link) in [
            (
                request.station(Link::HOME, enable),
                request.station(group, enable),
            ),
            (
                originator.station(Link::HOME, enable),
                originator.station(group, enable),
            ),
        ] {
            if home[..8] != [0, 1, 1, 0, 1, 0, 0, 0]
                || link[..8] != [1, 2, 1, 0, 1, 1, 0, 0]
                || home[8..] != link[8..]
            {
                return Err("per-link BA STA_REC header");
            }
        }
        for (vif, peer) in [(1, 2), (3, 14)] {
            let link =
                Link::new(Vif::new(vif).map_err(|_| "BA vif")?, peer).map_err(|_| "BA peer")?;
            for (home, actual, recipient) in [
                (
                    request.wtbl(Link::HOME, AP, enable),
                    request.wtbl(link, AP, enable),
                    true,
                ),
                (
                    originator.wtbl(Link::HOME, enable),
                    originator.wtbl(link, enable),
                    false,
                ),
            ] {
                // Linux alloc_sta_req + alloc_wtbl_req use the same wcid;
                // WTBL_SET2, one nested WTBL_BA. HOME remains WCID1.
                let mut expected = [
                    vif, peer, 1, 0, 1, vif, 0, 0, 13, 0, 40, 0, peer, 2, 1, 0, 0, 0, 0, 0, 8, 0,
                    28, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                ];
                if recipient {
                    expected[24] = 3;
                    expected[25] = 2;
                    expected[32] = if enable { 32 } else { 0 };
                    expected[34..40].copy_from_slice(&AP);
                    expected[40] = 3;
                    expected[42] = 1;
                } else {
                    expected[30] = u8::from(enable);
                }
                if actual != expected || home[12..16] != [1, 2, 1, 0] {
                    return Err("literal non-home TX/RX WTBL outer/nested peer or BA fields");
                }
                let mut expected_home = expected;
                expected_home[0] = 0;
                expected_home[1] = 1;
                expected_home[5] = 0;
                expected_home[12] = 1;
                if home != expected_home {
                    return Err("HOME TX/RX WTBL bytes changed");
                }
            }
        }
    }
    let rlm = [0x5a; 20];
    if on_bss(Vif::HOME, [0; 20]) != [0; 20]
        || on_bss(Vif::new(2).map_err(|_| "vif")?, rlm)[..2] != [2, 0x5a]
    {
        return Err("BSS_INFO bss_idx header");
    }
    Ok(())
}
fn mt76_p2p_link_ba_and_bss_headers_match_connac2() -> TestResult {
    link_headers().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/rx_ba",
    mt76_p2p_link_ba_and_bss_headers_match_connac2
);
