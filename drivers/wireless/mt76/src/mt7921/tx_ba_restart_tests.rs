// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/mediatek/mt76/. See LICENSES.md.

//! Genuine MLME/RSNA, native receipt ownership and a real user-packet sample.
use super::*;
use crate::mt7921::association::Security;
use alloc::boxed::Box;
#[inline(never)]
fn joined(secure: bool) -> Result<NativeSession, &'static str> {
    let (mut session, bss) = super::ht20_tests::prepared(6, secure);
    run(Box::pin(session.associate_station(
        &bss,
        b"narf",
        if secure {
            Security::Wpa2Psk { psk: [0x55; 32] }
        } else {
            Security::Open
        },
        test_permission(),
        &[],
    )))
    .map_err(|_| "restart genuine station")?;
    session.backend.tx_ba_offer = Some((64, 0));
    // Model variant3 offers the peer's A-MSDU-in-A-MPDU capability.
    // The default offer legitimately clears it and must suppress A-MSDU.
    session.backend.tx_ba_fault = 3;
    Ok(session)
}
fn frame(tid: u8) -> Vec<u8> {
    let mut frame = vec![0x63; 60];
    frame[..6].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
    frame[6..12].copy_from_slice(&[2, 0x11, 0x22, 0x33, 0x44, 0x55]);
    frame[12..14].copy_from_slice(&[0x88, 0x47]);
    frame[14..18].copy_from_slice(&(u32::from(tid) << 9).to_be_bytes());
    frame
}
fn txs(pid: u8, tid: u8, sn: u16) -> Vec<u8> {
    [
        40u32, // RXD0: length 40, PKT_TYPE_TXS (0) in bits 31:27
        0,
        u32::from(tid) << 26 | 1 << 15,
        u32::from(sn) << 20,
        1 << 16,
        u32::from(pid) << 24,
        0,
        0,
        0,
        0,
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect()
}
/// The answer to a request comes in with the packets, and takes effect in the
/// control pass after that.
fn settle(session: &mut NativeSession) -> Result<(), &'static str> {
    let step = session
        .step_network(None)
        .map_err(|_| "packet step for an answer")?;
    if !step.received.is_empty() {
        return Err("an answer was taken for data");
    }
    run(Box::pin(session.service_keys())).map_err(|_| "control pass for an answer")
}
/// A downlink frame that is not in any session's order.
fn downlink(sequence: u16) -> Vec<u8> {
    let mut f = vec![0; 24];
    f[..2].copy_from_slice(&[8, 2]);
    f[4..10].copy_from_slice(&[2, 0x11, 0x22, 0x33, 0x44, 0x55]);
    f[10..16].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
    f[16..22].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
    f[22..24].copy_from_slice(&(sequence << 4).to_le_bytes());
    f.extend_from_slice(&[0xaa, 0xaa, 3, 0, 0, 0, 8, 0, 1, 2, 3]);
    descriptor(&f)
}
fn restart() -> Result<(), &'static str> {
    for secure in [false, true] {
        for tid in 0..8 {
            let mut session = joined(secure)?;
            let epoch = session.receive_epoch;
            let other = (tid + 1) % 8;
            let had_ba = tid % 2 == 0;
            if had_ba && run(session.negotiate_transmit_ba_tid(tid)) != Ok(true)
                || run(session.negotiate_transmit_ba_tid(other)) != Ok(true)
            {
                return Err("restart initial independent BA fixture");
            }
            run(session.send_ethernet(&frame(tid))).map_err(|_| "real midstream data")?;
            if run(session.negotiate_transmit_ba_tid(tid)) != Err(Error::Busy) {
                return Err("fresh API bypassed used native sequence");
            }
            session.backend.tx_stall = true;
            session
                .start_ethernet(&frame(tid))
                .map_err(|_| "older pending native packet")?;
            let before = session.backend.frames.len();
            if run(session.request_transmit_ba_restart_tid(tid)) != Err(Error::Busy)
                || session.backend.frames.len() != before
            {
                return Err("restart sampled before older MAC/FW tokens retired");
            }
            session.backend.tx_stall = false;
            session.poll_data_tx().map_err(|_| "old packet terminal")?;
            let before = session.backend.frames.len();
            run(Box::pin(session.request_transmit_ba_restart_tid(tid)))
                .map_err(|_| "request retained midstream restart")?;
            let retiring = if had_ba { 3 } else { 0 };
            if session.backend.frames.len() != before + retiring
                || session.station.tx_ba.active_tid(tid)
                || !session.station.tx_ba.active_tid(other)
                || session.backend.tx_ba_native_tids & (1 << tid) != 0
                || session.receive_current(epoch) != Ok(true)
            {
                return Err("restart did not retire only the old target agreement");
            }
            let before = session.backend.frames.len();
            run(Box::pin(session.service_keys())).map_err(|_| "waiting for a true user packet")?;
            if session.backend.frames.len() != before || session.station.tx_restart.is_none() {
                return Err("restart invented RF traffic or guessed an SN without a packet");
            }
            run(session.send_ethernet(&frame(other)))
                .map_err(|_| "other TID remains independent")?;
            if session.backend.data_amsdu.last() != Some(&true) {
                return Err("restart suppressed another TID's TX A-MSDU");
            }
            run(session.send_ethernet(&frame(tid)))
                .map_err(|_| "true user MSDU sequence sample")?;
            let header = session
                .backend
                .data_headers
                .last()
                .ok_or("sample descriptor")?;
            if header[20..24] != [3, 4, 0, 0]
                || session.backend.data_aggregation.last() != Some(&false)
                || session.backend.data_amsdu.last() != Some(&false)
            {
                return Err("sample did not isolate HOST TXS/non-BA/non-AMSDU to the real packet");
            }
            let before = session.backend.frames.len();
            run(Box::pin(session.service_keys()))
                .map_err(|_| "terminal packet still awaiting TXS")?;
            if session.start_ethernet(&frame(tid)) != Err(Error::Busy)
                || session.backend.frames.len() != before
                || session.station.tx_ba.active_tid(tid)
            {
                return Err("TX_FREE/DMA alone resumed target data or BA");
            }
            let observed = if tid % 2 == 0 { 4095 } else { 0x5fd };
            let next = (observed + 1) & 4095;
            session.backend.tx_status.push_back(txs(3, tid, observed));
            run(Box::pin(session.service_keys())).map_err(|_| "native SN-based ADDBA restart")?;
            settle(&mut session)?;
            if !session.station.tx_ba.active_tid(tid)
                || !session.station.tx_ba.active_tid(other)
                || session.station.tx_restart.is_some()
                || session.receive_epoch != epoch
                || session.receive_current(epoch) != Ok(true)
            {
                return Err("restart lost peer/port/epoch or independent agreement");
            }
            let frames = &session.backend.frames[before..];
            if frames.len() != 3
                || frames[0].1[24..26] != [3, 0]
                || frames[0].1[26] != if had_ba { 2 } else { 1 }
                || frames[0].1[31..33] != (next << 4).to_le_bytes()
                || frames[1].1[76..78] != [0, 0]
            {
                return Err("ADDBA did not bind sampled SN+1/dialog or guessed native WTBL SN");
            }
            run(session.send_ethernet(&frame(tid)))
                .map_err(|_| "post-restart genuine aggregate")?;
            if session.backend.data_aggregation.last() != Some(&true)
                || session.backend.data_amsdu.last() != Some(&true)
            {
                return Err(
                    "completed midstream restart did not restore native aggregate eligibility",
                );
            }
        }
    }
    Ok(())
}
/// `mt76_connac2_tx_check_aggr` and `ieee80211_start_tx_ba_session`: traffic
/// starts a session per TID, and a request that fails is repeated.
fn on_traffic() -> Result<(), &'static str> {
    let mut session = joined(false)?;
    session.station.tx_ba_on_traffic = true;
    if session.start_ethernet(&frame(2)) != Err(Error::Busy) || !session.keys_pending() {
        return Err("the first frame of a TID did not ask for a session");
    }
    run(Box::pin(session.service_keys())).map_err(|_| "request on traffic")?;
    settle(&mut session)?;
    if !session.station.tx_ba.active_tid(2)
        || session.station.tx_ba.active_tid(0)
        || session.keys_pending()
    {
        return Err("traffic did not start the session of its own TID");
    }
    run(session.send_ethernet(&frame(2))).map_err(|_| "data of a started session")?;
    if session.backend.data_aggregation.last() != Some(&true) {
        return Err("data of a started session was not aggregated");
    }
    // No answer. Only the frames of the TID wait for it (`ieee80211_agg_stop_txq`).
    session.backend.tx_ba_offer = None;
    let step = session
        .step_network(Some(&frame(4)))
        .map_err(|_| "first frame of another TID")?;
    if step.transmitted || !step.again {
        return Err("another TID did not ask for its own session");
    }
    // Without an ACK either: mac80211 ignores the status of the request.
    session.backend.unacked_status.push_back(1);
    run(Box::pin(session.service_keys())).map_err(|_| "request without an answer")?;
    let sent = session.backend.data_tids.len();
    let second = {
        let mut frame = frame(4);
        frame[59] = 0x64;
        frame
    };
    for (n, bytes) in [&frame(4), &second, &frame(5)].into_iter().enumerate() {
        session.backend.packets.push_back(downlink(n as u16));
        let step = session
            .step_network(Some(bytes))
            .map_err(|_| "step during the wait for an answer")?;
        if !step.transmitted
            || step.received.len() != 1
            || session.backend.data_tids.len() != sent + usize::from(n == 2)
        {
            return Err("the wait for an answer held back more than the frames of its TID");
        }
        session.poll_data_tx().map_err(|_| "data of another TID")?;
        run(Box::pin(session.service_keys())).map_err(|_| "control pass during the wait")?;
    }
    if session.backend.data_tids.last() != Some(&5)
        || session.backend.data_aggregation.last() != Some(&false)
        || session.keys_pending()
        || session
            .service_deadline()
            .is_none_or(|at| at > session.backend.now_ns() + 1_000_000_000)
    {
        return Err("the wait for an answer has no end or stopped the other TIDs");
    }
    // `ADDBA_RESP_INTERVAL` later the request ends with a DELBA. One of the
    // frames that waited goes out in order, then the next one asks again.
    let ticks = session.backend.ticks.get();
    session.backend.ticks.set(ticks + 1_000_000_000);
    if !session.keys_pending() {
        return Err("an unanswered request never ends");
    }
    let before = session.backend.frames.len();
    run(Box::pin(session.service_keys())).map_err(|_| "end of an unanswered request")?;
    if session.station.tx_ba.active_tid(4)
        || !matches!(session.state, State::Associated { .. })
        || session.backend.frames.len() != before + 1
        || session.backend.frames[before].1.get(24..30) != Some(&[3, 2, 0, 0x48, 37, 0][..])
    {
        return Err("a request without an answer started a session or ended the link");
    }
    let step = session
        .step_network(None)
        .map_err(|_| "frames that waited")?;
    if !step.again
        || session.backend.frames.last().map(|(_, bytes)| bytes) != Some(&frame(4))
        || session.station.tx_ba_wanted != Some(4)
    {
        return Err("a failed request lost a frame, changed their order or was not repeated");
    }
    session.poll_data_tx().map_err(|_| "first frame's status")?;
    // The next request needs the sequence number that the hardware uses.
    session.station.tx_ba_on_traffic = false;
    session.station.tx_ba_wanted = None;
    session
        .step_network(None)
        .map_err(|_| "last frame that waited")?;
    session.poll_data_tx().map_err(|_| "last frame's status")?;
    if session.backend.frames.last().map(|(_, bytes)| bytes) != Some(&second)
        || !session.station.tx_ba_waiting.is_empty()
    {
        return Err("a frame that waited for an answer was lost");
    }
    session.station.tx_ba_on_traffic = true;
    // After four requests in a row the TID waits 15 seconds.
    let now = session.backend.now_ns();
    let agreement = session.station.tx_ba.get_mut(4).map_err(|_| "TID 4")?;
    while agreement.may_request(now) {
        agreement.count_request(now);
    }
    if agreement.may_request(now + 14_999_999_999) || !agreement.may_request(now + 15_000_000_000) {
        return Err("the pause after a burst of requests is not 15 seconds");
    }
    for _ in 0..12 {
        agreement.count_request(now);
    }
    if agreement.may_request(u64::MAX) {
        return Err("requests without success never end");
    }
    session.station.tx_ba_wanted = None;
    run(session.send_ethernet(&frame(4))).map_err(|_| "data without a session")?;
    Ok(())
}
fn mt76_traffic_starts_an_originator_session_per_tid_and_repeats_it() -> TestResult {
    on_traffic().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/tx_ba",
    mt76_traffic_starts_an_originator_session_per_tid_and_repeats_it
);
fn mt76_midstream_restart_uses_real_native_sequence_all_tids_without_invented_packets() -> TestResult
{
    restart().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/tx_ba",
    mt76_midstream_restart_uses_real_native_sequence_all_tids_without_invented_packets
);

fn errors() -> Result<(), &'static str> {
    // A status that is there counts, however late the station looks at it.
    {
        let mut session = joined(true)?;
        run(session.send_ethernet(&frame(3))).map_err(|_| "traffic before a late look")?;
        run(Box::pin(session.request_transmit_ba_restart_tid(3)))
            .map_err(|_| "sample request before a late look")?;
        run(session.send_ethernet(&frame(3))).map_err(|_| "sample before a late look")?;
        let ticks = session.backend.ticks.get();
        session.backend.ticks.set(ticks + 3_000_000_000);
        session.backend.tx_status.push_back(txs(3, 3, 123));
        run(Box::pin(session.service_keys())).map_err(|_| "late look at a status")?;
        settle(&mut session)?;
        if !session.station.tx_ba.active_tid(3) {
            return Err("a status that was there cost the session");
        }
    }
    for timeout in [false, true] {
        let mut session = joined(true)?;
        let epoch = session.receive_epoch;
        run(session.send_ethernet(&frame(3))).map_err(|_| "error pre-restart traffic")?;
        run(Box::pin(session.request_transmit_ba_restart_tid(3)))
            .map_err(|_| "error sample request")?;
        run(session.send_ethernet(&frame(3))).map_err(|_| "error actual sample packet")?;
        if timeout {
            session
                .backend
                .ticks
                .set(session.backend.ticks.get() + 3_000_000_000);
        } else {
            session.backend.tx_status.push_back(txs(3, 2, 123));
        }
        let result = run(Box::pin(session.service_keys()));
        if timeout {
            // A lost TX status costs the session, not the link (mt76
            // `mt76_tx_status_skb_get`, `MT_TX_STATUS_SKB_TIMEOUT`).
            if result != Ok(())
                || !matches!(session.state, State::Associated { .. })
                || session.station.tx_restart.is_some()
                || session.station.tx_ba.active_tid(3)
            {
                return Err("a missing TXS ended the link or invented a sequence");
            }
        } else if result != Err(Error::MalformedEvent)
            || !matches!(session.state, State::Failed { .. })
            || session.receive_current(epoch) != Ok(false)
            || session.backend.receive_open
        {
            return Err("missing/wrong TXS reused a native sequence or station port");
        }
        session
            .backend
            .arm_transmit_sequence(3)
            .map_err(|_| "quarantined old PID leaves another free PID")?;
        if session.backend.sequence.pid(3) != Ok(Some(4)) {
            return Err("ambiguous/cancelled native PID reused without full reset");
        }
    }
    let mut session = joined(false)?;
    run(session.negotiate_transmit_ba_tid(0)).map_err(|_| "cancel old BA")?;
    session.backend.tx_stall_after = Some(session.backend.frames.len() + 1);
    let mut future = Box::pin(session.request_transmit_ba_restart_tid(0));
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..10 {
        if future.as_mut().poll(&mut cx).is_ready() {
            return Err("cancelled old-BA retirement did not hold native command");
        }
    }
    drop(future);
    if session.state != State::Running(Stage::StaRecord)
        || !session.backend.owner.published
        || session.receive_ethernet() != Err(Error::Busy)
    {
        return Err("cancelled restart exposed Associated or lost DMA ownership");
    }
    Ok(())
}
fn mt76_midstream_restart_missing_wrong_status_and_cancelled_commands_keep_owner_closed(
) -> TestResult {
    errors().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/tx_ba",
    mt76_midstream_restart_missing_wrong_status_and_cancelled_commands_keep_owner_closed
);

fn final_fragment() -> Result<(), &'static str> {
    let mut session = joined(true)?;
    run(session.send_ethernet(&frame(5))).map_err(|_| "fragment restart midstream")?;
    run(Box::pin(session.request_transmit_ba_restart_tid(5)))
        .map_err(|_| "fragment restart request")?;
    session.frag_threshold = 256;
    let mut packet = frame(5);
    packet.resize(714, 0x71);
    let before = session.backend.frames.len();
    run(Box::pin(session.send_ethernet(&packet)))
        .map_err(|_| "async whole fragmented user MSDU")?;
    let fragments = &session.backend.frames[before..];
    if fragments.len() != 4
        || !session.station.tx_fragments.is_empty()
        || !session.data_pending.is_empty()
        || !session
            .station
            .tx_restart
            .is_some_and(|request| request.waiting_receipt())
    {
        return Err("async fragmented MSDU returned before final real native token");
    }
    let headers = &session.backend.data_headers[session.backend.data_headers.len() - 4..];
    if headers[..3]
        .iter()
        .any(|header| header[20..24] != [1, 0, 0, 0])
        || headers[3][20..24] != [3, 4, 0, 0]
        || fragments[3].1[1] & 4 != 0
        || fragments[3].1[22] != 3
    {
        return Err("sample did not bind only the final true user fragment");
    }
    session.backend.tx_status.push_back(txs(3, 5, 0x73));
    run(Box::pin(session.service_keys())).map_err(|_| "fragment actual SN ADDBA")?;
    settle(&mut session)?;
    if !session.station.tx_ba.active_tid(5) {
        return Err("final-fragment native sequence did not activate BA");
    }
    Ok(())
}
fn mt76_restart_samples_final_real_fragment_and_async_send_drains_whole_msdu() -> TestResult {
    final_fragment().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/mt7921/tx_ba",
    mt76_restart_samples_final_real_fragment_and_async_send_drains_whole_msdu
);
