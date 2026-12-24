// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtw89/. See LICENSES.md.

//! Steady receive traffic through the retained station: what a step hands up,
//! what stays in the ring and what a full queue does to the connection.
use super::*;
use crate::rtw89::station::{INCOMING_MAX, MGMT_OUT, RX_POLL_BUDGET};

fn ethernet(tag: u16) -> Vec<u8> {
    let mut frame = OWN.to_vec();
    frame.extend_from_slice(&AP);
    frame.extend_from_slice(&[0x88, 0xb5]);
    frame.extend_from_slice(&tag.to_be_bytes());
    frame.resize(60, 0);
    frame
}
/// Put `count` numbered downlink frames in the ring.
fn traffic(h: &Harness, count: usize) -> Result<Vec<Vec<u8>>, &'static str> {
    let mut frames = Vec::new();
    for tag in 0..count {
        let frame = ethernet(tag as u16);
        let wire = h.peer.lock().downlink(&frame)?;
        h.model(|io| io.packets.inject(&wire))
            .map_err(|_| "native receive descriptor")?;
        frames.push(frame);
    }
    Ok(frames)
}
fn joined(h: &Harness) -> Result<(), &'static str> {
    h.join().map_err(|_| "receive fixture association")?;
    h.pump();
    let _ = h.received();
    Ok(())
}
fn held(h: &Harness) -> bool {
    h.model(|io| io.packets.controls.held.load(Ordering::Acquire))
}
fn release(h: &Harness) {
    h.peer.lock().hold_data = false;
    h.model(|io| io.packets.controls.release.store(true, Ordering::Release));
}
/// One worker pass. False when it goes to sleep.
fn runs_on(h: &Harness) -> bool {
    let mut service = Box::pin(h.device.service_once());
    let mut cx = Context::from_waker(Waker::noop());
    (0..16).any(|_| service.as_mut().poll(&mut cx).is_ready())
}

/// A step hands up the frames it read although more are waiting, and the
/// worker goes on at once: input that is left raises no interrupt.
fn busy_ring() -> Result<(), &'static str> {
    let h = Harness::new(false);
    joined(&h)?;
    let expected = traffic(&h, 5 * RX_POLL_BUDGET + 6)?;
    let mut drained = Vec::new();
    for step in 1..=3 {
        h.device.drain();
        drained.extend(h.received());
        if drained.len() != step * RX_POLL_BUDGET {
            return Err("a step held back frames because the ring was busy");
        }
    }
    for _ in 0..3 {
        if !runs_on(&h) {
            return Err("the worker waited with input left in the ring");
        }
    }
    drained.extend(h.received());
    if drained != expected || h.device.closed() {
        return Err("steady traffic was lost, reordered or ended the connection");
    }
    Ok(())
}
fn smoke_rtw8852b_receive_busy_ring_delivers_every_step() -> TestResult {
    busy_ring().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/rtw89/receive",
    smoke_rtw8852b_receive_busy_ring_delivers_every_step
);

static DELIVERED: IrqSafeSpinLock<Vec<Vec<u8>>> = IrqSafeSpinLock::new(Vec::new());
/// A receive handler that drains again, as a socket wait on another CPU can
/// while the worker still delivers its batch.
fn second_caller(name: &str, frame: &mut [u8]) {
    if name.starts_with("r89-source") {
        DELIVERED.lock().push(frame.to_vec());
        drain();
    }
}
/// A second caller does not deliver a later batch into the middle of this one.
fn two_callers() -> Result<(), &'static str> {
    let h = Harness::new(false);
    joined(&h)?;
    let expected = traffic(&h, 3 * RX_POLL_BUDGET)?;
    DELIVERED.lock().clear();
    narf_net::iface::install_rx_handler(second_caller);
    while h.device.drain() {}
    narf_net::iface::install_rx_handler(narf_net::tcp_stack::rx_handler);
    let delivered = core::mem::take(&mut *DELIVERED.lock());
    if delivered != expected || h.device.closed() {
        return Err("a later batch was delivered before the end of an earlier one");
    }
    Ok(())
}
fn smoke_rtw8852b_receive_two_callers_deliver_in_order() -> TestResult {
    two_callers().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/rtw89/receive",
    smoke_rtw8852b_receive_two_callers_deliver_in_order
);

struct Wakes(AtomicU64);
impl alloc::task::Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }
}
type Worker = core::pin::Pin<Box<dyn Future<Output = ()> + Send>>;
/// A worker that waits for the end of a delivery.
static WAITING: IrqSafeSpinLock<Option<(Worker, Arc<Wakes>)>> = IrqSafeSpinLock::new(None);
/// A receive handler that polls the worker during the delivery.
fn worker_beside(name: &str, _: &mut [u8]) {
    if !name.starts_with("r89-source") || WAITING.lock().is_some() {
        return;
    }
    let Some(device) = ACTIVE_TEST.lock().clone() else {
        return;
    };
    let mut worker: Worker = Box::pin(async move { device.service_once().await });
    let wakes = Arc::new(Wakes(AtomicU64::new(0)));
    let waker = Waker::from(wakes.clone());
    let polled = worker.as_mut().poll(&mut Context::from_waker(&waker));
    if polled.is_pending() && wakes.0.load(Ordering::Acquire) == 0 {
        *WAITING.lock() = Some((worker, wakes));
    }
}
/// The worker neither runs on while another caller delivers nor misses the
/// input that one leaves.
fn worker_waits() -> Result<(), &'static str> {
    let h = Harness::new(false);
    joined(&h)?;
    let expected = traffic(&h, RX_POLL_BUDGET + 6)?;
    WAITING.lock().take();
    narf_net::iface::install_rx_handler(worker_beside);
    h.device.drain();
    narf_net::iface::install_rx_handler(narf_net::tcp_stack::rx_handler);
    let (mut worker, wakes) = WAITING
        .lock()
        .take()
        .ok_or("the worker ran on during a delivery by another caller")?;
    // The timer that bounds the wait may have woken it as well.
    if wakes.0.load(Ordering::Acquire) == 0 {
        return Err("the end of the delivery did not wake the worker");
    }
    let mut cx = Context::from_waker(Waker::noop());
    if !(0..16).any(|_| worker.as_mut().poll(&mut cx).is_ready()) {
        return Err("the worker waited with input left in the ring");
    }
    if h.received() != expected || h.device.closed() {
        return Err("input left by another caller was not worked off");
    }
    Ok(())
}
fn smoke_rtw8852b_receive_worker_waits_for_another_caller() -> TestResult {
    worker_waits().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/rtw89/receive",
    smoke_rtw8852b_receive_worker_waits_for_another_caller
);

/// Data in flight does not hold received frames back. A key reply in flight
/// does: the ring is still read for its release, so what does not fit is
/// dropped, and the connection survives.
fn frame_in_flight() -> Result<(), &'static str> {
    let h = Harness::new(false);
    joined(&h)?;
    h.peer.lock().hold_data = true;
    let uplink = udp_ipv4(
        AP,
        OWN,
        h.plan.lease_ip,
        h.plan.server_ip,
        45100,
        9,
        b"held",
    );
    narf_net::iface::send_on(h.device.name(), &uplink).map_err(|_| "uplink enqueue")?;
    h.pump();
    if !held(&h) {
        return Err("uplink data was not held in flight");
    }
    let expected = traffic(&h, 2 * RX_POLL_BUDGET + 6)?;
    h.pump();
    if h.received() != expected {
        return Err("received frames waited for uplink data in flight");
    }
    // The answers wait for the data in flight, and only so many are kept.
    for _ in 0..4 * MGMT_OUT {
        h.model(|io| io.packets.inject(&addba_request(0, 64, 0)))
            .map_err(|_| "ADDBA descriptor")?;
    }
    h.pump();
    release(&h);
    for _ in 0..4 {
        h.pump();
    }
    if h.device.closed() {
        return Err("uplink release ended the connection");
    }
    if h.peer.lock().actions.len() != MGMT_OUT {
        return Err("the queue of ADDBA responses has no bound");
    }
    // The fixtures allow one live interface at a time.
    drop(h);

    let h = Harness::new(true);
    joined(&h)?;
    h.peer.lock().hold_data = true;
    start_rekey(&h)?;
    h.pump();
    if !held(&h) {
        return Err("rekey message 2 was not held in flight");
    }
    let expected = traffic(&h, INCOMING_MAX + 2 * RX_POLL_BUDGET)?;
    h.pump();
    if !h.received().is_empty() || h.device.closed() {
        return Err("a held key reply let data past it or ended the connection");
    }
    release(&h);
    h.pump();
    if h.received() != expected[..INCOMING_MAX] || h.device.closed() {
        return Err("frames queued behind a key reply were lost or ended the connection");
    }
    Ok(())
}
/// Message 1 of a pairwise rekey.
fn start_rekey(h: &Harness) -> Result<(), &'static str> {
    use narf_wireless::eapol::{KI_KEY_ACK, KI_KEY_TYPE_PAIRWISE, KI_VERSION_HMAC_SHA1_AES};
    let mut m1 = KeyFrame::empty(16);
    m1.key_information = KI_KEY_TYPE_PAIRWISE | KI_KEY_ACK | KI_VERSION_HMAC_SHA1_AES;
    m1.key_length = 16;
    m1.replay_counter = 3;
    m1.key_nonce = [0xbb; 32];
    let mut rekey = OWN.to_vec();
    rekey.extend_from_slice(&AP);
    rekey.extend_from_slice(&[0x88, 0x8e]);
    rekey.extend_from_slice(&m1.into_eapol());
    let wire = h.peer.lock().downlink(&rekey)?;
    h.model(|io| io.packets.inject(&wire))
        .map_err(|_| "rekey message 1 descriptor")
}
/// `rtw89_pci_tx_status` reports a frame without an ACK. mac80211 does nothing
/// about a key reply then: the access point has it, or repeats its message.
fn unacknowledged() -> Result<(), &'static str> {
    let h = Harness::new(true);
    joined(&h)?;
    h.model(|io| io.packets.controls.nack.store(true, Ordering::Release));
    start_rekey(&h)?;
    h.pump();
    if h.model(|io| io.packets.controls.nack.load(Ordering::Acquire)) || h.device.closed() {
        return Err("a key reply without an ACK was not sent or ended the connection");
    }
    let expected = traffic(&h, 3)?;
    h.pump();
    if h.received() != expected || h.device.closed() {
        return Err("no data after a key reply without an ACK");
    }
    Ok(())
}
fn smoke_rtw8852b_receive_unacknowledged_key_reply_keeps_the_connection() -> TestResult {
    unacknowledged().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/rtw89/receive",
    smoke_rtw8852b_receive_unacknowledged_key_reply_keeps_the_connection
);
fn smoke_rtw8852b_receive_frame_in_flight_keeps_the_connection() -> TestResult {
    frame_in_flight().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/rtw89/receive",
    smoke_rtw8852b_receive_frame_in_flight_keeps_the_connection
);

/// Traffic that never lets the ring run empty does not hold back a key reply's
/// commit: after 256 more frames all that came before its receipt is read.
fn reply_on_a_busy_ring() -> Result<(), &'static str> {
    let h = Harness::new(true);
    joined(&h)?;
    start_rekey(&h)?;
    // More than a step reads.
    traffic(&h, 8)?;
    for _ in 0..2 {
        traffic(&h, RX_POLL_BUDGET)?;
        h.device.drain();
    }
    let _ = h.received();
    for _ in 0..12 {
        traffic(&h, RX_POLL_BUDGET)?;
        h.device.drain();
    }
    if h.received().is_empty() || h.device.closed() {
        return Err("a busy ring held the receive path behind a key reply");
    }
    Ok(())
}
fn smoke_rtw8852b_receive_busy_ring_commits_the_key_reply() -> TestResult {
    reply_on_a_busy_ring().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/rtw89/receive",
    smoke_rtw8852b_receive_busy_ring_commits_the_key_reply
);

/// The reorder buffer can release a whole window at once, onto frames that are
/// already queued or for several TIDs together. All of it is delivered.
fn reorder_release() -> Result<(), &'static str> {
    const RATES: [u8; 12] = [0x82, 4, 11, 22, 12, 18, 24, 36, 48, 72, 96, 108];
    let h = Harness::build(false, true, false, Some(&RATES), true);
    joined(&h)?;
    for tid in 0..3 {
        h.model(|io| io.packets.inject(&addba_request(tid, 64, 0)))
            .map_err(|_| "ADDBA descriptor")?;
        h.pump();
        complete(h.device.apply_edca());
        h.pump();
    }
    let hold = |tid: u8| -> Result<Vec<Vec<u8>>, &'static str> {
        let mut frames = Vec::new();
        for sequence in 1..64u16 {
            let (mut wire, ethernet) = downlink_seq(&h, sequence, sequence as u8)?;
            wire[24] = tid;
            h.model(|io| io.packets.inject_rate(&wire, 0x87))
                .map_err(|_| "held MPDU descriptor")?;
            frames.push(ethernet);
        }
        Ok(frames)
    };
    let window = hold(0)?;
    h.pump();
    if !h.received().is_empty() {
        return Err("MPDUs behind a hole were delivered");
    }
    let mut expected = Vec::new();
    for tag in 0..40u8 {
        let mut frame = vec![0xff; 6];
        frame.extend_from_slice(&AP);
        frame.extend_from_slice(&[0x88, 0xb5, tag]);
        frame.resize(60, 0);
        let mut group = vec![8, 2, 0, 0];
        group.extend_from_slice(&[0xff; 6]);
        group.extend_from_slice(&AP);
        group.extend_from_slice(&AP);
        group.extend_from_slice(&[0, 0, 0xaa, 0xaa, 3, 0, 0, 0]);
        group.extend_from_slice(&frame[12..]);
        h.model(|io| io.packets.inject(&group))
            .map_err(|_| "group frame descriptor")?;
        expected.push(frame);
    }
    let (wire, first) = downlink_seq(&h, 0, 0)?;
    h.model(|io| io.packets.inject_rate(&wire, 0x87))
        .map_err(|_| "missing MPDU descriptor")?;
    expected.push(first);
    expected.extend(window);
    h.pump();
    if h.received() != expected || h.device.closed() {
        return Err("a window released onto queued frames was lost or ended the connection");
    }
    // TID 0 has moved on to sequence 64; TIDs 1 and 2 still miss sequence 0.
    let mut expected = hold(1)?;
    expected.extend(hold(2)?);
    h.pump();
    if !h.received().is_empty() {
        return Err("MPDUs behind a hole were delivered before the timer");
    }
    h.env.clock.fetch_add(100, Ordering::AcqRel);
    // The first pass finds the ring empty and only queues what the timers
    // release. No interrupt announces those frames.
    for _ in 0..3 {
        if !runs_on(&h) {
            return Err("the worker waited with released frames in the queue");
        }
    }
    if h.received() != expected || h.device.closed() {
        return Err("windows released by the timer were lost or ended the connection");
    }
    Ok(())
}
fn smoke_rtw8852b_receive_reorder_release_fits_the_queue() -> TestResult {
    reorder_release().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/rtw89/block_ack",
    smoke_rtw8852b_receive_reorder_release_fits_the_queue
);

/// A protected A-MSDU of two frames as a Block Ack session carries it.
fn ordered_amsdu(
    h: &Harness,
    sequence: u16,
    tag: u16,
) -> Result<(Vec<u8>, Vec<Vec<u8>>), &'static str> {
    let frames = vec![ethernet(tag), ethernet(tag + 1)];
    let mut body = narf_wireless::amsdu::encode(
        &[frames[0].as_slice(), frames[1].as_slice()],
        AP,
        narf_wireless::amsdu::Limit::Ht3839,
    )
    .map_err(|_| "A-MSDU body")?;
    let mut wire = vec![0x88, 0x42, 0, 0];
    wire.extend_from_slice(&OWN);
    wire.extend_from_slice(&AP);
    wire.extend_from_slice(&AP);
    wire.extend_from_slice(&(sequence << 4).to_le_bytes());
    // A-MSDU present, Block Ack policy, TID 0.
    wire.extend_from_slice(&[0xe0, 0]);
    let mut peer = h.peer.lock();
    let key = peer.ap.pairwise_tk().ok_or("AP missing TK")?;
    let body = narf_wireless::ccmp::protect(&Ccm, &wire, &key, peer.pn, 0, 0, false, &mut body)
        .map_err(|_| "A-MSDU CCMP")?;
    peer.pn += 1;
    wire.extend_from_slice(&body);
    Ok((wire, frames))
}
/// Only so many accepted ADDBA requests wait for BA CAM programming and an
/// answer. A DELBA ends its session, but the frames that session has already
/// put in order still go up.
fn session_start_and_end() -> Result<(), &'static str> {
    const RATES: [u8; 12] = [0x82, 4, 11, 22, 12, 18, 24, 36, 48, 72, 96, 108];
    let h = Harness::build(true, true, false, Some(&RATES), true);
    joined(&h)?;
    for n in 0..4 * MGMT_OUT {
        h.model(|io| io.packets.inject(&addba_request((n % 8) as u8, 64, 0)))
            .map_err(|_| "ADDBA descriptor")?;
    }
    h.pump();
    let before = h.peer.lock().actions.len();
    complete(h.device.apply_edca());
    for _ in 0..4 {
        h.pump();
    }
    if h.peer.lock().actions.len() - before != MGMT_OUT {
        return Err("accepted ADDBA requests have no bound of their own");
    }
    let (wire, expected) = ordered_amsdu(&h, 0, 1)?;
    h.model(|io| io.packets.inject_rate(&wire, 0x87))
        .map_err(|_| "A-MSDU descriptor")?;
    let delba = ba_action(&[3, 2, 0x00, 0x08, 1, 0]);
    h.model(|io| io.packets.inject(&delba))
        .map_err(|_| "DELBA descriptor")?;
    h.pump();
    if h.received() != expected {
        return Err("a DELBA took frames that its session had put in order");
    }
    // Without the session such an A-MSDU still goes up. The access point gets
    // one DELBA, reason 38, for it and for all that follow.
    let answers = |h: &Harness| -> usize {
        let delba = [3, 2, 0, 0, 38, 0];
        let peer = h.peer.lock();
        let actions = peer.actions.iter();
        actions.filter(|a| a.get(24..) == Some(&delba[..])).count()
    };
    if answers(&h) != 0 {
        return Err("a DELBA was sent for a session that the access point ended");
    }
    let mut expected = Vec::new();
    for n in 1..3u16 {
        let (wire, frames) = ordered_amsdu(&h, n, 2 * n + 1)?;
        h.model(|io| io.packets.inject_rate(&wire, 0x87))
            .map_err(|_| "A-MSDU descriptor")?;
        expected.extend(frames);
    }
    for _ in 0..3 {
        h.pump();
    }
    complete(h.device.apply_edca());
    if h.received() != expected || answers(&h) != 1 || h.device.closed() {
        return Err("Block Ack policy data without a session was lost or not answered");
    }
    Ok(())
}
fn smoke_rtw8852b_receive_session_start_and_end() -> TestResult {
    session_start_and_end().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/rtw89/block_ack",
    smoke_rtw8852b_receive_session_start_and_end
);

/// `addba_request` with the caller's dialog token and session timeout.
fn addba_token(token: u8, ssn: u16, timeout: u16) -> Vec<u8> {
    let mut frame = addba_request(0, 64, ssn);
    frame[26] = token;
    frame[29..31].copy_from_slice(&timeout.to_le_bytes());
    frame
}
/// A repeated request leaves the session and the frames it holds alone, another
/// token replaces it, and a DELBA also ends one that is not programmed yet.
fn session_repeats() -> Result<(), &'static str> {
    const RATES: [u8; 12] = [0x82, 4, 11, 22, 12, 18, 24, 36, 48, 72, 96, 108];
    let h = Harness::build(false, true, false, Some(&RATES), true);
    joined(&h)?;
    // rtw89_fw_h2c_ba_cam: MAC category, class 0xc, function 0, two words.
    let cams = || -> usize {
        h.model(|io| {
            let packets = io.control.packets();
            let cam = |p: &&Vec<u8>| p.len() == 16 && p[..2] == [0x31, 0];
            packets.iter().filter(cam).count()
        })
    };
    // The answer's token and status, and how many BA CAM commands it took.
    let ask = |frame: &[u8]| -> Result<(Vec<u8>, usize), &'static str> {
        let (before, actions) = (cams(), h.peer.lock().actions.len());
        h.model(|io| io.packets.inject(frame))
            .map_err(|_| "ADDBA descriptor")?;
        h.pump();
        complete(h.device.apply_edca());
        h.pump();
        let answers = h.peer.lock().actions[actions..].to_vec();
        let [answer] = answers.as_slice() else {
            return Err("an ADDBA request got no answer, or more than one");
        };
        let answer = answer.get(26..29).ok_or("short ADDBA response")?.to_vec();
        Ok((answer, cams() - before))
    };
    if ask(&addba_token(1, 0, 0))? != (vec![1, 0, 0], 1) {
        return Err("the first request did not start a session");
    }
    let (wire, held) = downlink_seq(&h, 1, 1)?;
    h.model(|io| io.packets.inject_rate(&wire, 0x87))
        .map_err(|_| "held MPDU descriptor")?;
    h.pump();
    if ask(&addba_token(1, 0, 0))? != (vec![1, 0, 0], 0)
        || ask(&addba_token(1, 0, 500))? != (vec![1, 37, 0], 0)
        || !h.received().is_empty()
    {
        return Err("a repeated request changed the session or got another answer");
    }
    let (wire, first) = downlink_seq(&h, 0, 0)?;
    h.model(|io| io.packets.inject_rate(&wire, 0x87))
        .map_err(|_| "missing MPDU descriptor")?;
    h.pump();
    if h.received() != vec![first, held] {
        return Err("a repeated request lost the frames that the session held");
    }
    // Stop and start: the TID keeps one BA CAM entry.
    if ask(&addba_token(2, 100, 0))? != (vec![2, 0, 0], 2) {
        return Err("a request with a new token did not replace the session");
    }
    let (before, actions) = (cams(), h.peer.lock().actions.len());
    let delba = ba_action(&[3, 2, 0x00, 0x08, 1, 0]);
    for frame in [&delba, &addba_token(3, 0, 0), &delba] {
        h.model(|io| io.packets.inject(frame))
            .map_err(|_| "Block Ack descriptor")?;
    }
    h.pump();
    complete(h.device.apply_edca());
    h.pump();
    // Only the old session's entry is cleared; nothing is started or answered.
    if cams() != before + 1 || h.peer.lock().actions.len() != actions || h.device.closed() {
        return Err("a DELBA did not end a session that waited for its programming");
    }
    // A BlockAckReq without a session gets one DELBA, reason 38.
    let mut bar = vec![0x84, 0, 0, 0];
    bar.extend_from_slice(&OWN);
    bar.extend_from_slice(&AP);
    bar.extend_from_slice(&[4, 0x30, 0, 0]);
    for _ in 0..2 {
        h.model(|io| io.packets.inject(&bar))
            .map_err(|_| "BAR descriptor")?;
        h.pump();
        h.pump();
    }
    let answers = h.peer.lock().actions[actions..].to_vec();
    if answers.len() != 1 || answers[0].get(24..) != Some(&[3, 2, 0, 0x30, 38, 0][..]) {
        return Err("a BlockAckReq without a session was not refused once");
    }
    // A fragmented frame ends the session and is lost; the next one passes.
    if ask(&addba_token(4, 0, 0))? != (vec![4, 0, 0], 1) {
        return Err("no session after the refusals");
    }
    let actions = h.peer.lock().actions.len();
    for sequence in 0..2 {
        let (wire, whole) = downlink_seq(&h, sequence, 7)?;
        let (mut first, mut last) = (wire[..46].to_vec(), wire[..26].to_vec());
        first[1] |= 4;
        last[22] |= 1;
        last.extend_from_slice(&wire[46..]);
        for part in [&first, &last] {
            h.model(|io| io.packets.inject(part))
                .map_err(|_| "fragment descriptor")?;
        }
        h.pump();
        complete(h.device.apply_edca());
        let expected = if sequence == 0 {
            Vec::new()
        } else {
            vec![whole]
        };
        if h.received() != expected || h.device.closed() {
            return Err("fragments and the session did not behave as in mac80211");
        }
    }
    h.pump();
    let answers = h.peer.lock().actions[actions..].to_vec();
    if answers.len() != 1 || answers[0].get(24..) != Some(&[3, 2, 0, 0, 38, 0][..]) {
        return Err("a fragment did not end its session with one DELBA");
    }
    Ok(())
}
fn smoke_rtw8852b_receive_session_repeats_and_refusals() -> TestResult {
    session_repeats().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/rtw89/block_ack",
    smoke_rtw8852b_receive_session_repeats_and_refusals
);

/// The DELBA of an ended session that is still to be sent does not go out ahead
/// of the answer that starts the next one: the access point would end that.
fn unsent_delba() -> Result<(), &'static str> {
    const RATES: [u8; 12] = [0x82, 4, 11, 22, 12, 18, 24, 36, 48, 72, 96, 108];
    let h = Harness::build(false, true, false, Some(&RATES), true);
    joined(&h)?;
    let ask = |token: u8| -> Result<(), &'static str> {
        h.model(|io| io.packets.inject(&addba_token(token, 0, 0)))
            .map_err(|_| "ADDBA descriptor")?;
        h.pump();
        complete(h.device.apply_edca());
        h.pump();
        Ok(())
    };
    ask(1)?;
    // Until this frame is done, no answer can go out.
    h.peer.lock().hold_data = true;
    uplink(&h, 1400)?;
    let actions = h.peer.lock().actions.len();
    let (wire, _) = downlink_seq(&h, 0, 7)?;
    let mut last = wire[..26].to_vec();
    last[22] |= 1;
    last.extend_from_slice(&wire[46..]);
    h.model(|io| io.packets.inject(&last))
        .map_err(|_| "fragment descriptor")?;
    h.pump();
    ask(2)?;
    if h.peer.lock().actions.len() != actions {
        return Err("an answer went out while a frame was in flight");
    }
    h.peer.lock().hold_data = false;
    h.model(|io| io.packets.complete())
        .map_err(|_| "uplink completion")?;
    for _ in 0..3 {
        h.pump();
    }
    let answers = h.peer.lock().actions[actions..].to_vec();
    if answers.len() != 1 || answers[0].get(24..29) != Some(&[3, 1, 2, 0, 0][..]) {
        return Err("a new session was not answered alone");
    }
    Ok(())
}
fn smoke_rtw8852b_receive_session_replaces_an_unsent_delba() -> TestResult {
    unsent_delba().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!(
    "drivers/wireless/rtw89/block_ack",
    smoke_rtw8852b_receive_session_replaces_an_unsent_delba
);
