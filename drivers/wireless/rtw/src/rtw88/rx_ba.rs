// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtw88/. See LICENSES.md.

//! Host recipient BA. Linux rtw88 RX_START/STOP are no-ops; no H2C ACK exists.
use super::{packet_core::Frame, station::Error};
#[cfg(feature = "module")]
#[allow(unused_imports)]
use crate::rtw88::platform::narf_wireless;
use alloc::{collections::VecDeque, vec, vec::Vec};
use narf_wireless::{reorder::Reorder, station_security::RawFrame};

/// `did` selects the chip's MAC-init readbacks: only `rtw8822c_mac_init`
/// clears BIT_BA_PARSER_EN (0x426) and sets the 0x66e ACK type;
/// `rtw8821c_mac_init` and `rtw8822b_mac_init` write neither.
pub(super) async fn readback(
    io: &mut impl super::firmware_transport::Io,
    did: u16,
) -> Result<(), super::firmware_transport::Error> {
    use super::firmware_transport::Error;
    let rcr = io.read32(0x608).await?;
    let required = (1 << 31) | (1 << 28) | (1 << 26) | (1 << 10);
    let forbidden = (1 << 30) | (1 << 29) | (1 << 27) | (1 << 25);
    if rcr & required != required
        || rcr & forbidden != 0
        // C21 mac.c starts at0fff, but its later original MAC table writes
        // both6a2/6a3=ff. This checks the retained post-table native owner.
        || io.read16(0x6a2).await? != 0xffff
        || io.read16(0x4ce).await? != 0x0801
        || !matches!(did, 0xc821 | 0xc822 | 0xb822)
        || did == 0xc822 && (io.read8(0x426).await? & 32 != 0 || io.read8(0x66e).await? != 5)
    {
        return Err(Error::Prerequisite);
    }
    Ok(())
}

/// mac80211 `HT_RX_REORDER_BUF_TIMEOUT` (HZ / 10), the reorder release
/// timer; the ADDBA session timer is the request's TU timeout enforced
/// in `expire` (audit #2947 P2).
const REORDER_TIMEOUT_NS: u64 = 100_000_000;

/// Retry, PwrMgt and MoreData change nothing about a control frame. A peer that
/// missed the ACK sends the same frame again with Retry set.
pub(super) const RESENT: u8 = 0x38;
/// `IEEE80211_MAX_AMPDU_BUF_HT`, also for a VHT peer.
pub(super) const MAX_BUF: u16 = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Request {
    tid: u8,
    dialog: u8,
    window: u8,
    timeout: u16,
    ssn: u16,
}
fn action(b: &[u8], own: [u8; 6], ap: [u8; 6]) -> bool {
    b.len() >= 26
        && b[0] == 0xd0
        && b[1] & !RESENT == 0
        && b[4..10] == own
        && b[10..16] == ap
        && b[16..22] == ap
        && b[22] & 15 == 0
        && b[24] == 3
}
pub(super) fn request(b: &[u8], own: [u8; 6], ap: [u8; 6]) -> Option<Request> {
    // Elements, such as ADDBA Extension, may follow the fixed fields.
    if b.len() < 33 || !action(b, own, ap) || b[25] != 0 {
        return None;
    }
    let p = u16::from_le_bytes([b[27], b[28]]);
    let seq = u16::from_le_bytes([b[31], b[32]]);
    let tid = ((p >> 2) & 15) as u8;
    let w = p >> 6;
    // The A-MSDU bit is not an admission condition (Linux mac80211
    // agg-rx.c __ieee80211_start_rx_ba_session): an AP requesting BA
    // without A-MSDU still gets a session, and the response carries
    // our A-MSDU capability (audit #2947 rtw88 D3). The delayed policy
    // (no IEEE80211_HT_CAP_DELAY_BA), more than the HT maximum of 64 frames
    // and TIDs 8..15 are refused (`super::ht::decline`).
    if p & 2 == 0 || tid >= 8 || w > MAX_BUF {
        return None;
    }
    Some(Request {
        tid,
        dialog: b[26],
        window: if w == 0 { 64 } else { w as u8 },
        timeout: u16::from_le_bytes([b[29], b[30]]),
        ssn: seq >> 4,
    })
}
pub(super) fn delba(b: &[u8], own: [u8; 6], ap: [u8; 6]) -> Option<u8> {
    if b.len() < 30 || !action(b, own, ap) || b[25] != 2 {
        return None;
    }
    let p = u16::from_le_bytes([b[26], b[27]]);
    // Peer is the originator for our RX session. Recipient DELBA is TX-only.
    (p & 0x7ff == 0 && p & 0x800 != 0 && p >> 12 < 8).then_some((p >> 12) as u8)
}
pub(super) fn bar(b: &[u8], own: [u8; 6], ap: [u8; 6]) -> Option<(u8, u16)> {
    if b.len() != 20 || b[0] != 0x84 || b[1] & !RESENT != 0 || b[4..10] != own || b[10..16] != ap {
        return None;
    }
    let p = u16::from_le_bytes([b[16], b[17]]);
    let s = u16::from_le_bytes([b[18], b[19]]);
    (p & 0xfff == 4 && p >> 12 < 8 && s & 15 == 0).then_some(((p >> 12) as u8, s >> 4))
}
pub(super) fn data(b: &[u8], own: [u8; 6], ap: [u8; 6]) -> Option<(u8, u16)> {
    if b.len() < 26
        || b[0] != 0x88
        // The first fragment of a frame keeps its place in the order.
        || b[1] & 0x83 != 2
        || b[4..10] != own
        || b[10..16] != ap
        || b[16] & 1 != 0
        || b[16..22] == [0; 6]
        || b[22] & 15 != 0
        // No Ack frames are not in the session's order
        // (ieee80211_rx_reorder_ampdu).
        || b[24] & 0x60 == 0x20
        || b[24] & 15 >= 8
    {
        return None;
    }
    Some((b[24] & 15, u16::from_le_bytes([b[22], b[23]]) >> 4))
}
/// TID of a fragment that is not the first of its frame.
pub(super) fn later_fragment(b: &[u8], own: [u8; 6], ap: [u8; 6]) -> Option<u8> {
    (b.len() >= 26
        && b[0] == 0x88
        && b[1] & 0x83 == 2
        && b[4..10] == own
        && b[10..16] == ap
        && b[22] & 15 != 0)
        .then_some(b[24] & 15)
}
struct Session {
    request: Request,
    reorder: Reorder<Frame>,
    last: u64,
    started: bool,
    epoch: u64,
    prefix: VecDeque<(u64, u16, Frame)>,
}
struct Control {
    bytes: Vec<u8>,
    activate: Option<Session>,
    sent: bool,
    delivered: bool,
}
pub(super) struct Table {
    sessions: [Option<Session>; 8],
    controls: VecDeque<Control>,
    /// TIDs whose peer was told that it has no session (`unexpected_agg`).
    unexpected: u8,
}
fn header(own: [u8; 6], ap: [u8; 6]) -> Vec<u8> {
    let mut b = vec![0xd0, 0, 0, 0];
    b.extend_from_slice(&ap);
    b.extend_from_slice(&own);
    b.extend_from_slice(&ap);
    b.extend_from_slice(&[0, 0, 3]);
    b
}
fn clock(now: u64) -> u64 {
    now.saturating_mul(1_000_000)
}
impl Table {
    pub(super) fn new() -> Self {
        Self {
            sessions: core::array::from_fn(|_| None),
            controls: VecDeque::new(),
            unexpected: 0,
        }
    }
    /// The answer to a request for this TID that is still to be delivered.
    fn proposal(&self, tid: u8) -> Option<&Control> {
        self.controls.iter().find(|c| {
            c.bytes.len() == 33
                && (c.bytes[29] >> 2) & 15 == tid
                && (!c.sent || c.activate.is_some())
        })
    }
    fn push_delba(&mut self, own: [u8; 6], ap: [u8; 6], tid: u8, reason: u16) {
        let mut bytes = header(own, ap);
        bytes.push(2);
        bytes.extend_from_slice(&(u16::from(tid) << 12).to_le_bytes());
        bytes.extend_from_slice(&reason.to_le_bytes());
        self.controls.push_back(Control {
            bytes,
            activate: None,
            sent: false,
            delivered: false,
        });
    }
    /// A BlockAckReq or a Block Ack policy frame for a TID without a session:
    /// one DELBA until a session starts (`ieee80211_rx_h_ctrl`,
    /// `ieee80211_rx_reorder_ampdu`). Without room the peer's next one asks.
    pub(super) fn without_session(&mut self, tid: u8, own: [u8; 6], ap: [u8; 6]) {
        if tid >= 8
            || self.active(tid)
            || self.negotiating(tid)
            || self.unexpected & (1 << tid) != 0
            || self.controls.len() >= 8
        {
            return;
        }
        self.unexpected |= 1 << tid;
        self.push_delba(own, ap, tid, 38); // WLAN_REASON_QSTA_REQUIRE_SETUP
    }
    pub(super) fn active(&self, tid: u8) -> bool {
        self.sessions
            .get(usize::from(tid))
            .is_some_and(Option::is_some)
    }
    pub(super) fn negotiating(&self, tid: u8) -> bool {
        self.controls
            .iter()
            .any(|c| c.bytes.len() == 33 && (c.bytes[29] >> 2) & 15 == tid)
    }
    /// A later fragment ends its TID's session, and is lost, so that the next
    /// fragmented frame passes (`ieee80211_rx_reorder_ampdu`,
    /// `ieee80211_iface_process_skb`).
    pub(super) fn fragment_ends_session(&mut self, tid: u8, own: [u8; 6], ap: [u8; 6]) {
        self.retire(tid);
        if self.controls.len() < 8 {
            self.push_delba(own, ap, tid, 38); // WLAN_REASON_QSTA_REQUIRE_SETUP
        }
    }
    pub(super) fn clear(&mut self) {
        self.sessions = core::array::from_fn(|_| None);
        self.controls.clear();
        self.unexpected = 0;
    }
    pub(super) fn retire(&mut self, tid: u8) {
        if let Some(s) = self.sessions.get_mut(usize::from(tid)) {
            *s = None;
        }
        self.cancel(tid);
    }
    /// Retire this TID's proposal, but leave its live session alone.
    pub(super) fn cancel(&mut self, tid: u8) {
        self.controls.retain_mut(|c| {
            if c.bytes.len() == 33 && (c.bytes[29] >> 2) & 15 == tid {
                if !c.sent {
                    return false;
                }
                // Keep real native ownership/CCX drainage, never activation.
                c.activate = None;
            }
            true
        });
    }
    pub(super) fn propose(
        &mut self,
        mut r: Request,
        maximum: u8,
        own: [u8; 6],
        ap: [u8; 6],
        now: u64,
        epoch: u64,
    ) -> Result<bool, Error> {
        // The peer repeats a request that gets no answer.
        if self.controls.len() >= 8 {
            return Ok(true);
        }
        // The answer that is on its way also answers a repeated request.
        if self
            .proposal(r.tid)
            .is_some_and(|c| c.bytes[26] == r.dialog && c.bytes[31..33] == r.timeout.to_le_bytes())
        {
            return Ok(true);
        }
        r.window = r.window.min(maximum);
        // __ieee80211_start_rx_ba_session: the live session's own token changes
        // nothing, and its timeout cannot change. Another token replaces it.
        let prior = self.sessions[usize::from(r.tid)].as_ref();
        let duplicate = prior.is_some_and(|s| s.request.dialog == r.dialog);
        if duplicate && prior.is_some_and(|s| s.request.timeout != r.timeout) {
            return Ok(false);
        }
        let mut reorder =
            Reorder::new(u16::from(r.window), REORDER_TIMEOUT_NS).map_err(|_| Error::State)?;
        let mut prefix = VecDeque::new();
        prefix
            .try_reserve(usize::from(r.window))
            .map_err(|_| Error::State)?;
        // An actual on-air ADDBA contains an SSN; this is not offload auto_seq.
        let _ = reorder
            .advance(r.ssn, clock(now))
            .map_err(|_| Error::State)?;
        if !duplicate {
            self.retire(r.tid);
        }
        let mut bytes = header(own, ap);
        bytes.extend_from_slice(&[1, r.dialog, 0, 0]);
        // Both chips support original A-MSDU inside A-MPDU. Never deaggregate
        // before the existing whole-original authentication and PN commit.
        bytes.extend_from_slice(
            &(3 | u16::from(r.tid) << 2 | u16::from(r.window) << 6).to_le_bytes(),
        );
        bytes.extend_from_slice(&r.timeout.to_le_bytes());
        self.controls.push_back(Control {
            bytes,
            activate: (!duplicate).then_some(Session {
                request: r,
                reorder,
                last: now,
                started: false,
                epoch,
                prefix,
            }),
            sent: false,
            delivered: false,
        });
        Ok(true)
    }
    pub(super) fn next(&self) -> Option<Vec<u8>> {
        let c = self.controls.front()?;
        if c.sent {
            return None;
        }
        Some(c.bytes.clone())
    }
    pub(super) fn submitted(&mut self, b: &[u8]) -> Result<(), Error> {
        let c = self.controls.front_mut().ok_or(Error::State)?;
        if c.sent
            || b.len() != c.bytes.len()
            || b[..22] != c.bytes[..22]
            || b[24..] != c.bytes[24..]
        {
            return Err(Error::State);
        }
        c.sent = true;
        Ok(())
    }
    pub(super) fn delivered(&mut self, b: &[u8]) -> Result<(), Error> {
        let c = self.controls.front_mut().ok_or(Error::State)?;
        // Sequence is assigned by the actual shared management transmitter.
        if !c.sent
            || c.delivered
            || b.len() != c.bytes.len()
            || b[..22] != c.bytes[..22]
            || b[24..] != c.bytes[24..]
        {
            return Err(Error::State);
        }
        c.delivered = true;
        Ok(())
    }
    pub(super) fn stage_pending(
        &mut self,
        frame: Frame,
        own: [u8; 6],
        ap: [u8; 6],
        epoch: u64,
        now: u64,
    ) -> Result<Option<Frame>, Error> {
        let Some((tid, seq)) = data(frame.bytes(), own, ap) else {
            return Ok(Some(frame));
        };
        if self.active(tid) {
            // An identical retry queues only another native response; the
            // already committed original agreement still owns this capture.
            return Ok(Some(frame));
        }
        if !self.negotiating(tid) {
            return Ok(Some(frame));
        }
        if let Some(s) = self.controls.iter_mut().filter(|c| c.sent).find_map(|c| {
            c.activate
                .as_mut()
                .filter(|s| s.request.tid == tid && s.epoch == epoch)
        }) {
            // Only a genuinely published, still-current exact proposal may
            // stage originals. Never give pre-proposal/closed capture a grant.
            if s.prefix.len() < usize::from(s.request.window) {
                s.prefix.push_back((now, seq, frame));
            }
        }
        Ok(None)
    }
    pub(super) fn idle(&mut self, now: u64, epoch: u64) -> Result<Vec<Frame>, Error> {
        let mut out = Vec::new();
        if self.controls.front().is_some_and(|c| c.delivered) {
            if let Some(mut s) = self.controls.pop_front().and_then(|c| c.activate) {
                if s.epoch != epoch {
                    return Ok(out);
                }
                while let Some((arrived, seq, frame)) = s.prefix.pop_front() {
                    // Preserve the capture age; the active path performs the
                    // same pre-SSN and original ordering before any crypto.
                    let distance =
                        seq.wrapping_sub(s.reorder.head().unwrap_or(s.request.ssn)) & 4095;
                    if !s.started && distance > 2048 {
                        out.push(frame);
                        continue;
                    }
                    if !s.started && distance == 2048 {
                        continue;
                    }
                    s.started = true;
                    out.extend(
                        s.reorder
                            .push(seq, clock(arrived), frame)
                            .map_err(|_| Error::State)?,
                    );
                }
                s.last = now;
                let tid = usize::from(s.request.tid);
                self.sessions[tid] = Some(s);
                self.unexpected &= !(1 << tid);
            }
        }
        Ok(out)
    }
    pub(super) fn push(
        &mut self,
        tid: u8,
        seq: u16,
        now: u64,
        frame: Frame,
    ) -> Result<Vec<Frame>, Error> {
        let s = self.sessions[usize::from(tid)]
            .as_mut()
            .ok_or(Error::State)?;
        s.last = now;
        if !s.started {
            let distance = seq.wrapping_sub(s.reorder.head().unwrap_or(s.request.ssn)) & 4095;
            // Linux mac80211 permits a pre-SSN original before this BA stream
            // starts. It still passes the real key/PN owner; it cannot change
            // the explicit negotiated head. Half-range ambiguity is dropped.
            if distance > 2048 {
                return Ok(vec![frame]);
            }
            if distance == 2048 {
                return Ok(Vec::new());
            }
            s.started = true;
        }
        s.reorder
            .push(seq, clock(now), frame)
            .map_err(|_| Error::State)
    }
    pub(super) fn advance(&mut self, tid: u8, ssn: u16, now: u64) -> Result<Vec<Frame>, Error> {
        let Some(s) = self.sessions[usize::from(tid)].as_mut() else {
            return Ok(Vec::new());
        };
        s.last = now;
        s.reorder.advance(ssn, clock(now)).map_err(|_| Error::State)
    }
    pub(super) fn expire(
        &mut self,
        now: u64,
        own: [u8; 6],
        ap: [u8; 6],
    ) -> Result<Vec<Frame>, Error> {
        let mut out = Vec::new();
        for tid in 0..8 {
            let Some(s) = self.sessions[tid].as_mut() else {
                continue;
            };
            if s.request.timeout != 0
                && now.saturating_sub(s.last).saturating_mul(1000)
                    >= u64::from(s.request.timeout) * 1024
            {
                // Full of answers that the peer asked for: end it next time.
                if self.controls.len() >= 8 {
                    continue;
                }
                self.retire(tid as u8);
                self.push_delba(own, ap, tid as u8, 39); // WLAN_REASON_QSTA_TIMEOUT
            } else {
                out.extend(s.reorder.expire(clock(now)).map_err(|_| Error::State)?);
            }
        }
        Ok(out)
    }
    pub(super) fn captured(&self, frame: &Frame, own: [u8; 6], ap: [u8; 6]) -> bool {
        data(frame.bytes(), own, ap).is_some_and(|(tid, _)| self.active(tid))
    }
}
impl Request {
    pub(super) fn tid(self) -> u8 {
        self.tid
    }
}

#[cfg(feature = "kernel-test")]
fn smoke_rtw88_rx_ba_literal_request_bar_delba_bounds() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    let own = [2, 4, 6, 8, 10, 12];
    let ap = [2, 0, 0, 0, 0, 1];
    let mut req = vec![
        0xd0, 0, 0, 0, 2, 4, 6, 8, 10, 12, 2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 1, 0, 0, 3, 0, 9, 0x1f,
        0x10, 5, 0, 0xf0, 0xff,
    ];
    let expected = Request {
        tid: 7,
        dialog: 9,
        window: 64,
        timeout: 5,
        ssn: 4095,
    };
    if request(&req, own, ap) != Some(expected) {
        return TestResult::Fail("literal TID7/SSN4095 request");
    }
    req[28] = 0;
    req[27] = 3;
    if request(&req, own, ap).is_none_or(|r| r.window != 64) {
        return TestResult::Fail("ADDBA default zero window");
    }
    // No A-MSDU bit (capab 0x02: immediate only) is admitted (D3).
    req[27] = 2;
    if request(&req, own, ap).is_none_or(|r| r.window != 64) {
        return TestResult::Fail("ADDBA without A-MSDU declined");
    }
    req[27] = 3;
    // More than an HT peer may ask for is refused, not clamped.
    req[28] = 17;
    if request(&req, own, ap).is_some() {
        return TestResult::Fail("oversize ADDBA window admitted");
    }
    req[28] = 0;
    // A retransmission, and an ADDBA Extension element after the fixed fields.
    let mut again = req.clone();
    again[1] = 8;
    again.extend_from_slice(&[159, 1, 1]);
    if request(&again, own, ap) != request(&req, own, ap) {
        return TestResult::Fail("retransmitted or extended ADDBA request refused");
    }
    for (at, value) in [(1, 4), (10, 4), (22, 1), (25, 1), (27, 1)] {
        let mut bad = req.clone();
        bad[at] = value;
        if request(&bad, own, ap).is_some() {
            return TestResult::Fail("malformed ADDBA request admitted");
        }
    }
    for n in 0..33 {
        if request(&req[..n], own, ap).is_some() {
            return TestResult::Fail("truncated ADDBA");
        }
    }
    let b = [
        0x84, 0, 0, 0, 2, 4, 6, 8, 10, 12, 2, 0, 0, 0, 0, 1, 4, 0x70, 0xf0, 0xff,
    ];
    if bar(&b, own, ap) != Some((7, 4095)) || !super::packet_format::native_bar(&b) {
        return TestResult::Fail("literal compressed BAR20");
    }
    for (at, value) in [
        (0, 0x94),
        (1, 0x40),
        (4, 4),
        (10, 4),
        (16, 5),
        (17, 0x80),
        (18, 1),
    ] {
        let mut bad = b;
        bad[at] = value;
        if bar(&bad, own, ap).is_some() {
            return TestResult::Fail("foreign/reserved BAR advanced");
        }
    }
    let mut d = vec![
        0xd0, 0, 0, 0, 2, 4, 6, 8, 10, 12, 2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 1, 0, 0, 3, 2, 0, 0x78,
        39, 0,
    ];
    if delba(&d, own, ap) != Some(7) {
        return TestResult::Fail("literal peer originator DELBA");
    }
    d[27] = 0x70;
    if delba(&d, own, ap).is_some() {
        return TestResult::Fail("peer recipient DELBA retired RX");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!(
    "drivers/wireless/rtw88/rx_ba",
    smoke_rtw88_rx_ba_literal_request_bar_delba_bounds
);
