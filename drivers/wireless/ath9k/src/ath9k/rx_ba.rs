// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/ath/ath9k/. See LICENSES.md.

//! Exact AR9285 recipient BA. Linux ath9k main.c RX_START/STOP do no HW
//! programming; recv.c requires NULL tails because MAC can acknowledge BA
//! while copying into host/FIFO. Host ordering precedes original CCMP/PN.
use super::{
    descriptor::Mpdu,
    ht,
    packet::{Error, Port},
};
#[cfg(feature = "module")]
use crate::ath9k::platform::compat::{narf_capabilities, narf_firmware};
use alloc::{format, string::String, sync::Arc, vec::Vec};
use narf_capabilities::{Cap, CapError, CapOp, NoopOp, Read};
use narf_firmware::FirmwareBlob;
use narf_wireless::reorder::Reorder;
const HOLE_NS: u64 = 100_000_000;
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub identity: [u8; 32],
    pub mac: [u8; 6],
    pub filename: String,
}
pub(super) fn request(base: &ht::Grant) -> Request {
    let (identity, digest, mac) = base.ba_identity();
    let mut h = narf_crypto::sha256::Sha256::new();
    if base.version() == 1 {
        h.update(b"NARF AR9285 N85B static recipient BA v1");
    } else if base.version() == 2 {
        h.update(b"NARF AR9285 N85B static recipient BA exact-channel v2");
        h.update(&base.frequency().to_le_bytes());
        h.update(b"exact current per-channel HT/calibration/CTL/rate facts and original packet/key/BA/capture generation; no v1 channel1 receipt reused");
    }
    if base.version() == 3 {
        h.update(b"NARF AR9285 N85B complete20/40 LGI/SGI40 exact qualified native program v3");
        h.update(&base.geometry().body());
        h.update(b"exact H3 complete signed payload and current fresh40 calibration/10power program; primary+secondary full40span; native TXwidth/GI and RXwidth/GI/STBC matches negotiated direction; noSGI20; narrow response requires actual cold20 reset/calibration/fresh join before keys/data; source v1/v2 protocol/ownership rules retained while literal narrow NDBPS/duration is replaced by actual20/40 and ceil3.6us");
    }
    h.update(b"pending proposal prealloc64 opaque originals bound to receive epoch and actual receipt; no crypto/PN/delivery before positive ACK+RXidle; pre-proposal or unopened port never staged; source/key/DELBA/cancel drops stage;8191 is captured MPDU+FCS+minimum delimiter extent, not fabricated total PHY length");
    h.update(&identity);
    h.update(&digest);
    h.update(&mac);
    h.update(b"same AR9285 rev2 HT20 MCS0..7 LGI noSGI20 noLDPC noTXSTBC noTXBA; actual AP TXSTBC bound RXSTBC1; MAC automatic ACK/BA and BAR responses full static envelope measured including transitions; source COMP_BAR RXFILTER417; NULLtail bufhold96/128 RX4092; exact Air ADDBA SSN/TID/window1..64 timeoutTU1024us inclBAR activity refresh; response ACK+RXidle activates; duplicate receipt no reset; timeout recipientDELBA reason39 exactACK+RXidle; DELBA closes; native perMPDU HT status checks; Aggr First More matching unicast peer/TID/rate/STBC PPDU8191/64/100ms; original3839 AMSDU within AMPDU when negotiated; original BlockAck policy; BAR and100ms holes before CCMP/PN; key epoch drops opaque buffers retaining protocolhead");
    Request {
        identity: h.finalize(),
        mac,
        filename: if base.version() == 1 {
            format!(
                "ath9k/ar9285-rxba-v1-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}.bin",
                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
            )
        } else if base.version() == 2 {
            format!(
                "ath9k/ar9285-rxba-v2-ch{}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}.bin",
                base.channel(),
                mac[0],
                mac[1],
                mac[2],
                mac[3],
                mac[4],
                mac[5]
            )
        } else {
            format!(
                "ath9k/ar9285-rxba-v3-ch{}-ext{}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}.bin",
                base.channel(),
                base.geometry().secondary().expect("H3 exact extension"),
                mac[0],
                mac[1],
                mac[2],
                mac[3],
                mac[4],
                mac[5]
            )
        },
    }
}
pub(super) struct Grant {
    base: Arc<ht::Grant>,
    cap: Cap<FirmwareBlob, Read>,
    peak: i16,
    ceiling: i16,
    window: u8,
}
pub(super) enum Source {
    Registered,
    #[cfg(feature = "kernel-test")]
    Verified {
        bytes: Vec<u8>,
        signer: Option<[u8; 32]>,
        cap: Cap<FirmwareBlob, Read>,
    },
}
impl Source {
    pub(super) fn load(self, base: Arc<ht::Grant>) -> Result<Arc<Grant>, Error> {
        struct Decode(Arc<ht::Grant>);
        impl CapOp<FirmwareBlob, Read> for Decode {
            type Output = Result<Grant, Error>;
            fn execute(self, cap: &Cap<FirmwareBlob, Read>) -> Result<Self::Output, CapError> {
                Ok((|| {
                    let v = narf_firmware::view_of(cap).map_err(|_| Error::Access)?;
                    Grant::decode(v.bytes, v.signer, *cap, self.0)
                })())
            }
        }
        let g = match self {
            Self::Registered => {
                let loader = narf_firmware::trusted_loader_authority()
                    .and_then(|c| c.derive::<Read>().ok())
                    .ok_or(Error::Access)?;
                let r = request(&base);
                let cap = narf_firmware::open(&r.filename, &loader).map_err(|_| Error::Access)?;
                cap.invoke(Decode(base)).map_err(|_| Error::Access)??
            }
            #[cfg(feature = "kernel-test")]
            Self::Verified { bytes, signer, cap } => Grant::decode(&bytes, signer, cap, base)?,
        };
        g.check()?;
        Ok(Arc::new(g))
    }
}
impl Grant {
    pub(super) fn signed_ceiling(&self) -> i16 {
        self.ceiling
    }
    fn decode(
        b: &[u8],
        signer: Option<[u8; 32]>,
        cap: Cap<FirmwareBlob, Read>,
        base: Arc<ht::Grant>,
    ) -> Result<Self, Error> {
        cap.invoke(NoopOp).map_err(|_| Error::Access)?;
        let r = request(&base);
        if signer.is_none()
            || b.len() != 96
            || b[..8] != [b'N', b'8', b'5', b'B', base.version(), 0, 96, 0]
            || b[8..12] != 96u32.to_le_bytes()
            || b[12..16] != [0x8c, 0x16, 0x2b, 0]
            || b[16..48] != r.identity
            || b[48..54] != r.mac
            || b[54..58] != base.child_geometry(1)
            || !(1..=64).contains(&b[60])
            || b[61] != 0
            || b[64..] != [0; 32]
        {
            return Err(Error::Packet);
        }
        let g = Self {
            base,
            cap,
            peak: i16::from_le_bytes([b[58], b[59]]),
            ceiling: i16::from_le_bytes([b[62], b[63]]),
            window: b[60],
        };
        if !(-512..=256).contains(&g.peak) || !(-512..=256).contains(&g.ceiling) {
            return Err(Error::Packet);
        }
        Ok(g)
    }
    pub(super) fn invoke<T>(&self, op: impl FnOnce() -> Result<T, Error>) -> Result<T, Error> {
        struct Live<'a, F>(&'a Grant, F);
        impl<T, F: FnOnce() -> Result<T, Error>> CapOp<FirmwareBlob, Read> for Live<'_, F> {
            type Output = Result<T, Error>;
            fn execute(self, _: &Cap<FirmwareBlob, Read>) -> Result<Self::Output, CapError> {
                Ok((|| {
                    let (antenna, base_limit) = self.0.base.ba_limit();
                    let mut limit = self.0.ceiling.min(base_limit);
                    let d = crate::ath9k::platform::regdb::snapshot().ok_or(Error::Access)?;
                    for r in &d.rules {
                        if r.freq_start_mhz < self.0.base.span().1
                            && r.freq_end_mhz > self.0.base.span().0
                        {
                            limit = limit.min(i16::from(r.max_power_dbm) * 2);
                        }
                    }
                    if i32::from(self.0.peak) + i32::from(antenna) > i32::from(limit) {
                        return Err(Error::Access);
                    }
                    (self.1)()
                })())
            }
        }
        self.base
            .invoke(|| self.cap.invoke(Live(self, op)).map_err(|_| Error::Access)?)
    }
    pub(super) fn check(&self) -> Result<(), Error> {
        self.invoke(|| Ok(()))
    }
    pub(super) fn readback(&self, io: &impl Port) -> Result<(), Error> {
        self.check()?;
        self.base.readback(io)?;
        if io.read(0x803c)? != 0x417 {
            return Err(Error::Descriptor);
        }
        Ok(())
    }
    pub(super) fn window(&self) -> u8 {
        self.window
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Agreement {
    tid: u8,
    window: u8,
    ssn: u16,
    dialog: u8,
    amsdu: bool,
    timeout: u16,
}
struct Session<T> {
    agreement: Agreement,
    reorder: Reorder<T>,
    last_rx: u64,
    /// A frame of the session's own sequence range was seen.
    started: bool,
}
/// Retry, PwrMgt and MoreData change nothing about a control frame. A peer that
/// missed the ACK sends the same frame again with Retry set.
pub(super) const RESENT: u8 = 0x38;
/// `IEEE80211_MAX_AMPDU_BUF_HT`.
pub(super) const MAX_BUF: u16 = 64;
/// `WLAN_REASON_QSTA_TIMEOUT` and `WLAN_REASON_QSTA_REQUIRE_SETUP`.
const REASON_TIMEOUT: u16 = 39;
const REASON_REQUIRE_SETUP: u16 = 38;
/// `ieee80211_sta_manage_reorder_buf`: until a session has started, a frame
/// older than its SSN was sent before it and is delivered as it came.
fn precedes(started: &mut bool, sequence: u16, head: Option<u16>) -> bool {
    if !*started {
        *started = head.is_none_or(|head| sequence.wrapping_sub(head) & 4095 <= 2048);
    }
    !*started
}
struct Teardown {
    ticket: u64,
    bytes: Option<Vec<u8>>,
}
struct Pending<T> {
    ticket: u64,
    agreement: Agreement,
    reorder: Reorder<T>,
    ready: Vec<T>,
    epoch: u64,
    started: bool,
    /// A later fragment has ended it: what follows is not put in order.
    ended: bool,
}
pub(super) struct Reply {
    pub bytes: Vec<u8>,
    pub ticket: Option<u64>,
}
pub(super) enum Route {
    Pass,
    Ordered { tid: u8, sequence: u16 },
    Pending { sequence: u16, generation: u64 },
    Drop,
}
pub(super) struct Owner<T> {
    sessions: Vec<Option<Session<T>>>,
    pending: Option<Pending<T>>,
    serial: u64,
    window: u8,
    teardowns: Vec<Option<Teardown>>,
    /// TIDs whose peer was told that it has no session (`unexpected_agg`).
    unexpected: u16,
}
impl<T> Owner<T> {
    pub(super) fn new(window: u8) -> Result<Self, Error> {
        if !(1..=64).contains(&window) {
            return Err(Error::Packet);
        }
        let mut sessions = Vec::new();
        sessions.try_reserve_exact(16).map_err(|_| Error::Memory)?;
        sessions.resize_with(16, || None);
        let mut teardowns = Vec::new();
        teardowns.try_reserve_exact(16).map_err(|_| Error::Memory)?;
        teardowns.resize_with(16, || None);
        Ok(Self {
            sessions,
            pending: None,
            serial: 0,
            window,
            teardowns,
            unexpected: 0,
        })
    }
    /// A BlockAckReq or a Block Ack policy frame for a TID without a session:
    /// one DELBA until a session starts (`ieee80211_rx_h_ctrl`,
    /// `ieee80211_rx_reorder_ampdu`).
    fn without_session(&mut self, tid: u8, own: [u8; 6], ap: [u8; 6]) -> Result<(), Error> {
        let (index, bit) = (usize::from(tid & 15), 1u16 << (tid & 15));
        if self.unexpected & bit != 0
            || self.sessions[index].is_some()
            || self.teardowns[index].is_some()
            || self
                .pending
                .as_ref()
                .is_some_and(|p| p.agreement.tid == tid)
        {
            return Ok(());
        }
        self.refuse(tid, own, ap)?;
        self.unexpected |= bit;
        Ok(())
    }
    fn refuse(&mut self, tid: u8, own: [u8; 6], ap: [u8; 6]) -> Result<(), Error> {
        let ticket = self.serial.checked_add(1).ok_or(Error::State)?;
        let bytes = delba(own, ap, tid, REASON_REQUIRE_SETUP)?;
        self.serial = ticket;
        self.teardowns[usize::from(tid & 15)] = Some(Teardown {
            ticket,
            bytes: Some(bytes),
        });
        Ok(())
    }
    /// Parse the actual bound immediate ADDBA, including its TU inactivity.
    pub(super) fn request(
        &mut self,
        f: &[u8],
        own: [u8; 6],
        ap: [u8; 6],
        now: u64,
        epoch: u64,
    ) -> Result<Option<Reply>, Error> {
        // Elements, such as ADDBA Extension, may follow the fixed fields.
        if f.len() < 33 || !action(f, own, ap, 0) {
            return Ok(None);
        }
        let parameter = u16::from_le_bytes([f[27], f[28]]);
        let start = u16::from_le_bytes([f[31], f[32]]);
        let requested = parameter >> 6;
        if parameter & 2 == 0 || requested > MAX_BUF {
            return Ok(ht::decline(f, own, ap).map(|bytes| Reply {
                bytes,
                ticket: None,
            }));
        }
        let window = if requested == 0 {
            self.window
        } else {
            requested.min(u16::from(self.window)) as u8
        };
        let agreement = Agreement {
            tid: ((parameter >> 2) & 15) as u8,
            window,
            ssn: start >> 4,
            dialog: f[26],
            amsdu: parameter & 1 != 0,
            timeout: u16::from_le_bytes([f[29], f[30]]),
        };
        let index = usize::from(agreement.tid);
        // __ieee80211_start_rx_ba_session: the token of the live session, or of
        // the proposal, changes nothing, and the timeout cannot change. Another
        // token replaces either.
        let current = self.sessions[index]
            .as_ref()
            .map(|session| session.agreement)
            .or_else(|| {
                self.pending
                    .as_ref()
                    .filter(|pending| !pending.ended)
                    .map(|pending| pending.agreement)
            })
            .filter(|current| current.tid == agreement.tid && current.dialog == agreement.dialog);
        if let Some(current) = current {
            if current.timeout != agreement.timeout {
                return Ok(ht::decline(f, own, ap).map(|bytes| Reply {
                    bytes,
                    ticket: None,
                }));
            }
            return Ok(Some(Reply {
                bytes: response(own, ap, agreement),
                ticket: None,
            }));
        }
        // One proposal at a time. The answer to it can wait for a power-save
        // receipt while the peer asks for another TID.
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.agreement.tid != agreement.tid)
        {
            return Ok(ht::decline(f, own, ap).map(|bytes| Reply {
                bytes,
                ticket: None,
            }));
        }
        // A DELBA for the old session that is still to be sent would end the
        // new one.
        if self.teardowns[index]
            .as_ref()
            .is_some_and(|teardown| teardown.bytes.is_some())
        {
            self.teardowns[index] = None;
        }
        self.sessions[index] = None;
        let ticket = self.serial.checked_add(1).ok_or(Error::State)?;
        let mut reorder =
            Reorder::new(u16::from(agreement.window), HOLE_NS).map_err(|_| Error::Memory)?;
        if !reorder
            .advance(agreement.ssn, now)
            .map_err(|_| Error::State)?
            .is_empty()
        {
            return Err(Error::State);
        }
        // The replaced proposal's frames that no longer wait for others.
        let mut ready = self.pending.take().map(|p| p.ready).unwrap_or_default();
        ready
            .try_reserve(64usize.saturating_sub(ready.len()))
            .map_err(|_| Error::Memory)?;
        self.serial = ticket;
        self.pending = Some(Pending {
            ticket,
            agreement,
            reorder,
            ready,
            epoch,
            started: false,
            ended: false,
        });
        Ok(Some(Reply {
            bytes: response(own, ap, agreement),
            ticket: Some(ticket),
        }))
    }
    /// Called only after exact native response ACK+queue-idle and a step that
    /// has read all the ring held then. A DELBA among those frames cancels this
    /// ticket.
    pub(super) fn activate(&mut self, ticket: u64, now: u64, epoch: u64) -> Result<Vec<T>, Error> {
        let Some(mut p) = self.pending.take() else {
            return Ok(Vec::new());
        };
        if p.ticket != ticket {
            // The answer to a request that a newer one has replaced.
            self.pending = Some(p);
            return Ok(Vec::new());
        }
        if p.epoch != epoch {
            return Ok(Vec::new());
        }
        if p.ended {
            return Ok(p.ready);
        }
        if self.sessions[usize::from(p.agreement.tid)].is_some() {
            return Err(Error::State);
        }
        let mut expired = p.reorder.expire(now).map_err(|_| Error::Memory)?;
        if p.ready.len() + expired.len() > 64 {
            return Err(Error::State);
        }
        p.ready.append(&mut expired);
        self.sessions[usize::from(p.agreement.tid)] = Some(Session {
            agreement: p.agreement,
            reorder: p.reorder,
            last_rx: now,
            started: p.started,
        });
        self.unexpected &= !(1 << p.agreement.tid);
        Ok(p.ready)
    }
    pub(super) fn delba(&mut self, f: &[u8], own: [u8; 6], ap: [u8; 6]) -> bool {
        if f.len() < 30 || !action(f, own, ap, 2) {
            return false;
        }
        let p = u16::from_le_bytes([f[26], f[27]]);
        if p & 0xfff != 0x800 {
            return false;
        }
        let tid = (p >> 12) as u8;
        self.sessions[usize::from(tid)] = None;
        if self
            .pending
            .as_ref()
            .is_some_and(|p| p.agreement.tid == tid)
        {
            self.pending = None;
        }
        true
    }
    /// `ath_rx_tasklet` hands every good MPDU up by itself, and
    /// `ieee80211_rx_reorder_ampdu` never looks at its neighbours: the MAC has
    /// acknowledged it, so the peer will not send it again.
    pub(super) fn route(
        &mut self,
        f: &Mpdu,
        own: [u8; 6],
        ap: [u8; 6],
        now: u64,
        epoch: u64,
    ) -> Route {
        let b = f.bytes();
        if b.first() != Some(&0x88) {
            return Route::Pass;
        }
        if b.len() < 26 || b[1] & 0x83 != 2 || b[4..10] != own && b[4] & 1 == 0 || b[10..16] != ap {
            return Route::Drop;
        }
        // Group and No Ack frames have no place in the session's order.
        if b[4] & 1 != 0 || b[24] & 0x60 == 0x20 {
            return Route::Pass;
        }
        let tid = b[24] & 15;
        if b[22] & 15 != 0 {
            // A later fragment ends the session, and is lost, so that the next
            // fragmented frame passes (`ieee80211_rx_reorder_ampdu`,
            // `ieee80211_iface_process_skb`). The first one stays in order.
            // mac80211 has the session before its answer is out.
            if let Some(p) = self
                .pending
                .as_mut()
                .filter(|p| p.agreement.tid == tid && p.epoch == epoch)
            {
                if p.ended {
                    return Route::Pending {
                        sequence: u16::from_le_bytes([b[22], b[23]]) >> 4,
                        generation: p.ticket,
                    };
                }
                p.ended = true;
                p.reorder.clear();
                let _ = self.refuse(tid, own, ap);
                return Route::Drop;
            }
            if self.sessions[usize::from(tid)].take().is_none() {
                return Route::Pass;
            }
            // Without memory the peer hears of it with its next frame.
            let _ = self.refuse(tid, own, ap);
            return Route::Drop;
        }
        let sequence = u16::from_le_bytes([b[22], b[23]]) >> 4;
        if let Some(session) = self.sessions[usize::from(tid)].as_mut() {
            session.last_rx = now;
            if precedes(&mut session.started, sequence, session.reorder.head()) {
                return Route::Pass;
            }
            return Route::Ordered { tid, sequence };
        }
        match &mut self.pending {
            Some(p) if p.agreement.tid == tid && p.epoch == epoch => {
                if !p.ended && precedes(&mut p.started, sequence, p.reorder.head()) {
                    return Route::Pass;
                }
                Route::Pending {
                    sequence,
                    generation: p.ticket,
                }
            }
            // No session: mac80211 delivers the frame as it came.
            _ => {
                if b[24] & 0x60 == 0x60 {
                    // Without memory the peer's next frame asks again.
                    let _ = self.without_session(tid, own, ap);
                }
                Route::Pass
            }
        }
    }
    pub(super) fn stage(
        &mut self,
        generation: u64,
        sequence: u16,
        now: u64,
        item: T,
    ) -> Result<(), Error> {
        let p = self
            .pending
            .as_mut()
            .filter(|p| p.ticket == generation)
            .ok_or(Error::State)?;
        if p.ready.len() + p.reorder.buffered() >= 64 {
            // The peer keeps sending until it has our response. Drop the frame.
            return Ok(());
        }
        if p.ended {
            p.ready.push(item);
            return Ok(());
        }
        let mut output = p
            .reorder
            .push(sequence, now, item)
            .map_err(|_| Error::Memory)?;
        if p.ready.len() + output.len() + p.reorder.buffered() > 64 {
            return Err(Error::State);
        }
        p.ready.append(&mut output);
        Ok(())
    }
    pub(super) fn push(
        &mut self,
        tid: u8,
        sequence: u16,
        now: u64,
        item: T,
    ) -> Result<Vec<T>, Error> {
        self.sessions
            .get_mut(usize::from(tid))
            .and_then(Option::as_mut)
            .ok_or(Error::State)?
            .reorder
            .push(sequence, now, item)
            .map_err(|_| Error::Memory)
    }
    pub(super) fn expire(&mut self, now: u64, own: [u8; 6], ap: [u8; 6]) -> Result<Vec<T>, Error> {
        let mut result = Vec::new();
        for tid in 0..16 {
            if result.len() >= 64 {
                break; // The other timers wait for the next call.
            }
            if self.sessions[tid].as_ref().is_some_and(|s| {
                s.agreement.timeout != 0
                    && now >= s.last_rx
                    && now - s.last_rx >= u64::from(s.agreement.timeout) * 1_024_000
            }) {
                let ticket = self.serial.checked_add(1).ok_or(Error::State)?;
                let bytes = delba(own, ap, tid as u8, REASON_TIMEOUT)?;
                self.sessions[tid] = None;
                self.serial = ticket;
                self.teardowns[tid] = Some(Teardown {
                    ticket,
                    bytes: Some(bytes),
                });
            }
            let Some(session) = self.sessions[tid].as_mut() else {
                continue;
            };
            let mut batch = session.reorder.expire(now).map_err(|_| Error::Memory)?;
            result.try_reserve(batch.len()).map_err(|_| Error::Memory)?;
            result.append(&mut batch);
        }
        Ok(result)
    }
    pub(super) fn take_teardown(&mut self) -> Option<(u64, Vec<u8>)> {
        self.teardowns
            .iter_mut()
            .flatten()
            .find_map(|t| t.bytes.take().map(|b| (t.ticket, b)))
    }
    pub(super) fn teardown_delivered(&mut self, ticket: u64) -> Result<(), Error> {
        let item = self
            .teardowns
            .iter_mut()
            .find(|t| t.as_ref().is_some_and(|t| t.ticket == ticket))
            .ok_or(Error::State)?;
        *item = None;
        Ok(())
    }
    pub(super) fn bar(
        &mut self,
        f: &[u8],
        own: [u8; 6],
        ap: [u8; 6],
        now: u64,
    ) -> Result<Option<Vec<T>>, Error> {
        if f.len() != 20
            || f[0] != 0x84
            || f[1] & !RESENT != 0
            || f[4..10] != own
            || f[10..16] != ap
        {
            return Ok(None);
        }
        let control = u16::from_le_bytes([f[16], f[17]]);
        let seq = u16::from_le_bytes([f[18], f[19]]);
        if control & 0xfff != 4 || seq & 15 != 0 {
            return Ok(None);
        }
        let tid = (control >> 12) as u8;
        let Some(session) = self.sessions[usize::from(tid)].as_mut() else {
            self.without_session(tid, own, ap)?;
            return Ok(Some(Vec::new()));
        };
        session.last_rx = now;
        session
            .reorder
            .advance(seq >> 4, now)
            .map(Some)
            .map_err(|_| Error::Memory)
    }
    pub(super) fn retire(&mut self) {
        self.pending = None;
        for s in &mut self.sessions {
            *s = None;
        }
        for t in &mut self.teardowns {
            *t = None;
        }
        self.unexpected = 0;
    }
}
fn action(f: &[u8], own: [u8; 6], ap: [u8; 6], kind: u8) -> bool {
    f.len() >= 26
        && f[0] == 0xd0
        && f[1] & !RESENT == 0
        && f[4..10] == own
        && f[10..16] == ap
        && f[16..22] == ap
        && f[22] & 15 == 0
        && f[24..26] == [3, kind]
}
fn response(own: [u8; 6], ap: [u8; 6], a: Agreement) -> Vec<u8> {
    let mut f = alloc::vec![0xd0, 0, 0, 0];
    f.extend_from_slice(&ap);
    f.extend_from_slice(&own);
    f.extend_from_slice(&ap);
    f.extend_from_slice(&[0, 0, 3, 1, a.dialog, 0, 0]);
    let p = (u16::from(a.window) << 6) | (u16::from(a.tid) << 2) | 2 | u16::from(a.amsdu);
    f.extend_from_slice(&p.to_le_bytes());
    f.extend_from_slice(&a.timeout.to_le_bytes());
    f
}
fn delba(own: [u8; 6], ap: [u8; 6], tid: u8, reason: u16) -> Result<Vec<u8>, Error> {
    let mut f = Vec::new();
    f.try_reserve_exact(30).map_err(|_| Error::Memory)?;
    f.extend_from_slice(&[0xd0, 0, 0, 0]);
    f.extend_from_slice(&ap);
    f.extend_from_slice(&own);
    f.extend_from_slice(&ap);
    f.extend_from_slice(&[0, 0, 3, 2]);
    f.extend_from_slice(&(u16::from(tid) << 12).to_le_bytes());
    f.extend_from_slice(&reason.to_le_bytes());
    Ok(f)
}

#[cfg(feature = "kernel-test")]
#[path = "rx_ba/tests.rs"]
pub(super) mod tests;
