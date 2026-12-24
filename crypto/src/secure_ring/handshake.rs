// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): none (Linux has no authenticated
// IPC ring and no KEM type).
// Linux kernel credits: see LICENSES.md.

//! The SecureRing handshake as a state machine over the ring pair.
//!
//! [`Handshake::initiate`] / [`Handshake::respond`] build the two
//! sides; [`Handshake::poll`] advances one without blocking (useful
//! where both ends run in one task) and [`Handshake::complete`] awaits
//! the ring. The message formats and key schedule are documented on
//! the [`super`] module.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use narf_ipc::TrySendError;
use subtle::ConstantTimeEq;

use super::record::{ContentType, Frame, RxState, TrafficKeys, TxState};
use super::schedule::{self, Secret, HANDSHAKE_SALT};
use super::{
    check_cap, Aead, Config, Error, Kem, KeyCap, LocalIdentity, PeerIdentity, RingEnd, Role,
    SecureRing, SigAlg, VERSION,
};
use crate::api::{self, CryptoError as ApiError, KemTfm, SigTfm};

const MSG_HELLO: u8 = 1;
const MSG_REPLY: u8 = 2;
const MSG_AUTH: u8 = 3;
const MSG_FINISHED: u8 = 4;

/// Largest handshake message accepted.
const MAX_HANDSHAKE_MESSAGE: usize = 1 << 16;

/// Handshake progress.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Progress {
    /// Waiting for the peer, or for ring space.
    Pending,
    /// Keys established and the last flight sent: call
    /// [`Handshake::into_ring`].
    Established,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum State {
    WaitHello,
    WaitReply,
    WaitResponderAuth,
    WaitInitiatorAuth,
    Established,
    Failed,
}

struct Signer {
    alg: SigAlg,
    key_id: [u8; 32],
    tfm: SigTfm,
}

/// One side of a SecureRing handshake in progress.
pub struct Handshake<const N: usize> {
    end: RingEnd<N>,
    cap: KeyCap,
    role: Role,
    cfg: Config,
    state: State,
    failure: Option<Error>,
    transcript: Vec<u8>,
    signers: Vec<Signer>,
    peer: PeerIdentity,
    /// The initiator's KEM, once chosen.
    kem_alg: Option<Kem>,
    kem: Option<KemTfm>,
    suite: Option<Aead>,
    master: Option<Secret>,
    hs_tx: Option<TxState>,
    hs_rx: Option<RxState>,
    tx_finished: Option<Secret>,
    rx_finished: Option<Secret>,
    app: Option<(Secret, Secret)>,
    outbox: VecDeque<Frame>,
}

impl<const N: usize> core::fmt::Debug for Handshake<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Handshake")
            .field("role", &self.role)
            .field("state", &self.state)
            .field("failure", &self.failure)
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

fn unsupported(e: ApiError) -> Error {
    match e {
        ApiError::NotFound => Error::Unsupported,
        e => e.into(),
    }
}

fn message(t: u8, body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(4 + body.len());
    m.push(t);
    m.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    m.extend_from_slice(body);
    m
}

/// Split one message off `buf`: `(type, body, rest)`.
fn split_message(buf: &[u8]) -> Result<(u8, &[u8], &[u8]), Error> {
    if buf.len() < 4 {
        return Err(Error::Decode);
    }
    let len = u32::from_be_bytes([0, buf[1], buf[2], buf[3]]) as usize;
    if len > MAX_HANDSHAKE_MESSAGE || buf.len() < 4 + len {
        return Err(Error::Decode);
    }
    Ok((buf[0], &buf[4..4 + len], &buf[4 + len..]))
}

/// The body of `buf`, which must be exactly one message of type `t`.
fn only_message(buf: &[u8], t: u8) -> Result<&[u8], Error> {
    let (ty, body, rest) = split_message(buf)?;
    if ty != t {
        return Err(Error::Unexpected);
    }
    if !rest.is_empty() {
        return Err(Error::Decode);
    }
    Ok(body)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.0.len() < n {
            return Err(Error::Decode);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }

    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<usize, Error> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]) as usize)
    }

    fn array<const M: usize>(&mut self) -> Result<[u8; M], Error> {
        let mut a = [0u8; M];
        a.copy_from_slice(self.take(M)?);
        Ok(a)
    }

    fn end(&self) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Decode)
        }
    }
}

fn put_u16(v: &mut Vec<u8>, n: usize) -> Result<(), Error> {
    let n = u16::try_from(n).map_err(|_| Error::TooLarge)?;
    v.extend_from_slice(&n.to_be_bytes());
    Ok(())
}

fn random32() -> Result<[u8; 32], Error> {
    let mut n = [0u8; 32];
    crate::try_fill_random_bytes(&mut n).map_err(|_| Error::Entropy)?;
    Ok(n)
}

/// What an `Auth` entry signs.
fn signed_content(signer: Role, alg: SigAlg, key_id: &[u8; 32], th: &[u8; 32]) -> Vec<u8> {
    let mut v = Vec::with_capacity(19 + 14 + 2 + 64);
    v.extend_from_slice(b"NARF SecureRing v1 ");
    v.extend_from_slice(match signer {
        Role::Initiator => b"initiator auth",
        Role::Responder => b"responder auth",
    });
    v.push(0);
    v.push(alg.id());
    v.extend_from_slice(key_id);
    v.extend_from_slice(th);
    v
}

impl<const N: usize> Handshake<N> {
    fn new(
        end: RingEnd<N>,
        cap: KeyCap,
        role: Role,
        local: &LocalIdentity,
        peer: &PeerIdentity,
        cfg: &Config,
    ) -> Result<Self, Error> {
        cfg.check()?;
        check_cap(&cap)?;
        if local.is_empty() || peer.is_empty() {
            return Err(Error::Config);
        }
        for (alg, _) in &peer.keys {
            api::alloc_sig(alg.api_name()).map_err(unsupported)?;
        }
        let mut signers = Vec::with_capacity(local.keys.len());
        for k in &local.keys {
            let mut tfm = api::alloc_sig(k.alg.api_name()).map_err(unsupported)?;
            tfm.set_priv_key(&k.secret)?;
            signers.push(Signer {
                alg: k.alg,
                key_id: schedule::hash(&k.public),
                tfm,
            });
        }
        Ok(Self {
            end,
            cap,
            role,
            cfg: cfg.clone(),
            state: State::WaitHello,
            failure: None,
            transcript: Vec::new(),
            signers,
            peer: peer.clone(),
            kem_alg: None,
            kem: None,
            suite: None,
            master: None,
            hs_tx: None,
            hs_rx: None,
            tx_finished: None,
            rx_finished: None,
            app: None,
            outbox: VecDeque::new(),
        })
    }

    /// Start a handshake as the initiator: generates the ephemeral KEM
    /// key pair and sends Hello. `local` signs for this end; `peer` is
    /// what the responder must prove it holds.
    pub fn initiate(
        end: RingEnd<N>,
        cap: KeyCap,
        local: &LocalIdentity,
        peer: &PeerIdentity,
        cfg: &Config,
    ) -> Result<Self, Error> {
        let mut hs = Self::new(end, cap, Role::Initiator, local, peer, cfg)?;
        // The first configured KEM the crypto API provides (a FIPS
        // build, for one, refuses X-Wing but keeps X25519MLKEM768).
        let (kem_alg, mut kem) = hs
            .cfg
            .kems
            .iter()
            .find_map(|&k| api::alloc_kem(k.api_name()).ok().map(|t| (k, t)))
            .ok_or(Error::Unsupported)?;
        let ek = kem.keygen()?;
        let mut body = Vec::with_capacity(5 + hs.cfg.aeads.len() + 32 + ek.len());
        body.push(VERSION);
        body.push(kem_alg.id());
        body.push(hs.cfg.aeads.len() as u8);
        body.extend(hs.cfg.aeads.iter().map(|a| a.id()));
        body.extend_from_slice(&random32()?);
        put_u16(&mut body, ek.len())?;
        body.extend_from_slice(&ek);
        let hello = message(MSG_HELLO, &body);
        hs.transcript.extend_from_slice(&hello);
        hs.kem_alg = Some(kem_alg);
        hs.kem = Some(kem);
        hs.outbox.push_back(Frame::Hello(hello));
        hs.state = State::WaitReply;
        hs.flush()?;
        Ok(hs)
    }

    /// Wait for a handshake as the responder.
    pub fn respond(
        end: RingEnd<N>,
        cap: KeyCap,
        local: &LocalIdentity,
        peer: &PeerIdentity,
        cfg: &Config,
    ) -> Result<Self, Error> {
        Self::new(end, cap, Role::Responder, local, peer, cfg)
    }

    /// This side's role.
    pub fn role(&self) -> Role {
        self.role
    }

    /// The error that ended the handshake, if one did.
    pub fn failure(&self) -> Option<Error> {
        self.failure
    }

    /// Whether any handshake secret is still held (false after
    /// failure, and after establishment apart from the two traffic
    /// secrets [`Handshake::into_ring`] consumes).
    #[doc(hidden)]
    pub fn __holds_handshake_secrets_for_test(&self) -> bool {
        self.kem.is_some()
            || self.master.is_some()
            || self.hs_tx.is_some()
            || self.hs_rx.is_some()
            || self.tx_finished.is_some()
            || self.rx_finished.is_some()
            || !self.signers.is_empty()
    }

    /// Wipe everything secret and latch `e`.
    fn fail(&mut self, e: Error) -> Error {
        self.state = State::Failed;
        if self.failure.is_none() {
            self.failure = Some(e);
        }
        self.drop_handshake_secrets();
        self.app = None;
        self.outbox.clear();
        e
    }

    fn drop_handshake_secrets(&mut self) {
        self.kem = None;
        self.master = None;
        self.hs_tx = None;
        self.hs_rx = None;
        self.tx_finished = None;
        self.rx_finished = None;
        self.signers.clear();
    }

    fn flush(&mut self) -> Result<(), Error> {
        while let Some(f) = self.outbox.pop_front() {
            match self.end.tx.try_send(f) {
                Ok(()) => {}
                Err(TrySendError::Full(f)) => {
                    self.outbox.push_front(f);
                    break;
                }
                Err(TrySendError::Closed(_)) => return Err(self.fail(Error::Disconnected)),
            }
        }
        Ok(())
    }

    /// Advance without blocking: send what is queued, process what
    /// has arrived.
    pub fn poll(&mut self) -> Result<Progress, Error> {
        if let Some(e) = self.failure {
            return Err(e);
        }
        loop {
            self.flush()?;
            if self.state == State::Established {
                return Ok(if self.outbox.is_empty() {
                    Progress::Established
                } else {
                    Progress::Pending
                });
            }
            match self.end.rx.try_recv() {
                Ok(Some(f)) => self.on_frame(f)?,
                Ok(None) => return Ok(Progress::Pending),
                Err(_) => return Err(self.fail(Error::Disconnected)),
            }
        }
    }

    /// Run the handshake to completion, waiting on the rings.
    pub async fn complete(mut self) -> Result<SecureRing<N>, Error> {
        if let Some(e) = self.failure {
            return Err(e);
        }
        loop {
            while let Some(f) = self.outbox.pop_front() {
                if self.end.tx.send(f).await.is_err() {
                    return Err(self.fail(Error::Disconnected));
                }
            }
            if self.state == State::Established {
                return self.into_ring();
            }
            match self.end.rx.recv().await {
                Ok(f) => self.on_frame(f)?,
                Err(_) => return Err(self.fail(Error::Disconnected)),
            }
        }
    }

    /// The established channel.
    pub fn into_ring(self) -> Result<SecureRing<N>, Error> {
        if let Some(e) = self.failure {
            return Err(e);
        }
        if self.state != State::Established || !self.outbox.is_empty() {
            return Err(Error::Unexpected);
        }
        let (Some((i_ap, r_ap)), Some(suite)) = (self.app, self.suite) else {
            return Err(Error::Unexpected);
        };
        SecureRing::from_secrets(
            self.end, self.cap, self.role, suite, &i_ap, &r_ap, &self.cfg,
        )
    }

    fn on_frame(&mut self, frame: Frame) -> Result<(), Error> {
        let r = check_cap(&self.cap).and_then(|()| match (self.state, frame) {
            (State::WaitHello, Frame::Hello(m)) => self.on_hello(&m),
            (State::WaitReply, Frame::Hello(m)) => self.on_reply(&m),
            (
                State::WaitResponderAuth | State::WaitInitiatorAuth,
                f @ (Frame::Inline(_) | Frame::Bulk(_)),
            ) => self.on_auth(f),
            _ => Err(Error::Unexpected),
        });
        r.map_err(|e| self.fail(e))
    }

    /// Responder: Hello → Reply, then Auth_R ‖ Finished_R.
    fn on_hello(&mut self, m: &[u8]) -> Result<(), Error> {
        let mut r = Reader(only_message(m, MSG_HELLO)?);
        if r.u8()? != VERSION {
            return Err(Error::Version);
        }
        let kem_alg = Kem::from_id(r.u8()?)
            .filter(|k| self.cfg.kems.contains(k))
            .ok_or(Error::Unsupported)?;
        let n = r.u8()? as usize;
        let offered = r.take(n)?;
        let suite = offered
            .iter()
            .filter_map(|&id| Aead::from_id(id))
            .find(|a| self.cfg.aeads.contains(a))
            .ok_or(Error::Unsupported)?;
        r.take(32)?;
        let ek_len = r.u16()?;
        let ek = r.take(ek_len)?;
        r.end()?;

        let kem = api::alloc_kem(kem_alg.api_name()).map_err(unsupported)?;
        let (ct, ss) = kem.encaps(ek).map_err(|e| match e {
            ApiError::BadKey | ApiError::BadLength => Error::Decode,
            e => e.into(),
        })?;
        let mut body = Vec::with_capacity(3 + 32 + 2 + ct.len());
        body.push(VERSION);
        body.push(kem_alg.id());
        body.push(suite.id());
        body.extend_from_slice(&random32()?);
        put_u16(&mut body, ct.len())?;
        body.extend_from_slice(&ct);
        let reply = message(MSG_REPLY, &body);

        self.transcript.extend_from_slice(m);
        self.transcript.extend_from_slice(&reply);
        self.outbox.push_back(Frame::Hello(reply));
        self.suite = Some(suite);
        self.key_handshake(&ss)?;
        let flight = self.auth_flight()?;
        let frame = self
            .hs_tx
            .as_mut()
            .ok_or(Error::Unexpected)?
            .seal(ContentType::Handshake, &flight)?;
        self.outbox.push_back(frame);
        self.state = State::WaitInitiatorAuth;
        Ok(())
    }

    /// Initiator: Reply → handshake keys.
    fn on_reply(&mut self, m: &[u8]) -> Result<(), Error> {
        let mut r = Reader(only_message(m, MSG_REPLY)?);
        if r.u8()? != VERSION {
            return Err(Error::Version);
        }
        if Some(r.u8()?) != self.kem_alg.map(Kem::id) {
            return Err(Error::Decode);
        }
        let suite = Aead::from_id(r.u8()?)
            .filter(|a| self.cfg.aeads.contains(a))
            .ok_or(Error::Unsupported)?;
        r.take(32)?;
        let ct_len = r.u16()?;
        let ct = r.take(ct_len)?;
        r.end()?;

        // Taking the KEM handle drops (and wipes) the decapsulation
        // key once `ss` is out.
        let kem = self.kem.take().ok_or(Error::Unexpected)?;
        let ss = kem.decaps(ct).map_err(|e| match e {
            ApiError::BadKey | ApiError::BadLength => Error::Decode,
            e => e.into(),
        })?;
        drop(kem);
        self.transcript.extend_from_slice(m);
        self.suite = Some(suite);
        self.key_handshake(&ss)?;
        self.state = State::WaitResponderAuth;
        Ok(())
    }

    /// Handshake secrets from the KEM shared secret and the transcript
    /// through Reply.
    fn key_handshake(&mut self, ss: &[u8]) -> Result<(), Error> {
        let suite = self.suite.ok_or(Error::Unexpected)?;
        let hs = schedule::extract(HANDSHAKE_SALT, ss);
        let th = schedule::hash(&self.transcript);
        let i_hs = schedule::derive(&hs, b"i hs", &th);
        let r_hs = schedule::derive(&hs, b"r hs", &th);
        let derived = schedule::derive(&hs, b"derived", b"");
        self.master = Some(schedule::extract(&derived[..], &[0u8; 32]));
        let (tx, rx) = match self.role {
            Role::Initiator => (&i_hs, &r_hs),
            Role::Responder => (&r_hs, &i_hs),
        };
        self.hs_tx = Some(TxState::new(
            TrafficKeys::new(suite, tx, 0)?,
            self.role.tx_dir(),
            u64::MAX,
        ));
        self.hs_rx = Some(RxState::new(
            TrafficKeys::new(suite, rx, 0)?,
            self.role.rx_dir(),
        ));
        self.tx_finished = Some(schedule::derive(tx, b"finished", b""));
        self.rx_finished = Some(schedule::derive(rx, b"finished", b""));
        Ok(())
    }

    /// This side's Auth ‖ Finished, appended to the transcript.
    fn auth_flight(&mut self) -> Result<Vec<u8>, Error> {
        let th = schedule::hash(&self.transcript);
        let mut body = alloc::vec![self.signers.len() as u8];
        for s in &self.signers {
            let content = signed_content(self.role, s.alg, &s.key_id, &th);
            let sig = s.tfm.sign_sync(&content)?;
            body.push(s.alg.id());
            body.extend_from_slice(&s.key_id);
            put_u16(&mut body, sig.len())?;
            body.extend_from_slice(&sig);
        }
        let auth = message(MSG_AUTH, &body);
        self.transcript.extend_from_slice(&auth);
        let key = self.tx_finished.as_ref().ok_or(Error::Unexpected)?;
        let mac = schedule::hmac(&key[..], &schedule::hash(&self.transcript));
        let fin = message(MSG_FINISHED, &mac[..]);
        self.transcript.extend_from_slice(&fin);
        let mut flight = auth;
        flight.extend_from_slice(&fin);
        Ok(flight)
    }

    /// Check an `Auth` body against the pinned peer keys.
    fn verify_auth(&self, signer: Role, body: &[u8], th: &[u8; 32]) -> Result<(), Error> {
        let mut r = Reader(body);
        let n = r.u8()? as usize;
        if n != self.peer.keys.len() {
            return Err(Error::BadIdentity);
        }
        let mut used = alloc::vec![false; n];
        for _ in 0..n {
            let alg = SigAlg::from_id(r.u8()?).ok_or(Error::BadIdentity)?;
            let key_id: [u8; 32] = r.array()?;
            let sig_len = r.u16()?;
            let sig = r.take(sig_len)?;
            let idx = self
                .peer
                .keys
                .iter()
                .position(|(a, pk)| *a == alg && schedule::hash(pk) == key_id)
                .ok_or(Error::BadIdentity)?;
            if used[idx] {
                return Err(Error::BadIdentity);
            }
            used[idx] = true;
            let mut tfm = api::alloc_sig(alg.api_name()).map_err(unsupported)?;
            tfm.set_pub_key(&self.peer.keys[idx].1);
            let content = signed_content(signer, alg, &key_id, th);
            tfm.verify_sync(&content, sig)
                .map_err(|_| Error::BadIdentity)?;
        }
        r.end()
    }

    /// Auth ‖ Finished from the peer; the initiator answers with its
    /// own. Either way the application secrets follow.
    fn on_auth(&mut self, frame: Frame) -> Result<(), Error> {
        let (ctype, pt) = self.hs_rx.as_mut().ok_or(Error::Unexpected)?.open(frame)?;
        if ctype != ContentType::Handshake as u8 {
            return Err(Error::Unexpected);
        }
        let (t, auth, rest) = split_message(&pt)?;
        if t != MSG_AUTH {
            return Err(Error::Unexpected);
        }
        let fin = only_message(rest, MSG_FINISHED)?;
        let peer_role = match self.role {
            Role::Initiator => Role::Responder,
            Role::Responder => Role::Initiator,
        };
        self.verify_auth(peer_role, auth, &schedule::hash(&self.transcript))?;
        self.transcript.extend_from_slice(&pt[..4 + auth.len()]);
        let key = self.rx_finished.as_ref().ok_or(Error::Unexpected)?;
        let expect = schedule::hmac(&key[..], &schedule::hash(&self.transcript));
        if fin.len() != 32 || !bool::from(fin.ct_eq(&expect[..])) {
            return Err(Error::BadFinished);
        }
        self.transcript.extend_from_slice(rest);
        if self.role == Role::Initiator {
            let flight = self.auth_flight()?;
            let frame = self
                .hs_tx
                .as_mut()
                .ok_or(Error::Unexpected)?
                .seal(ContentType::Handshake, &flight)?;
            self.outbox.push_back(frame);
        }
        let master = self.master.take().ok_or(Error::Unexpected)?;
        let th = schedule::hash(&self.transcript);
        self.app = Some((
            schedule::derive(&master, b"i ap", &th),
            schedule::derive(&master, b"r ap", &th),
        ));
        self.drop_handshake_secrets();
        self.state = State::Established;
        Ok(())
    }
}
