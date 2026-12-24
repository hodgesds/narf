// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): none (Linux has no authenticated
// IPC ring).
// Linux kernel credits: see LICENSES.md.

//! An established SecureRing endpoint: the data path.

use alloc::vec::Vec;

use narf_ipc::TrySendError;
use zeroize::Zeroizing;

use super::record::{ContentType, RxState, TrafficKeys, TxState};
use super::schedule::{self, Secret};
use super::{check_cap, ring_pair, Aead, Config, Error, KeyCap, RingEnd, Role};

/// One end of an established SecureRing over `N`-slot rings.
///
/// Built by a completed [`super::Handshake`] or, between co-trusted
/// peers, by [`SecureRing::co_trusted_pair`] /
/// [`SecureRing::from_direct_key`].
pub struct SecureRing<const N: usize> {
    end: RingEnd<N>,
    cap: KeyCap,
    role: Role,
    suite: Aead,
    tx: TxState,
    rx: RxState,
    auth_failures: u32,
    max_auth_failures: u32,
    /// Set once the channel is unusable; its keys are already wiped.
    dead: Option<Error>,
}

impl<const N: usize> core::fmt::Debug for SecureRing<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SecureRing")
            .field("role", &self.role)
            .field("suite", &self.suite)
            .field("tx_epoch", &self.tx.epoch())
            .field("rx_epoch", &self.rx.epoch())
            .field("dead", &self.dead)
            .finish_non_exhaustive()
    }
}

impl<const N: usize> SecureRing<N> {
    /// An endpoint from its two application traffic secrets.
    pub(super) fn from_secrets(
        end: RingEnd<N>,
        cap: KeyCap,
        role: Role,
        suite: Aead,
        i_ap: &[u8; 32],
        r_ap: &[u8; 32],
        cfg: &Config,
    ) -> Result<Self, Error> {
        let (tx_secret, rx_secret) = match role {
            Role::Initiator => (i_ap, r_ap),
            Role::Responder => (r_ap, i_ap),
        };
        let tx = TxState::new(
            TrafficKeys::new(suite, tx_secret, 0)?,
            role.tx_dir(),
            cfg.rekey_after,
        );
        let rx = RxState::new(TrafficKeys::new(suite, rx_secret, 0)?, role.rx_dir());
        Ok(Self {
            end,
            cap,
            role,
            suite,
            tx,
            rx,
            auth_failures: 0,
            max_auth_failures: cfg.max_auth_failures,
            dead: None,
        })
    }

    /// Co-trusted endpoint (same kernel image, same TCB): no handshake;
    /// the traffic secrets come from `direct_key`, salted with the
    /// image `measurement`:
    /// `prk = HKDF-Extract(measurement, direct_key)`,
    /// `i_ap = Expand-Label(prk, "i direct", "")`, `r_ap` likewise.
    /// Both ends must use the same key, measurement and AEAD (the
    /// first of `cfg.aeads`).
    pub fn from_direct_key(
        end: RingEnd<N>,
        cap: KeyCap,
        role: Role,
        direct_key: &[u8; 32],
        measurement: &[u8; 32],
        cfg: &Config,
    ) -> Result<Self, Error> {
        cfg.check()?;
        check_cap(&cap)?;
        let suite = cfg.aeads[0];
        let prk = schedule::extract(measurement, direct_key);
        let i_ap: Secret = schedule::derive(&prk, b"i direct", b"");
        let r_ap: Secret = schedule::derive(&prk, b"r direct", b"");
        Self::from_secrets(end, cap, role, suite, &i_ap, &r_ap, cfg)
    }

    /// A connected co-trusted pair over fresh `N`-slot rings, keyed
    /// with a fresh direct key from the key-material entropy source.
    /// The key is wiped once both endpoints hold their secrets. The
    /// first endpoint is the initiator.
    pub fn co_trusted_pair(
        cap: &KeyCap,
        measurement: &[u8; 32],
        cfg: &Config,
    ) -> Result<(Self, Self), Error> {
        let mut key: Secret = Zeroizing::new([0u8; 32]);
        crate::try_fill_key_material(&mut key[..]).map_err(|_| Error::Entropy)?;
        let (a, b) = ring_pair::<N>();
        let a = Self::from_direct_key(a, *cap, Role::Initiator, &key, measurement, cfg)?;
        let b = Self::from_direct_key(b, *cap, Role::Responder, &key, measurement, cfg)?;
        Ok((a, b))
    }

    /// This endpoint's role.
    pub fn role(&self) -> Role {
        self.role
    }

    /// The record AEAD.
    pub fn suite(&self) -> Aead {
        self.suite
    }

    /// Current send key epoch.
    pub fn tx_epoch(&self) -> u32 {
        self.tx.epoch()
    }

    /// Current receive key epoch.
    pub fn rx_epoch(&self) -> u32 {
        self.rx.epoch()
    }

    /// Why the channel is unusable, if it is.
    pub fn dead(&self) -> Option<Error> {
        self.dead
    }

    fn kill(&mut self, why: Error) -> Error {
        self.tx.wipe();
        self.rx.wipe();
        if self.dead.is_none() {
            self.dead = Some(why);
        }
        why
    }

    fn live(&mut self) -> Result<(), Error> {
        if let Some(e) = self.dead {
            return Err(e);
        }
        check_cap(&self.cap).map_err(|e| self.kill(e))
    }

    fn seal(&mut self, ctype: ContentType, msg: &[u8]) -> Result<super::Frame, Error> {
        self.live()?;
        match self.tx.seal(ctype, msg) {
            Err(Error::Exhausted) => Err(self.kill(Error::Exhausted)),
            r => r,
        }
    }

    /// Seal and enqueue `msg` without blocking. [`Error::Full`] when
    /// the ring has no free slot (the message is not sent).
    pub fn try_send(&mut self, msg: &[u8]) -> Result<(), Error> {
        let frame = self.seal(ContentType::Data, msg)?;
        match self.end.tx.try_send(frame) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => Err(Error::Full),
            Err(TrySendError::Closed(_)) => Err(Error::Disconnected),
        }
    }

    /// Seal and enqueue `msg`, waiting on the ring's waker while it is
    /// full.
    pub async fn send(&mut self, msg: &[u8]) -> Result<(), Error> {
        let frame = self.seal(ContentType::Data, msg)?;
        self.end
            .tx
            .send(frame)
            .await
            .map_err(|_| Error::Disconnected)
    }

    fn on_frame(&mut self, frame: super::Frame) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.live()?;
        match self.rx.open(frame) {
            Ok((ctype, pt)) if ctype == ContentType::Data as u8 => Ok(pt),
            Ok((ctype, pt)) if ctype == ContentType::Close as u8 && pt.is_empty() => {
                Err(self.kill(Error::Closed))
            }
            Ok(_) => Err(Error::Unexpected),
            Err(Error::Auth) => {
                self.auth_failures = self.auth_failures.saturating_add(1);
                if self.auth_failures >= self.max_auth_failures {
                    Err(self.kill(Error::Poisoned))
                } else {
                    Err(Error::Auth)
                }
            }
            Err(Error::Exhausted) => Err(self.kill(Error::Exhausted)),
            Err(e) => Err(e),
        }
    }

    /// Take and open the next record without blocking: `Ok(None)` when
    /// the ring is empty. A record that fails authentication, replays
    /// or is out of window is consumed and reported; the channel state
    /// is unchanged and the next call continues.
    pub fn try_recv(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
        self.live()?;
        match self.end.rx.try_recv() {
            Ok(Some(frame)) => self.on_frame(frame).map(Some),
            Ok(None) => Ok(None),
            Err(_) => Err(Error::Disconnected),
        }
    }

    /// Wait for and open the next record (see [`SecureRing::try_recv`]).
    pub async fn recv(&mut self) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.live()?;
        let frame = self.end.rx.recv().await.map_err(|_| Error::Disconnected)?;
        self.on_frame(frame)
    }

    /// Send an authenticated close and wipe the keys. The peer's next
    /// receive reports [`Error::Closed`].
    pub fn close(&mut self) -> Result<(), Error> {
        let sent = self.seal(ContentType::Close, &[]).and_then(|frame| {
            self.end.tx.try_send(frame).map_err(|e| match e {
                TrySendError::Full(_) => Error::Full,
                TrySendError::Closed(_) => Error::Disconnected,
            })
        });
        self.kill(Error::Closed);
        sent
    }

    /// The live key material (send secret ‖ IV ‖ receive secret ‖ IV),
    /// for tests that check it is wiped.
    #[doc(hidden)]
    pub fn __key_material_for_test(&self) -> Zeroizing<Vec<u8>> {
        let mut v = Zeroizing::new(Vec::with_capacity(88));
        self.tx.material(&mut v);
        self.rx.material(&mut v);
        v
    }
}

impl<const N: usize> Drop for SecureRing<N> {
    fn drop(&mut self) {
        self.tx.wipe();
        self.rx.wipe();
    }
}
