// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2015-2019 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - drivers/net/wireguard/cookie.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/wireguard/cookie.c
//   Original authors: Jason A. Donenfeld
// - drivers/net/wireguard/cookie.h (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/net/wireguard/cookie.h
//   Original authors: Jason A. Donenfeld
// Modified for NARF. Attribution updated 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! Handshake MACs and cookies (whitepaper §5.4.4, §5.4.7,
//! wireguard.com/protocol). The four MAC states and the order they are
//! checked in follow Linux's `cookie.c`.
//!
//! Every handshake message carries `mac1 = MAC(HASH(LABEL_MAC1 ||
//! Sr_pub), msg[..mac1])`, proving the sender knows the receiver's public
//! key, and `mac2 = MAC(cookie, msg[..mac2])` once it holds a cookie. A
//! responder under load answers a handshake whose `mac2` does not verify
//! with a cookie reply: `cookie = MAC(Rm, source address || port)` with a
//! secret `Rm` changed every two minutes, sent encrypted as
//! `XAEAD(HASH(LABEL_COOKIE || Sr_pub), nonce, cookie, mac1)`.

use zeroize::Zeroizing;

use super::addr::{Endpoint, IpAddr};
use super::primitives::{ct_eq, hash, mac, xaead_open, xaead_seal, HASH_LEN, MAC_LEN, TAG_LEN};

pub const LABEL_MAC1: &[u8] = b"mac1----";
pub const LABEL_COOKIE: &[u8] = b"cookie--";
const NSEC_PER_SEC: u64 = 1_000_000_000;
/// How long a cookie secret (responder) or a cookie (initiator) lives.
pub const COOKIE_SECRET_MAX_AGE_NS: u64 = 120 * NSEC_PER_SEC;
/// Slack for the cookie's flight time: an initiator stops using a cookie
/// this long before the responder would have changed its secret.
pub const COOKIE_SECRET_LATENCY_NS: u64 = 5 * NSEC_PER_SEC;
pub const COOKIE_LEN: usize = 16;
pub const COOKIE_NONCE_LEN: usize = 24;
/// Cookie reply layout: type, reserved, receiver index, nonce, cookie.
const REPLY_RECEIVER: usize = 4;
const REPLY_NONCE: usize = 8;
const REPLY_COOKIE: usize = 32;
pub const REPLY_LEN: usize = 64;

/// The keys derived from a public key.
fn mac1_key(public: &[u8; 32]) -> [u8; HASH_LEN] {
    hash(&[LABEL_MAC1, public])
}

fn cookie_key(public: &[u8; 32]) -> [u8; HASH_LEN] {
    hash(&[LABEL_COOKIE, public])
}

/// The offsets of mac1 and mac2 in a handshake message (the last 32
/// bytes).
fn mac_offsets(msg: &[u8]) -> Option<(usize, usize)> {
    let n = msg.len();
    (n >= 2 * MAC_LEN).then(|| (n - 2 * MAC_LEN, n - MAC_LEN))
}

/// What a received handshake message's MACs prove.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MacState {
    InvalidMac,
    ValidMacButNoCookie,
    ValidMacWithCookieButRatelimited,
    ValidMacWithCookie,
}

/// The responder side (`cookie_checker`), one per device.
pub struct CookieChecker {
    secret: Zeroizing<[u8; HASH_LEN]>,
    secret_birthdate: Option<u64>,
    mac1_key: [u8; HASH_LEN],
    cookie_key: Zeroizing<[u8; HASH_LEN]>,
}

impl core::fmt::Debug for CookieChecker {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CookieChecker").finish_non_exhaustive()
    }
}

impl Default for CookieChecker {
    fn default() -> Self {
        Self {
            secret: Zeroizing::new([0; HASH_LEN]),
            secret_birthdate: None,
            mac1_key: [0; HASH_LEN],
            cookie_key: Zeroizing::new([0; HASH_LEN]),
        }
    }
}

/// The bytes a cookie is computed over: the source address and the UDP
/// source port (big-endian).
fn source_bytes(src: &Endpoint, out: &mut [u8; 18]) -> usize {
    match src.addr {
        IpAddr::V4(a) => {
            out[..4].copy_from_slice(&a);
            out[4..6].copy_from_slice(&src.port.to_be_bytes());
            6
        }
        IpAddr::V6(a) => {
            out[..16].copy_from_slice(&a);
            out[16..18].copy_from_slice(&src.port.to_be_bytes());
            18
        }
    }
}

impl CookieChecker {
    /// Recompute the keys for the device's (new) public key; `None` when
    /// the device has no identity.
    pub fn precompute_device_keys(&mut self, public: Option<&[u8; 32]>) {
        match public {
            Some(p) => {
                self.mac1_key = mac1_key(p);
                *self.cookie_key = cookie_key(p);
            }
            None => {
                self.mac1_key = [0; HASH_LEN];
                *self.cookie_key = [0; HASH_LEN];
            }
        }
    }

    /// Use `secret` as the cookie secret from `now` (known-answer tests).
    #[cfg(any(test, feature = "kernel-test"))]
    pub(crate) fn set_secret_for_test(&mut self, secret: &[u8; HASH_LEN], now: u64) {
        *self.secret = *secret;
        self.secret_birthdate = Some(now);
    }

    /// The current cookie for `src`, rotating the secret when it is older
    /// than two minutes.
    fn make_cookie(&mut self, src: &Endpoint, now: u64) -> [u8; COOKIE_LEN] {
        if self
            .secret_birthdate
            .is_none_or(|b| now.saturating_sub(b) >= COOKIE_SECRET_MAX_AGE_NS)
        {
            crate::ip_output::get_random_bytes(&mut *self.secret);
            self.secret_birthdate = Some(now);
        }
        let mut buf = [0u8; 18];
        let n = source_bytes(src, &mut buf);
        mac(&*self.secret, &[&buf[..n]])
    }

    /// Check a received handshake message's MACs from `src`. Without
    /// `check_cookie` (not under load) a valid mac1 is enough; under load
    /// mac2 must carry this source's cookie and the source must pass the
    /// rate limiter (`allow`).
    pub fn validate(
        &mut self,
        msg: &[u8],
        src: &Endpoint,
        check_cookie: bool,
        now: u64,
        allow: impl FnOnce() -> bool,
    ) -> MacState {
        let Some((m1, m2)) = mac_offsets(msg) else {
            return MacState::InvalidMac;
        };
        let want1 = mac(&self.mac1_key, &[&msg[..m1]]);
        if !ct_eq(&want1, &msg[m1..m2]) {
            return MacState::InvalidMac;
        }
        if !check_cookie {
            return MacState::ValidMacButNoCookie;
        }
        let cookie = Zeroizing::new(self.make_cookie(src, now));
        let want2 = mac(&*cookie, &[&msg[..m2]]);
        if !ct_eq(&want2, &msg[m2..]) {
            return MacState::ValidMacButNoCookie;
        }
        if !allow() {
            return MacState::ValidMacWithCookieButRatelimited;
        }
        MacState::ValidMacWithCookie
    }

    /// The cookie reply to handshake message `msg` (whose sender index is
    /// `receiver_index`) from `src`. `None` also until the random pool is
    /// seeded (`get_random_bytes_wait`).
    pub fn create_reply(
        &mut self,
        msg: &[u8],
        receiver_index: u32,
        src: &Endpoint,
        now: u64,
    ) -> Option<[u8; REPLY_LEN]> {
        let mut nonce = [0u8; COOKIE_NONCE_LEN];
        if !crate::ip_output::get_random_bytes_seeded(&mut nonce) {
            return None;
        }
        self.create_reply_with(msg, receiver_index, src, now, &nonce)
    }

    /// [`Self::create_reply`] with a given nonce (known-answer tests).
    pub(crate) fn create_reply_with(
        &mut self,
        msg: &[u8],
        receiver_index: u32,
        src: &Endpoint,
        now: u64,
        nonce: &[u8; COOKIE_NONCE_LEN],
    ) -> Option<[u8; REPLY_LEN]> {
        let (m1, m2) = mac_offsets(msg)?;
        let mut out = [0u8; REPLY_LEN];
        out[0] = 3;
        out[REPLY_RECEIVER..REPLY_RECEIVER + 4].copy_from_slice(&receiver_index.to_le_bytes());
        out[REPLY_NONCE..REPLY_NONCE + COOKIE_NONCE_LEN].copy_from_slice(nonce);
        let cookie = Zeroizing::new(self.make_cookie(src, now));
        out[REPLY_COOKIE..REPLY_COOKIE + COOKIE_LEN].copy_from_slice(&*cookie);
        xaead_seal(
            &self.cookie_key,
            nonce,
            &msg[m1..m2],
            &mut out[REPLY_COOKIE..REPLY_COOKIE + COOKIE_LEN + TAG_LEN],
            COOKIE_LEN,
        );
        Some(out)
    }
}

/// The initiator side (`cookie`), one per peer.
pub struct CookieMaker {
    mac1_key: [u8; HASH_LEN],
    cookie_key: Zeroizing<[u8; HASH_LEN]>,
    cookie: Zeroizing<[u8; COOKIE_LEN]>,
    cookie_birthdate: Option<u64>,
    last_mac1_sent: [u8; MAC_LEN],
    have_sent_mac1: bool,
}

impl core::fmt::Debug for CookieMaker {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CookieMaker")
            .field("has_cookie", &self.cookie_birthdate.is_some())
            .finish_non_exhaustive()
    }
}

impl CookieMaker {
    /// For a peer whose static public key is `peer_public`.
    pub fn new(peer_public: &[u8; 32]) -> Self {
        Self {
            mac1_key: mac1_key(peer_public),
            cookie_key: Zeroizing::new(cookie_key(peer_public)),
            cookie: Zeroizing::new([0; COOKIE_LEN]),
            cookie_birthdate: None,
            last_mac1_sent: [0; MAC_LEN],
            have_sent_mac1: false,
        }
    }

    /// Fill in mac1 and (with a fresh cookie) mac2 of an outgoing
    /// handshake message.
    pub fn add_macs(&mut self, msg: &mut [u8], now: u64) {
        let Some((m1, m2)) = mac_offsets(msg) else {
            return;
        };
        let m = mac(&self.mac1_key, &[&msg[..m1]]);
        msg[m1..m2].copy_from_slice(&m);
        self.last_mac1_sent = m;
        self.have_sent_mac1 = true;
        let fresh = self.cookie_birthdate.is_some_and(|b| {
            now.saturating_sub(b) < COOKIE_SECRET_MAX_AGE_NS - COOKIE_SECRET_LATENCY_NS
        });
        if fresh {
            let m = mac(&*self.cookie, &[&msg[..m2]]);
            msg[m2..].copy_from_slice(&m);
        } else {
            msg[m2..].fill(0);
        }
    }

    /// Take the cookie out of a cookie reply to the last message we sent.
    pub fn consume_reply(&mut self, reply: &[u8], now: u64) -> bool {
        if reply.len() != REPLY_LEN || !self.have_sent_mac1 {
            return false;
        }
        let Ok(nonce) = <[u8; COOKIE_NONCE_LEN]>::try_from(&reply[REPLY_NONCE..REPLY_COOKIE])
        else {
            return false;
        };
        let mut buf = Zeroizing::new([0u8; COOKIE_LEN + TAG_LEN]);
        buf.copy_from_slice(&reply[REPLY_COOKIE..]);
        if !xaead_open(&self.cookie_key, &nonce, &self.last_mac1_sent, &mut *buf) {
            return false;
        }
        self.cookie.copy_from_slice(&buf[..COOKIE_LEN]);
        self.cookie_birthdate = Some(now);
        self.have_sent_mac1 = false;
        true
    }

    /// Whether a usable cookie is held (tests).
    pub fn has_cookie(&self, now: u64) -> bool {
        self.cookie_birthdate.is_some_and(|b| {
            now.saturating_sub(b) < COOKIE_SECRET_MAX_AGE_NS - COOKIE_SECRET_LATENCY_NS
        })
    }
}

/// The receiver index of a cookie reply.
pub fn reply_receiver(reply: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(
        reply
            .get(REPLY_RECEIVER..REPLY_RECEIVER + 4)?
            .try_into()
            .ok()?,
    ))
}
