// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): drivers/net/wireguard/noise.c,
//   drivers/net/wireguard/cookie.c
// Linux kernel credits: see LICENSES.md.

//! Known-answer tests of the Noise_IKpsk2 handshake, transport data and
//! cookies against [`super::kat_vectors`] (group `net/wireguard`).

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};
use zeroize::Zeroizing;

use super::addr::{Endpoint, IpAddr};
use super::cookie::{CookieChecker, CookieMaker, MacState};
use super::kat_vectors::*;
use super::noise::{self, begin_consume_initiation, Handshake, StaticIdentity};

const NOW: u64 = 1_000_000_000_000;

fn identity(private: &[u8; 32]) -> StaticIdentity {
    let mut id = StaticIdentity::default();
    id.set_private(private);
    id
}

/// The handshake both ways, the transport keys, the replay checks.
fn handshake_transcript() -> Result<(), &'static str> {
    let id_i = identity(&SI);
    let id_r = identity(&SR);
    if id_i.public() != &SI_PUB || id_r.public() != &SR_PUB {
        return Err("X25519 public keys differ from the reference");
    }
    if noise::tai64n(1_800_000_000, 0x12ab_cdef) != TIMESTAMP {
        return Err("TAI64N encoding differs");
    }

    // Initiator: message 1.
    let mut hs_i = Handshake::new(&id_i, &SR_PUB, Some(&PSK));
    let mut init = hs_i
        .create_initiation_with(&id_i, INDEX_I, &TIMESTAMP, Zeroizing::new(EI))
        .ok_or("create_initiation")?;
    let mut maker_i = CookieMaker::new(&SR_PUB);
    maker_i.add_macs(&mut init, NOW);
    if init != INITIATION {
        return Err("initiation differs from the reference");
    }

    // Responder: consume it, message 2.
    let partial = begin_consume_initiation(&id_r, &INITIATION).ok_or("begin_consume")?;
    if partial.remote_static != SI_PUB {
        return Err("decrypted static key differs");
    }
    let mut hs_r = Handshake::new(&id_r, &SI_PUB, Some(&PSK));
    if !hs_r.consume_initiation(partial, &INITIATION, NOW) {
        return Err("consume_initiation");
    }
    let mut resp = hs_r
        .create_response_with(INDEX_R, Zeroizing::new(ER))
        .ok_or("create_response")?;
    CookieMaker::new(&SI_PUB).add_macs(&mut resp, NOW);
    if resp != RESPONSE {
        return Err("response differs from the reference");
    }
    let kp_r = hs_r.derive_keypair(NOW, 1).ok_or("responder keypair")?;
    if kp_r.is_initiator || kp_r.local_index != INDEX_R || kp_r.remote_index != INDEX_I {
        return Err("responder keypair indices");
    }

    // The same initiation again: a replayed timestamp, refused even past
    // the flood window.
    let again = begin_consume_initiation(&id_r, &INITIATION).ok_or("begin again")?;
    if hs_r.consume_initiation(again, &INITIATION, NOW + 1_000_000_000) {
        return Err("replayed initiation accepted");
    }

    // Initiator: consume message 2.
    if !hs_i.consume_response(&id_i, &RESPONSE) {
        return Err("consume_response");
    }
    let kp_i = hs_i.derive_keypair(NOW, 2).ok_or("initiator keypair")?;
    if !kp_i.is_initiator || kp_i.remote_index != INDEX_R {
        return Err("initiator keypair indices");
    }
    // A response to a finished handshake is not consumed twice.
    if hs_i.consume_response(&id_i, &RESPONSE) {
        return Err("response consumed twice");
    }

    // Transport data, both directions.
    let data = kp_i.encrypt(&PLAIN_I, 1420, NOW).map_err(|_| "encrypt")?;
    if data != DATA_I {
        return Err("initiator data differs from the reference");
    }
    let mut rx = DATA_I.to_vec();
    let (ctr, range) = kp_r.decrypt(&mut rx, NOW).ok_or("decrypt DATA_I")?;
    if ctr != 0 || rx[range.clone()][..PLAIN_I.len()] != PLAIN_I {
        return Err("decrypted data differs");
    }
    if rx[range][PLAIN_I.len()..].iter().any(|b| *b != 0) || noise::padded_len(60, 1420) != 64 {
        return Err("padding");
    }
    if kp_r.decrypt(&mut DATA_I.to_vec(), NOW).is_some() {
        return Err("replayed data accepted");
    }
    let reply = kp_r.encrypt(&PLAIN_R, 1420, NOW).map_err(|_| "encrypt r")?;
    if reply != DATA_R {
        return Err("responder data differs from the reference");
    }
    let keepalive = kp_r.encrypt(&[], 1420, NOW).map_err(|_| "keepalive")?;
    if keepalive != KEEPALIVE_R1 {
        return Err("keepalive differs from the reference");
    }
    // Out of order within the window is fine, once.
    let mut k = KEEPALIVE_R1.to_vec();
    let (c1, r1) = kp_i.decrypt(&mut k, NOW).ok_or("decrypt keepalive")?;
    if c1 != 1 || !r1.is_empty() {
        return Err("keepalive is not empty at counter 1");
    }
    let mut d = DATA_R.to_vec();
    if kp_i.decrypt(&mut d, NOW).is_none() {
        return Err("counter 0 after counter 1 refused");
    }
    if kp_i.decrypt(&mut DATA_R.to_vec(), NOW).is_some() {
        return Err("replayed counter 0 accepted");
    }
    // A flipped tag bit fails authentication and does not move the window.
    let mut bad = DATA_R.to_vec();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    if kp_r.decrypt(&mut bad, NOW).is_some() {
        return Err("forged data accepted");
    }
    // Sessions expire after Reject-After-Time.
    if kp_i.can_send(NOW + super::timers::REJECT_AFTER_TIME_NS) {
        return Err("session usable past Reject-After-Time");
    }
    Ok(())
}

fn smoke_wg_noise_known_answers() -> TestResult {
    handshake_transcript().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/wireguard", smoke_wg_noise_known_answers);

/// MAC1 / MAC2 checking, the cookie reply, and the initiator taking the
/// cookie into its next MAC2.
fn cookie_transcript() -> Result<(), &'static str> {
    let mut checker = CookieChecker::default();
    checker.precompute_device_keys(Some(&SR_PUB));
    checker.set_secret_for_test(&COOKIE_SECRET, NOW);
    let src = Endpoint::new(IpAddr::V4([192, 0, 2, 1]), 51820);
    if checker.validate(&INITIATION, &src, false, NOW, || true) != MacState::ValidMacButNoCookie {
        return Err("valid mac1 refused");
    }
    let mut bad = INITIATION;
    bad[120] ^= 1;
    if checker.validate(&bad, &src, false, NOW, || true) != MacState::InvalidMac {
        return Err("bad mac1 accepted");
    }
    if checker.validate(&INITIATION, &src, true, NOW, || true) != MacState::ValidMacButNoCookie {
        return Err("missing mac2 accepted under load");
    }
    let reply = checker
        .create_reply_with(&INITIATION, INDEX_I, &src, NOW, &COOKIE_NONCE)
        .ok_or("create_reply")?;
    if reply != COOKIE_REPLY {
        return Err("cookie reply differs from the reference");
    }
    if super::cookie::reply_receiver(&reply) != Some(INDEX_I) {
        return Err("reply receiver");
    }

    // The initiator sent INITIATION (so it knows its mac1), takes the
    // cookie, and the next initiation carries mac2.
    let mut maker = CookieMaker::new(&SR_PUB);
    let mut first = INITIATION;
    first[116..].fill(0);
    maker.add_macs(&mut first, NOW);
    let mut tampered = COOKIE_REPLY;
    tampered[40] ^= 1;
    if maker.consume_reply(&tampered, NOW) {
        return Err("tampered cookie reply accepted");
    }
    if !maker.consume_reply(&COOKIE_REPLY, NOW) || !maker.has_cookie(NOW) {
        return Err("cookie reply refused");
    }
    let mut second = INITIATION;
    second[116..].fill(0);
    maker.add_macs(&mut second, NOW + 1);
    if second[132..] != MAC2 || second[116..132] != INITIATION[116..132] {
        return Err("mac2 differs from the reference");
    }
    if checker.validate(&second, &src, true, NOW + 1, || true) != MacState::ValidMacWithCookie {
        return Err("mac2 refused");
    }
    if checker.validate(&second, &src, true, NOW + 1, || false)
        != MacState::ValidMacWithCookieButRatelimited
    {
        return Err("rate limit not applied");
    }
    // The cookie is bound to the source address and port.
    let other = Endpoint::new(IpAddr::V4([192, 0, 2, 1]), 51821);
    if checker.validate(&second, &other, true, NOW + 1, || true) != MacState::ValidMacButNoCookie {
        return Err("cookie valid for another port");
    }
    // The initiator stops using a cookie before the responder's secret
    // changes (Cookie-Secret-Max-Age less the latency allowance).
    let stale =
        NOW + super::cookie::COOKIE_SECRET_MAX_AGE_NS - super::cookie::COOKIE_SECRET_LATENCY_NS;
    let mut third = INITIATION;
    third[116..].fill(0);
    maker.add_macs(&mut third, stale);
    if third[132..].iter().any(|b| *b != 0) || maker.has_cookie(stale) {
        return Err("expired cookie still used");
    }
    // A responder's secret older than two minutes is replaced.
    if checker.validate(
        &second,
        &src,
        true,
        NOW + super::cookie::COOKIE_SECRET_MAX_AGE_NS,
        || true,
    ) != MacState::ValidMacButNoCookie
    {
        return Err("cookie secret not rotated");
    }
    Ok(())
}

fn smoke_wg_cookie_known_answers() -> TestResult {
    cookie_transcript().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/wireguard", smoke_wg_cookie_known_answers);

/// Low-order and missing keys: no handshake can be built or consumed.
fn bad_keys() -> Result<(), &'static str> {
    let id_i = identity(&SI);
    // An all-zero private key leaves the device without an identity.
    let none = identity(&[0; 32]);
    if none.has_identity() {
        return Err("zero private key gave an identity");
    }
    let mut hs = Handshake::new(&none, &SR_PUB, None);
    if hs.create_initiation(&none, 1, &TIMESTAMP).is_some() {
        return Err("initiation without an identity");
    }
    // A low-order peer key (the all-zero point) gives a zero DH.
    let mut low = Handshake::new(&id_i, &[0; 32], None);
    if low.create_initiation(&id_i, 1, &TIMESTAMP).is_some() {
        return Err("initiation to a low-order point");
    }
    // A wrong responder identity cannot open the initiation.
    let id_x = identity(&SI);
    if begin_consume_initiation(&id_x, &INITIATION).is_some() {
        return Err("initiation opened with the wrong key");
    }
    // A truncated message is refused.
    let short: Vec<u8> = INITIATION[..147].to_vec();
    if begin_consume_initiation(&identity(&SR), &short).is_some() {
        return Err("short initiation consumed");
    }
    Ok(())
}

fn smoke_wg_noise_bad_keys() -> TestResult {
    bad_keys().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/wireguard", smoke_wg_noise_bad_keys);

/// Until the random pool is seeded no handshake message with a key of ours and no
/// cookie reply is made; then they are.
fn no_seed_no_key() -> Result<(), &'static str> {
    let id_i = identity(&SI);
    let id_r = identity(&SR);
    let src = Endpoint::new(IpAddr::V4([192, 0, 2, 1]), 51820);
    let messages = || {
        let mut hs_i = Handshake::new(&id_i, &SR_PUB, Some(&PSK));
        let init = hs_i.create_initiation(&id_i, INDEX_I, &TIMESTAMP).is_some();
        let mut hs_r = Handshake::new(&id_r, &SI_PUB, Some(&PSK));
        let consumed = begin_consume_initiation(&id_r, &INITIATION)
            .is_some_and(|partial| hs_r.consume_initiation(partial, &INITIATION, NOW));
        let resp = hs_r.create_response(INDEX_R).is_some();
        let mut checker = CookieChecker::default();
        checker.precompute_device_keys(Some(id_r.public()));
        let reply = checker
            .create_reply(&INITIATION, INDEX_I, &src, NOW)
            .is_some();
        (consumed, [init, resp, reply])
    };
    let without = crate::ip_output::with_random_hooks(
        |buf| {
            buf.fill(7);
            false
        },
        || false,
        messages,
    );
    if without != (true, [false; 3]) {
        return Err("a message was made without a seed");
    }
    let with = crate::ip_output::with_random_hooks(
        |buf| {
            buf.fill(7);
            true
        },
        || true,
        messages,
    );
    if with != (true, [true; 3]) {
        return Err("no message was made with a seed");
    }
    Ok(())
}

fn smoke_wg_keys_need_a_seeded_pool() -> TestResult {
    no_seed_no_key().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/wireguard", smoke_wg_keys_need_a_seeded_pool);

#[cfg(test)]
mod host {
    #[test]
    fn wireguard_known_answers() {
        assert_eq!(super::handshake_transcript(), Ok(()));
        assert_eq!(super::cookie_transcript(), Ok(()));
        assert_eq!(super::bad_keys(), Ok(()));
    }
}
