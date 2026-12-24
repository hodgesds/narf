// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): none (Linux has no TLS client; kTLS
// takes keys from a userspace handshake).
// Linux kernel credits: see LICENSES.md.

//! TLS 1.3 `X25519MLKEM768` key share against OpenSSL 3.5.
//!
//! The fixtures in `net/src/tls_fixtures/pq_*` were captured by
//! `tls_fixtures/pq_capture.py`: a scratch TLS 1.3 client that sends the
//! ClientHello this client builds (same extensions, same injected
//! randomness) to `openssl s_server -tls1_3 -groups … -rev` (OpenSSL
//! 3.5.10), completes the handshake, sends one line and records both
//! directions. Each test replays the server's bytes into
//! [`TlsClient`] and asserts:
//!
//! - every byte the client wrote — ClientHello(s), Finished, the
//!   application-data record — equals what the capture client wrote, so
//!   the key share, the 64-byte hybrid secret and the whole key schedule
//!   agree with OpenSSL's;
//! - the server's reply (the line reversed) decrypts.
//!
//! Scenarios: hybrid selected directly; a server without the hybrid
//! picking the X25519 share from the same two-share hello; a
//! HelloRetryRequest to X25519 (hybrid-only first hello); a
//! HelloRetryRequest to the hybrid (X25519-only first hello). Negative
//! cases edit the captured plaintext ServerHello / HelloRetryRequest.
//!
//! The fixture clock is 2027-01-01; the leaf is valid 2026-12-16 to
//! 2036-10-24. References: draft-ietf-tls-ecdhe-mlkem-05 §4, RFC 8446
//! §4.1.4 and §4.2.8.
//!
//! These run as kernel smokes only. A host `#[test]` runner crashes: in a
//! downstream host test binary narf-crypto is built for the kernel, and
//! its x86 SIMD section clears CR0.TS through the scheduler (`clts`, a
//! general-protection fault in user mode).

use narf_crypto::api::alloc_kem;
use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

use crate::tls::{GROUP_X25519, GROUP_X25519_MLKEM768};
use crate::tls_client::{ClientConfig, SliceTransport, TlsClient, TlsError};
use crate::tls_x509::RootStore;

/// 2027-01-01T00:00:00Z.
const NOW: u64 = 1_798_761_600;
const APP_LINE: &[u8] = b"narf hybrid ping\n";
const REPLY: &[u8] = b"gnip dirbyh fran\n";
const BOTH: &[u16] = &[GROUP_X25519_MLKEM768, GROUP_X25519];
const HYBRID_ONLY: &[u16] = &[GROUP_X25519_MLKEM768];
const X25519_ONLY: &[u16] = &[GROUP_X25519];

static CA: &[u8] = include_bytes!("tls_fixtures/pq_ca_ed25519.der");

struct Capture {
    server: &'static [u8],
    client: &'static [u8],
}

const HYBRID: Capture = Capture {
    server: include_bytes!("tls_fixtures/pq_hybrid_server.tls"),
    client: include_bytes!("tls_fixtures/pq_hybrid_client.tls"),
};
const SERVER_X25519: Capture = Capture {
    server: include_bytes!("tls_fixtures/pq_server_x25519_server.tls"),
    client: include_bytes!("tls_fixtures/pq_server_x25519_client.tls"),
};
const HRR_X25519: Capture = Capture {
    server: include_bytes!("tls_fixtures/pq_hrr_x25519_server.tls"),
    client: include_bytes!("tls_fixtures/pq_hrr_x25519_client.tls"),
};
const HRR_HYBRID: Capture = Capture {
    server: include_bytes!("tls_fixtures/pq_hrr_hybrid_server.tls"),
    client: include_bytes!("tls_fixtures/pq_hrr_hybrid_client.tls"),
};

/// The capture client's injected randomness (`pq_capture.py`).
fn client_random() -> [u8; 32] {
    core::array::from_fn(|i| 0x40 + i as u8)
}

fn x25519_private() -> [u8; 32] {
    core::array::from_fn(|i| 0x80 + i as u8)
}

fn hybrid_seed() -> [u8; 96] {
    core::array::from_fn(|i| (0x11usize * i + 7) as u8)
}

fn store() -> RootStore<'static> {
    let mut store = RootStore::new();
    // An unparsable CA leaves the store empty: the handshake then fails
    // with UnknownIssuer and the test reports it.
    let _ = store.add_root_der(CA);
    store
}

fn config<'a>(store: &'a RootStore<'a>, offered: &'a [u16], shares: &'a [u16]) -> ClientConfig<'a> {
    let mut config = ClientConfig::new(store, NOW);
    config.server_name = Some("narf.test");
    config.client_random = Some(client_random());
    config.ephemeral_private = Some(x25519_private());
    config.ephemeral_hybrid_seed = Some(hybrid_seed());
    // Suites and signature schemes pinned to what the capture offered,
    // so the fixture ClientHello does not follow the default lists.
    config.offered_suites = &[crate::tls::CIPHER_TLS_AES_128_GCM_SHA256];
    config.offered_sig_algs = &[
        crate::tls::SIG_RSA_PKCS1_SHA256,
        crate::tls::SIG_ECDSA_SECP256R1_SHA256,
        crate::tls::SIG_RSA_PSS_RSAE_SHA256,
        crate::tls::SIG_ED25519,
    ];
    config.offered_groups = offered;
    config.key_share_groups = shares;
    config
}

fn hybrid_missing() -> bool {
    alloc_kem("x25519-mlkem768").is_err()
}

fn connect<'a>(
    server: &'a [u8],
    store: &'a RootStore<'a>,
    offered: &'a [u16],
    shares: &'a [u16],
) -> Result<TlsClient<'a, SliceTransport<'a>>, TlsError> {
    TlsClient::connect(SliceTransport::new(server), config(store, offered, shares))
}

/// Replay `cap` and check both directions byte for byte.
fn replay(cap: &Capture, shares: &'static [u16]) -> TestResult {
    if hybrid_missing() {
        return TestResult::Skip("x25519-mlkem768 KEM not registered");
    }
    let store = store();
    let mut client = match connect(cap.server, &store, BOTH, shares) {
        Ok(c) => c,
        Err(_) => return TestResult::Fail("handshake against the OpenSSL capture failed"),
    };
    kt_assert!(client.send_app_data(APP_LINE).is_ok());
    kt_assert_eq!(client.transport().written(), cap.client);
    kt_assert_eq!(client.recv_app_data().ok().as_deref(), Some(REPLY));
    TestResult::Pass
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// The ServerHello key_share extension carrying the hybrid answer:
/// type 51, length 1124, group 0x11ec, share length 1120.
const HYBRID_SH_SHARE: [u8; 8] = [0x00, 0x33, 0x04, 0x64, 0x11, 0xec, 0x04, 0x60];

/// Replay `server` edited by `edit` and return the handshake error.
fn replay_edited(
    server: &[u8],
    offered: &'static [u16],
    shares: &'static [u16],
    edit: impl FnOnce(&mut [u8]) -> bool,
) -> Result<TlsError, &'static str> {
    let mut input = server.to_vec();
    if !edit(&mut input) {
        return Err("fixture edit point not found");
    }
    let store = store();
    match connect(&input, &store, offered, shares) {
        Ok(_) => Err("edited handshake must fail"),
        Err(e) => Ok(e),
    }
}

fn expect_err(
    server: &[u8],
    offered: &'static [u16],
    shares: &'static [u16],
    edit: impl FnOnce(&mut [u8]) -> bool,
    want: TlsError,
) -> TestResult {
    if hybrid_missing() {
        return TestResult::Skip("x25519-mlkem768 KEM not registered");
    }
    match replay_edited(server, offered, shares, edit) {
        Ok(e) => {
            kt_assert_eq!(e, want);
            TestResult::Pass
        }
        Err(why) => TestResult::Fail(why),
    }
}

fn no_edit(_: &mut [u8]) -> bool {
    true
}

// ── interop ─────────────────────────────────────────────────────────

/// Default two-share hello; the server selects X25519MLKEM768.
fn tls_pq_hybrid_matches_openssl() -> TestResult {
    replay(&HYBRID, BOTH)
}

kernel_test_in!("net/tls", tls_pq_hybrid_matches_openssl);

/// Same hello; a server configured for X25519 only answers the X25519
/// share without a retry.
fn tls_pq_server_without_hybrid_uses_x25519() -> TestResult {
    replay(&SERVER_X25519, BOTH)
}

kernel_test_in!("net/tls", tls_pq_server_without_hybrid_uses_x25519);

/// Hybrid-only first hello to an X25519-only server: HelloRetryRequest
/// selects X25519 and the retry carries one X25519 share.
fn tls_pq_hrr_falls_back_to_x25519() -> TestResult {
    replay(&HRR_X25519, HYBRID_ONLY)
}

kernel_test_in!("net/tls", tls_pq_hrr_falls_back_to_x25519);

/// X25519-only first hello to a hybrid-only server: HelloRetryRequest
/// selects X25519MLKEM768 and the retry carries the hybrid share.
fn tls_pq_hrr_upgrades_to_hybrid() -> TestResult {
    replay(&HRR_HYBRID, X25519_ONLY)
}

kernel_test_in!("net/tls", tls_pq_hrr_upgrades_to_hybrid);

// ── negative ────────────────────────────────────────────────────────

/// Both hybrid components feed the secret: a flipped byte in the ML-KEM
/// ciphertext, or in the X25519 half, yields different handshake keys,
/// so the first encrypted server record fails to authenticate.
fn tls_pq_hybrid_ciphertext_binds_both_halves() -> TestResult {
    for offset in [8 + 100, 8 + 1088 + 5] {
        let r = expect_err(
            HYBRID.server,
            BOTH,
            BOTH,
            |b| match find(b, &HYBRID_SH_SHARE) {
                Some(p) => {
                    b[p + offset] ^= 0x01;
                    true
                }
                None => false,
            },
            TlsError::BadRecordMac,
        );
        if r != TestResult::Pass {
            return r;
        }
    }
    TestResult::Pass
}

kernel_test_in!("net/tls", tls_pq_hybrid_ciphertext_binds_both_halves);

/// A 1120-byte share labelled X25519 (we sent an X25519 share, so the
/// group matches): wrong length for the group → illegal_parameter.
fn tls_pq_share_length_checked() -> TestResult {
    expect_err(
        HYBRID.server,
        BOTH,
        BOTH,
        |b| match find(b, &HYBRID_SH_SHARE) {
            Some(p) => {
                b[p + 4..p + 6].copy_from_slice(&GROUP_X25519.to_be_bytes());
                true
            }
            None => false,
        },
        TlsError::BadKeyShare,
    )
}

kernel_test_in!("net/tls", tls_pq_share_length_checked);

/// The server answers an X25519 share the client never sent.
fn tls_pq_answer_to_unsent_share_rejected() -> TestResult {
    expect_err(
        SERVER_X25519.server,
        BOTH,
        HYBRID_ONLY,
        no_edit,
        TlsError::BadKeyShare,
    )
}

kernel_test_in!("net/tls", tls_pq_answer_to_unsent_share_rejected);

/// HelloRetryRequest for a group the first hello already had a share
/// for (RFC 8446 §4.1.4: illegal_parameter).
fn tls_pq_hrr_for_shared_group_rejected() -> TestResult {
    expect_err(
        HRR_X25519.server,
        BOTH,
        BOTH,
        no_edit,
        TlsError::BadKeyShare,
    )
}

kernel_test_in!("net/tls", tls_pq_hrr_for_shared_group_rejected);

/// HelloRetryRequest for a group that was not offered at all.
fn tls_pq_hrr_for_unoffered_group_rejected() -> TestResult {
    expect_err(
        HRR_X25519.server,
        HYBRID_ONLY,
        HYBRID_ONLY,
        no_edit,
        TlsError::BadKeyShare,
    )
}

kernel_test_in!("net/tls", tls_pq_hrr_for_unoffered_group_rejected);

/// After a HelloRetryRequest for the hybrid, a ServerHello naming
/// another group is rejected (RFC 8446 §4.1.4).
fn tls_pq_server_hello_must_match_hrr_group() -> TestResult {
    expect_err(
        HRR_HYBRID.server,
        BOTH,
        X25519_ONLY,
        |b| match find(b, &HYBRID_SH_SHARE) {
            Some(p) => {
                b[p + 4..p + 6].copy_from_slice(&GROUP_X25519.to_be_bytes());
                true
            }
            None => false,
        },
        TlsError::BadKeyShare,
    )
}

kernel_test_in!("net/tls", tls_pq_server_hello_must_match_hrr_group);
