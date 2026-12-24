// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! X25519 Diffie-Hellman (RFC 7748 §5) for the TLS 1.3 key share.
//!
//! The implementation is `narf_crypto::x25519`, NARF's single X25519
//! (also behind the crypto API's `curve25519` kpp and the
//! X25519MLKEM768 / X-Wing hybrids); this module re-exports it under the
//! names the TLS client uses. `x25519` refuses an all-zero shared secret
//! (RFC 7748 §6.1; RFC 8446 §7.4.2 requires the check for TLS), and the
//! scalar is clamped per RFC 7748 §5.
//!
//! References (public-only):
//! - RFC 7748 §5.2 / §6.1 — test vectors (used by the tests below).
//!   <https://datatracker.ietf.org/doc/html/rfc7748#section-5>
//! - RFC 8446 §4.2.7 — TLS 1.3 key_share: the client offers the X25519
//!   public key; the shared secret feeds the handshake key schedule.

pub use narf_crypto::x25519::{x25519, x25519_public};

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use alloc::vec::Vec;
    use narf_kernel_test::{kernel_test_in, kt_assert_eq, TestResult};

    /// Hex decoder for the test vectors (test-only; the crate has no hex
    /// dependency).
    fn hex(s: &str) -> Vec<u8> {
        let s = s.as_bytes();
        let mut out = Vec::with_capacity(s.len() / 2);
        for pair in s.chunks(2) {
            // A malformed fixture literal must fail the test at its
            // assertion, not panic the guest: fall back to 0 and let the
            // vector check fail.
            let hi = (pair[0] as char).to_digit(16).unwrap_or(0) as u8;
            let lo = (pair[1] as char).to_digit(16).unwrap_or(0) as u8;
            out.push((hi << 4) | lo);
        }
        out
    }

    fn arr32(hex_str: &str) -> [u8; 32] {
        hex(hex_str).try_into().unwrap_or([0; 32])
    }

    /// RFC 7748 §5.2 / §6.1 Alice-Bob vectors.
    fn x25519_matches_rfc7748_vectors() -> TestResult {
        let alice_priv = arr32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let alice_pub = arr32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let bob_priv = arr32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let bob_pub = arr32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let shared = arr32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        kt_assert_eq!(x25519_public(&alice_priv), Some(alice_pub));
        kt_assert_eq!(x25519_public(&bob_priv), Some(bob_pub));
        kt_assert_eq!(x25519(&alice_priv, &bob_pub), Some(shared));
        kt_assert_eq!(x25519(&bob_priv, &alice_pub), Some(shared));
        TestResult::Pass
    }

    kernel_test_in!("net/tls", x25519_matches_rfc7748_vectors);

    /// RFC 8448 §3 ephemeral keys: the client's private key must yield
    /// the trace's public key, and the DH with the server's public key
    /// must yield the trace's handshake IKM.
    fn x25519_matches_rfc8448_ephemeral() -> TestResult {
        let client_priv = arr32("49af42ba7f7994852d713ef2784bcbcaa7911de26adc5642cb634540e7ea5005");
        let client_pub = arr32("99381de560e4bd43d23d8e435a7dbafeb3c06e51c13cae4d5413691e529aaf2c");
        let server_pub = arr32("c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f");
        let shared = arr32("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d");
        kt_assert_eq!(x25519_public(&client_priv), Some(client_pub));
        kt_assert_eq!(x25519(&client_priv, &server_pub), Some(shared));
        TestResult::Pass
    }

    kernel_test_in!("net/tls", x25519_matches_rfc8448_ephemeral);
}
