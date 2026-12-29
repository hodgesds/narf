// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Keys of one transport from those of the other (Bluetooth Core
//! Specification 5.3 Vol 3 Part H §2.4.2.4, §2.4.2.5): a pairing with Secure
//! Connections over LE gives the BR/EDR link key too, and one over BR/EDR the
//! LE long term key (Linux `sc_generate_link_key`, `sc_generate_ltk`).
//! Keys are least significant octet first here, as they are sent.

use super::{reversed, SmpCrypto};

/// The link key conversion function `h6` (§2.2.10).
pub fn h6(crypto: &dyn SmpCrypto, w: &[u8; 16], key_id: &[u8; 4]) -> [u8; 16] {
    reversed(&crypto.aes_cmac(&reversed(w), key_id))
}

/// The link key conversion function `h7` (§2.2.11).
pub fn h7(crypto: &dyn SmpCrypto, salt: &[u8; 16], w: &[u8; 16]) -> [u8; 16] {
    reversed(&crypto.aes_cmac(&reversed(salt), &reversed(w)))
}

/// The key of the other transport from `key`: an intermediate one named by
/// `intermediate`, with `h7` if both sides know it (`ct2`), and from that the
/// one named by `last`.
fn convert(
    crypto: &dyn SmpCrypto,
    key: &[u8; 16],
    ct2: bool,
    intermediate: &[u8; 4],
    last: &[u8; 4],
) -> [u8; 16] {
    let between = if ct2 {
        // The name in the low octets of a salt of zeroes.
        let mut salt = [0u8; 16];
        salt[..4].copy_from_slice(&reversed(intermediate));
        h7(crypto, &salt, key)
    } else {
        h6(crypto, key, intermediate)
    };
    h6(crypto, &between, last)
}

/// The BR/EDR link key that goes with the long term key `ltk`.
pub fn link_key_from_ltk(crypto: &dyn SmpCrypto, ltk: &[u8; 16], ct2: bool) -> [u8; 16] {
    convert(crypto, ltk, ct2, b"tmp1", b"lebr")
}

/// The LE long term key that goes with the BR/EDR link key `link_key`.
pub fn ltk_from_link_key(crypto: &dyn SmpCrypto, link_key: &[u8; 16], ct2: bool) -> [u8; 16] {
    convert(crypto, link_key, ct2, b"tmp2", b"brle")
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use crate::pump::NarfSmpCrypto;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// `value` as the specification prints it, most significant octet first.
    fn printed(value: u128) -> [u8; 16] {
        value.to_le_bytes()
    }

    /// The sample data of Vol 3 Part H Appendix D.6 and D.8 to D.12.
    fn smoke_smp_cross_transport_functions() -> TestResult {
        let crypto = &NarfSmpCrypto;
        let w = printed(0xec0234a3_57c8ad05_341010a6_0a397d9b);
        if h6(crypto, &w, b"lebr") != printed(0x2d9ae102_e76dc91c_e8d3a9e2_80b16399) {
            return TestResult::Fail("h6 does not give the key of the sample");
        }
        let salt = printed(0x746d7031);
        if h7(crypto, &salt, &w) != printed(0xfb173597_c6a3c0ec_d2998c2a_75a57011) {
            return TestResult::Fail("h7 does not give the key of the sample");
        }
        let ltk = printed(0x368df9bc_e3264b58_bd066c33_334fbf64);
        let link_keys = [true, false].map(|ct2| link_key_from_ltk(crypto, &ltk, ct2));
        if link_keys
            != [
                printed(0x287ad379_dca40253_0a39f1f4_3047b835),
                printed(0xbc1ca4ef_633fc1bd_0d8230af_ee388fb0),
            ]
        {
            return TestResult::Fail("the link key is not that of the sample");
        }
        let link_key = printed(0x05040302_01000908_07060504_03020100);
        let ltks = [true, false].map(|ct2| ltk_from_link_key(crypto, &link_key, ct2));
        if ltks
            != [
                printed(0xe85e09eb_5eccb3e2_69418a13_3211bc79),
                printed(0xa813fb72_f1a3dfa1_8a2c9a43_f10d0a30),
            ]
        {
            return TestResult::Fail("the long term key is not that of the sample");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/smp", smoke_smp_cross_transport_functions);
}
