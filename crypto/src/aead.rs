// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! # Cleanroom ChaCha20-Poly1305 AEAD Implementation
//!
//! Implementation of the ChaCha20-Poly1305 authenticated encryption with
//! associated data (AEAD) according to RFC 8439.
//! Reference: <https://datatracker.ietf.org/doc/html/rfc8439#section-2.8>
//! Reference: <https://en.wikipedia.org/wiki/Poly1305>

use zeroize::Zeroizing;

use crate::chacha20::{chacha20_block, chacha20_init, chacha20_xor, chacha20_xor_portable};
use crate::poly1305::Poly1305;

/// A Poly1305 state, on the portable limbs when `portable`.
fn new_poly(portable: bool, key: &[u8; 32]) -> Poly1305 {
    if portable {
        Poly1305::new_portable(key)
    } else {
        Poly1305::new(key)
    }
}

/// ChaCha20 from block counter 1, in portable code when `portable`.
fn xor(portable: bool, key: &[u8; 32], nonce: &[u8; 12], data: &mut [u8]) {
    if portable {
        chacha20_xor_portable(key, nonce, 1, data);
    } else {
        chacha20_xor(key, nonce, 1, data);
    }
}

/// ChaCha20-Poly1305 AEAD seal.
/// Reference: <https://datatracker.ietf.org/doc/html/rfc8439#section-2.8>
pub fn chacha20_poly1305_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &mut [u8],
) -> [u8; 16] {
    seal_with(false, key, nonce, aad, plaintext)
}

/// [`chacha20_poly1305_seal`] on portable code only, never a CPU fast
/// path: `rfc7539-chacha20-poly1305-generic`, the reference the CPU
/// drivers are fuzzed against.
#[cfg(feature = "kernel")]
pub(crate) fn chacha20_poly1305_seal_portable(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &mut [u8],
) -> [u8; 16] {
    seal_with(true, key, nonce, aad, plaintext)
}

fn seal_with(
    portable: bool,
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &mut [u8],
) -> [u8; 16] {
    // 1. Generate Poly1305 key from ChaCha20 block 0.
    // SEC-C2 (#1295): block 0 is the Poly1305 key (first 32
    // bytes) plus keystream — key material on the stack. It is
    // `Zeroizing` so the buffer is wiped when seal returns,
    // instead of lingering until the slot is reused.
    let mut poly_key = Zeroizing::new([0u8; 64]);
    let state = chacha20_init(key, nonce, 0);
    chacha20_block(&state, &mut poly_key);

    let mut poly = new_poly(portable, poly_key[..32].try_into().unwrap());

    // 2. Encrypt plaintext (starting from counter 1)
    xor(portable, key, nonce, plaintext);

    // 3. Authenticate AAD, Ciphertext, and their lengths
    poly.update(aad);
    if aad.len() % 16 != 0 {
        poly.update(&[0u8; 16][..(16 - (aad.len() % 16))]);
    }

    poly.update(plaintext);
    if plaintext.len() % 16 != 0 {
        poly.update(&[0u8; 16][..(16 - (plaintext.len() % 16))]);
    }

    poly.update(&(aad.len() as u64).to_le_bytes());
    poly.update(&(plaintext.len() as u64).to_le_bytes());

    poly.finalize()
}

/// ChaCha20-Poly1305 AEAD open.
/// Reference: <https://datatracker.ietf.org/doc/html/rfc8439#section-2.8>
pub fn chacha20_poly1305_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &mut [u8],
    tag: &[u8; 16],
) -> bool {
    open_with(false, key, nonce, aad, ciphertext, tag)
}

/// [`chacha20_poly1305_open`] on portable code only (see
/// [`chacha20_poly1305_seal_portable`]).
#[cfg(feature = "kernel")]
pub(crate) fn chacha20_poly1305_open_portable(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &mut [u8],
    tag: &[u8; 16],
) -> bool {
    open_with(true, key, nonce, aad, ciphertext, tag)
}

fn open_with(
    portable: bool,
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &mut [u8],
    tag: &[u8; 16],
) -> bool {
    // 1. Generate Poly1305 key
    // SEC-C2 (#1295): see seal — block 0 holds the Poly1305
    // key plus keystream and is wiped on drop.
    let mut poly_key = Zeroizing::new([0u8; 64]);
    let state = chacha20_init(key, nonce, 0);
    chacha20_block(&state, &mut poly_key);

    let mut poly = new_poly(portable, poly_key[..32].try_into().unwrap());

    // 2. Authenticate
    poly.update(aad);
    if aad.len() % 16 != 0 {
        poly.update(&[0u8; 16][..(16 - (aad.len() % 16))]);
    }

    poly.update(ciphertext);
    if ciphertext.len() % 16 != 0 {
        poly.update(&[0u8; 16][..(16 - (ciphertext.len() % 16))]);
    }

    poly.update(&(aad.len() as u64).to_le_bytes());
    poly.update(&(ciphertext.len() as u64).to_le_bytes());

    let computed_tag = poly.finalize();

    // Constant-time comparison
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= computed_tag[i] ^ tag[i];
    }

    if diff == 0 {
        // 3. Decrypt on success
        xor(portable, key, nonce, ciphertext);
        true
    } else {
        false
    }
}

#[cfg(all(test, feature = "kernel"))]
mod tests {
    use super::*;

    /// The portable seal and open (`rfc7539-chacha20-poly1305-generic`)
    /// agree with the library ones, which take the CPU fast paths on
    /// x86_64.
    #[test]
    fn portable_matches_library() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8 ^ 0x5c);
        let nonce = [7u8; 12];
        let aad = [0xa5u8; 37];
        let msg: [u8; 4097] = core::array::from_fn(|i| (i * 13 + i / 251) as u8);
        for n in [0usize, 1, 16, 63, 64, 65, 255, 256, 257, 1000, 4097] {
            let (mut x, mut y) = (msg, msg);
            let tx = chacha20_poly1305_seal(&key, &nonce, &aad, &mut x[..n]);
            let ty = chacha20_poly1305_seal_portable(&key, &nonce, &aad, &mut y[..n]);
            assert_eq!(tx, ty, "tag, len {n}");
            assert_eq!(x[..n], y[..n], "ciphertext, len {n}");
            assert!(chacha20_poly1305_open_portable(
                &key,
                &nonce,
                &aad,
                &mut y[..n],
                &tx
            ));
            assert_eq!(y[..n], msg[..n]);
            assert!(chacha20_poly1305_open(&key, &nonce, &aad, &mut x[..n], &ty));
            assert_eq!(x[..n], msg[..n]);
        }
    }
}
