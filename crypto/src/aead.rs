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

use crate::chacha20::{chacha20_block, chacha20_init, chacha20_xor};
use crate::poly1305::Poly1305;

/// ChaCha20-Poly1305 AEAD seal.
/// Reference: <https://datatracker.ietf.org/doc/html/rfc8439#section-2.8>
pub fn chacha20_poly1305_seal(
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

    let mut poly = Poly1305::new(poly_key[..32].try_into().unwrap());

    // 2. Encrypt plaintext (starting from counter 1)
    chacha20_xor(key, nonce, 1, plaintext);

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
    // 1. Generate Poly1305 key
    // SEC-C2 (#1295): see seal — block 0 holds the Poly1305
    // key plus keystream and is wiped on drop.
    let mut poly_key = Zeroizing::new([0u8; 64]);
    let state = chacha20_init(key, nonce, 0);
    chacha20_block(&state, &mut poly_key);

    let mut poly = Poly1305::new(poly_key[..32].try_into().unwrap());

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
        chacha20_xor(key, nonce, 1, ciphertext);
        true
    } else {
        false
    }
}

/// HChaCha20 (draft-irtf-cfrg-xchacha §2.2): the ChaCha20 rounds over
/// (constants, `key`, 16-byte `nonce`) without the final feed-forward;
/// words 0–3 and 12–15 are the subkey.
///
/// The block function adds the input state back, so the subkey words are
/// the block output less the input words.
pub fn hchacha20(key: &[u8; 32], nonce: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    let counter = u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
    let mut rest = [0u8; 12];
    rest.copy_from_slice(&nonce[4..]);
    let state = Zeroizing::new(chacha20_init(key, &rest, counter));
    let mut block = Zeroizing::new([0u8; 64]);
    chacha20_block(&state, &mut block);
    let mut out = Zeroizing::new([0u8; 32]);
    for (o, i) in [0usize, 1, 2, 3, 12, 13, 14, 15].into_iter().enumerate() {
        let w = u32::from_le_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ])
        .wrapping_sub(state[i]);
        out[o * 4..o * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// The ChaCha20-Poly1305 key and nonce XChaCha20-Poly1305 uses for a
/// 24-byte nonce: HChaCha20 of the first 16 bytes, then 4 zero bytes and
/// the last 8.
fn xchacha_subkey(key: &[u8; 32], nonce: &[u8; 24]) -> (Zeroizing<[u8; 32]>, [u8; 12]) {
    let mut head = [0u8; 16];
    head.copy_from_slice(&nonce[..16]);
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&nonce[16..]);
    (hchacha20(key, &head), n)
}

/// XChaCha20-Poly1305 seal (draft-irtf-cfrg-xchacha §2.3; Linux's
/// `xchacha20poly1305_encrypt`): encrypts `plaintext` in place and returns
/// the tag.
pub fn xchacha20_poly1305_seal(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    plaintext: &mut [u8],
) -> [u8; 16] {
    let (subkey, n) = xchacha_subkey(key, nonce);
    chacha20_poly1305_seal(&subkey, &n, aad, plaintext)
}

/// XChaCha20-Poly1305 open: decrypts `ciphertext` in place if `tag`
/// authenticates it (left untouched otherwise).
pub fn xchacha20_poly1305_open(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    ciphertext: &mut [u8],
    tag: &[u8; 16],
) -> bool {
    let (subkey, n) = xchacha_subkey(key, nonce);
    chacha20_poly1305_open(&subkey, &n, aad, ciphertext, tag)
}
