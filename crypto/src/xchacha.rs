// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/chacha.c,
// lib/crypto/chacha.c, lib/crypto/chacha-block-generic.c,
// include/crypto/chacha.h.
// Linux kernel credits: see LICENSES.md.

//! ChaCha with a round count and XChaCha, under the IV conventions of
//! Linux's `chacha20`, `xchacha20` and `xchacha12` skciphers.
//!
//! - ChaCha (Bernstein, "ChaCha, a variant of Salsa20", 2008; RFC 8439
//!   for the 20-round block function): the 16-byte IV fills state words
//!   12..15 as little-endian words, so its first four bytes are the
//!   block counter. Only word 12 counts (32 bits, no carry into word
//!   13), as in Linux.
//! - XChaCha (Arciszewski, draft-irtf-cfrg-xchacha-03; Bernstein,
//!   "Extending the Salsa20 nonce", 2011): HChaCha of the key and IV
//!   bytes 0..16 gives a subkey; the stream is then ChaCha under the
//!   subkey with the 16-byte IV `iv[24..32] ‖ iv[16..24]` (the stream
//!   position first, then the remaining 64 nonce bits).
//!
//! The block function is `crate::chacha20`'s and HChaCha is
//! `crate::aead::hchacha20`'s, both with a round count here.
//! [`chacha_xor`] and [`xchacha_xor`] run on the NEON code on aarch64;
//! the `_portable` stream is the reference the API's generic drivers
//! use.

use zeroize::Zeroize;

/// Key bytes.
pub const KEY_LEN: usize = 32;
/// `chacha20` IV bytes (counter ‖ nonce).
pub const IV_LEN: usize = 16;
/// `xchacha*` IV bytes.
pub const XIV_LEN: usize = 32;

/// A keystream generator over a state (`st[12]` advanced by the blocks
/// used): XORs `data` with the stream of `rounds`-round ChaCha.
pub(crate) type Stream = fn(&mut [u32; 16], u32, &mut [u8]);

/// The initial state for `key` and a 16-byte IV: RFC 8439's state with
/// the IV's first word as the block counter and the rest as the nonce.
pub fn state(key: &[u8; KEY_LEN], iv: &[u8; IV_LEN]) -> [u32; 16] {
    let counter = u32::from_le_bytes([iv[0], iv[1], iv[2], iv[3]]);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&iv[4..]);
    crate::chacha20::chacha20_init(key, &nonce, counter)
}

/// XOR `data` with the keystream from `st`, one block at a time on the
/// portable ChaCha core (`crate::chacha20::chacha_block`); `st[12]`
/// advances by one per (partial) block.
pub fn stream_xor_portable(st: &mut [u32; 16], rounds: u32, data: &mut [u8]) {
    let mut ks = [0u8; 64];
    for chunk in data.chunks_mut(64) {
        crate::chacha20::chacha_block(st, rounds, &mut ks);
        for (d, k) in chunk.iter_mut().zip(ks.iter()) {
            *d ^= k;
        }
        st[12] = st[12].wrapping_add(1);
    }
    ks.zeroize();
}

/// [`stream_xor_portable`], on NEON where the CPU has it.
pub fn stream_xor(st: &mut [u32; 16], rounds: u32, data: &mut [u8]) {
    #[cfg(target_arch = "aarch64")]
    if crate::arch::aarch64::chacha_stream(st, rounds, data) {
        return;
    }
    stream_xor_portable(st, rounds, data);
}

/// ChaCha with a 16-byte IV over `stream`.
pub(crate) fn chacha_with(
    key: &[u8; KEY_LEN],
    iv: &[u8; IV_LEN],
    rounds: u32,
    data: &mut [u8],
    stream: Stream,
) {
    let mut st = state(key, iv);
    stream(&mut st, rounds, data);
    st.zeroize();
}

/// XChaCha with a 32-byte IV over `stream`.
pub(crate) fn xchacha_with(
    key: &[u8; KEY_LEN],
    iv: &[u8; XIV_LEN],
    rounds: u32,
    data: &mut [u8],
    stream: Stream,
) {
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&iv[..16]);
    // The subkey (`crate::aead::hchacha`, the library's HChaCha20 with a
    // round count), zeroized on drop.
    let sub = crate::aead::hchacha(key, &nonce, rounds);
    let mut real = [0u8; IV_LEN];
    real[..8].copy_from_slice(&iv[24..]);
    real[8..].copy_from_slice(&iv[16..24]);
    chacha_with(&sub, &real, rounds, data, stream);
}

/// Linux `chacha20`/`chacha12` en/decryption (they are the same).
pub fn chacha_xor(key: &[u8; KEY_LEN], iv: &[u8; IV_LEN], rounds: u32, data: &mut [u8]) {
    chacha_with(key, iv, rounds, data, stream_xor);
}

/// Linux `xchacha20`/`xchacha12` en/decryption.
pub fn xchacha_xor(key: &[u8; KEY_LEN], iv: &[u8; XIV_LEN], rounds: u32, data: &mut [u8]) {
    xchacha_with(key, iv, rounds, data, stream_xor);
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // RFC 8439 §2.4.2 (the "sunscreen" example): first 16 and last 2
    // ciphertext bytes.
    #[test]
    fn chacha20_rfc8439_2_4_2() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let iv: [u8; 16] = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x4a, 0, 0, 0, 0];
        let mut msg = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".to_vec();
        chacha_xor(&key, &iv, 20, &mut msg);
        assert_eq!(msg[..16], unhex("6e2e359a2568f98041ba0728dd0d6981")[..]);
        assert_eq!(msg[msg.len() - 2..], unhex("874d")[..]);
    }

    #[test]
    fn chacha20_matches_rfc8439_block() {
        let key: [u8; 32] = core::array::from_fn(|i| (i * 7) as u8);
        let nonce: [u8; 12] = core::array::from_fn(|i| (i * 3 + 1) as u8);
        let mut iv = [0u8; 16];
        iv[..4].copy_from_slice(&5u32.to_le_bytes());
        iv[4..].copy_from_slice(&nonce);
        let mut a: Vec<u8> = (0..1000u32).map(|i| (i * 13) as u8).collect();
        let mut b = a.clone();
        chacha_xor(&key, &iv, 20, &mut a);
        crate::chacha20::chacha20_xor(&key, &nonce, 5, &mut b);
        assert_eq!(a, b);
    }
}
