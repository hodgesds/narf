// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): drivers/net/wireguard/noise.c,
//   drivers/net/wireguard/cookie.c, lib/crypto/blake2s.c,
//   lib/crypto/chacha20poly1305.c, lib/crypto/curve25519.c
// Linux kernel credits: see LICENSES.md.

//! The protocol's primitives (whitepaper §5.4, wireguard.com/protocol)
//! over the crypto *library* functions, as Linux's WireGuard uses
//! `lib/crypto` rather than the transform API: BLAKE2s (`HASH`, keyed
//! `MAC`), HMAC-BLAKE2s and the HKDF-style `KDF_n`, ChaCha20-Poly1305 with
//! the 64-bit counter nonce, XChaCha20-Poly1305 for cookies, and X25519.
//! CPU acceleration comes from the library's own dispatch.

use zeroize::Zeroizing;

use narf_crypto::blake2::Blake2s;

pub const HASH_LEN: usize = 32;
pub const KEY_LEN: usize = 32;
pub const TAG_LEN: usize = 16;
pub const MAC_LEN: usize = 16;
/// BLAKE2s block size (the HMAC pad width).
const BLOCK_LEN: usize = 64;

/// `HASH(parts…)`: unkeyed BLAKE2s-256 of the concatenation.
pub fn hash(parts: &[&[u8]]) -> [u8; HASH_LEN] {
    let mut s = Blake2s::new(HASH_LEN);
    for p in parts {
        s.update(p);
    }
    let mut out = [0u8; HASH_LEN];
    s.finalize_into(&mut out);
    out
}

/// `MAC(key, parts…)`: keyed BLAKE2s with a 16-byte output.
pub fn mac(key: &[u8], parts: &[&[u8]]) -> [u8; MAC_LEN] {
    let mut s = Blake2s::new_keyed(MAC_LEN, key);
    for p in parts {
        s.update(p);
    }
    let mut out = [0u8; MAC_LEN];
    s.finalize_into(&mut out);
    out
}

/// `HMAC(key, parts…)`: HMAC-BLAKE2s-256 (RFC 2104).
pub fn hmac(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; HASH_LEN]> {
    let mut k = Zeroizing::new([0u8; BLOCK_LEN]);
    if key.len() > BLOCK_LEN {
        k[..HASH_LEN].copy_from_slice(&hash(&[key]));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut pad = Zeroizing::new([0u8; BLOCK_LEN]);
    for (p, b) in pad.iter_mut().zip(k.iter()) {
        *p = b ^ 0x36;
    }
    let mut inner = Blake2s::new(HASH_LEN);
    inner.update(&*pad);
    for p in parts {
        inner.update(p);
    }
    let mut ih = Zeroizing::new([0u8; HASH_LEN]);
    inner.finalize_into(&mut *ih);
    for (p, b) in pad.iter_mut().zip(k.iter()) {
        *p = b ^ 0x5c;
    }
    let mut outer = Blake2s::new(HASH_LEN);
    outer.update(&*pad);
    outer.update(&*ih);
    let mut out = Zeroizing::new([0u8; HASH_LEN]);
    outer.finalize_into(&mut *out);
    out
}

/// `KDF1(key, input)`: τ0 = HMAC(key, input); τ1 = HMAC(τ0, 0x1).
pub fn kdf1(key: &[u8; HASH_LEN], input: &[u8]) -> [u8; HASH_LEN] {
    let t0 = hmac(key, &[input]);
    *hmac(&*t0, &[&[1]])
}

/// `KDF2(key, input)`: (τ1, τ2 = HMAC(τ0, τ1 || 0x2)).
pub fn kdf2(
    key: &[u8; HASH_LEN],
    input: &[u8],
) -> (Zeroizing<[u8; HASH_LEN]>, Zeroizing<[u8; HASH_LEN]>) {
    let t0 = hmac(key, &[input]);
    let t1 = hmac(&*t0, &[&[1]]);
    let t2 = hmac(&*t0, &[&*t1, &[2]]);
    (t1, t2)
}

/// `KDF3(key, input)`: (τ1, τ2, τ3 = HMAC(τ0, τ2 || 0x3)).
#[allow(clippy::type_complexity)]
pub fn kdf3(
    key: &[u8; HASH_LEN],
    input: &[u8],
) -> (
    Zeroizing<[u8; HASH_LEN]>,
    Zeroizing<[u8; HASH_LEN]>,
    Zeroizing<[u8; HASH_LEN]>,
) {
    let t0 = hmac(key, &[input]);
    let t1 = hmac(&*t0, &[&[1]]);
    let t2 = hmac(&*t0, &[&*t1, &[2]]);
    let t3 = hmac(&*t0, &[&*t2, &[3]]);
    (t1, t2, t3)
}

/// The 96-bit ChaCha20-Poly1305 nonce of a 64-bit counter: 32 zero bits,
/// then the counter little-endian.
fn counter_nonce(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_le_bytes());
    n
}

/// `AEAD(key, counter, plaintext, aad)` in place: `buf[..plain_len]` is
/// encrypted and the tag written to `buf[plain_len..plain_len + 16]`.
pub fn aead_seal(key: &[u8; KEY_LEN], counter: u64, aad: &[u8], buf: &mut [u8], plain_len: usize) {
    let (plain, rest) = buf.split_at_mut(plain_len);
    let tag = narf_crypto::aead::chacha20_poly1305_seal(key, &counter_nonce(counter), aad, plain);
    rest[..TAG_LEN].copy_from_slice(&tag);
}

/// Open `buf` = ciphertext || tag in place; on success the plaintext is
/// `buf[..len - 16]`.
pub fn aead_open(key: &[u8; KEY_LEN], counter: u64, aad: &[u8], buf: &mut [u8]) -> bool {
    if buf.len() < TAG_LEN {
        return false;
    }
    let split = buf.len() - TAG_LEN;
    let (ct, tag) = buf.split_at_mut(split);
    let Ok(tag) = <[u8; TAG_LEN]>::try_from(&*tag) else {
        return false;
    };
    narf_crypto::aead::chacha20_poly1305_open(key, &counter_nonce(counter), aad, ct, &tag)
}

/// `XAEAD(key, nonce, plaintext, aad)` in place (XChaCha20-Poly1305).
pub fn xaead_seal(
    key: &[u8; KEY_LEN],
    nonce: &[u8; 24],
    aad: &[u8],
    buf: &mut [u8],
    plain_len: usize,
) {
    let (plain, rest) = buf.split_at_mut(plain_len);
    let tag = narf_crypto::aead::xchacha20_poly1305_seal(key, nonce, aad, plain);
    rest[..TAG_LEN].copy_from_slice(&tag);
}

/// Open an XChaCha20-Poly1305 `buf` = ciphertext || tag in place.
pub fn xaead_open(key: &[u8; KEY_LEN], nonce: &[u8; 24], aad: &[u8], buf: &mut [u8]) -> bool {
    if buf.len() < TAG_LEN {
        return false;
    }
    let split = buf.len() - TAG_LEN;
    let (ct, tag) = buf.split_at_mut(split);
    let Ok(tag) = <[u8; TAG_LEN]>::try_from(&*tag) else {
        return false;
    };
    narf_crypto::aead::xchacha20_poly1305_open(key, nonce, aad, ct, &tag)
}

/// `DH(private, public)`: X25519; `None` for an all-zero result (a
/// low-order public key).
pub fn dh(private: &[u8; 32], public: &[u8; 32]) -> Option<[u8; 32]> {
    narf_crypto::x25519::x25519(private, public)
}

/// `DH_PUBKEY(private)`.
pub fn dh_public(private: &[u8; 32]) -> [u8; 32] {
    narf_crypto::x25519::x25519_public(private).unwrap_or([0; 32])
}

/// `DH_GENERATE()`: a fresh clamped private key from the kernel CSPRNG; `None`
/// until that is seeded, which `wg_noise_handshake_create_*` waits for
/// (`wait_for_random_bytes`).
pub fn dh_generate() -> Option<Zeroizing<[u8; 32]>> {
    let mut k = Zeroizing::new([0u8; 32]);
    if !crate::ip_output::get_random_bytes_seeded(&mut *k) {
        return None;
    }
    super::noise::clamp(&mut k);
    Some(k)
}

/// Constant-time equality.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    // `black_box` keeps the accumulated difference opaque so the loop is
    // not turned into an early-exit comparison.
    core::hint::black_box(d) == 0
}
