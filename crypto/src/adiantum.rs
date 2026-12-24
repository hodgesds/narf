// SPDX-License-Identifier: GPL-2.0-or-later AND MIT
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2002 James Morris
// Copyright (c) 2002 Jean-Francois Dive
// Copyright (c) 2007 Nokia Siemens Networks
// Copyright (c) 2008 Herbert Xu
// Copyright (c) 2010 Intel Corporation
// Copyright (c) 2019 Google LLC
// Copyright (c) 2018 Google LLC (Adiantum test vectors)
// Related Linux source (v7.3-rc4): crypto/adiantum.c, lib/crypto/nh.c,
// include/crypto/nh.h, lib/crypto/x86/nh.h, lib/crypto/arm64/nh.h;
// (v6.17): crypto/nhpoly1305.c.
// Linux sources for portions of this file:
// - crypto/testmgr.h (GPL-2.0-or-later): the Adiantum test
//   vectors in `tests` (adiantum_xchacha{12,20}_aes_tv_template)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/crypto/testmgr.h
//   Original authors: James Morris, Jean-Francois Dive, Herbert Xu, Nokia
//   Siemens Networks, Google LLC; RFC 4106 update by Aidan O'Mahony,
//   Adrian Hoban, Gabriele Paoloni and Tadeusz Struk (Intel Corporation)
// Other sources for portions of this file:
// - https://github.com/google/adiantum (MIT): the same Adiantum test
//   vectors, which testmgr.h took from that reference implementation
//   Original authors: Google LLC
// Modified for NARF. Attribution updated 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! Adiantum length-preserving encryption (Crowley and Biggers,
//! "Adiantum: length-preserving encryption for entry-level processors",
//! ToSC 2018, §6), as Linux's `adiantum(xchacha12,aes)` and
//! `adiantum(xchacha20,aes)`: a 32-byte tweak, messages of at least 16
//! bytes.
//!
//! With `P = P_L ‖ P_R` (`P_R` the last 16 bytes) and the hash
//! `H(T, L) = Poly1305_{K_T}(LE128(8·|L|) ‖ T) + Poly1305_{K_L}(NH(pad(L)))`
//! over `Z/2^128`:
//!
//! ```text
//! P_M = P_R + H(T, P_L);  C_M = AES-256_{K_E}(P_M)
//! C_L = P_L ⊕ XChaCha_{K}(C_M ‖ LE32(1) ‖ 0^96)
//! C_R = C_M − H(T, C_L)
//! ```
//!
//! The subkeys `K_E ‖ K_T ‖ K_L ‖ K_NH` are the first 1136 bytes of
//! `XChaCha_K(1 ‖ 0^255)`. NH (§6.3) hashes each 1024-byte chunk of the
//! zero-padded bulk to 32 bytes, which Poly1305 (`r` only, no `s`, every
//! block with its high bit) absorbs. That message hash on its own is
//! Linux's `nhpoly1305` shash (up to v6.17), here [`nhpoly1305`].

use zeroize::{Zeroize, Zeroizing};

use crate::poly1305::Poly1305;
use crate::xchacha;

/// Key bytes (the XChaCha key).
pub const KEY_LEN: usize = 32;
/// Tweak (IV) bytes.
pub const TWEAK_LEN: usize = 32;
/// Shortest message.
pub const MIN_LEN: usize = 16;

/// NH message unit and chunk.
const NH_UNIT: usize = 16;
pub(crate) const NH_CHUNK: usize = 1024;
/// NH key words: a chunk's worth plus three passes' stride offset.
pub(crate) const NH_KEY_WORDS: usize = NH_CHUNK / 4 + 12;
/// `K_E ‖ K_T ‖ K_L ‖ K_NH`.
const DERIVED: usize = 32 + 16 + 16 + 4 * NH_KEY_WORDS;
/// NHPoly1305 key bytes: Poly1305 `r`, then the NH key.
pub const NHPOLY1305_KEY_LEN: usize = 16 + 4 * NH_KEY_WORDS;
/// NHPoly1305 digest bytes.
pub const NHPOLY1305_DIGEST_LEN: usize = 16;

/// NH over `msg` (whole units, at most one chunk) with `key` (at least
/// `msg.len() / 4 + 12` words): the four pass sums.
pub(crate) type Nh = fn(&[u32], &[u8]) -> [u64; 4];

/// AES-256 of one block under `key`, encrypting or decrypting.
pub(crate) type Block = fn(&[u8; 32], &mut [u8; 16], bool);

/// A Poly1305 instance for a 32-byte key (`r ‖ s`).
pub(crate) type Poly = fn(&[u8; 32]) -> Poly1305;

/// The primitives an Adiantum instance runs on.
pub(crate) struct Ops {
    pub(crate) stream: xchacha::Stream,
    pub(crate) nh: Nh,
    pub(crate) block: Block,
    pub(crate) poly: Poly,
}

/// Errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Under [`MIN_LEN`] bytes.
    Length,
}

/// Portable NH (§6.3, four passes, stride two).
pub fn nh_portable(key: &[u32], msg: &[u8]) -> [u64; 4] {
    let mut s = [0u64; 4];
    for (u, m) in msg.chunks_exact(NH_UNIT).enumerate() {
        let w = |i: usize| u32::from_le_bytes([m[4 * i], m[4 * i + 1], m[4 * i + 2], m[4 * i + 3]]);
        let (m0, m1, m2, m3) = (w(0), w(1), w(2), w(3));
        for (p, sp) in s.iter_mut().enumerate() {
            let k = &key[4 * u + 4 * p..4 * u + 4 * p + 4];
            *sp = sp
                .wrapping_add(u64::from(m0.wrapping_add(k[0])) * u64::from(m2.wrapping_add(k[2])))
                .wrapping_add(u64::from(m1.wrapping_add(k[1])) * u64::from(m3.wrapping_add(k[3])));
        }
    }
    s
}

/// [`nh_portable`], on NEON (aarch64) or SSE2 / AVX2 (x86_64) where
/// the CPU has them.
pub(crate) fn nh_dispatch(key: &[u32], msg: &[u8]) -> [u64; 4] {
    #[cfg(target_arch = "aarch64")]
    if let Some(h) = crate::arch::aarch64::nh(key, msg) {
        return h;
    }
    #[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
    if let Some(h) = crate::arch::x86_64::nh::lib_nh(key, msg) {
        return h;
    }
    nh_portable(key, msg)
}

/// Portable AES-256 block.
pub(crate) fn block_portable(key: &[u8; 32], b: &mut [u8; 16], encrypt: bool) {
    use aes::cipher::generic_array::GenericArray;
    use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
    let c = aes::Aes256::new(GenericArray::from_slice(key));
    let blk = GenericArray::from_mut_slice(&mut b[..]);
    if encrypt {
        c.encrypt_block(blk);
    } else {
        c.decrypt_block(blk);
    }
}

/// AES-256 of one block on the library AES (`crate::aes_lib`: AES-NI,
/// the ARMv8 Crypto Extensions, else the portable cipher).
fn block_dispatch(key: &[u8; 32], b: &mut [u8; 16], encrypt: bool) {
    let c = if encrypt {
        crate::aes_lib::Aes::new(key)
    } else {
        crate::aes_lib::Aes::new_decrypt(key)
    };
    match c {
        Some(c) if encrypt => c.encrypt_block(b),
        Some(c) => c.decrypt_block(b),
        None => block_portable(key, b, encrypt),
    }
}

/// The portable primitives (the API's generic drivers).
#[cfg_attr(not(any(test, feature = "kernel")), allow(dead_code))]
pub(crate) const PORTABLE: Ops = Ops {
    stream: xchacha::stream_xor_portable,
    nh: nh_portable,
    block: block_portable,
    poly: Poly1305::new_portable,
};

const DISPATCH: Ops = Ops {
    stream: xchacha::stream_xor,
    nh: nh_dispatch,
    block: block_dispatch,
    poly: Poly1305::new,
};

/// Derived subkeys.
struct Keys {
    ke: Zeroizing<[u8; 32]>,
    kt: Zeroizing<[u8; 32]>,
    kl: Zeroizing<[u8; 32]>,
    nh: Zeroizing<[u32; NH_KEY_WORDS]>,
}

fn derive(key: &[u8; KEY_LEN], rounds: u32, ops: &Ops) -> Keys {
    let mut d = Zeroizing::new([0u8; DERIVED]);
    let mut iv = [0u8; xchacha::XIV_LEN];
    iv[0] = 1;
    xchacha::xchacha_with(key, &iv, rounds, &mut d[..], ops.stream);
    let mut k = Keys {
        ke: Zeroizing::new([0u8; 32]),
        kt: Zeroizing::new([0u8; 32]),
        kl: Zeroizing::new([0u8; 32]),
        nh: Zeroizing::new([0u32; NH_KEY_WORDS]),
    };
    k.ke.copy_from_slice(&d[..32]);
    // Poly1305 keys: `r` from the stream, `s = 0` (`poly1305_core_*`).
    k.kt[..16].copy_from_slice(&d[32..48]);
    k.kl[..16].copy_from_slice(&d[48..64]);
    for (w, c) in k.nh.iter_mut().zip(d[64..].chunks_exact(4)) {
        *w = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
    }
    k
}

/// `Poly1305_{K_T}(LE64(8·bulk) ‖ 0^64 ‖ T)`.
fn header_hash(k: &Keys, bulk: usize, tweak: &[u8; TWEAK_LEN], ops: &Ops) -> u128 {
    let mut p = (ops.poly)(&k.kt);
    let mut hdr = [0u8; 16];
    hdr[..8].copy_from_slice(&(8 * bulk as u64).to_le_bytes());
    p.update(&hdr);
    p.update(tweak);
    u128::from_le_bytes(p.finalize())
}

/// `Poly1305_{K_L}(NH(pad_128(bulk)))`.
fn message_hash(k: &Keys, bulk: &[u8], ops: &Ops) -> u128 {
    u128::from_le_bytes(nh_poly(&k.kl, &k.nh[..], bulk, ops))
}

/// Poly1305 takes the four pass sums of a chunk.
pub(crate) fn absorb_nh(poly: &mut Poly1305, sums: [u64; 4]) {
    let mut b = [0u8; 32];
    for (o, v) in b.chunks_exact_mut(8).zip(sums.iter()) {
        o.copy_from_slice(&v.to_le_bytes());
    }
    poly.update(&b);
    b.zeroize();
}

/// Poly1305 under `poly_key` (`r ‖ 0`) over the NH hash of each
/// 1024-byte chunk of `bulk`, its last unit zero-padded: Adiantum's
/// message hash and Linux's `nhpoly1305`.
fn nh_poly(poly_key: &[u8; 32], nh_key: &[u32], bulk: &[u8], ops: &Ops) -> [u8; 16] {
    let mut p = (ops.poly)(poly_key);
    let whole = bulk.len() & !(NH_UNIT - 1);
    let mut chunks = bulk[..whole].chunks_exact(NH_CHUNK);
    for c in &mut chunks {
        absorb_nh(&mut p, (ops.nh)(nh_key, c));
    }
    let rest = chunks.remainder();
    let tail = &bulk[whole..];
    if !rest.is_empty() || !tail.is_empty() {
        // The last (short) chunk, its partial unit zero-padded.
        let mut last = Zeroizing::new([0u8; NH_CHUNK]);
        last[..rest.len()].copy_from_slice(rest);
        last[rest.len()..rest.len() + tail.len()].copy_from_slice(tail);
        let n = rest.len() + if tail.is_empty() { 0 } else { NH_UNIT };
        absorb_nh(&mut p, (ops.nh)(nh_key, &last[..n]));
    }
    p.finalize()
}

/// NHPoly1305 over `ops`: `key` is [`NHPOLY1305_KEY_LEN`] bytes.
pub(crate) fn nhpoly1305_with(key: &[u8], msg: &[u8], ops: &Ops) -> Option<[u8; 16]> {
    if key.len() != NHPOLY1305_KEY_LEN {
        return None;
    }
    let mut pk = Zeroizing::new([0u8; 32]);
    pk[..16].copy_from_slice(&key[..16]);
    let mut nk = Zeroizing::new([0u32; NH_KEY_WORDS]);
    for (w, c) in nk.iter_mut().zip(key[16..].chunks_exact(4)) {
        *w = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
    }
    Some(nh_poly(&pk, &nk[..], msg, ops))
}

/// NHPoly1305 as Linux's `nhpoly1305` shash had it (up to v6.17): the
/// first 16 key bytes are Poly1305's `r` (no `s`), the remaining 1072
/// the NH key; NH hashes each 1024-byte chunk of the message (its last
/// 16-byte unit zero-padded) and Poly1305 absorbs the 32-byte hashes.
/// `None` for a key of the wrong length.
pub fn nhpoly1305(key: &[u8], msg: &[u8]) -> Option<[u8; NHPOLY1305_DIGEST_LEN]> {
    nhpoly1305_with(key, msg, &DISPATCH)
}

/// Adiantum over `ops` with `rounds`-round XChaCha.
pub(crate) fn crypt_with(
    key: &[u8; KEY_LEN],
    tweak: &[u8; TWEAK_LEN],
    data: &mut [u8],
    rounds: u32,
    encrypt: bool,
    ops: &Ops,
) -> Result<(), Error> {
    if data.len() < MIN_LEN {
        return Err(Error::Length);
    }
    let k = derive(key, rounds, ops);
    let bulk = data.len() - 16;
    let hh = header_hash(&k, bulk, tweak, ops);
    let (left, right) = data.split_at_mut(bulk);
    let r = u128::from_le_bytes(<[u8; 16]>::try_from(&*right).unwrap_or([0; 16]));
    let mut m = Zeroizing::new(
        r.wrapping_add(hh)
            .wrapping_add(message_hash(&k, left, ops))
            .to_le_bytes(),
    );
    if encrypt {
        (ops.block)(&k.ke, &mut m, true);
    }
    // XChaCha IV: C_M ‖ LE32(1) ‖ 0^96.
    let mut iv = Zeroizing::new([0u8; xchacha::XIV_LEN]);
    iv[..16].copy_from_slice(&m[..]);
    iv[16] = 1;
    xchacha::xchacha_with(key, &iv, rounds, left, ops.stream);
    if !encrypt {
        (ops.block)(&k.ke, &mut m, false);
    }
    let out = u128::from_le_bytes(*m)
        .wrapping_sub(hh)
        .wrapping_sub(message_hash(&k, left, ops));
    right.copy_from_slice(&out.to_le_bytes());
    Ok(())
}

/// Encrypt `data` in place under `key` and `tweak` (`rounds` = 12 for
/// `adiantum(xchacha12,aes)`, 20 for `adiantum(xchacha20,aes)`).
pub fn encrypt(
    key: &[u8; KEY_LEN],
    tweak: &[u8; TWEAK_LEN],
    rounds: u32,
    data: &mut [u8],
) -> Result<(), Error> {
    crypt_with(key, tweak, data, rounds, true, &DISPATCH)
}

/// Decrypt `data` in place; see [`encrypt`].
pub fn decrypt(
    key: &[u8; KEY_LEN],
    tweak: &[u8; TWEAK_LEN],
    rounds: u32,
    data: &mut [u8],
) -> Result<(), Error> {
    crypt_with(key, tweak, data, rounds, false, &DISPATCH)
}

/// Kernel tests: the Linux vectors on the dispatching path (NEON / CE
/// on aarch64, SSE2 / AVX2 NH, SIMD ChaCha and AES-NI on x86_64), and
/// that path against the portable primitives.
pub mod kernel_tests {
    use super::*;
    use alloc::vec::Vec;
    use narf_kernel_test::{kernel_test_in, TestResult};

    pub(crate) fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap_or(0))
            .collect()
    }

    // Linux crypto/testmgr.h adiantum_xchacha{12,20}_aes_tv_template[0]
    // and [1], from the google/adiantum reference vectors (rechecked
    // against an independent Python model built on `cryptography`'s
    // ChaCha20 and AES).
    const K0: &str = "9eebb2493c1cf5f46a99c2c4dfb1f4dd752057ea2c4fcdb2a53d7b491eabfd0f";
    const T0: &str = "df63d4abd249f3d8338137607dfa7308d8496d80e82f6254eb0ea9395b457f8a";
    const P0: &str = "67c9f23084418e43fbf3b33e79367fe8";
    const K1: &str = "362b5797f85dcd995f1a5a441d920f27cc16d72b856399d3ba96a1dbd26068da";
    const T1: &str = "ef5869b12c5e9a4724c1b169e112938f433d6d00db5ed8d9129afed9ff2daac4";
    const P1: &str = "5ea8681985981223260accdb0a04b9df4db3487bb0e3c819435a4606942df2";
    pub(crate) const VECTORS: &[(u32, &str, &str, &str, &str)] = &[
        (12, K0, T0, P0, "6d32861867860f3f967c9d280d53ec9f"),
        (
            12,
            K1,
            T1,
            P1,
            "c7c6f1738fc4ff4a39be78be8d28c8894663e70c7d87e84ec9187bbe186050",
        ),
        (20, K0, T0, P0, "f67897d6aa9401272e4d83e06e649adf"),
        (
            20,
            K1,
            T1,
            P1,
            "4bb89010df7f64080e14425f007409365772b5fdb55db8280c04911491e937",
        ),
    ];

    /// The Linux vectors through [`encrypt`] / [`decrypt`].
    pub(crate) fn linux_vectors_dispatch() -> Result<(), &'static str> {
        for &(rounds, k, t, p, c) in VECTORS {
            let key: [u8; 32] = unhex(k).try_into().map_err(|_| "key")?;
            let tweak: [u8; 32] = unhex(t).try_into().map_err(|_| "tweak")?;
            let pt = unhex(p);
            let mut d = pt.clone();
            encrypt(&key, &tweak, rounds, &mut d).map_err(|_| "length")?;
            if d != unhex(c) {
                return Err("Adiantum: Linux vector ciphertext differs");
            }
            decrypt(&key, &tweak, rounds, &mut d).map_err(|_| "length")?;
            if d != pt {
                return Err("Adiantum: Linux vector did not decrypt");
            }
        }
        Ok(())
    }

    /// [`encrypt`] (the dispatching primitives) equals the portable
    /// primitives over lengths around the NH chunk and the SIMD widths,
    /// and [`nhpoly1305`] likewise.
    pub(crate) fn dispatch_matches_portable() -> Result<(), &'static str> {
        let key: [u8; 32] = core::array::from_fn(|i| (i * 29 + 3) as u8);
        let tweak: [u8; 32] = core::array::from_fn(|i| (i * 11 + 5) as u8);
        for rounds in [12u32, 20] {
            for len in [
                16usize, 17, 63, 64, 65, 80, 200, 1040, 1041, 2064, 4096, 4111,
            ] {
                let pt: Vec<u8> = (0..len).map(|i| (i * 31 + 7) as u8).collect();
                let mut a = pt.clone();
                let mut b = pt.clone();
                encrypt(&key, &tweak, rounds, &mut a).map_err(|_| "length")?;
                crypt_with(&key, &tweak, &mut b, rounds, true, &PORTABLE).map_err(|_| "length")?;
                if a != b {
                    return Err("Adiantum: dispatch differs from portable");
                }
                decrypt(&key, &tweak, rounds, &mut a).map_err(|_| "length")?;
                if a != pt {
                    return Err("Adiantum: dispatch round trip failed");
                }
            }
        }
        let nk: Vec<u8> = (0..NHPOLY1305_KEY_LEN)
            .map(|i| (i * 13 + 7) as u8)
            .collect();
        for len in [0usize, 15, 64, 65, 1024, 1040, 3001] {
            let m: Vec<u8> = (0..len).map(|i| (i * 5 + 3) as u8).collect();
            if nhpoly1305(&nk, &m) != nhpoly1305_with(&nk, &m, &PORTABLE) {
                return Err("NHPoly1305: dispatch differs from portable");
            }
        }
        Ok(())
    }

    fn smoke_adiantum_linux_vectors_dispatch() -> TestResult {
        match linux_vectors_dispatch() {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!("crypto/adiantum", smoke_adiantum_linux_vectors_dispatch);

    fn smoke_adiantum_dispatch_matches_portable() -> TestResult {
        match dispatch_matches_portable() {
            Ok(()) => TestResult::Pass,
            Err(e) => TestResult::Fail(e),
        }
    }
    kernel_test_in!("crypto/adiantum", smoke_adiantum_dispatch_matches_portable);
}

#[cfg(test)]
mod tests {
    use super::kernel_tests::unhex;
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn dispatch_vectors_and_portable_agree() {
        assert_eq!(super::kernel_tests::linux_vectors_dispatch(), Ok(()));
        assert_eq!(super::kernel_tests::dispatch_matches_portable(), Ok(()));
    }

    #[test]
    fn linux_vectors() {
        for &(rounds, k, t, p, c) in super::kernel_tests::VECTORS {
            let key: [u8; 32] = unhex(k).try_into().unwrap();
            let tweak: [u8; 32] = unhex(t).try_into().unwrap();
            let pt = unhex(p);
            let mut d = pt.clone();
            crypt_with(&key, &tweak, &mut d, rounds, true, &PORTABLE).unwrap();
            assert_eq!(d, unhex(c));
            crypt_with(&key, &tweak, &mut d, rounds, false, &PORTABLE).unwrap();
            assert_eq!(d, pt);
        }
    }

    #[test]
    fn round_trips_and_rejects_short() {
        let key = [7u8; 32];
        let tweak = [9u8; 32];
        for len in [16usize, 17, 31, 32, 100, 1023, 1024, 1025, 1040, 2100, 4096] {
            let pt: Vec<u8> = (0..len).map(|i| (i * 31) as u8).collect();
            let mut d = pt.clone();
            crypt_with(&key, &tweak, &mut d, 20, true, &PORTABLE).unwrap();
            assert_ne!(d, pt);
            crypt_with(&key, &tweak, &mut d, 20, false, &PORTABLE).unwrap();
            assert_eq!(d, pt);
        }
        let mut short = [0u8; 15];
        assert_eq!(
            crypt_with(&key, &tweak, &mut short, 12, true, &PORTABLE),
            Err(Error::Length)
        );
    }

    // The dispatching path against the portable one on patterned keys
    // and messages; the crypto API's generic runs the Linux vectors.
    #[test]
    fn nhpoly1305_paths_agree_and_check_key() {
        let key: Vec<u8> = (0..NHPOLY1305_KEY_LEN)
            .map(|i| (i * 13 + 7) as u8)
            .collect();
        for len in [0usize, 1, 15, 16, 19, 1023, 1024, 1040, 2048, 3001] {
            let m: Vec<u8> = (0..len).map(|i| (i * 5 + 3) as u8).collect();
            assert_eq!(
                nhpoly1305(&key, &m),
                nhpoly1305_with(&key, &m, &PORTABLE),
                "len {len}"
            );
        }
        assert_eq!(nhpoly1305(&key[1..], b"x"), None);
        assert_eq!(nhpoly1305(&key, &[]), Some([0u8; 16]));
    }
}
