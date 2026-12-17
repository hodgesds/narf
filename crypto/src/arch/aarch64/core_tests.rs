// SPDX-License-Identifier: GPL-2.0-or-later AND MIT AND NIST-Software
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2002 James Morris
// Copyright (c) 2002 Jean-Francois Dive
// Copyright (c) 2007 Nokia Siemens Networks
// Copyright (c) 2008 Herbert Xu
// Copyright (c) 2010 Intel Corporation
// Copyright (c) 2019 Google LLC
// Copyright (c) 2021 Google LLC (HCTR2 and XCTR test vectors)
// Related Linux source (v7.3-rc4): arch/arm64/crypto/.
// Linux sources for portions of this file:
// - crypto/testmgr.h (GPL-2.0-or-later): the HCTR2, XCTR, ESSIV,
//   XCBC (RFC 3566), CBC-MAC, CCM (RFC 3610 and others) and CTS
//   (RFC 3962) known-answer tables below
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/crypto/testmgr.h
//   Original authors: James Morris, Jean-Francois Dive, Herbert Xu, Nokia
//   Siemens Networks, Google LLC; RFC 4106 update by Aidan O'Mahony,
//   Adrian Hoban, Gabriele Paoloni and Tadeusz Struk (Intel Corporation)
// Other sources for portions of this file:
// - https://github.com/google/hctr2 (MIT): the HCTR2 and XCTR vectors,
//   which testmgr.h generated with that reference implementation
//   Original authors: Google LLC
// - NIST CAVS (National Institute of Standards and Technology,
//   NIST-Software): CCM vector 7, which testmgr.h marks as taken from
//   FIPS CAVS
// Modified for NARF. Attribution updated 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! `crypto/arm64` kernel tests of the aarch64 engines themselves (no
//! crypto API): known answers, and comparisons with independent
//! portable code (the RustCrypto `aes`, `ghash`, `polyval`, `aes-gcm`
//! and `xts-mode` crates, this crate's portable compressions) over many
//! lengths. Each test skips when the CPU lacks what it exercises.

use alloc::vec::Vec;

use narf_kernel_test::TestResult;

use super::aes_ce::AesCe;
use super::modes::{self, BlockCipher};
use super::{cpu, ghash_ce};

// ── Helpers ────────────────────────────────────────────────────────

fn unhex(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let nib = |c: u8| -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => c - b'A' + 10,
        }
    };
    b.chunks_exact(2)
        .map(|p| (nib(p[0]) << 4) | nib(p[1]))
        .collect()
}

fn a16(v: &[u8]) -> [u8; 16] {
    let mut o = [0u8; 16];
    o.copy_from_slice(&v[..16]);
    o
}

/// SplitMix64, deterministic.
pub(super) struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

/// Lengths around the 1/4/8-block strides and a few long ones.
pub(super) const LENS: &[usize] = &[
    0, 1, 15, 16, 17, 31, 32, 33, 48, 63, 64, 65, 80, 96, 112, 127, 128, 129, 143, 144, 160, 255,
    256, 257, 511, 512, 513, 1000, 2048, 4097,
];

/// The portable AES of the RustCrypto `aes` crate.
pub(super) enum RefAes {
    A128(aes::Aes128),
    A192(aes::Aes192),
    A256(aes::Aes256),
}

impl RefAes {
    pub(super) fn new(key: &[u8]) -> Option<Self> {
        use aes::cipher::KeyInit;
        Some(match key.len() {
            16 => RefAes::A128(aes::Aes128::new_from_slice(key).ok()?),
            24 => RefAes::A192(aes::Aes192::new_from_slice(key).ok()?),
            32 => RefAes::A256(aes::Aes256::new_from_slice(key).ok()?),
            _ => return None,
        })
    }

    pub(super) fn enc(&self, b: &mut [u8]) {
        use aes::cipher::{generic_array::GenericArray, BlockEncrypt};
        for blk in b.chunks_exact_mut(16) {
            let g = GenericArray::from_mut_slice(blk);
            match self {
                RefAes::A128(c) => c.encrypt_block(g),
                RefAes::A192(c) => c.encrypt_block(g),
                RefAes::A256(c) => c.encrypt_block(g),
            }
        }
    }

    pub(super) fn dec(&self, b: &mut [u8]) {
        use aes::cipher::{generic_array::GenericArray, BlockDecrypt};
        for blk in b.chunks_exact_mut(16) {
            let g = GenericArray::from_mut_slice(blk);
            match self {
                RefAes::A128(c) => c.decrypt_block(g),
                RefAes::A192(c) => c.decrypt_block(g),
                RefAes::A256(c) => c.decrypt_block(g),
            }
        }
    }

    pub(super) fn cbc_enc(&self, iv: &[u8; 16], d: &mut [u8]) {
        let mut c = *iv;
        for blk in d.chunks_exact_mut(16) {
            for (x, y) in blk.iter_mut().zip(c.iter()) {
                *x ^= y;
            }
            self.enc(blk);
            c.copy_from_slice(blk);
        }
    }

    pub(super) fn cbc_dec(&self, iv: &[u8; 16], d: &mut [u8]) {
        let mut c = *iv;
        for blk in d.chunks_exact_mut(16) {
            let next = a16(blk);
            self.dec(blk);
            for (x, y) in blk.iter_mut().zip(c.iter()) {
                *x ^= y;
            }
            c = next;
        }
    }

    /// CTR with the 128-bit big-endian counter, any length.
    pub(super) fn ctr128(&self, ctr: &[u8; 16], d: &mut [u8]) {
        let mut c = u128::from_be_bytes(*ctr);
        for blk in d.chunks_mut(16) {
            let mut ks = c.to_be_bytes();
            self.enc(&mut ks);
            for (x, y) in blk.iter_mut().zip(ks.iter()) {
                *x ^= y;
            }
            c = c.wrapping_add(1);
        }
    }

    /// CTR with GCM's 32-bit counter, whole blocks.
    fn ctr32(&self, ctr: &[u8; 16], d: &mut [u8]) {
        let mut c = *ctr;
        for blk in d.chunks_exact_mut(16) {
            let mut ks = c;
            self.enc(&mut ks);
            for (x, y) in blk.iter_mut().zip(ks.iter()) {
                *x ^= y;
            }
            let n = u32::from_be_bytes([c[12], c[13], c[14], c[15]]).wrapping_add(1);
            c[12..].copy_from_slice(&n.to_be_bytes());
        }
    }

    /// XCTR from block index `i0`, whole blocks.
    fn xctr(&self, iv: &[u8; 16], i0: u64, d: &mut [u8]) {
        for (j, blk) in d.chunks_exact_mut(16).enumerate() {
            let mut ks = *iv;
            for (x, y) in ks
                .iter_mut()
                .zip((u128::from(i0) + j as u128).to_le_bytes())
            {
                *x ^= y;
            }
            self.enc(&mut ks);
            for (x, y) in blk.iter_mut().zip(ks.iter()) {
                *x ^= y;
            }
        }
    }

    fn cbcmac(&self, st: &[u8; 16], d: &[u8]) -> [u8; 16] {
        let mut x = *st;
        for blk in d.chunks_exact(16) {
            for (a, b) in x.iter_mut().zip(blk) {
                *a ^= b;
            }
            self.enc(&mut x);
        }
        x
    }

    /// CMAC (SP 800-38B), straight from the definition.
    pub(super) fn cmac(&self, d: &[u8]) -> [u8; 16] {
        let dbl = |b: [u8; 16]| {
            let v = u128::from_be_bytes(b);
            ((v << 1) ^ if v >> 127 == 1 { 0x87 } else { 0 }).to_be_bytes()
        };
        let mut l = [0u8; 16];
        self.enc(&mut l);
        let k1 = dbl(l);
        let k2 = dbl(k1);
        let n = d.len().div_ceil(16).max(1);
        let mut last = [0u8; 16];
        let tail = &d[(n - 1) * 16..];
        if tail.len() == 16 {
            last.copy_from_slice(tail);
            last.iter_mut().zip(k1).for_each(|(a, b)| *a ^= b);
        } else {
            last[..tail.len()].copy_from_slice(tail);
            last[tail.len()] = 0x80;
            last.iter_mut().zip(k2).for_each(|(a, b)| *a ^= b);
        }
        let mut x = self.cbcmac(&[0; 16], &d[..(n - 1) * 16]);
        x.iter_mut().zip(last).for_each(|(a, b)| *a ^= b);
        self.enc(&mut x);
        x
    }
}

// ── AES ────────────────────────────────────────────────────────────

/// FIPS 197 Appendix C.1–C.3.
fn arm64_aes_ce_fips197() -> TestResult {
    if !cpu::has(cpu::AES) {
        return TestResult::Skip("no FEAT_AES");
    }
    let pt = unhex("00112233445566778899aabbccddeeff");
    let key = unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    for (klen, ct) in [
        (16, "69c4e0d86a7b0430d8cdb78070b4c55a"),
        (24, "dda97ca4864cdfe06eaf70a0ec0d7191"),
        (32, "8ea2b7ca516745bfeafc49904b496089"),
    ] {
        let Some(c) = AesCe::new(&key[..klen], true) else {
            return TestResult::Fail("AesCe::new refused a valid key");
        };
        let mut b = a16(&pt);
        c.encrypt_block(&mut b);
        if b[..] != unhex(ct)[..] {
            return TestResult::Fail("AES CE encryption differs from FIPS 197");
        }
        c.decrypt_blocks(&mut b);
        if b[..] != pt[..] {
            return TestResult::Fail("AES CE decryption differs from FIPS 197");
        }
    }
    if AesCe::new(&key[..20], false).is_some() {
        return TestResult::Fail("AesCe::new took a 20-byte key");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("crypto/arm64", arm64_aes_ce_fips197);

/// Every whole-block loop of `c` against the portable cipher.
pub(super) fn check_engine<C: BlockCipher>(
    c: &C,
    r: &RefAes,
    rng: &mut Rng,
    max_len: usize,
) -> Result<(), &'static str> {
    for &len in LENS.iter().filter(|&&l| l <= max_len) {
        let whole = len & !15;
        let data = rng.bytes(len);
        let iv = a16(&rng.bytes(16));

        let mut a = data[..whole].to_vec();
        let mut b = a.clone();
        c.encrypt_blocks(&mut a);
        r.enc(&mut b);
        if a != b {
            return Err("ECB encryption");
        }
        c.decrypt_blocks(&mut a);
        if a[..] != data[..whole] {
            return Err("ECB decryption");
        }
        // Decryption of arbitrary blocks (not just a round trip).
        let mut a = data[..whole].to_vec();
        let mut b = a.clone();
        c.decrypt_blocks(&mut a);
        r.dec(&mut b);
        if a != b {
            return Err("ECB decryption of random blocks");
        }

        let mut a = data[..whole].to_vec();
        let mut b = a.clone();
        let mut chain = iv;
        c.cbc_encrypt(&mut chain, &mut a);
        r.cbc_enc(&iv, &mut b);
        if a != b || (whole > 0 && chain[..] != a[whole - 16..]) {
            return Err("CBC encryption");
        }
        let mut chain = iv;
        c.cbc_decrypt(&mut chain, &mut a);
        if a[..] != data[..whole] {
            return Err("CBC decryption");
        }
        let mut a = data[..whole].to_vec();
        let mut b = a.clone();
        let mut chain = iv;
        c.cbc_decrypt(&mut chain, &mut a);
        r.cbc_dec(&iv, &mut b);
        if a != b || (whole > 0 && chain[..] != data[whole - 16..whole]) {
            return Err("CBC decryption of random blocks");
        }

        // CTR across the 64- and 128-bit carries.
        for ctr0 in [
            iv,
            {
                let mut x = iv;
                x[8..].fill(0xff);
                x[15] = 0xfd;
                x
            },
            [0xff; 16],
        ] {
            let mut a = data.clone();
            let mut b = data.clone();
            let mut ctr = ctr0;
            c.ctr128(&mut ctr, &mut a);
            r.ctr128(&ctr0, &mut b);
            if a != b {
                return Err("CTR (128-bit counter)");
            }
            let adv = u128::from_be_bytes(ctr0).wrapping_add(len.div_ceil(16) as u128);
            if u128::from_be_bytes(ctr) != adv {
                return Err("CTR counter advance");
            }
        }

        let mut ctr0 = iv;
        ctr0[12..].copy_from_slice(&[0xff, 0xff, 0xff, 0xfe]);
        let mut a = data[..whole].to_vec();
        let mut b = a.clone();
        let mut ctr = ctr0;
        c.ctr32_blocks(&mut ctr, &mut a);
        r.ctr32(&ctr0, &mut b);
        if a != b || ctr[..12] != ctr0[..12] {
            return Err("CTR (32-bit counter)");
        }

        let mut a = data[..whole].to_vec();
        let mut b = a.clone();
        let mut i = 7u64;
        c.xctr_blocks(&iv, &mut i, &mut a);
        r.xctr(&iv, 7, &mut b);
        if a != b || i != 7 + (whole / 16) as u64 {
            return Err("XCTR");
        }

        let mut st = iv;
        c.cbcmac_blocks(&mut st, &data[..whole]);
        if st != r.cbcmac(&iv, &data[..whole]) {
            return Err("CBC-MAC");
        }
    }
    Ok(())
}

fn arm64_aes_ce_modes_match_reference() -> TestResult {
    if !cpu::has(cpu::AES) {
        return TestResult::Skip("no FEAT_AES");
    }
    let mut rng = Rng(0xae5c_e001);
    for klen in [16, 24, 32] {
        let key = rng.bytes(klen);
        let (Some(c), Some(r)) = (AesCe::new(&key, true), RefAes::new(&key)) else {
            return TestResult::Fail("key setup");
        };
        if let Err(what) = check_engine(&c, &r, &mut rng, usize::MAX) {
            return TestResult::Fail(what);
        }
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("crypto/arm64", arm64_aes_ce_modes_match_reference);

/// XTS against the `xts-mode` crate, stealing included.
pub(super) fn check_xts<C: BlockCipher>(
    k1e: &C,
    k1d: &C,
    k2: &C,
    key: &[u8],
    rng: &mut Rng,
) -> Result<(), &'static str> {
    use aes::cipher::KeyInit;
    let half = key.len() / 2;
    for len in [
        16usize, 17, 31, 32, 47, 63, 64, 65, 100, 127, 128, 129, 200, 511, 512, 515, 4096,
    ] {
        let data = rng.bytes(len);
        let sector = rng.next() >> 8;
        let tweak = xts_mode::get_tweak_default(u128::from(sector));
        let mut want = data.clone();
        match half {
            16 => {
                let (Ok(a), Ok(b)) = (
                    aes::Aes128::new_from_slice(&key[..16]),
                    aes::Aes128::new_from_slice(&key[16..]),
                ) else {
                    return Err("xts-mode key");
                };
                xts_mode::Xts128::new(a, b).encrypt_sector(&mut want, tweak);
            }
            32 => {
                let (Ok(a), Ok(b)) = (
                    aes::Aes256::new_from_slice(&key[..32]),
                    aes::Aes256::new_from_slice(&key[32..]),
                ) else {
                    return Err("xts-mode key");
                };
                xts_mode::Xts128::new(a, b).encrypt_sector(&mut want, tweak);
            }
            _ => return Err("XTS key size"),
        }
        let mut got = data.clone();
        if modes::xts(k1e, k2, &tweak, &mut got, false).is_err() || got != want {
            return Err("XTS encryption");
        }
        if modes::xts(k1d, k2, &tweak, &mut got, true).is_err() || got != data {
            return Err("XTS decryption");
        }
    }
    // Consecutive data units with the plain64 tweak.
    let data = rng.bytes(4 * 512 + 48);
    let mut a = data.clone();
    if !modes::xts_area(k1e, k2, true, 77, 512, &mut a) {
        return Err("xts_area refused");
    }
    for (j, chunk) in data.chunks(512).enumerate() {
        let mut one = chunk.to_vec();
        let tw = (77u128 + j as u128).to_le_bytes();
        if modes::xts(k1e, k2, &tw, &mut one, false).is_err()
            || one[..] != a[512 * j..512 * j + chunk.len()]
        {
            return Err("xts_area unit");
        }
    }
    if !modes::xts_area(k1d, k2, false, 77, 512, &mut a) || a != data {
        return Err("xts_area round trip");
    }
    Ok(())
}

fn arm64_aes_ce_xts_matches_xts_mode() -> TestResult {
    if !cpu::has(cpu::AES) {
        return TestResult::Skip("no FEAT_AES");
    }
    let mut rng = Rng(0x7357_0001);
    for klen in [32, 64] {
        let key = rng.bytes(klen);
        let h = klen / 2;
        let (Some(k1e), Some(k1d), Some(k2)) = (
            AesCe::new(&key[..h], false),
            AesCe::new(&key[..h], true),
            AesCe::new(&key[h..], false),
        ) else {
            return TestResult::Fail("key setup");
        };
        if let Err(what) = check_xts(&k1e, &k1d, &k2, &key, &mut rng) {
            return TestResult::Fail(what);
        }
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("crypto/arm64", arm64_aes_ce_xts_matches_xts_mode);

// ── GHASH, POLYVAL, GCM ────────────────────────────────────────────

fn arm64_ghash_polyval_match_crates() -> TestResult {
    use ghash::universal_hash::{KeyInit, UniversalHash};
    if !cpu::has(cpu::PMULL) {
        return TestResult::Skip("no FEAT_PMULL");
    }
    let mut rng = Rng(0x6ae5_0001);
    for round in 0..40 {
        let h = a16(&rng.bytes(16));
        let len = LENS.get(round).copied().unwrap_or_else(|| rng.below(700));
        let data = rng.bytes(len);
        let split = rng.below(len + 1);

        let (Some(gk), Some(pk)) = (ghash_ce::Key::ghash(&h), ghash_ce::Key::polyval(&h)) else {
            return TestResult::Fail("key setup");
        };
        let mut g = ghash::GHash::new(ghash::Key::from_slice(&h));
        g.update_padded(&data);
        let want: [u8; 16] = g.finalize().into();
        let mut s = ghash_ce::Hasher::new(&gk);
        s.update(&data[..split]);
        s.update(&data[split..]);
        if s.finish() != want {
            return TestResult::Fail("GHASH differs from the ghash crate");
        }

        let mut p = polyval::Polyval::new(polyval::Key::from_slice(&h));
        p.update_padded(&data);
        let want: [u8; 16] = p.finalize().into();
        let mut s = ghash_ce::Hasher::new(&pk);
        s.update(&data[..split]);
        s.update(&data[split..]);
        if s.finish() != want {
            return TestResult::Fail("POLYVAL differs from the polyval crate");
        }
    }
    // RFC 8452 Appendix A POLYVAL example.
    let h = a16(&unhex("25629347589242761d31f826ba4b757b"));
    let Some(pk) = ghash_ce::Key::polyval(&h) else {
        return TestResult::Fail("key setup");
    };
    let mut s = ghash_ce::Hasher::new(&pk);
    s.update(&unhex(
        "4f4f95668c83dfb6401762bb2d01a262d1a24ddd2721d006bbe45f20d3c9f362",
    ));
    if s.finish()[..] != unhex("f7a3b47b846119fae5b7866cf5e5b77e")[..] {
        return TestResult::Fail("POLYVAL differs from RFC 8452");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("crypto/arm64", arm64_ghash_polyval_match_crates);

/// `modes::Gcm` over `c` against the `aes-gcm` crate.
pub(super) fn check_gcm<C: BlockCipher>(
    gcm: &modes::Gcm<C>,
    key: &[u8],
    rng: &mut Rng,
) -> Result<(), &'static str> {
    use aes_gcm::aead::{generic_array::GenericArray, AeadInPlace, KeyInit};
    for (i, &len) in LENS.iter().enumerate() {
        let nonce = {
            let mut n = [0u8; 12];
            n.copy_from_slice(&rng.bytes(12));
            if i % 5 == 0 {
                n[8..].fill(0xff);
            }
            n
        };
        let alen = rng.below(70);
        let aad = rng.bytes(alen);
        let data = rng.bytes(len);
        let mut want = data.clone();
        let tag = match key.len() {
            16 => aes_gcm::Aes128Gcm::new_from_slice(key)
                .map_err(|_| "aes-gcm key")?
                .encrypt_in_place_detached(GenericArray::from_slice(&nonce), &aad, &mut want),
            _ => aes_gcm::Aes256Gcm::new_from_slice(key)
                .map_err(|_| "aes-gcm key")?
                .encrypt_in_place_detached(GenericArray::from_slice(&nonce), &aad, &mut want),
        }
        .map_err(|_| "aes-gcm seal")?;
        let mut got = data.clone();
        let t = gcm.seal(&nonce, &aad, &mut got);
        if got != want || t[..] != tag[..] {
            return Err("GCM seal differs from aes-gcm");
        }
        let tl = [16usize, 12, 8, 4][i % 4];
        let mut bad = t;
        bad[tl - 1] ^= 0x40;
        let ct = got.clone();
        if gcm.open(&nonce, &aad, &mut got, &bad[..tl]) || got != ct {
            return Err("GCM open took a corrupted tag or wrote the body");
        }
        if !gcm.open(&nonce, &aad, &mut got, &t[..tl]) || got != data {
            return Err("GCM open");
        }
    }
    Ok(())
}

fn arm64_gcm_ce_matches_aes_gcm() -> TestResult {
    if !cpu::has(cpu::AES | cpu::PMULL) {
        return TestResult::Skip("no FEAT_AES + FEAT_PMULL");
    }
    let mut rng = Rng(0x6c3e_0001);
    for klen in [16, 32] {
        let key = rng.bytes(klen);
        let Some(c) = AesCe::new(&key, false) else {
            return TestResult::Fail("key setup");
        };
        if let Err(what) = check_gcm(&modes::Gcm::new(c), &key, &mut rng) {
            return TestResult::Fail(what);
        }
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("crypto/arm64", arm64_gcm_ce_matches_aes_gcm);

/// GHASH and POLYVAL on the 8-bit multiplier (`ghash_neon`, the path of
/// cores without FEAT_PMULL; it needs only NEON, so it runs here):
/// against the RustCrypto crates (split and resumed mid-stream), the GCM
/// specification's GHASH example and RFC 8452's POLYVAL example, and
/// GCM over each AES engine with it.
fn arm64_ghash_neon_matches_reference() -> TestResult {
    use ghash::universal_hash::{KeyInit, UniversalHash};
    use ghash_ce::Gf;
    let mut rng = Rng(0x6ae5_0002);
    for round in 0..60 {
        let h = a16(&rng.bytes(16));
        let len = LENS.get(round).copied().unwrap_or_else(|| rng.below(700));
        let data = rng.bytes(len);
        let split = rng.below(len + 1);
        let gk = ghash_ce::Key::ghash_on(&h, Gf::P8);
        let pk = ghash_ce::Key::polyval_on(&h, Gf::P8);
        if gk.gf() != Gf::P8 || pk.gf() != Gf::P8 {
            return TestResult::Fail("key is not on the 8-bit multiplier");
        }

        let mut g = ghash::GHash::new(ghash::Key::from_slice(&h));
        g.update_padded(&data);
        let want: [u8; 16] = g.finalize().into();
        let mut s = ghash_ce::Hasher::new(&gk);
        s.update(&data[..split]);
        s.update(&data[split..]);
        if s.finish() != want {
            return TestResult::Fail("GHASH (8-bit PMULL) differs from the ghash crate");
        }
        // Export a block-aligned prefix and resume from it.
        let aligned = split & !15;
        let mut s = ghash_ce::Hasher::new(&gk);
        s.update(&data[..aligned]);
        let mid = s.finish();
        let mut s = ghash_ce::Hasher::resume(&gk, &mid);
        s.update(&data[aligned..]);
        if s.finish() != want {
            return TestResult::Fail("resumed GHASH (8-bit PMULL) differs");
        }

        let mut p = polyval::Polyval::new(polyval::Key::from_slice(&h));
        p.update_padded(&data);
        let want: [u8; 16] = p.finalize().into();
        let mut s = ghash_ce::Hasher::new(&pk);
        s.update(&data[..split]);
        s.update(&data[split..]);
        if s.finish() != want {
            return TestResult::Fail("POLYVAL (8-bit PMULL) differs from the polyval crate");
        }
    }
    // McGrew and Viega, "The Galois/Counter Mode of Operation (GCM)",
    // Test Case 2: GHASH(H, {}, C) over C and the length block.
    let gk = ghash_ce::Key::ghash_on(&a16(&unhex("66e94bd4ef8a2c3b884cfa59ca342b2e")), Gf::P8);
    let mut s = ghash_ce::Hasher::new(&gk);
    s.update(&unhex(
        "0388dace60b6a392f328c2b971b2fe7800000000000000000000000000000080",
    ));
    if s.finish()[..] != unhex("f38cbb1ad69223dcc3457ae5b6b0f885")[..] {
        return TestResult::Fail("GHASH (8-bit PMULL) differs from the GCM specification");
    }
    // RFC 8452 Appendix A POLYVAL example.
    let pk = ghash_ce::Key::polyval_on(&a16(&unhex("25629347589242761d31f826ba4b757b")), Gf::P8);
    let mut s = ghash_ce::Hasher::new(&pk);
    s.update(&unhex(
        "4f4f95668c83dfb6401762bb2d01a262d1a24ddd2721d006bbe45f20d3c9f362",
    ));
    if s.finish()[..] != unhex("f7a3b47b846119fae5b7866cf5e5b77e")[..] {
        return TestResult::Fail("POLYVAL (8-bit PMULL) differs from RFC 8452");
    }
    for klen in [16, 32] {
        let key = rng.bytes(klen);
        let (Some(n), Some(bs)) = (
            super::aes_neon::AesNeon::new(&key),
            super::neonbs::Bs::new(&key),
        ) else {
            return TestResult::Fail("key setup");
        };
        let g = modes::Gcm::with_gf(n, Gf::P8);
        if g.gf() != Gf::P8 {
            return TestResult::Fail("GCM is not on the 8-bit multiplier");
        }
        if let Err(what) = check_gcm(&g, &key, &mut rng) {
            return TestResult::Fail(what);
        }
        if let Err(what) = check_gcm(&modes::Gcm::with_gf(bs, Gf::P8), &key, &mut rng) {
            return TestResult::Fail(what);
        }
        if cpu::has(cpu::AES) {
            let Some(c) = AesCe::new(&key, false) else {
                return TestResult::Fail("key setup");
            };
            if let Err(what) = check_gcm(&modes::Gcm::with_gf(c, Gf::P8), &key, &mut rng) {
                return TestResult::Fail(what);
            }
        }
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("crypto/arm64", arm64_ghash_neon_matches_reference);

/// The library GCM (`crate::gcm`) with the Crypto Extensions hidden runs
/// bit-sliced AES with GHASH on the 8-bit multiplier and agrees with the
/// portable `aes-gcm` path: one-shot seal and open, truncated tags
/// through `gcm::Key`, a corrupted tag refused with the body untouched.
fn arm64_gcm_library_without_crypto_extensions() -> TestResult {
    use ghash_ce::Gf;
    const NO_CE: u32 = cpu::AES | cpu::PMULL;
    let mut rng = Rng(0x6c3e_0002);
    for klen in [16, 32] {
        let key = rng.bytes(klen);
        let gf = cpu::with_masked(NO_CE, || super::GcmKey::new(&key).map(|k| k.gf()));
        if gf != Some(Gf::P8) {
            return TestResult::Fail("library GCM without PMULL is not on the 8-bit multiplier");
        }
        if cpu::with_masked(u32::MAX, || super::GcmKey::new(&key).is_some()) {
            return TestResult::Fail("library GCM took NEON with every path hidden");
        }
        for (i, &len) in LENS.iter().enumerate() {
            let nonce: [u8; 12] = core::array::from_fn(|_| rng.next() as u8);
            let alen = rng.below(70);
            let aad = rng.bytes(alen);
            let data = rng.bytes(len);
            let tag_len = [16usize, 12, 8, 4][i % 4];
            let run = |mask: u32| {
                cpu::with_masked(mask, || {
                    let mut out: Vec<Vec<u8>> = Vec::new();
                    let mut d = data.clone();
                    let Ok(tag) = crate::gcm::seal(&key, &nonce, &aad, &mut d) else {
                        return None;
                    };
                    let mut o = d.clone();
                    let opened = crate::gcm::open(&key, &nonce, &aad, &mut o, &tag).is_ok();
                    let mut bad = tag;
                    bad[i % 16] ^= 0x10;
                    let mut b = d.clone();
                    let refused = crate::gcm::open(&key, &nonce, &aad, &mut b, &bad).is_err();
                    out.push(d.clone());
                    out.push(tag.to_vec());
                    out.push(o);
                    out.push(alloc::vec![u8::from(opened), u8::from(refused && b == d)]);
                    let k = crate::gcm::Key::new(&key, tag_len).ok()?;
                    let mut d2 = data.clone();
                    let mut t2 = alloc::vec![0u8; tag_len];
                    k.seal(&nonce, &aad, &mut d2, &mut t2).ok()?;
                    let mut o2 = d2.clone();
                    let ok2 = k.open(&nonce, &aad, &mut o2, &t2).is_ok() && o2 == data;
                    out.push(d2);
                    out.push(t2);
                    out.push(alloc::vec![u8::from(ok2)]);
                    Some(out)
                })
            };
            let (Some(neon), Some(portable)) = (run(NO_CE), run(u32::MAX)) else {
                return TestResult::Fail("library GCM refused a valid request");
            };
            if neon != portable {
                return TestResult::Fail("library GCM without PMULL differs from portable");
            }
            if neon[3] != [1, 1] || neon[6] != [1] {
                return TestResult::Fail("library GCM without PMULL failed to open or refuse");
            }
        }
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("crypto/arm64", arm64_gcm_library_without_crypto_extensions);

// ── Mode known answers ─────────────────────────────────────────────

/// Linux `aes_hctr2_tv_template` entries 1, 2, 4 and 9 (generated with the
/// google/hctr2 reference implementation): (key, tweak, plaintext, ciphertext).
static HCTR2_KAT: &[(&str, &str, &str, &str)] = &[
    (
        "e7d17748760bcd342a2de774ca119cae",
        "711c4962d95b505e6887bcf689ffed30e4e5bdb6104f9f6628065af42735cde5",
        "87038f06a86154da0145d401ef4a22cf78159fbd64bd2cb9401d72ae5363a5",
        "4ea10527b845e4a1bb30b4a6127463d617c9cc2f1864e0060aa0ff72107b22",
    ),
    (
        "59653b1d435ec0aeb89d9bdd2203bfca",
        "ec95fa5acf5ed293a3b5e5bef3017b01d1ca6c0682f0bd67d96ca4dcb4380f74",
        "45df7587bc72ce55c9facbfc9f40822bc64f4f5b8b3b6d67a69362898c19f4e3\
         08929cc9472c6ed0a3022bdb2cf28d46cdb09d26634c406b7943e5ce42a8ec3b\
         5bd0eaa4e6db66557a76ecab7d2a2bbda9ab22641aa1ae84867967e9b250be12\
         2fb214f0db71d8a7418a88a06a6e9d2afa11374032094c47410731853da8f764",
        "2d4b9f93ca5a482601cc54e4315012f049ff594268bd878f9e6296cdb92457a4\
         0b7bf52e0ea86507ab05d5cae79c6c345d4234a462e975483d9e8ffa42e97508\
         4e54912bbd110f8ef082f524f1c4fcae42547fce15a8b233c086b62be844ce1f\
         685766946eadebf330f811bd6000c6d54c81f1202b4a5b99793bc95c7423e65d",
    ),
    (
        "24f6e162e5af99da84ec41b0a30bd5a8a03e7ba6dd6c8fa8",
        "7f80246232ddab66f2872924ecd24b9f0c3352d9e0cc6ee490854397c4621433",
        "ef58e77fa9d9b8d7a2919707279ebae8aa",
        "d7c38191f24017733e3b1c2a8e119c17f1",
    ),
    (
        "362b5797f85dcd995f1a5a441d920f27cc16d72b856399d3ba96a1dbd26068da",
        "ef5869b12c5e9a4724c1b169e112938f433d6d00db5ed8d9129afed9ff2daac4",
        "5ea8681985981223260accdb0a04b9df4db3487bb0e3c819435a4606942df2",
        "dbfdc803d0ecc1febd6437b88243624e7e54a3e224a727e8a4d5b36cb226b4",
    ),
];
/// Linux `aes_xctr_tv_template` entries 0–2 (generated with the google/hctr2
/// reference implementation): (key, iv, plaintext, ciphertext).
static XCTR_KAT: &[(&str, &str, &str, &str)] = &[
    (
        "9c8dc4bd7136dc827ca1caa3235adba4",
        "8de7a56a958642debaea6e690333860f",
        "bd",
        "b9",
    ),
    (
        "bc1b120c3f18cc1f5a1dab81a8687c63",
        "22c1dd250b18cba54ada150773d98810",
        "246e64c615269cda2a4b5712ff7cd6b5",
        "d6478d5892b284f9b7ee0d98a1394d8f",
    ),
    (
        "4403bf4c30f0a7d6bd54bb668ea60e8a",
        "e6f726df8c3caa88cec1bd433b0962ad",
        "3ce346b98f9d3f8deff253ab24e22908f87e1da66d867d60976393297194b4",
        "d4a3c6b8c16f701a520ced4caf5156234845071034c5ba71e5f81ed8cba6e7",
    ),
];
/// Linux `essiv_aes_cbc_tv_template` entries 0–1: (key, iv, plaintext, ciphertext).
static ESSIV_KAT: &[(&str, &str, &str, &str)] = &[
    (
        "06a9214036b8a15b512e03d534120006",
        "3dafba429d9eb4300000000000000000",
        "53696e676c6520626c6f636b206d7367",
        "fa59e75f415665c336ca6b72109f8cd4",
    ),
    (
        "c286696d887c9aa0611bbb3e2025a45a",
        "562e17996d093d280000000000000000",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "c8599afe79e67b20067d550a5ec7b5a70b9c80d215a1b86dc6ab7b65d9fd88eb",
    ),
];
/// RFC 3566 §4.6 test cases 1–6 (Linux `aes_xcbc128_tv_template`): (key, message, MAC).
static XCBC_KAT: &[(&str, &str, &str)] = &[
    (
        "000102030405060708090a0b0c0d0e0f",
        "",
        "75f0251d528ac01c4573dfd584d79f29",
    ),
    (
        "000102030405060708090a0b0c0d0e0f",
        "000102",
        "5b376580ae2f19afe7219ceef172756f",
    ),
    (
        "000102030405060708090a0b0c0d0e0f",
        "000102030405060708090a0b0c0d0e0f",
        "d2a246fa349b68a79998a4394ff7a263",
    ),
    (
        "000102030405060708090a0b0c0d0e0f",
        "000102030405060708090a0b0c0d0e0f10111213",
        "47f51b4564966215b8985c63055ed308",
    ),
    (
        "000102030405060708090a0b0c0d0e0f",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "f54f0ec8d2b9f3d36807734bd5283fd4",
    ),
    (
        "000102030405060708090a0b0c0d0e0f",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
         2021",
        "becbb3bccdb518a30677d5481fb6b4d8",
    ),
];
/// Linux `aes_cbcmac_tv_template`: (key, message, MAC).
static CBCMAC_KAT: &[(&str, &str, &str)] = &[
    (
        "2b7e151628aed2a6abf7158809cf4f3c",
        "6bc1bee22e409f96e93d7e117393172a",
        "3ad77bb40d7a3660a89ecaf32466ef97",
    ),
    (
        "2b7e151628aed2a6abf7158809cf4f3c",
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51\
         30",
        "9d0dd063fbcb2443f8f27603ac39b09d",
    ),
    (
        "2b7e151628aed2a6abf7158809cf4f3c",
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51\
         30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c37",
        "c07173b8a02c117cafdcb2f88932a33a",
    ),
    (
        "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51\
         30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710\
         1c",
        "6a4edb214751df4fa84d4c103b727dd6",
    ),
];
/// Linux `aes_ccm_tv_template` entries 0, 7, 11 and 13: RFC 3610 §8 packet
/// vector 1, a NIST FIPS CAVS case (testmgr.h's note on entry 7), and two
/// `L = 4` cases with no source note: (key, iv, aad, plaintext, ciphertext ‖ tag).
static CCM_KAT: &[(&str, &str, &str, &str, &str)] = &[
    (
        "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf",
        "0100000003020100a0a1a2a3a4a50000",
        "0001020304050607",
        "08090a0b0c0d0e0f101112131415161718191a1b1c1d1e",
        "588c979a61c663d2f066d0c2c0f989806d5f6b61dac38417e8d12cfdf926e0",
    ),
    (
        "83ac5466c2ebe5052e01d1fc5d82662e",
        "0396ac593007a1e2a2c7552400000000",
        "",
        "19c881f6e986ff930b7867e5bbb7fc6e8377b3a60c8c9f9c352eade062f991a1",
        "ab6fe1691d1999a892a0c46f7ee28bb170bb8ca64c6e978a572bbe5d98a6b132\
         da24ead9a13998fda4bed9f21a6d22a8",
    ),
    (
        "e08d997160d7971abd0199d58adf713ad3df244b5e3d4b4e307ab9d8530a5e2b",
        "031e2991ad8ec1530acf2dbe00000000",
        "19b61f57c4f3f08b782b9402290f42276b75cb9834087e79e43e490d848b2287",
        "e1d9d813eb3a753f9dbd5f66bedcbb66bf1799624a39271f1ddc24ae192f984c",
        "19b86133452b43966f51d020307d9bc6263df8c96516a89ff0621734f21e8d75\
         4e13ccc0c32a542d",
    ),
    (
        "abd0e9330726e5838c7695d4b6dcf346f98fade3021383773fb0f1a1a1220f2b",
        "0324a78b07cbcc0ee633bff500000000",
        "d4db301d03fefd5f87d48cb6b6f17a5dab90658d8eca4d4f160c40904bc73673",
        "f5c67d48c1b7e692975acac4a96df93d6cdebcf190ea6ab2358636af5cfe4b3a",
        "836f408772cfc113efbb8021046c5809071bfcdfc03f5bc7e079a86e717c3fcf\
         5cdab233e513e20d74d1efb50f3ab5f8",
    ),
];
/// RFC 3962 Appendix B (Linux `cts_mode_tv_template`), zero IV: (key, plaintext, ciphertext).
static CTS_KAT: &[(&str, &str, &str)] = &[
    (
        "636869636b656e207465726979616b69",
        "4920776f756c64206c696b652074686520",
        "c6353568f2bf8cb4d8a580362da7ff7f97",
    ),
    (
        "636869636b656e207465726979616b69",
        "4920776f756c64206c696b65207468652047656e6572616c20476175277320",
        "fc00783e0efdb2c1d445d4c8eff7ed2297687268d6ecccc0c07b25e25ecfe5",
    ),
    (
        "636869636b656e207465726979616b69",
        "4920776f756c64206c696b65207468652047656e6572616c2047617527732043",
        "39312523a78662d5be7fcbcc98ebf5a897687268d6ecccc0c07b25e25ecfe584",
    ),
    (
        "636869636b656e207465726979616b69",
        "4920776f756c64206c696b65207468652047656e6572616c2047617527732043\
         6869636b656e2c20706c656173652c",
        "97687268d6ecccc0c07b25e25ecfe584b3fffd940c16a18c1b5549d2f838029e\
         39312523a78662d5be7fcbcc98ebf5",
    ),
    (
        "636869636b656e207465726979616b69",
        "4920776f756c64206c696b65207468652047656e6572616c2047617527732043\
         6869636b656e2c20706c656173652c20",
        "97687268d6ecccc0c07b25e25ecfe5849dad8bbb96c4cdc03bc103e1a194bbd8\
         39312523a78662d5be7fcbcc98ebf5a8",
    ),
    (
        "636869636b656e207465726979616b69",
        "4920776f756c64206c696b65207468652047656e6572616c2047617527732043\
         6869636b656e2c20706c656173652c20616e6420776f6e746f6e20736f75702e",
        "97687268d6ecccc0c07b25e25ecfe58439312523a78662d5be7fcbcc98ebf5a8\
         4807efe836ee89a526730dbc2f7bc8409dad8bbb96c4cdc03bc103e1a194bbd8",
    ),
];

/// SP 800-38B D.1 (AES-128) and D.3 (AES-256) examples 1–2: (key,
/// message, MAC).
static CMAC_KAT: &[(&str, &str, &str)] = &[
    (
        "2b7e151628aed2a6abf7158809cf4f3c",
        "",
        "bb1d6929e95937287fa37d129b756746",
    ),
    (
        "2b7e151628aed2a6abf7158809cf4f3c",
        "6bc1bee22e409f96e93d7e117393172a",
        "070a16b46b4d4144f79bdd9dd04a287c",
    ),
    (
        "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
        "",
        "028962f61b7bf89efc6b551f4667d983",
    ),
    (
        "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
        "6bc1bee22e409f96e93d7e117393172a",
        "28a7023f452e8f82bd4bf28d8c37c35c",
    ),
];

/// Every mode's known answers over the engine `make` builds.
pub(super) fn check_mode_kats<C: BlockCipher>(
    make: &dyn Fn(&[u8], bool) -> Option<C>,
    with_hctr2: bool,
) -> Result<(), &'static str> {
    if with_hctr2 {
        for (k, t, p, c) in HCTR2_KAT {
            let key = unhex(k);
            let tw: [u8; 32] = unhex(t).try_into().map_err(|_| "tweak")?;
            let e = make(&key, true).ok_or("key")?;
            let mut d = unhex(p);
            modes::hctr2(&e, &tw, &mut d, false).map_err(|_| "HCTR2 refused")?;
            if d != unhex(c) {
                return Err("HCTR2 encryption differs from Linux");
            }
            modes::hctr2(&e, &tw, &mut d, true).map_err(|_| "HCTR2 refused")?;
            if d != unhex(p) {
                return Err("HCTR2 decryption");
            }
        }
    }
    for (k, iv, p, c) in XCTR_KAT {
        let e = make(&unhex(k), false).ok_or("key")?;
        let mut d = unhex(p);
        let iv = a16(&unhex(iv));
        let whole = d.len() & !15;
        let mut i = 1;
        let (h, t) = d.split_at_mut(whole);
        e.xctr_blocks(&iv, &mut i, h);
        let mut b = [0u8; 16];
        b[..t.len()].copy_from_slice(t);
        e.xctr_blocks(&iv, &mut i, &mut b);
        let n = t.len();
        t.copy_from_slice(&b[..n]);
        if d != unhex(c) {
            return Err("XCTR differs from Linux");
        }
    }
    for (k, iv, p, c) in ESSIV_KAT {
        let key = unhex(k);
        let e = make(&key, true).ok_or("key")?;
        let iv2 =
            modes::essiv_iv(&key, &a16(&unhex(iv)), |k| make(k, false)).ok_or("ESSIV salt key")?;
        let mut d = unhex(p);
        let mut ch = *iv2;
        e.cbc_encrypt(&mut ch, &mut d);
        if d != unhex(c) {
            return Err("ESSIV differs from Linux");
        }
        let mut ch = *iv2;
        e.cbc_decrypt(&mut ch, &mut d);
        if d != unhex(p) {
            return Err("ESSIV decryption");
        }
    }
    for (k, m, t) in XCBC_KAT {
        let e = make(&unhex(k), false).ok_or("key")?;
        let got = modes::xcbc(&e, |k1| make(k1, false), &unhex(m)).ok_or("XCBC key")?;
        if got[..] != unhex(t)[..] {
            return Err("XCBC differs from RFC 3566");
        }
    }
    for (k, m, t) in CBCMAC_KAT {
        let e = make(&unhex(k), false).ok_or("key")?;
        if modes::cbcmac(&e, &unhex(m))[..] != unhex(t)[..] {
            return Err("CBC-MAC differs from Linux");
        }
    }
    for (k, m, t) in CMAC_KAT {
        let e = make(&unhex(k), false).ok_or("key")?;
        if modes::cmac(&e, &unhex(m))[..] != unhex(t)[..] {
            return Err("CMAC differs from SP 800-38B");
        }
    }
    for (k, iv, a, p, c) in CCM_KAT {
        let e = make(&unhex(k), false).ok_or("key")?;
        let iv = a16(&unhex(iv));
        let (aad, pt, ct) = (unhex(a), unhex(p), unhex(c));
        let tl = ct.len() - pt.len();
        let mut d = pt.clone();
        let tag = modes::ccm_seal(&e, &iv, &aad, &mut d, tl).map_err(|_| "CCM refused")?;
        d.extend_from_slice(&tag[..tl]);
        if d != ct {
            return Err("CCM differs from Linux");
        }
        let mut body = ct[..pt.len()].to_vec();
        let mut bad = ct[pt.len()..].to_vec();
        bad[0] ^= 1;
        if modes::ccm_open(&e, &iv, &aad, &mut body, &bad) != Ok(false)
            || body[..] != ct[..pt.len()]
        {
            return Err("CCM took a bad tag or wrote the body");
        }
        if modes::ccm_open(&e, &iv, &aad, &mut body, &ct[pt.len()..]) != Ok(true) || body != pt {
            return Err("CCM open");
        }
    }
    for (k, p, c) in CTS_KAT {
        let e = make(&unhex(k), true).ok_or("key")?;
        let mut d = unhex(p);
        modes::cts_cbc(&e, &[0; 16], &mut d, false).map_err(|_| "CTS refused")?;
        if d != unhex(c) {
            return Err("CTS differs from RFC 3962");
        }
        modes::cts_cbc(&e, &[0; 16], &mut d, true).map_err(|_| "CTS refused")?;
        if d != unhex(p) {
            return Err("CTS decryption");
        }
    }
    Ok(())
}

fn arm64_aes_ce_mode_kats() -> TestResult {
    if !cpu::has(cpu::AES) {
        return TestResult::Skip("no FEAT_AES");
    }
    match check_mode_kats(&|k, d| AesCe::new(k, d), cpu::has(cpu::PMULL)) {
        Ok(()) => TestResult::Pass,
        Err(what) => TestResult::Fail(what),
    }
}
narf_kernel_test::kernel_test_in!("crypto/arm64", arm64_aes_ce_mode_kats);

/// CTS and CMAC over many lengths against definitions on the portable
/// cipher; CCM and HCTR2 round trips.
pub(super) fn check_mode_lengths<C: BlockCipher>(
    e: &C,
    r: &RefAes,
    rng: &mut Rng,
    with_hctr2: bool,
) -> Result<(), &'static str> {
    for len in 0..=200usize {
        let data = rng.bytes(len);
        if modes::cmac(e, &data) != r.cmac(&data) {
            return Err("CMAC");
        }
        if modes::cbcmac(e, &data) != {
            let mut padded = data.clone();
            padded.resize(len.div_ceil(16) * 16, 0);
            r.cbcmac(&[0; 16], &padded)
        } {
            return Err("CBC-MAC (padded)");
        }
        if len < 16 {
            continue;
        }
        let iv = a16(&rng.bytes(16));
        // CS3 from the definition: CBC over the zero-padded data, then
        // swap the last two blocks and drop the padding.
        let mut want = data.clone();
        let full = len.div_ceil(16) * 16;
        want.resize(full, 0);
        r.cbc_enc(&iv, &mut want);
        if len > 16 {
            let (a, b) = want.split_at_mut(full - 16);
            let a = &mut a[full - 32..];
            a.swap_with_slice(b);
        }
        want.truncate(len);
        let mut got = data.clone();
        modes::cts_cbc(e, &iv, &mut got, false).map_err(|_| "CTS refused")?;
        if got != want {
            return Err("CTS-CBC (CS3)");
        }
        modes::cts_cbc(e, &iv, &mut got, true).map_err(|_| "CTS refused")?;
        if got != data {
            return Err("CTS-CBC decryption");
        }
        let mut civ = [0u8; 16];
        civ[0] = (rng.below(7) + 1) as u8;
        civ[1..].copy_from_slice(&rng.bytes(15));
        let l = usize::from(civ[0]) + 1;
        civ[16 - l..].fill(0);
        let alen = rng.below(40);
        let aad = rng.bytes(alen);
        let tl = 4 + 2 * rng.below(7);
        let mut body = data.clone();
        let t = modes::ccm_seal(e, &civ, &aad, &mut body, tl).map_err(|_| "CCM refused")?;
        if modes::ccm_open(e, &civ, &aad, &mut body, &t[..tl]) != Ok(true) || body != data {
            return Err("CCM round trip");
        }
        if with_hctr2 {
            let tw: [u8; 32] = rng.bytes(32).try_into().map_err(|_| "tweak")?;
            let mut d = data.clone();
            modes::hctr2(e, &tw, &mut d, false).map_err(|_| "HCTR2 refused")?;
            modes::hctr2(e, &tw, &mut d, true).map_err(|_| "HCTR2 refused")?;
            if d != data {
                return Err("HCTR2 round trip");
            }
        }
    }
    Ok(())
}

fn arm64_aes_ce_modes_many_lengths() -> TestResult {
    if !cpu::has(cpu::AES) {
        return TestResult::Skip("no FEAT_AES");
    }
    let mut rng = Rng(0x1e57_0002);
    for klen in [16, 24, 32] {
        let key = rng.bytes(klen);
        let (Some(c), Some(r)) = (AesCe::new(&key, true), RefAes::new(&key)) else {
            return TestResult::Fail("key setup");
        };
        if let Err(what) = check_mode_lengths(&c, &r, &mut rng, cpu::has(cpu::PMULL)) {
            return TestResult::Fail(what);
        }
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("crypto/arm64", arm64_aes_ce_modes_many_lengths);

// ── SHA ────────────────────────────────────────────────────────────

fn arm64_sha_ce_match_portable() -> TestResult {
    let mut rng = Rng(0x5a40_0001);
    let mut ran = false;
    for nblocks in [1usize, 2, 3, 7, 16] {
        if cpu::has(cpu::SHA256) {
            ran = true;
            let data = rng.bytes(64 * nblocks);
            let mut a: [u32; 8] = core::array::from_fn(|_| rng.next() as u32);
            let mut b = a;
            super::sha_ce::sha256_blocks(&mut a, &data);
            for blk in data.chunks_exact(64) {
                crate::sha256::Sha256::compress_portable(&mut b, &a64(blk));
            }
            if a != b {
                return TestResult::Fail("SHA-256 CE differs from portable");
            }
        }
        if cpu::has(cpu::SHA512) {
            ran = true;
            let data = rng.bytes(128 * nblocks);
            let mut a: [u64; 8] = core::array::from_fn(|_| rng.next());
            let mut b = a;
            super::sha_ce::sha512_blocks(&mut a, &data);
            for blk in data.chunks_exact(128) {
                let mut x = [0u8; 128];
                x.copy_from_slice(blk);
                crate::sha512::Sha512::compress_block(&mut b, &x);
            }
            if a != b {
                return TestResult::Fail("SHA-512 CE differs from portable");
            }
        }
        if cpu::has(cpu::SHA1) {
            ran = true;
            // SHA-1 of the data through the CE compression vs the
            // portable `pbkdf2_sha1::sha1`.
            let msg = rng.bytes(64 * nblocks - 9 - (nblocks % 3));
            let mut padded = msg.clone();
            padded.push(0x80);
            while padded.len() % 64 != 56 {
                padded.push(0);
            }
            padded.extend_from_slice(&((msg.len() as u64) * 8).to_be_bytes());
            let mut st = [
                0x6745_2301u32,
                0xefcd_ab89,
                0x98ba_dcfe,
                0x1032_5476,
                0xc3d2_e1f0,
            ];
            super::sha_ce::sha1_blocks(&mut st, &padded);
            let mut out = [0u8; 20];
            for (o, w) in out.chunks_exact_mut(4).zip(st) {
                o.copy_from_slice(&w.to_be_bytes());
            }
            if out != crate::pbkdf2_sha1::sha1(&msg) {
                return TestResult::Fail("SHA-1 CE differs from portable");
            }
        }
    }
    if ran {
        TestResult::Pass
    } else {
        TestResult::Skip("no FEAT_SHA1/SHA256/SHA512")
    }
}
narf_kernel_test::kernel_test_in!("crypto/arm64", arm64_sha_ce_match_portable);

/// The SHA-2 code for cores without the extensions (it needs only NEON
/// or nothing, so it runs on every core): against the portable
/// compression from random states, and the FIPS 180-4 examples ("abc"
/// and the two-block messages) as whole digests.
fn arm64_sha2_arm64_match_portable() -> TestResult {
    use super::sha2_arm64::{sha256_blocks_neon, sha256_blocks_scalar, sha512_blocks_scalar};
    let mut rng = Rng(0x5a40_0002);
    for nblocks in [0usize, 1, 2, 3, 7, 16] {
        let data = rng.bytes(64 * nblocks);
        let a: [u32; 8] = core::array::from_fn(|_| rng.next() as u32);
        let mut want = a;
        for blk in data.chunks_exact(64) {
            crate::sha256::Sha256::compress_portable(&mut want, &a64(blk));
        }
        let (mut n, mut s) = (a, a);
        sha256_blocks_neon(&mut n, &data);
        sha256_blocks_scalar(&mut s, &data);
        if n != want {
            return TestResult::Fail("SHA-256 (NEON schedule) differs from portable");
        }
        if s != want {
            return TestResult::Fail("SHA-256 (scalar) differs from portable");
        }

        let data = rng.bytes(128 * nblocks);
        let mut a: [u64; 8] = core::array::from_fn(|_| rng.next());
        let mut want = a;
        for blk in data.chunks_exact(128) {
            let mut x = [0u8; 128];
            x.copy_from_slice(blk);
            crate::sha512::Sha512::compress_block(&mut want, &x);
        }
        sha512_blocks_scalar(&mut a, &data);
        if a != want {
            return TestResult::Fail("SHA-512 (scalar) differs from portable");
        }
    }
    // FIPS 180-4 examples (NIST CSRC "Examples with Intermediate
    // Values"): SHA-256 and SHA-512 of "abc" and of the 448-bit and
    // 896-bit two-block messages.
    let pad = |msg: &[u8], block: usize, len_bytes: usize| {
        let mut p = msg.to_vec();
        p.push(0x80);
        while p.len() % block != block - len_bytes {
            p.push(0);
        }
        let bits = (msg.len() as u128) * 8;
        p.extend_from_slice(&bits.to_be_bytes()[16 - len_bytes..]);
        p
    };
    const IV256: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    const IV512: [u64; 8] = [
        0x6a09_e667_f3bc_c908,
        0xbb67_ae85_84ca_a73b,
        0x3c6e_f372_fe94_f82b,
        0xa54f_f53a_5f1d_36f1,
        0x510e_527f_ade6_82d1,
        0x9b05_688c_2b3e_6c1f,
        0x1f83_d9ab_fb41_bd6b,
        0x5be0_cd19_137e_2179,
    ];
    for (msg, d256) in [
        (
            &b"abc"[..],
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            &b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"[..],
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
    ] {
        let p = pad(msg, 64, 8);
        for f in [sha256_blocks_neon, sha256_blocks_scalar] {
            let mut s = IV256;
            f(&mut s, &p);
            let out: Vec<u8> = s.iter().flat_map(|w| w.to_be_bytes()).collect();
            if out != unhex(d256) {
                return TestResult::Fail("SHA-256 (no extensions) differs from FIPS 180-4");
            }
        }
    }
    for (msg, d512) in [
        (
            &b"abc"[..],
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        ),
        (
            &b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno\
               ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"[..],
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018\
             501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
        ),
    ] {
        let p = pad(msg, 128, 16);
        let mut s = IV512;
        sha512_blocks_scalar(&mut s, &p);
        let out: Vec<u8> = s.iter().flat_map(|w| w.to_be_bytes()).collect();
        if out != unhex(d512) {
            return TestResult::Fail("SHA-512 (scalar) differs from FIPS 180-4");
        }
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("crypto/arm64", arm64_sha2_arm64_match_portable);

fn a64(b: &[u8]) -> [u8; 64] {
    let mut o = [0u8; 64];
    o.copy_from_slice(b);
    o
}

fn arm64_keccak_ce_matches_portable() -> TestResult {
    if !cpu::has(cpu::SHA3) {
        return TestResult::Skip("no FEAT_SHA3");
    }
    let mut rng = Rng(0x3ecc_a001);
    for _ in 0..16 {
        let mut a: [u64; 25] = core::array::from_fn(|_| rng.next());
        let mut b = a;
        crate::sha3::keccak_f1600_portable(&mut a);
        super::sha_ce::keccak_f1600_ce(&mut b);
        if a != b {
            return TestResult::Fail("Keccak-f[1600] CE differs from portable");
        }
    }
    let mut z = [0u64; 25];
    super::sha_ce::keccak_f1600_ce(&mut z);
    // FIPS 202 KeccakF-1600 of the zero state, lane 0.
    if z[0] != 0xf125_8f79_40e1_dde7 {
        return TestResult::Fail("Keccak-f[1600] CE zero-state answer");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("crypto/arm64", arm64_keccak_ce_matches_portable);

// ── Register-lookup NEON AES ───────────────────────────────────────

/// The NEON cipher (it needs no CPU feature beyond NEON, so it runs on
/// every core): FIPS 197 Appendix C, every mode loop against the
/// portable cipher, the modes over many lengths, the mode known
/// answers, XTS and GCM.
fn arm64_aes_neon_matches_reference() -> TestResult {
    use super::aes_neon::AesNeon;
    let pt = unhex("00112233445566778899aabbccddeeff");
    let key = unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    for (klen, ct) in [
        (16, "69c4e0d86a7b0430d8cdb78070b4c55a"),
        (24, "dda97ca4864cdfe06eaf70a0ec0d7191"),
        (32, "8ea2b7ca516745bfeafc49904b496089"),
    ] {
        let Some(c) = AesNeon::new(&key[..klen]) else {
            return TestResult::Fail("AesNeon::new refused a valid key");
        };
        let mut b = a16(&pt);
        c.encrypt_block(&mut b);
        if b[..] != unhex(ct)[..] {
            return TestResult::Fail("AES NEON encryption differs from FIPS 197");
        }
        c.decrypt_blocks(&mut b);
        if b[..] != pt[..] {
            return TestResult::Fail("AES NEON decryption differs from FIPS 197");
        }
    }
    if AesNeon::new(&key[..20]).is_some() {
        return TestResult::Fail("AesNeon::new took a 20-byte key");
    }
    let mut rng = Rng(0xae5e_0001);
    for klen in [16, 24, 32] {
        let key = rng.bytes(klen);
        let (Some(c), Some(r)) = (AesNeon::new(&key), RefAes::new(&key)) else {
            return TestResult::Fail("key setup");
        };
        if let Err(what) = check_engine(&c, &r, &mut rng, usize::MAX) {
            return TestResult::Fail(what);
        }
        if let Err(what) = check_mode_lengths(&c, &r, &mut rng, cpu::has(cpu::PMULL)) {
            return TestResult::Fail(what);
        }
    }
    for klen in [32, 64] {
        let key = rng.bytes(klen);
        let h = klen / 2;
        let (Some(k1), Some(k2)) = (AesNeon::new(&key[..h]), AesNeon::new(&key[h..])) else {
            return TestResult::Fail("key setup");
        };
        if let Err(what) = check_xts(&k1, &k1, &k2, &key, &mut rng) {
            return TestResult::Fail(what);
        }
    }
    if let Err(what) = check_mode_kats(&|k, _| AesNeon::new(k), cpu::has(cpu::PMULL)) {
        return TestResult::Fail(what);
    }
    for klen in [16, 32] {
        let key = rng.bytes(klen);
        let Some(c) = AesNeon::new(&key) else {
            return TestResult::Fail("key setup");
        };
        if let Err(what) = check_gcm(&modes::Gcm::new(c), &key, &mut rng) {
            return TestResult::Fail(what);
        }
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("crypto/arm64", arm64_aes_neon_matches_reference);

/// The library's serial AES paths (CMAC, CCM, Adiantum's single block)
/// with the Crypto Extensions hidden take the NEON cipher and agree with
/// the same calls on the portable code.
fn arm64_aes_neon_library_fallbacks() -> TestResult {
    const NO_CE: u32 = cpu::AES | cpu::PMULL;
    let mut rng = Rng(0xae5e_0002);
    for &len in LENS {
        let data = rng.bytes(len);
        let k16: [u8; 16] = core::array::from_fn(|_| rng.next() as u8);
        let k32: [u8; 32] = core::array::from_fn(|_| rng.next() as u8);
        let n13: [u8; 13] = core::array::from_fn(|_| rng.next() as u8);
        let aad = rng.bytes(len % 29);
        let blk0 = a16(&rng.bytes(16));
        let run = |mask: u32| {
            cpu::with_masked(mask, || {
                let mut out: Vec<Vec<u8>> = Vec::new();
                let (s1, s2) = crate::cmac_aes128::derive_subkeys(&k16);
                out.push(
                    crate::cmac_aes128::cmac_aes128_with_subkeys(&k16, &s1, &s2, &data).to_vec(),
                );
                let mut d = data.clone();
                if let Ok(tag) = crate::aes_ccm::seal(&k16, &n13, &aad, &mut d) {
                    let mut o = d.clone();
                    let ok =
                        crate::aes_ccm::open(&k16, &n13, &aad, &mut o, &tag).is_ok() && o == data;
                    d.extend_from_slice(&tag);
                    d.push(u8::from(ok));
                }
                out.push(d);
                let mut blk = blk0;
                if !super::aes256_block(&k32, &mut blk, true) {
                    crate::adiantum::block_portable(&k32, &mut blk, true);
                }
                out.push(blk.to_vec());
                let mut blk = blk0;
                if !super::aes256_block(&k32, &mut blk, false) {
                    crate::adiantum::block_portable(&k32, &mut blk, false);
                }
                out.push(blk.to_vec());
                (super::Engine::serial(&k16).is_some(), out)
            })
        };
        let (took_neon, neon) = run(NO_CE);
        let (took_none, portable) = run(u32::MAX);
        if !took_neon || took_none {
            return TestResult::Fail("Engine::serial did not follow the mask");
        }
        if neon != portable {
            return TestResult::Fail("a NEON AES library path differs from portable");
        }
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("crypto/arm64", arm64_aes_neon_library_fallbacks);

// ── Bit-sliced AES ─────────────────────────────────────────────────

fn arm64_neonbs_matches_reference() -> TestResult {
    let mut rng = Rng(0xb5b5_0001);
    for klen in [16, 24, 32] {
        let key = rng.bytes(klen);
        let (Some(bs), Some(r)) = (super::neonbs::Bs::new(&key), RefAes::new(&key)) else {
            return TestResult::Fail("key setup");
        };
        if let Err(what) = check_engine(&bs, &r, &mut rng, 1000) {
            return TestResult::Fail(what);
        }
        if let Err(what) = check_mode_lengths(&bs, &r, &mut rng, false) {
            return TestResult::Fail(what);
        }
    }
    for klen in [32, 64] {
        let key = rng.bytes(klen);
        let h = klen / 2;
        let (Some(k1), Some(k2)) = (
            super::neonbs::Bs::new(&key[..h]),
            super::neonbs::Bs::new(&key[h..]),
        ) else {
            return TestResult::Fail("key setup");
        };
        if let Err(what) = check_xts(&k1, &k1, &k2, &key, &mut rng) {
            return TestResult::Fail(what);
        }
    }
    if let Err(what) = check_mode_kats(&|k, _| super::neonbs::Bs::new(k), cpu::has(cpu::PMULL)) {
        return TestResult::Fail(what);
    }
    for klen in [16, 32] {
        let key = rng.bytes(klen);
        let Some(bs) = super::neonbs::Bs::new(&key) else {
            return TestResult::Fail("key setup");
        };
        if let Err(what) = check_gcm(&modes::Gcm::new(bs), &key, &mut rng) {
            return TestResult::Fail(what);
        }
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("crypto/arm64", arm64_neonbs_matches_reference);

// ── ChaCha, Poly1305 ───────────────────────────────────────────────

/// RFC 8439 keystream from the portable block function.
fn chacha_ref(key: &[u8; 32], nonce: &[u8; 12], ctr: u32, data: &mut [u8]) {
    let mut st = crate::chacha20::chacha20_init(key, nonce, ctr);
    let mut ks = [0u8; 64];
    for chunk in data.chunks_mut(64) {
        crate::chacha20::chacha20_block(&st, &mut ks);
        for (x, k) in chunk.iter_mut().zip(ks.iter()) {
            *x ^= k;
        }
        st[12] = st[12].wrapping_add(1);
    }
}

fn arm64_chacha_neon_matches_portable() -> TestResult {
    let mut rng = Rng(0xc4ac_0001);
    for (i, &len) in LENS.iter().enumerate() {
        let key: [u8; 32] = core::array::from_fn(|_| rng.next() as u8);
        let nonce: [u8; 12] = core::array::from_fn(|_| rng.next() as u8);
        let ctr = if i % 3 == 0 {
            u32::MAX - 2
        } else {
            rng.next() as u32
        };
        let data = rng.bytes(len);
        let mut want = data.clone();
        chacha_ref(&key, &nonce, ctr, &mut want);
        let mut got = data.clone();
        let mut st = super::chacha_neon::ietf_state(&key, &nonce, ctr);
        super::chacha_neon::xor_stream(&mut st, 20, &mut got);
        if got != want {
            return TestResult::Fail("ChaCha20 NEON differs from the RFC 8439 block function");
        }
        if st[12] != ctr.wrapping_add(len.div_ceil(64) as u32) {
            return TestResult::Fail("ChaCha20 NEON counter advance");
        }
        let mut lib = data.clone();
        crate::chacha20::chacha20_xor(&key, &nonce, ctr, &mut lib);
        if lib != want {
            return TestResult::Fail("chacha20_xor (dispatched) differs");
        }
    }
    // RFC 8439 §2.4.2.
    let key: [u8; 32] = core::array::from_fn(|i| i as u8);
    let nonce = [0, 0, 0, 0, 0, 0, 0, 0x4a, 0, 0, 0, 0];
    let mut msg = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".to_vec();
    let mut st = super::chacha_neon::ietf_state(&key, &nonce, 1);
    super::chacha_neon::xor_stream(&mut st, 20, &mut msg);
    if msg[..16] != unhex("6e2e359a2568f98041ba0728dd0d6981")[..]
        || msg[msg.len() - 2..] != unhex("874d")[..]
    {
        return TestResult::Fail("ChaCha20 NEON differs from RFC 8439 §2.4.2");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("crypto/arm64", arm64_chacha_neon_matches_portable);

fn arm64_poly1305_neon_matches_portable() -> TestResult {
    let mut rng = Rng(0x9017_0001);
    for round in 0..60 {
        let key: [u8; 32] = core::array::from_fn(|_| rng.next() as u8);
        let len = LENS.get(round).copied().unwrap_or_else(|| rng.below(3000));
        let data = rng.bytes(len);
        let split = rng.below(len + 1);
        let fast = {
            let mut p = crate::poly1305::Poly1305::new(&key);
            p.update(&data[..split]);
            p.update(&data[split..]);
            p.finalize()
        };
        let slow = cpu::with_masked(cpu::NEON, || {
            let mut p = crate::poly1305::Poly1305::new(&key);
            p.update(&data);
            p.finalize()
        });
        if fast != slow {
            return TestResult::Fail("Poly1305 NEON differs from portable");
        }
    }
    // An all-ones key and message (limbs at their bounds).
    let key = [0xffu8; 32];
    let data = [0xffu8; 1024];
    let fast = {
        let mut p = crate::poly1305::Poly1305::new(&key);
        p.update(&data);
        p.finalize()
    };
    let slow = cpu::with_masked(cpu::NEON, || {
        let mut p = crate::poly1305::Poly1305::new(&key);
        p.update(&data);
        p.finalize()
    });
    if fast != slow {
        return TestResult::Fail("Poly1305 NEON differs at the limb bounds");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("crypto/arm64", arm64_poly1305_neon_matches_portable);

// ── Library dispatch ───────────────────────────────────────────────

/// Every library fast path against the same call with the aarch64
/// paths hidden (portable), and with only the Crypto Extensions hidden
/// (NEON fallbacks where there are any).
fn arm64_library_paths_match_portable() -> TestResult {
    const ALL: u32 = u32::MAX;
    const CE: u32 = cpu::AES | cpu::PMULL | cpu::SHA1 | cpu::SHA256 | cpu::SHA512 | cpu::SHA3;
    let mut rng = Rng(0x11b5_0001);
    for &len in LENS {
        let data = rng.bytes(len);
        let k16: [u8; 16] = core::array::from_fn(|_| rng.next() as u8);
        let k32: [u8; 32] = core::array::from_fn(|_| rng.next() as u8);
        let n12: [u8; 12] = core::array::from_fn(|_| rng.next() as u8);
        let n13: [u8; 13] = core::array::from_fn(|_| rng.next() as u8);
        let aad = rng.bytes(len % 37);

        let run = |mask: u32| {
            cpu::with_masked(mask, || {
                let mut out: Vec<Vec<u8>> = Vec::new();
                let mut ctr = crate::aes_ctr::Counter::new([0xff; 16]);
                let mut d = data.clone();
                crate::aes_ctr::apply_keystream(&k16, &mut ctr, &mut d);
                out.push(d);
                out.push(ctr.0.to_vec());
                let (s1, s2) = crate::cmac_aes128::derive_subkeys(&k16);
                out.push(
                    crate::cmac_aes128::cmac_aes128_with_subkeys(&k16, &s1, &s2, &data).to_vec(),
                );
                let (t1, t2) = crate::cmac_aes256::derive_subkeys(&k32);
                out.push(
                    crate::cmac_aes256::cmac_aes256_with_subkeys(&k32, &t1, &t2, &data).to_vec(),
                );
                let mut d = data.clone();
                if let Ok(tag) = crate::aes_ccm::seal(&k16, &n13, &aad, &mut d) {
                    let mut o = d.clone();
                    let ok =
                        crate::aes_ccm::open(&k16, &n13, &aad, &mut o, &tag).is_ok() && o == data;
                    d.extend_from_slice(&tag);
                    d.push(u8::from(ok));
                }
                out.push(d);
                for key in [&k16[..], &k32[..]] {
                    let mut d = data.clone();
                    if let Ok(tag) = crate::gcm::seal(key, &n12, &aad, &mut d) {
                        d.extend_from_slice(&tag);
                    }
                    out.push(d);
                    if let Ok(k) = crate::gcm::Key::new(key, 12) {
                        let mut d = data.clone();
                        let mut tag = [0u8; 12];
                        if k.seal(&n12, &aad, &mut d, &mut tag).is_ok() {
                            let mut o = d.clone();
                            let ok = k.open(&n12, &aad, &mut o, &tag).is_ok() && o == data;
                            d.extend_from_slice(&tag);
                            d.push(u8::from(ok));
                        }
                        out.push(d);
                    }
                }
                let mut h = crate::sha256::Sha256::new();
                h.update(&data[..len / 3]);
                h.update(&data[len / 3..]);
                out.push(h.finalize().to_vec());
                let mut h = crate::sha512::Sha512::new();
                h.update(&data[..len / 3]);
                h.update(&data[len / 3..]);
                out.push(h.finalize().to_vec());
                out.push(crate::pbkdf2_sha1::sha1(&data).to_vec());
                let mut d = data.clone();
                crate::chacha20::chacha20_xor(&k32, &n12, 7, &mut d);
                out.push(d);
                let mut p = crate::poly1305::Poly1305::new(&k32);
                p.update(&data);
                out.push(p.finalize().to_vec());
                out
            })
        };
        let fast = run(0);
        if fast != run(ALL) {
            return TestResult::Fail("a library fast path differs from portable");
        }
        if fast != run(CE) {
            return TestResult::Fail("a library NEON fallback differs from portable");
        }
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("crypto/arm64", arm64_library_paths_match_portable);

// ── NH, XChaCha, Adiantum ──────────────────────────────────────────

fn arm64_nh_neon_matches_portable() -> TestResult {
    let mut rng = Rng(0x4e48_0001);
    let key: Vec<u32> = (0..crate::adiantum::NH_KEY_WORDS)
        .map(|_| rng.next() as u32)
        .collect();
    for units in 0..=64usize {
        let msg = rng.bytes(16 * units);
        let Some(got) = super::nh_neon::nh(&key, &msg) else {
            return TestResult::Fail("NH NEON refused a valid input");
        };
        if got != crate::adiantum::nh_portable(&key, &msg) {
            return TestResult::Fail("NH NEON differs from portable");
        }
    }
    // Lanes at their bounds: every sum wraps.
    let ones = [u32::MAX; crate::adiantum::NH_KEY_WORDS];
    let msg = [0xffu8; crate::adiantum::NH_CHUNK];
    if super::nh_neon::nh(&ones, &msg) != Some(crate::adiantum::nh_portable(&ones, &msg)) {
        return TestResult::Fail("NH NEON differs at the lane bounds");
    }
    if super::nh_neon::nh(&key[..12], &[0u8; 16]).is_some() {
        return TestResult::Fail("NH NEON accepted a short key");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("crypto/arm64", arm64_nh_neon_matches_portable);

fn arm64_xchacha_adiantum_neon_match_portable() -> TestResult {
    use crate::adiantum::{crypt_with, Ops, PORTABLE};
    let neon = Ops {
        stream: super::chacha_neon::xor_stream,
        nh: |k, m| super::nh_neon::nh(k, m).unwrap_or([0; 4]),
        block: |k, b, e| {
            if !super::aes256_block(k, b, e) {
                crate::adiantum::block_portable(k, b, e);
            }
        },
        poly: crate::poly1305::Poly1305::new,
    };
    let mut rng = Rng(0xad1a_0001);
    for (i, &len) in LENS.iter().enumerate() {
        let key: [u8; 32] = core::array::from_fn(|_| rng.next() as u8);
        let mut iv: [u8; 32] = core::array::from_fn(|_| rng.next() as u8);
        if i % 4 == 0 {
            // Stream position near the 32-bit counter wrap.
            iv[24..28].copy_from_slice(&(u32::MAX - 1).to_le_bytes());
        }
        let data = rng.bytes(len);
        for rounds in [12, 20] {
            let mut a = data.clone();
            let mut b = data.clone();
            crate::xchacha::xchacha_with(&key, &iv, rounds, &mut a, super::chacha_neon::xor_stream);
            crate::xchacha::xchacha_with(
                &key,
                &iv,
                rounds,
                &mut b,
                crate::xchacha::stream_xor_portable,
            );
            if a != b {
                return TestResult::Fail("XChaCha NEON differs from portable");
            }
            let mut c = data.clone();
            crate::xchacha::xchacha_xor(&key, &iv, rounds, &mut c);
            if c != b {
                return TestResult::Fail("xchacha_xor (dispatched) differs");
            }
            if len < 16 {
                continue;
            }
            for encrypt in [true, false] {
                let mut a = data.clone();
                let mut b = data.clone();
                let ra = crypt_with(&key, &iv, &mut a, rounds, encrypt, &neon);
                let rb = crypt_with(&key, &iv, &mut b, rounds, encrypt, &PORTABLE);
                if ra != rb || a != b {
                    return TestResult::Fail("Adiantum NEON differs from portable");
                }
            }
            let mut d = data.clone();
            if crate::adiantum::encrypt(&key, &iv, rounds, &mut d).is_err()
                || crate::adiantum::decrypt(&key, &iv, rounds, &mut d).is_err()
                || d != data
            {
                return TestResult::Fail("Adiantum (dispatched) does not round-trip");
            }
        }
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("crypto/arm64", arm64_xchacha_adiantum_neon_match_portable);
