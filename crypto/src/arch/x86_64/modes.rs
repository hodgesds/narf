// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): arch/x86/crypto/aesni-intel_glue.c,
// crypto/cts.c, crypto/xts.c, crypto/gcm.c, crypto/ccm.c, crypto/hctr2.c,
// crypto/essiv.c, lib/crypto/aescfb.c (request shapes and the stealing,
// counter and MAC conventions; the code is written from the standards).
// Linux kernel credits: see LICENSES.md.

//! The modes over the AES-NI, VAES and carry-less-multiply kernels:
//! sections, chunking, counters, partial blocks and ciphertext stealing.
//!
//! Sources: SP 800-38A (ECB, CBC, CTR) and its Addendum (CBC-CS3);
//! IEEE 1619-2018 §5.3 (XTS with stealing); SP 800-38D (GCM); SP
//! 800-38C (CCM); SP 800-38B (CMAC); RFC 3566 (XCBC); RFC 8452 §3
//! (POLYVAL); Crowley, Huckleberry, Biggers, "Length-preserving
//! encryption with HCTR2" (2021) §3; Fruhwirth, "New methods in hard
//! disk encryption" (2005) for ESSIV.
//!
//! Every entry takes an [`Isa`], which proves the CPU runs the kernels
//! of its level, so these functions are safe. Bulk work runs in pieces
//! of [`CHUNK`] bytes, one section each; schedules and hash-key powers
//! are zeroed on drop, and so is every stack block that held key
//! stream, a subkey or a hash state.

use alloc::boxed::Box;
use alloc::vec::Vec;

use zeroize::Zeroizing;

use super::aesni::{self, AesKey, CtrKind, BSWAP};
use super::clmul::{self, Hash, Powers};
use super::vaes::{self, Lanes};
use super::{enter, Isa, Level};
use crate::simd::section;

/// Bytes per section: a multiple of every kernel's group (16 blocks).
/// At one to two cycles per byte this keeps a section to a few
/// microseconds.
pub(crate) const CHUNK: usize = 8 * 1024;

/// Blocks per wide-kernel group at `level` (0: no wide kernel).
fn group(level: Level) -> usize {
    match level {
        Level::Ni => 0,
        Level::Avx2 => 8,
        Level::Avx512 => 16,
    }
}

/// Expand `key` into `k`. False for a length other than 16, 24 or 32.
pub(crate) fn schedule(_isa: Isa, k: &mut AesKey, key: &[u8]) -> bool {
    section(|| {
        // SAFETY: inside a section; `_isa` proves AES-NI.
        unsafe { k.expand(key) }
    })
}

/// A fresh boxed schedule for `key`, or `None` for a bad length.
pub(crate) fn new_key(isa: Isa, key: &[u8]) -> Option<Box<AesKey>> {
    let mut k = Box::new(AesKey::empty());
    schedule(isa, &mut k, key).then_some(k)
}

/// Encrypt one block in place.
pub(crate) fn enc1(_isa: Isa, k: &AesKey, b: &mut [u8; 16]) {
    section(|| {
        // SAFETY: inside a section; `_isa` proves AES-NI.
        unsafe { aesni::enc_block(k, b) }
    })
}

/// Decrypt one block in place.
pub(crate) fn dec1(_isa: Isa, k: &AesKey, b: &mut [u8; 16]) {
    section(|| {
        // SAFETY: inside a section; `_isa` proves AES-NI.
        unsafe { aesni::dec_block(k, b) }
    })
}

// ── ECB, CBC, CBC-CS3, ESSIV ───────────────────────────────────────

/// ECB over whole blocks (the caller checked `data.len() % 16 == 0`).
pub(crate) fn ecb(_isa: Isa, k: &AesKey, data: &mut [u8], enc: bool) {
    for piece in data.chunks_mut(CHUNK) {
        let (p, n) = (piece.as_mut_ptr(), piece.len() / 16);
        section(|| {
            // SAFETY: inside a section; `_isa` proves AES-NI; `p` is `n`
            // whole writable blocks.
            unsafe {
                if enc {
                    aesni::ecb_enc(k, p, n)
                } else {
                    aesni::ecb_dec(k, p, n)
                }
            }
        });
    }
}

/// CBC over whole blocks; `iv` is the chaining value in and out.
pub(crate) fn cbc(_isa: Isa, k: &AesKey, iv: &mut [u8; 16], data: &mut [u8], enc: bool) {
    for piece in data.chunks_mut(CHUNK) {
        let (p, n) = (piece.as_mut_ptr(), piece.len() / 16);
        section(|| {
            // SAFETY: inside a section; `_isa` proves AES-NI; `p` is `n`
            // whole writable blocks.
            unsafe {
                if enc {
                    aesni::cbc_enc(k, iv, p, n)
                } else {
                    aesni::cbc_dec(k, iv, p, n)
                }
            }
        });
    }
}

/// CBC with ciphertext stealing, CS3 (Linux `cts`): at least one block;
/// one block is plain CBC; otherwise the last two output blocks are
/// swapped (always, even when aligned) and the final one is truncated
/// to the length of the input's tail.
pub(crate) fn cts_cbc(isa: Isa, k: &AesKey, iv: &[u8; 16], data: &mut [u8], enc: bool) {
    let n = data.len();
    let mut chain = Zeroizing::new(*iv);
    if n == 16 {
        cbc(isa, k, &mut chain, data, enc);
        return;
    }
    let d = match n % 16 {
        0 => 16,
        r => r,
    };
    let head = n - d - 16;
    let (front, back) = data.split_at_mut(head);
    cbc(isa, k, &mut chain, front, enc);
    let (pen, last) = back.split_at_mut(16);
    let mut x = Zeroizing::new([0u8; 16]);
    let mut y = Zeroizing::new([0u8; 16]);
    if enc {
        // E_{n-1} = E(P_{n-1} ^ chain); C = E(pad(P_n) ^ E_{n-1}).
        x.copy_from_slice(pen);
        cbc(isa, k, &mut chain, &mut x[..], true);
        y[..d].copy_from_slice(last);
        y.iter_mut().zip(x.iter()).for_each(|(a, b)| *a ^= b);
        enc1(isa, k, &mut y);
        pen.copy_from_slice(&y[..]);
        last.copy_from_slice(&x[..d]);
    } else {
        // D(C_n) = pad(P_n) ^ E_{n-1}; E_{n-1} = tail ‖ D(C_n)[d..].
        x.copy_from_slice(pen);
        dec1(isa, k, &mut x);
        y[..d].copy_from_slice(last);
        y[d..].copy_from_slice(&x[d..]);
        for i in 0..d {
            last[i] = x[i] ^ y[i];
        }
        // P_{n-1} = D(E_{n-1}) ^ chain.
        dec1(isa, k, &mut y);
        y.iter_mut().zip(chain.iter()).for_each(|(a, b)| *a ^= b);
        pen.copy_from_slice(&y[..]);
    }
}

/// `essiv(cbc(aes),sha256)`: CBC under `key` with the IV
/// `AES-256(SHA-256(key), iv)`.
pub(crate) fn essiv_cbc(isa: Isa, key: &[u8], iv: &[u8; 16], data: &mut [u8], enc: bool) -> bool {
    use sha2::Digest;
    let Some(k) = new_key(isa, key) else {
        return false;
    };
    let mut salt = Zeroizing::new([0u8; 32]);
    salt.copy_from_slice(&sha2::Sha256::digest(key));
    let Some(ks) = new_key(isa, &salt[..]) else {
        return false;
    };
    let mut chain = Zeroizing::new(*iv);
    enc1(isa, &ks, &mut chain);
    cbc(isa, &k, &mut chain, data, enc);
    true
}

// ── Counter modes ─────────────────────────────────────────────────

/// `n` whole blocks of counter-mode keystream: the wide kernel for the
/// largest multiple of its group, AES-NI for the rest. `img` is the
/// counter register image (see [`CtrKind`]), advanced by the kernels.
///
/// # Safety
/// Inside the section [`enter`] opened for `isa`; `data` is `n * 16`
/// writable bytes; for [`CtrKind::Be128`] the low quadword of `img`
/// does not wrap within `n` blocks.
unsafe fn ctr_run(
    isa: Isa,
    kind: CtrKind,
    k: &AesKey,
    img: &mut [u8; 16],
    iv: &[u8; 16],
    data: *mut u8,
    n: usize,
) {
    let g = group(isa.level());
    let wide = if g == 0 { 0 } else { n / g * g };
    if wide > 0 {
        let per = g / 4;
        let mut lanes = Lanes([[0; 16]; 16]);
        let mut inc = Lanes([[0; 16]; 16]);
        let base = u128::from_le_bytes(*img);
        for i in 0..per {
            lanes.0[i] = match kind {
                CtrKind::Inc32 => {
                    let lo = (base as u32).wrapping_add(i as u32);
                    ((base & !0xffff_ffff) | u128::from(lo)).to_le_bytes()
                }
                _ => base.wrapping_add(i as u128).to_le_bytes(),
            };
            inc.0[i][0] = per as u8;
        }
        let aux = if kind == CtrKind::Xctr { iv } else { &BSWAP.0 };
        // SAFETY: the caller's contract; `wide` is a multiple of the
        // group and at most `n`.
        unsafe {
            match (isa.level(), kind) {
                (Level::Avx2, CtrKind::Be128) => {
                    vaes::ctr_be_avx2(k, &lanes, &inc, aux, img, data, wide)
                }
                (Level::Avx2, CtrKind::Inc32) => {
                    vaes::ctr_inc32_avx2(k, &lanes, &inc, aux, img, data, wide)
                }
                (Level::Avx2, CtrKind::Xctr) => {
                    vaes::ctr_xctr_avx2(k, &lanes, &inc, aux, img, data, wide)
                }
                (_, CtrKind::Be128) => vaes::ctr_be_avx512(k, &lanes, &inc, aux, img, data, wide),
                (_, CtrKind::Inc32) => {
                    vaes::ctr_inc32_avx512(k, &lanes, &inc, aux, img, data, wide)
                }
                (_, CtrKind::Xctr) => vaes::ctr_xctr_avx512(k, &lanes, &inc, aux, img, data, wide),
            }
        }
    }
    if n > wide {
        // SAFETY: the caller's contract; the rest of the buffer.
        unsafe { aesni::ctr(kind, k, img, iv, data.add(wide * 16), n - wide) }
    }
}

/// Counter mode over `piece` (any length; only the last piece of a
/// request may end in a partial block), splitting a 128-bit counter
/// where its low quadword wraps.
///
/// # Safety
/// Inside the section [`enter`] opened for `isa`.
unsafe fn ctr_piece(
    isa: Isa,
    kind: CtrKind,
    k: &AesKey,
    img: &mut [u8; 16],
    iv: &[u8; 16],
    piece: &mut [u8],
) {
    let full = piece.len() / 16;
    let mut done = 0;
    while done < full {
        let mut m = full - done;
        let before = u128::from_le_bytes(*img);
        if kind == CtrKind::Be128 && before as u64 != 0 {
            m = m.min((before as u64).wrapping_neg() as usize);
        }
        // SAFETY: the caller's section; `m` whole blocks inside `piece`;
        // the low quadword does not wrap within them.
        unsafe { ctr_run(isa, kind, k, img, iv, piece.as_mut_ptr().add(done * 16), m) };
        if kind == CtrKind::Be128 {
            *img = before.wrapping_add(m as u128).to_le_bytes();
        }
        done += m;
    }
    let tail = &mut piece[full * 16..];
    if !tail.is_empty() {
        let mut b = Zeroizing::new([0u8; 16]);
        b[..tail.len()].copy_from_slice(tail);
        let before = u128::from_le_bytes(*img);
        // SAFETY: the caller's section; one writable block.
        unsafe { aesni::ctr(kind, k, img, iv, b.as_mut_ptr(), 1) };
        if kind == CtrKind::Be128 {
            *img = before.wrapping_add(1).to_le_bytes();
        }
        let len = tail.len();
        tail.copy_from_slice(&b[..len]);
    }
}

/// Counter-mode keystream XORed into `data` from the counter image
/// `img`, which ends advanced by one per block used (a partial last
/// block counts).
pub(crate) fn ctr(
    isa: Isa,
    kind: CtrKind,
    k: &AesKey,
    img: &mut [u8; 16],
    iv: &[u8; 16],
    data: &mut [u8],
) {
    for piece in data.chunks_mut(CHUNK) {
        enter(isa, |isa| {
            // SAFETY: inside the section `enter` opened for `isa`.
            unsafe { ctr_piece(isa, kind, k, img, iv, piece) }
        });
    }
}

/// The counter image of a big-endian counter block.
pub(crate) fn be_img(block: &[u8; 16]) -> [u8; 16] {
    u128::from_be_bytes(*block).to_le_bytes()
}

/// `ctr(aes)`: the 128-bit big-endian counter `iv`, advanced in place.
pub(crate) fn ctr_be(isa: Isa, k: &AesKey, iv: &mut [u8; 16], data: &mut [u8]) {
    let mut img = Zeroizing::new(be_img(iv));
    ctr(isa, CtrKind::Be128, k, &mut img, &[0; 16], data);
    *iv = u128::from_le_bytes(*img).to_be_bytes();
}

/// `xctr(aes)`: keystream block `i` (from 1) is `E(K, IV ^ le128(i))`.
pub(crate) fn xctr(isa: Isa, k: &AesKey, iv: &[u8; 16], data: &mut [u8]) {
    let mut img = 1u128.to_le_bytes();
    ctr(isa, CtrKind::Xctr, k, &mut img, iv, data);
}

// ── XTS ───────────────────────────────────────────────────────────

/// `T·α` (IEEE 1619 §5.2), constant time.
fn xts_double(t: &[u8; 16]) -> [u8; 16] {
    let v = u128::from_le_bytes(*t);
    ((v << 1) ^ (0x87 & 0u128.wrapping_sub(v >> 127))).to_le_bytes()
}

/// `n` whole XTS blocks; `t` is the tweak in and the next one out.
///
/// # Safety
/// Inside the section [`enter`] opened for `isa`; `data` is `n * 16`
/// writable bytes.
unsafe fn xts_run(isa: Isa, enc: bool, k: &AesKey, t: &mut [u8; 16], data: *mut u8, n: usize) {
    let g = group(isa.level());
    let wide = if g == 0 { 0 } else { n / g * g };
    if wide > 0 {
        let mut lanes = Lanes([[0; 16]; 16]);
        let mut cur = Zeroizing::new(*t);
        for lane in lanes.0.iter_mut().take(g) {
            *lane = *cur;
            *cur = xts_double(&cur);
        }
        let (keys, r) = if enc {
            (k.enc_ptr(), k.rounds)
        } else {
            (k.dec_ptr(), k.rounds)
        };
        // SAFETY: the caller's contract; `wide` is a multiple of the
        // group and at most `n`.
        unsafe {
            match (isa.level(), enc) {
                (Level::Avx2, true) => vaes::xts_enc_avx2(keys, r, &lanes, t, data, wide),
                (Level::Avx2, false) => vaes::xts_dec_avx2(keys, r, &lanes, t, data, wide),
                (_, true) => vaes::xts_enc_avx512(keys, r, &lanes, t, data, wide),
                (_, false) => vaes::xts_dec_avx512(keys, r, &lanes, t, data, wide),
            }
        }
    }
    if n > wide {
        // SAFETY: the caller's contract; the rest of the buffer.
        unsafe { aesni::xts(enc, k, t, data.add(wide * 16), n - wide) }
    }
}

/// XTS over whole blocks in pieces.
fn xts_blocks(isa: Isa, enc: bool, k: &AesKey, t: &mut [u8; 16], data: &mut [u8]) {
    for piece in data.chunks_mut(CHUNK) {
        let (p, n) = (piece.as_mut_ptr(), piece.len() / 16);
        enter(isa, |isa| {
            // SAFETY: inside the section `enter` opened for `isa`; `p` is
            // `n` whole writable blocks.
            unsafe { xts_run(isa, enc, k, t, p, n) }
        });
    }
}

/// XTS over `data` (at least one block) with the encrypted tweak `t`;
/// a partial last block is handled by ciphertext stealing (IEEE 1619
/// §5.3.2 / §5.4.2). `k` is the data key.
pub(crate) fn xts(isa: Isa, enc: bool, k: &AesKey, t: &mut [u8; 16], data: &mut [u8]) {
    let rem = data.len() % 16;
    let full = data.len() / 16;
    let main = if rem == 0 { full } else { full - 1 };
    let (body, end) = data.split_at_mut(main * 16);
    xts_blocks(isa, enc, k, t, body);
    if rem == 0 {
        return;
    }
    let (head, tail) = end.split_at_mut(16);
    let mut a = Zeroizing::new([0u8; 16]);
    let mut b = Zeroizing::new([0u8; 16]);
    a.copy_from_slice(head);
    if enc {
        // CC = E_{T_m}(P_m); C_{m+1} = CC[..rem];
        // C_m = E_{T_{m+1}}(P_{m+1} ‖ CC[rem..]).
        xts_blocks(isa, true, k, t, &mut a[..]);
        b[..rem].copy_from_slice(tail);
        b[rem..].copy_from_slice(&a[rem..]);
        tail.copy_from_slice(&a[..rem]);
        xts_blocks(isa, true, k, t, &mut b[..]);
    } else {
        // PP = D_{T_{m+1}}(C_m); P_{m+1} = PP[..rem];
        // P_m = D_{T_m}(C_{m+1} ‖ PP[rem..]).
        let mut t2 = Zeroizing::new(xts_double(t));
        xts_blocks(isa, false, k, &mut t2, &mut a[..]);
        b[..rem].copy_from_slice(tail);
        b[rem..].copy_from_slice(&a[rem..]);
        tail.copy_from_slice(&a[..rem]);
        xts_blocks(isa, false, k, t, &mut b[..]);
    }
    head.copy_from_slice(&b[..]);
}

/// `xts(aes)` on a request: `key` is `K1 ‖ K2`, `iv` the 16-byte tweak.
/// False for a bad key length.
pub(crate) fn xts_request(isa: Isa, key: &[u8], iv: &[u8; 16], data: &mut [u8], enc: bool) -> bool {
    if !matches!(key.len(), 32 | 48 | 64) {
        return false;
    }
    let (k1, k2) = key.split_at(key.len() / 2);
    let (Some(k1), Some(k2)) = (new_key(isa, k1), new_key(isa, k2)) else {
        return false;
    };
    let mut t = Zeroizing::new(*iv);
    enc1(isa, &k2, &mut t);
    xts(isa, enc, &k1, &mut t, data);
    true
}

/// XTS over consecutive data units of `unit` bytes (a power of two of
/// at least one block; the last may be shorter but is whole blocks),
/// unit `i` with the tweak `E(K2, le128(first + i))` (dm-crypt
/// `plain64`). Several units share a section.
pub(crate) fn xts_units(
    isa: Isa,
    enc: bool,
    keys: &[u8],
    first: u64,
    unit: usize,
    data: &mut [u8],
) -> bool {
    if !matches!(keys.len(), 32 | 48 | 64) || unit < 16 || data.len() % 16 != 0 {
        return false;
    }
    let (k1, k2) = keys.split_at(keys.len() / 2);
    let (Some(k1), Some(k2)) = (new_key(isa, k1), new_key(isa, k2)) else {
        return false;
    };
    let mut sector = first;
    for piece in data.chunks_mut(CHUNK.max(unit)) {
        enter(isa, |isa| {
            for u in piece.chunks_mut(unit) {
                let mut t = Zeroizing::new(u128::from(sector).to_le_bytes());
                // SAFETY: inside the section `enter` opened for `isa`
                // (which includes AES-NI); `u` is whole writable blocks.
                unsafe {
                    aesni::enc_block(&k2, &mut t);
                    xts_run(isa, enc, &k1, &mut t, u.as_mut_ptr(), u.len() / 16);
                }
                sector = sector.wrapping_add(1);
            }
        });
    }
    true
}

/// XTS over consecutive data units of `unit` bytes (whole blocks), unit
/// `i` with the tweak `E(K2, ivs[16 i..16 i + 16])`: the explicit-IV form
/// of [`xts_units`], for the crypto API's multi-unit request (dm-crypt
/// with any IV generator). Several units share a section. False for a
/// bad key length, IV array or unit.
pub(crate) fn xts_units_iv(
    isa: Isa,
    enc: bool,
    keys: &[u8],
    ivs: &[u8],
    unit: usize,
    data: &mut [u8],
) -> bool {
    if !matches!(keys.len(), 32 | 48 | 64)
        || unit < 16
        || unit % 16 != 0
        || data.len() % unit != 0
        || ivs.len() != data.len() / unit * 16
    {
        return false;
    }
    let (k1, k2) = keys.split_at(keys.len() / 2);
    let (Some(k1), Some(k2)) = (new_key(isa, k1), new_key(isa, k2)) else {
        return false;
    };
    let mut tweaks = ivs.chunks_exact(16);
    for piece in data.chunks_mut(CHUNK.max(unit)) {
        enter(isa, |isa| {
            for (u, iv) in piece.chunks_mut(unit).zip(tweaks.by_ref()) {
                let mut t = Zeroizing::new([0u8; 16]);
                t.copy_from_slice(iv);
                // SAFETY: inside the section `enter` opened for `isa`
                // (which includes AES-NI); `u` is whole writable blocks.
                unsafe {
                    aesni::enc_block(&k2, &mut t);
                    xts_run(isa, enc, &k1, &mut t, u.as_mut_ptr(), u.len() / 16);
                }
            }
        });
    }
    true
}

// ── GHASH / POLYVAL ───────────────────────────────────────────────

/// Powers of `h` a hash over at most `blocks` blocks per call at
/// `level` reads.
fn powers_needed(level: Level, blocks: usize) -> usize {
    if blocks >= 16 && level == Level::Avx512 {
        16
    } else if blocks >= 8 {
        8
    } else {
        1
    }
}

/// Fill `pw` with the first `count` powers of `h` (POLYVAL form).
fn powers(_isa: Isa, pw: &mut Powers, h: &[u8; 16], count: usize) {
    section(|| {
        // SAFETY: inside a section; `_isa` proves PCLMULQDQ.
        unsafe { pw.compute(h, count) }
    })
}

/// Hash `piece` into `acc`, zero-padding a partial last block.
///
/// # Safety
/// Inside the section [`enter`] opened for `isa`; `pw` holds the powers
/// [`powers_needed`] asks for `piece`.
unsafe fn hash_piece(isa: Isa, hash: Hash, pw: &Powers, acc: &mut [u8; 16], piece: &[u8]) {
    let full = piece.len() / 16;
    // SAFETY: the caller's section; `full` whole readable blocks.
    unsafe { clmul::update(isa.level(), hash, acc, pw, piece.as_ptr(), full) };
    let tail = &piece[full * 16..];
    if !tail.is_empty() {
        let mut b = Zeroizing::new([0u8; 16]);
        b[..tail.len()].copy_from_slice(tail);
        // SAFETY: the caller's section; one readable block.
        unsafe { clmul::update(Level::Ni, hash, acc, pw, b.as_ptr(), 1) };
    }
}

/// Hash `data` zero-padded to whole blocks into `acc`.
fn hash_padded(isa: Isa, hash: Hash, pw: &Powers, acc: &mut [u8; 16], data: &[u8]) {
    for piece in data.chunks(CHUNK) {
        enter(isa, |isa| {
            // SAFETY: inside the section `enter` opened for `isa`.
            unsafe { hash_piece(isa, hash, pw, acc, piece) }
        });
    }
}

/// The `ghash` / `polyval` shash: the 16-byte key `h`, the data
/// zero-padded, no length block. GHASH runs as POLYVAL on byte-reversed
/// blocks under `mulX_POLYVAL(ByteReverse(H))` (RFC 8452 Appendix A).
pub(crate) fn universal_hash(isa: Isa, hash: Hash, h: &[u8; 16], data: &[u8]) -> [u8; 16] {
    let mut pw = Box::new(Powers([[0; 16]; 16]));
    let key = Zeroizing::new(match hash {
        Hash::Polyval => *h,
        Hash::Ghash => clmul::ghash_key(h),
    });
    let blocks = data.len().div_ceil(16).min(CHUNK / 16);
    powers(isa, &mut pw, &key, powers_needed(isa.level(), blocks));
    let mut acc = Zeroizing::new([0u8; 16]);
    hash_padded(isa, hash, &pw, &mut acc, data);
    match hash {
        Hash::Polyval => *acc,
        Hash::Ghash => {
            let mut out = *acc;
            out.reverse();
            out
        }
    }
}

// ── GCM ───────────────────────────────────────────────────────────

/// A GCM key: the AES schedule and the powers of the GHASH subkey.
#[derive(Debug)]
pub(crate) struct GcmKey {
    aes: AesKey,
    pw: Powers,
}

/// SP 800-38D §5.2.1.1 bound on the plaintext (2^39 - 256 bits).
pub(crate) const GCM_MAX_TEXT: u64 = (1 << 36) - 32;

impl GcmKey {
    /// The key for `key` (16, 24 or 32 bytes) and messages of up to
    /// `max_len` bytes per stream (to size the power table).
    pub(crate) fn new(isa: Isa, key: &[u8], max_len: usize) -> Option<Box<Self>> {
        let mut g = Box::new(Self {
            aes: AesKey::empty(),
            pw: Powers([[0; 16]; 16]),
        });
        if !schedule(isa, &mut g.aes, key) {
            return None;
        }
        let mut h = Zeroizing::new([0u8; 16]);
        enc1(isa, &g.aes, &mut h);
        let hp = Zeroizing::new(clmul::ghash_key(&h));
        let blocks = max_len.div_ceil(16).min(CHUNK / 16);
        powers(isa, &mut g.pw, &hp, powers_needed(isa.level(), blocks));
        Some(g)
    }
}

/// The GCM counter image for `IV ‖ be32(n)` (96-bit IVs).
fn gcm_img(iv: &[u8; 12], n: u32) -> [u8; 16] {
    let mut j = [0u8; 16];
    j[..12].copy_from_slice(iv);
    j[12..].copy_from_slice(&n.to_be_bytes());
    be_img(&j)
}

/// The tag from the GHASH state (POLYVAL form) after AAD and text: the
/// length block, then `ByteReverse(acc) ^ E(K, J0)`.
fn gcm_finish(
    _isa: Isa,
    g: &GcmKey,
    iv: &[u8; 12],
    acc: &mut [u8; 16],
    a: usize,
    c: usize,
) -> [u8; 16] {
    let mut lens = [0u8; 16];
    lens[..8].copy_from_slice(&(a as u64 * 8).to_be_bytes());
    lens[8..].copy_from_slice(&(c as u64 * 8).to_be_bytes());
    let mut j0 = Zeroizing::new([0u8; 16]);
    j0[..12].copy_from_slice(iv);
    j0[15] = 1;
    section(|| {
        // SAFETY: inside a section; `_isa` proves AES-NI and PCLMULQDQ;
        // one readable block.
        unsafe {
            clmul::update(Level::Ni, Hash::Ghash, acc, &g.pw, lens.as_ptr(), 1);
            aesni::enc_block(&g.aes, &mut j0);
        }
    });
    let mut tag = [0u8; 16];
    for i in 0..16 {
        tag[i] = acc[15 - i] ^ j0[i];
    }
    tag
}

/// GCM encryption of `data` in place; returns the full tag.
pub(crate) fn gcm_seal(
    isa: Isa,
    g: &GcmKey,
    iv: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
) -> [u8; 16] {
    let mut acc = Zeroizing::new([0u8; 16]);
    hash_padded(isa, Hash::Ghash, &g.pw, &mut acc, aad);
    let mut img = Zeroizing::new(gcm_img(iv, 2));
    for piece in data.chunks_mut(CHUNK) {
        enter(isa, |isa| {
            // SAFETY: inside the section `enter` opened for `isa`.
            unsafe {
                ctr_piece(isa, CtrKind::Inc32, &g.aes, &mut img, &[0; 16], piece);
                hash_piece(isa, Hash::Ghash, &g.pw, &mut acc, piece);
            }
        });
    }
    gcm_finish(isa, g, iv, &mut acc, aad.len(), data.len())
}

/// The full GCM tag over the ciphertext `ct` (nothing decrypted).
pub(crate) fn gcm_tag(isa: Isa, g: &GcmKey, iv: &[u8; 12], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut acc = Zeroizing::new([0u8; 16]);
    hash_padded(isa, Hash::Ghash, &g.pw, &mut acc, aad);
    hash_padded(isa, Hash::Ghash, &g.pw, &mut acc, ct);
    gcm_finish(isa, g, iv, &mut acc, aad.len(), ct.len())
}

/// GCTR from `inc32(J0)` over `data` (decryption after the tag checked).
pub(crate) fn gcm_ctr(isa: Isa, g: &GcmKey, iv: &[u8; 12], data: &mut [u8]) {
    let mut img = Zeroizing::new(gcm_img(iv, 2));
    ctr(isa, CtrKind::Inc32, &g.aes, &mut img, &[0; 16], data);
}

/// GCM decryption: verify the first `tag.len()` bytes of the tag
/// (constant time), then decrypt `data` in place. On a mismatch `data`
/// is untouched and the result is false.
pub(crate) fn gcm_open(
    isa: Isa,
    g: &GcmKey,
    iv: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8],
) -> bool {
    use subtle::ConstantTimeEq;
    let want = Zeroizing::new(gcm_tag(isa, g, iv, aad, data));
    if tag.is_empty() || tag.len() > 16 || !bool::from(want[..tag.len()].ct_eq(tag)) {
        return false;
    }
    gcm_ctr(isa, g, iv, data);
    true
}

// ── CBC-MAC family and CCM ─────────────────────────────────────────

/// A streaming CBC-MAC (`x = E(x ^ block)`), buffering a partial block.
pub(crate) struct CbcMac<'a> {
    isa: Isa,
    k: &'a AesKey,
    /// The chaining state.
    pub(crate) x: Zeroizing<[u8; 16]>,
    buf: Zeroizing<[u8; 16]>,
    used: usize,
}

impl<'a> CbcMac<'a> {
    pub(crate) fn new(isa: Isa, k: &'a AesKey) -> Self {
        Self {
            isa,
            k,
            x: Zeroizing::new([0; 16]),
            buf: Zeroizing::new([0; 16]),
            used: 0,
        }
    }

    fn blocks(&mut self, data: &[u8]) {
        let _ = self.isa;
        for piece in data.chunks(CHUNK) {
            let (p, n) = (piece.as_ptr(), piece.len() / 16);
            let (k, x) = (self.k, &mut self.x);
            section(|| {
                // SAFETY: inside a section; `isa` proves AES-NI; `p` is
                // `n` whole readable blocks.
                unsafe { aesni::cbcmac(k, x, p, n) }
            });
        }
    }

    pub(crate) fn update(&mut self, mut data: &[u8]) {
        if self.used > 0 {
            let take = (16 - self.used).min(data.len());
            self.buf[self.used..self.used + take].copy_from_slice(&data[..take]);
            self.used += take;
            data = &data[take..];
            if self.used < 16 {
                return;
            }
            let b = *self.buf;
            self.blocks(&b);
            self.used = 0;
        }
        let whole = data.len() / 16 * 16;
        self.blocks(&data[..whole]);
        let rest = &data[whole..];
        self.buf[..rest.len()].copy_from_slice(rest);
        self.used = rest.len();
    }

    /// Zero-pad and absorb a buffered partial block.
    pub(crate) fn pad(&mut self) {
        if self.used > 0 {
            self.buf[self.used..].fill(0);
            let b = *self.buf;
            self.blocks(&b);
            self.used = 0;
        }
    }
}

/// CMAC subkeys `K1 = dbl(E(K, 0))`, `K2 = dbl(K1)` (SP 800-38B §6.1).
pub(crate) fn cmac_subkeys(isa: Isa, k: &AesKey) -> (Zeroizing<[u8; 16]>, Zeroizing<[u8; 16]>) {
    let mut l = Zeroizing::new([0u8; 16]);
    enc1(isa, k, &mut l);
    let k1 = Zeroizing::new(dbl_be(&l));
    let k2 = Zeroizing::new(dbl_be(&k1));
    (k1, k2)
}

/// Doubling under the CMAC convention (big-endian, reduce with `0x87`).
fn dbl_be(b: &[u8; 16]) -> [u8; 16] {
    let v = u128::from_be_bytes(*b);
    ((v << 1) ^ (0x87 & 0u128.wrapping_sub(v >> 127))).to_be_bytes()
}

/// CMAC / XCBC: chain every block but the last; whiten the last with
/// `k_full` when whole, else pad it with `0x80 0…` and use `k_part`.
pub(crate) fn cmac(
    isa: Isa,
    k: &AesKey,
    k_full: &[u8; 16],
    k_part: &[u8; 16],
    data: &[u8],
) -> [u8; 16] {
    let n = data.len().div_ceil(16).max(1);
    let mut m = CbcMac::new(isa, k);
    m.update(&data[..(n - 1) * 16]);
    let tail = &data[(n - 1) * 16..];
    let mut last = Zeroizing::new([0u8; 16]);
    last[..tail.len()].copy_from_slice(tail);
    let w = if tail.len() == 16 {
        k_full
    } else {
        last[tail.len()] = 0x80;
        k_part
    };
    for i in 0..16 {
        last[i] ^= w[i];
    }
    m.update(&last[..]);
    *m.x
}

/// `xcbc(aes)` (RFC 3566): `K1..K3 = E(K, 0x01…)`, `E(K, 0x02…)`,
/// `E(K, 0x03…)`; the chain runs under `K1`.
pub(crate) fn xcbc(isa: Isa, key: &[u8], data: &[u8]) -> Option<[u8; 16]> {
    let k = new_key(isa, key)?;
    let mut d = Zeroizing::new([[1u8; 16], [2u8; 16], [3u8; 16]]);
    for b in d.iter_mut() {
        enc1(isa, &k, b);
    }
    let k1 = new_key(isa, &d[0])?;
    Some(cmac(isa, &k1, &d[1], &d[2], data))
}

/// `cbcmac(aes)`: zero IV, the last partial block zero-padded, an empty
/// message giving the zero block.
pub(crate) fn cbcmac(isa: Isa, k: &AesKey, data: &[u8]) -> [u8; 16] {
    let mut m = CbcMac::new(isa, k);
    m.update(data);
    m.pad();
    *m.x
}

/// The CCM MAC `T` (SP 800-38C §6.1 steps 1-4): `ctr0` is the counter
/// block `A_0` (flags `L - 1`, nonce, zero counter).
pub(crate) fn ccm_mac(
    isa: Isa,
    k: &AesKey,
    ctr0: &[u8; 16],
    l: usize,
    aad: &[u8],
    msg: &[u8],
    tag_len: usize,
) -> [u8; 16] {
    let mut b0 = Zeroizing::new(*ctr0);
    b0[0] |= (u8::from(!aad.is_empty()) << 6) | (((tag_len as u8).wrapping_sub(2) / 2) << 3);
    b0[16 - l..].copy_from_slice(&(msg.len() as u64).to_be_bytes()[8 - l..]);
    let mut m = CbcMac::new(isa, k);
    m.update(&b0[..]);
    if !aad.is_empty() {
        let a = aad.len() as u64;
        if a < 0xff00 {
            m.update(&(a as u16).to_be_bytes());
        } else if a <= u64::from(u32::MAX) {
            m.update(&[0xff, 0xfe]);
            m.update(&(a as u32).to_be_bytes());
        } else {
            m.update(&[0xff, 0xff]);
            m.update(&a.to_be_bytes());
        }
        m.update(aad);
        m.pad();
    }
    m.update(msg);
    m.pad();
    *m.x
}

/// CCM's CTR: `A_i = A_0 + i` from `i = 1` (the caller's length check
/// keeps the counter inside its field).
pub(crate) fn ccm_ctr(isa: Isa, k: &AesKey, ctr0: &[u8; 16], data: &mut [u8]) {
    let mut img = Zeroizing::new(u128::from_be_bytes(*ctr0).wrapping_add(1).to_le_bytes());
    ctr(isa, CtrKind::Be128, k, &mut img, &[0; 16], data);
}

// ── HCTR2 ─────────────────────────────────────────────────────────

/// `H_h(T, X)` for HCTR2 (paper §3.2): POLYVAL over `le128(2·|T|·8 + 2
/// (+ 1 when the message is not block aligned))`, the tweak, and `X`
/// padded with `0x01 0…` when partial.
fn hctr2_hash(isa: Isa, pw: &Powers, tweak: &[u8], x: &[u8], msg_len: usize) -> [u8; 16] {
    let mut acc = Zeroizing::new([0u8; 16]);
    let rem = u128::from(msg_len % 16 != 0);
    let first = (tweak.len() as u128 * 16 + 2 + rem).to_le_bytes();
    hash_padded(isa, Hash::Polyval, pw, &mut acc, &first);
    hash_padded(isa, Hash::Polyval, pw, &mut acc, tweak);
    let whole = x.len() / 16 * 16;
    hash_padded(isa, Hash::Polyval, pw, &mut acc, &x[..whole]);
    if whole < x.len() {
        let mut last = Zeroizing::new([0u8; 16]);
        last[..x.len() - whole].copy_from_slice(&x[whole..]);
        last[x.len() - whole] = 0x01;
        hash_padded(isa, Hash::Polyval, pw, &mut acc, &last[..]);
    }
    *acc
}

/// `hctr2(aes)` over `data` (at least one block) with `tweak`.
pub(crate) fn hctr2(isa: Isa, k: &AesKey, tweak: &[u8], data: &mut [u8], enc: bool) {
    let mut h = Zeroizing::new([0u8; 16]);
    enc1(isa, k, &mut h);
    let mut l = Zeroizing::new(1u128.to_le_bytes());
    enc1(isa, k, &mut l);
    let mut pw = Box::new(Powers([[0; 16]; 16]));
    let blocks = (data.len() / 16).min(CHUNK / 16);
    powers(isa, &mut pw, &h, powers_needed(isa.level(), blocks));
    let n = data.len();
    let (first, rest) = data.split_at_mut(16);
    let hv = Zeroizing::new(hctr2_hash(isa, &pw, tweak, rest, n));
    let mut a = Zeroizing::new([0u8; 16]);
    for i in 0..16 {
        a[i] = first[i] ^ hv[i];
    }
    let mut b = Zeroizing::new(*a);
    if enc {
        enc1(isa, k, &mut b);
    } else {
        dec1(isa, k, &mut b);
    }
    let mut s = Zeroizing::new([0u8; 16]);
    for i in 0..16 {
        s[i] = a[i] ^ b[i] ^ l[i];
    }
    xctr(isa, k, &s, rest);
    let hv2 = Zeroizing::new(hctr2_hash(isa, &pw, tweak, rest, n));
    for i in 0..16 {
        first[i] = b[i] ^ hv2[i];
    }
}

/// Copy `data` into a zeroizing buffer (scratch for verify-then-decrypt).
pub(crate) fn scratch(data: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(data.to_vec())
}
