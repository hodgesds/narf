// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): arch/arm64/crypto/aes-glue.c,
// arch/arm64/crypto/aes-ce-ccm-glue.c, arch/arm64/crypto/ghash-ce-glue.c,
// crypto/cts.c, crypto/xts.c, crypto/essiv.c, crypto/cmac.c,
// crypto/xcbc.c, crypto/ccm.c, crypto/gcm.c, crypto/hctr2.c (request
// formats; the modes are written from their standards).
// Linux kernel credits: see LICENSES.md.

//! Block-cipher modes over a whole-block engine ([`BlockCipher`]: the
//! Crypto Extensions cipher or the bit-sliced NEON one).
//!
//! Sources: NIST SP 800-38A and its CTS addendum (CBC-CS3), IEEE 1619
//! (XTS ciphertext stealing), SP 800-38B (CMAC), RFC 3566 (XCBC), SP
//! 800-38C / RFC 3610 (CCM), SP 800-38D (GCM), the HCTR2 paper
//! (Crowley, Huckleberry, Biggers, "Length-preserving encryption with
//! HCTR2", 2021), and Linux's request formats for `cbcmac`, `ccm` and
//! `essiv`.
//!
//! Secrets never select a branch or an index: tag checks use
//! `subtle::ConstantTimeEq`, GF doublings use masks.

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::ghash_ce;

/// A whole-block AES engine. Every method works in place on whole
/// 16-byte blocks unless it says otherwise.
pub(crate) trait BlockCipher {
    /// ECB encryption.
    fn encrypt_blocks(&self, data: &mut [u8]);
    /// ECB decryption (the key must have been made for decryption).
    fn decrypt_blocks(&self, data: &mut [u8]);
    /// CBC encryption; `iv` ends as the last ciphertext block.
    fn cbc_encrypt(&self, iv: &mut [u8; 16], data: &mut [u8]);
    /// CBC decryption; `iv` ends as the last ciphertext block.
    fn cbc_decrypt(&self, iv: &mut [u8; 16], data: &mut [u8]);
    /// CTR with the 128-bit big-endian counter, any length.
    fn ctr128(&self, ctr: &mut [u8; 16], data: &mut [u8]);
    /// CTR with GCM's 32-bit counter (`inc32`).
    fn ctr32_blocks(&self, ctr: &mut [u8; 16], data: &mut [u8]);
    /// XCTR from block index `*i`.
    fn xctr_blocks(&self, iv: &[u8; 16], i: &mut u64, data: &mut [u8]);
    /// XTS under the data-unit key with the encrypted tweak `*t`.
    fn xts_blocks(&self, t: &mut [u8; 16], data: &mut [u8], decrypt: bool);
    /// CBC-MAC update.
    fn cbcmac_blocks(&self, state: &mut [u8; 16], data: &[u8]);
}

impl BlockCipher for super::aes_ce::AesCe {
    fn encrypt_blocks(&self, data: &mut [u8]) {
        super::aes_ce::AesCe::encrypt_blocks(self, data)
    }
    fn decrypt_blocks(&self, data: &mut [u8]) {
        super::aes_ce::AesCe::decrypt_blocks(self, data)
    }
    fn cbc_encrypt(&self, iv: &mut [u8; 16], data: &mut [u8]) {
        super::aes_ce::AesCe::cbc_encrypt(self, iv, data)
    }
    fn cbc_decrypt(&self, iv: &mut [u8; 16], data: &mut [u8]) {
        super::aes_ce::AesCe::cbc_decrypt(self, iv, data)
    }
    fn ctr128(&self, ctr: &mut [u8; 16], data: &mut [u8]) {
        super::aes_ce::AesCe::ctr128(self, ctr, data)
    }
    fn ctr32_blocks(&self, ctr: &mut [u8; 16], data: &mut [u8]) {
        super::aes_ce::AesCe::ctr32_blocks(self, ctr, data)
    }
    fn xctr_blocks(&self, iv: &[u8; 16], i: &mut u64, data: &mut [u8]) {
        super::aes_ce::AesCe::xctr_blocks(self, iv, i, data)
    }
    fn xts_blocks(&self, t: &mut [u8; 16], data: &mut [u8], decrypt: bool) {
        super::aes_ce::AesCe::xts_blocks(self, t, data, decrypt)
    }
    fn cbcmac_blocks(&self, state: &mut [u8; 16], data: &[u8]) {
        super::aes_ce::AesCe::cbcmac_blocks(self, state, data)
    }
}

/// Errors of the modes (mapped onto the API's errors by the drivers).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum ModeError {
    /// Data length the mode cannot take.
    Length,
    /// Malformed IV (CCM's `L'` byte).
    Iv,
}

fn xor16(a: &mut [u8], b: &[u8]) {
    for (x, y) in a.iter_mut().zip(b.iter()) {
        *x ^= y;
    }
}

/// Multiply by `x` in GF(2^128), big-endian bit order (SP 800-38B
/// §6.1 subkey doubling, `R = 0x87`).
fn dbl_be(b: &[u8; 16]) -> [u8; 16] {
    let v = u128::from_be_bytes(*b);
    ((v << 1) ^ (0u128.wrapping_sub(v >> 127) & 0x87)).to_be_bytes()
}

/// Multiply by `α` in GF(2^128), little-endian (IEEE 1619 §5.2).
fn dbl_le(b: &[u8; 16]) -> [u8; 16] {
    let v = u128::from_le_bytes(*b);
    ((v << 1) ^ (0u128.wrapping_sub(v >> 127) & 0x87)).to_le_bytes()
}

// ── CTS, XTS, ESSIV ────────────────────────────────────────────────

/// `cts(cbc(aes))`: CBC with ciphertext stealing, the CS3 variant
/// (SP 800-38A addendum; RFC 3962): the last two blocks are always
/// swapped. Exactly one block is plain CBC; under one block is an error.
pub(crate) fn cts_cbc<C: BlockCipher>(
    c: &C,
    iv: &[u8; 16],
    data: &mut [u8],
    decrypt: bool,
) -> Result<(), ModeError> {
    let n = data.len();
    if n < 16 {
        return Err(ModeError::Length);
    }
    let mut chain = *iv;
    if n == 16 {
        if decrypt {
            c.cbc_decrypt(&mut chain, data);
        } else {
            c.cbc_encrypt(&mut chain, data);
        }
        return Ok(());
    }
    // `d` bytes in the last (possibly full) block; the two final blocks
    // start at `tail`.
    let d = n - 16 * ((n - 1) / 16);
    let tail = n - 16 - d;
    let (head, last) = data.split_at_mut(tail);
    if decrypt {
        c.cbc_decrypt(&mut chain, head);
        // last = Y (16 bytes) ‖ X[..d].
        let mut z = Zeroizing::new([0u8; 16]);
        z.copy_from_slice(&last[..16]);
        c.decrypt_blocks(&mut z[..]);
        // Z = X ⊕ (P_m ‖ 0); X = C_m' ‖ Z[d..].
        let mut x = Zeroizing::new([0u8; 16]);
        x[..d].copy_from_slice(&last[16..]);
        x[d..].copy_from_slice(&z[d..]);
        let mut pm = Zeroizing::new([0u8; 16]);
        pm.copy_from_slice(&z[..]);
        xor16(&mut pm[..d], &x[..d]);
        let mut pm1 = Zeroizing::new(*x);
        c.decrypt_blocks(&mut pm1[..]);
        xor16(&mut pm1[..], &chain);
        last[..16].copy_from_slice(&pm1[..]);
        last[16..].copy_from_slice(&pm[..d]);
    } else {
        c.cbc_encrypt(&mut chain, head);
        let mut x = Zeroizing::new([0u8; 16]);
        x.copy_from_slice(&last[..16]);
        xor16(&mut x[..], &chain);
        c.encrypt_blocks(&mut x[..]);
        let mut y = Zeroizing::new(*x);
        xor16(&mut y[..d], &last[16..]);
        c.encrypt_blocks(&mut y[..]);
        last[..16].copy_from_slice(&y[..]);
        last[16..].copy_from_slice(&x[..d]);
    }
    Ok(())
}

/// One XTS data unit (IEEE 1619 §5.3/§5.4) with ciphertext stealing for
/// a tail shorter than a block. `t` is the encrypted tweak; `k1` must be
/// a decryption key when `decrypt`.
pub(crate) fn xts_unit<C: BlockCipher>(
    k1: &C,
    t: &[u8; 16],
    data: &mut [u8],
    decrypt: bool,
) -> Result<(), ModeError> {
    let n = data.len();
    if n < 16 {
        return Err(ModeError::Length);
    }
    let mut t = Zeroizing::new(*t);
    let rem = n % 16;
    if rem == 0 {
        k1.xts_blocks(&mut t, data, decrypt);
        return Ok(());
    }
    let full = n / 16;
    let (head, last) = data.split_at_mut(16 * (full - 1));
    k1.xts_blocks(&mut t, head, decrypt);
    // `t` is now T_{m-1} (0-based: the tweak of the last full block).
    let t_next = Zeroizing::new(dbl_le(&t));
    let (first, second) = if decrypt {
        (&*t_next, &*t)
    } else {
        (&*t, &*t_next)
    };
    let mut b = Zeroizing::new([0u8; 16]);
    b.copy_from_slice(&last[..16]);
    let mut tw = Zeroizing::new(*first);
    k1.xts_blocks(&mut tw, &mut b[..], decrypt);
    // b = CC (encrypt) or PP (decrypt): its first `rem` bytes are the
    // final output, the rest completes the stolen block.
    let mut b2 = Zeroizing::new([0u8; 16]);
    b2[..rem].copy_from_slice(&last[16..]);
    b2[rem..].copy_from_slice(&b[rem..]);
    tw.copy_from_slice(second);
    k1.xts_blocks(&mut tw, &mut b2[..], decrypt);
    last[16..].copy_from_slice(&b[..rem]);
    last[..16].copy_from_slice(&b2[..]);
    Ok(())
}

/// `xts(aes)`: the tweak block `iv` is encrypted under `k2`, then one
/// data unit under `k1`.
pub(crate) fn xts<C: BlockCipher>(
    k1: &C,
    k2: &C,
    iv: &[u8; 16],
    data: &mut [u8],
    decrypt: bool,
) -> Result<(), ModeError> {
    let mut t = Zeroizing::new(*iv);
    k2.encrypt_blocks(&mut t[..]);
    xts_unit(k1, &t, data, decrypt)
}

/// XTS over consecutive data units of `unit` bytes, the first with the
/// `plain64` tweak `sector` (little-endian, incremented per unit), as
/// `crate::aes_xts_*` and dm-crypt lay them out. The last unit may be
/// short (at least one block).
pub(crate) fn xts_area<C: BlockCipher>(
    k1: &C,
    k2: &C,
    encrypt: bool,
    sector: u64,
    unit: usize,
    data: &mut [u8],
) -> bool {
    if unit < 16 {
        return false;
    }
    let mut s = u128::from(sector);
    for chunk in data.chunks_mut(unit) {
        let iv = s.to_le_bytes();
        if xts(k1, k2, &iv, chunk, !encrypt).is_err() {
            return false;
        }
        s = s.wrapping_add(1);
    }
    true
}

/// `essiv(cbc(aes),sha256)`: the IV is encrypted under AES-256 keyed by
/// SHA-256 of the key (Linux `crypto/essiv.c`), then CBC.
pub(crate) fn essiv_iv(key: &[u8], iv: &[u8; 16]) -> Option<Zeroizing<[u8; 16]>> {
    let mut salt = Zeroizing::new([0u8; 32]);
    let mut h = crate::sha256::Sha256::new();
    h.update(key);
    salt.copy_from_slice(&h.finalize());
    let mut out = Zeroizing::new(*iv);
    if super::cpu::has(super::cpu::AES) {
        let k = super::aes_ce::AesCe::new(&salt[..], false)?;
        k.encrypt_blocks(&mut out[..]);
    } else {
        let k = super::neonbs::Bs::new(&salt[..])?;
        k.encrypt_blocks(&mut out[..]);
    }
    Some(out)
}

// ── MACs ───────────────────────────────────────────────────────────

/// CMAC subkeys `K1 = dbl(E(0))`, `K2 = dbl(K1)` (SP 800-38B §6.1).
pub(crate) fn cmac_subkeys<C: BlockCipher>(c: &C) -> (Zeroizing<[u8; 16]>, Zeroizing<[u8; 16]>) {
    let mut l = Zeroizing::new([0u8; 16]);
    c.encrypt_blocks(&mut l[..]);
    let k1 = Zeroizing::new(dbl_be(&l));
    let k2 = Zeroizing::new(dbl_be(&k1));
    (k1, k2)
}

/// CBC-MAC of all but the last block, then the last block (complete:
/// `⊕ k_full`; partial or empty: `10*` padding `⊕ k_part`). CMAC and
/// XCBC differ only in the two final masks.
fn mac_last<C: BlockCipher>(c: &C, k_full: &[u8; 16], k_part: &[u8; 16], data: &[u8]) -> [u8; 16] {
    let nblocks = data.len().div_ceil(16);
    let lead = nblocks.saturating_sub(1) * 16;
    let mut x = Zeroizing::new([0u8; 16]);
    c.cbcmac_blocks(&mut x, &data[..lead]);
    let rest = &data[lead..];
    let mut last = Zeroizing::new([0u8; 16]);
    if rest.len() == 16 {
        last.copy_from_slice(rest);
        xor16(&mut last[..], k_full);
    } else {
        last[..rest.len()].copy_from_slice(rest);
        last[rest.len()] = 0x80;
        xor16(&mut last[..], k_part);
    }
    xor16(&mut x[..], &last[..]);
    c.encrypt_blocks(&mut x[..]);
    *x
}

/// CMAC with precomputed subkeys.
pub(crate) fn cmac_with_subkeys<C: BlockCipher>(
    c: &C,
    k1: &[u8; 16],
    k2: &[u8; 16],
    data: &[u8],
) -> [u8; 16] {
    mac_last(c, k1, k2, data)
}

/// CMAC (SP 800-38B).
pub(crate) fn cmac<C: BlockCipher>(c: &C, data: &[u8]) -> [u8; 16] {
    let (k1, k2) = cmac_subkeys(c);
    mac_last(c, &k1, &k2, data)
}

/// AES-XCBC-MAC-96's full 128-bit MAC (RFC 3566 §4; Linux `xcbc(aes)`):
/// `K1 = E(1^16)` keys the CBC-MAC, `K2 = E(2^16)` / `K3 = E(3^16)`
/// mask a complete / padded last block. `make` builds the K1 cipher.
pub(crate) fn xcbc<C: BlockCipher>(
    c: &C,
    make: impl FnOnce(&[u8]) -> Option<C>,
    data: &[u8],
) -> Option<[u8; 16]> {
    let mut ks = Zeroizing::new([0u8; 48]);
    ks[..16].fill(1);
    ks[16..32].fill(2);
    ks[32..].fill(3);
    c.encrypt_blocks(&mut ks[..]);
    let k1 = make(&ks[..16])?;
    let mut k2 = Zeroizing::new([0u8; 16]);
    k2.copy_from_slice(&ks[16..32]);
    let mut k3 = Zeroizing::new([0u8; 16]);
    k3.copy_from_slice(&ks[32..]);
    Some(mac_last(&k1, &k2, &k3, data))
}

/// Linux `cbcmac(aes)`: CBC-MAC from a zero state over the data
/// zero-padded to whole blocks; empty data gives the zero block.
pub(crate) fn cbcmac<C: BlockCipher>(c: &C, data: &[u8]) -> [u8; 16] {
    let whole = data.len() & !15;
    let mut x = Zeroizing::new([0u8; 16]);
    c.cbcmac_blocks(&mut x, &data[..whole]);
    let rest = &data[whole..];
    if !rest.is_empty() {
        xor16(&mut x[..rest.len()], rest);
        c.encrypt_blocks(&mut x[..]);
    }
    *x
}

// ── GCM ────────────────────────────────────────────────────────────

/// The GHASH engine of a [`Gcm`]: `PMULL`, or the constant-time portable
/// `ghash` crate on CPUs without it.
enum GhashKey {
    Ce(ghash_ce::Key),
    Soft(Zeroizing<[u8; 16]>),
}

enum GhashAcc<'a> {
    Ce(ghash_ce::Hasher<'a>),
    Soft(ghash::GHash),
}

impl GhashKey {
    fn start(&self) -> GhashAcc<'_> {
        match self {
            GhashKey::Ce(k) => GhashAcc::Ce(ghash_ce::Hasher::new(k)),
            GhashKey::Soft(h) => {
                use ghash::universal_hash::KeyInit;
                GhashAcc::Soft(ghash::GHash::new(ghash::Key::from_slice(&h[..])))
            }
        }
    }
}

impl GhashAcc<'_> {
    fn update_padded(&mut self, d: &[u8]) {
        match self {
            GhashAcc::Ce(h) => h.update_padded(d),
            GhashAcc::Soft(g) => {
                use ghash::universal_hash::UniversalHash;
                g.update_padded(d);
            }
        }
    }

    fn finish(self) -> [u8; 16] {
        match self {
            GhashAcc::Ce(h) => h.finish(),
            GhashAcc::Soft(g) => {
                use ghash::universal_hash::UniversalHash;
                g.finalize().into()
            }
        }
    }
}

/// AES-GCM (SP 800-38D) with a 96-bit nonce over a [`BlockCipher`].
pub(crate) struct Gcm<C: BlockCipher> {
    c: C,
    gh: GhashKey,
}

/// Bytes per CTR/GHASH pass: both passes over a chunk run while it is in
/// the L1 cache.
const CHUNK: usize = 2048;

impl<C: BlockCipher> Gcm<C> {
    /// Derive `H = E(K, 0)` and the GHASH key.
    pub(crate) fn new(c: C) -> Self {
        let mut h = Zeroizing::new([0u8; 16]);
        c.encrypt_blocks(&mut h[..]);
        let gh = match ghash_ce::Key::ghash(&h) {
            Some(k) => GhashKey::Ce(k),
            None => GhashKey::Soft(h),
        };
        Self { c, gh }
    }

    fn j0(nonce: &[u8; 12]) -> [u8; 16] {
        let mut j = [0u8; 16];
        j[..12].copy_from_slice(nonce);
        j[15] = 1;
        j
    }

    /// CTR-encrypt from `inc32(J0)`, any length.
    fn ctr(&self, ctr: &mut [u8; 16], data: &mut [u8]) {
        let whole = data.len() & !15;
        let (head, tail) = data.split_at_mut(whole);
        self.c.ctr32_blocks(ctr, head);
        if !tail.is_empty() {
            let mut b = Zeroizing::new([0u8; 16]);
            b[..tail.len()].copy_from_slice(tail);
            self.c.ctr32_blocks(ctr, &mut b[..]);
            tail.copy_from_slice(&b[..tail.len()]);
        }
    }

    fn tag(&self, j0: &[u8; 16], mut g: GhashAcc<'_>, alen: usize, clen: usize) -> [u8; 16] {
        let mut lens = [0u8; 16];
        lens[..8].copy_from_slice(&((alen as u64) * 8).to_be_bytes());
        lens[8..].copy_from_slice(&((clen as u64) * 8).to_be_bytes());
        g.update_padded(&lens);
        let mut s = g.finish();
        let mut e = Zeroizing::new(*j0);
        self.c.encrypt_blocks(&mut e[..]);
        xor16(&mut s, &e[..]);
        s
    }

    /// Encrypt `body` in place; returns the full tag.
    pub(crate) fn seal(&self, nonce: &[u8; 12], aad: &[u8], body: &mut [u8]) -> [u8; 16] {
        let j0 = Self::j0(nonce);
        let mut ctr = j0;
        ctr[15] = 2;
        let mut g = self.gh.start();
        g.update_padded(aad);
        for chunk in body.chunks_mut(CHUNK) {
            self.ctr(&mut ctr, chunk);
            g.update_padded(chunk);
        }
        self.tag(&j0, g, aad.len(), body.len())
    }

    /// The tag over ciphertext `ct`.
    pub(crate) fn tag_over(&self, nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> [u8; 16] {
        let j0 = Self::j0(nonce);
        let mut g = self.gh.start();
        g.update_padded(aad);
        g.update_padded(ct);
        self.tag(&j0, g, aad.len(), ct.len())
    }

    /// Check `tag` (the leftmost `tag.len()` bytes of the full tag) in
    /// constant time; only then decrypt `body` in place. Returns whether
    /// it verified; `body` is untouched when it did not.
    pub(crate) fn open(&self, nonce: &[u8; 12], aad: &[u8], body: &mut [u8], tag: &[u8]) -> bool {
        let full = Zeroizing::new(self.tag_over(nonce, aad, body));
        if tag.is_empty() || tag.len() > 16 || !bool::from(full[..tag.len()].ct_eq(tag)) {
            return false;
        }
        let mut ctr = Self::j0(nonce);
        ctr[15] = 2;
        self.ctr(&mut ctr, body);
        true
    }
}

// ── CCM ────────────────────────────────────────────────────────────

/// CBC-MAC over a byte stream with zero padding at [`MacStream::pad`].
struct MacStream<'a, C: BlockCipher> {
    c: &'a C,
    x: Zeroizing<[u8; 16]>,
    buf: Zeroizing<[u8; 16]>,
    used: usize,
}

impl<'a, C: BlockCipher> MacStream<'a, C> {
    fn update(&mut self, mut data: &[u8]) {
        if self.used > 0 {
            let take = core::cmp::min(16 - self.used, data.len());
            self.buf[self.used..self.used + take].copy_from_slice(&data[..take]);
            self.used += take;
            data = &data[take..];
            if self.used < 16 {
                return;
            }
            let b = *self.buf;
            self.c.cbcmac_blocks(&mut self.x, &b);
            self.used = 0;
        }
        let whole = data.len() & !15;
        self.c.cbcmac_blocks(&mut self.x, &data[..whole]);
        let rest = &data[whole..];
        self.buf[..rest.len()].copy_from_slice(rest);
        self.used = rest.len();
    }

    fn pad(&mut self) {
        if self.used > 0 {
            self.buf[self.used..].fill(0);
            let b = *self.buf;
            self.c.cbcmac_blocks(&mut self.x, &b);
            self.used = 0;
        }
    }
}

/// Linux `ccm(aes)` IV checks: `iv[0] = L − 1` with `L` in 2..=8, the
/// nonce in `iv[1..16−L]`; tags of 4..=16 even bytes.
fn ccm_check(iv: &[u8; 16], tag_len: usize, msg_len: usize) -> Result<usize, ModeError> {
    let l = usize::from(iv[0]) + 1;
    if !(2..=8).contains(&l) {
        return Err(ModeError::Iv);
    }
    if !(4..=16).contains(&tag_len) || tag_len % 2 != 0 {
        return Err(ModeError::Length);
    }
    if l < 4 && (msg_len as u64) >> (8 * l) != 0 {
        return Err(ModeError::Length);
    }
    if (msg_len as u64) > u64::from(u32::MAX) {
        return Err(ModeError::Length);
    }
    Ok(l)
}

/// The CCM tag `T = MSB_M(CBC-MAC(B0 ‖ AAD-encoding ‖ P) ⊕ E(A0))`.
fn ccm_mac<C: BlockCipher>(
    c: &C,
    iv: &[u8; 16],
    l: usize,
    aad: &[u8],
    pt: &[u8],
    tag_len: usize,
) -> [u8; 16] {
    let mut b0 = Zeroizing::new(*iv);
    b0[0] =
        (if aad.is_empty() { 0 } else { 0x40 }) | (((tag_len - 2) / 2) as u8) << 3 | (l - 1) as u8;
    let ml = (pt.len() as u64).to_be_bytes();
    b0[16 - l..].copy_from_slice(&ml[8 - l..]);
    let mut m = MacStream {
        c,
        x: Zeroizing::new([0; 16]),
        buf: Zeroizing::new([0; 16]),
        used: 0,
    };
    m.update(&b0[..]);
    if !aad.is_empty() {
        // Linux `format_adata`: 2 bytes below 0xff00, else 0xfffe ‖ be32.
        if aad.len() < 0xff00 {
            m.update(&(aad.len() as u16).to_be_bytes());
        } else {
            m.update(&[0xff, 0xfe]);
            m.update(&(aad.len() as u32).to_be_bytes());
        }
        m.update(aad);
        m.pad();
    }
    m.update(pt);
    m.pad();
    let mut a0 = Zeroizing::new(*iv);
    a0[16 - l..].fill(0);
    c.encrypt_blocks(&mut a0[..]);
    let mut t = *m.x;
    xor16(&mut t, &a0[..]);
    t
}

fn ccm_ctr1(iv: &[u8; 16], l: usize) -> [u8; 16] {
    let mut a = *iv;
    a[16 - l..].fill(0);
    a[15] = 1;
    a
}

/// CCM seal in place (Linux `ccm(aes)` IV format); returns the full
/// 16-byte MAC block, of which the tag is the leftmost `tag_len` bytes.
pub(crate) fn ccm_seal<C: BlockCipher>(
    c: &C,
    iv: &[u8; 16],
    aad: &[u8],
    body: &mut [u8],
    tag_len: usize,
) -> Result<[u8; 16], ModeError> {
    let l = ccm_check(iv, tag_len, body.len())?;
    let t = ccm_mac(c, iv, l, aad, body, tag_len);
    let mut ctr = ccm_ctr1(iv, l);
    c.ctr128(&mut ctr, body);
    Ok(t)
}

/// CCM open: decrypts into scratch, checks the tag in constant time and
/// only then writes the plaintext over `body`.
pub(crate) fn ccm_open<C: BlockCipher>(
    c: &C,
    iv: &[u8; 16],
    aad: &[u8],
    body: &mut [u8],
    tag: &[u8],
) -> Result<bool, ModeError> {
    let l = ccm_check(iv, tag.len(), body.len())?;
    let mut pt = Zeroizing::new(alloc::vec::Vec::from(&*body));
    let mut ctr = ccm_ctr1(iv, l);
    c.ctr128(&mut ctr, &mut pt);
    let t = Zeroizing::new(ccm_mac(c, iv, l, aad, &pt, tag.len()));
    if !bool::from(t[..tag.len()].ct_eq(tag)) {
        return Ok(false);
    }
    body.copy_from_slice(&pt);
    Ok(true)
}

// ── HCTR2 ──────────────────────────────────────────────────────────

/// HCTR2 tweak size (Linux `hctr2(aes)`: 32 bytes).
pub(crate) const HCTR2_TWEAK: usize = 32;

/// HCTR2 (the paper, §3; Linux `crypto/hctr2.c` for the 32-byte tweak).
/// `c` must have the decryption schedule; POLYVAL needs FEAT_PMULL.
pub(crate) fn hctr2<C: BlockCipher>(
    c: &C,
    tweak: &[u8; HCTR2_TWEAK],
    data: &mut [u8],
    decrypt: bool,
) -> Result<(), ModeError> {
    if data.len() < 16 {
        return Err(ModeError::Length);
    }
    // h = E(0), L = E(1) (1 as a little-endian 128-bit integer).
    let mut hl = Zeroizing::new([0u8; 32]);
    hl[16] = 1;
    c.encrypt_blocks(&mut hl[..]);
    let mut h = Zeroizing::new([0u8; 16]);
    h.copy_from_slice(&hl[..16]);
    let pk = ghash_ce::Key::polyval(&h).ok_or(ModeError::Length)?;
    let rem = (data.len() - 16) % 16 != 0;
    // Hash of the tweak: POLYVAL over LE64(2·|T|·8 + 2 + rem) ‖ 0^64 ‖ T.
    let mut lenblk = [0u8; 16];
    lenblk[..8].copy_from_slice(&((HCTR2_TWEAK as u64) * 16 + 2 + u64::from(rem)).to_le_bytes());
    let mut ht = ghash_ce::Hasher::new(&pk);
    ht.update(&lenblk);
    ht.update(tweak);
    let tweak_state = Zeroizing::new(ht.finish());
    // H(T, N): resume after the tweak, absorb N, `0x01` then zeros for a
    // partial final block.
    let hash = |n: &[u8]| -> [u8; 16] {
        let mut g = ghash_ce::Hasher::resume(&pk, &tweak_state);
        g.update(n);
        if n.len() % 16 != 0 {
            g.update(&[1]);
        }
        g.finish()
    };
    let (first, rest) = data.split_at_mut(16);
    let mut mm = Zeroizing::new([0u8; 16]);
    mm.copy_from_slice(first);
    xor16(&mut mm[..], &hash(rest));
    let mut uu = Zeroizing::new(*mm);
    if decrypt {
        c.decrypt_blocks(&mut uu[..]);
    } else {
        c.encrypt_blocks(&mut uu[..]);
    }
    // S = MM ⊕ UU ⊕ L; the XCTR keystream is E(S ⊕ LE(i)), i from 1.
    let mut s = Zeroizing::new(*mm);
    xor16(&mut s[..], &uu[..]);
    xor16(&mut s[..], &hl[16..]);
    let mut i = 1u64;
    let whole = rest.len() & !15;
    {
        let (rh, rt) = rest.split_at_mut(whole);
        c.xctr_blocks(&s, &mut i, rh);
        if !rt.is_empty() {
            let mut b = Zeroizing::new([0u8; 16]);
            b[..rt.len()].copy_from_slice(rt);
            c.xctr_blocks(&s, &mut i, &mut b[..]);
            rt.copy_from_slice(&b[..rt.len()]);
        }
    }
    let mut out = Zeroizing::new(*uu);
    xor16(&mut out[..], &hash(rest));
    first.copy_from_slice(&out[..]);
    Ok(())
}
