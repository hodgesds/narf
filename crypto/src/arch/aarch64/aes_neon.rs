// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crypto/arm64/aes-neon.S,
// lib/crypto/arm64/aes-modes.S, arch/arm64/crypto/aes-glue-neon.c,
// arch/arm64/crypto/aes-glue.c, lib/crypto/arm64/aes.h (the `*-aes-neon`
// drivers, their priorities and the library's CBC-MAC fallback; this
// file is written from FIPS 197 and the Arm ARM).
// Linux kernel credits: see LICENSES.md.

//! AES on plain NEON with the S-box held in vector registers, for cores
//! without FEAT_AES (the Cortex-A72 in the Raspberry Pi 4). It serves
//! the serial modes (CBC encryption, CBC-MAC, CMAC, XCBC, CCM, CTS,
//! ESSIV), XCTR and single blocks; the bit-sliced cipher
//! ([`super::neonbs`]) stays the engine for long parallel runs.
//!
//! Sources: FIPS 197 §5.1 (cipher), §5.2 (key expansion), §5.3 (inverse
//! cipher); Daemen–Rijmen, "The Design of Rijndael", §4.1.3 (the
//! InvMixColumns factorisation); Arm ARM (DDI 0487) `TBL`, `TBX`.
//!
//! **Layout.** One block is one register, byte `4c + r` holding row `r`
//! of column `c` (the block's own byte order).
//!
//! - SubBytes: the 256-byte S-box sits in `v16`–`v31`. `TBL` over the
//!   first four registers looks up indices 0..63 and writes 0 for the
//!   rest; three rounds of "subtract 64, `TBX` over the next four"
//!   (`TBX` leaves out-of-range lanes alone) cover 64..255. Every lane
//!   runs the same instructions whatever its value: no secret selects a
//!   branch or a memory address.
//! - ShiftRows / InvShiftRows: one `TBL` with a fixed index vector.
//! - MixColumns: `t = a ⊕ rot1 a`, out `= xtime(t) ⊕ rot1 a ⊕ rot2 t`
//!   (`rot1` a `TBL` within each column, `rot2` a `REV32` of halfwords,
//!   `xtime` a shift with the `0x1b` reduction masked in by the top bit).
//! - InvMixColumns `= MixColumns ∘ (a ⊕ xtime²(a ⊕ rot2 a))`; `xtime²`
//!   reduces the two top bits with a `PMUL` by `0x1b`.
//! - Decryption runs the inverse cipher (FIPS 197 §5.3) on the
//!   encryption schedule with the inverse S-box in `v16`–`v31`.
//!
//! The S-box and its inverse are computed at compile time from the
//! definition (`x²⁵⁴`, then the affine map). Key expansion runs SubWord
//! through the same register lookup ([`sub_word`]).

use zeroize::Zeroize;

use super::modes::BlockCipher;

/// `a·b` in GF(2⁸) modulo `x⁸ + x⁴ + x³ + x + 1` (compile time only).
const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0u8;
    let mut i = 0;
    while i < 8 {
        if b & 1 != 0 {
            r ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
        i += 1;
    }
    r
}

/// The FIPS 197 §5.1.1 S-box: the inverse in GF(2⁸) (`x²⁵⁴`, 0 for 0),
/// then the affine map with `0x63`.
const fn sbox_entry(x: u8) -> u8 {
    // x^254 = x^(2+4+8+16+32+64+128).
    let mut inv = 1u8;
    let mut sq = x;
    let mut e = 1;
    while e < 8 {
        sq = gf_mul(sq, sq);
        inv = gf_mul(inv, sq);
        e += 1;
    }
    inv ^ inv.rotate_left(1) ^ inv.rotate_left(2) ^ inv.rotate_left(3) ^ inv.rotate_left(4) ^ 0x63
}

/// Lookup tables and shuffle indices, loaded into registers whole.
#[repr(C, align(16))]
struct Tables {
    sbox: [u8; 256],
    inv: [u8; 256],
    /// ShiftRows, the one-byte column rotation, InvShiftRows.
    idx: [u8; 48],
}

const fn tables() -> Tables {
    let mut sbox = [0u8; 256];
    let mut inv = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        let s = sbox_entry(i as u8);
        sbox[i] = s;
        inv[s as usize] = i as u8;
        i += 1;
    }
    Tables {
        sbox,
        inv,
        idx: [
            0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11, // ShiftRows
            1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12, // rot1
            0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3, // InvShiftRows
        ],
    }
}

static TABLES: Tables = tables();

// FIPS 197 Figure 7 and §5.1.1's worked entry, checked at compile time.
const _: () = {
    let t = tables();
    assert!(t.sbox[0x00] == 0x63);
    assert!(t.sbox[0x01] == 0x7c);
    assert!(t.sbox[0x53] == 0xed);
    assert!(t.sbox[0xff] == 0x16);
    assert!(t.inv[0x63] == 0x00);
    assert!(t.inv[0x16] == 0xff);
};

/// Load a 256-byte table into `v16`–`v31` from `{t}` (advanced past it).
macro_rules! load_table {
    () => {
        concat!(
            "ld1 {{v16.16b, v17.16b, v18.16b, v19.16b}}, [{t}], #64\n",
            "ld1 {{v20.16b, v21.16b, v22.16b, v23.16b}}, [{t}], #64\n",
            "ld1 {{v24.16b, v25.16b, v26.16b, v27.16b}}, [{t}], #64\n",
            "ld1 {{v28.16b, v29.16b, v30.16b, v31.16b}}, [{t}], #64\n",
        )
    };
}

/// `v1 = table[v0]` for every lane (`v7` = 0x40 in every byte; `v2`
/// scratch).
macro_rules! lookup {
    () => {
        concat!(
            "tbl v1.16b, {{v16.16b, v17.16b, v18.16b, v19.16b}}, v0.16b\n",
            "sub v2.16b, v0.16b, v7.16b\n",
            "tbx v1.16b, {{v20.16b, v21.16b, v22.16b, v23.16b}}, v2.16b\n",
            "sub v2.16b, v2.16b, v7.16b\n",
            "tbx v1.16b, {{v24.16b, v25.16b, v26.16b, v27.16b}}, v2.16b\n",
            "sub v2.16b, v2.16b, v7.16b\n",
            "tbx v1.16b, {{v28.16b, v29.16b, v30.16b, v31.16b}}, v2.16b\n",
        )
    };
}

/// MixColumns of `v1` into `v0` (`v5` = rot1 indices, `v8` = 0x1b in
/// every byte; `v1`, `v2` scratch).
macro_rules! mix_columns {
    () => {
        concat!(
            "tbl v2.16b, {{v1.16b}}, v5.16b\n",
            "eor v0.16b, v1.16b, v2.16b\n",
            "rev32 v1.8h, v0.8h\n",
            "eor v2.16b, v2.16b, v1.16b\n",
            "sshr v1.16b, v0.16b, #7\n",
            "and v1.16b, v1.16b, v8.16b\n",
            "shl v0.16b, v0.16b, #1\n",
            "eor v0.16b, v0.16b, v1.16b\n",
            "eor v0.16b, v0.16b, v2.16b\n",
        )
    };
}

/// Common set-up: the S-box (or its inverse, `{t}` pointing at it) in
/// `v16`–`v31`, the index vectors in `v4`–`v6`, the constants in `v7`,
/// `v8`.
macro_rules! prologue {
    () => {
        concat!(
            load_table!(),
            "ld1 {{v4.16b, v5.16b, v6.16b}}, [{ix}]\n",
            "movi v7.16b, #0x40\n",
            "movi v8.16b, #0x1b\n",
        )
    };
}

/// Encrypt `v0` in place under the `{nr}`-round schedule at `{rk}`
/// (`{k}`, `{c}` scratch; `v1`–`v3` scratch).
macro_rules! encrypt_v0 {
    () => {
        concat!(
            "mov {k}, {rk}\n",
            "ld1 {{v3.16b}}, [{k}], #16\n",
            "eor v0.16b, v0.16b, v3.16b\n",
            "sub {c:w}, {nr:w}, #1\n",
            "7:\n",
            "tbl v0.16b, {{v0.16b}}, v4.16b\n",
            lookup!(),
            mix_columns!(),
            "ld1 {{v3.16b}}, [{k}], #16\n",
            "eor v0.16b, v0.16b, v3.16b\n",
            "subs {c:w}, {c:w}, #1\n",
            "b.ne 7b\n",
            "tbl v0.16b, {{v0.16b}}, v4.16b\n",
            lookup!(),
            "ld1 {{v3.16b}}, [{k}]\n",
            "eor v0.16b, v1.16b, v3.16b\n",
        )
    };
}

/// Decrypt `v0` in place (the inverse S-box in `v16`–`v31`; `{k}`,
/// `{c}`, `{m}` scratch; `v1`–`v3` scratch).
macro_rules! decrypt_v0 {
    () => {
        concat!(
            "add {k}, {rk}, {nr}, lsl #4\n",
            "mov {m}, #-16\n",
            "ld1 {{v3.16b}}, [{k}], {m}\n",
            "eor v0.16b, v0.16b, v3.16b\n",
            "sub {c:w}, {nr:w}, #1\n",
            "7:\n",
            "tbl v0.16b, {{v0.16b}}, v6.16b\n",
            lookup!(),
            "ld1 {{v3.16b}}, [{k}], {m}\n",
            "eor v0.16b, v1.16b, v3.16b\n",
            // a ⊕ xtime²(a ⊕ rot2 a), then MixColumns.
            "rev32 v1.8h, v0.8h\n",
            "eor v1.16b, v1.16b, v0.16b\n",
            "ushr v2.16b, v1.16b, #6\n",
            "pmul v2.16b, v2.16b, v8.16b\n",
            "shl v1.16b, v1.16b, #2\n",
            "eor v1.16b, v1.16b, v2.16b\n",
            "eor v1.16b, v1.16b, v0.16b\n",
            mix_columns!(),
            "subs {c:w}, {c:w}, #1\n",
            "b.ne 7b\n",
            "tbl v0.16b, {{v0.16b}}, v6.16b\n",
            lookup!(),
            "ld1 {{v3.16b}}, [{k}]\n",
            "eor v0.16b, v1.16b, v3.16b\n",
        )
    };
}

/// `SubWord(w)` (FIPS 197 §5.2) through the register lookup.
fn sub_word(w: u32) -> u32 {
    let r: u32;
    // SAFETY: plain NEON (always present on aarch64); reads the 256-byte
    // S-box only.
    unsafe {
        neon_asm!(
            load_table!(),
            "dup v0.4s, {w:w}",
            "movi v7.16b, #0x40",
            lookup!(),
            "umov {r:w}, v1.s[0]",
            t = inout(reg) TABLES.sbox.as_ptr() => _,
            w = in(reg) w,
            r = lateout(reg) r,
        );
    }
    r
}

/// The FIPS 197 §5.2 key expansion: `4 (Nr + 1)` words, little-endian
/// (word `i` is bytes `4i..4i + 4` of the schedule), and `Nr`. `None`
/// for a key that is not 16, 24 or 32 bytes.
pub(crate) fn expand_key(key: &[u8]) -> Option<([u32; 60], usize)> {
    let (nk, nr) = match key.len() {
        16 => (4usize, 10usize),
        24 => (6, 12),
        32 => (8, 14),
        _ => return None,
    };
    let total = 4 * (nr + 1);
    let mut w = [0u32; 60];
    for (i, c) in key.chunks_exact(4).enumerate() {
        w[i] = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
    }
    let mut rcon = 1u32;
    for i in nk..total {
        let mut t = w[i - 1];
        if i % nk == 0 {
            // RotWord on a little-endian word is a rotate right by 8.
            t = sub_word(t.rotate_right(8)) ^ rcon;
            rcon = (rcon << 1) ^ (0x11b & 0u32.wrapping_sub(rcon >> 7));
        } else if nk > 6 && i % nk == 4 {
            t = sub_word(t);
        }
        w[i] = w[i - nk] ^ t;
    }
    Some((w, nr))
}

/// The round keys, 16 bytes each, in order.
#[repr(C, align(16))]
struct Sched([u8; 240]);

/// An expanded AES key for the NEON cipher (encryption and decryption
/// share it).
pub(crate) struct AesNeon {
    rk: Sched,
    nr: u32,
}

impl Drop for AesNeon {
    fn drop(&mut self) {
        self.rk.0.zeroize();
    }
}

impl core::fmt::Debug for AesNeon {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AesNeon")
            .field("rounds", &self.nr)
            .finish_non_exhaustive()
    }
}

/// Blocks per keystream / tweak batch.
const BATCH: usize = 16;

fn xor16(a: &mut [u8], b: &[u8]) {
    for (x, y) in a.iter_mut().zip(b.iter()) {
        *x ^= y;
    }
}

impl AesNeon {
    /// Expand a 16-, 24- or 32-byte key.
    pub(crate) fn new(key: &[u8]) -> Option<Self> {
        let (mut w, nr) = expand_key(key)?;
        let k = Self::from_words(&w, nr);
        w.zeroize();
        Some(k)
    }

    /// The schedule from expanded words ([`expand_key`]).
    pub(crate) fn from_words(w: &[u32; 60], nr: usize) -> Self {
        let mut rk = Sched([0u8; 240]);
        for (j, word) in w[..4 * (nr + 1)].iter().enumerate() {
            rk.0[4 * j..4 * j + 4].copy_from_slice(&word.to_le_bytes());
        }
        Self { rk, nr: nr as u32 }
    }

    /// Encrypt one block.
    pub(crate) fn encrypt_block(&self, b: &mut [u8; 16]) {
        self.encrypt_blocks(b);
    }

    /// ECB-encrypt whole blocks in place.
    pub(crate) fn encrypt_blocks(&self, data: &mut [u8]) {
        let n = data.len() / 16;
        if n == 0 {
            return;
        }
        // SAFETY: plain NEON; `data` holds `n` blocks, the schedule
        // `16 (nr + 1)` bytes, the tables 256 + 48.
        unsafe {
            neon_asm!(
                prologue!(),
                "2:",
                "ld1 {{v0.16b}}, [{p}]",
                encrypt_v0!(),
                "st1 {{v0.16b}}, [{p}], #16",
                "subs {n}, {n}, #1",
                "b.ne 2b",
                t = inout(reg) TABLES.sbox.as_ptr() => _,
                ix = in(reg) TABLES.idx.as_ptr(),
                rk = in(reg) self.rk.0.as_ptr(),
                nr = in(reg) self.nr as usize,
                p = inout(reg) data.as_mut_ptr() => _,
                n = inout(reg) n => _,
                k = out(reg) _,
                c = out(reg) _,
            );
        }
    }

    /// ECB-decrypt whole blocks in place.
    pub(crate) fn decrypt_blocks(&self, data: &mut [u8]) {
        let n = data.len() / 16;
        if n == 0 {
            return;
        }
        // SAFETY: as `encrypt_blocks`, with the inverse S-box.
        unsafe {
            neon_asm!(
                prologue!(),
                "2:",
                "ld1 {{v0.16b}}, [{p}]",
                decrypt_v0!(),
                "st1 {{v0.16b}}, [{p}], #16",
                "subs {n}, {n}, #1",
                "b.ne 2b",
                t = inout(reg) TABLES.inv.as_ptr() => _,
                ix = in(reg) TABLES.idx.as_ptr(),
                rk = in(reg) self.rk.0.as_ptr(),
                nr = in(reg) self.nr as usize,
                p = inout(reg) data.as_mut_ptr() => _,
                n = inout(reg) n => _,
                k = out(reg) _,
                c = out(reg) _,
                m = out(reg) _,
            );
        }
    }

    /// CBC-encrypt whole blocks in place; `iv` becomes the last
    /// ciphertext block.
    pub(crate) fn cbc_encrypt(&self, iv: &mut [u8; 16], data: &mut [u8]) {
        let n = data.len() / 16;
        if n == 0 {
            return;
        }
        // SAFETY: as `encrypt_blocks`; `iv` is 16 bytes.
        unsafe {
            neon_asm!(
                prologue!(),
                "ld1 {{v0.16b}}, [{iv}]",
                "2:",
                "ld1 {{v9.16b}}, [{p}]",
                "eor v0.16b, v0.16b, v9.16b",
                encrypt_v0!(),
                "st1 {{v0.16b}}, [{p}], #16",
                "subs {n}, {n}, #1",
                "b.ne 2b",
                "st1 {{v0.16b}}, [{iv}]",
                t = inout(reg) TABLES.sbox.as_ptr() => _,
                ix = in(reg) TABLES.idx.as_ptr(),
                rk = in(reg) self.rk.0.as_ptr(),
                nr = in(reg) self.nr as usize,
                iv = in(reg) iv.as_mut_ptr(),
                p = inout(reg) data.as_mut_ptr() => _,
                n = inout(reg) n => _,
                k = out(reg) _,
                c = out(reg) _,
            );
        }
    }

    /// CBC-decrypt whole blocks in place; `iv` becomes the last
    /// ciphertext block.
    pub(crate) fn cbc_decrypt(&self, iv: &mut [u8; 16], data: &mut [u8]) {
        let n = data.len() / 16;
        if n == 0 {
            return;
        }
        // SAFETY: as `decrypt_blocks`; `iv` is 16 bytes.
        unsafe {
            neon_asm!(
                prologue!(),
                "ld1 {{v10.16b}}, [{iv}]",
                "2:",
                "ld1 {{v0.16b}}, [{p}]",
                "mov v9.16b, v0.16b",
                decrypt_v0!(),
                "eor v0.16b, v0.16b, v10.16b",
                "mov v10.16b, v9.16b",
                "st1 {{v0.16b}}, [{p}], #16",
                "subs {n}, {n}, #1",
                "b.ne 2b",
                "st1 {{v10.16b}}, [{iv}]",
                t = inout(reg) TABLES.inv.as_ptr() => _,
                ix = in(reg) TABLES.idx.as_ptr(),
                rk = in(reg) self.rk.0.as_ptr(),
                nr = in(reg) self.nr as usize,
                iv = in(reg) iv.as_mut_ptr(),
                p = inout(reg) data.as_mut_ptr() => _,
                n = inout(reg) n => _,
                k = out(reg) _,
                c = out(reg) _,
                m = out(reg) _,
            );
        }
    }

    /// CBC-MAC over whole blocks: `state = E(state ⊕ block)` for each.
    pub(crate) fn cbcmac_blocks(&self, state: &mut [u8; 16], data: &[u8]) {
        let n = data.len() / 16;
        if n == 0 {
            return;
        }
        // SAFETY: as `encrypt_blocks`; `state` is 16 bytes; `data` holds
        // `n` blocks and is only read.
        unsafe {
            neon_asm!(
                prologue!(),
                "ld1 {{v0.16b}}, [{st}]",
                "2:",
                "ld1 {{v9.16b}}, [{p}], #16",
                "eor v0.16b, v0.16b, v9.16b",
                encrypt_v0!(),
                "subs {n}, {n}, #1",
                "b.ne 2b",
                "st1 {{v0.16b}}, [{st}]",
                t = inout(reg) TABLES.sbox.as_ptr() => _,
                ix = in(reg) TABLES.idx.as_ptr(),
                rk = in(reg) self.rk.0.as_ptr(),
                nr = in(reg) self.nr as usize,
                st = in(reg) state.as_mut_ptr(),
                p = inout(reg) data.as_ptr() => _,
                n = inout(reg) n => _,
                k = out(reg) _,
                c = out(reg) _,
            );
        }
    }

    /// XOR `data` (whole blocks, plus a partial one for CTR) with
    /// `E(blk(i))` for block index `i`, [`BATCH`] blocks per pass.
    fn keystream(&self, data: &mut [u8], mut blk: impl FnMut(usize) -> [u8; 16]) {
        let mut ks = [0u8; 16 * BATCH];
        for (g, chunk) in data.chunks_mut(16 * BATCH).enumerate() {
            let nb = chunk.len().div_ceil(16);
            for j in 0..nb {
                ks[16 * j..16 * j + 16].copy_from_slice(&blk(g * BATCH + j));
            }
            self.encrypt_blocks(&mut ks[..16 * nb]);
            xor16(chunk, &ks);
        }
        ks.zeroize();
    }
}

impl BlockCipher for AesNeon {
    fn encrypt_blocks(&self, data: &mut [u8]) {
        AesNeon::encrypt_blocks(self, data)
    }

    fn decrypt_blocks(&self, data: &mut [u8]) {
        AesNeon::decrypt_blocks(self, data)
    }

    fn cbc_encrypt(&self, iv: &mut [u8; 16], data: &mut [u8]) {
        AesNeon::cbc_encrypt(self, iv, data)
    }

    fn cbc_decrypt(&self, iv: &mut [u8; 16], data: &mut [u8]) {
        AesNeon::cbc_decrypt(self, iv, data)
    }

    fn ctr128(&self, ctr: &mut [u8; 16], data: &mut [u8]) {
        let c0 = u128::from_be_bytes(*ctr);
        self.keystream(data, |i| c0.wrapping_add(i as u128).to_be_bytes());
        *ctr = c0
            .wrapping_add(data.len().div_ceil(16) as u128)
            .to_be_bytes();
    }

    fn ctr32_blocks(&self, ctr: &mut [u8; 16], data: &mut [u8]) {
        let whole = data.len() & !15;
        let base = *ctr;
        let c0 = u32::from_be_bytes([ctr[12], ctr[13], ctr[14], ctr[15]]);
        self.keystream(&mut data[..whole], |i| {
            let mut b = base;
            b[12..].copy_from_slice(&c0.wrapping_add(i as u32).to_be_bytes());
            b
        });
        ctr[12..].copy_from_slice(&c0.wrapping_add((whole / 16) as u32).to_be_bytes());
    }

    fn xctr_blocks(&self, iv: &[u8; 16], i: &mut u64, data: &mut [u8]) {
        let whole = data.len() & !15;
        let i0 = *i;
        self.keystream(&mut data[..whole], |j| {
            let mut b = *iv;
            xor16(&mut b[..8], &i0.wrapping_add(j as u64).to_le_bytes());
            b
        });
        *i = i0.wrapping_add((whole / 16) as u64);
    }

    fn xts_blocks(&self, t: &mut [u8; 16], data: &mut [u8], decrypt: bool) {
        let whole = data.len() & !15;
        let mut tw = [0u8; 16 * BATCH];
        let mut cur = u128::from_le_bytes(*t);
        for chunk in data[..whole].chunks_mut(16 * BATCH) {
            let nb = chunk.len() / 16;
            for j in 0..nb {
                tw[16 * j..16 * j + 16].copy_from_slice(&cur.to_le_bytes());
                cur = (cur << 1) ^ (0u128.wrapping_sub(cur >> 127) & 0x87);
            }
            xor16(chunk, &tw);
            if decrypt {
                self.decrypt_blocks(chunk);
            } else {
                self.encrypt_blocks(chunk);
            }
            xor16(chunk, &tw);
        }
        *t = cur.to_le_bytes();
        tw.zeroize();
        cur.zeroize();
    }

    fn cbcmac_blocks(&self, state: &mut [u8; 16], data: &[u8]) {
        AesNeon::cbcmac_blocks(self, state, data)
    }
}
