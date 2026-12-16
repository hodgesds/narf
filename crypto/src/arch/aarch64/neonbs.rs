// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): arch/arm64/crypto/aes-neonbs-glue.c,
// arch/arm64/crypto/aes-neonbs-core.S (driver names, priority and mode
// set; this file is written from the papers below).
// Linux kernel credits: see LICENSES.md.

//! Bit-sliced AES on plain NEON, for cores without FEAT_AES (the
//! Cortex-A72 in the Raspberry Pi 4).
//!
//! Sources: E. Käsper and P. Schwabe, "Faster and Timing-Attack
//! Resistant AES-GCM", CHES 2009 (the eight-block bit-sliced layout,
//! ShiftRows and MixColumns as byte shuffles); J. Boyar and R. Peralta,
//! "A new combinational logic minimization technique with applications
//! to cryptology", SEA 2010 (the 115-gate S-box circuit); FIPS 197.
//!
//! **Layout.** Eight blocks are processed together. After a transpose of
//! each byte position's 8×8 bit matrix (three rounds of SWAPMOVE),
//! register `v(7 − j)` holds bit `j` of every byte: byte `i` of the
//! register carries that bit of state byte `i` for all eight blocks. Then
//!
//! - SubBytes is the Boyar–Peralta circuit on the eight registers (32
//!   AND, 83 XOR), without its four output NOTs: the S-box constant
//!   `0x63` is folded into round keys 1..=Nr, which works because
//!   ShiftRows, MixColumns and InvMixColumns map a constant state to
//!   itself;
//! - ShiftRows and the column rotations of MixColumns are `TBL`
//!   shuffles, the two-byte rotation a `REV32`;
//! - MixColumns is `xtime(a ⊕ rot1 a) ⊕ rot1 a ⊕ rot2(a ⊕ rot1 a)`;
//! - decryption uses InvSubBytes `= L⁻¹ ∘ S ∘ L⁻¹` (with `L` the linear
//!   part of the S-box affine map; the `0x05 = L⁻¹(0x63)` constant comes
//!   from the same folded keys) and InvMixColumns `= MixColumns ∘ (a ⊕
//!   xtime²(a ⊕ rot2 a))` (the factorisation in Daemen–Rijmen, "The
//!   Design of Rijndael", §4.1.3).
//!
//! The round keys are bit-sliced once at key setup: plane `j`, byte `i`
//! is `0xff` when bit `j` of round-key byte `i` is set. Key expansion
//! computes SubWord by inversion in GF(2⁸) (`x²⁵⁴`) with masked
//! arithmetic: no table, no secret-dependent branch.
//!
//! The round code was generated, register-allocated and checked against
//! a byte-level AES with an interpreter of the emitted instructions; the
//! `crypto/arm64` kernel tests compare it with the portable cipher.

use zeroize::Zeroize;

use super::modes::BlockCipher;

/// Shuffle indices: ShiftRows, the one-byte column rotation, and
/// InvShiftRows (loaded into `v29`–`v31`).
#[repr(C, align(16))]
struct Idx([u8; 48]);

static IDX: Idx = Idx([
    0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11, // ShiftRows
    1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12, // rot1
    0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3, // InvShiftRows
]);

/// `a·b` in GF(2⁸) modulo `x⁸ + x⁴ + x³ + x + 1`, without branches.
fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0u8;
    for _ in 0..8 {
        r ^= a & 0u8.wrapping_sub(b & 1);
        a = (a << 1) ^ (0x1b & 0u8.wrapping_sub(a >> 7));
        b >>= 1;
    }
    r
}

/// The AES S-box (FIPS 197 §5.1.1) computed, not looked up: `x²⁵⁴`
/// (the inverse, 0 for 0) then the affine map.
fn sbox(x: u8) -> u8 {
    let x2 = gmul(x, x);
    let x3 = gmul(x2, x);
    let x6 = gmul(x3, x3);
    let x7 = gmul(x6, x);
    let x14 = gmul(x7, x7);
    let x15 = gmul(x14, x);
    let x30 = gmul(x15, x15);
    let x60 = gmul(x30, x30);
    let x120 = gmul(x60, x60);
    let x240 = gmul(x120, x120);
    let i = gmul(x240, x14);
    i ^ i.rotate_left(1) ^ i.rotate_left(2) ^ i.rotate_left(3) ^ i.rotate_left(4) ^ 0x63
}

/// An expanded, bit-sliced AES key.
pub(crate) struct Bs {
    /// `Nr + 1` round keys of eight 16-byte planes (plane `j` at offset
    /// `16 j`), keys `1..=Nr` XORed with `0x63`.
    rk: [u8; 15 * 128],
    nr: u32,
}

impl Drop for Bs {
    fn drop(&mut self) {
        self.rk.zeroize();
    }
}

impl core::fmt::Debug for Bs {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("neonbs::Bs")
            .field("rounds", &self.nr)
            .finish_non_exhaustive()
    }
}

impl Bs {
    /// Expand a 16-, 24- or 32-byte key.
    pub(crate) fn new(key: &[u8]) -> Option<Self> {
        let (nk, nr) = match key.len() {
            16 => (4usize, 10usize),
            24 => (6, 12),
            32 => (8, 14),
            _ => return None,
        };
        let total = 4 * (nr + 1);
        let mut w = [[0u8; 4]; 60];
        for (i, c) in key.chunks_exact(4).enumerate() {
            w[i].copy_from_slice(c);
        }
        let mut rcon = 1u8;
        for i in nk..total {
            let mut t = w[i - 1];
            if i % nk == 0 {
                t = [sbox(t[1]) ^ rcon, sbox(t[2]), sbox(t[3]), sbox(t[0])];
                rcon = gmul(rcon, 2);
            } else if nk > 6 && i % nk == 4 {
                t = [sbox(t[0]), sbox(t[1]), sbox(t[2]), sbox(t[3])];
            }
            for b in 0..4 {
                w[i][b] = w[i - nk][b] ^ t[b];
            }
        }
        let mut bs = Self {
            rk: [0; 15 * 128],
            nr: nr as u32,
        };
        for r in 0..=nr {
            let fold = if r == 0 { 0 } else { 0x63 };
            for i in 0..16 {
                let k = w[4 * r + i / 4][i % 4] ^ fold;
                for j in 0..8 {
                    bs.rk[128 * r + 16 * j + i] = 0u8.wrapping_sub((k >> j) & 1);
                }
            }
        }
        w.zeroize();
        Some(bs)
    }

    /// Encrypt eight blocks in place.
    pub(crate) fn encrypt8(&self, blocks: &mut [u8; 128]) {
        // SAFETY: plain NEON (always present on aarch64); `blocks` is
        // 128 bytes, the schedule `128 (nr + 1)`, `IDX` 48.
        unsafe {
            neon_asm!(
                "ld1 {{v0.16b, v1.16b, v2.16b, v3.16b}}, [{p}]",
                "add {t}, {p}, #64",
                "ld1 {{v4.16b, v5.16b, v6.16b, v7.16b}}, [{t}]",
                "ld1 {{v29.16b, v30.16b, v31.16b}}, [{idx}]",
                "movi v8.16b, #0x55",
                "movi v9.16b, #0x33",
                "movi v10.16b, #0x0f",
                "ushr v11.2d, v1.2d, #1",
                "eor v11.16b, v11.16b, v0.16b",
                "and v11.16b, v11.16b, v8.16b",
                "eor v0.16b, v0.16b, v11.16b",
                "shl v11.2d, v11.2d, #1",
                "eor v1.16b, v1.16b, v11.16b",
                "ushr v11.2d, v3.2d, #1",
                "eor v11.16b, v11.16b, v2.16b",
                "and v11.16b, v11.16b, v8.16b",
                "eor v2.16b, v2.16b, v11.16b",
                "shl v11.2d, v11.2d, #1",
                "eor v3.16b, v3.16b, v11.16b",
                "ushr v11.2d, v5.2d, #1",
                "eor v11.16b, v11.16b, v4.16b",
                "and v11.16b, v11.16b, v8.16b",
                "eor v4.16b, v4.16b, v11.16b",
                "shl v11.2d, v11.2d, #1",
                "eor v5.16b, v5.16b, v11.16b",
                "ushr v11.2d, v7.2d, #1",
                "eor v11.16b, v11.16b, v6.16b",
                "and v11.16b, v11.16b, v8.16b",
                "eor v6.16b, v6.16b, v11.16b",
                "shl v11.2d, v11.2d, #1",
                "eor v7.16b, v7.16b, v11.16b",
                "ushr v11.2d, v2.2d, #2",
                "eor v11.16b, v11.16b, v0.16b",
                "and v11.16b, v11.16b, v9.16b",
                "eor v0.16b, v0.16b, v11.16b",
                "shl v11.2d, v11.2d, #2",
                "eor v2.16b, v2.16b, v11.16b",
                "ushr v11.2d, v3.2d, #2",
                "eor v11.16b, v11.16b, v1.16b",
                "and v11.16b, v11.16b, v9.16b",
                "eor v1.16b, v1.16b, v11.16b",
                "shl v11.2d, v11.2d, #2",
                "eor v3.16b, v3.16b, v11.16b",
                "ushr v11.2d, v6.2d, #2",
                "eor v11.16b, v11.16b, v4.16b",
                "and v11.16b, v11.16b, v9.16b",
                "eor v4.16b, v4.16b, v11.16b",
                "shl v11.2d, v11.2d, #2",
                "eor v6.16b, v6.16b, v11.16b",
                "ushr v11.2d, v7.2d, #2",
                "eor v11.16b, v11.16b, v5.16b",
                "and v11.16b, v11.16b, v9.16b",
                "eor v5.16b, v5.16b, v11.16b",
                "shl v11.2d, v11.2d, #2",
                "eor v7.16b, v7.16b, v11.16b",
                "ushr v11.2d, v4.2d, #4",
                "eor v11.16b, v11.16b, v0.16b",
                "and v11.16b, v11.16b, v10.16b",
                "eor v0.16b, v0.16b, v11.16b",
                "shl v11.2d, v11.2d, #4",
                "eor v4.16b, v4.16b, v11.16b",
                "ushr v11.2d, v5.2d, #4",
                "eor v11.16b, v11.16b, v1.16b",
                "and v11.16b, v11.16b, v10.16b",
                "eor v1.16b, v1.16b, v11.16b",
                "shl v11.2d, v11.2d, #4",
                "eor v5.16b, v5.16b, v11.16b",
                "ushr v11.2d, v6.2d, #4",
                "eor v11.16b, v11.16b, v2.16b",
                "and v11.16b, v11.16b, v10.16b",
                "eor v2.16b, v2.16b, v11.16b",
                "shl v11.2d, v11.2d, #4",
                "eor v6.16b, v6.16b, v11.16b",
                "ushr v11.2d, v7.2d, #4",
                "eor v11.16b, v11.16b, v3.16b",
                "and v11.16b, v11.16b, v10.16b",
                "eor v3.16b, v3.16b, v11.16b",
                "shl v11.2d, v11.2d, #4",
                "eor v7.16b, v7.16b, v11.16b",
                "ldr q8, [{rk}, #0]",
                "eor v7.16b, v7.16b, v8.16b",
                "ldr q8, [{rk}, #16]",
                "eor v6.16b, v6.16b, v8.16b",
                "ldr q8, [{rk}, #32]",
                "eor v5.16b, v5.16b, v8.16b",
                "ldr q8, [{rk}, #48]",
                "eor v4.16b, v4.16b, v8.16b",
                "ldr q8, [{rk}, #64]",
                "eor v3.16b, v3.16b, v8.16b",
                "ldr q8, [{rk}, #80]",
                "eor v2.16b, v2.16b, v8.16b",
                "ldr q8, [{rk}, #96]",
                "eor v1.16b, v1.16b, v8.16b",
                "ldr q8, [{rk}, #112]",
                "eor v0.16b, v0.16b, v8.16b",
                "add {rk}, {rk}, #128",
                "sub {n}, {nr}, #1",
                "2:",
                "eor v28.16b, v3.16b, v5.16b",
                "eor v27.16b, v0.16b, v6.16b",
                "eor v26.16b, v0.16b, v3.16b",
                "eor v25.16b, v0.16b, v5.16b",
                "eor v24.16b, v1.16b, v2.16b",
                "eor v23.16b, v24.16b, v7.16b",
                "eor v22.16b, v23.16b, v3.16b",
                "eor v21.16b, v27.16b, v28.16b",
                "eor v20.16b, v23.16b, v0.16b",
                "eor v19.16b, v23.16b, v6.16b",
                "eor v18.16b, v19.16b, v25.16b",
                "eor v17.16b, v4.16b, v21.16b",
                "eor v16.16b, v17.16b, v5.16b",
                "eor v17.16b, v17.16b, v1.16b",
                "eor v15.16b, v16.16b, v7.16b",
                "eor v14.16b, v16.16b, v24.16b",
                "eor v13.16b, v17.16b, v26.16b",
                "eor v12.16b, v7.16b, v13.16b",
                "eor v11.16b, v14.16b, v13.16b",
                "eor v10.16b, v14.16b, v25.16b",
                "eor v24.16b, v24.16b, v13.16b",
                "eor v9.16b, v27.16b, v24.16b",
                "eor v8.16b, v0.16b, v24.16b",
                "and v0.16b, v21.16b, v16.16b",
                "and v1.16b, v18.16b, v15.16b",
                "eor v1.16b, v1.16b, v0.16b",
                "and v5.16b, v22.16b, v7.16b",
                "eor v5.16b, v5.16b, v0.16b",
                "and v0.16b, v27.16b, v24.16b",
                "and v4.16b, v19.16b, v23.16b",
                "eor v4.16b, v4.16b, v0.16b",
                "and v6.16b, v20.16b, v12.16b",
                "eor v0.16b, v6.16b, v0.16b",
                "and v6.16b, v26.16b, v13.16b",
                "and v3.16b, v28.16b, v11.16b",
                "eor v3.16b, v3.16b, v6.16b",
                "and v2.16b, v25.16b, v14.16b",
                "eor v2.16b, v2.16b, v6.16b",
                "eor v1.16b, v1.16b, v3.16b",
                "eor v5.16b, v5.16b, v2.16b",
                "eor v3.16b, v4.16b, v3.16b",
                "eor v2.16b, v0.16b, v2.16b",
                "eor v17.16b, v1.16b, v17.16b",
                "eor v10.16b, v5.16b, v10.16b",
                "eor v9.16b, v3.16b, v9.16b",
                "eor v8.16b, v2.16b, v8.16b",
                "eor v2.16b, v17.16b, v10.16b",
                "and v17.16b, v17.16b, v9.16b",
                "eor v3.16b, v8.16b, v17.16b",
                "and v5.16b, v2.16b, v3.16b",
                "eor v5.16b, v5.16b, v10.16b",
                "eor v1.16b, v9.16b, v8.16b",
                "eor v17.16b, v10.16b, v17.16b",
                "and v17.16b, v17.16b, v1.16b",
                "eor v17.16b, v17.16b, v8.16b",
                "eor v9.16b, v9.16b, v17.16b",
                "eor v10.16b, v3.16b, v17.16b",
                "and v8.16b, v8.16b, v10.16b",
                "eor v9.16b, v8.16b, v9.16b",
                "eor v8.16b, v3.16b, v8.16b",
                "and v8.16b, v5.16b, v8.16b",
                "eor v8.16b, v2.16b, v8.16b",
                "eor v10.16b, v8.16b, v9.16b",
                "eor v2.16b, v5.16b, v17.16b",
                "eor v3.16b, v5.16b, v8.16b",
                "eor v1.16b, v17.16b, v9.16b",
                "eor v0.16b, v2.16b, v10.16b",
                "and v16.16b, v1.16b, v16.16b",
                "and v15.16b, v9.16b, v15.16b",
                "and v7.16b, v17.16b, v7.16b",
                "and v24.16b, v3.16b, v24.16b",
                "and v23.16b, v8.16b, v23.16b",
                "and v12.16b, v5.16b, v12.16b",
                "and v13.16b, v2.16b, v13.16b",
                "and v11.16b, v0.16b, v11.16b",
                "and v14.16b, v10.16b, v14.16b",
                "and v21.16b, v1.16b, v21.16b",
                "and v9.16b, v9.16b, v18.16b",
                "and v22.16b, v17.16b, v22.16b",
                "and v27.16b, v3.16b, v27.16b",
                "and v8.16b, v8.16b, v19.16b",
                "and v20.16b, v5.16b, v20.16b",
                "and v26.16b, v2.16b, v26.16b",
                "and v28.16b, v0.16b, v28.16b",
                "and v25.16b, v10.16b, v25.16b",
                "eor v26.16b, v26.16b, v28.16b",
                "eor v22.16b, v9.16b, v22.16b",
                "eor v8.16b, v12.16b, v8.16b",
                "eor v9.16b, v21.16b, v9.16b",
                "eor v21.16b, v7.16b, v27.16b",
                "eor v12.16b, v7.16b, v12.16b",
                "eor v14.16b, v11.16b, v14.16b",
                "eor v16.16b, v16.16b, v24.16b",
                "eor v13.16b, v13.16b, v11.16b",
                "eor v25.16b, v28.16b, v25.16b",
                "eor v27.16b, v27.16b, v8.16b",
                "eor v21.16b, v21.16b, v16.16b",
                "eor v28.16b, v23.16b, v26.16b",
                "eor v24.16b, v24.16b, v13.16b",
                "eor v26.16b, v26.16b, v21.16b",
                "eor v20.16b, v20.16b, v21.16b",
                "eor v14.16b, v14.16b, v28.16b",
                "eor v28.16b, v9.16b, v28.16b",
                "eor v23.16b, v23.16b, v24.16b",
                "eor v20.16b, v20.16b, v14.16b",
                "eor v15.16b, v15.16b, v28.16b",
                "eor v28.16b, v24.16b, v28.16b",
                "eor v27.16b, v27.16b, v14.16b",
                "eor v26.16b, v8.16b, v26.16b",
                "eor v8.16b, v23.16b, v20.16b",
                "eor v16.16b, v16.16b, v15.16b",
                "eor v12.16b, v12.16b, v15.16b",
                "eor v22.16b, v22.16b, v20.16b",
                "eor v23.16b, v23.16b, v16.16b",
                "eor v25.16b, v25.16b, v8.16b",
                "tbl v26.16b, {{v26.16b}}, v29.16b",
                "tbl v27.16b, {{v27.16b}}, v29.16b",
                "tbl v22.16b, {{v22.16b}}, v29.16b",
                "tbl v12.16b, {{v12.16b}}, v29.16b",
                "tbl v16.16b, {{v16.16b}}, v29.16b",
                "tbl v25.16b, {{v25.16b}}, v29.16b",
                "tbl v23.16b, {{v23.16b}}, v29.16b",
                "tbl v28.16b, {{v28.16b}}, v29.16b",
                "tbl v8.16b, {{v26.16b}}, v30.16b",
                "tbl v20.16b, {{v27.16b}}, v30.16b",
                "tbl v15.16b, {{v22.16b}}, v30.16b",
                "tbl v14.16b, {{v12.16b}}, v30.16b",
                "tbl v24.16b, {{v16.16b}}, v30.16b",
                "tbl v9.16b, {{v25.16b}}, v30.16b",
                "tbl v21.16b, {{v23.16b}}, v30.16b",
                "tbl v13.16b, {{v28.16b}}, v30.16b",
                "eor v26.16b, v26.16b, v8.16b",
                "eor v27.16b, v27.16b, v20.16b",
                "eor v22.16b, v22.16b, v15.16b",
                "eor v12.16b, v12.16b, v14.16b",
                "eor v16.16b, v16.16b, v24.16b",
                "eor v25.16b, v25.16b, v9.16b",
                "eor v23.16b, v23.16b, v21.16b",
                "eor v28.16b, v28.16b, v13.16b",
                "rev32 v11.8h, v26.8h",
                "rev32 v10.8h, v27.8h",
                "rev32 v19.8h, v22.8h",
                "rev32 v17.8h, v12.8h",
                "rev32 v18.8h, v16.8h",
                "rev32 v7.8h, v25.8h",
                "rev32 v0.8h, v23.8h",
                "rev32 v2.8h, v28.8h",
                "eor v26.16b, v26.16b, v28.16b",
                "eor v22.16b, v22.16b, v28.16b",
                "eor v12.16b, v12.16b, v28.16b",
                "eor v28.16b, v28.16b, v8.16b",
                "eor v28.16b, v28.16b, v11.16b",
                "eor v26.16b, v26.16b, v20.16b",
                "eor v26.16b, v26.16b, v10.16b",
                "eor v27.16b, v27.16b, v15.16b",
                "eor v27.16b, v27.16b, v19.16b",
                "eor v14.16b, v22.16b, v14.16b",
                "eor v17.16b, v14.16b, v17.16b",
                "eor v12.16b, v12.16b, v24.16b",
                "eor v12.16b, v12.16b, v18.16b",
                "eor v16.16b, v16.16b, v9.16b",
                "eor v16.16b, v16.16b, v7.16b",
                "eor v21.16b, v25.16b, v21.16b",
                "eor v21.16b, v21.16b, v0.16b",
                "eor v23.16b, v23.16b, v13.16b",
                "eor v23.16b, v23.16b, v2.16b",
                "ldr q13, [{rk}, #0]",
                "ldr q25, [{rk}, #16]",
                "ldr q9, [{rk}, #32]",
                "ldr q18, [{rk}, #48]",
                "ldr q24, [{rk}, #64]",
                "ldr q14, [{rk}, #80]",
                "ldr q22, [{rk}, #96]",
                "ldr q19, [{rk}, #112]",
                "eor v7.16b, v28.16b, v13.16b",
                "eor v6.16b, v26.16b, v25.16b",
                "eor v5.16b, v27.16b, v9.16b",
                "eor v4.16b, v17.16b, v18.16b",
                "eor v3.16b, v12.16b, v24.16b",
                "eor v2.16b, v16.16b, v14.16b",
                "eor v1.16b, v21.16b, v22.16b",
                "eor v0.16b, v23.16b, v19.16b",
                "add {rk}, {rk}, #128",
                "subs {n}, {n}, #1",
                "b.ne 2b",
                "eor v28.16b, v3.16b, v5.16b",
                "eor v27.16b, v0.16b, v6.16b",
                "eor v26.16b, v0.16b, v3.16b",
                "eor v25.16b, v0.16b, v5.16b",
                "eor v24.16b, v1.16b, v2.16b",
                "eor v23.16b, v24.16b, v7.16b",
                "eor v22.16b, v23.16b, v3.16b",
                "eor v21.16b, v27.16b, v28.16b",
                "eor v20.16b, v23.16b, v0.16b",
                "eor v19.16b, v23.16b, v6.16b",
                "eor v18.16b, v19.16b, v25.16b",
                "eor v17.16b, v4.16b, v21.16b",
                "eor v16.16b, v17.16b, v5.16b",
                "eor v17.16b, v17.16b, v1.16b",
                "eor v15.16b, v16.16b, v7.16b",
                "eor v14.16b, v16.16b, v24.16b",
                "eor v13.16b, v17.16b, v26.16b",
                "eor v12.16b, v7.16b, v13.16b",
                "eor v11.16b, v14.16b, v13.16b",
                "eor v10.16b, v14.16b, v25.16b",
                "eor v24.16b, v24.16b, v13.16b",
                "eor v9.16b, v27.16b, v24.16b",
                "eor v8.16b, v0.16b, v24.16b",
                "and v0.16b, v21.16b, v16.16b",
                "and v1.16b, v18.16b, v15.16b",
                "eor v1.16b, v1.16b, v0.16b",
                "and v5.16b, v22.16b, v7.16b",
                "eor v5.16b, v5.16b, v0.16b",
                "and v0.16b, v27.16b, v24.16b",
                "and v4.16b, v19.16b, v23.16b",
                "eor v4.16b, v4.16b, v0.16b",
                "and v6.16b, v20.16b, v12.16b",
                "eor v0.16b, v6.16b, v0.16b",
                "and v6.16b, v26.16b, v13.16b",
                "and v3.16b, v28.16b, v11.16b",
                "eor v3.16b, v3.16b, v6.16b",
                "and v2.16b, v25.16b, v14.16b",
                "eor v2.16b, v2.16b, v6.16b",
                "eor v1.16b, v1.16b, v3.16b",
                "eor v5.16b, v5.16b, v2.16b",
                "eor v3.16b, v4.16b, v3.16b",
                "eor v2.16b, v0.16b, v2.16b",
                "eor v17.16b, v1.16b, v17.16b",
                "eor v10.16b, v5.16b, v10.16b",
                "eor v9.16b, v3.16b, v9.16b",
                "eor v8.16b, v2.16b, v8.16b",
                "eor v2.16b, v17.16b, v10.16b",
                "and v17.16b, v17.16b, v9.16b",
                "eor v3.16b, v8.16b, v17.16b",
                "and v5.16b, v2.16b, v3.16b",
                "eor v5.16b, v5.16b, v10.16b",
                "eor v1.16b, v9.16b, v8.16b",
                "eor v17.16b, v10.16b, v17.16b",
                "and v17.16b, v17.16b, v1.16b",
                "eor v17.16b, v17.16b, v8.16b",
                "eor v9.16b, v9.16b, v17.16b",
                "eor v10.16b, v3.16b, v17.16b",
                "and v8.16b, v8.16b, v10.16b",
                "eor v9.16b, v8.16b, v9.16b",
                "eor v8.16b, v3.16b, v8.16b",
                "and v8.16b, v5.16b, v8.16b",
                "eor v8.16b, v2.16b, v8.16b",
                "eor v10.16b, v8.16b, v9.16b",
                "eor v2.16b, v5.16b, v17.16b",
                "eor v3.16b, v5.16b, v8.16b",
                "eor v1.16b, v17.16b, v9.16b",
                "eor v0.16b, v2.16b, v10.16b",
                "and v16.16b, v1.16b, v16.16b",
                "and v15.16b, v9.16b, v15.16b",
                "and v7.16b, v17.16b, v7.16b",
                "and v24.16b, v3.16b, v24.16b",
                "and v23.16b, v8.16b, v23.16b",
                "and v12.16b, v5.16b, v12.16b",
                "and v13.16b, v2.16b, v13.16b",
                "and v11.16b, v0.16b, v11.16b",
                "and v14.16b, v10.16b, v14.16b",
                "and v21.16b, v1.16b, v21.16b",
                "and v9.16b, v9.16b, v18.16b",
                "and v22.16b, v17.16b, v22.16b",
                "and v27.16b, v3.16b, v27.16b",
                "and v8.16b, v8.16b, v19.16b",
                "and v20.16b, v5.16b, v20.16b",
                "and v26.16b, v2.16b, v26.16b",
                "and v28.16b, v0.16b, v28.16b",
                "and v25.16b, v10.16b, v25.16b",
                "eor v26.16b, v26.16b, v28.16b",
                "eor v22.16b, v9.16b, v22.16b",
                "eor v8.16b, v12.16b, v8.16b",
                "eor v9.16b, v21.16b, v9.16b",
                "eor v21.16b, v7.16b, v27.16b",
                "eor v12.16b, v7.16b, v12.16b",
                "eor v14.16b, v11.16b, v14.16b",
                "eor v16.16b, v16.16b, v24.16b",
                "eor v13.16b, v13.16b, v11.16b",
                "eor v25.16b, v28.16b, v25.16b",
                "eor v27.16b, v27.16b, v8.16b",
                "eor v21.16b, v21.16b, v16.16b",
                "eor v28.16b, v23.16b, v26.16b",
                "eor v24.16b, v24.16b, v13.16b",
                "eor v26.16b, v26.16b, v21.16b",
                "eor v20.16b, v20.16b, v21.16b",
                "eor v14.16b, v14.16b, v28.16b",
                "eor v28.16b, v9.16b, v28.16b",
                "eor v23.16b, v23.16b, v24.16b",
                "eor v20.16b, v20.16b, v14.16b",
                "eor v15.16b, v15.16b, v28.16b",
                "eor v28.16b, v24.16b, v28.16b",
                "eor v27.16b, v27.16b, v14.16b",
                "eor v26.16b, v8.16b, v26.16b",
                "eor v8.16b, v23.16b, v20.16b",
                "eor v16.16b, v16.16b, v15.16b",
                "eor v12.16b, v12.16b, v15.16b",
                "eor v22.16b, v22.16b, v20.16b",
                "eor v23.16b, v23.16b, v16.16b",
                "eor v25.16b, v25.16b, v8.16b",
                "tbl v26.16b, {{v26.16b}}, v29.16b",
                "tbl v27.16b, {{v27.16b}}, v29.16b",
                "tbl v22.16b, {{v22.16b}}, v29.16b",
                "tbl v12.16b, {{v12.16b}}, v29.16b",
                "tbl v16.16b, {{v16.16b}}, v29.16b",
                "tbl v25.16b, {{v25.16b}}, v29.16b",
                "tbl v23.16b, {{v23.16b}}, v29.16b",
                "tbl v28.16b, {{v28.16b}}, v29.16b",
                "ldr q8, [{rk}, #0]",
                "ldr q20, [{rk}, #16]",
                "ldr q15, [{rk}, #32]",
                "ldr q14, [{rk}, #48]",
                "ldr q24, [{rk}, #64]",
                "ldr q9, [{rk}, #80]",
                "ldr q21, [{rk}, #96]",
                "ldr q13, [{rk}, #112]",
                "eor v7.16b, v26.16b, v8.16b",
                "eor v6.16b, v27.16b, v20.16b",
                "eor v5.16b, v22.16b, v15.16b",
                "eor v4.16b, v12.16b, v14.16b",
                "eor v3.16b, v16.16b, v24.16b",
                "eor v2.16b, v25.16b, v9.16b",
                "eor v1.16b, v23.16b, v21.16b",
                "eor v0.16b, v28.16b, v13.16b",
                "movi v8.16b, #0x55",
                "movi v9.16b, #0x33",
                "movi v10.16b, #0x0f",
                "ushr v11.2d, v7.2d, #4",
                "eor v11.16b, v11.16b, v3.16b",
                "and v11.16b, v11.16b, v10.16b",
                "eor v3.16b, v3.16b, v11.16b",
                "shl v11.2d, v11.2d, #4",
                "eor v7.16b, v7.16b, v11.16b",
                "ushr v11.2d, v6.2d, #4",
                "eor v11.16b, v11.16b, v2.16b",
                "and v11.16b, v11.16b, v10.16b",
                "eor v2.16b, v2.16b, v11.16b",
                "shl v11.2d, v11.2d, #4",
                "eor v6.16b, v6.16b, v11.16b",
                "ushr v11.2d, v5.2d, #4",
                "eor v11.16b, v11.16b, v1.16b",
                "and v11.16b, v11.16b, v10.16b",
                "eor v1.16b, v1.16b, v11.16b",
                "shl v11.2d, v11.2d, #4",
                "eor v5.16b, v5.16b, v11.16b",
                "ushr v11.2d, v4.2d, #4",
                "eor v11.16b, v11.16b, v0.16b",
                "and v11.16b, v11.16b, v10.16b",
                "eor v0.16b, v0.16b, v11.16b",
                "shl v11.2d, v11.2d, #4",
                "eor v4.16b, v4.16b, v11.16b",
                "ushr v11.2d, v7.2d, #2",
                "eor v11.16b, v11.16b, v5.16b",
                "and v11.16b, v11.16b, v9.16b",
                "eor v5.16b, v5.16b, v11.16b",
                "shl v11.2d, v11.2d, #2",
                "eor v7.16b, v7.16b, v11.16b",
                "ushr v11.2d, v6.2d, #2",
                "eor v11.16b, v11.16b, v4.16b",
                "and v11.16b, v11.16b, v9.16b",
                "eor v4.16b, v4.16b, v11.16b",
                "shl v11.2d, v11.2d, #2",
                "eor v6.16b, v6.16b, v11.16b",
                "ushr v11.2d, v3.2d, #2",
                "eor v11.16b, v11.16b, v1.16b",
                "and v11.16b, v11.16b, v9.16b",
                "eor v1.16b, v1.16b, v11.16b",
                "shl v11.2d, v11.2d, #2",
                "eor v3.16b, v3.16b, v11.16b",
                "ushr v11.2d, v2.2d, #2",
                "eor v11.16b, v11.16b, v0.16b",
                "and v11.16b, v11.16b, v9.16b",
                "eor v0.16b, v0.16b, v11.16b",
                "shl v11.2d, v11.2d, #2",
                "eor v2.16b, v2.16b, v11.16b",
                "ushr v11.2d, v7.2d, #1",
                "eor v11.16b, v11.16b, v6.16b",
                "and v11.16b, v11.16b, v8.16b",
                "eor v6.16b, v6.16b, v11.16b",
                "shl v11.2d, v11.2d, #1",
                "eor v7.16b, v7.16b, v11.16b",
                "ushr v11.2d, v5.2d, #1",
                "eor v11.16b, v11.16b, v4.16b",
                "and v11.16b, v11.16b, v8.16b",
                "eor v4.16b, v4.16b, v11.16b",
                "shl v11.2d, v11.2d, #1",
                "eor v5.16b, v5.16b, v11.16b",
                "ushr v11.2d, v3.2d, #1",
                "eor v11.16b, v11.16b, v2.16b",
                "and v11.16b, v11.16b, v8.16b",
                "eor v2.16b, v2.16b, v11.16b",
                "shl v11.2d, v11.2d, #1",
                "eor v3.16b, v3.16b, v11.16b",
                "ushr v11.2d, v1.2d, #1",
                "eor v11.16b, v11.16b, v0.16b",
                "and v11.16b, v11.16b, v8.16b",
                "eor v0.16b, v0.16b, v11.16b",
                "shl v11.2d, v11.2d, #1",
                "eor v1.16b, v1.16b, v11.16b",
                "st1 {{v0.16b, v1.16b, v2.16b, v3.16b}}, [{p}]",
                "st1 {{v4.16b, v5.16b, v6.16b, v7.16b}}, [{t}]",
                p = in(reg) blocks.as_mut_ptr(),
                rk = inout(reg) self.rk.as_ptr() => _,
                nr = in(reg) u64::from(self.nr),
                idx = in(reg) IDX.0.as_ptr(),
                n = out(reg) _,
                t = out(reg) _,
            );
        }
    }

    /// Decrypt eight blocks in place.
    pub(crate) fn decrypt8(&self, blocks: &mut [u8; 128]) {
        // SAFETY: as `encrypt8`; `rk` starts at round key `nr` and walks
        // down to round key 0.
        unsafe {
            neon_asm!(
                "ld1 {{v0.16b, v1.16b, v2.16b, v3.16b}}, [{p}]",
                "add {t}, {p}, #64",
                "ld1 {{v4.16b, v5.16b, v6.16b, v7.16b}}, [{t}]",
                "ld1 {{v29.16b, v30.16b, v31.16b}}, [{idx}]",
                "movi v8.16b, #0x55",
                "movi v9.16b, #0x33",
                "movi v10.16b, #0x0f",
                "ushr v11.2d, v1.2d, #1",
                "eor v11.16b, v11.16b, v0.16b",
                "and v11.16b, v11.16b, v8.16b",
                "eor v0.16b, v0.16b, v11.16b",
                "shl v11.2d, v11.2d, #1",
                "eor v1.16b, v1.16b, v11.16b",
                "ushr v11.2d, v3.2d, #1",
                "eor v11.16b, v11.16b, v2.16b",
                "and v11.16b, v11.16b, v8.16b",
                "eor v2.16b, v2.16b, v11.16b",
                "shl v11.2d, v11.2d, #1",
                "eor v3.16b, v3.16b, v11.16b",
                "ushr v11.2d, v5.2d, #1",
                "eor v11.16b, v11.16b, v4.16b",
                "and v11.16b, v11.16b, v8.16b",
                "eor v4.16b, v4.16b, v11.16b",
                "shl v11.2d, v11.2d, #1",
                "eor v5.16b, v5.16b, v11.16b",
                "ushr v11.2d, v7.2d, #1",
                "eor v11.16b, v11.16b, v6.16b",
                "and v11.16b, v11.16b, v8.16b",
                "eor v6.16b, v6.16b, v11.16b",
                "shl v11.2d, v11.2d, #1",
                "eor v7.16b, v7.16b, v11.16b",
                "ushr v11.2d, v2.2d, #2",
                "eor v11.16b, v11.16b, v0.16b",
                "and v11.16b, v11.16b, v9.16b",
                "eor v0.16b, v0.16b, v11.16b",
                "shl v11.2d, v11.2d, #2",
                "eor v2.16b, v2.16b, v11.16b",
                "ushr v11.2d, v3.2d, #2",
                "eor v11.16b, v11.16b, v1.16b",
                "and v11.16b, v11.16b, v9.16b",
                "eor v1.16b, v1.16b, v11.16b",
                "shl v11.2d, v11.2d, #2",
                "eor v3.16b, v3.16b, v11.16b",
                "ushr v11.2d, v6.2d, #2",
                "eor v11.16b, v11.16b, v4.16b",
                "and v11.16b, v11.16b, v9.16b",
                "eor v4.16b, v4.16b, v11.16b",
                "shl v11.2d, v11.2d, #2",
                "eor v6.16b, v6.16b, v11.16b",
                "ushr v11.2d, v7.2d, #2",
                "eor v11.16b, v11.16b, v5.16b",
                "and v11.16b, v11.16b, v9.16b",
                "eor v5.16b, v5.16b, v11.16b",
                "shl v11.2d, v11.2d, #2",
                "eor v7.16b, v7.16b, v11.16b",
                "ushr v11.2d, v4.2d, #4",
                "eor v11.16b, v11.16b, v0.16b",
                "and v11.16b, v11.16b, v10.16b",
                "eor v0.16b, v0.16b, v11.16b",
                "shl v11.2d, v11.2d, #4",
                "eor v4.16b, v4.16b, v11.16b",
                "ushr v11.2d, v5.2d, #4",
                "eor v11.16b, v11.16b, v1.16b",
                "and v11.16b, v11.16b, v10.16b",
                "eor v1.16b, v1.16b, v11.16b",
                "shl v11.2d, v11.2d, #4",
                "eor v5.16b, v5.16b, v11.16b",
                "ushr v11.2d, v6.2d, #4",
                "eor v11.16b, v11.16b, v2.16b",
                "and v11.16b, v11.16b, v10.16b",
                "eor v2.16b, v2.16b, v11.16b",
                "shl v11.2d, v11.2d, #4",
                "eor v6.16b, v6.16b, v11.16b",
                "ushr v11.2d, v7.2d, #4",
                "eor v11.16b, v11.16b, v3.16b",
                "and v11.16b, v11.16b, v10.16b",
                "eor v3.16b, v3.16b, v11.16b",
                "shl v11.2d, v11.2d, #4",
                "eor v7.16b, v7.16b, v11.16b",
                "ldr q8, [{rk}, #0]",
                "eor v7.16b, v7.16b, v8.16b",
                "ldr q8, [{rk}, #16]",
                "eor v6.16b, v6.16b, v8.16b",
                "ldr q8, [{rk}, #32]",
                "eor v5.16b, v5.16b, v8.16b",
                "ldr q8, [{rk}, #48]",
                "eor v4.16b, v4.16b, v8.16b",
                "ldr q8, [{rk}, #64]",
                "eor v3.16b, v3.16b, v8.16b",
                "ldr q8, [{rk}, #80]",
                "eor v2.16b, v2.16b, v8.16b",
                "ldr q8, [{rk}, #96]",
                "eor v1.16b, v1.16b, v8.16b",
                "ldr q8, [{rk}, #112]",
                "eor v0.16b, v0.16b, v8.16b",
                "sub {rk}, {rk}, #128",
                "sub {n}, {nr}, #1",
                "2:",
                "tbl v28.16b, {{v7.16b}}, v31.16b",
                "tbl v27.16b, {{v6.16b}}, v31.16b",
                "tbl v26.16b, {{v5.16b}}, v31.16b",
                "tbl v25.16b, {{v4.16b}}, v31.16b",
                "tbl v24.16b, {{v3.16b}}, v31.16b",
                "tbl v23.16b, {{v2.16b}}, v31.16b",
                "tbl v22.16b, {{v1.16b}}, v31.16b",
                "tbl v21.16b, {{v0.16b}}, v31.16b",
                "eor v20.16b, v21.16b, v23.16b",
                "eor v20.16b, v20.16b, v26.16b",
                "eor v19.16b, v28.16b, v22.16b",
                "eor v19.16b, v19.16b, v25.16b",
                "eor v18.16b, v27.16b, v21.16b",
                "eor v18.16b, v18.16b, v24.16b",
                "eor v17.16b, v26.16b, v28.16b",
                "eor v17.16b, v17.16b, v23.16b",
                "eor v16.16b, v25.16b, v27.16b",
                "eor v16.16b, v16.16b, v22.16b",
                "eor v26.16b, v24.16b, v26.16b",
                "eor v26.16b, v26.16b, v21.16b",
                "eor v25.16b, v23.16b, v25.16b",
                "eor v25.16b, v25.16b, v28.16b",
                "eor v22.16b, v22.16b, v24.16b",
                "eor v27.16b, v22.16b, v27.16b",
                "eor v22.16b, v16.16b, v18.16b",
                "eor v24.16b, v27.16b, v19.16b",
                "eor v28.16b, v27.16b, v16.16b",
                "eor v23.16b, v27.16b, v18.16b",
                "eor v26.16b, v25.16b, v26.16b",
                "eor v21.16b, v26.16b, v20.16b",
                "eor v16.16b, v21.16b, v16.16b",
                "eor v15.16b, v24.16b, v22.16b",
                "eor v14.16b, v21.16b, v27.16b",
                "eor v19.16b, v21.16b, v19.16b",
                "eor v13.16b, v19.16b, v23.16b",
                "eor v17.16b, v17.16b, v15.16b",
                "eor v18.16b, v17.16b, v18.16b",
                "eor v17.16b, v17.16b, v25.16b",
                "eor v25.16b, v18.16b, v20.16b",
                "eor v12.16b, v18.16b, v26.16b",
                "eor v11.16b, v17.16b, v28.16b",
                "eor v10.16b, v20.16b, v11.16b",
                "eor v9.16b, v12.16b, v11.16b",
                "eor v8.16b, v12.16b, v23.16b",
                "eor v26.16b, v26.16b, v11.16b",
                "eor v0.16b, v24.16b, v26.16b",
                "eor v27.16b, v27.16b, v26.16b",
                "and v1.16b, v15.16b, v18.16b",
                "and v2.16b, v13.16b, v25.16b",
                "eor v2.16b, v2.16b, v1.16b",
                "and v3.16b, v16.16b, v20.16b",
                "eor v3.16b, v3.16b, v1.16b",
                "and v1.16b, v24.16b, v26.16b",
                "and v4.16b, v19.16b, v21.16b",
                "eor v4.16b, v4.16b, v1.16b",
                "and v5.16b, v14.16b, v10.16b",
                "eor v5.16b, v5.16b, v1.16b",
                "and v1.16b, v28.16b, v11.16b",
                "and v6.16b, v22.16b, v9.16b",
                "eor v6.16b, v6.16b, v1.16b",
                "and v7.16b, v23.16b, v12.16b",
                "eor v7.16b, v7.16b, v1.16b",
                "eor v2.16b, v2.16b, v6.16b",
                "eor v3.16b, v3.16b, v7.16b",
                "eor v6.16b, v4.16b, v6.16b",
                "eor v7.16b, v5.16b, v7.16b",
                "eor v17.16b, v2.16b, v17.16b",
                "eor v8.16b, v3.16b, v8.16b",
                "eor v0.16b, v6.16b, v0.16b",
                "eor v27.16b, v7.16b, v27.16b",
                "eor v7.16b, v17.16b, v8.16b",
                "and v17.16b, v17.16b, v0.16b",
                "eor v6.16b, v27.16b, v17.16b",
                "and v3.16b, v7.16b, v6.16b",
                "eor v3.16b, v3.16b, v8.16b",
                "eor v2.16b, v0.16b, v27.16b",
                "eor v8.16b, v8.16b, v17.16b",
                "and v8.16b, v8.16b, v2.16b",
                "eor v8.16b, v8.16b, v27.16b",
                "eor v17.16b, v0.16b, v8.16b",
                "eor v0.16b, v6.16b, v8.16b",
                "and v27.16b, v27.16b, v0.16b",
                "eor v17.16b, v27.16b, v17.16b",
                "eor v27.16b, v6.16b, v27.16b",
                "and v27.16b, v3.16b, v27.16b",
                "eor v27.16b, v7.16b, v27.16b",
                "eor v7.16b, v27.16b, v17.16b",
                "eor v6.16b, v3.16b, v8.16b",
                "eor v0.16b, v3.16b, v27.16b",
                "eor v2.16b, v8.16b, v17.16b",
                "eor v5.16b, v6.16b, v7.16b",
                "and v18.16b, v2.16b, v18.16b",
                "and v25.16b, v17.16b, v25.16b",
                "and v20.16b, v8.16b, v20.16b",
                "and v26.16b, v0.16b, v26.16b",
                "and v21.16b, v27.16b, v21.16b",
                "and v10.16b, v3.16b, v10.16b",
                "and v11.16b, v6.16b, v11.16b",
                "and v9.16b, v5.16b, v9.16b",
                "and v12.16b, v7.16b, v12.16b",
                "and v15.16b, v2.16b, v15.16b",
                "and v13.16b, v17.16b, v13.16b",
                "and v8.16b, v8.16b, v16.16b",
                "and v24.16b, v0.16b, v24.16b",
                "and v27.16b, v27.16b, v19.16b",
                "and v14.16b, v3.16b, v14.16b",
                "and v28.16b, v6.16b, v28.16b",
                "and v22.16b, v5.16b, v22.16b",
                "and v23.16b, v7.16b, v23.16b",
                "eor v28.16b, v28.16b, v22.16b",
                "eor v8.16b, v13.16b, v8.16b",
                "eor v27.16b, v10.16b, v27.16b",
                "eor v15.16b, v15.16b, v13.16b",
                "eor v13.16b, v20.16b, v24.16b",
                "eor v20.16b, v20.16b, v10.16b",
                "eor v12.16b, v9.16b, v12.16b",
                "eor v18.16b, v18.16b, v26.16b",
                "eor v11.16b, v11.16b, v9.16b",
                "eor v23.16b, v22.16b, v23.16b",
                "eor v24.16b, v24.16b, v27.16b",
                "eor v13.16b, v13.16b, v18.16b",
                "eor v22.16b, v21.16b, v28.16b",
                "eor v11.16b, v26.16b, v11.16b",
                "eor v28.16b, v28.16b, v13.16b",
                "eor v14.16b, v14.16b, v13.16b",
                "eor v12.16b, v12.16b, v22.16b",
                "eor v15.16b, v15.16b, v22.16b",
                "eor v21.16b, v21.16b, v11.16b",
                "eor v14.16b, v14.16b, v12.16b",
                "eor v25.16b, v25.16b, v15.16b",
                "eor v11.16b, v11.16b, v15.16b",
                "eor v24.16b, v24.16b, v12.16b",
                "eor v28.16b, v27.16b, v28.16b",
                "eor v27.16b, v21.16b, v14.16b",
                "eor v18.16b, v18.16b, v25.16b",
                "eor v25.16b, v20.16b, v25.16b",
                "eor v8.16b, v8.16b, v14.16b",
                "eor v21.16b, v21.16b, v18.16b",
                "eor v23.16b, v23.16b, v27.16b",
                "eor v27.16b, v11.16b, v23.16b",
                "eor v27.16b, v27.16b, v8.16b",
                "eor v14.16b, v28.16b, v21.16b",
                "eor v14.16b, v14.16b, v25.16b",
                "eor v20.16b, v24.16b, v11.16b",
                "eor v20.16b, v20.16b, v18.16b",
                "eor v12.16b, v8.16b, v28.16b",
                "eor v12.16b, v12.16b, v23.16b",
                "eor v15.16b, v25.16b, v24.16b",
                "eor v15.16b, v15.16b, v21.16b",
                "eor v8.16b, v18.16b, v8.16b",
                "eor v8.16b, v8.16b, v11.16b",
                "eor v25.16b, v23.16b, v25.16b",
                "eor v28.16b, v25.16b, v28.16b",
                "eor v18.16b, v21.16b, v18.16b",
                "eor v18.16b, v18.16b, v24.16b",
                "ldr q24, [{rk}, #0]",
                "ldr q21, [{rk}, #16]",
                "ldr q25, [{rk}, #32]",
                "ldr q23, [{rk}, #48]",
                "ldr q11, [{rk}, #64]",
                "ldr q22, [{rk}, #80]",
                "ldr q13, [{rk}, #96]",
                "ldr q26, [{rk}, #112]",
                "eor v27.16b, v27.16b, v24.16b",
                "eor v14.16b, v14.16b, v21.16b",
                "eor v25.16b, v20.16b, v25.16b",
                "eor v23.16b, v12.16b, v23.16b",
                "eor v15.16b, v15.16b, v11.16b",
                "eor v22.16b, v8.16b, v22.16b",
                "eor v28.16b, v28.16b, v13.16b",
                "eor v18.16b, v18.16b, v26.16b",
                "rev32 v26.8h, v27.8h",
                "eor v26.16b, v27.16b, v26.16b",
                "rev32 v13.8h, v14.8h",
                "eor v13.16b, v14.16b, v13.16b",
                "rev32 v8.8h, v25.8h",
                "eor v8.16b, v25.16b, v8.16b",
                "rev32 v11.8h, v23.8h",
                "eor v11.16b, v23.16b, v11.16b",
                "rev32 v12.8h, v15.8h",
                "eor v12.16b, v15.16b, v12.16b",
                "rev32 v20.8h, v22.8h",
                "eor v20.16b, v22.16b, v20.16b",
                "rev32 v21.8h, v28.8h",
                "eor v21.16b, v28.16b, v21.16b",
                "rev32 v24.8h, v18.8h",
                "eor v24.16b, v18.16b, v24.16b",
                "eor v26.16b, v26.16b, v24.16b",
                "eor v8.16b, v8.16b, v24.16b",
                "eor v11.16b, v11.16b, v24.16b",
                "eor v24.16b, v24.16b, v21.16b",
                "eor v13.16b, v13.16b, v21.16b",
                "eor v8.16b, v8.16b, v21.16b",
                "eor v21.16b, v27.16b, v21.16b",
                "eor v14.16b, v14.16b, v24.16b",
                "eor v26.16b, v25.16b, v26.16b",
                "eor v23.16b, v23.16b, v13.16b",
                "eor v8.16b, v15.16b, v8.16b",
                "eor v22.16b, v22.16b, v11.16b",
                "eor v28.16b, v28.16b, v12.16b",
                "eor v18.16b, v18.16b, v20.16b",
                "tbl v20.16b, {{v21.16b}}, v30.16b",
                "tbl v12.16b, {{v14.16b}}, v30.16b",
                "tbl v11.16b, {{v26.16b}}, v30.16b",
                "tbl v15.16b, {{v23.16b}}, v30.16b",
                "tbl v13.16b, {{v8.16b}}, v30.16b",
                "tbl v25.16b, {{v22.16b}}, v30.16b",
                "tbl v24.16b, {{v28.16b}}, v30.16b",
                "tbl v27.16b, {{v18.16b}}, v30.16b",
                "eor v21.16b, v21.16b, v20.16b",
                "eor v14.16b, v14.16b, v12.16b",
                "eor v26.16b, v26.16b, v11.16b",
                "eor v23.16b, v23.16b, v15.16b",
                "eor v8.16b, v8.16b, v13.16b",
                "eor v22.16b, v22.16b, v25.16b",
                "eor v28.16b, v28.16b, v24.16b",
                "eor v18.16b, v18.16b, v27.16b",
                "rev32 v9.8h, v21.8h",
                "rev32 v10.8h, v14.8h",
                "rev32 v19.8h, v26.8h",
                "rev32 v16.8h, v23.8h",
                "rev32 v17.8h, v8.8h",
                "rev32 v7.8h, v22.8h",
                "rev32 v5.8h, v28.8h",
                "rev32 v6.8h, v18.8h",
                "eor v21.16b, v21.16b, v18.16b",
                "eor v26.16b, v26.16b, v18.16b",
                "eor v23.16b, v23.16b, v18.16b",
                "eor v18.16b, v18.16b, v20.16b",
                "eor v18.16b, v18.16b, v9.16b",
                "eor v12.16b, v21.16b, v12.16b",
                "eor v10.16b, v12.16b, v10.16b",
                "eor v11.16b, v14.16b, v11.16b",
                "eor v19.16b, v11.16b, v19.16b",
                "eor v15.16b, v26.16b, v15.16b",
                "eor v4.16b, v15.16b, v16.16b",
                "eor v13.16b, v23.16b, v13.16b",
                "eor v3.16b, v13.16b, v17.16b",
                "eor v8.16b, v8.16b, v25.16b",
                "eor v2.16b, v8.16b, v7.16b",
                "eor v24.16b, v22.16b, v24.16b",
                "eor v1.16b, v24.16b, v5.16b",
                "eor v28.16b, v28.16b, v27.16b",
                "eor v0.16b, v28.16b, v6.16b",
                "mov v7.16b, v18.16b",
                "mov v6.16b, v10.16b",
                "mov v5.16b, v19.16b",
                "sub {rk}, {rk}, #128",
                "subs {n}, {n}, #1",
                "b.ne 2b",
                "tbl v28.16b, {{v7.16b}}, v31.16b",
                "tbl v27.16b, {{v6.16b}}, v31.16b",
                "tbl v26.16b, {{v5.16b}}, v31.16b",
                "tbl v25.16b, {{v4.16b}}, v31.16b",
                "tbl v24.16b, {{v3.16b}}, v31.16b",
                "tbl v23.16b, {{v2.16b}}, v31.16b",
                "tbl v22.16b, {{v1.16b}}, v31.16b",
                "tbl v21.16b, {{v0.16b}}, v31.16b",
                "eor v20.16b, v21.16b, v23.16b",
                "eor v20.16b, v20.16b, v26.16b",
                "eor v19.16b, v28.16b, v22.16b",
                "eor v19.16b, v19.16b, v25.16b",
                "eor v18.16b, v27.16b, v21.16b",
                "eor v18.16b, v18.16b, v24.16b",
                "eor v17.16b, v26.16b, v28.16b",
                "eor v17.16b, v17.16b, v23.16b",
                "eor v16.16b, v25.16b, v27.16b",
                "eor v16.16b, v16.16b, v22.16b",
                "eor v26.16b, v24.16b, v26.16b",
                "eor v26.16b, v26.16b, v21.16b",
                "eor v25.16b, v23.16b, v25.16b",
                "eor v25.16b, v25.16b, v28.16b",
                "eor v22.16b, v22.16b, v24.16b",
                "eor v27.16b, v22.16b, v27.16b",
                "eor v22.16b, v16.16b, v18.16b",
                "eor v24.16b, v27.16b, v19.16b",
                "eor v28.16b, v27.16b, v16.16b",
                "eor v23.16b, v27.16b, v18.16b",
                "eor v26.16b, v25.16b, v26.16b",
                "eor v21.16b, v26.16b, v20.16b",
                "eor v16.16b, v21.16b, v16.16b",
                "eor v15.16b, v24.16b, v22.16b",
                "eor v14.16b, v21.16b, v27.16b",
                "eor v19.16b, v21.16b, v19.16b",
                "eor v13.16b, v19.16b, v23.16b",
                "eor v17.16b, v17.16b, v15.16b",
                "eor v18.16b, v17.16b, v18.16b",
                "eor v17.16b, v17.16b, v25.16b",
                "eor v25.16b, v18.16b, v20.16b",
                "eor v12.16b, v18.16b, v26.16b",
                "eor v11.16b, v17.16b, v28.16b",
                "eor v10.16b, v20.16b, v11.16b",
                "eor v9.16b, v12.16b, v11.16b",
                "eor v8.16b, v12.16b, v23.16b",
                "eor v26.16b, v26.16b, v11.16b",
                "eor v0.16b, v24.16b, v26.16b",
                "eor v27.16b, v27.16b, v26.16b",
                "and v1.16b, v15.16b, v18.16b",
                "and v2.16b, v13.16b, v25.16b",
                "eor v2.16b, v2.16b, v1.16b",
                "and v3.16b, v16.16b, v20.16b",
                "eor v3.16b, v3.16b, v1.16b",
                "and v1.16b, v24.16b, v26.16b",
                "and v4.16b, v19.16b, v21.16b",
                "eor v4.16b, v4.16b, v1.16b",
                "and v5.16b, v14.16b, v10.16b",
                "eor v5.16b, v5.16b, v1.16b",
                "and v1.16b, v28.16b, v11.16b",
                "and v6.16b, v22.16b, v9.16b",
                "eor v6.16b, v6.16b, v1.16b",
                "and v7.16b, v23.16b, v12.16b",
                "eor v7.16b, v7.16b, v1.16b",
                "eor v2.16b, v2.16b, v6.16b",
                "eor v3.16b, v3.16b, v7.16b",
                "eor v6.16b, v4.16b, v6.16b",
                "eor v7.16b, v5.16b, v7.16b",
                "eor v17.16b, v2.16b, v17.16b",
                "eor v8.16b, v3.16b, v8.16b",
                "eor v0.16b, v6.16b, v0.16b",
                "eor v27.16b, v7.16b, v27.16b",
                "eor v7.16b, v17.16b, v8.16b",
                "and v17.16b, v17.16b, v0.16b",
                "eor v6.16b, v27.16b, v17.16b",
                "and v3.16b, v7.16b, v6.16b",
                "eor v3.16b, v3.16b, v8.16b",
                "eor v2.16b, v0.16b, v27.16b",
                "eor v8.16b, v8.16b, v17.16b",
                "and v8.16b, v8.16b, v2.16b",
                "eor v8.16b, v8.16b, v27.16b",
                "eor v17.16b, v0.16b, v8.16b",
                "eor v0.16b, v6.16b, v8.16b",
                "and v27.16b, v27.16b, v0.16b",
                "eor v17.16b, v27.16b, v17.16b",
                "eor v27.16b, v6.16b, v27.16b",
                "and v27.16b, v3.16b, v27.16b",
                "eor v27.16b, v7.16b, v27.16b",
                "eor v7.16b, v27.16b, v17.16b",
                "eor v6.16b, v3.16b, v8.16b",
                "eor v0.16b, v3.16b, v27.16b",
                "eor v2.16b, v8.16b, v17.16b",
                "eor v5.16b, v6.16b, v7.16b",
                "and v18.16b, v2.16b, v18.16b",
                "and v25.16b, v17.16b, v25.16b",
                "and v20.16b, v8.16b, v20.16b",
                "and v26.16b, v0.16b, v26.16b",
                "and v21.16b, v27.16b, v21.16b",
                "and v10.16b, v3.16b, v10.16b",
                "and v11.16b, v6.16b, v11.16b",
                "and v9.16b, v5.16b, v9.16b",
                "and v12.16b, v7.16b, v12.16b",
                "and v15.16b, v2.16b, v15.16b",
                "and v13.16b, v17.16b, v13.16b",
                "and v8.16b, v8.16b, v16.16b",
                "and v24.16b, v0.16b, v24.16b",
                "and v27.16b, v27.16b, v19.16b",
                "and v14.16b, v3.16b, v14.16b",
                "and v28.16b, v6.16b, v28.16b",
                "and v22.16b, v5.16b, v22.16b",
                "and v23.16b, v7.16b, v23.16b",
                "eor v28.16b, v28.16b, v22.16b",
                "eor v8.16b, v13.16b, v8.16b",
                "eor v27.16b, v10.16b, v27.16b",
                "eor v15.16b, v15.16b, v13.16b",
                "eor v13.16b, v20.16b, v24.16b",
                "eor v20.16b, v20.16b, v10.16b",
                "eor v12.16b, v9.16b, v12.16b",
                "eor v18.16b, v18.16b, v26.16b",
                "eor v11.16b, v11.16b, v9.16b",
                "eor v23.16b, v22.16b, v23.16b",
                "eor v24.16b, v24.16b, v27.16b",
                "eor v13.16b, v13.16b, v18.16b",
                "eor v22.16b, v21.16b, v28.16b",
                "eor v11.16b, v26.16b, v11.16b",
                "eor v28.16b, v28.16b, v13.16b",
                "eor v14.16b, v14.16b, v13.16b",
                "eor v12.16b, v12.16b, v22.16b",
                "eor v15.16b, v15.16b, v22.16b",
                "eor v21.16b, v21.16b, v11.16b",
                "eor v14.16b, v14.16b, v12.16b",
                "eor v25.16b, v25.16b, v15.16b",
                "eor v11.16b, v11.16b, v15.16b",
                "eor v24.16b, v24.16b, v12.16b",
                "eor v28.16b, v27.16b, v28.16b",
                "eor v27.16b, v21.16b, v14.16b",
                "eor v18.16b, v18.16b, v25.16b",
                "eor v25.16b, v20.16b, v25.16b",
                "eor v8.16b, v8.16b, v14.16b",
                "eor v21.16b, v21.16b, v18.16b",
                "eor v23.16b, v23.16b, v27.16b",
                "eor v27.16b, v11.16b, v23.16b",
                "eor v27.16b, v27.16b, v8.16b",
                "eor v14.16b, v28.16b, v21.16b",
                "eor v14.16b, v14.16b, v25.16b",
                "eor v20.16b, v24.16b, v11.16b",
                "eor v20.16b, v20.16b, v18.16b",
                "eor v12.16b, v8.16b, v28.16b",
                "eor v12.16b, v12.16b, v23.16b",
                "eor v15.16b, v25.16b, v24.16b",
                "eor v15.16b, v15.16b, v21.16b",
                "eor v8.16b, v18.16b, v8.16b",
                "eor v8.16b, v8.16b, v11.16b",
                "eor v25.16b, v23.16b, v25.16b",
                "eor v28.16b, v25.16b, v28.16b",
                "eor v18.16b, v21.16b, v18.16b",
                "eor v18.16b, v18.16b, v24.16b",
                "ldr q24, [{rk}, #0]",
                "ldr q21, [{rk}, #16]",
                "ldr q25, [{rk}, #32]",
                "ldr q23, [{rk}, #48]",
                "ldr q11, [{rk}, #64]",
                "ldr q22, [{rk}, #80]",
                "ldr q13, [{rk}, #96]",
                "ldr q26, [{rk}, #112]",
                "eor v7.16b, v27.16b, v24.16b",
                "eor v6.16b, v14.16b, v21.16b",
                "eor v5.16b, v20.16b, v25.16b",
                "eor v4.16b, v12.16b, v23.16b",
                "eor v3.16b, v15.16b, v11.16b",
                "eor v2.16b, v8.16b, v22.16b",
                "eor v1.16b, v28.16b, v13.16b",
                "eor v0.16b, v18.16b, v26.16b",
                "movi v8.16b, #0x55",
                "movi v9.16b, #0x33",
                "movi v10.16b, #0x0f",
                "ushr v11.2d, v7.2d, #4",
                "eor v11.16b, v11.16b, v3.16b",
                "and v11.16b, v11.16b, v10.16b",
                "eor v3.16b, v3.16b, v11.16b",
                "shl v11.2d, v11.2d, #4",
                "eor v7.16b, v7.16b, v11.16b",
                "ushr v11.2d, v6.2d, #4",
                "eor v11.16b, v11.16b, v2.16b",
                "and v11.16b, v11.16b, v10.16b",
                "eor v2.16b, v2.16b, v11.16b",
                "shl v11.2d, v11.2d, #4",
                "eor v6.16b, v6.16b, v11.16b",
                "ushr v11.2d, v5.2d, #4",
                "eor v11.16b, v11.16b, v1.16b",
                "and v11.16b, v11.16b, v10.16b",
                "eor v1.16b, v1.16b, v11.16b",
                "shl v11.2d, v11.2d, #4",
                "eor v5.16b, v5.16b, v11.16b",
                "ushr v11.2d, v4.2d, #4",
                "eor v11.16b, v11.16b, v0.16b",
                "and v11.16b, v11.16b, v10.16b",
                "eor v0.16b, v0.16b, v11.16b",
                "shl v11.2d, v11.2d, #4",
                "eor v4.16b, v4.16b, v11.16b",
                "ushr v11.2d, v7.2d, #2",
                "eor v11.16b, v11.16b, v5.16b",
                "and v11.16b, v11.16b, v9.16b",
                "eor v5.16b, v5.16b, v11.16b",
                "shl v11.2d, v11.2d, #2",
                "eor v7.16b, v7.16b, v11.16b",
                "ushr v11.2d, v6.2d, #2",
                "eor v11.16b, v11.16b, v4.16b",
                "and v11.16b, v11.16b, v9.16b",
                "eor v4.16b, v4.16b, v11.16b",
                "shl v11.2d, v11.2d, #2",
                "eor v6.16b, v6.16b, v11.16b",
                "ushr v11.2d, v3.2d, #2",
                "eor v11.16b, v11.16b, v1.16b",
                "and v11.16b, v11.16b, v9.16b",
                "eor v1.16b, v1.16b, v11.16b",
                "shl v11.2d, v11.2d, #2",
                "eor v3.16b, v3.16b, v11.16b",
                "ushr v11.2d, v2.2d, #2",
                "eor v11.16b, v11.16b, v0.16b",
                "and v11.16b, v11.16b, v9.16b",
                "eor v0.16b, v0.16b, v11.16b",
                "shl v11.2d, v11.2d, #2",
                "eor v2.16b, v2.16b, v11.16b",
                "ushr v11.2d, v7.2d, #1",
                "eor v11.16b, v11.16b, v6.16b",
                "and v11.16b, v11.16b, v8.16b",
                "eor v6.16b, v6.16b, v11.16b",
                "shl v11.2d, v11.2d, #1",
                "eor v7.16b, v7.16b, v11.16b",
                "ushr v11.2d, v5.2d, #1",
                "eor v11.16b, v11.16b, v4.16b",
                "and v11.16b, v11.16b, v8.16b",
                "eor v4.16b, v4.16b, v11.16b",
                "shl v11.2d, v11.2d, #1",
                "eor v5.16b, v5.16b, v11.16b",
                "ushr v11.2d, v3.2d, #1",
                "eor v11.16b, v11.16b, v2.16b",
                "and v11.16b, v11.16b, v8.16b",
                "eor v2.16b, v2.16b, v11.16b",
                "shl v11.2d, v11.2d, #1",
                "eor v3.16b, v3.16b, v11.16b",
                "ushr v11.2d, v1.2d, #1",
                "eor v11.16b, v11.16b, v0.16b",
                "and v11.16b, v11.16b, v8.16b",
                "eor v0.16b, v0.16b, v11.16b",
                "shl v11.2d, v11.2d, #1",
                "eor v1.16b, v1.16b, v11.16b",
                "st1 {{v0.16b, v1.16b, v2.16b, v3.16b}}, [{p}]",
                "st1 {{v4.16b, v5.16b, v6.16b, v7.16b}}, [{t}]",
                p = in(reg) blocks.as_mut_ptr(),
                rk = inout(reg) self.rk.as_ptr().add(128 * self.nr as usize) => _,
                nr = in(reg) u64::from(self.nr),
                idx = in(reg) IDX.0.as_ptr(),
                n = out(reg) _,
                t = out(reg) _,
            );
        }
    }

    /// Run `f` over `data` eight blocks at a time; a short last group
    /// goes through a zeroed buffer. `data` is whole blocks.
    fn groups(&self, data: &mut [u8], mut f: impl FnMut(&Self, &mut [u8; 128], usize)) {
        let mut buf = [0u8; 128];
        for (g, chunk) in data.chunks_mut(128).enumerate() {
            let n = chunk.len();
            if let Ok(full) = <&mut [u8; 128]>::try_from(&mut *chunk) {
                f(self, full, g * 8);
            } else {
                buf[..n].copy_from_slice(chunk);
                buf[n..].fill(0);
                f(self, &mut buf, g * 8);
                chunk.copy_from_slice(&buf[..n]);
            }
        }
        buf.zeroize();
    }

    /// Keystream modes: `blk(i)` gives counter block `i` of the call;
    /// its encryption is XORed into the data (any length).
    fn keystream(&self, data: &mut [u8], mut blk: impl FnMut(usize) -> [u8; 16]) {
        let mut ks = [0u8; 128];
        for (g, chunk) in data.chunks_mut(128).enumerate() {
            for (j, b) in ks.chunks_exact_mut(16).enumerate() {
                b.copy_from_slice(&blk(8 * g + j));
            }
            self.encrypt8(&mut ks);
            for (x, k) in chunk.iter_mut().zip(ks.iter()) {
                *x ^= k;
            }
        }
        ks.zeroize();
    }
}

fn xor16(a: &mut [u8], b: &[u8]) {
    for (x, y) in a.iter_mut().zip(b.iter()) {
        *x ^= y;
    }
}

impl BlockCipher for Bs {
    fn encrypt_blocks(&self, data: &mut [u8]) {
        let whole = data.len() & !15;
        self.groups(&mut data[..whole], |s, b, _| s.encrypt8(b));
    }

    fn decrypt_blocks(&self, data: &mut [u8]) {
        let whole = data.len() & !15;
        self.groups(&mut data[..whole], |s, b, _| s.decrypt8(b));
    }

    /// Serial: one block per eight-wide pass. Only for completeness (the
    /// drivers on this cipher are ECB, CBC decryption, CTR and XTS, as
    /// Linux's `*-aes-neonbs`).
    fn cbc_encrypt(&self, iv: &mut [u8; 16], data: &mut [u8]) {
        let mut buf = [0u8; 128];
        for blk in data.chunks_exact_mut(16) {
            xor16(blk, &iv[..]);
            buf[..16].copy_from_slice(blk);
            self.encrypt8(&mut buf);
            blk.copy_from_slice(&buf[..16]);
            iv.copy_from_slice(blk);
        }
        buf.zeroize();
    }

    fn cbc_decrypt(&self, iv: &mut [u8; 16], data: &mut [u8]) {
        let whole = data.len() & !15;
        let mut prev = *iv;
        let mut ct = [0u8; 128];
        self.groups(&mut data[..whole], |s, b, _| {
            ct.copy_from_slice(&b[..]);
            s.decrypt8(b);
            xor16(&mut b[..16], &prev);
            for j in 1..8 {
                xor16(&mut b[16 * j..16 * j + 16], &ct[16 * (j - 1)..16 * j]);
            }
            prev.copy_from_slice(&ct[112..]);
        });
        // The last ciphertext block is the next IV.
        if whole > 0 {
            let n = whole / 16;
            let k = (n - 1) % 8;
            iv.copy_from_slice(&ct[16 * k..16 * k + 16]);
        }
        ct.zeroize();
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
        let mut tw = [0u8; 128];
        let mut cur = u128::from_le_bytes(*t);
        self.groups(&mut data[..whole], |s, b, _| {
            for j in 0..8 {
                tw[16 * j..16 * j + 16].copy_from_slice(&cur.to_le_bytes());
                cur = (cur << 1) ^ (0u128.wrapping_sub(cur >> 127) & 0x87);
            }
            xor16(&mut b[..], &tw);
            if decrypt {
                s.decrypt8(b);
            } else {
                s.encrypt8(b);
            }
            xor16(&mut b[..], &tw);
        });
        // `cur` ran on to the end of the last group of eight; recompute
        // the tweak after exactly `whole / 16` blocks.
        let mut next = u128::from_le_bytes(*t);
        for _ in 0..whole / 16 {
            next = (next << 1) ^ (0u128.wrapping_sub(next >> 127) & 0x87);
        }
        *t = next.to_le_bytes();
        tw.zeroize();
        cur.zeroize();
    }

    fn cbcmac_blocks(&self, state: &mut [u8; 16], data: &[u8]) {
        let mut buf = [0u8; 128];
        for blk in data.chunks_exact(16) {
            xor16(&mut state[..], blk);
            buf[..16].copy_from_slice(&state[..]);
            self.encrypt8(&mut buf);
            state.copy_from_slice(&buf[..16]);
        }
        buf.zeroize();
    }
}
