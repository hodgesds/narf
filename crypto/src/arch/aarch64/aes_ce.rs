// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): arch/arm64/crypto/aes-glue.c,
// lib/crypto/arm64/aes-ce.S, lib/crypto/arm64/aes-modes.S (the modes and
// their glue; this file is written from the Arm ARM and FIPS 197).
// Linux kernel credits: see LICENSES.md.

//! AES on the ARMv8 Crypto Extensions (FEAT_AES).
//!
//! Sources: Arm ARM (DDI 0487) `AESE`, `AESD`, `AESMC`, `AESIMC`; FIPS 197
//! §5.1 (cipher), §5.2 (key expansion), §5.3.5 (equivalent inverse
//! cipher); NIST SP 800-38A (ECB, CBC, CTR); IEEE 1619 (XTS).
//!
//! `AESE v, k` is AddRoundKey, ShiftRows and SubBytes; `AESMC` is
//! MixColumns. A cipher of `Nr` rounds is `Nr − 1` `AESE`+`AESMC` pairs,
//! one last `AESE` and an XOR with the final round key. Decryption runs
//! the same shape with `AESD`/`AESIMC` over the equivalent-inverse key
//! schedule (round keys reversed, the inner ones through InvMixColumns).
//!
//! The round keys sit right-aligned in fifteen 16-byte slots, so slot 14
//! is always the last key; the loops load all fifteen into `v17`–`v31`
//! and enter the round sequence at `v17` (14 rounds), `v19` (12) or `v21`
//! (10). Key expansion runs `SubWord` on `AESE` (a word broadcast to all
//! four columns makes ShiftRows the identity), so no step indexes a
//! table with key material.
//!
//! The loops interleave four blocks. Every routine works in place on
//! whole 16-byte blocks; partial blocks are the callers' (see
//! [`super::modes`]).

use zeroize::Zeroize;

/// Fifteen right-aligned round-key slots.
#[repr(C, align(16))]
pub(crate) struct Sched(pub(crate) [u8; 240]);

impl Drop for Sched {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// An expanded AES key for the Crypto Extensions.
pub(crate) struct AesCe {
    enc: Sched,
    dec: Option<Sched>,
    nr: u32,
}

impl core::fmt::Debug for AesCe {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AesCe")
            .field("rounds", &self.nr)
            .finish_non_exhaustive()
    }
}

/// `SubWord(w)` (FIPS 197 §5.2) on `AESE`: with the word in all four
/// columns ShiftRows moves nothing, and a zero round key leaves SubBytes.
///
/// # Safety
/// FEAT_AES.
unsafe fn sub_word(w: u32) -> u32 {
    let r: u32;
    // SAFETY: the caller checked FEAT_AES; register-only.
    unsafe {
        core::arch::asm!(
            ".arch_extension aes",
            "dup v0.4s, {w:w}",
            "movi v1.16b, #0",
            "aese v0.16b, v1.16b",
            "umov {r:w}, v0.s[0]",
            w = in(reg) w,
            r = lateout(reg) r,
            out("v0") _,
            out("v1") _,
            options(pure, nomem, nostack, preserves_flags),
        );
    }
    r
}

/// `InvMixColumns` of one round key, for the equivalent inverse cipher.
///
/// # Safety
/// FEAT_AES; both pointers address 16 bytes.
unsafe fn imc(src: *const u8, dst: *mut u8) {
    // SAFETY: as documented.
    unsafe {
        core::arch::asm!(
            ".arch_extension aes",
            "ldr q0, [{s}]",
            "aesimc v0.16b, v0.16b",
            "str q0, [{d}]",
            s = in(reg) src,
            d = in(reg) dst,
            out("v0") _,
            options(nostack, preserves_flags),
        );
    }
}

/// One `AESE`/`AESD` + `AESMC`/`AESIMC` round of block `$b` under the key
/// in `v$k`.
macro_rules! rnd1 {
    ($op:literal, $mc:literal, $b:literal, $k:literal) => {
        concat!($op, " v", $b, ".16b, v", $k, ".16b\n", $mc, " v", $b, ".16b, v", $b, ".16b\n",)
    };
}

/// The same round on blocks `v0`–`v3`.
macro_rules! rnd4 {
    ($op:literal, $mc:literal, $k:literal) => {
        concat!(
            rnd1!($op, $mc, 0, $k),
            rnd1!($op, $mc, 1, $k),
            rnd1!($op, $mc, 2, $k),
            rnd1!($op, $mc, 3, $k),
        )
    };
}

/// Load the fifteen key slots at `{rk}` into `v17`–`v31`.
macro_rules! load_keys {
    () => {
        concat!(
            "ldp q17, q18, [{rk}]\n",
            "ldp q19, q20, [{rk}, #32]\n",
            "ldp q21, q22, [{rk}, #64]\n",
            "ldp q23, q24, [{rk}, #96]\n",
            "ldp q25, q26, [{rk}, #128]\n",
            "ldp q27, q28, [{rk}, #160]\n",
            "ldp q29, q30, [{rk}, #192]\n",
            "ldr q31, [{rk}, #224]\n",
        )
    };
}

/// The whole cipher on block `v$b` (keys in `v17`–`v31`, round count in
/// `{nr}`). Uses local labels 17 and 18.
macro_rules! cipher1 {
    ($op:literal, $mc:literal, $b:literal) => {
        concat!(
            "cmp {nr:w}, #12\n",
            "b.lo 18f\n",
            "b.eq 17f\n",
            rnd1!($op, $mc, $b, 17),
            rnd1!($op, $mc, $b, 18),
            "17:\n",
            rnd1!($op, $mc, $b, 19),
            rnd1!($op, $mc, $b, 20),
            "18:\n",
            rnd1!($op, $mc, $b, 21),
            rnd1!($op, $mc, $b, 22),
            rnd1!($op, $mc, $b, 23),
            rnd1!($op, $mc, $b, 24),
            rnd1!($op, $mc, $b, 25),
            rnd1!($op, $mc, $b, 26),
            rnd1!($op, $mc, $b, 27),
            rnd1!($op, $mc, $b, 28),
            rnd1!($op, $mc, $b, 29),
            $op,
            " v",
            $b,
            ".16b, v30.16b\n",
            "eor v",
            $b,
            ".16b, v",
            $b,
            ".16b, v31.16b\n",
        )
    };
}

/// The whole cipher on blocks `v0`–`v3`. Uses local labels 17 and 18.
macro_rules! cipher4 {
    ($op:literal, $mc:literal) => {
        concat!(
            "cmp {nr:w}, #12\n",
            "b.lo 18f\n",
            "b.eq 17f\n",
            rnd4!($op, $mc, 17),
            rnd4!($op, $mc, 18),
            "17:\n",
            rnd4!($op, $mc, 19),
            rnd4!($op, $mc, 20),
            "18:\n",
            rnd4!($op, $mc, 21),
            rnd4!($op, $mc, 22),
            rnd4!($op, $mc, 23),
            rnd4!($op, $mc, 24),
            rnd4!($op, $mc, 25),
            rnd4!($op, $mc, 26),
            rnd4!($op, $mc, 27),
            rnd4!($op, $mc, 28),
            rnd4!($op, $mc, 29),
            $op,
            " v0.16b, v30.16b\n",
            $op,
            " v1.16b, v30.16b\n",
            $op,
            " v2.16b, v30.16b\n",
            $op,
            " v3.16b, v30.16b\n",
            "eor v0.16b, v0.16b, v31.16b\n",
            "eor v1.16b, v1.16b, v31.16b\n",
            "eor v2.16b, v2.16b, v31.16b\n",
            "eor v3.16b, v3.16b, v31.16b\n",
        )
    };
}

/// XTS tweak doubling `v$d = v$s · α` in GF(2^128) (IEEE 1619 §5.2:
/// little-endian shift left by one, `0x87` folded into byte 0 on a carry
/// out of bit 127). `v9` holds the lane constants `[1, 0x87]`; `v8` is
/// scratch.
macro_rules! xts_double {
    ($d:literal, $s:literal) => {
        concat!(
            "sshr v8.2d, v",
            $s,
            ".2d, #63\n",
            "and v8.16b, v8.16b, v9.16b\n",
            "ext v8.16b, v8.16b, v8.16b, #8\n",
            "add v",
            $d,
            ".2d, v",
            $s,
            ".2d, v",
            $s,
            ".2d\n",
            "eor v",
            $d,
            ".16b, v",
            $d,
            ".16b, v8.16b\n",
        )
    };
}

impl AesCe {
    /// Expand a 16-, 24- or 32-byte key; with `decrypt` also the
    /// equivalent-inverse schedule. `None` for another length or without
    /// FEAT_AES.
    pub(crate) fn new(key: &[u8], decrypt: bool) -> Option<Self> {
        if !super::cpu::has(super::cpu::AES) {
            return None;
        }
        let (nk, nr) = match key.len() {
            16 => (4usize, 10u32),
            24 => (6, 12),
            32 => (8, 14),
            _ => return None,
        };
        let total = 4 * (nr as usize + 1);
        let mut w = [0u32; 60];
        for (i, c) in key.chunks_exact(4).enumerate() {
            w[i] = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        }
        let mut rcon = 1u32;
        for i in nk..total {
            let mut t = w[i - 1];
            if i % nk == 0 {
                // RotWord on a little-endian word is a rotate right by 8.
                // SAFETY: FEAT_AES checked above.
                t = unsafe { sub_word(t.rotate_right(8)) } ^ rcon;
                rcon = (rcon << 1) ^ (0x11b & 0u32.wrapping_sub(rcon >> 7));
            } else if nk > 6 && i % nk == 4 {
                // SAFETY: as above.
                t = unsafe { sub_word(t) };
            }
            w[i] = w[i - nk] ^ t;
        }
        let base = 14 - nr as usize;
        let mut enc = Sched([0u8; 240]);
        for (j, word) in w[..total].iter().enumerate() {
            let at = 16 * base + 4 * j;
            enc.0[at..at + 4].copy_from_slice(&word.to_le_bytes());
        }
        w.zeroize();
        let dec = decrypt.then(|| {
            let mut d = Sched([0u8; 240]);
            let nr = nr as usize;
            for i in 0..=nr {
                let src = 16 * (base + nr - i);
                let dst = 16 * (base + i);
                if i == 0 || i == nr {
                    d.0[dst..dst + 16].copy_from_slice(&enc.0[src..src + 16]);
                } else {
                    // SAFETY: FEAT_AES; both ranges are 16 bytes inside
                    // their 240-byte schedules.
                    unsafe { imc(enc.0[src..].as_ptr(), d.0[dst..].as_mut_ptr()) };
                }
            }
            d
        });
        Some(Self { enc, dec, nr })
    }

    fn dec_sched(&self) -> &Sched {
        match &self.dec {
            Some(d) => d,
            // A caller bug: decryption on an encrypt-only key. Fail closed
            // on the encryption keys (wrong output, no UB) after a debug
            // assertion.
            None => {
                debug_assert!(false, "AesCe: decryption without the inverse schedule");
                &self.enc
            }
        }
    }

    /// ECB-encrypt whole blocks in place.
    pub(crate) fn encrypt_blocks(&self, data: &mut [u8]) {
        let n = data.len() / 16;
        if n == 0 {
            return;
        }
        // SAFETY: FEAT_AES (construction); `data` holds `n` blocks; the
        // schedule is 240 bytes.
        unsafe {
            neon_asm!(
                ".arch_extension aes",
                load_keys!(),
                "2:",
                "cmp {n}, #4",
                "b.lo 3f",
                "ld1 {{v0.16b, v1.16b, v2.16b, v3.16b}}, [{p}]",
                cipher4!("aese", "aesmc"),
                "st1 {{v0.16b, v1.16b, v2.16b, v3.16b}}, [{p}], #64",
                "sub {n}, {n}, #4",
                "b 2b",
                "3:",
                "cbz {n}, 5f",
                "4:",
                "ld1 {{v0.16b}}, [{p}]",
                cipher1!("aese", "aesmc", 0),
                "st1 {{v0.16b}}, [{p}], #16",
                "subs {n}, {n}, #1",
                "b.ne 4b",
                "5:",
                rk = in(reg) self.enc.0.as_ptr(),
                nr = in(reg) self.nr,
                p = inout(reg) data.as_mut_ptr() => _,
                n = inout(reg) n => _,
            );
        }
    }

    /// ECB-decrypt whole blocks in place (needs the inverse schedule).
    pub(crate) fn decrypt_blocks(&self, data: &mut [u8]) {
        let n = data.len() / 16;
        if n == 0 {
            return;
        }
        // SAFETY: as `encrypt_blocks`.
        unsafe {
            neon_asm!(
                ".arch_extension aes",
                load_keys!(),
                "2:",
                "cmp {n}, #4",
                "b.lo 3f",
                "ld1 {{v0.16b, v1.16b, v2.16b, v3.16b}}, [{p}]",
                cipher4!("aesd", "aesimc"),
                "st1 {{v0.16b, v1.16b, v2.16b, v3.16b}}, [{p}], #64",
                "sub {n}, {n}, #4",
                "b 2b",
                "3:",
                "cbz {n}, 5f",
                "4:",
                "ld1 {{v0.16b}}, [{p}]",
                cipher1!("aesd", "aesimc", 0),
                "st1 {{v0.16b}}, [{p}], #16",
                "subs {n}, {n}, #1",
                "b.ne 4b",
                "5:",
                rk = in(reg) self.dec_sched().0.as_ptr(),
                nr = in(reg) self.nr,
                p = inout(reg) data.as_mut_ptr() => _,
                n = inout(reg) n => _,
            );
        }
    }

    /// Encrypt one block.
    pub(crate) fn encrypt_block(&self, b: &mut [u8; 16]) {
        self.encrypt_blocks(b);
    }

    /// CBC-encrypt whole blocks in place; `iv` becomes the last
    /// ciphertext block.
    pub(crate) fn cbc_encrypt(&self, iv: &mut [u8; 16], data: &mut [u8]) {
        let n = data.len() / 16;
        // SAFETY: FEAT_AES; `iv` is 16 bytes; `data` holds `n` blocks.
        unsafe {
            neon_asm!(
                ".arch_extension aes",
                load_keys!(),
                "ld1 {{v4.16b}}, [{iv}]",
                "cbz {n}, 3f",
                "2:",
                "ld1 {{v0.16b}}, [{p}]",
                "eor v0.16b, v0.16b, v4.16b",
                cipher1!("aese", "aesmc", 0),
                "mov v4.16b, v0.16b",
                "st1 {{v0.16b}}, [{p}], #16",
                "subs {n}, {n}, #1",
                "b.ne 2b",
                "3:",
                "st1 {{v4.16b}}, [{iv}]",
                rk = in(reg) self.enc.0.as_ptr(),
                nr = in(reg) self.nr,
                iv = in(reg) iv.as_mut_ptr(),
                p = inout(reg) data.as_mut_ptr() => _,
                n = inout(reg) n => _,
            );
        }
    }

    /// CBC-decrypt whole blocks in place; `iv` becomes the last
    /// ciphertext block.
    pub(crate) fn cbc_decrypt(&self, iv: &mut [u8; 16], data: &mut [u8]) {
        let n = data.len() / 16;
        // SAFETY: as `cbc_encrypt`, with the inverse schedule.
        unsafe {
            neon_asm!(
                ".arch_extension aes",
                load_keys!(),
                "ld1 {{v16.16b}}, [{iv}]",
                "2:",
                "cmp {n}, #4",
                "b.lo 3f",
                "ld1 {{v0.16b, v1.16b, v2.16b, v3.16b}}, [{p}]",
                "mov v4.16b, v0.16b",
                "mov v5.16b, v1.16b",
                "mov v6.16b, v2.16b",
                "mov v7.16b, v3.16b",
                cipher4!("aesd", "aesimc"),
                "eor v0.16b, v0.16b, v16.16b",
                "eor v1.16b, v1.16b, v4.16b",
                "eor v2.16b, v2.16b, v5.16b",
                "eor v3.16b, v3.16b, v6.16b",
                "mov v16.16b, v7.16b",
                "st1 {{v0.16b, v1.16b, v2.16b, v3.16b}}, [{p}], #64",
                "sub {n}, {n}, #4",
                "b 2b",
                "3:",
                "cbz {n}, 5f",
                "4:",
                "ld1 {{v0.16b}}, [{p}]",
                "mov v4.16b, v0.16b",
                cipher1!("aesd", "aesimc", 0),
                "eor v0.16b, v0.16b, v16.16b",
                "mov v16.16b, v4.16b",
                "st1 {{v0.16b}}, [{p}], #16",
                "subs {n}, {n}, #1",
                "b.ne 4b",
                "5:",
                "st1 {{v16.16b}}, [{iv}]",
                rk = in(reg) self.dec_sched().0.as_ptr(),
                nr = in(reg) self.nr,
                iv = in(reg) iv.as_mut_ptr(),
                p = inout(reg) data.as_mut_ptr() => _,
                n = inout(reg) n => _,
            );
        }
    }

    /// CTR keystream over whole blocks with the full 128-bit big-endian
    /// counter (Linux `crypto_inc`); `ctr` is advanced past them.
    fn ctr128_blocks(&self, ctr: &mut [u8; 16], data: &mut [u8]) {
        let n = data.len() / 16;
        if n == 0 {
            return;
        }
        let mut hi = u64::from_be_bytes(ctr[..8].try_into().unwrap_or([0; 8]));
        let mut lo = u64::from_be_bytes(ctr[8..].try_into().unwrap_or([0; 8]));
        // Counter block b: bytes hi_be ‖ lo_be, i.e. lanes rev(hi), rev(lo).
        macro_rules! blk {
            ($b:literal) => {
                concat!(
                    "rev {t1}, {hi}\n",
                    "rev {t2}, {lo}\n",
                    "fmov d",
                    $b,
                    ", {t1}\n",
                    "mov v",
                    $b,
                    ".d[1], {t2}\n",
                    "adds {lo}, {lo}, #1\n",
                    "adc {hi}, {hi}, xzr\n",
                )
            };
        }
        // SAFETY: FEAT_AES; `data` holds `n` blocks.
        unsafe {
            neon_asm!(
                ".arch_extension aes",
                load_keys!(),
                "2:",
                "cmp {n}, #4",
                "b.lo 3f",
                blk!(0),
                blk!(1),
                blk!(2),
                blk!(3),
                cipher4!("aese", "aesmc"),
                "ld1 {{v4.16b, v5.16b, v6.16b, v7.16b}}, [{p}]",
                "eor v0.16b, v0.16b, v4.16b",
                "eor v1.16b, v1.16b, v5.16b",
                "eor v2.16b, v2.16b, v6.16b",
                "eor v3.16b, v3.16b, v7.16b",
                "st1 {{v0.16b, v1.16b, v2.16b, v3.16b}}, [{p}], #64",
                "sub {n}, {n}, #4",
                "b 2b",
                "3:",
                "cbz {n}, 5f",
                "4:",
                blk!(0),
                cipher1!("aese", "aesmc", 0),
                "ld1 {{v4.16b}}, [{p}]",
                "eor v0.16b, v0.16b, v4.16b",
                "st1 {{v0.16b}}, [{p}], #16",
                "subs {n}, {n}, #1",
                "b.ne 4b",
                "5:",
                rk = in(reg) self.enc.0.as_ptr(),
                nr = in(reg) self.nr,
                p = inout(reg) data.as_mut_ptr() => _,
                n = inout(reg) n => _,
                hi = inout(reg) hi,
                lo = inout(reg) lo,
                t1 = out(reg) _,
                t2 = out(reg) _,
            );
        }
        ctr[..8].copy_from_slice(&hi.to_be_bytes());
        ctr[8..].copy_from_slice(&lo.to_be_bytes());
    }

    /// CTR mode with the 128-bit big-endian counter over any length; the
    /// counter advances once per block, partial last block included.
    pub(crate) fn ctr128(&self, ctr: &mut [u8; 16], data: &mut [u8]) {
        let whole = data.len() & !15;
        let (head, tail) = data.split_at_mut(whole);
        self.ctr128_blocks(ctr, head);
        if !tail.is_empty() {
            let mut b = [0u8; 16];
            b[..tail.len()].copy_from_slice(tail);
            self.ctr128_blocks(ctr, &mut b);
            tail.copy_from_slice(&b[..tail.len()]);
            b.zeroize();
        }
    }

    /// CTR keystream over whole blocks with GCM's 32-bit counter
    /// (`inc32`, SP 800-38D §6.2) in the last four bytes of `ctr`.
    pub(crate) fn ctr32_blocks(&self, ctr: &mut [u8; 16], data: &mut [u8]) {
        let n = data.len() / 16;
        if n == 0 {
            return;
        }
        let mut c = u32::from_be_bytes([ctr[12], ctr[13], ctr[14], ctr[15]]);
        macro_rules! blk {
            ($b:literal) => {
                concat!(
                    "mov v",
                    $b,
                    ".16b, v16.16b\n",
                    "rev {t:w}, {c:w}\n",
                    "mov v",
                    $b,
                    ".s[3], {t:w}\n",
                    "add {c:w}, {c:w}, #1\n",
                )
            };
        }
        // SAFETY: FEAT_AES; `ctr` is 16 bytes; `data` holds `n` blocks.
        unsafe {
            neon_asm!(
                ".arch_extension aes",
                load_keys!(),
                "ld1 {{v16.16b}}, [{ctr}]",
                "2:",
                "cmp {n}, #4",
                "b.lo 3f",
                blk!(0),
                blk!(1),
                blk!(2),
                blk!(3),
                cipher4!("aese", "aesmc"),
                "ld1 {{v4.16b, v5.16b, v6.16b, v7.16b}}, [{p}]",
                "eor v0.16b, v0.16b, v4.16b",
                "eor v1.16b, v1.16b, v5.16b",
                "eor v2.16b, v2.16b, v6.16b",
                "eor v3.16b, v3.16b, v7.16b",
                "st1 {{v0.16b, v1.16b, v2.16b, v3.16b}}, [{p}], #64",
                "sub {n}, {n}, #4",
                "b 2b",
                "3:",
                "cbz {n}, 5f",
                "4:",
                blk!(0),
                cipher1!("aese", "aesmc", 0),
                "ld1 {{v4.16b}}, [{p}]",
                "eor v0.16b, v0.16b, v4.16b",
                "st1 {{v0.16b}}, [{p}], #16",
                "subs {n}, {n}, #1",
                "b.ne 4b",
                "5:",
                rk = in(reg) self.enc.0.as_ptr(),
                nr = in(reg) self.nr,
                ctr = in(reg) ctr.as_ptr(),
                p = inout(reg) data.as_mut_ptr() => _,
                n = inout(reg) n => _,
                c = inout(reg) c,
                t = out(reg) _,
            );
        }
        ctr[12..].copy_from_slice(&c.to_be_bytes());
    }

    /// XCTR (the HCTR2 paper §3: block `i` of the keystream is
    /// `E(IV ⊕ LE128(i))`) over whole blocks, `i` starting at `*i`; `*i`
    /// is advanced past them.
    pub(crate) fn xctr_blocks(&self, iv: &[u8; 16], i: &mut u64, data: &mut [u8]) {
        let n = data.len() / 16;
        if n == 0 {
            return;
        }
        macro_rules! blk {
            ($b:literal) => {
                concat!(
                    "fmov d",
                    $b,
                    ", {i}\n",
                    "eor v",
                    $b,
                    ".16b, v",
                    $b,
                    ".16b, v16.16b\n",
                    "add {i}, {i}, #1\n",
                )
            };
        }
        let mut ctr = *i;
        // SAFETY: FEAT_AES; `iv` is 16 bytes; `data` holds `n` blocks.
        unsafe {
            neon_asm!(
                ".arch_extension aes",
                load_keys!(),
                "ld1 {{v16.16b}}, [{iv}]",
                "2:",
                "cmp {n}, #4",
                "b.lo 3f",
                blk!(0),
                blk!(1),
                blk!(2),
                blk!(3),
                cipher4!("aese", "aesmc"),
                "ld1 {{v4.16b, v5.16b, v6.16b, v7.16b}}, [{p}]",
                "eor v0.16b, v0.16b, v4.16b",
                "eor v1.16b, v1.16b, v5.16b",
                "eor v2.16b, v2.16b, v6.16b",
                "eor v3.16b, v3.16b, v7.16b",
                "st1 {{v0.16b, v1.16b, v2.16b, v3.16b}}, [{p}], #64",
                "sub {n}, {n}, #4",
                "b 2b",
                "3:",
                "cbz {n}, 5f",
                "4:",
                blk!(0),
                cipher1!("aese", "aesmc", 0),
                "ld1 {{v4.16b}}, [{p}]",
                "eor v0.16b, v0.16b, v4.16b",
                "st1 {{v0.16b}}, [{p}], #16",
                "subs {n}, {n}, #1",
                "b.ne 4b",
                "5:",
                rk = in(reg) self.enc.0.as_ptr(),
                nr = in(reg) self.nr,
                iv = in(reg) iv.as_ptr(),
                p = inout(reg) data.as_mut_ptr() => _,
                n = inout(reg) n => _,
                i = inout(reg) ctr,
            );
        }
        *i = ctr;
    }

    /// XTS (IEEE 1619) over whole blocks under this (data-unit) key:
    /// block `j` is `C = E(P ⊕ T) ⊕ T` with `T` the encrypted tweak
    /// `*t` doubled `j` times; `*t` is advanced past the blocks.
    /// Decryption needs the inverse schedule.
    pub(crate) fn xts_blocks(&self, t: &mut [u8; 16], data: &mut [u8], decrypt: bool) {
        let n = data.len() / 16;
        if n == 0 {
            return;
        }
        macro_rules! xts_body {
            ($op:literal, $mc:literal, $rk:expr) => {
                // SAFETY: FEAT_AES; `t` is 16 bytes; `data` holds `n`
                // blocks.
                unsafe {
                    neon_asm!(
                        ".arch_extension aes",
                        load_keys!(),
                        "ld1 {{v16.16b}}, [{t}]",
                        "mov {c}, #1",
                        "fmov d9, {c}",
                        "mov {c}, #0x87",
                        "mov v9.d[1], {c}",
                        "2:",
                        "cmp {n}, #4",
                        "b.lo 3f",
                        "mov v4.16b, v16.16b",
                        xts_double!(5, 4),
                        xts_double!(6, 5),
                        xts_double!(7, 6),
                        xts_double!(16, 7),
                        "ld1 {{v0.16b, v1.16b, v2.16b, v3.16b}}, [{p}]",
                        "eor v0.16b, v0.16b, v4.16b",
                        "eor v1.16b, v1.16b, v5.16b",
                        "eor v2.16b, v2.16b, v6.16b",
                        "eor v3.16b, v3.16b, v7.16b",
                        cipher4!($op, $mc),
                        "eor v0.16b, v0.16b, v4.16b",
                        "eor v1.16b, v1.16b, v5.16b",
                        "eor v2.16b, v2.16b, v6.16b",
                        "eor v3.16b, v3.16b, v7.16b",
                        "st1 {{v0.16b, v1.16b, v2.16b, v3.16b}}, [{p}], #64",
                        "sub {n}, {n}, #4",
                        "b 2b",
                        "3:",
                        "cbz {n}, 5f",
                        "4:",
                        "ld1 {{v0.16b}}, [{p}]",
                        "eor v0.16b, v0.16b, v16.16b",
                        cipher1!($op, $mc, 0),
                        "eor v0.16b, v0.16b, v16.16b",
                        "st1 {{v0.16b}}, [{p}], #16",
                        xts_double!(16, 16),
                        "subs {n}, {n}, #1",
                        "b.ne 4b",
                        "5:",
                        "st1 {{v16.16b}}, [{t}]",
                        rk = in(reg) $rk,
                        nr = in(reg) self.nr,
                        t = in(reg) t.as_mut_ptr(),
                        p = inout(reg) data.as_mut_ptr() => _,
                        n = inout(reg) n => _,
                        c = out(reg) _,
                    );
                }
            };
        }
        if decrypt {
            xts_body!("aesd", "aesimc", self.dec_sched().0.as_ptr());
        } else {
            xts_body!("aese", "aesmc", self.enc.0.as_ptr());
        }
    }

    /// CBC-MAC over whole blocks: `state = E(state ⊕ block)` for each.
    pub(crate) fn cbcmac_blocks(&self, state: &mut [u8; 16], data: &[u8]) {
        let n = data.len() / 16;
        if n == 0 {
            return;
        }
        // SAFETY: FEAT_AES; `state` is 16 bytes; `data` holds `n` blocks
        // and is only read.
        unsafe {
            neon_asm!(
                ".arch_extension aes",
                load_keys!(),
                "ld1 {{v0.16b}}, [{st}]",
                "2:",
                "ld1 {{v1.16b}}, [{p}], #16",
                "eor v0.16b, v0.16b, v1.16b",
                cipher1!("aese", "aesmc", 0),
                "subs {n}, {n}, #1",
                "b.ne 2b",
                "st1 {{v0.16b}}, [{st}]",
                rk = in(reg) self.enc.0.as_ptr(),
                nr = in(reg) self.nr,
                st = in(reg) state.as_mut_ptr(),
                p = inout(reg) data.as_ptr() => _,
                n = inout(reg) n => _,
            );
        }
    }
}
