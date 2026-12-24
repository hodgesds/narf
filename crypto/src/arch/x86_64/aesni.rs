// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): arch/x86/crypto/aesni-intel_glue.c,
// lib/crypto/x86/aes.h (driver names, priorities and the request shapes
// only; the assembly here is written from the Intel manuals).
// Linux kernel credits: see LICENSES.md.

//! AES-NI: the shared key schedule and the legacy-SSE block kernels.
//!
//! Sources: Intel SDM vol. 2 (`AESENC`, `AESENCLAST`, `AESDEC`,
//! `AESDECLAST`, `AESIMC`, `AESKEYGENASSIST`, `PSHUFB`, `PADDQ`,
//! `PADDD`); Intel, "Advanced Encryption Standard (AES) New Instructions
//! Set" white paper (Gueron, rev. 3.01), §4 (key expansion with
//! `AESKEYGENASSIST`) and §5 (the equivalent inverse cipher with
//! `AESIMC`); FIPS 197 §5.2 / §5.3.5; SP 800-38A (ECB, CBC, CTR); IEEE
//! 1619-2018 §5 (XTS).
//!
//! Every function here is `unsafe` with one contract: the caller is
//! inside [`crate::simd::section`] (or a wide section, which saves more)
//! on a CPU with AES-NI and SSSE3. The kernels name every register they
//! use and declare each `xmm` they touch clobbered; the kernel target is
//! soft-float, so nothing else holds vector state across them.
//!
//! Key material: [`AesKey`] holds both schedules and zeroes them on drop.
//! The key-expansion words live in a local array that is zeroed before
//! return. Nothing here branches on, or indexes memory with, key or data
//! bytes.

use zeroize::Zeroize;

/// Encryption and decryption round keys (up to 15 each, for AES-256),
/// 16-byte aligned for the `m128` operands of the legacy-SSE kernels.
#[repr(C, align(64))]
pub(crate) struct AesKey {
    /// `enc[i]` is round key `i` (FIPS 197 `w[4i..4i+4]`).
    pub(crate) enc: [[u8; 16]; 15],
    /// The equivalent-inverse-cipher schedule: `dec[0] = enc[nr]`,
    /// `dec[i] = InvMixColumns(enc[nr - i])`, `dec[nr] = enc[0]`.
    pub(crate) dec: [[u8; 16]; 15],
    /// Number of rounds: 10, 12 or 14.
    pub(crate) rounds: usize,
}

impl core::fmt::Debug for AesKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AesKey")
            .field("rounds", &self.rounds)
            .finish_non_exhaustive()
    }
}

impl Drop for AesKey {
    fn drop(&mut self) {
        self.enc.zeroize();
        self.dec.zeroize();
    }
}

impl AesKey {
    /// An empty (all-zero) schedule, to be filled by [`AesKey::expand`].
    pub(crate) const fn empty() -> Self {
        Self {
            enc: [[0; 16]; 15],
            dec: [[0; 16]; 15],
            rounds: 0,
        }
    }

    /// Expand a 16-, 24- or 32-byte key into both schedules. Returns
    /// false (leaving the schedule empty) for any other length.
    ///
    /// # Safety
    /// Inside a section, with AES-NI.
    pub(crate) unsafe fn expand(&mut self, key: &[u8]) -> bool {
        let nk = key.len() / 4;
        if !matches!(key.len(), 16 | 24 | 32) {
            return false;
        }
        let nr = nk + 6;
        let total = 4 * (nr + 1);
        let mut w = [0u32; 60];
        for (i, c) in key.chunks_exact(4).enumerate() {
            w[i] = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        }
        let mut rcon = 1u32;
        for i in nk..total {
            let mut t = w[i - 1];
            if i % nk == 0 {
                // SAFETY: the caller's section and AES-NI.
                let (_, rot) = unsafe { sub_word(t) };
                t = rot ^ rcon;
                // xtime(rcon) in GF(2^8); rcon is public.
                rcon = (rcon << 1) ^ (0x11b & 0u32.wrapping_sub(rcon >> 7));
            } else if nk > 6 && i % nk == 4 {
                // SAFETY: as above.
                t = unsafe { sub_word(t) }.0;
            }
            w[i] = w[i - nk] ^ t;
        }
        for (r, rk) in self.enc.iter_mut().enumerate().take(nr + 1) {
            for j in 0..4 {
                rk[4 * j..4 * j + 4].copy_from_slice(&w[4 * r + j].to_le_bytes());
            }
        }
        w.zeroize();
        self.rounds = nr;
        self.dec[0] = self.enc[nr];
        self.dec[nr] = self.enc[0];
        for i in 1..nr {
            let src = self.enc[nr - i].as_ptr();
            let dst = self.dec[i].as_mut_ptr();
            // SAFETY: both name 16 aligned bytes of this key; the caller's
            // section and AES-NI. Clobbers xmm0.
            unsafe {
                core::arch::asm!(
                    "aesimc xmm0, [{s}]",
                    "movdqa [{d}], xmm0",
                    s = in(reg) src,
                    d = in(reg) dst,
                    out("xmm0") _,
                    options(nostack, preserves_flags),
                );
            }
        }
        true
    }

    /// Pointer to the encryption schedule.
    pub(crate) fn enc_ptr(&self) -> *const u8 {
        self.enc.as_ptr().cast()
    }

    /// Pointer to the decryption schedule.
    pub(crate) fn dec_ptr(&self) -> *const u8 {
        self.dec.as_ptr().cast()
    }
}

/// `(SubWord(w), RotWord(SubWord(w)))` (FIPS 197 §5.2) through
/// `AESKEYGENASSIST` with a zero round constant: with `w` in dword 1 of
/// the source, dword 0 of the result is `SubWord(w)` and dword 1 is
/// `RotWord(SubWord(w))`. Words are little-endian (byte 0 lowest), as the
/// instruction reads them.
///
/// # Safety
/// Inside a section, with AES-NI.
unsafe fn sub_word(w: u32) -> (u32, u32) {
    let r: u64;
    // SAFETY: register-only; the caller's section and AES-NI. Clobbers
    // xmm0 and xmm1.
    unsafe {
        core::arch::asm!(
            "movq xmm0, {x}",
            "aeskeygenassist xmm1, xmm0, 0",
            "movq {r}, xmm1",
            "pxor xmm0, xmm0",
            "pxor xmm1, xmm1",
            x = in(reg) u64::from(w) << 32,
            r = lateout(reg) r,
            out("xmm0") _, out("xmm1") _,
            options(nomem, nostack, preserves_flags),
        );
    }
    (r as u32, (r >> 32) as u32)
}

/// A 16-byte aligned constant for `m128` operands.
#[repr(C, align(16))]
pub(crate) struct Align16(pub(crate) [u8; 16]);

/// `PSHUFB` mask reversing the bytes of a block (big-endian counter ↔
/// little-endian integer; GHASH ↔ POLYVAL byte order).
pub(crate) static BSWAP: Align16 = Align16([15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0]);

/// One added to the low quadword (`PADDQ`) or the low doubleword
/// (`PADDD`): the counter step of [`ctr`].
pub(crate) static ONE: Align16 = Align16([1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

/// `$op xmm0..xmm7, $src`.
#[rustfmt::skip]
macro_rules! on8 {
    ($op:literal, $src:literal) => {
        concat!(
            $op, " xmm0, ", $src, "\n", $op, " xmm1, ", $src, "\n",
            $op, " xmm2, ", $src, "\n", $op, " xmm3, ", $src, "\n",
            $op, " xmm4, ", $src, "\n", $op, " xmm5, ", $src, "\n",
            $op, " xmm6, ", $src, "\n", $op, " xmm7, ", $src, "\n",
        )
    };
}

/// Load eight blocks at `{d}` into xmm0..xmm7.
#[rustfmt::skip]
macro_rules! load8 {
    () => {
        concat!(
            "movdqu xmm0, [{d}]\n", "movdqu xmm1, [{d} + 16]\n",
            "movdqu xmm2, [{d} + 32]\n", "movdqu xmm3, [{d} + 48]\n",
            "movdqu xmm4, [{d} + 64]\n", "movdqu xmm5, [{d} + 80]\n",
            "movdqu xmm6, [{d} + 96]\n", "movdqu xmm7, [{d} + 112]\n",
        )
    };
}

/// Store xmm0..xmm7 as eight blocks at `{d}`.
#[rustfmt::skip]
macro_rules! store8 {
    () => {
        concat!(
            "movdqu [{d}], xmm0\n", "movdqu [{d} + 16], xmm1\n",
            "movdqu [{d} + 32], xmm2\n", "movdqu [{d} + 48], xmm3\n",
            "movdqu [{d} + 64], xmm4\n", "movdqu [{d} + 80], xmm5\n",
            "movdqu [{d} + 96], xmm6\n", "movdqu [{d} + 112], xmm7\n",
        )
    };
}

/// XOR the eight blocks at `{d}` into xmm0..xmm7 (xmm12 scratch; legacy
/// SSE `pxor` needs an aligned memory operand, the data is not).
#[rustfmt::skip]
macro_rules! xor8 {
    () => {
        concat!(
            "movdqu xmm12, [{d}]\n", "pxor xmm0, xmm12\n",
            "movdqu xmm12, [{d} + 16]\n", "pxor xmm1, xmm12\n",
            "movdqu xmm12, [{d} + 32]\n", "pxor xmm2, xmm12\n",
            "movdqu xmm12, [{d} + 48]\n", "pxor xmm3, xmm12\n",
            "movdqu xmm12, [{d} + 64]\n", "pxor xmm4, xmm12\n",
            "movdqu xmm12, [{d} + 80]\n", "pxor xmm5, xmm12\n",
            "movdqu xmm12, [{d} + 96]\n", "pxor xmm6, xmm12\n",
            "movdqu xmm12, [{d} + 112]\n", "pxor xmm7, xmm12\n",
        )
    };
}

/// The rounds of eight blocks in xmm0..xmm7 under the schedule at `{k}`:
/// whitening, `{r} - 1` middle rounds, the last round. xmm8 holds the
/// round key; `{p}` and `{c}` are scratch.
#[rustfmt::skip]
macro_rules! rounds8 {
    ($round:literal, $last:literal) => {
        concat!(
            "movdqa xmm8, [{k}]\n",
            on8!("pxor", "xmm8"),
            "lea {p}, [{k} + 16]\n",
            "lea {c}, [{r} - 1]\n",
            "20:\n",
            "movdqa xmm8, [{p}]\n",
            on8!($round, "xmm8"),
            "add {p}, 16\n",
            "dec {c}\n",
            "jnz 20b\n",
            "movdqa xmm8, [{p}]\n",
            on8!($last, "xmm8"),
        )
    };
}

/// The rounds of one block in xmm0 (memory round-key operands are
/// aligned).
#[rustfmt::skip]
macro_rules! rounds1 {
    ($round:literal, $last:literal) => {
        concat!(
            "pxor xmm0, [{k}]\n",
            "lea {p}, [{k} + 16]\n",
            "lea {c}, [{r} - 1]\n",
            "21:\n",
            $round, " xmm0, [{p}]\n",
            "add {p}, 16\n",
            "dec {c}\n",
            "jnz 21b\n",
            $last, " xmm0, [{p}]\n",
        )
    };
}

macro_rules! ecb_kernel {
    ($name:ident, $round:literal, $last:literal, $sched:ident) => {
        /// ECB over `n` blocks at `data`, in place, eight at a time.
        ///
        /// # Safety
        /// Inside a section, with AES-NI; `data` is `n * 16` writable
        /// bytes.
        pub(crate) unsafe fn $name(key: &AesKey, data: *mut u8, n: usize) {
            // SAFETY: the caller's contract; round keys are aligned.
            unsafe {
                core::arch::asm!(
                    "cmp {n}, 8",
                    "jb 3f",
                    "2:",
                    load8!(),
                    rounds8!($round, $last),
                    store8!(),
                    "add {d}, 128",
                    "sub {n}, 8",
                    "cmp {n}, 8",
                    "jae 2b",
                    "3:",
                    "test {n}, {n}",
                    "jz 5f",
                    "4:",
                    "movdqu xmm0, [{d}]",
                    rounds1!($round, $last),
                    "movdqu [{d}], xmm0",
                    "add {d}, 16",
                    "dec {n}",
                    "jnz 4b",
                    "5:",
                    k = in(reg) key.$sched(),
                    r = in(reg) key.rounds,
                    d = inout(reg) data => _,
                    n = inout(reg) n => _,
                    p = out(reg) _,
                    c = out(reg) _,
                    out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                    out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                    out("xmm8") _,
                    options(nostack),
                );
            }
        }
    };
}

ecb_kernel!(ecb_enc, "aesenc", "aesenclast", enc_ptr);
ecb_kernel!(ecb_dec, "aesdec", "aesdeclast", dec_ptr);

/// Encrypt one block in place.
///
/// # Safety
/// Inside a section, with AES-NI.
pub(crate) unsafe fn enc_block(key: &AesKey, b: &mut [u8; 16]) {
    // SAFETY: one writable block.
    unsafe { ecb_enc(key, b.as_mut_ptr(), 1) }
}

/// Decrypt one block in place.
///
/// # Safety
/// Inside a section, with AES-NI.
pub(crate) unsafe fn dec_block(key: &AesKey, b: &mut [u8; 16]) {
    // SAFETY: one writable block.
    unsafe { ecb_dec(key, b.as_mut_ptr(), 1) }
}

/// CBC encryption of `n` blocks in place; `iv` is the chaining value in
/// and the last ciphertext block out. Serial by construction.
///
/// # Safety
/// Inside a section, with AES-NI; `data` is `n * 16` writable bytes.
pub(crate) unsafe fn cbc_enc(key: &AesKey, iv: &mut [u8; 16], data: *mut u8, n: usize) {
    // SAFETY: the caller's contract.
    unsafe {
        core::arch::asm!(
            "movdqu xmm0, [{iv}]",
            "test {n}, {n}",
            "jz 3f",
            "2:",
            "movdqu xmm1, [{d}]",
            "pxor xmm0, xmm1",
            rounds1!("aesenc", "aesenclast"),
            "movdqu [{d}], xmm0",
            "add {d}, 16",
            "dec {n}",
            "jnz 2b",
            "3:",
            "movdqu [{iv}], xmm0",
            k = in(reg) key.enc_ptr(),
            r = in(reg) key.rounds,
            iv = in(reg) iv.as_mut_ptr(),
            d = inout(reg) data => _,
            n = inout(reg) n => _,
            p = out(reg) _,
            c = out(reg) _,
            out("xmm0") _, out("xmm1") _,
            options(nostack),
        );
    }
}

/// CBC-MAC: `state = E(state ^ block)` over `n` blocks at `data` (read
/// only). The chain of CMAC, XCBC, `cbcmac` and CCM.
///
/// # Safety
/// Inside a section, with AES-NI; `data` is `n * 16` readable bytes.
pub(crate) unsafe fn cbcmac(key: &AesKey, state: &mut [u8; 16], data: *const u8, n: usize) {
    // SAFETY: the caller's contract.
    unsafe {
        core::arch::asm!(
            "movdqu xmm0, [{s}]",
            "test {n}, {n}",
            "jz 3f",
            "2:",
            "movdqu xmm1, [{d}]",
            "pxor xmm0, xmm1",
            rounds1!("aesenc", "aesenclast"),
            "add {d}, 16",
            "dec {n}",
            "jnz 2b",
            "3:",
            "movdqu [{s}], xmm0",
            k = in(reg) key.enc_ptr(),
            r = in(reg) key.rounds,
            s = in(reg) state.as_mut_ptr(),
            d = inout(reg) data => _,
            n = inout(reg) n => _,
            p = out(reg) _,
            c = out(reg) _,
            out("xmm0") _, out("xmm1") _,
            options(nostack),
        );
    }
}

/// CBC decryption of `n` blocks in place, eight at a time; `iv` is the
/// chaining value in and the last ciphertext block out. Every ciphertext
/// block a group needs is read before the group is stored, so in-place
/// operation is safe.
///
/// # Safety
/// Inside a section, with AES-NI; `data` is `n * 16` writable bytes.
pub(crate) unsafe fn cbc_dec(key: &AesKey, iv: &mut [u8; 16], data: *mut u8, n: usize) {
    // SAFETY: the caller's contract; round keys are aligned.
    unsafe {
        core::arch::asm!(
            "movdqu xmm15, [{iv}]",
            "cmp {n}, 8",
            "jb 3f",
            "2:",
            load8!(),
            rounds8!("aesdec", "aesdeclast"),
            "pxor xmm0, xmm15",
            "movdqu xmm9, [{d}]", "pxor xmm1, xmm9",
            "movdqu xmm9, [{d} + 16]", "pxor xmm2, xmm9",
            "movdqu xmm9, [{d} + 32]", "pxor xmm3, xmm9",
            "movdqu xmm9, [{d} + 48]", "pxor xmm4, xmm9",
            "movdqu xmm9, [{d} + 64]", "pxor xmm5, xmm9",
            "movdqu xmm9, [{d} + 80]", "pxor xmm6, xmm9",
            "movdqu xmm9, [{d} + 96]", "pxor xmm7, xmm9",
            "movdqu xmm15, [{d} + 112]",
            store8!(),
            "add {d}, 128",
            "sub {n}, 8",
            "cmp {n}, 8",
            "jae 2b",
            "3:",
            "test {n}, {n}",
            "jz 5f",
            "4:",
            "movdqu xmm0, [{d}]",
            "movdqa xmm9, xmm0",
            rounds1!("aesdec", "aesdeclast"),
            "pxor xmm0, xmm15",
            "movdqa xmm15, xmm9",
            "movdqu [{d}], xmm0",
            "add {d}, 16",
            "dec {n}",
            "jnz 4b",
            "5:",
            "movdqu [{iv}], xmm15",
            k = in(reg) key.dec_ptr(),
            r = in(reg) key.rounds,
            iv = in(reg) iv.as_mut_ptr(),
            d = inout(reg) data => _,
            n = inout(reg) n => _,
            p = out(reg) _,
            c = out(reg) _,
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            out("xmm8") _, out("xmm9") _, out("xmm15") _,
            options(nostack),
        );
    }
}

/// How a counter-mode kernel turns its counter register into a block and
/// steps it.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub(crate) enum CtrKind {
    /// `ctr(aes)`, CCM: the counter is a 128-bit big-endian integer, kept
    /// byte-reversed (a little-endian integer) and stepped on its low
    /// quadword; the caller splits a request where that quadword would
    /// wrap. `PSHUFB` restores big-endian order.
    Be128,
    /// GCM's `inc32`: as [`CtrKind::Be128`] but stepped on the low
    /// doubleword only, which wraps modulo 2^32 as SP 800-38D §6.2
    /// requires.
    Inc32,
    /// XCTR: the counter is the little-endian block index, XORed with the
    /// IV.
    Xctr,
}

macro_rules! ctr_kernel {
    ($name:ident, $add:literal, $mk:literal) => {
        /// Counter-mode keystream XORed into `n` blocks at `data`, eight
        /// at a time. `ctr` is the counter register's memory image, in and
        /// out (advanced by `n`); `aux` is [`BSWAP`] or the XCTR IV.
        ///
        /// # Safety
        /// Inside a section, with AES-NI and SSSE3; `data` is `n * 16`
        /// writable bytes.
        unsafe fn $name(key: &AesKey, ctr: &mut [u8; 16], aux: &[u8; 16], data: *mut u8, n: usize) {
            // SAFETY: the caller's contract; round keys and ONE are
            // aligned.
            unsafe {
                core::arch::asm!(
                    "movdqu xmm9, [{ctr}]",
                    "movdqa xmm10, [{one}]",
                    "movdqu xmm11, [{aux}]",
                    "cmp {n}, 8",
                    "jb 3f",
                    "2:",
                    "movdqa xmm0, xmm9", concat!($add, " xmm9, xmm10"),
                    "movdqa xmm1, xmm9", concat!($add, " xmm9, xmm10"),
                    "movdqa xmm2, xmm9", concat!($add, " xmm9, xmm10"),
                    "movdqa xmm3, xmm9", concat!($add, " xmm9, xmm10"),
                    "movdqa xmm4, xmm9", concat!($add, " xmm9, xmm10"),
                    "movdqa xmm5, xmm9", concat!($add, " xmm9, xmm10"),
                    "movdqa xmm6, xmm9", concat!($add, " xmm9, xmm10"),
                    "movdqa xmm7, xmm9", concat!($add, " xmm9, xmm10"),
                    on8!($mk, "xmm11"),
                    rounds8!("aesenc", "aesenclast"),
                    xor8!(),
                    store8!(),
                    "add {d}, 128",
                    "sub {n}, 8",
                    "cmp {n}, 8",
                    "jae 2b",
                    "3:",
                    "test {n}, {n}",
                    "jz 5f",
                    "4:",
                    "movdqa xmm0, xmm9",
                    concat!($add, " xmm9, xmm10"),
                    concat!($mk, " xmm0, xmm11"),
                    rounds1!("aesenc", "aesenclast"),
                    "movdqu xmm12, [{d}]",
                    "pxor xmm0, xmm12",
                    "movdqu [{d}], xmm0",
                    "add {d}, 16",
                    "dec {n}",
                    "jnz 4b",
                    "5:",
                    "movdqu [{ctr}], xmm9",
                    k = in(reg) key.enc_ptr(),
                    r = in(reg) key.rounds,
                    ctr = in(reg) ctr.as_mut_ptr(),
                    one = in(reg) ONE.0.as_ptr(),
                    aux = in(reg) aux.as_ptr(),
                    d = inout(reg) data => _,
                    n = inout(reg) n => _,
                    p = out(reg) _,
                    c = out(reg) _,
                    out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                    out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                    out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
                    out("xmm12") _,
                    options(nostack),
                );
            }
        }
    };
}

ctr_kernel!(ctr_be128, "paddq", "pshufb");
ctr_kernel!(ctr_inc32, "paddd", "pshufb");
ctr_kernel!(ctr_xctr, "paddq", "pxor");

/// Counter-mode keystream over `n` whole blocks (see [`CtrKind`]).
///
/// # Safety
/// Inside a section, with AES-NI and SSSE3; `data` is `n * 16` writable
/// bytes; for [`CtrKind::Be128`] the low quadword of `ctr` does not wrap
/// within `n` steps.
pub(crate) unsafe fn ctr(
    kind: CtrKind,
    key: &AesKey,
    ctr: &mut [u8; 16],
    iv: &[u8; 16],
    data: *mut u8,
    n: usize,
) {
    // SAFETY: forwarded contract.
    unsafe {
        match kind {
            CtrKind::Be128 => ctr_be128(key, ctr, &BSWAP.0, data, n),
            CtrKind::Inc32 => ctr_inc32(key, ctr, &BSWAP.0, data, n),
            CtrKind::Xctr => ctr_xctr(key, ctr, iv, data, n),
        }
    }
}

/// `[0x87, 0, 1, 0]` as dwords: where the two carries of an XTS doubling
/// land (see [`xts_kernel`]).
#[repr(C, align(16))]
struct Align16u32([u32; 4]);
static GF_MASK: Align16u32 = Align16u32([0x87, 0, 1, 0]);

/// One XTS doubling of xmm`$t` (`T·α`, IEEE 1619 §5.2), xmm9 scratch,
/// xmm11 holding [`GF_MASK`]. `paddq` shifts each 64-bit half left by
/// one; `psrad 31` turns each dword's top bit into a mask, `pshufd 0x93`
/// moves dword 3's mask to dword 0 and dword 1's to dword 2, and the AND
/// keeps the reduction `0x87` (bit 127 out) and the carry into bit 64
/// (bit 63 out).
#[rustfmt::skip]
macro_rules! xts_double {
    ($t:literal) => {
        concat!(
            "movdqa xmm9, ", $t, "\n",
            "psrad xmm9, 31\n",
            "pshufd xmm9, xmm9, 0x93\n",
            "pand xmm9, xmm11\n",
            "paddq ", $t, ", ", $t, "\n",
            "pxor ", $t, ", xmm9\n",
        )
    };
}

macro_rules! xts_kernel {
    ($name:ident, $round:literal, $last:literal) => {
        /// XTS over `n` whole blocks at `data` in place, four at a time.
        /// `tweak` is the encrypted tweak of the first block in and the
        /// tweak of the block after the last out. `key` is the data key;
        /// the decrypting kernel uses its decryption schedule.
        ///
        /// Registers: xmm0-xmm3 data, xmm4-xmm7 their tweaks, xmm8 the
        /// next tweak, xmm9 scratch, xmm10 the round key, xmm11 GF_MASK.
        ///
        /// # Safety
        /// Inside a section, with AES-NI; `data` is `n * 16` writable
        /// bytes.
        unsafe fn $name(k: *const u8, rounds: usize, tweak: &mut [u8; 16], data: *mut u8, n: usize) {
            // SAFETY: the caller's contract; every m128 operand is an
            // aligned round key or GF_MASK.
            unsafe {
                core::arch::asm!(
                    "movdqu xmm8, [{t}]",
                    "movdqa xmm11, [{mask}]",
                    "cmp {n}, 4",
                    "jb 5f",
                    "3:",
                    "movdqa xmm4, xmm8",
                    "movdqa xmm5, xmm4", xts_double!("xmm5"),
                    "movdqa xmm6, xmm5", xts_double!("xmm6"),
                    "movdqa xmm7, xmm6", xts_double!("xmm7"),
                    "movdqa xmm8, xmm7", xts_double!("xmm8"),
                    "movdqu xmm0, [{d}]",
                    "movdqu xmm1, [{d} + 16]",
                    "movdqu xmm2, [{d} + 32]",
                    "movdqu xmm3, [{d} + 48]",
                    "pxor xmm0, xmm4",
                    "pxor xmm1, xmm5",
                    "pxor xmm2, xmm6",
                    "pxor xmm3, xmm7",
                    "movdqa xmm10, [{k}]",
                    "pxor xmm0, xmm10",
                    "pxor xmm1, xmm10",
                    "pxor xmm2, xmm10",
                    "pxor xmm3, xmm10",
                    "lea {p}, [{k} + 16]",
                    "lea {c}, [{r} - 1]",
                    "4:",
                    "movdqa xmm10, [{p}]",
                    concat!($round, " xmm0, xmm10"),
                    concat!($round, " xmm1, xmm10"),
                    concat!($round, " xmm2, xmm10"),
                    concat!($round, " xmm3, xmm10"),
                    "add {p}, 16",
                    "dec {c}",
                    "jnz 4b",
                    "movdqa xmm10, [{p}]",
                    concat!($last, " xmm0, xmm10"),
                    concat!($last, " xmm1, xmm10"),
                    concat!($last, " xmm2, xmm10"),
                    concat!($last, " xmm3, xmm10"),
                    "pxor xmm0, xmm4",
                    "pxor xmm1, xmm5",
                    "pxor xmm2, xmm6",
                    "pxor xmm3, xmm7",
                    "movdqu [{d}], xmm0",
                    "movdqu [{d} + 16], xmm1",
                    "movdqu [{d} + 32], xmm2",
                    "movdqu [{d} + 48], xmm3",
                    "add {d}, 64",
                    "sub {n}, 4",
                    "cmp {n}, 4",
                    "jae 3b",
                    "5:",
                    "test {n}, {n}",
                    "jz 8f",
                    "6:",
                    "movdqu xmm0, [{d}]",
                    "pxor xmm0, xmm8",
                    "pxor xmm0, [{k}]",
                    "lea {p}, [{k} + 16]",
                    "lea {c}, [{r} - 1]",
                    "7:",
                    concat!($round, " xmm0, [{p}]"),
                    "add {p}, 16",
                    "dec {c}",
                    "jnz 7b",
                    concat!($last, " xmm0, [{p}]"),
                    "pxor xmm0, xmm8",
                    "movdqu [{d}], xmm0",
                    xts_double!("xmm8"),
                    "add {d}, 16",
                    "dec {n}",
                    "jnz 6b",
                    "8:",
                    "movdqu [{t}], xmm8",
                    t = in(reg) tweak.as_mut_ptr(),
                    k = in(reg) k,
                    r = in(reg) rounds,
                    mask = in(reg) GF_MASK.0.as_ptr(),
                    d = inout(reg) data => _,
                    n = inout(reg) n => _,
                    p = out(reg) _,
                    c = out(reg) _,
                    out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                    out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                    out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
                    options(nostack),
                );
            }
        }
    };
}

xts_kernel!(xts_enc_kernel, "aesenc", "aesenclast");
xts_kernel!(xts_dec_kernel, "aesdec", "aesdeclast");

/// XTS over `n` whole blocks in place (see [`xts_kernel`]); `tweak` is
/// the encrypted tweak in and the next block's tweak out.
///
/// # Safety
/// Inside a section, with AES-NI; `data` is `n * 16` writable bytes.
pub(crate) unsafe fn xts(enc: bool, key: &AesKey, tweak: &mut [u8; 16], data: *mut u8, n: usize) {
    // SAFETY: forwarded contract.
    unsafe {
        if enc {
            xts_enc_kernel(key.enc_ptr(), key.rounds, tweak, data, n);
        } else {
            xts_dec_kernel(key.dec_ptr(), key.rounds, tweak, data, n);
        }
    }
}
