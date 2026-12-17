// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crc/x86/crc32.h,
// lib/crc/x86/crc-t10dif.h, lib/crc/x86/crc64.h,
// lib/crc/x86/crc-pclmul-template.S, lib/crc/x86/crc-pclmul-template.h
// (which variants exist, that one folding template serves every width
// and bit order, and when each runs; no code or constants taken),
// crypto/crc32.c, crypto/crc32c.c (the shash semantics).
// Linux kernel credits: see LICENSES.md.

//! CRC folding on carry-less multiplies, for every CRC Linux folds on
//! x86: CRC-32 (IEEE 802.3, reflected 0xEDB88320), CRC-32C (Castagnoli,
//! reflected 0x82F63B78), CRC-T10DIF (0x8BB7, MSB first), CRC-64/ECMA-182
//! (`crc64_be`, MSB first) and CRC-64/NVME (`crc64_nvme`, reflected).
//! Three instruction sets: PCLMULQDQ on four `xmm` lanes (64 bytes a
//! step), VPCLMULQDQ on four `ymm` (128 bytes a step) and VPCLMULQDQ
//! with AVX-512 on four `zmm` (256 bytes a step).
//!
//! Folding (Gopal et al., "Fast CRC Computation for Generic Polynomials
//! Using PCLMULQDQ Instruction", Intel, 2009): a 128-bit lane `V` with
//! `n` bytes after it contributes `V · x^(8n)` to the message, so any
//! `V' ≡ V · x^D (mod G)` below 128 bits may stand for it `D` bits
//! later. With `V = H · x^64 + L`, `V' = H · (x^(D+64) mod G) ⊕ L ·
//! (x^D mod G)`, two carry-less products of at most 64 × 64 bits.
//! MSB-first CRCs byte-reverse every lane (`pshufb`), so the high
//! quadword is `H`; reflected CRCs load lanes as they are, the low
//! quadword is `H` bit-reversed, the product of two bit-reversed
//! quadwords is the reversed product times `x`, and the constants
//! become `x^(D+63)` and `x^(D-1)`, bit-reversed. Either way
//! [`fold_pair`] lays the constants out so one `pclmulqdq 0x00` /
//! `0x11` pair folds any CRC. The constants are computed at build time
//! from the generator polynomial and checked by the host tests against
//! a bitwise CRC, with a software model of each lane layout.
//!
//! The running state enters by XOR into the first lane (a raw CRC
//! update from state `s` equals the update from zero with `s` XORed
//! into the first `width / 8` message bytes). The last lane is not
//! Barrett-reduced: written back in message order and run through the
//! table code from state zero, it gives the same CRC, and the table
//! code takes the tail. Bulk input is cut into 4 KiB sections.
//!
//! QEMU's TCG has no AVX-512, so the kernel tests never run the `zmm`
//! path: [`verified`] checks every path against the table code on the
//! CPU before anything selects it.

use core::sync::atomic::{AtomicU8, Ordering};

use crate::simd::{caps, section, section_wide};

/// Bytes per SIMD section.
const CHUNK: usize = 4096;

/// Which CRC.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum CrcPoly {
    /// CRC-32 (IEEE 802.3, Linux `crc32_le`).
    Ieee,
    /// CRC-32C (Castagnoli, Linux `crc32c`).
    Castagnoli,
    /// CRC-T10DIF (Linux `crc_t10dif_update`).
    T10dif,
    /// CRC-64/ECMA-182 (Linux `crc64_be`).
    Crc64Be,
    /// CRC-64/NVME, raw (Linux `crc64_nvme` inverts around it).
    Crc64Nvme,
}

impl CrcPoly {
    /// Every CRC here.
    pub(crate) const ALL: [CrcPoly; 5] = [
        CrcPoly::Ieee,
        CrcPoly::Castagnoli,
        CrcPoly::T10dif,
        CrcPoly::Crc64Be,
        CrcPoly::Crc64Nvme,
    ];
}

/// Which folding instruction set.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum CrcIsa {
    /// PCLMULQDQ on `xmm`, from 64 bytes.
    Pclmul,
    /// VPCLMULQDQ on `ymm` (with AVX2), from 256 bytes.
    Vpclmul,
    /// VPCLMULQDQ on `zmm` (with AVX-512 F/BW/VL), from 512 bytes.
    Vpclmul512,
}

impl CrcIsa {
    /// Every instruction set, narrowest first.
    pub(crate) const ALL: [CrcIsa; 3] = [CrcIsa::Pclmul, CrcIsa::Vpclmul, CrcIsa::Vpclmul512];

    /// The shortest section it folds; shorter ones go to the next
    /// narrower set.
    fn min_len(self) -> usize {
        match self {
            CrcIsa::Pclmul => 64,
            CrcIsa::Vpclmul => 256,
            // Linux: CRC32C_PCLMUL_BREAKEVEN for the AVX-512 crc32c.
            CrcIsa::Vpclmul512 => 512,
        }
    }

    fn narrower(self) -> Option<CrcIsa> {
        match self {
            CrcIsa::Pclmul => None,
            CrcIsa::Vpclmul => Some(CrcIsa::Pclmul),
            CrcIsa::Vpclmul512 => Some(CrcIsa::Vpclmul),
        }
    }
}

/// A CRC as the folding code sees it.
#[derive(Copy, Clone)]
struct Spec {
    /// Width in bits: 16, 32 or 64.
    width: u32,
    /// Generator without `x^width`, normal form (bit `i` is `x^i`).
    poly: u64,
    /// Reflected (LSB-first).
    lsb: bool,
}

impl Spec {
    const fn mask(self) -> u64 {
        u64::MAX >> (64 - self.width)
    }
}

const IEEE: Spec = Spec {
    width: 32,
    poly: 0x04c1_1db7,
    lsb: true,
};
const CASTAGNOLI: Spec = Spec {
    width: 32,
    poly: 0x1edc_6f41,
    lsb: true,
};
const T10DIF: Spec = Spec {
    width: 16,
    poly: 0x8bb7,
    lsb: false,
};
const CRC64_BE: Spec = Spec {
    width: 64,
    poly: 0x42f0_e1eb_a9ea_3693,
    lsb: false,
};
const CRC64_NVME: Spec = Spec {
    width: 64,
    poly: 0xad93_d235_94c9_3659,
    lsb: true,
};

/// `x^n mod G`, bit `i` the coefficient of `x^i`.
const fn xpow_mod(n: u32, s: Spec) -> u64 {
    let top = 1u64 << (s.width - 1);
    let mut r = 1u64;
    let mut i = 0;
    while i < n {
        let carry = r & top != 0;
        r = (r << 1) & s.mask();
        if carry {
            r ^= s.poly;
        }
        i += 1;
    }
    r
}

/// The constants folding a lane `d` bits forward, for the low and the
/// high quadword of the lane as loaded.
const fn fold_pair(d: u32, s: Spec) -> [u64; 2] {
    if s.lsb {
        [
            xpow_mod(d + 63, s).reverse_bits(),
            xpow_mod(d - 1, s).reverse_bits(),
        ]
    } else {
        [xpow_mod(d, s), xpow_mod(d + 64, s)]
    }
}

/// Fold constants. The assembly addresses the fields by offset:
/// `bswap` 0, `k128` 16, `k256` 32, `k512` 48, `k1024` 64, `k2048` 80.
#[repr(C, align(64))]
struct Consts {
    /// `pshufb` mask reversing a lane's bytes (MSB-first CRCs).
    bswap: [u8; 16],
    /// One lane (16 bytes) forward: the last folds.
    k128: [u64; 2],
    /// One `ymm` forward.
    k256: [u64; 2],
    /// Four `xmm` lanes, or one `zmm`, forward.
    k512: [u64; 2],
    /// Four `ymm` forward.
    k1024: [u64; 2],
    /// Four `zmm` forward.
    k2048: [u64; 2],
}

const _: () = {
    assert!(core::mem::offset_of!(Consts, k128) == 16);
    assert!(core::mem::offset_of!(Consts, k256) == 32);
    assert!(core::mem::offset_of!(Consts, k512) == 48);
    assert!(core::mem::offset_of!(Consts, k1024) == 64);
    assert!(core::mem::offset_of!(Consts, k2048) == 80);
};

const fn consts(s: Spec) -> Consts {
    let mut bswap = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        bswap[i] = 15 - i as u8;
        i += 1;
    }
    Consts {
        bswap,
        k128: fold_pair(128, s),
        k256: fold_pair(256, s),
        k512: fold_pair(512, s),
        k1024: fold_pair(1024, s),
        k2048: fold_pair(2048, s),
    }
}

static K_IEEE: Consts = consts(IEEE);
static K_CASTAGNOLI: Consts = consts(CASTAGNOLI);
static K_T10DIF: Consts = consts(T10DIF);
static K_CRC64_BE: Consts = consts(CRC64_BE);
static K_CRC64_NVME: Consts = consts(CRC64_NVME);

/// The byte-at-a-time table: entry `b` is the CRC of byte `b` from
/// zero (MSB first: fed into the top byte).
const fn table(s: Spec) -> [u64; 256] {
    let mut t = [0u64; 256];
    let rpoly = s.poly.reverse_bits() >> (64 - s.width);
    let top = 1u64 << (s.width - 1);
    let mut i = 0;
    while i < 256 {
        let mut c = if s.lsb {
            i as u64
        } else {
            (i as u64) << (s.width - 8)
        };
        let mut b = 0;
        while b < 8 {
            c = if s.lsb {
                (c >> 1) ^ if c & 1 != 0 { rpoly } else { 0 }
            } else {
                ((c << 1) & s.mask()) ^ if c & top != 0 { s.poly } else { 0 }
            };
            b += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

static TAB_IEEE: [u64; 256] = table(IEEE);
static TAB_CASTAGNOLI: [u64; 256] = table(CASTAGNOLI);
static TAB_T10DIF: [u64; 256] = table(T10DIF);
static TAB_CRC64_BE: [u64; 256] = table(CRC64_BE);
static TAB_CRC64_NVME: [u64; 256] = table(CRC64_NVME);

impl CrcPoly {
    fn spec(self) -> Spec {
        match self {
            CrcPoly::Ieee => IEEE,
            CrcPoly::Castagnoli => CASTAGNOLI,
            CrcPoly::T10dif => T10DIF,
            CrcPoly::Crc64Be => CRC64_BE,
            CrcPoly::Crc64Nvme => CRC64_NVME,
        }
    }

    fn consts(self) -> &'static Consts {
        match self {
            CrcPoly::Ieee => &K_IEEE,
            CrcPoly::Castagnoli => &K_CASTAGNOLI,
            CrcPoly::T10dif => &K_T10DIF,
            CrcPoly::Crc64Be => &K_CRC64_BE,
            CrcPoly::Crc64Nvme => &K_CRC64_NVME,
        }
    }

    fn table(self) -> &'static [u64; 256] {
        match self {
            CrcPoly::Ieee => &TAB_IEEE,
            CrcPoly::Castagnoli => &TAB_CASTAGNOLI,
            CrcPoly::T10dif => &TAB_T10DIF,
            CrcPoly::Crc64Be => &TAB_CRC64_BE,
            CrcPoly::Crc64Nvme => &TAB_CRC64_NVME,
        }
    }

    /// The running CRC as a lane to XOR into the first lane as loaded.
    fn init_lane(self, crc: u64) -> Lane {
        let s = self.spec();
        let crc = crc & s.mask();
        Lane(if s.lsb {
            [crc, 0]
        } else {
            [0, crc << (64 - s.width)]
        })
    }
}

/// Raw CRC update a byte at a time (no pre/post inversion; the
/// reference, and the path for short input and the folded remainder).
/// The state is in the low `width` bits.
pub(crate) fn crc_table(poly: CrcPoly, mut crc: u64, data: &[u8]) -> u64 {
    let s = poly.spec();
    let t = poly.table();
    crc &= s.mask();
    if s.lsb {
        for &b in data {
            crc = t[((crc ^ u64::from(b)) & 0xff) as usize] ^ (crc >> 8);
        }
    } else {
        let sh = s.width - 8;
        for &b in data {
            crc = ((crc << 8) & s.mask()) ^ t[(((crc >> sh) ^ u64::from(b)) & 0xff) as usize];
        }
    }
    crc
}

/// A 16-byte-aligned lane (the first-lane XOR).
#[repr(C, align(16))]
struct Lane([u64; 2]);

/// Load 16 bytes at `[p + $o]` into `xmm$r`, byte-reversed for `msb`
/// (mask in `xmm6`).
macro_rules! ld_x {
    (lsb, $r:literal, $o:literal) => {
        concat!("movdqu xmm", $r, ", [{p} + ", $o, "]\n")
    };
    (msb, $r:literal, $o:literal) => {
        concat!(
            "movdqu xmm",
            $r,
            ", [{p} + ",
            $o,
            "]\n",
            "pshufb xmm",
            $r,
            ", xmm6\n",
        )
    };
}

/// VEX form of [`ld_x`].
macro_rules! ld_vx {
    (lsb, $r:literal, $o:literal) => {
        concat!("vmovdqu xmm", $r, ", [{p} + ", $o, "]\n")
    };
    (msb, $r:literal, $o:literal) => {
        concat!(
            "vmovdqu xmm",
            $r,
            ", [{p} + ",
            $o,
            "]\n",
            "vpshufb xmm",
            $r,
            ", xmm",
            $r,
            ", xmm6\n",
        )
    };
}

/// Load 32 bytes into `ymm$r`, each lane byte-reversed for `msb`.
macro_rules! ld_y {
    (lsb, $r:literal, $o:literal) => {
        concat!("vmovdqu ymm", $r, ", [{p} + ", $o, "]\n")
    };
    (msb, $r:literal, $o:literal) => {
        concat!(
            "vmovdqu ymm",
            $r,
            ", [{p} + ",
            $o,
            "]\n",
            "vpshufb ymm",
            $r,
            ", ymm",
            $r,
            ", ymm6\n",
        )
    };
}

/// Load 64 bytes into `zmm$r`, each lane byte-reversed for `msb`.
macro_rules! ld_z {
    (lsb, $r:literal, $o:literal) => {
        concat!("vmovdqu64 zmm", $r, ", [{p} + ", $o, "]\n")
    };
    (msb, $r:literal, $o:literal) => {
        concat!(
            "vmovdqu64 zmm",
            $r,
            ", [{p} + ",
            $o,
            "]\n",
            "vpshufb zmm",
            $r,
            ", zmm",
            $r,
            ", zmm6\n",
        )
    };
}

/// Fold `xmm$x` forward (constants in `xmm7`, `xmm5` scratch) and XOR
/// the 16 bytes at `[p + $o]` into it (`xmm4`).
macro_rules! fold_x {
    ($m:tt, $x:literal, $o:literal) => {
        concat!(
            "movdqa xmm5, xmm",
            $x,
            "\n",
            "pclmulqdq xmm",
            $x,
            ", xmm7, 0x00\n",
            "pclmulqdq xmm5, xmm7, 0x11\n",
            "pxor xmm",
            $x,
            ", xmm5\n",
            ld_x!($m, "4", $o),
            "pxor xmm",
            $x,
            ", xmm4\n",
        )
    };
}

/// Fold `xmm$x` forward into `xmm$y`.
macro_rules! fold_x_into {
    ($x:literal, $y:literal) => {
        concat!(
            "movdqa xmm5, xmm",
            $x,
            "\n",
            "pclmulqdq xmm",
            $x,
            ", xmm7, 0x00\n",
            "pclmulqdq xmm5, xmm7, 0x11\n",
            "pxor xmm",
            $y,
            ", xmm",
            $x,
            "\n",
            "pxor xmm",
            $y,
            ", xmm5\n",
        )
    };
}

/// VEX `xmm0` fold onto the next 16 bytes.
macro_rules! fold_vx {
    ($m:tt) => {
        concat!(
            "vpclmulqdq xmm5, xmm0, xmm7, 0x00\n",
            "vpclmulqdq xmm0, xmm0, xmm7, 0x11\n",
            "vpxor xmm0, xmm0, xmm5\n",
            ld_vx!($m, "4", "0"),
            "vpxor xmm0, xmm0, xmm4\n",
        )
    };
}

/// Fold `ymm$x` forward (constants in `ymm7`) onto the 32 bytes at
/// `[p + $o]`.
macro_rules! fold_y {
    ($m:tt, $x:literal, $o:literal) => {
        concat!(
            "vpclmulqdq ymm5, ymm",
            $x,
            ", ymm7, 0x00\n",
            "vpclmulqdq ymm",
            $x,
            ", ymm",
            $x,
            ", ymm7, 0x11\n",
            "vpxor ymm",
            $x,
            ", ymm",
            $x,
            ", ymm5\n",
            ld_y!($m, "4", $o),
            "vpxor ymm",
            $x,
            ", ymm",
            $x,
            ", ymm4\n",
        )
    };
}

/// Fold `ymm$x` forward into `ymm$y`.
macro_rules! fold_y_into {
    ($x:literal, $y:literal) => {
        concat!(
            "vpclmulqdq ymm5, ymm",
            $x,
            ", ymm7, 0x00\n",
            "vpclmulqdq ymm",
            $x,
            ", ymm",
            $x,
            ", ymm7, 0x11\n",
            "vpxor ymm",
            $y,
            ", ymm",
            $y,
            ", ymm5\n",
            "vpxor ymm",
            $y,
            ", ymm",
            $y,
            ", ymm",
            $x,
            "\n",
        )
    };
}

/// Fold `zmm$x` forward (constants in `zmm7`) onto the 64 bytes at
/// `[p + $o]`: the two products and the data in one three-way XOR.
macro_rules! fold_z {
    ($m:tt, $x:literal, $o:literal) => {
        concat!(
            "vpclmulqdq zmm5, zmm", $x, ", zmm7, 0x00\n",
            "vpclmulqdq zmm", $x, ", zmm", $x, ", zmm7, 0x11\n",
            ld_z!($m, "4", $o),
            "vpternlogq zmm", $x, ", zmm5, zmm4, 0x96\n",
        )
    };
}

/// Fold `zmm$x` forward into `zmm$y`.
macro_rules! fold_z_into {
    ($x:literal, $y:literal) => {
        concat!(
            "vpclmulqdq zmm5, zmm",
            $x,
            ", zmm7, 0x00\n",
            "vpclmulqdq zmm",
            $x,
            ", zmm",
            $x,
            ", zmm7, 0x11\n",
            "vpternlogq zmm",
            $y,
            ", zmm",
            $x,
            ", zmm5, 0x96\n",
        )
    };
}

/// The two lanes of `ymm3`, the earlier folded 128 bits onto the
/// later, into `xmm0`.
macro_rules! ymm3_to_xmm0 {
    () => {
        concat!(
            "vmovdqa xmm7, [{k} + 16]\n",
            "vextracti128 xmm4, ymm3, 1\n",
            "vpclmulqdq xmm5, xmm3, xmm7, 0x00\n",
            "vpclmulqdq xmm3, xmm3, xmm7, 0x11\n",
            "vpxor xmm0, xmm3, xmm5\n",
            "vpxor xmm0, xmm0, xmm4\n",
        )
    };
}

macro_rules! fold_fns {
    ($xmm:ident, $ymm:ident, $zmm:ident, $m:tt) => {
        /// Fold `data` (a non-zero multiple of 16 bytes) on PCLMULQDQ
        /// from the first-lane XOR `init` down to one lane, stored to
        /// `out` as loaded: four lanes 512 bits a step from 64 bytes,
        /// then one lane 128 bits a step.
        ///
        /// # Safety
        /// Inside [`crate::simd::section`] on a CPU with PCLMULQDQ (and
        /// SSSE3 for the byte-reversing MSB-first form).
        unsafe fn $xmm(k: &Consts, init: &Lane, data: &[u8], out: &mut [u8; 16]) {
            debug_assert!(!data.is_empty() && data.len() % 16 == 0);
            // SAFETY: per the contract; reads `data.len()` bytes from
            // `data`, the 16-byte-aligned constants and `init`, writes
            // 16 bytes to `out`.
            unsafe {
                core::arch::asm!(
                    "movdqa xmm6, [{k}]",
                    "cmp {n}, 64",
                    "jb 7f",
                    ld_x!($m, "0", "0"),
                    ld_x!($m, "1", "16"),
                    ld_x!($m, "2", "32"),
                    ld_x!($m, "3", "48"),
                    "pxor xmm0, [{init}]",
                    "add {p}, 64",
                    "sub {n}, 64",
                    "movdqa xmm7, [{k} + 48]",
                    "cmp {n}, 64",
                    "jb 3f",
                    "2:",
                    fold_x!($m, "0", "0"),
                    fold_x!($m, "1", "16"),
                    fold_x!($m, "2", "32"),
                    fold_x!($m, "3", "48"),
                    "add {p}, 64",
                    "sub {n}, 64",
                    "cmp {n}, 64",
                    "jae 2b",
                    "3:",
                    "movdqa xmm7, [{k} + 16]",
                    fold_x_into!("0", "1"),
                    fold_x_into!("1", "2"),
                    fold_x_into!("2", "3"),
                    "movdqa xmm0, xmm3",
                    "jmp 4f",
                    "7:",
                    ld_x!($m, "0", "0"),
                    "pxor xmm0, [{init}]",
                    "add {p}, 16",
                    "sub {n}, 16",
                    "movdqa xmm7, [{k} + 16]",
                    "4:",
                    "test {n}, {n}",
                    "jz 5f",
                    "6:",
                    fold_x!($m, "0", "0"),
                    "add {p}, 16",
                    "sub {n}, 16",
                    "jnz 6b",
                    "5:",
                    "movdqu [{o}], xmm0",
                    p = inout(reg) data.as_ptr() => _,
                    n = inout(reg) data.len() => _,
                    k = in(reg) core::ptr::from_ref(k),
                    init = in(reg) init.0.as_ptr(),
                    o = in(reg) out.as_mut_ptr(),
                    out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                    out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                    options(nostack),
                );
            }
        }

        /// As the PCLMULQDQ fold with VPCLMULQDQ on `ymm`: four
        /// registers 1024 bits a step, one 256 bits a step, then its two
        /// lanes into one and a last 16-byte block. `data` is a
        /// multiple of 16 bytes, at least 128.
        ///
        /// # Safety
        /// Inside [`crate::simd::section_wide`] on a CPU with AVX2 and
        /// VPCLMULQDQ.
        unsafe fn $ymm(k: &Consts, init: &Lane, data: &[u8], out: &mut [u8; 16]) {
            debug_assert!(data.len() >= 128 && data.len() % 16 == 0);
            // SAFETY: per the contract; reads `data.len()` bytes, the
            // constants and `init`, writes 16 bytes to `out`.
            unsafe {
                core::arch::asm!(
                    "vbroadcasti128 ymm6, [{k}]",
                    ld_y!($m, "0", "0"),
                    ld_y!($m, "1", "32"),
                    ld_y!($m, "2", "64"),
                    ld_y!($m, "3", "96"),
                    "vmovdqa xmm4, [{init}]",
                    "vpxor ymm0, ymm0, ymm4",
                    "add {p}, 128",
                    "sub {n}, 128",
                    "vbroadcasti128 ymm7, [{k} + 64]",
                    "cmp {n}, 128",
                    "jb 3f",
                    "2:",
                    fold_y!($m, "0", "0"),
                    fold_y!($m, "1", "32"),
                    fold_y!($m, "2", "64"),
                    fold_y!($m, "3", "96"),
                    "add {p}, 128",
                    "sub {n}, 128",
                    "cmp {n}, 128",
                    "jae 2b",
                    "3:",
                    "vbroadcasti128 ymm7, [{k} + 32]",
                    fold_y_into!("0", "1"),
                    fold_y_into!("1", "2"),
                    fold_y_into!("2", "3"),
                    "cmp {n}, 32",
                    "jb 4f",
                    "6:",
                    fold_y!($m, "3", "0"),
                    "add {p}, 32",
                    "sub {n}, 32",
                    "cmp {n}, 32",
                    "jae 6b",
                    "4:",
                    ymm3_to_xmm0!(),
                    "test {n}, {n}",
                    "jz 5f",
                    fold_vx!($m),
                    "5:",
                    "vmovdqu [{o}], xmm0",
                    "vzeroupper",
                    p = inout(reg) data.as_ptr() => _,
                    n = inout(reg) data.len() => _,
                    k = in(reg) core::ptr::from_ref(k),
                    init = in(reg) init.0.as_ptr(),
                    o = in(reg) out.as_mut_ptr(),
                    out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                    out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                    options(nostack),
                );
            }
        }

        /// As the PCLMULQDQ fold with VPCLMULQDQ on `zmm`: four
        /// registers 2048 bits a step, one 512 bits a step, then its
        /// four lanes into two (256 bits) and one (128 bits), then the
        /// last 16-byte blocks. `data` is a multiple of 16 bytes, at
        /// least 256. Only `zmm0`–`zmm7` and no mask registers: the
        /// crate is not built with AVX-512, so the compiler cannot be
        /// told about the others (see [`super::vaes`]).
        ///
        /// # Safety
        /// Inside [`crate::simd::section_wide`] with `avx512` on a CPU
        /// with AVX-512 F/BW and VPCLMULQDQ.
        unsafe fn $zmm(k: &Consts, init: &Lane, data: &[u8], out: &mut [u8; 16]) {
            debug_assert!(data.len() >= 256 && data.len() % 16 == 0);
            // SAFETY: per the contract; reads `data.len()` bytes, the
            // constants and `init`, writes 16 bytes to `out`.
            unsafe {
                core::arch::asm!(
                    "vbroadcasti32x4 zmm6, [{k}]",
                    ld_z!($m, "0", "0"),
                    ld_z!($m, "1", "64"),
                    ld_z!($m, "2", "128"),
                    ld_z!($m, "3", "192"),
                    "vmovdqa xmm4, [{init}]",
                    "vpxorq zmm0, zmm0, zmm4",
                    "add {p}, 256",
                    "sub {n}, 256",
                    "vbroadcasti32x4 zmm7, [{k} + 80]",
                    "cmp {n}, 256",
                    "jb 3f",
                    "2:",
                    fold_z!($m, "0", "0"),
                    fold_z!($m, "1", "64"),
                    fold_z!($m, "2", "128"),
                    fold_z!($m, "3", "192"),
                    "add {p}, 256",
                    "sub {n}, 256",
                    "cmp {n}, 256",
                    "jae 2b",
                    "3:",
                    "vbroadcasti32x4 zmm7, [{k} + 48]",
                    fold_z_into!("0", "1"),
                    fold_z_into!("1", "2"),
                    fold_z_into!("2", "3"),
                    "cmp {n}, 64",
                    "jb 4f",
                    "6:",
                    fold_z!($m, "3", "0"),
                    "add {p}, 64",
                    "sub {n}, 64",
                    "cmp {n}, 64",
                    "jae 6b",
                    "4:",
                    // Lanes 0-1 of zmm3 256 bits onto lanes 2-3.
                    "vbroadcasti128 ymm7, [{k} + 32]",
                    "vextracti64x4 ymm4, zmm3, 1",
                    "vpclmulqdq ymm5, ymm3, ymm7, 0x00",
                    "vpclmulqdq ymm3, ymm3, ymm7, 0x11",
                    "vpxor ymm3, ymm3, ymm5",
                    "vpxor ymm3, ymm3, ymm4",
                    ymm3_to_xmm0!(),
                    "test {n}, {n}",
                    "jz 5f",
                    "8:",
                    fold_vx!($m),
                    "add {p}, 16",
                    "sub {n}, 16",
                    "jnz 8b",
                    "5:",
                    "vmovdqu [{o}], xmm0",
                    "vzeroupper",
                    p = inout(reg) data.as_ptr() => _,
                    n = inout(reg) data.len() => _,
                    k = in(reg) core::ptr::from_ref(k),
                    init = in(reg) init.0.as_ptr(),
                    o = in(reg) out.as_mut_ptr(),
                    out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
                    out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
                    options(nostack),
                );
            }
        }
    };
}

fold_fns!(fold_xmm_lsb, fold_ymm_lsb, fold_zmm_lsb, lsb);
fold_fns!(fold_xmm_msb, fold_ymm_msb, fold_zmm_msb, msb);

/// Whether this CPU can fold with `isa`.
pub(crate) fn supported(isa: CrcIsa) -> bool {
    let c = caps();
    match isa {
        // SSSE3 for the MSB-first byte reversal; every PCLMULQDQ CPU
        // has it.
        CrcIsa::Pclmul => c.pclmul && c.ssse3,
        CrcIsa::Vpclmul => c.vpclmulqdq && c.avx2,
        CrcIsa::Vpclmul512 => c.vpclmulqdq && c.avx512,
    }
}

/// Whether `zmm` code is preferred here (Linux `have_avx512()` in
/// `lib/crc/x86/crc-pclmul-template.h`: AVX-512 BW/VL usable and not an
/// `X86_FEATURE_PREFER_YMM` core).
pub(crate) fn zmm_preferred() -> bool {
    supported(CrcIsa::Vpclmul512) && !caps().prefer_ymm
}

/// Fold one section (at most [`CHUNK`] bytes) with `isa` or, when the
/// section is too short for it, the widest narrower set it fills.
fn update_chunk(poly: CrcPoly, isa: CrcIsa, crc: u64, chunk: &[u8]) -> u64 {
    let bulk = chunk.len() & !15;
    let mut isa = Some(isa);
    while let Some(i) = isa {
        if bulk >= i.min_len() {
            break;
        }
        isa = i.narrower();
    }
    let Some(isa) = isa else {
        return crc_table(poly, crc, chunk);
    };
    let k = poly.consts();
    let init = poly.init_lane(crc);
    let lsb = poly.spec().lsb;
    let d = &chunk[..bulk];
    let mut lane = [0u8; 16];
    let folded = match isa {
        CrcIsa::Pclmul => {
            // SAFETY: inside a section on a PCLMULQDQ + SSSE3 CPU
            // (`supported`); `d` is a non-zero multiple of 16 bytes.
            section(|| unsafe {
                if lsb {
                    fold_xmm_lsb(k, &init, d, &mut lane);
                } else {
                    fold_xmm_msb(k, &init, d, &mut lane);
                }
            });
            true
        }
        // SAFETY: inside a wide section on an AVX2 + VPCLMULQDQ CPU;
        // `d` is a multiple of 16 bytes, at least 256.
        CrcIsa::Vpclmul => section_wide(false, || unsafe {
            if lsb {
                fold_ymm_lsb(k, &init, d, &mut lane);
            } else {
                fold_ymm_msb(k, &init, d, &mut lane);
            }
        })
        .is_some(),
        // SAFETY: inside an AVX-512 wide section on an AVX-512 +
        // VPCLMULQDQ CPU; `d` is a multiple of 16 bytes, at least 512.
        CrcIsa::Vpclmul512 => section_wide(true, || unsafe {
            if lsb {
                fold_zmm_lsb(k, &init, d, &mut lane);
            } else {
                fold_zmm_msb(k, &init, d, &mut lane);
            }
        })
        .is_some(),
    };
    if !folded {
        return crc_table(poly, crc, chunk);
    }
    if !lsb {
        lane.reverse();
    }
    crc_table(poly, crc_table(poly, 0, &lane), &chunk[bulk..])
}

/// Raw CRC update (no pre/post inversion: Linux `crc32_le`, `crc32c`,
/// `crc_t10dif_update`, `crc64_be`, and the inner `crc64_nvme`) of
/// `data` from `crc`, folding with `isa` (sections too short for it
/// with a narrower set, the shortest with the table). None when the
/// CPU lacks `isa`; a refused wide section runs that section through
/// the table code.
pub(crate) fn crc_update(poly: CrcPoly, isa: CrcIsa, mut crc: u64, data: &[u8]) -> Option<u64> {
    if !supported(isa) {
        return None;
    }
    crc &= poly.spec().mask();
    for chunk in data.chunks(CHUNK) {
        crc = update_chunk(poly, isa, crc, chunk);
    }
    Some(crc)
}

/// The fold the library functions use for `len` bytes, if any beats the
/// table: `zmm` from 512 bytes where it is preferred, `ymm` from 256,
/// `xmm` from 64, once [`verified`].
pub(crate) fn best(len: usize) -> Option<CrcIsa> {
    if len < CrcIsa::Pclmul.min_len() || !supported(CrcIsa::Pclmul) || !verified() {
        return None;
    }
    if len >= CrcIsa::Vpclmul512.min_len() && zmm_preferred() {
        Some(CrcIsa::Vpclmul512)
    } else if len >= CrcIsa::Vpclmul.min_len() && supported(CrcIsa::Vpclmul) {
        Some(CrcIsa::Vpclmul)
    } else {
        Some(CrcIsa::Pclmul)
    }
}

/// Library dispatch: the raw update of `data` from `crc` on the best
/// fold for its length, or None when the table code should run.
pub(crate) fn lib_update(poly: CrcPoly, crc: u64, data: &[u8]) -> Option<u64> {
    crc_update(poly, best(data.len())?, crc, data)
}

/// 0: not checked, 1: a fold path disagreed with the table code, 2:
/// all agreed. Guards the API registrations and the library dispatch
/// against a mis-folding CPU or assembler before anything selects them.
static CHECKED: AtomicU8 = AtomicU8::new(0);

/// Whether every supported fold path matches the table code for every
/// CRC on a buffer that reaches each path's main loop, its one-register
/// loop and its 16-byte tail, checked once.
pub(crate) fn verified() -> bool {
    match CHECKED.load(Ordering::Relaxed) {
        2 => return true,
        1 => return false,
        _ => {}
    }
    let mut buf = [0u8; 1150];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(97) ^ (i >> 8) as u8;
    }
    let mut ok = true;
    for poly in CrcPoly::ALL {
        let want = crc_table(poly, 0x1234_5678_9abc_def0, &buf);
        for isa in CrcIsa::ALL {
            if let Some(got) = crc_update(poly, isa, 0x1234_5678_9abc_def0, &buf) {
                ok &= got == want;
            }
        }
    }
    CHECKED.store(if ok { 2 } else { 1 }, Ordering::Relaxed);
    ok
}

/// `narf_lib::crc32::crc32_le` on this CPU (Linux `crc32_le_arch`,
/// `lib/crc/x86/crc32.h`): the library fold for the buffer's length
/// ([`best`]: zmm, ymm or xmm), the table code below 64 bytes or when no
/// fold is usable (a forced-portable test, or a CPU the probe now reports
/// without them).
#[cfg(feature = "kernel")]
fn lib_crc32_le(crc: u32, data: &[u8]) -> u32 {
    let crc = u64::from(crc);
    lib_update(CrcPoly::Ieee, crc, data).unwrap_or_else(|| crc_table(CrcPoly::Ieee, crc, data))
        as u32
}

/// Install the fold behind `narf_lib::crc32::crc32_le`, which cannot
/// enter a SIMD section itself, once [`verified`] has matched every fold
/// path with the table code. Returns whether it is installed.
#[cfg(feature = "kernel")]
pub(crate) fn install_lib() -> bool {
    if !supported(CrcIsa::Pclmul) || !verified() {
        return false;
    }
    narf_lib::crc32::install_crc32_le_fold(lib_crc32_le);
    true
}

/// The crypto API side: `crc32-{pclmul,vpclmul,vpclmul-avx512}`,
/// `crc32c-{pclmul,vpclmul,vpclmul-avx512}` and `crc32c-intel` (SSE4.2
/// `crc32`, the three-way `narf_lib::crc32c`), with Linux's shash
/// semantics: an optional 4-byte little-endian seed (default 0 for
/// `crc32`, `!0` for `crc32c`), a 4-byte little-endian digest (`crc32c`
/// inverted). CRC-T10DIF and CRC64 have no crypto API name in Linux
/// v7.3, so they are library functions only (`crate::crc`).
///
/// Linux v7.3 has generic `crc32` / `crc32c` drivers (`*-lib`); NARF's
/// come with the arm64 lane. Until those names have vectors here the
/// registrations are refused and ignored.
#[cfg(feature = "kernel")]
pub(crate) mod api {
    use alloc::string::String;
    use alloc::sync::Arc;
    use alloc::vec::Vec;

    use super::{crc_update, supported, verified, zmm_preferred, CrcIsa, CrcPoly};
    use crate::api::{ready, AlgInfo, CryptoError, CryptoFuture, HashImpl, Imp, Kind};
    use crate::arch::register_cpu;

    /// Linux's `crc32c_arch`: below this the `crc32` instruction beats
    /// folding (`CRC32C_PCLMUL_BREAKEVEN`).
    const CRC32C_FOLD_MIN: usize = 512;

    #[derive(Copy, Clone)]
    enum How {
        Fold(CrcIsa),
        /// `narf_lib::crc32c` (SSE4.2 `crc32`, three streams).
        Sse42,
        /// Linux `crc32c_arch` with AVX-512 folding: `crc32`
        /// instructions below 512 bytes, `zmm` folding from there.
        Sse42Zmm,
    }

    struct CrcHash {
        poly: CrcPoly,
        how: How,
    }

    impl HashImpl for CrcHash {
        fn digest(&self, key: &[u8], data: Vec<u8>) -> CryptoFuture {
            let castagnoli = self.poly == CrcPoly::Castagnoli;
            let seed = match key.len() {
                0 if castagnoli => !0,
                0 => 0,
                4 => u32::from_le_bytes([key[0], key[1], key[2], key[3]]),
                _ => return ready(Err(CryptoError::BadKey)),
            };
            let crc = match self.how {
                How::Fold(isa) => crc_update(self.poly, isa, seed.into(), &data).map(|c| c as u32),
                How::Sse42 => Some(narf_lib::crc32c::crc32c(seed, &data)),
                How::Sse42Zmm if data.len() < CRC32C_FOLD_MIN => {
                    Some(narf_lib::crc32c::crc32c(seed, &data))
                }
                How::Sse42Zmm => {
                    crc_update(self.poly, CrcIsa::Vpclmul512, seed.into(), &data).map(|c| c as u32)
                }
            };
            let Some(crc) = crc else {
                return ready(Err(CryptoError::Hardware));
            };
            let out = if castagnoli { !crc } else { crc };
            ready(Ok(out.to_le_bytes().to_vec()))
        }
    }

    /// Register the CRC drivers this CPU supports.
    pub(crate) fn register(failed: &mut Vec<String>) {
        let c = crate::simd::caps();
        let mut add = |name: &str, driver: &str, rank: u32, poly: CrcPoly, how: How| {
            let info = AlgInfo {
                name: String::from(name),
                driver: String::from(driver),
                priority: crate::api::PRIORITY_CPU + rank,
                kind: Kind::Hash,
                block_size: 1,
                out_size: 4,
                iv_size: 0,
                key_sizes: alloc::vec![0, 4],
                offload: false,
            };
            let imp: Arc<dyn HashImpl> = Arc::new(CrcHash { poly, how });
            register_cpu(info, Imp::Hash(imp), failed);
        };
        if c.sse42 {
            add(
                "crc32c",
                "crc32c-intel",
                10,
                CrcPoly::Castagnoli,
                How::Sse42,
            );
        }
        if !verified() {
            return;
        }
        // The `zmm` drivers rank above the `ymm` ones unless this is a
        // core Linux keeps on `ymm` (`X86_FEATURE_PREFER_YMM`).
        let zmm_rank = if zmm_preferred() { 30 } else { 15 };
        for (isa, sfx, rank) in [
            (CrcIsa::Pclmul, "pclmul", 0),
            (CrcIsa::Vpclmul, "vpclmul", 20),
            (CrcIsa::Vpclmul512, "vpclmul-avx512", zmm_rank),
        ] {
            if !supported(isa) {
                continue;
            }
            add(
                "crc32",
                &alloc::format!("crc32-{sfx}"),
                rank,
                CrcPoly::Ieee,
                How::Fold(isa),
            );
            // CRC-32C folding ranks below `crc32c-intel`: Linux uses the
            // three-way `crc32` loop unless AVX-512 folding is there, and
            // then still `crc32` below 512 bytes.
            let (rank, how) = match isa {
                CrcIsa::Vpclmul512 if c.sse42 => (zmm_rank, How::Sse42Zmm),
                _ => (rank / 4, How::Fold(isa)),
            };
            add(
                "crc32c",
                &alloc::format!("crc32c-{sfx}"),
                rank,
                CrcPoly::Castagnoli,
                how,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use alloc::vec::Vec;

    /// Bit-at-a-time reference (the shape of Linux
    /// `lib/crc/tests/crc_kunit.c` `crc_ref`): no table, no folding.
    fn bitwise(poly: CrcPoly, mut crc: u64, data: &[u8]) -> u64 {
        let s = poly.spec();
        let rpoly = s.poly.reverse_bits() >> (64 - s.width);
        crc &= s.mask();
        for &b in data {
            for j in 0..8 {
                if s.lsb {
                    crc ^= u64::from(b >> j) & 1;
                    crc = (crc >> 1) ^ if crc & 1 != 0 { rpoly } else { 0 };
                } else {
                    crc ^= (u64::from(b >> (7 - j)) & 1) << (s.width - 1);
                    let carry = crc >> (s.width - 1) & 1 != 0;
                    crc = ((crc << 1) & s.mask()) ^ if carry { s.poly } else { 0 };
                }
            }
        }
        crc
    }

    fn bytes(n: usize, mut x: u64) -> Vec<u8> {
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    /// The check values (CRC of ASCII "123456789") of CRC-32/ISO-HDLC,
    /// CRC-32/ISCSI, CRC-16/T10-DIF, CRC-64/ECMA-182 and CRC-64/NVME,
    /// as listed in Greg Cook's catalogue of parametrised CRC algorithms
    /// (reveng.sourceforge.io); recomputed for NARF with a bitwise CRC.
    #[test]
    fn check_values() {
        let c = b"123456789";
        let m32 = 0xffff_ffff;
        assert_eq!(crc_table(CrcPoly::Ieee, m32, c) ^ m32, 0xCBF4_3926);
        assert_eq!(crc_table(CrcPoly::Castagnoli, m32, c) ^ m32, 0xE306_9283);
        assert_eq!(crc_table(CrcPoly::T10dif, 0, c), 0xD0DB);
        assert_eq!(crc_table(CrcPoly::Crc64Be, 0, c), 0x6C40_DF5F_0B49_7347);
        assert_eq!(!crc_table(CrcPoly::Crc64Nvme, !0, c), 0xAE8B_1486_0A79_9888);
        for poly in CrcPoly::ALL {
            let d = bytes(300, 7);
            assert_eq!(crc_table(poly, 0x55aa, &d), bitwise(poly, 0x55aa, &d));
        }
    }

    fn clmul(a: u64, b: u64) -> u128 {
        let mut r = 0u128;
        for i in 0..64 {
            if b >> i & 1 != 0 {
                r ^= u128::from(a) << i;
            }
        }
        r
    }

    type L = [u64; 2];

    fn load(poly: CrcPoly, b: &[u8]) -> L {
        let mut l: [u8; 16] = b[..16].try_into().unwrap();
        if !poly.spec().lsb {
            l.reverse();
        }
        let v = u128::from_le_bytes(l);
        [v as u64, (v >> 64) as u64]
    }

    fn fold(poly: CrcPoly, v: L, d: u32) -> L {
        let k = fold_pair(d, poly.spec());
        let p = clmul(v[0], k[0]) ^ clmul(v[1], k[1]);
        [p as u64, (p >> 64) as u64]
    }

    fn x(a: L, b: L) -> L {
        [a[0] ^ b[0], a[1] ^ b[1]]
    }

    /// The `ymm` (`w` = 2) and `zmm` (`w` = 4) folds lane by lane in
    /// software, with the constants the assembly loads: four registers
    /// of `w` lanes, the register reductions, the lane reductions and
    /// the 16-byte tail. Checks the `zmm` layout on machines without
    /// AVX-512.
    fn model(poly: CrcPoly, w: usize, crc: u64, data: &[u8]) -> u64 {
        let bulk = data.len() & !15;
        assert!(bulk >= 64 * w);
        let reg =
            |p: usize| -> Vec<L> { (0..w).map(|j| load(poly, &data[p + 16 * j..])).collect() };
        let fold_reg =
            |r: &[L], d: u32| -> Vec<L> { r.iter().map(|&l| fold(poly, l, d)).collect() };
        let xr = |a: &[L], b: &[L]| -> Vec<L> { a.iter().zip(b).map(|(&a, &b)| x(a, b)).collect() };
        let step = 16 * w;
        let mut v: Vec<Vec<L>> = (0..4).map(|i| reg(i * step)).collect();
        v[0][0] = x(v[0][0], poly.init_lane(crc).0);
        let mut p = 4 * step;
        let dreg = 128 * w as u32;
        while bulk - p >= 4 * step {
            for (i, vi) in v.iter_mut().enumerate() {
                *vi = xr(&fold_reg(vi, 4 * dreg), &reg(p + i * step));
            }
            p += 4 * step;
        }
        for i in 0..3 {
            let f = fold_reg(&v[i], dreg);
            v[i + 1] = xr(&v[i + 1], &f);
        }
        let mut r = v[3].clone();
        while bulk - p >= step {
            r = xr(&fold_reg(&r, dreg), &reg(p));
            p += step;
        }
        if w == 4 {
            let lo = fold_reg(&r[..2], 256);
            r = xr(&lo, &r[2..]);
        }
        let mut acc = x(fold(poly, r[0], 128), r[1]);
        while p < bulk {
            acc = x(fold(poly, acc, 128), load(poly, &data[p..]));
            p += 16;
        }
        let mut lane = (u128::from(acc[0]) | u128::from(acc[1]) << 64).to_le_bytes();
        if !poly.spec().lsb {
            lane.reverse();
        }
        crc_table(poly, crc_table(poly, 0, &lane), &data[bulk..])
    }

    /// The fold installed behind `narf_lib::crc32::crc32_le` equals the
    /// table code (the host process owns its SIMD registers).
    #[cfg(feature = "kernel")]
    #[test]
    fn lib_crc32_le_fold_matches_table() {
        if !install_lib() {
            std::eprintln!("no PCLMULQDQ on this CPU; skipped");
            return;
        }
        assert!(narf_lib::crc32::crc32_le_accelerated());
        let m: Vec<u8> = (0..5000u32).map(|i| (i * 131 + 7) as u8).collect();
        for n in [0usize, 15, 63, 64, 65, 255, 256, 257, 1000, 4096, 4999] {
            for seed in [0u32, !0, 0xdead_beef] {
                assert_eq!(
                    narf_lib::crc32::crc32_le(seed, &m[1..=n]),
                    narf_lib::crc32::crc32_le_portable(seed, &m[1..=n]),
                    "len {n}"
                );
            }
        }
    }

    #[test]
    fn wide_layouts_match_bitwise() {
        let buf = bytes(3000, 0x1234_5678_9abc_def1);
        for poly in CrcPoly::ALL {
            for (w, lens) in [
                (
                    2usize,
                    &[128usize, 143, 160, 255, 256, 288, 300, 383, 511, 1000][..],
                ),
                (
                    4,
                    &[256, 271, 320, 383, 448, 512, 513, 591, 1000, 2047, 2900][..],
                ),
            ] {
                for &len in lens {
                    for seed in [0u64, !0, 0xa5a5_5a5a_0f0f_f0f0] {
                        let d = &buf[3..3 + len];
                        assert_eq!(
                            model(poly, w, seed, d),
                            bitwise(poly, seed, d),
                            "{poly:?} w={w} len={len}"
                        );
                    }
                }
            }
        }
    }

    /// Every fold path this CPU has, against the bitwise CRC, for every
    /// CRC, around each path's thresholds and the 4 KiB sections, from
    /// unaligned starts.
    #[test]
    fn folds_match_bitwise() {
        let buf = bytes(20000, 0x0bad_c0de_dead_beef);
        let mut any = false;
        for isa in CrcIsa::ALL {
            if !supported(isa) {
                std::eprintln!("{isa:?} not on this CPU; skipped");
                continue;
            }
            any = true;
            for poly in CrcPoly::ALL {
                for len in [
                    0usize, 15, 16, 17, 31, 63, 64, 65, 79, 80, 127, 128, 191, 255, 256, 257, 271,
                    287, 300, 383, 384, 511, 512, 513, 527, 575, 576, 767, 768, 1023, 1024, 1040,
                    4095, 4096, 4097, 4111, 8192, 12345, 19990,
                ] {
                    for off in [0usize, 1, 7] {
                        let d = &buf[off..off + len];
                        for seed in [0u64, !0, 0xA5A5_5A5A_3C3C_C3C3] {
                            let want = bitwise(poly, seed, d);
                            assert_eq!(
                                crc_update(poly, isa, seed, d),
                                Some(want),
                                "{poly:?} {isa:?} len={len} off={off}"
                            );
                        }
                    }
                }
            }
        }
        assert!(!any || verified());
    }

    /// The `xmm` engine below 64 bytes (only the engine, not the
    /// dispatch, goes that low), and the library choice for every
    /// length class.
    #[test]
    fn short_and_dispatched() {
        if !supported(CrcIsa::Pclmul) {
            std::eprintln!("no PCLMULQDQ; skipped");
            return;
        }
        let buf = bytes(5000, 42);
        for poly in CrcPoly::ALL {
            for len in (16..=80).step_by(16).chain([200, 300, 600, 4500]) {
                let d = &buf[5..5 + len];
                let init = poly.init_lane(0x77);
                let mut lane = [0u8; 16];
                let bulk = len & !15;
                // SAFETY: in a section on a PCLMULQDQ + SSSE3 CPU;
                // `bulk` is a non-zero multiple of 16.
                section(|| unsafe {
                    if poly.spec().lsb {
                        fold_xmm_lsb(poly.consts(), &init, &d[..bulk], &mut lane);
                    } else {
                        fold_xmm_msb(poly.consts(), &init, &d[..bulk], &mut lane);
                    }
                });
                if !poly.spec().lsb {
                    lane.reverse();
                }
                let got = crc_table(poly, crc_table(poly, 0, &lane), &d[bulk..]);
                assert_eq!(got, bitwise(poly, 0x77, d), "{poly:?} xmm len={len}");
                let want = bitwise(poly, 3, d);
                assert_eq!(lib_update(poly, 3, d).unwrap_or(want), want);
            }
        }
    }
}
