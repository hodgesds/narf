// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): lib/crc/x86/crc32.h,
// lib/crc/x86/crc-pclmul-template.S, lib/crc/x86/crc-pclmul-template.h
// (which variants exist and when they are used; no code taken),
// crypto/crc32.c, crypto/crc32c.c (the shash semantics).
// Linux kernel credits: see LICENSES.md.

//! CRC-32 (IEEE 802.3, reflected 0xEDB88320) and CRC-32C (Castagnoli,
//! reflected 0x82F63B78) by carry-less-multiply folding, on PCLMULQDQ
//! (four `xmm` lanes, 64 bytes a step) and VPCLMULQDQ (four `ymm`
//! lanes, 128 bytes a step).
//!
//! Folding (Gopal et al., "Fast CRC Computation for Generic Polynomials
//! Using PCLMULQDQ Instruction", Intel, 2009): a 128-bit lane `x` of the
//! message contributes `x · x^(8n)` mod P to the CRC, `n` the bytes
//! after it; multiplying its halves by `x^(D+31)` and `x^(D-33)` mod P
//! (bit-reflected, 32 bits) gives a 128-bit value with the same
//! contribution `D` bits later, which is XORed into the lane there. The
//! constants below were computed from those exponents and checked
//! against the byte-at-a-time CRC (see the host tests). The last lane is
//! not Barrett-reduced: it is run through the table code as 16 message
//! bytes from state zero, which gives the same CRC.
//!
//! The running state is XORed into the first lane (a raw reflected CRC
//! update from state `s` equals the update from zero with `s` XORed into
//! the first four bytes). Bulk input is cut into 4 KiB sections.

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
}

/// Which folding instruction set.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum CrcIsa {
    /// PCLMULQDQ on `xmm`, from 64 bytes.
    Pclmul,
    /// VPCLMULQDQ on `ymm` (with AVX2), from 256 bytes.
    Vpclmul,
}

impl CrcIsa {
    fn min_len(self) -> usize {
        match self {
            CrcIsa::Pclmul => 64,
            CrcIsa::Vpclmul => 256,
        }
    }
}

/// Fold constants: `[x^(D+31), x^(D-33)] mod P`, bit-reflected, for
/// D = 512 and 128 (`xmm`) and D = 1024 and 256 (`ymm`, both lanes).
/// Computed at build time from the generator polynomial ([`consts`]).
#[repr(C, align(32))]
struct Consts {
    k512: [u64; 2],
    k128: [u64; 2],
    k1024: [u64; 4],
    k256: [u64; 4],
}

/// `x^n mod P` over GF(2), `P` given by its coefficients below `x^32` in
/// normal (unreflected) order; bit `i` of the result is the coefficient
/// of `x^i`.
const fn xpow_mod(n: u32, poly: u32) -> u32 {
    let mut r = 1u32;
    let mut i = 0;
    while i < n {
        let carry = r & 0x8000_0000 != 0;
        r <<= 1;
        if carry {
            r ^= poly;
        }
        i += 1;
    }
    r
}

/// The bit-reflected pair `[x^(d+31), x^(d-33)] mod P` for a fold over
/// `d` bits.
const fn fold_pair(d: u32, poly: u32) -> [u64; 2] {
    [
        xpow_mod(d + 31, poly).reverse_bits() as u64,
        xpow_mod(d - 33, poly).reverse_bits() as u64,
    ]
}

/// Every fold constant of the CRC with generator `poly` (normal form).
const fn consts(poly: u32) -> Consts {
    let k1024 = fold_pair(1024, poly);
    let k256 = fold_pair(256, poly);
    Consts {
        k512: fold_pair(512, poly),
        k128: fold_pair(128, poly),
        k1024: [k1024[0], k1024[1], k1024[0], k1024[1]],
        k256: [k256[0], k256[1], k256[0], k256[1]],
    }
}

/// CRC-32 (IEEE 802.3): `P = 0x04C11DB7` in normal form.
static IEEE: Consts = consts(0x04C1_1DB7);

/// CRC-32C (Castagnoli): `P = 0x1EDC6F41` in normal form.
static CASTAGNOLI: Consts = consts(0x1EDC_6F41);

const fn table(poly: u32) -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut b = 0;
        while b < 8 {
            c = (c >> 1) ^ if c & 1 != 0 { poly } else { 0 };
            b += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

static TAB_IEEE: [u32; 256] = table(0xEDB8_8320);
static TAB_CASTAGNOLI: [u32; 256] = table(0x82F6_3B78);

impl CrcPoly {
    fn consts(self) -> &'static Consts {
        match self {
            CrcPoly::Ieee => &IEEE,
            CrcPoly::Castagnoli => &CASTAGNOLI,
        }
    }

    fn table(self) -> &'static [u32; 256] {
        match self {
            CrcPoly::Ieee => &TAB_IEEE,
            CrcPoly::Castagnoli => &TAB_CASTAGNOLI,
        }
    }
}

/// Raw reflected CRC update a byte at a time (the reference, and the
/// path for short input and the folded remainder).
pub(crate) fn crc_table(poly: CrcPoly, mut crc: u32, data: &[u8]) -> u32 {
    let t = poly.table();
    for &b in data {
        crc = t[((crc ^ u32::from(b)) & 0xff) as usize] ^ (crc >> 8);
    }
    crc
}

/// Fold one lane `xmm$x` forward with the constant in `xmm7` and XOR
/// into `xmm$into` (`xmm5` scratch).
macro_rules! fold_xmm {
    ($x:literal, $into:literal) => {
        concat!(
            "movdqa xmm5, xmm",
            $x,
            "\n",
            "pclmulqdq xmm",
            $x,
            ", xmm7, 0x00\n",
            "pclmulqdq xmm5, xmm7, 0x11\n",
            "pxor xmm",
            $into,
            ", xmm",
            $x,
            "\n",
            "pxor xmm",
            $into,
            ", xmm5\n",
        )
    };
}

/// Fold lane `xmm$x` 512 bits forward onto the 16 bytes at `[p + $o]`.
macro_rules! fold4_xmm {
    ($x:literal, $o:literal) => {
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
            "movdqu xmm5, [{p} + ",
            $o,
            "]\n",
            "pxor xmm",
            $x,
            ", xmm5\n",
        )
    };
}

/// Fold `data` (at least 64 bytes, a multiple of 16) with PCLMULQDQ from
/// state `crc` down to one lane, stored to `out`.
///
/// # Safety
/// Inside [`crate::simd::section`] on a CPU with PCLMULQDQ.
unsafe fn fold_pclmul(k: &Consts, crc: u32, data: &[u8], out: &mut [u8; 16]) {
    debug_assert!(data.len() >= 64 && data.len() % 16 == 0);
    // SAFETY: per the contract; reads `data.len()` bytes from `data`,
    // the 16-byte-aligned constants, writes 16 bytes to `out`.
    unsafe {
        core::arch::asm!(
            "movdqu xmm0, [{p}]",
            "movdqu xmm1, [{p} + 16]",
            "movdqu xmm2, [{p} + 32]",
            "movdqu xmm3, [{p} + 48]",
            "movd xmm4, {crc:e}",
            "pxor xmm0, xmm4",
            "add {p}, 64",
            "sub {n}, 64",
            "movdqa xmm7, [{k}]",
            "cmp {n}, 64",
            "jb 3f",
            "2:",
            fold4_xmm!("0", "0"),
            fold4_xmm!("1", "16"),
            fold4_xmm!("2", "32"),
            fold4_xmm!("3", "48"),
            "add {p}, 64",
            "sub {n}, 64",
            "cmp {n}, 64",
            "jae 2b",
            "3:",
            "movdqa xmm7, [{k} + 16]",
            fold_xmm!("0", "1"),
            fold_xmm!("1", "2"),
            fold_xmm!("2", "3"),
            "test {n}, {n}",
            "jz 5f",
            "4:",
            fold4_xmm!("3", "0"),
            "add {p}, 16",
            "sub {n}, 16",
            "jnz 4b",
            "5:",
            "movdqu [{o}], xmm3",
            p = inout(reg) data.as_ptr() => _,
            n = inout(reg) data.len() => _,
            crc = in(reg) crc,
            k = in(reg) core::ptr::from_ref(k),
            o = in(reg) out.as_mut_ptr(),
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm7") _,
            options(nostack),
        );
    }
}

/// `ymm` lane folds: `ymm$x` 1024 bits onto `[p + $o]`, and `ymm$x`
/// 256 bits into `ymm$into`, constant in `ymm7`, `ymm5` scratch.
macro_rules! fold4_ymm {
    ($x:literal, $o:literal) => {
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
            "vpxor ymm",
            $x,
            ", ymm",
            $x,
            ", [{p} + ",
            $o,
            "]\n",
        )
    };
}
macro_rules! fold_ymm {
    ($x:literal, $into:literal) => {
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
            $into,
            ", ymm",
            $into,
            ", ymm5\n",
            "vpxor ymm",
            $into,
            ", ymm",
            $into,
            ", ymm",
            $x,
            "\n",
        )
    };
}

/// As [`fold_pclmul`] with VPCLMULQDQ on `ymm`; `data` at least 256
/// bytes, a multiple of 16.
///
/// # Safety
/// Inside [`crate::simd::section_wide`] on a CPU with AVX2 and
/// VPCLMULQDQ.
unsafe fn fold_vpclmul(k: &Consts, crc: u32, data: &[u8], out: &mut [u8; 16]) {
    debug_assert!(data.len() >= 256 && data.len() % 16 == 0);
    // SAFETY: per the contract; reads `data.len()` bytes, the 32-byte
    // aligned constants, writes 16 bytes to `out`.
    unsafe {
        core::arch::asm!(
            "vmovdqu ymm0, [{p}]",
            "vmovdqu ymm1, [{p} + 32]",
            "vmovdqu ymm2, [{p} + 64]",
            "vmovdqu ymm3, [{p} + 96]",
            "vmovd xmm4, {crc:e}",
            "vpxor ymm0, ymm0, ymm4",
            "add {p}, 128",
            "sub {n}, 128",
            "vmovdqa ymm7, [{k} + 32]",
            "cmp {n}, 128",
            "jb 3f",
            "2:",
            fold4_ymm!("0", "0"),
            fold4_ymm!("1", "32"),
            fold4_ymm!("2", "64"),
            fold4_ymm!("3", "96"),
            "add {p}, 128",
            "sub {n}, 128",
            "cmp {n}, 128",
            "jae 2b",
            "3:",
            "vmovdqa ymm7, [{k} + 64]",
            fold_ymm!("0", "1"),
            fold_ymm!("1", "2"),
            fold_ymm!("2", "3"),
            "cmp {n}, 32",
            "jb 4f",
            "6:",
            fold4_ymm!("3", "0"),
            "add {p}, 32",
            "sub {n}, 32",
            "cmp {n}, 32",
            "jae 6b",
            "4:",
            // The two lanes of ymm3 into one: the earlier (low) lane
            // 128 bits forward onto the later.
            "vmovdqa xmm7, [{k} + 16]",
            "vextracti128 xmm6, ymm3, 1",
            "vpclmulqdq xmm5, xmm3, xmm7, 0x00",
            "vpclmulqdq xmm3, xmm3, xmm7, 0x11",
            "vpxor xmm3, xmm3, xmm5",
            "vpxor xmm3, xmm3, xmm6",
            "test {n}, {n}",
            "jz 5f",
            "vpclmulqdq xmm5, xmm3, xmm7, 0x00",
            "vpclmulqdq xmm3, xmm3, xmm7, 0x11",
            "vpxor xmm3, xmm3, xmm5",
            "vpxor xmm3, xmm3, [{p}]",
            "5:",
            "vmovdqu [{o}], xmm3",
            "vzeroupper",
            p = inout(reg) data.as_ptr() => _,
            n = inout(reg) data.len() => _,
            crc = in(reg) crc,
            k = in(reg) core::ptr::from_ref(k),
            o = in(reg) out.as_mut_ptr(),
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            options(nostack),
        );
    }
}

/// Whether this CPU can fold with `isa`.
pub(crate) fn supported(isa: CrcIsa) -> bool {
    let c = caps();
    match isa {
        CrcIsa::Pclmul => c.pclmul,
        CrcIsa::Vpclmul => c.vpclmulqdq && c.avx2,
    }
}

/// Raw reflected CRC update (no pre/post inversion, Linux `crc32_le` /
/// `crc32c`) of `data` from `crc`, folding with `isa`. None when the CPU
/// lacks `isa`; a refused wide section runs that chunk through the
/// table code.
pub(crate) fn crc_update(poly: CrcPoly, isa: CrcIsa, mut crc: u32, data: &[u8]) -> Option<u32> {
    if !supported(isa) {
        return None;
    }
    let k = poly.consts();
    for chunk in data.chunks(CHUNK) {
        let bulk = chunk.len() & !15;
        if bulk < isa.min_len() {
            crc = crc_table(poly, crc, chunk);
            continue;
        }
        let mut lane = [0u8; 16];
        let folded = match isa {
            CrcIsa::Pclmul => {
                // SAFETY: inside a section on a PCLMULQDQ CPU; `bulk`
                // is at least 64 and a multiple of 16.
                section(|| unsafe { fold_pclmul(k, crc, &chunk[..bulk], &mut lane) });
                true
            }
            // SAFETY: inside a wide section on an AVX2 + VPCLMULQDQ
            // CPU; `bulk` is at least 256 and a multiple of 16.
            CrcIsa::Vpclmul => section_wide(false, || unsafe {
                fold_vpclmul(k, crc, &chunk[..bulk], &mut lane)
            })
            .is_some(),
        };
        crc = if folded {
            crc_table(poly, crc_table(poly, 0, &lane), &chunk[bulk..])
        } else {
            crc_table(poly, crc, chunk)
        };
    }
    Some(crc)
}

/// 0: not checked, 1: a fold path disagreed with the table code, 2:
/// all agreed. Guards the API registrations against a mis-folding CPU
/// or assembler before anything selects them.
static CHECKED: AtomicU8 = AtomicU8::new(0);

/// Whether every supported fold path matches the table code on a
/// multi-section buffer, checked once.
pub(crate) fn verified() -> bool {
    match CHECKED.load(Ordering::Relaxed) {
        2 => return true,
        1 => return false,
        _ => {}
    }
    let mut buf = [0u8; 600];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(97) ^ (i >> 8) as u8;
    }
    let mut ok = true;
    for poly in [CrcPoly::Ieee, CrcPoly::Castagnoli] {
        let want = crc_table(poly, 0x1234_5678, &buf);
        for isa in [CrcIsa::Pclmul, CrcIsa::Vpclmul] {
            if let Some(got) = crc_update(poly, isa, 0x1234_5678, &buf) {
                ok &= got == want;
            }
        }
    }
    CHECKED.store(if ok { 2 } else { 1 }, Ordering::Relaxed);
    ok
}

/// `narf_lib::crc32::crc32_le` on this CPU (Linux `crc32_le_arch`,
/// `lib/crc/x86/crc32.h`): VPCLMULQDQ for buffers that reach its
/// 256-byte step, else PCLMULQDQ; the table code when neither is usable
/// (a forced-portable test, or a CPU the probe now reports without them).
#[cfg(feature = "kernel")]
fn lib_crc32_le(crc: u32, data: &[u8]) -> u32 {
    let isa = if data.len() >= CrcIsa::Vpclmul.min_len() && supported(CrcIsa::Vpclmul) {
        CrcIsa::Vpclmul
    } else {
        CrcIsa::Pclmul
    };
    crc_update(CrcPoly::Ieee, isa, crc, data).unwrap_or_else(|| crc_table(CrcPoly::Ieee, crc, data))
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

/// The crypto API side: `crc32-{pclmul,vpclmul}`,
/// `crc32c-{pclmul,vpclmul}` and `crc32c-intel` (SSE4.2 `crc32`, the
/// three-way `narf_lib::crc32c`), with Linux's shash semantics: an
/// optional 4-byte little-endian seed (default 0 for `crc32`, `!0` for
/// `crc32c`), a 4-byte little-endian digest (`crc32c` inverted).
///
/// Linux v7.3 has generic `crc32` / `crc32c` drivers (`*-lib`); NARF's
/// come with the arm64 lane. Until those names have vectors here the
/// registrations are refused and ignored.
#[cfg(feature = "kernel")]
pub(crate) mod api {
    use alloc::string::String;
    use alloc::sync::Arc;
    use alloc::vec::Vec;

    use super::{crc_update, supported, verified, CrcIsa, CrcPoly};
    use crate::api::{ready, AlgInfo, CryptoError, CryptoFuture, HashImpl, Imp, Kind};
    use crate::arch::register_cpu;

    #[derive(Copy, Clone)]
    enum How {
        Fold(CrcIsa),
        /// `narf_lib::crc32c` (SSE4.2 `crc32`, three streams).
        Sse42,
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
                How::Fold(isa) => crc_update(self.poly, isa, seed, &data),
                How::Sse42 => Some(narf_lib::crc32c::crc32c(seed, &data)),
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
        for (isa, sfx, rank) in [
            (CrcIsa::Pclmul, "pclmul", 0),
            (CrcIsa::Vpclmul, "vpclmul", 20),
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
            // three-way `crc32` loop unless AVX-512 folding is there.
            add(
                "crc32c",
                &alloc::format!("crc32c-{sfx}"),
                rank / 4,
                CrcPoly::Castagnoli,
                How::Fold(isa),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use alloc::vec::Vec;

    /// The check values (CRC of ASCII "123456789") of CRC-32/ISO-HDLC
    /// and CRC-32/ISCSI, as listed in Greg Cook's catalogue of
    /// parametrised CRC algorithms (reveng.sourceforge.io); recomputed for
    /// NARF with Python's `zlib.crc32` and a bitwise CRC-32C.
    #[test]
    fn check_values() {
        assert_eq!(!crc_table(CrcPoly::Ieee, !0, b"123456789"), 0xCBF4_3926);
        assert_eq!(
            !crc_table(CrcPoly::Castagnoli, !0, b"123456789"),
            0xE306_9283
        );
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
    fn folds_match_table() {
        let buf: Vec<u8> = (0..20000u32).map(|i| (i * 131 + (i >> 5)) as u8).collect();
        for poly in [CrcPoly::Ieee, CrcPoly::Castagnoli] {
            for isa in [CrcIsa::Pclmul, CrcIsa::Vpclmul] {
                if !supported(isa) {
                    std::eprintln!("{isa:?} not on this CPU; skipped");
                    continue;
                }
                for len in [
                    0usize, 15, 63, 64, 65, 79, 80, 127, 128, 191, 255, 256, 257, 271, 287, 300,
                    383, 384, 4095, 4096, 4097, 4111, 8192, 12345, 19999,
                ] {
                    for off in [0usize, 1] {
                        let d = &buf[off..off + len];
                        for seed in [0u32, !0, 0xA5A5_5A5A] {
                            assert_eq!(
                                crc_update(poly, isa, seed, d),
                                Some(crc_table(poly, seed, d)),
                                "{poly:?} {isa:?} len={len} off={off}"
                            );
                        }
                    }
                }
            }
        }
        assert!(verified() || !supported(CrcIsa::Pclmul));
    }
}
