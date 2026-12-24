// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): include/crypto/nh.h, lib/crypto/nh.c
// (the NH parameters), lib/crypto/x86/nh.h, lib/crypto/x86/nh-sse2.S,
// lib/crypto/x86/nh-avx2.S (which variants exist; no code taken);
// crypto/nhpoly1305.c as of v6.17 (the `nhpoly1305` shash, since folded
// into crypto/adiantum.c).
// Linux kernel credits: see LICENSES.md.

//! NH (Crowley & Biggers, "Adiantum: length-preserving encryption for
//! entry-level processors", 2018, §6.3) on SSE2 and AVX2, and the
//! `nhpoly1305-{sse2,avx2}` drivers built on it.
//!
//! NH with Adiantum's parameters: 32-bit words, pair stride 2, four
//! Toeplitz passes, messages of up to 1024 bytes in 16-byte units. For
//! unit `i` = `(m0, m1, m2, m3)` and pass `p` (key words from `4(i+p)`):
//! `sum[p] += (m0 + k0)(m2 + k2) + (m1 + k1)(m3 + k3)`, the additions
//! mod 2^32 and the products and sums mod 2^64.
//!
//! In a vector register a unit plus one pass's key words gives
//! `(t0, t1, t2, t3)`; two `pshufd` line up `t0, t1` and `t2, t3` in
//! the even lanes and one `pmuludq` makes both 64-bit products. AVX2
//! handles two consecutive units per `ymm` (their key windows are
//! consecutive too).

use zeroize::Zeroize;

use crate::simd::{caps, section, section_wide};

/// NH message unit and maximum message, bytes.
pub(crate) const NH_UNIT: usize = 16;
/// Maximum NH message (bytes).
pub(crate) const NH_MESSAGE_BYTES: usize = 1024;
/// NH key words: the message words plus three units for the passes.
pub(crate) const NH_KEY_WORDS: usize = NH_MESSAGE_BYTES / 4 + 4 * 3;

/// Which instruction set runs NH.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum NhIsa {
    /// SSE2 (`pmuludq` on `xmm`).
    Sse2,
    /// AVX2, two units per `ymm`.
    Avx2,
}

/// Whether this CPU can run `isa`. SSE2 is baseline x86_64, but the
/// SIMD probe is what says sections can be entered at all.
pub(crate) fn supported(isa: NhIsa) -> bool {
    let c = caps();
    match isa {
        NhIsa::Sse2 => c.ssse3,
        NhIsa::Avx2 => c.avx2,
    }
}

/// Portable NH (Linux `lib/crypto/nh.c`).
pub(crate) fn nh_portable(key: &[u32; NH_KEY_WORDS], msg: &[u8]) -> [u64; 4] {
    let mut sums = [0u64; 4];
    for (i, u) in msg.chunks_exact(NH_UNIT).enumerate() {
        let m: [u32; 4] = core::array::from_fn(|j| {
            u32::from_le_bytes([u[4 * j], u[4 * j + 1], u[4 * j + 2], u[4 * j + 3]])
        });
        for (p, s) in sums.iter_mut().enumerate() {
            let k = &key[4 * (i + p)..];
            *s = s
                .wrapping_add(
                    u64::from(m[0].wrapping_add(k[0])) * u64::from(m[2].wrapping_add(k[2])),
                )
                .wrapping_add(
                    u64::from(m[1].wrapping_add(k[1])) * u64::from(m[3].wrapping_add(k[3])),
                );
        }
    }
    sums
}

/// One pass on SSE2: key window at `[k + $o]`, accumulator `xmm$acc`.
macro_rules! pass_sse2 {
    ($o:literal, $acc:literal) => {
        concat!(
            "movdqu xmm1, [{k} + ",
            $o,
            "]\n",
            "paddd xmm1, xmm0\n",
            "pshufd xmm2, xmm1, 0x10\n",
            "pshufd xmm1, xmm1, 0x32\n",
            "pmuludq xmm1, xmm2\n",
            "paddq xmm",
            $acc,
            ", xmm1\n",
        )
    };
}

/// NH of `msg` (whole units, at most 1024 bytes) on SSE2.
///
/// # Safety
/// Inside [`crate::simd::section`]; `msg.len()` a nonzero multiple of 16
/// and at most 1024; `key` long enough for it.
unsafe fn nh_sse2(key: &[u32; NH_KEY_WORDS], msg: &[u8]) -> [u64; 4] {
    let mut out = [[0u64; 2]; 4];
    // SAFETY: per the contract: reads `msg.len()` message bytes and
    // `msg.len() + 48` key bytes, writes the 64-byte `out`.
    unsafe {
        core::arch::asm!(
            "pxor xmm4, xmm4",
            "pxor xmm5, xmm5",
            "pxor xmm6, xmm6",
            "pxor xmm7, xmm7",
            "2:",
            "movdqu xmm0, [{m}]",
            pass_sse2!("0", "4"),
            pass_sse2!("16", "5"),
            pass_sse2!("32", "6"),
            pass_sse2!("48", "7"),
            "add {m}, 16",
            "add {k}, 16",
            "dec {n}",
            "jnz 2b",
            "movdqu [{o}], xmm4",
            "movdqu [{o} + 16], xmm5",
            "movdqu [{o} + 32], xmm6",
            "movdqu [{o} + 48], xmm7",
            "pxor xmm0, xmm0",
            "pxor xmm1, xmm1",
            "pxor xmm2, xmm2",
            m = inout(reg) msg.as_ptr() => _,
            k = inout(reg) key.as_ptr() => _,
            n = inout(reg) msg.len() / NH_UNIT => _,
            o = in(reg) out.as_mut_ptr(),
            out("xmm0") _, out("xmm1") _, out("xmm2") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            options(nostack),
        );
    }
    let r = core::array::from_fn(|p| out[p][0].wrapping_add(out[p][1]));
    out.as_flattened_mut().zeroize();
    r
}

/// One pass on AVX2 over two units.
macro_rules! pass_avx2 {
    ($o:literal, $acc:literal) => {
        concat!(
            "vpaddd ymm1, ymm0, [{k} + ",
            $o,
            "]\n",
            "vpshufd ymm2, ymm1, 0x10\n",
            "vpshufd ymm1, ymm1, 0x32\n",
            "vpmuludq ymm1, ymm1, ymm2\n",
            "vpaddq ymm",
            $acc,
            ", ymm",
            $acc,
            ", ymm1\n",
        )
    };
}

/// One pass on AVX2 (VEX-128) over the last odd unit.
macro_rules! pass_avx2_x {
    ($o:literal, $acc:literal) => {
        concat!(
            "vpaddd xmm1, xmm0, [{k} + ",
            $o,
            "]\n",
            "vpshufd xmm2, xmm1, 0x10\n",
            "vpshufd xmm1, xmm1, 0x32\n",
            "vpmuludq xmm1, xmm1, xmm2\n",
            "vpaddq ymm",
            $acc,
            ", ymm",
            $acc,
            ", ymm1\n",
        )
    };
}

/// NH of `msg` on AVX2.
///
/// # Safety
/// Inside [`crate::simd::section_wide`] on an AVX2 CPU; `msg` as for
/// [`nh_sse2`].
unsafe fn nh_avx2(key: &[u32; NH_KEY_WORDS], msg: &[u8]) -> [u64; 4] {
    let mut out = [[0u64; 4]; 4];
    let units = msg.len() / NH_UNIT;
    // SAFETY: as `nh_sse2`; `vpaddd xmm1, xmm0, m128` zeroes the upper
    // half of `ymm1`, so the odd unit adds nothing to the upper lanes.
    unsafe {
        core::arch::asm!(
            "vpxor xmm4, xmm4, xmm4",
            "vpxor xmm5, xmm5, xmm5",
            "vpxor xmm6, xmm6, xmm6",
            "vpxor xmm7, xmm7, xmm7",
            "test {n}, {n}",
            "jz 3f",
            "2:",
            "vmovdqu ymm0, [{m}]",
            pass_avx2!("0", "4"),
            pass_avx2!("16", "5"),
            pass_avx2!("32", "6"),
            pass_avx2!("48", "7"),
            "add {m}, 32",
            "add {k}, 32",
            "dec {n}",
            "jnz 2b",
            "3:",
            "test {odd}, {odd}",
            "jz 4f",
            "vmovdqu xmm0, [{m}]",
            pass_avx2_x!("0", "4"),
            pass_avx2_x!("16", "5"),
            pass_avx2_x!("32", "6"),
            pass_avx2_x!("48", "7"),
            "4:",
            "vmovdqu [{o}], ymm4",
            "vmovdqu [{o} + 32], ymm5",
            "vmovdqu [{o} + 64], ymm6",
            "vmovdqu [{o} + 96], ymm7",
            "vzeroall",
            m = inout(reg) msg.as_ptr() => _,
            k = inout(reg) key.as_ptr() => _,
            n = inout(reg) units / 2 => _,
            odd = in(reg) units & 1,
            o = in(reg) out.as_mut_ptr(),
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _,
            out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _,
            out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
            options(nostack),
        );
    }
    let r = core::array::from_fn(|p| out[p].iter().fold(0u64, |a, &w| a.wrapping_add(w)));
    out.as_flattened_mut().zeroize();
    r
}

/// NH of up to 1024 bytes (whole units) with `isa`, or None when the CPU
/// lacks it or the wide section is refused.
pub(crate) fn nh(isa: NhIsa, key: &[u32; NH_KEY_WORDS], msg: &[u8]) -> Option<[u64; 4]> {
    assert!(msg.len() <= NH_MESSAGE_BYTES && msg.len() % NH_UNIT == 0);
    if !supported(isa) {
        return None;
    }
    if msg.is_empty() {
        return Some([0; 4]);
    }
    match isa {
        // SAFETY: in a section on a CPU with the SIMD probe passing
        // (SSE2 is baseline); `msg` checked above.
        NhIsa::Sse2 => Some(section(|| unsafe { nh_sse2(key, msg) })),
        // SAFETY: in a wide section on an AVX2 CPU; `msg` checked above.
        NhIsa::Avx2 => section_wide(false, || unsafe { nh_avx2(key, msg) }),
    }
}

/// Library dispatch for NH (`crate::adiantum`, Linux
/// `lib/crypto/x86/nh.h` `nh_arch`): from 64 bytes, AVX2 where the CPU
/// has it and the wide section is granted, else SSE2. `None` for a
/// shorter message, a key that is not [`NH_KEY_WORDS`] words, or a CPU
/// where no section can be entered: the portable code runs.
pub(crate) fn lib_nh(key: &[u32], msg: &[u8]) -> Option<[u64; 4]> {
    if msg.len() < 64 || msg.len() > NH_MESSAGE_BYTES || msg.len() % NH_UNIT != 0 {
        return None;
    }
    let key: &[u32; NH_KEY_WORDS] = key.try_into().ok()?;
    nh(NhIsa::Avx2, key, msg).or_else(|| nh(NhIsa::Sse2, key, msg))
}

/// `nhpoly1305` (Linux `crypto/nhpoly1305.c` up to v6.17): Poly1305
/// (key `r` only, no `s`) over the 32-byte NH hash of each 1024-byte
/// segment of the zero-padded message. Key: 16 bytes of `r`, then the
/// 1072-byte NH key; 16-byte digest.
pub(crate) fn nhpoly1305(isa: Option<NhIsa>, key: &[u8], msg: &[u8]) -> Option<[u8; 16]> {
    const KEY_LEN: usize = 16 + 4 * NH_KEY_WORDS;
    assert_eq!(key.len(), KEY_LEN);
    let mut pk = [0u8; 32];
    pk[..16].copy_from_slice(&key[..16]);
    let mut poly = super::poly1305::Poly64::new(&pk);
    pk.zeroize();
    let mut nk = [0u32; NH_KEY_WORDS];
    for (w, c) in nk.iter_mut().zip(key[16..].chunks_exact(4)) {
        *w = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
    }
    let mut ok = true;
    let mut seg_buf = [0u8; NH_MESSAGE_BYTES];
    for seg in msg.chunks(NH_MESSAGE_BYTES) {
        let padded = seg.len().next_multiple_of(NH_UNIT);
        let data: &[u8] = if padded == seg.len() {
            seg
        } else {
            seg_buf[..seg.len()].copy_from_slice(seg);
            seg_buf[seg.len()..padded].fill(0);
            &seg_buf[..padded]
        };
        let h = match isa {
            Some(isa) => match nh(isa, &nk, data) {
                Some(h) => h,
                None => {
                    ok = false;
                    break;
                }
            },
            None => nh_portable(&nk, data),
        };
        let mut hb = [0u8; 32];
        for (o, w) in hb.chunks_exact_mut(8).zip(&h) {
            o.copy_from_slice(&w.to_le_bytes());
        }
        poly.update(&hb);
        hb.zeroize();
    }
    nk.zeroize();
    seg_buf.zeroize();
    let tag = poly.finalize();
    ok.then_some(tag)
}

/// `nhpoly1305-{sse2,avx2}` crypto API drivers. The `nhpoly1305` generic
/// driver and vectors come with the arm64 lane; until they are merged
/// these registrations are refused and ignored.
#[cfg(feature = "kernel")]
pub(crate) mod api {
    use alloc::string::String;
    use alloc::sync::Arc;
    use alloc::vec::Vec;

    use super::{nhpoly1305, supported, NhIsa, NH_KEY_WORDS};
    use crate::api::{ready, AlgInfo, CryptoError, CryptoFuture, HashImpl, Imp, Kind};
    use crate::arch::register_cpu;

    struct NhPoly {
        isa: NhIsa,
    }

    impl HashImpl for NhPoly {
        fn digest(&self, key: &[u8], data: Vec<u8>) -> CryptoFuture {
            if key.len() != 16 + 4 * NH_KEY_WORDS {
                return ready(Err(CryptoError::BadKey));
            }
            match nhpoly1305(Some(self.isa), key, &data) {
                Some(t) => ready(Ok(t.to_vec())),
                None => ready(Err(CryptoError::Hardware)),
            }
        }
    }

    /// Register the NH drivers this CPU supports.
    pub(crate) fn register(failed: &mut Vec<String>) {
        for (isa, sfx, rank) in [(NhIsa::Sse2, "sse2", 0), (NhIsa::Avx2, "avx2", 20)] {
            if !supported(isa) {
                continue;
            }
            let info = AlgInfo {
                name: String::from("nhpoly1305"),
                driver: alloc::format!("nhpoly1305-{sfx}"),
                priority: crate::api::PRIORITY_CPU + rank,
                kind: Kind::Hash,
                block_size: 16,
                out_size: 16,
                iv_size: 0,
                key_sizes: alloc::vec![16 + 4 * NH_KEY_WORDS],
                offload: false,
            };
            let imp: alloc::sync::Arc<dyn HashImpl> = Arc::new(NhPoly { isa });
            register_cpu(info, Imp::Hash(imp), failed);
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn simd_matches_portable() {
        let key: [u32; NH_KEY_WORDS] =
            core::array::from_fn(|i| (i as u32).wrapping_mul(0x9E37_79B9) ^ 0xFFFF_0000);
        let msg: Vec<u8> = (0..1024u32).map(|i| (i * 7 + 200) as u8).collect();
        for isa in [NhIsa::Sse2, NhIsa::Avx2] {
            if !supported(isa) {
                std::eprintln!("{isa:?} not on this CPU; skipped");
                continue;
            }
            for len in (0..=1024).step_by(16) {
                assert_eq!(
                    nh(isa, &key, &msg[..len]),
                    Some(nh_portable(&key, &msg[..len])),
                    "{isa:?} len={len}"
                );
            }
            let full: Vec<u8> = (0..1088).map(|i| (i * 31 + 5) as u8).collect();
            for len in [0usize, 1, 15, 16, 17, 1000, 1024, 1025, 2048, 3000] {
                let m: Vec<u8> = (0..len).map(|i| (i * 3) as u8).collect();
                assert_eq!(
                    nhpoly1305(Some(isa), &full, &m),
                    nhpoly1305(None, &full, &m)
                );
            }
        }
    }

    /// One unit by hand: unit (1, 2, 3, 4), key words 0..: pass p uses
    /// k = 4p..4p+3, so sum[p] = (1 + 4p)(3 + 4p + 2) + (2 + 4p + 1)(4 + 4p + 3).
    #[test]
    fn portable_one_unit() {
        let key: [u32; NH_KEY_WORDS] = core::array::from_fn(|i| i as u32);
        let mut msg = [0u8; 16];
        for (i, c) in msg.chunks_exact_mut(4).enumerate() {
            c.copy_from_slice(&(i as u32 + 1).to_le_bytes());
        }
        let got = nh_portable(&key, &msg);
        for (p, &s) in got.iter().enumerate() {
            let p = p as u64;
            assert_eq!(s, (1 + 4 * p) * (5 + 4 * p) + (3 + 4 * p) * (7 + 4 * p));
        }
    }
}
