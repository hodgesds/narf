// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): arch/x86/crypto/, lib/crypto/x86/.
// Linux kernel credits: see LICENSES.md.

//! x86_64 back ends: AES-NI, VAES, PCLMULQDQ / VPCLMULQDQ, SHA-NI,
//! AVX2, AVX-512. See [`super`] for the section and registration rules.
//!
//! The AES family comes in three levels of the same constructions
//! ([`Level`]): AES-NI with PCLMULQDQ on the legacy SSE registers, VAES
//! with VPCLMULQDQ on `ymm` (AVX2), and the same on `zmm` (AVX-512). An
//! [`Isa`] is the proof that this CPU runs a level; [`modes`] takes one
//! and is safe to call. The crypto-API drivers register every level the
//! CPU has, at ascending priorities, so the best is selected and the
//! others stay reachable by driver name. The library fast paths
//! ([`gcm_seal`], [`aes_ctr`], [`ccmp_seal`], [`cmac`], [`xts_units`])
//! use AES-NI whenever the CPU has it, and a wide level only once its
//! drivers have passed their self-tests at registration.
//!
//! Nothing here exists where no section can be entered (a loadable
//! module build): the library callers then keep their portable code.

#[cfg(any(test, feature = "kernel"))]
pub(crate) mod keccak4;
#[cfg(any(test, feature = "kernel"))]
pub(crate) mod mldsa_avx2;
#[cfg(any(test, feature = "kernel"))]
pub(crate) mod mlkem_avx2;
// SHA, BLAKE2s, ChaCha20, Poly1305, NH, CRC and Curve25519 paths (lane
// x86hash). The modules here use SIMD sections or `simd::caps`, which
// exist in the kernel and in host unit tests only
// (`crate::simd::available`).
#[cfg(any(test, feature = "kernel"))]
pub(crate) mod blake2s;
#[cfg(any(test, feature = "kernel"))]
pub(crate) mod chacha;
#[cfg(feature = "kernel")]
mod chapoly;
#[cfg(any(test, feature = "kernel"))]
pub(crate) mod crc;
#[cfg(any(test, feature = "kernel"))]
pub(crate) mod curve25519;
#[cfg(any(test, feature = "kernel"))]
pub(crate) mod hashes;
#[cfg(any(test, feature = "kernel"))]
pub(crate) mod nh;
#[cfg(any(test, feature = "kernel"))]
pub(crate) mod poly1305;
#[cfg(any(test, feature = "kernel"))]
pub(crate) mod sha1;
#[cfg(any(test, feature = "kernel"))]
pub(crate) mod sha256;
#[cfg(any(test, feature = "kernel"))]
pub(crate) mod sha512;
#[cfg(feature = "kernel")]
mod x86_tests;

#[cfg(feature = "kernel")]
use alloc::string::String;
#[cfg(feature = "kernel")]
use alloc::vec::Vec;

#[cfg(any(test, feature = "kernel"))]
pub(crate) mod aesni;
#[cfg(any(test, feature = "kernel"))]
pub(crate) mod clmul;
#[cfg(feature = "kernel")]
mod drivers;
#[cfg(any(test, feature = "kernel"))]
pub(crate) mod modes;
#[cfg(any(test, feature = "kernel"))]
pub(crate) mod vaes;

#[cfg(feature = "kernel")]
#[path = "aes_tests.rs"]
mod aes_tests;

#[cfg(all(test, feature = "kernel"))]
#[path = "host_tests.rs"]
mod host_tests;

/// Register the x86 implementations this CPU supports.
#[cfg(feature = "kernel")]
pub(crate) fn register_all() -> Vec<String> {
    let mut failed = drivers::register_all();
    register_hashes(&mut failed);
    failed
}

/// The SHA, BLAKE2s, ChaCha20, Poly1305, NH, CRC and Curve25519 drivers.
#[cfg(feature = "kernel")]
fn register_hashes(failed: &mut Vec<String>) {
    hashes::register_hashes(failed);
    chapoly::register(failed);
    crc::api::register(failed);
    // Not a crypto-API algorithm: `narf_lib::crc32::crc32_le`'s fold.
    crc::install_lib();
    nh::api::register(failed);
    curve25519::api::register(failed);
}

/// An instruction-set level of the AES family.
#[cfg(any(test, feature = "kernel"))]
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub(crate) enum Level {
    /// AES-NI, PCLMULQDQ and SSSE3 on the legacy SSE registers.
    Ni,
    /// VAES and VPCLMULQDQ on `ymm` (AVX2), and everything in `Ni`.
    Avx2,
    /// VAES and VPCLMULQDQ on `zmm` (AVX-512 F/BW/VL), and `Ni`.
    Avx512,
}

/// Proof that this CPU runs the kernels of a [`Level`] (and those of
/// [`Level::Ni`], which every level includes). Only [`Isa::new`] makes
/// one.
#[cfg(any(test, feature = "kernel"))]
#[derive(Copy, Clone, Debug)]
pub(crate) struct Isa(Level);

#[cfg(any(test, feature = "kernel"))]
impl Isa {
    /// `Some` when the CPU, as [`crate::simd::caps`] reports it, has
    /// every extension `level` uses.
    pub(crate) fn new(level: Level) -> Option<Self> {
        let c = crate::simd::caps();
        let ni = c.aes && c.pclmul && c.ssse3;
        let ok = match level {
            Level::Ni => ni,
            Level::Avx2 => ni && c.avx2 && c.vaes && c.vpclmulqdq,
            Level::Avx512 => ni && c.avx512 && c.vaes && c.vpclmulqdq,
        };
        ok.then_some(Self(level))
    }

    /// The level.
    pub(crate) fn level(self) -> Level {
        self.0
    }
}

/// Run `f` in the section its level needs: a legacy one for
/// [`Level::Ni`], a wide one otherwise. When a wide section is refused,
/// `f` runs at [`Level::Ni`] in a legacy one instead.
#[cfg(any(test, feature = "kernel"))]
pub(crate) fn enter<R>(isa: Isa, mut f: impl FnMut(Isa) -> R) -> R {
    match isa.0 {
        Level::Ni => crate::simd::section(|| f(isa)),
        wide => match crate::simd::section_wide(wide == Level::Avx512, || f(isa)) {
            Some(r) => r,
            None => crate::simd::section(|| f(Isa(Level::Ni))),
        },
    }
}

/// Wide levels whose drivers passed their self-tests (bit 0: AVX2,
/// bit 1: AVX-512). The library paths use only these.
#[cfg(any(test, feature = "kernel"))]
static LIB_WIDE: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

/// Let the library paths use `level` (once its drivers passed).
#[cfg(any(test, feature = "kernel"))]
pub(crate) fn allow_lib_level(level: Level) {
    let bit = match level {
        Level::Ni => 0,
        Level::Avx2 => 1,
        Level::Avx512 => 2,
    };
    LIB_WIDE.fetch_or(bit, core::sync::atomic::Ordering::Relaxed);
}

/// The level the library fast paths use; `None`: the portable path.
#[cfg(any(test, feature = "kernel"))]
pub(crate) fn lib_isa() -> Option<Isa> {
    let wide = LIB_WIDE.load(core::sync::atomic::Ordering::Relaxed);
    if wide & 2 != 0 {
        if let Some(i) = Isa::new(Level::Avx512) {
            return Some(i);
        }
    }
    if wide & 1 != 0 {
        if let Some(i) = Isa::new(Level::Avx2) {
            return Some(i);
        }
    }
    Isa::new(Level::Ni)
}

/// `crate::gcm` sealing on this CPU: the full tag, or `None` when the
/// portable path must take the request (no AES-NI, a key that is not
/// 16, 24 or 32 bytes, or lengths past SP 800-38D's bounds).
#[cfg(any(test, feature = "kernel"))]
pub(crate) fn gcm_seal(
    key: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
    body: &mut [u8],
) -> Option<[u8; 16]> {
    let isa = lib_isa()?;
    if body.len() as u64 > modes::GCM_MAX_TEXT || aad.len() as u64 > 1 << 36 {
        return None;
    }
    let g = modes::GcmKey::new(isa, key, aad.len().max(body.len()))?;
    Some(modes::gcm_seal(isa, &g, nonce, aad, body))
}

/// `crate::gcm` opening on this CPU: verify `tag` (1 to 16 bytes,
/// compared with the tag's prefix in constant time), and only then
/// decrypt. `Some(false)` leaves `body` untouched; `None` as for
/// [`gcm_seal`].
#[cfg(any(test, feature = "kernel"))]
pub(crate) fn gcm_open(
    key: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
    body: &mut [u8],
    tag: &[u8],
) -> Option<bool> {
    let isa = lib_isa()?;
    if body.len() as u64 > modes::GCM_MAX_TEXT || aad.len() as u64 > 1 << 36 {
        return None;
    }
    let g = modes::GcmKey::new(isa, key, aad.len().max(body.len()))?;
    Some(modes::gcm_open(isa, &g, nonce, aad, body, tag))
}

/// `crate::aes_ctr` on this CPU: AES-128 CTR from the 128-bit
/// big-endian `counter`, advanced by one per block used (a partial last
/// block counts). False: use the portable path.
#[cfg(any(test, feature = "kernel"))]
pub(crate) fn aes_ctr(key: &[u8; 16], counter: &mut [u8; 16], buf: &mut [u8]) -> bool {
    let Some(isa) = lib_isa() else {
        return false;
    };
    let Some(k) = modes::new_key(isa, key) else {
        return false;
    };
    modes::ctr_be(isa, &k, counter, buf);
    true
}

/// The CCMP counter block `A_0`: flags `L - 1 = 1`, the 13-byte nonce,
/// a zero counter.
#[cfg(any(test, feature = "kernel"))]
fn ccmp_ctr0(nonce: &[u8; 13]) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[0] = 1;
    a[1..14].copy_from_slice(nonce);
    a
}

/// `crate::aes_ccm` sealing on this CPU (CCMP-128 or CCMP-256: AES-128 or
/// AES-256, 13-byte nonce, `tag_len`-byte tag in the first bytes of the
/// result); the caller has checked the length.
#[cfg(any(test, feature = "kernel"))]
pub(crate) fn ccmp_seal(
    key: &[u8],
    nonce: &[u8; 13],
    aad: &[u8],
    body: &mut [u8],
    tag_len: usize,
) -> Option<[u8; 16]> {
    if !matches!(tag_len, 4 | 6 | 8 | 10 | 12 | 14 | 16) {
        return None;
    }
    let isa = lib_isa()?;
    let k = modes::new_key(isa, key)?;
    let a0 = ccmp_ctr0(nonce);
    let t = zeroize::Zeroizing::new(modes::ccm_mac(isa, &k, &a0, 2, aad, body, tag_len));
    let mut s0 = zeroize::Zeroizing::new(a0);
    modes::enc1(isa, &k, &mut s0);
    modes::ccm_ctr(isa, &k, &a0, body);
    let mut tag = [0u8; 16];
    for i in 0..tag_len {
        tag[i] = t[i] ^ s0[i];
    }
    Some(tag)
}

/// `crate::aes_ccm` opening on this CPU: decrypt into scratch, verify
/// the `tag.len()`-byte tag, and only then write `body`. `Some(false)`
/// leaves `body` untouched.
#[cfg(any(test, feature = "kernel"))]
pub(crate) fn ccmp_open(
    key: &[u8],
    nonce: &[u8; 13],
    aad: &[u8],
    body: &mut [u8],
    tag: &[u8],
) -> Option<bool> {
    use subtle::ConstantTimeEq;
    let n = tag.len();
    if !matches!(n, 4 | 6 | 8 | 10 | 12 | 14 | 16) {
        return None;
    }
    let isa = lib_isa()?;
    let k = modes::new_key(isa, key)?;
    let a0 = ccmp_ctr0(nonce);
    let mut plain = modes::scratch(body);
    modes::ccm_ctr(isa, &k, &a0, &mut plain);
    let t = zeroize::Zeroizing::new(modes::ccm_mac(isa, &k, &a0, 2, aad, &plain, n));
    let mut s0 = zeroize::Zeroizing::new(a0);
    modes::enc1(isa, &k, &mut s0);
    let mut want = zeroize::Zeroizing::new([0u8; 16]);
    for i in 0..n {
        want[i] = t[i] ^ s0[i];
    }
    if !bool::from(want[..n].ct_eq(tag)) {
        return Some(false);
    }
    body.copy_from_slice(&plain);
    Some(true)
}

/// `crate::cmac_aes128` / `crate::cmac_aes256` on this CPU: AES-CMAC
/// under `key` (16 or 32 bytes), with the caller's subkeys when given.
#[cfg(any(test, feature = "kernel"))]
pub(crate) fn cmac(
    key: &[u8],
    subkeys: Option<(&[u8; 16], &[u8; 16])>,
    data: &[u8],
) -> Option<[u8; 16]> {
    let isa = lib_isa()?;
    let k = modes::new_key(isa, key)?;
    Some(match subkeys {
        Some((k1, k2)) => modes::cmac(isa, &k, k1, k2, data),
        None => {
            let (k1, k2) = modes::cmac_subkeys(isa, &k);
            modes::cmac(isa, &k, &k1, &k2, data)
        }
    })
}

/// `crate::aes_xts_*` on this CPU: whole-block data units of `unit`
/// bytes from sector `first` (see [`modes::xts_units`]). False: use the
/// portable path.
#[cfg(any(test, feature = "kernel"))]
pub(crate) fn xts_units(
    encrypt: bool,
    keys: &[u8],
    first: u64,
    unit: usize,
    data: &mut [u8],
) -> bool {
    match lib_isa() {
        Some(isa) => modes::xts_units(isa, encrypt, keys, first, unit, data),
        None => false,
    }
}
