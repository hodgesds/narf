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
//! ([`xts_units`]) use AES-NI whenever the CPU has it, and a wide level
//! only once its drivers have passed their self-tests at registration.
//!
//! Nothing here exists where no section can be entered (a loadable
//! module build): the library callers then keep their portable code.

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
    drivers::register_all()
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
