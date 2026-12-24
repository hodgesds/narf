// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): arch/arm64/crypto/, lib/crypto/arm64/,
// arch/arm64/lib/crc32.c (driver names, priorities and the split between
// crypto-API drivers and library fast paths).
// Linux kernel credits: see LICENSES.md.

//! aarch64 back ends: the ARMv8 Crypto Extensions (AES, PMULL, SHA-1,
//! SHA-256, SHA-512, SHA-3), the CRC32 instructions and plain NEON.
//!
//! - [`aes_ce`]: AES rounds on `AESE`/`AESD`, whole-block ECB, CBC, CTR,
//!   XCTR, XTS and CBC-MAC loops.
//! - [`ghash_ce`]: GHASH and POLYVAL on `PMULL`.
//! - [`ghash_neon`]: the GF(2¹²⁸) multiply on the 8-bit `PMULL` of
//!   baseline AdvSIMD, for GHASH and POLYVAL on cores without FEAT_PMULL.
//! - [`neonbs`]: bit-sliced AES on plain NEON (Käsper–Schwabe) for
//!   cores without FEAT_AES (Cortex-A72 in the Raspberry Pi 4).
//! - [`aes_neon`]: AES on plain NEON with the S-box in vector registers
//!   (`TBL`/`TBX`), the serial modes and single blocks on those cores.
//! - [`modes`]: CTS, XTS stealing, ESSIV, CMAC, XCBC, CBC-MAC, GCM, CCM
//!   and HCTR2 over either cipher.
//! - [`sha_ce`]: SHA-1, SHA-256, SHA-512 and Keccak-f\[1600\].
//! - [`sha2_arm64`]: SHA-256 with a NEON message schedule, and SHA-256
//!   and SHA-512 on the integer unit, for cores without the SHA-2
//!   extensions.
//! - [`chacha_neon`], [`poly1305_neon`]: ChaCha20/12 and Poly1305 on
//!   NEON.
//! - [`nh_neon`]: Adiantum's NH hash on NEON.
//! - `drivers` (kernel builds): the crypto-API drivers over all of these;
//!   the functions below are the library fast paths. CRC32/CRC32C live in
//!   `narf_lib` (`crc_arm64`), which the CRC drivers call.
//!
//! No FP section is needed (see [`super`]). Every asm block declares the
//! vector registers it writes; most go through `neon_asm!`, which
//! clobbers all of `v0`–`v31`, so the compiler saves the callee-saved
//! `d8`–`d15` around the block.
//!
//! Nothing here branches on, or indexes memory with, secret data.

pub(crate) mod keccak2;
#[cfg(any(test, feature = "kernel"))]
pub(crate) mod mldsa_neon;
#[cfg(any(test, feature = "kernel"))]
pub(crate) mod mlkem_neon;

#[cfg(feature = "kernel")]
use alloc::string::String;
#[cfg(feature = "kernel")]
use alloc::vec::Vec;

/// `core::arch::asm!` with every vector register declared clobbered and
/// `options(nostack)`. The operand list must end with a comma.
macro_rules! neon_asm {
    ($($t:tt)*) => {
        core::arch::asm!(
            $($t)*
            out("v0") _, out("v1") _, out("v2") _, out("v3") _,
            out("v4") _, out("v5") _, out("v6") _, out("v7") _,
            out("v8") _, out("v9") _, out("v10") _, out("v11") _,
            out("v12") _, out("v13") _, out("v14") _, out("v15") _,
            out("v16") _, out("v17") _, out("v18") _, out("v19") _,
            out("v20") _, out("v21") _, out("v22") _, out("v23") _,
            out("v24") _, out("v25") _, out("v26") _, out("v27") _,
            out("v28") _, out("v29") _, out("v30") _, out("v31") _,
            options(nostack),
        )
    };
}

pub(crate) mod aes_ce;
pub(crate) mod aes_neon;
pub(crate) mod chacha_neon;
pub(crate) mod ghash_ce;
pub(crate) mod ghash_neon;
pub(crate) mod modes;
pub(crate) mod neonbs;
pub(crate) mod nh_neon;
pub(crate) mod poly1305_neon;
pub(crate) mod sha2_arm64;
pub(crate) mod sha_ce;

#[cfg(feature = "kernel")]
mod drivers;

#[cfg(feature = "kernel")]
mod api_tests;
#[cfg(any(test, feature = "kernel"))]
mod core_tests;

/// Probed CPU features, cached.
pub(crate) mod cpu {
    use core::sync::atomic::{AtomicU32, Ordering};

    /// FEAT_AES (`AESE`, `AESD`, `AESMC`, `AESIMC`).
    pub(crate) const AES: u32 = 1 << 0;
    /// FEAT_PMULL (64-bit `PMULL`/`PMULL2`).
    pub(crate) const PMULL: u32 = 1 << 1;
    /// FEAT_SHA1.
    pub(crate) const SHA1: u32 = 1 << 2;
    /// FEAT_SHA256.
    pub(crate) const SHA256: u32 = 1 << 3;
    /// FEAT_SHA512.
    pub(crate) const SHA512: u32 = 1 << 4;
    /// FEAT_SHA3 (`EOR3`, `RAX1`, `XAR`, `BCAX`).
    pub(crate) const SHA3: u32 = 1 << 5;
    /// FEAT_CRC32.
    pub(crate) const CRC32: u32 = 1 << 6;
    /// Advanced SIMD (always present on aarch64): only a handle for
    /// tests to hide the NEON paths from the library dispatch.
    pub(crate) const NEON: u32 = 1 << 7;
    const PROBED: u32 = 1 << 31;

    static CAPS: AtomicU32 = AtomicU32::new(0);
    /// Features hidden from the library dispatch (tests only).
    static MASK: AtomicU32 = AtomicU32::new(0);

    /// Every feature bit this CPU has. `ID_AA64ISAR0_EL1` reads the same
    /// on every CPU NARF brings up, so one probe serves all.
    pub(crate) fn all() -> u32 {
        let c = CAPS.load(Ordering::Relaxed);
        if c & PROBED != 0 {
            return c & !PROBED;
        }
        let f = crate::accel::Features::probe();
        let mut c = NEON;
        for (on, bit) in [
            (f.aes, AES),
            (f.pmull, PMULL),
            (f.sha1, SHA1),
            (f.sha2, SHA256),
            (f.sha512, SHA512),
            (f.sha3, SHA3),
            (f.crc32, CRC32),
        ] {
            if on {
                c |= bit;
            }
        }
        CAPS.store(c | PROBED, Ordering::Relaxed);
        c
    }

    /// Whether the CPU has all of `bits` (drivers and the engines).
    pub(crate) fn has(bits: u32) -> bool {
        all() & bits == bits
    }

    /// Whether the library dispatch may use all of `bits`: [`has`]
    /// minus the features a test hid with [`with_masked`], and nothing
    /// while `crate::simd::force_portable_for_test` is in effect.
    pub(crate) fn lib_has(bits: u32) -> bool {
        !crate::simd::portable_forced() && all() & !MASK.load(Ordering::Relaxed) & bits == bits
    }

    /// Run `f` with the library dispatch blind to `hide` (to drive the
    /// NEON fallbacks on a CPU with the Crypto Extensions). Library
    /// callers elsewhere meanwhile take a slower path, never a wrong one.
    #[allow(dead_code)]
    pub(crate) fn with_masked<R>(hide: u32, f: impl FnOnce() -> R) -> R {
        let old = MASK.swap(hide, Ordering::SeqCst);
        let r = f();
        MASK.store(old, Ordering::SeqCst);
        r
    }
}

/// Register the aarch64 implementations this CPU supports. Returns the
/// driver names that failed their self-tests.
#[cfg(feature = "kernel")]
pub(crate) fn register_all() -> Vec<String> {
    drivers::register_all()
}

/// RFC 1071 one's-complement sum on NEON (#3616), the aarch64
/// counterpart of the x86 AVX2/AVX-512 paths in
/// [`crate::simd::ones_complement_sum`]. `uaddlp` pair-sums the
/// eight native-endian `u16` lanes of a 16-byte load into four
/// `u32` lanes (max 131070 per iteration); chunks of 64 KiB keep
/// each lane far from `u32` overflow (4096 iterations *
/// 131070 < 2^29). No section: exception entry saves `q0`-`q31`
/// (see `crate::arch`). `None` where NEON is hidden from the
/// library dispatch (tests), so the caller keeps its scalar path.
pub(crate) fn ones_complement_sum_neon(buf: &[u8]) -> Option<u16> {
    if !cpu::lib_has(cpu::NEON) {
        return None;
    }
    let vector_len = buf.len() & !15;
    let mut acc: u64 = 0;
    let mut offset = 0;
    while offset < vector_len {
        let chunk_len = (vector_len - offset).min(64 * 1024);
        let chunk = &buf[offset..offset + chunk_len];
        let mut lanes = [0u32; 4];
        // SAFETY: NEON is present (checked above); reads
        // `chunk.len()` bytes (a multiple of 16), writes 16
        // bytes to `lanes`.
        unsafe {
            neon_asm!(
                "movi v0.4s, #0",
                "2:",
                "ld1 {{v1.16b}}, [{p}], #16",
                "uaddlp v1.4s, v1.8h",
                "add v0.4s, v0.4s, v1.4s",
                "sub {n}, {n}, #16",
                "cbnz {n}, 2b",
                "st1 {{v0.4s}}, [{o}]",
                p = inout(reg) chunk.as_ptr() => _,
                n = inout(reg) chunk.len() => _,
                o = in(reg) lanes.as_mut_ptr(),
            );
        }
        acc += lanes.iter().map(|&l| u64::from(l)).sum::<u64>();
        offset += chunk_len;
    }
    Some(crate::simd::fold_ones_complement(acc, &buf[vector_len..]))
}

// ── Library fast paths ─────────────────────────────────────────────
//
// Each returns `None` (or `false`) when the CPU lacks the instructions
// or the arguments are outside what the path takes; the caller then
// falls through to its portable code.

/// The AES engine of the library paths: the Crypto Extensions, else the
/// bit-sliced NEON cipher (parallel modes) or the register-lookup NEON
/// cipher (serial modes).
///
/// The Crypto Extensions and register-lookup schedules stay inline so
/// those paths allocate nothing; only the much larger bit-sliced
/// schedule is boxed.
#[allow(clippy::large_enum_variant)]
pub(crate) enum Engine {
    Ce(aes_ce::AesCe),
    Bs(alloc::boxed::Box<neonbs::Bs>),
    Neon(aes_neon::AesNeon),
}

impl Engine {
    /// Expand `key` for the parallel modes (CTR, XTS); `decrypt` also
    /// prepares decryption (CE only: the bit-sliced cipher decrypts with
    /// the encryption schedule).
    pub(crate) fn new(key: &[u8], decrypt: bool) -> Option<Self> {
        if cpu::lib_has(cpu::AES) {
            aes_ce::AesCe::new(key, decrypt).map(Engine::Ce)
        } else if cpu::lib_has(cpu::NEON) {
            neonbs::Bs::new(key).map(|b| Engine::Bs(alloc::boxed::Box::new(b)))
        } else {
            None
        }
    }

    /// The Crypto Extensions engine (drivers), regardless of the test mask.
    #[cfg(feature = "kernel")]
    pub(crate) fn ce(key: &[u8], decrypt: bool) -> Option<Self> {
        aes_ce::AesCe::new(key, decrypt).map(Engine::Ce)
    }

    /// The bit-sliced engine (drivers).
    #[cfg(feature = "kernel")]
    pub(crate) fn bs(key: &[u8]) -> Option<Self> {
        neonbs::Bs::new(key).map(|b| Engine::Bs(alloc::boxed::Box::new(b)))
    }

    /// The register-lookup NEON engine (drivers).
    #[cfg(feature = "kernel")]
    pub(crate) fn neon(key: &[u8]) -> Option<Self> {
        aes_neon::AesNeon::new(key).map(Engine::Neon)
    }

    /// Expand `key` for the serial modes (CBC-MAC, CMAC, CCM): the Crypto
    /// Extensions, else the register-lookup NEON cipher (one block at a
    /// time, where the eight-wide bit-sliced one would waste a pass).
    pub(crate) fn serial(key: &[u8]) -> Option<Self> {
        if cpu::lib_has(cpu::AES) {
            aes_ce::AesCe::new(key, false).map(Engine::Ce)
        } else if cpu::lib_has(cpu::NEON) {
            aes_neon::AesNeon::new(key).map(Engine::Neon)
        } else {
            None
        }
    }

    /// [`Engine::serial`] that can also decrypt (`crate::aes_lib`, for
    /// RFC 3394 key unwrap and Adiantum's block). Without FEAT_AES the
    /// NEON-table AES serves, which decrypts from its encryption schedule.
    pub(crate) fn serial_decrypt(key: &[u8]) -> Option<Self> {
        if cpu::lib_has(cpu::AES) {
            aes_ce::AesCe::new(key, true).map(Engine::Ce)
        } else if cpu::lib_has(cpu::NEON) {
            aes_neon::AesNeon::new(key).map(Engine::Neon)
        } else {
            None
        }
    }
}

macro_rules! engine_dispatch {
    ($self:ident, $c:ident => $e:expr) => {
        match $self {
            Engine::Ce($c) => $e,
            Engine::Bs(b) => {
                let $c: &neonbs::Bs = b;
                $e
            }
            Engine::Neon($c) => $e,
        }
    };
}

impl modes::BlockCipher for Engine {
    fn encrypt_blocks(&self, data: &mut [u8]) {
        engine_dispatch!(self, c => modes::BlockCipher::encrypt_blocks(c, data))
    }
    fn decrypt_blocks(&self, data: &mut [u8]) {
        engine_dispatch!(self, c => modes::BlockCipher::decrypt_blocks(c, data))
    }
    fn cbc_encrypt(&self, iv: &mut [u8; 16], data: &mut [u8]) {
        engine_dispatch!(self, c => modes::BlockCipher::cbc_encrypt(c, iv, data))
    }
    fn cbc_decrypt(&self, iv: &mut [u8; 16], data: &mut [u8]) {
        engine_dispatch!(self, c => modes::BlockCipher::cbc_decrypt(c, iv, data))
    }
    fn ctr128(&self, ctr: &mut [u8; 16], data: &mut [u8]) {
        engine_dispatch!(self, c => modes::BlockCipher::ctr128(c, ctr, data))
    }
    fn ctr32_blocks(&self, ctr: &mut [u8; 16], data: &mut [u8]) {
        engine_dispatch!(self, c => modes::BlockCipher::ctr32_blocks(c, ctr, data))
    }
    fn xctr_blocks(&self, iv: &[u8; 16], i: &mut u64, data: &mut [u8]) {
        engine_dispatch!(self, c => modes::BlockCipher::xctr_blocks(c, iv, i, data))
    }
    fn xts_blocks(&self, t: &mut [u8; 16], data: &mut [u8], decrypt: bool) {
        engine_dispatch!(self, c => modes::BlockCipher::xts_blocks(c, t, data, decrypt))
    }
    fn cbcmac_blocks(&self, state: &mut [u8; 16], data: &[u8]) {
        engine_dispatch!(self, c => modes::BlockCipher::cbcmac_blocks(c, state, data))
    }
}

/// AES-CTR with the 128-bit big-endian counter (`crate::aes_ctr`).
pub(crate) fn aes_ctr128(key: &[u8], ctr: &mut [u8; 16], buf: &mut [u8]) -> Option<()> {
    let e = Engine::new(key, false)?;
    modes::BlockCipher::ctr128(&e, ctr, buf);
    Some(())
}

/// AES-CMAC with the caller's subkeys (`crate::cmac_aes128`,
/// `crate::cmac_aes256`).
pub(crate) fn aes_cmac(key: &[u8], k1: &[u8; 16], k2: &[u8; 16], data: &[u8]) -> Option<[u8; 16]> {
    let e = Engine::serial(key)?;
    Some(modes::cmac_with_subkeys(&e, k1, k2, data))
}

/// AES-XTS over consecutive data units of `unit` bytes from tweak
/// `sector` (`crate::aes_xts_*`, kernel builds). `false`: not taken.
#[cfg_attr(not(feature = "kernel"), allow(dead_code))]
pub(crate) fn aes_xts_area(
    encrypt: bool,
    key: &[u8],
    sector: u64,
    unit: usize,
    data: &mut [u8],
) -> bool {
    if key.len() % 2 != 0 {
        return false;
    }
    let half = key.len() / 2;
    let Some(k1) = Engine::new(&key[..half], !encrypt) else {
        return false;
    };
    let Some(k2) = Engine::new(&key[half..], false) else {
        return false;
    };
    modes::xts_area(&k1, &k2, encrypt, sector, unit, data)
}

fn ccm13_iv(nonce: &[u8; 13]) -> [u8; 16] {
    let mut iv = [0u8; 16];
    iv[0] = 1;
    iv[1..14].copy_from_slice(nonce);
    iv
}

/// AES-CCM with a 13-byte nonce (`crate::aes_ccm`: CCMP-128's 8-byte or
/// CCMP-256's 16-byte tag): seal in place, return the tag in the first
/// `tag_len` bytes.
pub(crate) fn aes_ccm13_seal(
    key: &[u8],
    nonce: &[u8; 13],
    aad: &[u8],
    body: &mut [u8],
    tag_len: usize,
) -> Option<[u8; 16]> {
    let e = Engine::serial(key)?;
    let mut t = modes::ccm_seal(&e, &ccm13_iv(nonce), aad, body, tag_len).ok()?;
    t[tag_len..].fill(0);
    Some(t)
}

/// AES-CCM open, 13-byte nonce, `tag.len()`-byte tag: `Some(true)` when
/// it verified (and `body` now holds the plaintext).
pub(crate) fn aes_ccm13_open(
    key: &[u8],
    nonce: &[u8; 13],
    aad: &[u8],
    body: &mut [u8],
    tag: &[u8],
) -> Option<bool> {
    let e = Engine::serial(key)?;
    modes::ccm_open(&e, &ccm13_iv(nonce), aad, body, tag).ok()
}

/// An AES-GCM key for `crate::gcm`: AES on the Crypto Extensions, else
/// bit-sliced NEON ([`Engine::new`]); GHASH on `PMULL`, else on the
/// 8-bit multiplier ([`ghash_ce::Gf::lib`]). Linux 7.3 on a core without
/// the extensions likewise runs `gcm_base(ctr-aes-neonbs,ghash-lib)`
/// with the library GHASH on `pmull_ghash_update_p8`.
pub(crate) struct GcmKey(modes::Gcm<Engine>);

impl core::fmt::Debug for GcmKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GcmKey").finish_non_exhaustive()
    }
}

impl GcmKey {
    /// `None` with the NEON paths hidden (`simd::force_portable`) or for
    /// a key `crate::gcm` does not take.
    pub(crate) fn new(key: &[u8]) -> Option<Self> {
        if !matches!(key.len(), 16 | 32) {
            return None;
        }
        let gf = ghash_ce::Gf::lib()?;
        Some(Self(modes::Gcm::with_gf(Engine::new(key, false)?, gf)))
    }

    /// The multiplier GHASH runs on (tests).
    #[cfg(feature = "kernel")]
    pub(crate) fn gf(&self) -> ghash_ce::Gf {
        self.0.gf()
    }

    /// SP 800-38D length bounds, as `crate::gcm` applies them.
    fn lengths_ok(aad: &[u8], body: &[u8]) -> bool {
        (aad.len() as u64) < (1 << 61) && (body.len() as u64) <= (1 << 36)
    }

    /// Seal in place; the full 16-byte tag.
    pub(crate) fn seal(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        body: &mut [u8],
    ) -> Result<[u8; 16], crate::gcm::Error> {
        if !Self::lengths_ok(aad, body) {
            return Err(crate::gcm::Error::Length);
        }
        Ok(self.0.seal(nonce, aad, body))
    }

    /// Check `tag` (a 1..=16-byte prefix of the full tag) in constant
    /// time, then decrypt in place; `body` is unchanged on error.
    pub(crate) fn open(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        body: &mut [u8],
        tag: &[u8],
    ) -> Result<(), crate::gcm::Error> {
        if !Self::lengths_ok(aad, body) {
            return Err(crate::gcm::Error::Length);
        }
        if self.0.open(nonce, aad, body, tag) {
            Ok(())
        } else {
            Err(crate::gcm::Error::Authentication)
        }
    }
}

/// SHA-256 compression of whole 64-byte blocks on FEAT_SHA256, else
/// with the message schedule on NEON (Linux `sha256_blocks`: CE, else
/// `sha256_block_neon`); `false` with the NEON paths hidden.
pub(crate) fn sha256_blocks(state: &mut [u32; 8], blocks: &[u8]) -> bool {
    if cpu::lib_has(cpu::SHA256) {
        sha_ce::sha256_blocks(state, blocks);
    } else if cpu::lib_has(cpu::NEON) {
        sha2_arm64::sha256_blocks_neon(state, blocks);
    } else {
        return false;
    }
    true
}

/// SHA-512 compression of whole 128-byte blocks on FEAT_SHA512, else on
/// the integer unit (Linux `sha512_block_data_order`). That code needs
/// no NEON, but follows the NEON bit so the test mask and
/// `simd::force_portable` reach the portable code.
pub(crate) fn sha512_blocks(state: &mut [u64; 8], blocks: &[u8]) -> bool {
    if cpu::lib_has(cpu::SHA512) {
        sha_ce::sha512_blocks(state, blocks);
    } else if cpu::lib_has(cpu::NEON) {
        sha2_arm64::sha512_blocks_scalar(state, blocks);
    } else {
        return false;
    }
    true
}

/// SHA-1 compression of whole 64-byte blocks on FEAT_SHA1.
pub(crate) fn sha1_blocks(state: &mut [u32; 5], blocks: &[u8]) -> bool {
    if !cpu::lib_has(cpu::SHA1) {
        return false;
    }
    sha_ce::sha1_blocks(state, blocks);
    true
}

/// Install the FEAT_SHA3 Keccak-f\[1600\] behind `crate::sha3` once it
/// matches the portable permutation (at driver registration, kernel
/// builds). Returns whether it is installed.
#[cfg_attr(not(feature = "kernel"), allow(dead_code))]
pub(crate) fn install_keccak() -> bool {
    if !cpu::has(cpu::SHA3) {
        return false;
    }
    let mut a = [0u64; 25];
    for (i, x) in a.iter_mut().enumerate() {
        *x = (i as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
    let mut b = a;
    for _ in 0..3 {
        crate::sha3::keccak_f1600_portable(&mut a);
        sha_ce::keccak_f1600_ce(&mut b);
    }
    if a != b {
        return false;
    }
    crate::sha3::set_accel(Some(sha_ce::keccak_f1600_ce));
    true
}

/// ChaCha20 (RFC 8439) keystream XOR on NEON from block `counter`
/// (`crate::chacha20`). `None` for short inputs, which the portable code
/// takes.
pub(crate) fn chacha20_xor(
    key: &[u8; 32],
    nonce: &[u8; 12],
    counter: u32,
    data: &mut [u8],
) -> Option<()> {
    if data.len() < 128 || !cpu::lib_has(cpu::NEON) {
        return None;
    }
    let mut st = chacha_neon::ietf_state(key, nonce, counter);
    chacha_neon::xor_stream(&mut st, 20, data);
    zeroize::Zeroize::zeroize(&mut st);
    Some(())
}

/// Poly1305 blocks on NEON (`crate::poly1305`): absorbs a prefix of
/// whole block pairs of `data` into the 26-bit-limb accumulator `h`;
/// returns the bytes absorbed (0: none, the portable code goes on).
pub(crate) fn poly1305_blocks(h: &mut [u32; 5], r: &[u32; 5], data: &[u8]) -> usize {
    if data.len() < 256 || !cpu::lib_has(cpu::NEON) {
        return 0;
    }
    poly1305_neon::blocks(h, r, data)
}

/// ChaCha keystream XOR on NEON (`crate::xchacha::stream_xor`); `false`
/// for short inputs, which the portable code takes.
pub(crate) fn chacha_stream(st: &mut [u32; 16], rounds: u32, data: &mut [u8]) -> bool {
    if data.len() < 128 || !cpu::lib_has(cpu::NEON) {
        return false;
    }
    chacha_neon::xor_stream(st, rounds, data);
    true
}

/// NH on NEON (`crate::adiantum`).
pub(crate) fn nh(key: &[u32], msg: &[u8]) -> Option<[u64; 4]> {
    if !cpu::lib_has(cpu::NEON) {
        return None;
    }
    nh_neon::nh(key, msg)
}

/// One AES-256 block on the Crypto Extensions, else on the
/// register-lookup NEON cipher (`crate::adiantum`).
pub(crate) fn aes256_block(key: &[u8; 32], b: &mut [u8; 16], encrypt: bool) -> bool {
    if cpu::lib_has(cpu::AES) {
        let Some(c) = aes_ce::AesCe::new(key, !encrypt) else {
            return false;
        };
        if encrypt {
            c.encrypt_block(b);
        } else {
            modes::BlockCipher::decrypt_blocks(&c, &mut b[..]);
        }
        return true;
    }
    if !cpu::lib_has(cpu::NEON) {
        return false;
    }
    let Some(c) = aes_neon::AesNeon::new(key) else {
        return false;
    };
    if encrypt {
        c.encrypt_block(b);
    } else {
        c.decrypt_blocks(&mut b[..]);
    }
    true
}
