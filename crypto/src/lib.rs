// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! narf-crypto — primitives, cap-gated keys, and the SecureRing skeleton.
//!
//! Spec: `crypto/specification/spec.md`. Stage-3 surface lands the
//! cap-gated wrappers around RustCrypto primitives (Ed25519 verify,
//! ChaCha20-Poly1305 AEAD, HKDF-SHA-256), the un-gated BLAKE3 content
//! hash, and hardware-seeded `try_` entropy adapters. The full SecureRing impl
//! is deferred to Stage 4 — see the `secure_ring` module for the
//! handshake / replay-window deferrals.
//!
//! Non-goals for Stage 3:
//!
//! - Hardware acceleration dispatch inside the cap-gated wrappers
//!   (spec §3.5). The probe is [`accel`]; the by-name registry that
//!   offload engines and CPU-instruction paths register into, with
//!   known-answer self-tests and `hwaccel_status`, is [`api`].
//! - TPM 2.0 / measured-boot integration (spec §3.7).
//!   <https://trustedcomputinggroup.org/resource/tpm-library-specification/>
//! - Full key-management surface (`generate`, `import`, `derive`
//!   producing typed `Cap<Key, _>`). Stage 3 covers verify + seal/open
//!   plus KDF expand on caps the caller already holds; Stage 4 wires
//!   the key-store and cap mint path.
//! - X25519 handshake + replay-window for SecureRing (spec §3.6).
//! - SP 800-90B health tests on the entropy source (spec §3.2).
//!   <https://csrc.nist.gov/publications/sp800>
//! - FIPS-mode decision (spec §9).

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

pub mod accel;
#[cfg(feature = "kernel")]
pub mod api;
pub(crate) mod arch;
#[cfg(feature = "kernel")]
pub mod pq;
pub mod tpm;

// Cleanroom primitive implementations — every algorithm is implemented
// directly from its public specification (FIPS / RFC / paper) with the
// authoritative reference linked in-module. See `crypto/specification/
// spec.md` §9.2.1 for the licensing posture and reference table.
pub mod adiantum;
pub mod aead;
pub mod aes_ccm;
pub mod aes_ctr;
pub mod aes_kw;
pub mod aes_siv;
#[cfg(all(target_arch = "x86_64", any(test, feature = "kernel")))]
mod aes_xts_ni;
pub mod bip;
pub mod bip_cmac;
pub mod blake2;
pub mod chacha20;
pub mod cmac_aes128;
pub mod cmac_aes256;
pub mod curve25519;
pub mod des;
pub mod drbg;
pub mod ed25519;
#[cfg(feature = "kernel")]
mod entropy;
#[cfg(feature = "kernel")]
pub use entropy::{
    has_hw_entropy, key_material_rng, try_fill_key_material, try_fill_random_bytes,
    try_per_task_rng,
};
// Kernel-free build: the same `try_fill_random_bytes`, drawing from a source
// the embedding module installs (see `entropy_hook`).
#[cfg(not(feature = "kernel"))]
mod entropy_hook;
#[cfg(not(feature = "kernel"))]
pub use entropy_hook::{
    has_entropy_source, install_entropy_source, try_fill_random_bytes, EntropySource,
};
pub mod gcm;
pub mod hdcp;
pub mod hkdf;
#[cfg(feature = "kernel")]
pub mod hwrng;
pub mod hybrid;
pub mod jitter;
pub mod md5;
pub mod michael_mic;
pub mod mldsa;
pub mod mlkem;
pub mod p256;
pub mod pbkdf2;
pub mod pbkdf2_sha1;
pub mod poly1305;
pub mod rc4;
pub mod rsaes_oaep;
pub mod sha256;
pub mod sha3;
pub mod sha3x4;
pub mod sha512;
pub mod simd;
pub mod slhdsa;
pub mod x25519;
pub mod xchacha;

#[cfg(feature = "kernel")]
mod e2e_tests;
#[cfg(feature = "kernel")]
mod pq_tests;
#[cfg(test)]
mod primitive_tests;
#[cfg(feature = "kernel")]
mod tests;

extern crate alloc;

use core::marker::PhantomData;

#[cfg(feature = "kernel")]
use alloc::vec::Vec;

#[cfg(feature = "kernel")]
use narf_capabilities::{Cap, CapError, CapKind, CapType, Grant, Read};

// ── Algorithm markers + Key<Alg> ─────────────────────────────────────
//
// Per spec §3.1: cap kinds are type-parametric — the algorithm goes in
// the `Badge` (or, here, the type parameter on `Key<Alg>`), and every
// algorithm maps to `CapKind::Key` so the runtime cap table needs only
// one entry. The Rust-level `Key<Alg>` keeps callers honest at compile
// time: a `Cap<Key<Ed25519Verify>, Read>` cannot be passed where a
// `Cap<Key<ChaCha20Poly1305>, Grant>` is expected.

/// Compact runtime tag for a key's algorithm. Exists so the cap badge
/// can record the algorithm even when the type parameter is erased
/// (e.g. wire-format manifests). Stable `#[repr(u32)]` per the
/// `CapKind` discipline in `capabilities/`.
#[non_exhaustive]
#[repr(u32)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KeyAlg {
    Ed25519Verify = 0x01,
    Ed25519Sign = 0x02,
    AesGcm256 = 0x03,
    ChaCha20Poly1305 = 0x04,
    Hkdf = 0x05,
    AesXts256 = 0x06,
    AesXts128 = 0x07,
    // Key establishment (`pq`): 0x10..0x1f.
    MlKem512 = 0x10,
    MlKem768 = 0x11,
    MlKem1024 = 0x12,
    X25519 = 0x13,
    X25519MlKem768 = 0x14,
    XWing = 0x15,
    // ML-DSA (`pq`), verification and signing key per set: 0x20..0x2f.
    MlDsa44Verify = 0x20,
    MlDsa44Sign = 0x21,
    MlDsa65Verify = 0x22,
    MlDsa65Sign = 0x23,
    MlDsa87Verify = 0x24,
    MlDsa87Sign = 0x25,
    // SLH-DSA (`pq`), FIPS 205 Table 2 order: 0x30..0x3b.
    SlhDsaSha2_128s = 0x30,
    SlhDsaShake128s = 0x31,
    SlhDsaSha2_128f = 0x32,
    SlhDsaShake128f = 0x33,
    SlhDsaSha2_192s = 0x34,
    SlhDsaShake192s = 0x35,
    SlhDsaSha2_192f = 0x36,
    SlhDsaShake192f = 0x37,
    SlhDsaSha2_256s = 0x38,
    SlhDsaShake256s = 0x39,
    SlhDsaSha2_256f = 0x3a,
    SlhDsaShake256f = 0x3b,
}

/// Marker trait every algorithm tag implements; the constant lets the
/// `Key<Alg>` type expose its algorithm at runtime without dragging in
/// trait objects.
pub trait KeyAlgorithm: 'static {
    const ALG: KeyAlg;
    /// Whether the algorithm resists a quantum adversary (spec §9.4):
    /// true for the ML-DSA key markers in the `pq` module, so policy
    /// code can demand a post-quantum key at compile time.
    const PQ_SECURE: bool = false;
}

/// Type-level marker: Ed25519 public-key verification.
#[derive(Copy, Clone, Debug)]
pub struct Ed25519Verify;
impl KeyAlgorithm for Ed25519Verify {
    const ALG: KeyAlg = KeyAlg::Ed25519Verify;
}

/// Type-level marker: Ed25519 secret-key signing. Stage 3 reserves the
/// type; the actual sign path lands once the key-store is wired.
#[derive(Copy, Clone, Debug)]
pub struct Ed25519Sign;
impl KeyAlgorithm for Ed25519Sign {
    const ALG: KeyAlg = KeyAlg::Ed25519Sign;
}

/// Type-level marker: AES-256-GCM AEAD. Stage 3 type-only; primitive
/// dispatch lands when AES-NI / ARMv8 AES are wired (Stage 4).
#[derive(Copy, Clone, Debug)]
pub struct AesGcm256;
impl KeyAlgorithm for AesGcm256 {
    const ALG: KeyAlg = KeyAlg::AesGcm256;
}

/// Type-level marker: ChaCha20-Poly1305 AEAD.
#[derive(Copy, Clone, Debug)]
pub struct ChaCha20Poly1305Alg;
impl KeyAlgorithm for ChaCha20Poly1305Alg {
    const ALG: KeyAlg = KeyAlg::ChaCha20Poly1305;
}

/// Type-level marker: HKDF-SHA-256 KDF (input-keying-material handle).
#[derive(Copy, Clone, Debug)]
pub struct Hkdf;
impl KeyAlgorithm for Hkdf {
    const ALG: KeyAlg = KeyAlg::Hkdf;
}

/// Type-level marker: AES-256-XTS for block-level encryption.
#[derive(Copy, Clone, Debug)]
pub struct AesXts256;
impl KeyAlgorithm for AesXts256 {
    const ALG: KeyAlg = KeyAlg::AesXts256;
}

/// Type-level marker: AES-128-XTS for block-level encryption.
#[derive(Copy, Clone, Debug)]
pub struct AesXts128;
impl KeyAlgorithm for AesXts128 {
    const ALG: KeyAlg = KeyAlg::AesXts128;
}

/// Phantom-typed key handle. The actual key bytes live behind the cap
/// table in `DomainId::KEYS` (spec §5); this struct never carries
/// secret material directly.
#[derive(Copy, Clone, Debug, Default)]
pub struct Key<Alg: KeyAlgorithm> {
    _alg: PhantomData<fn() -> Alg>,
}

// All algorithms map to `CapKind::Key` — the algorithm distinction is
// type-level, per spec §3.1's "type-parametric rule". The runtime cap
// table needs exactly one slot per key, regardless of algorithm.
#[cfg(feature = "kernel")]
impl<Alg: KeyAlgorithm> CapType for Key<Alg> {
    const KIND: CapKind = CapKind::Key;
}

// ── CryptoError ──────────────────────────────────────────────────────

/// Failures returned by every cap-gated primitive. `KeyUnavailable`
/// folds in `CapError::Revoked` so callers see one error type at the
/// crypto surface.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CryptoError {
    /// Signature verify rejected the message.
    InvalidSignature,
    /// AEAD seal or open failed (open: tag mismatch; seal: backend error).
    AeadFailure,
    /// Cap was revoked between mint and use, or never live.
    KeyUnavailable,
    /// Output buffer too small for the requested operation.
    InsufficientOutputBuffer,
    /// Input length or data-unit size is invalid for the primitive.
    InvalidInput,
    /// Primitive backend disabled at compile time (e.g. no_std-broken
    /// dependency stubbed out). Should never fire in a well-configured
    /// build.
    BackendUnavailable,
    /// No suitable architectural RNG, bounded entropy retries exhausted,
    /// or the entropy source failed its SP 800-90B health tests and
    /// latched off (key-material surface; see `entropy`).
    EntropyUnavailable,
}

#[cfg(feature = "kernel")]
impl From<CapError> for CryptoError {
    fn from(_: CapError) -> Self {
        CryptoError::KeyUnavailable
    }
}

// ── Ed25519 verify ───────────────────────────────────────────────────
//
// Verify-only path: the cap proves authority to use the public key; the
// key bytes themselves are not yet plumbed through the cap table (Stage
// 4). Stage 3 takes the public-key bytes inline so manifest verification
// can land alongside the cap-gated surface.

#[cfg(feature = "kernel")]
/// Verify an Ed25519 signature. The cap proves the caller is allowed to
/// use the verify-key handle; the actual public key + message + sig
/// arrive inline. Stage 4 promotes `verifying_key` to live behind the
/// cap and reads it from the `DomainId::KEYS` allocator.
pub fn ed25519_verify(
    cap: &Cap<Key<Ed25519Verify>, Read>,
    verifying_key: &[u8; 32],
    msg: &[u8],
    sig: &[u8; 64],
) -> Result<(), CryptoError> {
    cap.check_live()?;

    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    let vk = VerifyingKey::from_bytes(verifying_key).map_err(|_| CryptoError::InvalidSignature)?;
    let signature = Signature::from_bytes(sig);
    vk.verify(msg, &signature)
        .map_err(|_| CryptoError::InvalidSignature)
}

// ── ChaCha20-Poly1305 AEAD ───────────────────────────────────────────
//
// poly1305's auto-detected AVX2 backend SIGILLs LLVM under
// `code-model=kernel`; we pin the soft Poly1305 backend via the
// `--cfg poly1305_force_soft` rustflag in `.cargo/config.toml`. With
// that, the dep compiles clean on both arches and we expose the real
// in-place AEAD seal/open. Stage 4 promotes `key_bytes` to live behind
// the cap once the key-store is wired.

#[cfg(feature = "kernel")]
/// AEAD seal in place. `plaintext` is encrypted and the 16-byte
/// Poly1305 tag is appended; final length is `plaintext.len() + 16`.
pub fn chacha20_seal(
    cap: &Cap<Key<ChaCha20Poly1305Alg>, Grant>,
    key_bytes: &[u8; 32],
    nonce: &[u8; 12],
    plaintext: &mut Vec<u8>,
    aad: &[u8],
) -> Result<(), CryptoError> {
    cap.check_live()?;

    use chacha20poly1305::{
        aead::{AeadInPlace, KeyInit},
        ChaCha20Poly1305, Key as AeadKey, Nonce,
    };

    let key = AeadKey::from_slice(key_bytes);
    let cipher = ChaCha20Poly1305::new(key);
    let n = Nonce::from_slice(nonce);
    cipher
        .encrypt_in_place(n, aad, plaintext)
        .map_err(|_| CryptoError::AeadFailure)
}

#[cfg(feature = "kernel")]
/// AEAD open in place. `ciphertext` carries the trailing 16-byte tag;
/// on success the tag is stripped and the buffer holds the plaintext.
/// On tag-mismatch the buffer is left untouched and `AeadFailure` is
/// returned (RustCrypto's `decrypt_in_place` clears on failure — we do
/// not rely on the partial state either way).
pub fn chacha20_open(
    cap: &Cap<Key<ChaCha20Poly1305Alg>, Grant>,
    key_bytes: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &mut Vec<u8>,
    aad: &[u8],
) -> Result<(), CryptoError> {
    cap.check_live()?;

    use chacha20poly1305::{
        aead::{AeadInPlace, KeyInit},
        ChaCha20Poly1305, Key as AeadKey, Nonce,
    };

    let key = AeadKey::from_slice(key_bytes);
    let cipher = ChaCha20Poly1305::new(key);
    let n = Nonce::from_slice(nonce);
    cipher
        .decrypt_in_place(n, aad, ciphertext)
        .map_err(|_| CryptoError::AeadFailure)
}

// ── HKDF-SHA-256 ─────────────────────────────────────────────────────

#[cfg(feature = "kernel")]
/// HKDF-Expand using SHA-256. Stage-3 takes `ikm` inline; Stage 4
/// promotes the ikm to live behind the cap.
pub fn hkdf_expand(
    cap: &Cap<Key<Hkdf>, Read>,
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    out_len: usize,
) -> Result<Vec<u8>, CryptoError> {
    cap.check_live()?;

    // The local `crate::hkdf` cleanroom module shadows the external
    // `hkdf` crate inside this crate, so name the RustCrypto crate
    // absolutely. Same precaution would apply for `sha2` if we ever
    // shadowed it (today our local module is `sha256`, no conflict).
    use ::hkdf::Hkdf as HkdfImpl;
    use sha2::Sha256;

    // RFC 5869: Extract-then-Expand. `Hkdf::new` does Extract; `expand`
    // does Expand. Output length is bounded by 255 * HashLen (8160 bytes
    // for SHA-256) — exceed that and we surface InsufficientOutputBuffer.
    let hk = HkdfImpl::<Sha256>::new(Some(salt), ikm);
    let mut out = alloc::vec![0u8; out_len];
    hk.expand(info, &mut out)
        .map_err(|_| CryptoError::InsufficientOutputBuffer)?;
    Ok(out)
}

// ── AES-XTS (block encryption) ──────────────────────────────────────

#[cfg(feature = "kernel")]
fn valid_xts_area(data: &[u8], sector_size: usize) -> bool {
    if sector_size < 16 || !sector_size.is_power_of_two() || data.len() < 16 {
        return false;
    }
    let final_unit = data.len() % sector_size;
    final_unit == 0 || final_unit >= 16
}

#[cfg(feature = "kernel")]
/// AES-XTS-128 encryption using two 128-bit keys.
///
/// `sector_id` is encoded little-endian as the Linux `plain64` tweak for the
/// first encryption sector. `sector_size` is the data-unit size, and must be a
/// power of two of at least one AES block. A final short data unit is accepted
/// only when it contains at least one AES block, as required for XTS
/// ciphertext stealing.
pub fn aes_xts_128_encrypt(
    cap: &Cap<Key<AesXts128>, Grant>,
    key_bytes: &[u8; 32],
    sector_id: u64,
    sector_size: usize,
    data: &mut [u8],
) -> Result<(), CryptoError> {
    cap.check_live()?;
    if !valid_xts_area(data, sector_size) {
        return Err(CryptoError::InvalidInput);
    }

    #[cfg(target_arch = "x86_64")]
    if aes_xts_ni::xts(true, key_bytes, sector_id, sector_size, data) {
        return Ok(());
    }
    #[cfg(target_arch = "aarch64")]
    if arch::aarch64::aes_xts_area(true, key_bytes, sector_id, sector_size, data) {
        return Ok(());
    }

    use aes::cipher::KeyInit;
    use aes::Aes128;
    use xts_mode::{get_tweak_default, Xts128};

    let cipher_1 =
        Aes128::new_from_slice(&key_bytes[..16]).map_err(|_| CryptoError::BackendUnavailable)?;
    let cipher_2 =
        Aes128::new_from_slice(&key_bytes[16..]).map_err(|_| CryptoError::BackendUnavailable)?;
    Xts128::new(cipher_1, cipher_2).encrypt_area(
        data,
        sector_size,
        sector_id.into(),
        get_tweak_default,
    );
    Ok(())
}

#[cfg(feature = "kernel")]
/// AES-XTS-128 decryption; see [`aes_xts_128_encrypt`] for tweak semantics.
pub fn aes_xts_128_decrypt(
    cap: &Cap<Key<AesXts128>, Grant>,
    key_bytes: &[u8; 32],
    sector_id: u64,
    sector_size: usize,
    data: &mut [u8],
) -> Result<(), CryptoError> {
    cap.check_live()?;
    if !valid_xts_area(data, sector_size) {
        return Err(CryptoError::InvalidInput);
    }

    #[cfg(target_arch = "x86_64")]
    if aes_xts_ni::xts(false, key_bytes, sector_id, sector_size, data) {
        return Ok(());
    }
    #[cfg(target_arch = "aarch64")]
    if arch::aarch64::aes_xts_area(false, key_bytes, sector_id, sector_size, data) {
        return Ok(());
    }

    use aes::cipher::KeyInit;
    use aes::Aes128;
    use xts_mode::{get_tweak_default, Xts128};

    let cipher_1 =
        Aes128::new_from_slice(&key_bytes[..16]).map_err(|_| CryptoError::BackendUnavailable)?;
    let cipher_2 =
        Aes128::new_from_slice(&key_bytes[16..]).map_err(|_| CryptoError::BackendUnavailable)?;
    Xts128::new(cipher_1, cipher_2).decrypt_area(
        data,
        sector_size,
        sector_id.into(),
        get_tweak_default,
    );
    Ok(())
}

#[cfg(feature = "kernel")]
/// AES-XTS-256 encryption. `key_bytes` must be 64 bytes (two 256-bit keys).
/// `sector_id` is encoded little-endian as the `plain64` tweak for the first
/// 512-byte encryption sector; subsequent sectors increment it by one.
pub fn aes_xts_256_encrypt(
    cap: &Cap<Key<AesXts256>, Grant>,
    key_bytes: &[u8; 64],
    sector_id: u64,
    data: &mut [u8],
) -> Result<(), CryptoError> {
    aes_xts_256_encrypt_with_sector_size(cap, key_bytes, sector_id, 512, data)
}

#[cfg(feature = "kernel")]
/// AES-XTS-256 encryption with an explicit data-unit size.
pub fn aes_xts_256_encrypt_with_sector_size(
    cap: &Cap<Key<AesXts256>, Grant>,
    key_bytes: &[u8; 64],
    sector_id: u64,
    sector_size: usize,
    data: &mut [u8],
) -> Result<(), CryptoError> {
    cap.check_live()?;
    if !valid_xts_area(data, sector_size) {
        return Err(CryptoError::InvalidInput);
    }

    #[cfg(target_arch = "x86_64")]
    if aes_xts_ni::xts(true, key_bytes, sector_id, sector_size, data) {
        return Ok(());
    }
    #[cfg(target_arch = "aarch64")]
    if arch::aarch64::aes_xts_area(true, key_bytes, sector_id, sector_size, data) {
        return Ok(());
    }

    use aes::cipher::KeyInit;
    use aes::Aes256;
    use xts_mode::{get_tweak_default, Xts128};

    let cipher_1 =
        Aes256::new_from_slice(&key_bytes[..32]).map_err(|_| CryptoError::BackendUnavailable)?;
    let cipher_2 =
        Aes256::new_from_slice(&key_bytes[32..]).map_err(|_| CryptoError::BackendUnavailable)?;
    let xts = Xts128::new(cipher_1, cipher_2);

    // Linux dm-crypt's `plain64` mode and LUKS1 both define an XTS data unit
    // as one 512-byte sector. `encrypt_area`'s second argument is the data-unit
    // size, not the AES block size. Passing 16 here used to restart the tweak
    // for every AES block, which round-tripped internally but was not dm-crypt
    // compatible. Reference: ~/git/linux/drivers/md/dm-crypt.c
    xts.encrypt_area(data, sector_size, sector_id.into(), get_tweak_default);

    Ok(())
}

#[cfg(feature = "kernel")]
/// AES-XTS-256 decryption. `key_bytes` must be 64 bytes (two 256-bit keys).
/// `sector_id` is encoded little-endian as the `plain64` tweak for the first
/// 512-byte encryption sector; subsequent sectors increment it by one.
pub fn aes_xts_256_decrypt(
    cap: &Cap<Key<AesXts256>, Grant>,
    key_bytes: &[u8; 64],
    sector_id: u64,
    data: &mut [u8],
) -> Result<(), CryptoError> {
    aes_xts_256_decrypt_with_sector_size(cap, key_bytes, sector_id, 512, data)
}

#[cfg(feature = "kernel")]
/// AES-XTS-256 decryption with an explicit data-unit size.
pub fn aes_xts_256_decrypt_with_sector_size(
    cap: &Cap<Key<AesXts256>, Grant>,
    key_bytes: &[u8; 64],
    sector_id: u64,
    sector_size: usize,
    data: &mut [u8],
) -> Result<(), CryptoError> {
    cap.check_live()?;
    if !valid_xts_area(data, sector_size) {
        return Err(CryptoError::InvalidInput);
    }

    #[cfg(target_arch = "x86_64")]
    if aes_xts_ni::xts(false, key_bytes, sector_id, sector_size, data) {
        return Ok(());
    }
    #[cfg(target_arch = "aarch64")]
    if arch::aarch64::aes_xts_area(false, key_bytes, sector_id, sector_size, data) {
        return Ok(());
    }

    use aes::cipher::KeyInit;
    use aes::Aes256;
    use xts_mode::{get_tweak_default, Xts128};

    let cipher_1 =
        Aes256::new_from_slice(&key_bytes[..32]).map_err(|_| CryptoError::BackendUnavailable)?;
    let cipher_2 =
        Aes256::new_from_slice(&key_bytes[32..]).map_err(|_| CryptoError::BackendUnavailable)?;
    let xts = Xts128::new(cipher_1, cipher_2);

    xts.decrypt_area(data, sector_size, sector_id.into(), get_tweak_default);

    Ok(())
}

// ── BLAKE3 (un-gated content hash) ───────────────────────────────────

/// `data` as whole `N`-byte blocks and the bytes after them:
/// `<[u8]>::as_chunks`, which is newer than the workspace MSRV (1.85).
pub(crate) fn as_blocks<const N: usize>(data: &[u8]) -> (&[[u8; N]], &[u8]) {
    const { assert!(N > 0) };
    let n = data.len() / N;
    let (head, rest) = data.split_at(n * N);
    // SAFETY: `[u8; N]` is `N` bytes with alignment 1, so the `n * N`
    // initialized bytes of `head` are exactly `n` of them, borrowed for
    // the same lifetime.
    let blocks = unsafe { core::slice::from_raw_parts(head.as_ptr().cast::<[u8; N]>(), n) };
    (blocks, rest)
}

/// BLAKE3 over a single message, returning the 32-byte default digest.
/// Un-gated per spec — content hashes name reproducible build artefacts
/// and feed measured-boot, neither of which can require a cap.
pub fn blake3_hash(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

// ── Per-task RNG ─────────────────────────────────────────────────────
// The predictable Stage-3 helpers (`per_task_rng` / `fill_random_bytes`,
// cycle-counter-seeded ChaCha20) were removed (issue #1296): no live
// caller used them and the near-identical names were a footgun next to
// the `try_` surface. Protocol callers use `try_per_task_rng` /
// `try_fill_random_bytes` (entropy.rs), which require fresh
// architectural RNG output and propagate failure. Key material —
// SMS/SMK-class secrets and any long-term key generation — must instead
// use `try_fill_key_material` / `key_material_rng`, which draw only from
// the seed-grade architectural source behind SP 800-90B health tests
// and refuse (EntropyUnavailable) when no healthy source exists; no
// cycle-counter-seeded output must ever seed, reseed, or be mixed into
// key material. The full system pool and per-task handle lifecycle
// remain separate work.

// ── SecureRing skeleton ──────────────────────────────────────────────

/// SecureRing — AEAD-on-each-slot wrapper over a Narf-Ring producer /
/// consumer pair (spec §3.6).
///
/// **Stage 3 status: skeleton only.** The full impl needs:
///
/// 1. An X25519 (or co-trusted-peers shortcut) handshake to establish
///    per-direction AEAD keys. This requires `Cap<Key<X25519>, _>` and
///    a key-exchange surface that does not yet exist in `crypto/`.
/// 2. A replay-detection sliding window on the receive side (spec §3.6),
///    keyed off the per-message epoch counter + direction bit.
/// 3. Two-mode payload handling: small payloads inline AEAD over the
///    slot, large payloads hand off a `Cap<DmaBuffer, _>` + `Tag`.
///    Today's `narf-ipc` ring is fixed-`T`; we will need either a
///    `Ring<SecureFrame>` enum or a second ring for the cap+tag path.
///
/// The type alias here lets downstream Stage-4 consumers name the
/// wrapper; the body is intentionally `()` until the dependencies land.
pub mod secure_ring {
    /// Placeholder marker type. Once the handshake + replay window are
    /// implemented, this becomes `pub struct SecureRing<T, const N: usize> { ... }`.
    /// The marker exists so docs and downstream module paths can stabilise.
    #[derive(Debug, Default)]
    pub struct SecureRing<T> {
        _t: core::marker::PhantomData<fn() -> T>,
    }

    impl<T> SecureRing<T> {
        /// Stub constructor. Stage 4 replaces the body with the full
        /// handshake + AEAD-key-derivation path.
        pub const fn new() -> Self {
            Self {
                _t: core::marker::PhantomData,
            }
        }
    }
}
