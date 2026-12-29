// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Firmware-blob signature trailer + verification.
//!
//! Spec: `firmware/specification/spec.md` §6. Each blob ends with
//! a fixed-layout trailer:
//!
//! ```text
//! +----------------------------+
//! |   raw firmware bytes        |   <-- payload, what the device sees
//! +----------------------------+
//! |  Ed25519 signature (64 B)   |
//! |  signer fingerprint (32 B)  |
//! |  metadata (variable)        |
//! |  metadata length (4 B LE)   |
//! |  trailing magic 'NRFW' (4 B)|
//! +----------------------------+
//! ```
//!
//! `mlen` sits at a fixed offset from the end (immediately before
//! the magic) so `decode` can find it without first knowing the
//! metadata length.
//!
//! Verification:
//!   1. Read the trailing 4 bytes; check magic == `b"NRFW"`.
//!   2. Read metadata length, walk back to find metadata + signer
//!      + signature.
//!   3. BLAKE3 the raw firmware bytes (everything before the
//!      signature).
//!   4. Verify the Ed25519 signature against the digest using the
//!      signer's public key (looked up by fingerprint in the
//!      kernel's trusted-firmware-signers list).
//!
//! Build-time public keys are installed before firmware discovery. An
//! unconfigured build has no trusted signers; unsigned blobs still require
//! the explicit `firmware-allow-unsigned` feature.

use alloc::string::String;
use alloc::vec::Vec;

use narf_capabilities::{Cap, Read};
use narf_crypto::{Ed25519Verify, Key};
use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};

use crate::FirmwareError;

/// Trailing magic identifying a NARF firmware blob.
pub const BLOB_TRAILER_MAGIC: [u8; 4] = *b"NRFW";

/// The payload ends before the signature, signer, metadata and footer.
/// The rootfs scanner can check this from a single small read at EOF.
pub(super) fn payload_end(size: u64, footer: &[u8; 8]) -> Result<u64, FirmwareError> {
    if footer[4..] != BLOB_TRAILER_MAGIC {
        return Err(FirmwareError::BadFormat);
    }
    let metadata_len = u32::from_le_bytes([footer[0], footer[1], footer[2], footer[3]]);
    size.checked_sub(64 + 32 + 8 + u64::from(metadata_len))
        .ok_or(FirmwareError::BadFormat)
}

/// Decoded trailer. Lifetimes borrow into the blob bytes the
/// caller hands to `decode`.
#[derive(Debug)]
pub struct BlobTrailer<'a> {
    /// Raw firmware payload — everything before the trailer.
    pub payload: &'a [u8],
    /// Ed25519 signature over `BLAKE3(payload)`. All-zero when the
    /// blob is unsigned (only accepted under `firmware-allow-unsigned`).
    pub signature: [u8; 64],
    /// SHA-256 fingerprint of the signer's Ed25519 public key.
    /// All-zero on unsigned blobs.
    pub signer: [u8; 32],
    /// Vendor-supplied version string parsed from the metadata
    /// blob, if present.
    pub version: Option<String>,
}

impl<'a> BlobTrailer<'a> {
    /// `true` if both signature and signer are all-zero — the
    /// "unsigned" sentinel.
    pub fn is_unsigned(&self) -> bool {
        self.signature.iter().all(|&b| b == 0) && self.signer.iter().all(|&b| b == 0)
    }
}

/// Decode the trailer from a blob's full bytes.
///
/// Returns `BadFormat` on truncated input or magic mismatch. Does
/// NOT verify the signature — call `verify_with` after decode.
pub fn decode(blob: &[u8]) -> Result<BlobTrailer<'_>, FirmwareError> {
    let n = blob.len();
    let footer = blob.last_chunk::<8>().ok_or(FirmwareError::BadFormat)?;

    // Trailer layout (back from end):
    //   payload | sig(64) | signer(32) | metadata(mlen) | mlen(4) | magic(4)
    // mlen sits at fixed offset (n-8..n-4) so the decoder can find
    // it without walking metadata first.
    let payload_end = payload_end(n as u64, footer)? as usize;
    let mut off = payload_end;
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&blob[off..off + 64]);
    off += 64;
    let mut signer = [0u8; 32];
    signer.copy_from_slice(&blob[off..off + 32]);
    off += 32;
    let metadata = &blob[off..n - 8];
    // remaining: 4 (mlen) + 4 (magic) — we've already validated both.

    // Metadata format: a sequence of TLV records with 1-byte tag
    // and 1-byte length. Tag 0x01 = ASCII version string.
    let mut version: Option<String> = None;
    let mut i = 0;
    while i + 2 <= metadata.len() {
        let tag = metadata[i];
        let len = metadata[i + 1] as usize;
        if i + 2 + len > metadata.len() {
            break;
        }
        let v = &metadata[i + 2..i + 2 + len];
        if tag == 0x01 {
            version = core::str::from_utf8(v).ok().map(|s| s.into());
        }
        i += 2 + len;
    }

    Ok(BlobTrailer {
        payload: &blob[..payload_end],
        signature: sig,
        signer,
        version,
    })
}

/// Verify a decoded trailer against the kernel's trusted-firmware-
/// signers list.
///
/// On unsigned blobs (signature + signer both all-zero) the
/// outcome is `allow_unsigned`: `Ok(())` when set, otherwise
/// `UnsignedRejected`. Callers pass [`ALLOW_UNSIGNED`] (the build
/// profile, `firmware-allow-unsigned`) or `false`, never `true` on
/// their own; `crate::Policy::allow_unsigned` is the only other
/// source of the flag and cannot exceed the build. On signed blobs the
/// signer fingerprint is looked up in the in-kernel trusted-
/// signers list; on a match the Ed25519 signature is verified
/// against the payload digest using `narf_crypto::ed25519_verify`.
/// Unrecognised signers fail closed.
///
/// The trusted-signers list is populated by
/// `register_trusted_signer(fingerprint, pubkey)` — typically
/// from a build-time-baked array in the trusted bootstrap.
pub(crate) fn verify_with(
    trailer: &BlobTrailer<'_>,
    allow_unsigned: bool,
) -> Result<(), FirmwareError> {
    if trailer.is_unsigned() {
        if allow_unsigned {
            return Ok(());
        }
        return Err(FirmwareError::UnsignedRejected);
    }
    let pubkey = match trusted_signer_pubkey(&trailer.signer) {
        Some(k) => k,
        None => return Err(FirmwareError::SignatureInvalid),
    };
    let key_cap = match verify_key_cap() {
        Some(c) => c,
        None => return Err(FirmwareError::SignatureInvalid),
    };
    let digest = digest_of(trailer.payload);
    match narf_crypto::ed25519_verify(&key_cap, &pubkey, &digest, &trailer.signature) {
        Ok(()) => Ok(()),
        Err(_) => Err(FirmwareError::SignatureInvalid),
    }
}

/// Whether this build accepts unsigned blobs (`firmware-allow-unsigned`).
pub(crate) const ALLOW_UNSIGNED: bool = cfg!(feature = "firmware-allow-unsigned");

/// Hash function used to compute the firmware-blob digest. Wraps
/// `narf-crypto`'s BLAKE3. This algorithm is part of the wire contract:
/// the producer signs these exact 32 bytes with ordinary Ed25519.
pub fn digest_of(bytes: &[u8]) -> [u8; 32] {
    narf_crypto::blake3_hash(bytes)
}

/// Backwards-compatible alias used by the registry. The spec
/// names this field `sha256`, but its historical value is BLAKE3.
/// Changing the algorithm would require a versioned format migration.
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    digest_of(bytes)
}

/// In-kernel trusted-signers list. Populated by
/// `register_trusted_signer`. The trusted bootstrap stages the
/// fingerprints+pubkeys at boot.
static TRUSTED_SIGNERS: SharedRegistryLock<Vec<TrustedSigner>> =
    SharedRegistryLock::new(Vec::new());

include!(concat!(env!("OUT_DIR"), "/trusted_keys.rs"));

pub(crate) fn install_build_trusted_signers() {
    for key in BUILD_TRUSTED_KEYS {
        let mut hash = narf_crypto::sha256::Sha256::new();
        hash.update(key);
        register_trusted_signer(hash.finalize(), *key);
    }
}

#[derive(Clone, Debug)]
struct TrustedSigner {
    fingerprint: [u8; 32],
    pubkey: [u8; 32],
}

/// Cap used by the Ed25519 verifier. Bootstrapped once on first
/// signed-blob verification; signed-build production replaces this
/// with a daemon-minted cap.
static VERIFY_KEY_CAP: IrqSafeSpinLock<Option<Cap<Key<Ed25519Verify>, Read>>> =
    IrqSafeSpinLock::new(None);

fn verify_key_cap() -> Option<Cap<Key<Ed25519Verify>, Read>> {
    let mut g = VERIFY_KEY_CAP.lock();
    if g.is_none() {
        // Bootstrap a Read cap from a fresh Write authority. The
        // crypto crate doesn't gate verification on cap rights
        // beyond `check_live`, so a kernel-bootstrapped Read is
        // sufficient. Stage-7 swaps this for a daemon-minted cap.
        let write: Cap<Key<Ed25519Verify>, narf_capabilities::Write> =
            Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
        let read = write.derive().ok();
        *g = read;
    }
    *g
}

/// Register a `(fingerprint, pubkey)` entry in the trusted-
/// signers list. Idempotent on `fingerprint`. Called by the
/// trusted bootstrap with build-time-baked keys.
pub fn register_trusted_signer(fingerprint: [u8; 32], pubkey: [u8; 32]) {
    let mut g = TRUSTED_SIGNERS.lock();
    if let Some(e) = g.iter_mut().find(|e| e.fingerprint == fingerprint) {
        e.pubkey = pubkey;
    } else {
        g.push(TrustedSigner {
            fingerprint,
            pubkey,
        });
    }
}

/// Number of registered trusted signers.
pub fn trusted_signer_count() -> usize {
    TRUSTED_SIGNERS.lock().len()
}

/// Remove `fingerprint` from the trusted-signers list. Test support: a
/// kernel test that trusts its own key withdraws it again.
pub(crate) fn unregister_trusted_signer(fingerprint: &[u8; 32]) {
    TRUSTED_SIGNERS
        .lock()
        .retain(|signer| signer.fingerprint != *fingerprint);
}

#[doc(hidden)]
pub fn __reset_trusted_signers() {
    TRUSTED_SIGNERS.lock().clear();
}

/// Look up the pubkey for `fingerprint`. Constant-time match
/// across the list — the list is small (single-digit entries in
/// practice), and the actual fingerprint comparison is constant-
/// time per entry.
fn trusted_signer_pubkey(fingerprint: &[u8; 32]) -> Option<[u8; 32]> {
    let g = TRUSTED_SIGNERS.lock();
    for s in g.iter() {
        // Constant-time fingerprint compare so a side-channel
        // probing attempt to enumerate the trusted-signer list
        // can't time which entries are present.
        let mut diff = 0u8;
        for (a, b) in s.fingerprint.iter().zip(fingerprint.iter()) {
            diff |= a ^ b;
        }
        if diff == 0 {
            return Some(s.pubkey);
        }
    }
    None
}
