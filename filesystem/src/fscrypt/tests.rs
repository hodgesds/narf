// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): fs/crypto/, include/uapi/linux/fscrypt.h,
// Documentation/filesystems/fscrypt.rst.
// Linux kernel credits: see LICENSES.md.

//! fscrypt core tests: known-answer vectors for the key derivations and
//! every mode's contents / filename encryption, the no-key name encoding,
//! policy validity, keyring claims, and the ioctl ABI.
//!
//! The expected values were computed with an independent Python model of
//! fscrypt.rst (HKDF-SHA512 from `hmac`/`hashlib`, AES-ECB/CBC/XTS from the
//! `cryptography` package, CBC-CS3, ESSIV, HCTR2 and SipHash-2-4 written
//! from their specifications and checked against the published vectors):
//! `filesystem/testdata/fscrypt/fsref.py`, printed by `gen_vectors.py`
//! there. The vectors are NARF's own. Inputs, shared by all vectors:
//!
//! - v2 master key `00 01 .. 3f`; v1 master key `80 81 .. bf`
//! - file nonce `a0 a1 .. af`; filesystem UUID `10 11 .. 1f`
//! - inode 12, logical block 5, 4096-byte blocks
//! - plaintext block `p[i] = (7 i + 3) mod 256`
//!
//! Contents ciphertexts are compared by SHA-256; names in full.
//!
//! Each check runs as a kernel test (subsystem `filesystem/fscrypt`) and,
//! where it needs no kernel service, as a host unit test.

#![cfg_attr(not(feature = "kernel-test"), allow(dead_code))]

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::pin;
use core::task::{Context as TaskContext, Poll, Waker};

use narf_lib::sync::IrqSafeSpinLock;

use super::fname;
use super::inode::{InodeKey, InodeKind, Setup};
use super::ioctl::{self, FscryptInode};
use super::kdf::{self, Hkdf, SipKey};
use super::keyring::{self, KeySpec, Keyring, MasterKey, RemoveStep};
use super::policy::{flags, mode, Context, FsParams, Policy};
use crate::{FsError, FsFuture, IoctlContext};

/// A check's outcome; converted to the kernel test runner's `TestResult`.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    Pass,
    Skip(&'static str),
    Fail(&'static str),
}

macro_rules! ensure {
    ($cond:expr, $msg:expr) => {
        if !($cond) {
            return Verdict::Fail(concat!(file!(), ":", line!(), ": ", $msg));
        }
    };
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap_or(0))
        .collect()
}

fn mk_v2() -> Vec<u8> {
    (0u8..64).collect()
}

fn mk_v1() -> Vec<u8> {
    (0x80u8..0xc0).collect()
}

const NONCE: [u8; 16] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
];
const UUID: [u8; 16] = [
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];
const INO: u64 = 12;
const LBLK: u64 = 5;
const V1_DESC: [u8; 8] = [0x11; 8];

fn plaintext() -> Vec<u8> {
    (0..4096u32).map(|i| ((i * 7 + 3) & 0xff) as u8).collect()
}

/// ext4 with 4 KiB blocks on a 4 KiB-page machine.
fn ext4_params() -> FsParams {
    FsParams {
        block_bits: 12,
        max_file_bytes: 1 << 44,
        stable_inodes: true,
        inodes_32bit: true,
        subblock_data_units: true,
        page_bits: 12,
        casefolded: false,
    }
}

fn sha256(data: &[u8]) -> Vec<u8> {
    narf_crypto::api::alloc_hash("sha256")
        .and_then(|h| h.digest_sync(data))
        .unwrap_or_default()
}

/// Drive a future to completion (the crypto futures complete without a
/// scheduler: software ones at once, an offload engine by its interrupt).
fn spin<F: Future>(fut: F) -> Option<F::Output> {
    let mut fut = pin!(fut);
    let mut cx = TaskContext::from_waker(Waker::noop());
    for _ in 0..50_000_000u32 {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return Some(v);
        }
        core::hint::spin_loop();
    }
    None
}

fn v2_policy(contents: u8, filenames: u8, f: u8, du: u8, id: [u8; 16]) -> Policy {
    Policy::V2 {
        contents,
        filenames,
        flags: f,
        log2_data_unit_size: du,
        reserved: [0; 3],
        identifier: id,
    }
}

fn v1_policy(contents: u8, filenames: u8, f: u8) -> Policy {
    Policy::V1 {
        contents,
        filenames,
        flags: f,
        descriptor: V1_DESC,
    }
}

/// A keyring holding the v2 test key (by uid 0) and the v1 test key; the
/// v2 key's identifier.
fn test_keyring() -> Option<(Keyring, [u8; 16])> {
    let kr = Keyring::new();
    let KeySpec::Identifier(id) = kr.add(KeySpec::Identifier([0; 16]), &mk_v2(), 0).ok()? else {
        return None;
    };
    kr.add(KeySpec::Descriptor(V1_DESC), &mk_v1(), 0).ok()?;
    Some((kr, id))
}

/// Unlock inode [`INO`] of `kind` under `policy`; `Err` is the verdict to
/// return (Skip when the mode's algorithm is not registered).
fn unlock(kr: &Keyring, policy: Policy, kind: InodeKind) -> Result<Arc<InodeKey>, Verdict> {
    let ctx = policy.context(NONCE);
    match InodeKey::setup(kr, &ctx, INO, kind, &ext4_params(), &UUID, false) {
        Ok(Setup::Unlocked(k)) => Ok(k),
        Ok(Setup::Locked) => Err(Verdict::Fail("setup reported the key absent")),
        Err(FsError::OperationNotSupported) => Err(Verdict::Skip(
            "the mode's crypto API algorithm is not registered",
        )),
        Err(_) => Err(Verdict::Fail("setup failed")),
    }
}

// ── key derivation ─────────────────────────────────────────────────────

pub(super) fn check_hkdf_vectors() -> Verdict {
    let Ok(h) = Hkdf::new(&mk_v2()) else {
        return Verdict::Fail("HKDF-SHA512 unavailable");
    };
    ensure!(
        kdf::key_identifier(&h).ok()
            == Some(
                hex("8699c2c53707405da5aba5ae4d8583c0")[..]
                    .try_into()
                    .unwrap()
            ),
        "key identifier"
    );
    let mut k = [0u8; 64];
    ensure!(
        h.expand(kdf::ctx::PER_FILE_ENC_KEY, &NONCE, &mut k).is_ok(),
        "expand"
    );
    ensure!(
        k[..] == hex("bd5252baa3698125929bab1ef11f6f7ec773084fd47cc5d7fd5a07d422da343c73a5f95f05137c1585fe6bfd588dff7de3e1173fe2e4b1f987819eca1a9ec7a1")[..],
        "per-file key (context 2)"
    );
    let mut k = [0u8; 32];
    ensure!(
        h.expand(kdf::ctx::DIRECT_KEY, &[mode::ADIANTUM], &mut k)
            .is_ok(),
        "expand"
    );
    ensure!(
        k[..] == hex("9efb31534e244dd4c251dd5d540c714ab1cfcfaf0008a870cc298b52b32b7d39")[..],
        "DIRECT_KEY per-mode key (context 3)"
    );
    let mut info = vec![mode::AES_256_XTS];
    info.extend_from_slice(&UUID);
    let mut k = [0u8; 64];
    ensure!(
        h.expand(kdf::ctx::IV_INO_LBLK_64_KEY, &info, &mut k)
            .is_ok(),
        "expand"
    );
    ensure!(
        k[..] == hex("a0d8d56c0ac19ada08e01114d88107cdd418f5b23a206ba2688f9d392ed2e6a22ddae41f55b587ad60008a953de228efffa7f266c32b6c3dd718000b51385c3b")[..],
        "IV_INO_LBLK_64 per-mode key (context 4)"
    );
    let Ok(dk) = h.siphash_key(kdf::ctx::DIRHASH_KEY, &NONCE) else {
        return Verdict::Fail("dirhash key");
    };
    ensure!(
        dk == SipKey::from_bytes(
            &hex("0e98290b5ae8a5330b118b3edd9c21d1")[..]
                .try_into()
                .unwrap()
        ),
        "dirhash key (context 5)"
    );
    ensure!(
        kdf::siphash24(&dk, b"hello") == 0xf375_b9d7_0ee8_89ec,
        "dirhash of \"hello\""
    );
    Verdict::Pass
}

pub(super) fn check_v1_kdf_vector() -> Verdict {
    let mut k = [0u8; 64];
    ensure!(kdf::v1_derive(&mk_v1(), &NONCE, &mut k).is_ok(), "v1 KDF");
    ensure!(
        k[..] == hex("458d5b2b9037ff5cbf82ed4f368cc09b83208207e00fec37ae2665ef7293e4f1bc6aef428a19bb774e04441ae74333ba8b268ac48860bf7615c7103d98d300d6")[..],
        "v1 KDF output"
    );
    // A master key shorter than the derived key is refused.
    ensure!(
        kdf::v1_derive(&mk_v1()[..16], &NONCE, &mut k).is_err(),
        "short master"
    );
    Verdict::Pass
}

pub(super) fn check_siphash_paper_vector() -> Verdict {
    let key: [u8; 16] = core::array::from_fn(|i| i as u8);
    let msg: Vec<u8> = (0u8..15).collect();
    ensure!(
        kdf::siphash24(&SipKey::from_bytes(&key), &msg) == 0xa129_ca61_49be_45e5,
        "SipHash-2-4 paper vector"
    );
    Verdict::Pass
}

// ── contents ───────────────────────────────────────────────────────────

fn contents_case(policy: Policy, sha_hex: &str) -> Verdict {
    let Some((kr, _)) = test_keyring() else {
        return Verdict::Fail("keyring");
    };
    let key = match unlock(&kr, policy, InodeKind::Regular) {
        Ok(k) => k,
        Err(v) => return v,
    };
    let pt = plaintext();
    let Some(Ok(ct)) = spin(key.crypt_block(true, LBLK, pt.clone())) else {
        return Verdict::Fail("encrypt");
    };
    ensure!(ct.len() == pt.len(), "ciphertext length");
    ensure!(
        sha256(&ct) == hex(sha_hex),
        "ciphertext differs from the reference"
    );
    let Some(Ok(back)) = spin(key.crypt_block(false, LBLK, ct)) else {
        return Verdict::Fail("decrypt");
    };
    ensure!(back == pt, "decrypt did not invert encrypt");
    Verdict::Pass
}

fn with_id(f: impl FnOnce([u8; 16]) -> Policy) -> Policy {
    let id = test_keyring().map(|(_, id)| id).unwrap_or([0; 16]);
    f(id)
}

pub(super) fn check_contents_v2_xts() -> Verdict {
    contents_case(
        with_id(|id| v2_policy(mode::AES_256_XTS, mode::AES_256_CTS, 0, 0, id)),
        "51f2ef45e7782df33871d8f9c97f4131487ac8b3ee484b421db43eb81f1f4e84",
    )
}

pub(super) fn check_contents_v2_lblk64() -> Verdict {
    contents_case(
        with_id(|id| {
            v2_policy(
                mode::AES_256_XTS,
                mode::AES_256_CTS,
                flags::IV_INO_LBLK_64,
                0,
                id,
            )
        }),
        "c7cf39753dd1f78235466a2f01db6266394bfadc5c45a54b1174c78c2847de88",
    )
}

pub(super) fn check_contents_v2_lblk32() -> Verdict {
    contents_case(
        with_id(|id| {
            v2_policy(
                mode::AES_256_XTS,
                mode::AES_256_CTS,
                flags::IV_INO_LBLK_32,
                0,
                id,
            )
        }),
        "412359480b0bca623c4822b033d530235bcc94245493fc9c2b34b42ceb20296b",
    )
}

pub(super) fn check_contents_v2_du512() -> Verdict {
    contents_case(
        with_id(|id| v2_policy(mode::AES_256_XTS, mode::AES_256_CTS, 0, 9, id)),
        "1265cc01911327740997d70adcb3bbf2f49b9e16ce2f8c407e131cb02c5c809b",
    )
}

pub(super) fn check_contents_v1_xts() -> Verdict {
    contents_case(
        v1_policy(mode::AES_256_XTS, mode::AES_256_CTS, 0),
        "119f9923c3be37fca609b30711ded94b9202f08a8254d93659a068df7eb67c1e",
    )
}

pub(super) fn check_contents_v1_cbc_essiv() -> Verdict {
    contents_case(
        v1_policy(mode::AES_128_CBC, mode::AES_128_CTS, 0),
        "e5422746336c1a3a8b0bdc8e334327fe47dc24e436c09c339209195e359fbbf7",
    )
}

/// Adiantum has no reference here; the check is that DIRECT_KEY policies
/// unlock and round-trip once `adiantum(xchacha12,aes)` is registered.
pub(super) fn check_contents_adiantum_round_trip() -> Verdict {
    let Some((kr, id)) = test_keyring() else {
        return Verdict::Fail("keyring");
    };
    let policy = v2_policy(mode::ADIANTUM, mode::ADIANTUM, flags::DIRECT_KEY, 0, id);
    let key = match unlock(&kr, policy, InodeKind::Regular) {
        Ok(k) => k,
        Err(v) => return v,
    };
    ensure!(
        key.iv(LBLK)[8..24] == NONCE,
        "DIRECT_KEY IV carries the nonce"
    );
    let pt = plaintext();
    let Some(Ok(ct)) = spin(key.crypt_block(true, LBLK, pt.clone())) else {
        return Verdict::Fail("encrypt");
    };
    let Some(Ok(back)) = spin(key.crypt_block(false, LBLK, ct)) else {
        return Verdict::Fail("decrypt");
    };
    ensure!(back == pt, "round trip");
    Verdict::Pass
}

// ── filenames ──────────────────────────────────────────────────────────

fn name_case(policy: Policy, name: &[u8], ct_hex: &str) -> Verdict {
    let Some((kr, _)) = test_keyring() else {
        return Verdict::Fail("keyring");
    };
    let key = match unlock(&kr, policy, InodeKind::Directory) {
        Ok(k) => k,
        Err(v) => return v,
    };
    let expect = hex(ct_hex);
    ensure!(
        key.encrypted_name_len(name.len(), 255) == Some(expect.len()),
        "padded length"
    );
    let Ok(ct) = key.encrypt_name(name, expect.len()) else {
        return Verdict::Fail("encrypt name");
    };
    ensure!(ct == expect, "name ciphertext differs from the reference");
    ensure!(
        key.decrypt_name(&ct).ok().as_deref() == Some(name),
        "decrypt strips the padding"
    );
    ensure!(
        key.decrypt_name(&ct[..15]) == Err(FsError::Corrupted),
        "short ciphertext"
    );
    Verdict::Pass
}

const LONG_NAME: &[u8] = b"a_longer_file_name_for_cts_test.dat";

pub(super) fn check_names_v2_cts() -> Verdict {
    let v = name_case(
        with_id(|id| v2_policy(mode::AES_256_XTS, mode::AES_256_CTS, flags::PAD_4, 0, id)),
        b"hello.txt",
        "4496a919770a270d14dba6242d5bc19e",
    );
    if v != Verdict::Pass {
        return v;
    }
    name_case(
        with_id(|id| v2_policy(mode::AES_256_XTS, mode::AES_256_CTS, flags::PAD_16, 0, id)),
        LONG_NAME,
        "97ce17040be4bcfd1693c8531792334de7ccba98c33e2eef7c8f86db67057bc44cf73a7065d2a53433b11b82cba8d80b",
    )
}

pub(super) fn check_names_v2_hctr2() -> Verdict {
    let v = name_case(
        with_id(|id| v2_policy(mode::AES_256_XTS, mode::AES_256_HCTR2, flags::PAD_4, 0, id)),
        b"hello.txt",
        "9f0fe15e1d669d563009b9e0cc7c17b0",
    );
    if v != Verdict::Pass {
        return v;
    }
    name_case(
        with_id(|id| v2_policy(mode::AES_256_XTS, mode::AES_256_HCTR2, flags::PAD_32, 0, id)),
        LONG_NAME,
        "027a3460f4c0b1c933bbf393b59fcff55407b010e84f27399679339de366a0cdaaa0a1509c9f8ea80f2584f75d1e296123d310592094911dc150c3e5b7dec466",
    )
}

pub(super) fn check_names_v1() -> Verdict {
    let v = name_case(
        v1_policy(mode::AES_128_CBC, mode::AES_128_CTS, 0),
        b"hello.txt",
        "84fd4fa4d8f61c99b5fb4d788400cef8",
    );
    if v != Verdict::Pass {
        return v;
    }
    name_case(
        v1_policy(mode::AES_256_XTS, mode::AES_256_CTS, 0),
        b"hello.txt",
        "35afbf1be7b9a7357433f8fefb63ec94",
    )
}

pub(super) fn check_symlink_vector() -> Verdict {
    let Some((kr, id)) = test_keyring() else {
        return Verdict::Fail("keyring");
    };
    let policy = v2_policy(mode::AES_256_XTS, mode::AES_256_CTS, 0, 0, id);
    let key = match unlock(&kr, policy, InodeKind::Symlink) {
        Ok(k) => k,
        Err(v) => return v,
    };
    let target = b"target/file";
    let Some(len) = key.encrypted_name_len(target.len(), 4096 - 3) else {
        return Verdict::Fail("length");
    };
    let Ok(ct) = key.encrypt_name(target, len) else {
        return Verdict::Fail("encrypt");
    };
    ensure!(
        ct == hex("efd7f97cb71376df0437b190189cf906"),
        "symlink ciphertext"
    );
    let disk = fname::symlink_disk(&ct);
    ensure!(
        disk.len() == 18 && disk[..2] == [16, 0],
        "le16 length prefix"
    );
    ensure!(
        fname::symlink_ciphertext(&disk, 4096) == Some(&ct[..]),
        "parse back"
    );
    ensure!(
        fname::symlink_ciphertext(&[0, 0, 1], 4096).is_none(),
        "zero length is corrupt"
    );
    ensure!(
        fname::symlink_ciphertext(&[40, 0, 1, 2], 4096).is_none(),
        "overlong length is corrupt"
    );
    Verdict::Pass
}

// ── no-key names ───────────────────────────────────────────────────────

pub(super) fn check_nokey_short() -> Verdict {
    let ct: Vec<u8> = (0x40u8..0x50).collect();
    let n = fname::nokey_name(0, 0, &ct);
    ensure!(
        n == "AAAAAAAAAABAQUJDREVGR0hJSktMTU5P",
        "no-key name, hash 0"
    );
    ensure!(
        fname::nokey_name(0x1234_5678, 0x9abc_def0, &ct) == "eFY0EvDevJpAQUJDREVGR0hJSktMTU5P",
        "no-key name with dirhash"
    );
    let Some(d) = fname::decode_nokey_name(n.as_bytes()) else {
        return Verdict::Fail("decode");
    };
    ensure!(
        d.disk_name.as_deref() == Some(&ct[..]),
        "decoded ciphertext"
    );
    ensure!(d.matches(&ct) && !d.matches(&ct[..15]), "match");
    // Not no-key names: dots, too short, bad characters, padding.
    for bad in [
        &b"."[..],
        b"..",
        b"AAAAAAAAAAA",
        b"AAAA/AAAAAAAAA",
        b"AAAAAAAAAABAQQ==",
        b"A",
    ] {
        ensure!(
            fname::decode_nokey_name(bad).is_none(),
            "accepted an invalid no-key name"
        );
    }
    ensure!(
        fname::base64url_decode(b"QQ") == Some(vec![0x41]),
        "base64 tail"
    );
    ensure!(
        fname::base64url_decode(b"QR").is_none(),
        "nonzero trailing bits"
    );
    Verdict::Pass
}

pub(super) fn check_nokey_long() -> Verdict {
    let ct: Vec<u8> = (0..200u32).map(|i| ((i * 13) & 0xff) as u8).collect();
    let n = fname::nokey_name(0, 0, &ct);
    ensure!(n.len() == fname::NOKEY_NAME_MAX_ENCODED, "252 characters");
    ensure!(
        n == "AAAAAAAAAAAADRonNEFOW2h1go-cqbbD0N3q9wQRHis4RVJfbHmGk6CtusfU4e77CBUiLzxJVmNwfYqXpLG-y9jl8v8MGSYzQE1aZ3SBjpuotcLP3On2AxAdKjdEUV5reIWSn6y5xtPg7foHFCEuO0hVYm98iZajsL3K1-Tx_gsYJTI_TFlmc4CNmqe0wc7b6PUCDxwpNkNQXWp3hOrFUMka_MPUzQMMkhFqetU4A-wyqYxwFG9rB0tv-eci",
        "long no-key name"
    );
    let Some(d) = fname::decode_nokey_name(n.as_bytes()) else {
        return Verdict::Fail("decode");
    };
    ensure!(d.disk_name.is_none(), "long names carry a hash");
    ensure!(d.matches(&ct), "matches its ciphertext");
    let mut other = ct.clone();
    other[199] ^= 1;
    ensure!(!d.matches(&other), "a different tail does not match");
    ensure!(!d.matches(&ct[..149]), "the prefix alone does not match");
    Verdict::Pass
}

// ── policies and contexts ──────────────────────────────────────────────

pub(super) fn check_policy_validity() -> Verdict {
    let fs = ext4_params();
    let id = [7u8; 16];
    let ok = |p: Policy| p.supported(&fs);
    // Mode pairs.
    ensure!(
        ok(v1_policy(1, 4, 0)) && ok(v1_policy(5, 6, 0)) && ok(v1_policy(9, 9, 0)),
        "v1 pairs"
    );
    ensure!(
        !ok(v1_policy(1, 10, 0)) && !ok(v1_policy(7, 8, 0)),
        "v2-only pairs on v1"
    );
    ensure!(
        ok(v2_policy(1, 10, 0, 0, id)) && ok(v2_policy(7, 8, 0, 0, id)),
        "v2 pairs"
    );
    ensure!(
        !ok(v2_policy(1, 1, 0, 0, id)) && !ok(v2_policy(4, 1, 0, 0, id)),
        "bad pairs"
    );
    // Flags.
    ensure!(ok(v1_policy(1, 4, flags::PAD_32)), "padding");
    ensure!(
        !ok(v1_policy(1, 4, flags::IV_INO_LBLK_64)),
        "v1 IV_INO_LBLK_64"
    );
    ensure!(
        !ok(v1_policy(1, 4, flags::DIRECT_KEY)),
        "DIRECT_KEY needs Adiantum"
    );
    ensure!(
        ok(v1_policy(9, 9, flags::DIRECT_KEY)),
        "v1 Adiantum DIRECT_KEY"
    );
    ensure!(
        ok(v2_policy(9, 9, flags::DIRECT_KEY, 0, id)),
        "v2 Adiantum DIRECT_KEY"
    );
    ensure!(
        ok(v2_policy(1, 4, flags::IV_INO_LBLK_64, 0, id)),
        "IV_INO_LBLK_64"
    );
    ensure!(
        ok(v2_policy(1, 4, flags::IV_INO_LBLK_32, 0, id)),
        "IV_INO_LBLK_32"
    );
    ensure!(
        !ok(v2_policy(
            1,
            4,
            flags::IV_INO_LBLK_64 | flags::IV_INO_LBLK_32,
            0,
            id
        )),
        "exclusive flags"
    );
    ensure!(
        !ok(v2_policy(9, 9, flags::IV_INO_LBLK_64, 0, id)),
        "IV_INO_LBLK needs XTS"
    );
    ensure!(!ok(v2_policy(1, 4, 0x20, 0, id)), "unknown flag");
    let mut unstable = fs;
    unstable.stable_inodes = false;
    ensure!(
        !v2_policy(1, 4, flags::IV_INO_LBLK_64, 0, id).supported(&unstable),
        "IV_INO_LBLK_64 without stable inodes"
    );
    let mut big_page = fs;
    big_page.page_bits = 16;
    ensure!(
        !v2_policy(1, 4, flags::IV_INO_LBLK_32, 0, id).supported(&big_page),
        "IV_INO_LBLK_32 with block size != page size"
    );
    // Data-unit size.
    ensure!(
        ok(v2_policy(1, 4, 0, 9, id)) && ok(v2_policy(1, 4, 0, 12, id)),
        "data unit"
    );
    ensure!(
        !ok(v2_policy(1, 4, 0, 8, id)) && !ok(v2_policy(1, 4, 0, 13, id)),
        "data unit range"
    );
    ensure!(
        !ok(v2_policy(1, 4, flags::IV_INO_LBLK_32, 9, id)),
        "IV_INO_LBLK_32 sub-block"
    );
    // Reserved bytes.
    let reserved = Policy::V2 {
        contents: 1,
        filenames: 4,
        flags: 0,
        log2_data_unit_size: 0,
        reserved: [0, 1, 0],
        identifier: id,
    };
    ensure!(!ok(reserved), "reserved bytes");
    // Casefolded directories take v2 only.
    let mut cf = fs;
    cf.casefolded = true;
    ensure!(!v1_policy(1, 4, 0).supported(&cf), "v1 on a casefolded dir");
    ensure!(
        v2_policy(1, 4, 0, 0, id).supported(&cf),
        "v2 on a casefolded dir"
    );
    Verdict::Pass
}

pub(super) fn check_context_layout() -> Verdict {
    let v1 = v1_policy(1, 4, 3).context(NONCE).to_bytes();
    ensure!(
        v1.len() == 28 && v1[..4] == [1, 1, 4, 3] && v1[4..12] == V1_DESC,
        "v1 context"
    );
    ensure!(v1[12..] == NONCE, "v1 nonce");
    let id = [7u8; 16];
    let v2 = v2_policy(1, 10, 0, 9, id).context(NONCE).to_bytes();
    ensure!(
        v2.len() == 40 && v2[..8] == [2, 1, 10, 0, 9, 0, 0, 0],
        "v2 context head"
    );
    ensure!(
        v2[8..24] == id && v2[24..] == NONCE,
        "v2 identifier and nonce"
    );
    for raw in [&v1, &v2] {
        ensure!(
            Context::parse(raw).map(|c| c.to_bytes()).as_ref() == Ok(raw),
            "round trip"
        );
    }
    ensure!(Context::parse(&v1[..27]).is_err(), "short v1 context");
    let mut bad = v2.clone();
    bad[0] = 3;
    ensure!(Context::parse(&bad).is_err(), "unknown version");
    // uapi policies.
    let p = v1_policy(1, 4, 0);
    ensure!(
        p.to_uapi().len() == 12 && p.to_uapi()[0] == 0,
        "v1 uapi policy"
    );
    ensure!(
        Policy::from_uapi(&p.to_uapi()) == Ok(p),
        "v1 uapi round trip"
    );
    let p = v2_policy(1, 4, 0, 0, id);
    ensure!(
        Policy::from_uapi(&p.to_uapi()) == Ok(p),
        "v2 uapi round trip"
    );
    ensure!(fname::encrypted_len(&p, 9, 255) == Some(16), "minimum 16");
    let p32 = v2_policy(1, 4, flags::PAD_32, 0, id);
    ensure!(fname::encrypted_len(&p32, 35, 255) == Some(64), "pad 32");
    ensure!(
        fname::encrypted_len(&p32, 250, 255) == Some(255),
        "capped at the max"
    );
    ensure!(fname::encrypted_len(&p32, 256, 255).is_none(), "too long");
    Verdict::Pass
}

// ── keyring ────────────────────────────────────────────────────────────

pub(super) fn check_keyring_claims() -> Verdict {
    let kr = Keyring::new();
    let Ok(spec) = kr.add(KeySpec::Identifier([0; 16]), &mk_v2(), 1000) else {
        return Verdict::Fail("add");
    };
    let st = kr.status(&spec, Some(1000));
    ensure!(st.status == keyring::status::PRESENT, "present");
    ensure!(
        st.status_flags == keyring::status::FLAG_ADDED_BY_SELF && st.user_count == 1,
        "claim"
    );
    ensure!(
        kr.add(KeySpec::Identifier([0; 16]), &mk_v2(), 1001) == Ok(spec),
        "re-add"
    );
    ensure!(kr.status(&spec, Some(1001)).user_count == 2, "second claim");
    ensure!(
        kr.status(&spec, Some(5)).status_flags == 0,
        "not added by 5"
    );
    ensure!(
        matches!(kr.begin_remove(&spec, Some(5), false), Err(FsError::NoKey)),
        "removal without a claim"
    );
    ensure!(
        matches!(
            kr.begin_remove(&spec, Some(1000), false),
            Ok(RemoveStep::OtherUsers)
        ),
        "first removal leaves the other user's claim"
    );
    ensure!(
        kr.status(&spec, Some(1000)).status_flags == 0,
        "claim dropped"
    );
    let Ok(RemoveStep::Lock(mk)) = kr.begin_remove(&spec, Some(1001), false) else {
        return Verdict::Fail("last claim removes the key");
    };
    ensure!(!mk.present(), "secret wiped");
    // No inode was unlocked with it: the removal completes at once.
    ensure!(kr.finish_remove(&mk) == 0, "not busy");
    ensure!(
        kr.status(&spec, None).status == keyring::status::ABSENT,
        "absent"
    );
    ensure!(
        matches!(kr.begin_remove(&spec, None, true), Err(FsError::NoKey)),
        "gone"
    );
    // Descriptor keys have no claims.
    let d = KeySpec::Descriptor(V1_DESC);
    ensure!(kr.add(d, &mk_v1(), 1000) == Ok(d), "v1 add");
    ensure!(
        kr.status(&d, Some(1000)).user_count == 0,
        "no claims on v1 keys"
    );
    ensure!(
        matches!(kr.begin_remove(&d, Some(7), false), Ok(RemoveStep::Lock(_))),
        "v1 removal"
    );
    Verdict::Pass
}

pub(super) fn check_locked_after_removal() -> Verdict {
    let Some((kr, id)) = test_keyring() else {
        return Verdict::Fail("keyring");
    };
    let policy = v2_policy(
        mode::AES_256_XTS,
        mode::AES_256_CTS,
        flags::IV_INO_LBLK_64,
        0,
        id,
    );
    let key = match unlock(&kr, policy, InodeKind::Regular) {
        Ok(k) => k,
        Err(v) => return v,
    };
    let Ok(RemoveStep::Lock(mk)) = kr.begin_remove(&KeySpec::Identifier(id), Some(0), false) else {
        return Verdict::Fail("remove");
    };
    ensure!(
        Arc::ptr_eq(&mk, &key.master),
        "inode key names its master key"
    );
    ensure!(
        kr.finish_remove(&mk) == keyring::removal::FILES_BUSY,
        "the unlocked inode keeps the key busy"
    );
    let ctx = policy.context(NONCE);
    ensure!(
        matches!(
            InodeKey::setup(
                &kr,
                &ctx,
                INO,
                InodeKind::Regular,
                &ext4_params(),
                &UUID,
                false
            ),
            Ok(Setup::Locked)
        ),
        "no key after removal"
    );
    drop(mk);
    drop(key);
    ensure!(kr.len() == 1, "the key goes with its last inode");
    // A v1 master key shorter than the mode's key never unlocks.
    let kr = Keyring::new();
    let _ = kr.add(KeySpec::Descriptor(V1_DESC), &mk_v1()[..32], 0);
    let ctx = v1_policy(mode::AES_256_XTS, mode::AES_256_CTS, 0).context(NONCE);
    ensure!(
        matches!(
            InodeKey::setup(
                &kr,
                &ctx,
                INO,
                InodeKind::Regular,
                &ext4_params(),
                &UUID,
                false
            ),
            Ok(Setup::Locked)
        ),
        "short v1 master key"
    );
    Verdict::Pass
}

// ── ioctl ABI ──────────────────────────────────────────────────────────

/// `_IOC(dir, 'f', nr, size)` as asm-generic encodes it.
const fn ioc(dir: u32, nr: u32, size: u32) -> u32 {
    (dir << 30) | (size << 16) | (0x66 << 8) | nr
}

pub(super) fn check_ioctl_numbers() -> Verdict {
    let (r, w, rw) = (2, 1, 3);
    ensure!(
        ioctl::FS_IOC_SET_ENCRYPTION_POLICY == ioc(r, 19, 12),
        "SET_POLICY"
    );
    ensure!(
        ioctl::FS_IOC_GET_ENCRYPTION_PWSALT == ioc(w, 20, 16),
        "PWSALT"
    );
    ensure!(
        ioctl::FS_IOC_GET_ENCRYPTION_POLICY == ioc(w, 21, 12),
        "GET_POLICY"
    );
    ensure!(
        ioctl::FS_IOC_GET_ENCRYPTION_POLICY_EX == ioc(rw, 22, 9),
        "GET_POLICY_EX"
    );
    ensure!(
        ioctl::FS_IOC_ADD_ENCRYPTION_KEY == ioc(rw, 23, 80),
        "ADD_KEY"
    );
    ensure!(
        ioctl::FS_IOC_REMOVE_ENCRYPTION_KEY == ioc(rw, 24, 64),
        "REMOVE_KEY"
    );
    ensure!(
        ioctl::FS_IOC_REMOVE_ENCRYPTION_KEY_ALL_USERS == ioc(rw, 25, 64),
        "ALL_USERS"
    );
    ensure!(
        ioctl::FS_IOC_GET_ENCRYPTION_KEY_STATUS == ioc(rw, 26, 128),
        "KEY_STATUS"
    );
    ensure!(
        ioctl::FS_IOC_GET_ENCRYPTION_NONCE == ioc(r, 27, 16),
        "NONCE"
    );
    Verdict::Pass
}

const BASE: u64 = 0x1_0000;

/// User memory and credentials of a fake caller.
struct MockCx {
    mem: IrqSafeSpinLock<Vec<u8>>,
    fsuid: u32,
    caps: u64,
    mount_read_only: bool,
}

impl core::fmt::Debug for MockCx {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MockCx")
    }
}

impl MockCx {
    fn new(fsuid: u32, caps: &[u32]) -> Self {
        Self {
            mem: IrqSafeSpinLock::new(vec![0; 512]),
            fsuid,
            caps: caps.iter().fold(0, |m, &c| m | 1 << c),
            mount_read_only: false,
        }
    }
    fn put(&self, off: usize, bytes: &[u8]) {
        let mut m = self.mem.lock();
        m[off..off + bytes.len()].copy_from_slice(bytes);
    }
    fn get(&self, off: usize, len: usize) -> Vec<u8> {
        self.mem.lock()[off..off + len].to_vec()
    }
    fn clear(&self) {
        self.mem.lock().fill(0);
    }
}

impl IoctlContext for MockCx {
    fn want_write(&self) -> Result<(), FsError> {
        if self.mount_read_only {
            return Err(FsError::ReadOnly);
        }
        Ok(())
    }
    fn read(&self, address: u64, destination: &mut [u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        let off = address.checked_sub(BASE).ok_or(FsError::BadAddress)? as usize;
        let m = self.mem.lock();
        let src = m
            .get(off..off + destination.len())
            .ok_or(FsError::BadAddress)?;
        destination.copy_from_slice(src);
        Ok(())
    }
    fn write(&self, address: u64, source: &[u8]) -> Result<(), FsError> {
        narf_lib::context::might_fault();
        let off = address.checked_sub(BASE).ok_or(FsError::BadAddress)? as usize;
        let mut m = self.mem.lock();
        let dst = m
            .get_mut(off..off + source.len())
            .ok_or(FsError::BadAddress)?;
        dst.copy_from_slice(source);
        Ok(())
    }
    fn nonblocking(&self) -> bool {
        false
    }
    fn capable(&self, cap: u32) -> bool {
        self.caps & (1 << cap) != 0
    }
    fn fsuid(&self) -> Option<u32> {
        Some(self.fsuid)
    }
    fn inode_owner_or_capable(&self, uid: u32, _gid: u32) -> bool {
        uid == self.fsuid || self.capable(3)
    }
}

/// A directory (or file) of a filesystem with the `encrypt` feature.
struct MockInode {
    keyring: Keyring,
    enabled: bool,
    dir: bool,
    empty: bool,
    context: IrqSafeSpinLock<Option<Vec<u8>>>,
    locked: IrqSafeSpinLock<u32>,
    /// Inodes of this filesystem unlocked with some key, and whether each
    /// is in use (open) or only cached.
    files: IrqSafeSpinLock<Vec<(Arc<InodeKey>, bool)>>,
}

impl core::fmt::Debug for MockInode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MockInode")
    }
}

impl MockInode {
    fn new(dir: bool, empty: bool) -> Self {
        Self {
            keyring: Keyring::new(),
            enabled: true,
            dir,
            empty,
            context: IrqSafeSpinLock::new(None),
            locked: IrqSafeSpinLock::new(0),
            files: IrqSafeSpinLock::new(Vec::new()),
        }
    }
}

impl FscryptInode for MockInode {
    fn keyring(&self) -> &Keyring {
        &self.keyring
    }
    fn encryption_enabled(&self) -> bool {
        self.enabled
    }
    fn read_only(&self) -> bool {
        false
    }
    fn is_dir(&self) -> bool {
        self.dir
    }
    fn owner(&self) -> (u32, u32) {
        (1000, 1000)
    }
    fn fs_params(&self) -> FsParams {
        ext4_params()
    }
    fn is_encrypted(&self) -> bool {
        self.context.lock().is_some()
    }
    fn get_context(&self) -> FsFuture<'_, Vec<u8>> {
        let c = self.context.lock().clone();
        alloc::boxed::Box::pin(async move { c.ok_or(FsError::NoData) })
    }
    fn empty_dir(&self) -> FsFuture<'_, bool> {
        let e = self.empty;
        alloc::boxed::Box::pin(async move { Ok(e) })
    }
    fn set_context(&self, ctx: Vec<u8>) -> FsFuture<'_, ()> {
        *self.context.lock() = Some(ctx);
        alloc::boxed::Box::pin(async { Ok(()) })
    }
    fn lock_files<'a>(&'a self, _mk: &'a Arc<MasterKey>) -> FsFuture<'a, ()> {
        *self.locked.lock() += 1;
        // Evict the inodes nothing holds; the ones in use keep their keys.
        self.files.lock().retain(|(_, in_use)| *in_use);
        alloc::boxed::Box::pin(async { Ok(()) })
    }
}

fn call(inode: &MockInode, cmd: u32, cx: &MockCx) -> Result<u64, FsError> {
    match spin(ioctl::ioctl(inode, cmd, BASE, cx)) {
        Some(Some(r)) => r,
        _ => Err(FsError::Unsupported),
    }
}

fn neg(errno: i64) -> Result<u64, FsError> {
    Ok(errno.wrapping_neg() as u64)
}

/// `struct fscrypt_add_key_arg` for a raw key.
fn add_arg(cx: &MockCx, spec: KeySpec, raw: &[u8]) {
    cx.clear();
    cx.put(0, &spec.to_uapi());
    cx.put(40, &(raw.len() as u32).to_ne_bytes());
    cx.put(80, raw);
}

pub(super) fn check_ioctl_keys() -> Verdict {
    let dir = MockInode::new(true, true);
    let user = MockCx::new(1000, &[]);
    let root = MockCx::new(0, &[21]);
    let add = ioctl::FS_IOC_ADD_ENCRYPTION_KEY;
    // v2 add: the identifier comes back in key_spec.
    add_arg(&user, KeySpec::Identifier([0; 16]), &mk_v2());
    ensure!(call(&dir, add, &user) == Ok(0), "add v2 key");
    ensure!(
        user.get(8, 16) == hex("8699c2c53707405da5aba5ae4d8583c0"),
        "identifier written back"
    );
    let id: [u8; 16] = user.get(8, 16)[..].try_into().unwrap_or([0; 16]);
    // Argument checks.
    add_arg(&user, KeySpec::Identifier([0; 16]), &mk_v2()[..15]);
    ensure!(
        call(&dir, add, &user) == Err(FsError::InvalidData),
        "15-byte key"
    );
    add_arg(&user, KeySpec::Identifier([0; 16]), &mk_v2());
    user.put(60, &[1]);
    ensure!(
        call(&dir, add, &user) == Err(FsError::InvalidData),
        "reserved nonzero"
    );
    add_arg(&user, KeySpec::Descriptor(V1_DESC), &mk_v1());
    ensure!(
        call(&dir, add, &user) == Err(FsError::PermissionDenied),
        "v1 needs CAP_SYS_ADMIN"
    );
    add_arg(&user, KeySpec::Identifier([0; 16]), &mk_v2());
    user.put(48, &ioctl::ADD_KEY_FLAG_HW_WRAPPED.to_ne_bytes());
    ensure!(
        call(&dir, add, &user) == Err(FsError::OperationNotSupported),
        "HW-wrapped"
    );
    add_arg(&user, KeySpec::Identifier([0; 16]), &[]);
    user.put(44, &5u32.to_ne_bytes());
    ensure!(
        call(&dir, add, &user) == Err(FsError::NoKey),
        "keyring key ID"
    );
    user.clear();
    user.put(0, &3u32.to_ne_bytes());
    ensure!(
        call(&dir, add, &user) == Err(FsError::InvalidData),
        "unknown spec type"
    );
    add_arg(&root, KeySpec::Descriptor(V1_DESC), &mk_v1());
    ensure!(call(&dir, add, &root) == Ok(0), "root adds v1 key");
    // Key status.
    let status = ioctl::FS_IOC_GET_ENCRYPTION_KEY_STATUS;
    user.clear();
    user.put(0, &KeySpec::Identifier(id).to_uapi());
    ensure!(call(&dir, status, &user) == Ok(0), "status");
    ensure!(user.get(64, 4) == 2u32.to_ne_bytes(), "PRESENT");
    ensure!(user.get(68, 4) == 1u32.to_ne_bytes(), "ADDED_BY_SELF");
    ensure!(user.get(72, 4) == 1u32.to_ne_bytes(), "user_count");
    user.put(50, &[1]);
    ensure!(
        call(&dir, status, &user) == Err(FsError::InvalidData),
        "status reserved"
    );
    // Removal.
    let remove = ioctl::FS_IOC_REMOVE_ENCRYPTION_KEY;
    let other = MockCx::new(2000, &[]);
    other.put(0, &KeySpec::Identifier(id).to_uapi());
    ensure!(
        call(&dir, remove, &other) == Err(FsError::NoKey),
        "no claim"
    );
    ensure!(
        call(&dir, ioctl::FS_IOC_REMOVE_ENCRYPTION_KEY_ALL_USERS, &other)
            == Err(FsError::PermissionDenied),
        "ALL_USERS needs CAP_SYS_ADMIN"
    );
    user.clear();
    user.put(0, &KeySpec::Identifier(id).to_uapi());
    user.put(40, &[0xff; 4]);
    ensure!(call(&dir, remove, &user) == Ok(0), "remove");
    ensure!(user.get(40, 4) == [0; 4], "removal_status_flags");
    ensure!(*dir.locked.lock() == 0, "no inode used the key");
    user.clear();
    user.put(0, &KeySpec::Identifier(id).to_uapi());
    ensure!(
        call(&dir, status, &user) == Ok(0) && user.get(64, 4) == 1u32.to_ne_bytes(),
        "ABSENT"
    );
    ensure!(
        call(&dir, remove, &user) == Err(FsError::NoKey),
        "second removal"
    );
    // Without the encrypt feature every fscrypt ioctl is EOPNOTSUPP.
    let mut plain = MockInode::new(true, true);
    plain.enabled = false;
    ensure!(
        call(&plain, status, &user) == Err(FsError::OperationNotSupported),
        "feature off"
    );
    ensure!(
        spin(ioctl::ioctl(&dir, 0x8008_6601, BASE, &user)) == Some(None),
        "not ours"
    );
    Verdict::Pass
}

/// Unlock inode [`INO`] of `dir`'s filesystem with the v2 key `id`.
fn unlock_file(dir: &MockInode, id: [u8; 16], in_use: bool) -> Result<(), Verdict> {
    let policy = v2_policy(mode::AES_256_XTS, mode::AES_256_CTS, 0, 0, id);
    let key = unlock(&dir.keyring, policy, InodeKind::Regular)?;
    dir.files.lock().push((key, in_use));
    Ok(())
}

/// `FSCRYPT_KEY_REMOVAL_STATUS_FLAG_FILES_BUSY` (fscrypt.rst "Removing
/// keys"): removal with an inode still in use leaves the key incompletely
/// removed, the busy inode keeps working, new inodes stay locked, any user
/// may retry, a re-add makes the key present again, and the removal
/// finishes on a retry or by itself when the last busy inode goes.
pub(super) fn check_ioctl_files_busy() -> Verdict {
    let dir = MockInode::new(true, true);
    let user = MockCx::new(1000, &[]);
    let other = MockCx::new(2000, &[]);
    add_arg(&user, KeySpec::Identifier([0; 16]), &mk_v2());
    ensure!(
        call(&dir, ioctl::FS_IOC_ADD_ENCRYPTION_KEY, &user) == Ok(0),
        "add"
    );
    let id: [u8; 16] = user.get(8, 16)[..].try_into().unwrap_or([0; 16]);
    let spec = KeySpec::Identifier(id).to_uapi();
    if let Err(v) = unlock_file(&dir, id, true).and_then(|()| unlock_file(&dir, id, false)) {
        return v;
    }
    let remove = |cx: &MockCx| {
        cx.clear();
        cx.put(0, &spec);
        let r = call(&dir, ioctl::FS_IOC_REMOVE_ENCRYPTION_KEY, cx);
        (r, cx.get(40, 4))
    };
    let status = |cx: &MockCx| {
        cx.clear();
        cx.put(0, &spec);
        let r = call(&dir, ioctl::FS_IOC_GET_ENCRYPTION_KEY_STATUS, cx);
        (r, cx.get(64, 12))
    };
    let st = |s: u32, f: u32, n: u32| {
        let mut v = s.to_ne_bytes().to_vec();
        v.extend_from_slice(&f.to_ne_bytes());
        v.extend_from_slice(&n.to_ne_bytes());
        v
    };
    let busy = keyring::removal::FILES_BUSY.to_ne_bytes().to_vec();
    // The claim goes, the cached inode is evicted, the open one stays.
    ensure!(remove(&user) == (Ok(0), busy.clone()), "FILES_BUSY");
    ensure!(*dir.locked.lock() == 1, "tried to lock the files");
    ensure!(dir.files.lock().len() == 1, "the cached inode was evicted");
    ensure!(
        status(&user) == (Ok(0), st(keyring::status::INCOMPLETELY_REMOVED, 0, 0)),
        "INCOMPLETELY_REMOVED"
    );
    // The busy inode still encrypts; a new one cannot unlock.
    let held = dir.files.lock()[0].0.clone();
    ensure!(
        spin(held.crypt_block(true, 0, plaintext())).is_some_and(|r| r.is_ok()),
        "the busy inode lost its key"
    );
    let policy = v2_policy(mode::AES_256_XTS, mode::AES_256_CTS, 0, 0, id);
    ensure!(
        matches!(
            InodeKey::setup(
                &dir.keyring,
                &policy.context(NONCE),
                INO + 1,
                InodeKind::Regular,
                &ext4_params(),
                &UUID,
                false
            ),
            Ok(Setup::Locked)
        ),
        "a new inode unlocked after removal"
    );
    // No claims are left: anyone may retry, and it is still busy.
    ensure!(
        remove(&other) == (Ok(0), busy.clone()),
        "retry by another user"
    );
    // Re-adding makes it present again; the busy inode keeps its key.
    add_arg(&user, KeySpec::Identifier([0; 16]), &mk_v2());
    ensure!(
        call(&dir, ioctl::FS_IOC_ADD_ENCRYPTION_KEY, &user) == Ok(0),
        "re-add"
    );
    ensure!(
        status(&user) == (Ok(0), st(keyring::status::PRESENT, 1, 1)),
        "PRESENT again"
    );
    ensure!(
        dir.keyring
            .find(&KeySpec::Identifier(id))
            .is_some_and(|mk| Arc::ptr_eq(&mk, &held.master) && mk.present()),
        "the busy inode's key object came back"
    );
    ensure!(remove(&user) == (Ok(0), busy.clone()), "busy again");
    drop(held);
    // Closing the file: a retry finishes the removal.
    dir.files.lock()[0].1 = false;
    ensure!(remove(&user) == (Ok(0), vec![0; 4]), "retry finishes");
    ensure!(
        status(&user) == (Ok(0), st(keyring::status::ABSENT, 0, 0)),
        "ABSENT"
    );
    ensure!(
        remove(&user).0 == Err(FsError::NoKey),
        "removing a removed key"
    );
    // Or the last busy inode going finishes it without a retry.
    add_arg(&user, KeySpec::Identifier([0; 16]), &mk_v2());
    ensure!(
        call(&dir, ioctl::FS_IOC_ADD_ENCRYPTION_KEY, &user) == Ok(0),
        "add again"
    );
    if let Err(v) = unlock_file(&dir, id, true) {
        return v;
    }
    ensure!(remove(&user) == (Ok(0), busy), "busy once more");
    dir.files.lock().clear();
    ensure!(
        status(&user) == (Ok(0), st(keyring::status::ABSENT, 0, 0)),
        "the last inode going removed the key"
    );
    ensure!(dir.keyring.is_empty(), "the keyring forgot it");
    Verdict::Pass
}

pub(super) fn check_ioctl_policies() -> Verdict {
    let dir = MockInode::new(true, true);
    let owner = MockCx::new(1000, &[]);
    let set = ioctl::FS_IOC_SET_ENCRYPTION_POLICY;
    add_arg(&owner, KeySpec::Identifier([0; 16]), &mk_v2());
    ensure!(
        call(&dir, ioctl::FS_IOC_ADD_ENCRYPTION_KEY, &owner) == Ok(0),
        "add key"
    );
    let id: [u8; 16] = owner.get(8, 16)[..].try_into().unwrap_or([0; 16]);
    let policy = v2_policy(mode::AES_256_XTS, mode::AES_256_CTS, flags::PAD_32, 0, id);
    // Unencrypted: GET is ENODATA.
    ensure!(
        call(&dir, ioctl::FS_IOC_GET_ENCRYPTION_NONCE, &owner) == Err(FsError::NoData),
        "nonce"
    );
    ensure!(
        call(&dir, ioctl::FS_IOC_GET_ENCRYPTION_POLICY_EX, &owner) == Err(FsError::NoData),
        "ex"
    );
    // Refusals.
    let stranger = MockCx::new(2000, &[]);
    stranger.put(0, &policy.to_uapi());
    ensure!(
        call(&dir, set, &stranger) == Err(FsError::PermissionDenied),
        "not the owner"
    );
    // `mnt_want_write_file` comes after the policy and the owner.
    let read_only = |fsuid| MockCx {
        mount_read_only: true,
        ..MockCx::new(fsuid, &[])
    };
    let (ro_owner, ro_stranger) = (read_only(1000), read_only(2000));
    ro_owner.put(0, &[1]);
    ensure!(
        call(&dir, set, &ro_owner) == Err(FsError::InvalidData),
        "read-only mount, unknown version"
    );
    ro_owner.put(0, &policy.to_uapi());
    ro_stranger.put(0, &policy.to_uapi());
    ensure!(
        call(&dir, set, &ro_stranger) == Err(FsError::PermissionDenied),
        "read-only mount, not the owner"
    );
    ensure!(
        call(&dir, set, &ro_owner) == Err(FsError::ReadOnly),
        "read-only mount"
    );
    let fowner = MockCx::new(2000, &[3]);
    let other_key = v2_policy(mode::AES_256_XTS, mode::AES_256_CTS, 0, 0, [9; 16]);
    owner.clear();
    owner.put(0, &other_key.to_uapi());
    ensure!(
        call(&dir, set, &owner) == Err(FsError::NoKey),
        "key not added by the caller"
    );
    owner.clear();
    owner.put(0, &v2_policy(1, 1, 0, 0, id).to_uapi());
    ensure!(
        call(&dir, set, &owner) == Err(FsError::InvalidData),
        "unsupported modes"
    );
    owner.clear();
    owner.put(0, &[1]);
    ensure!(
        call(&dir, set, &owner) == Err(FsError::InvalidData),
        "unknown version"
    );
    let file = MockInode::new(false, true);
    owner.clear();
    owner.put(0, &policy.to_uapi());
    ensure!(call(&file, set, &owner) == neg(20), "ENOTDIR");
    let full = MockInode::new(true, false);
    ensure!(call(&full, set, &owner) == neg(39), "ENOTEMPTY");
    // CAP_FOWNER stands in for the key claim, and the owner check.
    let spare = MockInode::new(true, true);
    fowner.put(0, &other_key.to_uapi());
    ensure!(call(&spare, set, &fowner) == Ok(0), "CAP_FOWNER");
    // Set, then read back three ways.
    ensure!(call(&dir, set, &owner) == Ok(0), "set");
    let stored = dir.context.lock().clone().unwrap_or_default();
    let Ok(ctx) = Context::parse(&stored) else {
        return Verdict::Fail("stored context");
    };
    ensure!(
        ctx.policy == policy && stored.len() == 40,
        "stored v2 context"
    );
    ensure!(call(&dir, set, &owner) == Ok(0), "same policy again");
    owner.clear();
    owner.put(
        0,
        &v2_policy(mode::AES_256_XTS, mode::AES_256_CTS, 0, 0, id).to_uapi(),
    );
    ensure!(
        call(&dir, set, &owner) == Err(FsError::AlreadyExists),
        "different policy"
    );
    owner.clear();
    ensure!(
        call(&dir, ioctl::FS_IOC_GET_ENCRYPTION_POLICY, &owner) == Err(FsError::InvalidData),
        "v1 GET of v2"
    );
    owner.put(0, &8u64.to_ne_bytes());
    ensure!(
        call(&dir, ioctl::FS_IOC_GET_ENCRYPTION_POLICY_EX, &owner) == Err(FsError::Overflow),
        "EOVERFLOW"
    );
    owner.put(0, &24u64.to_ne_bytes());
    ensure!(
        call(&dir, ioctl::FS_IOC_GET_ENCRYPTION_POLICY_EX, &owner) == Ok(0),
        "GET_EX"
    );
    ensure!(owner.get(0, 8) == 24u64.to_ne_bytes(), "policy_size");
    ensure!(owner.get(8, 24) == policy.to_uapi(), "policy bytes");
    ensure!(
        call(&dir, ioctl::FS_IOC_GET_ENCRYPTION_NONCE, &owner) == Ok(0),
        "GET_NONCE"
    );
    ensure!(owner.get(0, 16) == ctx.nonce, "nonce bytes");
    // A v1 policy reads back through the old ioctl.
    let v1dir = MockInode::new(true, true);
    let p1 = v1_policy(mode::AES_256_XTS, mode::AES_256_CTS, 0);
    owner.clear();
    owner.put(0, &p1.to_uapi());
    ensure!(call(&v1dir, set, &owner) == Ok(0), "set v1");
    owner.clear();
    ensure!(
        call(&v1dir, ioctl::FS_IOC_GET_ENCRYPTION_POLICY, &owner) == Ok(0),
        "GET v1"
    );
    ensure!(owner.get(0, 12) == p1.to_uapi(), "v1 policy bytes");
    // A corrupt context reads as EINVAL and blocks SET with EEXIST.
    *v1dir.context.lock() = Some(vec![1; 5]);
    ensure!(
        call(&v1dir, ioctl::FS_IOC_GET_ENCRYPTION_POLICY, &owner) == Err(FsError::InvalidData),
        "corrupt"
    );
    owner.put(0, &p1.to_uapi());
    ensure!(
        call(&v1dir, set, &owner) == Err(FsError::AlreadyExists),
        "corrupt SET"
    );
    Verdict::Pass
}

pub(super) fn check_dummy_policy() -> Verdict {
    use super::DummyPolicy;
    ensure!(DummyPolicy::parse(None) == Some(DummyPolicy::V2), "bare");
    ensure!(
        DummyPolicy::parse(Some("v1")) == Some(DummyPolicy::V1),
        "v1"
    );
    ensure!(DummyPolicy::parse(Some("v3")).is_none(), "v3");
    let kr = Keyring::new();
    let Ok(p) = DummyPolicy::V2.policy(&kr) else {
        return Verdict::Fail("v2 dummy policy");
    };
    ensure!(p.supported(&ext4_params()), "supported");
    ensure!(
        kr.status(&p.key_spec(), None).status == keyring::status::PRESENT,
        "key added"
    );
    let Ok(p1) = DummyPolicy::V1.policy(&kr) else {
        return Verdict::Fail("v1 dummy policy");
    };
    ensure!(
        p1.key_spec() == KeySpec::Descriptor([0x42; 8]),
        "v1 descriptor"
    );
    ensure!(DummyPolicy::V2.policy(&kr) == Ok(p), "stable across calls");
    Verdict::Pass
}

#[cfg(test)]
mod host {
    use super::*;

    macro_rules! host_test {
        ($($name:ident),* $(,)?) => {$(
            #[test]
            fn $name() {
                let v = super::$name();
                assert!(!matches!(v, Verdict::Fail(_)), "{v:?}");
            }
        )*};
    }

    host_test!(
        check_siphash_paper_vector,
        check_nokey_short,
        check_policy_validity,
        check_context_layout,
        check_ioctl_numbers,
    );
}

// ── inline encryption and hardware-wrapped keys ────────────────────────

/// A `-o inlinecrypt` state on the blk-crypto model engine
/// (`narf_block::blk_crypto::model`, default capabilities: AES-256-XTS and
/// AES-128-CBC-ESSIV, 8-byte DUNs, raw and wrapped keys).
fn model_inline() -> Option<keyring::InlineCryptDev> {
    use narf_block::blk_crypto::model::{ModelCaps, ModelEngine};
    let caps = ModelCaps::default();
    let engine = ModelEngine::new(caps.num_slots).ok()?;
    Some(keyring::InlineCryptDev {
        profile: Some(narf_block::blk_crypto::CryptoProfile::new(
            engine,
            caps.num_slots,
            caps.caps,
        )),
    })
}

/// An ephemerally-wrapped key for `raw` on `dev`
/// (`BLKCRYPTOIMPORTKEY` then `BLKCRYPTOPREPAREKEY`).
fn eph_wrapped(dev: &keyring::InlineCryptDev, raw: &[u8]) -> Option<Vec<u8>> {
    let profile = dev.profile.as_ref()?;
    let mut lt = [0u8; narf_block::blk_crypto::MAX_HW_WRAPPED_KEY_SIZE];
    let lt_len = profile.import_key(raw, &mut lt).ok()?;
    let mut eph = [0u8; narf_block::blk_crypto::MAX_HW_WRAPPED_KEY_SIZE];
    let eph_len = profile.prepare_key(&lt[..lt_len], &mut eph).ok()?;
    Some(eph[..eph_len].to_vec())
}

/// `-o inlinecrypt` (fs/crypto/block.c): a regular file's contents key is
/// a blk-crypto key with `fscrypt_get_dun_bytes` and the DUN of
/// `fscrypt_generate_dun`; names keep the crypto API.
pub(super) fn check_inline_crypt_keys() -> Verdict {
    use narf_block::blk_crypto::{CryptoMode, KeyType};
    let Some((kr, id)) = test_keyring() else {
        return Verdict::Fail("keyring");
    };
    let Some(dev) = model_inline() else {
        return Verdict::Fail("model engine");
    };
    kr.set_inline_crypt(Some(dev));
    let lblk64 = v2_policy(
        mode::AES_256_XTS,
        mode::AES_256_CTS,
        flags::IV_INO_LBLK_64,
        0,
        id,
    );
    let key = match unlock(&kr, lblk64, InodeKind::Regular) {
        Ok(k) => k,
        Err(v) => return v,
    };
    ensure!(
        key.is_inline(),
        "a regular file on inlinecrypt uses blk-crypto"
    );
    let Some(ctx) = key.inline_crypt(LBLK) else {
        return Verdict::Fail("no crypt context");
    };
    let cfg = *ctx.key.config();
    ensure!(
        cfg.mode == CryptoMode::Aes256Xts
            && cfg.key_type == KeyType::Raw
            && cfg.dun_bytes == 8
            && cfg.data_unit_size == 4096,
        "IV_INO_LBLK_64 blk-crypto configuration"
    );
    ensure!(
        ctx.dun == [LBLK | (INO << 32), 0, 0, 0],
        "IV_INO_LBLK_64 DUN is lblk | ino << 32"
    );
    ensure!(
        spin(key.crypt_block(true, LBLK, plaintext())) == Some(Err(FsError::OperationNotSupported)),
        "an inline key has no crypto API transform"
    );
    // The per-mode key is shared by every file of the policy.
    let Ok(again) = unlock(&kr, lblk64, InodeKind::Regular) else {
        return Verdict::Fail("second unlock");
    };
    ensure!(
        again
            .inline_crypt(0)
            .is_some_and(|c| alloc::sync::Arc::ptr_eq(&c.key, &ctx.key)),
        "IV_INO_LBLK_64 shares one blk-crypto key"
    );
    // Per-file keys: the DUN is the block number, in fls64(s_maxbytes - 1)
    // - 12 = 32 bits.
    let per_file = v2_policy(mode::AES_256_XTS, mode::AES_256_CTS, 0, 0, id);
    let Ok(pf) = unlock(&kr, per_file, InodeKind::Regular) else {
        return Verdict::Fail("per-file unlock");
    };
    let Some(pctx) = pf.inline_crypt(LBLK) else {
        return Verdict::Fail("per-file context");
    };
    ensure!(
        pctx.key.config().dun_bytes == 4 && pctx.dun == [LBLK, 0, 0, 0],
        "per-file DUN"
    );
    // Directories and symlinks encrypt names with the crypto API.
    let Ok(dir) = unlock(&kr, lblk64, InodeKind::Directory) else {
        return Verdict::Fail("directory unlock");
    };
    ensure!(
        !dir.is_inline() && dir.encrypt_name(b"file", 16).is_ok(),
        "names stay on the crypto API"
    );
    // Without inlinecrypt the same file is software-encrypted.
    kr.set_inline_crypt(None);
    let Ok(sw) = unlock(&kr, lblk64, InodeKind::Regular) else {
        return Verdict::Fail("software unlock");
    };
    ensure!(
        !sw.is_inline() && sw.inline_crypt(LBLK).is_none(),
        "software key"
    );
    Verdict::Pass
}

/// `FSCRYPT_ADD_KEY_FLAG_HW_WRAPPED` (keyring.c, keysetup.c, block.c):
/// the KDF is keyed with the device-derived software secret, the
/// identifier comes from HKDF context 8, only IV_INO_LBLK policies unlock
/// (`EINVAL`), regular files use the wrapped key itself inline, names the
/// software secret's keys, and without `-o inlinecrypt` or device support
/// the key cannot be added (`EOPNOTSUPP`).
pub(super) fn check_hw_wrapped_keys() -> Verdict {
    use narf_block::blk_crypto::KeyType;
    let Some(dev) = model_inline() else {
        return Verdict::Fail("model engine");
    };
    let Some(eph) = eph_wrapped(&dev, &mk_v2()[..32]) else {
        return Verdict::Fail("import + prepare on the model");
    };
    let kr = Keyring::new();
    ensure!(
        kr.add_hw_wrapped(&eph, 0) == Err(FsError::OperationNotSupported),
        "a wrapped key needs -o inlinecrypt"
    );
    kr.set_inline_crypt(Some(keyring::InlineCryptDev { profile: None }));
    ensure!(
        kr.add_hw_wrapped(&eph, 0) == Err(FsError::OperationNotSupported),
        "a wrapped key needs a device that takes them"
    );
    kr.set_inline_crypt(Some(dev.clone()));
    let Ok(KeySpec::Identifier(id)) = kr.add_hw_wrapped(&eph, 0) else {
        return Verdict::Fail("add the wrapped key");
    };
    // The identifier is HKDF context 8 over the software secret.
    let mut sw = [0u8; narf_block::blk_crypto::SW_SECRET_SIZE];
    let Some(profile) = dev.profile.as_ref() else {
        return Verdict::Fail("profile");
    };
    ensure!(profile.derive_sw_secret(&eph, &mut sw).is_ok(), "sw secret");
    let Ok(hkdf) = Hkdf::new(&sw) else {
        return Verdict::Fail("HKDF");
    };
    ensure!(
        kdf::key_identifier_for_hw_wrapped(&hkdf).ok() == Some(id)
            && kdf::key_identifier(&hkdf).ok() != Some(id),
        "wrapped-key identifier context"
    );
    // A tampered blob is refused by the hardware.
    let mut bad = eph.clone();
    bad[20] ^= 1;
    ensure!(kr.add_hw_wrapped(&bad, 0).is_err(), "tampered wrapped key");
    let per_file = v2_policy(mode::AES_256_XTS, mode::AES_256_CTS, 0, 0, id);
    let ctx = per_file.context(NONCE);
    ensure!(
        matches!(
            InodeKey::setup(
                &kr,
                &ctx,
                INO,
                InodeKind::Regular,
                &ext4_params(),
                &UUID,
                false
            ),
            Err(FsError::InvalidData)
        ),
        "a wrapped key unlocks only IV_INO_LBLK policies"
    );
    ensure!(
        matches!(
            InodeKey::setup(
                &kr,
                &ctx,
                INO,
                InodeKind::Directory,
                &ext4_params(),
                &UUID,
                false
            ),
            Err(FsError::InvalidData)
        ),
        "the IV_INO_LBLK rule covers directories too"
    );
    for f in [flags::IV_INO_LBLK_64, flags::IV_INO_LBLK_32] {
        let policy = v2_policy(mode::AES_256_XTS, mode::AES_256_CTS, f, 0, id);
        let key = match unlock(&kr, policy, InodeKind::Regular) {
            Ok(k) => k,
            Err(v) => return v,
        };
        let Some(c) = key.inline_crypt(LBLK) else {
            return Verdict::Fail("wrapped file has no inline context");
        };
        ensure!(
            c.key.config().key_type == KeyType::HwWrapped
                && c.key.with_bytes(|bytes| bytes == &eph[..]),
            "a regular file's inline key is the wrapped key"
        );
        let Ok(dir) = unlock(&kr, policy, InodeKind::Directory) else {
            return Verdict::Fail("wrapped directory");
        };
        let Ok(ct) = dir.encrypt_name(b"wrapped", 16) else {
            return Verdict::Fail("name with the sw-secret key");
        };
        ensure!(
            dir.decrypt_name(&ct).ok().as_deref() == Some(&b"wrapped"[..]),
            "name round trip"
        );
    }
    // Remounting without inlinecrypt: a wrapped key cannot be prepared for
    // a regular file (`EINVAL`).
    kr.set_inline_crypt(None);
    let policy = v2_policy(
        mode::AES_256_XTS,
        mode::AES_256_CTS,
        flags::IV_INO_LBLK_64,
        0,
        id,
    );
    ensure!(
        matches!(
            InodeKey::setup(
                &kr,
                &policy.context(NONCE),
                INO + 1,
                InodeKind::Regular,
                &ext4_params(),
                &UUID,
                false
            ),
            Err(FsError::InvalidData)
        ),
        "wrapped keys need inlinecrypt"
    );
    // Through the ioctl, with the uapi size limit of 128 bytes.
    let file = MockInode::new(true, true);
    file.keyring().set_inline_crypt(Some(dev));
    let user = MockCx::new(1000, &[]);
    add_arg(&user, KeySpec::Identifier([0; 16]), &eph);
    user.put(48, &ioctl::ADD_KEY_FLAG_HW_WRAPPED.to_ne_bytes());
    ensure!(
        call(&file, ioctl::FS_IOC_ADD_ENCRYPTION_KEY, &user) == Ok(0) && user.get(8, 16) == id,
        "FS_IOC_ADD_ENCRYPTION_KEY with HW_WRAPPED"
    );
    add_arg(&user, KeySpec::Identifier([0; 16]), &[7u8; 129]);
    user.put(48, &ioctl::ADD_KEY_FLAG_HW_WRAPPED.to_ne_bytes());
    ensure!(
        call(&file, ioctl::FS_IOC_ADD_ENCRYPTION_KEY, &user) == Err(FsError::InvalidData),
        "a wrapped key over 128 bytes"
    );
    add_arg(&user, KeySpec::Identifier([0; 16]), &[7u8; 65]);
    ensure!(
        call(&file, ioctl::FS_IOC_ADD_ENCRYPTION_KEY, &user) == Err(FsError::InvalidData),
        "a raw key over 64 bytes"
    );
    Verdict::Pass
}

#[cfg(feature = "kernel-test")]
mod kernel {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::Verdict;

    fn result(v: Verdict) -> TestResult {
        match v {
            Verdict::Pass => TestResult::Pass,
            Verdict::Skip(m) => TestResult::Skip(m),
            Verdict::Fail(m) => TestResult::Fail(m),
        }
    }

    macro_rules! fscrypt_tests {
        ($($smoke:ident => $check:ident),* $(,)?) => {$(
            fn $smoke() -> TestResult {
                result(super::$check())
            }
            kernel_test_in!("filesystem/fscrypt", $smoke);
        )*};
    }

    fscrypt_tests!(
        smoke_fscrypt_hkdf_vectors => check_hkdf_vectors,
        smoke_fscrypt_v1_kdf_vector => check_v1_kdf_vector,
        smoke_fscrypt_siphash_vector => check_siphash_paper_vector,
        smoke_fscrypt_contents_v2_xts => check_contents_v2_xts,
        smoke_fscrypt_contents_v2_iv_ino_lblk_64 => check_contents_v2_lblk64,
        smoke_fscrypt_contents_v2_iv_ino_lblk_32 => check_contents_v2_lblk32,
        smoke_fscrypt_contents_v2_512_byte_data_units => check_contents_v2_du512,
        smoke_fscrypt_contents_v1_xts => check_contents_v1_xts,
        smoke_fscrypt_contents_v1_cbc_essiv => check_contents_v1_cbc_essiv,
        smoke_fscrypt_contents_adiantum_direct_key => check_contents_adiantum_round_trip,
        smoke_fscrypt_names_v2_cts => check_names_v2_cts,
        smoke_fscrypt_names_v2_hctr2 => check_names_v2_hctr2,
        smoke_fscrypt_names_v1 => check_names_v1,
        smoke_fscrypt_symlink_vector => check_symlink_vector,
        smoke_fscrypt_nokey_short_names => check_nokey_short,
        smoke_fscrypt_nokey_long_names => check_nokey_long,
        smoke_fscrypt_policy_validity => check_policy_validity,
        smoke_fscrypt_context_layout => check_context_layout,
        smoke_fscrypt_keyring_claims => check_keyring_claims,
        smoke_fscrypt_locked_after_removal => check_locked_after_removal,
        smoke_fscrypt_ioctl_numbers => check_ioctl_numbers,
        smoke_fscrypt_ioctl_keys => check_ioctl_keys,
        smoke_fscrypt_ioctl_remove_key_files_busy => check_ioctl_files_busy,
        smoke_fscrypt_ioctl_policies => check_ioctl_policies,
        smoke_fscrypt_dummy_policy => check_dummy_policy,
        smoke_fscrypt_inline_crypt_keys => check_inline_crypt_keys,
        smoke_fscrypt_hw_wrapped_keys => check_hw_wrapped_keys,
    );
}
