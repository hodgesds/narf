// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2013-2019 Advanced Micro Devices, Inc.
// Linux sources for portions of this file:
// - drivers/crypto/ccp/ccp-crypto-main.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-crypto-main.c
//   Original authors: Tom Lendacky (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-crypto-aes.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-crypto-aes.c
//   Original authors: Tom Lendacky (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-crypto-aes-xts.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-crypto-aes-xts.c
//   Original authors: Gary R Hook, Tom Lendacky (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-crypto-aes-galois.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-crypto-aes-galois.c
//   Original authors: Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-crypto-des3.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-crypto-des3.c
//   Original authors: Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-crypto-rsa.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-crypto-rsa.c
//   Original authors: Gary R Hook (Advanced Micro Devices, Inc.)
// - drivers/crypto/ccp/ccp-crypto-sha.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/crypto/ccp/ccp-crypto-sha.c
//   Original authors: Tom Lendacky, Gary R Hook (Advanced Micro Devices, Inc.)
// Related Linux source (v7.3-rc4): crypto/rsa_helper.c (key parsing),
// crypto/ecdh.c.
// NARF references: drivers/crypto/ccp/src/ccp_crypto.rs (the built-in
// bindings this table and the request handling mirror),
// modules/src/kabi_crypto_abi.rs (the request format).
// Linux kernel credits: see LICENSES.md.
// Modified for NARF. Attribution updated 2026-12-16.

//! The CCP's crypto API algorithms, DMA engine memcpy and TRNG as the
//! module ABI's synchronous callbacks see them, over [`Engine`].
//!
//! [`ALGS`] is the built-in driver's table (`ccp_crypto::algorithms`)
//! with the same algorithm names, driver names (`<alg>-<suffix>`) and
//! sizes; [`desc`] encodes one entry as an `AlgDescV2`. [`serve`]
//! answers one request: it parses the request record, runs the flow
//! on a queue, and writes the reply. As in Linux `ccp-crypto-aes-xts.c`,
//! XTS outside the engine's cases (a 48-byte key, a length that is not
//! one unit) asks for the fallback (`ENOTSUPP`, registered with
//! `FLAG_NEED_FALLBACK`), which the kernel runs on its best tested CPU
//! implementation.
//!
//! The kernel validates kpp secrets and peer points before a module
//! sees them; [`serve`] still checks sizes and the P-256 scalar range,
//! so the engine never multiplies a value the generic code would
//! refuse. Every reply buffer is zeroed on failure.

use zeroize::Zeroize;

use crate::amd_ccp::{
    AesAction, AesMode, CcpError, Des3Mode, ShaType, XtsUnit, P256_A_BE, P256_P_BE,
};
use crate::engine::{sha_params, Engine, Platform, RSA_MAX_BITS, RSA_MIN_BITS};

/// The module crypto ABI (`modules/src/kabi_crypto_abi.rs`, shared
/// source with the kernel).
#[path = "../../../../modules/src/kabi_crypto_abi.rs"]
pub mod crypto_abi;
/// The module DMA engine ABI (`modules/src/kabi_dmaengine_abi.rs`).
#[path = "../../../../modules/src/kabi_dmaengine_abi.rs"]
pub mod dma_abi;

use crypto_abi::{
    AlgDescV2, EBADMSG, EDOM, EINVAL, EKEYREJECTED, ENOTSUPP, FLAG_NEED_FALLBACK, KIND_AEAD,
    KIND_AKCIPHER, KIND_HASH, KIND_KPP, KIND_SKCIPHER, MAX_KEY_SIZES, NAME_LEN, OP_DECRYPT,
    OP_DIGEST, OP_ENCRYPT, OP_PUBLIC_KEY, OP_SHARED_SECRET, REQ_HEADER_LEN,
};

/// `-EIO`: the engine failed or timed out.
pub const EIO: i32 = -5;
/// `-ENODEV`: the device is going away.
pub const ENODEV: i32 = -19;

/// What an algorithm runs on the engine.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Op {
    /// AES ECB / CBC / CTR.
    Aes(AesMode),
    /// XTS-AES, one data unit.
    Xts,
    /// AES-CMAC.
    Cmac,
    /// AES-GCM.
    Gcm,
    /// Three-key TDEA.
    Des3(Des3Mode),
    /// SHA-1 / SHA-2.
    Sha(ShaType),
    /// HMAC over SHA-1 / SHA-2.
    Hmac(ShaType),
    /// Raw RSA.
    Rsa,
    /// ECDH over P-256.
    EcdhP256,
}

/// One algorithm the CCP offers.
#[derive(Copy, Clone, Debug)]
pub struct AlgSpec {
    /// Algorithm name (`cra_name`).
    pub name: &'static str,
    /// Driver name without the `-<suffix>` (`cra_driver_name`).
    pub stem: &'static str,
    /// `KIND_*`.
    pub kind: u32,
    /// Block size.
    pub block: u32,
    /// Digest, tag, shared-secret or largest akcipher output.
    pub out: u32,
    /// IV size.
    pub iv: u32,
    /// AEAD tag sizes, one bit per byte count.
    pub tag_mask: u32,
    /// Key sizes; empty for unkeyed hashes, HMAC and the asymmetric
    /// kinds.
    pub keys: &'static [u32],
    /// `FLAG_*`.
    pub flags: u32,
    /// The flow.
    pub op: Op,
}

const AES_KEYS: &[u32] = &[16, 24, 32];
/// `ccp_aes_gcm_setauthsize`: 4, 8 and 12..=16 bytes.
const GCM_TAGS: u32 = (1 << 4) | (1 << 8) | (0x1f << 12);

#[allow(clippy::too_many_arguments)]
const fn alg(
    name: &'static str,
    stem: &'static str,
    kind: u32,
    block: u32,
    out: u32,
    iv: u32,
    keys: &'static [u32],
    op: Op,
) -> AlgSpec {
    AlgSpec {
        name,
        stem,
        kind,
        block,
        out,
        iv,
        tag_mask: 0,
        keys,
        flags: 0,
        op,
    }
}

const fn sha(name: &'static str, ty: ShaType, block: u32, digest: u32) -> AlgSpec {
    alg(name, name, KIND_HASH, block, digest, 0, &[], Op::Sha(ty))
}

const fn hmac(
    name: &'static str,
    stem: &'static str,
    ty: ShaType,
    block: u32,
    digest: u32,
) -> AlgSpec {
    alg(name, stem, KIND_HASH, block, digest, 0, &[], Op::Hmac(ty))
}

/// Every algorithm, in the built-in driver's order.
pub const ALGS: &[AlgSpec] = &[
    alg(
        "ecb(aes)",
        "ecb-aes",
        KIND_SKCIPHER,
        16,
        0,
        0,
        AES_KEYS,
        Op::Aes(AesMode::Ecb),
    ),
    alg(
        "cbc(aes)",
        "cbc-aes",
        KIND_SKCIPHER,
        16,
        0,
        16,
        AES_KEYS,
        Op::Aes(AesMode::Cbc),
    ),
    alg(
        "ctr(aes)",
        "ctr-aes",
        KIND_SKCIPHER,
        1,
        0,
        16,
        AES_KEYS,
        Op::Aes(AesMode::Ctr),
    ),
    AlgSpec {
        flags: FLAG_NEED_FALLBACK,
        ..alg(
            "xts(aes)",
            "xts-aes",
            KIND_SKCIPHER,
            16,
            0,
            16,
            &[32, 48, 64],
            Op::Xts,
        )
    },
    alg(
        "cmac(aes)",
        "cmac-aes",
        KIND_HASH,
        16,
        16,
        0,
        AES_KEYS,
        Op::Cmac,
    ),
    AlgSpec {
        tag_mask: GCM_TAGS,
        ..alg(
            "gcm(aes)",
            "gcm-aes",
            KIND_AEAD,
            1,
            16,
            12,
            AES_KEYS,
            Op::Gcm,
        )
    },
    alg(
        "ecb(des3_ede)",
        "ecb-des3",
        KIND_SKCIPHER,
        8,
        0,
        0,
        &[24],
        Op::Des3(Des3Mode::Ecb),
    ),
    alg(
        "cbc(des3_ede)",
        "cbc-des3",
        KIND_SKCIPHER,
        8,
        0,
        8,
        &[24],
        Op::Des3(Des3Mode::Cbc),
    ),
    sha("sha1", ShaType::Sha1, 64, 20),
    hmac("hmac(sha1)", "hmac-sha1", ShaType::Sha1, 64, 20),
    sha("sha224", ShaType::Sha224, 64, 28),
    hmac("hmac(sha224)", "hmac-sha224", ShaType::Sha224, 64, 28),
    sha("sha256", ShaType::Sha256, 64, 32),
    hmac("hmac(sha256)", "hmac-sha256", ShaType::Sha256, 64, 32),
    sha("sha384", ShaType::Sha384, 128, 48),
    hmac("hmac(sha384)", "hmac-sha384", ShaType::Sha384, 128, 48),
    sha("sha512", ShaType::Sha512, 128, 64),
    hmac("hmac(sha512)", "hmac-sha512", ShaType::Sha512, 128, 64),
    // The largest output is a 4096-bit modulus.
    alg(
        "rsa",
        "rsa",
        KIND_AKCIPHER,
        0,
        (RSA_MAX_BITS / 8) as u32,
        0,
        &[],
        Op::Rsa,
    ),
    alg(
        "ecdh-nist-p256",
        "ecdh-nist-p256",
        KIND_KPP,
        0,
        32,
        0,
        &[],
        Op::EcdhP256,
    ),
];

/// The `AlgDescV2` of `spec`, named `<stem>-<suffix>`; `None` when a
/// name does not fit.
pub fn desc(spec: &AlgSpec, suffix: &str, priority: u32) -> Option<AlgDescV2> {
    let mut name = [0u8; NAME_LEN];
    let mut driver = [0u8; NAME_LEN];
    let (n, s, x) = (
        spec.name.as_bytes(),
        spec.stem.as_bytes(),
        suffix.as_bytes(),
    );
    // NUL-terminated within NAME_LEN.
    if n.len() >= NAME_LEN || s.len() + 1 + x.len() >= NAME_LEN || spec.keys.len() > MAX_KEY_SIZES {
        return None;
    }
    name[..n.len()].copy_from_slice(n);
    driver[..s.len()].copy_from_slice(s);
    driver[s.len()] = b'-';
    driver[s.len() + 1..s.len() + 1 + x.len()].copy_from_slice(x);
    let mut key_sizes = [0u32; MAX_KEY_SIZES];
    key_sizes[..spec.keys.len()].copy_from_slice(spec.keys);
    Some(AlgDescV2 {
        name,
        driver,
        kind: spec.kind,
        priority,
        block_size: spec.block,
        out_size: spec.out,
        iv_size: spec.iv,
        tag_mask: spec.tag_mask,
        n_key_sizes: spec.keys.len() as u32,
        key_sizes,
        flags: spec.flags,
        reserved: [0; 3],
    })
}

/// One parsed request (`ReqHeader` then `key ‖ iv ‖ aad ‖ data`).
#[derive(Copy, Clone, Debug)]
pub struct Req<'a> {
    pub key: &'a [u8],
    pub iv: &'a [u8],
    pub aad: &'a [u8],
    pub data: &'a [u8],
    pub tag: usize,
}

/// Split a request record, refusing one whose lengths do not add up
/// to exactly its size.
pub fn parse(req: &[u8]) -> Result<Req<'_>, i32> {
    if req.len() < REQ_HEADER_LEN {
        return Err(EINVAL);
    }
    let w = |i: usize| {
        let mut b = [0u8; 4];
        b.copy_from_slice(&req[i * 4..i * 4 + 4]);
        u32::from_ne_bytes(b) as usize
    };
    let (k, iv, aad, data, tag, reserved) = (w(0), w(1), w(2), w(3), w(4), w(5));
    if reserved != 0 {
        return Err(EINVAL);
    }
    let total = [k, iv, aad, data]
        .iter()
        .try_fold(REQ_HEADER_LEN, |a, &n| a.checked_add(n))
        .ok_or(EINVAL)?;
    if total != req.len() {
        return Err(EINVAL);
    }
    let rest = &req[REQ_HEADER_LEN..];
    let (key, rest) = rest.split_at(k);
    let (iv, rest) = rest.split_at(iv);
    let (aad, data) = rest.split_at(aad);
    Ok(Req {
        key,
        iv,
        aad,
        data,
        tag,
    })
}

/// The ABI errno of an engine error (the built-in `crypto_err`).
pub fn errno(e: CcpError) -> i32 {
    match e {
        CcpError::UnalignedLength => EINVAL,
        CcpError::BadKey
        | CcpError::InvalidKeySize
        | CcpError::BadEccParam
        | CcpError::EccFailed => EKEYREJECTED,
        CcpError::BadIv => EDOM,
        CcpError::AuthFailed => EBADMSG,
        CcpError::Stopped => ENODEV,
        _ => EIO,
    }
}

fn action(op: u32) -> Result<AesAction, i32> {
    match op {
        OP_ENCRYPT => Ok(AesAction::Encrypt),
        OP_DECRYPT => Ok(AesAction::Decrypt),
        _ => Err(EINVAL),
    }
}

fn out(reply: &mut [u8], n: usize) -> Result<&mut [u8], i32> {
    reply.get_mut(..n).ok_or(EINVAL)
}

/// Answer request `req` for `op` on algorithm `spec` into `reply`;
/// the reply's length, or a negative errno with `reply` zeroed.
pub fn serve<P: Platform>(
    eng: &Engine<P>,
    spec: &AlgSpec,
    op: u32,
    req: &[u8],
    reply: &mut [u8],
) -> Result<usize, i32> {
    let r = serve_inner(eng, spec, op, req, reply);
    if r.is_err() {
        reply.zeroize();
    }
    r
}

fn serve_inner<P: Platform>(
    eng: &Engine<P>,
    spec: &AlgSpec,
    op: u32,
    req: &[u8],
    reply: &mut [u8],
) -> Result<usize, i32> {
    let r = parse(req)?;
    let sym = |r: &Req<'_>| -> Result<AesAction, i32> {
        if !r.aad.is_empty() || r.tag != 0 {
            return Err(EINVAL);
        }
        action(op)
    };
    let digest = |r: &Req<'_>| -> Result<(), i32> {
        if op != OP_DIGEST || !r.iv.is_empty() || !r.aad.is_empty() || r.tag != 0 {
            return Err(EINVAL);
        }
        Ok(())
    };
    match spec.op {
        Op::Aes(mode) => {
            let dir = sym(&r)?;
            let o = out(reply, r.data.len())?;
            eng.on_queue(|g| g.aes(r.key, mode, dir, r.iv, r.data, o))
                .map_err(errno)?;
            Ok(r.data.len())
        }
        Op::Xts => {
            let dir = sym(&r)?;
            // ccp_aes_xts_crypt's use_fallback.
            let hw = matches!(r.key.len(), 32 | 64)
                && r.iv.len() == 16
                && XtsUnit::for_len(r.data.len()).is_some();
            if !hw {
                return Err(ENOTSUPP);
            }
            let o = out(reply, r.data.len())?;
            eng.on_queue(|g| g.xts(r.key, dir, r.iv, r.data, o))
                .map_err(errno)?;
            Ok(r.data.len())
        }
        Op::Cmac => {
            digest(&r)?;
            let o = out(reply, 16)?;
            let mut tag = eng.on_queue(|g| g.cmac(r.key, r.data)).map_err(errno)?;
            o.copy_from_slice(&tag);
            tag.zeroize();
            Ok(16)
        }
        Op::Gcm => gcm(eng, op, &r, reply),
        Op::Des3(mode) => {
            let dir = sym(&r)?;
            let o = out(reply, r.data.len())?;
            eng.on_queue(|g| g.des3(r.key, mode, dir, r.iv, r.data, o))
                .map_err(errno)?;
            Ok(r.data.len())
        }
        Op::Sha(ty) => {
            digest(&r)?;
            if !r.key.is_empty() {
                return Err(EKEYREJECTED);
            }
            let d = sha_params(ty).digest;
            let o = out(reply, d)?;
            eng.on_queue(|g| g.sha(ty, &[r.data], o)).map_err(errno)
        }
        Op::Hmac(ty) => {
            digest(&r)?;
            let d = sha_params(ty).digest;
            let o = out(reply, d)?;
            eng.on_queue(|g| g.hmac(ty, r.key, r.data, o))
                .map_err(errno)
        }
        Op::Rsa => rsa(eng, op, &r, reply),
        Op::EcdhP256 => ecdh_p256(eng, op, &r, reply),
    }
}

/// `gcm(aes)` (`ccp-crypto-aes-galois.c`): seal to `ct ‖ tag`, or open
/// `ct ‖ tag` with a constant-time tag compare.
fn gcm<P: Platform>(eng: &Engine<P>, op: u32, r: &Req<'_>, reply: &mut [u8]) -> Result<usize, i32> {
    let dir = action(op)?;
    if r.tag >= 32 || GCM_TAGS & (1 << r.tag) == 0 {
        return Err(EINVAL);
    }
    match dir {
        AesAction::Encrypt => {
            let n = r.data.len();
            let total = n.checked_add(r.tag).ok_or(EINVAL)?;
            let o = out(reply, total)?;
            let (ct, tag_out) = o.split_at_mut(n);
            let mut tag = eng
                .on_queue(|g| g.gcm(r.key, r.iv, r.aad, r.data, ct, AesAction::Encrypt))
                .map_err(errno)?;
            tag_out.copy_from_slice(&tag[..r.tag]);
            tag.zeroize();
            Ok(total)
        }
        AesAction::Decrypt => {
            let split = r.data.len().checked_sub(r.tag).ok_or(EINVAL)?;
            let (ct, want) = r.data.split_at(split);
            let o = out(reply, split)?;
            let mut tag = eng
                .on_queue(|g| g.gcm(r.key, r.iv, r.aad, ct, o, AesAction::Decrypt))
                .map_err(errno)?;
            // crypto_memneq.
            let diff = tag[..r.tag]
                .iter()
                .zip(want.iter())
                .fold(0u8, |a, (x, y)| a | (x ^ y));
            tag.zeroize();
            if diff != 0 {
                return Err(EBADMSG);
            }
            Ok(split)
        }
    }
}

// ── RSA (ccp-crypto-rsa.c, keys per crypto/rsa_helper.c) ───────────

/// One DER TLV: (tag, contents, rest).
fn der_tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, b) = b.split_first()?;
    let (&first, mut b) = b.split_first()?;
    let len = if first < 0x80 {
        usize::from(first)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || b.len() < n {
            return None;
        }
        let v = b[..n]
            .iter()
            .fold(0usize, |a, &x| (a << 8) | usize::from(x));
        b = &b[n..];
        v
    };
    (b.len() >= len).then(|| (tag, &b[..len], &b[len..]))
}

/// The first `N` INTEGERs of a DER SEQUENCE, leading zero bytes
/// stripped (`ccp_copy_and_save_keypart`).
fn der_integers<const N: usize>(key: &[u8]) -> Option<[&[u8]; N]> {
    let (tag, body, rest) = der_tlv(key)?;
    if tag != 0x30 || !rest.is_empty() {
        return None;
    }
    let mut out: [&[u8]; N] = [&[]; N];
    let mut b = body;
    for slot in out.iter_mut() {
        let (tag, v, r) = der_tlv(b)?;
        if tag != 0x02 {
            return None;
        }
        let skip = v.iter().take_while(|&&x| x == 0).count();
        *slot = &v[skip..];
        b = r;
    }
    Some(out)
}

/// `(n, exponent)` of an `RSAPublicKey` (`e`) or `RSAPrivateKey` (`d`),
/// checked as `ccp_rsa_setkey` does.
pub fn rsa_key(der: &[u8], private: bool) -> Result<(&[u8], &[u8]), i32> {
    let (n, x) = if private {
        // version, n, e, d
        der_integers::<4>(der).map(|v| (v[1], v[3]))
    } else {
        der_integers::<2>(der).map(|v| (v[0], v[1]))
    }
    .ok_or(EKEYREJECTED)?;
    let bits = n.len() * 8;
    if !(RSA_MIN_BITS..=RSA_MAX_BITS).contains(&bits) || x.is_empty() || x.len() > n.len() {
        return Err(EKEYREJECTED);
    }
    Ok((n, x))
}

fn rsa<P: Platform>(eng: &Engine<P>, op: u32, r: &Req<'_>, reply: &mut [u8]) -> Result<usize, i32> {
    let private = match op {
        OP_ENCRYPT => false,
        OP_DECRYPT => true,
        _ => return Err(EINVAL),
    };
    if !r.iv.is_empty() || !r.aad.is_empty() || r.tag != 0 {
        return Err(EINVAL);
    }
    let (n, x) = rsa_key(r.key, private)?;
    // The input as a number below n (crypto/rsa.c `_rsa_enc`).
    let skip = r.data.iter().take_while(|&&b| b == 0).count();
    let m = &r.data[skip..];
    if m.len() > n.len() || (m.len() == n.len() && m >= n) {
        return Err(EINVAL);
    }
    let o = out(reply, n.len())?;
    eng.on_queue(|g| g.rsa(x, n, m, o)).map_err(errno)
}

// ── ECDH over P-256 on the ECC engine ──────────────────────────────

/// P-256 base point x (FIPS 186-4 D.1.2.3).
pub const P256_GX_BE: [u8; 32] = [
    0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
    0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
];
/// P-256 base point y.
pub const P256_GY_BE: [u8; 32] = [
    0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
    0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
];
/// P-256 group order n.
pub const P256_N_BE: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// `1 <= d < n` for a 32-byte big-endian scalar.
fn p256_scalar_ok(d: &[u8]) -> bool {
    d.len() == 32 && d.iter().any(|&b| b != 0) && d < &P256_N_BE[..]
}

fn ecdh_p256<P: Platform>(
    eng: &Engine<P>,
    op: u32,
    r: &Req<'_>,
    reply: &mut [u8],
) -> Result<usize, i32> {
    if !r.iv.is_empty() || !r.aad.is_empty() || r.tag != 0 {
        return Err(EINVAL);
    }
    if !p256_scalar_ok(r.key) {
        return Err(EKEYREJECTED);
    }
    match op {
        OP_PUBLIC_KEY => {
            if !r.data.is_empty() {
                return Err(EINVAL);
            }
            let (ox, oy) = out(reply, 64)?.split_at_mut(32);
            eng.on_queue(|g| {
                g.ecc_mul(
                    &P256_P_BE,
                    &P256_A_BE,
                    &P256_GX_BE,
                    &P256_GY_BE,
                    r.key,
                    ox,
                    oy,
                )
            })
            .map_err(errno)?;
            Ok(64)
        }
        OP_SHARED_SECRET => {
            // The kernel checked the point is on the curve; the engine
            // does not.
            if r.data.len() != 64 {
                return Err(EKEYREJECTED);
            }
            let (px, py) = r.data.split_at(32);
            let ox = out(reply, 32)?;
            let mut oy = [0u8; 32];
            let res =
                eng.on_queue(|g| g.ecc_mul(&P256_P_BE, &P256_A_BE, px, py, r.key, ox, &mut oy));
            oy.zeroize();
            res.map_err(errno)?;
            Ok(32)
        }
        _ => Err(EINVAL),
    }
}

// ── C-ABI bodies ────────────────────────────────────────────────────

/// The body of an `AlgCallback` for algorithm `ALGS[alg]`.
///
/// # Safety
/// The pointers follow the `AlgCallback` contract: `req` names
/// `req_len` readable bytes, `reply` names `reply_cap` writable bytes
/// not overlapping them, `out_len` one writable `usize`; any may be
/// null only with a zero length (`out_len` never).
#[allow(clippy::too_many_arguments)]
pub unsafe fn alg_callback<P: Platform>(
    eng: &Engine<P>,
    alg: u64,
    op: u32,
    req: *const u8,
    req_len: usize,
    reply: *mut u8,
    reply_cap: usize,
    out_len: *mut usize,
) -> i32 {
    if out_len.is_null() {
        return EINVAL;
    }
    // SAFETY: non-null; the caller promised a writable usize.
    unsafe { out_len.write(0) };
    let Some(spec) = usize::try_from(alg).ok().and_then(|i| ALGS.get(i)) else {
        return EINVAL;
    };
    if (req.is_null() && req_len != 0) || (reply.is_null() && reply_cap != 0) {
        return EINVAL;
    }
    let req: &[u8] = if req_len == 0 {
        &[]
    } else {
        // SAFETY: non-null, `req_len` readable bytes per the contract.
        unsafe { core::slice::from_raw_parts(req, req_len) }
    };
    let reply: &mut [u8] = if reply_cap == 0 {
        &mut []
    } else {
        // SAFETY: non-null, `reply_cap` writable bytes not aliasing `req`.
        unsafe { core::slice::from_raw_parts_mut(reply, reply_cap) }
    };
    match serve(eng, spec, op, req, reply) {
        Ok(n) => {
            // SAFETY: as above.
            unsafe { out_len.write(n) };
            0
        }
        Err(e) => e,
    }
}

/// The body of an `RngCallback`: bytes written, 0 when the TRNG has
/// nothing yet, or a negative errno.
///
/// # Safety
/// `buf` names `len` writable bytes (or is null with `len` 0).
pub unsafe fn rng_callback<P: Platform>(eng: &Engine<P>, buf: *mut u8, len: usize) -> i64 {
    if buf.is_null() || len == 0 {
        return if len == 0 { 0 } else { i64::from(EINVAL) };
    }
    // SAFETY: non-null, `len` writable bytes per the contract.
    let b = unsafe { core::slice::from_raw_parts_mut(buf, len) };
    match eng.trng_read(b) {
        Ok(n) => n as i64,
        Err(e) => i64::from(errno(e)),
    }
}

/// The body of a `MemcpyCallback`.
pub fn memcpy_callback<P: Platform>(eng: &Engine<P>, ch: u32, dst: u64, src: u64, len: u64) -> i32 {
    if ch != 0 {
        return EINVAL;
    }
    match eng.memcpy(dst, src, len) {
        Ok(()) => 0,
        Err(e) => errno(e),
    }
}
