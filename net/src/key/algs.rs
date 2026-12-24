// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2002 James Morris <jmorris@intercode.com.au>
// Linux sources for portions of this file:
// - net/xfrm/xfrm_algo.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_algo.c
//   Original authors: James Morris
//   (the order of `aalg_list` / `ealg_list` / `calg_list`, their
//   `pfkey_supported` flags and `struct sadb_alg` descriptors, and
//   `xfrm_probe_algs`)
// Modified for NARF. Attribution updated 2026-12-16.
// License texts are in the repository LICENSES directory.

//! The algorithms PF_KEY can name: Linux's `aalg_list`, `ealg_list` and
//! `calg_list` in table order, with each row's `struct sadb_alg`
//! (id, IV length, key bits). AEAD transforms are only in `aead_list`,
//! which PF_KEY never searches, so `SADB_ADD` cannot install them
//! (as on Linux) and `SADB_REGISTER` does not report them.
//!
//! "Available" is `xfrm_probe_algs`: the crypto API can build the
//! transform. The null digest and null cipher are composed by
//! [`crate::xfrm::algo`] itself and always are. As on Linux the probe
//! runs at `SADB_REGISTER` ([`probe`]) and its result is cached, so an
//! ACQUIRE built on the packet path reads flags, not the crypto API.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use super::uapi::*;

/// Which table a row is in.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    Auth,
    Crypt,
    Comp,
}

/// One row (`struct xfrm_algo_desc` as PF_KEY sees it).
#[derive(Copy, Clone, Debug)]
pub struct PfkeyAlg {
    pub name: &'static str,
    pub kind: Kind,
    /// `pfkey_supported`.
    pub supported: bool,
    /// `desc.sadb_alg_id` (0 when the row has none).
    pub id: u8,
    pub ivlen: u8,
    pub minbits: u16,
    pub maxbits: u16,
    /// Auth: `uinfo.auth.icv_truncbits`.
    pub icv_truncbits: u32,
}

const fn a(name: &'static str, id: u8, bits: u16, icv: u32) -> PfkeyAlg {
    PfkeyAlg {
        name,
        kind: Kind::Auth,
        supported: true,
        id,
        ivlen: 0,
        minbits: bits,
        maxbits: bits,
        icv_truncbits: icv,
    }
}

const fn e(name: &'static str, id: u8, ivlen: u8, minbits: u16, maxbits: u16) -> PfkeyAlg {
    PfkeyAlg {
        name,
        kind: Kind::Crypt,
        supported: true,
        id,
        ivlen,
        minbits,
        maxbits,
        icv_truncbits: 0,
    }
}

const fn c(name: &'static str, id: u8) -> PfkeyAlg {
    PfkeyAlg {
        name,
        kind: Kind::Comp,
        supported: true,
        id,
        ivlen: 0,
        minbits: 0,
        maxbits: 0,
        icv_truncbits: 0,
    }
}

/// `aalg_list`.
pub static AALGS: &[PfkeyAlg] = &[
    a("digest_null", SADB_X_AALG_NULL, 0, 0),
    a("hmac(md5)", SADB_AALG_MD5HMAC, 128, 96),
    a("hmac(sha1)", SADB_AALG_SHA1HMAC, 160, 96),
    a("hmac(sha256)", SADB_X_AALG_SHA2_256HMAC, 256, 96),
    a("hmac(sha384)", SADB_X_AALG_SHA2_384HMAC, 384, 192),
    a("hmac(sha512)", SADB_X_AALG_SHA2_512HMAC, 512, 256),
    a("xcbc(aes)", SADB_X_AALG_AES_XCBC_MAC, 128, 96),
    PfkeyAlg {
        supported: false,
        id: 0,
        minbits: 0,
        maxbits: 0,
        ..a("cmac(aes)", 0, 0, 96)
    },
    a("hmac(sm3)", SADB_X_AALG_SM3_256HMAC, 256, 256),
];

/// `ealg_list`.
pub static EALGS: &[PfkeyAlg] = &[
    e("ecb(cipher_null)", SADB_EALG_NULL, 0, 0, 0),
    e("cbc(des)", SADB_EALG_DESCBC, 8, 64, 64),
    e("cbc(des3_ede)", SADB_EALG_3DESCBC, 8, 192, 192),
    e("cbc(cast5)", SADB_X_EALG_CASTCBC, 8, 40, 128),
    e("cbc(blowfish)", SADB_X_EALG_BLOWFISHCBC, 8, 40, 448),
    e("cbc(aes)", SADB_X_EALG_AESCBC, 8, 128, 256),
    e("cbc(serpent)", SADB_X_EALG_SERPENTCBC, 8, 128, 256),
    e("cbc(camellia)", SADB_X_EALG_CAMELLIACBC, 8, 128, 256),
    e("cbc(twofish)", SADB_X_EALG_TWOFISHCBC, 8, 128, 256),
    e("rfc3686(ctr(aes))", SADB_X_EALG_AESCTR, 8, 160, 288),
    e("cbc(sm4)", SADB_X_EALG_SM4CBC, 16, 128, 256),
];

/// `calg_list`.
pub static CALGS: &[PfkeyAlg] = &[
    c("deflate", SADB_X_CALG_DEFLATE),
    c("lzs", SADB_X_CALG_LZS),
    c("lzjh", SADB_X_CALG_LZJH),
];

fn table(kind: Kind) -> &'static [PfkeyAlg] {
    match kind {
        Kind::Auth => AALGS,
        Kind::Crypt => EALGS,
        Kind::Comp => CALGS,
    }
}

/// `xfrm_*_get_byid`: the row with PF_KEY id `id`.
pub fn by_id(kind: Kind, id: u8) -> Option<&'static PfkeyAlg> {
    table(kind).iter().find(|r| r.id == id && id != 0)
}

/// `xfrm_*_get_byname(name, 0)`: the row an SA's algorithm name is in.
pub fn by_name(kind: Kind, name: &str) -> Option<&'static PfkeyAlg> {
    table(kind).iter().find(|r| r.name == name)
}

/// The PF_KEY id an SA reports for `name` (`a && a->pfkey_supported ?
/// a->desc.sadb_alg_id : 0`).
pub fn id_of(kind: Kind, name: &str) -> u8 {
    by_name(kind, name)
        .filter(|r| r.supported)
        .map_or(0, |r| r.id)
}

/// Whether the crypto API can build `alg` (`crypto_has_ahash` /
/// `crypto_has_skcipher`).
fn has(alg: &PfkeyAlg) -> bool {
    match alg.kind {
        Kind::Auth if alg.name == "digest_null" => true,
        Kind::Crypt if alg.name == "ecb(cipher_null)" => true,
        Kind::Auth => narf_crypto::api::alloc_hash(alg.name).is_ok(),
        Kind::Crypt => narf_crypto::api::alloc_skcipher(alg.name).is_ok(),
        // NARF has no compressors (IPComp SAs are accepted, not run).
        Kind::Comp => false,
    }
}

/// The `available` flags of `aalg_list` / `ealg_list`, one bit per row.
static AUTH_AVAIL: AtomicU32 = AtomicU32::new(0);
static CRYPT_AVAIL: AtomicU32 = AtomicU32::new(0);
static PROBED: AtomicBool = AtomicBool::new(false);

/// `xfrm_probe_algs`: refresh every row's `available` flag.
pub fn probe() {
    for (table, flags) in [(AALGS, &AUTH_AVAIL), (EALGS, &CRYPT_AVAIL)] {
        let mask = table
            .iter()
            .enumerate()
            .filter(|(_, r)| has(r))
            .fold(0u32, |m, (i, _)| m | 1 << i);
        flags.store(mask, Ordering::Relaxed);
    }
    PROBED.store(true, Ordering::Release);
}

/// `alg->available` as the last [`probe`] found it (probing first if
/// none ran yet).
pub fn available(alg: &PfkeyAlg) -> bool {
    if !PROBED.load(Ordering::Acquire) {
        probe();
    }
    let (table, flags) = match alg.kind {
        Kind::Auth => (AALGS, &AUTH_AVAIL),
        Kind::Crypt => (EALGS, &CRYPT_AVAIL),
        Kind::Comp => return false,
    };
    table
        .iter()
        .position(|r| r.name == alg.name)
        .is_some_and(|i| flags.load(Ordering::Relaxed) & (1 << i) != 0)
}

/// `struct sadb_alg` of `alg`.
pub fn sadb_alg(alg: &PfkeyAlg) -> [u8; SADB_ALG_LEN] {
    let mut b = [0u8; SADB_ALG_LEN];
    b[0] = alg.id;
    b[1] = alg.ivlen;
    b[2..4].copy_from_slice(&alg.minbits.to_ne_bytes());
    b[4..6].copy_from_slice(&alg.maxbits.to_ne_bytes());
    b
}
