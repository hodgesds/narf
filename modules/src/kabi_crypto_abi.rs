// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): include/linux/crypto.h (struct
// crypto_alg), crypto/algapi.c, crypto/kpp.c, crypto/akcipher.c.
// Linux kernel credits: see LICENSES.md.

//! The module crypto ABI's plain data: versions, descriptor layouts,
//! request header, ops, flags, callback results and callback
//! signatures. Shared source: the kernel (`kabi_crypto.rs`) and a
//! crypto offload module (`drivers/crypto/ccp/src/algs.rs`)
//! both compile it, so neither side restates a layout. It names no
//! kernel type and needs no allocator.

#![allow(dead_code)]

/// The first ABI version: hash, skcipher and AEAD algorithms
/// ([`AlgDesc`]) and hwrng sources.
pub const VERSION_1: u32 = 1;
/// Adds [`KIND_KPP`], [`KIND_AKCIPHER`] and [`AlgDescV2`]'s flags.
pub const VERSION_2: u32 = 2;
/// The newest ABI version; a module passes the version it was built
/// against to every registration and the kernel accepts both.
pub const VERSION: u32 = VERSION_2;
/// Bytes of an algorithm or driver name, NUL-padded.
pub const NAME_LEN: usize = 64;
/// Key sizes an [`AlgDesc`] can list.
pub const MAX_KEY_SIZES: usize = 8;

/// [`AlgDesc::kind`]: a hash or MAC (`digest`).
pub const KIND_HASH: u32 = 0;
/// [`AlgDesc::kind`]: a symmetric cipher (`encrypt` / `decrypt`).
pub const KIND_SKCIPHER: u32 = 1;
/// [`AlgDesc::kind`]: an AEAD (`encrypt` seals, `decrypt` opens).
pub const KIND_AEAD: u32 = 2;
/// [`AlgDescV2::kind`] (version 2): key agreement (`kpp`).
/// `out_size` is the shared-secret size. Only the names whose inputs
/// the kernel validates are accepted: `ecdh-nist-p256` (32-byte
/// secret, 64-byte `X ‖ Y` public values), `ecdh-nist-p384` (48, 96)
/// and `curve25519` (32, 32).
pub const KIND_KPP: u32 = 3;
/// [`AlgDescV2::kind`] (version 2): raw public-key encryption
/// (`akcipher`). `out_size` is the largest output (the largest
/// modulus) the module produces; the API sees it as key-dependent.
pub const KIND_AKCIPHER: u32 = 4;

/// Callback op: digest `data` under `key` (empty for unkeyed hashes).
pub const OP_DIGEST: u32 = 1;
/// Callback op: encrypt (skcipher) or seal (AEAD: reply is
/// ciphertext ‖ tag of `tag_len` bytes). Akcipher: `data^e mod n`
/// under the public key in `key`.
pub const OP_ENCRYPT: u32 = 2;
/// Callback op: decrypt (skcipher) or open (AEAD: `data` is
/// ciphertext ‖ tag; return [`EBADMSG`] on a tag mismatch).
/// Akcipher: `data^d mod n` under the private key in `key`.
pub const OP_DECRYPT: u32 = 3;
/// Callback op (kpp): the public value of the secret in `key`; `data`
/// is empty.
pub const OP_PUBLIC_KEY: u32 = 4;
/// Callback op (kpp): the shared secret of the secret in `key` and
/// the peer's public value in `data`.
pub const OP_SHARED_SECRET: u32 = 5;

/// [`AlgDescV2::flags`]: the callback may answer [`ENOTSUPP`] to have
/// the kernel run that request on the best tested CPU implementation
/// of the same name (Linux `CRYPTO_ALG_NEED_FALLBACK`).
pub const FLAG_NEED_FALLBACK: u32 = 1 << 0;
/// Every flag version 2 defines; others are refused.
pub const FLAGS_V2: u32 = FLAG_NEED_FALLBACK;
/// Largest asymmetric output a module may declare (an 8192-bit
/// modulus).
pub const MAX_ASYM_OUT: u32 = 1024;
/// Largest digest a hash may declare.
pub const MAX_DIGEST: u32 = 256;

/// Callback result: bad length (`CryptoError::BadLength`).
pub const EINVAL: i32 = -22;
/// Callback result: authentication failed (`CryptoError::Auth`).
pub const EBADMSG: i32 = -74;
/// Callback result: key refused (`CryptoError::BadKey`).
pub const EKEYREJECTED: i32 = -129;
/// Callback result: IV refused (`CryptoError::BadIv`).
pub const EDOM: i32 = -33;
/// Callback result: run this request on the fallback (only with
/// [`FLAG_NEED_FALLBACK`]; Linux's kernel-internal `ENOTSUPP`).
pub const ENOTSUPP: i32 = -524;

/// `narf_crypto_alg_state`: queued, its self-test not run yet.
pub const STATE_PENDING: i32 = 0;
/// `narf_crypto_alg_state`: self-tested and registered with the
/// crypto API. Anything else is a negative errno.
pub const STATE_LIVE: i32 = 1;

/// An algorithm a module registers (`struct crypto_alg` reduced to
/// what NARF's API keeps).
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct AlgDesc {
    /// Algorithm name (`cra_name`), e.g. `cbc(aes)`; NUL-padded UTF-8.
    pub name: [u8; NAME_LEN],
    /// Implementation name (`cra_driver_name`), unique.
    pub driver: [u8; NAME_LEN],
    /// [`KIND_HASH`], [`KIND_SKCIPHER`] or [`KIND_AEAD`].
    pub kind: u32,
    /// `cra_priority`.
    pub priority: u32,
    /// Block size (1 for stream modes).
    pub block_size: u32,
    /// Digest size (hash) or maximum tag size (AEAD).
    pub out_size: u32,
    /// IV / nonce size.
    pub iv_size: u32,
    /// AEAD: bit `n` set when an `n`-byte tag is accepted.
    pub tag_mask: u32,
    /// Entries of `key_sizes` in use; 0 for unkeyed hashes.
    pub n_key_sizes: u32,
    /// Accepted key sizes in bytes.
    pub key_sizes: [u32; MAX_KEY_SIZES],
}

/// A version-2 algorithm: [`AlgDesc`]'s fields, then flags. Kinds
/// [`KIND_KPP`] and [`KIND_AKCIPHER`] exist only here.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct AlgDescV2 {
    /// As [`AlgDesc::name`].
    pub name: [u8; NAME_LEN],
    /// As [`AlgDesc::driver`].
    pub driver: [u8; NAME_LEN],
    /// [`KIND_HASH`] … [`KIND_AKCIPHER`].
    pub kind: u32,
    /// `cra_priority`.
    pub priority: u32,
    /// Block size (1 for stream modes, 0 for the asymmetric kinds).
    pub block_size: u32,
    /// Digest size (hash), maximum tag size (AEAD), shared-secret
    /// size (kpp) or maximum output size (akcipher).
    pub out_size: u32,
    /// IV / nonce size.
    pub iv_size: u32,
    /// AEAD: bit `n` set when an `n`-byte tag is accepted.
    pub tag_mask: u32,
    /// Entries of `key_sizes` in use; 0 for unkeyed hashes and the
    /// asymmetric kinds.
    pub n_key_sizes: u32,
    /// Accepted key sizes in bytes.
    pub key_sizes: [u32; MAX_KEY_SIZES],
    /// [`FLAG_NEED_FALLBACK`]; other bits must be zero.
    pub flags: u32,
    /// Must be zero.
    pub reserved: [u32; 3],
}

impl From<&AlgDesc> for AlgDescV2 {
    fn from(d: &AlgDesc) -> Self {
        Self {
            name: d.name,
            driver: d.driver,
            kind: d.kind,
            priority: d.priority,
            block_size: d.block_size,
            out_size: d.out_size,
            iv_size: d.iv_size,
            tag_mask: d.tag_mask,
            n_key_sizes: d.n_key_sizes,
            key_sizes: d.key_sizes,
            flags: 0,
            reserved: [0; 3],
        }
    }
}

/// Request header, followed by `key ‖ iv ‖ aad ‖ data`.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct ReqHeader {
    pub key_len: u32,
    pub iv_len: u32,
    pub aad_len: u32,
    pub data_len: u32,
    /// AEAD tag length; 0 otherwise.
    pub tag_len: u32,
    pub reserved: u32,
}

/// Bytes of [`ReqHeader`].
pub const REQ_HEADER_LEN: usize = core::mem::size_of::<ReqHeader>();

/// `extern "C" fn(cookie, op, req, req_len, reply, reply_cap,
/// out_len) -> i32`: 0 with `*out_len` reply bytes written, or a
/// negative errno from this module's list.
pub type AlgCallback = extern "C" fn(u64, u32, *const u8, usize, *mut u8, usize, *mut usize) -> i32;

/// `extern "C" fn(cookie, buf, len, wait) -> i64`: bytes written
/// (0 when nothing is available), or a negative errno (`-EAGAIN`
/// counts as nothing available, anything else as a failed device).
pub type RngCallback = extern "C" fn(u64, *mut u8, usize, u32) -> i64;
