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
/// Adds [`KIND_SIG`], [`KIND_KEM`] and [`AlgDescV3`]'s object sizes:
/// the remaining request/reply kinds of the crypto API a module
/// could not yet provide (Linux `crypto_register_sig`; KEM is
/// NARF's own kind). The synchronous single-block cipher and the
/// stateful DRBG kinds stay kernel-only: neither fits the
/// one-callback request/reply shape.
pub const VERSION_3: u32 = 3;
/// The newest ABI version; a module passes the version it was built
/// against to every registration and the kernel accepts all of them.
pub const VERSION: u32 = VERSION_3;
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
/// [`AlgDescV3::kind`] (version 3): digital signature (`sig`).
/// `out_size` is the signature size (the largest, where it varies
/// as `pkcs1(rsa,…)`'s does with the modulus) and
/// [`AlgDescV3::sizes`] carries `[pk_len, sk_len, rnd_len, 0, 0, 0]`:
/// the public- and private-key sizes the kernel bounds replies and
/// requests by, and the per-signature randomness a hedged scheme
/// draws (0: deterministic only). [`FLAG_VERIFY_ONLY`] declares a
/// scheme that cannot sign.
pub const KIND_SIG: u32 = 5;
/// [`AlgDescV3::kind`] (version 3): key encapsulation (`kem`).
/// `out_size` is the shared-secret size and [`AlgDescV3::sizes`]
/// carries `[seed, ek, dk, m, ct, ss]`, the object sizes of the
/// crypto API's `KemSizes`, `ss` repeating `out_size`.
pub const KIND_KEM: u32 = 6;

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
/// is empty. Sig (version 3): the public key of the private key in
/// `key`, likewise.
pub const OP_PUBLIC_KEY: u32 = 4;
/// Callback op (kpp): the shared secret of the secret in `key` and
/// the peer's public value in `data`.
pub const OP_SHARED_SECRET: u32 = 5;
/// Callback op (sig, version 3): sign `data` under the private key
/// in `key`, with the context string in `iv` and the per-signature
/// randomness in `aad` (empty selects the deterministic variant
/// where there is one; a scheme without contexts refuses a
/// non-empty `iv` with [`EINVAL`]). The reply is the signature.
pub const OP_SIGN: u32 = 6;
/// Callback op (sig, version 3): verify the signature in `aad` over
/// `data` under the public key in `key`, context in `iv`. The reply
/// is empty; a signature that does not verify is [`EBADMSG`].
pub const OP_VERIFY: u32 = 7;
/// Callback op (kem, version 3): the key pair from the seed in
/// `key`; the reply is `ek ‖ dk`.
pub const OP_KEYGEN: u32 = 8;
/// Callback op (kem, version 3): encapsulate to the encapsulation
/// key in `key` with the randomness in `data`; the reply is
/// `ct ‖ ss`. An `ek` failing the scheme's input check is
/// [`EKEYREJECTED`].
pub const OP_ENCAPS: u32 = 9;
/// Callback op (kem, version 3): decapsulate the ciphertext in
/// `data` under the decapsulation key in `key`; the reply is the
/// shared secret (the implicit-rejection secret for a well-sized
/// but invalid ciphertext, never an error for one).
pub const OP_DECAPS: u32 = 10;

/// [`AlgDescV2::flags`]: the callback may answer [`ENOTSUPP`] to have
/// the kernel run that request on the best tested CPU implementation
/// of the same name (Linux `CRYPTO_ALG_NEED_FALLBACK`).
pub const FLAG_NEED_FALLBACK: u32 = 1 << 0;
/// Every flag version 2 defines; others are refused.
pub const FLAGS_V2: u32 = FLAG_NEED_FALLBACK;
/// [`AlgDescV3::flags`] (version 3, [`KIND_SIG`] only): the scheme
/// cannot sign; [`OP_SIGN`] is never issued and the API's
/// `can_sign` answers false. [`OP_PUBLIC_KEY`] is still issued —
/// the registration self-test derives the public key from the
/// vector's private key even for a verify-only scheme.
pub const FLAG_VERIFY_ONLY: u32 = 1 << 1;
/// Every flag version 3 defines; others are refused.
pub const FLAGS_V3: u32 = FLAG_NEED_FALLBACK | FLAG_VERIFY_ONLY;
/// Largest asymmetric output a module may declare (an 8192-bit
/// modulus).
pub const MAX_ASYM_OUT: u32 = 1024;
/// Largest signature, key or KEM object a module may declare.
/// Bounds the reply buffer the kernel allocates per request; the
/// largest object any registered scheme produces is an
/// SLH-DSA-256f signature (49,856 bytes), so this leaves headroom
/// without letting a descriptor name a multi-megabyte reply.
pub const MAX_SIG_KEM_OBJECT: u32 = 64 * 1024;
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

/// A version-3 algorithm: [`AlgDescV2`]'s fields, then the object
/// sizes the signature and KEM kinds declare. Kinds [`KIND_SIG`]
/// and [`KIND_KEM`] exist only here; the earlier kinds keep their
/// version-2 descriptor and are refused in this one, so a module
/// cannot smuggle a symmetric algorithm past the version it
/// declared.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct AlgDescV3 {
    /// As [`AlgDesc::name`].
    pub name: [u8; NAME_LEN],
    /// As [`AlgDesc::driver`].
    pub driver: [u8; NAME_LEN],
    /// [`KIND_SIG`] or [`KIND_KEM`].
    pub kind: u32,
    /// `cra_priority`.
    pub priority: u32,
    /// Must be zero (the asymmetric kinds have no block size).
    pub block_size: u32,
    /// Signature size ([`KIND_SIG`], the largest where it varies)
    /// or shared-secret size ([`KIND_KEM`]).
    pub out_size: u32,
    /// Must be zero.
    pub iv_size: u32,
    /// Must be zero.
    pub tag_mask: u32,
    /// Must be zero.
    pub n_key_sizes: u32,
    /// Must be zero.
    pub key_sizes: [u32; MAX_KEY_SIZES],
    /// [`FLAG_NEED_FALLBACK`], and [`FLAG_VERIFY_ONLY`] for
    /// [`KIND_SIG`]; other bits must be zero.
    pub flags: u32,
    /// Object sizes: `[pk_len, sk_len, rnd_len, 0, 0, 0]` for
    /// [`KIND_SIG`], `[seed, ek, dk, m, ct, ss]` for [`KIND_KEM`]
    /// (see the kind constants).
    pub sizes: [u32; 6],
    /// Must be zero.
    pub reserved: [u32; 2],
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
